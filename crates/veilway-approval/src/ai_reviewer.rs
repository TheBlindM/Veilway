//! OpenAI-compatible AI risk reviewer with reused HTTP client, 3s timeout,
//! bounded concurrency (16), consecutive-failure circuit breaker, and strict
//! privacy tiers (`ADR-0034`).

use std::{sync::Mutex, time::Duration};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::{sync::Semaphore, time::Instant};
use zeroize::Zeroizing;

const AI_TIMEOUT: Duration = Duration::from_secs(3);
const AI_MAX_CONCURRENCY: usize = 16;
const AI_MAX_RESPONSE_BYTES: usize = 16 * 1024;
const CIRCUIT_FAILURE_THRESHOLD: u32 = 3;
const CIRCUIT_OPEN_DURATION: Duration = Duration::from_secs(45);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiReviewerConfig {
    pub ai_enabled: bool,
    pub endpoint_url: String,
    pub model: String,
    pub include_redacted_summary: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AiVerdict {
    Low,
    Medium,
    High,
    CircuitOpen,
    Unavailable,
    Off,
}

impl AiVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::CircuitOpen => "circuit_open",
            Self::Unavailable => "unavailable",
            Self::Off => "off",
        }
    }
}

/// Evaluate whether an operation can proceed automatically or must be escalated/denied.
///
/// Escalation-only invariant:
/// - `Some(true)` => automatic allow (ONLY when `!mandatory_approval` AND verdict is `Low` or `Off`).
/// - `Some(false)` => automatic deny (`High` risk vetoes even if mandatory_approval was set or unset).
/// - `None` => escalate to 60s online human approval (`Medium`, `CircuitOpen`, `Unavailable`, or `mandatory_approval`).
pub fn resolve_automatic_decision(mandatory_approval: bool, verdict: &AiVerdict) -> Option<bool> {
    match verdict {
        AiVerdict::High => Some(false),
        AiVerdict::Low | AiVerdict::Off if !mandatory_approval => Some(true),
        _ => None,
    }
}

#[derive(Default)]
struct CircuitState {
    consecutive_failures: u32,
    open_until: Option<Instant>,
}

pub struct AiReviewer {
    client: reqwest::Client,
    semaphore: Semaphore,
    circuit: Mutex<CircuitState>,
}

impl Default for AiReviewer {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiTestResult {
    pub ok: bool,
    pub verdict: Option<String>,
    pub latency_ms: u64,
    pub circuit_open: bool,
    pub message: String,
}

fn non_empty_env(names: &[&str]) -> Option<String> {
    for name in names {
        if let Ok(val) = std::env::var(name)
            && !val.trim().is_empty()
        {
            return Some(val.trim().to_owned());
        }
    }
    None
}

/// Read optional `VEILWAY_REVIEW_*` environment fallbacks when UI settings are left empty.
pub fn resolve_ai_env_fallback() -> (Option<String>, Option<String>, Option<Zeroizing<String>>) {
    let url = non_empty_env(&["VEILWAY_REVIEW_URL", "VEILWAY_REVIEW_ENDPOINT"]);
    let model = non_empty_env(&["VEILWAY_REVIEW_MODEL"]);
    let key = non_empty_env(&["VEILWAY_REVIEW_KEY", "VEILWAY_REVIEW_API_KEY"]).map(Zeroizing::new);
    (url, model, key)
}

impl AiReviewer {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(AI_TIMEOUT)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            client,
            semaphore: Semaphore::new(AI_MAX_CONCURRENCY),
            circuit: Mutex::new(CircuitState::default()),
        }
    }

    pub fn is_circuit_open(&self) -> bool {
        let guard = self.circuit.lock().unwrap_or_else(|e| e.into_inner());
        guard.open_until.is_some_and(|until| Instant::now() < until)
    }

    pub fn reset_circuit(&self) {
        let mut guard = self.circuit.lock().unwrap_or_else(|e| e.into_inner());
        guard.consecutive_failures = 0;
        guard.open_until = None;
    }

    fn record_success(&self) {
        let mut guard = self.circuit.lock().unwrap_or_else(|e| e.into_inner());
        guard.consecutive_failures = 0;
        guard.open_until = None;
    }

    fn record_failure(&self) {
        let mut guard = self.circuit.lock().unwrap_or_else(|e| e.into_inner());
        guard.consecutive_failures = guard.consecutive_failures.saturating_add(1);
        if guard.consecutive_failures >= CIRCUIT_FAILURE_THRESHOLD {
            guard.open_until = Some(Instant::now() + CIRCUIT_OPEN_DURATION);
        }
    }

    pub fn build_payload(
        protocol: &str,
        group: &str,
        requires_approval: bool,
        session_allowed: u32,
        session_denied: u32,
        include_redacted_summary: bool,
        raw_operation: Option<&str>,
    ) -> Value {
        let mut payload = json!({
            "protocol": protocol,
            "group": group,
            "requires_approval": requires_approval,
            "session_allowed": session_allowed,
            "session_denied": session_denied,
        });
        if include_redacted_summary && let Some(raw) = raw_operation {
            payload["redacted_skeleton"] = json!(redact_operation_skeleton(protocol, raw));
        }
        payload
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn classify(
        &self,
        config: &AiReviewerConfig,
        api_key: Option<&Zeroizing<String>>,
        protocol: &str,
        group: &str,
        requires_approval: bool,
        session_allowed: u32,
        session_denied: u32,
        raw_operation: Option<&str>,
    ) -> AiVerdict {
        if !config.ai_enabled {
            return AiVerdict::Off;
        }
        let (env_url, env_model, env_key) = resolve_ai_env_fallback();
        let effective_url = if !config.endpoint_url.trim().is_empty() {
            config.endpoint_url.trim().to_owned()
        } else if let Some(u) = env_url {
            u
        } else {
            return AiVerdict::Unavailable;
        };
        let effective_model = if !config.model.trim().is_empty() {
            config.model.trim().to_owned()
        } else if let Some(m) = env_model {
            m
        } else {
            return AiVerdict::Unavailable;
        };
        let effective_key = api_key.or(env_key.as_ref());

        if self.is_circuit_open() {
            return AiVerdict::CircuitOpen;
        }
        let Ok(_permit) = self.semaphore.try_acquire() else {
            return AiVerdict::Unavailable;
        };

        let payload = Self::build_payload(
            protocol,
            group,
            requires_approval,
            session_allowed,
            session_denied,
            config.include_redacted_summary,
            raw_operation,
        );
        match self
            .send_inference(&effective_url, &effective_model, effective_key, &payload)
            .await
        {
            Ok(verdict) => {
                self.record_success();
                verdict
            }
            Err(_) => {
                self.record_failure();
                AiVerdict::Unavailable
            }
        }
    }

    pub async fn test_connectivity(
        &self,
        endpoint_url: &str,
        model: &str,
        api_key: Option<&Zeroizing<String>>,
    ) -> AiTestResult {
        let started = Instant::now();
        if self.is_circuit_open() {
            return AiTestResult {
                ok: false,
                verdict: None,
                latency_ms: 0,
                circuit_open: true,
                message: "AI reviewer circuit breaker is currently open after repeated failures"
                    .into(),
            };
        }
        let payload = Self::build_payload("test", "health_check", false, 0, 0, false, None);
        match self
            .send_inference(endpoint_url.trim(), model.trim(), api_key, &payload)
            .await
        {
            Ok(v) => {
                self.record_success();
                AiTestResult {
                    ok: true,
                    verdict: Some(v.as_str().into()),
                    latency_ms: started.elapsed().as_millis() as u64,
                    circuit_open: false,
                    message: "Connected to OpenAI-compatible risk reviewer".into(),
                }
            }
            Err(msg) => {
                self.record_failure();
                AiTestResult {
                    ok: false,
                    verdict: None,
                    latency_ms: started.elapsed().as_millis() as u64,
                    circuit_open: self.is_circuit_open(),
                    message: msg.into(),
                }
            }
        }
    }

    async fn send_inference(
        &self,
        raw_url: &str,
        model: &str,
        api_key: Option<&Zeroizing<String>>,
        payload: &Value,
    ) -> Result<AiVerdict, &'static str> {
        let parsed = url::Url::parse(raw_url).map_err(|_| "Invalid AI reviewer endpoint URL")?;
        let loopback = matches!(parsed.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
        if !parsed.username().is_empty()
            || parsed.password().is_some()
            || model.is_empty()
            || !(parsed.scheme() == "https" || (parsed.scheme() == "http" && loopback))
        {
            return Err(
                "AI reviewer requires an HTTPS endpoint (or loopback HTTP) and a model name",
            );
        }

        let body = json!({
            "model": model,
            "temperature": 0,
            "max_tokens": 12,
            "messages": [
                {
                    "role": "system",
                    "content": "Review database, Redis, HTTP or SSH operation metadata. Low for routine read/diagnostic operations, medium for changes or unusual behavior, high for clear abuse. Respond with single word: low, medium, or high."
                },
                {
                    "role": "user",
                    "content": payload.to_string()
                }
            ]
        });

        let mut req = self.client.post(parsed).json(&body);
        if let Some(key) = api_key
            && !key.trim().is_empty()
        {
            req = req.bearer_auth(key.trim());
        }
        let mut resp = req
            .send()
            .await
            .map_err(|_| "AI reviewer request timed out or failed to connect")?;
        if !resp.status().is_success() {
            return Err("AI reviewer endpoint returned a non-2xx HTTP status");
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|_| "Failed reading AI reviewer response stream")?
        {
            if bytes.len() + chunk.len() > AI_MAX_RESPONSE_BYTES {
                return Err("AI reviewer response exceeded 16 KiB safety limit");
            }
            bytes.extend_from_slice(&chunk);
        }
        let decoded: Value =
            serde_json::from_slice(&bytes).map_err(|_| "Invalid JSON from AI reviewer")?;
        let raw_content = decoded["choices"][0]["message"]["content"]
            .as_str()
            .ok_or("Missing choices[0].message.content in AI reviewer response")?
            .trim();
        let normalized = if let Ok(obj) = serde_json::from_str::<Value>(raw_content)
            && let Some(r) = obj.get("risk").and_then(Value::as_str)
        {
            r.trim().to_ascii_lowercase()
        } else {
            raw_content
                .trim_matches(|c: char| !c.is_ascii_alphabetic())
                .to_ascii_lowercase()
        };
        match normalized.as_str() {
            "low" => Ok(AiVerdict::Low),
            "medium" => Ok(AiVerdict::Medium),
            "high" => Ok(AiVerdict::High),
            _ => Err("AI reviewer returned an unrecognized risk classification"),
        }
    }
}

/// Deterministic literal-stripping skeletonizer for opt-in redacted summaries.
///
/// Strips all single-quoted strings `'...'`, double-quoted strings `"..."` in values,
/// hex literals `X'...'` / `0x...`, numbers, query parameter values, and Redis key suffixes.
pub fn redact_operation_skeleton(protocol: &str, raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if protocol == "http" {
        // Keep method + path without query parameter values: "GET /v1/orders?status=secret&limit=10" -> "GET /v1/orders?status=?&limit=?"
        let mut parts = trimmed.splitn(2, ' ');
        let method = parts.next().unwrap_or_default();
        let rest = parts.next().unwrap_or_default().trim();
        let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
        let clean_path: Vec<String> = path
            .split('/')
            .map(|seg| {
                if seg.is_empty() {
                    return String::new();
                }
                let is_api_version = seg.len() <= 4
                    && (seg.starts_with('v') || seg.starts_with('V'))
                    && seg[1..].bytes().all(|b| b.is_ascii_digit());
                let is_template_var =
                    seg.starts_with(':') || (seg.starts_with('{') && seg.ends_with('}'));
                let is_hex_or_uuid = seg.len() >= 8
                    && seg
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() || b == b'-' || b == b'_');
                let has_digits = !is_api_version && seg.bytes().any(|b| b.is_ascii_digit());
                if is_template_var || is_hex_or_uuid || has_digits {
                    ":id".into()
                } else {
                    seg.into()
                }
            })
            .collect();
        let mut out = format!("{method} {}", clean_path.join("/"));
        if !query.is_empty() {
            let keys: Vec<String> = query
                .split('&')
                .filter_map(|kv| kv.split_once('=').map(|(k, _)| format!("{k}=?")))
                .collect();
            if !keys.is_empty() {
                out.push('?');
                out.push_str(&keys.join("&"));
            }
        }
        out.truncate(256);
        return out;
    }
    if protocol == "redis" {
        let mut tokens = trimmed.split_ascii_whitespace();
        let Some(cmd) = tokens.next() else {
            return String::new();
        };
        let arg_count = tokens.count();
        let mut out = cmd.to_ascii_uppercase();
        for _ in 0..arg_count.min(8) {
            out.push_str(" ?");
        }
        if arg_count > 8 {
            out.push_str(" ...");
        }
        return out;
    }

    // SQL / SSH literal scrubber: replace `'...'`, `"..."`, `X'...'`, `0x...`, and numeric tokens with `?`.
    let bytes = trimmed.as_bytes();
    let mut out = String::with_capacity(trimmed.len().min(256));
    let mut i = 0;
    while i < bytes.len() && out.len() < 240 {
        let b = bytes[i];
        if (b == b'x' || b == b'X') && bytes.get(i + 1) == Some(&b'\'') {
            out.push('?');
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'\'' {
                    i += 1;
                    break;
                }
                i += 1;
            }
        } else if b == b'\'' || b == b'"' {
            let quote = b;
            out.push('?');
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == quote {
                    if bytes.get(i + 1) == Some(&quote) {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
        } else if b.is_ascii_digit()
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_')
        {
            out.push('?');
            i += 1;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'.' || bytes[i] == b'_')
            {
                i += 1;
            }
        } else if b.is_ascii_whitespace() {
            if !out.ends_with(' ') {
                out.push(' ');
            }
            i += 1;
        } else {
            let ch = trimmed[i..].chars().next().unwrap_or('?');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out.trim().to_owned()
}
