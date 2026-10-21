//! Restricted HTTPS forward proxy (docs/04-task-plan.md §P3).
//!
//! Safety invariants enforced here:
//! - the agent picks a *rule slug*, never a host — upstream origins are
//!   server-configured;
//! - method, path-prefix and header allowlists per rule;
//! - no redirect following, no arbitrary CONNECT, no agent-supplied
//!   Authorization/Cookie headers;
//! - request/response bodies bounded; credentials injected inside the trust
//!   domain by the Credential Broker only.

use std::sync::Arc;
use std::time::Instant;
use veilway_credential::{CredentialProvider, CredentialRef, OutboundRequest, OutboundResponse};
use veilway_domain::{DomainError, ProxyRule};

/// An agent request already bound to a resolved rule.
#[derive(Debug, Clone)]
pub struct ProxyRequest {
    pub method: String,
    /// Path *including* the rule's allowed prefix, e.g. `/repos/a/b`.
    pub path: String,
    /// Raw query string (already part of the agent-visible path).
    pub query: Option<String>,
    /// Filtered headers (allowlist applied by caller).
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Sanitized proxy response. `headers` never includes upstream
/// set-cookie/authorization echoes.
#[derive(Debug, Clone)]
pub struct ProxyResponse {
    pub status: u16,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
    pub latency_ms: u64,
}

/// The proxy engine: one per server, shared across requests.
pub struct ProxyService {
    http: reqwest::Client,
}

impl Default for ProxyService {
    fn default() -> Self {
        Self::new()
    }
}

impl ProxyService {
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            // Never follow redirects: a 3xx is returned to the agent as-is.
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(std::time::Duration::from_secs(5))
            .build()
            .expect("reqwest client builds");
        Self { http }
    }

    /// Validate the request against the rule, then build the concrete
    /// outbound request. No network happens here.
    pub fn plan(
        rule: &ProxyRule,
        req: &ProxyRequest,
    ) -> Result<(String, Vec<(String, String)>), DomainError> {
        rule.allows(&req.method, &req.path)
            .map_err(DomainError::capability_denied)?;

        // Reject traversal attempts in the path.
        if req
            .path
            .split('/')
            .any(|seg| seg == ".." || seg.contains('\\'))
        {
            return Err(DomainError::validation("invalid path"));
        }

        // Upstream base must be scheme + host only.
        let base = rule.upstream_base_url.trim_end_matches('/');
        if !base.starts_with("https://") && !base.starts_with("http://") {
            tracing::error!(rule = %rule.slug, "proxy rule upstream is not http(s)");
            return Err(DomainError::internal());
        }

        let url = match &req.query {
            Some(q) if !q.is_empty() => format!("{base}{}?{q}", req.path),
            _ => format!("{base}{}", req.path),
        };

        // Header allowlist: only forward declared headers, and never let the
        // agent set authentication material or the upstream host itself.
        let forbidden = [
            "authorization",
            "dpop",
            "cookie",
            "host",
            "proxy-authorization",
        ];
        let headers: Vec<(String, String)> = req
            .headers
            .iter()
            .filter(|(name, _)| {
                let lower = name.to_ascii_lowercase();
                !forbidden.contains(&lower.as_str())
                    && rule.allowed_headers.iter().any(|allowed| allowed == &lower)
            })
            .cloned()
            .collect();

        Ok((url, headers))
    }

    /// Execute a planned request through the credential broker, enforcing
    /// timeout and response size. The credential is injected by the
    /// provider inside the trust domain — it never appears in the returned
    /// response.
    pub async fn forward(
        &self,
        provider: &Arc<dyn CredentialProvider>,
        rule: &ProxyRule,
        req: ProxyRequest,
    ) -> Result<ProxyResponse, DomainError> {
        let (url, headers) = Self::plan(rule, &req)?;
        let started = Instant::now();

        let mut params = std::collections::BTreeMap::new();
        params.insert("method".to_string(), req.method.clone());
        params.insert("url".to_string(), url.clone());
        params.insert("timeout_ms".to_string(), rule.timeout_ms.to_string());
        params.insert(
            "max_response_bytes".to_string(),
            rule.max_response_bytes.to_string(),
        );
        params.insert(
            "injection_mode".to_string(),
            rule.injection_mode.as_str().to_string(),
        );
        if let Some(name) = &rule.injection_name {
            params.insert("injection_name".to_string(), name.clone());
        }
        params.insert(
            "headers".to_string(),
            serde_json::to_string(&headers).unwrap_or_else(|_| "[]".into()),
        );
        params.insert(
            "body_b64".to_string(),
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &req.body),
        );

        let response: OutboundResponse = provider
            .execute_with_credential(
                &CredentialRef::new(rule.credential_ref.clone()),
                OutboundRequest {
                    workspace_id: Some(rule.workspace_id),
                    operation: "http".into(),
                    target: url,
                    params,
                },
            )
            .await?;

        let body = response.body;
        let content_type = body
            .get("content_type")
            .and_then(|v| v.as_str())
            .map(String::from);
        let bytes = body
            .get("body_b64")
            .and_then(|v| v.as_str())
            .and_then(|b64| {
                base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64).ok()
            })
            .unwrap_or_default();

        Ok(ProxyResponse {
            status: response.status,
            content_type,
            body: bytes,
            latency_ms: started.elapsed().as_millis() as u64,
        })
    }

    /// The underlying HTTP client for providers that execute real HTTP.
    pub fn http_client(&self) -> &reqwest::Client {
        &self.http
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::OffsetDateTime;
    use veilway_domain::InjectionMode;
    use veilway_domain::ids::{ConnectorId, WorkspaceId};

    fn rule() -> ProxyRule {
        ProxyRule {
            id: ConnectorId::new(),
            workspace_id: WorkspaceId::new(),
            slug: "gh".into(),
            upstream_base_url: "https://api.github.com".into(),
            allowed_methods: vec!["GET".into()],
            allowed_path_prefix: "/repos".into(),
            allowed_headers: vec!["accept".into(), "content-type".into()],
            credential_ref: "github".into(),
            injection_mode: InjectionMode::Bearer,
            injection_name: None,
            timeout_ms: 5000,
            max_response_bytes: 100_000,
            created_at: OffsetDateTime::now_utc(),
        }
    }

    fn req(path: &str) -> ProxyRequest {
        ProxyRequest {
            method: "GET".into(),
            path: path.into(),
            query: None,
            headers: vec![
                ("Accept".into(), "application/vnd.github+json".into()),
                ("Authorization".into(), "Bearer evil".into()),
                ("Cookie".into(), "session=evil".into()),
                ("X-Other".into(), "dropped".into()),
            ],
            body: vec![],
        }
    }

    #[test]
    fn plan_filters_headers_and_builds_url() {
        let (url, headers) = ProxyService::plan(&rule(), &req("/repos/a/b")).unwrap();
        assert_eq!(url, "https://api.github.com/repos/a/b");
        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0].0, "Accept");
    }

    #[test]
    fn plan_never_forwards_dpop_even_when_the_rule_allowlists_it() {
        let mut rule = rule();
        rule.allowed_headers.push("dpop".into());
        let mut request = req("/repos/a/b");
        request
            .headers
            .push(("DPoP".into(), "agent-proof-canary".into()));
        let (_, headers) = ProxyService::plan(&rule, &request).unwrap();
        assert_eq!(
            headers,
            vec![("Accept".into(), "application/vnd.github+json".into())]
        );
    }

    #[test]
    fn plan_rejects_disallowed_method() {
        let mut r = req("/repos/a");
        r.method = "DELETE".into();
        assert!(ProxyService::plan(&rule(), &r).is_err());
    }

    #[test]
    fn plan_rejects_path_outside_prefix() {
        assert!(ProxyService::plan(&rule(), &req("/user")).is_err());
    }

    #[test]
    fn plan_rejects_traversal() {
        assert!(ProxyService::plan(&rule(), &req("/repos/../secret")).is_err());
    }

    #[test]
    fn plan_includes_query() {
        let mut r = req("/repos/a/issues");
        r.query = Some("state=open&per_page=5".into());
        let (url, _) = ProxyService::plan(&rule(), &r).unwrap();
        assert_eq!(
            url,
            "https://api.github.com/repos/a/issues?state=open&per_page=5"
        );
    }
}
