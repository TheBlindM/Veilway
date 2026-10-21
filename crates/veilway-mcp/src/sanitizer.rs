//! Secret scrubbing for result projection (docs/05-mcp-design.md §6.2).
//!
//! The projector is the *only* module allowed to turn internal results into
//! MCP content; it applies schema validation, field allowlisting and this
//! scrubber before anything reaches the agent, logs or audit.

use once_cell::sync::Lazy;
use regex::Regex;
use serde_json::Value;

/// Patterns matched case-insensitively against string values.
static SECRET_PATTERNS: Lazy<Vec<Regex>> = Lazy::new(|| {
    [
        r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)",
        r"sk-[A-Za-z0-9_\-]{8,}",        // generic api key shape
        r"(?i)api[_-]?key\s*[:=]\s*\S+", // api_key=..., apiKey: ...
        r"(?i)secret\s*[:=]\s*\S+",
        r"(?i)password\s*[:=]\s*\S+",
        r"(?i)token\s*[:=]\s*\S+",
        r"(?i)bearer\s+[A-Za-z0-9_\-\.]{8,}",
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    ]
    .iter()
    .map(|p| Regex::new(p).expect("secret pattern compiles"))
    .collect()
});

/// Recursively scrub a JSON value, replacing any string segment matching a
/// secret pattern with `[REDACTED]`.
pub fn scrub_value(value: &mut Value) {
    match value {
        Value::String(s) => {
            for re in SECRET_PATTERNS.iter() {
                if re.is_match(s) {
                    *s = re.replace_all(s, "[REDACTED]").into_owned();
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                scrub_value(item);
            }
        }
        Value::Object(map) => {
            for v in map.values_mut() {
                scrub_value(v);
            }
        }
        _ => {}
    }
}

/// True if the string contains anything that looks like a secret; used by
/// tests to assert the projection pipeline is leak-free.
pub fn looks_like_secret(s: &str) -> bool {
    SECRET_PATTERNS.iter().any(|re| re.is_match(s))
}

/// Scrub a plain string (used by the HTTP proxy path where the body is not
/// necessarily JSON).
pub fn scrub_str(mut s: String) -> String {
    for re in SECRET_PATTERNS.iter() {
        if re.is_match(&s) {
            s = re.replace_all(&s, "[REDACTED]").into_owned();
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_api_keys_and_passwords() {
        let mut v = serde_json::json!({
            "note": "api_key=sk-should-never-leak-12345",
            "nested": ["password=hunter2", {"token": "token: abc12345"}],
            "clean": "hello world",
        });
        scrub_value(&mut v);
        let s = serde_json::to_string(&v).unwrap();
        assert!(!s.contains("sk-should-never-leak"));
        assert!(!s.contains("hunter2"));
        assert!(!s.contains("abc12345"));
        assert!(s.contains("hello world"));
        assert!(s.contains("[REDACTED]"));
    }

    #[test]
    fn detects_private_key_blocks() {
        assert!(looks_like_secret("-----BEGIN PRIVATE KEY-----"));
        assert!(!looks_like_secret("ordinary sentence"));
    }
}
