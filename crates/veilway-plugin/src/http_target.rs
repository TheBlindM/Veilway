use veilway_domain::DomainError;

/// Canonical, path-only HTTP broker target. This version deliberately accepts
/// unreserved ASCII segments only: encoded separators/dots, query strings and
/// URL parser normalization must not change the signed path permission check.
/// Query support requires a separate typed contract, not an arbitrary URL.
pub fn normalize_plugin_http_target(target: &str) -> Result<String, DomainError> {
    let path = target.strip_prefix('/').unwrap_or(target);
    if target.is_empty()
        || target.len() > 4096
        || !target.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'_' | b'.' | b'~')
        })
        || (target != "/"
            && path
                .split('/')
                .any(|segment| matches!(segment, "" | "." | "..")))
    {
        return Err(DomainError::capability_denied(
            "plugin egress target is not a canonical bounded path",
        ));
    }
    Ok(format!("/{path}"))
}
