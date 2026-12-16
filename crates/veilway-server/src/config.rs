//! Server configuration from environment variables.
//!
//! All values come from the process environment; secrets are never accepted
//! via CLI flags or agent-readable files.

mod agent_identity;

#[derive(Clone)]
pub struct ServerConfig {
    /// Validated explicit local development mode, including supported boolean aliases.
    pub dev_mode: bool,
    /// Bind address, e.g. `127.0.0.1:8080`. Env: `VEILWAY_LISTEN_ADDR`.
    pub listen_addr: String,
    /// SQLite database URL. Env: `VEILWAY_DATABASE_URL`.
    /// Default: `sqlite://veilway.db`; `sqlite::memory:` for tests.
    pub database_url: String,
    /// Explicit bootstrap or OIDC control-plane authentication. Configuration
    /// validates locally; identity-provider discovery happens only on login.
    pub admin_auth: veilway_transport::admin_auth::AdminAuth,
    /// Fixed Agent resource audience and maximum session lifetime. Never
    /// derived from request headers or the address clients happen to use.
    pub agent_auth: veilway_transport::agent_auth::AgentAuth,
}

impl ServerConfig {
    pub fn from_env() -> anyhow::Result<Self> {
        let listen_addr =
            std::env::var("VEILWAY_LISTEN_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
        let admin_auth = admin_auth(&listen_addr)?;
        let agent_session_policy = agent_session_policy(&listen_addr)?;
        let agent_auth = agent_identity::load(&listen_addr, &agent_session_policy)?;
        Ok(Self {
            dev_mode: boolean_env("VEILWAY_DEV_MODE")?,
            listen_addr,
            database_url: std::env::var("VEILWAY_DATABASE_URL")
                .unwrap_or_else(|_| "sqlite://veilway.db".to_string()),
            admin_auth,
            agent_auth,
        })
    }
}

fn agent_session_policy(listen_addr: &str) -> anyhow::Result<veilway_domain::SessionIssuerPolicy> {
    const AUDIENCE: &str = "VEILWAY_AGENT_AUDIENCE";
    const TTL: &str = "VEILWAY_AGENT_SESSION_MAX_TTL_MINUTES";
    let audience =
        optional_env(AUDIENCE)?.ok_or_else(|| anyhow::anyhow!("{AUDIENCE} is required"))?;
    let invalid = || {
        anyhow::anyhow!(
            "{AUDIENCE} must be an HTTPS URL without userinfo, query or fragment, at most 2048 visible ASCII bytes; HTTP requires explicit development mode and literal loopback audience and listener"
        )
    };
    veilway_domain::validate_session_audience(&audience).map_err(|_| invalid())?;
    // URL parsers normalize backslashes and shorthand IPv4 addresses. Reject
    // ambiguous spelling before parsing and preserve the original audience.
    if audience.contains('\\') {
        return Err(invalid());
    }
    let parsed = url::Url::parse(&audience).map_err(|_| invalid())?;
    let authority = audience
        .split_once("://")
        .map(|(_, rest)| rest.split('/').next().unwrap_or_default())
        .ok_or_else(invalid)?;
    if authority.is_empty()
        || parsed.host_str().is_none()
        || authority.contains('@')
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(invalid());
    }
    match parsed.scheme() {
        "https" => {}
        "http" => {
            let host = if let Some(ipv6) = authority.strip_prefix('[') {
                ipv6.split_once(']').map(|(host, _)| host)
            } else {
                authority.split(':').next()
            };
            let literal_loopback = host
                .and_then(|host| host.parse::<std::net::IpAddr>().ok())
                .is_some_and(|host| host.is_loopback());
            if !literal_loopback || !development_http_listener(listen_addr)? {
                return Err(invalid());
            }
        }
        _ => return Err(invalid()),
    }
    let ttl_error = || anyhow::anyhow!("{TTL} must be an integer in 1..=60");
    let max_ttl_minutes = optional_env(TTL)?
        .map(|value| {
            if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(ttl_error());
            }
            value.parse::<u32>().map_err(|_| ttl_error())
        })
        .transpose()?
        .unwrap_or(30);
    veilway_domain::SessionIssuerPolicy::new(audience, max_ttl_minutes).map_err(|_| ttl_error())
}

// Configuration may include database passwords and registry/admin bearer
// tokens. Debug output must never accidentally disclose any of these fields.
impl std::fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerConfig").finish_non_exhaustive()
    }
}

fn optional_env(name: &str) -> anyhow::Result<Option<String>> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(_) => anyhow::bail!("{name} must be valid UTF-8"),
    }
}

fn boolean_env(name: &str) -> anyhow::Result<bool> {
    match optional_env(name)? {
        None => Ok(false),
        Some(value) => match value.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Ok(true),
            "false" | "0" | "no" => Ok(false),
            _ => anyhow::bail!("{name} must be true or false (1/0, yes/no also accepted)"),
        },
    }
}

fn development_http_listener(listen_addr: &str) -> anyhow::Result<bool> {
    if !boolean_env("VEILWAY_DEV_MODE")? {
        return Ok(false);
    }
    let Ok(address) = listen_addr.parse::<std::net::SocketAddr>() else {
        return Ok(false);
    };
    // A bridge-networked container needs a wildcard listener internally.
    // The local Docker launcher publishes it on the host loopback interface.
    Ok(address.ip().is_loopback()
        || address.ip().is_unspecified() && boolean_env("VEILWAY_CONTAINER_LOOPBACK")?)
}

fn admin_auth(listen_addr: &str) -> anyhow::Result<veilway_transport::admin_auth::AdminAuth> {
    use veilway_transport::admin_auth::{AdminAuth, OidcAdminSettings};
    let dev_mode = boolean_env("VEILWAY_DEV_MODE")?;
    if dev_mode && !development_http_listener(listen_addr)? {
        anyhow::bail!("VEILWAY_DEV_MODE requires a loopback listen address");
    }
    let oidc_fields: Vec<_> = std::env::vars_os()
        .filter_map(|(name, _)| {
            name.to_str()
                .filter(|name| name.starts_with("VEILWAY_OIDC_"))
                .map(str::to_owned)
        })
        .collect();
    let mode = optional_env("VEILWAY_ADMIN_AUTH_MODE")?.unwrap_or_else(|| "local".into());
    match mode.as_str() {
        "local" => {
            if !oidc_fields.is_empty() {
                anyhow::bail!("OIDC configuration requires oidc mode");
            }
            let origin = optional_env("VEILWAY_PUBLIC_ORIGIN")?
                .or(optional_env("VEILWAY_AGENT_PUBLIC_BASE_URL")?)
                .unwrap_or_else(|| format!("http://{listen_addr}"));
            return AdminAuth::local(&origin, dev_mode).map_err(|_| {
                anyhow::anyhow!(
                    "Local accounts require a valid HTTPS public origin, or development loopback"
                )
            });
        }
        "bootstrap" => {
            if !oidc_fields.is_empty() || std::env::var_os("VEILWAY_PUBLIC_ORIGIN").is_some() {
                anyhow::bail!(
                    "OIDC configuration requires VEILWAY_ADMIN_AUTH_MODE=oidc and cannot be mixed with bootstrap"
                );
            }
            return Ok(AdminAuth::bootstrap(admin_token(dev_mode)?));
        }
        "oidc" => {
            if std::env::var_os("VEILWAY_ADMIN_TOKEN").is_some() {
                anyhow::bail!("OIDC authentication cannot be combined with VEILWAY_ADMIN_TOKEN");
            }
        }
        _ => anyhow::bail!("VEILWAY_ADMIN_AUTH_MODE must be local, bootstrap or oidc"),
    }
    const ALLOWED_FIELDS: &[&str] = &[
        "VEILWAY_OIDC_ISSUER",
        "VEILWAY_OIDC_CLIENT_ID",
        "VEILWAY_OIDC_CLIENT_SECRET",
        "VEILWAY_OIDC_ADMIN_SUBJECTS_JSON",
        "VEILWAY_OIDC_SESSION_TTL_SECONDS",
        "VEILWAY_OIDC_ALLOW_INSECURE_LOOPBACK",
    ];
    if oidc_fields
        .iter()
        .any(|name| !ALLOWED_FIELDS.contains(&name.as_str()))
    {
        anyhow::bail!("unsupported OIDC configuration variable");
    }
    let required = |name: &str| {
        optional_env(name)?
            .filter(|value| !value.is_empty())
            .ok_or_else(|| anyhow::anyhow!("{name} is required in OIDC mode"))
    };
    let allow_insecure_loopback = boolean_env("VEILWAY_OIDC_ALLOW_INSECURE_LOOPBACK")?;
    if allow_insecure_loopback && !dev_mode {
        anyhow::bail!("VEILWAY_OIDC_ALLOW_INSECURE_LOOPBACK requires explicit VEILWAY_DEV_MODE");
    }
    let public_origin = required("VEILWAY_PUBLIC_ORIGIN")?;
    let subjects_json = required("VEILWAY_OIDC_ADMIN_SUBJECTS_JSON")?;
    if subjects_json.len() > 256 * 1024 {
        anyhow::bail!("VEILWAY_OIDC_ADMIN_SUBJECTS_JSON exceeds its supported size");
    }
    let allowed_subjects: Vec<String> = serde_json::from_str(&subjects_json).map_err(|_| {
        anyhow::anyhow!("VEILWAY_OIDC_ADMIN_SUBJECTS_JSON must be a JSON array of subjects")
    })?;
    let session_ttl_seconds = optional_env("VEILWAY_OIDC_SESSION_TTL_SECONDS")?
        .map(|value| {
            value.parse::<u64>().map_err(|_| {
                anyhow::anyhow!(
                    "VEILWAY_OIDC_SESSION_TTL_SECONDS must be an integer in 300..=28800"
                )
            })
        })
        .transpose()?
        .unwrap_or(3600);
    let provider = veilway_identity::OidcProvider::new(veilway_identity::OidcConfig {
        issuer: required("VEILWAY_OIDC_ISSUER")?,
        client_id: required("VEILWAY_OIDC_CLIENT_ID")?,
        client_secret: optional_env("VEILWAY_OIDC_CLIENT_SECRET")?,
        redirect_uri: format!("{public_origin}/api/v1/auth/callback"),
        allow_insecure_loopback,
    })
    .map_err(|_| anyhow::anyhow!("invalid OIDC provider configuration"))?;
    AdminAuth::oidc(
        provider,
        OidcAdminSettings {
            public_origin,
            allowed_subjects,
            session_ttl_seconds,
            allow_insecure_loopback,
        },
    )
    .map_err(|_| anyhow::anyhow!("invalid OIDC administrator settings"))
}

fn admin_token(dev_mode: bool) -> anyhow::Result<String> {
    const DEV_TOKEN: &str = "dev-admin-token-do-not-use-in-prod";
    let token = match std::env::var("VEILWAY_ADMIN_TOKEN") {
        Ok(token) => token,
        Err(std::env::VarError::NotPresent) if dev_mode => {
            tracing::warn!(
                "explicit development mode uses a development admin credential; keep the service on a trusted local machine"
            );
            DEV_TOKEN.to_string()
        }
        Err(_) => anyhow::bail!("VEILWAY_ADMIN_TOKEN is required and must be valid UTF-8"),
    };
    if token.is_empty()
        || token.len() > 4096
        || !token.bytes().all(|byte| byte.is_ascii_graphic())
        || (!dev_mode && (token.len() < 32 || token == DEV_TOKEN))
    {
        anyhow::bail!(
            "VEILWAY_ADMIN_TOKEN must be 32–4096 visible ASCII bytes in production; the development credential is forbidden"
        );
    }
    Ok(token)
}
