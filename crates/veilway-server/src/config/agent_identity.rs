//! Trusted Agent issuer configuration. Files and URLs are operator inputs;
//! errors deliberately omit their values and never include PEM contents.

use std::{fs::OpenOptions, io::Read, path::Path, sync::Arc};

use serde::Deserialize;
use veilway_domain::{DpopCapacityLimits, DpopReplayPolicy, SessionIssuerPolicy};
use veilway_identity::agent::{AgentTokenService, TrustedRsaPublicKey, strict_json_from_slice};
use veilway_transport::agent_auth::AgentAuth;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyRingFile {
    active_kid: String,
    signing_private_key_file: String,
    verification_keys: Vec<PublicKeyFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicKeyFile {
    kid: String,
    public_key_pem_file: String,
}

pub(super) fn load(
    listen_addr: &str,
    session_policy: &SessionIssuerPolicy,
) -> anyhow::Result<AgentAuth> {
    let issuer = required("VEILWAY_AGENT_ISSUER")?;
    validate_url(&issuer, "VEILWAY_AGENT_ISSUER", listen_addr, false)?;
    let public_origin = required("VEILWAY_AGENT_PUBLIC_BASE_URL")?;
    validate_url(
        &public_origin,
        "VEILWAY_AGENT_PUBLIC_BASE_URL",
        listen_addr,
        true,
    )?;
    let keyring_path = required("VEILWAY_AGENT_KEYRING_PATH")?;
    let keyring_error = || {
        anyhow::anyhow!(
            "VEILWAY_AGENT_KEYRING_PATH must identify a valid bounded Agent signing key ring"
        )
    };
    let raw = read_file(Path::new(&keyring_path), 64 * 1024, false).map_err(|_| keyring_error())?;
    let ring: KeyRingFile = strict_json_from_slice(&raw, 64 * 1024).map_err(|_| keyring_error())?;
    if ring.verification_keys.is_empty() || ring.verification_keys.len() > 16 {
        return Err(keyring_error());
    }
    // Require absolute operator-selected paths; never resolve a key relative
    // to a process working directory or any Agent-controlled resource path.
    let private_path = Path::new(&ring.signing_private_key_file);
    if !private_path.is_absolute() {
        return Err(keyring_error());
    }
    let private = read_file(private_path, 16 * 1024, true).map_err(|_| keyring_error())?;
    let mut verification_keys = Vec::with_capacity(ring.verification_keys.len());
    for key in ring.verification_keys {
        let path = Path::new(&key.public_key_pem_file);
        if !path.is_absolute() {
            return Err(keyring_error());
        }
        verification_keys.push(TrustedRsaPublicKey {
            kid: key.kid,
            pem: read_file(path, 8 * 1024, false).map_err(|_| keyring_error())?,
        });
    }
    let tokens = AgentTokenService::from_pem(
        issuer,
        session_policy.audience().to_owned(),
        ring.active_kid,
        &private,
        verification_keys,
    )
    .map_err(|_| keyring_error())?;
    AgentAuth::new(
        Arc::new(tokens),
        public_origin,
        session_policy.max_ttl_minutes(),
        replay_policy()?,
    )
    .map_err(|_| anyhow::anyhow!("invalid Agent identity configuration"))
}

fn required(name: &str) -> anyhow::Result<String> {
    super::optional_env(name)?
        .filter(|value| !value.is_empty())
        .ok_or_else(|| anyhow::anyhow!("{name} is required"))
}

fn validate_url(
    value: &str,
    name: &str,
    listen_addr: &str,
    origin_only: bool,
) -> anyhow::Result<()> {
    let invalid = || {
        anyhow::anyhow!(
            "{name} must be an unambiguous HTTPS URL without userinfo, query or fragment; public base must be an origin; HTTP requires explicit development mode and literal loopback origin and listener"
        )
    };
    veilway_domain::validate_session_audience(value).map_err(|_| invalid())?;
    if value.contains('\\') {
        return Err(invalid());
    }
    let parsed = url::Url::parse(value).map_err(|_| invalid())?;
    let authority = value
        .split_once("://")
        .map(|(_, rest)| rest.split('/').next().unwrap_or_default())
        .ok_or_else(invalid)?;
    if authority.is_empty()
        || authority.contains('@')
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || (origin_only
            && (parsed.path() != "/"
                || value.split_once("://").is_some_and(|(_, rest)| {
                    rest.find('/').is_some_and(|offset| &rest[offset..] != "/")
                })))
    {
        return Err(invalid());
    }
    match parsed.scheme() {
        "https" => Ok(()),
        "http" => {
            let host = if let Some(ipv6) = authority.strip_prefix('[') {
                ipv6.split_once(']').map(|(host, _)| host)
            } else {
                authority.split(':').next()
            };
            let literal_loopback = host
                .and_then(|host| host.parse::<std::net::IpAddr>().ok())
                .is_some_and(|host| host.is_loopback());
            let loopback_listener = listen_addr
                .parse::<std::net::SocketAddr>()
                .is_ok_and(|address| address.ip().is_loopback());
            if super::boolean_env("VEILWAY_DEV_MODE")? && literal_loopback && loopback_listener {
                Ok(())
            } else {
                Err(invalid())
            }
        }
        _ => Err(invalid()),
    }
}

fn read_file(path: &Path, limit: usize, private: bool) -> Result<Vec<u8>, ()> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A malformed operator path may be a FIFO. Do not wait on its peer
        // before checking that the opened descriptor is a regular file.
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path).map_err(|_| ())?;
    let metadata = file.metadata().map_err(|_| ())?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > limit as u64 {
        return Err(());
    }
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        // Check the opened file, including an explicitly configured secret
        // mount target, rather than a racy pre-open pathname inspection.
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(());
        }
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    if bytes.is_empty() || bytes.len() > limit {
        return Err(());
    }
    Ok(bytes)
}

fn replay_policy() -> anyhow::Result<DpopReplayPolicy> {
    let defaults = DpopCapacityLimits::default();
    let parse = |name, fallback| -> anyhow::Result<u32> {
        super::optional_env(name)?
            .map(|value| {
                if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                    anyhow::bail!("{name} must be a positive integer");
                }
                value
                    .parse()
                    .map_err(|_| anyhow::anyhow!("{name} must be a positive integer"))
            })
            .transpose()
            .map(|value| value.unwrap_or(fallback))
    };
    DpopReplayPolicy::new(DpopCapacityLimits {
        global_proofs: parse("VEILWAY_AGENT_DPOP_MAX_PROOFS", defaults.global_proofs)?,
        workspace_proofs: parse(
            "VEILWAY_AGENT_DPOP_MAX_WORKSPACE_PROOFS",
            defaults.workspace_proofs,
        )?,
        jkt_proofs: parse("VEILWAY_AGENT_DPOP_MAX_JKT_PROOFS", defaults.jkt_proofs)?,
        global_nonces: parse("VEILWAY_AGENT_DPOP_MAX_NONCES", defaults.global_nonces)?,
        workspace_nonces: parse(
            "VEILWAY_AGENT_DPOP_MAX_WORKSPACE_NONCES",
            defaults.workspace_nonces,
        )?,
        jkt_nonces: parse("VEILWAY_AGENT_DPOP_MAX_JKT_NONCES", defaults.jkt_nonces)?,
    })
    .map_err(|_| {
        anyhow::anyhow!("Agent DPoP capacities must be positive with jkt <= workspace <= global")
    })
}
