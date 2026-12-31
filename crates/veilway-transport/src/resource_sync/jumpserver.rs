//! Built-in JumpServer v4.10+ `ResourceSyncProvider` implementation (`ADR-0033`).
//!
//! Supports:
//! - `access_key` HMAC-SHA256 HTTP Signature authentication (with Vault/OpenBao `secret://` resolution)
//! - `bearer_token` authentication
//! - `web_password` ephemeral login with MFA (`otp_code`, `use_bound_totp`, or `409 upstream_mfa_required`)
//! - Multi-organization discovery & selection (`409 organization_selection_required`)
//! - Paginated nodes (`<= 50,000`) & SSH assets/accounts (`<= 10,000`) mapped to flat `ssh-tunnel` candidates.

use std::collections::{BTreeSet, HashMap, HashSet};

use async_trait::async_trait;
use axum::{
    body::Bytes,
    http::{HeaderValue, Method, Request, StatusCode, header},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::{StreamExt, stream};
use hmac::{Hmac, Mac};
use http_body_util::Full;
use serde::Serialize;
use serde_json::Value;
use sha2::Sha256;
use time::{OffsetDateTime, UtcOffset, macros::format_description};
use veilway_domain::{
    APPLICATION_GROUP_MAX_DEPTH, APPLICATION_GROUP_NAME_MAX, CredentialData, CredentialId,
    DomainError, ErrorCode, validate_ssh_user,
};
use veilway_persistence::resource_sync::SourceFolder;
use zeroize::Zeroizing;

use super::{
    ResourceSyncAuthInput,
    http_client::PinnedSyncHttpClient,
    provider::{
        ProviderContext, ProviderDirectory, ProviderSnapshot, ResourceSyncError,
        ResourceSyncOrganization, ResourceSyncProvider, SyncedResourceCandidate,
    },
};

pub const JUMPSERVER_DEFAULT_ORG_ID: &str = "00000000-0000-0000-0000-000000000002";
pub const JUMPSERVER_DEFAULT_ORG_NAME: &str = "Default";
const ROOT_ORG_ID: &str = "00000000-0000-0000-0000-000000000000";
const SYSTEM_ORG_ID: &str = "00000000-0000-0000-0000-000000000004";

const PAGE_SIZE: usize = 100;
const MAX_NODES: usize = 50_000;
const MAX_CANDIDATES: usize = 10_000;
const PARALLEL_ASSET_DETAILS: usize = 5;

pub struct JumpServerProvider;

enum ResolvedJmsAuth {
    Bearer(Zeroizing<String>),
    AccessKey {
        id: Zeroizing<String>,
        secret: Zeroizing<String>,
    },
}

impl ResolvedJmsAuth {
    fn apply<B>(
        &self,
        request: &mut Request<B>,
        now: OffsetDateTime,
    ) -> Result<(), ResourceSyncError> {
        let header_val = Zeroizing::new(match self {
            Self::Bearer(token) => format!("Bearer {}", token.as_str()),
            Self::AccessKey { id, secret } => {
                sign_jumpserver_request(request, now, id.as_str(), secret.as_str())?
            }
        });
        let mut auth = HeaderValue::from_str(&header_val).map_err(|_| {
            ResourceSyncError::Validation(DomainError::validation("Invalid authorization header"))
        })?;
        auth.set_sensitive(true);
        request.headers_mut().insert(header::AUTHORIZATION, auth);
        Ok(())
    }
}

/// Sign an HTTP request using JumpServer v4.10.16's `httpsig` HMAC-SHA256 format.
pub fn sign_jumpserver_request<B>(
    request: &mut Request<B>,
    now: OffsetDateTime,
    access_key_id: &str,
    secret_access_key: &str,
) -> Result<String, ResourceSyncError> {
    let key_id = access_key_id.trim();
    let secret = secret_access_key.trim();
    if key_id.is_empty()
        || key_id.len() > 256
        || key_id.contains('"')
        || key_id.chars().any(char::is_control)
        || secret.is_empty()
        || secret.len() > 4096
        || secret.chars().any(char::is_control)
    {
        return Err(ResourceSyncError::Validation(DomainError::validation(
            "Invalid JumpServer access_key material",
        )));
    }

    let method_lower = request.method().as_str().to_ascii_lowercase();
    let target = request
        .uri()
        .path_and_query()
        .ok_or_else(|| ResourceSyncError::protocol_error("Missing request path"))?;
    let accept = request
        .headers()
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ResourceSyncError::protocol_error("Missing Accept header"))?;
    let date = now
        .to_offset(UtcOffset::UTC)
        .format(format_description!(
            "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
        ))
        .map_err(|_| ResourceSyncError::protocol_error("Could not format GMT Date header"))?;

    let mut message =
        format!("(request-target): {method_lower} {target}\naccept: {accept}\ndate: {date}");
    let signed_headers = if let Some(org) = request.headers().get("x-jms-org") {
        let org_str = org
            .to_str()
            .map_err(|_| ResourceSyncError::protocol_error("Invalid X-JMS-ORG header"))?;
        message.push_str("\nx-jms-org: ");
        message.push_str(org_str);
        "(request-target) accept date x-jms-org"
    } else {
        "(request-target) accept date"
    };

    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes())
        .map_err(|_| ResourceSyncError::protocol_error("HMAC initialization failed"))?;
    mac.update(message.as_bytes());
    let signature = STANDARD.encode(mac.finalize().into_bytes());

    let date_header = HeaderValue::from_str(&date)
        .map_err(|_| ResourceSyncError::protocol_error("Invalid Date header"))?;
    request.headers_mut().insert(header::DATE, date_header);

    Ok(format!(
        r#"Signature keyId="{key_id}",algorithm="hmac-sha256",headers="{signed_headers}",signature="{signature}""#
    ))
}

#[derive(Serialize)]
struct WebLoginPayload<'a> {
    username: &'a str,
    password: &'a str,
}

#[derive(Serialize)]
struct MfaChallengePayload<'a> {
    r#type: &'a str,
    code: &'a str,
}

fn sanitize_display(text: &str, max_chars: usize) -> String {
    let mut chars = text.trim().chars().map(|c| {
        if c.is_control()
            || matches!(
                c,
                '\u{061c}'
                    | '\u{200e}'
                    | '\u{200f}'
                    | '\u{202a}'..='\u{202e}'
                    | '\u{2066}'..='\u{2069}'
            )
        {
            ' '
        } else {
            c
        }
    });
    let mut out: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() && !out.is_empty() {
        out.pop();
        out.push('…');
    }
    out.trim().to_owned()
}

/// Normalize, sanitize (`/` -> `·`), prepend optional `root_group_name`, and cap
/// folder segments at 8 levels by joining overflow segments into level 8 with ` - `.
pub fn normalize_folder_segments(
    raw_segments: &[String],
    root_group_name: Option<&str>,
) -> Vec<String> {
    let mut segments: Vec<String> = Vec::with_capacity(raw_segments.len() + 1);
    if let Some(root) = root_group_name.map(str::trim).filter(|s| !s.is_empty()) {
        let clean_root = sanitize_display(&root.replace('/', "·"), APPLICATION_GROUP_NAME_MAX);
        if !clean_root.is_empty() {
            segments.push(clean_root);
        }
    }
    for seg in raw_segments {
        let clean = sanitize_display(&seg.replace('/', "·"), APPLICATION_GROUP_NAME_MAX);
        if !clean.is_empty() {
            segments.push(clean);
        }
    }
    let max_depth = APPLICATION_GROUP_MAX_DEPTH as usize;
    if segments.len() > max_depth {
        let overflow = segments.split_off(max_depth - 1).join(" - ");
        let capped_leaf = sanitize_display(&overflow, APPLICATION_GROUP_NAME_MAX);
        if !capped_leaf.is_empty() {
            segments.push(capped_leaf);
        }
    }
    segments
}

fn parse_cred_id(raw: &str) -> Result<CredentialId, ResourceSyncError> {
    raw.trim()
        .strip_prefix("cred_")
        .unwrap_or(raw.trim())
        .parse::<CredentialId>()
        .map_err(|_| {
            ResourceSyncError::Validation(DomainError::validation("Invalid credential identifier"))
        })
}

async fn resolve_auth(
    ctx: &ProviderContext<'_>,
    client: &PinnedSyncHttpClient,
) -> Result<ResolvedJmsAuth, ResourceSyncError> {
    match ctx.auth {
        ResourceSyncAuthInput::AccessKey { credential_id } => {
            let target_id = match credential_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw) => parse_cred_id(raw)?,
                None => ctx.source.access_key_credential_id.ok_or_else(|| {
                    ResourceSyncError::Validation(DomainError::validation(
                        "No access_key credential is bound to this sync source",
                    ))
                })?,
            };
            let raw_data = ctx
                .state
                .store
                .resolve_credential_by_id(ctx.workspace_id, &target_id.to_string())
                .await
                .map_err(|e| {
                    if e.code == ErrorCode::CredentialDisabled {
                        ResourceSyncError::credential_disabled()
                    } else {
                        ResourceSyncError::from_domain(e)
                    }
                })?
                .ok_or_else(|| {
                    ResourceSyncError::Validation(DomainError::not_found(
                        "access_key credential not found in this workspace",
                    ))
                })?;

            let registry = ctx
                .state
                .secret_backends()
                .map_err(ResourceSyncError::from_domain)?;
            let resolved = registry
                .resolve_credential_fields(raw_data)
                .await
                .map_err(ResourceSyncError::from_domain)?;

            let CredentialData::AccessKey {
                access_key_id,
                secret_access_key,
                ..
            } = resolved
            else {
                return Err(ResourceSyncError::Validation(DomainError::validation(
                    "Selected credential is not an access_key credential",
                )));
            };
            Ok(ResolvedJmsAuth::AccessKey {
                id: Zeroizing::new(access_key_id.trim().to_owned()),
                secret: Zeroizing::new(secret_access_key.trim().to_owned()),
            })
        }
        ResourceSyncAuthInput::BearerToken { token } => {
            let trimmed = token.trim();
            let raw = trimmed
                .split_once(char::is_whitespace)
                .filter(|(prefix, _)| prefix.eq_ignore_ascii_case("Bearer"))
                .map_or(trimmed, |(_, rest)| rest.trim_start());
            if raw.is_empty() || raw.len() > 4096 || !raw.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(ResourceSyncError::Validation(DomainError::validation(
                    "Bearer token must be non-empty graphic ASCII",
                )));
            }
            Ok(ResolvedJmsAuth::Bearer(Zeroizing::new(raw.to_owned())))
        }
        ResourceSyncAuthInput::Continuation { token } => {
            let cont_id = token.trim().parse::<uuid::Uuid>().map_err(|_| {
                ResourceSyncError::auth_failed("Sync continuation expired; authenticate again")
            })?;
            let actor = ctx.actor.as_ref().ok_or_else(|| {
                ResourceSyncError::auth_failed("Sync continuation requires an interactive session")
            })?;
            let bearer = ctx
                .state
                .ssh_challenges
                .take_sync_continuation(cont_id, ctx.workspace_id, ctx.source.id, actor)
                .ok_or_else(|| {
                    ResourceSyncError::auth_failed("Sync continuation expired; authenticate again")
                })?;
            Ok(ResolvedJmsAuth::Bearer(bearer))
        }
        ResourceSyncAuthInput::WebPassword {
            username,
            password,
            otp_code,
            use_bound_totp,
        } => {
            let user = username.trim();
            if user.is_empty() || user.len() > 128 || password.is_empty() || password.len() > 4096 {
                return Err(ResourceSyncError::Validation(DomainError::validation(
                    "Username and password must be non-empty and within length bounds",
                )));
            }
            let login_body = serde_json::to_vec(&WebLoginPayload {
                username: user,
                password,
            })
            .map_err(|_| ResourceSyncError::protocol_error("Could not encode login payload"))?;

            let mut session_cookie: Option<Zeroizing<String>> = None;
            let initial = post_auth_endpoint(
                client,
                "/api/v1/authentication/tokens/",
                login_body,
                &mut session_cookie,
            )
            .await?;

            if let Some(tok) = extract_bearer_token(&initial) {
                return Ok(ResolvedJmsAuth::Bearer(tok));
            }
            if is_login_confirm_wait(&initial) {
                return await_login_approval(client, &mut session_cookie).await;
            }

            if is_mfa_required(&initial) {
                let mfa_types = extract_mfa_choices(&initial);
                let resolved_otp: Option<Zeroizing<String>> = if let Some(code) =
                    otp_code.as_deref().map(str::trim).filter(|s| !s.is_empty())
                {
                    Some(Zeroizing::new(code.to_owned()))
                } else if *use_bound_totp {
                    let totp_id = ctx.source.totp_credential_id.ok_or_else(|| {
                        ResourceSyncError::Validation(DomainError::validation(
                            "use_bound_totp requires a TOTP credential bound to this sync source",
                        ))
                    })?;
                    if !mfa_types.is_empty()
                        && !mfa_types.iter().any(|t| t.eq_ignore_ascii_case("otp"))
                    {
                        return Err(ResourceSyncError::UpstreamMfaRequired { mfa_types });
                    }
                    let totp_data = ctx
                        .state
                        .store
                        .resolve_credential_by_id(ctx.workspace_id, &totp_id.to_string())
                        .await
                        .map_err(|e| {
                            if e.code == ErrorCode::CredentialDisabled {
                                ResourceSyncError::credential_disabled()
                            } else {
                                ResourceSyncError::from_domain(e)
                            }
                        })?
                        .ok_or_else(|| {
                            ResourceSyncError::Validation(DomainError::not_found(
                                "Bound TOTP credential not found",
                            ))
                        })?;
                    let now_unix = OffsetDateTime::now_utc().unix_timestamp();
                    let (computed, _) = crate::credential_totp::compute_at(&totp_data, now_unix)
                        .map_err(ResourceSyncError::from_domain)?;
                    Some(Zeroizing::new(computed.code))
                } else {
                    None
                };

                let Some(code) = resolved_otp else {
                    return Err(ResourceSyncError::UpstreamMfaRequired { mfa_types });
                };

                let mfa_method = if mfa_types.iter().any(|m| m == "otp") || mfa_types.is_empty() {
                    "otp"
                } else {
                    mfa_types[0].as_str()
                };
                let challenge_body = serde_json::to_vec(&MfaChallengePayload {
                    r#type: mfa_method,
                    code: code.as_str(),
                })
                .map_err(|_| ResourceSyncError::protocol_error("Could not encode MFA payload"))?;

                let challenge_res = post_auth_endpoint(
                    client,
                    "/api/v1/authentication/mfa/challenge/",
                    challenge_body,
                    &mut session_cookie,
                )
                .await?;

                if let Some(tok) = extract_bearer_token(&challenge_res) {
                    return Ok(ResolvedJmsAuth::Bearer(tok));
                }
                if is_login_confirm_wait(&challenge_res) {
                    return await_login_approval(client, &mut session_cookie).await;
                }
                if challenge_res.get("error").is_some() {
                    return Err(ResourceSyncError::auth_failed(
                        "JumpServer MFA verification failed",
                    ));
                }

                let final_res = post_auth_endpoint(
                    client,
                    "/api/v1/authentication/tokens/",
                    b"{}".to_vec(),
                    &mut session_cookie,
                )
                .await?;
                if let Some(tok) = extract_bearer_token(&final_res) {
                    return Ok(ResolvedJmsAuth::Bearer(tok));
                }
                if is_login_confirm_wait(&final_res) {
                    return await_login_approval(client, &mut session_cookie).await;
                }
                return Err(ResourceSyncError::auth_failed(
                    "JumpServer did not issue a session token after MFA verification",
                ));
            }

            Err(ResourceSyncError::auth_failed(
                "JumpServer web authentication failed",
            ))
        }
    }
}

fn extract_bearer_token(val: &Value) -> Option<Zeroizing<String>> {
    let tok = val.get("token").and_then(Value::as_str)?.trim();
    if tok.is_empty() || tok.len() > 4096 || !tok.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    Some(Zeroizing::new(tok.to_owned()))
}

fn is_mfa_required(val: &Value) -> bool {
    val.get("error").and_then(Value::as_str) == Some("mfa_required")
        || val.get("mfa_required").and_then(Value::as_bool) == Some(true)
}

fn is_login_confirm_wait(val: &Value) -> bool {
    val.get("error").and_then(Value::as_str) == Some("login_confirm_wait")
}

async fn await_login_approval(
    client: &PinnedSyncHttpClient,
    cookie: &mut Option<Zeroizing<String>>,
) -> Result<ResolvedJmsAuth, ResourceSyncError> {
    if cookie.is_none() {
        return Err(ResourceSyncError::protocol_error(
            "JumpServer login approval requested without a session cookie",
        ));
    }
    for _ in 0..40 {
        let mut builder = client.request_builder(
            Method::GET,
            "/api/v1/authentication/login-confirm-ticket/status/",
        )?;
        if let Some(c) = cookie {
            let mut hdr = HeaderValue::from_str(c.as_str())
                .map_err(|_| ResourceSyncError::protocol_error("Invalid session cookie"))?;
            hdr.set_sensitive(true);
            builder = builder.header(header::COOKIE, hdr);
        }
        let req = builder.body(Full::new(Bytes::new())).map_err(|_| {
            ResourceSyncError::protocol_error("Could not build approval poll request")
        })?;
        let resp = client.send(req).await?;
        let parsed = PinnedSyncHttpClient::parse_json(&resp.body)?;
        if is_login_confirm_wait(&parsed) {
            tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
            continue;
        }
        if parsed.get("error").is_some() || parsed.get("msg").and_then(Value::as_str) != Some("ok")
        {
            return Err(ResourceSyncError::auth_failed(
                "JumpServer login approval was rejected or expired",
            ));
        }
        let issued = post_auth_endpoint(
            client,
            "/api/v1/authentication/tokens/",
            b"{}".to_vec(),
            cookie,
        )
        .await?;
        if let Some(tok) = extract_bearer_token(&issued) {
            return Ok(ResolvedJmsAuth::Bearer(tok));
        }
        return Err(ResourceSyncError::auth_failed(
            "JumpServer did not issue a session token after login approval",
        ));
    }
    Err(ResourceSyncError::auth_failed(
        "Timed out waiting for JumpServer login approval",
    ))
}

fn extract_mfa_choices(val: &Value) -> Vec<String> {
    if let Some(arr) = val
        .get("data")
        .and_then(|d| d.get("choices"))
        .and_then(Value::as_array)
        .or_else(|| val.get("mfa_types").and_then(Value::as_array))
        .or_else(|| val.get("choices").and_then(Value::as_array))
    {
        let out: Vec<String> = arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        if !out.is_empty() {
            return out;
        }
    }
    vec!["otp".to_string()]
}

async fn post_auth_endpoint(
    client: &PinnedSyncHttpClient,
    path: &str,
    body: Vec<u8>,
    cookie: &mut Option<Zeroizing<String>>,
) -> Result<Value, ResourceSyncError> {
    let mut builder = client
        .request_builder(Method::POST, path)?
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(existing_cookie) = cookie {
        let mut hdr = HeaderValue::from_str(existing_cookie.as_str())
            .map_err(|_| ResourceSyncError::protocol_error("Invalid session cookie"))?;
        hdr.set_sensitive(true);
        builder = builder.header(header::COOKIE, hdr);
    }
    let req = builder
        .body(Full::new(Bytes::from(body)))
        .map_err(|_| ResourceSyncError::protocol_error("Could not build auth request"))?;
    let resp = client.send(req).await?;

    for set_cookie in resp.headers.get_all(header::SET_COOKIE) {
        if let Ok(raw) = set_cookie.to_str()
            && let Some(pair) = raw.split(';').next()
            && let Some((name, val)) = pair.split_once('=')
            && !name.trim().is_empty()
            && !val.trim().is_empty()
            && pair.len() <= 4096
            && (name.trim().ends_with("sessionid") || cookie.is_none())
        {
            *cookie = Some(Zeroizing::new(pair.trim().to_owned()));
        }
    }

    match resp.status {
        StatusCode::OK | StatusCode::CREATED => PinnedSyncHttpClient::parse_json(&resp.body),
        StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED => {
            if let Ok(parsed) = PinnedSyncHttpClient::parse_json(&resp.body)
                && (is_mfa_required(&parsed) || is_login_confirm_wait(&parsed))
            {
                return Ok(parsed);
            }
            Err(ResourceSyncError::auth_failed(
                "JumpServer authentication failed",
            ))
        }
        StatusCode::FORBIDDEN => Err(ResourceSyncError::auth_failed(
            "JumpServer denied authentication request",
        )),
        _ => Err(ResourceSyncError::upstream_unreachable(format!(
            "JumpServer authentication endpoint returned HTTP {}",
            resp.status.as_u16()
        ))),
    }
}

async fn get_json_optional(
    client: &PinnedSyncHttpClient,
    auth: &ResolvedJmsAuth,
    path_and_query: &str,
    org_id: Option<&str>,
) -> Result<Option<Value>, ResourceSyncError> {
    let mut builder = client.request_builder(Method::GET, path_and_query)?;
    if let Some(org) = org_id {
        let hdr = HeaderValue::from_str(org)
            .map_err(|_| ResourceSyncError::protocol_error("Invalid organization header"))?;
        builder = builder.header("X-JMS-ORG", hdr);
    }
    let mut req = builder
        .body(Full::default())
        .map_err(|_| ResourceSyncError::protocol_error("Could not build GET request"))?;
    auth.apply(&mut req, OffsetDateTime::now_utc())?;

    let resp = client.send(req).await?;
    match resp.status {
        StatusCode::OK => PinnedSyncHttpClient::parse_json(&resp.body).map(Some),
        StatusCode::NOT_FOUND => Ok(None),
        StatusCode::UNAUTHORIZED => Err(ResourceSyncError::auth_failed(
            "JumpServer rejected API credentials (401 Unauthorized)",
        )),
        StatusCode::FORBIDDEN => {
            if org_id.is_some() {
                Err(ResourceSyncError::org_forbidden(
                    "JumpServer denied access to the selected organization (403 Forbidden)",
                ))
            } else {
                Err(ResourceSyncError::auth_failed(
                    "JumpServer denied API access (403 Forbidden)",
                ))
            }
        }
        _ => Err(ResourceSyncError::upstream_unreachable(format!(
            "JumpServer API returned HTTP {}",
            resp.status.as_u16()
        ))),
    }
}

async fn get_json_required(
    client: &PinnedSyncHttpClient,
    auth: &ResolvedJmsAuth,
    path_and_query: &str,
    org_id: Option<&str>,
) -> Result<Value, ResourceSyncError> {
    get_json_optional(client, auth, path_and_query, org_id)
        .await?
        .ok_or_else(|| {
            ResourceSyncError::protocol_error("Required JumpServer API endpoint returned 404")
        })
}

fn parse_org_entries(arr: &[Value]) -> Vec<ResourceSyncOrganization> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in arr {
        if item.get("is_root").and_then(Value::as_bool) == Some(true)
            || item.get("is_system").and_then(Value::as_bool) == Some(true)
        {
            continue;
        }
        let Some(id) = item
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        if matches!(
            id,
            ROOT_ORG_ID | SYSTEM_ORG_ID | "ROOT" | "GLOBAL" | "SYSTEM"
        ) {
            continue;
        }
        let name = item
            .get("name")
            .and_then(Value::as_str)
            .map(|s| sanitize_display(s, 80))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| id.to_owned());
        if seen.insert(id.to_owned()) {
            out.push(ResourceSyncOrganization {
                id: id.to_owned(),
                name,
            });
        }
    }
    out
}

async fn fetch_profile_and_orgs(
    client: &PinnedSyncHttpClient,
    auth: &ResolvedJmsAuth,
) -> Result<(String, Vec<ResourceSyncOrganization>), ResourceSyncError> {
    let profile = get_json_required(client, auth, "/api/v1/users/profile/", None).await?;
    if profile.get("is_active").and_then(Value::as_bool) == Some(false) {
        return Err(ResourceSyncError::auth_failed(
            "JumpServer user account is inactive",
        ));
    }
    let jms_username = profile
        .get("username")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains('#'))
        .ok_or_else(|| {
            ResourceSyncError::protocol_error("JumpServer profile response is missing username")
        })?
        .to_owned();

    let mut orgs = Vec::new();
    if let Some(arr) = profile
        .get("workbench_orgs")
        .and_then(Value::as_array)
        .or_else(|| profile.get("orgs").and_then(Value::as_array))
    {
        orgs = parse_org_entries(arr);
    }

    if orgs.is_empty()
        && let Some(perms) =
            get_json_optional(client, auth, "/api/v1/users/profile/permissions/", None).await?
        && let Some(arr) = perms
            .get("workbench_orgs")
            .and_then(Value::as_array)
            .or_else(|| perms.get("orgs").and_then(Value::as_array))
    {
        orgs = parse_org_entries(arr);
    }

    if orgs.is_empty()
        && let Some(orgs_body) = get_json_optional(client, auth, "/api/v1/orgs/orgs/", None).await?
    {
        if let Some(arr) = orgs_body.as_array() {
            orgs = parse_org_entries(arr);
        } else if let Some(arr) = orgs_body.get("results").and_then(Value::as_array) {
            orgs = parse_org_entries(arr);
        }
    }

    if orgs.is_empty() {
        orgs.push(ResourceSyncOrganization {
            id: JUMPSERVER_DEFAULT_ORG_ID.into(),
            name: JUMPSERVER_DEFAULT_ORG_NAME.into(),
        });
    }

    Ok((jms_username, orgs))
}

enum PaginatedBatch {
    Items { items: Vec<Value>, has_more: bool },
}

fn decode_page(
    body: Value,
    offset: usize,
    expected_total: &mut Option<usize>,
    cap: usize,
    cap_label: &str,
) -> Result<PaginatedBatch, ResourceSyncError> {
    if body.get("error").is_some() {
        return Err(ResourceSyncError::protocol_error(
            "JumpServer paginated endpoint returned an error payload",
        ));
    }
    if let Some(arr) = body.as_array() {
        if offset > 0 {
            return Err(ResourceSyncError::protocol_error(
                "Inconsistent non-paginated response on subsequent page",
            ));
        }
        if arr.len() > cap {
            return Err(ResourceSyncError::limit_exceeded(format!(
                "Upstream {cap_label} count ({}) exceeds maximum limit of {cap}",
                arr.len()
            )));
        }
        return Ok(PaginatedBatch::Items {
            items: arr.clone(),
            has_more: false,
        });
    }

    let count_u64 = body
        .get("count")
        .and_then(Value::as_u64)
        .ok_or_else(|| ResourceSyncError::protocol_error("Paginated response missing count"))?;
    let count = usize::try_from(count_u64)
        .map_err(|_| ResourceSyncError::protocol_error("Invalid paginated count"))?;
    if count > cap {
        return Err(ResourceSyncError::limit_exceeded(format!(
            "Upstream {cap_label} count ({count}) exceeds maximum limit of {cap}"
        )));
    }
    let locked_total = *expected_total.get_or_insert(count);
    if count != locked_total {
        return Err(ResourceSyncError::protocol_error(
            "Upstream snapshot total changed mid-pagination; aborting to preserve consistency",
        ));
    }

    let results = body
        .get("results")
        .and_then(Value::as_array)
        .ok_or_else(|| ResourceSyncError::protocol_error("Paginated response missing results"))?;
    let end = offset + results.len();
    if end > count || (results.is_empty() && end < count) {
        return Err(ResourceSyncError::protocol_error(
            "Upstream paginated response ended prematurely",
        ));
    }

    let next_is_null = match body.get("next") {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => s.trim().is_empty(),
        Some(_) => {
            return Err(ResourceSyncError::protocol_error(
                "Invalid next field in paginated response",
            ));
        }
    };

    if end == count && !next_is_null {
        return Err(ResourceSyncError::protocol_error(
            "Inconsistent pagination cursor at end of results",
        ));
    }
    if end < count && next_is_null {
        return Err(ResourceSyncError::protocol_error(
            "Truncated pagination cursor before reaching declared count",
        ));
    }

    Ok(PaginatedBatch::Items {
        items: results.clone(),
        has_more: end < count,
    })
}

#[derive(Default)]
struct NodeDirectory {
    paths: HashMap<String, Vec<String>>,
    folders: Vec<SourceFolder>,
}

async fn load_permitted_nodes(
    client: &PinnedSyncHttpClient,
    auth: &ResolvedJmsAuth,
    org_id: &str,
    require_tree: bool,
) -> Result<NodeDirectory, ResourceSyncError> {
    struct RawNode {
        id: String,
        key: Option<String>,
        value: Option<String>,
        full_value: Option<String>,
        parent_id: Option<String>,
    }

    let mut raw_nodes: Vec<RawNode> = Vec::new();
    let mut seen_ids = HashSet::new();
    let mut total = None;
    let mut offset = 0usize;
    let mut use_all_endpoint = false;

    loop {
        let path = if use_all_endpoint {
            "/api/v1/perms/users/self/nodes/all/".to_string()
        } else {
            format!("/api/v1/perms/users/self/nodes/?limit={PAGE_SIZE}&offset={offset}")
        };
        let maybe_body = get_json_optional(client, auth, &path, Some(org_id)).await?;
        let body = match maybe_body {
            Some(b) => b,
            None if offset == 0 && !use_all_endpoint => {
                use_all_endpoint = true;
                match get_json_optional(
                    client,
                    auth,
                    "/api/v1/perms/users/self/nodes/all/",
                    Some(org_id),
                )
                .await?
                {
                    Some(b) => b,
                    None if !require_tree => return Ok(NodeDirectory::default()),
                    None => {
                        return Err(ResourceSyncError::protocol_error(
                            "This JumpServer does not expose a node directory",
                        ));
                    }
                }
            }
            None => {
                return Err(ResourceSyncError::protocol_error(
                    "JumpServer nodes endpoint disappeared mid-pagination",
                ));
            }
        };

        let PaginatedBatch::Items { items, has_more } =
            decode_page(body, offset, &mut total, MAX_NODES, "directory node")?;
        offset += items.len();

        for item in items {
            let Some(id) = item
                .get("id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                if require_tree {
                    return Err(ResourceSyncError::protocol_error(
                        "JumpServer folder has no identity",
                    ));
                }
                continue;
            };
            if matches!(id, "favorite" | "ungrouped") {
                continue;
            }
            if !seen_ids.insert(id.to_owned()) {
                return Err(ResourceSyncError::protocol_error(
                    "Duplicate node id in JumpServer node listing",
                ));
            }
            if seen_ids.len() > MAX_NODES {
                return Err(ResourceSyncError::limit_exceeded(
                    "Upstream directory node count exceeds maximum limit of 50,000",
                ));
            }
            raw_nodes.push(RawNode {
                id: id.to_owned(),
                key: item
                    .get("key")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
                value: item
                    .get("value")
                    .or_else(|| item.get("name"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
                parent_id: item
                    .get("parent_id")
                    .or_else(|| item.get("parent"))
                    .and_then(|v| v.as_str().or_else(|| v.get("id")?.as_str()))
                    .map(str::to_owned),
                full_value: item
                    .get("full_value")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
            });
        }

        if !has_more {
            break;
        }
    }

    let mut value_by_key: HashMap<&str, String> = HashMap::new();
    let mut id_by_key = HashMap::new();
    for node in &raw_nodes {
        if let Some(k) = node.key.as_deref() {
            if id_by_key.insert(k, &node.id).is_some() && require_tree {
                return Err(ResourceSyncError::protocol_error(
                    "Duplicate JumpServer folder key",
                ));
            }
            if let Some(v) = node.value.as_deref() {
                value_by_key.insert(k, v.replace('/', "·"));
            }
        }
    }

    let mut out: HashMap<String, Vec<String>> = HashMap::with_capacity(raw_nodes.len());
    for node in &raw_nodes {
        // Prefer tree-key lineage when all ancestor keys exist so `/` inside an
        // individual node's own name (`value`) is sanitized to `·` rather than split.
        let mut via_keys: Option<Vec<String>> = None;
        if let Some(key) = node.key.as_deref() {
            let parts: Vec<&str> = key.split(':').collect();
            let mut chain = Vec::with_capacity(parts.len());
            let mut prefix = String::new();
            let mut all_found = true;
            for (i, part) in parts.iter().enumerate() {
                if i > 0 {
                    prefix.push(':');
                }
                prefix.push_str(part);
                if let Some(seg) = value_by_key.get(prefix.as_str()) {
                    chain.push(seg.clone());
                } else {
                    all_found = false;
                    break;
                }
            }
            if all_found && !chain.is_empty() {
                via_keys = Some(chain);
            }
        }

        let segments = if let Some(segs) = via_keys {
            segs
        } else if let Some(full) = node.full_value.as_deref() {
            full.trim_matches('/')
                .split('/')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.replace('/', "·"))
                .collect()
        } else if let Some(val) = node.value.as_deref() {
            vec![val.replace('/', "·")]
        } else {
            Vec::new()
        };

        if !segments.is_empty() {
            out.insert(node.id.clone(), segments);
        } else if require_tree {
            return Err(ResourceSyncError::protocol_error(
                "JumpServer folder has no name",
            ));
        }
    }

    // Some servers return only full_value. Use an exact, unambiguous path
    // within this snapshot to reconstruct edges, never as a persisted identity.
    let mut by_path = HashMap::new();
    for (id, path) in &out {
        by_path
            .entry(path.as_slice())
            .and_modify(|v| *v = None)
            .or_insert(Some(id));
    }
    let mut folders = Vec::with_capacity(out.len());
    for node in &raw_nodes {
        let Some(path) = out.get(&node.id) else {
            continue;
        };
        // In a restricted inventory only some ancestors may be visible.
        // Keep the closest visible key, respecting whole key components.
        let keyed_parent = node.key.as_deref().and_then(|key| {
            key.rmatch_indices(':')
                .find_map(|(end, _)| id_by_key.get(&key[..end]).copied())
        });
        let parent_id = keyed_parent
            .or_else(|| node.parent_id.as_ref().filter(|id| out.contains_key(*id)))
            .or_else(|| by_path.get(&path[..path.len() - 1]).copied().flatten())
            .cloned();
        folders.push(SourceFolder {
            id: node.id.clone(),
            name: sanitize_display(&path[path.len() - 1], APPLICATION_GROUP_NAME_MAX),
            parent_id,
            path: path.join("/"),
        });
    }
    folders.sort_unstable_by(|a, b| (&a.path, &a.id).cmp(&(&b.path, &b.id)));
    Ok(NodeDirectory {
        paths: out,
        folders,
    })
}

fn extract_node_ids(val: Option<&Value>) -> Vec<String> {
    let Some(arr) = val.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut ids = Vec::with_capacity(arr.len());
    for entry in arr {
        if let Some(s) = entry.as_str() {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                ids.push(trimmed.to_owned());
            }
        } else if let Some(s) = entry.get("id").and_then(Value::as_str) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                ids.push(trimmed.to_owned());
            }
        }
    }
    ids
}

fn has_ssh_protocol(asset_or_detail: &Value) -> bool {
    for key in ["permed_protocols", "protocols"] {
        if let Some(arr) = asset_or_detail.get(key).and_then(Value::as_array) {
            return arr.iter().any(|item| {
                if let Some(name) = item.get("name").and_then(Value::as_str) {
                    name.eq_ignore_ascii_case("ssh")
                } else if let Some(raw) = item.as_str() {
                    let proto = raw.split('/').next().unwrap_or(raw).trim();
                    proto.eq_ignore_ascii_case("ssh")
                } else {
                    false
                }
            });
        }
    }
    if let Some(proto) = asset_or_detail.get("protocol").and_then(Value::as_str) {
        return proto.eq_ignore_ascii_case("ssh");
    }
    false
}

fn is_account_expired(raw: &str) -> Result<bool, ResourceSyncError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(false);
    }
    if let Ok(dt) = OffsetDateTime::parse(trimmed, &time::format_description::well_known::Rfc3339) {
        return Ok(dt <= OffsetDateTime::now_utc());
    }
    let jms_fmt = format_description!(
        "[year]/[month]/[day] [hour]:[minute]:[second] [offset_hour sign:mandatory][offset_minute]"
    );
    if let Ok(dt) = OffsetDateTime::parse(trimmed, jms_fmt) {
        return Ok(dt <= OffsetDateTime::now_utc());
    }
    Ok(false)
}

fn account_allows_connect(acc: &Value) -> Result<bool, ResourceSyncError> {
    if acc.get("is_active").and_then(Value::as_bool) == Some(false)
        || acc.get("has_username").and_then(Value::as_bool) == Some(false)
        || acc.get("has_secret").and_then(Value::as_bool) == Some(false)
    {
        return Ok(false);
    }
    if let Some(secret_type) = acc.get("secret_type").and_then(|v| {
        v.as_str()
            .or_else(|| v.get("value").and_then(Value::as_str))
    }) && !matches!(secret_type, "password" | "ssh_key")
    {
        return Ok(false);
    }
    if let Some(exp) = acc.get("date_expired").and_then(Value::as_str)
        && is_account_expired(exp)?
    {
        return Ok(false);
    }
    if let Some(actions) = acc.get("actions").and_then(Value::as_array) {
        let can_connect = actions.iter().any(|a| {
            let val = a
                .as_str()
                .or_else(|| a.get("value").and_then(Value::as_str))
                .unwrap_or_default();
            matches!(val, "connect" | "all")
        });
        if !can_connect {
            return Ok(false);
        }
    }
    Ok(true)
}

struct Inventory {
    client: PinnedSyncHttpClient,
    auth: ResolvedJmsAuth,
    username: String,
    directory: ProviderDirectory,
    paths: HashMap<String, Vec<String>>,
}

async fn open_inventory(
    ctx: &ProviderContext<'_>,
    requested_organization_id: Option<&str>,
    require_tree: bool,
) -> Result<Inventory, ResourceSyncError> {
    let client = PinnedSyncHttpClient::connect_new(
        ctx.state,
        ctx.workspace_id,
        &ctx.source.api_base_url,
        ctx.source.allow_insecure_http,
        ctx.source.tls_ca_pem.as_deref(),
    )
    .await?;
    let auth = resolve_auth(ctx, &client).await?;
    let (jms_username, orgs) = fetch_profile_and_orgs(&client, &auth).await?;

    let desired_org = requested_organization_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            ctx.source
                .organization_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });

    let selected_org = match desired_org {
        Some(wanted_id) => orgs
            .into_iter()
            .find(|o| o.id == wanted_id)
            .ok_or_else(|| {
                ResourceSyncError::org_forbidden(
                    "Selected JumpServer organization is not accessible with current credentials",
                )
            })?,
        None if orgs.len() == 1 => orgs.into_iter().next().ok_or_else(|| {
            ResourceSyncError::protocol_error("JumpServer returned empty organization list")
        })?,
        None => {
            let continuation_bearer = match &auth {
                ResolvedJmsAuth::Bearer(tok) => Some(tok.clone()),
                ResolvedJmsAuth::AccessKey { .. } => None,
            };
            return Err(ResourceSyncError::OrganizationSelectionRequired {
                organizations: orgs,
                continuation_bearer,
                continuation_token: None,
            });
        }
    };

    // Optional verification against `/api/v1/orgs/orgs/current/` when implemented by upstream.
    if let Some(current_org) = get_json_optional(
        &client,
        &auth,
        "/api/v1/orgs/orgs/current/",
        Some(&selected_org.id),
    )
    .await?
        && let Some(actual_id) = current_org.get("id").and_then(Value::as_str)
        && actual_id != selected_org.id
    {
        return Err(ResourceSyncError::org_forbidden(
            "JumpServer rejected organization header scope",
        ));
    }

    let nodes = load_permitted_nodes(&client, &auth, &selected_org.id, require_tree).await?;
    let continuation_bearer = match &auth {
        ResolvedJmsAuth::Bearer(token) if ctx.actor.is_some() => Some(token.clone()),
        _ => None,
    };
    Ok(Inventory {
        client,
        auth,
        username: jms_username,
        directory: ProviderDirectory {
            organization: selected_org,
            folders: nodes.folders,
            continuation_bearer,
        },
        paths: nodes.paths,
    })
}

#[async_trait]
impl ResourceSyncProvider for JumpServerProvider {
    fn kind(&self) -> &'static str {
        "jumpserver"
    }

    async fn discover_organizations(
        &self,
        ctx: &ProviderContext<'_>,
    ) -> Result<Vec<ResourceSyncOrganization>, ResourceSyncError> {
        let client = PinnedSyncHttpClient::connect_new(
            ctx.state,
            ctx.workspace_id,
            &ctx.source.api_base_url,
            ctx.source.allow_insecure_http,
            ctx.source.tls_ca_pem.as_deref(),
        )
        .await?;
        let auth = resolve_auth(ctx, &client).await?;
        let (_, orgs) = fetch_profile_and_orgs(&client, &auth).await?;
        Ok(orgs)
    }

    async fn discover_folders(
        &self,
        ctx: &ProviderContext<'_>,
        requested_organization_id: Option<&str>,
    ) -> Result<ProviderDirectory, ResourceSyncError> {
        Ok(open_inventory(ctx, requested_organization_id, true)
            .await?
            .directory)
    }

    async fn fetch_snapshot(
        &self,
        ctx: &ProviderContext<'_>,
        requested_organization_id: Option<&str>,
    ) -> Result<ProviderSnapshot, ResourceSyncError> {
        let Inventory {
            client,
            auth,
            username: jms_username,
            directory,
            paths: node_map,
        } = open_inventory(
            ctx,
            requested_organization_id,
            !ctx.source.folder_mappings.is_empty(),
        )
        .await?;
        let selected_org = &directory.organization;

        let mut raw_assets: Vec<Value> = Vec::new();
        let mut seen_asset_ids = HashSet::new();
        let mut total_assets = None;
        let mut offset = 0usize;

        loop {
            let path = format!(
                "/api/v1/perms/users/self/assets/?limit={PAGE_SIZE}&offset={offset}&order=name&q="
            );
            let body = get_json_required(&client, &auth, &path, Some(&selected_org.id)).await?;
            let PaginatedBatch::Items { items, has_more } =
                decode_page(body, offset, &mut total_assets, MAX_NODES, "asset")?;
            offset += items.len();

            for asset in items {
                let Some(id) = asset
                    .get("id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    return Err(ResourceSyncError::protocol_error(
                        "JumpServer asset entry is missing id",
                    ));
                };
                if !seen_asset_ids.insert(id.to_owned()) {
                    return Err(ResourceSyncError::protocol_error(
                        "Duplicate asset id in JumpServer paginated snapshot",
                    ));
                }
                raw_assets.push(asset);
            }

            if !has_more {
                break;
            }
        }

        let mut skipped_count = 0usize;
        let mut active_assets = Vec::with_capacity(raw_assets.len());
        for asset in raw_assets {
            if asset.get("is_active").and_then(Value::as_bool) == Some(false) {
                skipped_count += 1;
                continue;
            }
            active_assets.push(asset);
        }

        // A mapped run also needs explicit node membership. Some JumpServer
        // installations expose it only on the per-asset detail endpoint.
        let require_nodes = !ctx.source.folder_mappings.is_empty();
        let mut detail_stream = stream::iter(active_assets)
            .map(|asset| {
                let client_ref = &client;
                let auth_ref = &auth;
                let org_id_ref = selected_org.id.as_str();
                async move {
                    let has_embedded_accounts = asset
                        .get("permed_accounts")
                        .or_else(|| asset.get("accounts"))
                        .is_some_and(Value::is_array);
                    let has_embedded_protocols = asset
                        .get("permed_protocols")
                        .or_else(|| asset.get("protocols"))
                        .is_some_and(Value::is_array)
                        || asset.get("protocol").is_some_and(Value::is_string);
                    let has_nodes = asset.get("nodes").is_some_and(Value::is_array);
                    if has_embedded_accounts
                        && has_embedded_protocols
                        && (!require_nodes || has_nodes)
                    {
                        return Ok::<(Value, Option<Value>), ResourceSyncError>((asset, None));
                    }
                    let id = asset["id"].as_str().unwrap_or_default();
                    let detail_path = format!("/api/v1/perms/users/self/assets/{id}/");
                    let detail =
                        get_json_required(client_ref, auth_ref, &detail_path, Some(org_id_ref))
                            .await?;
                    Ok((asset, Some(detail)))
                }
            })
            .buffer_unordered(PARALLEL_ASSET_DETAILS);

        let mut resolved_pairs = Vec::new();
        while let Some(item) = detail_stream.next().await {
            resolved_pairs.push(item?);
        }
        drop(detail_stream);
        // Sort deterministically by asset name + id so candidate ordering never jitters.
        resolved_pairs.sort_by(|(a, _), (b, _)| {
            let name_a = a.get("name").and_then(Value::as_str).unwrap_or_default();
            let name_b = b.get("name").and_then(Value::as_str).unwrap_or_default();
            let id_a = a.get("id").and_then(Value::as_str).unwrap_or_default();
            let id_b = b.get("id").and_then(Value::as_str).unwrap_or_default();
            name_a.cmp(name_b).then_with(|| id_a.cmp(id_b))
        });

        let mut candidates: Vec<SyncedResourceCandidate> = Vec::new();
        let root_group = ctx.source.root_group_name.as_deref();

        for (asset, detail_opt) in resolved_pairs {
            let effective = detail_opt.as_ref().unwrap_or(&asset);
            if effective.get("is_active").and_then(Value::as_bool) == Some(false) {
                skipped_count += 1;
                continue;
            }
            if !has_ssh_protocol(effective) && !has_ssh_protocol(&asset) {
                skipped_count += 1;
                continue;
            }

            let accounts = effective
                .get("permed_accounts")
                .or_else(|| effective.get("accounts"))
                .or_else(|| asset.get("permed_accounts"))
                .or_else(|| asset.get("accounts"))
                .and_then(Value::as_array);
            let Some(accounts) = accounts else {
                return Err(ResourceSyncError::protocol_error(
                    "JumpServer asset payload is missing accounts array",
                ));
            };
            if accounts.is_empty() {
                skipped_count += 1;
                continue;
            }

            let asset_id = asset["id"].as_str().unwrap_or_default().trim();
            if asset_id.is_empty() || asset_id.contains('#') {
                return Err(ResourceSyncError::protocol_error(
                    "Invalid JumpServer asset identifier",
                ));
            }
            let asset_name = asset
                .get("name")
                .and_then(Value::as_str)
                .map(|s| sanitize_display(s, 64))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| asset_id.to_owned());
            let address_desc = asset
                .get("address")
                .and_then(Value::as_str)
                .map(|s| sanitize_display(s, 255))
                .filter(|s| !s.is_empty());

            // Resolve all folder paths for this asset.
            let nodes = effective.get("nodes").or_else(|| asset.get("nodes"));
            let mut node_ids = extract_node_ids(nodes);
            if require_nodes {
                // Never interpret a missing or malformed field as an empty
                // assignment: that would deactivate previously mapped accounts.
                if nodes.and_then(Value::as_array).map(Vec::len) != Some(node_ids.len()) {
                    return Err(ResourceSyncError::protocol_error(
                        "Missing or invalid JumpServer asset folder membership",
                    ));
                }
                node_ids.retain(|id| !matches!(id.as_str(), "favorite" | "ungrouped"));
                if node_ids.iter().any(|id| !node_map.contains_key(id))
                    || (node_ids.is_empty()
                        && effective
                            .get("nodes_display")
                            .or_else(|| asset.get("nodes_display"))
                            .and_then(Value::as_array)
                            .is_some_and(|paths| !paths.is_empty()))
                {
                    return Err(ResourceSyncError::protocol_error(
                        "Ambiguous asset membership in JumpServer folder snapshot",
                    ));
                }
            } else if node_ids.is_empty() {
                node_ids = extract_node_ids(asset.get("nodes"));
            }
            let mut ordered_paths: BTreeSet<Vec<String>> = BTreeSet::new();
            for nid in &node_ids {
                if let Some(segs) = node_map.get(nid) {
                    let normalized = normalize_folder_segments(segs, root_group);
                    if !normalized.is_empty() {
                        ordered_paths.insert(normalized);
                    }
                }
            }
            if ordered_paths.is_empty()
                && let Some(disp) = effective
                    .get("nodes_display")
                    .or_else(|| asset.get("nodes_display"))
                    .and_then(Value::as_array)
            {
                for entry in disp {
                    if let Some(path_str) = entry.as_str() {
                        let raw_segs: Vec<String> = path_str
                            .trim_matches('/')
                            .split('/')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .collect();
                        let normalized = normalize_folder_segments(&raw_segs, root_group);
                        if !normalized.is_empty() {
                            ordered_paths.insert(normalized);
                        }
                    }
                }
            }

            let mut paths_iter = ordered_paths.into_iter();
            let primary_folder_segments = paths_iter
                .next()
                .unwrap_or_else(|| normalize_folder_segments(&[], root_group));
            let extra_paths: Vec<String> = paths_iter.map(|segs| segs.join("/")).collect();

            // Count concrete username occurrences to avoid ambiguous duplicate accounts.
            let mut username_counts: HashMap<&str, usize> = HashMap::new();
            for acc in accounts {
                if let Some(u) = acc
                    .get("username")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    *username_counts.entry(u).or_insert(0) += 1;
                }
            }

            for acc in accounts {
                let alias = acc.get("alias").and_then(Value::as_str).map(str::trim);
                if matches!(alias, Some("@INPUT" | "@ANON" | "@SPEC")) {
                    skipped_count += 1;
                    continue;
                }
                if alias.is_some_and(|a| a.starts_with('@'))
                    && acc.get("has_secret").and_then(Value::as_bool) != Some(true)
                {
                    skipped_count += 1;
                    continue;
                }
                let Some(account_username) = acc
                    .get("username")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && !s.starts_with('@') && !s.contains('#'))
                else {
                    skipped_count += 1;
                    continue;
                };
                if alias == Some("@USER")
                    && (account_username == "@USER"
                        || acc.get("has_secret").and_then(Value::as_bool) == Some(false))
                {
                    skipped_count += 1;
                    continue;
                }
                if username_counts.get(account_username).copied().unwrap_or(0) != 1 {
                    skipped_count += 1;
                    continue;
                }
                if !account_allows_connect(acc)? {
                    skipped_count += 1;
                    continue;
                }

                let ssh_user = format!("{jms_username}#{account_username}#{asset_id}");
                if validate_ssh_user(&ssh_user).is_err() {
                    skipped_count += 1;
                    continue;
                }

                if candidates.len() >= MAX_CANDIDATES {
                    return Err(ResourceSyncError::limit_exceeded(format!(
                        "Synced SSH candidate count exceeds maximum limit of {MAX_CANDIDATES}"
                    )));
                }

                candidates.push(SyncedResourceCandidate {
                    external_id: format!("{asset_id}:{account_username}"),
                    display_name: format!("{asset_name} ({account_username})"),
                    target_host: None,
                    target_port: None,
                    ssh_user,
                    primary_folder_segments: primary_folder_segments.clone(),
                    node_ids: node_ids.clone(),
                    extra_paths: extra_paths.clone(),
                    description: address_desc.clone(),
                    metadata: serde_json::json!({
                        "asset_id": asset_id,
                        "account_username": account_username,
                    }),
                });
            }
        }

        Ok(ProviderSnapshot {
            directory,
            candidates,
            skipped_count,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_sha256_signature_matches_jumpserver_httpsig_vectors() {
        let id = "81ffe42f-3485-433b-a799-ad66133b0a20";
        let secret = "local-fixture-secret";
        let org = "00000000-0000-0000-0000-000000000002";
        let now = OffsetDateTime::from_unix_timestamp(784111777).unwrap();

        for (uri, org_hdr, expected_headers, expected_sig) in [
            (
                "/api/v1/users/profile/",
                None,
                "(request-target) accept date",
                "i+xOWJgAf1g6soq/Wb+JxoWd8e+nx65W/Z+zZql/n3Y=",
            ),
            (
                "/api/v1/perms/users/self/assets/?limit=100&offset=0&order=name&q=",
                Some(org),
                "(request-target) accept date x-jms-org",
                "8vFjuqayGRj9vQjZbaF3OsmfnwJ4iRaveCvmTnLmkX8=",
            ),
        ] {
            let mut builder = Request::get(uri).header(header::ACCEPT, "application/json");
            if let Some(o) = org_hdr {
                builder = builder.header("X-JMS-ORG", o);
            }
            let mut req = builder.body(()).unwrap();
            let auth_val = sign_jumpserver_request(&mut req, now, id, secret).unwrap();
            assert_eq!(req.headers()[header::DATE], "Sun, 06 Nov 1994 08:49:37 GMT");
            assert_eq!(
                auth_val,
                format!(
                    r#"Signature keyId="{id}",algorithm="hmac-sha256",headers="{expected_headers}",signature="{expected_sig}""#
                )
            );
        }
    }

    #[test]
    fn folder_segments_sanitize_slashes_prepend_root_and_cap_at_8_levels() {
        let raw: Vec<String> = (1..=9).map(|i| format!("L{i}/sub")).collect();
        let normalized = normalize_folder_segments(&raw, Some("Jump/Prod"));
        assert_eq!(normalized.len(), 8);
        assert_eq!(normalized[0], "Jump·Prod");
        assert_eq!(normalized[1], "L1·sub");
        assert_eq!(normalized[7], "L7·sub - L8·sub - L9·sub");
    }
}
