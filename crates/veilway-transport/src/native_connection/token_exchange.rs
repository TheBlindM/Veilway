use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use axum::{
    body::{Body, Bytes},
    http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Uri, header},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use http_body_util::{BodyExt, Limited};
use hyper_util::rt::TokioIo;
use serde_json::{Map, Value};
use veilway_connect::{ConnectionDialer, ConnectionStream};
use veilway_domain::{
    Application, ConnectorId, CredentialData, CredentialId, DomainError, ErrorCode,
    NetworkEndpoint, resolve_json_pointer, validate_json_pointer,
};
use veilway_persistence::EphemeralAuthCache;
use zeroize::Zeroizing;

use super::{
    http,
    http_auth::{
        AppliedOutboundAuth, append_query_token, has_unsafe_path_traversal_bytes,
        host_header_value, is_reserved_transport_header, push_echo_secret,
        push_echo_secret_with_url_encoded,
    },
    upstream::Target,
};

const MAX_TOKEN_RESPONSE_BYTES: usize = 64 * 1024;
const UNAUTHORIZED_REFRESH_COOLDOWN: Duration = Duration::from_secs(30);

fn invalid(msg: &'static str) -> DomainError {
    DomainError::validation(msg)
}

fn exchange_failed() -> DomainError {
    DomainError::new(
        ErrorCode::UpstreamUnavailable,
        "HTTP dynamic token exchange failed",
    )
}

pub(crate) fn validate_safe_relative_path(
    raw: &str,
    field_error: &'static str,
) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2048
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.chars().any(char::is_control)
        || has_unsafe_path_traversal_bytes(trimmed)
    {
        return Err(invalid(field_error));
    }
    Ok(trimmed.to_owned())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CredentialEncoding {
    BasicAuth,
    FormBody,
    JsonBody,
    QueryParams,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TokenInjection {
    Bearer,
    Header(HeaderName),
    Query(String),
}

#[derive(Debug, Clone)]
pub(crate) struct TokenExchangeSpec {
    pub cross_origin: Option<NetworkEndpoint>,
    pub path: String,
    pub method: Method,
    pub encoding: CredentialEncoding,
    pub id_field: String,
    pub secret_field: String,
    pub include_oauth_grant_type: bool,
    pub scope: Option<String>,
    pub audience: Option<String>,
    pub resource: Option<String>,
    pub extra_params: Vec<(String, String)>,
    pub token_pointer: String,
    pub expires_in_pointer: Option<String>,
    pub default_ttl_seconds: u64,
    pub success_code_pointer: Option<String>,
    pub success_code_value: Option<String>,
    pub injection: TokenInjection,
}

impl TokenExchangeSpec {
    pub(crate) fn from_application(app: &Application) -> Result<Self, DomainError> {
        let cfg = app
            .config
            .get("token_exchange")
            .and_then(Value::as_object)
            .ok_or_else(|| invalid("token_exchange configuration is required"))?;

        let preset = cfg
            .get("preset")
            .and_then(Value::as_str)
            .unwrap_or("feishu_internal");

        let (
            def_path,
            def_method,
            def_enc,
            def_id_field,
            def_secret_field,
            include_oauth_grant_type,
            def_token_ptr,
            def_exp_ptr,
            def_ttl,
            def_code_ptr,
            def_code_val,
            def_inj_mode,
            def_inj_name,
        ) = match preset {
            "feishu_internal" => (
                Some("/open-apis/auth/v3/tenant_access_token/internal"),
                "POST",
                "json_body",
                "app_id",
                "app_secret",
                false,
                Some("/tenant_access_token"),
                Some("/expire"),
                7200u64,
                Some("/code"),
                Some("0"),
                "bearer",
                None,
            ),
            "oauth2_client_credentials" => (
                None,
                "POST",
                "basic_auth",
                "client_id",
                "client_secret",
                true,
                Some("/access_token"),
                Some("/expires_in"),
                3600u64,
                None,
                None,
                "bearer",
                None,
            ),
            "wecom_corp" => (
                Some("/cgi-bin/gettoken"),
                "GET",
                "query_params",
                "corpid",
                "corpsecret",
                false,
                Some("/access_token"),
                Some("/expires_in"),
                7200u64,
                Some("/errcode"),
                Some("0"),
                "query",
                Some("access_token"),
            ),
            "dingtalk_internal" => (
                Some("/v1.0/oauth2/accessToken"),
                "POST",
                "json_body",
                "appKey",
                "appSecret",
                false,
                Some("/accessToken"),
                Some("/expireIn"),
                7200u64,
                None,
                None,
                "header",
                Some("x-acs-dingtalk-access-token"),
            ),
            "custom" => (
                None,
                "POST",
                "json_body",
                "client_id",
                "client_secret",
                false,
                None,
                None,
                3600u64,
                None,
                None,
                "bearer",
                None,
            ),
            _ => return Err(invalid("Unsupported token_exchange preset")),
        };

        let non_empty = |key: &str| {
            cfg.get(key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        };

        let raw_path = non_empty("path")
            .or(def_path)
            .ok_or_else(|| invalid("token_exchange.path is required"))?;
        let path = validate_safe_relative_path(raw_path, "Invalid token_exchange.path")?;

        let method = match non_empty("method").unwrap_or(def_method) {
            "POST" => Method::POST,
            "GET" => Method::GET,
            _ => return Err(invalid("token_exchange.method must be POST or GET")),
        };

        let encoding = match non_empty("credential_encoding").unwrap_or(def_enc) {
            "basic_auth" => CredentialEncoding::BasicAuth,
            "form_body" => CredentialEncoding::FormBody,
            "json_body" => CredentialEncoding::JsonBody,
            "query_params" => CredentialEncoding::QueryParams,
            _ => return Err(invalid("Unsupported token_exchange.credential_encoding")),
        };

        if method == Method::GET
            && matches!(
                encoding,
                CredentialEncoding::FormBody | CredentialEncoding::JsonBody
            )
        {
            return Err(invalid(
                "GET token_exchange cannot send form_body or json_body credentials",
            ));
        }

        let validate_field_key = |val: &str, err: &'static str| -> Result<String, DomainError> {
            if val.is_empty() || val.len() > 128 || val.chars().any(char::is_control) {
                return Err(invalid(err));
            }
            Ok(val.to_owned())
        };
        let id_field = validate_field_key(
            non_empty("id_field").unwrap_or(def_id_field),
            "Invalid token_exchange.id_field",
        )?;
        let secret_field = validate_field_key(
            non_empty("secret_field").unwrap_or(def_secret_field),
            "Invalid token_exchange.secret_field",
        )?;

        let token_pointer = non_empty("token_pointer")
            .or(def_token_ptr)
            .ok_or_else(|| invalid("token_exchange.token_pointer is required"))?
            .to_owned();
        validate_json_pointer(&token_pointer)?;

        let expires_in_pointer = non_empty("expires_in_pointer")
            .or(def_exp_ptr)
            .map(str::to_owned);
        if let Some(ptr) = &expires_in_pointer {
            validate_json_pointer(ptr)?;
        }

        let default_ttl_seconds = cfg
            .get("default_ttl_seconds")
            .and_then(Value::as_u64)
            .unwrap_or(def_ttl);
        if !(30..=86_400).contains(&default_ttl_seconds) {
            return Err(invalid(
                "token_exchange.default_ttl_seconds must be between 30 and 86400",
            ));
        }

        let success_code_pointer = non_empty("success_code_pointer")
            .or(def_code_ptr)
            .map(str::to_owned);
        let success_code_value = if success_code_pointer.is_some() {
            Some(
                non_empty("success_code_value")
                    .or(def_code_val)
                    .unwrap_or("0")
                    .to_owned(),
            )
        } else {
            None
        };
        if let Some(ptr) = &success_code_pointer {
            validate_json_pointer(ptr)?;
        }

        let inj_mode = non_empty("injection_mode").unwrap_or(def_inj_mode);
        let inj_name = non_empty("injection_name").or(def_inj_name).or_else(|| {
            app.config["injection_name"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });
        let injection = match inj_mode {
            "bearer" => TokenInjection::Bearer,
            "header" => {
                let raw_hdr = inj_name.ok_or_else(|| {
                    invalid("token_exchange header injection requires injection_name")
                })?;
                let hdr = HeaderName::from_bytes(raw_hdr.as_bytes())
                    .map_err(|_| invalid("Invalid token_exchange injection header"))?;
                if is_reserved_transport_header(hdr.as_str()) {
                    return Err(invalid("Header is reserved for HTTP transport"));
                }
                TokenInjection::Header(hdr)
            }
            "query" => {
                let raw_q = inj_name.ok_or_else(|| {
                    invalid("token_exchange query injection requires injection_name")
                })?;
                if raw_q.len() > 128 || raw_q.chars().any(char::is_control) {
                    return Err(invalid("Invalid token_exchange query parameter name"));
                }
                TokenInjection::Query(raw_q.to_owned())
            }
            _ => return Err(invalid("Unsupported token_exchange.injection_mode")),
        };

        let scope = non_empty("scope").map(str::to_owned);
        let audience = non_empty("audience").map(str::to_owned);
        let resource = non_empty("resource").map(str::to_owned);
        if scope
            .as_deref()
            .is_some_and(|s| s.chars().any(char::is_control))
            || audience
                .as_deref()
                .is_some_and(|s| s.chars().any(char::is_control))
            || resource
                .as_deref()
                .is_some_and(|s| s.chars().any(char::is_control))
        {
            return Err(invalid(
                "token_exchange parameters must not contain control characters",
            ));
        }

        let mut extra_params = Vec::new();
        if let Some(items) = cfg.get("extra_params").and_then(Value::as_array) {
            if items.len() > 8 {
                return Err(invalid("token_exchange.extra_params exceeds 8 items"));
            }
            for item in items {
                let k = item
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control))
                    .ok_or_else(|| invalid("Invalid token_exchange.extra_params name"))?;
                let v = item
                    .get("value")
                    .and_then(Value::as_str)
                    .filter(|s| s.len() <= 1024 && !s.chars().any(char::is_control))
                    .ok_or_else(|| invalid("Invalid token_exchange.extra_params value"))?;
                extra_params.push((k.to_owned(), v.to_owned()));
            }
        }

        let cross_origin = if let Some(host) = non_empty("host") {
            if host.len() > 253 || host.chars().any(char::is_control) || host.contains('/') {
                return Err(invalid("Invalid token_exchange.host"));
            }
            let port = cfg.get("port").and_then(Value::as_u64).unwrap_or(443);
            if !(1..=65535).contains(&port) {
                return Err(invalid("Invalid token_exchange.port"));
            }
            Some(NetworkEndpoint {
                host: host.to_owned(),
                port: port as u16,
            })
        } else {
            None
        };

        Ok(Self {
            cross_origin,
            path,
            method,
            encoding,
            id_field,
            secret_field,
            include_oauth_grant_type: include_oauth_grant_type
                || encoding == CredentialEncoding::BasicAuth,
            scope,
            audience,
            resource,
            extra_params,
            token_pointer,
            expires_in_pointer,
            default_ttl_seconds,
            success_code_pointer,
            success_code_value,
            injection,
        })
    }

    pub(crate) fn validate_credential(
        &self,
        credential: Option<&CredentialData>,
    ) -> Result<(), DomainError> {
        match credential {
            Some(CredentialData::AccessKey {
                access_key_id,
                secret_access_key,
                session_token,
            }) => {
                if access_key_id.trim().is_empty() || secret_access_key.trim().is_empty() {
                    return Err(invalid(
                        "token_exchange requires non-empty AccessKey credentials",
                    ));
                }
                if session_token
                    .as_deref()
                    .is_some_and(|t| !t.trim().is_empty())
                {
                    return Err(invalid(
                        "token_exchange does not accept temporary session_token credentials",
                    ));
                }
                Ok(())
            }
            _ => Err(invalid(
                "token_exchange requires an access_key credential bound to the primary slot",
            )),
        }
    }

    pub(crate) fn apply_exchanged_token(
        &self,
        requested: &Uri,
        headers: &mut HeaderMap,
        exchanged: &ResolvedExchangedToken,
    ) -> Result<AppliedOutboundAuth, DomainError> {
        let mut path_and_query = Zeroizing::new(
            requested
                .path_and_query()
                .map(|value| value.as_str())
                .unwrap_or("/")
                .to_owned(),
        );
        let mut echo_needles = Vec::new();
        push_echo_secret(&mut echo_needles, exchanged.long_lived_secret.as_bytes());
        push_echo_secret_with_url_encoded(&mut echo_needles, exchanged.access_token.as_str());

        match &self.injection {
            TokenInjection::Bearer => {
                let value = Zeroizing::new(format!("Bearer {}", exchanged.access_token.as_str()));
                headers.insert(
                    header::AUTHORIZATION,
                    HeaderValue::from_str(&value)
                        .map_err(|_| invalid("Invalid exchanged bearer token"))?,
                );
            }
            TokenInjection::Header(name) => {
                headers.insert(
                    name.clone(),
                    HeaderValue::from_str(exchanged.access_token.as_str())
                        .map_err(|_| invalid("Invalid exchanged header token"))?,
                );
            }
            TokenInjection::Query(param) => {
                append_query_token(
                    requested,
                    &mut path_and_query,
                    param,
                    exchanged.access_token.as_str(),
                    &mut echo_needles,
                )?;
            }
        }

        Ok(AppliedOutboundAuth {
            path_and_query,
            mutated_body: None,
            echo_needles,
        })
    }

    pub(crate) fn build_exchange_http_request(
        &self,
        endpoint: &NetworkEndpoint,
        client_id: &str,
        client_secret: &str,
    ) -> Result<Request<Body>, DomainError> {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::HOST,
            HeaderValue::from_str(&host_header_value("https", endpoint))
                .map_err(|_| invalid("Invalid token endpoint host"))?,
        );
        headers.insert(header::ACCEPT, HeaderValue::from_static("application/json"));
        headers.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );

        let mut uri_str = self.path.clone();
        let body_bytes: Zeroizing<Vec<u8>> = match self.encoding {
            CredentialEncoding::BasicAuth => {
                // RFC 6749 Section 2.3.1: form-urlencode client_id and client_secret prior to Base64.
                let enc_id: String =
                    url::form_urlencoded::byte_serialize(client_id.as_bytes()).collect();
                let enc_secret = Zeroizing::new(
                    url::form_urlencoded::byte_serialize(client_secret.as_bytes())
                        .collect::<String>(),
                );
                let pair = Zeroizing::new(format!("{enc_id}:{}", enc_secret.as_str()));
                let b64 = Zeroizing::new(STANDARD.encode(pair.as_bytes()));
                headers.insert(
                    header::AUTHORIZATION,
                    HeaderValue::from_str(&format!("Basic {}", b64.as_str()))
                        .map_err(|_| invalid("Invalid Basic Auth token exchange credentials"))?,
                );
                if self.method == Method::POST {
                    let mut ser = url::form_urlencoded::Serializer::new(String::new());
                    if !self.extra_params.iter().any(|(k, _)| k == "grant_type") {
                        ser.append_pair("grant_type", "client_credentials");
                    }
                    if let Some(scope) = &self.scope {
                        ser.append_pair("scope", scope);
                    }
                    if let Some(aud) = &self.audience {
                        ser.append_pair("audience", aud);
                    }
                    if let Some(res) = &self.resource {
                        ser.append_pair("resource", res);
                    }
                    for (k, v) in &self.extra_params {
                        ser.append_pair(k, v);
                    }
                    headers.insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/x-www-form-urlencoded"),
                    );
                    Zeroizing::new(ser.finish().into_bytes())
                } else {
                    let mut ser = url::form_urlencoded::Serializer::new(String::new());
                    if let Some(scope) = &self.scope {
                        ser.append_pair("scope", scope);
                    }
                    if let Some(aud) = &self.audience {
                        ser.append_pair("audience", aud);
                    }
                    if let Some(res) = &self.resource {
                        ser.append_pair("resource", res);
                    }
                    for (k, v) in &self.extra_params {
                        ser.append_pair(k, v);
                    }
                    let q = ser.finish();
                    if !q.is_empty() {
                        uri_str.push('?');
                        uri_str.push_str(&q);
                    }
                    Zeroizing::new(Vec::new())
                }
            }
            CredentialEncoding::FormBody => {
                let mut ser = url::form_urlencoded::Serializer::new(String::new());
                if self.include_oauth_grant_type
                    && !self.extra_params.iter().any(|(k, _)| k == "grant_type")
                {
                    ser.append_pair("grant_type", "client_credentials");
                }
                ser.append_pair(&self.id_field, client_id);
                ser.append_pair(&self.secret_field, client_secret);
                if let Some(scope) = &self.scope {
                    ser.append_pair("scope", scope);
                }
                if let Some(aud) = &self.audience {
                    ser.append_pair("audience", aud);
                }
                if let Some(res) = &self.resource {
                    ser.append_pair("resource", res);
                }
                for (k, v) in &self.extra_params {
                    ser.append_pair(k, v);
                }
                headers.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/x-www-form-urlencoded"),
                );
                Zeroizing::new(ser.finish().into_bytes())
            }
            CredentialEncoding::JsonBody => {
                let mut map = Map::new();
                if self.include_oauth_grant_type
                    && !self.extra_params.iter().any(|(k, _)| k == "grant_type")
                {
                    map.insert(
                        "grant_type".into(),
                        Value::String("client_credentials".into()),
                    );
                }
                map.insert(self.id_field.clone(), Value::String(client_id.to_owned()));
                map.insert(
                    self.secret_field.clone(),
                    Value::String(client_secret.to_owned()),
                );
                if let Some(scope) = &self.scope {
                    map.insert("scope".into(), Value::String(scope.clone()));
                }
                if let Some(aud) = &self.audience {
                    map.insert("audience".into(), Value::String(aud.clone()));
                }
                if let Some(res) = &self.resource {
                    map.insert("resource".into(), Value::String(res.clone()));
                }
                for (k, v) in &self.extra_params {
                    map.insert(k.clone(), Value::String(v.clone()));
                }
                headers.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
                Zeroizing::new(
                    serde_json::to_vec(&Value::Object(map)).map_err(|_| DomainError::internal())?,
                )
            }
            CredentialEncoding::QueryParams => {
                let mut ser = url::form_urlencoded::Serializer::new(String::new());
                ser.append_pair(&self.id_field, client_id);
                ser.append_pair(&self.secret_field, client_secret);
                if let Some(scope) = &self.scope {
                    ser.append_pair("scope", scope);
                }
                if let Some(aud) = &self.audience {
                    ser.append_pair("audience", aud);
                }
                if let Some(res) = &self.resource {
                    ser.append_pair("resource", res);
                }
                for (k, v) in &self.extra_params {
                    ser.append_pair(k, v);
                }
                let q = Zeroizing::new(ser.finish());
                uri_str.push('?');
                uri_str.push_str(&q);
                Zeroizing::new(Vec::new())
            }
        };

        if (!body_bytes.is_empty() || self.method == Method::POST)
            && let Ok(cl) = HeaderValue::from_str(&body_bytes.len().to_string())
        {
            headers.insert(header::CONTENT_LENGTH, cl);
        }

        let uri: Uri = uri_str
            .parse()
            .map_err(|_| invalid("Invalid token_exchange request URI"))?;
        let mut req = Request::new(Body::from(Bytes::copy_from_slice(&body_bytes)));
        *req.method_mut() = self.method.clone();
        *req.uri_mut() = uri;
        *req.headers_mut() = headers;
        Ok(req)
    }

    pub(crate) fn parse_exchange_response(
        &self,
        raw_body: &[u8],
    ) -> Result<(Zeroizing<String>, u64), DomainError> {
        let doc: Value = serde_json::from_slice(raw_body).map_err(|_| exchange_failed())?;

        if let Some(code_ptr) = &self.success_code_pointer {
            let expected = self.success_code_value.as_deref().unwrap_or("0");
            let actual = resolve_json_pointer(&doc, code_ptr).and_then(|val| match val {
                Value::Number(n) => Some(n.to_string()),
                Value::String(s) => Some(s.clone()),
                Value::Bool(b) => Some(b.to_string()),
                _ => None,
            });
            if actual.as_deref() != Some(expected) {
                return Err(exchange_failed());
            }
        }

        let raw_token = resolve_json_pointer(&doc, &self.token_pointer)
            .and_then(Value::as_str)
            .map(str::trim)
            .ok_or_else(exchange_failed)?;
        if !(8..=16_384).contains(&raw_token.len()) || raw_token.chars().any(char::is_control) {
            return Err(exchange_failed());
        }

        let extracted_ttl = self
            .expires_in_pointer
            .as_deref()
            .and_then(|ptr| resolve_json_pointer(&doc, ptr))
            .and_then(|val| match val {
                Value::Number(n) => n.as_u64(),
                Value::String(s) => s.trim().parse::<u64>().ok(),
                _ => None,
            })
            .filter(|&secs| secs > 0);
        let ttl = extracted_ttl
            .unwrap_or(self.default_ttl_seconds)
            .clamp(10, 86_400);

        Ok((Zeroizing::new(raw_token.to_owned()), ttl))
    }
}

pub(crate) fn compute_refresh_after(ttl_secs: u64) -> Duration {
    let margin = if ttl_secs <= 60 {
        (ttl_secs / 4).max(5).min(ttl_secs.saturating_sub(1))
    } else {
        (ttl_secs / 4).min(300)
    };
    Duration::from_secs(ttl_secs.saturating_sub(margin))
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct TokenCacheKey {
    pub application_id: ConnectorId,
    pub config_version: u64,
    pub credential_ref: String,
    pub credential_version: String,
}

pub(crate) struct ResolvedExchangedToken {
    pub cache_key: TokenCacheKey,
    pub generation: u64,
    pub access_token: Zeroizing<String>,
    pub long_lived_secret: Zeroizing<String>,
}

struct CachedToken {
    access_token: Zeroizing<String>,
    long_lived_secret: Zeroizing<String>,
    fetched_at: tokio::time::Instant,
    refresh_at: tokio::time::Instant,
    generation: u64,
    stale: bool,
}

#[derive(Default)]
struct CacheSlot {
    eviction_epoch: AtomicU64,
    inner: tokio::sync::Mutex<Option<CachedToken>>,
}

impl CacheSlot {
    fn mark_evicted(&self) {
        self.eviction_epoch.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut guard) = self.inner.try_lock() {
            *guard = None;
        }
    }
}

type SlotRef = Arc<CacheSlot>;

#[derive(Default)]
pub(crate) struct TokenExchangeBroker {
    slots: Mutex<HashMap<TokenCacheKey, SlotRef>>,
    next_generation: AtomicU64,
}

impl EphemeralAuthCache for TokenExchangeBroker {
    fn evict_application(&self, app: ConnectorId) {
        let removed: Vec<SlotRef> = {
            let mut map = self
                .slots
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            map.extract_if(|key, _| key.application_id == app)
                .map(|(_, slot)| slot)
                .collect()
        };
        for slot in removed {
            slot.mark_evicted();
        }
    }

    fn evict_credential(&self, credential: CredentialId) {
        let bare = credential.to_string();
        let prefixed = format!("cred_{bare}");
        let removed: Vec<SlotRef> = {
            let mut map = self
                .slots
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            map.extract_if(|key, _| key.credential_ref == prefixed || key.credential_ref == bare)
                .map(|(_, slot)| slot)
                .collect()
        };
        for slot in removed {
            slot.mark_evicted();
        }
    }

    fn clear(&self) {
        let removed: Vec<SlotRef> = {
            let mut map = self
                .slots
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            map.drain().map(|(_, slot)| slot).collect()
        };
        for slot in removed {
            slot.mark_evicted();
        }
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl TokenExchangeBroker {
    fn slot_for(&self, key: &TokenCacheKey) -> SlotRef {
        let mut map = self
            .slots
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.entry(key.clone())
            .or_insert_with(|| Arc::new(CacheSlot::default()))
            .clone()
    }

    pub(crate) async fn invalidate_on_unauthorized(
        &self,
        key: &TokenCacheKey,
        observed_generation: u64,
    ) {
        let slot = {
            let map = self
                .slots
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            map.get(key).cloned()
        };
        let Some(slot) = slot else {
            return;
        };
        let mut guard = slot.inner.lock().await;
        if let Some(cached) = guard.as_mut()
            && cached.generation == observed_generation
            && tokio::time::Instant::now().saturating_duration_since(cached.fetched_at)
                >= UNAUTHORIZED_REFRESH_COOLDOWN
        {
            cached.stale = true;
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn acquire_token(
        &self,
        state: &crate::AppState,
        app: &Application,
        spec: &TokenExchangeSpec,
        target: &Target,
        dialer: &ConnectionDialer,
        auth_timeout: Duration,
        force_refresh: bool,
    ) -> Result<ResolvedExchangedToken, DomainError> {
        let versions = match state.store.application_credential_versions(app).await {
            Ok(v) => v,
            Err(err) => {
                self.evict_application(app.id);
                return Err(err);
            }
        };
        let cred_ref = app
            .credential_bindings
            .get("primary")
            .ok_or_else(|| invalid("token_exchange requires a bound primary credential"))?;
        let cred_version = versions
            .get("primary")
            .ok_or_else(|| invalid("token_exchange primary credential could not be resolved"))?;

        let key = TokenCacheKey {
            application_id: app.id,
            config_version: app.config_version,
            credential_ref: cred_ref.clone(),
            credential_version: cred_version.clone(),
        };
        let slot = self.slot_for(&key);
        let mut guard = slot.inner.lock().await;
        let epoch_before = slot.eviction_epoch.load(Ordering::Acquire);

        if !force_refresh
            && epoch_before == 0
            && let Some(cached) = guard.as_ref()
            && !cached.stale
            && tokio::time::Instant::now() < cached.refresh_at
        {
            return Ok(ResolvedExchangedToken {
                cache_key: key,
                generation: cached.generation,
                access_token: cached.access_token.clone(),
                long_lived_secret: cached.long_lived_secret.clone(),
            });
        }

        let mut material = state.resolved_application_secrets(app).await?;
        let primary = material.remove("primary");
        spec.validate_credential(primary.as_ref())?;
        let Some(CredentialData::AccessKey {
            access_key_id,
            secret_access_key,
            ..
        }) = primary
        else {
            return Err(invalid("token_exchange requires an access_key credential"));
        };
        let client_id = Zeroizing::new(access_key_id.trim().to_owned());
        let client_secret = Zeroizing::new(secret_access_key.trim().to_owned());

        let (endpoint, stream): (NetworkEndpoint, Box<dyn ConnectionStream>) =
            if let Some(configured_ep) = &spec.cross_origin {
                let approved = app
                    .network_bindings
                    .get("token_endpoint")
                    .ok_or_else(|| invalid("Missing approved token_endpoint network binding"))?;
                let endpoint = NetworkEndpoint {
                    host: approved.host.clone(),
                    port: approved.port,
                };
                if endpoint != *configured_ep {
                    return Err(invalid(
                        "token_endpoint network binding does not match configured host/port",
                    ));
                }
                let token_target = Target {
                    endpoint: endpoint.clone(),
                    database: None,
                    tls: true,
                    ca_pem: target.ca_pem.clone(),
                    route: target.route.clone(),
                };
                let s = tokio::time::timeout(
                    auth_timeout,
                    http::connect_https_target(&token_target, dialer, None),
                )
                .await
                .map_err(|_| exchange_failed())??;
                (endpoint, s)
            } else {
                let s = tokio::time::timeout(
                    auth_timeout,
                    http::connect(app, target, dialer, material.remove("tls_client")),
                )
                .await
                .map_err(|_| exchange_failed())??;
                (target.endpoint.clone(), s)
            };

        let request = spec.build_exchange_http_request(&endpoint, &client_id, &client_secret)?;
        let raw_response = tokio::time::timeout(auth_timeout, async move {
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .map_err(|_| exchange_failed())?;
            let _driver = AbortOnDrop(tokio::spawn(async move {
                let _ = conn.await;
            }));
            let resp = sender
                .send_request(request)
                .await
                .map_err(|_| exchange_failed())?;
            // Reject all 3xx redirects and non-2xx responses (fail-closed).
            if resp.status().is_redirection() || !resp.status().is_success() {
                return Err(exchange_failed());
            }
            let identity_encoding = resp
                .headers()
                .get_all(header::CONTENT_ENCODING)
                .iter()
                .all(|v| v.as_bytes().eq_ignore_ascii_case(b"identity"));
            if !identity_encoding {
                return Err(exchange_failed());
            }
            let collected = Limited::new(resp.into_body(), MAX_TOKEN_RESPONSE_BYTES)
                .collect()
                .await
                .map_err(|_| exchange_failed())?;
            Ok::<Bytes, DomainError>(collected.to_bytes())
        })
        .await
        .map_err(|_| exchange_failed())??;

        let (access_token, ttl_secs) = spec.parse_exchange_response(&raw_response)?;
        let now = tokio::time::Instant::now();
        let refresh_at = now + compute_refresh_after(ttl_secs);
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed) + 1;

        // If a revocation / rotation occurred while this exchange was in flight, never publish
        // the pre-revocation token into the slot and re-verify current credential availability!
        if slot.eviction_epoch.load(Ordering::Acquire) != epoch_before {
            *guard = None;
            state.store.application_credential_versions(app).await?;
        } else {
            *guard = Some(CachedToken {
                access_token: access_token.clone(),
                long_lived_secret: client_secret.clone(),
                fetched_at: now,
                refresh_at,
                generation,
                stale: false,
            });
        }

        Ok(ResolvedExchangedToken {
            cache_key: key,
            generation,
            access_token,
            long_lived_secret: client_secret,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn app_with_token_exchange(te: Value) -> Application {
        let now = time::OffsetDateTime::now_utc();
        Application {
            id: ConnectorId::new(),
            workspace_id: veilway_domain::WorkspaceId::new(),
            name: "Token exchange fixture".into(),
            type_id: "http-tunnel".into(),
            config_schema_version: 1,
            config: json!({
                "scheme": "https",
                "host": "open.feishu.cn",
                "port": 443,
                "allowed_path_prefix": "/",
                "authentication": "token_exchange",
                "token_exchange": te,
            }),
            credential_bindings: Default::default(),
            network_bindings: Default::default(),
            operations: vec![],
            policy: Default::default(),
            config_version: 1,
            connection_state: Default::default(),
            legacy_kind: None,
            owner_user_id: None,
            created_by: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn rfc6749_basic_auth_form_urlencodes_special_characters_before_base64() {
        let app = app_with_token_exchange(json!({
            "preset": "oauth2_client_credentials",
            "path": "/oauth/token",
            "scope": "orders:read orders:write"
        }));
        let spec = TokenExchangeSpec::from_application(&app).unwrap();
        let req = spec
            .build_exchange_http_request(
                &NetworkEndpoint {
                    host: "sso.example.test".into(),
                    port: 443,
                },
                "id:with+special%chars",
                "sec&ret/1=2",
            )
            .unwrap();
        let auth = req.headers()[header::AUTHORIZATION].to_str().unwrap();
        let b64 = auth.strip_prefix("Basic ").unwrap();
        let decoded = String::from_utf8(STANDARD.decode(b64).unwrap()).unwrap();
        assert_eq!(decoded, "id%3Awith%2Bspecial%25chars:sec%26ret%2F1%3D2");
        assert_eq!(req.headers()[header::HOST], "sso.example.test");
    }

    #[test]
    fn presets_parse_feishu_wecom_and_dingtalk_responses_and_reject_http200_error_codes() {
        let feishu_app = app_with_token_exchange(json!({"preset": "feishu_internal"}));
        let feishu = TokenExchangeSpec::from_application(&feishu_app).unwrap();
        let (tok, ttl) = feishu
            .parse_exchange_response(
                br#"{"code":0,"msg":"ok","tenant_access_token":"t-feishu_valid_token_123","expire":7140}"#,
            )
            .unwrap();
        assert_eq!(tok.as_str(), "t-feishu_valid_token_123");
        assert_eq!(ttl, 7140);
        // Feishu 2h TTL -> refreshes 300s before expiry (inside Feishu's <30m fresh-issuance window).
        assert_eq!(compute_refresh_after(7200), Duration::from_secs(6900));
        assert!(
            feishu
                .parse_exchange_response(br#"{"code":10003,"msg":"invalid app_secret"}"#)
                .is_err()
        );

        let wecom_app = app_with_token_exchange(json!({"preset": "wecom_corp"}));
        let wecom = TokenExchangeSpec::from_application(&wecom_app).unwrap();
        assert!(
            wecom
                .parse_exchange_response(br#"{"errcode":40013,"errmsg":"invalid corpid"}"#)
                .is_err()
        );
        let (wtok, wttl) = wecom
            .parse_exchange_response(
                br#"{"errcode":0,"errmsg":"ok","access_token":"wecom_access_tok_987654","expires_in":7200}"#,
            )
            .unwrap();
        assert_eq!(wtok.as_str(), "wecom_access_tok_987654");
        assert_eq!(wttl, 7200);

        let ding_app = app_with_token_exchange(json!({"preset": "dingtalk_internal"}));
        let ding = TokenExchangeSpec::from_application(&ding_app).unwrap();
        let (dtok, dttl) = ding
            .parse_exchange_response(br#"{"accessToken":"ding_token_abcdef1234","expireIn":7200}"#)
            .unwrap();
        assert_eq!(dtok.as_str(), "ding_token_abcdef1234");
        assert_eq!(dttl, 7200);
        let mut headers = HeaderMap::new();
        let uri: Uri = "/v1.0/robot/oToMessages/batchSend".parse().unwrap();
        ding.apply_exchanged_token(
            &uri,
            &mut headers,
            &ResolvedExchangedToken {
                cache_key: TokenCacheKey {
                    application_id: ConnectorId::new(),
                    config_version: 1,
                    credential_ref: "cred_1".into(),
                    credential_version: "v1".into(),
                },
                generation: 1,
                access_token: dtok,
                long_lived_secret: Zeroizing::new("ding_app_secret".into()),
            },
        )
        .unwrap();
        assert_eq!(
            headers["x-acs-dingtalk-access-token"],
            "ding_token_abcdef1234"
        );
    }

    #[test]
    fn rejects_session_token_on_token_exchange_and_path_traversal() {
        let app = app_with_token_exchange(json!({"preset": "feishu_internal"}));
        let spec = TokenExchangeSpec::from_application(&app).unwrap();
        let sts_cred = CredentialData::AccessKey {
            access_key_id: "cli_123".into(),
            secret_access_key: "sec_456".into(),
            session_token: Some("sts_not_allowed".into()),
        };
        assert!(spec.validate_credential(Some(&sts_cred)).is_err());

        let bad_path_app = app_with_token_exchange(json!({
            "preset": "oauth2_client_credentials",
            "path": "/oauth/../admin/token"
        }));
        assert!(TokenExchangeSpec::from_application(&bad_path_app).is_err());
    }

    #[test]
    fn broker_evicts_cached_slots_on_application_and_credential_revocation_events() {
        let broker = TokenExchangeBroker::default();
        let app_id = ConnectorId::new();
        let other_app = ConnectorId::new();
        let cred_id = CredentialId::new();
        let key1 = TokenCacheKey {
            application_id: app_id,
            config_version: 1,
            credential_ref: format!("cred_{cred_id}"),
            credential_version: "v1".into(),
        };
        let key2 = TokenCacheKey {
            application_id: other_app,
            config_version: 1,
            credential_ref: format!("cred_{cred_id}"),
            credential_version: "v1".into(),
        };
        let slot1 = broker.slot_for(&key1);
        let slot2 = broker.slot_for(&key2);
        let now = tokio::time::Instant::now();
        *slot1.inner.try_lock().unwrap() = Some(CachedToken {
            access_token: Zeroizing::new("tok_app_1_secret".into()),
            long_lived_secret: Zeroizing::new("long_secret".into()),
            fetched_at: now,
            refresh_at: now + Duration::from_secs(3600),
            generation: 1,
            stale: false,
        });
        *slot2.inner.try_lock().unwrap() = Some(CachedToken {
            access_token: Zeroizing::new("tok_app_2_secret".into()),
            long_lived_secret: Zeroizing::new("long_secret".into()),
            fetched_at: now,
            refresh_at: now + Duration::from_secs(3600),
            generation: 2,
            stale: false,
        });

        broker.evict_application(app_id);
        assert!(slot1.inner.try_lock().unwrap().is_none());
        assert_eq!(slot1.eviction_epoch.load(Ordering::Acquire), 1);
        assert!(slot2.inner.try_lock().unwrap().is_some());

        // Even while an in-flight task holds `slot2.inner`, eviction bumps `eviction_epoch`
        // so the holder detects revocation before publishing a pre-revocation token.
        let held_guard = slot2.inner.try_lock().unwrap();
        broker.evict_credential(cred_id);
        assert_eq!(slot2.eviction_epoch.load(Ordering::Acquire), 1);
        drop(held_guard);
        assert!(broker.slots.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn unauthorized_invalidation_respects_30s_cooldown_and_generation_cas() {
        let broker = TokenExchangeBroker::default();
        let key = TokenCacheKey {
            application_id: ConnectorId::new(),
            config_version: 1,
            credential_ref: "cred_abc".into(),
            credential_version: "v1".into(),
        };
        let slot = broker.slot_for(&key);
        let now = tokio::time::Instant::now();
        *slot.inner.lock().await = Some(CachedToken {
            access_token: Zeroizing::new("tok_fresh_123456".into()),
            long_lived_secret: Zeroizing::new("secret".into()),
            fetched_at: now,
            refresh_at: now + Duration::from_secs(3600),
            generation: 7,
            stale: false,
        });

        // Freshly fetched (< 30s) must NOT be invalidated by a 401 storm.
        broker.invalidate_on_unauthorized(&key, 7).await;
        assert!(!slot.inner.lock().await.as_ref().unwrap().stale);

        // Once >= 30s old, matching generation marks stale, while wrong generation does not.
        slot.inner.lock().await.as_mut().unwrap().fetched_at = now - Duration::from_secs(31);
        broker.invalidate_on_unauthorized(&key, 6).await;
        assert!(!slot.inner.lock().await.as_ref().unwrap().stale);
        broker.invalidate_on_unauthorized(&key, 7).await;
        assert!(slot.inner.lock().await.as_ref().unwrap().stale);
    }
}
