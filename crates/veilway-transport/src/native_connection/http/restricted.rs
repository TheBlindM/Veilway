//! A route must authorize the full request before an upstream request exists.
//! Restrict both sides to one bounded message, with no upgrade or redirects.
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use super::super::{
    AppState, native_routing,
    observers::truncate_utf8_summary,
    operation_guard::{Guard, Permit},
};
use super::{
    AbortOnDrop, RecordedUpload, RequestPlan, Target, contains_secret, filter_response_headers,
    upstream_failure,
};
use axum::{
    body::{Body, Bytes},
    http::{HeaderMap, Method, Request, Response, StatusCode, Uri, header},
    response::IntoResponse,
};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use serde::{
    Deserialize, Deserializer,
    de::{Error, MapAccess, Visitor},
};
use serde_json::Value;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{Semaphore, oneshot},
    time::timeout,
};
use veilway_connect::ConnectionStream;
use veilway_domain::{
    Application, DomainError, HttpRoute, HttpRoutePolicy, SessionActivityPayload,
};

const MAX_BODY: usize = 256 * 1024;
const MAX_RESPONSE: usize = 8 * 1024 * 1024;
static CAPACITY: Semaphore = Semaphore::const_new(12);
type Denial = &'static str;

// Activity metadata stays separate from the raw entity streams. Never read
// headers or the credential-injected RequestPlan into the activity.
fn request_activity(
    config: &Value,
    method: Option<&'static str>,
    uri: &Uri,
    limit: usize,
) -> SessionActivityPayload {
    let path = super::request_path(uri, true);
    SessionActivityPayload::HttpRequest {
        method: method.unwrap_or("OTHER").into(),
        path: truncate_utf8_summary(path.as_bytes(), limit, false).0,
        route_id: "configured_path".into(),
        authentication: super::authentication_kind(config).into(),
        status: None,
        outcome: "interrupted".into(),
        bytes_in: 0,
        bytes_out: 0,
        latency_ms: 0,
    }
}

fn response_activity(activity: Option<&mut SessionActivityPayload>, code: StatusCode, bytes: u64) {
    if let Some(SessionActivityPayload::HttpRequest {
        status, bytes_out, ..
    }) = activity
    {
        *status = Some(code.as_u16());
        *bytes_out = bytes;
    }
}

struct Fields(BTreeMap<String, Value>);
impl<'de> Deserialize<'de> for Fields {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Flat;
        impl<'de> Visitor<'de> for Flat {
            type Value = Fields;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a flat JSON object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut input: A) -> Result<Fields, A::Error> {
                let mut fields = BTreeMap::new();
                while let Some((key, value)) = input.next_entry::<String, Value>()? {
                    if fields.len() >= 32
                        || value.is_array()
                        || value.is_object()
                        || fields.insert(key, value).is_some()
                    {
                        return Err(A::Error::custom("invalid field"));
                    }
                }
                Ok(Fields(fields))
            }
        }
        d.deserialize_map(Flat)
    }
}

fn canonical_body(route: &HttpRoute, headers: &HeaderMap, raw: &[u8]) -> Result<Bytes, Denial> {
    if raw.is_empty() {
        return Ok(Bytes::new());
    }
    if route.body_fields.is_empty()
        || !headers
            .get(header::CONTENT_TYPE)
            .and_then(|h| h.to_str().ok())
            .is_some_and(|h| {
                h.eq_ignore_ascii_case("application/json")
                    || h.eq_ignore_ascii_case("application/json; charset=utf-8")
            })
    {
        return Err("BODY_DENIED");
    }
    let Fields(fields) = serde_json::from_slice(raw).map_err(|_| "BODY_DENIED")?;
    if !fields.keys().all(|k| route.body_fields.contains(k)) {
        return Err("BODY_DENIED");
    }
    Ok(Bytes::from(
        serde_json::to_vec(&fields).map_err(|_| "BODY_DENIED")?,
    ))
}

fn route<'a>(
    policy: &'a HttpRoutePolicy,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
) -> Result<(&'a HttpRoute, Uri), Denial> {
    if uri.scheme().is_some() || uri.authority().is_some() {
        return Err("ROUTE_DENIED");
    }
    let route = policy
        .routes
        .iter()
        .find(|r| r.method == method.as_str() && r.path == uri.path())
        .ok_or("ROUTE_DENIED")?;
    for name in headers.keys() {
        if !matches!(
            name.as_str(),
            "authorization"
                | "host"
                | "connection"
                | "content-length"
                | "content-type"
                | "user-agent"
                | "accept"
                | "accept-encoding"
                | "accept-language"
                | "sec-fetch-mode"
        ) || headers.get_all(name).iter().count() != 1
        {
            return Err("HEADER_DENIED");
        }
    }
    if let Some(connection) = headers.get(header::CONNECTION)
        && ![b"close".as_slice(), b"keep-alive"]
            .iter()
            .any(|h| connection.as_bytes().eq_ignore_ascii_case(h))
    {
        return Err("HEADER_DENIED");
    }
    let mut path = route.path.clone();
    if let Some(query) = uri.query() {
        let mut keys = BTreeSet::new();
        if query.is_empty() || query.len() > 8192 {
            return Err("PARAMETER_DENIED");
        }
        let mut writer = url::form_urlencoded::Serializer::new(String::new());
        for fragment in query.split('&') {
            let (key, value) = fragment.split_once('=').ok_or("PARAMETER_DENIED")?;
            if !route.query.iter().any(|k| k == key)
                || !keys.insert(key)
                || value.as_bytes().iter().enumerate().any(|(i, b)| {
                    *b == b'%'
                        && !value
                            .as_bytes()
                            .get(i + 1..i + 3)
                            .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit))
                })
            {
                return Err("PARAMETER_DENIED");
            }
            let (_, decoded) = url::form_urlencoded::parse(fragment.as_bytes())
                .next()
                .ok_or("PARAMETER_DENIED")?;
            if decoded.len() > 2048
                || decoded.contains(['&', ';', '#', '%', '\u{fffd}'])
                || decoded.chars().any(char::is_control)
            {
                return Err("PARAMETER_DENIED");
            }
            writer.append_pair(key, &decoded);
        }
        path.push('?');
        path.push_str(&writer.finish());
    }
    Ok((route, path.parse().map_err(|_| "ROUTE_DENIED")?))
}

struct Approved {
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
}
async fn approve<B>(
    request: Request<B>,
    config: &Value,
    policy: &HttpRoutePolicy,
    bytes_in: &mut u64,
) -> Result<Approved, Denial>
where
    B: hyper::body::Body<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let (parts, body) = request.into_parts();
    let (rule, uri) = route(policy, &parts.method, &parts.uri, &parts.headers)?;
    let limit = config["max_request_bytes"]
        .as_u64()
        .unwrap_or(MAX_BODY as u64)
        .min(MAX_BODY as u64) as usize;
    let body = body.map_frame(|frame| {
        if let Some(chunk) = frame.data_ref() {
            *bytes_in = bytes_in.saturating_add(chunk.len() as u64);
        }
        frame
    });
    let data = Limited::new(body, limit)
        .collect()
        .await
        .map_err(|_| "BODY_DENIED")?;
    if data.trailers().is_some() {
        return Err("BODY_DENIED");
    }
    let body = canonical_body(rule, &parts.headers, &data.to_bytes())?;
    if body.len() > limit {
        return Err("BODY_DENIED");
    }
    let mut headers = HeaderMap::new();
    if !body.is_empty() {
        headers.insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("application/json"),
        );
    }
    if let Some(accept) = parts.headers.get(header::ACCEPT) {
        headers.insert(header::ACCEPT, accept.clone());
    }
    Ok(Approved {
        method: parts.method,
        uri,
        headers,
        body,
    })
}

// The authorization gate must be released after the send, not held for a
// slow response. This stream accepts exactly one full HTTP request.
struct SingleWrite {
    stream: Box<dyn ConnectionStream>,
    permit: Option<Permit>,
    progress: RequestProgress,
    flushed: Option<oneshot::Sender<()>>,
}
// Hyper may flush headers before it writes a larger Full body. Release
// only after the entire reconstructed frame has reached the transport.
struct RequestProgress {
    header_end: usize,
    body_remaining: usize,
}
impl RequestProgress {
    fn advance(&mut self, mut sent: &[u8]) -> io::Result<()> {
        const END: &[u8; 4] = b"\r\n\r\n";
        while self.header_end < END.len() {
            let Some((&next, rest)) = sent.split_first() else {
                return Ok(());
            };
            sent = rest;
            self.header_end = if next == END[self.header_end] {
                self.header_end + 1
            } else {
                usize::from(next == END[0])
            };
        }
        self.body_remaining = self
            .body_remaining
            .checked_sub(sent.len())
            .ok_or(io::ErrorKind::InvalidData)?;
        Ok(())
    }
    fn complete(&self) -> bool {
        self.header_end == 4 && self.body_remaining == 0
    }
}
impl AsyncRead for SingleWrite {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}
impl AsyncWrite for SingleWrite {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.permit.is_none() {
            return Poll::Ready(Err(io::ErrorKind::PermissionDenied.into()));
        }
        let result = Pin::new(&mut self.stream).poll_write(cx, data);
        if let Poll::Ready(Ok(n)) = result {
            self.progress.advance(&data[..n])?;
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_flush(cx);
        if self.progress.complete() && matches!(result, Poll::Ready(Ok(()))) {
            self.permit.take();
            if let Some(tx) = self.flushed.take() {
                let _ = tx.send(());
            }
        }
        result
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

async fn exchange(
    stream: Box<dyn ConnectionStream>,
    permit: Permit,
    plan: RequestPlan,
    approved: Approved,
    limit: usize,
) -> Result<Response<Bytes>, DomainError> {
    let (tx, rx) = oneshot::channel();
    let io = SingleWrite {
        stream,
        permit: Some(permit),
        progress: RequestProgress {
            header_end: 0,
            body_remaining: approved.body.len(),
        },
        flushed: Some(tx),
    };
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .map_err(|_| upstream_failure())?;
    let _driver = AbortOnDrop(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let mut request = Request::new(Full::new(approved.body));
    *request.uri_mut() = plan.uri;
    *request.method_mut() = approved.method;
    *request.headers_mut() = plan.headers;
    let pending = sender.send_request(request);
    tokio::pin!(pending);
    let mut sent = rx;
    let early = timeout(Duration::from_millis(500), async {
        tokio::select! {
            result = &mut pending => {
                let response = result.map_err(|_| upstream_failure())?;
                sent.await.map_err(|_| upstream_failure())?;
                Ok(Some(response))
            },
            result = &mut sent => result.map(|_| None).map_err(|_| upstream_failure()),
        }
    })
    .await
    .map_err(|_| upstream_failure())??;
    let response = match early {
        Some(response) => response,
        None => pending.await.map_err(|_| upstream_failure())?,
    };
    let (mut parts, body) = response.into_parts();
    if parts.status.is_redirection()
        || parts.status.is_informational()
        || !parts
            .headers
            .get_all(header::CONTENT_ENCODING)
            .iter()
            .all(|h| h.as_bytes().eq_ignore_ascii_case(b"identity"))
    {
        return Err(upstream_failure());
    }
    parts.headers = filter_response_headers(&parts.headers, &plan.secrets)?;
    parts.headers.remove(header::LOCATION);
    let data = Limited::new(body, limit)
        .collect()
        .await
        .map_err(|_| upstream_failure())?
        .to_bytes();
    if contains_secret(&data, &plan.secrets) {
        return Err(upstream_failure());
    }
    Ok(Response::from_parts(parts, data))
}

async fn deny(guard: &mut Guard, method: Option<&'static str>, reason: Denial) -> Response<Body> {
    response_activity(guard.activity_mut(), StatusCode::FORBIDDEN, 0);
    let Ok(permit) = guard.begin("http_request", method, Some(reason)).await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    (
        StatusCode::FORBIDDEN,
        axum::Json(serde_json::json!({"reason":reason,"operation_id":permit.id})),
    )
        .into_response()
}

pub(in super::super) async fn handle(
    request: Request<Incoming>,
    state: &AppState,
    app: &Application,
    target: &Target,
    policy: &HttpRoutePolicy,
    guard: &mut Guard,
) -> Response<Body> {
    let method = [
        "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT",
    ]
    .into_iter()
    .find(|m| request.method().as_str() == *m);
    if let Some(limit) = guard.activity_limit() {
        guard.set_activity(request_activity(&app.config, method, request.uri(), limit));
    }
    let Ok(_capacity) = CAPACITY.try_acquire() else {
        return deny(guard, method, "QUERY_LIMIT").await;
    };
    // Read only what the policy path would otherwise consume. Keep the
    // original entity, including rejected JSON and the frame crossing the
    // limit, before canonicalization and without copying request headers.
    let capture = &*guard;
    let (parts, body) = request.into_parts();
    let Ok(body) = RecordedUpload::new(
        body,
        capture.activity_limit().is_some(),
        Box::new(move |bytes| {
            Box::pin(async move { capture.record_content("http_request", &bytes).await })
        }),
    )
    .await
    else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let request = Request::from_parts(parts, body);
    let mut received = 0;
    let approval = timeout(
        Duration::from_secs(10),
        approve(request, &app.config, policy, &mut received),
    )
    .await;
    if let Some(SessionActivityPayload::HttpRequest { bytes_in, .. }) = guard.activity_mut() {
        *bytes_in = received;
    }
    let approved = match approval {
        Ok(Ok(v)) => v,
        Ok(Err(reason)) => return deny(guard, method, reason).await,
        Err(_) => return deny(guard, method, "TIMEOUT").await,
    };
    let group = match approved.method.as_str() {
        "GET" | "HEAD" => "read",
        "POST" => "post",
        "PUT" | "PATCH" => "update",
        "DELETE" => "delete",
        _ => return deny(guard, method, "ROUTE_DENIED").await,
    };
    match guard
        .review_groups(
            &[group],
            format!("{} {}", approved.method, approved.uri.path()),
        )
        .await
    {
        Ok(Some(reason)) => return deny(guard, method, reason).await,
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        Ok(None) => {}
    }
    let Ok(mut material) = state.resolved_application_secrets(app).await else {
        return deny(guard, method, "ACCESS_REVOKED").await;
    };
    let Ok(plan) = RequestPlan::build(
        app,
        &target.endpoint,
        &approved.method,
        &approved.uri,
        &approved.headers,
        material.remove("primary"),
    ) else {
        return deny(guard, method, "ROUTE_DENIED").await;
    };
    if !approved.body.is_empty() && !plan.headers.contains_key(header::CONTENT_TYPE) {
        return deny(guard, method, "HEADER_DENIED").await;
    }
    let connected = timeout(Duration::from_secs(10), async {
        let dialer = native_routing::dialer(state, app.workspace_id).await?;
        super::connect(app, target, &dialer, material.remove("tls_client")).await
    })
    .await;
    let Ok(permit) = guard.begin("http_request", method, None).await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let id = permit.id;
    let max = app.config["max_response_bytes"]
        .as_u64()
        .unwrap_or(MAX_RESPONSE as u64)
        .min(MAX_RESPONSE as u64) as usize;
    let (response, outcome, bytes) = if let Ok(Ok(stream)) = connected {
        match timeout(
            Duration::from_secs(30),
            exchange(stream, permit, plan, approved, max),
        )
        .await
        {
            Ok(Ok(response)) => {
                // exchange validates the bounded entity and credential echoes
                // first. Record the same bytes on HTTP errors as on success.
                let len = response.body().len() as u64;
                if guard
                    .record_content("http_response", response.body())
                    .await
                    .is_err()
                {
                    response_activity(guard.activity_mut(), StatusCode::SERVICE_UNAVAILABLE, 0);
                    let _ = guard.finish(id, "interrupted", 0, 0).await;
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                }
                let result = match response.status().as_u16() {
                    401 | 403 => "upstream_denied",
                    200..=299 => "success",
                    _ => "upstream_error",
                };
                (response.map(Body::from), result, len)
            }
            _ => (StatusCode::BAD_GATEWAY.into_response(), "interrupted", 0),
        }
    } else {
        drop(permit);
        (StatusCode::BAD_GATEWAY.into_response(), "not_sent", 0)
    };
    response_activity(guard.activity_mut(), response.status(), bytes);
    if guard.finish(id, outcome, 0, bytes).await.is_err() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn original_entities_including_rejected_json_are_separate_from_safe_activity_metadata() {
        let policy = HttpRoutePolicy {
            kind: "http_routes".into(),
            routes: vec![HttpRoute {
                method: "POST".into(),
                path: "/orders".into(),
                query: vec!["id".into()],
                body_fields: vec!["name".into()],
            }],
        };
        let config = serde_json::json!({"authentication":"bearer","max_request_bytes":48});
        for (raw, permitted) in [
            (r#"{ "name" : "body-marker" }"#, true),
            (r#"{"forbidden":"body-marker"}"#, false),
            (
                r#"{"name":"oversized-body-marker-01234567890123456789"}"#,
                false,
            ),
        ] {
            let request = Request::builder()
                .method("POST")
                .uri("/orders?id=query-marker")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer header-marker")
                .body(Body::from(raw))
                .unwrap();
            let mut event = request_activity(&config, Some("POST"), request.uri(), 256);
            let mut entity = Vec::new();
            let (parts, body) = request.into_parts();
            let body = RecordedUpload::new(
                body,
                true,
                Box::new(|bytes| {
                    entity.extend_from_slice(&bytes);
                    Box::pin(std::future::ready(Ok(())))
                }),
            )
            .await
            .unwrap();
            let request = Request::from_parts(parts, body);
            let SessionActivityPayload::HttpRequest { bytes_in, .. } = &mut event else {
                unreachable!();
            };
            let result = approve(request, &config, &policy, bytes_in).await;
            assert_eq!(result.is_ok(), permitted);
            assert_eq!(entity, raw.as_bytes());
            if let Ok(approved) = result {
                assert_eq!(approved.body, r#"{"name":"body-marker"}"#);
            }
            let (status, bytes) = if permitted {
                (StatusCode::CREATED, 12)
            } else {
                (StatusCode::FORBIDDEN, 0)
            };
            response_activity(Some(&mut event), status, bytes);
            let data = serde_json::to_value(event).unwrap();
            assert_eq!(data["path"], "/orders?id");
            assert_eq!(data["method"], "POST");
            assert_eq!(data["authentication"], "bearer");
            assert_eq!(data["status"], status.as_u16());
            assert_eq!(data["bytes_in"], raw.len());
            assert_eq!(data["bytes_out"], bytes);
            assert!(!data.to_string().contains("marker"));
        }
    }

    #[test]
    fn rejected_request_activity_bounds_paths_and_hides_ambiguous_fragments() {
        let config = serde_json::json!({"authentication": "marker"});
        for (requested, expected) in [
            ("/orders?id=marker&status=marker", "/orders?id&status"),
            ("/orders?id=1&marker&%6darker=1&=marker", "/orders?id"),
            ("/orders%3Ftoken%3Dmarker", "[REDACTED]"),
            (
                "https://marker.invalid/orders?token=marker",
                "/orders?token",
            ),
        ] {
            let uri = requested.parse().unwrap();
            let mut event = request_activity(&config, None, &uri, 256);
            response_activity(Some(&mut event), StatusCode::FORBIDDEN, 0);
            let data = serde_json::to_value(event).unwrap();
            assert_eq!(data["method"], "OTHER");
            assert_eq!(data["path"], expected);
            assert_eq!(data["status"], 403);
            assert!(!data.to_string().contains("marker"));
        }
        let uri = format!("/{}", "a".repeat(500)).parse().unwrap();
        let event = request_activity(&config, Some("GET"), &uri, 256);
        assert!(matches!(event, SessionActivityPayload::HttpRequest {path, ..} if path.len()==256));
    }

    #[test]
    fn a_header_flush_does_not_release_a_partial_body() {
        let frame = b"POST / HTTP/1.1\r\ncontent-length: 5\r\n\r\nhello";
        for cut in 0..frame.len() {
            let mut progress = RequestProgress {
                header_end: 0,
                body_remaining: 5,
            };
            progress.advance(&frame[..cut]).unwrap();
            assert!(!progress.complete());
            progress.advance(&frame[cut..]).unwrap();
            assert!(progress.complete());
            assert!(progress.advance(b"another request").is_err());
        }
    }

    #[test]
    fn only_unambiguous_names_and_scalar_values_are_rebuilt() {
        let rule = HttpRoute {
            path: "/orders".into(),
            method: "POST".into(),
            query: vec!["id".into()],
            body_fields: vec!["status".into()],
        };
        let policy = HttpRoutePolicy {
            kind: "http_routes".into(),
            routes: vec![rule.clone()],
        };
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("application/json"),
        );
        for uri in [
            "/orders?id=%",
            "/orders?id=%250a",
            "/orders?id=%3B",
            "/orders?id=%26x=2",
            "/orders?id=1&id=1",
            "/orders?%69d=1",
            "https://localhost/orders",
        ] {
            assert!(route(&policy, &Method::POST, &uri.parse().unwrap(), &headers).is_err());
        }
        let uri = "/orders?id=qty%204".parse().unwrap();
        let (_, canonical) = route(&policy, &Method::POST, &uri, &headers).unwrap();
        assert_eq!(canonical.to_string(), "/orders?id=qty+4");
        for invalid in [
            r#"{"status":1,"st\u0061tus":2}"#,
            r#"{"status":[]}"#,
            r#"{"status":{}}"#,
        ] {
            assert!(canonical_body(&rule, &headers, invalid.as_bytes()).is_err());
        }
        headers.append(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("application/json"),
        );
        assert!(route(&policy, &Method::POST, &uri, &headers).is_err());
    }
}
