//! HTTP exact/template route and flat JSON request/response field allowlist guard (`ADR-0034`).

use std::collections::{BTreeMap, BTreeSet};

use axum::{
    body::Bytes,
    http::{HeaderMap, Method, StatusCode, Uri, header},
};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::{
    GuardedOperationRequest, GuardedSessionContext,
    policy::{
        DeniedObject, HttpGuardPolicy, HttpRouteRule, http_method_group, route_template_matches,
    },
};

const MAX_GUARDED_HTTP_BODY: usize = 256 * 1024;

pub enum HttpGuardEvaluation {
    Allowed {
        operation_id: Uuid,
        canonical_uri: Uri,
        canonical_body: Bytes,
        response_fields: Vec<String>,
    },
    Denied {
        operation_id: Uuid,
        status: StatusCode,
        reason: &'static str,
    },
    AbortSession(&'static str),
}

fn validate_flat_json_body(
    rule: &HttpRouteRule,
    headers: &HeaderMap,
    raw_body: &[u8],
) -> Result<Bytes, (&'static str, Option<DeniedObject>)> {
    if raw_body.is_empty() {
        return Ok(Bytes::new());
    }
    if rule.request_fields.is_empty() {
        return Err((
            "RESOURCE_DENIED",
            Some(DeniedObject::HttpField {
                location: "request_body".into(),
                field: "<non_empty_body>".into(),
            }),
        ));
    }
    let content_type_ok = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            let main = ct.split(';').next().unwrap_or_default().trim();
            main.eq_ignore_ascii_case("application/json")
        });
    if !content_type_ok {
        return Err(("BODY_DENIED", None));
    }
    let parsed: Value = serde_json::from_slice(raw_body).map_err(|_| ("BODY_DENIED", None))?;
    let Some(obj) = parsed.as_object() else {
        return Err(("BODY_DENIED", None));
    };
    if obj.len() > 32 {
        return Err(("BODY_DENIED", None));
    }
    let mut canonical = BTreeMap::new();
    for (key, value) in obj {
        if value.is_object() || value.is_array() {
            return Err((
                "BODY_DENIED",
                Some(DeniedObject::HttpField {
                    location: "request_body".into(),
                    field: key.clone(),
                }),
            ));
        }
        if !rule.request_fields.iter().any(|allowed| allowed == key) {
            return Err((
                "RESOURCE_DENIED",
                Some(DeniedObject::HttpField {
                    location: "request_body".into(),
                    field: key.clone(),
                }),
            ));
        }
        canonical.insert(key.clone(), value.clone());
    }
    let encoded = serde_json::to_vec(&canonical).map_err(|_| ("BODY_DENIED", None))?;
    Ok(Bytes::from(encoded))
}

fn match_and_canonicalize_route<'a>(
    policy: &'a HttpGuardPolicy,
    method: &Method,
    uri: &Uri,
) -> Result<(&'a HttpRouteRule, Uri), (&'static str, Option<DeniedObject>)> {
    if uri.scheme().is_some() || uri.authority().is_some() {
        return Err((
            "ROUTE_DENIED",
            Some(DeniedObject::HttpRoute {
                method: method.as_str().into(),
                path: uri.path().into(),
            }),
        ));
    }
    let Some(rule) = policy.routes.iter().find(|r| {
        r.method.eq_ignore_ascii_case(method.as_str())
            && route_template_matches(&r.path, uri.path())
    }) else {
        return Err((
            "RESOURCE_DENIED",
            Some(DeniedObject::HttpRoute {
                method: method.as_str().into(),
                path: uri.path().into(),
            }),
        ));
    };

    let mut clean_uri = uri.path().to_owned();
    if let Some(query) = uri.query()
        && !query.is_empty()
    {
        if query.len() > 8192 {
            return Err(("PARAMETER_DENIED", None));
        }
        let mut seen = BTreeSet::new();
        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        for pair in query.split('&') {
            let Some((raw_k, _)) = pair.split_once('=') else {
                return Err(("PARAMETER_DENIED", None));
            };
            let Some((decoded_k, decoded_v)) = url::form_urlencoded::parse(pair.as_bytes()).next()
            else {
                return Err(("PARAMETER_DENIED", None));
            };
            if decoded_k != raw_k || !seen.insert(decoded_k.to_string()) {
                return Err(("PARAMETER_DENIED", None));
            }
            if !rule
                .query_fields
                .iter()
                .any(|allowed| allowed == decoded_k.as_ref())
            {
                return Err((
                    "RESOURCE_DENIED",
                    Some(DeniedObject::HttpField {
                        location: "query".into(),
                        field: decoded_k.into_owned(),
                    }),
                ));
            }
            if decoded_v.len() > 2048 || decoded_v.chars().any(char::is_control) {
                return Err(("PARAMETER_DENIED", None));
            }
            serializer.append_pair(&decoded_k, &decoded_v);
        }
        clean_uri.push('?');
        clean_uri.push_str(&serializer.finish());
    }

    let parsed_uri: Uri = clean_uri.parse().map_err(|_| ("ROUTE_DENIED", None))?;
    Ok((rule, parsed_uri))
}

pub async fn evaluate_request(
    session: &GuardedSessionContext,
    policy: &HttpGuardPolicy,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    raw_body: &[u8],
) -> HttpGuardEvaluation {
    if !session.runtime.is_enabled() {
        return HttpGuardEvaluation::AbortSession("experimental_feature_disabled");
    }
    let Ok(_buf_permit) = session.acquire_buffer_budget(raw_body.len().max(1024)) else {
        return HttpGuardEvaluation::AbortSession("connection_budget_reached");
    };
    let group = http_method_group(method.as_str()).unwrap_or("read");
    let redacted_fallback_summary = crate::ai_reviewer::redact_operation_skeleton(
        "http",
        &format!(
            "{} {}{}",
            method.as_str(),
            uri.path(),
            uri.query().map(|q| format!("?{q}")).unwrap_or_default()
        ),
    );

    if raw_body.len() > MAX_GUARDED_HTTP_BODY {
        let res = session
            .evaluate_and_record(GuardedOperationRequest {
                protocol: "http",
                operation: "http_request",
                groups: &[group],
                statement_kind: Some(method.as_str()),
                summary_label: redacted_fallback_summary.clone(),
                raw_operation: Some(&redacted_fallback_summary),
                static_denial: Some("REQUEST_TOO_LARGE"),
                denied_object: None,
                reusable_ssh_command: false,
            })
            .await;
        return match res {
            Ok(eval) => HttpGuardEvaluation::Denied {
                operation_id: eval.operation_id,
                status: StatusCode::PAYLOAD_TOO_LARGE,
                reason: eval.denial.unwrap_or("REQUEST_TOO_LARGE"),
            },
            Err(stop) => HttpGuardEvaluation::AbortSession(stop),
        };
    }

    let static_check = match match_and_canonicalize_route(policy, method, uri) {
        Ok((rule, canonical_uri)) => match validate_flat_json_body(rule, headers, raw_body) {
            Ok(canonical_body) => Ok((rule, canonical_uri, canonical_body)),
            Err(denial) => Err(denial),
        },
        Err(denial) => Err(denial),
    };

    let (static_denial, denied_object, approved_parts) = match static_check {
        Ok(parts) => (None, None, Some(parts)),
        Err((code, obj)) => (Some(code), obj, None),
    };

    let template_label = if let Some((rule, _, _)) = &approved_parts {
        format!("{} {}", method.as_str(), rule.path)
    } else {
        crate::ai_reviewer::redact_operation_skeleton(
            "http",
            &format!("{} {}", method.as_str(), uri.path()),
        )
    };
    let template_skeleton = if let Some(q) = uri.query().filter(|q| !q.is_empty()) {
        let keys: Vec<String> = q
            .split('&')
            .filter_map(|kv| kv.split_once('=').map(|(k, _)| format!("{k}=?")))
            .collect();
        if keys.is_empty() {
            template_label.clone()
        } else {
            format!("{template_label}?{}", keys.join("&"))
        }
    } else {
        template_label.clone()
    };

    let eval = match session
        .evaluate_and_record(GuardedOperationRequest {
            protocol: "http",
            operation: "http_request",
            groups: &[group],
            statement_kind: Some(method.as_str()),
            summary_label: template_label,
            raw_operation: Some(&template_skeleton),
            static_denial,
            denied_object,
            reusable_ssh_command: false,
        })
        .await
    {
        Ok(eval) => eval,
        Err(stop) => return HttpGuardEvaluation::AbortSession(stop),
    };

    if let Some(reason) = eval.denial {
        return HttpGuardEvaluation::Denied {
            operation_id: eval.operation_id,
            status: StatusCode::FORBIDDEN,
            reason,
        };
    }

    let Some((rule, canonical_uri, canonical_body)) = approved_parts else {
        return HttpGuardEvaluation::Denied {
            operation_id: eval.operation_id,
            status: StatusCode::FORBIDDEN,
            reason: "RESOURCE_DENIED",
        };
    };

    HttpGuardEvaluation::Allowed {
        operation_id: eval.operation_id,
        canonical_uri,
        canonical_body,
        response_fields: rule.response_fields.clone(),
    }
}

/// Filter flat JSON response bodies to ONLY `allowed_fields` when `allowed_fields` is non-empty.
pub fn filter_response_body(
    allowed_fields: &[String],
    content_type: Option<&str>,
    body: Bytes,
) -> Result<Bytes, &'static str> {
    if allowed_fields.is_empty() || body.is_empty() {
        return Ok(body);
    }
    let is_json = content_type.is_some_and(|ct| {
        ct.split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .eq_ignore_ascii_case("application/json")
    });
    if !is_json {
        return Err("RESPONSE_NOT_JSON");
    }
    let parsed: Value = serde_json::from_slice(&body).map_err(|_| "RESPONSE_INVALID_JSON")?;
    let filter_obj = |obj: &Map<String, Value>| -> Result<Value, &'static str> {
        let mut out = Map::new();
        for field in allowed_fields {
            if let Some(val) = obj.get(field) {
                if val.is_object() || val.is_array() {
                    return Err("RESPONSE_NESTED_FIELD_DENIED");
                }
                out.insert(field.clone(), val.clone());
            }
        }
        Ok(Value::Object(out))
    };
    let filtered = match &parsed {
        Value::Object(obj) => filter_obj(obj)?,
        Value::Array(items) => {
            let mut arr = Vec::with_capacity(items.len());
            for item in items {
                let Some(obj) = item.as_object() else {
                    return Err("RESPONSE_INVALID_JSON");
                };
                arr.push(filter_obj(obj)?);
            }
            Value::Array(arr)
        }
        _ => return Err("RESPONSE_INVALID_JSON"),
    };
    let bytes = serde_json::to_vec(&filtered).map_err(|_| "RESPONSE_INVALID_JSON")?;
    Ok(Bytes::from(bytes))
}

pub fn denied_json_body(operation_id: Uuid, reason: &str) -> Value {
    let code = if reason.starts_with("VW_") {
        reason.to_owned()
    } else {
        format!("VW_{reason}")
    };
    json!({
        "error": {
            "code": code,
            "reason": reason,
            "operation_id": operation_id,
            "message": format!("{code} ({operation_id})")
        }
    })
}
