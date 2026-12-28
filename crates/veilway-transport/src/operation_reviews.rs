//! Live approvals belong to one waiting channel. Dropping it invalidates the id.
use crate::{
    AppState,
    connection_lifecycle::CommandScope,
    error::{ApiError, request_id_from},
    workspace_sharing::HumanActor,
};
use axum::{
    Extension, Json,
    extract::{Path, State},
    http::{HeaderMap, header},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, Mutex, Weak},
    time::Duration,
};
use tokio::{sync::oneshot, time::Instant};
use uuid::Uuid;
use veilway_domain::{DomainError, UserId, WorkspaceId, controlled_shell::Action};
use veilway_persistence::{AdminMutationContext, DatabaseStore};

#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum Choice {
    Once,
    TenMinutes,
    Reject,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Answer {
    decision: Choice,
}
struct Pending {
    store: Weak<DatabaseStore>,
    session: Uuid,
    workspace: WorkspaceId,
    owner: Option<UserId>,
    until: Instant,
    details: Value,
    tx: oneshot::Sender<(Choice, String)>,
}
impl Pending {
    fn visible(
        &self,
        state: &AppState,
        ws: WorkspaceId,
        actor: &Option<Extension<HumanActor>>,
    ) -> bool {
        self.until > Instant::now()
            && self.workspace == ws
            && self.store.ptr_eq(&Arc::downgrade(&state.store))
            && match actor {
                Some(actor) => Some(actor.0.0) == self.owner,
                None => matches!(state.admin_auth, crate::admin_auth::AdminAuth::Oidc(_)),
            }
    }
}
static QUEUE: LazyLock<Mutex<HashMap<Uuid, Pending>>> = LazyLock::new(Mutex::default);
struct Waiting(Uuid);
impl Drop for Waiting {
    fn drop(&mut self) {
        QUEUE.lock().unwrap().remove(&self.0);
    }
}

pub(crate) async fn list(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    actor: Option<Extension<HumanActor>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, request_id_from(&headers)))?;
    let mut items = QUEUE
        .lock()
        .unwrap()
        .values()
        .filter(|p| p.visible(&state, ws.id, &actor))
        .map(|p| p.details.clone())
        .collect::<Vec<_>>();
    items.sort_by_key(|v| v["expires_at"].as_i64());
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(items)).into_response())
}
pub(crate) async fn decide(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, Uuid)>,
    actor: Option<Extension<HumanActor>>,
    Extension(context): Extension<AdminMutationContext>,
    headers: HeaderMap,
    Json(answer): Json<Answer>,
) -> Result<Json<Value>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(fail)?;
    let missing = || {
        fail(DomainError::capability_denied(
            "Review unavailable or expired",
        ))
    };
    let mut queue = QUEUE.lock().unwrap();
    if !queue
        .get(&id)
        .is_some_and(|p| p.visible(&state, ws.id, &actor))
    {
        return Err(missing());
    }
    if matches!(answer.decision, Choice::TenMinutes) && queue[&id].details["reusable"] != true {
        return Err(missing());
    }
    let pending = queue.remove(&id).ok_or_else(missing)?;
    pending
        .tx
        .send((answer.decision, context.subject))
        .map_err(|_| missing())?;
    Ok(Json(json!({"accepted":true})))
}

// Only a deterministic rule can grant access. Model feedback can add
// an approval requirement or veto an operation, never remove a requirement.
fn automatic(mandatory: bool, risk: &str) -> Option<bool> {
    match risk {
        "high" => Some(false),
        "low" | "off" if !mandatory => Some(true),
        _ => None,
    }
}
pub(crate) struct Session {
    id: Uuid,
    grants: Mutex<HashMap<String, (Instant, Uuid, String)>>,
    counts: Mutex<[u32; 2]>,
}
pub(crate) struct Verdict {
    pub allowed: bool,
    pub reason: &'static str,
    pub evidence: Value,
}
impl Session {
    pub fn new(id: Uuid) -> Self {
        Self {
            id,
            grants: Mutex::default(),
            counts: Mutex::default(),
        }
    }
    pub fn rejected(&self) {
        let mut counts = self.counts.lock().unwrap();
        counts[1] = counts[1].saturating_add(1);
    }
    pub async fn review(&self, scope: &CommandScope, action: &Action, ai: bool) -> Verdict {
        let counts = {
            let mut c = self.counts.lock().unwrap();
            c[0] = c[0].saturating_add(1);
            *c
        };
        let risk = if ai {
            classify(action, counts).await.unwrap_or("unavailable")
        } else {
            "off"
        };
        let mut evidence = json!({"group":action.group,"ai":risk});
        let result = |allowed: bool, reason: &'static str, mut evidence: Value| {
            if !allowed {
                self.rejected();
            }
            evidence["decision"] = json!(reason);
            Verdict {
                allowed,
                reason,
                evidence,
            }
        };
        if let Some(allow) = automatic(action.approval, risk) {
            return result(
                allow,
                if allow { "policy_allow" } else { "ai_denied" },
                evidence,
            );
        }
        // Never reuse a waiver after escalation or a change in model availability.
        let reusable = scope.app.type_id == "ssh-tunnel";
        let key = format!("{}:{}", risk, action.command);
        {
            let mut grants = self.grants.lock().unwrap();
            grants.retain(|_, (until, _, _)| *until > Instant::now());
            if let Some((_, id, actor)) = grants.get(&key) {
                evidence["id"] = json!(id);
                evidence["reviewer"] = json!(actor);
                return result(true, "approval_reused", evidence);
            }
        }
        let id = Uuid::new_v4();
        evidence["id"] = json!(id);
        let (tx, rx) = oneshot::channel();
        let until = Instant::now() + Duration::from_secs(60);
        let app = &scope.app;
        let target = scope
            .asset
            .as_ref()
            .map(|a| format!("{} · {}@{}", a.name, a.account, a.address))
            .unwrap_or_else(|| {
                let jump = &app.config["jumpserver"];
                if let Some(asset) = jump["asset_id"].as_str() {
                    format!("{}@{}", jump["account"].as_str().unwrap_or_default(), asset)
                } else {
                    format!(
                        "{}@{}:{}",
                        app.config["user"].as_str().unwrap_or_default(),
                        app.config["host"].as_str().unwrap_or_default(),
                        app.config["port"].as_u64().unwrap_or(22)
                    )
                }
            });
        let target = if reusable {
            target
        } else {
            app.type_id.clone()
        };
        let details = json!({"reusable":reusable,"id":id,"session":self.id,"device":scope.grants.borrow().principal.agent_id,"application":app.name,"revision":app.config_version,"target":target,
            "group":action.group,"command":action.command,"ai":risk,"expires_at":time::OffsetDateTime::now_utc().unix_timestamp()+60});
        {
            let mut q = QUEUE.lock().unwrap();
            if q.len() >= 256 || q.values().filter(|p| p.session == self.id).count() >= 8 {
                return result(false, "review_busy", evidence);
            }
            q.insert(
                id,
                Pending {
                    store: Arc::downgrade(&scope.state.store),
                    session: self.id,
                    workspace: app.workspace_id,
                    owner: app.owner_user_id,
                    until,
                    details,
                    tx,
                },
            );
        }
        let _waiting = Waiting(id);
        let Ok(Ok((choice, actor))) = tokio::time::timeout_at(until, rx).await else {
            return result(false, "review_timeout", evidence);
        };
        evidence["reviewer"] = json!(actor);
        match choice {
            Choice::Reject => result(false, "review_rejected", evidence),
            Choice::Once => result(true, "approved_once", evidence),
            Choice::TenMinutes => {
                let mut grants = self.grants.lock().unwrap();
                if grants.len() >= 128 {
                    return result(false, "review_busy", evidence);
                }
                grants.insert(key, (Instant::now() + Duration::from_secs(600), id, actor));
                result(true, "approved_10m", evidence)
            }
        }
    }
}

// No client text, asset names, credentials, service identifiers or output leave the gateway.
async fn classify(action: &Action, counts: [u32; 2]) -> Option<&'static str> {
    let url = std::env::var("VEILWAY_REVIEW_URL").ok()?;
    let model = std::env::var("VEILWAY_REVIEW_MODEL").ok()?;
    let key = std::env::var("VEILWAY_REVIEW_KEY").ok();
    static LIMIT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(16);
    let _permit = LIMIT.try_acquire().ok()?;
    infer(&url, &model, key.as_deref(), metadata(action, counts)).await
}
fn metadata(action: &Action, counts: [u32; 2]) -> Value {
    json!({"group":action.group,"requires_approval":action.approval,"requests":counts[0],"prior_denials":counts[1]})
}
async fn infer(url: &str, model: &str, key: Option<&str>, data: Value) -> Option<&'static str> {
    let url = url::Url::parse(url).ok()?;
    if !url.username().is_empty()
        || url.password().is_some()
        || model.trim().is_empty()
        || !(url.scheme() == "https"
            || (url.scheme() == "http" && matches!(url.host_str(), Some("127.0.0.1" | "[::1]"))))
    {
        return None;
    }
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(4))
        .build()
        .ok()?;
    let mut req=client.post(url).json(&json!({"model":model,"temperature":0,"max_tokens":12,"messages":[
        {"role":"system","content":"Review database, Redis, HTTP or SSH operation group metadata. Low for routine diagnostics, medium for changes or unusual behavior, high for clear abuse. Respond with exactly low, medium, or high."},
        {"role":"user","content":data.to_string()}]}));
    if let Some(key) = key {
        req = req.bearer_auth(key);
    }
    let mut response = req.send().await.ok()?;
    if !response.status().is_success() {
        return None;
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if bytes.len() + chunk.len() > 16384 {
            return None;
        }
        bytes.extend_from_slice(&chunk);
    }
    let v: Value = serde_json::from_slice(&bytes).ok()?;
    match v["choices"][0]["message"]["content"].as_str()?.trim() {
        "low" => Some("low"),
        "medium" => Some("medium"),
        "high" => Some("high"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_cannot_override_human_review() {
        for risk in ["off", "low", "medium", "unavailable", "invalid"] {
            assert_eq!(automatic(true, risk), None);
        }
        for risk in ["medium", "unavailable", "invalid"] {
            assert_eq!(automatic(false, risk), None);
        }
        assert_eq!(automatic(false, "low"), Some(true));
        assert_eq!(automatic(false, "high"), Some(false));
        assert_eq!(automatic(true, "high"), Some(false));
    }

    #[tokio::test]
    async fn compatible_model_receives_only_operation_categories() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/v1/chat/completions",
            listener.local_addr().unwrap()
        );
        let router=axum::Router::new().route("/v1/chat/completions",axum::routing::post(|Json(body):Json<Value>|async move{
            let expected=json!({"group":"logs","requires_approval":false,"requests":2,"prior_denials":1}).to_string();
            let risk=if body["messages"][1]["content"]==expected&&!body.to_string().contains("secret.service"){
                body["model"].clone()
            }else{Value::Null};
            Json(json!({"choices":[{"message":{"content":risk}}]}))
        }));
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let data = metadata(
            &Action {
                group: "logs",
                command: "journalctl -u secret.service".into(),
                approval: false,
            },
            [2, 1],
        );
        for value in ["low", "medium", "high"] {
            assert_eq!(infer(&url, value, None, data.clone()).await, Some(value));
        }
        for value in ["low or high", "unexpected", ""] {
            assert_eq!(infer(&url, value, None, data.clone()).await, None);
        }
        assert_eq!(
            infer(&format!("{url}/missing"), "low", None, data).await,
            None
        );
        server.abort();
    }
}
