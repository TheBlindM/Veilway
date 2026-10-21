//! Trusted administrator checks. No Agent-facing arbitrary SSH connection API.
use crate::{
    AppState, admin,
    error::{ApiError, request_id_from},
};
use axum::{
    Extension, Json,
    extract::{Path, State},
    http::HeaderMap,
};
use serde::Deserialize;
use serde_json::{Value, json};
use veilway_credential::{CredentialRef, OutboundRequest};
use veilway_domain::{DomainError, ErrorCode, NetworkEndpoint};
use veilway_persistence::{AdminMutationContext, ssh_console::SshConsoleState};

pub async fn list(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<Value>>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(fail)?;
    let mut result = Vec::new();
    for (target, console) in state.store.list_ssh_console(ws.id).await.map_err(fail)? {
        let mut value = serde_json::to_value(admin::ssh_target_response(&target))
            .map_err(|_| fail(DomainError::internal()))?;
        value["created_by"] = serde_json::to_value(
            state
                .store
                .resource_creator(ws.id, target.id)
                .await
                .map_err(fail)?,
        )
        .map_err(|_| fail(DomainError::internal()))?;
        value["console_state"] =
            serde_json::to_value(console).map_err(|_| fail(DomainError::internal()))?;
        result.push(value);
    }
    Ok(Json(result))
}
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckRequest {
    #[serde(default)]
    replace_host_trust: bool,
    #[serde(default)]
    expected_version: Option<i64>,
}
pub async fn check(
    State(state): State<AppState>,
    Path((slug, name)): Path<(String, String)>,
    Extension(context): Extension<AdminMutationContext>,
    headers: HeaderMap,
    Json(body): Json<CheckRequest>,
) -> Result<Json<SshConsoleState>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(fail)?;
    let (target, console) = state
        .store
        .ssh_console_config(ws.id, &name)
        .await
        .map_err(fail)?;
    if body.expected_version.is_some_and(|v| v != console.version)
        || (body.replace_host_trust && body.expected_version.is_none())
    {
        return Err(fail(DomainError::new(
            ErrorCode::Conflict,
            "refresh SSH application before checking or updating trust",
        )));
    }
    Ok(Json(
        perform_check(
            &state,
            ws.id,
            target,
            console,
            body.replace_host_trust,
            &context,
        )
        .await
        .map_err(fail)?,
    ))
}

/// Run the owner-visible SSH check against the exact configuration that was
/// loaded. First-use host trust is pinned here, then the login is verified and
/// the result is recorded with the same configuration version. Shared by the
/// standalone check endpoint and proposal approval so both paths behave alike.
pub(crate) async fn perform_check(
    state: &AppState,
    workspace_id: veilway_domain::WorkspaceId,
    mut target: veilway_domain::SshTarget,
    mut console: SshConsoleState,
    replace_host_trust: bool,
    context: &AdminMutationContext,
) -> Result<SshConsoleState, DomainError> {
    let result = tokio::time::timeout(std::time::Duration::from_secs(12), async {
        let dialer =
            veilway_connect::ConnectionDialer::with_provider(state.proxy_credential.clone())
                .for_workspace(workspace_id);
        let endpoint = NetworkEndpoint {
            host: target.host.clone(),
            port: target.port,
        };
        if veilway_persistence::ssh_console::unknown_fingerprint(&target.host_key_sha256)
            || replace_host_trust
        {
            let fingerprint = dialer
                .discover_ssh_host_key(&endpoint, &target.connection_route)
                .await
                .map_err(|_| "无法建立 SSH 握手，请检查地址、端口及网络。")?;
            let (updated, checked) = state
                .store
                .pin_ssh_host(
                    &target,
                    console.version,
                    &fingerprint,
                    replace_host_trust,
                    context,
                )
                .await
                .map_err(|_| "连接配置已变化，请刷新后重试。")?;
            target = updated;
            console = checked;
        }
        let resolved = state
            .proxy_credential
            .execute_with_credential(
                &CredentialRef::new(&target.credential_ref),
                OutboundRequest {
                    workspace_id: Some(workspace_id),
                    operation: "resolve_secret".into(),
                    target: String::new(),
                    params: std::collections::BTreeMap::from([(
                        "credential_format".into(),
                        "ssh".into(),
                    )]),
                },
            )
            .await
            .map_err(|_| "无法读取登录凭证，请检查凭证类型与关联。")?;
        let secret = resolved
            .body
            .get("secret")
            .and_then(Value::as_str)
            .ok_or("登录凭证格式不匹配。")?;
        let connection = dialer
            .connect_ssh(
                &endpoint,
                &target.connection_route,
                &target.host_key_sha256,
                &target.user,
                target.authentication,
                secret,
            )
            .await
            .map_err(|error| {
                if error.message.contains("authentication") {
                    "登录认证失败，请检查账号或凭证。"
                } else if error.message.contains("host key") {
                    "SSH 握手或主机身份校验失败。若服务器重装或换钥，请核实后更新主机信任。"
                } else {
                    "无法建立 SSH 连接，请检查地址、端口、网络及凭证类型。"
                }
            })?;
        drop(connection);
        Ok::<(), &'static str>(())
    })
    .await;
    let error = match result {
        Ok(Ok(())) => None,
        Ok(Err(error)) => Some(error),
        Err(_) => Some("SSH 检测超时，请检查地址、端口和网络后重试。"),
    };
    // A stale network result cannot validate a newer host/account/configuration.
    state
        .store
        .record_ssh_check(&target, console.version, error, context)
        .await
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreRequest {
    expected_version: i64,
}
pub async fn restore(
    State(state): State<AppState>,
    Path((slug, name)): Path<(String, String)>,
    Extension(context): Extension<AdminMutationContext>,
    headers: HeaderMap,
    Json(body): Json<RestoreRequest>,
) -> Result<Json<SshConsoleState>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(fail)?;
    let target = state
        .store
        .get_ssh_target(ws.id, &name)
        .await
        .map_err(fail)?
        .ok_or_else(|| fail(DomainError::not_found("SSH application not found")))?;
    Ok(Json(
        state
            .store
            .restore_ssh_access(&target, body.expected_version, &context)
            .await
            .map_err(fail)?,
    ))
}
pub async fn activity(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(fail)?;
    Ok(Json(
        json!({"events":state.store.list_workspace_admin_events(ws.id, 100).await.map_err(fail)?}),
    ))
}
