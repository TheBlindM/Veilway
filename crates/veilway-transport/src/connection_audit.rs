use std::{collections::BTreeMap, time::Duration};

use axum::{
    Extension, Json,
    extract::{Path, Query, State},
    http::{HeaderMap, header},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::json;
use veilway_domain::{
    AuditEvent, AuditResource, AuditStatus, AuthorizedConnection, ConnectionAuditContext,
    DomainError, ErrorCode, InvocationId, Principal,
};
use veilway_persistence::{
    connection_audit::{ConnectionAuditFilter, ConnectionAuditRecord},
    session_recording::{SessionActivitiesPage, TerminalRecordingPayload},
};

use crate::{
    AppState,
    error::{ApiError, request_id_from},
    workspace_sharing::HumanActor,
};

// Saturated connections must receive a response without waiting for audit I/O.
static REJECTION_WRITES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);

pub(crate) fn budget_rejected(
    state: &AppState,
    principal: &Principal,
    admission: &AuthorizedConnection,
    protocol: &str,
    scope: &'static str,
    request_id: &str,
) -> ApiError {
    let failure = ApiError::new(
        DomainError::new(
            ErrorCode::RateLimited,
            format!("Connection budget reached for this {scope}"),
        ),
        request_id,
    )
    .with_details(json!({"scope": scope}));
    let Ok(permit) = REJECTION_WRITES.try_acquire() else {
        record_rejection_loss(state);
        return failure;
    };
    let state = state.clone();
    let principal = principal.clone();
    let resource = AuditResource {
        application_id: admission.application.id,
        operation: format!("{protocol}.connect"),
    };
    let tool_name = format!("{protocol}.connection.rejected");
    let user_id = admission.user_id;
    let context = ConnectionAuditContext {
        id: uuid::Uuid::new_v4(),
        config_version: admission.application.config_version,
        credential_versions: BTreeMap::new(),
        source: admission.source.clone(),
        resource_owner_user_id: admission.resource_owner_user_id,
        close_reason: Some("connection_budget_reached".into()),
        budget_scope: Some(scope.into()),
        established: Some(false),
        http_request: None,
        jumpserver_asset: None,
    };
    let occurred_at = time::OffsetDateTime::now_utc();
    tokio::spawn(async move {
        let _permit = permit;
        let outcome = tokio::time::timeout(Duration::from_secs(2), async {
            let mut snapshot = state
                .audit
                .snapshot(&principal, Some(&resource))
                .await?
                .ok_or_else(DomainError::internal)?;
            snapshot.user_id = Some(user_id);
            let workspace_id = context.source.workspace_id();
            snapshot.connection = Some(context);
            state
                .audit
                .record(AuditEvent {
                    context: Some(snapshot),
                    id: InvocationId::new(),
                    workspace_id,
                    agent_id: principal.agent_id,
                    session_id: principal.session_id,
                    run_id: principal.run_id,
                    mcp_request_id: None,
                    tool_name,
                    contract_version: Some(1),
                    capability_id: None,
                    normalized_input_hash: String::new(),
                    decision_allow: false,
                    status: AuditStatus::Denied,
                    error_code: Some(ErrorCode::RateLimited),
                    latency_ms: 0,
                    bytes_in: 0,
                    bytes_out: 0,
                    connector_ref: None,
                    implementation: None,
                    occurred_at,
                })
                .await
        })
        .await;
        if !matches!(outcome, Ok(Ok(()))) {
            record_rejection_loss(&state);
        }
    });
    failure
}

fn record_rejection_loss(state: &AppState) {
    let failures = state.store.record_connection_audit_failure();
    // Sample warnings so an admission burst cannot produce an unbounded log stream.
    if failures.is_power_of_two() {
        tracing::warn!(failures, "Connection budget rejection records dropped");
    }
}

pub(crate) async fn operations(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    actor: Option<Extension<HumanActor>>,
    Query(filter): Query<veilway_persistence::operation_audit::OperationFilter>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let fail = |e| ApiError::new(e, request_id_from(&headers));
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(fail)?;
    let items = state
        .store
        .operations(ws.id, actor.map(|v| v.0.0), &filter)
        .await
        .map_err(fail)?;
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(items)).into_response())
}

pub(crate) async fn list(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Query(filter): Query<ConnectionAuditFilter>,
    headers: HeaderMap,
) -> Result<Json<Vec<ConnectionAuditRecord>>, ApiError> {
    let fail = |error| ApiError::new(error, request_id_from(&headers));
    let workspace = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(fail)?;
    Ok(Json(
        state
            .store
            .connection_audit(workspace.id, &filter, None)
            .await
            .map_err(fail)?,
    ))
}

pub(crate) async fn detail(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, uuid::Uuid)>,
    headers: HeaderMap,
) -> Result<Json<ConnectionAuditRecord>, ApiError> {
    let fail = |error| ApiError::new(error, request_id_from(&headers));
    let workspace = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(fail)?;
    let filter = ConnectionAuditFilter {
        limit: Some(1),
        ..Default::default()
    };
    let record = state
        .store
        .connection_audit(workspace.id, &filter, Some(id))
        .await
        .map_err(fail)?
        .into_iter()
        .next()
        .ok_or_else(|| fail(DomainError::not_found("connection session not found")))?;
    Ok(Json(record))
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ActivityQuery {
    pub offset: Option<usize>,
    pub limit: Option<usize>,
}

pub(crate) async fn activities(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, uuid::Uuid)>,
    Query(query): Query<ActivityQuery>,
    actor: Option<Extension<HumanActor>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let fail = |error| ApiError::new(error, request_id_from(&headers));
    let workspace = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(fail)?;
    let page: SessionActivitiesPage = state
        .store
        .read_session_activities(
            workspace.id,
            id,
            actor.map(|value| value.0.0),
            query.offset.unwrap_or(0),
            query.limit.unwrap_or(200),
        )
        .await
        .map_err(fail)?;
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(page)).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ContentQuery {
    #[serde(default)]
    cursor: u64,
}

pub(crate) async fn content(
    State(state): State<AppState>,
    Path((slug, session_id, content_id)): Path<(String, uuid::Uuid, uuid::Uuid)>,
    Query(query): Query<ContentQuery>,
    actor: Option<Extension<HumanActor>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let fail = |error| ApiError::new(error, request_id_from(&headers));
    let workspace = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(fail)?;
    let page = state
        .store
        .read_session_content(
            workspace.id,
            session_id,
            actor.map(|value| value.0.0),
            content_id,
            query.cursor,
        )
        .await
        .map_err(fail)?;
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(page)).into_response())
}

pub(crate) async fn terminal_recording(
    State(state): State<AppState>,
    Path((slug, session_id, recording_id)): Path<(String, uuid::Uuid, uuid::Uuid)>,
    actor: Option<Extension<HumanActor>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let fail = |error| ApiError::new(error, request_id_from(&headers));
    let workspace = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(fail)?;
    let payload: TerminalRecordingPayload = state
        .store
        .read_terminal_recording(
            workspace.id,
            session_id,
            recording_id,
            actor.map(|value| value.0.0),
        )
        .await
        .map_err(fail)?;
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(payload)).into_response())
}

pub(crate) async fn terminal_recording_cast(
    State(state): State<AppState>,
    Path((slug, session_id, recording_id)): Path<(String, uuid::Uuid, uuid::Uuid)>,
    actor: Option<Extension<HumanActor>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let fail = |error| ApiError::new(error, request_id_from(&headers));
    let workspace = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(fail)?;
    let cast = state
        .store
        .export_terminal_asciicast(
            workspace.id,
            session_id,
            recording_id,
            actor.map(|value| value.0.0),
        )
        .await
        .map_err(fail)?;
    let disposition = format!("attachment; filename=\"{recording_id}.cast\"");
    Ok((
        [
            (header::CACHE_CONTROL, "no-store".to_owned()),
            (header::CONTENT_TYPE, "application/x-asciicast".to_owned()),
            (header::CONTENT_DISPOSITION, disposition),
        ],
        cast,
    )
        .into_response())
}
