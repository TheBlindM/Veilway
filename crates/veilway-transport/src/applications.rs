//! Application directory and policy management. No enrollment or installation codes.
use crate::{
    AppState,
    error::{ApiError, request_id_from},
};
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use veilway_domain::*;
pub async fn list(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<ApplicationSummary>>, ApiError> {
    let fail = |error| ApiError::new(error, request_id_from(&headers));
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(fail)?;
    Ok(Json(
        state.store.list_applications(ws.id).await.map_err(fail)?,
    ))
}

pub async fn set_policy(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, ConnectorId)>,
    headers: HeaderMap,
    Json(policy): Json<ApplicationPolicy>,
) -> Result<StatusCode, ApiError> {
    let fail = |error| ApiError::new(error, request_id_from(&headers));
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(fail)?;
    state
        .store
        .set_application_policy(ws.id, id, &policy)
        .await
        .map_err(fail)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateMysqlTargetRequest {
    pub name: String,
    pub credential_ref: String,
    pub connection: MysqlConnection,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateRedisTargetRequest {
    pub name: String,
    pub credential_ref: String,
    pub connection: RedisConnection,
}

pub async fn create_mysql(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Json(body): Json<CreateMysqlTargetRequest>,
) -> Result<(StatusCode, Json<ApplicationSummary>), ApiError> {
    let request_id = request_id_from(&headers);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    let target = MysqlTarget {
        id: ConnectorId::new(),
        workspace_id: ws.id,
        name: body.name,
        connection: body.connection,
        credential_ref: body.credential_ref,
        created_at: time::OffsetDateTime::now_utc(),
    };
    target
        .validate()
        .map_err(|e| ApiError::new(e, &request_id))?;
    state
        .store
        .create_mysql_target(&target)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    Ok((
        StatusCode::CREATED,
        Json(ApplicationSummary {
            id: target.id,
            name: target.name,
            type_id: "mysql".into(),
            operations: vec![],
            policy: ApplicationPolicy::default(),
        }),
    ))
}

pub async fn create_redis(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Json(body): Json<CreateRedisTargetRequest>,
) -> Result<(StatusCode, Json<ApplicationSummary>), ApiError> {
    let request_id = request_id_from(&headers);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    let target = RedisTarget {
        id: ConnectorId::new(),
        workspace_id: ws.id,
        name: body.name,
        connection: body.connection,
        credential_ref: body.credential_ref,
        created_at: time::OffsetDateTime::now_utc(),
    };
    target
        .validate()
        .map_err(|e| ApiError::new(e, &request_id))?;
    state
        .store
        .create_redis_target(&target)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    Ok((
        StatusCode::CREATED,
        Json(ApplicationSummary {
            id: target.id,
            name: target.name,
            type_id: "redis".into(),
            operations: vec![],
            policy: ApplicationPolicy::default(),
        }),
    ))
}

#[derive(serde::Serialize)]
pub struct MysqlTargetResponse {
    pub id: ConnectorId,
    pub name: String,
    pub connection: MysqlConnection,
    pub credential_ref: String,
    pub policy: ApplicationPolicy,
}

#[derive(serde::Serialize)]
pub struct RedisTargetResponse {
    pub id: ConnectorId,
    pub name: String,
    pub connection: RedisConnection,
    pub credential_ref: String,
    pub policy: ApplicationPolicy,
}

fn policy_for(apps: &[ApplicationSummary], id: ConnectorId) -> ApplicationPolicy {
    apps.iter()
        .find(|app| app.id == id)
        .map(|app| app.policy.clone())
        .unwrap_or_default()
}

pub async fn list_mysql_targets(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<MysqlTargetResponse>>, ApiError> {
    let request_id = request_id_from(&headers);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    let apps = state
        .store
        .list_applications(ws.id)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    let targets = state
        .store
        .list_mysql_targets(ws.id)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    Ok(Json(
        targets
            .into_iter()
            .map(|target| MysqlTargetResponse {
                policy: policy_for(&apps, target.id),
                id: target.id,
                name: target.name,
                connection: target.connection,
                credential_ref: target.credential_ref,
            })
            .collect(),
    ))
}

pub async fn list_redis_targets(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<RedisTargetResponse>>, ApiError> {
    let request_id = request_id_from(&headers);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    let apps = state
        .store
        .list_applications(ws.id)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    let targets = state
        .store
        .list_redis_targets(ws.id)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    Ok(Json(
        targets
            .into_iter()
            .map(|target| RedisTargetResponse {
                policy: policy_for(&apps, target.id),
                id: target.id,
                name: target.name,
                connection: target.connection,
                credential_ref: target.credential_ref,
            })
            .collect(),
    ))
}

pub async fn delete_mysql_target(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, ConnectorId)>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let request_id = request_id_from(&headers);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    state
        .store
        .delete_mysql_target(ws.id, id)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn delete_redis_target(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, ConnectorId)>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let request_id = request_id_from(&headers);
    let ws = state
        .store
        .get_workspace_by_slug(&slug)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    state
        .store
        .delete_redis_target(ws.id, id)
        .await
        .map_err(|e| ApiError::new(e, &request_id))?;
    Ok(StatusCode::NO_CONTENT)
}
