//! The documented Infisical Universal Auth and raw-secret HTTP contracts.
//! All identity/secret material here is disposable test data.
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, RwLock,
        atomic::{AtomicUsize, Ordering},
    },
};

pub const CLIENT_ID: &str = "redis-agent-machine-identity";
pub const CLIENT_SECRET: &str = "infisical-client-secret-never-public";
pub const ACCESS_TOKEN: &str = "infisical-access-token-never-public";
pub const PROJECT_ID: &str = "redis-fixture-project";
pub const ENVIRONMENT: &str = "production";
pub const SECRET_PATH: &str = "/veilway/redis";
pub const REFERENCE: &str = "redis-test";
pub const FIRST_PASSWORD: &str = "infisical-initial-redis-password";
pub const ROTATED_PASSWORD: &str = "infisical-rotated-redis-password";

#[derive(Clone)]
pub enum SecretState {
    Available(&'static str),
    Denied,
    Deleted,
}

pub struct Observed {
    pub logins: AtomicUsize,
    pub reads: AtomicUsize,
    pub secret: RwLock<SecretState>,
}

pub struct Infisical {
    pub endpoint: String,
    pub observed: Arc<Observed>,
    task: tokio::task::JoinHandle<()>,
}

impl Infisical {
    pub async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let observed = Arc::new(Observed {
            logins: AtomicUsize::new(0),
            reads: AtomicUsize::new(0),
            secret: RwLock::new(SecretState::Available(FIRST_PASSWORD)),
        });
        let router = Router::new()
            .route("/api/v1/auth/universal-auth/login", post(login))
            .route("/api/v4/secrets/{secret_name}", get(read_secret))
            .with_state(observed.clone());
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        Self {
            endpoint,
            observed,
            task,
        }
    }

    pub fn set_secret(&self, secret: SecretState) {
        *self.observed.secret.write().unwrap() = secret;
    }

    pub fn reads(&self) -> usize {
        self.observed.reads.load(Ordering::SeqCst)
    }
}

impl Drop for Infisical {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn login(State(state): State<Arc<Observed>>, Json(body): Json<Value>) -> Json<Value> {
    assert_eq!(
        body,
        json!({"clientId": CLIENT_ID, "clientSecret": CLIENT_SECRET})
    );
    state.logins.fetch_add(1, Ordering::SeqCst);
    Json(json!({
        "accessToken": ACCESS_TOKEN,
        "expiresIn": 3600,
        "accessTokenMaxTTL": 7200,
        "tokenType": "Bearer"
    }))
}

async fn read_secret(
    State(state): State<Arc<Observed>>,
    Path(secret_name): Path<String>,
    Query(query): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    assert_eq!(secret_name, REFERENCE);
    assert_eq!(headers["authorization"], format!("Bearer {ACCESS_TOKEN}"));
    assert_eq!(
        query,
        BTreeMap::from([
            ("projectId".into(), PROJECT_ID.into()),
            ("environment".into(), ENVIRONMENT.into()),
            ("secretPath".into(), SECRET_PATH.into()),
            ("type".into(), "shared".into()),
            ("viewSecretValue".into(), "true".into()),
            ("expandSecretReferences".into(), "false".into()),
            ("includeImports".into(), "false".into()),
        ])
    );
    state.reads.fetch_add(1, Ordering::SeqCst);
    match state.secret.read().unwrap().clone() {
        SecretState::Available(password) => (
            StatusCode::OK,
            Json(json!({"secret": {
                "workspace": PROJECT_ID,
                "environment": ENVIRONMENT,
                "type": "shared",
                "secretPath": SECRET_PATH,
                "secretKey": REFERENCE,
                "secretValue": format!("user:{password}"),
                "secretValueHidden": false
            }})),
        ),
        unavailable @ (SecretState::Denied | SecretState::Deleted) => {
            let status = if matches!(unavailable, SecretState::Denied) {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::NOT_FOUND
            };
            // Even a backend that reflects secrets in its failure must not
            // expose that response through MCP or the public audit API.
            (
                status,
                Json(json!({"message": format!(
                    "{CLIENT_SECRET} {ACCESS_TOKEN} {FIRST_PASSWORD} {ROTATED_PASSWORD}"
                )})),
            )
        }
    }
}
