use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use axum::{
    Form, Json, Router,
    body::Body,
    extract::State,
    http::{HeaderMap, Response, StatusCode},
    response::IntoResponse,
    routing::{get, post},
};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde_json::{Value, json};
use veilway_identity::{OidcConfig, OidcProvider};

pub const NONCE: &str = "JVFT-mh13CtrAFOn3o08UfAmMzUOAeYTJbmZYE-cl-w";
pub const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
pub const CODE: &str = "private-authorization-code";
pub const REDIRECT: &str = "http://127.0.0.1:8080/admin/auth/callback";
pub const CLIENT: &str = "veilway-admin";
pub const ACCESS_TOKEN: &str = "never-return-this-access-token";

#[derive(Clone)]
pub enum Reply {
    Json(Value),
    Redirect(String),
    Error(String),
    Chunked(usize),
    Hang,
}
impl Reply {
    async fn response(self) -> Response<Body> {
        match self {
            Self::Json(value) => Json(value).into_response(),
            Self::Redirect(location) => {
                (StatusCode::FOUND, [("location", location)]).into_response()
            }
            Self::Error(body) => (StatusCode::BAD_REQUEST, body).into_response(),
            Self::Chunked(size) => {
                let chunks = futures_util::stream::iter(
                    (0..size.div_ceil(4096)).map(|_| Ok::<_, std::io::Error>(vec![b' '; 4096])),
                );
                Body::from_stream(chunks).into_response()
            }
            Self::Hang => {
                std::future::pending::<()>().await;
                unreachable!()
            }
        }
    }
}

pub struct FixtureState {
    pub metadata: Mutex<Reply>,
    pub jwks: Mutex<Reply>,
    pub token: Mutex<Reply>,
    pub token_requests: Mutex<Vec<(HeaderMap, HashMap<String, String>)>>,
    pub metadata_reads: AtomicUsize,
    pub jwks_reads: AtomicUsize,
}

pub struct Fixture {
    pub issuer: String,
    pub state: Arc<FixtureState>,
    server: tokio::task::JoinHandle<()>,
}

impl Fixture {
    pub async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(FixtureState {
            metadata: Mutex::new(Reply::Json(json!({
                "issuer": issuer,
                "authorization_endpoint": format!("{issuer}/authorize"),
                "token_endpoint": format!("{issuer}/token"),
                "jwks_uri": format!("{issuer}/jwks"),
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code"],
                "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["RS256"],
                "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": ["none", "client_secret_basic"]
            }))),
            jwks: Mutex::new(Reply::Json(json!({"keys": [jwk("current")]}))),
            token: Mutex::new(Reply::Json(json!({}))),
            token_requests: Mutex::new(Vec::new()),
            metadata_reads: AtomicUsize::new(0),
            jwks_reads: AtomicUsize::new(0),
        });
        let app = Router::new()
            .route(
                "/.well-known/openid-configuration",
                get(|State(state): State<Arc<FixtureState>>| async move {
                    state.metadata_reads.fetch_add(1, Ordering::SeqCst);
                    let reply = state.metadata.lock().unwrap().clone();
                    reply.response().await
                }),
            )
            .route(
                "/jwks",
                get(|State(state): State<Arc<FixtureState>>| async move {
                    state.jwks_reads.fetch_add(1, Ordering::SeqCst);
                    let reply = state.jwks.lock().unwrap().clone();
                    reply.response().await
                }),
            )
            .route(
                "/token",
                post(
                    |State(state): State<Arc<FixtureState>>,
                     headers: HeaderMap,
                     Form(form): Form<HashMap<String, String>>| async move {
                        state.token_requests.lock().unwrap().push((headers, form));
                        let reply = state.token.lock().unwrap().clone();
                        reply.response().await
                    },
                ),
            )
            .with_state(state.clone());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let fixture = Self {
            issuer,
            state,
            server,
        };
        fixture.set_claims(&fixture.valid_claims(), "current");
        fixture
    }

    pub fn config(&self) -> OidcConfig {
        OidcConfig {
            issuer: self.issuer.clone(),
            client_id: CLIENT.into(),
            client_secret: None,
            redirect_uri: REDIRECT.into(),
            allow_insecure_loopback: true,
        }
    }
    pub fn provider(&self) -> OidcProvider {
        OidcProvider::new(self.config()).unwrap()
    }
    pub fn valid_claims(&self) -> Value {
        let now = jsonwebtoken::get_current_timestamp();
        json!({"iss": self.issuer, "sub": "admin-subject-001", "aud": CLIENT, "iat": now, "exp": now + 300, "nonce": NONCE, "name": "Ada 管理员"})
    }
    pub fn set_claims(&self, claims: &Value, kid: &str) {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(kid.into());
        self.set_token(sign(&header, claims, kid));
    }
    pub fn set_token(&self, token: String) {
        *self.state.token.lock().unwrap() = Reply::Json(
            json!({"access_token": ACCESS_TOKEN, "token_type":"Bearer", "id_token": token}),
        );
    }
    pub fn update_metadata(&self, f: impl FnOnce(&mut Value)) {
        let mut reply = self.state.metadata.lock().unwrap();
        let Reply::Json(value) = &mut *reply else {
            panic!("metadata is not JSON")
        };
        f(value);
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

pub fn jwk(kid: &str) -> Value {
    serde_json::from_str(match kid {
        "current" => include_str!("../fixtures/current.jwk.json"),
        _ => include_str!("../fixtures/rotated.jwk.json"),
    })
    .unwrap()
}

pub fn sign(header: &Header, claims: &Value, key: &str) -> String {
    let pem = match key {
        "current" => include_bytes!("../fixtures/current.pem").as_slice(),
        _ => include_bytes!("../fixtures/rotated.pem").as_slice(),
    };
    encode(header, claims, &EncodingKey::from_rsa_pem(pem).unwrap()).unwrap()
}
