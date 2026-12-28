//! Browser + loopback HTTPS/HTTP + the JumpServer v4.10.16 contract. All upstream
//! secrets are synthetic canaries. No external network or real accounts.
use super::*;
use axum::{body::Bytes, http::Response};
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use std::sync::atomic::{AtomicUsize, Ordering};

#[path = "jump_sync/access_key.rs"]
mod access_key;
#[path = "jump_sync/totp.rs"]
mod web_totp;

const PASSWORD: &str = "web-password-canary";
const TOKEN: &str = "personal-token-canary";
const COOKIE: &str = "jms_sessionid=web-session-canary";
const BLOCKED_LOGIN: usize = 7;
const UNKNOWN_LOGIN_ERROR: usize = 8;
const MISSING_MFA_COOKIE: usize = 9;
const MULTI_ORG: usize = 10;
const WRONG_CURRENT: usize = 11;
const WRONG_PAGE: usize = 12;
const WRONG_DETAIL: usize = 13;
const WRONG_NODE: usize = 14;
const PROD: &str = "9eab0bd6-ba11-40f2-9f88-611dfc916846";
const SHARED: &str = "efd31df0-58d0-4d4e-85f1-2bd0c8902633";
const HIDDEN: &str = "cfb56763-05ba-4cb1-b68d-8029f940f3ec";
const USER_ID: &str = "b628111e-8a08-4c3c-a4f5-9036a4f4c144";
const ROOT_ORG: &str = "00000000-0000-0000-0000-000000000000";
const DEFAULT_ORG: &str = "00000000-0000-0000-0000-000000000002";
const SYSTEM_ORG: &str = "00000000-0000-0000-0000-000000000004";
const OPS_ORG: &str = "8983c183-d4a5-4fd0-b228-e91ce68a0024";

fn workbench_orgs(mode: usize) -> Vec<Value> {
    let mut orgs = vec![json!({"id":DEFAULT_ORG,"name":"Default","is_default":true})];
    if mode == MULTI_ORG {
        orgs.extend([
            json!({"id":ROOT_ORG,"name":"All organizations","is_root":true}),
            json!({"id":SYSTEM_ORG,"name":"System","is_system":true}),
            json!({"id":OPS_ORG,"name":"Operations"}),
        ]);
    }
    orgs
}

struct Web {
    address: String,
    pem: String,
    mode: Arc<AtomicUsize>,
    connections: Arc<AtomicUsize>,
    requests: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Web {
    fn drop(&mut self) {
        self.task.abort()
    }
}

impl Web {
    async fn start(tls: bool) -> Self {
        Self::server(tls, false).await
    }

    async fn server(tls: bool, signed: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let scheme = if tls { "https" } else { "http" };
        let address = format!("{scheme}://{}", listener.local_addr().unwrap());
        let identity = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let pem = identity.cert.pem();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![identity.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(identity.key_pair.serialize_der()).into(),
        )
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let mode = Arc::new(AtomicUsize::new(0));
        let api = mode.clone();
        let connections = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(AtomicUsize::new(0));
        let accepted = connections.clone();
        let received = requests.clone();
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                accepted.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                let api = api.clone();
                let received = received.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |req| {
                        received.fetch_add(1, Ordering::SeqCst);
                        reply(req, api.clone(), tls, signed)
                    });
                    let server = hyper::server::conn::http1::Builder::new();
                    if !tls {
                        let _ = server.serve_connection(TokioIo::new(stream), service).await;
                    } else if let Ok(stream) = acceptor.accept(stream).await {
                        let _ = server.serve_connection(TokioIo::new(stream), service).await;
                    }
                });
            }
        });
        Self {
            address,
            pem,
            mode,
            connections,
            requests,
            task,
        }
    }
    fn login(&self) -> Value {
        json!({"action":"login","base_url":self.address,"ca_pem":self.pem,"password":PASSWORD,"auto_refresh":true,"config_version":1})
    }
    fn token(&self) -> Value {
        json!({"action":"token","base_url":self.address,"ca_pem":self.pem,"token":TOKEN,"auto_refresh":false,"config_version":1})
    }
}
async fn reply(
    req: Request<Incoming>,
    mode: Arc<AtomicUsize>,
    tls: bool,
    signed: bool,
) -> Result<Response<Full<Bytes>>, std::convert::Infallible> {
    let (parts, body) = req.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    let data: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    let path = parts.uri.path();
    let cookie = parts.headers.get("cookie").map(|c| c.to_str().unwrap());
    let mut response = Response::builder();
    let status = mode.load(Ordering::SeqCst);
    if signed {
        assert!(bytes.is_empty());
        access_key::verify(&parts, status);
    }
    let org = if status == MULTI_ORG {
        OPS_ORG
    } else {
        DEFAULT_ORG
    };
    if path.starts_with("/api/v1/orgs/") || path.starts_with("/api/v1/perms/") {
        assert_eq!(parts.headers["x-jms-org"], org);
    } else {
        assert!(!parts.headers.contains_key("x-jms-org"));
    }
    assert!(!parts.uri.query().unwrap_or_default().contains("oid="));
    let answer = if path.starts_with("/api/v1/authentication/") {
        assert!(!parts.headers.contains_key("authorization"));
        match path {
            "/api/v1/authentication/tokens/" if cookie.is_none() => {
                assert_eq!(data, json!({"username":"owner","password":PASSWORD}));
                let secure = if tls || status == 6 { "; Secure" } else { "" };
                if status != MISSING_MFA_COOKIE {
                    response = response
                        .header("set-cookie", format!("{COOKIE}; HttpOnly{secure}; Path=/"))
                        .header("set-cookie", "jms_csrftoken=unused; Path=/");
                }
                match status {
                    BLOCKED_LOGIN => {
                        response = response.status(400);
                        json!({"error":"block_login","msg":format!("private-message-canary {CODE}")})
                    }
                    UNKNOWN_LOGIN_ERROR => {
                        response = response.status(401);
                        json!({"error":TOKEN})
                    }
                    web_totp::OTHER_MFA => {
                        json!({"error":"mfa_required","data":{"choices":["otp_radius","email"]}})
                    }
                    MISSING_MFA_COOKIE => {
                        json!({"error":"mfa_required","data":{"choices":["otp"]}})
                    }
                    _ => {
                        json!({"error":"mfa_required","data":{"choices":["otp","email"],"url":"https://unused.invalid/"}})
                    }
                }
            }
            "/api/v1/authentication/mfa/send-code/" => {
                assert_eq!(cookie, Some(COOKIE));
                assert_eq!(data, json!({"type":"email"}));
                response = response.status(201);
                json!({})
            }
            "/api/v1/authentication/mfa/challenge/" => {
                assert_eq!(cookie, Some(COOKIE));
                if data == json!({"type":"otp","code":CODE})
                    || (web_totp::valid_totp(&data) && status != web_totp::DENIED)
                {
                    json!({"msg":"ok"})
                } else {
                    response = response.status(401);
                    json!({"msg":CODE})
                }
            }
            "/api/v1/authentication/tokens/" => {
                assert_eq!(cookie, Some(COOKIE));
                assert_eq!(data, json!({}));
                if status == web_totp::REPEATED {
                    json!({"error":"mfa_required","data":{"choices":["otp"]}})
                } else if status == 0 {
                    json!({"error":"login_confirm_wait","data":{"ticket_id":"hidden"}})
                } else {
                    response = response.status(201);
                    json!({"token":TOKEN,"keyword":"Bearer"})
                }
            }
            "/api/v1/authentication/login-confirm-ticket/status/" => {
                assert_eq!(cookie, Some(COOKIE));
                assert_eq!(parts.method, "GET");
                mode.store(1, Ordering::SeqCst);
                json!({"msg":"ok"})
            }
            _ => panic!("unexpected authentication endpoint"),
        }
    } else {
        assert!(cookie.is_none());
        assert_eq!(parts.method, "GET");
        if !signed {
            assert_eq!(parts.headers["authorization"], format!("Bearer {TOKEN}"));
        }
        match path {
            "/api/v1/users/profile/"
                if matches!(status, access_key::REJECT | access_key::FORBIDDEN) =>
            {
                response = response.status(if status == access_key::REJECT {
                    401
                } else {
                    403
                });
                json!({"error":access_key::SECRET, "msg":access_key::ID})
            }
            "/api/v1/users/profile/" if status == 3 => json!({"id":USER_ID,"username":"other"}),
            "/api/v1/users/profile/" if status == 4 => {
                response = response
                    .status(302)
                    .header("location", "/api/v1/users/profile/");
                json!({"error":TOKEN})
            }
            "/api/v1/users/profile/" => json!({"id":USER_ID,"username":"owner"}),
            "/api/v1/users/profile/permissions/" => {
                json!({
                    "id":USER_ID,"username":"owner","workbench_orgs":workbench_orgs(status),
                    "console_orgs":[{"id":ASSET,"name":"Console only"}]
                })
            }
            "/api/v1/orgs/orgs/current/" => {
                json!({"id":if status == WRONG_CURRENT { OPS_ORG } else { org }})
            }
            "/api/v1/perms/users/self/assets/" if status == 5 => {
                json!({"count":0,"results":[],"next":null})
            }
            "/api/v1/perms/users/self/assets/" => {
                let org_id = if status == WRONG_PAGE { OPS_ORG } else { org };
                let name = if status == access_key::ROTATED {
                    "after-rotation"
                } else {
                    "asset-01"
                };
                json!({"count":1,"next":null,"results":[{
                    "id":ASSET,"name":name,"address":"192.0.2.10","org_id":org_id,
                    "org_name":"ops","is_active":true,"nodes":[{"id":PROD,"name":"Orders"},
                    {"id":HIDDEN,"name":"Private-canary"},SHARED,PROD]
                }]})
            }
            "/api/v1/perms/users/self/nodes/" => {
                assert_eq!(parts.uri.query(), Some("limit=100&offset=0"));
                let org_id = if status == WRONG_NODE { OPS_ORG } else { org };
                json!({"count":4,"next":null,"results":[
                    {"id":"favorite"},{"id":"ungrouped"},
                    {"id":PROD,"org_id":org_id,"full_value":"/Root/Prod/Orders"},
                    {"id":SHARED,"org_id":org_id,"full_value":"/Root/Shared"}
                ]})
            }
            _ if path == format!("/api/v1/perms/users/self/assets/{ASSET}/") => {
                if status == 2 {
                    response = response.status(503);
                    json!({"msg":TOKEN})
                } else {
                    let org_id = if status == WRONG_DETAIL { OPS_ORG } else { org };
                    json!({"id":ASSET,"org_id":org_id,"permed_protocols":[{"name":"ssh"}],"permed_accounts":[{"username":"deploy","has_username":true,"has_secret":true,"actions":[{"value":"connect"}]}]})
                }
            }
            _ => panic!("unexpected API path"),
        }
    };
    Ok(response
        .body(Full::new(serde_json::to_vec(&answer).unwrap().into()))
        .unwrap())
}

fn credential_path(f: &Fixture) -> String {
    format!(
        "{}/credentials",
        f.path.split_once("/applications/").unwrap().0
    )
}

async fn save(f: &Fixture, kind: &str, data: Value) -> String {
    let created = f
        .req(
            "POST",
            &credential_path(f),
            json!({"kind":kind,"name":format!("JumpServer {kind}"),"data":data}),
            201,
        )
        .await;
    private(&created.to_string());
    created["id"].as_str().unwrap().to_owned()
}

fn saved(api: &Web, kind: &str, id: &str) -> Value {
    let mut body = json!({
        "action":"credential","config_version":1, "kind":kind, "credential_id":id,
        "base_url":api.address, "auto_refresh":false,
    });
    if api.address.starts_with("https:") {
        body["ca_pem"] = json!(api.pem);
    }
    body
}

async fn ready_inventory() -> (Fixture, String, String) {
    let f = Fixture::with_mode("inventory").await;
    f.complete(&f.check().await).await;
    let assets = format!("{}/assets", f.path);
    let sync = format!("{assets}/sync");
    (f, assets, sync)
}

fn private(value: &str) {
    assert!(!value.contains(web_totp::SEED));
    access_key::assert_private(value);
    for secret in [TOKEN, PASSWORD, CODE, COOKIE, "jms_csrftoken"] {
        assert!(!value.contains(secret))
    }
}

fn confirmed_http(mut body: Value) -> Value {
    body.as_object_mut().unwrap().remove("ca_pem");
    body["allow_insecure_http"] = json!(true);
    body["auto_refresh"] = json!(false);
    body
}

fn select_org(challenge: &Value, org: &str) -> Value {
    json!({
        "action":"select_organization", "config_version":1,
        "challenge_id":challenge["challenge_id"], "organization_id":org
    })
}

#[tokio::test]
async fn http_mfa_requires_a_one_time_owner_choice_before_reading_organization_assets() {
    let f = Fixture::with_mode("inventory").await;
    let api = Web::start(false).await;
    api.mode.store(MULTI_ORG, Ordering::SeqCst);
    let assets = format!("{}/assets", f.path);
    let path = format!("{assets}/sync");
    f.complete(&f.check().await).await;
    let mfa = f.req("POST", &path, confirmed_http(api.login()), 200).await;
    assert_eq!(mfa["status"], "mfa");
    let verify = json!({
        "action":"verify","method":"otp","code":CODE,"config_version":1,
        "challenge_id":mfa["challenge_id"]
    });
    let prompt = f.req("POST", &path, verify.clone(), 200).await;
    assert_eq!(prompt["status"], "organization");
    assert_ne!(prompt["challenge_id"], mfa["challenge_id"]);
    private(&prompt.to_string());
    let choices = prompt["organizations"].as_array().unwrap();
    assert_eq!(choices.len(), 2);
    let ops = json!({"id":OPS_ORG,"name":"Operations"});
    assert!(choices.contains(&ops));
    assert!(choices.contains(&json!({"id":DEFAULT_ORG,"name":"Default"})));
    let pending = f.req("GET", &assets, Value::Null, 200).await;
    assert_eq!(pending["assets"], json!([]));
    assert_eq!(pending["sync"]["connected"], false);
    // Password, OTP, token exchange, profile and workbench permissions only.
    assert_eq!(api.requests.load(Ordering::SeqCst), 5);
    let selection = select_org(&prompt, OPS_ORG);
    let refresh = json!({"action":"refresh","config_version":1});
    f.req("POST", &path, refresh.clone(), 409).await;
    f.req("POST", &path, verify, 409).await;
    assert_eq!(
        call(&f.app, "POST", &path, SECOND, selection.clone())
            .await
            .0,
        409
    );
    assert_eq!(api.requests.load(Ordering::SeqCst), 5);

    let synced = f.req("POST", &path, selection.clone(), 200).await;
    private(&synced.to_string());
    assert_eq!(synced["status"], "synced");
    assert_eq!(synced["organization"], ops);
    assert_eq!(synced["upstream_total"], 1);
    assert_eq!(synced["added"], 1);
    f.req("POST", &path, selection, 409).await;
    f.req("POST", &path, refresh, 409).await;
    let list = f.req("GET", &assets, Value::Null, 200).await;
    assert_eq!(list["sync"]["connected"], false);
    assert_eq!(list["assets"][0]["agent_allowed"], false);
    assert_eq!(list["assets"][0]["org_name"], "Operations");
    assert_eq!(
        list["assets"][0]["node_paths"],
        json!(["/Root/Prod/Orders", "/Root/Shared"])
    );
    assert!(!list.to_string().contains("Private-canary"));
    // Recheck identity and permissions, verify org, read the page, detail and nodes.
    assert_eq!(api.requests.load(Ordering::SeqCst), 11);
}

#[tokio::test]
async fn organization_selection_rejects_stale_unoffered_and_withdrawn_choices() {
    let f = Fixture::with_mode("inventory").await;
    let api = Web::start(false).await;
    api.mode.store(MULTI_ORG, Ordering::SeqCst);
    let assets = format!("{}/assets", f.path);
    let path = format!("{assets}/sync");
    f.complete(&f.check().await).await;
    let token = confirmed_http(api.token());
    let stale = f.req("POST", &path, token.clone(), 200).await;
    let current = f.req("POST", &path, token.clone(), 200).await;
    assert_ne!(current["challenge_id"], stale["challenge_id"]);
    f.req("POST", &path, select_org(&stale, OPS_ORG), 409).await;
    f.req(
        "POST",
        &path,
        json!({"action":"disconnect","config_version":1}),
        200,
    )
    .await;
    f.req("POST", &path, select_org(&current, OPS_ORG), 409)
        .await;
    assert_eq!(api.requests.load(Ordering::SeqCst), 4);

    // This ID was in console_orgs, never in the workbench list.
    let choice = f.req("POST", &path, token.clone(), 200).await;
    f.req("POST", &path, select_org(&choice, ASSET), 403).await;
    let pending = f.req("POST", &path, token, 200).await;
    let before = api.requests.load(Ordering::SeqCst);
    api.mode.store(1, Ordering::SeqCst);
    let withdrawn = select_org(&pending, OPS_ORG);
    f.req("POST", &path, withdrawn.clone(), 403).await;
    f.req("POST", &path, withdrawn, 409).await;
    assert_eq!(api.requests.load(Ordering::SeqCst), before + 2);
    let list = f.req("GET", &assets, Value::Null, 200).await;
    assert_eq!(list["assets"], json!([]));
    assert_eq!(list["sync"]["connected"], false);
}

#[tokio::test]
async fn https_refresh_is_bound_to_the_selected_organization_and_rechecks_access() {
    let f = Fixture::with_mode("inventory").await;
    let api = Web::start(true).await;
    api.mode.store(MULTI_ORG, Ordering::SeqCst);
    let assets = format!("{}/assets", f.path);
    let path = format!("{assets}/sync");
    f.complete(&f.check().await).await;
    let mut token = api.token();
    token["auto_refresh"] = json!(true);
    let pending = f.req("POST", &path, token, 200).await;
    let selection = select_org(&pending, OPS_ORG);
    let refresh = json!({"action":"refresh","config_version":1});
    f.req("POST", &path, refresh.clone(), 409).await;
    let synced = f.req("POST", &path, selection.clone(), 200).await;
    assert_eq!(synced["organization"]["id"], OPS_ORG);
    f.req("POST", &path, selection, 409).await;
    let list = f.req("GET", &assets, Value::Null, 200).await;
    assert_eq!(list["sync"]["connected"], true);
    assert_eq!(list["sync"]["organization"], synced["organization"]);
    let before = api.requests.load(Ordering::SeqCst);
    let refreshed = f.req("POST", &path, refresh.clone(), 200).await;
    assert_eq!(refreshed["organization"], synced["organization"]);
    assert_eq!(refreshed["added"], 0);
    assert_eq!(api.requests.load(Ordering::SeqCst), before + 6);
    // An account reduced to one *different* organization must never silently switch.
    api.mode.store(1, Ordering::SeqCst);
    f.req("POST", &path, refresh.clone(), 403).await;
    f.req("POST", &path, refresh, 409).await;
    assert_eq!(api.requests.load(Ordering::SeqCst), before + 8);
    let after = f.req("GET", &assets, Value::Null, 200).await;
    assert_eq!(after["sync"]["connected"], false);
    assert_eq!(after["assets"], list["assets"]);
}

#[tokio::test]
async fn rejects_inconsistent_current_page_or_detail_organization_before_committing() {
    let f = Fixture::with_mode("inventory").await;
    let api = Web::start(false).await;
    let assets = format!("{}/assets", f.path);
    let path = format!("{assets}/sync");
    f.complete(&f.check().await).await;
    for (mode, requests) in [
        (WRONG_CURRENT, 3),
        (WRONG_PAGE, 4),
        (WRONG_DETAIL, 5),
        (WRONG_NODE, 6),
    ] {
        let before = api.requests.load(Ordering::SeqCst);
        api.mode.store(mode, Ordering::SeqCst);
        let failure = f.req("POST", &path, confirmed_http(api.token()), 502).await;
        private(&failure.to_string());
        assert_eq!(api.requests.load(Ordering::SeqCst), before + requests);
        let list = f.req("GET", &assets, Value::Null, 200).await;
        assert_eq!(list["assets"], json!([]));
    }
}

#[tokio::test]
async fn agent_folder_search_counts_only_grants_and_matches_whole_path_segments() {
    let f = Fixture::with_mode("inventory").await;
    let api = Web::start(true).await;
    let assets = format!("{}/assets", f.path);
    let sync = format!("{assets}/sync");
    f.complete(&f.check().await).await;
    f.req("POST", &sync, api.token(), 200).await;
    f.req(
        "POST",
        &assets,
        json!({"assets":[{"asset_id":ASSET,"account":"audit"}]}),
        204,
    )
    .await;
    let inventory = f.req("GET", &assets, Value::Null, 200).await;
    let id = |account: &str| {
        inventory["assets"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["account"] == account)
            .unwrap()["id"]
            .as_str()
            .unwrap()
    };
    let grant = async |id: &str| {
        f.req(
            "PATCH",
            &assets,
            json!({"ids":[id],"agent_allowed":true}),
            204,
        )
        .await;
    };
    grant(id("audit")).await;
    let (owner, app) = f
        .path
        .strip_prefix("/api/v1/workspaces/ws-")
        .unwrap()
        .split_once("/applications/")
        .unwrap();
    let admin =
        async |path: &str, body: Value| call(&f.app, "POST", path, ADMIN_SESSION, body).await;
    let (_, token) = enroll_device(&f.app, owner, ORIGIN, admin).await;
    let dir = tempfile::tempdir().unwrap();
    let router = f.app.clone().layer(axum::Extension(
        veilway_transport::SshHostKey::load(dir.path()).unwrap(),
    ));
    let get = async |resource: &str| {
        device_request(
            &router,
            ORIGIN,
            "GET",
            &format!("/api/v1/applications/{app}/{resource}"),
            Some(&token),
            Value::Null,
        )
        .await
    };
    let empty = (200, json!({"assets":[],"total":0}));
    assert_eq!(get("assets?folder=/Root").await, empty);
    assert_eq!(get("assets?q=orders").await, empty);
    grant(id("deploy")).await;
    let expected = json!({
        "id":id("deploy"),"account":"deploy","name":"asset-01","address":"192.0.2.10","group":"ops",
        "org_name":"Default","node_paths":["/Root/Prod/Orders","/Root/Shared"]
    });
    for query in [
        "folder=/Root",
        "folder=/Root/Prod/",
        "folder=/Root/Prod/Orders",
        "folder=%2FRoot%2FShared&org_name=Default&q=DePloy",
        "q=ordErs",
        "q=default",
    ] {
        assert_eq!(
            get(&format!("assets?{query}")).await,
            (200, json!({"assets":[expected],"total":1}))
        );
    }
    for query in [
        "folder=/Root/Pro",
        "folder=/Root/prod",
        "folder=/Root/Prod&org_name=Other",
        "folder=/Root&q=audit",
        "q=Private-canary",
    ] {
        assert_eq!(get(&format!("assets?{query}")).await, empty);
    }
    for query in [
        "folder=",
        "folder=Prod",
        "folder=/",
        "folder=/Root//Prod",
        "folder=/Root//",
        "org_name=%20",
    ] {
        assert_eq!(get(&format!("assets?{query}")).await.0, 400);
    }
    assert_eq!(
        get(&format!("connection?asset={}", id("deploy"))).await.1["parameters"]["asset"],
        expected
    );
    api.mode.store(WRONG_NODE, Ordering::SeqCst);
    f.req("POST", &sync, api.token(), 502).await;
    assert_eq!(
        get("assets?folder=/Root").await,
        (200, json!({"assets":[expected],"total":1}))
    );
}

#[tokio::test]
async fn login_warnings_classify_upstream_failures_without_recording_private_data() {
    use std::io::Write;
    use tracing::instrument::WithSubscriber;

    #[derive(Clone, Default)]
    struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);
    impl Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let f = Fixture::with_mode("inventory").await;
    let api = Web::start(false).await;
    let path = format!("{}/assets/sync", f.path);
    f.complete(&f.check().await).await;
    for (mode, status, reason) in [
        (BLOCKED_LOGIN, 400, "block_login"),
        (UNKNOWN_LOGIN_ERROR, 401, "unclassified"),
        (MISSING_MFA_COOKIE, 200, "missing_session_cookie"),
    ] {
        api.mode.store(mode, Ordering::SeqCst);
        let capture = Captured::default();
        let writer = capture.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let reply = f
            .req("POST", &path, confirmed_http(api.login()), 400)
            .with_subscriber(subscriber)
            .await;
        let output = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        for text in [&output, &reply.to_string()] {
            private(text);
            for sensitive in [
                "private-message-canary",
                "web-session-canary",
                "owner",
                ADMIN_SESSION,
                "127.0.0.1",
                "/api/v1/authentication/tokens/",
                &path,
            ] {
                assert!(
                    !text.contains(sensitive),
                    "login failure exposed private data"
                );
            }
        }
        let expected_status = format!("upstream_status={status}");
        let expected_reason = format!(r#"reason="{reason}""#);
        assert!(
            output.lines().any(|line| line.contains("WARN")
                && line.contains(r#"stage="login""#)
                && line.contains(&expected_status)
                && line.contains(&expected_reason)),
            "missing login warning for {status} {reason}"
        );
    }
    assert_eq!(api.requests.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn confirmed_loopback_http_supports_one_shot_token_and_password_mfa_approval() {
    let f = Fixture::with_mode("inventory").await;
    let api = Web::start(false).await;
    let assets = format!("{}/assets", f.path);
    let path = format!("{assets}/sync");
    f.complete(&f.check().await).await;
    let refresh = json!({"action":"refresh","config_version":1});
    let synced = f.req("POST", &path, confirmed_http(api.token()), 200).await;
    assert_eq!(synced["added"], 1);
    assert_eq!(synced["upstream_total"], 1);
    assert_eq!(synced["organization"]["id"], DEFAULT_ORG);
    f.req("POST", &path, refresh.clone(), 409).await;

    let verify = |challenge: &Value| {
        json!({
            "action":"verify", "method":"otp", "code":CODE, "config_version":1,
            "challenge_id":challenge["challenge_id"]
        })
    };
    let login = confirmed_http(api.login());
    let first = f.req("POST", &path, login.clone(), 200).await;
    assert_eq!(first["status"], "mfa");
    let disconnected = f
        .req(
            "POST",
            &path,
            json!({"action":"disconnect","config_version":1}),
            200,
        )
        .await;
    assert_eq!(disconnected["status"], "disconnected");
    let before = api.requests.load(Ordering::SeqCst);
    f.req("POST", &path, verify(&first), 409).await;
    assert_eq!(api.requests.load(Ordering::SeqCst), before);

    let next = f.req("POST", &path, login, 200).await;
    assert_eq!(next["status"], "mfa");
    let approval = f.req("POST", &path, verify(&next), 200).await;
    assert_eq!(approval["status"], "approval");
    let synced = f
        .req(
            "POST",
            &path,
            json!({
                "action":"approval","config_version":1,"challenge_id":approval["challenge_id"]
            }),
            200,
        )
        .await;
    assert_eq!(synced["status"], "synced");
    assert_eq!(synced["total"], 1);
    let list = f.req("GET", &assets, Value::Null, 200).await;
    assert_eq!(list["sync"]["connected"], false);
    f.req("POST", &path, refresh, 409).await;
    for value in [first, next, approval, synced, list] {
        private(&value.to_string());
    }
}

#[tokio::test]
async fn http_rejects_unsafe_options_before_dial_and_never_follows_redirects_or_secure_cookies() {
    let f = Fixture::with_mode("inventory").await;
    let api = Web::start(false).await;
    let path = format!("{}/assets/sync", f.path);
    f.complete(&f.check().await).await;
    for body in [confirmed_http(api.token()), confirmed_http(api.login())] {
        for (key, value) in [
            ("allow_insecure_http", json!(false)),
            ("auto_refresh", json!(true)),
            ("ca_pem", json!(api.pem)),
        ] {
            let mut invalid = body.clone();
            invalid[key] = value;
            private(&f.req("POST", &path, invalid, 400).await.to_string());
        }
        let mut unconfirmed = body.clone();
        unconfirmed
            .as_object_mut()
            .unwrap()
            .remove("allow_insecure_http");
        f.req("POST", &path, unconfirmed, 400).await;
        // TEST-NET-1 is outside the private-address allowlist.
        let mut public = body;
        public["base_url"] = json!("http://192.0.2.45");
        f.req("POST", &path, public, 403).await;
    }
    assert_eq!(api.connections.load(Ordering::SeqCst), 0);

    // A redirect and a Secure session cookie must both stop the exchange
    // after the first response. Neither may result in a follow-up request.
    for (mode, body) in [(4, api.token()), (6, api.login())] {
        api.mode.store(mode, Ordering::SeqCst);
        let before = api.requests.load(Ordering::SeqCst);
        private(
            &f.req("POST", &path, confirmed_http(body), 502)
                .await
                .to_string(),
        );
        assert_eq!(api.requests.load(Ordering::SeqCst), before + 1);
    }
}

#[tokio::test]
async fn password_then_mfa_approval_and_atomic_refresh_are_bound_to_the_owner_session() {
    let f = Fixture::with_mode("inventory").await;
    let api = Web::start(true).await;
    let assets = format!("{}/assets", f.path);
    let path = format!("{assets}/sync");
    f.req("POST", &path, api.login(), 409).await;
    f.complete(&f.check().await).await;
    let first = f.req("POST", &path, api.login(), 200).await;
    assert_eq!(first["status"], "mfa");
    private(&first.to_string());
    let send = json!({"action":"send_code","method":"email","challenge_id":first["challenge_id"],"config_version":1});
    assert_eq!(
        call(&f.app, "POST", &path, SECOND, send.clone()).await.0,
        409
    );
    let second = f.req("POST", &path, send.clone(), 200).await;
    assert_ne!(second["challenge_id"], first["challenge_id"]);
    f.req("POST", &path, send, 409).await;
    let verify = json!({"action":"verify","method":"otp","code":CODE,"challenge_id":second["challenge_id"],"config_version":1});
    let approval = f.req("POST", &path, verify.clone(), 200).await;
    assert_eq!(approval["status"], "approval");
    f.req("POST", &path, verify, 409).await;
    let synced = f
        .req(
            "POST",
            &path,
            json!({"action":"approval","config_version":1,"challenge_id":approval["challenge_id"]}),
            200,
        )
        .await;
    assert_eq!(
        synced,
        json!({
            "status":"synced","total":1,"added":1,"updated":0,"skipped":0,"unavailable":0,
            "upstream_total":1,"organization":{"id":DEFAULT_ORG,"name":"Default"}
        })
    );
    let list = f.req("GET", &assets, Value::Null, 200).await;
    private(&list.to_string());
    let row = &list["assets"][0];
    assert_eq!(row["agent_allowed"], false);
    assert_eq!(row["synced"], true);
    assert_eq!(list["sync"]["connected"], true);
    assert_eq!(list["sync"]["organization"], synced["organization"]);
    assert_eq!(list["sync"]["refresh_due"], false);
    let refresh = json!({"action":"refresh","config_version":1});
    assert_eq!(
        call(&f.app, "POST", &path, SECOND, refresh.clone()).await.0,
        409
    );
    f.req(
        "PATCH",
        &assets,
        json!({"ids":[row["id"]],"agent_allowed":true}),
        204,
    )
    .await;
    assert_eq!(f.req("POST", &path, refresh.clone(), 200).await["added"], 0);
    api.mode.store(2, Ordering::SeqCst);
    private(&f.req("POST", &path, refresh, 502).await.to_string());
    let intact = f.req("GET", &assets, Value::Null, 200).await;
    assert_eq!(intact["assets"][0]["agent_allowed"], true);
    assert_eq!(intact["sync"]["connected"], false);
    api.mode.store(5, Ordering::SeqCst);
    assert_eq!(
        f.req("POST", &path, api.token(), 200).await["unavailable"],
        1
    );
    let lost = f.req("GET", &assets, Value::Null, 200).await;
    assert_eq!(lost["assets"][0]["agent_allowed"], false);
    assert_eq!(lost["assets"][0]["unavailable"], true);
    assert_eq!(lost["sync"]["connected"], false);
    private(&format!(
        "{:?}",
        f.store
            .list_admin_auth_events(None, None, 200)
            .await
            .unwrap()
    ));
}

#[tokio::test]
async fn rejects_untrusted_api_wrong_identity_and_replayed_or_failed_login() {
    let f = Fixture::with_mode("inventory").await;
    let api = Web::start(true).await;
    let path = format!("{}/assets/sync", f.path);
    f.complete(&f.check().await).await;
    let mut body = api.token();
    body["ca_pem"] = Value::Null;
    f.req("POST", &path, body, 502).await;
    for (key, value, status) in [
        ("base_url", json!("http://127.0.0.1"), 400),
        ("config_version", json!(2), 409),
        ("grant", json!(true), 400),
    ] {
        let mut body = api.token();
        body[key] = value;
        f.req("POST", &path, body, status).await;
    }
    for (mode, status) in [(3, 403), (4, 502)] {
        api.mode.store(mode, Ordering::SeqCst);
        private(&f.req("POST", &path, api.token(), status).await.to_string());
    }
    let challenge = f.req("POST", &path, api.login(), 200).await;
    let bad = json!({"action":"verify","config_version":1,"challenge_id":challenge["challenge_id"],"method":"otp","code":"wrong"});
    private(&f.req("POST", &path, bad.clone(), 400).await.to_string());
    f.req("POST", &path, bad, 409).await;
    let mut body = api.token();
    body["auto_refresh"] = json!(true);
    api.mode.store(1, Ordering::SeqCst);
    f.req("POST", &path, body, 200).await;
    f.req(
        "POST",
        &path,
        json!({"action":"disconnect","config_version":1}),
        200,
    )
    .await;
    f.req(
        "POST",
        &path,
        json!({"action":"refresh","config_version":1}),
        409,
    )
    .await;
}
