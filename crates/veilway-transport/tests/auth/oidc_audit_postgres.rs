//! Obsolete PostgreSQL control-plane test support, retained as history (ADR-0023).
#![allow(dead_code)]
//! Real PostgreSQL failures exercised through the public management HTTP API.
//!
//! SQL below is exclusively fixture-owned fault injection: a trigger rejects or
//! delays one audit action. All business outcomes are observed through HTTP or
//! DatabaseStore's public methods; no internal table reads establish behavior.
use super::oidc_identity::{ORIGIN, admin_cookie, json_body, login_attempt, provider, request};
use super::*;
use std::process::Command;
use veilway_transport::admin_auth::{AdminAuth, OidcAdminSettings};

const SLUG: &str = "audit-fault-control";
const HTTP_DEADLINE: Duration = Duration::from_secs(5);

struct Postgres {
    name: String,
    url: String,
}

impl Postgres {
    async fn start() -> Self {
        let name = format!("veilway-oidc-audit-pg-{}", uuid::Uuid::new_v4());
        let output = Command::new("docker")
            .args([
                "run",
                "--detach",
                "--rm",
                "--pull=never",
                "--name",
                &name,
                "--label",
                "com.veilway.test=oidc-audit-postgres",
                "--publish",
                "127.0.0.1::5432",
                "--env",
                "POSTGRES_USER=veilway_fixture",
                "--env",
                "POSTGRES_PASSWORD=disposable-fixture-password",
                "--env",
                "POSTGRES_DB=veilway_fixture",
                "postgres@sha256:b0f9560a2de083e2cc7382e75f808c7381a32852a7ec49117deedb300e552b24",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "failed to start owned fixture: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        // Construct the guard before subsequent fallible operations so panic
        // paths also stop and remove this test's database and pending queries.
        let mut fixture = Self {
            name,
            url: String::new(),
        };
        let output = Command::new("docker")
            .args(["port", &fixture.name, "5432/tcp"])
            .output()
            .unwrap();
        assert!(output.status.success());
        let address = String::from_utf8(output.stdout).unwrap();
        assert!(address.trim().starts_with("127.0.0.1:"));
        fixture.url = format!(
            "postgres://veilway_fixture:disposable-fixture-password@{}/veilway_fixture",
            address.trim()
        );
        for _ in 0..100 {
            let output = Command::new("docker")
                .args([
                    "exec",
                    &fixture.name,
                    "pg_isready",
                    "-h",
                    "127.0.0.1",
                    "-U",
                    "veilway_fixture",
                    "-d",
                    "veilway_fixture",
                ])
                .output()
                .unwrap();
            if output.status.success() {
                return fixture;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("owned PostgreSQL fixture did not become ready");
    }

    fn inject_audit_fault(&self, action: &str, stall: bool) {
        assert!(matches!(
            action,
            "management.authorized"
                | "management.completed"
                | "logout.completed"
                | "login.completed"
        ));
        let statement = if stall {
            "PERFORM pg_sleep(30);"
        } else {
            "RAISE EXCEPTION 'fixture-only-audit-write-denied';"
        };
        // Deliberately touch only this disposable fixture. This SQL injects
        // an external database failure; it does not assert business state.
        let sql = format!(
            "CREATE FUNCTION veilway_test_audit_fault() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
                 IF NEW.action = '{action}' THEN {statement} END IF;
                 RETURN NEW;
             END $$;
             CREATE TRIGGER veilway_test_audit_fault BEFORE INSERT ON admin_auth_events
             FOR EACH ROW EXECUTE FUNCTION veilway_test_audit_fault();"
        );
        let output = Command::new("docker")
            .args([
                "exec",
                &self.name,
                "psql",
                "--no-psqlrc",
                "--username=veilway_fixture",
                "--dbname=veilway_fixture",
                "--set=ON_ERROR_STOP=1",
                "--command",
                &sql,
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "failed to install fixture fault: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

impl Drop for Postgres {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "--force", &self.name])
            .output();
    }
}

async fn postgres_app(
    database: &Postgres,
    fixture: &provider::Fixture,
) -> (axum::Router, Arc<SqliteStore>) {
    let pool = veilway_persistence::connect_and_migrate(&database.url)
        .await
        .unwrap();
    let store = Arc::new(SqliteStore::new(pool));
    let mut config = fixture.config();
    config.redirect_uri = format!("{ORIGIN}/api/v1/auth/callback");
    let auth = AdminAuth::oidc(
        veilway_identity::OidcProvider::new(config).unwrap(),
        OidcAdminSettings {
            public_origin: ORIGIN.into(),
            allowed_subjects: vec!["admin-subject-001".into()],
            session_ttl_seconds: 3600,
            allow_insecure_loopback: true,
        },
    )
    .unwrap();
    let (app, store) = app_with_existing_store_auth(None, auth, store).await;
    (app, store)
}

async fn authenticated_browser(
    app: &axum::Router,
    fixture: &provider::Fixture,
) -> (String, String) {
    let (callback, binding) = login_attempt(app, fixture, "admin-subject-001").await;
    let response = request(app, "GET", &callback, &[("cookie", &binding)], Value::Null).await;
    assert_eq!(response.headers()["location"], "/settings");
    let cookie = admin_cookie(&response);
    let session = json_body(
        request(
            app,
            "GET",
            "/api/v1/auth/session",
            &[("cookie", &cookie)],
            Value::Null,
        )
        .await,
    )
    .await;
    (cookie, session["csrf_token"].as_str().unwrap().into())
}

async fn create_workspace(
    app: &axum::Router,
    cookie: &str,
    csrf: &str,
) -> axum::response::Response {
    request(
        app,
        "POST",
        "/api/v1/workspaces",
        &[
            ("cookie", cookie),
            ("origin", ORIGIN),
            ("x-csrf-token", csrf),
        ],
        json!({"slug": SLUG, "display_name": "Audit fault control"}),
    )
    .await
}

#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn failed_authorization_audit_prevents_workspace_creation() {
    authorization_audit_contract(false).await;
}

#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn stalled_authorization_audit_returns_500_without_creating_a_workspace() {
    authorization_audit_contract(true).await;
}

async fn authorization_audit_contract(stall: bool) {
    let database = Postgres::start().await;
    let fixture = provider::Fixture::start().await;
    let (app, store) = postgres_app(&database, &fixture).await;
    let (cookie, csrf) = authenticated_browser(&app, &fixture).await;
    database.inject_audit_fault("management.authorized", stall);
    let result = tokio::time::timeout(HTTP_DEADLINE, create_workspace(&app, &cookie, &csrf)).await;
    assert!(
        store
            .list_workspaces()
            .await
            .unwrap()
            .iter()
            .all(|workspace| workspace.slug != SLUG),
        "a failed authorization audit must prevent the business write"
    );
    let response = result.expect("authorization audit must fail within the HTTP deadline");
    assert_eq!(response.status(), 500);
    let body = json_body(response).await;
    assert_eq!(body["error"]["code"], "INTERNAL");
    assert!(!body.to_string().contains("fixture-only-audit-write-denied"));
}

#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn stalled_completion_audit_preserves_the_committed_201_response() {
    let database = Postgres::start().await;
    let fixture = provider::Fixture::start().await;
    let (app, store) = postgres_app(&database, &fixture).await;
    let (cookie, csrf) = authenticated_browser(&app, &fixture).await;
    database.inject_audit_fault("management.completed", true);
    let result = tokio::time::timeout(HTTP_DEADLINE, create_workspace(&app, &cookie, &csrf)).await;
    assert!(
        store
            .list_workspaces()
            .await
            .unwrap()
            .iter()
            .any(|workspace| workspace.slug == SLUG),
        "the business operation should have committed before its completion audit"
    );
    let response = result
        .expect("committed workspace response must not wait indefinitely for its completion audit");
    assert_eq!(response.status(), 201);
    assert_eq!(json_body(response).await["slug"], SLUG);
}

#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn stalled_logout_completion_audit_preserves_revocation_and_204() {
    let database = Postgres::start().await;
    let fixture = provider::Fixture::start().await;
    let (app, store) = postgres_app(&database, &fixture).await;
    let (cookie, csrf) = authenticated_browser(&app, &fixture).await;
    database.inject_audit_fault("logout.completed", true);
    let result = tokio::time::timeout(
        HTTP_DEADLINE,
        request(
            &app,
            "POST",
            "/api/v1/auth/logout",
            &[
                ("cookie", &cookie),
                ("origin", ORIGIN),
                ("x-csrf-token", &csrf),
            ],
            Value::Null,
        ),
    )
    .await;
    assert!(
        store
            .validate_admin_session(&veilway_domain::hash_token(
                cookie.split_once('=').unwrap().1
            ))
            .await
            .unwrap()
            .is_none(),
        "logout must remain revoked when its completion audit stalls"
    );
    let response = result.expect("committed logout must return without an unbounded audit wait");
    assert_eq!(response.status(), 204);
    assert!(
        response.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
}

#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn failed_login_completion_audit_never_issues_an_administrator_cookie() {
    login_audit_contract(false).await;
}

#[tokio::test]
// Obsolete PostgreSQL control-plane contract; see ADR-0023.
#[cfg(any())]
#[ignore = "obsolete: PostgreSQL control-plane storage was retired"]
async fn stalled_login_completion_audit_returns_without_issuing_a_cookie() {
    login_audit_contract(true).await;
}

async fn login_audit_contract(stall: bool) {
    let database = Postgres::start().await;
    let fixture = provider::Fixture::start().await;
    let (app, _) = postgres_app(&database, &fixture).await;
    let (callback, binding) = login_attempt(&app, &fixture, "admin-subject-001").await;
    database.inject_audit_fault("login.completed", stall);
    let response = tokio::time::timeout(
        HTTP_DEADLINE,
        request(&app, "GET", &callback, &[("cookie", &binding)], Value::Null),
    )
    .await
    .expect("a stalled login audit must return a bounded authentication failure");
    assert_eq!(response.status(), 302);
    assert_eq!(response.headers()["location"], "/login?error=oidc_failed");
    assert!(
        response
            .headers()
            .get_all("set-cookie")
            .iter()
            .all(|header| {
                let value = header.to_str().unwrap();
                !value.starts_with("veilway_admin=") && !value.starts_with("__Host-veilway_admin=")
            })
    );
    assert_eq!(fixture.state.token_requests.lock().unwrap().len(), 1);
}
