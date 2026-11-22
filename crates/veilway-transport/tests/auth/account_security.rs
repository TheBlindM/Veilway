use super::*;
use axum::{body::Body, http::Request};

const HOST: &str = "127.0.0.1:8088";
const ORIGIN: &str = "http://127.0.0.1:8088";
const PASSWORD: &str = "Public-fixture-password-42";
const NEW_PASSWORD: &str = "Rotated-fixture-password-43";

async fn call(
    app: &axum::Router,
    method: &str,
    path: &str,
    body: Value,
    cookie: Option<&str>,
    csrf: Option<&str>,
) -> (u16, Value, Option<String>) {
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header("host", HOST)
        .header("origin", ORIGIN)
        .header("content-type", "application/json");
    if let Some(value) = cookie {
        req = req.header("cookie", value);
    }
    if let Some(value) = csrf {
        req = req.header("x-csrf-token", value);
    }
    let res = app
        .clone()
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let code = res.status().as_u16();
    let cookie = res.headers().get("set-cookie").map(|value| {
        value
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string()
    });
    let bytes = axum::body::to_bytes(res.into_body(), 1_000_000)
        .await
        .unwrap();
    (
        code,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        cookie,
    )
}

async fn local_app() -> axum::Router {
    let auth = veilway_transport::admin_auth::AdminAuth::local(ORIGIN, true).unwrap();
    app_with_auth(None, auth).await.0
}

async fn sign_in(
    app: &axum::Router,
    username: &str,
    password: &str,
    code: Option<&str>,
) -> (u16, Value, Option<String>) {
    let mut body = json!({ "username": username, "password": password });
    if let Some(code) = code {
        body["totp_code"] = json!(code);
    }
    call(app, "POST", "/api/v1/auth/sign-in", body, None, None).await
}

async fn setup_admin(app: &axum::Router) -> (String, String, String) {
    let (status, _, cookie) = call(
        app,
        "POST",
        "/api/v1/auth/setup",
        json!({"username":"admin","display_name":"Administrator","password":PASSWORD}),
        None,
        None,
    )
    .await;
    assert_eq!(status, 201);
    let cookie = cookie.unwrap();
    let (status, session, _) = call(
        app,
        "GET",
        "/api/v1/auth/session",
        Value::Null,
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, 200);
    (
        cookie,
        session["csrf_token"].as_str().unwrap().to_string(),
        session["user"]["id"].as_str().unwrap().to_string(),
    )
}

fn current_code(secret: &str, offset: i64) -> String {
    let step = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        / veilway_transport::totp::STEP_SECONDS;
    veilway_transport::totp::code_for_step(
        &veilway_transport::totp::base32_decode(secret).unwrap(),
        step + offset,
    )
}

fn b64(bytes: &[u8]) -> String {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    URL_SAFE_NO_PAD.encode(bytes)
}

fn decode_b64(value: &str) -> Vec<u8> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    URL_SAFE_NO_PAD.decode(value).unwrap()
}

fn cbor_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if bytes.len() < 24 {
        out.push(0x40 | bytes.len() as u8);
    } else {
        out.push(0x58);
        out.push(bytes.len() as u8);
    }
    out.extend_from_slice(bytes);
    out
}

fn cbor_text(value: &str) -> Vec<u8> {
    let mut out = Vec::new();
    assert!(value.len() < 24);
    out.push(0x60 | value.len() as u8);
    out.extend_from_slice(value.as_bytes());
    out
}

fn cose_key(public_key: &p256::PublicKey) -> Vec<u8> {
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    let point = public_key.to_encoded_point(false);
    let mut out = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21];
    out.extend(cbor_bytes(point.x().unwrap()));
    out.push(0x22);
    out.extend(cbor_bytes(point.y().unwrap()));
    out
}

fn client_data(kind: &str, origin: &str, challenge: &[u8]) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "type": kind,
        "challenge": b64(challenge),
        "origin": origin,
        "crossOrigin": false,
    }))
    .unwrap()
}

fn registration_attestation(rp_id: &str, credential_id: &[u8], cose: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let mut auth_data = Vec::new();
    auth_data.extend_from_slice(Sha256::digest(rp_id.as_bytes()).as_slice());
    auth_data.push(0x45); // UP | UV | AT
    auth_data.extend_from_slice(&0u32.to_be_bytes());
    auth_data.extend_from_slice(&[0u8; 16]);
    auth_data.extend_from_slice(&(credential_id.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(credential_id);
    auth_data.extend_from_slice(cose);
    let mut object = vec![0xa3];
    object.extend(cbor_text("fmt"));
    object.extend(cbor_text("none"));
    object.extend(cbor_text("authData"));
    object.extend(cbor_bytes(&auth_data));
    object.extend(cbor_text("attStmt"));
    object.push(0xa0);
    object
}

fn passkey_assertion(
    rp_id: &str,
    credential_id: &[u8],
    key: &p256::ecdsa::SigningKey,
    origin: &str,
    challenge: &[u8],
) -> (Value, Vec<u8>) {
    use p256::ecdsa::signature::Signer;
    use sha2::{Digest, Sha256};
    let client = client_data("webauthn.get", origin, challenge);
    let mut auth_data = Vec::new();
    auth_data.extend_from_slice(Sha256::digest(rp_id.as_bytes()).as_slice());
    auth_data.push(0x05); // UP | UV
    auth_data.extend_from_slice(&1u32.to_be_bytes());
    let mut signed = auth_data.clone();
    signed.extend_from_slice(Sha256::digest(&client).as_slice());
    let signature: p256::ecdsa::Signature = key.sign(&signed);
    (
        json!({
            "type": "public-key",
            "id": b64(credential_id),
            "rawId": b64(credential_id),
            "response": {
                "clientDataJSON": b64(&client),
                "authenticatorData": b64(&auth_data),
                "signature": b64(signature.to_der().as_bytes()),
            },
        }),
        auth_data,
    )
}

#[test]
fn localhost_is_an_allowed_loopback_development_origin() {
    assert!(veilway_transport::admin_auth::AdminAuth::local("http://localhost:8088", true).is_ok());
    assert!(
        veilway_transport::admin_auth::AdminAuth::local("http://localhost:8088", false).is_err(),
        "plain HTTP still requires the explicit loopback opt-in"
    );
    assert!(veilway_transport::admin_auth::AdminAuth::local("http://127.0.0.1:8088", true).is_ok());
    assert!(
        veilway_transport::admin_auth::AdminAuth::local("https://console.example.com", false)
            .is_ok()
    );
}

#[tokio::test]
async fn password_change_rotates_sessions_and_requires_the_current_password() {
    let app = local_app().await;
    let (first_cookie, _csrf, _) = setup_admin(&app).await;

    let (status, _, second_cookie) = sign_in(&app, "admin", PASSWORD, None).await;
    assert_eq!(status, 200);
    let second_cookie = second_cookie.unwrap();
    let (_, second_session, _) = call(
        &app,
        "GET",
        "/api/v1/auth/session",
        Value::Null,
        Some(&second_cookie),
        None,
    )
    .await;
    let csrf = second_session["csrf_token"].as_str().unwrap().to_string();

    let (status, body, _) = call(
        &app,
        "POST",
        "/api/v1/account/password",
        json!({"current_password":"wrong-password","new_password":NEW_PASSWORD}),
        Some(&second_cookie),
        Some(&csrf),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"]["code"], "CAPABILITY_DENIED");

    let (status, _, _) = call(
        &app,
        "POST",
        "/api/v1/account/password",
        json!({"current_password":PASSWORD,"new_password":"short7"}),
        Some(&second_cookie),
        Some(&csrf),
    )
    .await;
    assert_eq!(
        status, 400,
        "passwords shorter than 8 characters are rejected"
    );

    let (status, _, _) = call(
        &app,
        "POST",
        "/api/v1/account/password",
        json!({"current_password":PASSWORD,"new_password":PASSWORD}),
        Some(&second_cookie),
        Some(&csrf),
    )
    .await;
    assert_eq!(status, 400, "same password must be rejected");

    let (status, _, _) = call(
        &app,
        "POST",
        "/api/v1/account/password",
        json!({"current_password":PASSWORD,"new_password":NEW_PASSWORD}),
        Some(&second_cookie),
        Some(&csrf),
    )
    .await;
    assert_eq!(status, 204);

    // The other browser was signed out; the caller keeps its own session.
    let (_, first_session, _) = call(
        &app,
        "GET",
        "/api/v1/auth/session",
        Value::Null,
        Some(&first_cookie),
        None,
    )
    .await;
    assert_eq!(first_session["authenticated"], false);
    let (_, second_session, _) = call(
        &app,
        "GET",
        "/api/v1/auth/session",
        Value::Null,
        Some(&second_cookie),
        None,
    )
    .await;
    assert_eq!(second_session["authenticated"], true);

    assert_eq!(sign_in(&app, "admin", PASSWORD, None).await.0, 401);
    assert_eq!(sign_in(&app, "admin", NEW_PASSWORD, None).await.0, 200);
}

#[tokio::test]
async fn totp_can_be_enabled_replayed_recovered_and_disabled() {
    let app = local_app().await;
    let (cookie, csrf, _) = setup_admin(&app).await;

    let (status, overview, _) = call(
        &app,
        "GET",
        "/api/v1/account/security",
        Value::Null,
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(overview["totp"]["enabled"], false);
    assert_eq!(overview["passkeys"].as_array().unwrap().len(), 0);

    let (status, _, _) = call(
        &app,
        "POST",
        "/api/v1/account/totp/setup",
        json!({"password":"wrong-password"}),
        Some(&cookie),
        Some(&csrf),
    )
    .await;
    assert_eq!(
        status, 403,
        "two-factor setup requires the current password"
    );

    let (status, setup, _) = call(
        &app,
        "POST",
        "/api/v1/account/totp/setup",
        json!({"password":PASSWORD}),
        Some(&cookie),
        Some(&csrf),
    )
    .await;
    assert_eq!(status, 200, "{setup}");
    let secret = setup["secret"].as_str().unwrap();
    assert!(
        setup["otpauth_uri"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://totp/")
    );

    let (status, enabled, _) = call(
        &app,
        "POST",
        "/api/v1/account/totp/enable",
        json!({"code": current_code(secret, 0)}),
        Some(&cookie),
        Some(&csrf),
    )
    .await;
    assert_eq!(status, 200, "{enabled}");
    let recovery = enabled["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap().to_string())
        .collect::<Vec<_>>();
    assert_eq!(recovery.len(), 10);

    let (status, overview, _) = call(
        &app,
        "GET",
        "/api/v1/account/security",
        Value::Null,
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(overview["totp"]["enabled"], true);
    assert_eq!(overview["totp"]["recovery_codes_remaining"], 10);

    // Password alone no longer returns a session.
    let (status, body, _) = sign_in(&app, "admin", PASSWORD, None).await;
    assert_eq!(status, 401);
    assert_eq!(body["error"]["code"], "TWO_FACTOR_REQUIRED");
    assert_eq!(
        sign_in(&app, "admin", PASSWORD, Some("000000")).await.0,
        401
    );

    // The code used during enrollment is consumed; use the next period.
    let next = current_code(secret, 1);
    let (status, _, _) = sign_in(&app, "admin", PASSWORD, Some(&next)).await;
    assert_eq!(status, 200);
    // A successful password sign-in must not consume the session cookie's
    // useful lifetime, but the same TOTP code cannot be replayed.
    assert_eq!(sign_in(&app, "admin", PASSWORD, Some(&next)).await.0, 401);

    let (status, _, _) = sign_in(&app, "admin", PASSWORD, Some(&recovery[0])).await;
    assert_eq!(status, 200);
    assert_eq!(
        sign_in(&app, "admin", PASSWORD, Some(&recovery[0])).await.0,
        401,
        "recovery codes are single use"
    );

    let (status, _, _) = call(
        &app,
        "POST",
        "/api/v1/account/totp/disable",
        json!({"password":PASSWORD,"code":recovery[1]}),
        Some(&cookie),
        Some(&csrf),
    )
    .await;
    assert_eq!(status, 204);
    assert_eq!(sign_in(&app, "admin", PASSWORD, None).await.0, 200);
}

#[tokio::test]
async fn password_change_requires_second_factor_when_enrolled() {
    let app = local_app().await;
    let (cookie, csrf, _) = setup_admin(&app).await;
    let (status, setup, _) = call(
        &app,
        "POST",
        "/api/v1/account/totp/setup",
        json!({"password":PASSWORD}),
        Some(&cookie),
        Some(&csrf),
    )
    .await;
    assert_eq!(status, 200);
    let secret = setup["secret"].as_str().unwrap();
    let (status, enabled, _) = call(
        &app,
        "POST",
        "/api/v1/account/totp/enable",
        json!({"code": current_code(secret, 0)}),
        Some(&cookie),
        Some(&csrf),
    )
    .await;
    assert_eq!(status, 200);
    let recovery = enabled["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap().to_string())
        .collect::<Vec<_>>();

    let (status, body, _) = call(
        &app,
        "POST",
        "/api/v1/account/password",
        json!({"current_password":PASSWORD,"new_password":NEW_PASSWORD}),
        Some(&cookie),
        Some(&csrf),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"]["code"], "CAPABILITY_DENIED");

    let (status, _, _) = call(
        &app,
        "POST",
        "/api/v1/account/password",
        json!({"current_password":PASSWORD,"new_password":NEW_PASSWORD,"code":recovery[0]}),
        Some(&cookie),
        Some(&csrf),
    )
    .await;
    assert_eq!(status, 204);
    let (status, _, _) = sign_in(&app, "admin", NEW_PASSWORD, Some(&recovery[1])).await;
    assert_eq!(status, 200);
}

#[tokio::test]
async fn passkey_availability_follows_the_console_origin() {
    let app = local_app().await;
    let (cookie, csrf, _) = setup_admin(&app).await;
    let (status, overview, _) = call(
        &app,
        "GET",
        "/api/v1/account/security",
        Value::Null,
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(overview["passkey_available"], false);
    assert!(
        overview["passkey_unavailable_reason"]
            .as_str()
            .unwrap()
            .contains("domain")
    );
    let (status, _, _) = call(
        &app,
        "POST",
        "/api/v1/account/passkeys/options",
        json!({"password":PASSWORD}),
        Some(&cookie),
        Some(&csrf),
    )
    .await;
    assert_eq!(
        status, 400,
        "IP origins cannot host a WebAuthn relying party"
    );
}

#[tokio::test]
async fn account_deletion_blocks_owners_and_the_last_administrator() {
    let app = local_app().await;
    let (cookie, csrf, admin_id) = setup_admin(&app).await;
    let (status, overview, _) = call(
        &app,
        "GET",
        "/api/v1/account/security",
        Value::Null,
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(overview["can_delete"], false);
    assert!(
        overview["delete_blocked_reason"]
            .as_str()
            .unwrap()
            .contains("last active platform administrator")
    );

    let (status, _, _) = call(
        &app,
        "DELETE",
        "/api/v1/account",
        json!({"password":PASSWORD}),
        Some(&cookie),
        Some(&csrf),
    )
    .await;
    assert_eq!(status, 409);

    // A regular member with no workspace ownership may delete themselves.
    let (status, member, _) = call(
        &app,
        "POST",
        "/api/v1/users",
        json!({"username":"member","display_name":"Member","password":"Member-fixture-password-77","platform_admin":false}),
        Some(&cookie),
        Some(&csrf),
    )
    .await;
    assert_eq!(status, 201, "{member}");
    let member_id = member["id"].as_str().unwrap().to_string();
    let (status, _, member_cookie) =
        sign_in(&app, "member", "Member-fixture-password-77", None).await;
    assert_eq!(status, 200);
    let member_cookie = member_cookie.unwrap();
    let (_, session, _) = call(
        &app,
        "GET",
        "/api/v1/auth/session",
        Value::Null,
        Some(&member_cookie),
        None,
    )
    .await;
    let member_csrf = session["csrf_token"].as_str().unwrap();
    let (status, _, cleared) = call(
        &app,
        "DELETE",
        "/api/v1/account",
        json!({"password":"Member-fixture-password-77"}),
        Some(&member_cookie),
        Some(member_csrf),
    )
    .await;
    assert_eq!(status, 204);
    assert!(cleared.unwrap().ends_with('='));
    assert_eq!(
        sign_in(&app, "member", "Member-fixture-password-77", None)
            .await
            .0,
        401
    );
    // The administrator remains and is still usable.
    let (status, _, _) = call(
        &app,
        "GET",
        "/api/v1/users",
        Value::Null,
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_ne!(admin_id, member_id);
}

#[tokio::test]
async fn administrator_password_reset_clears_second_factors_and_sessions() {
    let app = local_app().await;
    let (cookie, csrf, admin_id) = setup_admin(&app).await;

    let (status, setup, _) = call(
        &app,
        "POST",
        "/api/v1/account/totp/setup",
        json!({"password":PASSWORD}),
        Some(&cookie),
        Some(&csrf),
    )
    .await;
    assert_eq!(status, 200);
    let secret = setup["secret"].as_str().unwrap();
    let (status, _, _) = call(
        &app,
        "POST",
        "/api/v1/account/totp/enable",
        json!({"code": current_code(secret, 0)}),
        Some(&cookie),
        Some(&csrf),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(sign_in(&app, "admin", PASSWORD, None).await.0, 401);

    let (status, _, _) = call(
        &app,
        "POST",
        &format!("/api/v1/users/{admin_id}/password"),
        json!({"password":NEW_PASSWORD}),
        Some(&cookie),
        Some(&csrf),
    )
    .await;
    assert_eq!(status, 204);
    // The reset revoked every session, including the caller's.
    let (_, session, _) = call(
        &app,
        "GET",
        "/api/v1/auth/session",
        Value::Null,
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(session["authenticated"], false);
    assert_eq!(sign_in(&app, "admin", NEW_PASSWORD, None).await.0, 200);
}

#[tokio::test]
async fn passkey_registration_options_require_a_password_and_a_domain_origin() {
    let auth =
        veilway_transport::admin_auth::AdminAuth::local("https://console.example.com", false)
            .unwrap();
    let app = app_with_auth(None, auth).await.0;
    let request =
        |method: &str, path: &str, body: Value, cookie: Option<String>, csrf: Option<String>| {
            let mut req = Request::builder()
                .method(method)
                .uri(path)
                .header("host", "console.example.com")
                .header("origin", "https://console.example.com")
                .header("content-type", "application/json");
            if let Some(value) = cookie {
                req = req.header("cookie", value);
            }
            if let Some(value) = csrf {
                req = req.header("x-csrf-token", value);
            }
            let app = app.clone();
            async move {
                let res = app
                    .oneshot(req.body(Body::from(body.to_string())).unwrap())
                    .await
                    .unwrap();
                let code = res.status().as_u16();
                let cookie = res.headers().get("set-cookie").map(|value| {
                    value
                        .to_str()
                        .unwrap()
                        .split(';')
                        .next()
                        .unwrap()
                        .to_string()
                });
                let bytes = axum::body::to_bytes(res.into_body(), 1_000_000)
                    .await
                    .unwrap();
                (
                    code,
                    serde_json::from_slice(&bytes).unwrap_or(Value::Null),
                    cookie,
                )
            }
        };

    let (status, _, cookie) = request(
        "POST",
        "/api/v1/auth/setup",
        json!({"username":"admin","display_name":"Administrator","password":PASSWORD}),
        None,
        None,
    )
    .await;
    assert_eq!(status, 201);
    let cookie = cookie.unwrap();
    let (_, session, _) = request(
        "GET",
        "/api/v1/auth/session",
        Value::Null,
        Some(cookie.clone()),
        None,
    )
    .await;
    let csrf = session["csrf_token"].as_str().unwrap().to_string();

    let (status, _, _) = request(
        "POST",
        "/api/v1/account/passkeys/options",
        json!({"password":"wrong-password"}),
        Some(cookie.clone()),
        Some(csrf.clone()),
    )
    .await;
    assert_eq!(status, 403);
    let (status, options, _) = request(
        "POST",
        "/api/v1/account/passkeys/options",
        json!({"password":PASSWORD}),
        Some(cookie.clone()),
        Some(csrf.clone()),
    )
    .await;
    assert_eq!(status, 200, "{options}");
    assert!(options["ceremony_id"].is_string());
    assert_eq!(options["publicKey"]["rp"]["id"], "console.example.com");
    assert_eq!(
        options["publicKey"]["authenticatorSelection"]["residentKey"],
        "required"
    );
    assert_eq!(
        options["publicKey"]["authenticatorSelection"]["userVerification"],
        "required"
    );
    assert_eq!(options["publicKey"]["pubKeyCredParams"][0]["alg"], -7);

    // The ceremony is single use: a malformed finish consumes it and fails.
    let ceremony = options["ceremony_id"].as_str().unwrap();
    let (status, body, _) = request(
        "POST",
        "/api/v1/account/passkeys",
        json!({"ceremony_id":ceremony,"name":"Laptop","response":{}}),
        Some(cookie.clone()),
        Some(csrf.clone()),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    let (status, _, _) = request(
        "POST",
        "/api/v1/account/passkeys",
        json!({"ceremony_id":ceremony,"name":"Laptop","response":{}}),
        Some(cookie.clone()),
        Some(csrf.clone()),
    )
    .await;
    assert_eq!(status, 403, "consumed ceremonies cannot be replayed");

    // A complete synthetic browser ceremony: register, then sign in with a
    // discoverable passkey and verify the session and last-used timestamp.
    let (status, options, _) = request(
        "POST",
        "/api/v1/account/passkeys/options",
        json!({"password":PASSWORD}),
        Some(cookie.clone()),
        Some(csrf.clone()),
    )
    .await;
    assert_eq!(status, 200, "{options}");
    let ceremony = options["ceremony_id"].as_str().unwrap().to_string();
    let challenge = decode_b64(options["publicKey"]["challenge"].as_str().unwrap());
    let rp_id = "console.example.com";
    let origin = "https://console.example.com";
    let signing_key = p256::ecdsa::SigningKey::random(&mut rand::thread_rng());
    let public_key = signing_key.verifying_key().into();
    let credential_id = vec![7u8; 32];
    let registration = json!({
        "type": "public-key",
        "id": b64(&credential_id),
        "rawId": b64(&credential_id),
        "response": {
            "transports": ["internal"],
            "clientDataJSON": b64(&client_data("webauthn.create", origin, &challenge)),
            "attestationObject": b64(&registration_attestation(
                rp_id,
                &credential_id,
                &cose_key(&public_key),
            )),
        },
    });
    let (status, passkey, _) = request(
        "POST",
        "/api/v1/account/passkeys",
        json!({"ceremony_id":ceremony,"name":"Laptop","response":registration}),
        Some(cookie.clone()),
        Some(csrf.clone()),
    )
    .await;
    assert_eq!(status, 200, "{passkey}");
    assert_eq!(passkey["name"], "Laptop");
    assert!(passkey["last_used_at"].is_null());
    let (_, overview, _) = request(
        "GET",
        "/api/v1/account/security",
        Value::Null,
        Some(cookie.clone()),
        None,
    )
    .await;
    assert_eq!(overview["passkeys"].as_array().unwrap().len(), 1);

    let (status, login_options, _) = request(
        "POST",
        "/api/v1/auth/passkey/options",
        json!({}),
        None,
        None,
    )
    .await;
    assert_eq!(status, 200, "{login_options}");
    assert!(
        login_options["publicKey"]["allowCredentials"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let login_ceremony = login_options["ceremony_id"].as_str().unwrap();
    let login_challenge = decode_b64(login_options["publicKey"]["challenge"].as_str().unwrap());
    let (assertion, _) = passkey_assertion(
        rp_id,
        &credential_id,
        &signing_key,
        origin,
        &login_challenge,
    );
    let (status, login_body, login_cookie) = request(
        "POST",
        "/api/v1/auth/passkey/verify",
        json!({"ceremony_id":login_ceremony,"response":assertion}),
        None,
        None,
    )
    .await;
    assert_eq!(status, 200, "{login_body}");
    let login_cookie = login_cookie.unwrap();
    let (_, session, _) = request(
        "GET",
        "/api/v1/auth/session",
        Value::Null,
        Some(login_cookie),
        None,
    )
    .await;
    assert_eq!(session["authenticated"], true);
    assert_eq!(session["user"]["username"], "admin");
    let (_, overview, _) = request(
        "GET",
        "/api/v1/account/security",
        Value::Null,
        Some(cookie),
        None,
    )
    .await;
    assert!(overview["passkeys"][0]["last_used_at"].is_number());
}
