mod support;

use std::collections::HashMap;
use support::*;
use veilway_identity::OidcIdentity;

#[tokio::test]
async fn exchange_verifies_signed_identity_and_sends_code_pkce_only_to_fixed_token_endpoint() {
    let fixture = Fixture::start().await;
    let identity = fixture
        .provider()
        .exchange_code(CODE, VERIFIER, NONCE)
        .await
        .unwrap();
    assert_eq!(
        identity,
        OidcIdentity {
            issuer: fixture.issuer.clone(),
            subject: "admin-subject-001".into(),
            display_name: Some("Ada 管理员".into())
        }
    );
    let requests = fixture.state.token_requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].1,
        HashMap::from([
            ("grant_type".into(), "authorization_code".into()),
            ("client_id".into(), CLIENT.into()),
            ("code".into(), CODE.into()),
            ("code_verifier".into(), VERIFIER.into()),
            ("redirect_uri".into(), REDIRECT.into()),
        ])
    );
    assert!(requests[0].0.get("authorization").is_none());
    assert!(!format!("{identity:?}").contains(ACCESS_TOKEN));
}

#[tokio::test]
async fn failed_discovery_is_single_flight_for_a_concurrent_login_burst() {
    use std::sync::atomic::Ordering;
    let fixture = Fixture::start().await;
    *fixture.state.metadata.lock().unwrap() = Reply::Error("private upstream error".into());
    let provider = fixture.provider();
    let mut logins = tokio::task::JoinSet::new();
    for _ in 0..16 {
        let provider = provider.clone();
        logins.spawn(async move { provider.exchange_code(CODE, VERIFIER, NONCE).await });
    }
    while let Some(result) = logins.join_next().await {
        assert!(result.unwrap().is_err());
    }
    assert_eq!(fixture.state.metadata_reads.load(Ordering::SeqCst), 1);
    assert!(fixture.state.token_requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn confidential_clients_use_oauth_percent_encoded_basic_auth() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let fixture = Fixture::start().await;
    let mut config = fixture.config();
    config.client_id = "veilway+admin:ui".into();
    config.client_secret = Some("confidential/secret?x&y=+:".into());
    let mut claims = fixture.valid_claims();
    claims["aud"] = serde_json::json!(config.client_id);
    fixture.set_claims(&claims, "current");
    let provider = veilway_identity::OidcProvider::new(config).unwrap();
    provider.exchange_code(CODE, VERIFIER, NONCE).await.unwrap();
    let requests = fixture.state.token_requests.lock().unwrap();
    let expected = format!(
        "Basic {}",
        STANDARD.encode("veilway%2Badmin%3Aui:confidential%2Fsecret%3Fx%26y%3D%2B%3A")
    );
    assert_eq!(requests[0].0["authorization"], expected);
    assert!(!requests[0].1.contains_key("client_secret"));
}

#[tokio::test]
async fn rejects_invalid_signature_required_claims_audience_nonce_and_timestamps() {
    use serde_json::json;
    use veilway_domain::ErrorCode;
    let fixture = Fixture::start().await;
    let provider = fixture.provider();
    provider.exchange_code(CODE, VERIFIER, NONCE).await.unwrap();
    let now = jsonwebtoken::get_current_timestamp();
    for (name, value) in [
        ("iss", json!("https://different-issuer.example")),
        ("sub", json!("")),
        ("sub", json!(42)),
        ("aud", json!("other-client")),
        ("aud", json!([])),
        ("aud", json!([CLIENT, "other-client"])),
        ("aud", json!([CLIENT, CLIENT])),
        ("azp", json!("other-client")),
        ("nonce", json!("different-nonce")),
        ("exp", json!(now - 1)),
        ("exp", json!(now)),
        ("iat", json!(now + 120)),
        ("iat", json!(now - 1200)),
        ("nbf", json!(now + 120)),
    ] {
        let mut claims = fixture.valid_claims();
        claims[name] = value;
        fixture.set_claims(&claims, "current");
        let error = provider
            .exchange_code(CODE, VERIFIER, NONCE)
            .await
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::AuthRequired, "claim {name}");
    }
    for missing in ["iss", "sub", "aud", "exp", "iat", "nonce"] {
        let mut claims = fixture.valid_claims();
        claims.as_object_mut().unwrap().remove(missing);
        fixture.set_claims(&claims, "current");
        assert_eq!(
            provider
                .exchange_code(CODE, VERIFIER, NONCE)
                .await
                .unwrap_err()
                .code,
            ErrorCode::AuthRequired,
            "missing {missing}"
        );
    }
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    header.kid = Some("current".into());
    fixture.set_token(sign(&header, &fixture.valid_claims(), "rotated"));
    assert_eq!(
        provider
            .exchange_code(CODE, VERIFIER, NONCE)
            .await
            .unwrap_err()
            .code,
        ErrorCode::AuthRequired
    );
    let mut claims = fixture.valid_claims();
    claims["aud"] = json!([CLIENT]);
    claims["azp"] = json!(CLIENT);
    fixture.set_claims(&claims, "current");
    provider.exchange_code(CODE, VERIFIER, NONCE).await.unwrap();
}

#[tokio::test]
async fn rejects_untrusted_jose_headers_and_hmac_algorithm_confusion() {
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    use veilway_domain::ErrorCode;
    let fixture = Fixture::start().await;
    let provider = fixture.provider();
    let mut header = Header::new(Algorithm::HS256);
    header.kid = Some("current".into());
    fixture.set_token(
        encode(
            &header,
            &fixture.valid_claims(),
            &EncodingKey::from_secret(b"public-key-bytes-are-not-a-secret"),
        )
        .unwrap(),
    );
    assert_eq!(
        provider
            .exchange_code(CODE, VERIFIER, NONCE)
            .await
            .unwrap_err()
            .code,
        ErrorCode::AuthRequired
    );
    for header_case in 0..7 {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("current".into());
        match header_case {
            0 => header.kid = None,
            1 => header.jku = Some(format!("{}/jwks", fixture.issuer)),
            2 => header.x5u = Some(format!("{}/jwks", fixture.issuer)),
            3 => header.crit = Some(vec!["unsupported".into()]),
            4 => header.extras.insert("b64", false),
            5 => header.typ = Some("at+jwt".into()),
            6 => header.cty = Some("JWT".into()),
            _ => unreachable!(),
        }
        fixture.set_token(sign(&header, &fixture.valid_claims(), "current"));
        assert_eq!(
            provider
                .exchange_code(CODE, VERIFIER, NONCE)
                .await
                .unwrap_err()
                .code,
            ErrorCode::AuthRequired,
            "header case {header_case}"
        );
    }
    assert_eq!(
        fixture
            .state
            .jwks_reads
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
}

#[tokio::test]
async fn rotates_to_new_kid_once_and_rejects_removed_keys_without_refresh_storm() {
    use serde_json::json;
    use std::sync::atomic::Ordering;
    let fixture = Fixture::start().await;
    let provider = fixture.provider();
    provider.exchange_code(CODE, VERIFIER, NONCE).await.unwrap();
    *fixture.state.jwks.lock().unwrap() = Reply::Json(json!({"keys": [jwk("rotated")]}));
    fixture.set_claims(&fixture.valid_claims(), "rotated");
    provider.exchange_code(CODE, VERIFIER, NONCE).await.unwrap();
    assert_eq!(fixture.state.jwks_reads.load(Ordering::SeqCst), 2);
    fixture.set_claims(&fixture.valid_claims(), "current");
    assert!(provider.exchange_code(CODE, VERIFIER, NONCE).await.is_err());
    for index in 0..16 {
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
        header.kid = Some(format!("unknown-{index}"));
        fixture.set_token(sign(&header, &fixture.valid_claims(), "current"));
        assert!(provider.exchange_code(CODE, VERIFIER, NONCE).await.is_err());
    }
    assert_eq!(fixture.state.jwks_reads.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn concurrent_logins_share_discovery_and_jwks_fetches() {
    use std::sync::atomic::Ordering;
    let fixture = Fixture::start().await;
    let provider = fixture.provider();
    let mut logins = tokio::task::JoinSet::new();
    for _ in 0..16 {
        let provider = provider.clone();
        logins.spawn(async move { provider.exchange_code(CODE, VERIFIER, NONCE).await });
    }
    while let Some(result) = logins.join_next().await {
        result.unwrap().unwrap();
    }
    assert_eq!(fixture.state.metadata_reads.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.state.jwks_reads.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn incompatible_discovery_never_receives_an_authorization_code() {
    use serde_json::json;
    for (field, value) in [
        ("issuer", json!("https://unexpected.example")),
        ("response_types_supported", json!(["id_token"])),
        ("grant_types_supported", json!(["implicit"])),
        ("subject_types_supported", json!(["unknown"])),
        ("id_token_signing_alg_values_supported", json!(["HS256"])),
        ("code_challenge_methods_supported", json!(["plain"])),
        ("code_challenge_methods_supported", json!(null)),
        (
            "token_endpoint_auth_methods_supported",
            json!(["client_secret_post"]),
        ),
        ("response_modes_supported", json!(["fragment"])),
        ("scopes_supported", json!(["openid"])),
        ("token_endpoint", json!("http://192.0.2.1/token")),
        (
            "authorization_endpoint",
            json!("http://localhost/authorize"),
        ),
        ("jwks_uri", json!("http://127.0.0.1/jwks#ignored")),
        (
            "token_endpoint",
            json!("https://user:secret@provider.example/token"),
        ),
    ] {
        let fixture = Fixture::start().await;
        fixture.update_metadata(|doc| doc[field] = value);
        assert!(
            fixture
                .provider()
                .exchange_code(CODE, VERIFIER, NONCE)
                .await
                .is_err(),
            "field {field}"
        );
        assert!(
            fixture.state.token_requests.lock().unwrap().is_empty(),
            "field {field}"
        );
    }
}

#[test]
fn production_configuration_rejects_http_credentials_fragments_and_hostname_loopback() {
    use veilway_identity::{OidcConfig, OidcProvider};
    let config = |issuer: &str, insecure| OidcConfig {
        issuer: issuer.into(),
        client_id: CLIENT.into(),
        client_secret: None,
        redirect_uri: "https://veilway.example/admin/auth/callback".into(),
        allow_insecure_loopback: insecure,
    };
    for (issuer, insecure) in [
        ("http://127.0.0.1", false),
        ("http://provider.example", true),
        ("http://localhost", true),
        ("http://127.1", true),
        ("http://2130706433", true),
        ("http://0x7f000001", true),
        ("https://user:password@provider.example", false),
        ("https://provider.example?x=y", false),
        ("https://provider.example#fragment", false),
        ("file:///tmp/issuer", false),
    ] {
        assert!(
            OidcProvider::new(config(issuer, insecure)).is_err(),
            "{issuer}"
        );
    }
    assert!(OidcProvider::new(config("https://provider.example/realm/one", false)).is_ok());
    assert!(OidcProvider::new(config("http://[::1]:1234", true)).is_ok());
}

#[tokio::test]
async fn refuses_redirects_at_discovery_token_and_jwks_boundaries() {
    use std::sync::atomic::Ordering;
    for endpoint in ["metadata", "token", "jwks"] {
        let target = Fixture::start().await;
        let fixture = Fixture::start().await;
        let redirect = Reply::Redirect(format!(
            "{}/.well-known/openid-configuration",
            target.issuer
        ));
        match endpoint {
            "metadata" => *fixture.state.metadata.lock().unwrap() = redirect,
            "token" => *fixture.state.token.lock().unwrap() = redirect,
            "jwks" => *fixture.state.jwks.lock().unwrap() = redirect,
            _ => unreachable!(),
        }
        assert!(
            fixture
                .provider()
                .exchange_code(CODE, VERIFIER, NONCE)
                .await
                .is_err()
        );
        assert_eq!(
            target.state.metadata_reads.load(Ordering::SeqCst),
            0,
            "{endpoint}"
        );
        assert!(target.state.token_requests.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn rejects_chunked_oversized_responses_at_every_network_boundary() {
    for endpoint in ["metadata", "token", "jwks"] {
        let fixture = Fixture::start().await;
        let oversized = Reply::Chunked(256 * 1024);
        match endpoint {
            "metadata" => *fixture.state.metadata.lock().unwrap() = oversized,
            "token" => *fixture.state.token.lock().unwrap() = oversized,
            "jwks" => *fixture.state.jwks.lock().unwrap() = oversized,
            _ => unreachable!(),
        }
        assert!(
            fixture
                .provider()
                .exchange_code(CODE, VERIFIER, NONCE)
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn provider_errors_and_debug_do_not_reflect_secrets_codes_or_tokens() {
    let fixture = Fixture::start().await;
    let mut config = fixture.config();
    config.client_secret = Some("test-client-secret-never-log-this".into());
    let debug_config = format!("{config:?}");
    let provider = veilway_identity::OidcProvider::new(config).unwrap();
    *fixture.state.token.lock().unwrap() = Reply::Error(format!(
        "{CODE} {ACCESS_TOKEN} test-client-secret-never-log-this"
    ));
    let error = provider
        .exchange_code(CODE, VERIFIER, NONCE)
        .await
        .unwrap_err();
    let output = format!("{error} {error:?} {provider:?} {debug_config}");
    for secret in [
        CODE,
        VERIFIER,
        NONCE,
        ACCESS_TOKEN,
        "test-client-secret-never-log-this",
        &fixture.issuer,
    ] {
        assert!(!output.contains(secret));
    }
}

#[tokio::test]
async fn rejects_ambiguous_ineligible_and_oversized_jwks() {
    use serde_json::json;
    for mode in 0..7 {
        let fixture = Fixture::start().await;
        let mut key = jwk("current");
        let keys = match mode {
            0 => vec![key.clone(), key],
            1 => {
                key["use"] = json!("enc");
                vec![key]
            }
            2 => {
                key["key_ops"] = json!(["sign"]);
                vec![key]
            }
            3 => {
                key["alg"] = json!("RS512");
                vec![key]
            }
            4 => {
                key["n"] = json!("AQAB");
                vec![key]
            }
            5 => (0..33)
                .map(|index| {
                    let mut key = key.clone();
                    key["kid"] = json!(format!("key-{index}"));
                    key
                })
                .collect(),
            6 => Vec::new(),
            _ => unreachable!(),
        };
        *fixture.state.jwks.lock().unwrap() = Reply::Json(json!({"keys": keys}));
        assert!(
            fixture
                .provider()
                .exchange_code(CODE, VERIFIER, NONCE)
                .await
                .is_err(),
            "mode {mode}"
        );
    }
}

#[tokio::test]
async fn cancelled_discovery_releases_refresh_lock_for_next_login() {
    use std::{sync::atomic::Ordering, time::Duration};
    let fixture = Fixture::start().await;
    let good_metadata = fixture.state.metadata.lock().unwrap().clone();
    *fixture.state.metadata.lock().unwrap() = Reply::Hang;
    let provider = fixture.provider();
    let task_provider = provider.clone();
    let login =
        tokio::spawn(async move { task_provider.exchange_code(CODE, VERIFIER, NONCE).await });
    tokio::time::timeout(Duration::from_secs(3), async {
        while fixture.state.metadata_reads.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    login.abort();
    assert!(login.await.unwrap_err().is_cancelled());
    *fixture.state.metadata.lock().unwrap() = good_metadata;
    tokio::time::timeout(
        Duration::from_secs(3),
        provider.exchange_code(CODE, VERIFIER, NONCE),
    )
    .await
    .unwrap()
    .unwrap();
}

#[tokio::test]
async fn thirty_second_deadline_covers_network_and_cache_lock_waiters() {
    use std::{sync::atomic::Ordering, time::Duration};
    let fixture = Fixture::start().await;
    *fixture.state.metadata.lock().unwrap() = Reply::Hang;
    let provider = fixture.provider();
    let first_provider = provider.clone();
    let first =
        tokio::spawn(async move { first_provider.exchange_code(CODE, VERIFIER, NONCE).await });
    tokio::time::timeout(Duration::from_secs(3), async {
        while fixture.state.metadata_reads.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let second = tokio::spawn(async move { provider.exchange_code(CODE, VERIFIER, NONCE).await });
    tokio::task::yield_now().await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(31)).await;
    for task in [first, second] {
        assert_eq!(
            task.await.unwrap().unwrap_err().code,
            veilway_domain::ErrorCode::UpstreamUnavailable
        );
    }
    tokio::time::resume();
}

#[tokio::test]
async fn failed_expired_jwks_refresh_never_uses_stale_signing_keys() {
    use std::time::Duration;
    let fixture = Fixture::start().await;
    let provider = fixture.provider();
    provider.exchange_code(CODE, VERIFIER, NONCE).await.unwrap();
    *fixture.state.jwks.lock().unwrap() = Reply::Error("unavailable".into());
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(301)).await;
    tokio::time::resume();
    assert!(provider.exchange_code(CODE, VERIFIER, NONCE).await.is_err());
}

#[tokio::test]
async fn preserves_registered_redirect_and_provider_endpoint_queries() {
    let fixture = Fixture::start().await;
    fixture.update_metadata(|doc| {
        for field in ["authorization_endpoint", "token_endpoint", "jwks_uri"] {
            doc[field] = serde_json::json!(format!("{}?tenant=one", doc[field].as_str().unwrap()));
        }
    });
    let mut config = fixture.config();
    config.redirect_uri = format!("{REDIRECT}?tenant=one");
    let provider = veilway_identity::OidcProvider::new(config).unwrap();
    let authorization = provider
        .authorization_url(NONCE, NONCE, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
        .await
        .unwrap();
    let query: HashMap<_, _> = reqwest::Url::parse(&authorization)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect();
    assert_eq!(query.get("tenant").unwrap(), "one");
    assert_eq!(
        query.get("redirect_uri").unwrap(),
        &format!("{REDIRECT}?tenant=one")
    );
    provider.exchange_code(CODE, VERIFIER, NONCE).await.unwrap();
    assert_eq!(
        fixture.state.token_requests.lock().unwrap()[0].1["redirect_uri"],
        format!("{REDIRECT}?tenant=one")
    );
}

#[tokio::test]
async fn rejects_protocol_parameter_collisions_in_fixed_endpoint_queries() {
    for (endpoint, key) in [
        ("authorization_endpoint", "state"),
        ("authorization_endpoint", "client_id"),
        ("authorization_endpoint", "code_challenge_method"),
        ("token_endpoint", "code"),
        ("token_endpoint", "client_secret"),
    ] {
        let fixture = Fixture::start().await;
        fixture.update_metadata(|doc| {
            doc[endpoint] = serde_json::json!(format!(
                "{}?{key}=attacker",
                doc[endpoint].as_str().unwrap()
            ))
        });
        assert!(
            fixture
                .provider()
                .exchange_code(CODE, VERIFIER, NONCE)
                .await
                .is_err()
        );
        assert!(fixture.state.token_requests.lock().unwrap().is_empty());
    }
    for parameter in ["state", "code", "iss", "error"] {
        let fixture = Fixture::start().await;
        let mut config = fixture.config();
        config.redirect_uri = format!("{REDIRECT}?{parameter}=fixed");
        assert!(veilway_identity::OidcProvider::new(config).is_err());
    }
}

#[tokio::test]
async fn optional_discovery_auth_method_defaults_to_basic_never_none() {
    let fixture = Fixture::start().await;
    fixture.update_metadata(|doc| {
        doc.as_object_mut()
            .unwrap()
            .remove("token_endpoint_auth_methods_supported");
        doc.as_object_mut().unwrap().remove("grant_types_supported");
    });
    assert!(
        fixture
            .provider()
            .exchange_code(CODE, VERIFIER, NONCE)
            .await
            .is_err()
    );
    assert!(fixture.state.token_requests.lock().unwrap().is_empty());
    let mut config = fixture.config();
    config.client_secret = Some("fixture-confidential-client-secret".into());
    veilway_identity::OidcProvider::new(config)
        .unwrap()
        .exchange_code(CODE, VERIFIER, NONCE)
        .await
        .unwrap();
}

#[tokio::test]
async fn failed_jwks_fetch_is_single_flight_for_a_concurrent_login_burst() {
    use std::sync::atomic::Ordering;
    let fixture = Fixture::start().await;
    *fixture.state.jwks.lock().unwrap() = Reply::Error("unavailable".into());
    let provider = fixture.provider();
    let mut logins = tokio::task::JoinSet::new();
    for _ in 0..16 {
        let provider = provider.clone();
        logins.spawn(async move { provider.exchange_code(CODE, VERIFIER, NONCE).await });
    }
    while let Some(result) = logins.join_next().await {
        assert!(result.unwrap().is_err());
    }
    assert_eq!(fixture.state.metadata_reads.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.state.jwks_reads.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn cancelled_jwks_rotation_releases_refresh_lock_without_restoring_stale_keys() {
    use std::{sync::atomic::Ordering, time::Duration};
    let fixture = Fixture::start().await;
    let provider = fixture.provider();
    provider.exchange_code(CODE, VERIFIER, NONCE).await.unwrap();
    *fixture.state.jwks.lock().unwrap() = Reply::Hang;
    fixture.set_claims(&fixture.valid_claims(), "rotated");
    let first_provider = provider.clone();
    let first =
        tokio::spawn(async move { first_provider.exchange_code(CODE, VERIFIER, NONCE).await });
    tokio::time::timeout(Duration::from_secs(3), async {
        while fixture.state.jwks_reads.load(Ordering::SeqCst) < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    *fixture.state.jwks.lock().unwrap() =
        Reply::Json(serde_json::json!({"keys": [jwk("rotated")]}));
    tokio::time::timeout(
        Duration::from_secs(3),
        provider.exchange_code(CODE, VERIFIER, NONCE),
    )
    .await
    .unwrap()
    .unwrap();
    fixture.set_claims(&fixture.valid_claims(), "current");
    assert!(provider.exchange_code(CODE, VERIFIER, NONCE).await.is_err());
}

#[tokio::test]
async fn token_and_jwks_network_phases_share_the_operation_deadline() {
    use std::{sync::atomic::Ordering, time::Duration};
    for phase in ["token", "jwks"] {
        let fixture = Fixture::start().await;
        if phase == "token" {
            *fixture.state.token.lock().unwrap() = Reply::Hang;
        } else {
            *fixture.state.jwks.lock().unwrap() = Reply::Hang;
        }
        let provider = fixture.provider();
        let task = tokio::spawn(async move { provider.exchange_code(CODE, VERIFIER, NONCE).await });
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let ready = if phase == "token" {
                    !fixture.state.token_requests.lock().unwrap().is_empty()
                } else {
                    fixture.state.jwks_reads.load(Ordering::SeqCst) > 0
                };
                if ready {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(31)).await;
        assert_eq!(
            task.await.unwrap().unwrap_err().code,
            veilway_domain::ErrorCode::UpstreamUnavailable
        );
        tokio::time::resume();
    }
}

#[tokio::test]
async fn inherited_response_mode_cannot_override_the_query_callback_contract() {
    let fixture = Fixture::start().await;
    fixture.update_metadata(|doc| {
        doc["authorization_endpoint"] = serde_json::json!(format!(
            "{}?response_mode=fragment",
            doc["authorization_endpoint"].as_str().unwrap()
        ))
    });
    assert!(
        fixture
            .provider()
            .authorization_url(NONCE, NONCE, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
            .await
            .is_err()
    );
}
