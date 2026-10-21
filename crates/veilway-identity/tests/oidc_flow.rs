use axum::{Json, Router, routing::get};
use reqwest::Url;
use serde_json::json;
use veilway_identity::{OidcConfig, OidcProvider};

const STATE: &str = "vArIjGNJTCVVffEDKyCaSQ5-WFdRb-VEMPO-lbxEuoY";
const NONCE: &str = "JVFT-mh13CtrAFOn3o08UfAmMzUOAeYTJbmZYE-cl-w";
// RFC 7636 Appendix B, independent known-good PKCE example.
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

#[tokio::test]
async fn authorization_request_uses_only_code_flow_and_s256_with_fixed_redirect() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let doc = json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "jwks_uri": format!("{issuer}/jwks"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"]
    });
    let app = Router::new().route(
        "/.well-known/openid-configuration",
        get(move || async { Json(doc) }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let provider = OidcProvider::new(OidcConfig {
        issuer: issuer.clone(),
        client_id: "veilway-admin".into(),
        client_secret: None,
        redirect_uri: "http://127.0.0.1:8080/admin/auth/callback".into(),
        allow_insecure_loopback: true,
    })
    .unwrap();
    let url = Url::parse(
        &provider
            .authorization_url(STATE, NONCE, CHALLENGE)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(url.path(), "/authorize");
    let query: std::collections::BTreeMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(
        query,
        std::collections::BTreeMap::from([
            ("client_id".into(), "veilway-admin".into()),
            (
                "redirect_uri".into(),
                "http://127.0.0.1:8080/admin/auth/callback".into()
            ),
            ("response_type".into(), "code".into()),
            ("response_mode".into(), "query".into()),
            ("scope".into(), "openid profile".into()),
            ("state".into(), STATE.into()),
            ("nonce".into(), NONCE.into()),
            ("code_challenge".into(), CHALLENGE.into()),
            ("code_challenge_method".into(), "S256".into()),
        ])
    );
    server.abort();
}
