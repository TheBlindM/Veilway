use super::*;

#[tokio::test]
async fn auth_discovery_distinguishes_bootstrap_from_an_authenticated_administrator() {
    let (app, _, _) = app().await;
    let (status, config) = get(&app, "/api/v1/auth/config", None).await;
    assert_eq!(status, 200);
    assert_eq!(
        config,
        json!({"mode":"bootstrap","login_url":null,"allow_registration":false})
    );
    let (status, anonymous) = get(&app, "/api/v1/auth/session", None).await;
    assert_eq!(status, 200);
    assert_eq!(anonymous, json!({"mode":"bootstrap","authenticated":false}));
    assert_eq!(get(&app, "/api/v1/workspaces", None).await.0, 401);
    let (status, identity) = get(&app, "/api/v1/auth/session", Some(ADMIN_TOKEN)).await;
    assert_eq!(status, 200);
    assert_eq!(identity["authenticated"], true);
    assert_eq!(identity["user"]["role"], "platform_admin");
    assert!(!identity.to_string().contains(ADMIN_TOKEN));
    assert!(identity.get("csrf_token").is_none());
}
