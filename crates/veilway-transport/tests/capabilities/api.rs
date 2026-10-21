use super::*;

#[tokio::test]
async fn capability_quota_roundtrips_finite_and_explicit_unlimited_in_admin_responses() {
    let (app, _, _) = app().await;
    let admin = Some(ADMIN_TOKEN);
    let (status, _) = post(
        &app,
        "/api/v1/workspaces",
        admin,
        json!({"slug": "quota-api", "display_name": "Quota API"}),
    )
    .await;
    assert_eq!(status, 201);
    let path = "/api/v1/workspaces/quota-api/capabilities";
    let mut expected = Vec::new();
    for quota in [
        Some(json!(1)),
        Some(json!(4294967295_u32)),
        Some(Value::Null),
        None,
    ] {
        let mut request = json!({"tool_patterns": ["customer.summary.read"], "ttl_minutes": 60});
        if let Some(value) = &quota {
            request["rate_limit_per_minute"] = value.clone();
        }
        let (status, created) = post(&app, path, admin, request).await;
        assert_eq!(status, 201, "capability creation failed: {created}");
        let expected_quota = quota.unwrap_or(Value::Null);
        assert_eq!(
            created.get("rate_limit_per_minute"),
            Some(&expected_quota),
            "create must expose finite quota or an explicit unlimited null"
        );
        expected.push((created["id"].clone(), expected_quota));
    }
    let (status, listed) = get(&app, path, admin).await;
    assert_eq!(status, 200);
    let listed = listed.as_array().unwrap();
    assert_eq!(listed.len(), 4);
    for (id, quota) in expected {
        let grant = listed.iter().find(|grant| grant["id"] == id).unwrap();
        assert_eq!(grant.get("rate_limit_per_minute"), Some(&quota));
    }
}

#[tokio::test]
async fn invalid_capability_quotas_are_rejected_without_persisting_a_grant() {
    let (app, _, _) = app().await;
    let admin = Some(ADMIN_TOKEN);
    let (status, _) = post(
        &app,
        "/api/v1/workspaces",
        admin,
        json!({"slug": "invalid-quota", "display_name": "Invalid quota"}),
    )
    .await;
    assert_eq!(status, 201);
    let path = "/api/v1/workspaces/invalid-quota/capabilities";
    for (quota, expected_status) in [
        (json!(0), 400),
        (json!(-1), 422),
        (json!(1.5), 422),
        (json!(4294967296_u64), 422),
    ] {
        let (status, body) = post(
            &app,
            path,
            admin,
            json!({
                "tool_patterns": ["customer.summary.read"],
                "ttl_minutes": 60,
                "rate_limit_per_minute": quota,
            }),
        )
        .await;
        assert_eq!(status, expected_status, "invalid quota response: {body}");
        if status == 400 {
            assert_eq!(body["error"]["code"], "VALIDATION_FAILED");
        }
    }
    let (status, grants) = get(&app, path, admin).await;
    assert_eq!(status, 200);
    assert_eq!(grants, json!([]));
}
