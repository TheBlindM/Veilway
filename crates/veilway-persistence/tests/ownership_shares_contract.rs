use sqlx::Row;
use veilway_persistence::connect_and_migrate;

#[tokio::test]
async fn sqlite_adds_owner_columns_and_application_shares_with_cascade() {
    let pool = connect_and_migrate("sqlite::memory:").await.unwrap();

    for (table, column) in [
        ("applications", "owner_user_id"),
        ("credentials", "owner_user_id"),
        ("ssh_targets", "owner_user_id"),
        ("mysql_targets", "owner_user_id"),
        ("redis_targets", "owner_user_id"),
        ("application_groups", "owner_user_id"),
    ] {
        let columns = sqlx::query(&format!("PRAGMA table_info({table})"))
            .fetch_all(&pool)
            .await
            .unwrap();
        assert!(
            columns.iter().any(|row| row.get::<String, _>(1) == column),
            "{table} is missing {column}"
        );
    }

    sqlx::query(
        "INSERT INTO local_users (id, username, display_name, password_hash, created_at)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind("owner-user")
    .bind("owner")
    .bind("Owner")
    .bind("hash")
    .bind(0_i64)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO workspaces (id, slug, display_name, created_at)
         VALUES ($1, $2, $3, $4)",
    )
    .bind("shared-space")
    .bind("shared")
    .bind("Shared")
    .bind("2026-11-03T00:00:00Z")
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO workspace_members (workspace_id, user_id, role, active, version, created_at)
         VALUES ($1, $2, 'owner', 1, 1, 0)",
    )
    .bind("shared-space")
    .bind("owner-user")
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO applications
         (id, workspace_id, name, type_id,
          config_schema_version, config, operations, policy, config_version,
          connection_state, created_at, updated_at)
         VALUES ($1,$2,$3,$4,1,'{}','[\"http.request\"]',
                 '{\"enabled\":true,\"max_duration_seconds\":30}',1,'migrated',$5,$5)",
    )
    .bind("app-1")
    .bind("shared-space")
    .bind("api")
    .bind("http-tunnel")
    .bind("2026-11-03T00:00:00Z")
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO application_shares
         (id, application_id, workspace_id, shared_by_user_id, created_at, updated_at)
         VALUES ($1,$2,$3,$4,$5,$5)",
    )
    .bind("share-1")
    .bind("app-1")
    .bind("shared-space")
    .bind("owner-user")
    .bind("2026-11-03T00:00:00Z")
    .execute(&pool)
    .await
    .unwrap();

    let duplicate = sqlx::query(
        "INSERT INTO application_shares
         (id, application_id, workspace_id, shared_by_user_id, created_at, updated_at)
         VALUES ($1,$2,$3,$4,$5,$5)",
    )
    .bind("share-2")
    .bind("app-1")
    .bind("shared-space")
    .bind("owner-user")
    .bind("2026-11-03T00:00:00Z")
    .execute(&pool)
    .await;
    assert!(duplicate.is_err(), "one share per application/space");

    sqlx::query("DELETE FROM applications WHERE id = $1")
        .bind("app-1")
        .execute(&pool)
        .await
        .unwrap();
    let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM application_shares")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(remaining, 0, "deleting an application removes its shares");
}
