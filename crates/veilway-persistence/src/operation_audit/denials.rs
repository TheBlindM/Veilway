//! Enrich only an already authorized page of audit or recording data.
//! Look up the original revision, never today's application or latest template.
use super::*;
use std::collections::HashMap;
use veilway_domain::{
    MysqlReadPolicy, SessionActivityEvent, SessionActivityPayload as Event,
    denial::{DenialDetail, SqlResource},
    permission_template::{Binding, Template, builtins},
};

fn explain(
    reason: &str,
    review: &serde_json::Value,
    binding: Option<&Binding>,
    template: Option<&Template>,
) -> DenialDetail {
    let decision = review["decision"].as_str().unwrap_or_default();
    let group = review["group"].as_str().unwrap_or_default();
    let local = binding.is_some_and(|b| b.overrides.denies(group));
    let inherited = template.is_some_and(|t| t.rules.denies(group));
    let source = match reason {
        "TEMPLATE_DENIED" if local && inherited => "both",
        "TEMPLATE_DENIED" if local && binding.is_some_and(|b| b.id.is_empty()) => "application",
        "TEMPLATE_DENIED" if local => "override",
        "TEMPLATE_DENIED" if inherited => "template",
        "TEMPLATE_DENIED" if !group.is_empty() && binding.is_some_and(|b| !b.id.is_empty()) => {
            "template"
        }
        "TEMPLATE_DENIED" => "unknown",
        "AI_DENIED" => "ai",
        "REVIEW_DENIED" => "review",
        "COMMAND_DENIED" if decision == "ai_denied" => "ai",
        "COMMAND_DENIED" if decision.starts_with("review_") => "review",
        "RESOURCE_DENIED" | "WRITE_DENIED" | "ROUTE_DENIED" | "BODY_DENIED"
        | "PARAMETER_DENIED" | "HEADER_DENIED" | "COMMAND_DENIED" | "CHANNEL_DENIED"
        | "INPUT_DENIED" => "application",
        _ => "gateway",
    };
    let relevant = matches!(source, "template" | "both");
    let template = template.filter(|_| relevant);
    DenialDetail {
        source: source.into(),
        resource: None,
        template_name: template.map(|t| t.name.clone()),
        template_version: binding.filter(|_| relevant).map(|b| b.version),
        builtin: template.is_some_and(|t| t.builtin),
    }
}

// Older records have no structured identifier. Only reproduce an actual
// allow-list miss in a complete recorded statement. Never dispatch a query.
fn historical_resource(event: &SessionActivityEvent, policy: &str) -> Option<SqlResource> {
    let policy: MysqlReadPolicy = serde_json::from_str(policy).ok()?;
    let trace = veilway_policy::SqlTrace::default();
    let error = match &event.payload {
        Event::MysqlQuery {
            sql,
            truncated: false,
            ..
        }
        | Event::MysqlStmtPrepare {
            sql,
            truncated: false,
            ..
        } => veilway_policy::mysql_read::plan_traced(
            sql.as_bytes(),
            &policy,
            matches!(event.payload, Event::MysqlStmtPrepare { .. }),
            |_, _| Some(veilway_policy::mysql_read::ColumnKind::Text),
            &trace,
        )
        .err(),
        Event::PostgresQuery {
            sql,
            truncated: false,
            ..
        }
        | Event::PostgresParse {
            sql,
            truncated: false,
            ..
        } => veilway_policy::pg_read::plan_traced(
            sql.as_bytes(),
            &policy,
            matches!(event.payload, Event::PostgresParse { .. }),
            |_, _| Some(25),
            &trace,
        )
        .err(),
        _ => None,
    };
    if error == Some("RESOURCE_DENIED") {
        trace.take()
    } else {
        None
    }
}

impl DatabaseStore {
    pub(crate) async fn denial_details(
        &self,
        ws: WorkspaceId,
        ids: Vec<String>,
        events: Option<&[SessionActivityEvent]>,
    ) -> Result<HashMap<String, DenialDetail>, DomainError> {
        let mut results = HashMap::new();
        if ids.is_empty() {
            return Ok(results);
        }
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let rows=sqlx::query("SELECT d.id,d.session_id,c.protocol,d.reason,d.review_json,d.resource_payload,d.resource_nonce,
            p.policy_json,p.template_json,t.document
            FROM operation_decisions d JOIN connection_sessions c ON c.id=d.session_id AND c.workspace_id=d.workspace_id
            LEFT JOIN application_policy_versions p ON p.application_id=d.application_id AND p.revision=d.policy_revision
            LEFT JOIN permission_templates t ON t.workspace_id=d.workspace_id AND t.owner_user_id=c.resource_owner_user_id
              AND t.template_id=json_extract(p.template_json,'$.id') AND t.version=json_extract(p.template_json,'$.version')
            WHERE d.workspace_id=$1 AND d.decision='deny' AND d.expires_at>$2 AND d.id IN (SELECT value FROM json_each($3))")
            .bind(ws.to_string()).bind(now).bind(serde_json::json!(ids).to_string()).fetch_all(&self.pool).await.map_err(db)?;
        let builtin = builtins();
        let mut legacy = HashMap::<String, HashMap<String, String>>::new();
        for row in rows {
            let id: String = row.try_get("id").map_err(db)?;
            let reason: String = row.try_get("reason").map_err(db)?;
            let opt = |name: &str| row.get::<Option<String>, _>(name);
            let review = opt("review_json")
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default();
            let binding: Option<Binding> =
                opt("template_json").and_then(|s| serde_json::from_str(&s).ok());
            let custom: Option<Template> =
                opt("document").and_then(|s| serde_json::from_str(&s).ok());
            let template = binding.as_ref().and_then(|b| {
                builtin
                    .iter()
                    .chain(custom.iter())
                    .find(|t| t.id == b.id && t.version == b.version)
            });
            let mut detail = explain(&reason, &review, binding.as_ref(), template);
            if reason == "RESOURCE_DENIED"
                && matches!(
                    row.get::<String, _>("protocol").as_str(),
                    "mysql" | "postgres"
                )
            {
                if let Some(payload) = opt("resource_payload") {
                    if let Some(nonce) = opt("resource_nonce")
                        && let Ok(ring) = self.keyring()
                        && let Ok((plain, _)) = ring.decrypt_text_envelope(
                            &payload,
                            &nonce,
                            format!("veilway:denial:v1:{ws}:{id}").as_bytes(),
                        )
                    {
                        detail.resource = serde_json::from_slice(&plain).ok();
                    }
                } else if let Some(policy) = opt("policy_json") {
                    legacy
                        .entry(row.get("session_id"))
                        .or_default()
                        .insert(id.clone(), policy);
                }
            }
            results.insert(id, detail);
        }
        // Bound additional I/O on audit listings. Replay already has its page.
        let mut budget = 8 * 1024 * 1024_i64;
        for (sid, policies) in legacy {
            let recorded;
            let page = if let Some(page) = events {
                page
            } else {
                let Ok(uuid) = sid.parse() else { continue };
                let size:i64=sqlx::query_scalar("SELECT COALESCE(SUM(size_bytes),0) FROM session_recordings WHERE workspace_id=$1 AND session_id=$2 AND kind='activity' AND expires_at>$3")
                    .bind(ws.to_string()).bind(&sid).bind(now).fetch_one(&self.pool).await.map_err(db)?;
                if size <= 0 || size > budget {
                    continue;
                }
                budget -= size;
                let Ok(items) =
                    crate::session_recording::decrypt_vwrec_for_live_feed(self, ws, uuid).await
                else {
                    continue;
                };
                recorded = items;
                &recorded
            };
            for event in page {
                if let Some(audit) = &event.audit
                    && audit.denial.as_deref() == Some("RESOURCE_DENIED")
                {
                    let id = audit.operation_id.to_string();
                    if let Some(policy) = policies.get(&id)
                        && let Some(detail) = results.get_mut(&id)
                    {
                        detail.resource = historical_resource(event, policy);
                    }
                }
            }
        }
        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn distinguishes_template_local_rule_and_final_verdict() {
        let t = builtins()
            .into_iter()
            .find(|t| t.id == "sql-limited")
            .unwrap();
        let mut binding = Binding {
            id: t.id.clone(),
            version: t.version,
            follow: true,
            overrides: Default::default(),
        };
        let catalog = json!({"group":"catalog"});
        let deny = |b: &Binding, g: &str| {
            explain("TEMPLATE_DENIED", &json!({"group":g}), Some(b), Some(&t))
        };
        assert_eq!(deny(&binding, "catalog").source, "template");
        binding.overrides.deny = vec!["catalog".into(), "select".into()];
        assert_eq!(deny(&binding, "catalog").source, "both");
        let local = deny(&binding, "select");
        assert_eq!(local.source, "override");
        assert!(local.template_name.is_none());
        binding.id.clear();
        assert_eq!(
            explain("TEMPLATE_DENIED", &catalog, Some(&binding), None).source,
            "application"
        );
        assert_eq!(
            explain("TEMPLATE_DENIED", &catalog, None, None).source,
            "unknown"
        );
        for (decision, source) in [
            ("review_timeout", "review"),
            ("review_rejected", "review"),
            ("ai_denied", "ai"),
            ("policy_denied", "application"),
        ] {
            let review = json!({"decision":decision});
            assert_eq!(
                explain("COMMAND_DENIED", &review, None, None).source,
                source
            );
            assert_eq!(
                explain("ACCESS_REVOKED", &review, None, None).source,
                "gateway"
            );
        }
    }

    #[test]
    fn historical_sql_requires_complete_unmasked_evidence_and_original_policy() {
        for (protocol, kind, policy_kind) in [
            ("mysql", "mysql_query", "mysql_query_only"),
            ("postgres", "postgres_query", "postgres_query_only"),
        ] {
            let mut policy = json!({"kind":policy_kind,"database":"shop","allow_catalog":true,"tables":[{"name":"orders","columns":["id","status","amount"]}],"limits":{"rows":100,"response_bytes":262144,"timeout_ms":5000}});
            let event = |sql: &str, truncated: bool| {
                serde_json::from_value::<SessionActivityEvent>(json!({"seq":1,"occurred_at_ms":100,"protocol":protocol,"kind":kind,"sql":sql,"truncated":truncated,"status":"denied"})).unwrap()
            };
            let sql = if protocol == "postgres" {
                "SELECT private_note FROM public.orders WHERE id=1"
            } else {
                "SELECT private_note FROM orders WHERE id=1"
            };
            let full = event(sql, false);
            let raw = policy.to_string();
            assert_eq!(
                historical_resource(&full, &raw),
                Some(SqlResource::Column {
                    table: "orders".into(),
                    name: "private_note".into()
                })
            );
            assert_eq!(historical_resource(&event(sql, true), &raw), None);
            assert_eq!(historical_resource(&event("[REDACTED]", false), &raw), None);
            assert_eq!(
                historical_resource(
                    &event("SELECT id FROM orders WHERE status='secret'", false),
                    &raw
                ),
                None
            );
            assert_eq!(historical_resource(&full, "{}"), None);
            policy["tables"][0]["columns"] = json!(["id", "private_note"]);
            assert_eq!(historical_resource(&full, &policy.to_string()), None);
        }
    }
}
