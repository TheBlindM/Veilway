//! Only client names and SQL fields are eligible for activity. Bind/Execute
//! arguments and opaque protocol data are deliberately never inspected here.
use super::{Commands, Reader};
use crate::native_connection::{
    observers::truncate_utf8_summary,
    sql_activity::{name, sql_content, sql_prefix},
};
use veilway_domain::SessionActivityPayload as Activity;

/// Exclude the statement name, trailing NUL, and any declared parameter
/// types. In particular neither Bind nor PasswordMessage is a SQL source.
pub(in super::super) fn request_sql(tag: u8, data: &[u8]) -> Option<&[u8]> {
    let mut reader = Reader(data);
    match tag {
        b'Q' => {}
        b'P' => {
            reader.string().ok()?;
        }
        _ => return None,
    }
    Some(sql_content(reader.string().ok()?.as_bytes()))
}

#[derive(Clone)]
pub(super) struct Template {
    statement: String,
    sql: String,
    truncated: bool,
}

impl Template {
    pub(super) fn from_parse(activity: &Activity) -> Option<Self> {
        let Activity::PostgresParse {
            statement_name,
            sql,
            truncated,
        } = activity
        else {
            return None;
        };
        Some(Self {
            statement: statement_name.clone(),
            sql: sql.clone(),
            truncated: *truncated,
        })
    }
}

impl Commands {
    pub(super) fn activity(&self, tag: u8, data: &[u8], limit: usize) -> Option<Activity> {
        let mut reader = Reader(data);
        let protocol = |operation: &str, summary: &str| {
            let (summary, truncated) = truncate_utf8_summary(summary.as_bytes(), limit, false);
            Activity::ProtocolOperation {
                operation: operation.into(),
                summary,
                truncated,
            }
        };
        Some(match tag {
            b'Q' => {
                let (sql, truncated) = sql_prefix(reader.string().ok()?.as_bytes(), limit);
                Activity::PostgresQuery {
                    sql,
                    truncated,
                    status: String::new(),
                    command_tag: None,
                    error_code: None,
                    error_message: None,
                    latency_ms: None,
                }
            }
            b'P' => {
                let statement_name = name(reader.string().ok()?, limit).to_owned();
                let (sql, truncated) = sql_prefix(reader.string().ok()?.as_bytes(), limit);
                Activity::PostgresParse {
                    statement_name,
                    sql,
                    truncated,
                }
            }
            b'B' => {
                let portal = name(reader.string().ok()?, limit);
                let statement = name(reader.string().ok()?, limit);
                protocol(
                    "bind",
                    &format!("Bind portal={portal:?} statement={statement:?}"),
                )
            }
            b'D' | b'C' => {
                let kind = match reader.byte().ok()? {
                    b'S' => "statement",
                    b'P' => "portal",
                    _ => return None,
                };
                let target = name(reader.string().ok()?, limit);
                if tag == b'D' {
                    protocol("describe", &format!("Describe {kind}={target:?}"))
                } else {
                    Activity::PostgresClose {
                        target_kind: kind.into(),
                        name: target.to_owned(),
                    }
                }
            }
            b'E' => {
                let portal = reader.string().ok()?;
                // This policy supports only the unnamed portal. Do not attach
                // its SQL to a rejected request for a different portal.
                let template = self
                    .bound
                    .as_ref()
                    .filter(|_| portal.is_empty())
                    .and_then(|bound| bound.template.as_ref());
                Activity::PostgresExecute {
                    portal_name: name(portal, limit).to_owned(),
                    statement_name: template.map(|t| t.statement.clone()),
                    sql: template.map(|t| t.sql.clone()),
                    truncated: template.is_some_and(|t| t.truncated),
                    status: String::new(),
                    command_tag: None,
                    error_code: None,
                    error_message: None,
                    latency_ms: None,
                }
            }
            b'H' => protocol("protocol", "Flush"),
            b'S' => protocol("protocol", "Sync"),
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::Catalog;
    use super::*;
    use veilway_domain::{MysqlLimits, MysqlReadPolicy};

    const PARSE: &[u8] = b"lookup\0SELECT id FROM orders WHERE status=$1\0\0\0";
    const BIND: &[u8] = b"\0lookup\0\0\0\0\x01\0\0\0\x0cprivate-bind\0\0";

    fn fixture() -> Commands {
        let catalog = Catalog::synthetic();
        Commands::new(
            MysqlReadPolicy {
                kind: "postgres_query_only".into(),
                database: "shop".into(),
                tables: catalog.available(),
                allow_catalog: true,
                limits: MysqlLimits {
                    rows: 30,
                    response_bytes: 65536,
                    timeout_ms: 2000,
                },
            },
            catalog,
        )
    }

    #[test]
    fn sql_attachment_excludes_names_types_bindings_and_login() {
        let sql = format!(
            "SELECT id FROM orders WHERE status='{}'",
            "样例".repeat(4000)
        );
        let simple = format!("{sql}\0");
        assert_eq!(request_sql(b'Q', simple.as_bytes()), Some(sql.as_bytes()));
        assert_eq!(
            request_sql(
                b'P',
                b"named\0SELECT id FROM orders WHERE id=$1\0\0\x01\0\0\0\x17"
            ),
            Some(b"SELECT id FROM orders WHERE id=$1".as_slice())
        );
        assert_eq!(
            request_sql(b'P', b"named\0ALTER ROLE demo PASSWORD 'hidden'\0\0\0"),
            Some(b"[REDACTED]".as_slice())
        );
        for (tag, data) in [
            (b'B', BIND),
            (b'E', &[0; 5]),
            (b'p', b"hidden\0"),
            (b'P', b"named\0unterminated"),
        ] {
            assert!(request_sql(tag, data).is_none());
        }
    }

    #[test]
    fn execute_uses_the_bound_template_after_statement_name_reuse() {
        let mut session = fixture();
        let mut accepted = |tag, data: &[u8]| {
            let (action, activity) = session.action(tag, data, Some(256));
            action.unwrap();
            activity.unwrap()
        };
        let Activity::PostgresParse {
            sql,
            statement_name,
            ..
        } = accepted(b'P', PARSE)
        else {
            panic!()
        };
        assert_eq!(sql, "SELECT id FROM orders WHERE status=$1");
        assert_eq!(statement_name, "lookup");
        assert!(matches!(
            accepted(b'B', BIND),
            Activity::ProtocolOperation { operation, summary, .. }
                if operation == "bind" && summary.contains("lookup") && !summary.contains("private-bind")
        ));
        assert!(matches!(
            accepted(b'D', b"P\0"),
            Activity::ProtocolOperation { operation, summary, .. }
                if operation == "describe" && summary.contains("portal")
        ));
        assert!(matches!(
            accepted(b'C', b"Slookup\0"),
            Activity::PostgresClose { target_kind, name }
                if target_kind == "statement" && name == "lookup"
        ));
        accepted(b'P', b"lookup\0SELECT status FROM orders WHERE id=$1\0\0\0");
        assert!(matches!(
            accepted(b'E', &[0; 5]),
            Activity::PostgresExecute {
                portal_name,
                statement_name: Some(statement),
                sql: Some(template),
                truncated: false,
                ..
            } if portal_name.is_empty() && statement == statement_name && template == sql
        ));
        let (action, activity) = session.action(b'E', &[0; 5], Some(256));
        assert!(action.is_err());
        assert!(matches!(
            activity,
            Some(Activity::PostgresExecute {
                sql: None,
                statement_name: None,
                ..
            })
        ));
    }

    #[test]
    fn disabled_recording_skips_templates_and_leaves_protocol_unchanged() {
        let mut session = fixture();
        for (tag, data) in [(b'P', PARSE), (b'B', BIND)] {
            let (action, activity) = session.action(tag, data, None);
            assert!(activity.is_none());
            assert!(action.is_ok());
        }
        assert!(session.prepared["lookup"].template.is_none());
        assert!(session.bound.as_ref().unwrap().template.is_none());
        assert!(session.action(b'E', &[0; 5], None).0.is_ok());
    }

    #[test]
    fn failed_messages_preserve_only_bounded_sql_or_names() {
        let mut session = fixture();
        let (action, activity) = session.action(b'Q', b"DELETE FROM orders\0", Some(6));
        assert!(action.is_err());
        assert!(matches!(
            activity,
            Some(Activity::PostgresQuery { sql, truncated: true, .. }) if sql == "DELETE"
        ));
        let (action, activity) = session.action(
            b'P',
            b"role\0ALTER ROLE demo PASSWORD 'hidden'\0\0\0",
            Some(256),
        );
        assert!(action.is_err());
        assert!(
            matches!(activity, Some(Activity::PostgresParse { sql, .. }) if sql == "[REDACTED]")
        );
        let (action, activity) = session.action(b'B', BIND, Some(256));
        assert!(action.is_err());
        assert!(matches!(
            activity,
            Some(Activity::ProtocolOperation { summary, .. }) if !summary.contains("private-bind")
        ));
        for (tag, data) in [
            (b'p', b"hidden\0".as_slice()),
            (b'Q', b"unterminated"),
            (b'P', b"malformed\0"),
        ] {
            assert!(session.activity(tag, data, 256).is_none());
        }
    }
}
