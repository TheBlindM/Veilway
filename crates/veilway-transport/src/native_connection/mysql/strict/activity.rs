//! Extract only named client fields. Never inspect the Execute parameter
//! block, authentication payloads, long data or upstream error text.
use super::{StrictMysql, statement_id};
use crate::native_connection::sql_activity::{name, sql_content, sql_prefix};
use veilway_domain::SessionActivityPayload as Activity;

pub(super) fn request_sql(packet: &[u8]) -> Option<&[u8]> {
    match packet {
        [3 | 22, sql @ ..] => Some(sql_content(sql)),
        _ => None,
    }
}

impl StrictMysql {
    pub(super) fn activity(&self, packet: &[u8], database: &str, limit: usize) -> Option<Activity> {
        let (&command, data) = packet.split_first()?;
        Some(match command {
            2 => Activity::MysqlInitDb {
                database: name(std::str::from_utf8(data).ok()?, limit).to_owned(),
                status: String::new(),
                error_code: None,
                latency_ms: None,
            },
            3 => {
                let (sql, truncated) = sql_prefix(data, limit);
                Activity::MysqlQuery {
                    sql,
                    truncated,
                    database: Some(database.to_owned()),
                    status: String::new(),
                    affected_rows: None,
                    error_code: None,
                    error_message: None,
                    latency_ms: None,
                }
            }
            22 => {
                let (sql, truncated) = sql_prefix(data, limit);
                Activity::MysqlStmtPrepare {
                    stmt_id: None,
                    sql,
                    truncated,
                    status: String::new(),
                    error_code: None,
                    latency_ms: None,
                }
            }
            23 => {
                let stmt_id = statement_id(data).ok()?;
                let template = self
                    .statements
                    .get(&stmt_id)
                    .and_then(|s| s.activity_sql.as_ref());
                Activity::MysqlStmtExecute {
                    stmt_id,
                    sql: template.map(|(sql, _)| sql.clone()),
                    truncated: template.is_some_and(|(_, truncated)| *truncated),
                    status: String::new(),
                    affected_rows: None,
                    error_code: None,
                    error_message: None,
                    latency_ms: None,
                }
            }
            25 => Activity::MysqlStmtClose {
                stmt_id: statement_id(data).ok()?,
            },
            31 => Activity::MysqlResetConnection {
                status: String::new(),
                latency_ms: None,
            },
            _ => return None,
        })
    }

    /// Only a successful prepare allocates a new client-visible statement ID.
    pub(super) fn record_prepared(&mut self, activity: Option<&mut Activity>) {
        if let Some(Activity::MysqlStmtPrepare {
            stmt_id,
            sql,
            truncated,
            ..
        }) = activity
            && let Some(statement) = self.statements.get_mut(&self.last_id)
        {
            *stmt_id = Some(self.last_id);
            statement.activity_sql = Some((sql.clone(), *truncated));
        }
    }
}

pub(super) fn server_error(activity: Option<&mut Activity>, code: u16) {
    if let Some(
        Activity::MysqlQuery { error_code, .. }
        | Activity::MysqlStmtPrepare { error_code, .. }
        | Activity::MysqlStmtExecute { error_code, .. },
    ) = activity
    {
        *error_code = Some(code);
    }
}
