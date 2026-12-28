//! Per-application MySQL access contract. No permission is inferred from a login name.
use std::collections::BTreeSet;

use crate::DomainError;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const PG_QUERY_ONLY: &str = "postgres_query_only";
pub const QUERY_ONLY: &str = "mysql_query_only";

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MysqlReadPolicy {
    pub kind: String,
    pub database: String,
    pub tables: Vec<MysqlTable>,
    pub allow_catalog: bool,
    pub limits: MysqlLimits,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MysqlTable {
    pub name: String,
    pub columns: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MysqlLimits {
    pub rows: u32,
    pub response_bytes: u32,
    pub timeout_ms: u32,
}

pub fn identifier(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && !name.as_bytes()[0].is_ascii_digit()
        && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

impl MysqlReadPolicy {
    pub fn validate(&self) -> Result<(), DomainError> {
        let pg = self.kind == PG_QUERY_ONLY;
        let name_ok = |name: &str| {
            identifier(name)
                && (!pg || (name.len() <= 63 && !name.to_ascii_lowercase().starts_with("pg_")))
        };
        if (!pg && self.kind != QUERY_ONLY)
            || !name_ok(&self.database)
            || pg
                && matches!(
                    self.database.to_ascii_lowercase().as_str(),
                    "postgres" | "template0" | "template1" | "information_schema"
                )
            || !pg
                && matches!(
                    self.database.to_ascii_lowercase().as_str(),
                    "mysql" | "information_schema" | "performance_schema" | "sys"
                )
        {
            return Err(DomainError::validation("Select a valid business database"));
        }
        let limits = &self.limits;
        if !(1..=1000).contains(&limits.rows)
            || !(1024..=8388608).contains(&limits.response_bytes)
            || !(1000..=10000).contains(&limits.timeout_ms)
        {
            return Err(DomainError::validation("Invalid query limits"));
        }
        if self.tables.len() > 128
            || self.tables.iter().map(|t| t.columns.len()).sum::<usize>() > 2048
        {
            return Err(DomainError::validation(
                "SQL access policy exceeds the table or column limit",
            ));
        }
        let mut names = BTreeSet::new();
        for table in &self.tables {
            let mut columns = BTreeSet::new();
            if !name_ok(&table.name)
                || !names.insert(table.name.to_ascii_lowercase())
                || table.columns.is_empty()
                || table
                    .columns
                    .iter()
                    .any(|c| !name_ok(c) || !columns.insert(c.to_ascii_lowercase()))
            {
                return Err(DomainError::validation(
                    "Select distinct tables and explicit columns with valid names",
                ));
            }
        }
        Ok(())
    }

    pub fn summary(&self, revision: u64) -> Value {
        json!({"kind":self.kind,"enforced_by":"gateway","policy_revision":revision,
            "supports":["single_table_select","prepared_select"],
            "allow_catalog":self.allow_catalog,"max_rows":self.limits.rows,
            "timeout_ms":self.limits.timeout_ms,"response_bytes":self.limits.response_bytes,
            "unsupported":["write","ddl","multi_statement","transaction","join"]})
    }

    pub fn schema() -> Value {
        let name = json!({"type":"string","minLength":1,"maxLength":64});
        json!({
            "type":"object", "additionalProperties":false, "required":["kind"],
            "properties":{
                "kind":{"type":"string","enum":[QUERY_ONLY,"transparent"]},
                "database": name,
                "tables":{"type":"array","maxItems":128,"items":{
                    "type":"object","additionalProperties":false,"required":["name","columns"],
                    "properties":{"name":name, "columns":{"type":"array","minItems":1,"maxItems":2048,"items":name}}
                }},
                "allow_catalog":{"type":"boolean"},
                "limits":{"type":"object","additionalProperties":false,"required":["rows","response_bytes","timeout_ms"],
                    "properties":{"rows":{"type":"integer","minimum":1,"maximum":1000},
                        "response_bytes":{"type":"integer","minimum":1024,"maximum":8388608},
                        "timeout_ms":{"type":"integer","minimum":1000,"maximum":10000}}}
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn closed_policy_contract() {
        let mut p = MysqlReadPolicy {
            kind: QUERY_ONLY.into(),
            database: "shop".into(),
            tables: vec![MysqlTable {
                name: "orders".into(),
                columns: vec!["id".into()],
            }],
            allow_catalog: true,
            limits: MysqlLimits {
                rows: 100,
                response_bytes: 65536,
                timeout_ms: 5000,
            },
        };
        assert!(p.validate().is_ok());
        crate::validate_instance(&MysqlReadPolicy::schema(), &json!(p), "$").unwrap();
        for forbidden in [
            "MySQL",
            "information_schema",
            "invalid.name",
            "",
            "sys",
            "1abc",
        ] {
            p.database = forbidden.into();
            assert!(p.validate().is_err());
        }
        p.database = "shop".into();
        p.tables[0].columns.push("ID".into());
        assert!(p.validate().is_err());
        p.tables.clear();
        p.limits.rows = 1001;
        assert!(p.validate().is_err());
    }
}
