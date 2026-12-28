//! Read-only transactions and a closed catalog of ordinary public heap
//! tables. Catalog inspection never selects user data. A fresh relation lock
//! spans the final catalog check and each generated SELECT.
use super::{
    super::tcp::Stream,
    wire::{self, Check, DRIFT, UPSTREAM},
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use tokio::io::AsyncWriteExt;
use veilway_domain::{MysqlReadPolicy, MysqlTable};

const INIT: &str = "SET search_path = pg_catalog;
 SET default_transaction_read_only = on;
 SET constraint_exclusion = off;
 SET jit = off;
 SET max_parallel_workers_per_gather = 0;
 SET enable_indexscan = off;
 SET enable_indexonlyscan = off;
 SET enable_bitmapscan = off;";

// Ignore views, foreign tables, inherited tables, custom access methods,
// policies, rules, expression indexes and user-defined column types. Verify
// every attribute of a table, including those outside the projection.
const CATALOG: &str = "
SELECT c.relname::text AS relation, c.oid::text AS relation_id,
 a.attname::text AS field, a.atttypid::text AS type_id, a.attnum::text AS position,
 a.atttypmod::text AS modifier, a.attcollation::text AS collation_id,
 a.attnotnull::text AS required, d.oid::text AS database_id,
 current_setting('server_version_num') AS server_version
FROM pg_catalog.pg_class c
 JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 JOIN pg_catalog.pg_attribute a ON a.attrelid=c.oid
 JOIN pg_catalog.pg_database d ON d.datname=current_database()
WHERE n.nspname='public' AND c.relkind='r' AND c.relpersistence='p'
 AND c.relam=2 AND NOT c.relispartition AND NOT c.relhassubclass
 AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity AND NOT c.relhasrules
 AND NOT c.relhastriggers AND a.attnum>0 AND NOT a.attisdropped
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_inherits h WHERE h.inhrelid=c.oid OR h.inhparent=c.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_attribute x WHERE x.attrelid=c.oid AND x.attnum>0
    AND NOT x.attisdropped AND (x.atttypid NOT IN (16,20,21,23,25,1043,1082,1114,1184,1700,2950)
      OR x.attgenerated<>'' OR x.attcollation>=16384))
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class idx ON idx.oid=i.indexrelid
    WHERE i.indrelid=c.oid AND (i.indexprs IS NOT NULL OR i.indpred IS NOT NULL OR idx.relam<>403
      OR 16384::oid <= ANY(i.indclass) OR 16384::oid <= ANY(i.indcollation)))
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_constraint k WHERE k.conrelid=c.oid AND k.contype NOT IN ('p','u','n'))
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_statistic_ext s WHERE s.stxrelid=c.oid)
 ORDER BY c.oid, a.attnum LIMIT 2049";

#[derive(Default)]
pub(super) struct Catalog {
    tables: BTreeMap<String, Vec<(String, u32)>>,
    pub signature: String,
}

fn safe_identifier(s: &str) -> bool {
    (1..=63).contains(&s.len())
        && !s.as_bytes()[0].is_ascii_digit()
        && !s.to_ascii_lowercase().starts_with("pg_")
        && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

impl Catalog {
    #[cfg(test)]
    pub(super) fn synthetic() -> Self {
        Self {
            tables: BTreeMap::from([(
                "orders".into(),
                vec![("id".into(), 23), ("status".into(), 25)],
            )]),
            signature: String::new(),
        }
    }

    pub fn available(&self) -> Vec<MysqlTable> {
        self.tables
            .iter()
            .map(|(name, fields)| MysqlTable {
                name: name.clone(),
                columns: fields.iter().map(|(name, _)| name.clone()).collect(),
            })
            .collect()
    }
    pub fn oid(&self, table: &str, name: &str) -> Option<u32> {
        self.tables
            .get(table)?
            .iter()
            .find(|(field, _)| field == name)
            .map(|(_, oid)| *oid)
    }

    pub async fn open(stream: &mut Stream, policy: &MysqlReadPolicy) -> Check<Self> {
        let sql = format!(
            "{INIT} SET statement_timeout = {}; SET lock_timeout = 500",
            policy.limits.timeout_ms
        );
        wire::control(stream, &sql, &["SET"; 10], b'I').await?;
        let check = "SELECT current_database()::text AS db, current_setting('transaction_read_only') AS ro, current_setting('search_path') AS path, current_setting('server_encoding') AS encoding, current_setting('client_encoding') AS client, current_setting('server_version_num') AS version";
        stream
            .write_all(&wire::simple(check))
            .await
            .map_err(|_| UPSTREAM)?;
        let fields = ["db", "ro", "path", "encoding", "client", "version"].map(|s| (s.into(), 25));
        let rows = wire::rows(stream, &fields, false, 1, 2048, b'I').await?;
        let row = wire::row(rows.first().ok_or(DRIFT)?, 6)?;
        if row[..5]
            != [
                Some(policy.database.as_str()),
                Some("on"),
                Some("pg_catalog"),
                Some("UTF8"),
                Some("UTF8"),
            ]
            || !matches!(
                row[5].and_then(|s| s.parse::<u32>().ok()),
                Some(140000..=189999)
            )
        {
            return Err(DRIFT);
        }
        Self::inspect(stream, policy, b'I').await
    }

    async fn inspect(stream: &mut Stream, policy: &MysqlReadPolicy, state: u8) -> Check<Self> {
        stream
            .write_all(&wire::simple(CATALOG))
            .await
            .map_err(|_| UPSTREAM)?;
        let fields = [
            "relation",
            "relation_id",
            "field",
            "type_id",
            "position",
            "modifier",
            "collation_id",
            "required",
            "database_id",
            "server_version",
        ]
        .map(|s| (s.into(), 25));
        let rows = wire::rows(stream, &fields, false, 2048, 1024 * 1024, state).await?;
        let mut result = Self::default();
        let mut hash = Sha256::new();
        for data in rows {
            let fields = wire::row(&data, fields.len())?;
            let name = fields[0].ok_or(DRIFT)?;
            if !safe_identifier(name) {
                continue;
            }
            if policy.tables.iter().any(|table| table.name == name) {
                hash.update(&data);
            }
            let column = fields[2].ok_or(DRIFT)?;
            if !safe_identifier(column) {
                continue;
            }
            let oid = fields[3]
                .and_then(|value| value.parse::<u32>().ok())
                .ok_or(DRIFT)?;
            result
                .tables
                .entry(name.to_owned())
                .or_default()
                .push((column.to_owned(), oid));
        }
        for table in &policy.tables {
            if table
                .columns
                .iter()
                .any(|column| result.oid(&table.name, column).is_none())
            {
                return Err(DRIFT);
            }
        }
        result.signature = format!("{:x}", hash.finalize());
        Ok(result)
    }

    pub async fn lock(
        &self,
        stream: &mut Stream,
        policy: &MysqlReadPolicy,
        table: &str,
    ) -> Check<()> {
        if !policy.tables.iter().any(|t| t.name == table) {
            return Err(DRIFT);
        }
        let sql = format!(
            "BEGIN READ ONLY; LOCK TABLE ONLY public.\"{table}\" IN ACCESS SHARE MODE NOWAIT"
        );
        wire::control(stream, &sql, &["BEGIN", "LOCK TABLE"], b'T').await?;
        let current = Self::inspect(stream, policy, b'T').await?;
        if current.signature != self.signature {
            return Err(DRIFT);
        }
        Ok(())
    }
}
