//! Private metadata statements. No client SQL or unchecked identifiers enter
//! these templates. Plans only see the types of owner-approved columns.
use std::collections::{BTreeMap, BTreeSet};

use super::{
    Stream,
    wire::{self, Fault, Reader, Result},
};
use mysql_common::{constants::ColumnFlags, packets::Column};
use sha2::{Digest, Sha256};
use veilway_domain::{MysqlReadPolicy, MysqlTable, mysql_access::identifier};
use veilway_policy::mysql_read::ColumnKind;

const SESSION_SQL: &str = "SELECT @@version,@@version_comment,@@server_uuid,@@lower_case_table_names,DATABASE(),@@autocommit,@@transaction_read_only,@@character_set_client,@@character_set_connection,@@character_set_results,@@collation_connection,@@sql_mode,@@max_execution_time";
const MODE: &str = "ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION";
const MAX_COLUMNS: usize = 4096;

async fn select(stream: &mut Stream, sql: &str, n: usize, max_rows: usize) -> Result<Vec<Vec<u8>>> {
    wire::send(stream, 0, &[&[3], sql.as_bytes()].concat()).await?;
    let result = Reader::new(stream, 2 * 1024 * 1024)
        .result(n, max_rows, false)
        .await?;
    Ok(result.rows)
}

fn fields<const N: usize>(mut row: &[u8]) -> Result<[&str; N]> {
    let mut out = [""; N];
    for item in &mut out {
        let data = wire::value(&mut row)?;
        if data.len() > 256 {
            return Err(Fault::Invalid);
        }
        *item = std::str::from_utf8(data).map_err(|_| Fault::Invalid)?;
    }
    if !row.is_empty() {
        return Err(Fault::Invalid);
    }
    Ok(out)
}

async fn initialize(stream: &mut Stream, policy: &MysqlReadPolicy) -> Result<Sha256> {
    let timeout = policy.limits.timeout_ms.to_string();
    for statement in [
        "SET NAMES utf8mb4 COLLATE utf8mb4_0900_ai_ci".to_string(),
        format!(
            "SET SESSION autocommit=1, SESSION sql_mode='{MODE}', SESSION max_execution_time={timeout}"
        ),
        "SET SESSION TRANSACTION READ ONLY".to_string(),
    ] {
        wire::send(stream, 0, &[&[3], statement.as_bytes()].concat()).await?;
        let reply = Reader::new(stream, 1024).read(1024).await?;
        if reply != wire::OK {
            return Err(Fault::Invalid);
        }
    }
    let data = select(stream, SESSION_SQL, 13, 1).await?;
    let row = data.first().ok_or(Fault::Invalid)?;
    let [
        version,
        flavor,
        uuid,
        case,
        database,
        auto,
        readonly,
        client,
        connection,
        results,
        collation,
        mode,
        execution,
    ] = fields(row)?;
    if version
        .strip_prefix("8.4.")
        .is_none_or(|v| v.parse::<u16>().is_err())
        || !(flavor.starts_with("MySQL Community Server")
            || flavor.starts_with("MySQL Enterprise Server"))
        || uuid::Uuid::parse_str(uuid).is_err()
        || !matches!(case, "0" | "1" | "2")
        || database != policy.database
        || auto != "1"
        || readonly != "1"
        || [client, connection, results] != ["utf8mb4"; 3]
        || collation != "utf8mb4_0900_ai_ci"
        || mode != MODE
        || execution != timeout
    {
        return Err(Fault::Drift);
    }
    let mut signature = Sha256::new();
    signature.update(b"veilway:mysql-read:1\0");
    signature.update(row);
    Ok(signature)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Field {
    name: String,
    description: String,
    kind: ColumnKind,
    wire_type: u8,
}

fn field(name: &str, sql_type: &str, description: &str, collation: &str) -> Option<Field> {
    use ColumnKind::*;
    if !identifier(name) {
        return None;
    }
    let unsigned = description.ends_with(" unsigned");
    let (kind, wire_type) = match sql_type {
        "tinyint" => (Integer { bits: 8, unsigned }, 1),
        "smallint" => (Integer { bits: 16, unsigned }, 2),
        "mediumint" => (Integer { bits: 24, unsigned }, 9),
        "int" => (Integer { bits: 32, unsigned }, 3),
        "bigint" => (Integer { bits: 64, unsigned }, 8),
        "decimal" => {
            let fixed = description.strip_suffix(" unsigned").unwrap_or(description);
            let (precision, scale) = fixed
                .strip_prefix("decimal(")?
                .strip_suffix(')')?
                .split_once(',')?;
            (
                Decimal {
                    precision: precision.parse().ok()?,
                    scale: scale.parse().ok()?,
                    unsigned,
                },
                246,
            )
        }
        "char" => (Text, 254),
        "varchar" => (Text, 253),
        "tinytext" | "text" | "mediumtext" | "longtext" => (Text, 252),
        "float" => (Other, 4),
        "double" => (Other, 5),
        "date" => (Other, 10),
        "datetime" => (Other, 12),
        "timestamp" => (Other, 7),
        "time" => (Other, 11),
        "year" => (Other, 13),
        "json" => (Other, 245),
        "binary" => (Other, 254),
        "varbinary" => (Other, 253),
        "tinyblob" | "blob" | "mediumblob" | "longblob" => (Other, 252),
        _ => return None,
    };
    if kind == Text
        && !matches!(
            collation,
            "utf8mb4_0900_ai_ci"
                | "utf8mb4_general_ci"
                | "utf8mb4_bin"
                | "utf8mb4_unicode_ci"
                | "utf8mb4_0900_bin"
        )
    {
        return None;
    }
    Some(Field {
        name: name.into(),
        description: description.into(),
        kind,
        wire_type,
    })
}

pub(super) struct Catalog {
    tables: BTreeMap<String, Vec<Field>>,
    session: Sha256,
    pub(super) signature: String,
}

impl Catalog {
    pub(super) async fn open(stream: &mut Stream, policy: &MysqlReadPolicy) -> Result<Self> {
        let session = initialize(stream, policy).await?;
        Self::read(stream, policy, session).await
    }
    pub(super) async fn recheck(
        &self,
        stream: &mut Stream,
        policy: &MysqlReadPolicy,
    ) -> Result<()> {
        let current = Self::read(stream, policy, self.session.clone()).await?;
        if self.signature != current.signature {
            return Err(Fault::Drift);
        }
        Ok(())
    }
    async fn read(stream: &mut Stream, policy: &MysqlReadPolicy, session: Sha256) -> Result<Self> {
        // Restrict rows using only validated policy names. No request-supplied
        // identifiers are ever looked up.
        let mut sql = String::from(
            "SELECT c.TABLE_NAME,c.COLUMN_NAME,c.DATA_TYPE,LEFT(c.COLUMN_TYPE,128),COALESCE(c.COLLATION_NAME,''),LEFT(c.EXTRA,128),c.ORDINAL_POSITION,c.IS_NULLABLE,t.TABLE_TYPE,COALESCE(t.ENGINE,'') FROM information_schema.COLUMNS c JOIN information_schema.TABLES t ON t.TABLE_SCHEMA=c.TABLE_SCHEMA AND t.TABLE_NAME=c.TABLE_NAME WHERE c.TABLE_SCHEMA=DATABASE() AND CAST(c.TABLE_SCHEMA AS BINARY)=CAST(DATABASE() AS BINARY)",
        );
        if !policy.tables.is_empty() {
            let names = policy
                .tables
                .iter()
                .map(|t| {
                    if !identifier(&t.name) {
                        return Err(Fault::Invalid);
                    }
                    Ok(format!("'{}'", t.name))
                })
                .collect::<Result<Vec<_>>>()?;
            sql.push_str(" AND CAST(c.TABLE_NAME AS BINARY) IN (");
            sql.push_str(&names.join(","));
            sql.push(')');
        }
        sql.push_str(" ORDER BY CAST(c.TABLE_NAME AS BINARY),c.ORDINAL_POSITION LIMIT 4097");
        let rows = select(stream, &sql, 10, MAX_COLUMNS).await?;
        Self::parse(rows, policy, session)
    }

    fn parse(rows: Vec<Vec<u8>>, policy: &MysqlReadPolicy, session: Sha256) -> Result<Self> {
        let mut digest = session.clone();
        let mut tables: BTreeMap<String, Vec<Field>> = BTreeMap::new();
        let mut excluded = BTreeSet::new();
        let mut names = BTreeMap::new();
        for row in rows {
            digest.update(&row);
            let [
                table,
                name,
                sql_type,
                description,
                collation,
                extra,
                _,
                _,
                table_type,
                engine,
            ] = fields(&row)?;
            let folded = table.to_ascii_lowercase();
            if let Some(previous) = names.insert(folded, table.to_owned())
                && previous != table
            {
                excluded.insert(previous);
                excluded.insert(table.to_owned());
            }
            let Some(column) = field(name, sql_type, description, collation).filter(|_| {
                identifier(table)
                    && table_type == "BASE TABLE"
                    && engine == "InnoDB"
                    && matches!(
                        extra,
                        "" | "auto_increment"
                            | "DEFAULT_GENERATED"
                            | "DEFAULT_GENERATED on update CURRENT_TIMESTAMP"
                            | "on update CURRENT_TIMESTAMP"
                    )
            }) else {
                excluded.insert(table.to_owned());
                continue;
            };
            let columns = tables.entry(table.into()).or_default();
            if columns.iter().any(|c| c.name.eq_ignore_ascii_case(name)) {
                return Err(Fault::Drift);
            }
            columns.push(column);
        }
        tables.retain(|table, _| !excluded.contains(table));
        for approved in &policy.tables {
            let fields = tables.get(&approved.name).ok_or(Fault::Drift)?;
            if !approved
                .columns
                .iter()
                .all(|name| fields.iter().any(|c| c.name == *name))
            {
                return Err(Fault::Drift);
            }
        }
        Ok(Self {
            tables,
            session,
            signature: format!("{:x}", digest.finalize()),
        })
    }

    pub(super) fn available(&self) -> Vec<MysqlTable> {
        self.tables
            .iter()
            .map(|(name, fields)| MysqlTable {
                name: name.clone(),
                columns: fields.iter().map(|c| c.name.clone()).collect(),
            })
            .collect()
    }

    fn lookup(&self, table: &str, name: &str) -> Option<&Field> {
        self.tables
            .get(table)?
            .iter()
            .find(|field| field.name == name)
    }

    pub(super) fn kind(&self, table: &str, name: &str) -> Option<ColumnKind> {
        self.lookup(table, name).map(|f| f.kind)
    }
    pub(super) fn description(&self, table: &str, name: &str) -> Result<&str> {
        self.lookup(table, name)
            .map(|f| f.description.as_str())
            .ok_or(Fault::Drift)
    }
    pub(super) fn check_columns(
        &self,
        database: &str,
        table: &str,
        expected: &[String],
        columns: &[Column],
    ) -> Result<()> {
        if expected.len() != columns.len() {
            return Err(Fault::Drift);
        }
        for (name, col) in expected.iter().zip(columns) {
            let ty = u8::from(col.column_type());
            if name == "COUNT(*)" {
                if !col.name_ref().eq_ignore_ascii_case(b"COUNT(*)")
                    || !col.org_table_ref().is_empty()
                    || ty != 8
                {
                    return Err(Fault::Drift);
                }
                continue;
            }
            let field = self.lookup(table, name).ok_or(Fault::Drift)?;
            if col.schema_ref() != database.as_bytes()
                || col.org_table_ref() != table.as_bytes()
                || col.table_ref() != table.as_bytes()
                || col.name_ref() != name.as_bytes()
                || col.org_name_ref() != name.as_bytes()
                || ty != field.wire_type
                || !matches!(col.character_set(), 45 | 46 | 63 | 224 | 255 | 309)
            {
                return Err(Fault::Drift);
            }
            if let ColumnKind::Integer { unsigned, .. } | ColumnKind::Decimal { unsigned, .. } =
                field.kind
                && unsigned != col.flags().contains(ColumnFlags::UNSIGNED_FLAG)
            {
                return Err(Fault::Drift);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use veilway_domain::MysqlLimits;

    pub(in super::super) fn policy() -> MysqlReadPolicy {
        MysqlReadPolicy {
            kind: "mysql_query_only".into(),
            database: "shop".into(),
            tables: vec![MysqlTable {
                name: "orders".into(),
                columns: vec!["id".into()],
            }],
            allow_catalog: true,
            limits: MysqlLimits {
                rows: 10,
                response_bytes: 4096,
                timeout_ms: 2000,
            },
        }
    }

    fn row(name: &str, ty: &str, extra: &str, kind: &str, engine: &str) -> Vec<u8> {
        let mut buf = vec![];
        for data in ["orders", name, ty, ty, "", extra, "1", "NO", kind, engine] {
            wire::put_value(&mut buf, data.as_bytes());
        }
        buf
    }
    pub(in super::super) fn synthetic() -> Catalog {
        Catalog::parse(
            vec![
                row("id", "int", "", "BASE TABLE", "InnoDB"),
                row("secret", "int", "", "BASE TABLE", "InnoDB"),
            ],
            &policy(),
            Sha256::new(),
        )
        .unwrap()
    }
    #[test]
    fn reject_views_generated_hidden_unsupported_and_missing_objects() {
        for rows in [
            vec![],
            vec![row("id", "int", "", "VIEW", "InnoDB")],
            vec![row("id", "int", "", "BASE TABLE", "MyISAM")],
            vec![row(
                "id",
                "int",
                "VIRTUAL GENERATED",
                "BASE TABLE",
                "InnoDB",
            )],
            vec![row("id", "int", "INVISIBLE", "BASE TABLE", "InnoDB")],
            vec![row("other", "int", "", "BASE TABLE", "InnoDB")],
            vec![
                row("id", "int", "", "BASE TABLE", "InnoDB"),
                row("other", "unknown", "", "BASE TABLE", "InnoDB"),
            ],
        ] {
            assert!(matches!(
                Catalog::parse(rows, &policy(), Sha256::new()),
                Err(Fault::Drift)
            ));
        }
    }

    #[test]
    fn fingerprint_changes_on_unselected_column_or_server_drift() {
        let table = vec![row("id", "int", "", "BASE TABLE", "InnoDB")];
        let catalog = Catalog::parse(table.clone(), &policy(), Sha256::new()).unwrap();
        assert_ne!(catalog.signature, synthetic().signature);
        assert_ne!(
            catalog.signature,
            Catalog::parse(
                table,
                &policy(),
                Sha256::new().chain_update(b"another server")
            )
            .unwrap()
            .signature
        );
    }

    #[test]
    fn approved_result_fields_require_exact_name_type_and_source() {
        use mysql_common::constants::ColumnType;
        let catalog = synthetic();
        let col = Column::new(ColumnType::MYSQL_TYPE_LONG)
            .with_schema(b"shop")
            .with_table(b"orders")
            .with_org_table(b"orders")
            .with_name(b"id")
            .with_org_name(b"id")
            .with_character_set(63);
        for variant in [
            col.clone().with_schema(b"other"),
            col.clone().with_org_table(b"view"),
            col.clone().with_org_name(b"secret"),
            col.clone().with_flags(ColumnFlags::UNSIGNED_FLAG),
        ] {
            assert!(
                catalog
                    .check_columns("shop", "orders", &["id".into()], &[variant])
                    .is_err()
            );
        }
        assert!(
            catalog
                .check_columns("shop", "orders", &["id".into()], &[col])
                .is_ok()
        );
    }
}
