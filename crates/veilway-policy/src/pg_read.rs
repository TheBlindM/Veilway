//! PostgreSQL's restricted read grammar. All identifiers are resolved against
//! the published policy. Values (including SQL literals) become parameters
//! in a fresh PostgreSQL Parse/Bind, never fragments of generated SQL.

use std::fmt::Write;

use veilway_domain::{MysqlReadPolicy, MysqlTable};

type Check<T> = Result<T, &'static str>;
use crate::SqlTrace;
use veilway_domain::denial::SqlResource;
const DENIED: &str = "RESOURCE_DENIED";
const UNSUPPORTED: &str = "QUERY_UNSUPPORTED";
const LIMIT: &str = "QUERY_LIMIT";
const MAX_SQL: usize = 256 * 1024;
pub const MAX_PARAMS: usize = 64;

#[derive(Clone)]
pub enum Plan {
    Probe,
    Database,
    Tables,
    Describe(String),
    Read(Query),
}

#[derive(Clone)]
pub struct Query {
    pub sql: String,
    pub table: String,
    pub columns: Vec<(String, u32)>,
    pub params: Vec<u32>,
    pub values: Vec<(u32, Value)>,
}

#[derive(Clone)]
pub enum Value {
    Literal(String),
    /// Zero-based index into the client's Bind message.
    Param(usize),
}

pub fn accepts(oid: u32, value: &str) -> bool {
    if value.as_bytes().contains(&0) || value.len() > 65536 {
        return false;
    }
    match oid {
        16 => matches!(value, "true" | "false" | "t" | "f"),
        20 => value.parse::<i64>().is_ok(),
        21 => value.parse::<i16>().is_ok(),
        23 => value.parse::<i32>().is_ok(),
        25 | 1043 => true,
        1700 => {
            let number = value.strip_prefix('-').unwrap_or(value);
            let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
            number.len() <= 128
                && match number.split_once('.') {
                    Some((whole, frac)) => digits(whole) && digits(frac),
                    None => digits(number),
                }
        }
        _ => false,
    }
}

/// OIDs are supplied by the validated, locked catalog, never the client.
pub fn plan(
    sql: &[u8],
    policy: &MysqlReadPolicy,
    extended: bool,
    lookup: impl Fn(&str, &str) -> Option<u32>,
) -> Check<Plan> {
    plan_traced(sql, policy, extended, lookup, &SqlTrace::default())
}

pub fn plan_traced(
    sql: &[u8],
    policy: &MysqlReadPolicy,
    extended: bool,
    lookup: impl Fn(&str, &str) -> Option<u32>,
    trace: &SqlTrace,
) -> Check<Plan> {
    trace.take();
    if sql.len() > MAX_SQL {
        return Err("REQUEST_TOO_LARGE");
    }
    if policy.kind != "postgres_query_only"
        || policy.tables.is_empty()
        || policy.validate().is_err()
    {
        return Err(DENIED);
    }
    let mut parser = Parser(std::str::from_utf8(sql).map_err(|_| UNSUPPORTED)?, trace);
    let result = if parser.word("SELECT") {
        if parser.take("1") {
            Plan::Probe
        } else if parser.word("CURRENT_DATABASE") {
            if !(parser.take("(") && parser.take(")")) {
                return Err(UNSUPPORTED);
            }
            if !policy.allow_catalog {
                return Err(trace.denied(SqlResource::Catalog));
            }
            Plan::Database
        } else {
            Plan::Read(parser.select(policy, extended, lookup)?)
        }
    } else if parser.word("SHOW") && parser.word("TABLES") {
        if !policy.allow_catalog {
            return Err(trace.denied(SqlResource::Catalog));
        }
        Plan::Tables
    } else if parser.word("DESCRIBE") || parser.word("DESC") {
        if !policy.allow_catalog {
            return Err(trace.denied(SqlResource::Catalog));
        }
        Plan::Describe(parser.table(policy)?.name.clone())
    } else if [
        "INSERT", "UPDATE", "DELETE", "MERGE", "CREATE", "DROP", "TRUNCATE", "ALTER", "GRANT",
        "REVOKE", "COPY",
    ]
    .iter()
    .any(|kw| parser.word(kw))
    {
        return Err("WRITE_DENIED");
    } else {
        return Err(UNSUPPORTED);
    };
    parser.take(";");
    if !parser.0.trim_ascii().is_empty() {
        return Err(UNSUPPORTED);
    }
    Ok(result)
}

struct Parser<'a>(&'a str, &'a SqlTrace);

fn ident(b: &u8) -> bool {
    b.is_ascii_alphanumeric() || *b == b'_'
}

impl Parser<'_> {
    fn take(&mut self, text: &str) -> bool {
        if let Some(rest) = self.0.trim_ascii_start().strip_prefix(text) {
            self.0 = rest;
            true
        } else {
            false
        }
    }

    fn word(&mut self, text: &str) -> bool {
        let input = self.0.trim_ascii_start();
        if input
            .get(..text.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(text))
            && !input.as_bytes().get(text.len()).is_some_and(ident)
        {
            self.0 = &input[text.len()..];
            true
        } else {
            false
        }
    }

    fn name(&mut self) -> Check<String> {
        let quoted = self.take("\"");
        let input = if quoted {
            self.0
        } else {
            self.0.trim_ascii_start()
        };
        let len = input.bytes().take_while(ident).count();
        if !(1..=63).contains(&len) || input.as_bytes()[0].is_ascii_digit() {
            return Err(UNSUPPORTED);
        }
        let (name, rest) = input.split_at(len);
        if quoted {
            self.0 = rest.strip_prefix('"').ok_or(UNSUPPORTED)?;
            Ok(name.to_owned())
        } else {
            self.0 = rest;
            Ok(name.to_ascii_lowercase())
        }
    }

    fn table<'p>(&mut self, policy: &'p MysqlReadPolicy) -> Check<&'p MysqlTable> {
        let mut name = self.name()?;
        if self.take(".") {
            if name != "public" {
                return Err(self.1.denied(SqlResource::Schema { name }));
            }
            name = self.name()?;
        }
        policy
            .tables
            .iter()
            .find(|t| t.name == name)
            .ok_or_else(|| self.1.denied(SqlResource::Table { name }))
    }

    fn digits(&mut self) -> Check<&str> {
        let input = self.0.trim_ascii_start();
        let len = input.bytes().take_while(u8::is_ascii_digit).count();
        if len == 0 || len > 128 || input.as_bytes().get(len).is_some_and(ident) {
            return Err(UNSUPPORTED);
        }
        self.0 = &input[len..];
        Ok(&input[..len])
    }

    fn number(&mut self) -> Check<u32> {
        self.digits()?.parse().map_err(|_| LIMIT)
    }

    fn value(&mut self, kind: u32, params: &mut Vec<u32>, extended: bool) -> Check<Value> {
        if !matches!(kind, 16 | 20 | 21 | 23 | 25 | 1043 | 1700) {
            return Err(UNSUPPORTED);
        }
        if extended && self.take("$") {
            let index = self.number()?.checked_sub(1).ok_or(UNSUPPORTED)? as usize;
            if index >= MAX_PARAMS {
                return Err(LIMIT);
            }
            if params.len() <= index {
                params.resize(index + 1, 0);
            }
            if params[index] != 0 && params[index] != kind {
                return Err(UNSUPPORTED);
            }
            params[index] = kind;
            return Ok(Value::Param(index));
        }
        let value = if matches!(kind, 25 | 1043) && self.take("'") {
            let mut text = String::new();
            loop {
                let (part, rest) = self.0.split_once('\'').ok_or(UNSUPPORTED)?;
                if part.contains('\\') {
                    return Err(UNSUPPORTED);
                }
                text.push_str(part);
                if let Some(rest) = rest.strip_prefix('\'') {
                    text.push('\'');
                    self.0 = rest;
                } else {
                    self.0 = rest;
                    break;
                }
            }
            text
        } else if kind == 16 && self.word("TRUE") {
            "true".to_string()
        } else if kind == 16 && self.word("FALSE") {
            "false".to_string()
        } else if matches!(kind, 20 | 21 | 23 | 1700) {
            let mut value = String::new();
            if self.take("-") {
                value.push('-');
            }
            value.push_str(self.digits()?);
            if self.take(".") {
                value.push('.');
                value.push_str(self.digits()?);
            }
            value
        } else {
            return Err(UNSUPPORTED);
        };
        if !accepts(kind, &value) {
            return Err(UNSUPPORTED);
        }
        Ok(Value::Literal(value))
    }

    fn select(
        &mut self,
        policy: &MysqlReadPolicy,
        extended: bool,
        lookup: impl Fn(&str, &str) -> Option<u32>,
    ) -> Check<Query> {
        let count = self.word("COUNT");
        let mut names = Vec::new();
        if count {
            if !(self.take("(") && self.take("*") && self.take(")")) {
                return Err(UNSUPPORTED);
            }
        } else if !self.take("*") {
            loop {
                if names.len() >= 128 {
                    return Err(LIMIT);
                }
                names.push(self.name()?);
                if !self.take(",") {
                    break;
                }
            }
        }
        if !self.word("FROM") {
            return Err(UNSUPPORTED);
        }
        let table = self.table(policy)?;
        let trace = self.1;
        let column = |name: &str| -> Check<(String, u32)> {
            let permitted = table.columns.iter().find(|c| *c == name).ok_or_else(|| {
                trace.denied(SqlResource::Column {
                    table: table.name.clone(),
                    name: name.to_owned(),
                })
            })?;
            let oid = lookup(&table.name, permitted).ok_or(DENIED)?;
            Ok((permitted.clone(), oid))
        };
        let mut sql = String::from("SELECT ");
        let mut columns = vec![];
        if count {
            sql.push_str("pg_catalog.count(*)");
            columns.push(("count".to_owned(), 20));
        } else {
            if names.is_empty() {
                names.clone_from(&table.columns);
            }
            if names.len() > 128 {
                return Err(LIMIT);
            }
            for name in names {
                let field = column(&name)?;
                if !columns.is_empty() {
                    sql.push_str(", ");
                }
                let _ = write!(sql, "t.\"{}\"", field.0);
                columns.push(field);
            }
        }
        let _ = write!(sql, " FROM ONLY public.\"{}\" AS t", table.name);
        let mut values = vec![];
        let mut params = vec![];
        if self.word("WHERE") {
            sql.push_str(" WHERE ");
            for n in 0.. {
                if n >= MAX_PARAMS {
                    return Err(LIMIT);
                }
                let (name, oid) = column(&self.name()?)?;
                let _ = write!(sql, "(t.\"{name}\" ");
                if self.word("IS") {
                    let negative = self.word("NOT");
                    if !self.word("NULL") {
                        return Err(UNSUPPORTED);
                    }
                    sql.push_str(if negative { "IS NOT NULL)" } else { "IS NULL)" });
                } else {
                    let op = ["<>", "<=", ">=", "!=", "=", "<", ">"]
                        .into_iter()
                        .find(|op| self.take(op))
                        .ok_or(UNSUPPORTED)?;
                    let op = if op == "!=" { "<>" } else { op };
                    let value = self.value(oid, &mut params, extended)?;
                    values.push((oid, value));
                    let _ = write!(sql, "OPERATOR(pg_catalog.{op}) ${})", values.len());
                }
                if self.word("AND") {
                    sql.push_str(" AND ");
                } else if self.word("OR") {
                    sql.push_str(" OR ");
                } else {
                    break;
                }
            }
        }
        if params.contains(&0) {
            return Err(UNSUPPORTED);
        }
        if self.word("ORDER") {
            if count || !self.word("BY") {
                return Err(UNSUPPORTED);
            }
            sql.push_str(" ORDER BY ");
            for n in 0.. {
                if n >= 128 {
                    return Err(LIMIT);
                }
                let (name, _) = column(&self.name()?)?;
                let _ = write!(sql, "t.\"{name}\"");
                if self.word("DESC") {
                    sql.push_str(" DESC");
                } else if self.word("ASC") {
                    sql.push_str(" ASC");
                }
                if !self.take(",") {
                    break;
                }
                sql.push_str(", ");
            }
        }
        let max = policy.limits.rows;
        let rows = if self.word("LIMIT") {
            let rows = self.number()?;
            if rows > max {
                return Err(LIMIT);
            }
            rows
        } else {
            max + 1
        };
        let _ = write!(sql, " LIMIT {rows}");
        if self.word("OFFSET") {
            let offset = self.number()?;
            if offset > 10000 {
                return Err(LIMIT);
            }
            let _ = write!(sql, " OFFSET {offset}");
        }
        Ok(Query {
            sql,
            table: table.name.clone(),
            columns,
            params,
            values,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use veilway_domain::MysqlLimits;

    fn policy() -> MysqlReadPolicy {
        MysqlReadPolicy {
            kind: "postgres_query_only".into(),
            database: "shop".into(),
            allow_catalog: true,
            tables: vec![MysqlTable {
                name: "orders".into(),
                columns: vec!["id".into(), "status".into()],
            }],
            limits: MysqlLimits {
                rows: 30,
                response_bytes: 65536,
                timeout_ms: 2000,
            },
        }
    }

    fn compile(sql: &str, extended: bool) -> Check<Plan> {
        plan(sql.as_bytes(), &policy(), extended, |table, name| {
            assert_eq!(table, "orders");
            Some(match name {
                "id" => 23,
                "status" => 25,
                _ => panic!("unapproved name"),
            })
        })
    }

    #[test]
    fn typed_literals_are_never_embedded_in_the_request() {
        let Plan::Read(q) = compile(
            "select * from PUBLIC.orders WHERE status = '好'';?' and ID>=-2 order by id desc",
            false,
        )
        .unwrap() else {
            panic!()
        };
        assert_eq!(
            q.sql,
            r#"SELECT t."id", t."status" FROM ONLY public."orders" AS t WHERE (t."status" OPERATOR(pg_catalog.=) $1) AND (t."id" OPERATOR(pg_catalog.>=) $2) ORDER BY t."id" DESC LIMIT 31"#
        );
        assert!(matches!(&q.values[0],(25,Value::Literal(s)) if s=="好';?"));
        assert!(matches!(&q.values[1],(23,Value::Literal(s)) if s=="-2"));
        assert!(q.params.is_empty());
    }

    #[test]
    fn placeholders_have_checked_types_and_order() {
        let Plan::Read(q) = compile(
            "SELECT id FROM orders WHERE status=$2 OR id=$1 OR id=$1 LIMIT 1",
            true,
        )
        .unwrap() else {
            panic!()
        };
        assert_eq!(q.params, [23, 25]);
        assert!(matches!(
            q.values[..],
            [
                (25, Value::Param(1)),
                (23, Value::Param(0)),
                (23, Value::Param(0))
            ]
        ));
        assert!(compile("select id from orders where id=$1", false).is_err());
        assert!(compile("select id from orders where id=$2", true).is_err());
        assert!(compile("select id from orders where id=$1 and status=$1", true).is_err());
        assert!(!accepts(23, "2147483648"));
        assert!(!accepts(23, "1.2"));
        assert!(!accepts(25, "x\0"));
        assert!(!accepts(1700, "-Infinity"));
        assert!(!accepts(99999, "1"));
    }

    #[test]
    fn deny_unsupported_scope_or_syntax_before_execution() {
        for sql in [
            "select * from orders; delete from orders",
            "select id from orders where private=1",
            "select * from pg_catalog.pg_roles",
            "select id from orders order by private",
            "select id from orders for update",
            "select now() from orders",
            "select pg_sleep(1)",
            "select id from orders join other",
            "select id from orders where id in (select id from orders)",
            "select id from orders where id operator(public.=) 1",
            "select id::text from orders",
            "select /* comment */ id from orders",
            "select id from orders limit 31",
            "select id from orders offset 10001",
            "select id from orders where status=$$foo$$",
            "select id from orders where id=- -1",
            "select id from orders where id=1 and id=2147483648",
            "select id from orders where status=1",
            "SELECT id FROM \"ORDERS\"",
            "select `id` from orders",
            "select id from orders where id=?",
            "EXPLAIN SELECT id FROM orders",
            "COPY orders TO STDOUT",
            "SHOW ALL",
            "SET ROLE postgres",
        ] {
            assert!(compile(sql, false).is_err(), "{sql}");
            assert!(compile(sql, true).is_err(), "{sql}");
        }
        let mut hidden = policy();
        hidden.allow_catalog = false;
        for sql in [
            "show tables",
            "describe orders",
            "select current_database()",
        ] {
            assert!(compile(sql, false).is_ok());
            assert!(plan(sql.as_bytes(), &hidden, false, |_, _| None).is_err());
        }
        let mut mysql = policy();
        mysql.kind = "mysql_query_only".into();
        assert!(plan(b"SELECT 1", &mysql, false, |_, _| None).is_err());
    }
}
