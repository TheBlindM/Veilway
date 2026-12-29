//! Closed SQL tokenizer and single-table read-only compiler for PostgreSQL 13+ (`ADR-0034`).
//!
//! Resolves all table and column identifiers against [`SqlGuardPolicy`], converts
//! literals and `$1..$N` placeholders into typed parameters, and captures the first
//! unapproved identifier as a [`DeniedObject`].

use std::fmt::Write;

use crate::{
    policy::{DeniedObject, SqlGuardPolicy, SqlTableRule},
    sql_mysql::SqlCompileError,
};

const MAX_SQL_BYTES: usize = 256 * 1024;
const MAX_TOKENS: usize = 4096;
const MAX_DEPTH: usize = 32;
pub const MAX_PG_PARAMS: usize = 64;
const MAX_COLUMNS: usize = 128;
const MAX_OFFSET: u32 = 10_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PgPlan {
    Probe,
    Database,
    Tables,
    Describe(String),
    Query(PgCompiledQuery),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgCompiledQuery {
    pub sql: String,
    pub table: String,
    pub columns: Vec<(String, u32)>,
    /// OIDs for `$1..$k` in the client's extended-query Parse/Bind.
    pub client_param_oids: Vec<u32>,
    /// Values bound in the rewritten upstream Parse/Bind.
    pub bound_values: Vec<(u32, PgValueSource)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PgValueSource {
    Literal(String),
    ClientParam(usize),
}

pub fn pg_oid_accepts(oid: u32, value: &str) -> bool {
    if value.as_bytes().contains(&0) || value.len() > 65_536 {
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Token<'a> {
    Word(&'a str),
    QuotedName(&'a str),
    Number(&'a str),
    Text(&'a str),
    Param(usize),
    Comparison(&'static str),
    Symbol(u8),
}

impl Token<'_> {
    fn keyword(self, kw: &str) -> bool {
        matches!(self, Self::Word(w) if w.eq_ignore_ascii_case(kw))
    }
}

fn ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn tokenize_pg(sql: &[u8]) -> Result<Vec<Token<'_>>, SqlCompileError> {
    if sql.contains(&0) {
        return Err(SqlCompileError::simple("QUERY_UNSUPPORTED"));
    }
    let mut input =
        std::str::from_utf8(sql).map_err(|_| SqlCompileError::simple("QUERY_UNSUPPORTED"))?;
    let mut tokens = Vec::new();
    while !input.is_empty() {
        let bytes = input.as_bytes();
        if bytes[0].is_ascii_whitespace() {
            input = &input[1..];
            continue;
        }
        if tokens.len() >= MAX_TOKENS {
            return Err(SqlCompileError::simple("QUERY_LIMIT"));
        }
        let (tok, len) = match bytes {
            [b'a'..=b'z' | b'A'..=b'Z' | b'_', ..] => {
                let n = bytes.iter().take_while(|b| ident_byte(**b)).count();
                if n > 63 {
                    return Err(SqlCompileError::simple("QUERY_UNSUPPORTED"));
                }
                (Token::Word(&input[..n]), n)
            }
            [b'"', ..] => {
                let n = bytes[1..].iter().take_while(|b| ident_byte(**b)).count();
                if !(1..=63).contains(&n)
                    || bytes[1].is_ascii_digit()
                    || bytes.get(n + 1) != Some(&b'"')
                {
                    return Err(SqlCompileError::simple("QUERY_UNSUPPORTED"));
                }
                (Token::QuotedName(&input[1..=n]), n + 2)
            }
            [b'$', b'1'..=b'9', ..] => {
                let n = bytes[1..].iter().take_while(|b| b.is_ascii_digit()).count();
                let idx = input[1..=n]
                    .parse::<usize>()
                    .ok()
                    .filter(|v| (1..=MAX_PG_PARAMS).contains(v))
                    .ok_or_else(|| SqlCompileError::simple("QUERY_UNSUPPORTED"))?;
                (Token::Param(idx - 1), n + 1)
            }
            [b'0'..=b'9', ..] => {
                let mut i = bytes.iter().take_while(|b| b.is_ascii_digit()).count();
                if bytes.get(i) == Some(&b'.') {
                    i += 1;
                    let c = bytes[i..].iter().take_while(|b| b.is_ascii_digit()).count();
                    if c == 0 {
                        return Err(SqlCompileError::simple("QUERY_UNSUPPORTED"));
                    }
                    i += c;
                }
                if i > 66 || bytes.get(i).copied().is_some_and(ident_byte) {
                    return Err(SqlCompileError::simple("QUERY_UNSUPPORTED"));
                }
                (Token::Number(&input[..i]), i)
            }
            [b'\'', ..] => {
                let mut i = 1;
                let mut closed = None;
                while i < bytes.len() {
                    match bytes[i] {
                        b'\\' => return Err(SqlCompileError::simple("QUERY_UNSUPPORTED")),
                        b'\'' if bytes.get(i + 1) == Some(&b'\'') => i += 2,
                        b'\'' => {
                            closed = Some(i + 1);
                            break;
                        }
                        _ => i += 1,
                    }
                }
                let end = closed.ok_or_else(|| SqlCompileError::simple("QUERY_UNSUPPORTED"))?;
                (Token::Text(&input[1..end - 1]), end)
            }
            [b'<', b'=', ..] => (Token::Comparison("<="), 2),
            [b'>', b'=', ..] => (Token::Comparison(">="), 2),
            [b'<', b'>', ..] | [b'!', b'=', ..] => (Token::Comparison("<>"), 2),
            [b'=', ..] => (Token::Comparison("="), 1),
            [b'<', ..] => (Token::Comparison("<"), 1),
            [b'>', ..] => (Token::Comparison(">"), 1),
            [b'-', b'-', ..] | [b'/', b'*', ..] | [b':', b':', ..] | [b'$', b'$', ..] => {
                return Err(SqlCompileError::simple("QUERY_UNSUPPORTED"));
            }
            [b'*' | b',' | b'.' | b'(' | b')' | b';' | b'-', ..] => (Token::Symbol(bytes[0]), 1),
            _ => return Err(SqlCompileError::simple("QUERY_UNSUPPORTED")),
        };
        tokens.push(tok);
        input = &input[len..];
    }
    Ok(tokens)
}

pub fn compile_pg_sql(
    sql: &[u8],
    policy: &SqlGuardPolicy,
    extended: bool,
    lookup: impl Fn(&str, &str) -> Option<u32>,
) -> Result<PgPlan, SqlCompileError> {
    if sql.len() > MAX_SQL_BYTES {
        return Err(SqlCompileError::simple("REQUEST_TOO_LARGE"));
    }
    if policy.tables.is_empty() || policy.validate(true).is_err() {
        return Err(SqlCompileError::simple("RESOURCE_DENIED"));
    }
    let tokens = tokenize_pg(sql)?;
    let mut parser = PgParser {
        rest: &tokens,
        policy,
        extended,
        lookup: &lookup,
        param_slots: Vec::new(),
        bound_values: Vec::new(),
    };
    let plan = parser.statement()?;
    parser.symbol(b';');
    if !parser.rest.is_empty() {
        return Err(SqlCompileError::simple("QUERY_UNSUPPORTED"));
    }
    Ok(plan)
}

struct PgParser<'input, 'cat> {
    rest: &'input [Token<'input>],
    policy: &'cat SqlGuardPolicy,
    extended: bool,
    lookup: &'cat dyn Fn(&str, &str) -> Option<u32>,
    param_slots: Vec<Option<u32>>,
    bound_values: Vec<(u32, PgValueSource)>,
}

impl<'input, 'cat> PgParser<'input, 'cat> {
    fn take(&mut self) -> Result<Token<'input>, SqlCompileError> {
        let (tok, rest) = self
            .rest
            .split_first()
            .ok_or_else(|| SqlCompileError::simple("QUERY_UNSUPPORTED"))?;
        self.rest = rest;
        Ok(*tok)
    }

    fn keyword(&mut self, kw: &str) -> bool {
        if self.rest.first().is_some_and(|t| t.keyword(kw)) {
            self.rest = &self.rest[1..];
            true
        } else {
            false
        }
    }

    fn symbol(&mut self, sym: u8) -> bool {
        if self.rest.first() == Some(&Token::Symbol(sym)) {
            self.rest = &self.rest[1..];
            true
        } else {
            false
        }
    }

    fn name(&mut self) -> Result<&'input str, SqlCompileError> {
        match self.take()? {
            Token::Word(w) => Ok(w),
            Token::QuotedName(q) => Ok(q),
            _ => Err(SqlCompileError::simple("QUERY_UNSUPPORTED")),
        }
    }

    fn table(&mut self) -> Result<&'cat SqlTableRule, SqlCompileError> {
        let mut name = self.name()?;
        if self.symbol(b'.') {
            if !name.eq_ignore_ascii_case("public") {
                return Err(SqlCompileError::denied(DeniedObject::Database {
                    name: name.to_owned(),
                }));
            }
            name = self.name()?;
        }
        self.policy
            .tables
            .iter()
            .find(|t| t.name.eq_ignore_ascii_case(name))
            .ok_or_else(|| {
                SqlCompileError::denied(DeniedObject::Table {
                    name: name.to_owned(),
                })
            })
    }

    fn column<'a>(
        &self,
        table: &'a SqlTableRule,
        name: &str,
    ) -> Result<(&'a str, u32), SqlCompileError> {
        let col = table
            .columns
            .iter()
            .find(|c| c.eq_ignore_ascii_case(name))
            .ok_or_else(|| {
                SqlCompileError::denied(DeniedObject::Column {
                    table: table.name.clone(),
                    name: name.to_owned(),
                })
            })?;
        let oid = (self.lookup)(&table.name, col).ok_or_else(|| {
            SqlCompileError::denied(DeniedObject::Column {
                table: table.name.clone(),
                name: col.clone(),
            })
        })?;
        Ok((col.as_str(), oid))
    }

    fn statement(&mut self) -> Result<PgPlan, SqlCompileError> {
        if self.keyword("SELECT") {
            if self.rest.first() == Some(&Token::Number("1")) {
                self.take()?;
                return Ok(PgPlan::Probe);
            }
            if self.keyword("CURRENT_DATABASE") {
                if !(self.symbol(b'(') && self.symbol(b')')) {
                    return Err(SqlCompileError::simple("QUERY_UNSUPPORTED"));
                }
                if !self.policy.allow_catalog {
                    return Err(SqlCompileError::denied(DeniedObject::Catalog));
                }
                return Ok(PgPlan::Database);
            }
            return Ok(PgPlan::Query(self.select()?));
        }
        if self.keyword("SHOW") && self.keyword("TABLES") {
            if !self.policy.allow_catalog {
                return Err(SqlCompileError::denied(DeniedObject::Catalog));
            }
            return Ok(PgPlan::Tables);
        }
        if self.keyword("DESCRIBE") || self.keyword("DESC") {
            if !self.policy.allow_catalog {
                return Err(SqlCompileError::denied(DeniedObject::Catalog));
            }
            return Ok(PgPlan::Describe(self.table()?.name.clone()));
        }
        if let Some(first) = self.rest.first()
            && [
                "INSERT", "UPDATE", "DELETE", "MERGE", "CREATE", "DROP", "TRUNCATE", "ALTER",
                "GRANT", "REVOKE", "COPY",
            ]
            .iter()
            .any(|kw| first.keyword(kw))
        {
            return Err(SqlCompileError::simple("WRITE_DENIED"));
        }
        Err(SqlCompileError::simple("QUERY_UNSUPPORTED"))
    }

    fn select(&mut self) -> Result<PgCompiledQuery, SqlCompileError> {
        enum Proj<'a> {
            Star,
            Count,
            Cols(Vec<&'a str>),
        }
        let proj = if self.symbol(b'*') {
            Proj::Star
        } else if matches!(self.rest, [w, Token::Symbol(b'('), ..] if w.keyword("COUNT")) {
            self.take()?;
            self.take()?;
            if !(self.symbol(b'*') && self.symbol(b')')) {
                return Err(SqlCompileError::simple("QUERY_UNSUPPORTED"));
            }
            Proj::Count
        } else {
            let mut names = vec![self.name()?];
            while self.symbol(b',') {
                if names.len() >= MAX_COLUMNS {
                    return Err(SqlCompileError::simple("QUERY_LIMIT"));
                }
                names.push(self.name()?);
            }
            Proj::Cols(names)
        };

        if !self.keyword("FROM") {
            return Err(SqlCompileError::simple("QUERY_UNSUPPORTED"));
        }
        let table = self.table()?;
        let is_count = matches!(proj, Proj::Count);
        let mut sql = String::from("SELECT ");
        let columns: Vec<(String, u32)> = match proj {
            Proj::Count => {
                sql.push_str("COUNT(*)");
                vec![("count".into(), 20)]
            }
            Proj::Star => {
                if table.columns.len() > MAX_COLUMNS {
                    return Err(SqlCompileError::simple("QUERY_LIMIT"));
                }
                let mut out = Vec::with_capacity(table.columns.len());
                for c in &table.columns {
                    let (approved, oid) = self.column(table, c)?;
                    if !out.is_empty() {
                        sql.push_str(", ");
                    }
                    let _ = write!(sql, "t.\"{approved}\"");
                    out.push((approved.to_owned(), oid));
                }
                out
            }
            Proj::Cols(names) => {
                let mut out = Vec::with_capacity(names.len());
                for n in names {
                    let (approved, oid) = self.column(table, n)?;
                    if !out.is_empty() {
                        sql.push_str(", ");
                    }
                    let _ = write!(sql, "t.\"{approved}\"");
                    out.push((approved.to_owned(), oid));
                }
                out
            }
        };
        let _ = write!(sql, " FROM ONLY public.\"{}\" AS t", table.name);

        if self.keyword("WHERE") {
            sql.push_str(" WHERE ");
            self.conditions(&mut sql, table, 0)?;
        }
        if self.keyword("ORDER") {
            if is_count || !self.keyword("BY") {
                return Err(SqlCompileError::simple("QUERY_UNSUPPORTED"));
            }
            sql.push_str(" ORDER BY ");
            let mut n = 0;
            loop {
                n += 1;
                if n > MAX_COLUMNS {
                    return Err(SqlCompileError::simple("QUERY_LIMIT"));
                }
                let name = self.name()?;
                let (approved, _) = self.column(table, name)?;
                let _ = write!(sql, "t.\"{approved}\"");
                if self.keyword("DESC") {
                    sql.push_str(" DESC");
                } else if self.keyword("ASC") {
                    sql.push_str(" ASC");
                }
                if !self.symbol(b',') {
                    break;
                }
                sql.push_str(", ");
            }
        }

        let max = self.policy.limits.rows;
        let (rows, offset) = if self.keyword("LIMIT") {
            let Token::Number(r_str) = self.take()? else {
                return Err(SqlCompileError::simple("QUERY_UNSUPPORTED"));
            };
            let r: u32 = r_str
                .parse()
                .map_err(|_| SqlCompileError::simple("QUERY_LIMIT"))?;
            let o: u32 = if self.keyword("OFFSET") {
                let Token::Number(o_str) = self.take()? else {
                    return Err(SqlCompileError::simple("QUERY_UNSUPPORTED"));
                };
                o_str
                    .parse()
                    .map_err(|_| SqlCompileError::simple("QUERY_LIMIT"))?
            } else {
                0
            };
            if r > max || o > MAX_OFFSET {
                return Err(SqlCompileError::simple("QUERY_LIMIT"));
            }
            (r, o)
        } else {
            (
                max.checked_add(1)
                    .ok_or_else(|| SqlCompileError::simple("QUERY_LIMIT"))?,
                0,
            )
        };
        let _ = write!(sql, " LIMIT {rows}");
        if offset > 0 {
            let _ = write!(sql, " OFFSET {offset}");
        }

        let mut client_param_oids = Vec::with_capacity(self.param_slots.len());
        for slot in &self.param_slots {
            let oid = (*slot).ok_or_else(|| SqlCompileError::simple("QUERY_UNSUPPORTED"))?;
            client_param_oids.push(oid);
        }

        Ok(PgCompiledQuery {
            sql,
            table: table.name.clone(),
            columns,
            client_param_oids,
            bound_values: self.bound_values.clone(),
        })
    }

    fn conditions(
        &mut self,
        sql: &mut String,
        table: &SqlTableRule,
        depth: usize,
    ) -> Result<(), SqlCompileError> {
        loop {
            sql.push('(');
            if self.symbol(b'(') {
                if depth >= MAX_DEPTH {
                    return Err(SqlCompileError::simple("QUERY_LIMIT"));
                }
                self.conditions(sql, table, depth + 1)?;
                if !self.symbol(b')') {
                    return Err(SqlCompileError::simple("QUERY_UNSUPPORTED"));
                }
            } else {
                let name = self.name()?;
                let (approved, oid) = self.column(table, name)?;
                let _ = write!(sql, "t.\"{approved}\"");
                if self.keyword("IS") {
                    let negated = self.keyword("NOT");
                    if !self.keyword("NULL") {
                        return Err(SqlCompileError::simple("QUERY_UNSUPPORTED"));
                    }
                    sql.push_str(if negated { " IS NOT NULL" } else { " IS NULL" });
                } else {
                    let Token::Comparison(op) = self.take()? else {
                        return Err(SqlCompileError::simple("QUERY_UNSUPPORTED"));
                    };
                    self.bind_value(sql, op, oid)?;
                }
            }
            sql.push(')');
            if self.keyword("AND") {
                sql.push_str(" AND ");
            } else if self.keyword("OR") {
                sql.push_str(" OR ");
            } else {
                return Ok(());
            }
        }
    }

    fn bind_value(&mut self, sql: &mut String, op: &str, oid: u32) -> Result<(), SqlCompileError> {
        if self.bound_values.len() >= MAX_PG_PARAMS {
            return Err(SqlCompileError::simple("QUERY_LIMIT"));
        }
        let negative = self.symbol(b'-');
        let source = match self.take()? {
            Token::Param(idx) if self.extended && !negative => {
                if self.param_slots.len() <= idx {
                    self.param_slots.resize(idx + 1, None);
                }
                if let Some(prev) = self.param_slots[idx]
                    && prev != oid
                {
                    return Err(SqlCompileError::simple("QUERY_UNSUPPORTED"));
                }
                self.param_slots[idx] = Some(oid);
                PgValueSource::ClientParam(idx)
            }
            Token::Text(raw) if !negative && matches!(oid, 25 | 1043) => {
                let decoded = raw.replace("''", "'");
                if !pg_oid_accepts(oid, &decoded) {
                    return Err(SqlCompileError::simple("QUERY_UNSUPPORTED"));
                }
                PgValueSource::Literal(decoded)
            }
            Token::Word(w)
                if !negative
                    && oid == 16
                    && (w.eq_ignore_ascii_case("true") || w.eq_ignore_ascii_case("false")) =>
            {
                PgValueSource::Literal(w.to_ascii_lowercase())
            }
            Token::Number(num) => {
                let literal = if negative {
                    format!("-{num}")
                } else {
                    num.to_owned()
                };
                if !pg_oid_accepts(oid, &literal) {
                    return Err(SqlCompileError::simple("QUERY_UNSUPPORTED"));
                }
                PgValueSource::Literal(literal)
            }
            _ => return Err(SqlCompileError::simple("QUERY_UNSUPPORTED")),
        };
        self.bound_values.push((oid, source));
        let bound_index = self.bound_values.len();
        let _ = write!(sql, " OPERATOR(pg_catalog.{op}) ${bound_index}");
        Ok(())
    }
}
