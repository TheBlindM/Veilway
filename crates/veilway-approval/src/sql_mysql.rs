//! Closed SQL tokenizer and single-table read-only compiler for MySQL 8.0+ (`ADR-0034`).
//!
//! Tracks the first unapproved database, table, column, or catalog access as a
//! structured [`DeniedObject`] for AEAD-encrypted storage in `experimental_approval.db`.

use crate::policy::{DeniedObject, SqlGuardPolicy, SqlTableRule};

const MAX_SQL_BYTES: usize = 256 * 1024;
const MAX_TOKENS: usize = 4096;
const MAX_DEPTH: usize = 32;
const MAX_PARAMS: usize = 64;
const MAX_COLUMNS: usize = 128;
const MAX_OFFSET: u32 = 10_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MysqlPlan {
    Probe,
    Database,
    Tables,
    Describe(String),
    Query {
        sql: String,
        table: String,
        columns: Vec<String>,
        params: Vec<MysqlColumnKind>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MysqlColumnKind {
    Integer {
        bits: u8,
        unsigned: bool,
    },
    Decimal {
        precision: u8,
        scale: u8,
        unsigned: bool,
    },
    Text,
    Other,
}

impl MysqlColumnKind {
    pub fn accepts_number(&self, canonical: &str) -> bool {
        let negative = canonical.starts_with('-');
        let number = canonical.strip_prefix('-').unwrap_or(canonical);
        let (whole, fraction) = number.split_once('.').unwrap_or((number, ""));
        if whole.is_empty()
            || number.ends_with('.')
            || !whole
                .bytes()
                .chain(fraction.bytes())
                .all(|b| b.is_ascii_digit())
        {
            return false;
        }
        match *self {
            Self::Integer {
                bits: bits @ (8 | 16 | 24 | 32 | 64),
                unsigned,
            } if fraction.is_empty() && !(unsigned && negative) => {
                let Ok(value) = canonical.parse::<i128>() else {
                    return false;
                };
                let bound = 1_i128 << (bits - u8::from(!unsigned));
                if unsigned {
                    value < bound
                } else {
                    (-bound..bound).contains(&value)
                }
            }
            Self::Decimal {
                precision,
                scale,
                unsigned,
            } => {
                (1..=65).contains(&precision)
                    && scale <= 30
                    && scale <= precision
                    && !(unsigned && negative)
                    && whole.trim_start_matches('0').len() <= usize::from(precision - scale)
                    && fraction.len() <= usize::from(scale)
            }
            _ => false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SqlCompileError {
    pub code: &'static str,
    pub denied_object: Option<DeniedObject>,
}

impl SqlCompileError {
    pub(crate) fn simple(code: &'static str) -> Self {
        Self {
            code,
            denied_object: None,
        }
    }

    pub(crate) fn denied(obj: DeniedObject) -> Self {
        Self {
            code: "RESOURCE_DENIED",
            denied_object: Some(obj),
        }
    }
}

pub fn statement_kind(sql: &[u8]) -> Option<&'static str> {
    const LABELS: &[&str] = &[
        "SELECT", "SHOW", "DESCRIBE", "DESC", "UPDATE", "INSERT", "DELETE", "REPLACE", "TRUNCATE",
        "DROP", "ALTER", "CREATE", "RENAME", "GRANT", "REVOKE", "LOAD", "SET", "USE", "START",
        "BEGIN", "COMMIT", "ROLLBACK", "CALL", "EXPLAIN", "WITH",
    ];
    let first = sql
        .trim_ascii_start()
        .split(|b| b.is_ascii_whitespace())
        .next()?;
    LABELS
        .iter()
        .copied()
        .find(|word| first.eq_ignore_ascii_case(word.as_bytes()))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Token<'a> {
    Word(&'a str),
    QuotedName(&'a str),
    Number(&'a str),
    Text(&'a str),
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

fn text_len(bytes: &[u8]) -> Result<usize, SqlCompileError> {
    let mut i = 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => return Err(SqlCompileError::simple("QUERY_UNSUPPORTED")),
            b'\'' if bytes.get(i + 1) == Some(&b'\'') => i += 2,
            b'\'' => return Ok(i + 1),
            _ => i += 1,
        }
    }
    Err(SqlCompileError::simple("QUERY_UNSUPPORTED"))
}

fn number_len(bytes: &[u8]) -> Result<usize, SqlCompileError> {
    let mut i = bytes.iter().take_while(|b| b.is_ascii_digit()).count();
    if bytes.get(i) == Some(&b'.') {
        i += 1;
        let count = bytes[i..].iter().take_while(|b| b.is_ascii_digit()).count();
        if count == 0 {
            return Err(SqlCompileError::simple("QUERY_UNSUPPORTED"));
        }
        i += count;
    }
    if i > 66 || bytes.get(i).copied().is_some_and(ident_byte) {
        return Err(SqlCompileError::simple("QUERY_UNSUPPORTED"));
    }
    Ok(i)
}

fn tokenize(sql: &[u8]) -> Result<Vec<Token<'_>>, SqlCompileError> {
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
                if n > 64 {
                    return Err(SqlCompileError::simple("QUERY_UNSUPPORTED"));
                }
                (Token::Word(&input[..n]), n)
            }
            [b'`', ..] => {
                let n = bytes[1..].iter().take_while(|b| ident_byte(**b)).count();
                if !(1..=64).contains(&n)
                    || bytes[1].is_ascii_digit()
                    || bytes.get(n + 1) != Some(&b'`')
                {
                    return Err(SqlCompileError::simple("QUERY_UNSUPPORTED"));
                }
                (Token::QuotedName(&input[1..=n]), n + 2)
            }
            [b'0'..=b'9', ..] => {
                let n = number_len(bytes)?;
                (Token::Number(&input[..n]), n)
            }
            [b'\'', ..] => {
                let n = text_len(bytes)?;
                (Token::Text(&input[1..n - 1]), n)
            }
            [b'<', b'=', ..] => (Token::Comparison("<="), 2),
            [b'>', b'=', ..] => (Token::Comparison(">="), 2),
            [b'<', b'>', ..] | [b'!', b'=', ..] => (Token::Comparison("<>"), 2),
            [b'=', ..] => (Token::Comparison("="), 1),
            [b'<', ..] => (Token::Comparison("<"), 1),
            [b'>', ..] => (Token::Comparison(">"), 1),
            [b'-', b'-', ..] | [b'/', b'*', ..] => {
                return Err(SqlCompileError::simple("QUERY_UNSUPPORTED"));
            }
            [b'*' | b',' | b'.' | b'(' | b')' | b'?' | b';' | b'-', ..] => {
                (Token::Symbol(bytes[0]), 1)
            }
            _ => return Err(SqlCompileError::simple("QUERY_UNSUPPORTED")),
        };
        tokens.push(tok);
        input = &input[len..];
    }
    Ok(tokens)
}

pub fn compile_mysql_sql(
    sql: &[u8],
    policy: &SqlGuardPolicy,
    prepared: bool,
    lookup: impl Fn(&str, &str) -> Option<MysqlColumnKind>,
) -> Result<MysqlPlan, SqlCompileError> {
    if sql.len() > MAX_SQL_BYTES {
        return Err(SqlCompileError::simple("REQUEST_TOO_LARGE"));
    }
    if policy.tables.is_empty() || policy.validate(false).is_err() {
        return Err(SqlCompileError::simple("RESOURCE_DENIED"));
    }
    let tokens = tokenize(sql)?;
    let mut parser = Parser {
        rest: &tokens,
        policy,
        prepared,
        lookup: &lookup,
        params: Vec::new(),
    };
    let plan = parser.statement()?;
    parser.symbol(b';');
    if !parser.rest.is_empty() {
        return Err(SqlCompileError::simple("QUERY_UNSUPPORTED"));
    }
    Ok(plan)
}

enum Projection<'a> {
    Count,
    Star,
    Columns(Vec<&'a str>),
}

struct Parser<'input, 'cat> {
    rest: &'input [Token<'input>],
    policy: &'cat SqlGuardPolicy,
    prepared: bool,
    lookup: &'cat dyn Fn(&str, &str) -> Option<MysqlColumnKind>,
    params: Vec<MysqlColumnKind>,
}

impl<'input, 'cat> Parser<'input, 'cat> {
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
            Token::Word(n) | Token::QuotedName(n) => Ok(n),
            _ => Err(SqlCompileError::simple("QUERY_UNSUPPORTED")),
        }
    }

    fn table(&mut self) -> Result<&'cat SqlTableRule, SqlCompileError> {
        let mut name = self.name()?;
        if self.symbol(b'.') {
            if !name.eq_ignore_ascii_case(&self.policy.database) {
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
    ) -> Result<(&'a str, MysqlColumnKind), SqlCompileError> {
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
        let kind = (self.lookup)(&table.name, col).ok_or_else(|| {
            SqlCompileError::denied(DeniedObject::Column {
                table: table.name.clone(),
                name: col.clone(),
            })
        })?;
        Ok((col.as_str(), kind))
    }

    fn check_catalog(&self) -> Result<(), SqlCompileError> {
        if self.policy.allow_catalog {
            Ok(())
        } else {
            Err(SqlCompileError::denied(DeniedObject::Catalog))
        }
    }

    fn statement(&mut self) -> Result<MysqlPlan, SqlCompileError> {
        if self.keyword("SELECT") {
            if !self.prepared && self.rest.first() == Some(&Token::Number("1")) {
                self.take()?;
                return Ok(MysqlPlan::Probe);
            }
            if !self.prepared && self.keyword("DATABASE") {
                if !(self.symbol(b'(') && self.symbol(b')')) {
                    return Err(SqlCompileError::simple("QUERY_UNSUPPORTED"));
                }
                self.check_catalog()?;
                return Ok(MysqlPlan::Database);
            }
            return self.select();
        }
        if !self.prepared && self.keyword("SHOW") {
            if !self.keyword("TABLES") {
                return Err(SqlCompileError::simple("QUERY_UNSUPPORTED"));
            }
            self.check_catalog()?;
            return Ok(MysqlPlan::Tables);
        }
        if !self.prepared && (self.keyword("DESC") || self.keyword("DESCRIBE")) {
            self.check_catalog()?;
            return Ok(MysqlPlan::Describe(self.table()?.name.clone()));
        }
        if let Some(first) = self.rest.first()
            && [
                "UPDATE", "INSERT", "DELETE", "REPLACE", "TRUNCATE", "DROP", "ALTER", "CREATE",
                "RENAME", "GRANT", "REVOKE", "LOAD",
            ]
            .iter()
            .any(|kw| first.keyword(kw))
        {
            return Err(SqlCompileError::simple("WRITE_DENIED"));
        }
        Err(SqlCompileError::simple("QUERY_UNSUPPORTED"))
    }

    fn projection(&mut self) -> Result<Projection<'input>, SqlCompileError> {
        if self.symbol(b'*') {
            return Ok(Projection::Star);
        }
        if matches!(self.rest, [word, Token::Symbol(b'('), ..] if word.keyword("COUNT")) {
            self.take()?;
            self.take()?;
            if self.symbol(b'*') && self.symbol(b')') {
                return Ok(Projection::Count);
            }
            return Err(SqlCompileError::simple("QUERY_UNSUPPORTED"));
        }
        let mut names = vec![self.name()?];
        while self.symbol(b',') {
            if names.len() >= MAX_COLUMNS {
                return Err(SqlCompileError::simple("QUERY_LIMIT"));
            }
            names.push(self.name()?);
        }
        Ok(Projection::Columns(names))
    }

    fn select(&mut self) -> Result<MysqlPlan, SqlCompileError> {
        let proj = self.projection()?;
        if !self.keyword("FROM") {
            return Err(SqlCompileError::simple("QUERY_UNSUPPORTED"));
        }
        let table = self.table()?;
        let is_count = matches!(proj, Projection::Count);
        let mut sql = String::from("SELECT ");
        let columns = if is_count {
            sql.push_str("COUNT(*)");
            vec!["COUNT(*)".to_owned()]
        } else {
            let names: Vec<&str> = match proj {
                Projection::Columns(names) => names,
                Projection::Star if table.columns.len() <= MAX_COLUMNS => {
                    table.columns.iter().map(String::as_str).collect()
                }
                _ => return Err(SqlCompileError::simple("QUERY_LIMIT")),
            };
            let mut cols = Vec::with_capacity(names.len());
            for name in names {
                let (approved, _) = self.column(table, name)?;
                if !cols.is_empty() {
                    sql.push_str(", ");
                }
                quoted(&mut sql, approved);
                cols.push(approved.to_owned());
            }
            cols
        };
        sql.push_str(" FROM ");
        quoted(&mut sql, &self.policy.database);
        sql.push('.');
        quoted(&mut sql, &table.name);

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
                let (col, _) = self.column(table, name)?;
                quoted(&mut sql, col);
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
        self.limit(&mut sql)?;
        if sql.len() > MAX_SQL_BYTES {
            return Err(SqlCompileError::simple("REQUEST_TOO_LARGE"));
        }
        Ok(MysqlPlan::Query {
            sql,
            table: table.name.clone(),
            columns,
            params: self.params.clone(),
        })
    }

    fn limit(&mut self, sql: &mut String) -> Result<(), SqlCompileError> {
        let max = self.policy.limits.rows;
        let (rows, offset) = if self.keyword("LIMIT") {
            let first = self.unsigned()?;
            let (r, o) = if self.symbol(b',') {
                (self.unsigned()?, first)
            } else if self.keyword("OFFSET") {
                (first, self.unsigned()?)
            } else {
                (first, 0)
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
        sql.push_str(" LIMIT ");
        sql.push_str(&rows.to_string());
        if offset != 0 {
            sql.push_str(" OFFSET ");
            sql.push_str(&offset.to_string());
        }
        Ok(())
    }

    fn unsigned(&mut self) -> Result<u32, SqlCompileError> {
        let Token::Number(num) = self.take()? else {
            return Err(SqlCompileError::simple("QUERY_UNSUPPORTED"));
        };
        num.parse()
            .map_err(|_| SqlCompileError::simple("QUERY_LIMIT"))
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
                let (approved, kind) = self.column(table, name)?;
                quoted(sql, approved);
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
                    sql.push(' ');
                    sql.push_str(op);
                    sql.push(' ');
                    self.value(sql, kind)?;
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

    fn value(&mut self, sql: &mut String, kind: MysqlColumnKind) -> Result<(), SqlCompileError> {
        if self.prepared && self.symbol(b'?') {
            if kind == MysqlColumnKind::Other {
                return Err(SqlCompileError::simple("QUERY_UNSUPPORTED"));
            }
            if self.params.len() >= MAX_PARAMS {
                return Err(SqlCompileError::simple("QUERY_LIMIT"));
            }
            self.params.push(kind);
            sql.push('?');
            return Ok(());
        }
        let negative = self.symbol(b'-');
        match self.take()? {
            Token::Text(text) if !negative && kind == MysqlColumnKind::Text => {
                let decoded = text.replace("''", "'");
                if sql.len() + 14 + decoded.len() * 2 > MAX_SQL_BYTES {
                    return Err(SqlCompileError::simple("REQUEST_TOO_LARGE"));
                }
                sql.push_str("_utf8mb4 X'");
                const HEX: &[u8] = b"0123456789ABCDEF";
                for b in decoded.bytes() {
                    sql.push(HEX[usize::from(b >> 4)] as char);
                    sql.push(HEX[usize::from(b & 15)] as char);
                }
                sql.push('\'');
            }
            Token::Number(number) => {
                let (whole, fraction) = number.split_at(number.find('.').unwrap_or(number.len()));
                let whole = whole.trim_start_matches('0');
                let mut canonical = String::new();
                if negative {
                    canonical.push('-');
                }
                canonical.push_str(if whole.is_empty() { "0" } else { whole });
                canonical.push_str(fraction);
                if !kind.accepts_number(&canonical) {
                    return Err(SqlCompileError::simple("QUERY_UNSUPPORTED"));
                }
                sql.push_str(&canonical);
            }
            _ => return Err(SqlCompileError::simple("QUERY_UNSUPPORTED")),
        }
        Ok(())
    }
}

fn quoted(sql: &mut String, name: &str) {
    sql.push('`');
    sql.push_str(name);
    sql.push('`');
}
