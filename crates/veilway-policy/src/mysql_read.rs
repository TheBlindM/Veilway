//! Closed query grammar for the MySQL read-only tunnel.
//!
//! Compilation is local. The caller supplies an approved catalog snapshot,
//! including the type of each permitted column. Only the canonical SQL of a
//! successfully compiled Query is a candidate for upstream execution. The
//! other variants are local replies. Neither SQL nor values belong in logs.

mod lexer;

use crate::SqlTrace;
use lexer::{Token, tokenize};
use veilway_domain::denial::SqlResource;
use veilway_domain::{MysqlReadPolicy, MysqlTable};

const MAX_BYTES: usize = 256 * 1024;
const MAX_DEPTH: usize = 32;
const MAX_PARAMS: usize = 64;
const MAX_COLUMNS: usize = 128;
const MAX_OFFSET: u32 = 10_000;

type Decision<T> = Result<T, &'static str>;
const UNSUPPORTED: &str = "QUERY_UNSUPPORTED";
const DENIED: &str = "RESOURCE_DENIED";
const RESOURCE_LIMIT: &str = "QUERY_LIMIT";

#[derive(Clone, PartialEq, Eq)]
pub enum Plan {
    Probe,
    Database,
    Tables,
    Describe(String),
    Query {
        sql: String,
        table: String,
        columns: Vec<String>,
        params: usize,
    },
}

/// The subset of approved native column types that accepts value predicates.
/// Other types may be selected and tested for NULL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColumnKind {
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

impl ColumnKind {
    /// Shared by numeric SQL literals and decoded statement parameters.
    /// Reject exponent notation, narrowing, overflow and loss of precision.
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

/// A fixed display label for audit records, never used for authorization.
/// No user-provided substring may be returned, even for malformed input.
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

/// The lookup receives only names already bound to the approved policy.
/// Returned parameter kinds are ordered by the placeholders in the SQL.
pub fn plan_with_types(
    sql: &[u8],
    policy: &MysqlReadPolicy,
    prepared: bool,
    lookup: impl Fn(&str, &str) -> Option<ColumnKind>,
) -> Result<(Plan, Vec<ColumnKind>), &'static str> {
    plan_traced(sql, policy, prepared, lookup, &SqlTrace::default())
}

pub fn plan_traced(
    sql: &[u8],
    policy: &MysqlReadPolicy,
    prepared: bool,
    lookup: impl Fn(&str, &str) -> Option<ColumnKind>,
    trace: &SqlTrace,
) -> Result<(Plan, Vec<ColumnKind>), &'static str> {
    trace.take();
    if sql.len() > MAX_BYTES {
        return Err("REQUEST_TOO_LARGE");
    }
    if policy.tables.is_empty() || policy.validate().is_err() {
        return Err(DENIED);
    }
    let tokens = tokenize(sql)?;
    let mut parser = Parser {
        rest: &tokens,
        trace,
        policy,
        prepared,
        lookup: &lookup,
        params: Vec::new(),
    };
    let plan = parser.statement()?;
    parser.symbol(b';');
    if !parser.rest.is_empty() {
        return Err(UNSUPPORTED);
    }
    Ok((plan, parser.params))
}

struct Parser<'input, 'catalog> {
    rest: &'input [Token<'input>],
    trace: &'catalog SqlTrace,
    policy: &'catalog MysqlReadPolicy,
    prepared: bool,
    lookup: &'catalog dyn Fn(&str, &str) -> Option<ColumnKind>,
    params: Vec<ColumnKind>,
}

enum Projection<'a> {
    Count,
    Star,
    Columns(Vec<&'a str>),
}

impl<'input, 'catalog> Parser<'input, 'catalog> {
    fn take(&mut self) -> Decision<Token<'input>> {
        let (token, rest) = self.rest.split_first().ok_or(UNSUPPORTED)?;
        self.rest = rest;
        Ok(*token)
    }

    fn keyword(&mut self, keyword: &str) -> bool {
        if self
            .rest
            .first()
            .is_some_and(|token| token.keyword(keyword))
        {
            self.rest = &self.rest[1..];
            true
        } else {
            false
        }
    }

    fn symbol(&mut self, symbol: u8) -> bool {
        if self.rest.first() == Some(&Token::Symbol(symbol)) {
            self.rest = &self.rest[1..];
            true
        } else {
            false
        }
    }

    fn name(&mut self) -> Decision<&'input str> {
        match self.take()? {
            Token::Word(name) | Token::QuotedName(name) => Ok(name),
            _ => Err(UNSUPPORTED),
        }
    }

    fn table(&mut self) -> Decision<&'catalog MysqlTable> {
        let mut name = self.name()?;
        if self.symbol(b'.') {
            if name != self.policy.database {
                return Err(self.trace.denied(SqlResource::Database {
                    name: name.to_owned(),
                }));
            }
            name = self.name()?;
        }
        self.policy
            .tables
            .iter()
            .find(|t| t.name == name)
            .ok_or_else(|| {
                self.trace.denied(SqlResource::Table {
                    name: name.to_owned(),
                })
            })
    }

    fn column<'a>(&self, table: &'a MysqlTable, name: &str) -> Decision<(&'a str, ColumnKind)> {
        let column = table
            .columns
            .iter()
            .find(|column| column.as_str() == name)
            .ok_or_else(|| {
                self.trace.denied(SqlResource::Column {
                    table: table.name.clone(),
                    name: name.to_owned(),
                })
            })?;
        let kind = (self.lookup)(&table.name, column).ok_or(DENIED)?;
        Ok((column, kind))
    }

    fn statement(&mut self) -> Decision<Plan> {
        if self.keyword("SELECT") {
            if !self.prepared && self.rest.first() == Some(&Token::Number("1")) {
                self.take()?;
                return Ok(Plan::Probe);
            }
            if !self.prepared && self.keyword("DATABASE") {
                if !(self.symbol(b'(') && self.symbol(b')')) {
                    return Err(UNSUPPORTED);
                }
                self.check_catalog()?;
                return Ok(Plan::Database);
            }
            return self.select();
        }
        if !self.prepared && self.keyword("SHOW") {
            if !self.keyword("TABLES") {
                return Err(UNSUPPORTED);
            }
            self.check_catalog()?;
            return Ok(Plan::Tables);
        }
        if !self.prepared && (self.keyword("DESC") || self.keyword("DESCRIBE")) {
            self.check_catalog()?;
            return Ok(Plan::Describe(self.table()?.name.clone()));
        }
        // Classification is diagnostic only. All unrecognized forms are denied.
        if let Some(first) = self.rest.first()
            && [
                "UPDATE", "INSERT", "DELETE", "REPLACE", "TRUNCATE", "DROP", "ALTER", "CREATE",
                "RENAME", "GRANT", "REVOKE", "LOAD",
            ]
            .iter()
            .any(|kw| first.keyword(kw))
        {
            return Err("WRITE_DENIED");
        }
        Err(UNSUPPORTED)
    }

    fn check_catalog(&self) -> Decision<()> {
        self.policy
            .allow_catalog
            .then_some(())
            .ok_or_else(|| self.trace.denied(SqlResource::Catalog))
    }

    fn projection(&mut self) -> Decision<Projection<'input>> {
        if self.symbol(b'*') {
            return Ok(Projection::Star);
        }
        if matches!(self.rest, [word, Token::Symbol(b'('), ..] if word.keyword("COUNT")) {
            self.take()?;
            self.take()?;
            if self.symbol(b'*') && self.symbol(b')') {
                return Ok(Projection::Count);
            }
            return Err(UNSUPPORTED);
        }
        let mut names = vec![self.name()?];
        while self.symbol(b',') {
            if names.len() >= MAX_COLUMNS {
                return Err(RESOURCE_LIMIT);
            }
            names.push(self.name()?);
        }
        Ok(Projection::Columns(names))
    }

    fn select(&mut self) -> Decision<Plan> {
        let projection = self.projection()?;
        if !self.keyword("FROM") {
            return Err(UNSUPPORTED);
        }
        let table = self.table()?;
        let count = matches!(projection, Projection::Count);
        let mut sql = String::from("SELECT ");
        let columns = if count {
            sql.push_str("COUNT(*)");
            vec!["COUNT(*)".to_owned()]
        } else {
            let names = match projection {
                Projection::Columns(names) => names,
                Projection::Star if table.columns.len() <= MAX_COLUMNS => {
                    table.columns.iter().map(String::as_str).collect()
                }
                _ => return Err(RESOURCE_LIMIT),
            };
            let mut columns = Vec::with_capacity(names.len());
            for name in names {
                let (approved, _) = self.column(table, name)?;
                if !columns.is_empty() {
                    sql.push_str(", ");
                }
                quoted(&mut sql, approved);
                columns.push(approved.to_owned());
            }
            columns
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
            if count || !self.keyword("BY") {
                return Err(UNSUPPORTED);
            }
            sql.push_str(" ORDER BY ");
            let mut n = 0;
            loop {
                n += 1;
                if n > MAX_COLUMNS {
                    return Err(RESOURCE_LIMIT);
                }
                let name = self.name()?;
                let (column, _) = self.column(table, name)?;
                quoted(&mut sql, column);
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
        if sql.len() > MAX_BYTES {
            return Err("REQUEST_TOO_LARGE");
        }
        Ok(Plan::Query {
            sql,
            table: table.name.clone(),
            columns,
            params: self.params.len(),
        })
    }

    fn limit(&mut self, sql: &mut String) -> Decision<()> {
        let max = self.policy.limits.rows;
        let (rows, offset) = if self.keyword("LIMIT") {
            let first = self.unsigned()?;
            let (rows, offset) = if self.symbol(b',') {
                (self.unsigned()?, first)
            } else if self.keyword("OFFSET") {
                (first, self.unsigned()?)
            } else {
                (first, 0)
            };
            if rows > max || offset > MAX_OFFSET {
                return Err(RESOURCE_LIMIT);
            }
            (rows, offset)
        } else {
            // An extra row lets the result verifier report overflow rather
            // than silently deliver a truncated result as successful.
            (max.checked_add(1).ok_or(RESOURCE_LIMIT)?, 0)
        };
        sql.push_str(" LIMIT ");
        sql.push_str(&rows.to_string());
        if offset != 0 {
            sql.push_str(" OFFSET ");
            sql.push_str(&offset.to_string());
        }
        Ok(())
    }

    fn unsigned(&mut self) -> Decision<u32> {
        let Token::Number(number) = self.take()? else {
            return Err(UNSUPPORTED);
        };
        number.parse().map_err(|_| RESOURCE_LIMIT)
    }

    // AND / OR retain MySQL's own precedence. Do not recurse along flat chains.
    fn conditions(&mut self, sql: &mut String, table: &MysqlTable, depth: usize) -> Decision<()> {
        loop {
            sql.push('(');
            if self.symbol(b'(') {
                if depth >= MAX_DEPTH {
                    return Err(RESOURCE_LIMIT);
                }
                self.conditions(sql, table, depth + 1)?;
                if !self.symbol(b')') {
                    return Err(UNSUPPORTED);
                }
            } else {
                let name = self.name()?;
                let (approved, kind) = self.column(table, name)?;
                quoted(sql, approved);
                if self.keyword("IS") {
                    let negated = self.keyword("NOT");
                    if !self.keyword("NULL") {
                        return Err(UNSUPPORTED);
                    }
                    sql.push_str(if negated { " IS NOT NULL" } else { " IS NULL" });
                } else {
                    let Token::Comparison(op) = self.take()? else {
                        return Err(UNSUPPORTED);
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

    fn value(&mut self, sql: &mut String, kind: ColumnKind) -> Decision<()> {
        if self.prepared && self.symbol(b'?') {
            if kind == ColumnKind::Other {
                return Err(UNSUPPORTED);
            }
            if self.params.len() >= MAX_PARAMS {
                return Err(RESOURCE_LIMIT);
            }
            self.params.push(kind);
            sql.push('?');
            return Ok(());
        }
        let negative = self.symbol(b'-');
        match self.take()? {
            Token::Text(text) if !negative && kind == ColumnKind::Text => {
                let decoded = text.replace("''", "'");
                if sql.len() + 12 + decoded.len() * 2 > MAX_BYTES {
                    return Err("REQUEST_TOO_LARGE");
                }
                sql.push_str("_utf8mb4 X'");
                const HEX: &[u8] = b"0123456789ABCDEF";
                for byte in decoded.bytes() {
                    sql.push(HEX[usize::from(byte >> 4)] as char);
                    sql.push(HEX[usize::from(byte & 15)] as char);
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
                    return Err(UNSUPPORTED);
                }
                sql.push_str(&canonical);
            }
            _ => return Err(UNSUPPORTED),
        }
        Ok(())
    }
}

// The domain rejects invalid identifiers, including any embedded backtick.
// The compiler always quotes names from the validated policy, never the input.
fn quoted(sql: &mut String, name: &str) {
    sql.push('`');
    sql.push_str(name);
    sql.push('`');
}

#[cfg(test)]
mod tests;
