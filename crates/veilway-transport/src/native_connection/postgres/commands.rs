//! Local extended-protocol state. Client statement/portal names, format
//! codes, explicit type OIDs and Parse/Bind bytes are never sent upstream.
mod activity;

use super::{
    catalog::Catalog,
    wire::{self, Check, Columns, INVALID, Reader, frame, local_row},
};
use activity::Template;
pub(super) use activity::request_sql;
use std::collections::BTreeMap;
use veilway_domain::{MysqlReadPolicy, SessionActivityPayload};
use veilway_policy::{
    mysql_read::statement_kind,
    pg_read::{self, Plan, Query},
};

pub(super) enum Action {
    Reply(Vec<u8>),
    Local(Columns, Vec<Vec<u8>>),
    Read {
        table: String,
        columns: Columns,
        request: Vec<u8>,
    },
}

struct Prepared {
    query: Query,
    template: Option<Template>,
}

struct Bound {
    action: Action,
    // A statement can be closed and its name reused before Execute.
    template: Option<Template>,
}

pub(super) struct Commands {
    pub policy: MysqlReadPolicy,
    pub catalog: Catalog,
    prepared: BTreeMap<String, Prepared>,
    bound: Option<Bound>,
    extended: bool,
    pub failed: bool,
}

fn query(query: &Query, bindings: &[&str]) -> Check<Action> {
    let request = wire::read_request(query, bindings)?;
    Ok(Action::Read {
        table: query.table.clone(),
        columns: query.columns.clone(),
        request,
    })
}

fn formats(reader: &mut Reader<'_>, expected: usize) -> Check<()> {
    let n = reader.short()? as usize;
    if !(n == 0 || n == 1 || n == expected) || reader.bytes(n * 2)?.iter().any(|&code| code != 0) {
        return Err(INVALID);
    }
    Ok(())
}

pub(super) fn operation(tag: u8, data: &[u8]) -> (&'static str, Option<&'static str>) {
    let mut reader = Reader(data);
    let kind = |sql: &str| {
        statement_kind(sql.as_bytes()).or_else(|| {
            let first = sql.split_ascii_whitespace().next()?;
            [
                "COPY", "MERGE", "DO", "LOCK", "RESET", "DISCARD", "LISTEN", "NOTIFY",
            ]
            .into_iter()
            .find(|label| first.eq_ignore_ascii_case(label))
        })
    };
    match tag {
        b'Q' => ("query", reader.string().ok().and_then(kind)),
        b'P' => (
            "prepare",
            reader
                .string()
                .and_then(|_| reader.string())
                .ok()
                .and_then(kind),
        ),
        b'B' => ("bind", None),
        b'D' => ("describe", None),
        b'E' => ("execute", Some("SELECT")),
        b'C' => ("close", None),
        b'X' => ("quit", None),
        b'S' | b'H' => ("protocol", None),
        _ => ("unsupported", None),
    }
}

impl Commands {
    pub fn new(policy: MysqlReadPolicy, catalog: Catalog) -> Self {
        Self {
            policy,
            catalog,
            prepared: BTreeMap::new(),
            bound: None,
            extended: false,
            failed: false,
        }
    }

    fn compile(&self, sql: &str, extended: bool, trace: &veilway_policy::SqlTrace) -> Check<Plan> {
        pg_read::plan_traced(
            sql.as_bytes(),
            &self.policy,
            extended,
            |table, name| self.catalog.oid(table, name),
            trace,
        )
    }

    fn simple(
        &mut self,
        mut reader: Reader<'_>,
        trace: &veilway_policy::SqlTrace,
    ) -> Check<Action> {
        if self.extended {
            return Err(INVALID);
        }
        let sql = reader.string()?;
        reader.done()?;
        self.prepared.remove("");
        let (name, oid, values) = match self.compile(sql, false, trace)? {
            Plan::Read(read) => return query(&read, &[]),
            Plan::Probe => ("?column?", 23, vec![local_row(&["1"])]),
            Plan::Database => (
                "current_database",
                25,
                vec![local_row(&[&self.policy.database])],
            ),
            Plan::Tables => (
                "table_name",
                25,
                self.policy
                    .tables
                    .iter()
                    .map(|t| local_row(&[&t.name]))
                    .collect(),
            ),
            Plan::Describe(name) => {
                let table = self
                    .policy
                    .tables
                    .iter()
                    .find(|t| t.name == name)
                    .ok_or(INVALID)?;
                (
                    "column_name",
                    25,
                    table.columns.iter().map(|c| local_row(&[c])).collect(),
                )
            }
        };
        Ok(Action::Local(vec![(name.to_owned(), oid)], values))
    }

    #[cfg(test)]
    pub fn action(
        &mut self,
        tag: u8,
        data: &[u8],
        limit: Option<usize>,
    ) -> (Check<Action>, Option<SessionActivityPayload>) {
        self.action_traced(tag, data, limit, &Default::default())
    }
    pub fn action_traced(
        &mut self,
        tag: u8,
        data: &[u8],
        limit: Option<usize>,
        trace: &veilway_policy::SqlTrace,
    ) -> (Check<Action>, Option<SessionActivityPayload>) {
        // Capture before Execute consumes the bound portal, even on rejection.
        let activity = limit.and_then(|limit| self.activity(tag, data, limit));
        let action = self.plan(tag, data, activity.as_ref(), trace);
        (action, activity)
    }

    fn plan(
        &mut self,
        tag: u8,
        data: &[u8],
        activity: Option<&SessionActivityPayload>,
        trace: &veilway_policy::SqlTrace,
    ) -> Check<Action> {
        let mut reader = Reader(data);
        let mut reply = vec![];
        if tag == b'Q' {
            return self.simple(reader, trace);
        }
        match tag {
            b'P' => {
                let name = reader.string()?;
                if name.len() > 63 || (!name.is_empty() && self.prepared.contains_key(name)) {
                    return Err(INVALID);
                }
                if name.is_empty() {
                    self.prepared.remove("");
                }
                if self.prepared.len() >= 8 {
                    return Err("QUERY_LIMIT");
                }
                let sql = reader.string()?;
                let Plan::Read(plan) = self.compile(sql, true, trace)? else {
                    return Err("QUERY_UNSUPPORTED");
                };
                let count = reader.short()? as usize;
                if count > plan.params.len() {
                    return Err(INVALID);
                }
                for oid in plan.params.iter().take(count) {
                    let specified = reader.long()?;
                    if specified != 0 && specified != *oid {
                        return Err(INVALID);
                    }
                }
                reader.done()?;
                self.prepared.insert(
                    name.to_owned(),
                    Prepared {
                        query: plan,
                        template: activity.and_then(Template::from_parse),
                    },
                );
                frame(&mut reply, b'1', &[]);
            }
            b'B' => {
                if !reader.string()?.is_empty() || self.bound.is_some() {
                    return Err(INVALID);
                }
                let prepared = self.prepared.get(reader.string()?).ok_or(INVALID)?;
                let plan = &prepared.query;
                formats(&mut reader, plan.params.len())?;
                if reader.short()? as usize != plan.params.len() {
                    return Err(INVALID);
                }
                let mut bindings = Vec::new();
                for _ in &plan.params {
                    let len = reader.long()? as usize;
                    let bytes = reader.bytes(len)?;
                    bindings.push(std::str::from_utf8(bytes).map_err(|_| INVALID)?);
                }
                formats(&mut reader, plan.columns.len())?;
                reader.done()?;
                self.bound = Some(Bound {
                    action: query(plan, &bindings)?,
                    template: prepared.template.clone(),
                });
                frame(&mut reply, b'2', &[]);
            }
            b'D' => {
                let kind = reader.byte()?;
                let name = reader.string()?;
                reader.done()?;
                let columns = match kind {
                    b'P' if name.is_empty() => {
                        let Some(Bound {
                            action: Action::Read { columns, .. },
                            ..
                        }) = &self.bound
                        else {
                            return Err(INVALID);
                        };
                        columns
                    }
                    b'S' => {
                        let plan = &self.prepared.get(name).ok_or(INVALID)?.query;
                        let mut params = (plan.params.len() as u16).to_be_bytes().to_vec();
                        for oid in &plan.params {
                            params.extend_from_slice(&oid.to_be_bytes());
                        }
                        frame(&mut reply, b't', &params);
                        &plan.columns
                    }
                    _ => return Err(INVALID),
                };
                frame(&mut reply, b'T', &wire::describe(columns));
            }
            b'E' if data == [0; 5] => {
                return self.bound.take().map(|bound| bound.action).ok_or(INVALID);
            }
            b'C' => {
                let kind = reader.byte()?;
                let name = reader.string()?;
                reader.done()?;
                match kind {
                    b'P' if name.is_empty() => {
                        self.bound = None;
                    }
                    b'S' => {
                        self.prepared.remove(name);
                    }
                    _ => return Err(INVALID),
                }
                frame(&mut reply, b'3', &[]);
            }
            b'H' | b'X' if data.is_empty() => return Ok(Action::Reply(reply)),
            b'S' if data.is_empty() => {
                self.failed = false;
                self.extended = false;
                self.bound = None;
                frame(&mut reply, b'Z', b"I");
                return Ok(Action::Reply(reply));
            }
            _ => return Err(INVALID),
        }
        self.extended = true;
        Ok(Action::Reply(reply))
    }
}
