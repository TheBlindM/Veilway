//! Policy schemas, permission templates, controlled shell grammar, and denial models
//! for experimental L7 operation guards (`ADR-0034`).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use veilway_domain::{Application, DomainError};

pub const REDIS_COMMANDS: &[&str] = &[
    "GET", "MGET", "TYPE", "EXISTS", "HGET", "HMGET", "HGETALL", "HEXISTS", "HLEN", "TTL", "PTTL",
    "STRLEN", "LLEN", "SCARD", "ZCARD",
];

pub const SHELL_GROUPS: [&str; 6] = ["identity", "system", "storage", "status", "logs", "restart"];

/// Unified human identity `(issuer, subject)` across `local` (`"veilway:local"`, `<user_uuid>`)
/// and `oidc` (`<oidc_issuer>`, `<oidc_sub>`) control-plane modes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ApprovalPrincipal {
    pub issuer: String,
    pub subject: String,
}

impl ApprovalPrincipal {
    pub fn local(user_id: veilway_domain::UserId) -> Self {
        Self {
            issuer: "veilway:local".into(),
            subject: user_id.to_string(),
        }
    }

    pub fn new(issuer: impl Into<String>, subject: impl Into<String>) -> Self {
        Self {
            issuer: issuer.into(),
            subject: subject.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryLimits {
    pub rows: u32,
    pub response_bytes: u32,
    pub timeout_ms: u32,
}

impl Default for QueryLimits {
    fn default() -> Self {
        Self {
            rows: 100,
            response_bytes: 65_536,
            timeout_ms: 5_000,
        }
    }
}

impl QueryLimits {
    pub fn validate(&self) -> Result<(), DomainError> {
        if !(1..=1_000).contains(&self.rows)
            || !(1_024..=8_388_608).contains(&self.response_bytes)
            || !(1_000..=10_000).contains(&self.timeout_ms)
        {
            return Err(DomainError::validation(
                "Query limits must specify 1..=1000 rows, 1024..=8388608 bytes, and 1000..=10000 ms timeout",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqlTableRule {
    pub name: String,
    pub columns: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqlGuardPolicy {
    pub database: String,
    pub tables: Vec<SqlTableRule>,
    #[serde(default)]
    pub allow_catalog: bool,
    #[serde(default)]
    pub limits: QueryLimits,
}

pub fn valid_sql_identifier(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && !name.as_bytes()[0].is_ascii_digit()
        && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

impl SqlGuardPolicy {
    pub fn validate(&self, postgres: bool) -> Result<(), DomainError> {
        let valid_name = |name: &str| {
            valid_sql_identifier(name)
                && (!postgres
                    || (name.len() <= 63 && !name.to_ascii_lowercase().starts_with("pg_")))
        };
        let lower_db = self.database.to_ascii_lowercase();
        let reserved = if postgres {
            matches!(
                lower_db.as_str(),
                "postgres" | "template0" | "template1" | "information_schema"
            )
        } else {
            matches!(
                lower_db.as_str(),
                "mysql" | "information_schema" | "performance_schema" | "sys"
            )
        };
        if !valid_name(&self.database) || reserved {
            return Err(DomainError::validation(
                "Select a valid non-system business database",
            ));
        }
        self.limits.validate()?;
        if self.tables.is_empty()
            || self.tables.len() > 128
            || self.tables.iter().map(|t| t.columns.len()).sum::<usize>() > 2048
        {
            return Err(DomainError::validation(
                "SQL guard policy requires 1..=128 tables and at most 2048 total columns",
            ));
        }
        let mut seen_tables = BTreeSet::new();
        for table in &self.tables {
            if !valid_name(&table.name)
                || !seen_tables.insert(table.name.to_ascii_lowercase())
                || table.columns.is_empty()
            {
                return Err(DomainError::validation(
                    "Select distinct tables with at least one explicit column",
                ));
            }
            let mut seen_cols = BTreeSet::new();
            for col in &table.columns {
                if !valid_name(col) || !seen_cols.insert(col.to_ascii_lowercase()) {
                    return Err(DomainError::validation(
                        "Select distinct valid SQL column names",
                    ));
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedisGuardPolicy {
    #[serde(default)]
    pub database: u32,
    pub key_prefixes: Vec<String>,
    pub commands: Vec<String>,
    #[serde(default)]
    pub limits: QueryLimits,
}

fn unique_valid(items: &[String], max: usize, valid: impl Fn(&str) -> bool) -> bool {
    let mut seen = BTreeSet::new();
    items.len() <= max && items.iter().all(|item| valid(item) && seen.insert(item))
}

pub fn redis_command_group(cmd: &str) -> Option<&'static str> {
    match cmd.to_ascii_uppercase().as_str() {
        "GET" | "STRLEN" => Some("get"),
        "MGET" => Some("multi"),
        "HGET" | "HMGET" | "HGETALL" | "HEXISTS" | "HLEN" => Some("hash"),
        "TYPE" | "EXISTS" | "TTL" | "PTTL" | "LLEN" | "SCARD" | "ZCARD" => Some("metadata"),
        _ => None,
    }
}

impl RedisGuardPolicy {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.limits.validate()?;
        if self.database > 65535
            || self.commands.is_empty()
            || self.key_prefixes.is_empty()
            || !unique_valid(&self.commands, REDIS_COMMANDS.len(), |c| {
                REDIS_COMMANDS.contains(&c.to_ascii_uppercase().as_str())
            })
            || !unique_valid(&self.key_prefixes, 64, |s| {
                (1..=128).contains(&s.len())
                    && s.trim() == s
                    && !s.contains(['*', '?', '[', ']', '\\'])
                    && !s.chars().any(char::is_control)
            })
        {
            return Err(DomainError::validation(
                "Select a valid Redis database, read commands, and literal key prefixes",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRouteRule {
    pub method: String,
    pub path: String,
    #[serde(default, alias = "query")]
    pub query_fields: Vec<String>,
    #[serde(default, alias = "body_fields")]
    pub request_fields: Vec<String>,
    #[serde(default)]
    pub response_fields: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpGuardPolicy {
    pub routes: Vec<HttpRouteRule>,
}

pub fn valid_api_field(key: &str) -> bool {
    (1..=64).contains(&key.len())
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        && !matches!(
            key.to_ascii_lowercase().as_str(),
            "_method"
                | "x-http-method-override"
                | "x-method-override"
                | "__proto__"
                | "prototype"
                | "constructor"
        )
}

fn valid_route_template(path: &str) -> bool {
    if !path.starts_with('/') || path.len() > 512 || path.contains("//") {
        return false;
    }
    if path == "/" {
        return true;
    }
    for seg in path.trim_start_matches('/').split('/') {
        if seg.is_empty() || matches!(seg, "." | "..") {
            return false;
        }
        if let Some(param) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            if !valid_api_field(param) {
                return false;
            }
        } else if let Some(param) = seg.strip_prefix(':') {
            if !valid_api_field(param) {
                return false;
            }
        } else if !seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return false;
        }
    }
    true
}

pub fn route_template_matches(template: &str, actual_path: &str) -> bool {
    if !actual_path.starts_with('/') || actual_path.contains("//") {
        return false;
    }
    if template == "/" {
        return actual_path == "/";
    }
    let t_segs: Vec<&str> = template.trim_start_matches('/').split('/').collect();
    let a_segs: Vec<&str> = actual_path.trim_start_matches('/').split('/').collect();
    if t_segs.len() != a_segs.len() {
        return false;
    }
    for (t, a) in t_segs.iter().zip(a_segs.iter()) {
        if a.is_empty() || matches!(*a, "." | "..") {
            return false;
        }
        let is_param = (t.starts_with('{') && t.ends_with('}')) || t.starts_with(':');
        if is_param {
            if !a
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            {
                return false;
            }
        } else if t != a {
            return false;
        }
    }
    true
}

pub fn http_method_group(method: &str) -> Option<&'static str> {
    match method.to_ascii_uppercase().as_str() {
        "GET" | "HEAD" => Some("read"),
        "POST" => Some("post"),
        "PUT" | "PATCH" => Some("update"),
        "DELETE" => Some("delete"),
        _ => None,
    }
}

impl HttpGuardPolicy {
    pub fn validate(&self) -> Result<(), DomainError> {
        if !(1..=64).contains(&self.routes.len()) {
            return Err(DomainError::validation(
                "HTTP guard policy requires 1..=64 route rules",
            ));
        }
        let mut seen = BTreeSet::new();
        for r in &self.routes {
            let method = r.method.to_ascii_uppercase();
            if http_method_group(&method).is_none()
                || !seen.insert((method.clone(), r.path.clone()))
                || !valid_route_template(&r.path)
                || !unique_valid(&r.query_fields, 32, valid_api_field)
                || !unique_valid(&r.request_fields, 32, valid_api_field)
                || !unique_valid(&r.response_fields, 64, valid_api_field)
                || (!r.request_fields.is_empty()
                    && !matches!(method.as_str(), "POST" | "PUT" | "PATCH"))
            {
                return Err(DomainError::validation(
                    "Select distinct HTTP routes and valid query/JSON field names",
                ));
            }
        }
        Ok(())
    }
}

fn default_shell_template() -> String {
    "diagnostic".into()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlledShellPolicy {
    #[serde(default = "default_shell_template")]
    pub template: String,
    #[serde(default)]
    pub services: Vec<String>,
    #[serde(default)]
    pub allow_patterns: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
    #[serde(default)]
    pub approve: Vec<String>,
    #[serde(default)]
    pub ai: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlledAction {
    pub command: String,
    pub group: &'static str,
    pub approval: bool,
}

fn valid_service_unit(s: &str) -> bool {
    s.len() <= 100
        && s.ends_with(".service")
        && s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
        && !s.contains("..")
}

fn valid_fixed_command(s: &str) -> bool {
    (1..=256).contains(&s.len())
        && s.trim() == s
        && !s.contains("  ")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" /.:_,@+=-".contains(&b))
        && !s.contains([';', '|', '&', '$', '`', '>', '<', '\n', '\r', '\0'])
}

impl ControlledShellPolicy {
    pub fn validate(&self) -> Result<(), DomainError> {
        let mut groups = BTreeSet::new();
        let mut services = BTreeSet::new();
        if !matches!(
            self.template.as_str(),
            "diagnostic" | "operations" | "custom"
        ) || self.services.len() > 64
            || self
                .services
                .iter()
                .any(|s| !services.insert(s) || !valid_service_unit(s))
            || !unique_valid(&self.allow_patterns, 64, valid_fixed_command)
            || self
                .deny
                .iter()
                .chain(&self.approve)
                .any(|s| !SHELL_GROUPS.contains(&s.as_str()) || !groups.insert(s))
        {
            return Err(DomainError::validation(
                "Invalid controlled shell groups, command patterns, or service units",
            ));
        }
        Ok(())
    }

    fn has_unit(&self, unit: &str) -> bool {
        valid_service_unit(unit) && self.services.iter().any(|s| s == unit)
    }

    pub fn parse(&self, input: &[u8]) -> Option<ControlledAction> {
        if input.is_empty()
            || input.len() > 512
            || !input.iter().all(|b| b.is_ascii_graphic() || *b == b' ')
        {
            return None;
        }
        let words: Vec<_> = std::str::from_utf8(input)
            .ok()?
            .split_ascii_whitespace()
            .collect();
        if words.is_empty() {
            return None;
        }
        let normalized = words.join(" ");
        let (group, command) = match words.as_slice() {
            ["id" | "whoami" | "groups"] | ["id", "-u" | "-g" | "-un" | "-gn"] => {
                ("identity", normalized)
            }
            ["uptime" | "uname" | "hostname" | "date" | "nproc"]
            | ["uname", "-a" | "-s" | "-r" | "-m"]
            | ["date", "-u"]
            | ["free"]
            | ["free", "-h" | "-m"] => ("system", normalized),
            ["df" | "lsblk"] | ["df", "-h" | "-i" | "-Th"] => ("storage", normalized),
            [
                "systemctl",
                verb @ ("status" | "is-active" | "restart"),
                unit,
            ] if self.has_unit(unit) => {
                let group = if *verb == "restart" {
                    "restart"
                } else {
                    "status"
                };
                let cmd = if *verb == "status" {
                    format!("systemctl --no-pager --no-ask-password --lines=0 status {unit}")
                } else {
                    format!("systemctl --no-pager --no-ask-password {verb} {unit}")
                };
                (group, cmd)
            }
            ["journalctl", "-u", unit, "-n", count]
                if self.has_unit(unit) && count.bytes().all(|b| b.is_ascii_digit()) =>
            {
                let n = count
                    .parse::<u16>()
                    .ok()
                    .filter(|n| (1..=500).contains(n))?;
                ("logs", format!("journalctl --no-pager -u {unit} -n {n}"))
            }
            _ => {
                if let Some(matched) = self.allow_patterns.iter().find(|p| **p == normalized) {
                    ("system", matched.clone())
                } else {
                    return None;
                }
            }
        };
        if self.deny.iter().any(|g| g == group)
            || (group == "restart" && self.template == "diagnostic")
        {
            return None;
        }
        Some(ControlledAction {
            group,
            command,
            approval: group == "restart" || self.approve.iter().any(|g| g == group),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshGuardPolicy {
    #[serde(alias = "exec")]
    pub mode: String,
    #[serde(default)]
    pub commands: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controlled: Option<ControlledShellPolicy>,
}

impl SshGuardPolicy {
    pub fn validate(&self) -> Result<(), DomainError> {
        match self.mode.as_str() {
            "fixed" => {
                if self.commands.is_empty()
                    || !unique_valid(&self.commands, 64, valid_fixed_command)
                {
                    return Err(DomainError::validation(
                        "Fixed SSH guard requires 1..=64 safe literal commands",
                    ));
                }
                Ok(())
            }
            "controlled" => {
                let Some(ctrl) = &self.controlled else {
                    return Err(DomainError::validation(
                        "Controlled SSH guard requires controlled shell settings",
                    ));
                };
                ctrl.validate()
            }
            _ => Err(DomainError::validation(
                "SSH guard mode must be 'fixed' or 'controlled'",
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GuardPolicy {
    #[serde(alias = "mysql", alias = "sql")]
    MysqlQueryOnly(SqlGuardPolicy),
    #[serde(alias = "postgres")]
    PostgresQueryOnly(SqlGuardPolicy),
    #[serde(alias = "redis")]
    RedisQueryOnly(RedisGuardPolicy),
    #[serde(alias = "http")]
    HttpRoutes(HttpGuardPolicy),
    #[serde(alias = "ssh")]
    SshRestricted(SshGuardPolicy),
}

impl GuardPolicy {
    pub fn family(&self) -> &'static str {
        match self {
            Self::MysqlQueryOnly(_) | Self::PostgresQueryOnly(_) => "sql",
            Self::RedisQueryOnly(_) => "redis",
            Self::HttpRoutes(_) => "http",
            Self::SshRestricted(s) if s.mode == "controlled" => "shell",
            Self::SshRestricted(_) => "fixed",
        }
    }

    pub fn validate_for_type(&self, type_id: &str, app_config: &Value) -> Result<(), DomainError> {
        match (type_id, self) {
            ("mysql-tunnel", Self::MysqlQueryOnly(p)) => {
                p.validate(false)?;
                if let Some(db) = app_config.get("database").and_then(Value::as_str)
                    && !db.trim().is_empty()
                    && db != p.database
                {
                    return Err(DomainError::validation(
                        "MySQL guard database must match the application's configured database",
                    ));
                }
                Ok(())
            }
            ("postgres-tunnel", Self::PostgresQueryOnly(p)) => {
                p.validate(true)?;
                if let Some(db) = app_config.get("database").and_then(Value::as_str)
                    && !db.trim().is_empty()
                    && db != p.database
                {
                    return Err(DomainError::validation(
                        "PostgreSQL guard database must match the application's configured database",
                    ));
                }
                Ok(())
            }
            ("redis-tunnel", Self::RedisQueryOnly(p)) => p.validate(),
            ("http-tunnel", Self::HttpRoutes(p)) => p.validate(),
            ("ssh-tunnel", Self::SshRestricted(p)) => p.validate(),
            _ => Err(DomainError::validation(
                "Experimental guard policy kind does not match the application protocol type",
            )),
        }
    }
}

pub fn groups_for_family(family: &str) -> &'static [&'static str] {
    match family {
        "sql" => &["select", "catalog", "prepared"],
        "redis" => &["get", "multi", "hash", "metadata"],
        "http" => &["read", "post", "update", "delete"],
        "shell" => &SHELL_GROUPS,
        "fixed" => &["exec"],
        _ => &[],
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionRules {
    #[serde(default)]
    pub deny: Vec<String>,
    #[serde(default)]
    pub approve: Vec<String>,
    #[serde(default)]
    pub ai: bool,
}

impl PermissionRules {
    pub fn validate(&self, family: &str) -> Result<(), DomainError> {
        let valid = groups_for_family(family);
        if valid.is_empty() {
            return Err(DomainError::validation(
                "Unknown permission template family",
            ));
        }
        let mut seen = BTreeSet::new();
        for g in self.deny.iter().chain(&self.approve) {
            if !valid.contains(&g.as_str()) || !seen.insert(g.as_str()) {
                return Err(DomainError::validation(
                    "Invalid or conflicting permission rule groups",
                ));
            }
        }
        Ok(())
    }

    pub fn denies(&self, group: &str) -> bool {
        self.deny.iter().any(|s| s == group)
    }

    pub fn reviews(&self, group: &str) -> bool {
        self.approve.iter().any(|s| s == group)
    }

    /// Monotonically tighten `self` with `extra`: denies dominate approvals, and `ai` accumulates.
    pub fn tighten(mut self, extra: &Self) -> Self {
        self.ai |= extra.ai;
        for g in &extra.deny {
            if !self.denies(g) {
                self.deny.push(g.clone());
            }
        }
        self.approve.retain(|g| !self.deny.contains(g));
        for g in &extra.approve {
            if !self.denies(g) && !self.reviews(g) {
                self.approve.push(g.clone());
            }
        }
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateBinding {
    pub template_id: String,
    pub version: u32,
    #[serde(default)]
    pub follow_latest: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionTemplate {
    pub id: String,
    pub family: String,
    pub name: String,
    pub version: u32,
    pub builtin: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    pub rules: PermissionRules,
}

pub fn builtin_templates() -> Vec<PermissionTemplate> {
    let mut items = Vec::new();
    let mut add =
        |family: &str, id: &str, name: &str, deny: &[&str], approve: &[&str], ai: bool| {
            items.push(PermissionTemplate {
                id: id.into(),
                family: family.into(),
                name: name.into(),
                version: 1,
                builtin: true,
                created_at: None,
                rules: PermissionRules {
                    deny: deny.iter().map(|s| (*s).to_owned()).collect(),
                    approve: approve.iter().map(|s| (*s).to_owned()).collect(),
                    ai,
                },
            });
        };
    add("sql", "sql-read", "Database read only", &[], &[], false);
    add(
        "sql",
        "sql-limited",
        "Direct queries only",
        &["catalog", "prepared"],
        &[],
        false,
    );
    add(
        "sql",
        "sql-review",
        "Review every query",
        &[],
        &["select", "catalog"],
        false,
    );
    add(
        "redis",
        "redis-read",
        "Read within key prefixes",
        &[],
        &[],
        false,
    );
    add(
        "redis",
        "redis-single",
        "Single key lookups",
        &["multi", "hash"],
        &[],
        false,
    );
    add(
        "http",
        "http-read",
        "Read routes only",
        &["post", "update", "delete"],
        &[],
        false,
    );
    add("http", "http-routes", "Approved routes", &[], &[], false);
    add(
        "http",
        "http-review",
        "Review write requests",
        &[],
        &["post", "update", "delete"],
        false,
    );
    add(
        "shell",
        "shell-diagnostic",
        "Read-only diagnostics",
        &["restart"],
        &[],
        false,
    );
    add(
        "shell",
        "shell-operations",
        "Review service restarts",
        &[],
        &["restart"],
        false,
    );
    add(
        "shell",
        "shell-strict",
        "Review every command",
        &[],
        &SHELL_GROUPS,
        false,
    );
    add("fixed", "ssh-fixed", "Fixed commands", &[], &[], false);
    items
}

/// Sensitive denied resource identifier encrypted under the main `Keyring` in `experimental_approval.db`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DeniedObject {
    Database {
        name: String,
    },
    Table {
        name: String,
    },
    Column {
        table: String,
        name: String,
    },
    Catalog,
    RedisKey {
        command: String,
        key_prefix_miss: String,
    },
    HttpRoute {
        method: String,
        path: String,
    },
    HttpField {
        location: String,
        field: String,
    },
    SshCommand {
        command: String,
    },
}

/// Per-application experimental guard configuration stored at `Application.config["experimental_approval"]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExperimentalApprovalConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<GuardPolicy>,
    #[serde(default)]
    pub rules: PermissionRules,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_binding: Option<TemplateBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<ApprovalPrincipal>,
}

/// Zero-allocation fast-path check on `Application.config`.
/// Returns `false` for all standard applications so they stay 100% on the transparent relay path.
#[inline]
pub fn is_guarded_application(app: &Application) -> bool {
    app.config
        .get("experimental_approval")
        .and_then(|v| v.get("enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

pub fn parse_application_guard(
    type_id: &str,
    app_config: &Value,
) -> Result<Option<ExperimentalApprovalConfig>, DomainError> {
    let Some(raw) = app_config.get("experimental_approval") else {
        return Ok(None);
    };
    if raw.is_null() {
        return Ok(None);
    }
    let parsed: ExperimentalApprovalConfig = serde_json::from_value(raw.clone()).map_err(|_| {
        DomainError::validation("Invalid experimental_approval configuration structure")
    })?;
    if !parsed.enabled {
        // Allow owners to uncheck `enabled` at any time without losing draft fields or lock-in.
        return Ok(Some(parsed));
    }
    let Some(policy) = &parsed.policy else {
        return Err(DomainError::validation(
            "Enabling experimental operation guard requires a protocol guard policy",
        ));
    };
    policy.validate_for_type(type_id, app_config)?;
    let family = policy.family();
    parsed.rules.validate(family)?;
    if let Some(binding) = &parsed.template_binding
        && (binding.template_id.trim().is_empty()
            || binding.template_id.len() > 128
            || binding.version == 0)
    {
        return Err(DomainError::validation(
            "Invalid permission template binding",
        ));
    }
    Ok(Some(parsed))
}
