//! Explicit capabilities attached to one application revision. The full policy
//! stays on the gateway. Only validated, protocol-specific hints reach Agents.
use crate::{
    Application, DomainError, MysqlLimits, MysqlReadPolicy,
    mysql_access::{PG_QUERY_ONLY, QUERY_ONLY},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;

pub const REDIS_COMMANDS: &[&str] = &[
    "GET", "MGET", "TYPE", "EXISTS", "HGET", "HMGET", "HGETALL", "HEXISTS", "HLEN", "TTL", "PTTL",
    "STRLEN", "LLEN", "SCARD", "ZCARD",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisReadPolicy {
    pub kind: String,
    pub database: u32,
    pub key_prefixes: Vec<String>,
    pub commands: Vec<String>,
    pub limits: MysqlLimits,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpRoutePolicy {
    pub kind: String,
    pub routes: Vec<HttpRoute>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpRoute {
    pub method: String,
    pub path: String,
    pub query: Vec<String>,
    pub body_fields: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshAccessPolicy {
    pub kind: String,
    pub exec: String,
    pub commands: Vec<String>,
    pub allow_shell: bool,
    pub allow_pty: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controlled: Option<crate::controlled_shell::ShellPolicy>,
}

#[derive(Clone, Debug)]
pub enum AccessPolicy {
    Sql(MysqlReadPolicy),
    Redis(RedisReadPolicy),
    Http(HttpRoutePolicy),
    Ssh(SshAccessPolicy),
}

fn unique(items: &[String], max: usize, valid: impl Fn(&str) -> bool) -> bool {
    let mut seen = BTreeSet::new();
    items.len() <= max && items.iter().all(|item| valid(item) && seen.insert(item))
}

impl RedisReadPolicy {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.kind != "redis_query_only"
            || self.database > 65535
            || self.commands.is_empty()
            || self.key_prefixes.is_empty()
            || !unique(&self.commands, REDIS_COMMANDS.len(), |c| {
                REDIS_COMMANDS.contains(&c)
            })
            || !unique(&self.key_prefixes, 64, |s| {
                (1..=128).contains(&s.len())
                    && s.trim() == s
                    && !s.contains(['*', '?', '[', ']', '\\'])
                    && !s.chars().any(char::is_control)
            })
            || !(1..=1000).contains(&self.limits.rows)
            || !(1024..=8388608).contains(&self.limits.response_bytes)
            || !(1000..=10000).contains(&self.limits.timeout_ms)
        {
            return Err(DomainError::validation(
                "Select a Redis database, read commands, literal key prefixes and valid limits",
            ));
        }
        Ok(())
    }
}

fn api_field(key: &str) -> bool {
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

impl HttpRoutePolicy {
    pub fn validate(&self) -> Result<(), DomainError> {
        let mut routes = BTreeSet::new();
        if self.kind != "http_routes"
            || !(1..=64).contains(&self.routes.len())
            || self.routes.iter().any(|r| {
                !matches!(
                    r.method.as_str(),
                    "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE"
                ) || !routes.insert((&r.method, &r.path))
                    || !r.path.starts_with('/')
                    || r.path.len() > 512
                    || r.path.contains("//")
                    || r.path.split('/').any(|p| matches!(p, "." | ".."))
                    || !r.path.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.')
                    })
                    || !unique(&r.query, 32, api_field)
                    || !unique(&r.body_fields, 32, api_field)
                    || (!r.body_fields.is_empty()
                        && !matches!(r.method.as_str(), "POST" | "PUT" | "PATCH"))
            })
        {
            return Err(DomainError::validation(
                "Select distinct HTTP routes and valid query and JSON field names",
            ));
        }
        Ok(())
    }
}

impl SshAccessPolicy {
    pub fn validate(&self, config: &Value) -> Result<(), DomainError> {
        let fixed = self.exec == "fixed";
        let managed = self.exec == "controlled";
        if let Some(p) = &self.controlled {
            p.validate()?;
        }
        let extras = [
            "allow_tcp_forwarding",
            "allow_remote_tcp_forwarding",
            "allow_streamlocal_forwarding",
            "allow_agent_forwarding",
            "allow_x11_forwarding",
            "allow_sftp",
        ]
        .iter()
        .any(|k| config[*k] == true);
        let jump = config["profile"] == "jumpserver";
        if self.kind != "ssh_restricted"
            || !matches!(
                self.exec.as_str(),
                "fixed" | "disabled" | "any" | "controlled"
            )
            || managed != self.controlled.is_some()
            || (managed && (!self.allow_shell || !self.allow_pty || extras))
            || (jump && ((!fixed && !managed) || config["jumpserver"]["mode"] == "menu"))
            || (fixed && (self.allow_shell || self.allow_pty || extras || self.commands.is_empty()))
            || (!fixed && !self.commands.is_empty())
            || (self.exec == "disabled" && !self.allow_shell && self.allow_pty)
            || !unique(&self.commands, 64, |s| {
                (1..=256).contains(&s.len())
                    && s.trim() == s
                    && !s.contains("  ")
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b" /.:_,@+-".contains(&b))
            })
        {
            return Err(DomainError::validation(
                "Invalid SSH channels or fixed command policy",
            ));
        }
        Ok(())
    }
}

impl AccessPolicy {
    pub fn kind(&self) -> &str {
        match self {
            Self::Sql(p) => &p.kind,
            Self::Redis(p) => &p.kind,
            Self::Http(p) => &p.kind,
            Self::Ssh(p) => &p.kind,
        }
    }
    pub fn empty(&self) -> bool {
        matches!(self,Self::Sql(p) if p.tables.is_empty())
    }
    pub fn summary(&self, revision: u64) -> Value {
        let mut summary = match self {
            Self::Sql(p) => {
                let mut s = p.summary(revision);
                if p.kind == PG_QUERY_ONLY {
                    s["schema"] = json!("public")
                }
                s
            }
            Self::Redis(p) => json!(p),
            Self::Http(p) => json!(p),
            Self::Ssh(p) => json!(p),
        };
        summary["policy_revision"] = json!(revision);
        summary["enforced_by"] = json!("gateway");
        summary
    }
    pub fn schema(type_id: &str) -> Value {
        let list = |max: u32, size: u32| json!({"type":"array","maxItems":max,"items":{"type":"string","minLength":1,"maxLength":size}});
        let (kind, mut properties) = match type_id {
            "mysql-tunnel" => return MysqlReadPolicy::schema(),
            "postgres-tunnel" => {
                let mut def = MysqlReadPolicy::schema();
                def["properties"]["kind"]["enum"] = json!([PG_QUERY_ONLY, "transparent"]);
                return def;
            }
            "redis-tunnel" => (
                "redis_query_only",
                json!({
                    "database":{"type":"integer","minimum":0,"maximum":65535},
                    "key_prefixes":list(64,128),"commands":list(15,16),
                    "limits":MysqlReadPolicy::schema()["properties"]["limits"]
                }),
            ),
            "http-tunnel" => (
                "http_routes",
                json!({
                    "routes":{"type":"array","maxItems":64,"items":{
                        "type":"object","additionalProperties":false,"required":["method","path","query","body_fields"],
                        "properties":{"method":{"type":"string","enum":["GET","HEAD","POST","PUT","PATCH","DELETE"]},
                           "path":{"type":"string","minLength":1,"maxLength":512},"query":list(32,64),"body_fields":list(32,64)}
                    }}
                }),
            ),
            "ssh-tunnel" => (
                "ssh_restricted",
                json!({
                    "exec":{"type":"string","enum":["fixed","disabled","any","controlled"]},"commands":list(64,256),
                    "controlled":crate::controlled_shell::ShellPolicy::schema(),"allow_shell":{"type":"boolean"},"allow_pty":{"type":"boolean"}
                }),
            ),
            _ => return Value::Null,
        };
        properties["kind"] = json!({"type":"string","enum":[kind,"transparent"]});
        json!({"type":"object","required":["kind"],"additionalProperties":false,"properties":properties})
    }
}

impl Application {
    pub fn access_policy(&self) -> Result<Option<AccessPolicy>, DomainError> {
        let Some(raw) = self.config.get("access_policy") else {
            return Ok(None);
        };
        if raw == &json!({"kind":"transparent"}) {
            return Ok(None);
        }
        let invalid = || {
            DomainError::validation(
                "Access policy does not match the application type or configuration",
            )
        };
        let needs_tls = self
            .config
            .get("tls")
            .is_some_and(|v| v.as_bool() != Some(true));
        Ok(Some(match self.type_id.as_str() {
            "mysql-tunnel" | "postgres-tunnel" => {
                let p: MysqlReadPolicy =
                    serde_json::from_value(raw.clone()).map_err(|_| invalid())?;
                if p.kind
                    != if self.type_id == "mysql-tunnel" {
                        QUERY_ONLY
                    } else {
                        PG_QUERY_ONLY
                    }
                    || self.config["database"].as_str() != Some(&p.database)
                    || needs_tls
                {
                    return Err(invalid());
                }
                p.validate()?;
                AccessPolicy::Sql(p)
            }
            "redis-tunnel" => {
                let p: RedisReadPolicy =
                    serde_json::from_value(raw.clone()).map_err(|_| invalid())?;
                if needs_tls {
                    return Err(invalid());
                }
                p.validate()?;
                AccessPolicy::Redis(p)
            }
            "http-tunnel" => {
                let p: HttpRoutePolicy =
                    serde_json::from_value(raw.clone()).map_err(|_| invalid())?;
                p.validate()?;
                AccessPolicy::Http(p)
            }
            "ssh-tunnel" => {
                let p: SshAccessPolicy =
                    serde_json::from_value(raw.clone()).map_err(|_| invalid())?;
                p.validate(&self.config)?;
                AccessPolicy::Ssh(p)
            }
            _ => return Err(invalid()),
        }))
    }
}
