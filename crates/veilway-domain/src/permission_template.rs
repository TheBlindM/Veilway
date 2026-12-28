//! Reusable restrictions. These never extend a protocol's native allow list.
use crate::{AccessPolicy, Application, DomainError};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Rules {
    pub deny: Vec<String>,
    pub approve: Vec<String>,
    pub ai: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub id: String,
    pub version: u64,
    pub follow: bool,
    pub overrides: Rules,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Template {
    pub id: String,
    pub name: String,
    pub family: String,
    pub version: u64,
    pub rules: Rules,
    pub builtin: bool,
    pub created_at: Option<String>,
}
impl Binding {
    pub fn schema() -> serde_json::Value {
        let list = serde_json::json!({"type":"array","maxItems":6,"items":{"type":"string","maxLength":24}});
        serde_json::json!({"type":"object","additionalProperties":false,"required":["id","version","follow","overrides"],
    "properties":{"id":{"type":"string","maxLength":64},"version":{"type":"integer","minimum":0},"follow":{"type":"boolean"},
       "overrides":{"type":"object","additionalProperties":false,"required":["deny","approve","ai"],"properties":{"deny":list,"approve":list,"ai":{"type":"boolean"}}}}})
    }
}
pub fn family(app: &Application) -> Result<Option<&'static str>, DomainError> {
    Ok(match app.access_policy()? {
        Some(AccessPolicy::Sql(_)) => Some("sql"),
        Some(AccessPolicy::Redis(_)) => Some("redis"),
        Some(AccessPolicy::Http(_)) => Some("http"),
        Some(AccessPolicy::Ssh(s)) if s.exec == "controlled" => Some("shell"),
        Some(AccessPolicy::Ssh(s)) if s.exec == "fixed" => Some("fixed"),
        _ => None,
    })
}
pub fn groups(family: &str) -> &'static [&'static str] {
    match family {
        "sql" => &["select", "catalog", "prepared"],
        "redis" => &["get", "multi", "hash", "metadata"],
        "http" => &["read", "post", "update", "delete"],
        "shell" => &crate::controlled_shell::GROUPS,
        "fixed" => &["exec"],
        _ => &[],
    }
}
impl Rules {
    pub fn validate(&self, family: &str) -> Result<(), DomainError> {
        let valid = groups(family);
        let mut seen = std::collections::BTreeSet::new();
        if valid.is_empty()
            || self
                .deny
                .iter()
                .chain(&self.approve)
                .any(|s| !valid.contains(&s.as_str()) || !seen.insert(s))
        {
            return Err(DomainError::validation(
                "Invalid or conflicting permission groups",
            ));
        }
        Ok(())
    }
    pub fn denies(&self, g: &str) -> bool {
        self.deny.iter().any(|s| s == g)
    }
    pub fn reviews(&self, g: &str) -> bool {
        self.approve.iter().any(|s| s == g)
    }
    pub fn tighten(mut self, extra: &Self) -> Self {
        self.ai |= extra.ai;
        for g in &extra.deny {
            if !self.denies(g) {
                self.deny.push(g.clone())
            }
        }
        self.approve.retain(|g| !self.deny.contains(g));
        for g in &extra.approve {
            if !self.denies(g) && !self.reviews(g) {
                self.approve.push(g.clone())
            }
        }
        self
    }
}
pub fn builtins() -> Vec<Template> {
    let mut items = vec![];
    let mut add = |family: &str, id: &str, name: &str, deny: &[&str], approve: &[&str]| {
        items.push(Template {
            id: id.into(),
            family: family.into(),
            name: name.into(),
            version: 1,
            builtin: true,
            created_at: None,
            rules: Rules {
                deny: deny.iter().map(|x| x.to_string()).collect(),
                approve: approve.iter().map(|x| x.to_string()).collect(),
                ai: false,
            },
        });
    };
    add("sql", "sql-read", "Database read only", &[], &[]);
    add(
        "sql",
        "sql-limited",
        "Direct queries only",
        &["catalog", "prepared"],
        &[],
    );
    add(
        "sql",
        "sql-review",
        "Review every query",
        &[],
        &["select", "catalog"],
    );
    add("redis", "redis-read", "Read within key prefixes", &[], &[]);
    add(
        "redis",
        "redis-single",
        "Single key lookups",
        &["multi", "hash"],
        &[],
    );
    add(
        "http",
        "http-read",
        "Read routes only",
        &["post", "update", "delete"],
        &[],
    );
    add("http", "http-routes", "Approved routes", &[], &[]);
    add(
        "http",
        "http-review",
        "Review write requests",
        &[],
        &["post", "update", "delete"],
    );
    add(
        "shell",
        "shell-diagnostic",
        "Read-only diagnostics",
        &["restart"],
        &[],
    );
    add(
        "shell",
        "shell-operations",
        "Review service restarts",
        &[],
        &["restart"],
    );
    add(
        "shell",
        "shell-strict",
        "Review every command",
        &[],
        &crate::controlled_shell::GROUPS,
    );
    add("fixed", "ssh-fixed", "Fixed commands", &[], &[]);
    items
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn restrictions_only_accumulate() {
        let mut ids = std::collections::BTreeSet::new();
        for t in builtins() {
            t.rules.validate(&t.family).unwrap();
            assert!(ids.insert(t.id));
        }
        let extra = Rules {
            deny: vec!["select".into()],
            approve: vec![],
            ai: true,
        };
        assert!(extra.validate("shell").is_err());
        let base = Rules {
            deny: vec![],
            approve: vec!["select".into()],
            ai: false,
        };
        assert_eq!(base.clone().tighten(&extra), extra);
        assert_eq!(extra.clone().tighten(&base), extra);
    }
}
