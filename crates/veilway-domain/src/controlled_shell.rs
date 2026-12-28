//! A small command language. Only literals constructed here can reach SSH exec.
use crate::DomainError;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const GROUPS: [&str; 6] = ["identity", "system", "storage", "status", "logs", "restart"];
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ShellPolicy {
    pub template: String,
    pub services: Vec<String>,
    pub deny: Vec<String>,
    pub approve: Vec<String>,
    pub ai: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Action {
    pub command: String,
    pub group: &'static str,
    pub approval: bool,
}

impl ShellPolicy {
    pub fn schema() -> Value {
        let groups = json!({"type":"array","maxItems":6,"items":{"type":"string","enum":GROUPS}});
        json!({"type":"object","additionalProperties":false,"required":["template","services","deny","approve","ai"],
            "properties":{"template":{"type":"string","enum":["diagnostic","operations","custom"]},
            "services":{"type":"array","maxItems":64,"items":{"type":"string","minLength":1,"maxLength":100}},
            "deny":groups,"approve":groups,"ai":{"type":"boolean"}}})
    }
    pub fn validate(&self) -> Result<(), DomainError> {
        let mut groups = std::collections::BTreeSet::new();
        let mut services = std::collections::BTreeSet::new();
        if !matches!(
            self.template.as_str(),
            "diagnostic" | "operations" | "custom"
        ) || self.services.len() > 64
            || self
                .services
                .iter()
                .any(|s| !services.insert(s) || !valid_service(s))
            || self
                .deny
                .iter()
                .chain(&self.approve)
                .any(|s| !GROUPS.contains(&s.as_str()) || !groups.insert(s))
            || (self.template == "operations" && self.services.is_empty())
            || (self.template == "custom" && !groups.contains(&"restart".to_owned()))
        {
            return Err(DomainError::validation(
                "Invalid controlled shell groups or service units",
            ));
        }
        Ok(())
    }

    pub fn parse(&self, input: &[u8]) -> Option<Action> {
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
        let (group, command) = match words.as_slice() {
            ["id" | "whoami" | "groups"] | ["id", "-u" | "-g" | "-un" | "-gn"] => {
                ("identity", words.join(" "))
            }
            ["uptime" | "uname" | "hostname" | "date" | "nproc"]
            | ["uname", "-a" | "-s" | "-r" | "-m"]
            | ["date", "-u"]
            | ["free"]
            | ["free", "-h" | "-m"] => ("system", words.join(" ")),
            ["df" | "lsblk"] | ["df", "-h" | "-i" | "-Th"] => ("storage", words.join(" ")),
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
                (
                    group,
                    if *verb == "status" {
                        // The default status output also includes journal entries.
                        format!("systemctl --no-pager --no-ask-password --lines=0 status {unit}")
                    } else {
                        format!("systemctl --no-pager --no-ask-password {verb} {unit}")
                    },
                )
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
            _ => return None,
        };
        if self.deny.iter().any(|g| g == group)
            || (group == "restart" && self.template == "diagnostic")
        {
            return None;
        }
        Some(Action {
            group,
            command,
            approval: group == "restart" || self.approve.iter().any(|g| g == group),
        })
    }
    fn has_unit(&self, unit: &str) -> bool {
        valid_service(unit) && self.services.iter().any(|s| s == unit)
    }
}
fn valid_service(s: &str) -> bool {
    s.len() <= 100
        && s.ends_with(".service")
        && s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
        && !s.contains("..")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn grammar_and_precedence() {
        let mut p = ShellPolicy {
            template: "diagnostic".into(),
            services: vec!["orders.service".into()],
            deny: vec!["storage".into()],
            approve: vec!["logs".into()],
            ai: true,
        };
        p.validate().unwrap();
        for line in [
            "df -h",
            "id; uptime",
            "id\n",
            "date -s",
            "hostname test",
            "journalctl -u orders.service -n 501",
            "systemctl restart orders.service",
            "systemctl status other.service",
            "id | sh",
            "id\0",
        ] {
            assert!(p.parse(line.as_bytes()).is_none(), "{line}");
        }
        assert_eq!(p.parse(b"  id   -u ").unwrap().command, "id -u");
        assert!(
            p.parse(b"journalctl -u orders.service -n 50")
                .unwrap()
                .approval
        );
        assert!(
            p.parse(b"systemctl status orders.service")
                .unwrap()
                .command
                .contains("--lines=0")
        );
        p.template = "operations".into();
        assert!(
            p.parse(b"systemctl restart orders.service")
                .unwrap()
                .approval
        );
        p.services.push("-foo.service".into());
        assert!(p.validate().is_err());
    }
}
