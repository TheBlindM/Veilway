//! Target models for Redis and MySQL application connections.
//! Secrets are never stored here — only opaque credential references.

use crate::{
    ConnectionRoute, ConnectorId, DomainError, NetworkEndpoint, WorkspaceId,
    validate_credential_reference,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use time::OffsetDateTime;

fn tls_default() -> bool {
    true
}

/// A Redis database target managed as a Veilway application.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedisTarget {
    pub id: ConnectorId,
    pub workspace_id: WorkspaceId,
    pub name: String,
    pub connection: RedisConnection,
    pub credential_ref: String,
    pub created_at: OffsetDateTime,
}

impl RedisTarget {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.name.trim().is_empty() || self.name.len() > 80 {
            return Err(DomainError::validation(
                "Redis target name must be between 1 and 80 characters",
            ));
        }
        validate_credential_reference(&self.credential_ref)?;
        self.connection.validate()
    }
}

/// A MySQL database target managed as a Veilway application.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MysqlTarget {
    pub id: ConnectorId,
    pub workspace_id: WorkspaceId,
    pub name: String,
    pub connection: MysqlConnection,
    pub credential_ref: String,
    pub created_at: OffsetDateTime,
}

impl MysqlTarget {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.name.trim().is_empty() || self.name.len() > 80 {
            return Err(DomainError::validation(
                "MySQL target name must be between 1 and 80 characters",
            ));
        }
        validate_credential_reference(&self.credential_ref)?;
        self.connection.validate()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RedisConnection {
    pub endpoint: NetworkEndpoint,
    pub key_prefix: String,
    #[serde(default)]
    pub database: u8,
    #[serde(default = "tls_default")]
    pub tls: bool,
    /// Optional private CA bundle; replaces public trust roots for this connection.
    #[serde(default)]
    pub tls_ca_ref: Option<String>,
    /// Core-only reference to a JSON PEM certificate chain and private key.
    #[serde(default)]
    pub tls_client_identity_ref: Option<String>,
    #[serde(default)]
    pub route: ConnectionRoute,
}

impl RedisConnection {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.endpoint.validate()?;
        self.route.validate()?;
        if !self.tls && (self.tls_ca_ref.is_some() || self.tls_client_identity_ref.is_some()) {
            return Err(DomainError::validation(
                "Redis TLS references require TLS to be enabled",
            ));
        }
        for reference in [
            self.tls_ca_ref.as_ref(),
            self.tls_client_identity_ref.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            validate_credential_reference(reference)?;
        }
        if self.key_prefix.len() < 2
            || self.key_prefix.len() > 128
            || !self.key_prefix.ends_with(':')
            || !self
                .key_prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_:-".contains(&b))
        {
            return Err(DomainError::validation(
                "Redis key prefix must be a bounded namespace ending in ':' without wildcards",
            ));
        }
        Ok(())
    }

    pub fn key(&self, suffix: &str) -> Result<String, DomainError> {
        validate_cache_key(suffix)?;
        Ok(format!("{}{suffix}", self.key_prefix))
    }
}

pub fn validate_cache_key(key: &str) -> Result<(), DomainError> {
    if key.is_empty()
        || key.len() > 128
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(DomainError::capability_denied(
            "cache key must be a bounded namespace-local identifier",
        ));
    }
    Ok(())
}

/// Only an administrator may bind database/view identifiers and the finite
/// read plans. Callers submit an action id and values, never SQL text.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MysqlConnection {
    pub endpoint: NetworkEndpoint,
    pub database: String,
    /// Saved database read plans. Empty for application targets, which execute
    /// administrator-authorized SQL directly instead of bound templates.
    #[serde(default)]
    pub queries: BTreeMap<String, MysqlReadQuery>,
    #[serde(default = "tls_default")]
    pub tls: bool,
    #[serde(default)]
    pub tls_ca_ref: Option<String>,
    #[serde(default)]
    pub tls_client_identity_ref: Option<String>,
    #[serde(default)]
    pub route: ConnectionRoute,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MysqlReadQuery {
    pub view: String,
    pub columns: Vec<String>,
    /// Parameter name -> column; all filters are required equality filters.
    pub filters: BTreeMap<String, String>,
    #[serde(default)]
    pub order_by: Vec<MysqlOrderBy>,
    pub max_rows: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MysqlOrderBy {
    pub column: String,
    pub direction: MysqlOrderDirection,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MysqlOrderDirection {
    Asc,
    Desc,
}

impl MysqlConnection {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.endpoint.validate()?;
        self.route.validate()?;
        mysql_identifier(&self.database)?;
        if !self.tls && (self.tls_ca_ref.is_some() || self.tls_client_identity_ref.is_some()) {
            return Err(DomainError::validation(
                "MySQL TLS references require TLS to be enabled",
            ));
        }
        for reference in [
            self.tls_ca_ref.as_ref(),
            self.tls_client_identity_ref.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            validate_credential_reference(reference)?;
        }
        if self.queries.len() > 32 {
            return Err(DomainError::validation(
                "MySQL connection accepts at most 32 approved read plans",
            ));
        }
        for (action, query) in &self.queries {
            if action.is_empty()
                || action.len() > 192
                || action
                    .chars()
                    .any(|character| character.is_control() || character.is_whitespace())
            {
                return Err(DomainError::validation("MySQL read plan action is invalid"));
            }
            query.validate()?;
        }
        Ok(())
    }
}

impl MysqlReadQuery {
    /// The exact prepared statement used by the driver. Values remain bound
    /// parameters, including when this template is shown in execution logs.
    pub fn prepared_sql(&self) -> Result<String, DomainError> {
        self.validate()?;
        let columns = self
            .columns
            .iter()
            .map(|c| format!("CAST(`{c}` AS CHAR) AS `{c}`"))
            .collect::<Vec<_>>()
            .join(", ");
        let filters = self
            .filters
            .values()
            .map(|c| format!("`{c}` = ?"))
            .collect::<Vec<_>>()
            .join(" AND ");
        let order = if self.order_by.is_empty() {
            String::new()
        } else {
            format!(
                " ORDER BY {}",
                self.order_by
                    .iter()
                    .map(|o| format!(
                        "`{}` {}",
                        o.column,
                        match o.direction {
                            MysqlOrderDirection::Asc => "ASC",
                            MysqlOrderDirection::Desc => "DESC",
                        }
                    ))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        Ok(format!(
            "SELECT {columns} FROM `{}` WHERE {filters}{order} LIMIT ?",
            self.view
        ))
    }
    pub fn validate(&self) -> Result<(), DomainError> {
        mysql_identifier(&self.view)?;
        if self.columns.is_empty()
            || self.columns.len() > 32
            || self.filters.is_empty()
            || self.filters.len() > 16
            || self.order_by.len() > 8
            || !(1..=100).contains(&self.max_rows)
        {
            return Err(DomainError::validation(
                "MySQL read plan exceeds its allowed bounds",
            ));
        }
        let mut columns = BTreeSet::new();
        for column in &self.columns {
            mysql_identifier(column)?;
            if !columns.insert(column) {
                return Err(DomainError::validation(
                    "MySQL output columns must be unique",
                ));
            }
        }
        for (parameter, column) in &self.filters {
            mysql_identifier(parameter)?;
            mysql_identifier(column)?;
            if parameter == "limit" {
                return Err(DomainError::validation(
                    "limit is reserved for bounded MySQL row counts",
                ));
            }
        }
        for order in &self.order_by {
            mysql_identifier(&order.column)?;
        }
        Ok(())
    }
}

fn mysql_identifier(value: &str) -> Result<(), DomainError> {
    if value.is_empty()
        || value.len() > 64
        || !value.bytes().enumerate().all(|(index, byte)| {
            byte.is_ascii_alphabetic() || byte == b'_' || (index > 0 && byte.is_ascii_digit())
        })
    {
        return Err(DomainError::validation(
            "MySQL identifiers must be bounded unqualified names, not SQL expressions",
        ));
    }
    Ok(())
}
