//! Only identifiers from validated grammar positions. Never include values or raw SQL.
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SqlResource {
    Database { name: String },
    Schema { name: String },
    Table { name: String },
    Column { table: String, name: String },
    Catalog,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DenialDetail {
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<SqlResource>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub template_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub template_version: Option<u64>,
    pub builtin: bool,
}
