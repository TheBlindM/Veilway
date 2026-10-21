//! Operator-approved protocol connections. These are never sent over Plugin RPC.
use serde::{Deserialize, Serialize};
pub use veilway_domain::{
    MysqlConnection, MysqlOrderBy, MysqlOrderDirection, MysqlReadQuery, RedisConnection,
    validate_cache_key,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "protocol", rename_all = "snake_case")]
pub enum PluginConnection {
    Redis(RedisConnection),
    Mysql(MysqlConnection),
}
