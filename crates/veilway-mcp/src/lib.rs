//! Veilway MCP capability gateway.
//!
//! Public seam: [`McpGateway::handle`] — transport adapters (HTTP, stdio)
//! feed authenticated principals and JSON-RPC messages in; everything else
//! (catalog, authorization, execution, projection, audit) is internal.

pub mod applications;
mod cancellation;
pub mod catalog;
pub mod credentials;
pub mod executor;
pub mod gateway;
pub mod jsonrpc;
pub mod projector;
pub mod sanitizer;

pub use applications::{MysqlRunner, RedisRunner};
pub use catalog::{PluginAwareCatalog, StoreToolCatalog, ToolCatalog, catalog_revision};
pub use executor::{
    ActionExecutor, DeployStore, FixedActionExecutor, PluginAwareExecutor, SshRunner,
};
pub use gateway::{MCP_PROTOCOL_VERSION, McpGateway, SERVER_NAME, SERVER_VERSION};
pub use jsonrpc::{JsonRpcRequest, JsonRpcResponse};
pub use projector::ResultProjector;
