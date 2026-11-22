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

pub use applications::APPLICATION_TOOL_CONTRACT_VERSION;
pub use catalog::{StoreToolCatalog, ToolCatalog, catalog_revision};
pub use executor::{ActionExecutor, DeployStore, FixedActionExecutor, SshRunner};
pub use gateway::{MCP_PROTOCOL_VERSION, McpGateway, SERVER_NAME, SERVER_VERSION};
pub use jsonrpc::{JsonRpcRequest, JsonRpcResponse};
pub use projector::ResultProjector;
