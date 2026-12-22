//! Native registry of Cordis built-in services (`@cordisjs/*`) for `cordis-include`.

mod config_parsers;
#[cfg(feature = "http")]
mod http_config;
#[cfg(feature = "server")]
mod server_config;
mod services;
mod wasm_bridges;

#[cfg(feature = "http")]
pub use http_config::parse_http_config_value;
#[cfg(feature = "server")]
pub use server_config::parse_server_config_value;
pub use services::{BuiltinServiceContext, build_builtin_components};
#[cfg(feature = "http")]
pub use wasm_bridges::LateBindingHttpBridge;
pub use wasm_bridges::{
    LiveEnvMap, SSR_BRIDGE_SERVICE, WASM_HTTP_BRIDGE_SERVICE, WasmRpcBridges,
    register_wasm_rpc_bridges, register_wasm_rpc_bridges_live,
};
