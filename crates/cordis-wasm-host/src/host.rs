mod events;
mod fs_scope;
mod matcher;
mod resources;
mod rpc;
mod state;
#[cfg(test)]
mod tests;

wasmtime::component::bindgen!({
    path: "wit/cordis-plugin.wit",
    world: "plugin",
    imports: { default: async },
    exports: { default: async },
});

pub(crate) use events::SharedWasmEvent;
pub use events::WasmEvent;
pub use fs_scope::WasmFsScope;
pub use matcher::{OutboundHostMatcher, format_capability_denial};
pub(crate) use resources::PluginResourceRegistry;
pub(crate) use rpc::WasmRpcOutput;
pub use rpc::{WasmRpcCallerContext, WasmRpcContextHandler, WasmRpcHandler, WasmRpcService};
pub use state::WasmStoreState;
