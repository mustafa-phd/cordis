mod events;
mod fs_scope;
mod matcher;
mod resources;
mod rpc;
mod state;
mod state_v2;
pub(crate) mod v2;
mod v2_convert;

use crate::abi::WasmPluginAbiVersion;
use wasmtime::component::InstancePre;

wasmtime::component::bindgen!({
    path: "wit/cordis-plugin.wit",
    world: "plugin",
    imports: { default: async },
    exports: { default: async },
});

/// Pre-instantiated dual-world plugin component binding detected once at compile time.
pub(crate) enum VersionedPluginPre {
    V0_1_0(PluginPre<WasmStoreState>),
    V0_2_0(v2::PluginPre<WasmStoreState>),
}

impl VersionedPluginPre {
    #[inline]
    pub(crate) fn abi_version(&self) -> WasmPluginAbiVersion {
        match self {
            Self::V0_1_0(_) => WasmPluginAbiVersion::V0_1_0,
            Self::V0_2_0(_) => WasmPluginAbiVersion::V0_2_0,
        }
    }

    #[inline]
    pub(crate) fn instance_pre(&self) -> &InstancePre<WasmStoreState> {
        match self {
            Self::V0_1_0(pre) => pre.instance_pre(),
            Self::V0_2_0(pre) => pre.instance_pre(),
        }
    }
}

/// Live instantiated plugin component supporting both `cordis:plugin@0.1.0` and `@0.2.0`.
pub(crate) enum VersionedPlugin {
    V0_1_0(Plugin),
    V0_2_0(v2::Plugin),
}

pub use events::WasmEvent;
#[doc(hidden)]
pub use events::{SharedWasmEvent, WasmEventRouter};
pub use fs_scope::WasmFsScope;
pub use matcher::{
    CapabilitySource, OutboundHostMatcher, WasmCapabilitySet, format_capability_denial,
    format_capability_denial_with_source,
};
#[doc(hidden)]
pub use resources::PluginResourceRegistry;
pub(crate) use rpc::WasmRpcOutput;
pub use rpc::{WasmRpcCallerContext, WasmRpcContextHandler, WasmRpcHandler, WasmRpcService};
pub use state::WasmStoreState;
pub(crate) use state_v2::{
    from_wit_http_response, to_wit_config_entries, to_wit_http_request, to_wit_watch_event,
};
#[doc(hidden)]
pub use v2::config_schema_bindings::exports::cordis::plugin::config_schema as wit_v2_schema;
#[doc(hidden)]
pub use v2::cordis::plugin as wit_v2;
#[doc(hidden)]
pub use v2_convert::{
    estimate_wit_config_schema_bytes, from_wit_config_schema,
    wit_config_entries_to_template_props_bytes,
};
pub(crate) use v2_convert::{from_wit_head_element, to_wit_page_info, wit_head_element_byte_len};
