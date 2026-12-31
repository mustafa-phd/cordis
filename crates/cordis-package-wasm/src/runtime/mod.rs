macro_rules! ready_ret {
  ($val:expr) => {
    return Box::new(std::future::ready($val))
  };
}
mod capability;
mod engine;
mod handle;
#[cfg(any(feature = "wasi-http", feature = "bridge-http"))]
pub(crate) mod http_policy;
mod inspect;
mod loader;
mod rpc;
mod store;
#[cfg(any(feature = "wasi-http", feature = "wasi-cloud", feature = "bridges"))]
pub(crate) mod stream_core;
pub(crate) mod trace;
#[cfg(feature = "wasi-cloud")]
mod wasi_cloud;
#[cfg(feature = "wasi-cloud")]
mod wasi_cloud_blob;
#[cfg(feature = "wasi-cloud")]
mod wasi_cloud_messaging;
#[cfg(feature = "wasi-http")]
mod wasi_http;
mod wasi_meter;
mod wire;
mod bindings {
  wasmtime::component::bindgen!({
    path: "wit/plugin.wit",
    world: "plugin",
    imports: { default: async },
    exports: { default: async },
  });
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WasmComponentWorld {
  CordisPlugin,
  #[cfg(feature = "wasi-http")]
  WasiHttpProxy,
  #[cfg(feature = "wasi-cloud")]
  WasiMessagingHandler,
  WasiCliCommand,
}
pub use capability::{CapabilitySource, OutboundHostMatcher, WasmCapabilityCeilingPolicy, WasmCapabilitySet, format_capability_denial, format_capability_denial_with_source};
#[cfg(feature = "bridges")]
pub(crate) use engine::validate_fs_root_str;
pub use engine::{validate_fs_root, validate_wasm_component_header};
#[cfg(feature = "bridge-template")]
pub(crate) use handle::{ActivePluginStack, current_active_plugin_stack, with_inherited_plugin_stack};
pub use handle::{CompiledWasmPlugin, WasiCommandInput, WasiCommandOutput, WasmPluginHandle, WasmPluginHandleSlot, WasmPluginHealth, WasmPluginMetricsSnapshot, WasmPluginObserver};
#[cfg(any(feature = "wasi-http", feature = "bridge-http"))]
pub use http_policy::WasmHttpPolicy;
pub use inspect::{
  DetectedWasmWorld, InferredCapability, WasmComponentInspection, WasmComponentInterface, WasmLinkCheckResult, WasmManifestCapabilityDiff, detect_component_world_from_exports,
  diff_manifest_capabilities, infer_capability_for_wit_interface, inspect_wasm_component,
};
pub use loader::{CompileOptions, ComponentOptions, WasmPluginLoader, WasmSource};
#[cfg(feature = "bridges")]
pub(crate) use rpc::WasmRpcOutput;
pub use rpc::{WasmRpcCallerContext, WasmRpcService};
pub use store::WasmStoreState;
pub use trace::{
  WasmOtelHistogramDataPoint, WasmOtelLogRecord, WasmOtelMetricData, WasmOtelMetricDataPoint, WasmOtelMetricRecord, WasmOtelMetricValue, WasmSpanEvent, WasmSpanKind, WasmSpanRecord, WasmSpanStatus,
  WasmTraceContext, current_trace_context, with_trace_context,
};
#[cfg(feature = "wasi-http")]
pub use wasi_http::{
  DEFAULT_MAX_HTTP_CHAIN_DEPTH, ErrorCode as WasiHttpErrorCode, LOCAL_HTTP_SERVICE_DOMAIN, WasiHttpIncomingRequestData, WasiHttpOutboundHook, WasiHttpOutboundHookOutcome, WasiHttpOutboundHookRequest,
  WasiHttpOutboundHookResponse, WasiHttpOutgoingResponseData, WasiHttpStreamingIncomingRequest, WasiHttpStreamingOutgoingResponse, WasiHttpTrailersReceiver, ready_wasi_http_trailers_receiver,
};
pub use wire::{WasmEvent, Wire};
