//! Pre-wired binary `postcard` [`crate::host::WasmRpcService`] bridges for core Cordis host services:
//! `http`, `timer`, `logger`, `env`, `server`, `kv`, `variables`, and (behind optional Cargo features)
//! `cordis-http`, `ssr`, and `package_manager`.
//!
//! Every bridge uses O(1) method/allowlist lookups (`HashMap` / `HashSet`), strict
//! `postcard::take_from_bytes` decoding (rejecting trailing bytes, zero JSON),
//! and relies on [`crate::host::WasmStoreState`] `Inject` capability enforcement.

mod env;
mod http;
mod kv;
mod kv_snapshot;
mod logger;
#[cfg(feature = "package-manager-bridge")]
mod package_manager;
mod routing;
mod server;
#[cfg(feature = "ssr-bridge")]
mod ssr;
#[cfg(feature = "ssr-bridge")]
mod ssr_hooks;
#[cfg(feature = "ssr-bridge")]
mod ssr_slots;
mod timer;
mod variables;

pub use env::{env_rpc_service, env_rpc_service_from_map, env_rpc_service_process};
#[doc(hidden)]
pub use http::DnsCache;
#[cfg(feature = "http-bridge")]
#[doc(hidden)]
pub use http::response_initial_capacity;
pub use http::{
    DEFAULT_DNS_CACHE_MAX_ENTRIES, DEFAULT_DNS_CACHE_TTL, DEFAULT_MAX_HTTP_REDIRECTS,
    HttpRpcExecutor, WasmHttpPolicy, http_rpc_service,
};
#[cfg(feature = "http-bridge")]
pub use http::{http_client_rpc_service, http_client_rpc_service_with_policy};
pub use kv::{
    DEFAULT_MAX_KV_SNAPSHOT_BYTES, DEFAULT_MAX_KV_STORES, KvStore, KvStoreLimits, kv_rpc_service,
};
#[doc(hidden)]
pub use kv::{KvBucket, KvEntry};
#[doc(hidden)]
pub use kv_snapshot::decode_bounded_snapshot;
pub use kv_snapshot::{
    KV_SNAPSHOT_ENVELOPE_VERSION, KV_SNAPSHOT_SIGNATURE_CONTEXT, KvSnapshotEnvelope,
    KvSnapshotPolicy, KvSnapshotVerifier,
};
pub use logger::{logger_rpc_service, logger_rpc_service_with_sink};
#[cfg(feature = "package-manager-bridge")]
pub use package_manager::package_manager_rpc_service;
#[cfg(feature = "ntex")]
pub use server::server_rpc_service_with_bridge;
pub use server::{RegisteredWasmRoute, ServerRouteRegistry, server_rpc_service};
#[cfg(feature = "ssr-bridge")]
pub use ssr::{SsrBridge, SsrFragmentRenderer, SsrTemplateRenderer, ssr_rpc_service};
#[cfg(feature = "ssr-bridge")]
pub use ssr_hooks::{
    DEFAULT_MAX_GLOBAL_HEAD_ELEMENTS, DEFAULT_MAX_HEAD_BYTES_PER_HOOK,
    DEFAULT_MAX_HEAD_ELEMENTS_PER_HOOK, DEFAULT_MAX_TOTAL_HEAD_BYTES, RegisteredHeadHook,
};
#[cfg(feature = "ssr-bridge")]
pub use ssr_slots::{
    DEFAULT_MAX_GLOBAL_SLOT_PROVIDERS, DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_MAX_SLOT_PROVIDERS_PER_PLUGIN, RegisteredSlotProvider, sanitize_guest_output,
};
#[cfg(feature = "template-bridge")]
pub use ssr_slots::{
    DEFAULT_MAX_TEMPLATE_CONFIG_BYTES, DEFAULT_MAX_TEMPLATE_CONFIG_NODES,
    MAX_TEMPLATE_CONFIG_DEPTH, config_entries_to_template_map,
    config_entries_to_template_map_bounded,
};
#[cfg(feature = "ssr-bridge")]
#[doc(hidden)]
pub use ssr_slots::{SlotSnapshotEntry, SlotSnapshotSource};
pub use timer::{timer_rpc_service, timer_rpc_service_with_global_limit};
pub use variables::{VariablesProvider, VariablesStore, variables_rpc_service};
