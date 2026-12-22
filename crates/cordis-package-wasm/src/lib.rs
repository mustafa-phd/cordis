//! Wasmtime Component Model host runtime for Cordis.

#[cfg(not(target_arch = "wasm32"))]
pub mod bridges;
#[cfg(not(target_arch = "wasm32"))]
pub mod host;
#[cfg(all(not(target_arch = "wasm32"), feature = "ntex"))]
pub use bridges::ntex_http as http;
#[cfg(not(target_arch = "wasm32"))]
mod kv;
#[cfg(not(target_arch = "wasm32"))]
pub mod loader;
pub mod manifest;
pub use manifest::signature;
#[cfg(all(not(target_arch = "wasm32"), feature = "ssr-bridge"))]
mod ssr;
mod types;
pub use types::{abi, error, limits};

/// Canonical WASM-only plugin policy constants and zero-regex path validators.
pub mod wasm_policy {
    pub const FORBIDDEN_NATIVE_EXTENSIONS: &[&str] =
        &[".node", ".so", ".dylib", ".dll", ".pyd", ".sl"];
    pub const FORBIDDEN_NATIVE_EXTENSION_STEMS: &[&str] =
        &["node", "so", "dylib", "dll", "pyd", "sl"];

    #[inline]
    pub fn strip_query_and_fragment(path: &str) -> &str {
        let without_frag = path.split('#').next().unwrap_or(path);
        without_frag.split('?').next().unwrap_or(without_frag)
    }

    pub fn find_forbidden_native_extension(path: &str) -> Option<&'static str> {
        let lower = strip_query_and_fragment(path).trim().to_ascii_lowercase();
        FORBIDDEN_NATIVE_EXTENSIONS
            .iter()
            .copied()
            .find(|ext| lower.ends_with(ext))
    }

    #[inline]
    pub fn is_forbidden_native_extension(path: &str) -> bool {
        find_forbidden_native_extension(path).is_some()
    }

    #[inline]
    pub fn is_wasm_path(path: &str) -> bool {
        let clean = strip_query_and_fragment(path).trim();
        clean.len() >= 5 && clean[clean.len() - 5..].eq_ignore_ascii_case(".wasm")
    }
}

pub use abi::{
    AgentInfoResponse, CancelTimerRequest, CancelTimerResponse, EnvGetRequest, EnvGetResponse,
    EnvListResponse, FsWatchEvent, FsWatchEventKind, GetPackageRequest, GetPackageResponse,
    HttpRequestEnvelope, HttpResponseEnvelope, HttpRpcRequest, HttpRpcResponse,
    KvCompareAndSwapRequest, KvCompareAndSwapResponse, KvDeleteRequest, KvDeleteResponse,
    KvExistsRequest, KvExistsResponse, KvGetRequest, KvGetResponse, KvGetWithVersionRequest,
    KvGetWithVersionResponse, KvIncrementRequest, KvIncrementResponse, KvListKeysPrefixRequest,
    KvListKeysRequest, KvListKeysResponse, KvSetRequest, KvSetWithTtlRequest, KvVersionedValue,
    ListPackagesResponse, LogRpcLevel, LogRpcRequest, POSTCARD_CONTENT_TYPE, PackageInfo,
    RegisterHeadHookRequest, RegisterHeadHookResponse, RegisterRouteRequest, RegisterRouteResponse,
    RegisterSlotProviderRequest, RegisterSlotProviderResponse, RenderFragmentRequest,
    RenderFragmentResponse, RenderTemplateRequest, RenderTemplateResponse, ResolvePackageRequest,
    ResolvePackageResponse, SERVICE_ENV, SERVICE_HTTP, SERVICE_KV, SERVICE_LOGGER,
    SERVICE_PACKAGE_MANAGER, SERVICE_SERVER, SERVICE_SSR, SERVICE_TIMER, SERVICE_VARIABLES,
    ScheduleTimerRequest, ScheduleTimerResponse, SlotProviderSource, SsrFragmentBody,
    SsrFragmentRequest, SsrFragmentResponse, SsrHeadElement, UnregisterHeadHookRequest,
    UnregisterHeadHookResponse, UnregisterRouteRequest, UnregisterRouteResponse,
    UnregisterSlotProviderRequest, UnregisterSlotProviderResponse, VariableGetRequest,
    VariableGetResponse, VariableListKeysResponse, WasmConfigEntry, WasmConfigField,
    WasmConfigValue, WasmEventEnvelope, WasmPluginAbiVersion, WasmPluginConfig, decode_postcard,
    encode_postcard,
};
#[cfg(all(not(target_arch = "wasm32"), feature = "package-manager-bridge"))]
pub use bridges::package_manager_rpc_service;
#[cfg(all(not(target_arch = "wasm32"), feature = "ntex"))]
pub use bridges::server_rpc_service_with_bridge;
#[cfg(not(target_arch = "wasm32"))]
pub use bridges::{
    DEFAULT_DNS_CACHE_MAX_ENTRIES, DEFAULT_DNS_CACHE_TTL, DEFAULT_MAX_HTTP_REDIRECTS,
    DEFAULT_MAX_KV_SNAPSHOT_BYTES, DEFAULT_MAX_KV_STORES, DEFAULT_VARIABLES_ENV_PREFIX,
    HttpRpcExecutor, KV_SNAPSHOT_ENVELOPE_VERSION, KV_SNAPSHOT_SIGNATURE_CONTEXT,
    KvSnapshotEnvelope, KvSnapshotPolicy, KvSnapshotVerifier, KvStore, KvStoreLimits,
    RegisteredWasmRoute, ServerRouteRegistry, VariablesProvider, VariablesStore, WasmHttpPolicy,
    env_rpc_service, env_rpc_service_from_map, env_rpc_service_process, http_rpc_service,
    kv_rpc_service, logger_rpc_service, logger_rpc_service_with_sink, server_rpc_service,
    timer_rpc_service, timer_rpc_service_with_global_limit, variables_rpc_service,
};
#[cfg(all(not(target_arch = "wasm32"), feature = "ssr-bridge"))]
pub use bridges::{
    DEFAULT_MAX_GLOBAL_HEAD_ELEMENTS, DEFAULT_MAX_GLOBAL_SLOT_PROVIDERS,
    DEFAULT_MAX_HEAD_BYTES_PER_HOOK, DEFAULT_MAX_HEAD_ELEMENTS_PER_HOOK, DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_MAX_SLOT_PROVIDERS_PER_PLUGIN, DEFAULT_MAX_TOTAL_HEAD_BYTES, RegisteredHeadHook,
    RegisteredSlotProvider, SsrBridge, SsrFragmentRenderer, SsrTemplateRenderer,
    sanitize_guest_output, ssr_rpc_service,
};
#[cfg(all(not(target_arch = "wasm32"), feature = "template-bridge"))]
pub use bridges::{
    DEFAULT_MAX_TEMPLATE_CONFIG_BYTES, DEFAULT_MAX_TEMPLATE_CONFIG_NODES,
    MAX_TEMPLATE_CONFIG_DEPTH, config_entries_to_template_map,
    config_entries_to_template_map_bounded,
};
#[cfg(all(not(target_arch = "wasm32"), feature = "http-bridge"))]
pub use bridges::{http_client_rpc_service, http_client_rpc_service_with_policy};
pub use error::{WasmErrorContext, WasmHostError, WasmLifecycleStage, WasmTrapKind};
#[cfg(not(target_arch = "wasm32"))]
pub use host::{
    CapabilitySource, OutboundHostMatcher, WasmCapabilitySet, WasmEvent, WasmFsScope,
    WasmRpcCallerContext, WasmRpcContextHandler, WasmRpcHandler, WasmRpcService, WasmStoreState,
    format_capability_denial, format_capability_denial_with_source,
};
#[cfg(all(not(target_arch = "wasm32"), feature = "ntex"))]
pub use http::{
    HTTP_ROUTE_EVENT_PREFIX, WasmHttpBridge, WasmHttpErrorHook, wasm_plugin_handler,
    wasm_route_event_name,
};
pub use limits::WasmResourceProfile;
#[cfg(not(target_arch = "wasm32"))]
pub use limits::{
    DEFAULT_EPOCH_DEADLINE, DEFAULT_EPOCH_TICK_INTERVAL, DEFAULT_EVENT_QUEUE_CAPACITY,
    DEFAULT_FUEL_ASYNC_YIELD_INTERVAL, DEFAULT_MAX_ACTIVE_TIMERS, DEFAULT_MAX_CACHED_COMPONENTS,
    DEFAULT_MAX_CONCURRENT_INSTANCES, DEFAULT_MAX_GLOBAL_ACTIVE_TIMERS,
    DEFAULT_MAX_GLOBAL_HEAD_HOOKS, DEFAULT_MAX_GLOBAL_ROUTES, DEFAULT_MAX_HEAD_HOOKS_PER_PLUGIN,
    DEFAULT_MAX_ROUTES_PER_PLUGIN, DEFAULT_MAX_SIGNATURE_BYTES, DEFAULT_MAX_STDIO_BUFFER_BYTES,
    DEFAULT_MAX_STDIO_BYTES, DEFAULT_MAX_STDIO_LINE_BYTES, DEFAULT_MAX_WASI_ARGS,
    DEFAULT_MAX_WASI_ENV_ENTRIES, DEFAULT_MAX_WASM_MODULE_BYTES, DEFAULT_MIN_TIMER_INTERVAL_MS,
    DEFAULT_POOL_TOTAL_COMPONENT_INSTANCES, DEFAULT_POOL_TOTAL_MEMORIES, DEFAULT_POOL_TOTAL_TABLES,
    StoreDropTracker, WasmResourceLimits,
};
#[cfg(not(target_arch = "wasm32"))]
pub use loader::{
    CompiledWasmPlugin, FORBIDDEN_NATIVE_EXTENSIONS, WasmEventDropHook, WasmPluginErrorHook,
    WasmPluginHandle, WasmPluginHandleSlot, WasmPluginLoader, WasmPluginObserver,
    WasmSignatureVerifier, sha256_bytes, sha256_hex, validate_wasm_component_header,
};
pub use manifest::{
    WASM_MANIFEST_SIDECAR_EXT, WasmConfigFieldSchema, WasmConfigFieldType, WasmConfigSchema,
    WasmManifestLimits, WasmManifestSignature, WasmPluginManifest, WasmWasiPolicy,
    WasmWasiStdioMode, constant_time_eq_32, decode_hex_bytes, format_sha256_hex, parse_blake3_hex,
    parse_sha256_hex,
};
#[cfg(not(target_arch = "wasm32"))]
pub use manifest::{find_wasm_sidecar_manifest, load_wasm_sidecar_manifest};
pub use signature::{
    VerifiedWasmArtifact, WASM_SIGNATURE_CONTEXT, WASM_SIGNATURE_ENVELOPE_VERSION,
    WASM_SIGNATURE_SIDECAR_EXT, WasmSignatureEnvelope, WasmTrustBundle, WasmTrustPolicy,
    WasmTrustStore, blake3_bytes, blake3_hex, manifest_signing_payload,
    sign_manifest_ml_dsa_65_signature_deterministic, verify_manifest_ml_dsa_65_signature,
    verify_manifest_ml_dsa_65_signature_with_digest,
};
#[cfg(not(target_arch = "wasm32"))]
pub use signature::{ml_dsa_65_signature_verifier, sign_manifest_ml_dsa_65_signature};
pub use wasm_policy::{
    FORBIDDEN_NATIVE_EXTENSION_STEMS, find_forbidden_native_extension,
    is_forbidden_native_extension, is_wasm_path, strip_query_and_fragment,
};
