//! Minimal Wasmtime Component Model byte-bus host runtime for Cordis (`cordis:plugin@1.0.0`).
#![forbid(unsafe_code)]
#![recursion_limit = "256"]
#![cfg_attr(not(any(feature = "std", feature = "host", all(feature = "safe-open", not(target_arch = "wasm32")))), no_std)]
extern crate alloc;
#[cfg(feature = "host")]
macro_rules! opt_builders {
  ($($(#[$m:meta])* $fn:ident($arg:ident: $ty:ty) => $f:ident = $v:expr;)*) => {
    $($(#[$m])* pub fn $fn(mut self, $arg: $ty) -> Self { self.$f = $v; self })*
  };
}
#[cfg(feature = "host")]
pub mod abi;
#[cfg(all(feature = "bridges", not(target_arch = "wasm32")))]
pub mod bridges;
#[cfg(feature = "host")]
pub mod error;
#[cfg(feature = "host")]
pub mod limits;
#[cfg(feature = "host")]
pub mod manifest;
#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
mod runtime;
#[cfg(all(any(feature = "bridges", feature = "wasi-cloud"), not(target_arch = "wasm32")))]
mod stores;
#[cfg(feature = "host")]
pub(crate) mod topic_trie;
#[cfg(feature = "host")]
pub mod wasm_policy;
pub mod wire;
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
pub use cordis_fs::safe_open;
#[cfg(not(feature = "host"))]
pub use wire::HostLogLevel;
pub use wire::config::WireConfigValue;
pub use wire::services::server::{HttpRequestBodyCloseRequest, HttpRequestBodyCloseResponse, HttpRequestBodyReadRequest, HttpRequestBodyReadResponse, HttpStreamingRequestEnvelope};
#[cfg(feature = "host")]
pub(crate) fn dot_suffixes(host: &str) -> impl Iterator<Item = &str> {
  host.match_indices('.').map(|(i, _)| &host[i + 1..]).filter(|s| !s.is_empty())
}
#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
pub(crate) fn normalize_confined_rel(raw_rel: &std::path::Path, path: &std::path::Path, root: &std::path::Path, kind: &str, root_label: &str) -> Result<std::path::PathBuf, WasmHostError> {
  let rel = cordis_fs::normalize_confined_rel_path(raw_rel).ok_or_else(|| WasmHostError::CapabilityDenied(format!("wasm {kind} path {} escapes {root_label} {}", path.display(), root.display())))?;
  if rel.as_os_str().is_empty() {
    return Err(WasmHostError::CapabilityDenied(format!("wasm {kind} path {} resolves to {root_label} {}", path.display(), root.display())));
  }
  Ok(rel)
}
#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
pub mod host {
  pub use crate::runtime::{
    CapabilitySource, MessagingTopicMatcher, OutboundHostMatcher, WasmCapabilityCeilingPolicy, WasmCapabilitySet, WasmEvent, WasmRpcCallerContext, WasmRpcService, WasmStoreState, Wire,
    format_capability_denial, format_capability_denial_with_source,
  };
}
#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
pub mod loader {
  #[cfg(any(feature = "wasi-http", feature = "bridge-http"))]
  pub use crate::runtime::{ClientIdentity, HttpTlsConfig, WasmHttpPolicy, WasmOutboundTlsConfig, WasmOutboundTlsPolicy};
  pub use crate::runtime::{
    CompileOptions, CompiledWasmPlugin, ComponentOptions, DetectedWasmWorld, InferredCapability, WasiCommandInput, WasiCommandOutput, WasmComponentDependency, WasmComponentInspection,
    WasmComponentInterface, WasmComponentWorld, WasmLinkCheckResult, WasmManifestCapabilityDiff, WasmOtelHistogramDataPoint, WasmOtelLogRecord, WasmOtelMetricData, WasmOtelMetricDataPoint,
    WasmOtelMetricRecord, WasmOtelMetricValue, WasmPluginHandle, WasmPluginHandleSlot, WasmPluginHealth, WasmPluginLoader, WasmPluginMetricsSnapshot, WasmPluginObserver, WasmSource, WasmSpanEvent,
    WasmSpanKind, WasmSpanRecord, WasmSpanStatus, WasmTraceContext, current_trace_context, detect_component_world_from_exports, detect_component_worlds_from_exports, diff_manifest_capabilities,
    infer_capability_for_wit_interface, inspect_wasm_component, validate_fs_root, validate_wasm_component_header, with_trace_context,
  };
  #[cfg(feature = "wasi-http")]
  pub use crate::runtime::{
    DEFAULT_MAX_HTTP_CHAIN_DEPTH, LOCAL_HTTP_SERVICE_DOMAIN, WasiHttpErrorCode, WasiHttpIncomingRequestData, WasiHttpOutboundHook, WasiHttpOutboundHookOutcome, WasiHttpOutboundHookRequest,
    WasiHttpOutboundHookResponse, WasiHttpOutgoingResponseData, WasiHttpStreamingIncomingRequest, WasiHttpStreamingOutgoingResponse, WasiHttpTrailersReceiver, ready_wasi_http_trailers_receiver,
  };
  #[cfg(feature = "wasi-cloud")]
  pub use crate::runtime::{OtlpExporterConfig, OtlpExporterHandle};
  #[cfg(feature = "wasi-cloud")]
  pub use crate::stores::{
    BlobBackend, BlobContainerMetadata, BlobObjectId, BlobObjectMetadata, BlobQuotaConfig, BlobReadStream, BlobStore, BlobWriteStream, DEFAULT_MAX_BLOB_CONTAINER_BYTES, DEFAULT_MAX_BLOB_CONTAINERS,
    DEFAULT_MAX_BLOB_IN_FLIGHT_STREAMS, DEFAULT_MAX_BLOB_NAME_BYTES, DEFAULT_MAX_BLOB_OBJECT_BYTES, DEFAULT_MAX_BLOB_OBJECTS_PER_CONTAINER, DEFAULT_MAX_BLOB_TOTAL_BYTES,
    DEFAULT_MAX_BLOB_TOTAL_OBJECTS, DEFAULT_MAX_SQL_CONCURRENT_QUERIES, DEFAULT_MAX_SQL_DB_NAME_BYTES, DEFAULT_MAX_SQL_PARAM_BYTES, DEFAULT_MAX_SQL_PARAMS, DEFAULT_MAX_SQL_QUERY_BYTES,
    DEFAULT_MAX_SQL_QUERY_TIMEOUT_MS, DEFAULT_MAX_SQL_RESULT_BYTES, DEFAULT_MAX_SQL_RESULT_ROWS, DEFAULT_SQL_QUERY_TIMEOUT_MS, FsBlobBackend, MemoryBlobBackend, SecretValue, SecretsBackend,
    SecretsError, SecretsFuture, SecretsStore, SqlBackend, SqlColumn, SqlError, SqlExecuteResult, SqlFuture, SqlQuotaConfig, SqlRowSet, SqlStore, SqlValue, validate_blob_name,
    validate_sql_database_name,
  };
  #[cfg(feature = "wasi-messaging")]
  pub use crate::stores::{
    BrokerMessage, BrokerRequestOptions, DEFAULT_MAX_MESSAGING_EXPECTED_REPLIES, DEFAULT_MAX_MESSAGING_METADATA_ENTRIES, DEFAULT_MAX_MESSAGING_REQUEST_TIMEOUT_MS,
    DEFAULT_MESSAGING_REQUEST_TIMEOUT_MS, MemoryMessagingBackend, MessagingBackend, MessagingBroker, MessagingError, MessagingSubscription,
  };
  #[cfg(any(feature = "bridges", feature = "wasi-cloud"))]
  pub use crate::stores::{KvBackend, KvBatchMutation, KvLoadedEntry, KvLoadedState, KvMutation, KvMutationRef, KvStore, PostcardWalBackend, VariablesStore};
  pub use wasmtime::component::Linker as WasmComponentLinker;
}
#[cfg(feature = "host")]
pub use abi::*;
#[cfg(feature = "host")]
pub use error::{WasmBacktraceFrame, WasmErrorContext, WasmHostError, WasmLifecycleStage, WasmTrapKind};
#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
pub use host::*;
#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
pub use limits::*;
#[cfg(feature = "host")]
pub use limits::{WasmBacktraceMode, WasmResourceProfile};
#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
pub use loader::*;
#[cfg(feature = "host")]
pub use manifest::signature;
#[cfg(feature = "host")]
pub use manifest::*;
#[cfg(feature = "host")]
pub use signature::*;
#[cfg(feature = "host")]
pub use topic_trie::{DEFAULT_MAX_MESSAGING_TOPIC_BYTES, DEFAULT_MAX_MESSAGING_TOPIC_PATTERNS, validate_messaging_topic, validate_messaging_topic_pattern, validate_queue_group};
#[cfg(feature = "host")]
pub use wasm_policy::{FORBIDDEN_NATIVE_EXTENSIONS, find_forbidden_native_extension, is_forbidden_native_extension, is_wasm_path, strip_query_and_fragment};
