//! Minimal Wasmtime Component Model byte-bus host runtime for Cordis (`cordis:plugin@1.0.0`).

#![recursion_limit = "256"]
#![cfg_attr(not(feature = "host"), no_std)]

extern crate alloc;

pub mod wire;

#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
mod runtime;
#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
pub mod host {
  pub use crate::runtime::{
    CapabilitySource, OutboundHostMatcher, WasmCapabilitySet, WasmEvent, WasmRpcCallerContext, WasmRpcContextHandler, WasmRpcHandler, WasmRpcService, WasmStoreState, Wire, format_capability_denial,
    format_capability_denial_with_source,
  };
}
#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
pub mod loader {
  pub use crate::runtime::{
    CompiledWasmPlugin, FORBIDDEN_NATIVE_EXTENSIONS, WasmAllocatorMetricsSnapshot, WasmEventDropHook, WasmLoaderMetricsSnapshot, WasmPluginErrorHook, WasmPluginHandle, WasmPluginHandleSlot,
    WasmPluginHealth, WasmPluginLoader, WasmPluginMetricsSnapshot, WasmPluginObserver, WasmPoolMetrics, WasmSignatureVerifier, sha256_bytes, sha256_hex, validate_fs_root,
    validate_wasm_component_header,
  };
}
#[cfg(feature = "host")]
pub mod manifest;
#[cfg(feature = "host")]
pub use manifest::signature;

#[cfg(feature = "host")]
pub mod wasm_policy {
  pub const FORBIDDEN_NATIVE_EXTENSIONS: &[&str] = &[".node", ".so", ".dylib", ".dll", ".pyd", ".sl"];
  pub const FORBIDDEN_NATIVE_EXTENSION_STEMS: &[&str] = &["node", "so", "dylib", "dll", "pyd", "sl"];

  #[inline]
  pub fn strip_query_and_fragment(path: &str) -> &str {
    let s = path.split('#').next().unwrap_or(path);
    s.split('?').next().unwrap_or(s)
  }

  pub fn find_forbidden_native_extension(path: &str) -> Option<&'static str> {
    let lower = strip_query_and_fragment(path).trim().to_ascii_lowercase();
    FORBIDDEN_NATIVE_EXTENSIONS.iter().copied().find(|ext| lower.ends_with(ext))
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

#[cfg(feature = "host")]
pub use abi::*;
#[cfg(feature = "host")]
pub use error::{WasmErrorContext, WasmHostError, WasmLifecycleStage, WasmTrapKind};
#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
pub use host::{
  CapabilitySource, OutboundHostMatcher, WasmCapabilitySet, WasmEvent, WasmRpcCallerContext, WasmRpcContextHandler, WasmRpcHandler, WasmRpcService, WasmStoreState, Wire, format_capability_denial,
  format_capability_denial_with_source,
};
#[cfg(feature = "host")]
pub use limits::WasmResourceProfile;
#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
pub use limits::*;
#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
pub use loader::{
  CompiledWasmPlugin, FORBIDDEN_NATIVE_EXTENSIONS, WasmAllocatorMetricsSnapshot, WasmEventDropHook, WasmLoaderMetricsSnapshot, WasmPluginErrorHook, WasmPluginHandle, WasmPluginHandleSlot,
  WasmPluginHealth, WasmPluginLoader, WasmPluginMetricsSnapshot, WasmPluginObserver, WasmPoolMetrics, WasmSignatureVerifier, sha256_bytes, sha256_hex, validate_wasm_component_header,
};
#[cfg(feature = "host")]
pub use manifest::*;
#[cfg(feature = "host")]
pub use signature::*;
#[cfg(feature = "host")]
pub use wasm_policy::{FORBIDDEN_NATIVE_EXTENSION_STEMS, find_forbidden_native_extension, is_forbidden_native_extension, is_wasm_path, strip_query_and_fragment};

#[cfg(feature = "host")]
pub mod abi {
  use crate::error::WasmHostError;
  pub use crate::wire::fs::{
    DirEntry as FsDirEntry, EntryType as FsEntryType, MkdirRequest as FsMkdirRequest, ReadDirRequest as FsReadDirRequest, ReadDirResponse as FsReadDirResponse, ReadFileRequest as FsReadFileRequest,
    ReadFileResponse as FsReadFileResponse, RemoveRequest as FsRemoveRequest, RenameRequest as FsRenameRequest, StatRequest as FsStatRequest, Stats as FsStats, WatchEvent as FsWatchEvent,
    WatchEventKind as FsWatchEventKind, WriteFileRequest as FsWriteFileRequest,
  };
  pub use crate::wire::services::env::*;
  pub use crate::wire::services::http::{
    HttpRequest as HttpRpcRequest, HttpResponse as HttpRpcResponse, HttpStreamCloseRequest, HttpStreamCloseResponse, HttpStreamFinishRequest, HttpStreamOpenRequest, HttpStreamOpenResponse,
    HttpStreamReadRequest, HttpStreamReadResponse, HttpStreamRequestOpenRequest, HttpStreamRequestOpenResponse, HttpStreamWriteRequest, HttpStreamWriteResponse,
  };
  pub use crate::wire::services::kv::*;
  pub use crate::wire::services::logger::{LogEntry as LogRpcRequest, LogLevel as LogRpcLevel};
  pub use crate::wire::services::server::*;
  pub use crate::wire::services::ssr::{
    FragmentBody as SsrFragmentBody, FragmentRequest as SsrFragmentRequest, FragmentResponse as SsrFragmentResponse, HeadElement as SsrHeadElement, HtmlNode as SsrHtmlNode, RegisterHeadHookRequest,
    RegisterHeadHookResponse, RegisterSlotProviderRequest, RegisterSlotProviderResponse, RenderFragmentRequest, RenderFragmentResponse, RenderTemplateRequest, RenderTemplateResponse,
    SlotProviderSource, UnregisterHeadHookRequest, UnregisterHeadHookResponse, UnregisterSlotProviderRequest, UnregisterSlotProviderResponse,
  };
  pub use crate::wire::services::timer::*;
  pub use crate::wire::services::variables::*;
  pub use crate::wire::services::{SERVICE_ENV, SERVICE_FS, SERVICE_HTTP, SERVICE_KV, SERVICE_LOGGER, SERVICE_SERVER, SERVICE_SSR, SERVICE_TIMER, SERVICE_VARIABLES};

  pub const RESERVED_INTERNAL_SERVICE_PREFIX: &str = "__cordis_";

  pub fn is_reserved_service_name(name: &str) -> bool {
    let trimmed = name.trim();
    matches!(trimmed, SERVICE_ENV | SERVICE_FS | SERVICE_HTTP | SERVICE_KV | SERVICE_LOGGER | SERVICE_SERVER | SERVICE_SSR | SERVICE_TIMER | SERVICE_VARIABLES)
      || trimmed.starts_with(RESERVED_INTERNAL_SERVICE_PREFIX)
  }
  use alloc::sync::Arc;
  use serde::{Deserialize, Serialize, de::DeserializeOwned};

  pub fn encode_postcard<T: Serialize + ?Sized>(v: &T) -> Result<Vec<u8>, WasmHostError> {
    cordis_integrity::codec::encode_postcard(v).map_err(WasmHostError::from)
  }
  pub fn decode_postcard<T: DeserializeOwned>(b: &[u8]) -> Result<T, WasmHostError> {
    cordis_integrity::codec::decode_postcard(b).map_err(WasmHostError::from)
  }

  #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
  pub enum WasmPluginAbiVersion {
    V1_0_0,
  }
  impl std::fmt::Display for WasmPluginAbiVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
      f.write_str("1.0.0")
    }
  }

  #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
  pub enum WasmLogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub type WasmLogSink = Arc<dyn Fn(&str, WasmLogLevel, &str) + Send + Sync + 'static>;

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct WasmConfigField {
    pub key: String,
    pub node: u32,
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct WasmConfigEntry {
    pub key: String,
    pub value: WasmConfigValue,
    pub nodes: Vec<WasmConfigValue>,
  }
  #[derive(Debug, Clone, Serialize, Deserialize)]
  pub enum WasmConfigValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Array(Vec<u32>),
    Object(Vec<WasmConfigField>),
  }
  impl PartialEq for WasmConfigValue {
    fn eq(&self, o: &Self) -> bool {
      match (self, o) {
        (Self::Null, Self::Null) => true,
        (Self::Bool(a), Self::Bool(b)) => a == b,
        (Self::Int(a), Self::Int(b)) => a == b,
        (Self::Float(a), Self::Float(b)) => a.to_bits() == b.to_bits(),
        (Self::String(a), Self::String(b)) => a == b,
        (Self::Array(a), Self::Array(b)) => a == b,
        (Self::Object(a), Self::Object(b)) => a == b,
        _ => false,
      }
    }
  }
  impl Eq for WasmConfigValue {}

  /// Single-representation binary `postcard` configuration passed to `guest.apply(config)`.
  #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
  pub struct WasmPluginConfig {
    payload: Vec<u8>,
  }
  impl WasmPluginConfig {
    pub fn empty() -> Self {
      Self::default()
    }
    pub fn from_raw(payload: Vec<u8>) -> Self {
      Self { payload }
    }
    pub fn from_value<T: Serialize + ?Sized>(v: &T) -> Result<Self, WasmHostError> {
      Ok(Self { payload: encode_postcard(v)? })
    }
    pub fn from_entries(entries: &[WasmConfigEntry]) -> Result<Self, WasmHostError> {
      Self::from_value(entries)
    }
    pub fn as_bytes(&self) -> &[u8] {
      &self.payload
    }
    pub fn into_bytes(self) -> Vec<u8> {
      self.payload
    }
    pub fn decode<T: DeserializeOwned>(&self) -> Result<T, WasmHostError> {
      decode_postcard(&self.payload)
    }
  }

  mod arc_bytes_serde {
    use alloc::sync::Arc;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(bytes: &Arc<[u8]>, serializer: S) -> Result<S::Ok, S::Error> {
      bytes.as_ref().serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Arc<[u8]>, D::Error> {
      Vec::<u8>::deserialize(deserializer).map(Arc::from)
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct WasmEventEnvelope {
    pub event_name: String,
    #[serde(with = "arc_bytes_serde")]
    pub payload: Arc<[u8]>,
    #[serde(default)]
    pub hops: u8,
  }
}

#[cfg(feature = "host")]
pub mod error {
  use cordis_core::CoreError;
  use cordis_integrity::Blake3Hash;
  use std::fmt;
  use std::path::PathBuf;
  use std::time::Duration;

  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub enum WasmLifecycleStage {
    Compile,
    Instantiate,
    Init,
    Event,
    Call,
    Dispose,
    Decode,
  }
  impl fmt::Display for WasmLifecycleStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.write_str(match self {
        Self::Compile => "compile",
        Self::Instantiate => "instantiate",
        Self::Init => "apply",
        Self::Event => "on-event",
        Self::Call => "on-call",
        Self::Dispose => "dispose",
        Self::Decode => "decode",
      })
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub enum WasmTrapKind {
    OutOfFuel { budget: Option<u64> },
    EpochInterrupted { deadline_ticks: Option<u64> },
    CallTimedOut { timeout: Duration },
    MemoryLimitExceeded { max_memory_bytes: usize },
    Unreachable,
    Other { detail: String },
  }
  impl fmt::Display for WasmTrapKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      match self {
        Self::OutOfFuel { budget: Some(n) } => write!(f, "out of fuel (fuel budget: {n})"),
        Self::OutOfFuel { budget: None } => f.write_str("out of fuel"),
        Self::EpochInterrupted { deadline_ticks: Some(t) } => write!(f, "epoch interrupted (epoch deadline: {t} ticks)"),
        Self::EpochInterrupted { deadline_ticks: None } => f.write_str("epoch interrupted"),
        Self::CallTimedOut { timeout } => write!(f, "wall-clock call timeout exceeded ({}ms)", timeout.as_millis()),
        Self::MemoryLimitExceeded { max_memory_bytes: m } => write!(f, "memory limit exceeded (max_memory_bytes: {m} bytes)"),
        Self::Unreachable => f.write_str("unreachable instruction executed"),
        Self::Other { detail } => f.write_str(detail),
      }
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct WasmErrorContext {
    pub plugin_name: String,
    pub stage: WasmLifecycleStage,
    pub event_name: Option<String>,
    pub trap: Option<WasmTrapKind>,
    pub stderr_excerpt: Option<String>,
  }
  impl WasmErrorContext {
    pub fn new(plugin_name: impl Into<String>, stage: WasmLifecycleStage) -> Self {
      Self { plugin_name: plugin_name.into(), stage, event_name: None, trap: None, stderr_excerpt: None }
    }
    pub fn with_event(mut self, e: impl Into<String>) -> Self {
      self.event_name = Some(e.into());
      self
    }
    pub fn with_trap(mut self, t: WasmTrapKind) -> Self {
      self.trap = Some(t);
      self
    }
    pub fn with_stderr_excerpt(mut self, s: impl Into<String>) -> Self {
      self.stderr_excerpt = Some(s.into());
      self
    }
  }

  #[derive(Debug)]
  pub enum WasmHostError {
    NativeAddonForbidden {
      path: PathBuf,
    },
    InvalidArtifact {
      message: String,
    },
    UnsupportedCoreModule {
      path: Option<PathBuf>,
    },
    Io {
      path: PathBuf,
      source: std::io::Error,
    },
    FileTooLarge {
      path: PathBuf,
      actual_bytes: u64,
      max_bytes: usize,
    },
    PayloadTooLarge {
      actual_bytes: usize,
      max_bytes: usize,
    },
    Postcard(postcard::Error),
    #[cfg(not(target_arch = "wasm32"))]
    Wasmtime(wasmtime::Error),
    GuestError(String),
    CallTimedOut {
      timeout: Duration,
    },
    CapabilityDenied(String),
    InvalidManifest(String),
    IntegrityMismatch {
      plugin_name: String,
      reason: String,
    },
    MissingSignature {
      path: PathBuf,
    },
    InvalidSignatureEnvelope {
      reason: String,
    },
    UntrustedKey {
      key_id: Blake3Hash,
    },
    DigestMismatch {
      expected: Blake3Hash,
      actual: Blake3Hash,
    },
    InvalidSignature {
      key_id: Blake3Hash,
    },
    PluginNameMismatch {
      expected: String,
      actual: Option<String>,
    },
    UnsignedPluginRejected {
      plugin_name: String,
    },
    TaskJoin(String),
    Core(CoreError),
    Plugin {
      context: WasmErrorContext,
      source: Box<WasmHostError>,
    },
  }

  impl WasmHostError {
    pub fn with_context(self, context: WasmErrorContext) -> Self {
      Self::Plugin { context, source: Box::new(self) }
    }
    pub fn context(&self) -> Option<&WasmErrorContext> {
      match self {
        Self::Plugin { context, .. } => Some(context),
        _ => None,
      }
    }
    pub fn plugin_name(&self) -> Option<&str> {
      self.context().map(|c| c.plugin_name.as_str())
    }
    pub fn stage(&self) -> Option<WasmLifecycleStage> {
      self.context().map(|c| c.stage)
    }
    pub fn trap_kind(&self) -> Option<&WasmTrapKind> {
      self.context().and_then(|c| c.trap.as_ref())
    }
    pub fn stderr_excerpt(&self) -> Option<&str> {
      self.context().and_then(|c| c.stderr_excerpt.as_deref())
    }
    pub fn is_wasmtime(&self) -> bool {
      match self {
        #[cfg(not(target_arch = "wasm32"))]
        Self::Wasmtime(_) => true,
        Self::Plugin { source, .. } => source.is_wasmtime(),
        _ => false,
      }
    }
  }

  impl fmt::Display for WasmHostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      const HINT: &str = "Cordis requires a WebAssembly Component Model binary";
      match self {
        Self::NativeAddonForbidden { path } => write!(f, "native addon plugin loading is forbidden (use sandboxed .wasm components): {}", path.display()),
        Self::InvalidArtifact { message } => write!(f, "invalid wasm artifact: {message}"),
        Self::UnsupportedCoreModule { path: Some(p) } => write!(f, "unsupported core WebAssembly 1.0 module {}: {HINT}", p.display()),
        Self::UnsupportedCoreModule { path: None } => write!(f, "unsupported core WebAssembly 1.0 module: {HINT}"),
        Self::Io { path, source } => write!(f, "failed to read wasm artifact {}: {source}", path.display()),
        Self::FileTooLarge { path, actual_bytes, max_bytes } => write!(f, "wasm artifact {} ({actual_bytes} bytes) exceeds maximum allowed size ({max_bytes} bytes)", path.display()),
        Self::PayloadTooLarge { actual_bytes, max_bytes } => write!(f, "wasm payload ({actual_bytes} bytes) exceeds maximum allowed size ({max_bytes} bytes)"),
        Self::Postcard(e) => write!(f, "postcard codec error: {e}"),
        #[cfg(not(target_arch = "wasm32"))]
        Self::Wasmtime(e) => write!(f, "wasmtime runtime error: {e}"),
        Self::GuestError(m) => write!(f, "wasm guest error: {m}"),
        Self::CallTimedOut { timeout } => write!(f, "wasm call timed out after {}ms", timeout.as_millis()),
        Self::CapabilityDenied(m) => write!(f, "capability denied: {m}"),
        Self::InvalidManifest(m) => write!(f, "invalid wasm plugin manifest: {m}"),
        Self::IntegrityMismatch { plugin_name, reason } => write!(f, "integrity verification failed for plugin \"{plugin_name}\": {reason}"),
        Self::MissingSignature { path } => write!(f, "missing detached ML-DSA-65 signature sidecar: {}", path.display()),
        Self::InvalidSignatureEnvelope { reason } => write!(f, "invalid ML-DSA-65 signature envelope: {reason}"),
        Self::UntrustedKey { key_id } => write!(f, "untrusted ML-DSA-65 signing key: {key_id}"),
        Self::DigestMismatch { expected, actual } => write!(f, "BLAKE3 artifact digest mismatch: expected {expected}, got {actual}"),
        Self::InvalidSignature { key_id } => write!(f, "invalid ML-DSA-65 signature for key {key_id}"),
        Self::PluginNameMismatch { expected, actual: Some(a) } => write!(f, "WASM signature plugin_name mismatch: expected \"{expected}\", got \"{a}\""),
        Self::PluginNameMismatch { expected, actual: None } => write!(f, "WASM signature is missing bound plugin_name (expected \"{expected}\")"),
        Self::UnsignedPluginRejected { plugin_name } => write!(f, "unsigned WASM plugin \"{plugin_name}\" rejected under strict trust policy"),
        Self::TaskJoin(m) => write!(f, "wasm host task join error: {m}"),
        Self::Core(e) => write!(f, "cordis core error: {e}"),
        Self::Plugin { context: c, source } => {
          write!(f, "plugin \"{}\" failed during {}", c.plugin_name, c.stage)?;
          if let Some(ev) = &c.event_name {
            write!(f, " (event \"{ev}\")")?;
          }
          match &c.trap {
            Some(t) => write!(f, ": {t}")?,
            None => write!(f, ": {source}")?,
          }
          if let Some(s) = &c.stderr_excerpt {
            write!(f, " (stderr: {s})")?;
          }
          Ok(())
        }
      }
    }
  }

  impl std::error::Error for WasmHostError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
      match self {
        Self::Io { source, .. } => Some(source),
        Self::Postcard(e) => Some(e),
        #[cfg(not(target_arch = "wasm32"))]
        Self::Wasmtime(e) => Some(e.as_ref()),
        Self::Core(e) => Some(e),
        Self::Plugin { source, .. } => Some(source.as_ref()),
        _ => None,
      }
    }
  }

  impl From<postcard::Error> for WasmHostError {
    fn from(e: postcard::Error) -> Self {
      Self::Postcard(e)
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  impl From<wasmtime::Error> for WasmHostError {
    fn from(e: wasmtime::Error) -> Self {
      Self::Wasmtime(e)
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  impl From<tokio::task::JoinError> for WasmHostError {
    fn from(e: tokio::task::JoinError) -> Self {
      Self::TaskJoin(e.to_string())
    }
  }
  impl From<CoreError> for WasmHostError {
    fn from(e: CoreError) -> Self {
      Self::Core(e)
    }
  }
  impl From<WasmHostError> for CoreError {
    fn from(e: WasmHostError) -> Self {
      match e {
        WasmHostError::Core(c) => c,
        o => CoreError::custom(o.to_string()),
      }
    }
  }
}

#[cfg(feature = "host")]
pub mod limits {
  use crate::error::WasmHostError;
  use serde::{Deserialize, Serialize};
  use std::str::FromStr;

  #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
  #[serde(rename_all = "lowercase")]
  pub enum WasmResourceProfile {
    #[default]
    Minimal,
    Standard,
    Polyglot,
  }
  impl WasmResourceProfile {
    pub fn parse(raw: &str) -> Option<Self> {
      match raw.trim().to_ascii_lowercase().as_str() {
        "minimal" => Some(Self::Minimal),
        "standard" => Some(Self::Standard),
        "polyglot" => Some(Self::Polyglot),
        _ => None,
      }
    }
    pub const fn as_str(self) -> &'static str {
      match self {
        Self::Minimal => "minimal",
        Self::Standard => "standard",
        Self::Polyglot => "polyglot",
      }
    }
  }
  impl std::fmt::Display for WasmResourceProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
      f.write_str(self.as_str())
    }
  }
  impl FromStr for WasmResourceProfile {
    type Err = WasmHostError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
      Self::parse(s).ok_or_else(|| WasmHostError::InvalidManifest(format!("unknown wasm resource profile {:?} (expected one of: minimal, standard, polyglot)", s.trim())))
    }
  }

  #[cfg(not(target_arch = "wasm32"))]
  mod native {
    use super::WasmResourceProfile;
    use crate::error::WasmHostError;
    use std::path::PathBuf;
    use std::time::Duration;
    use wasmtime::{StoreLimits, StoreLimitsBuilder};

    pub const DEFAULT_EVENT_QUEUE_CAPACITY: usize = 256;
    pub const DEFAULT_MAX_WASM_STACK_BYTES: usize = 512 * 1024;
    pub const DEFAULT_MAX_WASM_MODULE_BYTES: usize = 32 * 1024 * 1024;
    pub const POLYGLOT_MAX_WASM_MODULE_BYTES: usize = 64 * 1024 * 1024;
    pub const DEFAULT_MAX_SIGNATURE_BYTES: usize = 64 * 1024;
    pub const DEFAULT_MAX_PAYLOAD_BYTES: usize = 1024 * 1024;
    pub const DEFAULT_MAX_STDIO_BYTES: usize = 16 * 1024;
    pub const DEFAULT_MAX_STDIO_LINE_BYTES: usize = 4 * 1024;
    pub const DEFAULT_MAX_STDIO_BUFFER_BYTES: usize = DEFAULT_MAX_STDIO_BYTES;
    pub const DEFAULT_MAX_WASI_ENV_ENTRIES: usize = 64;
    pub const DEFAULT_MAX_WASI_ARGS: usize = 64;
    pub const DEFAULT_MAX_SUBSCRIPTIONS: usize = 256;
    pub const DEFAULT_MAX_PROVIDED_SERVICES: usize = 16;
    pub const DEFAULT_MAX_EVENT_HOPS: u8 = 8;
    pub const DEFAULT_MAX_ROUTES_PER_PLUGIN: usize = 64;
    pub const DEFAULT_MAX_GLOBAL_ROUTES: usize = 1024;
    pub const DEFAULT_MAX_HEAD_HOOKS_PER_PLUGIN: usize = 64;
    pub const DEFAULT_MAX_ACTIVE_TIMERS: usize = 64;
    pub const DEFAULT_MIN_TIMER_INTERVAL_MS: u64 = 10;
    pub const DEFAULT_MAX_OUTBOUND_HTTP_TIMEOUT_MS: u64 = 60_000;
    pub const DEFAULT_MAX_OPEN_HTTP_STREAMS: usize = 16;
    pub const DEFAULT_MAX_CACHED_COMPONENTS: usize = 64;
    pub const DEFAULT_MAX_CONCURRENT_INSTANCES: usize = 1;
    pub const DEFAULT_PREWARM_INSTANCES: usize = 1;
    pub const DEFAULT_MIN_IDLE_INSTANCES: usize = 1;
    pub const DEFAULT_POOL_TOTAL_COMPONENT_INSTANCES: u32 = 128;
    pub const DEFAULT_POOL_TOTAL_MEMORIES: u32 = 256;
    pub const DEFAULT_POOL_TOTAL_TABLES: u32 = 256;
    pub const DEFAULT_EPOCH_TICK_INTERVAL: Duration = Duration::from_millis(50);
    pub const DEFAULT_EPOCH_DEADLINE: u64 = 100;
    pub const DEFAULT_MAX_CALL_DURATION: Duration = Duration::from_secs(30);
    pub const DEFAULT_FUEL_ASYNC_YIELD_INTERVAL: u64 = 20_000;
    pub const DEFAULT_MINIMAL_MAX_HOST_CALLS: u32 = 256;
    pub const DEFAULT_STANDARD_MAX_HOST_CALLS: u32 = 1_024;
    pub const DEFAULT_POLYGLOT_MAX_HOST_CALLS: u32 = 4_096;
    pub const DEFAULT_HOST_CALL_FUEL_COST: u64 = 1_000;
    pub const DEFAULT_DISK_CACHE_CLEANUP_INTERVAL: Duration = Duration::from_secs(3600);
    pub const DEFAULT_DISK_CACHE_FILES_TOTAL_SIZE_SOFT_LIMIT: u64 = 512 * 1024 * 1024;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct WasmDiskCacheConfig {
      pub enabled: bool,
      pub directory: Option<PathBuf>,
      pub cleanup_interval: Option<Duration>,
      pub files_total_size_soft_limit: Option<u64>,
      pub fallback_to_memory: bool,
    }
    impl Default for WasmDiskCacheConfig {
      fn default() -> Self {
        Self {
          enabled: true,
          directory: None,
          cleanup_interval: Some(DEFAULT_DISK_CACHE_CLEANUP_INTERVAL),
          files_total_size_soft_limit: Some(DEFAULT_DISK_CACHE_FILES_TOTAL_SIZE_SOFT_LIMIT),
          fallback_to_memory: true,
        }
      }
    }
    impl WasmDiskCacheConfig {
      pub fn new() -> Self {
        Self::default()
      }
      pub fn disabled() -> Self {
        Self { enabled: false, ..Self::default() }
      }
      pub fn with_directory(d: impl Into<PathBuf>) -> Self {
        Self { directory: Some(d.into()), ..Self::default() }
      }
      pub fn directory(mut self, d: impl Into<PathBuf>) -> Self {
        self.directory = Some(d.into());
        self
      }
      pub fn cleanup_interval(mut self, i: Duration) -> Self {
        self.cleanup_interval = Some(i);
        self
      }
      pub fn files_total_size_soft_limit(mut self, b: u64) -> Self {
        self.files_total_size_soft_limit = Some(b);
        self
      }
      pub fn fallback_to_memory(mut self, f: bool) -> Self {
        self.fallback_to_memory = f;
        self
      }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct WasmResourceLimits {
      pub max_memory_bytes: usize,
      pub max_wasm_stack_bytes: usize,
      pub max_wasm_module_bytes: usize,
      pub max_signature_bytes: usize,
      pub max_payload_bytes: usize,
      pub max_stdio_bytes: usize,
      pub max_stdio_line_bytes: usize,
      pub max_stdio_buffer_bytes: usize,
      pub max_wasi_env_entries: usize,
      pub max_wasi_args: usize,
      pub wasi_allow_stdout: bool,
      pub wasi_allow_stderr: bool,
      pub wasi_allow_env: bool,
      pub wasi_allow_args: bool,
      pub wasi_allow_wall_clock: bool,
      pub wasi_allow_monotonic_clock: bool,
      pub max_subscriptions: usize,
      pub max_provided_services: usize,
      pub max_event_hops: u8,
      pub max_routes_per_plugin: usize,
      pub max_head_hooks_per_plugin: usize,
      pub max_active_timers: usize,
      pub min_timer_interval_ms: u64,
      pub max_outbound_http_timeout_ms: u64,
      pub max_open_http_streams: usize,
      pub event_queue_capacity: usize,
      pub max_cached_components: usize,
      pub max_concurrent_instances: usize,
      pub prewarm_instances: usize,
      pub min_idle_instances: usize,
      pub enable_pooling_allocator: bool,
      pub pool_total_component_instances: u32,
      pub pool_total_memories: u32,
      pub pool_total_tables: u32,
      pub max_table_elements: u32,
      pub max_instances: usize,
      pub max_tables: usize,
      pub max_memories: usize,
      pub init_fuel: Option<u64>,
      pub initial_fuel: Option<u64>,
      pub dispose_fuel: Option<u64>,
      pub epoch_deadline: Option<u64>,
      pub epoch_tick_interval: Option<Duration>,
      pub max_call_duration: Option<Duration>,
      pub fuel_async_yield_interval: Option<u64>,
      pub max_host_calls: Option<u32>,
      pub host_call_fuel_cost: Option<u64>,
      pub disk_cache: Option<WasmDiskCacheConfig>,
    }
    impl Default for WasmResourceLimits {
      fn default() -> Self {
        Self::from_profile(WasmResourceProfile::Minimal)
      }
    }
    impl WasmResourceLimits {
      pub fn from_profile(profile: WasmResourceProfile) -> Self {
        let (mem, stack, module, elems, inst, tbls, mems, init_f, run_f, host_calls) = match profile {
          WasmResourceProfile::Minimal => {
            (16 << 20, DEFAULT_MAX_WASM_STACK_BYTES, DEFAULT_MAX_WASM_MODULE_BYTES, 10_000, 10, 10, 2, Some(10_000_000), Some(10_000_000), Some(DEFAULT_MINIMAL_MAX_HOST_CALLS))
          }
          WasmResourceProfile::Standard => (64 << 20, 1 << 20, DEFAULT_MAX_WASM_MODULE_BYTES, 50_000, 32, 32, 4, Some(100_000_000), Some(10_000_000), Some(DEFAULT_STANDARD_MAX_HOST_CALLS)),
          WasmResourceProfile::Polyglot => (256 << 20, 2 << 20, POLYGLOT_MAX_WASM_MODULE_BYTES, 200_000, 64, 64, 8, Some(500_000_000), Some(25_000_000), Some(DEFAULT_POLYGLOT_MAX_HOST_CALLS)),
        };
        Self {
          max_memory_bytes: mem,
          max_wasm_stack_bytes: stack,
          max_wasm_module_bytes: module,
          max_signature_bytes: DEFAULT_MAX_SIGNATURE_BYTES,
          max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
          max_stdio_bytes: DEFAULT_MAX_STDIO_BYTES,
          max_stdio_line_bytes: DEFAULT_MAX_STDIO_LINE_BYTES,
          max_stdio_buffer_bytes: DEFAULT_MAX_STDIO_BUFFER_BYTES,
          max_wasi_env_entries: DEFAULT_MAX_WASI_ENV_ENTRIES,
          max_wasi_args: DEFAULT_MAX_WASI_ARGS,
          wasi_allow_stdout: true,
          wasi_allow_stderr: true,
          wasi_allow_env: true,
          wasi_allow_args: true,
          wasi_allow_wall_clock: true,
          wasi_allow_monotonic_clock: true,
          max_subscriptions: DEFAULT_MAX_SUBSCRIPTIONS,
          max_provided_services: DEFAULT_MAX_PROVIDED_SERVICES,
          max_event_hops: DEFAULT_MAX_EVENT_HOPS,
          max_routes_per_plugin: DEFAULT_MAX_ROUTES_PER_PLUGIN,
          max_head_hooks_per_plugin: DEFAULT_MAX_HEAD_HOOKS_PER_PLUGIN,
          max_active_timers: DEFAULT_MAX_ACTIVE_TIMERS,
          min_timer_interval_ms: DEFAULT_MIN_TIMER_INTERVAL_MS,
          max_outbound_http_timeout_ms: DEFAULT_MAX_OUTBOUND_HTTP_TIMEOUT_MS,
          max_open_http_streams: DEFAULT_MAX_OPEN_HTTP_STREAMS,
          event_queue_capacity: DEFAULT_EVENT_QUEUE_CAPACITY,
          max_cached_components: DEFAULT_MAX_CACHED_COMPONENTS,
          max_concurrent_instances: DEFAULT_MAX_CONCURRENT_INSTANCES,
          prewarm_instances: DEFAULT_PREWARM_INSTANCES,
          min_idle_instances: DEFAULT_MIN_IDLE_INSTANCES,
          enable_pooling_allocator: true,
          pool_total_component_instances: DEFAULT_POOL_TOTAL_COMPONENT_INSTANCES,
          pool_total_memories: DEFAULT_POOL_TOTAL_MEMORIES,
          pool_total_tables: DEFAULT_POOL_TOTAL_TABLES,
          max_table_elements: elems,
          max_instances: inst,
          max_tables: tbls,
          max_memories: mems,
          init_fuel: init_f,
          initial_fuel: run_f,
          dispose_fuel: Some(1_000_000),
          epoch_deadline: Some(DEFAULT_EPOCH_DEADLINE),
          epoch_tick_interval: Some(DEFAULT_EPOCH_TICK_INTERVAL),
          max_call_duration: Some(DEFAULT_MAX_CALL_DURATION),
          fuel_async_yield_interval: None,
          max_host_calls: host_calls,
          host_call_fuel_cost: Some(DEFAULT_HOST_CALL_FUEL_COST),
          disk_cache: None,
        }
      }
      pub const fn effective_init_fuel(&self) -> Option<u64> {
        match self.init_fuel {
          Some(f) => Some(f),
          None => self.initial_fuel,
        }
      }
      pub fn validate(&self) -> Result<(), WasmHostError> {
        if self.epoch_tick_interval == Some(Duration::ZERO) {
          return Err(WasmHostError::InvalidManifest("epoch_tick_interval must be greater than zero".into()));
        }
        Ok(())
      }
      pub fn build_store_limits(&self) -> StoreLimits {
        StoreLimitsBuilder::new()
          .memory_size(self.max_memory_bytes)
          .table_elements(self.max_table_elements as usize)
          .instances(self.max_instances)
          .tables(self.max_tables)
          .memories(self.max_memories)
          .trap_on_grow_failure(true)
          .build()
      }
      pub fn effective_max_stdio_buffer_bytes(&self) -> usize {
        self.max_stdio_bytes.min(self.max_stdio_buffer_bytes)
      }
      pub fn effective_max_stdio_line_bytes(&self) -> usize {
        self.max_stdio_line_bytes.min(self.effective_max_stdio_buffer_bytes())
      }
      pub fn clamp_to(&self, c: &Self) -> Self {
        let mut o = c.clone();
        macro_rules! cf {
          (min $($f:ident),+ $(,)?) => { $(o.$f = self.$f.min(c.$f);)+ };
          (and $($f:ident),+ $(,)?) => { $(o.$f = self.$f && c.$f;)+ };
        }
        cf!(
          min
          max_memory_bytes, max_payload_bytes, max_stdio_bytes, max_stdio_line_bytes, max_stdio_buffer_bytes, max_wasi_env_entries, max_wasi_args, max_subscriptions, max_provided_services,
          max_event_hops, max_routes_per_plugin, max_head_hooks_per_plugin, max_active_timers, max_outbound_http_timeout_ms, max_open_http_streams, event_queue_capacity, max_concurrent_instances,
          prewarm_instances, min_idle_instances, max_table_elements, max_instances, max_tables, max_memories,
        );
        let warm_cap =
          if o.enable_pooling_allocator { o.max_concurrent_instances.min(usize::try_from(o.pool_total_component_instances.max(1)).unwrap_or(usize::MAX)) } else { o.max_concurrent_instances };
        o.prewarm_instances = o.prewarm_instances.min(warm_cap);
        o.min_idle_instances = o.min_idle_instances.min(warm_cap);
        cf!(and wasi_allow_stdout, wasi_allow_stderr, wasi_allow_env, wasi_allow_args, wasi_allow_wall_clock, wasi_allow_monotonic_clock);
        o.min_timer_interval_ms = self.min_timer_interval_ms.max(c.min_timer_interval_ms);
        o.init_fuel = clamp_opt_min(self.effective_init_fuel(), c.effective_init_fuel());
        o.initial_fuel = clamp_opt_min(self.initial_fuel, c.initial_fuel);
        o.dispose_fuel = clamp_opt_min(self.dispose_fuel, c.dispose_fuel);
        o.epoch_deadline = clamp_opt_min(self.epoch_deadline, c.epoch_deadline);
        o.max_call_duration = clamp_opt_min(self.max_call_duration, c.max_call_duration);
        o.fuel_async_yield_interval = clamp_opt_min(self.fuel_async_yield_interval, c.fuel_async_yield_interval);
        o.max_host_calls = clamp_opt_min(self.max_host_calls, c.max_host_calls);
        o.host_call_fuel_cost = clamp_opt_max(self.host_call_fuel_cost, c.host_call_fuel_cost);
        o
      }
      pub fn apply_manifest_limits(&self, o: &crate::manifest::WasmManifestLimits) -> Result<Self, WasmHostError> {
        self.apply_manifest_profile_and_limits(None, Some(o))
      }
      pub fn apply_manifest_profile_and_limits(&self, profile: Option<WasmResourceProfile>, overrides: Option<&crate::manifest::WasmManifestLimits>) -> Result<Self, WasmHostError> {
        let mut m = profile.map_or_else(|| self.clone(), Self::from_profile);
        if let Some(o) = overrides {
          o.validate()?;
          macro_rules! set {
            ($($f:ident),+ $(,)?) => { $(if let Some(v) = o.$f { m.$f = v; })+ };
            (opt $($f:ident),+ $(,)?) => { $(if let Some(v) = o.$f { m.$f = Some(v); })+ };
          }
          set!(
            max_memory_bytes, max_payload_bytes, max_stdio_line_bytes, max_subscriptions, max_provided_services, max_event_hops, max_routes_per_plugin, max_head_hooks_per_plugin, max_active_timers,
            min_timer_interval_ms, event_queue_capacity, max_concurrent_instances, prewarm_instances, min_idle_instances, max_table_elements, max_instances, max_tables, max_memories
          );
          if let Some(v) = o.max_stdio_buffer_bytes {
            m.max_stdio_buffer_bytes = v;
            m.max_stdio_bytes = m.max_stdio_bytes.min(v);
          }
          set!(opt init_fuel, initial_fuel, dispose_fuel, epoch_deadline);
        }
        Ok(m.clamp_to(self))
      }
    }
    fn clamp_opt_min<T: Ord>(a: Option<T>, b: Option<T>) -> Option<T> {
      match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (x, y) => x.or(y),
      }
    }
    fn clamp_opt_max<T: Ord>(a: Option<T>, b: Option<T>) -> Option<T> {
      match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (x, y) => x.or(y),
      }
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub use native::*;
}
