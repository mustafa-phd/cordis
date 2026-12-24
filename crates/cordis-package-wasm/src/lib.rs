//! Minimal Wasmtime Component Model byte-bus host runtime for Cordis (`cordis:plugin@1.0.0`).

#![recursion_limit = "256"]
#![cfg_attr(not(any(feature = "host", all(feature = "safe-open", not(target_arch = "wasm32")))), no_std)]

extern crate alloc;

pub mod wire;
#[cfg(not(feature = "host"))]
pub use wire::config::{WasmConfigEntry, WasmConfigField, WasmConfigValue, config_entry_str};
#[cfg(not(feature = "host"))]
pub use wire::services::logger::HostLogLevel;

#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
pub use cordis_fs::safe_open;

#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
fn is_symlink_io_error(err: &std::io::Error) -> bool {
  #[cfg(unix)]
  if err.raw_os_error() == Some(libc::ELOOP) {
    return true;
  }
  err.kind() == std::io::ErrorKind::InvalidInput && err.to_string().contains("symlink")
}

#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
fn normalize_confined_rel(raw_rel: &std::path::Path, path: &std::path::Path, root: &std::path::Path, kind: &str, root_label: &str) -> Result<std::path::PathBuf, WasmHostError> {
  let mut rel = std::path::PathBuf::new();
  for comp in raw_rel.components() {
    match comp {
      std::path::Component::Normal(s) => rel.push(s),
      std::path::Component::CurDir => {}
      std::path::Component::ParentDir | std::path::Component::RootDir | std::path::Component::Prefix(_) => {
        return Err(WasmHostError::CapabilityDenied(format!("wasm {kind} path {} escapes {root_label} {}", path.display(), root.display())));
      }
    }
  }
  if rel.as_os_str().is_empty() {
    return Err(WasmHostError::CapabilityDenied(format!("wasm {kind} path {} resolves to {root_label} {}", path.display(), root.display())));
  }
  Ok(rel)
}

#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
mod runtime;
#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
pub mod host {
  pub use crate::runtime::{
    CapabilitySource, OutboundHostMatcher, WasmCapabilityCeilingPolicy, WasmCapabilitySet, WasmEvent, WasmRpcCallerContext, WasmRpcContextHandler, WasmRpcHandler, WasmRpcService, WasmStoreState,
    Wire, format_capability_denial, format_capability_denial_with_source,
  };
}
#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
pub mod loader {
  pub use crate::runtime::{
    CompiledWasmPlugin, WasmAllocatorMetricsSnapshot, WasmEventDropHook, WasmInstanceAffinity, WasmLoaderMetricsSnapshot, WasmPluginErrorHook, WasmPluginHandle, WasmPluginHandleSlot,
    WasmPluginHealth, WasmPluginLoader, WasmPluginMetricsSnapshot, WasmPluginObserver, WasmPoolMetrics, WasmSignatureVerifier, sha256_bytes, sha256_hex, validate_fs_root,
    validate_wasm_component_header,
  };
}
#[cfg(feature = "host")]
pub use manifest::signature;

#[cfg(feature = "host")]
pub mod wasm_policy {
  pub const FORBIDDEN_NATIVE_EXTENSIONS: &[&str] = &[".node", ".so", ".dylib", ".dll", ".pyd", ".sl"];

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
pub use host::*;
#[cfg(feature = "host")]
pub use limits::WasmResourceProfile;
#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
pub use limits::*;
#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
pub use loader::*;
#[cfg(feature = "host")]
pub use manifest::*;
#[cfg(feature = "host")]
pub use signature::*;
#[cfg(feature = "host")]
pub use wasm_policy::{FORBIDDEN_NATIVE_EXTENSIONS, find_forbidden_native_extension, is_forbidden_native_extension, is_wasm_path, strip_query_and_fragment};

#[cfg(feature = "host")]
pub mod abi {
  use crate::error::WasmHostError;
  pub use crate::wire::config::{WasmConfigEntry, WasmConfigField, WasmConfigValue, config_entry_str};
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
  pub use crate::wire::services::logger::{HostLogLevel, HostLogLevel as WasmLogLevel, LogEntry as LogRpcRequest, LogLevel as LogRpcLevel};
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
    crate::wire::codec::encode(v).map_err(WasmHostError::from)
  }
  pub fn decode_postcard<T: DeserializeOwned>(b: &[u8]) -> Result<T, WasmHostError> {
    crate::wire::codec::decode(b).map_err(WasmHostError::from)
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

  #[cfg(not(target_arch = "wasm32"))]
  pub type WasmLogSink = Arc<dyn Fn(&str, WasmLogLevel, &str) + Send + Sync + 'static>;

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
      if entries.is_empty() {
        return Ok(Self::empty());
      }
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
    RevokedKey {
      key_id: Blake3Hash,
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
        Self::RevokedKey { key_id } => write!(f, "revoked ML-DSA-65 signing key: {key_id}"),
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

  macro_rules! impl_host_err_from {
    ($($(#[$meta:meta])* $src:ty => |$e:ident| $body:expr;)+) => {
      $(
        $(#[$meta])*
        impl From<$src> for WasmHostError {
          fn from($e: $src) -> Self {
            $body
          }
        }
      )+
    };
  }
  impl_host_err_from! {
    postcard::Error => |e| Self::Postcard(e);
    crate::wire::codec::GuestError => |e| match e {
      crate::wire::codec::GuestError::PayloadTooLarge { size, limit } => Self::PayloadTooLarge { actual_bytes: size, max_bytes: limit },
      crate::wire::codec::GuestError::DepthExceeded { .. } | crate::wire::codec::GuestError::TrailingBytes { .. } => Self::Postcard(postcard::Error::DeserializeBadEncoding),
      crate::wire::codec::GuestError::Postcard(err) => Self::Postcard(err),
      other => Self::GuestError(other.to_string()),
    };
    #[cfg(not(target_arch = "wasm32"))]
    wasmtime::Error => |e| Self::Wasmtime(e);
    #[cfg(not(target_arch = "wasm32"))]
    tokio::task::JoinError => |e| Self::TaskJoin(e.to_string());
    CoreError => |e| Self::Core(e);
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
          (opt_min $($f:ident),+ $(,)?) => { $(o.$f = clamp_opt_min(self.$f, c.$f);)+ };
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
        cf!(opt_min initial_fuel, dispose_fuel, epoch_deadline, max_call_duration, fuel_async_yield_interval, max_host_calls);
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

#[cfg(feature = "host")]
pub mod manifest {
  use crate::abi::{WasmConfigEntry, is_reserved_service_name};
  use crate::error::{WasmErrorContext, WasmHostError, WasmLifecycleStage};
  use crate::limits::WasmResourceProfile;
  use cordis_spec::ConfigValue;
  use serde::{Deserialize, Serialize};
  use std::collections::{BTreeMap, HashSet};

  pub use cordis_integrity::constant_time_eq_32;

  pub const WASM_MANIFEST_SIDECAR_EXT: &str = "postcard";
  pub const DEFAULT_MAX_SIDECAR_MANIFEST_BYTES: usize = 64 * 1024;

  macro_rules! opt_builders {
    ($($fn:ident($arg:ident: $ty:ty) => $f:ident = $v:expr;)*) => {
      $(pub fn $fn(mut self, $arg: $ty) -> Self { self.$f = $v; self })*
    };
  }
  macro_rules! set_builders {
    ($($fn:ident => $f:ident),+ $(,)?) => {
      $(pub fn $fn(mut self, items: impl IntoIterator<Item = impl Into<String>>) -> Self { self.$f.extend(items.into_iter().map(Into::into)); self })+
    };
  }

  fn inv(msg: impl Into<String>) -> WasmHostError {
    WasmHostError::InvalidManifest(msg.into())
  }

  pub use crate::wire::config::ConfigFieldType as WasmConfigFieldType;
  pub type WasmConfigFieldSchema = crate::wire::config::ConfigFieldSchema<ConfigValue>;
  pub type WasmConfigSchema = crate::wire::config::ConfigSchema<ConfigValue>;

  impl WasmConfigFieldSchema {
    fn has_non_null_default(&self) -> bool {
      self.default.as_ref().is_some_and(|v| !matches!(v, ConfigValue::Null))
    }
  }

  impl WasmConfigSchema {
    pub fn validate(&self) -> Result<(), WasmHostError> {
      for (field, spec) in &self.fields {
        if field.trim().is_empty() {
          return Err(inv("config_schema field name cannot be empty"));
        }
        if let Some(ref d) = spec.default
          && !matches_cv(d, spec.field_type)
        {
          return Err(inv(format!("config_schema field `{field}` default value expected {}, got {}", spec.field_type.as_str(), d.kind())));
        }
      }
      Ok(())
    }
    pub fn validate_config_value(&self, plugin: &str, config: Option<&ConfigValue>) -> Result<(), WasmHostError> {
      let check_req = |present: &dyn Fn(&str) -> bool| -> Result<(), WasmHostError> {
        for (f, s) in &self.fields {
          if s.required && !s.has_non_null_default() && !present(f) {
            return Err(inv(format!("wasm plugin `{plugin}`: missing required config field `{f}` (expected {})", s.field_type.as_str())));
          }
        }
        Ok(())
      };
      match config {
        None | Some(ConfigValue::Null) => check_req(&|_| false),
        Some(ConfigValue::Object(es)) => {
          check_req(&|f| !matches!(es.get(f), None | Some(ConfigValue::Null)))?;
          for (k, v) in es.as_slice() {
            if let Some(s) = self.fields.get(k) {
              if matches!(v, ConfigValue::Null) {
                if s.required && !s.has_non_null_default() {
                  return Err(inv(format!("wasm plugin `{plugin}`: required config field `{k}` cannot be null")));
                }
              } else if !matches_cv(v, s.field_type) {
                return Err(inv(format!("wasm plugin `{plugin}`: config field `{k}` expected {}, got {}", s.field_type.as_str(), v.kind())));
              }
            } else if self.strict {
              return Err(inv(format!("wasm plugin `{plugin}`: unknown config field `{k}` rejected by strict config_schema")));
            }
          }
          Ok(())
        }
        Some(o) => Err(inv(format!("wasm plugin `{plugin}`: config must be an object when `config_schema` is declared, got {}", o.kind()))),
      }
    }
    pub fn validate_config_entries(&self, plugin: &str, entries: &[WasmConfigEntry]) -> Result<(), WasmHostError> {
      let wrap = |e: WasmHostError| e.with_context(WasmErrorContext::new(plugin, WasmLifecycleStage::Init));
      if entries.is_empty() {
        return self.validate_config_value(plugin, None).map_err(wrap);
      }
      let decoded: StrictConfigValue = crate::wire::config::decode_config_entries(entries).map_err(|e| wrap(inv(format!("wasm plugin `{plugin}`: {e}"))))?;
      self.validate_config_value(plugin, Some(&decoded.0)).map_err(wrap)
    }
  }

  struct StrictConfigValue(ConfigValue);

  impl<'de> Deserialize<'de> for StrictConfigValue {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
      struct Visitor;
      impl<'de> serde::de::Visitor<'de> for Visitor {
        type Value = StrictConfigValue;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
          f.write_str("a configuration value")
        }
        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
          Ok(StrictConfigValue(ConfigValue::Null))
        }
        fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
          Ok(StrictConfigValue(ConfigValue::Bool(v)))
        }
        fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
          Ok(StrictConfigValue(ConfigValue::Int(v)))
        }
        fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
          Ok(StrictConfigValue(ConfigValue::Float(v)))
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
          Ok(StrictConfigValue(ConfigValue::String(v.to_owned())))
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
          let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0));
          while let Some(item) = seq.next_element::<StrictConfigValue>()? {
            out.push(item.0);
          }
          Ok(StrictConfigValue(ConfigValue::Array(out)))
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
          let cap = map.size_hint().unwrap_or(0);
          let mut seen = HashSet::with_capacity(cap);
          let mut pairs = Vec::with_capacity(cap);
          while let Some((key, val)) = map.next_entry::<String, StrictConfigValue>()? {
            if key.is_empty() {
              return Err(serde::de::Error::custom("empty config field key"));
            }
            if !seen.insert(key.clone()) {
              return Err(serde::de::Error::custom(format!("duplicate config field `{key}`")));
            }
            pairs.push((key, val.0));
          }
          Ok(StrictConfigValue(ConfigValue::object(pairs)))
        }
      }
      deserializer.deserialize_any(Visitor)
    }
  }
  fn matches_cv(v: &ConfigValue, t: WasmConfigFieldType) -> bool {
    match t {
      WasmConfigFieldType::String => matches!(v, ConfigValue::String(_)),
      WasmConfigFieldType::Int => matches!(v, ConfigValue::Int(_)),
      WasmConfigFieldType::Float | WasmConfigFieldType::Number => matches!(v, ConfigValue::Int(_) | ConfigValue::Float(_)),
      WasmConfigFieldType::Bool => matches!(v, ConfigValue::Bool(_)),
      WasmConfigFieldType::Array => matches!(v, ConfigValue::Array(_)),
      WasmConfigFieldType::Object => matches!(v, ConfigValue::Object(_)),
      WasmConfigFieldType::Any => true,
    }
  }

  #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(rename_all = "snake_case")]
  pub enum WasmWasiStdioMode {
    #[default]
    Drop,
    BoundedLogger,
  }

  #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(default, deny_unknown_fields)]
  pub struct WasmWasiPolicy {
    pub stdio_mode: WasmWasiStdioMode,
    pub allow_stdout: bool,
    pub allow_stderr: bool,
    pub env: BTreeMap<String, String>,
    pub args: Vec<String>,
    pub allow_wall_clock: bool,
    pub allow_monotonic_clock: bool,
    pub max_stdio_line_bytes: Option<usize>,
    pub max_stdio_buffer_bytes: Option<usize>,
  }
  impl WasmWasiPolicy {
    pub fn new() -> Self {
      Self::default()
    }
    pub fn bounded_logger() -> Self {
      Self { stdio_mode: WasmWasiStdioMode::BoundedLogger, allow_stdout: true, allow_stderr: true, ..Self::default() }
    }
    opt_builders! {
      with_stdio_mode(m: WasmWasiStdioMode) => stdio_mode = m;
      with_stdout(a: bool) => allow_stdout = a;
      with_stderr(a: bool) => allow_stderr = a;
      with_wall_clock(a: bool) => allow_wall_clock = a;
      with_monotonic_clock(a: bool) => allow_monotonic_clock = a;
      with_max_stdio_line_bytes(b: usize) => max_stdio_line_bytes = Some(b);
      with_max_stdio_buffer_bytes(b: usize) => max_stdio_buffer_bytes = Some(b);
    }
    pub fn with_env(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
      self.env.insert(k.into(), v.into());
      self
    }
    pub fn with_arg(mut self, a: impl Into<String>) -> Self {
      self.args.push(a.into());
      self
    }
    pub fn with_args(mut self, a: impl IntoIterator<Item = impl Into<String>>) -> Self {
      self.args.extend(a.into_iter().map(Into::into));
      self
    }
    pub const fn effective_allow_stdout(&self) -> bool {
      matches!(self.stdio_mode, WasmWasiStdioMode::BoundedLogger) && self.allow_stdout
    }
    pub const fn effective_allow_stderr(&self) -> bool {
      matches!(self.stdio_mode, WasmWasiStdioMode::BoundedLogger) && self.allow_stderr
    }
    pub fn validate(&self) -> Result<(), WasmHostError> {
      if self.max_stdio_line_bytes == Some(0) {
        return Err(inv("wasi.max_stdio_line_bytes must be greater than 0"));
      }
      if self.max_stdio_buffer_bytes == Some(0) {
        return Err(inv("wasi.max_stdio_buffer_bytes must be greater than 0"));
      }
      if let (Some(l), Some(b)) = (self.max_stdio_line_bytes, self.max_stdio_buffer_bytes)
        && l > b
      {
        return Err(inv("wasi.max_stdio_line_bytes cannot exceed wasi.max_stdio_buffer_bytes"));
      }
      for (k, v) in &self.env {
        if k.trim().is_empty() {
          return Err(inv("wasi.env key cannot be empty"));
        }
        if k.contains(['=', '\0']) {
          return Err(inv(format!("wasi.env key {k:?} cannot contain '=' or NUL")));
        }
        if v.contains('\0') {
          return Err(inv(format!("wasi.env value for key {k:?} cannot contain NUL")));
        }
      }
      if self.args.iter().any(|a| a.contains('\0')) {
        return Err(inv("wasi.args entry cannot contain NUL"));
      }
      Ok(())
    }
    #[allow(clippy::too_many_arguments)]
    pub fn clamp_to(&self, ceiling: &Self, out_c: bool, err_c: bool, env_c: bool, args_c: bool, wall_c: bool, mono_c: bool, max_env: usize, max_args: usize, line_c: usize, buf_c: usize) -> Self {
      const MAX_ITEM: usize = 4 * 1024;
      const MAX_TOTAL: usize = 64 * 1024;
      let clamp = |opt: Option<usize>, cap: usize| opt.map_or(cap, |v| v.min(cap));
      let is_log = matches!((ceiling.stdio_mode, self.stdio_mode), (WasmWasiStdioMode::BoundedLogger, WasmWasiStdioMode::BoundedLogger));
      let res_buf = clamp(self.max_stdio_buffer_bytes, clamp(ceiling.max_stdio_buffer_bytes, buf_c));
      let res_line = clamp(self.max_stdio_line_bytes, clamp(ceiling.max_stdio_line_bytes, line_c).min(res_buf));
      let mut env = BTreeMap::new();
      if env_c && max_env > 0 && !ceiling.env.is_empty() {
        let mut tot = 0usize;
        for (k, v) in self.env.iter().filter(|(k, v)| ceiling.env.contains_key(*k) && k.len() + v.len() <= MAX_ITEM) {
          if env.len() >= max_env {
            break;
          }
          let n = k.len().saturating_add(v.len());
          if tot.saturating_add(n) <= MAX_TOTAL {
            tot += n;
            env.insert(k.clone(), v.clone());
          }
        }
      }
      let mut args = Vec::new();
      if args_c && max_args > 0 && !ceiling.args.is_empty() {
        let allowed: HashSet<&str> = ceiling.args.iter().map(String::as_str).collect();
        let mut tot = 0usize;
        for a in self.args.iter().filter(|a| allowed.contains(a.as_str()) && a.len() <= MAX_ITEM) {
          if args.len() >= max_args {
            break;
          }
          if tot.saturating_add(a.len()) <= MAX_TOTAL {
            tot += a.len();
            args.push(a.clone());
          }
        }
      }
      Self {
        stdio_mode: if is_log { WasmWasiStdioMode::BoundedLogger } else { WasmWasiStdioMode::Drop },
        allow_stdout: is_log && self.allow_stdout && ceiling.allow_stdout && out_c,
        allow_stderr: is_log && self.allow_stderr && ceiling.allow_stderr && err_c,
        env,
        args,
        allow_wall_clock: self.allow_wall_clock && ceiling.allow_wall_clock && wall_c,
        allow_monotonic_clock: self.allow_monotonic_clock && ceiling.allow_monotonic_clock && mono_c,
        max_stdio_line_bytes: Some(res_line),
        max_stdio_buffer_bytes: Some(res_buf),
      }
    }
  }

  #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(default, deny_unknown_fields)]
  pub struct WasmManifestLimits {
    pub max_memory_bytes: Option<usize>,
    pub max_payload_bytes: Option<usize>,
    pub max_stdio_line_bytes: Option<usize>,
    pub max_stdio_buffer_bytes: Option<usize>,
    pub max_subscriptions: Option<usize>,
    pub max_provided_services: Option<usize>,
    pub max_event_hops: Option<u8>,
    pub max_routes_per_plugin: Option<usize>,
    pub max_head_hooks_per_plugin: Option<usize>,
    pub max_active_timers: Option<usize>,
    pub min_timer_interval_ms: Option<u64>,
    pub event_queue_capacity: Option<usize>,
    pub max_concurrent_instances: Option<usize>,
    pub prewarm_instances: Option<usize>,
    pub min_idle_instances: Option<usize>,
    pub max_table_elements: Option<u32>,
    pub max_instances: Option<usize>,
    pub max_tables: Option<usize>,
    pub max_memories: Option<usize>,
    pub init_fuel: Option<u64>,
    pub initial_fuel: Option<u64>,
    pub dispose_fuel: Option<u64>,
    pub epoch_deadline: Option<u64>,
  }
  impl WasmManifestLimits {
    pub fn validate(&self) -> Result<(), WasmHostError> {
      macro_rules! nz {
        ($($f:ident),+ $(,)?) => { $(if self.$f == Some(0) { return Err(inv(concat!("limits.", stringify!($f), " must be greater than 0"))); })+ };
      }
      nz!(
        max_memory_bytes, max_payload_bytes, max_stdio_line_bytes, max_stdio_buffer_bytes, max_head_hooks_per_plugin, event_queue_capacity, max_concurrent_instances, prewarm_instances,
        min_idle_instances, max_table_elements, max_instances, max_tables, max_memories, init_fuel, initial_fuel, dispose_fuel, epoch_deadline
      );
      for (pair, msg) in [
        ((self.max_stdio_line_bytes, self.max_stdio_buffer_bytes), "limits.max_stdio_line_bytes cannot exceed limits.max_stdio_buffer_bytes"),
        ((self.prewarm_instances, self.max_concurrent_instances), "limits.prewarm_instances cannot exceed limits.max_concurrent_instances"),
        ((self.min_idle_instances, self.max_concurrent_instances), "limits.min_idle_instances cannot exceed limits.max_concurrent_instances"),
      ] {
        if let (Some(a), Some(b)) = pair
          && a > b
        {
          return Err(inv(msg));
        }
      }
      Ok(())
    }
  }

  fn deserialize_hex_or_bytes<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    if !d.is_human_readable() {
      return Vec::<u8>::deserialize(d);
    }
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum HexOrBytes {
      Hex(String),
      Bytes(Vec<u8>),
    }
    match HexOrBytes::deserialize(d)? {
      HexOrBytes::Hex(s) => decode_hex_bytes(&s).map_err(serde::de::Error::custom),
      HexOrBytes::Bytes(b) => Ok(b),
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(deny_unknown_fields)]
  pub struct WasmManifestSignature {
    pub algorithm: String,
    #[serde(alias = "publicKey", deserialize_with = "deserialize_hex_or_bytes")]
    pub public_key: Vec<u8>,
    #[serde(deserialize_with = "deserialize_hex_or_bytes")]
    pub signature: Vec<u8>,
  }
  impl WasmManifestSignature {
    pub fn validate(&self) -> Result<(), WasmHostError> {
      if self.algorithm.trim().is_empty() {
        return Err(inv("signature.algorithm cannot be empty"));
      }
      if self.public_key.is_empty() {
        return Err(inv("signature.public_key cannot be empty"));
      }
      if self.signature.is_empty() {
        return Err(inv("signature.signature cannot be empty"));
      }
      Ok(())
    }
  }

  #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(default, deny_unknown_fields)]
  pub struct WasmPluginManifest {
    pub name: String,
    pub inject: HashSet<String>,
    pub allowed_events: HashSet<String>,
    pub allowed_outbound_hosts: HashSet<String>,
    pub allowed_env: HashSet<String>,
    pub allowed_kv_stores: HashSet<String>,
    pub allowed_variables: HashSet<String>,
    pub allowed_provides: HashSet<String>,
    pub fs_root: Option<String>,
    pub profile: Option<WasmResourceProfile>,
    pub limits: Option<WasmManifestLimits>,
    pub wasi: Option<WasmWasiPolicy>,
    pub config_schema: Option<WasmConfigSchema>,
    pub expected_sha256: Option<String>,
    pub expected_blake3: Option<String>,
    pub signature: Option<WasmManifestSignature>,
  }
  impl WasmPluginManifest {
    pub fn new(name: impl Into<String>) -> Self {
      Self { name: name.into(), ..Self::default() }
    }
    set_builders!(
      with_inject => inject,
      with_allowed_events => allowed_events,
      with_allowed_outbound_hosts => allowed_outbound_hosts,
      with_allowed_env => allowed_env,
      with_allowed_kv_stores => allowed_kv_stores,
      with_allowed_variables => allowed_variables,
      with_allowed_provides => allowed_provides,
    );
    opt_builders! {
      with_fs_root(r: impl Into<String>) => fs_root = Some(r.into());
      with_profile(p: WasmResourceProfile) => profile = Some(p);
      with_limits(l: WasmManifestLimits) => limits = Some(l);
      with_wasi(w: WasmWasiPolicy) => wasi = Some(w);
      with_config_schema(s: WasmConfigSchema) => config_schema = Some(s);
      with_expected_sha256(s: impl Into<String>) => expected_sha256 = Some(s.into());
      with_expected_blake3(s: impl Into<String>) => expected_blake3 = Some(s.into());
      with_signature(s: WasmManifestSignature) => signature = Some(s);
    }
    pub fn has_policy_overrides(&self) -> bool {
      !self.inject.is_empty()
        || !self.allowed_events.is_empty()
        || !self.allowed_outbound_hosts.is_empty()
        || !self.allowed_env.is_empty()
        || !self.allowed_kv_stores.is_empty()
        || !self.allowed_variables.is_empty()
        || !self.allowed_provides.is_empty()
        || self.fs_root.is_some()
        || self.profile.is_some()
        || self.limits.is_some()
        || self.wasi.is_some()
        || self.config_schema.is_some()
    }
    pub fn validate(&self) -> Result<(), WasmHostError> {
      for (set, msg) in [
        (&self.inject, "manifest inject service name cannot be empty"),
        (&self.allowed_events, "manifest allowed_events topic cannot be empty"),
        (&self.allowed_outbound_hosts, "manifest allowed_outbound_hosts entry cannot be empty"),
        (&self.allowed_env, "manifest allowed_env key cannot be empty"),
        (&self.allowed_kv_stores, "manifest allowed_kv_stores name cannot be empty"),
        (&self.allowed_variables, "manifest allowed_variables key cannot be empty"),
        (&self.allowed_provides, "manifest allowed_provides service name cannot be empty"),
      ] {
        if set.iter().any(|s| s.trim().is_empty()) {
          return Err(inv(msg));
        }
      }
      for svc in &self.allowed_provides {
        if is_reserved_service_name(svc) {
          return Err(inv(format!("manifest allowed_provides cannot include reserved host service {svc:?}")));
        }
      }
      if self.fs_root.as_deref().is_some_and(|r| r.trim().is_empty()) {
        return Err(inv("manifest fs_root cannot be empty"));
      }
      if let Some(ref l) = self.limits {
        l.validate()?;
      }
      if let Some(ref w) = self.wasi {
        w.validate()?;
      }
      if let Some(ref s) = self.config_schema {
        s.validate()?;
      }
      if let Some(ref h) = self.expected_sha256 {
        parse_sha256_hex(h)?;
      }
      if let Some(ref h) = self.expected_blake3 {
        parse_blake3_hex(h)?;
      }
      if let Some(ref s) = self.signature {
        s.validate()?;
      }
      Ok(())
    }
  }

  pub fn parse_blake3_hex(hex: &str) -> Result<cordis_integrity::Blake3Hash, WasmHostError> {
    let t = hex.trim();
    cordis_integrity::Blake3Hash::from_hex(t.strip_prefix("blake3:").unwrap_or(t)).map_err(|e| inv(format!("invalid expected_blake3: {e}")))
  }
  pub fn parse_sha256_hex(hex: &str) -> Result<[u8; 32], WasmHostError> {
    let t = hex.trim();
    cordis_integrity::codec::decode_hex_array::<32>(t.strip_prefix("sha256:").unwrap_or(t)).map_err(|e| inv(format!("invalid expected_sha256: {e}")))
  }
  pub fn format_sha256_hex(digest: &[u8; 32]) -> String {
    cordis_integrity::codec::encode_hex_lower(digest)
  }
  pub fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, WasmHostError> {
    let t = hex.trim();
    if t.is_empty() {
      return Err(inv("hex byte field must be a non-empty even-length hex string"));
    }
    cordis_integrity::codec::decode_hex_bytes(t).map_err(|e| inv(format!("invalid hex byte field: {e}")))
  }

  #[cfg(not(target_arch = "wasm32"))]
  mod sidecar_io {
    use super::{DEFAULT_MAX_SIDECAR_MANIFEST_BYTES, WASM_MANIFEST_SIDECAR_EXT, WasmPluginManifest, inv};
    use crate::abi::decode_postcard;
    use crate::error::WasmHostError;
    use crate::safe_open::{SafeOpenOptions, open_dir_nofollow, open_file_leaf_nofollow, open_file_nofollow_in_dir};
    use cap_std::fs::Dir as CapDir;
    use std::io::{self, Read as _};
    use std::path::{Path, PathBuf};

    fn sidecar_candidates(p: &Path) -> (PathBuf, Option<PathBuf>) {
      let mut os = p.as_os_str().to_os_string();
      os.push(".");
      os.push(WASM_MANIFEST_SIDECAR_EXT);
      let alt = p.file_stem().and_then(|s| s.to_str()).map(|s| p.with_file_name(format!("{s}.manifest.{WASM_MANIFEST_SIDECAR_EXT}")));
      (PathBuf::from(os), alt)
    }
    pub fn find_wasm_sidecar_manifest(p: &Path) -> Option<PathBuf> {
      let ok = |x: &Path| x.is_file() || std::fs::symlink_metadata(x).is_ok_and(|m| !m.is_dir());
      let (direct, alt) = sidecar_candidates(p);
      if ok(&direct) { Some(direct) } else { alt.filter(|x| ok(x)) }
    }
    fn read_open_regular_file_bounded(file: std::fs::File, path: &Path, max_bytes: usize) -> Result<Vec<u8>, WasmHostError> {
      let io_err = |source| WasmHostError::Io { path: path.to_path_buf(), source };
      let meta = file.metadata().map_err(io_err)?;
      if !meta.is_file() {
        return Err(io_err(io::Error::new(io::ErrorKind::InvalidInput, format!("path {} is not a regular file", path.display()))));
      }
      let len = meta.len();
      if len > max_bytes as u64 {
        return Err(WasmHostError::FileTooLarge { path: path.to_path_buf(), actual_bytes: len, max_bytes });
      }
      let mut buf = Vec::with_capacity(usize::try_from(len).unwrap_or(max_bytes).min(max_bytes));
      file.take((max_bytes as u64).saturating_add(1)).read_to_end(&mut buf).map_err(io_err)?;
      if buf.len() > max_bytes {
        return Err(WasmHostError::FileTooLarge { path: path.to_path_buf(), actual_bytes: buf.len() as u64, max_bytes });
      }
      Ok(buf)
    }
    pub fn read_regular_file_relative_bounded_io(anchor: &CapDir, rel: &Path, display_path: &Path, max_bytes: usize) -> Result<Vec<u8>, WasmHostError> {
      let file = open_file_nofollow_in_dir(anchor, rel, SafeOpenOptions::read_only()).map_err(|source| WasmHostError::Io { path: display_path.to_path_buf(), source })?;
      read_open_regular_file_bounded(file, display_path, max_bytes)
    }
    pub fn read_regular_file_bounded_io(path: &Path, max_bytes: usize) -> Result<Vec<u8>, WasmHostError> {
      let file = open_file_leaf_nofollow(path, SafeOpenOptions::read_only()).map_err(|source| WasmHostError::Io { path: path.to_path_buf(), source })?;
      read_open_regular_file_bounded(file, path, max_bytes)
    }
    pub(super) fn open_dir_leaf_nofollow(path: &Path) -> io::Result<CapDir> {
      if path.as_os_str().is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "directory path cannot be empty"));
      }
      let Some(leaf) = path.file_name() else {
        return open_dir_nofollow(path);
      };
      let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
      };
      let canon_parent = std::fs::canonicalize(parent)?;
      let parent_dir = CapDir::open_ambient_dir(&canon_parent, cap_std::ambient_authority())?;
      #[cfg(unix)]
      {
        use cap_std::fs::OpenOptionsExt as _;
        let mut opts = cap_std::fs::OpenOptions::new();
        opts.read(true).custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY);
        match parent_dir.open_with(leaf, &opts) {
          Ok(f) => Ok(CapDir::from_std_file(f.into_std())),
          Err(e) if e.kind() != io::ErrorKind::NotFound && parent_dir.symlink_metadata(leaf).is_ok_and(|m| m.file_type().is_symlink()) => Err(io::Error::from_raw_os_error(libc::ELOOP)),
          Err(e) => Err(e),
        }
      }
      #[cfg(windows)]
      {
        use cap_std::fs::OpenOptionsExt as _;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        let mut opts = cap_std::fs::OpenOptions::new();
        opts.read(true).custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
        let f = parent_dir.open_with(leaf, &opts)?;
        let m = f.metadata()?;
        if m.file_type().is_symlink() {
          return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("symlink directory rejected: {}", path.display())));
        }
        if !m.is_dir() {
          return Err(io::Error::new(io::ErrorKind::NotADirectory, format!("not a directory: {}", path.display())));
        }
        Ok(CapDir::from_std_file(f.into_std()))
      }
      #[cfg(not(any(unix, windows)))]
      {
        let _ = (parent_dir, leaf);
        Err(io::Error::new(io::ErrorKind::Unsupported, "atomic symlink-safe open unsupported"))
      }
    }
    fn decode_and_validate_sidecar(bytes: &[u8], path: &Path) -> Result<WasmPluginManifest, WasmHostError> {
      let manifest: WasmPluginManifest = decode_postcard(bytes).map_err(|e| inv(format!("failed to decode postcard wasm sidecar manifest {}: {e}", path.display())))?;
      manifest.validate().map_err(|e| inv(format!("invalid wasm sidecar manifest {}: {e}", path.display())))?;
      Ok(manifest)
    }
    pub fn load_wasm_sidecar_manifest_confined(wasm_path: &Path, base_dir: Option<&Path>, max_bytes: usize) -> Result<Option<(PathBuf, WasmPluginManifest)>, WasmHostError> {
      if let Some(base) = base_dir {
        let anchor = open_dir_nofollow(base).map_err(|e| WasmHostError::CapabilityDenied(format!("failed to open wasm sidecar base directory {}: {e}", base.display())))?;
        let raw_rel = if !wasm_path.is_absolute() {
          wasm_path
        } else {
          wasm_path.strip_prefix(base).map_err(|_| WasmHostError::CapabilityDenied(format!("wasm sidecar path {} escapes base directory {}", wasm_path.display(), base.display())))?
        };
        let rel_wasm = crate::normalize_confined_rel(raw_rel, wasm_path, base, "sidecar", "base directory")?;
        let (direct, alt) = sidecar_candidates(&rel_wasm);
        for rel_cand in std::iter::once(direct).chain(alt) {
          let display = base.join(&rel_cand);
          match read_regular_file_relative_bounded_io(&anchor, &rel_cand, &display, max_bytes) {
            Ok(bytes) => return Ok(Some((display.clone(), decode_and_validate_sidecar(&bytes, &display)?))),
            Err(WasmHostError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => continue,
            Err(e @ WasmHostError::FileTooLarge { .. }) => return Err(e),
            Err(WasmHostError::Io { source, .. }) if crate::is_symlink_io_error(&source) => {
              return Err(WasmHostError::CapabilityDenied(format!("symlink rejected for wasm sidecar manifest {} within base directory {}: {source}", display.display(), base.display())));
            }
            Err(WasmHostError::Io { source, .. }) => return Err(inv(format!("failed to read wasm sidecar manifest {}: {source}", display.display()))),
            Err(other) => return Err(other),
          }
        }
        return Ok(None);
      }
      let (direct, alt) = sidecar_candidates(wasm_path);
      let mut sidecar = None;
      for c in std::iter::once(direct).chain(alt) {
        match std::fs::symlink_metadata(&c) {
          Ok(_) => {
            sidecar = Some(c);
            break;
          }
          Err(e) if e.kind() == io::ErrorKind::NotFound => {}
          Err(e) => return Err(inv(format!("failed to inspect wasm sidecar manifest {}: {e}", c.display()))),
        }
      }
      let Some(sp) = sidecar else { return Ok(None) };
      let bytes = read_regular_file_bounded_io(&sp, max_bytes).map_err(|e| match e {
        WasmHostError::FileTooLarge { .. } => e,
        WasmHostError::Io { source, .. } => inv(format!("failed to read wasm sidecar manifest {}: {source}", sp.display())),
        o => o,
      })?;
      let manifest = decode_and_validate_sidecar(&bytes, &sp)?;
      Ok(Some((sp, manifest)))
    }
    pub fn load_wasm_sidecar_manifest(wasm_path: &Path) -> Result<Option<(PathBuf, WasmPluginManifest)>, WasmHostError> {
      load_wasm_sidecar_manifest_confined(wasm_path, None, DEFAULT_MAX_SIDECAR_MANIFEST_BYTES)
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  use sidecar_io::open_dir_leaf_nofollow;
  #[cfg(not(target_arch = "wasm32"))]
  pub use sidecar_io::{find_wasm_sidecar_manifest, load_wasm_sidecar_manifest, load_wasm_sidecar_manifest_confined, read_regular_file_bounded_io, read_regular_file_relative_bounded_io};

  pub mod signature {
    use super::{WasmManifestSignature, WasmPluginManifest};
    use crate::error::WasmHostError;
    use cordis_integrity::{Blake3Hash, Blake3Hasher, IntegrityError, MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature, SignedEnvelope, TrustStore, blake3_hash, sidecar_path_for, sign_digest};
    use cordis_spec::ConfigValue;
    use postcard::ser_flavors::Flavor;
    use serde::{Deserialize, Serialize};
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::{Path, PathBuf};
    #[cfg(not(target_arch = "wasm32"))]
    use std::sync::Arc;

    pub const WASM_SIGNATURE_ENVELOPE_VERSION: u16 = 1;
    pub const WASM_SIGNATURE_CONTEXT: &[u8] = b"cordis:wasm:plugin:v1";
    pub const WASM_SIGNATURE_SIDECAR_EXT: &str = "sig";
    const SIGNING_PAYLOAD_DOMAIN: &[u8] = b"cordis:wasm:sig-envelope:v1\0";
    const MANIFEST_DOMAIN_V2: &[u8] = b"cordis:wasm:manifest-sig:v2\0";

    fn sig_err(e: impl std::fmt::Display) -> WasmHostError {
      WasmHostError::InvalidSignatureEnvelope { reason: e.to_string() }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
    pub enum WasmTrustPolicy {
      #[default]
      Strict,
      AllowUnsigned,
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct VerifiedWasmArtifact {
      pub digest: Blake3Hash,
      pub signer_key_id: Option<Blake3Hash>,
    }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct WasmSignatureEnvelope {
      pub version: u16,
      pub key_id: Blake3Hash,
      pub artifact_digest: Blake3Hash,
      pub plugin_name: Option<String>,
      pub signature: MlDsa65Signature,
    }
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct WasmTrustStore {
      inner: TrustStore,
    }

    impl std::ops::Deref for WasmTrustStore {
      type Target = TrustStore;
      #[inline]
      fn deref(&self) -> &Self::Target {
        &self.inner
      }
    }

    impl std::ops::DerefMut for WasmTrustStore {
      #[inline]
      fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
      }
    }

    impl WasmSignatureEnvelope {
      pub fn signing_payload(v: u16, key_id: &Blake3Hash, digest: &Blake3Hash, name: Option<&str>) -> Blake3Hash {
        let mut h = Blake3Hasher::new();
        h.update(SIGNING_PAYLOAD_DOMAIN).update(&v.to_le_bytes()).update(key_id.as_bytes()).update(digest.as_bytes());
        match name {
          Some(s) => {
            h.update(&[1]).update_len_prefixed(s.as_bytes());
          }
          None => {
            h.update(&[0]);
          }
        }
        h.finalize()
      }
      fn to_envelope(&self) -> SignedEnvelope<(Blake3Hash, Option<String>)> {
        SignedEnvelope { version: self.version, key_id: self.key_id, body: (self.artifact_digest, self.plugin_name.clone()), signature: self.signature.clone() }
      }
      fn from_envelope(env: SignedEnvelope<(Blake3Hash, Option<String>)>) -> Self {
        Self { version: env.version, key_id: env.key_id, artifact_digest: env.body.0, plugin_name: env.body.1, signature: env.signature }
      }
      fn sign_with(sk: &MlDsa65SecretKey, wasm: &[u8], plugin_name: Option<String>, det: bool) -> Result<Self, WasmHostError> {
        SignedEnvelope::sign_with(
          sk,
          WASM_SIGNATURE_ENVELOPE_VERSION,
          (blake3_hash(wasm), plugin_name),
          |v, key_id, (digest, name)| Self::signing_payload(v, key_id, digest, name.as_deref()),
          WASM_SIGNATURE_CONTEXT,
          det,
        )
        .map(Self::from_envelope)
        .map_err(sig_err)
      }
      #[cfg(not(target_arch = "wasm32"))]
      pub fn sign(sk: &MlDsa65SecretKey, wasm: &[u8], plugin_name: Option<String>) -> Result<Self, WasmHostError> {
        Self::sign_with(sk, wasm, plugin_name, false)
      }
      pub fn sign_deterministic(sk: &MlDsa65SecretKey, wasm: &[u8], plugin_name: Option<String>) -> Result<Self, WasmHostError> {
        Self::sign_with(sk, wasm, plugin_name, true)
      }
      pub fn to_postcard(&self) -> Result<Vec<u8>, WasmHostError> {
        self.to_envelope().to_postcard().map_err(sig_err)
      }
      pub fn from_postcard(bytes: &[u8]) -> Result<Self, WasmHostError> {
        SignedEnvelope::<(Blake3Hash, Option<String>)>::from_postcard(bytes, WASM_SIGNATURE_ENVELOPE_VERSION, "signature envelope").map(Self::from_envelope).map_err(sig_err)
      }
      pub fn sidecar_path_for(wasm_path: &Path) -> PathBuf {
        sidecar_path_for(wasm_path, WASM_SIGNATURE_SIDECAR_EXT)
      }
    }

    impl WasmTrustStore {
      pub fn new() -> Self {
        Self::default()
      }
      pub fn with_key(mut self, pk: MlDsa65PublicKey) -> Self {
        let _ = self.inner.insert(pk);
        self
      }
      pub fn extend_from(&mut self, other: Self) {
        self.inner.extend_from(other.inner);
      }
      pub fn from_postcard(bytes: &[u8]) -> Result<Self, WasmHostError> {
        TrustStore::from_postcard(bytes).map(|inner| Self { inner }).map_err(sig_err)
      }
      pub const DEFAULT_MAX_TRUST_STORE_FILE_BYTES: usize = 64 * 1024;
      pub const DEFAULT_MAX_TRUST_STORE_DIR_FILES: usize = 256;

      #[cfg(not(target_arch = "wasm32"))]
      pub fn load_from_path(path: &Path) -> Result<Self, WasmHostError> {
        let io = |p: &Path, source| WasmHostError::Io { path: p.to_path_buf(), source };
        let meta = std::fs::symlink_metadata(path).map_err(|e| io(path, e))?;
        if meta.file_type().is_symlink() {
          return Err(io(path, std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("trust key path {} must not be a symlink", path.display()))));
        }
        if meta.is_file() {
          let bytes = super::read_regular_file_bounded_io(path, Self::DEFAULT_MAX_TRUST_STORE_FILE_BYTES)?;
          return Self::from_postcard(&bytes);
        }
        if meta.is_dir() {
          let cap_dir = super::open_dir_leaf_nofollow(path).map_err(|e| io(path, e))?;
          let mut names = Vec::new();
          for (seen, entry) in cap_dir.entries().map_err(|e| io(path, e))?.enumerate() {
            if seen >= Self::DEFAULT_MAX_TRUST_STORE_DIR_FILES {
              return Err(sig_err(format!("trust key directory {} exceeds maximum entry limit ({})", path.display(), Self::DEFAULT_MAX_TRUST_STORE_DIR_FILES)));
            }
            let entry = entry.map_err(|e| io(path, e))?;
            let name = entry.file_name();
            let p = path.join(&name);
            let ok = name.to_str().is_some_and(|n| {
              let l = n.to_ascii_lowercase();
              l.ends_with(".pk") || l.ends_with(".pub") || l.ends_with(".trust.postcard")
            });
            if !ok {
              continue;
            }
            let ft = entry.file_type().map_err(|e| io(&p, e))?;
            if ft.is_dir() {
              continue;
            }
            if ft.is_symlink() {
              return Err(io(&p, std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("trust key path {} must be a regular file, not a symlink", p.display()))));
            }
            names.push(name);
          }
          names.sort();
          let mut store = Self::new();
          for name in names {
            let p = path.join(&name);
            let bytes = super::read_regular_file_relative_bounded_io(&cap_dir, Path::new(&name), &p, Self::DEFAULT_MAX_TRUST_STORE_FILE_BYTES)?;
            store.extend_from(Self::from_postcard(&bytes)?);
          }
          return Ok(store);
        }
        Err(sig_err(format!("trust key path {} is neither a regular file nor a directory", path.display())))
      }
      pub fn verify_envelope(&self, wasm: &[u8], env: &WasmSignatureEnvelope, expected_name: Option<&str>) -> Result<VerifiedWasmArtifact, WasmHostError> {
        self.verify_envelope_with_digest(blake3_hash(wasm), env, expected_name)
      }
      pub fn verify_envelope_with_digest(&self, actual: Blake3Hash, env: &WasmSignatureEnvelope, expected_name: Option<&str>) -> Result<VerifiedWasmArtifact, WasmHostError> {
        if env.version != WASM_SIGNATURE_ENVELOPE_VERSION {
          return Err(sig_err(format!("unsupported signature envelope version {} (expected {WASM_SIGNATURE_ENVELOPE_VERSION})", env.version)));
        }
        if actual != env.artifact_digest {
          return Err(WasmHostError::DigestMismatch { expected: env.artifact_digest, actual });
        }
        env
          .to_envelope()
          .verify_with_trust_store(
            WASM_SIGNATURE_ENVELOPE_VERSION,
            &self.inner,
            |v, key_id, (digest, name)| WasmSignatureEnvelope::signing_payload(v, key_id, digest, name.as_deref()),
            WASM_SIGNATURE_CONTEXT,
            "signature envelope",
          )
          .map_err(|err| match err {
            IntegrityError::RevokedKey(key_id) => WasmHostError::RevokedKey { key_id },
            IntegrityError::UntrustedKey(key_id) => WasmHostError::UntrustedKey { key_id },
            IntegrityError::VerificationFailed => WasmHostError::InvalidSignature { key_id: env.key_id },
            other => sig_err(other),
          })?;
        if let Some(exp) = expected_name
          && env.plugin_name.as_deref() != Some(exp)
        {
          return Err(WasmHostError::PluginNameMismatch { expected: exp.to_owned(), actual: env.plugin_name.clone() });
        }
        Ok(VerifiedWasmArtifact { digest: actual, signer_key_id: Some(env.key_id) })
      }
    }

    #[derive(Serialize)]
    enum CanonicalConfigValue<'a> {
      Null,
      Bool(bool),
      Int(i64),
      Float(u64),
      String(&'a str),
      Array(Vec<CanonicalConfigValue<'a>>),
      Object(BTreeMap<&'a str, CanonicalConfigValue<'a>>),
    }
    impl<'a> CanonicalConfigValue<'a> {
      fn from_value(v: &'a ConfigValue) -> Self {
        match v {
          ConfigValue::Null => Self::Null,
          ConfigValue::Bool(b) => Self::Bool(*b),
          ConfigValue::Int(i) => Self::Int(*i),
          ConfigValue::Float(f) => Self::Float(if *f == 0.0 {
            0.0f64.to_bits()
          } else if f.is_nan() {
            f64::NAN.to_bits()
          } else {
            f.to_bits()
          }),
          ConfigValue::String(s) => Self::String(s.as_str()),
          ConfigValue::Array(items) => Self::Array(items.iter().map(Self::from_value).collect()),
          ConfigValue::Object(obj) => Self::Object(obj.iter().map(|(k, v)| (k.as_str(), Self::from_value(v))).collect()),
        }
      }
    }

    struct Blake3Flavor(Blake3Hasher);

    impl Flavor for Blake3Flavor {
      type Output = Blake3Hash;

      #[inline]
      fn try_push(&mut self, data: u8) -> Result<(), postcard::Error> {
        self.0.update(&[data]);
        Ok(())
      }

      #[inline]
      fn try_extend(&mut self, data: &[u8]) -> Result<(), postcard::Error> {
        self.0.update(data);
        Ok(())
      }

      #[inline]
      fn finalize(self) -> Result<Self::Output, postcard::Error> {
        Ok(self.0.finalize())
      }
    }

    pub fn manifest_signing_payload(key_id: &Blake3Hash, digest: &Blake3Hash, m: &WasmPluginManifest) -> Blake3Hash {
      fn sorted_set(s: &std::collections::HashSet<String>) -> BTreeSet<&str> {
        s.iter().map(String::as_str).collect()
      }
      let wasi = m
        .wasi
        .as_ref()
        .map(|w| (w.stdio_mode, w.allow_stdout, w.allow_stderr, w.allow_wall_clock, w.allow_monotonic_clock, w.max_stdio_line_bytes, w.max_stdio_buffer_bytes, &w.env, w.args.as_slice()));
      let config_schema = m.config_schema.as_ref().map(|s| {
        let fields: BTreeMap<&str, _> = s.fields.iter().map(|(k, f)| (k.as_str(), (f.field_type, f.required, f.secret, f.default.as_ref().map(CanonicalConfigValue::from_value)))).collect();
        (s.strict, fields)
      });
      let payload = (
        key_id,
        digest,
        m.name.as_str(),
        sorted_set(&m.inject),
        sorted_set(&m.allowed_events),
        sorted_set(&m.allowed_outbound_hosts),
        sorted_set(&m.allowed_env),
        sorted_set(&m.allowed_kv_stores),
        sorted_set(&m.allowed_variables),
        sorted_set(&m.allowed_provides),
        m.fs_root.as_deref(),
        m.profile,
        m.limits.as_ref(),
        wasi,
        config_schema,
      );
      let mut h = Blake3Hasher::new();
      h.update(MANIFEST_DOMAIN_V2);
      postcard::serialize_with_flavor(&payload, Blake3Flavor(h)).expect("canonical manifest payload serializes")
    }
    fn sign_manifest_with(sk: &MlDsa65SecretKey, wasm: &[u8], m: &WasmPluginManifest, det: bool) -> Result<WasmManifestSignature, WasmHostError> {
      let pk = sk.public_key();
      let p = manifest_signing_payload(&pk.key_id(), &blake3_hash(wasm), m);
      let sig = sign_digest(sk, &p, WASM_SIGNATURE_CONTEXT, det).map_err(sig_err)?;
      Ok(WasmManifestSignature { algorithm: "ml-dsa-65".into(), public_key: pk.to_bytes().to_vec(), signature: sig.as_bytes().to_vec() })
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn sign_manifest_ml_dsa_65_signature(sk: &MlDsa65SecretKey, wasm: &[u8], m: &WasmPluginManifest) -> Result<WasmManifestSignature, WasmHostError> {
      sign_manifest_with(sk, wasm, m, false)
    }
    pub fn sign_manifest_ml_dsa_65_signature_deterministic(sk: &MlDsa65SecretKey, wasm: &[u8], m: &WasmPluginManifest) -> Result<WasmManifestSignature, WasmHostError> {
      sign_manifest_with(sk, wasm, m, true)
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn ml_dsa_65_signature_verifier(store: Arc<WasmTrustStore>) -> crate::loader::WasmSignatureVerifier {
      Arc::new(move |w, m, s| verify_manifest_ml_dsa_65_signature(w, m, s, Some(&store)))
    }
    pub fn verify_manifest_ml_dsa_65_signature(wasm: &[u8], m: &WasmPluginManifest, s: &WasmManifestSignature, store: Option<&WasmTrustStore>) -> Result<(), String> {
      verify_manifest_ml_dsa_65_signature_with_digest(blake3_hash(wasm), m, s, store).map(|_| ())
    }
    pub fn verify_manifest_ml_dsa_65_signature_with_digest(digest: Blake3Hash, m: &WasmPluginManifest, ms: &WasmManifestSignature, store: Option<&WasmTrustStore>) -> Result<Blake3Hash, String> {
      if !ms.algorithm.eq_ignore_ascii_case("ml-dsa-65") {
        return Err(format!("unsupported signature algorithm {:?} (expected \"ml-dsa-65\")", ms.algorithm));
      }
      let pk = MlDsa65PublicKey::try_from_slice(&ms.public_key).map_err(|e| format!("invalid ML-DSA-65 public key: {e}"))?;
      let key_id = pk.key_id();
      let verify_pk = match store {
        Some(s) => s.resolve_key(&key_id).map_err(|err| match err {
          cordis_integrity::IntegrityError::RevokedKey(id) => format!("revoked ML-DSA-65 signing key {id}"),
          cordis_integrity::IntegrityError::UntrustedKey(id) => format!("untrusted ML-DSA-65 signing key {id}"),
          other => other.to_string(),
        })?,
        None => &pk,
      };
      let sig = MlDsa65Signature::try_from_slice(&ms.signature).map_err(|e| format!("invalid ML-DSA-65 signature: {e}"))?;
      let payload = manifest_signing_payload(&key_id, &digest, m);
      verify_pk.verify_strict(payload.as_bytes(), &sig, WASM_SIGNATURE_CONTEXT).map_err(|_| format!("ML-DSA-65 signature verification failed for key {key_id}"))?;
      Ok(key_id)
    }
    pub fn blake3_hex(data: &[u8]) -> String {
      blake3_hash(data).to_hex()
    }
  }
}
