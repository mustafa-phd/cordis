//! Minimal Wasmtime Component Model byte-bus host runtime for Cordis (`cordis:plugin@1.0.0`).

#![forbid(unsafe_code)]
#![recursion_limit = "256"]
#![cfg_attr(not(any(feature = "std", feature = "host", all(feature = "safe-open", not(target_arch = "wasm32")))), no_std)]

extern crate alloc;

#[cfg(feature = "host")]
macro_rules! opt_builders {
  ($($fn:ident($arg:ident: $ty:ty) => $f:ident = $v:expr;)*) => {
    $(pub fn $fn(mut self, $arg: $ty) -> Self { self.$f = $v; self })*
  };
}

#[cfg(all(feature = "bridges", not(target_arch = "wasm32")))]
pub mod bridges;
#[cfg(not(feature = "host"))]
pub use wire::HostLogLevel;
pub use wire::config::WireConfigValue;
pub use wire::services::server::{HttpRequestBodyCloseRequest, HttpRequestBodyCloseResponse, HttpRequestBodyReadRequest, HttpRequestBodyReadResponse, HttpStreamingRequestEnvelope};

#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
pub use cordis_fs::safe_open;

#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
fn normalize_confined_rel(raw_rel: &std::path::Path, path: &std::path::Path, root: &std::path::Path, kind: &str, root_label: &str) -> Result<std::path::PathBuf, WasmHostError> {
  let rel = cordis_fs::normalize_confined_rel_path(raw_rel).ok_or_else(|| WasmHostError::CapabilityDenied(format!("wasm {kind} path {} escapes {root_label} {}", path.display(), root.display())))?;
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
    CapabilitySource, OutboundHostMatcher, WasmCapabilityCeilingPolicy, WasmCapabilitySet, WasmEvent, WasmRpcCallerContext, WasmRpcService, WasmStoreState, Wire, format_capability_denial,
    format_capability_denial_with_source,
  };
}
#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
pub mod loader {
  pub use crate::runtime::{
    CompileOptions, CompiledWasmPlugin, ComponentOptions, WasmComponentWorld, WasmPluginHandle, WasmPluginHandleSlot, WasmPluginHealth, WasmPluginLoader, WasmPluginMetricsSnapshot,
    WasmPluginObserver, WasmSource, validate_fs_root, validate_wasm_component_header,
  };
  #[cfg(feature = "wasi-http")]
  pub use crate::runtime::{WasiHttpIncomingRequestData, WasiHttpOutgoingResponseData};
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

  #[inline]
  fn ends_with_ascii_ci(s: &str, suffix: &str) -> bool {
    let (sb, xb) = (s.as_bytes(), suffix.as_bytes());
    sb.len() >= xb.len() && sb[sb.len() - xb.len()..].eq_ignore_ascii_case(xb)
  }

  pub fn find_forbidden_native_extension(path: &str) -> Option<&'static str> {
    let clean = strip_query_and_fragment(path).trim();
    FORBIDDEN_NATIVE_EXTENSIONS.iter().copied().find(|ext| ends_with_ascii_ci(clean, ext))
  }

  #[inline]
  pub fn is_forbidden_native_extension(path: &str) -> bool {
    find_forbidden_native_extension(path).is_some()
  }

  #[inline]
  pub fn is_wasm_path(path: &str) -> bool {
    ends_with_ascii_ci(strip_query_and_fragment(path).trim(), ".wasm")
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
  pub use crate::wire::HostLogLevel;
  pub use crate::wire::HostLogLevel as WasmLogLevel;
  pub use crate::wire::config::WireConfigValue;

  pub const RESERVED_INTERNAL_SERVICE_PREFIX: &str = "__cordis_";

  pub fn is_reserved_service_name(name: &str) -> bool {
    let trimmed = name.trim();
    matches!(trimmed, "env" | "fs" | "http" | "kv" | "logger" | "server" | "ssr" | "timer" | "variables") || trimmed.starts_with(RESERVED_INTERNAL_SERVICE_PREFIX)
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
    opt_builders! {
      with_event(e: impl Into<String>) => event_name = Some(e.into());
      with_trap(t: WasmTrapKind) => trap = Some(t);
      with_stderr_excerpt(s: impl Into<String>) => stderr_excerpt = Some(s.into());
    }
  }

  macro_rules! define_wasm_host_error {
    (|$f:ident| $($(#[$meta:meta])* $variant:ident $fields:tt => $pat:pat => $fmt:expr;)+) => {
      #[derive(Debug)]
      pub enum WasmHostError {
        $($(#[$meta])* $variant $fields,)+
      }
      impl fmt::Display for WasmHostError {
        fn fmt(&self, $f: &mut fmt::Formatter<'_>) -> fmt::Result {
          match self { $($(#[$meta])* $pat => $fmt,)+ }
        }
      }
    };
  }

  define_wasm_host_error! {
    |f|
    NativeAddonForbidden { path: PathBuf } => Self::NativeAddonForbidden { path } => write!(f, "native addon plugin loading is forbidden (use sandboxed .wasm components): {}", path.display());
    InvalidArtifact { message: String } => Self::InvalidArtifact { message } => write!(f, "invalid wasm artifact: {message}");
    UnsupportedCoreModule { path: Option<PathBuf> } => Self::UnsupportedCoreModule { path } => match path {
      Some(p) => write!(f, "unsupported core WebAssembly 1.0 module {}: Cordis requires a WebAssembly Component Model binary", p.display()),
      None => f.write_str("unsupported core WebAssembly 1.0 module: Cordis requires a WebAssembly Component Model binary"),
    };
    Io { path: PathBuf, source: std::io::Error } => Self::Io { path, source } => write!(f, "failed to read wasm artifact {}: {source}", path.display());
    FileTooLarge { path: PathBuf, actual_bytes: u64, max_bytes: usize } => Self::FileTooLarge { path, actual_bytes, max_bytes } => write!(f, "wasm artifact {} ({actual_bytes} bytes) exceeds maximum allowed size ({max_bytes} bytes)", path.display());
    PayloadTooLarge { actual_bytes: usize, max_bytes: usize } => Self::PayloadTooLarge { actual_bytes, max_bytes } => write!(f, "wasm payload ({actual_bytes} bytes) exceeds maximum allowed size ({max_bytes} bytes)");
    Postcard(postcard::Error) => Self::Postcard(e) => write!(f, "postcard codec error: {e}");
    #[cfg(not(target_arch = "wasm32"))]
    Wasmtime(wasmtime::Error) => Self::Wasmtime(e) => write!(f, "wasmtime runtime error: {e}");
    GuestError(String) => Self::GuestError(m) => write!(f, "wasm guest error: {m}");
    CallTimedOut { timeout: Duration } => Self::CallTimedOut { timeout } => write!(f, "wasm call timed out after {}ms", timeout.as_millis());
    CapabilityDenied(String) => Self::CapabilityDenied(m) => write!(f, "capability denied: {m}");
    InvalidManifest(String) => Self::InvalidManifest(m) => write!(f, "invalid wasm plugin manifest: {m}");
    IntegrityMismatch { plugin_name: String, reason: String } => Self::IntegrityMismatch { plugin_name, reason } => write!(f, "integrity verification failed for plugin \"{plugin_name}\": {reason}");
    MissingSignature { path: PathBuf } => Self::MissingSignature { path } => write!(f, "missing detached ML-DSA-65 signature sidecar: {}", path.display());
    InvalidSignatureEnvelope { reason: String } => Self::InvalidSignatureEnvelope { reason } => write!(f, "invalid ML-DSA-65 signature envelope: {reason}");
    RevokedKey { key_id: Blake3Hash } => Self::RevokedKey { key_id } => write!(f, "revoked ML-DSA-65 signing key: {key_id}");
    UntrustedKey { key_id: Blake3Hash } => Self::UntrustedKey { key_id } => write!(f, "untrusted ML-DSA-65 signing key: {key_id}");
    SignatureNotYetValid { key_id: Blake3Hash, not_before: u64, now: u64 } => Self::SignatureNotYetValid { key_id, not_before, now } => write!(f, "ML-DSA-65 signature for key {key_id} is not yet valid: not_before {not_before}, now {now}");
    SignatureExpired { key_id: Blake3Hash, expires_at: u64, now: u64 } => Self::SignatureExpired { key_id, expires_at, now } => write!(f, "ML-DSA-65 signature for key {key_id} is expired: expires_at {expires_at}, now {now}");
    DigestMismatch { expected: Blake3Hash, actual: Blake3Hash } => Self::DigestMismatch { expected, actual } => write!(f, "BLAKE3 artifact digest mismatch: expected {expected}, got {actual}");
    InvalidSignature { key_id: Blake3Hash } => Self::InvalidSignature { key_id } => write!(f, "invalid ML-DSA-65 signature for key {key_id}");
    PluginNameMismatch { expected: String, actual: Option<String> } => Self::PluginNameMismatch { expected, actual } => match actual {
      Some(a) => write!(f, "WASM signature plugin_name mismatch: expected \"{expected}\", got \"{a}\""),
      None => write!(f, "WASM signature is missing bound plugin_name (expected \"{expected}\")"),
    };
    UnsignedPluginRejected { plugin_name: String } => Self::UnsignedPluginRejected { plugin_name } => write!(f, "unsigned WASM plugin \"{plugin_name}\" rejected under strict trust policy");
    TaskJoin(String) => Self::TaskJoin(m) => write!(f, "wasm host task join error: {m}");
    Core(CoreError) => Self::Core(e) => write!(f, "cordis core error: {e}");
    Plugin { context: WasmErrorContext, source: Box<WasmHostError> } => Self::Plugin { context: c, source } => {
      write!(f, "plugin \"{}\" failed during {}", c.plugin_name, c.stage)?;
      if let Some(ev) = &c.event_name { write!(f, " (event \"{ev}\")")?; }
      match &c.trap { Some(t) => write!(f, ": {t}")?, None => write!(f, ": {source}")? }
      if let Some(s) = &c.stderr_excerpt { write!(f, " (stderr: {s})")?; }
      Ok(())
    };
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
      let trimmed = raw.trim();
      if trimmed.eq_ignore_ascii_case("minimal") {
        Some(Self::Minimal)
      } else if trimmed.eq_ignore_ascii_case("standard") {
        Some(Self::Standard)
      } else if trimmed.eq_ignore_ascii_case("polyglot") {
        Some(Self::Polyglot)
      } else {
        None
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
    pub const DEFAULT_MAX_INBOUND_STREAM_BYTES: usize = 64 * 1024 * 1024;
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
      pub max_inbound_stream_bytes: usize,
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
      pub max_invocations_per_instance: Option<u64>,
      pub max_idle_memory_bytes: Option<usize>,
      pub idle_ttl: Option<Duration>,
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
          wasi_allow_stdout: false,
          wasi_allow_stderr: false,
          wasi_allow_env: false,
          wasi_allow_args: false,
          wasi_allow_wall_clock: false,
          wasi_allow_monotonic_clock: false,
          max_subscriptions: DEFAULT_MAX_SUBSCRIPTIONS,
          max_provided_services: DEFAULT_MAX_PROVIDED_SERVICES,
          max_event_hops: DEFAULT_MAX_EVENT_HOPS,
          max_routes_per_plugin: DEFAULT_MAX_ROUTES_PER_PLUGIN,
          max_head_hooks_per_plugin: DEFAULT_MAX_HEAD_HOOKS_PER_PLUGIN,
          max_active_timers: DEFAULT_MAX_ACTIVE_TIMERS,
          min_timer_interval_ms: DEFAULT_MIN_TIMER_INTERVAL_MS,
          max_outbound_http_timeout_ms: DEFAULT_MAX_OUTBOUND_HTTP_TIMEOUT_MS,
          max_open_http_streams: DEFAULT_MAX_OPEN_HTTP_STREAMS,
          max_inbound_stream_bytes: DEFAULT_MAX_INBOUND_STREAM_BYTES,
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
          max_invocations_per_instance: None,
          max_idle_memory_bytes: None,
          idle_ttl: None,
        }
      }
      pub const fn effective_init_fuel(&self) -> Option<u64> {
        match self.init_fuel {
          Some(f) => Some(f),
          None => self.initial_fuel,
        }
      }
      pub fn validate(&self) -> Result<(), WasmHostError> {
        for (bad, name) in [
          (self.epoch_tick_interval == Some(Duration::ZERO), "epoch_tick_interval"),
          (self.max_invocations_per_instance == Some(0), "max_invocations_per_instance"),
          (self.max_idle_memory_bytes == Some(0), "max_idle_memory_bytes"),
          (self.idle_ttl == Some(Duration::ZERO), "idle_ttl"),
        ] {
          if bad {
            return Err(WasmHostError::InvalidManifest(format!("{name} must be greater than zero")));
          }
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
          (opt_min $($f:ident),+ $(,)?) => { $(o.$f = clamp_opt(self.$f, c.$f, Ord::min);)+ };
        }
        cf!(
          min
          max_memory_bytes, max_payload_bytes, max_stdio_bytes, max_stdio_line_bytes, max_stdio_buffer_bytes, max_wasi_env_entries, max_wasi_args, max_subscriptions, max_provided_services,
          max_event_hops, max_routes_per_plugin, max_head_hooks_per_plugin, max_active_timers, max_outbound_http_timeout_ms, max_open_http_streams, max_inbound_stream_bytes, event_queue_capacity, max_concurrent_instances,
          prewarm_instances, min_idle_instances, max_table_elements, max_instances, max_tables, max_memories,
        );
        let warm_cap =
          if o.enable_pooling_allocator { o.max_concurrent_instances.min(usize::try_from(o.pool_total_component_instances.max(1)).unwrap_or(usize::MAX)) } else { o.max_concurrent_instances };
        o.prewarm_instances = o.prewarm_instances.min(warm_cap);
        o.min_idle_instances = o.min_idle_instances.min(warm_cap);
        cf!(and wasi_allow_stdout, wasi_allow_stderr, wasi_allow_env, wasi_allow_args, wasi_allow_wall_clock, wasi_allow_monotonic_clock);
        o.min_timer_interval_ms = self.min_timer_interval_ms.max(c.min_timer_interval_ms);
        o.init_fuel = clamp_opt(self.effective_init_fuel(), c.effective_init_fuel(), Ord::min);
        cf!(opt_min initial_fuel, dispose_fuel, epoch_deadline, max_call_duration, fuel_async_yield_interval, max_host_calls, max_invocations_per_instance, max_idle_memory_bytes, idle_ttl);
        o.host_call_fuel_cost = clamp_opt(self.host_call_fuel_cost, c.host_call_fuel_cost, Ord::max);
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
          set!(opt init_fuel, initial_fuel, dispose_fuel, epoch_deadline, max_invocations_per_instance, max_idle_memory_bytes);
          if let Some(ms) = o.idle_ttl_ms {
            m.idle_ttl = Some(Duration::from_millis(ms));
          }
        }
        Ok(m.clamp_to(self))
      }
    }
    fn clamp_opt<T: Ord>(a: Option<T>, b: Option<T>, f: fn(T, T) -> T) -> Option<T> {
      match (a, b) {
        (Some(x), Some(y)) => Some(f(x, y)),
        (x, y) => x.or(y),
      }
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub use native::*;
}

#[cfg(feature = "host")]
pub mod manifest {
  use crate::abi::is_reserved_service_name;
  use crate::error::WasmHostError;
  use crate::limits::WasmResourceProfile;
  use cordis_spec::ConfigValue;
  use serde::{Deserialize, Serialize};
  use std::collections::{BTreeMap, HashSet};

  pub use cordis_integrity::constant_time_eq_32;

  pub const WASM_MANIFEST_SIDECAR_EXT: &str = "postcard";
  pub const DEFAULT_MAX_SIDECAR_MANIFEST_BYTES: usize = 64 * 1024;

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

  #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
  #[serde(rename_all = "snake_case")]
  pub enum WasmWasiPreopenMode {
    #[default]
    ReadOnly,
    ReadWrite,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
  #[serde(deny_unknown_fields)]
  pub struct WasmWasiPreopenDir {
    pub host_path: String,
    pub guest_path: String,
    #[serde(default)]
    pub mode: WasmWasiPreopenMode,
  }

  impl WasmWasiPreopenDir {
    pub fn read_only(host_path: impl Into<String>, guest_path: impl Into<String>) -> Self {
      Self { host_path: host_path.into(), guest_path: guest_path.into(), mode: WasmWasiPreopenMode::ReadOnly }
    }
    pub fn read_write(host_path: impl Into<String>, guest_path: impl Into<String>) -> Self {
      Self { host_path: host_path.into(), guest_path: guest_path.into(), mode: WasmWasiPreopenMode::ReadWrite }
    }
  }

  fn normalize_guest_preopen_path(path: &str) -> String {
    let mut parts = Vec::new();
    for seg in path.split(['/', '\\']) {
      if seg.is_empty() || seg == "." {
        continue;
      }
      parts.push(seg);
    }
    if parts.is_empty() { "/".to_owned() } else { parts.join("/") }
  }

  fn preopen_host_paths_match(a: &str, b: &str) -> bool {
    #[cfg(not(target_arch = "wasm32"))]
    {
      a == b || matches!((std::fs::canonicalize(a), std::fs::canonicalize(b)), (Ok(ca), Ok(cb)) if ca == cb)
    }
    #[cfg(target_arch = "wasm32")]
    {
      a == b
    }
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
    pub preopened_dirs: Vec<WasmWasiPreopenDir>,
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
    pub fn with_preopened_dir(mut self, dir: WasmWasiPreopenDir) -> Self {
      self.preopened_dirs.push(dir);
      self
    }
    pub fn with_read_only_dir(self, host_path: impl Into<String>, guest_path: impl Into<String>) -> Self {
      self.with_preopened_dir(WasmWasiPreopenDir::read_only(host_path, guest_path))
    }
    pub fn with_read_write_dir(self, host_path: impl Into<String>, guest_path: impl Into<String>) -> Self {
      self.with_preopened_dir(WasmWasiPreopenDir::read_write(host_path, guest_path))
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
      let mut seen_guests = HashSet::new();
      for dir in &self.preopened_dirs {
        if dir.host_path.trim().is_empty() {
          return Err(inv("wasi.preopened_dirs host_path cannot be empty"));
        }
        if dir.guest_path.trim().is_empty() {
          return Err(inv("wasi.preopened_dirs guest_path cannot be empty"));
        }
        if dir.host_path.contains('\0') || dir.guest_path.contains('\0') {
          return Err(inv("wasi.preopened_dirs path cannot contain NUL"));
        }
        if dir.host_path.split(['/', '\\']).any(|seg| seg == "..") {
          return Err(inv(format!("wasi.preopened_dirs host_path {:?} cannot contain '..' segments", dir.host_path)));
        }
        if dir.guest_path.split(['/', '\\']).any(|seg| seg == "..") {
          return Err(inv(format!("wasi.preopened_dirs guest_path {:?} cannot contain '..' segments", dir.guest_path)));
        }
        let norm_guest = normalize_guest_preopen_path(&dir.guest_path);
        if !seen_guests.insert(norm_guest) {
          return Err(inv(format!("wasi.preopened_dirs contains duplicate guest_path {:?}", dir.guest_path)));
        }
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
      let mut preopened_dirs = Vec::new();
      if !ceiling.preopened_dirs.is_empty() {
        let mut seen_guests = HashSet::new();
        for req in &self.preopened_dirs {
          let norm_guest = normalize_guest_preopen_path(&req.guest_path);
          if let Some(allowed) = ceiling.preopened_dirs.iter().find(|c| normalize_guest_preopen_path(&c.guest_path) == norm_guest && preopen_host_paths_match(&c.host_path, &req.host_path))
            && seen_guests.insert(norm_guest)
          {
            let mode = match (req.mode, allowed.mode) {
              (WasmWasiPreopenMode::ReadWrite, WasmWasiPreopenMode::ReadWrite) => WasmWasiPreopenMode::ReadWrite,
              _ => WasmWasiPreopenMode::ReadOnly,
            };
            preopened_dirs.push(WasmWasiPreopenDir { host_path: allowed.host_path.clone(), guest_path: req.guest_path.clone(), mode });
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
        preopened_dirs,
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
    pub max_invocations_per_instance: Option<u64>,
    pub max_idle_memory_bytes: Option<usize>,
    pub idle_ttl_ms: Option<u64>,
  }
  impl WasmManifestLimits {
    pub fn validate(&self) -> Result<(), WasmHostError> {
      macro_rules! nz {
        ($($f:ident),+ $(,)?) => { $(if self.$f == Some(0) { return Err(inv(concat!("limits.", stringify!($f), " must be greater than 0"))); })+ };
      }
      nz!(
        max_memory_bytes, max_payload_bytes, max_stdio_line_bytes, max_stdio_buffer_bytes, max_head_hooks_per_plugin, event_queue_capacity, max_concurrent_instances, prewarm_instances,
        min_idle_instances, max_table_elements, max_instances, max_tables, max_memories, init_fuel, initial_fuel, dispose_fuel, epoch_deadline, max_invocations_per_instance, max_idle_memory_bytes,
        idle_ttl_ms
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
    pub expected_blake3: Option<String>,
    pub signature: Option<signature::WasmSignedEnvelope>,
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
      with_expected_blake3(s: impl Into<String>) => expected_blake3 = Some(s.into());
      with_signature(s: signature::WasmSignedEnvelope) => signature = Some(s);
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
      if let Some(ref h) = self.expected_blake3 {
        parse_blake3_hex(h)?;
      }
      if let Some(ref s) = self.signature
        && s.version != signature::WASM_SIGNATURE_ENVELOPE_VERSION
      {
        return Err(inv(format!("unsupported signature envelope version {} (expected {})", s.version, signature::WASM_SIGNATURE_ENVELOPE_VERSION)));
      }
      Ok(())
    }
  }

  pub fn parse_blake3_hex(hex: &str) -> Result<cordis_integrity::Blake3Hash, WasmHostError> {
    let t = hex.trim();
    cordis_integrity::Blake3Hash::from_hex(t.strip_prefix("blake3:").unwrap_or(t)).map_err(|e| inv(format!("invalid expected_blake3: {e}")))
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
    use crate::safe_open::{CapDir, SafeOpenOptions, is_symlink_io_error, open_dir_nofollow, open_file_leaf_nofollow, open_file_nofollow_in_dir};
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
            Ok(bytes) => {
              let manifest = decode_and_validate_sidecar(&bytes, &display)?;
              return Ok(Some((display, manifest)));
            }
            Err(WasmHostError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => continue,
            Err(e @ WasmHostError::FileTooLarge { .. }) => return Err(e),
            Err(WasmHostError::Io { source, .. }) if is_symlink_io_error(&source, &anchor, &rel_cand) => {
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
  pub use sidecar_io::{find_wasm_sidecar_manifest, load_wasm_sidecar_manifest, load_wasm_sidecar_manifest_confined, read_regular_file_bounded_io, read_regular_file_relative_bounded_io};

  pub mod signature {
    use super::{WasmManifestLimits, WasmPluginManifest, WasmWasiPolicy};
    use crate::error::WasmHostError;
    #[cfg(not(target_arch = "wasm32"))]
    use cordis_integrity::MlDsa65SecretKey;
    use cordis_integrity::{Blake3Hash, Blake3Hasher, IntegrityError, blake3_hash, sidecar_path_for};
    pub use cordis_integrity::{SignedEnvelope, TrustStore};
    use cordis_spec::ConfigValue;
    use serde::{Deserialize, Serialize};
    use std::collections::{BTreeMap, BTreeSet, HashSet};
    use std::path::{Path, PathBuf};

    pub const WASM_SIGNATURE_ENVELOPE_VERSION: u16 = 1;
    pub const WASM_SIGNATURE_CONTEXT: &[u8] = b"cordis:wasm:plugin:v1";
    pub const WASM_SIGNATURE_SIDECAR_EXT: &str = "sig";
    const SIGNING_PAYLOAD_DOMAIN: &[u8] = b"cordis:wasm:sig-envelope:v1\0";
    const MANIFEST_DIGEST_DOMAIN: &[u8] = b"cordis:wasm:manifest-digest:v1\0";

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

    /// Unified signed envelope body binding the WASM artifact BLAKE3 digest, optional plugin name,
    /// optional canonical manifest digest, and optional `[not_before, expires_at]` UNIX-second validity window.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct WasmArtifactSignatureBody {
      pub artifact_digest: Blake3Hash,
      pub plugin_name: Option<String>,
      pub manifest_digest: Option<Blake3Hash>,
      #[serde(default)]
      pub not_before: Option<u64>,
      #[serde(default)]
      pub expires_at: Option<u64>,
    }

    pub type WasmSignedEnvelope = SignedEnvelope<WasmArtifactSignatureBody>;

    fn hash_canonical_postcard<T: Serialize>(domain: &[u8], value: &T) -> Blake3Hash {
      let mut h = Blake3Hasher::new();
      h.update(domain);
      let _ = h.update_postcard(value);
      h.finalize()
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
          ConfigValue::Float(f) => {
            let bits = if *f == 0.0 {
              0.0f64.to_bits()
            } else if f.is_nan() {
              f64::NAN.to_bits()
            } else {
              f.to_bits()
            };
            Self::Float(bits)
          }
          ConfigValue::String(s) => Self::String(s),
          ConfigValue::Array(items) => Self::Array(items.iter().map(Self::from_value).collect()),
          ConfigValue::Object(obj) => Self::Object(obj.iter().map(|(k, v)| (k.as_str(), Self::from_value(v))).collect()),
        }
      }
    }

    type CanonicalSchemaField<'a> = (&'a str, bool, bool, Option<CanonicalConfigValue<'a>>);

    #[derive(Serialize)]
    struct CanonicalManifest<'a> {
      name: &'a str,
      sets: [BTreeSet<&'a str>; 7],
      fs_root: Option<&'a str>,
      profile: Option<&'a str>,
      limits: Option<&'a WasmManifestLimits>,
      wasi: Option<&'a WasmWasiPolicy>,
      config_schema: Option<(bool, BTreeMap<&'a str, CanonicalSchemaField<'a>>)>,
    }

    fn sorted_set(set: &HashSet<String>) -> BTreeSet<&str> {
      set.iter().map(String::as_str).collect()
    }

    /// Computes a deterministic canonical BLAKE3 digest of all policy-bearing fields in `m`
    /// (excluding `signature` and `expected_blake3`).
    pub fn manifest_canonical_digest(m: &WasmPluginManifest) -> Blake3Hash {
      let canonical = CanonicalManifest {
        name: &m.name,
        sets: [
          sorted_set(&m.inject),
          sorted_set(&m.allowed_events),
          sorted_set(&m.allowed_outbound_hosts),
          sorted_set(&m.allowed_env),
          sorted_set(&m.allowed_kv_stores),
          sorted_set(&m.allowed_variables),
          sorted_set(&m.allowed_provides),
        ],
        fs_root: m.fs_root.as_deref(),
        profile: m.profile.map(|p| p.as_str()),
        limits: m.limits.as_ref(),
        wasi: m.wasi.as_ref(),
        config_schema: m.config_schema.as_ref().map(|s| {
          let fields = s.fields.iter().map(|(k, f)| (k.as_str(), (f.field_type.as_str(), f.required, f.secret, f.default.as_ref().map(CanonicalConfigValue::from_value)))).collect();
          (s.strict, fields)
        }),
      };
      hash_canonical_postcard(MANIFEST_DIGEST_DOMAIN, &canonical)
    }

    pub fn wasm_envelope_signing_payload(v: u16, key_id: &Blake3Hash, body: &WasmArtifactSignatureBody) -> Blake3Hash {
      hash_canonical_postcard(
        SIGNING_PAYLOAD_DOMAIN,
        &(v, key_id.as_bytes(), body.artifact_digest.as_bytes(), body.plugin_name.as_deref(), body.manifest_digest.as_ref().map(Blake3Hash::as_bytes), body.not_before, body.expires_at),
      )
    }

    fn validate_validity_window(not_before: Option<u64>, expires_at: Option<u64>) -> Result<(), WasmHostError> {
      if let (Some(nb), Some(exp)) = (not_before, expires_at)
        && nb > exp
      {
        return Err(sig_err(format!("inverted signature validity window: not_before ({nb}) > expires_at ({exp})")));
      }
      Ok(())
    }

    fn current_unix_secs() -> Result<u64, WasmHostError> {
      #[cfg(not(target_arch = "wasm32"))]
      {
        std::time::SystemTime::now()
          .duration_since(std::time::UNIX_EPOCH)
          .map(|d| d.as_secs())
          .map_err(|e| sig_err(format!("system clock is before UNIX epoch; cannot verify signature validity window: {e}")))
      }
      #[cfg(target_arch = "wasm32")]
      {
        Err(sig_err("system clock is unavailable on wasm32; pass an explicit timestamp via verify_wasm_envelope_with_digest_at"))
      }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn sign_wasm_artifact(sk: &MlDsa65SecretKey, wasm: &[u8], plugin_name: Option<String>, manifest: Option<&WasmPluginManifest>) -> Result<WasmSignedEnvelope, WasmHostError> {
      let body = WasmArtifactSignatureBody { artifact_digest: blake3_hash(wasm), plugin_name, manifest_digest: manifest.map(manifest_canonical_digest), not_before: None, expires_at: None };
      SignedEnvelope::sign_with(sk, WASM_SIGNATURE_ENVELOPE_VERSION, body, wasm_envelope_signing_payload, WASM_SIGNATURE_CONTEXT, false).map_err(sig_err)
    }

    pub fn encode_wasm_envelope(env: &WasmSignedEnvelope) -> Result<Vec<u8>, WasmHostError> {
      env.to_postcard().map_err(sig_err)
    }

    pub fn decode_wasm_envelope(bytes: &[u8]) -> Result<WasmSignedEnvelope, WasmHostError> {
      let env = WasmSignedEnvelope::from_postcard(bytes, WASM_SIGNATURE_ENVELOPE_VERSION, "signature envelope").map_err(sig_err)?;
      validate_validity_window(env.body.not_before, env.body.expires_at)?;
      Ok(env)
    }

    pub fn wasm_signature_sidecar_path(wasm_path: &Path) -> PathBuf {
      sidecar_path_for(wasm_path, WASM_SIGNATURE_SIDECAR_EXT)
    }

    pub fn verify_wasm_envelope(
      store: &TrustStore, wasm: &[u8], env: &WasmSignedEnvelope, expected_name: Option<&str>, expected_manifest: Option<&WasmPluginManifest>,
    ) -> Result<VerifiedWasmArtifact, WasmHostError> {
      verify_wasm_envelope_with_digest_at(store, blake3_hash(wasm), env, expected_name, expected_manifest, current_unix_secs()?)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn verify_wasm_envelope_with_digest(
      store: &TrustStore, actual: Blake3Hash, env: &WasmSignedEnvelope, expected_name: Option<&str>, expected_manifest: Option<&WasmPluginManifest>,
    ) -> Result<VerifiedWasmArtifact, WasmHostError> {
      verify_wasm_envelope_with_digest_at(store, actual, env, expected_name, expected_manifest, current_unix_secs()?)
    }

    pub fn verify_wasm_envelope_with_digest_at(
      store: &TrustStore, actual: Blake3Hash, env: &WasmSignedEnvelope, expected_name: Option<&str>, expected_manifest: Option<&WasmPluginManifest>, now_unix_secs: u64,
    ) -> Result<VerifiedWasmArtifact, WasmHostError> {
      if env.version != WASM_SIGNATURE_ENVELOPE_VERSION {
        return Err(sig_err(format!("unsupported signature envelope version {} (expected {WASM_SIGNATURE_ENVELOPE_VERSION})", env.version)));
      }
      validate_validity_window(env.body.not_before, env.body.expires_at)?;
      if actual != env.body.artifact_digest {
        return Err(WasmHostError::DigestMismatch { expected: env.body.artifact_digest, actual });
      }
      env.verify_with_trust_store_at(WASM_SIGNATURE_ENVELOPE_VERSION, store, now_unix_secs, wasm_envelope_signing_payload, WASM_SIGNATURE_CONTEXT, "signature envelope").map_err(|err| match err {
        IntegrityError::RevokedKey(key_id) => WasmHostError::RevokedKey { key_id },
        IntegrityError::UntrustedKey(key_id) => WasmHostError::UntrustedKey { key_id },
        IntegrityError::NotYetValid { key_id, not_before, now } => WasmHostError::SignatureNotYetValid { key_id, not_before, now },
        IntegrityError::Expired { key_id, expires_at, now } => WasmHostError::SignatureExpired { key_id, expires_at, now },
        IntegrityError::VerificationFailed => WasmHostError::InvalidSignature { key_id: env.key_id },
        other => sig_err(other),
      })?;
      if let Some(not_before) = env.body.not_before
        && now_unix_secs < not_before
      {
        return Err(WasmHostError::SignatureNotYetValid { key_id: env.key_id, not_before, now: now_unix_secs });
      }
      if let Some(expires_at) = env.body.expires_at
        && now_unix_secs > expires_at
      {
        return Err(WasmHostError::SignatureExpired { key_id: env.key_id, expires_at, now: now_unix_secs });
      }
      if let Some(exp) = expected_name
        && env.body.plugin_name.as_deref() != Some(exp)
      {
        return Err(WasmHostError::PluginNameMismatch { expected: exp.to_owned(), actual: env.body.plugin_name.clone() });
      }
      if let Some(manifest) = expected_manifest {
        let actual_md = manifest_canonical_digest(manifest);
        if env.body.manifest_digest != Some(actual_md) {
          return Err(WasmHostError::IntegrityMismatch {
            plugin_name: expected_name.unwrap_or(&manifest.name).to_owned(),
            reason: "signature envelope manifest_digest does not match canonical manifest".into(),
          });
        }
      }
      Ok(VerifiedWasmArtifact { digest: actual, signer_key_id: Some(env.key_id) })
    }
  }
}

/// `#![no_std]` + `alloc` binary `postcard` framing, depth-bounded codec helpers,
/// and core config value wire encoding shared by `cordis-package-wasm` and `cordis-package-sdk`.
pub mod wire {

  use serde::{Deserialize, Serialize};

  /// Structured log severity level for `cordis:plugin/host@1.0.0`.
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
  pub enum HostLogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
  }

  pub mod codec {
    use alloc::format;
    use alloc::string::String;
    use alloc::vec::Vec;
    use cordis_integrity::codec::{PostcardDecodeError, decode_postcard_with_limits};
    use core::fmt;
    use postcard::ser_flavors::Flavor;
    use serde::Serialize;
    use serde::de::DeserializeOwned;

    pub const DEFAULT_MAX_WIRE_PAYLOAD_BYTES: usize = 1024 * 1024;
    pub const MAX_WIRE_PAYLOAD_BYTES: usize = DEFAULT_MAX_WIRE_PAYLOAD_BYTES;
    pub const DEFAULT_MAX_WIRE_DEPTH: usize = 128;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum GuestError {
      Postcard(postcard::Error),
      TrailingBytes { remaining: usize },
      PayloadTooLarge { size: usize, limit: usize },
      DepthExceeded { max: usize },
      Host(String),
      HandlerNotFound(String),
      ConfigDecode(String),
    }

    impl fmt::Display for GuestError {
      fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
          Self::Postcard(err) => write!(f, "postcard codec error: {err}"),
          Self::TrailingBytes { remaining } => write!(f, "postcard trailing bytes rejected ({remaining} unread)"),
          Self::PayloadTooLarge { size, limit } => write!(f, "wire payload size {size} bytes exceeds limit of {limit} bytes"),
          Self::DepthExceeded { max } => write!(f, "wire payload nesting depth exceeds limit of {max}"),
          Self::Host(msg) => f.write_str(msg),
          Self::HandlerNotFound(event) => write!(f, "no handler registered for event \"{event}\""),
          Self::ConfigDecode(msg) => write!(f, "config decode error: {msg}"),
        }
      }
    }

    impl core::error::Error for GuestError {}

    impl serde::de::Error for GuestError {
      fn custom<T: fmt::Display>(msg: T) -> Self {
        Self::ConfigDecode(format!("{msg}"))
      }
    }

    impl From<postcard::Error> for GuestError {
      fn from(err: postcard::Error) -> Self {
        Self::Postcard(err)
      }
    }

    impl From<GuestError> for String {
      fn from(err: GuestError) -> Self {
        format!("{err}")
      }
    }

    #[doc(hidden)]
    pub const INITIAL_ENCODE_CAPACITY: usize = 256;

    struct BoundedMutVec<'a> {
      buf: &'a mut Vec<u8>,
      limit: usize,
      overflow_size: &'a mut Option<usize>,
    }

    impl Flavor for BoundedMutVec<'_> {
      type Output = ();

      fn try_push(&mut self, data: u8) -> Result<(), postcard::Error> {
        let next_len = self.buf.len().saturating_add(1);
        if next_len > self.limit {
          *self.overflow_size = Some(next_len);
          return Err(postcard::Error::SerializeBufferFull);
        }
        self.buf.push(data);
        Ok(())
      }

      fn try_extend(&mut self, data: &[u8]) -> Result<(), postcard::Error> {
        let next_len = self.buf.len().saturating_add(data.len());
        if next_len > self.limit {
          *self.overflow_size = Some(next_len);
          return Err(postcard::Error::SerializeBufferFull);
        }
        self.buf.extend_from_slice(data);
        Ok(())
      }

      fn finalize(self) -> Result<Self::Output, postcard::Error> {
        Ok(())
      }
    }

    #[doc(hidden)]
    pub fn encode_into_bounded<T: Serialize + ?Sized>(value: &T, buf: &mut Vec<u8>, max_bytes: usize) -> Result<(), GuestError> {
      buf.clear();
      let mut overflow_size = None;
      let flavor = BoundedMutVec { buf, limit: max_bytes, overflow_size: &mut overflow_size };
      match postcard::serialize_with_flavor(value, flavor) {
        Ok(()) => Ok(()),
        Err(postcard::Error::SerializeBufferFull) => {
          buf.clear();
          if let Some(size) = overflow_size { Err(GuestError::PayloadTooLarge { size, limit: max_bytes }) } else { Err(GuestError::Postcard(postcard::Error::SerializeBufferFull)) }
        }
        Err(err) => {
          buf.clear();
          Err(GuestError::Postcard(err))
        }
      }
    }

    /// Encodes `value` into a `postcard` binary frame bounded by `max_bytes`.
    ///
    /// ```
    /// use cordis_package_wasm::wire::codec::{GuestError, decode_bounded, encode_bounded};
    ///
    /// let bytes = encode_bounded(&42u32, 16)?;
    /// assert_eq!(decode_bounded::<u32>(&bytes, 16)?, 42);
    /// assert!(matches!(
    ///   encode_bounded(&[0u8; 32][..], 8),
    ///   Err(GuestError::PayloadTooLarge { limit: 8, .. })
    /// ));
    /// # Ok::<(), GuestError>(())
    /// ```
    pub fn encode_bounded<T: Serialize + ?Sized>(value: &T, max_bytes: usize) -> Result<Vec<u8>, GuestError> {
      let mut buf = Vec::with_capacity(INITIAL_ENCODE_CAPACITY.min(max_bytes));
      encode_into_bounded(value, &mut buf, max_bytes)?;
      Ok(buf)
    }

    pub fn decode_bounded_with_depth<T: DeserializeOwned>(bytes: &[u8], max_bytes: usize, max_depth: usize) -> Result<T, GuestError> {
      decode_postcard_with_limits(bytes, max_bytes, max_depth).map_err(|err| match err {
        PostcardDecodeError::PayloadTooLarge { actual, max } => GuestError::PayloadTooLarge { size: actual, limit: max },
        PostcardDecodeError::DepthExceeded { max } => GuestError::DepthExceeded { max },
        PostcardDecodeError::TrailingBytes { count } => GuestError::TrailingBytes { remaining: count },
        PostcardDecodeError::Postcard(err) => GuestError::Postcard(err),
      })
    }

    pub fn decode_bounded<T: DeserializeOwned>(bytes: &[u8], max_bytes: usize) -> Result<T, GuestError> {
      decode_bounded_with_depth(bytes, max_bytes, DEFAULT_MAX_WIRE_DEPTH)
    }

    pub fn encode<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, GuestError> {
      encode_bounded(value, DEFAULT_MAX_WIRE_PAYLOAD_BYTES)
    }

    pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, GuestError> {
      decode_bounded(bytes, DEFAULT_MAX_WIRE_PAYLOAD_BYTES)
    }
  }

  pub mod config {
    use alloc::collections::BTreeMap;
    use alloc::string::String;
    use alloc::vec::Vec;
    use serde::{Deserialize, Serialize};

    /// Maximum nesting depth permitted when deserializing [`WireConfigValue`] trees.
    pub const MAX_CONFIG_DECODE_DEPTH: usize = 32;

    /// `#![no_std]` + `alloc` configuration value wire-compatible with `cordis_spec::ConfigValue`.
    #[derive(Debug, Clone, Default, Serialize, Deserialize)]
    pub enum WireConfigValue {
      #[default]
      Null,
      Bool(bool),
      Int(i64),
      Float(f64),
      String(String),
      Array(Vec<WireConfigValue>),
      Object(Vec<(String, WireConfigValue)>),
    }

    impl PartialEq for WireConfigValue {
      fn eq(&self, other: &Self) -> bool {
        match (self, other) {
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
    impl Eq for WireConfigValue {}

    macro_rules! define_config_field_type {
      ($($variant:ident => $canon:literal $(, $alias:literal)*;)+) => {
        /// Supported scalar/structural field types in a plugin [`ConfigSchema`].
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(rename_all = "lowercase")]
        pub enum ConfigFieldType {
          $(
            $(#[serde(alias = $alias)])*
            $variant,
          )+
        }
        impl ConfigFieldType {
          pub fn parse(raw: &str) -> Option<Self> {
            let trimmed = raw.trim();
            $(
              if trimmed.eq_ignore_ascii_case($canon) $(|| trimmed.eq_ignore_ascii_case($alias))* {
                return Some(Self::$variant);
              }
            )+
            None
          }
          pub const fn as_str(self) -> &'static str {
            match self { $(Self::$variant => $canon,)+ }
          }
        }
      };
    }
    define_config_field_type! {
      String => "string", "str";
      Int => "int", "integer", "i64";
      Float => "float", "f64";
      Number => "number", "num";
      Bool => "bool", "boolean";
      Array => "array", "list";
      Object => "object", "map";
      Any => "any";
    }

    /// Per-field type, requirement, secret, and default specification inside [`ConfigSchema`].
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    #[serde(bound(deserialize = "V: Deserialize<'de>"))]
    pub struct ConfigFieldSchema<V = WireConfigValue> {
      #[serde(rename = "type")]
      pub field_type: ConfigFieldType,
      #[serde(default)]
      pub required: bool,
      #[serde(default)]
      pub secret: bool,
      #[serde(default)]
      pub default: Option<V>,
    }

    impl<V: PartialEq> Eq for ConfigFieldSchema<V> {}

    impl<V> ConfigFieldSchema<V> {
      pub const fn optional(field_type: ConfigFieldType) -> Self {
        Self { field_type, required: false, secret: false, default: None }
      }

      pub const fn required(field_type: ConfigFieldType) -> Self {
        Self { field_type, required: true, secret: false, default: None }
      }

      pub const fn with_secret(mut self, secret: bool) -> Self {
        self.secret = secret;
        self
      }

      pub fn with_default(mut self, default: V) -> Self {
        self.default = Some(default);
        self
      }
    }

    /// Declarative typed configuration schema shared across host manifests and `#![no_std]` guest SDK.
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    #[serde(bound(deserialize = "V: Deserialize<'de>"))]
    pub struct ConfigSchema<V = WireConfigValue> {
      #[serde(default)]
      pub fields: BTreeMap<String, ConfigFieldSchema<V>>,
      #[serde(default)]
      pub strict: bool,
    }

    impl<V: PartialEq> Eq for ConfigSchema<V> {}

    impl<V> Default for ConfigSchema<V> {
      fn default() -> Self {
        Self { fields: BTreeMap::new(), strict: false }
      }
    }

    impl<V> ConfigSchema<V> {
      pub fn new() -> Self {
        Self::default()
      }

      pub fn with_field(mut self, name: impl Into<String>, field_type: ConfigFieldType, required: bool) -> Self {
        self.fields.insert(name.into(), ConfigFieldSchema { field_type, required, secret: false, default: None });
        self
      }

      pub fn with_strict(mut self, strict: bool) -> Self {
        self.strict = strict;
        self
      }
    }
  }

  macro_rules! wire_dto {
    ($(copy $name:ident { $($field:ident: $ty:ty),+ $(,)? };)+) => {
      $(#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)] pub struct $name { $(pub $field: $ty,)+ })+
    };
    ($(hash $name:ident { $($field:ident: $ty:ty),+ $(,)? };)+) => {
      $(#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)] pub struct $name { $(pub $field: $ty,)+ })+
    };
    ($($name:ident { $($field:ident: $ty:ty),+ $(,)? };)+) => {
      $(#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] pub struct $name { $(pub $field: $ty,)+ })+
    };
  }

  fn map_encode_err(err: codec::GuestError) -> postcard::Error {
    match err {
      codec::GuestError::Postcard(e) => e,
      codec::GuestError::PayloadTooLarge { .. } => postcard::Error::SerializeBufferFull,
      _ => postcard::Error::SerdeSerCustom,
    }
  }

  fn map_decode_err(err: codec::GuestError) -> postcard::Error {
    match err {
      codec::GuestError::Postcard(e) => e,
      _ => postcard::Error::DeserializeBadEncoding,
    }
  }

  fn encode_validated<T: serde::Serialize + ?Sized>(value: &T, valid: Result<(), &'static str>) -> Result<alloc::vec::Vec<u8>, codec::GuestError> {
    valid.map_err(|_| codec::GuestError::Postcard(postcard::Error::SerdeSerCustom))?;
    codec::encode(value)
  }

  fn decode_validated<T: serde::de::DeserializeOwned>(bytes: &[u8], validate: impl FnOnce(&T) -> Result<(), &'static str>) -> Result<T, codec::GuestError> {
    let value: T = codec::decode(bytes)?;
    validate(&value).map_err(|_| codec::GuestError::Postcard(postcard::Error::DeserializeBadEncoding))?;
    Ok(value)
  }

  pub mod fs {
    use alloc::string::String;
    use alloc::vec::Vec;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    #[serde(rename_all = "lowercase")]
    pub enum EntryType {
      File,
      Directory,
      Symlink,
      Other,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    pub enum WatchEventKind {
      Create,
      Modify,
      Remove,
      Any,
      CreateDir,
      RemoveDir,
    }

    impl WatchEventKind {
      pub const fn is_dir(self) -> bool {
        matches!(self, Self::CreateDir | Self::RemoveDir)
      }

      pub const fn is_file(self) -> bool {
        !self.is_dir()
      }
    }

    wire_dto! {
      hash WatchEvent { path: String, kind: WatchEventKind };
    }
    wire_dto! {
      Stats { entry_type: EntryType, size: u64, mtime_ms: i64, mode: Option<u32>, ino: Option<u64>, dev: Option<u64>, version: Option<String> };
      DirEntry { name: String, entry_type: EntryType };
      MkdirRequest { path: String, recursive: bool };
      RemoveRequest { path: String, recursive: bool, force: bool };
      RenameRequest { from: String, to: String };
      ReadFileRequest { path: String };
      ReadFileResponse { data: Vec<u8> };
      ReadFileRangeRequest { path: String, offset: u64, length: u32 };
      ReadFileRangeResponse { data: Vec<u8>, eof: bool };
      ReadDirResponse { entries: Vec<DirEntry> };
      WriteFileRequest { path: String, data: Vec<u8> };
      WriteStreamOpenRequest { path: String };
      WriteStreamChunkRequest { stream_id: u64, chunk: Vec<u8> };
    }
    wire_dto! {
      copy WriteStreamOpenResponse { stream_id: u64 };
      copy WriteStreamChunkResponse { written: u32 };
      copy WriteStreamFinishRequest { stream_id: u64 };
      copy WriteStreamAbortRequest { stream_id: u64 };
      copy WriteStreamAbortResponse { aborted: bool };
    }

    pub type StatRequest = ReadFileRequest;
    pub type ReadDirRequest = ReadFileRequest;
  }

  /// Shared `postcard` wire DTOs and `SERVICE_*` constants for built-in Cordis host services.
  pub mod services {
    pub const SERVICE_FS: &str = "fs";
    pub const SERVICE_HTTP: &str = "http";
    pub const SERVICE_TIMER: &str = "timer";
    pub const SERVICE_LOGGER: &str = "logger";
    pub const SERVICE_ENV: &str = "env";
    pub const SERVICE_SERVER: &str = "server";
    pub const SERVICE_SSR: &str = "ssr";
    pub const SERVICE_KV: &str = "kv";
    pub const SERVICE_VARIABLES: &str = "variables";

    pub mod http {
      #[cfg(feature = "json")]
      pub use super::server::JSON_CONTENT_TYPE;
      use super::server::POSTCARD_CONTENT_TYPE;
      use crate::wire::codec::GuestError;
      use alloc::string::{String, ToString};
      use alloc::vec::Vec;
      use core::str::Utf8Error;
      use serde::{Deserialize, Serialize, de::DeserializeOwned};

      /// Returns `true` if `s` is a valid non-empty RFC 9110 HTTP token (`1*tchar`).
      #[inline]
      pub fn is_valid_http_token(s: &str) -> bool {
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'))
      }

      /// Returns `true` if `value` is a valid RFC 9110 HTTP field value (`*( HTAB / SP / VCHAR / obs-text )`).
      #[inline]
      pub fn is_valid_http_field_value(value: &str) -> bool {
        value.bytes().all(|b| b == b'\t' || (0x20..=0x7E).contains(&b) || b >= 0x80)
      }

      /// Returns `true` if `s` is a valid RFC 9110 HTTP header value.
      #[inline]
      pub fn is_valid_http_header_value(s: &str) -> bool {
        is_valid_http_field_value(s)
      }

      /// Validates all `(name, value)` HTTP headers in O(n) with zero heap allocations.
      #[inline]
      pub fn validate_http_headers(headers: &[(String, String)]) -> Result<(), &'static str> {
        for (name, value) in headers {
          if !is_valid_http_token(name) {
            return Err("invalid HTTP header name");
          }
          if !is_valid_http_header_value(value) {
            return Err("invalid HTTP header value");
          }
        }
        Ok(())
      }

      pub fn push_http_header(headers: &mut Vec<(String, String)>, name: impl Into<String>, value: impl Into<String>) {
        headers.push((name.into(), value.into()));
      }

      pub fn set_http_header(headers: &mut Vec<(String, String)>, name: impl Into<String>, value: impl Into<String>) {
        let name = name.into();
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case(&name));
        headers.push((name, value.into()));
      }

      pub fn remove_http_header(headers: &mut Vec<(String, String)>, name: &str) {
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
      }

      pub fn find_http_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
        headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
      }

      pub fn http_header_values<'a>(headers: &'a [(String, String)], name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        headers.iter().filter(move |(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
      }

      wire_dto! {
        HttpRequest { method: String, url: String, headers: Vec<(String, String)>, body: Vec<u8>, timeout_ms: Option<u64> };
        HttpResponse { status: u16, headers: Vec<(String, String)>, body: Vec<u8> };
        HttpStreamOpenResponse { stream_id: u64, status: u16, headers: Vec<(String, String)> };
        HttpStreamReadResponse { chunk: Vec<u8>, eof: bool };
        HttpStreamRequestOpenRequest { method: String, url: String, headers: Vec<(String, String)>, timeout_ms: Option<u64> };
        HttpStreamWriteRequest { stream_id: u64, chunk: Vec<u8> };
      }
      wire_dto! {
        copy HttpStreamReadRequest { stream_id: u64, max_bytes: Option<u32> };
        copy HttpStreamCloseRequest { stream_id: u64 };
        copy HttpStreamCloseResponse { closed: bool };
        copy HttpStreamWriteResponse { written: u32 };
      }

      pub type HttpStreamOpenRequest = HttpRequest;
      pub type HttpStreamRequestOpenResponse = HttpStreamCloseRequest;
      pub type HttpStreamFinishRequest = HttpStreamCloseRequest;

      macro_rules! http_request_builders {
        () => {
          pub fn get(url: impl Into<String>) -> Self {
            Self::new("GET", url)
          }
          pub fn post(url: impl Into<String>) -> Self {
            Self::new("POST", url)
          }
          pub fn put(url: impl Into<String>) -> Self {
            Self::new("PUT", url)
          }
          pub fn patch(url: impl Into<String>) -> Self {
            Self::new("PATCH", url)
          }
          pub fn delete(url: impl Into<String>) -> Self {
            Self::new("DELETE", url)
          }
          pub fn head(url: impl Into<String>) -> Self {
            Self::new("HEAD", url)
          }
          pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
            push_http_header(&mut self.headers, name, value);
            self
          }
          pub fn set_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
            set_http_header(&mut self.headers, name, value);
            self
          }
          pub fn remove_header(mut self, name: &str) -> Self {
            remove_http_header(&mut self.headers, name);
            self
          }
          pub fn headers<I: IntoIterator<Item = (K, V)>, K: Into<String>, V: Into<String>>(mut self, headers: I) -> Self {
            self.headers.extend(headers.into_iter().map(|(k, v)| (k.into(), v.into())));
            self
          }
          pub fn timeout_ms(mut self, timeout_ms: u64) -> Self {
            self.timeout_ms = Some(timeout_ms);
            self
          }
          #[inline]
          pub fn validate_headers(&self) -> Result<(), &'static str> {
            validate_http_headers(&self.headers)
          }
        };
      }

      impl HttpRequest {
        pub fn new(method: impl Into<String>, url: impl Into<String>) -> Self {
          Self { method: method.into(), url: url.into(), headers: Vec::new(), body: Vec::new(), timeout_ms: None }
        }
        http_request_builders!();
        pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
          self.body = body.into();
          self
        }
        pub fn body_text(mut self, body: impl Into<String>) -> Self {
          self.body = body.into().into_bytes();
          self
        }
        pub fn body_postcard<T: Serialize + ?Sized>(mut self, value: &T) -> Result<Self, GuestError> {
          self.body = crate::wire::codec::encode(value)?;
          if !self.headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("content-type")) {
            self.headers.push(("content-type".to_string(), POSTCARD_CONTENT_TYPE.to_string()));
          }
          Ok(self)
        }
        #[cfg(feature = "json")]
        pub fn body_json<T: Serialize + ?Sized>(self, value: &T) -> Result<Self, serde_json::Error> {
          let body = serde_json::to_vec(value)?;
          Ok(self.body(body).set_header("content-type", JSON_CONTENT_TYPE))
        }
      }

      impl HttpResponse {
        pub const fn is_success(&self) -> bool {
          self.status >= 200 && self.status < 300
        }
        pub const fn is_client_error(&self) -> bool {
          self.status >= 400 && self.status < 500
        }
        pub const fn is_server_error(&self) -> bool {
          self.status >= 500 && self.status < 600
        }
        pub fn header(&self, name: &str) -> Option<&str> {
          find_http_header(&self.headers, name)
        }
        pub fn header_values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
          http_header_values(&self.headers, name)
        }
        pub fn text(&self) -> Result<&str, Utf8Error> {
          core::str::from_utf8(&self.body)
        }
        pub fn postcard<T: DeserializeOwned>(&self) -> Result<T, GuestError> {
          crate::wire::codec::decode(&self.body)
        }
        #[cfg(feature = "json")]
        pub fn json<T: DeserializeOwned>(&self) -> Result<T, serde_json::Error> {
          serde_json::from_slice(&self.body)
        }
        #[inline]
        pub fn validate_headers(&self) -> Result<(), &'static str> {
          validate_http_headers(&self.headers)
        }
      }

      impl HttpStreamRequestOpenRequest {
        pub fn new(method: impl Into<String>, url: impl Into<String>) -> Self {
          Self { method: method.into(), url: url.into(), headers: Vec::new(), timeout_ms: None }
        }
        http_request_builders!();
      }
    }

    pub mod server {
      use super::super::{decode_validated, encode_validated, map_decode_err, map_encode_err};
      use crate::wire::codec::GuestError;
      use alloc::collections::BTreeMap;
      use alloc::string::{String, ToString};
      use alloc::vec::Vec;
      use core::str::Utf8Error;
      use serde::{Deserialize, Serialize, de::DeserializeOwned};

      pub const POSTCARD_CONTENT_TYPE: &str = "application/x-postcard";
      #[cfg(feature = "json")]
      pub const JSON_CONTENT_TYPE: &str = "application/json";

      wire_dto! {
        RegisterRouteRequest { method: String, path: String, event_name: String };
        HttpRequestEnvelope { method: String, url: String, path: String, query: Vec<(String, String)>, headers: Vec<(String, String)>, params: BTreeMap<String, String>, body: Vec<u8> };
        HttpStreamingRequestEnvelope { method: String, url: String, path: String, query: Vec<(String, String)>, headers: Vec<(String, String)>, params: BTreeMap<String, String>, body_stream_id: u64 };
        HttpResponseEnvelope { status: u16, status_text: String, headers: Vec<(String, String)>, body: Vec<u8> };
        HttpStreamRouteResponse { status: u16, status_text: String, headers: Vec<(String, String)>, stream_id: u64, initial_chunk: Vec<u8>, eof: bool };
      }
      wire_dto! {
        copy RegisterRouteResponse { route_id: u64 };
        copy UnregisterRouteResponse { removed: bool };
      }

      pub type UnregisterRouteRequest = RegisterRouteResponse;

      macro_rules! impl_validated_envelope_codec {
        ($($ty:ty),+ $(,)?) => {
          $(impl $ty {
            pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> { self.to_postcard_bounded().map_err(map_encode_err) }
            pub fn to_postcard_bounded(&self) -> Result<Vec<u8>, GuestError> { encode_validated(self, self.validate_headers()) }
            pub fn from_postcard_bounded(bytes: &[u8]) -> Result<Self, GuestError> { decode_validated(bytes, Self::validate_headers) }
            pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> { Self::from_postcard_bounded(bytes).map_err(map_decode_err) }
          })+
        };
      }

      macro_rules! impl_http_response_common {
        ($($ty:ty),+ $(,)?) => {
          $(impl $ty {
            pub fn status(mut self, status: u16) -> Self { self.status = status; self }
            pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self { super::http::push_http_header(&mut self.headers, name, value); self }
            pub fn set_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self { super::http::set_http_header(&mut self.headers, name, value); self }
            pub fn remove_header(mut self, name: &str) -> Self { super::http::remove_http_header(&mut self.headers, name); self }
            #[inline]
            pub fn validate_headers(&self) -> Result<(), &'static str> {
              if !super::http::is_valid_http_header_value(&self.status_text) {
                return Err("invalid HTTP status text");
              }
              super::http::validate_http_headers(&self.headers)
            }
          })+
        };
      }

      macro_rules! impl_http_request_common {
        ($($ty:ty),+ $(,)?) => {
          $(impl $ty {
            pub fn header(&self, name: &str) -> Option<&str> {
              super::http::find_http_header(&self.headers, name)
            }
            pub fn header_values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
              super::http::http_header_values(&self.headers, name)
            }
            pub fn query_param(&self, name: &str) -> Option<&str> {
              self.query.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
            }
            pub fn query_params<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
              self.query.iter().filter(move |(k, _)| k == name).map(|(_, v)| v.as_str())
            }
            pub fn param(&self, name: &str) -> Option<&str> {
              self.params.get(name).map(String::as_str)
            }
            #[inline]
            pub fn validate_headers(&self) -> Result<(), &'static str> {
              super::http::validate_http_headers(&self.headers)
            }
          })+
        };
      }

      impl_http_request_common!(HttpRequestEnvelope, HttpStreamingRequestEnvelope);

      impl HttpRequestEnvelope {
        pub fn text(&self) -> Result<&str, Utf8Error> {
          core::str::from_utf8(&self.body)
        }
        pub fn postcard<T: DeserializeOwned>(&self) -> Result<T, GuestError> {
          crate::wire::codec::decode(&self.body)
        }
        #[cfg(feature = "json")]
        pub fn json<T: DeserializeOwned>(&self) -> Result<T, serde_json::Error> {
          serde_json::from_slice(&self.body)
        }
      }

      impl HttpResponseEnvelope {
        pub fn new(status: u16, body: Vec<u8>) -> Self {
          Self { status, status_text: String::new(), headers: alloc::vec![("content-type".to_string(), POSTCARD_CONTENT_TYPE.to_string())], body }
        }
        pub fn ok(body: impl Into<Vec<u8>>) -> Self {
          Self::new(200, body.into())
        }
        pub fn created(body: impl Into<Vec<u8>>) -> Self {
          Self::new(201, body.into())
        }
        pub fn no_content() -> Self {
          Self { status: 204, status_text: String::new(), headers: Vec::new(), body: Vec::new() }
        }
        pub fn bad_request(message: impl Into<String>) -> Self {
          Self::text(message).status(400)
        }
        pub fn not_found(message: impl Into<String>) -> Self {
          Self::text(message).status(404)
        }
        pub fn internal_error(message: impl Into<String>) -> Self {
          Self::text(message).status(500)
        }
        pub fn ok_postcard<T: Serialize + ?Sized>(value: &T) -> Result<Self, postcard::Error> {
          Self::postcard(200, value)
        }
        pub fn postcard<T: Serialize + ?Sized>(status: u16, value: &T) -> Result<Self, postcard::Error> {
          Ok(Self::new(status, crate::wire::codec::encode(value).map_err(map_encode_err)?))
        }
        #[cfg(feature = "json")]
        pub fn ok_json<T: Serialize + ?Sized>(value: &T) -> Result<Self, serde_json::Error> {
          Self::json(200, value)
        }
        #[cfg(feature = "json")]
        pub fn json<T: Serialize + ?Sized>(status: u16, value: &T) -> Result<Self, serde_json::Error> {
          let body = serde_json::to_vec(value)?;
          Ok(Self { status, status_text: String::new(), headers: alloc::vec![("content-type".to_string(), JSON_CONTENT_TYPE.to_string())], body })
        }
        pub fn text(body: impl Into<String>) -> Self {
          Self { status: 200, status_text: String::new(), headers: alloc::vec![("content-type".to_string(), "text/plain;charset=UTF-8".to_string())], body: body.into().into_bytes() }
        }
        pub fn html(body: impl Into<String>) -> Self {
          Self { status: 200, status_text: String::new(), headers: alloc::vec![("content-type".to_string(), "text/html;charset=UTF-8".to_string())], body: body.into().into_bytes() }
        }
        pub fn redirect(status: u16, location: impl Into<String>) -> Self {
          Self { status, status_text: String::new(), headers: alloc::vec![("location".to_string(), location.into())], body: Vec::new() }
        }
      }

      impl_validated_envelope_codec!(HttpRequestEnvelope, HttpStreamingRequestEnvelope, HttpResponseEnvelope);
      impl_http_response_common!(HttpResponseEnvelope, HttpStreamRouteResponse);

      impl HttpStreamRouteResponse {
        pub fn new(status: u16, stream_id: u64) -> Self {
          Self { status, status_text: String::new(), headers: Vec::new(), stream_id, initial_chunk: Vec::new(), eof: false }
        }
        pub fn ok(stream_id: u64) -> Self {
          Self::new(200, stream_id)
        }
        pub fn sse(stream_id: u64) -> Self {
          Self::ok(stream_id).header("content-type", "text/event-stream; charset=utf-8").header("cache-control", "no-cache")
        }
        pub fn initial_chunk(mut self, chunk: impl Into<Vec<u8>>) -> Self {
          self.initial_chunk = chunk.into();
          self
        }
        pub fn eof(mut self, eof: bool) -> Self {
          self.eof = eof;
          self
        }
      }

      pub type HttpStreamChunkRequest = super::http::HttpStreamReadRequest;
      pub type HttpStreamChunkResponse = super::http::HttpStreamReadResponse;
      pub type HttpStreamRouteCloseRequest = super::http::HttpStreamCloseRequest;
      pub type HttpStreamRouteCloseResponse = super::http::HttpStreamCloseResponse;
      pub type HttpRequestBodyReadRequest = super::http::HttpStreamReadRequest;
      pub type HttpRequestBodyReadResponse = super::http::HttpStreamReadResponse;
      pub type HttpRequestBodyCloseRequest = super::http::HttpStreamCloseRequest;
      pub type HttpRequestBodyCloseResponse = super::http::HttpStreamCloseResponse;
    }

    #[cfg(feature = "ssr")]
    pub mod ssr {
      use alloc::string::String;
      use alloc::vec::Vec;
      use serde::{Deserialize, Serialize};

      pub use cordis_ssr::{DEFAULT_MAX_JSON_DEPTH, FragmentBody, FragmentRequest, FragmentResponse, HeadElement, HtmlNode, TemplateValue};

      wire_dto! {
        RenderFragmentRequest { fragment: String, path: String, props: Vec<u8> };
        RenderFragmentResponse { head: Vec<HeadElement>, body: FragmentBody };
        RegisterHeadHookRequest { event_name: String, priority: i32 };
        RenderTemplateResponse { html: String };
      }
      wire_dto! {
        copy RegisterHeadHookResponse { hook_id: u64 };
        copy RegisterSlotProviderResponse { slot_id: u64 };
      }

      pub type UnregisterHeadHookRequest = RegisterHeadHookResponse;
      pub type UnregisterHeadHookResponse = super::server::UnregisterRouteResponse;

      #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
      pub enum SlotProviderSource {
        Text(String),
        Event(String),
      }

      wire_dto! {
        RenderTemplateRequest { template_id: String, props: Vec<u8> };
        RegisterSlotProviderRequest { slot_name: String, source: SlotProviderSource, priority: i32 };
      }

      pub type UnregisterSlotProviderRequest = RegisterSlotProviderResponse;
      pub type UnregisterSlotProviderResponse = super::server::UnregisterRouteResponse;
    }

    pub mod timer {
      use alloc::string::String;
      use alloc::vec::Vec;
      use serde::{Deserialize, Serialize};

      #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
      pub enum ConflictPolicy {
        #[default]
        Reject,
        Replace,
      }

      #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
      pub enum NamedTimerKind {
        Timeout { delay_ms: u64 },
        Interval { delay_ms: u64 },
        Cron { expression: String, utc_offset_secs: i32 },
      }

      wire_dto! {
        copy ScheduleTimerResponse { timer_id: u64 };
        copy CancelTimerResponse { cancelled: bool };
        copy PauseNamedTimerResponse { paused: bool };
        copy ResumeNamedTimerResponse { resumed: bool };
      }
      wire_dto! {
        ScheduleTimerRequest { delay_ms: u64, event_name: String, payload: Vec<u8>, repeat: bool };
        NamedTimerRequest { name: String };
        GetNamedTimerResponse { info: Option<NamedTimerInfo> };
        ListNamedTimersResponse { timers: Vec<NamedTimerInfo> };
        NamedTimerInfo { name: String, timer_id: u64, kind: NamedTimerKind, next_run_utc_ms: Option<i64>, paused: bool, last_run_utc_ms: Option<i64>, run_count: u64, skipped_count: u64, running: bool };
        ScheduleCronRequest { expression: String, utc_offset_secs: i32, event_name: String, payload: Vec<u8> };
        ScheduleNamedTimerRequest { name: String, kind: NamedTimerKind, policy: ConflictPolicy, event_name: String, payload: Vec<u8> };
      }

      pub type CancelTimerRequest = ScheduleTimerResponse;
    }

    pub mod env {
      use alloc::string::String;
      use alloc::vec::Vec;
      use serde::{Deserialize, Serialize};

      wire_dto! {
        EnvGetRequest { key: String };
        EnvGetResponse { value: Option<String> };
        EnvListResponse { keys: Vec<String> };
      }
    }

    pub mod kv {
      use alloc::string::String;
      use alloc::vec::Vec;
      use serde::{Deserialize, Serialize};

      #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
      pub enum KvCasResult {
        Swapped { version: u64 },
        Conflict { current_version: Option<u64> },
      }

      wire_dto! {
        KvGetRequest { store: String, key: String };
        KvSetRequest { store: String, key: String, value: Vec<u8> };
        KvGetResponse { value: Option<Vec<u8>> };
        KvListKeysRequest { store: String };
        KvListKeysPrefixRequest { store: String, prefix: String };
        KvListKeysPageRequest { store: String, prefix: Option<String>, cursor: Option<String>, limit: Option<u32> };
        KvListKeysPageResponse { keys: Vec<String>, next_cursor: Option<String> };
        KvSetWithTtlRequest { store: String, key: String, value: Vec<u8>, ttl_ms: u64 };
        KvIncrementRequest { store: String, key: String, delta: i64, ttl_ms: Option<u64> };
        KvVersionedValue { value: Vec<u8>, version: u64 };
        KvGetVersionedResponse { entry: Option<KvVersionedValue> };
        KvCompareAndSwapRequest { store: String, key: String, expected_version: Option<u64>, value: Vec<u8>, ttl_ms: Option<u64> };
        KvGetManyRequest { store: String, keys: Vec<String> };
        KvGetManyResponse { values: Vec<Option<Vec<u8>>> };
        KvSetEntry { key: String, value: Vec<u8>, ttl_ms: Option<u64> };
        KvSetManyRequest { store: String, entries: Vec<KvSetEntry> };
        KvDeleteManyRequest { store: String, keys: Vec<String> };
      }
      wire_dto! {
        copy KvDeleteResponse { deleted: bool };
        copy KvExistsResponse { exists: bool };
        copy KvIncrementResponse { value: i64 };
        copy KvCompareAndSwapResponse { result: KvCasResult };
        copy KvDeleteManyResponse { deleted: u32 };
      }

      pub type KvDeleteRequest = KvGetRequest;
      pub type KvExistsRequest = KvGetRequest;
      pub type KvGetVersionedRequest = KvGetRequest;
      pub type KvListKeysResponse = super::env::EnvListResponse;
    }

    pub mod logger {
      pub use crate::wire::HostLogLevel;

      use alloc::string::String;
      use alloc::vec::Vec;
      use serde::{Deserialize, Serialize};

      #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
      #[repr(u8)]
      pub enum LogLevel {
        Error = 0,
        Warn = 1,
        Info = 2,
        Debug = 3,
        Trace = 4,
      }

      wire_dto! {
        LogEntry { level: LogLevel, target: String, message: String, fields: Vec<(String, String)> };
      }

      macro_rules! log_entry_levels {
        ($($fn_name:ident => $lvl:ident),+ $(,)?) => {
          $(pub fn $fn_name(target: impl Into<String>, message: impl Into<String>) -> Self { Self::new(LogLevel::$lvl, target, message) })+
        };
      }

      impl LogEntry {
        pub fn new(level: LogLevel, target: impl Into<String>, message: impl Into<String>) -> Self {
          Self { level, target: target.into(), message: message.into(), fields: Vec::new() }
        }
        log_entry_levels!(error => Error, warn => Warn, info => Info, debug => Debug, trace => Trace);
        pub fn field(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
          self.fields.push((key.into(), value.into()));
          self
        }
        pub fn fields<I, K, V>(mut self, fields: I) -> Self
        where
          I: IntoIterator<Item = (K, V)>,
          K: Into<String>,
          V: Into<String>,
        {
          self.fields.extend(fields.into_iter().map(|(k, v)| (k.into(), v.into())));
          self
        }
      }
    }

    pub mod variables {
      pub type VariableGetRequest = super::env::EnvGetRequest;
      pub type VariableGetResponse = super::env::EnvGetResponse;
      pub type VariableListKeysResponse = super::env::EnvListResponse;
    }
  }
}
