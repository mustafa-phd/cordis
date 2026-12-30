use cordis_core::CoreError;
use cordis_integrity::{Blake3Hash, KeyRoles};
use std::{fmt, path::PathBuf, time::Duration};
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WasmTrapKind {
  OutOfFuel { budget: Option<u64> },
  EpochInterrupted { deadline_ticks: Option<u64> },
  CallTimedOut { timeout: Duration },
  MemoryLimitExceeded { max_memory_bytes: usize },
  Unreachable,
  Other { detail: String },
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
pub struct WasmBacktraceFrame {
  pub module_name: Option<String>,
  pub func_name: Option<String>,
  pub func_index: u32,
  pub module_offset: Option<usize>,
  pub source_file: Option<String>,
  pub source_line: Option<u32>,
}
impl fmt::Display for WasmBacktraceFrame {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    if let Some(off) = self.module_offset {
      write!(f, "{off:#x} - ")?;
    }
    let module = self.module_name.as_deref().unwrap_or("<module>");
    match &self.func_name {
      Some(name) => write!(f, "{module}!{name}")?,
      None => write!(f, "{module}!wasm-function[{}]", self.func_index)?,
    }
    if let Some(file) = &self.source_file {
      write!(f, " at {file}")?;
      if let Some(line) = self.source_line {
        write!(f, ":{line}")?;
      }
    }
    Ok(())
  }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmErrorContext {
  pub plugin_name: String,
  pub stage: WasmLifecycleStage,
  pub event_name: Option<String>,
  pub trap: Option<WasmTrapKind>,
  pub stderr_excerpt: Option<String>,
  pub backtrace: Vec<WasmBacktraceFrame>,
}
impl WasmErrorContext {
  pub fn new(plugin_name: impl Into<String>, stage: WasmLifecycleStage) -> Self {
    Self { plugin_name: plugin_name.into(), stage, event_name: None, trap: None, stderr_excerpt: None, backtrace: Vec::new() }
  }
  opt_builders! {
    with_event(e: impl Into<String>) => event_name = Some(e.into());
    with_trap(t: WasmTrapKind) => trap = Some(t);
    with_stderr_excerpt(s: impl Into<String>) => stderr_excerpt = Some(s.into());
    with_backtrace(b: Vec<WasmBacktraceFrame>) => backtrace = b;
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
  FileTooLarge { path: PathBuf, actual_bytes: u64, max_bytes: usize } => Self::FileTooLarge { path, actual_bytes, max_bytes } => {
    write!(f, "wasm artifact {} ({actual_bytes} bytes) exceeds maximum allowed size ({max_bytes} bytes)", path.display())
  };
  PayloadTooLarge { actual_bytes: usize, max_bytes: usize } => Self::PayloadTooLarge { actual_bytes, max_bytes } => {
    write!(f, "wasm payload ({actual_bytes} bytes) exceeds maximum allowed size ({max_bytes} bytes)")
  };
  Postcard(postcard::Error) => Self::Postcard(e) => write!(f, "postcard codec error: {e}");
  #[cfg(not(target_arch = "wasm32"))]
  Wasmtime(wasmtime::Error) => Self::Wasmtime(e) => write!(f, "wasmtime runtime error: {e}");
  GuestError(String) => Self::GuestError(m) => write!(f, "wasm guest error: {m}");
  ReentrantCall { plugin_name: String, fiber_id: u64, active_depth: usize } => Self::ReentrantCall { plugin_name, fiber_id, active_depth } => {
    write!(f, "re-entrant call cycle detected for plugin \"{plugin_name}\" (fiber #{fiber_id}, active depth {active_depth} >= 1)")
  };
  CallTimedOut { timeout: Duration } => Self::CallTimedOut { timeout } => write!(f, "wasm call timed out after {}ms", timeout.as_millis());
  CapabilityDenied(String) => Self::CapabilityDenied(m) => write!(f, "capability denied: {m}");
  InvalidManifest(String) => Self::InvalidManifest(m) => write!(f, "invalid wasm plugin manifest: {m}");
  IntegrityMismatch { plugin_name: String, reason: String } => Self::IntegrityMismatch { plugin_name, reason } => write!(f, "integrity verification failed for plugin \"{plugin_name}\": {reason}");
  MissingSignature { path: PathBuf } => Self::MissingSignature { path } => write!(f, "missing detached ML-DSA-65 signature sidecar: {}", path.display());
  InvalidSignatureEnvelope { reason: String } => Self::InvalidSignatureEnvelope { reason } => write!(f, "invalid ML-DSA-65 signature envelope: {reason}");
  RevokedKey { key_id: Blake3Hash } => Self::RevokedKey { key_id } => write!(f, "revoked ML-DSA-65 signing key: {key_id}");
  UntrustedKey { key_id: Blake3Hash } => Self::UntrustedKey { key_id } => write!(f, "untrusted ML-DSA-65 signing key: {key_id}");
  UnauthorizedKeyRole { key_id: Blake3Hash, required: KeyRoles, actual: KeyRoles } => Self::UnauthorizedKeyRole { key_id, required, actual } => {
    write!(f, "ML-DSA-65 signing key {key_id} lacks required role {required} (has {actual})")
  };
  SignatureNotYetValid { key_id: Blake3Hash, not_before: u64, now: u64 } => Self::SignatureNotYetValid { key_id, not_before, now } => {
    write!(f, "ML-DSA-65 signature for key {key_id} is not yet valid: not_before {not_before}, now {now}")
  };
  SignatureExpired { key_id: Blake3Hash, expires_at: u64, now: u64 } => Self::SignatureExpired { key_id, expires_at, now } => {
    write!(f, "ML-DSA-65 signature for key {key_id} is expired: expires_at {expires_at}, now {now}")
  };
  DigestMismatch { expected: Blake3Hash, actual: Blake3Hash } => Self::DigestMismatch { expected, actual } => write!(f, "BLAKE3 artifact digest mismatch: expected {expected}, got {actual}");
  InvalidSignature { key_id: Blake3Hash } => Self::InvalidSignature { key_id } => write!(f, "invalid ML-DSA-65 signature for key {key_id}");
  PluginNameMismatch { expected: String, actual: Option<String> } => Self::PluginNameMismatch { expected, actual } => match actual {
    Some(a) => write!(f, "WASM signature plugin_name mismatch: expected \"{expected}\", got \"{a}\""),
    None => write!(f, "WASM signature is missing bound plugin_name (expected \"{expected}\")"),
  };
  UnsignedPluginRejected { plugin_name: String } => Self::UnsignedPluginRejected { plugin_name } => write!(f, "unsigned WASM plugin \"{plugin_name}\" rejected under strict trust policy");
  TaskJoin(String) => Self::TaskJoin(m) => write!(f, "wasm host task join error: {m}");
  Core(CoreError) => Self::Core(e) => write!(f, "cordis core error: {e}");
  Plugin { context: Box<WasmErrorContext>, source: Box<WasmHostError> } => Self::Plugin { context: c, source } => {
    write!(f, "plugin \"{}\" failed during {}", c.plugin_name, c.stage)?;
    if let Some(ev) = &c.event_name { write!(f, " (event \"{ev}\")")?; }
    match &c.trap { Some(t) => write!(f, ": {t}")?, None => write!(f, ": {source}")? }
    if let Some(s) = &c.stderr_excerpt { write!(f, " (stderr: {s})")?; }
    if !c.backtrace.is_empty() {
      f.write_str("\nwasm backtrace:")?;
      for (i, frame) in c.backtrace.iter().enumerate() {
        write!(f, "\n  #{i}: {frame}")?;
      }
    }
    Ok(())
  };
}
impl WasmHostError {
  pub fn with_context(self, context: WasmErrorContext) -> Self {
    Self::Plugin { context: Box::new(context), source: Box::new(self) }
  }
  pub fn context(&self) -> Option<&WasmErrorContext> {
    match self {
      Self::Plugin { context, .. } => Some(context.as_ref()),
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
  pub fn backtrace(&self) -> &[WasmBacktraceFrame] {
    self.context().map_or(&[], |c| c.backtrace.as_slice())
  }
  fn root_cause(&self) -> &Self {
    let mut cur = self;
    while let Self::Plugin { source, .. } = cur {
      cur = source;
    }
    cur
  }
  pub fn is_payload_too_large(&self) -> bool {
    matches!(self.root_cause(), Self::PayloadTooLarge { .. })
  }
  pub fn is_reentrant(&self) -> bool {
    matches!(self.root_cause(), Self::ReentrantCall { .. })
  }
  pub fn is_wasmtime(&self) -> bool {
    #[cfg(not(target_arch = "wasm32"))]
    {
      matches!(self.root_cause(), Self::Wasmtime(_))
    }
    #[cfg(target_arch = "wasm32")]
    {
      false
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
        fn from($e: $src) -> Self { $body }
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
