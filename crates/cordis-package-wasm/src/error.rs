use cordis_core::CoreError;
use cordis_core::integrity::Blake3Hash;
use std::fmt;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WasmLifecycleStage {
    Compile,
    Instantiate,
    Init,
    Event,
    Dispose,
    Decode,
}

impl fmt::Display for WasmLifecycleStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Compile => "compile",
            Self::Instantiate => "instantiate",
            Self::Init => "init",
            Self::Event => "on-event",
            Self::Dispose => "dispose",
            Self::Decode => "decode",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WasmTrapKind {
    OutOfFuel { budget: Option<u64> },
    EpochInterrupted { deadline_ticks: Option<u64> },
    MemoryLimitExceeded { max_memory_bytes: usize },
    Unreachable,
    Other { detail: String },
}

impl fmt::Display for WasmTrapKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfFuel {
                budget: Some(limit),
            } => write!(f, "out of fuel (fuel budget: {limit})"),
            Self::OutOfFuel { budget: None } => f.write_str("out of fuel"),
            Self::EpochInterrupted {
                deadline_ticks: Some(ticks),
            } => {
                write!(f, "epoch interrupted (epoch deadline: {ticks} ticks)")
            }
            Self::EpochInterrupted {
                deadline_ticks: None,
            } => f.write_str("epoch interrupted"),
            Self::MemoryLimitExceeded { max_memory_bytes } => {
                write!(
                    f,
                    "memory limit exceeded (max_memory_bytes: {max_memory_bytes} bytes)"
                )
            }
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
        Self {
            plugin_name: plugin_name.into(),
            stage,
            event_name: None,
            trap: None,
            stderr_excerpt: None,
        }
    }

    pub fn with_event(mut self, event_name: impl Into<String>) -> Self {
        self.event_name = Some(event_name.into());
        self
    }

    pub fn with_trap(mut self, trap: WasmTrapKind) -> Self {
        self.trap = Some(trap);
        self
    }

    pub fn with_stderr_excerpt(mut self, stderr_excerpt: impl Into<String>) -> Self {
        self.stderr_excerpt = Some(stderr_excerpt.into());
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
        Self::Plugin {
            context,
            source: Box::new(self),
        }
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
        match self {
            Self::NativeAddonForbidden { path } => write!(
                f,
                "native addon plugin loading is forbidden (use sandboxed .wasm components): {}",
                path.display()
            ),
            Self::InvalidArtifact { message } => write!(f, "invalid wasm artifact: {message}"),
            Self::UnsupportedCoreModule { path: Some(path) } => write!(
                f,
                "unsupported core WebAssembly 1.0 module {}: Cordis requires a WebAssembly Component Model binary (wrap core WASI Preview 1 modules with `wasm-tools component new <module>.wasm --adapt wasi_snapshot_preview1.reactor.wasm -o <component>.wasm`)",
                path.display()
            ),
            Self::UnsupportedCoreModule { path: None } => f.write_str(
                "unsupported core WebAssembly 1.0 module: Cordis requires a WebAssembly Component Model binary (wrap core WASI Preview 1 modules with `wasm-tools component new <module>.wasm --adapt wasi_snapshot_preview1.reactor.wasm -o <component>.wasm`)",
            ),
            Self::Io { path, source } => write!(f, "failed to read wasm artifact {}: {source}", path.display()),
            Self::FileTooLarge { path, actual_bytes, max_bytes } => write!(
                f,
                "wasm artifact {} ({actual_bytes} bytes) exceeds maximum allowed size ({max_bytes} bytes)",
                path.display()
            ),
            Self::PayloadTooLarge { actual_bytes, max_bytes } => write!(
                f,
                "wasm payload ({actual_bytes} bytes) exceeds maximum allowed size ({max_bytes} bytes)"
            ),
            Self::Postcard(err) => write!(f, "postcard codec error: {err}"),
            #[cfg(not(target_arch = "wasm32"))]
            Self::Wasmtime(err) => write!(f, "wasmtime runtime error: {err}"),
            Self::GuestError(msg) => write!(f, "wasm guest error: {msg}"),
            Self::CapabilityDenied(msg) => write!(f, "capability denied: {msg}"),
            Self::InvalidManifest(msg) => write!(f, "invalid wasm plugin manifest: {msg}"),
            Self::IntegrityMismatch { plugin_name, reason } => {
                write!(f, "integrity verification failed for plugin \"{plugin_name}\": {reason}")
            }
            Self::MissingSignature { path } => {
                write!(f, "missing detached ML-DSA-65 signature sidecar: {}", path.display())
            }
            Self::InvalidSignatureEnvelope { reason } => {
                write!(f, "invalid ML-DSA-65 signature envelope: {reason}")
            }
            Self::UntrustedKey { key_id } => write!(f, "untrusted ML-DSA-65 signing key: {key_id}"),
            Self::DigestMismatch { expected, actual } => {
                write!(f, "BLAKE3 artifact digest mismatch: expected {expected}, got {actual}")
            }
            Self::InvalidSignature { key_id } => {
                write!(f, "invalid ML-DSA-65 signature for key {key_id}")
            }
            Self::PluginNameMismatch { expected, actual: Some(actual) } => write!(
                f,
                "WASM signature plugin_name mismatch: expected \"{expected}\", got \"{actual}\" (re-sign with `cordis sign-wasm <plugin>.wasm --key <secret-key.sk> --plugin-name {expected}`)"
            ),
            Self::PluginNameMismatch { expected, actual: None } => write!(
                f,
                "WASM signature is missing bound plugin_name (expected \"{expected}\"; re-sign with `cordis sign-wasm <plugin>.wasm --key <secret-key.sk> --plugin-name {expected}`)"
            ),
            Self::UnsignedPluginRejected { plugin_name } => write!(
                f,
                "unsigned WASM plugin \"{plugin_name}\" rejected under strict trust policy (sign with `cordis sign-wasm` or pass `--allow-unsigned-wasm` for development)"
            ),
            Self::TaskJoin(msg) => write!(f, "wasm host task join error: {msg}"),
            Self::Core(err) => write!(f, "cordis core error: {err}"),
            Self::Plugin { context, source } => {
                write!(f, "plugin \"{}\" failed during {}", context.plugin_name, context.stage)?;
                if let Some(event_name) = &context.event_name {
                    write!(f, " (event \"{event_name}\")")?;
                }
                if let Some(trap) = &context.trap {
                    write!(f, ": {trap}")?;
                } else {
                    write!(f, ": {source}")?;
                }
                if let Some(stderr) = &context.stderr_excerpt {
                    write!(f, " (stderr: {stderr})")?;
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
            Self::Postcard(err) => Some(err),
            #[cfg(not(target_arch = "wasm32"))]
            Self::Wasmtime(err) => Some(err.as_ref()),
            Self::Core(err) => Some(err),
            Self::Plugin { source, .. } => Some(source.as_ref()),
            _ => None,
        }
    }
}

impl From<postcard::Error> for WasmHostError {
    fn from(err: postcard::Error) -> Self {
        Self::Postcard(err)
    }
}
#[cfg(not(target_arch = "wasm32"))]
impl From<wasmtime::Error> for WasmHostError {
    fn from(err: wasmtime::Error) -> Self {
        Self::Wasmtime(err)
    }
}
#[cfg(not(target_arch = "wasm32"))]
impl From<tokio::task::JoinError> for WasmHostError {
    fn from(err: tokio::task::JoinError) -> Self {
        Self::TaskJoin(err.to_string())
    }
}
impl From<CoreError> for WasmHostError {
    fn from(err: CoreError) -> Self {
        Self::Core(err)
    }
}
impl From<WasmHostError> for CoreError {
    fn from(err: WasmHostError) -> Self {
        match err {
            WasmHostError::Core(core_err) => core_err,
            other => CoreError::custom(other.to_string()),
        }
    }
}
