use cordis_core::CoreError;
use cordis_core::integrity::Blake3Hash;
use std::fmt;
use std::path::PathBuf;

/// Lifecycle stage in which a WASM plugin host error occurred.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WasmLifecycleStage {
    /// Compiling `.wasm` bytes into a Wasmtime component.
    Compile,
    /// Instantiating a compiled component inside a Wasmtime store.
    Instantiate,
    /// Executing guest `lifecycle.init`.
    Init,
    /// Executing guest `lifecycle.on-event`.
    Event,
    /// Executing guest `lifecycle.dispose`.
    Dispose,
    /// Decoding a `postcard` payload returned by the guest.
    Decode,
}

impl fmt::Display for WasmLifecycleStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Compile => f.write_str("compile"),
            Self::Instantiate => f.write_str("instantiate"),
            Self::Init => f.write_str("init"),
            Self::Event => f.write_str("on-event"),
            Self::Dispose => f.write_str("dispose"),
            Self::Decode => f.write_str("decode"),
        }
    }
}

/// Classified cause of a WebAssembly runtime trap or resource limit violation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WasmTrapKind {
    /// Guest execution exhausted its configured fuel budget.
    OutOfFuel {
        /// Configured fuel budget for the failing stage, if any.
        budget: Option<u64>,
    },
    /// Guest execution was interrupted because its epoch deadline expired or the fiber aborted.
    EpochInterrupted {
        /// Configured epoch deadline in ticks, if any.
        deadline_ticks: Option<u64>,
    },
    /// Guest attempted to allocate or grow linear memory beyond `StoreLimits`.
    MemoryLimitExceeded {
        /// Configured maximum linear memory in bytes.
        max_memory_bytes: usize,
    },
    /// Guest executed a WebAssembly `unreachable` instruction.
    Unreachable,
    /// Any other Wasmtime trap or runtime error.
    Other {
        /// Plain description of the trap or runtime error.
        detail: String,
    },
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
            } => write!(f, "epoch interrupted (epoch deadline: {ticks} ticks)"),
            Self::EpochInterrupted {
                deadline_ticks: None,
            } => f.write_str("epoch interrupted"),
            Self::MemoryLimitExceeded { max_memory_bytes } => write!(
                f,
                "memory limit exceeded (max_memory_bytes: {max_memory_bytes} bytes)"
            ),
            Self::Unreachable => f.write_str("unreachable instruction executed"),
            Self::Other { detail } => f.write_str(detail),
        }
    }
}

/// Structured diagnostic context attached to a [`WasmHostError`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmErrorContext {
    /// Logical name of the plugin that failed.
    pub plugin_name: String,
    /// Lifecycle stage during which the failure occurred.
    pub stage: WasmLifecycleStage,
    /// Optional event name when failing during event dispatch or decoding.
    pub event_name: Option<String>,
    /// Optional classified trap details when a Wasmtime trap or limit violation occurred.
    pub trap: Option<WasmTrapKind>,
    /// Optional bounded guest WASI stderr excerpt captured before dropping a trapped store.
    pub stderr_excerpt: Option<String>,
}

impl WasmErrorContext {
    /// Creates a new [`WasmErrorContext`] for the given plugin and lifecycle stage.
    pub fn new(plugin_name: impl Into<String>, stage: WasmLifecycleStage) -> Self {
        Self {
            plugin_name: plugin_name.into(),
            stage,
            event_name: None,
            trap: None,
            stderr_excerpt: None,
        }
    }

    /// Attaches the logical event name associated with the failure.
    pub fn with_event(mut self, event_name: impl Into<String>) -> Self {
        self.event_name = Some(event_name.into());
        self
    }

    /// Attaches classified trap details to this context.
    pub fn with_trap(mut self, trap: WasmTrapKind) -> Self {
        self.trap = Some(trap);
        self
    }

    /// Attaches a bounded guest stderr excerpt to this context.
    pub fn with_stderr_excerpt(mut self, stderr_excerpt: impl Into<String>) -> Self {
        self.stderr_excerpt = Some(stderr_excerpt.into());
        self
    }
}

/// Errors produced by the Cordis WebAssembly Component Model host runtime.
#[derive(Debug)]
pub enum WasmHostError {
    /// Attempted to load a forbidden native library/addon (`.node`, `.so`, `.dylib`, `.dll`).
    NativeAddonForbidden { path: PathBuf },
    /// Attempted to load an artifact that is not a valid `.wasm` module/component.
    InvalidArtifact { message: String },
    /// Attempted to load a core WebAssembly 1.0 module (`\0asm\x01\x00\x00\x00`) instead of a
    /// WebAssembly Component Model binary (`\0asm\x0d\x00\x01\x00`).
    UnsupportedCoreModule { path: Option<PathBuf> },
    /// Failed to read a plugin artifact from disk.
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    /// A `.wasm` module or detached `.wasm.sig` sidecar exceeded its configured byte limit.
    FileTooLarge {
        path: PathBuf,
        actual_bytes: u64,
        max_bytes: usize,
    },
    /// A guest payload exceeded its configured byte limit.
    PayloadTooLarge {
        actual_bytes: usize,
        max_bytes: usize,
    },
    /// Postcard binary serialization or deserialization failed.
    Postcard(postcard::Error),
    /// Wasmtime engine, compilation, linking, or execution failure (including traps,
    /// fuel exhaustion, epoch interruption, and `StoreLimits` violations).
    #[cfg(not(target_arch = "wasm32"))]
    Wasmtime(wasmtime::Error),
    /// Guest plugin returned an application-level error string over WIT.
    GuestError(String),
    /// Capability check failed (e.g., calling a service not declared in `Inject`
    /// or escaping the virtual filesystem root).
    CapabilityDenied(String),
    /// A per-plugin [`crate::WasmPluginManifest`] is malformed or contains out-of-range fields.
    InvalidManifest(String),
    /// A `.wasm` binary failed manifest digest or post-quantum signature verification.
    IntegrityMismatch { plugin_name: String, reason: String },
    /// Required detached `.wasm.sig` signature sidecar file was not found.
    MissingSignature { path: PathBuf },
    /// A detached `.wasm.sig` signature envelope could not be decoded or is malformed.
    InvalidSignatureEnvelope { reason: String },
    /// The signing key ID in `.wasm.sig` is not present in the configured [`crate::WasmTrustStore`].
    UntrustedKey { key_id: Blake3Hash },
    /// The computed BLAKE3 digest of `.wasm` bytes did not match the signed or pinned digest.
    DigestMismatch {
        expected: Blake3Hash,
        actual: Blake3Hash,
    },
    /// The FIPS 204 ML-DSA-65 signature failed cryptographic verification.
    InvalidSignature { key_id: Blake3Hash },
    /// The signed `plugin_name` in `.wasm.sig` is missing or does not match the expected plugin name.
    PluginNameMismatch {
        expected: String,
        actual: Option<String>,
    },
    /// Unsigned `.wasm` plugin rejected under [`crate::WasmTrustPolicy::Strict`].
    UnsignedPluginRejected { plugin_name: String },
    /// A background host task (such as blocking WASM compilation) failed to join.
    TaskJoin(String),
    /// A `cordis-core` runtime error occurred.
    Core(CoreError),
    /// A contextualized plugin error carrying plugin name, lifecycle stage, and optional trap details.
    Plugin {
        context: WasmErrorContext,
        source: Box<WasmHostError>,
    },
}

impl WasmHostError {
    /// Wraps this error with structured plugin diagnostic context.
    pub fn with_context(self, context: WasmErrorContext) -> Self {
        Self::Plugin {
            context,
            source: Box::new(self),
        }
    }

    /// Returns the structured [`WasmErrorContext`], if present.
    pub fn context(&self) -> Option<&WasmErrorContext> {
        match self {
            Self::Plugin { context, .. } => Some(context),
            _ => None,
        }
    }

    /// Returns the failing plugin name, if attached.
    pub fn plugin_name(&self) -> Option<&str> {
        self.context().map(|ctx| ctx.plugin_name.as_str())
    }

    /// Returns the lifecycle stage, if attached.
    pub fn stage(&self) -> Option<WasmLifecycleStage> {
        self.context().map(|ctx| ctx.stage)
    }

    /// Returns the classified [`WasmTrapKind`], if attached.
    pub fn trap_kind(&self) -> Option<&WasmTrapKind> {
        self.context().and_then(|ctx| ctx.trap.as_ref())
    }

    /// Returns the bounded guest stderr excerpt, if attached.
    pub fn stderr_excerpt(&self) -> Option<&str> {
        self.context().and_then(|ctx| ctx.stderr_excerpt.as_deref())
    }

    /// Returns `true` if this error (or its wrapped source) originates from Wasmtime.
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
            Self::Io { path, source } => {
                write!(
                    f,
                    "failed to read wasm artifact {}: {source}",
                    path.display()
                )
            }
            Self::FileTooLarge {
                path,
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "wasm artifact {} ({actual_bytes} bytes) exceeds maximum allowed size ({max_bytes} bytes)",
                path.display()
            ),
            Self::PayloadTooLarge {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "wasm payload ({actual_bytes} bytes) exceeds maximum allowed size ({max_bytes} bytes)"
            ),
            Self::Postcard(err) => write!(f, "postcard codec error: {err}"),
            #[cfg(not(target_arch = "wasm32"))]
            Self::Wasmtime(err) => write!(f, "wasmtime runtime error: {err}"),
            Self::GuestError(msg) => write!(f, "wasm guest error: {msg}"),
            Self::CapabilityDenied(msg) => write!(f, "capability denied: {msg}"),
            Self::InvalidManifest(msg) => write!(f, "invalid wasm plugin manifest: {msg}"),
            Self::IntegrityMismatch {
                plugin_name,
                reason,
            } => write!(
                f,
                "integrity verification failed for plugin \"{plugin_name}\": {reason}"
            ),
            Self::MissingSignature { path } => write!(
                f,
                "missing detached ML-DSA-65 signature sidecar: {}",
                path.display()
            ),
            Self::InvalidSignatureEnvelope { reason } => {
                write!(f, "invalid ML-DSA-65 signature envelope: {reason}")
            }
            Self::UntrustedKey { key_id } => {
                write!(f, "untrusted ML-DSA-65 signing key: {key_id}")
            }
            Self::DigestMismatch { expected, actual } => write!(
                f,
                "BLAKE3 artifact digest mismatch: expected {expected}, got {actual}"
            ),
            Self::InvalidSignature { key_id } => {
                write!(f, "invalid ML-DSA-65 signature for key {key_id}")
            }
            Self::PluginNameMismatch {
                expected,
                actual: Some(actual),
            } => write!(
                f,
                "WASM signature plugin_name mismatch: expected \"{expected}\", got \"{actual}\" (re-sign with `cordis sign-wasm <plugin>.wasm --key <secret-key.sk> --plugin-name {expected}`)"
            ),
            Self::PluginNameMismatch {
                expected,
                actual: None,
            } => write!(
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
                write!(
                    f,
                    "plugin \"{}\" failed during {}",
                    context.plugin_name, context.stage
                )?;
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
