use cordis_core::CoreError;
use std::fmt;
use std::path::PathBuf;

/// Errors produced by the Cordis WebAssembly Component Model host runtime.
#[derive(Debug)]
pub enum WasmHostError {
    /// Attempted to load a forbidden native library/addon (`.node`, `.so`, `.dylib`, `.dll`).
    NativeAddonForbidden { path: PathBuf },
    /// Attempted to load an artifact that is not a valid `.wasm` module/component.
    InvalidArtifact { message: String },
    /// Failed to read a plugin artifact from disk.
    Io {
        path: PathBuf,
        source: std::io::Error,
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
    /// A background host task (such as blocking WASM compilation) failed to join.
    TaskJoin(String),
    /// A `cordis-core` runtime error occurred.
    Core(CoreError),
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
            Self::Io { path, source } => {
                write!(
                    f,
                    "failed to read wasm artifact {}: {source}",
                    path.display()
                )
            }
            Self::Postcard(err) => write!(f, "postcard codec error: {err}"),
            #[cfg(not(target_arch = "wasm32"))]
            Self::Wasmtime(err) => write!(f, "wasmtime runtime error: {err}"),
            Self::GuestError(msg) => write!(f, "wasm guest error: {msg}"),
            Self::CapabilityDenied(msg) => write!(f, "capability denied: {msg}"),
            Self::TaskJoin(msg) => write!(f, "wasm host task join error: {msg}"),
            Self::Core(err) => write!(f, "cordis core error: {err}"),
        }
    }
}

impl std::error::Error for WasmHostError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Postcard(err) => Some(err),
            Self::Core(err) => Some(err),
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
