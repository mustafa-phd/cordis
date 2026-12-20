use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use cordis_fs::FsError;
use cordis_wasm_host::WasmHostError;
use serde::{Deserialize, Serialize};

/// Canonical MIME content type for `postcard`-encoded HMR control frames.
pub use cordis_wasm_host::POSTCARD_CONTENT_TYPE;

/// Binary `postcard` helpers re-exported from `cordis-wasm-host`.
pub use cordis_wasm_host::{decode_postcard, encode_postcard};

/// Forbidden native dynamic library extensions rejected by the WASM-only policy.
pub const FORBIDDEN_NATIVE_EXTENSIONS: &[&str] = &[".node", ".so", ".dylib", ".dll", ".pyd", ".sl"];

/// Default debounce window coalescing rapid or partial `.wasm` filesystem writes.
pub const DEFAULT_DEBOUNCE: Duration = Duration::from_millis(50);

/// Default capacity of the broadcast channel carrying [`ReloadEvent`] notifications.
pub const DEFAULT_EVENT_CHANNEL_CAPACITY: usize = 64;

/// Returns `true` if `path` ends with a forbidden native addon extension
/// (`.node`, `.so`, `.dylib`, `.dll`, `.pyd`, `.sl`) using plain suffix checks (zero regex).
pub fn is_forbidden_native_extension(path: &str) -> bool {
    let without_frag = path.split('#').next().unwrap_or(path);
    let clean = without_frag.split('?').next().unwrap_or(without_frag);
    let lower = clean.to_ascii_lowercase();
    FORBIDDEN_NATIVE_EXTENSIONS
        .iter()
        .any(|ext| lower.ends_with(ext))
}

/// Returns `true` if `path` ends with `.wasm` (case-insensitive, zero regex).
pub fn is_wasm_path(path: &str) -> bool {
    let without_frag = path.split('#').next().unwrap_or(path);
    let clean = without_frag.split('?').next().unwrap_or(without_frag);
    clean.to_ascii_lowercase().ends_with(".wasm")
}

/// Validates that `path` is a `.wasm` file and not a forbidden native dynamic library.
pub fn validate_wasm_path(path: &Path) -> Result<(), HmrError> {
    let text = path.to_string_lossy();
    if is_forbidden_native_extension(&text) {
        return Err(HmrError::ForbiddenNativeExtension(path.to_path_buf()));
    }
    if !is_wasm_path(&text) {
        return Err(HmrError::NonWasmPath(path.to_path_buf()));
    }
    Ok(())
}

/// Configuration for the WASM hot-reload watcher and debounce loop.
#[derive(Debug, Clone)]
pub struct HmrConfig {
    /// Debounce window used to coalesce rapid or partial `.wasm` writes.
    pub debounce: Duration,
    /// Broadcast channel capacity for [`ReloadEvent`] subscribers.
    pub event_channel_capacity: usize,
    /// Glob patterns passed to [`cordis_fs::WatchFilter::Patterns`] when watching directories.
    pub watch_patterns: Vec<String>,
}

impl Default for HmrConfig {
    fn default() -> Self {
        Self {
            debounce: DEFAULT_DEBOUNCE,
            event_channel_capacity: DEFAULT_EVENT_CHANNEL_CAPACITY,
            watch_patterns: vec!["**/*.wasm".to_owned()],
        }
    }
}

/// Errors returned by `cordis-hmr` registration and watching operations.
#[derive(Debug)]
pub enum HmrError {
    /// A forbidden native dynamic library (`.node`, `.so`, `.dylib`, `.dll`, `.pyd`, `.sl`) was supplied.
    ForbiddenNativeExtension(PathBuf),
    /// A non-`.wasm` file path was supplied.
    NonWasmPath(PathBuf),
    /// Filesystem or watcher error from `cordis-fs`.
    Fs(FsError),
    /// WASM compilation or host runtime error from `cordis-wasm-host`.
    WasmHost(WasmHostError),
    /// Local I/O error.
    Io(std::io::Error),
    /// Requested plugin path is not registered in the HMR registry.
    NotRegistered(PathBuf),
}

impl fmt::Display for HmrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ForbiddenNativeExtension(p) => write!(
                f,
                "forbidden native addon extension rejected (WASM-only policy): {}",
                p.display()
            ),
            Self::NonWasmPath(p) => write!(
                f,
                "only .wasm plugin files are allowed, got: {}",
                p.display()
            ),
            Self::Fs(err) => write!(f, "fs error: {err}"),
            Self::WasmHost(err) => write!(f, "wasm host error: {err}"),
            Self::Io(err) => write!(f, "io error: {err}"),
            Self::NotRegistered(p) => {
                write!(f, "plugin path is not registered for HMR: {}", p.display())
            }
        }
    }
}

impl std::error::Error for HmrError {}

impl From<FsError> for HmrError {
    fn from(err: FsError) -> Self {
        Self::Fs(err)
    }
}

impl From<WasmHostError> for HmrError {
    fn from(err: WasmHostError) -> Self {
        Self::WasmHost(err)
    }
}

impl From<std::io::Error> for HmrError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Typed, `postcard`-serializable event emitted for every hot-reload attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReloadEvent {
    /// A `.wasm` plugin was recompiled and swapped into live fibers via `ComponentRegistry::replace`.
    Reloaded {
        /// Canonical file path of the reloaded `.wasm` plugin.
        path: String,
        /// Logical plugin name.
        plugin_name: String,
        /// Number of active fibers replaced in place.
        replaced_fibers: usize,
    },
    /// Compilation or validation failed; the previous running plugin remains active.
    Failed {
        /// File path that failed to reload.
        path: String,
        /// Human-readable failure detail.
        error: String,
    },
    /// A changed path was ignored (forbidden extension, non-`.wasm`, or unregistered).
    Skipped {
        /// File path that was skipped.
        path: String,
        /// Reason the path was skipped.
        reason: String,
    },
}

/// Binary `postcard` request payload sent to `POST /hmr/reload`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HmrReloadRequest {
    /// Paths to reload. If empty, all currently watched plugins are reloaded.
    pub paths: Vec<String>,
}

/// Binary `postcard` response payload returned by `POST /hmr/reload`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HmrReloadResponse {
    /// Per-path reload outcomes in transaction order.
    pub results: Vec<ReloadEvent>,
}

/// Binary `postcard` response payload returned by `GET /hmr/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HmrStatusResponse {
    /// Sorted list of canonical `.wasm` plugin paths currently watched.
    pub watched_plugins: Vec<String>,
    /// Total successful reloads since creation.
    pub reloaded_count: u64,
    /// Total failed reload attempts since creation.
    pub failed_count: u64,
    /// Total skipped paths since creation.
    pub skipped_count: u64,
}

/// Binary `postcard` error payload returned by the `ntex` control endpoint on bad requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HmrErrorEnvelope {
    /// Machine-readable error code.
    pub code: String,
    /// Human-readable error message.
    pub message: String,
}

impl HmrErrorEnvelope {
    /// Creates a new [`HmrErrorEnvelope`].
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_forbidden_native_extensions_and_accepts_wasm() {
        for ext in [
            ".node", ".so", ".dylib", ".dll", ".pyd", ".sl", ".SO", ".DLL",
        ] {
            let candidate = format!("/plugins/evil{ext}");
            assert!(
                is_forbidden_native_extension(&candidate),
                "expected {candidate} to be rejected"
            );
            assert!(!is_wasm_path(&candidate));
            assert!(matches!(
                validate_wasm_path(Path::new(&candidate)),
                Err(HmrError::ForbiddenNativeExtension(_))
            ));
        }

        assert!(is_wasm_path("/plugins/good.wasm"));
        assert!(is_wasm_path("/plugins/GOOD.WASM?v=1#frag"));
        assert!(!is_forbidden_native_extension("/plugins/good.wasm"));
        assert!(validate_wasm_path(Path::new("/plugins/good.wasm")).is_ok());
        assert!(matches!(
            validate_wasm_path(Path::new("/plugins/readme.txt")),
            Err(HmrError::NonWasmPath(_))
        ));
    }

    #[test]
    fn postcard_roundtrip_for_protocol_messages() {
        let ev = ReloadEvent::Reloaded {
            path: "/tmp/demo.wasm".to_owned(),
            plugin_name: "demo".to_owned(),
            replaced_fibers: 2,
        };
        let bytes = encode_postcard(&ev).unwrap();
        let decoded: ReloadEvent = decode_postcard(&bytes).unwrap();
        assert_eq!(decoded, ev);

        let req = HmrReloadRequest {
            paths: vec!["/tmp/demo.wasm".to_owned()],
        };
        let req_bytes = encode_postcard(&req).unwrap();
        assert_eq!(
            decode_postcard::<HmrReloadRequest>(&req_bytes).unwrap(),
            req
        );

        let status = HmrStatusResponse {
            watched_plugins: vec!["/tmp/demo.wasm".to_owned()],
            reloaded_count: 1,
            failed_count: 0,
            skipped_count: 3,
        };
        let status_bytes = encode_postcard(&status).unwrap();
        assert_eq!(
            decode_postcard::<HmrStatusResponse>(&status_bytes).unwrap(),
            status
        );
    }
}
