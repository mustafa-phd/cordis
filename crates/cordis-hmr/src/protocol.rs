use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use cordis_core::integrity::Blake3Hash;
use cordis_fs::FsError;
use cordis_package_wasm::WasmHostError;
use serde::{Deserialize, Serialize};

/// Canonical MIME content type for `postcard`-encoded HMR control frames.
pub use cordis_package_wasm::POSTCARD_CONTENT_TYPE;

/// Canonical MIME content type for browser Server-Sent Events streams.
pub const SSE_CONTENT_TYPE: &str = "text/event-stream";

/// Binary `postcard` helpers re-exported from `cordis-package-wasm`.
pub use cordis_package_wasm::{decode_postcard, encode_postcard};

/// Forbidden native dynamic library extensions rejected by the WASM-only policy.
pub use cordis_package_wasm::wasm_policy::FORBIDDEN_NATIVE_EXTENSIONS;

/// Default debounce window coalescing rapid or partial `.wasm` filesystem writes.
pub const DEFAULT_DEBOUNCE: Duration = Duration::from_millis(50);

/// Default capacity of the broadcast channel carrying [`HmrEventEnvelope`] notifications.
pub const DEFAULT_EVENT_CHANNEL_CAPACITY: usize = 64;

/// Default capacity of the O(1) bounded replay ring buffer for `Last-Event-ID` recovery.
pub const DEFAULT_REPLAY_BUFFER_CAPACITY: usize = 128;

/// Maximum single binary frame payload size (16 MiB) for length-prefixed `postcard` frames.
pub const MAX_POSTCARD_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Maximum byte length of a custom HMR event name.
pub const MAX_CUSTOM_EVENT_NAME_LEN: usize = 128;

/// Maximum byte length of a custom HMR event payload (64 KiB).
pub const MAX_CUSTOM_EVENT_PAYLOAD_BYTES: usize = 64 * 1024;

/// Encodes `value` as a length-prefixed (`u32` big-endian) `postcard` binary frame.
pub fn encode_postcard_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    let payload = encode_postcard(value).map_err(|err| err.to_string())?;
    let len = u32::try_from(payload.len())
        .map_err(|_| "postcard frame exceeds u32 length prefix".to_owned())?;
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

/// Decodes a single length-prefixed (`u32` big-endian) `postcard` binary frame from `bytes`,
/// returning `(decoded_value, bytes_consumed)`.
pub fn decode_postcard_frame<T: for<'de> Deserialize<'de>>(
    bytes: &[u8],
) -> Result<(T, usize), String> {
    if bytes.len() < 4 {
        return Err("incomplete postcard frame length prefix".to_owned());
    }
    let len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if len > MAX_POSTCARD_FRAME_BYTES {
        return Err(format!(
            "postcard frame length {len} exceeds maximum {MAX_POSTCARD_FRAME_BYTES}"
        ));
    }
    let total = 4usize
        .checked_add(len)
        .ok_or_else(|| "postcard frame length overflow".to_owned())?;
    if bytes.len() < total {
        return Err(format!(
            "truncated postcard frame: expected {total} bytes, got {}",
            bytes.len()
        ));
    }
    let value = decode_postcard(&bytes[4..total]).map_err(|err| err.to_string())?;
    Ok((value, total))
}

/// Returns `true` if `path` ends with a forbidden native addon extension
/// (`.node`, `.so`, `.dylib`, `.dll`, `.pyd`, `.sl`) using plain suffix checks (zero regex).
pub use cordis_package_wasm::is_forbidden_native_extension;

/// Returns `true` if `path` ends with `.wasm` (case-insensitive, ignoring `?query`/`#fragment`,
/// zero regex).
pub use cordis_package_wasm::is_wasm_path;

/// Returns `true` if `path` ends with `.css` (ASCII case-insensitive, ignoring `?query`/`#fragment`,
/// zero regex) and has a non-empty file stem before `.css`.
pub fn is_css_path(path: &str) -> bool {
    let without_frag = path.split('#').next().unwrap_or(path);
    let clean = without_frag
        .split('?')
        .next()
        .unwrap_or(without_frag)
        .trim();
    if clean.is_empty() || clean.ends_with('/') || clean.ends_with('\\') {
        return false;
    }
    let file_name = clean.rsplit(['/', '\\']).next().unwrap_or(clean);
    let bytes = file_name.as_bytes();
    bytes.len() > 4 && bytes[bytes.len() - 4..].eq_ignore_ascii_case(b".css")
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

/// Returns `true` if `name` is a valid custom HMR event name using plain ASCII checks (zero regex).
///
/// A valid name is non-empty, at most [`MAX_CUSTOM_EVENT_NAME_LEN`] bytes, and consists solely of
/// ASCII alphanumeric characters plus `:`, `.`, `_`, and `-`.
pub fn is_valid_custom_event_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_CUSTOM_EVENT_NAME_LEN {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'-'))
}

/// Validates a custom HMR event name and payload byte size with zero regular expressions.
pub fn validate_custom_event(event: &str, payload: &str) -> Result<(), HmrError> {
    if !is_valid_custom_event_name(event) {
        return Err(HmrError::InvalidCustomEventName(event.to_owned()));
    }
    if payload.len() > MAX_CUSTOM_EVENT_PAYLOAD_BYTES {
        return Err(HmrError::CustomEventPayloadTooLarge {
            size: payload.len(),
            max: MAX_CUSTOM_EVENT_PAYLOAD_BYTES,
        });
    }
    Ok(())
}

/// Configuration for the WASM hot-reload watcher and debounce loop.
#[derive(Debug, Clone)]
pub struct HmrConfig {
    /// Debounce window used to coalesce rapid or partial `.wasm` writes.
    pub debounce: Duration,
    /// Broadcast channel capacity for [`HmrEventEnvelope`] subscribers.
    pub event_channel_capacity: usize,
    /// Bounded capacity of the O(1) replay ring buffer for `Last-Event-ID` recovery.
    pub replay_buffer_capacity: usize,
    /// Glob patterns passed to [`cordis_fs::WatchFilter::Patterns`] when watching directories.
    pub watch_patterns: Vec<String>,
}

impl Default for HmrConfig {
    fn default() -> Self {
        Self {
            debounce: DEFAULT_DEBOUNCE,
            event_channel_capacity: DEFAULT_EVENT_CHANNEL_CAPACITY,
            replay_buffer_capacity: DEFAULT_REPLAY_BUFFER_CAPACITY,
            watch_patterns: vec![
                "**/*.wasm".to_owned(),
                "**/*.wasm.sig".to_owned(),
                "**/*.css".to_owned(),
            ],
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
    /// WASM compilation or host runtime error from `cordis-package-wasm`.
    WasmHost(WasmHostError),
    /// Local I/O error.
    Io(std::io::Error),
    /// Requested plugin path is not registered in the HMR registry.
    NotRegistered(PathBuf),
    /// Custom HMR event name failed ASCII or length validation.
    InvalidCustomEventName(String),
    /// Custom HMR event payload exceeded [`MAX_CUSTOM_EVENT_PAYLOAD_BYTES`].
    CustomEventPayloadTooLarge {
        /// Actual payload size in bytes.
        size: usize,
        /// Maximum allowed payload size in bytes.
        max: usize,
    },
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
            Self::InvalidCustomEventName(name) => write!(
                f,
                "invalid custom HMR event name {name:?}: expected 1..={MAX_CUSTOM_EVENT_NAME_LEN} ASCII alphanumeric or ':', '.', '_', '-' characters"
            ),
            Self::CustomEventPayloadTooLarge { size, max } => write!(
                f,
                "custom HMR event payload size {size} bytes exceeds maximum {max} bytes"
            ),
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

/// Lifecycle phase in which a hot-reload attempt failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReloadErrorPhase {
    /// Manifest validation, integrity/signature verification, compilation, or dependency cycle check failed.
    Compile,
    /// One or more replaced fibers failed to settle and the reload was rolled back.
    SettleRollback,
}

impl ReloadErrorPhase {
    /// Returns a canonical lowercase string identifier for this phase.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compile => "compile",
            Self::SettleRollback => "settle_rollback",
        }
    }
}

impl fmt::Display for ReloadErrorPhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured error metadata emitted when a `.wasm` hot reload fails.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReloadError {
    /// Phase in which the reload failed (`Compile` or `SettleRollback`).
    pub phase: ReloadErrorPhase,
    /// Logical plugin name (from manifest or file stem).
    pub plugin_name: String,
    /// Canonical file path of the `.wasm` plugin.
    pub path: String,
    /// Human-readable error message.
    pub message: String,
    /// IDs of fibers that failed to settle (populated for `SettleRollback`).
    #[serde(default)]
    pub fiber_ids: Vec<u64>,
}

impl fmt::Display for ReloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}:{}] {}", self.phase, self.plugin_name, self.message)
    }
}

/// Typed, `postcard`-serializable event emitted for every hot-reload attempt and stream lifecycle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReloadEvent {
    /// Initial handshake event emitted when a client connects to `/hmr/events`.
    Connected {
        /// Latest monotonic event sequence ID observed at subscription time.
        latest_seq: u64,
        /// Unique per-instance server epoch identifier used to detect restarts.
        #[serde(default)]
        server_epoch: String,
    },
    /// Advisory signal instructing the client to perform a full reload because intermediate
    /// events were evicted from the bounded replay buffer or the subscriber lagged behind.
    FullReload {
        /// Human-readable explanation of why a full reload is required.
        reason: String,
    },
    /// A `.wasm` plugin was recompiled and swapped into live fibers via `ComponentRegistry`.
    Reloaded {
        /// Canonical file path of the reloaded `.wasm` plugin.
        path: String,
        /// Logical plugin name.
        plugin_name: String,
        /// Number of active fibers replaced in place.
        replaced_fibers: usize,
    },
    /// Compilation, validation, cycle check, or fiber settlement failed; the previous running plugin remains active.
    Failed {
        /// File path that failed to reload.
        path: String,
        /// Structured reload failure metadata.
        error: ReloadError,
    },
    /// A changed path was ignored (forbidden extension, non-`.wasm`, or unregistered).
    Skipped {
        /// File path that was skipped.
        path: String,
        /// Reason the path was skipped.
        reason: String,
    },
    /// A custom server or plugin notification broadcast to connected HMR subscribers.
    Custom {
        /// Validated ASCII custom event name (e.g. `plugin:state.updated`).
        event: String,
        /// Bounded UTF-8 event payload (e.g. serialized JSON or plain text).
        payload: String,
    },
    /// A watched `.css` stylesheet changed and can be hot-swapped in place without a full reload.
    CssUpdated {
        /// Canonical file path of the updated `.css` stylesheet.
        path: String,
        /// Browser-facing stylesheet href/URL path to match against `<link rel="stylesheet">`.
        href: String,
        /// Unix epoch timestamp in milliseconds used for cache-busting (`?t=<timestamp_ms>`).
        timestamp_ms: u64,
    },
}

impl ReloadEvent {
    /// Returns the SSE `event:` type token for this event.
    pub const fn event_type(&self) -> &'static str {
        match self {
            Self::Connected { .. } => "connected",
            Self::FullReload { .. } => "full-reload",
            Self::Reloaded { .. } => "reloaded",
            Self::Failed { .. } => "failed",
            Self::Skipped { .. } => "skipped",
            Self::Custom { .. } => "custom",
            Self::CssUpdated { .. } => "css-update",
        }
    }
}

/// Sequenced broadcast envelope wrapping a [`ReloadEvent`] with monotonic cursor and timestamp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HmrEventEnvelope {
    /// Monotonically increasing sequence ID used as `Last-Event-ID`.
    pub seq: u64,
    /// Unix epoch timestamp in milliseconds when the event was recorded.
    pub timestamp_ms: u64,
    /// Typed reload or stream lifecycle event payload.
    pub event: ReloadEvent,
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
    /// Current BLAKE3 head hash of the HMR transition [`cordis_core::integrity::IntegrityLedger`].
    #[serde(default)]
    pub ledger_head: Blake3Hash,
    /// Total number of verified transition entries in the HMR integrity ledger.
    #[serde(default)]
    pub ledger_len: u64,
    /// Latest monotonic sequence ID recorded in the HMR event stream.
    #[serde(default)]
    pub latest_seq: u64,
    /// Most recent structured reload failure, if any.
    #[serde(default)]
    pub last_error: Option<ReloadError>,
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
