use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use cordis_core::integrity::Blake3Hash;
use cordis_fs::FsError;
use cordis_package_wasm::WasmHostError;
use serde::{Deserialize, Serialize};

pub use cordis_package_wasm::wasm_policy::FORBIDDEN_NATIVE_EXTENSIONS;
pub use cordis_package_wasm::{
    POSTCARD_CONTENT_TYPE, decode_postcard, encode_postcard, is_forbidden_native_extension,
    is_wasm_path,
};

pub const SSE_CONTENT_TYPE: &str = "text/event-stream";
pub const DEFAULT_DEBOUNCE: Duration = Duration::from_millis(50);
pub const DEFAULT_EVENT_CHANNEL_CAPACITY: usize = 64;
pub const DEFAULT_REPLAY_BUFFER_CAPACITY: usize = 128;
pub const MAX_POSTCARD_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_CUSTOM_EVENT_NAME_LEN: usize = 128;
pub const MAX_CUSTOM_EVENT_PAYLOAD_BYTES: usize = 64 * 1024;

/// Encodes `value` as a length-prefixed (`u32` big-endian) `postcard` binary frame.
pub fn encode_postcard_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    let payload = encode_postcard(value).map_err(|e| e.to_string())?;
    let len = u32::try_from(payload.len())
        .map_err(|_| "postcard frame exceeds u32 length prefix".to_owned())?;
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

/// Decodes a single length-prefixed (`u32` big-endian) `postcard` binary frame, returning `(value, bytes_consumed)`.
pub fn decode_postcard_frame<T: for<'de> Deserialize<'de>>(
    bytes: &[u8],
) -> Result<(T, usize), String> {
    let header: [u8; 4] = bytes
        .get(..4)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| "incomplete postcard frame length prefix".to_owned())?;
    let len = u32::from_be_bytes(header) as usize;
    if len > MAX_POSTCARD_FRAME_BYTES {
        return Err(format!(
            "postcard frame length {len} exceeds maximum {MAX_POSTCARD_FRAME_BYTES}"
        ));
    }
    let total = 4usize
        .checked_add(len)
        .ok_or_else(|| "postcard frame length overflow".to_owned())?;
    let payload = bytes.get(4..total).ok_or_else(|| {
        format!(
            "truncated postcard frame: expected {total} bytes, got {}",
            bytes.len()
        )
    })?;
    Ok((decode_postcard(payload).map_err(|e| e.to_string())?, total))
}

/// Returns `true` if `path` ends with `.css` (ASCII case-insensitive, ignoring `?query`/`#fragment`,
/// zero regex) with a non-empty file stem.
pub fn is_css_path(path: &str) -> bool {
    let clean = path.split(['#', '?']).next().unwrap_or(path).trim();
    if clean.is_empty() || clean.ends_with(['/', '\\']) {
        return false;
    }
    let name = clean.rsplit(['/', '\\']).next().unwrap_or(clean).as_bytes();
    name.len() > 4 && name[name.len() - 4..].eq_ignore_ascii_case(b".css")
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

/// Returns `true` if `name` is a valid custom HMR event name (`1..=128` ASCII `[A-Za-z0-9:._-]`).
pub fn is_valid_custom_event_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_CUSTOM_EVENT_NAME_LEN
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'-'))
}

/// Validates a custom HMR event name and payload byte size.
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
    pub debounce: Duration,
    pub event_channel_capacity: usize,
    pub replay_buffer_capacity: usize,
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
    ForbiddenNativeExtension(PathBuf),
    NonWasmPath(PathBuf),
    Fs(FsError),
    WasmHost(WasmHostError),
    Io(std::io::Error),
    NotRegistered(PathBuf),
    InvalidCustomEventName(String),
    CustomEventPayloadTooLarge { size: usize, max: usize },
}

impl fmt::Display for HmrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ForbiddenNativeExtension(p) => write!(
                f,
                "forbidden native addon extension rejected (WASM-only policy): {}",
                p.display()
            ),
            Self::NonWasmPath(p) => {
                write!(
                    f,
                    "only .wasm plugin files are allowed, got: {}",
                    p.display()
                )
            }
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
    Compile,
    SettleRollback,
}

impl ReloadErrorPhase {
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
    pub phase: ReloadErrorPhase,
    pub plugin_name: String,
    pub path: String,
    pub message: String,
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
    Connected {
        latest_seq: u64,
        #[serde(default)]
        server_epoch: String,
    },
    FullReload {
        reason: String,
    },
    Reloaded {
        path: String,
        plugin_name: String,
        replaced_fibers: usize,
    },
    Failed {
        path: String,
        error: ReloadError,
    },
    Skipped {
        path: String,
        reason: String,
    },
    Custom {
        event: String,
        payload: String,
    },
    CssUpdated {
        path: String,
        href: String,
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
    pub seq: u64,
    pub timestamp_ms: u64,
    pub event: ReloadEvent,
}

/// Binary `postcard` request payload sent to `POST /hmr/reload`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HmrReloadRequest {
    pub paths: Vec<String>,
}

/// Binary `postcard` response payload returned by `POST /hmr/reload`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HmrReloadResponse {
    pub results: Vec<ReloadEvent>,
}

/// Binary `postcard` response payload returned by `GET /hmr/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HmrStatusResponse {
    pub watched_plugins: Vec<String>,
    pub reloaded_count: u64,
    pub failed_count: u64,
    pub skipped_count: u64,
    #[serde(default)]
    pub ledger_head: Blake3Hash,
    #[serde(default)]
    pub ledger_len: u64,
    #[serde(default)]
    pub latest_seq: u64,
    #[serde(default)]
    pub last_error: Option<ReloadError>,
}

/// Binary `postcard` error payload returned by the `ntex` control endpoint on bad requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HmrErrorEnvelope {
    pub code: String,
    pub message: String,
}

impl HmrErrorEnvelope {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}
