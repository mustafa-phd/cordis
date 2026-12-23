//! Automatic WASM plugin and CSS stylesheet hot reload for Cordis.

pub mod http;
pub mod watcher;

pub use http::{
    HMR_CLIENT_ROUTE, HMR_EVENTS_ROUTE, HMR_RELOAD_ROUTE, HMR_SESSION_COOKIE_NAME, HmrHttpControl,
    JS_CONTENT_TYPE, loopback_bind_addr,
};
pub use watcher::WasmHmr;

use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use cordis_fs::FsError;
use cordis_package_wasm::WasmHostError;
use serde::{Deserialize, Serialize};

pub use cordis_package_wasm::{
    POSTCARD_CONTENT_TYPE, decode_postcard, encode_postcard, is_forbidden_native_extension,
    is_wasm_path,
};

pub const SSE_CONTENT_TYPE: &str = "text/event-stream";
pub const DEFAULT_DEBOUNCE: Duration = Duration::from_millis(50);
pub const DEFAULT_MAX_WAIT: Duration = Duration::from_millis(250);
pub const DEFAULT_MAX_PENDING: usize = 256;
pub const DEFAULT_CHANNEL_CAPACITY: usize = 256;

pub fn is_css_path(path: &str) -> bool {
    let clean = path.split(['#', '?']).next().unwrap_or(path).trim();
    let name = clean.rsplit(['/', '\\']).next().unwrap_or(clean).as_bytes();
    !clean.ends_with(['/', '\\'])
        && name.len() > 4
        && name[name.len() - 4..].eq_ignore_ascii_case(b".css")
}

#[derive(Debug, Clone)]
pub struct HmrConfig {
    pub debounce: Duration,
    pub max_wait: Duration,
    pub max_pending: usize,
    pub channel_capacity: usize,
}

impl Default for HmrConfig {
    fn default() -> Self {
        Self {
            debounce: DEFAULT_DEBOUNCE,
            max_wait: DEFAULT_MAX_WAIT,
            max_pending: DEFAULT_MAX_PENDING,
            channel_capacity: DEFAULT_CHANNEL_CAPACITY,
        }
    }
}

#[derive(Debug)]
pub enum HmrError {
    ForbiddenNativeExtension(PathBuf),
    Fs(FsError),
    WasmHost(WasmHostError),
    Invalid(String),
}

impl fmt::Display for HmrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ForbiddenNativeExtension(p) => write!(f, "forbidden native ext: {}", p.display()),
            Self::Fs(e) => write!(f, "fs error: {e}"),
            Self::WasmHost(e) => write!(f, "wasm host error: {e}"),
            Self::Invalid(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for HmrError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReloadErrorPhase {
    Compile,
    SettleRollback,
}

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
        write!(
            f,
            "[{:?}:{}] {}",
            self.phase, self.plugin_name, self.message
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReloadEvent {
    Connected {
        latest_seq: u64,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HmrEventEnvelope {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub event: ReloadEvent,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HmrReloadRequest {
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HmrReloadResponse {
    pub results: Vec<ReloadEvent>,
}
