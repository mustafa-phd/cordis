#![forbid(unsafe_code)]

//! Automatic WASM plugin hot reload for Cordis.
//!
//! Provides:
//! - A registry of watched `.wasm` plugins mapping canonical paths to active `cordis-core`
//!   [`cordis_core::Component`]s, [`cordis_core::Inject`] capabilities, and optional
//!   [`cordis_package_wasm::WasmPluginObserver`] instances.
//! - Filesystem watching via [`cordis_fs::Fs::watch`] (`cordis_fs::local` `notify` watcher +
//!   `WatchFilter::Patterns`) with configurable `tokio::time` debouncing and serialized reload
//!   transactions.
//! - WASM-only enforcement rejecting forbidden native addon extensions (`.node`, `.so`, `.dylib`,
//!   `.dll`, `.pyd`, `.sl`) using plain suffix checks with zero regular expressions.
//! - Rollback-safe async compilation via `WasmPluginLoader::compile_file_async` before calling
//!   `WasmPluginLoader::reload` (`ComponentRegistry::replace`).
//! - Typed `postcard`-serializable [`ReloadEvent`] notifications and an optional loopback-only
//!   (`127.0.0.1`) `ntex` binary control endpoint using `application/x-postcard` (zero JSON).
//!
//! On `wasm32` targets, only [`protocol`] types and suffix validators are compiled so
//! workspace-wide `wasm32-unknown-unknown` builds succeed cleanly.

#[cfg(all(not(target_arch = "wasm32"), feature = "ntex"))]
pub mod http;
pub mod protocol;
#[cfg(not(target_arch = "wasm32"))]
pub mod watcher;

#[cfg(all(not(target_arch = "wasm32"), feature = "ntex"))]
pub use http::{
    HMR_CLIENT_ROUTE, HMR_EVENTS_ROUTE, HMR_RELOAD_ROUTE, HMR_SESSION_COOKIE_NAME,
    HMR_STATUS_ROUTE, HmrHttpControl, JS_CONTENT_TYPE, loopback_bind_addr,
};
pub use protocol::{
    DEFAULT_DEBOUNCE, DEFAULT_EVENT_CHANNEL_CAPACITY, DEFAULT_REPLAY_BUFFER_CAPACITY,
    FORBIDDEN_NATIVE_EXTENSIONS, HmrConfig, HmrError, HmrErrorEnvelope, HmrEventEnvelope,
    HmrReloadRequest, HmrReloadResponse, HmrStatusResponse, MAX_CUSTOM_EVENT_NAME_LEN,
    MAX_CUSTOM_EVENT_PAYLOAD_BYTES, MAX_POSTCARD_FRAME_BYTES, POSTCARD_CONTENT_TYPE, ReloadError,
    ReloadErrorPhase, ReloadEvent, SSE_CONTENT_TYPE, decode_postcard, decode_postcard_frame,
    encode_postcard, encode_postcard_frame, is_css_path, is_forbidden_native_extension,
    is_valid_custom_event_name, is_wasm_path, validate_custom_event, validate_wasm_path,
};
#[cfg(not(target_arch = "wasm32"))]
pub use watcher::{WasmHmr, WatchedPlugin};
