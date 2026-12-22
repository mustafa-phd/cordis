#![forbid(unsafe_code)]

//! Automatic WASM plugin hot reload for Cordis.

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
