//! Typed `postcard` client wrappers for built-in Cordis host RPC services.
//!
//! Every request and response type matches the binary `postcard` wire envelopes
//! implemented in `crates/cordis-wasm-host/src/abi.rs` and `bridges.rs`.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

#[cfg(feature = "runtime")]
use crate::codec::GuestError;
#[cfg(feature = "runtime")]
use crate::runtime::call_service;

/// Canonical host RPC service name for outbound HTTP requests.
pub const SERVICE_HTTP: &str = "http";
/// Canonical host RPC service name for scoped timers.
pub const SERVICE_TIMER: &str = "timer";
/// Canonical host RPC service name for structured logging.
pub const SERVICE_LOGGER: &str = "logger";
/// Canonical host RPC service name for allowlisted environment reads.
pub const SERVICE_ENV: &str = "env";
/// Canonical host RPC service name for HTTP server route registration.
pub const SERVICE_SERVER: &str = "server";
/// Canonical host RPC service name for server-side rendering hooks and fragments.
pub const SERVICE_SSR: &str = "ssr";
/// Canonical host RPC service name for workspace package manager queries.
pub const SERVICE_PACKAGE_MANAGER: &str = "package_manager";
/// Canonical host RPC service name for extended virtual filesystem mutations (`mkdir`, `remove`, `rename`).
pub const SERVICE_FS_EXT: &str = "fs_ext";
/// Canonical host RPC service name for isolated key-value storage.
pub const SERVICE_KV: &str = "kv";
/// Canonical host RPC service name for per-plugin runtime variables.
pub const SERVICE_VARIABLES: &str = "variables";

/// Typed `postcard` client for the `http` host service.
pub mod http {
    use super::*;

    /// Outbound HTTP request envelope sent over `cordis:plugin/service` (`http::request`).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct HttpRequest {
        /// HTTP method (e.g. `"GET"`, `"POST"`).
        pub method: String,
        /// Target URL.
        pub url: String,
        /// Request headers as `(name, value)` pairs.
        pub headers: Vec<(String, String)>,
        /// Raw request body bytes.
        pub body: Vec<u8>,
        /// Optional request timeout in milliseconds.
        pub timeout_ms: Option<u64>,
    }

    /// Outbound HTTP response envelope returned by `http::request`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct HttpResponse {
        /// HTTP status code.
        pub status: u16,
        /// Response headers as `(name, value)` pairs.
        pub headers: Vec<(String, String)>,
        /// Raw response body bytes.
        pub body: Vec<u8>,
    }

    /// Sends an outbound HTTP request through the host `http` RPC bridge.
    #[cfg(feature = "runtime")]
    pub fn request(req: &HttpRequest) -> Result<HttpResponse, GuestError> {
        call_service(SERVICE_HTTP, "request", req)
    }

    /// Convenience helper for sending an HTTP `GET` request.
    #[cfg(feature = "runtime")]
    pub fn get(url: &str) -> Result<HttpResponse, GuestError> {
        request(&HttpRequest {
            method: "GET".to_string(),
            url: url.to_string(),
            headers: Vec::new(),
            body: Vec::new(),
            timeout_ms: None,
        })
    }

    /// Convenience helper for sending an HTTP `POST` request with raw body bytes.
    #[cfg(feature = "runtime")]
    pub fn post(url: &str, body: Vec<u8>) -> Result<HttpResponse, GuestError> {
        request(&HttpRequest {
            method: "POST".to_string(),
            url: url.to_string(),
            headers: Vec::new(),
            body,
            timeout_ms: None,
        })
    }
}

/// Typed `postcard` client for the `timer` host service.
pub mod timer {
    use super::*;

    /// Request to schedule a fiber-scoped timeout or repeating interval.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ScheduleTimerRequest {
        /// Delay (or interval period) in milliseconds.
        pub delay_ms: u64,
        /// Logical event name emitted on `WasmEvent` when the timer fires.
        pub event_name: String,
        /// `postcard`-encoded event payload delivered when the timer fires.
        pub payload: Vec<u8>,
        /// When `true`, repeats every `delay_ms`; when `false`, fires once.
        pub repeat: bool,
    }

    /// Response returned when a timer is scheduled.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ScheduleTimerResponse {
        /// Host-assigned timer handle ID.
        pub timer_id: u64,
    }

    /// Request to cancel a previously scheduled timer.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct CancelTimerRequest {
        /// Timer ID returned by [`set_timeout`] or [`set_interval`].
        pub timer_id: u64,
    }

    /// Response returned when cancelling a timer.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct CancelTimerResponse {
        /// `true` if the timer existed and was cancelled.
        pub cancelled: bool,
    }

    /// Schedules a one-shot timer that emits `event_name` with a `postcard`-encoded `payload`
    /// after `delay_ms`.
    #[cfg(feature = "runtime")]
    pub fn set_timeout<T: Serialize + ?Sized>(
        delay_ms: u64,
        event_name: &str,
        payload: &T,
    ) -> Result<u64, GuestError> {
        let bytes = crate::codec::encode(payload)?;
        set_timeout_raw(delay_ms, event_name, bytes)
    }

    /// Schedules a one-shot timer that emits `event_name` with pre-encoded raw `payload` bytes
    /// after `delay_ms`.
    #[cfg(feature = "runtime")]
    pub fn set_timeout_raw(
        delay_ms: u64,
        event_name: &str,
        payload: Vec<u8>,
    ) -> Result<u64, GuestError> {
        let resp: ScheduleTimerResponse = call_service(
            SERVICE_TIMER,
            "schedule",
            &ScheduleTimerRequest {
                delay_ms,
                event_name: event_name.to_string(),
                payload,
                repeat: false,
            },
        )?;
        Ok(resp.timer_id)
    }

    /// Schedules a repeating interval timer that emits `event_name` with a `postcard`-encoded
    /// `payload` every `delay_ms`.
    #[cfg(feature = "runtime")]
    pub fn set_interval<T: Serialize + ?Sized>(
        delay_ms: u64,
        event_name: &str,
        payload: &T,
    ) -> Result<u64, GuestError> {
        let bytes = crate::codec::encode(payload)?;
        set_interval_raw(delay_ms, event_name, bytes)
    }

    /// Schedules a repeating interval timer that emits `event_name` with pre-encoded raw `payload`
    /// bytes every `delay_ms`.
    #[cfg(feature = "runtime")]
    pub fn set_interval_raw(
        delay_ms: u64,
        event_name: &str,
        payload: Vec<u8>,
    ) -> Result<u64, GuestError> {
        let resp: ScheduleTimerResponse = call_service(
            SERVICE_TIMER,
            "schedule",
            &ScheduleTimerRequest {
                delay_ms,
                event_name: event_name.to_string(),
                payload,
                repeat: true,
            },
        )?;
        Ok(resp.timer_id)
    }

    /// Cancels a scheduled timer by ID.
    #[cfg(feature = "runtime")]
    pub fn cancel(timer_id: u64) -> Result<bool, GuestError> {
        let resp: CancelTimerResponse =
            call_service(SERVICE_TIMER, "cancel", &CancelTimerRequest { timer_id })?;
        Ok(resp.cancelled)
    }
}

/// Typed `postcard` client for the `logger` host service.
pub mod logger {
    use super::*;

    /// Log severity level matching `cordis_logger::LoggerLevel`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
    #[repr(u8)]
    pub enum LogLevel {
        /// Error severity.
        Error = 0,
        /// Warning severity.
        Warn = 1,
        /// Informational severity.
        Info = 2,
        /// Debug severity.
        Debug = 3,
    }

    /// Structured log entry sent to the host `logger` RPC bridge.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct LogEntry {
        /// Severity level.
        pub level: LogLevel,
        /// Logger name / target.
        pub target: String,
        /// Log message text.
        pub message: String,
        /// Optional structured key/value fields.
        pub fields: Vec<(String, String)>,
    }

    /// Emits a structured [`LogEntry`] through the host `logger` service.
    #[cfg(feature = "runtime")]
    pub fn log_entry(entry: &LogEntry) -> Result<(), GuestError> {
        call_service(SERVICE_LOGGER, "log", entry)
    }

    /// Emits a plain log message at the given [`LogLevel`].
    #[cfg(feature = "runtime")]
    pub fn log(level: LogLevel, target: &str, message: &str) -> Result<(), GuestError> {
        log_entry(&LogEntry {
            level,
            target: target.to_string(),
            message: message.to_string(),
            fields: Vec::new(),
        })
    }

    /// Emits an error-level log message.
    #[cfg(feature = "runtime")]
    pub fn error(target: &str, message: &str) -> Result<(), GuestError> {
        log(LogLevel::Error, target, message)
    }

    /// Emits a warning-level log message.
    #[cfg(feature = "runtime")]
    pub fn warn(target: &str, message: &str) -> Result<(), GuestError> {
        log(LogLevel::Warn, target, message)
    }

    /// Emits an info-level log message.
    #[cfg(feature = "runtime")]
    pub fn info(target: &str, message: &str) -> Result<(), GuestError> {
        log(LogLevel::Info, target, message)
    }

    /// Emits a debug-level log message.
    #[cfg(feature = "runtime")]
    pub fn debug(target: &str, message: &str) -> Result<(), GuestError> {
        log(LogLevel::Debug, target, message)
    }
}

/// Typed `postcard` client for the allowlisted `env` host service.
pub mod env {
    use super::*;

    /// Request to read a single allowlisted environment variable.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct EnvGetRequest {
        /// Environment variable name.
        pub key: String,
    }

    /// Response containing the environment variable value if set.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct EnvGetResponse {
        /// Variable value if present in the host environment.
        pub value: Option<String>,
    }

    /// Response listing all allowlisted environment variable names.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct EnvListResponse {
        /// Sorted list of allowlisted environment variable keys.
        pub keys: Vec<String>,
    }

    /// Reads an allowlisted environment variable from the host `env` service.
    #[cfg(feature = "runtime")]
    pub fn get(key: &str) -> Result<Option<String>, GuestError> {
        let resp: EnvGetResponse = call_service(
            SERVICE_ENV,
            "get",
            &EnvGetRequest {
                key: key.to_string(),
            },
        )?;
        Ok(resp.value)
    }

    /// Lists all environment variable keys explicitly allowlisted for this host bridge.
    #[cfg(feature = "runtime")]
    pub fn list_allowed_keys() -> Result<Vec<String>, GuestError> {
        let resp: EnvListResponse = call_service(SERVICE_ENV, "list", &())?;
        Ok(resp.keys)
    }
}

/// Typed `postcard` client for the `server` host service.
pub mod server {
    use super::*;

    /// Request to register an HTTP route routed to a guest event name.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RegisterRouteRequest {
        /// HTTP method (e.g. `"GET"`, `"POST"`).
        pub method: String,
        /// Route path (e.g. `"/api/v1/hello"`).
        pub path: String,
        /// Event name delivered to `lifecycle.on-event` when the route matches.
        pub event_name: String,
    }

    /// Response returned after registering an HTTP route.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RegisterRouteResponse {
        /// Host-assigned route ID.
        pub route_id: u64,
    }

    /// Request to unregister a previously registered HTTP route.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct UnregisterRouteRequest {
        /// Route ID returned by [`register_route`].
        pub route_id: u64,
    }

    /// Response returned after unregistering a route.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct UnregisterRouteResponse {
        /// `true` if the route existed and was removed.
        pub removed: bool,
    }

    /// Canonical MIME content type for `postcard`-encoded binary envelopes.
    pub const POSTCARD_CONTENT_TYPE: &str = "application/x-postcard";

    /// Canonical `postcard`-encoded HTTP request envelope exchanged between
    /// `cordis-server` and sandboxed WASM plugin route handlers.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct HttpRequestEnvelope {
        /// HTTP method (e.g. `"GET"`, `"POST"`).
        pub method: String,
        /// Full request target URL (path + optional `?query`).
        pub url: String,
        /// Request path (e.g. `"/api/v1/echo"`).
        pub path: String,
        /// Parsed query string `(key, value)` pairs.
        pub query: Vec<(String, String)>,
        /// Request headers as `(name, value)` pairs.
        pub headers: Vec<(String, String)>,
        /// Named route parameters extracted by the router.
        pub params: alloc::collections::BTreeMap<String, String>,
        /// Raw or `postcard`-encoded request body bytes.
        pub body: Vec<u8>,
    }

    impl HttpRequestEnvelope {
        /// Serializes this request envelope to binary `postcard` bytes.
        pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
            postcard::to_allocvec(self)
        }

        /// Deserializes an [`HttpRequestEnvelope`] from binary `postcard` bytes,
        /// rejecting any trailing unconsumed bytes.
        pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
            let (value, trailing) = postcard::take_from_bytes(bytes)?;
            if !trailing.is_empty() {
                return Err(postcard::Error::DeserializeBadEncoding);
            }
            Ok(value)
        }
    }

    /// Canonical `postcard`-encoded HTTP response envelope returned by sandboxed
    /// WASM plugin route handlers to `cordis-server`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct HttpResponseEnvelope {
        /// HTTP status code (e.g. `200`, `404`, `500`).
        pub status: u16,
        /// Optional HTTP reason phrase (empty string uses the default reason phrase).
        pub status_text: String,
        /// Response headers as `(name, value)` pairs.
        pub headers: Vec<(String, String)>,
        /// Raw or `postcard`-encoded response body bytes.
        pub body: Vec<u8>,
    }

    impl HttpResponseEnvelope {
        /// Constructs a response with an explicit status code, `application/x-postcard`
        /// content type, and raw body bytes.
        pub fn new(status: u16, body: Vec<u8>) -> Self {
            Self {
                status,
                status_text: String::new(),
                headers: alloc::vec![(
                    "content-type".to_string(),
                    POSTCARD_CONTENT_TYPE.to_string(),
                )],
                body,
            }
        }

        /// Constructs a `200 OK` response carrying a `postcard`-encoded value.
        pub fn ok_postcard<T: Serialize + ?Sized>(value: &T) -> Result<Self, postcard::Error> {
            Ok(Self {
                status: 200,
                status_text: String::new(),
                headers: alloc::vec![(
                    "content-type".to_string(),
                    POSTCARD_CONTENT_TYPE.to_string(),
                )],
                body: postcard::to_allocvec(value)?,
            })
        }

        /// Creates a `200 OK` UTF-8 text response envelope.
        pub fn text(body: impl Into<String>) -> Self {
            Self {
                status: 200,
                status_text: String::new(),
                headers: alloc::vec![(
                    "content-type".to_string(),
                    "text/plain;charset=UTF-8".to_string(),
                )],
                body: body.into().into_bytes(),
            }
        }

        /// Creates a response envelope with the given status and raw body bytes (without default headers).
        pub fn with_status(status: u16, body: Vec<u8>) -> Self {
            Self {
                status,
                status_text: String::new(),
                headers: Vec::new(),
                body,
            }
        }

        /// Sets the HTTP status reason phrase on this response envelope.
        pub fn with_status_text(mut self, status_text: impl Into<String>) -> Self {
            self.status_text = status_text.into();
            self
        }

        /// Serializes this response envelope to binary `postcard` bytes.
        pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
            postcard::to_allocvec(self)
        }

        /// Deserializes an [`HttpResponseEnvelope`] from binary `postcard` bytes,
        /// rejecting any trailing unconsumed bytes.
        pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
            let (value, trailing) = postcard::take_from_bytes(bytes)?;
            if !trailing.is_empty() {
                return Err(postcard::Error::DeserializeBadEncoding);
            }
            Ok(value)
        }
    }

    /// Backwards-compatible alias for [`HttpRequestEnvelope`].
    pub type ServerRequest = HttpRequestEnvelope;

    /// Backwards-compatible alias for [`HttpResponseEnvelope`].
    pub type ServerResponse = HttpResponseEnvelope;

    /// Registers an HTTP route on the host `server` service.
    #[cfg(feature = "runtime")]
    pub fn register_route(method: &str, path: &str, event_name: &str) -> Result<u64, GuestError> {
        let resp: RegisterRouteResponse = call_service(
            SERVICE_SERVER,
            "register_route",
            &RegisterRouteRequest {
                method: method.to_string(),
                path: path.to_string(),
                event_name: event_name.to_string(),
            },
        )?;
        Ok(resp.route_id)
    }

    /// Unregisters a previously registered HTTP route by ID.
    #[cfg(feature = "runtime")]
    pub fn unregister_route(route_id: u64) -> Result<bool, GuestError> {
        let resp: UnregisterRouteResponse = call_service(
            SERVICE_SERVER,
            "unregister_route",
            &UnregisterRouteRequest { route_id },
        )?;
        Ok(resp.removed)
    }
}

/// Typed `postcard` client for the `ssr` host service.
pub mod ssr {
    use super::*;

    /// Escaped head element contributed by a WASM plugin (wire-compatible with `cordis_ssr::HeadElement`).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub enum HeadElement {
        /// `<meta name="..." content="...">`
        Meta {
            /// Meta `name` attribute.
            name: String,
            /// Meta `content` attribute.
            content: String,
        },
        /// `<link rel="..." href="...">`
        Link {
            /// Link `rel` attribute.
            rel: String,
            /// Link `href` attribute.
            href: String,
        },
        /// `<style>...</style>` CSS text.
        Style(String),
    }

    /// Fragment body payload returned by SSR fragment renderers (wire-compatible with `cordis_ssr::FragmentBody`).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub enum FragmentBody {
        /// Plain text to be HTML-escaped by the host.
        Text(String),
        /// Pre-escaped HTML markup.
        Markup(String),
        /// Render error message.
        Error(String),
    }

    /// Deferred SSR fragment request envelope (wire-compatible with `cordis_ssr::FragmentRequest`).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct FragmentRequest {
        /// Suspense slot identifier assigned by the host renderer.
        pub slot_id: u64,
        /// Target WASM plugin name.
        pub plugin: String,
        /// Named fragment entrypoint exported by the plugin.
        pub fragment: String,
        /// Request path being rendered.
        pub path: String,
        /// Opaque binary `postcard`-encoded props payload.
        pub props: Vec<u8>,
    }

    /// Deferred SSR fragment response envelope (wire-compatible with `cordis_ssr::FragmentResponse`).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct FragmentResponse {
        /// Matching suspense slot identifier.
        pub slot_id: u64,
        /// Optional head elements contributed by the guest.
        pub head: Vec<HeadElement>,
        /// Fragment body or error.
        pub body: FragmentBody,
    }

    /// Request to render a named SSR fragment through the host `ssr` service (`ssr::render_fragment`).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RenderFragmentRequest {
        /// Named fragment identifier.
        pub fragment: String,
        /// Request path being rendered.
        pub path: String,
        /// `postcard`-encoded props payload.
        pub props: Vec<u8>,
    }

    /// Response returned by `ssr::render_fragment`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RenderFragmentResponse {
        /// Head elements emitted while rendering the fragment.
        pub head: Vec<HeadElement>,
        /// Rendered fragment body or error.
        pub body: FragmentBody,
    }

    /// Request to register a `<head>` rendering hook routed to a guest event (`ssr::register_head_hook`).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RegisterHeadHookRequest {
        /// Event name delivered to `lifecycle.on-event` when rendering `<head>`.
        pub event_name: String,
        /// Ordering priority (lower values execute earlier).
        pub priority: i32,
    }

    /// Response returned by `ssr::register_head_hook`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RegisterHeadHookResponse {
        /// Host-assigned head hook handle ID.
        pub hook_id: u64,
    }

    /// Request to unregister a previously registered `<head>` hook (`ssr::unregister_head_hook`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct UnregisterHeadHookRequest {
        /// Hook ID returned by [`register_head_hook`].
        pub hook_id: u64,
    }

    /// Response returned by `ssr::unregister_head_hook`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct UnregisterHeadHookResponse {
        /// `true` if the hook existed and was removed.
        pub removed: bool,
    }

    /// Renders a named SSR fragment with typed `postcard`-encoded `props`.
    #[cfg(feature = "runtime")]
    pub fn render_fragment<P: Serialize + ?Sized>(
        fragment: &str,
        path: &str,
        props: &P,
    ) -> Result<RenderFragmentResponse, GuestError> {
        let props_bytes = crate::codec::encode(props)?;
        call_service(
            SERVICE_SSR,
            "render_fragment",
            &RenderFragmentRequest {
                fragment: fragment.to_string(),
                path: path.to_string(),
                props: props_bytes,
            },
        )
    }

    /// Registers a `<head>` rendering hook routed to `event_name` with the given `priority`.
    #[cfg(feature = "runtime")]
    pub fn register_head_hook(event_name: &str, priority: i32) -> Result<u64, GuestError> {
        let resp: RegisterHeadHookResponse = call_service(
            SERVICE_SSR,
            "register_head_hook",
            &RegisterHeadHookRequest {
                event_name: event_name.to_string(),
                priority,
            },
        )?;
        Ok(resp.hook_id)
    }

    /// Unregisters a previously registered `<head>` rendering hook by ID.
    #[cfg(feature = "runtime")]
    pub fn unregister_head_hook(hook_id: u64) -> Result<bool, GuestError> {
        let resp: UnregisterHeadHookResponse = call_service(
            SERVICE_SSR,
            "unregister_head_hook",
            &UnregisterHeadHookRequest { hook_id },
        )?;
        Ok(resp.removed)
    }

    /// Request to render a host-registered template through the `ssr` service (`ssr::render_template`).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RenderTemplateRequest {
        /// Logical template identifier or path registered on the host.
        pub template_id: String,
        /// Opaque binary `postcard`-encoded props payload.
        pub props: Vec<u8>,
    }

    /// Response returned by `ssr::render_template`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RenderTemplateResponse {
        /// Rendered and host-bounded HTML output.
        pub html: String,
    }

    /// Untrusted content source contributed by a WASM plugin to a named layout slot.
    ///
    /// All guest slot output is escaped on the host with `cordis_ssr::escape_text`
    /// and bounded by `MAX_OUTPUT` — external WASM plugins never receive raw HTML bypasses.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub enum SlotProviderSource {
        /// Static untrusted text contribution (HTML-escaped on the host).
        Text(String),
        /// Dynamic guest event name invoked via `lifecycle.on-event` (output HTML-escaped on the host).
        Event(String),
    }

    /// Request to register a named layout slot provider (`ssr::register_slot_provider`).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RegisterSlotProviderRequest {
        /// Target named layout slot (e.g. `"sidebar"`, `"footer"`).
        pub slot_name: String,
        /// Static text or dynamic guest event source (always escaped on the host).
        pub source: SlotProviderSource,
        /// Ordering priority within the slot (lower values render earlier).
        pub priority: i32,
    }

    /// Response returned by `ssr::register_slot_provider`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RegisterSlotProviderResponse {
        /// Host-assigned slot provider handle ID.
        pub slot_id: u64,
    }

    /// Request to unregister a previously registered layout slot provider (`ssr::unregister_slot_provider`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct UnregisterSlotProviderRequest {
        /// Slot provider ID returned by [`register_slot_provider`].
        pub slot_id: u64,
    }

    /// Response returned by `ssr::unregister_slot_provider`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct UnregisterSlotProviderResponse {
        /// `true` if the slot provider existed and was removed.
        pub removed: bool,
    }

    /// Renders a host-registered template with typed `postcard`-encoded `props`.
    #[cfg(feature = "runtime")]
    pub fn render_template<P: Serialize + ?Sized>(
        template_id: &str,
        props: &P,
    ) -> Result<RenderTemplateResponse, GuestError> {
        let props_bytes = crate::codec::encode(props)?;
        call_service(
            SERVICE_SSR,
            "render_template",
            &RenderTemplateRequest {
                template_id: template_id.to_string(),
                props: props_bytes,
            },
        )
    }

    /// Registers a named layout slot provider owned by the calling plugin.
    #[cfg(feature = "runtime")]
    pub fn register_slot_provider(
        slot_name: &str,
        source: SlotProviderSource,
        priority: i32,
    ) -> Result<u64, GuestError> {
        let resp: RegisterSlotProviderResponse = call_service(
            SERVICE_SSR,
            "register_slot_provider",
            &RegisterSlotProviderRequest {
                slot_name: slot_name.to_string(),
                source,
                priority,
            },
        )?;
        Ok(resp.slot_id)
    }

    /// Convenience helper registering a static text layout slot contribution (escaped on host).
    #[cfg(feature = "runtime")]
    pub fn register_slot_text(
        slot_name: &str,
        text: &str,
        priority: i32,
    ) -> Result<u64, GuestError> {
        register_slot_provider(
            slot_name,
            SlotProviderSource::Text(text.to_string()),
            priority,
        )
    }

    /// Convenience helper registering a dynamic event-backed layout slot provider (output escaped on host).
    #[cfg(feature = "runtime")]
    pub fn register_slot_event(
        slot_name: &str,
        event_name: &str,
        priority: i32,
    ) -> Result<u64, GuestError> {
        register_slot_provider(
            slot_name,
            SlotProviderSource::Event(event_name.to_string()),
            priority,
        )
    }

    /// Unregisters a previously registered layout slot provider by ID.
    #[cfg(feature = "runtime")]
    pub fn unregister_slot_provider(slot_id: u64) -> Result<bool, GuestError> {
        let resp: UnregisterSlotProviderResponse = call_service(
            SERVICE_SSR,
            "unregister_slot_provider",
            &UnregisterSlotProviderRequest { slot_id },
        )?;
        Ok(resp.removed)
    }
}

/// Typed `postcard` client for the `package_manager` host service.
pub mod package_manager {
    use super::*;

    /// Resolved workspace package metadata (wire-compatible with `cordis_package_manager::wire::WirePackageState`).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct PackageInfo {
        /// Package name (e.g. `"cordis"` or `"@cordisjs/core"`).
        pub name: String,
        /// Optional resolved version string.
        pub version: Option<String>,
        /// Resolution identifier or registry specifier.
        pub resolution: String,
        /// Whether this package is a local workspace package.
        pub local: bool,
        /// Canonical virtual or filesystem path to the package root.
        pub realpath: String,
    }

    /// Request to inspect a single installed package (`package_manager::get`).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct GetPackageRequest {
        /// Package name to look up.
        pub name: String,
    }

    /// Response returned by `package_manager::get`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct GetPackageResponse {
        /// Package metadata if installed/known.
        pub package: Option<PackageInfo>,
    }

    /// Response returned by `package_manager::list`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ListPackagesResponse {
        /// All installed/known packages visible to this workspace.
        pub packages: Vec<PackageInfo>,
    }

    /// Request to resolve a package specifier (`package_manager::resolve`).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ResolvePackageRequest {
        /// Package or module specifier to resolve.
        pub specifier: String,
        /// Optional base directory for relative resolution.
        pub from_dir: Option<String>,
    }

    /// Response returned by `package_manager::resolve`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ResolvePackageResponse {
        /// Resolved entry path if found.
        pub resolved_path: Option<String>,
    }

    /// Active package manager agent metadata (`package_manager::agent`).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct AgentInfoResponse {
        /// Detected agent name (e.g. `"npm"`, `"pnpm"`, `"yarn"`).
        pub name: String,
        /// Detected agent version, if available.
        pub version: Option<String>,
    }

    /// Looks up metadata for a single package by name.
    #[cfg(feature = "runtime")]
    pub fn get(name: &str) -> Result<Option<PackageInfo>, GuestError> {
        let resp: GetPackageResponse = call_service(
            SERVICE_PACKAGE_MANAGER,
            "get",
            &GetPackageRequest {
                name: name.to_string(),
            },
        )?;
        Ok(resp.package)
    }

    /// Lists all workspace/installed packages reported by the host `package_manager` service.
    #[cfg(feature = "runtime")]
    pub fn list() -> Result<Vec<PackageInfo>, GuestError> {
        let resp: ListPackagesResponse = call_service(SERVICE_PACKAGE_MANAGER, "list", &())?;
        Ok(resp.packages)
    }

    /// Resolves a package `specifier`, optionally relative to `from_dir`.
    #[cfg(feature = "runtime")]
    pub fn resolve(specifier: &str, from_dir: Option<&str>) -> Result<Option<String>, GuestError> {
        let resp: ResolvePackageResponse = call_service(
            SERVICE_PACKAGE_MANAGER,
            "resolve",
            &ResolvePackageRequest {
                specifier: specifier.to_string(),
                from_dir: from_dir.map(ToString::to_string),
            },
        )?;
        Ok(resp.resolved_path)
    }

    /// Queries the active package manager agent name and version.
    #[cfg(feature = "runtime")]
    pub fn agent() -> Result<AgentInfoResponse, GuestError> {
        call_service(SERVICE_PACKAGE_MANAGER, "agent", &())
    }
}

/// Typed `postcard` client for the isolated `kv` host service.
pub mod kv {
    use super::*;

    /// Request to read a binary value from a named KV store (`kv::get`).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct KvGetRequest {
        /// Logical store name (e.g. `"default"` or a manifest-declared store).
        pub store: String,
        /// Key to read.
        pub key: String,
    }

    /// Response returned by `kv::get`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct KvGetResponse {
        /// Raw value bytes if the key exists.
        pub value: Option<Vec<u8>>,
    }

    /// Request to write a binary value into a named KV store (`kv::set`).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct KvSetRequest {
        /// Logical store name.
        pub store: String,
        /// Key to write.
        pub key: String,
        /// Raw value bytes to store.
        pub value: Vec<u8>,
    }

    /// Request to delete a key from a named KV store (`kv::delete`).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct KvDeleteRequest {
        /// Logical store name.
        pub store: String,
        /// Key to delete.
        pub key: String,
    }

    /// Response returned by `kv::delete`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct KvDeleteResponse {
        /// `true` if the key existed and was removed.
        pub deleted: bool,
    }

    /// Request to check whether a key exists in a named KV store (`kv::exists`).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct KvExistsRequest {
        /// Logical store name.
        pub store: String,
        /// Key to check.
        pub key: String,
    }

    /// Response returned by `kv::exists`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct KvExistsResponse {
        /// `true` if the key exists.
        pub exists: bool,
    }

    /// Request to list keys in a named KV store (`kv::list_keys`).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct KvListKeysRequest {
        /// Logical store name.
        pub store: String,
    }

    /// Response returned by `kv::list_keys`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct KvListKeysResponse {
        /// Sorted list of keys currently stored in the named KV store.
        pub keys: Vec<String>,
    }

    /// Reads raw bytes for `key` from `store`.
    #[cfg(feature = "runtime")]
    pub fn get(store: &str, key: &str) -> Result<Option<Vec<u8>>, GuestError> {
        let resp: KvGetResponse = call_service(
            SERVICE_KV,
            "get",
            &KvGetRequest {
                store: store.to_string(),
                key: key.to_string(),
            },
        )?;
        Ok(resp.value)
    }

    /// Reads and `postcard`-decodes a typed value for `key` from `store`.
    #[cfg(feature = "runtime")]
    pub fn get_typed<T: serde::de::DeserializeOwned>(
        store: &str,
        key: &str,
    ) -> Result<Option<T>, GuestError> {
        match get(store, key)? {
            Some(bytes) => Ok(Some(crate::codec::decode(&bytes)?)),
            None => Ok(None),
        }
    }

    /// Writes raw `value` bytes for `key` into `store`.
    #[cfg(feature = "runtime")]
    pub fn set(store: &str, key: &str, value: Vec<u8>) -> Result<(), GuestError> {
        call_service(
            SERVICE_KV,
            "set",
            &KvSetRequest {
                store: store.to_string(),
                key: key.to_string(),
                value,
            },
        )
    }

    /// `postcard`-encodes `value` and writes it for `key` into `store`.
    #[cfg(feature = "runtime")]
    pub fn set_typed<T: Serialize + ?Sized>(
        store: &str,
        key: &str,
        value: &T,
    ) -> Result<(), GuestError> {
        let bytes = crate::codec::encode(value)?;
        set(store, key, bytes)
    }

    /// Deletes `key` from `store`, returning `true` if it existed.
    #[cfg(feature = "runtime")]
    pub fn delete(store: &str, key: &str) -> Result<bool, GuestError> {
        let resp: KvDeleteResponse = call_service(
            SERVICE_KV,
            "delete",
            &KvDeleteRequest {
                store: store.to_string(),
                key: key.to_string(),
            },
        )?;
        Ok(resp.deleted)
    }

    /// Returns `true` if `key` exists in `store`.
    #[cfg(feature = "runtime")]
    pub fn exists(store: &str, key: &str) -> Result<bool, GuestError> {
        let resp: KvExistsResponse = call_service(
            SERVICE_KV,
            "exists",
            &KvExistsRequest {
                store: store.to_string(),
                key: key.to_string(),
            },
        )?;
        Ok(resp.exists)
    }

    /// Lists all keys currently stored in `store`.
    #[cfg(feature = "runtime")]
    pub fn list_keys(store: &str) -> Result<Vec<String>, GuestError> {
        let resp: KvListKeysResponse = call_service(
            SERVICE_KV,
            "list_keys",
            &KvListKeysRequest {
                store: store.to_string(),
            },
        )?;
        Ok(resp.keys)
    }
}

/// Typed `postcard` client for the per-plugin `variables` host service.
pub mod variables {
    use super::*;

    /// Request to read a scoped runtime variable (`variables::get`).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct VariableGetRequest {
        /// Variable name.
        pub key: String,
    }

    /// Response returned by `variables::get`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct VariableGetResponse {
        /// Variable value if present.
        pub value: Option<String>,
    }

    /// Response returned by `variables::list_keys`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct VariableListKeysResponse {
        /// Sorted list of variable keys permitted for the calling plugin.
        pub keys: Vec<String>,
    }

    /// Reads a scoped runtime variable by `key`.
    #[cfg(feature = "runtime")]
    pub fn get(key: &str) -> Result<Option<String>, GuestError> {
        let resp: VariableGetResponse = call_service(
            SERVICE_VARIABLES,
            "get",
            &VariableGetRequest {
                key: key.to_string(),
            },
        )?;
        Ok(resp.value)
    }

    /// Lists all runtime variable keys permitted for this plugin.
    #[cfg(feature = "runtime")]
    pub fn list_keys() -> Result<Vec<String>, GuestError> {
        let resp: VariableListKeysResponse = call_service(SERVICE_VARIABLES, "list_keys", &())?;
        Ok(resp.keys)
    }
}

#[cfg(all(test, feature = "runtime", not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::testing::TestHarness;

    #[test]
    fn ssr_template_and_slot_provider_postcard_helpers_round_trip() {
        let harness = TestHarness::new();

        harness.mock_service_typed::<ssr::RenderTemplateRequest, ssr::RenderTemplateResponse, _>(
            SERVICE_SSR,
            "render_template",
            |req| {
                let title: String = crate::codec::decode(&req.props).unwrap();
                Ok(ssr::RenderTemplateResponse {
                    html: alloc::format!("<h1>{}:{title}</h1>", req.template_id),
                })
            },
        );
        let rendered = ssr::render_template("pages/home.astro", &"Cordis").unwrap();
        assert_eq!(rendered.html, "<h1>pages/home.astro:Cordis</h1>");

        harness.mock_service_typed::<
            ssr::RegisterSlotProviderRequest,
            ssr::RegisterSlotProviderResponse,
            _,
        >(SERVICE_SSR, "register_slot_provider", |req| {
            match req.source {
                ssr::SlotProviderSource::Text(ref t) => {
                    assert_eq!(req.slot_name, "sidebar");
                    assert_eq!(t, "widget");
                    assert_eq!(req.priority, 5);
                    Ok(ssr::RegisterSlotProviderResponse { slot_id: 11 })
                }
                ssr::SlotProviderSource::Event(ref ev) => {
                    assert_eq!(req.slot_name, "footer");
                    assert_eq!(ev, "slot:footer");
                    assert_eq!(req.priority, 10);
                    Ok(ssr::RegisterSlotProviderResponse { slot_id: 12 })
                }
            }
        });
        assert_eq!(ssr::register_slot_text("sidebar", "widget", 5).unwrap(), 11);
        assert_eq!(
            ssr::register_slot_event("footer", "slot:footer", 10).unwrap(),
            12
        );

        harness.mock_service_typed::<
            ssr::UnregisterSlotProviderRequest,
            ssr::UnregisterSlotProviderResponse,
            _,
        >(SERVICE_SSR, "unregister_slot_provider", |req| {
            Ok(ssr::UnregisterSlotProviderResponse {
                removed: req.slot_id == 11,
            })
        });
        assert!(ssr::unregister_slot_provider(11).unwrap());
        assert!(!ssr::unregister_slot_provider(99).unwrap());
    }
}
