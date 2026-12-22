//! Adapter mounting sandboxed WASM plugin HTTP routes directly onto [`cordis_server::Server`].
//!
//! Replaces standalone `ntex` catch-all routing with direct `cordis-server` integration so
//! WASM plugin routes automatically inherit O(1)/O(segments) `RouteIndex` matching,
//! named path parameters, `bodyLimit`, `server/route-check` ACLs, `server/error` cascades,
//! dynamic compression, and `cordis-core` fiber disposal.

use crate::abi::{HttpRequestEnvelope, HttpResponseEnvelope, WasmPluginAbiVersion};
use crate::error::WasmHostError;
use crate::loader::{WasmPluginHandle, WasmPluginHandleSlot};
use cordis_core::Context;
use cordis_server::wasm::WasmHttpHandler;
use cordis_server::{HttpRoute, RouteOptions, RoutePath, Server, ServerError, WasmPluginHandler};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

/// Route event name prefix dispatched to WASM plugins handling HTTP routes.
pub const HTTP_ROUTE_EVENT_PREFIX: &str = "http:route:";

/// Host-side error callback invoked whenever a mounted WASM route handler fails.
///
/// Receives the full [`WasmHostError`] and the generated correlation ID.
pub type WasmHttpErrorHook = Arc<dyn Fn(&WasmHostError, &str) + Send + Sync + 'static>;

/// Formats the default guest `lifecycle.on-event` name for an HTTP `(method, path)` route.
pub fn wasm_route_event_name(method: &str, path: &str) -> String {
    format!(
        "{HTTP_ROUTE_EVENT_PREFIX}{} {path}",
        method.to_ascii_uppercase()
    )
}

/// Builds an async [`WasmPluginHandler`] that forwards `postcard`-encoded
/// [`crate::HttpRequestEnvelope`] bytes directly to [`WasmPluginHandle::call_event`]
/// and returns the raw `postcard`-encoded [`crate::HttpResponseEnvelope`] bytes.
///
/// Performs zero extra `postcard` encoding or decoding on the host side so each
/// HTTP request incurs exactly one encode and one decode inside `cordis-server`.
pub fn wasm_plugin_handler(
    event_name: impl Into<String>,
    handle: WasmPluginHandle,
) -> WasmPluginHandler {
    wasm_plugin_handler_with_hook(event_name, handle, None, None)
}

async fn dispatch_http_bytes(
    handle: &WasmPluginHandle,
    event_name: &str,
    req_bytes: Vec<u8>,
) -> Result<Vec<u8>, WasmHostError> {
    if handle.abi_version() == WasmPluginAbiVersion::V0_1_0 {
        return handle.call_event(event_name, req_bytes).await;
    }
    let request = HttpRequestEnvelope::from_postcard(&req_bytes)?;
    let response = handle.call_http_request(event_name, &request).await?;
    Ok(response.to_postcard()?)
}

async fn dispatch_http_typed(
    handle: &WasmPluginHandle,
    event_name: &str,
    request: HttpRequestEnvelope,
) -> Result<HttpResponseEnvelope, WasmHostError> {
    if handle.abi_version() == WasmPluginAbiVersion::V0_2_0 {
        return handle.call_http_request(event_name, &request).await;
    }
    let req_bytes = request.to_postcard()?;
    let resp_bytes = handle.call_event(event_name, req_bytes).await?;
    Ok(HttpResponseEnvelope::from_postcard(&resp_bytes)?)
}

fn map_wasm_http_error(
    err: WasmHostError,
    error_hook: &Option<Arc<RwLock<Option<WasmHttpErrorHook>>>>,
    next_error_id: &Option<Arc<AtomicU64>>,
) -> ServerError {
    let correlation_id = match next_error_id {
        Some(counter) => {
            let seq = counter.fetch_add(1, Ordering::Relaxed) + 1;
            format!("wasm-http-{seq:016x}")
        }
        None => "wasm-http".to_owned(),
    };
    if let Some(hook_slot) = error_hook {
        let hook = hook_slot
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if let Some(hook) = hook {
            hook(&err, &correlation_id);
        }
    }
    ServerError::internal(format!(
        "wasm plugin error (correlation_id: {correlation_id})"
    ))
}

fn wasm_plugin_handler_with_hook(
    event_name: impl Into<String>,
    handle: WasmPluginHandle,
    error_hook: Option<Arc<RwLock<Option<WasmHttpErrorHook>>>>,
    next_error_id: Option<Arc<AtomicU64>>,
) -> WasmPluginHandler {
    let event_name = Arc::<str>::from(event_name.into());
    Arc::new(move |req_bytes: Vec<u8>| {
        let handle = handle.clone();
        let event_name = Arc::clone(&event_name);
        let error_hook = error_hook.clone();
        let next_error_id = next_error_id.clone();
        Box::pin(async move {
            dispatch_http_bytes(&handle, &event_name, req_bytes)
                .await
                .map_err(|err| map_wasm_http_error(err, &error_hook, &next_error_id))
        })
    })
}

fn wasm_plugin_handler_from_slot_with_hook(
    event_name: impl Into<String>,
    slot: WasmPluginHandleSlot,
    error_hook: Option<Arc<RwLock<Option<WasmHttpErrorHook>>>>,
    next_error_id: Option<Arc<AtomicU64>>,
) -> WasmPluginHandler {
    let event_name = Arc::<str>::from(event_name.into());
    Arc::new(move |req_bytes: Vec<u8>| {
        let slot = slot.clone();
        let event_name = Arc::clone(&event_name);
        let error_hook = error_hook.clone();
        let next_error_id = next_error_id.clone();
        Box::pin(async move {
            let Some(handle) = slot.get() else {
                return Err(ServerError::internal("wasm plugin handle unavailable"));
            };
            dispatch_http_bytes(&handle, &event_name, req_bytes)
                .await
                .map_err(|err| map_wasm_http_error(err, &error_hook, &next_error_id))
        })
    })
}

fn wasm_http_handler_with_hook(
    event_name: impl Into<String>,
    handle: WasmPluginHandle,
    error_hook: Option<Arc<RwLock<Option<WasmHttpErrorHook>>>>,
    next_error_id: Option<Arc<AtomicU64>>,
) -> WasmHttpHandler {
    let event_name = Arc::<str>::from(event_name.into());
    Arc::new(move |request: HttpRequestEnvelope| {
        let handle = handle.clone();
        let event_name = Arc::clone(&event_name);
        let error_hook = error_hook.clone();
        let next_error_id = next_error_id.clone();
        Box::pin(async move {
            dispatch_http_typed(&handle, &event_name, request)
                .await
                .map_err(|err| map_wasm_http_error(err, &error_hook, &next_error_id))
        })
    })
}

fn wasm_http_handler_from_slot_with_hook(
    event_name: impl Into<String>,
    slot: WasmPluginHandleSlot,
    error_hook: Option<Arc<RwLock<Option<WasmHttpErrorHook>>>>,
    next_error_id: Option<Arc<AtomicU64>>,
) -> WasmHttpHandler {
    let event_name = Arc::<str>::from(event_name.into());
    Arc::new(move |request: HttpRequestEnvelope| {
        let slot = slot.clone();
        let event_name = Arc::clone(&event_name);
        let error_hook = error_hook.clone();
        let next_error_id = next_error_id.clone();
        Box::pin(async move {
            let Some(handle) = slot.get() else {
                return Err(ServerError::internal("wasm plugin handle unavailable"));
            };
            dispatch_http_typed(&handle, &event_name, request)
                .await
                .map_err(|err| map_wasm_http_error(err, &error_hook, &next_error_id))
        })
    })
}

/// Adapter that mounts sandboxed WASM plugin HTTP routes directly onto a
/// [`cordis_server::Server`] with optional host-side error observation.
///
/// Holds no duplicate route table and mounts no separate catch-all `ntex` service;
/// all routing, path parameter extraction, ACL checks, body limits, error cascades,
/// compression, and fiber-scoped disposal are handled directly by [`Server`].
#[derive(Clone)]
pub struct WasmHttpBridge {
    server: Server,
    error_hook: Arc<RwLock<Option<WasmHttpErrorHook>>>,
    next_error_id: Arc<AtomicU64>,
}

impl WasmHttpBridge {
    /// Creates a new [`WasmHttpBridge`] bound to `server`.
    pub fn new(server: Server) -> Self {
        Self {
            server,
            error_hook: Arc::new(RwLock::new(None)),
            next_error_id: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Returns a reference to the underlying [`cordis_server::Server`].
    pub fn server(&self) -> &Server {
        &self.server
    }

    /// Attaches a host-side error callback invoked whenever a mounted WASM route handler fails.
    pub fn with_error_hook<F>(self, hook: F) -> Self
    where
        F: Fn(&WasmHostError, &str) + Send + Sync + 'static,
    {
        self.set_error_hook(hook);
        self
    }

    /// Sets or replaces the host-side error callback invoked on WASM route handler failures.
    pub fn set_error_hook<F>(&self, hook: F)
    where
        F: Fn(&WasmHostError, &str) + Send + Sync + 'static,
    {
        *self
            .error_hook
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::new(hook));
    }

    /// Creates an async [`WasmPluginHandler`] bound to `handle` and `event_name`
    /// that reports any execution errors to this bridge's error hook.
    pub fn handler(
        &self,
        event_name: impl Into<String>,
        handle: WasmPluginHandle,
    ) -> WasmPluginHandler {
        wasm_plugin_handler_with_hook(
            event_name,
            handle,
            Some(Arc::clone(&self.error_hook)),
            Some(Arc::clone(&self.next_error_id)),
        )
    }

    /// Creates an async [`WasmPluginHandler`] bound to a fiber-scoped [`WasmPluginHandleSlot`]
    /// and `event_name`, resolving the live [`WasmPluginHandle`] on each incoming request so
    /// routes can be mounted during `lifecycle.init` before the handle is finalized.
    pub fn handler_from_slot(
        &self,
        event_name: impl Into<String>,
        slot: WasmPluginHandleSlot,
    ) -> WasmPluginHandler {
        wasm_plugin_handler_from_slot_with_hook(
            event_name,
            slot,
            Some(Arc::clone(&self.error_hook)),
            Some(Arc::clone(&self.next_error_id)),
        )
    }

    /// Mounts a WASM plugin HTTP route onto [`Server`] scoped to `ctx`'s fiber,
    /// dispatching requests to guest event `http:route:<METHOD> <path>`.
    pub fn register_route(
        &self,
        ctx: &Context,
        method: &str,
        path: impl Into<RoutePath>,
        handle: WasmPluginHandle,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        let path = path.into();
        let event_name = wasm_route_event_name(method, path.as_str());
        self.register_route_with_event(ctx, method, path, event_name, handle, options)
    }

    /// Mounts a WASM plugin HTTP route onto [`Server`] scoped to `ctx`'s fiber,
    /// dispatching requests to an explicit guest `event_name`.
    pub fn register_route_with_event(
        &self,
        ctx: &Context,
        method: &str,
        path: impl Into<RoutePath>,
        event_name: impl Into<String>,
        handle: WasmPluginHandle,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        let handler = wasm_http_handler_with_hook(
            event_name,
            handle,
            Some(Arc::clone(&self.error_hook)),
            Some(Arc::clone(&self.next_error_id)),
        );
        self.server
            .register_typed_wasm_route(ctx, method, path, handler, options)
    }

    /// Mounts a WASM plugin HTTP route onto [`Server`] scoped to `ctx`'s fiber using a
    /// deferred [`WasmPluginHandleSlot`], allowing plugins to mount live routes during
    /// `lifecycle.init` or `lifecycle.on-event`.
    pub fn register_route_from_slot(
        &self,
        ctx: &Context,
        method: &str,
        path: impl Into<RoutePath>,
        event_name: impl Into<String>,
        slot: WasmPluginHandleSlot,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        let handler = wasm_http_handler_from_slot_with_hook(
            event_name,
            slot,
            Some(Arc::clone(&self.error_hook)),
            Some(Arc::clone(&self.next_error_id)),
        );
        self.server
            .register_typed_wasm_route(ctx, method, path, handler, options)
    }
}
