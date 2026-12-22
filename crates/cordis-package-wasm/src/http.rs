//! Adapter mounting sandboxed WASM plugin HTTP routes directly onto [`cordis_server::Server`].

use crate::abi::{HttpRequestEnvelope, HttpResponseEnvelope, WasmPluginAbiVersion};
use crate::error::WasmHostError;
use crate::loader::{WasmPluginHandle, WasmPluginHandleSlot};
use cordis_core::Context;
use cordis_server::wasm::WasmHttpHandler;
use cordis_server::{HttpRoute, RouteOptions, RoutePath, Server, ServerError, WasmPluginHandler};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

pub const HTTP_ROUTE_EVENT_PREFIX: &str = "http:route:";
pub type WasmHttpErrorHook = Arc<dyn Fn(&WasmHostError, &str) + Send + Sync + 'static>;
type SharedErrorHook = Option<Arc<RwLock<Option<WasmHttpErrorHook>>>>;

pub fn wasm_route_event_name(method: &str, path: &str) -> String {
    format!(
        "{HTTP_ROUTE_EVENT_PREFIX}{} {path}",
        method.to_ascii_uppercase()
    )
}

pub fn wasm_plugin_handler(
    event_name: impl Into<String>,
    handle: WasmPluginHandle,
) -> WasmPluginHandler {
    bytes_handler(
        event_name,
        WasmPluginHandleSlot::with_handle(handle),
        None,
        None,
    )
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
    Ok(handle
        .call_http_request(event_name, &request)
        .await?
        .to_postcard()?)
}

async fn dispatch_http_typed(
    handle: &WasmPluginHandle,
    event_name: &str,
    request: HttpRequestEnvelope,
) -> Result<HttpResponseEnvelope, WasmHostError> {
    if handle.abi_version() == WasmPluginAbiVersion::V0_2_0 {
        return handle.call_http_request(event_name, &request).await;
    }
    let resp_bytes = handle
        .call_event(event_name, request.to_postcard()?)
        .await?;
    Ok(HttpResponseEnvelope::from_postcard(&resp_bytes)?)
}

fn map_wasm_http_error(
    err: WasmHostError,
    error_hook: &SharedErrorHook,
    next_error_id: &Option<Arc<AtomicU64>>,
) -> ServerError {
    let correlation_id = match next_error_id {
        Some(c) => format!("wasm-http-{:016x}", c.fetch_add(1, Ordering::Relaxed) + 1),
        None => "wasm-http".to_owned(),
    };
    if let Some(hook_slot) = error_hook
        && let Some(hook) = hook_slot.read().unwrap_or_else(|p| p.into_inner()).clone()
    {
        hook(&err, &correlation_id);
    }
    ServerError::internal(format!(
        "wasm plugin error (correlation_id: {correlation_id})"
    ))
}

fn bytes_handler(
    event_name: impl Into<String>,
    slot: WasmPluginHandleSlot,
    error_hook: SharedErrorHook,
    next_error_id: Option<Arc<AtomicU64>>,
) -> WasmPluginHandler {
    let event_name = Arc::<str>::from(event_name.into());
    Arc::new(move |req_bytes: Vec<u8>| {
        let (slot, event_name, error_hook, next_error_id) = (
            slot.clone(),
            Arc::clone(&event_name),
            error_hook.clone(),
            next_error_id.clone(),
        );
        Box::pin(async move {
            let handle = slot
                .get()
                .ok_or_else(|| ServerError::internal("wasm plugin handle unavailable"))?;
            dispatch_http_bytes(&handle, &event_name, req_bytes)
                .await
                .map_err(|err| map_wasm_http_error(err, &error_hook, &next_error_id))
        })
    })
}

fn typed_handler(
    event_name: impl Into<String>,
    slot: WasmPluginHandleSlot,
    error_hook: SharedErrorHook,
    next_error_id: Option<Arc<AtomicU64>>,
) -> WasmHttpHandler {
    let event_name = Arc::<str>::from(event_name.into());
    Arc::new(move |request: HttpRequestEnvelope| {
        let (slot, event_name, error_hook, next_error_id) = (
            slot.clone(),
            Arc::clone(&event_name),
            error_hook.clone(),
            next_error_id.clone(),
        );
        Box::pin(async move {
            let handle = slot
                .get()
                .ok_or_else(|| ServerError::internal("wasm plugin handle unavailable"))?;
            dispatch_http_typed(&handle, &event_name, request)
                .await
                .map_err(|err| map_wasm_http_error(err, &error_hook, &next_error_id))
        })
    })
}

#[derive(Clone)]
pub struct WasmHttpBridge {
    server: Server,
    error_hook: Arc<RwLock<Option<WasmHttpErrorHook>>>,
    next_error_id: Arc<AtomicU64>,
}

impl WasmHttpBridge {
    pub fn new(server: Server) -> Self {
        Self {
            server,
            error_hook: Arc::new(RwLock::new(None)),
            next_error_id: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn server(&self) -> &Server {
        &self.server
    }

    pub fn with_error_hook<F>(self, hook: F) -> Self
    where
        F: Fn(&WasmHostError, &str) + Send + Sync + 'static,
    {
        self.set_error_hook(hook);
        self
    }

    pub fn set_error_hook<F>(&self, hook: F)
    where
        F: Fn(&WasmHostError, &str) + Send + Sync + 'static,
    {
        *self.error_hook.write().unwrap_or_else(|p| p.into_inner()) = Some(Arc::new(hook));
    }

    pub fn handler(
        &self,
        event_name: impl Into<String>,
        handle: WasmPluginHandle,
    ) -> WasmPluginHandler {
        self.handler_from_slot(event_name, WasmPluginHandleSlot::with_handle(handle))
    }

    pub fn handler_from_slot(
        &self,
        event_name: impl Into<String>,
        slot: WasmPluginHandleSlot,
    ) -> WasmPluginHandler {
        bytes_handler(
            event_name,
            slot,
            Some(Arc::clone(&self.error_hook)),
            Some(Arc::clone(&self.next_error_id)),
        )
    }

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

    pub fn register_route_with_event(
        &self,
        ctx: &Context,
        method: &str,
        path: impl Into<RoutePath>,
        event_name: impl Into<String>,
        handle: WasmPluginHandle,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_route_from_slot(
            ctx,
            method,
            path,
            event_name,
            WasmPluginHandleSlot::with_handle(handle),
            options,
        )
    }

    pub fn register_route_from_slot(
        &self,
        ctx: &Context,
        method: &str,
        path: impl Into<RoutePath>,
        event_name: impl Into<String>,
        slot: WasmPluginHandleSlot,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        let handler = typed_handler(
            event_name,
            slot,
            Some(Arc::clone(&self.error_hook)),
            Some(Arc::clone(&self.next_error_id)),
        );
        self.server
            .register_typed_wasm_route(ctx, method, path, handler, options)
    }
}
