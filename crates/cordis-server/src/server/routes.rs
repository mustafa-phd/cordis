use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use cordis_core::Disposable;
use cordis_core::lock::{lock, read, write};
use futures_util::future::BoxFuture;

use crate::body::{HttpResponseData, Request};
use crate::error::ServerError;
use crate::protocol::{
    RouteDescriptor, RouteKind, RouteOptions, RoutePatternDescriptor, WsAcceptOptions,
};
use crate::route::CompiledRoute;
use crate::schema::CompiledRouteSchema;
use crate::websocket::ServerWebSocket;

use super::hooks::{CompiledHooks, HttpMiddleware};

pub(super) const WS_CLIENT_SHARDS: usize = 16;

/// Callback invoked by a WebSocket route handler to accept the upgrade handshake.
pub type WsAcceptFn = Arc<
    dyn Fn() -> BoxFuture<'static, Result<ServerWebSocket, ServerError>> + Send + Sync + 'static,
>;

/// Callback invoked by a WebSocket route handler to accept the upgrade handshake with [`WsAcceptOptions`].
pub type WsAcceptWithOptionsFn = Arc<
    dyn Fn(WsAcceptOptions) -> BoxFuture<'static, Result<ServerWebSocket, ServerError>>
        + Send
        + Sync
        + 'static,
>;

/// WebSocket route handler callback.
pub type WsHandler = Arc<
    dyn Fn(Request, WsAcceptFn) -> BoxFuture<'static, Result<Option<HttpResponseData>, ServerError>>
        + Send
        + Sync
        + 'static,
>;

/// WebSocket route handler callback accepting [`WsAcceptOptions`].
pub type WsOptionsHandler = Arc<
    dyn Fn(
            Request,
            WsAcceptWithOptionsFn,
        ) -> BoxFuture<'static, Result<Option<HttpResponseData>, ServerError>>
        + Send
        + Sync
        + 'static,
>;

/// Registered HTTP route bound to a lowercase method (or `"all"`) and fiber-scoped disposable.
pub struct HttpRoute {
    pub(super) descriptor: Arc<RouteDescriptor>,
    pub(super) compiled: CompiledRoute,
    pub(super) callback: HttpMiddleware,
    pub(super) hooks: Option<Arc<CompiledHooks>>,
    pub(super) compiled_schema: Option<Arc<CompiledRouteSchema>>,
    pub(super) disposable: Mutex<Option<Disposable>>,
}

impl HttpRoute {
    /// Returns the serializable [`RouteDescriptor`] for this route.
    pub fn descriptor(&self) -> &RouteDescriptor {
        &self.descriptor
    }

    /// Returns the portable [`RoutePatternDescriptor`] for this route.
    pub fn pattern(&self) -> &RoutePatternDescriptor {
        self.compiled.pattern()
    }

    /// Returns the lowercase HTTP method (or `"all"`).
    pub fn method(&self) -> &str {
        match &self.descriptor.kind {
            RouteKind::Http { method } => method.as_str(),
            RouteKind::Ws => "ws",
        }
    }

    /// Returns the merged [`RouteOptions`].
    pub fn options(&self) -> &RouteOptions {
        &self.descriptor.options
    }

    /// Unregisters this route from the server (idempotent).
    pub fn dispose(&self) {
        if let Some(d) = lock(&self.disposable).take() {
            let _ = d.dispose_sync();
        }
    }
}

pub(super) enum WsRouteHandler {
    Simple(WsHandler),
    WithOptions(WsOptionsHandler),
}

/// Registered WebSocket route tracking its active connected clients and fiber-scoped disposable.
pub struct WsRoute {
    pub(super) descriptor: Arc<RouteDescriptor>,
    pub(super) compiled: CompiledRoute,
    pub(super) handler: Option<WsRouteHandler>,
    pub(super) clients: [RwLock<HashMap<u64, ServerWebSocket>>; WS_CLIENT_SHARDS],
    pub(super) client_count: AtomicUsize,
    pub(super) disposable: Mutex<Option<Disposable>>,
}

impl WsRoute {
    #[doc(hidden)]
    pub fn new_detached(descriptor: Arc<RouteDescriptor>, compiled: CompiledRoute) -> Self {
        Self {
            descriptor,
            compiled,
            handler: None,
            clients: std::array::from_fn(|_| RwLock::new(HashMap::new())),
            client_count: AtomicUsize::new(0),
            disposable: Mutex::new(None),
        }
    }

    #[inline]
    fn shard_index(id: u64) -> usize {
        (id as usize) & (WS_CLIENT_SHARDS - 1)
    }

    /// Returns the serializable [`RouteDescriptor`] for this WebSocket route.
    pub fn descriptor(&self) -> &RouteDescriptor {
        &self.descriptor
    }

    /// Returns the [`RoutePatternDescriptor`].
    pub fn pattern(&self) -> &RoutePatternDescriptor {
        self.compiled.pattern()
    }

    /// Returns the number of currently connected WebSocket clients (lock-free).
    pub fn client_count(&self) -> usize {
        self.client_count.load(Ordering::Relaxed)
    }

    /// Returns a snapshot of currently connected [`ServerWebSocket`] clients.
    pub fn clients(&self) -> Vec<ServerWebSocket> {
        let mut out = Vec::with_capacity(self.client_count());
        for shard in &self.clients {
            let guard = read(shard);
            out.extend(guard.values().cloned());
        }
        out
    }

    #[doc(hidden)]
    pub fn add_client(&self, ws: ServerWebSocket) {
        let id = ws.id();
        let mut guard = write(&self.clients[Self::shard_index(id)]);
        if guard.insert(id, ws).is_none() {
            self.client_count.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[doc(hidden)]
    pub fn remove_client(&self, id: u64) {
        let mut guard = write(&self.clients[Self::shard_index(id)]);
        if guard.remove(&id).is_some() {
            self.client_count.fetch_sub(1, Ordering::Relaxed);
        }
    }

    #[doc(hidden)]
    pub fn close_all_clients(&self) {
        let mut clients = Vec::with_capacity(self.client_count());
        for shard in &self.clients {
            let drained = {
                let mut guard = write(shard);
                let map = std::mem::take(&mut *guard);
                let count = map.len();
                if count > 0 {
                    self.client_count.fetch_sub(count, Ordering::Relaxed);
                }
                map
            };
            clients.extend(drained.into_values());
        }
        for ws in clients {
            ws.close(Some(1001), Some("Going Away".to_owned()));
        }
    }

    /// Unregisters this WebSocket route and closes all connected clients (idempotent).
    pub fn dispose(&self) {
        if let Some(d) = lock(&self.disposable).take() {
            let _ = d.dispose_sync();
        }
    }
}
