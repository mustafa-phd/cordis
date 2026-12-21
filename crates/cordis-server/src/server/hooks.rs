use std::sync::Arc;
use std::time::Duration;

use futures_util::future::BoxFuture;

use cordis_core::CoreError;

use crate::body::{HttpResponseData, Request, Response};
use crate::error::ServerError;
use crate::protocol::RouteDescriptor;

/// Callback type for calling the next listener in the `server/request` cascade.
pub type RequestCascadeNext = Arc<
    dyn Fn() -> BoxFuture<'static, Result<Result<(), ServerError>, CoreError>>
        + Send
        + Sync
        + 'static,
>;

/// Callback type for calling the next matching HTTP route in the chain.
pub type RouteNext = Arc<
    dyn Fn() -> BoxFuture<'static, Result<Option<HttpResponseData>, ServerError>>
        + Send
        + Sync
        + 'static,
>;

/// HTTP route middleware callback.
pub type HttpMiddleware = Arc<
    dyn Fn(
            Request,
            Response,
            RouteNext,
        ) -> BoxFuture<'static, Result<Option<HttpResponseData>, ServerError>>
        + Send
        + Sync
        + 'static,
>;

/// Custom `404 Not Found` fallback handler callback.
pub type NotFoundHandler = Arc<
    dyn Fn(Request, Response) -> BoxFuture<'static, Result<Option<HttpResponseData>, ServerError>>
        + Send
        + Sync
        + 'static,
>;

/// Custom `405 Method Not Allowed` fallback handler callback receiving the allowed HTTP methods.
pub type MethodNotAllowedHandler = Arc<
    dyn Fn(
            Request,
            Response,
            Vec<String>,
        ) -> BoxFuture<'static, Result<Option<HttpResponseData>, ServerError>>
        + Send
        + Sync
        + 'static,
>;

/// Custom error handler callback registered via [`Server::set_error_handler`](super::Server::set_error_handler).
pub type ErrorHandler = Arc<
    dyn Fn(ServerError, Request, Response) -> BoxFuture<'static, Result<(), ServerError>>
        + Send
        + Sync
        + 'static,
>;

/// Scoped `pre_handler` lifecycle hook invoked outer-to-inner after route matching and
/// `server/route-check`, and before schema validation and the route handler.
///
/// Returning `Ok(Some(resp))` or claiming `res` short-circuits the remaining hooks and handler.
pub type PreHandlerHook = Arc<
    dyn Fn(Request, Response) -> BoxFuture<'static, Result<Option<HttpResponseData>, ServerError>>
        + Send
        + Sync
        + 'static,
>;

/// Scoped `on_send` lifecycle hook invoked after the handler produces a response and
/// before `build_ntex_response` compression and wire finalization.
pub type OnSendHook = Arc<
    dyn Fn(Request, Response) -> BoxFuture<'static, Result<(), ServerError>>
        + Send
        + Sync
        + 'static,
>;

/// Metadata passed to scoped `on_response` lifecycle hooks after response finalization.
#[derive(Debug, Clone)]
pub struct ResponseHookInfo {
    pub req_id: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub latency: Duration,
    pub route: Option<Arc<RouteDescriptor>>,
}

/// Scoped `on_response` lifecycle hook invoked after response finalization with status and latency.
pub type OnResponseHook =
    Arc<dyn Fn(ResponseHookInfo) -> BoxFuture<'static, ()> + Send + Sync + 'static>;

/// Scoped `on_error` lifecycle hook invoked when a route fails with [`ServerError`].
///
/// If the hook leaves `res` unclaimed, execution falls through to remaining `on_error` hooks
/// and then to `ServerErrorEvent`.
pub type OnErrorHook = Arc<
    dyn Fn(ServerError, Request, Response) -> BoxFuture<'static, Result<(), ServerError>>
        + Send
        + Sync
        + 'static,
>;

/// Builder collecting scoped lifecycle hooks (`pre_handler`, `on_send`, `on_response`, `on_error`)
/// for a [`RouteGroup`](super::RouteGroup) or individual route.
#[derive(Clone, Default)]
pub struct RouteHooks {
    pre_handler: Vec<PreHandlerHook>,
    on_send: Vec<OnSendHook>,
    on_response: Vec<OnResponseHook>,
    on_error: Vec<OnErrorHook>,
}

impl RouteHooks {
    /// Creates an empty [`RouteHooks`] collection.
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a `pre_handler` hook (runs outer-to-inner; can short-circuit).
    pub fn pre_handler<F>(mut self, hook: F) -> Self
    where
        F: Fn(
                Request,
                Response,
            ) -> BoxFuture<'static, Result<Option<HttpResponseData>, ServerError>>
            + Send
            + Sync
            + 'static,
    {
        self.pre_handler.push(Arc::new(hook));
        self
    }

    /// Appends an `on_send` hook (runs before compression/finalization).
    pub fn on_send<F>(mut self, hook: F) -> Self
    where
        F: Fn(Request, Response) -> BoxFuture<'static, Result<(), ServerError>>
            + Send
            + Sync
            + 'static,
    {
        self.on_send.push(Arc::new(hook));
        self
    }

    /// Appends an `on_response` hook (runs after response finalization).
    pub fn on_response<F>(mut self, hook: F) -> Self
    where
        F: Fn(ResponseHookInfo) -> BoxFuture<'static, ()> + Send + Sync + 'static,
    {
        self.on_response.push(Arc::new(hook));
        self
    }

    /// Appends an `on_error` hook (runs on route [`ServerError`] before `ServerErrorEvent`).
    pub fn on_error<F>(mut self, hook: F) -> Self
    where
        F: Fn(ServerError, Request, Response) -> BoxFuture<'static, Result<(), ServerError>>
            + Send
            + Sync
            + 'static,
    {
        self.on_error.push(Arc::new(hook));
        self
    }

    /// Appends all hooks from `inner` after `self` (preserving outer-to-inner order).
    pub fn extend_from(&mut self, inner: &RouteHooks) {
        self.pre_handler.extend(inner.pre_handler.iter().cloned());
        self.on_send.extend(inner.on_send.iter().cloned());
        self.on_response.extend(inner.on_response.iter().cloned());
        self.on_error.extend(inner.on_error.iter().cloned());
    }

    /// Returns `true` if no lifecycle hooks are registered.
    pub fn is_empty(&self) -> bool {
        self.pre_handler.is_empty()
            && self.on_send.is_empty()
            && self.on_response.is_empty()
            && self.on_error.is_empty()
    }

    /// Precompiles into `Option<Arc<CompiledHooks>>` (`None` when empty for zero runtime overhead).
    pub fn compile(self) -> Option<Arc<CompiledHooks>> {
        if self.is_empty() {
            None
        } else {
            Some(Arc::new(CompiledHooks {
                pre_handler: self.pre_handler,
                on_send: self.on_send,
                on_response: self.on_response,
                on_error: self.on_error,
            }))
        }
    }
}

/// Immutable precompiled lifecycle hooks stored on [`HttpRoute`](super::HttpRoute) (`O(1)` lookup, zero overhead when `None`).
pub struct CompiledHooks {
    pub(crate) pre_handler: Vec<PreHandlerHook>,
    pub(crate) on_send: Vec<OnSendHook>,
    pub(crate) on_response: Vec<OnResponseHook>,
    pub(crate) on_error: Vec<OnErrorHook>,
}
