use std::sync::Arc;

use cordis_core::Context;
use futures_util::future::BoxFuture;

use crate::body::{HttpResponseData, Request, Response};
use crate::error::ServerError;
use crate::protocol::RouteOptions;
use crate::route::RoutePath;
use crate::wasm::{WasmPluginHandler, decode_response_envelope, encode_request_envelope};

use super::Server;
use super::hooks::{HttpMiddleware, ResponseHookInfo, RouteHooks};
use super::routes::{HttpRoute, WsHandler, WsOptionsHandler, WsRoute};

/// Context-bound scoped route group supporting nested sub-groups, inherited [`RouteOptions`],
/// and scoped lifecycle hooks (`pre_handler`, `on_send`, `on_response`, `on_error`).
#[derive(Clone)]
pub struct RouteGroup {
    pub(super) server: Server,
    pub(super) ctx: Context,
    pub(super) prefix: String,
    pub(super) options: RouteOptions,
    pub(super) hooks: RouteHooks,
}

impl RouteGroup {
    /// Returns the accumulated path prefix for this group.
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// Creates a nested child [`RouteGroup`] inheriting this group's prefix, options, and hooks.
    pub fn group(&self, sub_prefix: impl Into<String>) -> RouteGroup {
        RouteGroup {
            server: self.server.clone(),
            ctx: self.ctx.clone(),
            prefix: join_route_prefix(&self.prefix, &sub_prefix.into()),
            options: self.options.clone(),
            hooks: self.hooks.clone(),
        }
    }

    /// Merges inherited [`RouteOptions`] onto this group.
    pub fn with_options(mut self, options: RouteOptions) -> Self {
        self.options.merge_overrides(&options);
        self
    }

    /// Appends a scoped `pre_handler` hook to this group (runs outer-to-inner; can short-circuit).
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
        self.hooks = self.hooks.pre_handler(hook);
        self
    }

    /// Appends a scoped `on_send` hook to this group (runs before compression/finalization).
    pub fn on_send<F>(mut self, hook: F) -> Self
    where
        F: Fn(Request, Response) -> BoxFuture<'static, Result<(), ServerError>>
            + Send
            + Sync
            + 'static,
    {
        self.hooks = self.hooks.on_send(hook);
        self
    }

    /// Appends a scoped `on_response` hook to this group (runs after response finalization).
    pub fn on_response<F>(mut self, hook: F) -> Self
    where
        F: Fn(ResponseHookInfo) -> BoxFuture<'static, ()> + Send + Sync + 'static,
    {
        self.hooks = self.hooks.on_response(hook);
        self
    }

    /// Appends a scoped `on_error` hook to this group (runs on [`ServerError`] before `ServerErrorEvent`).
    pub fn on_error<F>(mut self, hook: F) -> Self
    where
        F: Fn(ServerError, Request, Response) -> BoxFuture<'static, Result<(), ServerError>>
            + Send
            + Sync
            + 'static,
    {
        self.hooks = self.hooks.on_error(hook);
        self
    }

    /// Appends a [`RouteHooks`] bundle onto this group.
    pub fn with_hooks(mut self, hooks: RouteHooks) -> Self {
        self.hooks.extend_from(&hooks);
        self
    }

    /// Registers an HTTP route under this group's prefix, inherited options, and lifecycle hooks.
    pub fn register_http(
        &self,
        method: &str,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http_with_hooks(method, path, callback, options, RouteHooks::new())
    }

    /// Registers an HTTP route under this group with additional per-route [`RouteHooks`].
    pub fn register_http_with_hooks(
        &self,
        method: &str,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
        route_hooks: RouteHooks,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        let path = path.into();
        let full_path = join_route_prefix(&self.prefix, path.as_str());
        let mut merged_options = self.options.clone();
        merged_options.merge_overrides(&options);
        let mut merged_hooks = self.hooks.clone();
        merged_hooks.extend_from(&route_hooks);
        self.server.register_http_with_hooks(
            &self.ctx,
            method,
            full_path,
            callback,
            merged_options,
            merged_hooks,
        )
    }

    /// Registers an `"all"` HTTP route in this group.
    pub fn all(
        &self,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http("all", path, callback, options)
    }

    /// Registers a `GET` HTTP route in this group.
    pub fn get(
        &self,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http("get", path, callback, options)
    }

    /// Registers a `POST` HTTP route in this group.
    pub fn post(
        &self,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http("post", path, callback, options)
    }

    /// Registers a `PUT` HTTP route in this group.
    pub fn put(
        &self,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http("put", path, callback, options)
    }

    /// Registers a `PATCH` HTTP route in this group.
    pub fn patch(
        &self,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http("patch", path, callback, options)
    }

    /// Registers a `DELETE` HTTP route in this group.
    pub fn delete(
        &self,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http("delete", path, callback, options)
    }

    /// Registers a `HEAD` HTTP route in this group.
    pub fn head(
        &self,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http("head", path, callback, options)
    }

    /// Registers an `OPTIONS` HTTP route in this group.
    pub fn options(
        &self,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http("options", path, callback, options)
    }

    /// Registers a WASM-only plugin route under this group's prefix, inherited options, and hooks.
    pub fn register_wasm_route(
        &self,
        method: &str,
        path: impl Into<RoutePath>,
        handler: WasmPluginHandler,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        let cb: HttpMiddleware = Arc::new(move |req, _res, _next| {
            let handler = Arc::clone(&handler);
            Box::pin(async move {
                let req_bytes = encode_request_envelope(&req).await?;
                let res_bytes = handler(req_bytes).await?;
                let resp = decode_response_envelope(&res_bytes)?;
                Ok(Some(resp))
            })
        });
        self.register_http(method, path, cb, options)
    }

    /// Registers a WebSocket route under this group's prefix and inherited options.
    pub fn ws(
        &self,
        path: impl Into<RoutePath>,
        handler: Option<WsHandler>,
        options: RouteOptions,
    ) -> Result<Arc<WsRoute>, ServerError> {
        let path = path.into();
        let full_path = join_route_prefix(&self.prefix, path.as_str());
        let mut merged_options = self.options.clone();
        merged_options.merge_overrides(&options);
        self.server
            .ws(&self.ctx, full_path, handler, merged_options)
    }

    /// Registers a WebSocket route with [`WsAcceptOptions`](crate::protocol::WsAcceptOptions) under this group's prefix and inherited options.
    pub fn ws_with_options(
        &self,
        path: impl Into<RoutePath>,
        handler: WsOptionsHandler,
        options: RouteOptions,
    ) -> Result<Arc<WsRoute>, ServerError> {
        let path = path.into();
        let full_path = join_route_prefix(&self.prefix, path.as_str());
        let mut merged_options = self.options.clone();
        merged_options.merge_overrides(&options);
        self.server
            .ws_with_options(&self.ctx, full_path, handler, merged_options)
    }
}

pub(super) fn normalize_group_prefix(prefix: &str) -> String {
    let trimmed = prefix.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return String::new();
    }
    let without_trailing = trimmed.trim_end_matches('/');
    if without_trailing.starts_with('/') {
        without_trailing.to_owned()
    } else {
        format!("/{without_trailing}")
    }
}

fn join_route_prefix(prefix: &str, path: &str) -> String {
    let base = normalize_group_prefix(prefix);
    let trimmed_path = path.trim();
    if base.is_empty() {
        return if trimmed_path.is_empty() {
            "/".to_owned()
        } else if trimmed_path.starts_with('/') {
            trimmed_path.to_owned()
        } else {
            format!("/{trimmed_path}")
        };
    }
    if trimmed_path.is_empty() || trimmed_path == "/" {
        return base;
    }
    if trimmed_path.starts_with('/') {
        format!("{base}{trimmed_path}")
    } else {
        format!("{base}/{trimmed_path}")
    }
}
