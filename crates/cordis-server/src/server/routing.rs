use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use cordis_core::lock::{lock, read, write};
use cordis_core::{Context, CoreError, Disposable, EffectOutput, EventOptions, Service};
use futures_util::future::BoxFuture;

use crate::body::{HttpResponseData, Request, Response};
use crate::error::ServerError;
use crate::events::{ServerErrorEvent, ServerRequestEvent};
use crate::openapi::{OpenApiInfo, build_openapi_document_bytes};
use crate::protocol::{RouteDescriptor, RouteKind, RouteOptions, RoutePatternDescriptor};
use crate::route::{CompiledRoute, RoutePath};
use crate::schema::{CompiledRouteSchema, RouteSchema};
use crate::wasm::{
    WasmHttpHandler, WasmPluginHandler, build_request_envelope, decode_response_envelope,
    encode_request_envelope, response_from_envelope,
};

use super::Server;
use super::group::{RouteGroup, normalize_group_prefix};
use super::hooks::{
    ErrorHandler, HttpMiddleware, MethodNotAllowedHandler, NotFoundHandler, RequestCascadeNext,
    RouteHooks,
};
use super::routes::{HttpRoute, WsHandler, WsOptionsHandler, WsRoute, WsRouteHandler};
use super::state::{NEXT_FALLBACK_HANDLER_ID, NEXT_ROUTE_ID, ServerState};

impl Server {
    fn apply_intercept(
        &self,
        ctx: &Context,
        method_key: &str,
        path: &RoutePath,
        options: &mut RouteOptions,
    ) -> String {
        let intercept = self.resolve_intercept(ctx);
        let key = format!("{} {}", method_key.to_ascii_uppercase(), path.as_str());
        if let Some(overrides) = intercept.routes.get(&key) {
            options.merge_overrides(overrides);
        }
        intercept.path.unwrap_or_default()
    }

    /// Prepends a top-level HTTP middleware listener on `server/request`, scoped to `ctx`.
    pub fn use_middleware<F>(&self, ctx: &Context, middleware: F) -> Result<Disposable, CoreError>
    where
        F: Fn(Request, Response, RequestCascadeNext) -> BoxFuture<'static, Result<(), ServerError>>
            + Send
            + Sync
            + 'static,
    {
        let mw = Arc::new(middleware);
        ctx.events().on_cascade_async::<ServerRequestEvent, _>(
            move |payload, next| {
                let mw = Arc::clone(&mw);
                Box::pin(async move {
                    let res = mw(payload.req.clone(), payload.res.clone(), next).await;
                    Ok(res)
                })
            },
            EventOptions::prepend(),
        )
    }

    /// Registers an O(1) fiber-scoped custom `404 Not Found` fallback handler.
    ///
    /// If the handler leaves `res` unclaimed, the server falls back to the default `404` response.
    /// Any [`ServerError`] returned by the handler is forwarded to `ServerErrorEvent`.
    pub fn set_not_found_handler<F>(
        &self,
        ctx: &Context,
        handler: F,
    ) -> Result<Disposable, CoreError>
    where
        F: Fn(
                Request,
                Response,
            ) -> BoxFuture<'static, Result<Option<HttpResponseData>, ServerError>>
            + Send
            + Sync
            + 'static,
    {
        let cb: NotFoundHandler = Arc::new(handler);
        let state_add = Arc::clone(&self.state);
        ctx.effect(
            move || {
                let id = NEXT_FALLBACK_HANDLER_ID.fetch_add(1, Ordering::Relaxed);
                write(&state_add.not_found_handlers).push((id, Arc::clone(&cb)));
                let state_rm = Arc::clone(&state_add);
                Ok(EffectOutput::sync(move || {
                    write(&state_rm.not_found_handlers).retain(|(entry_id, _)| *entry_id != id);
                    Ok(())
                }))
            },
            Some("ctx.std.server.not_found"),
        )
    }

    /// Registers an O(1) fiber-scoped custom `405 Method Not Allowed` fallback handler
    /// receiving `(req, res, allowed_methods)`.
    ///
    /// `OPTIONS` requests continue to return `204` with `Allow`. If the handler leaves `res`
    /// unclaimed, the server falls back to the default `405` response (preserving `Allow`).
    /// Any [`ServerError`] returned by the handler is forwarded to `ServerErrorEvent`.
    pub fn set_method_not_allowed_handler<F>(
        &self,
        ctx: &Context,
        handler: F,
    ) -> Result<Disposable, CoreError>
    where
        F: Fn(
                Request,
                Response,
                Vec<String>,
            ) -> BoxFuture<'static, Result<Option<HttpResponseData>, ServerError>>
            + Send
            + Sync
            + 'static,
    {
        let cb: MethodNotAllowedHandler = Arc::new(handler);
        let state_add = Arc::clone(&self.state);
        ctx.effect(
            move || {
                let id = NEXT_FALLBACK_HANDLER_ID.fetch_add(1, Ordering::Relaxed);
                write(&state_add.method_not_allowed_handlers).push((id, Arc::clone(&cb)));
                let state_rm = Arc::clone(&state_add);
                Ok(EffectOutput::sync(move || {
                    write(&state_rm.method_not_allowed_handlers)
                        .retain(|(entry_id, _)| *entry_id != id);
                    Ok(())
                }))
            },
            Some("ctx.std.server.method_not_allowed"),
        )
    }

    /// Registers a fiber-scoped custom error handler wrapping [`ServerErrorEvent`] with
    /// [`EventOptions::prepend`].
    ///
    /// If the handler claims `res`, error handling completes; otherwise execution delegates
    /// to the next error listener / default error mapper.
    pub fn set_error_handler<F>(&self, ctx: &Context, handler: F) -> Result<Disposable, CoreError>
    where
        F: Fn(ServerError, Request, Response) -> BoxFuture<'static, Result<(), ServerError>>
            + Send
            + Sync
            + 'static,
    {
        let cb: ErrorHandler = Arc::new(handler);
        ctx.events().on_cascade_async::<ServerErrorEvent, _>(
            move |payload, next| {
                let cb = Arc::clone(&cb);
                Box::pin(async move {
                    match cb(
                        payload.error.clone(),
                        payload.req.clone(),
                        payload.res.clone(),
                    )
                    .await
                    {
                        Ok(()) => {
                            if payload.res.claimed() {
                                Ok(Ok(()))
                            } else {
                                next().await
                            }
                        }
                        Err(err) => Ok(Err(err)),
                    }
                })
            },
            EventOptions::prepend(),
        )
    }

    /// Creates a context-bound [`RouteGroup`] rooted at `prefix`.
    ///
    /// Routes registered on the group (or any nested sub-group) inherit the group's prefix,
    /// [`RouteOptions`], and scoped lifecycle hooks, and automatically dispose with `ctx`.
    pub fn group(&self, ctx: &Context, prefix: impl Into<String>) -> RouteGroup {
        RouteGroup {
            server: self.clone(),
            ctx: ctx.clone(),
            prefix: normalize_group_prefix(&prefix.into()),
            options: RouteOptions::new(),
            hooks: RouteHooks::new(),
        }
    }

    /// Registers an HTTP route for `method` (`"all"`, `"get"`, `"post"`, etc.) scoped to `ctx`.
    pub fn register_http(
        &self,
        ctx: &Context,
        method: &str,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http_with_hooks(ctx, method, path, callback, options, RouteHooks::new())
    }

    /// Registers an HTTP route with scoped lifecycle hooks (`pre_handler`, `on_send`,
    /// `on_response`, `on_error`) precompiled onto [`HttpRoute`].
    pub fn register_http_with_hooks(
        &self,
        ctx: &Context,
        method: &str,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        mut options: RouteOptions,
        hooks: RouteHooks,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        let method_lower = method.to_ascii_lowercase();
        let path = path.into();
        let prefix = self.apply_intercept(ctx, &method_lower, &path, &mut options);
        let compiled = CompiledRoute::compile(&path, &prefix)?;
        let compiled_schema = options
            .schema
            .as_ref()
            .map(CompiledRouteSchema::compile)
            .filter(|s| !s.is_empty())
            .map(Arc::new);
        let compiled_hooks = hooks.compile();
        let id = NEXT_ROUTE_ID.fetch_add(1, Ordering::Relaxed);
        let descriptor = Arc::new(RouteDescriptor {
            id,
            kind: RouteKind::Http {
                method: method_lower.clone(),
            },
            pattern: compiled.pattern().clone(),
            options,
        });
        let route = Arc::new(HttpRoute {
            descriptor,
            compiled,
            callback,
            hooks: compiled_hooks,
            compiled_schema,
            disposable: Mutex::new(None),
        });

        let state_add = Arc::clone(&self.state);
        let route_add = Arc::clone(&route);
        let label = format!("ctx.std.server.{method_lower}");
        let disposable = ctx.effect(
            move || {
                {
                    let mut routes = lock(&state_add.http_routes);
                    routes.insert(route_add.descriptor.id, Arc::clone(&route_add));
                    ServerState::add_http_route_locked(
                        &route_add,
                        &state_add.http_index,
                        &state_add.http_index_version,
                    );
                }
                let state_rm = Arc::clone(&state_add);
                let rm_id = route_add.descriptor.id;
                Ok(EffectOutput::sync(move || {
                    let mut routes = lock(&state_rm.http_routes);
                    if routes.remove(&rm_id).is_some() {
                        ServerState::remove_http_route_locked(
                            rm_id,
                            &state_rm.http_index,
                            &state_rm.http_index_version,
                        );
                    }
                    Ok(())
                }))
            },
            Some(&label),
        )?;

        *lock(&route.disposable) = Some(disposable);
        Ok(route)
    }

    /// Registers an HTTP route matching any method (`"all"`).
    pub fn all(
        &self,
        ctx: &Context,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http(ctx, "all", path, callback, options)
    }

    /// Registers a `GET` HTTP route.
    pub fn get(
        &self,
        ctx: &Context,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http(ctx, "get", path, callback, options)
    }

    /// Registers a `POST` HTTP route.
    pub fn post(
        &self,
        ctx: &Context,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http(ctx, "post", path, callback, options)
    }

    /// Registers a `PUT` HTTP route.
    pub fn put(
        &self,
        ctx: &Context,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http(ctx, "put", path, callback, options)
    }

    /// Registers a `PATCH` HTTP route.
    pub fn patch(
        &self,
        ctx: &Context,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http(ctx, "patch", path, callback, options)
    }

    /// Registers a `DELETE` HTTP route.
    pub fn delete(
        &self,
        ctx: &Context,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http(ctx, "delete", path, callback, options)
    }

    /// Registers a `HEAD` HTTP route.
    pub fn head(
        &self,
        ctx: &Context,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http(ctx, "head", path, callback, options)
    }

    /// Registers an `OPTIONS` HTTP route.
    pub fn options(
        &self,
        ctx: &Context,
        path: impl Into<RoutePath>,
        callback: HttpMiddleware,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        self.register_http(ctx, "options", path, callback, options)
    }

    /// Finds the first registered HTTP route matching `method` (or `"all"`) and `req`,
    /// returning its [`RouteDescriptor`] without cloning [`RouteOptions`].
    ///
    /// For `HEAD` requests, explicit `HEAD` and `ALL` routes take precedence over `GET` routes;
    /// if no explicit `HEAD`/`ALL` route matches, falls back to matching `GET` routes.
    pub fn match_http_route(&self, req: &Request, method: &str) -> Option<Arc<RouteDescriptor>> {
        let (_, dispatch) = self.state.http_dispatch_candidates(req);
        for (idx, candidate) in dispatch.candidates.iter().enumerate() {
            let route_method = candidate.route.method();
            if route_method != "all" && !method.eq_ignore_ascii_case(route_method) {
                continue;
            }
            let accepted = match dispatch.checked.get(idx) {
                Some(cached) => cached,
                None => {
                    let ok = self.state.check_dispatch_candidate(req, candidate);
                    dispatch.checked.record(idx, ok);
                    ok
                }
            };
            if accepted {
                return Some(Arc::clone(&candidate.route.descriptor));
            }
        }
        if method.eq_ignore_ascii_case("HEAD") {
            for (idx, candidate) in dispatch.candidates.iter().enumerate() {
                if candidate.route.method() != "get" {
                    continue;
                }
                let accepted = match dispatch.checked.get(idx) {
                    Some(cached) => cached,
                    None => {
                        let ok = self.state.check_dispatch_candidate(req, candidate);
                        dispatch.checked.record(idx, ok);
                        ok
                    }
                };
                if accepted {
                    return Some(Arc::clone(&candidate.route.descriptor));
                }
            }
        }
        None
    }

    /// Finds the first registered HTTP route matching `method` (or `"all"`) and `req`,
    /// returning its merged [`RouteOptions`] if matched.
    pub fn match_http_route_options(&self, req: &Request, method: &str) -> Option<RouteOptions> {
        self.match_http_route(req, method)
            .map(|descriptor| descriptor.options.clone())
    }

    /// Returns snapshots of all active HTTP [`RouteDescriptor`]s in registration order.
    pub fn http_routes(&self) -> Vec<RouteDescriptor> {
        lock(&self.state.http_routes)
            .values()
            .map(|r| (*r.descriptor).clone())
            .collect()
    }

    /// Returns snapshots of all active WebSocket [`RouteDescriptor`]s in registration order.
    pub fn ws_routes(&self) -> Vec<RouteDescriptor> {
        lock(&self.state.ws_routes)
            .values()
            .map(|r| (*r.descriptor).clone())
            .collect()
    }

    /// Returns snapshots of all active HTTP and WebSocket [`RouteDescriptor`]s sorted by
    /// registration `id` for global deterministic order.
    pub fn routes(&self) -> Vec<RouteDescriptor> {
        let mut all = self.http_routes();
        all.extend(self.ws_routes());
        all.sort_by_key(|d| d.id);
        all
    }

    /// Returns `true` if any active HTTP route matches `method` (case-insensitively, or `"all"`;
    /// `HEAD` also falls back to `"get"`) and `path` (stripping any `?query` or `#fragment`),
    /// using O(1)/O(segments) `RouteIndex` lookups without triggering `server/route-check` events.
    pub fn has_route(&self, method: &str, path: &str) -> bool {
        let pathname = strip_query_and_fragment(path);
        let is_head = method.eq_ignore_ascii_case("HEAD");
        let snapshot = self.state.http_snapshot();
        for candidate in snapshot.match_path(pathname) {
            let route_method = candidate.route.method();
            if route_method == "all"
                || method.eq_ignore_ascii_case(route_method)
                || (is_head && route_method == "get")
            {
                return true;
            }
        }
        false
    }

    /// Returns `true` if any active WebSocket route matches `path` (stripping any `?query` or
    /// `#fragment`), using O(1)/O(segments) `RouteIndex` lookups without triggering
    /// `server/route-check` events.
    pub fn has_ws_route(&self, path: &str) -> bool {
        let pathname = strip_query_and_fragment(path);
        let snapshot = self.state.ws_snapshot();
        !snapshot.match_path(pathname).is_empty()
    }

    /// Formats all active HTTP and WebSocket routes in deterministic registration order,
    /// including each route's uppercase method (or `WS`), `full_pattern`, and scoped `prefix`.
    pub fn print_routes(&self) -> String {
        let routes = self.routes();
        if routes.is_empty() {
            return String::new();
        }
        let mut lines = Vec::with_capacity(routes.len());
        for desc in routes {
            let method = match &desc.kind {
                RouteKind::Http { method } => method.to_ascii_uppercase(),
                RouteKind::Ws => "WS".to_owned(),
            };
            let RoutePatternDescriptor::Pattern {
                prefix,
                full_pattern,
                ..
            } = &desc.pattern;
            if prefix.is_empty() {
                lines.push(format!("{method} {full_pattern}"));
            } else {
                lines.push(format!("{method} {full_pattern} (prefix: {prefix})"));
            }
        }
        lines.join("\n")
    }

    /// Generates (or returns cached) OpenAPI 3.1.0 JSON bytes for all active non-hidden HTTP routes.
    ///
    /// The serialized document is cached behind `http_index_version` and automatically
    /// invalidated whenever routes are added or disposed.
    pub fn openapi_document(&self, info: &OpenApiInfo) -> Result<Vec<u8>, ServerError> {
        let ver = self.state.http_index_version.load(Ordering::Acquire);
        {
            let guard = read(&self.state.openapi_cache);
            if let Some((cached_ver, cached_info, cached_bytes)) = guard.as_ref()
                && *cached_ver == ver
                && cached_info == info
            {
                return Ok(cached_bytes.clone());
            }
        }
        let routes = self.http_routes();
        let actual_ver = self.state.http_index_version.load(Ordering::Acquire);
        let bytes = build_openapi_document_bytes(info, &routes)
            .map_err(|err| ServerError::internal(format!("openapi encode failed: {err}")))?;
        {
            let mut guard = write(&self.state.openapi_cache);
            *guard = Some((actual_ver, info.clone(), bytes.clone()));
        }
        Ok(bytes)
    }

    /// Mounts a hidden `GET` endpoint at `path` serving the cached OpenAPI 3.1.0 JSON document
    /// with `content-type: application/json`.
    pub fn mount_openapi(
        &self,
        ctx: &Context,
        path: impl Into<RoutePath>,
        info: OpenApiInfo,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        let server = self.clone();
        let cb: HttpMiddleware = Arc::new(move |_req, _res, _next| {
            let server = server.clone();
            let info = info.clone();
            Box::pin(async move {
                let bytes = server.openapi_document(&info)?;
                let mut resp = HttpResponseData::new(200, bytes);
                resp.headers.set("content-type", "application/json");
                Ok(Some(resp))
            })
        });
        let options = RouteOptions::new().with_schema(RouteSchema::new().hidden(true));
        self.get(ctx, path, cb, options)
    }

    /// Registers a WASM-only plugin route communicating exclusively via `postcard`-encoded
    /// [`crate::protocol::HttpRequestEnvelope`] and [`crate::protocol::HttpResponseEnvelope`].
    pub fn register_wasm_route(
        &self,
        ctx: &Context,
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
        self.register_http(ctx, method, path, cb, options)
    }

    /// Registers a WASM plugin route communicating directly via typed
    /// [`crate::protocol::HttpRequestEnvelope`] and [`crate::protocol::HttpResponseEnvelope`]
    /// without `postcard` serialization overhead.
    pub fn register_typed_wasm_route(
        &self,
        ctx: &Context,
        method: &str,
        path: impl Into<RoutePath>,
        handler: WasmHttpHandler,
        options: RouteOptions,
    ) -> Result<Arc<HttpRoute>, ServerError> {
        let cb: HttpMiddleware = Arc::new(move |req, _res, _next| {
            let handler = Arc::clone(&handler);
            Box::pin(async move {
                let envelope = build_request_envelope(&req).await?;
                let res_envelope = handler(envelope).await?;
                Ok(Some(response_from_envelope(res_envelope)))
            })
        });
        self.register_http(ctx, method, path, cb, options)
    }

    /// Registers a WebSocket route scoped to `ctx`, closing connected clients on disposal.
    pub fn ws(
        &self,
        ctx: &Context,
        path: impl Into<RoutePath>,
        handler: Option<WsHandler>,
        options: RouteOptions,
    ) -> Result<Arc<WsRoute>, ServerError> {
        self.register_ws_inner(ctx, path, handler.map(WsRouteHandler::Simple), options)
    }

    /// Registers a WebSocket route scoped to `ctx` whose handler can pass [`WsAcceptOptions`](crate::protocol::WsAcceptOptions)
    /// (`protocol` negotiation and sanitized custom response headers) when accepting upgrades.
    pub fn ws_with_options(
        &self,
        ctx: &Context,
        path: impl Into<RoutePath>,
        handler: WsOptionsHandler,
        options: RouteOptions,
    ) -> Result<Arc<WsRoute>, ServerError> {
        self.register_ws_inner(
            ctx,
            path,
            Some(WsRouteHandler::WithOptions(handler)),
            options,
        )
    }

    fn register_ws_inner(
        &self,
        ctx: &Context,
        path: impl Into<RoutePath>,
        handler: Option<WsRouteHandler>,
        mut options: RouteOptions,
    ) -> Result<Arc<WsRoute>, ServerError> {
        let path = path.into();
        let prefix = self.apply_intercept(ctx, "ws", &path, &mut options);
        let compiled = CompiledRoute::compile(&path, &prefix)?;
        let id = NEXT_ROUTE_ID.fetch_add(1, Ordering::Relaxed);
        let descriptor = Arc::new(RouteDescriptor {
            id,
            kind: RouteKind::Ws,
            pattern: compiled.pattern().clone(),
            options,
        });
        let route = Arc::new(WsRoute {
            descriptor,
            compiled,
            handler,
            clients: std::array::from_fn(|_| RwLock::new(HashMap::new())),
            client_count: AtomicUsize::new(0),
            disposable: Mutex::new(None),
        });

        let state_add = Arc::clone(&self.state);
        let route_add = Arc::clone(&route);
        let disposable = ctx.effect(
            move || {
                {
                    let mut routes = lock(&state_add.ws_routes);
                    routes.insert(route_add.descriptor.id, Arc::clone(&route_add));
                    ServerState::add_ws_route_locked(
                        &route_add,
                        &state_add.ws_index,
                        &state_add.ws_index_version,
                    );
                }
                let state_rm = Arc::clone(&state_add);
                let route_rm = Arc::clone(&route_add);
                Ok(EffectOutput::sync(move || {
                    {
                        let mut routes = lock(&state_rm.ws_routes);
                        if routes.remove(&route_rm.descriptor.id).is_some() {
                            ServerState::remove_ws_route_locked(
                                route_rm.descriptor.id,
                                &state_rm.ws_index,
                                &state_rm.ws_index_version,
                            );
                        }
                    }
                    route_rm.close_all_clients();
                    Ok(())
                }))
            },
            Some("ctx.std.server.ws"),
        )?;

        *lock(&route.disposable) = Some(disposable);
        Ok(route)
    }
}

fn strip_query_and_fragment(path: &str) -> &str {
    path.split(['?', '#']).next().unwrap_or(path)
}
