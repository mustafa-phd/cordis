use std::any::Any;
use std::collections::BTreeSet;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};

use cordis_core::lock::lock;
use cordis_core::{Context, CoreError, EventKey, EventOptions, ValidationError};
use futures_util::FutureExt;
use futures_util::future::BoxFuture;

use crate::body::{HttpResponseData, Request, Response};
use crate::error::{HttpError, ServerError, default_status_message};
use crate::events::{
    ServerErrorEvent, ServerErrorPayload, ServerRequestEvent, ServerRequestPayload,
    ServerRouteRequestEvent, ServerRouteRequestPayload,
};
use crate::protocol::{ErrorFormat, ProblemDetails};
use crate::route::is_encoded;

use super::hooks::{RequestCascadeNext, RouteNext};
use super::state::{HttpDispatchCandidates, ServerState};

pub(super) fn register_default_dispatcher(
    ctx: &Context,
    state: Arc<ServerState>,
) -> Result<(), ServerError> {
    ctx.events().on_cascade_async::<ServerRequestEvent, _>(
        move |payload, next| {
            let state = Arc::clone(&state);
            Box::pin(async move {
                let (snapshot_version, dispatch) = state.http_dispatch_candidates(&payload.req);
                let dispatch_ctx = Arc::new(RouteDispatchCtx {
                    state: Arc::clone(&state),
                    dispatch: Arc::clone(&dispatch),
                    req: payload.req.clone(),
                    res: payload.res.clone(),
                    outer_next: next,
                    terminal_next: OnceLock::new(),
                });
                let response = match run_http_routes_inner(dispatch_ctx, 0, false).await {
                    Ok(r) => r,
                    Err(err) => return Ok(Err(err)),
                };

                if let Some(resp_data) = response {
                    payload.res.apply(resp_data);
                }

                if payload.res.claimed() {
                    return Ok(Ok(()));
                }

                // Compute 404 / 405 Allow / OPTIONS 204 from the single candidate pass
                // (or fresh snapshot only if routes were mutated mid-request).
                let is_options = payload.req.method().eq_ignore_ascii_case("OPTIONS");
                let mut methods = Vec::<String>::new();
                let mut seen = BTreeSet::<String>::new();
                let mut asterisk = false;

                if state.http_index_version.load(Ordering::Acquire) == snapshot_version {
                    for (idx, candidate) in dispatch.candidates.iter().enumerate() {
                        let accepted = dispatch.checked.get(idx).unwrap_or_else(|| {
                            state.check_dispatch_candidate(&payload.req, candidate)
                        });
                        if !accepted {
                            continue;
                        }
                        let m = candidate.route.method();
                        if m == "all" {
                            if is_options {
                                asterisk = true;
                                break;
                            }
                            continue;
                        }
                        let upper = m.to_ascii_uppercase();
                        let is_get = upper == "GET";
                        if seen.insert(upper.clone()) {
                            methods.push(upper);
                        }
                        if is_get && seen.insert("HEAD".to_owned()) {
                            methods.push("HEAD".to_owned());
                        }
                    }
                } else {
                    let current_snapshot = state.http_snapshot();
                    let fresh_candidates = current_snapshot.match_path(payload.req.path());
                    for candidate in &fresh_candidates {
                        if !state.check_route_params(
                            &payload.req,
                            &candidate.params,
                            &candidate.route.descriptor,
                        ) {
                            continue;
                        }
                        let m = candidate.route.method();
                        if m == "all" {
                            if is_options {
                                asterisk = true;
                                break;
                            }
                            continue;
                        }
                        let upper = m.to_ascii_uppercase();
                        let is_get = upper == "GET";
                        if seen.insert(upper.clone()) {
                            methods.push(upper);
                        }
                        if is_get && seen.insert("HEAD".to_owned()) {
                            methods.push("HEAD".to_owned());
                        }
                    }
                }

                if is_options && (asterisk || !methods.is_empty()) {
                    let allow = if asterisk {
                        "*".to_owned()
                    } else {
                        methods.join(", ")
                    };
                    payload.res.set_status(204);
                    payload.res.set_header("allow", allow);
                } else if methods.is_empty() {
                    if let Some(handler) = state.active_not_found_handler() {
                        match handler(payload.req.clone(), payload.res.clone()).await {
                            Ok(Some(resp_data)) => payload.res.apply(resp_data),
                            Ok(None) => {}
                            Err(err) => return Ok(Err(err)),
                        }
                    }
                    if !payload.res.claimed() {
                        if state.config.error_format == ErrorFormat::ProblemDetails {
                            let problem = ProblemDetails::new(404, default_status_message(404))
                                .with_instance(payload.req.path());
                            if payload.res.problem_json(&problem).is_err() {
                                payload.res.set_status(404);
                            }
                        } else {
                            payload.res.set_status(404);
                        }
                    }
                } else {
                    let allow = methods.join(", ");
                    payload.res.set_header("allow", allow.clone());
                    if let Some(handler) = state.active_method_not_allowed_handler() {
                        match handler(payload.req.clone(), payload.res.clone(), methods).await {
                            Ok(Some(resp_data)) => payload.res.apply(resp_data),
                            Ok(None) => {}
                            Err(err) => return Ok(Err(err)),
                        }
                    }
                    if !payload.res.with_headers(|h| h.has("allow")) {
                        payload.res.set_header("allow", allow);
                    }
                    if !payload.res.claimed() {
                        if state.config.error_format == ErrorFormat::ProblemDetails {
                            let problem = ProblemDetails::new(405, default_status_message(405))
                                .with_instance(payload.req.path());
                            if payload.res.problem_json(&problem).is_err() {
                                payload.res.set_status(405);
                            }
                        } else {
                            payload.res.set_status(405);
                        }
                    }
                }

                Ok(Ok(()))
            })
        },
        EventOptions::default(),
    )?;
    Ok(())
}

struct RouteDispatchCtx {
    state: Arc<ServerState>,
    dispatch: Arc<HttpDispatchCandidates>,
    req: Request,
    res: Response,
    outer_next: RequestCascadeNext,
    terminal_next: OnceLock<RouteNext>,
}

impl RouteDispatchCtx {
    fn terminal_next(&self) -> RouteNext {
        Arc::clone(self.terminal_next.get_or_init(|| {
            let outer = Arc::clone(&self.outer_next);
            Arc::new(move || {
                let outer = Arc::clone(&outer);
                Box::pin(async move {
                    let inner_res = outer().await.map_err(ServerError::from)?;
                    inner_res?;
                    Ok(None)
                })
            })
        }))
    }
}

fn has_remaining_route_candidate(
    dispatch: &HttpDispatchCandidates,
    req_method: &str,
    start_index: usize,
    head_fallback: bool,
    is_head: bool,
) -> bool {
    let candidates = &dispatch.candidates;
    for candidate in &candidates[start_index..] {
        let method = candidate.route.method();
        let method_matches = if head_fallback {
            method == "get"
        } else {
            method == "all" || req_method.eq_ignore_ascii_case(method)
        };
        if method_matches {
            return true;
        }
    }
    if !head_fallback && is_head {
        for candidate in candidates {
            if candidate.route.method() == "get" {
                return true;
            }
        }
    }
    false
}

fn run_http_routes(
    ctx: Arc<RouteDispatchCtx>,
    index: usize,
    head_fallback: bool,
) -> BoxFuture<'static, Result<Option<HttpResponseData>, ServerError>> {
    Box::pin(run_http_routes_inner(ctx, index, head_fallback))
}

async fn run_http_routes_inner(
    ctx: Arc<RouteDispatchCtx>,
    mut index: usize,
    mut head_fallback: bool,
) -> Result<Option<HttpResponseData>, ServerError> {
    let is_head = ctx.req.method().eq_ignore_ascii_case("HEAD");
    loop {
        let len = ctx.dispatch.candidates.len();
        for i in index..len {
            let candidate = &ctx.dispatch.candidates[i];
            let route = &candidate.route;
            let method = route.method();
            let method_matches = if head_fallback {
                method == "get"
            } else {
                method == "all" || ctx.req.method().eq_ignore_ascii_case(method)
            };
            if !method_matches {
                continue;
            }
            let accepted = match ctx.dispatch.checked.get(i) {
                Some(cached) => cached,
                None => {
                    let ok = ctx.state.check_dispatch_candidate(&ctx.req, candidate);
                    ctx.dispatch.checked.record(i, ok);
                    ok
                }
            };
            if !accepted {
                continue;
            }
            let params = lock(&candidate.params).take().unwrap_or_default();
            let matched = ctx.req.with_match(params, route.options().body_limit);
            if let Some(ref comp) = route.options().compression {
                ctx.res.apply_compression_override(comp);
            }
            ctx.res.set_matched_route(Arc::clone(&route.descriptor));
            ctx.res.set_matched_hooks(route.hooks.clone());
            ctx.res.set_matched_request(matched.clone());

            // 1. Scoped `pre_handler` lifecycle hooks (outer-to-inner; can short-circuit).
            if let Some(ref hooks) = route.hooks {
                for hook in &hooks.pre_handler {
                    if let Some(resp_data) = hook(matched.clone(), ctx.res.clone()).await? {
                        return Ok(Some(resp_data));
                    }
                    if ctx.res.claimed() {
                        return Ok(None);
                    }
                }
            }

            // 2. Enforce `Content-Length` body limit before schema JSON parsing or handler invocation.
            matched.check_content_length()?;

            // 3. Pre-handler declarative route schema validation & scalar coercion (zero-regex).
            if let Some(ref schema) = route.compiled_schema {
                let mut issues = Vec::new();
                schema.validate_non_body_into(&matched, &mut issues);
                if schema.has_body_schema() {
                    let body_bytes = matched.read_and_cache_bytes().await?;
                    schema
                        .validate_body_bytes_into(&body_bytes, &mut issues)
                        .map_err(|_| HttpError::invalid_json())?;
                }
                if !issues.is_empty() {
                    return Err(ServerError::Validation(ValidationError::with_prefix(
                        issues,
                        "request validation failed",
                    )));
                }
            }

            let route_next: RouteNext = if has_remaining_route_candidate(
                &ctx.dispatch,
                ctx.req.method(),
                i + 1,
                head_fallback,
                is_head,
            ) {
                let next_ctx = Arc::clone(&ctx);
                Arc::new(move || run_http_routes(Arc::clone(&next_ctx), i + 1, head_fallback))
            } else {
                ctx.terminal_next()
            };

            if !ctx
                .state
                .ctx
                .events()
                .has_hooks(ServerRouteRequestEvent::NAME)
            {
                return (route.callback)(matched, ctx.res.clone(), route_next).await;
            }

            let rr_payload = Arc::new(ServerRouteRequestPayload {
                req: matched.clone(),
                res: ctx.res.clone(),
                route: Arc::clone(&route.descriptor),
            });
            let callback = Arc::clone(&route.callback);
            let res_for_cb = ctx.res.clone();
            let result = ctx
                .state
                .ctx
                .events()
                .cascade_async::<ServerRouteRequestEvent, _>(rr_payload, move || {
                    Box::pin(async move {
                        let out = callback(matched, res_for_cb, route_next).await;
                        Ok(out)
                    })
                })
                .await
                .map_err(ServerError::from)?;
            return result;
        }

        if !head_fallback && is_head {
            index = 0;
            head_fallback = true;
            continue;
        }

        let inner_res = (ctx.outer_next)().await.map_err(ServerError::from)?;
        inner_res?;
        return Ok(None);
    }
}

pub(super) fn panic_payload_message(payload: Box<dyn Any + Send>) -> String {
    match payload.downcast::<&'static str>() {
        Ok(msg) => (*msg).to_owned(),
        Err(payload) => match payload.downcast::<String>() {
            Ok(msg) => *msg,
            Err(_) => "non-string panic payload".to_owned(),
        },
    }
}

fn panic_to_server_error(context: &str, payload: Box<dyn Any + Send>) -> ServerError {
    ServerError::Internal(format!("{context}: {}", panic_payload_message(payload)))
}

pub(super) async fn handle_request_error(
    state: &Arc<ServerState>,
    req: &Request,
    res: &Response,
    err: ServerError,
) {
    let matched_req = res.take_matched_request();
    let effective_req = matched_req.as_ref().unwrap_or(req);
    let err_state = Arc::clone(state);
    let err_clone = err.clone();
    let req_clone = effective_req.clone();
    let res_clone = res.clone();
    let err_payload = Arc::new(ServerErrorPayload {
        error: err,
        req: effective_req.clone(),
        res: res.clone(),
    });
    let cascade_res = AssertUnwindSafe(async {
        state
            .ctx
            .events()
            .cascade_async::<ServerErrorEvent, _>(err_payload, move || {
                Box::pin(async move {
                    err_state.handle_error(&req_clone, &err_clone, &res_clone);
                    Ok(Ok(()))
                })
            })
            .await
    })
    .catch_unwind()
    .await;

    match cascade_res {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(handler_err))) => state.handle_error(effective_req, &handler_err, res),
        Ok(Err(CoreError::Panic(msg))) => {
            res.reset();
            let panic_err = ServerError::Internal(msg);
            state.handle_error(effective_req, &panic_err, res);
        }
        Ok(Err(core_err)) => state.handle_error(effective_req, &ServerError::from(core_err), res),
        Err(panic_payload) => {
            res.reset();
            let panic_err = panic_to_server_error("server/error handler panicked", panic_payload);
            state.handle_error(effective_req, &panic_err, res);
        }
    }
}

pub(super) async fn dispatch_http_request(state: &Arc<ServerState>, req: &Request, res: &Response) {
    let mut request_result: Result<(), ServerError> = if is_encoded(req.path()) {
        let payload = Arc::new(ServerRequestPayload {
            req: req.clone(),
            res: res.clone(),
        });
        match AssertUnwindSafe(async {
            state
                .ctx
                .events()
                .cascade_async::<ServerRequestEvent, _>(payload, || Box::pin(async { Ok(Ok(())) }))
                .await
        })
        .catch_unwind()
        .await
        {
            Ok(Ok(Err(ServerError::Core(CoreError::Panic(msg))))) => {
                res.reset();
                Err(ServerError::Internal(msg))
            }
            Ok(Ok(inner)) => inner,
            Ok(Err(CoreError::Panic(msg))) => {
                res.reset();
                Err(ServerError::Internal(msg))
            }
            Ok(Err(core_err)) => Err(ServerError::from(core_err)),
            Err(panic_payload) => {
                res.reset();
                Err(panic_to_server_error(
                    "request handler panicked",
                    panic_payload,
                ))
            }
        }
    } else {
        res.set_status(400);
        Ok(())
    };

    let matched_req = res.take_matched_request();
    let effective_req = matched_req.as_ref().unwrap_or(req);

    // Run scoped `on_send` hooks before `build_ntex_response` compression/finalization.
    if request_result.is_ok()
        && let Some(hooks) = res.matched_hooks()
    {
        for hook in &hooks.on_send {
            match AssertUnwindSafe(async { hook(effective_req.clone(), res.clone()).await })
                .catch_unwind()
                .await
            {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    res.reset();
                    request_result = Err(err);
                    break;
                }
                Err(panic_payload) => {
                    res.reset();
                    request_result = Err(panic_to_server_error(
                        "on_send hook panicked",
                        panic_payload,
                    ));
                    break;
                }
            }
        }
    }

    if let Err(mut err) = request_result {
        if let Some(hooks) = res.matched_hooks() {
            for hook in &hooks.on_error {
                match AssertUnwindSafe(async {
                    hook(err.clone(), effective_req.clone(), res.clone()).await
                })
                .catch_unwind()
                .await
                {
                    Ok(Ok(())) => {
                        if res.claimed() {
                            return;
                        }
                    }
                    Ok(Err(hook_err)) => {
                        err = hook_err;
                        break;
                    }
                    Err(panic_payload) => {
                        res.reset();
                        let panic_err =
                            panic_to_server_error("on_error hook panicked", panic_payload);
                        state.handle_error(effective_req, &panic_err, res);
                        return;
                    }
                }
            }
        }
        handle_request_error(state, effective_req, res, err).await;
    }
}
