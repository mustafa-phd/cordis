//! `cordis-server` integration (`server:cors`) hooking `server/request` and `server/route-request`.

use std::sync::{Arc, Mutex};

use cordis_core::{Context, Disposable, EventOptions};
use cordis_server::{Response, Server, ServerError, ServerRouteRequestEvent};

use crate::config::{CorsConfig, CorsRouteOverride};
use crate::core::{merge_vary, CompiledCorsPolicy, CorsDecision, CorsRequestInfo};

/// Handle owning the registered `server:cors` middleware and route-request listeners.
pub struct CorsHandle {
    request_disposable: Mutex<Option<Disposable>>,
    route_disposable: Mutex<Option<Disposable>>,
}

impl CorsHandle {
    /// Unregisters the CORS middleware listeners (idempotent).
    pub fn dispose(&self) {
        if let Some(d) = self.request_disposable.lock().unwrap().take() {
            let _ = d.dispose_sync();
        }
        if let Some(d) = self.route_disposable.lock().unwrap().take() {
            let _ = d.dispose_sync();
        }
    }
}

fn apply_headers_to_cordis_response(
    res: &Response,
    headers: &[(&'static str, String)],
    vary: &[&'static str],
) {
    res.with_headers_mut(|hdrs| {
        for (name, value) in headers {
            hdrs.set(*name, value.clone());
        }
        if !vary.is_empty() {
            let existing = hdrs.get("vary");
            if let Some(merged) = merge_vary(existing.as_deref(), vary) {
                hdrs.set("vary", merged);
            }
        }
    });
}

fn resolve_policy(
    base: &Arc<CompiledCorsPolicy>,
    override_rule: Option<CorsRouteOverride>,
) -> Result<Option<Arc<CompiledCorsPolicy>>, ServerError> {
    match override_rule {
        Some(CorsRouteOverride::Disabled) => Ok(None),
        None | Some(CorsRouteOverride::Inherit) => Ok(Some(Arc::clone(base))),
        Some(CorsRouteOverride::Custom(cfg)) => {
            let compiled = CompiledCorsPolicy::compile(&cfg)
                .map_err(|err| ServerError::internal(err.to_string()))?;
            Ok(Some(Arc::new(compiled)))
        }
    }
}

type RouteOverrideMap = Arc<Mutex<Vec<(usize, Option<CorsRouteOverride>)>>>;

/// Registers the `server:cors` middleware on `std:server`.
///
/// - Validates `config` upfront (rejecting wildcard `*` combined with `credentials: true`).
/// - Prepends a `server/request` middleware handling cross-origin preflight `OPTIONS` requests
///   and attaching CORS + merged `Vary` headers to actual responses.
/// - Supports per-route [`CorsRouteOverride`] overrides stored in `RouteOptions::metadata`.
/// - Preserves CORS headers when downstream handlers return errors handled by `server/error`.
pub fn register(ctx: &Context, config: CorsConfig) -> Result<CorsHandle, ServerError> {
    let base_policy = Arc::new(
        CompiledCorsPolicy::compile(&config)
            .map_err(|err| ServerError::internal(err.to_string()))?,
    );

    let server = ctx
        .get_named::<Server>("std:server")
        .ok_or_else(|| ServerError::internal("std:server service is not registered"))?;

    // Track per-route override observed on `server/route-request` keyed by request pointer/id.
    // Since each `Response` is unique per request, we store a lightweight list or map of active
    // route overrides keyed by `Response` Arc pointer address.
    let active_route_overrides: RouteOverrideMap = Arc::new(Mutex::new(Vec::new()));

    let overrides_for_route = Arc::clone(&active_route_overrides);
    let route_disposable = ctx
        .events()
        .on_cascade_async::<ServerRouteRequestEvent, _>(
            move |payload, next| {
                let overrides = Arc::clone(&overrides_for_route);
                let route_override = CorsRouteOverride::extract(&payload.route.options);
                let key = response_key(&payload.res);
                Box::pin(async move {
                    {
                        let mut guard = overrides.lock().unwrap();
                        if let Some(entry) = guard.iter_mut().find(|(k, _)| *k == key) {
                            entry.1 = route_override;
                        }
                    }
                    next().await
                })
            },
            EventOptions::default(),
        )?;

    let server_for_mw = server.clone();
    let policy_for_mw = Arc::clone(&base_policy);
    let overrides_for_mw = Arc::clone(&active_route_overrides);
    let request_disposable = server.use_middleware(ctx, move |req, res, next| {
        let server = server_for_mw.clone();
        let base_policy = Arc::clone(&policy_for_mw);
        let overrides = Arc::clone(&overrides_for_mw);

        Box::pin(async move {
            let origin = req.header("origin");
            let request_method = req.header("access-control-request-method");
            let request_headers = req.header("access-control-request-headers");

            // Handle CORS preflight OPTIONS before route matching.
            if req.method().eq_ignore_ascii_case("OPTIONS")
                && origin.is_some()
                && request_method.is_some()
            {
                let target_method = request_method.as_deref().unwrap_or("").trim();
                let route_override = server
                    .match_http_route_options(&req, target_method)
                    .and_then(|opts| CorsRouteOverride::extract(&opts))
                    .or_else(|| {
                        server
                            .match_http_route_options(&req, "options")
                            .and_then(|opts| CorsRouteOverride::extract(&opts))
                    });

                let Some(policy) = resolve_policy(&base_policy, route_override)? else {
                    let next_res = next().await.map_err(ServerError::from)?;
                    return next_res;
                };

                let decision = policy.evaluate(&CorsRequestInfo {
                    method: req.method(),
                    origin: origin.as_deref(),
                    request_method: request_method.as_deref(),
                    request_headers: request_headers.as_deref(),
                });

                if let CorsDecision::Preflight {
                    status,
                    headers,
                    vary,
                    pass_through,
                } = decision
                {
                    apply_headers_to_cordis_response(&res, &headers, &vary);
                    if pass_through {
                        let next_res = next().await.map_err(ServerError::from)?;
                        return next_res;
                    }
                    res.set_status(status);
                    return Ok(());
                }
            }

            // Actual request: register tracker so `server/route-request` can record matched route override.
            let key = response_key(&res);
            {
                overrides.lock().unwrap().push((key, None));
            }

            let downstream_result = next().await;

            // Remove tracker and inspect any matched route override.
            let matched_override = {
                let mut guard = overrides.lock().unwrap();
                if let Some(pos) = guard.iter().position(|(k, _)| *k == key) {
                    guard.swap_remove(pos).1
                } else {
                    None
                }
            };

            let route_override = matched_override.or_else(|| {
                server
                    .match_http_route_options(&req, req.method())
                    .and_then(|opts| CorsRouteOverride::extract(&opts))
            });

            // Apply CORS headers even when downstream returned an Err so `server/error` preserves them!
            if let Ok(Some(policy)) = resolve_policy(&base_policy, route_override) {
                let decision = policy.evaluate(&CorsRequestInfo {
                    method: req.method(),
                    origin: origin.as_deref(),
                    request_method: request_method.as_deref(),
                    request_headers: request_headers.as_deref(),
                });
                if let CorsDecision::Actual { headers, vary } = decision {
                    apply_headers_to_cordis_response(&res, &headers, &vary);
                }
            }

            match downstream_result {
                Ok(inner) => inner,
                Err(core_err) => Err(ServerError::from(core_err)),
            }
        })
    })?;

    Ok(CorsHandle {
        request_disposable: Mutex::new(Some(request_disposable)),
        route_disposable: Mutex::new(Some(route_disposable)),
    })
}

/// Stable per-request identifier derived from the `Response` builder's internal address
/// via a safe header-less key. Wait: `Response` doesn't expose `Arc::as_ptr`, so we can
/// tag or use a thread-safe atomic counter? Even simpler: let's check if `Response` has an ID
/// or we can use `Request`'s headers/path? Wait: `Response::with_headers_mut` gives `&mut Headers`
/// whose pointer is unique per `Response` allocation!
#[inline]
fn response_key(res: &Response) -> usize {
    res.with_headers_mut(|hdrs| hdrs as *const _ as usize)
}
