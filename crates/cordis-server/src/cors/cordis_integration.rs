//! `cordis-server` integration (`server:cors`) hooking `server/request`.

use cordis_core::lock::{lock, read, write};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};

use crate::{Response, RouteDescriptor, RouteOptionValue, Server, ServerError};
use cordis_core::{Context, Disposable};

use super::config::{CorsConfig, CorsRouteOverride, ROUTE_OPTION_CORS};
use super::core::{merge_vary, CompiledCorsPolicy, CorsDecision, CorsRequestInfo};

/// Upper bound on cached per-route compiled custom CORS policies to prevent unbounded growth
/// across dynamic route registration/disposal cycles.
const MAX_POLICY_CACHE_ENTRIES: usize = 4096;

/// Handle owning the registered `server:cors` middleware listener.
pub struct CorsHandle {
    request_disposable: Mutex<Option<Disposable>>,
}

impl CorsHandle {
    /// Unregisters the CORS middleware listener (idempotent).
    pub fn dispose(&self) {
        if let Some(d) = lock(&self.request_disposable).take() {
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
            let merged = {
                let existing = hdrs.get_cow("vary");
                merge_vary(existing.as_deref(), vary)
            };
            if let Some(merged) = merged {
                hdrs.set("vary", merged);
            }
        }
    });
}

struct CorsPolicyCache {
    base: Arc<CompiledCorsPolicy>,
    custom: RwLock<HashMap<u64, Arc<CompiledCorsPolicy>>>,
}

impl CorsPolicyCache {
    fn new(base: Arc<CompiledCorsPolicy>) -> Self {
        Self {
            base,
            custom: RwLock::new(HashMap::new()),
        }
    }

    fn resolve(
        &self,
        descriptor: Option<&RouteDescriptor>,
    ) -> Result<Option<Arc<CompiledCorsPolicy>>, ServerError> {
        let Some(descriptor) = descriptor else {
            return Ok(Some(Arc::clone(&self.base)));
        };

        // Lock-free fast path for default, `cors: true`, and `cors: false`.
        match descriptor.options.metadata.get(ROUTE_OPTION_CORS) {
            None | Some(RouteOptionValue::Bool(true)) => return Ok(Some(Arc::clone(&self.base))),
            Some(RouteOptionValue::Bool(false)) => return Ok(None),
            Some(RouteOptionValue::Map(_)) => {}
            _ => return Ok(Some(Arc::clone(&self.base))),
        }

        if let Some(cached) = read(&self.custom).get(&descriptor.id) {
            return Ok(Some(Arc::clone(cached)));
        }

        let Some(CorsRouteOverride::Custom(cfg)) = CorsRouteOverride::extract(&descriptor.options)
        else {
            return Ok(Some(Arc::clone(&self.base)));
        };

        let compiled = Arc::new(
            CompiledCorsPolicy::compile(&cfg)
                .map_err(|err| ServerError::internal(err.to_string()))?,
        );

        let mut guard = write(&self.custom);
        if guard.len() >= MAX_POLICY_CACHE_ENTRIES {
            guard.clear();
        }
        let entry = guard
            .entry(descriptor.id)
            .or_insert_with(|| Arc::clone(&compiled));
        Ok(Some(Arc::clone(entry)))
    }
}

#[inline]
fn has_cors_override(descriptor: &RouteDescriptor) -> bool {
    matches!(
        descriptor.options.metadata.get(ROUTE_OPTION_CORS),
        Some(RouteOptionValue::Bool(_) | RouteOptionValue::Map(_))
    )
}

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

    let policy_cache = Arc::new(CorsPolicyCache::new(base_policy));

    let server_for_mw = server.clone();
    let cache_for_mw = Arc::clone(&policy_cache);
    let request_disposable = server.use_middleware(ctx, move |req, res, next| {
        let server = server_for_mw.clone();
        let policy_cache = Arc::clone(&cache_for_mw);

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
                let matched_descriptor = server
                    .match_http_route(&req, target_method)
                    .filter(|desc| has_cors_override(desc))
                    .or_else(|| server.match_http_route(&req, "options"));

                let Some(policy) = policy_cache.resolve(matched_descriptor.as_deref())? else {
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

            let downstream_result = next().await;

            // Read the matched route descriptor recorded on `Response` during routing.
            // Only fall back to `match_http_route` when no route ran and downstream errored
            // (e.g., pre-routing middleware failure), so standard requests never route twice.
            let downstream_errored = matches!(downstream_result, Err(_) | Ok(Err(_)));
            let matched_descriptor = res.matched_route().or_else(|| {
                if downstream_errored {
                    server.match_http_route(&req, req.method())
                } else {
                    None
                }
            });

            // Apply CORS headers even when downstream returned an Err so `server/error` preserves them!
            let policy = match policy_cache.resolve(matched_descriptor.as_deref()) {
                Ok(policy) => policy,
                Err(err) => {
                    res.reset();
                    return Err(err);
                }
            };
            if let Some(policy) = policy {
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
    })
}
