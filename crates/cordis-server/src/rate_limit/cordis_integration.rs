//! `cordis-server` integration (`server:rate-limit`) hooking `ServerRequestEvent`
//! and `ServerRouteRequestEvent`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};

use cordis_core::lock::{lock, read, write};
use cordis_core::{Context, Disposable, EventOptions};

use crate::{
    HttpError, Request, Response, RouteDescriptor, RouteOptionValue, Server, ServerError,
    ServerRouteRequestEvent,
};

use super::config::{ROUTE_OPTION_RATE_LIMIT, RateLimitConfig, RateLimitRouteOverride};
use super::core::{RateLimitDecision, RateLimitStore};

/// Upper bound on cached per-route compiled rate-limit stores to prevent unbounded growth
/// across dynamic route registration/disposal cycles.
const MAX_ROUTE_STORE_CACHE_ENTRIES: usize = 4096;

/// Custom key extractor closure for `cordis-server` rate limiting.
pub type KeyExtractor = Arc<dyn Fn(&Request) -> String + Send + Sync>;

/// Handle owning the registered `server:rate-limit` middleware listeners.
pub struct RateLimitHandle {
    request_disposable: Mutex<Option<Disposable>>,
    route_disposable: Mutex<Option<Disposable>>,
}

impl RateLimitHandle {
    /// Unregisters both global and per-route rate-limit listeners (idempotent).
    pub fn dispose(&self) {
        if let Some(d) = lock(&self.request_disposable).take() {
            let _ = d.dispose_sync();
        }
        if let Some(d) = lock(&self.route_disposable).take() {
            let _ = d.dispose_sync();
        }
    }
}

struct RouteStoreCache {
    stores: RwLock<HashMap<u64, Arc<RateLimitStore>>>,
}

impl RouteStoreCache {
    fn new() -> Self {
        Self {
            stores: RwLock::new(HashMap::new()),
        }
    }

    fn resolve(
        &self,
        descriptor: &RouteDescriptor,
    ) -> Result<Option<Arc<RateLimitStore>>, ServerError> {
        match descriptor.options.metadata.get(ROUTE_OPTION_RATE_LIMIT) {
            Some(RouteOptionValue::Map(_)) => {}
            _ => return Ok(None),
        }

        if let Some(cached) = read(&self.stores).get(&descriptor.id) {
            return Ok(Some(Arc::clone(cached)));
        }

        let Some(RateLimitRouteOverride::Custom(cfg)) =
            RateLimitRouteOverride::extract(&descriptor.options)
        else {
            return Ok(None);
        };

        let store = Arc::new(
            RateLimitStore::new(cfg).map_err(|err| ServerError::internal(err.to_string()))?,
        );

        let mut guard = write(&self.stores);
        if guard.len() >= MAX_ROUTE_STORE_CACHE_ENTRIES {
            guard.clear();
        }
        let entry = guard
            .entry(descriptor.id)
            .or_insert_with(|| Arc::clone(&store));
        Ok(Some(Arc::clone(entry)))
    }
}

#[inline]
fn route_defers_global_limit(descriptor: &RouteDescriptor) -> bool {
    matches!(
        descriptor.options.metadata.get(ROUTE_OPTION_RATE_LIMIT),
        Some(RouteOptionValue::Bool(false) | RouteOptionValue::Map(_))
    )
}

fn resolve_key(
    req: &Request,
    store: &RateLimitStore,
    key_extractor: Option<&KeyExtractor>,
) -> String {
    if let Some(extractor) = key_extractor {
        return extractor(req);
    }
    req.with_headers(|hdrs| store.extract_client_ip(req.remote_addr(), false, hdrs.iter()))
}

fn apply_decision(
    store: &RateLimitStore,
    decision: &RateLimitDecision,
    res: &Response,
) -> Result<(), ServerError> {
    let add_headers = store.policy().add_headers;
    match decision {
        RateLimitDecision::Allowed { .. } => {
            if add_headers {
                let headers = decision.headers();
                res.with_headers_mut(|hdrs| {
                    for (name, value) in headers {
                        hdrs.set(name, value);
                    }
                });
            }
            Ok(())
        }
        RateLimitDecision::Limited { .. } => {
            let msg = store
                .policy()
                .error_message
                .as_deref()
                .unwrap_or("Too Many Requests");
            let mut err = HttpError::new(429, Some(msg)).with_code("TOO_MANY_REQUESTS");
            let headers = decision.headers();
            for (name, value) in headers {
                if add_headers || name == "retry-after" {
                    err = err.with_header(name, value);
                }
            }
            Err(ServerError::Http(err))
        }
    }
}

/// Registers the `server:rate-limit` middleware on `std:server` using default client IP keying
/// via [`crate::forwarded::evaluate`].
pub fn register(ctx: &Context, config: RateLimitConfig) -> Result<RateLimitHandle, ServerError> {
    register_internal(ctx, config, None)
}

/// Registers the `server:rate-limit` middleware on `std:server` with a custom [`KeyExtractor`].
pub fn register_with_key_extractor(
    ctx: &Context,
    config: RateLimitConfig,
    key_extractor: KeyExtractor,
) -> Result<RateLimitHandle, ServerError> {
    register_internal(ctx, config, Some(key_extractor))
}

fn register_internal(
    ctx: &Context,
    config: RateLimitConfig,
    key_extractor: Option<KeyExtractor>,
) -> Result<RateLimitHandle, ServerError> {
    let global_store = Arc::new(
        RateLimitStore::new(config).map_err(|err| ServerError::internal(err.to_string()))?,
    );
    let server = ctx
        .get_named::<Server>("std:server")
        .ok_or_else(|| ServerError::internal("std:server service is not registered"))?;
    let route_cache = Arc::new(RouteStoreCache::new());

    // 1. Global `ServerRequestEvent` middleware: enforces the global policy unless the matched
    //    route explicitly disables or overrides rate limiting.
    let server_for_req = server.clone();
    let global_for_req = Arc::clone(&global_store);
    let extractor_for_req = key_extractor.clone();
    let request_disposable = server.use_middleware(ctx, move |req, res, next| {
        let server = server_for_req.clone();
        let store = Arc::clone(&global_for_req);
        let extractor = extractor_for_req.clone();

        Box::pin(async move {
            let defer_to_route = server
                .match_http_route(&req, req.method())
                .is_some_and(|desc| route_defers_global_limit(&desc));

            if !defer_to_route {
                let key = resolve_key(&req, &store, extractor.as_ref());
                let decision = store.check(&key);
                apply_decision(&store, &decision, &res)?;
            }

            match next().await {
                Ok(inner) => inner,
                Err(core_err) => Err(ServerError::from(core_err)),
            }
        })
    })?;

    // 2. Per-route `ServerRouteRequestEvent` cascade listener: enforces `RateLimitRouteOverride::Custom`.
    let cache_for_route = Arc::clone(&route_cache);
    let extractor_for_route = key_extractor;
    let route_disposable = ctx
        .events()
        .on_cascade_async::<ServerRouteRequestEvent, _>(
            move |payload, next| {
                let cache = Arc::clone(&cache_for_route);
                let extractor = extractor_for_route.clone();
                Box::pin(async move {
                    match cache.resolve(&payload.route) {
                        Ok(Some(route_store)) => {
                            let key = resolve_key(&payload.req, &route_store, extractor.as_ref());
                            let decision = route_store.check(&key);
                            if let Err(err) = apply_decision(&route_store, &decision, &payload.res)
                            {
                                return Ok(Err(err));
                            }
                        }
                        Ok(None) => {}
                        Err(err) => return Ok(Err(err)),
                    }
                    next().await
                })
            },
            EventOptions::prepend(),
        )?;

    Ok(RateLimitHandle {
        request_disposable: Mutex::new(Some(request_disposable)),
        route_disposable: Mutex::new(Some(route_disposable)),
    })
}
