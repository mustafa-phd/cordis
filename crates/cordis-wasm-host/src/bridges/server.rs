use super::routing::{SyncContextMethodFn, build_sync_context_routed_service};
use crate::abi::{
    HttpRequestEnvelope, HttpResponseEnvelope, RegisterRouteRequest, RegisterRouteResponse,
    SERVICE_SERVER, UnregisterRouteRequest, UnregisterRouteResponse, decode_postcard,
    encode_postcard,
};
use crate::error::{WasmErrorContext, WasmHostError, WasmLifecycleStage};
use crate::host::{WasmRpcCallerContext, WasmRpcService};
use crate::limits::DEFAULT_MAX_GLOBAL_ROUTES;
use crate::loader::WasmPluginHandle;
use cordis_core::EffectOutput;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

/// A route registered by a WASM plugin through the `server` RPC bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredWasmRoute {
    /// Unique host-assigned route ID.
    pub route_id: u64,
    /// Owning plugin fiber ID (`None` for routes registered directly by trusted host code).
    pub owner_id: Option<u64>,
    /// Uppercase HTTP method (e.g. `"GET"`, `"POST"`).
    pub method: String,
    /// Route path (e.g. `"/api/v1/echo"`).
    pub path: String,
    /// Guest event name invoked via `lifecycle.on-event`.
    pub event_name: String,
}

const STACK_METHOD_LEN: usize = 32;

#[inline]
fn with_upper_ascii_method<R>(method: &str, f: impl FnOnce(&str) -> R) -> R {
    if !method.bytes().any(|b| b.is_ascii_lowercase()) {
        return f(method);
    }
    let bytes = method.as_bytes();
    if bytes.len() <= STACK_METHOD_LEN {
        let mut buf = [0u8; STACK_METHOD_LEN];
        for (dst, &src) in buf[..bytes.len()].iter_mut().zip(bytes) {
            *dst = src.to_ascii_uppercase();
        }
        let upper =
            std::str::from_utf8(&buf[..bytes.len()]).expect("ASCII uppercasing preserves UTF-8");
        f(upper)
    } else {
        let upper = method.to_ascii_uppercase();
        f(&upper)
    }
}

#[cfg(feature = "ntex")]
struct DeferredMountTarget {
    ctx: cordis_core::Context,
    slot: crate::loader::WasmPluginHandleSlot,
}

#[cfg(all(test, feature = "ntex"))]
type BeforeMountHook = Arc<dyn Fn() -> Result<(), String> + Send + Sync>;

#[derive(Default)]
struct RouteRegistryInner {
    by_id: HashMap<u64, RegisteredWasmRoute>,
    by_key: HashMap<String, HashMap<String, u64>>,
    by_owner: HashMap<u64, HashSet<u64>>,
    hooked_owners: HashSet<u64>,
    #[cfg(feature = "ntex")]
    http_bridge: Option<(u64, crate::http::WasmHttpBridge)>,
    #[cfg(feature = "ntex")]
    default_route_options: cordis_server::RouteOptions,
    #[cfg(feature = "ntex")]
    mount_targets: HashMap<u64, DeferredMountTarget>,
    #[cfg(feature = "ntex")]
    mounted: HashMap<u64, Arc<cordis_server::HttpRoute>>,
    #[cfg(all(test, feature = "ntex"))]
    before_mount_hook: Option<BeforeMountHook>,
}

impl RouteRegistryInner {
    #[inline]
    fn get_route_id(&self, upper_method: &str, path: &str) -> Option<u64> {
        self.by_key.get(upper_method)?.get(path).copied()
    }

    fn insert_key(&mut self, upper_method: String, path: String, route_id: u64) -> Option<u64> {
        self.by_key
            .entry(upper_method)
            .or_default()
            .insert(path, route_id)
    }

    fn remove_key(&mut self, upper_method: &str, path: &str) {
        let empty = if let Some(paths) = self.by_key.get_mut(upper_method) {
            paths.remove(path);
            paths.is_empty()
        } else {
            false
        };
        if empty {
            self.by_key.remove(upper_method);
        }
    }
}

/// O(1) thread-safe HTTP route registry shared between [`server_rpc_service`] and host dispatchers.
///
/// Tracks owning plugin/fiber identity per route, prevents cross-plugin route hijacking and
/// cross-plugin deletion, enforces per-plugin and global route limits, and automatically
/// cleans up routes on plugin/fiber teardown.
#[derive(Clone)]
pub struct ServerRouteRegistry {
    next_id: Arc<AtomicU64>,
    max_routes_per_plugin: Option<usize>,
    max_global_routes: usize,
    inner: Arc<RwLock<RouteRegistryInner>>,
}

impl Default for ServerRouteRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerRouteRegistry {
    /// Creates an empty [`ServerRouteRegistry`] with default route limits.
    pub fn new() -> Self {
        Self {
            next_id: Arc::new(AtomicU64::new(1)),
            max_routes_per_plugin: None,
            max_global_routes: DEFAULT_MAX_GLOBAL_ROUTES,
            inner: Arc::new(RwLock::new(RouteRegistryInner::default())),
        }
    }

    /// Creates an empty [`ServerRouteRegistry`] with explicit per-plugin and global route caps.
    pub fn with_limits(max_routes_per_plugin: usize, max_global_routes: usize) -> Self {
        Self {
            next_id: Arc::new(AtomicU64::new(1)),
            max_routes_per_plugin: Some(max_routes_per_plugin),
            max_global_routes,
            inner: Arc::new(RwLock::new(RouteRegistryInner::default())),
        }
    }

    /// Creates a [`ServerRouteRegistry`] connected directly to a live [`crate::http::WasmHttpBridge`].
    ///
    /// Routes registered via `server::register_route` are mounted live onto the underlying
    /// `cordis-server::Server` with full path parameter, ACL, body-limit, and fiber-teardown support.
    #[cfg(feature = "ntex")]
    pub fn with_http_bridge(bridge: crate::http::WasmHttpBridge) -> Self {
        let registry = Self::new();
        let _ = registry.attach_http_bridge(bridge);
        registry
    }

    /// Creates a [`ServerRouteRegistry`] connected to a live [`crate::http::WasmHttpBridge`]
    /// with explicit per-plugin and global route caps.
    #[cfg(feature = "ntex")]
    pub fn with_http_bridge_and_limits(
        bridge: crate::http::WasmHttpBridge,
        max_routes_per_plugin: usize,
        max_global_routes: usize,
    ) -> Self {
        let registry = Self::with_limits(max_routes_per_plugin, max_global_routes);
        let _ = registry.attach_http_bridge(bridge);
        registry
    }

    /// Sets default [`cordis_server::RouteOptions`] (e.g. `body_limit`) applied to every
    /// live route mounted through this registry's [`crate::http::WasmHttpBridge`].
    #[cfg(feature = "ntex")]
    pub fn with_default_route_options(self, options: cordis_server::RouteOptions) -> Self {
        self.inner
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .default_route_options = options;
        self
    }

    /// Attaches a live [`crate::http::WasmHttpBridge`] to this registry and mounts all
    /// already-registered plugin routes onto it in O(1) per route.
    ///
    /// If another bridge was previously attached, its mounted routes are cleanly disposed
    /// before mounting onto `bridge`. Returns a monotonic attachment token that can be
    /// passed to [`Self::detach_http_bridge_if`] on fiber teardown so overlapping reloads
    /// cannot accidentally detach a newer bridge.
    #[cfg(feature = "ntex")]
    pub fn attach_http_bridge(&self, bridge: crate::http::WasmHttpBridge) -> Result<u64, String> {
        let bridge_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (old_mounted, pending, route_options) = {
            let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
            guard.http_bridge = Some((bridge_id, bridge.clone()));
            let old_mounted: Vec<Arc<cordis_server::HttpRoute>> =
                guard.mounted.drain().map(|(_, r)| r).collect();
            let options = guard.default_route_options.clone();
            let mut pending = Vec::with_capacity(guard.mount_targets.len());
            for (&route_id, target) in &guard.mount_targets {
                if let Some(route) = guard.by_id.get(&route_id) {
                    pending.push((
                        route_id,
                        route.method.clone(),
                        route.path.clone(),
                        route.event_name.clone(),
                        target.ctx.clone(),
                        target.slot.clone(),
                    ));
                }
            }
            (old_mounted, pending, options)
        };

        for live_route in old_mounted {
            live_route.dispose();
        }

        for (route_id, method, path, event_name, ctx, slot) in pending {
            #[cfg(test)]
            let mount_result = match self.run_before_mount_hook() {
                Ok(()) => bridge.register_route_from_slot(
                    &ctx,
                    &method,
                    path.as_str(),
                    event_name.as_str(),
                    slot,
                    route_options.clone(),
                ),
                Err(err) => Err(cordis_server::ServerError::internal(err)),
            };
            #[cfg(not(test))]
            let mount_result = bridge.register_route_from_slot(
                &ctx,
                &method,
                path.as_str(),
                event_name.as_str(),
                slot,
                route_options.clone(),
            );
            match mount_result {
                Ok(live_route) => {
                    let disposed_early = {
                        let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
                        if guard.by_id.contains_key(&route_id)
                            && guard
                                .http_bridge
                                .as_ref()
                                .is_some_and(|(id, _)| *id == bridge_id)
                        {
                            guard.mounted.insert(route_id, live_route);
                            None
                        } else {
                            Some(live_route)
                        }
                    };
                    if let Some(live_route) = disposed_early {
                        live_route.dispose();
                    }
                }
                Err(err) => {
                    let rollback_routes = {
                        let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
                        if guard
                            .http_bridge
                            .as_ref()
                            .is_some_and(|(id, _)| *id == bridge_id)
                        {
                            guard.http_bridge = None;
                            guard.mounted.drain().map(|(_, r)| r).collect::<Vec<_>>()
                        } else {
                            Vec::new()
                        }
                    };
                    for live_route in rollback_routes {
                        live_route.dispose();
                    }
                    return Err(format!(
                        "failed to mount live HTTP route \"{method} {path}\": {err}"
                    ));
                }
            }
        }

        Ok(bridge_id)
    }

    /// Detaches any currently attached [`crate::http::WasmHttpBridge`] and unmounts all
    /// live routes while keeping plugin route registrations intact for future re-attachment.
    #[cfg(feature = "ntex")]
    pub fn detach_http_bridge(&self) -> usize {
        let mounted_routes: Vec<Arc<cordis_server::HttpRoute>> = {
            let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
            guard.http_bridge = None;
            guard.mounted.drain().map(|(_, r)| r).collect()
        };
        let count = mounted_routes.len();
        for live_route in mounted_routes {
            live_route.dispose();
        }
        count
    }

    /// Detaches the attached [`crate::http::WasmHttpBridge`] only if its attachment token
    /// matches `bridge_id`, unmounting its live routes in O(1) per route.
    #[cfg(feature = "ntex")]
    pub fn detach_http_bridge_if(&self, bridge_id: u64) -> usize {
        let mounted_routes: Vec<Arc<cordis_server::HttpRoute>> = {
            let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
            if !guard
                .http_bridge
                .as_ref()
                .is_some_and(|(id, _)| *id == bridge_id)
            {
                return 0;
            }
            guard.http_bridge = None;
            guard.mounted.drain().map(|(_, r)| r).collect()
        };
        let count = mounted_routes.len();
        for live_route in mounted_routes {
            live_route.dispose();
        }
        count
    }

    /// Returns `true` if a live [`crate::http::WasmHttpBridge`] is currently attached.
    #[cfg(feature = "ntex")]
    pub fn has_http_bridge(&self) -> bool {
        self.inner
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .http_bridge
            .is_some()
    }

    /// Returns the number of routes currently mounted onto an attached live server.
    #[cfg(feature = "ntex")]
    pub fn mounted_len(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .mounted
            .len()
    }

    #[cfg(all(test, feature = "ntex"))]
    fn set_before_mount_hook(&self, hook: Option<BeforeMountHook>) {
        self.inner
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .before_mount_hook = hook;
    }

    #[cfg(all(test, feature = "ntex"))]
    fn run_before_mount_hook(&self) -> Result<(), String> {
        let hook = self
            .inner
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .before_mount_hook
            .clone();
        if let Some(hook) = hook {
            hook()?;
        }
        Ok(())
    }

    fn ensure_owner_teardown(&self, caller: &WasmRpcCallerContext) -> Result<(), String> {
        let (Some(owner_id), Some(ctx)) = (caller.owner_id(), caller.ctx()) else {
            return Ok(());
        };
        let needs_hook = {
            let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
            guard.hooked_owners.insert(owner_id)
        };
        if !needs_hook {
            return Ok(());
        }
        let registry = self.clone();
        if let Err(err) = ctx.effect(
            move || {
                let registry = registry.clone();
                Ok(EffectOutput::sync(move || {
                    registry.unregister_owner(owner_id);
                    Ok(())
                }))
            },
            Some("wasm:server:routes"),
        ) {
            self.inner
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .hooked_owners
                .remove(&owner_id);
            return Err(format!(
                "failed to bind route cleanup to plugin fiber: {err}"
            ));
        }
        Ok(())
    }

    /// Registers `(method, path) -> event_name` directly as trusted host code in O(1) time
    /// and returns its assigned `route_id`.
    pub fn register(
        &self,
        method: impl Into<String>,
        path: impl Into<String>,
        event_name: impl Into<String>,
    ) -> u64 {
        let route_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let route = RegisteredWasmRoute {
            route_id,
            owner_id: None,
            method: method.into().to_ascii_uppercase(),
            path: path.into(),
            event_name: event_name.into(),
        };
        #[cfg(feature = "ntex")]
        let replaced_mounted: Option<Arc<cordis_server::HttpRoute>>;
        {
            let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
            #[cfg(feature = "ntex")]
            let mut prev_mounted = None;
            if let Some(prev_id) =
                guard.insert_key(route.method.clone(), route.path.clone(), route_id)
            {
                #[cfg(feature = "ntex")]
                {
                    guard.mount_targets.remove(&prev_id);
                    prev_mounted = guard.mounted.remove(&prev_id);
                }
                if let Some(prev) = guard.by_id.remove(&prev_id)
                    && let Some(prev_owner) = prev.owner_id
                {
                    let empty = if let Some(set) = guard.by_owner.get_mut(&prev_owner) {
                        set.remove(&prev_id);
                        set.is_empty()
                    } else {
                        false
                    };
                    if empty {
                        guard.by_owner.remove(&prev_owner);
                    }
                }
            }
            guard.by_id.insert(route_id, route);
            #[cfg(feature = "ntex")]
            {
                replaced_mounted = prev_mounted;
            }
        }
        #[cfg(feature = "ntex")]
        if let Some(live_route) = replaced_mounted {
            live_route.dispose();
        }
        route_id
    }

    /// Registers `(method, path) -> event_name` enforcing caller ownership isolation,
    /// per-plugin and global route caps, live `cordis-server` route mounting (when connected
    /// to a [`crate::http::WasmHttpBridge`]), and fiber-scoped teardown cleanup in O(1) time.
    pub fn register_for_caller(
        &self,
        caller: &WasmRpcCallerContext,
        method: impl Into<String>,
        path: impl Into<String>,
        event_name: impl Into<String>,
    ) -> Result<u64, String> {
        let method = method.into().to_ascii_uppercase();
        let path = path.into();
        let event_name = event_name.into();
        let owner_id = caller.owner_id();

        self.ensure_owner_teardown(caller)?;

        #[cfg(feature = "ntex")]
        let replaced_mounted: Option<Arc<cordis_server::HttpRoute>>;
        #[cfg(feature = "ntex")]
        let active_bridge: Option<(u64, crate::http::WasmHttpBridge)>;
        #[cfg(feature = "ntex")]
        let route_options: cordis_server::RouteOptions;
        let route_id = {
            let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());

            let replacing_id = if let Some(existing_id) = guard.get_route_id(&method, &path) {
                if let Some(existing) = guard.by_id.get(&existing_id)
                    && owner_id.is_some()
                    && existing.owner_id != owner_id
                {
                    return Err(format!(
                        "permission denied: route \"{method} {path}\" is already owned by another plugin"
                    ));
                }
                Some(existing_id)
            } else {
                None
            };

            if replacing_id.is_none() {
                if guard.by_id.len() >= self.max_global_routes {
                    return Err(format!(
                        "route limit exceeded: global max {} routes reached",
                        self.max_global_routes
                    ));
                }
                if let Some(oid) = owner_id {
                    let effective_cap = self
                        .max_routes_per_plugin
                        .map_or(caller.max_routes_per_plugin(), |cap| {
                            cap.min(caller.max_routes_per_plugin())
                        });
                    let owned = guard.by_owner.get(&oid).map_or(0, HashSet::len);
                    if owned >= effective_cap {
                        return Err(format!(
                            "route limit exceeded: max {effective_cap} routes allowed per plugin"
                        ));
                    }
                }
            }

            let route_id = self.next_id.fetch_add(1, Ordering::Relaxed);
            #[cfg(feature = "ntex")]
            let mut prev_mounted = None;
            if let Some(prev_id) = replacing_id {
                #[cfg(feature = "ntex")]
                {
                    guard.mount_targets.remove(&prev_id);
                    prev_mounted = guard.mounted.remove(&prev_id);
                }
                if let Some(prev) = guard.by_id.remove(&prev_id)
                    && let Some(prev_owner) = prev.owner_id
                {
                    let empty = if let Some(set) = guard.by_owner.get_mut(&prev_owner) {
                        set.remove(&prev_id);
                        set.is_empty()
                    } else {
                        false
                    };
                    if empty {
                        guard.by_owner.remove(&prev_owner);
                    }
                }
            }

            guard.insert_key(method.clone(), path.clone(), route_id);
            let route = RegisteredWasmRoute {
                route_id,
                owner_id,
                method: method.clone(),
                path: path.clone(),
                event_name: event_name.clone(),
            };
            guard.by_id.insert(route_id, route);
            if let Some(oid) = owner_id {
                guard.by_owner.entry(oid).or_default().insert(route_id);
            }
            #[cfg(feature = "ntex")]
            {
                if let (Some(ctx), Some(slot)) = (caller.ctx(), caller.plugin_handle()) {
                    guard.mount_targets.insert(
                        route_id,
                        DeferredMountTarget {
                            ctx: ctx.clone(),
                            slot: slot.clone(),
                        },
                    );
                }
                replaced_mounted = prev_mounted;
                active_bridge = guard.http_bridge.clone();
                route_options = guard.default_route_options.clone();
            }
            route_id
        };

        #[cfg(feature = "ntex")]
        if let Some(live_route) = replaced_mounted {
            live_route.dispose();
        }

        #[cfg(feature = "ntex")]
        if let Some((bridge_id, ref bridge)) = active_bridge
            && let (Some(ctx), Some(slot)) = (caller.ctx(), caller.plugin_handle())
        {
            #[cfg(test)]
            let mount_result = match self.run_before_mount_hook() {
                Ok(()) => bridge.register_route_from_slot(
                    ctx,
                    &method,
                    path.as_str(),
                    event_name.as_str(),
                    slot.clone(),
                    route_options,
                ),
                Err(err) => Err(cordis_server::ServerError::internal(err)),
            };
            #[cfg(not(test))]
            let mount_result = bridge.register_route_from_slot(
                ctx,
                &method,
                path.as_str(),
                event_name.as_str(),
                slot.clone(),
                route_options,
            );
            match mount_result {
                Ok(live_route) => {
                    let disposed_early = {
                        let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
                        if guard.by_id.contains_key(&route_id)
                            && guard
                                .http_bridge
                                .as_ref()
                                .is_some_and(|(id, _)| *id == bridge_id)
                        {
                            guard.mounted.insert(route_id, live_route);
                            None
                        } else {
                            Some(live_route)
                        }
                    };
                    if let Some(live_route) = disposed_early {
                        live_route.dispose();
                    }
                }
                Err(err) => {
                    let orphaned_mounted = {
                        let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
                        guard.mount_targets.remove(&route_id);
                        let mounted = guard.mounted.remove(&route_id);
                        if let Some(route) = guard.by_id.remove(&route_id) {
                            if guard.get_route_id(&route.method, &route.path) == Some(route_id) {
                                guard.remove_key(&route.method, &route.path);
                            }
                            if let Some(oid) = route.owner_id {
                                let empty = if let Some(set) = guard.by_owner.get_mut(&oid) {
                                    set.remove(&route_id);
                                    set.is_empty()
                                } else {
                                    false
                                };
                                if empty {
                                    guard.by_owner.remove(&oid);
                                }
                            }
                        }
                        mounted
                    };
                    if let Some(live_route) = orphaned_mounted {
                        live_route.dispose();
                    }
                    return Err(format!("failed to mount live HTTP route: {err}"));
                }
            }
        }

        Ok(route_id)
    }

    /// Removes a route by `route_id` directly as trusted host code in O(1) time.
    /// Returns `true` if it existed.
    pub fn unregister(&self, route_id: u64) -> bool {
        self.unregister_for_caller(&WasmRpcCallerContext::host(), route_id)
            .unwrap_or(false)
    }

    /// Removes a route by `route_id` in O(1) time after verifying caller ownership.
    pub fn unregister_for_caller(
        &self,
        caller: &WasmRpcCallerContext,
        route_id: u64,
    ) -> Result<bool, String> {
        #[cfg(feature = "ntex")]
        let mounted_route: Option<Arc<cordis_server::HttpRoute>>;
        {
            let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
            let Some(route) = guard.by_id.get(&route_id) else {
                return Ok(false);
            };
            if caller.owner_id().is_some() && route.owner_id != caller.owner_id() {
                return Err(format!(
                    "permission denied: route {route_id} is owned by another plugin"
                ));
            }
            let route = guard.by_id.remove(&route_id).expect("route present");
            guard.remove_key(&route.method, &route.path);
            #[cfg(feature = "ntex")]
            {
                guard.mount_targets.remove(&route_id);
                mounted_route = guard.mounted.remove(&route_id);
            }
            if let Some(oid) = route.owner_id {
                let empty = if let Some(set) = guard.by_owner.get_mut(&oid) {
                    set.remove(&route_id);
                    set.is_empty()
                } else {
                    false
                };
                if empty {
                    guard.by_owner.remove(&oid);
                }
            }
        }
        #[cfg(feature = "ntex")]
        if let Some(live_route) = mounted_route {
            live_route.dispose();
        }
        Ok(true)
    }

    /// Removes all routes owned by `owner_id` (e.g. on plugin/fiber teardown) and returns
    /// the number of routes removed.
    pub fn unregister_owner(&self, owner_id: u64) -> usize {
        #[cfg(feature = "ntex")]
        let mut mounted_routes: Vec<Arc<cordis_server::HttpRoute>> = Vec::new();
        let removed = {
            let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
            guard.hooked_owners.remove(&owner_id);
            let Some(route_ids) = guard.by_owner.remove(&owner_id) else {
                return 0;
            };
            let mut removed = 0usize;
            for route_id in route_ids {
                if let Some(route) = guard.by_id.remove(&route_id) {
                    guard.remove_key(&route.method, &route.path);
                    removed += 1;
                }
                #[cfg(feature = "ntex")]
                {
                    guard.mount_targets.remove(&route_id);
                    if let Some(live_route) = guard.mounted.remove(&route_id) {
                        mounted_routes.push(live_route);
                    }
                }
            }
            removed
        };
        #[cfg(feature = "ntex")]
        for live_route in mounted_routes {
            live_route.dispose();
        }
        removed
    }

    /// Returns the number of routes currently owned by `owner_id` in O(1) time.
    pub fn owner_route_count(&self, owner_id: u64) -> usize {
        self.inner
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .by_owner
            .get(&owner_id)
            .map_or(0, HashSet::len)
    }

    /// Looks up a registered route by `(method, path)` in O(1) time without heap allocations
    /// for standard ASCII HTTP methods.
    pub fn lookup(&self, method: &str, path: &str) -> Option<RegisteredWasmRoute> {
        let guard = self.inner.read().unwrap_or_else(|p| p.into_inner());
        let route_id = with_upper_ascii_method(method, |upper| guard.get_route_id(upper, path))?;
        guard.by_id.get(&route_id).cloned()
    }

    /// Returns the number of currently registered routes.
    pub fn len(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .by_id
            .len()
    }

    /// Returns `true` if no routes are currently registered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Dispatches an [`HttpRequestEnvelope`] to the matching route on `handle` over `postcard`.
    /// Returns `404` if no route matches `(request.method, request.path)`.
    pub async fn dispatch(
        &self,
        handle: &WasmPluginHandle,
        request: &HttpRequestEnvelope,
    ) -> Result<HttpResponseEnvelope, WasmHostError> {
        let Some(route) = self.lookup(&request.method, &request.path) else {
            return Ok(HttpResponseEnvelope::new(404, b"route not found".to_vec()));
        };
        let encoded_req = encode_postcard(request)?;
        let encoded_res = handle.call_event(&route.event_name, encoded_req).await?;
        decode_postcard(&encoded_res).map_err(|err| {
            err.with_context(
                WasmErrorContext::new(handle.name(), WasmLifecycleStage::Decode)
                    .with_event(route.event_name),
            )
        })
    }
}

/// Creates a pre-wired `server` [`WasmRpcService`] bridge backed by [`ServerRouteRegistry`].
///
/// Supported methods:
/// - `"register_route"`: [`RegisterRouteRequest`] -> [`RegisterRouteResponse`]
/// - `"unregister_route"`: [`UnregisterRouteRequest`] -> [`UnregisterRouteResponse`]
pub fn server_rpc_service(registry: ServerRouteRegistry) -> WasmRpcService {
    let mut routes: HashMap<&'static str, SyncContextMethodFn> = HashMap::with_capacity(2);

    {
        let registry = registry.clone();
        routes.insert(
            "register_route",
            Arc::new(move |caller, payload| {
                let req: RegisterRouteRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                if req.method.trim().is_empty()
                    || req.path.trim().is_empty()
                    || req.event_name.trim().is_empty()
                {
                    return Err("route method, path, and event_name must be non-empty".to_owned());
                }
                let route_id =
                    registry.register_for_caller(caller, req.method, req.path, req.event_name)?;
                encode_postcard(&RegisterRouteResponse { route_id }).map_err(|err| err.to_string())
            }),
        );
    }

    routes.insert(
        "unregister_route",
        Arc::new(move |caller, payload| {
            let req: UnregisterRouteRequest =
                decode_postcard(&payload).map_err(|err| err.to_string())?;
            let removed = registry.unregister_for_caller(caller, req.route_id)?;
            encode_postcard(&UnregisterRouteResponse { removed }).map_err(|err| err.to_string())
        }),
    );

    build_sync_context_routed_service(SERVICE_SERVER, routes)
}

/// Convenience constructor creating a live `server` [`WasmRpcService`] backed by a
/// [`ServerRouteRegistry`] connected to `bridge`.
#[cfg(feature = "ntex")]
pub fn server_rpc_service_with_bridge(bridge: crate::http::WasmHttpBridge) -> WasmRpcService {
    server_rpc_service(ServerRouteRegistry::with_http_bridge(bridge))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_registry_lookup_handles_ascii_case_long_methods_and_bucket_cleanup() {
        let registry = ServerRouteRegistry::new();
        let get_id = registry.register("get", "/api/items", "ev.items");
        let long_method = format!("x-custom-{}", "m".repeat(48));
        let long_id = registry.register(long_method.as_str(), "/api/custom", "ev.custom");

        // Standard ASCII methods match case-insensitively.
        assert_eq!(
            registry.lookup("GET", "/api/items").map(|r| r.route_id),
            Some(get_id)
        );
        assert_eq!(
            registry.lookup("get", "/api/items").map(|r| r.route_id),
            Some(get_id)
        );
        assert_eq!(
            registry.lookup("GeT", "/api/items").map(|r| r.route_id),
            Some(get_id)
        );
        assert!(registry.lookup("POST", "/api/items").is_none());
        assert!(registry.lookup("GET", "/api/other").is_none());

        // Long custom methods (> STACK_METHOD_LEN) fall back cleanly.
        assert_eq!(
            registry
                .lookup(&long_method, "/api/custom")
                .map(|r| r.route_id),
            Some(long_id)
        );
        assert_eq!(
            registry
                .lookup(&long_method.to_ascii_uppercase(), "/api/custom")
                .map(|r| r.route_id),
            Some(long_id)
        );

        // Non-ASCII method bytes do not panic.
        assert!(registry.lookup("café", "/api/items").is_none());

        // Unregistering cleans up empty method buckets.
        assert!(registry.unregister(get_id));
        assert!(registry.lookup("GET", "/api/items").is_none());
        assert!(registry.unregister(long_id));
        assert!(registry.is_empty());
        assert!(
            registry
                .inner
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .by_key
                .is_empty()
        );
    }
}

#[cfg(all(test, feature = "ntex"))]
mod ntex_rollback_tests {
    use super::*;
    use crate::http::WasmHttpBridge;
    use crate::limits::WasmResourceLimits;
    use crate::loader::WasmPluginHandleSlot;
    use cordis_core::Context;
    use cordis_server::{Server, ServerConfig};
    use std::sync::atomic::AtomicUsize;

    fn plugin_caller(owner_id: u64, ctx: &Context) -> WasmRpcCallerContext {
        WasmRpcCallerContext::for_plugin(
            owner_id,
            Arc::new(HashSet::new()),
            &WasmResourceLimits::default(),
        )
        .with_context(ctx.clone())
        .with_plugin_handle(WasmPluginHandleSlot::new())
    }

    #[test]
    fn failing_superseded_attach_preserves_newer_bridge_routes() {
        let registry = ServerRouteRegistry::new();
        let plugin_ctx = Context::new();
        let caller = plugin_caller(1, &plugin_ctx);
        registry
            .register_for_caller(&caller, "GET", "/api/a", "ev.a")
            .expect("register /api/a");
        registry
            .register_for_caller(&caller, "GET", "/api/b", "ev.b")
            .expect("register /api/b");

        let server_ctx1 = Context::new();
        let server1 =
            Server::new_in_memory(&server_ctx1, ServerConfig::default()).expect("server1");
        let bridge1 = WasmHttpBridge::new(server1.clone());

        let server_ctx2 = Context::new();
        let server2 =
            Server::new_in_memory(&server_ctx2, ServerConfig::default()).expect("server2");
        let bridge2 = WasmHttpBridge::new(server2.clone());

        // Step 0: bridge1 mounts its first route; Step 1: bridge2 supersedes bridge1 and
        // mounts both routes, then bridge1's second mount fails.
        let step = Arc::new(AtomicUsize::new(0));
        let hook_registry = registry.clone();
        let hook_bridge2 = bridge2.clone();
        registry.set_before_mount_hook(Some(Arc::new(move || {
            match step.fetch_add(1, Ordering::AcqRel) {
                0 => Ok(()),
                1 => {
                    hook_registry
                        .attach_http_bridge(hook_bridge2.clone())
                        .expect("newer bridge2 attach must succeed");
                    Err("injected stale bridge mount failure".to_owned())
                }
                _ => Ok(()),
            }
        })));

        let err = registry
            .attach_http_bridge(bridge1)
            .expect_err("superseded bridge1 attach should fail");
        assert!(err.contains("injected stale bridge mount failure"));
        registry.set_before_mount_hook(None);

        // Newer bridge2 and both of its mounted routes must remain intact.
        assert!(registry.has_http_bridge());
        assert_eq!(registry.mounted_len(), 2);
        assert_eq!(server2.http_routes().len(), 2);
        assert!(server1.http_routes().is_empty());

        // Normal non-superseded single-bridge rollback still drains mounted routes and
        // clears http_bridge.
        let server_ctx3 = Context::new();
        let server3 =
            Server::new_in_memory(&server_ctx3, ServerConfig::default()).expect("server3");
        let bridge3 = WasmHttpBridge::new(server3.clone());
        let single_step = Arc::new(AtomicUsize::new(0));
        registry.set_before_mount_hook(Some(Arc::new(move || {
            if single_step.fetch_add(1, Ordering::AcqRel) == 0 {
                Ok(())
            } else {
                Err("injected single bridge failure".to_owned())
            }
        })));

        assert!(registry.attach_http_bridge(bridge3).is_err());
        registry.set_before_mount_hook(None);
        assert!(!registry.has_http_bridge());
        assert_eq!(registry.mounted_len(), 0);
        assert!(server3.http_routes().is_empty());
        assert!(server2.http_routes().is_empty());
    }

    #[test]
    fn failing_register_for_caller_disposes_concurrently_mounted_route() {
        let server_ctx1 = Context::new();
        let server1 =
            Server::new_in_memory(&server_ctx1, ServerConfig::default()).expect("server1");
        let bridge1 = WasmHttpBridge::new(server1.clone());

        let server_ctx2 = Context::new();
        let server2 =
            Server::new_in_memory(&server_ctx2, ServerConfig::default()).expect("server2");
        let bridge2 = WasmHttpBridge::new(server2.clone());

        let registry = ServerRouteRegistry::with_http_bridge(bridge1);
        let plugin_ctx = Context::new();
        let caller = plugin_caller(7, &plugin_ctx);

        // While register_for_caller is about to mount on bridge1, a concurrent
        // attach_http_bridge(bridge2) mounts the newly inserted route onto server2.
        let triggered = Arc::new(AtomicUsize::new(0));
        let hook_registry = registry.clone();
        let hook_bridge2 = bridge2.clone();
        let hook_server2 = server2.clone();
        registry.set_before_mount_hook(Some(Arc::new(move || {
            if triggered.swap(1, Ordering::AcqRel) == 0 {
                hook_registry
                    .attach_http_bridge(hook_bridge2.clone())
                    .expect("concurrent bridge2 attach must succeed");
                assert_eq!(hook_registry.mounted_len(), 1);
                assert_eq!(hook_server2.http_routes().len(), 1);
                Err("injected register mount failure".to_owned())
            } else {
                Ok(())
            }
        })));

        let err = registry
            .register_for_caller(&caller, "GET", "/api/race", "ev.race")
            .expect_err("register_for_caller should fail on mount error");
        assert!(err.contains("injected register mount failure"));
        registry.set_before_mount_hook(None);

        // Failed registration must remove and dispose the concurrently mounted route.
        assert!(registry.is_empty());
        assert_eq!(registry.mounted_len(), 0);
        assert!(server2.http_routes().is_empty());
        assert!(server1.http_routes().is_empty());
        assert!(registry.has_http_bridge());
    }
}
