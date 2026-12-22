//! Pre-wired binary `postcard` [`crate::host::WasmRpcService`] bridges for core Cordis host services.

mod http;
mod kv;
#[cfg(feature = "ssr-bridge")]
mod ssr;

#[doc(hidden)]
pub use http::DnsCache;
#[cfg(feature = "http-bridge")]
#[doc(hidden)]
pub use http::response_initial_capacity;
pub use http::{
    DEFAULT_DNS_CACHE_MAX_ENTRIES, DEFAULT_DNS_CACHE_TTL, DEFAULT_MAX_HTTP_REDIRECTS,
    HttpRpcExecutor, WasmHttpPolicy, http_rpc_service,
};
#[cfg(feature = "http-bridge")]
pub use http::{http_client_rpc_service, http_client_rpc_service_with_policy};

pub use kv::{
    DEFAULT_MAX_KV_SNAPSHOT_BYTES, DEFAULT_MAX_KV_STORES, KV_SNAPSHOT_ENVELOPE_VERSION,
    KV_SNAPSHOT_SIGNATURE_CONTEXT, KvSnapshotEnvelope, KvSnapshotPolicy, KvSnapshotVerifier,
    KvStore, KvStoreLimits, kv_rpc_service,
};
#[doc(hidden)]
pub use kv::{KvBucket, KvEntry, decode_bounded_snapshot};

#[cfg(feature = "ssr-bridge")]
pub use ssr::{
    DEFAULT_MAX_GLOBAL_HEAD_ELEMENTS, DEFAULT_MAX_GLOBAL_SLOT_PROVIDERS,
    DEFAULT_MAX_HEAD_BYTES_PER_HOOK, DEFAULT_MAX_HEAD_ELEMENTS_PER_HOOK, DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_MAX_SLOT_PROVIDERS_PER_PLUGIN, DEFAULT_MAX_TOTAL_HEAD_BYTES, RegisteredHeadHook,
    RegisteredSlotProvider, SsrBridge, SsrFragmentRenderer, SsrTemplateRenderer,
    sanitize_guest_output, ssr_rpc_service,
};
#[cfg(feature = "template-bridge")]
pub use ssr::{
    DEFAULT_MAX_TEMPLATE_CONFIG_BYTES, DEFAULT_MAX_TEMPLATE_CONFIG_NODES,
    MAX_TEMPLATE_CONFIG_DEPTH, config_entries_to_template_map,
    config_entries_to_template_map_bounded,
};
#[cfg(feature = "ssr-bridge")]
#[doc(hidden)]
pub use ssr::{SlotSnapshotEntry, SlotSnapshotSource};

use crate::abi::{
    CancelTimerRequest, CancelTimerResponse, ConflictPolicy, EnvGetRequest, EnvGetResponse,
    EnvListResponse, GetNamedTimerResponse, HttpRequestEnvelope, HttpResponseEnvelope,
    ListNamedTimersResponse, LogRpcLevel, LogRpcRequest, NamedTimerInfo, NamedTimerKind,
    NamedTimerRequest, PauseNamedTimerResponse, RegisterRouteRequest, RegisterRouteResponse,
    ResumeNamedTimerResponse, SERVICE_ENV, SERVICE_LOGGER, SERVICE_SERVER, SERVICE_TIMER,
    SERVICE_VARIABLES, ScheduleCronRequest, ScheduleNamedTimerRequest, ScheduleTimerRequest,
    ScheduleTimerResponse, UnregisterRouteRequest, UnregisterRouteResponse, VariableGetRequest,
    VariableGetResponse, VariableListKeysResponse, WasmEventEnvelope, decode_postcard,
    encode_postcard,
};
use crate::error::WasmHostError;
use crate::host::{
    WasmEvent, WasmRpcCallerContext, WasmRpcOutput, WasmRpcService,
    format_capability_denial_with_source,
};
use crate::limits::{DEFAULT_MAX_GLOBAL_ACTIVE_TIMERS, DEFAULT_MAX_GLOBAL_ROUTES};
use crate::loader::WasmPluginHandle;
use cordis_core::{AbortSubscription, Context, EffectOutput, Scoped};
use cordis_logger::{LogValue, LoggerLevel, LoggerService, LoggerType};
use cordis_timer::{
    CronSchedule, NamedTimerInfo as HostNamedTimerInfo, NamedTimerKind as HostNamedTimerKind,
    TimerHandle, TimerService,
};
use futures_util::future::BoxFuture;
use serde::{Serialize, de::DeserializeOwned};
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

// ---------------------------------------------------------------------------
// Shared RPC Routing Helpers
// ---------------------------------------------------------------------------

pub(crate) type MethodFn =
    Arc<dyn Fn(Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, String>> + Send + Sync + 'static>;

#[cfg(any(feature = "http-bridge", feature = "ssr-bridge"))]
pub(crate) type ContextMethodFn = Arc<
    dyn Fn(Arc<WasmRpcCallerContext>, Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, String>>
        + Send
        + Sync
        + 'static,
>;

pub(crate) type SyncContextMethodFn =
    Arc<dyn Fn(&WasmRpcCallerContext, Vec<u8>) -> Result<Vec<u8>, String> + Send + Sync + 'static>;

#[cfg(feature = "ssr-bridge")]
pub(crate) enum MixedContextRoute {
    Sync(SyncContextMethodFn),
    Async(ContextMethodFn),
}

fn unknown_method_error(service_name: &'static str, method: &str) -> String {
    format!("unknown method \"{method}\" on service \"{service_name}\"")
}

pub(crate) fn sync_route<Req, Resp, F>(handler: F) -> SyncContextMethodFn
where
    Req: DeserializeOwned,
    Resp: Serialize,
    F: Fn(&WasmRpcCallerContext, Req) -> Result<Resp, String> + Send + Sync + 'static,
{
    Arc::new(move |caller, payload| {
        let req: Req = decode_postcard(&payload).map_err(|e| e.to_string())?;
        let resp = handler(caller, req)?;
        encode_postcard(&resp).map_err(|e| e.to_string())
    })
}

pub(crate) fn async_route<Req, Resp, F, Fut>(handler: F) -> MethodFn
where
    Req: DeserializeOwned + Send + 'static,
    Resp: Serialize + Send + 'static,
    F: Fn(Req) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<Resp, String>> + Send + 'static,
{
    let handler = Arc::new(handler);
    Arc::new(move |payload| {
        let handler = Arc::clone(&handler);
        Box::pin(async move {
            let req: Req = decode_postcard(&payload).map_err(|e| e.to_string())?;
            let resp = handler(req).await?;
            encode_postcard(&resp).map_err(|e| e.to_string())
        })
    })
}

#[cfg(any(feature = "http-bridge", feature = "ssr-bridge"))]
pub(crate) fn async_ctx_route<Req, Resp, F, Fut>(handler: F) -> ContextMethodFn
where
    Req: DeserializeOwned + Send + 'static,
    Resp: Serialize + Send + 'static,
    F: Fn(Arc<WasmRpcCallerContext>, Req) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<Resp, String>> + Send + 'static,
{
    let handler = Arc::new(handler);
    Arc::new(move |caller, payload| {
        let handler = Arc::clone(&handler);
        Box::pin(async move {
            let req: Req = decode_postcard(&payload).map_err(|e| e.to_string())?;
            let resp = handler(caller, req).await?;
            encode_postcard(&resp).map_err(|e| e.to_string())
        })
    })
}

pub(crate) fn build_routed_service(
    service_name: &'static str,
    routes: HashMap<&'static str, MethodFn>,
) -> WasmRpcService {
    let routes = Arc::new(routes);
    WasmRpcService::new_dispatch(service_name, move |_caller, method, payload| {
        match routes.get(method) {
            Some(func) => WasmRpcOutput::Future(func(payload)),
            None => WasmRpcOutput::Ready(Err(unknown_method_error(service_name, method))),
        }
    })
}

#[cfg(feature = "http-bridge")]
pub(crate) fn build_context_routed_service(
    service_name: &'static str,
    routes: HashMap<&'static str, ContextMethodFn>,
) -> WasmRpcService {
    let routes = Arc::new(routes);
    WasmRpcService::new_dispatch(service_name, move |caller, method, payload| {
        match routes.get(method) {
            Some(func) => WasmRpcOutput::Future(func(caller.to_arc(), payload)),
            None => WasmRpcOutput::Ready(Err(unknown_method_error(service_name, method))),
        }
    })
}

pub(crate) fn build_sync_context_routed_service(
    service_name: &'static str,
    routes: HashMap<&'static str, SyncContextMethodFn>,
) -> WasmRpcService {
    let routes = Arc::new(routes);
    WasmRpcService::new_sync_with_context(service_name, move |caller, method, payload| match routes
        .get(method)
    {
        Some(func) => func(caller, payload),
        None => Err(unknown_method_error(service_name, method)),
    })
}

#[cfg(feature = "ssr-bridge")]
pub(crate) fn build_mixed_context_routed_service(
    service_name: &'static str,
    routes: HashMap<&'static str, MixedContextRoute>,
) -> WasmRpcService {
    let routes = Arc::new(routes);
    WasmRpcService::new_dispatch(service_name, move |caller, method, payload| {
        match routes.get(method) {
            Some(MixedContextRoute::Sync(func)) => {
                WasmRpcOutput::Ready(func(caller.as_ref(), payload))
            }
            Some(MixedContextRoute::Async(func)) => {
                WasmRpcOutput::Future(func(caller.to_arc(), payload))
            }
            None => WasmRpcOutput::Ready(Err(unknown_method_error(service_name, method))),
        }
    })
}

// ---------------------------------------------------------------------------
// Env Bridge
// ---------------------------------------------------------------------------

/// Creates a read-only `env` [`WasmRpcService`] bridge guarded by an explicit O(1) key allowlist
/// intersected with each calling plugin's manifest `allowed_env` grant.
pub fn env_rpc_service<I, S, F>(allowlist: I, lookup: F) -> WasmRpcService
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
    F: Fn(&str) -> Option<String> + Send + Sync + 'static,
{
    let allowed: Arc<HashSet<String>> = Arc::new(allowlist.into_iter().map(Into::into).collect());
    let lookup = Arc::new(lookup);

    let get_env = {
        let (allowed, lookup) = (Arc::clone(&allowed), Arc::clone(&lookup));
        Arc::new(
            move |caller: &WasmRpcCallerContext, key: &str| -> Result<Option<String>, String> {
                caller.check_env_key(key)?;
                if !allowed.contains(key) {
                    return Err(format_capability_denial_with_source(
                        caller.plugin_name(),
                        "env key",
                        key,
                        "allowed_env",
                        caller.capability_source(),
                    ));
                }
                Ok(lookup(key))
            },
        )
    };
    let list_env = {
        let allowed = Arc::clone(&allowed);
        Arc::new(
            move |caller: &WasmRpcCallerContext| -> Result<Vec<String>, String> {
                let mut keys: Vec<String> = allowed
                    .iter()
                    .filter(|k| caller.is_env_key_allowed(k))
                    .cloned()
                    .collect();
                keys.sort();
                Ok(keys)
            },
        )
    };

    let (g1, l1) = (Arc::clone(&get_env), Arc::clone(&list_env));
    let routes = HashMap::from([
        (
            "get",
            sync_route(move |c, req: EnvGetRequest| {
                Ok(EnvGetResponse {
                    value: g1(c, &req.key)?,
                })
            }),
        ),
        (
            "list",
            sync_route(move |c, (): ()| Ok(EnvListResponse { keys: l1(c)? })),
        ),
    ]);
    build_sync_context_routed_service(SERVICE_ENV, routes).with_typed_env(
        move |caller, key| get_env(caller, key),
        move |caller| list_env(caller),
    )
}

/// Creates a read-only `env` [`WasmRpcService`] bridge backed by an explicit in-memory map.
pub fn env_rpc_service_from_map<I, S>(
    allowlist: I,
    values: HashMap<String, String>,
) -> WasmRpcService
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    env_rpc_service(allowlist, move |key| values.get(key).cloned())
}

/// Creates a read-only `env` [`WasmRpcService`] bridge backed by `std::env::var`.
pub fn env_rpc_service_process<I, S>(allowlist: I) -> WasmRpcService
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    env_rpc_service(allowlist, |key| std::env::var(key).ok())
}

// ---------------------------------------------------------------------------
// Logger Bridge
// ---------------------------------------------------------------------------

fn attribute_log_entry(caller: &WasmRpcCallerContext, mut entry: LogRpcRequest) -> LogRpcRequest {
    if !caller.is_host()
        && let Some(plugin_name) = caller.plugin_name()
    {
        let guest_target = std::mem::replace(&mut entry.target, plugin_name.to_owned());
        entry
            .fields
            .retain(|(k, _)| k != "plugin" && k != "guest_target");
        if !guest_target.is_empty() {
            entry.fields.push(("guest_target".to_owned(), guest_target));
        }
        entry
            .fields
            .push(("plugin".to_owned(), plugin_name.to_owned()));
    }
    entry
}

/// Creates a pre-wired `logger` [`WasmRpcService`] bridge backed by a custom sink callback.
pub fn logger_rpc_service_with_sink<F>(sink: F) -> WasmRpcService
where
    F: Fn(LogRpcRequest) + Send + Sync + 'static,
{
    let log_entry = Arc::new(move |caller: &WasmRpcCallerContext, entry: LogRpcRequest| {
        sink(attribute_log_entry(caller, entry));
    });
    let l1 = Arc::clone(&log_entry);
    let routes = HashMap::from([(
        "log",
        sync_route(move |c, entry: LogRpcRequest| {
            l1(c, entry);
            Ok(())
        }),
    )]);
    build_sync_context_routed_service(SERVICE_LOGGER, routes)
        .with_typed_logger(move |caller, entry| log_entry(caller, entry))
}

/// Creates a pre-wired `logger` [`WasmRpcService`] bridge forwarding into [`LoggerService`].
pub fn logger_rpc_service(logger: Arc<LoggerService>) -> WasmRpcService {
    logger_rpc_service_with_sink(move |entry| {
        let (kind, level) = match entry.level {
            LogRpcLevel::Error => (LoggerType::Error, LoggerLevel::Error.as_u8()),
            LogRpcLevel::Warn => (LoggerType::Warn, LoggerLevel::Warn.as_u8()),
            LogRpcLevel::Info => (LoggerType::Info, LoggerLevel::Info.as_u8()),
            LogRpcLevel::Debug => (LoggerType::Debug, LoggerLevel::Debug.as_u8()),
        };
        let bindings: BTreeMap<String, LogValue> = entry
            .fields
            .into_iter()
            .map(|(k, v)| (k, LogValue::String(v)))
            .collect();
        logger.log_with_bindings(
            kind,
            level,
            vec![LogValue::String(entry.message)],
            &entry.target,
            None,
            None,
            &bindings,
        );
    })
}

// ---------------------------------------------------------------------------
// Variables Bridge
// ---------------------------------------------------------------------------

/// Optional dynamic variable provider callback invoked by [`VariablesStore`].
pub type VariablesProvider =
    Arc<dyn Fn(Option<&str>, &str) -> Option<String> + Send + Sync + 'static>;

#[derive(Default)]
struct VariablesStoreInner {
    global: HashMap<String, String>,
    global_sorted_keys: BTreeSet<String>,
    per_plugin: HashMap<String, HashMap<String, String>>,
    provider: Option<VariablesProvider>,
}

/// Thread-safe, O(1) runtime configuration and secrets variable store.
#[derive(Clone, Default)]
pub struct VariablesStore {
    inner: Arc<RwLock<VariablesStoreInner>>,
}

impl VariablesStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&self, key: impl Into<String>, value: impl Into<String>) {
        let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
        let inner = &mut *guard;
        match inner.global.entry(key.into()) {
            Entry::Occupied(mut o) => *o.get_mut() = value.into(),
            Entry::Vacant(v) => {
                inner.global_sorted_keys.insert(v.key().clone());
                v.insert(value.into());
            }
        }
    }

    pub fn with_var(self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.set(key, value);
        self
    }

    pub fn set_for_plugin(
        &self,
        plugin_name: impl Into<String>,
        key: impl Into<String>,
        value: impl Into<String>,
    ) {
        self.inner
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .per_plugin
            .entry(plugin_name.into())
            .or_default()
            .insert(key.into(), value.into());
    }

    pub fn with_plugin_var(
        self,
        plugin_name: impl Into<String>,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.set_for_plugin(plugin_name, key, value);
        self
    }

    pub fn with_provider<F>(self, provider: F) -> Self
    where
        F: Fn(Option<&str>, &str) -> Option<String> + Send + Sync + 'static,
    {
        self.inner
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .provider = Some(Arc::new(provider));
        self
    }

    pub fn get(&self, plugin_name: Option<&str>, key: &str) -> Option<String> {
        let provider = {
            let guard = self.inner.read().unwrap_or_else(|p| p.into_inner());
            if let Some(plugin) = plugin_name
                && let Some(val) = guard.per_plugin.get(plugin).and_then(|m| m.get(key))
            {
                return Some(val.clone());
            }
            if let Some(val) = guard.global.get(key) {
                return Some(val.clone());
            }
            guard.provider.clone()
        };
        provider.and_then(|cb| cb(plugin_name, key))
    }

    pub fn keys_for_plugin(&self, plugin_name: Option<&str>) -> Vec<String> {
        let guard = self.inner.read().unwrap_or_else(|p| p.into_inner());
        let scoped = plugin_name.and_then(|p| guard.per_plugin.get(p));
        let Some(scoped) = scoped.filter(|m| !m.is_empty()) else {
            return guard.global_sorted_keys.iter().cloned().collect();
        };
        let mut keys = Vec::with_capacity(guard.global_sorted_keys.len() + scoped.len());
        keys.extend(guard.global_sorted_keys.iter().cloned());
        let mut added = false;
        for key in scoped.keys() {
            if !guard.global.contains_key(key) {
                keys.push(key.clone());
                added = true;
            }
        }
        if added {
            keys.sort();
        }
        keys
    }

    pub fn keys_for_plugin_allowed(
        &self,
        plugin_name: Option<&str>,
        allowed: &HashSet<String>,
    ) -> Vec<String> {
        if allowed.is_empty() {
            return Vec::new();
        }
        let guard = self.inner.read().unwrap_or_else(|p| p.into_inner());
        let scoped = plugin_name.and_then(|p| guard.per_plugin.get(p));
        let store_len = guard
            .global
            .len()
            .saturating_add(scoped.map_or(0, HashMap::len));

        let mut matched = Vec::new();
        if allowed.len() <= store_len {
            for key in allowed {
                if scoped.is_some_and(|m| m.contains_key(key)) || guard.global.contains_key(key) {
                    matched.push(key.clone());
                }
            }
            matched.sort();
        } else {
            for key in &guard.global_sorted_keys {
                if allowed.contains(key) {
                    matched.push(key.clone());
                }
            }
            let mut added = false;
            if let Some(scoped) = scoped {
                for key in scoped.keys() {
                    if !guard.global.contains_key(key) && allowed.contains(key) {
                        matched.push(key.clone());
                        added = true;
                    }
                }
            }
            if added {
                matched.sort();
            }
        }
        matched
    }
}

/// Creates a capability-scoped `variables` [`WasmRpcService`] bridge backed by [`VariablesStore`].
pub fn variables_rpc_service(store: VariablesStore) -> WasmRpcService {
    let (s1, s2) = (store.clone(), store.clone());
    let routes = HashMap::from([
        (
            "get",
            sync_route(move |caller, req: VariableGetRequest| {
                caller.check_variable(&req.key)?;
                Ok(VariableGetResponse {
                    value: s1.get(caller.plugin_name(), &req.key),
                })
            }),
        ),
        (
            "list_keys",
            sync_route(move |caller, (): ()| {
                let keys = match caller.allowed_variables() {
                    Some(allowed) => s2.keys_for_plugin_allowed(caller.plugin_name(), allowed),
                    None => s2.keys_for_plugin(caller.plugin_name()),
                };
                Ok(VariableListKeysResponse { keys })
            }),
        ),
    ]);
    build_sync_context_routed_service(SERVICE_VARIABLES, routes).with_typed_variables(store)
}

// ---------------------------------------------------------------------------
// Package Manager Bridge
// ---------------------------------------------------------------------------

#[cfg(feature = "package-manager-bridge")]
mod pm_bridge {
    use super::{async_route, build_routed_service};
    use crate::abi::{
        AgentInfoResponse, GetPackageRequest, GetPackageResponse, ListPackagesResponse,
        PackageInfo, ResolvePackageRequest, ResolvePackageResponse, SERVICE_PACKAGE_MANAGER,
    };
    use crate::host::WasmRpcService;
    use std::collections::HashMap;
    use std::path::{Component, Path, PathBuf};
    use std::sync::Arc;

    fn validate_normal_relative_path(raw: &str, label: &str) -> Result<(), String> {
        if raw.trim().is_empty() {
            return Err(format!("{label} must be non-empty"));
        }
        if raw.bytes().any(|b| b == 0) {
            return Err(format!("{label} must not contain NUL bytes"));
        }
        if raw.starts_with('/') || raw.starts_with('\\') {
            return Err(format!("{label} must be a relative path"));
        }
        let mut has_normal = false;
        for c in Path::new(raw).components() {
            match c {
                Component::Normal(_) => has_normal = true,
                Component::ParentDir => {
                    return Err(format!("{label} must not contain parent traversal"));
                }
                Component::RootDir | Component::Prefix(_) => {
                    return Err(format!("{label} must be a relative path"));
                }
                Component::CurDir => {
                    return Err(format!("{label} must contain only normal path components"));
                }
            }
        }
        if !has_normal {
            return Err(format!("{label} must be non-empty"));
        }
        Ok(())
    }

    fn normalize_virtual_rel_path(path: &Path) -> String {
        path.components()
            .filter_map(|c| match c {
                Component::Normal(seg) => Some(seg.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("/")
    }

    fn confine_package_path(
        raw: &str,
        raw_root: &Path,
        canonical_root: &Path,
        pkg_name: &str,
    ) -> String {
        let p = Path::new(raw);
        for root in [canonical_root, raw_root] {
            if let Ok(rel) = p.strip_prefix(root) {
                let norm = normalize_virtual_rel_path(rel);
                if !norm.is_empty() {
                    return norm;
                }
            }
        }
        if !p.is_absolute() && validate_normal_relative_path(raw, "path").is_ok() {
            let norm = normalize_virtual_rel_path(p);
            if !norm.is_empty() {
                return norm;
            }
        }
        format!("packages/{pkg_name}")
    }

    fn package_state_to_info(
        pkg: &cordis_package_manager::state::PackageState,
        raw_root: &Path,
        canonical_root: &Path,
    ) -> PackageInfo {
        PackageInfo {
            name: pkg.name.clone(),
            version: pkg.version.clone(),
            resolution: pkg.resolution.clone(),
            local: pkg.local,
            realpath: confine_package_path(&pkg.realpath, raw_root, canonical_root, &pkg.name),
        }
    }

    async fn canonical_pm_root(pm: &cordis_package_manager::PackageManager) -> PathBuf {
        let root = pm.root();
        tokio::fs::canonicalize(root)
            .await
            .unwrap_or_else(|_| root.to_path_buf())
    }

    async fn pm_get(
        pm: Arc<cordis_package_manager::PackageManager>,
        name: String,
    ) -> Result<Option<PackageInfo>, String> {
        let index = pm.package_index().await.map_err(|e| e.to_string())?;
        let canonical_root = canonical_pm_root(&pm).await;
        Ok(index
            .get_by_name(&name)
            .map(|pkg| package_state_to_info(pkg, pm.root(), &canonical_root)))
    }

    async fn pm_list(
        pm: Arc<cordis_package_manager::PackageManager>,
    ) -> Result<Vec<PackageInfo>, String> {
        let index = pm.package_index().await.map_err(|e| e.to_string())?;
        let canonical_root = canonical_pm_root(&pm).await;
        Ok(index
            .packages()
            .iter()
            .map(|pkg| package_state_to_info(pkg, pm.root(), &canonical_root))
            .collect())
    }

    async fn pm_resolve(
        pm: Arc<cordis_package_manager::PackageManager>,
        specifier: String,
        from_dir: Option<String>,
    ) -> Result<Option<String>, String> {
        validate_normal_relative_path(&specifier, "package specifier")?;
        let canonical_root = canonical_pm_root(&pm).await;
        let index = pm.package_index().await.map_err(|e| e.to_string())?;
        if let Some(pkg) = index.get_by_name(&specifier) {
            return Ok(Some(confine_package_path(
                &pkg.realpath,
                pm.root(),
                &canonical_root,
                &pkg.name,
            )));
        }

        let root = pm.root();
        let base = match from_dir {
            Some(ref rel) if !rel.is_empty() => {
                validate_normal_relative_path(rel, "from_dir")?;
                root.join(rel)
            }
            _ => root.to_path_buf(),
        };
        let candidate = base.join(&specifier);
        let resolved_path = if tokio::fs::try_exists(&candidate).await.unwrap_or(false) {
            match tokio::fs::canonicalize(&candidate).await {
                Ok(canonical) if canonical.starts_with(&canonical_root) => canonical
                    .strip_prefix(&canonical_root)
                    .ok()
                    .map(normalize_virtual_rel_path)
                    .filter(|rel| !rel.is_empty()),
                _ => None,
            }
        } else {
            None
        };
        Ok(resolved_path)
    }

    async fn pm_agent(
        pm: Arc<cordis_package_manager::PackageManager>,
    ) -> Result<AgentInfoResponse, String> {
        let info = pm.agent().await.map_err(|e| e.to_string())?;
        Ok(AgentInfoResponse {
            name: info.name.as_str().to_owned(),
            version: (!info.version.is_empty()).then_some(info.version),
        })
    }

    /// Creates a read-only `package_manager` [`WasmRpcService`] bridge.
    pub fn package_manager_rpc_service(
        pm: Arc<cordis_package_manager::PackageManager>,
    ) -> WasmRpcService {
        let (p1, p2, p3, p4) = (
            Arc::clone(&pm),
            Arc::clone(&pm),
            Arc::clone(&pm),
            Arc::clone(&pm),
        );
        let routes = HashMap::from([
            (
                "get",
                async_route(move |req: GetPackageRequest| {
                    let pm = Arc::clone(&p1);
                    async move {
                        Ok(GetPackageResponse {
                            package: pm_get(pm, req.name).await?,
                        })
                    }
                }),
            ),
            (
                "list",
                async_route(move |(): ()| {
                    let pm = Arc::clone(&p2);
                    async move {
                        Ok(ListPackagesResponse {
                            packages: pm_list(pm).await?,
                        })
                    }
                }),
            ),
            (
                "resolve",
                async_route(move |req: ResolvePackageRequest| {
                    let pm = Arc::clone(&p3);
                    async move {
                        Ok(ResolvePackageResponse {
                            resolved_path: pm_resolve(pm, req.specifier, req.from_dir).await?,
                        })
                    }
                }),
            ),
            (
                "agent",
                async_route(move |(): ()| {
                    let pm = Arc::clone(&p4);
                    async move { pm_agent(pm).await }
                }),
            ),
        ]);

        let (h1, h2, h3, h4) = (Arc::clone(&pm), Arc::clone(&pm), Arc::clone(&pm), pm);
        build_routed_service(SERVICE_PACKAGE_MANAGER, routes).with_typed_package_manager(
            move |name| Box::pin(pm_get(Arc::clone(&h1), name)),
            move || Box::pin(pm_list(Arc::clone(&h2))),
            move |spec, from| Box::pin(pm_resolve(Arc::clone(&h3), spec, from)),
            move || Box::pin(pm_agent(Arc::clone(&h4))),
        )
    }
}

#[cfg(feature = "package-manager-bridge")]
pub use pm_bridge::package_manager_rpc_service;

// ---------------------------------------------------------------------------
// Server Route Registry & Bridge
// ---------------------------------------------------------------------------

/// A route registered by a WASM plugin through the `server` RPC bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredWasmRoute {
    pub route_id: u64,
    pub owner_id: Option<u64>,
    pub method: String,
    pub path: String,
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
        f(std::str::from_utf8(&buf[..bytes.len()]).expect("ASCII uppercasing preserves UTF-8"))
    } else {
        f(&method.to_ascii_uppercase())
    }
}

#[cfg(feature = "ntex")]
struct DeferredMountTarget {
    ctx: Context,
    slot: crate::loader::WasmPluginHandleSlot,
}

#[cfg(feature = "ntex")]
#[doc(hidden)]
pub type BeforeMountHook = Arc<dyn Fn() -> Result<(), String> + Send + Sync>;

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
    #[cfg(feature = "ntex")]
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
        if let Some(paths) = self.by_key.get_mut(upper_method) {
            paths.remove(path);
            if paths.is_empty() {
                self.by_key.remove(upper_method);
            }
        }
    }

    fn detach_owner_route(&mut self, owner_id: u64, route_id: u64) {
        if let Some(set) = self.by_owner.get_mut(&owner_id) {
            set.remove(&route_id);
            if set.is_empty() {
                self.by_owner.remove(&owner_id);
            }
        }
    }

    fn remove_existing_route(
        &mut self,
        route_id: u64,
        remove_key_if_matching: bool,
    ) -> Option<RegisteredWasmRoute> {
        #[cfg(feature = "ntex")]
        self.mount_targets.remove(&route_id);
        let route = self.by_id.remove(&route_id)?;
        if remove_key_if_matching && self.get_route_id(&route.method, &route.path) == Some(route_id)
        {
            self.remove_key(&route.method, &route.path);
        }
        if let Some(oid) = route.owner_id {
            self.detach_owner_route(oid, route_id);
        }
        Some(route)
    }
}

/// O(1) thread-safe HTTP route registry shared between [`server_rpc_service`] and host dispatchers.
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
    pub fn new() -> Self {
        Self {
            next_id: Arc::new(AtomicU64::new(1)),
            max_routes_per_plugin: None,
            max_global_routes: DEFAULT_MAX_GLOBAL_ROUTES,
            inner: Arc::new(RwLock::new(RouteRegistryInner::default())),
        }
    }

    pub fn with_limits(max_routes_per_plugin: usize, max_global_routes: usize) -> Self {
        Self {
            next_id: Arc::new(AtomicU64::new(1)),
            max_routes_per_plugin: Some(max_routes_per_plugin),
            max_global_routes,
            inner: Arc::new(RwLock::new(RouteRegistryInner::default())),
        }
    }

    #[cfg(feature = "ntex")]
    pub fn with_http_bridge(bridge: crate::http::WasmHttpBridge) -> Self {
        let registry = Self::new();
        let _ = registry.attach_http_bridge(bridge);
        registry
    }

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

    #[cfg(feature = "ntex")]
    pub fn with_default_route_options(self, options: cordis_server::RouteOptions) -> Self {
        self.inner
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .default_route_options = options;
        self
    }

    #[cfg(feature = "ntex")]
    fn record_mounted_route(
        &self,
        bridge_id: u64,
        route_id: u64,
        live_route: Arc<cordis_server::HttpRoute>,
    ) {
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
        if let Some(r) = disposed_early {
            r.dispose();
        }
    }

    #[cfg(feature = "ntex")]
    pub fn attach_http_bridge(&self, bridge: crate::http::WasmHttpBridge) -> Result<u64, String> {
        let bridge_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (old_mounted, pending, route_options) = {
            let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
            guard.http_bridge = Some((bridge_id, bridge.clone()));
            let old_mounted: Vec<_> = guard.mounted.drain().map(|(_, r)| r).collect();
            let options = guard.default_route_options.clone();
            let pending: Vec<_> = guard
                .mount_targets
                .iter()
                .filter_map(|(&route_id, target)| {
                    let r = guard.by_id.get(&route_id)?;
                    Some((
                        route_id,
                        r.method.clone(),
                        r.path.clone(),
                        r.event_name.clone(),
                        target.ctx.clone(),
                        target.slot.clone(),
                    ))
                })
                .collect();
            (old_mounted, pending, options)
        };
        for r in old_mounted {
            r.dispose();
        }
        for (route_id, method, path, event_name, ctx, slot) in pending {
            let mount_result = self
                .run_before_mount_hook()
                .map_err(cordis_server::ServerError::internal)
                .and_then(|()| {
                    bridge.register_route_from_slot(
                        &ctx,
                        &method,
                        path.as_str(),
                        event_name.as_str(),
                        slot,
                        route_options.clone(),
                    )
                });
            match mount_result {
                Ok(live_route) => self.record_mounted_route(bridge_id, route_id, live_route),
                Err(err) => {
                    self.detach_http_bridge_if(bridge_id);
                    return Err(format!(
                        "failed to mount live HTTP route \"{method} {path}\": {err}"
                    ));
                }
            }
        }
        Ok(bridge_id)
    }

    #[cfg(feature = "ntex")]
    fn detach_bridge_inner(&self, expected_id: Option<u64>) -> usize {
        let mounted: Vec<_> = {
            let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
            if let Some(bid) = expected_id
                && !guard.http_bridge.as_ref().is_some_and(|(id, _)| *id == bid)
            {
                return 0;
            }
            guard.http_bridge = None;
            guard.mounted.drain().map(|(_, r)| r).collect()
        };
        let count = mounted.len();
        for r in mounted {
            r.dispose();
        }
        count
    }

    #[cfg(feature = "ntex")]
    pub fn detach_http_bridge(&self) -> usize {
        self.detach_bridge_inner(None)
    }

    #[cfg(feature = "ntex")]
    pub fn detach_http_bridge_if(&self, bridge_id: u64) -> usize {
        self.detach_bridge_inner(Some(bridge_id))
    }

    #[cfg(feature = "ntex")]
    pub fn has_http_bridge(&self) -> bool {
        self.inner
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .http_bridge
            .is_some()
    }

    #[cfg(feature = "ntex")]
    pub fn mounted_len(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .mounted
            .len()
    }

    #[doc(hidden)]
    pub fn method_bucket_count(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .by_key
            .len()
    }

    #[cfg(feature = "ntex")]
    #[doc(hidden)]
    pub fn set_before_mount_hook(&self, hook: Option<BeforeMountHook>) {
        self.inner
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .before_mount_hook = hook;
    }

    #[cfg(feature = "ntex")]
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
        if !self
            .inner
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .hooked_owners
            .insert(owner_id)
        {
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
        let replaced_mounted;
        {
            let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
            #[cfg(feature = "ntex")]
            let mut prev_mounted = None;
            if let Some(prev_id) =
                guard.insert_key(route.method.clone(), route.path.clone(), route_id)
            {
                #[cfg(feature = "ntex")]
                {
                    prev_mounted = guard.mounted.remove(&prev_id);
                }
                guard.remove_existing_route(prev_id, false);
            }
            guard.by_id.insert(route_id, route);
            #[cfg(feature = "ntex")]
            {
                replaced_mounted = prev_mounted;
            }
        }
        #[cfg(feature = "ntex")]
        if let Some(r) = replaced_mounted {
            r.dispose();
        }
        route_id
    }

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
        let (replaced_mounted, active_bridge, route_options);
        let route_id = {
            let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
            let replacing_id = guard.get_route_id(&method, &path);
            if let Some(existing_id) = replacing_id
                && let Some(existing) = guard.by_id.get(&existing_id)
                && owner_id.is_some()
                && existing.owner_id != owner_id
            {
                return Err(format!(
                    "permission denied: route \"{method} {path}\" is already owned by another plugin"
                ));
            }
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
                    if guard.by_owner.get(&oid).map_or(0, HashSet::len) >= effective_cap {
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
                    prev_mounted = guard.mounted.remove(&prev_id);
                }
                guard.remove_existing_route(prev_id, false);
            }
            guard.insert_key(method.clone(), path.clone(), route_id);
            guard.by_id.insert(
                route_id,
                RegisteredWasmRoute {
                    route_id,
                    owner_id,
                    method: method.clone(),
                    path: path.clone(),
                    event_name: event_name.clone(),
                },
            );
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
        if let Some(r) = replaced_mounted {
            r.dispose();
        }
        #[cfg(feature = "ntex")]
        if let Some((bridge_id, ref bridge)) = active_bridge
            && let (Some(ctx), Some(slot)) = (caller.ctx(), caller.plugin_handle())
        {
            let mount_result = self
                .run_before_mount_hook()
                .map_err(cordis_server::ServerError::internal)
                .and_then(|()| {
                    bridge.register_route_from_slot(
                        ctx,
                        &method,
                        path.as_str(),
                        event_name.as_str(),
                        slot.clone(),
                        route_options,
                    )
                });
            match mount_result {
                Ok(live_route) => self.record_mounted_route(bridge_id, route_id, live_route),
                Err(err) => {
                    let orphaned = {
                        let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
                        let mounted = guard.mounted.remove(&route_id);
                        guard.remove_existing_route(route_id, true);
                        mounted
                    };
                    if let Some(r) = orphaned {
                        r.dispose();
                    }
                    return Err(format!("failed to mount live HTTP route: {err}"));
                }
            }
        }
        Ok(route_id)
    }

    pub fn unregister(&self, route_id: u64) -> bool {
        self.unregister_for_caller(&WasmRpcCallerContext::host(), route_id)
            .unwrap_or(false)
    }

    pub fn unregister_for_caller(
        &self,
        caller: &WasmRpcCallerContext,
        route_id: u64,
    ) -> Result<bool, String> {
        #[cfg(feature = "ntex")]
        let mounted_route;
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
            #[cfg(feature = "ntex")]
            {
                mounted_route = guard.mounted.remove(&route_id);
            }
            guard.remove_existing_route(route_id, true);
        }
        #[cfg(feature = "ntex")]
        if let Some(r) = mounted_route {
            r.dispose();
        }
        Ok(true)
    }

    pub fn unregister_owner(&self, owner_id: u64) -> usize {
        #[cfg(feature = "ntex")]
        let mut mounted_routes = Vec::new();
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
                    if let Some(r) = guard.mounted.remove(&route_id) {
                        mounted_routes.push(r);
                    }
                }
            }
            removed
        };
        #[cfg(feature = "ntex")]
        for r in mounted_routes {
            r.dispose();
        }
        removed
    }

    pub fn owner_route_count(&self, owner_id: u64) -> usize {
        self.inner
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .by_owner
            .get(&owner_id)
            .map_or(0, HashSet::len)
    }

    pub fn lookup(&self, method: &str, path: &str) -> Option<RegisteredWasmRoute> {
        let guard = self.inner.read().unwrap_or_else(|p| p.into_inner());
        let route_id = with_upper_ascii_method(method, |u| guard.get_route_id(u, path))?;
        guard.by_id.get(&route_id).cloned()
    }

    pub fn len(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .by_id
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub async fn dispatch(
        &self,
        handle: &WasmPluginHandle,
        request: &HttpRequestEnvelope,
    ) -> Result<HttpResponseEnvelope, WasmHostError> {
        let Some(route) = self.lookup(&request.method, &request.path) else {
            return Ok(HttpResponseEnvelope::new(404, b"route not found".to_vec()));
        };
        handle.call_http_request(&route.event_name, request).await
    }

    pub(crate) fn register_validated_for_caller(
        &self,
        caller: &WasmRpcCallerContext,
        method: String,
        path: String,
        event_name: String,
    ) -> Result<u64, String> {
        if method.trim().is_empty() || path.trim().is_empty() || event_name.trim().is_empty() {
            return Err("route method, path, and event_name must be non-empty".to_owned());
        }
        self.register_for_caller(caller, method, path, event_name)
    }
}

/// Creates a pre-wired `server` [`WasmRpcService`] bridge backed by [`ServerRouteRegistry`].
pub fn server_rpc_service(registry: ServerRouteRegistry) -> WasmRpcService {
    let (r1, r2) = (registry.clone(), registry.clone());
    let routes = HashMap::from([
        (
            "register_route",
            sync_route(move |c, req: RegisterRouteRequest| {
                Ok(RegisterRouteResponse {
                    route_id: r1.register_validated_for_caller(
                        c,
                        req.method,
                        req.path,
                        req.event_name,
                    )?,
                })
            }),
        ),
        (
            "unregister_route",
            sync_route(move |c, req: UnregisterRouteRequest| {
                Ok(UnregisterRouteResponse {
                    removed: r2.unregister_for_caller(c, req.route_id)?,
                })
            }),
        ),
    ]);
    build_sync_context_routed_service(SERVICE_SERVER, routes).with_typed_server(registry)
}

#[cfg(feature = "ntex")]
pub fn server_rpc_service_with_bridge(bridge: crate::http::WasmHttpBridge) -> WasmRpcService {
    server_rpc_service(ServerRouteRegistry::with_http_bridge(bridge))
}

// ---------------------------------------------------------------------------
// Timer Bridge
// ---------------------------------------------------------------------------

struct OwnedTimer {
    owner_id: Option<u64>,
    name: Option<String>,
    scoped_registry_name: Option<String>,
    handle: Option<TimerHandle>,
    _abort_sub: Option<AbortSubscription>,
}

impl OwnedTimer {
    fn dispose(self) {
        if let Some(handle) = self.handle {
            handle.dispose();
        }
        drop(self._abort_sub);
    }
}

#[derive(Default)]
struct TimerRegistryInner {
    by_id: HashMap<u64, OwnedTimer>,
    by_owner: HashMap<u64, HashSet<u64>>,
    named_by_owner: HashMap<Option<u64>, HashMap<String, u64>>,
}

impl TimerRegistryInner {
    fn remove_entry_by_id(&mut self, timer_id: u64) -> Option<OwnedTimer> {
        let entry = self.by_id.remove(&timer_id)?;
        if let Some(oid) = entry.owner_id
            && let Some(set) = self.by_owner.get_mut(&oid)
        {
            set.remove(&timer_id);
            if set.is_empty() {
                self.by_owner.remove(&oid);
            }
        }
        if let Some(ref name) = entry.name
            && let Some(map) = self.named_by_owner.get_mut(&entry.owner_id)
        {
            if map.get(name).copied() == Some(timer_id) {
                map.remove(name);
            }
            if map.is_empty() {
                self.named_by_owner.remove(&entry.owner_id);
            }
        }
        Some(entry)
    }
}

struct TimerRegistryState {
    next_id: AtomicU64,
    max_global_timers: usize,
    inner: Mutex<TimerRegistryInner>,
}

struct NamedTimeoutCleanupGuard {
    state: Arc<TimerRegistryState>,
    timer_id: u64,
    armed: bool,
}

impl NamedTimeoutCleanupGuard {
    fn finish(&mut self) {
        if self.armed {
            self.armed = false;
            self.state.remove_fired(self.timer_id);
        }
    }
}

impl Drop for NamedTimeoutCleanupGuard {
    fn drop(&mut self) {
        self.finish();
    }
}

fn map_named_timer_info(
    plugin_name: String,
    timer_id: u64,
    host_info: HostNamedTimerInfo,
) -> NamedTimerInfo {
    let kind = match host_info.kind {
        HostNamedTimerKind::Timeout { delay_ms } => NamedTimerKind::Timeout { delay_ms },
        HostNamedTimerKind::Interval { delay_ms } => NamedTimerKind::Interval { delay_ms },
        HostNamedTimerKind::Cron {
            expression,
            utc_offset_secs,
        } => NamedTimerKind::Cron {
            expression,
            utc_offset_secs,
        },
    };
    NamedTimerInfo {
        name: plugin_name,
        timer_id,
        kind,
        next_run_utc_ms: host_info.next_run_utc_ms,
        paused: host_info.paused,
        last_run_utc_ms: host_info.last_run_utc_ms,
        run_count: host_info.run_count,
        skipped_count: host_info.skipped_count,
        running: host_info.running,
    }
}

impl TimerRegistryState {
    fn new(max_global_timers: usize) -> Arc<Self> {
        Arc::new(Self {
            next_id: AtomicU64::new(1),
            max_global_timers,
            inner: Mutex::new(TimerRegistryInner::default()),
        })
    }

    fn check_limits(
        &self,
        guard: &TimerRegistryInner,
        caller: &WasmRpcCallerContext,
    ) -> Result<(), String> {
        if guard.by_id.len() >= self.max_global_timers {
            return Err(format!(
                "timer limit exceeded: global max {} active timers reached",
                self.max_global_timers
            ));
        }
        if let Some(oid) = caller.owner_id()
            && guard.by_owner.get(&oid).map_or(0, HashSet::len) >= caller.max_active_timers()
        {
            return Err(format!(
                "timer limit exceeded: max {} active timers allowed per plugin",
                caller.max_active_timers()
            ));
        }
        Ok(())
    }

    fn insert_reserved(
        &self,
        guard: &mut TimerRegistryInner,
        owner_id: Option<u64>,
        name: Option<String>,
        scoped_registry_name: Option<String>,
    ) -> u64 {
        let timer_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        guard.by_id.insert(
            timer_id,
            OwnedTimer {
                owner_id,
                name: name.clone(),
                scoped_registry_name,
                handle: None,
                _abort_sub: None,
            },
        );
        if let Some(oid) = owner_id {
            guard.by_owner.entry(oid).or_default().insert(timer_id);
        }
        if let Some(name) = name {
            guard
                .named_by_owner
                .entry(owner_id)
                .or_default()
                .insert(name, timer_id);
        }
        timer_id
    }

    fn reserve(&self, caller: &WasmRpcCallerContext) -> Result<u64, String> {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        self.check_limits(&guard, caller)?;
        Ok(self.insert_reserved(&mut guard, caller.owner_id(), None, None))
    }

    fn reserve_named(
        &self,
        caller: &WasmRpcCallerContext,
        name: String,
        policy: ConflictPolicy,
    ) -> Result<(u64, String, Option<OwnedTimer>), String> {
        let owner_id = caller.owner_id();
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let existing_id = guard
            .named_by_owner
            .get(&owner_id)
            .and_then(|m| m.get(&name))
            .copied();
        let replaced = if let Some(old_id) = existing_id {
            match policy {
                ConflictPolicy::Reject => {
                    return Err(format!("named timer '{name}' already exists"));
                }
                ConflictPolicy::Replace => guard.remove_entry_by_id(old_id),
            }
        } else {
            self.check_limits(&guard, caller)?;
            None
        };
        let timer_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let scoped = format!("w:{timer_id}");
        guard.by_id.insert(
            timer_id,
            OwnedTimer {
                owner_id,
                name: Some(name.clone()),
                scoped_registry_name: Some(scoped.clone()),
                handle: None,
                _abort_sub: None,
            },
        );
        if let Some(oid) = owner_id {
            guard.by_owner.entry(oid).or_default().insert(timer_id);
        }
        guard
            .named_by_owner
            .entry(owner_id)
            .or_default()
            .insert(name, timer_id);
        Ok((timer_id, scoped, replaced))
    }

    fn attach_handle(
        &self,
        timer_id: u64,
        handle: TimerHandle,
        abort_sub: Option<AbortSubscription>,
    ) {
        let early = {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(entry) = guard.by_id.get_mut(&timer_id) {
                entry.handle = Some(handle);
                entry._abort_sub = abort_sub;
                None
            } else {
                Some((handle, abort_sub))
            }
        };
        if let Some((handle, abort_sub)) = early {
            drop(abort_sub);
            handle.dispose();
        }
    }

    fn remove_fired(&self, timer_id: u64) {
        let removed = self
            .inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove_entry_by_id(timer_id);
        drop(removed);
    }

    fn lookup_named(&self, caller: &WasmRpcCallerContext, name: &str) -> Option<(u64, String)> {
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let timer_id = *guard.named_by_owner.get(&caller.owner_id())?.get(name)?;
        let scoped = guard
            .by_id
            .get(&timer_id)?
            .scoped_registry_name
            .as_ref()?
            .clone();
        Some((timer_id, scoped))
    }

    fn list_named_entries(&self, caller: &WasmRpcCallerContext) -> Vec<(String, u64, String)> {
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let Some(map) = guard.named_by_owner.get(&caller.owner_id()) else {
            return Vec::new();
        };
        map.iter()
            .filter_map(|(name, &tid)| {
                let scoped = guard
                    .by_id
                    .get(&tid)?
                    .scoped_registry_name
                    .as_ref()?
                    .clone();
                Some((name.clone(), tid, scoped))
            })
            .collect()
    }

    fn prune_if_attached(&self, timer_id: u64) {
        let removed = {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            guard
                .by_id
                .get(&timer_id)
                .is_some_and(|e| e.handle.is_some())
                .then(|| guard.remove_entry_by_id(timer_id))
                .flatten()
        };
        drop(removed);
    }

    fn cancel_for_caller(
        &self,
        caller: &WasmRpcCallerContext,
        timer_id: u64,
    ) -> Result<bool, String> {
        let removed = {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            let Some(entry) = guard.by_id.get(&timer_id) else {
                return Ok(false);
            };
            if caller.owner_id().is_some() && entry.owner_id != caller.owner_id() {
                return Err(format!(
                    "permission denied: timer {timer_id} is owned by another plugin"
                ));
            }
            guard.remove_entry_by_id(timer_id)
        };
        if let Some(entry) = removed {
            entry.dispose();
        }
        Ok(true)
    }

    fn cancel_named_for_caller(&self, caller: &WasmRpcCallerContext, name: &str) -> bool {
        let removed = {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            let Some(&timer_id) = guard
                .named_by_owner
                .get(&caller.owner_id())
                .and_then(|m| m.get(name))
            else {
                return false;
            };
            guard.remove_entry_by_id(timer_id)
        };
        match removed {
            Some(entry) => {
                entry.dispose();
                true
            }
            None => false,
        }
    }

    fn clear_all(&self) {
        let entries = {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            guard.by_owner.clear();
            guard.named_by_owner.clear();
            std::mem::take(&mut guard.by_id)
        };
        drop(entries);
    }
}

#[derive(Clone)]
struct TimerBridgeCore {
    ctx: Context,
    base_timer: Arc<TimerService>,
    state: Arc<TimerRegistryState>,
}

impl TimerBridgeCore {
    fn scoped_timer(&self, caller: &WasmRpcCallerContext) -> Result<TimerService, String> {
        let timer = if let Some(caller_ctx) = caller.ctx() {
            let scoped = Scoped::new(
                Arc::clone(&self.base_timer),
                self.ctx.clone(),
                caller_ctx.clone(),
                caller_ctx.clone(),
            );
            TimerService::from_scoped(&scoped)
        } else {
            (*self.base_timer).clone()
        };
        if timer.is_disposed() {
            return Err("timer scope has been disposed".to_owned());
        }
        Ok(timer)
    }

    fn attach(&self, caller: &WasmRpcCallerContext, timer_id: u64, handle: TimerHandle) {
        let abort_sub = caller.ctx().map(|caller_ctx| {
            let state = Arc::clone(&self.state);
            caller_ctx.fiber().signal().on_abort_scoped(move || {
                state.remove_fired(timer_id);
            })
        });
        self.state.attach_handle(timer_id, handle, abort_sub);
    }

    fn schedule(
        &self,
        caller: &WasmRpcCallerContext,
        req: ScheduleTimerRequest,
    ) -> Result<u64, String> {
        let timer = self.scoped_timer(caller)?;
        caller.check_event_capability(&req.event_name)?;
        let hops = caller.next_event_hops(&req.event_name)?;
        if req.repeat && req.delay_ms < caller.min_timer_interval_ms() {
            return Err(format!(
                "timer interval {}ms is below minimum allowed {}ms",
                req.delay_ms,
                caller.min_timer_interval_ms()
            ));
        }
        let timer_id = self.state.reserve(caller)?;
        let delay = Duration::from_millis(req.delay_ms);
        let ctx = self.ctx.clone();
        let envelope = WasmEventEnvelope {
            event_name: req.event_name,
            payload: req.payload,
            hops,
        };
        let handle = if req.repeat {
            timer.interval_cb(delay, move || {
                let _ = ctx.events().emit::<WasmEvent>(&envelope);
            })
        } else {
            let state = Arc::clone(&self.state);
            timer.timeout_cb(delay, move || {
                state.remove_fired(timer_id);
                let _ = ctx.events().emit::<WasmEvent>(&envelope);
            })
        };
        self.attach(caller, timer_id, handle);
        Ok(timer_id)
    }

    fn schedule_cron(
        &self,
        caller: &WasmRpcCallerContext,
        req: ScheduleCronRequest,
    ) -> Result<u64, String> {
        let timer = self.scoped_timer(caller)?;
        caller.check_event_capability(&req.event_name)?;
        let hops = caller.next_event_hops(&req.event_name)?;
        let schedule = CronSchedule::parse_with_offset(&req.expression, req.utc_offset_secs)
            .map_err(|e| format!("invalid cron expression: {e}"))?;
        let timer_id = self.state.reserve(caller)?;
        let envelope = WasmEventEnvelope {
            event_name: req.event_name,
            payload: req.payload,
            hops,
        };
        let ctx = self.ctx.clone();
        let handle = timer.cron_cb(&schedule, move || {
            let _ = ctx.events().emit::<WasmEvent>(&envelope);
        });
        self.attach(caller, timer_id, handle);
        Ok(timer_id)
    }

    fn schedule_named(
        &self,
        caller: &WasmRpcCallerContext,
        req: ScheduleNamedTimerRequest,
    ) -> Result<u64, String> {
        if req.name.is_empty() {
            return Err("timer name must not be empty".to_owned());
        }
        let timer = self.scoped_timer(caller)?;
        caller.check_event_capability(&req.event_name)?;
        let hops = caller.next_event_hops(&req.event_name)?;

        enum Parsed {
            Timeout(Duration),
            Interval(Duration),
            Cron(CronSchedule),
        }
        let parsed = match req.kind {
            NamedTimerKind::Timeout { delay_ms } => {
                Parsed::Timeout(Duration::from_millis(delay_ms))
            }
            NamedTimerKind::Interval { delay_ms } => {
                if delay_ms < caller.min_timer_interval_ms() {
                    return Err(format!(
                        "timer interval {}ms is below minimum allowed {}ms",
                        delay_ms,
                        caller.min_timer_interval_ms()
                    ));
                }
                Parsed::Interval(Duration::from_millis(delay_ms))
            }
            NamedTimerKind::Cron {
                expression,
                utc_offset_secs,
            } => Parsed::Cron(
                CronSchedule::parse_with_offset(&expression, utc_offset_secs)
                    .map_err(|e| format!("invalid cron expression: {e}"))?,
            ),
        };

        let (timer_id, scoped_name, replaced) =
            self.state.reserve_named(caller, req.name, req.policy)?;
        if let Some(old) = replaced {
            old.dispose();
        }
        let ctx = self.ctx.clone();
        let envelope = WasmEventEnvelope {
            event_name: req.event_name,
            payload: req.payload,
            hops,
        };
        let policy = cordis_timer::ConflictPolicy::Replace;
        let result = match parsed {
            Parsed::Timeout(delay) => {
                let mut guard = NamedTimeoutCleanupGuard {
                    state: Arc::clone(&self.state),
                    timer_id,
                    armed: true,
                };
                timer.named_timeout_cb(scoped_name, delay, policy, move || {
                    guard.finish();
                    let _ = ctx.events().emit::<WasmEvent>(&envelope);
                })
            }
            Parsed::Interval(delay) => {
                timer.named_interval_cb(scoped_name, delay, policy, move || {
                    let _ = ctx.events().emit::<WasmEvent>(&envelope);
                })
            }
            Parsed::Cron(schedule) => {
                timer.named_cron_cb(scoped_name, schedule, policy, move || {
                    let _ = ctx.events().emit::<WasmEvent>(&envelope);
                })
            }
        };
        match result {
            Ok(handle) => {
                self.attach(caller, timer_id, handle);
                Ok(timer_id)
            }
            Err(err) => {
                self.state.remove_fired(timer_id);
                Err(err.to_string())
            }
        }
    }

    fn toggle_named(
        &self,
        caller: &WasmRpcCallerContext,
        name: &str,
        pause: bool,
    ) -> Result<bool, String> {
        let Some((timer_id, scoped)) = self.state.lookup_named(caller, name) else {
            return Ok(false);
        };
        let ok = if pause {
            self.base_timer.pause_named_timer(&scoped)
        } else {
            self.base_timer.resume_named_timer(&scoped)
        };
        if !ok {
            self.state.prune_if_attached(timer_id);
        }
        Ok(ok)
    }

    fn get_named(
        &self,
        caller: &WasmRpcCallerContext,
        name: String,
    ) -> Result<Option<NamedTimerInfo>, String> {
        let Some((timer_id, scoped)) = self.state.lookup_named(caller, &name) else {
            return Ok(None);
        };
        match self.base_timer.get_named_timer(&scoped) {
            Some(host_info) => Ok(Some(map_named_timer_info(name, timer_id, host_info))),
            None => {
                self.state.prune_if_attached(timer_id);
                Ok(None)
            }
        }
    }

    fn list_named(&self, caller: &WasmRpcCallerContext) -> Result<Vec<NamedTimerInfo>, String> {
        let mut timers = Vec::new();
        for (name, timer_id, scoped) in self.state.list_named_entries(caller) {
            if let Some(host_info) = self.base_timer.get_named_timer(&scoped) {
                timers.push(map_named_timer_info(name, timer_id, host_info));
            } else {
                self.state.prune_if_attached(timer_id);
            }
        }
        timers.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(timers)
    }
}

/// Creates a pre-wired `timer` [`WasmRpcService`] bridge backed by [`TimerService`].
pub fn timer_rpc_service(ctx: Context) -> WasmRpcService {
    timer_rpc_service_with_global_limit(ctx, DEFAULT_MAX_GLOBAL_ACTIVE_TIMERS)
}

/// Creates a pre-wired `timer` [`WasmRpcService`] bridge with an explicit global active timer cap.
pub fn timer_rpc_service_with_global_limit(
    ctx: Context,
    max_global_timers: usize,
) -> WasmRpcService {
    let state = TimerRegistryState::new(max_global_timers);
    let state_scope = Arc::clone(&state);
    ctx.fiber().signal().on_abort(move || {
        state_scope.clear_all();
    });
    let core = TimerBridgeCore {
        base_timer: Arc::new(TimerService::for_context(&ctx)),
        ctx,
        state,
    };

    let (r1, r2, r3, r4, r5, r6, r7, r8, r9) = (
        core.clone(),
        core.clone(),
        core.clone(),
        core.clone(),
        core.clone(),
        core.clone(),
        core.clone(),
        core.clone(),
        core.clone(),
    );
    let routes = HashMap::from([
        (
            "schedule",
            sync_route(move |c, req: ScheduleTimerRequest| {
                Ok(ScheduleTimerResponse {
                    timer_id: r1.schedule(c, req)?,
                })
            }),
        ),
        (
            "cancel",
            sync_route(move |c, req: CancelTimerRequest| {
                Ok(CancelTimerResponse {
                    cancelled: r2.state.cancel_for_caller(c, req.timer_id)?,
                })
            }),
        ),
        (
            "schedule_cron",
            sync_route(move |c, req: ScheduleCronRequest| {
                Ok(ScheduleTimerResponse {
                    timer_id: r3.schedule_cron(c, req)?,
                })
            }),
        ),
        (
            "schedule_named",
            sync_route(move |c, req: ScheduleNamedTimerRequest| {
                Ok(ScheduleTimerResponse {
                    timer_id: r4.schedule_named(c, req)?,
                })
            }),
        ),
        (
            "pause_named",
            sync_route(move |c, req: NamedTimerRequest| {
                Ok(PauseNamedTimerResponse {
                    paused: r5.toggle_named(c, &req.name, true)?,
                })
            }),
        ),
        (
            "resume_named",
            sync_route(move |c, req: NamedTimerRequest| {
                Ok(ResumeNamedTimerResponse {
                    resumed: r6.toggle_named(c, &req.name, false)?,
                })
            }),
        ),
        (
            "cancel_named",
            sync_route(move |c, req: NamedTimerRequest| {
                Ok(CancelTimerResponse {
                    cancelled: r7.state.cancel_named_for_caller(c, &req.name),
                })
            }),
        ),
        (
            "get_named",
            sync_route(move |c, req: NamedTimerRequest| {
                Ok(GetNamedTimerResponse {
                    info: r8.get_named(c, req.name)?,
                })
            }),
        ),
        (
            "list_named",
            sync_route(move |c, (): ()| {
                Ok(ListNamedTimersResponse {
                    timers: r9.list_named(c)?,
                })
            }),
        ),
    ]);

    let (c1, c2, c3, c4, c5, c6, c7, c8, c9) = (
        core.clone(),
        core.clone(),
        core.clone(),
        core.clone(),
        core.clone(),
        core.clone(),
        core.clone(),
        core.clone(),
        core,
    );
    build_sync_context_routed_service(SERVICE_TIMER, routes).with_typed_timer(
        move |c, req| c1.schedule(c, req),
        move |c, tid| c2.state.cancel_for_caller(c, tid),
        move |c, req| c3.schedule_cron(c, req),
        move |c, req| c4.schedule_named(c, req),
        move |c, name| c5.toggle_named(c, name, true),
        move |c, name| c6.toggle_named(c, name, false),
        move |c, name| Ok(c7.state.cancel_named_for_caller(c, name)),
        move |c, name| c8.get_named(c, name),
        move |c| c9.list_named(c),
    )
}
