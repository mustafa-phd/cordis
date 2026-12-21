use super::routing::{SyncContextMethodFn, build_sync_context_routed_service};
use crate::abi::{
    SERVICE_VARIABLES, VariableGetRequest, VariableGetResponse, VariableListKeysResponse,
    decode_postcard, encode_postcard,
};
use crate::host::WasmRpcService;
use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, RwLock};

/// Optional dynamic variable provider callback invoked by [`VariablesStore`] when a key
/// is not found in static global or per-plugin maps.
pub type VariablesProvider =
    Arc<dyn Fn(Option<&str>, &str) -> Option<String> + Send + Sync + 'static>;

#[derive(Default)]
struct VariablesStoreInner {
    global: HashMap<String, String>,
    global_sorted_keys: BTreeSet<String>,
    per_plugin: HashMap<String, HashMap<String, String>>,
    provider: Option<VariablesProvider>,
}

/// Thread-safe, O(1) runtime configuration and secrets variable store supporting global
/// variables, per-plugin overrides, and an optional dynamic provider callback.
#[derive(Clone, Default)]
pub struct VariablesStore {
    inner: Arc<RwLock<VariablesStoreInner>>,
}

impl VariablesStore {
    /// Creates an empty [`VariablesStore`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets a global variable value in O(1) time.
    pub fn set(&self, key: impl Into<String>, value: impl Into<String>) {
        let key = key.into();
        let value = value.into();
        let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
        let inner = &mut *guard;
        match inner.global.entry(key) {
            Entry::Occupied(mut occupied) => {
                *occupied.get_mut() = value;
            }
            Entry::Vacant(vacant) => {
                inner.global_sorted_keys.insert(vacant.key().clone());
                vacant.insert(value);
            }
        }
    }

    /// Builder-style helper to set a global variable value.
    pub fn with_var(self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.set(key, value);
        self
    }

    /// Sets a per-plugin variable override in O(1) time.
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

    /// Builder-style helper to set a per-plugin variable override.
    pub fn with_plugin_var(
        self,
        plugin_name: impl Into<String>,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.set_for_plugin(plugin_name, key, value);
        self
    }

    /// Attaches a fallback dynamic variable provider callback.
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

    /// Resolves `key` for `plugin_name` in O(1) time (per-plugin override -> global -> provider).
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

    /// Returns all statically defined variable keys visible to `plugin_name` in sorted order.
    pub fn keys_for_plugin(&self, plugin_name: Option<&str>) -> Vec<String> {
        let guard = self.inner.read().unwrap_or_else(|p| p.into_inner());
        let scoped = plugin_name.and_then(|plugin| guard.per_plugin.get(plugin));
        let Some(scoped) = scoped.filter(|m| !m.is_empty()) else {
            return guard.global_sorted_keys.iter().cloned().collect();
        };
        let mut keys = Vec::with_capacity(guard.global_sorted_keys.len() + scoped.len());
        keys.extend(guard.global_sorted_keys.iter().cloned());
        let mut added_scoped = false;
        for key in scoped.keys() {
            if !guard.global.contains_key(key) {
                keys.push(key.clone());
                added_scoped = true;
            }
        }
        if added_scoped {
            keys.sort();
        }
        keys
    }

    /// Returns all statically defined variable keys visible to `plugin_name` that are present
    /// in `allowed`, in deterministic sorted order.
    ///
    /// Probes `allowed` in O(1) per key when `allowed.len()` is no larger than the store size,
    /// avoiding full-store scans for bounded plugin allowlists.
    pub fn keys_for_plugin_allowed(
        &self,
        plugin_name: Option<&str>,
        allowed: &HashSet<String>,
    ) -> Vec<String> {
        if allowed.is_empty() {
            return Vec::new();
        }
        let guard = self.inner.read().unwrap_or_else(|p| p.into_inner());
        let scoped = plugin_name.and_then(|plugin| guard.per_plugin.get(plugin));
        let store_len = guard
            .global
            .len()
            .saturating_add(scoped.map_or(0, HashMap::len));

        if allowed.len() <= store_len {
            let mut matched = Vec::new();
            for key in allowed {
                let exists =
                    scoped.is_some_and(|m| m.contains_key(key)) || guard.global.contains_key(key);
                if exists {
                    matched.push(key.clone());
                }
            }
            matched.sort();
            matched
        } else {
            let mut matched = Vec::new();
            for key in &guard.global_sorted_keys {
                if allowed.contains(key) {
                    matched.push(key.clone());
                }
            }
            let mut added_scoped = false;
            if let Some(scoped) = scoped {
                for key in scoped.keys() {
                    if !guard.global.contains_key(key) && allowed.contains(key) {
                        matched.push(key.clone());
                        added_scoped = true;
                    }
                }
            }
            if added_scoped {
                matched.sort();
            }
            matched
        }
    }
}

/// Creates a capability-scoped `variables` [`WasmRpcService`] bridge backed by [`VariablesStore`].
///
/// Enforces each calling plugin's manifest `allowed_variables` grant (deny-by-default).
///
/// Supported methods:
/// - `"get"`: [`VariableGetRequest`] -> [`VariableGetResponse`]
/// - `"list_keys"`: `()` -> [`VariableListKeysResponse`]
pub fn variables_rpc_service(store: VariablesStore) -> WasmRpcService {
    let mut routes: HashMap<&'static str, SyncContextMethodFn> = HashMap::with_capacity(2);

    {
        let store = store.clone();
        routes.insert(
            "get",
            Arc::new(move |caller, payload| {
                let req: VariableGetRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                caller.check_variable(&req.key)?;
                let value = store.get(caller.plugin_name(), &req.key);
                encode_postcard(&VariableGetResponse { value }).map_err(|err| err.to_string())
            }),
        );
    }

    routes.insert(
        "list_keys",
        Arc::new(move |caller, payload| {
            decode_postcard::<()>(&payload).map_err(|err| err.to_string())?;
            let keys = match caller.allowed_variables() {
                Some(allowed) => store.keys_for_plugin_allowed(caller.plugin_name(), allowed),
                None => store.keys_for_plugin(caller.plugin_name()),
            };
            encode_postcard(&VariableListKeysResponse { keys }).map_err(|err| err.to_string())
        }),
    );

    build_sync_context_routed_service(SERVICE_VARIABLES, routes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::WasmRpcCallerContext;
    use crate::limits::WasmResourceLimits;

    #[tokio::test]
    async fn variables_rpc_service_enforces_allowlist_overrides_and_provider() {
        let vars = VariablesStore::new()
            .with_var("API_URL", "https://global.example.com")
            .with_var("SECRET_TOKEN", "s3cr3t")
            .with_plugin_var("vars-plugin", "API_URL", "https://scoped.example.com")
            .with_provider(|plugin, key| {
                if key == "DYNAMIC" {
                    Some(format!("dyn:{}", plugin.unwrap_or("host")))
                } else {
                    None
                }
            });
        let svc = variables_rpc_service(vars);

        let mut allowed = HashSet::new();
        allowed.insert("API_URL".to_owned());
        allowed.insert("DYNAMIC".to_owned());
        let caller = WasmRpcCallerContext::for_plugin(
            1,
            Arc::new(HashSet::new()),
            &WasmResourceLimits::default(),
        )
        .with_plugin_name("vars-plugin")
        .with_allowed_variables(Arc::new(allowed));

        // Per-plugin override takes precedence over global
        let got = decode_postcard::<VariableGetResponse>(
            &svc.call_with_context(
                &caller,
                "get",
                encode_postcard(&VariableGetRequest {
                    key: "API_URL".to_owned(),
                })
                .unwrap(),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(got.value, Some("https://scoped.example.com".to_owned()));

        // Dynamic provider fallback works
        let dyn_got = decode_postcard::<VariableGetResponse>(
            &svc.call_with_context(
                &caller,
                "get",
                encode_postcard(&VariableGetRequest {
                    key: "DYNAMIC".to_owned(),
                })
                .unwrap(),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(dyn_got.value, Some("dyn:vars-plugin".to_owned()));

        // Denied variable rejected with structured message
        let err = svc
            .call_with_context(
                &caller,
                "get",
                encode_postcard(&VariableGetRequest {
                    key: "SECRET_TOKEN".to_owned(),
                })
                .unwrap(),
            )
            .await
            .unwrap_err();
        assert!(
            err.contains("vars-plugin") && err.contains("allowed_variables"),
            "{err}"
        );

        // list_keys returns only allowlisted static keys
        let list = decode_postcard::<VariableListKeysResponse>(
            &svc.call_with_context(&caller, "list_keys", encode_postcard(&()).unwrap())
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(list.keys, vec!["API_URL".to_owned()]);
    }

    #[tokio::test]
    async fn variables_list_keys_handles_empty_allowlist_scoped_overrides_and_unrestricted_caller()
    {
        let vars = VariablesStore::new()
            .with_var("Z_KEY", "z")
            .with_var("A_KEY", "a")
            .with_var("M_KEY", "m")
            .with_var("A_KEY", "a2")
            .with_plugin_var("p1", "M_KEY", "m_override")
            .with_plugin_var("p1", "B_SCOPED", "b");
        let svc = variables_rpc_service(vars.clone());

        // Empty allowlist returns empty list immediately.
        let empty_caller = WasmRpcCallerContext::for_plugin(
            1,
            Arc::new(HashSet::new()),
            &WasmResourceLimits::default(),
        )
        .with_plugin_name("p1")
        .with_allowed_variables(Arc::new(HashSet::new()));
        let empty_list = decode_postcard::<VariableListKeysResponse>(
            &svc.call_with_context(&empty_caller, "list_keys", encode_postcard(&()).unwrap())
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(empty_list.keys.is_empty());

        // Allowlist smaller than store size probes directly and returns sorted matches.
        let small_allow: HashSet<String> = ["Z_KEY", "B_SCOPED", "NON_EXISTENT"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        let small_caller = WasmRpcCallerContext::for_plugin(
            2,
            Arc::new(HashSet::new()),
            &WasmResourceLimits::default(),
        )
        .with_plugin_name("p1")
        .with_allowed_variables(Arc::new(small_allow));
        let small_list = decode_postcard::<VariableListKeysResponse>(
            &svc.call_with_context(&small_caller, "list_keys", encode_postcard(&()).unwrap())
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            small_list.keys,
            vec!["B_SCOPED".to_owned(), "Z_KEY".to_owned()]
        );

        // Allowlist larger than store size takes store-scan branch and returns sorted matches.
        let mut large_allow: HashSet<String> = (0..16).map(|i| format!("MISSING_{i}")).collect();
        large_allow.insert("M_KEY".to_owned());
        large_allow.insert("B_SCOPED".to_owned());
        large_allow.insert("A_KEY".to_owned());
        assert_eq!(
            vars.keys_for_plugin_allowed(Some("p1"), &large_allow),
            vec![
                "A_KEY".to_owned(),
                "B_SCOPED".to_owned(),
                "M_KEY".to_owned()
            ]
        );

        // Unrestricted host caller (`allowed_variables == None`) sees all global keys sorted.
        let host_caller = WasmRpcCallerContext::host();
        let host_list = decode_postcard::<VariableListKeysResponse>(
            &svc.call_with_context(&host_caller, "list_keys", encode_postcard(&()).unwrap())
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            host_list.keys,
            vec!["A_KEY".to_owned(), "M_KEY".to_owned(), "Z_KEY".to_owned()]
        );
        assert_eq!(
            vars.keys_for_plugin(Some("p1")),
            vec![
                "A_KEY".to_owned(),
                "B_SCOPED".to_owned(),
                "M_KEY".to_owned(),
                "Z_KEY".to_owned()
            ]
        );
    }
}
