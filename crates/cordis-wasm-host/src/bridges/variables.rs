use super::routing::{ContextMethodFn, build_context_routed_service};
use crate::abi::{
    SERVICE_VARIABLES, VariableGetRequest, VariableGetResponse, VariableListKeysResponse,
    decode_postcard, encode_postcard,
};
use crate::host::WasmRpcService;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};

/// Optional dynamic variable provider callback invoked by [`VariablesStore`] when a key
/// is not found in static global or per-plugin maps.
pub type VariablesProvider =
    Arc<dyn Fn(Option<&str>, &str) -> Option<String> + Send + Sync + 'static>;

#[derive(Default)]
struct VariablesStoreInner {
    global: HashMap<String, String>,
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
        self.inner
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .global
            .insert(key.into(), value.into());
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
        let mut keys: HashSet<String> = guard.global.keys().cloned().collect();
        if let Some(plugin) = plugin_name
            && let Some(scoped) = guard.per_plugin.get(plugin)
        {
            keys.extend(scoped.keys().cloned());
        }
        let mut sorted: Vec<String> = keys.into_iter().collect();
        sorted.sort();
        sorted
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
    let mut routes: HashMap<&'static str, ContextMethodFn> = HashMap::with_capacity(2);

    {
        let store = store.clone();
        routes.insert(
            "get",
            Arc::new(move |caller, payload| {
                let store = store.clone();
                let caller = caller.clone();
                Box::pin(async move {
                    let req: VariableGetRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    caller.check_variable(&req.key)?;
                    let value = store.get(caller.plugin_name(), &req.key);
                    encode_postcard(&VariableGetResponse { value }).map_err(|err| err.to_string())
                })
            }),
        );
    }

    routes.insert(
        "list_keys",
        Arc::new(move |caller, payload| {
            let store = store.clone();
            let caller = caller.clone();
            Box::pin(async move {
                decode_postcard::<()>(&payload).map_err(|err| err.to_string())?;
                let keys: Vec<String> = store
                    .keys_for_plugin(caller.plugin_name())
                    .into_iter()
                    .filter(|key| caller.is_variable_allowed(key))
                    .collect();
                encode_postcard(&VariableListKeysResponse { keys }).map_err(|err| err.to_string())
            })
        }),
    );

    build_context_routed_service(SERVICE_VARIABLES, routes)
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
}
