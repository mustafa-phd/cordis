use super::routing::{ContextMethodFn, build_context_routed_service};
use crate::abi::{
    EnvGetRequest, EnvGetResponse, EnvListResponse, SERVICE_ENV, decode_postcard, encode_postcard,
};
use crate::host::{WasmRpcService, format_capability_denial};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Creates a read-only `env` [`WasmRpcService`] bridge guarded by an explicit O(1) key allowlist
/// intersected with each calling plugin's manifest `allowed_env` grant.
///
/// Any request for a key absent from either the host `allowlist` or the calling plugin's
/// `manifest.allowed_env` is rejected with a structured `"capability denied"` error so
/// sandboxed WASM plugins can never read arbitrary host secrets.
///
/// Supported methods:
/// - `"get"`: [`EnvGetRequest`] -> [`EnvGetResponse`]
/// - `"list"`: `()` -> [`EnvListResponse`]
pub fn env_rpc_service<I, S, F>(allowlist: I, lookup: F) -> WasmRpcService
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
    F: Fn(&str) -> Option<String> + Send + Sync + 'static,
{
    let allowed: Arc<HashSet<String>> = Arc::new(allowlist.into_iter().map(Into::into).collect());
    let lookup = Arc::new(lookup);

    let mut routes: HashMap<&'static str, ContextMethodFn> = HashMap::with_capacity(2);

    {
        let allowed = Arc::clone(&allowed);
        let lookup = Arc::clone(&lookup);
        routes.insert(
            "get",
            Arc::new(move |caller, payload| {
                let allowed = Arc::clone(&allowed);
                let lookup = Arc::clone(&lookup);
                let caller = caller.clone();
                Box::pin(async move {
                    let req: EnvGetRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    caller.check_env_key(&req.key)?;
                    if !allowed.contains(&req.key) {
                        return Err(format_capability_denial(
                            caller.plugin_name(),
                            "env key",
                            &req.key,
                            "allowed_env",
                        ));
                    }
                    let value = lookup(&req.key);
                    encode_postcard(&EnvGetResponse { value }).map_err(|err| err.to_string())
                })
            }),
        );
    }

    {
        let allowed = Arc::clone(&allowed);
        routes.insert(
            "list",
            Arc::new(move |caller, payload| {
                let allowed = Arc::clone(&allowed);
                let caller = caller.clone();
                Box::pin(async move {
                    decode_postcard::<()>(&payload).map_err(|err| err.to_string())?;
                    let mut keys: Vec<String> = allowed
                        .iter()
                        .filter(|key| caller.is_env_key_allowed(key))
                        .cloned()
                        .collect();
                    keys.sort();
                    encode_postcard(&EnvListResponse { keys }).map_err(|err| err.to_string())
                })
            }),
        );
    }

    build_context_routed_service(SERVICE_ENV, routes)
}

/// Creates a read-only `env` [`WasmRpcService`] bridge backed by an explicit in-memory map
/// and an explicit O(1) key allowlist.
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

/// Creates a read-only `env` [`WasmRpcService`] bridge backed by `std::env::var`
/// and restricted strictly to the explicit O(1) `allowlist`.
pub fn env_rpc_service_process<I, S>(allowlist: I) -> WasmRpcService
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    env_rpc_service(allowlist, |key| std::env::var(key).ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::WasmRpcCallerContext;
    use crate::limits::WasmResourceLimits;

    #[tokio::test]
    async fn env_rpc_service_intersects_host_and_manifest_allowlists() {
        let mut values = HashMap::new();
        values.insert("PUBLIC_A".to_owned(), "va".to_owned());
        values.insert("PUBLIC_B".to_owned(), "vb".to_owned());
        values.insert("SECRET_C".to_owned(), "vc".to_owned());

        // Host allows PUBLIC_A and PUBLIC_B, NOT SECRET_C.
        let svc = env_rpc_service_from_map(["PUBLIC_A", "PUBLIC_B"], values);

        // Plugin manifest allows PUBLIC_A and SECRET_C -> intersection is {PUBLIC_A}.
        let mut plugin_env = HashSet::new();
        plugin_env.insert("PUBLIC_A".to_owned());
        plugin_env.insert("SECRET_C".to_owned());
        let caller = WasmRpcCallerContext::for_plugin(
            1,
            Arc::new(HashSet::new()),
            &WasmResourceLimits::default(),
        )
        .with_plugin_name("env-plugin")
        .with_allowed_env(Arc::new(plugin_env));

        // PUBLIC_A allowed
        let res = svc
            .call_with_context(
                &caller,
                "get",
                encode_postcard(&EnvGetRequest {
                    key: "PUBLIC_A".to_owned(),
                })
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            decode_postcard::<EnvGetResponse>(&res).unwrap().value,
            Some("va".to_owned())
        );

        // PUBLIC_B denied by plugin manifest
        let err_b = svc
            .call_with_context(
                &caller,
                "get",
                encode_postcard(&EnvGetRequest {
                    key: "PUBLIC_B".to_owned(),
                })
                .unwrap(),
            )
            .await
            .unwrap_err();
        assert!(
            err_b.contains("env-plugin") && err_b.contains("allowed_env"),
            "{err_b}"
        );

        // SECRET_C denied by host allowlist
        let err_c = svc
            .call_with_context(
                &caller,
                "get",
                encode_postcard(&EnvGetRequest {
                    key: "SECRET_C".to_owned(),
                })
                .unwrap(),
            )
            .await
            .unwrap_err();
        assert!(
            err_c.contains("env-plugin") && err_c.contains("allowed_env"),
            "{err_c}"
        );

        // list returns only intersection: ["PUBLIC_A"]
        let list_res = svc
            .call_with_context(&caller, "list", encode_postcard(&()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            decode_postcard::<EnvListResponse>(&list_res).unwrap().keys,
            vec!["PUBLIC_A".to_owned()]
        );
    }
}
