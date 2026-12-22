use super::routing::{SyncContextMethodFn, build_sync_context_routed_service};
use crate::abi::{
    EnvGetRequest, EnvGetResponse, EnvListResponse, SERVICE_ENV, decode_postcard, encode_postcard,
};
use crate::host::{WasmRpcService, format_capability_denial_with_source};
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

    let mut routes: HashMap<&'static str, SyncContextMethodFn> = HashMap::with_capacity(2);

    {
        let allowed = Arc::clone(&allowed);
        let lookup = Arc::clone(&lookup);
        routes.insert(
            "get",
            Arc::new(move |caller, payload| {
                let req: EnvGetRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                caller.check_env_key(&req.key)?;
                if !allowed.contains(&req.key) {
                    return Err(format_capability_denial_with_source(
                        caller.plugin_name(),
                        "env key",
                        &req.key,
                        "allowed_env",
                        caller.capability_source(),
                    ));
                }
                let value = lookup(&req.key);
                encode_postcard(&EnvGetResponse { value }).map_err(|err| err.to_string())
            }),
        );
    }

    {
        let allowed = Arc::clone(&allowed);
        routes.insert(
            "list",
            Arc::new(move |caller, payload| {
                decode_postcard::<()>(&payload).map_err(|err| err.to_string())?;
                let mut keys: Vec<String> = allowed
                    .iter()
                    .filter(|key| caller.is_env_key_allowed(key))
                    .cloned()
                    .collect();
                keys.sort();
                encode_postcard(&EnvListResponse { keys }).map_err(|err| err.to_string())
            }),
        );
    }

    build_sync_context_routed_service(SERVICE_ENV, routes)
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
