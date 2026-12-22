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

    let get_env = {
        let allowed = Arc::clone(&allowed);
        let lookup = Arc::clone(&lookup);
        Arc::new(
            move |caller: &crate::host::WasmRpcCallerContext,
                  key: &str|
                  -> Result<Option<String>, String> {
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
            move |caller: &crate::host::WasmRpcCallerContext| -> Result<Vec<String>, String> {
                let mut keys: Vec<String> = allowed
                    .iter()
                    .filter(|key| caller.is_env_key_allowed(key))
                    .cloned()
                    .collect();
                keys.sort();
                Ok(keys)
            },
        )
    };

    let mut routes: HashMap<&'static str, SyncContextMethodFn> = HashMap::with_capacity(2);

    {
        let get_env = Arc::clone(&get_env);
        routes.insert(
            "get",
            Arc::new(move |caller, payload| {
                let req: EnvGetRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                let value = get_env(caller, &req.key)?;
                encode_postcard(&EnvGetResponse { value }).map_err(|err| err.to_string())
            }),
        );
    }

    {
        let list_env = Arc::clone(&list_env);
        routes.insert(
            "list",
            Arc::new(move |caller, payload| {
                decode_postcard::<()>(&payload).map_err(|err| err.to_string())?;
                let keys = list_env(caller)?;
                encode_postcard(&EnvListResponse { keys }).map_err(|err| err.to_string())
            }),
        );
    }

    build_sync_context_routed_service(SERVICE_ENV, routes).with_typed_env(
        move |caller, key| get_env(caller, key),
        move |caller| list_env(caller),
    )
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
