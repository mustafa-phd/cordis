//! Built-in host service `postcard` RPC adapters for WASM plugins (`cordis:plugin@1.0.0`).

pub mod fs;
#[cfg(feature = "http")]
pub mod http;
pub mod kv;
#[cfg(feature = "server")]
pub mod server;
#[cfg(feature = "ssr")]
pub mod ssr;
#[cfg(feature = "timer")]
pub mod timer;

pub use fs::{WasmFsScope, fs_rpc_service};
#[cfg(feature = "http")]
pub use http::{WasmHttpPolicy, http_client_rpc_service_with_policy};
pub use kv::{KvStore, kv_rpc_service};
#[cfg(feature = "server")]
pub use server::{ServerRouteRegistry, WasmHttpBridge, server_rpc_service};
#[cfg(not(feature = "server"))]
#[derive(Clone, Default)]
pub struct ServerRouteRegistry;
#[cfg(not(feature = "server"))]
impl ServerRouteRegistry {
  pub fn new() -> Self {
    Self
  }
}
#[cfg(feature = "ssr")]
pub use ssr::{SsrBridge, ssr_rpc_service};
#[cfg(feature = "timer")]
pub use timer::timer_rpc_service;

use cordis_core::lock::{read, write};
use cordis_package_wasm::{
  EnvGetRequest, EnvGetResponse, EnvListResponse, LogRpcRequest, SERVICE_ENV, SERVICE_LOGGER, SERVICE_VARIABLES, VariableGetRequest, VariableGetResponse, VariableListKeysResponse,
  WasmRpcCallerContext, WasmRpcService, decode_postcard, encode_postcard,
};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};

pub fn encode_rpc<T: serde::Serialize + ?Sized>(val: &T) -> Result<Vec<u8>, String> {
  encode_postcard(val).map_err(|e| e.to_string())
}

pub fn decode_rpc<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
  decode_postcard(bytes).map_err(|e| e.to_string())
}

pub fn logger_rpc_service_with_sink<F>(sink: F) -> WasmRpcService
where
  F: Fn(LogRpcRequest) + Send + Sync + 'static,
{
  let sink = Arc::new(sink);
  WasmRpcService::new_sync(SERVICE_LOGGER, move |method, payload| {
    if method != "log" {
      return Err(format!("unknown logger method \"{method}\""));
    }
    let entry: LogRpcRequest = decode_rpc(&payload)?;
    sink(entry);
    encode_rpc(&())
  })
}

pub fn env_rpc_service<F>(allow: HashSet<String>, reader: F) -> WasmRpcService
where
  F: Fn(&str) -> Option<String> + Send + Sync + 'static,
{
  env_rpc_service_with_keys(allow, reader, Vec::new)
}

pub fn env_rpc_service_with_keys<F, K>(allow: HashSet<String>, reader: F, keys_provider: K) -> WasmRpcService
where
  F: Fn(&str) -> Option<String> + Send + Sync + 'static,
  K: Fn() -> Vec<String> + Send + Sync + 'static,
{
  let allow = Arc::new(allow);
  let reader = Arc::new(reader);
  let keys_provider = Arc::new(keys_provider);
  WasmRpcService::new_sync_with_context(SERVICE_ENV, move |caller, method, payload| match method {
    "get" => {
      let req: EnvGetRequest = decode_rpc(&payload)?;
      caller.check_env_key(&req.key)?;
      if !allow.is_empty() && !allow.contains(&req.key) {
        return Err(format!("env key {:?} is not in host allowlist", req.key));
      }
      encode_rpc(&EnvGetResponse { value: reader(&req.key) })
    }
    "list_keys" => {
      let mut keys: Vec<String> =
        if allow.is_empty() { keys_provider().into_iter().filter(|k| caller.is_env_key_allowed(k)).collect() } else { allow.iter().filter(|k| caller.is_env_key_allowed(k)).cloned().collect() };
      keys.sort();
      keys.dedup();
      encode_rpc(&EnvListResponse { keys })
    }
    other => Err(format!("unknown env method \"{other}\"")),
  })
}

pub fn env_rpc_service_process(allow: HashSet<String>) -> WasmRpcService {
  env_rpc_service_with_keys(allow, |k| std::env::var(k).ok(), || std::env::vars().map(|(k, _)| k).collect())
}

type VarProvider = Arc<dyn Fn(&WasmRpcCallerContext, &str) -> Option<String> + Send + Sync + 'static>;

#[derive(Clone, Default)]
pub struct VariablesStore {
  values: Arc<RwLock<HashMap<String, String>>>,
  provider: Option<VarProvider>,
}

impl VariablesStore {
  pub fn new() -> Self {
    Self::default()
  }

  pub fn with_provider<F>(mut self, provider: F) -> Self
  where
    F: Fn(&WasmRpcCallerContext, &str) -> Option<String> + Send + Sync + 'static,
  {
    self.provider = Some(Arc::new(provider));
    self
  }

  pub fn set(&self, key: impl Into<String>, value: impl Into<String>) {
    write(&self.values).insert(key.into(), value.into());
  }

  pub fn get(&self, caller: &WasmRpcCallerContext, key: &str) -> Option<String> {
    if let Some(v) = read(&self.values).get(key).cloned() {
      return Some(v);
    }
    self.provider.as_ref().and_then(|p| p(caller, key))
  }

  pub fn list_keys(&self, caller: &WasmRpcCallerContext) -> Vec<String> {
    let mut keys: Vec<String> = read(&self.values).keys().filter(|k| caller.is_variable_allowed(k)).cloned().collect();
    if let Some(allowed) = caller.allowed_variables() {
      for k in allowed {
        if !keys.contains(k) && self.provider.as_ref().is_some_and(|p| p(caller, k).is_some()) {
          keys.push(k.clone());
        }
      }
    }
    keys.sort();
    keys
  }
}

pub fn variables_rpc_service(store: VariablesStore) -> WasmRpcService {
  WasmRpcService::new_sync_with_context(SERVICE_VARIABLES, move |caller, method, payload| match method {
    "get" => {
      let req: VariableGetRequest = decode_rpc(&payload)?;
      caller.check_variable(&req.key)?;
      encode_rpc(&VariableGetResponse { value: store.get(caller, &req.key) })
    }
    "list_keys" => encode_rpc(&VariableListKeysResponse { keys: store.list_keys(caller) }),
    other => Err(format!("unknown variables method \"{other}\"")),
  })
}
