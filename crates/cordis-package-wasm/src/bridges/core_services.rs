use super::encode_rpc_bounded;
use crate::wire::services::env::{EnvGetRequest, EnvGetResponse};
use crate::wire::services::logger::LogEntry as LogRpcRequest;
use crate::wire::services::variables::{VariableGetRequest, VariableGetResponse, VariableListKeysResponse};
use crate::wire::services::{SERVICE_ENV, SERVICE_LOGGER, SERVICE_VARIABLES};
use crate::{WasmRpcCallerContext, WasmRpcService};
use cordis_core::lock::{read, write};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};

pub fn logger_rpc_service_with_sink<F>(sink: F) -> WasmRpcService
where
  F: Fn(LogRpcRequest) + Send + Sync + 'static,
{
  let sink = Arc::new(sink);
  WasmRpcService::new_sync_borrowed_with_context(SERVICE_LOGGER, move |caller, method, payload| {
    let max_bytes = caller.max_payload_bytes();
    rpc_dispatch! {
      "logger", method, payload, max_bytes;
      "log" (entry: LogRpcRequest) -> {
        sink(entry);
        Ok::<_, String>(())
      },
    }
  })
}

pub fn env_rpc_service_with_keys<F>(allow: HashSet<String>, reader: F) -> WasmRpcService
where
  F: Fn(&str) -> Option<String> + Send + Sync + 'static,
{
  #[derive(serde::Serialize)]
  struct BorrowedEnvListResponse<'a> {
    keys: Vec<&'a str>,
  }
  let mut sorted: Vec<String> = allow.iter().cloned().collect();
  sorted.sort();
  let sorted_keys: Arc<[String]> = sorted.into();
  let allow = Arc::new(allow);
  let reader = Arc::new(reader);
  WasmRpcService::new_sync_borrowed_with_context(SERVICE_ENV, move |caller, method, payload| {
    let max_bytes = caller.max_payload_bytes();
    rpc_dispatch! {
      "env", method, payload, max_bytes;
      "get" (req: EnvGetRequest) -> {
        caller.check_env_key(&req.key)?;
        if !allow.contains(&req.key) {
          return Err(format!("env key {:?} is not in host allowlist", req.key));
        }
        Ok::<_, String>(EnvGetResponse { value: reader(&req.key) })
      },
      "list_keys" () => {
        let keys: Vec<&str> = sorted_keys.iter().filter(|k| caller.is_env_key_allowed(k)).map(String::as_str).collect();
        encode_rpc_bounded(&BorrowedEnvListResponse { keys }, max_bytes)
      },
    }
  })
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
    let mut keys: std::collections::BTreeSet<String> = read(&self.values).keys().filter(|k| caller.is_variable_allowed(k)).cloned().collect();
    if let Some(allowed) = caller.allowed_variables() {
      for k in allowed {
        if !keys.contains(k) && self.provider.as_ref().is_some_and(|p| p(caller, k).is_some()) {
          keys.insert(k.clone());
        }
      }
    }
    keys.into_iter().collect()
  }
}

pub fn variables_rpc_service(store: VariablesStore) -> WasmRpcService {
  WasmRpcService::new_sync_borrowed_with_context(SERVICE_VARIABLES, move |caller, method, payload| {
    let max_bytes = caller.max_payload_bytes();
    rpc_dispatch! {
      "variables", method, payload, max_bytes;
      "get" (req: VariableGetRequest) -> {
        caller.check_variable(&req.key)?;
        Ok::<_, String>(VariableGetResponse { value: store.get(caller, &req.key) })
      },
      "list_keys" () -> Ok::<_, String>(VariableListKeysResponse { keys: store.list_keys(caller) }),
    }
  })
}
