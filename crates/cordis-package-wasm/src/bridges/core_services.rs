use super::{decode_rpc_borrowed, encode_rpc_bounded};
use crate::WasmRpcService;
use crate::wire::services::env::EnvGetResponse;
use crate::wire::services::logger::LogEntry as LogRpcRequest;
use crate::wire::services::variables::{VariableGetResponse, VariableListKeysResponse};
use crate::wire::services::{SERVICE_ENV, SERVICE_LOGGER, SERVICE_VARIABLES};
use std::collections::HashSet;
use std::sync::Arc;

pub use crate::stores::VariablesStore;

#[derive(serde::Deserialize)]
struct BorrowedKeyReq<'a> {
  key: &'a str,
}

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
  let use_linear = sorted_keys.len() <= 16;
  let allow = Arc::new(allow);
  let reader = Arc::new(reader);
  WasmRpcService::new_sync_borrowed_with_context(SERVICE_ENV, move |caller, method, payload| {
    let max_bytes = caller.max_payload_bytes();
    match method {
      "get" => {
        let req: BorrowedKeyReq<'_> = decode_rpc_borrowed(payload, max_bytes)?;
        caller.check_env_key(req.key)?;
        let allowed = if use_linear { sorted_keys.iter().any(|k| k.len() == req.key.len() && k == req.key) } else { allow.contains(req.key) };
        if !allowed {
          return Err(format!("env key {:?} is not in host allowlist", req.key));
        }
        encode_rpc_bounded(&EnvGetResponse { value: reader(req.key) }, max_bytes)
      }
      "list_keys" => {
        let (): () = decode_rpc_borrowed(payload, max_bytes)?;
        let keys: Vec<&str> = sorted_keys.iter().filter(|k| caller.is_env_key_allowed(k)).map(String::as_str).collect();
        encode_rpc_bounded(&BorrowedEnvListResponse { keys }, max_bytes)
      }
      other => Err(format!("unknown env method \"{other}\"")),
    }
  })
}

pub fn variables_rpc_service(store: VariablesStore) -> WasmRpcService {
  WasmRpcService::new_sync_borrowed_with_context(SERVICE_VARIABLES, move |caller, method, payload| {
    let max_bytes = caller.max_payload_bytes();
    match method {
      "get" => {
        let req: BorrowedKeyReq<'_> = decode_rpc_borrowed(payload, max_bytes)?;
        caller.check_variable(req.key)?;
        encode_rpc_bounded(&VariableGetResponse { value: store.get(caller, req.key) }, max_bytes)
      }
      "list_keys" => {
        let (): () = decode_rpc_borrowed(payload, max_bytes)?;
        encode_rpc_bounded(&VariableListKeysResponse { keys: store.list_keys(caller) }, max_bytes)
      }
      other => Err(format!("unknown variables method \"{other}\"")),
    }
  })
}
