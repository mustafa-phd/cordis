use super::{check_canonical_str_frame, decode_rpc_borrowed, encode_rpc_bounded};
use crate::WasmRpcService;
pub use crate::stores::VariablesStore;
use crate::{
  wire::services::env::{EnvGetRequestRef, EnvGetResponseRef, EnvListResponseRef},
  wire::services::logger::LogEntry as LogRpcRequest,
  wire::services::variables::{VariableGetRequestRef, VariableGetResponseRef, VariableListKeysResponse},
  wire::services::{SERVICE_ENV, SERVICE_LOGGER, SERVICE_VARIABLES},
};
use std::{collections::HashSet, sync::Arc};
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
      }
    }
  })
}
pub fn env_rpc_service_with_keys<F>(allow: HashSet<String>, reader: F) -> WasmRpcService
where
  F: Fn(&str) -> Option<String> + Send + Sync + 'static,
{
  let mut sorted: Vec<String> = allow.iter().cloned().collect();
  sorted.sort();
  let sorted_keys: Arc<[String]> = sorted.into();
  let (allow, reader) = (Arc::new(allow), Arc::new(reader));
  WasmRpcService::new_sync_borrowed_with_context(SERVICE_ENV, move |caller, method, payload| {
    let max_bytes = caller.max_payload_bytes();
    match method {
      "get" => {
        let req: EnvGetRequestRef<'_> = decode_rpc_borrowed(payload, max_bytes)?;
        check_canonical_str_frame(payload.len(), &[req.key])?;
        caller.check_env_key(req.key)?;
        if !allow.contains(req.key) {
          return Err(format!("env key {:?} is not in host allowlist", req.key));
        }
        let value = reader(req.key);
        encode_rpc_bounded(&EnvGetResponseRef { value: value.as_deref() }, max_bytes)
      }
      "list_keys" => {
        let (): () = decode_rpc_borrowed(payload, max_bytes)?;
        let keys: Vec<&str> = sorted_keys.iter().filter(|k| caller.is_env_key_allowed(k)).map(String::as_str).collect();
        encode_rpc_bounded(&EnvListResponseRef { keys: &keys }, max_bytes)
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
        let req: VariableGetRequestRef<'_> = decode_rpc_borrowed(payload, max_bytes)?;
        check_canonical_str_frame(payload.len(), &[req.key])?;
        caller.check_variable(req.key)?;
        let value = store.get(caller, req.key);
        encode_rpc_bounded(&VariableGetResponseRef { value: value.as_deref() }, max_bytes)
      }
      "list_keys" => {
        let (): () = decode_rpc_borrowed(payload, max_bytes)?;
        encode_rpc_bounded(&VariableListKeysResponse { keys: store.list_keys(caller) }, max_bytes)
      }
      other => Err(format!("unknown variables method \"{other}\"")),
    }
  })
}
