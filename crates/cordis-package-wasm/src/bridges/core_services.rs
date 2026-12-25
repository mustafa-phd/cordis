use super::{decode_rpc_borrowed, encode_rpc_bounded};
use crate::WasmRpcService;
use crate::stores::postcard_varint_len;
use crate::wire::services::env::EnvGetResponse;
use crate::wire::services::logger::LogEntry as LogRpcRequest;
use crate::wire::services::variables::VariableListKeysResponse;
use crate::wire::services::{SERVICE_ENV, SERVICE_LOGGER, SERVICE_VARIABLES};
use std::collections::HashSet;
use std::sync::Arc;

pub use crate::stores::VariablesStore;

#[derive(serde::Deserialize)]
struct BorrowedKeyReq<'a> {
  key: &'a str,
}

#[inline]
fn decode_single_key_req(payload: &[u8], max_bytes: usize) -> Result<&str, String> {
  if payload.len() <= max_bytes
    && let Some(&first) = payload.first()
    && first < 0x80
  {
    let len = first as usize;
    if payload.len() == 1 + len
      && let Ok(s) = std::str::from_utf8(&payload[1..])
    {
      return Ok(s);
    }
  }
  let req: BorrowedKeyReq<'_> = decode_rpc_borrowed(payload, max_bytes)?;
  Ok(req.key)
}

#[inline]
fn encode_opt_str_bounded(val: Option<&str>, max_bytes: usize) -> Result<Vec<u8>, String> {
  match val {
    None => {
      if max_bytes < 1 {
        return encode_rpc_bounded(&EnvGetResponse { value: None }, max_bytes);
      }
      Ok(vec![0u8])
    }
    Some(s) => {
      let bytes = s.as_bytes();
      let mut len = bytes.len();
      let total = 1usize.saturating_add(postcard_varint_len(len)).saturating_add(len);
      if total > max_bytes {
        return encode_rpc_bounded(&EnvGetResponse { value: Some(s.to_owned()) }, max_bytes);
      }
      let mut out = Vec::with_capacity(total);
      out.push(1u8);
      while len >= 0x80 {
        out.push((len as u8 & 0x7f) | 0x80);
        len >>= 7;
      }
      out.push(len as u8);
      out.extend_from_slice(bytes);
      Ok(out)
    }
  }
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
        let key = decode_single_key_req(payload, max_bytes)?;
        caller.check_env_key(key)?;
        let allowed = if use_linear { sorted_keys.iter().any(|k| k.len() == key.len() && k == key) } else { allow.contains(key) };
        if !allowed {
          return Err(format!("env key {key:?} is not in host allowlist"));
        }
        let value = reader(key);
        encode_opt_str_bounded(value.as_deref(), max_bytes)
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
        let key = decode_single_key_req(payload, max_bytes)?;
        caller.check_variable(key)?;
        let value = store.get(caller, key);
        encode_opt_str_bounded(value.as_deref(), max_bytes)
      }
      "list_keys" => {
        let (): () = decode_rpc_borrowed(payload, max_bytes)?;
        encode_rpc_bounded(&VariableListKeysResponse { keys: store.list_keys(caller) }, max_bytes)
      }
      other => Err(format!("unknown variables method \"{other}\"")),
    }
  })
}
