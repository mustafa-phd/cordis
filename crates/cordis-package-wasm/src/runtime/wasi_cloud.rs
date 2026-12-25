use super::store::{WasmStoreState, charge_host_call};
use crate::abi::WasmLogLevel;
use crate::stores::KvStore;
use crate::wire::services::kv::{KvCasResult, KvSetEntry};
use std::collections::HashMap;
use std::sync::Arc;
use wasmtime::component::{Linker, Resource, ResourceType};
use wasmtime_wasi::ResourceTable;

wasmtime::component::bindgen!({
  path: "wit/wasi-cloud",
  world: "wasi-cloud",
  with: {
    "wasi:keyvalue/store@0.2.0-draft.bucket": WasiKvBucket,
    "wasi:keyvalue/atomics@0.2.0-draft.cas": WasiKvCas,
    "wasi:keyvalue/store@0.2.0-draft2.bucket": WasiKvBucket,
    "wasi:keyvalue/atomics@0.2.0-draft2.cas": WasiKvCas,
  },
  imports: { default: trappable },
});

pub struct WasiKvBucket {
  store_name: String,
}

pub struct WasiKvCas {
  store_name: String,
  key: String,
  expected_version: Option<u64>,
  current_value: Option<Arc<[u8]>>,
}

#[derive(Clone, Copy)]
enum TrackedCloudResource {
  Bucket,
  Cas,
}

#[derive(Default)]
pub(super) struct WasiCloudResourceTracker {
  resources: HashMap<u32, TrackedCloudResource>,
}

impl WasiCloudResourceTracker {
  fn push_bucket(&mut self, table: &mut ResourceTable, val: WasiKvBucket) -> Result<Resource<WasiKvBucket>, wasmtime_wasi::ResourceTableError> {
    let res = table.push(val)?;
    self.resources.insert(res.rep(), TrackedCloudResource::Bucket);
    Ok(res)
  }

  fn push_cas(&mut self, table: &mut ResourceTable, val: WasiKvCas) -> Result<Resource<WasiKvCas>, wasmtime_wasi::ResourceTableError> {
    let res = table.push(val)?;
    self.resources.insert(res.rep(), TrackedCloudResource::Cas);
    Ok(res)
  }

  fn untrack(&mut self, rep: u32) {
    self.resources.remove(&rep);
  }

  /// Deletes only transient per-call `wasi:keyvalue` resources from `table`,
  /// preserving persistent WASI stdio and preopen handles.
  pub(super) fn reset(&mut self, table: &mut ResourceTable) {
    for (rep, kind) in self.resources.drain() {
      match kind {
        TrackedCloudResource::Bucket => {
          let _ = table.delete(Resource::<WasiKvBucket>::new_own(rep));
        }
        TrackedCloudResource::Cas => {
          let _ = table.delete(Resource::<WasiKvCas>::new_own(rep));
        }
      }
    }
  }
}

enum KvErr {
  NoSuchStore,
  AccessDenied,
  Other(String),
}

enum CasOutcome {
  Swapped,
  Failed(Resource<WasiKvCas>),
  StoreError(KvErr),
}

fn check_payload_len(state: &WasmStoreState, kind: &str, len: usize) -> Result<(), String> {
  let max = state.caller_context.max_payload_bytes();
  if len > max { Err(format!("{kind} ({len} bytes) exceeds maximum allowed ({max} bytes)")) } else { Ok(()) }
}

fn check_keys_payload(state: &WasmStoreState, keys: &[String]) -> Result<(), String> {
  let max = state.caller_context.max_payload_bytes();
  let mut total = 0usize;
  for k in keys {
    if k.len() > max {
      return Err(format!("kv key ({} bytes) exceeds maximum allowed ({max} bytes)", k.len()));
    }
    total = total.checked_add(k.len()).ok_or_else(|| format!("kv keys payload exceeds maximum allowed ({max} bytes)"))?;
    if total > max {
      return Err(format!("kv keys payload ({total} bytes) exceeds maximum allowed ({max} bytes)"));
    }
  }
  Ok(())
}

fn resolve_kv_bucket(state: &WasmStoreState, bucket: &Resource<WasiKvBucket>) -> wasmtime::Result<Result<(String, KvStore), KvErr>> {
  let store_name = state.wasi_table.get(bucket)?.store_name.clone();
  if state.caller_context.check_kv_store(&store_name).is_err() {
    return Ok(Err(KvErr::AccessDenied));
  }
  let Some(kv) = state.kv_store.clone() else {
    return Ok(Err(KvErr::NoSuchStore));
  };
  Ok(Ok((store_name, kv)))
}

fn config_get(state: &WasmStoreState, key: String) -> Result<Option<String>, String> {
  check_payload_len(state, "config key", key.len())?;
  state.caller_context.check_variable(&key)?;
  let Some(store) = state.variables_store.as_ref() else {
    return Err("variables store is not attached".to_owned());
  };
  let value = store.get(&state.caller_context, &key);
  if let Some(ref v) = value {
    check_payload_len(state, "config value", v.len())?;
  }
  Ok(value)
}

fn config_get_all(state: &WasmStoreState) -> Result<Vec<(String, String)>, String> {
  let Some(store) = state.variables_store.as_ref() else {
    return Err("variables store is not attached".to_owned());
  };
  let max = state.caller_context.max_payload_bytes();
  let keys = store.list_keys(&state.caller_context);
  let mut out = Vec::with_capacity(keys.len());
  let mut total = 0usize;
  for key in keys {
    if let Some(val) = store.get(&state.caller_context, &key) {
      let next_total = key.len().checked_add(val.len()).and_then(|n| total.checked_add(n)).ok_or_else(|| format!("config get-all payload exceeds maximum allowed ({max} bytes)"))?;
      if next_total > max {
        return Err(format!("config get-all payload ({next_total} bytes) exceeds maximum allowed ({max} bytes)"));
      }
      total = next_total;
      out.push((key, val));
    }
  }
  Ok(out)
}

fn kv_open(state: &mut WasmStoreState, identifier: String) -> Result<Resource<WasiKvBucket>, KvErr> {
  if let Err(err) = check_payload_len(state, "kv store identifier", identifier.len()) {
    return Err(KvErr::Other(err));
  }
  if state.caller_context.check_kv_store(&identifier).is_err() {
    return Err(KvErr::AccessDenied);
  }
  if state.kv_store.is_none() {
    return Err(KvErr::NoSuchStore);
  }
  state.wasi_cloud_resources.push_bucket(&mut state.wasi_table, WasiKvBucket { store_name: identifier }).map_err(|err| KvErr::Other(format!("WASI resource table limit exceeded: {err}")))
}

fn kv_bucket_get(state: &WasmStoreState, self_: &Resource<WasiKvBucket>, key: String) -> wasmtime::Result<Result<Option<Vec<u8>>, KvErr>> {
  if let Err(err) = check_payload_len(state, "kv key", key.len()) {
    return Ok(Err(KvErr::Other(err)));
  }
  let (store_name, kv) = match resolve_kv_bucket(state, self_)? {
    Ok(pair) => pair,
    Err(err) => return Ok(Err(err)),
  };
  let value = kv.get(&store_name, &key);
  if let Some(ref v) = value
    && let Err(err) = check_payload_len(state, "kv value", v.len())
  {
    return Ok(Err(KvErr::Other(err)));
  }
  Ok(Ok(value))
}

fn kv_bucket_set(state: &WasmStoreState, self_: &Resource<WasiKvBucket>, key: String, value: Vec<u8>) -> wasmtime::Result<Result<(), KvErr>> {
  if let Err(err) = check_payload_len(state, "kv key", key.len()) {
    return Ok(Err(KvErr::Other(err)));
  }
  if let Err(err) = check_payload_len(state, "kv value", value.len()) {
    return Ok(Err(KvErr::Other(err)));
  }
  let (store_name, kv) = match resolve_kv_bucket(state, self_)? {
    Ok(pair) => pair,
    Err(err) => return Ok(Err(err)),
  };
  Ok(kv.set(store_name, key, value, None).map_err(KvErr::Other))
}

fn kv_bucket_delete(state: &WasmStoreState, self_: &Resource<WasiKvBucket>, key: String) -> wasmtime::Result<Result<(), KvErr>> {
  if let Err(err) = check_payload_len(state, "kv key", key.len()) {
    return Ok(Err(KvErr::Other(err)));
  }
  let (store_name, kv) = match resolve_kv_bucket(state, self_)? {
    Ok(pair) => pair,
    Err(err) => return Ok(Err(err)),
  };
  let _ = kv.delete(&store_name, &key);
  Ok(Ok(()))
}

fn kv_bucket_exists(state: &WasmStoreState, self_: &Resource<WasiKvBucket>, key: String) -> wasmtime::Result<Result<bool, KvErr>> {
  if let Err(err) = check_payload_len(state, "kv key", key.len()) {
    return Ok(Err(KvErr::Other(err)));
  }
  let (store_name, kv) = match resolve_kv_bucket(state, self_)? {
    Ok(pair) => pair,
    Err(err) => return Ok(Err(err)),
  };
  Ok(Ok(kv.exists(&store_name, &key)))
}

type KvKeyPage = (Vec<String>, Option<String>);
type KvBatchValues = Vec<(String, Option<Arc<[u8]>>)>;

fn kv_bucket_list_keys(state: &WasmStoreState, self_: &Resource<WasiKvBucket>, cursor: Option<String>) -> wasmtime::Result<Result<KvKeyPage, KvErr>> {
  if let Some(ref c) = cursor
    && let Err(err) = check_payload_len(state, "kv cursor", c.len())
  {
    return Ok(Err(KvErr::Other(err)));
  }
  let (store_name, kv) = match resolve_kv_bucket(state, self_)? {
    Ok(pair) => pair,
    Err(err) => return Ok(Err(err)),
  };
  let max_bytes = state.caller_context.max_payload_bytes();
  Ok(kv.list_keys_page(&store_name, None, cursor.as_deref(), None, max_bytes).map(|p| (p.keys, p.next_cursor)).map_err(KvErr::Other))
}

fn kv_atomics_increment(state: &WasmStoreState, bucket: &Resource<WasiKvBucket>, key: String, delta: i64) -> wasmtime::Result<Result<i64, KvErr>> {
  if let Err(err) = check_payload_len(state, "kv key", key.len()) {
    return Ok(Err(KvErr::Other(err)));
  }
  let (store_name, kv) = match resolve_kv_bucket(state, bucket)? {
    Ok(pair) => pair,
    Err(err) => return Ok(Err(err)),
  };
  Ok(kv.increment(store_name, key, delta, None).map_err(KvErr::Other))
}

fn kv_cas_new(state: &mut WasmStoreState, bucket: &Resource<WasiKvBucket>, key: String) -> wasmtime::Result<Result<Resource<WasiKvCas>, KvErr>> {
  if let Err(err) = check_payload_len(state, "kv key", key.len()) {
    return Ok(Err(KvErr::Other(err)));
  }
  let (store_name, kv) = match resolve_kv_bucket(state, bucket)? {
    Ok(pair) => pair,
    Err(err) => return Ok(Err(err)),
  };
  let entry = kv.get_versioned_shared(&store_name, &key);
  if let Some((ref value, _)) = entry
    && let Err(err) = check_payload_len(state, "kv value", value.len())
  {
    return Ok(Err(KvErr::Other(err)));
  }
  let (current_value, expected_version) = match entry {
    Some((value, version)) => (Some(value), Some(version)),
    None => (None, None),
  };
  let cas = WasiKvCas { store_name, key, expected_version, current_value };
  match state.wasi_cloud_resources.push_cas(&mut state.wasi_table, cas) {
    Ok(res) => Ok(Ok(res)),
    Err(err) => Ok(Err(KvErr::Other(format!("WASI resource table limit exceeded: {err}")))),
  }
}

fn kv_cas_current(state: &WasmStoreState, self_: &Resource<WasiKvCas>) -> wasmtime::Result<Result<Option<Vec<u8>>, KvErr>> {
  Ok(Ok(state.wasi_table.get(self_)?.current_value.as_deref().map(<[u8]>::to_vec)))
}

fn kv_cas_swap(state: &mut WasmStoreState, cas_res: Resource<WasiKvCas>, value: Vec<u8>) -> wasmtime::Result<CasOutcome> {
  state.wasi_cloud_resources.untrack(cas_res.rep());
  let cas = state.wasi_table.delete(cas_res)?;
  if let Err(err) = check_payload_len(state, "kv value", value.len()) {
    return Ok(CasOutcome::StoreError(KvErr::Other(err)));
  }
  if state.caller_context.check_kv_store(&cas.store_name).is_err() {
    return Ok(CasOutcome::StoreError(KvErr::AccessDenied));
  }
  let Some(kv) = state.kv_store.clone() else {
    return Ok(CasOutcome::StoreError(KvErr::NoSuchStore));
  };
  match kv.compare_and_swap(cas.store_name.clone(), cas.key.clone(), cas.expected_version, value, None) {
    Ok(KvCasResult::Swapped { .. }) => Ok(CasOutcome::Swapped),
    Ok(KvCasResult::Conflict { .. }) => {
      let latest = kv.get_versioned_shared(&cas.store_name, &cas.key);
      if let Some((ref value, _)) = latest
        && let Err(err) = check_payload_len(state, "kv value", value.len())
      {
        return Ok(CasOutcome::StoreError(KvErr::Other(err)));
      }
      let (current_value, expected_version) = match latest {
        Some((value, version)) => (Some(value), Some(version)),
        None => (None, None),
      };
      let next_cas = WasiKvCas { store_name: cas.store_name, key: cas.key, expected_version, current_value };
      match state.wasi_cloud_resources.push_cas(&mut state.wasi_table, next_cas) {
        Ok(res) => Ok(CasOutcome::Failed(res)),
        Err(err) => Ok(CasOutcome::StoreError(KvErr::Other(format!("WASI resource table limit exceeded: {err}")))),
      }
    }
    Err(err) => Ok(CasOutcome::StoreError(KvErr::Other(err))),
  }
}

fn kv_batch_get_many_raw(state: &WasmStoreState, bucket: &Resource<WasiKvBucket>, keys: Vec<String>) -> wasmtime::Result<Result<KvBatchValues, KvErr>> {
  if let Err(err) = check_keys_payload(state, &keys) {
    return Ok(Err(KvErr::Other(err)));
  }
  let (store_name, kv) = match resolve_kv_bucket(state, bucket)? {
    Ok(pair) => pair,
    Err(err) => return Ok(Err(err)),
  };
  let max_bytes = state.caller_context.max_payload_bytes();
  let values = match kv.get_many_bounded(&store_name, &keys, max_bytes) {
    Ok(v) => v,
    Err(err) => return Ok(Err(KvErr::Other(err))),
  };
  Ok(Ok(keys.into_iter().zip(values).collect()))
}

fn kv_batch_set_many(state: &WasmStoreState, bucket: &Resource<WasiKvBucket>, key_values: Vec<(String, Vec<u8>)>) -> wasmtime::Result<Result<(), KvErr>> {
  let max = state.caller_context.max_payload_bytes();
  let mut total = 0usize;
  for (k, v) in &key_values {
    if let Err(err) = check_payload_len(state, "kv key", k.len()) {
      return Ok(Err(KvErr::Other(err)));
    }
    if let Err(err) = check_payload_len(state, "kv value", v.len()) {
      return Ok(Err(KvErr::Other(err)));
    }
    let Some(next_total) = k.len().checked_add(v.len()).and_then(|n| total.checked_add(n)) else {
      return Ok(Err(KvErr::Other(format!("kv set-many payload exceeds maximum allowed ({max} bytes)"))));
    };
    if next_total > max {
      return Ok(Err(KvErr::Other(format!("kv set-many payload ({next_total} bytes) exceeds maximum allowed ({max} bytes)"))));
    }
    total = next_total;
  }
  let (store_name, kv) = match resolve_kv_bucket(state, bucket)? {
    Ok(pair) => pair,
    Err(err) => return Ok(Err(err)),
  };
  let entries: Vec<KvSetEntry> = key_values.into_iter().map(|(key, value)| KvSetEntry { key, value, ttl_ms: None }).collect();
  Ok(kv.set_many(store_name, entries, Some(max)).map_err(KvErr::Other))
}

fn kv_batch_delete_many(state: &WasmStoreState, bucket: &Resource<WasiKvBucket>, keys: Vec<String>) -> wasmtime::Result<Result<(), KvErr>> {
  if let Err(err) = check_keys_payload(state, &keys) {
    return Ok(Err(KvErr::Other(err)));
  }
  let (store_name, kv) = match resolve_kv_bucket(state, bucket)? {
    Ok(pair) => pair,
    Err(err) => return Ok(Err(err)),
  };
  Ok(kv.delete_many(&store_name, &keys).map(|_| ()).map_err(KvErr::Other))
}

macro_rules! impl_config_store {
  ($pkg:ident) => {
    impl wasi::$pkg::store::Host for WasmStoreState {
      fn get(&mut self, key: String) -> wasmtime::Result<Result<Option<String>, wasi::$pkg::store::Error>> {
        Ok(config_get(self, key).map_err(wasi::$pkg::store::Error::Upstream))
      }

      fn get_all(&mut self) -> wasmtime::Result<Result<Vec<(String, String)>, wasi::$pkg::store::Error>> {
        Ok(config_get_all(self).map_err(wasi::$pkg::store::Error::Upstream))
      }
    }
  };
}

impl_config_store!(config0_2_0_draft_2024_09_27);
impl_config_store!(config0_2_0_rc_1);

macro_rules! impl_keyvalue_core {
  ($pkg:ident) => {
    impl From<KvErr> for wasi::$pkg::store::Error {
      fn from(err: KvErr) -> Self {
        match err {
          KvErr::NoSuchStore => Self::NoSuchStore,
          KvErr::AccessDenied => Self::AccessDenied,
          KvErr::Other(msg) => Self::Other(msg),
        }
      }
    }

    impl wasi::$pkg::store::Host for WasmStoreState {
      fn open(&mut self, identifier: String) -> wasmtime::Result<Result<Resource<WasiKvBucket>, wasi::$pkg::store::Error>> {
        Ok(kv_open(self, identifier).map_err(Into::into))
      }
    }

    impl wasi::$pkg::store::HostBucket for WasmStoreState {
      fn get(&mut self, self_: Resource<WasiKvBucket>, key: String) -> wasmtime::Result<Result<Option<Vec<u8>>, wasi::$pkg::store::Error>> {
        Ok(kv_bucket_get(self, &self_, key)?.map_err(Into::into))
      }

      fn set(&mut self, self_: Resource<WasiKvBucket>, key: String, value: Vec<u8>) -> wasmtime::Result<Result<(), wasi::$pkg::store::Error>> {
        Ok(kv_bucket_set(self, &self_, key, value)?.map_err(Into::into))
      }

      fn delete(&mut self, self_: Resource<WasiKvBucket>, key: String) -> wasmtime::Result<Result<(), wasi::$pkg::store::Error>> {
        Ok(kv_bucket_delete(self, &self_, key)?.map_err(Into::into))
      }

      fn exists(&mut self, self_: Resource<WasiKvBucket>, key: String) -> wasmtime::Result<Result<bool, wasi::$pkg::store::Error>> {
        Ok(kv_bucket_exists(self, &self_, key)?.map_err(Into::into))
      }

      fn list_keys(&mut self, self_: Resource<WasiKvBucket>, cursor: Option<String>) -> wasmtime::Result<Result<wasi::$pkg::store::KeyResponse, wasi::$pkg::store::Error>> {
        Ok(kv_bucket_list_keys(self, &self_, cursor)?.map(|(keys, cursor)| wasi::$pkg::store::KeyResponse { keys, cursor }).map_err(Into::into))
      }

      fn drop(&mut self, rep: Resource<WasiKvBucket>) -> wasmtime::Result<()> {
        self.wasi_cloud_resources.untrack(rep.rep());
        let _ = self.wasi_table.delete(rep)?;
        Ok(())
      }
    }

    impl wasi::$pkg::atomics::Host for WasmStoreState {
      fn increment(&mut self, bucket: Resource<WasiKvBucket>, key: String, delta: i64) -> wasmtime::Result<Result<i64, wasi::$pkg::store::Error>> {
        Ok(kv_atomics_increment(self, &bucket, key, delta)?.map_err(Into::into))
      }

      fn swap(&mut self, cas: Resource<WasiKvCas>, value: Vec<u8>) -> wasmtime::Result<Result<(), wasi::$pkg::atomics::CasError>> {
        Ok(match kv_cas_swap(self, cas, value)? {
          CasOutcome::Swapped => Ok(()),
          CasOutcome::Failed(next_cas) => Err(wasi::$pkg::atomics::CasError::CasFailed(next_cas)),
          CasOutcome::StoreError(err) => Err(wasi::$pkg::atomics::CasError::StoreError(err.into())),
        })
      }
    }

    impl wasi::$pkg::atomics::HostCas for WasmStoreState {
      fn new(&mut self, bucket: Resource<WasiKvBucket>, key: String) -> wasmtime::Result<Result<Resource<WasiKvCas>, wasi::$pkg::store::Error>> {
        Ok(kv_cas_new(self, &bucket, key)?.map_err(Into::into))
      }

      fn current(&mut self, self_: Resource<WasiKvCas>) -> wasmtime::Result<Result<Option<Vec<u8>>, wasi::$pkg::store::Error>> {
        Ok(kv_cas_current(self, &self_)?.map_err(Into::into))
      }

      fn drop(&mut self, rep: Resource<WasiKvCas>) -> wasmtime::Result<()> {
        self.wasi_cloud_resources.untrack(rep.rep());
        let _ = self.wasi_table.delete(rep)?;
        Ok(())
      }
    }
  };
}

impl_keyvalue_core!(keyvalue0_2_0_draft);
impl_keyvalue_core!(keyvalue0_2_0_draft2);

impl wasi::keyvalue0_2_0_draft::batch::Host for WasmStoreState {
  fn get_many(&mut self, bucket: Resource<WasiKvBucket>, keys: Vec<String>) -> wasmtime::Result<Result<Vec<Option<(String, Vec<u8>)>>, wasi::keyvalue0_2_0_draft::store::Error>> {
    Ok(kv_batch_get_many_raw(self, &bucket, keys)?.map(|items| items.into_iter().map(|(k, v)| v.map(|b| (k, b.to_vec()))).collect()).map_err(Into::into))
  }

  fn set_many(&mut self, bucket: Resource<WasiKvBucket>, key_values: Vec<(String, Vec<u8>)>) -> wasmtime::Result<Result<(), wasi::keyvalue0_2_0_draft::store::Error>> {
    Ok(kv_batch_set_many(self, &bucket, key_values)?.map_err(Into::into))
  }

  fn delete_many(&mut self, bucket: Resource<WasiKvBucket>, keys: Vec<String>) -> wasmtime::Result<Result<(), wasi::keyvalue0_2_0_draft::store::Error>> {
    Ok(kv_batch_delete_many(self, &bucket, keys)?.map_err(Into::into))
  }
}

impl wasi::keyvalue0_2_0_draft2::batch::Host for WasmStoreState {
  fn get_many(&mut self, bucket: Resource<WasiKvBucket>, keys: Vec<String>) -> wasmtime::Result<Result<Vec<(String, Option<Vec<u8>>)>, wasi::keyvalue0_2_0_draft2::store::Error>> {
    Ok(kv_batch_get_many_raw(self, &bucket, keys)?.map(|items| items.into_iter().map(|(k, v)| (k, v.map(|b| b.to_vec()))).collect()).map_err(Into::into))
  }

  fn set_many(&mut self, bucket: Resource<WasiKvBucket>, key_values: Vec<(String, Vec<u8>)>) -> wasmtime::Result<Result<(), wasi::keyvalue0_2_0_draft2::store::Error>> {
    Ok(kv_batch_set_many(self, &bucket, key_values)?.map_err(Into::into))
  }

  fn delete_many(&mut self, bucket: Resource<WasiKvBucket>, keys: Vec<String>) -> wasmtime::Result<Result<(), wasi::keyvalue0_2_0_draft2::store::Error>> {
    Ok(kv_batch_delete_many(self, &bucket, keys)?.map_err(Into::into))
  }
}

impl wasi::logging::logging::Host for WasmStoreState {
  fn log(&mut self, level: wasi::logging::logging::Level, context: String, message: String) -> wasmtime::Result<()> {
    let Some(sink) = self.log_sink.as_ref() else {
      return Ok(());
    };
    let max_bytes = self.max_stdio_line_bytes.min(self.caller_context.max_payload_bytes());
    if max_bytes == 0 {
      return Ok(());
    }
    use wasi::logging::logging::Level as L;
    let mapped = match level {
      L::Trace => WasmLogLevel::Trace,
      L::Debug => WasmLogLevel::Debug,
      L::Info => WasmLogLevel::Info,
      L::Warn => WasmLogLevel::Warn,
      L::Error | L::Critical => WasmLogLevel::Error,
    };
    let plugin_name = self.plugin_name();
    if context.is_empty() {
      let bounded = &message[..message.floor_char_boundary(max_bytes)];
      sink(plugin_name, mapped, bounded);
    } else {
      let ctx_part = &context[..context.floor_char_boundary(max_bytes)];
      let msg_part = &message[..message.floor_char_boundary(max_bytes)];
      let formatted = format!("[{ctx_part}] {msg_part}");
      let bounded = &formatted[..formatted.floor_char_boundary(max_bytes)];
      sink(plugin_name, mapped, bounded);
    }
    Ok(())
  }
}

macro_rules! link_config_store {
  ($linker:expr, $iface:literal, $pkg:ident) => {{
    use wasi::$pkg::store::{Error, Host};
    let mut inst = $linker.instance($iface)?;
    inst.func_wrap("get", |mut store, (key,): (String,)| {
      if let Err(err) = charge_host_call(&mut store, concat!($iface, ".get"))? {
        return Ok((Err(Error::Upstream(err)),));
      }
      Ok((<WasmStoreState as Host>::get(store.data_mut(), key)?,))
    })?;
    inst.func_wrap("get-all", |mut store, (): ()| {
      if let Err(err) = charge_host_call(&mut store, concat!($iface, ".get-all"))? {
        return Ok((Err(Error::Upstream(err)),));
      }
      Ok((<WasmStoreState as Host>::get_all(store.data_mut())?,))
    })?;
  }};
}

macro_rules! link_keyvalue_pkg {
  ($linker:expr, $ver:literal, $pkg:ident) => {{
    {
      use wasi::$pkg::store::{Error, Host, HostBucket};
      let mut inst = $linker.instance(concat!("wasi:keyvalue/store@", $ver))?;
      inst.resource("bucket", ResourceType::host::<WasiKvBucket>(), |mut store, rep| <WasmStoreState as HostBucket>::drop(store.data_mut(), Resource::new_own(rep)))?;
      inst.func_wrap("open", |mut store, (id,): (String,)| {
        if let Err(err) = charge_host_call(&mut store, concat!("wasi:keyvalue/store@", $ver, ".open"))? {
          return Ok((Err(Error::Other(err)),));
        }
        Ok((<WasmStoreState as Host>::open(store.data_mut(), id)?,))
      })?;
      inst.func_wrap("[method]bucket.get", |mut store, (b, key): (Resource<WasiKvBucket>, String)| {
        if let Err(err) = charge_host_call(&mut store, concat!("wasi:keyvalue/store@", $ver, ".bucket.get"))? {
          return Ok((Err(Error::Other(err)),));
        }
        Ok((<WasmStoreState as HostBucket>::get(store.data_mut(), b, key)?,))
      })?;
      inst.func_wrap("[method]bucket.set", |mut store, (b, key, val): (Resource<WasiKvBucket>, String, Vec<u8>)| {
        if let Err(err) = charge_host_call(&mut store, concat!("wasi:keyvalue/store@", $ver, ".bucket.set"))? {
          return Ok((Err(Error::Other(err)),));
        }
        Ok((<WasmStoreState as HostBucket>::set(store.data_mut(), b, key, val)?,))
      })?;
      inst.func_wrap("[method]bucket.delete", |mut store, (b, key): (Resource<WasiKvBucket>, String)| {
        if let Err(err) = charge_host_call(&mut store, concat!("wasi:keyvalue/store@", $ver, ".bucket.delete"))? {
          return Ok((Err(Error::Other(err)),));
        }
        Ok((<WasmStoreState as HostBucket>::delete(store.data_mut(), b, key)?,))
      })?;
      inst.func_wrap("[method]bucket.exists", |mut store, (b, key): (Resource<WasiKvBucket>, String)| {
        if let Err(err) = charge_host_call(&mut store, concat!("wasi:keyvalue/store@", $ver, ".bucket.exists"))? {
          return Ok((Err(Error::Other(err)),));
        }
        Ok((<WasmStoreState as HostBucket>::exists(store.data_mut(), b, key)?,))
      })?;
      inst.func_wrap("[method]bucket.list-keys", |mut store, (b, cursor): (Resource<WasiKvBucket>, Option<String>)| {
        if let Err(err) = charge_host_call(&mut store, concat!("wasi:keyvalue/store@", $ver, ".bucket.list-keys"))? {
          return Ok((Err(Error::Other(err)),));
        }
        Ok((<WasmStoreState as HostBucket>::list_keys(store.data_mut(), b, cursor)?,))
      })?;
    }
    {
      use wasi::$pkg::atomics::{CasError, Host, HostCas};
      use wasi::$pkg::store::Error;
      let mut inst = $linker.instance(concat!("wasi:keyvalue/atomics@", $ver))?;
      inst.resource("cas", ResourceType::host::<WasiKvCas>(), |mut store, rep| <WasmStoreState as HostCas>::drop(store.data_mut(), Resource::new_own(rep)))?;
      inst.func_wrap("increment", |mut store, (b, key, delta): (Resource<WasiKvBucket>, String, i64)| {
        if let Err(err) = charge_host_call(&mut store, concat!("wasi:keyvalue/atomics@", $ver, ".increment"))? {
          return Ok((Err(Error::Other(err)),));
        }
        Ok((<WasmStoreState as Host>::increment(store.data_mut(), b, key, delta)?,))
      })?;
      inst.func_wrap("swap", |mut store, (cas, val): (Resource<WasiKvCas>, Vec<u8>)| {
        if let Err(err) = charge_host_call(&mut store, concat!("wasi:keyvalue/atomics@", $ver, ".swap"))? {
          let data = store.data_mut();
          data.wasi_cloud_resources.untrack(cas.rep());
          let _ = data.wasi_table.delete(cas);
          return Ok((Err(CasError::StoreError(Error::Other(err))),));
        }
        Ok((<WasmStoreState as Host>::swap(store.data_mut(), cas, val)?,))
      })?;
      inst.func_wrap("[static]cas.new", |mut store, (b, key): (Resource<WasiKvBucket>, String)| {
        if let Err(err) = charge_host_call(&mut store, concat!("wasi:keyvalue/atomics@", $ver, ".cas.new"))? {
          return Ok((Err(Error::Other(err)),));
        }
        Ok((<WasmStoreState as HostCas>::new(store.data_mut(), b, key)?,))
      })?;
      inst.func_wrap("[method]cas.current", |mut store, (cas,): (Resource<WasiKvCas>,)| {
        if let Err(err) = charge_host_call(&mut store, concat!("wasi:keyvalue/atomics@", $ver, ".cas.current"))? {
          return Ok((Err(Error::Other(err)),));
        }
        Ok((<WasmStoreState as HostCas>::current(store.data_mut(), cas)?,))
      })?;
    }
    {
      use wasi::$pkg::batch::Host;
      use wasi::$pkg::store::Error;
      let mut inst = $linker.instance(concat!("wasi:keyvalue/batch@", $ver))?;
      inst.func_wrap("get-many", |mut store, (b, keys): (Resource<WasiKvBucket>, Vec<String>)| {
        if let Err(err) = charge_host_call(&mut store, concat!("wasi:keyvalue/batch@", $ver, ".get-many"))? {
          return Ok((Err(Error::Other(err)),));
        }
        Ok((<WasmStoreState as Host>::get_many(store.data_mut(), b, keys)?,))
      })?;
      inst.func_wrap("set-many", |mut store, (b, kvs): (Resource<WasiKvBucket>, Vec<(String, Vec<u8>)>)| {
        if let Err(err) = charge_host_call(&mut store, concat!("wasi:keyvalue/batch@", $ver, ".set-many"))? {
          return Ok((Err(Error::Other(err)),));
        }
        Ok((<WasmStoreState as Host>::set_many(store.data_mut(), b, kvs)?,))
      })?;
      inst.func_wrap("delete-many", |mut store, (b, keys): (Resource<WasiKvBucket>, Vec<String>)| {
        if let Err(err) = charge_host_call(&mut store, concat!("wasi:keyvalue/batch@", $ver, ".delete-many"))? {
          return Ok((Err(Error::Other(err)),));
        }
        Ok((<WasmStoreState as Host>::delete_many(store.data_mut(), b, keys)?,))
      })?;
    }
  }};
}

pub(super) fn add_to_linker(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  link_config_store!(linker, "wasi:config/store@0.2.0-draft-2024-09-27", config0_2_0_draft_2024_09_27);
  link_config_store!(linker, "wasi:config/store@0.2.0-rc.1", config0_2_0_rc_1);
  link_keyvalue_pkg!(linker, "0.2.0-draft", keyvalue0_2_0_draft);
  link_keyvalue_pkg!(linker, "0.2.0-draft2", keyvalue0_2_0_draft2);
  {
    use wasi::logging::logging::{Host, Level};
    let mut inst = linker.instance("wasi:logging/logging@0.1.0-draft")?;
    inst.func_wrap("log", |mut store, (level, context, message): (Level, String, String)| {
      if charge_host_call(&mut store, "wasi:logging/logging@0.1.0-draft.log")?.is_ok() {
        <WasmStoreState as Host>::log(store.data_mut(), level, context, message)?;
      }
      Ok(())
    })?;
  }
  Ok(())
}
