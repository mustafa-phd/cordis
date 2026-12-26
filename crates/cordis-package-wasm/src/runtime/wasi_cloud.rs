use super::store::{WasmStoreState, charge_host_call};
use crate::{
  abi::WasmLogLevel,
  stores::KvStore,
  wire::services::kv::{KvCasResult, KvSetEntry},
};
use std::sync::Arc;
use wasmtime::component::{Linker, Resource, ResourceType, WasmList, WasmStr};
use wasmtime_wasi::ResourceTable;
wasmtime::component::bindgen!({
  path: "wit/wasi-cloud",
  world: "wasi-cloud",
  with: {
    "wasi:keyvalue/store@0.2.0-draft.bucket": WasiKvBucket,
    "wasi:keyvalue/atomics@0.2.0-draft.cas": WasiKvCas,
    "wasi:keyvalue/store@0.2.0-draft2.bucket": WasiKvBucket,
    "wasi:keyvalue/atomics@0.2.0-draft2.cas": WasiKvCas
  },
  imports: { default: trappable },
});
pub struct WasiKvBucket {
  store_name: String,
}
def_struct! { pub struct WasiKvCas { store_name: String, key: String, expected_version: Option<u64>, current_value: Option<Arc<[u8]>>, } }
#[derive(Default)]
pub(super) struct WasiCloudResourceTracker {
  live_handles: usize,
}
impl WasiCloudResourceTracker {
  #[inline]
  pub(super) fn live_handles(&self) -> usize {
    self.live_handles
  }
  fn push<T: 'static + Send>(&mut self, table: &mut ResourceTable, val: T) -> Result<Resource<T>, wasmtime_wasi::ResourceTableError> {
    let res = table.push(val)?;
    self.live_handles = self.live_handles.saturating_add(1);
    Ok(res)
  }
  #[inline]
  fn dec(&mut self) {
    self.live_handles = self.live_handles.saturating_sub(1);
  }
}
def_enum! { enum KvErr { NoSuchStore, AccessDenied, Other(String), } }
def_enum! { enum CasOutcome { Swapped, Failed(Resource<WasiKvCas>), StoreError(KvErr), } }
fn check_payload_len(state: &WasmStoreState, kind: &str, len: usize) -> Result<(), String> {
  let max = state.caller_context.max_payload_bytes();
  if len > max { Err(format!("{kind} ({len} bytes) exceeds maximum allowed ({max} bytes)")) } else { Ok(()) }
}
methods! { fn check_kv_len(state: &WasmStoreState, kind: &str, len: usize) -> Result<(), KvErr> => check_payload_len(state, kind, len).map_err(KvErr::Other); }
fn check_keys_payload(state: &WasmStoreState, keys: &[String]) -> Result<(), KvErr> {
  let max = state.caller_context.max_payload_bytes();
  let mut total = 0usize;
  for k in keys {
    check_kv_len(state, "kv key", k.len())?;
    total = total.checked_add(k.len()).ok_or_else(|| KvErr::Other(format!("kv keys payload exceeds maximum allowed ({max} bytes)")))?;
    bail_if!(total > max, Err(KvErr::Other(format!("kv keys payload ({total} bytes) exceeds maximum allowed ({max} bytes)"))));
  }
  Ok(())
}
macro_rules! try_kv {
  ($e:expr) => {
    match $e {
      Ok(v) => v,
      Err(err) => return Ok(Err(err)),
    }
  };
}
fn push_cas_resource(state: &mut WasmStoreState, store_name: String, key: String, kv: &KvStore) -> Result<Resource<WasiKvCas>, KvErr> {
  let entry = kv.get_versioned_shared(&store_name, &key);
  when!(let Some((ref value, _)) = entry => check_kv_len(state, "kv value", value.len())?);
  let (current_value, expected_version) = entry.map_or((None, None), |(v, ver)| (Some(v), Some(ver)));
  state
    .wasi_cloud_resources
    .push(&mut state.wasi_table, WasiKvCas { store_name, key, expected_version, current_value })
    .map_err(|err| KvErr::Other(format!("WASI resource table limit exceeded: {err}")))
}
fn resolve_kv_bucket_ref<'a>(state: &'a WasmStoreState, bucket: &Resource<WasiKvBucket>) -> wasmtime::Result<Result<(&'a str, &'a KvStore), KvErr>> {
  let store_name = state.wasi_table.get(bucket)?.store_name.as_str();
  bail_if!(state.caller_context.check_kv_store(store_name).is_err(), Ok(Err(KvErr::AccessDenied)));
  Ok(state.kv_store.as_ref().map(|kv| (store_name, kv)).ok_or(KvErr::NoSuchStore))
}
fn resolve_kv_bucket(state: &WasmStoreState, bucket: &Resource<WasiKvBucket>) -> wasmtime::Result<Result<(String, KvStore), KvErr>> {
  Ok(resolve_kv_bucket_ref(state, bucket)?.map(|(s, kv)| (s.to_owned(), kv.clone())))
}
fn max_batch_items(state: &WasmStoreState) -> usize {
  state.kv_store.as_ref().map_or(crate::stores::DEFAULT_MAX_BATCH_ITEMS, KvStore::max_batch_items)
}
fn lift_bounded_str(store: &wasmtime::StoreContextMut<'_, WasmStoreState>, s: WasmStr, kind: &str) -> wasmtime::Result<Result<String, String>> {
  let borrowed = s.to_str(store)?;
  when!(let Err(err) = check_payload_len(store.data(), kind, borrowed.len()) => return Ok(Err(err)));
  Ok(Ok(borrowed.into_owned()))
}
fn lift_bounded_kv_str(store: &wasmtime::StoreContextMut<'_, WasmStoreState>, s: WasmStr, kind: &str) -> wasmtime::Result<Result<String, KvErr>> {
  Ok(lift_bounded_str(store, s, kind)?.map_err(KvErr::Other))
}
fn lift_bounded_kv_bytes(store: &wasmtime::StoreContextMut<'_, WasmStoreState>, b: WasmList<u8>, kind: &str) -> Result<Vec<u8>, KvErr> {
  let slice = b.as_le_slice(store);
  check_kv_len(store.data(), kind, slice.len())?;
  Ok(slice.to_vec())
}
fn lift_bounded_kv_keys(store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, keys: WasmList<WasmStr>, op: &str) -> wasmtime::Result<Result<Vec<String>, KvErr>> {
  let max_batch = max_batch_items(store.data());
  bail_if!(keys.len() > max_batch, Ok(Err(KvErr::Other(format!("kv {op} batch size ({}) exceeds maximum allowed ({max_batch} items)", keys.len())))));
  let max = store.data().caller_context.max_payload_bytes();
  let (mut out, mut total) = (Vec::with_capacity(keys.len()), 0usize);
  for i in 0..keys.len() {
    let Some(item) = keys.get(&mut *store, i) else {
      break;
    };
    let k = item?.to_str(&*store)?;
    try_kv!(check_kv_len(store.data(), "kv key", k.len()));
    let Some(next_total) = total.checked_add(k.len()) else {
      return Ok(Err(KvErr::Other(format!("kv keys payload exceeds maximum allowed ({max} bytes)"))));
    };
    bail_if!(next_total > max, Ok(Err(KvErr::Other(format!("kv keys payload ({next_total} bytes) exceeds maximum allowed ({max} bytes)")))));
    total = next_total;
    out.push(k.into_owned());
  }
  Ok(Ok(out))
}
type KvEntries = Vec<(String, Vec<u8>)>;
fn lift_bounded_kv_set_many(store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, kvs: WasmList<(WasmStr, WasmList<u8>)>) -> wasmtime::Result<Result<KvEntries, KvErr>> {
  let max_batch = max_batch_items(store.data());
  bail_if!(kvs.len() > max_batch, Ok(Err(KvErr::Other(format!("kv set_many batch size ({}) exceeds maximum allowed ({max_batch} items)", kvs.len())))));
  let max = store.data().caller_context.max_payload_bytes();
  let (mut out, mut total) = (Vec::with_capacity(kvs.len()), 0usize);
  for i in 0..kvs.len() {
    let Some(item) = kvs.get(&mut *store, i) else {
      break;
    };
    let (k_wasm, v_wasm) = item?;
    let k = k_wasm.to_str(&*store)?;
    let v = v_wasm.as_le_slice(&*store);
    try_kv!(check_kv_len(store.data(), "kv key", k.len()));
    try_kv!(check_kv_len(store.data(), "kv value", v.len()));
    let Some(next_total) = k.len().checked_add(v.len()).and_then(|n| total.checked_add(n)) else {
      return Ok(Err(KvErr::Other(format!("kv set-many payload exceeds maximum allowed ({max} bytes)"))));
    };
    bail_if!(next_total > max, Ok(Err(KvErr::Other(format!("kv set-many payload ({next_total} bytes) exceeds maximum allowed ({max} bytes)")))));
    total = next_total;
    out.push((k.into_owned(), v.to_vec()));
  }
  Ok(Ok(out))
}
fn config_get_str(state: &WasmStoreState, key: &str) -> Result<Option<String>, String> {
  check_payload_len(state, "config key", key.len())?;
  state.caller_context.check_variable(key)?;
  let store = state.variables_store.as_ref().ok_or_else(|| "variables store is not attached".to_owned())?;
  let value = store.get(&state.caller_context, key);
  when!(let Some(ref v) = value => check_payload_len(state, "config value", v.len())?);
  Ok(value)
}
fn config_get_all(state: &WasmStoreState) -> Result<Vec<(String, String)>, String> {
  let (store, max) = (state.variables_store.as_ref().ok_or_else(|| "variables store is not attached".to_owned())?, state.caller_context.max_payload_bytes());
  let keys = store.list_keys(&state.caller_context);
  let (mut out, mut total) = (Vec::with_capacity(keys.len()), 0usize);
  for key in keys {
    if let Some(val) = store.get(&state.caller_context, &key) {
      let next_total = key.len().checked_add(val.len()).and_then(|n| total.checked_add(n)).ok_or_else(|| format!("config get-all payload exceeds maximum allowed ({max} bytes)"))?;
      bail_if!(next_total > max, Err(format!("config get-all payload ({next_total} bytes) exceeds maximum allowed ({max} bytes)")));
      total = next_total;
      out.push((key, val));
    }
  }
  Ok(out)
}
fn kv_open(state: &mut WasmStoreState, identifier: String) -> Result<Resource<WasiKvBucket>, KvErr> {
  check_kv_len(state, "kv store identifier", identifier.len())?;
  bail_if!(state.caller_context.check_kv_store(&identifier).is_err(), Err(KvErr::AccessDenied));
  bail_if!(state.kv_store.is_none(), Err(KvErr::NoSuchStore));
  state.wasi_cloud_resources.push(&mut state.wasi_table, WasiKvBucket { store_name: identifier }).map_err(|err| KvErr::Other(format!("WASI resource table limit exceeded: {err}")))
}
fn kv_bucket_get_str(state: &WasmStoreState, self_: &Resource<WasiKvBucket>, key: &str) -> wasmtime::Result<Result<Option<Vec<u8>>, KvErr>> {
  try_kv!(check_kv_len(state, "kv key", key.len()));
  let (store_name, kv) = try_kv!(resolve_kv_bucket_ref(state, self_)?);
  let value = kv.get(store_name, key);
  when!(let Some(ref v) = value => try_kv!(check_kv_len(state, "kv value", v.len())));
  Ok(Ok(value))
}
fn kv_bucket_set(state: &WasmStoreState, self_: &Resource<WasiKvBucket>, key: String, value: Vec<u8>) -> wasmtime::Result<Result<(), KvErr>> {
  try_kv!(check_kv_len(state, "kv key", key.len()));
  try_kv!(check_kv_len(state, "kv value", value.len()));
  let (store_name, kv) = try_kv!(resolve_kv_bucket(state, self_)?);
  Ok(kv.set(store_name, key, value, None).map_err(KvErr::Other))
}
fn kv_bucket_delete_str(state: &WasmStoreState, self_: &Resource<WasiKvBucket>, key: &str) -> wasmtime::Result<Result<(), KvErr>> {
  try_kv!(check_kv_len(state, "kv key", key.len()));
  let (store_name, kv) = try_kv!(resolve_kv_bucket_ref(state, self_)?);
  let _ = kv.delete(store_name, key);
  Ok(Ok(()))
}
fn kv_bucket_exists_str(state: &WasmStoreState, self_: &Resource<WasiKvBucket>, key: &str) -> wasmtime::Result<Result<bool, KvErr>> {
  try_kv!(check_kv_len(state, "kv key", key.len()));
  let (store_name, kv) = try_kv!(resolve_kv_bucket_ref(state, self_)?);
  Ok(Ok(kv.exists(store_name, key)))
}
type KvKeyPage = (Vec<String>, Option<String>);
type KvBatchValues = Vec<(String, Option<Arc<[u8]>>)>;
fn kv_bucket_list_keys(state: &WasmStoreState, self_: &Resource<WasiKvBucket>, cursor: Option<String>) -> wasmtime::Result<Result<KvKeyPage, KvErr>> {
  when!(let Some(ref c) = cursor => try_kv!(check_kv_len(state, "kv cursor", c.len())));
  let (store_name, kv) = try_kv!(resolve_kv_bucket_ref(state, self_)?);
  Ok(kv.list_keys_page(store_name, None, cursor.as_deref(), None, state.caller_context.max_payload_bytes()).map(|p| (p.keys, p.next_cursor)).map_err(KvErr::Other))
}
fn kv_atomics_increment(state: &WasmStoreState, bucket: &Resource<WasiKvBucket>, key: String, delta: i64) -> wasmtime::Result<Result<i64, KvErr>> {
  try_kv!(check_kv_len(state, "kv key", key.len()));
  let (store_name, kv) = try_kv!(resolve_kv_bucket(state, bucket)?);
  Ok(kv.increment(store_name, key, delta, None).map_err(KvErr::Other))
}
fn kv_cas_new(state: &mut WasmStoreState, bucket: &Resource<WasiKvBucket>, key: String) -> wasmtime::Result<Result<Resource<WasiKvCas>, KvErr>> {
  try_kv!(check_kv_len(state, "kv key", key.len()));
  let (store_name, kv) = try_kv!(resolve_kv_bucket(state, bucket)?);
  Ok(push_cas_resource(state, store_name, key, &kv))
}
fn kv_cas_current(state: &WasmStoreState, self_: &Resource<WasiKvCas>) -> wasmtime::Result<Result<Option<Vec<u8>>, KvErr>> {
  Ok(Ok(state.wasi_table.get(self_)?.current_value.as_deref().map(<[u8]>::to_vec)))
}
fn kv_cas_swap(state: &mut WasmStoreState, cas_res: Resource<WasiKvCas>, value: Vec<u8>) -> wasmtime::Result<CasOutcome> {
  let cas = state.wasi_table.delete(cas_res)?;
  state.wasi_cloud_resources.dec();
  when!(let Err(err) = check_kv_len(state, "kv value", value.len()) => return Ok(CasOutcome::StoreError(err)));
  bail_if!(state.caller_context.check_kv_store(&cas.store_name).is_err(), Ok(CasOutcome::StoreError(KvErr::AccessDenied)));
  let_or!(Some(kv) = state.kv_store.clone() => return Ok(CasOutcome::StoreError(KvErr::NoSuchStore)));
  match kv.compare_and_swap(cas.store_name.clone(), cas.key.clone(), cas.expected_version, value, None) {
    Ok(KvCasResult::Swapped { .. }) => Ok(CasOutcome::Swapped),
    Ok(KvCasResult::Conflict { .. }) => Ok(match push_cas_resource(state, cas.store_name, cas.key, &kv) {
      Ok(res) => CasOutcome::Failed(res),
      Err(err) => CasOutcome::StoreError(err),
    }),
    Err(err) => Ok(CasOutcome::StoreError(KvErr::Other(err))),
  }
}
fn kv_batch_get_many_raw(state: &WasmStoreState, bucket: &Resource<WasiKvBucket>, keys: Vec<String>) -> wasmtime::Result<Result<KvBatchValues, KvErr>> {
  try_kv!(check_keys_payload(state, &keys));
  let (store_name, kv) = try_kv!(resolve_kv_bucket(state, bucket)?);
  let values = try_kv!(kv.get_many_bounded(&store_name, &keys, state.caller_context.max_payload_bytes()).map_err(KvErr::Other));
  Ok(Ok(keys.into_iter().zip(values).collect()))
}
fn kv_batch_set_many(state: &WasmStoreState, bucket: &Resource<WasiKvBucket>, key_values: Vec<(String, Vec<u8>)>) -> wasmtime::Result<Result<(), KvErr>> {
  let max = state.caller_context.max_payload_bytes();
  let mut total = 0usize;
  for (k, v) in &key_values {
    try_kv!(check_kv_len(state, "kv key", k.len()));
    try_kv!(check_kv_len(state, "kv value", v.len()));
    let Some(next_total) = k.len().checked_add(v.len()).and_then(|n| total.checked_add(n)) else {
      return Ok(Err(KvErr::Other(format!("kv set-many payload exceeds maximum allowed ({max} bytes)"))));
    };
    bail_if!(next_total > max, Ok(Err(KvErr::Other(format!("kv set-many payload ({next_total} bytes) exceeds maximum allowed ({max} bytes)")))));
    total = next_total;
  }
  let (store_name, kv) = try_kv!(resolve_kv_bucket(state, bucket)?);
  let entries: Vec<KvSetEntry> = key_values.into_iter().map(|(key, value)| KvSetEntry { key, value, ttl_ms: None }).collect();
  Ok(kv.set_many(store_name, entries, Some(max)).map_err(KvErr::Other))
}
fn kv_batch_delete_many(state: &WasmStoreState, bucket: &Resource<WasiKvBucket>, keys: Vec<String>) -> wasmtime::Result<Result<(), KvErr>> {
  try_kv!(check_keys_payload(state, &keys));
  let (store_name, kv) = try_kv!(resolve_kv_bucket(state, bucket)?);
  Ok(kv.delete_many(&store_name, &keys).map(|_| ()).map_err(KvErr::Other))
}
macro_rules! impl_config_store {
  ($pkg:ident) => {
    impl wasi::$pkg::store::Host for WasmStoreState {
      methods! { fn get(&mut self, key: String) -> wasmtime::Result<Result<Option<String>, wasi::$pkg::store::Error>> => Ok(config_get_str(self, &key).map_err(wasi::$pkg::store::Error::Upstream)); }
      methods! { fn get_all(&mut self) -> wasmtime::Result<Result<Vec<(String, String)>, wasi::$pkg::store::Error>> => Ok(config_get_all(self).map_err(wasi::$pkg::store::Error::Upstream)); }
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
      methods! { fn open(&mut self, identifier: String) -> wasmtime::Result<Result<Resource<WasiKvBucket>, wasi::$pkg::store::Error>> => Ok(kv_open(self, identifier).map_err(Into::into)); }
    }
    impl wasi::$pkg::store::HostBucket for WasmStoreState {
      fn get(&mut self, self_: Resource<WasiKvBucket>, key: String) -> wasmtime::Result<Result<Option<Vec<u8>>, wasi::$pkg::store::Error>> {
        Ok(kv_bucket_get_str(self, &self_, &key)?.map_err(Into::into))
      }
      fn set(&mut self, self_: Resource<WasiKvBucket>, key: String, value: Vec<u8>) -> wasmtime::Result<Result<(), wasi::$pkg::store::Error>> {
        Ok(kv_bucket_set(self, &self_, key, value)?.map_err(Into::into))
      }
      fn delete(&mut self, self_: Resource<WasiKvBucket>, key: String) -> wasmtime::Result<Result<(), wasi::$pkg::store::Error>> {
        Ok(kv_bucket_delete_str(self, &self_, &key)?.map_err(Into::into))
      }
      fn exists(&mut self, self_: Resource<WasiKvBucket>, key: String) -> wasmtime::Result<Result<bool, wasi::$pkg::store::Error>> {
        Ok(kv_bucket_exists_str(self, &self_, &key)?.map_err(Into::into))
      }
      fn list_keys(&mut self, self_: Resource<WasiKvBucket>, cursor: Option<String>) -> wasmtime::Result<Result<wasi::$pkg::store::KeyResponse, wasi::$pkg::store::Error>> {
        Ok(kv_bucket_list_keys(self, &self_, cursor)?.map(|(keys, cursor)| wasi::$pkg::store::KeyResponse { keys, cursor }).map_err(Into::into))
      }
      methods! { fn drop(&mut self, rep: Resource<WasiKvBucket>) -> wasmtime::Result<()> => { let _ = self.wasi_table.delete(rep)?; self.wasi_cloud_resources.dec(); Ok(()) }; }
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
      methods! { fn current(&mut self, self_: Resource<WasiKvCas>) -> wasmtime::Result<Result<Option<Vec<u8>>, wasi::$pkg::store::Error>> => Ok(kv_cas_current(self, &self_)?.map_err(Into::into)); }
      methods! { fn drop(&mut self, rep: Resource<WasiKvCas>) -> wasmtime::Result<()> => { let _ = self.wasi_table.delete(rep)?; self.wasi_cloud_resources.dec(); Ok(()) }; }
    }
  };
}
impl_keyvalue_core!(keyvalue0_2_0_draft);
impl_keyvalue_core!(keyvalue0_2_0_draft2);
macro_rules! impl_keyvalue_batch {
  ($pkg:ident, $get_many_ty:ty, |$k:ident, $v:ident| $map_item:expr) => {
    impl wasi::$pkg::batch::Host for WasmStoreState {
      fn get_many(&mut self, bucket: Resource<WasiKvBucket>, keys: Vec<String>) -> wasmtime::Result<Result<Vec<$get_many_ty>, wasi::$pkg::store::Error>> {
        Ok(kv_batch_get_many_raw(self, &bucket, keys)?.map(|items| items.into_iter().map(|($k, $v)| $map_item).collect()).map_err(Into::into))
      }
      fn set_many(&mut self, bucket: Resource<WasiKvBucket>, key_values: Vec<(String, Vec<u8>)>) -> wasmtime::Result<Result<(), wasi::$pkg::store::Error>> {
        Ok(kv_batch_set_many(self, &bucket, key_values)?.map_err(Into::into))
      }
      fn delete_many(&mut self, bucket: Resource<WasiKvBucket>, keys: Vec<String>) -> wasmtime::Result<Result<(), wasi::$pkg::store::Error>> {
        Ok(kv_batch_delete_many(self, &bucket, keys)?.map_err(Into::into))
      }
    }
  };
}
impl_keyvalue_batch!(keyvalue0_2_0_draft, Option<(String, Vec<u8>)>, |k, v| v.map(|b| (k, b.to_vec())));
impl_keyvalue_batch!(keyvalue0_2_0_draft2, (String, Option<Vec<u8>>), |k, v| (k, v.map(|b| b.to_vec())));
fn wasi_log_str(state: &WasmStoreState, level: wasi::logging::logging::Level, context: &str, message: &str) {
  let_or!(Some(sink) = state.log_sink.as_ref() => return);
  let max_bytes = state.max_stdio_line_bytes.min(state.caller_context.max_payload_bytes());
  bail_if!(max_bytes == 0);
  use wasi::logging::logging::Level as L;
  let mapped = match level {
    L::Trace => WasmLogLevel::Trace,
    L::Debug => WasmLogLevel::Debug,
    L::Info => WasmLogLevel::Info,
    L::Warn => WasmLogLevel::Warn,
    L::Error | L::Critical => WasmLogLevel::Error,
  };
  let plugin_name = state.plugin_name();
  if context.is_empty() {
    let bounded = &message[..message.floor_char_boundary(max_bytes)];
    sink(plugin_name, mapped, bounded);
  } else {
    let (ctx_part, msg_part) = (&context[..context.floor_char_boundary(max_bytes)], &message[..message.floor_char_boundary(max_bytes)]);
    let formatted = format!("[{ctx_part}] {msg_part}");
    let bounded = &formatted[..formatted.floor_char_boundary(max_bytes)];
    sink(plugin_name, mapped, bounded);
  }
}
impl wasi::logging::logging::Host for WasmStoreState {
  fn log(&mut self, level: wasi::logging::logging::Level, context: String, message: String) -> wasmtime::Result<()> {
    wasi_log_str(self, level, &context, &message);
    Ok(())
  }
}
macro_rules! wasi_cloud_wrap {
  ($inst:expr, $err_ctor:expr; $(
    $wit:literal, $charge:expr => $tr:ident :: $meth:ident ($($arg:ident : $ty:ty),*)
  ),+ $(,)?) => {
    $(
      $inst.func_wrap($wit, |mut store, ($($arg,)*): ($($ty,)*)| {
        when!(let Err(err) = charge_host_call(&mut store, $charge)? => return Ok((Err($err_ctor(err)),)));
        Ok((<WasmStoreState as $tr>::$meth(store.data_mut(), $($arg),*)?,))
      })?;
    )+
  };
}
macro_rules! link_config_store {
  ($linker:expr, $iface:literal, $pkg:ident) => {{
    use wasi::$pkg::store::{Error, Host};
    let mut inst = $linker.instance($iface)?;
    inst.func_wrap("get", |mut store, (key,): (WasmStr,)| {
      when!(let Err(err) = charge_host_call(&mut store, concat!($iface, ".get"))? => return Ok((Err(Error::Upstream(err)),)));
      let k = key.to_str(&store)?;
      Ok((config_get_str(store.data(), &k).map_err(Error::Upstream),))
    })?;
    wasi_cloud_wrap!(inst, Error::Upstream;
      "get-all", concat!($iface, ".get-all") => Host::get_all(),
    );
  }};
}
macro_rules! link_keyvalue_pkg {
  ($linker:expr, $ver:literal, $pkg:ident) => {{
    {
      use wasi::$pkg::store::{Error, Host, HostBucket};
      let mut inst = $linker.instance(concat!("wasi:keyvalue/store@", $ver))?;
      inst.resource("bucket", ResourceType::host::<WasiKvBucket>(), |mut store, rep| <WasmStoreState as HostBucket>::drop(store.data_mut(), Resource::new_own(rep)))?;
      inst.func_wrap("open", |mut store, (id,): (WasmStr,)| {
        when!(let Err(err) = charge_host_call(&mut store, concat!("wasi:keyvalue/store@", $ver, ".open"))? => return Ok((Err(Error::Other(err)),)));
        let id = match lift_bounded_kv_str(&store, id, "kv store identifier")? {
          Ok(s) => s,
          Err(err) => return Ok((Err(err.into()),)),
        };
        Ok((<WasmStoreState as Host>::open(store.data_mut(), id)?,))
      })?;
      inst.func_wrap("[method]bucket.get", |mut store, (b, key): (Resource<WasiKvBucket>, WasmStr)| {
        when!(let Err(err) = charge_host_call(&mut store, concat!("wasi:keyvalue/store@", $ver, ".bucket.get"))? => return Ok((Err(Error::Other(err)),)));
        let k = key.to_str(&store)?;
        Ok((kv_bucket_get_str(store.data(), &b, &k)?.map_err(Error::from),))
      })?;
      inst.func_wrap("[method]bucket.set", |mut store, (b, key, val): (Resource<WasiKvBucket>, WasmStr, WasmList<u8>)| {
        when!(let Err(err) = charge_host_call(&mut store, concat!("wasi:keyvalue/store@", $ver, ".bucket.set"))? => return Ok((Err(Error::Other(err)),)));
        let k = match lift_bounded_kv_str(&store, key, "kv key")? {
          Ok(s) => s,
          Err(err) => return Ok((Err(err.into()),)),
        };
        let v = match lift_bounded_kv_bytes(&store, val, "kv value") {
          Ok(b) => b,
          Err(err) => return Ok((Err(err.into()),)),
        };
        Ok((<WasmStoreState as HostBucket>::set(store.data_mut(), b, k, v)?,))
      })?;
      inst.func_wrap("[method]bucket.delete", |mut store, (b, key): (Resource<WasiKvBucket>, WasmStr)| {
        when!(let Err(err) = charge_host_call(&mut store, concat!("wasi:keyvalue/store@", $ver, ".bucket.delete"))? => return Ok((Err(Error::Other(err)),)));
        let k = key.to_str(&store)?;
        Ok((kv_bucket_delete_str(store.data(), &b, &k)?.map_err(Error::from),))
      })?;
      inst.func_wrap("[method]bucket.exists", |mut store, (b, key): (Resource<WasiKvBucket>, WasmStr)| {
        when!(let Err(err) = charge_host_call(&mut store, concat!("wasi:keyvalue/store@", $ver, ".bucket.exists"))? => return Ok((Err(Error::Other(err)),)));
        let k = key.to_str(&store)?;
        Ok((kv_bucket_exists_str(store.data(), &b, &k)?.map_err(Error::from),))
      })?;
      inst.func_wrap("[method]bucket.list-keys", |mut store, (b, cursor): (Resource<WasiKvBucket>, Option<WasmStr>)| {
        when!(let Err(err) = charge_host_call(&mut store, concat!("wasi:keyvalue/store@", $ver, ".bucket.list-keys"))? => return Ok((Err(Error::Other(err)),)));
        let cursor = match cursor {
          Some(c) => match lift_bounded_kv_str(&store, c, "kv cursor")? {
            Ok(s) => Some(s),
            Err(err) => return Ok((Err(err.into()),)),
          },
          None => None,
        };
        Ok((<WasmStoreState as HostBucket>::list_keys(store.data_mut(), b, cursor)?,))
      })?;
    }
    {
      use wasi::$pkg::atomics::{CasError, Host, HostCas};
      use wasi::$pkg::store::Error;
      let mut inst = $linker.instance(concat!("wasi:keyvalue/atomics@", $ver))?;
      inst.resource("cas", ResourceType::host::<WasiKvCas>(), |mut store, rep| <WasmStoreState as HostCas>::drop(store.data_mut(), Resource::new_own(rep)))?;
      inst.func_wrap("increment", |mut store, (b, key, delta): (Resource<WasiKvBucket>, WasmStr, i64)| {
        when!(let Err(err) = charge_host_call(&mut store, concat!("wasi:keyvalue/atomics@", $ver, ".increment"))? => return Ok((Err(Error::Other(err)),)));
        let k = match lift_bounded_kv_str(&store, key, "kv key")? {
          Ok(s) => s,
          Err(err) => return Ok((Err(err.into()),)),
        };
        Ok((<WasmStoreState as Host>::increment(store.data_mut(), b, k, delta)?,))
      })?;
      inst.func_wrap("[static]cas.new", |mut store, (b, key): (Resource<WasiKvBucket>, WasmStr)| {
        when!(let Err(err) = charge_host_call(&mut store, concat!("wasi:keyvalue/atomics@", $ver, ".cas.new"))? => return Ok((Err(Error::Other(err)),)));
        let k = match lift_bounded_kv_str(&store, key, "kv key")? {
          Ok(s) => s,
          Err(err) => return Ok((Err(err.into()),)),
        };
        Ok((<WasmStoreState as HostCas>::new(store.data_mut(), b, k)?,))
      })?;
      wasi_cloud_wrap!(inst, Error::Other;
        "[method]cas.current", concat!("wasi:keyvalue/atomics@", $ver, ".cas.current") => HostCas::current(cas: Resource<WasiKvCas>),
      );
      inst.func_wrap("swap", |mut store, (cas, val): (Resource<WasiKvCas>, WasmList<u8>)| {
        if let Err(err) = charge_host_call(&mut store, concat!("wasi:keyvalue/atomics@", $ver, ".swap"))? {
          let data = store.data_mut();
          when!(data.wasi_table.delete(cas).is_ok() => data.wasi_cloud_resources.dec());
          return Ok((Err(CasError::StoreError(Error::Other(err))),));
        }
        let val = match lift_bounded_kv_bytes(&store, val, "kv value") {
          Ok(v) => v,
          Err(err) => {
            let data = store.data_mut();
            when!(data.wasi_table.delete(cas).is_ok() => data.wasi_cloud_resources.dec());
            return Ok((Err(CasError::StoreError(err.into())),));
          }
        };
        Ok((<WasmStoreState as Host>::swap(store.data_mut(), cas, val)?,))
      })?;
    }
    {
      use wasi::$pkg::batch::Host;
      use wasi::$pkg::store::Error;
      let mut inst = $linker.instance(concat!("wasi:keyvalue/batch@", $ver))?;
      inst.func_wrap("get-many", |mut store, (b, keys): (Resource<WasiKvBucket>, WasmList<WasmStr>)| {
        when!(let Err(err) = charge_host_call(&mut store, concat!("wasi:keyvalue/batch@", $ver, ".get-many"))? => return Ok((Err(Error::Other(err)),)));
        let keys = match lift_bounded_kv_keys(&mut store, keys, "get_many")? {
          Ok(k) => k,
          Err(err) => return Ok((Err(err.into()),)),
        };
        Ok((<WasmStoreState as Host>::get_many(store.data_mut(), b, keys)?,))
      })?;
      inst.func_wrap("set-many", |mut store, (b, kvs): (Resource<WasiKvBucket>, WasmList<(WasmStr, WasmList<u8>)>)| {
        when!(let Err(err) = charge_host_call(&mut store, concat!("wasi:keyvalue/batch@", $ver, ".set-many"))? => return Ok((Err(Error::Other(err)),)));
        let kvs = match lift_bounded_kv_set_many(&mut store, kvs)? {
          Ok(v) => v,
          Err(err) => return Ok((Err(err.into()),)),
        };
        Ok((<WasmStoreState as Host>::set_many(store.data_mut(), b, kvs)?,))
      })?;
      inst.func_wrap("delete-many", |mut store, (b, keys): (Resource<WasiKvBucket>, WasmList<WasmStr>)| {
        when!(let Err(err) = charge_host_call(&mut store, concat!("wasi:keyvalue/batch@", $ver, ".delete-many"))? => return Ok((Err(Error::Other(err)),)));
        let keys = match lift_bounded_kv_keys(&mut store, keys, "delete_many")? {
          Ok(k) => k,
          Err(err) => return Ok((Err(err.into()),)),
        };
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
    use wasi::logging::logging::Level;
    let mut inst = linker.instance("wasi:logging/logging@0.1.0-draft")?;
    inst.func_wrap("log", |mut store, (level, context, message): (Level, WasmStr, WasmStr)| {
      if charge_host_call(&mut store, "wasi:logging/logging@0.1.0-draft.log")?.is_ok() && store.data().log_sink.is_some() {
        let (ctx_str, msg_str) = (context.to_str(&store)?, message.to_str(&store)?);
        wasi_log_str(store.data(), level, &ctx_str, &msg_str);
      }
      Ok(())
    })?;
  }
  Ok(())
}
