use super::store::{HostHeapReservation, WasmStoreState, charge_host_call};
use crate::{
  WasmRpcCallerContext,
  abi::WasmLogLevel,
  stores::{KvStore, VariablesStore},
  wire::services::kv::{KvCasResult, KvListKeysPageResponse, KvSetEntry},
};
use std::sync::Arc;
use wasmtime::component::{Linker, Resource, ResourceType, WasmList, WasmStr};
use wasmtime_wasi::ResourceTable;
trait HostConfigService {
  fn get_var(&self, caller: &WasmRpcCallerContext, key: &str) -> Option<String>;
  fn list_var_keys(&self, caller: &WasmRpcCallerContext) -> Vec<String>;
}
impl HostConfigService for VariablesStore {
  fn get_var(&self, caller: &WasmRpcCallerContext, key: &str) -> Option<String> {
    self.get(caller, key)
  }
  fn list_var_keys(&self, caller: &WasmRpcCallerContext) -> Vec<String> {
    self.list_keys(caller)
  }
}
trait HostKvService {
  fn get(&self, store: &str, key: &str) -> Option<Vec<u8>>;
  fn get_versioned_shared(&self, store: &str, key: &str) -> Option<(Arc<[u8]>, u64)>;
  fn exists(&self, store: &str, key: &str) -> bool;
  fn set(&self, store: String, key: String, value: Vec<u8>) -> Result<(), String>;
  fn delete(&self, store: &str, key: &str) -> Result<bool, String>;
  fn increment(&self, store: String, key: String, delta: i64) -> Result<i64, String>;
  fn compare_and_swap(&self, store: String, key: String, expected_version: Option<u64>, value: Vec<u8>) -> Result<KvCasResult, String>;
  fn list_keys_page(&self, store: &str, cursor: Option<&str>, max_bytes: usize) -> Result<KvListKeysPageResponse, String>;
  fn get_many_bounded(&self, store: &str, keys: &[String], max_bytes: usize) -> Result<Vec<Option<Arc<[u8]>>>, String>;
  fn set_many(&self, store: String, entries: Vec<KvSetEntry>, max_value_bytes: usize) -> Result<(), String>;
  fn delete_many(&self, store: &str, keys: &[String]) -> Result<u32, String>;
}
impl HostKvService for KvStore {
  fn get(&self, store: &str, key: &str) -> Option<Vec<u8>> {
    KvStore::get(self, store, key)
  }
  fn get_versioned_shared(&self, store: &str, key: &str) -> Option<(Arc<[u8]>, u64)> {
    KvStore::get_versioned_shared(self, store, key)
  }
  fn exists(&self, store: &str, key: &str) -> bool {
    KvStore::exists(self, store, key)
  }
  fn set(&self, store: String, key: String, value: Vec<u8>) -> Result<(), String> {
    KvStore::set(self, store, key, value, None)
  }
  fn delete(&self, store: &str, key: &str) -> Result<bool, String> {
    KvStore::try_delete(self, store, key)
  }
  fn increment(&self, store: String, key: String, delta: i64) -> Result<i64, String> {
    KvStore::increment(self, store, key, delta, None)
  }
  fn compare_and_swap(&self, store: String, key: String, expected_version: Option<u64>, value: Vec<u8>) -> Result<KvCasResult, String> {
    KvStore::compare_and_swap(self, store, key, expected_version, value, None)
  }
  fn list_keys_page(&self, store: &str, cursor: Option<&str>, max_bytes: usize) -> Result<KvListKeysPageResponse, String> {
    KvStore::list_keys_page(self, store, None, cursor, None, max_bytes)
  }
  fn get_many_bounded(&self, store: &str, keys: &[String], max_bytes: usize) -> Result<Vec<Option<Arc<[u8]>>>, String> {
    KvStore::get_many_bounded(self, store, keys, max_bytes)
  }
  fn set_many(&self, store: String, entries: Vec<KvSetEntry>, max_value_bytes: usize) -> Result<(), String> {
    KvStore::set_many(self, store, entries, Some(max_value_bytes))
  }
  fn delete_many(&self, store: &str, keys: &[String]) -> Result<u32, String> {
    KvStore::delete_many(self, store, keys)
  }
}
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
  _reservation: HostHeapReservation,
}
pub struct WasiKvCas {
  store_name: String,
  key: String,
  expected_version: Option<u64>,
  current_value: Option<Arc<[u8]>>,
  _reservation: HostHeapReservation,
}
#[derive(Default)]
pub(super) struct WasiCloudResourceTracker {
  live_handles: usize,
}
impl WasiCloudResourceTracker {
  #[inline]
  pub(super) fn live_handles(&self) -> usize {
    self.live_handles
  }
  #[inline]
  fn dec(&mut self) {
    self.live_handles = self.live_handles.saturating_sub(1)
  }
  fn push<T: 'static + Send>(&mut self, table: &mut ResourceTable, val: T) -> Result<Resource<T>, wasmtime_wasi::ResourceTableError> {
    let res = table.push(val)?;
    self.live_handles = self.live_handles.saturating_add(1);
    Ok(res)
  }
  fn drop_rep<T: 'static + Send>(&mut self, table: &mut ResourceTable, rep: u32) -> wasmtime::Result<()> {
    let _ = table.delete(Resource::<T>::new_own(rep))?;
    self.dec();
    Ok(())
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
type KvKeyPage = (Vec<String>, Option<String>);
macro_rules! try_kv {
  ($e:expr) => {
    match $e {
      Ok(v) => v,
      Err(err) => return Ok(Err(err)),
    }
  };
}
fn check_payload_len(state: &WasmStoreState, kind: &str, len: usize) -> Result<(), String> {
  let max = state.caller_context.max_payload_bytes();
  if len > max { Err(format!("{kind} ({len} bytes) exceeds maximum allowed ({max} bytes)")) } else { Ok(()) }
}
fn check_kv_len(state: &WasmStoreState, kind: &str, len: usize) -> Result<(), KvErr> {
  check_payload_len(state, kind, len).map_err(KvErr::Other)
}
fn add_bounded_payload(total: &mut usize, add: usize, max: usize, kind: &str) -> Result<(), String> {
  let next = total.checked_add(add).ok_or_else(|| format!("{kind} exceeds maximum allowed ({max} bytes)"))?;
  if next > max {
    return Err(format!("{kind} ({next} bytes) exceeds maximum allowed ({max} bytes)"));
  }
  *total = next;
  Ok(())
}
fn add_bounded_pair_payload(total: &mut usize, a: usize, b: usize, max: usize, kind: &str) -> Result<(), String> {
  add_bounded_payload(total, a.checked_add(b).ok_or_else(|| format!("{kind} exceeds maximum allowed ({max} bytes)"))?, max, kind)
}
fn push_cas_resource(state: &mut WasmStoreState, store_name: String, key: String, kv: &dyn HostKvService) -> Result<Resource<WasiKvCas>, KvErr> {
  let entry = kv.get_versioned_shared(&store_name, &key);
  if let Some((ref value, _)) = entry {
    check_kv_len(state, "kv value", value.len())?;
  }
  let (current_value, expected_version) = entry.map_or((None, None), |(v, ver)| (Some(v), Some(ver)));
  let bytes = store_name.len().saturating_add(key.len()).saturating_add(current_value.as_ref().map_or(0, |v| v.len()));
  let Some(reservation) = state.host_heap_budget.try_reserve(bytes) else {
    return Err(KvErr::Other("WASI host heap budget exceeded".to_owned()));
  };
  state
    .wasi_cloud_resources
    .push(&mut state.wasi_table, WasiKvCas { store_name, key, expected_version, current_value, _reservation: reservation })
    .map_err(|err| KvErr::Other(format!("WASI resource table limit exceeded: {err}")))
}
fn resolve_kv_bucket(state: &WasmStoreState, bucket: &Resource<WasiKvBucket>) -> wasmtime::Result<Result<(String, KvStore), KvErr>> {
  let store_name = state.wasi_table.get(bucket)?.store_name.as_str();
  if state.caller_context.check_kv_store(store_name).is_err() {
    return Ok(Err(KvErr::AccessDenied));
  }
  Ok(state.kv_store.as_ref().map(|kv| (store_name.to_owned(), kv.clone())).ok_or(KvErr::NoSuchStore))
}
fn max_batch_items(state: &WasmStoreState) -> usize {
  state.kv_store.as_ref().map_or(crate::stores::DEFAULT_MAX_BATCH_ITEMS, KvStore::max_batch_items)
}
fn lift_bounded_kv_str(store: &wasmtime::StoreContextMut<'_, WasmStoreState>, s: WasmStr, kind: &str) -> wasmtime::Result<Result<String, KvErr>> {
  let borrowed = s.to_str(store)?;
  if let Err(err) = check_kv_len(store.data(), kind, borrowed.len()) {
    return Ok(Err(err));
  }
  Ok(Ok(borrowed.into_owned()))
}
fn lift_bounded_kv_bytes(store: &wasmtime::StoreContextMut<'_, WasmStoreState>, b: WasmList<u8>, kind: &str) -> Result<Vec<u8>, KvErr> {
  let slice = b.as_le_slice(store);
  check_kv_len(store.data(), kind, slice.len())?;
  Ok(slice.to_vec())
}
fn config_get_str(state: &WasmStoreState, key: &str) -> Result<Option<String>, String> {
  check_payload_len(state, "config key", key.len())?;
  state.caller_context.check_variable(key)?;
  let svc: &dyn HostConfigService = state.variables_store.as_ref().ok_or_else(|| "variables store is not attached".to_owned())?;
  let value = svc.get_var(&state.caller_context, key);
  if let Some(ref v) = value {
    check_payload_len(state, "config value", v.len())?;
  }
  Ok(value)
}
fn config_get_all(state: &WasmStoreState) -> Result<Vec<(String, String)>, String> {
  let svc: &dyn HostConfigService = state.variables_store.as_ref().ok_or_else(|| "variables store is not attached".to_owned())?;
  let max = state.caller_context.max_payload_bytes();
  let keys = svc.list_var_keys(&state.caller_context);
  let (mut out, mut total) = (Vec::with_capacity(keys.len()), 0usize);
  for key in keys {
    if let Some(val) = svc.get_var(&state.caller_context, &key) {
      add_bounded_pair_payload(&mut total, key.len(), val.len(), max, "config get-all payload")?;
      out.push((key, val));
    }
  }
  Ok(out)
}
fn kv_open(state: &mut WasmStoreState, identifier: String) -> Result<Resource<WasiKvBucket>, KvErr> {
  if state.caller_context.check_kv_store(&identifier).is_err() {
    return Err(KvErr::AccessDenied);
  }
  if state.kv_store.is_none() {
    return Err(KvErr::NoSuchStore);
  }
  let Some(reservation) = state.host_heap_budget.try_reserve(identifier.len()) else {
    return Err(KvErr::Other("WASI host heap budget exceeded".to_owned()));
  };
  state
    .wasi_cloud_resources
    .push(&mut state.wasi_table, WasiKvBucket { store_name: identifier, _reservation: reservation })
    .map_err(|err| KvErr::Other(format!("WASI resource table limit exceeded: {err}")))
}
fn kv_bucket_get_str(state: &WasmStoreState, self_: &Resource<WasiKvBucket>, key: &str) -> wasmtime::Result<Result<Option<Vec<u8>>, KvErr>> {
  kv_with_key_ref(state, self_, key, |kv, s, k| {
    let value = kv.get(s, k);
    if let Some(ref v) = value {
      check_kv_len(state, "kv value", v.len())?;
    }
    Ok(value)
  })
}
fn kv_bucket_set(state: &WasmStoreState, self_: &Resource<WasiKvBucket>, key: String, value: Vec<u8>) -> wasmtime::Result<Result<(), KvErr>> {
  let (store_name, kv) = try_kv!(resolve_kv_bucket(state, self_)?);
  Ok(HostKvService::set(&kv, store_name, key, value).map_err(KvErr::Other))
}
fn kv_bucket_list_keys(state: &WasmStoreState, self_: &Resource<WasiKvBucket>, cursor: Option<String>) -> wasmtime::Result<Result<KvKeyPage, KvErr>> {
  let (store_name, kv) = try_kv!(resolve_kv_bucket_ref(state, self_)?);
  Ok(kv.list_keys_page(store_name, cursor.as_deref(), state.caller_context.max_payload_bytes()).map(|p| (p.keys, p.next_cursor)).map_err(KvErr::Other))
}
fn kv_cas_swap(state: &mut WasmStoreState, cas_res: Resource<WasiKvCas>, value: Vec<u8>) -> wasmtime::Result<CasOutcome> {
  let WasiKvCas { store_name, key, expected_version, current_value: _, _reservation } = state.wasi_table.delete(cas_res)?;
  drop(_reservation);
  state.wasi_cloud_resources.dec();
  if state.caller_context.check_kv_store(&store_name).is_err() {
    return Ok(CasOutcome::StoreError(KvErr::AccessDenied));
  }
  let Some(kv) = state.kv_store.clone() else {
    return Ok(CasOutcome::StoreError(KvErr::NoSuchStore));
  };
  match HostKvService::compare_and_swap(&kv, store_name.clone(), key.clone(), expected_version, value) {
    Ok(KvCasResult::Swapped { .. }) => Ok(CasOutcome::Swapped),
    Ok(KvCasResult::Conflict { .. }) => Ok(match push_cas_resource(state, store_name, key, &kv) {
      Ok(res) => CasOutcome::Failed(res),
      Err(err) => CasOutcome::StoreError(err),
    }),
    Err(err) => Ok(CasOutcome::StoreError(KvErr::Other(err))),
  }
}
fn wasi_log_str(state: &WasmStoreState, level: wasi::logging::logging::Level, context: &str, message: &str) {
  let Some(sink) = state.log_sink.as_ref() else {
    return;
  };
  let max_bytes = state.max_stdio_line_bytes.min(state.caller_context.max_payload_bytes());
  if max_bytes == 0 {
    return;
  }
  use wasi::logging::logging::Level as L;
  let mapped = match level {
    L::Trace => WasmLogLevel::Trace,
    L::Debug => WasmLogLevel::Debug,
    L::Info => WasmLogLevel::Info,
    L::Warn => WasmLogLevel::Warn,
    L::Error | L::Critical => WasmLogLevel::Error,
  };
  if context.is_empty() {
    sink(state.plugin_name(), mapped, &message[..message.floor_char_boundary(max_bytes)]);
  } else {
    let formatted = format!("[{}] {}", &context[..context.floor_char_boundary(max_bytes)], &message[..message.floor_char_boundary(max_bytes)]);
    sink(state.plugin_name(), mapped, &formatted[..formatted.floor_char_boundary(max_bytes)]);
  }
}
fn lift_bounded_kv_keys(store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, keys: WasmList<WasmStr>, op: &str) -> wasmtime::Result<Result<Vec<String>, KvErr>> {
  let max_batch = max_batch_items(store.data());
  if keys.len() > max_batch {
    return Ok(Err(KvErr::Other(format!("kv {op} batch size ({}) exceeds maximum allowed ({max_batch} items)", keys.len()))));
  }
  let (max, mut out, mut total) = (store.data().caller_context.max_payload_bytes(), Vec::with_capacity(keys.len()), 0usize);
  for i in 0..keys.len() {
    let Some(item) = keys.get(&mut *store, i) else {
      break;
    };
    let k = item?.to_str(&*store)?;
    try_kv!(check_kv_len(store.data(), "kv key", k.len()));
    try_kv!(add_bounded_payload(&mut total, k.len(), max, "kv keys payload").map_err(KvErr::Other));
    out.push(k.into_owned());
  }
  Ok(Ok(out))
}
fn lift_bounded_kv_set_many(store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, kvs: WasmList<(WasmStr, WasmList<u8>)>) -> wasmtime::Result<Result<Vec<KvSetEntry>, KvErr>> {
  let max_batch = max_batch_items(store.data());
  if kvs.len() > max_batch {
    return Ok(Err(KvErr::Other(format!("kv set_many batch size ({}) exceeds maximum allowed ({max_batch} items)", kvs.len()))));
  }
  let (max, mut out, mut total) = (store.data().caller_context.max_payload_bytes(), Vec::with_capacity(kvs.len()), 0usize);
  for i in 0..kvs.len() {
    let Some(item) = kvs.get(&mut *store, i) else {
      break;
    };
    let (k_wasm, v_wasm) = item?;
    let (k, v) = (k_wasm.to_str(&*store)?, v_wasm.as_le_slice(&*store));
    try_kv!(check_kv_len(store.data(), "kv key", k.len()));
    try_kv!(check_kv_len(store.data(), "kv value", v.len()));
    try_kv!(add_bounded_pair_payload(&mut total, k.len(), v.len(), max, "kv set-many payload").map_err(KvErr::Other));
    out.push(KvSetEntry { key: k.into_owned(), value: v.to_vec(), ttl_ms: None });
  }
  Ok(Ok(out))
}
fn resolve_kv_bucket_ref<'a>(state: &'a WasmStoreState, bucket: &Resource<WasiKvBucket>) -> wasmtime::Result<Result<(&'a str, &'a dyn HostKvService), KvErr>> {
  let store_name = state.wasi_table.get(bucket)?.store_name.as_str();
  if state.caller_context.check_kv_store(store_name).is_err() {
    return Ok(Err(KvErr::AccessDenied));
  }
  Ok(state.kv_store.as_ref().map(|kv| (store_name, kv as &dyn HostKvService)).ok_or(KvErr::NoSuchStore))
}
fn kv_with_key_ref<R>(state: &WasmStoreState, self_: &Resource<WasiKvBucket>, key: &str, f: impl FnOnce(&dyn HostKvService, &str, &str) -> Result<R, KvErr>) -> wasmtime::Result<Result<R, KvErr>> {
  try_kv!(check_kv_len(state, "kv key", key.len()));
  let (store_name, kv) = try_kv!(resolve_kv_bucket_ref(state, self_)?);
  Ok(f(kv, store_name, key))
}
macro_rules! try_lift {
  ($expr:expr) => {
    match $expr {
      Ok(v) => v,
      Err(err) => return Ok((Err(err.into()),)),
    }
  };
}
macro_rules! impl_kv_err_from {
  ($($pkg:ident),+ $(,)?) => {
    $(impl From<KvErr> for wasi::$pkg::store::Error {
      fn from(err: KvErr) -> Self {
        match err {
          KvErr::NoSuchStore => Self::NoSuchStore,
          KvErr::AccessDenied => Self::AccessDenied,
          KvErr::Other(m) => Self::Other(m),
        }
      }
    })+
  };
}
macro_rules! link_config_store {
  ($linker:expr, $iface:literal, $pkg:ident) => {{
    use wasi::$pkg::store::Error;
    let mut inst = $linker.instance($iface)?;
    inst.func_wrap("get", |mut store, (key,): (WasmStr,)| {
      if let Err(err) = charge_host_call(&mut store, concat!($iface, ".get"))? {
        return Ok((Err(Error::Upstream(err)),));
      }
      let k = key.to_str(&store)?;
      Ok((config_get_str(store.data(), &k).map_err(Error::Upstream),))
    })?;
    inst.func_wrap("get-all", |mut store, (): ()| {
      if let Err(err) = charge_host_call(&mut store, concat!($iface, ".get-all"))? {
        return Ok((Err(Error::Upstream(err)),));
      }
      Ok((config_get_all(store.data()).map_err(Error::Upstream),))
    })?;
  }};
}
impl_kv_err_from!(keyvalue0_2_0_draft, keyvalue0_2_0_draft2);
macro_rules! link_keyvalue_pkg {
  ($linker:expr, $ver:literal, $pkg:ident, |$k:ident, $v:ident| $map_get_many:expr) => {{
    macro_rules! charge_kv {
      ($store:expr, $iface:literal, $op:literal) => {
        if let Err(err) = charge_host_call(&mut $store, concat!("wasi:keyvalue/", $iface, "@", $ver, ".", $op))? {
          return Ok((Err(Error::Other(err)),));
        }
      };
    }
    {
      use wasi::$pkg::store::{Error, KeyResponse};
      let mut inst = $linker.instance(concat!("wasi:keyvalue/store@", $ver))?;
      inst.resource("bucket", ResourceType::host::<WasiKvBucket>(), |mut store, rep| {
        let s = store.data_mut();
        s.wasi_cloud_resources.drop_rep::<WasiKvBucket>(&mut s.wasi_table, rep)
      })?;
      inst.func_wrap("open", |mut store, (id,): (WasmStr,)| {
        charge_kv!(store, "store", "open");
        let id = try_lift!(lift_bounded_kv_str(&store, id, "kv store identifier")?);
        Ok((kv_open(store.data_mut(), id).map_err(Error::from),))
      })?;
      inst.func_wrap("[method]bucket.get", |mut store, (b, key): (Resource<WasiKvBucket>, WasmStr)| {
        charge_kv!(store, "store", "bucket.get");
        let k = key.to_str(&store)?;
        Ok((kv_bucket_get_str(store.data(), &b, &k)?.map_err(Error::from),))
      })?;
      inst.func_wrap("[method]bucket.set", |mut store, (b, key, val): (Resource<WasiKvBucket>, WasmStr, WasmList<u8>)| {
        charge_kv!(store, "store", "bucket.set");
        let k = try_lift!(lift_bounded_kv_str(&store, key, "kv key")?);
        let v = try_lift!(lift_bounded_kv_bytes(&store, val, "kv value"));
        Ok((kv_bucket_set(store.data(), &b, k, v)?.map_err(Error::from),))
      })?;
      inst.func_wrap("[method]bucket.delete", |mut store, (b, key): (Resource<WasiKvBucket>, WasmStr)| {
        charge_kv!(store, "store", "bucket.delete");
        let k = key.to_str(&store)?;
        Ok((kv_with_key_ref(store.data(), &b, &k, |kv, s, k| {
          kv.delete(s, k).map_err(KvErr::Other)?;
          Ok(())
        })?
        .map_err(Error::from),))
      })?;
      inst.func_wrap("[method]bucket.exists", |mut store, (b, key): (Resource<WasiKvBucket>, WasmStr)| {
        charge_kv!(store, "store", "bucket.exists");
        let k = key.to_str(&store)?;
        Ok((kv_with_key_ref(store.data(), &b, &k, |kv, s, k| Ok(kv.exists(s, k)))?.map_err(Error::from),))
      })?;
      inst.func_wrap("[method]bucket.list-keys", |mut store, (b, cursor): (Resource<WasiKvBucket>, Option<WasmStr>)| {
        charge_kv!(store, "store", "bucket.list-keys");
        let cursor = try_lift!(cursor.map(|c| lift_bounded_kv_str(&store, c, "kv cursor")).transpose()?.transpose());
        Ok((kv_bucket_list_keys(store.data(), &b, cursor)?.map(|(keys, cursor)| KeyResponse { keys, cursor }).map_err(Error::from),))
      })?;
    }
    {
      use wasi::$pkg::{atomics::CasError, store::Error};
      let mut inst = $linker.instance(concat!("wasi:keyvalue/atomics@", $ver))?;
      inst.resource("cas", ResourceType::host::<WasiKvCas>(), |mut store, rep| {
        let s = store.data_mut();
        s.wasi_cloud_resources.drop_rep::<WasiKvCas>(&mut s.wasi_table, rep)
      })?;
      inst.func_wrap("increment", |mut store, (b, key, delta): (Resource<WasiKvBucket>, WasmStr, i64)| {
        charge_kv!(store, "atomics", "increment");
        let k = try_lift!(lift_bounded_kv_str(&store, key, "kv key")?);
        let (s, kv) = try_lift!(resolve_kv_bucket(store.data(), &b)?);
        Ok((HostKvService::increment(&kv, s, k, delta).map_err(Error::Other),))
      })?;
      inst.func_wrap("[static]cas.new", |mut store, (b, key): (Resource<WasiKvBucket>, WasmStr)| {
        charge_kv!(store, "atomics", "cas.new");
        let k = try_lift!(lift_bounded_kv_str(&store, key, "kv key")?);
        let (s, kv) = try_lift!(resolve_kv_bucket(store.data(), &b)?);
        Ok((push_cas_resource(store.data_mut(), s, k, &kv).map_err(Error::from),))
      })?;
      inst.func_wrap("[method]cas.current", |mut store, (cas,): (Resource<WasiKvCas>,)| {
        charge_kv!(store, "atomics", "cas.current");
        Ok((Ok::<_, Error>(store.data().wasi_table.get(&cas)?.current_value.as_deref().map(<[u8]>::to_vec)),))
      })?;
      inst.func_wrap("swap", |mut store, (cas, val): (Resource<WasiKvCas>, WasmList<u8>)| {
        let err_res = match charge_host_call(&mut store, concat!("wasi:keyvalue/atomics@", $ver, ".swap"))? {
          Err(err) => Some(Error::Other(err)),
          Ok(()) => match lift_bounded_kv_bytes(&store, val, "kv value") {
            Ok(v) => {
              return Ok((match kv_cas_swap(store.data_mut(), cas, v)? {
                CasOutcome::Swapped => Ok(()),
                CasOutcome::Failed(next_cas) => Err(CasError::CasFailed(next_cas)),
                CasOutcome::StoreError(err) => Err(CasError::StoreError(err.into())),
              },));
            }
            Err(err) => Some(err.into()),
          },
        };
        let data = store.data_mut();
        if data.wasi_table.delete(cas).is_ok() {
          data.wasi_cloud_resources.dec();
        }
        Ok((Err(CasError::StoreError(err_res.unwrap_or_else(|| Error::Other(String::new())))),))
      })?;
    }
    {
      use wasi::$pkg::store::Error;
      let mut inst = $linker.instance(concat!("wasi:keyvalue/batch@", $ver))?;
      inst.func_wrap("get-many", |mut store, (b, keys): (Resource<WasiKvBucket>, WasmList<WasmStr>)| {
        charge_kv!(store, "batch", "get-many");
        let keys = try_lift!(lift_bounded_kv_keys(&mut store, keys, "get_many")?);
        let (s, kv) = try_lift!(resolve_kv_bucket(store.data(), &b)?);
        let vals = try_lift!(HostKvService::get_many_bounded(&kv, &s, &keys, store.data().caller_context.max_payload_bytes()).map_err(KvErr::Other));
        Ok((Ok::<_, Error>(keys.into_iter().zip(vals).map(|($k, $v)| $map_get_many).collect::<Vec<_>>()),))
      })?;
      inst.func_wrap("set-many", |mut store, (b, kvs): (Resource<WasiKvBucket>, WasmList<(WasmStr, WasmList<u8>)>)| {
        charge_kv!(store, "batch", "set-many");
        let entries = try_lift!(lift_bounded_kv_set_many(&mut store, kvs)?);
        let (s, kv) = try_lift!(resolve_kv_bucket(store.data(), &b)?);
        Ok((HostKvService::set_many(&kv, s, entries, store.data().caller_context.max_payload_bytes()).map_err(Error::Other),))
      })?;
      inst.func_wrap("delete-many", |mut store, (b, keys): (Resource<WasiKvBucket>, WasmList<WasmStr>)| {
        charge_kv!(store, "batch", "delete-many");
        let keys = try_lift!(lift_bounded_kv_keys(&mut store, keys, "delete_many")?);
        let (s, kv) = try_lift!(resolve_kv_bucket(store.data(), &b)?);
        Ok((HostKvService::delete_many(&kv, &s, &keys).map(|_| ()).map_err(Error::Other),))
      })?;
    }
  }};
}
pub(super) fn add_to_linker(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  link_config_store!(linker, "wasi:config/store@0.2.0-draft-2024-09-27", config0_2_0_draft_2024_09_27);
  link_config_store!(linker, "wasi:config/store@0.2.0-rc.1", config0_2_0_rc_1);
  link_keyvalue_pkg!(linker, "0.2.0-draft", keyvalue0_2_0_draft, |k, v| v.map(|b| (k, b.to_vec())));
  link_keyvalue_pkg!(linker, "0.2.0-draft2", keyvalue0_2_0_draft2, |k, v| (k, v.map(|b| b.to_vec())));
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
