use super::{
  store::{HostHeapReservation, WasmStoreState, charge_host_call},
  trace::{
    WasmOtelHistogramDataPoint, WasmOtelLogRecord, WasmOtelMetricData, WasmOtelMetricDataPoint, WasmOtelMetricRecord, WasmOtelMetricValue, WasmSpanEvent, WasmSpanKind, WasmSpanRecord, WasmSpanStatus,
    current_trace_context,
  },
};
use crate::{
  abi::WasmLogLevel,
  stores::{KvOpError, KvStore},
  wire::services::kv::{KvCasResult, KvSetEntry},
};
use std::{
  sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
  },
  time::Duration,
};
use wasmtime::component::{ComponentType, Lift, Linker, Resource, ResourceType, WasmList, WasmStr};
use wasmtime_wasi::ResourceTable;
wasmtime::component::bindgen!({
  path: "wit/wasi-cloud",
  world: "wasi-cloud",
  with: {
    "wasi:io": wasmtime_wasi::p2::bindings::io,
    "wasi:keyvalue/store@0.2.0-draft.bucket": WasiKvBucket,
    "wasi:keyvalue/atomics@0.2.0-draft.cas": WasiKvCas,
    "wasi:keyvalue/store@0.2.0-draft2.bucket": WasiKvBucket,
    "wasi:keyvalue/atomics@0.2.0-draft2.cas": WasiKvCas,
    "wasi:blobstore/types@0.2.0-draft.incoming-value": super::wasi_cloud_blob::WasiBlobIncomingValue,
    "wasi:blobstore/types@0.2.0-draft.outgoing-value": super::wasi_cloud_blob::WasiBlobOutgoingValue,
    "wasi:blobstore/container@0.2.0-draft.container": super::wasi_cloud_blob::WasiBlobContainer,
    "wasi:blobstore/container@0.2.0-draft.stream-object-names": super::wasi_cloud_blob::WasiBlobObjectNameStream,
    "wasi:messaging/types@0.2.0-draft.client": super::wasi_cloud_messaging::WasiMessagingClient,
    "wasi:messaging/types@0.2.0-draft.message": super::wasi_cloud_messaging::WasiMessagingMessage,
  },
  imports: { default: async | trappable },
});
pub(super) use self::wasi::blobstore as blobstore_wit;
pub(super) use self::wasi::messaging as messaging_wit;
// Required to be `pub` by `wasmtime::component::bindgen!` `with:` re-exports.
#[allow(unreachable_pub)]
pub struct WasiKvBucket {
  store_name: String,
  _reservation: HostHeapReservation,
}
#[allow(unreachable_pub)]
pub struct WasiKvCas {
  store_name: String,
  key: String,
  expected_version: Option<u64>,
  current_value: Option<Arc<[u8]>>,
  _reservation: HostHeapReservation,
}
#[derive(Clone)]
pub(super) struct WasiCloudResourceTracker {
  live_handles: Arc<AtomicUsize>,
}
impl Default for WasiCloudResourceTracker {
  fn default() -> Self {
    Self { live_handles: Arc::new(AtomicUsize::new(0)) }
  }
}
pub(super) struct WasiCloudResourceGuard {
  live_handles: Arc<AtomicUsize>,
}
impl Drop for WasiCloudResourceGuard {
  fn drop(&mut self) {
    self.live_handles.fetch_sub(1, Ordering::AcqRel);
  }
}
impl WasiCloudResourceTracker {
  #[inline]
  pub(super) fn live_handles(&self) -> usize {
    self.live_handles.load(Ordering::Acquire)
  }
  #[inline]
  pub(super) fn dec(&mut self) {
    let _ = self.live_handles.try_update(Ordering::AcqRel, Ordering::Acquire, |n| Some(n.saturating_sub(1)));
  }
  #[inline]
  pub(super) fn acquire_guard(&self) -> WasiCloudResourceGuard {
    self.live_handles.fetch_add(1, Ordering::AcqRel);
    WasiCloudResourceGuard { live_handles: Arc::clone(&self.live_handles) }
  }
  pub(super) fn push<T: 'static + Send>(&mut self, table: &mut ResourceTable, val: T) -> Result<Resource<T>, wasmtime_wasi::ResourceTableError> {
    let res = table.push(val)?;
    self.live_handles.fetch_add(1, Ordering::AcqRel);
    Ok(res)
  }
  pub(super) fn drop_rep<T: 'static + Send>(&mut self, table: &mut ResourceTable, rep: u32) -> wasmtime::Result<()> {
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
impl From<KvOpError> for KvErr {
  fn from(err: KvOpError) -> Self {
    match err {
      KvOpError::AccessDenied(..) => Self::AccessDenied,
      KvOpError::Other(m) => Self::Other(m),
    }
  }
}
async fn run_wasi_kv_write<T: Send + 'static>(kv: KvStore, timeout: Option<Duration>, label: &'static str, op: impl FnOnce(KvStore) -> Result<T, String> + Send + 'static) -> Result<T, KvErr> {
  let fut = kv.run_blocking_write(op);
  match timeout {
    Some(dur) => tokio::time::timeout(dur, fut).await.map_err(|_| KvErr::Other(format!("{label} timed out after {}ms", dur.as_millis())))?.map_err(KvErr::Other),
    None => fut.await.map_err(KvErr::Other),
  }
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
fn push_cas_entry(state: &mut WasmStoreState, store_name: String, key: String, entry: Option<(Arc<[u8]>, u64)>) -> Result<Resource<WasiKvCas>, KvErr> {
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
fn push_cas_resource(state: &mut WasmStoreState, store_name: String, key: String, kv: &KvStore) -> Result<Resource<WasiKvCas>, KvErr> {
  let entry = kv.get_versioned_shared(&store_name, &key);
  push_cas_entry(state, store_name, key, entry)
}
fn resolve_kv_bucket(state: &WasmStoreState, bucket: &Resource<WasiKvBucket>) -> wasmtime::Result<Result<(String, KvStore), KvErr>> {
  Ok(resolve_kv_bucket_ref(state, bucket)?.map(|(s, kv)| (s.to_owned(), kv.clone())))
}
pub(super) fn max_batch_items(state: &WasmStoreState) -> usize {
  state.kv_store.as_ref().map_or(crate::stores::DEFAULT_MAX_BATCH_ITEMS, KvStore::max_batch_items)
}
fn lift_bounded_kv_str(store: &wasmtime::StoreContextMut<'_, WasmStoreState>, s: &WasmStr, kind: &str) -> wasmtime::Result<Result<String, KvErr>> {
  let borrowed = s.to_str(store)?;
  if let Err(err) = check_kv_len(store.data(), kind, borrowed.len()) {
    return Ok(Err(err));
  }
  Ok(Ok(borrowed.into_owned()))
}
fn lift_bounded_kv_bytes(store: &wasmtime::StoreContextMut<'_, WasmStoreState>, b: &WasmList<u8>, kind: &str) -> Result<Vec<u8>, KvErr> {
  let slice = b.as_le_slice(store);
  check_kv_len(store.data(), kind, slice.len())?;
  Ok(slice.to_vec())
}
fn config_get_str(state: &WasmStoreState, key: &str) -> Result<Option<String>, String> {
  check_payload_len(state, "config key", key.len())?;
  state.caller_context.check_variable(key)?;
  let svc = state.variables_store.as_ref().ok_or_else(|| "variables store is not attached".to_owned())?;
  let value = svc.get(&state.caller_context, key);
  if let Some(ref v) = value {
    check_payload_len(state, "config value", v.len())?;
  }
  Ok(value)
}
fn config_get_all(state: &WasmStoreState) -> Result<Vec<(String, String)>, String> {
  let svc = state.variables_store.as_ref().ok_or_else(|| "variables store is not attached".to_owned())?;
  let max = state.caller_context.max_payload_bytes();
  let keys = svc.list_keys(&state.caller_context);
  let (mut out, mut total) = (Vec::with_capacity(keys.len()), 0usize);
  for key in keys {
    if let Some(val) = svc.get(&state.caller_context, &key) {
      add_bounded_pair_payload(&mut total, key.len(), val.len(), max, "config get-all payload")?;
      out.push((key, val));
    }
  }
  Ok(out)
}
fn kv_open(state: &mut WasmStoreState, identifier: String) -> Result<Resource<WasiKvBucket>, KvErr> {
  KvStore::check_caller_store(&state.caller_context, &identifier)?;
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
    kv.with_value(s, k, |v| match v {
      Some(bytes) => {
        KvStore::check_caller_value_len(&state.caller_context, bytes.len())?;
        Ok(Some(bytes.to_vec()))
      }
      None => Ok(None),
    })
  })
}
fn kv_bucket_list_keys(state: &WasmStoreState, self_: &Resource<WasiKvBucket>, cursor: Option<&str>) -> wasmtime::Result<Result<KvKeyPage, KvErr>> {
  let (store_name, kv) = try_kv!(resolve_kv_bucket_ref(state, self_)?);
  Ok(kv.validated_list_keys_page(&state.caller_context, store_name, None, cursor, None).map(|p| (p.keys, p.next_cursor)).map_err(KvErr::from))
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
fn lift_bounded_kv_keys(store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, keys: &WasmList<WasmStr>, op: &str) -> wasmtime::Result<Result<Vec<String>, KvErr>> {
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
fn lift_bounded_kv_set_many(store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, kvs: &WasmList<(WasmStr, WasmList<u8>)>) -> wasmtime::Result<Result<Vec<KvSetEntry>, KvErr>> {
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
    let v = v_wasm.as_le_slice(&*store);
    try_kv!(check_kv_len(store.data(), "kv value", v.len()));
    let k = k_wasm.to_str(&*store)?;
    try_kv!(check_kv_len(store.data(), "kv key", k.len()));
    try_kv!(add_bounded_pair_payload(&mut total, k.len(), v.len(), max, "kv set-many payload").map_err(KvErr::Other));
    out.push(KvSetEntry { key: k.into_owned(), value: v.to_vec(), ttl_ms: None });
  }
  Ok(Ok(out))
}
fn resolve_kv_bucket_ref<'a>(state: &'a WasmStoreState, bucket: &Resource<WasiKvBucket>) -> wasmtime::Result<Result<(&'a str, &'a KvStore), KvErr>> {
  let store_name = state.wasi_table.get(bucket)?.store_name.as_str();
  if let Err(err) = KvStore::check_caller_store(&state.caller_context, store_name) {
    return Ok(Err(err.into()));
  }
  Ok(state.kv_store.as_ref().map(|kv| (store_name, kv)).ok_or(KvErr::NoSuchStore))
}
fn kv_with_key_ref<R>(state: &WasmStoreState, self_: &Resource<WasiKvBucket>, key: &str, f: impl FnOnce(&KvStore, &str, &str) -> Result<R, KvErr>) -> wasmtime::Result<Result<R, KvErr>> {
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
    macro_rules! try_ready_trap {
      ($e:expr) => {
        match $e {
          Ok(v) => v,
          Err(err) => ready_ret!(Err(err.into())),
        }
      };
    }
    macro_rules! try_ready_kv {
      ($e:expr) => {
        match $e {
          Ok(v) => v,
          Err(err) => ready_ret!(Ok((Err(Error::from(err)),))),
        }
      };
    }
    macro_rules! charge_kv_sync {
      ($store:expr, $iface:literal, $op:literal) => {
        match charge_host_call(&mut $store, concat!("wasi:keyvalue/", $iface, "@", $ver, ".", $op)) {
          Ok(Ok(())) => {}
          Ok(Err(err)) => ready_ret!(Ok((Err(Error::Other(err)),))),
          Err(trap) => ready_ret!(Err(trap)),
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
        let id = try_lift!(lift_bounded_kv_str(&store, &id, "kv store identifier")?);
        Ok((kv_open(store.data_mut(), id).map_err(Error::from),))
      })?;
      inst.func_wrap("[method]bucket.get", |mut store, (b, key): (Resource<WasiKvBucket>, WasmStr)| {
        charge_kv!(store, "store", "bucket.get");
        let k = key.to_str(&store)?;
        Ok((kv_bucket_get_str(store.data(), &b, &k)?.map_err(Error::from),))
      })?;
      inst.func_wrap_async("[method]bucket.set", |mut store, (b, key, val): (Resource<WasiKvBucket>, WasmStr, WasmList<u8>)| {
        charge_kv_sync!(store, "store", "bucket.set");
        try_ready_kv!(check_kv_len(store.data(), "kv value", val.len()));
        let k_borrowed = try_ready_trap!(key.to_str(&store));
        try_ready_kv!(check_kv_len(store.data(), "kv key", k_borrowed.len()));
        let v = try_ready_kv!(lift_bounded_kv_bytes(&store, &val, "kv value"));
        let (store_name, kv) = try_ready_kv!(try_ready_trap!(resolve_kv_bucket_ref(store.data(), &b)));
        if !kv.has_backend_for(store_name) {
          let res = kv.set_ref(store_name, &k_borrowed, v, None).map_err(|e| Error::from(KvErr::Other(e)));
          ready_ret!(Ok((res,)));
        }
        let (s, k, kv, timeout) = (store_name.to_owned(), k_borrowed.into_owned(), kv.clone(), store.data().caller_context.limits.max_call_duration);
        Box::new(async move { Ok((run_wasi_kv_write(kv, timeout, concat!("wasi:keyvalue/store@", $ver, ".bucket.set"), move |kv| kv.set(s, k, v, None)).await.map_err(Error::from),)) })
      })?;
      inst.func_wrap_async("[method]bucket.delete", |mut store, (b, key): (Resource<WasiKvBucket>, WasmStr)| {
        charge_kv_sync!(store, "store", "bucket.delete");
        let k_borrowed = try_ready_trap!(key.to_str(&store));
        try_ready_kv!(check_kv_len(store.data(), "kv key", k_borrowed.len()));
        let (store_name, kv) = try_ready_kv!(try_ready_trap!(resolve_kv_bucket_ref(store.data(), &b)));
        if !kv.has_backend_for(store_name) {
          let res = kv.try_delete(store_name, &k_borrowed).map(|_| ()).map_err(|e| Error::from(KvErr::Other(e)));
          ready_ret!(Ok((res,)));
        }
        let (s, k, kv, timeout) = (store_name.to_owned(), k_borrowed.into_owned(), kv.clone(), store.data().caller_context.limits.max_call_duration);
        Box::new(async move { Ok((run_wasi_kv_write(kv, timeout, concat!("wasi:keyvalue/store@", $ver, ".bucket.delete"), move |kv| kv.try_delete(&s, &k).map(|_| ())).await.map_err(Error::from),)) })
      })?;
      inst.func_wrap("[method]bucket.exists", |mut store, (b, key): (Resource<WasiKvBucket>, WasmStr)| {
        charge_kv!(store, "store", "bucket.exists");
        let k = key.to_str(&store)?;
        Ok((kv_with_key_ref(store.data(), &b, &k, |kv, s, k| Ok(kv.exists(s, k)))?.map_err(Error::from),))
      })?;
      inst.func_wrap("[method]bucket.list-keys", |mut store, (b, cursor): (Resource<WasiKvBucket>, Option<WasmStr>)| {
        charge_kv!(store, "store", "bucket.list-keys");
        let cursor = try_lift!(cursor.map(|c| lift_bounded_kv_str(&store, &c, "kv cursor")).transpose()?.transpose());
        Ok((kv_bucket_list_keys(store.data(), &b, cursor.as_deref())?.map(|(keys, cursor)| KeyResponse { keys, cursor }).map_err(Error::from),))
      })?;
    }
    {
      use wasi::$pkg::{atomics::CasError, store::Error};
      let mut inst = $linker.instance(concat!("wasi:keyvalue/atomics@", $ver))?;
      inst.resource("cas", ResourceType::host::<WasiKvCas>(), |mut store, rep| {
        let s = store.data_mut();
        s.wasi_cloud_resources.drop_rep::<WasiKvCas>(&mut s.wasi_table, rep)
      })?;
      inst.func_wrap_async("increment", |mut store, (b, key, delta): (Resource<WasiKvBucket>, WasmStr, i64)| {
        charge_kv_sync!(store, "atomics", "increment");
        let k_borrowed = try_ready_trap!(key.to_str(&store));
        try_ready_kv!(check_kv_len(store.data(), "kv key", k_borrowed.len()));
        let (store_name, kv) = try_ready_kv!(try_ready_trap!(resolve_kv_bucket_ref(store.data(), &b)));
        if !kv.has_backend_for(store_name) {
          let res = kv.increment_ref(store_name, &k_borrowed, delta, None).map_err(|e| Error::from(KvErr::Other(e)));
          ready_ret!(Ok((res,)));
        }
        let (s, k, kv, timeout) = (store_name.to_owned(), k_borrowed.into_owned(), kv.clone(), store.data().caller_context.limits.max_call_duration);
        Box::new(async move { Ok((run_wasi_kv_write(kv, timeout, concat!("wasi:keyvalue/atomics@", $ver, ".increment"), move |kv| kv.increment(s, k, delta, None)).await.map_err(Error::from),)) })
      })?;
      inst.func_wrap("[static]cas.new", |mut store, (b, key): (Resource<WasiKvBucket>, WasmStr)| {
        charge_kv!(store, "atomics", "cas.new");
        let k = try_lift!(lift_bounded_kv_str(&store, &key, "kv key")?);
        let (s, kv) = try_lift!(resolve_kv_bucket(store.data(), &b)?);
        Ok((push_cas_resource(store.data_mut(), s, k, &kv).map_err(Error::from),))
      })?;
      inst.func_wrap("[method]cas.current", |mut store, (cas,): (Resource<WasiKvCas>,)| {
        charge_kv!(store, "atomics", "cas.current");
        Ok((Ok::<_, Error>(store.data().wasi_table.get(&cas)?.current_value.as_deref().map(<[u8]>::to_vec)),))
      })?;
      inst.func_wrap_async("swap", |mut store, (cas, val): (Resource<WasiKvCas>, WasmList<u8>)| {
        let val_res = match charge_host_call(&mut store, concat!("wasi:keyvalue/atomics@", $ver, ".swap")) {
          Ok(Ok(())) => lift_bounded_kv_bytes(&store, &val, "kv value").map_err(Error::from),
          Ok(Err(err)) => Err(Error::Other(err)),
          Err(trap) => ready_ret!(Err(trap)),
        };
        let value = match val_res {
          Ok(v) => v,
          Err(err) => {
            let data = store.data_mut();
            if data.wasi_table.delete(cas).is_ok() {
              data.wasi_cloud_resources.dec();
            }
            ready_ret!(Ok((Err(CasError::StoreError(err)),)));
          }
        };
        let state = store.data_mut();
        let WasiKvCas { store_name, key, expected_version, current_value: _, _reservation } = try_ready_trap!(state.wasi_table.delete(cas));
        drop(_reservation);
        state.wasi_cloud_resources.dec();
        if let Err(err) = KvStore::check_caller_store(&state.caller_context, &store_name) {
          ready_ret!(Ok((Err(CasError::StoreError(KvErr::from(err).into())),)));
        }
        let Some(kv) = state.kv_store.as_ref() else {
          ready_ret!(Ok((Err(CasError::StoreError(KvErr::NoSuchStore.into())),)));
        };
        if !kv.has_backend_for(&store_name) {
          let outcome = match kv.compare_and_swap_ref(&store_name, &key, expected_version, value, None) {
            Ok(KvCasResult::Swapped { .. }) => Ok(()),
            Ok(KvCasResult::Conflict { .. }) => {
              let entry = kv.get_versioned_shared(&store_name, &key);
              match push_cas_entry(state, store_name, key, entry) {
                Ok(next_cas) => Err(CasError::CasFailed(next_cas)),
                Err(err) => Err(CasError::StoreError(err.into())),
              }
            }
            Err(err) => Err(CasError::StoreError(KvErr::Other(err).into())),
          };
          ready_ret!(Ok((outcome,)));
        }
        let kv = kv.clone();
        let timeout = state.caller_context.limits.max_call_duration;
        let (s_move, k_move) = (store_name.clone(), key.clone());
        Box::new(async move {
          let outcome = match run_wasi_kv_write(kv.clone(), timeout, concat!("wasi:keyvalue/atomics@", $ver, ".swap"), move |s| s.compare_and_swap(s_move, k_move, expected_version, value, None)).await
          {
            Ok(KvCasResult::Swapped { .. }) => Ok(()),
            Ok(KvCasResult::Conflict { .. }) => match push_cas_resource(store.data_mut(), store_name, key, &kv) {
              Ok(next_cas) => Err(CasError::CasFailed(next_cas)),
              Err(err) => Err(CasError::StoreError(err.into())),
            },
            Err(err) => Err(CasError::StoreError(err.into())),
          };
          Ok((outcome,))
        })
      })?;
    }
    {
      use wasi::$pkg::store::Error;
      let mut inst = $linker.instance(concat!("wasi:keyvalue/batch@", $ver))?;
      inst.func_wrap("get-many", |mut store, (b, keys): (Resource<WasiKvBucket>, WasmList<WasmStr>)| {
        charge_kv!(store, "batch", "get-many");
        let keys = try_lift!(lift_bounded_kv_keys(&mut store, &keys, "get_many")?);
        let (s, kv) = try_lift!(resolve_kv_bucket(store.data(), &b)?);
        let vals = try_lift!(kv.validated_get_many(&store.data().caller_context, &s, &keys).map_err(KvErr::from));
        Ok((Ok::<_, Error>(keys.into_iter().zip(vals).map(|($k, $v)| $map_get_many).collect::<Vec<_>>()),))
      })?;
      inst.func_wrap_async("set-many", |mut store, (b, kvs): (Resource<WasiKvBucket>, WasmList<(WasmStr, WasmList<u8>)>)| {
        charge_kv_sync!(store, "batch", "set-many");
        let entries = try_ready_kv!(try_ready_trap!(lift_bounded_kv_set_many(&mut store, &kvs)));
        let max_bytes = store.data().caller_context.max_payload_bytes();
        let (store_name, kv) = try_ready_kv!(try_ready_trap!(resolve_kv_bucket_ref(store.data(), &b)));
        if !kv.has_backend_for(store_name) {
          let res = kv.set_many_ref(store_name, entries, Some(max_bytes)).map_err(|e| Error::from(KvErr::Other(e)));
          ready_ret!(Ok((res,)));
        }
        let (s, kv, timeout) = (store_name.to_owned(), kv.clone(), store.data().caller_context.limits.max_call_duration);
        Box::new(
          async move { Ok((run_wasi_kv_write(kv, timeout, concat!("wasi:keyvalue/batch@", $ver, ".set-many"), move |kv| kv.set_many(s, entries, Some(max_bytes))).await.map_err(Error::from),)) },
        )
      })?;
      inst.func_wrap_async("delete-many", |mut store, (b, keys): (Resource<WasiKvBucket>, WasmList<WasmStr>)| {
        charge_kv_sync!(store, "batch", "delete-many");
        let keys = try_ready_kv!(try_ready_trap!(lift_bounded_kv_keys(&mut store, &keys, "delete_many")));
        let (store_name, kv) = try_ready_kv!(try_ready_trap!(resolve_kv_bucket_ref(store.data(), &b)));
        if !kv.has_backend_for(store_name) {
          let res = kv.delete_many(store_name, &keys).map(|_| ()).map_err(|e| Error::from(KvErr::Other(e)));
          ready_ret!(Ok((res,)));
        }
        let (s, kv, timeout) = (store_name.to_owned(), kv.clone(), store.data().caller_context.limits.max_call_duration);
        Box::new(
          async move { Ok((run_wasi_kv_write(kv, timeout, concat!("wasi:keyvalue/batch@", $ver, ".delete-many"), move |kv| kv.delete_many(&s, &keys).map(|_| ())).await.map_err(Error::from),)) },
        )
      })?;
    }
  }};
}
const EMPTY_TRACE_ID: &str = "00000000000000000000000000000000";
const EMPTY_SPAN_ID: &str = "0000000000000000";
#[derive(ComponentType, Lift)]
#[component(record)]
struct LazyOtelKeyValue {
  key: WasmStr,
  value: WasmStr,
}
#[derive(ComponentType, Lift)]
#[component(record)]
struct LazyOtelSpanContext {
  #[component(name = "trace-id")]
  trace_id: WasmStr,
  #[component(name = "span-id")]
  span_id: WasmStr,
  #[component(name = "trace-flags")]
  _trace_flags: wasi::otel::tracing::TraceFlags,
  #[component(name = "is-remote")]
  _is_remote: bool,
  #[component(name = "trace-state")]
  _trace_state: WasmList<(WasmStr, WasmStr)>,
}
#[derive(ComponentType, Lift)]
#[component(record)]
struct LazyOtelEvent {
  name: WasmStr,
  time: wasi::clocks::wall_clock::Datetime,
  attributes: WasmList<LazyOtelKeyValue>,
}
#[derive(ComponentType, Lift)]
#[component(record)]
struct LazyOtelLink {
  #[component(name = "span-context")]
  _span_context: LazyOtelSpanContext,
  #[component(name = "attributes")]
  _attributes: WasmList<LazyOtelKeyValue>,
}
#[derive(ComponentType, Lift)]
#[component(variant)]
enum LazyOtelStatus {
  #[component(name = "unset")]
  Unset,
  #[component(name = "ok")]
  Ok,
  #[component(name = "error")]
  Error(WasmStr),
}
#[derive(ComponentType, Lift)]
#[component(record)]
struct LazyOtelResource {
  #[component(name = "attributes")]
  _attributes: WasmList<LazyOtelKeyValue>,
  #[component(name = "schema-url")]
  _schema_url: Option<WasmStr>,
}
#[derive(ComponentType, Lift)]
#[component(record)]
struct LazyOtelInstrumentationScope {
  name: WasmStr,
  #[component(name = "version")]
  _version: Option<WasmStr>,
  #[component(name = "schema-url")]
  _schema_url: Option<WasmStr>,
  #[component(name = "attributes")]
  _attributes: WasmList<LazyOtelKeyValue>,
}
#[derive(ComponentType, Lift)]
#[component(record)]
struct LazyOtelLogRecord {
  timestamp: Option<wasi::clocks::wall_clock::Datetime>,
  #[component(name = "observed-timestamp")]
  observed_timestamp: Option<wasi::clocks::wall_clock::Datetime>,
  #[component(name = "severity-text")]
  severity_text: Option<WasmStr>,
  #[component(name = "severity-number")]
  severity_number: Option<u8>,
  body: Option<WasmStr>,
  attributes: Option<WasmList<LazyOtelKeyValue>>,
  #[component(name = "event-name")]
  event_name: Option<WasmStr>,
  #[component(name = "resource")]
  _resource: Option<LazyOtelResource>,
  #[component(name = "instrumentation-scope")]
  _instrumentation_scope: Option<LazyOtelInstrumentationScope>,
}
#[derive(ComponentType, Lift)]
#[component(variant)]
enum LazyOtelDataValue {
  #[component(name = "f64")]
  F64(f64),
  #[component(name = "s64")]
  S64(i64),
  #[component(name = "u64")]
  U64(u64),
}
#[derive(ComponentType, Lift)]
#[component(record)]
struct LazyOtelDataPoint {
  attributes: WasmList<LazyOtelKeyValue>,
  value: LazyOtelDataValue,
}
#[derive(ComponentType, Lift)]
#[component(record)]
struct LazyOtelHistogramDataPoint {
  attributes: WasmList<LazyOtelKeyValue>,
  count: u64,
  bounds: WasmList<f64>,
  #[component(name = "bucket-counts")]
  bucket_counts: WasmList<u64>,
  min: Option<f64>,
  max: Option<f64>,
  sum: f64,
}
#[derive(ComponentType, Lift)]
#[component(record)]
struct LazyOtelGauge {
  #[component(name = "data-points")]
  data_points: WasmList<LazyOtelDataPoint>,
  #[component(name = "start-time")]
  _start_time: Option<wasi::clocks::wall_clock::Datetime>,
  time: wasi::clocks::wall_clock::Datetime,
}
#[derive(ComponentType, Lift)]
#[component(record)]
struct LazyOtelSum {
  #[component(name = "data-points")]
  data_points: WasmList<LazyOtelDataPoint>,
  #[component(name = "start-time")]
  _start_time: wasi::clocks::wall_clock::Datetime,
  time: wasi::clocks::wall_clock::Datetime,
  #[component(name = "temporality")]
  _temporality: wasi::otel::metrics::Temporality,
  #[component(name = "is-monotonic")]
  is_monotonic: bool,
}
#[derive(ComponentType, Lift)]
#[component(record)]
struct LazyOtelHistogram {
  #[component(name = "data-points")]
  data_points: WasmList<LazyOtelHistogramDataPoint>,
  #[component(name = "start-time")]
  _start_time: wasi::clocks::wall_clock::Datetime,
  time: wasi::clocks::wall_clock::Datetime,
  #[component(name = "temporality")]
  _temporality: wasi::otel::metrics::Temporality,
}
#[derive(ComponentType, Lift)]
#[component(variant)]
enum LazyOtelMetricData {
  #[component(name = "gauge")]
  Gauge(LazyOtelGauge),
  #[component(name = "sum")]
  Sum(LazyOtelSum),
  #[component(name = "histogram")]
  Histogram(LazyOtelHistogram),
}
#[derive(ComponentType, Lift)]
#[component(record)]
struct LazyOtelMetric {
  name: WasmStr,
  description: WasmStr,
  unit: WasmStr,
  data: LazyOtelMetricData,
}
#[derive(ComponentType, Lift)]
#[component(record)]
struct LazyOtelScopeMetrics {
  scope: LazyOtelInstrumentationScope,
  metrics: WasmList<LazyOtelMetric>,
}
#[derive(ComponentType, Lift)]
#[component(record)]
struct LazyOtelResourceMetrics {
  #[component(name = "resource")]
  _resource: LazyOtelResource,
  #[component(name = "scope-metrics")]
  scope_metrics: WasmList<LazyOtelScopeMetrics>,
}
#[derive(ComponentType, Lift)]
#[component(record)]
struct LazyOtelSpanData {
  name: WasmStr,
  #[component(name = "span-context")]
  span_context: LazyOtelSpanContext,
  #[component(name = "parent-span-id")]
  parent_span_id: WasmStr,
  #[component(name = "span-kind")]
  span_kind: wasi::otel::tracing::SpanKind,
  #[component(name = "start-time")]
  start_time: wasi::clocks::wall_clock::Datetime,
  #[component(name = "end-time")]
  end_time: wasi::clocks::wall_clock::Datetime,
  attributes: WasmList<LazyOtelKeyValue>,
  events: WasmList<LazyOtelEvent>,
  #[component(name = "links")]
  _links: WasmList<LazyOtelLink>,
  status: LazyOtelStatus,
  #[component(name = "instrumentation-scope")]
  _instrumentation_scope: LazyOtelInstrumentationScope,
  #[component(name = "dropped-attributes")]
  _dropped_attributes: u32,
  #[component(name = "dropped-events")]
  _dropped_events: u32,
  #[component(name = "dropped-links")]
  _dropped_links: u32,
}
#[inline]
fn trunc_str(s: &str, max_bytes: usize) -> String {
  s[..s.floor_char_boundary(max_bytes)].to_owned()
}
#[inline]
fn validate_w3c_hex_id(raw: &str, expected_len: usize) -> Option<String> {
  if raw.len() != expected_len || !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) || raw.bytes().all(|b| b == b'0') {
    return None;
  }
  Some(raw.to_owned())
}
fn normalize_otel_attr_value(raw: &str, max_bytes: usize) -> String {
  if max_bytes == 0 {
    return String::new();
  }
  let bytes = raw.as_bytes();
  if bytes.len() >= 2 && bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"' {
    if raw.len() <= max_bytes.saturating_mul(6).saturating_add(2) {
      if let Ok(decoded) = serde_json::from_str::<String>(raw) {
        return if decoded.len() <= max_bytes { decoded } else { trunc_str(&decoded, max_bytes) };
      }
    } else {
      let inner = &raw[1..raw.len() - 1];
      let prefix = &inner[..inner.floor_char_boundary(max_bytes)];
      if !prefix.bytes().any(|b| b == b'\\' || b == b'"' || b < 0x20) {
        return prefix.to_owned();
      }
    }
  }
  trunc_str(raw, max_bytes)
}
fn lift_bounded_map<T: ComponentType + Lift + 'static, U>(
  store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, list: &WasmList<T>, limit: usize, mut map: impl FnMut(&mut wasmtime::StoreContextMut<'_, WasmStoreState>, T) -> wasmtime::Result<U>,
) -> wasmtime::Result<Vec<U>> {
  let count = list.len().min(limit);
  let mut out = Vec::with_capacity(count);
  for i in 0..count {
    let Some(item) = list.get(&mut *store, i) else {
      break;
    };
    out.push(map(store, item?)?);
  }
  Ok(out)
}
fn lift_bounded_otel_attrs(store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, list: &WasmList<LazyOtelKeyValue>, max_attrs: usize, max_str: usize) -> wasmtime::Result<Vec<(String, String)>> {
  lift_bounded_map(store, list, max_attrs, |store, kv| {
    let k = trunc_str(&kv.key.to_str(&*store)?, max_str);
    let v = normalize_otel_attr_value(&kv.value.to_str(&*store)?, max_str);
    Ok((k, v))
  })
}
#[inline]
fn datetime_to_unix_nanos(dt: wasi::clocks::wall_clock::Datetime) -> u64 {
  dt.seconds.saturating_mul(1_000_000_000).saturating_add(u64::from(dt.nanoseconds))
}
fn empty_otel_span_context() -> wasi::otel::tracing::SpanContext {
  wasi::otel::tracing::SpanContext {
    trace_id: EMPTY_TRACE_ID.to_owned(),
    span_id: EMPTY_SPAN_ID.to_owned(),
    trace_flags: wasi::otel::tracing::TraceFlags::empty(),
    is_remote: false,
    trace_state: Vec::new(),
  }
}
fn active_otel_span_context(state: &WasmStoreState) -> wasi::otel::tracing::SpanContext {
  let Some(ctx) = current_trace_context() else {
    return empty_otel_span_context();
  };
  let trace_flags = if (ctx.trace_flags & 0x01) != 0 { wasi::otel::tracing::TraceFlags::SAMPLED } else { wasi::otel::tracing::TraceFlags::empty() };
  wasi::otel::tracing::SpanContext {
    trace_id: ctx.trace_id_hex(),
    span_id: ctx.span_id_hex(),
    trace_flags,
    is_remote: true,
    trace_state: ctx.tracestate_entries(state.max_span_attributes, state.max_span_string_bytes),
  }
}
fn build_bounded_guest_span_record(store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, data: LazyOtelSpanData) -> wasmtime::Result<WasmSpanRecord> {
  use wasi::otel::tracing::SpanKind as K;
  let (max_attrs, max_events, max_str) = {
    let st = store.data();
    (st.max_span_attributes, st.max_span_events, st.max_span_string_bytes)
  };
  let active = current_trace_context();
  let guest_trace_id = validate_w3c_hex_id(&data.span_context.trace_id.to_str(&*store)?, 32);
  let active_trace_id = active.as_ref().map(super::trace::WasmTraceContext::trace_id_hex);
  let same_trace = match (&guest_trace_id, &active_trace_id) {
    (None, Some(_)) => true,
    (Some(g), Some(a)) => g == a,
    _ => false,
  };
  let trace_id = guest_trace_id.or(active_trace_id).unwrap_or_else(|| EMPTY_TRACE_ID.to_owned());
  let span_id = validate_w3c_hex_id(&data.span_context.span_id.to_str(&*store)?, 16).unwrap_or_else(|| EMPTY_SPAN_ID.to_owned());
  let parent_span_id = validate_w3c_hex_id(&data.parent_span_id.to_str(&*store)?, 16).or_else(|| same_trace.then(|| active.as_ref().map(super::trace::WasmTraceContext::span_id_hex)).flatten());
  let name = trunc_str(&data.name.to_str(&*store)?, max_str);
  let start_ns = datetime_to_unix_nanos(data.start_time);
  let end_ns = datetime_to_unix_nanos(data.end_time);
  let start_time_unix_nanos = (start_ns > 0).then_some(start_ns);
  let end_time_unix_nanos = (end_ns > 0).then_some(end_ns);
  let duration_us = match (start_time_unix_nanos, end_time_unix_nanos) {
    (Some(s), Some(e)) => e.saturating_sub(s) / 1_000,
    _ => 0,
  };
  let kind = match data.span_kind {
    K::Client => WasmSpanKind::Client,
    K::Server => WasmSpanKind::Server,
    K::Producer => WasmSpanKind::Producer,
    K::Consumer => WasmSpanKind::Consumer,
    K::Internal => WasmSpanKind::Internal,
  };
  let (is_error, status) = match data.status {
    LazyOtelStatus::Unset => (false, WasmSpanStatus::Unset),
    LazyOtelStatus::Ok => (false, WasmSpanStatus::Ok),
    LazyOtelStatus::Error(msg) => (true, WasmSpanStatus::Error(trunc_str(&msg.to_str(&*store)?, max_str))),
  };
  let attributes = lift_bounded_otel_attrs(store, &data.attributes, max_attrs, max_str)?;
  let events = lift_bounded_map(store, &data.events, max_events, |store, ev| {
    let ev_name = trunc_str(&ev.name.to_str(&*store)?, max_str);
    let ev_attrs = lift_bounded_otel_attrs(store, &ev.attributes, max_attrs, max_str)?;
    Ok(WasmSpanEvent { name: ev_name, time_unix_nanos: datetime_to_unix_nanos(ev.time), attributes: ev_attrs })
  })?;
  Ok(WasmSpanRecord { trace_id, span_id, parent_span_id, name, duration_us, is_error, start_time_unix_nanos, end_time_unix_nanos, kind, status, attributes, events })
}
fn lift_bounded_otel_data_points(
  store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, list: &WasmList<LazyOtelDataPoint>, max_pts: usize, max_attrs: usize, max_str: usize,
) -> wasmtime::Result<Vec<WasmOtelMetricDataPoint>> {
  lift_bounded_map(store, list, max_pts, |store, dp| {
    let value = match dp.value {
      LazyOtelDataValue::F64(v) => WasmOtelMetricValue::F64(v),
      LazyOtelDataValue::S64(v) => WasmOtelMetricValue::I64(v),
      LazyOtelDataValue::U64(v) => WasmOtelMetricValue::U64(v),
    };
    let attributes = lift_bounded_otel_attrs(store, &dp.attributes, max_attrs, max_str)?;
    Ok(WasmOtelMetricDataPoint { value, attributes })
  })
}
fn lift_bounded_list<T: ComponentType + Lift + 'static>(store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, list: &WasmList<T>, limit: usize) -> wasmtime::Result<Vec<T>> {
  lift_bounded_map(store, list, limit, |_, item| Ok(item))
}
fn lift_bounded_otel_metrics(store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, rm: &LazyOtelResourceMetrics, remaining_budget: usize) -> wasmtime::Result<Vec<WasmOtelMetricRecord>> {
  let (max_attrs, max_pts, max_str) = {
    let st = store.data();
    (st.max_span_attributes, st.max_metric_data_points, st.max_span_string_bytes)
  };
  let mut out = Vec::new();
  let scope_count = rm.scope_metrics.len().min(remaining_budget);
  for si in 0..scope_count {
    if out.len() >= remaining_budget {
      break;
    }
    let Some(s_item) = rm.scope_metrics.get(&mut *store, si) else {
      break;
    };
    let sm = s_item?;
    let scope_name = trunc_str(&sm.scope.name.to_str(&*store)?, max_str);
    let m_count = sm.metrics.len().min(remaining_budget.saturating_sub(out.len()));
    for mi in 0..m_count {
      let Some(m_item) = sm.metrics.get(&mut *store, mi) else {
        break;
      };
      let m = m_item?;
      let name = trunc_str(&m.name.to_str(&*store)?, max_str);
      let description = trunc_str(&m.description.to_str(&*store)?, max_str);
      let unit = trunc_str(&m.unit.to_str(&*store)?, max_str);
      let (time_unix_nanos, data) = match m.data {
        LazyOtelMetricData::Gauge(g) => (datetime_to_unix_nanos(g.time), WasmOtelMetricData::Gauge(lift_bounded_otel_data_points(store, &g.data_points, max_pts, max_attrs, max_str)?)),
        LazyOtelMetricData::Sum(s) => {
          (datetime_to_unix_nanos(s.time), WasmOtelMetricData::Sum { is_monotonic: s.is_monotonic, data_points: lift_bounded_otel_data_points(store, &s.data_points, max_pts, max_attrs, max_str)? })
        }
        LazyOtelMetricData::Histogram(h) => {
          let pts = lift_bounded_map(store, &h.data_points, max_pts, |store, hp| {
            let bounds = lift_bounded_list(store, &hp.bounds, max_pts)?;
            let bucket_counts = lift_bounded_list(store, &hp.bucket_counts, max_pts.saturating_add(1))?;
            let attributes = lift_bounded_otel_attrs(store, &hp.attributes, max_attrs, max_str)?;
            Ok(WasmOtelHistogramDataPoint { count: hp.count, sum: hp.sum, min: hp.min, max: hp.max, bounds, bucket_counts, attributes })
          })?;
          (datetime_to_unix_nanos(h.time), WasmOtelMetricData::Histogram(pts))
        }
      };
      out.push(WasmOtelMetricRecord { name, description, unit, scope_name: scope_name.clone(), time_unix_nanos, data });
    }
  }
  Ok(out)
}
fn build_bounded_guest_log_record(store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, data: LazyOtelLogRecord) -> wasmtime::Result<WasmOtelLogRecord> {
  let (max_attrs, max_str) = {
    let st = store.data();
    (st.max_span_attributes, st.max_span_string_bytes)
  };
  let severity_text = data.severity_text.map(|s| Ok::<_, wasmtime::Error>(trunc_str(&s.to_str(&*store)?, max_str))).transpose()?;
  let body = data.body.map(|s| Ok::<_, wasmtime::Error>(normalize_otel_attr_value(&s.to_str(&*store)?, max_str))).transpose()?;
  let event_name = data.event_name.map(|s| Ok::<_, wasmtime::Error>(trunc_str(&s.to_str(&*store)?, max_str))).transpose()?;
  let attributes = match data.attributes {
    Some(ref list) => lift_bounded_otel_attrs(store, list, max_attrs, max_str)?,
    None => Vec::new(),
  };
  Ok(WasmOtelLogRecord {
    timestamp_unix_nanos: data.timestamp.map(datetime_to_unix_nanos),
    observed_timestamp_unix_nanos: data.observed_timestamp.map(datetime_to_unix_nanos),
    severity_text,
    severity_number: data.severity_number,
    body,
    event_name,
    attributes,
  })
}
fn handle_otel_single<T, R>(
  store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, metric: &'static str, data: T, has_hook: fn(&super::handle::WasmPluginObserver) -> bool,
  budget: fn(&mut WasmStoreState) -> (&mut u32, u32), build: fn(&mut wasmtime::StoreContextMut<'_, WasmStoreState>, T) -> wasmtime::Result<R>, record: fn(&super::handle::WasmPluginObserver, &R),
) -> wasmtime::Result<()> {
  if charge_host_call(store, metric)?.is_err() {
    return Ok(());
  }
  if !store.data().observer.as_ref().is_some_and(has_hook) {
    return Ok(());
  }
  {
    let (emitted, max) = budget(store.data_mut());
    if *emitted >= max {
      return Ok(());
    }
    *emitted = emitted.saturating_add(1);
  }
  let rec = build(store, data)?;
  if let Some(obs) = store.data().observer.as_ref() {
    record(obs, &rec);
  }
  Ok(())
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
  {
    let mut inst = linker.instance("wasi:otel/tracing@0.2.0-rc.2")?;
    inst.func_wrap("outer-span-context", |mut store, (): ()| {
      if charge_host_call(&mut store, "wasi:otel/tracing@0.2.0-rc.2.outer-span-context")?.is_err() {
        return Ok((empty_otel_span_context(),));
      }
      Ok((active_otel_span_context(store.data()),))
    })?;
    inst.func_wrap("on-start", |mut store, (_context,): (LazyOtelSpanContext,)| {
      let _ = charge_host_call(&mut store, "wasi:otel/tracing@0.2.0-rc.2.on-start")?;
      Ok(())
    })?;
    inst.func_wrap("on-end", |mut store, (span_data,): (LazyOtelSpanData,)| {
      handle_otel_single(
        &mut store,
        "wasi:otel/tracing@0.2.0-rc.2.on-end",
        span_data,
        super::handle::WasmPluginObserver::has_span_hook,
        |s| (&mut s.guest_spans_emitted, s.max_guest_spans_per_invocation),
        build_bounded_guest_span_record,
        super::handle::WasmPluginObserver::record_span,
      )
    })?;
  }
  {
    let mut inst = linker.instance("wasi:otel/metrics@0.2.0-rc.2")?;
    inst.func_wrap("export", |mut store, (rm,): (LazyOtelResourceMetrics,)| {
      if let Err(err) = charge_host_call(&mut store, "wasi:otel/metrics@0.2.0-rc.2.export")? {
        return Ok((Err(err),));
      }
      let has_hook = store.data().observer.as_ref().is_some_and(super::handle::WasmPluginObserver::has_metric_hook);
      if !has_hook {
        return Ok((Ok(()),));
      }
      let remaining = {
        let data = store.data();
        data.max_guest_metrics_per_invocation.saturating_sub(data.guest_metrics_emitted) as usize
      };
      if remaining == 0 {
        return Ok((Ok(()),));
      }
      let records = lift_bounded_otel_metrics(&mut store, &rm, remaining)?;
      let added = u32::try_from(records.len()).unwrap_or(u32::MAX);
      store.data_mut().guest_metrics_emitted = store.data().guest_metrics_emitted.saturating_add(added);
      if let Some(obs) = store.data().observer.as_ref() {
        for rec in &records {
          obs.record_metric(rec);
        }
      }
      Ok((Ok(()),))
    })?;
  }
  {
    let mut inst = linker.instance("wasi:otel/logs@0.2.0-rc.2")?;
    inst.func_wrap("on-emit", |mut store, (log_data,): (LazyOtelLogRecord,)| {
      handle_otel_single(
        &mut store,
        "wasi:otel/logs@0.2.0-rc.2.on-emit",
        log_data,
        super::handle::WasmPluginObserver::has_log_hook,
        |s| (&mut s.guest_logs_emitted, s.max_guest_logs_per_invocation),
        build_bounded_guest_log_record,
        super::handle::WasmPluginObserver::record_log,
      )
    })?;
  }
  super::wasi_cloud_blob::add_to_linker(linker)?;
  super::wasi_cloud_messaging::add_to_linker(linker)?;
  Ok(())
}
