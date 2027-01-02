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
    "cordis:sql/store@0.1.0.connection": super::wasi_cloud_sql::WasiSqlConnection,
    "cordis:sql/store@0.1.0.transaction": super::wasi_cloud_sql::WasiSqlTransaction,
    "wasmcloud:secrets/store@0.1.0-draft.secret": super::wasi_cloud_secrets::WasiSecretHandle,
  },
  imports: { default: async | trappable },
});
pub(super) use self::wasi::blobstore as blobstore_wit;
pub(super) use self::wasi::messaging as messaging_wit;
pub(super) use self::wasmcloud::secrets as secrets_wit;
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
#[derive(Clone, Default)]
pub(super) struct WasiCloudResourceTracker {
  live_handles: Arc<AtomicUsize>,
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
  fn dec(&self) {
    let _ = self.live_handles.try_update(Ordering::AcqRel, Ordering::Acquire, |n| Some(n.saturating_sub(1)));
  }
  #[inline]
  pub(super) fn acquire_guard(&self) -> WasiCloudResourceGuard {
    self.live_handles.fetch_add(1, Ordering::AcqRel);
    WasiCloudResourceGuard { live_handles: Arc::clone(&self.live_handles) }
  }
  pub(super) fn push<T: 'static + Send>(&self, table: &mut ResourceTable, val: T) -> Result<Resource<T>, wasmtime_wasi::ResourceTableError> {
    let res = table.push(val)?;
    self.live_handles.fetch_add(1, Ordering::AcqRel);
    Ok(res)
  }
  pub(super) fn take_owned<T: 'static + Send>(&self, table: &mut ResourceTable, res: Resource<T>) -> Result<T, wasmtime_wasi::ResourceTableError> {
    let val = table.delete(res)?;
    self.dec();
    Ok(val)
  }
  fn drop_rep<T: 'static + Send>(&self, table: &mut ResourceTable, rep: u32) -> wasmtime::Result<()> {
    let _ = self.take_owned(table, Resource::<T>::new_own(rep))?;
    Ok(())
  }
}
pub(super) fn drop_cloud_resource<T: 'static + Send>(mut store: wasmtime::StoreContextMut<'_, WasmStoreState>, rep: u32) -> wasmtime::Result<()> {
  let s = store.data_mut();
  s.wasi_cloud_resources.drop_rep::<T>(&mut s.wasi_table, rep)
}
const HOST_HEAP_BUDGET_ERR: &str = "WASI host heap budget exceeded";
const MAX_OTEL_METRIC_SCOPES_SCANNED: usize = 256;
pub(super) fn reserve_host_heap(state: &WasmStoreState, bytes: usize) -> Result<HostHeapReservation, String> {
  state.host_heap_budget.try_reserve(bytes).ok_or_else(|| HOST_HEAP_BUDGET_ERR.to_owned())
}
pub(super) fn push_cloud_resource<T: 'static + Send>(state: &mut WasmStoreState, bytes: usize, budget_err: &str, build: impl FnOnce(HostHeapReservation) -> T) -> Result<Resource<T>, String> {
  let Some(reservation) = state.host_heap_budget.try_reserve(bytes) else {
    return Err(budget_err.to_owned());
  };
  state.wasi_cloud_resources.push(&mut state.wasi_table, build(reservation)).map_err(|err| format!("WASI resource table limit exceeded: {err}"))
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
pub(super) async fn run_with_opt_timeout<T>(timeout: Option<Duration>, fut: impl std::future::Future<Output = T>) -> Option<T> {
  match timeout {
    Some(dur) => tokio::time::timeout(dur, fut).await.ok(),
    None => Some(fut.await),
  }
}
pub(super) async fn run_with_timeout_err<T>(timeout: Option<Duration>, label: &'static str, fut: impl std::future::Future<Output = T>) -> Result<T, String> {
  run_with_opt_timeout(timeout, fut).await.ok_or_else(|| format!("{label} timed out after {}ms", timeout.map_or(0, |d| d.as_millis())))
}
async fn run_wasi_kv_write<T: Send + 'static>(kv: KvStore, timeout: Option<Duration>, label: &'static str, op: impl FnOnce(KvStore) -> Result<T, String> + Send + 'static) -> Result<T, KvErr> {
  run_with_timeout_err(timeout, label, kv.run_blocking_write(op)).await.and_then(|res| res).map_err(KvErr::Other)
}
type KvKeyPage = (Vec<String>, Option<String>);
type ReservedKvValue = (Option<Vec<u8>>, HostHeapReservation);
type OtelRecordBuilder<T, R> = fn(&mut wasmtime::StoreContextMut<'_, WasmStoreState>, T) -> wasmtime::Result<Option<(R, HostHeapReservation)>>;
macro_rules! try_kv {
  ($e:expr) => {
    match $e {
      Ok(v) => v,
      Err(err) => return Ok(Err(err)),
    }
  };
}
pub(super) fn check_payload_len(state: &WasmStoreState, kind: &str, len: usize) -> Result<(), String> {
  let max = state.caller_context.max_payload_bytes();
  if len > max { Err(format!("{kind} ({len} bytes) exceeds maximum allowed ({max} bytes)")) } else { Ok(()) }
}
pub(super) fn lift_bounded_str(store: &wasmtime::StoreContextMut<'_, WasmStoreState>, s: &WasmStr, kind: &str) -> wasmtime::Result<Result<String, String>> {
  let borrowed = s.to_str(store)?;
  if let Err(err) = check_payload_len(store.data(), kind, borrowed.len()) {
    return Ok(Err(err));
  }
  Ok(Ok(borrowed.into_owned()))
}
pub(super) fn lift_bounded_bytes(store: &wasmtime::StoreContextMut<'_, WasmStoreState>, b: &WasmList<u8>, kind: &str) -> Result<Vec<u8>, String> {
  let slice = b.as_le_slice(store);
  check_payload_len(store.data(), kind, slice.len())?;
  Ok(slice.to_vec())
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
pub(super) fn spawn_drop_cleanup<C, F1, F2, O1, O2>(runtime: Option<tokio::runtime::Handle>, ctx: C, make_async: impl FnOnce(C) -> F1, make_sync: impl FnOnce(C) -> F2)
where
  F1: Future<Output = O1> + Send + 'static,
  F2: Future<Output = O2>,
{
  if let Some(handle) = tokio::runtime::Handle::try_current().ok().or(runtime) {
    let fut = make_async(ctx);
    handle.spawn(async move {
      let _ = fut.await;
    });
  } else {
    let _ = futures_util::FutureExt::now_or_never(make_sync(ctx));
  }
}
pub(super) fn add_bounded_pair_payload(total: &mut usize, a: usize, b: usize, max: usize, kind: &str) -> Result<(), String> {
  add_bounded_payload(total, a.checked_add(b).ok_or_else(|| format!("{kind} exceeds maximum allowed ({max} bytes)"))?, max, kind)
}
fn push_cas_entry(state: &mut WasmStoreState, store_name: String, key: String, entry: Option<(Arc<[u8]>, u64)>) -> Result<Resource<WasiKvCas>, KvErr> {
  if let Some((ref value, _)) = entry {
    check_kv_len(state, "kv value", value.len())?;
  }
  let (current_value, expected_version) = entry.map_or((None, None), |(v, ver)| (Some(v), Some(ver)));
  let bytes = store_name.len().saturating_add(key.len()).saturating_add(current_value.as_ref().map_or(0, |v| v.len()));
  push_cloud_resource(state, bytes, HOST_HEAP_BUDGET_ERR, |_reservation| WasiKvCas { store_name, key, expected_version, current_value, _reservation }).map_err(KvErr::Other)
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
  Ok(lift_bounded_str(store, s, kind)?.map_err(KvErr::Other))
}
fn lift_bounded_kv_bytes(store: &wasmtime::StoreContextMut<'_, WasmStoreState>, b: &WasmList<u8>, kind: &str) -> Result<Vec<u8>, KvErr> {
  lift_bounded_bytes(store, b, kind).map_err(KvErr::Other)
}
fn config_get_str(state: &WasmStoreState, key: &str) -> Result<(Option<String>, HostHeapReservation), String> {
  check_payload_len(state, "config key", key.len())?;
  state.caller_context.check_variable(key)?;
  let svc = state.variables_store.as_ref().ok_or_else(|| "variables store is not attached".to_owned())?;
  let value = svc.get(&state.caller_context, key);
  let res = if let Some(ref v) = value {
    check_payload_len(state, "config value", v.len())?;
    reserve_host_heap(state, v.len())?
  } else {
    state.host_heap_budget.empty_reservation()
  };
  Ok((value, res))
}
fn config_get_all(state: &mut WasmStoreState) -> Result<Vec<(String, String)>, String> {
  let svc = state.variables_store.as_ref().ok_or_else(|| "variables store is not attached".to_owned())?;
  let max = state.caller_context.max_payload_bytes();
  let keys = svc.list_keys(&state.caller_context);
  let (mut out, mut total, mut res) = (Vec::with_capacity(keys.len()), 0usize, state.host_heap_budget.empty_reservation());
  for key in keys {
    if let Some(val) = svc.get(&state.caller_context, &key) {
      add_bounded_pair_payload(&mut total, key.len(), val.len(), max, "config get-all payload")?;
      if !res.try_grow(key.len().saturating_add(val.len())) {
        return Err(HOST_HEAP_BUDGET_ERR.to_owned());
      }
      out.push((key, val));
    }
  }
  state.retain_lowering_reservation(res);
  Ok(out)
}
fn kv_open(state: &mut WasmStoreState, identifier: String) -> Result<Resource<WasiKvBucket>, KvErr> {
  KvStore::check_caller_store(&state.caller_context, &identifier)?;
  if state.kv_store.is_none() {
    return Err(KvErr::NoSuchStore);
  }
  push_cloud_resource(state, identifier.len(), HOST_HEAP_BUDGET_ERR, |_reservation| WasiKvBucket { store_name: identifier, _reservation }).map_err(KvErr::Other)
}
fn kv_bucket_get_str(state: &WasmStoreState, self_: &Resource<WasiKvBucket>, key: &str) -> wasmtime::Result<Result<ReservedKvValue, KvErr>> {
  kv_with_key_ref(state, self_, key, |kv, s, k| {
    kv.with_value(s, k, |v| match v {
      Some(bytes) => {
        KvStore::check_caller_value_len(&state.caller_context, bytes.len())?;
        let res = reserve_host_heap(state, bytes.len()).map_err(KvErr::Other)?;
        Ok((Some(bytes.to_vec()), res))
      }
      None => Ok((None, state.host_heap_budget.empty_reservation())),
    })
  })
}
fn kv_bucket_list_keys(state: &WasmStoreState, self_: &Resource<WasiKvBucket>, cursor: Option<&str>) -> wasmtime::Result<Result<(KvKeyPage, HostHeapReservation), KvErr>> {
  let (store_name, kv) = try_kv!(resolve_kv_bucket_ref(state, self_)?);
  let page = try_kv!(kv.validated_list_keys_page(&state.caller_context, store_name, None, cursor, None).map_err(KvErr::from));
  let total_bytes = page.keys.iter().map(String::len).fold(page.next_cursor.as_ref().map_or(0, String::len), usize::saturating_add);
  let res = try_kv!(reserve_host_heap(state, total_bytes).map_err(KvErr::Other));
  Ok(Ok(((page.keys, page.next_cursor), res)))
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
    let ctx_slice = &context[..context.floor_char_boundary(max_bytes)];
    let msg_slice = &message[..message.floor_char_boundary(max_bytes)];
    let Some(_res) = state.host_heap_budget.try_reserve(ctx_slice.len().saturating_add(msg_slice.len()).saturating_add(3)) else {
      return;
    };
    let formatted = format!("[{ctx_slice}] {msg_slice}");
    sink(state.plugin_name(), mapped, &formatted[..formatted.floor_char_boundary(max_bytes)]);
  }
}
fn lift_bounded_kv_keys(store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, keys: &WasmList<WasmStr>, op: &str) -> wasmtime::Result<Result<(Vec<String>, HostHeapReservation), KvErr>> {
  let max_batch = max_batch_items(store.data());
  if keys.len() > max_batch {
    return Ok(Err(KvErr::Other(format!("kv {op} batch size ({}) exceeds maximum allowed ({max_batch} items)", keys.len()))));
  }
  let (max, mut out, mut total, mut res) = (store.data().caller_context.max_payload_bytes(), Vec::with_capacity(keys.len()), 0usize, store.data().host_heap_budget.empty_reservation());
  for i in 0..keys.len() {
    let Some(item) = keys.get(&mut *store, i) else {
      break;
    };
    let k = item?.to_str(&*store)?;
    try_kv!(check_kv_len(store.data(), "kv key", k.len()));
    try_kv!(add_bounded_payload(&mut total, k.len(), max, "kv keys payload").map_err(KvErr::Other));
    if !res.try_grow(k.len()) {
      return Ok(Err(KvErr::Other(HOST_HEAP_BUDGET_ERR.to_owned())));
    }
    out.push(k.into_owned());
  }
  Ok(Ok((out, res)))
}
fn lift_bounded_kv_set_many(
  store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, kvs: &WasmList<(WasmStr, WasmList<u8>)>,
) -> wasmtime::Result<Result<(Vec<KvSetEntry>, HostHeapReservation), KvErr>> {
  let max_batch = max_batch_items(store.data());
  if kvs.len() > max_batch {
    return Ok(Err(KvErr::Other(format!("kv set_many batch size ({}) exceeds maximum allowed ({max_batch} items)", kvs.len()))));
  }
  let (max, mut out, mut total, mut res) = (store.data().caller_context.max_payload_bytes(), Vec::with_capacity(kvs.len()), 0usize, store.data().host_heap_budget.empty_reservation());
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
    if !res.try_grow(k.len().saturating_add(v.len())) {
      return Ok(Err(KvErr::Other(HOST_HEAP_BUDGET_ERR.to_owned())));
    }
    out.push(KvSetEntry { key: k.into_owned(), value: v.to_vec(), ttl_ms: None });
  }
  Ok(Ok((out, res)))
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
      charge_sync!(store, concat!($iface, ".get"), Error::Upstream);
      let res = {
        let k = key.to_str(&store)?;
        config_get_str(store.data(), &k)
      };
      match res {
        Ok((val, reservation)) => {
          store.data_mut().retain_lowering_reservation(reservation);
          Ok((Ok(val),))
        }
        Err(err) => Ok((Err(Error::Upstream(err)),)),
      }
    })?;
    inst.func_wrap("get-all", |mut store, (): ()| {
      charge_sync!(store, concat!($iface, ".get-all"), Error::Upstream);
      Ok((config_get_all(store.data_mut()).map_err(Error::Upstream),))
    })?;
  }};
}
impl_kv_err_from!(keyvalue0_2_0_draft, keyvalue0_2_0_draft2);
macro_rules! link_keyvalue_pkg {
  ($linker:expr, $ver:literal, $pkg:ident, |$k:ident, $v:ident| $map_get_many:expr) => {{
    macro_rules! dispatch_kv_write {
      ($store:expr, $b:expr, $iface:literal, $op:literal, |$sn:ident, $kv:ident| $inline:expr, $prep_bg:stmt, |$sn_bg:ident, $kv_bg:ident| $bg:expr) => {{
        let ($sn, $kv) = try_res_async!(try_trap_async!(resolve_kv_bucket_ref($store.data(), &$b)));
        if !$kv.has_backend_for($sn) {
          let res = ($inline).map_err(|e| Error::from(KvErr::Other(e)));
          ready_ret!(Ok((res,)));
        }
        let ($sn_bg, $kv_bg, timeout) = ($sn.to_owned(), $kv.clone(), $store.data().caller_context.limits.max_call_duration);
        $prep_bg
        Box::new(async move { Ok((run_wasi_kv_write($kv_bg, timeout, concat!("wasi:keyvalue/", $iface, "@", $ver, ".", $op), move |$kv_bg| $bg).await.map_err(Error::from),)) })
      }};
      ($store:expr, $b:expr, $iface:literal, $op:literal, |$sn:ident, $kv:ident| $inline:expr, |$sn_bg:ident, $kv_bg:ident| $bg:expr) => {
        dispatch_kv_write!($store, $b, $iface, $op, |$sn, $kv| $inline, (), |$sn_bg, $kv_bg| $bg)
      };
    }
    {
      use wasi::$pkg::store::{Error, KeyResponse};
      let mut inst = $linker.instance(concat!("wasi:keyvalue/store@", $ver))?;
      inst.resource("bucket", ResourceType::host::<WasiKvBucket>(), drop_cloud_resource::<WasiKvBucket>)?;
      inst.func_wrap("open", |mut store, (id,): (WasmStr,)| {
        charge_sync!(store, concat!("wasi:keyvalue/store@", $ver, ".open"), Error::Other);
        let id = try_res_sync!(lift_bounded_kv_str(&store, &id, "kv store identifier")?);
        Ok((kv_open(store.data_mut(), id).map_err(Error::from),))
      })?;
      inst.func_wrap("[method]bucket.get", |mut store, (b, key): (Resource<WasiKvBucket>, WasmStr)| {
        charge_sync!(store, concat!("wasi:keyvalue/store@", $ver, ".bucket.get"), Error::Other);
        let res = {
          let k = key.to_str(&store)?;
          kv_bucket_get_str(store.data(), &b, &k)?
        };
        match res {
          Ok((val, reservation)) => {
            store.data_mut().retain_lowering_reservation(reservation);
            Ok((Ok(val),))
          }
          Err(err) => Ok((Err(Error::from(err)),)),
        }
      })?;
      inst.func_wrap_async("[method]bucket.set", |mut store, (b, key, val): (Resource<WasiKvBucket>, WasmStr, WasmList<u8>)| {
        charge_async!(store, concat!("wasi:keyvalue/store@", $ver, ".bucket.set"), Error::Other);
        try_res_async!(check_kv_len(store.data(), "kv value", val.len()));
        let k_borrowed = try_trap_async!(key.to_str(&store));
        try_res_async!(check_kv_len(store.data(), "kv key", k_borrowed.len()));
        let mut write_res = try_res_async!(reserve_host_heap(store.data(), val.len()).map_err(KvErr::Other));
        let v = try_res_async!(lift_bounded_kv_bytes(&store, &val, "kv value"));
        dispatch_kv_write!(
          store,
          b,
          "store",
          "bucket.set",
          |s, kv| kv.set_ref(s, &k_borrowed, v, None),
          let k = {
            if !write_res.try_grow(k_borrowed.len()) {
              ready_ret!(Ok((Err(Error::Other(HOST_HEAP_BUDGET_ERR.to_owned())),)));
            }
            k_borrowed.into_owned()
          },
          |s, kv| {
            let _write_res = write_res;
            kv.set(s, k, v, None)
          }
        )
      })?;
      inst.func_wrap_async("[method]bucket.delete", |mut store, (b, key): (Resource<WasiKvBucket>, WasmStr)| {
        charge_async!(store, concat!("wasi:keyvalue/store@", $ver, ".bucket.delete"), Error::Other);
        let k_borrowed = try_trap_async!(key.to_str(&store));
        try_res_async!(check_kv_len(store.data(), "kv key", k_borrowed.len()));
        dispatch_kv_write!(
          store,
          b,
          "store",
          "bucket.delete",
          |s, kv| kv.try_delete(s, &k_borrowed).map(|_| ()),
          let (k, write_res) = {
            let write_res = try_res_async!(reserve_host_heap(store.data(), k_borrowed.len()).map_err(KvErr::Other));
            (k_borrowed.into_owned(), write_res)
          },
          |s, kv| {
            let _write_res = write_res;
            kv.try_delete(&s, &k).map(|_| ())
          }
        )
      })?;
      inst.func_wrap("[method]bucket.exists", |mut store, (b, key): (Resource<WasiKvBucket>, WasmStr)| {
        charge_sync!(store, concat!("wasi:keyvalue/store@", $ver, ".bucket.exists"), Error::Other);
        let k = key.to_str(&store)?;
        Ok((kv_with_key_ref(store.data(), &b, &k, |kv, s, k| Ok(kv.exists(s, k)))?.map_err(Error::from),))
      })?;
      inst.func_wrap("[method]bucket.list-keys", |mut store, (b, cursor): (Resource<WasiKvBucket>, Option<WasmStr>)| {
        charge_sync!(store, concat!("wasi:keyvalue/store@", $ver, ".bucket.list-keys"), Error::Other);
        let res = {
          let cursor_str = cursor.as_ref().map(|c| c.to_str(&store)).transpose()?;
          if let Some(ref c) = cursor_str {
            try_res_sync!(check_kv_len(store.data(), "kv cursor", c.len()));
          }
          kv_bucket_list_keys(store.data(), &b, cursor_str.as_deref())?
        };
        match res {
          Ok(((keys, cursor), reservation)) => {
            store.data_mut().retain_lowering_reservation(reservation);
            Ok((Ok(KeyResponse { keys, cursor }),))
          }
          Err(err) => Ok((Err(Error::from(err)),)),
        }
      })?;
    }
    {
      use wasi::$pkg::{atomics::CasError, store::Error};
      let mut inst = $linker.instance(concat!("wasi:keyvalue/atomics@", $ver))?;
      inst.resource("cas", ResourceType::host::<WasiKvCas>(), drop_cloud_resource::<WasiKvCas>)?;
      inst.func_wrap_async("increment", |mut store, (b, key, delta): (Resource<WasiKvBucket>, WasmStr, i64)| {
        charge_async!(store, concat!("wasi:keyvalue/atomics@", $ver, ".increment"), Error::Other);
        let k_borrowed = try_trap_async!(key.to_str(&store));
        try_res_async!(check_kv_len(store.data(), "kv key", k_borrowed.len()));
        dispatch_kv_write!(
          store,
          b,
          "atomics",
          "increment",
          |s, kv| kv.increment_ref(s, &k_borrowed, delta, None),
          let (k, write_res) = {
            let write_res = try_res_async!(reserve_host_heap(store.data(), k_borrowed.len()).map_err(KvErr::Other));
            (k_borrowed.into_owned(), write_res)
          },
          |s, kv| {
            let _write_res = write_res;
            kv.increment(s, k, delta, None)
          }
        )
      })?;
      inst.func_wrap("[static]cas.new", |mut store, (b, key): (Resource<WasiKvBucket>, WasmStr)| {
        charge_sync!(store, concat!("wasi:keyvalue/atomics@", $ver, ".cas.new"), Error::Other);
        let k = try_res_sync!(lift_bounded_kv_str(&store, &key, "kv key")?);
        let (s, kv) = try_res_sync!(resolve_kv_bucket(store.data(), &b)?);
        Ok((push_cas_resource(store.data_mut(), s, k, &kv).map_err(Error::from),))
      })?;
      inst.func_wrap("[method]cas.current", |mut store, (cas,): (Resource<WasiKvCas>,)| {
        charge_sync!(store, concat!("wasi:keyvalue/atomics@", $ver, ".cas.current"), Error::Other);
        Ok((Ok::<_, Error>(store.data().wasi_table.get(&cas)?.current_value.as_deref().map(<[u8]>::to_vec)),))
      })?;
      inst.func_wrap_async("swap", |mut store, (cas, val): (Resource<WasiKvCas>, WasmList<u8>)| {
        let val_res = match charge_host_call(&mut store, concat!("wasi:keyvalue/atomics@", $ver, ".swap")) {
          Ok(Ok(())) => check_kv_len(store.data(), "kv value", val.len())
            .and_then(|()| reserve_host_heap(store.data(), val.len()).map_err(KvErr::Other))
            .and_then(|res| lift_bounded_kv_bytes(&store, &val, "kv value").map(|v| (v, res)))
            .map_err(Error::from),
          Ok(Err(err)) => Err(Error::Other(err)),
          Err(trap) => ready_ret!(Err(trap)),
        };
        let (value, mut val_reservation) = match val_res {
          Ok(pair) => pair,
          Err(err) => {
            let data = store.data_mut();
            let _ = data.wasi_cloud_resources.take_owned(&mut data.wasi_table, cas);
            ready_ret!(Ok((Err(CasError::StoreError(err)),)));
          }
        };
        let state = store.data_mut();
        let WasiKvCas { store_name, key, expected_version, current_value: _, _reservation } = try_trap_async!(state.wasi_cloud_resources.take_owned(&mut state.wasi_table, cas));
        drop(_reservation);
        if let Err(err) = KvStore::check_caller_store(&state.caller_context, &store_name) {
          ready_ret!(Ok((Err(CasError::StoreError(KvErr::from(err).into())),)));
        }
        let Some(kv) = state.kv_store.as_ref() else {
          ready_ret!(Ok((Err(CasError::StoreError(KvErr::NoSuchStore.into())),)));
        };
        let map_cas_outcome = |state: &mut WasmStoreState, kv: &KvStore, store_name: String, key: String, res: Result<KvCasResult, KvErr>| match res {
          Ok(KvCasResult::Swapped { .. }) => Ok(()),
          Ok(KvCasResult::Conflict { .. }) => match push_cas_resource(state, store_name, key, kv) {
            Ok(next_cas) => Err(CasError::CasFailed(next_cas)),
            Err(err) => Err(CasError::StoreError(err.into())),
          },
          Err(err) => Err(CasError::StoreError(err.into())),
        };
        if !kv.has_backend_for(&store_name) {
          let kv = kv.clone();
          let res = kv.compare_and_swap_ref(&store_name, &key, expected_version, value, None).map_err(KvErr::Other);
          drop(val_reservation);
          ready_ret!(Ok((map_cas_outcome(state, &kv, store_name, key, res),)));
        }
        let kv = kv.clone();
        let timeout = state.caller_context.limits.max_call_duration;
        if !val_reservation.try_grow(store_name.len().saturating_add(key.len())) {
          ready_ret!(Ok((Err(CasError::StoreError(Error::Other(HOST_HEAP_BUDGET_ERR.to_owned()))),)));
        }
        let (s_move, k_move) = (store_name.clone(), key.clone());
        Box::new(async move {
          let res = run_wasi_kv_write(kv.clone(), timeout, concat!("wasi:keyvalue/atomics@", $ver, ".swap"), move |s| s.compare_and_swap(s_move, k_move, expected_version, value, None)).await;
          drop(val_reservation);
          Ok((map_cas_outcome(store.data_mut(), &kv, store_name, key, res),))
        })
      })?;
    }
    {
      use wasi::$pkg::store::Error;
      let mut inst = $linker.instance(concat!("wasi:keyvalue/batch@", $ver))?;
      inst.func_wrap("get-many", |mut store, (b, keys): (Resource<WasiKvBucket>, WasmList<WasmStr>)| {
        charge_sync!(store, concat!("wasi:keyvalue/batch@", $ver, ".get-many"), Error::Other);
        let (keys, mut res) = try_res_sync!(lift_bounded_kv_keys(&mut store, &keys, "get_many")?);
        let (s, kv) = try_res_sync!(resolve_kv_bucket(store.data(), &b)?);
        let vals = try_res_sync!(kv.validated_get_many(&store.data().caller_context, &s, &keys).map_err(KvErr::from));
        let val_bytes = vals.iter().map(|v| v.as_ref().map_or(0, |b| b.len())).fold(0usize, usize::saturating_add);
        if !res.try_grow(val_bytes) {
          return Ok((Err(Error::Other(HOST_HEAP_BUDGET_ERR.to_owned())),));
        }
        store.data_mut().retain_lowering_reservation(res);
        Ok((Ok::<_, Error>(keys.into_iter().zip(vals).map(|($k, $v)| $map_get_many).collect::<Vec<_>>()),))
      })?;
      inst.func_wrap_async("set-many", |mut store, (b, kvs): (Resource<WasiKvBucket>, WasmList<(WasmStr, WasmList<u8>)>)| {
        charge_async!(store, concat!("wasi:keyvalue/batch@", $ver, ".set-many"), Error::Other);
        let (entries, write_res) = try_res_async!(try_trap_async!(lift_bounded_kv_set_many(&mut store, &kvs)));
        let max_bytes = store.data().caller_context.max_payload_bytes();
        dispatch_kv_write!(
          store,
          b,
          "batch",
          "set-many",
          |s, kv| {
            let _write_res = write_res;
            kv.set_many_ref(s, entries, Some(max_bytes))
          },
          |s, kv| {
            let _write_res = write_res;
            kv.set_many(s, entries, Some(max_bytes))
          }
        )
      })?;
      inst.func_wrap_async("delete-many", |mut store, (b, keys): (Resource<WasiKvBucket>, WasmList<WasmStr>)| {
        charge_async!(store, concat!("wasi:keyvalue/batch@", $ver, ".delete-many"), Error::Other);
        let (keys, write_res) = try_res_async!(try_trap_async!(lift_bounded_kv_keys(&mut store, &keys, "delete_many")));
        dispatch_kv_write!(
          store,
          b,
          "batch",
          "delete-many",
          |s, kv| {
            let _write_res = write_res;
            kv.delete_many(s, &keys).map(|_| ())
          },
          |s, kv| {
            let _write_res = write_res;
            kv.delete_many(&s, &keys).map(|_| ())
          }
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
fn trunc_str_budgeted(s: &str, max_bytes: usize, res: &mut HostHeapReservation) -> Option<String> {
  let slice = &s[..s.floor_char_boundary(max_bytes)];
  res.try_grow(slice.len()).then(|| slice.to_owned())
}
#[inline]
fn validate_w3c_hex_id(raw: &str, expected_len: usize) -> Option<String> {
  if raw.len() != expected_len || !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) || raw.bytes().all(|b| b == b'0') {
    return None;
  }
  Some(raw.to_owned())
}
fn lift_bounded_map<T: ComponentType + Lift + 'static, U>(
  store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, list: &WasmList<T>, limit: usize, res: &mut HostHeapReservation,
  mut map: impl FnMut(&mut wasmtime::StoreContextMut<'_, WasmStoreState>, T, &mut HostHeapReservation) -> wasmtime::Result<Option<U>>,
) -> wasmtime::Result<Option<Vec<U>>> {
  let count = list.len().min(limit);
  if !res.try_grow(count.saturating_mul(size_of::<U>())) {
    return Ok(None);
  }
  let mut out = Vec::with_capacity(count);
  for i in 0..count {
    let Some(item) = list.get(&mut *store, i) else {
      break;
    };
    let Some(mapped) = map(store, item?, res)? else {
      return Ok(None);
    };
    out.push(mapped);
  }
  Ok(Some(out))
}
fn lift_bounded_otel_attrs(
  store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, list: &WasmList<LazyOtelKeyValue>, max_attrs: usize, max_str: usize, res: &mut HostHeapReservation,
) -> wasmtime::Result<Option<Vec<(String, String)>>> {
  lift_bounded_map(store, list, max_attrs, res, |store, kv, res| {
    let Some(k) = trunc_str_budgeted(&kv.key.to_str(&*store)?, max_str, res) else {
      return Ok(None);
    };
    let Some(v) = trunc_str_budgeted(&kv.value.to_str(&*store)?, max_str, res) else {
      return Ok(None);
    };
    Ok(Some((k, v)))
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
fn active_otel_span_context(state: &mut WasmStoreState) -> wasi::otel::tracing::SpanContext {
  let Some(ctx) = current_trace_context() else {
    return empty_otel_span_context();
  };
  let trace_flags = if (ctx.trace_flags & 0x01) != 0 { wasi::otel::tracing::TraceFlags::SAMPLED } else { wasi::otel::tracing::TraceFlags::empty() };
  let trace_id = ctx.trace_id_hex();
  let span_id = ctx.span_id_hex();
  let trace_state = ctx.tracestate_entries(state.max_span_attributes, state.max_span_string_bytes);
  let bytes = trace_state.iter().fold(trace_id.len().saturating_add(span_id.len()).saturating_add(trace_state.len().saturating_mul(size_of::<(String, String)>())), |acc, (k, v)| {
    acc.saturating_add(k.len()).saturating_add(v.len())
  });
  let Some(res) = state.host_heap_budget.try_reserve(bytes) else {
    return empty_otel_span_context();
  };
  state.retain_lowering_reservation(res);
  wasi::otel::tracing::SpanContext { trace_id, span_id, trace_flags, is_remote: true, trace_state }
}
fn build_bounded_guest_span_record(store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, data: LazyOtelSpanData) -> wasmtime::Result<Option<(WasmSpanRecord, HostHeapReservation)>> {
  use wasi::otel::tracing::SpanKind as K;
  let (max_attrs, max_events, max_str, mut res) = {
    let st = store.data();
    (st.max_span_attributes, st.max_span_events, st.max_span_string_bytes, st.host_heap_budget.empty_reservation())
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
  if !res.try_grow(trace_id.len().saturating_add(span_id.len()).saturating_add(parent_span_id.as_ref().map_or(0, String::len))) {
    return Ok(None);
  }
  let Some(name) = trunc_str_budgeted(&data.name.to_str(&*store)?, max_str, &mut res) else {
    return Ok(None);
  };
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
    LazyOtelStatus::Error(msg) => {
      let Some(m) = trunc_str_budgeted(&msg.to_str(&*store)?, max_str, &mut res) else {
        return Ok(None);
      };
      (true, WasmSpanStatus::Error(m))
    }
  };
  let Some(attributes) = lift_bounded_otel_attrs(store, &data.attributes, max_attrs, max_str, &mut res)? else {
    return Ok(None);
  };
  let Some(events) = lift_bounded_map(store, &data.events, max_events, &mut res, |store, ev, res| {
    let Some(ev_name) = trunc_str_budgeted(&ev.name.to_str(&*store)?, max_str, res) else {
      return Ok(None);
    };
    let Some(ev_attrs) = lift_bounded_otel_attrs(store, &ev.attributes, max_attrs, max_str, res)? else {
      return Ok(None);
    };
    Ok(Some(WasmSpanEvent { name: ev_name, time_unix_nanos: datetime_to_unix_nanos(ev.time), attributes: ev_attrs }))
  })?
  else {
    return Ok(None);
  };
  Ok(Some((WasmSpanRecord { trace_id, span_id, parent_span_id, name, duration_us, is_error, start_time_unix_nanos, end_time_unix_nanos, kind, status, attributes, events }, res)))
}
fn lift_bounded_otel_data_points(
  store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, list: &WasmList<LazyOtelDataPoint>, max_pts: usize, max_attrs: usize, max_str: usize, res: &mut HostHeapReservation,
) -> wasmtime::Result<Option<Vec<WasmOtelMetricDataPoint>>> {
  lift_bounded_map(store, list, max_pts, res, |store, dp, res| {
    let value = match dp.value {
      LazyOtelDataValue::F64(v) => WasmOtelMetricValue::F64(v),
      LazyOtelDataValue::S64(v) => WasmOtelMetricValue::I64(v),
      LazyOtelDataValue::U64(v) => WasmOtelMetricValue::U64(v),
    };
    let Some(attributes) = lift_bounded_otel_attrs(store, &dp.attributes, max_attrs, max_str, res)? else {
      return Ok(None);
    };
    Ok(Some(WasmOtelMetricDataPoint { value, attributes }))
  })
}
fn lift_bounded_list<T: ComponentType + Lift + 'static>(
  store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, list: &WasmList<T>, limit: usize, res: &mut HostHeapReservation,
) -> wasmtime::Result<Option<Vec<T>>> {
  lift_bounded_map(store, list, limit, res, |_, item, _| Ok(Some(item)))
}
fn lift_bounded_otel_metrics(
  store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, rm: &LazyOtelResourceMetrics, remaining_budget: usize,
) -> wasmtime::Result<Option<(Vec<WasmOtelMetricRecord>, HostHeapReservation)>> {
  let (max_attrs, max_pts, max_str, mut res) = {
    let st = store.data();
    (st.max_span_attributes, st.max_metric_data_points, st.max_span_string_bytes, st.host_heap_budget.empty_reservation())
  };
  let mut out = Vec::new();
  let scope_count = rm.scope_metrics.len().min(MAX_OTEL_METRIC_SCOPES_SCANNED);
  for si in 0..scope_count {
    if out.len() >= remaining_budget {
      break;
    }
    let Some(s_item) = rm.scope_metrics.get(&mut *store, si) else {
      break;
    };
    let sm = s_item?;
    let m_count = sm.metrics.len().min(remaining_budget.saturating_sub(out.len()));
    if m_count == 0 {
      continue;
    }
    let Some(scope_name) = trunc_str_budgeted(&sm.scope.name.to_str(&*store)?, max_str, &mut res) else {
      return Ok(None);
    };
    for mi in 0..m_count {
      let Some(m_item) = sm.metrics.get(&mut *store, mi) else {
        break;
      };
      let m = m_item?;
      if !res.try_grow(size_of::<WasmOtelMetricRecord>()) {
        return Ok(None);
      }
      let Some(name) = trunc_str_budgeted(&m.name.to_str(&*store)?, max_str, &mut res) else {
        return Ok(None);
      };
      let Some(description) = trunc_str_budgeted(&m.description.to_str(&*store)?, max_str, &mut res) else {
        return Ok(None);
      };
      let Some(unit) = trunc_str_budgeted(&m.unit.to_str(&*store)?, max_str, &mut res) else {
        return Ok(None);
      };
      if mi > 0 && !res.try_grow(scope_name.len()) {
        return Ok(None);
      }
      let (time_unix_nanos, data) = match m.data {
        LazyOtelMetricData::Gauge(g) => {
          let Some(pts) = lift_bounded_otel_data_points(store, &g.data_points, max_pts, max_attrs, max_str, &mut res)? else {
            return Ok(None);
          };
          (datetime_to_unix_nanos(g.time), WasmOtelMetricData::Gauge(pts))
        }
        LazyOtelMetricData::Sum(s) => {
          let Some(pts) = lift_bounded_otel_data_points(store, &s.data_points, max_pts, max_attrs, max_str, &mut res)? else {
            return Ok(None);
          };
          (datetime_to_unix_nanos(s.time), WasmOtelMetricData::Sum { is_monotonic: s.is_monotonic, data_points: pts })
        }
        LazyOtelMetricData::Histogram(h) => {
          let Some(pts) = lift_bounded_map(store, &h.data_points, max_pts, &mut res, |store, hp, res| {
            let Some(bounds) = lift_bounded_list(store, &hp.bounds, max_pts, res)? else {
              return Ok(None);
            };
            let Some(bucket_counts) = lift_bounded_list(store, &hp.bucket_counts, max_pts.saturating_add(1), res)? else {
              return Ok(None);
            };
            let Some(attributes) = lift_bounded_otel_attrs(store, &hp.attributes, max_attrs, max_str, res)? else {
              return Ok(None);
            };
            Ok(Some(WasmOtelHistogramDataPoint { count: hp.count, sum: hp.sum, min: hp.min, max: hp.max, bounds, bucket_counts, attributes }))
          })?
          else {
            return Ok(None);
          };
          (datetime_to_unix_nanos(h.time), WasmOtelMetricData::Histogram(pts))
        }
      };
      out.push(WasmOtelMetricRecord { name, description, unit, scope_name: scope_name.clone(), time_unix_nanos, data });
    }
  }
  Ok(Some((out, res)))
}
fn build_bounded_guest_log_record(store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, data: LazyOtelLogRecord) -> wasmtime::Result<Option<(WasmOtelLogRecord, HostHeapReservation)>> {
  let (max_attrs, max_str, mut res) = {
    let st = store.data();
    (st.max_span_attributes, st.max_span_string_bytes, st.host_heap_budget.empty_reservation())
  };
  let severity_text = match data.severity_text {
    Some(s) => match trunc_str_budgeted(&s.to_str(&*store)?, max_str, &mut res) {
      Some(v) => Some(v),
      None => return Ok(None),
    },
    None => None,
  };
  let body = match data.body {
    Some(s) => match trunc_str_budgeted(&s.to_str(&*store)?, max_str, &mut res) {
      Some(v) => Some(v),
      None => return Ok(None),
    },
    None => None,
  };
  let event_name = match data.event_name {
    Some(s) => match trunc_str_budgeted(&s.to_str(&*store)?, max_str, &mut res) {
      Some(v) => Some(v),
      None => return Ok(None),
    },
    None => None,
  };
  let attributes = match data.attributes {
    Some(ref list) => match lift_bounded_otel_attrs(store, list, max_attrs, max_str, &mut res)? {
      Some(v) => v,
      None => return Ok(None),
    },
    None => Vec::new(),
  };
  Ok(Some((
    WasmOtelLogRecord {
      timestamp_unix_nanos: data.timestamp.map(datetime_to_unix_nanos),
      observed_timestamp_unix_nanos: data.observed_timestamp.map(datetime_to_unix_nanos),
      severity_text,
      severity_number: data.severity_number,
      body,
      event_name,
      attributes,
    },
    res,
  )))
}
fn handle_otel_single<T, R>(
  store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, metric: &'static str, data: T, has_hook: fn(&super::handle::WasmPluginObserver) -> bool,
  budget: fn(&mut WasmStoreState) -> (&mut u32, u32), build: OtelRecordBuilder<T, R>, record: fn(&super::handle::WasmPluginObserver, &R),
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
  }
  let Some((rec, _res)) = build(store, data)? else {
    return Ok(());
  };
  {
    let (emitted, _) = budget(store.data_mut());
    *emitted = emitted.saturating_add(1);
  }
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
      Ok((active_otel_span_context(store.data_mut()),))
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
      let Some((records, _res)) = lift_bounded_otel_metrics(&mut store, &rm, remaining)? else {
        return Ok((Err(HOST_HEAP_BUDGET_ERR.to_owned()),));
      };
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
  super::wasi_cloud_sql::add_to_linker(linker)?;
  super::wasi_cloud_secrets::add_to_linker(linker)?;
  Ok(())
}
