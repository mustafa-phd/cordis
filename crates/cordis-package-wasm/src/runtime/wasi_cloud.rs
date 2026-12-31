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
use std::{sync::Arc, time::Duration};
use wasmtime::component::{ComponentType, Lift, Linker, Resource, ResourceType, WasmList, WasmStr};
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
impl From<KvOpError> for KvErr {
  fn from(err: KvOpError) -> Self {
    match err {
      KvOpError::AccessDenied(..) => Self::AccessDenied,
      KvOpError::Other(m) => Self::Other(m),
    }
  }
}
async fn run_wasi_kv_write<T: Send + 'static>(
  kv: &KvStore, store_name: &str, timeout: Option<Duration>, label: &'static str, op: impl FnOnce(KvStore) -> Result<T, String> + Send + 'static,
) -> Result<T, KvErr> {
  if !kv.has_backend_for(store_name) {
    return op(kv.clone()).map_err(KvErr::Other);
  }
  let fut = kv.run_blocking_write(op);
  match timeout {
    Some(dur) => tokio::time::timeout(dur, fut).await.map_err(|_| KvErr::Other(format!("{label} timed out after {}ms", dur.as_millis())))?.map_err(KvErr::Other),
    None => fut.await.map_err(KvErr::Other),
  }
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
fn push_cas_resource(state: &mut WasmStoreState, store_name: String, key: String, kv: &KvStore) -> Result<Resource<WasiKvCas>, KvErr> {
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
  Ok(resolve_kv_bucket_ref(state, bucket)?.map(|(s, kv)| (s.to_owned(), kv.clone())))
}
fn max_batch_items(state: &WasmStoreState) -> usize {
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
async fn kv_cas_swap(state: &mut WasmStoreState, cas_res: Resource<WasiKvCas>, value: Vec<u8>, label: &'static str) -> wasmtime::Result<CasOutcome> {
  let WasiKvCas { store_name, key, expected_version, current_value: _, _reservation } = state.wasi_table.delete(cas_res)?;
  drop(_reservation);
  state.wasi_cloud_resources.dec();
  if let Err(err) = KvStore::check_caller_store(&state.caller_context, &store_name) {
    return Ok(CasOutcome::StoreError(err.into()));
  }
  let Some(kv) = state.kv_store.clone() else {
    return Ok(CasOutcome::StoreError(KvErr::NoSuchStore));
  };
  let timeout = state.caller_context.limits.max_call_duration;
  let (s_move, k_move) = (store_name.clone(), key.clone());
  match run_wasi_kv_write(&kv, &store_name, timeout, label, move |s| s.compare_and_swap(s_move, k_move, expected_version, value, None)).await {
    Ok(KvCasResult::Swapped { .. }) => Ok(CasOutcome::Swapped),
    Ok(KvCasResult::Conflict { .. }) => Ok(match push_cas_resource(state, store_name, key, &kv) {
      Ok(res) => CasOutcome::Failed(res),
      Err(err) => CasOutcome::StoreError(err),
    }),
    Err(err) => Ok(CasOutcome::StoreError(err)),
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
    macro_rules! kv_async_write {
      ($store:expr, $b:expr, $iface:literal, $op:literal, |$s:ident, $kv:ident| $body:expr) => {{
        let ($s, $kv) = try_lift!(resolve_kv_bucket($store.data(), &$b)?);
        let timeout = $store.data().caller_context.limits.max_call_duration;
        let s_name = $s.clone();
        Ok((run_wasi_kv_write(&$kv, &s_name, timeout, concat!("wasi:keyvalue/", $iface, "@", $ver, ".", $op), move |$kv| $body).await.map_err(Error::from),))
      }};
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
        Box::new(async move {
          charge_kv!(store, "store", "bucket.set");
          try_lift!(check_kv_len(store.data(), "kv value", val.len()));
          let k = try_lift!(lift_bounded_kv_str(&store, &key, "kv key")?);
          let v = try_lift!(lift_bounded_kv_bytes(&store, &val, "kv value"));
          kv_async_write!(store, b, "store", "bucket.set", |s, kv| kv.set(s, k, v, None))
        })
      })?;
      inst.func_wrap_async("[method]bucket.delete", |mut store, (b, key): (Resource<WasiKvBucket>, WasmStr)| {
        Box::new(async move {
          charge_kv!(store, "store", "bucket.delete");
          let k = try_lift!(lift_bounded_kv_str(&store, &key, "kv key")?);
          kv_async_write!(store, b, "store", "bucket.delete", |s, kv| kv.try_delete(&s, &k).map(|_| ()))
        })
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
        Box::new(async move {
          charge_kv!(store, "atomics", "increment");
          let k = try_lift!(lift_bounded_kv_str(&store, &key, "kv key")?);
          kv_async_write!(store, b, "atomics", "increment", |s, kv| kv.increment(s, k, delta, None))
        })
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
        Box::new(async move {
          let err_res = match charge_host_call(&mut store, concat!("wasi:keyvalue/atomics@", $ver, ".swap"))? {
            Err(err) => Some(Error::Other(err)),
            Ok(()) => match lift_bounded_kv_bytes(&store, &val, "kv value") {
              Ok(v) => {
                return Ok((match kv_cas_swap(store.data_mut(), cas, v, concat!("wasi:keyvalue/atomics@", $ver, ".swap")).await? {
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
        Box::new(async move {
          charge_kv!(store, "batch", "set-many");
          let entries = try_lift!(lift_bounded_kv_set_many(&mut store, &kvs)?);
          let max_bytes = store.data().caller_context.max_payload_bytes();
          kv_async_write!(store, b, "batch", "set-many", |s, kv| kv.set_many(s, entries, Some(max_bytes)))
        })
      })?;
      inst.func_wrap_async("delete-many", |mut store, (b, keys): (Resource<WasiKvBucket>, WasmList<WasmStr>)| {
        Box::new(async move {
          charge_kv!(store, "batch", "delete-many");
          let keys = try_lift!(lift_bounded_kv_keys(&mut store, &keys, "delete_many")?);
          kv_async_write!(store, b, "batch", "delete-many", |s, kv| kv.delete_many(&s, &keys).map(|_| ()))
        })
      })?;
    }
  }};
}
const EMPTY_TRACE_ID: &str = "00000000000000000000000000000000";
const EMPTY_SPAN_ID: &str = "0000000000000000";
#[derive(ComponentType, Lift)]
#[component(record)]
struct LazyOtelKeyValue {
  #[component(name = "key")]
  key: WasmStr,
  #[component(name = "value")]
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
  #[component(name = "name")]
  name: WasmStr,
  #[component(name = "time")]
  time: wasi::clocks::wall_clock::Datetime,
  #[component(name = "attributes")]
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
  #[component(name = "name")]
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
  #[component(name = "timestamp")]
  timestamp: Option<wasi::clocks::wall_clock::Datetime>,
  #[component(name = "observed-timestamp")]
  observed_timestamp: Option<wasi::clocks::wall_clock::Datetime>,
  #[component(name = "severity-text")]
  severity_text: Option<WasmStr>,
  #[component(name = "severity-number")]
  severity_number: Option<u8>,
  #[component(name = "body")]
  body: Option<WasmStr>,
  #[component(name = "attributes")]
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
  #[component(name = "attributes")]
  attributes: WasmList<LazyOtelKeyValue>,
  #[component(name = "value")]
  value: LazyOtelDataValue,
}
#[derive(ComponentType, Lift)]
#[component(record)]
struct LazyOtelHistogramDataPoint {
  #[component(name = "attributes")]
  attributes: WasmList<LazyOtelKeyValue>,
  #[component(name = "count")]
  count: u64,
  #[component(name = "bounds")]
  bounds: WasmList<f64>,
  #[component(name = "bucket-counts")]
  bucket_counts: WasmList<u64>,
  #[component(name = "min")]
  min: Option<f64>,
  #[component(name = "max")]
  max: Option<f64>,
  #[component(name = "sum")]
  sum: f64,
}
#[derive(ComponentType, Lift)]
#[component(record)]
struct LazyOtelGauge {
  #[component(name = "data-points")]
  data_points: WasmList<LazyOtelDataPoint>,
  #[component(name = "start-time")]
  _start_time: Option<wasi::clocks::wall_clock::Datetime>,
  #[component(name = "time")]
  time: wasi::clocks::wall_clock::Datetime,
}
#[derive(ComponentType, Lift)]
#[component(record)]
struct LazyOtelSum {
  #[component(name = "data-points")]
  data_points: WasmList<LazyOtelDataPoint>,
  #[component(name = "start-time")]
  _start_time: wasi::clocks::wall_clock::Datetime,
  #[component(name = "time")]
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
  #[component(name = "time")]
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
  #[component(name = "name")]
  name: WasmStr,
  #[component(name = "description")]
  description: WasmStr,
  #[component(name = "unit")]
  unit: WasmStr,
  #[component(name = "data")]
  data: LazyOtelMetricData,
}
#[derive(ComponentType, Lift)]
#[component(record)]
struct LazyOtelScopeMetrics {
  #[component(name = "scope")]
  scope: LazyOtelInstrumentationScope,
  #[component(name = "metrics")]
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
  #[component(name = "name")]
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
  #[component(name = "attributes")]
  attributes: WasmList<LazyOtelKeyValue>,
  #[component(name = "events")]
  events: WasmList<LazyOtelEvent>,
  #[component(name = "links")]
  _links: WasmList<LazyOtelLink>,
  #[component(name = "status")]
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
fn parse_hex4(bytes: &[u8]) -> Option<u16> {
  if bytes.len() < 4 {
    return None;
  }
  let mut val = 0u16;
  for &b in &bytes[..4] {
    let digit = match b {
      b'0'..=b'9' => b - b'0',
      b'a'..=b'f' => b - b'a' + 10,
      b'A'..=b'F' => b - b'A' + 10,
      _ => return None,
    };
    val = (val << 4) | u16::from(digit);
  }
  Some(val)
}
fn decode_json_string_bounded(raw: &str, max_bytes: usize) -> Option<String> {
  let bytes = raw.as_bytes();
  if bytes.len() < 2 || bytes[0] != b'"' || bytes[bytes.len() - 1] != b'"' {
    return None;
  }
  let inner = &bytes[1..bytes.len() - 1];
  let mut out = String::with_capacity(inner.len().min(max_bytes));
  let mut i = 0;
  let validate_full = inner.len() <= max_bytes.saturating_mul(6);
  let mut truncated = false;
  while i < inner.len() {
    let b = inner[i];
    if b == b'"' || b < 0x20 {
      return None;
    }
    let ch = if b == b'\\' {
      i += 1;
      if i >= inner.len() {
        return None;
      }
      let ch = match inner[i] {
        b'"' => '"',
        b'\\' => '\\',
        b'/' => '/',
        b'b' => '\x08',
        b'f' => '\x0c',
        b'n' => '\n',
        b'r' => '\r',
        b't' => '\t',
        b'u' => {
          let code = parse_hex4(inner.get(i + 1..)?)?;
          i += 4;
          if (0xD800..=0xDBFF).contains(&code) {
            if inner.get(i + 1..i + 3) != Some(b"\\u") {
              return None;
            }
            let low = parse_hex4(inner.get(i + 3..)?)?;
            if !(0xDC00..=0xDFFF).contains(&low) {
              return None;
            }
            i += 6;
            let combined = 0x10000 + ((u32::from(code - 0xD800) << 10) | u32::from(low - 0xDC00));
            char::from_u32(combined)?
          } else {
            char::from_u32(u32::from(code))?
          }
        }
        _ => return None,
      };
      i += 1;
      ch
    } else {
      let rest = &raw[1 + i..raw.len() - 1];
      let ch = rest.chars().next()?;
      i += ch.len_utf8();
      ch
    };
    if !truncated {
      if out.len().saturating_add(ch.len_utf8()) <= max_bytes {
        out.push(ch);
      } else if !validate_full {
        return Some(out);
      } else {
        truncated = true;
      }
    }
  }
  Some(out)
}
fn normalize_otel_attr_value(raw: &str, max_bytes: usize) -> String {
  if max_bytes == 0 {
    return String::new();
  }
  decode_json_string_bounded(raw, max_bytes).unwrap_or_else(|| trunc_str(raw, max_bytes))
}
fn lift_bounded_otel_attrs(store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, list: &WasmList<LazyOtelKeyValue>, max_attrs: usize, max_str: usize) -> wasmtime::Result<Vec<(String, String)>> {
  let count = list.len().min(max_attrs);
  let mut out = Vec::with_capacity(count);
  for i in 0..count {
    let Some(item) = list.get(&mut *store, i) else {
      break;
    };
    let kv = item?;
    let k = trunc_str(&kv.key.to_str(&*store)?, max_str);
    let v = normalize_otel_attr_value(&kv.value.to_str(&*store)?, max_str);
    out.push((k, v));
  }
  Ok(out)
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
  let ev_count = data.events.len().min(max_events);
  let mut events = Vec::with_capacity(ev_count);
  for i in 0..ev_count {
    let Some(item) = data.events.get(&mut *store, i) else {
      break;
    };
    let ev = item?;
    let ev_name = trunc_str(&ev.name.to_str(&*store)?, max_str);
    let ev_attrs = lift_bounded_otel_attrs(store, &ev.attributes, max_attrs, max_str)?;
    events.push(WasmSpanEvent { name: ev_name, time_unix_nanos: datetime_to_unix_nanos(ev.time), attributes: ev_attrs });
  }
  Ok(WasmSpanRecord { trace_id, span_id, parent_span_id, name, duration_us, is_error, start_time_unix_nanos, end_time_unix_nanos, kind, status, attributes, events })
}
fn lift_bounded_otel_data_points(
  store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, list: &WasmList<LazyOtelDataPoint>, max_pts: usize, max_attrs: usize, max_str: usize,
) -> wasmtime::Result<Vec<WasmOtelMetricDataPoint>> {
  let count = list.len().min(max_pts);
  let mut out = Vec::with_capacity(count);
  for i in 0..count {
    let Some(item) = list.get(&mut *store, i) else {
      break;
    };
    let dp = item?;
    let value = match dp.value {
      LazyOtelDataValue::F64(v) => WasmOtelMetricValue::F64(v),
      LazyOtelDataValue::S64(v) => WasmOtelMetricValue::I64(v),
      LazyOtelDataValue::U64(v) => WasmOtelMetricValue::U64(v),
    };
    let attributes = lift_bounded_otel_attrs(store, &dp.attributes, max_attrs, max_str)?;
    out.push(WasmOtelMetricDataPoint { value, attributes });
  }
  Ok(out)
}
fn lift_bounded_list<T: ComponentType + Lift + 'static>(store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, list: &WasmList<T>, limit: usize) -> wasmtime::Result<Vec<T>> {
  let cap = list.len().min(limit);
  let mut out = Vec::with_capacity(cap);
  for i in 0..cap {
    let Some(item) = list.get(&mut *store, i) else {
      break;
    };
    out.push(item?);
  }
  Ok(out)
}
fn lift_bounded_otel_metrics(store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, rm: LazyOtelResourceMetrics, remaining_budget: usize) -> wasmtime::Result<Vec<WasmOtelMetricRecord>> {
  let (max_attrs, max_pts, max_str) = {
    let st = store.data();
    (st.max_span_attributes, st.max_span_events, st.max_span_string_bytes)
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
          let h_count = h.data_points.len().min(max_pts);
          let mut pts = Vec::with_capacity(h_count);
          for hi in 0..h_count {
            let Some(h_item) = h.data_points.get(&mut *store, hi) else {
              break;
            };
            let hp = h_item?;
            let bounds = lift_bounded_list(store, &hp.bounds, max_pts)?;
            let bucket_counts = lift_bounded_list(store, &hp.bucket_counts, max_pts.saturating_add(1))?;
            let attributes = lift_bounded_otel_attrs(store, &hp.attributes, max_attrs, max_str)?;
            pts.push(WasmOtelHistogramDataPoint { count: hp.count, sum: hp.sum, min: hp.min, max: hp.max, bounds, bucket_counts, attributes });
          }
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
      if charge_host_call(&mut store, "wasi:otel/tracing@0.2.0-rc.2.on-end")?.is_err() {
        return Ok(());
      }
      let has_hook = store.data().observer.as_ref().is_some_and(super::handle::WasmPluginObserver::has_span_hook);
      if !has_hook {
        return Ok(());
      }
      {
        let data = store.data_mut();
        if data.guest_spans_emitted >= data.max_guest_spans_per_invocation {
          return Ok(());
        }
        data.guest_spans_emitted = data.guest_spans_emitted.saturating_add(1);
      }
      let record = build_bounded_guest_span_record(&mut store, span_data)?;
      if let Some(obs) = store.data().observer.as_ref() {
        obs.record_span(&record);
      }
      Ok(())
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
        data.max_guest_spans_per_invocation.saturating_sub(data.guest_metrics_emitted) as usize
      };
      if remaining == 0 {
        return Ok((Ok(()),));
      }
      let records = lift_bounded_otel_metrics(&mut store, rm, remaining)?;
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
      if charge_host_call(&mut store, "wasi:otel/logs@0.2.0-rc.2.on-emit")?.is_err() {
        return Ok(());
      }
      let has_hook = store.data().observer.as_ref().is_some_and(super::handle::WasmPluginObserver::has_log_hook);
      if !has_hook {
        return Ok(());
      }
      {
        let data = store.data_mut();
        if data.guest_logs_emitted >= data.max_guest_spans_per_invocation {
          return Ok(());
        }
        data.guest_logs_emitted = data.guest_logs_emitted.saturating_add(1);
      }
      let record = build_bounded_guest_log_record(&mut store, log_data)?;
      if let Some(obs) = store.data().observer.as_ref() {
        obs.record_log(&record);
      }
      Ok(())
    })?;
  }
  Ok(())
}
