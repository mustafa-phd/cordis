mod kv;
mod otel;
mod otel_types;

use super::store::{HostHeapReservation, WasmStoreState, charge_host_call};
use crate::{abi::WasmLogLevel, stores::KvStore};
use std::{
  sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
  },
  time::Duration,
};
use wasmtime::component::{Linker, Resource, WasmList, WasmStr};
use wasmtime_wasi::ResourceTable;

#[cfg(feature = "wasi-messaging")]
#[allow(unreachable_pub)]
pub use super::wasi_cloud_messaging::{WasiMessagingClient, WasiMessagingMessage};
#[allow(unreachable_pub)]
pub use kv::{WasiKvBucket, WasiKvCas};
#[cfg(not(feature = "wasi-messaging"))]
#[allow(unreachable_pub, dead_code)]
pub struct WasiMessagingClient;
#[cfg(not(feature = "wasi-messaging"))]
#[allow(unreachable_pub, dead_code)]
pub struct WasiMessagingMessage;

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
    "wasi:messaging/types@0.2.0-draft.client": WasiMessagingClient,
    "wasi:messaging/types@0.2.0-draft.message": WasiMessagingMessage,
    "cordis:sql/store@0.1.0.connection": super::wasi_cloud_sql::WasiSqlConnection,
    "cordis:sql/store@0.1.0.transaction": super::wasi_cloud_sql::WasiSqlTransaction,
    "wasmcloud:secrets/store@0.1.0-draft.secret": super::wasi_cloud_secrets::WasiSecretHandle,
  },
  imports: { default: async | trappable },
});

pub(super) use self::wasi::blobstore as blobstore_wit;
#[cfg(feature = "wasi-messaging")]
pub(super) use self::wasi::messaging as messaging_wit;
pub(super) use self::wasmcloud::secrets as secrets_wit;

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

pub(super) fn reserve_host_heap(state: &WasmStoreState, bytes: usize) -> Result<HostHeapReservation, String> {
  state.host_heap_budget.try_reserve(bytes).ok_or_else(|| HOST_HEAP_BUDGET_ERR.to_owned())
}

pub(super) fn push_cloud_resource<T: 'static + Send>(state: &mut WasmStoreState, bytes: usize, budget_err: &str, build: impl FnOnce(HostHeapReservation) -> T) -> Result<Resource<T>, String> {
  let Some(reservation) = state.host_heap_budget.try_reserve(bytes) else {
    return Err(budget_err.to_owned());
  };
  state.wasi_cloud_resources.push(&mut state.wasi_table, build(reservation)).map_err(|err| format!("WASI resource table limit exceeded: {err}"))
}

pub(super) async fn run_with_opt_timeout<T>(timeout: Option<Duration>, fut: impl Future<Output = T>) -> Option<T> {
  match timeout {
    Some(dur) => tokio::time::timeout(dur, fut).await.ok(),
    None => Some(fut.await),
  }
}

pub(super) async fn run_with_timeout_err<T>(timeout: Option<Duration>, label: &'static str, fut: impl Future<Output = T>) -> Result<T, String> {
  run_with_opt_timeout(timeout, fut).await.ok_or_else(|| format!("{label} timed out after {}ms", timeout.map_or(0, |d| d.as_millis())))
}

pub(super) fn check_payload_len(state: &WasmStoreState, kind: &str, len: usize) -> Result<(), String> {
  let max = state.caller_context.max_payload_bytes();
  if len > max { Err(format!("{kind} ({len} bytes) exceeds maximum allowed ({max} bytes)")) } else { Ok(()) }
}

pub(super) fn lift_bounded_str(store: &wasmtime::StoreContextMut<'_, WasmStoreState>, s: &WasmStr, kind: &str) -> wasmtime::Result<Result<(String, HostHeapReservation), String>> {
  let borrowed = s.to_str(store)?;
  if let Err(err) = check_payload_len(store.data(), kind, borrowed.len()) {
    return Ok(Err(err));
  }
  let res = match reserve_host_heap(store.data(), borrowed.len()) {
    Ok(r) => r,
    Err(err) => return Ok(Err(err)),
  };
  Ok(Ok((borrowed.into_owned(), res)))
}

fn lift_bounded_bytes(store: &wasmtime::StoreContextMut<'_, WasmStoreState>, b: &WasmList<u8>, kind: &str) -> Result<(Vec<u8>, HostHeapReservation), String> {
  let slice = b.as_le_slice(store);
  check_payload_len(store.data(), kind, slice.len())?;
  let res = reserve_host_heap(store.data(), slice.len())?;
  Ok((slice.to_vec(), res))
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
    let _enter = handle.enter();
    let mut fut = Box::pin(make_async(ctx));
    if futures_util::FutureExt::now_or_never(&mut fut).is_none() {
      handle.spawn(async move {
        let _ = fut.await;
      });
    }
  } else {
    let _ = futures_util::FutureExt::now_or_never(make_sync(ctx));
  }
}

pub(super) fn add_bounded_pair_payload(total: &mut usize, a: usize, b: usize, max: usize, kind: &str) -> Result<(), String> {
  add_bounded_payload(total, a.checked_add(b).ok_or_else(|| format!("{kind} exceeds maximum allowed ({max} bytes)"))?, max, kind)
}

pub(super) fn max_batch_items(state: &WasmStoreState) -> usize {
  state.kv_store.as_ref().map_or(crate::stores::DEFAULT_MAX_BATCH_ITEMS, KvStore::max_batch_items)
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

pub(super) fn add_to_linker(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  link_config_store!(linker, "wasi:config/store@0.2.0-draft-2024-09-27", config0_2_0_draft_2024_09_27);
  link_config_store!(linker, "wasi:config/store@0.2.0-rc.1", config0_2_0_rc_1);
  kv::add_kv_to_linker(linker)?;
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
  otel::add_otel_to_linker(linker)?;
  super::wasi_cloud_blob::add_to_linker(linker)?;
  #[cfg(feature = "wasi-messaging")]
  super::wasi_cloud_messaging::add_to_linker(linker)?;
  super::wasi_cloud_sql::add_to_linker(linker)?;
  super::wasi_cloud_secrets::add_to_linker(linker)?;
  Ok(())
}
