use super::{
  HOST_HEAP_BUDGET_ERR, add_bounded_pair_payload, add_bounded_payload, check_payload_len, drop_cloud_resource, lift_bounded_bytes, lift_bounded_str, max_batch_items, push_cloud_resource,
  reserve_host_heap, run_with_timeout_err, wasi,
};
use crate::{
  runtime::store::{HostHeapReservation, WasmStoreState, charge_host_call},
  stores::{KvOpError, KvStore},
  wire::services::kv::{KvCasResult, KvSetEntry},
};
use std::{sync::Arc, time::Duration};
use wasmtime::component::{Linker, Resource, ResourceType, WasmList, WasmStr};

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

type KvKeyPage = (Vec<String>, Option<String>);
type ReservedKvValue = (Option<Vec<u8>>, HostHeapReservation);

macro_rules! try_kv {
  ($e:expr) => {
    match $e {
      Ok(v) => v,
      Err(err) => return Ok(Err(err)),
    }
  };
}

async fn run_wasi_kv_write<T: Send + 'static>(kv: KvStore, timeout: Option<Duration>, label: &'static str, op: impl FnOnce(KvStore) -> Result<T, String> + Send + 'static) -> Result<T, KvErr> {
  run_with_timeout_err(timeout, label, kv.run_blocking_write(op)).await.and_then(|res| res).map_err(KvErr::Other)
}

fn check_kv_len(state: &WasmStoreState, kind: &str, len: usize) -> Result<(), KvErr> {
  check_payload_len(state, kind, len).map_err(KvErr::Other)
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

fn lift_bounded_kv_str(store: &wasmtime::StoreContextMut<'_, WasmStoreState>, s: &WasmStr, kind: &str) -> wasmtime::Result<Result<(String, HostHeapReservation), KvErr>> {
  Ok(lift_bounded_str(store, s, kind)?.map_err(KvErr::Other))
}

fn lift_bounded_kv_bytes(store: &wasmtime::StoreContextMut<'_, WasmStoreState>, b: &WasmList<u8>, kind: &str) -> Result<(Vec<u8>, HostHeapReservation), KvErr> {
  lift_bounded_bytes(store, b, kind).map_err(KvErr::Other)
}

fn kv_open(state: &mut WasmStoreState, identifier: String, id_res: HostHeapReservation) -> Result<Resource<WasiKvBucket>, KvErr> {
  KvStore::check_caller_store(&state.caller_context, &identifier)?;
  if state.kv_store.is_none() {
    return Err(KvErr::NoSuchStore);
  }
  drop(id_res);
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
        let (id, id_res) = try_res_sync!(lift_bounded_kv_str(&store, &id, "kv store identifier")?);
        Ok((kv_open(store.data_mut(), id, id_res).map_err(Error::from),))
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
        let k_borrowed = try_trap_async!(key.to_str(&store));
        try_res_async!(check_kv_len(store.data(), "kv key", k_borrowed.len()));
        let (v, mut write_res) = try_res_async!(lift_bounded_kv_bytes(&store, &val, "kv value"));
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
        let (k, key_res) = try_res_sync!(lift_bounded_kv_str(&store, &key, "kv key")?);
        let (s, kv) = try_res_sync!(resolve_kv_bucket(store.data(), &b)?);
        drop(key_res);
        Ok((push_cas_resource(store.data_mut(), s, k, &kv).map_err(Error::from),))
      })?;
      inst.func_wrap("[method]cas.current", |mut store, (cas,): (Resource<WasiKvCas>,)| {
        charge_sync!(store, concat!("wasi:keyvalue/atomics@", $ver, ".cas.current"), Error::Other);
        let res = {
          let state = store.data();
          match state.wasi_table.get(&cas)?.current_value.as_deref() {
            Some(bytes) => {
              let reservation = try_res_sync!(reserve_host_heap(state, bytes.len()).map_err(KvErr::Other));
              (Some(bytes.to_vec()), reservation)
            }
            None => (None, state.host_heap_budget.empty_reservation()),
          }
        };
        store.data_mut().retain_lowering_reservation(res.1);
        Ok((Ok::<_, Error>(res.0),))
      })?;
      inst.func_wrap_async("swap", |mut store, (cas, val): (Resource<WasiKvCas>, WasmList<u8>)| {
        let val_res = match charge_host_call(&mut store, concat!("wasi:keyvalue/atomics@", $ver, ".swap")) {
          Ok(Ok(())) => lift_bounded_kv_bytes(&store, &val, "kv value").map_err(Error::from),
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

pub(super) fn add_kv_to_linker(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  link_keyvalue_pkg!(linker, "0.2.0-draft", keyvalue0_2_0_draft, |k, v| v.map(|b| (k, b.to_vec())));
  link_keyvalue_pkg!(linker, "0.2.0-draft2", keyvalue0_2_0_draft2, |k, v| (k, v.map(|b| b.to_vec())));
  Ok(())
}
