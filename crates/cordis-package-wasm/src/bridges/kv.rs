use crate::WasmRpcService;
use crate::bridges::{decode_rpc_borrowed, encode_rpc_bounded};
use crate::stores::{check_kv_val_len, postcard_varint_len};
use crate::wire::services::SERVICE_KV;
use crate::wire::services::kv::{
  KvCompareAndSwapRequest, KvCompareAndSwapResponse, KvDeleteManyRequest, KvDeleteManyResponse, KvDeleteResponse, KvExistsResponse, KvGetManyRequest, KvIncrementRequest, KvIncrementResponse,
  KvListKeysPageRequest, KvListKeysResponse, KvSetManyRequest, KvSetRequest, KvSetWithTtlRequest,
};

pub use crate::stores::{DEFAULT_MAX_BATCH_ITEMS, DEFAULT_MAX_BYTES_PER_STORE, DEFAULT_MAX_KEYS_PER_STORE, DEFAULT_MAX_TOTAL_BYTES, DEFAULT_MAX_TOTAL_KEYS, KvStore};

#[inline]
fn decode_postcard_str(bytes: &[u8]) -> Option<(&str, &[u8])> {
  let first = *bytes.first()?;
  let (len, rest) = if first < 0x80 {
    (first as usize, &bytes[1..])
  } else {
    let mut val = 0usize;
    let mut shift = 0u32;
    let mut idx = 0usize;
    loop {
      let b = *bytes.get(idx)?;
      idx += 1;
      val |= ((b & 0x7f) as usize).checked_shl(shift)?;
      if b < 0x80 {
        break (val, &bytes[idx..]);
      }
      shift += 7;
      if shift >= usize::BITS {
        return None;
      }
    }
  };
  let (s_bytes, tail) = rest.split_at_checked(len)?;
  let s = std::str::from_utf8(s_bytes).ok()?;
  Some((s, tail))
}

#[inline]
fn decode_kv_key_req(payload: &[u8], max_bytes: usize) -> Result<(&str, &str), String> {
  if payload.len() <= max_bytes
    && let Some((store, rest)) = decode_postcard_str(payload)
    && let Some((key, tail)) = decode_postcard_str(rest)
    && tail.is_empty()
  {
    return Ok((store, key));
  }
  let req: BorrowedKvKeyReq<'_> = decode_rpc_borrowed(payload, max_bytes)?;
  Ok((req.store, req.key))
}

#[inline]
fn encode_opt_bytes_bounded(val: Option<&[u8]>, max_bytes: usize) -> Result<Vec<u8>, String> {
  match val {
    None => {
      if max_bytes < 1 {
        return encode_rpc_bounded(&Option::<&[u8]>::None, max_bytes);
      }
      Ok(vec![0u8])
    }
    Some(bytes) => {
      let mut len = bytes.len();
      let total = 1usize.saturating_add(postcard_varint_len(len)).saturating_add(len);
      if total > max_bytes {
        return encode_rpc_bounded(&(Some(bytes),), max_bytes);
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

#[derive(serde::Deserialize)]
struct BorrowedKvKeyReq<'a> {
  store: &'a str,
  key: &'a str,
}

#[derive(serde::Deserialize)]
struct BorrowedKvStoreReq<'a> {
  store: &'a str,
}

#[derive(serde::Deserialize)]
struct BorrowedKvPrefixReq<'a> {
  store: &'a str,
  prefix: &'a str,
}

macro_rules! kv_rpc_dispatch {
  ($caller:expr, $method:expr, $payload:expr, $max_bytes:expr; $( $name:literal ($req:ident : $req_ty:ty) $arrow:tt $body:expr ),+ $(,)?) => {
    rpc_dispatch! {
      "kv", $method, $payload, $max_bytes;
      $( $name ($req : $req_ty) $arrow { $caller.check_kv_store(&$req.store)?; $body } ),+
    }
  };
}

pub fn kv_rpc_service(store: KvStore) -> WasmRpcService {
  WasmRpcService::new_sync_borrowed_with_context(SERVICE_KV, move |caller, method, payload| {
    let max_bytes = caller.max_payload_bytes();
    match method {
      "get" => {
        let (store_name, key) = decode_kv_key_req(payload, max_bytes)?;
        caller.check_kv_store(store_name)?;
        store.with_value(store_name, key, |v| encode_opt_bytes_bounded(v, max_bytes))
      }
      "exists" => {
        let req: BorrowedKvKeyReq<'_> = decode_rpc_borrowed(payload, max_bytes)?;
        caller.check_kv_store(req.store)?;
        encode_rpc_bounded(&KvExistsResponse { exists: store.exists(req.store, req.key) }, max_bytes)
      }
      "delete" => {
        let req: BorrowedKvKeyReq<'_> = decode_rpc_borrowed(payload, max_bytes)?;
        caller.check_kv_store(req.store)?;
        encode_rpc_bounded(&KvDeleteResponse { deleted: store.delete(req.store, req.key) }, max_bytes)
      }
      "get_versioned" => {
        let req: BorrowedKvKeyReq<'_> = decode_rpc_borrowed(payload, max_bytes)?;
        caller.check_kv_store(req.store)?;
        let entry = store.get_versioned_shared(req.store, req.key);
        encode_rpc_bounded(&(entry.as_ref().map(|(v, ver)| (v.as_ref(), *ver)),), max_bytes)
      }
      "list_keys" => {
        let req: BorrowedKvStoreReq<'_> = decode_rpc_borrowed(payload, max_bytes)?;
        caller.check_kv_store(req.store)?;
        encode_rpc_bounded(&KvListKeysResponse { keys: store.list_keys_bounded(req.store, None, max_bytes)? }, max_bytes)
      }
      "list_keys_prefix" => {
        let req: BorrowedKvPrefixReq<'_> = decode_rpc_borrowed(payload, max_bytes)?;
        caller.check_kv_store(req.store)?;
        encode_rpc_bounded(&KvListKeysResponse { keys: store.list_keys_bounded(req.store, Some(req.prefix), max_bytes)? }, max_bytes)
      }
      _ => kv_rpc_dispatch! {
        caller, method, payload, max_bytes;
        "set" (req: KvSetRequest) -> {
          check_kv_val_len(req.value.len(), max_bytes)?;
          store.set(req.store, req.key, req.value, None)
        },
        "set_with_ttl" (req: KvSetWithTtlRequest) -> {
          check_kv_val_len(req.value.len(), max_bytes)?;
          store.set(req.store, req.key, req.value, Some(req.ttl_ms))
        },
        "list_keys_page" (req: KvListKeysPageRequest) -> store.list_keys_page(&req.store, req.prefix.as_deref(), req.cursor.as_deref(), req.limit, max_bytes),
        "increment" (req: KvIncrementRequest) -> Ok::<_, String>(KvIncrementResponse { value: store.increment(req.store, req.key, req.delta, req.ttl_ms)? }),
        "compare_and_swap" (req: KvCompareAndSwapRequest) -> {
          check_kv_val_len(req.value.len(), max_bytes)?;
          Ok::<_, String>(KvCompareAndSwapResponse { result: store.compare_and_swap(req.store, req.key, req.expected_version, req.value, req.ttl_ms)? })
        },
        "get_many" (req: KvGetManyRequest) => {
          struct SharedSliceList<'a>(&'a [Option<std::sync::Arc<[u8]>>]);
          impl serde::Serialize for SharedSliceList<'_> {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
              serializer.collect_seq(self.0.iter().map(|v| v.as_deref()))
            }
          }
          let shared = store.get_many_bounded(&req.store, &req.keys, max_bytes)?;
          encode_rpc_bounded(&(SharedSliceList(&shared),), max_bytes)
        },
        "set_many" (req: KvSetManyRequest) -> store.set_many(req.store, req.entries, Some(max_bytes)),
        "delete_many" (req: KvDeleteManyRequest) -> Ok::<_, String>(KvDeleteManyResponse { deleted: store.delete_many(&req.store, &req.keys)? }),
      },
    }
  })
}
