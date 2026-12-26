use crate::WasmRpcService;
use crate::bridges::{decode_postcard_str, decode_rpc_borrowed, encode_rpc_bounded, encode_rpc_opt_bytes_bounded};
use crate::stores::check_kv_val_len;
use crate::wire::services::SERVICE_KV;
use crate::wire::services::kv::{
  KvCompareAndSwapRequest, KvCompareAndSwapResponse, KvDeleteManyRequest, KvDeleteManyResponse, KvDeleteResponse, KvExistsResponse, KvGetManyRequest, KvIncrementRequest, KvIncrementResponse,
  KvListKeysPageRequest, KvListKeysResponse, KvSetManyRequest, KvSetRequest, KvSetWithTtlRequest,
};

pub use crate::stores::{DEFAULT_MAX_BATCH_ITEMS, DEFAULT_MAX_BYTES_PER_STORE, DEFAULT_MAX_KEYS_PER_STORE, DEFAULT_MAX_TOTAL_BYTES, DEFAULT_MAX_TOTAL_KEYS, KvStore};

#[inline]
fn decode_kv_key_req(payload: &[u8], max_bytes: usize) -> Result<(&str, &str), String> {
  if payload.len() > max_bytes {
    return Err(crate::wire::codec::GuestError::PayloadTooLarge { size: payload.len(), limit: max_bytes }.to_string());
  }
  if let Some((store, rest)) = decode_postcard_str(payload)
    && let Some((key, tail)) = decode_postcard_str(rest)
  {
    if tail.is_empty() {
      return Ok((store, key));
    }
    return Err(crate::wire::codec::GuestError::TrailingBytes { remaining: tail.len() }.to_string());
  }
  Err(crate::wire::codec::GuestError::Postcard(postcard::Error::DeserializeBadEncoding).to_string())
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
        store.with_value(store_name, key, |v| encode_rpc_opt_bytes_bounded(v, max_bytes))
      }
      "exists" => {
        let (store_name, key) = decode_kv_key_req(payload, max_bytes)?;
        caller.check_kv_store(store_name)?;
        encode_rpc_bounded(&KvExistsResponse { exists: store.exists(store_name, key) }, max_bytes)
      }
      "delete" => {
        let (store_name, key) = decode_kv_key_req(payload, max_bytes)?;
        caller.check_kv_store(store_name)?;
        encode_rpc_bounded(&KvDeleteResponse { deleted: store.delete(store_name, key) }, max_bytes)
      }
      "get_versioned" => {
        let (store_name, key) = decode_kv_key_req(payload, max_bytes)?;
        caller.check_kv_store(store_name)?;
        let entry = store.get_versioned_shared(store_name, key);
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
