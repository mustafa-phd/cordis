pub use crate::stores::{
  DEFAULT_MAX_BATCH_ITEMS, DEFAULT_MAX_BYTES_PER_STORE, DEFAULT_MAX_KEYS_PER_STORE, DEFAULT_MAX_TOTAL_BYTES, DEFAULT_MAX_TOTAL_KEYS, KvBackend, KvBatchMutation, KvLoadedEntry, KvLoadedState,
  KvMutation, KvStore, PostcardWalBackend,
};
use crate::wire::services::SERVICE_KV;
use crate::wire::services::kv::{
  KvCompareAndSwapRequest, KvCompareAndSwapResponse, KvDeleteManyRequest, KvDeleteManyResponse, KvDeleteResponse, KvExistsResponse, KvGetManyRequest, KvIncrementRequest, KvIncrementResponse,
  KvListKeysPageRequest, KvListKeysResponse, KvSetManyRequest, KvSetRequest, KvSetWithTtlRequest,
};
use crate::{
  WasmRpcService,
  bridges::{decode_postcard_single_str_bounded, decode_postcard_str_pair_bounded, decode_rpc_bounded, encode_rpc_bounded, encode_rpc_opt_bytes_bounded},
  runtime::WasmRpcOutput,
  stores::KvOpError,
};
fn dispatch_kv_write<R: serde::Serialize + Send + 'static>(store: &KvStore, store_name: &str, max_bytes: usize, op: impl FnOnce(&KvStore) -> Result<R, String> + Send + 'static) -> WasmRpcOutput {
  if !store.has_backend_for(store_name) {
    return WasmRpcOutput::Ready(op(store).and_then(|res| encode_rpc_bounded(&res, max_bytes)));
  }
  let kv = store.clone();
  WasmRpcOutput::Future(Box::pin(async move { kv.run_blocking_write(move |s| op(&s).and_then(|res| encode_rpc_bounded(&res, max_bytes))).await }))
}
macro_rules! try_ready {
  ($expr:expr) => {
    match $expr {
      Ok(v) => v,
      Err(err) => return WasmRpcOutput::Ready(Err(err)),
    }
  };
}
pub fn kv_rpc_service(store: KvStore) -> WasmRpcService {
  WasmRpcService::new_dynamic_with_context(SERVICE_KV, move |caller, method, payload| {
    let max_bytes = caller.max_payload_bytes();
    match method {
      "get" => WasmRpcOutput::Ready((|| {
        let (store_name, key) = decode_postcard_str_pair_bounded(&payload, max_bytes)?;
        KvStore::check_caller_store(caller, store_name).map_err(KvOpError::into_message)?;
        store.with_value(store_name, key, |v| encode_rpc_opt_bytes_bounded(v, max_bytes))
      })()),
      "exists" => WasmRpcOutput::Ready((|| {
        let (store_name, key) = decode_postcard_str_pair_bounded(&payload, max_bytes)?;
        KvStore::check_caller_store(caller, store_name).map_err(KvOpError::into_message)?;
        encode_rpc_bounded(&KvExistsResponse { exists: store.exists(store_name, key) }, max_bytes)
      })()),
      "delete" => {
        let (store_name, key) = try_ready!(decode_postcard_str_pair_bounded(&payload, max_bytes));
        try_ready!(KvStore::check_caller_store(caller, store_name).map_err(KvOpError::into_message));
        let (store_owned, key_owned) = (store_name.to_owned(), key.to_owned());
        dispatch_kv_write(&store, store_name, max_bytes, move |s| Ok(KvDeleteResponse { deleted: s.try_delete(&store_owned, &key_owned)? }))
      }
      "get_versioned" => WasmRpcOutput::Ready((|| {
        let (store_name, key) = decode_postcard_str_pair_bounded(&payload, max_bytes)?;
        KvStore::check_caller_store(caller, store_name).map_err(KvOpError::into_message)?;
        let entry = store.get_versioned_shared(store_name, key);
        encode_rpc_bounded(&(entry.as_ref().map(|(v, ver)| (v.as_ref(), *ver)),), max_bytes)
      })()),
      "list_keys" => WasmRpcOutput::Ready((|| {
        let store_name = decode_postcard_single_str_bounded(&payload, max_bytes)?;
        KvStore::check_caller_store(caller, store_name).map_err(KvOpError::into_message)?;
        encode_rpc_bounded(&KvListKeysResponse { keys: store.list_keys_bounded(store_name, None, max_bytes)? }, max_bytes)
      })()),
      "list_keys_prefix" => WasmRpcOutput::Ready((|| {
        let (store_name, prefix) = decode_postcard_str_pair_bounded(&payload, max_bytes)?;
        KvStore::check_caller_store(caller, store_name).map_err(KvOpError::into_message)?;
        encode_rpc_bounded(&KvListKeysResponse { keys: store.list_keys_bounded(store_name, Some(prefix), max_bytes)? }, max_bytes)
      })()),
      "list_keys_page" => WasmRpcOutput::Ready((|| {
        let req: KvListKeysPageRequest = decode_rpc_bounded(&payload, max_bytes)?;
        let resp = store.validated_list_keys_page(caller, &req.store, req.prefix.as_deref(), req.cursor.as_deref(), req.limit).map_err(KvOpError::into_message)?;
        encode_rpc_bounded(&resp, max_bytes)
      })()),
      "get_many" => WasmRpcOutput::Ready((|| {
        struct SharedSliceList<'a>(&'a [Option<std::sync::Arc<[u8]>>]);
        impl serde::Serialize for SharedSliceList<'_> {
          fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.collect_seq(self.0.iter().map(|v| v.as_deref()))
          }
        }
        let req: KvGetManyRequest = decode_rpc_bounded(&payload, max_bytes)?;
        let shared = store.validated_get_many(caller, &req.store, &req.keys).map_err(KvOpError::into_message)?;
        encode_rpc_bounded(&(SharedSliceList(&shared),), max_bytes)
      })()),
      "set" => {
        let req: KvSetRequest = try_ready!(decode_rpc_bounded(&payload, max_bytes));
        try_ready!(KvStore::check_caller_store(caller, &req.store).map_err(KvOpError::into_message));
        try_ready!(KvStore::check_caller_value_len(caller, req.value.len()).map_err(KvOpError::into_message));
        let store_name = req.store.clone();
        dispatch_kv_write(&store, &store_name, max_bytes, move |s| s.set(req.store, req.key, req.value, None))
      }
      "set_with_ttl" => {
        let req: KvSetWithTtlRequest = try_ready!(decode_rpc_bounded(&payload, max_bytes));
        try_ready!(KvStore::check_caller_store(caller, &req.store).map_err(KvOpError::into_message));
        try_ready!(KvStore::check_caller_value_len(caller, req.value.len()).map_err(KvOpError::into_message));
        let store_name = req.store.clone();
        dispatch_kv_write(&store, &store_name, max_bytes, move |s| s.set(req.store, req.key, req.value, Some(req.ttl_ms)))
      }
      "increment" => {
        let req: KvIncrementRequest = try_ready!(decode_rpc_bounded(&payload, max_bytes));
        try_ready!(KvStore::check_caller_store(caller, &req.store).map_err(KvOpError::into_message));
        let store_name = req.store.clone();
        dispatch_kv_write(&store, &store_name, max_bytes, move |s| Ok(KvIncrementResponse { value: s.increment(req.store, req.key, req.delta, req.ttl_ms)? }))
      }
      "compare_and_swap" => {
        let req: KvCompareAndSwapRequest = try_ready!(decode_rpc_bounded(&payload, max_bytes));
        try_ready!(KvStore::check_caller_store(caller, &req.store).map_err(KvOpError::into_message));
        try_ready!(KvStore::check_caller_value_len(caller, req.value.len()).map_err(KvOpError::into_message));
        let store_name = req.store.clone();
        dispatch_kv_write(&store, &store_name, max_bytes, move |s| Ok(KvCompareAndSwapResponse { result: s.compare_and_swap(req.store, req.key, req.expected_version, req.value, req.ttl_ms)? }))
      }
      "set_many" => {
        let req: KvSetManyRequest = try_ready!(decode_rpc_bounded(&payload, max_bytes));
        try_ready!(KvStore::check_caller_store(caller, &req.store).map_err(KvOpError::into_message));
        let store_name = req.store.clone();
        dispatch_kv_write(&store, &store_name, max_bytes, move |s| s.set_many(req.store, req.entries, Some(max_bytes)))
      }
      "delete_many" => {
        let req: KvDeleteManyRequest = try_ready!(decode_rpc_bounded(&payload, max_bytes));
        try_ready!(KvStore::check_caller_store(caller, &req.store).map_err(KvOpError::into_message));
        let store_name = req.store.clone();
        dispatch_kv_write(&store, &store_name, max_bytes, move |s| Ok(KvDeleteManyResponse { deleted: s.delete_many(&req.store, &req.keys)? }))
      }
      other => WasmRpcOutput::Ready(Err(format!("unknown kv method \"{other}\""))),
    }
  })
}
