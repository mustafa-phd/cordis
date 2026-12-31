pub use crate::stores::{
  DEFAULT_MAX_BATCH_ITEMS, DEFAULT_MAX_BYTES_PER_STORE, DEFAULT_MAX_KEYS_PER_STORE, DEFAULT_MAX_TOTAL_BYTES, DEFAULT_MAX_TOTAL_KEYS, KvBackend, KvBatchMutation, KvLoadedEntry, KvLoadedState,
  KvMutation, KvMutationRef, KvStore, PostcardWalBackend,
};
use crate::wire::codec::{BorrowedBytes, BorrowedOptBytes, BorrowedOptBytesSlice};
use crate::wire::services::SERVICE_KV;
use crate::wire::services::kv::{
  KvCompareAndSwapRequest, KvCompareAndSwapResponse, KvDeleteManyRequest, KvDeleteManyResponse, KvDeleteRequestRef, KvDeleteResponse, KvExistsRequestRef, KvExistsResponse, KvGetManyRequest,
  KvGetManyResponseRef, KvGetRequestRef, KvGetResponseRef, KvGetVersionedRequestRef, KvGetVersionedResponseRef, KvIncrementRequest, KvIncrementResponse, KvListKeysPageRequest,
  KvListKeysPrefixRequestRef, KvListKeysRequestRef, KvListKeysResponse, KvSetManyRequest, KvSetRequest, KvSetWithTtlRequest, KvVersionedValueRef,
};
use crate::{
  WasmRpcService,
  bridges::{check_canonical_str_frame, decode_rpc_borrowed, decode_rpc_bounded, encode_rpc_bounded},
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
macro_rules! kv_write_arm {
  ($caller:expr, $store:expr, $payload:expr, $max_bytes:expr, $req:ident: $ty:ty, check_val, |$s:ident| $body:expr) => {{
    let $req: $ty = try_ready!(decode_rpc_bounded($payload, $max_bytes));
    try_ready!(KvStore::check_caller_store($caller, &$req.store).map_err(KvOpError::into_message));
    try_ready!(KvStore::check_caller_value_len($caller, $req.value.len()).map_err(KvOpError::into_message));
    let store_name = $req.store.clone();
    dispatch_kv_write($store, &store_name, $max_bytes, move |$s| $body)
  }};
  ($caller:expr, $store:expr, $payload:expr, $max_bytes:expr, $req:ident: $ty:ty, |$s:ident| $body:expr) => {{
    let $req: $ty = try_ready!(decode_rpc_bounded($payload, $max_bytes));
    try_ready!(KvStore::check_caller_store($caller, &$req.store).map_err(KvOpError::into_message));
    let store_name = $req.store.clone();
    dispatch_kv_write($store, &store_name, $max_bytes, move |$s| $body)
  }};
}
pub fn kv_rpc_service(store: KvStore) -> WasmRpcService {
  WasmRpcService::new_dynamic_with_context(SERVICE_KV, move |caller, method, payload| {
    let max_bytes = caller.max_payload_bytes();
    match method {
      "get" => WasmRpcOutput::Ready((|| {
        let req: KvGetRequestRef<'_> = decode_rpc_borrowed(payload, max_bytes)?;
        check_canonical_str_frame(payload.len(), &[req.store, req.key])?;
        KvStore::check_caller_store(caller, req.store).map_err(KvOpError::into_message)?;
        store.with_value(req.store, req.key, |v| encode_rpc_bounded(&KvGetResponseRef { value: BorrowedOptBytes(v) }, max_bytes))
      })()),
      "exists" => WasmRpcOutput::Ready((|| {
        let req: KvExistsRequestRef<'_> = decode_rpc_borrowed(payload, max_bytes)?;
        check_canonical_str_frame(payload.len(), &[req.store, req.key])?;
        KvStore::check_caller_store(caller, req.store).map_err(KvOpError::into_message)?;
        encode_rpc_bounded(&KvExistsResponse { exists: store.exists(req.store, req.key) }, max_bytes)
      })()),
      "delete" => {
        let req: KvDeleteRequestRef<'_> = try_ready!(decode_rpc_borrowed(payload, max_bytes));
        try_ready!(check_canonical_str_frame(payload.len(), &[req.store, req.key]));
        try_ready!(KvStore::check_caller_store(caller, req.store).map_err(KvOpError::into_message));
        if !store.has_backend_for(req.store) {
          WasmRpcOutput::Ready(store.try_delete(req.store, req.key).and_then(|deleted| encode_rpc_bounded(&KvDeleteResponse { deleted }, max_bytes)))
        } else {
          let (store_owned, key_owned) = (req.store.to_owned(), req.key.to_owned());
          dispatch_kv_write(&store, req.store, max_bytes, move |s| Ok(KvDeleteResponse { deleted: s.try_delete(&store_owned, &key_owned)? }))
        }
      }
      "get_versioned" => WasmRpcOutput::Ready((|| {
        let req: KvGetVersionedRequestRef<'_> = decode_rpc_borrowed(payload, max_bytes)?;
        check_canonical_str_frame(payload.len(), &[req.store, req.key])?;
        KvStore::check_caller_store(caller, req.store).map_err(KvOpError::into_message)?;
        let entry = store.get_versioned_shared(req.store, req.key);
        encode_rpc_bounded(&KvGetVersionedResponseRef { entry: entry.as_ref().map(|(v, ver)| KvVersionedValueRef { value: BorrowedBytes(v.as_ref()), version: *ver }) }, max_bytes)
      })()),
      "list_keys" => WasmRpcOutput::Ready((|| {
        let req: KvListKeysRequestRef<'_> = decode_rpc_borrowed(payload, max_bytes)?;
        check_canonical_str_frame(payload.len(), &[req.store])?;
        KvStore::check_caller_store(caller, req.store).map_err(KvOpError::into_message)?;
        encode_rpc_bounded(&KvListKeysResponse { keys: store.list_keys_bounded(req.store, None, max_bytes)? }, max_bytes)
      })()),
      "list_keys_prefix" => WasmRpcOutput::Ready((|| {
        let req: KvListKeysPrefixRequestRef<'_> = decode_rpc_borrowed(payload, max_bytes)?;
        check_canonical_str_frame(payload.len(), &[req.store, req.prefix])?;
        KvStore::check_caller_store(caller, req.store).map_err(KvOpError::into_message)?;
        encode_rpc_bounded(&KvListKeysResponse { keys: store.list_keys_bounded(req.store, Some(req.prefix), max_bytes)? }, max_bytes)
      })()),
      "list_keys_page" => WasmRpcOutput::Ready((|| {
        let req: KvListKeysPageRequest = decode_rpc_bounded(payload, max_bytes)?;
        let resp = store.validated_list_keys_page(caller, &req.store, req.prefix.as_deref(), req.cursor.as_deref(), req.limit).map_err(KvOpError::into_message)?;
        encode_rpc_bounded(&resp, max_bytes)
      })()),
      "get_many" => WasmRpcOutput::Ready((|| {
        let req: KvGetManyRequest = decode_rpc_bounded(payload, max_bytes)?;
        let shared = store.validated_get_many(caller, &req.store, &req.keys).map_err(KvOpError::into_message)?;
        encode_rpc_bounded(&KvGetManyResponseRef { values: BorrowedOptBytesSlice(&shared) }, max_bytes)
      })()),
      "set" => kv_write_arm!(caller, &store, payload, max_bytes, req: KvSetRequest, check_val, |s| s.set(req.store, req.key, req.value, None)),
      "set_with_ttl" => kv_write_arm!(caller, &store, payload, max_bytes, req: KvSetWithTtlRequest, check_val, |s| s.set(req.store, req.key, req.value, Some(req.ttl_ms))),
      "increment" => kv_write_arm!(caller, &store, payload, max_bytes, req: KvIncrementRequest, |s| Ok(KvIncrementResponse { value: s.increment(req.store, req.key, req.delta, req.ttl_ms)? })),
      "compare_and_swap" => {
        kv_write_arm!(caller, &store, payload, max_bytes, req: KvCompareAndSwapRequest, check_val, |s| Ok(KvCompareAndSwapResponse {
          result: s.compare_and_swap(req.store, req.key, req.expected_version, req.value, req.ttl_ms)?
        }))
      }
      "set_many" => kv_write_arm!(caller, &store, payload, max_bytes, req: KvSetManyRequest, |s| s.set_many(req.store, req.entries, Some(max_bytes))),
      "delete_many" => kv_write_arm!(caller, &store, payload, max_bytes, req: KvDeleteManyRequest, |s| Ok(KvDeleteManyResponse { deleted: s.delete_many(&req.store, &req.keys)? })),
      other => WasmRpcOutput::Ready(Err(format!("unknown kv method \"{other}\""))),
    }
  })
}
