//! Isolated key-value storage RPC client (`service = "kv"`).
use super::*;
use crate::services::SERVICE_KV;
use crate::services::kv::{
  KvCasResult, KvCompareAndSwapResponse, KvDeleteManyResponse, KvDeleteResponse, KvExistsResponse, KvGetManyResponse, KvGetResponse, KvGetVersionedResponse, KvIncrementResponse,
  KvListKeysPageResponse, KvListKeysResponse, KvSetEntry, KvVersionedValue,
};
use cordis_integrity::{varint_u64_len, write_len_prefixed_bytes, write_varint_u64};

struct BorrowedStrSlice<'a, K: AsRef<str>>(&'a [K]);
impl<K: AsRef<str>> Serialize for BorrowedStrSlice<'_, K> {
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeSeq;
    let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
    for k in self.0 {
      seq.serialize_element(k.as_ref())?;
    }
    seq.end()
  }
}

#[inline]
fn kv_set_frame(method: &str, store: &str, key: &str, value: &[u8], ttl_ms: Option<u64>) -> Result<(), String> {
  let total = lp_len(store.len()).saturating_add(lp_len(key.len())).saturating_add(lp_len(value.len())).saturating_add(ttl_ms.map_or(0, varint_u64_len));
  if total > DEFAULT_MAX_WIRE_PAYLOAD_BYTES {
    return Err(payload_too_large(total));
  }
  if total <= 256 {
    let mut buf = [0u8; 256];
    let mut pos = 0;
    write_lp_slice(&mut buf, &mut pos, store.as_bytes());
    write_lp_slice(&mut buf, &mut pos, key.as_bytes());
    write_lp_slice(&mut buf, &mut pos, value);
    if let Some(ttl) = ttl_ms {
      write_varint_slice(&mut buf, &mut pos, ttl);
    }
    return call_raw(SERVICE_KV, method, &buf[..pos]).map(|_| ());
  }
  let mut out = Vec::with_capacity(total);
  write_len_prefixed_bytes(&mut out, store.as_bytes());
  write_len_prefixed_bytes(&mut out, key.as_bytes());
  write_len_prefixed_bytes(&mut out, value);
  if let Some(ttl) = ttl_ms {
    write_varint_u64(&mut out, ttl);
  }
  call_raw(SERVICE_KV, method, &out).map(|_| ())
}
pub fn set(store: impl AsRef<str>, key: impl AsRef<str>, value: impl AsRef<[u8]>) -> Result<(), String> {
  kv_set_frame("set", store.as_ref(), key.as_ref(), value.as_ref(), None)
}

pub fn set_with_ttl(store: impl AsRef<str>, key: impl AsRef<str>, value: impl AsRef<[u8]>, ttl_ms: u64) -> Result<(), String> {
  kv_set_frame("set_with_ttl", store.as_ref(), key.as_ref(), value.as_ref(), Some(ttl_ms))
}

rpc_fns! { SERVICE_KV;
  get(store: impl AsRef<str>, key: impl AsRef<str>) => "get", &(store.as_ref(), key.as_ref()) => KvGetResponse : value -> Option<Vec<u8>>;
  delete(store: impl AsRef<str>, key: impl AsRef<str>) => "delete", &(store.as_ref(), key.as_ref()) => KvDeleteResponse : deleted -> bool;
  exists(store: impl AsRef<str>, key: impl AsRef<str>) => "exists", &(store.as_ref(), key.as_ref()) => KvExistsResponse : exists -> bool;
  list_keys(store: impl AsRef<str>) => "list_keys", &(store.as_ref(),) => KvListKeysResponse : keys -> Vec<String>;
  list_keys_prefix(store: impl AsRef<str>, prefix: impl AsRef<str>) => "list_keys_prefix", &(store.as_ref(), prefix.as_ref()) => KvListKeysResponse : keys -> Vec<String>;
  list_keys_page(store: impl AsRef<str>, prefix: Option<&str>, cursor: Option<&str>, limit: Option<u32>) => "list_keys_page", &(store.as_ref(), prefix, cursor, limit) => KvListKeysPageResponse;
  increment(store: impl AsRef<str>, key: impl AsRef<str>, delta: i64, ttl_ms: Option<u64>) => "increment", &(store.as_ref(), key.as_ref(), delta, ttl_ms) => KvIncrementResponse : value -> i64;
  get_versioned(store: impl AsRef<str>, key: impl AsRef<str>) => "get_versioned", &(store.as_ref(), key.as_ref()) => KvGetVersionedResponse : entry -> Option<KvVersionedValue>;
  compare_and_swap(store: impl AsRef<str>, key: impl AsRef<str>, expected_version: Option<u64>, value: impl AsRef<[u8]>, ttl_ms: Option<u64>) => "compare_and_swap", &(store.as_ref(), key.as_ref(), expected_version, BorrowedBytes(value.as_ref()), ttl_ms) => KvCompareAndSwapResponse : result -> KvCasResult;
  get_many(store: impl AsRef<str>, keys: &[impl AsRef<str>]) => "get_many", &(store.as_ref(), BorrowedStrSlice(keys)) => KvGetManyResponse : values -> Vec<Option<Vec<u8>>>;
  set_many(store: impl AsRef<str>, entries: &[KvSetEntry]) => "set_many", &(store.as_ref(), entries) => ();
  delete_many(store: impl AsRef<str>, keys: &[impl AsRef<str>]) => "delete_many", &(store.as_ref(), BorrowedStrSlice(keys)) => KvDeleteManyResponse : deleted -> u32;
}

macro_rules! kv_forward {
  ($($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*) => {
    $(pub fn $name(&self, $($arg: $ty),*) -> Result<$ret, String> { $name(&self.store, $($arg),*) })*
  };
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvStore {
  store: String,
}
impl KvStore {
  kv_forward! {
    get(key: impl AsRef<str>) -> Option<Vec<u8>>;
    set(key: impl AsRef<str>, value: impl AsRef<[u8]>) -> ();
    set_with_ttl(key: impl AsRef<str>, value: impl AsRef<[u8]>, ttl_ms: u64) -> ();
    delete(key: impl AsRef<str>) -> bool;
    exists(key: impl AsRef<str>) -> bool;
    list_keys() -> Vec<String>;
    list_keys_prefix(prefix: impl AsRef<str>) -> Vec<String>;
    list_keys_page(prefix: Option<&str>, cursor: Option<&str>, limit: Option<u32>) -> KvListKeysPageResponse;
    increment(key: impl AsRef<str>, delta: i64, ttl_ms: Option<u64>) -> i64;
    get_versioned(key: impl AsRef<str>) -> Option<KvVersionedValue>;
    compare_and_swap(key: impl AsRef<str>, expected_version: Option<u64>, value: impl AsRef<[u8]>, ttl_ms: Option<u64>) -> KvCasResult;
    get_many(keys: &[impl AsRef<str>]) -> Vec<Option<Vec<u8>>>;
    set_many(entries: &[KvSetEntry]) -> ();
    delete_many(keys: &[impl AsRef<str>]) -> u32;
  }
  pub fn open(store: impl Into<String>) -> Self {
    Self { store: store.into() }
  }

  pub fn name(&self) -> &str {
    &self.store
  }

  pub fn get_postcard<T: DeserializeOwned>(&self, key: impl AsRef<str>) -> Result<Option<T>, String> {
    self.get(key)?.map(|b| decode_str(&b)).transpose()
  }

  pub fn get_or_default_postcard<T: DeserializeOwned + Default>(&self, key: impl AsRef<str>) -> Result<T, String> {
    Ok(self.get_postcard(key)?.unwrap_or_default())
  }

  pub fn incr(&self, key: impl AsRef<str>) -> Result<i64, String> {
    self.increment(key, 1, None)
  }

  pub fn decr(&self, key: impl AsRef<str>) -> Result<i64, String> {
    self.increment(key, -1, None)
  }

  pub fn get_versioned_postcard<T: DeserializeOwned>(&self, key: impl AsRef<str>) -> Result<Option<(T, u64)>, String> {
    self.get_versioned(key)?.map(|e| decode_str(&e.value).map(|v| (v, e.version))).transpose()
  }

  pub fn set_postcard<T: Serialize + ?Sized>(&self, key: impl AsRef<str>, value: &T) -> Result<(), String> {
    with_encoded_str(value, |b| self.set(key, b))
  }

  pub fn set_postcard_with_ttl<T: Serialize + ?Sized>(&self, key: impl AsRef<str>, value: &T, ttl_ms: u64) -> Result<(), String> {
    with_encoded_str(value, |b| self.set_with_ttl(key, b, ttl_ms))
  }

  pub fn compare_and_swap_postcard<T: Serialize + ?Sized>(&self, key: impl AsRef<str>, expected_version: Option<u64>, value: &T, ttl_ms: Option<u64>) -> Result<KvCasResult, String> {
    with_encoded_str(value, |b| self.compare_and_swap(key, expected_version, b, ttl_ms))
  }

  pub fn get_str(&self, key: impl AsRef<str>) -> Result<Option<String>, String> {
    self.get(key)?.map(|b| String::from_utf8(b).map_err(|e| e.to_string())).transpose()
  }

  pub fn set_str(&self, key: impl AsRef<str>, value: impl AsRef<str>) -> Result<(), String> {
    self.set(key, value.as_ref().as_bytes())
  }
}
