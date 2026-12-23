//! Native Rust core runtime for Cordis.

macro_rules! impl_default_new {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl Default for $ty {
                fn default() -> Self {
                    Self::new()
                }
            }
        )+
    };
}

pub mod events;
mod runtime;

pub mod component {
  pub use crate::runtime::{Component, ComponentRegistry, ComponentRuntime, ErrorEvent, FiberErrorReport, Inject, ReplaceEvent};
}

pub mod context {
  pub use crate::runtime::{Context, DEFAULT_APPLY_TIMEOUT, DEFAULT_DISPOSE_TIMEOUT, RealmId};
}

pub mod effect {
  pub use crate::runtime::{AbortController, AbortSignal, AbortSubscription, AbortedFuture, AbortedReasonFuture, Disposable, DisposerFn, EffectOutput, sleep_ms};
}

pub mod fiber {
  pub use crate::runtime::{
    AbortController, AbortSignal, AbortSubscription, AbortedFuture, AbortedReasonFuture, Disposable, DisposerFn, EffectOutput, Fiber, FiberOptions, FiberSnapshot, FiberState, FiberUpdateEvent,
    RuntimeObservation, UpdateNext,
  };
}

pub mod plugin {
  pub use crate::runtime::{Plugin, PluginError, PluginFiber};
}

pub mod service {
  pub use crate::runtime::{CallableService, Located, Scoped, Service, ServiceChangePayload, ServiceEvent, ServiceImpl, ServiceRegistry, locate};
}

#[doc(hidden)]
pub mod chain {
  //! An arena threaded with a doubly linked list.
  //!
  //! Insert at either end, look up, remove and pop are all O(1); growth is
  //! amortised by `Vec`. Keys carry a version, so a key kept after its value was
  //! removed never reaches the value that reused the slot.

  const NIL: u32 = u32::MAX;

  /// Address of one value in a [`Chain`].
  #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
  pub struct Key {
    index: u32,
    version: u32,
  }

  impl Key {
    /// Pack the key into one integer, for logs and records.
    #[inline]
    pub fn as_u64(self) -> u64 {
      (u64::from(self.version) << 32) | u64::from(self.index)
    }
  }

  struct Node<T> {
    version: u32,
    prev: u32,
    next: u32,
    value: Option<T>,
  }

  /// Ordered collection with constant-time edits.
  pub struct Chain<T> {
    nodes: Vec<Node<T>>,
    free: u32,
    head: u32,
    tail: u32,
    len: usize,
  }

  impl<T> Default for Chain<T> {
    fn default() -> Self {
      Self::new()
    }
  }

  impl<T> Chain<T> {
    pub const fn new() -> Self {
      Self { nodes: Vec::new(), free: NIL, head: NIL, tail: NIL, len: 0 }
    }

    #[inline]
    pub fn len(&self) -> usize {
      self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
      self.len == 0
    }

    /// Number of allocated backing slots (live + free) in the arena.
    #[inline]
    pub fn slot_count(&self) -> usize {
      self.nodes.len()
    }

    fn allocate(&mut self, value: T) -> u32 {
      self.len += 1;
      if self.free != NIL {
        let index = self.free;
        let node = &mut self.nodes[index as usize];
        self.free = node.next;
        node.value = Some(value);
        return index;
      }
      let index = u32::try_from(self.nodes.len()).unwrap_or(NIL);
      assert!(index != NIL, "a chain holds fewer than u32::MAX values");
      self.nodes.push(Node { version: 0, prev: NIL, next: NIL, value: Some(value) });
      index
    }

    #[inline]
    fn key(&self, index: u32) -> Key {
      Key { index, version: self.nodes[index as usize].version }
    }

    pub fn push_back(&mut self, value: T) -> Key {
      let index = self.allocate(value);
      let tail = self.tail;
      let node = &mut self.nodes[index as usize];
      node.prev = tail;
      node.next = NIL;
      if tail == NIL {
        self.head = index;
      } else {
        self.nodes[tail as usize].next = index;
      }
      self.tail = index;
      self.key(index)
    }

    pub fn push_front(&mut self, value: T) -> Key {
      let index = self.allocate(value);
      let head = self.head;
      let node = &mut self.nodes[index as usize];
      node.prev = NIL;
      node.next = head;
      if head == NIL {
        self.tail = index;
      } else {
        self.nodes[head as usize].prev = index;
      }
      self.head = index;
      self.key(index)
    }

    #[inline]
    pub fn get(&self, key: Key) -> Option<&T> {
      let node = self.nodes.get(key.index as usize)?;
      if node.version == key.version { node.value.as_ref() } else { None }
    }

    #[inline]
    pub fn get_mut(&mut self, key: Key) -> Option<&mut T> {
      let node = self.nodes.get_mut(key.index as usize)?;
      if node.version == key.version { node.value.as_mut() } else { None }
    }

    pub fn remove(&mut self, key: Key) -> Option<T> {
      let free = self.free;
      let node = self.nodes.get_mut(key.index as usize)?;
      if node.version != key.version {
        return None;
      }
      let value = node.value.take()?;
      let (prev, next) = (node.prev, node.next);
      node.version = node.version.wrapping_add(1);
      node.prev = NIL;
      node.next = free;
      self.free = key.index;
      self.len -= 1;
      if prev == NIL {
        self.head = next;
      } else {
        self.nodes[prev as usize].next = next;
      }
      if next == NIL {
        self.tail = prev;
      } else {
        self.nodes[next as usize].prev = prev;
      }
      Some(value)
    }

    pub fn pop_back(&mut self) -> Option<T> {
      if self.tail == NIL {
        return None;
      }
      let key = self.key(self.tail);
      self.remove(key)
    }

    /// Visit values from front to back.
    pub fn iter(&self) -> Iter<'_, T> {
      Iter { chain: self, next: self.head }
    }
  }

  /// Front-to-back iterator over a [`Chain`].
  pub struct Iter<'a, T> {
    chain: &'a Chain<T>,
    next: u32,
  }

  impl<'a, T> Iterator for Iter<'a, T> {
    type Item = (Key, &'a T);

    fn next(&mut self) -> Option<Self::Item> {
      if self.next == NIL {
        return None;
      }
      let index = self.next;
      let node = &self.chain.nodes[index as usize];
      self.next = node.next;
      node.value.as_ref().map(|value| (Key { index, version: node.version }, value))
    }
  }

  impl<'a, T> IntoIterator for &'a Chain<T> {
    type Item = (Key, &'a T);
    type IntoIter = Iter<'a, T>;

    fn into_iter(self) -> Iter<'a, T> {
      self.iter()
    }
  }
}

pub(crate) mod fast_hash {
  use std::collections::HashMap;
  use std::hash::{BuildHasherDefault, Hasher};

  #[derive(Default)]
  pub(crate) struct FastHasher(u64);

  impl Hasher for FastHasher {
    #[inline]
    fn finish(&self) -> u64 {
      self.0
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
      self.0 = (self.0.rotate_left(5) ^ i).wrapping_mul(0x517cc1b727220a95);
    }

    #[inline]
    fn write_u128(&mut self, i: u128) {
      self.write_u64(i as u64);
      self.write_u64((i >> 64) as u64);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
      self.write_u64(i as u64);
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
      let (chunks, rem) = bytes.as_chunks::<8>();
      for &c in chunks {
        self.write_u64(u64::from_ne_bytes(c));
      }
      if !rem.is_empty() {
        let mut t = 0u64;
        for (i, &b) in rem.iter().enumerate() {
          t |= u64::from(b) << (i * 8);
        }
        self.write_u64(t);
      }
    }
  }

  pub(crate) type FastHashMap<K, V> = HashMap<K, V, BuildHasherDefault<FastHasher>>;
}

pub(crate) fn catch_sync<T>(name: &str, f: impl FnOnce() -> Result<T, CoreError>) -> Result<T, CoreError> {
  std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or_else(|p| Err(CoreError::from_panic(p, name)))
}

pub(crate) async fn catch_async_res<T, Fut: std::future::Future<Output = Result<T, CoreError>>>(name: &str, f: impl FnOnce() -> Fut) -> Result<T, CoreError> {
  use futures_util::FutureExt;
  use std::panic::AssertUnwindSafe;

  let fut = catch_sync(name, || Ok(f()))?;
  AssertUnwindSafe(fut).catch_unwind().await.unwrap_or_else(|p| Err(CoreError::from_panic(p, name)))
}

pub use effect::sleep_ms;

pub mod lock {
  //! Poison-tolerant standard mutex and rwlock helpers.
  use std::sync::{Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

  #[inline]
  pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
  }

  #[inline]
  pub fn into_inner<T>(mutex: Mutex<T>) -> T {
    mutex.into_inner().unwrap_or_else(PoisonError::into_inner)
  }

  #[inline]
  pub fn read<T>(l: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    l.read().unwrap_or_else(PoisonError::into_inner)
  }

  #[inline]
  pub fn write<T>(l: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    l.write().unwrap_or_else(PoisonError::into_inner)
  }
}

pub mod codec {
  //! Shared `postcard` binary serialization and strict ASCII hex helpers.
  use serde::Serialize;
  use serde::de::{self, DeserializeOwned, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor};
  use std::cell::Cell;
  use std::fmt;

  pub const DEFAULT_MAX_POSTCARD_BYTES: usize = 4 * 1024 * 1024;
  pub const DEFAULT_MAX_POSTCARD_DEPTH: usize = 128;

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub enum PostcardDecodeError {
    PayloadTooLarge { actual: usize, max: usize },
    DepthExceeded { max: usize },
    TrailingBytes { count: usize },
    Postcard(postcard::Error),
  }

  impl fmt::Display for PostcardDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      match self {
        Self::PayloadTooLarge { actual, max } => write!(f, "postcard payload {actual} exceeds {max} bytes"),
        Self::DepthExceeded { max } => write!(f, "postcard nesting depth exceeded ({max})"),
        Self::TrailingBytes { count } => write!(f, "unexpected {count} trailing byte(s) in postcard"),
        Self::Postcard(e) => fmt::Display::fmt(e, f),
      }
    }
  }

  impl std::error::Error for PostcardDecodeError {}

  impl From<postcard::Error> for PostcardDecodeError {
    fn from(e: postcard::Error) -> Self {
      Self::Postcard(e)
    }
  }

  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub enum HexDecodeError {
    InvalidLength { expected: usize, actual: usize },
    OddLength { actual: usize },
    InvalidByte { offset: usize, byte: u8 },
  }

  impl fmt::Display for HexDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      match self {
        Self::InvalidLength { expected, actual } => {
          write!(f, "expected {expected} hex chars, got {actual}")
        }
        Self::OddLength { actual } => {
          write!(f, "expected even number of hex chars, got {actual}")
        }
        Self::InvalidByte { offset, .. } => {
          write!(f, "invalid hex byte at offset {offset}")
        }
      }
    }
  }

  impl std::error::Error for HexDecodeError {}

  #[inline]
  pub fn hex_nibble(b: u8) -> Option<u8> {
    match b {
      b'0'..=b'9' => Some(b - b'0'),
      b'a'..=b'f' => Some(b - b'a' + 10),
      b'A'..=b'F' => Some(b - b'A' + 10),
      _ => None,
    }
  }

  #[inline]
  pub fn encode_postcard<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, postcard::Error> {
    postcard::to_allocvec(value)
  }

  #[inline]
  pub fn decode_postcard<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, postcard::Error> {
    let (v, rem) = postcard::take_from_bytes(bytes)?;
    if rem.is_empty() { Ok(v) } else { Err(postcard::Error::DeserializeBadEncoding) }
  }

  #[inline]
  pub fn decode_postcard_bounded<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, PostcardDecodeError> {
    decode_postcard_with_limits(bytes, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH)
  }

  pub fn decode_postcard_with_limits<T: DeserializeOwned>(bytes: &[u8], max_bytes: usize, max_depth: usize) -> Result<T, PostcardDecodeError> {
    if bytes.len() > max_bytes {
      return Err(PostcardDecodeError::PayloadTooLarge { actual: bytes.len(), max: max_bytes });
    }
    let mut inner = postcard::Deserializer::from_bytes(bytes);
    let st = DepthState(Cell::new(0), max_depth, Cell::new(false));
    let val = T::deserialize(DepthWrap(&mut inner, &st)).map_err(|e| if st.2.get() { PostcardDecodeError::DepthExceeded { max: max_depth } } else { e.into() })?;
    let rem = inner.finalize()?;
    if !rem.is_empty() {
      return Err(PostcardDecodeError::TrailingBytes { count: rem.len() });
    }
    Ok(val)
  }

  struct DepthState(Cell<usize>, usize, Cell<bool>);
  struct DepthGuard<'a>(&'a DepthState);
  impl Drop for DepthGuard<'_> {
    fn drop(&mut self) {
      self.0.0.set(self.0.0.get().saturating_sub(1));
    }
  }
  impl DepthState {
    fn enter<E: de::Error>(&self) -> Result<DepthGuard<'_>, E> {
      let cur = self.0.get();
      if cur >= self.1 {
        self.2.set(true);
        return Err(de::Error::custom("postcard nesting depth exceeded"));
      }
      self.0.set(cur + 1);
      Ok(DepthGuard(self))
    }
  }
  struct DepthWrap<'a, T>(T, &'a DepthState);
  macro_rules! impl_depth_wrap {
    (dl: $($m:ident($($a:ident: $t:ty),*)),*; dn: $($nm:ident($($na:ident: $nt:ty),*)),*; vv: $($vm:ident($($va:ident: $vt:ty)?)),*; vw: $($wm:ident<$wb:ident>),*) => {
      impl<'a, 'de, D: Deserializer<'de>> Deserializer<'de> for DepthWrap<'a, D> {
        type Error = D::Error;
        fn is_human_readable(&self) -> bool { self.0.is_human_readable() }
        $(fn $m<V: Visitor<'de>>(self, $($a: $t,)* v: V) -> Result<V::Value, Self::Error> { self.0.$m($($a,)* v) })*
        $(fn $nm<V: Visitor<'de>>(self, $($na: $nt,)* v: V) -> Result<V::Value, Self::Error> { let _g = self.1.enter::<Self::Error>()?; self.0.$nm($($na,)* DepthWrap(v, self.1)) })*
      }
      impl<'a, 'de, V: Visitor<'de>> Visitor<'de> for DepthWrap<'a, V> {
        type Value = V::Value;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { self.0.expecting(f) }
        $(fn $vm<E: de::Error>(self $(, $va: $vt)?) -> Result<Self::Value, E> { self.0.$vm($($va)?) })*
        $(fn $wm<T: $wb<'de>>(self, x: T) -> Result<Self::Value, T::Error> { self.0.$wm(DepthWrap(x, self.1)) })*
      }
      impl<'a, 'de, A: SeqAccess<'de>> SeqAccess<'de> for DepthWrap<'a, A> {
        type Error = A::Error;
        fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, s: T) -> Result<Option<T::Value>, Self::Error> { self.0.next_element_seed(DepthWrap(s, self.1)) }
        fn size_hint(&self) -> Option<usize> { self.0.size_hint() }
      }
      impl<'a, 'de, A: MapAccess<'de>> MapAccess<'de> for DepthWrap<'a, A> {
        type Error = A::Error;
        fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, s: K) -> Result<Option<K::Value>, Self::Error> { self.0.next_key_seed(DepthWrap(s, self.1)) }
        fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, s: V) -> Result<V::Value, Self::Error> { self.0.next_value_seed(DepthWrap(s, self.1)) }
        fn next_entry_seed<K: DeserializeSeed<'de>, V: DeserializeSeed<'de>>(&mut self, k: K, v: V) -> Result<Option<(K::Value, V::Value)>, Self::Error> { self.0.next_entry_seed(DepthWrap(k, self.1), DepthWrap(v, self.1)) }
        fn size_hint(&self) -> Option<usize> { self.0.size_hint() }
      }
      impl<'a, 'de, A: EnumAccess<'de>> EnumAccess<'de> for DepthWrap<'a, A> {
        type Error = A::Error;
        type Variant = DepthWrap<'a, A::Variant>;
        fn variant_seed<V: DeserializeSeed<'de>>(self, s: V) -> Result<(V::Value, Self::Variant), Self::Error> { let (v, r) = self.0.variant_seed(DepthWrap(s, self.1))?; Ok((v, DepthWrap(r, self.1))) }
      }
      impl<'a, 'de, A: VariantAccess<'de>> VariantAccess<'de> for DepthWrap<'a, A> {
        type Error = A::Error;
        fn unit_variant(self) -> Result<(), Self::Error> { self.0.unit_variant() }
        fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, s: T) -> Result<T::Value, Self::Error> { self.0.newtype_variant_seed(DepthWrap(s, self.1)) }
        fn tuple_variant<V: Visitor<'de>>(self, l: usize, v: V) -> Result<V::Value, Self::Error> { self.0.tuple_variant(l, DepthWrap(v, self.1)) }
        fn struct_variant<V: Visitor<'de>>(self, f: &'static [&'static str], v: V) -> Result<V::Value, Self::Error> { self.0.struct_variant(f, DepthWrap(v, self.1)) }
      }
      impl<'a, 'de, T: DeserializeSeed<'de>> DeserializeSeed<'de> for DepthWrap<'a, T> {
        type Value = T::Value;
        fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> { self.0.deserialize(DepthWrap(d, self.1)) }
      }
    };
  }
  impl_depth_wrap!(
    dl: deserialize_bool(), deserialize_i8(), deserialize_i16(), deserialize_i32(), deserialize_i64(), deserialize_i128(), deserialize_u8(), deserialize_u16(), deserialize_u32(), deserialize_u64(), deserialize_u128(), deserialize_f32(), deserialize_f64(), deserialize_char(), deserialize_str(), deserialize_string(), deserialize_bytes(), deserialize_byte_buf(), deserialize_unit(), deserialize_unit_struct(n: &'static str), deserialize_identifier();
    dn: deserialize_any(), deserialize_option(), deserialize_newtype_struct(n: &'static str), deserialize_seq(), deserialize_tuple(l: usize), deserialize_tuple_struct(n: &'static str, l: usize), deserialize_map(), deserialize_struct(n: &'static str, f: &'static [&'static str]), deserialize_enum(n: &'static str, v: &'static [&'static str]), deserialize_ignored_any();
    vv: visit_bool(v: bool), visit_i8(v: i8), visit_i16(v: i16), visit_i32(v: i32), visit_i64(v: i64), visit_i128(v: i128), visit_u8(v: u8), visit_u16(v: u16), visit_u32(v: u32), visit_u64(v: u64), visit_u128(v: u128), visit_f32(v: f32), visit_f64(v: f64), visit_char(v: char), visit_str(v: &str), visit_borrowed_str(v: &'de str), visit_string(v: String), visit_bytes(v: &[u8]), visit_borrowed_bytes(v: &'de [u8]), visit_byte_buf(v: Vec<u8>), visit_none(), visit_unit();
    vw: visit_some<Deserializer>, visit_newtype_struct<Deserializer>, visit_seq<SeqAccess>, visit_map<MapAccess>, visit_enum<EnumAccess>
  );

  pub fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
      out.push(HEX[(b >> 4) as usize] as char);
      out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
  }

  fn decode_hex_into(bytes: &[u8], out: &mut [u8]) -> Result<(), HexDecodeError> {
    for (i, &[hi_b, lo_b]) in bytes.as_chunks::<2>().0.iter().enumerate() {
      let hi = hex_nibble(hi_b).ok_or(HexDecodeError::InvalidByte { offset: i * 2, byte: hi_b })?;
      let lo = hex_nibble(lo_b).ok_or(HexDecodeError::InvalidByte { offset: i * 2 + 1, byte: lo_b })?;
      out[i] = (hi << 4) | lo;
    }
    Ok(())
  }

  pub fn decode_hex_array<const N: usize>(hex: &str) -> Result<[u8; N], HexDecodeError> {
    let b = hex.as_bytes();
    if b.len() != N * 2 {
      return Err(HexDecodeError::InvalidLength { expected: N * 2, actual: b.len() });
    }
    let mut out = [0u8; N];
    decode_hex_into(b, &mut out)?;
    Ok(out)
  }

  pub fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, HexDecodeError> {
    let b = hex.as_bytes();
    if !b.len().is_multiple_of(2) {
      return Err(HexDecodeError::OddLength { actual: b.len() });
    }
    let mut out = vec![0u8; b.len() / 2];
    decode_hex_into(b, &mut out)?;
    Ok(out)
  }

  pub trait PostcardCodec: Serialize + DeserializeOwned {
    #[inline]
    fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
      encode_postcard(self)
    }

    #[inline]
    fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
      decode_postcard(bytes)
    }
  }

  impl<T: Serialize + DeserializeOwned> PostcardCodec for T {}
}

pub mod diagnostics {
  //! Dependency graph snapshots.
  use crate::{context::RealmId, fiber::FiberState};
  use serde::{Deserialize, Serialize};

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct DependencyGraphNode {
    pub fiber_id: u64,
    pub name: String,
    pub state: FiberState,
    pub realms: Vec<RealmId>,
    pub declared_provides: Vec<String>,
    pub live_provides: Vec<String>,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct DependencyGraphEdge {
    pub from_fiber_id: u64,
    pub to_fiber_id: Option<u64>,
    pub service: String,
    pub realm_id: RealmId,
    pub resolved: bool,
    #[serde(default)]
    pub optional: bool,
  }

  #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
  pub struct DependencyGraphSnapshot {
    pub nodes: Vec<DependencyGraphNode>,
    pub edges: Vec<DependencyGraphEdge>,
  }
}

pub mod error {
  //! Core error types for fibers, service access, config validation, and event dispatch.
  use serde::{Deserialize, Serialize};
  use std::fmt;

  macro_rules! impl_msg_error {
        ($($ty:ty),+ $(,)?) => {
            $(
                impl fmt::Display for $ty {
                    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str(&self.message)
                    }
                }
                impl std::error::Error for $ty {}
            )+
        };
    }

  macro_rules! impl_box_deref {
        ($($ty:ty => $target:ty),+ $(,)?) => {
            $(
                impl std::ops::Deref for $ty {
                    type Target = $target;
                    #[inline]
                    fn deref(&self) -> &$target {
                        &self.0
                    }
                }
            )+
        };
    }

  macro_rules! access_err_ctor {
        ($($f:ident $(($a:ident : $t:ty))? => $k:ident, $fmt:literal);+ $(;)?) => {
            $(
                pub fn $f(service: impl Into<String> $(, $a: $t)?) -> Self {
                    let s = service.into();
                    Self(Box::new(AccessErrorInner {
                        kind: AccessErrorKind::$k,
                        message: format!($fmt, s $(, $a)?),
                        service: s,
                    }))
                }
            )+
        };
    }

  macro_rules! impl_core_from {
        ($($ty:ty => $var:ident),+ $(,)?) => {
            $(
                impl From<$ty> for CoreError {
                    fn from(v: $ty) -> Self {
                        Self::new(CoreErrorKind::$var(v))
                    }
                }
            )+
        };
    }

  #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
  #[serde(rename_all = "SCREAMING_SNAKE_CASE")]
  pub enum FiberErrorCode {
    NotRunning,
    Disposed,
    Pending,
    AsyncDisposalRequired,
    StaleContext,
    Timeout,
    CircularDependency,
  }

  impl FiberErrorCode {
    pub fn default_message(self) -> &'static str {
      match self {
        Self::NotRunning => "fiber is not running",
        Self::Disposed => "fiber has been disposed",
        Self::Pending => "fiber is pending",
        Self::AsyncDisposalRequired => "async disposal required: call dispose().await instead of dispose_sync()",
        Self::StaleContext => "stale context: fiber has moved to a newer generation",
        Self::Timeout => "fiber lifecycle operation timed out",
        Self::CircularDependency => "circular dependency detected",
      }
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct FiberError {
    pub code: FiberErrorCode,
    pub message: String,
    pub missing: Option<Vec<String>>,
    pub component: Option<String>,
    pub cycle: Option<Vec<String>>,
    #[serde(default)]
    timeout: Option<Box<(String, Option<u64>)>>,
  }

  impl FiberError {
    fn base(code: FiberErrorCode, message: String) -> Self {
      Self { code, message, missing: None, component: None, cycle: None, timeout: None }
    }

    pub fn new(code: FiberErrorCode) -> Self {
      Self::base(code, code.default_message().to_owned())
    }

    pub fn stale_context(expected: u64, actual: u64) -> Self {
      Self::base(FiberErrorCode::StaleContext, format!("stale context: fiber is at generation {expected}, but context has generation {actual}"))
    }

    pub fn timeout(phase: &str) -> Self {
      Self { timeout: Some(Box::new((phase.to_owned(), None))), ..Self::base(FiberErrorCode::Timeout, format!("fiber {phase} timed out")) }
    }

    pub fn phase(&self) -> Option<&str> {
      self.timeout.as_ref().map(|t| t.0.as_str())
    }

    pub fn timeout_ms(&self) -> Option<u64> {
      self.timeout.as_ref().and_then(|t| t.1)
    }

    pub fn pending(missing: Vec<String>) -> Self {
      let msg = if missing.is_empty() { FiberErrorCode::Pending.default_message().to_owned() } else { format!("{}: missing {}", FiberErrorCode::Pending.default_message(), missing.join(", ")) };
      Self { missing: Some(missing), ..Self::base(FiberErrorCode::Pending, msg) }
    }

    pub fn timeout_with_details(component: Option<String>, phase: &str, timeout_ms: u64, missing: Option<Vec<String>>) -> Self {
      let missing = missing.filter(|d| !d.is_empty());
      let base = match component.as_deref() {
        Some(n) if !n.is_empty() => {
          format!("fiber <{n}> {phase} timed out after {timeout_ms}ms")
        }
        _ => format!("fiber {phase} timed out after {timeout_ms}ms"),
      };
      let message = missing.as_deref().map_or(base.clone(), |d| format!("{base}: missing {}", d.join(", ")));
      Self { missing, component, timeout: Some(Box::new((phase.to_owned(), Some(timeout_ms)))), ..Self::base(FiberErrorCode::Timeout, message) }
    }

    pub fn circular_dependency(component: Option<String>, cycle: Vec<String>) -> Self {
      let prefix = match component.as_deref() {
        Some(n) if !n.is_empty() => format!("circular dependency detected for fiber <{n}>"),
        _ => FiberErrorCode::CircularDependency.default_message().to_owned(),
      };
      let message = if cycle.is_empty() { prefix } else { format!("{prefix}: {}", cycle.join(" -> ")) };
      Self { component, cycle: Some(cycle), ..Self::base(FiberErrorCode::CircularDependency, message) }
    }
  }

  #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
  pub enum AccessErrorKind {
    NotInjected,
    InactiveContext,
    NotProvided,
    CannotSetWithoutProvide,
    CannotSetInMultipleFibers,
    AlreadyRegistered,
    TypeMismatch,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct AccessErrorInner {
    pub kind: AccessErrorKind,
    pub service: String,
    pub message: String,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(transparent)]
  pub struct AccessError(Box<AccessErrorInner>);

  impl AccessError {
    #[inline]
    pub fn into_inner(self) -> AccessErrorInner {
      *self.0
    }

    access_err_ctor! {
        not_injected => NotInjected, "cannot get property \"{}\" without inject";
        inactive_context => InactiveContext, "cannot get required service \"{}\" in inactive context";
        not_provided => NotProvided, "service \"{}\" is not provided";
        cannot_set_without_provide => CannotSetWithoutProvide, "cannot set property \"{}\" without provide";
        cannot_set_in_multiple_fibers => CannotSetInMultipleFibers, "cannot set property \"{}\" in multiple fibers";
        already_registered(owner: &str) => AlreadyRegistered, "service \"{}\" has been registered at <{}>";
        type_mismatch(expected: &'static str) => TypeMismatch, "service \"{}\" does not match expected type `{}`";
    }
  }

  impl_msg_error!(FiberError, AccessError);
  impl_box_deref!(AccessError => AccessErrorInner, CoreError => CoreErrorKind);

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct AggregateError {
    pub event: String,
    pub errors: Vec<String>,
    pub message: String,
  }

  impl AggregateError {
    pub fn new(event: impl Into<String>, errors: Vec<String>) -> Self {
      let event = event.into();
      Self { message: format!("one or more listeners of event \"{event}\" failed"), event, errors }
    }
  }

  impl fmt::Display for AggregateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.write_str(&self.message)?;
      if !self.errors.is_empty() {
        f.write_str(":")?;
        for err in &self.errors {
          write!(f, "\n  - {err}")?;
        }
      }
      Ok(())
    }
  }

  impl std::error::Error for AggregateError {}

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub enum CoreErrorKind {
    Fiber(FiberError),
    Access(AccessError),
    Aggregate(AggregateError),
    Aborted,
    Panic(String),
    Custom(String),
  }

  impl fmt::Display for CoreErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      match self {
        Self::Fiber(e) => e.fmt(f),
        Self::Access(e) => e.fmt(f),
        Self::Aggregate(e) => e.fmt(f),
        Self::Aborted => f.write_str("operation aborted"),
        Self::Panic(m) | Self::Custom(m) => f.write_str(m),
      }
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(transparent)]
  pub struct CoreError(Box<CoreErrorKind>);

  impl CoreError {
    #[inline]
    pub fn new(kind: CoreErrorKind) -> Self {
      Self(Box::new(kind))
    }

    #[inline]
    pub fn kind(&self) -> &CoreErrorKind {
      &self.0
    }

    #[inline]
    pub fn into_kind(self) -> CoreErrorKind {
      *self.0
    }

    pub fn aborted() -> Self {
      Self::new(CoreErrorKind::Aborted)
    }

    pub fn custom(msg: impl Into<String>) -> Self {
      Self::new(CoreErrorKind::Custom(msg.into()))
    }

    pub fn from_panic(payload: Box<dyn std::any::Any + Send>, ctx: &str) -> Self {
      let d = payload.downcast_ref::<&str>().map(|s| (*s).to_owned()).or_else(|| payload.downcast_ref::<String>().cloned()).unwrap_or_else(|| "non-string panic payload".to_owned());
      Self::new(CoreErrorKind::Panic(format!("{ctx} panicked: {d}")))
    }
  }

  impl From<CoreErrorKind> for CoreError {
    fn from(kind: CoreErrorKind) -> Self {
      Self::new(kind)
    }
  }

  impl From<&str> for CoreError {
    fn from(v: &str) -> Self {
      Self::custom(v)
    }
  }

  impl_core_from!(
      FiberError => Fiber,
      AccessError => Access,
      AggregateError => Aggregate,
      String => Custom
  );

  impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      self.0.fmt(f)
    }
  }

  impl std::error::Error for CoreError {}
}

#[cfg(not(target_arch = "wasm32"))]
mod lru {
  use std::borrow::Borrow;
  use std::collections::HashMap;
  use std::hash::Hash;

  struct LruEntry<K, V> {
    key: K,
    val: V,
    prev: Option<usize>,
    next: Option<usize>,
  }

  pub struct LruCache<K, V> {
    cap: usize,
    map: HashMap<K, usize>,
    entries: Vec<Option<LruEntry<K, V>>>,
    free: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
  }

  impl<K: Eq + Hash + Clone, V> LruCache<K, V> {
    pub fn with_capacity(cap: usize) -> Self {
      let c = cap.min(64);
      Self { cap, map: HashMap::with_capacity(c), entries: Vec::with_capacity(c), free: Vec::new(), head: None, tail: None }
    }
    pub fn len(&self) -> usize {
      self.map.len()
    }
    pub fn is_empty(&self) -> bool {
      self.map.is_empty()
    }
    #[doc(hidden)]
    pub fn slab_len(&self) -> usize {
      self.entries.len()
    }
    pub fn get<Q: ?Sized + Eq + Hash>(&mut self, k: &Q) -> Option<&V>
    where
      K: Borrow<Q>,
    {
      let idx = *self.map.get(k)?;
      self.move_to_tail(idx);
      self.entries[idx].as_ref().map(|e| &e.val)
    }
    pub fn get_mut<Q: ?Sized + Eq + Hash>(&mut self, k: &Q) -> Option<&mut V>
    where
      K: Borrow<Q>,
    {
      let idx = *self.map.get(k)?;
      self.move_to_tail(idx);
      self.entries[idx].as_mut().map(|e| &mut e.val)
    }
    pub fn drain_all(&mut self) -> Vec<V> {
      (self.head, self.tail) = (None, None);
      self.map.clear();
      self.free.clear();
      self.entries.drain(..).flatten().map(|e| e.val).collect()
    }
    pub fn clear(&mut self) {
      let _ = self.drain_all();
    }
    fn link_tail(&mut self, idx: usize) {
      let old = self.tail.replace(idx);
      match old {
        Some(t) => {
          if let Some(e) = self.entries[t].as_mut() {
            e.next = Some(idx);
          }
        }
        None => self.head = Some(idx),
      }
      if let Some(e) = self.entries[idx].as_mut() {
        (e.prev, e.next) = (old, None);
      }
    }
    pub fn remove<Q: ?Sized + Eq + Hash>(&mut self, k: &Q) -> Option<V>
    where
      K: Borrow<Q>,
    {
      let idx = self.map.remove(k)?;
      self.unlink(idx);
      self.free.push(idx);
      self.entries[idx].take().map(|e| e.val)
    }
    fn unlink(&mut self, idx: usize) {
      let Some((prev, next)) = self.entries[idx].as_ref().map(|e| (e.prev, e.next)) else {
        return;
      };
      match prev {
        Some(p) => {
          if let Some(e) = self.entries[p].as_mut() {
            e.next = next;
          }
        }
        None => self.head = next,
      }
      match next {
        Some(n) => {
          if let Some(e) = self.entries[n].as_mut() {
            e.prev = prev;
          }
        }
        None => self.tail = prev,
      }
    }
    fn move_to_tail(&mut self, idx: usize) {
      if self.tail == Some(idx) {
        return;
      }
      self.unlink(idx);
      self.link_tail(idx);
    }
    pub fn insert(&mut self, k: K, v: V) -> Option<V> {
      if self.cap == 0 {
        return None;
      }
      if let Some(&idx) = self.map.get(&k) {
        self.move_to_tail(idx);
        return self.entries[idx].as_mut().map(|e| std::mem::replace(&mut e.val, v));
      }
      let mut evicted = None;
      while self.map.len() >= self.cap
        && let Some(idx) = self.head
        && let Some(entry) = self.entries[idx].take()
      {
        self.head = entry.next;
        match entry.next {
          Some(n) => {
            if let Some(e) = self.entries[n].as_mut() {
              e.prev = None;
            }
          }
          None => self.tail = None,
        }
        self.map.remove(&entry.key);
        self.free.push(idx);
        evicted = Some(entry.val);
      }
      let entry = LruEntry { key: k.clone(), val: v, prev: None, next: None };
      let idx = if let Some(slot) = self.free.pop() {
        self.entries[slot] = Some(entry);
        slot
      } else {
        self.entries.push(Some(entry));
        self.entries.len() - 1
      };
      self.link_tail(idx);
      self.map.insert(k, idx);
      evicted
    }
  }
}

pub use codec::{HexDecodeError, PostcardCodec, decode_hex_array, decode_hex_bytes, decode_postcard, encode_hex_lower, encode_postcard, hex_nibble};
pub use component::{Component, ComponentRegistry, ErrorEvent, FiberErrorReport, Inject, ReplaceEvent};
pub use context::{Context, DEFAULT_APPLY_TIMEOUT, DEFAULT_DISPOSE_TIMEOUT, RealmId};
pub use diagnostics::{DependencyGraphEdge, DependencyGraphNode, DependencyGraphSnapshot};
pub use effect::{AbortController, AbortSignal, AbortSubscription, AbortedFuture, AbortedReasonFuture, Disposable, DisposerFn, EffectOutput};
pub use error::{AccessError, AccessErrorInner, AccessErrorKind, AggregateError, CoreError, CoreErrorKind, FiberError, FiberErrorCode};
pub use events::{AsyncCascadeMode, AsyncMode, CascadeMode, EventEmitter, EventKey, EventMode, EventOptions, Scope, SyncMode};
pub use fiber::{Fiber, FiberOptions, FiberSnapshot, FiberState, FiberUpdateEvent, RuntimeObservation, UpdateNext};
#[cfg(not(target_arch = "wasm32"))]
pub use lru::LruCache;
pub use plugin::{Plugin, PluginError, PluginFiber};
pub use service::{CallableService, Located, Scoped, Service, ServiceChangePayload, ServiceEvent, ServiceImpl, ServiceRegistry, locate};
