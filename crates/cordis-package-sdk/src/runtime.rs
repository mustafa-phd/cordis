//! Guest byte-bus runtime, local callback dispatch, and declarative RPC router.

use crate::codec::{DEFAULT_MAX_WIRE_PAYLOAD_BYTES, GuestError};
use crate::services::{SERVICE_SERVER, SERVICE_SSR};
use crate::{HostLogLevel, String, Vec, decode, decode_str, encode_str, format, host, vec};
use alloc::boxed::Box;
use alloc::rc::Rc;
use core::cell::{Cell, RefCell};
use core::fmt;
use core::hash::{BuildHasherDefault, Hasher};
use serde::{Serialize, de::DeserializeOwned, ser};

type EventHandler = dyn FnMut(&[u8]) -> Result<(), String> + Send;
type RpcHandler = dyn FnMut(&str, &[u8]) -> Result<Vec<u8>, String> + Send;
type CallbackHandler = dyn FnMut(&[u8]) -> Result<Vec<u8>, String> + Send;
type DisposeCallback = Box<dyn FnOnce() + Send>;

// --- FxHash + SwissTable-backed single-probe StrMap and PairMap ---

const FX_K: u64 = 0x517c_c1b7_2722_0a95;

#[inline]
fn fx_mix(h: u64, word: u64) -> u64 {
  (h.rotate_left(5) ^ word).wrapping_mul(FX_K)
}

#[inline]
fn fx_bytes(mut h: u64, mut bytes: &[u8]) -> u64 {
  while let Some((c, rest)) = bytes.split_first_chunk::<8>() {
    h = fx_mix(h, u64::from_ne_bytes(*c));
    bytes = rest;
  }
  if let Some((c, rest)) = bytes.split_first_chunk::<4>() {
    h = fx_mix(h, u64::from(u32::from_ne_bytes(*c)));
    bytes = rest;
  }
  if let Some((c, rest)) = bytes.split_first_chunk::<2>() {
    h = fx_mix(h, u64::from(u16::from_ne_bytes(*c)));
    bytes = rest;
  }
  if let Some(&b) = bytes.first() {
    h = fx_mix(h, u64::from(b));
  }
  h
}

#[inline]
fn fx_hash_pair(a: &str, b: &str) -> u64 {
  let h = fx_bytes(fx_mix(fx_bytes(0, a.as_bytes()), a.len() as u64), b.as_bytes());
  let h = fx_mix(h, b.len() as u64);
  h ^ (h >> 32)
}

#[derive(Default)]
struct FxHasher(u64);

impl Hasher for FxHasher {
  #[inline]
  fn write(&mut self, bytes: &[u8]) {
    self.0 = fx_bytes(self.0, bytes);
  }
  #[inline]
  fn write_u8(&mut self, i: u8) {
    self.0 = fx_mix(self.0, u64::from(i));
  }
  #[inline]
  fn finish(&self) -> u64 {
    self.0
  }
}

#[derive(Default)]
struct IdentityHasher(u64);

impl Hasher for IdentityHasher {
  #[inline]
  fn write(&mut self, bytes: &[u8]) {
    self.0 = fx_bytes(self.0, bytes);
  }
  #[inline]
  fn write_u64(&mut self, i: u64) {
    self.0 = i;
  }
  #[inline]
  fn finish(&self) -> u64 {
    self.0
  }
}

type StrMap<V> = std::collections::HashMap<Box<str>, V, BuildHasherDefault<FxHasher>>;
type HashBucketMap<V> = std::collections::HashMap<u64, PairBucket<V>, BuildHasherDefault<IdentityHasher>>;

struct PairEntry<V> {
  key: Box<str>,
  a_len: usize,
  val: V,
}

impl<V> PairEntry<V> {
  fn new(a: &str, b: &str, val: V) -> Self {
    let mut s = String::with_capacity(a.len() + b.len());
    s.push_str(a);
    s.push_str(b);
    Self { key: s.into_boxed_str(), a_len: a.len(), val }
  }
  #[inline]
  fn matches(&self, a: &str, b: &str) -> bool {
    self.a_len == a.len() && self.key.len() == a.len() + b.len() && self.key.as_bytes().starts_with(a.as_bytes()) && self.key.as_bytes().ends_with(b.as_bytes())
  }
}

enum PairBucket<V> {
  One(PairEntry<V>),
  Many(Vec<PairEntry<V>>),
}

struct PairMap<V> {
  buckets: HashBucketMap<V>,
}

impl<V> Default for PairMap<V> {
  fn default() -> Self {
    Self { buckets: HashBucketMap::default() }
  }
}

impl<V> PairMap<V> {
  #[inline]
  fn get(&self, a: &str, b: &str) -> Option<&V> {
    if self.buckets.is_empty() {
      return None;
    }
    let h = fx_hash_pair(a, b);
    match self.buckets.get(&h)? {
      PairBucket::One(e) if e.matches(a, b) => Some(&e.val),
      PairBucket::One(_) => None,
      PairBucket::Many(list) => list.iter().find(|e| e.matches(a, b)).map(|e| &e.val),
    }
  }

  fn upsert(&mut self, a: &str, b: &str, val: V) {
    let h = fx_hash_pair(a, b);
    match self.buckets.get_mut(&h) {
      None => {
        self.buckets.insert(h, PairBucket::One(PairEntry::new(a, b, val)));
      }
      Some(PairBucket::One(e)) if e.matches(a, b) => {
        e.val = val;
      }
      Some(bucket) => {
        let entry = PairEntry::new(a, b, val);
        match bucket {
          PairBucket::Many(list) => {
            if let Some(existing) = list.iter_mut().find(|e| e.matches(a, b)) {
              existing.val = entry.val;
            } else {
              list.push(entry);
            }
          }
          PairBucket::One(_) => {
            if let Some(PairBucket::One(prev)) = self.buckets.remove(&h) {
              self.buckets.insert(h, PairBucket::Many(vec![prev, entry]));
            }
          }
        }
      }
    }
  }

  fn remove(&mut self, a: &str, b: &str) -> bool {
    if self.buckets.is_empty() {
      return false;
    }
    let h = fx_hash_pair(a, b);
    let remove_bucket = match self.buckets.get_mut(&h) {
      None => return false,
      Some(PairBucket::One(e)) => {
        if e.matches(a, b) {
          true
        } else {
          return false;
        }
      }
      Some(PairBucket::Many(list)) => {
        let Some(pos) = list.iter().position(|e| e.matches(a, b)) else {
          return false;
        };
        list.swap_remove(pos);
        list.is_empty()
      }
    };
    if remove_bucket {
      self.buckets.remove(&h);
    }
    true
  }
}

fn str_map_upsert<V>(map: &mut StrMap<V>, key: &str, val: V) {
  if let Some(slot) = map.get_mut(key) {
    *slot = val;
  } else {
    map.insert(Box::from(key), val);
  }
}

// --- Single-pass stack-to-scratch postcard encoder ---

const STACK_ENCODE_CAP: usize = 128;
const MAX_SCRATCH_CAP: usize = 64 * 1024;
const MAX_SCRATCH_SPILL: usize = 5;

trait WireSink {
  fn push(&mut self, b: u8) -> Result<(), EncodeErr>;
  fn extend(&mut self, bytes: &[u8]) -> Result<(), EncodeErr>;

  #[inline]
  fn write_varint_u64(&mut self, mut v: u64) -> Result<(), EncodeErr> {
    if v < 0x80 {
      return self.push(v as u8);
    }
    let mut tmp = [0u8; 10];
    let mut i = 0usize;
    while v >= 0x80 {
      tmp[i] = (v as u8) | 0x80;
      v >>= 7;
      i += 1;
    }
    tmp[i] = v as u8;
    self.extend(&tmp[..=i])
  }

  #[inline]
  fn write_varint_u128(&mut self, mut v: u128) -> Result<(), EncodeErr> {
    if v < 0x80 {
      return self.push(v as u8);
    }
    let mut tmp = [0u8; 19];
    let mut i = 0usize;
    while v >= 0x80 {
      tmp[i] = (v as u8) | 0x80;
      v >>= 7;
      i += 1;
    }
    tmp[i] = v as u8;
    self.extend(&tmp[..=i])
  }
}

struct VecSink(Vec<u8>);

impl WireSink for VecSink {
  #[inline]
  fn push(&mut self, b: u8) -> Result<(), EncodeErr> {
    let next = self.0.len().saturating_add(1);
    if next > DEFAULT_MAX_WIRE_PAYLOAD_BYTES {
      return Err(EncodeErr::PayloadTooLarge(next));
    }
    self.0.push(b);
    Ok(())
  }
  #[inline]
  fn extend(&mut self, bytes: &[u8]) -> Result<(), EncodeErr> {
    let next = self.0.len().saturating_add(bytes.len());
    if next > DEFAULT_MAX_WIRE_PAYLOAD_BYTES {
      return Err(EncodeErr::PayloadTooLarge(next));
    }
    self.0.extend_from_slice(bytes);
    Ok(())
  }
}

enum EncodeBuf {
  Stack { buf: [u8; STACK_ENCODE_CAP], len: usize },
  Heap(Vec<u8>),
}

impl Drop for EncodeBuf {
  #[inline]
  fn drop(&mut self) {
    if let Self::Heap(buf) = self {
      let mut v = core::mem::take(buf);
      if v.capacity() <= MAX_SCRATCH_CAP {
        v.clear();
        let prev = SCRATCH_FAST.with(|c| c.replace(v));
        if prev.capacity() > 0 {
          SCRATCH_SPILL.with(|p| {
            let mut pool = p.borrow_mut();
            if pool.len() < MAX_SCRATCH_SPILL {
              pool.push(prev);
            }
          });
        }
      }
    }
  }
}

#[derive(Debug)]
enum EncodeErr {
  PayloadTooLarge(usize),
  Custom(String),
}

impl EncodeErr {
  #[cold]
  fn into_guest_error(self) -> GuestError {
    match self {
      Self::PayloadTooLarge(size) => GuestError::PayloadTooLarge { size, limit: DEFAULT_MAX_WIRE_PAYLOAD_BYTES },
      Self::Custom(msg) => GuestError::ConfigDecode(msg),
    }
  }
}

impl fmt::Display for EncodeErr {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::PayloadTooLarge(size) => write!(f, "wire payload size {size} bytes exceeds limit of {DEFAULT_MAX_WIRE_PAYLOAD_BYTES} bytes"),
      Self::Custom(msg) => f.write_str(msg),
    }
  }
}

impl core::error::Error for EncodeErr {}

impl ser::Error for EncodeErr {
  #[cold]
  fn custom<T: fmt::Display>(msg: T) -> Self {
    Self::Custom(format!("{msg}"))
  }
}

impl EncodeBuf {
  #[inline]
  const fn new() -> Self {
    Self::Stack { buf: [0u8; STACK_ENCODE_CAP], len: 0 }
  }

  #[inline]
  fn as_slice(&self) -> &[u8] {
    match self {
      Self::Stack { buf, len } => &buf[..*len],
      Self::Heap(v) => v.as_slice(),
    }
  }

  #[cold]
  fn spill_and_extend(&mut self, bytes: &[u8]) -> Result<(), EncodeErr> {
    let cur_len = match self {
      Self::Stack { len, .. } => *len,
      Self::Heap(v) => v.len(),
    };
    let next_len = cur_len.saturating_add(bytes.len());
    if next_len > DEFAULT_MAX_WIRE_PAYLOAD_BYTES {
      return Err(EncodeErr::PayloadTooLarge(next_len));
    }
    match self {
      Self::Stack { buf, len } => {
        let mut v = SCRATCH_FAST.with(Cell::take);
        if v.capacity() == 0 {
          v = SCRATCH_SPILL.with(|p| p.borrow_mut().pop()).unwrap_or_default();
        }
        v.clear();
        if v.capacity() < next_len {
          v.reserve(next_len);
        }
        v.extend_from_slice(&buf[..*len]);
        v.extend_from_slice(bytes);
        *self = Self::Heap(v);
      }
      Self::Heap(v) => v.extend_from_slice(bytes),
    }
    Ok(())
  }
}

impl WireSink for EncodeBuf {
  #[inline]
  fn push(&mut self, b: u8) -> Result<(), EncodeErr> {
    if let Self::Stack { buf, len } = self
      && *len < STACK_ENCODE_CAP
    {
      buf[*len] = b;
      *len += 1;
      return Ok(());
    }
    self.spill_and_extend(&[b])
  }

  #[inline]
  fn extend(&mut self, bytes: &[u8]) -> Result<(), EncodeErr> {
    if let Self::Stack { buf, len } = self
      && let Some(end) = len.checked_add(bytes.len())
      && end <= STACK_ENCODE_CAP
    {
      buf[*len..end].copy_from_slice(bytes);
      *len = end;
      return Ok(());
    }
    self.spill_and_extend(bytes)
  }
}

struct PostcardSer<'a, B: WireSink>(&'a mut B);

impl<B: WireSink> ser::Serializer for &mut PostcardSer<'_, B> {
  type Ok = ();
  type Error = EncodeErr;
  type SerializeSeq = Self;
  type SerializeTuple = Self;
  type SerializeTupleStruct = Self;
  type SerializeTupleVariant = Self;
  type SerializeMap = Self;
  type SerializeStruct = Self;
  type SerializeStructVariant = Self;

  #[inline]
  fn serialize_bool(self, v: bool) -> Result<(), EncodeErr> {
    self.0.push(u8::from(v))
  }
  #[inline]
  fn serialize_i8(self, v: i8) -> Result<(), EncodeErr> {
    self.0.push(v as u8)
  }
  #[inline]
  fn serialize_i16(self, v: i16) -> Result<(), EncodeErr> {
    self.0.write_varint_u64(u64::from(((v << 1) ^ (v >> 15)) as u16))
  }
  #[inline]
  fn serialize_i32(self, v: i32) -> Result<(), EncodeErr> {
    self.0.write_varint_u64(u64::from(((v << 1) ^ (v >> 31)) as u32))
  }
  #[inline]
  fn serialize_i64(self, v: i64) -> Result<(), EncodeErr> {
    self.0.write_varint_u64(((v << 1) ^ (v >> 63)) as u64)
  }
  #[inline]
  fn serialize_i128(self, v: i128) -> Result<(), EncodeErr> {
    self.0.write_varint_u128(((v << 1) ^ (v >> 127)) as u128)
  }
  #[inline]
  fn serialize_u8(self, v: u8) -> Result<(), EncodeErr> {
    self.0.push(v)
  }
  #[inline]
  fn serialize_u16(self, v: u16) -> Result<(), EncodeErr> {
    self.0.write_varint_u64(u64::from(v))
  }
  #[inline]
  fn serialize_u32(self, v: u32) -> Result<(), EncodeErr> {
    self.0.write_varint_u64(u64::from(v))
  }
  #[inline]
  fn serialize_u64(self, v: u64) -> Result<(), EncodeErr> {
    self.0.write_varint_u64(v)
  }
  #[inline]
  fn serialize_u128(self, v: u128) -> Result<(), EncodeErr> {
    self.0.write_varint_u128(v)
  }
  #[inline]
  fn serialize_f32(self, v: f32) -> Result<(), EncodeErr> {
    self.0.extend(&v.to_le_bytes())
  }
  #[inline]
  fn serialize_f64(self, v: f64) -> Result<(), EncodeErr> {
    self.0.extend(&v.to_le_bytes())
  }
  #[inline]
  fn serialize_char(self, v: char) -> Result<(), EncodeErr> {
    let mut tmp = [0u8; 4];
    self.serialize_str(v.encode_utf8(&mut tmp))
  }
  #[inline]
  fn serialize_str(self, v: &str) -> Result<(), EncodeErr> {
    self.serialize_bytes(v.as_bytes())
  }
  #[inline]
  fn serialize_bytes(self, v: &[u8]) -> Result<(), EncodeErr> {
    self.0.write_varint_u64(v.len() as u64)?;
    self.0.extend(v)
  }
  #[inline]
  fn serialize_none(self) -> Result<(), EncodeErr> {
    self.0.push(0)
  }
  #[inline]
  fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<(), EncodeErr> {
    self.0.push(1)?;
    value.serialize(self)
  }
  #[inline]
  fn serialize_unit(self) -> Result<(), EncodeErr> {
    Ok(())
  }
  #[inline]
  fn serialize_unit_struct(self, _name: &'static str) -> Result<(), EncodeErr> {
    Ok(())
  }
  #[inline]
  fn serialize_unit_variant(self, _name: &'static str, variant_index: u32, _variant: &'static str) -> Result<(), EncodeErr> {
    self.0.write_varint_u64(u64::from(variant_index))
  }
  #[inline]
  fn serialize_newtype_struct<T: Serialize + ?Sized>(self, _name: &'static str, value: &T) -> Result<(), EncodeErr> {
    value.serialize(self)
  }
  #[inline]
  fn serialize_newtype_variant<T: Serialize + ?Sized>(self, _name: &'static str, variant_index: u32, _variant: &'static str, value: &T) -> Result<(), EncodeErr> {
    self.0.write_varint_u64(u64::from(variant_index))?;
    value.serialize(self)
  }
  #[inline]
  fn serialize_seq(self, len: Option<usize>) -> Result<Self::SerializeSeq, EncodeErr> {
    let Some(len) = len else { return Err(EncodeErr::Custom(String::from("sequence length required"))) };
    self.0.write_varint_u64(len as u64)?;
    Ok(self)
  }
  #[inline]
  fn serialize_tuple(self, _len: usize) -> Result<Self::SerializeTuple, EncodeErr> {
    Ok(self)
  }
  #[inline]
  fn serialize_tuple_struct(self, _name: &'static str, _len: usize) -> Result<Self::SerializeTupleStruct, EncodeErr> {
    Ok(self)
  }
  #[inline]
  fn serialize_tuple_variant(self, _name: &'static str, variant_index: u32, _variant: &'static str, _len: usize) -> Result<Self::SerializeTupleVariant, EncodeErr> {
    self.0.write_varint_u64(u64::from(variant_index))?;
    Ok(self)
  }
  #[inline]
  fn serialize_map(self, len: Option<usize>) -> Result<Self::SerializeMap, EncodeErr> {
    let Some(len) = len else { return Err(EncodeErr::Custom(String::from("map length required"))) };
    self.0.write_varint_u64(len as u64)?;
    Ok(self)
  }
  #[inline]
  fn serialize_struct(self, _name: &'static str, _len: usize) -> Result<Self::SerializeStruct, EncodeErr> {
    Ok(self)
  }
  #[inline]
  fn serialize_struct_variant(self, _name: &'static str, variant_index: u32, _variant: &'static str, _len: usize) -> Result<Self::SerializeStructVariant, EncodeErr> {
    self.0.write_varint_u64(u64::from(variant_index))?;
    Ok(self)
  }
}

macro_rules! impl_postcard_compound {
  ($($trait:ident => $fn:ident($($arg:ident : $ty:ty),*);)*) => {
    $(impl<B: WireSink> ser::$trait for &mut PostcardSer<'_, B> {
      type Ok = ();
      type Error = EncodeErr;
      #[inline]
      fn $fn<T: Serialize + ?Sized>(&mut self, $($arg: $ty,)* value: &T) -> Result<(), EncodeErr> {
        value.serialize(&mut **self)
      }
      #[inline]
      fn end(self) -> Result<(), EncodeErr> {
        Ok(())
      }
    })*
  };
}

impl_postcard_compound! {
  SerializeSeq => serialize_element();
  SerializeTuple => serialize_element();
  SerializeTupleStruct => serialize_field();
  SerializeTupleVariant => serialize_field();
  SerializeStruct => serialize_field(_key: &'static str);
  SerializeStructVariant => serialize_field(_key: &'static str);
}

impl<B: WireSink> ser::SerializeMap for &mut PostcardSer<'_, B> {
  type Ok = ();
  type Error = EncodeErr;
  #[inline]
  fn serialize_key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<(), EncodeErr> {
    key.serialize(&mut **self)
  }
  #[inline]
  fn serialize_value<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), EncodeErr> {
    value.serialize(&mut **self)
  }
  #[inline]
  fn end(self) -> Result<(), EncodeErr> {
    Ok(())
  }
}

// --- Runtime state & public dispatch API ---

#[derive(Default)]
struct CallbackTable {
  server: StrMap<Rc<RefCell<CallbackHandler>>>,
  ssr: StrMap<Rc<RefCell<CallbackHandler>>>,
  other: PairMap<Rc<RefCell<CallbackHandler>>>,
}

impl CallbackTable {
  #[inline]
  fn get(&self, service: &str, method: &str) -> Option<&Rc<RefCell<CallbackHandler>>> {
    if service == SERVICE_SERVER {
      self.server.get(method)
    } else if service == SERVICE_SSR {
      self.ssr.get(method)
    } else {
      self.other.get(service, method)
    }
  }
  fn upsert(&mut self, service: &str, method: &str, cb: Rc<RefCell<CallbackHandler>>) {
    if service == SERVICE_SERVER {
      str_map_upsert(&mut self.server, method, cb);
    } else if service == SERVICE_SSR {
      str_map_upsert(&mut self.ssr, method, cb);
    } else {
      self.other.upsert(service, method, cb);
    }
  }
  fn remove(&mut self, service: &str, method: &str) -> bool {
    if service == SERVICE_SERVER {
      self.server.remove(method).is_some()
    } else if service == SERVICE_SSR {
      self.ssr.remove(method).is_some()
    } else {
      self.other.remove(service, method)
    }
  }
}

#[derive(Default)]
struct RuntimeState {
  event_handlers: StrMap<Vec<Rc<RefCell<EventHandler>>>>,
  callback_handlers: CallbackTable,
  service_handlers: StrMap<Rc<RefCell<RpcHandler>>>,
  disposers: Vec<DisposeCallback>,
}

std::thread_local! {
  static RUNTIME: RefCell<RuntimeState> = RefCell::new(RuntimeState::default());
  static SCRATCH_FAST: Cell<Vec<u8>> = const { Cell::new(Vec::new()) };
  static SCRATCH_SPILL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

#[inline]
fn with_state<R>(f: impl FnOnce(&mut RuntimeState) -> R) -> R {
  RUNTIME.with(|cell| f(&mut cell.borrow_mut()))
}

#[inline]
fn with_state_ref<R>(f: impl FnOnce(&RuntimeState) -> R) -> R {
  RUNTIME.with(|cell| f(&cell.borrow()))
}

/// Encodes `value` into a 128-byte stack buffer (spilling to a reusable scratch pool above 128 bytes) and passes `&[u8]` to `f`.
#[inline]
pub(crate) fn with_encoded<T: Serialize + ?Sized, R>(value: &T, f: impl FnOnce(&[u8]) -> R) -> Result<R, GuestError> {
  let mut buf = EncodeBuf::new();
  value.serialize(&mut PostcardSer(&mut buf)).map_err(EncodeErr::into_guest_error)?;
  Ok(f(buf.as_slice()))
}

/// Encodes `value` directly into a bounded `Vec<u8>` (zero allocation for `()`, compact initial capacity for small values).
#[inline]
pub(crate) fn encode_to_vec<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, GuestError> {
  let hint = core::mem::size_of_val(value);
  let mut sink = VecSink(if hint == 0 { Vec::new() } else { Vec::with_capacity(hint.clamp(16, 256)) });
  value.serialize(&mut PostcardSer(&mut sink)).map_err(EncodeErr::into_guest_error)?;
  Ok(sink.0)
}

/// Logs a message to the host log sink.
pub fn log(level: HostLogLevel, message: &str) {
  host::log(level, message);
}

macro_rules! host_log_fns {
  ($($name:ident => $level:ident;)*) => { $(pub fn $name(message: &str) { log(HostLogLevel::$level, message); })* };
}
host_log_fns! { trace => Trace; debug => Debug; info => Info; warn => Warn; error => Error; }

/// Subscribes to `topic` and invokes `handler` with `postcard`-decoded payloads.
pub fn on<T: DeserializeOwned + 'static, F: FnMut(T) -> Result<(), String> + Send + 'static>(topic: &str, mut handler: F) -> Result<(), GuestError> {
  on_raw(topic, move |payload| handler(decode_str(payload)?))
}

/// Subscribes to `topic` with a raw byte handler.
pub fn on_raw<F: FnMut(&[u8]) -> Result<(), String> + Send + 'static>(topic: &str, handler: F) -> Result<(), GuestError> {
  host::subscribe(topic).map_err(GuestError::Host)?;
  with_state(|state| {
    let cb: Rc<RefCell<EventHandler>> = Rc::new(RefCell::new(handler));
    if let Some(list) = state.event_handlers.get_mut(topic) {
      list.push(cb);
    } else {
      state.event_handlers.insert(Box::from(topic), vec![cb]);
    }
  });
  Ok(())
}

/// Encodes `value` with `postcard` and emits it on `topic`.
pub fn emit<T: Serialize + ?Sized>(topic: &str, value: &T) -> Result<u32, GuestError> {
  with_encoded(value, |bytes| host::emit(topic, bytes).map_err(GuestError::Host))?
}

/// Emits raw bytes on `topic`.
pub fn emit_raw(topic: &str, payload: &[u8]) -> Result<u32, GuestError> {
  host::emit(topic, payload).map_err(GuestError::Host)
}

/// Registers a service RPC handler on the byte-bus via `host::provide`.
pub fn provide<F: FnMut(&str, &[u8]) -> Result<Vec<u8>, String> + Send + 'static>(service: &str, handler: F) -> Result<(), GuestError> {
  host::provide(service).map_err(GuestError::Host)?;
  with_state(|state| {
    let h: Rc<RefCell<RpcHandler>> = Rc::new(RefCell::new(handler));
    str_map_upsert(&mut state.service_handlers, service, h);
  });
  Ok(())
}

#[inline]
fn typed_callback<Req: DeserializeOwned + 'static, Res: Serialize + 'static, F: FnMut(Req) -> Result<Res, String> + Send + 'static>(
  mut handler: F,
) -> impl FnMut(&[u8]) -> Result<Vec<u8>, String> + Send + 'static {
  move |payload| encode_str(&handler(decode_str(payload)?)?)
}

/// Registers a typed local `(service, method)` callback without calling `host::provide`.
pub fn register_callback<Req: DeserializeOwned + 'static, Res: Serialize + 'static, F: FnMut(Req) -> Result<Res, String> + Send + 'static>(service: &str, method: &str, handler: F) {
  register_callback_raw(service, method, typed_callback(handler));
}

/// Registers a raw byte local `(service, method)` callback without calling `host::provide`.
pub fn register_callback_raw<F: FnMut(&[u8]) -> Result<Vec<u8>, String> + Send + 'static>(service: &str, method: &str, handler: F) {
  with_state(|state| {
    let cb: Rc<RefCell<CallbackHandler>> = Rc::new(RefCell::new(handler));
    state.callback_handlers.upsert(service, method, cb);
  });
}

/// Removes a local `(service, method)` callback.
pub fn unregister_callback(service: &str, method: &str) -> bool {
  with_state(|state| state.callback_handlers.remove(service, method))
}

/// Calls a host or guest service over the binary `postcard` byte-bus.
pub fn call<Req: Serialize + ?Sized, Res: DeserializeOwned>(service: &str, method: &str, req: &Req) -> Result<Res, GuestError> {
  decode(&with_encoded(req, |payload| host::call(service, method, payload).map_err(GuestError::Host))??)
}

/// Calls a host or guest service with raw bytes over the byte-bus.
#[inline]
pub fn call_raw(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
  host::call(service, method, payload)
}

/// Runs `f` with a thread-local native host call handler (for host-side SDK testing).
#[cfg(not(target_arch = "wasm32"))]
pub fn with_host_call_handler<F, R>(handler: F, f: impl FnOnce() -> R) -> R
where
  F: FnMut(&str, &str, &[u8]) -> Result<Vec<u8>, String> + 'static,
{
  host::with_call_handler(handler, f)
}

/// Registers a callback to execute during `guest.dispose`.
pub fn on_dispose<F: FnOnce() + Send + 'static>(cb: F) {
  with_state(|state| state.disposers.push(Box::new(cb)));
}

#[cold]
fn no_handler_err(service: &str, method: &str) -> String {
  let mut s = String::with_capacity(46 + service.len() + method.len());
  s.push_str("no handler registered for service \"");
  s.push_str(service);
  s.push_str("\" method \"");
  s.push_str(method);
  s.push('"');
  s
}

#[cold]
fn reentrant_call_err(service: &str, method: &str) -> String {
  format!("reentrant call to service \"{service}\" method \"{method}\"")
}

#[cold]
fn reentrant_event_err(topic: &str) -> String {
  format!("reentrant event dispatch for topic \"{topic}\"")
}

#[cold]
fn unknown_method_err(method: &str) -> String {
  let mut s = String::with_capacity(17 + method.len());
  s.push_str("unknown method \"");
  s.push_str(method);
  s.push('"');
  s
}

/// Dispatches an incoming `guest.on-event` call to registered topic handlers.
pub fn dispatch_event(topic: &str, payload: &[u8]) -> Result<(), String> {
  let Some((first, len)) = with_state_ref(|state| {
    if state.event_handlers.is_empty() {
      return None;
    }
    state.event_handlers.get(topic).and_then(|list| list.first().map(|h| (Rc::clone(h), list.len())))
  }) else {
    return Ok(());
  };
  first.try_borrow_mut().map_err(|_| reentrant_event_err(topic))?(payload)?;
  if len == 1 {
    return Ok(());
  }
  for idx in 1..len {
    let Some(handler) = with_state_ref(|state| state.event_handlers.get(topic).and_then(|list| list.get(idx).cloned())) else {
      break;
    };
    handler.try_borrow_mut().map_err(|_| reentrant_event_err(topic))?(payload)?;
  }
  Ok(())
}

enum DispatchTarget {
  Callback(Rc<RefCell<CallbackHandler>>),
  Service(Rc<RefCell<RpcHandler>>),
}

/// Dispatches an incoming `guest.on-call` request to a local callback or service handler.
#[inline]
pub fn dispatch_call(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
  let target = with_state_ref(|s| {
    if let Some(cb) = s.callback_handlers.get(service, method) {
      return Some(DispatchTarget::Callback(Rc::clone(cb)));
    }
    if !s.service_handlers.is_empty()
      && let Some(handler) = s.service_handlers.get(service)
    {
      return Some(DispatchTarget::Service(Rc::clone(handler)));
    }
    None
  });
  match target {
    Some(DispatchTarget::Callback(cb)) => cb.try_borrow_mut().map_err(|_| reentrant_call_err(service, method))?(payload),
    Some(DispatchTarget::Service(handler)) => handler.try_borrow_mut().map_err(|_| reentrant_call_err(service, method))?(method, payload),
    None => Err(no_handler_err(service, method)),
  }
}

/// Runs all registered disposers in LIFO order and clears runtime state.
pub fn run_disposers() {
  let _ = SCRATCH_FAST.with(Cell::take);
  SCRATCH_SPILL.with(|p| p.borrow_mut().clear());
  let RuntimeState { disposers, .. } = with_state(core::mem::take);
  disposers.into_iter().rev().for_each(|cb| cb());
}

/// O(1) method dispatcher for a guest-provided RPC service.
#[derive(Default)]
pub struct ServiceRouter {
  handlers: StrMap<Box<CallbackHandler>>,
}

impl ServiceRouter {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn method<Req: DeserializeOwned + 'static, Res: Serialize + 'static, F: FnMut(Req) -> Result<Res, String> + Send + 'static>(self, name: impl Into<String>, handler: F) -> Self {
    self.method_raw(name, typed_callback(handler))
  }
  pub fn method_raw<F: FnMut(&[u8]) -> Result<Vec<u8>, String> + Send + 'static>(mut self, name: impl Into<String>, handler: F) -> Self {
    let key: String = name.into();
    self.handlers.insert(key.into_boxed_str(), Box::new(handler));
    self
  }
  #[inline]
  pub fn dispatch(&mut self, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
    self.handlers.get_mut(method).map_or_else(|| Err(unknown_method_err(method)), |h| h(payload))
  }
  pub fn register(mut self, service: &str) -> Result<(), GuestError> {
    provide(service, move |method, payload| self.dispatch(method, payload))
  }
}
