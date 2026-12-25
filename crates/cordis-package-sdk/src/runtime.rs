//! Guest byte-bus runtime, local callback dispatch, and declarative RPC router.

use crate::codec::{DEFAULT_MAX_WIRE_DEPTH, DEFAULT_MAX_WIRE_PAYLOAD_BYTES, GuestError};
use crate::{HostLogLevel, String, Vec, decode_str, encode_str, format, host, vec};
use alloc::boxed::Box;
use alloc::rc::Rc;
use core::cell::{Cell, RefCell};
use core::fmt;
use serde::de::{self, DeserializeOwned, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor};
use serde::{Serialize, ser};

type EventHandler = dyn FnMut(&[u8]) -> Result<(), String> + Send;
type RpcHandler = dyn FnMut(&str, &[u8]) -> Result<Vec<u8>, String> + Send;
type CallbackHandler = dyn FnMut(&[u8]) -> Result<Vec<u8>, String> + Send;
type DisposeCallback = Box<dyn FnOnce() + Send>;

// --- FxHash + flat open-addressing O(1) dispatch tables ---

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
fn fx_hash_str(s: &str) -> u64 {
  let h = fx_mix(fx_bytes(0, s.as_bytes()), s.len() as u64);
  h ^ (h >> 32)
}

#[inline]
fn fx_hash_pair(a: &str, b: &str) -> u64 {
  let h = fx_bytes(fx_mix(fx_bytes(0, a.as_bytes()), a.len() as u64), b.as_bytes());
  let h = fx_mix(h, b.len() as u64);
  h ^ (h >> 32)
}

struct StrSlot<V> {
  hash: u64,
  key: Box<str>,
  val: V,
}

struct FlatStrTable<V> {
  slots: Vec<Option<StrSlot<V>>>,
  len: usize,
}

impl<V> Default for FlatStrTable<V> {
  fn default() -> Self {
    Self { slots: Vec::new(), len: 0 }
  }
}

impl<V> FlatStrTable<V> {
  #[inline]
  fn is_empty(&self) -> bool {
    self.len == 0
  }

  fn grow(&mut self) {
    let new_cap = (self.slots.len() * 2).max(16);
    let mask = new_cap - 1;
    let mut next: Vec<Option<StrSlot<V>>> = Vec::with_capacity(new_cap);
    next.resize_with(new_cap, || None);
    for slot in self.slots.drain(..).flatten() {
      let mut idx = (slot.hash as usize) & mask;
      while next[idx].is_some() {
        idx = (idx + 1) & mask;
      }
      next[idx] = Some(slot);
    }
    self.slots = next;
  }

  #[inline]
  fn get(&self, key: &str) -> Option<&V> {
    if self.len == 0 {
      return None;
    }
    let hash = fx_hash_str(key);
    let mask = self.slots.len() - 1;
    let mut idx = (hash as usize) & mask;
    while let Some(slot) = &self.slots[idx] {
      if slot.hash == hash && &*slot.key == key {
        return Some(&slot.val);
      }
      idx = (idx + 1) & mask;
    }
    None
  }

  #[inline]
  fn get_mut(&mut self, key: &str) -> Option<&mut V> {
    if self.len == 0 {
      return None;
    }
    let hash = fx_hash_str(key);
    let mask = self.slots.len() - 1;
    let mut idx = (hash as usize) & mask;
    while let Some(slot) = &self.slots[idx] {
      if slot.hash == hash && &*slot.key == key {
        return self.slots[idx].as_mut().map(|s| &mut s.val);
      }
      idx = (idx + 1) & mask;
    }
    None
  }

  fn upsert(&mut self, key: &str, val: V) {
    if (self.len + 1) * 2 > self.slots.len() {
      self.grow();
    }
    let hash = fx_hash_str(key);
    let mask = self.slots.len() - 1;
    let mut idx = (hash as usize) & mask;
    while let Some(slot) = &mut self.slots[idx] {
      if slot.hash == hash && &*slot.key == key {
        slot.val = val;
        return;
      }
      idx = (idx + 1) & mask;
    }
    self.slots[idx] = Some(StrSlot { hash, key: Box::from(key), val });
    self.len += 1;
  }
}

struct PairSlot<V> {
  hash: u64,
  key: Box<str>,
  a_len: usize,
  val: V,
}

impl<V> PairSlot<V> {
  fn new(hash: u64, a: &str, b: &str, val: V) -> Self {
    let mut s = String::with_capacity(a.len() + b.len());
    s.push_str(a);
    s.push_str(b);
    Self { hash, key: s.into_boxed_str(), a_len: a.len(), val }
  }
  #[inline]
  fn matches(&self, a: &str, b: &str) -> bool {
    let kb = self.key.as_bytes();
    self.a_len == a.len() && kb.len() == a.len() + b.len() && kb.starts_with(a.as_bytes()) && kb.ends_with(b.as_bytes())
  }
}

struct FlatPairTable<V> {
  slots: Vec<Option<PairSlot<V>>>,
  len: usize,
}

impl<V> Default for FlatPairTable<V> {
  fn default() -> Self {
    Self { slots: Vec::new(), len: 0 }
  }
}

impl<V> FlatPairTable<V> {
  fn grow(&mut self) {
    let new_cap = (self.slots.len() * 2).max(16);
    let mask = new_cap - 1;
    let mut next: Vec<Option<PairSlot<V>>> = Vec::with_capacity(new_cap);
    next.resize_with(new_cap, || None);
    for slot in self.slots.drain(..).flatten() {
      let mut idx = (slot.hash as usize) & mask;
      while next[idx].is_some() {
        idx = (idx + 1) & mask;
      }
      next[idx] = Some(slot);
    }
    self.slots = next;
  }

  #[inline]
  fn get(&self, a: &str, b: &str) -> Option<&V> {
    if self.len == 0 {
      return None;
    }
    let hash = fx_hash_pair(a, b);
    let mask = self.slots.len() - 1;
    let mut idx = (hash as usize) & mask;
    while let Some(slot) = &self.slots[idx] {
      if slot.hash == hash && slot.matches(a, b) {
        return Some(&slot.val);
      }
      idx = (idx + 1) & mask;
    }
    None
  }

  fn upsert(&mut self, a: &str, b: &str, val: V) {
    if (self.len + 1) * 2 > self.slots.len() {
      self.grow();
    }
    let hash = fx_hash_pair(a, b);
    let mask = self.slots.len() - 1;
    let mut idx = (hash as usize) & mask;
    while let Some(slot) = &mut self.slots[idx] {
      if slot.hash == hash && slot.matches(a, b) {
        slot.val = val;
        return;
      }
      idx = (idx + 1) & mask;
    }
    self.slots[idx] = Some(PairSlot::new(hash, a, b, val));
    self.len += 1;
  }

  fn remove(&mut self, a: &str, b: &str) -> bool {
    if self.len == 0 {
      return false;
    }
    let hash = fx_hash_pair(a, b);
    let mask = self.slots.len() - 1;
    let mut idx = (hash as usize) & mask;
    while let Some(slot) = &self.slots[idx] {
      if slot.hash == hash && slot.matches(a, b) {
        // Backward-shift deletion to preserve open-addressing probe chains without tombstones.
        self.slots[idx] = None;
        self.len -= 1;
        let mut hole = idx;
        let mut cur = (idx + 1) & mask;
        while let Some(cand) = &self.slots[cur] {
          let ideal = (cand.hash as usize) & mask;
          let dist_cur = cur.wrapping_sub(ideal) & mask;
          let dist_hole = hole.wrapping_sub(ideal) & mask;
          if dist_hole < dist_cur {
            self.slots[hole] = self.slots[cur].take();
            hole = cur;
          }
          cur = (cur + 1) & mask;
        }
        return true;
      }
      idx = (idx + 1) & mask;
    }
    false
  }
}

// --- Single-pass stack-to-scratch & direct-Vec postcard encoder ---

const STACK_ENCODE_CAP: usize = 128;
const MAX_SCRATCH_CAP: usize = 64 * 1024;
const MAX_SCRATCH_SPILL: usize = 5;

#[derive(Debug)]
enum EncodeErr {
  PayloadTooLarge(usize),
  Custom(String),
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
  fn custom<T: fmt::Display>(msg: T) -> Self {
    Self::Custom(format!("{msg}"))
  }
}

impl From<EncodeErr> for GuestError {
  #[cold]
  fn from(err: EncodeErr) -> Self {
    match err {
      EncodeErr::PayloadTooLarge(size) => Self::PayloadTooLarge { size, limit: DEFAULT_MAX_WIRE_PAYLOAD_BYTES },
      EncodeErr::Custom(msg) => Self::ConfigDecode(msg),
    }
  }
}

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
  fn spill_to_heap(&mut self, extra: usize) -> Result<&mut Vec<u8>, EncodeErr> {
    let (cur_len, stack_copy) = match self {
      Self::Stack { buf, len } => (*len, Some((*buf, *len))),
      Self::Heap(v) => return Ok(v),
    };
    let needed = cur_len.saturating_add(extra);
    if needed > DEFAULT_MAX_WIRE_PAYLOAD_BYTES {
      return Err(EncodeErr::PayloadTooLarge(needed));
    }
    let mut v = take_scratch(needed);
    if let Some((buf, len)) = stack_copy {
      v.extend_from_slice(&buf[..len]);
    }
    *self = Self::Heap(v);
    match self {
      Self::Heap(v) => Ok(v),
      Self::Stack { .. } => Err(EncodeErr::PayloadTooLarge(needed)),
    }
  }
}

impl WireSink for EncodeBuf {
  #[inline]
  fn push(&mut self, b: u8) -> Result<(), EncodeErr> {
    match self {
      Self::Stack { buf, len } if *len < STACK_ENCODE_CAP => {
        buf[*len] = b;
        *len += 1;
        Ok(())
      }
      Self::Stack { .. } => {
        let v = self.spill_to_heap(1)?;
        v.push(b);
        Ok(())
      }
      Self::Heap(v) => {
        let next = v.len().saturating_add(1);
        if next > DEFAULT_MAX_WIRE_PAYLOAD_BYTES {
          return Err(EncodeErr::PayloadTooLarge(next));
        }
        v.push(b);
        Ok(())
      }
    }
  }

  #[inline]
  fn extend(&mut self, bytes: &[u8]) -> Result<(), EncodeErr> {
    match self {
      Self::Stack { buf, len } if bytes.len() <= STACK_ENCODE_CAP - *len => {
        let end = *len + bytes.len();
        buf[*len..end].copy_from_slice(bytes);
        *len = end;
        Ok(())
      }
      Self::Stack { .. } => {
        let v = self.spill_to_heap(bytes.len())?;
        v.extend_from_slice(bytes);
        Ok(())
      }
      Self::Heap(v) => {
        let next = v.len().saturating_add(bytes.len());
        if next > DEFAULT_MAX_WIRE_PAYLOAD_BYTES {
          return Err(EncodeErr::PayloadTooLarge(next));
        }
        v.extend_from_slice(bytes);
        Ok(())
      }
    }
  }
}

impl Drop for EncodeBuf {
  #[inline]
  fn drop(&mut self) {
    if let Self::Heap(buf) = self {
      let mut v = core::mem::take(buf);
      if v.capacity() > 0 && v.capacity() <= MAX_SCRATCH_CAP {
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

fn take_scratch(min_cap: usize) -> Vec<u8> {
  let mut v = SCRATCH_FAST.with(Cell::take);
  if v.capacity() == 0 {
    v = SCRATCH_SPILL.with(|p| p.borrow_mut().pop()).unwrap_or_default();
  }
  v.clear();
  if v.capacity() < min_cap {
    v.reserve(min_cap - v.len());
  }
  v
}

struct PostcardSer<'a, S: WireSink>(&'a mut S);

impl<S: WireSink> ser::Serializer for &mut PostcardSer<'_, S> {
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
  fn is_human_readable(&self) -> bool {
    false
  }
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
    let mut buf = [0u8; 4];
    self.serialize_str(v.encode_utf8(&mut buf))
  }
  #[inline]
  fn serialize_str(self, v: &str) -> Result<(), EncodeErr> {
    self.0.write_varint_u64(v.len() as u64)?;
    self.0.extend(v.as_bytes())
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
    let len = len.ok_or_else(|| EncodeErr::Custom(String::from("postcard requires known sequence length")))?;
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
    let len = len.ok_or_else(|| EncodeErr::Custom(String::from("postcard requires known map length")))?;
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

impl<S: WireSink> ser::SerializeSeq for &mut PostcardSer<'_, S> {
  type Ok = ();
  type Error = EncodeErr;
  #[inline]
  fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), EncodeErr> {
    value.serialize(&mut **self)
  }
  #[inline]
  fn end(self) -> Result<(), EncodeErr> {
    Ok(())
  }
}

impl<S: WireSink> ser::SerializeTuple for &mut PostcardSer<'_, S> {
  type Ok = ();
  type Error = EncodeErr;
  #[inline]
  fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), EncodeErr> {
    value.serialize(&mut **self)
  }
  #[inline]
  fn end(self) -> Result<(), EncodeErr> {
    Ok(())
  }
}

impl<S: WireSink> ser::SerializeTupleStruct for &mut PostcardSer<'_, S> {
  type Ok = ();
  type Error = EncodeErr;
  #[inline]
  fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), EncodeErr> {
    value.serialize(&mut **self)
  }
  #[inline]
  fn end(self) -> Result<(), EncodeErr> {
    Ok(())
  }
}

impl<S: WireSink> ser::SerializeTupleVariant for &mut PostcardSer<'_, S> {
  type Ok = ();
  type Error = EncodeErr;
  #[inline]
  fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), EncodeErr> {
    value.serialize(&mut **self)
  }
  #[inline]
  fn end(self) -> Result<(), EncodeErr> {
    Ok(())
  }
}

impl<S: WireSink> ser::SerializeMap for &mut PostcardSer<'_, S> {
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

impl<S: WireSink> ser::SerializeStruct for &mut PostcardSer<'_, S> {
  type Ok = ();
  type Error = EncodeErr;
  #[inline]
  fn serialize_field<T: Serialize + ?Sized>(&mut self, _key: &'static str, value: &T) -> Result<(), EncodeErr> {
    value.serialize(&mut **self)
  }
  #[inline]
  fn end(self) -> Result<(), EncodeErr> {
    Ok(())
  }
}

impl<S: WireSink> ser::SerializeStructVariant for &mut PostcardSer<'_, S> {
  type Ok = ();
  type Error = EncodeErr;
  #[inline]
  fn serialize_field<T: Serialize + ?Sized>(&mut self, _key: &'static str, value: &T) -> Result<(), EncodeErr> {
    value.serialize(&mut **self)
  }
  #[inline]
  fn end(self) -> Result<(), EncodeErr> {
    Ok(())
  }
}

// --- Direct inline bounded-depth postcard deserializer ---

#[derive(Debug)]
pub(crate) enum DeErr {
  PayloadTooLarge(usize),
  DepthExceeded,
  TrailingBytes(usize),
  UnexpectedEnd,
  BadVarint,
  BadBool,
  BadOption,
  BadUtf8,
  BadChar,
  Unsupported(&'static str),
  Custom(String),
}

impl fmt::Display for DeErr {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::PayloadTooLarge(size) => write!(f, "wire payload size {size} bytes exceeds limit of {DEFAULT_MAX_WIRE_PAYLOAD_BYTES} bytes"),
      Self::DepthExceeded => write!(f, "wire payload nesting depth exceeds limit of {DEFAULT_MAX_WIRE_DEPTH}"),
      Self::TrailingBytes(rem) => write!(f, "postcard trailing bytes rejected ({rem} unread)"),
      Self::UnexpectedEnd => f.write_str("postcard deserialize unexpected end of input"),
      Self::BadVarint => f.write_str("postcard deserialize invalid varint"),
      Self::BadBool => f.write_str("postcard deserialize invalid bool"),
      Self::BadOption => f.write_str("postcard deserialize invalid option"),
      Self::BadUtf8 => f.write_str("postcard deserialize invalid UTF-8"),
      Self::BadChar => f.write_str("postcard deserialize invalid char"),
      Self::Unsupported(msg) => write!(f, "postcard deserialize unsupported: {msg}"),
      Self::Custom(msg) => write!(f, "postcard deserialize error: {msg}"),
    }
  }
}

impl core::error::Error for DeErr {}

impl de::Error for DeErr {
  fn custom<T: fmt::Display>(msg: T) -> Self {
    Self::Custom(format!("{msg}"))
  }
}

impl DeErr {
  #[cold]
  pub(crate) fn into_guest_error(self) -> GuestError {
    match self {
      Self::PayloadTooLarge(size) => GuestError::PayloadTooLarge { size, limit: DEFAULT_MAX_WIRE_PAYLOAD_BYTES },
      Self::DepthExceeded => GuestError::DepthExceeded { max: DEFAULT_MAX_WIRE_DEPTH },
      Self::TrailingBytes(remaining) => GuestError::TrailingBytes { remaining },
      other => GuestError::ConfigDecode(format!("{other}")),
    }
  }
}

struct PostcardDe<'de> {
  bytes: &'de [u8],
  depth: usize,
}

impl<'de> PostcardDe<'de> {
  #[inline]
  fn new(bytes: &'de [u8], depth: usize) -> Self {
    Self { bytes, depth }
  }

  #[inline]
  fn enter(&mut self) -> Result<(), DeErr> {
    if self.depth == 0 {
      return Err(DeErr::DepthExceeded);
    }
    self.depth -= 1;
    Ok(())
  }

  #[inline]
  fn read_byte(&mut self) -> Result<u8, DeErr> {
    let (&b, rest) = self.bytes.split_first().ok_or(DeErr::UnexpectedEnd)?;
    self.bytes = rest;
    Ok(b)
  }

  #[inline]
  fn read_bytes(&mut self, len: usize) -> Result<&'de [u8], DeErr> {
    let (head, rest) = self.bytes.split_at_checked(len).ok_or(DeErr::UnexpectedEnd)?;
    self.bytes = rest;
    Ok(head)
  }

  #[inline]
  fn read_varint_u64(&mut self) -> Result<u64, DeErr> {
    let b0 = self.read_byte()?;
    if b0 < 0x80 {
      return Ok(u64::from(b0));
    }
    self.read_varint_u64_slow(b0)
  }

  #[cold]
  fn read_varint_u64_slow(&mut self, b0: u8) -> Result<u64, DeErr> {
    let mut out = u64::from(b0 & 0x7F);
    let mut shift = 7u32;
    loop {
      let b = self.read_byte()?;
      if shift == 63 && b > 1 {
        return Err(DeErr::BadVarint);
      }
      out |= u64::from(b & 0x7F) << shift;
      if b < 0x80 {
        return Ok(out);
      }
      shift += 7;
    }
  }

  #[inline]
  fn read_varint_usize(&mut self) -> Result<usize, DeErr> {
    usize::try_from(self.read_varint_u64()?).map_err(|_| DeErr::BadVarint)
  }

  #[inline]
  fn read_varint_u128(&mut self) -> Result<u128, DeErr> {
    let b0 = self.read_byte()?;
    if b0 < 0x80 {
      return Ok(u128::from(b0));
    }
    let mut out = u128::from(b0 & 0x7F);
    let mut shift = 7u32;
    loop {
      let b = self.read_byte()?;
      if shift == 126 && b > 3 {
        return Err(DeErr::BadVarint);
      }
      out |= u128::from(b & 0x7F) << shift;
      if b < 0x80 {
        return Ok(out);
      }
      shift += 7;
    }
  }

  #[inline]
  fn read_str(&mut self) -> Result<&'de str, DeErr> {
    let len = self.read_varint_usize()?;
    let slice = self.read_bytes(len)?;
    core::str::from_utf8(slice).map_err(|_| DeErr::BadUtf8)
  }
}

struct SeqDe<'a, 'de> {
  de: &'a mut PostcardDe<'de>,
  remaining: usize,
}

impl<'de> SeqAccess<'de> for SeqDe<'_, 'de> {
  type Error = DeErr;
  #[inline]
  fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, DeErr> {
    if self.remaining == 0 {
      return Ok(None);
    }
    self.remaining -= 1;
    seed.deserialize(&mut *self.de).map(Some)
  }
  #[inline]
  fn size_hint(&self) -> Option<usize> {
    Some(self.remaining)
  }
}

impl<'de> MapAccess<'de> for SeqDe<'_, 'de> {
  type Error = DeErr;
  #[inline]
  fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, DeErr> {
    if self.remaining == 0 {
      return Ok(None);
    }
    self.remaining -= 1;
    seed.deserialize(&mut *self.de).map(Some)
  }
  #[inline]
  fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, DeErr> {
    seed.deserialize(&mut *self.de)
  }
  #[inline]
  fn size_hint(&self) -> Option<usize> {
    Some(self.remaining)
  }
}

impl<'de> EnumAccess<'de> for &mut PostcardDe<'de> {
  type Error = DeErr;
  type Variant = Self;
  #[inline]
  fn variant_seed<V: DeserializeSeed<'de>>(self, seed: V) -> Result<(V::Value, Self::Variant), DeErr> {
    let idx = u32::try_from(self.read_varint_u64()?).map_err(|_| DeErr::BadVarint)?;
    let val = seed.deserialize(de::value::U32Deserializer::new(idx))?;
    Ok((val, self))
  }
}

impl<'de> VariantAccess<'de> for &mut PostcardDe<'de> {
  type Error = DeErr;
  #[inline]
  fn unit_variant(self) -> Result<(), DeErr> {
    Ok(())
  }
  #[inline]
  fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, seed: T) -> Result<T::Value, DeErr> {
    seed.deserialize(self)
  }
  #[inline]
  fn tuple_variant<V: Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value, DeErr> {
    self.deserialize_tuple(len, visitor)
  }
  #[inline]
  fn struct_variant<V: Visitor<'de>>(self, fields: &'static [&'static str], visitor: V) -> Result<V::Value, DeErr> {
    self.deserialize_tuple(fields.len(), visitor)
  }
}

impl<'de> Deserializer<'de> for &mut PostcardDe<'de> {
  type Error = DeErr;
  #[inline]
  fn is_human_readable(&self) -> bool {
    false
  }
  fn deserialize_any<V: Visitor<'de>>(self, _v: V) -> Result<V::Value, DeErr> {
    Err(DeErr::Unsupported("deserialize_any"))
  }
  #[inline]
  fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeErr> {
    match self.read_byte()? {
      0 => visitor.visit_bool(false),
      1 => visitor.visit_bool(true),
      _ => Err(DeErr::BadBool),
    }
  }
  #[inline]
  fn deserialize_i8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeErr> {
    visitor.visit_i8(self.read_byte()? as i8)
  }
  #[inline]
  fn deserialize_i16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeErr> {
    let v = u16::try_from(self.read_varint_u64()?).map_err(|_| DeErr::BadVarint)?;
    visitor.visit_i16(((v >> 1) as i16) ^ -((v & 1) as i16))
  }
  #[inline]
  fn deserialize_i32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeErr> {
    let v = u32::try_from(self.read_varint_u64()?).map_err(|_| DeErr::BadVarint)?;
    visitor.visit_i32(((v >> 1) as i32) ^ -((v & 1) as i32))
  }
  #[inline]
  fn deserialize_i64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeErr> {
    let v = self.read_varint_u64()?;
    visitor.visit_i64(((v >> 1) as i64) ^ -((v & 1) as i64))
  }
  #[inline]
  fn deserialize_i128<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeErr> {
    let v = self.read_varint_u128()?;
    visitor.visit_i128(((v >> 1) as i128) ^ -((v & 1) as i128))
  }
  #[inline]
  fn deserialize_u8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeErr> {
    visitor.visit_u8(self.read_byte()?)
  }
  #[inline]
  fn deserialize_u16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeErr> {
    visitor.visit_u16(u16::try_from(self.read_varint_u64()?).map_err(|_| DeErr::BadVarint)?)
  }
  #[inline]
  fn deserialize_u32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeErr> {
    visitor.visit_u32(u32::try_from(self.read_varint_u64()?).map_err(|_| DeErr::BadVarint)?)
  }
  #[inline]
  fn deserialize_u64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeErr> {
    visitor.visit_u64(self.read_varint_u64()?)
  }
  #[inline]
  fn deserialize_u128<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeErr> {
    visitor.visit_u128(self.read_varint_u128()?)
  }
  #[inline]
  fn deserialize_f32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeErr> {
    let bytes = self.read_bytes(4)?;
    let arr: [u8; 4] = bytes.try_into().map_err(|_| DeErr::UnexpectedEnd)?;
    visitor.visit_f32(f32::from_le_bytes(arr))
  }
  #[inline]
  fn deserialize_f64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeErr> {
    let bytes = self.read_bytes(8)?;
    let arr: [u8; 8] = bytes.try_into().map_err(|_| DeErr::UnexpectedEnd)?;
    visitor.visit_f64(f64::from_le_bytes(arr))
  }
  #[inline]
  fn deserialize_char<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeErr> {
    let s = self.read_str()?;
    let mut chars = s.chars();
    let ch = chars.next().ok_or(DeErr::BadChar)?;
    if chars.next().is_some() {
      return Err(DeErr::BadChar);
    }
    visitor.visit_char(ch)
  }
  #[inline]
  fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeErr> {
    visitor.visit_borrowed_str(self.read_str()?)
  }
  #[inline]
  fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeErr> {
    visitor.visit_borrowed_str(self.read_str()?)
  }
  #[inline]
  fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeErr> {
    let len = self.read_varint_usize()?;
    visitor.visit_borrowed_bytes(self.read_bytes(len)?)
  }
  #[inline]
  fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeErr> {
    let len = self.read_varint_usize()?;
    visitor.visit_borrowed_bytes(self.read_bytes(len)?)
  }
  #[inline]
  fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeErr> {
    self.enter()?;
    let out = match self.read_byte()? {
      0 => visitor.visit_none(),
      1 => visitor.visit_some(&mut *self),
      _ => Err(DeErr::BadOption),
    };
    self.depth += 1;
    out
  }
  #[inline]
  fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeErr> {
    visitor.visit_unit()
  }
  #[inline]
  fn deserialize_unit_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, DeErr> {
    visitor.visit_unit()
  }
  #[inline]
  fn deserialize_newtype_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, DeErr> {
    self.enter()?;
    let out = visitor.visit_newtype_struct(&mut *self);
    self.depth += 1;
    out
  }
  #[inline]
  fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeErr> {
    self.enter()?;
    let remaining = self.read_varint_usize()?;
    let out = visitor.visit_seq(SeqDe { de: self, remaining });
    self.depth += 1;
    out
  }
  #[inline]
  fn deserialize_tuple<V: Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value, DeErr> {
    self.enter()?;
    let out = visitor.visit_seq(SeqDe { de: self, remaining: len });
    self.depth += 1;
    out
  }
  #[inline]
  fn deserialize_tuple_struct<V: Visitor<'de>>(self, _name: &'static str, len: usize, visitor: V) -> Result<V::Value, DeErr> {
    self.deserialize_tuple(len, visitor)
  }
  #[inline]
  fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeErr> {
    self.enter()?;
    let remaining = self.read_varint_usize()?;
    let out = visitor.visit_map(SeqDe { de: self, remaining });
    self.depth += 1;
    out
  }
  #[inline]
  fn deserialize_struct<V: Visitor<'de>>(self, _name: &'static str, fields: &'static [&'static str], visitor: V) -> Result<V::Value, DeErr> {
    self.deserialize_tuple(fields.len(), visitor)
  }
  #[inline]
  fn deserialize_enum<V: Visitor<'de>>(self, _name: &'static str, _variants: &'static [&'static str], visitor: V) -> Result<V::Value, DeErr> {
    self.enter()?;
    let out = visitor.visit_enum(&mut *self);
    self.depth += 1;
    out
  }
  fn deserialize_identifier<V: Visitor<'de>>(self, _v: V) -> Result<V::Value, DeErr> {
    Err(DeErr::Unsupported("deserialize_identifier"))
  }
  fn deserialize_ignored_any<V: Visitor<'de>>(self, _v: V) -> Result<V::Value, DeErr> {
    Err(DeErr::Unsupported("deserialize_ignored_any"))
  }
}

/// Zero-allocation-on-error bounded postcard decoder for speculative callers.
#[inline]
pub(crate) fn decode_raw<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, DeErr> {
  if bytes.len() > DEFAULT_MAX_WIRE_PAYLOAD_BYTES {
    return Err(DeErr::PayloadTooLarge(bytes.len()));
  }
  let mut de = PostcardDe::new(bytes, DEFAULT_MAX_WIRE_DEPTH);
  let val = T::deserialize(&mut de)?;
  if !de.bytes.is_empty() {
    return Err(DeErr::TrailingBytes(de.bytes.len()));
  }
  Ok(val)
}

/// Fast inline bounded-size and bounded-depth postcard decoder.
#[inline]
pub(crate) fn decode_fast<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, GuestError> {
  decode_raw(bytes).map_err(DeErr::into_guest_error)
}

/// Encodes `value` with single-pass stack-to-scratch bounded `postcard` serialization and passes `&[u8]` to `f`.
#[inline]
pub(crate) fn with_encoded<T: Serialize + ?Sized, R>(value: &T, f: impl FnOnce(&[u8]) -> R) -> Result<R, GuestError> {
  let mut buf = EncodeBuf::new();
  value.serialize(&mut PostcardSer(&mut buf)).map_err(GuestError::from)?;
  Ok(f(buf.as_slice()))
}

/// Encodes `value` into a bounded `Vec<u8>` via direct single-pass `postcard` serialization.
#[inline]
pub(crate) fn encode_to_vec<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, GuestError> {
  let mut sink = VecSink(Vec::with_capacity(64));
  value.serialize(&mut PostcardSer(&mut sink)).map_err(GuestError::from)?;
  Ok(sink.0)
}

// --- Thread-local runtime state ---

#[derive(Default)]
struct RuntimeState {
  event_handlers: FlatStrTable<Vec<Rc<RefCell<EventHandler>>>>,
  callback_handlers: FlatPairTable<Rc<RefCell<CallbackHandler>>>,
  service_handlers: FlatStrTable<Rc<RefCell<RpcHandler>>>,
  disposers: Vec<DisposeCallback>,
}

std::thread_local! {
  static RUNTIME: RefCell<RuntimeState> = RefCell::new(RuntimeState::default());
  static HAS_EVENTS: Cell<bool> = const { Cell::new(false) };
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
      state.event_handlers.upsert(topic, vec![cb]);
    }
  });
  HAS_EVENTS.with(|f| f.set(true));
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
    state.service_handlers.upsert(service, h);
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
  decode_fast(&with_encoded(req, |payload| host::call(service, method, payload).map_err(GuestError::Host))??)
}

/// Calls a host or guest service with raw bytes over the byte-bus.
#[inline]
pub fn call_raw(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
  host::call(service, method, payload)
}

/// Registers a callback to execute during `guest.dispose`.
pub fn on_dispose<F: FnOnce() + Send + 'static>(cb: F) {
  with_state(|state| state.disposers.push(Box::new(cb)));
}

#[inline(never)]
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

#[inline(never)]
fn unknown_method_err(method: &str) -> String {
  let mut s = String::with_capacity(17 + method.len());
  s.push_str("unknown method \"");
  s.push_str(method);
  s.push('"');
  s
}

enum EventBatch {
  Empty,
  One(Rc<RefCell<EventHandler>>),
  Inline { items: [Option<Rc<RefCell<EventHandler>>>; 8], len: usize },
  Spill(Vec<Rc<RefCell<EventHandler>>>),
}

/// Dispatches an incoming `guest.on-event` call to registered topic handlers.
#[inline]
pub fn dispatch_event(topic: &str, payload: &[u8]) -> Result<(), String> {
  if !HAS_EVENTS.with(Cell::get) {
    return Ok(());
  }
  let batch = with_state_ref(|state| {
    let Some(list) = state.event_handlers.get(topic) else {
      return EventBatch::Empty;
    };
    match list.as_slice() {
      [] => EventBatch::Empty,
      [single] => EventBatch::One(Rc::clone(single)),
      many if many.len() <= 8 => {
        let mut items: [Option<Rc<RefCell<EventHandler>>>; 8] = [None, None, None, None, None, None, None, None];
        for (slot, h) in items.iter_mut().zip(many.iter()) {
          *slot = Some(Rc::clone(h));
        }
        EventBatch::Inline { items, len: many.len() }
      }
      many => EventBatch::Spill(many.to_vec()),
    }
  });
  match batch {
    EventBatch::Empty => Ok(()),
    EventBatch::One(h) => h.try_borrow_mut().map_err(|_| reentrant_event_err(topic))?(payload),
    EventBatch::Inline { items, len } => {
      for h in items[..len].iter().flatten() {
        h.try_borrow_mut().map_err(|_| reentrant_event_err(topic))?(payload)?;
      }
      Ok(())
    }
    EventBatch::Spill(handlers) => {
      for h in handlers {
        h.try_borrow_mut().map_err(|_| reentrant_event_err(topic))?(payload)?;
      }
      Ok(())
    }
  }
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
    if s.service_handlers.is_empty() {
      return None;
    }
    s.service_handlers.get(service).map(|h| DispatchTarget::Service(Rc::clone(h)))
  });
  match target {
    Some(DispatchTarget::Callback(cb)) => cb.try_borrow_mut().map_err(|_| reentrant_call_err(service, method))?(payload),
    Some(DispatchTarget::Service(handler)) => handler.try_borrow_mut().map_err(|_| reentrant_call_err(service, method))?(method, payload),
    None => Err(no_handler_err(service, method)),
  }
}

/// Runs all registered disposers in LIFO order and clears runtime state.
pub fn run_disposers() {
  HAS_EVENTS.with(|f| f.set(false));
  let RuntimeState { disposers, .. } = with_state(core::mem::take);
  disposers.into_iter().rev().for_each(|cb| cb());
}

/// Declarative method dispatcher for a guest-provided RPC service.
#[derive(Default)]
pub struct ServiceRouter {
  handlers: FlatStrTable<Box<CallbackHandler>>,
}

impl ServiceRouter {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn method<Req: DeserializeOwned + 'static, Res: Serialize + 'static, F: FnMut(Req) -> Result<Res, String> + Send + 'static>(self, name: impl Into<String>, handler: F) -> Self {
    self.method_raw(name, typed_callback(handler))
  }
  pub fn method_raw<F: FnMut(&[u8]) -> Result<Vec<u8>, String> + Send + 'static>(mut self, name: impl Into<String>, handler: F) -> Self {
    let key = name.into();
    self.handlers.upsert(&key, Box::new(handler));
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
