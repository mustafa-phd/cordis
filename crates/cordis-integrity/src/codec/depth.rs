//! Bounded nesting-depth deserializer wrapper and canonical postcard seed decoding.

use alloc::{string::String, vec::Vec};
use core::{cell::Cell, fmt};
use serde::de::{self, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor};

pub struct DepthState(Cell<usize>, Cell<bool>);
pub struct DepthGuard<'a>(Option<&'a DepthState>);
pub struct DepthWrap<'a, T, S = DepthState>(T, &'a S);

impl DepthGuard<'_> {
  #[inline(always)]
  pub const fn noop() -> Self {
    Self(None)
  }
}

impl Drop for DepthGuard<'_> {
  #[inline(always)]
  fn drop(&mut self) {
    if let Some(st) = self.0 {
      st.0.set(st.0.get() + 1);
    }
  }
}

impl DepthState {
  pub const fn new(max_depth: usize) -> Self {
    Self(Cell::new(max_depth), Cell::new(false))
  }
  pub fn exceeded(&self) -> bool {
    self.1.get()
  }
  pub fn remaining(&self) -> usize {
    self.0.get()
  }
  #[inline(always)]
  pub fn enter<E: de::Error>(&self) -> Result<DepthGuard<'_>, E> {
    self.enter_with_msg("postcard nesting depth exceeded")
  }
  #[inline(always)]
  pub fn enter_with_msg<E: de::Error>(&self, msg: &'static str) -> Result<DepthGuard<'_>, E> {
    let next = self.0.get().checked_sub(1).ok_or_else(|| (self.1.set(true), de::Error::custom(msg)).1)?;
    self.0.set(next);
    Ok(DepthGuard(Some(self)))
  }
}

impl<'a, T, S> DepthWrap<'a, T, S> {
  pub const fn new(inner: T, state: &'a S) -> Self {
    Self(inner, state)
  }
  pub fn into_inner(self) -> T {
    self.0
  }
}

pub trait WrapState<'de> {
  fn enter_depth<E: de::Error>(&self) -> Result<DepthGuard<'_>, E>;
  #[inline(always)]
  fn enter_visitor_depth<E: de::Error>(&self) -> Result<DepthGuard<'_>, E> {
    Ok(DepthGuard::noop())
  }
  #[inline(always)]
  fn check_varint<E: de::Error>(&self) -> Result<(), E> {
    Ok(())
  }
  #[inline(always)]
  fn check_str_varint<E: de::Error>(&self) -> Result<(), E> {
    Ok(())
  }
  #[inline(always)]
  fn try_blake3_hash<E: de::Error>(&self) -> Result<Option<&'de [u8]>, E> {
    Ok(None)
  }
  #[inline(always)]
  fn charge_scalar<E: de::Error>(&self) -> Result<(), E> {
    Ok(())
  }
  #[inline(always)]
  fn charge_str<E: de::Error>(&self, _len: usize) -> Result<(), E> {
    Ok(())
  }
  #[inline(always)]
  fn charge_bytes<E: de::Error>(&self, _len: usize) -> Result<(), E> {
    Ok(())
  }
  #[inline(always)]
  fn charge_container<E: de::Error>(&self) -> Result<(), E> {
    Ok(())
  }
  #[inline(always)]
  fn cap_size_hint(&self, hint: Option<usize>) -> Option<usize> {
    hint
  }
  #[inline(always)]
  fn visit_ignored_any(&self) -> bool {
    false
  }
}

impl<'de> WrapState<'de> for DepthState {
  #[inline(always)]
  fn enter_depth<E: de::Error>(&self) -> Result<DepthGuard<'_>, E> {
    self.enter()
  }
}

macro_rules! fwd_de {
  (plain: $($m:ident($($a:ident: $t:ty),*)),*; varint: $($vm:ident($($va:ident: $vt:ty),*)),*; str_v: $($sm:ident()),*; nest: $($nm:ident($($na:ident: $nt:ty),*)),*; nest_v: $($nvm:ident($($nva:ident: $nvt:ty),*)),*;) => {
    $(#[inline(always)] fn $m<V: Visitor<'de>>(self, $($a: $t,)* v: V) -> Result<V::Value, Self::Error> { self.0.$m($($a,)* DepthWrap(v, self.1)) })*
    $(#[inline(always)] fn $vm<V: Visitor<'de>>(self, $($va: $vt,)* v: V) -> Result<V::Value, Self::Error> { self.1.check_varint::<Self::Error>()?; self.0.$vm($($va,)* DepthWrap(v, self.1)) })*
    $(#[inline(always)] fn $sm<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> { self.1.check_str_varint::<Self::Error>()?; self.0.$sm(DepthWrap(v, self.1)) })*
    $(#[inline(always)] fn $nm<V: Visitor<'de>>(self, $($na: $nt,)* v: V) -> Result<V::Value, Self::Error> { let _g = self.1.enter_depth::<Self::Error>()?; self.0.$nm($($na,)* DepthWrap(v, self.1)) })*
    $(#[inline(always)] fn $nvm<V: Visitor<'de>>(self, $($nva: $nvt,)* v: V) -> Result<V::Value, Self::Error> { self.1.check_varint::<Self::Error>()?; let _g = self.1.enter_depth::<Self::Error>()?; self.0.$nvm($($nva,)* DepthWrap(v, self.1)) })*
  };
}

impl<'de, 'a, S: WrapState<'de>, D: Deserializer<'de>> Deserializer<'de> for DepthWrap<'a, D, S> {
  type Error = D::Error;
  #[inline(always)]
  fn is_human_readable(&self) -> bool {
    self.0.is_human_readable()
  }
  fwd_de!(
    plain: deserialize_bool(), deserialize_i8(), deserialize_u8(), deserialize_i128(), deserialize_u128(),
      deserialize_f32(), deserialize_f64(), deserialize_unit(), deserialize_unit_struct(n: &'static str),
      deserialize_identifier();
    varint: deserialize_i16(), deserialize_i32(), deserialize_i64(), deserialize_u16(), deserialize_u32(),
      deserialize_u64(), deserialize_char(), deserialize_bytes(), deserialize_byte_buf();
    str_v: deserialize_str(), deserialize_string();
    nest: deserialize_any(), deserialize_option(), deserialize_tuple(l: usize),
      deserialize_tuple_struct(n: &'static str, l: usize),
      deserialize_struct(n: &'static str, f: &'static [&'static str]);
    nest_v: deserialize_seq(), deserialize_map(), deserialize_enum(n: &'static str, v: &'static [&'static str]);
  );
  #[inline(always)]
  fn deserialize_ignored_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    let _g = self.1.enter_depth::<Self::Error>()?;
    if self.1.visit_ignored_any() {
      let _ = self.0.deserialize_any(DepthWrap(de::IgnoredAny, self.1))?;
      return v.visit_unit();
    }
    self.0.deserialize_ignored_any(DepthWrap(v, self.1))
  }
  #[inline(always)]
  fn deserialize_newtype_struct<V: Visitor<'de>>(self, n: &'static str, v: V) -> Result<V::Value, Self::Error> {
    let _g = self.1.enter_depth::<Self::Error>()?;
    if n == "Blake3Hash"
      && let Some(head) = self.1.try_blake3_hash::<Self::Error>()?
    {
      return v.visit_borrowed_bytes(head);
    }
    self.0.deserialize_newtype_struct(n, DepthWrap(v, self.1))
  }
}

macro_rules! fwd_visitor {
  (
    scalar: $($sm:ident($($sa:ident: $st:ty)?)),*;
    str_v: $($stm:ident($sta:ident: $stt:ty)),*;
    bytes_v: $($bm:ident($ba:ident: $bt:ty)),*;
    container: $($cm:ident<$cb:ident>),*;
    nest_w: $($nm:ident<$nb:ident>),*
  ) => {
    impl<'de, 'a, S: WrapState<'de>, V: Visitor<'de>> Visitor<'de> for DepthWrap<'a, V, S> {
      type Value = V::Value;
      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { self.0.expecting(f) }
      $(#[inline(always)] fn $sm<E: de::Error>(self $(, $sa: $st)?) -> Result<Self::Value, E> { self.1.charge_scalar::<E>()?; self.0.$sm($($sa)?) })*
      $(#[inline(always)] fn $stm<E: de::Error>(self, $sta: $stt) -> Result<Self::Value, E> { self.1.charge_str::<E>($sta.len())?; self.0.$stm($sta) })*
      $(#[inline(always)] fn $bm<E: de::Error>(self, $ba: $bt) -> Result<Self::Value, E> { self.1.charge_bytes::<E>($ba.len())?; self.0.$bm($ba) })*
      $(#[inline(always)] fn $cm<T: $cb<'de>>(self, x: T) -> Result<Self::Value, T::Error> { let _g = self.1.enter_visitor_depth::<T::Error>()?; self.1.charge_container::<T::Error>()?; self.0.$cm(DepthWrap(x, self.1)) })*
      $(#[inline(always)] fn $nm<T: $nb<'de>>(self, x: T) -> Result<Self::Value, T::Error> { let _g = self.1.enter_visitor_depth::<T::Error>()?; self.0.$nm(DepthWrap(x, self.1)) })*
      #[inline(always)]
      fn visit_enum<T: EnumAccess<'de>>(self, x: T) -> Result<Self::Value, T::Error> {
        self.0.visit_enum(DepthWrap(x, self.1))
      }
    }
  };
}

fwd_visitor!(
  scalar: visit_bool(v: bool), visit_i8(v: i8), visit_i16(v: i16), visit_i32(v: i32), visit_i64(v: i64),
    visit_i128(v: i128), visit_u8(v: u8), visit_u16(v: u16), visit_u32(v: u32), visit_u64(v: u64),
    visit_u128(v: u128), visit_f32(v: f32), visit_f64(v: f64), visit_char(v: char), visit_none(), visit_unit();
  str_v: visit_str(v: &str), visit_borrowed_str(v: &'de str), visit_string(v: String);
  bytes_v: visit_bytes(v: &[u8]), visit_borrowed_bytes(v: &'de [u8]), visit_byte_buf(v: Vec<u8>);
  container: visit_seq<SeqAccess>, visit_map<MapAccess>;
  nest_w: visit_some<Deserializer>, visit_newtype_struct<Deserializer>
);

impl<'de, 'a, S: WrapState<'de>, A: SeqAccess<'de>> SeqAccess<'de> for DepthWrap<'a, A, S> {
  type Error = A::Error;
  #[inline(always)]
  fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, s: T) -> Result<Option<T::Value>, Self::Error> {
    self.0.next_element_seed(DepthWrap(s, self.1))
  }
  #[inline(always)]
  fn size_hint(&self) -> Option<usize> {
    self.1.cap_size_hint(self.0.size_hint())
  }
}

impl<'de, 'a, S: WrapState<'de>, A: MapAccess<'de>> MapAccess<'de> for DepthWrap<'a, A, S> {
  type Error = A::Error;
  #[inline(always)]
  fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, s: K) -> Result<Option<K::Value>, Self::Error> {
    self.0.next_key_seed(DepthWrap(s, self.1))
  }
  #[inline(always)]
  fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, s: V) -> Result<V::Value, Self::Error> {
    self.0.next_value_seed(DepthWrap(s, self.1))
  }
  #[inline(always)]
  fn next_entry_seed<K: DeserializeSeed<'de>, V: DeserializeSeed<'de>>(&mut self, k: K, v: V) -> Result<Option<(K::Value, V::Value)>, Self::Error> {
    self.0.next_entry_seed(DepthWrap(k, self.1), DepthWrap(v, self.1))
  }
  #[inline(always)]
  fn size_hint(&self) -> Option<usize> {
    self.1.cap_size_hint(self.0.size_hint())
  }
}

impl<'de, 'a, S: WrapState<'de>, A: EnumAccess<'de>> EnumAccess<'de> for DepthWrap<'a, A, S> {
  type Error = A::Error;
  type Variant = DepthWrap<'a, A::Variant, S>;
  #[inline(always)]
  fn variant_seed<V: DeserializeSeed<'de>>(self, s: V) -> Result<(V::Value, Self::Variant), Self::Error> {
    let (v, r) = self.0.variant_seed(DepthWrap(s, self.1))?;
    Ok((v, DepthWrap(r, self.1)))
  }
}

impl<'de, 'a, S: WrapState<'de>, A: VariantAccess<'de>> VariantAccess<'de> for DepthWrap<'a, A, S> {
  type Error = A::Error;
  #[inline(always)]
  fn unit_variant(self) -> Result<(), Self::Error> {
    self.0.unit_variant()
  }
  #[inline(always)]
  fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, s: T) -> Result<T::Value, Self::Error> {
    self.0.newtype_variant_seed(DepthWrap(s, self.1))
  }
  #[inline(always)]
  fn tuple_variant<V: Visitor<'de>>(self, l: usize, v: V) -> Result<V::Value, Self::Error> {
    self.0.tuple_variant(l, DepthWrap(v, self.1))
  }
  #[inline(always)]
  fn struct_variant<V: Visitor<'de>>(self, f: &'static [&'static str], v: V) -> Result<V::Value, Self::Error> {
    self.0.struct_variant(f, DepthWrap(v, self.1))
  }
}

impl<'de, 'a, S: WrapState<'de>, T: DeserializeSeed<'de>> DeserializeSeed<'de> for DepthWrap<'a, T, S> {
  type Value = T::Value;
  #[inline(always)]
  fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
    self.0.deserialize(DepthWrap(d, self.1))
  }
}

#[cfg(any(feature = "ledger", feature = "pqc"))]
mod canonical_seed {
  use super::super::varint::{VarintError, read_varint_u64};
  use super::*;
  use crate::error::ErrorSlot;

  pub(super) struct TrackSlice<'de>(pub(super) &'de Cell<&'de [u8]>);
  impl<'de> postcard::de_flavors::Flavor<'de> for TrackSlice<'de> {
    type Remainder = &'de [u8];
    type Source = &'de [u8];
    #[inline(always)]
    fn pop(&mut self) -> Result<u8, postcard::Error> {
      let (&b, rest) = self.0.get().split_first().ok_or(postcard::Error::DeserializeUnexpectedEnd)?;
      self.0.set(rest);
      Ok(b)
    }
    #[inline(always)]
    fn try_take_n(&mut self, ct: usize) -> Result<&'de [u8], postcard::Error> {
      let (head, rest) = self.0.get().split_at_checked(ct).ok_or(postcard::Error::DeserializeUnexpectedEnd)?;
      self.0.set(rest);
      Ok(head)
    }
    #[inline(always)]
    fn finalize(self) -> Result<Self::Remainder, postcard::Error> {
      Ok(self.0.get())
    }
  }

  pub(super) struct CanonicalState<'de, 'a> {
    pub(super) depth: DepthState,
    pub(super) rem: &'de Cell<&'de [u8]>,
    pub(super) varint_err: Cell<Option<VarintError>>,
    pub(super) err: &'a ErrorSlot,
  }

  impl<'de> WrapState<'de> for CanonicalState<'de, '_> {
    #[inline(always)]
    fn enter_depth<E: de::Error>(&self) -> Result<DepthGuard<'_>, E> {
      self.depth.enter()
    }
    #[inline(always)]
    fn check_varint<E: de::Error>(&self) -> Result<(), E> {
      let rem = self.rem.get();
      match rem.first() {
        Some(&b) if b < 0x80 => Ok(()),
        Some(_) => match read_varint_u64(rem) {
          Ok(_) | Err(VarintError::Eof) => Ok(()),
          Err(e) => {
            self.varint_err.set(Some(e));
            Err(de::Error::custom(e))
          }
        },
        None => Ok(()),
      }
    }
    #[inline(always)]
    fn check_str_varint<E: de::Error>(&self) -> Result<(), E> {
      let rem = self.rem.get();
      let limit = self.err.take_str_limit();
      let len = match rem.first() {
        Some(&b) if b < 0x80 => b as u64,
        Some(_) => match read_varint_u64(rem) {
          Ok((v, _)) => v,
          Err(VarintError::Eof) => return Ok(()),
          Err(e) => {
            self.varint_err.set(Some(e));
            return Err(de::Error::custom(e));
          }
        },
        None => return Ok(()),
      };
      if let Some((max, kind, empty_err)) = limit {
        let len = usize::try_from(len).map_err(|_| {
          self.varint_err.set(Some(VarintError::Overflow));
          de::Error::custom(VarintError::Overflow)
        })?;
        crate::error::slot_check(Some(self.err), crate::error::check_bounded_str(len, max, kind, empty_err))?;
      }
      Ok(())
    }
    #[inline(always)]
    fn try_blake3_hash<E: de::Error>(&self) -> Result<Option<&'de [u8]>, E> {
      let (head, rest) = self.rem.get().split_at_checked(32).ok_or_else(|| de::Error::custom(postcard::Error::DeserializeUnexpectedEnd))?;
      self.rem.set(rest);
      Ok(Some(head))
    }
  }
}

#[cfg(any(feature = "ledger", feature = "pqc"))]
pub(crate) fn decode_postcard_canonical_seed_prefix<'a, T, S>(
  seed: S, bytes: &'a [u8], max_depth: usize, bytes_kind: &'static str, label: &str, err: &crate::error::ErrorSlot,
) -> Result<(T, &'a [u8]), crate::error::IntegrityError>
where
  S: for<'de> DeserializeSeed<'de, Value = T>,
{
  let rem = Cell::new(bytes);
  let st = canonical_seed::CanonicalState { depth: DepthState::new(max_depth), rem: &rem, varint_err: Cell::new(None), err };
  let mut inner = postcard::Deserializer::from_flavor(canonical_seed::TrackSlice(&rem));
  let res = seed.deserialize(DepthWrap::new(&mut inner, &st)).map_err(|e| {
    if let Some(ve) = st.varint_err.get() {
      let _: postcard::Error = err.fail(crate::error::IntegrityError::Serialization(alloc::format!("failed to decode {label}: {ve}")));
    }
    if st.depth.exceeded() { super::PostcardDecodeError::DepthExceeded { max: max_depth } } else { e.into() }
  });
  let val = err.resolve(res, bytes_kind, label)?;
  let tail_len = err.resolve(inner.finalize().map_err(super::PostcardDecodeError::from), bytes_kind, label)?.len();
  Ok((val, &bytes[bytes.len() - tail_len..]))
}

#[cfg(any(feature = "ledger", feature = "pqc"))]
pub(crate) fn decode_postcard_canonical_seed_with_limits<T, S>(
  seed: S, bytes: &[u8], max_bytes: usize, max_depth: usize, bytes_kind: &'static str, label: &str, err: &crate::error::ErrorSlot,
) -> Result<T, crate::error::IntegrityError>
where
  S: for<'de> DeserializeSeed<'de, Value = T>,
{
  crate::error::check_limit(bytes.len(), max_bytes, bytes_kind)?;
  let (val, rem) = decode_postcard_canonical_seed_prefix(seed, bytes, max_depth, bytes_kind, label, err)?;
  rem.is_empty().then_some(val).ok_or_else(|| crate::error::map_decode_err(super::PostcardDecodeError::TrailingBytes { count: rem.len() }, bytes_kind, label))
}
