use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use cordis_integrity::codec::PostcardDecodeError;
use core::cell::Cell;
use core::fmt;
use serde::Serialize;
use serde::de::{self, DeserializeOwned, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor};

pub const DEFAULT_MAX_WIRE_PAYLOAD_BYTES: usize = 1024 * 1024;
pub const DEFAULT_MAX_WIRE_DEPTH: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuestError {
  Postcard(postcard::Error),
  TrailingBytes { remaining: usize },
  PayloadTooLarge { size: usize, limit: usize },
  DepthExceeded { max: usize },
  Host(String),
  HandlerNotFound(String),
  ConfigDecode(String),
}

impl fmt::Display for GuestError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Postcard(err) => write!(f, "postcard codec error: {err}"),
      Self::TrailingBytes { remaining } => write!(f, "postcard trailing bytes rejected ({remaining} unread)"),
      Self::PayloadTooLarge { size, limit } => write!(f, "wire payload size {size} bytes exceeds limit of {limit} bytes"),
      Self::DepthExceeded { max } => write!(f, "wire payload nesting depth exceeds limit of {max}"),
      Self::Host(msg) => f.write_str(msg),
      Self::HandlerNotFound(event) => write!(f, "no handler registered for event \"{event}\""),
      Self::ConfigDecode(msg) => write!(f, "config decode error: {msg}"),
    }
  }
}

impl core::error::Error for GuestError {}

impl serde::de::Error for GuestError {
  fn custom<T: fmt::Display>(msg: T) -> Self {
    Self::ConfigDecode(format!("{msg}"))
  }
}

impl From<postcard::Error> for GuestError {
  fn from(err: postcard::Error) -> Self {
    Self::Postcard(err)
  }
}

impl From<PostcardDecodeError> for GuestError {
  fn from(err: PostcardDecodeError) -> Self {
    match err {
      PostcardDecodeError::PayloadTooLarge { actual, max } => Self::PayloadTooLarge { size: actual, limit: max },
      PostcardDecodeError::DepthExceeded { max } => Self::DepthExceeded { max },
      PostcardDecodeError::TrailingBytes { count } => Self::TrailingBytes { remaining: count },
      PostcardDecodeError::Postcard(err) => Self::Postcard(err),
    }
  }
}

impl From<GuestError> for String {
  fn from(err: GuestError) -> Self {
    format!("{err}")
  }
}

#[doc(hidden)]
pub const INITIAL_ENCODE_CAPACITY: usize = 64;

struct BoundedVecFlavor<'a> {
  buf: Vec<u8>,
  limit: usize,
  overflow: &'a mut usize,
}

impl postcard::ser_flavors::Flavor for BoundedVecFlavor<'_> {
  type Output = Vec<u8>;

  #[inline]
  fn try_push(&mut self, data: u8) -> Result<(), postcard::Error> {
    if self.buf.len() >= self.limit {
      *self.overflow = self.buf.len().saturating_add(1);
      return Err(postcard::Error::SerializeBufferFull);
    }
    self.buf.push(data);
    Ok(())
  }

  #[inline]
  fn try_extend(&mut self, data: &[u8]) -> Result<(), postcard::Error> {
    if data.len() > self.limit - self.buf.len() {
      *self.overflow = self.buf.len().saturating_add(data.len());
      return Err(postcard::Error::SerializeBufferFull);
    }
    self.buf.extend_from_slice(data);
    Ok(())
  }

  #[inline]
  fn finalize(self) -> Result<Self::Output, postcard::Error> {
    Ok(self.buf)
  }
}

struct BoundedMutVecFlavor<'a> {
  buf: &'a mut Vec<u8>,
  limit: usize,
  overflow: &'a mut usize,
}

impl postcard::ser_flavors::Flavor for BoundedMutVecFlavor<'_> {
  type Output = ();

  #[inline]
  fn try_push(&mut self, data: u8) -> Result<(), postcard::Error> {
    if self.buf.len() >= self.limit {
      *self.overflow = self.buf.len().saturating_add(1);
      return Err(postcard::Error::SerializeBufferFull);
    }
    self.buf.push(data);
    Ok(())
  }

  #[inline]
  fn try_extend(&mut self, data: &[u8]) -> Result<(), postcard::Error> {
    if data.len() > self.limit - self.buf.len() {
      *self.overflow = self.buf.len().saturating_add(data.len());
      return Err(postcard::Error::SerializeBufferFull);
    }
    self.buf.extend_from_slice(data);
    Ok(())
  }

  #[inline]
  fn finalize(self) -> Result<Self::Output, postcard::Error> {
    Ok(())
  }
}

#[doc(hidden)]
#[inline]
pub fn encode_into_bounded<T: Serialize + ?Sized>(value: &T, buf: &mut Vec<u8>, max_bytes: usize) -> Result<(), GuestError> {
  buf.clear();
  let mut overflow = 0usize;
  let flavor = BoundedMutVecFlavor { buf, limit: max_bytes, overflow: &mut overflow };
  match postcard::serialize_with_flavor(value, flavor) {
    Ok(()) => Ok(()),
    Err(postcard::Error::SerializeBufferFull) if overflow > 0 => {
      buf.clear();
      Err(GuestError::PayloadTooLarge { size: overflow, limit: max_bytes })
    }
    Err(err) => {
      buf.clear();
      Err(GuestError::Postcard(err))
    }
  }
}

/// Encodes `value` into a `postcard` binary frame bounded by `max_bytes`.
///
/// ```
/// use cordis_package_wasm::wire::codec::{GuestError, decode_bounded, encode_bounded};
///
/// let bytes = encode_bounded(&42u32, 16)?;
/// assert_eq!(decode_bounded::<u32>(&bytes, 16)?, 42);
/// assert!(matches!(
///   encode_bounded(&[0u8; 32][..], 8),
///   Err(GuestError::PayloadTooLarge { limit: 8, .. })
/// ));
/// # Ok::<(), GuestError>(())
/// ```
#[inline]
pub fn encode_bounded<T: Serialize + ?Sized>(value: &T, max_bytes: usize) -> Result<Vec<u8>, GuestError> {
  let mut overflow = 0usize;
  let flavor = BoundedVecFlavor { buf: Vec::with_capacity(INITIAL_ENCODE_CAPACITY.min(max_bytes)), limit: max_bytes, overflow: &mut overflow };
  match postcard::serialize_with_flavor(value, flavor) {
    Ok(buf) => Ok(buf),
    Err(postcard::Error::SerializeBufferFull) if overflow > 0 => Err(GuestError::PayloadTooLarge { size: overflow, limit: max_bytes }),
    Err(err) => Err(GuestError::Postcard(err)),
  }
}

/// Zero-copy bounded decoder for flat (non-recursive) postcard structs.
/// Enforces `max_bytes` and rejects trailing unread bytes identically to [`decode_bounded`].
#[doc(hidden)]
#[inline]
pub fn decode_bounded_borrowed<'a, T: serde::Deserialize<'a>>(bytes: &'a [u8], max_bytes: usize) -> Result<T, GuestError> {
  if bytes.len() > max_bytes {
    return Err(GuestError::PayloadTooLarge { size: bytes.len(), limit: max_bytes });
  }
  let (val, rest) = postcard::take_from_bytes::<T>(bytes)?;
  if !rest.is_empty() {
    return Err(GuestError::TrailingBytes { remaining: rest.len() });
  }
  Ok(val)
}

struct DepthState(Cell<usize>);
struct DepthGuard<'a>(&'a DepthState);
struct DepthWrap<'a, T>(T, &'a DepthState);

impl Drop for DepthGuard<'_> {
  #[inline]
  fn drop(&mut self) {
    let cur = self.0.0.get();
    if cur != usize::MAX {
      self.0.0.set(cur + 1);
    }
  }
}

impl DepthState {
  #[inline]
  fn enter<E: de::Error>(&self) -> Result<DepthGuard<'_>, E> {
    let rem = self.0.get();
    if rem == 0 || rem == usize::MAX {
      self.0.set(usize::MAX);
      return Err(de::Error::custom("postcard nesting depth exceeded"));
    }
    self.0.set(rem - 1);
    Ok(DepthGuard(self))
  }
}

macro_rules! impl_wire_depth_wrap {
  (dl: $($m:ident($($a:ident: $t:ty),*)),*; dn: $($nm:ident($($na:ident: $nt:ty),*)),*; vv: $($vm:ident($($va:ident: $vt:ty)?)),*; vw: $($wm:ident<$wb:ident>),*) => {
    impl<'de, D: Deserializer<'de>> Deserializer<'de> for DepthWrap<'_, D> {
      type Error = D::Error;
      #[inline]
      fn is_human_readable(&self) -> bool { self.0.is_human_readable() }
      $(#[inline] fn $m<V: Visitor<'de>>(self, $($a: $t,)* v: V) -> Result<V::Value, Self::Error> { self.0.$m($($a,)* v) })*
      $(#[inline] fn $nm<V: Visitor<'de>>(self, $($na: $nt,)* v: V) -> Result<V::Value, Self::Error> { let _g = self.1.enter::<Self::Error>()?; self.0.$nm($($na,)* DepthWrap(v, self.1)) })*
    }
    impl<'de, V: Visitor<'de>> Visitor<'de> for DepthWrap<'_, V> {
      type Value = V::Value;
      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { self.0.expecting(f) }
      $(#[inline] fn $vm<E: de::Error>(self $(, $va: $vt)?) -> Result<Self::Value, E> { self.0.$vm($($va)?) })*
      $(#[inline] fn $wm<T: $wb<'de>>(self, x: T) -> Result<Self::Value, T::Error> { self.0.$wm(DepthWrap(x, self.1)) })*
    }
    impl<'de, A: SeqAccess<'de>> SeqAccess<'de> for DepthWrap<'_, A> {
      type Error = A::Error;
      #[inline]
      fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, s: T) -> Result<Option<T::Value>, Self::Error> { self.0.next_element_seed(DepthWrap(s, self.1)) }
      #[inline]
      fn size_hint(&self) -> Option<usize> { self.0.size_hint() }
    }
    impl<'de, A: MapAccess<'de>> MapAccess<'de> for DepthWrap<'_, A> {
      type Error = A::Error;
      #[inline]
      fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, s: K) -> Result<Option<K::Value>, Self::Error> { self.0.next_key_seed(DepthWrap(s, self.1)) }
      #[inline]
      fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, s: V) -> Result<V::Value, Self::Error> { self.0.next_value_seed(DepthWrap(s, self.1)) }
      #[inline]
      fn next_entry_seed<K: DeserializeSeed<'de>, V: DeserializeSeed<'de>>(&mut self, k: K, v: V) -> Result<Option<(K::Value, V::Value)>, Self::Error> {
        self.0.next_entry_seed(DepthWrap(k, self.1), DepthWrap(v, self.1))
      }
      #[inline]
      fn size_hint(&self) -> Option<usize> { self.0.size_hint() }
    }
    impl<'a, 'de, A: EnumAccess<'de>> EnumAccess<'de> for DepthWrap<'a, A> {
      type Error = A::Error;
      type Variant = DepthWrap<'a, A::Variant>;
      #[inline]
      fn variant_seed<V: DeserializeSeed<'de>>(self, s: V) -> Result<(V::Value, Self::Variant), Self::Error> {
        let (v, r) = self.0.variant_seed(DepthWrap(s, self.1))?;
        Ok((v, DepthWrap(r, self.1)))
      }
    }
    impl<'de, A: VariantAccess<'de>> VariantAccess<'de> for DepthWrap<'_, A> {
      type Error = A::Error;
      #[inline]
      fn unit_variant(self) -> Result<(), Self::Error> { self.0.unit_variant() }
      #[inline]
      fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, s: T) -> Result<T::Value, Self::Error> { self.0.newtype_variant_seed(DepthWrap(s, self.1)) }
      #[inline]
      fn tuple_variant<V: Visitor<'de>>(self, l: usize, v: V) -> Result<V::Value, Self::Error> { self.0.tuple_variant(l, DepthWrap(v, self.1)) }
      #[inline]
      fn struct_variant<V: Visitor<'de>>(self, f: &'static [&'static str], v: V) -> Result<V::Value, Self::Error> { self.0.struct_variant(f, DepthWrap(v, self.1)) }
    }
    impl<'de, T: DeserializeSeed<'de>> DeserializeSeed<'de> for DepthWrap<'_, T> {
      type Value = T::Value;
      #[inline]
      fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> { self.0.deserialize(DepthWrap(d, self.1)) }
    }
  };
}

impl_wire_depth_wrap!(
  dl: deserialize_bool(), deserialize_i8(), deserialize_i16(), deserialize_i32(), deserialize_i64(), deserialize_i128(), deserialize_u8(), deserialize_u16(), deserialize_u32(), deserialize_u64(),
    deserialize_u128(), deserialize_f32(), deserialize_f64(), deserialize_char(), deserialize_str(), deserialize_string(), deserialize_bytes(), deserialize_byte_buf(), deserialize_unit(),
    deserialize_unit_struct(n: &'static str), deserialize_identifier();
  dn: deserialize_any(), deserialize_option(), deserialize_newtype_struct(n: &'static str), deserialize_seq(), deserialize_tuple(l: usize), deserialize_tuple_struct(n: &'static str, l: usize),
    deserialize_map(), deserialize_struct(n: &'static str, f: &'static [&'static str]), deserialize_enum(n: &'static str, v: &'static [&'static str]), deserialize_ignored_any();
  vv: visit_bool(v: bool), visit_i8(v: i8), visit_i16(v: i16), visit_i32(v: i32), visit_i64(v: i64), visit_i128(v: i128), visit_u8(v: u8), visit_u16(v: u16), visit_u32(v: u32),
    visit_u64(v: u64), visit_u128(v: u128), visit_f32(v: f32), visit_f64(v: f64), visit_char(v: char), visit_str(v: &str), visit_borrowed_str(v: &'de str), visit_string(v: String),
    visit_bytes(v: &[u8]), visit_borrowed_bytes(v: &'de [u8]), visit_byte_buf(v: Vec<u8>), visit_none(), visit_unit();
  vw: visit_some<Deserializer>, visit_newtype_struct<Deserializer>, visit_seq<SeqAccess>, visit_map<MapAccess>, visit_enum<EnumAccess>
);

#[inline]
pub fn decode_bounded_with_depth<T: DeserializeOwned>(bytes: &[u8], max_bytes: usize, max_depth: usize) -> Result<T, GuestError> {
  if bytes.len() > max_bytes {
    return Err(GuestError::PayloadTooLarge { size: bytes.len(), limit: max_bytes });
  }
  let mut inner = postcard::Deserializer::from_bytes(bytes);
  let st = DepthState(Cell::new(max_depth.min(usize::MAX - 1)));
  let val = T::deserialize(DepthWrap(&mut inner, &st)).map_err(|e| if st.0.get() == usize::MAX { GuestError::DepthExceeded { max: max_depth } } else { GuestError::Postcard(e) })?;
  let rem = inner.finalize()?;
  if !rem.is_empty() {
    return Err(GuestError::TrailingBytes { remaining: rem.len() });
  }
  Ok(val)
}

#[inline]
pub fn decode_bounded<T: DeserializeOwned>(bytes: &[u8], max_bytes: usize) -> Result<T, GuestError> {
  decode_bounded_with_depth(bytes, max_bytes, DEFAULT_MAX_WIRE_DEPTH)
}

#[inline]
pub fn encode<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, GuestError> {
  encode_bounded(value, DEFAULT_MAX_WIRE_PAYLOAD_BYTES)
}

#[inline]
pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, GuestError> {
  decode_bounded(bytes, DEFAULT_MAX_WIRE_PAYLOAD_BYTES)
}
