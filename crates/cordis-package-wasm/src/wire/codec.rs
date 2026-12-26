use alloc::{format, string::String, vec::Vec};
use cordis_integrity::codec::PostcardDecodeError;
use core::fmt;
pub use postcard::Error as PostcardError;
use serde::{Serialize, de::DeserializeOwned};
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
  methods! { fn from(err: postcard::Error) -> Self => Self::Postcard(err); }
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
  methods! { fn from(err: GuestError) -> Self => format!("{err}"); }
}
#[doc(hidden)]
pub const INITIAL_ENCODE_CAPACITY: usize = 64;
def_struct! { struct BoundedMutVec<'a> { buf: &'a mut Vec<u8>, limit: usize, overflow_size: &'a mut Option<usize>, } }
impl BoundedMutVec<'_> {
  #[cold]
  fn overflow(&mut self, actual: usize) -> Result<(), postcard::Error> {
    *self.overflow_size = Some(actual);
    Err(postcard::Error::SerializeBufferFull)
  }
}
impl postcard::ser_flavors::Flavor for BoundedMutVec<'_> {
  type Output = ();
  #[inline(always)]
  fn try_push(&mut self, data: u8) -> Result<(), postcard::Error> {
    let len = self.buf.len();
    bail_if!(len >= self.limit, self.overflow(len.saturating_add(1)));
    self.buf.push(data);
    Ok(())
  }
  #[inline]
  fn try_extend(&mut self, data: &[u8]) -> Result<(), postcard::Error> {
    let next_len = self.buf.len().saturating_add(data.len());
    bail_if!(next_len > self.limit, self.overflow(next_len));
    self.buf.extend_from_slice(data);
    Ok(())
  }
  #[inline]
  fn finalize(self) -> Result<(), postcard::Error> {
    Ok(())
  }
}
struct PresizingPostcardSerializer<'a> {
  inner: postcard::Serializer<BoundedMutVec<'a>>,
}
impl PresizingPostcardSerializer<'_> {
  #[cold]
  fn reserve_initial(&mut self) {
    let initial = INITIAL_ENCODE_CAPACITY.min(self.inner.output.limit);
    when!(initial > 0 => self.inner.output.buf.reserve_exact(initial));
  }
  #[inline]
  fn ensure_initial(&mut self) {
    when!(self.inner.output.buf.capacity() == 0 => self.reserve_initial());
  }
  #[inline]
  fn reserve_hint(&mut self, additional: usize) {
    let len = self.inner.output.buf.len();
    let (want, cap) = (additional.min(self.inner.output.limit.saturating_sub(len)), self.inner.output.buf.capacity());
    if cap == 0 {
      let target = want.max(INITIAL_ENCODE_CAPACITY.min(self.inner.output.limit));
      when!(target > 0 => self.inner.output.buf.reserve_exact(target));
    } else if want > cap - len {
      self.inner.output.buf.reserve(want);
    }
  }
}
macro_rules! fwd_prim {
  ($($fn:ident($ty:ty)),+ $(,)?) => { $(#[inline] fn $fn(self, v: $ty) -> Result<(), postcard::Error> { self.ensure_initial(); self.inner.$fn(v) })+ };
}
macro_rules! fwd_compound {
  ($($fn:ident($($arg:ident: $ty:ty),*) -> $ret:ident),+ $(,)?) => { $(#[inline] fn $fn(self, $($arg: $ty),*) -> Result<Self::$ret, postcard::Error> { let _ = self.inner.$fn($($arg),*)?; Ok(self) })+ };
}
impl<'a> serde::Serializer for &mut PresizingPostcardSerializer<'a> {
  type Ok = ();
  type Error = postcard::Error;
  type SerializeSeq = Self;
  type SerializeTuple = Self;
  type SerializeTupleStruct = Self;
  type SerializeTupleVariant = Self;
  type SerializeMap = Self;
  type SerializeStruct = Self;
  type SerializeStructVariant = Self;
  fwd_prim!(
    serialize_bool(bool),
    serialize_i8(i8),
    serialize_i16(i16),
    serialize_i32(i32),
    serialize_i64(i64),
    serialize_i128(i128),
    serialize_u16(u16),
    serialize_u32(u32),
    serialize_u64(u64),
    serialize_u128(u128),
    serialize_f32(f32),
    serialize_f64(f64),
    serialize_char(char)
  );
  fwd_compound!(
    serialize_tuple(len: usize) -> SerializeTuple,
    serialize_tuple_struct(name: &'static str, len: usize) -> SerializeTupleStruct,
    serialize_tuple_variant(name: &'static str, vi: u32, v: &'static str, len: usize) -> SerializeTupleVariant,
    serialize_struct(name: &'static str, len: usize) -> SerializeStruct,
    serialize_struct_variant(name: &'static str, vi: u32, v: &'static str, len: usize) -> SerializeStructVariant
  );
  #[inline(always)]
  fn serialize_u8(self, v: u8) -> Result<(), postcard::Error> {
    postcard::ser_flavors::Flavor::try_push(&mut self.inner.output, v)
  }
  #[inline]
  fn serialize_str(self, v: &str) -> Result<(), postcard::Error> {
    self.reserve_hint(v.len().saturating_add(10));
    self.inner.serialize_str(v)
  }
  #[inline]
  fn serialize_bytes(self, v: &[u8]) -> Result<(), postcard::Error> {
    self.reserve_hint(v.len().saturating_add(10));
    self.inner.serialize_bytes(v)
  }
  #[inline]
  fn serialize_none(self) -> Result<(), postcard::Error> {
    self.inner.serialize_none()
  }
  #[inline]
  fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<(), postcard::Error> {
    self.inner.serialize_u8(1)?;
    value.serialize(self)
  }
  methods! {
    #[inline] fn serialize_unit(self) -> Result<(), postcard::Error> => self.inner.serialize_unit();
    #[inline] fn serialize_unit_struct(self, name: &'static str) -> Result<(), postcard::Error> => self.inner.serialize_unit_struct(name);
    #[inline] fn serialize_unit_variant(self, name: &'static str, vi: u32, v: &'static str) -> Result<(), postcard::Error> => self.inner.serialize_unit_variant(name, vi, v);
  }
  #[inline]
  fn serialize_newtype_struct<T: Serialize + ?Sized>(self, _name: &'static str, value: &T) -> Result<(), postcard::Error> {
    value.serialize(self)
  }
  #[inline]
  fn serialize_newtype_variant<T: Serialize + ?Sized>(self, _name: &'static str, vi: u32, _v: &'static str, value: &T) -> Result<(), postcard::Error> {
    self.inner.serialize_u32(vi)?;
    value.serialize(self)
  }
  #[inline]
  fn serialize_seq(self, len: Option<usize>) -> Result<Self::SerializeSeq, postcard::Error> {
    when!(let Some(n) = len => self.reserve_hint(n.saturating_add(10)));
    let _ = self.inner.serialize_seq(len)?;
    Ok(self)
  }
  #[inline]
  fn serialize_map(self, len: Option<usize>) -> Result<Self::SerializeMap, postcard::Error> {
    when!(let Some(n) = len => self.reserve_hint(n.saturating_mul(2).saturating_add(10)));
    let _ = self.inner.serialize_map(len)?;
    Ok(self)
  }
  #[inline]
  fn is_human_readable(&self) -> bool {
    false
  }
}
macro_rules! impl_ser_compound {
  ($($tr:ident => $fn:ident ($($k:ty,)?)),+ $(,)?) => {
    $(impl serde::ser::$tr for &mut PresizingPostcardSerializer<'_> {
      type Ok = ();
      type Error = postcard::Error;
      #[inline] fn $fn<T: Serialize + ?Sized>(&mut self, $(_: $k,)? v: &T) -> Result<(), postcard::Error> { v.serialize(&mut **self) }
      #[inline] fn end(self) -> Result<(), postcard::Error> { Ok(()) }
    })+
  };
}
impl_ser_compound!(
  SerializeSeq => serialize_element(), SerializeTuple => serialize_element(),
  SerializeTupleStruct => serialize_field(), SerializeTupleVariant => serialize_field(),
  SerializeStruct => serialize_field(&'static str,), SerializeStructVariant => serialize_field(&'static str,)
);
impl serde::ser::SerializeMap for &mut PresizingPostcardSerializer<'_> {
  type Ok = ();
  type Error = postcard::Error;
  #[inline]
  fn serialize_key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<(), postcard::Error> {
    key.serialize(&mut **self)
  }
  #[inline]
  fn serialize_value<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), postcard::Error> {
    value.serialize(&mut **self)
  }
  #[inline]
  fn end(self) -> Result<(), postcard::Error> {
    Ok(())
  }
}
#[doc(hidden)]
#[inline]
pub fn encode_into_bounded<T: Serialize + ?Sized>(value: &T, buf: &mut Vec<u8>, max_bytes: usize) -> Result<(), GuestError> {
  buf.clear();
  let mut overflow_size = None;
  let mut ser = PresizingPostcardSerializer { inner: postcard::Serializer { output: BoundedMutVec { buf, limit: max_bytes, overflow_size: &mut overflow_size } } };
  match value.serialize(&mut ser) {
    Ok(()) => Ok(()),
    Err(postcard::Error::SerializeBufferFull) => {
      buf.clear();
      Err(overflow_size.map_or(GuestError::Postcard(postcard::Error::SerializeBufferFull), |size| GuestError::PayloadTooLarge { size, limit: max_bytes }))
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
  let mut buf = Vec::new();
  encode_into_bounded(value, &mut buf, max_bytes)?;
  Ok(buf)
}
/// Zero-copy bounded decoder for borrowed postcard structs.
/// Enforces `max_bytes`, `DEFAULT_MAX_WIRE_DEPTH`, and rejects trailing unread bytes identically to [`decode_bounded`].
#[doc(hidden)]
#[inline]
pub fn decode_bounded_borrowed<'a, T: serde::Deserialize<'a>>(bytes: &'a [u8], max_bytes: usize) -> Result<T, GuestError> {
  cordis_integrity::codec::decode_postcard_borrowed_with_limits(bytes, max_bytes, DEFAULT_MAX_WIRE_DEPTH).map_err(GuestError::from)
}
#[inline]
pub fn decode_bounded_with_depth<T: DeserializeOwned>(bytes: &[u8], max_bytes: usize, max_depth: usize) -> Result<T, GuestError> {
  cordis_integrity::codec::decode_postcard_with_limits(bytes, max_bytes, max_depth).map_err(GuestError::from)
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
