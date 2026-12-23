//! `#![no_std]` + `alloc` binary `postcard` wire protocol DTOs, `SERVICE_*` constants,
//! and bounded codec shared by `cordis-package-wasm` and `cordis-package-sdk` (`cordis:plugin@1.0.0`).

pub use services::logger::HostLogLevel;

pub mod codec {
  use alloc::format;
  use alloc::string::String;
  use alloc::vec::Vec;
  use core::cell::Cell;
  use core::fmt;
  use postcard::ser_flavors::Flavor;
  use serde::Serialize;
  use serde::de::{self, DeserializeOwned, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor};

  pub const DEFAULT_MAX_WIRE_PAYLOAD_BYTES: usize = 1024 * 1024;
  pub const MAX_WIRE_PAYLOAD_BYTES: usize = DEFAULT_MAX_WIRE_PAYLOAD_BYTES;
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

  impl From<GuestError> for String {
    fn from(err: GuestError) -> Self {
      format!("{err}")
    }
  }

  #[doc(hidden)]
  pub const INITIAL_ENCODE_CAPACITY: usize = 256;

  struct BoundedMutVec<'a> {
    buf: &'a mut Vec<u8>,
    limit: usize,
    overflow_size: &'a mut Option<usize>,
  }

  impl Flavor for BoundedMutVec<'_> {
    type Output = ();

    fn try_push(&mut self, data: u8) -> Result<(), postcard::Error> {
      let next_len = self.buf.len().saturating_add(1);
      if next_len > self.limit {
        *self.overflow_size = Some(next_len);
        return Err(postcard::Error::SerializeBufferFull);
      }
      self.buf.push(data);
      Ok(())
    }

    fn try_extend(&mut self, data: &[u8]) -> Result<(), postcard::Error> {
      let next_len = self.buf.len().saturating_add(data.len());
      if next_len > self.limit {
        *self.overflow_size = Some(next_len);
        return Err(postcard::Error::SerializeBufferFull);
      }
      self.buf.extend_from_slice(data);
      Ok(())
    }

    fn finalize(self) -> Result<Self::Output, postcard::Error> {
      Ok(())
    }
  }

  #[doc(hidden)]
  pub fn encode_into_bounded<T: Serialize + ?Sized>(value: &T, buf: &mut Vec<u8>, max_bytes: usize) -> Result<(), GuestError> {
    buf.clear();
    let mut overflow_size = None;
    let flavor = BoundedMutVec { buf, limit: max_bytes, overflow_size: &mut overflow_size };
    match postcard::serialize_with_flavor(value, flavor) {
      Ok(()) => Ok(()),
      Err(postcard::Error::SerializeBufferFull) => {
        buf.clear();
        if let Some(size) = overflow_size { Err(GuestError::PayloadTooLarge { size, limit: max_bytes }) } else { Err(GuestError::Postcard(postcard::Error::SerializeBufferFull)) }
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
  /// let bytes = encode_bounded(&42u32, 16).unwrap();
  /// assert_eq!(decode_bounded::<u32>(&bytes, 16).unwrap(), 42);
  /// assert!(matches!(
  ///     encode_bounded(&[0u8; 32][..], 8),
  ///     Err(GuestError::PayloadTooLarge { limit: 8, .. })
  /// ));
  /// ```
  pub fn encode_bounded<T: Serialize + ?Sized>(value: &T, max_bytes: usize) -> Result<Vec<u8>, GuestError> {
    let mut buf = Vec::with_capacity(INITIAL_ENCODE_CAPACITY.min(max_bytes));
    encode_into_bounded(value, &mut buf, max_bytes)?;
    Ok(buf)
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
        return Err(de::Error::custom("wire nesting depth exceeded"));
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

  pub fn decode_bounded_with_depth<T: DeserializeOwned>(bytes: &[u8], max_bytes: usize, max_depth: usize) -> Result<T, GuestError> {
    if bytes.len() > max_bytes {
      return Err(GuestError::PayloadTooLarge { size: bytes.len(), limit: max_bytes });
    }
    let mut inner = postcard::Deserializer::from_bytes(bytes);
    let state = DepthState(Cell::new(0), max_depth, Cell::new(false));
    let value = T::deserialize(DepthWrap(&mut inner, &state)).map_err(|err| if state.2.get() { GuestError::DepthExceeded { max: max_depth } } else { GuestError::from(err) })?;
    let trailing = inner.finalize().map_err(GuestError::from)?;
    if !trailing.is_empty() {
      return Err(GuestError::TrailingBytes { remaining: trailing.len() });
    }
    Ok(value)
  }

  pub fn decode_bounded<T: DeserializeOwned>(bytes: &[u8], max_bytes: usize) -> Result<T, GuestError> {
    decode_bounded_with_depth(bytes, max_bytes, DEFAULT_MAX_WIRE_DEPTH)
  }

  pub fn encode<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, GuestError> {
    encode_bounded(value, DEFAULT_MAX_WIRE_PAYLOAD_BYTES)
  }

  pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, GuestError> {
    decode_bounded(bytes, DEFAULT_MAX_WIRE_PAYLOAD_BYTES)
  }
}

pub mod config {
  use crate::wire::codec::GuestError;
  use alloc::collections::BTreeMap;
  use alloc::format;
  use alloc::string::String;
  use alloc::vec::Vec;
  use serde::de::{self, DeserializeOwned, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor};
  use serde::{Deserialize, Serialize};

  /// Maximum nesting depth permitted when deserializing [`WasmConfigEntry`] trees.
  pub const MAX_CONFIG_DECODE_DEPTH: usize = 32;

  /// Named object field referencing an indexed node inside [`WasmConfigEntry::nodes`].
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct WasmConfigField {
    pub key: String,
    pub node: u32,
  }

  /// Top-level configuration entry passed to `guest.apply` as `Vec<WasmConfigEntry>`.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct WasmConfigEntry {
    pub key: String,
    pub value: WasmConfigValue,
    pub nodes: Vec<WasmConfigValue>,
  }

  /// Indexed configuration value node used by [`WasmConfigEntry`].
  #[derive(Debug, Clone, Serialize, Deserialize)]
  pub enum WasmConfigValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Array(Vec<u32>),
    Object(Vec<WasmConfigField>),
  }

  impl PartialEq for WasmConfigValue {
    fn eq(&self, other: &Self) -> bool {
      match (self, other) {
        (Self::Null, Self::Null) => true,
        (Self::Bool(a), Self::Bool(b)) => a == b,
        (Self::Int(a), Self::Int(b)) => a == b,
        (Self::Float(a), Self::Float(b)) => a.to_bits() == b.to_bits(),
        (Self::String(a), Self::String(b)) => a == b,
        (Self::Array(a), Self::Array(b)) => a == b,
        (Self::Object(a), Self::Object(b)) => a == b,
        _ => false,
      }
    }
  }

  impl Eq for WasmConfigValue {}

  /// Looks up the first string value with the given `key` in a [`WasmConfigEntry`] slice.
  pub fn config_entry_str<'a>(entries: &'a [WasmConfigEntry], key: &str) -> Option<&'a str> {
    entries.iter().find_map(|entry| {
      if entry.key == key
        && let WasmConfigValue::String(ref value) = entry.value
      {
        Some(value.as_str())
      } else {
        None
      }
    })
  }

  /// Deserializes a typed plugin configuration `T` from a slice of [`WasmConfigEntry`] items.
  ///
  /// Empty slices deserialize as an empty map (supporting `#[serde(default)]` structs) or unit `()`.
  /// Node indices and nesting depth are strictly bounds-checked, returning [`GuestError::ConfigDecode`] on error.
  pub fn decode_config_entries<T: DeserializeOwned>(entries: &[WasmConfigEntry]) -> Result<T, GuestError> {
    T::deserialize(ConfigEntriesDeserializer { entries })
  }

  fn resolve_node(nodes: &[WasmConfigValue], idx: u32) -> Result<&WasmConfigValue, GuestError> {
    let index = usize::try_from(idx).map_err(|_| GuestError::ConfigDecode(format!("config node index {idx} out of bounds (len {})", nodes.len())))?;
    nodes.get(index).ok_or_else(|| GuestError::ConfigDecode(format!("config node index {idx} out of bounds (len {})", nodes.len())))
  }

  struct ConfigEntriesDeserializer<'a> {
    entries: &'a [WasmConfigEntry],
  }

  impl<'de> Deserializer<'de> for ConfigEntriesDeserializer<'_> {
    type Error = GuestError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      visitor.visit_map(EntriesMapAccess { entries: self.entries, pending: None })
    }

    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      if self.entries.is_empty() {
        visitor.visit_unit()
      } else {
        Err(GuestError::ConfigDecode(format!("expected empty config for unit type, got {} entr{}", self.entries.len(), if self.entries.len() == 1 { "y" } else { "ies" })))
      }
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Self::Error> {
      self.deserialize_unit(visitor)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      if self.entries.is_empty() { visitor.visit_none() } else { visitor.visit_some(self) }
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Self::Error> {
      visitor.visit_newtype_struct(self)
    }

    serde::forward_to_deserialize_any! {
      bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
      bytes byte_buf seq tuple tuple_struct map struct enum identifier ignored_any
    }
  }

  struct EntriesMapAccess<'a> {
    entries: &'a [WasmConfigEntry],
    pending: Option<(&'a WasmConfigValue, &'a [WasmConfigValue])>,
  }

  impl<'de> MapAccess<'de> for EntriesMapAccess<'_> {
    type Error = GuestError;

    fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error> {
      let Some((entry, rest)) = self.entries.split_first() else {
        return Ok(None);
      };
      self.entries = rest;
      self.pending = Some((&entry.value, &entry.nodes));
      seed.deserialize(de::value::StrDeserializer::<GuestError>::new(&entry.key)).map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Self::Error> {
      let (value, nodes) = self.pending.take().ok_or_else(|| GuestError::ConfigDecode(String::from("config entry value requested without key")))?;
      seed.deserialize(ConfigValueDeserializer::new(value, nodes, 0)?)
    }

    fn size_hint(&self) -> Option<usize> {
      Some(self.entries.len())
    }
  }

  struct ConfigValueDeserializer<'a> {
    value: &'a WasmConfigValue,
    nodes: &'a [WasmConfigValue],
    depth: usize,
  }

  impl<'a> ConfigValueDeserializer<'a> {
    fn new(value: &'a WasmConfigValue, nodes: &'a [WasmConfigValue], depth: usize) -> Result<Self, GuestError> {
      if depth > MAX_CONFIG_DECODE_DEPTH {
        return Err(GuestError::ConfigDecode(format!("config nesting depth exceeds maximum ({MAX_CONFIG_DECODE_DEPTH})")));
      }
      Ok(Self { value, nodes, depth })
    }
  }

  impl<'de> Deserializer<'de> for ConfigValueDeserializer<'_> {
    type Error = GuestError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      match self.value {
        WasmConfigValue::Null => visitor.visit_unit(),
        WasmConfigValue::Bool(b) => visitor.visit_bool(*b),
        WasmConfigValue::Int(i) => visitor.visit_i64(*i),
        WasmConfigValue::Float(f) => visitor.visit_f64(*f),
        WasmConfigValue::String(s) => visitor.visit_str(s),
        WasmConfigValue::Array(indices) => visitor.visit_seq(ArraySeqAccess { indices, nodes: self.nodes, depth: self.depth + 1 }),
        WasmConfigValue::Object(fields) => visitor.visit_map(ObjectMapAccess { fields, nodes: self.nodes, depth: self.depth + 1, pending: None }),
      }
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      match self.value {
        WasmConfigValue::Null => visitor.visit_none(),
        _ => visitor.visit_some(self),
      }
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Self::Error> {
      visitor.visit_newtype_struct(self)
    }

    fn deserialize_enum<V: Visitor<'de>>(self, _name: &'static str, _variants: &'static [&'static str], visitor: V) -> Result<V::Value, Self::Error> {
      match self.value {
        WasmConfigValue::String(s) => visitor.visit_enum(de::value::StrDeserializer::<GuestError>::new(s)),
        WasmConfigValue::Object(fields) if fields.len() == 1 => {
          let field = &fields[0];
          let node = resolve_node(self.nodes, field.node)?;
          let payload = ConfigValueDeserializer::new(node, self.nodes, self.depth + 1)?;
          visitor.visit_enum(SingleFieldEnumAccess { variant: &field.key, payload })
        }
        _ => Err(GuestError::ConfigDecode(String::from("expected string or single-entry object for enum"))),
      }
    }

    serde::forward_to_deserialize_any! {
      bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
      bytes byte_buf unit unit_struct seq tuple tuple_struct map struct identifier ignored_any
    }
  }

  struct ArraySeqAccess<'a> {
    indices: &'a [u32],
    nodes: &'a [WasmConfigValue],
    depth: usize,
  }

  impl<'de> SeqAccess<'de> for ArraySeqAccess<'_> {
    type Error = GuestError;

    fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error> {
      let Some((&node_idx, rest)) = self.indices.split_first() else {
        return Ok(None);
      };
      self.indices = rest;
      let node = resolve_node(self.nodes, node_idx)?;
      seed.deserialize(ConfigValueDeserializer::new(node, self.nodes, self.depth)?).map(Some)
    }

    fn size_hint(&self) -> Option<usize> {
      Some(self.indices.len())
    }
  }

  struct ObjectMapAccess<'a> {
    fields: &'a [WasmConfigField],
    nodes: &'a [WasmConfigValue],
    depth: usize,
    pending: Option<u32>,
  }

  impl<'de> MapAccess<'de> for ObjectMapAccess<'_> {
    type Error = GuestError;

    fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error> {
      let Some((field, rest)) = self.fields.split_first() else {
        return Ok(None);
      };
      self.fields = rest;
      self.pending = Some(field.node);
      seed.deserialize(de::value::StrDeserializer::<GuestError>::new(&field.key)).map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Self::Error> {
      let node_idx = self.pending.take().ok_or_else(|| GuestError::ConfigDecode(String::from("config object value requested without key")))?;
      let node = resolve_node(self.nodes, node_idx)?;
      seed.deserialize(ConfigValueDeserializer::new(node, self.nodes, self.depth)?)
    }

    fn size_hint(&self) -> Option<usize> {
      Some(self.fields.len())
    }
  }

  struct SingleFieldEnumAccess<'a> {
    variant: &'a str,
    payload: ConfigValueDeserializer<'a>,
  }

  impl<'a, 'de> EnumAccess<'de> for SingleFieldEnumAccess<'a> {
    type Error = GuestError;
    type Variant = ConfigValueDeserializer<'a>;

    fn variant_seed<V: DeserializeSeed<'de>>(self, seed: V) -> Result<(V::Value, Self::Variant), Self::Error> {
      let variant = seed.deserialize(de::value::StrDeserializer::<GuestError>::new(self.variant))?;
      Ok((variant, self.payload))
    }
  }

  impl<'de> VariantAccess<'de> for ConfigValueDeserializer<'_> {
    type Error = GuestError;

    fn unit_variant(self) -> Result<(), Self::Error> {
      match self.value {
        WasmConfigValue::Null => Ok(()),
        _ => Err(GuestError::ConfigDecode(String::from("expected null for unit enum variant"))),
      }
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, seed: T) -> Result<T::Value, Self::Error> {
      seed.deserialize(self)
    }

    fn tuple_variant<V: Visitor<'de>>(self, _len: usize, visitor: V) -> Result<V::Value, Self::Error> {
      self.deserialize_seq(visitor)
    }

    fn struct_variant<V: Visitor<'de>>(self, _fields: &'static [&'static str], visitor: V) -> Result<V::Value, Self::Error> {
      self.deserialize_map(visitor)
    }
  }

  /// `#![no_std]` + `alloc` configuration value wire-compatible with `cordis_spec::ConfigValue`.
  #[derive(Debug, Clone, Default, Serialize, Deserialize)]
  pub enum WireConfigValue {
    #[default]
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Array(Vec<WireConfigValue>),
    Object(Vec<(String, WireConfigValue)>),
  }

  impl PartialEq for WireConfigValue {
    fn eq(&self, other: &Self) -> bool {
      match (self, other) {
        (Self::Null, Self::Null) => true,
        (Self::Bool(a), Self::Bool(b)) => a == b,
        (Self::Int(a), Self::Int(b)) => a == b,
        (Self::Float(a), Self::Float(b)) => a.to_bits() == b.to_bits(),
        (Self::String(a), Self::String(b)) => a == b,
        (Self::Array(a), Self::Array(b)) => a == b,
        (Self::Object(a), Self::Object(b)) => a == b,
        _ => false,
      }
    }
  }

  impl Eq for WireConfigValue {}

  /// Supported scalar/structural field types in a plugin [`ConfigSchema`].
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(rename_all = "lowercase")]
  pub enum ConfigFieldType {
    #[serde(alias = "str")]
    String,
    #[serde(alias = "integer", alias = "i64")]
    Int,
    #[serde(alias = "f64")]
    Float,
    #[serde(alias = "num")]
    Number,
    #[serde(alias = "boolean")]
    Bool,
    #[serde(alias = "list")]
    Array,
    #[serde(alias = "map")]
    Object,
    Any,
  }

  impl ConfigFieldType {
    pub fn parse(raw: &str) -> Option<Self> {
      match raw.trim().to_ascii_lowercase().as_str() {
        "string" | "str" => Some(Self::String),
        "int" | "integer" | "i64" => Some(Self::Int),
        "float" | "f64" => Some(Self::Float),
        "number" | "num" => Some(Self::Number),
        "bool" | "boolean" => Some(Self::Bool),
        "array" | "list" => Some(Self::Array),
        "object" | "map" => Some(Self::Object),
        "any" => Some(Self::Any),
        _ => None,
      }
    }

    pub const fn as_str(self) -> &'static str {
      match self {
        Self::String => "string",
        Self::Int => "int",
        Self::Float => "float",
        Self::Number => "number",
        Self::Bool => "bool",
        Self::Array => "array",
        Self::Object => "object",
        Self::Any => "any",
      }
    }
  }

  /// Per-field type, requirement, secret, and default specification inside [`ConfigSchema`].
  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  #[serde(bound(deserialize = "V: Deserialize<'de>"))]
  pub struct ConfigFieldSchema<V = WireConfigValue> {
    #[serde(rename = "type")]
    pub field_type: ConfigFieldType,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub secret: bool,
    #[serde(default)]
    pub default: Option<V>,
  }

  impl<V: PartialEq> Eq for ConfigFieldSchema<V> {}

  impl<V> ConfigFieldSchema<V> {
    pub const fn optional(field_type: ConfigFieldType) -> Self {
      Self { field_type, required: false, secret: false, default: None }
    }

    pub const fn required(field_type: ConfigFieldType) -> Self {
      Self { field_type, required: true, secret: false, default: None }
    }

    pub const fn with_secret(mut self, secret: bool) -> Self {
      self.secret = secret;
      self
    }

    pub fn with_default(mut self, default: V) -> Self {
      self.default = Some(default);
      self
    }
  }

  /// Declarative typed configuration schema shared across host manifests and `#![no_std]` guest SDK.
  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  #[serde(bound(deserialize = "V: Deserialize<'de>"))]
  pub struct ConfigSchema<V = WireConfigValue> {
    #[serde(default)]
    pub fields: BTreeMap<String, ConfigFieldSchema<V>>,
    #[serde(default)]
    pub strict: bool,
  }

  impl<V: PartialEq> Eq for ConfigSchema<V> {}

  impl<V> Default for ConfigSchema<V> {
    fn default() -> Self {
      Self { fields: BTreeMap::new(), strict: false }
    }
  }

  impl<V> ConfigSchema<V> {
    pub fn new() -> Self {
      Self::default()
    }

    pub fn with_field(mut self, name: impl Into<String>, field_type: ConfigFieldType, required: bool) -> Self {
      self.fields.insert(name.into(), ConfigFieldSchema { field_type, required, secret: false, default: None });
      self
    }

    pub fn with_strict(mut self, strict: bool) -> Self {
      self.strict = strict;
      self
    }
  }
}

pub mod fs {
  use alloc::string::String;
  use alloc::vec::Vec;
  use serde::{Deserialize, Serialize};

  #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
  #[serde(rename_all = "lowercase")]
  pub enum EntryType {
    File,
    Directory,
    Symlink,
    Other,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct Stats {
    pub entry_type: EntryType,
    pub size: u64,
    pub mtime_ms: i64,
    pub mode: Option<u32>,
    pub ino: Option<u64>,
    pub dev: Option<u64>,
    pub version: Option<String>,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct DirEntry {
    pub name: String,
    pub entry_type: EntryType,
  }

  #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
  pub enum WatchEventKind {
    Create,
    Modify,
    Remove,
    Any,
    CreateDir,
    RemoveDir,
  }

  impl WatchEventKind {
    pub const fn is_dir(self) -> bool {
      matches!(self, Self::CreateDir | Self::RemoveDir)
    }

    pub const fn is_file(self) -> bool {
      !self.is_dir()
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
  pub struct WatchEvent {
    pub path: String,
    pub kind: WatchEventKind,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct MkdirRequest {
    pub path: String,
    pub recursive: bool,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct RemoveRequest {
    pub path: String,
    pub recursive: bool,
    pub force: bool,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct RenameRequest {
    pub from: String,
    pub to: String,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct ReadFileRequest {
    pub path: String,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct ReadFileResponse {
    pub data: Vec<u8>,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct WriteFileRequest {
    pub path: String,
    pub data: Vec<u8>,
  }

  pub type StatRequest = ReadFileRequest;
  pub type ReadDirRequest = ReadFileRequest;

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct ReadDirResponse {
    pub entries: Vec<DirEntry>,
  }
}

/// Shared `postcard` wire DTOs and `SERVICE_*` constants for built-in Cordis host services.
pub mod services {
  pub const SERVICE_FS: &str = "fs";
  pub const SERVICE_HTTP: &str = "http";
  pub const SERVICE_TIMER: &str = "timer";
  pub const SERVICE_LOGGER: &str = "logger";
  pub const SERVICE_ENV: &str = "env";
  pub const SERVICE_SERVER: &str = "server";
  pub const SERVICE_SSR: &str = "ssr";
  pub const SERVICE_KV: &str = "kv";
  pub const SERVICE_VARIABLES: &str = "variables";

  pub mod http {
    use super::server::POSTCARD_CONTENT_TYPE;
    use crate::wire::codec::GuestError;
    use alloc::string::{String, ToString};
    use alloc::vec::Vec;
    use core::str::Utf8Error;
    use serde::{Deserialize, Serialize, de::DeserializeOwned};

    /// Returns `true` if `s` is a valid non-empty RFC 9110 HTTP token (`1*tchar`).
    #[inline]
    pub fn is_valid_http_token(s: &str) -> bool {
      !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'))
    }

    /// Returns `true` if `s` is a valid HTTP header value free of CR (`\r`), LF (`\n`), and NUL (`\0`) bytes.
    #[inline]
    pub fn is_valid_http_header_value(s: &str) -> bool {
      !s.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0'))
    }

    /// Validates all `(name, value)` HTTP headers in O(n) with zero heap allocations,
    /// rejecting invalid RFC 9110 header names and CR (`\r`), LF (`\n`), or NUL (`\0`) bytes.
    #[inline]
    pub fn validate_http_headers(headers: &[(String, String)]) -> Result<(), &'static str> {
      for (name, value) in headers {
        if !is_valid_http_token(name) {
          return Err("invalid HTTP header name");
        }
        if !is_valid_http_header_value(value) {
          return Err("invalid HTTP header value");
        }
      }
      Ok(())
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct HttpRequest {
      pub method: String,
      pub url: String,
      pub headers: Vec<(String, String)>,
      pub body: Vec<u8>,
      pub timeout_ms: Option<u64>,
    }

    macro_rules! http_method_ctors {
      ($($fn_name:ident => $method:literal),* $(,)?) => {
        $(
          pub fn $fn_name(url: impl Into<String>) -> Self {
            Self::new($method, url)
          }
        )*
      };
    }

    impl HttpRequest {
      pub fn new(method: impl Into<String>, url: impl Into<String>) -> Self {
        Self { method: method.into(), url: url.into(), headers: Vec::new(), body: Vec::new(), timeout_ms: None }
      }

      http_method_ctors!(get => "GET", post => "POST", put => "PUT", patch => "PATCH", delete => "DELETE", head => "HEAD");

      pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
      }

      pub fn headers<I, K, V>(mut self, headers: I) -> Self
      where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
      {
        self.headers.extend(headers.into_iter().map(|(k, v)| (k.into(), v.into())));
        self
      }

      pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
      }

      pub fn body_text(mut self, body: impl Into<String>) -> Self {
        self.body = body.into().into_bytes();
        self
      }

      pub fn body_postcard<T: Serialize + ?Sized>(mut self, value: &T) -> Result<Self, GuestError> {
        self.body = crate::wire::codec::encode(value)?;
        if !self.headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("content-type")) {
          self.headers.push(("content-type".to_string(), POSTCARD_CONTENT_TYPE.to_string()));
        }
        Ok(self)
      }

      pub fn timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = Some(timeout_ms);
        self
      }

      #[inline]
      pub fn validate_headers(&self) -> Result<(), &'static str> {
        validate_http_headers(&self.headers)
      }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct HttpResponse {
      pub status: u16,
      pub headers: Vec<(String, String)>,
      pub body: Vec<u8>,
    }

    impl HttpResponse {
      pub const fn is_success(&self) -> bool {
        self.status >= 200 && self.status < 300
      }

      pub const fn is_client_error(&self) -> bool {
        self.status >= 400 && self.status < 500
      }

      pub const fn is_server_error(&self) -> bool {
        self.status >= 500 && self.status < 600
      }

      pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
      }

      pub fn text(&self) -> Result<&str, Utf8Error> {
        core::str::from_utf8(&self.body)
      }

      pub fn postcard<T: DeserializeOwned>(&self) -> Result<T, GuestError> {
        crate::wire::codec::decode(&self.body)
      }

      #[inline]
      pub fn validate_headers(&self) -> Result<(), &'static str> {
        validate_http_headers(&self.headers)
      }
    }

    pub type HttpStreamOpenRequest = HttpRequest;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct HttpStreamOpenResponse {
      pub stream_id: u64,
      pub status: u16,
      pub headers: Vec<(String, String)>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct HttpStreamReadRequest {
      pub stream_id: u64,
      pub max_bytes: Option<usize>,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct HttpStreamReadResponse {
      pub chunk: Vec<u8>,
      pub eof: bool,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct HttpStreamCloseRequest {
      pub stream_id: u64,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct HttpStreamCloseResponse {
      pub closed: bool,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct HttpStreamRequestOpenRequest {
      pub method: String,
      pub url: String,
      pub headers: Vec<(String, String)>,
      pub timeout_ms: Option<u64>,
    }

    impl HttpStreamRequestOpenRequest {
      pub fn new(method: impl Into<String>, url: impl Into<String>) -> Self {
        Self { method: method.into(), url: url.into(), headers: Vec::new(), timeout_ms: None }
      }

      http_method_ctors!(get => "GET", post => "POST", put => "PUT", patch => "PATCH", delete => "DELETE", head => "HEAD");

      pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
      }

      pub fn headers<I, K, V>(mut self, headers: I) -> Self
      where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
      {
        self.headers.extend(headers.into_iter().map(|(k, v)| (k.into(), v.into())));
        self
      }

      pub fn timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = Some(timeout_ms);
        self
      }

      #[inline]
      pub fn validate_headers(&self) -> Result<(), &'static str> {
        validate_http_headers(&self.headers)
      }
    }

    pub type HttpStreamRequestOpenResponse = HttpStreamCloseRequest;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct HttpStreamWriteRequest {
      pub stream_id: u64,
      pub chunk: Vec<u8>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct HttpStreamWriteResponse {
      pub written: usize,
    }

    pub type HttpStreamFinishRequest = HttpStreamCloseRequest;
  }

  pub mod server {
    use crate::wire::codec::GuestError;
    use alloc::collections::BTreeMap;
    use alloc::string::{String, ToString};
    use alloc::vec::Vec;
    use core::str::Utf8Error;
    use serde::{Deserialize, Serialize, de::DeserializeOwned};

    pub const POSTCARD_CONTENT_TYPE: &str = "application/x-postcard";

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RegisterRouteRequest {
      pub method: String,
      pub path: String,
      pub event_name: String,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RegisterRouteResponse {
      pub route_id: u64,
    }

    pub type UnregisterRouteRequest = RegisterRouteResponse;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct UnregisterRouteResponse {
      pub removed: bool,
    }

    fn encode_validated_postcard<T: Serialize>(v: &T, valid: Result<(), &'static str>) -> Result<Vec<u8>, postcard::Error> {
      valid.map_err(|_| postcard::Error::SerdeSerCustom)?;
      postcard::to_allocvec(v)
    }

    fn encode_validated_postcard_bounded<T: Serialize>(v: &T, valid: Result<(), &'static str>) -> Result<Vec<u8>, GuestError> {
      valid.map_err(|_| GuestError::Postcard(postcard::Error::SerdeSerCustom))?;
      crate::wire::codec::encode(v)
    }

    fn decode_validated_postcard_bounded<T: DeserializeOwned>(bytes: &[u8], validate: impl FnOnce(&T) -> Result<(), &'static str>) -> Result<T, GuestError> {
      let value: T = crate::wire::codec::decode(bytes)?;
      validate(&value).map_err(|_| GuestError::Postcard(postcard::Error::DeserializeBadEncoding))?;
      Ok(value)
    }

    fn decode_validated_postcard<T: DeserializeOwned>(bytes: &[u8], validate: impl FnOnce(&T) -> Result<(), &'static str>) -> Result<T, postcard::Error> {
      decode_validated_postcard_bounded(bytes, validate).map_err(|err| match err {
        GuestError::Postcard(e) => e,
        _ => postcard::Error::DeserializeBadEncoding,
      })
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct HttpRequestEnvelope {
      pub method: String,
      pub url: String,
      pub path: String,
      pub query: Vec<(String, String)>,
      pub headers: Vec<(String, String)>,
      pub params: BTreeMap<String, String>,
      pub body: Vec<u8>,
    }

    impl HttpRequestEnvelope {
      pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
      }

      pub fn query_param(&self, name: &str) -> Option<&str> {
        self.query.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
      }

      pub fn param(&self, name: &str) -> Option<&str> {
        self.params.get(name).map(String::as_str)
      }

      pub fn text(&self) -> Result<&str, Utf8Error> {
        core::str::from_utf8(&self.body)
      }

      pub fn postcard<T: DeserializeOwned>(&self) -> Result<T, GuestError> {
        crate::wire::codec::decode(&self.body)
      }

      #[inline]
      pub fn validate_headers(&self) -> Result<(), &'static str> {
        super::http::validate_http_headers(&self.headers)
      }

      pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        encode_validated_postcard(self, self.validate_headers())
      }

      pub fn to_postcard_bounded(&self) -> Result<Vec<u8>, GuestError> {
        encode_validated_postcard_bounded(self, self.validate_headers())
      }

      pub fn from_postcard_bounded(bytes: &[u8]) -> Result<Self, GuestError> {
        decode_validated_postcard_bounded(bytes, Self::validate_headers)
      }

      pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        decode_validated_postcard(bytes, Self::validate_headers)
      }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct HttpResponseEnvelope {
      pub status: u16,
      pub status_text: String,
      pub headers: Vec<(String, String)>,
      pub body: Vec<u8>,
    }

    impl HttpResponseEnvelope {
      pub fn new(status: u16, body: Vec<u8>) -> Self {
        Self { status, status_text: String::new(), headers: alloc::vec![("content-type".to_string(), POSTCARD_CONTENT_TYPE.to_string())], body }
      }

      pub fn ok(body: impl Into<Vec<u8>>) -> Self {
        Self::new(200, body.into())
      }

      pub fn created(body: impl Into<Vec<u8>>) -> Self {
        Self::new(201, body.into())
      }

      pub fn no_content() -> Self {
        Self { status: 204, status_text: String::new(), headers: Vec::new(), body: Vec::new() }
      }

      pub fn bad_request(message: impl Into<String>) -> Self {
        Self::text(message).status(400)
      }

      pub fn not_found(message: impl Into<String>) -> Self {
        Self::text(message).status(404)
      }

      pub fn internal_error(message: impl Into<String>) -> Self {
        Self::text(message).status(500)
      }

      pub fn status(mut self, status: u16) -> Self {
        self.status = status;
        self
      }

      pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
      }

      pub fn ok_postcard<T: Serialize + ?Sized>(value: &T) -> Result<Self, postcard::Error> {
        Ok(Self::new(200, postcard::to_allocvec(value)?))
      }

      pub fn text(body: impl Into<String>) -> Self {
        Self { status: 200, status_text: String::new(), headers: alloc::vec![("content-type".to_string(), "text/plain;charset=UTF-8".to_string())], body: body.into().into_bytes() }
      }

      #[inline]
      pub fn validate_headers(&self) -> Result<(), &'static str> {
        if !super::http::is_valid_http_header_value(&self.status_text) {
          return Err("invalid HTTP status text");
        }
        super::http::validate_http_headers(&self.headers)
      }

      pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        encode_validated_postcard(self, self.validate_headers())
      }

      pub fn to_postcard_bounded(&self) -> Result<Vec<u8>, GuestError> {
        encode_validated_postcard_bounded(self, self.validate_headers())
      }

      pub fn from_postcard_bounded(bytes: &[u8]) -> Result<Self, GuestError> {
        decode_validated_postcard_bounded(bytes, Self::validate_headers)
      }

      pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        decode_validated_postcard(bytes, Self::validate_headers)
      }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct HttpStreamRouteResponse {
      pub status: u16,
      pub status_text: String,
      pub headers: Vec<(String, String)>,
      pub stream_id: u64,
      pub initial_chunk: Vec<u8>,
      pub eof: bool,
    }

    impl HttpStreamRouteResponse {
      pub fn new(status: u16, stream_id: u64) -> Self {
        Self { status, status_text: String::new(), headers: Vec::new(), stream_id, initial_chunk: Vec::new(), eof: false }
      }

      pub fn ok(stream_id: u64) -> Self {
        Self::new(200, stream_id)
      }

      pub fn sse(stream_id: u64) -> Self {
        Self::ok(stream_id).header("content-type", "text/event-stream; charset=utf-8").header("cache-control", "no-cache")
      }

      pub fn status(mut self, status: u16) -> Self {
        self.status = status;
        self
      }

      pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
      }

      pub fn initial_chunk(mut self, chunk: impl Into<Vec<u8>>) -> Self {
        self.initial_chunk = chunk.into();
        self
      }

      pub fn eof(mut self, eof: bool) -> Self {
        self.eof = eof;
        self
      }

      #[inline]
      pub fn validate_headers(&self) -> Result<(), &'static str> {
        if !super::http::is_valid_http_header_value(&self.status_text) {
          return Err("invalid HTTP status text");
        }
        super::http::validate_http_headers(&self.headers)
      }
    }

    pub type HttpStreamChunkRequest = super::http::HttpStreamReadRequest;
    pub type HttpStreamChunkResponse = super::http::HttpStreamReadResponse;
    pub type HttpStreamRouteCloseRequest = super::http::HttpStreamCloseRequest;
    pub type HttpStreamRouteCloseResponse = super::http::HttpStreamCloseResponse;
  }

  pub mod ssr {
    use alloc::borrow::ToOwned;
    use alloc::collections::BTreeMap;
    use alloc::format;
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::fmt::{self, Write as _};
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub enum HeadElement {
      Meta { name: String, content: String },
      Link { rel: String, href: String },
      Style(String),
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub enum HtmlNode {
      Text(String),
      Element { tag: String, attrs: Vec<(String, String)>, children: Vec<HtmlNode> },
    }

    impl HtmlNode {
      pub fn text(s: impl Into<String>) -> Self {
        Self::Text(s.into())
      }

      pub fn element(tag: impl Into<String>) -> Self {
        Self::Element { tag: tag.into(), attrs: Vec::new(), children: Vec::new() }
      }

      pub fn attr(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        if let Self::Element { ref mut attrs, .. } = self {
          attrs.push((name.into(), value.into()));
        }
        self
      }

      pub fn child(mut self, child: impl Into<Self>) -> Self {
        if let Self::Element { ref mut children, .. } = self {
          children.push(child.into());
        }
        self
      }

      pub fn children(mut self, items: impl IntoIterator<Item = impl Into<Self>>) -> Self {
        if let Self::Element { ref mut children, .. } = self {
          children.extend(items.into_iter().map(Into::into));
        }
        self
      }
    }

    impl From<String> for HtmlNode {
      fn from(s: String) -> Self {
        Self::Text(s)
      }
    }

    impl From<&str> for HtmlNode {
      fn from(s: &str) -> Self {
        Self::Text(s.to_owned())
      }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub enum FragmentBody {
      Text(String),
      Nodes(Vec<HtmlNode>),
      Error(String),
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct FragmentRequest {
      pub slot_id: u64,
      pub plugin: String,
      pub fragment: String,
      pub path: String,
      pub props: Vec<u8>,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct FragmentResponse {
      pub slot_id: u64,
      pub head: Vec<HeadElement>,
      pub body: FragmentBody,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RenderFragmentRequest {
      pub fragment: String,
      pub path: String,
      pub props: Vec<u8>,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RenderFragmentResponse {
      pub head: Vec<HeadElement>,
      pub body: FragmentBody,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RegisterHeadHookRequest {
      pub event_name: String,
      pub priority: i32,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RegisterHeadHookResponse {
      pub hook_id: u64,
    }

    pub type UnregisterHeadHookRequest = RegisterHeadHookResponse;
    pub type UnregisterHeadHookResponse = super::server::UnregisterRouteResponse;

    pub const DEFAULT_MAX_JSON_DEPTH: usize = 128;

    /// Wire-compatible with `cordis_template::TemplateValue` (exact 7-variant order).
    #[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
    pub enum TemplateValue {
      #[default]
      Null,
      Bool(bool),
      Int(i64),
      Float(f64),
      String(String),
      List(Vec<TemplateValue>),
      Map(BTreeMap<String, TemplateValue>),
    }

    impl TemplateValue {
      pub fn to_postcard(&self) -> Result<Vec<u8>, crate::wire::codec::GuestError> {
        crate::wire::codec::encode(self)
      }

      pub fn from_postcard(bytes: &[u8]) -> Result<Self, crate::wire::codec::GuestError> {
        crate::wire::codec::decode(bytes)
      }

      #[cfg(feature = "host")]
      pub fn from_postcard_map(bytes: &[u8]) -> Result<std::collections::HashMap<String, Self>, crate::wire::codec::GuestError> {
        crate::wire::codec::decode(bytes)
      }

      pub fn is_truthy(&self) -> bool {
        match self {
          Self::Null => false,
          Self::Bool(b) => *b,
          Self::Int(n) => *n != 0,
          Self::Float(f) => *f != 0.0 && !f.is_nan(),
          Self::String(s) => !s.is_empty(),
          Self::List(v) => !v.is_empty(),
          Self::Map(m) => !m.is_empty(),
        }
      }

      pub fn to_json_string(&self) -> String {
        let mut out = String::new();
        write_template_value_json(self, 0, &mut out);
        out
      }

      pub fn alloc_weight_capped(&self, limit: usize) -> usize {
        let (mut total, mut st) = (0usize, vec![self]);
        while let Some(node) = st.pop() {
          total = total.saturating_add(match node {
            Self::String(s) => s.len().max(1),
            Self::List(v) => {
              st.extend(v);
              1
            }
            Self::Map(m) => m.iter().fold(1usize, |w, (k, v)| {
              st.push(v);
              w.saturating_add(k.len().max(1))
            }),
            _ => 1,
          });
          if total > limit {
            return total;
          }
        }
        total
      }

      pub const fn type_name(&self) -> &'static str {
        match self {
          Self::Null => "null",
          Self::Bool(_) => "bool",
          Self::Int(_) => "int",
          Self::Float(_) => "float",
          Self::String(_) => "string",
          Self::List(_) => "list",
          Self::Map(_) => "map",
        }
      }
    }

    impl fmt::Display for TemplateValue {
      fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
          Self::Null => Ok(()),
          Self::Bool(b) => f.write_str(if *b { "true" } else { "false" }),
          Self::Int(n) => write!(f, "{n}"),
          Self::Float(fl) => write!(f, "{fl}"),
          Self::String(s) => f.write_str(s),
          _ => f.write_str(&self.to_json_string()),
        }
      }
    }

    fn write_json_str(s: &str, out: &mut String) {
      out.push('"');
      for ch in s.chars() {
        match ch {
          '"' => out.push_str("\\\""),
          '\\' => out.push_str("\\\\"),
          '\x08' => out.push_str("\\b"),
          '\x0c' => out.push_str("\\f"),
          '\n' => out.push_str("\\n"),
          '\r' => out.push_str("\\r"),
          '\t' => out.push_str("\\t"),
          c if (c as u32) < 0x20 => {
            let _ = write!(out, "\\u{:04x}", c as u32);
          }
          c => out.push(c),
        }
      }
      out.push('"');
    }

    fn write_json_f64(f: f64, out: &mut String) {
      if !f.is_finite() {
        out.push_str("null");
        return;
      }
      if f == 0.0 {
        out.push_str(if f.is_sign_negative() { "-0.0" } else { "0.0" });
        return;
      }
      let abs = f.abs();
      if !(1e-4..1e16).contains(&abs) {
        let raw = format!("{f:e}");
        if let Some((mantissa, exp)) = raw.split_once('e') {
          out.push_str(mantissa);
          out.push('e');
          if !exp.starts_with('-') && !exp.starts_with('+') {
            out.push('+');
          }
          out.push_str(exp);
        } else {
          out.push_str(&raw);
        }
      } else {
        let start = out.len();
        let _ = write!(out, "{f}");
        if !out[start..].contains(['.', 'e', 'E']) {
          out.push_str(".0");
        }
      }
    }

    fn write_template_value_json(value: &TemplateValue, depth: usize, out: &mut String) {
      match value {
        TemplateValue::Null => out.push_str("null"),
        TemplateValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        TemplateValue::Int(n) => {
          let _ = write!(out, "{n}");
        }
        TemplateValue::Float(f) => write_json_f64(*f, out),
        TemplateValue::String(s) => write_json_str(s, out),
        TemplateValue::List(_) | TemplateValue::Map(_) if depth >= DEFAULT_MAX_JSON_DEPTH => out.push_str("null"),
        TemplateValue::List(xs) => {
          out.push('[');
          for (idx, x) in xs.iter().enumerate() {
            if idx > 0 {
              out.push(',');
            }
            write_template_value_json(x, depth + 1, out);
          }
          out.push(']');
        }
        TemplateValue::Map(m) => {
          out.push('{');
          for (idx, (k, v)) in m.iter().enumerate() {
            if idx > 0 {
              out.push(',');
            }
            write_json_str(k, out);
            out.push(':');
            write_template_value_json(v, depth + 1, out);
          }
          out.push('}');
        }
      }
    }

    macro_rules! impl_from_template_value {
      ($($src:ty => |$v:ident| $body:expr),* $(,)?) => {
        $(impl From<$src> for TemplateValue { fn from($v: $src) -> Self { $body } })*
      };
    }

    impl_from_template_value!(
      bool => |v| Self::Bool(v),
      i64 => |v| Self::Int(v),
      i32 => |v| Self::Int(i64::from(v)),
      f64 => |v| Self::Float(v),
      String => |v| Self::String(v),
      &str => |v| Self::String(v.to_owned()),
      Vec<TemplateValue> => |v| Self::List(v),
      BTreeMap<String, TemplateValue> => |v| Self::Map(v),
    );

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RenderTemplateRequest {
      pub template_id: String,
      pub props: Vec<u8>,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RenderTemplateResponse {
      pub html: String,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub enum SlotProviderSource {
      Text(String),
      Event(String),
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RegisterSlotProviderRequest {
      pub slot_name: String,
      pub source: SlotProviderSource,
      pub priority: i32,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RegisterSlotProviderResponse {
      pub slot_id: u64,
    }

    pub type UnregisterSlotProviderRequest = RegisterSlotProviderResponse;
    pub type UnregisterSlotProviderResponse = super::server::UnregisterRouteResponse;
  }

  pub mod timer {
    use alloc::string::String;
    use alloc::vec::Vec;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ScheduleTimerRequest {
      pub delay_ms: u64,
      pub event_name: String,
      pub payload: Vec<u8>,
      pub repeat: bool,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ScheduleTimerResponse {
      pub timer_id: u64,
    }

    pub type CancelTimerRequest = ScheduleTimerResponse;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct CancelTimerResponse {
      pub cancelled: bool,
    }

    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub enum ConflictPolicy {
      #[default]
      Reject,
      Replace,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub enum NamedTimerKind {
      Timeout { delay_ms: u64 },
      Interval { delay_ms: u64 },
      Cron { expression: String, utc_offset_secs: i32 },
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct NamedTimerInfo {
      pub name: String,
      pub timer_id: u64,
      pub kind: NamedTimerKind,
      pub next_run_utc_ms: Option<i64>,
      pub paused: bool,
      pub last_run_utc_ms: Option<i64>,
      pub run_count: u64,
      pub skipped_count: u64,
      pub running: bool,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ScheduleCronRequest {
      pub expression: String,
      pub utc_offset_secs: i32,
      pub event_name: String,
      pub payload: Vec<u8>,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ScheduleNamedTimerRequest {
      pub name: String,
      pub kind: NamedTimerKind,
      pub policy: ConflictPolicy,
      pub event_name: String,
      pub payload: Vec<u8>,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct NamedTimerRequest {
      pub name: String,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct PauseNamedTimerResponse {
      pub paused: bool,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ResumeNamedTimerResponse {
      pub resumed: bool,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct GetNamedTimerResponse {
      pub info: Option<NamedTimerInfo>,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ListNamedTimersResponse {
      pub timers: Vec<NamedTimerInfo>,
    }
  }

  pub mod env {
    use alloc::string::String;
    use alloc::vec::Vec;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct EnvGetRequest {
      pub key: String,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct EnvGetResponse {
      pub value: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct EnvListResponse {
      pub keys: Vec<String>,
    }
  }

  pub mod kv {
    use alloc::string::String;
    use alloc::vec::Vec;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct KvGetRequest {
      pub store: String,
      pub key: String,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct KvGetResponse {
      pub value: Option<Vec<u8>>,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct KvSetRequest {
      pub store: String,
      pub key: String,
      pub value: Vec<u8>,
    }

    pub type KvDeleteRequest = KvGetRequest;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct KvDeleteResponse {
      pub deleted: bool,
    }

    pub type KvExistsRequest = KvGetRequest;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct KvExistsResponse {
      pub exists: bool,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct KvListKeysRequest {
      pub store: String,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct KvListKeysPrefixRequest {
      pub store: String,
      pub prefix: String,
    }

    pub type KvListKeysResponse = super::env::EnvListResponse;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct KvSetWithTtlRequest {
      pub store: String,
      pub key: String,
      pub value: Vec<u8>,
      pub ttl_ms: u64,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct KvIncrementRequest {
      pub store: String,
      pub key: String,
      pub delta: i64,
      pub ttl_ms: Option<u64>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct KvIncrementResponse {
      pub value: i64,
    }
  }

  pub mod logger {
    use alloc::string::String;
    use alloc::vec::Vec;
    use serde::{Deserialize, Serialize};

    /// Structured log severity level for `cordis:plugin/host@1.0.0`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    pub enum HostLogLevel {
      Trace,
      Debug,
      Info,
      Warn,
      Error,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
    #[repr(u8)]
    pub enum LogLevel {
      Error = 0,
      Warn = 1,
      Info = 2,
      Debug = 3,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct LogEntry {
      pub level: LogLevel,
      pub target: String,
      pub message: String,
      pub fields: Vec<(String, String)>,
    }
  }

  pub mod variables {
    pub type VariableGetRequest = super::env::EnvGetRequest;
    pub type VariableGetResponse = super::env::EnvGetResponse;
    pub type VariableListKeysResponse = super::env::EnvListResponse;
  }
}
