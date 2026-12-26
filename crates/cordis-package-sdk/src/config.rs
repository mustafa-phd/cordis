//! Configuration value and schema re-exports and bounded-depth serde deserializers.

#[cfg(feature = "runtime")]
use alloc::format;
#[cfg(feature = "runtime")]
use alloc::string::String;
use cordis_integrity::config_de::{ConfigDecodeError, ConfigDecodeOptions, ConfigNode, ConfigNodeKind, deserialize_config_node};
use cordis_package_wasm::wire::codec::GuestError;
#[cfg(feature = "runtime")]
use cordis_package_wasm::wire::codec::{DEFAULT_MAX_WIRE_DEPTH, DEFAULT_MAX_WIRE_PAYLOAD_BYTES};
pub use cordis_package_wasm::wire::config::{ConfigFieldSchema, ConfigFieldType, ConfigSchema, MAX_CONFIG_DECODE_DEPTH, WireConfigValue};
use serde::de::DeserializeOwned;

#[derive(Clone, Copy)]
struct WireConfigNode<'a>(&'a WireConfigValue);

impl<'de> ConfigNode<'de> for WireConfigNode<'de> {
  #[inline]
  fn kind(self) -> ConfigNodeKind<'de> {
    match self.0 {
      WireConfigValue::Null => ConfigNodeKind::Null,
      WireConfigValue::Bool(b) => ConfigNodeKind::Bool(*b),
      WireConfigValue::Int(i) => ConfigNodeKind::Int(*i),
      WireConfigValue::Float(f) => ConfigNodeKind::Float(*f),
      WireConfigValue::String(s) => ConfigNodeKind::String(s.as_str()),
      WireConfigValue::Array(items) => ConfigNodeKind::Array(items.len()),
      WireConfigValue::Object(entries) => ConfigNodeKind::Object(entries.len()),
    }
  }

  #[inline]
  fn array_get(self, index: usize) -> Option<Self> {
    match self.0 {
      WireConfigValue::Array(items) => items.get(index).map(Self),
      _ => None,
    }
  }

  #[inline]
  fn object_get(self, index: usize) -> Option<(&'de str, Self)> {
    match self.0 {
      WireConfigValue::Object(entries) => entries.get(index).map(|(k, v)| (k.as_str(), Self(v))),
      _ => None,
    }
  }
}

/// Deserializes a [`WireConfigValue`] (wire-compatible with `cordis_spec::ConfigValue`)
/// into any `serde::Deserialize` config type `T`, enforcing [`MAX_CONFIG_DECODE_DEPTH`].
pub fn decode_wire_config<T: DeserializeOwned>(value: &WireConfigValue) -> Result<T, GuestError> {
  let opts = ConfigDecodeOptions { check_ignored_depth: true, checked_int_narrowing: true, ..ConfigDecodeOptions::new(MAX_CONFIG_DECODE_DEPTH) };
  deserialize_config_node(WireConfigNode(value), opts).map_err(|err| match err {
    ConfigDecodeError::DepthExceeded { max } => GuestError::DepthExceeded { max },
    ConfigDecodeError::Message(msg) => GuestError::ConfigDecode(msg),
  })
}

// --- Direct single-pass zero-alloc streaming WireConfigValue deserializer ---

#[cfg(feature = "runtime")]
mod streaming {
  use super::*;
  use crate::wire::{WireCursor, WireErr};
  use core::fmt;
  use serde::de::{self, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor};

  #[derive(Debug)]
  enum WireDeErr {
    DepthExceeded(usize),
    Msg(String),
    UnexpectedEnd,
    BadVarint,
    BadUtf8,
    BadTag,
    BadBool,
    OutOfRange,
  }

  impl From<WireErr> for WireDeErr {
    #[inline]
    fn from(err: WireErr) -> Self {
      match err {
        WireErr::UnexpectedEnd => Self::UnexpectedEnd,
        WireErr::BadVarint => Self::BadVarint,
        WireErr::BadUtf8 => Self::BadUtf8,
      }
    }
  }

  impl fmt::Display for WireDeErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      match self {
        Self::DepthExceeded(max) => write!(f, "wire payload nesting depth exceeds limit of {max}"),
        Self::Msg(m) => f.write_str(m),
        Self::UnexpectedEnd => f.write_str("unexpected end of wire config"),
        Self::BadVarint => f.write_str("invalid varint in wire config"),
        Self::BadUtf8 => f.write_str("invalid UTF-8 in wire config"),
        Self::BadTag => f.write_str("invalid wire config discriminant"),
        Self::BadBool => f.write_str("invalid bool in wire config"),
        Self::OutOfRange => f.write_str("integer value out of range for target type"),
      }
    }
  }

  impl core::error::Error for WireDeErr {}

  impl de::Error for WireDeErr {
    fn custom<T: fmt::Display>(msg: T) -> Self {
      Self::Msg(format!("{msg}"))
    }
  }

  impl WireDeErr {
    #[cold]
    fn into_guest_error(self) -> GuestError {
      match self {
        Self::DepthExceeded(max) => GuestError::DepthExceeded { max },
        Self::Msg(msg) => GuestError::ConfigDecode(msg),
        other => GuestError::ConfigDecode(format!("{other}")),
      }
    }
  }

  struct WireDe<'de> {
    cursor: WireCursor<'de>,
    wire_depth: usize,
    cfg_depth: usize,
  }

  impl<'de> WireDe<'de> {
    #[inline]
    fn read_byte(&mut self) -> Result<u8, WireDeErr> {
      Ok(self.cursor.read_byte()?)
    }

    #[inline]
    fn read_varint_u64(&mut self) -> Result<u64, WireDeErr> {
      Ok(self.cursor.read_varint_u64()?)
    }

    #[inline]
    fn read_len(&mut self) -> Result<usize, WireDeErr> {
      Ok(self.cursor.read_varint_usize()?)
    }

    #[inline]
    fn read_str(&mut self) -> Result<&'de str, WireDeErr> {
      Ok(self.cursor.read_str()?)
    }

    #[inline]
    fn read_i64(&mut self) -> Result<i64, WireDeErr> {
      let v = self.read_varint_u64()?;
      Ok(((v >> 1) as i64) ^ -((v & 1) as i64))
    }

    #[inline]
    fn read_f64(&mut self) -> Result<f64, WireDeErr> {
      let head = self.cursor.read_bytes(8)?;
      let arr: [u8; 8] = head.try_into().map_err(|_| WireDeErr::UnexpectedEnd)?;
      Ok(f64::from_le_bytes(arr))
    }

    #[inline]
    fn read_bool(&mut self) -> Result<bool, WireDeErr> {
      match self.read_byte()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(WireDeErr::BadBool),
      }
    }

    #[inline]
    fn peek_tag(&self) -> Result<u8, WireDeErr> {
      if self.wire_depth == 0 {
        return Err(WireDeErr::DepthExceeded(DEFAULT_MAX_WIRE_DEPTH));
      }
      self.cursor.peek().ok_or(WireDeErr::UnexpectedEnd)
    }

    fn skip_value(&mut self) -> Result<(), WireDeErr> {
      if self.wire_depth == 0 {
        return Err(WireDeErr::DepthExceeded(DEFAULT_MAX_WIRE_DEPTH));
      }
      let tag = self.read_varint_u64()?;
      match tag {
        0 => Ok(()),
        1 => self.read_bool().map(|_| ()),
        2 => self.read_i64().map(|_| ()),
        3 => self.read_f64().map(|_| ()),
        4 => self.read_str().map(|_| ()),
        5 => {
          if self.wire_depth < 2 {
            return Err(WireDeErr::DepthExceeded(DEFAULT_MAX_WIRE_DEPTH));
          }
          if self.cfg_depth == 0 {
            return Err(WireDeErr::DepthExceeded(MAX_CONFIG_DECODE_DEPTH));
          }
          let len = self.read_len()?;
          self.wire_depth -= 2;
          self.cfg_depth -= 1;
          for _ in 0..len {
            self.skip_value()?;
          }
          self.wire_depth += 2;
          self.cfg_depth += 1;
          Ok(())
        }
        6 => {
          if self.wire_depth < 3 {
            return Err(WireDeErr::DepthExceeded(DEFAULT_MAX_WIRE_DEPTH));
          }
          if self.cfg_depth == 0 {
            return Err(WireDeErr::DepthExceeded(MAX_CONFIG_DECODE_DEPTH));
          }
          let len = self.read_len()?;
          self.wire_depth -= 3;
          self.cfg_depth -= 1;
          for _ in 0..len {
            let _ = self.read_str()?;
            self.skip_value()?;
          }
          self.wire_depth += 3;
          self.cfg_depth += 1;
          Ok(())
        }
        _ => Err(WireDeErr::BadTag),
      }
    }
  }

  struct WireSeq<'a, 'de> {
    de: &'a mut WireDe<'de>,
    remaining: usize,
  }

  impl<'de> SeqAccess<'de> for WireSeq<'_, 'de> {
    type Error = WireDeErr;
    #[inline]
    fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, WireDeErr> {
      if self.remaining == 0 {
        return Ok(None);
      }
      self.remaining -= 1;
      seed.deserialize(&mut *self.de).map(Some)
    }
    #[inline]
    fn size_hint(&self) -> Option<usize> {
      Some(self.remaining.min(self.de.cursor.remaining()))
    }
  }

  struct WireMap<'a, 'de> {
    de: &'a mut WireDe<'de>,
    remaining: usize,
  }

  impl<'de> MapAccess<'de> for WireMap<'_, 'de> {
    type Error = WireDeErr;
    #[inline]
    fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, WireDeErr> {
      if self.remaining == 0 {
        return Ok(None);
      }
      self.remaining -= 1;
      let key = self.de.read_str()?;
      seed.deserialize(de::value::BorrowedStrDeserializer::<WireDeErr>::new(key)).map(Some)
    }
    #[inline]
    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, WireDeErr> {
      seed.deserialize(&mut *self.de)
    }
    #[inline]
    fn size_hint(&self) -> Option<usize> {
      Some(self.remaining.min(self.de.cursor.remaining()))
    }
  }

  struct WireEnum<'a, 'de> {
    de: &'a mut WireDe<'de>,
    variant: &'de str,
    is_unit: bool,
  }

  impl<'de> EnumAccess<'de> for WireEnum<'_, 'de> {
    type Error = WireDeErr;
    type Variant = Self;
    fn variant_seed<V: DeserializeSeed<'de>>(self, seed: V) -> Result<(V::Value, Self::Variant), WireDeErr> {
      let val = seed.deserialize(de::value::BorrowedStrDeserializer::<WireDeErr>::new(self.variant))?;
      Ok((val, self))
    }
  }

  impl<'de> VariantAccess<'de> for WireEnum<'_, 'de> {
    type Error = WireDeErr;
    fn unit_variant(self) -> Result<(), WireDeErr> {
      if self.is_unit { Ok(()) } else { Err(WireDeErr::Msg(String::from("expected unit variant"))) }
    }
    fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, seed: T) -> Result<T::Value, WireDeErr> {
      if self.is_unit {
        return Err(WireDeErr::Msg(String::from("expected newtype variant")));
      }
      seed.deserialize(&mut *self.de)
    }
    fn tuple_variant<V: Visitor<'de>>(self, _len: usize, visitor: V) -> Result<V::Value, WireDeErr> {
      if self.is_unit {
        return Err(WireDeErr::Msg(String::from("expected tuple variant")));
      }
      self.de.deserialize_seq(visitor)
    }
    fn struct_variant<V: Visitor<'de>>(self, _fields: &'static [&'static str], visitor: V) -> Result<V::Value, WireDeErr> {
      if self.is_unit {
        return Err(WireDeErr::Msg(String::from("expected struct variant")));
      }
      self.de.deserialize_map(visitor)
    }
  }

  macro_rules! impl_checked_int {
    ($fn:ident, $visit:ident, $ty:ty) => {
      #[inline]
      fn $fn<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, WireDeErr> {
        if self.peek_tag()? == 2 {
          let _ = self.read_byte()?;
          let v = self.read_i64()?;
          let narrowed = <$ty>::try_from(v).map_err(|_| WireDeErr::OutOfRange)?;
          return visitor.$visit(narrowed);
        }
        self.deserialize_any(visitor)
      }
    };
  }

  impl<'de> Deserializer<'de> for &mut WireDe<'de> {
    type Error = WireDeErr;

    #[inline]
    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, WireDeErr> {
      if self.wire_depth == 0 {
        return Err(WireDeErr::DepthExceeded(DEFAULT_MAX_WIRE_DEPTH));
      }
      match self.read_varint_u64()? {
        0 => visitor.visit_unit(),
        1 => visitor.visit_bool(self.read_bool()?),
        2 => visitor.visit_i64(self.read_i64()?),
        3 => visitor.visit_f64(self.read_f64()?),
        4 => visitor.visit_borrowed_str(self.read_str()?),
        5 => {
          if self.wire_depth < 2 {
            return Err(WireDeErr::DepthExceeded(DEFAULT_MAX_WIRE_DEPTH));
          }
          if self.cfg_depth == 0 {
            return Err(WireDeErr::DepthExceeded(MAX_CONFIG_DECODE_DEPTH));
          }
          let remaining = self.read_len()?;
          self.wire_depth -= 2;
          self.cfg_depth -= 1;
          let mut seq = WireSeq { de: self, remaining };
          let mut out = visitor.visit_seq(&mut seq);
          if out.is_ok() {
            let rem = seq.remaining;
            for _ in 0..rem {
              if let Err(err) = seq.de.skip_value() {
                out = Err(err);
                break;
              }
            }
          }
          self.wire_depth += 2;
          self.cfg_depth += 1;
          out
        }
        6 => {
          if self.wire_depth < 3 {
            return Err(WireDeErr::DepthExceeded(DEFAULT_MAX_WIRE_DEPTH));
          }
          if self.cfg_depth == 0 {
            return Err(WireDeErr::DepthExceeded(MAX_CONFIG_DECODE_DEPTH));
          }
          let remaining = self.read_len()?;
          self.wire_depth -= 3;
          self.cfg_depth -= 1;
          let mut map = WireMap { de: self, remaining };
          let mut out = visitor.visit_map(&mut map);
          if out.is_ok() {
            let rem = map.remaining;
            for _ in 0..rem {
              if let Err(err) = map.de.read_str().and_then(|_| map.de.skip_value()) {
                out = Err(err);
                break;
              }
            }
          }
          self.wire_depth += 3;
          self.cfg_depth += 1;
          out
        }
        _ => Err(WireDeErr::BadTag),
      }
    }

    impl_checked_int!(deserialize_i8, visit_i8, i8);
    impl_checked_int!(deserialize_i16, visit_i16, i16);
    impl_checked_int!(deserialize_i32, visit_i32, i32);
    impl_checked_int!(deserialize_u8, visit_u8, u8);
    impl_checked_int!(deserialize_u16, visit_u16, u16);
    impl_checked_int!(deserialize_u32, visit_u32, u32);
    impl_checked_int!(deserialize_u64, visit_u64, u64);

    #[inline]
    fn deserialize_f32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, WireDeErr> {
      match self.peek_tag()? {
        2 => {
          let _ = self.read_byte()?;
          visitor.visit_f32(self.read_i64()? as f32)
        }
        3 => {
          let _ = self.read_byte()?;
          visitor.visit_f32(self.read_f64()? as f32)
        }
        _ => self.deserialize_any(visitor),
      }
    }

    #[inline]
    fn deserialize_f64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, WireDeErr> {
      match self.peek_tag()? {
        2 => {
          let _ = self.read_byte()?;
          visitor.visit_f64(self.read_i64()? as f64)
        }
        3 => {
          let _ = self.read_byte()?;
          visitor.visit_f64(self.read_f64()?)
        }
        _ => self.deserialize_any(visitor),
      }
    }

    #[inline]
    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, WireDeErr> {
      if self.peek_tag()? == 0 {
        let _ = self.read_byte()?;
        return visitor.visit_none();
      }
      visitor.visit_some(self)
    }

    #[inline]
    fn deserialize_newtype_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, WireDeErr> {
      visitor.visit_newtype_struct(self)
    }

    fn deserialize_enum<V: Visitor<'de>>(self, _name: &'static str, _variants: &'static [&'static str], visitor: V) -> Result<V::Value, WireDeErr> {
      if self.wire_depth == 0 {
        return Err(WireDeErr::DepthExceeded(DEFAULT_MAX_WIRE_DEPTH));
      }
      match self.read_varint_u64()? {
        4 => {
          let variant = self.read_str()?;
          visitor.visit_enum(WireEnum { de: self, variant, is_unit: true })
        }
        6 => {
          if self.wire_depth < 3 {
            return Err(WireDeErr::DepthExceeded(DEFAULT_MAX_WIRE_DEPTH));
          }
          if self.cfg_depth == 0 {
            return Err(WireDeErr::DepthExceeded(MAX_CONFIG_DECODE_DEPTH));
          }
          let len = self.read_len()?;
          if len != 1 {
            return Err(WireDeErr::Msg(String::from("expected single-entry map for enum variant")));
          }
          let variant = self.read_str()?;
          self.wire_depth -= 3;
          self.cfg_depth -= 1;
          let out = visitor.visit_enum(WireEnum { de: self, variant, is_unit: false });
          self.wire_depth += 3;
          self.cfg_depth += 1;
          out
        }
        _ => Err(WireDeErr::Msg(String::from("expected string or single-entry object for enum"))),
      }
    }

    #[inline]
    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, WireDeErr> {
      self.skip_value()?;
      visitor.visit_unit()
    }

    serde::forward_to_deserialize_any! {
      bool i64 i128 u128 char str string bytes byte_buf unit unit_struct
      seq tuple tuple_struct map struct identifier
    }
  }

  #[cold]
  fn exceeds_wire_depth(bytes: &[u8]) -> bool {
    let mut de = WireDe { cursor: WireCursor::new(bytes), wire_depth: DEFAULT_MAX_WIRE_DEPTH, cfg_depth: usize::MAX };
    matches!(de.skip_value(), Err(WireDeErr::DepthExceeded(DEFAULT_MAX_WIRE_DEPTH)))
  }

  /// Direct single-pass zero-alloc streaming deserializer for `postcard`-encoded [`WireConfigValue`] bytes.
  pub(crate) fn decode_wire_config_bytes<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, GuestError> {
    if bytes.len() > DEFAULT_MAX_WIRE_PAYLOAD_BYTES {
      return Err(GuestError::PayloadTooLarge { size: bytes.len(), limit: DEFAULT_MAX_WIRE_PAYLOAD_BYTES });
    }
    let mut de = WireDe { cursor: WireCursor::new(bytes), wire_depth: DEFAULT_MAX_WIRE_DEPTH, cfg_depth: MAX_CONFIG_DECODE_DEPTH };
    let val = T::deserialize(&mut de).map_err(|err| match err {
      WireDeErr::DepthExceeded(MAX_CONFIG_DECODE_DEPTH) if exceeds_wire_depth(bytes) => GuestError::DepthExceeded { max: DEFAULT_MAX_WIRE_DEPTH },
      other => other.into_guest_error(),
    })?;
    if !de.cursor.is_empty() {
      return Err(GuestError::TrailingBytes { remaining: de.cursor.remaining() });
    }
    Ok(val)
  }
}

#[cfg(feature = "runtime")]
pub(crate) use streaming::decode_wire_config_bytes;
