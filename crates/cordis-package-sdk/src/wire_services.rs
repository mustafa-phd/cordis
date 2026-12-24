//! `#![no_std]` + `alloc` guest-facing RPC DTOs, `SERVICE_*` constants, and `WasmConfigEntry` deserializer.

pub use cordis_package_wasm::wire::{codec, fs, services};

pub mod config {
  pub use cordis_package_wasm::wire::config::{
    ConfigFieldSchema, ConfigFieldType, ConfigSchema, MAX_CONFIG_DECODE_DEPTH, WasmConfigEntry, WasmConfigField, WasmConfigValue, WireConfigValue, config_entry_str,
  };

  use super::codec::GuestError;
  use alloc::{format, string::String};
  use serde::de::{self, DeserializeOwned, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor};

  fn cfg_err(msg: &str) -> GuestError {
    GuestError::ConfigDecode(String::from(msg))
  }
  fn str_de(s: &str) -> de::value::StrDeserializer<'_, GuestError> {
    de::value::StrDeserializer::new(s)
  }
  fn resolve_node(nodes: &[WasmConfigValue], idx: u32) -> Result<&WasmConfigValue, GuestError> {
    usize::try_from(idx).ok().and_then(|i| nodes.get(i)).ok_or_else(|| GuestError::ConfigDecode(format!("config node index {idx} out of bounds (len {})", nodes.len())))
  }

  /// Deserializes a typed plugin configuration `T` from a slice of [`WasmConfigEntry`] items.
  pub fn decode_config_entries<T: DeserializeOwned>(entries: &[WasmConfigEntry]) -> Result<T, GuestError> {
    T::deserialize(ConfigDe::Entries(entries))
  }

  enum ConfigDe<'a> {
    Entries(&'a [WasmConfigEntry]),
    Value { value: &'a WasmConfigValue, nodes: &'a [WasmConfigValue], depth: usize },
  }

  impl<'a> ConfigDe<'a> {
    fn value(value: &'a WasmConfigValue, nodes: &'a [WasmConfigValue], depth: usize) -> Result<Self, GuestError> {
      if depth > MAX_CONFIG_DECODE_DEPTH {
        return Err(GuestError::ConfigDecode(format!("config nesting depth exceeds maximum ({MAX_CONFIG_DECODE_DEPTH})")));
      }
      Ok(Self::Value { value, nodes, depth })
    }
  }

  impl<'de> Deserializer<'de> for ConfigDe<'_> {
    type Error = GuestError;
    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      match self {
        Self::Entries(entries) => visitor.visit_map(ConfigMapAccess { source: MapSource::Entries(entries), pending: None }),
        Self::Value { value, nodes, depth } => match value {
          WasmConfigValue::Null => visitor.visit_unit(),
          WasmConfigValue::Bool(b) => visitor.visit_bool(*b),
          WasmConfigValue::Int(i) => visitor.visit_i64(*i),
          WasmConfigValue::Float(f) => visitor.visit_f64(*f),
          WasmConfigValue::String(s) => visitor.visit_str(s),
          WasmConfigValue::Array(indices) => visitor.visit_seq(ArraySeqAccess { indices, nodes, depth: depth + 1 }),
          WasmConfigValue::Object(fields) => visitor.visit_map(ConfigMapAccess { source: MapSource::Fields { fields, nodes, depth: depth + 1 }, pending: None }),
        },
      }
    }
    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      match self {
        Self::Entries([]) => visitor.visit_unit(),
        Self::Entries(e) => Err(GuestError::ConfigDecode(format!("expected empty config for unit type, got {} entr{}", e.len(), if e.len() == 1 { "y" } else { "ies" }))),
        Self::Value { .. } => self.deserialize_any(visitor),
      }
    }
    fn deserialize_unit_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Self::Error> {
      self.deserialize_unit(visitor)
    }
    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      match self {
        Self::Entries([]) | Self::Value { value: WasmConfigValue::Null, .. } => visitor.visit_none(),
        _ => visitor.visit_some(self),
      }
    }
    fn deserialize_newtype_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Self::Error> {
      visitor.visit_newtype_struct(self)
    }
    fn deserialize_enum<V: Visitor<'de>>(self, _name: &'static str, _variants: &'static [&'static str], visitor: V) -> Result<V::Value, Self::Error> {
      match self {
        Self::Entries(_) => self.deserialize_any(visitor),
        Self::Value { value: WasmConfigValue::String(s), .. } => visitor.visit_enum(str_de(s)),
        Self::Value { value: WasmConfigValue::Object(fields), nodes, depth } if fields.len() == 1 => {
          visitor.visit_enum(SingleFieldEnumAccess(&fields[0].key, ConfigDe::value(resolve_node(nodes, fields[0].node)?, nodes, depth + 1)?))
        }
        Self::Value { .. } => Err(cfg_err("expected string or single-entry object for enum")),
      }
    }
    serde::forward_to_deserialize_any! {
      bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
      bytes byte_buf seq tuple tuple_struct map struct identifier ignored_any
    }
  }

  enum MapSource<'a> {
    Entries(&'a [WasmConfigEntry]),
    Fields { fields: &'a [WasmConfigField], nodes: &'a [WasmConfigValue], depth: usize },
  }

  struct ConfigMapAccess<'a> {
    source: MapSource<'a>,
    pending: Option<Result<ConfigDe<'a>, GuestError>>,
  }

  impl<'de> MapAccess<'de> for ConfigMapAccess<'_> {
    type Error = GuestError;
    fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error> {
      let key = match &mut self.source {
        MapSource::Entries(entries) => {
          let Some((e, rest)) = entries.split_first() else { return Ok(None) };
          *entries = rest;
          self.pending = Some(ConfigDe::value(&e.value, &e.nodes, 0));
          e.key.as_str()
        }
        MapSource::Fields { fields, nodes, depth } => {
          let Some((f, rest)) = fields.split_first() else { return Ok(None) };
          *fields = rest;
          self.pending = Some(resolve_node(nodes, f.node).and_then(|n| ConfigDe::value(n, nodes, *depth)));
          f.key.as_str()
        }
      };
      seed.deserialize(str_de(key)).map(Some)
    }
    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Self::Error> {
      seed.deserialize(self.pending.take().ok_or_else(|| cfg_err("config value requested without key"))??)
    }
    fn size_hint(&self) -> Option<usize> {
      Some(match &self.source {
        MapSource::Entries(e) => e.len(),
        MapSource::Fields { fields, .. } => fields.len(),
      })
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
      let Some((&idx, rest)) = self.indices.split_first() else { return Ok(None) };
      self.indices = rest;
      seed.deserialize(ConfigDe::value(resolve_node(self.nodes, idx)?, self.nodes, self.depth)?).map(Some)
    }
    fn size_hint(&self) -> Option<usize> {
      Some(self.indices.len())
    }
  }

  struct SingleFieldEnumAccess<'a>(&'a str, ConfigDe<'a>);
  impl<'a, 'de> EnumAccess<'de> for SingleFieldEnumAccess<'a> {
    type Error = GuestError;
    type Variant = ConfigDe<'a>;
    fn variant_seed<V: DeserializeSeed<'de>>(self, seed: V) -> Result<(V::Value, Self::Variant), Self::Error> {
      Ok((seed.deserialize(str_de(self.0))?, self.1))
    }
  }

  impl<'de> VariantAccess<'de> for ConfigDe<'_> {
    type Error = GuestError;
    fn unit_variant(self) -> Result<(), Self::Error> {
      if matches!(self, Self::Value { value: WasmConfigValue::Null, .. }) { Ok(()) } else { Err(cfg_err("expected null for unit enum variant")) }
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
}
