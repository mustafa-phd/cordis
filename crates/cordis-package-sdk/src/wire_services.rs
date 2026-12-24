//! `#![no_std]` + `alloc` guest-facing RPC DTOs, `SERVICE_*` constants, and `WasmConfigEntry` deserializer.

pub use cordis_package_wasm::wire::codec;

pub use cordis_package_wasm::wire::{fs, services};

pub mod config {
  pub use cordis_package_wasm::wire::config::{
    ConfigFieldSchema, ConfigFieldType, ConfigSchema, MAX_CONFIG_DECODE_DEPTH, WasmConfigEntry, WasmConfigField, WasmConfigValue, WireConfigValue, config_entry_str,
  };

  use super::codec::GuestError;
  use alloc::format;
  use alloc::string::String;
  use serde::de::{self, DeserializeOwned, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor};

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
}
