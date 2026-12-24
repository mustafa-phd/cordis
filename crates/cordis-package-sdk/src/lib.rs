//! `#![no_std]` + `alloc` WebAssembly Component Model guest SDK for Cordis (`cordis:plugin@1.0.0`).

#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(not(all(target_arch = "wasm32", feature = "runtime")), forbid(unsafe_code))]
#![cfg_attr(all(target_arch = "wasm32", feature = "runtime"), deny(unsafe_code))]

extern crate alloc;

pub use cordis_package_wasm::wire::{codec, fs, services};

/// Configuration value and schema re-exports and bounded-depth serde deserializers.
pub mod config {
  use alloc::format;
  use alloc::vec::Vec;
  use cordis_package_wasm::wire::codec::GuestError;
  pub use cordis_package_wasm::wire::config::{
    ConfigFieldSchema, ConfigFieldType, ConfigSchema, MAX_CONFIG_DECODE_DEPTH, WasmConfigEntry, WasmConfigField, WasmConfigValue, WireConfigValue, config_entry_str,
  };
  use serde::de::{self, DeserializeOwned, DeserializeSeed, EnumAccess, IntoDeserializer, MapAccess, SeqAccess, VariantAccess, Visitor};

  /// Deserializes a slice of [`WasmConfigEntry`] items (from `cordis.yml` /
  /// `WasmPluginConfig::from_entries`) into any `serde::Deserialize` config type `T`.
  ///
  /// Enforces [`MAX_CONFIG_DECODE_DEPTH`], bounds-checks every [`WasmConfigEntry::nodes`]
  /// index, and rejects cyclic node graphs.
  pub fn decode_config_entries<T: DeserializeOwned>(entries: &[WasmConfigEntry]) -> Result<T, GuestError> {
    T::deserialize(EntriesDeserializer { entries })
  }

  /// Deserializes a [`WireConfigValue`] (wire-compatible with `cordis_spec::ConfigValue`)
  /// into any `serde::Deserialize` config type `T`, enforcing [`MAX_CONFIG_DECODE_DEPTH`].
  pub fn decode_wire_config<T: DeserializeOwned>(value: &WireConfigValue) -> Result<T, GuestError> {
    T::deserialize(WireValueDeserializer { value, depth: 0 })
  }

  fn check_depth(depth: usize) -> Result<usize, GuestError> {
    if depth >= MAX_CONFIG_DECODE_DEPTH {
      return Err(GuestError::DepthExceeded { max: MAX_CONFIG_DECODE_DEPTH });
    }
    Ok(depth + 1)
  }

  #[derive(Clone, Copy)]
  struct AncestorStack {
    buf: [u32; MAX_CONFIG_DECODE_DEPTH],
    len: usize,
  }

  impl AncestorStack {
    const fn empty() -> Self {
      Self { buf: [0; MAX_CONFIG_DECODE_DEPTH], len: 0 }
    }
    fn contains(&self, idx: u32) -> bool {
      self.buf[..self.len].contains(&idx)
    }
    fn push(mut self, idx: u32) -> Self {
      if self.len < MAX_CONFIG_DECODE_DEPTH {
        self.buf[self.len] = idx;
        self.len += 1;
      }
      self
    }
  }

  fn resolve_node(nodes: &[WasmConfigValue], idx: u32, ancestors: AncestorStack) -> Result<&WasmConfigValue, GuestError> {
    if ancestors.contains(idx) {
      return Err(GuestError::ConfigDecode(format!("cyclic config node reference at index {idx}")));
    }
    let pos = usize::try_from(idx).map_err(|_| GuestError::ConfigDecode(format!("config node index {idx} out of bounds")))?;
    nodes.get(pos).ok_or_else(|| GuestError::ConfigDecode(format!("config node index {idx} out of bounds (len {})", nodes.len())))
  }

  fn visit_checked_int<'de, V: Visitor<'de>, T>(value: i64, type_name: &str, visit: impl FnOnce(V, T) -> Result<V::Value, GuestError>, visitor: V) -> Result<V::Value, GuestError>
  where
    T: TryFrom<i64>,
  {
    let converted = T::try_from(value).map_err(|_| GuestError::ConfigDecode(format!("integer {value} out of range for {type_name}")))?;
    visit(visitor, converted)
  }

  fn visit_single_char<'de, V: Visitor<'de>>(s: &str, visitor: V) -> Result<V::Value, GuestError> {
    let mut chars = s.chars();
    match (chars.next(), chars.next()) {
      (Some(c), None) => visitor.visit_char(c),
      _ => Err(GuestError::ConfigDecode(format!("expected single char string, got {s:?}"))),
    }
  }

  struct EmptySeqAccess;
  impl<'de> SeqAccess<'de> for EmptySeqAccess {
    type Error = GuestError;
    fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, _seed: T) -> Result<Option<T::Value>, GuestError> {
      Ok(None)
    }
  }

  struct EntriesDeserializer<'a> {
    entries: &'a [WasmConfigEntry],
  }

  impl<'de> de::Deserializer<'de> for EntriesDeserializer<'de> {
    type Error = GuestError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      visitor.visit_map(EntriesMapAccess { iter: self.entries.iter(), current: None })
    }

    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      if self.entries.is_empty() { visitor.visit_unit() } else { Err(GuestError::ConfigDecode(format!("expected unit config, got {} entries", self.entries.len()))) }
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, GuestError> {
      self.deserialize_unit(visitor)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      if self.entries.is_empty() { visitor.visit_none() } else { visitor.visit_some(self) }
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, GuestError> {
      visitor.visit_newtype_struct(self)
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      if self.entries.is_empty() { visitor.visit_seq(EmptySeqAccess) } else { Err(GuestError::ConfigDecode(format!("expected sequence config, got {} map entries", self.entries.len()))) }
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      visitor.visit_unit()
    }

    serde::forward_to_deserialize_any! {
      bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
      bytes byte_buf tuple tuple_struct map struct enum identifier
    }
  }

  struct EntriesMapAccess<'a> {
    iter: core::slice::Iter<'a, WasmConfigEntry>,
    current: Option<&'a WasmConfigEntry>,
  }

  impl<'de> MapAccess<'de> for EntriesMapAccess<'de> {
    type Error = GuestError;

    fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, GuestError> {
      match self.iter.next() {
        Some(entry) => {
          self.current = Some(entry);
          seed.deserialize(IntoDeserializer::<GuestError>::into_deserializer(entry.key.as_str())).map(Some)
        }
        None => Ok(None),
      }
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, GuestError> {
      let entry = self.current.take().ok_or_else(|| GuestError::ConfigDecode(alloc::string::String::from("map value requested before key")))?;
      let depth = check_depth(0)?;
      seed.deserialize(NodeDeserializer { value: &entry.value, nodes: &entry.nodes, depth, ancestors: AncestorStack::empty() })
    }

    fn size_hint(&self) -> Option<usize> {
      Some(self.iter.len())
    }
  }

  struct NodeDeserializer<'a> {
    value: &'a WasmConfigValue,
    nodes: &'a [WasmConfigValue],
    depth: usize,
    ancestors: AncestorStack,
  }

  impl<'de> de::Deserializer<'de> for NodeDeserializer<'de> {
    type Error = GuestError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      match self.value {
        WasmConfigValue::Null => visitor.visit_unit(),
        WasmConfigValue::Bool(b) => visitor.visit_bool(*b),
        WasmConfigValue::Int(i) => visitor.visit_i64(*i),
        WasmConfigValue::Float(f) => visitor.visit_f64(*f),
        WasmConfigValue::String(s) => visitor.visit_borrowed_str(s.as_str()),
        WasmConfigValue::Array(indices) => visitor.visit_seq(NodeSeqAccess { iter: indices.iter(), nodes: self.nodes, depth: self.depth, ancestors: self.ancestors }),
        WasmConfigValue::Object(fields) => visitor.visit_map(NodeMapAccess { iter: fields.iter(), current: None, nodes: self.nodes, depth: self.depth, ancestors: self.ancestors }),
      }
    }

    fn deserialize_i8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      match self.value {
        WasmConfigValue::Int(i) => visit_checked_int(*i, "i8", Visitor::visit_i8, visitor),
        _ => self.deserialize_any(visitor),
      }
    }

    fn deserialize_i16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      match self.value {
        WasmConfigValue::Int(i) => visit_checked_int(*i, "i16", Visitor::visit_i16, visitor),
        _ => self.deserialize_any(visitor),
      }
    }

    fn deserialize_i32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      match self.value {
        WasmConfigValue::Int(i) => visit_checked_int(*i, "i32", Visitor::visit_i32, visitor),
        _ => self.deserialize_any(visitor),
      }
    }

    fn deserialize_i128<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      match self.value {
        WasmConfigValue::Int(i) => visitor.visit_i128(i128::from(*i)),
        _ => self.deserialize_any(visitor),
      }
    }

    fn deserialize_u8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      match self.value {
        WasmConfigValue::Int(i) => visit_checked_int(*i, "u8", Visitor::visit_u8, visitor),
        _ => self.deserialize_any(visitor),
      }
    }

    fn deserialize_u16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      match self.value {
        WasmConfigValue::Int(i) => visit_checked_int(*i, "u16", Visitor::visit_u16, visitor),
        _ => self.deserialize_any(visitor),
      }
    }

    fn deserialize_u32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      match self.value {
        WasmConfigValue::Int(i) => visit_checked_int(*i, "u32", Visitor::visit_u32, visitor),
        _ => self.deserialize_any(visitor),
      }
    }

    fn deserialize_u64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      match self.value {
        WasmConfigValue::Int(i) => visit_checked_int(*i, "u64", Visitor::visit_u64, visitor),
        _ => self.deserialize_any(visitor),
      }
    }

    fn deserialize_u128<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      match self.value {
        WasmConfigValue::Int(i) => visit_checked_int(*i, "u128", Visitor::visit_u128, visitor),
        _ => self.deserialize_any(visitor),
      }
    }

    fn deserialize_f32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      match self.value {
        WasmConfigValue::Float(f) => visitor.visit_f32(*f as f32),
        WasmConfigValue::Int(i) => visitor.visit_f32(*i as f32),
        _ => self.deserialize_any(visitor),
      }
    }

    fn deserialize_f64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      match self.value {
        WasmConfigValue::Float(f) => visitor.visit_f64(*f),
        WasmConfigValue::Int(i) => visitor.visit_f64(*i as f64),
        _ => self.deserialize_any(visitor),
      }
    }

    fn deserialize_char<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      match self.value {
        WasmConfigValue::String(s) => visit_single_char(s, visitor),
        _ => self.deserialize_any(visitor),
      }
    }

    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      match self.value {
        WasmConfigValue::String(s) => visitor.visit_borrowed_bytes(s.as_bytes()),
        WasmConfigValue::Array(indices) => {
          let _ = check_depth(self.depth)?;
          let mut buf = Vec::with_capacity(indices.len());
          for &idx in indices {
            match resolve_node(self.nodes, idx, self.ancestors)? {
              WasmConfigValue::Int(i) => buf.push(u8::try_from(*i).map_err(|_| GuestError::ConfigDecode(format!("byte value {i} out of range for u8")))?),
              _ => return Err(GuestError::ConfigDecode(alloc::string::String::from("expected integer byte in byte array"))),
            }
          }
          visitor.visit_byte_buf(buf)
        }
        _ => self.deserialize_any(visitor),
      }
    }

    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      self.deserialize_bytes(visitor)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      match self.value {
        WasmConfigValue::Null => visitor.visit_none(),
        _ => visitor.visit_some(self),
      }
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, GuestError> {
      visitor.visit_newtype_struct(self)
    }

    fn deserialize_enum<V: Visitor<'de>>(self, _name: &'static str, _variants: &'static [&'static str], visitor: V) -> Result<V::Value, GuestError> {
      match self.value {
        WasmConfigValue::String(s) => visitor.visit_enum(IntoDeserializer::<GuestError>::into_deserializer(s.as_str())),
        WasmConfigValue::Object(fields) if fields.len() == 1 => {
          let field = &fields[0];
          visitor.visit_enum(NodeEnumAccess { variant: field.key.as_str(), node_idx: field.node, nodes: self.nodes, depth: self.depth, ancestors: self.ancestors })
        }
        _ => Err(GuestError::ConfigDecode(alloc::string::String::from("expected enum string or single-entry object"))),
      }
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      visitor.visit_unit()
    }

    serde::forward_to_deserialize_any! {
      bool i64 str string unit unit_struct seq tuple tuple_struct map struct identifier
    }
  }

  struct NodeSeqAccess<'a> {
    iter: core::slice::Iter<'a, u32>,
    nodes: &'a [WasmConfigValue],
    depth: usize,
    ancestors: AncestorStack,
  }

  impl<'de> SeqAccess<'de> for NodeSeqAccess<'de> {
    type Error = GuestError;

    fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, GuestError> {
      let Some(&idx) = self.iter.next() else {
        return Ok(None);
      };
      let next_depth = check_depth(self.depth)?;
      let child = resolve_node(self.nodes, idx, self.ancestors)?;
      seed.deserialize(NodeDeserializer { value: child, nodes: self.nodes, depth: next_depth, ancestors: self.ancestors.push(idx) }).map(Some)
    }

    fn size_hint(&self) -> Option<usize> {
      Some(self.iter.len())
    }
  }

  struct NodeMapAccess<'a> {
    iter: core::slice::Iter<'a, WasmConfigField>,
    current: Option<u32>,
    nodes: &'a [WasmConfigValue],
    depth: usize,
    ancestors: AncestorStack,
  }

  impl<'de> MapAccess<'de> for NodeMapAccess<'de> {
    type Error = GuestError;

    fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, GuestError> {
      match self.iter.next() {
        Some(field) => {
          self.current = Some(field.node);
          seed.deserialize(IntoDeserializer::<GuestError>::into_deserializer(field.key.as_str())).map(Some)
        }
        None => Ok(None),
      }
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, GuestError> {
      let idx = self.current.take().ok_or_else(|| GuestError::ConfigDecode(alloc::string::String::from("map value requested before key")))?;
      let next_depth = check_depth(self.depth)?;
      let child = resolve_node(self.nodes, idx, self.ancestors)?;
      seed.deserialize(NodeDeserializer { value: child, nodes: self.nodes, depth: next_depth, ancestors: self.ancestors.push(idx) })
    }

    fn size_hint(&self) -> Option<usize> {
      Some(self.iter.len())
    }
  }

  struct NodeEnumAccess<'a> {
    variant: &'a str,
    node_idx: u32,
    nodes: &'a [WasmConfigValue],
    depth: usize,
    ancestors: AncestorStack,
  }

  impl<'de> EnumAccess<'de> for NodeEnumAccess<'de> {
    type Error = GuestError;
    type Variant = NodeVariantAccess<'de>;

    fn variant_seed<V: DeserializeSeed<'de>>(self, seed: V) -> Result<(V::Value, Self::Variant), GuestError> {
      let val = seed.deserialize(IntoDeserializer::<GuestError>::into_deserializer(self.variant))?;
      Ok((val, NodeVariantAccess { node_idx: self.node_idx, nodes: self.nodes, depth: self.depth, ancestors: self.ancestors }))
    }
  }

  struct NodeVariantAccess<'a> {
    node_idx: u32,
    nodes: &'a [WasmConfigValue],
    depth: usize,
    ancestors: AncestorStack,
  }

  impl<'de> VariantAccess<'de> for NodeVariantAccess<'de> {
    type Error = GuestError;

    fn unit_variant(self) -> Result<(), GuestError> {
      let child = resolve_node(self.nodes, self.node_idx, self.ancestors)?;
      match child {
        WasmConfigValue::Null => Ok(()),
        _ => Err(GuestError::ConfigDecode(alloc::string::String::from("expected null for unit variant"))),
      }
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, seed: T) -> Result<T::Value, GuestError> {
      let next_depth = check_depth(self.depth)?;
      let child = resolve_node(self.nodes, self.node_idx, self.ancestors)?;
      seed.deserialize(NodeDeserializer { value: child, nodes: self.nodes, depth: next_depth, ancestors: self.ancestors.push(self.node_idx) })
    }

    fn tuple_variant<V: Visitor<'de>>(self, _len: usize, visitor: V) -> Result<V::Value, GuestError> {
      let next_depth = check_depth(self.depth)?;
      let child = resolve_node(self.nodes, self.node_idx, self.ancestors)?;
      de::Deserializer::deserialize_seq(NodeDeserializer { value: child, nodes: self.nodes, depth: next_depth, ancestors: self.ancestors.push(self.node_idx) }, visitor)
    }

    fn struct_variant<V: Visitor<'de>>(self, _fields: &'static [&'static str], visitor: V) -> Result<V::Value, GuestError> {
      let next_depth = check_depth(self.depth)?;
      let child = resolve_node(self.nodes, self.node_idx, self.ancestors)?;
      de::Deserializer::deserialize_map(NodeDeserializer { value: child, nodes: self.nodes, depth: next_depth, ancestors: self.ancestors.push(self.node_idx) }, visitor)
    }
  }

  struct WireValueDeserializer<'a> {
    value: &'a WireConfigValue,
    depth: usize,
  }

  impl<'de> de::Deserializer<'de> for WireValueDeserializer<'de> {
    type Error = GuestError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      match self.value {
        WireConfigValue::Null => visitor.visit_unit(),
        WireConfigValue::Bool(b) => visitor.visit_bool(*b),
        WireConfigValue::Int(i) => visitor.visit_i64(*i),
        WireConfigValue::Float(f) => visitor.visit_f64(*f),
        WireConfigValue::String(s) => visitor.visit_borrowed_str(s.as_str()),
        WireConfigValue::Array(items) => visitor.visit_seq(WireSeqAccess { iter: items.iter(), depth: self.depth }),
        WireConfigValue::Object(entries) => visitor.visit_map(WireMapAccess { iter: entries.iter(), current: None, depth: self.depth }),
      }
    }

    fn deserialize_i8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      match self.value {
        WireConfigValue::Int(i) => visit_checked_int(*i, "i8", Visitor::visit_i8, visitor),
        _ => self.deserialize_any(visitor),
      }
    }

    fn deserialize_i16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      match self.value {
        WireConfigValue::Int(i) => visit_checked_int(*i, "i16", Visitor::visit_i16, visitor),
        _ => self.deserialize_any(visitor),
      }
    }

    fn deserialize_i32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      match self.value {
        WireConfigValue::Int(i) => visit_checked_int(*i, "i32", Visitor::visit_i32, visitor),
        _ => self.deserialize_any(visitor),
      }
    }

    fn deserialize_i128<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      match self.value {
        WireConfigValue::Int(i) => visitor.visit_i128(i128::from(*i)),
        _ => self.deserialize_any(visitor),
      }
    }

    fn deserialize_u8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      match self.value {
        WireConfigValue::Int(i) => visit_checked_int(*i, "u8", Visitor::visit_u8, visitor),
        _ => self.deserialize_any(visitor),
      }
    }

    fn deserialize_u16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      match self.value {
        WireConfigValue::Int(i) => visit_checked_int(*i, "u16", Visitor::visit_u16, visitor),
        _ => self.deserialize_any(visitor),
      }
    }

    fn deserialize_u32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      match self.value {
        WireConfigValue::Int(i) => visit_checked_int(*i, "u32", Visitor::visit_u32, visitor),
        _ => self.deserialize_any(visitor),
      }
    }

    fn deserialize_u64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      match self.value {
        WireConfigValue::Int(i) => visit_checked_int(*i, "u64", Visitor::visit_u64, visitor),
        _ => self.deserialize_any(visitor),
      }
    }

    fn deserialize_u128<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      match self.value {
        WireConfigValue::Int(i) => visit_checked_int(*i, "u128", Visitor::visit_u128, visitor),
        _ => self.deserialize_any(visitor),
      }
    }

    fn deserialize_f32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      match self.value {
        WireConfigValue::Float(f) => visitor.visit_f32(*f as f32),
        WireConfigValue::Int(i) => visitor.visit_f32(*i as f32),
        _ => self.deserialize_any(visitor),
      }
    }

    fn deserialize_f64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      match self.value {
        WireConfigValue::Float(f) => visitor.visit_f64(*f),
        WireConfigValue::Int(i) => visitor.visit_f64(*i as f64),
        _ => self.deserialize_any(visitor),
      }
    }

    fn deserialize_char<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      match self.value {
        WireConfigValue::String(s) => visit_single_char(s, visitor),
        _ => self.deserialize_any(visitor),
      }
    }

    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      match self.value {
        WireConfigValue::String(s) => visitor.visit_borrowed_bytes(s.as_bytes()),
        WireConfigValue::Array(items) => {
          let _ = check_depth(self.depth)?;
          let mut buf = Vec::with_capacity(items.len());
          for item in items {
            match item {
              WireConfigValue::Int(i) => buf.push(u8::try_from(*i).map_err(|_| GuestError::ConfigDecode(format!("byte value {i} out of range for u8")))?),
              _ => return Err(GuestError::ConfigDecode(alloc::string::String::from("expected integer byte in byte array"))),
            }
          }
          visitor.visit_byte_buf(buf)
        }
        _ => self.deserialize_any(visitor),
      }
    }

    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      self.deserialize_bytes(visitor)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      match self.value {
        WireConfigValue::Null => visitor.visit_none(),
        _ => visitor.visit_some(self),
      }
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, GuestError> {
      visitor.visit_newtype_struct(self)
    }

    fn deserialize_enum<V: Visitor<'de>>(self, _name: &'static str, _variants: &'static [&'static str], visitor: V) -> Result<V::Value, GuestError> {
      match self.value {
        WireConfigValue::String(s) => visitor.visit_enum(IntoDeserializer::<GuestError>::into_deserializer(s.as_str())),
        WireConfigValue::Object(entries) if entries.len() == 1 => {
          let (variant, payload) = &entries[0];
          visitor.visit_enum(WireEnumAccess { variant: variant.as_str(), value: payload, depth: self.depth })
        }
        _ => Err(GuestError::ConfigDecode(alloc::string::String::from("expected enum string or single-entry object"))),
      }
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      visitor.visit_unit()
    }

    serde::forward_to_deserialize_any! {
      bool i64 str string unit unit_struct seq tuple tuple_struct map struct identifier
    }
  }

  struct WireSeqAccess<'a> {
    iter: core::slice::Iter<'a, WireConfigValue>,
    depth: usize,
  }

  impl<'de> SeqAccess<'de> for WireSeqAccess<'de> {
    type Error = GuestError;
    fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, GuestError> {
      let Some(item) = self.iter.next() else {
        return Ok(None);
      };
      let next_depth = check_depth(self.depth)?;
      seed.deserialize(WireValueDeserializer { value: item, depth: next_depth }).map(Some)
    }
    fn size_hint(&self) -> Option<usize> {
      Some(self.iter.len())
    }
  }

  struct WireMapAccess<'a> {
    iter: core::slice::Iter<'a, (alloc::string::String, WireConfigValue)>,
    current: Option<&'a WireConfigValue>,
    depth: usize,
  }

  impl<'de> MapAccess<'de> for WireMapAccess<'de> {
    type Error = GuestError;
    fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, GuestError> {
      match self.iter.next() {
        Some((k, v)) => {
          self.current = Some(v);
          seed.deserialize(IntoDeserializer::<GuestError>::into_deserializer(k.as_str())).map(Some)
        }
        None => Ok(None),
      }
    }
    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, GuestError> {
      let value = self.current.take().ok_or_else(|| GuestError::ConfigDecode(alloc::string::String::from("map value requested before key")))?;
      let next_depth = check_depth(self.depth)?;
      seed.deserialize(WireValueDeserializer { value, depth: next_depth })
    }
    fn size_hint(&self) -> Option<usize> {
      Some(self.iter.len())
    }
  }

  struct WireEnumAccess<'a> {
    variant: &'a str,
    value: &'a WireConfigValue,
    depth: usize,
  }

  impl<'de> EnumAccess<'de> for WireEnumAccess<'de> {
    type Error = GuestError;
    type Variant = WireVariantAccess<'de>;
    fn variant_seed<V: DeserializeSeed<'de>>(self, seed: V) -> Result<(V::Value, Self::Variant), GuestError> {
      let val = seed.deserialize(IntoDeserializer::<GuestError>::into_deserializer(self.variant))?;
      Ok((val, WireVariantAccess { value: self.value, depth: self.depth }))
    }
  }

  struct WireVariantAccess<'a> {
    value: &'a WireConfigValue,
    depth: usize,
  }

  impl<'de> VariantAccess<'de> for WireVariantAccess<'de> {
    type Error = GuestError;
    fn unit_variant(self) -> Result<(), GuestError> {
      match self.value {
        WireConfigValue::Null => Ok(()),
        _ => Err(GuestError::ConfigDecode(alloc::string::String::from("expected null for unit variant"))),
      }
    }
    fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, seed: T) -> Result<T::Value, GuestError> {
      let next_depth = check_depth(self.depth)?;
      seed.deserialize(WireValueDeserializer { value: self.value, depth: next_depth })
    }
    fn tuple_variant<V: Visitor<'de>>(self, _len: usize, visitor: V) -> Result<V::Value, GuestError> {
      let next_depth = check_depth(self.depth)?;
      de::Deserializer::deserialize_seq(WireValueDeserializer { value: self.value, depth: next_depth }, visitor)
    }
    fn struct_variant<V: Visitor<'de>>(self, _fields: &'static [&'static str], visitor: V) -> Result<V::Value, GuestError> {
      let next_depth = check_depth(self.depth)?;
      de::Deserializer::deserialize_map(WireValueDeserializer { value: self.value, depth: next_depth }, visitor)
    }
  }
}

#[cfg(feature = "runtime")]
fn decode_str<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
  decode(bytes).map_err(|e| e.to_string())
}

#[cfg(feature = "runtime")]
fn encode_str<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, String> {
  encode(value).map_err(|e| e.to_string())
}

#[cfg(all(feature = "runtime", target_arch = "wasm32"))]
mod host {
  use crate::HostLogLevel;
  pub(super) use crate::wit::cordis::plugin::host::{self as wit_host, call, emit, provide, subscribe};
  pub(super) fn log(level: HostLogLevel, message: &str) {
    wit_host::log(
      match level {
        HostLogLevel::Trace => wit_host::Level::Trace,
        HostLogLevel::Debug => wit_host::Level::Debug,
        HostLogLevel::Info => wit_host::Level::Info,
        HostLogLevel::Warn => wit_host::Level::Warn,
        HostLogLevel::Error => wit_host::Level::Error,
      },
      message,
    );
  }
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod host {
  use crate::{HostLogLevel, String, Vec};
  const UNSUPPORTED_HOST_MSG: &str = "cordis:plugin/host@1.0.0 is only available on wasm32 targets";
  fn unsupported<T>() -> Result<T, String> {
    Err(String::from(UNSUPPORTED_HOST_MSG))
  }
  pub(super) fn log(_level: HostLogLevel, _message: &str) {}
  pub(super) fn subscribe(_topic: &str) -> Result<(), String> {
    unsupported()
  }
  pub(super) fn emit(_topic: &str, _payload: &[u8]) -> Result<u32, String> {
    unsupported()
  }
  pub(super) fn provide(_service: &str) -> Result<(), String> {
    unsupported()
  }
  pub(super) fn call(_service: &str, _method: &str, _payload: &[u8]) -> Result<Vec<u8>, String> {
    unsupported()
  }
}

#[cfg(all(feature = "runtime", target_arch = "wasm32"))]
#[doc(hidden)]
#[allow(unsafe_code)]
pub mod wit {
  wit_bindgen::generate!({ path: "../cordis-package-wasm/wit/plugin.wit", world: "plugin", pub_export_macro: true, export_macro_name: "export_wit_plugin" });
}

pub use alloc::collections::BTreeMap;
pub use alloc::string::{String, ToString};
pub use alloc::{format, vec, vec::Vec};
pub use codec::{DEFAULT_MAX_WIRE_DEPTH, DEFAULT_MAX_WIRE_PAYLOAD_BYTES, GuestError, MAX_WIRE_PAYLOAD_BYTES, decode, decode_bounded, decode_bounded_with_depth, encode, encode_bounded};
pub use config::{ConfigFieldSchema, ConfigFieldType, ConfigSchema, MAX_CONFIG_DECODE_DEPTH, WasmConfigEntry, WasmConfigField, WasmConfigValue, WireConfigValue, config_entry_str};
#[cfg(feature = "runtime")]
pub use rpc::http::{HttpRequestStream, HttpResponseStream};
#[cfg(feature = "runtime")]
pub use rpc::{kv::KvStore, logger::Logger};
#[cfg(feature = "runtime")]
pub use runtime::{
  HttpNext, HttpRouteKind, HttpRouter, HttpStreamBody, HttpStreamProducer, IncomingRequest, RequestBodyReader, ServiceRouter, call, call_raw, debug, emit, emit_raw, error, info, log, on, on_dispose,
  on_raw, provide, register_callback, register_callback_raw, trace, unregister_callback, warn,
};
pub use serde::{Deserialize, Serialize};
pub use services::logger::HostLogLevel;
pub use services::server::{
  HttpRequestBodyCloseRequest, HttpRequestBodyCloseResponse, HttpRequestBodyReadRequest, HttpRequestBodyReadResponse, HttpRequestEnvelope, HttpResponseEnvelope, HttpStreamingRequestEnvelope,
  POSTCARD_CONTENT_TYPE,
};
pub use services::{
  SERVICE_ENV, SERVICE_FS, SERVICE_HTTP, SERVICE_KV, SERVICE_LOGGER, SERVICE_SERVER, SERVICE_SSR, SERVICE_TIMER, SERVICE_VARIABLES, env, http, kv, logger, server, ssr, timer, variables,
};

/// Guest byte-bus runtime, local callback dispatch, and declarative RPC/HTTP routers.
#[cfg(feature = "runtime")]
pub mod runtime {
  use crate::codec::{DEFAULT_MAX_WIRE_PAYLOAD_BYTES, GuestError, decode, encode_into_bounded};
  use crate::services::SERVICE_SERVER;
  use crate::services::server::{
    HttpRequestBodyReadResponse, HttpRequestEnvelope, HttpResponseEnvelope, HttpStreamChunkRequest, HttpStreamChunkResponse, HttpStreamRouteCloseRequest, HttpStreamRouteCloseResponse,
    HttpStreamRouteResponse, HttpStreamingRequestEnvelope,
  };
  use crate::{BTreeMap, HostLogLevel, String, ToString, Vec, decode_str, encode_str, format, host, rpc, vec};
  use alloc::{boxed::Box, sync::Arc};
  use serde::{Serialize, de::DeserializeOwned};
  use std::collections::{HashMap as Map, hash_map::Entry as MapEntry};

  /// Next-handler callback passed to [`HttpRouter::wrap`] middleware layers.
  pub type HttpNext<'a> = &'a mut dyn FnMut(HttpRequestEnvelope) -> Result<HttpResponseEnvelope, String>;
  /// Pull-based chunk producer for a managed streaming HTTP route.
  pub type HttpStreamProducer = Box<dyn FnMut(Option<u32>) -> Result<HttpStreamChunkResponse, String> + Send>;

  /// Kind of HTTP route registered by [`HttpRouter`].
  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub enum HttpRouteKind {
    Buffered,
    Streaming,
    InboundStreaming,
    DuplexStreaming,
  }

  fn is_host_closed_inbound_error(err: &str) -> bool {
    let bytes = err.as_bytes();
    [b"closed".as_slice(), b"not found", b"timed out", b"exceeds maximum"].iter().any(|n| bytes.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n)))
  }

  /// Pull-based reader for an inbound HTTP request body stream on [`SERVICE_SERVER`].
  ///
  /// Automatically calls `request_body_close` on [`Drop`] if not already closed or at EOF.
  #[derive(Debug)]
  pub struct RequestBodyReader {
    stream_id: u64,
    closed: bool,
  }

  impl RequestBodyReader {
    pub const fn new(stream_id: u64) -> Self {
      Self { stream_id, closed: false }
    }
    pub const fn stream_id(&self) -> u64 {
      self.stream_id
    }
    pub const fn is_closed(&self) -> bool {
      self.closed
    }
    pub fn read_chunk(&mut self, max_bytes: Option<u32>) -> Result<HttpRequestBodyReadResponse, String> {
      if self.closed {
        return Err(String::from("http request body stream is already closed"));
      }
      rpc::server::request_body_read(self.stream_id, max_bytes).inspect(|r| self.closed |= r.eof).inspect_err(|e| self.closed |= is_host_closed_inbound_error(e))
    }
    pub fn read_to_end(&mut self, max_bytes: usize) -> Result<Vec<u8>, String> {
      let mut out = Vec::new();
      loop {
        let remaining = max_bytes.saturating_sub(out.len());
        let limit = u32::try_from(remaining.saturating_add(1)).unwrap_or(u32::MAX);
        let resp = self.read_chunk(Some(limit)).inspect_err(|_| {
          let _ = self.close();
        })?;
        if resp.chunk.len() > remaining {
          let total = out.len().saturating_add(resp.chunk.len());
          let _ = self.close();
          return Err(format!("http request body stream exceeded max_bytes limit ({total} > {max_bytes})"));
        }
        if out.is_empty() {
          out = resp.chunk;
        } else {
          out.extend_from_slice(&resp.chunk);
        }
        if resp.eof {
          return Ok(out);
        }
      }
    }
    pub fn close(&mut self) -> Result<bool, String> {
      if self.closed {
        return Ok(false);
      }
      self.closed = true;
      rpc::server::request_body_close(self.stream_id)
    }
  }

  impl Drop for RequestBodyReader {
    fn drop(&mut self) {
      let _ = self.close();
    }
  }

  /// Incoming HTTP request with metadata and a lazy pull-based [`RequestBodyReader`].
  #[derive(Debug)]
  pub struct IncomingRequest {
    method: String,
    url: String,
    path: String,
    query: Vec<(String, String)>,
    headers: Vec<(String, String)>,
    params: BTreeMap<String, String>,
    body: RequestBodyReader,
  }

  impl IncomingRequest {
    pub fn from_envelope(env: HttpStreamingRequestEnvelope) -> Self {
      Self { method: env.method, url: env.url, path: env.path, query: env.query, headers: env.headers, params: env.params, body: RequestBodyReader::new(env.body_stream_id) }
    }
    pub fn method(&self) -> &str {
      &self.method
    }
    pub fn url(&self) -> &str {
      &self.url
    }
    pub fn path(&self) -> &str {
      &self.path
    }
    pub fn query(&self) -> &[(String, String)] {
      &self.query
    }
    pub fn headers(&self) -> &[(String, String)] {
      &self.headers
    }
    pub fn params(&self) -> &BTreeMap<String, String> {
      &self.params
    }
    pub fn header(&self, name: &str) -> Option<&str> {
      self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
    pub fn query_param(&self, name: &str) -> Option<&str> {
      self.query.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
    pub fn param(&self, name: &str) -> Option<&str> {
      self.params.get(name).map(String::as_str)
    }
    pub fn body(&mut self) -> &mut RequestBodyReader {
      &mut self.body
    }
    pub fn into_body(self) -> RequestBodyReader {
      self.body
    }
  }

  impl From<HttpStreamingRequestEnvelope> for IncomingRequest {
    fn from(env: HttpStreamingRequestEnvelope) -> Self {
      Self::from_envelope(env)
    }
  }

  struct StreamCloseGuard(Option<DisposeCallback>);
  impl Drop for StreamCloseGuard {
    fn drop(&mut self) {
      if let Some(cb) = self.0.take() {
        cb();
      }
    }
  }

  /// Streaming HTTP route response head paired with an optional pull-based chunk producer.
  pub struct HttpStreamBody {
    pub status: u16,
    pub status_text: String,
    pub headers: Vec<(String, String)>,
    pub initial_chunk: Vec<u8>,
    pub eof: bool,
    producer: Option<HttpStreamProducer>,
    on_close: Option<StreamCloseGuard>,
  }

  macro_rules! stream_setters {
    ($($name:ident : $ty:ty => $conv:ident;)*) => {
      $(pub fn $name(mut self, value: $ty) -> Self { self.$name = value.$conv(); self })*
    };
  }

  impl HttpStreamBody {
    /// Creates a streaming response with `status` and no initial chunk.
    pub fn new(status: u16) -> Self {
      Self { status, status_text: String::new(), headers: Vec::new(), initial_chunk: Vec::new(), eof: false, producer: None, on_close: None }
    }
    /// Creates a `200 OK` streaming response.
    pub fn ok() -> Self {
      Self::new(200)
    }
    /// Creates a `200 OK` Server-Sent Events (`text/event-stream`) streaming response.
    pub fn sse() -> Self {
      Self::ok().header("content-type", "text/event-stream; charset=utf-8").header("cache-control", "no-cache")
    }
    stream_setters! { status: u16 => into; status_text: impl Into<String> => into; initial_chunk: impl Into<Vec<u8>> => into; eof: bool => into; }
    /// Appends a response header.
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
      self.headers.push((name.into(), value.into()));
      self
    }
    /// Attaches a pull-based chunk producer invoked on each host `stream_chunk` request.
    pub fn chunks<F: FnMut(Option<u32>) -> Result<HttpStreamChunkResponse, String> + Send + 'static>(mut self, producer: F) -> Self {
      self.producer = Some(Box::new(producer));
      self
    }
    /// Attaches a finite iterator of byte chunks as the pull-based chunk producer.
    ///
    /// Empty iterator chunks are skipped, and chunks larger than the host's `max_bytes`
    /// pull budget are sliced across subsequent pulls before advancing the iterator.
    pub fn from_chunks<I: IntoIterator<Item = Vec<u8>>>(self, chunks: I) -> Self
    where
      I::IntoIter: Send + 'static,
    {
      let mut iter = chunks.into_iter().filter(|c| !c.is_empty()).peekable();
      if iter.peek().is_none() {
        return self.eof(true);
      }
      let mut pending = Vec::new();
      let mut offset = 0usize;
      self.chunks(move |max_bytes| {
        if offset >= pending.len() {
          match iter.next() {
            Some(buf) => {
              pending = buf;
              offset = 0;
            }
            None => return Ok(HttpStreamChunkResponse { chunk: Vec::new(), eof: true }),
          }
        }
        let remaining = pending.len() - offset;
        let limit = max_bytes.map(|n| usize::try_from(n).unwrap_or(usize::MAX).max(1));
        if limit.is_none_or(|cap| remaining <= cap) {
          let chunk = if offset == 0 { core::mem::take(&mut pending) } else { pending[offset..].to_vec() };
          pending.clear();
          offset = 0;
          let eof = iter.peek().is_none();
          Ok(HttpStreamChunkResponse { chunk, eof })
        } else {
          let cap = limit.unwrap_or(remaining);
          let end = offset + cap;
          let chunk = pending[offset..end].to_vec();
          offset = end;
          Ok(HttpStreamChunkResponse { chunk, eof: false })
        }
      })
    }
    /// Attaches a cleanup callback invoked once when the stream ends or is dropped.
    pub fn on_close<F: FnOnce() + Send + 'static>(mut self, cb: F) -> Self {
      if let Some(mut old) = self.on_close.replace(StreamCloseGuard(Some(Box::new(cb)))) {
        old.0 = None;
      }
      self
    }
  }

  enum HttpRouteOutput {
    Buffered(HttpResponseEnvelope),
    Streaming(HttpStreamBody),
  }

  struct ActiveStream {
    producer: HttpStreamProducer,
    _on_close: Option<StreamCloseGuard>,
  }

  type EventHandler = Box<dyn FnMut(&[u8]) -> Result<(), String> + Send>;
  type RpcHandler = Box<dyn FnMut(&str, &[u8]) -> Result<Vec<u8>, String> + Send>;
  type CallbackHandler = Box<dyn FnMut(&[u8]) -> Result<Vec<u8>, String> + Send>;
  type UnifiedHttpHandler = Box<dyn FnMut(HttpRequestEnvelope) -> Result<HttpRouteOutput, String> + Send>;
  type StreamingInputHttpHandler = Box<dyn FnMut(IncomingRequest) -> Result<HttpRouteOutput, String> + Send>;
  type HttpMiddleware = Arc<dyn Fn(HttpRequestEnvelope, HttpNext<'_>) -> Result<HttpResponseEnvelope, String> + Send + Sync>;
  type DisposeCallback = Box<dyn FnOnce() + Send>;

  #[derive(Default)]
  struct RuntimeState {
    event_handlers: Map<String, Vec<EventHandler>>,
    callback_handlers: Map<String, Map<String, Option<CallbackHandler>>>,
    service_handlers: Map<String, RpcHandler>,
    http_route_handlers: Map<String, Option<CallbackHandler>>,
    http_route_keys: Map<u64, String>,
    active_streams: Map<u64, ActiveStream>,
    has_managed_streams: bool,
    next_http_route_key: u64,
    next_stream_id: u64,
    disposers: Vec<DisposeCallback>,
    encode_buf: Vec<u8>,
  }

  mod state_cell {
    use super::RuntimeState;
    use core::cell::RefCell;
    std::thread_local! { static RUNTIME: RefCell<RuntimeState> = RefCell::new(RuntimeState::default()); }
    pub(super) fn with_state<R>(f: impl FnOnce(&mut RuntimeState) -> R) -> R {
      RUNTIME.with(|cell| f(&mut cell.borrow_mut()))
    }
  }

  fn with_state<R>(f: impl FnOnce(&mut RuntimeState) -> R) -> R {
    state_cell::with_state(f)
  }

  fn map_upsert<V>(map: &mut Map<String, V>, key: &str, val: V) {
    if let Some(slot) = map.get_mut(key) {
      *slot = val;
    } else {
      map.insert(key.to_string(), val);
    }
  }

  /// Encodes `value` into a reusable scratch buffer (reentrancy-safe, capped at 64 KiB) and passes `&[u8]` to `f`.
  pub(super) fn with_encoded<T: Serialize + ?Sized, R>(value: &T, f: impl FnOnce(&[u8]) -> R) -> Result<R, GuestError> {
    const MAX_SCRATCH_CAP: usize = 64 * 1024;
    let mut buf = with_state(|s| core::mem::take(&mut s.encode_buf));
    let res = encode_into_bounded(value, &mut buf, DEFAULT_MAX_WIRE_PAYLOAD_BYTES).map(|()| f(&buf));
    buf.clear();
    if buf.capacity() <= MAX_SCRATCH_CAP {
      with_state(|s| {
        if s.encode_buf.capacity() < buf.capacity() {
          s.encode_buf = buf;
        }
      });
    }
    res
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
      let cb: EventHandler = Box::new(handler);
      if let Some(list) = state.event_handlers.get_mut(topic) {
        list.push(cb);
      } else {
        state.event_handlers.insert(topic.to_string(), vec![cb]);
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
    with_state(|state| map_upsert(&mut state.service_handlers, service, Box::new(handler)));
    Ok(())
  }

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
      let cb = Some(Box::new(handler) as CallbackHandler);
      if let Some(methods) = state.callback_handlers.get_mut(service) {
        map_upsert(methods, method, cb);
      } else {
        state.callback_handlers.insert(service.to_string(), Map::from([(method.to_string(), cb)]));
      }
    });
  }

  /// Removes a local `(service, method)` callback.
  pub fn unregister_callback(service: &str, method: &str) -> bool {
    with_state(|state| {
      let removed = state.callback_handlers.get_mut(service).and_then(|m| m.remove(method)).is_some();
      if removed && state.callback_handlers.get(service).is_some_and(Map::is_empty) {
        state.callback_handlers.remove(service);
      }
      removed
    })
  }

  /// Calls a host or guest service over the binary `postcard` byte-bus.
  pub fn call<Req: Serialize + ?Sized, Res: DeserializeOwned>(service: &str, method: &str, req: &Req) -> Result<Res, GuestError> {
    decode(&with_encoded(req, |payload| host::call(service, method, payload).map_err(GuestError::Host))??)
  }
  /// Calls a host or guest service with raw bytes over the byte-bus.
  pub fn call_raw(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
    host::call(service, method, payload)
  }
  /// Registers a callback to execute during `guest.dispose`.
  pub fn on_dispose<F: FnOnce() + Send + 'static>(cb: F) {
    with_state(|state| state.disposers.push(Box::new(cb)));
  }

  /// Dispatches an incoming `guest.on-event` call to registered topic handlers.
  pub fn dispatch_event(topic: &str, payload: &[u8]) -> Result<(), String> {
    let Some((key, mut handlers)) = with_state(|state| state.event_handlers.remove_entry(topic)) else {
      return Ok(());
    };
    let res = handlers.iter_mut().try_for_each(|h| h(payload));
    with_state(|state| {
      if let Some(reentrant) = state.event_handlers.get_mut(&key) {
        handlers.append(reentrant);
        *reentrant = handlers;
      } else if !handlers.is_empty() {
        state.event_handlers.insert(key, handlers);
      }
    });
    res
  }

  fn call_slot(mut slot_of: impl FnMut(&mut RuntimeState) -> Option<&mut Option<CallbackHandler>>, payload: &[u8]) -> Option<Result<Vec<u8>, String>> {
    let mut cb = with_state(|state| slot_of(state).and_then(Option::take))?;
    let res = cb(payload);
    with_state(|state| _ = slot_of(state).map(|slot| slot.get_or_insert(cb)));
    Some(res)
  }

  /// Dispatches an incoming `guest.on-call` request to a local callback or service handler.
  pub fn dispatch_call(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
    if let Some(res) = call_slot(|s| s.callback_handlers.get_mut(service).and_then(|m| m.get_mut(method)), payload) {
      return res;
    }
    if service == SERVICE_SERVER {
      if let Some(res) = call_slot(|s| s.http_route_handlers.get_mut(method), payload) {
        return res;
      }
      match method {
        rpc::server::METHOD_STREAM_CHUNK if with_state(|s| s.has_managed_streams) => {
          let req: HttpStreamChunkRequest = decode_str(payload)?;
          let mut stream = with_state(|s| s.active_streams.remove(&req.stream_id)).ok_or_else(|| format!("unknown stream {}", req.stream_id))?;
          let resp = (stream.producer)(req.max_bytes)?;
          if !resp.eof {
            let leftover = with_state(|s| match s.active_streams.entry(req.stream_id) {
              MapEntry::Vacant(slot) => {
                slot.insert(stream);
                None
              }
              MapEntry::Occupied(_) => Some(stream),
            });
            drop(leftover);
          }
          return encode_str(&resp);
        }
        rpc::server::METHOD_STREAM_CLOSE if with_state(|s| s.has_managed_streams) => {
          let req: HttpStreamRouteCloseRequest = decode_str(payload)?;
          let closed = with_state(|s| s.active_streams.remove(&req.stream_id)).is_some();
          return encode_str(&HttpStreamRouteCloseResponse { closed });
        }
        _ => {}
      }
    }
    let (key, mut handler) = with_state(|s| s.service_handlers.remove_entry(service)).ok_or_else(|| format!("no handler registered for service \"{service}\" method \"{method}\""))?;
    let res = handler(method, payload);
    with_state(|s| {
      s.service_handlers.entry(key).or_insert(handler);
    });
    res
  }

  /// Runs all registered disposers in LIFO order and clears runtime state.
  pub fn run_disposers() {
    let RuntimeState { active_streams, disposers, .. } = with_state(core::mem::take);
    drop(active_streams);
    disposers.into_iter().rev().for_each(|cb| cb());
  }

  /// O(1) method dispatcher for a guest-provided RPC service.
  #[derive(Default)]
  pub struct ServiceRouter {
    handlers: Map<String, CallbackHandler>,
  }

  impl ServiceRouter {
    pub fn new() -> Self {
      Self::default()
    }
    pub fn method<Req: DeserializeOwned + 'static, Res: Serialize + 'static, F: FnMut(Req) -> Result<Res, String> + Send + 'static>(self, name: impl Into<String>, handler: F) -> Self {
      self.method_raw(name, typed_callback(handler))
    }
    pub fn method_raw<F: FnMut(&[u8]) -> Result<Vec<u8>, String> + Send + 'static>(mut self, name: impl Into<String>, handler: F) -> Self {
      self.handlers.insert(name.into(), Box::new(handler));
      self
    }
    pub fn dispatch(&mut self, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
      self.handlers.get_mut(method).map_or_else(|| Err(format!("unknown method \"{method}\"")), |h| h(payload))
    }
    pub fn register(mut self, service: &str) -> Result<(), GuestError> {
      provide(service, move |method, payload| self.dispatch(method, payload))
    }
  }

  enum HttpRouteHandler {
    Buffered(UnifiedHttpHandler),
    InboundStream(StreamingInputHttpHandler),
  }

  struct HttpRouteEntry {
    kind: HttpRouteKind,
    method: String,
    path: String,
    handler: HttpRouteHandler,
  }

  fn join_paths(prefix: &str, path: &str) -> String {
    let mut out = String::new();
    for seg in prefix.split('/').chain(path.split('/')).filter(|s| !s.is_empty()) {
      out.push('/');
      out.push_str(seg);
    }
    if out.is_empty() {
      out.push('/');
    }
    out
  }

  fn apply_middlewares(mut routes: Vec<HttpRouteEntry>, middlewares: Vec<HttpMiddleware>) -> Vec<HttpRouteEntry> {
    for mw in middlewares.into_iter().rev() {
      for entry in &mut routes {
        let HttpRouteHandler::Buffered(inner_slot) = &mut entry.handler else {
          continue;
        };
        let mut inner = core::mem::replace(inner_slot, Box::new(|_| unreachable!()));
        let (layer, is_streaming) = (Arc::clone(&mw), entry.kind == HttpRouteKind::Streaming);
        *inner_slot = Box::new(move |req| {
          let mut stashed: Option<HttpStreamBody> = None;
          let mut next = |req: HttpRequestEnvelope| match inner(req)? {
            HttpRouteOutput::Buffered(res) => Ok(res),
            HttpRouteOutput::Streaming(mut body) => {
              let head = HttpResponseEnvelope { status: body.status, status_text: core::mem::take(&mut body.status_text), headers: core::mem::take(&mut body.headers), body: Vec::new() };
              stashed = Some(body);
              Ok(head)
            }
          };
          let res = layer(req, &mut next)?;
          if !is_streaming {
            return Ok(HttpRouteOutput::Buffered(res));
          }
          let body = match stashed {
            Some(mut body) if res.body.is_empty() => {
              (body.status, body.status_text, body.headers) = (res.status, res.status_text, res.headers);
              body
            }
            _ => HttpStreamBody { status: res.status, status_text: res.status_text, headers: res.headers, initial_chunk: res.body, eof: true, producer: None, on_close: None },
          };
          Ok(HttpRouteOutput::Streaming(body))
        });
      }
    }
    routes
  }

  fn finish_stream_response(mut body: HttpStreamBody) -> HttpStreamRouteResponse {
    let stream_id = with_state(|s| {
      s.next_stream_id = s.next_stream_id.checked_add(1).unwrap_or(1);
      s.next_stream_id
    });
    let eof = body.eof || body.producer.is_none();
    if !eof && let Some(producer) = body.producer.take() {
      let on_close = body.on_close.take();
      drop(with_state(|s| s.active_streams.insert(stream_id, ActiveStream { producer, _on_close: on_close })));
    }
    HttpStreamRouteResponse { status: body.status, status_text: body.status_text, headers: body.headers, stream_id, initial_chunk: body.initial_chunk, eof }
  }

  macro_rules! http_verb_methods {
    ($($buf_fn:ident / $stream_fn:ident => $verb:literal;)*) => {
      $(
        pub fn $buf_fn<F: FnMut(HttpRequestEnvelope) -> Result<HttpResponseEnvelope, String> + Send + 'static>(self, path: impl Into<String>, handler: F) -> Self { self.route($verb, path, handler) }
        pub fn $stream_fn<F: FnMut(HttpRequestEnvelope) -> Result<HttpStreamBody, String> + Send + 'static>(self, path: impl Into<String>, handler: F) -> Self { self.stream_route($verb, path, handler) }
      )*
    };
  }

  /// Declarative HTTP route builder for buffered and streaming routes on [`SERVICE_SERVER`].
  #[derive(Default)]
  pub struct HttpRouter {
    routes: Vec<HttpRouteEntry>,
    middlewares: Vec<HttpMiddleware>,
  }

  impl HttpRouter {
    pub fn new() -> Self {
      Self::default()
    }
    pub fn route<F: FnMut(HttpRequestEnvelope) -> Result<HttpResponseEnvelope, String> + Send + 'static>(mut self, method: impl Into<String>, path: impl Into<String>, mut handler: F) -> Self {
      self.routes.push(HttpRouteEntry {
        kind: HttpRouteKind::Buffered,
        method: method.into(),
        path: path.into(),
        handler: HttpRouteHandler::Buffered(Box::new(move |req| handler(req).map(HttpRouteOutput::Buffered))),
      });
      self
    }
    pub fn stream_route<F: FnMut(HttpRequestEnvelope) -> Result<HttpStreamBody, String> + Send + 'static>(mut self, method: impl Into<String>, path: impl Into<String>, mut handler: F) -> Self {
      self.routes.push(HttpRouteEntry {
        kind: HttpRouteKind::Streaming,
        method: method.into(),
        path: path.into(),
        handler: HttpRouteHandler::Buffered(Box::new(move |req| handler(req).map(HttpRouteOutput::Streaming))),
      });
      self
    }
    pub fn inbound_stream_route<F: FnMut(IncomingRequest) -> Result<HttpResponseEnvelope, String> + Send + 'static>(
      mut self, method: impl Into<String>, path: impl Into<String>, mut handler: F,
    ) -> Self {
      self.routes.push(HttpRouteEntry {
        kind: HttpRouteKind::InboundStreaming,
        method: method.into(),
        path: path.into(),
        handler: HttpRouteHandler::InboundStream(Box::new(move |req| handler(req).map(HttpRouteOutput::Buffered))),
      });
      self
    }
    pub fn duplex_stream_route<F: FnMut(IncomingRequest) -> Result<HttpStreamBody, String> + Send + 'static>(mut self, method: impl Into<String>, path: impl Into<String>, mut handler: F) -> Self {
      self.routes.push(HttpRouteEntry {
        kind: HttpRouteKind::DuplexStreaming,
        method: method.into(),
        path: path.into(),
        handler: HttpRouteHandler::InboundStream(Box::new(move |req| handler(req).map(HttpRouteOutput::Streaming))),
      });
      self
    }
    http_verb_methods! {
      get / stream_get => "GET";
      head / stream_head => "HEAD";
      post / stream_post => "POST";
      put / stream_put => "PUT";
      patch / stream_patch => "PATCH";
      delete / stream_delete => "DELETE";
      options / stream_options => "OPTIONS";
      any / stream_any => "ALL";
    }
    pub fn wrap<M: Fn(HttpRequestEnvelope, HttpNext<'_>) -> Result<HttpResponseEnvelope, String> + Send + Sync + 'static>(mut self, middleware: M) -> Self {
      self.middlewares.push(Arc::new(middleware));
      self
    }
    pub fn nest(mut self, prefix: impl AsRef<str>, sub_router: HttpRouter) -> Self {
      let prefix = prefix.as_ref();
      self.routes.extend(sub_router.into_wrapped_routes().into_iter().map(|mut entry| {
        entry.path = join_paths(prefix, &entry.path);
        entry
      }));
      self
    }
    pub fn merge(mut self, other: HttpRouter) -> Self {
      self.routes = apply_middlewares(self.routes, core::mem::take(&mut self.middlewares));
      self.routes.extend(other.into_wrapped_routes());
      self
    }
    fn into_wrapped_routes(self) -> Vec<HttpRouteEntry> {
      apply_middlewares(self.routes, self.middlewares)
    }
    pub fn register(self) -> Result<Vec<u64>, String> {
      self.register_routes_with(
        |kind, method, path, key| match kind {
          HttpRouteKind::Buffered => rpc::server::register_route(method, path, key),
          HttpRouteKind::Streaming => rpc::server::register_streaming_route(method, path, key),
          HttpRouteKind::InboundStreaming => rpc::server::register_inbound_streaming_route(method, path, key),
          HttpRouteKind::DuplexStreaming => rpc::server::register_duplex_streaming_route(method, path, key),
        },
        rpc::server::unregister_route,
      )
    }
    pub fn unregister_route(route_id: u64) -> Result<bool, String> {
      Self::unregister_route_with(route_id, rpc::server::unregister_route)
    }
    pub fn unregister_route_with<U: FnOnce(u64) -> Result<bool, String>>(route_id: u64, unregister_route: U) -> Result<bool, String> {
      let removed = unregister_route(route_id)?;
      if removed {
        remove_http_route_closure(route_id);
      }
      Ok(removed)
    }
    pub fn register_routes_with<R: FnMut(HttpRouteKind, &str, &str, &str) -> Result<u64, String>, U: FnMut(u64) -> Result<bool, String>>(
      self, mut register_route: R, mut unregister_route: U,
    ) -> Result<Vec<u64>, String> {
      let routes = self.into_wrapped_routes();
      let has_streaming = routes.iter().any(|r| matches!(r.kind, HttpRouteKind::Streaming | HttpRouteKind::DuplexStreaming));
      let (mut registered_ids, mut pending) = (Vec::with_capacity(routes.len()), Vec::with_capacity(routes.len()));
      let base_key = with_state(|s| {
        let start = s.next_http_route_key;
        s.next_http_route_key = start.saturating_add(routes.len() as u64);
        start
      });
      for (offset, entry) in routes.into_iter().enumerate() {
        let key = format!("http:{}:{}:{}", base_key.saturating_add(offset as u64), entry.method, entry.path);
        match register_route(entry.kind, &entry.method, &entry.path, &key) {
          Ok(route_id) => {
            registered_ids.push(route_id);
            let cb: CallbackHandler = match entry.handler {
              HttpRouteHandler::Buffered(mut handler) => Box::new(move |payload: &[u8]| match handler(decode_str(payload)?)? {
                HttpRouteOutput::Buffered(res) => encode_str(&res),
                HttpRouteOutput::Streaming(body) => encode_str(&finish_stream_response(body)),
              }),
              HttpRouteHandler::InboundStream(mut handler) => Box::new(move |payload: &[u8]| match handler(IncomingRequest::from_envelope(decode_str(payload)?))? {
                HttpRouteOutput::Buffered(res) => encode_str(&res),
                HttpRouteOutput::Streaming(body) => encode_str(&finish_stream_response(body)),
              }),
            };
            pending.push((route_id, key, cb));
          }
          Err(err) => {
            registered_ids.into_iter().rev().for_each(|id| _ = unregister_route(id));
            return Err(err);
          }
        }
      }
      with_state(|state| {
        state.has_managed_streams |= has_streaming;
        for (route_id, key, cb) in pending {
          state.http_route_keys.insert(route_id, key.clone());
          state.http_route_handlers.insert(key, Some(cb));
        }
      });
      Ok(registered_ids)
    }
  }

  pub(super) fn remove_http_route_closure(route_id: u64) -> bool {
    let removed = with_state(|state| state.http_route_keys.remove(&route_id).and_then(|key| state.http_route_handlers.remove(&key)));
    removed.is_some()
  }
}

/// Typed binary `postcard` RPC client wrappers for built-in Cordis host services.
#[cfg(feature = "runtime")]
pub mod rpc {
  use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
  };
  use serde::{Serialize, de::DeserializeOwned};

  use crate::decode_str;
  use crate::runtime::{call_raw, register_callback, unregister_callback, with_encoded};

  fn rpc_raw<Req: Serialize + ?Sized>(service: &str, method: &str, req: &Req) -> Result<Vec<u8>, String> {
    with_encoded(req, |payload| call_raw(service, method, payload)).map_err(|e| e.to_string())?
  }
  fn rpc<Req: Serialize + ?Sized, Res: DeserializeOwned>(service: &str, method: &str, req: &Req) -> Result<Res, String> {
    decode_str(&rpc_raw(service, method, req)?)
  }
  fn register_and_bind(reg: Result<u64, String>, bind: impl FnOnce()) -> Result<u64, String> {
    let id = reg?;
    bind();
    Ok(id)
  }
  fn unregister_and_unbind(unreg: Result<bool, String>, service: &str, event_name: &str) -> Result<bool, String> {
    let removed = unreg?;
    if removed {
      unregister_callback(service, event_name);
    }
    Ok(removed)
  }

  macro_rules! rpc_fns {
    ($service:expr; $($rest:tt)*) => { rpc_fns!(@item $service; $($rest)*); };
    (@item $service:expr;) => {};
    (@item $service:expr; $name:ident ($($arg:ident : $ty:ty),* $(,)?) => $method:literal, $req:expr => (); $($rest:tt)*) => {
      pub fn $name($($arg: $ty),*) -> Result<(), String> { rpc_raw($service, $method, $req).map(|_| ()) }
      rpc_fns!(@item $service; $($rest)*);
    };
    (@item $service:expr; $name:ident ($($arg:ident : $ty:ty),* $(,)?) => $method:literal, $req:expr => $res:ty : $field:ident -> $out:ty; $($rest:tt)*) => {
      pub fn $name($($arg: $ty),*) -> Result<$out, String> { rpc::<_, $res>($service, $method, $req).map(|r| r.$field) }
      rpc_fns!(@item $service; $($rest)*);
    };
    (@item $service:expr; $name:ident ($($arg:ident : $ty:ty),* $(,)?) => $method:literal, $req:expr => $res:ty; $($rest:tt)*) => {
      pub fn $name($($arg: $ty),*) -> Result<$res, String> { rpc($service, $method, $req) }
      rpc_fns!(@item $service; $($rest)*);
    };
  }

  macro_rules! callback_wrappers {
    ($service:expr; $($rest:tt)*) => { callback_wrappers!(@item $service; $($rest)*); };
    (@item $service:expr;) => {};
    (@item $service:expr; on $name:ident ($req:ty) -> $res:ty; $($rest:tt)*) => {
      pub fn $name<F: FnMut($req) -> Result<$res, String> + Send + 'static>(event_name: &str, handler: F) { register_callback($service, event_name, handler); }
      callback_wrappers!(@item $service; $($rest)*);
    };
    (@item $service:expr; on $name:ident ($a:ty, $b:ty) -> $res:ty; $($rest:tt)*) => {
      pub fn $name<F: FnMut($a, $b) -> Result<$res, String> + Send + 'static>(event_name: &str, mut handler: F) { register_callback($service, event_name, move |(a, b): ($a, $b)| handler(a, b)); }
      callback_wrappers!(@item $service; $($rest)*);
    };
    (@item $service:expr; off $name:ident; $($rest:tt)*) => {
      pub fn $name(event_name: &str) -> bool { unregister_callback($service, event_name) }
      callback_wrappers!(@item $service; $($rest)*);
    };
    (@item $service:expr; fixed $on:ident / $off:ident : $method:expr, ($req:ty) -> $res:ty; $($rest:tt)*) => {
      pub fn $on<F: FnMut($req) -> Result<$res, String> + Send + 'static>(handler: F) { register_callback($service, $method, handler); }
      pub fn $off() -> bool { unregister_callback($service, $method) }
      callback_wrappers!(@item $service; $($rest)*);
    };
    (@item $service:expr; unbind $name:ident ($id:ident) => $unreg:ident; $($rest:tt)*) => {
      pub fn $name($id: u64, event_name: &str) -> Result<bool, String> { unregister_and_unbind($unreg($id), $service, event_name) }
      callback_wrappers!(@item $service; $($rest)*);
    };
    (@item $service:expr; bind $name:ident ($($arg:ident : $ty:ty),* ; $ev:ident : impl AsRef<str> $(, $tail:ident : $tail_ty:ty)*) : ($($req:ty),+) -> $res:ty => $reg:expr, $on:ident; $($rest:tt)*) => {
      pub fn $name<F: FnMut($($req),+) -> Result<$res, String> + Send + 'static>($($arg: $ty,)* $ev: impl AsRef<str>, $($tail: $tail_ty,)* handler: F) -> Result<u64, String> {
        let $ev = $ev.as_ref();
        register_and_bind($reg, || $on($ev, handler))
      }
      callback_wrappers!(@item $service; $($rest)*);
    };
  }

  /// Sandboxed virtual filesystem RPC client (`service = "fs"`).
  pub mod fs {
    use super::*;
    use crate::fs::{DirEntry, ReadDirResponse, ReadFileResponse, Stats};
    use crate::services::SERVICE_FS;
    rpc_fns! { SERVICE_FS;
      read_file(path: impl AsRef<str>) => "read_file", &(path.as_ref(),) => ReadFileResponse : data -> Vec<u8>;
      write_file(path: impl AsRef<str>, data: impl AsRef<[u8]>) => "write_file", &(path.as_ref(), data.as_ref()) => ();
      stat(path: impl AsRef<str>) => "stat", &(path.as_ref(),) => Stats;
      read_dir(path: impl AsRef<str>) => "read_dir", &(path.as_ref(),) => ReadDirResponse : entries -> Vec<DirEntry>;
      mkdir(path: impl AsRef<str>, recursive: bool) => "mkdir", &(path.as_ref(), recursive) => ();
      remove(path: impl AsRef<str>, recursive: bool, force: bool) => "remove", &(path.as_ref(), recursive, force) => ();
      rename(from: impl AsRef<str>, to: impl AsRef<str>) => "rename", &(from.as_ref(), to.as_ref()) => ();
    }
  }

  /// Outbound HTTP RPC client (`service = "http"`).
  pub mod http {
    use super::*;
    use crate::services::SERVICE_HTTP;
    use crate::services::http::{
      HttpRequest, HttpResponse, HttpStreamCloseRequest, HttpStreamCloseResponse, HttpStreamFinishRequest, HttpStreamOpenRequest, HttpStreamOpenResponse, HttpStreamReadRequest,
      HttpStreamReadResponse, HttpStreamRequestOpenRequest, HttpStreamRequestOpenResponse, HttpStreamWriteResponse,
    };
    use crate::services::server::POSTCARD_CONTENT_TYPE;

    rpc_fns! { SERVICE_HTTP;
      request(req: &HttpRequest) => "request", req => HttpResponse;
      stream_open(req: &HttpStreamOpenRequest) => "stream_open", req => HttpStreamOpenResponse;
      stream_read(stream_id: u64, max_bytes: Option<u32>) => "stream_read", &HttpStreamReadRequest { stream_id, max_bytes } => HttpStreamReadResponse;
      stream_close(stream_id: u64) => "stream_close", &HttpStreamCloseRequest { stream_id } => HttpStreamCloseResponse : closed -> bool;
      stream_request_open(req: &HttpStreamRequestOpenRequest) => "stream_request_open", req => HttpStreamRequestOpenResponse : stream_id -> u64;
      stream_write(stream_id: u64, chunk: impl AsRef<[u8]>) => "stream_write", &(stream_id, chunk.as_ref()) => HttpStreamWriteResponse : written -> u32;
      stream_finish(stream_id: u64) => "stream_finish", &HttpStreamFinishRequest { stream_id } => HttpStreamOpenResponse;
    }

    fn send_request(method: &str, url: &str, headers: &[(&str, &str)], body: &[u8]) -> Result<HttpResponse, String> {
      rpc(SERVICE_HTTP, "request", &(method, url, headers, body, None::<u64>))
    }
    pub fn get(url: impl AsRef<str>) -> Result<HttpResponse, String> {
      send_request("GET", url.as_ref(), &[], &[])
    }
    pub fn post_bytes(url: impl AsRef<str>, body: impl Into<Vec<u8>>) -> Result<HttpResponse, String> {
      send_request("POST", url.as_ref(), &[], &body.into())
    }
    pub fn post_postcard<T: Serialize + ?Sized>(url: impl AsRef<str>, value: &T) -> Result<HttpResponse, String> {
      with_encoded(value, |body| send_request("POST", url.as_ref(), &[("content-type", POSTCARD_CONTENT_TYPE)], body)).map_err(|e| e.to_string())?
    }

    fn is_host_closed_stream_error(err: &str) -> bool {
      let bytes = err.as_bytes();
      [b"closed".as_slice(), b"not found", b"timed out", b"not in readable download state"].iter().any(|n| bytes.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n)))
    }

    #[derive(Debug)]
    struct StreamHandle {
      stream_id: u64,
      closed: bool,
    }
    impl StreamHandle {
      const fn new(stream_id: u64) -> Self {
        Self { stream_id, closed: false }
      }
      fn ensure_open(&self, kind: &str) -> Result<u64, String> {
        if self.closed { Err(format!("http {kind} stream is already closed")) } else { Ok(self.stream_id) }
      }
      fn take_open(&mut self, kind: &str) -> Result<u64, String> {
        let id = self.ensure_open(kind)?;
        self.closed = true;
        Ok(id)
      }
      fn close(&mut self) -> Result<bool, String> {
        if self.closed {
          return Ok(false);
        }
        self.closed = true;
        stream_close(self.stream_id)
      }
    }
    impl Drop for StreamHandle {
      fn drop(&mut self) {
        let _ = self.close();
      }
    }

    macro_rules! delegate_stream_handle {
      () => {
        pub const fn stream_id(&self) -> u64 {
          self.handle.stream_id
        }
        pub const fn is_closed(&self) -> bool {
          self.handle.closed
        }
        pub fn close(&mut self) -> Result<bool, String> {
          self.handle.close()
        }
      };
    }

    macro_rules! status_checks {
      ($($name:ident => $lo:literal..$hi:literal;)*) => { $(pub const fn $name(&self) -> bool { self.status >= $lo && self.status < $hi })* };
    }

    /// RAII guard for an outbound HTTP response stream that closes the stream on drop.
    #[derive(Debug)]
    pub struct HttpResponseStream {
      handle: StreamHandle,
      status: u16,
      headers: Vec<(String, String)>,
    }

    impl HttpResponseStream {
      pub fn open(req: &HttpStreamOpenRequest) -> Result<Self, String> {
        stream_open(req).map(Self::from_open_response)
      }
      pub fn from_open_response(resp: HttpStreamOpenResponse) -> Self {
        Self { handle: StreamHandle::new(resp.stream_id), status: resp.status, headers: resp.headers }
      }
      pub const fn from_stream_id(stream_id: u64) -> Self {
        Self { handle: StreamHandle::new(stream_id), status: 0, headers: Vec::new() }
      }
      delegate_stream_handle!();
      pub const fn status(&self) -> u16 {
        self.status
      }
      status_checks! { is_success => 200..300; is_client_error => 400..500; is_server_error => 500..600; }
      pub fn headers(&self) -> &[(String, String)] {
        &self.headers
      }
      pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
      }
      pub fn read(&mut self, max_bytes: Option<u32>) -> Result<HttpStreamReadResponse, String> {
        stream_read(self.handle.ensure_open("response")?, max_bytes).inspect(|r| self.handle.closed |= r.eof).inspect_err(|e| self.handle.closed |= is_host_closed_stream_error(e))
      }
      pub fn read_all(&mut self, max_bytes: usize) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        loop {
          let remaining = max_bytes.saturating_sub(out.len());
          let limit = u32::try_from(remaining.saturating_add(1)).unwrap_or(u32::MAX);
          let resp = self.read(Some(limit)).inspect_err(|_| {
            let _ = self.close();
          })?;
          if resp.chunk.len() > remaining {
            let total = out.len().saturating_add(resp.chunk.len());
            let _ = self.close();
            return Err(format!("http response stream exceeded max_bytes limit ({total} > {max_bytes})"));
          }
          if out.is_empty() {
            out = resp.chunk;
          } else {
            out.extend_from_slice(&resp.chunk);
          }
          if resp.eof {
            return Ok(out);
          }
        }
      }
    }

    impl From<HttpStreamOpenResponse> for HttpResponseStream {
      fn from(resp: HttpStreamOpenResponse) -> Self {
        Self::from_open_response(resp)
      }
    }

    /// RAII guard for a streaming outbound HTTP request that closes the stream on drop.
    #[derive(Debug)]
    pub struct HttpRequestStream {
      handle: StreamHandle,
    }

    impl HttpRequestStream {
      pub fn open(req: &HttpStreamRequestOpenRequest) -> Result<Self, String> {
        stream_request_open(req).map(Self::from_stream_id)
      }
      pub const fn from_stream_id(stream_id: u64) -> Self {
        Self { handle: StreamHandle::new(stream_id) }
      }
      delegate_stream_handle!();
      pub fn write(&mut self, chunk: impl AsRef<[u8]>) -> Result<u32, String> {
        stream_write(self.handle.ensure_open("request")?, chunk)
      }
      pub fn finish(mut self) -> Result<HttpResponseStream, String> {
        stream_finish(self.handle.take_open("request")?).map(HttpResponseStream::from_open_response)
      }
    }
  }

  /// Scoped timer RPC client (`service = "timer"`).
  pub mod timer {
    use super::*;
    use crate::services::SERVICE_TIMER;
    use crate::services::timer::*;
    rpc_fns! { SERVICE_TIMER;
      schedule(req: &ScheduleTimerRequest) => "schedule", req => ScheduleTimerResponse : timer_id -> u64;
      cancel(timer_id: u64) => "cancel", &CancelTimerRequest { timer_id } => CancelTimerResponse : cancelled -> bool;
      schedule_cron(req: &ScheduleCronRequest) => "schedule_cron", req => ScheduleTimerResponse : timer_id -> u64;
      schedule_named(req: &ScheduleNamedTimerRequest) => "schedule_named", req => ScheduleTimerResponse : timer_id -> u64;
      cancel_named(name: impl AsRef<str>) => "cancel_named", &(name.as_ref(),) => CancelTimerResponse : cancelled -> bool;
      pause_named(name: impl AsRef<str>) => "pause_named", &(name.as_ref(),) => PauseNamedTimerResponse : paused -> bool;
      resume_named(name: impl AsRef<str>) => "resume_named", &(name.as_ref(),) => ResumeNamedTimerResponse : resumed -> bool;
      get_named(name: impl AsRef<str>) => "get_named", &(name.as_ref(),) => GetNamedTimerResponse : info -> Option<NamedTimerInfo>;
      list_named() => "list_named", &() => ListNamedTimersResponse : timers -> Vec<NamedTimerInfo>;
    }
  }

  /// Structured logger RPC client (`service = "logger"`).
  pub mod logger {
    use super::*;
    use crate::services::SERVICE_LOGGER;
    use crate::services::logger::{LogEntry, LogLevel};
    use serde::ser::SerializeSeq;

    rpc_fns! { SERVICE_LOGGER; log(entry: &LogEntry) => "log", entry => (); }

    fn log_borrowed<F: Serialize + ?Sized>(level: LogLevel, target: &str, message: &str, fields: &F) -> Result<(), String> {
      rpc_raw(SERVICE_LOGGER, "log", &(level, target, message, fields)).map(|_| ())
    }

    struct CombinedFields<'a, K, V>(&'a [(String, String)], &'a [(K, V)]);
    impl<K: AsRef<str>, V: AsRef<str>> Serialize for CombinedFields<'_, K, V> {
      fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.0.len() + self.1.len()))?;
        self.0.iter().map(|(k, v)| (k.as_str(), v.as_str())).chain(self.1.iter().map(|(k, v)| (k.as_ref(), v.as_ref()))).try_for_each(|e| seq.serialize_element(&e))?;
        seq.end()
      }
    }

    macro_rules! logger_level_fns {
      ($($name:ident => $level:ident;)*) => {
        $(pub fn $name(target: impl AsRef<str>, message: impl AsRef<str>) -> Result<(), String> { log_borrowed(LogLevel::$level, target.as_ref(), message.as_ref(), &[] as &[(&str, &str)]) })*
      };
    }
    logger_level_fns! { error => Error; warn => Warn; info => Info; debug => Debug; trace => Trace; }

    macro_rules! logger_methods {
      ($($name:ident / $with_name:ident => $level:ident;)*) => {
        $(
          pub fn $name(&self, message: impl AsRef<str>) -> Result<(), String> { self.log(LogLevel::$level, message) }
          pub fn $with_name<I: IntoIterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(&self, message: impl AsRef<str>, fields: I) -> Result<(), String> {
            self.log_with_fields(LogLevel::$level, message, fields)
          }
        )*
      };
    }

    /// Scoped handle for the Cordis structured `logger` service with a bound target and default fields.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Logger {
      target: String,
      fields: Vec<(String, String)>,
    }

    impl Logger {
      pub fn new(target: impl Into<String>) -> Self {
        Self { target: target.into(), fields: Vec::new() }
      }
      pub fn target(&self) -> &str {
        &self.target
      }
      pub fn default_fields(&self) -> &[(String, String)] {
        &self.fields
      }
      pub fn with_field(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.fields.push((key.into(), value.into()));
        self
      }
      pub fn with_fields<I: IntoIterator<Item = (K, V)>, K: Into<String>, V: Into<String>>(mut self, fields: I) -> Self {
        self.fields.extend(fields.into_iter().map(|(k, v)| (k.into(), v.into())));
        self
      }
      pub fn entry(&self, level: LogLevel, message: impl Into<String>) -> LogEntry {
        LogEntry { level, target: self.target.clone(), message: message.into(), fields: self.fields.clone() }
      }
      pub fn log(&self, level: LogLevel, message: impl AsRef<str>) -> Result<(), String> {
        log_borrowed(level, &self.target, message.as_ref(), self.fields.as_slice())
      }
      pub fn log_with_fields<I: IntoIterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(&self, level: LogLevel, message: impl AsRef<str>, fields: I) -> Result<(), String> {
        let extra: Vec<(K, V)> = fields.into_iter().collect();
        log_borrowed(level, &self.target, message.as_ref(), &CombinedFields(&self.fields, &extra))
      }
      logger_methods! { error / error_with => Error; warn / warn_with => Warn; info / info_with => Info; debug / debug_with => Debug; trace / trace_with => Trace; }
    }
  }

  macro_rules! kv_str_rpc_mod {
    ($mod_name:ident, $svc:ident, $get_res:ty, $list_res:ty) => {
      pub mod $mod_name {
        use super::*;
        use crate::services::$svc;
        rpc_fns! { $svc;
          get(key: impl AsRef<str>) => "get", &(key.as_ref(),) => $get_res : value -> Option<String>;
          list() => "list_keys", &() => $list_res : keys -> Vec<String>;
        }
      }
    };
  }
  kv_str_rpc_mod!(env, SERVICE_ENV, crate::services::env::EnvGetResponse, crate::services::env::EnvListResponse);
  kv_str_rpc_mod!(variables, SERVICE_VARIABLES, crate::services::variables::VariableGetResponse, crate::services::variables::VariableListKeysResponse);

  /// Isolated key-value storage RPC client (`service = "kv"`).
  pub mod kv {
    use super::*;
    use crate::services::SERVICE_KV;
    use crate::services::kv::{
      KvCasResult, KvCompareAndSwapResponse, KvDeleteManyResponse, KvDeleteResponse, KvExistsResponse, KvGetManyResponse, KvGetResponse, KvGetVersionedResponse, KvIncrementResponse,
      KvListKeysPageResponse, KvListKeysResponse, KvSetEntry, KvVersionedValue,
    };

    struct BorrowedStrSlice<'a, K: AsRef<str>>(&'a [K]);

    impl<K: AsRef<str>> Serialize for BorrowedStrSlice<'_, K> {
      fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for k in self.0 {
          seq.serialize_element(k.as_ref())?;
        }
        seq.end()
      }
    }

    rpc_fns! { SERVICE_KV;
      get(store: impl AsRef<str>, key: impl AsRef<str>) => "get", &(store.as_ref(), key.as_ref()) => KvGetResponse : value -> Option<Vec<u8>>;
      set(store: impl AsRef<str>, key: impl AsRef<str>, value: impl AsRef<[u8]>) => "set", &(store.as_ref(), key.as_ref(), value.as_ref()) => ();
      set_with_ttl(store: impl AsRef<str>, key: impl AsRef<str>, value: impl AsRef<[u8]>, ttl_ms: u64) => "set_with_ttl", &(store.as_ref(), key.as_ref(), value.as_ref(), ttl_ms) => ();
      delete(store: impl AsRef<str>, key: impl AsRef<str>) => "delete", &(store.as_ref(), key.as_ref()) => KvDeleteResponse : deleted -> bool;
      exists(store: impl AsRef<str>, key: impl AsRef<str>) => "exists", &(store.as_ref(), key.as_ref()) => KvExistsResponse : exists -> bool;
      list_keys(store: impl AsRef<str>) => "list_keys", &(store.as_ref(),) => KvListKeysResponse : keys -> Vec<String>;
      list_keys_prefix(store: impl AsRef<str>, prefix: impl AsRef<str>) => "list_keys_prefix", &(store.as_ref(), prefix.as_ref()) => KvListKeysResponse : keys -> Vec<String>;
      list_keys_page(store: impl AsRef<str>, prefix: Option<&str>, cursor: Option<&str>, limit: Option<u32>) => "list_keys_page", &(store.as_ref(), prefix, cursor, limit) => KvListKeysPageResponse;
      increment(store: impl AsRef<str>, key: impl AsRef<str>, delta: i64, ttl_ms: Option<u64>) => "increment", &(store.as_ref(), key.as_ref(), delta, ttl_ms) => KvIncrementResponse : value -> i64;
      get_versioned(store: impl AsRef<str>, key: impl AsRef<str>) => "get_versioned", &(store.as_ref(), key.as_ref()) => KvGetVersionedResponse : entry -> Option<KvVersionedValue>;
      compare_and_swap(store: impl AsRef<str>, key: impl AsRef<str>, expected_version: Option<u64>, value: impl AsRef<[u8]>, ttl_ms: Option<u64>) => "compare_and_swap", &(store.as_ref(), key.as_ref(), expected_version, value.as_ref(), ttl_ms) => KvCompareAndSwapResponse : result -> KvCasResult;
      get_many(store: impl AsRef<str>, keys: &[impl AsRef<str>]) => "get_many", &(store.as_ref(), BorrowedStrSlice(keys)) => KvGetManyResponse : values -> Vec<Option<Vec<u8>>>;
      set_many(store: impl AsRef<str>, entries: &[KvSetEntry]) => "set_many", &(store.as_ref(), entries) => ();
      delete_many(store: impl AsRef<str>, keys: &[impl AsRef<str>]) => "delete_many", &(store.as_ref(), BorrowedStrSlice(keys)) => KvDeleteManyResponse : deleted -> u32;
    }

    macro_rules! kv_forward {
      ($($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*) => {
        $(pub fn $name(&self, $($arg: $ty),*) -> Result<$ret, String> { $name(&self.store, $($arg),*) })*
      };
    }

    /// Scoped handle for an isolated Cordis key-value store.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct KvStore {
      store: String,
    }

    impl KvStore {
      pub fn open(store: impl Into<String>) -> Self {
        Self { store: store.into() }
      }
      pub fn name(&self) -> &str {
        &self.store
      }
      kv_forward! {
        get(key: impl AsRef<str>) -> Option<Vec<u8>>;
        set(key: impl AsRef<str>, value: impl AsRef<[u8]>) -> ();
        set_with_ttl(key: impl AsRef<str>, value: impl AsRef<[u8]>, ttl_ms: u64) -> ();
        delete(key: impl AsRef<str>) -> bool;
        exists(key: impl AsRef<str>) -> bool;
        list_keys() -> Vec<String>;
        list_keys_prefix(prefix: impl AsRef<str>) -> Vec<String>;
        list_keys_page(prefix: Option<&str>, cursor: Option<&str>, limit: Option<u32>) -> KvListKeysPageResponse;
        increment(key: impl AsRef<str>, delta: i64, ttl_ms: Option<u64>) -> i64;
        get_versioned(key: impl AsRef<str>) -> Option<KvVersionedValue>;
        compare_and_swap(key: impl AsRef<str>, expected_version: Option<u64>, value: impl AsRef<[u8]>, ttl_ms: Option<u64>) -> KvCasResult;
        get_many(keys: &[impl AsRef<str>]) -> Vec<Option<Vec<u8>>>;
        set_many(entries: &[KvSetEntry]) -> ();
        delete_many(keys: &[impl AsRef<str>]) -> u32;
      }
      pub fn get_postcard<T: DeserializeOwned>(&self, key: impl AsRef<str>) -> Result<Option<T>, String> {
        self.get(key)?.map(|b| decode_str(&b)).transpose()
      }
      pub fn get_versioned_postcard<T: DeserializeOwned>(&self, key: impl AsRef<str>) -> Result<Option<(T, u64)>, String> {
        self.get_versioned(key)?.map(|e| decode_str(&e.value).map(|v| (v, e.version))).transpose()
      }
      pub fn set_postcard<T: Serialize + ?Sized>(&self, key: impl AsRef<str>, value: &T) -> Result<(), String> {
        with_encoded(value, |bytes| self.set(key, bytes)).map_err(|e| e.to_string())?
      }
      pub fn set_postcard_with_ttl<T: Serialize + ?Sized>(&self, key: impl AsRef<str>, value: &T, ttl_ms: u64) -> Result<(), String> {
        with_encoded(value, |bytes| self.set_with_ttl(key, bytes, ttl_ms)).map_err(|e| e.to_string())?
      }
      pub fn compare_and_swap_postcard<T: Serialize + ?Sized>(&self, key: impl AsRef<str>, expected_version: Option<u64>, value: &T, ttl_ms: Option<u64>) -> Result<KvCasResult, String> {
        with_encoded(value, |bytes| self.compare_and_swap(key, expected_version, bytes, ttl_ms)).map_err(|e| e.to_string())?
      }
      pub fn get_str(&self, key: impl AsRef<str>) -> Result<Option<String>, String> {
        self.get(key)?.map(|b| String::from_utf8(b).map_err(|e| e.to_string())).transpose()
      }
      pub fn set_str(&self, key: impl AsRef<str>, value: impl AsRef<str>) -> Result<(), String> {
        self.set(key, value.as_ref().as_bytes())
      }
    }
  }

  /// HTTP server route registration RPC client (`service = "server"`).
  pub mod server {
    use super::*;
    use crate::services::SERVICE_SERVER;
    use crate::services::server::*;
    pub const METHOD_STREAM_CHUNK: &str = "stream_chunk";
    pub const METHOD_STREAM_CLOSE: &str = "stream_close";
    rpc_fns! { SERVICE_SERVER;
      register_route(method: impl AsRef<str>, path: impl AsRef<str>, event_name: impl AsRef<str>) => "register_route", &(method.as_ref(), path.as_ref(), event_name.as_ref()) => RegisterRouteResponse : route_id -> u64;
      register_streaming_route(method: impl AsRef<str>, path: impl AsRef<str>, event_name: impl AsRef<str>) => "register_streaming_route", &(method.as_ref(), path.as_ref(), event_name.as_ref()) => RegisterRouteResponse : route_id -> u64;
      register_inbound_streaming_route(method: impl AsRef<str>, path: impl AsRef<str>, event_name: impl AsRef<str>) => "register_inbound_streaming_route", &(method.as_ref(), path.as_ref(), event_name.as_ref()) => RegisterRouteResponse : route_id -> u64;
      register_duplex_streaming_route(method: impl AsRef<str>, path: impl AsRef<str>, event_name: impl AsRef<str>) => "register_duplex_streaming_route", &(method.as_ref(), path.as_ref(), event_name.as_ref()) => RegisterRouteResponse : route_id -> u64;
      request_body_read(stream_id: u64, max_bytes: Option<u32>) => "request_body_read", &HttpRequestBodyReadRequest { stream_id, max_bytes } => HttpRequestBodyReadResponse;
      request_body_close(stream_id: u64) => "request_body_close", &HttpRequestBodyCloseRequest { stream_id } => HttpRequestBodyCloseResponse : closed -> bool;
    }
    pub fn unregister_route(route_id: u64) -> Result<bool, String> {
      let removed = rpc::<_, UnregisterRouteResponse>(SERVICE_SERVER, "unregister_route", &UnregisterRouteRequest { route_id }).map(|r| r.removed)?;
      if removed {
        crate::runtime::remove_http_route_closure(route_id);
      }
      Ok(removed)
    }
    callback_wrappers! { SERVICE_SERVER;
      on on_route(HttpRequestEnvelope) -> HttpResponseEnvelope;
      on on_streaming_route(HttpRequestEnvelope) -> HttpStreamRouteResponse;
      on on_inbound_streaming_route(HttpStreamingRequestEnvelope) -> HttpResponseEnvelope;
      on on_duplex_streaming_route(HttpStreamingRequestEnvelope) -> HttpStreamRouteResponse;
      off off_route;
      fixed on_stream_chunk / off_stream_chunk: METHOD_STREAM_CHUNK, (HttpStreamChunkRequest) -> HttpStreamChunkResponse;
      fixed on_stream_close / off_stream_close: METHOD_STREAM_CLOSE, (HttpStreamRouteCloseRequest) -> HttpStreamRouteCloseResponse;
      bind register_route_handler(method: impl AsRef<str>, path: impl AsRef<str>; event_name: impl AsRef<str>): (HttpRequestEnvelope) -> HttpResponseEnvelope => register_route(method, path, event_name), on_route;
      bind register_streaming_route_handler(method: impl AsRef<str>, path: impl AsRef<str>; event_name: impl AsRef<str>): (HttpRequestEnvelope) -> HttpStreamRouteResponse => register_streaming_route(method, path, event_name), on_streaming_route;
      bind register_inbound_streaming_route_handler(method: impl AsRef<str>, path: impl AsRef<str>; event_name: impl AsRef<str>): (HttpStreamingRequestEnvelope) -> HttpResponseEnvelope => register_inbound_streaming_route(method, path, event_name), on_inbound_streaming_route;
      bind register_duplex_streaming_route_handler(method: impl AsRef<str>, path: impl AsRef<str>; event_name: impl AsRef<str>): (HttpStreamingRequestEnvelope) -> HttpStreamRouteResponse => register_duplex_streaming_route(method, path, event_name), on_duplex_streaming_route;
      unbind unregister_route_handler(route_id) => unregister_route;
    }
  }

  /// Server-side rendering RPC client (`service = "ssr"`).
  pub mod ssr {
    use super::*;
    use crate::services::SERVICE_SSR;
    use crate::services::ssr::*;
    rpc_fns! { SERVICE_SSR;
      register_head_hook(event_name: impl AsRef<str>, priority: i32) => "register_head_hook", &(event_name.as_ref(), priority) => RegisterHeadHookResponse : hook_id -> u64;
      unregister_head_hook(hook_id: u64) => "unregister_head_hook", &UnregisterHeadHookRequest { hook_id } => UnregisterHeadHookResponse : removed -> bool;
      register_slot_provider(slot_name: impl AsRef<str>, source: SlotProviderSource, priority: i32) => "register_slot_provider", &RegisterSlotProviderRequest { slot_name: slot_name.as_ref().to_string(), source, priority } => RegisterSlotProviderResponse : slot_id -> u64;
      unregister_slot_provider(slot_id: u64) => "unregister_slot_provider", &UnregisterSlotProviderRequest { slot_id } => UnregisterSlotProviderResponse : removed -> bool;
      render_fragment(req: &RenderFragmentRequest) => "render_fragment", req => RenderFragmentResponse;
      render_template(req: &RenderTemplateRequest) => "render_template", req => RenderTemplateResponse;
    }
    callback_wrappers! { SERVICE_SSR;
      on on_head_hook(String, String) -> Vec<HeadElement>;
      off off_head_hook;
      on on_slot_provider(String, Vec<u8>) -> String;
      off off_slot_provider;
      bind register_head_hook_handler(; event_name: impl AsRef<str>, priority: i32): (String, String) -> Vec<HeadElement> => register_head_hook(event_name, priority), on_head_hook;
      unbind unregister_head_hook_handler(hook_id) => unregister_head_hook;
      bind register_slot_provider_handler(slot_name: impl AsRef<str>; event_name: impl AsRef<str>, priority: i32): (String, Vec<u8>) -> String => register_slot_provider(slot_name, SlotProviderSource::Event(event_name.to_string()), priority), on_slot_provider;
      unbind unregister_slot_provider_handler(slot_id) => unregister_slot_provider;
    }
  }
}

/// Trait implemented by `cordis:plugin@1.0.0` guest plugins.
#[cfg(feature = "runtime")]
pub trait CordisPlugin {
  type Config: serde::de::DeserializeOwned;
  fn apply(config: Self::Config) -> Result<(), String>;
  fn on_event(topic: &str, payload: &[u8]) -> Result<(), String> {
    runtime::dispatch_event(topic, payload)
  }
  fn on_call(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
    runtime::dispatch_call(service, method, payload)
  }
  fn dispose() {
    runtime::run_disposers();
  }
}

/// Decodes `apply` bytes into `P::Config` and calls `P::apply`.
///
/// Accepts raw `postcard`-encoded `P::Config`, structured `Vec<WasmConfigEntry>`
/// (from `cordis.yml` / `WasmPluginConfig::from_entries`), `WireConfigValue`
/// (from `cordis_spec::ConfigValue`), or an empty `&[]` payload for `()`,
/// `Vec<WasmConfigEntry>`, and `#[serde(default)]` structs.
#[cfg(feature = "runtime")]
#[doc(hidden)]
pub fn __apply_trait_plugin<P: CordisPlugin>(config_bytes: &[u8]) -> Result<(), String> {
  if config_bytes.is_empty() {
    if let Ok(cfg) = decode::<P::Config>(config_bytes) {
      return P::apply(cfg);
    }
    let cfg = config::decode_config_entries::<P::Config>(&[]).map_err(|e| format!("config decode failed: {e}"))?;
    return P::apply(cfg);
  }

  let raw_err = match decode::<P::Config>(config_bytes) {
    Ok(cfg) => return P::apply(cfg),
    Err(err) => err,
  };

  if let Ok(entries) = decode_bounded_with_depth::<Vec<WasmConfigEntry>>(config_bytes, DEFAULT_MAX_WIRE_PAYLOAD_BYTES, MAX_CONFIG_DECODE_DEPTH) {
    let cfg = config::decode_config_entries::<P::Config>(&entries).map_err(|e| format!("config decode failed: {e}"))?;
    return P::apply(cfg);
  }

  if let Ok(wire_val) = decode_bounded_with_depth::<WireConfigValue>(config_bytes, DEFAULT_MAX_WIRE_PAYLOAD_BYTES, MAX_CONFIG_DECODE_DEPTH) {
    let cfg = config::decode_wire_config::<P::Config>(&wire_val).map_err(|e| format!("config decode failed: {e}"))?;
    return P::apply(cfg);
  }

  Err(format!("config decode failed: {raw_err}"))
}

/// Convenient prelude re-exporting commonly used SDK items.
#[cfg(feature = "runtime")]
pub mod prelude {
  pub use crate::{
    ConfigFieldSchema, ConfigFieldType, ConfigSchema, CordisPlugin, DEFAULT_MAX_WIRE_DEPTH, DEFAULT_MAX_WIRE_PAYLOAD_BYTES, Deserialize, GuestError, HostLogLevel, HttpNext, HttpRequestEnvelope,
    HttpRequestStream, HttpResponseEnvelope, HttpResponseStream, HttpRouteKind, HttpRouter, HttpStreamBody, HttpStreamProducer, HttpStreamingRequestEnvelope, IncomingRequest, KvStore, Logger,
    MAX_CONFIG_DECODE_DEPTH, MAX_WIRE_PAYLOAD_BYTES, RequestBodyReader, SERVICE_ENV, SERVICE_FS, SERVICE_HTTP, SERVICE_KV, SERVICE_LOGGER, SERVICE_SERVER, SERVICE_SSR, SERVICE_TIMER,
    SERVICE_VARIABLES, Serialize, ServiceRouter, String, ToString, Vec, WasmConfigEntry, WasmConfigField, WasmConfigValue, WireConfigValue, call, call_raw, config_entry_str, debug, decode,
    decode_bounded, decode_bounded_with_depth, emit, emit_raw, encode, encode_bounded, env, error, export_plugin, format, fs, http, info, kv, log, logger, on, on_dispose, on_raw, plugin, provide,
    register_callback, register_callback_raw, rpc, server, ssr, timer, trace, unregister_callback, variables, vec, warn,
  };
}

/// Exports a [`CordisPlugin`] trait implementation for `cordis:plugin@1.0.0`.
#[cfg(feature = "runtime")]
#[macro_export]
macro_rules! export_plugin {
  ($plugin:ty) => {
    #[cfg(target_arch = "wasm32")]
    mod __cordis_plugin_export {
      use super::*;
      struct __CordisGuest;
      impl $crate::wit::exports::cordis::plugin::guest::Guest for __CordisGuest {
        fn apply(config: $crate::Vec<u8>) -> Result<(), $crate::String> { $crate::__apply_trait_plugin::<$plugin>(&config) }
        fn on_event(topic: $crate::String, payload: $crate::Vec<u8>) -> Result<(), $crate::String> { <$plugin as $crate::CordisPlugin>::on_event(&topic, &payload) }
        fn on_call(service: $crate::String, method: $crate::String, payload: $crate::Vec<u8>) -> Result<$crate::Vec<u8>, $crate::String> {
          <$plugin as $crate::CordisPlugin>::on_call(&service, &method, &payload)
        }
        fn dispose() { <$plugin as $crate::CordisPlugin>::dispose(); }
      }
      $crate::wit::export_wit_plugin!(__CordisGuest with_types_in $crate::wit);
    }
  };
}

/// Exports a function-based Cordis WASM plugin for `cordis:plugin@1.0.0`.
#[cfg(feature = "runtime")]
#[macro_export]
macro_rules! plugin {
  ($config:ty, $apply:expr) => {
    struct __CordisFnPlugin;
    impl $crate::CordisPlugin for __CordisFnPlugin {
      type Config = $config;
      fn apply(config: Self::Config) -> Result<(), $crate::String> {
        let f: fn($config) -> Result<(), $crate::String> = $apply;
        f(config)
      }
    }
    $crate::export_plugin!(__CordisFnPlugin);
  };
}
