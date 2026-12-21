//! Zero-dependency, zero-regex, single-pass `application/x-www-form-urlencoded`
//! pair parser and `serde::de::Deserializer`.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;

use serde::Deserialize;
use serde::de::{
    self, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor,
};

use crate::http_util::decode_query_component;

/// Returns `true` if `content_type` has media type `application/x-www-form-urlencoded`
/// (case-insensitive), ignoring optional parameters such as `; charset=utf-8`.
pub(super) fn is_form_urlencoded_content_type(content_type: &str) -> bool {
    let essence = content_type.split(';').next().unwrap_or("").trim();
    essence.eq_ignore_ascii_case("application/x-www-form-urlencoded")
}

/// Decodes a single `&`-delimited component, avoiding allocation when no `%` or `+` is present.
#[inline]
fn decode_component_cow(input: &str) -> Cow<'_, str> {
    if !input.as_bytes().iter().any(|&b| b == b'%' || b == b'+') {
        Cow::Borrowed(input)
    } else {
        Cow::Owned(decode_query_component(input))
    }
}

#[inline]
fn split_raw_pair(pair: &str) -> (&str, &str) {
    pair.split_once('=').unwrap_or((pair, ""))
}

#[inline]
fn split_decoded_pair(pair: &str) -> (String, String) {
    let (k, v) = split_raw_pair(pair);
    (decode_query_component(k), decode_query_component(v))
}

/// Parses an `application/x-www-form-urlencoded` string into ordered `(key, value)` pairs
/// in a single linear pass, preserving duplicate keys and decoding `+` and `%XX`.
pub(super) fn parse_form_pairs(raw: &str) -> Vec<(String, String)> {
    if raw.is_empty() {
        return Vec::new();
    }
    raw.split('&')
        .filter(|pair| !pair.is_empty())
        .map(split_decoded_pair)
        .collect()
}

/// Parses an `application/x-www-form-urlencoded` string directly into a [`HashMap`]
/// in a single linear pass without intermediate pair-vector allocations.
pub(super) fn parse_form_map(raw: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if raw.is_empty() {
        return map;
    }
    for pair in raw.split('&').filter(|pair| !pair.is_empty()) {
        let (k, v) = split_decoded_pair(pair);
        map.insert(k, v);
    }
    map
}

/// Deserialization error produced by [`from_form_str`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FormDeError(String);

impl FormDeError {
    fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

impl fmt::Display for FormDeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for FormDeError {}

impl de::Error for FormDeError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(msg.to_string())
    }
}

/// Deserializes `T` directly from an `application/x-www-form-urlencoded` string in a single
/// linear pass without an intermediate JSON DOM allocation.
pub(super) fn from_form_str<'de, T: Deserialize<'de>>(raw: &'de str) -> Result<T, FormDeError> {
    T::deserialize(FormDeserializer { input: raw })
}

struct FormDeserializer<'de> {
    input: &'de str,
}

macro_rules! unsupported_top_level {
    ($($method:ident),* $(,)?) => {
        $(
            fn $method<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value, Self::Error> {
                Err(FormDeError::new(
                    "top-level URL-encoded form value must be a struct, map, or pair sequence",
                ))
            }
        )*
    };
}

impl<'de> Deserializer<'de> for FormDeserializer<'de> {
    type Error = FormDeError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_map(visitor)
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_map(FormMapAccess {
            pairs: self.input.split('&'),
            next_value: None,
        })
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_map(visitor)
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_seq(FormSeqAccess {
            pairs: self.input.split('&'),
        })
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        if self.input.is_empty() {
            visitor.visit_none()
        } else {
            visitor.visit_some(self)
        }
    }

    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        if self.input.is_empty() {
            visitor.visit_unit()
        } else {
            Err(FormDeError::new("expected empty form body for unit type"))
        }
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_unit(visitor)
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_unit()
    }

    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        _len: usize,
        _visitor: V,
    ) -> Result<V::Value, Self::Error> {
        Err(FormDeError::new(
            "top-level URL-encoded form value must be a struct, map, or pair sequence",
        ))
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _len: usize,
        _visitor: V,
    ) -> Result<V::Value, Self::Error> {
        Err(FormDeError::new(
            "top-level URL-encoded form value must be a struct, map, or pair sequence",
        ))
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        _visitor: V,
    ) -> Result<V::Value, Self::Error> {
        Err(FormDeError::new(
            "top-level URL-encoded form value must be a struct, map, or pair sequence",
        ))
    }

    unsupported_top_level!(
        deserialize_bool,
        deserialize_i8,
        deserialize_i16,
        deserialize_i32,
        deserialize_i64,
        deserialize_i128,
        deserialize_u8,
        deserialize_u16,
        deserialize_u32,
        deserialize_u64,
        deserialize_u128,
        deserialize_f32,
        deserialize_f64,
        deserialize_char,
        deserialize_str,
        deserialize_string,
        deserialize_bytes,
        deserialize_byte_buf,
        deserialize_identifier,
    );
}

struct FormMapAccess<'de> {
    pairs: std::str::Split<'de, char>,
    next_value: Option<&'de str>,
}

impl<'de> MapAccess<'de> for FormMapAccess<'de> {
    type Error = FormDeError;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        for pair in self.pairs.by_ref() {
            if pair.is_empty() {
                continue;
            }
            let (raw_key, raw_val) = split_raw_pair(pair);
            self.next_value = Some(raw_val);
            return seed
                .deserialize(FormValueDeserializer { raw: raw_key })
                .map(Some);
        }
        Ok(None)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, Self::Error> {
        let raw_val = self
            .next_value
            .take()
            .ok_or_else(|| FormDeError::new("missing form value for key"))?;
        seed.deserialize(FormValueDeserializer { raw: raw_val })
    }
}

struct FormSeqAccess<'de> {
    pairs: std::str::Split<'de, char>,
}

impl<'de> SeqAccess<'de> for FormSeqAccess<'de> {
    type Error = FormDeError;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Self::Error> {
        for pair in self.pairs.by_ref() {
            if pair.is_empty() {
                continue;
            }
            let (raw_key, raw_val) = split_raw_pair(pair);
            return seed
                .deserialize(FormPairDeserializer {
                    key: raw_key,
                    value: raw_val,
                })
                .map(Some);
        }
        Ok(None)
    }
}

struct FormPairDeserializer<'de> {
    key: &'de str,
    value: &'de str,
}

impl<'de> Deserializer<'de> for FormPairDeserializer<'de> {
    type Error = FormDeError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_seq(FormPairSeqAccess {
            key: Some(self.key),
            value: Some(self.value),
        })
    }

    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        if len != 2 {
            return Err(FormDeError::new(
                "URL-encoded form pair sequence expects 2-element (key, value) tuples",
            ));
        }
        self.deserialize_seq(visitor)
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct newtype_struct tuple_struct
        map struct enum identifier ignored_any
    }
}

struct FormPairSeqAccess<'de> {
    key: Option<&'de str>,
    value: Option<&'de str>,
}

impl<'de> SeqAccess<'de> for FormPairSeqAccess<'de> {
    type Error = FormDeError;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Self::Error> {
        if let Some(raw_key) = self.key.take() {
            return seed
                .deserialize(FormValueDeserializer { raw: raw_key })
                .map(Some);
        }
        if let Some(raw_val) = self.value.take() {
            return seed
                .deserialize(FormValueDeserializer { raw: raw_val })
                .map(Some);
        }
        Ok(None)
    }
}

struct FormValueDeserializer<'de> {
    raw: &'de str,
}

impl<'de> FormValueDeserializer<'de> {
    #[inline]
    fn decode(&self) -> Cow<'de, str> {
        decode_component_cow(self.raw)
    }
}

macro_rules! impl_parse_primitive {
    ($method:ident, $ty:ty, $visit:ident) => {
        fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
            let decoded = self.decode();
            let parsed = decoded.parse::<$ty>().map_err(de::Error::custom)?;
            visitor.$visit(parsed)
        }
    };
}

impl<'de> Deserializer<'de> for FormValueDeserializer<'de> {
    type Error = FormDeError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_str(visitor)
    }

    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self.decode() {
            Cow::Borrowed(s) => visitor.visit_borrowed_str(s),
            Cow::Owned(s) => visitor.visit_string(s),
        }
    }

    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_str(visitor)
    }

    fn deserialize_identifier<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_str(visitor)
    }

    impl_parse_primitive!(deserialize_bool, bool, visit_bool);
    impl_parse_primitive!(deserialize_i8, i8, visit_i8);
    impl_parse_primitive!(deserialize_i16, i16, visit_i16);
    impl_parse_primitive!(deserialize_i32, i32, visit_i32);
    impl_parse_primitive!(deserialize_i64, i64, visit_i64);
    impl_parse_primitive!(deserialize_i128, i128, visit_i128);
    impl_parse_primitive!(deserialize_u8, u8, visit_u8);
    impl_parse_primitive!(deserialize_u16, u16, visit_u16);
    impl_parse_primitive!(deserialize_u32, u32, visit_u32);
    impl_parse_primitive!(deserialize_u64, u64, visit_u64);
    impl_parse_primitive!(deserialize_u128, u128, visit_u128);
    impl_parse_primitive!(deserialize_f32, f32, visit_f32);
    impl_parse_primitive!(deserialize_f64, f64, visit_f64);

    fn deserialize_char<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let decoded = self.decode();
        let mut chars = decoded.chars();
        match (chars.next(), chars.next()) {
            (Some(c), None) => visitor.visit_char(c),
            _ => Err(FormDeError::new(format!(
                "expected a single character, got {decoded:?}"
            ))),
        }
    }

    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self.decode() {
            Cow::Borrowed(s) => visitor.visit_borrowed_bytes(s.as_bytes()),
            Cow::Owned(s) => visitor.visit_byte_buf(s.into_bytes()),
        }
    }

    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_bytes(visitor)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_some(self)
    }

    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        if self.decode().is_empty() {
            visitor.visit_unit()
        } else {
            Err(FormDeError::new("expected empty value for unit type"))
        }
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_unit(visitor)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        visitor.visit_enum(UnitEnumAccess { value: self })
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_unit()
    }

    fn deserialize_seq<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value, Self::Error> {
        Err(FormDeError::new(
            "nested sequences are not supported in URL-encoded form values",
        ))
    }

    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        _len: usize,
        _visitor: V,
    ) -> Result<V::Value, Self::Error> {
        Err(FormDeError::new(
            "nested tuples are not supported in URL-encoded form values",
        ))
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _len: usize,
        _visitor: V,
    ) -> Result<V::Value, Self::Error> {
        Err(FormDeError::new(
            "nested tuple structs are not supported in URL-encoded form values",
        ))
    }

    fn deserialize_map<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value, Self::Error> {
        Err(FormDeError::new(
            "nested maps are not supported in URL-encoded form values",
        ))
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _fields: &'static [&'static str],
        _visitor: V,
    ) -> Result<V::Value, Self::Error> {
        Err(FormDeError::new(
            "nested structs are not supported in URL-encoded form values",
        ))
    }
}

struct UnitEnumAccess<'de> {
    value: FormValueDeserializer<'de>,
}

impl<'de> EnumAccess<'de> for UnitEnumAccess<'de> {
    type Error = FormDeError;
    type Variant = UnitOnlyVariantAccess;

    fn variant_seed<V: DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, Self::Variant), Self::Error> {
        let variant = seed.deserialize(self.value)?;
        Ok((variant, UnitOnlyVariantAccess))
    }
}

struct UnitOnlyVariantAccess;

impl<'de> VariantAccess<'de> for UnitOnlyVariantAccess {
    type Error = FormDeError;

    fn unit_variant(self) -> Result<(), Self::Error> {
        Ok(())
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(
        self,
        _seed: T,
    ) -> Result<T::Value, Self::Error> {
        Err(FormDeError::new(
            "only unit enum variants are supported in URL-encoded form values",
        ))
    }

    fn tuple_variant<V: Visitor<'de>>(
        self,
        _len: usize,
        _visitor: V,
    ) -> Result<V::Value, Self::Error> {
        Err(FormDeError::new(
            "only unit enum variants are supported in URL-encoded form values",
        ))
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        _fields: &'static [&'static str],
        _visitor: V,
    ) -> Result<V::Value, Self::Error> {
        Err(FormDeError::new(
            "only unit enum variants are supported in URL-encoded form values",
        ))
    }
}
