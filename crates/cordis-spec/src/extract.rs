//! Zero-copy [`serde::Deserializer`] and typed extraction diagnostics for
//! [`ConfigValue`] and [`ConfigObject`].

use std::fmt::{self, Write as _};

use serde::de::value::BorrowedStrDeserializer;
use serde::de::{
    self, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess, Unexpected,
    VariantAccess, Visitor,
};

use crate::value::{ConfigObject, ConfigValue, PathSegment};

/// Error returned when extracting a typed Rust value from a [`ConfigValue`] or [`ConfigObject`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigExtractError {
    path: Vec<PathSegment>,
    message: String,
}

impl ConfigExtractError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            path: Vec::new(),
            message: message.into(),
        }
    }

    pub(crate) fn missing_key(key: &str) -> Self {
        Self {
            path: vec![PathSegment::Key(key.to_owned())],
            message: format!("missing required key `{key}`"),
        }
    }

    pub(crate) fn with_key(mut self, key: &str) -> Self {
        self.path.insert(0, PathSegment::Key(key.to_owned()));
        self
    }

    pub(crate) fn with_index(mut self, index: usize) -> Self {
        self.path.insert(0, PathSegment::Index(index));
        self
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    pub fn path(&self) -> &[PathSegment] {
        &self.path
    }

    /// Formats the error path as a JSON-path string (e.g. `$` or `$.server.ports[1]`).
    pub fn format_path(&self) -> String {
        let mut out = String::from("$");
        for segment in &self.path {
            match segment {
                PathSegment::Key(key) if is_simple_identifier(key) => {
                    out.push('.');
                    out.push_str(key);
                }
                PathSegment::Key(key) => {
                    out.push_str("[\"");
                    for ch in key.chars() {
                        match ch {
                            '"' => out.push_str("\\\""),
                            '\\' => out.push_str("\\\\"),
                            c => out.push(c),
                        }
                    }
                    out.push_str("\"]");
                }
                PathSegment::Index(idx) => {
                    let _ = write!(out, "[{idx}]");
                }
            }
        }
        out
    }
}

fn is_simple_identifier(key: &str) -> bool {
    let mut chars = key.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

impl fmt::Display for ConfigExtractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.format_path(), self.message)
    }
}

impl std::error::Error for ConfigExtractError {}

impl de::Error for ConfigExtractError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self::new(msg.to_string())
    }
}

#[inline]
fn unwrap_raw(mut value: &ConfigValue) -> &ConfigValue {
    while let ConfigValue::RawValue(inner) = value {
        value = inner;
    }
    value
}

#[inline]
fn check_unsupported(value: &ConfigValue) -> Result<(), ConfigExtractError> {
    match value {
        ConfigValue::JsExpr(_) => Err(ConfigExtractError::new(
            "cannot deserialize js_expr (`!!js`) into a typed value",
        )),
        ConfigValue::Opaque(_) => Err(ConfigExtractError::new(
            "cannot deserialize opaque host handle into a typed value",
        )),
        _ => Ok(()),
    }
}

fn unexpected_of(value: &ConfigValue) -> Unexpected<'_> {
    match value {
        ConfigValue::Null => Unexpected::Unit,
        ConfigValue::Bool(b) => Unexpected::Bool(*b),
        ConfigValue::Int(n) => Unexpected::Signed(*n),
        ConfigValue::Float(f) => Unexpected::Float(*f),
        ConfigValue::String(s) => Unexpected::Str(s.as_str()),
        ConfigValue::Array(_) => Unexpected::Seq,
        ConfigValue::Object(_) => Unexpected::Map,
        ConfigValue::JsExpr(_) => Unexpected::Other("js_expr"),
        ConfigValue::RawValue(inner) => unexpected_of(inner),
        ConfigValue::Opaque(_) => Unexpected::Other("opaque"),
    }
}

fn deserialize_int<'de, T, V, F>(
    value: &'de ConfigValue,
    type_name: &'static str,
    visitor: V,
    visit: F,
) -> Result<V::Value, ConfigExtractError>
where
    T: TryFrom<i64>,
    V: Visitor<'de>,
    F: FnOnce(V, T) -> Result<V::Value, ConfigExtractError>,
{
    let value = unwrap_raw(value);
    check_unsupported(value)?;
    match value {
        ConfigValue::Int(n) => T::try_from(*n).map_or_else(
            |_| {
                Err(ConfigExtractError::new(format!(
                    "integer {n} out of range for {type_name}"
                )))
            },
            |converted| visit(visitor, converted),
        ),
        ConfigValue::Float(f) if !f.is_finite() => Err(ConfigExtractError::new(format!(
            "non-finite float `{f}` cannot be deserialized as {type_name}"
        ))),
        other => Err(de::Error::invalid_type(unexpected_of(other), &visitor)),
    }
}

macro_rules! impl_deserialize_int {
    ($($method:ident => $visit:ident, $name:literal);* $(;)?) => {
        $(
            fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
                deserialize_int(self, $name, visitor, Visitor::$visit)
            }
        )*
    };
}

impl<'de> Deserializer<'de> for &'de ConfigValue {
    type Error = ConfigExtractError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let value = unwrap_raw(self);
        check_unsupported(value)?;
        match value {
            ConfigValue::Null => visitor.visit_unit(),
            ConfigValue::Bool(b) => visitor.visit_bool(*b),
            ConfigValue::Int(n) => visitor.visit_i64(*n),
            ConfigValue::Float(f) if f.is_finite() => visitor.visit_f64(*f),
            ConfigValue::Float(f) => Err(ConfigExtractError::new(format!(
                "non-finite float `{f}` is not supported"
            ))),
            ConfigValue::String(s) => visitor.visit_borrowed_str(s.as_str()),
            ConfigValue::Array(items) => visitor.visit_seq(ConfigSeqAccess {
                iter: items.iter(),
                index: 0,
            }),
            ConfigValue::Object(obj) => visitor.visit_map(ConfigMapAccess {
                iter: obj.iter(),
                current: None,
            }),
            ConfigValue::RawValue(_) | ConfigValue::JsExpr(_) | ConfigValue::Opaque(_) => {
                unreachable!()
            }
        }
    }

    impl_deserialize_int! {
        deserialize_i8 => visit_i8, "i8";
        deserialize_i16 => visit_i16, "i16";
        deserialize_i32 => visit_i32, "i32";
        deserialize_i64 => visit_i64, "i64";
        deserialize_i128 => visit_i128, "i128";
        deserialize_u8 => visit_u8, "u8";
        deserialize_u16 => visit_u16, "u16";
        deserialize_u32 => visit_u32, "u32";
        deserialize_u64 => visit_u64, "u64";
        deserialize_u128 => visit_u128, "u128";
    }

    fn deserialize_f32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let value = unwrap_raw(self);
        check_unsupported(value)?;
        match value {
            ConfigValue::Int(n) => visitor.visit_f32(*n as f32),
            ConfigValue::Float(f) if !f.is_finite() => Err(ConfigExtractError::new(format!(
                "non-finite float `{f}` is not supported"
            ))),
            ConfigValue::Float(f) => {
                let narrowed = *f as f32;
                if !narrowed.is_finite() {
                    return Err(ConfigExtractError::new(format!(
                        "float {f} out of range for f32"
                    )));
                }
                visitor.visit_f32(narrowed)
            }
            other => Err(de::Error::invalid_type(unexpected_of(other), &visitor)),
        }
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match unwrap_raw(self) {
            ConfigValue::Null => visitor.visit_none(),
            other => {
                check_unsupported(other)?;
                visitor.visit_some(other)
            }
        }
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        let value = unwrap_raw(self);
        check_unsupported(value)?;
        visitor.visit_newtype_struct(value)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        match unwrap_raw(self) {
            ConfigValue::String(v) => {
                BorrowedStrDeserializer::new(v.as_str()).deserialize_enum(name, variants, visitor)
            }
            ConfigValue::Object(obj) => deserialize_object_enum(obj, visitor),
            other => {
                check_unsupported(other)?;
                Err(de::Error::invalid_type(unexpected_of(other), &visitor))
            }
        }
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_unit()
    }

    serde::forward_to_deserialize_any! {
        bool f64 char str string bytes byte_buf unit unit_struct
        seq tuple tuple_struct map struct identifier
    }
}

impl<'de> Deserializer<'de> for &'de ConfigObject {
    type Error = ConfigExtractError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_map(ConfigMapAccess {
            iter: self.iter(),
            current: None,
        })
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_some(self)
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
        deserialize_object_enum(self, visitor)
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_unit()
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf unit unit_struct seq tuple tuple_struct map struct identifier
    }
}

fn deserialize_object_enum<'de, V: Visitor<'de>>(
    obj: &'de ConfigObject,
    visitor: V,
) -> Result<V::Value, ConfigExtractError> {
    let [(key, value)] = obj.as_slice() else {
        return Err(ConfigExtractError::new(format!(
            "expected single-key object for enum variant, got object with {} entries",
            obj.len()
        )));
    };
    visitor.visit_enum(ObjectEnumAccess {
        key: key.as_str(),
        value,
    })
}

struct ConfigSeqAccess<'de> {
    iter: std::slice::Iter<'de, ConfigValue>,
    index: usize,
}

impl<'de> SeqAccess<'de> for ConfigSeqAccess<'de> {
    type Error = ConfigExtractError;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Self::Error> {
        let Some(item) = self.iter.next() else {
            return Ok(None);
        };
        let idx = self.index;
        self.index += 1;
        seed.deserialize(item)
            .map(Some)
            .map_err(|err| err.with_index(idx))
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.iter.len())
    }
}

struct ConfigMapAccess<'de> {
    iter: std::slice::Iter<'de, (String, ConfigValue)>,
    current: Option<(&'de str, &'de ConfigValue)>,
}

impl<'de> MapAccess<'de> for ConfigMapAccess<'de> {
    type Error = ConfigExtractError;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        let Some((key, value)) = self.iter.next() else {
            return Ok(None);
        };
        let key_str = key.as_str();
        self.current = Some((key_str, value));
        seed.deserialize(BorrowedStrDeserializer::<ConfigExtractError>::new(key_str))
            .map(Some)
            .map_err(|err| err.with_key(key_str))
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, Self::Error> {
        let (key, value) = self
            .current
            .take()
            .ok_or_else(|| ConfigExtractError::new("map value requested before key"))?;
        seed.deserialize(value).map_err(|err| err.with_key(key))
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.iter.len())
    }
}

struct ObjectEnumAccess<'de> {
    key: &'de str,
    value: &'de ConfigValue,
}

impl<'de> EnumAccess<'de> for ObjectEnumAccess<'de> {
    type Error = ConfigExtractError;
    type Variant = Self;

    fn variant_seed<V: DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, Self::Variant), Self::Error> {
        let variant = seed.deserialize(BorrowedStrDeserializer::new(self.key))?;
        Ok((variant, self))
    }
}

impl<'de> VariantAccess<'de> for ObjectEnumAccess<'de> {
    type Error = ConfigExtractError;

    fn unit_variant(self) -> Result<(), Self::Error> {
        match unwrap_raw(self.value) {
            ConfigValue::Null => Ok(()),
            other => {
                check_unsupported(other).map_err(|err| err.with_key(self.key))?;
                Err(<ConfigExtractError as de::Error>::invalid_type(
                    unexpected_of(other),
                    &"unit variant",
                )
                .with_key(self.key))
            }
        }
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(
        self,
        seed: T,
    ) -> Result<T::Value, Self::Error> {
        seed.deserialize(self.value)
            .map_err(|err| err.with_key(self.key))
    }

    fn tuple_variant<V: Visitor<'de>>(
        self,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.value
            .deserialize_tuple(len, visitor)
            .map_err(|err| err.with_key(self.key))
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.value
            .deserialize_struct("", fields, visitor)
            .map_err(|err| err.with_key(self.key))
    }
}
