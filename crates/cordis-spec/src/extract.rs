//! Zero-copy [`serde::Deserializer`] and typed extraction diagnostics for
//! [`ConfigValue`] and [`ConfigObject`].
//!
//! Deserializes directly from the in-memory configuration tree without
//! intermediate JSON or `postcard` round-trips, borrowing `&'de str` directly
//! from [`ConfigValue::String`] and preserving JSON-path field context on
//! errors.

use std::fmt::{self, Write as _};

use serde::de::{
    self, DeserializeSeed, Deserializer, EnumAccess, IntoDeserializer, MapAccess, SeqAccess,
    Unexpected, VariantAccess, Visitor,
};

use crate::value::{ConfigObject, ConfigValue, PathSegment};

/// Error returned when extracting a typed Rust value from a [`ConfigValue`] or [`ConfigObject`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigExtractError {
    path: Vec<PathSegment>,
    message: String,
}

impl ConfigExtractError {
    /// Creates a new extraction error at the root path (`$`).
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            path: Vec::new(),
            message: message.into(),
        }
    }

    /// Creates a missing-key error with the key recorded in the error path.
    pub(crate) fn missing_key(key: &str) -> Self {
        Self {
            path: vec![PathSegment::Key(key.to_owned())],
            message: format!("missing required key `{key}`"),
        }
    }

    /// Prepends an object key segment to the error path.
    pub(crate) fn with_key(mut self, key: &str) -> Self {
        self.path.insert(0, PathSegment::Key(key.to_owned()));
        self
    }

    /// Prepends an array index segment to the error path.
    pub(crate) fn with_index(mut self, index: usize) -> Self {
        self.path.insert(0, PathSegment::Index(index));
        self
    }

    /// Returns the human-readable diagnostic message without the path prefix.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Returns the path segments from root to the failing field or element.
    pub fn path(&self) -> &[PathSegment] {
        &self.path
    }

    /// Formats the error path as a JSON-path string (for example `$` or `$.server.ports[1]`).
    pub fn format_path(&self) -> String {
        let mut out = String::from("$");
        for segment in &self.path {
            match segment {
                PathSegment::Key(key) => {
                    if is_simple_identifier(key) {
                        out.push('.');
                        out.push_str(key);
                    } else {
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
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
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

fn invalid_type_err<V>(value: &ConfigValue, visitor: &V) -> ConfigExtractError
where
    V: de::Expected,
{
    if let Err(err) = check_unsupported(value) {
        return err;
    }
    de::Error::invalid_type(unexpected_of(value), visitor)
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
        ConfigValue::Int(n) => match T::try_from(*n) {
            Ok(converted) => visit(visitor, converted),
            Err(_) => Err(ConfigExtractError::new(format!(
                "integer {n} out of range for {type_name}"
            ))),
        },
        ConfigValue::Float(f) if !f.is_finite() => Err(ConfigExtractError::new(format!(
            "non-finite float `{f}` cannot be deserialized as {type_name}"
        ))),
        other => Err(de::Error::invalid_type(unexpected_of(other), &visitor)),
    }
}

macro_rules! impl_deserialize_int {
    ($($method:ident => $visit:ident, $name:literal);* $(;)?) => {
        $(
            fn $method<V>(self, visitor: V) -> Result<V::Value, Self::Error>
            where
                V: Visitor<'de>,
            {
                deserialize_int(self, $name, visitor, Visitor::$visit)
            }
        )*
    };
}

impl<'de> Deserializer<'de> for &'de ConfigValue {
    type Error = ConfigExtractError;

    fn deserialize_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let value = unwrap_raw(self);
        check_unsupported(value)?;
        match value {
            ConfigValue::Null => visitor.visit_unit(),
            ConfigValue::Bool(b) => visitor.visit_bool(*b),
            ConfigValue::Int(n) => visitor.visit_i64(*n),
            ConfigValue::Float(f) => {
                if !f.is_finite() {
                    return Err(ConfigExtractError::new(format!(
                        "non-finite float `{f}` is not supported"
                    )));
                }
                visitor.visit_f64(*f)
            }
            ConfigValue::String(s) => visitor.visit_borrowed_str(s.as_str()),
            ConfigValue::Array(items) => visitor.visit_seq(ConfigSeqAccess::new(items)),
            ConfigValue::Object(obj) => visitor.visit_map(ConfigMapAccess::new(obj)),
            ConfigValue::RawValue(_) | ConfigValue::JsExpr(_) | ConfigValue::Opaque(_) => {
                unreachable!("raw values unwrapped and unsupported variants rejected above")
            }
        }
    }

    fn deserialize_bool<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let value = unwrap_raw(self);
        match value {
            ConfigValue::Bool(b) => visitor.visit_bool(*b),
            other => Err(invalid_type_err(other, &visitor)),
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

    fn deserialize_f32<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let value = unwrap_raw(self);
        check_unsupported(value)?;
        match value {
            ConfigValue::Int(n) => visitor.visit_f32(*n as f32),
            ConfigValue::Float(f) => {
                if !f.is_finite() {
                    return Err(ConfigExtractError::new(format!(
                        "non-finite float `{f}` is not supported"
                    )));
                }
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

    fn deserialize_f64<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let value = unwrap_raw(self);
        check_unsupported(value)?;
        match value {
            ConfigValue::Int(n) => visitor.visit_f64(*n as f64),
            ConfigValue::Float(f) => {
                if !f.is_finite() {
                    return Err(ConfigExtractError::new(format!(
                        "non-finite float `{f}` is not supported"
                    )));
                }
                visitor.visit_f64(*f)
            }
            other => Err(de::Error::invalid_type(unexpected_of(other), &visitor)),
        }
    }

    fn deserialize_char<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let value = unwrap_raw(self);
        match value {
            ConfigValue::String(s) => visit_single_char(s.as_str(), visitor),
            other => Err(invalid_type_err(other, &visitor)),
        }
    }

    fn deserialize_str<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let value = unwrap_raw(self);
        match value {
            ConfigValue::String(s) => visitor.visit_borrowed_str(s.as_str()),
            other => Err(invalid_type_err(other, &visitor)),
        }
    }

    fn deserialize_string<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.deserialize_str(visitor)
    }

    fn deserialize_bytes<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let value = unwrap_raw(self);
        match value {
            ConfigValue::String(s) => visitor.visit_borrowed_bytes(s.as_bytes()),
            ConfigValue::Array(items) => visitor.visit_seq(ConfigSeqAccess::new(items)),
            other => Err(invalid_type_err(other, &visitor)),
        }
    }

    fn deserialize_byte_buf<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.deserialize_bytes(visitor)
    }

    fn deserialize_option<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let value = unwrap_raw(self);
        match value {
            ConfigValue::Null => visitor.visit_none(),
            other => {
                check_unsupported(other)?;
                visitor.visit_some(other)
            }
        }
    }

    fn deserialize_unit<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let value = unwrap_raw(self);
        match value {
            ConfigValue::Null => visitor.visit_unit(),
            other => Err(invalid_type_err(other, &visitor)),
        }
    }

    fn deserialize_unit_struct<V>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.deserialize_unit(visitor)
    }

    fn deserialize_newtype_struct<V>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let value = unwrap_raw(self);
        check_unsupported(value)?;
        visitor.visit_newtype_struct(value)
    }

    fn deserialize_seq<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let value = unwrap_raw(self);
        match value {
            ConfigValue::Array(items) => visitor.visit_seq(ConfigSeqAccess::new(items)),
            other => Err(invalid_type_err(other, &visitor)),
        }
    }

    fn deserialize_tuple<V>(self, _len: usize, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.deserialize_seq(visitor)
    }

    fn deserialize_tuple_struct<V>(
        self,
        _name: &'static str,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.deserialize_seq(visitor)
    }

    fn deserialize_map<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let value = unwrap_raw(self);
        match value {
            ConfigValue::Object(obj) => visitor.visit_map(ConfigMapAccess::new(obj)),
            other => Err(invalid_type_err(other, &visitor)),
        }
    }

    fn deserialize_struct<V>(
        self,
        _name: &'static str,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.deserialize_map(visitor)
    }

    fn deserialize_enum<V>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let value = unwrap_raw(self);
        match value {
            ConfigValue::String(variant) => visitor.visit_enum(UnitEnumAccess { name: variant }),
            ConfigValue::Object(obj) => deserialize_object_enum(obj, visitor),
            other => Err(invalid_type_err(other, &visitor)),
        }
    }

    fn deserialize_identifier<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.deserialize_str(visitor)
    }

    fn deserialize_ignored_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_unit()
    }
}

impl<'de> Deserializer<'de> for &'de ConfigObject {
    type Error = ConfigExtractError;

    fn deserialize_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_map(ConfigMapAccess::new(self))
    }

    fn deserialize_map<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_map(ConfigMapAccess::new(self))
    }

    fn deserialize_struct<V>(
        self,
        _name: &'static str,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_map(ConfigMapAccess::new(self))
    }

    fn deserialize_option<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_some(self)
    }

    fn deserialize_newtype_struct<V>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_enum<V>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        deserialize_object_enum(self, visitor)
    }

    fn deserialize_ignored_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_unit()
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf unit unit_struct seq tuple tuple_struct identifier
    }
}

fn visit_single_char<'de, V>(s: &'de str, visitor: V) -> Result<V::Value, ConfigExtractError>
where
    V: Visitor<'de>,
{
    let mut chars = s.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) => visitor.visit_char(c),
        _ => Err(ConfigExtractError::new(format!(
            "expected a single character string, got string of length {}",
            s.chars().count()
        ))),
    }
}

fn deserialize_object_enum<'de, V>(
    obj: &'de ConfigObject,
    visitor: V,
) -> Result<V::Value, ConfigExtractError>
where
    V: Visitor<'de>,
{
    let slice = obj.as_slice();
    if slice.len() != 1 {
        return Err(ConfigExtractError::new(format!(
            "expected single-key object for enum variant, got object with {} entries",
            slice.len()
        )));
    }
    let (key, value) = &slice[0];
    visitor.visit_enum(ObjectEnumAccess {
        key: key.as_str(),
        value,
    })
}

struct ConfigSeqAccess<'de> {
    iter: std::slice::Iter<'de, ConfigValue>,
    index: usize,
}

impl<'de> ConfigSeqAccess<'de> {
    fn new(items: &'de [ConfigValue]) -> Self {
        Self {
            iter: items.iter(),
            index: 0,
        }
    }
}

impl<'de> SeqAccess<'de> for ConfigSeqAccess<'de> {
    type Error = ConfigExtractError;

    fn next_element_seed<T>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error>
    where
        T: DeserializeSeed<'de>,
    {
        match self.iter.next() {
            Some(item) => {
                let idx = self.index;
                self.index += 1;
                seed.deserialize(item)
                    .map(Some)
                    .map_err(|err| err.with_index(idx))
            }
            None => Ok(None),
        }
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.iter.len())
    }
}

struct ConfigMapAccess<'de> {
    iter: std::slice::Iter<'de, (String, ConfigValue)>,
    current: Option<(&'de str, &'de ConfigValue)>,
}

impl<'de> ConfigMapAccess<'de> {
    fn new(obj: &'de ConfigObject) -> Self {
        Self {
            iter: obj.iter(),
            current: None,
        }
    }
}

impl<'de> MapAccess<'de> for ConfigMapAccess<'de> {
    type Error = ConfigExtractError;

    fn next_key_seed<K>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error>
    where
        K: DeserializeSeed<'de>,
    {
        match self.iter.next() {
            Some((key, value)) => {
                let key_str = key.as_str();
                self.current = Some((key_str, value));
                seed.deserialize(StrKeyDeserializer(key_str))
                    .map(Some)
                    .map_err(|err| err.with_key(key_str))
            }
            None => Ok(None),
        }
    }

    fn next_value_seed<V>(&mut self, seed: V) -> Result<V::Value, Self::Error>
    where
        V: DeserializeSeed<'de>,
    {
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

struct StrKeyDeserializer<'de>(&'de str);

impl<'de> IntoDeserializer<'de, ConfigExtractError> for StrKeyDeserializer<'de> {
    type Deserializer = Self;

    fn into_deserializer(self) -> Self::Deserializer {
        self
    }
}

impl<'de> Deserializer<'de> for StrKeyDeserializer<'de> {
    type Error = ConfigExtractError;

    fn deserialize_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_borrowed_str(self.0)
    }

    fn deserialize_char<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visit_single_char(self.0, visitor)
    }

    fn deserialize_str<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_borrowed_str(self.0)
    }

    fn deserialize_string<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_borrowed_str(self.0)
    }

    fn deserialize_bytes<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_borrowed_bytes(self.0.as_bytes())
    }

    fn deserialize_byte_buf<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_borrowed_bytes(self.0.as_bytes())
    }

    fn deserialize_option<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_some(self)
    }

    fn deserialize_newtype_struct<V>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_enum<V>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_enum(UnitEnumAccess { name: self.0 })
    }

    fn deserialize_identifier<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_borrowed_str(self.0)
    }

    fn deserialize_ignored_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_unit()
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 unit unit_struct
        seq tuple tuple_struct map struct
    }
}

struct UnitEnumAccess<'de> {
    name: &'de str,
}

impl<'de> EnumAccess<'de> for UnitEnumAccess<'de> {
    type Error = ConfigExtractError;
    type Variant = UnitOnlyVariantAccess;

    fn variant_seed<V>(self, seed: V) -> Result<(V::Value, Self::Variant), Self::Error>
    where
        V: DeserializeSeed<'de>,
    {
        let variant = seed.deserialize(StrKeyDeserializer(self.name))?;
        Ok((variant, UnitOnlyVariantAccess))
    }
}

struct UnitOnlyVariantAccess;

impl<'de> VariantAccess<'de> for UnitOnlyVariantAccess {
    type Error = ConfigExtractError;

    fn unit_variant(self) -> Result<(), Self::Error> {
        Ok(())
    }

    fn newtype_variant_seed<T>(self, _seed: T) -> Result<T::Value, Self::Error>
    where
        T: DeserializeSeed<'de>,
    {
        Err(de::Error::invalid_type(
            Unexpected::UnitVariant,
            &"newtype variant",
        ))
    }

    fn tuple_variant<V>(self, _len: usize, _visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        Err(de::Error::invalid_type(
            Unexpected::UnitVariant,
            &"tuple variant",
        ))
    }

    fn struct_variant<V>(
        self,
        _fields: &'static [&'static str],
        _visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        Err(de::Error::invalid_type(
            Unexpected::UnitVariant,
            &"struct variant",
        ))
    }
}

struct ObjectEnumAccess<'de> {
    key: &'de str,
    value: &'de ConfigValue,
}

impl<'de> EnumAccess<'de> for ObjectEnumAccess<'de> {
    type Error = ConfigExtractError;
    type Variant = ConfigVariantAccess<'de>;

    fn variant_seed<V>(self, seed: V) -> Result<(V::Value, Self::Variant), Self::Error>
    where
        V: DeserializeSeed<'de>,
    {
        let variant = seed.deserialize(StrKeyDeserializer(self.key))?;
        Ok((
            variant,
            ConfigVariantAccess {
                key: self.key,
                value: self.value,
            },
        ))
    }
}

struct ConfigVariantAccess<'de> {
    key: &'de str,
    value: &'de ConfigValue,
}

impl<'de> VariantAccess<'de> for ConfigVariantAccess<'de> {
    type Error = ConfigExtractError;

    fn unit_variant(self) -> Result<(), Self::Error> {
        let value = unwrap_raw(self.value);
        match value {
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

    fn newtype_variant_seed<T>(self, seed: T) -> Result<T::Value, Self::Error>
    where
        T: DeserializeSeed<'de>,
    {
        seed.deserialize(self.value)
            .map_err(|err| err.with_key(self.key))
    }

    fn tuple_variant<V>(self, len: usize, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.value
            .deserialize_tuple(len, visitor)
            .map_err(|err| err.with_key(self.key))
    }

    fn struct_variant<V>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.value
            .deserialize_struct("", fields, visitor)
            .map_err(|err| err.with_key(self.key))
    }
}
