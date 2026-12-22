use std::borrow::Cow;
use std::collections::HashMap;

use serde::de::value::{Error as DeError, MapDeserializer, SeqDeserializer};
use serde::de::{self, IntoDeserializer, Visitor};

use crate::loader::{EnvValueSource, is_sensitive_key, parse_bool};
use crate::units::{ParseUnitError, parse_byte_size, parse_duration};

type Parsed<T> = std::result::Result<T, DeError>;

/// One textual environment value whose type is parsed on demand, driven
/// by the target field type requested by `serde`.
pub(super) struct Scalar<'a> {
    pub(super) key: &'a str,
    pub(super) value: Cow<'a, str>,
    pub(super) source: Option<&'a EnvValueSource>,
    pub(super) list_delimiter: char,
    pub(super) is_secret: bool,
    pub(super) empty_as_none: bool,
}

impl<'a> Scalar<'a> {
    fn is_redacted(&self) -> bool {
        self.is_secret || is_sensitive_key(self.key)
    }

    fn format_error(&self, expected_type: &str) -> String {
        let display_value = if self.is_redacted() {
            "[REDACTED]".to_string()
        } else {
            format!("`{}`", self.value)
        };
        match self.source {
            Some(source) => format!(
                "{} [{}]: cannot read {} as {}",
                self.key, source, display_value, expected_type
            ),
            None => format!(
                "{}: cannot read {} as {}",
                self.key, display_value, expected_type
            ),
        }
    }

    fn format_unit_error(&self, expected_type: &str, err: &ParseUnitError) -> String {
        if self.is_redacted() {
            self.format_error(expected_type)
        } else {
            format!("{} ({err})", self.format_error(expected_type))
        }
    }

    fn parse<T: std::str::FromStr>(&self) -> Parsed<T> {
        self.value
            .trim()
            .parse()
            .map_err(|_| de::Error::custom(self.format_error(std::any::type_name::<T>())))
    }

    fn deserialize_delimited_seq<'de, V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        let items = split_delimited(self.value.as_ref(), self.list_delimiter);
        let scalars = items.into_iter().map(|item| Scalar {
            key: self.key,
            value: Cow::Owned(item),
            source: self.source,
            list_delimiter: self.list_delimiter,
            is_secret: self.is_secret,
            empty_as_none: self.empty_as_none,
        });
        visitor.visit_seq(SeqDeserializer::new(scalars))
    }
}

struct DurationSeqAccess {
    secs: Option<u64>,
    nanos: Option<u32>,
}

impl<'de> de::SeqAccess<'de> for DurationSeqAccess {
    type Error = DeError;

    fn next_element_seed<T: de::DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Parsed<Option<T::Value>> {
        if let Some(secs) = self.secs.take() {
            seed.deserialize(secs.into_deserializer()).map(Some)
        } else if let Some(nanos) = self.nanos.take() {
            seed.deserialize(nanos.into_deserializer()).map(Some)
        } else {
            Ok(None)
        }
    }
}

/// Splits a delimited scalar string into trimmed elements in a single O(N) pass,
/// handling backslash escapes for the active delimiter (`\<delimiter>`) and literal
/// backslashes (`\\`). Empty or whitespace-only inputs yield an empty vector.
fn split_delimited(input: &str, delimiter: char) -> Vec<String> {
    if input.trim().is_empty() {
        return Vec::new();
    }

    let mut items = Vec::new();
    let mut current = String::new();
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '\\' && delimiter != '\\' {
            match chars.peek().copied() {
                Some(next) if next == delimiter || next == '\\' => {
                    current.push(next);
                    chars.next();
                }
                _ => current.push(ch),
            }
        } else if ch == delimiter {
            items.push(current.trim().to_string());
            current.clear();
        } else {
            current.push(ch);
        }
    }

    items.push(current.trim().to_string());
    items
}

impl<'de> IntoDeserializer<'de, DeError> for Scalar<'_> {
    type Deserializer = Self;

    fn into_deserializer(self) -> Self {
        self
    }
}

impl<'de> de::Deserializer<'de> for Scalar<'_> {
    type Error = DeError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        visitor.visit_str(self.value.as_ref())
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        let parsed = parse_bool(self.value.as_ref())
            .ok_or_else(|| de::Error::custom(self.format_error("bool")))?;
        visitor.visit_bool(parsed)
    }

    fn deserialize_i8<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        visitor.visit_i8(self.parse()?)
    }

    fn deserialize_i16<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        visitor.visit_i16(self.parse()?)
    }

    fn deserialize_i32<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        visitor.visit_i32(self.parse()?)
    }

    fn deserialize_i64<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        visitor.visit_i64(self.parse()?)
    }

    fn deserialize_u8<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        visitor.visit_u8(self.parse()?)
    }

    fn deserialize_u16<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        visitor.visit_u16(self.parse()?)
    }

    fn deserialize_u32<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        visitor.visit_u32(self.parse()?)
    }

    fn deserialize_u64<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        visitor.visit_u64(self.parse()?)
    }

    fn deserialize_f32<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        visitor.visit_f32(self.parse()?)
    }

    fn deserialize_f64<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        visitor.visit_f64(self.parse()?)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        if self.empty_as_none && self.value.is_empty() {
            visitor.visit_none()
        } else {
            visitor.visit_some(self)
        }
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Parsed<V::Value> {
        if name == "ByteSize" {
            let bytes = parse_byte_size(self.value.as_ref())
                .map_err(|err| de::Error::custom(self.format_unit_error("ByteSize", &err)))?;
            return visitor.visit_u64(bytes);
        }
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        self.deserialize_delimited_seq(visitor)
    }

    fn deserialize_tuple<V: Visitor<'de>>(self, _len: usize, visitor: V) -> Parsed<V::Value> {
        self.deserialize_delimited_seq(visitor)
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _len: usize,
        visitor: V,
    ) -> Parsed<V::Value> {
        self.deserialize_delimited_seq(visitor)
    }

    fn deserialize_map<V: Visitor<'de>>(self, _visitor: V) -> Parsed<V::Value> {
        Err(de::Error::custom(self.format_error("map")))
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Parsed<V::Value> {
        if name == "Duration" && fields == ["secs", "nanos"] {
            let duration = parse_duration(self.value.as_ref())
                .map_err(|err| de::Error::custom(self.format_unit_error("Duration", &err)))?;
            return visitor.visit_seq(DurationSeqAccess {
                secs: Some(duration.as_secs()),
                nanos: Some(duration.subsec_nanos()),
            });
        }
        Err(de::Error::custom(self.format_error(name)))
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Parsed<V::Value> {
        let trimmed = self.value.trim();
        visitor
            .visit_enum(trimmed.into_deserializer())
            .map_err(|_: DeError| {
                let expected = if variants.is_empty() {
                    "enum".to_string()
                } else {
                    format!("one of {}", variants.join(", "))
                };
                de::Error::custom(self.format_error(&expected))
            })
    }

    serde::forward_to_deserialize_any! {
        char str string bytes byte_buf unit unit_struct identifier ignored_any
    }
}

/// Tree representation of flat or nested environment entries.
pub(super) enum EnvNode<'a> {
    Leaf(Scalar<'a>),
    Map(HashMap<Cow<'a, str>, EnvNode<'a>>),
}

impl<'a> EnvNode<'a> {
    pub(super) fn first_leaf(&self) -> Option<&Scalar<'a>> {
        match self {
            Self::Leaf(scalar) => Some(scalar),
            Self::Map(map) => map.values().find_map(Self::first_leaf),
        }
    }
}

impl<'de> IntoDeserializer<'de, DeError> for EnvNode<'_> {
    type Deserializer = Self;

    fn into_deserializer(self) -> Self {
        self
    }
}

impl<'de> de::Deserializer<'de> for EnvNode<'_> {
    type Error = DeError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        match self {
            Self::Leaf(scalar) => scalar.deserialize_any(visitor),
            Self::Map(map) => MapDeserializer::new(map.into_iter()).deserialize_any(visitor),
        }
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        match self {
            Self::Leaf(scalar) => scalar.deserialize_bool(visitor),
            Self::Map(map) => MapDeserializer::new(map.into_iter()).deserialize_bool(visitor),
        }
    }

    fn deserialize_i8<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        match self {
            Self::Leaf(scalar) => scalar.deserialize_i8(visitor),
            Self::Map(map) => MapDeserializer::new(map.into_iter()).deserialize_i8(visitor),
        }
    }

    fn deserialize_i16<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        match self {
            Self::Leaf(scalar) => scalar.deserialize_i16(visitor),
            Self::Map(map) => MapDeserializer::new(map.into_iter()).deserialize_i16(visitor),
        }
    }

    fn deserialize_i32<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        match self {
            Self::Leaf(scalar) => scalar.deserialize_i32(visitor),
            Self::Map(map) => MapDeserializer::new(map.into_iter()).deserialize_i32(visitor),
        }
    }

    fn deserialize_i64<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        match self {
            Self::Leaf(scalar) => scalar.deserialize_i64(visitor),
            Self::Map(map) => MapDeserializer::new(map.into_iter()).deserialize_i64(visitor),
        }
    }

    fn deserialize_u8<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        match self {
            Self::Leaf(scalar) => scalar.deserialize_u8(visitor),
            Self::Map(map) => MapDeserializer::new(map.into_iter()).deserialize_u8(visitor),
        }
    }

    fn deserialize_u16<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        match self {
            Self::Leaf(scalar) => scalar.deserialize_u16(visitor),
            Self::Map(map) => MapDeserializer::new(map.into_iter()).deserialize_u16(visitor),
        }
    }

    fn deserialize_u32<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        match self {
            Self::Leaf(scalar) => scalar.deserialize_u32(visitor),
            Self::Map(map) => MapDeserializer::new(map.into_iter()).deserialize_u32(visitor),
        }
    }

    fn deserialize_u64<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        match self {
            Self::Leaf(scalar) => scalar.deserialize_u64(visitor),
            Self::Map(map) => MapDeserializer::new(map.into_iter()).deserialize_u64(visitor),
        }
    }

    fn deserialize_f32<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        match self {
            Self::Leaf(scalar) => scalar.deserialize_f32(visitor),
            Self::Map(map) => MapDeserializer::new(map.into_iter()).deserialize_f32(visitor),
        }
    }

    fn deserialize_f64<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        match self {
            Self::Leaf(scalar) => scalar.deserialize_f64(visitor),
            Self::Map(map) => MapDeserializer::new(map.into_iter()).deserialize_f64(visitor),
        }
    }

    fn deserialize_char<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        match self {
            Self::Leaf(scalar) => scalar.deserialize_char(visitor),
            Self::Map(map) => MapDeserializer::new(map.into_iter()).deserialize_char(visitor),
        }
    }

    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        match self {
            Self::Leaf(scalar) => scalar.deserialize_str(visitor),
            Self::Map(map) => MapDeserializer::new(map.into_iter()).deserialize_str(visitor),
        }
    }

    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        match self {
            Self::Leaf(scalar) => scalar.deserialize_string(visitor),
            Self::Map(map) => MapDeserializer::new(map.into_iter()).deserialize_string(visitor),
        }
    }

    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        match self {
            Self::Leaf(scalar) => scalar.deserialize_bytes(visitor),
            Self::Map(map) => MapDeserializer::new(map.into_iter()).deserialize_bytes(visitor),
        }
    }

    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        match self {
            Self::Leaf(scalar) => scalar.deserialize_byte_buf(visitor),
            Self::Map(map) => MapDeserializer::new(map.into_iter()).deserialize_byte_buf(visitor),
        }
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        match self {
            Self::Leaf(scalar) => scalar.deserialize_option(visitor),
            Self::Map(map) => visitor.visit_some(Self::Map(map)),
        }
    }

    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        match self {
            Self::Leaf(scalar) => scalar.deserialize_unit(visitor),
            Self::Map(map) => MapDeserializer::new(map.into_iter()).deserialize_unit(visitor),
        }
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Parsed<V::Value> {
        match self {
            Self::Leaf(scalar) => scalar.deserialize_unit_struct(name, visitor),
            Self::Map(map) => {
                MapDeserializer::new(map.into_iter()).deserialize_unit_struct(name, visitor)
            }
        }
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Parsed<V::Value> {
        match self {
            Self::Leaf(scalar) => scalar.deserialize_newtype_struct(name, visitor),
            Self::Map(map) => visitor.visit_newtype_struct(Self::Map(map)),
        }
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        match self {
            Self::Leaf(scalar) => scalar.deserialize_seq(visitor),
            Self::Map(map) => MapDeserializer::new(map.into_iter()).deserialize_seq(visitor),
        }
    }

    fn deserialize_tuple<V: Visitor<'de>>(self, len: usize, visitor: V) -> Parsed<V::Value> {
        match self {
            Self::Leaf(scalar) => scalar.deserialize_tuple(len, visitor),
            Self::Map(map) => MapDeserializer::new(map.into_iter()).deserialize_tuple(len, visitor),
        }
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        len: usize,
        visitor: V,
    ) -> Parsed<V::Value> {
        match self {
            Self::Leaf(scalar) => scalar.deserialize_tuple_struct(name, len, visitor),
            Self::Map(map) => {
                MapDeserializer::new(map.into_iter()).deserialize_tuple_struct(name, len, visitor)
            }
        }
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        match self {
            Self::Leaf(scalar) => scalar.deserialize_map(visitor),
            Self::Map(map) => MapDeserializer::new(map.into_iter()).deserialize_map(visitor),
        }
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Parsed<V::Value> {
        match self {
            Self::Leaf(scalar) => scalar.deserialize_struct(name, fields, visitor),
            Self::Map(map) => {
                MapDeserializer::new(map.into_iter()).deserialize_struct(name, fields, visitor)
            }
        }
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Parsed<V::Value> {
        match self {
            Self::Leaf(scalar) => scalar.deserialize_enum(name, variants, visitor),
            Self::Map(map) => {
                MapDeserializer::new(map.into_iter()).deserialize_enum(name, variants, visitor)
            }
        }
    }

    fn deserialize_identifier<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        match self {
            Self::Leaf(scalar) => scalar.deserialize_identifier(visitor),
            Self::Map(map) => MapDeserializer::new(map.into_iter()).deserialize_identifier(visitor),
        }
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        match self {
            Self::Leaf(scalar) => scalar.deserialize_ignored_any(visitor),
            Self::Map(map) => {
                MapDeserializer::new(map.into_iter()).deserialize_ignored_any(visitor)
            }
        }
    }
}
