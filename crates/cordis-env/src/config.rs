//! Typed configuration deserialization from environment key/value pairs.
//!
//! Flat or nested `(key, value)` pairs, [`EnvMap`]/[`LoadedEnv`] instances, or prefixed
//! process environment variables are deserialized directly into any
//! `T: serde::de::DeserializeOwned` type with on-demand scalar, collection, enum,
//! newtype, map, and nested struct parsing.

use std::borrow::Cow;
use std::collections::HashMap;
use std::collections::hash_map::Entry;

use serde::de::value::{Error as DeError, MapDeserializer, SeqDeserializer};
use serde::de::{self, DeserializeOwned, IntoDeserializer, Visitor};

use crate::loader::{EnvError, EnvMap, EnvValueSource, LoadedEnv, is_sensitive_key, parse_bool};

type Parsed<T> = std::result::Result<T, DeError>;

/// Options controlling nested key splitting and delimited list parsing during
/// environment deserialization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvDeserializeOptions {
    /// Separator used to split flat keys into nested paths (default `"__"`).
    ///
    /// When empty (`""`), nested key splitting is disabled and keys are kept flat.
    pub nested_separator: String,
    /// Delimiter used to split scalar values into sequences and tuples (default `','`).
    pub list_delimiter: char,
}

impl Default for EnvDeserializeOptions {
    fn default() -> Self {
        Self {
            nested_separator: "__".to_string(),
            list_delimiter: ',',
        }
    }
}

/// One textual environment value whose type is parsed on demand, driven
/// by the target field type requested by `serde`.
struct Scalar<'a> {
    key: &'a str,
    value: Cow<'a, str>,
    source: Option<&'a EnvValueSource>,
    list_delimiter: char,
}

impl<'a> Scalar<'a> {
    fn format_error(&self, expected_type: &str) -> String {
        let display_value = if is_sensitive_key(self.key) {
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
        });
        visitor.visit_seq(SeqDeserializer::new(scalars))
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
        visitor.visit_some(self)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Parsed<V::Value> {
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
        _fields: &'static [&'static str],
        _visitor: V,
    ) -> Parsed<V::Value> {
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
enum EnvNode<'a> {
    Leaf(Scalar<'a>),
    Map(HashMap<Cow<'a, str>, EnvNode<'a>>),
}

impl<'a> EnvNode<'a> {
    fn first_leaf(&self) -> Option<&Scalar<'a>> {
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

fn format_key_with_source(key: &str, source: Option<&EnvValueSource>) -> String {
    match source {
        Some(source) => format!("{key} [{source}]"),
        None => key.to_string(),
    }
}

fn format_conflict_error(leaf: &Scalar<'_>, nested: Option<&Scalar<'_>>) -> String {
    let leaf_desc = format_key_with_source(leaf.key, leaf.source);
    match nested {
        Some(nested_scalar) => {
            let nested_desc = format_key_with_source(nested_scalar.key, nested_scalar.source);
            format!(
                "conflicting environment keys: {leaf_desc} cannot be both a scalar value and a nested map (conflicts with {nested_desc})"
            )
        }
        None => format!(
            "conflicting environment keys: {leaf_desc} cannot be both a scalar value and a nested map"
        ),
    }
}

fn build_env_tree<'a, I>(
    entries: I,
    nested_separator: &str,
) -> Result<HashMap<Cow<'a, str>, EnvNode<'a>>, EnvError>
where
    I: IntoIterator<Item = (&'a str, Scalar<'a>)>,
{
    let mut root: HashMap<Cow<'a, str>, EnvNode<'a>> = HashMap::new();

    for (path, scalar) in entries {
        if nested_separator.is_empty() {
            root.insert(Cow::Borrowed(path), EnvNode::Leaf(scalar));
            continue;
        }

        let mut segments = path.split(nested_separator).peekable();
        let mut current = &mut root;

        while let Some(segment) = segments.next() {
            let key = Cow::Borrowed(segment);
            if segments.peek().is_none() {
                match current.entry(key) {
                    Entry::Vacant(vacant) => {
                        vacant.insert(EnvNode::Leaf(scalar));
                    }
                    Entry::Occupied(mut occupied) => match occupied.get() {
                        EnvNode::Map(_) => {
                            let nested = occupied.get().first_leaf();
                            return Err(EnvError::Config(format_conflict_error(&scalar, nested)));
                        }
                        EnvNode::Leaf(_) => {
                            occupied.insert(EnvNode::Leaf(scalar));
                        }
                    },
                }
                break;
            }

            current = match current.entry(key) {
                Entry::Vacant(vacant) => {
                    let node = vacant.insert(EnvNode::Map(HashMap::new()));
                    let EnvNode::Map(map) = node else {
                        unreachable!();
                    };
                    map
                }
                Entry::Occupied(occupied) => match occupied.into_mut() {
                    EnvNode::Map(map) => map,
                    EnvNode::Leaf(existing) => {
                        return Err(EnvError::Config(format_conflict_error(
                            existing,
                            Some(&scalar),
                        )));
                    }
                },
            };
        }
    }

    Ok(root)
}

fn from_scalars<'a, T, I>(entries: I, options: &EnvDeserializeOptions) -> Result<T, EnvError>
where
    T: DeserializeOwned,
    I: IntoIterator<Item = (&'a str, Scalar<'a>)>,
{
    let root = build_env_tree(entries, &options.nested_separator)?;
    T::deserialize(EnvNode::Map(root)).map_err(|error| EnvError::Config(error.to_string()))
}

/// Deserializes a struct from `(key, value)` string pairs using default [`EnvDeserializeOptions`].
///
/// Unknown keys are ignored unless the target struct uses `#[serde(deny_unknown_fields)]`;
/// missing keys fall back to `#[serde(default)]` or `Option<T>`.
pub fn from_pairs<'a, T, I>(pairs: I) -> Result<T, EnvError>
where
    T: DeserializeOwned,
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    from_pairs_with_options(pairs, &EnvDeserializeOptions::default())
}

/// Deserializes a struct from `(key, value)` string pairs with custom [`EnvDeserializeOptions`].
pub fn from_pairs_with_options<'a, T, I>(
    pairs: I,
    options: &EnvDeserializeOptions,
) -> Result<T, EnvError>
where
    T: DeserializeOwned,
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    from_scalars(
        pairs.into_iter().map(|(key, value)| {
            (
                key,
                Scalar {
                    key,
                    value: Cow::Borrowed(value),
                    source: None,
                    list_delimiter: options.list_delimiter,
                },
            )
        }),
        options,
    )
}

/// Deserializes a struct from an [`EnvMap`] or [`crate::LoadedEnv`] using variables
/// starting with `prefix` and default [`EnvDeserializeOptions`].
///
/// Matching keys have `prefix` stripped and are lowercased before deserialization
/// (for example, `CORDIS_HTTP_MAX_CONNECTIONS=64` with prefix `"CORDIS_HTTP_"` maps
/// to field `max_connections`). Pass `""` to include all keys.
pub fn from_map<T: DeserializeOwned>(map: impl AsRef<EnvMap>, prefix: &str) -> Result<T, EnvError> {
    from_map_with_options(map, prefix, &EnvDeserializeOptions::default())
}

/// Deserializes a struct from an [`EnvMap`] or [`crate::LoadedEnv`] using variables
/// starting with `prefix` and custom [`EnvDeserializeOptions`].
pub fn from_map_with_options<T: DeserializeOwned>(
    map: impl AsRef<EnvMap>,
    prefix: &str,
    options: &EnvDeserializeOptions,
) -> Result<T, EnvError> {
    let vars: Vec<(String, &str, &str)> = map
        .as_ref()
        .iter()
        .filter_map(|(key, value)| {
            key.strip_prefix(prefix)
                .map(|rest| (rest.to_ascii_lowercase(), key, value))
        })
        .collect();
    from_scalars(
        vars.iter().map(|(field, full_key, value)| {
            (
                field.as_str(),
                Scalar {
                    key: full_key,
                    value: Cow::Borrowed(value),
                    source: Some(&EnvValueSource::ProcessEnv),
                    list_delimiter: options.list_delimiter,
                },
            )
        }),
        options,
    )
}

/// Deserializes a struct from a [`LoadedEnv`] using variables starting with `prefix`,
/// preserving per-variable `[file:line]` or `[process_env]` provenance on parse errors.
pub fn from_loaded<T: DeserializeOwned>(loaded: &LoadedEnv, prefix: &str) -> Result<T, EnvError> {
    from_loaded_with_options(loaded, prefix, &EnvDeserializeOptions::default())
}

/// Deserializes a struct from a [`LoadedEnv`] using variables starting with `prefix`
/// and custom [`EnvDeserializeOptions`], preserving per-variable `[file:line]` or
/// `[process_env]` provenance on parse errors.
pub fn from_loaded_with_options<T: DeserializeOwned>(
    loaded: &LoadedEnv,
    prefix: &str,
    options: &EnvDeserializeOptions,
) -> Result<T, EnvError> {
    let vars: Vec<(String, &str, &str, Option<&EnvValueSource>)> = loaded
        .env
        .iter()
        .filter_map(|(key, value)| {
            key.strip_prefix(prefix).map(|rest| {
                (
                    rest.to_ascii_lowercase(),
                    key,
                    value,
                    loaded.sources.get(key),
                )
            })
        })
        .collect();
    from_scalars(
        vars.iter().map(|(field, full_key, value, source)| {
            (
                field.as_str(),
                Scalar {
                    key: full_key,
                    value: Cow::Borrowed(value),
                    source: *source,
                    list_delimiter: options.list_delimiter,
                },
            )
        }),
        options,
    )
}

/// Deserializes a struct from process environment variables that start with `prefix`.
///
/// `CORDIS_HTTP_MAX_CONNECTIONS=64` with prefix `"CORDIS_HTTP_"` sets `max_connections`.
#[cfg(not(target_arch = "wasm32"))]
pub fn from_env<T: DeserializeOwned>(prefix: &str) -> Result<T, EnvError> {
    from_env_with_options(prefix, &EnvDeserializeOptions::default())
}

/// Deserializes a struct from process environment variables that start with `prefix`
/// using custom [`EnvDeserializeOptions`].
#[cfg(not(target_arch = "wasm32"))]
pub fn from_env_with_options<T: DeserializeOwned>(
    prefix: &str,
    options: &EnvDeserializeOptions,
) -> Result<T, EnvError> {
    let vars: Vec<(String, String, String)> = std::env::vars_os()
        .filter_map(|(key, value)| Some((key.into_string().ok()?, value.into_string().ok()?)))
        .filter_map(|(key, value)| {
            let field = key.strip_prefix(prefix)?.to_ascii_lowercase();
            Some((field, key, value))
        })
        .collect();
    from_scalars(
        vars.iter().map(|(field, full_key, value)| {
            (
                field.as_str(),
                Scalar {
                    key: full_key.as_str(),
                    value: Cow::Borrowed(value.as_str()),
                    source: Some(&EnvValueSource::ProcessEnv),
                    list_delimiter: options.list_delimiter,
                },
            )
        }),
        options,
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde::Deserialize;

    use super::*;
    use crate::loader::{MemoryFileReader, load_env_with_reader};

    fn default_retries() -> u32 {
        3
    }

    #[derive(Debug, PartialEq, Deserialize)]
    struct ServiceConfig {
        host: String,
        port: u16,
        debug: bool,
        ratio: f64,
        offset: i32,
        #[serde(default = "default_retries")]
        retries: u32,
        #[serde(default)]
        label: Option<String>,
        #[serde(default)]
        limit: Option<u64>,
    }

    #[test]
    fn from_pairs_parses_scalars_options_defaults_and_ignores_unknown_keys() {
        let cfg: ServiceConfig = from_pairs([
            ("host", "127.0.0.1"),
            ("port", "8080"),
            ("debug", "true"),
            ("ratio", "2.5"),
            ("offset", "-12"),
            ("label", "primary"),
            ("unknown_extra", "ignored"),
        ])
        .expect("deserialize from pairs");

        assert_eq!(
            cfg,
            ServiceConfig {
                host: "127.0.0.1".into(),
                port: 8080,
                debug: true,
                ratio: 2.5,
                offset: -12,
                retries: 3,
                label: Some("primary".into()),
                limit: None,
            }
        );
    }

    #[test]
    fn from_pairs_reports_parse_errors() {
        let err = from_pairs::<ServiceConfig, _>([
            ("host", "localhost"),
            ("port", "not-a-number"),
            ("debug", "true"),
            ("ratio", "1.0"),
            ("offset", "0"),
        ])
        .unwrap_err();
        assert!(matches!(err, EnvError::Config(ref msg) if msg.contains("u16")));

        let err = from_pairs::<ServiceConfig, _>([
            ("host", "localhost"),
            ("port", "8080"),
            ("debug", "maybe"),
            ("ratio", "1.0"),
            ("offset", "0"),
        ])
        .unwrap_err();
        assert!(matches!(err, EnvError::Config(ref msg) if msg.contains("bool")));

        let err = from_pairs::<ServiceConfig, _>([
            ("host", "localhost"),
            ("port", "8080"),
            ("debug", "false"),
            ("ratio", "xyz"),
            ("offset", "0"),
        ])
        .unwrap_err();
        assert!(matches!(err, EnvError::Config(ref msg) if msg.contains("f64")));
    }

    #[test]
    fn from_map_works_with_env_map_and_loaded_env() {
        let mut raw = BTreeMap::new();
        raw.insert("APP_HOST".into(), "0.0.0.0".into());
        raw.insert("APP_PORT".into(), "9090".into());
        raw.insert("APP_DEBUG".into(), "1".into());
        raw.insert("APP_RATIO".into(), "1.25".into());
        raw.insert("APP_OFFSET".into(), "7".into());
        raw.insert("APP_RETRIES".into(), "5".into());
        raw.insert("APP_LIMIT".into(), "100".into());
        raw.insert("OTHER_KEY".into(), "ignored".into());

        let env_map = EnvMap::new(raw);
        let from_env_map: ServiceConfig =
            from_map(&env_map, "APP_").expect("deserialize from EnvMap");
        assert_eq!(from_env_map.host, "0.0.0.0");
        assert_eq!(from_env_map.port, 9090);
        assert!(from_env_map.debug);
        assert_eq!(from_env_map.retries, 5);
        assert_eq!(from_env_map.limit, Some(100));

        let mut reader = MemoryFileReader::new();
        reader.insert(
            ".env",
            "APP_HOST=10.0.0.1\nAPP_PORT=4000\nAPP_DEBUG=off\nAPP_RATIO=0.5\nAPP_OFFSET=-3\n",
        );
        let loaded = load_env_with_reader(&reader, &BTreeMap::new()).unwrap();
        let from_loaded: ServiceConfig =
            from_map(&loaded, "APP_").expect("deserialize from LoadedEnv");
        assert_eq!(from_loaded.host, "10.0.0.1");
        assert_eq!(from_loaded.port, 4000);
        assert!(!from_loaded.debug);
        assert_eq!(from_loaded.ratio, 0.5);
        assert_eq!(from_loaded.offset, -3);
        assert_eq!(from_loaded.retries, 3);
        assert_eq!(from_loaded.label, None);
    }

    #[test]
    fn from_map_reads_prefixed_variables_without_mutating_process_env() {
        const PREFIX: &str = "CORDIS_ENV_TEST_TYPED_";
        let mut map = BTreeMap::new();
        map.insert(format!("{PREFIX}HOST"), "env.local".to_string());
        map.insert(format!("{PREFIX}PORT"), "7070".to_string());
        map.insert(format!("{PREFIX}DEBUG"), "yes".to_string());
        map.insert(format!("{PREFIX}RATIO"), "3.5".to_string());
        map.insert(format!("{PREFIX}OFFSET"), "42".to_string());
        let env_map = EnvMap::new(map);

        let cfg: ServiceConfig = from_map(&env_map, PREFIX).expect("deserialize from env map");
        assert_eq!(cfg.host, "env.local");
        assert_eq!(cfg.port, 7070);
        assert!(cfg.debug);
        assert_eq!(cfg.ratio, 3.5);
        assert_eq!(cfg.offset, 42);
        assert_eq!(cfg.retries, 3);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn from_env_returns_error_when_required_prefixed_vars_absent() {
        let err = from_env::<ServiceConfig>("CORDIS_ENV_NONEXISTENT_PREFIX_9F8E7D_").unwrap_err();
        assert!(matches!(err, EnvError::Config(_)));
    }

    #[test]
    fn from_loaded_reports_file_line_and_process_env_provenance() {
        let mut reader = MemoryFileReader::new();
        reader.insert(
            ".env",
            "APP_HOST=10.0.0.1\nAPP_PORT=not-a-port\nAPP_DEBUG=true\nAPP_RATIO=1.0\nAPP_OFFSET=0\n",
        );
        let loaded = load_env_with_reader(&reader, &BTreeMap::new()).unwrap();
        assert_eq!(
            loaded.sources.get("APP_PORT"),
            Some(&EnvValueSource::File {
                file: "./.env".into(),
                line: 2,
            })
        );

        let err = from_loaded::<ServiceConfig>(&loaded, "APP_").unwrap_err();
        let EnvError::Config(msg) = err else {
            panic!("expected EnvError::Config, got {err:?}");
        };
        assert!(msg.contains("APP_PORT"), "missing key in: {msg}");
        assert!(msg.contains("[./.env:2]"), "missing file:line in: {msg}");
        assert!(msg.contains("u16"), "missing type in: {msg}");

        // Process env override reports [process_env].
        let mut process_env = BTreeMap::new();
        process_env.insert("APP_PORT".into(), "8080".into());
        process_env.insert("APP_DEBUG".into(), "maybe".into());
        let loaded_with_proc = load_env_with_reader(&reader, &process_env).unwrap();
        assert_eq!(
            loaded_with_proc.sources.get("APP_DEBUG"),
            Some(&EnvValueSource::ProcessEnv)
        );
        let err = from_loaded::<ServiceConfig>(&loaded_with_proc, "APP_").unwrap_err();
        let EnvError::Config(msg) = err else {
            panic!("expected EnvError::Config, got {err:?}");
        };
        assert!(msg.contains("APP_DEBUG"), "missing key in: {msg}");
        assert!(
            msg.contains("[process_env]"),
            "missing process_env in: {msg}"
        );
        assert!(msg.contains("bool"), "missing type in: {msg}");
    }

    #[test]
    fn from_loaded_and_from_map_redact_sensitive_keys() {
        #[derive(Debug, Deserialize)]
        struct SecretConfig {
            #[serde(rename = "api_token")]
            _api_token: u32,
        }

        let mut reader = MemoryFileReader::new();
        reader.insert(".env", "APP_API_TOKEN=super-secret-value-999\n");
        let loaded = load_env_with_reader(&reader, &BTreeMap::new()).unwrap();

        let err = from_loaded::<SecretConfig>(&loaded, "APP_").unwrap_err();
        let EnvError::Config(msg) = err else {
            panic!("expected EnvError::Config, got {err:?}");
        };
        assert!(msg.contains("APP_API_TOKEN"), "missing key in: {msg}");
        assert!(msg.contains("[./.env:1]"), "missing file:line in: {msg}");
        assert!(msg.contains("[REDACTED]"), "missing redaction in: {msg}");
        assert!(
            !msg.contains("super-secret-value-999"),
            "secret leaked in error: {msg}"
        );

        let err = from_map::<SecretConfig>(&loaded.env, "APP_").unwrap_err();
        let EnvError::Config(msg) = err else {
            panic!("expected EnvError::Config, got {err:?}");
        };
        assert!(msg.contains("APP_API_TOKEN"), "missing key in: {msg}");
        assert!(
            msg.contains("[process_env]"),
            "missing process_env in: {msg}"
        );
        assert!(msg.contains("[REDACTED]"), "missing redaction in: {msg}");
        assert!(
            !msg.contains("super-secret-value-999"),
            "secret leaked in error: {msg}"
        );
    }

    #[test]
    fn loaded_env_sources_round_trip_through_postcard() {
        let mut reader = MemoryFileReader::new();
        reader.insert(".env", "APP_HOST=127.0.0.1\nAPP_PORT=8080\n");
        let mut process_env = BTreeMap::new();
        process_env.insert("APP_DEBUG".into(), "true".into());

        let loaded = load_env_with_reader(&reader, &process_env).unwrap();
        let bytes = postcard::to_allocvec(&loaded).expect("encode LoadedEnv");
        let decoded: LoadedEnv = postcard::from_bytes(&bytes).expect("decode LoadedEnv");
        assert_eq!(decoded, loaded);
        assert_eq!(
            decoded.sources.get("APP_HOST"),
            Some(&EnvValueSource::File {
                file: "./.env".into(),
                line: 1,
            })
        );
        assert_eq!(
            decoded.sources.get("APP_DEBUG"),
            Some(&EnvValueSource::ProcessEnv)
        );
    }

    #[test]
    fn nested_structs_and_optional_nested_structs() {
        #[derive(Debug, PartialEq, Deserialize)]
        struct TlsConfig {
            enabled: bool,
            #[serde(default = "default_retries")]
            min_version: u32,
        }

        #[derive(Debug, PartialEq, Deserialize)]
        struct DbConfig {
            host: String,
            port: u16,
            tls: TlsConfig,
        }

        #[derive(Debug, PartialEq, Deserialize)]
        struct CacheConfig {
            url: String,
        }

        #[derive(Debug, PartialEq, Deserialize)]
        struct AppConfig {
            name: String,
            db: DbConfig,
            #[serde(default)]
            cache: Option<CacheConfig>,
            #[serde(default)]
            metrics: Option<CacheConfig>,
        }

        let mut reader = MemoryFileReader::new();
        reader.insert(
            ".env",
            concat!(
                "APP__NAME=cordis\n",
                "APP__DB__HOST=db.internal\n",
                "APP__DB__PORT=5432\n",
                "APP__DB__TLS__ENABLED=true\n",
                "APP__CACHE__URL=redis://localhost:6379\n",
                "APP__IGNORED__SUB__KEY=value\n",
            ),
        );
        let loaded = load_env_with_reader(&reader, &BTreeMap::new()).unwrap();

        let cfg: AppConfig = from_loaded(&loaded, "APP__").expect("deserialize nested structs");
        assert_eq!(
            cfg,
            AppConfig {
                name: "cordis".into(),
                db: DbConfig {
                    host: "db.internal".into(),
                    port: 5432,
                    tls: TlsConfig {
                        enabled: true,
                        min_version: 3,
                    },
                },
                cache: Some(CacheConfig {
                    url: "redis://localhost:6379".into(),
                }),
                metrics: None,
            }
        );
    }

    #[test]
    fn hashmap_fields_deserialize_nested_entries() {
        #[derive(Debug, PartialEq, Deserialize)]
        struct MapConfig {
            headers: HashMap<String, String>,
            limits: HashMap<String, u32>,
        }

        let cfg: MapConfig = from_pairs([
            ("headers__authorization", "bearer-xyz"),
            ("headers__x_custom", "hello"),
            ("limits__requests", "100"),
            ("limits__burst", "25"),
        ])
        .expect("deserialize HashMap fields");

        assert_eq!(
            cfg.headers,
            HashMap::from([
                ("authorization".to_string(), "bearer-xyz".to_string()),
                ("x_custom".to_string(), "hello".to_string()),
            ])
        );
        assert_eq!(
            cfg.limits,
            HashMap::from([("requests".to_string(), 100), ("burst".to_string(), 25),])
        );
    }

    #[test]
    fn delimited_vec_tuples_and_escaped_delimiters() {
        #[derive(Debug, PartialEq, Deserialize)]
        struct Endpoint(String, u16);

        #[derive(Debug, PartialEq, Deserialize)]
        struct CollectionConfig {
            ports: Vec<u16>,
            tags: Vec<String>,
            empty: Vec<String>,
            whitespace_only: Vec<u32>,
            pair: (String, u16),
            endpoint: Endpoint,
        }

        let cfg: CollectionConfig = from_pairs([
            ("ports", " 80 , 443, 8080 "),
            (
                "tags",
                r"alpha, beta\,gamma , delta\\, eps\\\,zeta, plain\x",
            ),
            ("empty", ""),
            ("whitespace_only", "   \t  "),
            ("pair", "localhost, 3000"),
            ("endpoint", "api.example.com, 8443"),
        ])
        .expect("deserialize delimited collections");

        assert_eq!(cfg.ports, vec![80, 443, 8080]);
        assert_eq!(
            cfg.tags,
            vec![
                "alpha".to_string(),
                "beta,gamma".to_string(),
                r"delta\".to_string(),
                r"eps\,zeta".to_string(),
                r"plain\x".to_string(),
            ]
        );
        assert!(cfg.empty.is_empty());
        assert!(cfg.whitespace_only.is_empty());
        assert_eq!(cfg.pair, ("localhost".to_string(), 3000));
        assert_eq!(cfg.endpoint, Endpoint("api.example.com".to_string(), 8443));
    }

    #[test]
    fn newtype_wrappers_and_unit_enums() {
        #[derive(Debug, PartialEq, Deserialize)]
        struct Port(u16);

        #[derive(Debug, PartialEq, Deserialize)]
        struct Host(String);

        #[derive(Debug, PartialEq, Deserialize)]
        #[serde(rename_all = "lowercase")]
        enum LogLevel {
            Debug,
            Info,
            Warn,
            Error,
        }

        #[derive(Debug, PartialEq, Deserialize)]
        struct WrapperConfig {
            host: Host,
            port: Port,
            log_level: LogLevel,
            levels: Vec<LogLevel>,
            extra_ports: Vec<Port>,
        }

        let cfg: WrapperConfig = from_pairs([
            ("host", "127.0.0.1"),
            ("port", "8080"),
            ("log_level", " warn "),
            ("levels", "debug, info, error"),
            ("extra_ports", "9000, 9001"),
        ])
        .expect("deserialize newtypes and unit enums");

        assert_eq!(
            cfg,
            WrapperConfig {
                host: Host("127.0.0.1".into()),
                port: Port(8080),
                log_level: LogLevel::Warn,
                levels: vec![LogLevel::Debug, LogLevel::Info, LogLevel::Error],
                extra_ports: vec![Port(9000), Port(9001)],
            }
        );

        let mut reader = MemoryFileReader::new();
        reader.insert(
            ".env",
            "APP__HOST=localhost\nAPP__PORT=8080\nAPP__LOG_LEVEL=verbose\nAPP__LEVELS=\nAPP__EXTRA_PORTS=\n",
        );
        let loaded = load_env_with_reader(&reader, &BTreeMap::new()).unwrap();
        let err = from_loaded::<WrapperConfig>(&loaded, "APP__").unwrap_err();
        let EnvError::Config(msg) = err else {
            panic!("expected EnvError::Config, got {err:?}");
        };
        assert!(msg.contains("APP__LOG_LEVEL"), "missing key in: {msg}");
        assert!(msg.contains("[./.env:3]"), "missing file:line in: {msg}");
        assert!(msg.contains("debug"), "missing variants in: {msg}");
    }

    #[test]
    fn custom_separators_and_disabled_nested_splitting() {
        #[derive(Debug, PartialEq, Deserialize)]
        struct Inner {
            items: Vec<String>,
        }

        #[derive(Debug, PartialEq, Deserialize)]
        struct CustomConfig {
            inner: Inner,
        }

        let options = EnvDeserializeOptions {
            nested_separator: ".".to_string(),
            list_delimiter: ';',
        };
        let mut raw = BTreeMap::new();
        raw.insert("APP.INNER.ITEMS".into(), r"one; two\;three; four".into());
        let env_map = EnvMap::new(raw);

        let cfg: CustomConfig =
            from_map_with_options(&env_map, "APP.", &options).expect("custom separator/delimiter");
        assert_eq!(
            cfg.inner.items,
            vec![
                "one".to_string(),
                "two;three".to_string(),
                "four".to_string()
            ]
        );

        // Empty nested_separator keeps keys with "__" completely flat.
        #[derive(Debug, PartialEq, Deserialize)]
        struct FlatKeyConfig {
            #[serde(rename = "db__host")]
            db_host: String,
        }

        let flat_options = EnvDeserializeOptions {
            nested_separator: String::new(),
            list_delimiter: ',',
        };
        let flat: FlatKeyConfig =
            from_pairs_with_options([("db__host", "flat.local")], &flat_options)
                .expect("flat key with empty nested_separator");
        assert_eq!(flat.db_host, "flat.local");
    }

    #[test]
    fn leaf_vs_map_key_conflicts_return_config_error_with_provenance() {
        #[derive(Debug, Deserialize)]
        struct DbConfig {
            #[serde(default)]
            _host: Option<String>,
        }

        #[derive(Debug, Deserialize)]
        struct ConflictConfig {
            #[serde(default)]
            _db: Option<DbConfig>,
        }

        let mut reader = MemoryFileReader::new();
        reader.insert(".env", "APP__DB=x\nAPP__DB__HOST=y\n");
        let loaded = load_env_with_reader(&reader, &BTreeMap::new()).unwrap();

        let err = from_loaded::<ConflictConfig>(&loaded, "APP__").unwrap_err();
        let EnvError::Config(msg) = err else {
            panic!("expected EnvError::Config, got {err:?}");
        };
        assert!(msg.contains("APP__DB"), "missing leaf key in: {msg}");
        assert!(msg.contains("[./.env:1]"), "missing leaf source in: {msg}");
        assert!(msg.contains("APP__DB__HOST"), "missing child key in: {msg}");
        assert!(msg.contains("[./.env:2]"), "missing child source in: {msg}");

        // Reverse order (nested child inserted before leaf) also fails cleanly.
        let err = from_pairs::<ConflictConfig, _>([("db__host", "y"), ("db", "x")]).unwrap_err();
        let EnvError::Config(msg) = err else {
            panic!("expected EnvError::Config, got {err:?}");
        };
        assert!(msg.contains("db"), "missing leaf key in: {msg}");
        assert!(msg.contains("db__host"), "missing child key in: {msg}");
    }

    #[test]
    fn nested_errors_preserve_file_line_provenance_and_redact_nested_secrets() {
        #[derive(Debug, Deserialize)]
        struct NestedDb {
            #[serde(rename = "port")]
            _port: u16,
            #[serde(rename = "ports")]
            _ports: Vec<u16>,
        }

        #[derive(Debug, Deserialize)]
        struct NestedApp {
            #[serde(rename = "db")]
            _db: NestedDb,
        }

        let mut reader = MemoryFileReader::new();
        reader.insert(".env", "APP__DB__PORT=not-a-port\nAPP__DB__PORTS=80, 443\n");
        let loaded = load_env_with_reader(&reader, &BTreeMap::new()).unwrap();
        let err = from_loaded::<NestedApp>(&loaded, "APP__").unwrap_err();
        let EnvError::Config(msg) = err else {
            panic!("expected EnvError::Config, got {err:?}");
        };
        assert!(msg.contains("APP__DB__PORT"), "missing key in: {msg}");
        assert!(msg.contains("[./.env:1]"), "missing file:line in: {msg}");
        assert!(msg.contains("u16"), "missing type in: {msg}");

        // List element parse error preserves [file:line] provenance.
        let mut reader2 = MemoryFileReader::new();
        reader2.insert(".env", "APP__DB__PORT=5432\nAPP__DB__PORTS=80, bad, 443\n");
        let loaded2 = load_env_with_reader(&reader2, &BTreeMap::new()).unwrap();
        let err = from_loaded::<NestedApp>(&loaded2, "APP__").unwrap_err();
        let EnvError::Config(msg) = err else {
            panic!("expected EnvError::Config, got {err:?}");
        };
        assert!(msg.contains("APP__DB__PORTS"), "missing key in: {msg}");
        assert!(msg.contains("[./.env:2]"), "missing file:line in: {msg}");
        assert!(msg.contains("`bad`"), "missing element value in: {msg}");

        // Nested secret key redaction.
        #[derive(Debug, Deserialize)]
        struct SecretDb {
            #[serde(rename = "password")]
            _password: u32,
        }

        #[derive(Debug, Deserialize)]
        struct SecretNestedApp {
            #[serde(rename = "db")]
            _db: SecretDb,
        }

        let mut secret_reader = MemoryFileReader::new();
        secret_reader.insert(".env", "APP__DB__PASSWORD=top-secret-password-42\n");
        let secret_loaded = load_env_with_reader(&secret_reader, &BTreeMap::new()).unwrap();
        let err = from_loaded::<SecretNestedApp>(&secret_loaded, "APP__").unwrap_err();
        let EnvError::Config(msg) = err else {
            panic!("expected EnvError::Config, got {err:?}");
        };
        assert!(msg.contains("APP__DB__PASSWORD"), "missing key in: {msg}");
        assert!(msg.contains("[./.env:1]"), "missing file:line in: {msg}");
        assert!(msg.contains("[REDACTED]"), "missing redaction in: {msg}");
        assert!(
            !msg.contains("top-secret-password-42"),
            "nested secret leaked in error: {msg}"
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn from_env_with_options_returns_error_when_required_vars_absent() {
        let options = EnvDeserializeOptions::default();
        let err = from_env_with_options::<ServiceConfig>(
            "CORDIS_ENV_NONEXISTENT_PREFIX_OPTIONS_9F8E7D_",
            &options,
        )
        .unwrap_err();
        assert!(matches!(err, EnvError::Config(_)));
    }
}
