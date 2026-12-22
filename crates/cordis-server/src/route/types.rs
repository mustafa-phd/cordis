use std::borrow::Cow;
use std::collections::{BTreeMap, btree_map};
use std::fmt;
use std::str::FromStr;

use serde::de::{
    self, DeserializeOwned, DeserializeSeed, Deserializer, EnumAccess, MapAccess, VariantAccess,
    Visitor,
};

use crate::error::{HttpError, ServerError};
use crate::protocol::RoutePatternDescriptor;

use super::matcher::match_complex_tokens;
use super::radix::{match_radix_branch, strip_optional_trailing_slash};

/// Maximum nesting depth allowed for `{...}` optional groups in a route pattern.
#[doc(hidden)]
pub const MAX_GROUP_DEPTH: usize = 32;

/// Maximum number of expanded optional-group branches allowed per route pattern.
pub const MAX_COMBINATIONS: usize = 256;

/// Extracted route parameters from a matched HTTP or WebSocket route.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteParams {
    /// Named parameters extracted from a matched portable route pattern.
    pub named: BTreeMap<String, String>,
}

impl RouteParams {
    /// Looks up a named parameter.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.named.get(name).map(String::as_str)
    }

    /// Parses a required named route parameter using [`FromStr`],
    /// returning `400 INVALID_PARAMS` if the parameter is missing or fails to parse.
    pub fn parse<T: FromStr>(&self, name: &str) -> Result<T, ServerError> {
        let raw = self.get(name).ok_or_else(|| {
            ServerError::Http(HttpError::invalid_params_with_details(
                "missing",
                format!("missing required route parameter `{name}`"),
                Some(name),
            ))
        })?;
        raw.parse::<T>().map_err(|_| {
            ServerError::Http(HttpError::invalid_params_with_details(
                "parse",
                format!(
                    "failed to parse route parameter `{name}` as `{}`",
                    std::any::type_name::<T>()
                ),
                Some(name),
            ))
        })
    }

    /// Parses an optional named route parameter using [`FromStr`].
    ///
    /// Returns `Ok(None)` when `name` is absent (for example from an omitted optional route group),
    /// or `400 INVALID_PARAMS` when present but invalid for `T`.
    pub fn parse_opt<T: FromStr>(&self, name: &str) -> Result<Option<T>, ServerError> {
        let Some(raw) = self.get(name) else {
            return Ok(None);
        };
        raw.parse::<T>().map(Some).map_err(|_| {
            ServerError::Http(HttpError::invalid_params_with_details(
                "parse",
                format!(
                    "failed to parse route parameter `{name}` as `{}`",
                    std::any::type_name::<T>()
                ),
                Some(name),
            ))
        })
    }

    /// Deserializes all matched route parameters directly into `T` without intermediate
    /// JSON DOM allocation, returning `400 INVALID_PARAMS` on missing or invalid captures.
    ///
    /// Route captures are already decoded with `decodeURIComponent` during matching, so values
    /// are read verbatim without re-decoding `%XX` escapes or converting `+` to spaces.
    pub fn deserialize<T: DeserializeOwned>(&self) -> Result<T, ServerError> {
        T::deserialize(ParamsDeserializer { named: &self.named }).map_err(|err| {
            ServerError::Http(HttpError::invalid_params_with_details(
                "data",
                &err.message,
                err.param.as_deref(),
            ))
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParamsDeError {
    message: String,
    param: Option<String>,
}

impl ParamsDeError {
    fn new(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            param: None,
        }
    }

    fn with_param(mut self, param: Option<&str>) -> Self {
        if self.param.is_none()
            && let Some(name) = param
        {
            self.param = Some(name.to_owned());
        }
        self
    }
}

impl fmt::Display for ParamsDeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ParamsDeError {}

impl de::Error for ParamsDeError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self::new(msg.to_string())
    }
}

struct ParamsDeserializer<'de> {
    named: &'de BTreeMap<String, String>,
}

macro_rules! unsupported_params_top_level {
    ($($method:ident),* $(,)?) => {
        $(
            fn $method<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value, Self::Error> {
                Err(ParamsDeError::new(
                    "top-level route params value must be a struct or map",
                ))
            }
        )*
    };
}

impl<'de> Deserializer<'de> for ParamsDeserializer<'de> {
    type Error = ParamsDeError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_map(visitor)
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_map(ParamsMapAccess {
            iter: self.named.iter(),
            next_key: None,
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

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        if self.named.is_empty() {
            visitor.visit_none()
        } else {
            visitor.visit_some(self)
        }
    }

    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        if self.named.is_empty() {
            visitor.visit_unit()
        } else {
            Err(ParamsDeError::new(
                "expected empty route params for unit type",
            ))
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
        Err(ParamsDeError::new(
            "top-level route params value must be a struct or map",
        ))
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _len: usize,
        _visitor: V,
    ) -> Result<V::Value, Self::Error> {
        Err(ParamsDeError::new(
            "top-level route params value must be a struct or map",
        ))
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        _visitor: V,
    ) -> Result<V::Value, Self::Error> {
        Err(ParamsDeError::new(
            "top-level route params value must be a struct or map",
        ))
    }

    unsupported_params_top_level!(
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
        deserialize_seq,
        deserialize_identifier,
    );
}

struct ParamsMapAccess<'de> {
    iter: btree_map::Iter<'de, String, String>,
    next_key: Option<&'de str>,
    next_value: Option<&'de str>,
}

impl<'de> MapAccess<'de> for ParamsMapAccess<'de> {
    type Error = ParamsDeError;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        let Some((key, value)) = self.iter.next() else {
            return Ok(None);
        };
        self.next_key = Some(key.as_str());
        self.next_value = Some(value.as_str());
        seed.deserialize(ParamValueDeserializer {
            value: key.as_str(),
        })
        .map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, Self::Error> {
        let key = self.next_key.take();
        let value = self
            .next_value
            .take()
            .ok_or_else(|| ParamsDeError::new("missing route parameter value for key"))?;
        seed.deserialize(ParamValueDeserializer { value })
            .map_err(|err| err.with_param(key))
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.iter.len())
    }
}

struct ParamValueDeserializer<'de> {
    value: &'de str,
}

macro_rules! impl_parse_param_primitive {
    ($method:ident, $ty:ty, $visit:ident) => {
        fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
            let parsed = self.value.parse::<$ty>().map_err(de::Error::custom)?;
            visitor.$visit(parsed)
        }
    };
}

impl<'de> Deserializer<'de> for ParamValueDeserializer<'de> {
    type Error = ParamsDeError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_str(visitor)
    }

    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_borrowed_str(self.value)
    }

    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_str(visitor)
    }

    fn deserialize_identifier<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_str(visitor)
    }

    impl_parse_param_primitive!(deserialize_bool, bool, visit_bool);
    impl_parse_param_primitive!(deserialize_i8, i8, visit_i8);
    impl_parse_param_primitive!(deserialize_i16, i16, visit_i16);
    impl_parse_param_primitive!(deserialize_i32, i32, visit_i32);
    impl_parse_param_primitive!(deserialize_i64, i64, visit_i64);
    impl_parse_param_primitive!(deserialize_i128, i128, visit_i128);
    impl_parse_param_primitive!(deserialize_u8, u8, visit_u8);
    impl_parse_param_primitive!(deserialize_u16, u16, visit_u16);
    impl_parse_param_primitive!(deserialize_u32, u32, visit_u32);
    impl_parse_param_primitive!(deserialize_u64, u64, visit_u64);
    impl_parse_param_primitive!(deserialize_u128, u128, visit_u128);
    impl_parse_param_primitive!(deserialize_f32, f32, visit_f32);
    impl_parse_param_primitive!(deserialize_f64, f64, visit_f64);

    fn deserialize_char<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let mut chars = self.value.chars();
        match (chars.next(), chars.next()) {
            (Some(c), None) => visitor.visit_char(c),
            _ => Err(ParamsDeError::new(format!(
                "expected a single character, got {:?}",
                self.value
            ))),
        }
    }

    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_borrowed_bytes(self.value.as_bytes())
    }

    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_bytes(visitor)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_some(self)
    }

    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        if self.value.is_empty() {
            visitor.visit_unit()
        } else {
            Err(ParamsDeError::new("expected empty value for unit type"))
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
        Err(ParamsDeError::new(
            "nested sequences are not supported in route parameter values",
        ))
    }

    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        _len: usize,
        _visitor: V,
    ) -> Result<V::Value, Self::Error> {
        Err(ParamsDeError::new(
            "nested tuples are not supported in route parameter values",
        ))
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _len: usize,
        _visitor: V,
    ) -> Result<V::Value, Self::Error> {
        Err(ParamsDeError::new(
            "nested tuple structs are not supported in route parameter values",
        ))
    }

    fn deserialize_map<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value, Self::Error> {
        Err(ParamsDeError::new(
            "nested maps are not supported in route parameter values",
        ))
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _fields: &'static [&'static str],
        _visitor: V,
    ) -> Result<V::Value, Self::Error> {
        Err(ParamsDeError::new(
            "nested structs are not supported in route parameter values",
        ))
    }
}

struct UnitEnumAccess<'de> {
    value: ParamValueDeserializer<'de>,
}

impl<'de> EnumAccess<'de> for UnitEnumAccess<'de> {
    type Error = ParamsDeError;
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
    type Error = ParamsDeError;

    fn unit_variant(self) -> Result<(), Self::Error> {
        Ok(())
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(
        self,
        _seed: T,
    ) -> Result<T::Value, Self::Error> {
        Err(ParamsDeError::new(
            "only unit enum variants are supported in route parameter values",
        ))
    }

    fn tuple_variant<V: Visitor<'de>>(
        self,
        _len: usize,
        _visitor: V,
    ) -> Result<V::Value, Self::Error> {
        Err(ParamsDeError::new(
            "only unit enum variants are supported in route parameter values",
        ))
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        _fields: &'static [&'static str],
        _visitor: V,
    ) -> Result<V::Value, Self::Error> {
        Err(ParamsDeError::new(
            "only unit enum variants are supported in route parameter values",
        ))
    }
}

/// Validates that a URL pathname contains only well-formed `%XX` percent-escapes
/// encoding valid UTF-8, matching JavaScript `decodeURI(path)`.
pub fn is_encoded(path: &str) -> bool {
    decode_uri_component(path).is_some()
}

/// Decodes `%XX` percent-escapes into UTF-8 while preserving `+` literally,
/// matching JavaScript `decodeURIComponent`.
///
/// Returns `None` if a `%` escape is truncated, contains non-hex digits,
/// or produces invalid UTF-8 bytes (for example when a route literal splits
/// a multi-byte UTF-8 percent-escape sequence at a capture boundary).
pub fn decode_uri_component(input: &str) -> Option<String> {
    crate::http_util::decode_percent_strict(input)
}

/// Route path specification accepted by route registration methods.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoutePath {
    /// Portable `path-to-regexp` string pattern (e.g. `"/users/:id"`, `"{/*path}"`).
    String(String),
}

impl RoutePath {
    /// Returns the raw string pattern.
    pub fn as_str(&self) -> &str {
        match self {
            Self::String(s) => s,
        }
    }
}

impl From<&str> for RoutePath {
    fn from(value: &str) -> Self {
        Self::String(value.to_owned())
    }
}

impl From<String> for RoutePath {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum RawToken {
    Text(String),
    Param(String),
    Wildcard(String),
    Group(Vec<RawToken>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum FlatToken {
    Text { lower: String },
    Param(String),
    Wildcard(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum RadixSegment {
    Static(String),
    Param(String),
    Wildcard(String),
}

#[derive(Debug, Clone)]
pub(super) enum CompiledBranch {
    Static {
        lower_path: String,
        prefix: Option<String>,
    },
    Radix {
        segments: Vec<RadixSegment>,
        prefix: Option<String>,
    },
    Complex {
        tokens: Vec<FlatToken>,
        prefix: String,
    },
}

#[inline]
pub(super) fn ascii_lowercase_cow(s: &str) -> Cow<'_, str> {
    if s.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(s.to_ascii_lowercase())
    } else {
        Cow::Borrowed(s)
    }
}

/// Compiled zero-regex representation of a portable string route pattern.
#[derive(Debug, Clone)]
pub struct CompiledRoute {
    pattern: RoutePatternDescriptor,
    pub(super) branches: Vec<CompiledBranch>,
}

impl CompiledRoute {
    /// Compiles a portable string route path with an optional case-sensitive intercept prefix.
    pub fn compile(path: &RoutePath, prefix: &str) -> Result<Self, ServerError> {
        match path {
            RoutePath::String(pattern) => compile_string_route(prefix, pattern),
        }
    }

    /// Returns the serializable [`RoutePatternDescriptor`] for this route.
    pub fn pattern(&self) -> &RoutePatternDescriptor {
        &self.pattern
    }

    /// Matches `pathname` against this route's compiled branches,
    /// decoding captured parameters with `decodeURIComponent`.
    pub fn match_path(&self, pathname: &str) -> Option<RouteParams> {
        let lower_path = ascii_lowercase_cow(pathname);
        let trimmed_lower = strip_optional_trailing_slash(lower_path.as_ref());

        for branch in &self.branches {
            match branch {
                CompiledBranch::Static {
                    lower_path: target,
                    prefix,
                } => {
                    if target == lower_path.as_ref() || trimmed_lower.is_some_and(|t| t == target) {
                        if let Some(pref) = prefix
                            && !pathname.starts_with(pref.as_str())
                        {
                            continue;
                        }
                        return Some(RouteParams::default());
                    }
                }
                CompiledBranch::Radix { segments, prefix } => {
                    if let Some(params) = match_radix_branch(
                        pathname,
                        lower_path.as_ref(),
                        segments,
                        prefix.as_deref(),
                    ) {
                        return Some(params);
                    }
                }
                CompiledBranch::Complex { tokens, prefix } => {
                    if let Some(params) = match_complex_tokens(pathname, prefix, tokens) {
                        return Some(params);
                    }
                }
            }
        }
        None
    }
}

/// A matched route entry returned by [`RouteIndex::match_path`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteMatch<T> {
    pub route: T,
    pub params: RouteParams,
}

fn compile_string_route(prefix: &str, pattern: &str) -> Result<CompiledRoute, ServerError> {
    let raw_tokens = parse_pattern(pattern)?;
    let flat_branches = flatten_tokens(&raw_tokens, pattern)?;
    let branches = flat_branches
        .into_iter()
        .map(|tokens| classify_branch(prefix, tokens))
        .collect();
    let descriptor = RoutePatternDescriptor::Pattern {
        prefix: prefix.to_owned(),
        pattern: pattern.to_owned(),
        full_pattern: format!("{prefix}{pattern}"),
    };
    Ok(CompiledRoute {
        pattern: descriptor,
        branches,
    })
}

fn parse_pattern(pattern: &str) -> Result<Vec<RawToken>, ServerError> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut idx = 0;
    parse_tokens(&chars, &mut idx, 0)
}

fn parse_tokens(
    chars: &[char],
    idx: &mut usize,
    depth: usize,
) -> Result<Vec<RawToken>, ServerError> {
    let mut out = Vec::new();
    let mut literal = String::new();

    while *idx < chars.len() {
        match chars[*idx] {
            '}' => {
                if depth == 0 {
                    return Err(ServerError::internal("unexpected `}` in route pattern"));
                }
                flush_raw_text(&mut literal, &mut out);
                *idx += 1;
                return Ok(out);
            }
            '{' => {
                if depth >= MAX_GROUP_DEPTH {
                    return Err(ServerError::internal(
                        "optional group nesting too deep in route pattern",
                    ));
                }
                flush_raw_text(&mut literal, &mut out);
                *idx += 1;
                let inner = parse_tokens(chars, idx, depth + 1)?;
                if !inner.is_empty() {
                    out.push(RawToken::Group(inner));
                }
            }
            ':' => {
                flush_raw_text(&mut literal, &mut out);
                *idx += 1;
                let name = parse_param_name(chars, idx)?;
                out.push(RawToken::Param(name));
            }
            '*' => {
                flush_raw_text(&mut literal, &mut out);
                *idx += 1;
                let name = parse_param_name(chars, idx)?;
                out.push(RawToken::Wildcard(name));
            }
            '\\' => {
                *idx += 1;
                if *idx >= chars.len() {
                    return Err(ServerError::internal(
                        "unexpected trailing backslash in route pattern",
                    ));
                }
                literal.push(chars[*idx]);
                *idx += 1;
            }
            ch => {
                literal.push(ch);
                *idx += 1;
            }
        }
    }

    if depth > 0 {
        return Err(ServerError::internal("unclosed `{` in route pattern"));
    }
    flush_raw_text(&mut literal, &mut out);
    Ok(out)
}

fn flush_raw_text(literal: &mut String, out: &mut Vec<RawToken>) {
    if !literal.is_empty() {
        out.push(RawToken::Text(std::mem::take(literal)));
    }
}

fn parse_param_name(chars: &[char], idx: &mut usize) -> Result<String, ServerError> {
    if *idx < chars.len() && chars[*idx] == '"' {
        *idx += 1;
        let mut name = String::new();
        while *idx < chars.len() {
            let ch = chars[*idx];
            *idx += 1;
            if ch == '\\' {
                if *idx >= chars.len() {
                    return Err(ServerError::internal("unterminated quoted parameter name"));
                }
                name.push(chars[*idx]);
                *idx += 1;
            } else if ch == '"' {
                if name.is_empty() {
                    return Err(ServerError::internal(
                        "missing parameter name in route pattern",
                    ));
                }
                return Ok(name);
            } else {
                name.push(ch);
            }
        }
        return Err(ServerError::internal("unterminated quoted parameter name"));
    }

    let mut name = String::new();
    while *idx < chars.len() {
        let ch = chars[*idx];
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '$' {
            name.push(ch);
            *idx += 1;
        } else {
            break;
        }
    }
    if name.is_empty() {
        return Err(ServerError::internal(
            "missing parameter name in route pattern",
        ));
    }
    Ok(name)
}

fn flatten_tokens(
    tokens: &[RawToken],
    original_pattern: &str,
) -> Result<Vec<Vec<FlatToken>>, ServerError> {
    let mut branches: Vec<Vec<FlatToken>> = Vec::new();
    let mut acc: Vec<FlatToken> = Vec::new();
    expand_slice(tokens, 0, &mut acc, &mut branches, original_pattern)?;
    Ok(branches)
}

fn expand_slice(
    list: &[RawToken],
    mut idx: usize,
    acc: &mut Vec<FlatToken>,
    branches: &mut Vec<Vec<FlatToken>>,
    original_pattern: &str,
) -> Result<(), ServerError> {
    let entry_len = acc.len();
    let entry_last_text = match acc.last() {
        Some(FlatToken::Text { lower }) => Some(lower.clone()),
        _ => None,
    };

    while idx < list.len() {
        match &list[idx] {
            RawToken::Group(group_tokens) => {
                let next_idx = idx + 1;
                let saved_len = acc.len();
                let saved_text = match acc.last() {
                    Some(FlatToken::Text { lower }) => Some(lower.clone()),
                    _ => None,
                };

                // Branch 1: include optional group (greedy priority, matching path-to-regexp).
                let mut combined = Vec::with_capacity(group_tokens.len() + list.len() - next_idx);
                combined.extend_from_slice(group_tokens);
                combined.extend_from_slice(&list[next_idx..]);
                expand_slice(&combined, 0, acc, branches, original_pattern)?;

                // Restore accumulator and take Branch 2: omit optional group.
                acc.truncate(saved_len);
                if let Some(prev) = saved_text {
                    acc[saved_len - 1] = FlatToken::Text { lower: prev };
                }
                idx = next_idx;
            }
            RawToken::Text(text) => {
                let lower = text.to_ascii_lowercase();
                if let Some(FlatToken::Text { lower: existing }) = acc.last_mut() {
                    existing.push_str(&lower);
                } else {
                    acc.push(FlatToken::Text { lower });
                }
                idx += 1;
            }
            RawToken::Param(name) => {
                if matches!(
                    acc.last(),
                    Some(FlatToken::Param(_) | FlatToken::Wildcard(_))
                ) {
                    return Err(ServerError::internal(format!(
                        "missing separator text before parameter `{name}` in route pattern `{original_pattern}`"
                    )));
                }
                acc.push(FlatToken::Param(name.clone()));
                idx += 1;
            }
            RawToken::Wildcard(name) => {
                if matches!(
                    acc.last(),
                    Some(FlatToken::Param(_) | FlatToken::Wildcard(_))
                ) {
                    return Err(ServerError::internal(format!(
                        "missing separator text before wildcard `{name}` in route pattern `{original_pattern}`"
                    )));
                }
                acc.push(FlatToken::Wildcard(name.clone()));
                idx += 1;
            }
        }
    }

    if branches.len() >= MAX_COMBINATIONS {
        return Err(ServerError::internal(format!(
            "too many optional group combinations (exceeds {MAX_COMBINATIONS}) in route pattern `{original_pattern}`"
        )));
    }
    branches.push(acc.clone());

    acc.truncate(entry_len);
    if let Some(prev) = entry_last_text {
        acc[entry_len - 1] = FlatToken::Text { lower: prev };
    }
    Ok(())
}

fn classify_branch(prefix: &str, tokens: Vec<FlatToken>) -> CompiledBranch {
    let prefix_opt = (!prefix.is_empty()).then(|| prefix.to_owned());
    let prefix_lower = prefix.to_ascii_lowercase();

    // Purely static branch.
    if tokens.is_empty() {
        return CompiledBranch::Static {
            lower_path: prefix_lower,
            prefix: prefix_opt,
        };
    }
    if tokens.len() == 1
        && let FlatToken::Text { lower } = &tokens[0]
    {
        return CompiledBranch::Static {
            lower_path: format!("{prefix_lower}{lower}"),
            prefix: prefix_opt,
        };
    }

    // Build full token list with prefix prepended for radix classification.
    let full: Vec<FlatToken> = if prefix.is_empty() {
        tokens.clone()
    } else if let Some(FlatToken::Text { lower }) = tokens.first() {
        let mut v = Vec::with_capacity(tokens.len());
        v.push(FlatToken::Text {
            lower: format!("{prefix_lower}{lower}"),
        });
        v.extend_from_slice(&tokens[1..]);
        v
    } else {
        let mut v = Vec::with_capacity(tokens.len() + 1);
        v.push(FlatToken::Text {
            lower: prefix_lower,
        });
        v.extend_from_slice(&tokens);
        v
    };

    // Check if the branch fits cleanly into the segment radix trie:
    // - Must start with '/'
    // - Every param must occupy an entire segment (preceded by '/' and followed by '/' or end)
    // - Any wildcard must be the final token and immediately preceded by '/'
    if let Some(FlatToken::Text { lower: first_text }) = full.first()
        && first_text.starts_with('/')
    {
        let mut segments = Vec::new();
        let mut valid = true;

        for (i, tok) in full.iter().enumerate() {
            match tok {
                FlatToken::Text { lower: text } => {
                    let is_first = i == 0;
                    let is_last = i + 1 == full.len();
                    if !is_first && !text.starts_with('/') {
                        valid = false;
                        break;
                    }
                    if !is_last && !text.ends_with('/') {
                        valid = false;
                        break;
                    }
                    let start = 1;
                    let end = if is_last { text.len() } else { text.len() - 1 };
                    if start <= end {
                        if is_last && !is_first && start == end {
                            // Pattern ended with '/' right after a capture (e.g. `/users/:id/`).
                            segments.push(RadixSegment::Static(String::new()));
                        } else if start < end || (is_last && start == end) {
                            for part in text[start..end].split('/') {
                                segments.push(RadixSegment::Static(part.to_owned()));
                            }
                        }
                    }
                }
                FlatToken::Param(name) => {
                    segments.push(RadixSegment::Param(name.clone()));
                }
                FlatToken::Wildcard(name) => {
                    if i + 1 != full.len() {
                        valid = false;
                        break;
                    }
                    segments.push(RadixSegment::Wildcard(name.clone()));
                }
            }
        }

        if valid {
            return CompiledBranch::Radix {
                segments,
                prefix: prefix_opt,
            };
        }
    }

    CompiledBranch::Complex {
        tokens,
        prefix: prefix.to_owned(),
    }
}
