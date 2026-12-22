//! Zero-dependency, zero-regex route pattern compilation and O(1)+radix indexing.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, btree_map};
use std::fmt;
use std::str::FromStr;

use serde::de::{
    self, DeserializeOwned, DeserializeSeed, Deserializer, EnumAccess, MapAccess, VariantAccess,
    Visitor,
};

use crate::error::{HttpError, ServerError};
use crate::protocol::RoutePatternDescriptor;

#[doc(hidden)]
pub const MAX_GROUP_DEPTH: usize = 32;
pub const MAX_COMBINATIONS: usize = 256;
const MAX_MATCH_STEPS: usize = 16_384;

pub use crate::http_util::decode_percent_strict as decode_uri_component;

pub fn is_encoded(path: &str) -> bool {
    decode_uri_component(path).is_some()
}

// --- RouteParams & Serde Deserializer ---

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteParams {
    pub named: BTreeMap<String, String>,
}

impl RouteParams {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.named.get(name).map(String::as_str)
    }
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
    pub fn deserialize<T: DeserializeOwned>(&self) -> Result<T, ServerError> {
        T::deserialize(ParamsDe(&self.named)).map_err(|e| {
            ServerError::Http(HttpError::invalid_params_with_details(
                "data",
                &e.0,
                e.1.as_deref(),
            ))
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParamsDeError(String, Option<String>);
impl ParamsDeError {
    fn new(msg: impl Into<String>) -> Self {
        Self(msg.into(), None)
    }
    fn with_param(mut self, p: Option<&str>) -> Self {
        if self.1.is_none()
            && let Some(n) = p
        {
            self.1 = Some(n.to_owned());
        }
        self
    }
}
impl fmt::Display for ParamsDeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for ParamsDeError {}
impl de::Error for ParamsDeError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self::new(msg.to_string())
    }
}

struct ParamsDe<'de>(&'de BTreeMap<String, String>);
macro_rules! err_params_top {
    ($($m:ident),* $(,)?) => {
        $(fn $m<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
            Err(ParamsDeError::new("top-level route params value must be a struct or map"))
        })*
    };
}
impl<'de> Deserializer<'de> for ParamsDe<'de> {
    type Error = ParamsDeError;
    fn deserialize_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
        self.deserialize_map(v)
    }
    fn deserialize_map<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
        v.visit_map(ParamsMapAcc {
            iter: self.0.iter(),
            next: None,
        })
    }
    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        v: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_map(v)
    }
    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        v: V,
    ) -> Result<V::Value, Self::Error> {
        v.visit_newtype_struct(self)
    }
    fn deserialize_option<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
        if self.0.is_empty() {
            v.visit_none()
        } else {
            v.visit_some(self)
        }
    }
    fn deserialize_unit<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
        if self.0.is_empty() {
            v.visit_unit()
        } else {
            Err(ParamsDeError::new(
                "expected empty route params for unit type",
            ))
        }
    }
    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        v: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_unit(v)
    }
    fn deserialize_ignored_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
        v.visit_unit()
    }
    fn deserialize_tuple<V: Visitor<'de>>(self, _: usize, _: V) -> Result<V::Value, Self::Error> {
        Err(ParamsDeError::new(
            "top-level route params value must be a struct or map",
        ))
    }
    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: usize,
        _: V,
    ) -> Result<V::Value, Self::Error> {
        Err(ParamsDeError::new(
            "top-level route params value must be a struct or map",
        ))
    }
    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        _: V,
    ) -> Result<V::Value, Self::Error> {
        Err(ParamsDeError::new(
            "top-level route params value must be a struct or map",
        ))
    }
    err_params_top!(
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

struct ParamsMapAcc<'de> {
    iter: btree_map::Iter<'de, String, String>,
    next: Option<(&'de str, &'de str)>,
}
impl<'de> MapAccess<'de> for ParamsMapAcc<'de> {
    type Error = ParamsDeError;
    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        let Some((k, v)) = self.iter.next() else {
            return Ok(None);
        };
        self.next = Some((k.as_str(), v.as_str()));
        seed.deserialize(ParamValDe(k.as_str())).map(Some)
    }
    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, Self::Error> {
        let (k, v) = self
            .next
            .take()
            .ok_or_else(|| ParamsDeError::new("missing route parameter value for key"))?;
        seed.deserialize(ParamValDe(v))
            .map_err(|e| e.with_param(Some(k)))
    }
    fn size_hint(&self) -> Option<usize> {
        Some(self.iter.len())
    }
}

struct ParamValDe<'de>(&'de str);
macro_rules! parse_param_prim {
    ($($m:ident => $t:ty, $v:ident);* $(;)?) => {
        $(fn $m<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
            v.$v(self.0.parse::<$t>().map_err(de::Error::custom)?)
        })*
    };
}
impl<'de> Deserializer<'de> for ParamValDe<'de> {
    type Error = ParamsDeError;
    fn deserialize_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
        v.visit_borrowed_str(self.0)
    }
    fn deserialize_str<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
        v.visit_borrowed_str(self.0)
    }
    fn deserialize_string<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
        v.visit_borrowed_str(self.0)
    }
    fn deserialize_identifier<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
        v.visit_borrowed_str(self.0)
    }
    parse_param_prim!(
        deserialize_bool => bool, visit_bool; deserialize_i8 => i8, visit_i8;
        deserialize_i16 => i16, visit_i16; deserialize_i32 => i32, visit_i32;
        deserialize_i64 => i64, visit_i64; deserialize_i128 => i128, visit_i128;
        deserialize_u8 => u8, visit_u8; deserialize_u16 => u16, visit_u16;
        deserialize_u32 => u32, visit_u32; deserialize_u64 => u64, visit_u64;
        deserialize_u128 => u128, visit_u128; deserialize_f32 => f32, visit_f32;
        deserialize_f64 => f64, visit_f64;
    );
    fn deserialize_char<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
        let mut cs = self.0.chars();
        match (cs.next(), cs.next()) {
            (Some(c), None) => v.visit_char(c),
            _ => Err(ParamsDeError::new(format!(
                "expected a single character, got {:?}",
                self.0
            ))),
        }
    }
    fn deserialize_bytes<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
        v.visit_borrowed_bytes(self.0.as_bytes())
    }
    fn deserialize_byte_buf<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
        v.visit_borrowed_bytes(self.0.as_bytes())
    }
    fn deserialize_option<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
        v.visit_some(self)
    }
    fn deserialize_unit<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
        if self.0.is_empty() {
            v.visit_unit()
        } else {
            Err(ParamsDeError::new("expected empty value for unit type"))
        }
    }
    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        v: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_unit(v)
    }
    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        v: V,
    ) -> Result<V::Value, Self::Error> {
        v.visit_newtype_struct(self)
    }
    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        v: V,
    ) -> Result<V::Value, Self::Error> {
        v.visit_enum(self)
    }
    fn deserialize_ignored_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
        v.visit_unit()
    }
    fn deserialize_seq<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        Err(ParamsDeError::new(
            "nested sequences are not supported in route parameter values",
        ))
    }
    fn deserialize_tuple<V: Visitor<'de>>(self, _: usize, _: V) -> Result<V::Value, Self::Error> {
        Err(ParamsDeError::new(
            "nested tuples are not supported in route parameter values",
        ))
    }
    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: usize,
        _: V,
    ) -> Result<V::Value, Self::Error> {
        Err(ParamsDeError::new(
            "nested tuple structs are not supported in route parameter values",
        ))
    }
    fn deserialize_map<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        Err(ParamsDeError::new(
            "nested maps are not supported in route parameter values",
        ))
    }
    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        _: V,
    ) -> Result<V::Value, Self::Error> {
        Err(ParamsDeError::new(
            "nested structs are not supported in route parameter values",
        ))
    }
}
impl<'de> EnumAccess<'de> for ParamValDe<'de> {
    type Error = ParamsDeError;
    type Variant = ParamUnitVariant;
    fn variant_seed<V: DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, Self::Variant), Self::Error> {
        Ok((seed.deserialize(self)?, ParamUnitVariant))
    }
}
struct ParamUnitVariant;
impl<'de> VariantAccess<'de> for ParamUnitVariant {
    type Error = ParamsDeError;
    fn unit_variant(self) -> Result<(), Self::Error> {
        Ok(())
    }
    fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, _: T) -> Result<T::Value, Self::Error> {
        Err(ParamsDeError::new(
            "only unit enum variants are supported in route parameter values",
        ))
    }
    fn tuple_variant<V: Visitor<'de>>(self, _: usize, _: V) -> Result<V::Value, Self::Error> {
        Err(ParamsDeError::new(
            "only unit enum variants are supported in route parameter values",
        ))
    }
    fn struct_variant<V: Visitor<'de>>(
        self,
        _: &'static [&'static str],
        _: V,
    ) -> Result<V::Value, Self::Error> {
        Err(ParamsDeError::new(
            "only unit enum variants are supported in route parameter values",
        ))
    }
}

// --- Pattern Compilation ---

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoutePath {
    String(String),
}
impl RoutePath {
    pub fn as_str(&self) -> &str {
        match self {
            Self::String(s) => s,
        }
    }
}
impl From<&str> for RoutePath {
    fn from(v: &str) -> Self {
        Self::String(v.to_owned())
    }
}
impl From<String> for RoutePath {
    fn from(v: String) -> Self {
        Self::String(v)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RawToken {
    Text(String),
    Param(String),
    Wildcard(String),
    Group(Vec<RawToken>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FlatToken {
    Text { lower: String },
    Param(String),
    Wildcard(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RadixSegment {
    Static(String),
    Param(String),
    Wildcard(String),
}

#[derive(Debug, Clone)]
enum CompiledBranch {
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
fn ascii_lowercase_cow(s: &str) -> Cow<'_, str> {
    if s.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(s.to_ascii_lowercase())
    } else {
        Cow::Borrowed(s)
    }
}

#[derive(Debug, Clone)]
pub struct CompiledRoute {
    pattern: RoutePatternDescriptor,
    branches: Vec<CompiledBranch>,
}

impl CompiledRoute {
    pub fn compile(path: &RoutePath, prefix: &str) -> Result<Self, ServerError> {
        let RoutePath::String(pattern) = path;
        let chars: Vec<char> = pattern.chars().collect();
        let mut idx = 0;
        let raw = parse_tokens(&chars, &mut idx, 0)?;
        let mut flat = Vec::new();
        expand_slice(&raw, 0, &mut Vec::new(), &mut flat, pattern)?;
        let branches = flat
            .into_iter()
            .map(|toks| classify_branch(prefix, toks))
            .collect();
        Ok(Self {
            pattern: RoutePatternDescriptor::Pattern {
                prefix: prefix.to_owned(),
                pattern: pattern.to_owned(),
                full_pattern: format!("{prefix}{pattern}"),
            },
            branches,
        })
    }

    pub fn pattern(&self) -> &RoutePatternDescriptor {
        &self.pattern
    }

    pub fn match_path(&self, pathname: &str) -> Option<RouteParams> {
        let lower = ascii_lowercase_cow(pathname);
        let trimmed = strip_optional_trailing_slash(&lower);
        for branch in &self.branches {
            match branch {
                CompiledBranch::Static { lower_path, prefix } => {
                    if (lower_path == lower.as_ref() || trimmed.is_some_and(|t| t == lower_path))
                        && prefix.as_deref().is_none_or(|p| pathname.starts_with(p))
                    {
                        return Some(RouteParams::default());
                    }
                }
                CompiledBranch::Radix { segments, prefix } => {
                    if let Some(p) =
                        match_radix_branch(pathname, &lower, segments, prefix.as_deref())
                    {
                        return Some(p);
                    }
                }
                CompiledBranch::Complex { tokens, prefix } => {
                    if let Some(p) = match_complex_tokens(pathname, prefix, tokens) {
                        return Some(p);
                    }
                }
            }
        }
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteMatch<T> {
    pub route: T,
    pub params: RouteParams,
}

fn parse_tokens(
    chars: &[char],
    idx: &mut usize,
    depth: usize,
) -> Result<Vec<RawToken>, ServerError> {
    let (mut out, mut lit) = (Vec::new(), String::new());
    let flush = |l: &mut String, o: &mut Vec<RawToken>| {
        if !l.is_empty() {
            o.push(RawToken::Text(std::mem::take(l)));
        }
    };
    while *idx < chars.len() {
        match chars[*idx] {
            '}' => {
                if depth == 0 {
                    return Err(ServerError::internal("unexpected `}` in route pattern"));
                }
                flush(&mut lit, &mut out);
                *idx += 1;
                return Ok(out);
            }
            '{' => {
                if depth >= MAX_GROUP_DEPTH {
                    return Err(ServerError::internal(
                        "optional group nesting too deep in route pattern",
                    ));
                }
                flush(&mut lit, &mut out);
                *idx += 1;
                let inner = parse_tokens(chars, idx, depth + 1)?;
                if !inner.is_empty() {
                    out.push(RawToken::Group(inner));
                }
            }
            ':' | '*' => {
                let is_wc = chars[*idx] == '*';
                flush(&mut lit, &mut out);
                *idx += 1;
                let name = parse_param_name(chars, idx)?;
                out.push(if is_wc {
                    RawToken::Wildcard(name)
                } else {
                    RawToken::Param(name)
                });
            }
            '\\' => {
                *idx += 1;
                if *idx >= chars.len() {
                    return Err(ServerError::internal(
                        "unexpected trailing backslash in route pattern",
                    ));
                }
                lit.push(chars[*idx]);
                *idx += 1;
            }
            ch => {
                lit.push(ch);
                *idx += 1;
            }
        }
    }
    if depth > 0 {
        return Err(ServerError::internal("unclosed `{` in route pattern"));
    }
    flush(&mut lit, &mut out);
    Ok(out)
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
                return if name.is_empty() {
                    Err(ServerError::internal(
                        "missing parameter name in route pattern",
                    ))
                } else {
                    Ok(name)
                };
            } else {
                name.push(ch);
            }
        }
        return Err(ServerError::internal("unterminated quoted parameter name"));
    }
    let mut name = String::new();
    while *idx < chars.len()
        && (chars[*idx].is_ascii_alphanumeric() || matches!(chars[*idx], '_' | '$'))
    {
        name.push(chars[*idx]);
        *idx += 1;
    }
    if name.is_empty() {
        Err(ServerError::internal(
            "missing parameter name in route pattern",
        ))
    } else {
        Ok(name)
    }
}

fn expand_slice(
    list: &[RawToken],
    mut idx: usize,
    acc: &mut Vec<FlatToken>,
    branches: &mut Vec<Vec<FlatToken>>,
    orig: &str,
) -> Result<(), ServerError> {
    let entry_len = acc.len();
    let entry_last = match acc.last() {
        Some(FlatToken::Text { lower }) => Some(lower.clone()),
        _ => None,
    };
    while idx < list.len() {
        match &list[idx] {
            RawToken::Group(group) => {
                let next = idx + 1;
                let slen = acc.len();
                let stext = match acc.last() {
                    Some(FlatToken::Text { lower }) => Some(lower.clone()),
                    _ => None,
                };
                let mut combined = Vec::with_capacity(group.len() + list.len() - next);
                combined.extend_from_slice(group);
                combined.extend_from_slice(&list[next..]);
                expand_slice(&combined, 0, acc, branches, orig)?;
                acc.truncate(slen);
                if let Some(p) = stext {
                    acc[slen - 1] = FlatToken::Text { lower: p };
                }
                idx = next;
            }
            RawToken::Text(t) => {
                let l = t.to_ascii_lowercase();
                if let Some(FlatToken::Text { lower }) = acc.last_mut() {
                    lower.push_str(&l);
                } else {
                    acc.push(FlatToken::Text { lower: l });
                }
                idx += 1;
            }
            RawToken::Param(n) | RawToken::Wildcard(n) => {
                let is_wc = matches!(&list[idx], RawToken::Wildcard(_));
                if matches!(
                    acc.last(),
                    Some(FlatToken::Param(_) | FlatToken::Wildcard(_))
                ) {
                    let kind = if is_wc { "wildcard" } else { "parameter" };
                    return Err(ServerError::internal(format!(
                        "missing separator text before {kind} `{n}` in route pattern `{orig}`"
                    )));
                }
                acc.push(if is_wc {
                    FlatToken::Wildcard(n.clone())
                } else {
                    FlatToken::Param(n.clone())
                });
                idx += 1;
            }
        }
    }
    if branches.len() >= MAX_COMBINATIONS {
        return Err(ServerError::internal(format!(
            "too many optional group combinations (exceeds {MAX_COMBINATIONS}) in route pattern `{orig}`"
        )));
    }
    branches.push(acc.clone());
    acc.truncate(entry_len);
    if let Some(p) = entry_last {
        acc[entry_len - 1] = FlatToken::Text { lower: p };
    }
    Ok(())
}

fn classify_branch(prefix: &str, tokens: Vec<FlatToken>) -> CompiledBranch {
    let prefix_opt = (!prefix.is_empty()).then(|| prefix.to_owned());
    let pl = prefix.to_ascii_lowercase();
    if tokens.is_empty() {
        return CompiledBranch::Static {
            lower_path: pl,
            prefix: prefix_opt,
        };
    }
    if let [FlatToken::Text { lower }] = tokens.as_slice() {
        return CompiledBranch::Static {
            lower_path: format!("{pl}{lower}"),
            prefix: prefix_opt,
        };
    }
    let full: Vec<FlatToken> = if prefix.is_empty() {
        tokens.clone()
    } else if let Some(FlatToken::Text { lower }) = tokens.first() {
        let mut v = Vec::with_capacity(tokens.len());
        v.push(FlatToken::Text {
            lower: format!("{pl}{lower}"),
        });
        v.extend_from_slice(&tokens[1..]);
        v
    } else {
        let mut v = Vec::with_capacity(tokens.len() + 1);
        v.push(FlatToken::Text { lower: pl });
        v.extend_from_slice(&tokens);
        v
    };
    if let Some(FlatToken::Text { lower: first }) = full.first()
        && first.starts_with('/')
    {
        let (mut segments, mut valid) = (Vec::new(), true);
        for (i, tok) in full.iter().enumerate() {
            match tok {
                FlatToken::Text { lower: text } => {
                    let (is_first, is_last) = (i == 0, i + 1 == full.len());
                    if (!is_first && !text.starts_with('/')) || (!is_last && !text.ends_with('/')) {
                        valid = false;
                        break;
                    }
                    let (start, end) = (1, if is_last { text.len() } else { text.len() - 1 });
                    if is_last && !is_first && start == end {
                        segments.push(RadixSegment::Static(String::new()));
                    } else if start < end || (is_last && start == end) {
                        segments.extend(
                            text[start..end]
                                .split('/')
                                .map(|p| RadixSegment::Static(p.to_owned())),
                        );
                    }
                }
                FlatToken::Param(n) => segments.push(RadixSegment::Param(n.clone())),
                FlatToken::Wildcard(n) if i + 1 == full.len() => {
                    segments.push(RadixSegment::Wildcard(n.clone()));
                }
                FlatToken::Wildcard(_) => {
                    valid = false;
                    break;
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

// --- Complex Token Matcher ---

struct ComplexMatcher<'a> {
    tokens: &'a [FlatToken],
    rest: &'a str,
    lower: String,
    captures: Vec<Option<String>>,
    failed: BTreeSet<(usize, usize)>,
    steps: usize,
}

impl<'a> ComplexMatcher<'a> {
    fn step(&mut self, ti: usize, pos: usize) -> bool {
        if self.steps >= MAX_MATCH_STEPS {
            return false;
        }
        self.steps += 1;
        if !self.failed.is_empty() && self.failed.contains(&(ti, pos)) {
            return false;
        }
        let len = self.rest.len();
        if ti == self.tokens.len() {
            return pos == len
                || (pos + 1 == len
                    && self.rest.as_bytes()[pos] == b'/'
                    && (pos == 0 || self.rest.as_bytes()[pos - 1] != b'/'));
        }
        match &self.tokens[ti] {
            FlatToken::Text { lower } => {
                if self.lower[pos..].starts_with(lower.as_str())
                    && self.step(ti + 1, pos + lower.len())
                {
                    return true;
                }
            }
            FlatToken::Param(_) => {
                let seg_end = pos + self.rest[pos..].find('/').unwrap_or(len - pos);
                if seg_end > pos {
                    match self.tokens.get(ti + 1) {
                        None => {
                            if (seg_end == len
                                || (seg_end + 1 == len
                                    && self.rest.as_bytes()[seg_end] == b'/'
                                    && self.rest.as_bytes()[seg_end - 1] != b'/'))
                                && let Some(d) = decode_uri_component(&self.rest[pos..seg_end])
                            {
                                self.captures[ti] = Some(d);
                                return true;
                            }
                        }
                        Some(FlatToken::Text { lower: needle }) if needle.contains('/') => {
                            if seg_end < len
                                && let Some(d) = decode_uri_component(&self.rest[pos..seg_end])
                            {
                                self.captures[ti] = Some(d);
                                if self.step(ti + 1, seg_end) {
                                    return true;
                                }
                                self.captures[ti] = None;
                            }
                        }
                        Some(FlatToken::Text { lower: needle }) => {
                            if self.search_rtl(ti, pos, seg_end, needle) {
                                return true;
                            }
                        }
                        Some(_) => {}
                    }
                }
            }
            FlatToken::Wildcard(_) if pos < len => match self.tokens.get(ti + 1) {
                None => {
                    if let Some(d) = decode_uri_component(&self.rest[pos..]) {
                        self.captures[ti] = Some(d);
                        return true;
                    }
                }
                Some(FlatToken::Text { lower: needle }) => {
                    if self.search_rtl(ti, pos, len, needle) {
                        return true;
                    }
                }
                Some(_) => {}
            },
            FlatToken::Wildcard(_) => {}
        }
        self.failed.insert((ti, pos));
        false
    }

    fn search_rtl(&mut self, ti: usize, pos: usize, max_end: usize, needle: &str) -> bool {
        let nlen = needle.len();
        if max_end < pos + nlen {
            return false;
        }
        let mut end = max_end;
        while end > pos {
            let Some(rel) = self.lower[pos..end].rfind(needle) else {
                break;
            };
            let hit = pos + rel;
            if hit <= pos {
                break;
            }
            if (self.failed.is_empty() || !self.failed.contains(&(ti + 1, hit)))
                && let Some(d) = decode_uri_component(&self.rest[pos..hit])
            {
                self.captures[ti] = Some(d);
                if self.step(ti + 1, hit) {
                    return true;
                }
                self.captures[ti] = None;
            }
            let next_limit = hit + nlen;
            if next_limit <= pos + 1 {
                break;
            }
            end = next_limit - 1;
            while end > 0 && !self.lower.is_char_boundary(end) {
                end -= 1;
            }
        }
        false
    }
}

fn match_complex_tokens(pathname: &str, prefix: &str, tokens: &[FlatToken]) -> Option<RouteParams> {
    let rest = if prefix.is_empty() {
        pathname
    } else {
        pathname.strip_prefix(prefix)?
    };
    let mut m = ComplexMatcher {
        tokens,
        rest,
        lower: rest.to_ascii_lowercase(),
        captures: vec![None; tokens.len()],
        failed: BTreeSet::new(),
        steps: 0,
    };
    if !m.step(0, 0) {
        return None;
    }
    let mut named = BTreeMap::new();
    for (i, tok) in tokens.iter().enumerate() {
        if let FlatToken::Param(n) | FlatToken::Wildcard(n) = tok
            && let Some(v) = m.captures[i].take()
        {
            named.insert(n.clone(), v);
        }
    }
    Some(RouteParams { named })
}

// --- RouteIndex (O(1) Static + Segment Radix Trie + Fallback) ---

#[derive(Debug, Clone)]
struct StaticEntry<T> {
    route: T,
    seq: usize,
    branch: usize,
    prefix: Option<String>,
}

#[derive(Debug, Clone)]
struct RadixLeaf<T> {
    route: T,
    seq: usize,
    branch: usize,
    param_names: Vec<String>,
    prefix: Option<String>,
}

#[derive(Debug, Clone)]
struct RadixNode<T> {
    statics: Option<HashMap<String, RadixNode<T>>>,
    param: Option<Box<RadixNode<T>>>,
    wildcards: Vec<RadixLeaf<T>>,
    leaves: Vec<RadixLeaf<T>>,
}
impl<T> Default for RadixNode<T> {
    fn default() -> Self {
        Self {
            statics: None,
            param: None,
            wildcards: Vec::new(),
            leaves: Vec::new(),
        }
    }
}
impl<T> RadixNode<T> {
    fn is_empty(&self) -> bool {
        self.leaves.is_empty()
            && self.wildcards.is_empty()
            && self.param.is_none()
            && self.statics.as_ref().is_none_or(HashMap::is_empty)
    }
}

#[derive(Debug, Clone)]
struct ComplexEntry<T> {
    route: T,
    seq: usize,
    branch: usize,
    prefix: String,
    tokens: Vec<FlatToken>,
}

struct InternalMatch<T> {
    route: T,
    params: RouteParams,
    seq: usize,
    branch: usize,
}

#[derive(Debug, Clone)]
enum RadixStep {
    Static(String),
    Param,
}

#[derive(Debug, Clone)]
enum RouteLocation {
    Static(String),
    Radix(Vec<RadixStep>, bool),
    Fallback(usize),
}

#[derive(Debug, Clone)]
pub struct RouteIndex<T> {
    static_map: HashMap<String, Vec<StaticEntry<T>>>,
    radix_root: Option<RadixNode<T>>,
    fallbacks: Vec<ComplexEntry<T>>,
    locations: HashMap<usize, Vec<RouteLocation>>,
}

impl<T> Default for RouteIndex<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> RouteIndex<T> {
    pub fn new() -> Self {
        Self {
            static_map: HashMap::new(),
            radix_root: None,
            fallbacks: Vec::new(),
            locations: HashMap::new(),
        }
    }

    pub fn add(&mut self, route: T, compiled: &CompiledRoute, seq: usize)
    where
        T: Clone,
    {
        let mut locs = Vec::with_capacity(compiled.branches.len());
        for (bi, branch) in compiled.branches.iter().enumerate() {
            match branch {
                CompiledBranch::Static { lower_path, prefix } => {
                    self.static_map
                        .entry(lower_path.clone())
                        .or_default()
                        .push(StaticEntry {
                            route: route.clone(),
                            seq,
                            branch: bi,
                            prefix: prefix.clone(),
                        });
                    locs.push(RouteLocation::Static(lower_path.clone()));
                }
                CompiledBranch::Radix { segments, prefix } => {
                    locs.push(self.insert_radix(route.clone(), seq, bi, segments, prefix.clone()));
                }
                CompiledBranch::Complex { tokens, prefix } => {
                    let idx = self.fallbacks.len();
                    self.fallbacks.push(ComplexEntry {
                        route: route.clone(),
                        seq,
                        branch: bi,
                        prefix: prefix.clone(),
                        tokens: tokens.clone(),
                    });
                    locs.push(RouteLocation::Fallback(idx));
                }
            }
        }
        self.locations.entry(seq).or_default().extend(locs);
    }

    pub fn remove(&mut self, seq: usize) -> bool {
        let Some(locs) = self.locations.remove(&seq) else {
            return false;
        };
        let mut fbs = Vec::new();
        for loc in locs {
            match loc {
                RouteLocation::Static(key) => {
                    if let Some(entries) = self.static_map.get_mut(&key) {
                        entries.retain(|e| e.seq != seq);
                        if entries.is_empty() {
                            self.static_map.remove(&key);
                        }
                    }
                }
                RouteLocation::Radix(steps, is_wc) => {
                    if let Some(ref mut root) = self.radix_root {
                        remove_radix_entry(root, &steps, seq, is_wc);
                        if root.is_empty() {
                            self.radix_root = None;
                        }
                    }
                }
                RouteLocation::Fallback(idx) => fbs.push(idx),
            }
        }
        fbs.sort_unstable_by(|a, b| b.cmp(a));
        fbs.dedup();
        for idx in fbs {
            if idx >= self.fallbacks.len() {
                continue;
            }
            let last = self.fallbacks.len() - 1;
            self.fallbacks.swap_remove(idx);
            if idx < self.fallbacks.len()
                && let Some(ml) = self.locations.get_mut(&self.fallbacks[idx].seq)
            {
                for l in ml.iter_mut() {
                    if let RouteLocation::Fallback(slot) = l
                        && *slot == last
                    {
                        *slot = idx;
                        break;
                    }
                }
            }
        }
        true
    }

    fn insert_radix(
        &mut self,
        route: T,
        seq: usize,
        branch: usize,
        segments: &[RadixSegment],
        prefix: Option<String>,
    ) -> RouteLocation {
        let mut node = self.radix_root.get_or_insert_with(RadixNode::default);
        let (mut param_names, mut steps) = (Vec::new(), Vec::with_capacity(segments.len()));
        for seg in segments {
            match seg {
                RadixSegment::Static(val) => {
                    steps.push(RadixStep::Static(val.clone()));
                    node = node
                        .statics
                        .get_or_insert_with(HashMap::new)
                        .entry(val.clone())
                        .or_default();
                }
                RadixSegment::Param(name) => {
                    steps.push(RadixStep::Param);
                    param_names.push(name.clone());
                    node = node
                        .param
                        .get_or_insert_with(|| Box::new(RadixNode::default()));
                }
                RadixSegment::Wildcard(name) => {
                    param_names.push(name.clone());
                    node.wildcards.push(RadixLeaf {
                        route,
                        seq,
                        branch,
                        param_names,
                        prefix,
                    });
                    return RouteLocation::Radix(steps, true);
                }
            }
        }
        node.leaves.push(RadixLeaf {
            route,
            seq,
            branch,
            param_names,
            prefix,
        });
        RouteLocation::Radix(steps, false)
    }

    pub fn match_path(&self, pathname: &str) -> Vec<RouteMatch<T>>
    where
        T: Clone,
    {
        let lower = ascii_lowercase_cow(pathname);
        let lref = lower.as_ref();
        let mut matches = Vec::new();
        for key in [Some(lref), strip_optional_trailing_slash(lref)]
            .into_iter()
            .flatten()
        {
            if let Some(entries) = self.static_map.get(key) {
                for e in entries {
                    if e.prefix.as_deref().is_none_or(|p| pathname.starts_with(p)) {
                        matches.push(InternalMatch {
                            route: e.route.clone(),
                            params: RouteParams::default(),
                            seq: e.seq,
                            branch: e.branch,
                        });
                    }
                }
            }
        }
        if let Some(root) = &self.radix_root
            && pathname.starts_with('/')
        {
            walk_radix(
                root,
                pathname,
                lref,
                1,
                false,
                false,
                &mut Vec::new(),
                &mut matches,
            );
        }
        for fb in &self.fallbacks {
            if let Some(params) = match_complex_tokens(pathname, &fb.prefix, &fb.tokens) {
                matches.push(InternalMatch {
                    route: fb.route.clone(),
                    params,
                    seq: fb.seq,
                    branch: fb.branch,
                });
            }
        }
        if matches.len() > 1 {
            matches
                .sort_unstable_by(|a, b| a.seq.cmp(&b.seq).then_with(|| a.branch.cmp(&b.branch)));
        }
        let mut out = Vec::with_capacity(matches.len());
        let mut last_seq = None;
        for m in matches {
            if last_seq != Some(m.seq) {
                last_seq = Some(m.seq);
                out.push(RouteMatch {
                    route: m.route,
                    params: m.params,
                });
            }
        }
        out
    }
}

fn remove_radix_entry<T>(node: &mut RadixNode<T>, steps: &[RadixStep], seq: usize, is_wc: bool) {
    let Some((first, rest)) = steps.split_first() else {
        if is_wc {
            node.wildcards.retain(|w| w.seq != seq);
        } else {
            node.leaves.retain(|l| l.seq != seq);
        }
        return;
    };
    match first {
        RadixStep::Static(key) => {
            if let Some(statics) = &mut node.statics {
                if let Some(child) = statics.get_mut(key) {
                    remove_radix_entry(child, rest, seq, is_wc);
                    if child.is_empty() {
                        statics.remove(key);
                    }
                }
                if statics.is_empty() {
                    node.statics = None;
                }
            }
        }
        RadixStep::Param => {
            if let Some(child) = &mut node.param {
                remove_radix_entry(child, rest, seq, is_wc);
                if child.is_empty() {
                    node.param = None;
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_radix<'a, T: Clone>(
    node: &RadixNode<T>,
    pathname: &'a str,
    lower: &str,
    pos: usize,
    at_end: bool,
    last_empty: bool,
    cap: &mut Vec<&'a str>,
    matches: &mut Vec<InternalMatch<T>>,
) {
    if at_end {
        collect_radix_leaves(&node.leaves, pathname, cap, matches);
        return;
    }
    let len = pathname.len();
    if !node.wildcards.is_empty() && pos < len {
        cap.push(&pathname[pos..]);
        collect_radix_leaves(&node.wildcards, pathname, cap, matches);
        cap.pop();
    }
    if pos == len {
        if !last_empty {
            collect_radix_leaves(&node.leaves, pathname, cap, matches);
        }
        if let Some(ec) = node.statics.as_ref().and_then(|m| m.get("")) {
            collect_radix_leaves(&ec.leaves, pathname, cap, matches);
        }
        return;
    }
    let slash = pathname[pos..].find('/').map(|r| pos + r);
    let (end, next_at_end) = (slash.unwrap_or(len), slash.is_none());
    let next_pos = if next_at_end { len } else { end + 1 };
    if let Some(child) = node.statics.as_ref().and_then(|m| m.get(&lower[pos..end])) {
        walk_radix(
            child,
            pathname,
            lower,
            next_pos,
            next_at_end,
            end == pos,
            cap,
            matches,
        );
    }
    if let Some(pc) = &node.param
        && end > pos
    {
        cap.push(&pathname[pos..end]);
        walk_radix(
            pc,
            pathname,
            lower,
            next_pos,
            next_at_end,
            false,
            cap,
            matches,
        );
        cap.pop();
    }
}

fn collect_radix_leaves<T: Clone>(
    leaves: &[RadixLeaf<T>],
    pathname: &str,
    cap: &[&str],
    matches: &mut Vec<InternalMatch<T>>,
) {
    for leaf in leaves {
        if leaf
            .prefix
            .as_deref()
            .is_some_and(|p| !pathname.starts_with(p))
        {
            continue;
        }
        let mut named = BTreeMap::new();
        let ok = leaf.param_names.iter().enumerate().all(|(i, n)| {
            cap.get(i)
                .and_then(|raw| decode_uri_component(raw))
                .is_some_and(|d| {
                    named.insert(n.clone(), d);
                    true
                })
        });
        if ok {
            matches.push(InternalMatch {
                route: leaf.route.clone(),
                params: RouteParams { named },
                seq: leaf.seq,
                branch: leaf.branch,
            });
        }
    }
}

fn strip_optional_trailing_slash(path: &str) -> Option<&str> {
    path.strip_suffix('/').filter(|t| !t.ends_with('/'))
}

fn match_radix_branch(
    pathname: &str,
    lower: &str,
    segments: &[RadixSegment],
    prefix: Option<&str>,
) -> Option<RouteParams> {
    if prefix.is_some_and(|p| !pathname.starts_with(p)) || !pathname.starts_with('/') {
        return None;
    }
    let (len, mut pos, mut named) = (pathname.len(), 1, BTreeMap::new());
    for (i, seg) in segments.iter().enumerate() {
        match seg {
            RadixSegment::Wildcard(name) => {
                if pos >= len {
                    return None;
                }
                named.insert(name.clone(), decode_uri_component(&pathname[pos..])?);
                return Some(RouteParams { named });
            }
            RadixSegment::Static(exp) => {
                if pos > len {
                    return None;
                }
                let slash = pathname[pos..].find('/').map(|r| pos + r);
                let end = slash.unwrap_or(len);
                if end - pos != exp.len() || &lower[pos..end] != exp.as_str() {
                    return None;
                }
                if slash.is_none() {
                    return (i + 1 == segments.len()).then_some(RouteParams { named });
                }
                pos = end + 1;
            }
            RadixSegment::Param(name) => {
                if pos > len {
                    return None;
                }
                let slash = pathname[pos..].find('/').map(|r| pos + r);
                let end = slash.unwrap_or(len);
                if end == pos {
                    return None;
                }
                named.insert(name.clone(), decode_uri_component(&pathname[pos..end])?);
                if slash.is_none() {
                    return (i + 1 == segments.len()).then_some(RouteParams { named });
                }
                pos = end + 1;
            }
        }
    }
    let ended_empty = matches!(segments.last(), Some(RadixSegment::Static(s)) if s.is_empty());
    (pos == len && !ended_empty).then_some(RouteParams { named })
}
