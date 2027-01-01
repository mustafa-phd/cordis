use serde::de::{self, IntoDeserializer, Visitor};
use std::collections::BTreeMap;
use std::fmt::Display;

#[cfg(not(target_arch = "wasm32"))]
use std::borrow::Cow;
use std::sync::{Arc, OnceLock};
#[derive(Clone)]
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
enum ParamVal {
  Slice(u32, u32),
  Owned(String),
}
impl ParamVal {
  #[inline]
  fn as_str<'a>(&'a self, path: &'a str) -> &'a str {
    match self {
      Self::Slice(s, e) => &path[*s as usize..*e as usize],
      Self::Owned(s) => s.as_str(),
    }
  }
}
pub(in crate::runtime) struct ParamSchema {
  names: Box<[Box<str>]>,
  wildcard_name: Option<Box<str>>,
  has_dup_names: bool,
}
#[cfg(not(target_arch = "wasm32"))]
impl ParamSchema {
  pub(in crate::runtime) fn new(names: Box<[Box<str>]>, wildcard_name: Option<Box<str>>) -> Self {
    let has_dup_names = (0..names.len()).any(|i| names[i + 1..].iter().any(|p| p == &names[i]));
    Self { names, wildcard_name, has_dup_names }
  }
}
#[derive(Clone)]
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
enum ParamVals {
  Inline([ParamVal; 4], u8),
  Heap(Box<[ParamVal]>),
}
impl ParamVals {
  #[inline]
  fn len(&self) -> usize {
    match self {
      Self::Inline(_, n) => *n as usize,
      Self::Heap(v) => v.len(),
    }
  }
  #[inline]
  fn get(&self, idx: usize) -> Option<&ParamVal> {
    match self {
      Self::Inline(arr, n) => (idx < *n as usize).then(|| &arr[idx]),
      Self::Heap(v) => v.get(idx),
    }
  }
}
#[derive(Clone)]
struct MatchedVals {
  vals: ParamVals,
  wildcard: Option<ParamVal>,
}
impl MatchedVals {
  #[inline]
  fn len(&self) -> usize {
    self.vals.len()
  }
  #[inline]
  fn get_val<'a>(&'a self, idx: usize, path: &'a str) -> Option<&'a str> {
    self.vals.get(idx).map(|v| v.as_str(path))
  }
  #[inline]
  fn wildcard<'a>(&'a self, path: &'a str) -> Option<&'a str> {
    self.wildcard.as_ref().map(|w| w.as_str(path))
  }
}
pub(in crate::runtime) struct MatchedParams {
  schema: Arc<ParamSchema>,
  vals: MatchedVals,
  pub(super) materialized: OnceLock<Box<RouteParams>>,
}
impl Clone for MatchedParams {
  fn clone(&self) -> Self {
    Self { schema: Arc::clone(&self.schema), vals: self.vals.clone(), materialized: OnceLock::new() }
  }
}
#[cfg(not(target_arch = "wasm32"))]
impl MatchedParams {
  #[inline(always)]
  fn sub_range(full_path: &str, sub: &str) -> Option<(u32, u32)> {
    let (base, ptr) = (full_path.as_ptr() as usize, sub.as_ptr() as usize);
    let end = ptr.saturating_add(sub.len());
    (ptr >= base && end <= base.saturating_add(full_path.len())).then(|| Some((u32::try_from(ptr - base).ok()?, u32::try_from(end - base).ok()?))).flatten()
  }
  #[inline]
  pub(in crate::runtime) fn build<'a>(full_path: &'a str, schema: &Arc<ParamSchema>, vals: &[&'a str], wc: Option<Cow<'a, str>>) -> Self {
    let count = schema.names.len().min(vals.len());
    let to_val = |s: Cow<'_, str>| match s {
      Cow::Borrowed("") => ParamVal::Slice(0, 0),
      Cow::Borrowed(sub) => Self::sub_range(full_path, sub).map_or_else(|| ParamVal::Owned(sub.to_owned()), |(st, en)| ParamVal::Slice(st, en)),
      Cow::Owned(owned) => ParamVal::Owned(owned),
    };
    let map_val = |v: &'a str| to_val(if v.as_bytes().contains(&b'%') { crate::http::decode_percent_lenient(v) } else { Cow::Borrowed(v) });
    let pvals = if count <= 4 {
      let mut arr = [const { ParamVal::Slice(0, 0) }; 4];
      for (slot, &v) in arr.iter_mut().zip(&vals[..count]) {
        *slot = map_val(v);
      }
      ParamVals::Inline(arr, count as u8)
    } else {
      ParamVals::Heap(vals[..count].iter().map(|&v| map_val(v)).collect())
    };
    Self { schema: Arc::clone(schema), vals: MatchedVals { vals: pvals, wildcard: wc.map(to_val) }, materialized: OnceLock::new() }
  }
}
impl MatchedParams {
  #[inline]
  fn named_len(&self) -> usize {
    self.vals.len().min(self.schema.names.len())
  }
  #[inline]
  pub(super) fn get<'a>(&'a self, key: &str, path: &'a str) -> Option<&'a str> {
    if self.schema.wildcard_name.as_deref() == Some(key)
      && let Some(w) = self.vals.wildcard(path)
    {
      return Some(w);
    }
    (0..self.named_len()).rev().find_map(|i| (self.schema.names[i].as_ref() == key).then(|| self.vals.get_val(i, path)).flatten())
  }
  pub(super) fn to_route_params(&self, path: &str) -> Box<RouteParams> {
    let mut named: BTreeMap<String, String> = (0..self.named_len()).filter_map(|i| self.vals.get_val(i, path).map(|v| (self.schema.names[i].to_string(), v.to_owned()))).collect();
    let wildcard = self.vals.wildcard(path).map(str::to_owned);
    if let (Some(wn), Some(wv)) = (&self.schema.wildcard_name, &wildcard) {
      named.insert(wn.to_string(), wv.clone());
    }
    Box::new(RouteParams { named, wildcard })
  }
}
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RoutePath(pub(in crate::runtime) String);
impl RoutePath {
  pub fn new(raw: impl AsRef<str>) -> Self {
    let t = raw.as_ref().trim().trim_matches('/');
    Self(if t.is_empty() { "/".into() } else { format!("/{t}") })
  }
  pub fn as_str(&self) -> &str {
    &self.0
  }
}
impl_from!(&str => RoutePath : |s| Self::new(s); String => RoutePath : |s| Self::new(s));
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteParams {
  pub named: BTreeMap<String, String>,
  pub wildcard: Option<String>,
}
impl RouteParams {
  pub fn get(&self, key: &str) -> Option<&str> {
    self.named.get(key).map(String::as_str)
  }
}

fn param_err(msg: impl Display) -> de::value::Error {
  de::Error::custom(msg)
}

#[derive(Clone, Copy)]
struct ParamValueDeserializer<'de>(&'de str);
impl<'de> IntoDeserializer<'de, de::value::Error> for ParamValueDeserializer<'de> {
  type Deserializer = Self;
  #[inline(always)]
  fn into_deserializer(self) -> Self::Deserializer {
    self
  }
}
macro_rules! impl_param_de {
  (parse: $($fn_name:ident => $ty:ty, $visit:ident);* $(;)?) => {
    $(fn $fn_name<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
      v.$visit(self.0.parse::<$ty>().map_err(|e| param_err(format!("invalid route parameter '{}': {e}", self.0)))?)
    })*
  };
  (forward: $($fn_name:ident);* $(;)?) => {
    $(fn $fn_name<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
      ParamValueDeserializer(self.single_value()?).$fn_name(v)
    })*
  };
}
impl<'de> de::Deserializer<'de> for ParamValueDeserializer<'de> {
  type Error = de::value::Error;
  serde::forward_to_deserialize_any! { str string identifier seq tuple tuple_struct map struct }
  #[inline]
  fn deserialize_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    v.visit_borrowed_str(self.0)
  }
  fn deserialize_bytes<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    v.visit_borrowed_bytes(self.0.as_bytes())
  }
  fn deserialize_byte_buf<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    self.deserialize_bytes(v)
  }
  fn deserialize_option<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    v.visit_some(self)
  }
  fn deserialize_unit<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    if self.0.is_empty() { v.visit_unit() } else { Err(param_err(format!("expected empty unit parameter, got '{}'", self.0))) }
  }
  fn deserialize_unit_struct<V: Visitor<'de>>(self, _: &'static str, v: V) -> Result<V::Value, Self::Error> {
    self.deserialize_unit(v)
  }
  fn deserialize_newtype_struct<V: Visitor<'de>>(self, _: &'static str, v: V) -> Result<V::Value, Self::Error> {
    v.visit_newtype_struct(self)
  }
  fn deserialize_ignored_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    v.visit_unit()
  }
  fn deserialize_enum<V: Visitor<'de>>(self, _: &'static str, _: &'static [&'static str], v: V) -> Result<V::Value, Self::Error> {
    v.visit_enum(self.0.into_deserializer())
  }
  impl_param_de!(
    parse:
      deserialize_bool => bool, visit_bool; deserialize_char => char, visit_char;
      deserialize_i8 => i8, visit_i8; deserialize_i16 => i16, visit_i16; deserialize_i32 => i32, visit_i32; deserialize_i64 => i64, visit_i64; deserialize_i128 => i128, visit_i128;
      deserialize_u8 => u8, visit_u8; deserialize_u16 => u16, visit_u16; deserialize_u32 => u32, visit_u32; deserialize_u64 => u64, visit_u64; deserialize_u128 => u128, visit_u128;
      deserialize_f32 => f32, visit_f32; deserialize_f64 => f64, visit_f64
  );
}
#[derive(Clone, Copy)]
pub(super) struct ParamsDeserializer<'de> {
  pub(super) params: Option<&'de MatchedParams>,
  pub(super) path: &'de str,
}
impl<'de> ParamsDeserializer<'de> {
  fn seq_len(&self) -> usize {
    self.params.map_or(0, |p| p.named_len() + usize::from(p.vals.wildcard(self.path).is_some()))
  }
  fn seq_get(&self, idx: usize) -> Option<&'de str> {
    let p = self.params?;
    let n = p.named_len();
    if idx < n { p.vals.get_val(idx, self.path) } else { (idx == n).then(|| p.vals.wildcard(self.path)).flatten() }
  }
  fn single_value(&self) -> Result<&'de str, de::value::Error> {
    let n = self.seq_len();
    bail_if!(n > 1, Err(param_err(format!("expected 1 route parameter, found {n}"))));
    self.seq_get(0).ok_or_else(|| param_err("missing route parameter"))
  }
  #[inline]
  fn seq_de(self, count: usize) -> de::value::SeqDeserializer<impl Iterator<Item = ParamValueDeserializer<'de>>, de::value::Error> {
    de::value::SeqDeserializer::new((0..count).filter_map(move |i| self.seq_get(i).map(ParamValueDeserializer)))
  }
}
impl<'de> de::Deserializer<'de> for ParamsDeserializer<'de> {
  type Error = de::value::Error;
  serde::forward_to_deserialize_any! { map struct }
  #[inline]
  fn deserialize_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    let Some(p) = self.params else { return v.visit_map(de::value::MapDeserializer::new(std::iter::empty::<(&'de str, ParamValueDeserializer<'de>)>())) };
    let (n, wn, path) = (p.named_len(), p.schema.wildcard_name.as_deref(), self.path);
    if wn.is_none() && !p.schema.has_dup_names {
      return v.visit_map(de::value::MapDeserializer::new((0..n).filter_map(move |i| p.vals.get_val(i, path).map(|val| (p.schema.names[i].as_ref(), ParamValueDeserializer(val))))));
    }
    let wc = wn.and_then(|_| p.vals.wildcard(path));
    let named = (0..n).filter_map(move |i| {
      let k = p.schema.names[i].as_ref();
      (!(wn == Some(k) && wc.is_some()) && !(p.schema.has_dup_names && (i + 1..n).any(|j| p.schema.names[j].as_ref() == k)))
        .then(|| p.vals.get_val(i, path).map(|val| (k, ParamValueDeserializer(val))))
        .flatten()
    });
    v.visit_map(de::value::MapDeserializer::new(named.chain(wn.zip(wc).map(|(k, w)| (k, ParamValueDeserializer(w))))))
  }
  fn deserialize_seq<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    v.visit_seq(self.seq_de(self.seq_len()))
  }
  fn deserialize_tuple_struct<V: Visitor<'de>>(self, _: &'static str, len: usize, v: V) -> Result<V::Value, Self::Error> {
    self.deserialize_tuple(len, v)
  }
  fn deserialize_unit_struct<V: Visitor<'de>>(self, _: &'static str, v: V) -> Result<V::Value, Self::Error> {
    self.deserialize_unit(v)
  }
  fn deserialize_newtype_struct<V: Visitor<'de>>(self, _: &'static str, v: V) -> Result<V::Value, Self::Error> {
    v.visit_newtype_struct(self)
  }
  fn deserialize_ignored_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    v.visit_unit()
  }
  fn deserialize_enum<V: Visitor<'de>>(self, name: &'static str, variants: &'static [&'static str], v: V) -> Result<V::Value, Self::Error> {
    ParamValueDeserializer(self.single_value()?).deserialize_enum(name, variants, v)
  }
  impl_param_de!(
    forward:
      deserialize_bool; deserialize_i8; deserialize_i16; deserialize_i32; deserialize_i64; deserialize_i128;
      deserialize_u8; deserialize_u16; deserialize_u32; deserialize_u64; deserialize_u128;
      deserialize_f32; deserialize_f64; deserialize_char; deserialize_str; deserialize_string;
      deserialize_bytes; deserialize_byte_buf; deserialize_identifier
  );
  fn deserialize_option<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    match self.seq_len() {
      0 => v.visit_none(),
      1 => v.visit_some(ParamValueDeserializer(self.single_value()?)),
      n => Err(param_err(format!("expected at most 1 route parameter, found {n}"))),
    }
  }
  fn deserialize_unit<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
    let n = self.seq_len();
    if n == 0 { v.visit_unit() } else { Err(param_err(format!("expected 0 route parameters, found {n}"))) }
  }
  fn deserialize_tuple<V: Visitor<'de>>(self, len: usize, v: V) -> Result<V::Value, Self::Error> {
    let count = self.seq_len();
    if count != len { Err(param_err(format!("expected {len} route parameters, found {count}"))) } else { v.visit_seq(self.seq_de(count)) }
  }
}
