#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::{self, Write as _};
use std::ops::Deref;
use std::sync::OnceLock;

pub mod value {
  pub use crate::{ConfigObject, ConfigValue, PathSegment, UntaggedConfigValue, deep_equal};
}
pub mod schema {
  #[doc(hidden)]
  pub const MAX_SCHEMA_DEPTH: usize = 128;
  pub use crate::{Field, ObjectBuilder, SchemaError, SchemaType};
}

const INDEX_THRESHOLD: usize = 8;
const I64_MIN_F64: f64 = i64::MIN as f64;

macro_rules! fwd {
  ($($vis:vis fn $name:ident $(<$($lt:lifetime),*>)? ($($args:tt)*) $(-> $r:ty)? => $body:expr;)+) => {
    $($vis fn $name $(<$($lt),*>)? ($($args)*) $(-> $r)? { $body })+
  };
}
macro_rules! visit_val {
  ($($m:ident($($v:ident: $t:ty)?) => $e:expr;)+) => {
    $(fn $m<E: serde::de::Error>(self $(, $v: $t)?) -> Result<Self::Value, E> { Ok(UntaggedConfigValue($e)) })+
  };
}

#[derive(Debug, Clone, Default)]
pub struct ConfigObject {
  entries: Vec<(String, ConfigValue)>,
  index: HashMap<String, usize>,
}
impl ConfigObject {
  fwd! {
    pub fn new() -> Self => Self::default();
    pub fn into_entries(self) -> Vec<(String, ConfigValue)> => self.entries;
    pub fn as_slice(&self) -> &[(String, ConfigValue)] => &self.entries;
    fn pos(&self, key: &str) -> Option<usize> => if self.index.is_empty() { self.entries.iter().position(|(k, _)| k == key) } else { self.index.get(key).copied() };
    pub fn get(&self, key: &str) -> Option<&ConfigValue> => self.pos(key).map(|i| &self.entries[i].1);
    pub fn get_mut(&mut self, key: &str) -> Option<&mut ConfigValue> => self.pos(key).map(|i| &mut self.entries[i].1);
    pub fn contains_key(&self, key: &str) -> bool => self.pos(key).is_some();
    pub fn from_entries(entries: Vec<(String, ConfigValue)>) -> Self => { let mut o = Self { entries: Vec::with_capacity(entries.len()), index: HashMap::new() }; entries.into_iter().for_each(|(k, v)| o.insert(k, v)); o };
  }
  pub fn insert(&mut self, key: impl Into<String>, value: ConfigValue) {
    let key = key.into();
    if let Some(pos) = self.pos(&key) {
      self.entries[pos].1 = value;
      return;
    }
    if !self.index.is_empty() {
      self.index.insert(key.clone(), self.entries.len());
    }
    self.entries.push((key, value));
    if self.index.is_empty() && self.entries.len() > INDEX_THRESHOLD {
      self.index = self.entries.iter().enumerate().map(|(i, (k, _))| (k.clone(), i)).collect();
    }
  }
  pub fn remove(&mut self, key: &str) -> Option<ConfigValue> {
    let idx = self.pos(key)?;
    let removed = self.entries.swap_remove(idx).1;
    if self.entries.len() <= INDEX_THRESHOLD {
      self.index.clear();
    } else if !self.index.is_empty() {
      self.index.remove(key);
      if let Some((k, _)) = self.entries.get(idx)
        && let Some(slot) = self.index.get_mut(k.as_str())
      {
        *slot = idx;
      }
    }
    Some(removed)
  }
}
impl PartialEq for ConfigObject {
  fn eq(&self, other: &Self) -> bool {
    objects_equal(self, other)
  }
}
impl Deref for ConfigObject {
  type Target = [(String, ConfigValue)];
  fn deref(&self) -> &Self::Target {
    &self.entries
  }
}
impl From<Vec<(String, ConfigValue)>> for ConfigObject {
  fn from(entries: Vec<(String, ConfigValue)>) -> Self {
    Self::from_entries(entries)
  }
}
impl<'a> IntoIterator for &'a ConfigObject {
  type Item = &'a (String, ConfigValue);
  type IntoIter = std::slice::Iter<'a, (String, ConfigValue)>;
  fn into_iter(self) -> Self::IntoIter {
    self.entries.iter()
  }
}
impl Serialize for ConfigObject {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    self.entries.serialize(s)
  }
}
impl<'de> Deserialize<'de> for ConfigObject {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    Vec::<(String, ConfigValue)>::deserialize(d).map(Self::from_entries)
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PathSegment {
  Key(String),
  Index(usize),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ConfigValue {
  Null,
  Bool(bool),
  Int(i64),
  Float(f64),
  String(String),
  Array(Vec<ConfigValue>),
  Object(ConfigObject),
}
impl PartialEq for ConfigValue {
  fn eq(&self, other: &Self) -> bool {
    deep_equal(self, other)
  }
}
impl ConfigValue {
  fwd! {
    pub fn object(entries: impl Into<ConfigObject>) -> Self => Self::Object(entries.into());
    pub fn kind(&self) -> &'static str => match self { Self::Null => "null", Self::Bool(_) => "boolean", Self::Int(_) | Self::Float(_) => "number", Self::String(_) => "string", Self::Array(_) => "array", Self::Object(_) => "object" };
    pub fn as_object_ref(&self) -> Option<&ConfigObject> => if let Self::Object(v) = self { Some(v) } else { None };
    pub fn as_object_mut(&mut self) -> Option<&mut ConfigObject> => if let Self::Object(v) = self { Some(v) } else { None };
    pub fn as_object(&self) -> Option<&[(String, ConfigValue)]> => self.as_object_ref().map(|o| &**o);
    pub fn as_array(&self) -> Option<&[ConfigValue]> => if let Self::Array(v) = self { Some(v) } else { None };
    pub fn as_array_mut(&mut self) -> Option<&mut Vec<ConfigValue>> => if let Self::Array(v) = self { Some(v) } else { None };
    pub fn as_str(&self) -> Option<&str> => if let Self::String(v) = self { Some(v) } else { None };
    pub fn get(&self, key: &str) -> Option<&ConfigValue> => self.as_object_ref()?.get(key);
    pub fn get_mut(&mut self, key: &str) -> Option<&mut ConfigValue> => self.as_object_mut()?.get_mut(key);
    pub fn remove_field(&mut self, key: &str) -> Option<ConfigValue> => self.as_object_mut()?.remove(key);
    pub fn has_field(&self, key: &str) -> bool => self.as_object_ref().is_some_and(|e| e.contains_key(key));
    pub fn spec_id(&self) -> Option<&str> => self.get("id").and_then(Self::as_str).filter(|s| !s.is_empty());
    pub fn spec_name(&self) -> Option<&str> => self.get("name").and_then(Self::as_str);
    pub fn set_field(&mut self, key: impl Into<String>, value: ConfigValue) => if let Some(e) = self.as_object_mut() { e.insert(key, value); };
  }
}

#[derive(Debug, Clone, PartialEq)]
pub struct UntaggedConfigValue<const STRICT_KEYS: bool = false>(pub ConfigValue);
impl<'de, const STRICT_KEYS: bool> Deserialize<'de> for UntaggedConfigValue<STRICT_KEYS> {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    struct Visitor<const STRICT_KEYS: bool>;
    impl<'de, const STRICT_KEYS: bool> serde::de::Visitor<'de> for Visitor<STRICT_KEYS> {
      type Value = UntaggedConfigValue<STRICT_KEYS>;
      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any config value")
      }
      visit_val! {
        visit_unit() => ConfigValue::Null;
        visit_none() => ConfigValue::Null;
        visit_bool(v: bool) => ConfigValue::Bool(v);
        visit_i64(v: i64) => ConfigValue::Int(v);
        visit_u64(v: u64) => ConfigValue::Int(i64::try_from(v).unwrap_or(i64::MAX));
        visit_f64(v: f64) => ConfigValue::Float(v);
        visit_str(v: &str) => ConfigValue::String(v.to_owned());
        visit_string(v: String) => ConfigValue::String(v);
      }
      fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut items = Vec::with_capacity(seq.size_hint().unwrap_or(0));
        while let Some(v) = seq.next_element::<UntaggedConfigValue<STRICT_KEYS>>()? {
          items.push(v.0);
        }
        Ok(UntaggedConfigValue(ConfigValue::Array(items)))
      }
      fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut obj = ConfigObject { entries: Vec::with_capacity(map.size_hint().unwrap_or(0)), index: HashMap::new() };
        while let Some(k) = map.next_key::<String>()? {
          if STRICT_KEYS && (k.is_empty() || obj.contains_key(&k)) {
            return Err(serde::de::Error::custom(if k.is_empty() { "empty config field key".into() } else { format!("duplicate config field `{k}`") }));
          }
          obj.insert(k, map.next_value::<UntaggedConfigValue<STRICT_KEYS>>()?.0);
        }
        Ok(UntaggedConfigValue(ConfigValue::Object(obj)))
      }
    }
    deserializer.deserialize_any(Visitor::<STRICT_KEYS>)
  }
}

fwd! {
  fn cmp_i64_f64(i: i64, f: f64) -> Option<Ordering> => if f.is_nan() { None } else if f < I64_MIN_F64 { Some(Ordering::Greater) } else if f >= -I64_MIN_F64 { Some(Ordering::Less) } else { let t = f.trunc(); match i.cmp(&(t as i64)) { Ordering::Equal => 0.0_f64.partial_cmp(&(f - t)), ord => Some(ord) } };
  fn objects_equal(a: &ConfigObject, b: &ConfigObject) -> bool => { let mut st = Vec::new(); a.len() == b.len() && a.entries.iter().all(|(k, v)| b.get(k).is_some_and(|ov| eq_step(v, ov, &mut st))) && eq_stack(st) };
  pub fn deep_equal(a: &ConfigValue, b: &ConfigValue) -> bool => eq_flat(a, b).unwrap_or_else(|| eq_stack(vec![(a, b)]));
  fn val_bit(v: &ConfigValue) -> u8 => match v { ConfigValue::Null => 1, ConfigValue::Bool(_) => 2, ConfigValue::Int(_) | ConfigValue::Float(_) => 4, ConfigValue::String(_) => 8, ConfigValue::Array(_) => 16, ConfigValue::Object(_) => 32 };
  fn tag_vals(f: &Field) -> Option<&[String]> => match &f.schema { SchemaType::String { one_of: Some(v), .. } if f.required && f.default.is_none() && !v.is_empty() => Some(v), _ => None };
  fn err(segs: &[Seg<'_>], message: String) -> SchemaError => SchemaError { path: format_path(segs), message };
  fn num_str(v: &ConfigValue) -> String => match v { ConfigValue::Int(i) => i.to_string(), ConfigValue::Float(f) => f.to_string(), _ => String::new() };
  fn cmp_f64_bound(v: &ConfigValue, b: f64) -> (Option<Ordering>, f64) => (match *v { ConfigValue::Int(i) => cmp_i64_f64(i, b), ConfigValue::Float(f) => f.partial_cmp(&b), _ => None }, b);
  fn cmp_i64_bound(v: &ConfigValue, b: i64) -> (Option<Ordering>, i64) => (match *v { ConfigValue::Int(i) => Some(i.cmp(&b)), ConfigValue::Float(f) => cmp_i64_f64(b, f).map(Ordering::reverse), _ => None }, b);
  fn push_opt(out: &mut Vec<(String, ConfigValue)>, k: &str, v: Option<ConfigValue>) => if let Some(v) = v { out.push((k.into(), v)); };
  fn eq_step<'a>(a: &'a ConfigValue, b: &'a ConfigValue, st: &mut Vec<(&'a ConfigValue, &'a ConfigValue)>) -> bool => eq_flat(a, b).unwrap_or_else(|| { st.push((a, b)); true });
  fn format_path(segs: &[Seg<'_>]) -> String => { let mut out = String::from("$"); segs.iter().for_each(|&s| match s { Seg::Field(k) => _ = write!(out, ".{k}"), Seg::Index(i) => _ = write!(out, "[{i}]") }); out };
  fn schema_kind_mask(s: &SchemaType, d: usize) -> u8 => if d >= schema::MAX_SCHEMA_DEPTH { 63 } else { match s { SchemaType::Any => 63, SchemaType::Null => 1, SchemaType::Boolean => 2, SchemaType::Number { .. } | SchemaType::Integer { .. } => 4, SchemaType::String { .. } => 8, SchemaType::Array { .. } => 16, SchemaType::Object { .. } | SchemaType::Map { .. } => 32, SchemaType::Optional { inner } => 1 | schema_kind_mask(inner, d + 1), SchemaType::Union { variants } => variants.iter().fold(0, |m, v| m | schema_kind_mask(v, d + 1)) } };
  fn build_obj_index(fields: &BTreeMap<String, Field>) -> Box<ObjectIndex> => Box::new(ObjectIndex { total: fields.len(), required: fields.iter().filter(|(_, f)| f.required).map(|(k, _)| k.clone()).collect(), req_or_def: fields.iter().filter(|(_, f)| f.required || f.default.is_some()).map(|(k, _)| k.clone()).collect() });
}
fn eq_flat(a: &ConfigValue, b: &ConfigValue) -> Option<bool> {
  use ConfigValue as V;
  match (a, b) {
    (V::Null, V::Null) => Some(true),
    (V::Bool(x), V::Bool(y)) => Some(x == y),
    (V::Int(x), V::Int(y)) => Some(x == y),
    (V::Float(x), V::Float(y)) => Some((x.is_nan() && y.is_nan()) || x == y),
    (V::Int(x), V::Float(y)) | (V::Float(y), V::Int(x)) => Some(cmp_i64_f64(*x, *y) == Some(Ordering::Equal)),
    (V::String(x), V::String(y)) => Some(x == y),
    (V::Array(x), V::Array(y)) => (x.len() != y.len() || x.is_empty()).then_some(x.is_empty() && y.is_empty()),
    (V::Object(x), V::Object(y)) => (x.len() != y.len() || x.is_empty()).then_some(x.is_empty() && y.is_empty()),
    _ => Some(false),
  }
}
fn eq_stack<'a>(mut stack: Vec<(&'a ConfigValue, &'a ConfigValue)>) -> bool {
  while let Some((a, b)) = stack.pop() {
    if !match (a, b) {
      (ConfigValue::Array(x), ConfigValue::Array(y)) => x.iter().zip(y).all(|(a, b)| eq_step(a, b, &mut stack)),
      (ConfigValue::Object(x), ConfigValue::Object(y)) => x.entries.iter().all(|(k, v)| y.get(k).is_some_and(|ov| eq_step(v, ov, &mut stack))),
      _ => false,
    } {
      return false;
    }
  }
  true
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SchemaType {
  Any,
  Null,
  Boolean,
  Number { min: Option<f64>, max: Option<f64>, integer: bool },
  String { min_len: Option<usize>, max_len: Option<usize>, one_of: Option<Vec<String>> },
  Array { items: Box<SchemaType>, max_items: Option<usize> },
  Object { fields: BTreeMap<String, Field>, strict: bool },
  Union { variants: Vec<SchemaType> },
  Optional { inner: Box<SchemaType> },
  Map { values: Box<SchemaType> },
  Integer { min: Option<i64>, max: Option<i64> },
}

#[derive(Default)]
struct FieldCache {
  default_res: OnceLock<Result<(ConfigValue, usize), SchemaError>>,
  obj: OnceLock<Box<ObjectIndex>>,
  union: OnceLock<Box<UnionIndex>>,
  one_of: OnceLock<HashSet<String>>,
}
impl Clone for FieldCache {
  fn clone(&self) -> Self {
    Self::default()
  }
}
impl PartialEq for FieldCache {
  fn eq(&self, _: &Self) -> bool {
    true
  }
}
impl fmt::Debug for FieldCache {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("..")
  }
}

struct ObjectIndex {
  total: usize,
  required: Vec<String>,
  req_or_def: Vec<String>,
}
struct DiscIndex {
  key: String,
  tags: HashMap<String, Vec<usize>>,
  fallbacks: Vec<usize>,
}
struct UnionIndex {
  variant_count: usize,
  masks: Vec<u8>,
  disc: Option<DiscIndex>,
}
fn build_union_index(variants: &[SchemaType]) -> Box<UnionIndex> {
  let masks = variants.iter().map(|v| schema_kind_mask(v, 0)).collect();
  let (mut kc, mut objs) = (HashMap::<&str, (usize, HashMap<&str, usize>)>::new(), 0usize);
  for var in variants {
    if let SchemaType::Object { fields, .. } = var {
      objs += 1;
      for (k, f) in fields {
        if let Some(vals) = tag_vals(f) {
          let (t, c) = kc.entry(k.as_str()).or_default();
          *t += 1;
          vals.iter().for_each(|v| *c.entry(v.as_str()).or_insert(0) += 1);
        }
      }
    }
  }
  let disc = (objs >= 2)
    .then(|| kc.into_iter().filter_map(|(k, (t, c))| (t >= 2 && c.len() >= 2).then_some((k, (c.len(), usize::MAX - c.values().copied().max().unwrap_or(usize::MAX), t)))).max_by_key(|&(_, s)| s))
    .flatten()
    .map(|(tk, _)| {
      let (mut tags, mut fallbacks) = (HashMap::<String, Vec<usize>>::new(), Vec::new());
      for (i, var) in variants.iter().enumerate() {
        if let SchemaType::Object { fields, .. } = var
          && let Some(vals) = fields.get(tk).and_then(tag_vals)
        {
          vals.iter().for_each(|v| {
            let e = tags.entry(v.clone()).or_default();
            if e.last() != Some(&i) {
              e.push(i);
            }
          });
        } else {
          fallbacks.push(i);
        }
      }
      DiscIndex { key: tk.to_owned(), tags, fallbacks }
    });
  Box::new(UnionIndex { variant_count: variants.len(), masks, disc })
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Field {
  pub schema: SchemaType,
  pub required: bool,
  #[serde(default)]
  pub default: Option<ConfigValue>,
  #[serde(default)]
  pub description: Option<String>,
  #[serde(skip)]
  cache: FieldCache,
}
impl Field {
  fwd! {
    pub fn new(schema: SchemaType, required: bool) -> Self => Self { schema, required, default: None, description: None, cache: FieldCache::default() };
    pub fn with_default(mut self, default: ConfigValue) -> Self => { self.default = Some(default); self };
    pub fn with_description(mut self, description: impl Into<String>) -> Self => { self.description = Some(description.into()); self };
  }
}
impl Serialize for Field {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeStruct as _;
    let hr = s.is_human_readable();
    let (ed, es) = (!hr || self.default.is_some(), !hr || self.description.is_some());
    let mut st = s.serialize_struct("Field", 2 + usize::from(ed) + usize::from(es))?;
    st.serialize_field("schema", &self.schema)?;
    st.serialize_field("required", &self.required)?;
    if ed {
      st.serialize_field("default", &self.default)?;
    }
    if es {
      st.serialize_field("description", &self.description)?;
    }
    st.end()
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaError {
  pub path: String,
  pub message: String,
}
impl fmt::Display for SchemaError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "{}: {}", self.path, self.message)
  }
}
impl std::error::Error for SchemaError {}

#[derive(Debug, Clone)]
pub struct ObjectBuilder {
  fields: BTreeMap<String, Field>,
  strict: bool,
  last: Option<String>,
}
impl ObjectBuilder {
  fwd! {
    fn last_field(&mut self) -> Option<&mut Field> => self.last.as_deref().and_then(|k| self.fields.get_mut(k));
    pub fn field(mut self, name: &str, schema: SchemaType, required: bool) -> Self => { self.fields.insert(name.into(), Field::new(schema, required)); self.last = Some(name.into()); self };
    pub fn field_with_default(self, name: &str, schema: SchemaType, default: ConfigValue) -> Self => self.field(name, schema, false).with_default(default);
    pub fn with_default(mut self, default: ConfigValue) -> Self => { if let Some(f) = self.last_field() { f.default = Some(default); } self };
    pub fn with_description(mut self, description: impl Into<String>) -> Self => { if let Some(f) = self.last_field() { f.description = Some(description.into()); } self };
    pub fn lenient(mut self) -> Self => { self.strict = false; self };
    pub fn build(self) -> SchemaType => SchemaType::Object { fields: self.fields, strict: self.strict };
  }
}

#[derive(Clone, Copy)]
enum Seg<'a> {
  Field(&'a str),
  Index(usize),
}

fn check_number<T: fmt::Display>(val: &ConfigValue, min: Option<(Option<Ordering>, T)>, max: Option<(Option<Ordering>, T)>, integer: bool, segs: &[Seg<'_>]) -> Result<(), SchemaError> {
  if let ConfigValue::Float(f) = *val {
    if !f.is_finite() {
      return Err(err(segs, format!("expected finite number, got {f}")));
    } else if integer && f.fract() != 0.0 {
      return Err(err(segs, format!("expected integer, got {f}")));
    } else if integer && !(I64_MIN_F64..-I64_MIN_F64).contains(&f) {
      return Err(err(segs, format!("{f} is outside 64-bit signed integer range")));
    }
  }
  for (bound, bad, label, kind) in [(min, Ordering::Less, "below the minimum", "minimum"), (max, Ordering::Greater, "above the maximum", "maximum")] {
    if let Some((ord, m)) = bound {
      if ord == Some(bad) {
        return Err(err(segs, format!("{} is {label} {m}", num_str(val))));
      } else if ord.is_none() {
        return Err(err(segs, format!("invalid {kind} bound {m}")));
      }
    }
  }
  Ok(())
}

type OneOfEntry = ((usize, usize), HashMap<String, usize>);
thread_local! {
  static ONE_OF_CACHE: RefCell<Vec<OneOfEntry>> = const { RefCell::new(Vec::new()) };
}
fn check_one_of(a: &[String], s: &str, fc: Option<&FieldCache>) -> bool {
  if a.len() <= INDEX_THRESHOLD {
    return a.iter().any(|x| x == s);
  }
  if let Some(fc) = fc {
    return fc.one_of.get_or_init(|| a.iter().cloned().collect()).contains(s);
  }
  let (key, build) = ((a.as_ptr() as usize, a.len()), || a.iter().enumerate().map(|(i, v)| (v.clone(), i)).collect::<HashMap<_, _>>());
  ONE_OF_CACHE.with(|cell| {
    let mut c = cell.borrow_mut();
    if let Some((_, map)) = c.iter_mut().find(|(k, _)| *k == key) {
      return map.get(s).is_some_and(|&i| a.get(i).is_some_and(|x| x == s))
        || (a.iter().any(|x| x == s) && {
          *map = build();
          true
        });
    }
    let map = build();
    let hit = map.contains_key(s);
    if c.len() >= 16 {
      c.remove(0);
    }
    c.push((key, map));
    hit
  })
}

fn resolve_default<'a>(k: &'a str, f: &'a Field, def: &'a ConfigValue, segs: &mut Vec<Seg<'a>>, d: usize, max_depth: &mut usize) -> Result<ConfigValue, SchemaError> {
  segs.push(Seg::Field(k));
  let res = if d >= schema::MAX_SCHEMA_DEPTH {
    Err(err(segs, format!("schema validation nesting depth exceeded (limit: {})", schema::MAX_SCHEMA_DEPTH)))
  } else {
    match f.cache.default_res.get_or_init(|| {
      let mut rm = 0;
      eval::<true>(&f.schema, def, &mut Vec::new(), 0, &mut rm, Some(&f.cache)).map(|v| (v.into_owned(), rm))
    }) {
      Ok((val, rm)) if d + *rm < schema::MAX_SCHEMA_DEPTH => {
        *max_depth = (*max_depth).max(d + *rm);
        Ok(val.clone())
      }
      Ok(_) => eval::<true>(&f.schema, def, segs, d, max_depth, Some(&f.cache)).map(Cow::into_owned),
      Err(e) => Err(SchemaError { path: if e.path == "$" { format_path(segs) } else { format!("{}{}", format_path(segs), &e.path[1..]) }, message: e.message.clone() }),
    }
  };
  segs.pop();
  res
}
fn eval_at<'a, const RESOLVE: bool>(
  seg: Seg<'a>, schema: &'a SchemaType, val: &'a ConfigValue, segs: &mut Vec<Seg<'a>>, d: usize, max_depth: &mut usize, fc: Option<&'a FieldCache>,
) -> Result<Cow<'a, ConfigValue>, SchemaError> {
  segs.push(seg);
  let res = eval::<RESOLVE>(schema, val, segs, d, max_depth, fc);
  segs.pop();
  res
}

fn eval_object<'a, const RESOLVE: bool>(
  fields: &'a BTreeMap<String, Field>, strict: bool, entries: &'a ConfigObject, val: &'a ConfigValue, segs: &mut Vec<Seg<'a>>, d: usize, max_depth: &mut usize,
) -> Result<Cow<'a, ConfigValue>, SchemaError> {
  let (mut updates, mut appends, mut first_unknown) = (Vec::new(), Vec::new(), None);
  let indexed = (fields.len() > INDEX_THRESHOLD).then(|| fields.values().next()).flatten().map(|f| f.cache.obj.get_or_init(|| build_obj_index(fields))).filter(|i| i.total == fields.len());
  if let Some(idx) = indexed {
    for k in if RESOLVE { &idx.req_or_def } else { &idx.required } {
      if !entries.contains_key(k) {
        let Some(f) = fields.get(k) else { continue };
        match &f.default {
          Some(def) if RESOLVE => appends.push((k.as_str(), resolve_default(k, f, def, segs, d + 1, max_depth)?)),
          _ => return Err(err(segs, format!("missing required field \"{k}\""))),
        }
      }
    }
    for (i, (k, v)) in entries.iter().enumerate() {
      if let Some(f) = fields.get(k) {
        if let Cow::Owned(u) = eval_at::<RESOLVE>(Seg::Field(k), &f.schema, v, segs, d + 1, max_depth, Some(&f.cache))? {
          updates.push((i, u));
        }
      } else if strict {
        first_unknown.get_or_insert(k.as_str());
      }
    }
  } else {
    let mut matched = 0usize;
    for (k, f) in fields {
      match if matched < entries.len() { entries.pos(k) } else { None } {
        Some(i) => {
          matched += 1;
          if let Cow::Owned(u) = eval_at::<RESOLVE>(Seg::Field(k), &f.schema, &entries.entries[i].1, segs, d + 1, max_depth, Some(&f.cache))? {
            updates.push((i, u));
          }
        }
        None if RESOLVE && let Some(def) = &f.default => appends.push((k.as_str(), resolve_default(k, f, def, segs, d + 1, max_depth)?)),
        None if f.required => return Err(err(segs, format!("missing required field \"{k}\""))),
        None => {}
      }
    }
    if strict && matched != entries.len() {
      first_unknown = entries.iter().find_map(|(u, _)| (!fields.contains_key(u)).then_some(u.as_str()));
    }
  }
  if let Some(u) = first_unknown {
    return Err(err(segs, format!("unknown field \"{u}\"")));
  }
  if updates.is_empty() && appends.is_empty() {
    return Ok(Cow::Borrowed(val));
  }
  let mut out = entries.clone();
  updates.into_iter().for_each(|(i, u)| out.entries[i].1 = u);
  appends.into_iter().for_each(|(k, u)| out.insert(k, u));
  Ok(Cow::Owned(ConfigValue::Object(out)))
}

fn eval_union<'a, const RESOLVE: bool>(variants: &'a [SchemaType], v: &'a ConfigValue, segs: &mut Vec<Seg<'a>>, d: usize, max_depth: &mut usize) -> Result<Cow<'a, ConfigValue>, SchemaError> {
  let (vbit, mut sub) = (val_bit(v), Vec::new());
  let idx = variants
    .iter()
    .find_map(|var| if let SchemaType::Object { fields, .. } = var { fields.values().next() } else { None })
    .and_then(|f| Some(f.cache.union.get_or_init(|| build_union_index(variants)).as_ref()).filter(|ix| ix.variant_count == variants.len()));
  let mut try_var = |i: usize, mask: u8| -> Option<Cow<'a, ConfigValue>> {
    if (mask & vbit) == 0 {
      return None;
    }
    sub.clear();
    let mut vd = d + 1;
    let ok = eval::<RESOLVE>(&variants[i], v, &mut sub, d + 1, &mut vd, None).ok()?;
    *max_depth = (*max_depth).max(vd);
    Some(ok)
  };
  if let (Some(idx), ConfigValue::Object(entries)) = (idx, v)
    && let Some(disc) = &idx.disc
  {
    let mut b = entries.get(&disc.key).and_then(ConfigValue::as_str).and_then(|s| disc.tags.get(s)).map_or(&[][..], Vec::as_slice).iter().copied().peekable();
    let mut f = disc.fallbacks.iter().copied().peekable();
    while let Some(i) = match (b.peek(), f.peek()) {
      (Some(&x), Some(&y)) if x < y => b.next(),
      (Some(_), None) => b.next(),
      _ => f.next(),
    } {
      if let Some(ok) = try_var(i, idx.masks[i]) {
        return Ok(ok);
      }
    }
  } else {
    for (i, var) in variants.iter().enumerate() {
      if let Some(ok) = try_var(i, idx.map_or_else(|| schema_kind_mask(var, 0), |ix| ix.masks[i])) {
        return Ok(ok);
      }
    }
  }
  drop(try_var);
  let (mut base, mut reasons) = (None, Vec::with_capacity(variants.len()));
  for var in variants {
    sub.clear();
    if let Err(e) = eval::<RESOLVE>(var, v, &mut sub, d + 1, &mut 0, None) {
      reasons.push(if e.path == "$" { e.message } else { format!("{}{}: {}", base.get_or_insert_with(|| format_path(segs)), &e.path[1..], e.message) });
    }
  }
  let s = if reasons.is_empty() { String::new() } else { format!(" ({})", reasons.join("; ")) };
  Err(err(segs, format!("no union variant matched a {}{s}", v.kind())))
}

fn eval<'a, const RESOLVE: bool>(
  schema: &'a SchemaType, val: &'a ConfigValue, segs: &mut Vec<Seg<'a>>, d: usize, max_depth: &mut usize, field_cache: Option<&'a FieldCache>,
) -> Result<Cow<'a, ConfigValue>, SchemaError> {
  use ConfigValue as V;
  if d >= schema::MAX_SCHEMA_DEPTH {
    return Err(err(segs, format!("schema validation nesting depth exceeded (limit: {})", schema::MAX_SCHEMA_DEPTH)));
  }
  *max_depth = (*max_depth).max(d);
  match (schema, val) {
    (SchemaType::Any, _) | (SchemaType::Null, V::Null) | (SchemaType::Boolean, V::Bool(_)) | (SchemaType::Optional { .. }, V::Null) => Ok(Cow::Borrowed(val)),
    (SchemaType::Number { min, max, integer }, V::Int(_) | V::Float(_)) => {
      check_number(val, min.map(|b| cmp_f64_bound(val, b)), max.map(|b| cmp_f64_bound(val, b)), *integer, segs).map(|()| Cow::Borrowed(val))
    }
    (SchemaType::Integer { min, max }, V::Int(_) | V::Float(_)) => check_number(val, min.map(|b| cmp_i64_bound(val, b)), max.map(|b| cmp_i64_bound(val, b)), true, segs).map(|()| Cow::Borrowed(val)),
    (SchemaType::String { min_len, max_len, one_of }, V::String(s)) => {
      if min_len.is_some() || max_len.is_some() {
        let len = if s.is_ascii() { s.len() } else { s.chars().count() };
        if min_len.is_some_and(|m| len < m) {
          return Err(err(segs, format!("string shorter than {} chars", min_len.unwrap_or(0))));
        } else if max_len.is_some_and(|m| len > m) {
          return Err(err(segs, format!("string longer than {} chars", max_len.unwrap_or(0))));
        }
      }
      if one_of.as_ref().is_some_and(|a| !check_one_of(a, s, field_cache)) {
        return Err(err(segs, format!("value must be one of {:?}", one_of.as_deref().unwrap_or(&[]))));
      }
      Ok(Cow::Borrowed(val))
    }
    (SchemaType::Array { items, max_items }, V::Array(arr)) => {
      if max_items.is_some_and(|m| arr.len() > m) {
        return Err(err(segs, format!("more than {} items", max_items.unwrap_or(0))));
      }
      let mut out: Option<Vec<ConfigValue>> = None;
      for (i, item) in arr.iter().enumerate() {
        let res = eval_at::<RESOLVE>(Seg::Index(i), items, item, segs, d + 1, max_depth, None)?;
        if let Some(vec) = &mut out {
          vec.push(res.into_owned());
        } else if let Cow::Owned(u) = res {
          let mut vec = Vec::with_capacity(arr.len());
          vec.extend_from_slice(&arr[..i]);
          vec.push(u);
          out = Some(vec);
        }
      }
      Ok(out.map_or(Cow::Borrowed(val), |a| Cow::Owned(V::Array(a))))
    }
    (SchemaType::Object { fields, strict }, V::Object(entries)) => eval_object::<RESOLVE>(fields, *strict, entries, val, segs, d, max_depth),
    (SchemaType::Map { values }, V::Object(entries)) => {
      let mut out: Option<ConfigObject> = None;
      for (i, (k, v)) in entries.iter().enumerate() {
        if let Cow::Owned(u) = eval_at::<RESOLVE>(Seg::Field(k), values, v, segs, d + 1, max_depth, None)? {
          out.get_or_insert_with(|| entries.clone()).entries[i].1 = u;
        }
      }
      Ok(out.map_or(Cow::Borrowed(val), |o| Cow::Owned(V::Object(o))))
    }
    (SchemaType::Optional { inner }, v) => eval::<RESOLVE>(inner, v, segs, d + 1, max_depth, field_cache),
    (SchemaType::Union { variants }, v) => eval_union::<RESOLVE>(variants, v, segs, d, max_depth),
    (_, got) => Err(err(segs, format!("expected {}, got {}", schema.name(), got.kind()))),
  }
}

impl SchemaType {
  fwd! {
    pub fn object() -> ObjectBuilder => ObjectBuilder { fields: BTreeMap::new(), strict: true, last: None };
    pub fn name(&self) -> &'static str => match self { Self::Any => "any", Self::Null => "null", Self::Boolean => "boolean", Self::Number { .. } | Self::Integer { .. } => "number", Self::String { .. } => "string", Self::Array { .. } => "array", Self::Object { .. } => "object", Self::Union { .. } => "union", Self::Optional { .. } => "optional", Self::Map { .. } => "map" };
    pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> => eval::<false>(self, value, &mut Vec::new(), 0, &mut 0, None).map(|_| ());
    pub fn resolve(&self, value: &ConfigValue) -> Result<ConfigValue, SchemaError> => eval::<true>(self, value, &mut Vec::new(), 0, &mut 0, None).map(Cow::into_owned);
    pub fn to_json_schema(&self, title: Option<&str>, description: Option<&str>) -> ConfigValue => { let mut e = vec![("$schema".into(), ConfigValue::String("https://json-schema.org/draft/2020-12/schema".into()))]; push_opt(&mut e, "title", title.map(|s| ConfigValue::String(s.into()))); push_opt(&mut e, "description", description.map(|s| ConfigValue::String(s.into()))); self.write_json_schema(0, &mut e); ConfigValue::object(e) };
  }
  fn write_json_schema(&self, depth: usize, out: &mut Vec<(String, ConfigValue)>) {
    use ConfigValue as V;
    if depth >= schema::MAX_SCHEMA_DEPTH {
      return;
    }
    let (int_len, ty) = (|n: usize| V::Int(i64::try_from(n).unwrap_or(i64::MAX)), |s: &str| V::String(s.into()));
    let node = |s: &Self| {
      let mut e = Vec::new();
      s.write_json_schema(depth + 1, &mut e);
      V::object(e)
    };
    let type_name = match self {
      Self::Any | Self::Union { .. } | Self::Optional { .. } => None,
      Self::Number { integer: true, .. } | Self::Integer { .. } => Some("integer"),
      Self::Map { .. } => Some("object"),
      _ => Some(self.name()),
    };
    push_opt(out, "type", type_name.map(ty));
    match self {
      Self::Any | Self::Null | Self::Boolean => {}
      Self::Number { min, max, .. } => {
        push_opt(out, "minimum", min.filter(|v| v.is_finite()).map(V::Float));
        push_opt(out, "maximum", max.filter(|v| v.is_finite()).map(V::Float));
      }
      Self::Integer { min, max } => {
        push_opt(out, "minimum", min.map(V::Int));
        push_opt(out, "maximum", max.map(V::Int));
      }
      Self::String { min_len, max_len, one_of } => {
        push_opt(out, "minLength", min_len.map(int_len));
        push_opt(out, "maxLength", max_len.map(int_len));
        push_opt(out, "enum", one_of.as_ref().map(|vals| V::Array(vals.iter().cloned().map(V::String).collect())));
      }
      Self::Array { items, max_items } => {
        out.push(("items".into(), node(items)));
        push_opt(out, "maxItems", max_items.map(int_len));
      }
      Self::Object { fields, strict } => {
        let (mut props, mut req) = (Vec::with_capacity(fields.len()), Vec::new());
        for (name, field) in fields {
          let mut prop = Vec::new();
          field.schema.write_json_schema(depth + 1, &mut prop);
          push_opt(&mut prop, "description", field.description.clone().map(V::String));
          push_opt(&mut prop, "default", field.default.clone());
          props.push((name.clone(), V::object(prop)));
          if field.required {
            req.push(V::String(name.clone()));
          }
        }
        out.push(("properties".into(), V::object(props)));
        push_opt(out, "required", (!req.is_empty()).then_some(V::Array(req)));
        push_opt(out, "additionalProperties", (*strict).then_some(V::Bool(false)));
      }
      Self::Union { variants } => out.push(("anyOf".into(), V::Array(variants.iter().map(node).collect()))),
      Self::Optional { inner } => out.push(("anyOf".into(), V::Array(vec![node(inner), V::object(vec![("type".into(), ty("null"))])]))),
      Self::Map { values } => out.push(("additionalProperties".into(), node(values))),
    }
  }
}
