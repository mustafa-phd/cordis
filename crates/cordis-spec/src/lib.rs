#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::fmt::{self, Write as _};
use std::ops::Deref;

pub mod value {
  pub use crate::{ConfigObject, ConfigValue, PathSegment, deep_equal};
}
pub mod schema {
  #[doc(hidden)]
  pub const MAX_SCHEMA_DEPTH: usize = 128;
  pub use crate::{Field, ObjectBuilder, SchemaError, SchemaType};
}

macro_rules! fwd {
  ($($vis:vis fn $name:ident $(<$($g:tt)*>)? ($($args:tt)*) $(-> $r:ty)? => $body:expr;)+) => {
    $($vis fn $name $(<$($g)*>)? ($($args)*) $(-> $r)? { $body })+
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
    pub fn get(&self, key: &str) -> Option<&ConfigValue> => self.index.get(key).map(|&i| &self.entries[i].1);
    pub fn get_mut(&mut self, key: &str) -> Option<&mut ConfigValue> => self.index.get(key).copied().map(|i| &mut self.entries[i].1);
    pub fn contains_key(&self, key: &str) -> bool => self.index.contains_key(key);
  }
  pub fn from_entries(entries: Vec<(String, ConfigValue)>) -> Self {
    let mut obj = Self { entries: Vec::with_capacity(entries.len()), index: HashMap::with_capacity(entries.len()) };
    entries.into_iter().for_each(|(k, v)| obj.insert(k, v));
    obj
  }
  pub fn insert(&mut self, key: impl Into<String>, value: ConfigValue) {
    let key = key.into();
    if let Some(&pos) = self.index.get(&key) {
      self.entries[pos].1 = value;
      return;
    }
    self.index.insert(key.clone(), self.entries.len());
    self.entries.push((key, value));
  }
  pub fn remove(&mut self, key: &str) -> Option<ConfigValue> {
    let idx = self.index.remove(key)?;
    let removed = self.entries.swap_remove(idx).1;
    if let Some((moved_key, _)) = self.entries.get(idx)
      && let Some(slot) = self.index.get_mut(moved_key.as_str())
    {
      *slot = idx;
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
    pub fn as_object_ref(&self) -> Option<&ConfigObject> => match self { Self::Object(v) => Some(v), _ => None };
    pub fn as_object_mut(&mut self) -> Option<&mut ConfigObject> => match self { Self::Object(v) => Some(v), _ => None };
    pub fn as_object(&self) -> Option<&[(String, ConfigValue)]> => self.as_object_ref().map(|o| &**o);
    pub fn as_array(&self) -> Option<&[ConfigValue]> => match self { Self::Array(v) => Some(v), _ => None };
    pub fn as_array_mut(&mut self) -> Option<&mut Vec<ConfigValue>> => match self { Self::Array(v) => Some(v), _ => None };
    pub fn as_str(&self) -> Option<&str> => match self { Self::String(v) => Some(v), _ => None };
    pub fn get(&self, key: &str) -> Option<&ConfigValue> => self.as_object_ref()?.get(key);
    pub fn get_mut(&mut self, key: &str) -> Option<&mut ConfigValue> => self.as_object_mut()?.get_mut(key);
    pub fn remove_field(&mut self, key: &str) -> Option<ConfigValue> => self.as_object_mut()?.remove(key);
    pub fn has_field(&self, key: &str) -> bool => self.as_object_ref().is_some_and(|e| e.contains_key(key));
    pub fn spec_id(&self) -> Option<&str> => self.get("id").and_then(Self::as_str).filter(|s| !s.is_empty());
    pub fn spec_name(&self) -> Option<&str> => self.get("name").and_then(Self::as_str);
    pub fn set_field(&mut self, key: impl Into<String>, value: ConfigValue) => if let Some(e) = self.as_object_mut() { e.insert(key, value); };
  }
}

const I64_MIN_F64: f64 = i64::MIN as f64;
const I64_UPPER_F64: f64 = -I64_MIN_F64;

#[inline]
fn cmp_i64_f64(i: i64, f: f64) -> Option<Ordering> {
  if f.is_nan() {
    return None;
  }
  if f < I64_MIN_F64 {
    return Some(Ordering::Greater);
  }
  if f >= I64_UPPER_F64 {
    return Some(Ordering::Less);
  }
  let trunc = f.trunc();
  match i.cmp(&(trunc as i64)) {
    Ordering::Equal => 0.0_f64.partial_cmp(&(f - trunc)),
    ord => Some(ord),
  }
}

#[inline]
fn eq_flat(a: &ConfigValue, b: &ConfigValue) -> Option<bool> {
  use ConfigValue as V;
  match (a, b) {
    (V::Null, V::Null) => Some(true),
    (V::Bool(x), V::Bool(y)) => Some(x == y),
    (V::Int(x), V::Int(y)) => Some(x == y),
    (V::Float(x), V::Float(y)) => Some((x.is_nan() && y.is_nan()) || x == y),
    (V::Int(x), V::Float(y)) | (V::Float(y), V::Int(x)) => Some(cmp_i64_f64(*x, *y) == Some(Ordering::Equal)),
    (V::String(x), V::String(y)) => Some(x == y),
    (V::Array(xs), V::Array(ys)) if xs.len() != ys.len() => Some(false),
    (V::Array(xs), V::Array(_)) if xs.is_empty() => Some(true),
    (V::Object(xs), V::Object(ys)) if xs.len() != ys.len() => Some(false),
    (V::Object(xs), V::Object(_)) if xs.is_empty() => Some(true),
    (V::Array(_), V::Array(_)) | (V::Object(_), V::Object(_)) => None,
    _ => Some(false),
  }
}

#[inline]
fn eq_step<'a>(a: &'a ConfigValue, b: &'a ConfigValue, stack: &mut Vec<(&'a ConfigValue, &'a ConfigValue)>) -> bool {
  match eq_flat(a, b) {
    Some(eq) => eq,
    None => {
      stack.push((a, b));
      true
    }
  }
}

fn deep_equal_stack<'a>(mut stack: Vec<(&'a ConfigValue, &'a ConfigValue)>) -> bool {
  while let Some((a, b)) = stack.pop() {
    match (a, b) {
      (ConfigValue::Array(xs), ConfigValue::Array(ys)) => {
        for (x, y) in xs.iter().zip(ys) {
          if !eq_step(x, y, &mut stack) {
            return false;
          }
        }
      }
      (ConfigValue::Object(xs), ConfigValue::Object(ys)) => {
        for (k, v) in &xs.entries {
          let Some(ov) = ys.get(k) else {
            return false;
          };
          if !eq_step(v, ov, &mut stack) {
            return false;
          }
        }
      }
      _ => return false,
    }
  }
  true
}

fn objects_equal(a: &ConfigObject, b: &ConfigObject) -> bool {
  if a.len() != b.len() {
    return false;
  }
  let mut stack = Vec::new();
  for (k, v) in &a.entries {
    let Some(ov) = b.get(k) else {
      return false;
    };
    if !eq_step(v, ov, &mut stack) {
      return false;
    }
  }
  deep_equal_stack(stack)
}

pub fn deep_equal(a: &ConfigValue, b: &ConfigValue) -> bool {
  if let Some(eq) = eq_flat(a, b) {
    return eq;
  }
  match (a, b) {
    (ConfigValue::Array(xs), ConfigValue::Array(ys)) => {
      let mut stack = Vec::new();
      for (x, y) in xs.iter().zip(ys) {
        if !eq_step(x, y, &mut stack) {
          return false;
        }
      }
      deep_equal_stack(stack)
    }
    (ConfigValue::Object(xs), ConfigValue::Object(ys)) => objects_equal(xs, ys),
    _ => false,
  }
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

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Field {
  pub schema: SchemaType,
  pub required: bool,
  #[serde(default)]
  pub default: Option<ConfigValue>,
  #[serde(default)]
  pub description: Option<String>,
}
impl Field {
  fwd! {
    pub fn new(schema: SchemaType, required: bool) -> Self => Self { schema, required, default: None, description: None };
    pub fn with_default(mut self, default: ConfigValue) -> Self => { self.default = Some(default); self };
    pub fn with_description(mut self, description: impl Into<String>) -> Self => { self.description = Some(description.into()); self };
  }
}
impl Serialize for Field {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeStruct as _;
    let hr = s.is_human_readable();
    let (emit_def, emit_desc) = (!hr || self.default.is_some(), !hr || self.description.is_some());
    let mut st = s.serialize_struct("Field", 2 + usize::from(emit_def) + usize::from(emit_desc))?;
    st.serialize_field("schema", &self.schema)?;
    st.serialize_field("required", &self.required)?;
    if emit_def {
      st.serialize_field("default", &self.default)?;
    }
    if emit_desc {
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

fn format_path(segs: &[Seg<'_>]) -> String {
  let mut out = String::from("$");
  for &seg in segs {
    match seg {
      Seg::Field(k) => {
        out.push('.');
        out.push_str(k);
      }
      Seg::Index(i) => _ = write!(out, "[{i}]"),
    }
  }
  out
}
fn err(segs: &[Seg<'_>], message: String) -> SchemaError {
  SchemaError { path: format_path(segs), message }
}
#[derive(Clone, Copy)]
enum Bound {
  Int(i64),
  Float(f64),
}
impl fmt::Display for Bound {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Int(i) => write!(f, "{i}"),
      Self::Float(v) => write!(f, "{v}"),
    }
  }
}
impl Bound {
  fn cmp_val(self, val: &ConfigValue) -> Option<Ordering> {
    match (self, val) {
      (Self::Int(b), ConfigValue::Int(i)) => Some(i.cmp(&b)),
      (Self::Float(b), ConfigValue::Int(i)) => cmp_i64_f64(*i, b),
      (Self::Int(b), ConfigValue::Float(f)) => cmp_i64_f64(b, *f).map(Ordering::reverse),
      (Self::Float(b), ConfigValue::Float(f)) => f.partial_cmp(&b),
      _ => None,
    }
  }
}
fn check_number(val: &ConfigValue, min: Option<Bound>, max: Option<Bound>, integer: bool, segs: &[Seg<'_>]) -> Result<(), SchemaError> {
  if let ConfigValue::Float(f) = *val {
    if !f.is_finite() {
      return Err(err(segs, format!("expected finite number, got {f}")));
    }
    if integer && f.fract() != 0.0 {
      return Err(err(segs, format!("expected integer, got {f}")));
    }
    if integer && !(I64_MIN_F64..I64_UPPER_F64).contains(&f) {
      return Err(err(segs, format!("{f} is outside 64-bit signed integer range")));
    }
  }
  let fmt_val = || match val {
    ConfigValue::Int(i) => i.to_string(),
    ConfigValue::Float(f) => f.to_string(),
    _ => String::new(),
  };
  if let Some(m) = min {
    match m.cmp_val(val) {
      Some(Ordering::Less) => return Err(err(segs, format!("{} is below the minimum {m}", fmt_val()))),
      None => return Err(err(segs, format!("invalid minimum bound {m}"))),
      _ => {}
    }
  }
  if let Some(m) = max {
    match m.cmp_val(val) {
      Some(Ordering::Greater) => return Err(err(segs, format!("{} is above the maximum {m}", fmt_val()))),
      None => return Err(err(segs, format!("invalid maximum bound {m}"))),
      _ => {}
    }
  }
  Ok(())
}

fn eval<'a, const RESOLVE: bool>(schema: &'a SchemaType, val: &'a ConfigValue, segs: &mut Vec<Seg<'a>>, d: usize) -> Result<Cow<'a, ConfigValue>, SchemaError> {
  use ConfigValue as V;
  if d >= schema::MAX_SCHEMA_DEPTH {
    return Err(err(segs, format!("schema validation nesting depth exceeded (limit: {})", schema::MAX_SCHEMA_DEPTH)));
  }
  match (schema, val) {
    (SchemaType::Any, _) | (SchemaType::Null, V::Null) | (SchemaType::Boolean, V::Bool(_)) | (SchemaType::Optional { .. }, V::Null) => Ok(Cow::Borrowed(val)),
    (SchemaType::Number { min, max, integer }, V::Int(_) | V::Float(_)) => {
      check_number(val, min.map(Bound::Float), max.map(Bound::Float), *integer, segs)?;
      Ok(Cow::Borrowed(val))
    }
    (SchemaType::Integer { min, max }, V::Int(_) | V::Float(_)) => {
      check_number(val, min.map(Bound::Int), max.map(Bound::Int), true, segs)?;
      Ok(Cow::Borrowed(val))
    }
    (SchemaType::String { min_len, max_len, one_of }, V::String(s)) => {
      if min_len.is_some() || max_len.is_some() {
        let len = if s.is_ascii() { s.len() } else { s.chars().count() };
        if let Some(m) = min_len
          && len < *m
        {
          return Err(err(segs, format!("string shorter than {m} chars")));
        }
        if let Some(m) = max_len
          && len > *m
        {
          return Err(err(segs, format!("string longer than {m} chars")));
        }
      }
      if let Some(a) = one_of
        && !a.iter().any(|x| x == s)
      {
        return Err(err(segs, format!("value must be one of {a:?}")));
      }
      Ok(Cow::Borrowed(val))
    }
    (SchemaType::Array { items, max_items }, V::Array(arr)) => {
      if let Some(m) = max_items
        && arr.len() > *m
      {
        return Err(err(segs, format!("more than {m} items")));
      }
      let mut out: Option<Vec<ConfigValue>> = None;
      for (i, item) in arr.iter().enumerate() {
        segs.push(Seg::Index(i));
        let res = eval::<RESOLVE>(items, item, segs, d + 1);
        segs.pop();
        let res = res?;
        if RESOLVE {
          if let Some(vec) = &mut out {
            vec.push(res.into_owned());
          } else if let Cow::Owned(u) = res {
            let mut vec = Vec::with_capacity(arr.len());
            vec.extend_from_slice(&arr[..i]);
            vec.push(u);
            out = Some(vec);
          }
        }
      }
      Ok(out.map_or(Cow::Borrowed(val), |a| Cow::Owned(V::Array(a))))
    }
    (SchemaType::Object { fields, strict }, V::Object(entries)) => {
      let mut out: Option<ConfigObject> = None;
      let mut matched = 0usize;
      for (k, f) in fields {
        match if matched < entries.len() { entries.get(k) } else { None } {
          Some(v) => {
            matched += 1;
            segs.push(Seg::Field(k));
            let res = eval::<RESOLVE>(&f.schema, v, segs, d + 1);
            segs.pop();
            if let Cow::Owned(u) = res?
              && RESOLVE
            {
              out.get_or_insert_with(|| entries.clone()).insert(k.clone(), u);
            }
          }
          None if RESOLVE && let Some(def) = &f.default => {
            segs.push(Seg::Field(k));
            let res = eval::<true>(&f.schema, def, segs, d + 1);
            segs.pop();
            out.get_or_insert_with(|| entries.clone()).insert(k.clone(), res?.into_owned());
          }
          None if f.required => return Err(err(segs, format!("missing required field \"{k}\""))),
          None => {}
        }
      }
      if *strict && matched != entries.len() {
        for (u, _) in entries {
          if !fields.contains_key(u) {
            return Err(err(segs, format!("unknown field \"{u}\"")));
          }
        }
      }
      Ok(out.map_or(Cow::Borrowed(val), |o| Cow::Owned(V::Object(o))))
    }
    (SchemaType::Map { values }, V::Object(entries)) => {
      let mut out: Option<ConfigObject> = None;
      for (k, v) in entries {
        segs.push(Seg::Field(k));
        let res = eval::<RESOLVE>(values, v, segs, d + 1);
        segs.pop();
        if let Cow::Owned(u) = res?
          && RESOLVE
        {
          out.get_or_insert_with(|| entries.clone()).insert(k.clone(), u);
        }
      }
      Ok(out.map_or(Cow::Borrowed(val), |o| Cow::Owned(V::Object(o))))
    }
    (SchemaType::Optional { inner }, v) => eval::<RESOLVE>(inner, v, segs, d + 1),
    (SchemaType::Union { variants }, v) => {
      let mut base = None;
      let mut reasons = Vec::new();
      let mut sub = Vec::new();
      for var in variants {
        sub.clear();
        match eval::<RESOLVE>(var, v, &mut sub, d + 1) {
          Ok(ok) => return Ok(ok),
          Err(e) => reasons.push(if e.path == "$" {
            e.message
          } else {
            let b = base.get_or_insert_with(|| format_path(segs));
            format!("{b}{}: {}", &e.path[1..], e.message)
          }),
        }
      }
      let s = if reasons.is_empty() { String::new() } else { format!(" ({})", reasons.join("; ")) };
      Err(err(segs, format!("no union variant matched a {}{s}", v.kind())))
    }
    (_, got) => Err(err(segs, format!("expected {}, got {}", schema.name(), got.kind()))),
  }
}

const JSON_SCHEMA_DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";

impl SchemaType {
  pub fn object() -> ObjectBuilder {
    ObjectBuilder { fields: BTreeMap::new(), strict: true, last: None }
  }
  fwd! {
    pub fn name(&self) -> &'static str => match self { Self::Any => "any", Self::Null => "null", Self::Boolean => "boolean", Self::Number { .. } | Self::Integer { .. } => "number", Self::String { .. } => "string", Self::Array { .. } => "array", Self::Object { .. } => "object", Self::Union { .. } => "union", Self::Optional { .. } => "optional", Self::Map { .. } => "map" };
    pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> => eval::<false>(self, value, &mut Vec::new(), 0).map(|_| ());
    pub fn resolve(&self, value: &ConfigValue) -> Result<ConfigValue, SchemaError> => eval::<true>(self, value, &mut Vec::new(), 0).map(Cow::into_owned);
    fn to_json_schema_node(&self, depth: usize) -> ConfigValue => { let mut e = Vec::new(); self.write_json_schema(depth, &mut e); ConfigValue::object(e) };
  }
  pub fn to_json_schema(&self, title: Option<&str>, description: Option<&str>) -> ConfigValue {
    let mut entries = Vec::with_capacity(6);
    push_kv(&mut entries, "$schema", ConfigValue::String(JSON_SCHEMA_DRAFT_2020_12.into()));
    push_opt(&mut entries, "title", title.map(|s| ConfigValue::String(s.into())));
    push_opt(&mut entries, "description", description.map(|s| ConfigValue::String(s.into())));
    self.write_json_schema(0, &mut entries);
    ConfigValue::object(entries)
  }
  fn write_json_schema(&self, depth: usize, out: &mut Vec<(String, ConfigValue)>) {
    use ConfigValue as V;
    if depth >= schema::MAX_SCHEMA_DEPTH {
      return;
    }
    let int_len = |n: usize| V::Int(i64::try_from(n).unwrap_or(i64::MAX));
    let ty = |s: &str| V::String(s.into());
    match self {
      Self::Any => {}
      Self::Null | Self::Boolean => push_kv(out, "type", ty(self.name())),
      Self::Number { min, max, integer } => {
        push_kv(out, "type", ty(if *integer { "integer" } else { "number" }));
        push_opt(out, "minimum", min.filter(|v| v.is_finite()).map(V::Float));
        push_opt(out, "maximum", max.filter(|v| v.is_finite()).map(V::Float));
      }
      Self::Integer { min, max } => {
        push_kv(out, "type", ty("integer"));
        push_opt(out, "minimum", min.map(V::Int));
        push_opt(out, "maximum", max.map(V::Int));
      }
      Self::String { min_len, max_len, one_of } => {
        push_kv(out, "type", ty("string"));
        push_opt(out, "minLength", min_len.map(int_len));
        push_opt(out, "maxLength", max_len.map(int_len));
        push_opt(out, "enum", one_of.as_ref().map(|vals| V::Array(vals.iter().cloned().map(V::String).collect())));
      }
      Self::Array { items, max_items } => {
        push_kv(out, "type", ty("array"));
        push_kv(out, "items", items.to_json_schema_node(depth + 1));
        push_opt(out, "maxItems", max_items.map(int_len));
      }
      Self::Object { fields, strict } => {
        push_kv(out, "type", ty("object"));
        let mut props = Vec::with_capacity(fields.len());
        let mut required = Vec::new();
        for (name, field) in fields {
          let mut prop = Vec::new();
          field.schema.write_json_schema(depth + 1, &mut prop);
          push_opt(&mut prop, "description", field.description.clone().map(V::String));
          push_opt(&mut prop, "default", field.default.clone());
          props.push((name.clone(), V::object(prop)));
          if field.required {
            required.push(V::String(name.clone()));
          }
        }
        push_kv(out, "properties", V::object(props));
        push_opt(out, "required", (!required.is_empty()).then_some(V::Array(required)));
        push_opt(out, "additionalProperties", (*strict).then_some(V::Bool(false)));
      }
      Self::Union { variants } => push_kv(out, "anyOf", V::Array(variants.iter().map(|v| v.to_json_schema_node(depth + 1)).collect())),
      Self::Optional { inner } => push_kv(out, "anyOf", V::Array(vec![inner.to_json_schema_node(depth + 1), V::object(vec![("type".into(), ty("null"))])])),
      Self::Map { values } => {
        push_kv(out, "type", ty("object"));
        push_kv(out, "additionalProperties", values.to_json_schema_node(depth + 1));
      }
    }
  }
}

fn push_kv(out: &mut Vec<(String, ConfigValue)>, k: &str, v: ConfigValue) {
  out.push((k.into(), v));
}
fn push_opt(out: &mut Vec<(String, ConfigValue)>, k: &str, v: Option<ConfigValue>) {
  if let Some(v) = v {
    out.push((k.into(), v));
  }
}
