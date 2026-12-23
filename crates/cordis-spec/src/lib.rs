#![forbid(unsafe_code)]

use hashbrown::{DefaultHashBuilder, HashTable};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::fmt::{self, Write as _};
use std::hash::BuildHasher;
use std::ops::Deref;

pub mod value {
  pub use crate::{ConfigObject, ConfigValue, PathSegment, deep_equal};
}
pub mod schema {
  #[doc(hidden)]
  pub const MAX_SCHEMA_DEPTH: usize = 128;
  pub use crate::{Field, ObjectBuilder, Schema, SchemaError, SchemaType};
}

#[derive(Debug, Clone, Default)]
pub struct ConfigObject {
  entries: Vec<(String, ConfigValue)>,
  index: HashTable<usize>,
  hasher: DefaultHashBuilder,
}
impl ConfigObject {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn as_slice(&self) -> &[(String, ConfigValue)] {
    &self.entries
  }
  pub fn into_entries(self) -> Vec<(String, ConfigValue)> {
    self.entries
  }
  #[inline]
  fn pos(&self, key: &str) -> Option<usize> {
    let hash = self.hasher.hash_one(key);
    self.index.find(hash, |&idx| self.entries[idx].0 == key).copied()
  }
  fn with_updates_and_appends(&self, updates: Option<Vec<Option<ConfigValue>>>, appends: Vec<(String, ConfigValue)>) -> Self {
    let mut entries = Vec::with_capacity(self.entries.len() + appends.len());
    match updates {
      Some(slots) => entries.extend(self.entries.iter().zip(slots).map(|((k, v), upd)| (k.clone(), upd.unwrap_or_else(|| v.clone())))),
      None => entries.extend_from_slice(&self.entries),
    }
    let hasher = self.hasher.clone();
    let mut index = self.index.clone();
    if !appends.is_empty() {
      index.reserve(appends.len(), |&idx| hasher.hash_one(&entries[idx].0));
      for (k, v) in appends {
        let hash = hasher.hash_one(&k);
        let pos = entries.len();
        entries.push((k, v));
        index.insert_unique(hash, pos, |&idx| hasher.hash_one(&entries[idx].0));
      }
    }
    Self { entries, index, hasher }
  }
  pub fn get(&self, key: &str) -> Option<&ConfigValue> {
    self.pos(key).map(|p| &self.entries[p].1)
  }
  pub fn get_mut(&mut self, key: &str) -> Option<&mut ConfigValue> {
    self.pos(key).map(|p| &mut self.entries[p].1)
  }
  pub fn contains_key(&self, key: &str) -> bool {
    self.pos(key).is_some()
  }
  pub fn from_entries(mut entries: Vec<(String, ConfigValue)>) -> Self {
    let hasher = DefaultHashBuilder::default();
    let mut index: HashTable<usize> = HashTable::with_capacity(entries.len());
    let mut len = 0;
    for i in 0..entries.len() {
      let hash = hasher.hash_one(&entries[i].0);
      if let Some(&pos) = index.find(hash, |&idx| entries[idx].0 == entries[i].0) {
        entries.swap(pos, i);
      } else {
        if len != i {
          entries.swap(len, i);
        }
        index.insert_unique(hash, len, |&idx| hasher.hash_one(&entries[idx].0));
        len += 1;
      }
    }
    entries.truncate(len);
    Self { entries, index, hasher }
  }
  pub fn insert(&mut self, key: impl Into<String>, value: ConfigValue) {
    let key = key.into();
    let hash = self.hasher.hash_one(&key);
    if let Some(&pos) = self.index.find(hash, |&idx| self.entries[idx].0 == key) {
      self.entries[pos].1 = value;
      return;
    }
    let pos = self.entries.len();
    self.entries.push((key, value));
    self.index.insert_unique(hash, pos, |&idx| self.hasher.hash_one(&self.entries[idx].0));
  }
  pub fn remove(&mut self, key: &str) -> Option<ConfigValue> {
    let hash = self.hasher.hash_one(key);
    let entry = self.index.find_entry(hash, |&idx| self.entries[idx].0 == key).ok()?;
    let (idx, _) = entry.remove();
    let removed = self.entries.swap_remove(idx).1;
    if let Some((moved_key, _)) = self.entries.get(idx) {
      let moved_hash = self.hasher.hash_one(moved_key);
      let old_pos = self.entries.len();
      if let Some(slot) = self.index.find_mut(moved_hash, |&i| i == old_pos) {
        *slot = idx;
      }
    }
    Some(removed)
  }
}
impl PartialEq for ConfigObject {
  fn eq(&self, other: &Self) -> bool {
    self.len() == other.len() && self.entries.iter().all(|(k, v)| other.get(k).is_some_and(|ov| deep_equal(v, ov)))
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

macro_rules! variant_access {
  (ref: $($fn:ident => $var:ident : $ret:ty),*; mut: $($mfn:ident => $mvar:ident : $mret:ty),*; fwd: $($f:ident($($p:tt)*) -> $r:ty { $b:expr })*) => {
    $(pub fn $fn(&self) -> Option<$ret> { match self { Self::$var(v) => Some(v), _ => None } })*
    $(pub fn $mfn(&mut self) -> Option<$mret> { match self { Self::$mvar(v) => Some(v), _ => None } })*
    $(pub fn $f($($p)*) -> $r { $b })*
  };
}

impl ConfigValue {
  pub fn kind(&self) -> &'static str {
    match self {
      Self::Null => "null",
      Self::Bool(_) => "boolean",
      Self::Int(_) | Self::Float(_) => "number",
      Self::String(_) => "string",
      Self::Array(_) => "array",
      Self::Object(_) => "object",
    }
  }
  pub fn object(entries: impl Into<ConfigObject>) -> Self {
    Self::Object(entries.into())
  }
  variant_access!(
    ref: as_object_ref => Object: &ConfigObject, as_array => Array: &[ConfigValue], as_str => String: &str;
    mut: as_object_mut => Object: &mut ConfigObject, as_array_mut => Array: &mut Vec<ConfigValue>;
    fwd:
      as_object(&self) -> Option<&[(String, ConfigValue)]> { self.as_object_ref().map(|o| &**o) }
      get(&self, key: &str) -> Option<&ConfigValue> { self.as_object_ref()?.get(key) }
      get_mut(&mut self, key: &str) -> Option<&mut ConfigValue> { self.as_object_mut()?.get_mut(key) }
      remove_field(&mut self, key: &str) -> Option<ConfigValue> { self.as_object_mut()?.remove(key) }
      has_field(&self, key: &str) -> bool { self.as_object_ref().is_some_and(|e| e.contains_key(key)) }
      spec_id(&self) -> Option<&str> { self.get("id").and_then(Self::as_str).filter(|s| !s.is_empty()) }
      spec_name(&self) -> Option<&str> { self.get("name").and_then(Self::as_str) }
      set_field(&mut self, key: impl Into<String>, value: ConfigValue) -> () { if let Some(e) = self.as_object_mut() { e.insert(key, value); } }
  );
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

pub fn deep_equal(a: &ConfigValue, b: &ConfigValue) -> bool {
  use ConfigValue as V;
  match (a, b) {
    (V::Null, V::Null) => true,
    (V::Bool(x), V::Bool(y)) => x == y,
    (V::Int(x), V::Int(y)) => x == y,
    (V::Float(x), V::Float(y)) => (x.is_nan() && y.is_nan()) || x == y,
    (V::Int(x), V::Float(y)) | (V::Float(y), V::Int(x)) => cmp_i64_f64(*x, *y) == Some(Ordering::Equal),
    (V::String(x), V::String(y)) => x == y,
    (V::Array(xs), V::Array(ys)) => xs.len() == ys.len() && xs.iter().zip(ys).all(|(x, y)| deep_equal(x, y)),
    (V::Object(xs), V::Object(ys)) => xs == ys,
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
  pub fn new(schema: SchemaType, required: bool) -> Self {
    Self { schema, required, default: None, description: None }
  }
  pub fn with_default(mut self, default: ConfigValue) -> Self {
    self.default = Some(default);
    self
  }
  pub fn with_description(mut self, description: impl Into<String>) -> Self {
    self.description = Some(description.into());
    self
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
  fn last_field(&mut self) -> Option<&mut Field> {
    self.last.as_deref().and_then(|k| self.fields.get_mut(k))
  }
  pub fn field(mut self, name: &str, schema: SchemaType, required: bool) -> Self {
    self.fields.insert(name.into(), Field::new(schema, required));
    self.last = Some(name.into());
    self
  }
  pub fn field_with_default(self, name: &str, schema: SchemaType, default: ConfigValue) -> Self {
    self.field(name, schema, false).with_default(default)
  }
  pub fn with_default(mut self, default: ConfigValue) -> Self {
    if let Some(f) = self.last_field() {
      f.default = Some(default);
    }
    self
  }
  pub fn with_description(mut self, description: impl Into<String>) -> Self {
    if let Some(f) = self.last_field() {
      f.description = Some(description.into());
    }
    self
  }
  pub fn lenient(mut self) -> Self {
    self.strict = false;
    self
  }
  pub fn build(self) -> SchemaType {
    SchemaType::Object { fields: self.fields, strict: self.strict }
  }
}

pub trait Schema {
  fn schema() -> SchemaType;
}
macro_rules! impl_schemas {
  (prim: { $($t:ty => $e:expr;)* } maps: $($m:ident),*; sints: $($s:ty),*; uints: $($u:ty),*) => {
    $(impl Schema for $t { fn schema() -> SchemaType { $e } })*
    $(impl<T: Schema> Schema for $m<String, T> { fn schema() -> SchemaType { SchemaType::Map { values: Box::new(T::schema()) } } })*
    $(impl Schema for $s { fn schema() -> SchemaType { SchemaType::Integer { min: Some(<$s>::MIN as i64), max: Some(<$s>::MAX as i64) } } })*
    $(impl Schema for $u { fn schema() -> SchemaType { SchemaType::Integer { min: Some(0), max: Some(<$u>::MAX as i64) } } })*
    impl<T: Schema> Schema for Option<T> { fn schema() -> SchemaType { SchemaType::Optional { inner: Box::new(T::schema()) } } }
    impl<T: Schema> Schema for Vec<T> { fn schema() -> SchemaType { SchemaType::Array { items: Box::new(T::schema()), max_items: None } } }
  };
}
impl_schemas! {
  prim: {
    () => SchemaType::Union { variants: vec![SchemaType::Null, SchemaType::Object { fields: BTreeMap::new(), strict: true }] };
    bool => SchemaType::Boolean;
    String => SchemaType::String { min_len: None, max_len: None, one_of: None };
    ConfigValue => SchemaType::Any;
    f32 => SchemaType::Number { min: None, max: None, integer: false };
    f64 => SchemaType::Number { min: None, max: None, integer: false };
    u64 => SchemaType::Integer { min: Some(0), max: Some(i64::MAX) };
    usize => SchemaType::Integer { min: Some(0), max: Some(i64::try_from(usize::MAX).unwrap_or(i64::MAX)) };
  }
  maps: BTreeMap, HashMap;
  sints: i8, i16, i32, i64, isize;
  uints: u8, u16, u32
}

#[derive(Clone, Copy)]
enum PathSeg<'a> {
  Field(&'a str),
  Index(usize),
}

struct Ctx<'a> {
  root: &'a str,
  segs: Vec<PathSeg<'a>>,
  errs: Vec<SchemaError>,
  stop: bool,
  probe: bool,
  failed: bool,
}
impl<'a> Ctx<'a> {
  fn new(root: &'a str, stop: bool) -> Self {
    Self { root, segs: Vec::new(), errs: Vec::new(), stop, probe: false, failed: false }
  }
  fn probe() -> Self {
    Self { root: "", segs: Vec::new(), errs: Vec::new(), stop: true, probe: true, failed: false }
  }
  fn done(&self) -> bool {
    self.stop && self.failed
  }
  fn format_path(&self) -> String {
    let cap = self.segs.iter().fold(self.root.len(), |n, s| {
      n + match s {
        PathSeg::Field(k) => 1 + k.len(),
        PathSeg::Index(_) => 8,
      }
    });
    let mut out = String::with_capacity(cap);
    out.push_str(self.root);
    for &seg in &self.segs {
      match seg {
        PathSeg::Field(k) => {
          out.push('.');
          out.push_str(k);
        }
        PathSeg::Index(i) => {
          let _ = write!(out, "[{i}]");
        }
      }
    }
    out
  }
  fn fail(&mut self, message: impl FnOnce() -> String) -> bool {
    self.failed = true;
    if !self.probe {
      self.errs.push(SchemaError { path: self.format_path(), message: message() });
    }
    self.stop
  }
  fn at<R>(&mut self, seg: PathSeg<'a>, f: impl FnOnce(&mut Self) -> R) -> R {
    if self.probe {
      return f(self);
    }
    self.segs.push(seg);
    let r = f(self);
    self.segs.pop();
    r
  }
}

#[derive(Debug, Clone, Copy)]
enum NumericBound {
  Int(i64),
  Float(f64),
}
impl fmt::Display for NumericBound {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Int(i) => write!(f, "{i}"),
      Self::Float(v) => write!(f, "{v}"),
    }
  }
}
impl NumericBound {
  #[inline]
  fn cmp_int(self, i: i64) -> Option<Ordering> {
    match self {
      Self::Int(b) => Some(i.cmp(&b)),
      Self::Float(b) => cmp_i64_f64(i, b),
    }
  }
  #[inline]
  fn cmp_float(self, f: f64) -> Option<Ordering> {
    match self {
      Self::Int(b) => cmp_i64_f64(b, f).map(Ordering::reverse),
      Self::Float(b) => f.partial_cmp(&b),
    }
  }
}

macro_rules! reject_if {
  ($c:expr, $cond:expr, $($arg:tt)+) => { if $cond && $c.fail(|| format!($($arg)+)) { return; } };
  ($c:expr, $opt:expr => |$m:ident| $cond:expr, $($arg:tt)+) => { if let Some($m) = $opt { reject_if!($c, $cond, $($arg)+); } };
}
fn check_int(i: i64, min: Option<NumericBound>, max: Option<NumericBound>, c: &mut Ctx<'_>) {
  reject_if!(c, min => |m| m.cmp_int(i) == Some(Ordering::Less), "{i} is below the minimum {m}");
  reject_if!(c, max => |m| m.cmp_int(i) == Some(Ordering::Greater), "{i} is above the maximum {m}");
}
fn check_float(f: f64, min: Option<NumericBound>, max: Option<NumericBound>, integer: bool, c: &mut Ctx<'_>) {
  if !f.is_finite() {
    c.fail(|| format!("expected finite number, got {f}"));
    return;
  }
  reject_if!(c, integer && f.fract() != 0.0, "expected integer, got {f}");
  reject_if!(c, min => |m| m.cmp_float(f) == Some(Ordering::Less), "{f} is below the minimum {m}");
  reject_if!(c, max => |m| m.cmp_float(f) == Some(Ordering::Greater), "{f} is above the maximum {m}");
}
fn check_str_len(s: &str, min_len: Option<usize>, max_len: Option<usize>, c: &mut Ctx<'_>) {
  if min_len.is_none() && max_len.is_none() {
    return;
  }
  let len = if s.is_ascii() { s.len() } else { s.chars().count() };
  reject_if!(c, min_len => |m| len < m, "string shorter than {m} chars");
  reject_if!(c, max_len => |m| len > m, "string longer than {m} chars");
}
fn eval_owned<'a, const RESOLVE: bool>(schema: &'a SchemaType, v: &'a ConfigValue, c: &mut Ctx<'a>, d: usize) -> Option<ConfigValue> {
  match eval::<RESOLVE>(schema, v, c, d + 1) {
    Cow::Owned(u) if RESOLVE && !c.failed => Some(u),
    _ => None,
  }
}

fn eval_cow_slice<'a, T: Clone, const RESOLVE: bool>(
  slice: &'a [T], item_schema: &'a SchemaType, c: &mut Ctx<'a>, d: usize, seg: impl Fn(usize, &'a T) -> PathSeg<'a>, value: impl Fn(&'a T) -> &'a ConfigValue, replace: impl Fn(&T, ConfigValue) -> T,
) -> Option<Vec<T>> {
  let mut out: Option<Vec<T>> = None;
  for (i, entry) in slice.iter().enumerate() {
    let updated = c.at(seg(i, entry), |c| eval_owned::<RESOLVE>(item_schema, value(entry), c, d));
    if c.done() {
      return None;
    }
    if RESOLVE && !c.failed {
      if let Some(vec) = &mut out {
        vec.push(updated.map_or_else(|| entry.clone(), |u| replace(entry, u)));
      } else if let Some(u) = updated {
        let mut vec = Vec::with_capacity(slice.len());
        vec.extend_from_slice(&slice[..i]);
        vec.push(replace(entry, u));
        out = Some(vec);
      }
    }
  }
  (RESOLVE && !c.failed).then_some(out).flatten()
}

fn eval<'a, const RESOLVE: bool>(schema: &'a SchemaType, val: &'a ConfigValue, c: &mut Ctx<'a>, d: usize) -> Cow<'a, ConfigValue> {
  use ConfigValue as V;
  if c.done() {
    return Cow::Borrowed(val);
  }
  if d >= schema::MAX_SCHEMA_DEPTH {
    c.fail(|| format!("schema validation nesting depth exceeded (limit: {})", schema::MAX_SCHEMA_DEPTH));
    return Cow::Borrowed(val);
  }
  match (schema, val) {
    (SchemaType::Any, _) | (SchemaType::Null, V::Null) | (SchemaType::Boolean, V::Bool(_)) | (SchemaType::Optional { .. }, V::Null) => {}
    (SchemaType::Number { min, max, .. }, V::Int(i)) => check_int(*i, min.map(NumericBound::Float), max.map(NumericBound::Float), c),
    (SchemaType::Number { min, max, integer }, V::Float(f)) => check_float(*f, min.map(NumericBound::Float), max.map(NumericBound::Float), *integer, c),
    (SchemaType::Integer { min, max }, V::Int(i)) => check_int(*i, min.map(NumericBound::Int), max.map(NumericBound::Int), c),
    (SchemaType::Integer { min, max }, V::Float(f)) => check_float(*f, min.map(NumericBound::Int), max.map(NumericBound::Int), true, c),
    (SchemaType::String { min_len, max_len, one_of }, V::String(s)) => {
      check_str_len(s, *min_len, *max_len, c);
      if !c.done()
        && let Some(a) = one_of
        && !a.iter().any(|x| x == s)
      {
        c.fail(|| format!("value must be one of {a:?}"));
      }
    }
    (SchemaType::Array { items, max_items }, V::Array(arr)) => {
      if let Some(m) = max_items
        && arr.len() > *m
        && c.fail(|| format!("more than {m} items"))
      {
        return Cow::Borrowed(val);
      }
      if let Some(a) = eval_cow_slice::<_, RESOLVE>(arr, items, c, d, |i, _| PathSeg::Index(i), |v| v, |_, u| u) {
        return Cow::Owned(V::Array(a));
      }
    }
    (SchemaType::Object { fields, strict }, V::Object(entries)) => {
      let mut matched = 0usize;
      let mut updates: Option<Vec<Option<ConfigValue>>> = None;
      let mut appends: Vec<(String, ConfigValue)> = Vec::new();
      for (k, f) in fields {
        match entries.pos(k) {
          Some(pos) => {
            matched += 1;
            let updated = c.at(PathSeg::Field(k), |c| eval_owned::<RESOLVE>(&f.schema, &entries[pos].1, c, d));
            if c.done() {
              return Cow::Borrowed(val);
            }
            if let Some(u) = updated {
              updates.get_or_insert_with(|| vec![None; entries.len()])[pos] = Some(u);
            }
          }
          None => {
            if RESOLVE && let Some(def) = &f.default {
              let inserted = c.at(PathSeg::Field(k), |c| {
                let res = eval::<true>(&f.schema, def, c, d + 1);
                (!c.failed).then(|| res.into_owned())
              });
              if c.done() {
                return Cow::Borrowed(val);
              }
              if let Some(u) = inserted {
                appends.push((k.clone(), u));
              }
            } else if f.required && c.fail(|| format!("missing required field \"{k}\"")) {
              return Cow::Borrowed(val);
            }
          }
        }
      }
      if *strict && matched != entries.len() {
        for (u, _) in entries {
          if !fields.contains_key(u) && c.fail(|| format!("unknown field \"{u}\"")) {
            return Cow::Borrowed(val);
          }
        }
      }
      if RESOLVE && !c.failed && (updates.is_some() || !appends.is_empty()) {
        return Cow::Owned(V::Object(entries.with_updates_and_appends(updates, appends)));
      }
    }
    (SchemaType::Map { values }, V::Object(entries)) => {
      if let Some(e) = eval_cow_slice::<_, RESOLVE>(entries.as_slice(), values, c, d, |_, (k, _)| PathSeg::Field(k.as_str()), |(_, v)| v, |(k, _), u| (k.clone(), u)) {
        return Cow::Owned(V::Object(ConfigObject { entries: e, index: entries.index.clone(), hasher: entries.hasher.clone() }));
      }
    }
    (SchemaType::Optional { inner }, v) => return eval::<RESOLVE>(inner, v, c, d + 1),
    (SchemaType::Union { variants }, v) => {
      for var in variants {
        if !var.may_match(v, d + 1) {
          continue;
        }
        let mut vc = Ctx::probe();
        let cand = eval::<RESOLVE>(var, v, &mut vc, d + 1);
        if !vc.failed {
          return cand;
        }
      }
      if c.probe {
        c.failed = true;
        return Cow::Borrowed(val);
      }
      let base = c.format_path();
      let mut reasons = Vec::with_capacity(variants.len());
      for var in variants {
        let mut vc = Ctx::new(&base, true);
        eval::<false>(var, v, &mut vc, d + 1);
        if RESOLVE && !vc.failed {
          eval::<true>(var, v, &mut vc, d + 1);
        }
        if let Some(e0) = vc.errs.pop() {
          reasons.push(if e0.path == base { e0.message } else { format!("{}: {}", e0.path, e0.message) });
        }
      }
      let s = if reasons.is_empty() { String::new() } else { format!(" ({})", reasons.join("; ")) };
      c.fail(|| format!("no union variant matched a {}{s}", v.kind()));
    }
    (_, got) => {
      c.fail(|| format!("expected {}, got {}", schema.name(), got.kind()));
    }
  }
  Cow::Borrowed(val)
}

const JSON_SCHEMA_DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";

impl SchemaType {
  pub fn object() -> ObjectBuilder {
    ObjectBuilder { fields: BTreeMap::new(), strict: true, last: None }
  }
  pub fn name(&self) -> &'static str {
    match self {
      Self::Any => "any",
      Self::Null => "null",
      Self::Boolean => "boolean",
      Self::Number { .. } | Self::Integer { .. } => "number",
      Self::String { .. } => "string",
      Self::Array { .. } => "array",
      Self::Object { .. } => "object",
      Self::Union { .. } => "union",
      Self::Optional { .. } => "optional",
      Self::Map { .. } => "map",
    }
  }
  fn may_match(&self, val: &ConfigValue, d: usize) -> bool {
    use ConfigValue as V;
    if d >= schema::MAX_SCHEMA_DEPTH {
      return false;
    }
    match self {
      Self::Any => true,
      Self::Null => matches!(val, V::Null),
      Self::Boolean => matches!(val, V::Bool(_)),
      Self::Number { .. } | Self::Integer { .. } => matches!(val, V::Int(_) | V::Float(_)),
      Self::String { .. } => matches!(val, V::String(_)),
      Self::Array { max_items, .. } => matches!(val, V::Array(a) if max_items.is_none_or(|m| a.len() <= m)),
      Self::Map { .. } => matches!(val, V::Object(_)),
      Self::Optional { inner } => matches!(val, V::Null) || inner.may_match(val, d + 1),
      Self::Union { variants } => variants.iter().any(|v| v.may_match(val, d + 1)),
      Self::Object { fields, strict } => {
        let V::Object(entries) = val else { return false };
        if *strict && entries.len() > fields.len() {
          return false;
        }
        if fields.iter().any(|(k, f)| f.required && f.default.is_none() && !entries.contains_key(k.as_str())) {
          return false;
        }
        !*strict || entries.iter().all(|(u, _)| fields.contains_key(u))
      }
    }
  }
  pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> {
    let mut c = Ctx::new("$", true);
    eval::<false>(self, value, &mut c, 0);
    c.errs.into_iter().next().map_or(Ok(()), Err)
  }
  pub fn validate_all(&self, value: &ConfigValue) -> Result<(), Vec<SchemaError>> {
    self.validate_all_at(value, "$")
  }
  pub fn validate_all_at(&self, value: &ConfigValue, path: &str) -> Result<(), Vec<SchemaError>> {
    let mut c = Ctx::new(path, false);
    eval::<false>(self, value, &mut c, 0);
    (!c.failed).then_some(()).ok_or(c.errs)
  }
  pub fn resolve(&self, value: &ConfigValue) -> Result<ConfigValue, Vec<SchemaError>> {
    let mut c = Ctx::new("$", false);
    let resolved = eval::<true>(self, value, &mut c, 0);
    (!c.failed).then(|| resolved.into_owned()).ok_or(c.errs)
  }
  pub fn to_json_schema(&self, title: Option<&str>, description: Option<&str>) -> ConfigValue {
    let mut entries = Vec::with_capacity(6);
    push_kv(&mut entries, "$schema", ConfigValue::String(JSON_SCHEMA_DRAFT_2020_12.into()));
    push_opt(&mut entries, "title", title.map(|s| ConfigValue::String(s.into())));
    push_opt(&mut entries, "description", description.map(|s| ConfigValue::String(s.into())));
    self.write_json_schema(0, &mut entries);
    ConfigValue::object(entries)
  }
  fn to_json_schema_node(&self, depth: usize) -> ConfigValue {
    let mut entries = Vec::new();
    self.write_json_schema(depth, &mut entries);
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
