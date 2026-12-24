#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::cell::Cell;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::fmt::{self, Write as _};
use std::ops::Deref;
use std::slice;

pub mod value {
  pub use crate::{ConfigObject, ConfigValue, PathSegment, deep_equal};
}
pub mod schema {
  #[doc(hidden)]
  pub const MAX_SCHEMA_DEPTH: usize = 128;
  pub use crate::{ArrayBuilder, Field, ObjectBuilder, SchemaError, SchemaType};
}

const OBJECT_INDEX_THRESHOLD: usize = 12;
const MAX_PREALLOC_CAPACITY: usize = 256;
const MAX_UNION_REASONS: usize = 8;
const I64_MIN_F64: f64 = i64::MIN as f64;

thread_local! { static SERDE_DEPTH: Cell<usize> = const { Cell::new(0) }; }

macro_rules! fns { ($($i:item)+) => { $($i)+ }; }
macro_rules! guarded_mod {
  ($($m:ident => $k:literal, $st:ty, $dt:ty, $de:ident;)+) => {
    $(mod $m {
      use super::*;
      pub fn serialize<S: serde::Serializer>(v: &$st, s: S) -> Result<S::Ok, S::Error> { ser_guarded($k, v, s) }
      pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<$dt, D::Error> { $de($k, d) }
    })+
  };
}
guarded_mod! {
  guarded_val_seq => "config value", [ConfigValue], Vec<ConfigValue>, de_guarded_seq;
  guarded_schema_box => "schema", SchemaType, Box<SchemaType>, de_guarded;
  guarded_schema_seq => "schema", [SchemaType], Vec<SchemaType>, de_guarded_seq;
  guarded_schema_map => "schema", BTreeMap<String, Field>, BTreeMap<String, Field>, de_guarded;
}

struct DepthGuard;
impl DepthGuard {
  fn enter<E>(kind: &str, err: impl FnOnce(String) -> E) -> Result<Self, E> {
    if SERDE_DEPTH.with(|d| (d.get() < schema::MAX_SCHEMA_DEPTH).then(|| d.set(d.get() + 1)).is_some()) {
      Ok(Self)
    } else {
      Err(err(format!("{kind} nesting depth exceeded (limit: {})", schema::MAX_SCHEMA_DEPTH)))
    }
  }
}
impl Drop for DepthGuard {
  fn drop(&mut self) {
    SERDE_DEPTH.with(|d| d.set(d.get() - 1));
  }
}

fns! {
  fn ser_guarded<T: Serialize + ?Sized, S: serde::Serializer>(kind: &str, v: &T, s: S) -> Result<S::Ok, S::Error> { let _g = DepthGuard::enter(kind, serde::ser::Error::custom)?; v.serialize(s) }
  fn de_guarded<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(kind: &str, d: D) -> Result<T, D::Error> { let _g = DepthGuard::enter(kind, serde::de::Error::custom)?; T::deserialize(d) }
  fn de_guarded_seq<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(kind: &str, d: D) -> Result<Vec<T>, D::Error> { de_seq_with(kind, Vec::with_capacity, Vec::push, d) }
  fn is_whole_f64(f: f64) -> bool { !(I64_MIN_F64..-I64_MIN_F64).contains(&f) || (f as i64) as f64 == f }
  pub fn deep_equal(a: &ConfigValue, b: &ConfigValue) -> bool { eq_flat(a, b).unwrap_or_else(|| { let mut st = Vec::new(); eq_container(a, b, &mut st) && eq_stack(st) }) }
  fn eq_step<'a>(a: &'a ConfigValue, b: &'a ConfigValue, st: &mut Vec<(&'a ConfigValue, &'a ConfigValue)>) -> bool { eq_flat(a, b).unwrap_or_else(|| { st.push((a, b)); true }) }
  fn eq_stack<'a>(mut stack: Vec<(&'a ConfigValue, &'a ConfigValue)>) -> bool { while let Some((a, b)) = stack.pop() { if !eq_container(a, b, &mut stack) { return false; } } true }
  fn val_bit(v: &ConfigValue) -> u8 { match v { ConfigValue::Null => 1, ConfigValue::Bool(_) => 2, ConfigValue::Int(_) | ConfigValue::Float(_) => 4, ConfigValue::String(_) => 8, ConfigValue::Array(_) => 16, ConfigValue::Object(_) => 32 } }
  #[inline] fn fail<T, const SILENT: bool>(ctx: &EvalCtx<'_>, msg: impl FnOnce() -> String) -> Result<T, SchemaError> { Err(if SILENT { SchemaError { path: String::new(), message: String::new() } } else { SchemaError { path: format_path(&ctx.segs, ctx.base_len), message: msg() } }) }
  fn num_str(v: &ConfigValue) -> String { match v { ConfigValue::Int(i) => i.to_string(), ConfigValue::Float(f) => f.to_string(), _ => String::new() } }
  fn push_opt(out: &mut Vec<(String, ConfigValue)>, k: &str, v: Option<ConfigValue>) { if let Some(v) = v { out.push((k.into(), v)); } }
  fn cow_push<T: Clone>(out: &mut Option<Vec<T>>, prefix: &[T], i: usize, val: T) { if let Some(v) = out { v.push(val); } else { let mut v = Vec::with_capacity(prefix.len()); v.extend_from_slice(&prefix[..i]); v.push(val); *out = Some(v); } }
  fn format_path(segs: &[Seg<'_>], from: usize) -> String { let mut out = String::from("$"); for s in &segs[from.min(segs.len())..] { let _ = match s { Seg::Field(k) => write!(out, ".{k}"), Seg::Index(i) => write!(out, "[{i}]") }; } out }
  fn eval_at<'a, const RESOLVE: bool, const SILENT: bool>(seg: Seg<'a>, schema: &'a SchemaType, val: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize) -> Result<Cow<'a, ConfigValue>, SchemaError> {
    if SILENT { return eval::<RESOLVE, true>(schema, val, ctx, d); } ctx.segs.push(seg); let res = eval::<RESOLVE, false>(schema, val, ctx, d); ctx.segs.pop(); res
  }
  fn eval_isolated<'a, const RESOLVE: bool>(var: &'a SchemaType, v: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize) -> Result<Cow<'a, ConfigValue>, SchemaError> {
    let (sl, sb) = (ctx.segs.len(), ctx.base_len); ctx.base_len = sl; let res = eval::<RESOLVE, false>(var, v, ctx, d + 1); ctx.segs.truncate(sl); ctx.base_len = sb; res
  }
}

fn de_seq_with<'de, T: Deserialize<'de>, Out, D: serde::Deserializer<'de>>(kind: &str, init: impl FnOnce(usize) -> Out, push: impl FnMut(&mut Out, T), d: D) -> Result<Out, D::Error> {
  struct V<T, Out, I, P>(I, P, std::marker::PhantomData<(T, Out)>);
  impl<'de, T: Deserialize<'de>, Out, I: FnOnce(usize) -> Out, P: FnMut(&mut Out, T)> serde::de::Visitor<'de> for V<T, Out, I, P> {
    type Value = Out;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.write_str("sequence")
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(mut self, mut seq: A) -> Result<Out, A::Error> {
      let mut out = (self.0)(seq.size_hint().unwrap_or(0).min(MAX_PREALLOC_CAPACITY));
      while let Some(v) = seq.next_element()? {
        (self.1)(&mut out, v);
      }
      Ok(out)
    }
  }
  let _g = DepthGuard::enter(kind, serde::de::Error::custom)?;
  d.deserialize_seq(V(init, push, std::marker::PhantomData))
}

#[derive(Debug, Clone, Default)]
pub struct ConfigObject {
  entries: Vec<(String, ConfigValue)>,
  index: Option<HashMap<String, usize>>,
}
impl ConfigObject {
  fns! {
    pub fn new() -> Self { Self::default() }
    pub fn with_capacity(cap: usize) -> Self { Self { entries: Vec::with_capacity(cap), index: (cap > OBJECT_INDEX_THRESHOLD).then(|| HashMap::with_capacity(cap)) } }
    pub fn as_slice(&self) -> &[(String, ConfigValue)] { &self.entries }
    fn pos(&self, key: &str) -> Option<usize> { match &self.index { None => self.entries.iter().position(|(k, _)| k == key), Some(ix) => ix.get(key).copied() } }
    pub fn get(&self, key: &str) -> Option<&ConfigValue> { self.pos(key).map(|i| &self.entries[i].1) }
    pub fn get_mut(&mut self, key: &str) -> Option<&mut ConfigValue> { self.pos(key).map(|i| &mut self.entries[i].1) }
    pub fn contains_key(&self, key: &str) -> bool { self.pos(key).is_some() }
    fn build_index(entries: &[(String, ConfigValue)]) -> HashMap<String, usize> { entries.iter().enumerate().map(|(i, (k, _))| (k.clone(), i)).collect() }
    fn from_unique_entries(entries: Vec<(String, ConfigValue)>) -> Self { Self { index: (entries.len() > OBJECT_INDEX_THRESHOLD).then(|| Self::build_index(&entries)), entries } }
    pub fn from_entries(entries: Vec<(String, ConfigValue)>) -> Self { let mut m = Self::with_capacity(entries.len()); entries.into_iter().for_each(|(k, v)| m.insert(k, v)); if m.entries.len() <= OBJECT_INDEX_THRESHOLD { m.index = None; } m }
  }
  pub fn insert(&mut self, key: impl Into<String>, value: ConfigValue) {
    let key = key.into();
    if let Some(pos) = self.pos(&key) {
      self.entries[pos].1 = value;
      return;
    }
    let idx = self.entries.len();
    if let Some(ix) = &mut self.index {
      ix.insert(key.clone(), idx);
    }
    self.entries.push((key, value));
    if self.index.is_none() && self.entries.len() > OBJECT_INDEX_THRESHOLD {
      self.index = Some(Self::build_index(&self.entries));
    }
  }
  pub fn remove(&mut self, key: &str) -> Option<ConfigValue> {
    let idx = self.pos(key)?;
    let removed = self.entries.swap_remove(idx).1;
    if self.entries.len() <= OBJECT_INDEX_THRESHOLD {
      self.index = None;
    } else if let Some(ix) = &mut self.index {
      ix.remove(key);
      if idx < self.entries.len() {
        ix.insert(self.entries[idx].0.clone(), idx);
      }
    }
    Some(removed)
  }
}
fns! {
  impl Deref for ConfigObject { type Target = [(String, ConfigValue)]; fn deref(&self) -> &Self::Target { &self.entries } }
  impl From<Vec<(String, ConfigValue)>> for ConfigObject { fn from(e: Vec<(String, ConfigValue)>) -> Self { Self::from_entries(e) } }
  impl<'a> IntoIterator for &'a ConfigObject { type Item = &'a (String, ConfigValue); type IntoIter = slice::Iter<'a, (String, ConfigValue)>; fn into_iter(self) -> Self::IntoIter { self.entries.iter() } }
  impl Serialize for ConfigObject { fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { ser_guarded("config value", &self.entries, s) } }
  impl<'de> Deserialize<'de> for ConfigObject { fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let mut m = de_seq_with("config value", Self::with_capacity, |o, (k, v): (String, ConfigValue)| o.insert(k, v), d)?; if m.entries.len() <= OBJECT_INDEX_THRESHOLD { m.index = None; } Ok(m) } }
  impl PartialEq for ConfigObject { fn eq(&self, other: &Self) -> bool { let mut st = Vec::new(); self.len() == other.len() && self.entries.iter().all(|(k, v)| other.get(k).is_some_and(|ov| eq_step(v, ov, &mut st))) && eq_stack(st) } }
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
  Array(#[serde(with = "guarded_val_seq")] Vec<ConfigValue>),
  Object(ConfigObject),
}
impl PartialEq for ConfigValue {
  fn eq(&self, other: &Self) -> bool {
    deep_equal(self, other)
  }
}
macro_rules! cv_accessors {
  ($($m:ident(&self) -> Option<$t:ty> => $p:pat => $e:expr;)+) => { $(pub fn $m(&self) -> Option<$t> { match self { $p => Some($e), _ => None } })+ };
  (mut $($m:ident(&mut self) -> Option<$t:ty> => $p:pat => $e:expr;)+) => { $(pub fn $m(&mut self) -> Option<$t> { match self { $p => Some($e), _ => None } })+ };
}
impl ConfigValue {
  fns! {
    pub fn object(entries: impl Into<ConfigObject>) -> Self { Self::Object(entries.into()) }
    pub fn is_null(&self) -> bool { matches!(self, Self::Null) }
    pub fn as_f64(&self) -> Option<f64> { match *self { Self::Float(v) => Some(v), Self::Int(v) => Some(v as f64), _ => None } }
    pub fn get(&self, key: &str) -> Option<&ConfigValue> { self.as_object_ref()?.get(key) }
    pub fn get_mut(&mut self, key: &str) -> Option<&mut ConfigValue> { self.as_object_mut()?.get_mut(key) }
    pub fn spec_id(&self) -> Option<&str> { self.get("id").and_then(Self::as_str).filter(|s| !s.is_empty()) }
    pub fn spec_name(&self) -> Option<&str> { self.get("name").and_then(Self::as_str) }
    pub fn set_field(&mut self, key: impl Into<String>, value: ConfigValue) { if let Some(e) = self.as_object_mut() { e.insert(key, value); } }
    pub fn kind(&self) -> &'static str { match self { Self::Null => "null", Self::Bool(_) => "boolean", Self::Int(_) | Self::Float(_) => "number", Self::String(_) => "string", Self::Array(_) => "array", Self::Object(_) => "object" } }
    pub fn get_path(&self, path: &[PathSegment]) -> Option<&ConfigValue> { path.iter().try_fold(self, |cur, seg| match seg { PathSegment::Key(k) => cur.get(k), PathSegment::Index(i) => cur.as_array()?.get(*i) }) }
  }
  cv_accessors! {
    as_bool(&self) -> Option<bool> => Self::Bool(v) => *v;
    as_i64(&self) -> Option<i64> => Self::Int(v) => *v;
    as_object_ref(&self) -> Option<&ConfigObject> => Self::Object(v) => v;
    as_object(&self) -> Option<&[(String, ConfigValue)]> => Self::Object(v) => &**v;
    as_array(&self) -> Option<&[ConfigValue]> => Self::Array(v) => v;
    as_str(&self) -> Option<&str> => Self::String(v) => v;
  }
  cv_accessors! { mut as_object_mut(&mut self) -> Option<&mut ConfigObject> => Self::Object(v) => v; as_array_mut(&mut self) -> Option<&mut Vec<ConfigValue>> => Self::Array(v) => v; }
}

macro_rules! impl_from_cv { ($($t:ty => $v:ident $(.$m:ident())?),+ $(,)?) => { $(impl From<$t> for ConfigValue { fn from(v: $t) -> Self { Self::$v(v $(.$m())?) } })+ }; }
impl_from_cv!(bool => Bool, i64 => Int, f64 => Float, String => String, &str => String.into(), Vec<ConfigValue> => Array, ConfigObject => Object);

pub fn cmp_i64_f64(i: i64, f: f64) -> Option<Ordering> {
  if f.is_nan() {
    None
  } else if f < I64_MIN_F64 {
    Some(Ordering::Greater)
  } else if f >= -I64_MIN_F64 {
    Some(Ordering::Less)
  } else {
    let ti = f as i64;
    match i.cmp(&ti) {
      Ordering::Equal => 0.0_f64.partial_cmp(&(f - ti as f64)),
      ord => Some(ord),
    }
  }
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
fn eq_container<'a>(a: &'a ConfigValue, b: &'a ConfigValue, st: &mut Vec<(&'a ConfigValue, &'a ConfigValue)>) -> bool {
  match (a, b) {
    (ConfigValue::Array(x), ConfigValue::Array(y)) => x.iter().zip(y).all(|(a, b)| eq_step(a, b, st)),
    (ConfigValue::Object(x), ConfigValue::Object(y)) => x.entries.iter().all(|(k, v)| y.get(k).is_some_and(|ov| eq_step(v, ov, st))),
    _ => false,
  }
}
fn compute_kind_mask(s: &SchemaType, d: usize) -> u8 {
  if d >= schema::MAX_SCHEMA_DEPTH {
    return 63;
  }
  match s {
    SchemaType::Boolean => 2,
    SchemaType::Number { .. } | SchemaType::Integer { .. } => 4,
    SchemaType::String { .. } => 8,
    SchemaType::Array { .. } => 16,
    SchemaType::Object { .. } | SchemaType::Map { .. } => 32,
    SchemaType::Optional { inner } => 1 | compute_kind_mask(inner, d + 1),
    SchemaType::Union { variants } => variants.iter().fold(0u8, |acc, v| acc | compute_kind_mask(v, d + 1)),
  }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SchemaType {
  Boolean,
  Number {
    min: Option<f64>,
    max: Option<f64>,
    integer: bool,
  },
  String {
    min_len: Option<usize>,
    max_len: Option<usize>,
    one_of: Option<Vec<String>>,
  },
  Array {
    #[serde(with = "guarded_schema_box")]
    items: Box<SchemaType>,
    max_items: Option<usize>,
  },
  Object {
    #[serde(with = "guarded_schema_map")]
    fields: BTreeMap<String, Field>,
    strict: bool,
  },
  Union {
    #[serde(with = "guarded_schema_seq")]
    variants: Vec<SchemaType>,
  },
  Optional {
    #[serde(with = "guarded_schema_box")]
    inner: Box<SchemaType>,
  },
  Map {
    #[serde(with = "guarded_schema_box")]
    values: Box<SchemaType>,
  },
  Integer {
    min: Option<i64>,
    max: Option<i64>,
  },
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
  fns! {
    pub fn new(schema: SchemaType, required: bool) -> Self { Self { schema, required, default: None, description: None } }
    pub fn with_default(mut self, default: ConfigValue) -> Self { self.default = Some(default); self }
    pub fn with_description(mut self, description: impl Into<String>) -> Self { self.description = Some(description.into()); self }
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
pub struct ArrayBuilder {
  items: SchemaType,
  max_items: Option<usize>,
}
impl ArrayBuilder {
  fns! {
    pub fn max_items(mut self, max: usize) -> Self { self.max_items = Some(max); self }
    pub fn build(self) -> SchemaType { SchemaType::Array { items: Box::new(self.items), max_items: self.max_items } }
  }
}

#[derive(Debug, Clone)]
pub struct ObjectBuilder {
  fields: BTreeMap<String, Field>,
  strict: bool,
  last: Option<String>,
}
impl ObjectBuilder {
  fns! {
    fn last_field(&mut self) -> Option<&mut Field> { self.last.as_deref().and_then(|k| self.fields.get_mut(k)) }
    pub fn field(mut self, name: &str, schema: SchemaType, required: bool) -> Self { self.fields.insert(name.into(), Field::new(schema, required)); self.last = Some(name.into()); self }
    pub fn required_field(self, name: &str, schema: SchemaType) -> Self { self.field(name, schema, true) }
    pub fn optional_field(self, name: &str, schema: SchemaType) -> Self { self.field(name, schema, false) }
    pub fn field_with_default(self, name: &str, schema: SchemaType, default: ConfigValue) -> Self { self.field(name, schema, false).with_default(default) }
    pub fn with_default(mut self, default: ConfigValue) -> Self { if let Some(f) = self.last_field() { f.default = Some(default); } self }
    pub fn with_description(mut self, description: impl Into<String>) -> Self { if let Some(f) = self.last_field() { f.description = Some(description.into()); } self }
    pub fn lenient(mut self) -> Self { self.strict = false; self }
    pub fn build(self) -> SchemaType { SchemaType::Object { fields: self.fields, strict: self.strict } }
  }
}

#[derive(Clone, Copy)]
enum Seg<'a> {
  Field(&'a str),
  Index(usize),
}
#[derive(Default)]
struct EvalCtx<'a> {
  segs: Vec<Seg<'a>>,
  base_len: usize,
}

fn check_number<'a, T: fmt::Display, const SILENT: bool>(
  val: &'a ConfigValue, min: Option<(Option<Ordering>, T)>, max: Option<(Option<Ordering>, T)>, integer: bool, ctx: &EvalCtx<'a>,
) -> Result<Cow<'a, ConfigValue>, SchemaError> {
  if let ConfigValue::Float(f) = *val {
    if !f.is_finite() {
      return fail::<_, SILENT>(ctx, || format!("expected finite number, got {f}"));
    } else if integer && !is_whole_f64(f) {
      return fail::<_, SILENT>(ctx, || format!("expected integer, got {f}"));
    } else if integer && !(I64_MIN_F64..-I64_MIN_F64).contains(&f) {
      return fail::<_, SILENT>(ctx, || format!("{f} is outside 64-bit signed integer range"));
    }
  }
  for (bound, bad, label, kind) in [(min, Ordering::Less, "below the minimum", "minimum"), (max, Ordering::Greater, "above the maximum", "maximum")] {
    if let Some((ord, m)) = bound {
      if ord == Some(bad) {
        return fail::<_, SILENT>(ctx, || format!("{} is {label} {m}", num_str(val)));
      } else if ord.is_none() {
        return fail::<_, SILENT>(ctx, || format!("invalid {kind} bound {m}"));
      }
    }
  }
  Ok(Cow::Borrowed(val))
}
fn eval_object<'a, const RESOLVE: bool, const SILENT: bool>(
  fields: &'a BTreeMap<String, Field>, strict: bool, entries: &'a ConfigObject, val: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize,
) -> Result<Cow<'a, ConfigValue>, SchemaError> {
  if strict && entries.len() > fields.len() && SILENT {
    return fail::<_, true>(ctx, String::new);
  }
  let (mut updates, mut appends, mut matched) = (Vec::new(), Vec::new(), 0usize);
  for (k, f) in fields {
    match if matched < entries.len() { entries.pos(k) } else { None } {
      Some(i) => {
        matched += 1;
        if let Cow::Owned(u) = eval_at::<RESOLVE, SILENT>(Seg::Field(k), &f.schema, &entries.entries[i].1, ctx, d + 1)?
          && RESOLVE
        {
          updates.push((i, u));
        }
      }
      None if RESOLVE && let Some(def) = &f.default => appends.push((k.as_str(), eval_at::<true, SILENT>(Seg::Field(k), &f.schema, def, ctx, d + 1)?.into_owned())),
      None if f.required => return fail::<_, SILENT>(ctx, || format!("missing required field \"{k}\"")),
      None => {}
    }
  }
  if strict && matched != entries.len() {
    for (u, _) in entries {
      if !fields.contains_key(u) {
        return fail::<_, SILENT>(ctx, || format!("unknown field \"{u}\""));
      }
    }
  }
  if SILENT || (updates.is_empty() && appends.is_empty()) {
    return Ok(Cow::Borrowed(val));
  }
  let mut out = Vec::with_capacity(entries.len() + appends.len());
  if updates.is_empty() {
    out.extend_from_slice(&entries.entries);
  } else {
    updates.sort_unstable_by_key(|(i, _)| *i);
    let mut upd = updates.into_iter().peekable();
    for (i, (k, v)) in entries.entries.iter().enumerate() {
      out.push((k.clone(), upd.next_if(|(idx, _)| *idx == i).map_or_else(|| v.clone(), |(_, u)| u)));
    }
  }
  out.extend(appends.into_iter().map(|(k, v)| (k.to_owned(), v)));
  Ok(Cow::Owned(ConfigValue::Object(ConfigObject::from_unique_entries(out))))
}
fn eval_union<'a, const RESOLVE: bool, const SILENT: bool>(variants: &'a [SchemaType], v: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize) -> Result<Cow<'a, ConfigValue>, SchemaError> {
  let vbit = val_bit(v);
  for var in variants {
    if (compute_kind_mask(var, d + 1) & vbit) != 0 && eval::<false, true>(var, v, ctx, d + 1).is_ok() {
      if !RESOLVE {
        return Ok(Cow::Borrowed(v));
      }
      if let Ok(resolved) = eval_isolated::<true>(var, v, ctx, d) {
        return Ok(resolved);
      }
    }
  }
  if SILENT {
    return fail::<_, true>(ctx, String::new);
  }
  let (mut base, count) = (None, variants.len().min(MAX_UNION_REASONS));
  let mut reasons = Vec::with_capacity(count);
  for var in variants.iter().take(count) {
    if (compute_kind_mask(var, d + 1) & vbit) == 0 {
      let (mut leaf, mut ld) = (var, d + 1);
      while let SchemaType::Optional { inner } = leaf
        && ld < schema::MAX_SCHEMA_DEPTH
      {
        (leaf, ld) = (inner, ld + 1);
      }
      reasons.push(format!("expected {}, got {}", leaf.name(), v.kind()));
    } else if let Err(e) = eval_isolated::<RESOLVE>(var, v, ctx, d) {
      reasons.push(if e.path == "$" { e.message } else { format!("{}{}: {}", base.get_or_insert_with(|| format_path(&ctx.segs, ctx.base_len)), &e.path[1..], e.message) });
    }
  }
  let s = if reasons.is_empty() {
    String::new()
  } else if variants.len() > MAX_UNION_REASONS {
    format!(" ({}; ... and {} more)", reasons.join("; "), variants.len() - MAX_UNION_REASONS)
  } else {
    format!(" ({})", reasons.join("; "))
  };
  fail::<_, false>(ctx, || format!("no union variant matched a {}{s}", v.kind()))
}
fn eval<'a, const RESOLVE: bool, const SILENT: bool>(schema: &'a SchemaType, val: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize) -> Result<Cow<'a, ConfigValue>, SchemaError> {
  use ConfigValue as V;
  if d >= schema::MAX_SCHEMA_DEPTH {
    return fail::<_, SILENT>(ctx, || format!("schema validation nesting depth exceeded (limit: {})", schema::MAX_SCHEMA_DEPTH));
  }
  match (schema, val) {
    (SchemaType::Boolean, V::Bool(_)) | (SchemaType::Optional { .. }, V::Null) => Ok(Cow::Borrowed(val)),
    (SchemaType::Number { min, max, integer }, V::Int(_) | V::Float(_)) => {
      let cmp = |b: f64| match *val {
        V::Int(i) => (cmp_i64_f64(i, b), b),
        V::Float(f) => (f.partial_cmp(&b), b),
        _ => (None, b),
      };
      check_number::<f64, SILENT>(val, min.map(cmp), max.map(cmp), *integer, ctx)
    }
    (SchemaType::Integer { min, max }, V::Int(_) | V::Float(_)) => {
      let cmp = |b: i64| match *val {
        V::Int(i) => (Some(i.cmp(&b)), b),
        V::Float(f) => (cmp_i64_f64(b, f).map(Ordering::reverse), b),
        _ => (None, b),
      };
      check_number::<i64, SILENT>(val, min.map(cmp), max.map(cmp), true, ctx)
    }
    (SchemaType::String { min_len, max_len, one_of }, V::String(s)) => {
      if min_len.is_some() || max_len.is_some_and(|m| s.len() > m) {
        let len = if s.is_ascii() || min_len.is_some_and(|m| s.len() < m) { s.len() } else { s.chars().count() };
        if let Some(m) = *min_len
          && len < m
        {
          return fail::<_, SILENT>(ctx, || format!("string shorter than {m} chars"));
        }
        if let Some(m) = *max_len
          && len > m
        {
          return fail::<_, SILENT>(ctx, || format!("string longer than {m} chars"));
        }
      }
      if let Some(a) = one_of
        && !a.iter().any(|x| x == s)
      {
        return fail::<_, SILENT>(ctx, || format!("value must be one of {a:?}"));
      }
      Ok(Cow::Borrowed(val))
    }
    (SchemaType::Array { items, max_items }, V::Array(arr)) => {
      if let Some(m) = *max_items
        && arr.len() > m
      {
        return fail::<_, SILENT>(ctx, || format!("more than {m} items"));
      }
      let mut out: Option<Vec<ConfigValue>> = None;
      for (i, item) in arr.iter().enumerate() {
        let res = eval_at::<RESOLVE, SILENT>(Seg::Index(i), items, item, ctx, d + 1)?;
        if RESOLVE && (out.is_some() || matches!(res, Cow::Owned(_))) {
          cow_push(&mut out, arr, i, res.into_owned());
        }
      }
      Ok(out.map_or(Cow::Borrowed(val), |a| Cow::Owned(V::Array(a))))
    }
    (SchemaType::Object { fields, strict }, V::Object(entries)) => eval_object::<RESOLVE, SILENT>(fields, *strict, entries, val, ctx, d),
    (SchemaType::Map { values }, V::Object(entries)) => {
      let mut out: Option<Vec<(String, ConfigValue)>> = None;
      for (i, (k, v)) in entries.iter().enumerate() {
        let res = eval_at::<RESOLVE, SILENT>(Seg::Field(k), values, v, ctx, d + 1)?;
        if RESOLVE && (out.is_some() || matches!(res, Cow::Owned(_))) {
          cow_push(&mut out, entries, i, (k.clone(), res.into_owned()));
        }
      }
      Ok(out.map_or(Cow::Borrowed(val), |e| Cow::Owned(V::Object(ConfigObject::from_unique_entries(e)))))
    }
    (SchemaType::Optional { inner }, v) => eval::<RESOLVE, SILENT>(inner, v, ctx, d + 1),
    (SchemaType::Union { variants }, v) => eval_union::<RESOLVE, SILENT>(variants, v, ctx, d),
    (_, got) => fail::<_, SILENT>(ctx, || format!("expected {}, got {}", schema.name(), got.kind())),
  }
}

impl SchemaType {
  fns! {
    pub const fn boolean() -> Self { Self::Boolean }
    pub const fn string() -> Self { Self::String { min_len: None, max_len: None, one_of: None } }
    pub const fn number() -> Self { Self::Number { min: None, max: None, integer: false } }
    pub const fn integer() -> Self { Self::Integer { min: None, max: None } }
    pub const fn integer_range(min: Option<i64>, max: Option<i64>) -> Self { Self::Integer { min, max } }
    pub const fn number_range(min: Option<f64>, max: Option<f64>) -> Self { Self::Number { min, max, integer: false } }
    pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> { eval::<false, false>(self, value, &mut EvalCtx::default(), 0).map(|_| ()) }
    pub fn resolve(&self, value: &ConfigValue) -> Result<ConfigValue, SchemaError> { eval::<true, false>(self, value, &mut EvalCtx::default(), 0).map(Cow::into_owned) }
    pub fn array(items: SchemaType) -> ArrayBuilder { ArrayBuilder { items, max_items: None } }
    pub fn map(values: SchemaType) -> Self { Self::Map { values: Box::new(values) } }
    pub fn object() -> ObjectBuilder { ObjectBuilder { fields: BTreeMap::new(), strict: true, last: None } }
    pub fn one_of(values: impl IntoIterator<Item = impl Into<String>>) -> Self { Self::String { min_len: None, max_len: None, one_of: Some(values.into_iter().map(Into::into).collect()) } }
    pub fn optional(self) -> Self { Self::Optional { inner: Box::new(self) } }
    pub fn union(variants: impl Into<Vec<SchemaType>>) -> Self { Self::Union { variants: variants.into() } }
    pub fn name(&self) -> &'static str { match self { Self::Boolean => "boolean", Self::Number { .. } | Self::Integer { .. } => "number", Self::String { .. } => "string", Self::Array { .. } => "array", Self::Object { .. } => "object", Self::Union { .. } => "union", Self::Optional { .. } => "optional", Self::Map { .. } => "map" } }
    pub fn to_json_schema(&self, title: Option<&str>, description: Option<&str>) -> ConfigValue {
      let mut e = vec![("$schema".into(), ConfigValue::String("https://json-schema.org/draft/2020-12/schema".into()))];
      push_opt(&mut e, "title", title.map(|s| ConfigValue::String(s.into())));
      push_opt(&mut e, "description", description.map(|s| ConfigValue::String(s.into())));
      self.write_json_schema(0, &mut e);
      ConfigValue::Object(ConfigObject::from_unique_entries(e))
    }
  }
  fn write_json_schema(&self, depth: usize, out: &mut Vec<(String, ConfigValue)>) {
    use ConfigValue as V;
    if depth >= schema::MAX_SCHEMA_DEPTH {
      return;
    }
    let (int_len, ty, obj) = (|n: usize| V::Int(i64::try_from(n).unwrap_or(i64::MAX)), |s: &str| V::String(s.into()), |e| V::Object(ConfigObject::from_unique_entries(e)));
    let node = |s: &Self| {
      let mut e = Vec::new();
      s.write_json_schema(depth + 1, &mut e);
      obj(e)
    };
    let type_name = match self {
      Self::Union { .. } | Self::Optional { .. } => None,
      Self::Number { integer: true, .. } | Self::Integer { .. } => Some("integer"),
      Self::Map { .. } => Some("object"),
      _ => Some(self.name()),
    };
    push_opt(out, "type", type_name.map(ty));
    match self {
      Self::Boolean => {}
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
          props.push((name.clone(), obj(prop)));
          if field.required {
            req.push(V::String(name.clone()));
          }
        }
        out.push(("properties".into(), obj(props)));
        push_opt(out, "required", (!req.is_empty()).then_some(V::Array(req)));
        push_opt(out, "additionalProperties", (*strict).then_some(V::Bool(false)));
      }
      Self::Union { variants } => out.push(("anyOf".into(), V::Array(variants.iter().map(node).collect()))),
      Self::Optional { inner } => out.push(("anyOf".into(), V::Array(vec![node(inner), obj(vec![("type".into(), ty("null"))])]))),
      Self::Map { values } => out.push(("additionalProperties".into(), node(values))),
    }
  }
}
