use crate::serde_bridge::{ConfigSerdeError, from_config_value, from_config_value_ref};
use crate::value::{ConfigObject, ConfigValue};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::{self, Write as _};

#[doc(hidden)]
pub const MAX_SCHEMA_DEPTH: usize = 128;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SchemaType {
  Any,
  Null,
  Boolean,
  Number { min: Option<f64>, max: Option<f64>, integer: bool },
  String { min_len: Option<usize>, max_len: Option<usize>, one_of: Option<Vec<std::string::String>> },
  Array { items: Box<SchemaType>, max_items: Option<usize> },
  Object { fields: BTreeMap<std::string::String, Field>, strict: bool },
  Union { variants: Vec<SchemaType> },
  Optional { inner: Box<SchemaType> },
  Map { values: Box<SchemaType> },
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
  spec_methods! {
    pub fn new(schema: SchemaType, required: bool) -> Self { Self { schema, required, default: None, description: None } }
    pub fn with_default(mut self, default: ConfigValue) -> Self { self.default = Some(default); self }
    pub fn with_description(mut self, description: impl Into<String>) -> Self { self.description = Some(description.into()); self }
  }
}
impl Serialize for Field {
  spec_methods! {
    fn serialize[S: serde::Serializer](&self, s: S) -> Result<S::Ok, S::Error> {
      use serde::ser::SerializeStruct as _;
      let (hr, emit_def, emit_desc) = (s.is_human_readable(), !s.is_human_readable() || self.default.is_some(), !s.is_human_readable() || self.description.is_some());
      let _ = hr;
      let mut st = s.serialize_struct("Field", 2 + usize::from(emit_def) + usize::from(emit_desc))?;
      st.serialize_field("schema", &self.schema)?;
      st.serialize_field("required", &self.required)?;
      if emit_def { st.serialize_field("default", &self.default)?; }
      if emit_desc { st.serialize_field("description", &self.description)?; }
      st.end()
    }
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaError {
  pub path: String,
  pub message: String,
}
impl fmt::Display for SchemaError {
  spec_methods! { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{}: {}", self.path, self.message) } }
}
impl std::error::Error for SchemaError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveError {
  Schema(Vec<SchemaError>),
  Serde(ConfigSerdeError),
}
impl fmt::Display for ResolveError {
  spec_methods! {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      match self { Self::Schema(errs) => errs.iter().enumerate().try_for_each(|(i, e)| write!(f, "{}{e}", if i > 0 { "; " } else { "" })), Self::Serde(err) => fmt::Display::fmt(err, f) }
    }
  }
}
impl std::error::Error for ResolveError {}
macro_rules! impl_resolve_from {
  ($($t:ty => $v:ident),*) => { $(impl From<$t> for ResolveError { fn from(e: $t) -> Self { Self::$v(e) } })* };
}
impl_resolve_from!(Vec<SchemaError> => Schema, ConfigSerdeError => Serde);

#[derive(Debug, Clone)]
pub struct ObjectBuilder {
  fields: BTreeMap<String, Field>,
  strict: bool,
  last: Option<String>,
}
impl ObjectBuilder {
  spec_methods! {
    fn last_field(&mut self) -> Option<&mut Field> { self.last.as_deref().and_then(|k| self.fields.get_mut(k)) }
    pub fn field(mut self, name: &str, schema: SchemaType, required: bool) -> Self { self.fields.insert(name.into(), Field::new(schema, required)); self.last = Some(name.into()); self }
    pub fn field_with_default(self, name: &str, schema: SchemaType, default: ConfigValue) -> Self { self.field(name, schema, false).with_default(default) }
    pub fn with_default(mut self, default: ConfigValue) -> Self { if let Some(f) = self.last_field() { f.default = Some(default); } self }
    pub fn with_description(mut self, description: impl Into<String>) -> Self { if let Some(f) = self.last_field() { f.description = Some(description.into()); } self }
    pub fn lenient(mut self) -> Self { self.strict = false; self }
    pub fn build(self) -> SchemaType { SchemaType::Object { fields: self.fields, strict: self.strict } }
  }
}

pub trait Schema {
  fn schema() -> SchemaType;
}

macro_rules! impl_schemas {
  (prim: { $($t:ty => $e:expr;)* } maps: $($m:ident),*; ints: $($i:ty),*) => {
    $(impl Schema for $t { fn schema() -> SchemaType { $e } })*
    $(impl<T: Schema> Schema for $m<String, T> { fn schema() -> SchemaType { SchemaType::Map { values: Box::new(T::schema()) } } })*
    $(impl Schema for $i { fn schema() -> SchemaType { SchemaType::Number { min: Some(<$i>::MIN as f64), max: Some(<$i>::MAX as f64), integer: true } } })*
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
  }
  maps: BTreeMap, HashMap;
  ints: i8, i16, i32, i64, isize, u8, u16, u32, u64, usize
}

struct Ctx {
  path: String,
  errs: Vec<SchemaError>,
  stop: bool,
}
impl Ctx {
  spec_methods! {
    fn new(path: &str, stop: bool) -> Self { Self { path: path.into(), errs: Vec::new(), stop } }
    fn done(&self) -> bool { self.stop && !self.errs.is_empty() }
    fn fail(&mut self, message: String) -> bool { self.errs.push(SchemaError { path: self.path.clone(), message }); self.stop }
    fn at(&mut self, seg: fmt::Arguments<'_>, f: impl FnOnce(&mut Self)) -> bool { let base = self.path.len(); let _ = self.path.write_fmt(seg); f(self); self.path.truncate(base); self.done() }
  }
}

macro_rules! reject_if {
  ($c:expr, $cond:expr, $($arg:tt)+) => { if $cond && $c.fail(format!($($arg)+)) { return; } };
  ($c:expr, $opt:expr => |$m:ident| $cond:expr, $($arg:tt)+) => { if let Some($m) = $opt { reject_if!($c, $cond, $($arg)+); } };
}

fn check_int(i: i64, min: Option<f64>, max: Option<f64>, c: &mut Ctx) {
  let n = i as f64;
  reject_if!(c, min => |m| n < m, "{i} is below the minimum {m}");
  reject_if!(c, max => |m| n > m, "{i} is above the maximum {m}");
}

fn check_float(f: f64, min: Option<f64>, max: Option<f64>, integer: bool, c: &mut Ctx) {
  if !f.is_finite() {
    c.fail(format!("expected finite number, got {f}"));
    return;
  }
  reject_if!(c, integer && f.fract() != 0.0, "expected integer, got {f}");
  reject_if!(c, min => |m| f < m, "{f} is below the minimum {m}");
  reject_if!(c, max => |m| f > m, "{f} is above the maximum {m}");
}

fn check_str_len(s: &str, min_len: Option<usize>, max_len: Option<usize>, c: &mut Ctx) -> bool {
  let len = if s.is_ascii() { s.len() } else { s.chars().count() };
  if let Some(m) = min_len
    && len < m
    && c.fail(format!("string shorter than {m} chars"))
  {
    return true;
  }
  if let Some(m) = max_len
    && len > m
    && c.fail(format!("string longer than {m} chars"))
  {
    return true;
  }
  false
}

#[inline]
fn value_kind_idx(val: &ConfigValue) -> usize {
  match val {
    ConfigValue::Null => 0,
    ConfigValue::Bool(_) => 1,
    ConfigValue::Int(_) | ConfigValue::Float(_) => 2,
    ConfigValue::String(_) => 3,
    ConfigValue::Array(_) => 4,
    ConfigValue::Object(_) => 5,
  }
}

fn push_union_reason(base: &str, e0: SchemaError, reasons: &mut Vec<String>) {
  reasons.push(if e0.path == base { e0.message } else { format!("{}: {}", e0.path, e0.message) });
}

fn finish_union_err(c: &mut Ctx, val: &ConfigValue, reasons: Vec<String>) {
  let s = if reasons.is_empty() { String::new() } else { format!(" ({})", reasons.join("; ")) };
  c.fail(format!("no union variant matched a {}{s}", val.kind()));
}

impl SchemaType {
  spec_methods! {
    pub fn object() -> ObjectBuilder { ObjectBuilder { fields: BTreeMap::new(), strict: true, last: None } }
    pub fn compile(&self) -> CompiledSchema { CompiledSchema { root: CompiledNode::compile(self) } }
    pub fn name(&self) -> &'static str { match self { Self::Any => "any", Self::Null => "null", Self::Boolean => "boolean", Self::Number { .. } => "number", Self::String { .. } => "string", Self::Array { .. } => "array", Self::Object { .. } => "object", Self::Union { .. } => "union", Self::Optional { .. } => "optional", Self::Map { .. } => "map" } }
    pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> { let mut c = Ctx::new("$", true); self.check(value, &mut c, 0); c.errs.into_iter().next().map_or(Ok(()), Err) }
    pub fn validate_all(&self, value: &ConfigValue) -> Result<(), Vec<SchemaError>> { self.validate_all_at(value, "$") }
    pub fn validate_all_at(&self, value: &ConfigValue, path: &str) -> Result<(), Vec<SchemaError>> { let mut c = Ctx::new(path, false); self.check(value, &mut c, 0); c.errs.is_empty().then_some(()).ok_or(c.errs) }
    pub fn resolve(&self, value: &ConfigValue) -> Result<ConfigValue, Vec<SchemaError>> { self.resolve_cow(value).map(Cow::into_owned) }
    pub fn resolve_typed[T: serde::de::DeserializeOwned](&self, value: &ConfigValue) -> Result<T, ResolveError> { Ok(match self.resolve_cow(value)? { Cow::Borrowed(v) => from_config_value_ref(v)?, Cow::Owned(v) => from_config_value(v)? }) }
    fn resolve_cow['a](&self, value: &'a ConfigValue) -> Result<Cow<'a, ConfigValue>, Vec<SchemaError>> {
      let mut c = Ctx::new("$", false);
      let resolved = self.resolve_check(value, &mut c, 0);
      c.errs.is_empty().then_some(resolved).ok_or(c.errs)
    }
    fn may_match(&self, val: &ConfigValue, d: usize) -> bool {
      use ConfigValue as V;
      if d >= MAX_SCHEMA_DEPTH { return false; }
      match self {
        Self::Any => true,
        Self::Null => matches!(val, V::Null),
        Self::Boolean => matches!(val, V::Bool(_)),
        Self::Number { .. } => matches!(val, V::Int(_) | V::Float(_)),
        Self::String { .. } => matches!(val, V::String(_)),
        Self::Array { max_items, .. } => matches!(val, V::Array(a) if max_items.is_none_or(|m| a.len() <= m)),
        Self::Map { .. } => matches!(val, V::Object(_)),
        Self::Optional { inner } => matches!(val, V::Null) || inner.may_match(val, d + 1),
        Self::Union { variants } => variants.iter().any(|v| v.may_match(val, d + 1)),
        Self::Object { fields, strict } => {
          let V::Object(entries) = val else { return false };
          if fields.iter().any(|(k, f)| f.required && f.default.is_none() && !entries.contains_key(k.as_str())) { return false; }
          !*strict || entries.iter().all(|(u, _)| fields.contains_key(u))
        }
      }
    }
    fn resolve_check['a](&self, val: &'a ConfigValue, c: &mut Ctx, d: usize) -> Cow<'a, ConfigValue> {
      use ConfigValue as V;
      if c.done() { return Cow::Borrowed(val); }
      if d >= MAX_SCHEMA_DEPTH { c.fail(format!("schema validation nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})")); return Cow::Borrowed(val); }
      match (self, val) {
        (Self::Any, _) | (Self::Null, V::Null) | (Self::Boolean, V::Bool(_)) | (Self::Optional { .. }, V::Null) => Cow::Borrowed(val),
        (Self::Number { min, max, .. }, V::Int(i)) => { check_int(*i, *min, *max, c); Cow::Borrowed(val) }
        (Self::Number { min, max, integer }, V::Float(f)) => { check_float(*f, *min, *max, *integer, c); Cow::Borrowed(val) }
        (Self::String { min_len, max_len, one_of }, V::String(s)) => {
          if !check_str_len(s, *min_len, *max_len, c) && let Some(a) = one_of && !a.iter().any(|x| x == s) { c.fail(format!("value must be one of {a:?}")); }
          Cow::Borrowed(val)
        }
        (Self::Array { items, max_items }, V::Array(arr)) => {
          if let Some(m) = max_items && arr.len() > *m && c.fail(format!("more than {m} items")) { return Cow::Borrowed(val); }
          let mut out: Option<Vec<ConfigValue>> = None;
          for (i, v) in arr.iter().enumerate() {
            let mut updated = None;
            if c.at(format_args!("[{i}]"), |c| {
              let res = items.resolve_check(v, c, d + 1);
              if c.errs.is_empty() && let Cow::Owned(u) = res { updated = Some(u); }
            }) { return Cow::Borrowed(val); }
            if let Some(u) = updated { out.get_or_insert_with(|| arr.clone())[i] = u; }
          }
          if c.errs.is_empty() { out.map_or(Cow::Borrowed(val), |a| Cow::Owned(V::Array(a))) } else { Cow::Borrowed(val) }
        }
        (Self::Object { fields, strict }, V::Object(entries)) => {
          let mut matched = 0usize;
          let mut out: Option<ConfigObject> = None;
          for (k, f) in fields {
            match entries.get(k.as_str()) {
              Some(v) => {
                matched += 1;
                let mut updated = None;
                if c.at(format_args!(".{k}"), |c| {
                  let res = f.schema.resolve_check(v, c, d + 1);
                  if c.errs.is_empty() && let Cow::Owned(u) = res { updated = Some(u); }
                }) { return Cow::Borrowed(val); }
                if let Some(u) = updated && let Some(slot) = out.get_or_insert_with(|| entries.clone()).get_mut(k.as_str()) { *slot = u; }
              }
              None => if let Some(def) = &f.default {
                let mut inserted = None;
                if c.at(format_args!(".{k}"), |c| {
                  let res = f.schema.resolve_check(def, c, d + 1);
                  if c.errs.is_empty() { inserted = Some(res.into_owned()); }
                }) { return Cow::Borrowed(val); }
                if let Some(u) = inserted { out.get_or_insert_with(|| entries.clone()).insert(k.clone(), u); }
              } else if f.required && c.fail(format!("missing required field \"{k}\"")) { return Cow::Borrowed(val); },
            }
          }
          if *strict && matched != entries.len() {
            for (u, _) in entries { if !fields.contains_key(u) && c.fail(format!("unknown field \"{u}\"")) { return Cow::Borrowed(val); } }
          }
          if c.errs.is_empty() { out.map_or(Cow::Borrowed(val), |o| Cow::Owned(V::Object(o))) } else { Cow::Borrowed(val) }
        }
        (Self::Map { values }, V::Object(entries)) => {
          let mut out: Option<ConfigObject> = None;
          for (k, v) in entries {
            let mut updated = None;
            if c.at(format_args!(".{k}"), |c| {
              let res = values.resolve_check(v, c, d + 1);
              if c.errs.is_empty() && let Cow::Owned(u) = res { updated = Some(u); }
            }) { return Cow::Borrowed(val); }
            if let Some(u) = updated && let Some(slot) = out.get_or_insert_with(|| entries.clone()).get_mut(k.as_str()) { *slot = u; }
          }
          if c.errs.is_empty() { out.map_or(Cow::Borrowed(val), |o| Cow::Owned(V::Object(o))) } else { Cow::Borrowed(val) }
        }
        (Self::Optional { inner }, v) => inner.resolve_check(v, c, d + 1),
        (Self::Union { variants }, v) => {
          for var in variants {
            if !var.may_match(v, d + 1) { continue; }
            let mut vc = Ctx::new("", true);
            let cand = var.resolve_check(v, &mut vc, d + 1);
            if vc.errs.is_empty() { return cand; }
          }
          let mut reasons = Vec::with_capacity(variants.len());
          for var in variants {
            let mut vc = Ctx::new(&c.path, true);
            var.check(v, &mut vc, d + 1);
            if vc.errs.is_empty() { var.resolve_check(v, &mut vc, d + 1); }
            if let Some(e0) = vc.errs.pop() { push_union_reason(&c.path, e0, &mut reasons); }
          }
          finish_union_err(c, v, reasons);
          Cow::Borrowed(val)
        }
        (ex, got) => { c.fail(format!("expected {}, got {}", ex.name(), got.kind())); Cow::Borrowed(val) }
      }
    }
    fn check(&self, val: &ConfigValue, c: &mut Ctx, d: usize) {
      use ConfigValue as V;
      if c.done() { return; }
      if d >= MAX_SCHEMA_DEPTH { c.fail(format!("schema validation nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})")); return; }
      match (self, val) {
        (Self::Any, _) | (Self::Null, V::Null) | (Self::Boolean, V::Bool(_)) | (Self::Optional { .. }, V::Null) => {}
        (Self::Number { min, max, .. }, V::Int(i)) => check_int(*i, *min, *max, c),
        (Self::Number { min, max, integer }, V::Float(f)) => check_float(*f, *min, *max, *integer, c),
        (Self::String { min_len, max_len, one_of }, V::String(s)) => {
          if !check_str_len(s, *min_len, *max_len, c) && let Some(a) = one_of && !a.iter().any(|x| x == s) { c.fail(format!("value must be one of {a:?}")); }
        }
        (Self::Array { items, max_items }, V::Array(a)) => {
          reject_if!(c, max_items => |m| a.len() > *m, "more than {m} items");
          for (i, v) in a.iter().enumerate() { if c.at(format_args!("[{i}]"), |c| items.check(v, c, d + 1)) { return; } }
        }
        (Self::Object { fields, strict }, V::Object(entries)) => {
          let mut matched = 0usize;
          for (k, f) in fields {
            match entries.get(k.as_str()) {
              Some(v) => { matched += 1; if c.at(format_args!(".{k}"), |c| f.schema.check(v, c, d + 1)) { return; } }
              None if f.required && c.fail(format!("missing required field \"{k}\"")) => return,
              None => {}
            }
          }
          if *strict && matched != entries.len() { for (u, _) in entries { if !fields.contains_key(u) { reject_if!(c, true, "unknown field \"{u}\""); } } }
        }
        (Self::Map { values }, V::Object(entries)) => { for (k, v) in entries { if c.at(format_args!(".{k}"), |c| values.check(v, c, d + 1)) { return; } } }
        (Self::Union { variants }, v) => {
          for var in variants {
            if !var.may_match(v, d + 1) { continue; }
            let mut vc = Ctx::new("", true);
            var.check(v, &mut vc, d + 1);
            if vc.errs.is_empty() { return; }
          }
          let mut reasons = Vec::with_capacity(variants.len());
          for var in variants {
            let mut vc = Ctx::new(&c.path, true);
            var.check(v, &mut vc, d + 1);
            if let Some(e0) = vc.errs.pop() { push_union_reason(&c.path, e0, &mut reasons); }
          }
          finish_union_err(c, v, reasons);
        }
        (Self::Optional { inner }, v) => inner.check(v, c, d + 1),
        (ex, got) => _ = c.fail(format!("expected {}, got {}", ex.name(), got.kind())),
      }
    }
  }
}

#[derive(Debug, Clone)]
pub struct CompiledSchema {
  root: CompiledNode,
}

#[derive(Debug, Clone)]
struct CompiledNode {
  kind: CompiledKind,
  has_defaults: bool,
  kind_mask: u8,
}

#[derive(Debug, Clone)]
struct CompiledField {
  schema: CompiledNode,
  required: bool,
  default: Option<ConfigValue>,
}

#[derive(Debug, Clone)]
enum CompiledKind {
  Any,
  Null,
  Boolean,
  Number { min: Option<f64>, max: Option<f64>, integer: bool },
  String { min_len: Option<usize>, max_len: Option<usize>, one_of: Option<(HashSet<String>, String)> },
  Array { items: Box<CompiledNode>, max_items: Option<usize> },
  Object { fields: BTreeMap<String, CompiledField>, required_no_default: Vec<String>, strict: bool },
  Union { variants: Vec<CompiledNode>, by_kind: [Vec<usize>; 6] },
  Optional { inner: Box<CompiledNode> },
  Map { values: Box<CompiledNode> },
}

impl CompiledSchema {
  spec_methods! {
    pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> { let mut c = Ctx::new("$", true); self.root.check(value, &mut c, 0); c.errs.into_iter().next().map_or(Ok(()), Err) }
    pub fn validate_all(&self, value: &ConfigValue) -> Result<(), Vec<SchemaError>> { self.validate_all_at(value, "$") }
    pub fn validate_all_at(&self, value: &ConfigValue, path: &str) -> Result<(), Vec<SchemaError>> { let mut c = Ctx::new(path, false); self.root.check(value, &mut c, 0); c.errs.is_empty().then_some(()).ok_or(c.errs) }
    pub fn resolve(&self, value: &ConfigValue) -> Result<ConfigValue, Vec<SchemaError>> { self.resolve_cow(value).map(Cow::into_owned) }
    pub fn resolve_typed[T: serde::de::DeserializeOwned](&self, value: &ConfigValue) -> Result<T, ResolveError> { Ok(match self.resolve_cow(value)? { Cow::Borrowed(v) => from_config_value_ref(v)?, Cow::Owned(v) => from_config_value(v)? }) }
    fn resolve_cow['a](&self, value: &'a ConfigValue) -> Result<Cow<'a, ConfigValue>, Vec<SchemaError>> {
      let mut c = Ctx::new("$", false);
      let resolved = self.root.resolve_check(value, &mut c, 0);
      c.errs.is_empty().then_some(resolved).ok_or(c.errs)
    }
  }
}

impl CompiledNode {
  spec_methods! {
    fn compile(schema: &SchemaType) -> Self {
      match schema {
        SchemaType::Any => Self { kind: CompiledKind::Any, has_defaults: false, kind_mask: 0b11_1111 },
        SchemaType::Null => Self { kind: CompiledKind::Null, has_defaults: false, kind_mask: 1 << 0 },
        SchemaType::Boolean => Self { kind: CompiledKind::Boolean, has_defaults: false, kind_mask: 1 << 1 },
        SchemaType::Number { min, max, integer } => Self { kind: CompiledKind::Number { min: *min, max: *max, integer: *integer }, has_defaults: false, kind_mask: 1 << 2 },
        SchemaType::String { min_len, max_len, one_of } => {
          let compiled_one_of = one_of.as_ref().map(|a| (a.iter().cloned().collect::<HashSet<_>>(), format!("value must be one of {a:?}")));
          Self { kind: CompiledKind::String { min_len: *min_len, max_len: *max_len, one_of: compiled_one_of }, has_defaults: false, kind_mask: 1 << 3 }
        }
        SchemaType::Array { items, max_items } => {
          let items = Self::compile(items);
          let has_defaults = items.has_defaults;
          Self { kind: CompiledKind::Array { items: Box::new(items), max_items: *max_items }, has_defaults, kind_mask: 1 << 4 }
        }
        SchemaType::Object { fields, strict } => {
          let mut compiled_fields = BTreeMap::new();
          let mut required_no_default = Vec::new();
          let mut has_defaults = false;
          for (k, f) in fields {
            let cs = Self::compile(&f.schema);
            if f.default.is_some() || cs.has_defaults { has_defaults = true; }
            if f.required && f.default.is_none() { required_no_default.push(k.clone()); }
            compiled_fields.insert(k.clone(), CompiledField { schema: cs, required: f.required, default: f.default.clone() });
          }
          Self { kind: CompiledKind::Object { fields: compiled_fields, required_no_default, strict: *strict }, has_defaults, kind_mask: 1 << 5 }
        }
        SchemaType::Union { variants } => {
          let mut compiled = Vec::with_capacity(variants.len());
          let mut by_kind: [Vec<usize>; 6] = Default::default();
          let mut has_defaults = false;
          let mut kind_mask = 0u8;
          for (i, v) in variants.iter().enumerate() {
            let cv = Self::compile(v);
            has_defaults |= cv.has_defaults;
            kind_mask |= cv.kind_mask;
            for (k, bucket) in by_kind.iter_mut().enumerate() {
              if (cv.kind_mask & (1 << k)) != 0 { bucket.push(i); }
            }
            compiled.push(cv);
          }
          Self { kind: CompiledKind::Union { variants: compiled, by_kind }, has_defaults, kind_mask }
        }
        SchemaType::Optional { inner } => {
          let inner = Self::compile(inner);
          let has_defaults = inner.has_defaults;
          let kind_mask = (1 << 0) | inner.kind_mask;
          Self { kind: CompiledKind::Optional { inner: Box::new(inner) }, has_defaults, kind_mask }
        }
        SchemaType::Map { values } => {
          let values = Self::compile(values);
          let has_defaults = values.has_defaults;
          Self { kind: CompiledKind::Map { values: Box::new(values) }, has_defaults, kind_mask: 1 << 5 }
        }
      }
    }
    fn name(&self) -> &'static str {
      match &self.kind {
        CompiledKind::Any => "any",
        CompiledKind::Null => "null",
        CompiledKind::Boolean => "boolean",
        CompiledKind::Number { .. } => "number",
        CompiledKind::String { .. } => "string",
        CompiledKind::Array { .. } => "array",
        CompiledKind::Object { .. } => "object",
        CompiledKind::Union { .. } => "union",
        CompiledKind::Optional { .. } => "optional",
        CompiledKind::Map { .. } => "map",
      }
    }
    fn may_match(&self, val: &ConfigValue, d: usize) -> bool {
      use ConfigValue as V;
      if d >= MAX_SCHEMA_DEPTH || (self.kind_mask & (1 << value_kind_idx(val))) == 0 { return false; }
      match &self.kind {
        CompiledKind::Array { max_items, .. } => matches!(val, V::Array(a) if max_items.is_none_or(|m| a.len() <= m)),
        CompiledKind::Optional { inner } => matches!(val, V::Null) || inner.may_match(val, d + 1),
        CompiledKind::Union { variants, by_kind } => by_kind[value_kind_idx(val)].iter().any(|&i| variants[i].may_match(val, d + 1)),
        CompiledKind::Object { fields, required_no_default, strict } => {
          let V::Object(entries) = val else { return false };
          if required_no_default.iter().any(|k| !entries.contains_key(k.as_str())) { return false; }
          !*strict || entries.iter().all(|(u, _)| fields.contains_key(u))
        }
        _ => true,
      }
    }
    fn resolve_check['a](&self, val: &'a ConfigValue, c: &mut Ctx, d: usize) -> Cow<'a, ConfigValue> {
      use ConfigValue as V;
      if !self.has_defaults {
        self.check(val, c, d);
        return Cow::Borrowed(val);
      }
      if c.done() { return Cow::Borrowed(val); }
      if d >= MAX_SCHEMA_DEPTH { c.fail(format!("schema validation nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})")); return Cow::Borrowed(val); }
      match (&self.kind, val) {
        (CompiledKind::Optional { .. }, V::Null) => Cow::Borrowed(val),
        (CompiledKind::Optional { inner }, v) => inner.resolve_check(v, c, d + 1),
        (CompiledKind::Array { items, max_items }, V::Array(arr)) => {
          if let Some(m) = max_items && arr.len() > *m && c.fail(format!("more than {m} items")) { return Cow::Borrowed(val); }
          let mut out: Option<Vec<ConfigValue>> = None;
          for (i, v) in arr.iter().enumerate() {
            let mut updated = None;
            if c.at(format_args!("[{i}]"), |c| {
              let res = items.resolve_check(v, c, d + 1);
              if c.errs.is_empty() && let Cow::Owned(u) = res { updated = Some(u); }
            }) { return Cow::Borrowed(val); }
            if let Some(u) = updated { out.get_or_insert_with(|| arr.clone())[i] = u; }
          }
          if c.errs.is_empty() { out.map_or(Cow::Borrowed(val), |a| Cow::Owned(V::Array(a))) } else { Cow::Borrowed(val) }
        }
        (CompiledKind::Object { fields, strict, .. }, V::Object(entries)) => {
          let mut matched = 0usize;
          let mut out: Option<ConfigObject> = None;
          for (k, f) in fields {
            match entries.get(k.as_str()) {
              Some(v) => {
                matched += 1;
                let mut updated = None;
                if c.at(format_args!(".{k}"), |c| {
                  let res = f.schema.resolve_check(v, c, d + 1);
                  if c.errs.is_empty() && let Cow::Owned(u) = res { updated = Some(u); }
                }) { return Cow::Borrowed(val); }
                if let Some(u) = updated && let Some(slot) = out.get_or_insert_with(|| entries.clone()).get_mut(k.as_str()) { *slot = u; }
              }
              None => if let Some(def) = &f.default {
                let mut inserted = None;
                if c.at(format_args!(".{k}"), |c| {
                  let res = f.schema.resolve_check(def, c, d + 1);
                  if c.errs.is_empty() { inserted = Some(res.into_owned()); }
                }) { return Cow::Borrowed(val); }
                if let Some(u) = inserted { out.get_or_insert_with(|| entries.clone()).insert(k.clone(), u); }
              } else if f.required && c.fail(format!("missing required field \"{k}\"")) { return Cow::Borrowed(val); },
            }
          }
          if *strict && matched != entries.len() {
            for (u, _) in entries { if !fields.contains_key(u) && c.fail(format!("unknown field \"{u}\"")) { return Cow::Borrowed(val); } }
          }
          if c.errs.is_empty() { out.map_or(Cow::Borrowed(val), |o| Cow::Owned(V::Object(o))) } else { Cow::Borrowed(val) }
        }
        (CompiledKind::Map { values }, V::Object(entries)) => {
          let mut out: Option<ConfigObject> = None;
          for (k, v) in entries {
            let mut updated = None;
            if c.at(format_args!(".{k}"), |c| {
              let res = values.resolve_check(v, c, d + 1);
              if c.errs.is_empty() && let Cow::Owned(u) = res { updated = Some(u); }
            }) { return Cow::Borrowed(val); }
            if let Some(u) = updated && let Some(slot) = out.get_or_insert_with(|| entries.clone()).get_mut(k.as_str()) { *slot = u; }
          }
          if c.errs.is_empty() { out.map_or(Cow::Borrowed(val), |o| Cow::Owned(V::Object(o))) } else { Cow::Borrowed(val) }
        }
        (CompiledKind::Union { variants, by_kind }, v) => {
          for &idx in &by_kind[value_kind_idx(v)] {
            let var = &variants[idx];
            if !var.may_match(v, d + 1) { continue; }
            let mut vc = Ctx::new("", true);
            let cand = var.resolve_check(v, &mut vc, d + 1);
            if vc.errs.is_empty() { return cand; }
          }
          let mut reasons = Vec::with_capacity(variants.len());
          for var in variants {
            let mut vc = Ctx::new(&c.path, true);
            var.check(v, &mut vc, d + 1);
            if vc.errs.is_empty() { var.resolve_check(v, &mut vc, d + 1); }
            if let Some(e0) = vc.errs.pop() { push_union_reason(&c.path, e0, &mut reasons); }
          }
          finish_union_err(c, v, reasons);
          Cow::Borrowed(val)
        }
        _ => { c.fail(format!("expected {}, got {}", self.name(), val.kind())); Cow::Borrowed(val) }
      }
    }
    fn check(&self, val: &ConfigValue, c: &mut Ctx, d: usize) {
      use ConfigValue as V;
      if c.done() { return; }
      if d >= MAX_SCHEMA_DEPTH { c.fail(format!("schema validation nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})")); return; }
      match (&self.kind, val) {
        (CompiledKind::Any, _) | (CompiledKind::Null, V::Null) | (CompiledKind::Boolean, V::Bool(_)) | (CompiledKind::Optional { .. }, V::Null) => {}
        (CompiledKind::Number { min, max, .. }, V::Int(i)) => check_int(*i, *min, *max, c),
        (CompiledKind::Number { min, max, integer }, V::Float(f)) => check_float(*f, *min, *max, *integer, c),
        (CompiledKind::String { min_len, max_len, one_of }, V::String(s)) => {
          if !check_str_len(s, *min_len, *max_len, c) && let Some((set, msg)) = one_of && !set.contains(s.as_str()) { c.fail(msg.clone()); }
        }
        (CompiledKind::Array { items, max_items }, V::Array(a)) => {
          reject_if!(c, max_items => |m| a.len() > *m, "more than {m} items");
          for (i, v) in a.iter().enumerate() { if c.at(format_args!("[{i}]"), |c| items.check(v, c, d + 1)) { return; } }
        }
        (CompiledKind::Object { fields, strict, .. }, V::Object(entries)) => {
          let mut matched = 0usize;
          for (k, f) in fields {
            match entries.get(k.as_str()) {
              Some(v) => { matched += 1; if c.at(format_args!(".{k}"), |c| f.schema.check(v, c, d + 1)) { return; } }
              None if f.required && c.fail(format!("missing required field \"{k}\"")) => return,
              None => {}
            }
          }
          if *strict && matched != entries.len() { for (u, _) in entries { if !fields.contains_key(u) { reject_if!(c, true, "unknown field \"{u}\""); } } }
        }
        (CompiledKind::Map { values }, V::Object(entries)) => { for (k, v) in entries { if c.at(format_args!(".{k}"), |c| values.check(v, c, d + 1)) { return; } } }
        (CompiledKind::Union { variants, by_kind }, v) => {
          for &idx in &by_kind[value_kind_idx(v)] {
            let var = &variants[idx];
            if !var.may_match(v, d + 1) { continue; }
            let mut vc = Ctx::new("", true);
            var.check(v, &mut vc, d + 1);
            if vc.errs.is_empty() { return; }
          }
          let mut reasons = Vec::with_capacity(variants.len());
          for var in variants {
            let mut vc = Ctx::new(&c.path, true);
            var.check(v, &mut vc, d + 1);
            if let Some(e0) = vc.errs.pop() { push_union_reason(&c.path, e0, &mut reasons); }
          }
          finish_union_err(c, v, reasons);
        }
        (CompiledKind::Optional { inner }, v) => inner.check(v, c, d + 1),
        (_, got) => _ = c.fail(format!("expected {}, got {}", self.name(), got.kind())),
      }
    }
  }
}
