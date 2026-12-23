use crate::{ConfigValue, cmp_i64_f64};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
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
    let cap = self.root.len()
      + self
        .segs
        .iter()
        .map(|s| match s {
          PathSeg::Field(k) => 1 + k.len(),
          PathSeg::Index(_) => 8,
        })
        .sum::<usize>();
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
  fn at(&mut self, seg: PathSeg<'a>, f: impl FnOnce(&mut Self)) -> bool {
    if self.probe {
      f(self);
    } else {
      self.segs.push(seg);
      f(self);
      self.segs.pop();
    }
    self.done()
  }
  fn at_field(&mut self, key: &'a str, f: impl FnOnce(&mut Self)) -> bool {
    self.at(PathSeg::Field(key), f)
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
fn check_str_len(s: &str, min_len: Option<usize>, max_len: Option<usize>, c: &mut Ctx<'_>) -> bool {
  let len = if s.is_ascii() { s.len() } else { s.chars().count() };
  if let Some(m) = min_len
    && len < m
    && c.fail(|| format!("string shorter than {m} chars"))
  {
    return true;
  }
  if let Some(m) = max_len
    && len > m
    && c.fail(|| format!("string longer than {m} chars"))
  {
    return true;
  }
  false
}
fn eval_at<'a, const RESOLVE: bool>(schema: &'a SchemaType, v: &'a ConfigValue, c: &mut Ctx<'a>, d: usize, out: &mut Option<ConfigValue>) {
  let res = eval::<RESOLVE>(schema, v, c, d + 1);
  if RESOLVE
    && !c.failed
    && let Cow::Owned(u) = res
  {
    *out = Some(u);
  }
}

fn eval_cow_slice<'a, T: Clone, const RESOLVE: bool>(
  slice: &'a [T], item_schema: &'a SchemaType, c: &mut Ctx<'a>, d: usize, seg: impl Fn(usize, &'a T) -> PathSeg<'a>, value: impl Fn(&'a T) -> &'a ConfigValue, replace: impl Fn(&T, ConfigValue) -> T,
) -> Option<Vec<T>> {
  let mut out: Option<Vec<T>> = None;
  for (i, entry) in slice.iter().enumerate() {
    let mut updated = None;
    if c.at(seg(i, entry), |c| eval_at::<RESOLVE>(item_schema, value(entry), c, d, &mut updated)) {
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
  if d >= MAX_SCHEMA_DEPTH {
    c.fail(|| format!("schema validation nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})"));
    return Cow::Borrowed(val);
  }
  match (schema, val) {
    (SchemaType::Any, _) | (SchemaType::Null, V::Null) | (SchemaType::Boolean, V::Bool(_)) | (SchemaType::Optional { .. }, V::Null) => Cow::Borrowed(val),
    (SchemaType::Number { min, max, .. }, V::Int(i)) => {
      check_int(*i, min.map(NumericBound::Float), max.map(NumericBound::Float), c);
      Cow::Borrowed(val)
    }
    (SchemaType::Number { min, max, integer }, V::Float(f)) => {
      check_float(*f, min.map(NumericBound::Float), max.map(NumericBound::Float), *integer, c);
      Cow::Borrowed(val)
    }
    (SchemaType::Integer { min, max }, V::Int(i)) => {
      check_int(*i, min.map(NumericBound::Int), max.map(NumericBound::Int), c);
      Cow::Borrowed(val)
    }
    (SchemaType::Integer { min, max }, V::Float(f)) => {
      check_float(*f, min.map(NumericBound::Int), max.map(NumericBound::Int), true, c);
      Cow::Borrowed(val)
    }
    (SchemaType::String { min_len, max_len, one_of }, V::String(s)) => {
      if !check_str_len(s, *min_len, *max_len, c)
        && let Some(a) = one_of
        && !a.iter().any(|x| x == s)
      {
        c.fail(|| format!("value must be one of {a:?}"));
      }
      Cow::Borrowed(val)
    }
    (SchemaType::Array { items, max_items }, V::Array(arr)) => {
      if let Some(m) = max_items
        && arr.len() > *m
        && c.fail(|| format!("more than {m} items"))
      {
        return Cow::Borrowed(val);
      }
      eval_cow_slice::<_, RESOLVE>(arr, items, c, d, |i, _| PathSeg::Index(i), |v| v, |_, u| u).map_or(Cow::Borrowed(val), |a| Cow::Owned(V::Array(a)))
    }
    (SchemaType::Object { fields, strict }, V::Object(entries)) => {
      let mut matched = 0usize;
      let mut updates: Option<Vec<Option<ConfigValue>>> = None;
      let mut appends: Vec<(String, ConfigValue)> = Vec::new();
      for (k, f) in fields {
        match entries.pos(k) {
          Some(pos) => {
            matched += 1;
            let v = &entries[pos].1;
            let mut updated = None;
            if c.at_field(k, |c| eval_at::<RESOLVE>(&f.schema, v, c, d, &mut updated)) {
              return Cow::Borrowed(val);
            }
            if RESOLVE
              && !c.failed
              && let Some(u) = updated
            {
              updates.get_or_insert_with(|| vec![None; entries.len()])[pos] = Some(u);
            }
          }
          None => {
            if RESOLVE && let Some(def) = &f.default {
              let mut inserted = None;
              if c.at_field(k, |c| {
                let res = eval::<true>(&f.schema, def, c, d + 1);
                if !c.failed {
                  inserted = Some(res.into_owned());
                }
              }) {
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
      if RESOLVE && !c.failed && (updates.is_some() || !appends.is_empty()) { Cow::Owned(V::Object(entries.with_updates_and_appends(updates, appends))) } else { Cow::Borrowed(val) }
    }
    (SchemaType::Map { values }, V::Object(entries)) => eval_cow_slice::<_, RESOLVE>(entries.as_slice(), values, c, d, |_, (k, _)| PathSeg::Field(k.as_str()), |(_, v)| v, |(k, _), u| (k.clone(), u))
      .map_or(Cow::Borrowed(val), |e| Cow::Owned(V::Object(entries.with_entries_like(e)))),
    (SchemaType::Optional { inner }, v) => eval::<RESOLVE>(inner, v, c, d + 1),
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
      Cow::Borrowed(val)
    }
    (_, got) => {
      c.fail(|| format!("expected {}, got {}", schema.name(), got.kind()));
      Cow::Borrowed(val)
    }
  }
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
    if d >= MAX_SCHEMA_DEPTH {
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
    entries.push(("$schema".into(), ConfigValue::String(JSON_SCHEMA_DRAFT_2020_12.into())));
    if let Some(t) = title {
      entries.push(("title".into(), ConfigValue::String(t.into())));
    }
    if let Some(d) = description {
      entries.push(("description".into(), ConfigValue::String(d.into())));
    }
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
    if depth >= MAX_SCHEMA_DEPTH {
      return;
    }
    let int_len = |n: usize| V::Int(i64::try_from(n).unwrap_or(i64::MAX));
    match self {
      Self::Any => {}
      Self::Null => out.push(("type".into(), V::String("null".into()))),
      Self::Boolean => out.push(("type".into(), V::String("boolean".into()))),
      Self::Number { min, max, integer } => {
        out.push(("type".into(), V::String(if *integer { "integer" } else { "number" }.into())));
        if let Some(m) = min.filter(|v| v.is_finite()) {
          out.push(("minimum".into(), V::Float(m)));
        }
        if let Some(m) = max.filter(|v| v.is_finite()) {
          out.push(("maximum".into(), V::Float(m)));
        }
      }
      Self::Integer { min, max } => {
        out.push(("type".into(), V::String("integer".into())));
        if let Some(m) = min {
          out.push(("minimum".into(), V::Int(*m)));
        }
        if let Some(m) = max {
          out.push(("maximum".into(), V::Int(*m)));
        }
      }
      Self::String { min_len, max_len, one_of } => {
        out.push(("type".into(), V::String("string".into())));
        if let Some(m) = min_len {
          out.push(("minLength".into(), int_len(*m)));
        }
        if let Some(m) = max_len {
          out.push(("maxLength".into(), int_len(*m)));
        }
        if let Some(vals) = one_of {
          out.push(("enum".into(), V::Array(vals.iter().cloned().map(V::String).collect())));
        }
      }
      Self::Array { items, max_items } => {
        out.push(("type".into(), V::String("array".into())));
        out.push(("items".into(), items.to_json_schema_node(depth + 1)));
        if let Some(m) = max_items {
          out.push(("maxItems".into(), int_len(*m)));
        }
      }
      Self::Object { fields, strict } => {
        out.push(("type".into(), V::String("object".into())));
        let mut props = Vec::with_capacity(fields.len());
        let mut required = Vec::new();
        for (name, field) in fields {
          let mut prop = Vec::new();
          field.schema.write_json_schema(depth + 1, &mut prop);
          if let Some(desc) = &field.description {
            prop.push(("description".into(), V::String(desc.clone())));
          }
          if let Some(def) = &field.default {
            prop.push(("default".into(), def.clone()));
          }
          props.push((name.clone(), V::object(prop)));
          if field.required {
            required.push(V::String(name.clone()));
          }
        }
        out.push(("properties".into(), V::object(props)));
        if !required.is_empty() {
          out.push(("required".into(), V::Array(required)));
        }
        if *strict {
          out.push(("additionalProperties".into(), V::Bool(false)));
        }
      }
      Self::Union { variants } => {
        out.push(("anyOf".into(), V::Array(variants.iter().map(|v| v.to_json_schema_node(depth + 1)).collect())));
      }
      Self::Optional { inner } => {
        out.push(("anyOf".into(), V::Array(vec![inner.to_json_schema_node(depth + 1), V::object(vec![("type".into(), V::String("null".into()))])])));
      }
      Self::Map { values } => {
        out.push(("type".into(), V::String("object".into())));
        out.push(("additionalProperties".into(), values.to_json_schema_node(depth + 1)));
      }
    }
  }
}
