use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::{self, Write as _};

use serde::{Deserialize, Serialize};

use crate::Ser;
use crate::value::{ConfigObject, ConfigValue};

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
    let emit_def = !hr || self.default.is_some();
    let emit_desc = !hr || self.description.is_some();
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
  pub fn field(mut self, name: &str, schema: SchemaType, required: bool) -> Self {
    self.fields.insert(name.into(), Field::new(schema, required));
    self.last = Some(name.into());
    self
  }
  pub fn field_with_default(mut self, name: &str, schema: SchemaType, default: ConfigValue) -> Self {
    self.fields.insert(name.into(), Field::new(schema, false).with_default(default));
    self.last = Some(name.into());
    self
  }
  pub fn with_default(mut self, default: ConfigValue) -> Self {
    if let Some(f) = self.last.as_deref().and_then(|k| self.fields.get_mut(k)) {
      f.default = Some(default);
    }
    self
  }
  pub fn with_description(mut self, description: impl Into<String>) -> Self {
    if let Some(f) = self.last.as_deref().and_then(|k| self.fields.get_mut(k)) {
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
  fn new(path: &str, stop: bool) -> Self {
    Self { path: path.into(), errs: Vec::new(), stop }
  }
  fn done(&self) -> bool {
    self.stop && !self.errs.is_empty()
  }
  fn fail(&mut self, message: String) -> bool {
    self.errs.push(SchemaError { path: self.path.clone(), message });
    self.stop
  }
  fn at(&mut self, seg: fmt::Arguments<'_>, f: impl FnOnce(&mut Self)) {
    let base = self.path.len();
    let _ = self.path.write_fmt(seg);
    f(self);
    self.path.truncate(base);
  }
}

macro_rules! reject_if {
    ($c:expr, $cond:expr, $($arg:tt)+) => { if $cond && $c.fail(format!($($arg)+)) { return; } };
    ($c:expr, $opt:expr => |$m:ident| $cond:expr, $($arg:tt)+) => {
        if let Some($m) = $opt { reject_if!($c, $cond, $($arg)+); }
    };
}

impl SchemaType {
  pub fn object() -> ObjectBuilder {
    ObjectBuilder { fields: BTreeMap::new(), strict: true, last: None }
  }
  pub fn name(&self) -> &'static str {
    match self {
      Self::Any => "any",
      Self::Null => "null",
      Self::Boolean => "boolean",
      Self::Number { .. } => "number",
      Self::String { .. } => "string",
      Self::Array { .. } => "array",
      Self::Object { .. } => "object",
      Self::Union { .. } => "union",
      Self::Optional { .. } => "optional",
      Self::Map { .. } => "map",
    }
  }
  pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> {
    let mut c = Ctx::new("$", true);
    self.check(value, &mut c, 0);
    c.errs.into_iter().next().map_or(Ok(()), Err)
  }
  pub fn validate_all(&self, value: &ConfigValue) -> Result<(), Vec<SchemaError>> {
    self.validate_all_at(value, "$")
  }
  pub fn validate_all_at(&self, value: &ConfigValue, path: &str) -> Result<(), Vec<SchemaError>> {
    let mut c = Ctx::new(path, false);
    self.check(value, &mut c, 0);
    c.errs.is_empty().then_some(()).ok_or(c.errs)
  }
  pub fn resolve(&self, value: &ConfigValue) -> Result<ConfigValue, Vec<SchemaError>> {
    let resolved = self.apply_defaults(value, 0);
    self.validate_all(&resolved)?;
    Ok(resolved)
  }
  pub fn to_json_schema(&self) -> serde_json::Value {
    self.to_json_schema_at(0)
  }

  fn apply_defaults(&self, val: &ConfigValue, d: usize) -> ConfigValue {
    use ConfigValue as V;
    if d >= MAX_SCHEMA_DEPTH {
      return val.clone();
    }
    match (self, val) {
      (Self::Object { fields, .. }, V::Object(entries)) => {
        let mut out = entries.clone();
        for (k, f) in fields {
          if let Some(v) = out.get_mut(k.as_str()) {
            *v = f.schema.apply_defaults(v, d + 1);
          } else if let Some(def) = &f.default {
            out.insert(k.clone(), f.schema.apply_defaults(def, d + 1));
          }
        }
        V::Object(out)
      }
      (Self::Array { items, .. }, V::Array(arr)) => V::Array(arr.iter().map(|v| items.apply_defaults(v, d + 1)).collect()),
      (Self::Map { values }, V::Object(entries)) => V::Object(ConfigObject::from_entries(entries.iter().map(|(k, v)| (k.clone(), values.apply_defaults(v, d + 1))).collect())),
      (Self::Optional { .. }, V::Null) => V::Null,
      (Self::Optional { inner }, v) => inner.apply_defaults(v, d + 1),
      (Self::Union { variants }, v) => {
        for var in variants {
          let cand = var.apply_defaults(v, d + 1);
          let mut vc = Ctx::new("$", true);
          var.check(&cand, &mut vc, d + 1);
          if vc.errs.is_empty() {
            return cand;
          }
        }
        v.clone()
      }
      _ => val.clone(),
    }
  }

  fn to_json_schema_at(&self, d: usize) -> serde_json::Value {
    use serde_json::{Map, Number, Value};
    let mut m = Map::new();
    if d >= MAX_SCHEMA_DEPTH {
      return Value::Object(m);
    }
    match self {
      Self::Any => {}
      Self::Null => _ = m.insert("type".into(), Value::String("null".into())),
      Self::Boolean => _ = m.insert("type".into(), Value::String("boolean".into())),
      Self::Number { min, max, integer } => {
        m.insert("type".into(), Value::String(if *integer { "integer" } else { "number" }.into()));
        if let Some(n) = min.and_then(Number::from_f64) {
          m.insert("minimum".into(), Value::Number(n));
        }
        if let Some(n) = max.and_then(Number::from_f64) {
          m.insert("maximum".into(), Value::Number(n));
        }
      }
      Self::String { min_len, max_len, one_of } => {
        m.insert("type".into(), Value::String("string".into()));
        if let Some(n) = min_len {
          m.insert("minLength".into(), Value::from(*n));
        }
        if let Some(n) = max_len {
          m.insert("maxLength".into(), Value::from(*n));
        }
        if let Some(vals) = one_of {
          m.insert("enum".into(), Value::Array(vals.iter().cloned().map(Value::String).collect()));
        }
      }
      Self::Array { items, max_items } => {
        m.insert("type".into(), Value::String("array".into()));
        m.insert("items".into(), items.to_json_schema_at(d + 1));
        if let Some(n) = max_items {
          m.insert("maxItems".into(), Value::from(*n));
        }
      }
      Self::Object { fields, strict } => {
        m.insert("type".into(), Value::String("object".into()));
        let mut props = Map::with_capacity(fields.len());
        let mut req = Vec::new();
        for (k, f) in fields {
          let mut prop = f.schema.to_json_schema_at(d + 1);
          if let Value::Object(ref mut pm) = prop {
            if let Some(desc) = &f.description {
              pm.insert("description".into(), Value::String(desc.clone()));
            }
            if let Some(def) = &f.default
              && let Ok(v) = serde_json::to_value(Ser::Val(def))
            {
              pm.insert("default".into(), v);
            }
          }
          props.insert(k.clone(), prop);
          if f.required {
            req.push(Value::String(k.clone()));
          }
        }
        m.insert("properties".into(), Value::Object(props));
        if !req.is_empty() {
          m.insert("required".into(), Value::Array(req));
        }
        m.insert("additionalProperties".into(), Value::Bool(!*strict));
      }
      Self::Union { variants } => _ = m.insert("anyOf".into(), Value::Array(variants.iter().map(|v| v.to_json_schema_at(d + 1)).collect())),
      Self::Optional { inner } => {
        let mut null_ty = Map::with_capacity(1);
        null_ty.insert("type".into(), Value::String("null".into()));
        m.insert("anyOf".into(), Value::Array(vec![inner.to_json_schema_at(d + 1), Value::Object(null_ty)]));
      }
      Self::Map { values } => {
        m.insert("type".into(), Value::String("object".into()));
        m.insert("additionalProperties".into(), values.to_json_schema_at(d + 1));
      }
    }
    Value::Object(m)
  }

  fn check(&self, val: &ConfigValue, c: &mut Ctx, d: usize) {
    use ConfigValue as V;
    if c.done() {
      return;
    }
    if d >= MAX_SCHEMA_DEPTH {
      c.fail(format!("schema validation nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})"));
      return;
    }
    match (self, val) {
      (Self::Any, _) | (Self::Null, V::Null) | (Self::Boolean, V::Bool(_)) | (Self::Optional { .. }, V::Null) => {}
      (Self::Number { min, max, .. }, V::Int(i)) => {
        let n = *i as f64;
        reject_if!(c, min => |m| n < *m, "{i} is below the minimum {m}");
        reject_if!(c, max => |m| n > *m, "{i} is above the maximum {m}");
      }
      (Self::Number { min, max, integer }, V::Float(f)) => {
        if !f.is_finite() {
          c.fail(format!("expected finite number, got {f}"));
          return;
        }
        reject_if!(c, *integer && f.fract() != 0.0, "expected integer, got {f}");
        reject_if!(c, min => |m| *f < *m, "{f} is below the minimum {m}");
        reject_if!(c, max => |m| *f > *m, "{f} is above the maximum {m}");
      }
      (Self::String { min_len, max_len, one_of }, V::String(s)) => {
        let len = if s.is_ascii() { s.len() } else { s.chars().count() };
        reject_if!(c, min_len => |m| len < *m, "string shorter than {m} chars");
        reject_if!(c, max_len => |m| len > *m, "string longer than {m} chars");
        if let Some(a) = one_of
          && !a.iter().any(|x| x == s)
        {
          let h = did_you_mean(s, a.iter().map(String::as_str));
          c.fail(format!("value must be one of {a:?}{h}"));
        }
      }
      (Self::Array { items, max_items }, V::Array(a)) => {
        reject_if!(c, max_items => |m| a.len() > *m, "more than {m} items");
        for (i, v) in a.iter().enumerate() {
          c.at(format_args!("[{i}]"), |c| items.check(v, c, d + 1));
          if c.done() {
            return;
          }
        }
      }
      (Self::Object { fields, strict }, V::Object(entries)) => {
        let mut matched = 0usize;
        for (k, f) in fields {
          match entries.get(k.as_str()) {
            Some(v) => {
              matched += 1;
              c.at(format_args!(".{k}"), |c| f.schema.check(v, c, d + 1));
            }
            None if f.required => _ = c.fail(format!("missing required field \"{k}\"")),
            None => {}
          }
          if c.done() {
            return;
          }
        }
        if *strict && matched != entries.len() {
          for (u, _) in entries {
            if !fields.contains_key(u) {
              let h = did_you_mean(u, fields.keys().map(String::as_str));
              reject_if!(c, true, "unknown field \"{u}\"{h}");
            }
          }
        }
      }
      (Self::Map { values }, V::Object(entries)) => {
        for (k, v) in entries {
          c.at(format_args!(".{k}"), |c| values.check(v, c, d + 1));
          if c.done() {
            return;
          }
        }
      }
      (Self::Union { variants }, v) => {
        let mut reasons = Vec::new();
        for var in variants {
          let mut vc = Ctx::new(&c.path, true);
          var.check(v, &mut vc, d + 1);
          let Some(e0) = vc.errs.pop() else { return };
          reasons.push(if e0.path == c.path { e0.message } else { format!("{}: {}", e0.path, e0.message) });
        }
        let s = if reasons.is_empty() { String::new() } else { format!(" ({})", reasons.join("; ")) };
        c.fail(format!("no union variant matched a {}{s}", v.kind()));
      }
      (Self::Optional { inner }, v) => inner.check(v, c, d + 1),
      (ex, got) => _ = c.fail(format!("expected {}, got {}", ex.name(), got.kind())),
    }
  }
}

fn bounded_levenshtein(a: &[char], b: &[char], max_distance: usize) -> Option<usize> {
  if a.len().abs_diff(b.len()) > max_distance {
    return None;
  }
  let mut prev: Vec<usize> = (0..=b.len()).collect();
  let mut curr = vec![0usize; b.len() + 1];
  for (i, ca) in a.iter().enumerate() {
    curr[0] = i + 1;
    let mut row_min = curr[0];
    for (j, cb) in b.iter().enumerate() {
      curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + usize::from(ca != cb));
      row_min = row_min.min(curr[j + 1]);
    }
    if row_min > max_distance {
      return None;
    }
    std::mem::swap(&mut prev, &mut curr);
  }
  (prev[b.len()] <= max_distance).then_some(prev[b.len()])
}

fn did_you_mean<'a>(target: &str, cands: impl IntoIterator<Item = &'a str>) -> String {
  const MAX_DISTANCE: usize = 2;
  let target_len = target.chars().count();
  let mut target_chars: Option<Vec<char>> = None;
  let mut seen = HashSet::new();
  let mut matches: Vec<(&'a str, usize)> = Vec::new();
  for c in cands {
    if c == target || !seen.insert(c) {
      continue;
    }
    if c.chars().count().abs_diff(target_len) > MAX_DISTANCE {
      continue;
    }
    let a = target_chars.get_or_insert_with(|| target.chars().collect());
    let b: Vec<char> = c.chars().collect();
    if let Some(dist) = bounded_levenshtein(a, &b, MAX_DISTANCE) {
      matches.push((c, dist));
    }
  }
  if matches.is_empty() {
    return String::new();
  }
  matches.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(b.0)));
  let items: Vec<_> = matches.iter().map(|(n, _)| format!("\"{n}\"")).collect();
  format!(" (did you mean {}?)", items.join(" or "))
}
