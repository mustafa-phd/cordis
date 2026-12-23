use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::fmt::{self, Write as _};

use serde::{Deserialize, Serialize};

use crate::serde_bridge::{ConfigSerdeError, from_config_value, from_config_value_ref};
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveError {
  Schema(Vec<SchemaError>),
  Serde(ConfigSerdeError),
}
impl fmt::Display for ResolveError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Schema(errs) => errs.iter().enumerate().try_for_each(|(i, e)| write!(f, "{}{e}", if i > 0 { "; " } else { "" })),
      Self::Serde(err) => fmt::Display::fmt(err, f),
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
  fn at(&mut self, seg: fmt::Arguments<'_>, f: impl FnOnce(&mut Self)) -> bool {
    let base = self.path.len();
    let _ = self.path.write_fmt(seg);
    f(self);
    self.path.truncate(base);
    self.done()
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
    self.resolve_cow(value).map(Cow::into_owned)
  }
  pub fn resolve_typed<T: serde::de::DeserializeOwned>(&self, value: &ConfigValue) -> Result<T, ResolveError> {
    Ok(match self.resolve_cow(value)? {
      Cow::Borrowed(v) => from_config_value_ref(v)?,
      Cow::Owned(v) => from_config_value(v)?,
    })
  }
  fn resolve_cow<'a>(&self, value: &'a ConfigValue) -> Result<Cow<'a, ConfigValue>, Vec<SchemaError>> {
    let resolved = if self.has_defaults() { self.apply_defaults(value, 0) } else { Cow::Borrowed(value) };
    self.validate_all(&resolved)?;
    Ok(resolved)
  }
  fn has_defaults(&self) -> bool {
    self.has_defaults_at(0)
  }
  fn has_defaults_at(&self, d: usize) -> bool {
    d < MAX_SCHEMA_DEPTH
      && match self {
        Self::Object { fields, .. } => fields.values().any(|f| f.default.is_some() || f.schema.has_defaults_at(d + 1)),
        Self::Array { items, .. } => items.has_defaults_at(d + 1),
        Self::Map { values } => values.has_defaults_at(d + 1),
        Self::Optional { inner } => inner.has_defaults_at(d + 1),
        Self::Union { variants } => variants.iter().any(|v| v.has_defaults_at(d + 1)),
        _ => false,
      }
  }
  fn apply_defaults<'a>(&self, val: &'a ConfigValue, d: usize) -> Cow<'a, ConfigValue> {
    use ConfigValue as V;
    if d >= MAX_SCHEMA_DEPTH {
      return Cow::Borrowed(val);
    }
    match (self, val) {
      (Self::Object { fields, .. }, V::Object(entries)) => {
        let mut out: Option<ConfigObject> = None;
        for (k, f) in fields {
          if let Some(v) = entries.get(k.as_str()) {
            if f.schema.has_defaults_at(d + 1)
              && let Cow::Owned(updated) = f.schema.apply_defaults(v, d + 1)
              && let Some(slot) = out.get_or_insert_with(|| entries.clone()).get_mut(k.as_str())
            {
              *slot = updated;
            }
          } else if let Some(def) = &f.default {
            let v = if f.schema.has_defaults_at(d + 1) { f.schema.apply_defaults(def, d + 1).into_owned() } else { def.clone() };
            out.get_or_insert_with(|| entries.clone()).insert(k.clone(), v);
          }
        }
        out.map_or(Cow::Borrowed(val), |o| Cow::Owned(V::Object(o)))
      }
      (Self::Array { items, .. }, V::Array(arr)) => {
        let mut out: Option<Vec<ConfigValue>> = None;
        for (i, v) in arr.iter().enumerate() {
          if let Cow::Owned(updated) = items.apply_defaults(v, d + 1) {
            out.get_or_insert_with(|| arr.clone())[i] = updated;
          }
        }
        out.map_or(Cow::Borrowed(val), |a| Cow::Owned(V::Array(a)))
      }
      (Self::Map { values }, V::Object(entries)) => {
        let mut out: Option<ConfigObject> = None;
        for (k, v) in entries {
          if let Cow::Owned(updated) = values.apply_defaults(v, d + 1)
            && let Some(slot) = out.get_or_insert_with(|| entries.clone()).get_mut(k.as_str())
          {
            *slot = updated;
          }
        }
        out.map_or(Cow::Borrowed(val), |o| Cow::Owned(V::Object(o)))
      }
      (Self::Optional { .. }, V::Null) => Cow::Borrowed(val),
      (Self::Optional { inner }, v) => inner.apply_defaults(v, d + 1),
      (Self::Union { variants }, v) => {
        for var in variants {
          let cand = if var.has_defaults_at(d + 1) { var.apply_defaults(v, d + 1) } else { Cow::Borrowed(v) };
          let mut vc = Ctx::new("$", true);
          var.check(&cand, &mut vc, d + 1);
          if vc.errs.is_empty() {
            return cand;
          }
        }
        Cow::Borrowed(v)
      }
      _ => Cow::Borrowed(val),
    }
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
          c.fail(format!("value must be one of {a:?}"));
        }
      }
      (Self::Array { items, max_items }, V::Array(a)) => {
        reject_if!(c, max_items => |m| a.len() > *m, "more than {m} items");
        for (i, v) in a.iter().enumerate() {
          if c.at(format_args!("[{i}]"), |c| items.check(v, c, d + 1)) {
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
              if c.at(format_args!(".{k}"), |c| f.schema.check(v, c, d + 1)) {
                return;
              }
            }
            None if f.required && c.fail(format!("missing required field \"{k}\"")) => return,
            None => {}
          }
        }
        if *strict && matched != entries.len() {
          for (u, _) in entries {
            if !fields.contains_key(u) {
              reject_if!(c, true, "unknown field \"{u}\"");
            }
          }
        }
      }
      (Self::Map { values }, V::Object(entries)) => {
        for (k, v) in entries {
          if c.at(format_args!(".{k}"), |c| values.check(v, c, d + 1)) {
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
