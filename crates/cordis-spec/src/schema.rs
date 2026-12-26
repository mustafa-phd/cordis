pub use crate::eval::SchemaError;
use crate::value::{ConfigObject, ConfigValue, de_guarded, de_guarded_seq, ser_guarded};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

#[doc(hidden)]
pub const MAX_SCHEMA_DEPTH: usize = 128;
#[doc(hidden)]
pub const MAX_SCHEMA_NODES: usize = 4_096;

macro_rules! guarded_mod {
  ($($m:ident => $st:ty, $dt:ty, $de:ident;)+) => {
    $(mod $m {
      use super::*;
      pub fn serialize<S: serde::Serializer>(v: &$st, s: S) -> Result<S::Ok, S::Error> { ser_guarded("schema", v, s) }
      pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<$dt, D::Error> { $de("schema", d) }
    })+
  };
}
guarded_mod! {
  guarded_schema_box => SchemaType, Box<SchemaType>, de_guarded;
  guarded_schema_seq => [SchemaType], Vec<SchemaType>, de_guarded_seq;
  guarded_schema_map => BTreeMap<String, Field>, BTreeMap<String, Field>, de_guarded;
}
fn push_opt(out: &mut Vec<(String, ConfigValue)>, k: &str, v: Option<ConfigValue>) {
  if let Some(v) = v {
    out.push((k.into(), v));
  }
}

macro_rules! string_formats {
  ($($v:ident => $s:literal,)+) => {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    #[serde(rename_all = "kebab-case")]
    pub enum StringFormat { $($v,)+ }
    impl StringFormat {
      pub const fn as_str(self) -> &'static str {
        match self { $(Self::$v => $s,)+ }
      }
      pub fn from_name(name: &str) -> Option<Self> {
        match name { $($s => Some(Self::$v),)+ _ => None }
      }
    }
  };
}
string_formats! {
  Email => "email",
  Uri => "uri",
  Uuid => "uuid",
  DateTime => "date-time",
  Date => "date",
  Ipv4 => "ipv4",
  Ipv6 => "ipv6",
  Hostname => "hostname",
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum TupleRest {
  Closed,
  Open,
  Schema(#[serde(with = "guarded_schema_box")] Box<SchemaType>),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ObjectAdditional {
  Closed,
  Open,
  Schema(#[serde(with = "guarded_schema_box")] Box<SchemaType>),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SchemaType {
  Boolean,
  Number {
    min: Option<f64>,
    max: Option<f64>,
    integer: bool,
    #[serde(default)]
    exclusive_min: Option<f64>,
    #[serde(default)]
    exclusive_max: Option<f64>,
    #[serde(default)]
    multiple_of: Option<f64>,
  },
  String {
    min_len: Option<usize>,
    max_len: Option<usize>,
    one_of: Option<Vec<String>>,
    #[serde(default)]
    format: Option<StringFormat>,
  },
  Array {
    #[serde(with = "guarded_schema_box")]
    items: Box<SchemaType>,
    max_items: Option<usize>,
    #[serde(default)]
    min_items: Option<usize>,
    #[serde(default)]
    unique_items: bool,
  },
  Object {
    #[serde(with = "guarded_schema_map")]
    fields: BTreeMap<String, Field>,
    additional: ObjectAdditional,
    #[serde(default)]
    min_properties: Option<usize>,
    #[serde(default)]
    max_properties: Option<usize>,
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
    #[serde(default)]
    min_properties: Option<usize>,
    #[serde(default)]
    max_properties: Option<usize>,
  },
  Integer {
    min: Option<i64>,
    max: Option<i64>,
    #[serde(default)]
    exclusive_min: Option<i64>,
    #[serde(default)]
    exclusive_max: Option<i64>,
    #[serde(default)]
    multiple_of: Option<i64>,
  },
  OneOf {
    #[serde(with = "guarded_schema_seq")]
    variants: Vec<SchemaType>,
  },
  AllOf {
    #[serde(with = "guarded_schema_seq")]
    variants: Vec<SchemaType>,
  },
  Tuple {
    #[serde(with = "guarded_schema_seq")]
    prefix_items: Vec<SchemaType>,
    rest: TupleRest,
    #[serde(default)]
    min_items: Option<usize>,
    #[serde(default)]
    max_items: Option<usize>,
    #[serde(default)]
    unique_items: bool,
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
    let (ed, es) = (!s.is_human_readable() || self.default.is_some(), !s.is_human_readable() || self.description.is_some());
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

macro_rules! seq_builder_setters {
  () => {
    pub fn min_items(mut self, min: usize) -> Self {
      self.min_items = Some(min);
      self
    }
    pub fn max_items(mut self, max: usize) -> Self {
      self.max_items = Some(max);
      self
    }
    pub fn unique_items(mut self, unique: bool) -> Self {
      self.unique_items = unique;
      self
    }
  };
}

#[derive(Debug, Clone)]
pub struct ArrayBuilder {
  items: SchemaType,
  max_items: Option<usize>,
  min_items: Option<usize>,
  unique_items: bool,
}
impl ArrayBuilder {
  seq_builder_setters!();
  pub fn build(self) -> SchemaType {
    SchemaType::Array { items: Box::new(self.items), max_items: self.max_items, min_items: self.min_items, unique_items: self.unique_items }
  }
}

macro_rules! rest_builder_setters {
  ($field:ident: $ty:ident; $closed:ident, $open:ident, $schema:ident) => {
    pub fn $closed(mut self) -> Self {
      self.$field = $ty::Closed;
      self
    }
    pub fn $open(mut self) -> Self {
      self.$field = $ty::Open;
      self
    }
    pub fn $schema(mut self, schema: SchemaType) -> Self {
      self.$field = $ty::Schema(Box::new(schema));
      self
    }
  };
}

#[derive(Debug, Clone)]
pub struct TupleBuilder {
  prefix_items: Vec<SchemaType>,
  rest: TupleRest,
  min_items: Option<usize>,
  max_items: Option<usize>,
  unique_items: bool,
}
impl TupleBuilder {
  rest_builder_setters!(rest: TupleRest; closed, open, rest);
  seq_builder_setters!();
  pub fn build(self) -> SchemaType {
    SchemaType::Tuple { prefix_items: self.prefix_items, rest: self.rest, min_items: self.min_items, max_items: self.max_items, unique_items: self.unique_items }
  }
}

#[derive(Debug, Clone)]
pub struct ObjectBuilder {
  fields: BTreeMap<String, Field>,
  additional: ObjectAdditional,
  min_properties: Option<usize>,
  max_properties: Option<usize>,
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
  pub fn required_field(self, name: &str, schema: SchemaType) -> Self {
    self.field(name, schema, true)
  }
  pub fn optional_field(self, name: &str, schema: SchemaType) -> Self {
    self.field(name, schema, false)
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
  rest_builder_setters!(additional: ObjectAdditional; strict, lenient, catchall);
  pub fn min_properties(mut self, min: usize) -> Self {
    self.min_properties = Some(min);
    self
  }
  pub fn max_properties(mut self, max: usize) -> Self {
    self.max_properties = Some(max);
    self
  }
  pub fn build(self) -> SchemaType {
    SchemaType::Object { fields: self.fields, additional: self.additional, min_properties: self.min_properties, max_properties: self.max_properties }
  }
}

macro_rules! schema_ctors {
  ($(const $m:ident($($a:ident: $t:ty),*) -> $r:ty => $e:expr;)+) => { $(pub const fn $m($($a: $t),*) -> $r { $e })+ };
  ($($m:ident($($a:ident: $t:ty),*) -> $r:ty => $e:expr;)+) => { $(pub fn $m($($a: $t),*) -> $r { $e })+ };
}
macro_rules! schema_opt_setters {
  ($($m:ident($t:ty) => $($v:ident.$f:ident)|+;)+) => {
    $(pub fn $m(mut self, val: $t) -> Self {
      match &mut self {
        $(Self::$v { $f, .. } => *$f = Some(val),)+
        _ => {}
      }
      self
    })+
  };
}
impl SchemaType {
  schema_ctors! {
    const boolean() -> Self => Self::Boolean;
    const string() -> Self => Self::String { min_len: None, max_len: None, one_of: None, format: None };
    const string_format(format: StringFormat) -> Self => Self::String { min_len: None, max_len: None, one_of: None, format: Some(format) };
    const number() -> Self => Self::Number { min: None, max: None, integer: false, exclusive_min: None, exclusive_max: None, multiple_of: None };
    const integer() -> Self => Self::Integer { min: None, max: None, exclusive_min: None, exclusive_max: None, multiple_of: None };
    const integer_range(min: Option<i64>, max: Option<i64>) -> Self => Self::Integer { min, max, exclusive_min: None, exclusive_max: None, multiple_of: None };
    const number_range(min: Option<f64>, max: Option<f64>) -> Self => Self::Number { min, max, integer: false, exclusive_min: None, exclusive_max: None, multiple_of: None };
    const integer_exclusive_range(exclusive_min: Option<i64>, exclusive_max: Option<i64>) -> Self => Self::Integer { min: None, max: None, exclusive_min, exclusive_max, multiple_of: None };
    const number_exclusive_range(exclusive_min: Option<f64>, exclusive_max: Option<f64>) -> Self => Self::Number { min: None, max: None, integer: false, exclusive_min, exclusive_max, multiple_of: None };
  }
  schema_ctors! {
    array(items: SchemaType) -> ArrayBuilder => ArrayBuilder { items, max_items: None, min_items: None, unique_items: false };
    map(values: SchemaType) -> Self => Self::Map { values: Box::new(values), min_properties: None, max_properties: None };
    object() -> ObjectBuilder => ObjectBuilder { fields: BTreeMap::new(), additional: ObjectAdditional::Closed, min_properties: None, max_properties: None, last: None };
  }
  pub fn tuple(prefix_items: impl Into<Vec<SchemaType>>) -> TupleBuilder {
    TupleBuilder { prefix_items: prefix_items.into(), rest: TupleRest::Closed, min_items: None, max_items: None, unique_items: false }
  }
  pub fn one_of(values: impl IntoIterator<Item = impl Into<String>>) -> Self {
    Self::String { min_len: None, max_len: None, one_of: Some(values.into_iter().map(Into::into).collect()), format: None }
  }
  schema_opt_setters! {
    with_format(StringFormat) => String.format;
    exclusive_min_f64(f64) => Number.exclusive_min;
    exclusive_max_f64(f64) => Number.exclusive_max;
    multiple_of_f64(f64) => Number.multiple_of;
    exclusive_min_i64(i64) => Integer.exclusive_min;
    exclusive_max_i64(i64) => Integer.exclusive_max;
    multiple_of_i64(i64) => Integer.multiple_of;
    min_properties(usize) => Object.min_properties | Map.min_properties;
    max_properties(usize) => Object.max_properties | Map.max_properties;
  }
  pub fn optional(self) -> Self {
    Self::Optional { inner: Box::new(self) }
  }
  pub fn union(variants: impl Into<Vec<SchemaType>>) -> Self {
    Self::Union { variants: variants.into() }
  }
  pub fn all_of(variants: impl Into<Vec<SchemaType>>) -> Self {
    Self::AllOf { variants: variants.into() }
  }
  pub fn extend(mut self, extra: impl IntoIterator<Item = (impl Into<String>, Field)>) -> Self {
    if let Self::Object { fields, .. } = &mut self {
      fields.extend(extra.into_iter().map(|(k, f)| (k.into(), f)));
    }
    self
  }
  pub fn merge(mut self, other: Self) -> Self {
    if let (Self::Object { fields, additional, min_properties, max_properties }, Self::Object { fields: rhs, additional: ra, min_properties: rmin, max_properties: rmax }) = (&mut self, other) {
      fields.extend(rhs);
      *additional = ra;
      if rmin.is_some() {
        *min_properties = rmin;
      }
      if rmax.is_some() {
        *max_properties = rmax;
      }
    }
    self
  }
  pub fn pick(mut self, keys: impl IntoIterator<Item = impl AsRef<str>>) -> Self {
    if let Self::Object { fields, .. } = &mut self {
      let keep: Vec<_> = keys.into_iter().collect();
      let set: HashSet<&str> = keep.iter().map(AsRef::as_ref).collect();
      fields.retain(|k, _| set.contains(k.as_str()));
    }
    self
  }
  pub fn omit(mut self, keys: impl IntoIterator<Item = impl AsRef<str>>) -> Self {
    if let Self::Object { fields, .. } = &mut self {
      keys.into_iter().for_each(|k| {
        fields.remove(k.as_ref());
      });
    }
    self
  }
  fn set_required(mut self, req: bool) -> Self {
    if let Self::Object { fields, .. } = &mut self {
      fields.values_mut().for_each(|f| f.required = req);
    }
    self
  }
  pub fn partial(self) -> Self {
    self.set_required(false)
  }
  pub fn required(self) -> Self {
    self.set_required(true)
  }
  pub fn name(&self) -> &'static str {
    match self {
      Self::Boolean => "boolean",
      Self::Number { .. } | Self::Integer { .. } => "number",
      Self::String { .. } => "string",
      Self::Array { .. } | Self::Tuple { .. } => "array",
      Self::Object { .. } => "object",
      Self::Union { .. } => "union",
      Self::OneOf { .. } => "oneOf",
      Self::AllOf { .. } => "allOf",
      Self::Optional { .. } => "optional",
      Self::Map { .. } => "map",
    }
  }
  pub fn to_json_schema(&self, title: Option<&str>, description: Option<&str>) -> ConfigValue {
    let cap = 1 + usize::from(title.is_some()) + usize::from(description.is_some()) + self.json_schema_entry_cap();
    let mut e = Vec::with_capacity(cap);
    e.push(("$schema".into(), ConfigValue::String("https://json-schema.org/draft/2020-12/schema".into())));
    push_opt(&mut e, "title", title.map(|s| ConfigValue::String(s.into())));
    push_opt(&mut e, "description", description.map(|s| ConfigValue::String(s.into())));
    self.write_json_schema(0, &mut e);
    ConfigValue::Object(ConfigObject::from_unique_entries(e))
  }
  fn json_schema_entry_cap(&self) -> usize {
    match self {
      Self::Boolean | Self::Union { .. } | Self::OneOf { .. } | Self::AllOf { .. } | Self::Optional { .. } => 1,
      Self::Map { min_properties, max_properties, .. } => 2 + usize::from(min_properties.is_some()) + usize::from(max_properties.is_some()),
      Self::Array { max_items, min_items, unique_items, .. } => 2 + usize::from(min_items.is_some()) + usize::from(max_items.is_some()) + usize::from(*unique_items),
      Self::Tuple { rest, min_items, max_items, unique_items, .. } => {
        2 + usize::from(!matches!(rest, TupleRest::Open)) + usize::from(min_items.is_some()) + usize::from(max_items.is_some()) + usize::from(*unique_items)
      }
      Self::Number { min, max, exclusive_min, exclusive_max, multiple_of, .. } => {
        1 + usize::from(min.is_some()) + usize::from(max.is_some()) + usize::from(exclusive_min.is_some()) + usize::from(exclusive_max.is_some()) + usize::from(multiple_of.is_some())
      }
      Self::Integer { min, max, exclusive_min, exclusive_max, multiple_of } => {
        1 + usize::from(min.is_some()) + usize::from(max.is_some()) + usize::from(exclusive_min.is_some()) + usize::from(exclusive_max.is_some()) + usize::from(multiple_of.is_some())
      }
      Self::String { min_len, max_len, one_of, format } => 1 + usize::from(min_len.is_some()) + usize::from(max_len.is_some()) + usize::from(one_of.is_some()) + usize::from(format.is_some()),
      Self::Object { additional, min_properties, max_properties, .. } => {
        3 + usize::from(!matches!(additional, ObjectAdditional::Open)) + usize::from(min_properties.is_some()) + usize::from(max_properties.is_some())
      }
    }
  }
  fn build_json_schema_node(&self, depth: usize, desc: Option<&String>, default: Option<&ConfigValue>) -> ConfigValue {
    use ConfigValue as V;
    if depth >= MAX_SCHEMA_DEPTH {
      return V::Object(ConfigObject::new());
    }
    macro_rules! small_obj {
      ($($k:literal => $v:expr),+ $(,)?) => { V::Object(ConfigObject::from_small_array([$(($k.into(), $v)),+])) };
      (opt_def $def:expr; $($k:literal => $v:expr),+ $(,)?) => {
        match $def {
          None => small_obj!($($k => $v),+),
          Some(d) => small_obj!($($k => $v),+, "default" => d.clone()),
        }
      };
    }
    if desc.is_none() {
      match (self, default) {
        (Self::Boolean, None) => return small_obj!("type" => V::String("boolean".into())),
        (Self::Integer { min: Some(lo), max: Some(hi), exclusive_min: None, exclusive_max: None, multiple_of: None }, def) => {
          return small_obj!(opt_def def; "type" => V::String("integer".into()), "minimum" => V::Int(*lo), "maximum" => V::Int(*hi));
        }
        (Self::String { min_len: None, max_len: None, one_of: None, format: None }, None) => return small_obj!("type" => V::String("string".into())),
        (Self::String { min_len: None, max_len: None, one_of: Some(vals), format: None }, def) => {
          return small_obj!(opt_def def; "type" => V::String("string".into()), "enum" => V::Array(vals.iter().cloned().map(V::String).collect()));
        }
        (Self::String { min_len: Some(lo), max_len: Some(hi), one_of: None, format: None }, None) => {
          return small_obj!(
            "type" => V::String("string".into()),
            "minLength" => V::Int(i64::try_from(*lo).unwrap_or(i64::MAX)),
            "maxLength" => V::Int(i64::try_from(*hi).unwrap_or(i64::MAX)),
          );
        }
        (Self::Number { min: Some(lo), max: Some(hi), integer: false, exclusive_min: None, exclusive_max: None, multiple_of: None }, None) if lo.is_finite() && hi.is_finite() => {
          return small_obj!("type" => V::String("number".into()), "minimum" => V::Float(*lo), "maximum" => V::Float(*hi));
        }
        (Self::Union { variants }, None) => {
          return small_obj!("anyOf" => V::Array(variants.iter().map(|s| s.build_json_schema_node(depth + 1, None, None)).collect()));
        }
        (Self::Map { values, min_properties: None, max_properties: None }, None) => {
          return small_obj!("type" => V::String("object".into()), "additionalProperties" => values.build_json_schema_node(depth + 1, None, None));
        }
        (Self::Object { fields, additional, min_properties: None, max_properties: None }, None) => {
          let (props, req) = Self::build_object_props(fields, depth + 1);
          let ap = match additional {
            ObjectAdditional::Closed => Some(V::Bool(false)),
            ObjectAdditional::Open => None,
            ObjectAdditional::Schema(s) => Some(s.build_json_schema_node(depth + 1, None, None)),
          };
          return match (!req.is_empty(), ap) {
            (true, Some(ap)) => small_obj!("type" => V::String("object".into()), "properties" => props, "required" => V::Array(req), "additionalProperties" => ap),
            (true, None) => small_obj!("type" => V::String("object".into()), "properties" => props, "required" => V::Array(req)),
            (false, Some(ap)) => small_obj!("type" => V::String("object".into()), "properties" => props, "additionalProperties" => ap),
            (false, None) => small_obj!("type" => V::String("object".into()), "properties" => props),
          };
        }
        _ => {}
      }
    }
    let cap = self.json_schema_entry_cap() + usize::from(desc.is_some()) + usize::from(default.is_some());
    let mut out = Vec::with_capacity(cap);
    self.write_json_schema(depth, &mut out);
    if let Some(d) = desc {
      out.push(("description".into(), V::String(d.clone())));
    }
    if let Some(def) = default {
      out.push(("default".into(), def.clone()));
    }
    V::Object(ConfigObject::from_unique_entries(out))
  }
  fn build_object_props(fields: &BTreeMap<String, Field>, child_depth: usize) -> (ConfigValue, Vec<ConfigValue>) {
    use ConfigValue as V;
    let mut req = Vec::with_capacity(fields.len());
    let mut iter = fields.iter().map(|(name, field)| {
      if field.required {
        req.push(V::String(name.clone()));
      }
      (name.clone(), field.schema.build_json_schema_node(child_depth, field.description.as_ref(), field.default.as_ref()))
    });
    macro_rules! small_props {
      ($($x:ident),+) => {
        if let [$(Some($x)),+] = [$({ let _ = stringify!($x); iter.next() }),+] {
          ConfigObject::from_small_array([$($x),+])
        } else {
          ConfigObject::new()
        }
      };
    }
    let props_obj = match fields.len() {
      0 => ConfigObject::new(),
      1 => small_props!(a),
      2 => small_props!(a, b),
      3 => small_props!(a, b, c),
      4 => small_props!(a, b, c, d),
      5 => small_props!(a, b, c, d, e),
      _ => ConfigObject::from_unique_entries(iter.collect()),
    };
    (V::Object(props_obj), req)
  }
  fn write_json_schema(&self, depth: usize, out: &mut Vec<(String, ConfigValue)>) {
    use ConfigValue as V;
    if depth >= MAX_SCHEMA_DEPTH {
      return;
    }
    let int_len = |n: usize| V::Int(i64::try_from(n).unwrap_or(i64::MAX));
    let type_name = match self {
      Self::Union { .. } | Self::OneOf { .. } | Self::AllOf { .. } | Self::Optional { .. } => None,
      Self::Number { integer: true, .. } | Self::Integer { .. } => Some("integer"),
      Self::Map { .. } => Some("object"),
      _ => Some(self.name()),
    };
    push_opt(out, "type", type_name.map(|s| V::String(s.into())));
    match self {
      Self::Boolean => {}
      Self::Number { min, max, exclusive_min, exclusive_max, multiple_of, .. } => {
        push_opt(out, "minimum", min.filter(|v| v.is_finite()).map(V::Float));
        push_opt(out, "maximum", max.filter(|v| v.is_finite()).map(V::Float));
        push_opt(out, "exclusiveMinimum", exclusive_min.filter(|v| v.is_finite()).map(V::Float));
        push_opt(out, "exclusiveMaximum", exclusive_max.filter(|v| v.is_finite()).map(V::Float));
        push_opt(out, "multipleOf", multiple_of.filter(|v| v.is_finite() && *v > 0.0).map(V::Float));
      }
      Self::Integer { min, max, exclusive_min, exclusive_max, multiple_of } => {
        push_opt(out, "minimum", min.map(V::Int));
        push_opt(out, "maximum", max.map(V::Int));
        push_opt(out, "exclusiveMinimum", exclusive_min.map(V::Int));
        push_opt(out, "exclusiveMaximum", exclusive_max.map(V::Int));
        push_opt(out, "multipleOf", multiple_of.filter(|&v| v > 0).map(V::Int));
      }
      Self::String { min_len, max_len, one_of, format } => {
        push_opt(out, "minLength", min_len.map(int_len));
        push_opt(out, "maxLength", max_len.map(int_len));
        push_opt(out, "format", format.map(|f| V::String(f.as_str().into())));
        push_opt(out, "enum", one_of.as_ref().map(|vals| V::Array(vals.iter().cloned().map(V::String).collect())));
      }
      Self::Array { items, max_items, min_items, unique_items } => {
        out.push(("items".into(), items.build_json_schema_node(depth + 1, None, None)));
        push_opt(out, "minItems", min_items.map(int_len));
        push_opt(out, "maxItems", max_items.map(int_len));
        push_opt(out, "uniqueItems", (*unique_items).then_some(V::Bool(true)));
      }
      Self::Tuple { prefix_items, rest, min_items, max_items, unique_items } => {
        out.push(("prefixItems".into(), V::Array(prefix_items.iter().map(|s| s.build_json_schema_node(depth + 1, None, None)).collect())));
        match rest {
          TupleRest::Closed => out.push(("items".into(), V::Bool(false))),
          TupleRest::Open => {}
          TupleRest::Schema(s) => out.push(("items".into(), s.build_json_schema_node(depth + 1, None, None))),
        }
        push_opt(out, "minItems", min_items.map(int_len));
        push_opt(out, "maxItems", max_items.map(int_len));
        push_opt(out, "uniqueItems", (*unique_items).then_some(V::Bool(true)));
      }
      Self::Object { fields, additional, min_properties, max_properties } => {
        let (props, req) = Self::build_object_props(fields, depth + 1);
        out.push(("properties".into(), props));
        push_opt(out, "required", (!req.is_empty()).then_some(V::Array(req)));
        match additional {
          ObjectAdditional::Closed => out.push(("additionalProperties".into(), V::Bool(false))),
          ObjectAdditional::Open => {}
          ObjectAdditional::Schema(s) => out.push(("additionalProperties".into(), s.build_json_schema_node(depth + 1, None, None))),
        }
        push_opt(out, "minProperties", min_properties.map(int_len));
        push_opt(out, "maxProperties", max_properties.map(int_len));
      }
      Self::Union { variants } => out.push(("anyOf".into(), V::Array(variants.iter().map(|s| s.build_json_schema_node(depth + 1, None, None)).collect()))),
      Self::OneOf { variants } => out.push(("oneOf".into(), V::Array(variants.iter().map(|s| s.build_json_schema_node(depth + 1, None, None)).collect()))),
      Self::AllOf { variants } => out.push(("allOf".into(), V::Array(variants.iter().map(|s| s.build_json_schema_node(depth + 1, None, None)).collect()))),
      Self::Optional { inner } => {
        out.push(("anyOf".into(), V::Array(vec![inner.build_json_schema_node(depth + 1, None, None), V::Object(ConfigObject::from_small_array([("type".into(), V::String("null".into()))]))])));
      }
      Self::Map { values, min_properties, max_properties } => {
        out.push(("additionalProperties".into(), values.build_json_schema_node(depth + 1, None, None)));
        push_opt(out, "minProperties", min_properties.map(int_len));
        push_opt(out, "maxProperties", max_properties.map(int_len));
      }
    }
  }
  #[cfg(feature = "json-schema-import")]
  pub fn from_json_schema(value: &ConfigValue) -> Result<Self, SchemaError> {
    import::from_json_schema(value)
  }
}

#[cfg(feature = "json-schema-import")]
mod import {
  use super::*;
  use crate::eval::{NUM_EXCL_MAX, NUM_EXCL_MIN, NUM_HAS_MAX, NUM_HAS_MIN, PathPart, fold_f64_bounds, fold_i64_bounds, format_json_path};
  use crate::value::{SmallStrTable, f64_as_exact_i64, hash_seed};
  use std::borrow::Cow;

  pub(super) fn from_json_schema(value: &ConfigValue) -> Result<SchemaType, SchemaError> {
    let Some(root) = value.as_object_ref() else {
      return Err(SchemaError { path: "$".into(), message: format!("expected schema object, got {}", value.kind()) });
    };
    let mut ctx = ImportCtx { root, active_refs: Vec::new(), segs: Vec::with_capacity(16), nodes: 0, ref_cache: SmallStrTable::new() };
    ctx.parse_object_node(root, 0).map(|(s, _, _)| s)
  }

  macro_rules! define_keywords {
  (valid: [$($id:ident, $kw:ident => $name:literal = $idx:expr;)+] meta: [$($mid:ident => $mname:literal = $midx:expr;)+] total: $total:expr;) => {
    $(const $id: usize = $idx; const $kw: u32 = 1 << $id;)+
    $(const $mid: usize = $midx;)+
    const KW_SLOTS: usize = $total;
    enum KwKind {
      Valid(usize),
      Meta(Option<usize>),
      Unknown,
    }
    #[inline]
    fn classify_keyword(k: &str) -> KwKind {
      match k {
        $($name => KwKind::Valid($id),)+
        $($mname => KwKind::Meta(Some($mid)),)+
        "title" | "$schema" | "$id" | "$defs" | "definitions" | "examples" | "$comment" | "deprecated" | "readOnly" | "writeOnly" => KwKind::Meta(None),
        _ => KwKind::Unknown,
      }
    }
  };
}
  define_keywords! {
    valid: [
      ID_REF, KW_REF => "$ref" = 0;
      ID_ANY_OF, KW_ANY_OF => "anyOf" = 1;
      ID_ONE_OF, KW_ONE_OF => "oneOf" = 2;
      ID_ALL_OF, KW_ALL_OF => "allOf" = 3;
      ID_TYPE, KW_TYPE => "type" = 4;
      ID_CONST, KW_CONST => "const" = 5;
      ID_ENUM, KW_ENUM => "enum" = 6;
      ID_MINIMUM, KW_MINIMUM => "minimum" = 7;
      ID_MAXIMUM, KW_MAXIMUM => "maximum" = 8;
      ID_EXCL_MIN, KW_EXCL_MIN => "exclusiveMinimum" = 9;
      ID_EXCL_MAX, KW_EXCL_MAX => "exclusiveMaximum" = 10;
      ID_MIN_LEN, KW_MIN_LEN => "minLength" = 11;
      ID_MAX_LEN, KW_MAX_LEN => "maxLength" = 12;
      ID_FORMAT, KW_FORMAT => "format" = 13;
      ID_ITEMS, KW_ITEMS => "items" = 14;
      ID_MIN_ITEMS, KW_MIN_ITEMS => "minItems" = 15;
      ID_MAX_ITEMS, KW_MAX_ITEMS => "maxItems" = 16;
      ID_UNIQUE_ITEMS, KW_UNIQUE_ITEMS => "uniqueItems" = 17;
      ID_PROPERTIES, KW_PROPERTIES => "properties" = 18;
      ID_REQUIRED, KW_REQUIRED => "required" = 19;
      ID_ADDL_PROPS, KW_ADDL_PROPS => "additionalProperties" = 20;
      ID_PREFIX_ITEMS, KW_PREFIX_ITEMS => "prefixItems" = 21;
      ID_MULTIPLE_OF, KW_MULTIPLE_OF => "multipleOf" = 22;
      ID_MIN_PROPS, KW_MIN_PROPS => "minProperties" = 23;
      ID_MAX_PROPS, KW_MAX_PROPS => "maxProperties" = 24;
    ]
    meta: [
      ID_DESCRIPTION => "description" = 25;
      ID_DEFAULT => "default" = 26;
    ]
    total: 27;
  }

  #[inline]
  fn is_map_object(seen: u32, vals: &[Option<&ConfigValue>; KW_SLOTS]) -> bool {
    (seen & KW_PROPERTIES) == 0 && matches!(vals[ID_ADDL_PROPS], Some(ConfigValue::Object(_)))
  }
  #[inline]
  fn allowed_keywords_for_type(ty: &str, seen: u32, vals: &[Option<&ConfigValue>; KW_SLOTS]) -> Option<u32> {
    match ty {
      "boolean" => Some(KW_TYPE),
      "number" | "integer" => Some(KW_TYPE | KW_MINIMUM | KW_MAXIMUM | KW_EXCL_MIN | KW_EXCL_MAX | KW_MULTIPLE_OF),
      "string" => Some(KW_TYPE | KW_MIN_LEN | KW_MAX_LEN | KW_FORMAT | KW_CONST | KW_ENUM),
      "array" => Some(KW_TYPE | KW_ITEMS | KW_PREFIX_ITEMS | KW_MIN_ITEMS | KW_MAX_ITEMS | KW_UNIQUE_ITEMS),
      "object" if is_map_object(seen, vals) => Some(KW_TYPE | KW_ADDL_PROPS | KW_MIN_PROPS | KW_MAX_PROPS),
      "object" => Some(KW_TYPE | KW_PROPERTIES | KW_REQUIRED | KW_ADDL_PROPS | KW_MIN_PROPS | KW_MAX_PROPS),
      _ => None,
    }
  }

  struct ImportCtx<'a> {
    root: &'a ConfigObject,
    active_refs: Vec<&'a ConfigValue>,
    segs: Vec<PathPart<'a>>,
    nodes: usize,
    ref_cache: SmallStrTable<'a, &'a ConfigValue>,
  }
  impl<'a> ImportCtx<'a> {
    fn path(&self) -> String {
      format_json_path(self.segs.iter().copied())
    }
    fn err(&self, message: impl Into<String>) -> SchemaError {
      SchemaError { path: self.path(), message: message.into() }
    }
    fn err_at(&mut self, seg: PathPart<'a>, message: impl Into<String>) -> SchemaError {
      self.segs.push(seg);
      let e = self.err(message);
      self.segs.pop();
      e
    }
    fn err_at2(&mut self, a: PathPart<'a>, b: PathPart<'a>, message: impl Into<String>) -> SchemaError {
      self.segs.push(a);
      self.segs.push(b);
      let e = self.err(message);
      self.segs.pop();
      self.segs.pop();
      e
    }
    fn with_seg<T>(&mut self, seg: PathPart<'a>, f: impl FnOnce(&mut Self) -> Result<T, SchemaError>) -> Result<T, SchemaError> {
      self.segs.push(seg);
      let res = f(self);
      self.segs.pop();
      res
    }
    fn parse_opt<T>(
      &mut self, vals: &[Option<&'a ConfigValue>; KW_SLOTS], id: usize, kw: &'static str, f: fn(&mut Self, &'static str, &ConfigValue) -> Result<T, SchemaError>,
    ) -> Result<Option<T>, SchemaError> {
      vals[id].map(|v| f(self, kw, v)).transpose()
    }
    fn check_usize_range(&self, lo: Option<usize>, hi: Option<usize>, lo_kw: &str, hi_kw: &str) -> Result<(), SchemaError> {
      if let (Some(lo), Some(hi)) = (lo, hi)
        && lo > hi
      {
        return Err(self.err(format!("{lo_kw} {lo} exceeds {hi_kw} {hi}")));
      }
      Ok(())
    }
    fn parse_schema_array(&mut self, val: &'a ConfigValue, non_arr_msg: &str, empty_msg: &str, depth: usize) -> Result<Vec<SchemaType>, SchemaError> {
      let Some(arr) = val.as_array() else {
        return Err(self.err(format!("{non_arr_msg}, got {}", val.kind())));
      };
      if arr.is_empty() {
        return Err(self.err(empty_msg));
      }
      let mut out = Vec::with_capacity(arr.len());
      for (i, item) in arr.iter().enumerate() {
        out.push(self.with_seg(PathPart::Index(i), |c| c.parse_value(item, depth + 1))?);
      }
      Ok(out)
    }
    fn parse_bool_or_schema<T>(&mut self, val: Option<&'a ConfigValue>, kw: &'static str, depth: usize, open: T, closed: T, wrap: impl FnOnce(Box<SchemaType>) -> T) -> Result<T, SchemaError> {
      match val {
        None | Some(ConfigValue::Bool(true)) => Ok(open),
        Some(ConfigValue::Bool(false)) => Ok(closed),
        Some(v @ ConfigValue::Object(_)) => Ok(wrap(Box::new(self.with_seg(PathPart::Field(kw), |c| c.parse_value(v, depth + 1))?))),
        Some(other) => Err(self.err_at(PathPart::Field(kw), format!("\"{kw}\" must be a boolean or schema object, got {}", other.kind()))),
      }
    }
    fn parse_value(&mut self, value: &'a ConfigValue, depth: usize) -> Result<SchemaType, SchemaError> {
      let Some(obj) = value.as_object_ref() else {
        return Err(self.err(format!("expected schema object, got {}", value.kind())));
      };
      self.parse_object_node(obj, depth).map(|(s, _, _)| s)
    }
    fn reject_disallowed_keywords(&mut self, obj: &'a ConfigObject, seen: u32, allowed: u32, context: &str) -> Result<(), SchemaError> {
      if seen & !allowed == 0 {
        return Ok(());
      }
      for (k, _) in obj.as_slice() {
        if let KwKind::Valid(id) = classify_keyword(k)
          && ((1u32 << id) & !allowed) != 0
        {
          return Err(self.err_at(PathPart::Field(k), format!("unsupported \"{k}\" keyword on {context}")));
        }
      }
      Ok(())
    }
    fn parse_object_node(&mut self, obj: &'a ConfigObject, depth: usize) -> Result<(SchemaType, Option<&'a ConfigValue>, Option<&'a ConfigValue>), SchemaError> {
      if depth >= MAX_SCHEMA_DEPTH {
        return Err(self.err(format!("schema nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})")));
      }
      if self.nodes >= MAX_SCHEMA_NODES {
        return Err(self.err(format!("schema node limit exceeded (limit: {MAX_SCHEMA_NODES})")));
      }
      self.nodes += 1;
      let slice = obj.as_slice();
      if let [(k, v)] = slice
        && k == "$ref"
      {
        return Ok((self.resolve_ref(v, depth)?, None, None));
      }
      let mut vals: [Option<&'a ConfigValue>; KW_SLOTS] = [None; KW_SLOTS];
      let mut seen: u32 = 0;
      for (k, v) in slice {
        match classify_keyword(k) {
          KwKind::Valid(id) => {
            seen |= 1u32 << id;
            vals[id] = Some(v);
          }
          KwKind::Meta(Some(id)) => vals[id] = Some(v),
          KwKind::Meta(None) => {}
          KwKind::Unknown => return Err(self.err_at(PathPart::Field(k), format!("unsupported JSON Schema keyword \"{k}\""))),
        }
      }
      let (desc, def) = (vals[ID_DESCRIPTION], vals[ID_DEFAULT]);
      let schema = if let Some(ref_val) = vals[ID_REF] {
        self.reject_disallowed_keywords(obj, seen, KW_REF, "$ref schema")?;
        self.resolve_ref(ref_val, depth)?
      } else if let Some(any_of) = vals[ID_ANY_OF] {
        self.reject_disallowed_keywords(obj, seen, KW_ANY_OF, "anyOf schema")?;
        self.with_seg(PathPart::Field("anyOf"), |c| c.parse_union_keyword(any_of, false, depth))?
      } else if let Some(one_of) = vals[ID_ONE_OF] {
        self.reject_disallowed_keywords(obj, seen, KW_ONE_OF, "oneOf schema")?;
        self.with_seg(PathPart::Field("oneOf"), |c| c.parse_union_keyword(one_of, true, depth))?
      } else if let Some(all_of) = vals[ID_ALL_OF] {
        self.reject_disallowed_keywords(obj, seen, KW_ALL_OF, "allOf schema")?;
        self.with_seg(PathPart::Field("allOf"), |c| {
          c.parse_schema_array(all_of, "expected array of schemas", "\"allOf\" schema array must not be empty", depth).map(|variants| SchemaType::AllOf { variants })
        })?
      } else if let Some(type_val) = vals[ID_TYPE] {
        self.parse_typed(obj, type_val, seen, &vals, depth)?
      } else if (seen & (KW_CONST | KW_ENUM)) != 0 {
        self.reject_disallowed_keywords(obj, seen, KW_MIN_LEN | KW_MAX_LEN | KW_FORMAT | KW_CONST | KW_ENUM, "string schema")?;
        self.parse_string(&vals)?
      } else if (seen & (KW_PROPERTIES | KW_ADDL_PROPS)) != 0 {
        self.parse_object(obj, seen, &vals, depth)?
      } else if (seen & (KW_ITEMS | KW_PREFIX_ITEMS)) != 0 {
        self.reject_disallowed_keywords(obj, seen, KW_ITEMS | KW_PREFIX_ITEMS | KW_MIN_ITEMS | KW_MAX_ITEMS | KW_UNIQUE_ITEMS, "array schema")?;
        self.parse_array(&vals, depth)?
      } else {
        return Err(self.err("schema object must specify \"type\", \"$ref\", \"anyOf\", \"oneOf\", \"allOf\", \"const\", or \"enum\""));
      };
      Ok((schema, desc, def))
    }
    fn resolve_ref(&mut self, ref_val: &'a ConfigValue, depth: usize) -> Result<SchemaType, SchemaError> {
      let Some(ptr) = ref_val.as_str() else {
        return Err(self.err_at(PathPart::Field("$ref"), format!("$ref must be a string, got {}", ref_val.kind())));
      };
      if ptr == "#" {
        return Err(self.err_at(PathPart::Field("$ref"), "circular $ref \"#\""));
      }
      let target = if let Some(&target) = self.ref_cache.get(ptr) {
        target
      } else {
        if !ptr.starts_with("#/") {
          let msg = if ptr.starts_with('#') { format!("unsupported local $ref \"{ptr}\": expected JSON Pointer starting with \"#/\"") } else { format!("remote $ref URI \"{ptr}\" is not supported") };
          return Err(self.err_at(PathPart::Field("$ref"), msg));
        }
        let mut parts = ptr[2..].split('/');
        let first = parts.next().unwrap_or("");
        if first != "$defs" && first != "definitions" {
          return Err(self.err_at(PathPart::Field("$ref"), format!("unsupported local $ref \"{ptr}\": pointer must target #/$defs/... or #/definitions/...")));
        }
        let Some(mut cur) = self.root.get(first) else {
          return Err(self.err_at(PathPart::Field("$ref"), format!("unresolvable $ref \"{ptr}\": root has no \"{first}\"")));
        };
        let mut saw_segment = false;
        for raw in parts {
          saw_segment = true;
          let key = unescape_pointer_segment(raw).map_err(|m| self.err_at(PathPart::Field("$ref"), format!("invalid JSON Pointer \"{ptr}\": {m}")))?;
          cur = match cur {
            ConfigValue::Object(o) => o.get(&key),
            ConfigValue::Array(a) => parse_pointer_array_index(&key).and_then(|i| a.get(i)),
            _ => None,
          }
          .ok_or_else(|| self.err_at(PathPart::Field("$ref"), format!("unresolvable $ref \"{ptr}\"")))?;
        }
        if !saw_segment {
          return Err(self.err_at(PathPart::Field("$ref"), format!("unresolvable $ref \"{ptr}\": missing definition name")));
        }
        self.ref_cache.insert_if_absent(ptr, cur);
        cur
      };
      if self.active_refs.iter().any(|&a| std::ptr::eq(a, target)) {
        return Err(self.err_at(PathPart::Field("$ref"), format!("circular $ref \"{ptr}\"")));
      }
      self.active_refs.push(target);
      let res = self.parse_value(target, depth + 1);
      self.active_refs.pop();
      res
    }
    fn classify_null_branch(&mut self, branch: &'a ConfigValue) -> Result<bool, SchemaError> {
      let Some(obj) = branch.as_object_ref() else { return Ok(false) };
      let (mut has_null_type, mut has_null_const) = (false, false);
      let mut bad_key: Option<&'a str> = None;
      for (k, v) in obj.as_slice() {
        match k.as_str() {
          "type" if v.as_str() == Some("null") => has_null_type = true,
          "const" if v.is_null() => has_null_const = true,
          k if matches!(classify_keyword(k), KwKind::Meta(_)) => {}
          _ => {
            bad_key.get_or_insert(k.as_str());
          }
        }
      }
      if has_null_type || has_null_const {
        if let Some(bad) = bad_key {
          return Err(self.err_at(PathPart::Field(bad), format!("unsupported \"{bad}\" keyword on null schema")));
        }
        return Ok(true);
      }
      Ok(false)
    }
    fn parse_union_keyword(&mut self, val: &'a ConfigValue, exclusive: bool, depth: usize) -> Result<SchemaType, SchemaError> {
      let Some(branches) = val.as_array() else {
        return Err(self.err(format!("expected array of schemas, got {}", val.kind())));
      };
      if branches.is_empty() {
        return Err(self.err("union schema array must not be empty"));
      }
      let mut null_count: usize = 0;
      let mut non_null = Vec::with_capacity(branches.len());
      for (i, branch) in branches.iter().enumerate() {
        if self.with_seg(PathPart::Index(i), |c| c.classify_null_branch(branch))? {
          null_count += 1;
        } else {
          non_null.push(self.with_seg(PathPart::Index(i), |c| c.parse_value(branch, depth + 1))?);
        }
      }
      if non_null.is_empty() {
        return Err(self.err("standalone \"null\" type is not supported"));
      }
      if exclusive && (null_count > 1 || (null_count == 1 && non_null.iter().any(crate::eval::can_match_null))) {
        return Err(self.err("ambiguous \"oneOf\" with overlapping \"null\" branches"));
      }
      if null_count > 0
        && non_null.len() == 1
        && let Some(inner) = non_null.pop()
      {
        return Ok(SchemaType::Optional { inner: Box::new(inner) });
      }
      let union = if exclusive { SchemaType::OneOf { variants: non_null } } else { SchemaType::Union { variants: non_null } };
      Ok(if null_count > 0 { SchemaType::Optional { inner: Box::new(union) } } else { union })
    }
    fn parse_typed(&mut self, obj: &'a ConfigObject, type_val: &'a ConfigValue, seen: u32, vals: &[Option<&'a ConfigValue>; KW_SLOTS], depth: usize) -> Result<SchemaType, SchemaError> {
      match type_val {
        ConfigValue::String(t) => self.parse_single_type(obj, t, seen, vals, true, depth),
        ConfigValue::Array(arr) => {
          if arr.is_empty() {
            return Err(self.err_at(PathPart::Field("type"), "\"type\" array must not be empty"));
          }
          let mut has_null = false;
          let mut non_null = Vec::with_capacity(arr.len());
          for (i, item) in arr.iter().enumerate() {
            let Some(s) = item.as_str() else {
              return Err(self.err_at2(PathPart::Field("type"), PathPart::Index(i), format!("expected type name string, got {}", item.kind())));
            };
            if s == "null" {
              has_null = true;
            } else if !non_null.contains(&s) {
              non_null.push(s);
            }
          }
          if non_null.is_empty() {
            return Err(self.err_at(PathPart::Field("type"), "standalone \"null\" type is not supported"));
          }
          let inner = if non_null.len() == 1 {
            self.parse_single_type(obj, non_null[0], seen, vals, true, depth)?
          } else {
            let mut allowed: u32 = KW_TYPE;
            for &t in &non_null {
              let Some(bits) = allowed_keywords_for_type(t, seen, vals) else {
                return Err(self.err_at(PathPart::Field("type"), format!("unsupported schema type \"{t}\"")));
              };
              allowed |= bits & !(KW_CONST | KW_ENUM);
            }
            self.reject_disallowed_keywords(obj, seen, allowed, "multi-type schema")?;
            let mut variants = Vec::with_capacity(non_null.len());
            for t in non_null {
              variants.push(self.parse_single_type(obj, t, seen, vals, false, depth)?);
            }
            SchemaType::Union { variants }
          };
          Ok(if has_null { SchemaType::Optional { inner: Box::new(inner) } } else { inner })
        }
        _ => Err(self.err_at(PathPart::Field("type"), format!("\"type\" must be a string or array of strings, got {}", type_val.kind()))),
      }
    }
    fn parse_single_type(&mut self, obj: &'a ConfigObject, ty: &str, seen: u32, vals: &[Option<&'a ConfigValue>; KW_SLOTS], check_keywords: bool, depth: usize) -> Result<SchemaType, SchemaError> {
      if check_keywords && let Some(allowed) = allowed_keywords_for_type(ty, seen, vals) {
        let ctx = if ty == "object" && is_map_object(seen, vals) { "map schema" } else { ty };
        self.reject_disallowed_keywords(obj, seen, allowed, ctx)?;
      }
      match ty {
        "boolean" => Ok(SchemaType::Boolean),
        "number" => self.parse_number(vals),
        "integer" => self.parse_integer(vals),
        "string" => self.parse_string(vals),
        "array" => self.parse_array(vals, depth),
        "object" => self.parse_object(obj, seen, vals, depth),
        "null" => Err(self.err_at(PathPart::Field("type"), "standalone \"null\" type is not supported")),
        other => Err(self.err_at(PathPart::Field("type"), format!("unsupported schema type \"{other}\""))),
      }
    }
    fn parse_number(&mut self, vals: &[Option<&'a ConfigValue>; KW_SLOTS]) -> Result<SchemaType, SchemaError> {
      let min = self.parse_opt(vals, ID_MINIMUM, "minimum", Self::parse_f64_bound)?;
      let max = self.parse_opt(vals, ID_MAXIMUM, "maximum", Self::parse_f64_bound)?;
      let exclusive_min = self.parse_opt(vals, ID_EXCL_MIN, "exclusiveMinimum", Self::parse_f64_bound)?;
      let exclusive_max = self.parse_opt(vals, ID_EXCL_MAX, "exclusiveMaximum", Self::parse_f64_bound)?;
      let multiple_of = self.parse_opt(vals, ID_MULTIPLE_OF, "multipleOf", Self::parse_f64_bound)?;
      if let Some(step) = multiple_of
        && step <= 0.0
      {
        return Err(self.err_at(PathPart::Field("multipleOf"), format!("invalid multipleOf {step}: expected positive finite number")));
      }
      let (lo, hi, flags) = fold_f64_bounds(min, max, false, exclusive_min, exclusive_max);
      if (flags & NUM_HAS_MIN) != 0 && (flags & NUM_HAS_MAX) != 0 && (lo > hi || (lo == hi && (flags & (NUM_EXCL_MIN | NUM_EXCL_MAX)) != 0)) {
        return Err(self.err(format!("minimum {lo} exceeds maximum {hi}")));
      }
      Ok(SchemaType::Number { min, max, integer: false, exclusive_min, exclusive_max, multiple_of })
    }
    fn parse_integer(&mut self, vals: &[Option<&'a ConfigValue>; KW_SLOTS]) -> Result<SchemaType, SchemaError> {
      let min = self.parse_opt(vals, ID_MINIMUM, "minimum", Self::parse_i64_bound)?;
      let max = self.parse_opt(vals, ID_MAXIMUM, "maximum", Self::parse_i64_bound)?;
      let exclusive_min = self.parse_opt(vals, ID_EXCL_MIN, "exclusiveMinimum", Self::parse_i64_bound)?;
      let exclusive_max = self.parse_opt(vals, ID_EXCL_MAX, "exclusiveMaximum", Self::parse_i64_bound)?;
      let multiple_of = self.parse_opt(vals, ID_MULTIPLE_OF, "multipleOf", Self::parse_i64_bound)?;
      if let Some(step) = multiple_of
        && step <= 0
      {
        return Err(self.err_at(PathPart::Field("multipleOf"), format!("invalid multipleOf {step}: expected positive integer")));
      }
      if exclusive_min == Some(i64::MAX) {
        return Err(self.err(format!("exclusiveMinimum {} leaves no valid 64-bit integer", i64::MAX)));
      }
      if exclusive_max == Some(i64::MIN) {
        return Err(self.err(format!("exclusiveMaximum {} leaves no valid 64-bit integer", i64::MIN)));
      }
      let (lo, hi) = fold_i64_bounds(min, max, exclusive_min, exclusive_max);
      if lo > hi {
        return Err(self.err(format!("minimum {lo} exceeds maximum {hi}")));
      }
      Ok(SchemaType::Integer { min, max, exclusive_min, exclusive_max, multiple_of })
    }
    fn parse_string(&mut self, vals: &[Option<&'a ConfigValue>; KW_SLOTS]) -> Result<SchemaType, SchemaError> {
      let min_len = self.parse_opt(vals, ID_MIN_LEN, "minLength", Self::parse_usize_bound)?;
      let max_len = self.parse_opt(vals, ID_MAX_LEN, "maxLength", Self::parse_usize_bound)?;
      self.check_usize_range(min_len, max_len, "minLength", "maxLength")?;
      let format = match vals[ID_FORMAT] {
        None => None,
        Some(fv) => {
          let Some(name) = fv.as_str() else {
            return Err(self.err_at(PathPart::Field("format"), format!("\"format\" must be a string, got {}", fv.kind())));
          };
          let Some(parsed) = StringFormat::from_name(name) else {
            return Err(self.err_at(PathPart::Field("format"), format!("unsupported string format \"{name}\"")));
          };
          Some(parsed)
        }
      };
      let one_of = if let Some(cv) = vals[ID_CONST] {
        if vals[ID_ENUM].is_some() {
          return Err(self.err_at(PathPart::Field("enum"), "cannot combine \"const\" and \"enum\""));
        }
        let Some(s) = cv.as_str() else {
          return Err(self.err_at(PathPart::Field("const"), format!("unsupported non-string \"const\" value of type {}", cv.kind())));
        };
        Some(vec![s.to_owned()])
      } else if let Some(ev) = vals[ID_ENUM] {
        let Some(arr) = ev.as_array() else {
          return Err(self.err_at(PathPart::Field("enum"), format!("\"enum\" must be an array, got {}", ev.kind())));
        };
        let mut out = Vec::with_capacity(arr.len());
        for (i, item) in arr.iter().enumerate() {
          let Some(s) = item.as_str() else {
            return Err(self.err_at2(PathPart::Field("enum"), PathPart::Index(i), format!("non-string \"enum\" entry of type {}", item.kind())));
          };
          out.push(s.to_owned());
        }
        Some(out)
      } else {
        None
      };
      Ok(SchemaType::String { min_len, max_len, one_of, format })
    }
    fn parse_array(&mut self, vals: &[Option<&'a ConfigValue>; KW_SLOTS], depth: usize) -> Result<SchemaType, SchemaError> {
      let min_items = self.parse_opt(vals, ID_MIN_ITEMS, "minItems", Self::parse_usize_bound)?;
      let max_items = self.parse_opt(vals, ID_MAX_ITEMS, "maxItems", Self::parse_usize_bound)?;
      self.check_usize_range(min_items, max_items, "minItems", "maxItems")?;
      let unique_items = match vals[ID_UNIQUE_ITEMS] {
        None => false,
        Some(ConfigValue::Bool(b)) => *b,
        Some(other) => return Err(self.err_at(PathPart::Field("uniqueItems"), format!("\"uniqueItems\" must be a boolean, got {}", other.kind()))),
      };
      if let Some(prefix_val) = vals[ID_PREFIX_ITEMS] {
        let prefix_items = self.with_seg(PathPart::Field("prefixItems"), |c| c.parse_schema_array(prefix_val, "\"prefixItems\" must be an array", "\"prefixItems\" must not be empty", depth))?;
        let rest = self.parse_bool_or_schema(vals[ID_ITEMS], "items", depth, TupleRest::Open, TupleRest::Closed, TupleRest::Schema)?;
        return Ok(SchemaType::Tuple { prefix_items, rest, min_items, max_items, unique_items });
      }
      let Some(items_val) = vals[ID_ITEMS] else {
        return Err(self.err("array schema requires \"items\""));
      };
      let items = self.with_seg(PathPart::Field("items"), |c| c.parse_value(items_val, depth + 1))?;
      Ok(SchemaType::Array { items: Box::new(items), max_items, min_items, unique_items })
    }
    fn parse_object(&mut self, obj: &'a ConfigObject, seen: u32, vals: &[Option<&'a ConfigValue>; KW_SLOTS], depth: usize) -> Result<SchemaType, SchemaError> {
      let (props_opt, ap_opt) = (vals[ID_PROPERTIES], vals[ID_ADDL_PROPS]);
      let is_map = props_opt.is_none() && matches!(ap_opt, Some(ConfigValue::Object(_)));
      if (seen & KW_TYPE) == 0 {
        let (allowed, ctx) =
          if is_map { (KW_ADDL_PROPS | KW_MIN_PROPS | KW_MAX_PROPS, "map schema") } else { (KW_PROPERTIES | KW_REQUIRED | KW_ADDL_PROPS | KW_MIN_PROPS | KW_MAX_PROPS, "object schema") };
        self.reject_disallowed_keywords(obj, seen, allowed, ctx)?;
      }
      let min_properties = self.parse_opt(vals, ID_MIN_PROPS, "minProperties", Self::parse_usize_bound)?;
      let max_properties = self.parse_opt(vals, ID_MAX_PROPS, "maxProperties", Self::parse_usize_bound)?;
      self.check_usize_range(min_properties, max_properties, "minProperties", "maxProperties")?;
      if is_map && let Some(ap_val) = ap_opt {
        let values = self.with_seg(PathPart::Field("additionalProperties"), |c| c.parse_value(ap_val, depth + 1))?;
        return Ok(SchemaType::Map { values: Box::new(values), min_properties, max_properties });
      }
      let additional = self.parse_bool_or_schema(ap_opt, "additionalProperties", depth, ObjectAdditional::Open, ObjectAdditional::Closed, ObjectAdditional::Schema)?;
      let mut req_set = SmallStrTable::with_capacity_and_seed(vals[ID_REQUIRED].and_then(ConfigValue::as_array).map_or(0, <[_]>::len), hash_seed());
      if let Some(req_val) = vals[ID_REQUIRED] {
        let Some(arr) = req_val.as_array() else {
          return Err(self.err_at(PathPart::Field("required"), format!("\"required\" must be an array, got {}", req_val.kind())));
        };
        for (i, item) in arr.iter().enumerate() {
          let Some(k) = item.as_str() else {
            return Err(self.err_at2(PathPart::Field("required"), PathPart::Index(i), format!("expected string in \"required\", got {}", item.kind())));
          };
          req_set.insert_if_absent(k, i);
        }
      }
      let mut fields = BTreeMap::new();
      let mut matched_req = 0usize;
      if let Some(props_val) = props_opt {
        let Some(props_obj) = props_val.as_object_ref() else {
          return Err(self.err_at(PathPart::Field("properties"), format!("\"properties\" must be an object, got {}", props_val.kind())));
        };
        self.with_seg(PathPart::Field("properties"), |c| {
          for (name, prop_val) in props_obj.as_slice() {
            let required = req_set.get(name.as_str()).is_some();
            if required {
              matched_req += 1;
            }
            let field = c.with_seg(PathPart::Field(name), |c| {
              let Some(prop_obj) = prop_val.as_object_ref() else {
                return Err(c.err(format!("expected schema object, got {}", prop_val.kind())));
              };
              let (schema, desc_opt, def_opt) = c.parse_object_node(prop_obj, depth + 1)?;
              let description = match desc_opt {
                None => None,
                Some(ConfigValue::String(s)) => Some(s.clone()),
                Some(other) => return Err(c.err_at(PathPart::Field("description"), format!("\"description\" must be a string, got {}", other.kind()))),
              };
              Ok(Field { schema, required, default: def_opt.cloned(), description })
            })?;
            fields.insert(name.clone(), field);
          }
          Ok(())
        })?;
      }
      if matched_req != req_set.entries.len()
        && let Some(&(k, i)) = req_set.entries.iter().find(|&&(k, _)| !fields.contains_key(k))
      {
        return Err(self.err_at2(PathPart::Field("required"), PathPart::Index(i), format!("required field \"{k}\" is not defined in \"properties\"")));
      }
      Ok(SchemaType::Object { fields, additional, min_properties, max_properties })
    }
    fn parse_f64_bound(&mut self, key: &'static str, val: &ConfigValue) -> Result<f64, SchemaError> {
      match *val {
        ConfigValue::Int(i) => Ok(i as f64),
        ConfigValue::Float(f) if f.is_finite() => Ok(f),
        ConfigValue::Float(f) => Err(self.err_at(PathPart::Field(key), format!("invalid numeric bound {f}: expected finite number"))),
        _ => Err(self.err_at(PathPart::Field(key), format!("invalid numeric bound: expected number, got {}", val.kind()))),
      }
    }
    fn parse_i64_bound(&mut self, key: &'static str, val: &ConfigValue) -> Result<i64, SchemaError> {
      match *val {
        ConfigValue::Int(i) => Ok(i),
        ConfigValue::Float(f) => f64_as_exact_i64(f).ok_or_else(|| self.err_at(PathPart::Field(key), format!("invalid integer bound {f}"))),
        _ => Err(self.err_at(PathPart::Field(key), format!("invalid integer bound: expected integer, got {}", val.kind()))),
      }
    }
    fn parse_usize_bound(&mut self, key: &'static str, val: &ConfigValue) -> Result<usize, SchemaError> {
      let i = self.parse_i64_bound(key, val)?;
      usize::try_from(i).map_err(|_| self.err_at(PathPart::Field(key), format!("invalid non-negative bound {i}")))
    }
  }

  fn unescape_pointer_segment(seg: &str) -> Result<Cow<'_, str>, &'static str> {
    if !seg.as_bytes().contains(&b'~') {
      return Ok(Cow::Borrowed(seg));
    }
    let mut out = String::with_capacity(seg.len());
    let mut chars = seg.chars();
    while let Some(ch) = chars.next() {
      if ch == '~' {
        match chars.next() {
          Some('0') => out.push('~'),
          Some('1') => out.push('/'),
          _ => return Err("invalid '~' escape sequence (expected ~0 or ~1)"),
        }
      } else {
        out.push(ch);
      }
    }
    Ok(Cow::Owned(out))
  }
  fn parse_pointer_array_index(seg: &str) -> Option<usize> {
    let bytes = seg.as_bytes();
    if bytes == b"0" {
      return Some(0);
    }
    if matches!(bytes.first(), Some(b'1'..=b'9')) && bytes[1..].iter().all(u8::is_ascii_digit) { seg.parse().ok() } else { None }
  }
}
