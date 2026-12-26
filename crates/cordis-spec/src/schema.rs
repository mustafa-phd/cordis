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

macro_rules! string_formats {
  ($($v:ident => $s:literal),+ $(,)?) => {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    #[serde(rename_all = "kebab-case")]
    pub enum StringFormat { $($v,)+ }
    impl StringFormat {
      pub const fn as_str(self) -> &'static str { match self { $(Self::$v => $s,)+ } }
      pub fn from_name(name: &str) -> Option<Self> { match name { $($s => Some(Self::$v),)+ _ => None } }
    }
  };
}
string_formats!(Email => "email", Uri => "uri", Uuid => "uuid", DateTime => "date-time", Date => "date", Ipv4 => "ipv4", Ipv6 => "ipv6", Hostname => "hostname");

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
  Const(ConfigValue),
  Enum(#[serde(with = "crate::value::guarded_val_seq")] Vec<ConfigValue>),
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
macro_rules! opt_setters {
  ($($m:ident($a:ident: $t:ty) => $f:ident $(.$c:ident())?;)+) => { $(pub fn $m(mut self, $a: $t) -> Self { self.$f = Some($a $(.$c())?); self })+ };
  (val $($m:ident($a:ident: $t:ty) => $f:ident;)+) => { $(pub fn $m(mut self, $a: $t) -> Self { self.$f = $a; self })+ };
  (rest $field:ident: $ty:ident; $closed:ident, $open:ident, $schema:ident) => {
    pub fn $closed(mut self) -> Self { self.$field = $ty::Closed; self }
    pub fn $open(mut self) -> Self { self.$field = $ty::Open; self }
    pub fn $schema(mut self, s: SchemaType) -> Self { self.$field = $ty::Schema(Box::new(s)); self }
  };
  (last $($m:ident($a:ident: $t:ty) => $f:ident $(.$c:ident())?;)+) => {
    $(pub fn $m(mut self, $a: $t) -> Self { if let Some(f) = self.last.as_deref().and_then(|k| self.fields.get_mut(k)) { f.$f = Some($a $(.$c())?); } self })+
  };
}
impl Field {
  pub fn new(schema: SchemaType, required: bool) -> Self {
    Self { schema, required, default: None, description: None }
  }
  opt_setters! { with_default(default: ConfigValue) => default; with_description(description: impl Into<String>) => description.into(); }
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

#[derive(Debug, Clone)]
pub struct ArrayBuilder {
  items: SchemaType,
  max_items: Option<usize>,
  min_items: Option<usize>,
  unique_items: bool,
}
impl ArrayBuilder {
  opt_setters!(min_items(min: usize) => min_items; max_items(max: usize) => max_items;);
  opt_setters!(val unique_items(unique: bool) => unique_items;);
  pub fn build(self) -> SchemaType {
    SchemaType::Array { items: Box::new(self.items), max_items: self.max_items, min_items: self.min_items, unique_items: self.unique_items }
  }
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
  opt_setters!(rest rest: TupleRest; closed, open, rest);
  opt_setters!(min_items(min: usize) => min_items; max_items(max: usize) => max_items;);
  opt_setters!(val unique_items(unique: bool) => unique_items;);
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
  pub fn field(mut self, name: &str, schema: SchemaType, required: bool) -> Self {
    self.fields.insert(name.into(), Field::new(schema, required));
    self.last = Some(name.into());
    self
  }
  opt_setters!(last with_default(default: ConfigValue) => default; with_description(description: impl Into<String>) => description.into(););
  opt_setters!(rest additional: ObjectAdditional; strict, lenient, catchall);
  opt_setters!(min_properties(min: usize) => min_properties; max_properties(max: usize) => max_properties;);
  pub fn required_field(self, name: &str, schema: SchemaType) -> Self {
    self.field(name, schema, true)
  }
  pub fn optional_field(self, name: &str, schema: SchemaType) -> Self {
    self.field(name, schema, false)
  }
  pub fn field_with_default(self, name: &str, schema: SchemaType, default: ConfigValue) -> Self {
    self.field(name, schema, false).with_default(default)
  }
  pub fn build(self) -> SchemaType {
    SchemaType::Object { fields: self.fields, additional: self.additional, min_properties: self.min_properties, max_properties: self.max_properties }
  }
}

macro_rules! schema_ctors {
  ($(const $m:ident($($a:ident: $t:ty),*) -> $r:ty => $e:expr;)+) => { $(pub const fn $m($($a: $t),*) -> $r { $e })+ };
  ($($m:ident($($a:ident: $t:ty),*) -> $r:ty => $e:expr;)+) => { $(pub fn $m($($a: $t),*) -> $r { $e })+ };
  (opt $($m:ident($t:ty) => $($v:ident.$f:ident)|+;)+) => { $(pub fn $m(mut self, val: $t) -> Self { match &mut self { $(Self::$v { $f, .. } => *$f = Some(val),)+ _ => {} } self })+ };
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
    tuple(prefix_items: impl Into<Vec<SchemaType>>) -> TupleBuilder => TupleBuilder { prefix_items: prefix_items.into(), rest: TupleRest::Closed, min_items: None, max_items: None, unique_items: false };
    one_of(values: impl IntoIterator<Item = impl Into<String>>) -> Self => Self::String { min_len: None, max_len: None, one_of: Some(values.into_iter().map(Into::into).collect()), format: None };
    literal(value: impl Into<ConfigValue>) -> Self => Self::Const(value.into());
    enum_values(values: impl IntoIterator<Item = impl Into<ConfigValue>>) -> Self => Self::Enum(values.into_iter().map(Into::into).collect());
    union(variants: impl Into<Vec<SchemaType>>) -> Self => Self::Union { variants: variants.into() };
    all_of(variants: impl Into<Vec<SchemaType>>) -> Self => Self::AllOf { variants: variants.into() };
    optional(self: Self) -> Self => Self::Optional { inner: Box::new(self) };
    partial(self: Self) -> Self => self.set_required(false);
    required(self: Self) -> Self => self.set_required(true);
  }
  schema_ctors! {
    opt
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
      *min_properties = rmin.or(*min_properties);
      *max_properties = rmax.or(*max_properties);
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
      for k in keys {
        fields.remove(k.as_ref());
      }
    }
    self
  }
  fn set_required(mut self, req: bool) -> Self {
    if let Self::Object { fields, .. } = &mut self {
      for f in fields.values_mut() {
        f.required = req;
      }
    }
    self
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
      Self::Const(_) => "const",
      Self::Enum(_) => "enum",
    }
  }
  pub fn to_json_schema(&self, title: Option<&str>, description: Option<&str>) -> ConfigValue {
    let mut e = Vec::with_capacity(8);
    e.push(("$schema".into(), ConfigValue::String("https://json-schema.org/draft/2020-12/schema".into())));
    push_opt(&mut e, "title", title.map(|s| ConfigValue::String(s.into())));
    push_opt(&mut e, "description", description.map(|s| ConfigValue::String(s.into())));
    self.write_json_schema(0, &mut e);
    ConfigValue::Object(ConfigObject::from_unique_entries(e))
  }
  fn build_json_schema_node(&self, depth: usize, desc: Option<&String>, default: Option<&ConfigValue>) -> ConfigValue {
    use ConfigValue as V;
    if depth >= MAX_SCHEMA_DEPTH {
      return V::Object(ConfigObject::new());
    }
    let il = |n: usize| V::Int(i64::try_from(n).unwrap_or(i64::MAX));
    let ty = |t: &str| V::String(t.into());
    let child = |s: &Self| s.build_json_schema_node(depth + 1, None, None);
    if desc.is_none() {
      match (self, default) {
        (Self::Boolean, None) => return small_obj([("type", ty("boolean"))]),
        (Self::String { min_len: None, max_len: None, one_of: None, format: None }, None) => return small_obj([("type", ty("string"))]),
        (Self::String { min_len: Some(lo), max_len: Some(hi), one_of: None, format: None }, None) => return small_obj([("type", ty("string")), ("minLength", il(*lo)), ("maxLength", il(*hi))]),
        (Self::String { min_len: None, max_len: None, one_of: Some(vals), format: None }, None) => {
          return small_obj([("type", ty("string")), ("enum", V::Array(vals.iter().cloned().map(V::String).collect()))]);
        }
        (Self::String { min_len: None, max_len: None, one_of: Some(vals), format: None }, Some(d)) => {
          return small_obj([("type", ty("string")), ("enum", V::Array(vals.iter().cloned().map(V::String).collect())), ("default", d.clone())]);
        }
        (Self::Integer { min: Some(lo), max: Some(hi), exclusive_min: None, exclusive_max: None, multiple_of: None }, None) => {
          return small_obj([("type", ty("integer")), ("minimum", V::Int(*lo)), ("maximum", V::Int(*hi))]);
        }
        (Self::Integer { min: Some(lo), max: Some(hi), exclusive_min: None, exclusive_max: None, multiple_of: None }, Some(d)) => {
          return small_obj([("type", ty("integer")), ("minimum", V::Int(*lo)), ("maximum", V::Int(*hi)), ("default", d.clone())]);
        }
        (Self::Number { min: Some(lo), max: Some(hi), integer, exclusive_min: None, exclusive_max: None, multiple_of: None }, None) if lo.is_finite() && hi.is_finite() => {
          return small_obj([("type", ty(if *integer { "integer" } else { "number" })), ("minimum", V::Float(*lo)), ("maximum", V::Float(*hi))]);
        }
        (Self::Array { items, min_items: None, max_items: Some(max), unique_items: false }, None) => return small_obj([("type", ty("array")), ("items", child(items)), ("maxItems", il(*max))]),
        (Self::Map { values, min_properties: None, max_properties: None }, None) => return small_obj([("type", ty("object")), ("additionalProperties", child(values))]),
        (Self::Union { variants }, None) => return small_obj([("anyOf", V::Array(variants.iter().map(child).collect()))]),
        (Self::Object { fields, additional: ObjectAdditional::Closed, min_properties: None, max_properties: None }, None) => {
          let (props, req) = build_obj_props(fields, depth);
          return if req.is_empty() {
            small_obj([("type", ty("object")), ("properties", props), ("additionalProperties", V::Bool(false))])
          } else {
            small_obj([("type", ty("object")), ("properties", props), ("required", V::Array(req)), ("additionalProperties", V::Bool(false))])
          };
        }
        _ => {}
      }
    }
    let mut out = Vec::with_capacity(6 + usize::from(desc.is_some()) + usize::from(default.is_some()));
    self.write_json_schema(depth, &mut out);
    push_opt(&mut out, "description", desc.map(|d| V::String(d.clone())));
    push_opt(&mut out, "default", default.cloned());
    V::Object(ConfigObject::from_unique_entries(out))
  }
  fn write_json_schema(&self, depth: usize, out: &mut Vec<(String, ConfigValue)>) {
    use ConfigValue as V;
    if depth >= MAX_SCHEMA_DEPTH {
      return;
    }
    let il = |n: usize| V::Int(i64::try_from(n).unwrap_or(i64::MAX));
    let ty = match self {
      Self::Union { .. } | Self::OneOf { .. } | Self::AllOf { .. } | Self::Optional { .. } | Self::Const(_) | Self::Enum(_) => None,
      Self::Number { integer: true, .. } | Self::Integer { .. } => Some("integer"),
      Self::Map { .. } => Some("object"),
      _ => Some(self.name()),
    };
    push_opt(out, "type", ty.map(|s| V::String(s.into())));
    let child = |s: &Self| s.build_json_schema_node(depth + 1, None, None);
    let push_seq = |out: &mut Vec<(String, V)>, min: Option<usize>, max: Option<usize>, uniq: bool| {
      push_opt(out, "minItems", min.map(il));
      push_opt(out, "maxItems", max.map(il));
      push_opt(out, "uniqueItems", uniq.then_some(V::Bool(true)));
    };
    let push_props = |out: &mut Vec<(String, V)>, min: Option<usize>, max: Option<usize>| {
      push_opt(out, "minProperties", min.map(il));
      push_opt(out, "maxProperties", max.map(il));
    };
    match self {
      Self::Boolean => {}
      Self::Number { min, max, exclusive_min, exclusive_max, multiple_of, .. } => {
        for (k, v) in [("minimum", min), ("maximum", max), ("exclusiveMinimum", exclusive_min), ("exclusiveMaximum", exclusive_max)] {
          push_opt(out, k, v.filter(|x| x.is_finite()).map(V::Float));
        }
        push_opt(out, "multipleOf", multiple_of.filter(|v| v.is_finite() && *v > 0.0).map(V::Float));
      }
      Self::Integer { min, max, exclusive_min, exclusive_max, multiple_of } => {
        for (k, v) in [("minimum", min), ("maximum", max), ("exclusiveMinimum", exclusive_min), ("exclusiveMaximum", exclusive_max)] {
          push_opt(out, k, v.map(V::Int));
        }
        push_opt(out, "multipleOf", multiple_of.filter(|&v| v > 0).map(V::Int));
      }
      Self::String { min_len, max_len, one_of, format } => {
        push_opt(out, "minLength", min_len.map(il));
        push_opt(out, "maxLength", max_len.map(il));
        push_opt(out, "format", format.map(|f| V::String(f.as_str().into())));
        push_opt(out, "enum", one_of.as_ref().map(|vals| V::Array(vals.iter().cloned().map(V::String).collect())));
      }
      Self::Array { items, max_items, min_items, unique_items } => {
        out.push(("items".into(), child(items)));
        push_seq(out, *min_items, *max_items, *unique_items);
      }
      Self::Tuple { prefix_items, rest, min_items, max_items, unique_items } => {
        out.push(("prefixItems".into(), V::Array(prefix_items.iter().map(child).collect())));
        match rest {
          TupleRest::Closed => out.push(("items".into(), V::Bool(false))),
          TupleRest::Open => {}
          TupleRest::Schema(s) => out.push(("items".into(), child(s))),
        }
        push_seq(out, *min_items, *max_items, *unique_items);
      }
      Self::Object { fields, additional, min_properties, max_properties } => {
        let (props, req) = build_obj_props(fields, depth);
        out.push(("properties".into(), props));
        push_opt(out, "required", (!req.is_empty()).then_some(V::Array(req)));
        match additional {
          ObjectAdditional::Closed => out.push(("additionalProperties".into(), V::Bool(false))),
          ObjectAdditional::Open => {}
          ObjectAdditional::Schema(s) => out.push(("additionalProperties".into(), child(s))),
        }
        push_props(out, *min_properties, *max_properties);
      }
      Self::Union { variants } | Self::OneOf { variants } | Self::AllOf { variants } => {
        let kw = if matches!(self, Self::Union { .. }) {
          "anyOf"
        } else if matches!(self, Self::OneOf { .. }) {
          "oneOf"
        } else {
          "allOf"
        };
        out.push((kw.into(), V::Array(variants.iter().map(child).collect())));
      }
      Self::Optional { inner } => out.push(("anyOf".into(), V::Array(vec![child(inner), small_obj([("type", V::String("null".into()))])]))),
      Self::Map { values, min_properties, max_properties } => {
        out.push(("additionalProperties".into(), child(values)));
        push_props(out, *min_properties, *max_properties);
      }
      Self::Const(v) => out.push(("const".into(), v.clone())),
      Self::Enum(vals) => out.push(("enum".into(), V::Array(vals.clone()))),
    }
  }
}
fn small_obj<const N: usize>(e: [(&str, ConfigValue); N]) -> ConfigValue {
  ConfigValue::Object(ConfigObject::from_small_array(e.map(|(k, v)| (k.into(), v))))
}
fn build_obj_props(fields: &BTreeMap<String, Field>, depth: usize) -> (ConfigValue, Vec<ConfigValue>) {
  let mut req = Vec::with_capacity(fields.len());
  let mut mk = |(n, f): (&String, &Field)| {
    if f.required {
      req.push(ConfigValue::String(n.clone()));
    }
    (n.clone(), f.schema.build_json_schema_node(depth + 1, f.description.as_ref(), f.default.as_ref()))
  };
  let obj = if fields.len() <= 8 { ConfigObject::from_small_iter(fields.iter().map(&mut mk)) } else { ConfigObject::from_unique_entries(fields.iter().map(&mut mk).collect()) };
  (ConfigValue::Object(obj), req)
}
fn push_opt(out: &mut Vec<(String, ConfigValue)>, k: &str, v: Option<ConfigValue>) {
  if let Some(v) = v {
    out.push((k.into(), v));
  }
}
