pub use crate::eval::SchemaError;
use crate::value::{ConfigObject, ConfigValue, SerdeGuard, de_guarded, de_guarded_seq, ser_guarded};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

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
  guarded_schema_opt_box => Option<Box<SchemaType>>, Option<Box<SchemaType>>, de_guarded;
  guarded_schema_seq => [SchemaType], Vec<SchemaType>, de_guarded_seq;
  guarded_schema_map => BTreeMap<String, Field>, BTreeMap<String, Field>, de_guarded;
  guarded_defs_map => BTreeMap<String, SchemaType>, BTreeMap<String, SchemaType>, de_guarded;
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
#[serde(remote = "Self")]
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
    #[serde(default)]
    dependent_required: BTreeMap<String, Vec<String>>,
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
  Conditional {
    #[serde(with = "guarded_schema_box")]
    if_schema: Box<SchemaType>,
    #[serde(default, with = "guarded_schema_opt_box")]
    then_schema: Option<Box<SchemaType>>,
    #[serde(default, with = "guarded_schema_opt_box")]
    else_schema: Option<Box<SchemaType>>,
  },
  Ref(String),
  Defs {
    #[serde(with = "guarded_defs_map")]
    defs: BTreeMap<String, SchemaType>,
    #[serde(with = "guarded_schema_box")]
    root: Box<SchemaType>,
  },
}

impl Serialize for SchemaType {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    Self::serialize(self, s)
  }
}
impl<'de> Deserialize<'de> for SchemaType {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    let _g = SerdeGuard::schema_node(serde::de::Error::custom)?;
    Self::deserialize(d)
  }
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

macro_rules! builder_setters {
  ($($m:ident($($arg:ident: $ty:ty),*) => $field:ident = $val:expr;)+) => {
    $(pub fn $m(mut self $(, $arg: $ty)*) -> Self { self.$field = $val; self })+
  };
}
macro_rules! schema_mutators {
  ($($m:ident($ty:ty) => $($pat:ident)|+ { $field:ident };)+) => {
    $(pub fn $m(mut self, val: $ty) -> Self {
      match &mut self { $(Self::$pat { $field, .. })|+ => *$field = Some(val), _ => {} }
      self
    })+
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
  builder_setters! {
    min_items(min: usize) => min_items = Some(min);
    max_items(max: usize) => max_items = Some(max);
    unique_items(unique: bool) => unique_items = unique;
  }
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
  builder_setters! {
    closed() => rest = TupleRest::Closed;
    open() => rest = TupleRest::Open;
    rest(schema: SchemaType) => rest = TupleRest::Schema(Box::new(schema));
    min_items(min: usize) => min_items = Some(min);
    max_items(max: usize) => max_items = Some(max);
    unique_items(unique: bool) => unique_items = unique;
  }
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
  dependent_required: BTreeMap<String, Vec<String>>,
  last: Option<String>,
}
impl ObjectBuilder {
  pub fn field(mut self, name: &str, schema: SchemaType, required: bool) -> Self {
    self.fields.insert(name.into(), Field::new(schema, required));
    self.last = Some(name.into());
    self
  }
  fn update_last(mut self, f: impl FnOnce(&mut Field)) -> Self {
    if let Some(field) = self.last.as_deref().and_then(|k| self.fields.get_mut(k)) {
      f(field);
    }
    self
  }
  pub fn with_default(self, default: ConfigValue) -> Self {
    self.update_last(|f| f.default = Some(default))
  }
  pub fn with_description(self, description: impl Into<String>) -> Self {
    self.update_last(|f| f.description = Some(description.into()))
  }
  builder_setters! {
    strict() => additional = ObjectAdditional::Closed;
    lenient() => additional = ObjectAdditional::Open;
    catchall(schema: SchemaType) => additional = ObjectAdditional::Schema(Box::new(schema));
    min_properties(min: usize) => min_properties = Some(min);
    max_properties(max: usize) => max_properties = Some(max);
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
  pub fn dependent_required(mut self, trigger: impl Into<String>, required: impl IntoIterator<Item = impl Into<String>>) -> Self {
    let deps = self.dependent_required.entry(trigger.into()).or_default();
    for s in required.into_iter().map(Into::into) {
      if !deps.contains(&s) {
        deps.push(s);
      }
    }
    self
  }
  pub fn build(self) -> SchemaType {
    SchemaType::Object { fields: self.fields, additional: self.additional, min_properties: self.min_properties, max_properties: self.max_properties, dependent_required: self.dependent_required }
  }
}

impl SchemaType {
  pub const fn boolean() -> Self {
    Self::Boolean
  }
  pub const fn string() -> Self {
    Self::String { min_len: None, max_len: None, one_of: None, format: None }
  }
  pub const fn string_format(format: StringFormat) -> Self {
    Self::String { min_len: None, max_len: None, one_of: None, format: Some(format) }
  }
  pub const fn number() -> Self {
    Self::number_range(None, None)
  }
  pub const fn integer() -> Self {
    Self::integer_range(None, None)
  }
  pub const fn integer_range(min: Option<i64>, max: Option<i64>) -> Self {
    Self::Integer { min, max, exclusive_min: None, exclusive_max: None, multiple_of: None }
  }
  pub const fn number_range(min: Option<f64>, max: Option<f64>) -> Self {
    Self::Number { min, max, integer: false, exclusive_min: None, exclusive_max: None, multiple_of: None }
  }
  pub const fn integer_exclusive_range(exclusive_min: Option<i64>, exclusive_max: Option<i64>) -> Self {
    Self::Integer { min: None, max: None, exclusive_min, exclusive_max, multiple_of: None }
  }
  pub const fn number_exclusive_range(exclusive_min: Option<f64>, exclusive_max: Option<f64>) -> Self {
    Self::Number { min: None, max: None, integer: false, exclusive_min, exclusive_max, multiple_of: None }
  }
  pub fn array(items: SchemaType) -> ArrayBuilder {
    ArrayBuilder { items, max_items: None, min_items: None, unique_items: false }
  }
  pub fn map(values: SchemaType) -> Self {
    Self::Map { values: Box::new(values), min_properties: None, max_properties: None }
  }
  pub fn object() -> ObjectBuilder {
    ObjectBuilder { fields: BTreeMap::new(), additional: ObjectAdditional::Closed, min_properties: None, max_properties: None, dependent_required: BTreeMap::new(), last: None }
  }
  pub fn tuple(prefix_items: impl Into<Vec<SchemaType>>) -> TupleBuilder {
    TupleBuilder { prefix_items: prefix_items.into(), rest: TupleRest::Closed, min_items: None, max_items: None, unique_items: false }
  }
  pub fn one_of(values: impl IntoIterator<Item = impl Into<String>>) -> Self {
    Self::String { min_len: None, max_len: None, one_of: Some(values.into_iter().map(Into::into).collect()), format: None }
  }
  pub fn literal(value: impl Into<ConfigValue>) -> Self {
    Self::Const(value.into())
  }
  pub fn enum_values(values: impl IntoIterator<Item = impl Into<ConfigValue>>) -> Self {
    Self::Enum(values.into_iter().map(Into::into).collect())
  }
  pub fn union(variants: impl Into<Vec<SchemaType>>) -> Self {
    Self::Union { variants: variants.into() }
  }
  pub fn all_of(variants: impl Into<Vec<SchemaType>>) -> Self {
    Self::AllOf { variants: variants.into() }
  }
  pub fn conditional(if_schema: SchemaType, then_schema: Option<SchemaType>, else_schema: Option<SchemaType>) -> Self {
    Self::Conditional { if_schema: Box::new(if_schema), then_schema: then_schema.map(Box::new), else_schema: else_schema.map(Box::new) }
  }
  pub fn ref_def(name: impl Into<String>) -> Self {
    Self::Ref(name.into())
  }
  pub fn defs(defs: impl IntoIterator<Item = (impl Into<String>, SchemaType)>, root: SchemaType) -> Self {
    Self::Defs { defs: defs.into_iter().map(|(k, v)| (k.into(), v)).collect(), root: Box::new(root) }
  }
  pub fn with_def(self, name: impl Into<String>, schema: SchemaType) -> Self {
    self.with_defs([(name, schema)])
  }
  pub fn with_defs(self, defs: impl IntoIterator<Item = (impl Into<String>, SchemaType)>) -> Self {
    match self {
      Self::Defs { defs: mut existing, root } => {
        existing.extend(defs.into_iter().map(|(k, v)| (k.into(), v)));
        Self::Defs { defs: existing, root }
      }
      root => Self::defs(defs, root),
    }
  }
  pub fn optional(self) -> Self {
    Self::Optional { inner: Box::new(self) }
  }
  pub fn partial(self) -> Self {
    self.set_required(false)
  }
  pub fn required(self) -> Self {
    self.set_required(true)
  }
  schema_mutators! {
    with_format(StringFormat) => String { format };
    exclusive_min_f64(f64) => Number { exclusive_min };
    exclusive_max_f64(f64) => Number { exclusive_max };
    multiple_of_f64(f64) => Number { multiple_of };
    exclusive_min_i64(i64) => Integer { exclusive_min };
    exclusive_max_i64(i64) => Integer { exclusive_max };
    multiple_of_i64(i64) => Integer { multiple_of };
    min_properties(usize) => Object | Map { min_properties };
    max_properties(usize) => Object | Map { max_properties };
  }
  pub fn extend(mut self, extra: impl IntoIterator<Item = (impl Into<String>, Field)>) -> Self {
    if let Self::Object { fields, .. } = &mut self {
      fields.extend(extra.into_iter().map(|(k, f)| (k.into(), f)));
    }
    self
  }
  pub fn merge(mut self, other: Self) -> Self {
    if let (
      Self::Object { fields, additional, min_properties, max_properties, dependent_required },
      Self::Object { fields: rhs, additional: ra, min_properties: rmin, max_properties: rmax, dependent_required: rdep },
    ) = (&mut self, other)
    {
      fields.extend(rhs);
      (*additional, *min_properties, *max_properties) = (ra, rmin.or(*min_properties), rmax.or(*max_properties));
      for (k, reqs) in rdep {
        let e = dependent_required.entry(k).or_default();
        for r in reqs {
          if !e.contains(&r) {
            e.push(r);
          }
        }
      }
    }
    self
  }
  pub fn pick(self, keys: impl IntoIterator<Item = impl AsRef<str>>) -> Self {
    self.filter_fields(keys, true)
  }
  pub fn omit(self, keys: impl IntoIterator<Item = impl AsRef<str>>) -> Self {
    self.filter_fields(keys, false)
  }
  fn filter_fields(mut self, keys: impl IntoIterator<Item = impl AsRef<str>>, keep: bool) -> Self {
    if let Self::Object { fields, dependent_required, .. } = &mut self {
      let owned: Vec<_> = keys.into_iter().collect();
      let set: HashSet<&str> = owned.iter().map(AsRef::as_ref).collect();
      fields.retain(|k, _| set.contains(k.as_str()) == keep);
      dependent_required.retain(|k, reqs| {
        set.contains(k.as_str()) == keep && {
          reqs.retain(|r| set.contains(r.as_str()) == keep);
          !reqs.is_empty()
        }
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
      Self::Conditional { .. } => "conditional",
      Self::Ref(_) => "ref",
      Self::Defs { .. } => "defs",
    }
  }
  pub fn to_json_schema(&self, title: Option<&str>, description: Option<&str>) -> ConfigValue {
    let mut e = Vec::with_capacity(8);
    e.push(("$schema".into(), ConfigValue::String("https://json-schema.org/draft/2020-12/schema".into())));
    push_opt(&mut e, "title", title.map(|s| ConfigValue::String(s.into())));
    push_opt(&mut e, "description", description.map(|s| ConfigValue::String(s.into())));
    let mut em = JsonSchemaEmitter { remaining: MAX_SCHEMA_NODES.saturating_sub(1), defs: None };
    self.write_json_schema(0, &mut em, &mut e);
    if let Some((root_defs, _, _)) = em.defs.filter(|(r, _, _)| !r.is_empty()) {
      e.push(("$defs".into(), ConfigValue::Object(ConfigObject::from_unique_entries(root_defs))));
    }
    ConfigValue::Object(ConfigObject::from_unique_entries(e))
  }
  fn build_node<'a>(&'a self, depth: usize, em: &mut JsonSchemaEmitter<'a>, desc: Option<&String>, default: Option<&ConfigValue>) -> ConfigValue {
    use ConfigValue as V;
    if depth >= MAX_SCHEMA_DEPTH || em.remaining == 0 {
      return V::Object(ConfigObject::new());
    }
    em.remaining -= 1;
    let (il, ty) = (|n: usize| V::Int(i64::try_from(n).unwrap_or(i64::MAX)), |t: &str| V::String(t.into()));
    if desc.is_none() {
      match (self, default) {
        (Self::Boolean, None) => return small_obj([("type", ty("boolean"))]),
        (Self::String { min_len: None, max_len: None, one_of: None, format: None }, None) => return small_obj([("type", ty("string"))]),
        (Self::String { min_len: Some(lo), max_len: Some(hi), one_of: None, format: None }, None) => return small_obj([("type", ty("string")), ("minLength", il(*lo)), ("maxLength", il(*hi))]),
        (Self::String { min_len: None, max_len: None, one_of: Some(vs), format: None }, None) => {
          return small_obj([("type", ty("string")), ("enum", V::Array(vs.iter().cloned().map(V::String).collect()))]);
        }
        (Self::String { min_len: None, max_len: None, one_of: Some(vs), format: None }, Some(d)) => {
          return small_obj([("type", ty("string")), ("enum", V::Array(vs.iter().cloned().map(V::String).collect())), ("default", d.clone())]);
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
        (Self::Object { fields, additional: ObjectAdditional::Closed, min_properties: None, max_properties: None, dependent_required }, None) if dependent_required.is_empty() => {
          let (props, req) = build_obj_props(fields, depth, em);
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
    self.write_json_schema(depth, em, &mut out);
    push_opt(&mut out, "description", desc.map(|d| V::String(d.clone())));
    push_opt(&mut out, "default", default.cloned());
    V::Object(ConfigObject::from_unique_entries(out))
  }
  fn write_json_schema<'a>(&'a self, depth: usize, em: &mut JsonSchemaEmitter<'a>, out: &mut Vec<(String, ConfigValue)>) {
    use ConfigValue as V;
    if depth >= MAX_SCHEMA_DEPTH {
      return;
    }
    let il = |n: usize| V::Int(i64::try_from(n).unwrap_or(i64::MAX));
    let ty = match self {
      Self::Union { .. } | Self::OneOf { .. } | Self::AllOf { .. } | Self::Optional { .. } | Self::Const(_) | Self::Enum(_) | Self::Conditional { .. } | Self::Ref(_) | Self::Defs { .. } => None,
      Self::Number { integer: true, .. } | Self::Integer { .. } => Some("integer"),
      Self::Map { .. } => Some("object"),
      _ => Some(self.name()),
    };
    push_opt(out, "type", ty.map(|s| V::String(s.into())));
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
        push_opt(out, "enum", one_of.as_ref().map(|vs| V::Array(vs.iter().cloned().map(V::String).collect())));
      }
      Self::Array { items, max_items, min_items, unique_items } => {
        out.push(("items".into(), items.build_node(depth + 1, em, None, None)));
        push_opt(out, "minItems", min_items.map(il));
        push_opt(out, "maxItems", max_items.map(il));
        push_opt(out, "uniqueItems", unique_items.then_some(V::Bool(true)));
      }
      Self::Tuple { prefix_items, rest, min_items, max_items, unique_items } => {
        out.push(("prefixItems".into(), em.build_seq(prefix_items, depth + 1)));
        match rest {
          TupleRest::Closed => out.push(("items".into(), V::Bool(false))),
          TupleRest::Open => {}
          TupleRest::Schema(s) => out.push(("items".into(), s.build_node(depth + 1, em, None, None))),
        }
        push_opt(out, "minItems", min_items.map(il));
        push_opt(out, "maxItems", max_items.map(il));
        push_opt(out, "uniqueItems", unique_items.then_some(V::Bool(true)));
      }
      Self::Object { fields, additional, min_properties, max_properties, dependent_required } => {
        let (props, req) = build_obj_props(fields, depth, em);
        out.push(("properties".into(), props));
        push_opt(out, "required", (!req.is_empty()).then_some(V::Array(req)));
        match additional {
          ObjectAdditional::Closed => out.push(("additionalProperties".into(), V::Bool(false))),
          ObjectAdditional::Open => {}
          ObjectAdditional::Schema(s) => out.push(("additionalProperties".into(), s.build_node(depth + 1, em, None, None))),
        }
        push_opt(out, "minProperties", min_properties.map(il));
        push_opt(out, "maxProperties", max_properties.map(il));
        if !dependent_required.is_empty() {
          out.push((
            "dependentRequired".into(),
            V::Object(ConfigObject::from_unique_entries(dependent_required.iter().map(|(k, reqs)| (k.clone(), V::Array(reqs.iter().cloned().map(V::String).collect()))).collect())),
          ));
        }
      }
      Self::Union { variants } | Self::OneOf { variants } | Self::AllOf { variants } => {
        let kw = if matches!(self, Self::Union { .. }) {
          "anyOf"
        } else if matches!(self, Self::OneOf { .. }) {
          "oneOf"
        } else {
          "allOf"
        };
        out.push((kw.into(), em.build_seq(variants, depth + 1)));
      }
      Self::Optional { inner } => out.push(("anyOf".into(), V::Array(vec![inner.build_node(depth + 1, em, None, None), small_obj([("type", V::String("null".into()))])]))),
      Self::Map { values, min_properties, max_properties } => {
        out.push(("additionalProperties".into(), values.build_node(depth + 1, em, None, None)));
        push_opt(out, "minProperties", min_properties.map(il));
        push_opt(out, "maxProperties", max_properties.map(il));
      }
      Self::Const(v) => out.push(("const".into(), v.clone())),
      Self::Enum(vs) => out.push(("enum".into(), V::Array(vs.clone()))),
      Self::Conditional { if_schema, then_schema, else_schema } => {
        out.push(("if".into(), if_schema.build_node(depth + 1, em, None, None)));
        push_opt(out, "then", then_schema.as_deref().map(|s| s.build_node(depth + 1, em, None, None)));
        push_opt(out, "else", else_schema.as_deref().map(|s| s.build_node(depth + 1, em, None, None)));
      }
      Self::Ref(name) => {
        let r = em.defs.as_ref().and_then(|(_, _, sc)| sc.get(name.as_str())).map_or(name.as_str(), String::as_str);
        out.push(("$ref".into(), V::String(format!("#/$defs/{}", r.replace('~', "~0").replace('/', "~1")))));
      }
      Self::Defs { defs, root } if depth + 1 < MAX_SCHEMA_DEPTH => {
        let cap = defs.len().min(em.remaining);
        let (mut undo, mut bound) = (Vec::with_capacity(cap), Vec::with_capacity(cap));
        if cap > 0 {
          let (_, used, scope) = em.defs.get_or_insert_with(Default::default);
          for (name, def_s) in defs.iter().take(cap) {
            let key = if used.insert(name.clone()) { name.clone() } else { (1usize..).map(|n| format!("{name}__{n}")).find(|c| used.insert(c.clone())).unwrap() };
            undo.push((name.as_str(), scope.insert(name.as_str(), key.clone())));
            bound.push((key, def_s));
          }
        }
        for (key, def_s) in bound {
          if em.remaining == 0 {
            break;
          }
          let val = def_s.build_node(depth + 1, em, None, None);
          if let Some((rd, _, _)) = em.defs.as_mut() {
            rd.push((key, val));
          }
        }
        root.write_json_schema(depth + 1, em, out);
        if let Some((_, _, scope)) = em.defs.as_mut() {
          for (k, prev) in undo.into_iter().rev() {
            if let Some(p) = prev {
              scope.insert(k, p);
            } else {
              scope.remove(k);
            }
          }
        }
      }
      Self::Defs { .. } => {}
    }
  }
}

type DefsState<'a> = (Vec<(String, ConfigValue)>, HashSet<String>, HashMap<&'a str, String>);
struct JsonSchemaEmitter<'a> {
  remaining: usize,
  defs: Option<DefsState<'a>>,
}
impl<'a> JsonSchemaEmitter<'a> {
  fn build_seq(&mut self, items: &'a [SchemaType], depth: usize) -> ConfigValue {
    let mut out = Vec::with_capacity(items.len().min(self.remaining));
    for it in items {
      if self.remaining == 0 {
        break;
      }
      out.push(it.build_node(depth, self, None, None));
    }
    ConfigValue::Array(out)
  }
}
fn small_obj<const N: usize>(e: [(&str, ConfigValue); N]) -> ConfigValue {
  ConfigValue::Object(ConfigObject::from_small_array(e.map(|(k, v)| (k.into(), v))))
}
fn build_obj_props<'a>(fields: &'a BTreeMap<String, Field>, depth: usize, em: &mut JsonSchemaEmitter<'a>) -> (ConfigValue, Vec<ConfigValue>) {
  let cap = fields.len().min(em.remaining);
  let (mut req, mut entries) = (Vec::with_capacity(cap), Vec::with_capacity(cap));
  for (n, f) in fields {
    if em.remaining == 0 {
      break;
    }
    if f.required {
      req.push(ConfigValue::String(n.clone()));
    }
    entries.push((n.clone(), f.schema.build_node(depth + 1, em, f.description.as_ref(), f.default.as_ref())));
  }
  (ConfigValue::Object(ConfigObject::from_unique_entries(entries)), req)
}
fn push_opt(out: &mut Vec<(String, ConfigValue)>, k: &str, v: Option<ConfigValue>) {
  if let Some(v) = v {
    out.push((k.into(), v));
  }
}
