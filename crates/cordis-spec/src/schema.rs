pub use crate::eval::SchemaError;
use crate::value::{ConfigObject, ConfigValue, SerdeGuard, de_guarded, de_guarded_seq, ser_guarded};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

#[doc(hidden)]
pub const MAX_SCHEMA_DEPTH: usize = 128;
#[doc(hidden)]
pub const MAX_SCHEMA_NODES: usize = 4_096;

mod guarded_schema {
  use super::*;
  pub fn serialize<T: Serialize + ?Sized, S: serde::Serializer>(v: &T, s: S) -> Result<S::Ok, S::Error> {
    ser_guarded("schema", v, s)
  }
  pub fn deserialize<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(d: D) -> Result<T, D::Error> {
    de_guarded("schema", d)
  }
}
mod guarded_schema_seq {
  use super::*;
  pub fn serialize<T: Serialize, S: serde::Serializer>(v: &[T], s: S) -> Result<S::Ok, S::Error> {
    ser_guarded("schema", v, s)
  }
  pub fn deserialize<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<T>, D::Error> {
    de_guarded_seq("schema", d)
  }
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
  Schema(#[serde(with = "guarded_schema")] Box<SchemaType>),
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ObjectAdditional {
  Closed,
  Open,
  Schema(#[serde(with = "guarded_schema")] Box<SchemaType>),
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
    #[serde(with = "guarded_schema")]
    items: Box<SchemaType>,
    max_items: Option<usize>,
    #[serde(default)]
    min_items: Option<usize>,
    #[serde(default)]
    unique_items: bool,
  },
  Object {
    #[serde(with = "guarded_schema")]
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
    #[serde(with = "guarded_schema")]
    inner: Box<SchemaType>,
  },
  Map {
    #[serde(with = "guarded_schema")]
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
    #[serde(with = "guarded_schema")]
    if_schema: Box<SchemaType>,
    #[serde(default, with = "guarded_schema")]
    then_schema: Option<Box<SchemaType>>,
    #[serde(default, with = "guarded_schema")]
    else_schema: Option<Box<SchemaType>>,
  },
  Ref(String),
  Defs {
    #[serde(with = "guarded_schema")]
    defs: BTreeMap<String, SchemaType>,
    #[serde(with = "guarded_schema")]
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
    let _g = SerdeGuard::enter(2, "", serde::de::Error::custom)?;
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
    (self.default = Some(default), self).1
  }
  pub fn with_description(mut self, description: impl Into<String>) -> Self {
    (self.description = Some(description.into()), self).1
  }
}
impl Serialize for Field {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeStruct as _;
    let (ed, es) = (!s.is_human_readable() || self.default.is_some(), !s.is_human_readable() || self.description.is_some());
    let mut st = s.serialize_struct("Field", 2 + usize::from(ed) + usize::from(es))?;
    st.serialize_field("schema", &self.schema)?;
    st.serialize_field("required", &self.required)?;
    ed.then(|| st.serialize_field("default", &self.default)).transpose()?;
    es.then(|| st.serialize_field("description", &self.description)).transpose()?;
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
fn merge_dep_reqs(map: &mut BTreeMap<String, Vec<String>>, trigger: String, reqs: impl IntoIterator<Item = String>) {
  let deps = map.entry(trigger).or_default();
  reqs.into_iter().for_each(|r| _ = (!deps.contains(&r)).then(|| deps.push(r)));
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
    (self.fields.insert(name.into(), Field::new(schema, required)), self.last = Some(name.into()), self).2
  }
  pub fn with_default(mut self, default: ConfigValue) -> Self {
    (self.last.as_deref().and_then(|k| self.fields.get_mut(k)).map(|f| f.default = Some(default)), self).1
  }
  pub fn with_description(mut self, description: impl Into<String>) -> Self {
    (self.last.as_deref().and_then(|k| self.fields.get_mut(k)).map(|f| f.description = Some(description.into())), self).1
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
    (merge_dep_reqs(&mut self.dependent_required, trigger.into(), required.into_iter().map(Into::into)), self).1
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
      Self::Defs { defs: mut e, root } => (e.extend(defs.into_iter().map(|(k, v)| (k.into(), v))), Self::Defs { defs: e, root }).1,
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
    (
      if let Self::Object { fields, .. } = &mut self {
        fields.extend(extra.into_iter().map(|(k, f)| (k.into(), f)));
      },
      self,
    )
      .1
  }
  pub fn merge(mut self, other: Self) -> Self {
    if let (
      Self::Object { fields, additional, min_properties, max_properties, dependent_required },
      Self::Object { fields: rhs, additional: ra, min_properties: rmin, max_properties: rmax, dependent_required: rdep },
    ) = (&mut self, other)
    {
      fields.extend(rhs);
      (*additional, *min_properties, *max_properties) = (ra, rmin.or(*min_properties), rmax.or(*max_properties));
      rdep.into_iter().for_each(|(k, reqs)| merge_dep_reqs(dependent_required, k, reqs));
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
      dependent_required.retain(|k, reqs| set.contains(k.as_str()) == keep && (reqs.retain(|r| set.contains(r.as_str()) == keep), !reqs.is_empty()).1);
    }
    self
  }
  fn set_required(mut self, req: bool) -> Self {
    (
      if let Self::Object { fields, .. } = &mut self {
        fields.values_mut().for_each(|f| f.required = req);
      },
      self,
    )
      .1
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
    push_opts(&mut e, [("title", title.map(|s| ConfigValue::String(s.into()))), ("description", description.map(|s| ConfigValue::String(s.into())))]);
    let mut em = JsonSchemaEmitter { remaining: MAX_SCHEMA_NODES.saturating_sub(1), defs: None };
    self.write_json_schema(0, &mut em, &mut e);
    push_opts(&mut e, [("$defs", em.defs.filter(|(r, _, _)| !r.is_empty()).map(|(r, _, _)| ConfigValue::Object(ConfigObject::from_unique_entries(r))))]);
    ConfigValue::Object(ConfigObject::from_unique_entries(e))
  }
  fn build_node<'a>(&'a self, depth: usize, em: &mut JsonSchemaEmitter<'a>, desc: Option<&String>, default: Option<&ConfigValue>) -> ConfigValue {
    use ConfigValue as V;
    if depth >= MAX_SCHEMA_DEPTH || em.remaining == 0 {
      return V::Object(ConfigObject::new());
    }
    em.remaining -= 1;
    let (il, ty, vs_arr) = (|n: usize| V::Int(i64::try_from(n).unwrap_or(i64::MAX)), |t: &str| V::String(t.into()), |vs: &[String]| V::Array(vs.iter().cloned().map(V::String).collect()));
    let rng = |t, a, b| small_obj([("type", ty(t)), ("minimum", a), ("maximum", b)]);
    if desc.is_none() {
      match (self, default) {
        (Self::Boolean, None) => return small_obj([("type", ty("boolean"))]),
        (Self::String { min_len: None, max_len: None, one_of: None, format: None }, None) => return small_obj([("type", ty("string"))]),
        (Self::String { min_len: Some(lo), max_len: Some(hi), one_of: None, format: None }, None) => return small_obj([("type", ty("string")), ("minLength", il(*lo)), ("maxLength", il(*hi))]),
        (Self::String { min_len: None, max_len: None, one_of: Some(vs), format: None }, None) => return small_obj([("type", ty("string")), ("enum", vs_arr(vs))]),
        (Self::String { min_len: None, max_len: None, one_of: Some(vs), format: None }, Some(d)) => return small_obj([("type", ty("string")), ("enum", vs_arr(vs)), ("default", d.clone())]),
        (Self::Integer { min: Some(l), max: Some(h), exclusive_min: None, exclusive_max: None, multiple_of: None }, None) => return rng("integer", V::Int(*l), V::Int(*h)),
        (Self::Integer { min: Some(l), max: Some(h), exclusive_min: None, exclusive_max: None, multiple_of: None }, Some(d)) => {
          return small_obj([("type", ty("integer")), ("minimum", V::Int(*l)), ("maximum", V::Int(*h)), ("default", d.clone())]);
        }
        (Self::Number { min: Some(l), max: Some(h), integer, exclusive_min: None, exclusive_max: None, multiple_of: None }, None) if l.is_finite() && h.is_finite() => {
          return rng(if *integer { "integer" } else { "number" }, V::Float(*l), V::Float(*h));
        }
        (Self::Object { fields, additional: ObjectAdditional::Closed, min_properties: None, max_properties: None, dependent_required }, None) if dependent_required.is_empty() => {
          let (props, req) = em.build_obj_props(fields, depth);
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
    push_opts(&mut out, [("description", desc.map(|d| V::String(d.clone()))), ("default", default.cloned())]);
    V::Object(ConfigObject::from_unique_entries(out))
  }
  fn write_json_schema<'a>(&'a self, depth: usize, em: &mut JsonSchemaEmitter<'a>, out: &mut Vec<(String, ConfigValue)>) {
    use ConfigValue as V;
    const NUM_KEYS: [&str; 5] = ["minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf"];
    let il = |n: usize| V::Int(i64::try_from(n).unwrap_or(i64::MAX));
    let ty = match self {
      Self::Union { .. } | Self::OneOf { .. } | Self::AllOf { .. } | Self::Optional { .. } | Self::Const(_) | Self::Enum(_) | Self::Conditional { .. } | Self::Ref(_) | Self::Defs { .. } => None,
      Self::Number { integer: true, .. } | Self::Integer { .. } => Some("integer"),
      Self::Map { .. } => Some("object"),
      _ => Some(self.name()),
    };
    push_opts(out, [("type", ty.map(|s| V::String(s.into())))]);
    match self {
      Self::Boolean => {}
      Self::Number { min, max, exclusive_min, exclusive_max, multiple_of, .. } => {
        out.extend(
          NUM_KEYS
            .into_iter()
            .zip([min, max, exclusive_min, exclusive_max, multiple_of])
            .filter_map(|(k, v)| v.filter(|x| x.is_finite() && (k != "multipleOf" || *x > 0.0)).map(|x| (k.into(), V::Float(x)))),
        );
      }
      Self::Integer { min, max, exclusive_min, exclusive_max, multiple_of } => {
        out.extend(NUM_KEYS.into_iter().zip([min, max, exclusive_min, exclusive_max, multiple_of]).filter_map(|(k, v)| v.filter(|x| k != "multipleOf" || *x > 0).map(|x| (k.into(), V::Int(x)))));
      }
      Self::String { min_len, max_len, one_of, format } => push_opts(
        out,
        [
          ("minLength", min_len.map(il)),
          ("maxLength", max_len.map(il)),
          ("format", format.map(|f| V::String(f.as_str().into()))),
          ("enum", one_of.as_ref().map(|vs| V::Array(vs.iter().cloned().map(V::String).collect()))),
        ],
      ),
      Self::Array { items, max_items, min_items, unique_items } => {
        out.push(("items".into(), items.build_node(depth + 1, em, None, None)));
        push_seq_bounds(out, *min_items, *max_items, *unique_items);
      }
      Self::Tuple { prefix_items, rest, min_items, max_items, unique_items } => {
        out.push(("prefixItems".into(), em.build_seq(prefix_items, depth + 1)));
        emit_extra(out, "items", matches!(rest, TupleRest::Closed), if let TupleRest::Schema(s) = rest { Some(s) } else { None }, depth + 1, em);
        push_seq_bounds(out, *min_items, *max_items, *unique_items);
      }
      Self::Object { fields, additional, min_properties, max_properties, dependent_required } => {
        let (props, req) = em.build_obj_props(fields, depth);
        out.push(("properties".into(), props));
        emit_extra(out, "additionalProperties", matches!(additional, ObjectAdditional::Closed), if let ObjectAdditional::Schema(s) = additional { Some(s) } else { None }, depth + 1, em);
        let dep = (!dependent_required.is_empty())
          .then(|| V::Object(ConfigObject::from_unique_entries(dependent_required.iter().map(|(k, r)| (k.clone(), V::Array(r.iter().cloned().map(V::String).collect()))).collect())));
        push_opts(out, [("required", (!req.is_empty()).then_some(V::Array(req))), ("minProperties", min_properties.map(il)), ("maxProperties", max_properties.map(il)), ("dependentRequired", dep)]);
      }
      Self::Union { variants } | Self::OneOf { variants } | Self::AllOf { variants } => {
        out.push((if matches!(self, Self::Union { .. }) { "anyOf" } else { self.name() }.into(), em.build_seq(variants, depth + 1)))
      }
      Self::Optional { inner } => out.push(("anyOf".into(), V::Array(vec![inner.build_node(depth + 1, em, None, None), small_obj([("type", V::String("null".into()))])]))),
      Self::Map { values, min_properties, max_properties } => {
        out.push(("additionalProperties".into(), values.build_node(depth + 1, em, None, None)));
        push_opts(out, [("minProperties", min_properties.map(il)), ("maxProperties", max_properties.map(il))]);
      }
      Self::Const(v) => out.push(("const".into(), v.clone())),
      Self::Enum(vs) => out.push(("enum".into(), V::Array(vs.clone()))),
      Self::Conditional { if_schema, then_schema, else_schema } => {
        out.push(("if".into(), if_schema.build_node(depth + 1, em, None, None)));
        push_opts(out, [("then", then_schema.as_deref().map(|s| s.build_node(depth + 1, em, None, None))), ("else", else_schema.as_deref().map(|s| s.build_node(depth + 1, em, None, None)))]);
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
          if em.remaining > 0 {
            let val = def_s.build_node(depth + 1, em, None, None);
            em.defs.as_mut().unwrap().0.push((key, val));
          }
        }
        root.write_json_schema(depth + 1, em, out);
        if let Some((_, _, scope)) = em.defs.as_mut() {
          undo.into_iter().rev().for_each(|(k, p)| _ = if let Some(p) = p { scope.insert(k, p) } else { scope.remove(k) });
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
    ConfigValue::Array(items.iter().map_while(|it| (self.remaining > 0).then(|| it.build_node(depth, self, None, None))).collect())
  }
  fn build_obj_props(&mut self, fields: &'a BTreeMap<String, Field>, depth: usize) -> (ConfigValue, Vec<ConfigValue>) {
    let cap = fields.len().min(self.remaining);
    let (mut req, mut entries) = (Vec::with_capacity(cap), Vec::with_capacity(cap));
    for (n, f) in fields {
      if self.remaining > 0 {
        req.extend(f.required.then(|| ConfigValue::String(n.clone())));
        entries.push((n.clone(), f.schema.build_node(depth + 1, self, f.description.as_ref(), f.default.as_ref())));
      }
    }
    (ConfigValue::Object(ConfigObject::from_unique_entries(entries)), req)
  }
}
fn emit_extra<'a>(out: &mut Vec<(String, ConfigValue)>, key: &str, closed: bool, s: Option<&'a SchemaType>, d: usize, em: &mut JsonSchemaEmitter<'a>) {
  push_opts(out, [(key, if closed { Some(ConfigValue::Bool(false)) } else { s.map(|s| s.build_node(d, em, None, None)) })]);
}
fn small_obj<const N: usize>(e: [(&str, ConfigValue); N]) -> ConfigValue {
  ConfigValue::Object(ConfigObject::from_small_array(e.map(|(k, v)| (k.into(), v))))
}
fn push_opts<const N: usize>(out: &mut Vec<(String, ConfigValue)>, items: [(&str, Option<ConfigValue>); N]) {
  out.extend(items.into_iter().filter_map(|(k, v)| v.map(|v| (k.into(), v))));
}
fn push_seq_bounds(out: &mut Vec<(String, ConfigValue)>, min: Option<usize>, max: Option<usize>, unique: bool) {
  let il = |n: usize| ConfigValue::Int(i64::try_from(n).unwrap_or(i64::MAX));
  push_opts(out, [("minItems", min.map(il)), ("maxItems", max.map(il)), ("uniqueItems", unique.then_some(ConfigValue::Bool(true)))]);
}
