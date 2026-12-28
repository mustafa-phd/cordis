use crate::eval::CompiledSchema;
pub use crate::eval::SchemaError;
use crate::value::{ConfigObject, ConfigValue, SerdeGuard, guarded};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::sync::OnceLock;
#[doc(hidden)]
pub const MAX_SCHEMA_DEPTH: usize = 128;
#[doc(hidden)]
pub const MAX_SCHEMA_NODES: usize = 4_096;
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
macro_rules! open_closed_enum {
  ($($name:ident),+) => {
    $(#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    pub enum $name { Closed, Open, Schema(#[serde(with = "guarded")] Box<SchemaType>) }
    impl $name {
      pub(crate) fn as_opt(&self) -> Option<Option<&SchemaType>> { if let Self::Schema(s) = self { Some(Some(s)) } else { matches!(self, Self::Closed).then_some(None) } }
    })+
  };
}
open_closed_enum!(TupleRest, ObjectAdditional);
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename = "SchemaType")]
pub enum SchemaKind {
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
    #[serde(with = "guarded")]
    items: Box<SchemaType>,
    max_items: Option<usize>,
    #[serde(default)]
    min_items: Option<usize>,
    #[serde(default)]
    unique_items: bool,
    #[serde(default, with = "guarded")]
    contains: Option<Box<SchemaType>>,
    #[serde(default)]
    min_contains: Option<usize>,
    #[serde(default)]
    max_contains: Option<usize>,
  },
  Object {
    #[serde(with = "guarded")]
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
    #[serde(with = "guarded")]
    variants: Vec<SchemaType>,
  },
  Optional {
    #[serde(with = "guarded")]
    inner: Box<SchemaType>,
  },
  Map {
    #[serde(with = "guarded")]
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
    #[serde(with = "guarded")]
    variants: Vec<SchemaType>,
  },
  AllOf {
    #[serde(with = "guarded")]
    variants: Vec<SchemaType>,
  },
  Tuple {
    #[serde(with = "guarded")]
    prefix_items: Vec<SchemaType>,
    rest: TupleRest,
    #[serde(default)]
    min_items: Option<usize>,
    #[serde(default)]
    max_items: Option<usize>,
    #[serde(default)]
    unique_items: bool,
    #[serde(default, with = "guarded")]
    contains: Option<Box<SchemaType>>,
    #[serde(default)]
    min_contains: Option<usize>,
    #[serde(default)]
    max_contains: Option<usize>,
  },
  Const(ConfigValue),
  Enum(#[serde(with = "guarded")] Vec<ConfigValue>),
  Conditional {
    #[serde(with = "guarded")]
    if_schema: Box<SchemaType>,
    #[serde(default, with = "guarded")]
    then_schema: Option<Box<SchemaType>>,
    #[serde(default, with = "guarded")]
    else_schema: Option<Box<SchemaType>>,
  },
  Ref(String),
  Defs {
    #[serde(with = "guarded")]
    defs: BTreeMap<String, SchemaType>,
    #[serde(with = "guarded")]
    root: Box<SchemaType>,
  },
  PropertyNames {
    #[serde(with = "guarded")]
    inner: Box<SchemaType>,
    #[serde(with = "guarded")]
    names: Box<SchemaType>,
  },
  Not {
    #[serde(with = "guarded")]
    inner: Box<SchemaType>,
  },
  UnevaluatedProperties {
    #[serde(with = "guarded")]
    inner: Box<SchemaType>,
    unevaluated: ObjectAdditional,
  },
  UnevaluatedItems {
    #[serde(with = "guarded")]
    inner: Box<SchemaType>,
    unevaluated: TupleRest,
  },
}
pub struct SchemaType {
  kind: SchemaKind,
  pub(crate) compiled: OnceLock<Box<CompiledSchema>>,
}
impl SchemaType {
  const fn new(kind: SchemaKind) -> Self {
    Self { kind, compiled: OnceLock::new() }
  }
  pub fn kind(&self) -> &SchemaKind {
    &self.kind
  }
  pub fn kind_mut(&mut self) -> &mut SchemaKind {
    self.compiled.take();
    &mut self.kind
  }
  pub fn into_kind(self) -> SchemaKind {
    self.kind
  }
  fn inner_kind_mut(&mut self) -> &mut SchemaKind {
    match self.kind_mut() {
      SchemaKind::PropertyNames { inner, .. } => inner.kind_mut(),
      other => other,
    }
  }
}
impl From<SchemaKind> for SchemaType {
  fn from(kind: SchemaKind) -> Self {
    Self::new(kind)
  }
}
impl Clone for SchemaType {
  fn clone(&self) -> Self {
    Self::new(self.kind.clone())
  }
}
impl PartialEq for SchemaType {
  fn eq(&self, other: &Self) -> bool {
    self.kind == other.kind
  }
}
impl fmt::Debug for SchemaType {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    self.kind.fmt(f)
  }
}
impl Serialize for SchemaType {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    self.kind.serialize(s)
  }
}
impl<'de> Deserialize<'de> for SchemaType {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    SerdeGuard::enter(true, serde::de::Error::custom).and_then(|_g| SchemaKind::deserialize(d)).map(Self::new)
  }
}
macro_rules! builder_setters {
  ($($m:ident($($arg:ident: $ty:ty),*) => $field:ident = $val:expr;)+) => {
    $(pub fn $m(mut self $(, $arg: $ty)*) -> Self { self.$field = $val; self })+
  };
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
  builder_setters! {
    with_default(default: ConfigValue) => default = Some(default);
    with_description(description: impl Into<String>) => description = Some(description.into());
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
macro_rules! schema_mutators {
  ($($m:ident($ty:ty) => $($pat:ident)|+ { $field:ident };)+) => {
    $(pub fn $m(mut self, val: $ty) -> Self {
      match self.inner_kind_mut() { $(SchemaKind::$pat { $field, .. })|+ => *$field = Some(val), _ => {} }
      self
    })+
  };
}
fn merge_dep_reqs(map: &mut BTreeMap<String, Vec<String>>, trigger: String, reqs: impl IntoIterator<Item = String>) {
  let deps = map.entry(trigger).or_default();
  reqs.into_iter().for_each(|r| _ = (!deps.contains(&r)).then(|| deps.push(r)));
}
#[derive(Debug, Clone, Default)]
struct SeqBounds {
  min_items: Option<usize>,
  max_items: Option<usize>,
  unique_items: bool,
  contains: Option<Box<SchemaType>>,
  min_contains: Option<usize>,
  max_contains: Option<usize>,
}
macro_rules! seq_builder_setters {
  () => {
    pub fn min_items(mut self, min: usize) -> Self {
      self.bounds.min_items = Some(min);
      self
    }
    pub fn max_items(mut self, max: usize) -> Self {
      self.bounds.max_items = Some(max);
      self
    }
    pub fn unique_items(mut self, unique: bool) -> Self {
      self.bounds.unique_items = unique;
      self
    }
    pub fn contains(mut self, schema: SchemaType) -> Self {
      self.bounds.contains = Some(Box::new(schema));
      self
    }
    pub fn min_contains(mut self, min: usize) -> Self {
      self.bounds.min_contains = Some(min);
      self
    }
    pub fn max_contains(mut self, max: usize) -> Self {
      self.bounds.max_contains = Some(max);
      self
    }
  };
}
#[derive(Debug, Clone)]
pub struct ArrayBuilder {
  items: SchemaType,
  bounds: SeqBounds,
}
impl ArrayBuilder {
  seq_builder_setters!();
  pub fn build(self) -> SchemaType {
    let b = self.bounds;
    SchemaType::new(SchemaKind::Array {
      items: Box::new(self.items),
      max_items: b.max_items,
      min_items: b.min_items,
      unique_items: b.unique_items,
      contains: b.contains,
      min_contains: b.min_contains,
      max_contains: b.max_contains,
    })
  }
}
#[derive(Debug, Clone)]
pub struct TupleBuilder {
  prefix_items: Vec<SchemaType>,
  rest: TupleRest,
  bounds: SeqBounds,
}
impl TupleBuilder {
  builder_setters! {
    closed() => rest = TupleRest::Closed;
    open() => rest = TupleRest::Open;
    rest(schema: SchemaType) => rest = TupleRest::Schema(Box::new(schema));
  }
  seq_builder_setters!();
  pub fn build(self) -> SchemaType {
    let b = self.bounds;
    SchemaType::new(SchemaKind::Tuple {
      prefix_items: self.prefix_items,
      rest: self.rest,
      min_items: b.min_items,
      max_items: b.max_items,
      unique_items: b.unique_items,
      contains: b.contains,
      min_contains: b.min_contains,
      max_contains: b.max_contains,
    })
  }
}
#[derive(Debug, Clone)]
pub struct ObjectBuilder {
  fields: BTreeMap<String, Field>,
  additional: ObjectAdditional,
  min_properties: Option<usize>,
  max_properties: Option<usize>,
  dependent_required: BTreeMap<String, Vec<String>>,
  property_names: Option<Box<SchemaType>>,
  last: Option<String>,
}
impl ObjectBuilder {
  pub fn field(mut self, name: &str, schema: SchemaType, required: bool) -> Self {
    self.fields.insert(name.into(), Field::new(schema, required));
    self.last = Some(name.into());
    self
  }
  fn mod_last(mut self, f: impl FnOnce(&mut Field)) -> Self {
    _ = self.last.as_deref().and_then(|k| self.fields.get_mut(k)).map(f);
    self
  }
  pub fn with_default(self, default: ConfigValue) -> Self {
    self.mod_last(|f| f.default = Some(default))
  }
  pub fn with_description(self, description: impl Into<String>) -> Self {
    self.mod_last(|f| f.description = Some(description.into()))
  }
  builder_setters! {
    strict() => additional = ObjectAdditional::Closed;
    lenient() => additional = ObjectAdditional::Open;
    catchall(schema: SchemaType) => additional = ObjectAdditional::Schema(Box::new(schema));
    min_properties(min: usize) => min_properties = Some(min);
    max_properties(max: usize) => max_properties = Some(max);
    property_names(schema: SchemaType) => property_names = Some(Box::new(schema));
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
    merge_dep_reqs(&mut self.dependent_required, trigger.into(), required.into_iter().map(Into::into));
    self
  }
  pub fn build(self) -> SchemaType {
    let obj = SchemaType::new(SchemaKind::Object {
      fields: self.fields,
      additional: self.additional,
      min_properties: self.min_properties,
      max_properties: self.max_properties,
      dependent_required: self.dependent_required,
    });
    if let Some(names) = self.property_names { SchemaType::new(SchemaKind::PropertyNames { inner: Box::new(obj), names }) } else { obj }
  }
}
impl SchemaType {
  pub const fn boolean() -> Self {
    Self::new(SchemaKind::Boolean)
  }
  pub const fn string() -> Self {
    Self::new(SchemaKind::String { min_len: None, max_len: None, one_of: None, format: None })
  }
  pub const fn string_format(format: StringFormat) -> Self {
    Self::new(SchemaKind::String { min_len: None, max_len: None, one_of: None, format: Some(format) })
  }
  const fn int_bounds(min: Option<i64>, max: Option<i64>, exclusive_min: Option<i64>, exclusive_max: Option<i64>) -> Self {
    Self::new(SchemaKind::Integer { min, max, exclusive_min, exclusive_max, multiple_of: None })
  }
  const fn num_bounds(min: Option<f64>, max: Option<f64>, exclusive_min: Option<f64>, exclusive_max: Option<f64>) -> Self {
    Self::new(SchemaKind::Number { min, max, integer: false, exclusive_min, exclusive_max, multiple_of: None })
  }
  pub const fn number() -> Self {
    Self::num_bounds(None, None, None, None)
  }
  pub const fn integer() -> Self {
    Self::int_bounds(None, None, None, None)
  }
  pub const fn integer_range(min: Option<i64>, max: Option<i64>) -> Self {
    Self::int_bounds(min, max, None, None)
  }
  pub const fn number_range(min: Option<f64>, max: Option<f64>) -> Self {
    Self::num_bounds(min, max, None, None)
  }
  pub const fn integer_exclusive_range(exclusive_min: Option<i64>, exclusive_max: Option<i64>) -> Self {
    Self::int_bounds(None, None, exclusive_min, exclusive_max)
  }
  pub const fn number_exclusive_range(exclusive_min: Option<f64>, exclusive_max: Option<f64>) -> Self {
    Self::num_bounds(None, None, exclusive_min, exclusive_max)
  }
  pub fn array(items: SchemaType) -> ArrayBuilder {
    ArrayBuilder { items, bounds: SeqBounds::default() }
  }
  pub fn map(values: SchemaType) -> Self {
    Self::new(SchemaKind::Map { values: Box::new(values), min_properties: None, max_properties: None })
  }
  pub fn object() -> ObjectBuilder {
    ObjectBuilder { fields: BTreeMap::new(), additional: ObjectAdditional::Closed, min_properties: None, max_properties: None, dependent_required: BTreeMap::new(), property_names: None, last: None }
  }
  pub fn tuple(prefix_items: impl Into<Vec<SchemaType>>) -> TupleBuilder {
    TupleBuilder { prefix_items: prefix_items.into(), rest: TupleRest::Closed, bounds: SeqBounds::default() }
  }
  pub fn one_of(values: impl IntoIterator<Item = impl Into<String>>) -> Self {
    Self::new(SchemaKind::String { min_len: None, max_len: None, one_of: Some(values.into_iter().map(Into::into).collect()), format: None })
  }
  pub fn literal(value: impl Into<ConfigValue>) -> Self {
    Self::new(SchemaKind::Const(value.into()))
  }
  pub fn enum_values(values: impl IntoIterator<Item = impl Into<ConfigValue>>) -> Self {
    Self::new(SchemaKind::Enum(values.into_iter().map(Into::into).collect()))
  }
  pub fn union(variants: impl Into<Vec<SchemaType>>) -> Self {
    Self::new(SchemaKind::Union { variants: variants.into() })
  }
  pub fn all_of(variants: impl Into<Vec<SchemaType>>) -> Self {
    Self::new(SchemaKind::AllOf { variants: variants.into() })
  }
  #[allow(clippy::should_implement_trait)]
  pub fn not(inner: SchemaType) -> Self {
    Self::new(SchemaKind::Not { inner: Box::new(inner) })
  }
  pub fn conditional(if_schema: SchemaType, then_schema: Option<SchemaType>, else_schema: Option<SchemaType>) -> Self {
    Self::new(SchemaKind::Conditional { if_schema: Box::new(if_schema), then_schema: then_schema.map(Box::new), else_schema: else_schema.map(Box::new) })
  }
  pub fn ref_def(name: impl Into<String>) -> Self {
    Self::new(SchemaKind::Ref(name.into()))
  }
  pub fn defs(defs: impl IntoIterator<Item = (impl Into<String>, SchemaType)>, root: SchemaType) -> Self {
    Self::new(SchemaKind::Defs { defs: defs.into_iter().map(|(k, v)| (k.into(), v)).collect(), root: Box::new(root) })
  }
  pub fn with_def(self, name: impl Into<String>, schema: SchemaType) -> Self {
    self.with_defs([(name, schema)])
  }
  pub fn optional(self) -> Self {
    Self::new(SchemaKind::Optional { inner: Box::new(self) })
  }
  pub fn partial(self) -> Self {
    self.set_required(false)
  }
  pub fn required(self) -> Self {
    self.set_required(true)
  }
  pub fn with_defs(self, defs: impl IntoIterator<Item = (impl Into<String>, SchemaType)>) -> Self {
    match self.into_kind() {
      SchemaKind::Defs { defs: mut e, root } => (e.extend(defs.into_iter().map(|(k, v)| (k.into(), v))), Self::new(SchemaKind::Defs { defs: e, root })).1,
      s => Self::defs(defs, Self::new(s)),
    }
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
  pub fn property_names(self, schema: SchemaType) -> Self {
    match self.into_kind() {
      k @ (SchemaKind::Object { .. } | SchemaKind::Map { .. }) => Self::new(SchemaKind::PropertyNames { inner: Box::new(Self::new(k)), names: Box::new(schema) }),
      SchemaKind::PropertyNames { inner, .. } => Self::new(SchemaKind::PropertyNames { inner, names: Box::new(schema) }),
      other => Self::new(other),
    }
  }
  pub fn unevaluated_properties(self, unevaluated: ObjectAdditional) -> Self {
    Self::new(SchemaKind::UnevaluatedProperties { inner: Box::new(self), unevaluated })
  }
  pub fn unevaluated_items(self, unevaluated: TupleRest) -> Self {
    Self::new(SchemaKind::UnevaluatedItems { inner: Box::new(self), unevaluated })
  }
  pub fn extend(mut self, extra: impl IntoIterator<Item = (impl Into<String>, Field)>) -> Self {
    if let SchemaKind::Object { fields, .. } = self.inner_kind_mut() {
      fields.extend(extra.into_iter().map(|(k, f)| (k.into(), f)));
    }
    self
  }
  pub fn merge(self, other: Self) -> Self {
    let (lhs_pn, mut lhs) = match self.into_kind() {
      SchemaKind::PropertyNames { inner, names } => (Some(names), *inner),
      s => (None, Self::new(s)),
    };
    let SchemaKind::Object { fields: f, additional: a, min_properties: mn, max_properties: mx, dependent_required: d } = lhs.kind_mut() else {
      return if let Some(names) = lhs_pn { Self::new(SchemaKind::PropertyNames { inner: Box::new(lhs), names }) } else { lhs };
    };
    let (rhs_pn, rhs) = match other.into_kind() {
      SchemaKind::PropertyNames { inner, names } => (Some(names), inner.into_kind()),
      s => (None, s),
    };
    if let SchemaKind::Object { fields: rf, additional: ra, min_properties: rmn, max_properties: rmx, dependent_required: rd } = rhs {
      f.extend(rf);
      (*a, *mn, *mx) = (ra, rmn.or(*mn), rmx.or(*mx));
      rd.into_iter().for_each(|(k, r)| merge_dep_reqs(d, k, r));
    }
    if let Some(names) = rhs_pn.or(lhs_pn) { Self::new(SchemaKind::PropertyNames { inner: Box::new(lhs), names }) } else { lhs }
  }
  pub fn pick(self, keys: impl IntoIterator<Item = impl AsRef<str>>) -> Self {
    self.filter_fields(keys, true)
  }
  pub fn omit(self, keys: impl IntoIterator<Item = impl AsRef<str>>) -> Self {
    self.filter_fields(keys, false)
  }
  fn filter_fields(mut self, keys: impl IntoIterator<Item = impl AsRef<str>>, keep: bool) -> Self {
    if let SchemaKind::Object { fields, dependent_required, .. } = self.inner_kind_mut() {
      let owned: Vec<_> = keys.into_iter().collect();
      let set: HashSet<&str> = owned.iter().map(AsRef::as_ref).collect();
      fields.retain(|k, _| set.contains(k.as_str()) == keep);
      dependent_required.retain(|k, reqs| (reqs.retain(|r| set.contains(r.as_str()) == keep), set.contains(k.as_str()) == keep && !reqs.is_empty()).1);
    }
    self
  }
  fn set_required(mut self, req: bool) -> Self {
    if let SchemaKind::Object { fields, .. } = self.inner_kind_mut() {
      fields.values_mut().for_each(|f| f.required = req);
    }
    self
  }
  pub fn name(&self) -> &'static str {
    match self.kind() {
      SchemaKind::Boolean => "boolean",
      SchemaKind::Number { .. } | SchemaKind::Integer { .. } => "number",
      SchemaKind::String { .. } => "string",
      SchemaKind::Array { .. } | SchemaKind::Tuple { .. } => "array",
      SchemaKind::Object { .. } => "object",
      SchemaKind::Union { .. } => "union",
      SchemaKind::OneOf { .. } => "oneOf",
      SchemaKind::AllOf { .. } => "allOf",
      SchemaKind::Optional { .. } => "optional",
      SchemaKind::Map { .. } => "map",
      SchemaKind::Const(_) => "const",
      SchemaKind::Enum(_) => "enum",
      SchemaKind::Conditional { .. } => "conditional",
      SchemaKind::Ref(_) => "ref",
      SchemaKind::Defs { .. } => "defs",
      SchemaKind::PropertyNames { inner, .. } | SchemaKind::UnevaluatedProperties { inner, .. } | SchemaKind::UnevaluatedItems { inner, .. } => inner.name(),
      SchemaKind::Not { .. } => "not",
    }
  }
  pub fn to_json_schema(&self, title: Option<&str>, description: Option<&str>) -> ConfigValue {
    let mut em = JsonSchemaEmitter(MAX_SCHEMA_NODES.saturating_sub(1), None);
    let mut out = vec![("$schema".into(), ConfigValue::String("https://json-schema.org/draft/2020-12/schema".into()))];
    push_opts(&mut out, [("title", title.map(|s| ConfigValue::String(s.into()))), ("description", description.map(|s| ConfigValue::String(s.into())))]);
    self.write_json_schema(0, &mut em, &mut out);
    push_opts(&mut out, [("$defs", em.1.filter(|(r, _, _)| !r.is_empty()).map(|(r, _, _)| ConfigValue::Object(ConfigObject::from_deduped(r, None))))]);
    ConfigValue::Object(ConfigObject::from_deduped(out, None))
  }
  fn build_node<'a>(&'a self, depth: usize, em: &mut JsonSchemaEmitter<'a>, desc: Option<&String>, default: Option<&ConfigValue>) -> ConfigValue {
    use ConfigValue as V;
    if depth >= MAX_SCHEMA_DEPTH || em.0 == 0 {
      return V::Object(ConfigObject::new());
    }
    em.0 -= 1;
    let extra_cap = usize::from(desc.is_some()) + usize::from(default.is_some());
    let base = if matches!(
      self.kind(),
      SchemaKind::Boolean | SchemaKind::String { min_len: None, max_len: None, one_of: None, format: None } | SchemaKind::Union { .. } | SchemaKind::Ref(_) | SchemaKind::Not { .. }
    ) {
      1
    } else {
      4
    };
    let mut out = Vec::with_capacity(base + extra_cap);
    self.write_json_schema(depth, em, &mut out);
    _ = desc.map(|d| out.push(("description".into(), V::String(d.clone()))));
    _ = default.map(|d| out.push(("default".into(), d.clone())));
    V::Object(ConfigObject::from_deduped(out, None))
  }
  fn write_json_schema<'a>(&'a self, depth: usize, em: &mut JsonSchemaEmitter<'a>, out: &mut Vec<(String, ConfigValue)>) {
    use ConfigValue as V;
    const NK: [&str; 5] = ["minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf"];
    let il = |n: usize| V::Int(i64::try_from(n).unwrap_or(i64::MAX));
    let extra = |o: Option<Option<&'a SchemaType>>, em: &mut JsonSchemaEmitter<'a>| o.map(|s| s.map_or(V::Bool(false), |s| em.node(s, depth + 1)));
    let ty = match self.kind() {
      SchemaKind::Union { .. }
      | SchemaKind::OneOf { .. }
      | SchemaKind::AllOf { .. }
      | SchemaKind::Optional { .. }
      | SchemaKind::Const(_)
      | SchemaKind::Enum(_)
      | SchemaKind::Conditional { .. }
      | SchemaKind::Ref(_)
      | SchemaKind::Defs { .. }
      | SchemaKind::PropertyNames { .. }
      | SchemaKind::Not { .. }
      | SchemaKind::UnevaluatedProperties { .. }
      | SchemaKind::UnevaluatedItems { .. } => None,
      SchemaKind::Number { integer: true, .. } | SchemaKind::Integer { .. } => Some("integer"),
      SchemaKind::Map { .. } => Some("object"),
      _ => Some(self.name()),
    };
    _ = ty.map(|s| out.push(("type".into(), V::String(s.into()))));
    let mut push_nk = |vs: [Option<V>; 5]| NK.into_iter().zip(vs).for_each(|(k, v)| _ = v.map(|v| out.push((k.into(), v))));
    match self.kind() {
      SchemaKind::Number { min: a, max: b, exclusive_min: c, exclusive_max: e, multiple_of: m, .. } => {
        push_nk([*a, *b, *c, *e, m.filter(|x| *x > 0.0)].map(|v| v.filter(|x| x.is_finite()).map(V::Float)))
      }
      SchemaKind::Integer { min: a, max: b, exclusive_min: c, exclusive_max: e, multiple_of: m } => push_nk([*a, *b, *c, *e, m.filter(|x| *x > 0)].map(|v| v.map(V::Int))),
      SchemaKind::String { min_len: mn, max_len: mx, one_of, format } if mn.is_some() || mx.is_some() || one_of.is_some() || format.is_some() => {
        let ev = one_of.as_ref().map(|vs| V::Array(vs.iter().cloned().map(V::String).collect()));
        push_opts(out, [("minLength", mn.map(il)), ("maxLength", mx.map(il)), ("format", format.map(|f| V::String(f.as_str().into()))), ("enum", ev)]);
      }
      SchemaKind::Array { items: it, max_items: mx, min_items: mn, unique_items: uq, contains: ct, min_contains: mnc, max_contains: mxc } => push_opts(
        out,
        [
          ("items", Some(em.node(it, depth + 1))),
          ("minItems", mn.map(il)),
          ("maxItems", mx.map(il)),
          ("uniqueItems", uq.then_some(V::Bool(true))),
          ("contains", ct.as_deref().map(|s| em.node(s, depth + 1))),
          ("minContains", mnc.map(il)),
          ("maxContains", mxc.map(il)),
        ],
      ),
      SchemaKind::Tuple { prefix_items, rest, min_items, max_items, unique_items, contains, min_contains, max_contains } => {
        push_opts(
          out,
          [
            ("prefixItems", Some(em.build_seq(prefix_items, depth + 1))),
            ("items", extra(rest.as_opt(), em)),
            ("minItems", min_items.map(il)),
            ("maxItems", max_items.map(il)),
            ("uniqueItems", unique_items.then_some(V::Bool(true))),
            ("contains", contains.as_deref().map(|s| em.node(s, depth + 1))),
            ("minContains", min_contains.map(il)),
            ("maxContains", max_contains.map(il)),
          ],
        );
      }
      SchemaKind::Object { fields, additional, min_properties, max_properties, dependent_required: dr } => {
        let cap = fields.len().min(em.0);
        let (mut req, mut es) = (Vec::with_capacity(cap), Vec::with_capacity(cap));
        for (n, f) in fields {
          if em.0 == 0 {
            break;
          }
          _ = f.required.then(|| req.push(V::String(n.clone())));
          es.push((n.clone(), f.schema.build_node(depth + 1, em, f.description.as_ref(), f.default.as_ref())));
        }
        out.push(("properties".into(), V::Object(ConfigObject::from_deduped(es, None))));
        _ = extra(additional.as_opt(), em).map(|a| out.push(("additionalProperties".into(), a)));
        _ = (!req.is_empty()).then(|| out.push(("required".into(), V::Array(req))));
        if min_properties.is_some() || max_properties.is_some() || !dr.is_empty() {
          let dep = (!dr.is_empty()).then(|| V::Object(ConfigObject::from_deduped(dr.iter().map(|(k, r)| (k.clone(), V::Array(r.iter().cloned().map(V::String).collect()))).collect(), None)));
          push_opts(out, [("minProperties", min_properties.map(il)), ("maxProperties", max_properties.map(il)), ("dependentRequired", dep)]);
        }
      }
      SchemaKind::Union { variants: vs } | SchemaKind::OneOf { variants: vs } | SchemaKind::AllOf { variants: vs } => {
        out.push((if matches!(self.kind(), SchemaKind::Union { .. }) { "anyOf" } else { self.name() }.into(), em.build_seq(vs, depth + 1)))
      }
      SchemaKind::Optional { inner } => {
        out.push(("anyOf".into(), V::Array(vec![em.node(inner, depth + 1), V::Object(ConfigObject::from_deduped(vec![("type".into(), V::String("null".into()))], None))])))
      }
      SchemaKind::Map { values: vs, min_properties: mn, max_properties: mx } => {
        push_opts(out, [("additionalProperties", Some(em.node(vs, depth + 1))), ("minProperties", mn.map(il)), ("maxProperties", mx.map(il))])
      }
      SchemaKind::Const(v) => out.push(("const".into(), v.clone())),
      SchemaKind::Enum(vs) => out.push(("enum".into(), V::Array(vs.clone()))),
      SchemaKind::Conditional { if_schema: a, then_schema: b, else_schema: c } => {
        push_opts(out, [("if", Some(em.node(a, depth + 1))), ("then", b.as_deref().map(|s| em.node(s, depth + 1))), ("else", c.as_deref().map(|s| em.node(s, depth + 1)))])
      }
      SchemaKind::Ref(name) => {
        let r = em.1.as_ref().and_then(|(_, _, sc)| sc.get(name.as_str())).map_or(name.as_str(), String::as_str);
        out.push(("$ref".into(), V::String(if r.contains(['~', '/']) { format!("#/$defs/{}", r.replace('~', "~0").replace('/', "~1")) } else { ["#/$defs/", r].concat() })));
      }
      SchemaKind::Defs { defs, root } if depth + 1 < MAX_SCHEMA_DEPTH => {
        let mut undo = Vec::new();
        if !defs.is_empty() && em.0 > 0 {
          let (mut bound, (_, used, scope)) = (Vec::new(), em.1.get_or_insert_with(Default::default));
          for (name, ds) in defs.iter().take(em.0) {
            let key = if used.insert(name.clone()) { name.clone() } else { (1usize..).map(|n| format!("{name}__{n}")).find(|c| used.insert(c.clone())).unwrap_or_default() };
            undo.push((name.as_str(), scope.insert(name.as_str(), key.clone())));
            bound.push((key, ds));
          }
          bound.into_iter().for_each(|(k, ds)| _ = (em.0 > 0).then(|| (em.node(ds, depth + 1), k)).map(|(v, k)| _ = em.1.as_mut().map(|(e, _, _)| e.push((k, v)))));
        }
        root.write_json_schema(depth + 1, em, out);
        _ = em.1.as_mut().map(|(_, _, sc)| undo.into_iter().rev().for_each(|(k, p)| _ = if let Some(p) = p { sc.insert(k, p) } else { sc.remove(k) }));
      }
      SchemaKind::PropertyNames { inner, names } => {
        let inner_d = if matches!(inner.kind(), SchemaKind::Object { .. } | SchemaKind::Map { .. }) { depth } else { depth + 1 };
        wrap_inner_if_colliding(inner, inner_d, "propertyNames", em, out);
        out.push(("propertyNames".into(), em.node(names, depth + 1)));
      }
      SchemaKind::Not { inner } => out.push(("not".into(), em.node(inner, depth + 1))),
      SchemaKind::UnevaluatedProperties { inner, unevaluated } => {
        wrap_inner_if_colliding(inner, depth + 1, "unevaluatedProperties", em, out);
        let val = match unevaluated {
          ObjectAdditional::Closed => V::Bool(false),
          ObjectAdditional::Open => V::Bool(true),
          ObjectAdditional::Schema(s) => em.node(s, depth + 1),
        };
        out.push(("unevaluatedProperties".into(), val));
      }
      SchemaKind::UnevaluatedItems { inner, unevaluated } => {
        wrap_inner_if_colliding(inner, depth + 1, "unevaluatedItems", em, out);
        let val = match unevaluated {
          TupleRest::Closed => V::Bool(false),
          TupleRest::Open => V::Bool(true),
          TupleRest::Schema(s) => em.node(s, depth + 1),
        };
        out.push(("unevaluatedItems".into(), val));
      }
      SchemaKind::Boolean | SchemaKind::String { .. } | SchemaKind::Defs { .. } => {}
    }
  }
}
fn wrap_inner_if_colliding<'a>(inner: &'a SchemaType, inner_d: usize, key: &str, em: &mut JsonSchemaEmitter<'a>, out: &mut Vec<(String, ConfigValue)>) {
  if inner_d >= MAX_SCHEMA_DEPTH {
    return;
  }
  let start = out.len();
  inner.write_json_schema(inner_d, em, out);
  if out[start..].iter().any(|(k, _)| k == key) {
    let wrapped = ConfigValue::Object(ConfigObject::from_deduped(out.drain(start..).collect(), None));
    out.push(("allOf".into(), ConfigValue::Array(vec![wrapped])));
  }
}
type DefsState<'a> = (Vec<(String, ConfigValue)>, HashSet<String>, HashMap<&'a str, String>);
struct JsonSchemaEmitter<'a>(usize, Option<DefsState<'a>>);
impl<'a> JsonSchemaEmitter<'a> {
  #[inline(always)]
  fn node(&mut self, s: &'a SchemaType, depth: usize) -> ConfigValue {
    s.build_node(depth, self, None, None)
  }
  fn build_seq(&mut self, items: &'a [SchemaType], depth: usize) -> ConfigValue {
    let mut out = Vec::with_capacity(items.len().min(self.0));
    _ = items.iter().try_for_each(|it| (self.0 > 0).then(|| out.push(self.node(it, depth))));
    ConfigValue::Array(out)
  }
}
#[cfg_attr(not(debug_assertions), inline(always))]
fn push_opts<const N: usize>(out: &mut Vec<(String, ConfigValue)>, items: [(&str, Option<ConfigValue>); N]) {
  items.into_iter().for_each(|(k, v)| _ = v.map(|v| out.push((k.into(), v))));
}
