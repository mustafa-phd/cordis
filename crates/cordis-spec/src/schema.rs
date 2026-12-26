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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StringFormat {
  Email,
  Uri,
  Uuid,
  DateTime,
  Date,
  Ipv4,
  Ipv6,
  Hostname,
}
impl StringFormat {
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::Email => "email",
      Self::Uri => "uri",
      Self::Uuid => "uuid",
      Self::DateTime => "date-time",
      Self::Date => "date",
      Self::Ipv4 => "ipv4",
      Self::Ipv6 => "ipv6",
      Self::Hostname => "hostname",
    }
  }
  pub fn from_name(name: &str) -> Option<Self> {
    match name {
      "email" => Some(Self::Email),
      "uri" => Some(Self::Uri),
      "uuid" => Some(Self::Uuid),
      "date-time" => Some(Self::DateTime),
      "date" => Some(Self::Date),
      "ipv4" => Some(Self::Ipv4),
      "ipv6" => Some(Self::Ipv6),
      "hostname" => Some(Self::Hostname),
      _ => None,
    }
  }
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
    #[serde(default)]
    exclusive_min: Option<i64>,
    #[serde(default)]
    exclusive_max: Option<i64>,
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

#[derive(Debug, Clone)]
pub struct TupleBuilder {
  prefix_items: Vec<SchemaType>,
  rest: TupleRest,
  min_items: Option<usize>,
  max_items: Option<usize>,
  unique_items: bool,
}
impl TupleBuilder {
  pub fn closed(mut self) -> Self {
    self.rest = TupleRest::Closed;
    self
  }
  pub fn open(mut self) -> Self {
    self.rest = TupleRest::Open;
    self
  }
  pub fn rest(mut self, schema: SchemaType) -> Self {
    self.rest = TupleRest::Schema(Box::new(schema));
    self
  }
  seq_builder_setters!();
  pub fn build(self) -> SchemaType {
    SchemaType::Tuple { prefix_items: self.prefix_items, rest: self.rest, min_items: self.min_items, max_items: self.max_items, unique_items: self.unique_items }
  }
}

#[derive(Debug, Clone)]
pub struct ObjectBuilder {
  fields: BTreeMap<String, Field>,
  additional: ObjectAdditional,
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
  pub fn strict(mut self) -> Self {
    self.additional = ObjectAdditional::Closed;
    self
  }
  pub fn lenient(mut self) -> Self {
    self.additional = ObjectAdditional::Open;
    self
  }
  pub fn catchall(mut self, schema: SchemaType) -> Self {
    self.additional = ObjectAdditional::Schema(Box::new(schema));
    self
  }
  pub fn build(self) -> SchemaType {
    SchemaType::Object { fields: self.fields, additional: self.additional }
  }
}

macro_rules! schema_ctors {
  ($(const $m:ident($($a:ident: $t:ty),*) -> $r:ty => $e:expr;)+) => { $(pub const fn $m($($a: $t),*) -> $r { $e })+ };
  ($($m:ident($($a:ident: $t:ty),*) -> $r:ty => $e:expr;)+) => { $(pub fn $m($($a: $t),*) -> $r { $e })+ };
}
macro_rules! schema_opt_setters {
  ($($m:ident($t:ty) => $v:ident.$f:ident;)+) => {
    $(pub fn $m(mut self, val: $t) -> Self {
      if let Self::$v { $f, .. } = &mut self {
        *$f = Some(val);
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
    const number() -> Self => Self::Number { min: None, max: None, integer: false, exclusive_min: None, exclusive_max: None };
    const integer() -> Self => Self::Integer { min: None, max: None, exclusive_min: None, exclusive_max: None };
    const integer_range(min: Option<i64>, max: Option<i64>) -> Self => Self::Integer { min, max, exclusive_min: None, exclusive_max: None };
    const number_range(min: Option<f64>, max: Option<f64>) -> Self => Self::Number { min, max, integer: false, exclusive_min: None, exclusive_max: None };
    const integer_exclusive_range(exclusive_min: Option<i64>, exclusive_max: Option<i64>) -> Self => Self::Integer { min: None, max: None, exclusive_min, exclusive_max };
    const number_exclusive_range(exclusive_min: Option<f64>, exclusive_max: Option<f64>) -> Self => Self::Number { min: None, max: None, integer: false, exclusive_min, exclusive_max };
  }
  schema_ctors! {
    array(items: SchemaType) -> ArrayBuilder => ArrayBuilder { items, max_items: None, min_items: None, unique_items: false };
    map(values: SchemaType) -> Self => Self::Map { values: Box::new(values) };
    object() -> ObjectBuilder => ObjectBuilder { fields: BTreeMap::new(), additional: ObjectAdditional::Closed, last: None };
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
    exclusive_min_i64(i64) => Integer.exclusive_min;
    exclusive_max_i64(i64) => Integer.exclusive_max;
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
    if let (Self::Object { fields, additional }, Self::Object { fields: rhs, additional: ra }) = (&mut self, other) {
      fields.extend(rhs);
      *additional = ra;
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
      Self::Map { .. } => 2,
      Self::Array { max_items, min_items, unique_items, .. } => 2 + usize::from(min_items.is_some()) + usize::from(max_items.is_some()) + usize::from(*unique_items),
      Self::Tuple { rest, min_items, max_items, unique_items, .. } => {
        2 + usize::from(!matches!(rest, TupleRest::Open)) + usize::from(min_items.is_some()) + usize::from(max_items.is_some()) + usize::from(*unique_items)
      }
      Self::Number { min, max, exclusive_min, exclusive_max, .. } => {
        1 + usize::from(min.is_some()) + usize::from(max.is_some()) + usize::from(exclusive_min.is_some()) + usize::from(exclusive_max.is_some())
      }
      Self::Integer { min, max, exclusive_min, exclusive_max } => {
        1 + usize::from(min.is_some()) + usize::from(max.is_some()) + usize::from(exclusive_min.is_some()) + usize::from(exclusive_max.is_some())
      }
      Self::String { min_len, max_len, one_of, format } => 1 + usize::from(min_len.is_some()) + usize::from(max_len.is_some()) + usize::from(one_of.is_some()) + usize::from(format.is_some()),
      Self::Object { additional, .. } => 3 + usize::from(!matches!(additional, ObjectAdditional::Open)),
    }
  }
  fn build_json_schema_node(&self, depth: usize, desc: Option<&String>, default: Option<&ConfigValue>) -> ConfigValue {
    use ConfigValue as V;
    if depth >= MAX_SCHEMA_DEPTH {
      return V::Object(ConfigObject::new());
    }
    if desc.is_none() {
      match (self, default) {
        (Self::Boolean, None) => return V::Object(ConfigObject::from_small_array([("type".into(), V::String("boolean".into()))])),
        (Self::Integer { min: Some(lo), max: Some(hi), exclusive_min: None, exclusive_max: None }, None) => {
          return V::Object(ConfigObject::from_small_array([("type".into(), V::String("integer".into())), ("minimum".into(), V::Int(*lo)), ("maximum".into(), V::Int(*hi))]));
        }
        (Self::Integer { min: Some(lo), max: Some(hi), exclusive_min: None, exclusive_max: None }, Some(def)) => {
          return V::Object(ConfigObject::from_small_array([
            ("type".into(), V::String("integer".into())),
            ("minimum".into(), V::Int(*lo)),
            ("maximum".into(), V::Int(*hi)),
            ("default".into(), def.clone()),
          ]));
        }
        (Self::String { min_len: None, max_len: None, one_of: None, format: None }, None) => {
          return V::Object(ConfigObject::from_small_array([("type".into(), V::String("string".into()))]));
        }
        (Self::String { min_len: None, max_len: None, one_of: Some(vals), format: None }, None) => {
          return V::Object(ConfigObject::from_small_array([("type".into(), V::String("string".into())), ("enum".into(), V::Array(vals.iter().cloned().map(V::String).collect()))]));
        }
        (Self::String { min_len: None, max_len: None, one_of: Some(vals), format: None }, Some(def)) => {
          return V::Object(ConfigObject::from_small_array([
            ("type".into(), V::String("string".into())),
            ("enum".into(), V::Array(vals.iter().cloned().map(V::String).collect())),
            ("default".into(), def.clone()),
          ]));
        }
        (Self::String { min_len: Some(lo), max_len: Some(hi), one_of: None, format: None }, None) => {
          return V::Object(ConfigObject::from_small_array([
            ("type".into(), V::String("string".into())),
            ("minLength".into(), V::Int(i64::try_from(*lo).unwrap_or(i64::MAX))),
            ("maxLength".into(), V::Int(i64::try_from(*hi).unwrap_or(i64::MAX))),
          ]));
        }
        (Self::Number { min: Some(lo), max: Some(hi), integer: false, exclusive_min: None, exclusive_max: None }, None) if lo.is_finite() && hi.is_finite() => {
          return V::Object(ConfigObject::from_small_array([("type".into(), V::String("number".into())), ("minimum".into(), V::Float(*lo)), ("maximum".into(), V::Float(*hi))]));
        }
        (Self::Union { variants }, None) => {
          return V::Object(ConfigObject::from_small_array([("anyOf".into(), V::Array(variants.iter().map(|s| s.build_json_schema_node(depth + 1, None, None)).collect()))]));
        }
        (Self::Map { values }, None) => {
          return V::Object(ConfigObject::from_small_array([("type".into(), V::String("object".into())), ("additionalProperties".into(), values.build_json_schema_node(depth + 1, None, None))]));
        }
        (Self::Object { fields, additional }, None) => {
          let (props, req) = Self::build_object_props(fields, depth + 1);
          let ap = match additional {
            ObjectAdditional::Closed => Some(V::Bool(false)),
            ObjectAdditional::Open => None,
            ObjectAdditional::Schema(s) => Some(s.build_json_schema_node(depth + 1, None, None)),
          };
          return V::Object(match (!req.is_empty(), ap) {
            (true, Some(ap)) => {
              ConfigObject::from_small_array([("type".into(), V::String("object".into())), ("properties".into(), props), ("required".into(), V::Array(req)), ("additionalProperties".into(), ap)])
            }
            (true, None) => ConfigObject::from_small_array([("type".into(), V::String("object".into())), ("properties".into(), props), ("required".into(), V::Array(req))]),
            (false, Some(ap)) => ConfigObject::from_small_array([("type".into(), V::String("object".into())), ("properties".into(), props), ("additionalProperties".into(), ap)]),
            (false, None) => ConfigObject::from_small_array([("type".into(), V::String("object".into())), ("properties".into(), props)]),
          });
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
      Self::Number { min, max, exclusive_min, exclusive_max, .. } => {
        push_opt(out, "minimum", min.filter(|v| v.is_finite()).map(V::Float));
        push_opt(out, "maximum", max.filter(|v| v.is_finite()).map(V::Float));
        push_opt(out, "exclusiveMinimum", exclusive_min.filter(|v| v.is_finite()).map(V::Float));
        push_opt(out, "exclusiveMaximum", exclusive_max.filter(|v| v.is_finite()).map(V::Float));
      }
      Self::Integer { min, max, exclusive_min, exclusive_max } => {
        push_opt(out, "minimum", min.map(V::Int));
        push_opt(out, "maximum", max.map(V::Int));
        push_opt(out, "exclusiveMinimum", exclusive_min.map(V::Int));
        push_opt(out, "exclusiveMaximum", exclusive_max.map(V::Int));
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
      Self::Object { fields, additional } => {
        let (props, req) = Self::build_object_props(fields, depth + 1);
        out.push(("properties".into(), props));
        push_opt(out, "required", (!req.is_empty()).then_some(V::Array(req)));
        match additional {
          ObjectAdditional::Closed => out.push(("additionalProperties".into(), V::Bool(false))),
          ObjectAdditional::Open => {}
          ObjectAdditional::Schema(s) => out.push(("additionalProperties".into(), s.build_json_schema_node(depth + 1, None, None))),
        }
      }
      Self::Union { variants } => out.push(("anyOf".into(), V::Array(variants.iter().map(|s| s.build_json_schema_node(depth + 1, None, None)).collect()))),
      Self::OneOf { variants } => out.push(("oneOf".into(), V::Array(variants.iter().map(|s| s.build_json_schema_node(depth + 1, None, None)).collect()))),
      Self::AllOf { variants } => out.push(("allOf".into(), V::Array(variants.iter().map(|s| s.build_json_schema_node(depth + 1, None, None)).collect()))),
      Self::Optional { inner } => {
        out.push(("anyOf".into(), V::Array(vec![inner.build_json_schema_node(depth + 1, None, None), V::Object(ConfigObject::from_small_array([("type".into(), V::String("null".into()))]))])));
      }
      Self::Map { values } => out.push(("additionalProperties".into(), values.build_json_schema_node(depth + 1, None, None))),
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
  use crate::value::{I64_MIN_F64, SlotTable, hash_str};
  use std::{borrow::Cow, fmt::Write as _};

  pub(super) fn from_json_schema(value: &ConfigValue) -> Result<SchemaType, SchemaError> {
    let Some(root) = value.as_object_ref() else {
      return Err(SchemaError { path: "$".into(), message: format!("expected schema object, got {}", value.kind()) });
    };
    let mut ctx = ImportCtx { root, active_refs: Vec::new(), segs: Vec::with_capacity(16), nodes: 0, ref_cache: RefCache::default() };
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
    ]
    meta: [
      ID_DESCRIPTION => "description" = 22;
      ID_DEFAULT => "default" = 23;
    ]
    total: 24;
  }

  #[inline]
  fn is_map_object(seen: u32, vals: &[Option<&ConfigValue>; KW_SLOTS]) -> bool {
    (seen & KW_PROPERTIES) == 0 && matches!(vals[ID_ADDL_PROPS], Some(ConfigValue::Object(_)))
  }
  #[inline]
  fn allowed_keywords_for_type(ty: &str, seen: u32, vals: &[Option<&ConfigValue>; KW_SLOTS]) -> Option<u32> {
    match ty {
      "boolean" => Some(KW_TYPE),
      "number" | "integer" => Some(KW_TYPE | KW_MINIMUM | KW_MAXIMUM | KW_EXCL_MIN | KW_EXCL_MAX),
      "string" => Some(KW_TYPE | KW_MIN_LEN | KW_MAX_LEN | KW_FORMAT | KW_CONST | KW_ENUM),
      "array" => Some(KW_TYPE | KW_ITEMS | KW_PREFIX_ITEMS | KW_MIN_ITEMS | KW_MAX_ITEMS | KW_UNIQUE_ITEMS),
      "object" if is_map_object(seen, vals) => Some(KW_TYPE | KW_ADDL_PROPS),
      "object" => Some(KW_TYPE | KW_PROPERTIES | KW_REQUIRED | KW_ADDL_PROPS),
      _ => None,
    }
  }

  #[derive(Clone, Copy)]
  enum ImportSeg<'a> {
    Field(&'a str),
    Index(usize),
  }
  #[derive(Default)]
  struct RefCache<'a> {
    entries: Vec<(&'a str, &'a ConfigValue)>,
    table: Option<SlotTable>,
  }
  impl<'a> RefCache<'a> {
    #[inline]
    fn get(&self, key: &str) -> Option<&'a ConfigValue> {
      match &self.table {
        None => self.entries.iter().find_map(|&(k, v)| (k == key).then_some(v)),
        Some(t) => t.get_hashed(hash_str(key), |i| self.entries[i].0 == key).map(|i| self.entries[i].1),
      }
    }
    fn insert(&mut self, key: &'a str, val: &'a ConfigValue) {
      let idx = self.entries.len();
      self.entries.push((key, val));
      if let Some(t) = &mut self.table {
        if t.needs_grow(self.entries.len()) {
          *t = SlotTable::build(self.entries.len(), |i| hash_str(self.entries[i].0));
        } else {
          t.insert_new_hashed(hash_str(key), idx);
        }
      } else if self.entries.len() > 8 {
        self.table = Some(SlotTable::build(self.entries.len(), |i| hash_str(self.entries[i].0)));
      }
    }
  }
  struct ImportCtx<'a> {
    root: &'a ConfigObject,
    active_refs: Vec<&'a ConfigValue>,
    segs: Vec<ImportSeg<'a>>,
    nodes: usize,
    ref_cache: RefCache<'a>,
  }
  impl<'a> ImportCtx<'a> {
    fn path(&self) -> String {
      let mut out = String::from("$");
      for s in &self.segs {
        let _ = match s {
          ImportSeg::Field(k) => write!(out, ".{k}"),
          ImportSeg::Index(i) => write!(out, "[{i}]"),
        };
      }
      out
    }
    fn err(&self, message: impl Into<String>) -> SchemaError {
      SchemaError { path: self.path(), message: message.into() }
    }
    fn err_at(&mut self, seg: ImportSeg<'a>, message: impl Into<String>) -> SchemaError {
      self.segs.push(seg);
      let e = self.err(message);
      self.segs.pop();
      e
    }
    fn err_at2(&mut self, a: ImportSeg<'a>, b: ImportSeg<'a>, message: impl Into<String>) -> SchemaError {
      self.segs.push(a);
      self.segs.push(b);
      let e = self.err(message);
      self.segs.pop();
      self.segs.pop();
      e
    }
    fn with_seg<T>(&mut self, seg: ImportSeg<'a>, f: impl FnOnce(&mut Self) -> Result<T, SchemaError>) -> Result<T, SchemaError> {
      self.segs.push(seg);
      let res = f(self);
      self.segs.pop();
      res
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
          return Err(self.err_at(ImportSeg::Field(k), format!("unsupported \"{k}\" keyword on {context}")));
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
          KwKind::Unknown => return Err(self.err_at(ImportSeg::Field(k), format!("unsupported JSON Schema keyword \"{k}\""))),
        }
      }
      let (desc, def) = (vals[ID_DESCRIPTION], vals[ID_DEFAULT]);
      let schema = if let Some(ref_val) = vals[ID_REF] {
        self.reject_disallowed_keywords(obj, seen, KW_REF, "$ref schema")?;
        self.resolve_ref(ref_val, depth)?
      } else if let Some(any_of) = vals[ID_ANY_OF] {
        self.reject_disallowed_keywords(obj, seen, KW_ANY_OF, "anyOf schema")?;
        self.with_seg(ImportSeg::Field("anyOf"), |c| c.parse_union_keyword(any_of, false, depth))?
      } else if let Some(one_of) = vals[ID_ONE_OF] {
        self.reject_disallowed_keywords(obj, seen, KW_ONE_OF, "oneOf schema")?;
        self.with_seg(ImportSeg::Field("oneOf"), |c| c.parse_union_keyword(one_of, true, depth))?
      } else if let Some(all_of) = vals[ID_ALL_OF] {
        self.reject_disallowed_keywords(obj, seen, KW_ALL_OF, "allOf schema")?;
        self.with_seg(ImportSeg::Field("allOf"), |c| c.parse_all_of(all_of, depth))?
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
        return Err(self.err_at(ImportSeg::Field("$ref"), format!("$ref must be a string, got {}", ref_val.kind())));
      };
      if ptr == "#" {
        return Err(self.err_at(ImportSeg::Field("$ref"), "circular $ref \"#\""));
      }
      let target = if let Some(target) = self.ref_cache.get(ptr) {
        target
      } else {
        if !ptr.starts_with("#/") {
          let msg = if ptr.starts_with('#') { format!("unsupported local $ref \"{ptr}\": expected JSON Pointer starting with \"#/\"") } else { format!("remote $ref URI \"{ptr}\" is not supported") };
          return Err(self.err_at(ImportSeg::Field("$ref"), msg));
        }
        let mut parts = ptr[2..].split('/');
        let first = parts.next().unwrap_or("");
        if first != "$defs" && first != "definitions" {
          return Err(self.err_at(ImportSeg::Field("$ref"), format!("unsupported local $ref \"{ptr}\": pointer must target #/$defs/... or #/definitions/...")));
        }
        let Some(mut cur) = self.root.get(first) else {
          return Err(self.err_at(ImportSeg::Field("$ref"), format!("unresolvable $ref \"{ptr}\": root has no \"{first}\"")));
        };
        let mut saw_segment = false;
        for raw in parts {
          saw_segment = true;
          let key = unescape_pointer_segment(raw).map_err(|m| self.err_at(ImportSeg::Field("$ref"), format!("invalid JSON Pointer \"{ptr}\": {m}")))?;
          cur = match cur {
            ConfigValue::Object(o) => o.get(&key),
            ConfigValue::Array(a) => parse_pointer_array_index(&key).and_then(|i| a.get(i)),
            _ => None,
          }
          .ok_or_else(|| self.err_at(ImportSeg::Field("$ref"), format!("unresolvable $ref \"{ptr}\"")))?;
        }
        if !saw_segment {
          return Err(self.err_at(ImportSeg::Field("$ref"), format!("unresolvable $ref \"{ptr}\": missing definition name")));
        }
        self.ref_cache.insert(ptr, cur);
        cur
      };
      if self.active_refs.iter().any(|&a| std::ptr::eq(a, target)) {
        return Err(self.err_at(ImportSeg::Field("$ref"), format!("circular $ref \"{ptr}\"")));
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
          return Err(self.err_at(ImportSeg::Field(bad), format!("unsupported \"{bad}\" keyword on null schema")));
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
        if self.with_seg(ImportSeg::Index(i), |c| c.classify_null_branch(branch))? {
          null_count += 1;
        } else {
          non_null.push(self.with_seg(ImportSeg::Index(i), |c| c.parse_value(branch, depth + 1))?);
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
    fn parse_all_of(&mut self, val: &'a ConfigValue, depth: usize) -> Result<SchemaType, SchemaError> {
      let Some(branches) = val.as_array() else {
        return Err(self.err(format!("expected array of schemas, got {}", val.kind())));
      };
      if branches.is_empty() {
        return Err(self.err("\"allOf\" schema array must not be empty"));
      }
      let mut variants = Vec::with_capacity(branches.len());
      for (i, branch) in branches.iter().enumerate() {
        variants.push(self.with_seg(ImportSeg::Index(i), |c| c.parse_value(branch, depth + 1))?);
      }
      Ok(SchemaType::AllOf { variants })
    }
    fn parse_typed(&mut self, obj: &'a ConfigObject, type_val: &'a ConfigValue, seen: u32, vals: &[Option<&'a ConfigValue>; KW_SLOTS], depth: usize) -> Result<SchemaType, SchemaError> {
      match type_val {
        ConfigValue::String(t) => self.parse_single_type(obj, t, seen, vals, true, depth),
        ConfigValue::Array(arr) => {
          if arr.is_empty() {
            return Err(self.err_at(ImportSeg::Field("type"), "\"type\" array must not be empty"));
          }
          let mut has_null = false;
          let mut non_null = Vec::with_capacity(arr.len());
          for (i, item) in arr.iter().enumerate() {
            let Some(s) = item.as_str() else {
              return Err(self.err_at2(ImportSeg::Field("type"), ImportSeg::Index(i), format!("expected type name string, got {}", item.kind())));
            };
            if s == "null" {
              has_null = true;
            } else if !non_null.contains(&s) {
              non_null.push(s);
            }
          }
          if non_null.is_empty() {
            return Err(self.err_at(ImportSeg::Field("type"), "standalone \"null\" type is not supported"));
          }
          let inner = if non_null.len() == 1 {
            self.parse_single_type(obj, non_null[0], seen, vals, true, depth)?
          } else {
            let mut allowed: u32 = KW_TYPE;
            for &t in &non_null {
              let Some(bits) = allowed_keywords_for_type(t, seen, vals) else {
                return Err(self.err_at(ImportSeg::Field("type"), format!("unsupported schema type \"{t}\"")));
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
        _ => Err(self.err_at(ImportSeg::Field("type"), format!("\"type\" must be a string or array of strings, got {}", type_val.kind()))),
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
        "null" => Err(self.err_at(ImportSeg::Field("type"), "standalone \"null\" type is not supported")),
        other => Err(self.err_at(ImportSeg::Field("type"), format!("unsupported schema type \"{other}\""))),
      }
    }
    fn parse_number(&mut self, vals: &[Option<&'a ConfigValue>; KW_SLOTS]) -> Result<SchemaType, SchemaError> {
      let min = vals[ID_MINIMUM].map(|v| self.parse_f64_bound("minimum", v)).transpose()?;
      let max = vals[ID_MAXIMUM].map(|v| self.parse_f64_bound("maximum", v)).transpose()?;
      let exclusive_min = vals[ID_EXCL_MIN].map(|v| self.parse_f64_bound("exclusiveMinimum", v)).transpose()?;
      let exclusive_max = vals[ID_EXCL_MAX].map(|v| self.parse_f64_bound("exclusiveMaximum", v)).transpose()?;
      let eff_min = match (min, exclusive_min) {
        (Some(a), Some(b)) => Some(if b >= a { (b, true) } else { (a, false) }),
        (Some(a), None) => Some((a, false)),
        (None, Some(b)) => Some((b, true)),
        (None, None) => None,
      };
      let eff_max = match (max, exclusive_max) {
        (Some(a), Some(b)) => Some(if b <= a { (b, true) } else { (a, false) }),
        (Some(a), None) => Some((a, false)),
        (None, Some(b)) => Some((b, true)),
        (None, None) => None,
      };
      if let (Some((lo, excl_lo)), Some((hi, excl_hi))) = (eff_min, eff_max)
        && (lo > hi || (lo == hi && (excl_lo || excl_hi)))
      {
        return Err(self.err(format!("minimum {lo} exceeds maximum {hi}")));
      }
      Ok(SchemaType::Number { min, max, integer: false, exclusive_min, exclusive_max })
    }
    fn parse_integer(&mut self, vals: &[Option<&'a ConfigValue>; KW_SLOTS]) -> Result<SchemaType, SchemaError> {
      let min = vals[ID_MINIMUM].map(|v| self.parse_i64_bound("minimum", v)).transpose()?;
      let max = vals[ID_MAXIMUM].map(|v| self.parse_i64_bound("maximum", v)).transpose()?;
      let exclusive_min = vals[ID_EXCL_MIN].map(|v| self.parse_i64_bound("exclusiveMinimum", v)).transpose()?;
      let exclusive_max = vals[ID_EXCL_MAX].map(|v| self.parse_i64_bound("exclusiveMaximum", v)).transpose()?;
      let eff_lo = match exclusive_min {
        Some(v) => match v.checked_add(1) {
          Some(n) => Some(min.map_or(n, |m| m.max(n))),
          None => return Err(self.err(format!("exclusiveMinimum {v} leaves no valid 64-bit integer"))),
        },
        None => min,
      };
      let eff_hi = match exclusive_max {
        Some(v) => match v.checked_sub(1) {
          Some(n) => Some(max.map_or(n, |m| m.min(n))),
          None => return Err(self.err(format!("exclusiveMaximum {v} leaves no valid 64-bit integer"))),
        },
        None => max,
      };
      if let (Some(lo), Some(hi)) = (eff_lo, eff_hi)
        && lo > hi
      {
        return Err(self.err(format!("minimum {lo} exceeds maximum {hi}")));
      }
      Ok(SchemaType::Integer { min, max, exclusive_min, exclusive_max })
    }
    fn parse_string(&mut self, vals: &[Option<&'a ConfigValue>; KW_SLOTS]) -> Result<SchemaType, SchemaError> {
      let min_len = vals[ID_MIN_LEN].map(|v| self.parse_usize_bound("minLength", v)).transpose()?;
      let max_len = vals[ID_MAX_LEN].map(|v| self.parse_usize_bound("maxLength", v)).transpose()?;
      if let (Some(lo), Some(hi)) = (min_len, max_len)
        && lo > hi
      {
        return Err(self.err(format!("minLength {lo} exceeds maxLength {hi}")));
      }
      let format = match vals[ID_FORMAT] {
        None => None,
        Some(fv) => {
          let Some(name) = fv.as_str() else {
            return Err(self.err_at(ImportSeg::Field("format"), format!("\"format\" must be a string, got {}", fv.kind())));
          };
          let Some(parsed) = StringFormat::from_name(name) else {
            return Err(self.err_at(ImportSeg::Field("format"), format!("unsupported string format \"{name}\"")));
          };
          Some(parsed)
        }
      };
      let one_of = if let Some(cv) = vals[ID_CONST] {
        if vals[ID_ENUM].is_some() {
          return Err(self.err_at(ImportSeg::Field("enum"), "cannot combine \"const\" and \"enum\""));
        }
        let Some(s) = cv.as_str() else {
          return Err(self.err_at(ImportSeg::Field("const"), format!("unsupported non-string \"const\" value of type {}", cv.kind())));
        };
        Some(vec![s.to_owned()])
      } else if let Some(ev) = vals[ID_ENUM] {
        let Some(arr) = ev.as_array() else {
          return Err(self.err_at(ImportSeg::Field("enum"), format!("\"enum\" must be an array, got {}", ev.kind())));
        };
        let mut out = Vec::with_capacity(arr.len());
        for (i, item) in arr.iter().enumerate() {
          let Some(s) = item.as_str() else {
            return Err(self.err_at2(ImportSeg::Field("enum"), ImportSeg::Index(i), format!("non-string \"enum\" entry of type {}", item.kind())));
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
      let min_items = vals[ID_MIN_ITEMS].map(|v| self.parse_usize_bound("minItems", v)).transpose()?;
      let max_items = vals[ID_MAX_ITEMS].map(|v| self.parse_usize_bound("maxItems", v)).transpose()?;
      if let (Some(lo), Some(hi)) = (min_items, max_items)
        && lo > hi
      {
        return Err(self.err(format!("minItems {lo} exceeds maxItems {hi}")));
      }
      let unique_items = match vals[ID_UNIQUE_ITEMS] {
        None => false,
        Some(ConfigValue::Bool(b)) => *b,
        Some(other) => return Err(self.err_at(ImportSeg::Field("uniqueItems"), format!("\"uniqueItems\" must be a boolean, got {}", other.kind()))),
      };
      if let Some(prefix_val) = vals[ID_PREFIX_ITEMS] {
        let Some(arr) = prefix_val.as_array() else {
          return Err(self.err_at(ImportSeg::Field("prefixItems"), format!("\"prefixItems\" must be an array, got {}", prefix_val.kind())));
        };
        if arr.is_empty() {
          return Err(self.err_at(ImportSeg::Field("prefixItems"), "\"prefixItems\" must not be empty"));
        }
        let prefix_items = self.with_seg(ImportSeg::Field("prefixItems"), |c| {
          let mut out = Vec::with_capacity(arr.len());
          for (i, item) in arr.iter().enumerate() {
            out.push(c.with_seg(ImportSeg::Index(i), |c| c.parse_value(item, depth + 1))?);
          }
          Ok(out)
        })?;
        let rest = match vals[ID_ITEMS] {
          None | Some(ConfigValue::Bool(true)) => TupleRest::Open,
          Some(ConfigValue::Bool(false)) => TupleRest::Closed,
          Some(v @ ConfigValue::Object(_)) => TupleRest::Schema(Box::new(self.with_seg(ImportSeg::Field("items"), |c| c.parse_value(v, depth + 1))?)),
          Some(other) => return Err(self.err_at(ImportSeg::Field("items"), format!("\"items\" must be a boolean or schema object, got {}", other.kind()))),
        };
        return Ok(SchemaType::Tuple { prefix_items, rest, min_items, max_items, unique_items });
      }
      let Some(items_val) = vals[ID_ITEMS] else {
        return Err(self.err("array schema requires \"items\""));
      };
      let items = self.with_seg(ImportSeg::Field("items"), |c| c.parse_value(items_val, depth + 1))?;
      Ok(SchemaType::Array { items: Box::new(items), max_items, min_items, unique_items })
    }
    fn parse_object(&mut self, obj: &'a ConfigObject, seen: u32, vals: &[Option<&'a ConfigValue>; KW_SLOTS], depth: usize) -> Result<SchemaType, SchemaError> {
      let props_opt = vals[ID_PROPERTIES];
      let ap_opt = vals[ID_ADDL_PROPS];
      if props_opt.is_none()
        && let Some(ap_val @ ConfigValue::Object(_)) = ap_opt
      {
        if (seen & KW_TYPE) == 0 {
          self.reject_disallowed_keywords(obj, seen, KW_ADDL_PROPS, "map schema")?;
        }
        let values = self.with_seg(ImportSeg::Field("additionalProperties"), |c| c.parse_value(ap_val, depth + 1))?;
        return Ok(SchemaType::Map { values: Box::new(values) });
      }
      if (seen & KW_TYPE) == 0 {
        self.reject_disallowed_keywords(obj, seen, KW_PROPERTIES | KW_REQUIRED | KW_ADDL_PROPS, "object schema")?;
      }
      let additional = match ap_opt {
        None | Some(ConfigValue::Bool(true)) => ObjectAdditional::Open,
        Some(ConfigValue::Bool(false)) => ObjectAdditional::Closed,
        Some(ap_val @ ConfigValue::Object(_)) => ObjectAdditional::Schema(Box::new(self.with_seg(ImportSeg::Field("additionalProperties"), |c| c.parse_value(ap_val, depth + 1))?)),
        Some(other) => return Err(self.err_at(ImportSeg::Field("additionalProperties"), format!("\"additionalProperties\" must be a boolean or schema object, got {}", other.kind()))),
      };
      let mut req_small: &'a [ConfigValue] = &[];
      let mut req_heap: Vec<(&'a str, usize)> = Vec::new();
      let mut req_table: Option<SlotTable> = None;
      if let Some(req_val) = vals[ID_REQUIRED] {
        let Some(arr) = req_val.as_array() else {
          return Err(self.err_at(ImportSeg::Field("required"), format!("\"required\" must be an array, got {}", req_val.kind())));
        };
        if arr.len() <= 8 {
          for (i, item) in arr.iter().enumerate() {
            if item.as_str().is_none() {
              return Err(self.err_at2(ImportSeg::Field("required"), ImportSeg::Index(i), format!("expected string in \"required\", got {}", item.kind())));
            }
          }
          req_small = arr;
        } else {
          let mut table = SlotTable::with_capacity(arr.len());
          req_heap.reserve(arr.len());
          for (i, item) in arr.iter().enumerate() {
            let Some(k) = item.as_str() else {
              return Err(self.err_at2(ImportSeg::Field("required"), ImportSeg::Index(i), format!("expected string in \"required\", got {}", item.kind())));
            };
            let h = hash_str(k);
            if let Err(slot_pos) = table.lookup_or_empty(h, |j| req_heap[j].0 == k) {
              table.set_slot(slot_pos, h, req_heap.len());
              req_heap.push((k, i));
            }
          }
          req_table = Some(table);
        }
      }
      let is_required = |name: &str| match &req_table {
        None => req_small.iter().any(|item| item.as_str() == Some(name)),
        Some(t) => t.get_hashed(hash_str(name), |i| req_heap[i].0 == name).is_some(),
      };
      let mut fields = BTreeMap::new();
      let mut matched_req = 0usize;
      if let Some(props_val) = props_opt {
        let Some(props_obj) = props_val.as_object_ref() else {
          return Err(self.err_at(ImportSeg::Field("properties"), format!("\"properties\" must be an object, got {}", props_val.kind())));
        };
        self.with_seg(ImportSeg::Field("properties"), |c| {
          for (name, prop_val) in props_obj.as_slice() {
            let required = is_required(name.as_str());
            if required {
              matched_req += 1;
            }
            let field = c.with_seg(ImportSeg::Field(name), |c| {
              let Some(prop_obj) = prop_val.as_object_ref() else {
                return Err(c.err(format!("expected schema object, got {}", prop_val.kind())));
              };
              let (schema, desc_opt, def_opt) = c.parse_object_node(prop_obj, depth + 1)?;
              let description = match desc_opt {
                None => None,
                Some(ConfigValue::String(s)) => Some(s.clone()),
                Some(other) => return Err(c.err_at(ImportSeg::Field("description"), format!("\"description\" must be a string, got {}", other.kind()))),
              };
              let default = def_opt.cloned();
              Ok(Field { schema, required, default, description })
            })?;
            fields.insert(name.clone(), field);
          }
          Ok(())
        })?;
      }
      let req_len = if req_table.is_some() { req_heap.len() } else { req_small.len() };
      if matched_req != req_len {
        let missing = if req_table.is_some() {
          req_heap.iter().copied().find(|&(k, _)| !fields.contains_key(k))
        } else {
          req_small.iter().enumerate().find_map(|(i, item)| item.as_str().filter(|&k| !fields.contains_key(k)).map(|k| (k, i)))
        };
        if let Some((k, i)) = missing {
          return Err(self.err_at2(ImportSeg::Field("required"), ImportSeg::Index(i), format!("required field \"{k}\" is not defined in \"properties\"")));
        }
      }
      Ok(SchemaType::Object { fields, additional })
    }
    fn parse_f64_bound(&mut self, key: &'static str, val: &ConfigValue) -> Result<f64, SchemaError> {
      match *val {
        ConfigValue::Int(i) => Ok(i as f64),
        ConfigValue::Float(f) if f.is_finite() => Ok(f),
        ConfigValue::Float(f) => Err(self.err_at(ImportSeg::Field(key), format!("invalid numeric bound {f}: expected finite number"))),
        _ => Err(self.err_at(ImportSeg::Field(key), format!("invalid numeric bound: expected number, got {}", val.kind()))),
      }
    }
    fn parse_i64_bound(&mut self, key: &'static str, val: &ConfigValue) -> Result<i64, SchemaError> {
      match *val {
        ConfigValue::Int(i) => Ok(i),
        ConfigValue::Float(f) if f.is_finite() && (I64_MIN_F64..-I64_MIN_F64).contains(&f) && (f as i64) as f64 == f => Ok(f as i64),
        ConfigValue::Float(f) => Err(self.err_at(ImportSeg::Field(key), format!("invalid integer bound {f}"))),
        _ => Err(self.err_at(ImportSeg::Field(key), format!("invalid integer bound: expected integer, got {}", val.kind()))),
      }
    }
    fn parse_usize_bound(&mut self, key: &'static str, val: &ConfigValue) -> Result<usize, SchemaError> {
      let i = self.parse_i64_bound(key, val)?;
      usize::try_from(i).map_err(|_| self.err_at(ImportSeg::Field(key), format!("invalid non-negative bound {i}")))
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
