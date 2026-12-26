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
  (fns $($f:item)+) => { $($f)+ };
}
impl Field {
  opt_setters!(fns pub fn new(schema: SchemaType, required: bool) -> Self { Self { schema, required, default: None, description: None } });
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
  opt_setters!(fns pub fn build(self) -> SchemaType { SchemaType::Array { items: Box::new(self.items), max_items: self.max_items, min_items: self.min_items, unique_items: self.unique_items } });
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
  opt_setters!(fns pub fn build(self) -> SchemaType { SchemaType::Tuple { prefix_items: self.prefix_items, rest: self.rest, min_items: self.min_items, max_items: self.max_items, unique_items: self.unique_items } });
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
  opt_setters! { fns
    pub fn required_field(self, name: &str, schema: SchemaType) -> Self { self.field(name, schema, true) }
    pub fn optional_field(self, name: &str, schema: SchemaType) -> Self { self.field(name, schema, false) }
    pub fn field_with_default(self, name: &str, schema: SchemaType, default: ConfigValue) -> Self { self.field(name, schema, false).with_default(default) }
    pub fn build(self) -> SchemaType { SchemaType::Object { fields: self.fields, additional: self.additional, min_properties: self.min_properties, max_properties: self.max_properties } }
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
      (*additional, *min_properties, *max_properties) = (ra, rmin.or(*min_properties), rmax.or(*max_properties));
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
      keys.into_iter().for_each(|k| _ = fields.remove(k.as_ref()));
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
    if desc.is_none() && default.is_none() {
      let ty_only = |t: &str| V::Object(ConfigObject::from_small_array([("type".into(), V::String(t.into()))]));
      match self {
        Self::Boolean => return ty_only("boolean"),
        Self::String { min_len: None, max_len: None, one_of: None, format: None } => return ty_only("string"),
        Self::Integer { min: None, max: None, exclusive_min: None, exclusive_max: None, multiple_of: None } => return ty_only("integer"),
        Self::Number { min: None, max: None, integer, exclusive_min: None, exclusive_max: None, multiple_of: None } => return ty_only(if *integer { "integer" } else { "number" }),
        Self::Optional { inner } => return V::Object(ConfigObject::from_small_array([("anyOf".into(), V::Array(vec![inner.build_json_schema_node(depth + 1, None, None), ty_only("null")]))])),
        Self::Const(v) => return V::Object(ConfigObject::from_small_array([("const".into(), v.clone())])),
        Self::Enum(vals) => return V::Object(ConfigObject::from_small_array([("enum".into(), V::Array(vals.clone()))])),
        _ => {}
      }
    }
    let mut out = Vec::with_capacity(4 + usize::from(desc.is_some()) + usize::from(default.is_some()));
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
    let int_len = |n: usize| V::Int(i64::try_from(n).unwrap_or(i64::MAX));
    let ty = match self {
      Self::Union { .. } | Self::OneOf { .. } | Self::AllOf { .. } | Self::Optional { .. } | Self::Const(_) | Self::Enum(_) => None,
      Self::Number { integer: true, .. } | Self::Integer { .. } => Some("integer"),
      Self::Map { .. } => Some("object"),
      _ => Some(self.name()),
    };
    push_opt(out, "type", ty.map(|s| V::String(s.into())));
    let push_seq = |out: &mut Vec<(String, V)>, min: Option<usize>, max: Option<usize>, uniq: bool| {
      push_opt(out, "minItems", min.map(int_len));
      push_opt(out, "maxItems", max.map(int_len));
      push_opt(out, "uniqueItems", uniq.then_some(V::Bool(true)));
    };
    let push_props = |out: &mut Vec<(String, V)>, min: Option<usize>, max: Option<usize>| {
      push_opt(out, "minProperties", min.map(int_len));
      push_opt(out, "maxProperties", max.map(int_len));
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
        push_opt(out, "minLength", min_len.map(int_len));
        push_opt(out, "maxLength", max_len.map(int_len));
        push_opt(out, "format", format.map(|f| V::String(f.as_str().into())));
        push_opt(out, "enum", one_of.as_ref().map(|vals| V::Array(vals.iter().cloned().map(V::String).collect())));
      }
      Self::Array { items, max_items, min_items, unique_items } => {
        out.push(("items".into(), items.build_json_schema_node(depth + 1, None, None)));
        push_seq(out, *min_items, *max_items, *unique_items);
      }
      Self::Tuple { prefix_items, rest, min_items, max_items, unique_items } => {
        out.push(("prefixItems".into(), V::Array(prefix_items.iter().map(|s| s.build_json_schema_node(depth + 1, None, None)).collect())));
        match rest {
          TupleRest::Closed => out.push(("items".into(), V::Bool(false))),
          TupleRest::Open => {}
          TupleRest::Schema(s) => out.push(("items".into(), s.build_json_schema_node(depth + 1, None, None))),
        }
        push_seq(out, *min_items, *max_items, *unique_items);
      }
      Self::Object { fields, additional, min_properties, max_properties } => {
        let req: Vec<_> = fields.iter().filter(|(_, f)| f.required).map(|(n, _)| V::String(n.clone())).collect();
        let props: Vec<_> = fields.iter().map(|(n, f)| (n.clone(), f.schema.build_json_schema_node(depth + 1, f.description.as_ref(), f.default.as_ref()))).collect();
        out.push(("properties".into(), V::Object(ConfigObject::from_unique_entries(props))));
        push_opt(out, "required", (!req.is_empty()).then_some(V::Array(req)));
        match additional {
          ObjectAdditional::Closed => out.push(("additionalProperties".into(), V::Bool(false))),
          ObjectAdditional::Open => {}
          ObjectAdditional::Schema(s) => out.push(("additionalProperties".into(), s.build_json_schema_node(depth + 1, None, None))),
        }
        push_props(out, *min_properties, *max_properties);
      }
      Self::Union { variants } | Self::OneOf { variants } | Self::AllOf { variants } => {
        let kw = match self {
          Self::Union { .. } => "anyOf",
          Self::OneOf { .. } => "oneOf",
          _ => "allOf",
        };
        out.push((kw.into(), V::Array(variants.iter().map(|s| s.build_json_schema_node(depth + 1, None, None)).collect())));
      }
      Self::Optional { inner } => {
        out.push(("anyOf".into(), V::Array(vec![inner.build_json_schema_node(depth + 1, None, None), V::Object(ConfigObject::from_small_array([("type".into(), V::String("null".into()))]))])))
      }
      Self::Map { values, min_properties, max_properties } => {
        out.push(("additionalProperties".into(), values.build_json_schema_node(depth + 1, None, None)));
        push_props(out, *min_properties, *max_properties);
      }
      Self::Const(v) => out.push(("const".into(), v.clone())),
      Self::Enum(vals) => out.push(("enum".into(), V::Array(vals.clone()))),
    }
  }
  opt_setters!(fns #[cfg(feature = "json-schema-import")] pub fn from_json_schema(value: &ConfigValue) -> Result<Self, SchemaError> { import::from_json_schema(value) });
}
opt_setters!(fns fn push_opt(out: &mut Vec<(String, ConfigValue)>, k: &str, v: Option<ConfigValue>) { if let Some(v) = v { out.push((k.into(), v)); } });

#[cfg(feature = "json-schema-import")]
mod import {
  use super::*;
  use crate::eval::{NUM_EXCL_MAX, NUM_EXCL_MIN, NUM_HAS_MAX, NUM_HAS_MIN, PathPart, fold_f64_bounds, fold_i64_bounds, format_json_path};
  use crate::value::{SlotTable, f64_as_exact_i64, hash_str};
  use std::borrow::Cow;

  pub(super) fn from_json_schema(value: &ConfigValue) -> Result<SchemaType, SchemaError> {
    let root = value.as_object_ref().ok_or_else(|| SchemaError { path: "$".into(), message: format!("expected schema object, got {}", value.kind()) })?;
    ImportCtx { root, active_refs: Vec::new(), segs: Vec::with_capacity(16), nodes: 0, ref_entries: Vec::new(), ref_table: None }.parse_object_node(root, 0).map(|(s, _, _)| s)
  }

  macro_rules! define_keywords {
    (valid: [$($id:ident, $kw:ident => $name:literal = $idx:expr;)+] meta: [$($mid:ident => $mname:literal = $midx:expr;)+] total: $total:expr;) => {
      $(const $id: usize = $idx; const $kw: u32 = 1 << $id;)+
      $(const $mid: usize = $midx;)+
      const KW_SLOTS: usize = $total;
      enum KwKind { Valid(usize), Meta(Option<usize>), Unknown }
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
      ID_REF, KW_REF => "$ref" = 0; ID_ANY_OF, KW_ANY_OF => "anyOf" = 1; ID_ONE_OF, KW_ONE_OF => "oneOf" = 2; ID_ALL_OF, KW_ALL_OF => "allOf" = 3;
      ID_TYPE, KW_TYPE => "type" = 4; ID_CONST, KW_CONST => "const" = 5; ID_ENUM, KW_ENUM => "enum" = 6; ID_MINIMUM, KW_MINIMUM => "minimum" = 7;
      ID_MAXIMUM, KW_MAXIMUM => "maximum" = 8; ID_EXCL_MIN, KW_EXCL_MIN => "exclusiveMinimum" = 9; ID_EXCL_MAX, KW_EXCL_MAX => "exclusiveMaximum" = 10;
      ID_MIN_LEN, KW_MIN_LEN => "minLength" = 11; ID_MAX_LEN, KW_MAX_LEN => "maxLength" = 12; ID_FORMAT, KW_FORMAT => "format" = 13;
      ID_ITEMS, KW_ITEMS => "items" = 14; ID_MIN_ITEMS, KW_MIN_ITEMS => "minItems" = 15; ID_MAX_ITEMS, KW_MAX_ITEMS => "maxItems" = 16;
      ID_UNIQUE_ITEMS, KW_UNIQUE_ITEMS => "uniqueItems" = 17; ID_PROPERTIES, KW_PROPERTIES => "properties" = 18; ID_REQUIRED, KW_REQUIRED => "required" = 19;
      ID_ADDL_PROPS, KW_ADDL_PROPS => "additionalProperties" = 20; ID_PREFIX_ITEMS, KW_PREFIX_ITEMS => "prefixItems" = 21; ID_MULTIPLE_OF, KW_MULTIPLE_OF => "multipleOf" = 22;
      ID_MIN_PROPS, KW_MIN_PROPS => "minProperties" = 23; ID_MAX_PROPS, KW_MAX_PROPS => "maxProperties" = 24;
    ]
    meta: [ID_DESCRIPTION => "description" = 25; ID_DEFAULT => "default" = 26;]
    total: 27;
  }

  fn is_map_object(seen: u32, vals: &[Option<&ConfigValue>; KW_SLOTS]) -> bool {
    (seen & KW_PROPERTIES) == 0 && matches!(vals[ID_ADDL_PROPS], Some(ConfigValue::Object(_)))
  }
  fn allowed_keywords_for_type(ty: &str, seen: u32, vals: &[Option<&ConfigValue>; KW_SLOTS]) -> Option<u32> {
    Some(match ty {
      "boolean" => KW_TYPE | KW_CONST | KW_ENUM,
      "number" | "integer" => KW_TYPE | KW_MINIMUM | KW_MAXIMUM | KW_EXCL_MIN | KW_EXCL_MAX | KW_MULTIPLE_OF | KW_CONST | KW_ENUM,
      "string" => KW_TYPE | KW_MIN_LEN | KW_MAX_LEN | KW_FORMAT | KW_CONST | KW_ENUM,
      "array" => KW_TYPE | KW_ITEMS | KW_PREFIX_ITEMS | KW_MIN_ITEMS | KW_MAX_ITEMS | KW_UNIQUE_ITEMS | KW_CONST | KW_ENUM,
      "object" if is_map_object(seen, vals) => KW_TYPE | KW_ADDL_PROPS | KW_MIN_PROPS | KW_MAX_PROPS | KW_CONST | KW_ENUM,
      "object" => KW_TYPE | KW_PROPERTIES | KW_REQUIRED | KW_ADDL_PROPS | KW_MIN_PROPS | KW_MAX_PROPS | KW_CONST | KW_ENUM,
      "null" if (seen & (KW_CONST | KW_ENUM)) != 0 => KW_TYPE | KW_CONST | KW_ENUM,
      _ => return None,
    })
  }
  fn value_matches_json_type(v: &ConfigValue, ty: &str) -> bool {
    match (ty, v) {
      ("null", ConfigValue::Null)
      | ("boolean", ConfigValue::Bool(_))
      | ("string", ConfigValue::String(_))
      | ("array", ConfigValue::Array(_))
      | ("object", ConfigValue::Object(_))
      | ("integer" | "number", ConfigValue::Int(_)) => true,
      ("number", ConfigValue::Float(f)) => f.is_finite(),
      ("integer", ConfigValue::Float(f)) => f64_as_exact_i64(*f).is_some(),
      _ => false,
    }
  }

  struct ImportCtx<'a> {
    root: &'a ConfigObject,
    active_refs: Vec<&'a ConfigValue>,
    segs: Vec<PathPart<'a>>,
    nodes: usize,
    ref_entries: Vec<(&'a str, &'a ConfigValue)>,
    ref_table: Option<SlotTable>,
  }
  impl<'a> ImportCtx<'a> {
    opt_setters! { fns
      fn err(&self, message: impl Into<String>) -> SchemaError { SchemaError { path: format_json_path(self.segs.iter().copied()), message: message.into() } }
      fn err_kw(&mut self, kw: &'a str, message: impl Into<String>) -> SchemaError { self.segs.push(PathPart::Field(kw)); let e = self.err(message); self.segs.pop(); e }
      fn err_kw_idx(&mut self, kw: &'a str, idx: usize, message: impl Into<String>) -> SchemaError { self.segs.extend([PathPart::Field(kw), PathPart::Index(idx)]); let e = self.err(message); self.segs.truncate(self.segs.len() - 2); e }
      fn ensure(&self, ok: bool, msg: impl FnOnce() -> String) -> Result<(), SchemaError> { if ok { Ok(()) } else { Err(self.err(msg())) } }
      fn ensure_kw(&mut self, ok: bool, kw: &'a str, msg: impl FnOnce() -> String) -> Result<(), SchemaError> { if ok { Ok(()) } else { Err(self.err_kw(kw, msg())) } }
      fn with_seg<T>(&mut self, seg: PathPart<'a>, f: impl FnOnce(&mut Self) -> Result<T, SchemaError>) -> Result<T, SchemaError> { self.segs.push(seg); let res = f(self); self.segs.pop(); res }
      fn parse_value(&mut self, value: &'a ConfigValue, depth: usize) -> Result<SchemaType, SchemaError> { let obj = value.as_object_ref().ok_or_else(|| self.err(format!("expected schema object, got {}", value.kind())))?; self.parse_object_node(obj, depth).map(|(s, _, _)| s) }
      fn parse_usize_bound(&mut self, key: &'static str, val: &ConfigValue) -> Result<usize, SchemaError> { let i = self.parse_i64_bound(key, val)?; usize::try_from(i).map_err(|_| self.err_kw(key, format!("invalid non-negative bound {i}"))) }
    }
    fn parse_num_kws<T>(&mut self, vals: &[Option<&'a ConfigValue>; KW_SLOTS], f: fn(&mut Self, &'static str, &ConfigValue) -> Result<T, SchemaError>) -> Result<[Option<T>; 5], SchemaError> {
      let mut out = [const { None }; 5];
      for (slot, (id, kw)) in
        out.iter_mut().zip([(ID_MINIMUM, "minimum"), (ID_MAXIMUM, "maximum"), (ID_EXCL_MIN, "exclusiveMinimum"), (ID_EXCL_MAX, "exclusiveMaximum"), (ID_MULTIPLE_OF, "multipleOf")])
      {
        *slot = vals[id].map(|v| f(self, kw, v)).transpose()?;
      }
      Ok(out)
    }
    fn parse_usize_pair(
      &mut self, vals: &[Option<&'a ConfigValue>; KW_SLOTS], lo_id: usize, hi_id: usize, lo_kw: &'static str, hi_kw: &'static str,
    ) -> Result<(Option<usize>, Option<usize>), SchemaError> {
      let (lo, hi) = (vals[lo_id].map(|v| self.parse_usize_bound(lo_kw, v)).transpose()?, vals[hi_id].map(|v| self.parse_usize_bound(hi_kw, v)).transpose()?);
      self.ensure(!matches!((lo, hi), (Some(a), Some(b)) if a > b), || format!("{lo_kw} {} exceeds {hi_kw} {}", lo.unwrap_or(0), hi.unwrap_or(0)))?;
      Ok((lo, hi))
    }
    fn parse_schema_array(&mut self, val: &'a ConfigValue, non_arr_msg: &str, empty_msg: &str, depth: usize) -> Result<Vec<SchemaType>, SchemaError> {
      let arr = val.as_array().ok_or_else(|| self.err(format!("{non_arr_msg}, got {}", val.kind())))?;
      self.ensure(!arr.is_empty(), || empty_msg.into())?;
      arr.iter().enumerate().map(|(i, item)| self.with_seg(PathPart::Index(i), |c| c.parse_value(item, depth + 1))).collect()
    }
    fn parse_bool_or_schema<T>(&mut self, val: Option<&'a ConfigValue>, kw: &'static str, depth: usize, open: T, closed: T, wrap: impl FnOnce(Box<SchemaType>) -> T) -> Result<T, SchemaError> {
      match val {
        None | Some(ConfigValue::Bool(true)) => Ok(open),
        Some(ConfigValue::Bool(false)) => Ok(closed),
        Some(v @ ConfigValue::Object(_)) => Ok(wrap(Box::new(self.with_seg(PathPart::Field(kw), |c| c.parse_value(v, depth + 1))?))),
        Some(other) => Err(self.err_kw(kw, format!("\"{kw}\" must be a boolean or schema object, got {}", other.kind()))),
      }
    }
    fn reject_disallowed(&mut self, obj: &'a ConfigObject, seen: u32, allowed: u32, context: &str) -> Result<(), SchemaError> {
      if seen & !allowed != 0
        && let Some((k, _)) = obj.as_slice().iter().find(|(k, _)| matches!(classify_keyword(k), KwKind::Valid(id) if ((1u32 << id) & !allowed) != 0))
      {
        return Err(self.err_kw(k, format!("unsupported \"{k}\" keyword on {context}")));
      }
      Ok(())
    }
    fn parse_object_node(&mut self, obj: &'a ConfigObject, depth: usize) -> Result<(SchemaType, Option<&'a ConfigValue>, Option<&'a ConfigValue>), SchemaError> {
      self.ensure(depth < MAX_SCHEMA_DEPTH, || format!("schema nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})"))?;
      self.ensure(self.nodes < MAX_SCHEMA_NODES, || format!("schema node limit exceeded (limit: {MAX_SCHEMA_NODES})"))?;
      self.nodes += 1;
      let slice = obj.as_slice();
      if let [(k, v)] = slice
        && k == "$ref"
      {
        return Ok((self.resolve_ref(v, depth)?, None, None));
      }
      let (mut vals, mut seen) = ([None; KW_SLOTS], 0u32);
      for (k, v) in slice {
        match classify_keyword(k) {
          KwKind::Valid(id) => (seen |= 1u32 << id, vals[id] = Some(v)).0,
          KwKind::Meta(Some(id)) => vals[id] = Some(v),
          KwKind::Meta(None) => {}
          KwKind::Unknown => return Err(self.err_kw(k, format!("unsupported JSON Schema keyword \"{k}\""))),
        }
      }
      let schema = if let Some(v) = vals[ID_REF] {
        self.reject_disallowed(obj, seen, KW_REF, "$ref schema")?;
        self.resolve_ref(v, depth)?
      } else if let Some((v, kw, mask, excl)) = vals[ID_ANY_OF].map(|v| (v, "anyOf", KW_ANY_OF, false)).or_else(|| vals[ID_ONE_OF].map(|v| (v, "oneOf", KW_ONE_OF, true))) {
        self.reject_disallowed(obj, seen, mask, if excl { "oneOf schema" } else { "anyOf schema" })?;
        self.with_seg(PathPart::Field(kw), |c| c.parse_union_keyword(v, excl, depth))?
      } else if let Some(v) = vals[ID_ALL_OF] {
        self.reject_disallowed(obj, seen, KW_ALL_OF, "allOf schema")?;
        self.with_seg(PathPart::Field("allOf"), |c| {
          c.parse_schema_array(v, "expected array of schemas", "\"allOf\" schema array must not be empty", depth).map(|variants| SchemaType::AllOf { variants })
        })?
      } else if let Some(tv) = vals[ID_TYPE] {
        self.parse_typed(obj, tv, seen, &vals, depth)?
      } else if (seen & (KW_CONST | KW_ENUM)) != 0 {
        if (seen & (KW_MIN_LEN | KW_MAX_LEN | KW_FORMAT)) != 0 {
          self.reject_disallowed(obj, seen, KW_MIN_LEN | KW_MAX_LEN | KW_FORMAT | KW_CONST | KW_ENUM, "string schema")?;
          self.parse_string(&vals)?
        } else {
          self.reject_disallowed(obj, seen, KW_CONST | KW_ENUM, "const/enum schema")?;
          self.parse_literal(&vals)?
        }
      } else if (seen & (KW_PROPERTIES | KW_ADDL_PROPS)) != 0 {
        self.parse_object(obj, seen, &vals, depth)?
      } else if (seen & (KW_ITEMS | KW_PREFIX_ITEMS)) != 0 {
        self.reject_disallowed(obj, seen, KW_ITEMS | KW_PREFIX_ITEMS | KW_MIN_ITEMS | KW_MAX_ITEMS | KW_UNIQUE_ITEMS, "array schema")?;
        self.parse_array(&vals, depth)?
      } else {
        return Err(self.err("schema object must specify \"type\", \"$ref\", \"anyOf\", \"oneOf\", \"allOf\", \"const\", or \"enum\""));
      };
      Ok((schema, vals[ID_DESCRIPTION], vals[ID_DEFAULT]))
    }
    fn resolve_ref(&mut self, ref_val: &'a ConfigValue, depth: usize) -> Result<SchemaType, SchemaError> {
      let ptr = ref_val.as_str().ok_or_else(|| self.err_kw("$ref", format!("$ref must be a string, got {}", ref_val.kind())))?;
      self.ensure_kw(ptr != "#", "$ref", || "circular $ref \"#\"".into())?;
      let h = hash_str(ptr);
      let target = if let Some(t) = &self.ref_table
        && let Some(idx) = t.get_hashed(h, |i| self.ref_entries[i].0 == ptr)
      {
        self.ref_entries[idx].1
      } else {
        let rest = ptr.strip_prefix("#/").ok_or_else(|| {
          self.err_kw(
            "$ref",
            if ptr.starts_with('#') { format!("unsupported local $ref \"{ptr}\": expected JSON Pointer starting with \"#/\"") } else { format!("remote $ref URI \"{ptr}\" is not supported") },
          )
        })?;
        let mut parts = rest.split('/');
        let first = parts.next().unwrap_or("");
        self.ensure_kw(matches!(first, "$defs" | "definitions"), "$ref", || format!("unsupported local $ref \"{ptr}\": pointer must target #/$defs/... or #/definitions/..."))?;
        let mut cur = self.root.get(first).ok_or_else(|| self.err_kw("$ref", format!("unresolvable $ref \"{ptr}\": root has no \"{first}\"")))?;
        let mut saw = false;
        for raw in parts {
          saw = true;
          let key = unescape_pointer_segment(raw).map_err(|m| self.err_kw("$ref", format!("invalid JSON Pointer \"{ptr}\": {m}")))?;
          cur = match cur {
            ConfigValue::Object(o) => o.get(&key),
            ConfigValue::Array(a) => parse_pointer_array_index(&key).and_then(|i| a.get(i)),
            _ => None,
          }
          .ok_or_else(|| self.err_kw("$ref", format!("unresolvable $ref \"{ptr}\"")))?;
        }
        self.ensure_kw(saw, "$ref", || format!("unresolvable $ref \"{ptr}\": missing definition name"))?;
        let idx = self.ref_entries.len();
        self.ref_entries.push((ptr, cur));
        if self.ref_table.as_ref().is_none_or(|t| t.needs_grow(idx + 1)) {
          self.ref_table = Some(SlotTable::build(idx + 1, |i| hash_str(self.ref_entries[i].0)));
        } else if let Some(t) = &mut self.ref_table
          && let Err(pos) = t.lookup_or_empty(h, |_| false)
        {
          t.set_slot(pos, h, idx);
        }
        cur
      };
      self.ensure_kw(!self.active_refs.iter().any(|&a| std::ptr::eq(a, target)), "$ref", || format!("circular $ref \"{ptr}\""))?;
      self.active_refs.push(target);
      let res = self.parse_value(target, depth + 1);
      self.active_refs.pop();
      res
    }
    fn classify_null_branch(&mut self, branch: &'a ConfigValue) -> Result<bool, SchemaError> {
      let Some(obj) = branch.as_object_ref() else { return Ok(false) };
      let (mut is_null, mut bad_key) = (false, None);
      for (k, v) in obj.as_slice() {
        match k.as_str() {
          "type" if v.as_str() == Some("null") => is_null = true,
          "const" if v.is_null() => is_null = true,
          k if matches!(classify_keyword(k), KwKind::Meta(_)) => {}
          _ => _ = bad_key.get_or_insert(k.as_str()),
        }
      }
      if is_null && let Some(bad) = bad_key {
        return Err(self.err_kw(bad, format!("unsupported \"{bad}\" keyword on null schema")));
      }
      Ok(is_null)
    }
    fn parse_union_keyword(&mut self, val: &'a ConfigValue, exclusive: bool, depth: usize) -> Result<SchemaType, SchemaError> {
      let branches = val.as_array().ok_or_else(|| self.err(format!("expected array of schemas, got {}", val.kind())))?;
      self.ensure(!branches.is_empty(), || "union schema array must not be empty".into())?;
      let (mut null_count, mut non_null) = (0usize, Vec::with_capacity(branches.len()));
      for (i, branch) in branches.iter().enumerate() {
        if self.with_seg(PathPart::Index(i), |c| c.classify_null_branch(branch))? {
          null_count += 1;
        } else {
          non_null.push(self.with_seg(PathPart::Index(i), |c| c.parse_value(branch, depth + 1))?);
        }
      }
      self.ensure(!non_null.is_empty(), || "standalone \"null\" type is not supported".into())?;
      self.ensure(!exclusive || (null_count <= 1 && (null_count == 0 || !non_null.iter().any(crate::eval::can_match_null))), || "ambiguous \"oneOf\" with overlapping \"null\" branches".into())?;
      let inner = if null_count > 0 && non_null.len() == 1 {
        non_null.remove(0)
      } else if exclusive {
        SchemaType::OneOf { variants: non_null }
      } else {
        SchemaType::Union { variants: non_null }
      };
      Ok(if null_count > 0 { SchemaType::Optional { inner: Box::new(inner) } } else { inner })
    }
    fn parse_typed(&mut self, obj: &'a ConfigObject, type_val: &'a ConfigValue, seen: u32, vals: &[Option<&'a ConfigValue>; KW_SLOTS], depth: usize) -> Result<SchemaType, SchemaError> {
      match type_val {
        ConfigValue::String(t) => self.parse_single_type(obj, t, seen, vals, true, depth),
        ConfigValue::Array(arr) => {
          self.ensure_kw(!arr.is_empty(), "type", || "\"type\" array must not be empty".into())?;
          let (mut has_null, mut non_null) = (false, Vec::with_capacity(arr.len()));
          for (i, item) in arr.iter().enumerate() {
            let s = item.as_str().ok_or_else(|| self.err_kw_idx("type", i, format!("expected type name string, got {}", item.kind())))?;
            if s == "null" {
              has_null = true;
            } else if !non_null.contains(&s) {
              non_null.push(s);
            }
          }
          let inner = match non_null.as_slice() {
            [] if (seen & (KW_CONST | KW_ENUM)) != 0 => return self.parse_null_type_literal(obj, seen, vals),
            [] => return Err(self.err_kw("type", "standalone \"null\" type is not supported")),
            [only] if has_null && (seen & (KW_CONST | KW_ENUM)) != 0 => return self.parse_nullable_type_literal(obj, only, seen, vals, depth),
            [only] => self.parse_single_type(obj, only, seen, vals, true, depth)?,
            many => {
              let mut allowed = KW_TYPE;
              for &t in many {
                allowed |= allowed_keywords_for_type(t, seen, vals).ok_or_else(|| self.err_kw("type", format!("unsupported schema type \"{t}\"")))? & !(KW_CONST | KW_ENUM);
              }
              self.reject_disallowed(obj, seen, allowed, "multi-type schema")?;
              SchemaType::Union { variants: many.iter().map(|&t| self.parse_single_type(obj, t, seen, vals, false, depth)).collect::<Result<Vec<_>, _>>()? }
            }
          };
          Ok(if has_null { SchemaType::Optional { inner: Box::new(inner) } } else { inner })
        }
        _ => Err(self.err_kw("type", format!("\"type\" must be a string or array of strings, got {}", type_val.kind()))),
      }
    }
    #[cold]
    #[inline(never)]
    fn parse_null_type_literal(&mut self, obj: &'a ConfigObject, seen: u32, vals: &[Option<&'a ConfigValue>; KW_SLOTS]) -> Result<SchemaType, SchemaError> {
      self.reject_disallowed(obj, seen, KW_TYPE | KW_CONST | KW_ENUM, "null")?;
      self.parse_typed_literal(vals, &["null"])
    }
    #[cold]
    #[inline(never)]
    fn parse_nullable_type_literal(&mut self, obj: &'a ConfigObject, only: &str, seen: u32, vals: &[Option<&'a ConfigValue>; KW_SLOTS], depth: usize) -> Result<SchemaType, SchemaError> {
      let allowed = allowed_keywords_for_type(only, seen, vals).ok_or_else(|| self.err_kw("type", format!("unsupported schema type \"{only}\"")))?;
      self.reject_disallowed(obj, seen, allowed, only)?;
      let lit = self.parse_typed_literal(vals, &[only, "null"])?;
      if (seen & !(KW_TYPE | KW_CONST | KW_ENUM)) == 0 {
        return Ok(lit);
      }
      let mut base_vals = *vals;
      (base_vals[ID_CONST], base_vals[ID_ENUM]) = (None, None);
      let base = self.parse_single_type(obj, only, seen & !(KW_CONST | KW_ENUM), &base_vals, false, depth)?;
      Ok(SchemaType::AllOf { variants: vec![SchemaType::Optional { inner: Box::new(base) }, lit] })
    }
    #[cold]
    #[inline(never)]
    fn parse_single_type_with_literal(&mut self, obj: &'a ConfigObject, ty: &str, seen: u32, vals: &[Option<&'a ConfigValue>; KW_SLOTS], depth: usize) -> Result<SchemaType, SchemaError> {
      if !matches!(ty, "null" | "boolean" | "number" | "integer" | "array" | "object") {
        return Err(self.err_kw("type", format!("unsupported schema type \"{ty}\"")));
      }
      let lit = self.parse_typed_literal(vals, &[ty])?;
      if (seen & !(KW_TYPE | KW_CONST | KW_ENUM)) == 0 {
        return Ok(lit);
      }
      let mut base_vals = *vals;
      (base_vals[ID_CONST], base_vals[ID_ENUM]) = (None, None);
      let base = self.parse_single_type(obj, ty, seen & !(KW_CONST | KW_ENUM), &base_vals, false, depth)?;
      Ok(SchemaType::AllOf { variants: vec![base, lit] })
    }
    fn parse_single_type(&mut self, obj: &'a ConfigObject, ty: &str, seen: u32, vals: &[Option<&'a ConfigValue>; KW_SLOTS], check_keywords: bool, depth: usize) -> Result<SchemaType, SchemaError> {
      if check_keywords && let Some(allowed) = allowed_keywords_for_type(ty, seen, vals) {
        self.reject_disallowed(obj, seen, allowed, if ty == "object" && is_map_object(seen, vals) { "map schema" } else { ty })?;
      }
      if ty != "string" && (seen & (KW_CONST | KW_ENUM)) != 0 {
        return self.parse_single_type_with_literal(obj, ty, seen, vals, depth);
      }
      match ty {
        "boolean" => Ok(SchemaType::Boolean),
        "number" => self.parse_number(vals),
        "integer" => self.parse_integer(vals),
        "string" => self.parse_string(vals),
        "array" => self.parse_array(vals, depth),
        "object" => self.parse_object(obj, seen, vals, depth),
        "null" => Err(self.err_kw("type", "standalone \"null\" type is not supported")),
        other => Err(self.err_kw("type", format!("unsupported schema type \"{other}\""))),
      }
    }
    fn parse_literal(&mut self, vals: &[Option<&'a ConfigValue>; KW_SLOTS]) -> Result<SchemaType, SchemaError> {
      match (vals[ID_CONST], vals[ID_ENUM]) {
        (Some(_), Some(_)) => Err(self.err_kw("enum", "cannot combine \"const\" and \"enum\"")),
        (Some(ConfigValue::String(s)), None) => Ok(SchemaType::String { min_len: None, max_len: None, one_of: Some(vec![s.clone()]), format: None }),
        (Some(cv), None) => Ok(SchemaType::Const(cv.clone())),
        (None, Some(ev)) => {
          let arr = ev.as_array().ok_or_else(|| self.err_kw("enum", format!("\"enum\" must be an array, got {}", ev.kind())))?;
          if !arr.is_empty() && arr.iter().all(|v| matches!(v, ConfigValue::String(_))) {
            Ok(SchemaType::String { min_len: None, max_len: None, one_of: Some(arr.iter().filter_map(|v| v.as_str().map(str::to_owned)).collect()), format: None })
          } else {
            Ok(SchemaType::Enum(arr.to_vec()))
          }
        }
        (None, None) => Err(self.err("expected \"const\" or \"enum\"")),
      }
    }
    fn parse_typed_literal(&mut self, vals: &[Option<&'a ConfigValue>; KW_SLOTS], types: &[&str]) -> Result<SchemaType, SchemaError> {
      let matches_any = |v: &ConfigValue| types.iter().any(|&t| value_matches_json_type(v, t));
      match (vals[ID_CONST], vals[ID_ENUM]) {
        (Some(_), Some(_)) => Err(self.err_kw("enum", "cannot combine \"const\" and \"enum\"")),
        (Some(cv), None) => {
          self.ensure_kw(matches_any(cv), "const", || format!("\"const\" value of type {} does not match declared type", cv.kind()))?;
          Ok(SchemaType::Const(cv.clone()))
        }
        (None, Some(ev)) => {
          let arr = ev.as_array().ok_or_else(|| self.err_kw("enum", format!("\"enum\" must be an array, got {}", ev.kind())))?;
          for (i, it) in arr.iter().enumerate() {
            if !matches_any(it) {
              return Err(self.err_kw_idx("enum", i, format!("\"enum\" entry of type {} does not match declared type", it.kind())));
            }
          }
          Ok(SchemaType::Enum(arr.to_vec()))
        }
        (None, None) => Err(self.err("expected \"const\" or \"enum\"")),
      }
    }
    fn parse_number(&mut self, vals: &[Option<&'a ConfigValue>; KW_SLOTS]) -> Result<SchemaType, SchemaError> {
      let [min, max, exclusive_min, exclusive_max, multiple_of] = self.parse_num_kws(vals, Self::parse_f64_bound)?;
      self.ensure_kw(multiple_of.is_none_or(|s| s > 0.0), "multipleOf", || format!("invalid multipleOf {}: expected positive finite number", multiple_of.unwrap_or(0.0)))?;
      let (lo, hi, flags) = fold_f64_bounds(min, max, false, exclusive_min, exclusive_max);
      self.ensure((flags & NUM_HAS_MIN) == 0 || (flags & NUM_HAS_MAX) == 0 || !(lo > hi || (lo == hi && (flags & (NUM_EXCL_MIN | NUM_EXCL_MAX)) != 0)), || {
        format!("minimum {lo} exceeds maximum {hi}")
      })?;
      Ok(SchemaType::Number { min, max, integer: false, exclusive_min, exclusive_max, multiple_of })
    }
    fn parse_integer(&mut self, vals: &[Option<&'a ConfigValue>; KW_SLOTS]) -> Result<SchemaType, SchemaError> {
      let [min, max, exclusive_min, exclusive_max, multiple_of] = self.parse_num_kws(vals, Self::parse_i64_bound)?;
      self.ensure_kw(multiple_of.is_none_or(|s| s > 0), "multipleOf", || format!("invalid multipleOf {}: expected positive integer", multiple_of.unwrap_or(0)))?;
      self.ensure(exclusive_min != Some(i64::MAX), || format!("exclusiveMinimum {} leaves no valid 64-bit integer", i64::MAX))?;
      self.ensure(exclusive_max != Some(i64::MIN), || format!("exclusiveMaximum {} leaves no valid 64-bit integer", i64::MIN))?;
      let (lo, hi) = fold_i64_bounds(min, max, exclusive_min, exclusive_max);
      self.ensure(lo <= hi, || format!("minimum {lo} exceeds maximum {hi}"))?;
      Ok(SchemaType::Integer { min, max, exclusive_min, exclusive_max, multiple_of })
    }
    fn parse_string(&mut self, vals: &[Option<&'a ConfigValue>; KW_SLOTS]) -> Result<SchemaType, SchemaError> {
      let (min_len, max_len) = self.parse_usize_pair(vals, ID_MIN_LEN, ID_MAX_LEN, "minLength", "maxLength")?;
      let format = vals[ID_FORMAT]
        .map(|fv| {
          let name = fv.as_str().ok_or_else(|| self.err_kw("format", format!("\"format\" must be a string, got {}", fv.kind())))?;
          StringFormat::from_name(name).ok_or_else(|| self.err_kw("format", format!("unsupported string format \"{name}\"")))
        })
        .transpose()?;
      let one_of = match (vals[ID_CONST], vals[ID_ENUM]) {
        (Some(_), Some(_)) => return Err(self.err_kw("enum", "cannot combine \"const\" and \"enum\"")),
        (Some(cv), None) => Some(vec![cv.as_str().ok_or_else(|| self.err_kw("const", format!("unsupported non-string \"const\" value of type {}", cv.kind())))?.to_owned()]),
        (None, Some(ev)) => {
          let arr = ev.as_array().ok_or_else(|| self.err_kw("enum", format!("\"enum\" must be an array, got {}", ev.kind())))?;
          Some(
            arr
              .iter()
              .enumerate()
              .map(|(i, it)| it.as_str().map(str::to_owned).ok_or_else(|| self.err_kw_idx("enum", i, format!("non-string \"enum\" entry of type {}", it.kind()))))
              .collect::<Result<Vec<_>, _>>()?,
          )
        }
        (None, None) => None,
      };
      Ok(SchemaType::String { min_len, max_len, one_of, format })
    }
    fn parse_array(&mut self, vals: &[Option<&'a ConfigValue>; KW_SLOTS], depth: usize) -> Result<SchemaType, SchemaError> {
      let (min_items, max_items) = self.parse_usize_pair(vals, ID_MIN_ITEMS, ID_MAX_ITEMS, "minItems", "maxItems")?;
      let unique_items = match vals[ID_UNIQUE_ITEMS] {
        None => false,
        Some(ConfigValue::Bool(b)) => *b,
        Some(other) => return Err(self.err_kw("uniqueItems", format!("\"uniqueItems\" must be a boolean, got {}", other.kind()))),
      };
      if let Some(prefix_val) = vals[ID_PREFIX_ITEMS] {
        let prefix_items = self.with_seg(PathPart::Field("prefixItems"), |c| c.parse_schema_array(prefix_val, "\"prefixItems\" must be an array", "\"prefixItems\" must not be empty", depth))?;
        let rest = self.parse_bool_or_schema(vals[ID_ITEMS], "items", depth, TupleRest::Open, TupleRest::Closed, TupleRest::Schema)?;
        return Ok(SchemaType::Tuple { prefix_items, rest, min_items, max_items, unique_items });
      }
      let items_val = vals[ID_ITEMS].ok_or_else(|| self.err("array schema requires \"items\""))?;
      let items = self.with_seg(PathPart::Field("items"), |c| c.parse_value(items_val, depth + 1))?;
      Ok(SchemaType::Array { items: Box::new(items), max_items, min_items, unique_items })
    }
    fn parse_object(&mut self, obj: &'a ConfigObject, seen: u32, vals: &[Option<&'a ConfigValue>; KW_SLOTS], depth: usize) -> Result<SchemaType, SchemaError> {
      let (props_opt, ap_opt) = (vals[ID_PROPERTIES], vals[ID_ADDL_PROPS]);
      let is_map = props_opt.is_none() && matches!(ap_opt, Some(ConfigValue::Object(_)));
      if (seen & KW_TYPE) == 0 {
        let (allowed, ctx) =
          if is_map { (KW_ADDL_PROPS | KW_MIN_PROPS | KW_MAX_PROPS, "map schema") } else { (KW_PROPERTIES | KW_REQUIRED | KW_ADDL_PROPS | KW_MIN_PROPS | KW_MAX_PROPS, "object schema") };
        self.reject_disallowed(obj, seen, allowed, ctx)?;
      }
      let (min_properties, max_properties) = self.parse_usize_pair(vals, ID_MIN_PROPS, ID_MAX_PROPS, "minProperties", "maxProperties")?;
      if is_map && let Some(ap_val) = ap_opt {
        let values = self.with_seg(PathPart::Field("additionalProperties"), |c| c.parse_value(ap_val, depth + 1))?;
        return Ok(SchemaType::Map { values: Box::new(values), min_properties, max_properties });
      }
      let additional = self.parse_bool_or_schema(ap_opt, "additionalProperties", depth, ObjectAdditional::Open, ObjectAdditional::Closed, ObjectAdditional::Schema)?;
      let (mut req_vec, mut req_table) = (Vec::<(&'a str, usize)>::new(), None::<SlotTable>);
      if let Some(req_val) = vals[ID_REQUIRED] {
        let arr = req_val.as_array().ok_or_else(|| self.err_kw("required", format!("\"required\" must be an array, got {}", req_val.kind())))?;
        req_vec.reserve(arr.len());
        let mut t = (arr.len() > 8).then(|| SlotTable::with_capacity(arr.len()));
        for (i, item) in arr.iter().enumerate() {
          let k = item.as_str().ok_or_else(|| self.err_kw_idx("required", i, format!("expected string in \"required\", got {}", item.kind())))?;
          if let Some(tb) = &mut t {
            let h = hash_str(k);
            if let Err(pos) = tb.lookup_or_empty(h, |j| req_vec[j].0 == k) {
              tb.set_slot(pos, h, req_vec.len());
              req_vec.push((k, i));
            }
          } else if !req_vec.iter().any(|&(ek, _)| ek == k) {
            req_vec.push((k, i));
          }
        }
        req_table = t;
      }
      let (mut fields, mut matched_req) = (BTreeMap::new(), 0usize);
      if let Some(props_val) = props_opt {
        let props_obj = props_val.as_object_ref().ok_or_else(|| self.err_kw("properties", format!("\"properties\" must be an object, got {}", props_val.kind())))?;
        self.with_seg(PathPart::Field("properties"), |c| {
          for (name, prop_val) in props_obj.as_slice() {
            let required = req_table.as_ref().map_or_else(|| req_vec.iter().any(|&(k, _)| k == name.as_str()), |t| t.get_hashed(hash_str(name), |j| req_vec[j].0 == name.as_str()).is_some());
            matched_req += usize::from(required);
            let field = c.with_seg(PathPart::Field(name), |c| {
              let prop_obj = prop_val.as_object_ref().ok_or_else(|| c.err(format!("expected schema object, got {}", prop_val.kind())))?;
              let (schema, desc_opt, def_opt) = c.parse_object_node(prop_obj, depth + 1)?;
              let description = match desc_opt {
                None => None,
                Some(ConfigValue::String(s)) => Some(s.clone()),
                Some(other) => return Err(c.err_kw("description", format!("\"description\" must be a string, got {}", other.kind()))),
              };
              Ok(Field { schema, required, default: def_opt.cloned(), description })
            })?;
            fields.insert(name.clone(), field);
          }
          Ok(())
        })?;
      }
      if matched_req != req_vec.len()
        && let Some((k, i)) = req_vec.iter().copied().find(|&(k, _)| !fields.contains_key(k))
      {
        return Err(self.err_kw_idx("required", i, format!("required field \"{k}\" is not defined in \"properties\"")));
      }
      Ok(SchemaType::Object { fields, additional, min_properties, max_properties })
    }
    fn parse_f64_bound(&mut self, key: &'static str, val: &ConfigValue) -> Result<f64, SchemaError> {
      match *val {
        ConfigValue::Int(i) => Ok(i as f64),
        ConfigValue::Float(f) if f.is_finite() => Ok(f),
        ConfigValue::Float(f) => Err(self.err_kw(key, format!("invalid numeric bound {f}: expected finite number"))),
        _ => Err(self.err_kw(key, format!("invalid numeric bound: expected number, got {}", val.kind()))),
      }
    }
    fn parse_i64_bound(&mut self, key: &'static str, val: &ConfigValue) -> Result<i64, SchemaError> {
      match *val {
        ConfigValue::Int(i) => Ok(i),
        ConfigValue::Float(f) => f64_as_exact_i64(f).ok_or_else(|| self.err_kw(key, format!("invalid integer bound {f}"))),
        _ => Err(self.err_kw(key, format!("invalid integer bound: expected integer, got {}", val.kind()))),
      }
    }
  }

  fn unescape_pointer_segment(seg: &str) -> Result<Cow<'_, str>, &'static str> {
    if !seg.as_bytes().contains(&b'~') {
      return Ok(Cow::Borrowed(seg));
    }
    let (mut out, mut chars) = (String::with_capacity(seg.len()), seg.chars());
    while let Some(ch) = chars.next() {
      out.push(match ch {
        '~' => match chars.next() {
          Some('0') => '~',
          Some('1') => '/',
          _ => return Err("invalid '~' escape sequence (expected ~0 or ~1)"),
        },
        _ => ch,
      });
    }
    Ok(Cow::Owned(out))
  }
  fn parse_pointer_array_index(seg: &str) -> Option<usize> {
    let b = seg.as_bytes();
    (b == b"0" || (matches!(b.first(), Some(b'1'..=b'9')) && b[1..].iter().all(u8::is_ascii_digit))).then(|| seg.parse().ok()).flatten()
  }
}
