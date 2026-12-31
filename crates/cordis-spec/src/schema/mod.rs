use crate::eval::CompiledSchema;
pub use crate::eval::{SchemaError, SchemaErrorCode};
use crate::value::{ConfigValue, SerdeGuard, guarded};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::OnceLock;
pub(crate) const MAX_SCHEMA_DEPTH: usize = 128;
pub(crate) const MAX_SCHEMA_NODES: usize = 4_096;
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
string_formats!(
  Email => "email",
  Uri => "uri",
  Uuid => "uuid",
  DateTime => "date-time",
  Date => "date",
  Ipv4 => "ipv4",
  Ipv6 => "ipv6",
  Hostname => "hostname",
  Time => "time",
  Duration => "duration",
  JsonPointer => "json-pointer",
  UriReference => "uri-reference",
);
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
    #[serde(default)]
    starts_with: Option<String>,
    #[serde(default)]
    ends_with: Option<String>,
    #[serde(default)]
    contains: Option<String>,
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
    #[serde(default, with = "guarded")]
    dependent_schemas: BTreeMap<String, SchemaType>,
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
  Not {
    #[serde(with = "guarded")]
    inner: Box<SchemaType>,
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
  ($($m:ident($($arg:ident: $ty:ty),*) => $($field:ident).+ = $val:expr;)+) => {
    $(pub fn $m(mut self $(, $arg: $ty)*) -> Self { self.$($field).+ = $val; self })+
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
      match self.kind_mut() { $(SchemaKind::$pat { $field, .. })|+ => *$field = Some(val.into()), _ => {} }
      self
    })+
  };
}

mod builders;
pub use builders::{ArrayBuilder, ObjectBuilder, TupleBuilder};
