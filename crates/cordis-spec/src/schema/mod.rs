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
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum TupleRest {
  Closed,
  Open,
  Schema(#[serde(with = "guarded")] Box<SchemaType>),
}
impl TupleRest {
  pub(crate) fn as_opt(&self) -> Option<Option<&SchemaType>> {
    match self {
      Self::Closed => Some(None),
      Self::Open => None,
      Self::Schema(s) => Some(Some(s)),
    }
  }
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ObjectAdditional {
  Closed,
  Open,
  Schema(#[serde(with = "guarded")] Box<SchemaType>),
  Strip,
}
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
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct SchemaMeta {
  #[serde(default)]
  pub title: Option<String>,
  #[serde(default)]
  pub description: Option<String>,
  #[serde(default)]
  pub default: Option<ConfigValue>,
  #[serde(default, with = "guarded")]
  pub examples: Option<Vec<ConfigValue>>,
  #[serde(default)]
  pub deprecated: Option<bool>,
  #[serde(default)]
  pub read_only: Option<bool>,
  #[serde(default)]
  pub write_only: Option<bool>,
}
impl SchemaMeta {
  pub fn is_empty(&self) -> bool {
    self.title.is_none() && self.description.is_none() && self.default.is_none() && self.examples.is_none() && self.deprecated.is_none() && self.read_only.is_none() && self.write_only.is_none()
  }
}
impl Serialize for SchemaMeta {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeStruct as _;
    let hr = s.is_human_readable();
    let (et, ed, ef, ex, ep, er, ew) = (
      !hr || self.title.is_some(),
      !hr || self.description.is_some(),
      !hr || self.default.is_some(),
      !hr || self.examples.is_some(),
      !hr || self.deprecated.is_some(),
      !hr || self.read_only.is_some(),
      !hr || self.write_only.is_some(),
    );
    let len = usize::from(et) + usize::from(ed) + usize::from(ef) + usize::from(ex) + usize::from(ep) + usize::from(er) + usize::from(ew);
    let mut st = s.serialize_struct("SchemaMeta", len)?;
    et.then(|| st.serialize_field("title", &self.title)).transpose()?;
    ed.then(|| st.serialize_field("description", &self.description)).transpose()?;
    ef.then(|| st.serialize_field("default", &self.default)).transpose()?;
    if ex {
      struct GuardedExamples<'a>(&'a Option<Vec<ConfigValue>>);
      impl Serialize for GuardedExamples<'_> {
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
          guarded::serialize(self.0, s)
        }
      }
      st.serialize_field("examples", &GuardedExamples(&self.examples))?;
    }
    ep.then(|| st.serialize_field("deprecated", &self.deprecated)).transpose()?;
    er.then(|| st.serialize_field("read_only", &self.read_only)).transpose()?;
    ew.then(|| st.serialize_field("write_only", &self.write_only)).transpose()?;
    st.end()
  }
}
pub struct SchemaType {
  kind: SchemaKind,
  meta: Option<Box<SchemaMeta>>,
  pub(crate) compiled: OnceLock<Box<CompiledSchema>>,
}
impl SchemaType {
  const fn new(kind: SchemaKind) -> Self {
    Self { kind, meta: None, compiled: OnceLock::new() }
  }
  fn from_parts(kind: SchemaKind, meta: Option<Box<SchemaMeta>>) -> Self {
    Self { kind, meta: meta.filter(|m| !m.is_empty()), compiled: OnceLock::new() }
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
  pub fn meta(&self) -> Option<&SchemaMeta> {
    self.meta.as_deref()
  }
}
impl From<SchemaKind> for SchemaType {
  fn from(kind: SchemaKind) -> Self {
    Self::new(kind)
  }
}
impl Clone for SchemaType {
  fn clone(&self) -> Self {
    Self { kind: self.kind.clone(), meta: self.meta.clone(), compiled: OnceLock::new() }
  }
}
impl PartialEq for SchemaType {
  fn eq(&self, other: &Self) -> bool {
    self.kind == other.kind && self.meta == other.meta
  }
}
impl fmt::Debug for SchemaType {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match &self.meta {
      None => self.kind.fmt(f),
      Some(meta) => f.debug_struct("SchemaType").field("kind", &self.kind).field("meta", meta).finish(),
    }
  }
}
impl Serialize for SchemaType {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    if !s.is_human_readable() {
      (&self.kind, &self.meta).serialize(s)
    } else if let Some(meta) = &self.meta {
      use serde::ser::SerializeStruct as _;
      let mut st = s.serialize_struct("SchemaType", 2)?;
      st.serialize_field("kind", &self.kind)?;
      st.serialize_field("meta", meta)?;
      st.end()
    } else {
      self.kind.serialize(s)
    }
  }
}
impl<'de> Deserialize<'de> for SchemaType {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    let _g = SerdeGuard::enter(true, serde::de::Error::custom)?;
    if !d.is_human_readable() {
      let (kind, meta) = <(SchemaKind, Option<Box<SchemaMeta>>)>::deserialize(d)?;
      return Ok(Self::from_parts(kind, meta));
    }
    struct LegacyVariantAccess<'a, A>(&'a mut A);
    impl<'de, A: serde::de::MapAccess<'de>> serde::de::VariantAccess<'de> for LegacyVariantAccess<'_, A> {
      type Error = A::Error;
      fn unit_variant(self) -> Result<(), Self::Error> {
        self.0.next_value()
      }
      fn newtype_variant_seed<T: serde::de::DeserializeSeed<'de>>(self, seed: T) -> Result<T::Value, Self::Error> {
        self.0.next_value_seed(seed)
      }
      fn tuple_variant<V: serde::de::Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value, Self::Error> {
        struct TupleSeed<V>(usize, V);
        impl<'de, V: serde::de::Visitor<'de>> serde::de::DeserializeSeed<'de> for TupleSeed<V> {
          type Value = V::Value;
          fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
            d.deserialize_tuple(self.0, self.1)
          }
        }
        self.0.next_value_seed(TupleSeed(len, visitor))
      }
      fn struct_variant<V: serde::de::Visitor<'de>>(self, fields: &'static [&'static str], visitor: V) -> Result<V::Value, Self::Error> {
        struct StructSeed<V>(&'static [&'static str], V);
        impl<'de, V: serde::de::Visitor<'de>> serde::de::DeserializeSeed<'de> for StructSeed<V> {
          type Value = V::Value;
          fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
            d.deserialize_struct("", self.0, self.1)
          }
        }
        self.0.next_value_seed(StructSeed(fields, visitor))
      }
    }
    struct LegacyEnumAccess<'a, A> {
      key: String,
      map: &'a mut A,
    }
    impl<'a, 'de, A: serde::de::MapAccess<'de>> serde::de::EnumAccess<'de> for LegacyEnumAccess<'a, A> {
      type Error = A::Error;
      type Variant = LegacyVariantAccess<'a, A>;
      fn variant_seed<V: serde::de::DeserializeSeed<'de>>(self, seed: V) -> Result<(V::Value, Self::Variant), Self::Error> {
        let v = seed.deserialize(serde::de::value::StringDeserializer::<A::Error>::new(self.key))?;
        Ok((v, LegacyVariantAccess(self.map)))
      }
    }
    struct LegacyKindDeserializer<'a, A> {
      key: String,
      map: &'a mut A,
    }
    impl<'de, A: serde::de::MapAccess<'de>> serde::Deserializer<'de> for LegacyKindDeserializer<'_, A> {
      type Error = A::Error;
      fn deserialize_any<V: serde::de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_enum("SchemaType", &[], visitor)
      }
      fn deserialize_enum<V: serde::de::Visitor<'de>>(self, _name: &'static str, _variants: &'static [&'static str], visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_enum(LegacyEnumAccess { key: self.key, map: self.map })
      }
      serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct newtype_struct seq tuple
        tuple_struct map struct identifier ignored_any
      }
    }
    struct SchemaTypeVisitor;
    impl<'de> serde::de::Visitor<'de> for SchemaTypeVisitor {
      type Value = SchemaType;
      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a SchemaKind or an annotated SchemaType object")
      }
      fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
        SchemaKind::deserialize(serde::de::value::StrDeserializer::new(v)).map(SchemaType::new)
      }
      fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let Some(first_key) = map.next_key::<String>()? else {
          return Err(serde::de::Error::invalid_length(0, &"a SchemaKind variant or {\"kind\", \"meta\"} object"));
        };
        if first_key == "kind" || first_key == "meta" {
          let (mut kind, mut meta): (Option<SchemaKind>, Option<Option<Box<SchemaMeta>>>) = (None, None);
          let mut cur = Some(first_key);
          while let Some(k) = cur {
            match k.as_str() {
              "kind" => {
                if kind.is_some() {
                  return Err(serde::de::Error::duplicate_field("kind"));
                }
                kind = Some(map.next_value()?);
              }
              "meta" => {
                if meta.is_some() {
                  return Err(serde::de::Error::duplicate_field("meta"));
                }
                meta = Some(map.next_value()?);
              }
              other => return Err(serde::de::Error::unknown_field(other, &["kind", "meta"])),
            }
            cur = map.next_key()?;
          }
          let kind = kind.ok_or_else(|| serde::de::Error::missing_field("kind"))?;
          Ok(SchemaType::from_parts(kind, meta.flatten()))
        } else {
          let kind = SchemaKind::deserialize(LegacyKindDeserializer { key: first_key, map: &mut map })?;
          if let Some(extra) = map.next_key::<String>()? {
            return Err(serde::de::Error::custom(format!("unexpected trailing field `{extra}` in SchemaType")));
          }
          Ok(SchemaType::new(kind))
        }
      }
    }
    d.deserialize_any(SchemaTypeVisitor)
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
