use crate::eval::CompiledSchema;
pub use crate::eval::{SchemaError, SchemaErrorCode};
use crate::value::{ConfigValue, PathSegment, SerdeGuard, guarded};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, OnceLock};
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StringCase {
  Lower,
  Upper,
}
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
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub enum ObjectAdditional {
  #[default]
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
    #[serde(default)]
    trim: bool,
    #[serde(default)]
    case: Option<StringCase>,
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
  Pipe {
    #[serde(with = "guarded")]
    from: Box<SchemaType>,
    #[serde(with = "guarded")]
    to: Box<SchemaType>,
  },
  Null,
  DiscriminatedUnion {
    discriminator: String,
    #[serde(with = "guarded")]
    variants: Vec<SchemaType>,
  },
}
impl SchemaKind {
  pub(crate) const fn is_coercible(&self) -> bool {
    matches!(self, Self::Boolean | Self::Integer { .. } | Self::Number { .. } | Self::String { .. })
  }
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
struct GuardedRef<'a, T>(&'a T);
impl<T: Serialize> Serialize for GuardedRef<'_, T> {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    guarded::serialize(self.0, s)
  }
}
macro_rules! impl_hr_serialize {
  ($ty:ident, $name:literal; req: [$($rf:ident),*]; opt: [$($of:ident $(as $wrap:ident)?),+]) => {
    impl Serialize for $ty {
      fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct as _;
        let hr = s.is_human_readable();
        let len = 0usize $(+ { let _ = stringify!($rf); 1 })* $(+ usize::from(!hr || self.$of.is_some()))+;
        let mut st = s.serialize_struct($name, len)?;
        $(st.serialize_field(stringify!($rf), &self.$rf)?;)*
        $(if !hr || self.$of.is_some() {
          st.serialize_field(stringify!($of), &impl_hr_serialize!(@val &self.$of $(, $wrap)?))?;
        })+
        st.end()
      }
    }
  };
  (@val $e:expr) => { $e };
  (@val $e:expr, GuardedRef) => { GuardedRef($e) };
}
impl_hr_serialize!(SchemaMeta, "SchemaMeta"; req: []; opt: [title, description, default, examples as GuardedRef, deprecated, read_only, write_only]);
#[derive(Debug, Default)]
pub struct RefinementContext {
  issue: Option<(Vec<PathSegment>, String)>,
}
impl RefinementContext {
  pub fn add_issue(&mut self, message: impl Into<String>) {
    self.add_issue_at(std::iter::empty(), message);
  }
  pub fn add_issue_at(&mut self, path: impl IntoIterator<Item = PathSegment>, message: impl Into<String>) {
    if self.issue.is_none() {
      self.issue = Some((path.into_iter().collect(), message.into()));
    }
  }
  pub fn add_issue_at_key(&mut self, key: impl Into<String>, message: impl Into<String>) {
    self.add_issue_at([PathSegment::Key(key.into())], message);
  }
  pub fn has_issues(&self) -> bool {
    self.issue.is_some()
  }
  pub(crate) fn into_issue(self) -> Option<(Vec<PathSegment>, String)> {
    self.issue
  }
}
type RefineFn = Arc<dyn Fn(&ConfigValue, &mut RefinementContext) + Send + Sync>;
type TransformFn = Arc<dyn Fn(ConfigValue, &mut RefinementContext) -> Option<ConfigValue> + Send + Sync>;
#[derive(Clone)]
pub(crate) enum SchemaHook {
  Refine(RefineFn),
  Transform(TransformFn),
}
impl SchemaHook {
  fn ptr_eq(&self, other: &Self) -> bool {
    match (self, other) {
      (Self::Refine(a), Self::Refine(b)) => Arc::ptr_eq(a, b),
      (Self::Transform(a), Self::Transform(b)) => Arc::ptr_eq(a, b),
      _ => false,
    }
  }
}
pub struct SchemaType {
  kind: SchemaKind,
  meta: Option<Box<SchemaMeta>>,
  coerce: bool,
  hooks: Vec<SchemaHook>,
  fallback: Option<Box<ConfigValue>>,
  pub(crate) compiled: OnceLock<Box<CompiledSchema>>,
}
impl SchemaType {
  const fn new(kind: SchemaKind) -> Self {
    Self { kind, meta: None, coerce: false, hooks: Vec::new(), fallback: None, compiled: OnceLock::new() }
  }
  const fn new_coerced(kind: SchemaKind) -> Self {
    Self { kind, meta: None, coerce: true, hooks: Vec::new(), fallback: None, compiled: OnceLock::new() }
  }
  fn from_parts(kind: SchemaKind, meta: Option<Box<SchemaMeta>>, coerce: bool, fallback: Option<Box<ConfigValue>>) -> Self {
    let coerce = coerce && kind.is_coercible();
    Self { kind, meta: meta.filter(|m| !m.is_empty()), coerce, hooks: Vec::new(), fallback, compiled: OnceLock::new() }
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
  pub fn is_coercing(&self) -> bool {
    self.coerce
  }
  pub fn meta(&self) -> Option<&SchemaMeta> {
    self.meta.as_deref()
  }
  pub fn fallback_value(&self) -> Option<&ConfigValue> {
    self.fallback.as_deref()
  }
  pub fn fallback(mut self, value: impl Into<ConfigValue>) -> Self {
    self.set_fallback(value.into());
    self
  }
  pub(crate) fn set_fallback(&mut self, value: ConfigValue) {
    self.compiled.take();
    self.fallback = Some(Box::new(value));
  }
  pub(crate) fn hooks(&self) -> Option<&[SchemaHook]> {
    (!self.hooks.is_empty()).then_some(self.hooks.as_slice())
  }
  pub(crate) fn has_refinements(&self) -> bool {
    !self.hooks.is_empty()
  }
  pub fn refine<F>(self, predicate: F, message: impl Into<String>) -> Self
  where
    F: Fn(&ConfigValue) -> bool + Send + Sync + 'static,
  {
    self.refine_at(predicate, std::iter::empty(), message)
  }
  pub fn refine_at<F>(self, predicate: F, path: impl IntoIterator<Item = PathSegment>, message: impl Into<String>) -> Self
  where
    F: Fn(&ConfigValue) -> bool + Send + Sync + 'static,
  {
    let path: Vec<PathSegment> = path.into_iter().collect();
    let msg = message.into();
    self.super_refine(move |val, ctx| {
      if !predicate(val) {
        ctx.add_issue_at(path.iter().cloned(), msg.clone());
      }
    })
  }
  pub fn super_refine<F>(mut self, refinement: F) -> Self
  where
    F: Fn(&ConfigValue, &mut RefinementContext) + Send + Sync + 'static,
  {
    self.compiled.take();
    self.hooks.push(SchemaHook::Refine(Arc::new(refinement)));
    self
  }
  pub fn transform<F>(self, f: F) -> Self
  where
    F: Fn(ConfigValue) -> ConfigValue + Send + Sync + 'static,
  {
    self.try_transform(move |val, _| Some(f(val)))
  }
  pub fn try_transform<F>(mut self, f: F) -> Self
  where
    F: Fn(ConfigValue, &mut RefinementContext) -> Option<ConfigValue> + Send + Sync + 'static,
  {
    self.compiled.take();
    self.hooks.push(SchemaHook::Transform(Arc::new(f)));
    self
  }
  pub fn pipe(self, next: SchemaType) -> Self {
    Self::new(SchemaKind::Pipe { from: Box::new(self), to: Box::new(next) })
  }
}
impl From<SchemaKind> for SchemaType {
  fn from(kind: SchemaKind) -> Self {
    Self::new(kind)
  }
}
impl Clone for SchemaType {
  fn clone(&self) -> Self {
    Self { kind: self.kind.clone(), meta: self.meta.clone(), coerce: self.coerce, hooks: self.hooks.clone(), fallback: self.fallback.clone(), compiled: OnceLock::new() }
  }
}
impl PartialEq for SchemaType {
  fn eq(&self, other: &Self) -> bool {
    self.kind == other.kind
      && self.meta == other.meta
      && self.coerce == other.coerce
      && self.fallback == other.fallback
      && self.hooks.len() == other.hooks.len()
      && self.hooks.iter().zip(&other.hooks).all(|(x, y)| x.ptr_eq(y))
  }
}
impl fmt::Debug for SchemaType {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match (&self.meta, self.coerce, self.hooks(), &self.fallback) {
      (None, false, None, None) => self.kind.fmt(f),
      (meta, coerce, hooks, fallback) => {
        let mut ds = f.debug_struct("SchemaType");
        ds.field("kind", &self.kind);
        if let Some(meta) = meta {
          ds.field("meta", meta);
        }
        if coerce {
          ds.field("coerce", &true);
        }
        if let Some(hooks) = hooks {
          let r = hooks.iter().filter(|h| matches!(h, SchemaHook::Refine(_))).count();
          let t = hooks.len() - r;
          if r > 0 {
            ds.field("refinements", &r);
          }
          if t > 0 {
            ds.field("transforms", &t);
          }
        }
        if let Some(fb) = fallback {
          ds.field("fallback", fb);
        }
        ds.finish()
      }
    }
  }
}
impl Serialize for SchemaType {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    if self.has_refinements() {
      return Err(serde::ser::Error::custom("cannot serialize SchemaType with runtime refinements or transforms"));
    }
    if !s.is_human_readable() {
      (&self.kind, &self.meta, self.coerce, &self.fallback).serialize(s)
    } else if self.meta.is_some() || self.coerce || self.fallback.is_some() {
      use serde::ser::SerializeStruct as _;
      let len = 1 + usize::from(self.meta.is_some()) + usize::from(self.coerce) + usize::from(self.fallback.is_some());
      let mut st = s.serialize_struct("SchemaType", len)?;
      st.serialize_field("kind", &self.kind)?;
      if let Some(meta) = &self.meta {
        st.serialize_field("meta", meta)?;
      }
      if self.coerce {
        st.serialize_field("coerce", &true)?;
      }
      if let Some(fb) = &self.fallback {
        st.serialize_field("fallback", fb)?;
      }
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
      let (kind, meta, coerce, fallback) = <(SchemaKind, Option<Box<SchemaMeta>>, bool, Option<Box<ConfigValue>>)>::deserialize(d)?;
      return Ok(Self::from_parts(kind, meta, coerce, fallback));
    }
    struct PrependKey<'a, A>(Option<String>, &'a mut A);
    impl<'de, A: serde::de::MapAccess<'de>> serde::de::MapAccess<'de> for PrependKey<'_, A> {
      type Error = A::Error;
      fn next_key_seed<K: serde::de::DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error> {
        match self.0.take() {
          Some(k) => seed.deserialize(serde::de::value::StringDeserializer::<A::Error>::new(k)).map(Some),
          None => self.1.next_key_seed(seed),
        }
      }
      fn next_value_seed<V: serde::de::DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Self::Error> {
        self.1.next_value_seed(seed)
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
        if first_key == "kind" || first_key == "meta" || first_key == "coerce" || first_key == "fallback" {
          let (mut kind, mut meta, mut coerce, mut fallback) = (None, None, None, None);
          let mut cur = Some(first_key);
          while let Some(k) = cur {
            match k.as_str() {
              "kind" if kind.is_none() => kind = Some(map.next_value()?),
              "kind" => return Err(serde::de::Error::duplicate_field("kind")),
              "meta" if meta.is_none() => meta = Some(map.next_value()?),
              "meta" => return Err(serde::de::Error::duplicate_field("meta")),
              "coerce" if coerce.is_none() => coerce = Some(map.next_value()?),
              "coerce" => return Err(serde::de::Error::duplicate_field("coerce")),
              "fallback" if fallback.is_none() => fallback = Some(map.next_value()?),
              "fallback" => return Err(serde::de::Error::duplicate_field("fallback")),
              other => return Err(serde::de::Error::unknown_field(other, &["kind", "meta", "coerce", "fallback"])),
            }
            cur = map.next_key()?;
          }
          Ok(SchemaType::from_parts(kind.ok_or_else(|| serde::de::Error::missing_field("kind"))?, meta.flatten(), coerce.unwrap_or(false), fallback.flatten()))
        } else {
          let kind = SchemaKind::deserialize(serde::de::value::MapAccessDeserializer::new(PrependKey(Some(first_key), &mut map)))?;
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
impl_hr_serialize!(Field, "Field"; req: [schema, required]; opt: [default, description]);
macro_rules! schema_mutators {
  ($($m:ident($ty:ty) => $($pat:ident)|+ { $field:ident };)+) => {
    $(pub fn $m(mut self, val: $ty) -> Self {
      match self.kind_mut() { $(SchemaKind::$pat { $field, .. })|+ => *$field = Some(val.into()), _ => {} }
      self
    })+
  };
  ($($m:ident() => $($pat:ident)|+ { $field:ident = $val:expr };)+) => {
    $(pub fn $m(mut self) -> Self {
      match self.kind_mut() { $(SchemaKind::$pat { $field, .. })|+ => *$field = $val, _ => {} }
      self
    })+
  };
}

mod builders;
pub use builders::{ArrayBuilder, ObjectBuilder, TupleBuilder};
