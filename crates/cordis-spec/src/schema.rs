pub use crate::eval::SchemaError;
use crate::value::{ConfigObject, ConfigValue, I64_MIN_F64, SlotTable, de_guarded, de_guarded_seq, hash_str, ser_guarded};
use serde::{Deserialize, Serialize};
use std::{
  borrow::Cow,
  collections::{BTreeMap, HashSet},
  fmt::Write as _,
};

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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SchemaType {
  Boolean,
  Number {
    min: Option<f64>,
    max: Option<f64>,
    integer: bool,
  },
  String {
    min_len: Option<usize>,
    max_len: Option<usize>,
    one_of: Option<Vec<String>>,
  },
  Array {
    #[serde(with = "guarded_schema_box")]
    items: Box<SchemaType>,
    max_items: Option<usize>,
  },
  Object {
    #[serde(with = "guarded_schema_map")]
    fields: BTreeMap<String, Field>,
    strict: bool,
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
  },
  OneOf {
    #[serde(with = "guarded_schema_seq")]
    variants: Vec<SchemaType>,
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

#[derive(Debug, Clone)]
pub struct ArrayBuilder {
  items: SchemaType,
  max_items: Option<usize>,
}
impl ArrayBuilder {
  pub fn max_items(mut self, max: usize) -> Self {
    self.max_items = Some(max);
    self
  }
  pub fn build(self) -> SchemaType {
    SchemaType::Array { items: Box::new(self.items), max_items: self.max_items }
  }
}

#[derive(Debug, Clone)]
pub struct ObjectBuilder {
  fields: BTreeMap<String, Field>,
  strict: bool,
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
  pub fn lenient(mut self) -> Self {
    self.strict = false;
    self
  }
  pub fn build(self) -> SchemaType {
    SchemaType::Object { fields: self.fields, strict: self.strict }
  }
}

macro_rules! schema_ctors {
  ($(const $m:ident($($a:ident: $t:ty),*) -> $r:ty => $e:expr;)+) => { $(pub const fn $m($($a: $t),*) -> $r { $e })+ };
  ($($m:ident($($a:ident: $t:ty),*) -> $r:ty => $e:expr;)+) => { $(pub fn $m($($a: $t),*) -> $r { $e })+ };
}
impl SchemaType {
  schema_ctors! {
    const boolean() -> Self => Self::Boolean;
    const string() -> Self => Self::String { min_len: None, max_len: None, one_of: None };
    const number() -> Self => Self::Number { min: None, max: None, integer: false };
    const integer() -> Self => Self::Integer { min: None, max: None };
    const integer_range(min: Option<i64>, max: Option<i64>) -> Self => Self::Integer { min, max };
    const number_range(min: Option<f64>, max: Option<f64>) -> Self => Self::Number { min, max, integer: false };
  }
  schema_ctors! {
    array(items: SchemaType) -> ArrayBuilder => ArrayBuilder { items, max_items: None };
    map(values: SchemaType) -> Self => Self::Map { values: Box::new(values) };
    object() -> ObjectBuilder => ObjectBuilder { fields: BTreeMap::new(), strict: true, last: None };
  }
  pub fn one_of(values: impl IntoIterator<Item = impl Into<String>>) -> Self {
    Self::String { min_len: None, max_len: None, one_of: Some(values.into_iter().map(Into::into).collect()) }
  }
  pub fn optional(self) -> Self {
    Self::Optional { inner: Box::new(self) }
  }
  pub fn union(variants: impl Into<Vec<SchemaType>>) -> Self {
    Self::Union { variants: variants.into() }
  }
  pub fn extend(mut self, extra: impl IntoIterator<Item = (impl Into<String>, Field)>) -> Self {
    if let Self::Object { fields, .. } = &mut self {
      fields.extend(extra.into_iter().map(|(k, f)| (k.into(), f)));
    }
    self
  }
  pub fn merge(mut self, other: Self) -> Self {
    if let (Self::Object { fields, strict }, Self::Object { fields: rhs, strict: rs }) = (&mut self, other) {
      fields.extend(rhs);
      *strict = rs;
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
      Self::Array { .. } => "array",
      Self::Object { .. } => "object",
      Self::Union { .. } => "union",
      Self::OneOf { .. } => "oneOf",
      Self::Optional { .. } => "optional",
      Self::Map { .. } => "map",
    }
  }
  pub fn to_json_schema(&self, title: Option<&str>, description: Option<&str>) -> ConfigValue {
    let mut e = vec![("$schema".into(), ConfigValue::String("https://json-schema.org/draft/2020-12/schema".into()))];
    push_opt(&mut e, "title", title.map(|s| ConfigValue::String(s.into())));
    push_opt(&mut e, "description", description.map(|s| ConfigValue::String(s.into())));
    self.write_json_schema(0, &mut e);
    ConfigValue::Object(ConfigObject::from_unique_entries(e))
  }
  fn json_schema_entry_cap(&self) -> usize {
    match self {
      Self::Boolean | Self::Union { .. } | Self::OneOf { .. } | Self::Optional { .. } => 1,
      Self::Map { .. } | Self::Array { max_items: None, .. } => 2,
      Self::Array { max_items: Some(_), .. } => 3,
      Self::Number { min, max, .. } => 1 + usize::from(min.is_some()) + usize::from(max.is_some()),
      Self::Integer { min, max } => 1 + usize::from(min.is_some()) + usize::from(max.is_some()),
      Self::String { min_len, max_len, one_of } => 1 + usize::from(min_len.is_some()) + usize::from(max_len.is_some()) + usize::from(one_of.is_some()),
      Self::Object { fields, strict } => 2 + usize::from(fields.values().any(|f| f.required)) + usize::from(*strict),
    }
  }
  fn write_json_schema(&self, depth: usize, out: &mut Vec<(String, ConfigValue)>) {
    use ConfigValue as V;
    if depth >= MAX_SCHEMA_DEPTH {
      return;
    }
    let (int_len, obj) = (|n: usize| V::Int(i64::try_from(n).unwrap_or(i64::MAX)), |e| V::Object(ConfigObject::from_unique_entries(e)));
    let node = |s: &Self| {
      let mut e = Vec::with_capacity(s.json_schema_entry_cap());
      s.write_json_schema(depth + 1, &mut e);
      obj(e)
    };
    let type_name = match self {
      Self::Union { .. } | Self::OneOf { .. } | Self::Optional { .. } => None,
      Self::Number { integer: true, .. } | Self::Integer { .. } => Some("integer"),
      Self::Map { .. } => Some("object"),
      _ => Some(self.name()),
    };
    push_opt(out, "type", type_name.map(|s| V::String(s.into())));
    match self {
      Self::Boolean => {}
      Self::Number { min, max, .. } => {
        push_opt(out, "minimum", min.filter(|v| v.is_finite()).map(V::Float));
        push_opt(out, "maximum", max.filter(|v| v.is_finite()).map(V::Float));
      }
      Self::Integer { min, max } => {
        push_opt(out, "minimum", min.map(V::Int));
        push_opt(out, "maximum", max.map(V::Int));
      }
      Self::String { min_len, max_len, one_of } => {
        push_opt(out, "minLength", min_len.map(int_len));
        push_opt(out, "maxLength", max_len.map(int_len));
        push_opt(out, "enum", one_of.as_ref().map(|vals| V::Array(vals.iter().cloned().map(V::String).collect())));
      }
      Self::Array { items, max_items } => {
        out.push(("items".into(), node(items)));
        push_opt(out, "maxItems", max_items.map(int_len));
      }
      Self::Object { fields, strict } => {
        let req_count = fields.values().filter(|f| f.required).count();
        let (mut props, mut req) = (Vec::with_capacity(fields.len()), Vec::with_capacity(req_count));
        for (name, field) in fields {
          let cap = field.schema.json_schema_entry_cap() + usize::from(field.description.is_some()) + usize::from(field.default.is_some());
          let mut prop = Vec::with_capacity(cap);
          field.schema.write_json_schema(depth + 1, &mut prop);
          push_opt(&mut prop, "description", field.description.clone().map(V::String));
          push_opt(&mut prop, "default", field.default.clone());
          props.push((name.clone(), obj(prop)));
          if field.required {
            req.push(V::String(name.clone()));
          }
        }
        out.push(("properties".into(), obj(props)));
        push_opt(out, "required", (!req.is_empty()).then_some(V::Array(req)));
        push_opt(out, "additionalProperties", (*strict).then_some(V::Bool(false)));
      }
      Self::Union { variants } => out.push(("anyOf".into(), V::Array(variants.iter().map(node).collect()))),
      Self::OneOf { variants } => out.push(("oneOf".into(), V::Array(variants.iter().map(node).collect()))),
      Self::Optional { inner } => out.push(("anyOf".into(), V::Array(vec![node(inner), obj(vec![("type".into(), V::String("null".into()))])]))),
      Self::Map { values } => out.push(("additionalProperties".into(), node(values))),
    }
  }
  pub fn from_json_schema(value: &ConfigValue) -> Result<Self, SchemaError> {
    let Some(root) = value.as_object_ref() else {
      return Err(SchemaError { path: "$".into(), message: format!("expected schema object, got {}", value.kind()) });
    };
    let mut ctx = ImportCtx { root, active_refs: Vec::new(), segs: Vec::new(), nodes: 0, max_depth: 0, ref_cache: RefCache::default() };
    ctx.parse_object_node(root, 0).map(|(s, _, _)| s)
  }
}

const ID_REF: usize = 0;
const ID_ANY_OF: usize = 1;
const ID_ONE_OF: usize = 2;
const ID_TYPE: usize = 3;
const ID_CONST: usize = 4;
const ID_ENUM: usize = 5;
const ID_MINIMUM: usize = 6;
const ID_MAXIMUM: usize = 7;
const ID_MIN_LEN: usize = 8;
const ID_MAX_LEN: usize = 9;
const ID_ITEMS: usize = 10;
const ID_MAX_ITEMS: usize = 11;
const ID_PROPERTIES: usize = 12;
const ID_REQUIRED: usize = 13;
const ID_ADDL_PROPS: usize = 14;
const ID_DESCRIPTION: usize = 15;
const ID_DEFAULT: usize = 16;

const KW_REF: u16 = 1 << ID_REF;
const KW_ANY_OF: u16 = 1 << ID_ANY_OF;
const KW_ONE_OF: u16 = 1 << ID_ONE_OF;
const KW_TYPE: u16 = 1 << ID_TYPE;
const KW_CONST: u16 = 1 << ID_CONST;
const KW_ENUM: u16 = 1 << ID_ENUM;
const KW_MINIMUM: u16 = 1 << ID_MINIMUM;
const KW_MAXIMUM: u16 = 1 << ID_MAXIMUM;
const KW_MIN_LEN: u16 = 1 << ID_MIN_LEN;
const KW_MAX_LEN: u16 = 1 << ID_MAX_LEN;
const KW_ITEMS: u16 = 1 << ID_ITEMS;
const KW_MAX_ITEMS: u16 = 1 << ID_MAX_ITEMS;
const KW_PROPERTIES: u16 = 1 << ID_PROPERTIES;
const KW_REQUIRED: u16 = 1 << ID_REQUIRED;
const KW_ADDL_PROPS: u16 = 1 << ID_ADDL_PROPS;

enum KwKind {
  Valid(usize),
  Meta(Option<usize>),
  Unknown,
}

#[inline]
fn classify_keyword(k: &str) -> KwKind {
  match k {
    "$ref" => KwKind::Valid(ID_REF),
    "anyOf" => KwKind::Valid(ID_ANY_OF),
    "oneOf" => KwKind::Valid(ID_ONE_OF),
    "type" => KwKind::Valid(ID_TYPE),
    "const" => KwKind::Valid(ID_CONST),
    "enum" => KwKind::Valid(ID_ENUM),
    "minimum" => KwKind::Valid(ID_MINIMUM),
    "maximum" => KwKind::Valid(ID_MAXIMUM),
    "minLength" => KwKind::Valid(ID_MIN_LEN),
    "maxLength" => KwKind::Valid(ID_MAX_LEN),
    "items" => KwKind::Valid(ID_ITEMS),
    "maxItems" => KwKind::Valid(ID_MAX_ITEMS),
    "properties" => KwKind::Valid(ID_PROPERTIES),
    "required" => KwKind::Valid(ID_REQUIRED),
    "additionalProperties" => KwKind::Valid(ID_ADDL_PROPS),
    "description" => KwKind::Meta(Some(ID_DESCRIPTION)),
    "default" => KwKind::Meta(Some(ID_DEFAULT)),
    "title" | "$schema" | "$id" | "$defs" | "definitions" | "examples" | "$comment" | "deprecated" | "readOnly" | "writeOnly" => KwKind::Meta(None),
    _ => KwKind::Unknown,
  }
}

#[inline]
fn is_map_object(seen: u16, vals: &[Option<&ConfigValue>; 17]) -> bool {
  (seen & KW_PROPERTIES) == 0 && matches!(vals[ID_ADDL_PROPS], Some(ConfigValue::Object(_)))
}
#[inline]
fn allowed_keywords_for_type(ty: &str, seen: u16, vals: &[Option<&ConfigValue>; 17]) -> Option<u16> {
  match ty {
    "boolean" => Some(KW_TYPE),
    "number" | "integer" => Some(KW_TYPE | KW_MINIMUM | KW_MAXIMUM),
    "string" => Some(KW_TYPE | KW_MIN_LEN | KW_MAX_LEN | KW_CONST | KW_ENUM),
    "array" => Some(KW_TYPE | KW_ITEMS | KW_MAX_ITEMS),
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
struct CachedRef<'a> {
  schema: SchemaType,
  nodes: usize,
  rel_depth: usize,
  target: &'a ConfigValue,
}
#[derive(Default)]
struct RefCache<'a> {
  entries: Vec<(&'a str, CachedRef<'a>)>,
  table: Option<SlotTable>,
}
impl<'a> RefCache<'a> {
  #[inline]
  fn get(&self, key: &str) -> Option<&CachedRef<'a>> {
    match &self.table {
      None => self.entries.iter().find_map(|(k, v)| (*k == key).then_some(v)),
      Some(t) => t.get_hashed(hash_str(key), |i| self.entries[i].0 == key).map(|i| &self.entries[i].1),
    }
  }
  fn insert(&mut self, key: &'a str, val: CachedRef<'a>) {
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
  active_refs: Vec<&'a str>,
  segs: Vec<ImportSeg<'a>>,
  nodes: usize,
  max_depth: usize,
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
  fn reject_disallowed_keywords(&mut self, obj: &'a ConfigObject, seen: u16, allowed: u16, context: &str) -> Result<(), SchemaError> {
    if seen & !allowed == 0 {
      return Ok(());
    }
    for (k, _) in obj.as_slice() {
      if let KwKind::Valid(id) = classify_keyword(k)
        && ((1u16 << id) & !allowed) != 0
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
    self.max_depth = self.max_depth.max(depth);
    let mut vals: [Option<&'a ConfigValue>; 17] = [None; 17];
    let mut seen: u16 = 0;
    for (k, v) in obj.as_slice() {
      match classify_keyword(k) {
        KwKind::Valid(id) => {
          seen |= 1u16 << id;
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
    } else if let Some(type_val) = vals[ID_TYPE] {
      self.parse_typed(obj, type_val, seen, &vals, depth)?
    } else if (seen & (KW_CONST | KW_ENUM)) != 0 {
      self.reject_disallowed_keywords(obj, seen, KW_MIN_LEN | KW_MAX_LEN | KW_CONST | KW_ENUM, "string schema")?;
      self.parse_string(&vals)?
    } else if (seen & (KW_PROPERTIES | KW_ADDL_PROPS)) != 0 {
      self.parse_object(obj, seen, &vals, depth)?
    } else if (seen & KW_ITEMS) != 0 {
      self.reject_disallowed_keywords(obj, seen, KW_ITEMS | KW_MAX_ITEMS, "array schema")?;
      self.parse_array(&vals, depth)?
    } else {
      return Err(self.err("schema object must specify \"type\", \"$ref\", \"anyOf\", \"oneOf\", \"const\", or \"enum\""));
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
    if self.active_refs.contains(&ptr) {
      return Err(self.err_at(ImportSeg::Field("$ref"), format!("circular $ref \"{ptr}\"")));
    }
    if let Some(cached) = self.ref_cache.get(ptr) {
      if depth + 1 + cached.rel_depth >= MAX_SCHEMA_DEPTH {
        let target = cached.target;
        self.active_refs.push(ptr);
        let res = self.parse_value(target, depth + 1);
        self.active_refs.pop();
        return res;
      }
      if self.nodes.saturating_add(cached.nodes) > MAX_SCHEMA_NODES {
        return Err(self.err(format!("schema node limit exceeded (limit: {MAX_SCHEMA_NODES})")));
      }
      self.nodes += cached.nodes;
      self.max_depth = self.max_depth.max(depth + 1 + cached.rel_depth);
      return Ok(cached.schema.clone());
    }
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
    let (nodes_before, prev_max_depth) = (self.nodes, self.max_depth);
    self.max_depth = depth + 1;
    self.active_refs.push(ptr);
    let res = self.parse_value(cur, depth + 1);
    self.active_refs.pop();
    let subtree_max_depth = self.max_depth;
    self.max_depth = prev_max_depth.max(subtree_max_depth);
    if let Ok(schema) = &res {
      let nodes = self.nodes - nodes_before;
      let rel_depth = subtree_max_depth.saturating_sub(depth + 1);
      self.ref_cache.insert(ptr, CachedRef { schema: schema.clone(), nodes, rel_depth, target: cur });
    }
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
  fn parse_typed(&mut self, obj: &'a ConfigObject, type_val: &'a ConfigValue, seen: u16, vals: &[Option<&'a ConfigValue>; 17], depth: usize) -> Result<SchemaType, SchemaError> {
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
          let mut allowed: u16 = KW_TYPE;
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
  fn parse_single_type(&mut self, obj: &'a ConfigObject, ty: &str, seen: u16, vals: &[Option<&'a ConfigValue>; 17], check_keywords: bool, depth: usize) -> Result<SchemaType, SchemaError> {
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
  fn parse_number(&mut self, vals: &[Option<&'a ConfigValue>; 17]) -> Result<SchemaType, SchemaError> {
    let min = vals[ID_MINIMUM].map(|v| self.parse_f64_bound("minimum", v)).transpose()?;
    let max = vals[ID_MAXIMUM].map(|v| self.parse_f64_bound("maximum", v)).transpose()?;
    if let (Some(lo), Some(hi)) = (min, max)
      && lo > hi
    {
      return Err(self.err(format!("minimum {lo} exceeds maximum {hi}")));
    }
    Ok(SchemaType::Number { min, max, integer: false })
  }
  fn parse_integer(&mut self, vals: &[Option<&'a ConfigValue>; 17]) -> Result<SchemaType, SchemaError> {
    let min = vals[ID_MINIMUM].map(|v| self.parse_i64_bound("minimum", v)).transpose()?;
    let max = vals[ID_MAXIMUM].map(|v| self.parse_i64_bound("maximum", v)).transpose()?;
    if let (Some(lo), Some(hi)) = (min, max)
      && lo > hi
    {
      return Err(self.err(format!("minimum {lo} exceeds maximum {hi}")));
    }
    Ok(SchemaType::Integer { min, max })
  }
  fn parse_string(&mut self, vals: &[Option<&'a ConfigValue>; 17]) -> Result<SchemaType, SchemaError> {
    let min_len = vals[ID_MIN_LEN].map(|v| self.parse_usize_bound("minLength", v)).transpose()?;
    let max_len = vals[ID_MAX_LEN].map(|v| self.parse_usize_bound("maxLength", v)).transpose()?;
    if let (Some(lo), Some(hi)) = (min_len, max_len)
      && lo > hi
    {
      return Err(self.err(format!("minLength {lo} exceeds maxLength {hi}")));
    }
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
    Ok(SchemaType::String { min_len, max_len, one_of })
  }
  fn parse_array(&mut self, vals: &[Option<&'a ConfigValue>; 17], depth: usize) -> Result<SchemaType, SchemaError> {
    let Some(items_val) = vals[ID_ITEMS] else {
      return Err(self.err("array schema requires \"items\""));
    };
    let items = self.with_seg(ImportSeg::Field("items"), |c| c.parse_value(items_val, depth + 1))?;
    let max_items = vals[ID_MAX_ITEMS].map(|v| self.parse_usize_bound("maxItems", v)).transpose()?;
    Ok(SchemaType::Array { items: Box::new(items), max_items })
  }
  fn parse_object(&mut self, obj: &'a ConfigObject, seen: u16, vals: &[Option<&'a ConfigValue>; 17], depth: usize) -> Result<SchemaType, SchemaError> {
    let props_opt = vals[ID_PROPERTIES];
    let ap_opt = vals[ID_ADDL_PROPS];
    if props_opt.is_none()
      && let Some(ap_val @ ConfigValue::Object(_)) = ap_opt
    {
      self.reject_disallowed_keywords(obj, seen, KW_TYPE | KW_ADDL_PROPS, "map schema")?;
      let values = self.with_seg(ImportSeg::Field("additionalProperties"), |c| c.parse_value(ap_val, depth + 1))?;
      return Ok(SchemaType::Map { values: Box::new(values) });
    }
    if (seen & KW_TYPE) == 0 {
      self.reject_disallowed_keywords(obj, seen, KW_PROPERTIES | KW_REQUIRED | KW_ADDL_PROPS, "object schema")?;
    }
    let strict = match ap_opt {
      None | Some(ConfigValue::Bool(true)) => false,
      Some(ConfigValue::Bool(false)) => true,
      Some(ConfigValue::Object(_)) => return Err(self.err_at(ImportSeg::Field("additionalProperties"), "cannot combine \"properties\" with schema-valued \"additionalProperties\"")),
      Some(other) => return Err(self.err_at(ImportSeg::Field("additionalProperties"), format!("\"additionalProperties\" must be a boolean or schema object, got {}", other.kind()))),
    };
    let mut req_keys: Vec<(&'a str, usize)> = Vec::new();
    let mut req_table: Option<SlotTable> = None;
    if let Some(req_val) = vals[ID_REQUIRED] {
      let Some(arr) = req_val.as_array() else {
        return Err(self.err_at(ImportSeg::Field("required"), format!("\"required\" must be an array, got {}", req_val.kind())));
      };
      req_keys.reserve(arr.len());
      for (i, item) in arr.iter().enumerate() {
        let Some(k) = item.as_str() else {
          return Err(self.err_at2(ImportSeg::Field("required"), ImportSeg::Index(i), format!("expected string in \"required\", got {}", item.kind())));
        };
        req_keys.push((k, i));
      }
      if req_keys.len() > 8 {
        req_table = Some(SlotTable::build(req_keys.len(), |i| hash_str(req_keys[i].0)));
      }
    }
    let is_required = |name: &str| match &req_table {
      None => req_keys.iter().any(|&(k, _)| k == name),
      Some(t) => t.get_hashed(hash_str(name), |i| req_keys[i].0 == name).is_some(),
    };
    let mut fields = BTreeMap::new();
    if let Some(props_val) = props_opt {
      let Some(props_obj) = props_val.as_object_ref() else {
        return Err(self.err_at(ImportSeg::Field("properties"), format!("\"properties\" must be an object, got {}", props_val.kind())));
      };
      self.with_seg(ImportSeg::Field("properties"), |c| {
        for (name, prop_val) in props_obj {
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
            Ok(Field { schema, required: is_required(name.as_str()), default, description })
          })?;
          fields.insert(name.clone(), field);
        }
        Ok(())
      })?;
    }
    for (k, i) in req_keys {
      if !fields.contains_key(k) {
        return Err(self.err_at2(ImportSeg::Field("required"), ImportSeg::Index(i), format!("required field \"{k}\" is not defined in \"properties\"")));
      }
    }
    Ok(SchemaType::Object { fields, strict })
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
