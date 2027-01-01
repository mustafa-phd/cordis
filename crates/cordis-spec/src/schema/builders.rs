use super::{Field, ObjectAdditional, SchemaKind, SchemaMeta, SchemaType, StringCase, StringFormat, TupleRest};
use crate::value::ConfigValue;
use std::collections::{BTreeMap, HashSet};
use std::sync::OnceLock;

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
    builder_setters! {
      min_items(min: usize) => bounds.min_items = Some(min);
      max_items(max: usize) => bounds.max_items = Some(max);
      unique_items(unique: bool) => bounds.unique_items = unique;
      contains(schema: SchemaType) => bounds.contains = Some(Box::new(schema));
      min_contains(min: usize) => bounds.min_contains = Some(min);
      max_contains(max: usize) => bounds.max_contains = Some(max);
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
    let SeqBounds { min_items, max_items, unique_items, contains, min_contains, max_contains } = self.bounds;
    SchemaType::new(SchemaKind::Array { items: Box::new(self.items), max_items, min_items, unique_items, contains, min_contains, max_contains })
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
    let SeqBounds { min_items, max_items, unique_items, contains, min_contains, max_contains } = self.bounds;
    SchemaType::new(SchemaKind::Tuple { prefix_items: self.prefix_items, rest: self.rest, min_items, max_items, unique_items, contains, min_contains, max_contains })
  }
}
macro_rules! meta_setters {
  ($title_fn:ident, $apply:ident) => {
    pub fn $title_fn(self, title: impl Into<String>) -> Self {
      self.$apply(|s| s.meta_mut().title = Some(title.into()))
    }
    pub fn with_example(self, example: ConfigValue) -> Self {
      self.$apply(|s| s.meta_mut().examples.get_or_insert_with(Vec::new).push(example))
    }
    pub fn with_examples(self, examples: impl IntoIterator<Item = impl Into<ConfigValue>>) -> Self {
      self.$apply(|s| s.meta_mut().examples.get_or_insert_with(Vec::new).extend(examples.into_iter().map(Into::into)))
    }
    pub fn deprecated(self) -> Self {
      self.$apply(|s| s.meta_mut().deprecated = Some(true))
    }
    pub fn read_only(self) -> Self {
      self.$apply(|s| s.meta_mut().read_only = Some(true))
    }
    pub fn write_only(self) -> Self {
      self.$apply(|s| s.meta_mut().write_only = Some(true))
    }
    pub fn with_meta(self, meta: SchemaMeta) -> Self {
      self.$apply(|s| s.meta = (!meta.is_empty()).then(|| Box::new(meta)))
    }
  };
}
#[derive(Debug, Clone, Default)]
pub struct ObjectBuilder {
  fields: BTreeMap<String, Field>,
  additional: ObjectAdditional,
  min_properties: Option<usize>,
  max_properties: Option<usize>,
  dependent_required: BTreeMap<String, Vec<String>>,
  dependent_schemas: BTreeMap<String, SchemaType>,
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
  fn mod_last_schema(self, f: impl FnOnce(&mut SchemaType)) -> Self {
    self.mod_last(|field| f(&mut field.schema))
  }
  pub fn with_default(self, default: ConfigValue) -> Self {
    self.mod_last(|f| f.default = Some(default))
  }
  pub fn with_fallback(self, fallback: impl Into<ConfigValue>) -> Self {
    let fb = fallback.into();
    self.mod_last_schema(|s| s.set_fallback(fb))
  }
  pub fn with_description(self, description: impl Into<String>) -> Self {
    self.mod_last(|f| f.description = Some(description.into()))
  }
  meta_setters!(with_title, mod_last_schema);
  builder_setters! {
    strict() => additional = ObjectAdditional::Closed;
    lenient() => additional = ObjectAdditional::Open;
    strip() => additional = ObjectAdditional::Strip;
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
    merge_dep_reqs(&mut self.dependent_required, trigger.into(), required.into_iter().map(Into::into));
    self
  }
  pub fn dependent_schema(mut self, trigger: impl Into<String>, schema: SchemaType) -> Self {
    self.dependent_schemas.insert(trigger.into(), schema);
    self
  }
  pub fn dependent_schemas(mut self, schemas: impl IntoIterator<Item = (impl Into<String>, SchemaType)>) -> Self {
    self.dependent_schemas.extend(schemas.into_iter().map(|(k, v)| (k.into(), v)));
    self
  }
  pub fn build(self) -> SchemaType {
    SchemaType::new(SchemaKind::Object {
      fields: self.fields,
      additional: self.additional,
      min_properties: self.min_properties,
      max_properties: self.max_properties,
      dependent_required: self.dependent_required,
      dependent_schemas: self.dependent_schemas,
    })
  }
}
macro_rules! impl_num_constructors {
  ($(($variant:ident, $ty:ty, $base:ident, $range:ident, $excl:ident)),+ $(,)?) => {
    $(
      pub const fn $base() -> Self {
        Self::new(SchemaKind::$variant { min: None, max: None, exclusive_min: None, exclusive_max: None, multiple_of: None })
      }
      pub const fn $range(min: Option<$ty>, max: Option<$ty>) -> Self {
        Self::new(SchemaKind::$variant { min, max, exclusive_min: None, exclusive_max: None, multiple_of: None })
      }
      pub const fn $excl(exclusive_min: Option<$ty>, exclusive_max: Option<$ty>) -> Self {
        Self::new(SchemaKind::$variant { min: None, max: None, exclusive_min, exclusive_max, multiple_of: None })
      }
    )+
  };
}
impl SchemaType {
  pub const fn null() -> Self {
    Self::new(SchemaKind::Null)
  }
  pub const fn boolean() -> Self {
    Self::new(SchemaKind::Boolean)
  }
  pub const fn coerce_boolean() -> Self {
    Self::new_coerced(SchemaKind::Boolean)
  }
  const fn string_with(format: Option<StringFormat>, one_of: Option<Vec<String>>) -> Self {
    Self::new(SchemaKind::String { min_len: None, max_len: None, one_of, format, starts_with: None, ends_with: None, contains: None, trim: false, case: None })
  }
  pub const fn string() -> Self {
    Self::string_with(None, None)
  }
  pub const fn coerce_string() -> Self {
    Self::new_coerced(SchemaKind::String { min_len: None, max_len: None, one_of: None, format: None, starts_with: None, ends_with: None, contains: None, trim: false, case: None })
  }
  pub const fn coerce_integer() -> Self {
    Self::new_coerced(SchemaKind::Integer { min: None, max: None, exclusive_min: None, exclusive_max: None, multiple_of: None })
  }
  pub const fn coerce_number() -> Self {
    Self::new_coerced(SchemaKind::Number { min: None, max: None, exclusive_min: None, exclusive_max: None, multiple_of: None })
  }
  pub const fn string_format(format: StringFormat) -> Self {
    Self::string_with(Some(format), None)
  }
  impl_num_constructors!((Number, f64, number, number_range, number_exclusive_range), (Integer, i64, integer, integer_range, integer_exclusive_range));
  pub fn array(items: SchemaType) -> ArrayBuilder {
    ArrayBuilder { items, bounds: SeqBounds::default() }
  }
  pub fn map(values: SchemaType) -> Self {
    Self::new(SchemaKind::Map { values: Box::new(values), min_properties: None, max_properties: None })
  }
  pub fn object() -> ObjectBuilder {
    ObjectBuilder::default()
  }
  pub fn tuple(prefix_items: impl Into<Vec<SchemaType>>) -> TupleBuilder {
    TupleBuilder { prefix_items: prefix_items.into(), rest: TupleRest::Closed, bounds: SeqBounds::default() }
  }
  pub fn one_of(values: impl IntoIterator<Item = impl Into<String>>) -> Self {
    Self::string_with(None, Some(values.into_iter().map(Into::into).collect()))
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
  pub fn discriminated_union(discriminator: impl Into<String>, variants: impl Into<Vec<SchemaType>>) -> Self {
    Self::new(SchemaKind::DiscriminatedUnion { discriminator: discriminator.into(), variants: variants.into() })
  }
  pub fn one_of_schemas(variants: impl Into<Vec<SchemaType>>) -> Self {
    Self::new(SchemaKind::OneOf { variants: variants.into() })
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
  pub fn nullable(self) -> Self {
    Self::union([self, Self::null()])
  }
  pub fn partial(self) -> Self {
    self.set_required(false)
  }
  pub fn required(self) -> Self {
    self.set_required(true)
  }
  fn meta_mut(&mut self) -> &mut SchemaMeta {
    self.meta.get_or_insert_with(|| Box::new(SchemaMeta::default()))
  }
  fn mod_self(mut self, f: impl FnOnce(&mut Self)) -> Self {
    f(&mut self);
    self
  }
  meta_setters!(title, mod_self);
  pub fn describe(self, description: impl Into<String>) -> Self {
    self.mod_self(|s| s.meta_mut().description = Some(description.into()))
  }
  pub fn with_default_annotation(self, default: ConfigValue) -> Self {
    self.mod_self(|s| s.meta_mut().default = Some(default))
  }
  pub fn with_defs(self, defs: impl IntoIterator<Item = (impl Into<String>, SchemaType)>) -> Self {
    let Self { kind, meta, coerce, hooks, fallback, .. } = self;
    match kind {
      SchemaKind::Defs { defs: mut e, root } => {
        e.extend(defs.into_iter().map(|(k, v)| (k.into(), v)));
        Self { kind: SchemaKind::Defs { defs: e, root }, meta, coerce, hooks, fallback, compiled: OnceLock::new() }
      }
      kind => Self {
        kind: SchemaKind::Defs {
          defs: defs.into_iter().map(|(k, v)| (k.into(), v)).collect(),
          root: Box::new(Self { kind, meta: None, coerce, hooks: Vec::new(), fallback: None, compiled: OnceLock::new() }),
        },
        meta,
        coerce: false,
        hooks,
        fallback,
        compiled: OnceLock::new(),
      },
    }
  }
  schema_mutators! {
    min_len(usize) => String { min_len };
    max_len(usize) => String { max_len };
    with_format(StringFormat) => String { format };
    starts_with(impl Into<String>) => String { starts_with };
    ends_with(impl Into<String>) => String { ends_with };
    contains(impl Into<String>) => String { contains };
    exclusive_min_f64(f64) => Number { exclusive_min };
    exclusive_max_f64(f64) => Number { exclusive_max };
    multiple_of_f64(f64) => Number { multiple_of };
    exclusive_min_i64(i64) => Integer { exclusive_min };
    exclusive_max_i64(i64) => Integer { exclusive_max };
    multiple_of_i64(i64) => Integer { multiple_of };
    min_properties(usize) => Object | Map { min_properties };
    max_properties(usize) => Object | Map { max_properties };
  }
  pub fn non_empty(self) -> Self {
    self.min_len(1)
  }
  pub fn coerce(mut self) -> Self {
    if self.kind.is_coercible() {
      self.compiled.take();
      self.coerce = true;
    }
    self
  }
  schema_mutators! {
    trim() => String { trim = true };
    to_lowercase() => String { case = Some(StringCase::Lower) };
    to_uppercase() => String { case = Some(StringCase::Upper) };
  }
  pub fn extend(mut self, extra: impl IntoIterator<Item = (impl Into<String>, Field)>) -> Self {
    if let SchemaKind::Object { fields, .. } = self.kind_mut() {
      fields.extend(extra.into_iter().map(|(k, f)| (k.into(), f)));
    }
    self
  }
  pub fn merge(mut self, other: Self) -> Self {
    let Self { kind: other_kind, hooks: other_hooks, fallback: other_fallback, .. } = other;
    let SchemaKind::Object { fields: f, additional: a, min_properties: mn, max_properties: mx, dependent_required: d, dependent_schemas: ds } = self.kind_mut() else {
      return self;
    };
    if let SchemaKind::Object { fields: rf, additional: ra, min_properties: rmn, max_properties: rmx, dependent_required: rd, dependent_schemas: rds } = other_kind {
      f.extend(rf);
      (*a, *mn, *mx) = (ra, rmn.or(*mn), rmx.or(*mx));
      rd.into_iter().for_each(|(k, r)| merge_dep_reqs(d, k, r));
      ds.extend(rds);
      self.hooks.extend(other_hooks);
      if other_fallback.is_some() {
        self.fallback = other_fallback;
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
    if let SchemaKind::Object { fields, dependent_required, dependent_schemas, .. } = self.kind_mut() {
      let owned: Vec<_> = keys.into_iter().collect();
      let set: HashSet<&str> = owned.iter().map(AsRef::as_ref).collect();
      fields.retain(|k, _| set.contains(k.as_str()) == keep);
      dependent_required.retain(|k, reqs| (reqs.retain(|r| set.contains(r.as_str()) == keep), set.contains(k.as_str()) == keep && !reqs.is_empty()).1);
      dependent_schemas.retain(|k, _| set.contains(k.as_str()) == keep);
    }
    self
  }
  fn set_required(mut self, req: bool) -> Self {
    if let SchemaKind::Object { fields, .. } = self.kind_mut() {
      fields.values_mut().for_each(|f| f.required = req);
    }
    self
  }
  pub fn name(&self) -> &'static str {
    match self.kind() {
      SchemaKind::Null => "null",
      SchemaKind::Boolean => "boolean",
      SchemaKind::Number { .. } | SchemaKind::Integer { .. } => "number",
      SchemaKind::String { .. } => "string",
      SchemaKind::Array { .. } | SchemaKind::Tuple { .. } => "array",
      SchemaKind::Object { .. } => "object",
      SchemaKind::Union { .. } => "union",
      SchemaKind::DiscriminatedUnion { .. } => "discriminatedUnion",
      SchemaKind::OneOf { .. } => "oneOf",
      SchemaKind::AllOf { .. } => "allOf",
      SchemaKind::Optional { .. } => "optional",
      SchemaKind::Map { .. } => "map",
      SchemaKind::Const(_) => "const",
      SchemaKind::Enum(_) => "enum",
      SchemaKind::Conditional { .. } => "conditional",
      SchemaKind::Ref(_) => "ref",
      SchemaKind::Defs { .. } => "defs",
      SchemaKind::Not { .. } => "not",
      SchemaKind::Pipe { .. } => "pipe",
    }
  }
}
