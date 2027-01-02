use std::collections::{HashMap, HashSet};

use cordis_spec::schema::{ObjectAdditional, SchemaKind, SchemaMeta, SchemaType, TupleRest};
use cordis_spec::value::{ConfigObject, ConfigValue};

const MAX_SCHEMA_DEPTH: usize = 128;
const MAX_SCHEMA_NODES: usize = 4_096;

const META_TITLE: u8 = 1 << 0;
const META_DESC: u8 = 1 << 1;
const META_DEFAULT: u8 = 1 << 2;
const META_EXAMPLES: u8 = 1 << 3;
const META_DEPRECATED: u8 = 1 << 4;
const META_READ_ONLY: u8 = 1 << 5;
const META_WRITE_ONLY: u8 = 1 << 6;

fn push_meta(out: &mut Vec<(String, ConfigValue)>, meta: &SchemaMeta, skip: &mut u8) {
  use ConfigValue as V;
  if (*skip & META_TITLE) == 0
    && let Some(t) = &meta.title
  {
    out.push(("title".into(), V::String(t.clone())));
    *skip |= META_TITLE;
  }
  if (*skip & META_DESC) == 0
    && let Some(d) = &meta.description
  {
    out.push(("description".into(), V::String(d.clone())));
    *skip |= META_DESC;
  }
  if (*skip & META_DEFAULT) == 0
    && let Some(d) = &meta.default
  {
    out.push(("default".into(), d.clone()));
    *skip |= META_DEFAULT;
  }
  if (*skip & META_EXAMPLES) == 0
    && let Some(ex) = &meta.examples
  {
    out.push(("examples".into(), V::Array(ex.clone())));
    *skip |= META_EXAMPLES;
  }
  if (*skip & META_DEPRECATED) == 0
    && let Some(dep) = meta.deprecated
  {
    out.push(("deprecated".into(), V::Bool(dep)));
    *skip |= META_DEPRECATED;
  }
  if (*skip & META_READ_ONLY) == 0
    && let Some(ro) = meta.read_only
  {
    out.push(("readOnly".into(), V::Bool(ro)));
    *skip |= META_READ_ONLY;
  }
  if (*skip & META_WRITE_ONLY) == 0
    && let Some(wo) = meta.write_only
  {
    out.push(("writeOnly".into(), V::Bool(wo)));
    *skip |= META_WRITE_ONLY;
  }
}

type DefsState<'a> = (Vec<(String, ConfigValue)>, HashSet<String>, HashMap<&'a str, String>);

struct JsonSchemaEmitter<'a>(usize, Option<DefsState<'a>>);

#[derive(Clone, Copy)]
struct SeqBounds<'a> {
  min_items: Option<usize>,
  max_items: Option<usize>,
  unique_items: bool,
  contains: Option<&'a SchemaType>,
  min_contains: Option<usize>,
  max_contains: Option<usize>,
}

fn obj(entries: impl IntoIterator<Item = (String, ConfigValue)>) -> ConfigObject {
  let mut o = ConfigObject::new();
  for (k, v) in entries {
    o.insert(k, v);
  }
  o
}

pub fn to_json_schema(schema: &SchemaType, title: Option<&str>, description: Option<&str>) -> ConfigValue {
  let mut em = JsonSchemaEmitter(MAX_SCHEMA_NODES.saturating_sub(1), None);
  let mut out = vec![("$schema".into(), ConfigValue::String("https://json-schema.org/draft/2020-12/schema".into()))];
  push_opts(&mut out, [("title", title.map(|s| ConfigValue::String(s.into()))), ("description", description.map(|s| ConfigValue::String(s.into())))]);
  let skip = if title.is_some() { META_TITLE } else { 0 } | if description.is_some() { META_DESC } else { 0 };
  write_json_schema(schema, 0, &mut em, &mut out, skip);
  push_opts(&mut out, [("$defs", em.1.filter(|(r, _, _)| !r.is_empty()).map(|(r, _, _)| ConfigValue::Object(obj(r))))]);
  ConfigValue::Object(obj(out))
}

fn build_node<'a>(schema: &'a SchemaType, depth: usize, em: &mut JsonSchemaEmitter<'a>, desc: Option<&String>, default: Option<&ConfigValue>) -> ConfigValue {
  use ConfigValue as V;
  if depth >= MAX_SCHEMA_DEPTH || em.0 == 0 {
    return V::Object(ConfigObject::new());
  }
  em.0 -= 1;
  let extra_cap = usize::from(desc.is_some()) + usize::from(default.is_some()) + usize::from(schema.meta().is_some()) * 2;
  let base = if matches!(
    schema.kind(),
    SchemaKind::Null
      | SchemaKind::Boolean
      | SchemaKind::String { min_len: None, max_len: None, one_of: None, format: None, .. }
      | SchemaKind::Union { .. }
      | SchemaKind::Ref(_)
      | SchemaKind::Not { .. }
  ) {
    1
  } else {
    4
  };
  let mut out = Vec::with_capacity(base + extra_cap);
  let skip = if desc.is_some() { META_DESC } else { 0 } | if default.is_some() { META_DEFAULT } else { 0 };
  write_json_schema(schema, depth, em, &mut out, skip);
  _ = desc.map(|d| out.push(("description".into(), V::String(d.clone()))));
  _ = default.map(|d| out.push(("default".into(), d.clone())));
  V::Object(obj(out))
}

fn additional_opt(a: &ObjectAdditional) -> Option<Option<&SchemaType>> {
  match a {
    ObjectAdditional::Closed => Some(None),
    ObjectAdditional::Open | ObjectAdditional::Strip => None,
    ObjectAdditional::Schema(s) => Some(Some(s)),
  }
}

fn rest_opt(r: &TupleRest) -> Option<Option<&SchemaType>> {
  match r {
    TupleRest::Closed => Some(None),
    TupleRest::Open => None,
    TupleRest::Schema(s) => Some(Some(s)),
  }
}

fn write_json_schema<'a>(schema: &'a SchemaType, depth: usize, em: &mut JsonSchemaEmitter<'a>, out: &mut Vec<(String, ConfigValue)>, mut skip_meta: u8) {
  use ConfigValue as V;
  const NK: [&str; 5] = ["minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf"];
  let il = |n: usize| V::Int(i64::try_from(n).unwrap_or(i64::MAX));
  let extra = |o: Option<Option<&'a SchemaType>>, em: &mut JsonSchemaEmitter<'a>| o.map(|s| s.map_or(V::Bool(false), |s| em.node(s, depth + 1)));
  if let Some(meta) = schema.meta() {
    push_meta(out, meta, &mut skip_meta);
  }
  let ty = match schema.kind() {
    SchemaKind::Any
    | SchemaKind::Never
    | SchemaKind::Union { .. }
    | SchemaKind::DiscriminatedUnion { .. }
    | SchemaKind::OneOf { .. }
    | SchemaKind::AllOf { .. }
    | SchemaKind::Optional { .. }
    | SchemaKind::Const(_)
    | SchemaKind::Enum(_)
    | SchemaKind::Conditional { .. }
    | SchemaKind::Ref(_)
    | SchemaKind::Defs { .. }
    | SchemaKind::Not { .. }
    | SchemaKind::Pipe { .. } => None,
    SchemaKind::Null => Some("null"),
    SchemaKind::Boolean => Some("boolean"),
    SchemaKind::Number { .. } => Some("number"),
    SchemaKind::Integer { .. } => Some("integer"),
    SchemaKind::String { .. } => Some("string"),
    SchemaKind::Array { .. } | SchemaKind::Tuple { .. } => Some("array"),
    SchemaKind::Object { .. } | SchemaKind::Map { .. } => Some("object"),
  };
  _ = ty.map(|s| out.push(("type".into(), V::String(s.into()))));
  let mut push_nk = |vs: [Option<V>; 5]| NK.into_iter().zip(vs).for_each(|(k, v)| _ = v.map(|v| out.push((k.into(), v))));
  match schema.kind() {
    SchemaKind::Number { min: a, max: b, exclusive_min: c, exclusive_max: e, multiple_of: m, .. } => {
      push_nk([*a, *b, *c, *e, m.filter(|x| *x > 0.0)].map(|v| v.filter(|x| x.is_finite()).map(V::Float)))
    }
    SchemaKind::Integer { min: a, max: b, exclusive_min: c, exclusive_max: e, multiple_of: m } => push_nk([*a, *b, *c, *e, m.filter(|x| *x > 0)].map(|v| v.map(V::Int))),
    SchemaKind::String { min_len: mn, max_len: mx, one_of, format, .. } if mn.is_some() || mx.is_some() || one_of.is_some() || format.is_some() => {
      let ev = one_of.as_ref().map(|vs| V::Array(vs.iter().cloned().map(V::String).collect()));
      push_opts(out, [("minLength", mn.map(il)), ("maxLength", mx.map(il)), ("format", format.map(|f| V::String(f.as_str().into()))), ("enum", ev)]);
    }
    SchemaKind::Array { items: it, max_items, min_items, unique_items, contains, min_contains, max_contains } => {
      out.push(("items".into(), em.node(it, depth + 1)));
      push_seq_bounds(
        out,
        em,
        depth,
        SeqBounds { min_items: *min_items, max_items: *max_items, unique_items: *unique_items, contains: contains.as_deref(), min_contains: *min_contains, max_contains: *max_contains },
      );
    }
    SchemaKind::Tuple { prefix_items, rest, min_items, max_items, unique_items, contains, min_contains, max_contains } => {
      push_opts(out, [("prefixItems", Some(em.build_seq(prefix_items, depth + 1))), ("items", extra(rest_opt(rest), em))]);
      push_seq_bounds(
        out,
        em,
        depth,
        SeqBounds { min_items: *min_items, max_items: *max_items, unique_items: *unique_items, contains: contains.as_deref(), min_contains: *min_contains, max_contains: *max_contains },
      );
    }
    SchemaKind::Object { fields, additional, min_properties, max_properties, dependent_required: dr, dependent_schemas: ds } => {
      let cap = fields.len().min(em.0);
      let (mut req, mut es) = (Vec::with_capacity(cap), Vec::with_capacity(cap));
      for (n, f) in fields {
        if em.0 == 0 {
          break;
        }
        _ = f.required.then(|| req.push(V::String(n.clone())));
        es.push((n.clone(), build_node(&f.schema, depth + 1, em, f.description.as_ref(), f.default.as_ref())));
      }
      out.push(("properties".into(), V::Object(obj(es))));
      _ = extra(additional_opt(additional), em).map(|a| out.push(("additionalProperties".into(), a)));
      _ = (!req.is_empty()).then(|| out.push(("required".into(), V::Array(req))));
      if min_properties.is_some() || max_properties.is_some() || !dr.is_empty() || !ds.is_empty() {
        let dep_req = (!dr.is_empty()).then(|| V::Object(obj(dr.iter().map(|(k, r)| (k.clone(), V::Array(r.iter().cloned().map(V::String).collect()))))));
        let dep_sch = (!ds.is_empty()).then(|| {
          let mut entries = Vec::with_capacity(ds.len().min(em.0));
          for (k, s) in ds {
            if em.0 == 0 {
              break;
            }
            entries.push((k.clone(), em.node(s, depth + 1)));
          }
          V::Object(obj(entries))
        });
        push_opts(out, [("minProperties", min_properties.map(il)), ("maxProperties", max_properties.map(il)), ("dependentRequired", dep_req), ("dependentSchemas", dep_sch)]);
      }
    }
    SchemaKind::Union { variants: vs } | SchemaKind::OneOf { variants: vs } | SchemaKind::AllOf { variants: vs } | SchemaKind::DiscriminatedUnion { variants: vs, .. } => {
      let kw = match schema.kind() {
        SchemaKind::Union { .. } => "anyOf",
        SchemaKind::DiscriminatedUnion { .. } => "oneOf",
        _ => schema.name(),
      };
      out.push((kw.into(), em.build_seq(vs, depth + 1)))
    }
    SchemaKind::Optional { inner } => out.push(("anyOf".into(), V::Array(vec![em.node(inner, depth + 1), V::Object(obj([("type".into(), V::String("null".into()))]))]))),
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
      write_json_schema(root, depth + 1, em, out, skip_meta);
      _ = em.1.as_mut().map(|(_, _, sc)| undo.into_iter().rev().for_each(|(k, p)| _ = if let Some(p) = p { sc.insert(k, p) } else { sc.remove(k) }));
    }
    SchemaKind::Not { inner } => out.push(("not".into(), em.node(inner, depth + 1))),
    SchemaKind::Never => out.push(("not".into(), V::Object(obj([])))),
    SchemaKind::Pipe { from, .. } if depth + 1 < MAX_SCHEMA_DEPTH => write_json_schema(from, depth + 1, em, out, skip_meta),
    SchemaKind::Any | SchemaKind::Null | SchemaKind::Boolean | SchemaKind::String { .. } | SchemaKind::Defs { .. } | SchemaKind::Pipe { .. } => {}
  }
}

impl<'a> JsonSchemaEmitter<'a> {
  #[inline(always)]
  fn node(&mut self, s: &'a SchemaType, depth: usize) -> ConfigValue {
    build_node(s, depth, self, None, None)
  }
  fn build_seq(&mut self, items: &'a [SchemaType], depth: usize) -> ConfigValue {
    let mut out = Vec::with_capacity(items.len().min(self.0));
    _ = items.iter().try_for_each(|it| (self.0 > 0).then(|| out.push(self.node(it, depth))));
    ConfigValue::Array(out)
  }
}

fn push_seq_bounds<'a>(out: &mut Vec<(String, ConfigValue)>, em: &mut JsonSchemaEmitter<'a>, depth: usize, b: SeqBounds<'a>) {
  let il = |n: usize| ConfigValue::Int(i64::try_from(n).unwrap_or(i64::MAX));
  push_opts(out, [("minItems", b.min_items.map(il)), ("maxItems", b.max_items.map(il)), ("uniqueItems", b.unique_items.then_some(ConfigValue::Bool(true)))]);
  push_opts(out, [("contains", b.contains.map(|s| em.node(s, depth + 1))), ("minContains", b.min_contains.map(il)), ("maxContains", b.max_contains.map(il))]);
}

#[cfg_attr(not(debug_assertions), inline(always))]
fn push_opts<const N: usize>(out: &mut Vec<(String, ConfigValue)>, items: [(&str, Option<ConfigValue>); N]) {
  items.into_iter().for_each(|(k, v)| _ = v.map(|v| out.push((k.into(), v))));
}
