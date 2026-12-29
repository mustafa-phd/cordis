use crate::eval::SchemaError;
use crate::schema::{Field, MAX_SCHEMA_DEPTH, MAX_SCHEMA_NODES, ObjectAdditional, SchemaKind, SchemaType, StringFormat, TupleRest};
use crate::value::{ConfigObject, ConfigValue, f64_as_exact_i64};
use std::collections::{BTreeMap, HashSet};

type ParseResult<T = Box<SchemaType>> = Result<T, Box<SchemaError>>;

fn is_supported_keyword(k: &str) -> bool {
  matches!(
    k,
    "$schema"
      | "$id"
      | "$comment"
      | "title"
      | "description"
      | "default"
      | "examples"
      | "readOnly"
      | "writeOnly"
      | "deprecated"
      | "$defs"
      | "$ref"
      | "type"
      | "const"
      | "enum"
      | "anyOf"
      | "oneOf"
      | "allOf"
      | "not"
      | "if"
      | "then"
      | "else"
      | "minimum"
      | "maximum"
      | "exclusiveMinimum"
      | "exclusiveMaximum"
      | "multipleOf"
      | "minLength"
      | "maxLength"
      | "format"
      | "items"
      | "prefixItems"
      | "minItems"
      | "maxItems"
      | "uniqueItems"
      | "contains"
      | "minContains"
      | "maxContains"
      | "properties"
      | "required"
      | "additionalProperties"
      | "minProperties"
      | "maxProperties"
      | "dependentRequired"
      | "propertyNames"
      | "unevaluatedProperties"
      | "unevaluatedItems"
  )
}

fn any_schema() -> SchemaType {
  SchemaType::all_of([])
}

fn never_schema() -> SchemaType {
  SchemaType::union([])
}

#[cold]
fn err(path: &str, msg: impl Into<String>) -> Box<SchemaError> {
  Box::new(SchemaError { path: path.to_owned(), message: msg.into() })
}

fn child_key(path: &str, key: &str) -> String {
  format!("{path}.{key}")
}

fn child_idx(path: &str, idx: usize) -> String {
  format!("{path}[{idx}]")
}

fn as_usize(val: &ConfigValue, path: &str, kw: &str) -> ParseResult<usize> {
  let n = match *val {
    ConfigValue::Int(i) if i >= 0 => usize::try_from(i).ok(),
    ConfigValue::Float(f) => f64_as_exact_i64(f).filter(|&i| i >= 0).and_then(|i| usize::try_from(i).ok()),
    _ => None,
  };
  n.ok_or_else(|| err(&child_key(path, kw), format!("{kw} must be a non-negative integer")))
}

fn as_finite_f64(val: &ConfigValue, path: &str, kw: &str) -> ParseResult<f64> {
  match *val {
    ConfigValue::Int(i) => Ok(i as f64),
    ConfigValue::Float(f) if f.is_finite() => Ok(f),
    _ => Err(err(&child_key(path, kw), format!("{kw} must be a finite number"))),
  }
}

fn as_exact_i64(val: &ConfigValue) -> Option<i64> {
  match *val {
    ConfigValue::Int(i) => Some(i),
    ConfigValue::Float(f) => f64_as_exact_i64(f),
    _ => None,
  }
}

fn as_bool_kw(obj: &ConfigObject, path: &str, kw: &str) -> ParseResult<Option<bool>> {
  obj.get(kw).map(|v| v.as_bool().ok_or_else(|| err(&child_key(path, kw), format!("{kw} must be a boolean")))).transpose()
}

fn as_str_array(val: &ConfigValue, path: &str, kw: &str) -> ParseResult<Vec<String>> {
  let kp = child_key(path, kw);
  let arr = val.as_array().ok_or_else(|| err(&kp, format!("{kw} must be an array of strings")))?;
  arr.iter().enumerate().map(|(i, v)| v.as_str().map(str::to_owned).ok_or_else(|| err(&child_idx(&kp, i), format!("{kw} entries must be strings")))).collect()
}

fn unescape_json_pointer(s: &str) -> Option<String> {
  if !s.contains('~') {
    return Some(s.to_owned());
  }
  let mut out = String::with_capacity(s.len());
  let mut chars = s.chars();
  while let Some(c) = chars.next() {
    if c == '~' {
      match chars.next() {
        Some('0') => out.push('~'),
        Some('1') => out.push('/'),
        _ => return None,
      }
    } else {
      out.push(c);
    }
  }
  Some(out)
}

fn parse_ref(val: &ConfigValue, path: &str) -> ParseResult {
  let kp = child_key(path, "$ref");
  let s = val.as_str().ok_or_else(|| err(&kp, "$ref must be a string"))?;
  let raw = s.strip_prefix("#/$defs/").filter(|r| !r.is_empty() && !r.contains('/')).ok_or_else(|| err(&kp, format!("unsupported $ref \"{s}\": expected local \"#/$defs/<name>\"")))?;
  let name = unescape_json_pointer(raw).ok_or_else(|| err(&kp, format!("invalid JSON Pointer escape in $ref \"{s}\"")))?;
  Ok(Box::new(SchemaType::ref_def(name)))
}

struct JsonSchemaParser {
  nodes: usize,
}

impl JsonSchemaParser {
  fn enter(&mut self, depth: usize, path: &str) -> ParseResult<()> {
    if depth >= MAX_SCHEMA_DEPTH {
      return Err(err(path, format!("schema nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})")));
    }
    if self.nodes >= MAX_SCHEMA_NODES {
      return Err(err(path, format!("schema node limit exceeded (limit: {MAX_SCHEMA_NODES})")));
    }
    self.nodes += 1;
    Ok(())
  }

  fn parse_schema(&mut self, value: &ConfigValue, depth: usize, path: &str) -> ParseResult {
    self.enter(depth, path)?;
    match value {
      ConfigValue::Bool(true) => Ok(Box::new(any_schema())),
      ConfigValue::Bool(false) => Ok(Box::new(never_schema())),
      ConfigValue::Object(obj) => self.parse_object_node(obj, depth, path),
      other => Err(err(path, format!("expected JSON Schema object or boolean, got {}", other.kind()))),
    }
  }

  fn parse_object_node(&mut self, obj: &ConfigObject, depth: usize, path: &str) -> ParseResult {
    for (k, _) in obj.as_slice() {
      if !is_supported_keyword(k.as_str()) {
        return Err(err(&child_key(path, k), format!("unsupported JSON Schema keyword \"{k}\"")));
      }
    }

    let defs = self.parse_defs(obj, depth, path)?;
    let mut parts: Vec<SchemaType> = Vec::new();
    let mut enum_consumed = false;
    self.parse_type_or_inferred(obj, depth, path, &mut parts, &mut enum_consumed)?;
    self.parse_combinators(obj, depth, path, &mut parts, enum_consumed)?;

    let mut schema = match parts.len() {
      0 => Box::new(any_schema()),
      1 => Box::new(parts.pop().unwrap()),
      _ => Box::new(SchemaType::all_of(parts)),
    };
    schema = self.parse_wrappers(obj, depth, path, schema)?;

    if let Some(defs) = defs
      && !defs.is_empty()
    {
      schema = Box::new(SchemaType::defs(defs, *schema));
    }
    Ok(schema)
  }

  #[inline(never)]
  fn parse_defs(&mut self, obj: &ConfigObject, depth: usize, path: &str) -> ParseResult<Option<BTreeMap<String, SchemaType>>> {
    let Some(v) = obj.get("$defs") else { return Ok(None) };
    let dp = child_key(path, "$defs");
    let defs_obj = v.as_object_ref().ok_or_else(|| err(&dp, "$defs must be an object"))?;
    let mut map = BTreeMap::new();
    for (name, def_val) in defs_obj.as_slice() {
      map.insert(name.clone(), *self.parse_schema(def_val, depth + 1, &child_key(&dp, name))?);
    }
    Ok(Some(map))
  }

  #[inline(never)]
  fn parse_type_or_inferred(&mut self, obj: &ConfigObject, depth: usize, path: &str, parts: &mut Vec<SchemaType>, enum_consumed: &mut bool) -> ParseResult<()> {
    if let Some(ty_val) = obj.get("type") {
      let tp = child_key(path, "type");
      match ty_val {
        ConfigValue::String(t) => parts.push(*self.parse_typed(t, obj, depth, path, true, enum_consumed)?),
        ConfigValue::Array(arr) if !arr.is_empty() => {
          let mut variants = Vec::with_capacity(arr.len());
          for (i, item) in arr.iter().enumerate() {
            let t = item.as_str().ok_or_else(|| err(&child_idx(&tp, i), "type array entries must be strings"))?;
            variants.push(*self.parse_typed(t, obj, depth + 1, path, false, enum_consumed)?);
          }
          parts.push(if variants.len() == 1 { variants.pop().unwrap() } else { SchemaType::union(variants) });
        }
        _ => return Err(err(&tp, "type must be a type name string or non-empty array of type names")),
      }
      return Ok(());
    }
    if has_any(obj, &["properties", "required", "additionalProperties", "minProperties", "maxProperties", "dependentRequired"]) {
      parts.push(*self.parse_object_schema(obj, depth, path)?);
    }
    if has_any(obj, &["items", "prefixItems", "minItems", "maxItems", "uniqueItems", "contains", "minContains", "maxContains"]) {
      parts.push(*self.parse_array_schema(obj, depth, path)?);
    }
    if has_any(obj, &["minLength", "maxLength", "format"]) {
      parts.push(*self.parse_string_schema(obj, path, true, enum_consumed)?);
    }
    if has_any(obj, &["minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf"]) {
      parts.push(*self.parse_number_schema(obj, path, false)?);
    }
    Ok(())
  }

  #[inline(never)]
  fn parse_combinators(&mut self, obj: &ConfigObject, depth: usize, path: &str, parts: &mut Vec<SchemaType>, enum_consumed: bool) -> ParseResult<()> {
    if let Some(c) = obj.get("const") {
      parts.push(SchemaType::literal(c.clone()));
    }
    if !enum_consumed && let Some(ev) = obj.get("enum") {
      let arr = ev.as_array().ok_or_else(|| err(&child_key(path, "enum"), "enum must be an array"))?;
      parts.push(SchemaType::enum_values(arr.iter().cloned()));
    }
    if let Some(v) = obj.get("anyOf") {
      parts.push(SchemaType::union(self.parse_schema_array(v, depth, path, "anyOf")?));
    }
    if let Some(v) = obj.get("oneOf") {
      parts.push(SchemaType::from(SchemaKind::OneOf { variants: self.parse_schema_array(v, depth, path, "oneOf")? }));
    }
    if let Some(v) = obj.get("allOf") {
      parts.push(SchemaType::all_of(self.parse_schema_array(v, depth, path, "allOf")?));
    }
    if let Some(v) = obj.get("not") {
      parts.push(SchemaType::not(*self.parse_schema(v, depth + 1, &child_key(path, "not"))?));
    }
    if let Some(if_val) = obj.get("if") {
      let if_s = *self.parse_schema(if_val, depth + 1, &child_key(path, "if"))?;
      let then_s = obj.get("then").map(|v| self.parse_schema(v, depth + 1, &child_key(path, "then")).map(|b| *b)).transpose()?;
      let else_s = obj.get("else").map(|v| self.parse_schema(v, depth + 1, &child_key(path, "else")).map(|b| *b)).transpose()?;
      parts.push(SchemaType::conditional(if_s, then_s, else_s));
    }
    if let Some(r) = obj.get("$ref") {
      parts.push(*parse_ref(r, path)?);
    }
    Ok(())
  }

  #[inline(never)]
  fn parse_wrappers(&mut self, obj: &ConfigObject, depth: usize, path: &str, mut schema: Box<SchemaType>) -> ParseResult {
    if let Some(pn) = obj.get("propertyNames") {
      let names = self.parse_schema(pn, depth + 1, &child_key(path, "propertyNames"))?;
      schema = Box::new(SchemaType::from(SchemaKind::PropertyNames { inner: schema, names }));
    }
    if let Some(up) = obj.get("unevaluatedProperties") {
      let policy = self.parse_obj_additional(up, depth + 1, &child_key(path, "unevaluatedProperties"))?;
      schema = Box::new(schema.unevaluated_properties(policy));
    }
    if let Some(ui) = obj.get("unevaluatedItems") {
      let policy = self.parse_tuple_rest(ui, depth + 1, &child_key(path, "unevaluatedItems"))?;
      schema = Box::new(schema.unevaluated_items(policy));
    }
    Ok(schema)
  }

  fn parse_typed(&mut self, ty: &str, obj: &ConfigObject, depth: usize, path: &str, fold_enum: bool, enum_consumed: &mut bool) -> ParseResult {
    match ty {
      "null" => Ok(Box::new(SchemaType::literal(ConfigValue::Null))),
      "boolean" => Ok(Box::new(SchemaType::boolean())),
      "integer" => self.parse_number_schema(obj, path, true),
      "number" => self.parse_number_schema(obj, path, false),
      "string" => self.parse_string_schema(obj, path, fold_enum, enum_consumed),
      "array" => self.parse_array_schema(obj, depth, path),
      "object" => self.parse_object_schema(obj, depth, path),
      other => Err(err(&child_key(path, "type"), format!("unsupported JSON Schema type \"{other}\""))),
    }
  }

  fn parse_number_schema(&self, obj: &ConfigObject, path: &str, integer: bool) -> ParseResult {
    let (min_v, max_v, emin_v, emax_v, mult_v) = (obj.get("minimum"), obj.get("maximum"), obj.get("exclusiveMinimum"), obj.get("exclusiveMaximum"), obj.get("multipleOf"));
    let min = min_v.map(|v| as_finite_f64(v, path, "minimum")).transpose()?;
    let max = max_v.map(|v| as_finite_f64(v, path, "maximum")).transpose()?;
    let exclusive_min = emin_v.map(|v| as_finite_f64(v, path, "exclusiveMinimum")).transpose()?;
    let exclusive_max = emax_v.map(|v| as_finite_f64(v, path, "exclusiveMaximum")).transpose()?;
    let multiple_of = mult_v
      .map(|v| {
        let m = as_finite_f64(v, path, "multipleOf")?;
        (m > 0.0).then_some(m).ok_or_else(|| err(&child_key(path, "multipleOf"), "multipleOf must be strictly positive"))
      })
      .transpose()?;

    if integer && [min_v, max_v, emin_v, emax_v, mult_v].into_iter().all(|o| o.is_none_or(|v| as_exact_i64(v).is_some())) {
      return Ok(Box::new(SchemaType::from(SchemaKind::Integer {
        min: min_v.and_then(as_exact_i64),
        max: max_v.and_then(as_exact_i64),
        exclusive_min: emin_v.and_then(as_exact_i64),
        exclusive_max: emax_v.and_then(as_exact_i64),
        multiple_of: mult_v.and_then(as_exact_i64),
      })));
    }
    Ok(Box::new(SchemaType::from(SchemaKind::Number { min, max, integer, exclusive_min, exclusive_max, multiple_of })))
  }

  fn parse_string_schema(&self, obj: &ConfigObject, path: &str, fold_enum: bool, enum_consumed: &mut bool) -> ParseResult {
    let min_len = obj.get("minLength").map(|v| as_usize(v, path, "minLength")).transpose()?;
    let max_len = obj.get("maxLength").map(|v| as_usize(v, path, "maxLength")).transpose()?;
    let format = obj
      .get("format")
      .map(|v| {
        let fp = child_key(path, "format");
        let name = v.as_str().ok_or_else(|| err(&fp, "format must be a string"))?;
        StringFormat::from_name(name).ok_or_else(|| err(&fp, format!("unsupported string format \"{name}\"")))
      })
      .transpose()?;
    let one_of = if fold_enum && let Some(ev) = obj.get("enum") {
      let arr = ev.as_array().ok_or_else(|| err(&child_key(path, "enum"), "enum must be an array"))?;
      if arr.iter().all(|v| v.as_str().is_some()) {
        *enum_consumed = true;
        Some(arr.iter().filter_map(|v| v.as_str().map(str::to_owned)).collect())
      } else {
        None
      }
    } else {
      None
    };
    Ok(Box::new(SchemaType::from(SchemaKind::String { min_len, max_len, one_of, format })))
  }

  fn parse_array_schema(&mut self, obj: &ConfigObject, depth: usize, path: &str) -> ParseResult {
    let min_items = obj.get("minItems").map(|v| as_usize(v, path, "minItems")).transpose()?;
    let max_items = obj.get("maxItems").map(|v| as_usize(v, path, "maxItems")).transpose()?;
    let unique_items = as_bool_kw(obj, path, "uniqueItems")?.unwrap_or(false);
    let contains = obj.get("contains").map(|v| self.parse_schema(v, depth + 1, &child_key(path, "contains"))).transpose()?;
    let min_contains = obj.get("minContains").map(|v| as_usize(v, path, "minContains")).transpose()?;
    let max_contains = obj.get("maxContains").map(|v| as_usize(v, path, "maxContains")).transpose()?;

    if let Some(pi) = obj.get("prefixItems") {
      let prefix_items = self.parse_schema_array(pi, depth, path, "prefixItems")?;
      let rest = match obj.get("items") {
        Some(iv) => self.parse_tuple_rest(iv, depth + 1, &child_key(path, "items"))?,
        None => TupleRest::Open,
      };
      return Ok(Box::new(SchemaType::from(SchemaKind::Tuple { prefix_items, rest, min_items, max_items, unique_items, contains, min_contains, max_contains })));
    }

    match obj.get("items") {
      Some(ConfigValue::Bool(false)) => {
        Ok(Box::new(SchemaType::from(SchemaKind::Tuple { prefix_items: Vec::new(), rest: TupleRest::Closed, min_items, max_items, unique_items, contains, min_contains, max_contains })))
      }
      Some(iv) => {
        let items = self.parse_schema(iv, depth + 1, &child_key(path, "items"))?;
        Ok(Box::new(SchemaType::from(SchemaKind::Array { items, max_items, min_items, unique_items, contains, min_contains, max_contains })))
      }
      None => Ok(Box::new(SchemaType::from(SchemaKind::Array { items: Box::new(any_schema()), max_items, min_items, unique_items, contains, min_contains, max_contains }))),
    }
  }

  fn parse_object_schema(&mut self, obj: &ConfigObject, depth: usize, path: &str) -> ParseResult {
    let min_properties = obj.get("minProperties").map(|v| as_usize(v, path, "minProperties")).transpose()?;
    let max_properties = obj.get("maxProperties").map(|v| as_usize(v, path, "maxProperties")).transpose()?;

    let additional = match obj.get("additionalProperties") {
      Some(av) => self.parse_obj_additional(av, depth + 1, &child_key(path, "additionalProperties"))?,
      None => ObjectAdditional::Open,
    };

    if obj.get("properties").is_none()
      && obj.get("required").is_none()
      && obj.get("dependentRequired").is_none()
      && let ObjectAdditional::Schema(values) = additional
    {
      return Ok(Box::new(SchemaType::from(SchemaKind::Map { values, min_properties, max_properties })));
    }

    let req_list = obj.get("required").map(|v| as_str_array(v, path, "required")).transpose()?.unwrap_or_default();
    let req_set: HashSet<&str> = req_list.iter().map(String::as_str).collect();

    let mut fields = BTreeMap::new();
    if let Some(props_val) = obj.get("properties") {
      let pp = child_key(path, "properties");
      let props_obj = props_val.as_object_ref().ok_or_else(|| err(&pp, "properties must be an object"))?;
      for (name, prop_val) in props_obj.as_slice() {
        let fp = child_key(&pp, name);
        let (default, description) = if let Some(po) = prop_val.as_object_ref() {
          let desc = po.get("description").map(|d| d.as_str().map(str::to_owned).ok_or_else(|| err(&child_key(&fp, "description"), "description must be a string"))).transpose()?;
          (po.get("default").cloned(), desc)
        } else {
          (None, None)
        };
        let schema = *self.parse_schema(prop_val, depth + 1, &fp)?;
        fields.insert(name.clone(), Field { schema, required: req_set.contains(name.as_str()), default, description });
      }
    }

    for req_key in &req_list {
      if !fields.contains_key(req_key) {
        self.enter(depth + 1, &child_key(path, req_key))?;
        let fallback = match &additional {
          ObjectAdditional::Open => any_schema(),
          ObjectAdditional::Closed => never_schema(),
          ObjectAdditional::Schema(s) => (**s).clone(),
        };
        fields.insert(req_key.clone(), Field::new(fallback, true));
      }
    }

    let mut dependent_required = BTreeMap::new();
    if let Some(dr_val) = obj.get("dependentRequired") {
      let dp = child_key(path, "dependentRequired");
      let dr_obj = dr_val.as_object_ref().ok_or_else(|| err(&dp, "dependentRequired must be an object"))?;
      for (trigger, reqs_val) in dr_obj.as_slice() {
        dependent_required.insert(trigger.clone(), as_str_array(reqs_val, &dp, trigger)?);
      }
    }

    Ok(Box::new(SchemaType::from(SchemaKind::Object { fields, additional, min_properties, max_properties, dependent_required })))
  }

  fn parse_obj_additional(&mut self, val: &ConfigValue, depth: usize, path: &str) -> ParseResult<ObjectAdditional> {
    match val {
      ConfigValue::Bool(true) => Ok(ObjectAdditional::Open),
      ConfigValue::Bool(false) => Ok(ObjectAdditional::Closed),
      ConfigValue::Object(_) => Ok(ObjectAdditional::Schema(self.parse_schema(val, depth, path)?)),
      other => Err(err(path, format!("expected boolean or schema object, got {}", other.kind()))),
    }
  }

  fn parse_tuple_rest(&mut self, val: &ConfigValue, depth: usize, path: &str) -> ParseResult<TupleRest> {
    match val {
      ConfigValue::Bool(true) => Ok(TupleRest::Open),
      ConfigValue::Bool(false) => Ok(TupleRest::Closed),
      ConfigValue::Object(_) => Ok(TupleRest::Schema(self.parse_schema(val, depth, path)?)),
      other => Err(err(path, format!("expected boolean or schema object, got {}", other.kind()))),
    }
  }

  fn parse_schema_array(&mut self, val: &ConfigValue, depth: usize, path: &str, kw: &str) -> ParseResult<Vec<SchemaType>> {
    let kp = child_key(path, kw);
    let arr = val.as_array().ok_or_else(|| err(&kp, format!("{kw} must be an array of schemas")))?;
    arr.iter().enumerate().map(|(i, item)| self.parse_schema(item, depth + 1, &child_idx(&kp, i)).map(|b| *b)).collect()
  }
}

fn has_any(obj: &ConfigObject, keys: &[&str]) -> bool {
  keys.iter().any(|k| obj.contains_key(k))
}

impl SchemaType {
  pub fn from_json_schema(value: &ConfigValue) -> Result<Self, SchemaError> {
    JsonSchemaParser { nodes: 0 }.parse_schema(value, 0, "$").map(|b| *b).map_err(|e| *e)
  }
}
