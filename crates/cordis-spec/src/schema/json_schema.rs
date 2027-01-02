use super::{Field, MAX_SCHEMA_DEPTH, MAX_SCHEMA_NODES, ObjectAdditional, SchemaError, SchemaErrorCode, SchemaKind, SchemaMeta, SchemaType, StringFormat, TupleRest};
use crate::value::{ConfigObject, ConfigValue, PathSegment, f64_as_exact_i64};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;

impl SchemaType {
  pub fn from_json_schema(value: &ConfigValue) -> Result<Self, SchemaError> {
    let mut imp =
      Importer { root: value, nodes: 0, path: Vec::new(), ptr: String::from("#"), anchors: HashMap::new(), resolved_defs: BTreeMap::new(), in_progress: HashSet::new(), needed_defs: HashSet::new() };
    imp.collect_anchors(value).map_err(|e| *e)?;
    let mut root_schema = *imp.import(value, 0).map_err(|e| *e)?;
    if !imp.resolved_defs.is_empty() {
      if let Err(msg) = check_unguarded_cycles(&imp.resolved_defs) {
        return Err(*make_err(SchemaErrorCode::InvalidSchema, Vec::new(), msg));
      }
      let root_meta = value.as_object_ref().map(|obj| imp.extract_meta(obj)).transpose().map_err(|e| *e)?.flatten();
      root_schema = SchemaType::defs(imp.resolved_defs, root_schema);
      if let Some(m) = root_meta {
        root_schema = root_schema.with_meta(*m);
      }
    }
    Ok(root_schema)
  }

  pub fn from_json_schema_str(json: &str) -> Result<Self, SchemaError> {
    let val = parse_json(json).map_err(|e| *e)?;
    Self::from_json_schema(&val)
  }
}

type ImportErr = Box<SchemaError>;
type ImportRes<T = Box<SchemaType>> = Result<T, ImportErr>;

const UNSUPPORTED_KEYWORDS: &[&str] = &[
  "pattern", "patternProperties", "propertyNames", "unevaluatedProperties", "unevaluatedItems", "additionalItems", "dependencies", "$dynamicRef", "$dynamicAnchor", "$recursiveRef",
  "$recursiveAnchor", "contentEncoding", "contentMediaType", "contentSchema",
];

fn make_err(code: SchemaErrorCode, segments: Vec<PathSegment>, message: impl Into<String>) -> ImportErr {
  let mut path = String::from("$");
  for seg in &segments {
    _ = match seg {
      PathSegment::Key(k) => write!(path, ".{k}"),
      PathSegment::Index(i) => write!(path, "[{i}]"),
    };
  }
  Box::new(SchemaError { code, path, segments, message: message.into() })
}

fn json_to_config_value(root: serde_json::Value) -> ImportRes<ConfigValue> {
  enum Frame {
    Array { iter: std::vec::IntoIter<serde_json::Value>, out: Vec<ConfigValue> },
    Object { iter: serde_json::map::IntoIter, out: Vec<(String, ConfigValue)>, cur_key: Option<String> },
  }
  let mut nodes = 0usize;
  let mut stack: Vec<Frame> = Vec::new();
  let mut cur = Some(root);
  loop {
    let val = if let Some(v) = cur.take() {
      if stack.len() >= MAX_SCHEMA_DEPTH {
        return Err(make_err(SchemaErrorCode::MaxDepthExceeded, Vec::new(), format!("JSON nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})")));
      }
      if nodes >= MAX_SCHEMA_NODES * 4 {
        return Err(make_err(SchemaErrorCode::MaxNodesExceeded, Vec::new(), format!("JSON node limit exceeded (limit: {})", MAX_SCHEMA_NODES * 4)));
      }
      nodes += 1;
      match v {
        serde_json::Value::Null => ConfigValue::Null,
        serde_json::Value::Bool(b) => ConfigValue::Bool(b),
        serde_json::Value::Number(n) => {
          if let Some(i) = n.as_i64() {
            ConfigValue::Int(i)
          } else if let Some(f) = n.as_f64().filter(|x| x.is_finite()) {
            ConfigValue::Float(f)
          } else {
            return Err(make_err(SchemaErrorCode::NonFiniteNumber, Vec::new(), format!("non-finite JSON number {n}")));
          }
        }
        serde_json::Value::String(s) => ConfigValue::String(s),
        serde_json::Value::Array(arr) => {
          let cap = arr.len();
          let mut iter = arr.into_iter();
          if let Some(first) = iter.next() {
            stack.push(Frame::Array { iter, out: Vec::with_capacity(cap) });
            cur = Some(first);
            continue;
          }
          ConfigValue::Array(Vec::new())
        }
        serde_json::Value::Object(map) => {
          let cap = map.len();
          let mut iter = map.into_iter();
          if let Some((k, first)) = iter.next() {
            stack.push(Frame::Object { iter, out: Vec::with_capacity(cap), cur_key: Some(k) });
            cur = Some(first);
            continue;
          }
          ConfigValue::Object(ConfigObject::new())
        }
      }
    } else {
      unreachable!()
    };
    let mut ready = val;
    loop {
      match stack.last_mut() {
        None => return Ok(ready),
        Some(Frame::Array { iter, out }) => {
          out.push(ready);
          if let Some(next) = iter.next() {
            cur = Some(next);
            break;
          }
          let Some(Frame::Array { out, .. }) = stack.pop() else { unreachable!() };
          ready = ConfigValue::Array(out);
        }
        Some(Frame::Object { iter, out, cur_key }) => {
          let k = cur_key.take().unwrap();
          out.push((k, ready));
          if let Some((nk, next)) = iter.next() {
            *cur_key = Some(nk);
            cur = Some(next);
            break;
          }
          let Some(Frame::Object { out, .. }) = stack.pop() else { unreachable!() };
          ready = ConfigValue::Object(ConfigObject::from_entries(out));
        }
      }
    }
  }
}

fn parse_json(input: &str) -> ImportRes<ConfigValue> {
  let raw: serde_json::Value = serde_json::from_str(input).map_err(|e| {
    let msg = e.to_string();
    let code = if msg.contains("recursion limit exceeded") {
      SchemaErrorCode::MaxDepthExceeded
    } else if msg.contains("number out of range") {
      SchemaErrorCode::NonFiniteNumber
    } else {
      SchemaErrorCode::InvalidSchema
    };
    make_err(code, Vec::new(), msg)
  })?;
  json_to_config_value(raw)
}

fn is_valid_anchor(name: &str) -> bool {
  let mut bytes = name.bytes();
  let Some(first) = bytes.next() else { return false };
  (first.is_ascii_alphabetic() || first == b'_') && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn append_ptr_token(out: &mut String, token: &str) {
  out.push('/');
  for ch in token.chars() {
    match ch {
      '~' => out.push_str("~0"),
      '/' => out.push_str("~1"),
      _ => out.push(ch),
    }
  }
}

fn push_ptr_token(base: &str, token: &str) -> String {
  let mut out = String::with_capacity(base.len() + 1 + token.len());
  out.push_str(base);
  append_ptr_token(&mut out, token);
  out
}

fn percent_decode(s: &str) -> Option<String> {
  if !s.contains('%') {
    return Some(s.to_owned());
  }
  let b = s.as_bytes();
  let mut out = Vec::with_capacity(b.len());
  let mut i = 0;
  while i < b.len() {
    if b[i] == b'%' {
      if i + 2 >= b.len() {
        return None;
      }
      let hi = (b[i + 1] as char).to_digit(16)?;
      let lo = (b[i + 2] as char).to_digit(16)?;
      out.push(((hi << 4) | lo) as u8);
      i += 3;
    } else {
      out.push(b[i]);
      i += 1;
    }
  }
  String::from_utf8(out).ok()
}

fn unescape_ptr_token(token: &str) -> Option<String> {
  if !token.contains('~') {
    return Some(token.to_owned());
  }
  let mut out = String::with_capacity(token.len());
  let mut chars = token.chars();
  while let Some(c) = chars.next() {
    if c == '~' {
      match chars.next()? {
        '0' => out.push('~'),
        '1' => out.push('/'),
        _ => return None,
      }
    } else {
      out.push(c);
    }
  }
  Some(out)
}

fn parse_array_index(token: &str) -> Option<usize> {
  if token == "0" {
    return Some(0);
  }
  if token.is_empty() || token.starts_with('0') || !token.bytes().all(|b| b.is_ascii_digit()) {
    return None;
  }
  token.parse::<usize>().ok()
}

fn resolve_json_pointer<'a>(root: &'a ConfigValue, pointer: &str) -> Option<(&'a ConfigValue, String)> {
  if pointer == "#" {
    return Some((root, "#".to_owned()));
  }
  let rest = pointer.strip_prefix("#/")?;
  let decoded = percent_decode(rest)?;
  let mut cur = root;
  let mut canonical = String::from("#");
  for raw_tok in decoded.split('/') {
    let tok = unescape_ptr_token(raw_tok)?;
    cur = match cur {
      ConfigValue::Object(obj) => obj.get(&tok)?,
      ConfigValue::Array(arr) => arr.get(parse_array_index(&tok)?)?,
      _ => return None,
    };
    canonical = push_ptr_token(&canonical, &tok);
  }
  Some((cur, canonical))
}

struct Importer<'a> {
  root: &'a ConfigValue,
  nodes: usize,
  path: Vec<PathSegment>,
  ptr: String,
  anchors: HashMap<String, String>,
  resolved_defs: BTreeMap<String, SchemaType>,
  in_progress: HashSet<String>,
  needed_defs: HashSet<String>,
}

impl<'a> Importer<'a> {
  fn err(&self, code: SchemaErrorCode, msg: impl Into<String>) -> ImportErr {
    make_err(code, self.path.clone(), msg)
  }
  fn with_key<T>(&mut self, key: &str, f: impl FnOnce(&mut Self) -> ImportRes<T>) -> ImportRes<T> {
    self.path.push(PathSegment::Key(key.to_owned()));
    let r = f(self);
    self.path.pop();
    r
  }
  fn with_idx<T>(&mut self, idx: usize, f: impl FnOnce(&mut Self) -> ImportRes<T>) -> ImportRes<T> {
    self.path.push(PathSegment::Index(idx));
    let r = f(self);
    self.path.pop();
    r
  }
  #[inline(never)]
  fn collect_anchors(&mut self, root: &'a ConfigValue) -> ImportRes<()> {
    let mut visited = 0usize;
    let mut stack: Vec<(&'a ConfigValue, String, usize)> = vec![(root, String::from("#"), 0)];
    while let Some((value, ptr, depth)) = stack.pop() {
      if depth >= MAX_SCHEMA_DEPTH || visited >= MAX_SCHEMA_NODES * 4 {
        continue;
      }
      visited += 1;
      let Some(obj) = value.as_object_ref() else {
        continue;
      };
      if let Some(av) = obj.get("$anchor") {
        let Some(name) = av.as_str() else {
          return Err(self.err(SchemaErrorCode::InvalidSchema, "$anchor must be a string"));
        };
        if !is_valid_anchor(name) {
          return Err(self.err(SchemaErrorCode::InvalidSchema, format!("invalid $anchor name {name:?}")));
        }
        if self.anchors.insert(name.to_owned(), ptr.clone()).is_some() {
          return Err(self.err(SchemaErrorCode::InvalidSchema, format!("duplicate $anchor {name:?}")));
        }
      }
      for map_kw in ["$defs", "definitions", "properties", "dependentSchemas"] {
        if let Some(mobj) = obj.get(map_kw).and_then(ConfigValue::as_object_ref) {
          let base = push_ptr_token(&ptr, map_kw);
          for (k, v) in mobj.as_slice() {
            stack.push((v, push_ptr_token(&base, k), depth + 1));
          }
        }
      }
      for arr_kw in ["anyOf", "oneOf", "allOf", "prefixItems"] {
        if let Some(arr) = obj.get(arr_kw).and_then(ConfigValue::as_array) {
          let base = push_ptr_token(&ptr, arr_kw);
          for (i, v) in arr.iter().enumerate() {
            stack.push((v, push_ptr_token(&base, &i.to_string()), depth + 1));
          }
        }
      }
      for sub_kw in ["additionalProperties", "items", "contains", "not", "if", "then", "else"] {
        if let Some(sub) = obj.get(sub_kw) {
          stack.push((sub, push_ptr_token(&ptr, sub_kw), depth + 1));
        }
      }
    }
    Ok(())
  }
  fn opt_usize(&self, obj: &ConfigObject, key: &str) -> ImportRes<Option<usize>> {
    let Some(v) = obj.get(key) else { return Ok(None) };
    let n = match *v {
      ConfigValue::Int(i) if i >= 0 => usize::try_from(i).ok(),
      ConfigValue::Float(f) => f64_as_exact_i64(f).filter(|&i| i >= 0).and_then(|i| usize::try_from(i).ok()),
      _ => None,
    };
    n.map(Some).ok_or_else(|| self.err(SchemaErrorCode::InvalidSchema, format!("{key} must be a non-negative integer")))
  }
  fn opt_f64(&self, obj: &ConfigObject, key: &str) -> ImportRes<Option<f64>> {
    let Some(v) = obj.get(key) else { return Ok(None) };
    let f = v.as_f64().filter(|x| x.is_finite()).ok_or_else(|| self.err(SchemaErrorCode::InvalidSchema, format!("{key} must be a finite number")))?;
    Ok(Some(f))
  }
  fn opt_i64_bound(&self, obj: &ConfigObject, key: &str, round_up: bool) -> ImportRes<Option<i64>> {
    let Some(v) = obj.get(key) else { return Ok(None) };
    match *v {
      ConfigValue::Int(i) => Ok(Some(i)),
      ConfigValue::Float(f) if f.is_finite() => {
        if let Some(i) = f64_as_exact_i64(f) {
          return Ok(Some(i));
        }
        let rounded = if round_up { f.ceil() } else { f.floor() };
        f64_as_exact_i64(rounded).map(Some).ok_or_else(|| self.err(SchemaErrorCode::InvalidSchema, format!("{key} is out of i64 range")))
      }
      _ => Err(self.err(SchemaErrorCode::InvalidSchema, format!("{key} must be a finite number"))),
    }
  }
  fn opt_bool(&self, obj: &ConfigObject, key: &str) -> ImportRes<Option<bool>> {
    match obj.get(key) {
      None => Ok(None),
      Some(ConfigValue::Bool(b)) => Ok(Some(*b)),
      Some(_) => Err(self.err(SchemaErrorCode::InvalidSchema, format!("{key} must be a boolean"))),
    }
  }
  fn opt_str<'b>(&self, obj: &'b ConfigObject, key: &str) -> ImportRes<Option<&'b str>> {
    match obj.get(key) {
      None => Ok(None),
      Some(ConfigValue::String(s)) => Ok(Some(s.as_str())),
      Some(_) => Err(self.err(SchemaErrorCode::InvalidSchema, format!("{key} must be a string"))),
    }
  }
  #[inline(never)]
  fn check_unsupported_keywords(&self, obj: &ConfigObject) -> ImportRes<()> {
    for &kw in UNSUPPORTED_KEYWORDS {
      if obj.contains_key(kw) {
        return Err(self.err(SchemaErrorCode::InvalidSchema, format!("unsupported JSON Schema keyword {kw:?}")));
      }
    }
    if let Some(id) = obj.get("$id")
      && !matches!(id, ConfigValue::String(_))
    {
      return Err(self.err(SchemaErrorCode::InvalidSchema, "$id must be a string"));
    }
    Ok(())
  }
  fn import(&mut self, value: &ConfigValue, depth: usize) -> ImportRes {
    if depth >= MAX_SCHEMA_DEPTH {
      return Err(self.err(SchemaErrorCode::MaxDepthExceeded, format!("JSON Schema nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})")));
    }
    if self.nodes >= MAX_SCHEMA_NODES {
      return Err(self.err(SchemaErrorCode::MaxNodesExceeded, format!("JSON Schema node limit exceeded (limit: {MAX_SCHEMA_NODES})")));
    }
    if self.resolved_defs.contains_key(&self.ptr) {
      return Ok(Box::new(SchemaType::ref_def(self.ptr.clone())));
    }
    self.nodes += 1;
    self.in_progress.insert(self.ptr.clone());
    let imported = match value {
      ConfigValue::Bool(true) => Ok(Box::new(SchemaType::any())),
      ConfigValue::Bool(false) => Ok(Box::new(SchemaType::never())),
      ConfigValue::Object(obj) => self.import_object_schema(obj, depth),
      other => Err(self.err(SchemaErrorCode::InvalidSchema, format!("JSON Schema must be a boolean or object, got {}", other.kind()))),
    };
    self.in_progress.remove(&self.ptr);
    let schema = imported?;
    if self.needed_defs.remove(&self.ptr) {
      let key = self.ptr.clone();
      self.resolved_defs.insert(key.clone(), *schema);
      return Ok(Box::new(SchemaType::ref_def(key)));
    }
    Ok(schema)
  }
  fn import_object_schema(&mut self, obj: &ConfigObject, depth: usize) -> ImportRes {
    self.check_unsupported_keywords(obj)?;
    if obj.contains_key("$defs") || obj.contains_key("definitions") {
      self.import_defs(obj, depth)?;
    }
    self.import_object_body(obj, depth)
  }
  #[inline(never)]
  fn import_defs(&mut self, obj: &ConfigObject, depth: usize) -> ImportRes<()> {
    for dk in ["$defs", "definitions"] {
      if let Some(dv) = obj.get(dk) {
        let Some(dobj) = dv.as_object_ref() else {
          return Err(self.err(SchemaErrorCode::InvalidSchema, format!("{dk} must be an object")));
        };
        let ptr_before_dk = self.ptr.len();
        append_ptr_token(&mut self.ptr, dk);
        self.path.push(PathSegment::Key(dk.to_owned()));
        for (name, ds) in dobj.as_slice() {
          let ptr_before_name = self.ptr.len();
          append_ptr_token(&mut self.ptr, name);
          if self.resolved_defs.contains_key(&self.ptr) || self.in_progress.contains(&self.ptr) {
            self.ptr.truncate(ptr_before_name);
            continue;
          }
          self.path.push(PathSegment::Key(name.clone()));
          let imported = self.import(ds, depth + 1);
          self.path.pop();
          match imported {
            Ok(s) => {
              if !self.resolved_defs.contains_key(&self.ptr) {
                self.resolved_defs.insert(self.ptr.clone(), *s);
              }
              self.ptr.truncate(ptr_before_name);
            }
            Err(e) => {
              self.ptr.truncate(ptr_before_dk);
              self.path.pop();
              return Err(e);
            }
          }
        }
        self.ptr.truncate(ptr_before_dk);
        self.path.pop();
      }
    }
    Ok(())
  }
  #[inline(never)]
  fn resolve_local_ref(&mut self, r: &str, depth: usize) -> ImportRes {
    let (target_val, canon_ptr) = if r == "#" {
      (self.root, "#".to_owned())
    } else if r.starts_with("#/") {
      resolve_json_pointer(self.root, r).ok_or_else(|| self.err(SchemaErrorCode::UnresolvedRef, format!("unresolved $ref {r:?}")))?
    } else if let Some(anchor) = r.strip_prefix('#') {
      if anchor.is_empty() {
        return Err(self.err(SchemaErrorCode::UnresolvedRef, format!("unresolved $ref {r:?}")));
      }
      let target_ptr = self.anchors.get(anchor).cloned().ok_or_else(|| self.err(SchemaErrorCode::UnresolvedRef, format!("unresolved $ref {r:?}")))?;
      resolve_json_pointer(self.root, &target_ptr).ok_or_else(|| self.err(SchemaErrorCode::UnresolvedRef, format!("unresolved $ref {r:?}")))?
    } else {
      return Err(self.err(SchemaErrorCode::UnresolvedRef, format!("unsupported or external $ref {r:?}")));
    };
    if self.resolved_defs.contains_key(&canon_ptr) {
      return Ok(Box::new(SchemaType::ref_def(canon_ptr)));
    }
    if self.in_progress.contains(&canon_ptr) {
      self.needed_defs.insert(canon_ptr.clone());
      return Ok(Box::new(SchemaType::ref_def(canon_ptr)));
    }
    let saved_ptr = std::mem::replace(&mut self.ptr, canon_ptr.clone());
    let imported = self.import(target_val, depth + 1);
    self.ptr = saved_ptr;
    let imported = imported?;
    if !self.resolved_defs.contains_key(&canon_ptr) {
      self.resolved_defs.insert(canon_ptr.clone(), *imported);
    }
    Ok(Box::new(SchemaType::ref_def(canon_ptr)))
  }
  #[inline(never)]
  fn extract_meta(&self, obj: &ConfigObject) -> ImportRes<Option<Box<SchemaMeta>>> {
    if !["title", "description", "default", "examples", "deprecated", "readOnly", "writeOnly"].iter().any(|k| obj.contains_key(k)) {
      return Ok(None);
    }
    let meta = SchemaMeta {
      title: self.opt_str(obj, "title")?.map(str::to_owned),
      description: self.opt_str(obj, "description")?.map(str::to_owned),
      default: obj.get("default").cloned(),
      examples: match obj.get("examples") {
        None => None,
        Some(ConfigValue::Array(arr)) => Some(arr.clone()),
        Some(_) => return Err(self.err(SchemaErrorCode::InvalidSchema, "examples must be an array")),
      },
      deprecated: self.opt_bool(obj, "deprecated")?,
      read_only: self.opt_bool(obj, "readOnly")?,
      write_only: self.opt_bool(obj, "writeOnly")?,
    };
    Ok((!meta.is_empty()).then(|| Box::new(meta)))
  }
  #[inline(never)]
  fn import_combinators(&mut self, obj: &ConfigObject, depth: usize, parts: &mut Vec<SchemaType>) -> ImportRes<()> {
    for (kw, ctor) in [
      ("anyOf", SchemaType::union as fn(Vec<SchemaType>) -> SchemaType),
      ("oneOf", SchemaType::one_of_schemas as fn(Vec<SchemaType>) -> SchemaType),
      ("allOf", SchemaType::all_of as fn(Vec<SchemaType>) -> SchemaType),
    ] {
      if let Some(v) = obj.get(kw) {
        let Some(arr) = v.as_array() else {
          return Err(self.err(SchemaErrorCode::InvalidSchema, format!("{kw} must be an array")));
        };
        if arr.is_empty() {
          return Err(self.err(SchemaErrorCode::InvalidSchema, format!("{kw} must not be empty")));
        }
        let ptr_before_kw = self.ptr.len();
        append_ptr_token(&mut self.ptr, kw);
        let mut variants = Vec::with_capacity(arr.len());
        self.path.push(PathSegment::Key(kw.to_owned()));
        for (i, s) in arr.iter().enumerate() {
          let ptr_before_idx = self.ptr.len();
          _ = write!(self.ptr, "/{i}");
          self.path.push(PathSegment::Index(i));
          let res = self.import(s, depth + 1);
          self.path.pop();
          self.ptr.truncate(ptr_before_idx);
          match res {
            Ok(v) => variants.push(*v),
            Err(e) => {
              self.ptr.truncate(ptr_before_kw);
              self.path.pop();
              return Err(e);
            }
          }
        }
        self.ptr.truncate(ptr_before_kw);
        self.path.pop();
        parts.push(ctor(variants));
      }
    }
    if let Some(nv) = obj.get("not") {
      let inner = self.import_at_key("not", nv, depth + 1)?;
      parts.push(if matches!(inner.kind(), SchemaKind::Any) && inner.meta().is_none() { SchemaType::never() } else { SchemaType::not(*inner) });
    }
    if let Some(iv) = obj.get("if") {
      let if_s = *self.import_at_key("if", iv, depth + 1)?;
      let then_s = obj.get("then").map(|tv| self.import_at_key("then", tv, depth + 1).map(|b| *b)).transpose()?;
      let else_s = obj.get("else").map(|ev| self.import_at_key("else", ev, depth + 1).map(|b| *b)).transpose()?;
      parts.push(SchemaType::conditional(if_s, then_s, else_s));
    }
    Ok(())
  }
  #[inline(never)]
  fn push_res(parts: &mut Vec<SchemaType>, res: ImportRes) -> ImportRes<()> {
    parts.push(*res?);
    Ok(())
  }
  #[inline(never)]
  fn push_guarded(parts: &mut Vec<SchemaType>, guard: fn() -> SchemaType, res: ImportRes) -> ImportRes<()> {
    parts.push(SchemaType::conditional(guard(), Some(*res?), None));
    Ok(())
  }
  #[inline(never)]
  fn finish_object_body(mut parts: Vec<SchemaType>, meta: Option<Box<SchemaMeta>>) -> Box<SchemaType> {
    let mut schema = match parts.len() {
      0 => SchemaType::any(),
      1 => parts.pop().unwrap(),
      _ => SchemaType::all_of(parts),
    };
    if let Some(m) = meta {
      schema = schema.with_meta(*m);
    }
    Box::new(schema)
  }
  #[inline(never)]
  fn import_type_array(&mut self, tys: &[ConfigValue], obj: &ConfigObject, depth: usize) -> ImportRes {
    if tys.is_empty() {
      return Err(self.err(SchemaErrorCode::InvalidSchema, "type array must not be empty"));
    }
    let mut variants = Vec::with_capacity(tys.len());
    for (i, tv) in tys.iter().enumerate() {
      let Some(ty) = tv.as_str() else {
        return self.with_key("type", |t| t.with_idx(i, |t2| Err(t2.err(SchemaErrorCode::InvalidSchema, "type array entry must be a string"))));
      };
      Self::push_res(&mut variants, self.import_typed(ty, obj, depth, None))?;
    }
    Ok(Box::new(if variants.len() == 1 { variants.pop().unwrap() } else { SchemaType::union(variants) }))
  }
  fn import_object_body(&mut self, obj: &ConfigObject, depth: usize) -> ImportRes {
    let meta = self.extract_meta(obj)?;
    let mut parts: Vec<SchemaType> = Vec::new();
    if let Some(rv) = obj.get("$ref") {
      let r = rv.as_str().ok_or_else(|| self.err(SchemaErrorCode::InvalidSchema, "$ref must be a string"))?;
      Self::push_res(&mut parts, self.resolve_local_ref(r, depth))?;
    }
    if let Some(cv) = obj.get("const") {
      Self::push_res(&mut parts, Ok(Box::new(SchemaType::literal(cv.clone()))))?;
    }
    let mut consumed_str_enum = false;
    match obj.get("type") {
      Some(ConfigValue::String(ty)) => {
        Self::push_res(&mut parts, self.import_typed(ty, obj, depth, Some(&mut consumed_str_enum)))?;
      }
      Some(ConfigValue::Array(tys)) => {
        Self::push_res(&mut parts, self.import_type_array(tys, obj, depth))?;
      }
      Some(_) => return Err(self.err(SchemaErrorCode::InvalidSchema, "type must be a string or array of strings")),
      None => {
        if has_object_kw(obj) {
          Self::push_guarded(&mut parts, guard_object, self.import_object_kind(obj, depth))?;
        }
        if has_array_kw(obj) {
          Self::push_guarded(&mut parts, guard_array, self.import_array_kind(obj, depth))?;
        }
        if has_string_kw(obj) {
          Self::push_guarded(&mut parts, SchemaType::string, self.import_string_kind(obj, None))?;
        }
        if has_number_kw(obj) {
          Self::push_guarded(&mut parts, SchemaType::number, self.import_number_kind(obj))?;
        }
      }
    }
    if !consumed_str_enum && let Some(ev) = obj.get("enum") {
      let Some(arr) = ev.as_array() else {
        return Err(self.err(SchemaErrorCode::InvalidSchema, "enum must be an array"));
      };
      Self::push_res(&mut parts, Ok(Box::new(SchemaType::enum_values(arr.to_vec()))))?;
    }
    if ["anyOf", "oneOf", "allOf", "not", "if"].iter().any(|k| obj.contains_key(k)) {
      self.import_combinators(obj, depth, &mut parts)?;
    }
    Ok(Self::finish_object_body(parts, meta))
  }
  fn import_at_key(&mut self, key: &str, v: &ConfigValue, depth: usize) -> ImportRes {
    let ptr_len = self.ptr.len();
    append_ptr_token(&mut self.ptr, key);
    self.path.push(PathSegment::Key(key.to_owned()));
    let r = self.import(v, depth);
    self.path.pop();
    self.ptr.truncate(ptr_len);
    r
  }
  fn import_typed(&mut self, ty: &str, obj: &ConfigObject, depth: usize, consumed_str_enum: Option<&mut bool>) -> ImportRes {
    match ty {
      "null" => Ok(Box::new(SchemaType::null())),
      "boolean" => Ok(Box::new(SchemaType::boolean())),
      "integer" => self.import_integer_kind(obj),
      "number" => self.import_number_kind(obj),
      "string" => self.import_string_kind(obj, consumed_str_enum),
      "array" => self.import_array_kind(obj, depth),
      "object" => self.import_object_kind(obj, depth),
      other => Err(self.err(SchemaErrorCode::InvalidSchema, format!("unknown JSON Schema type {other:?}"))),
    }
  }
  #[inline(never)]
  fn import_integer_kind(&self, obj: &ConfigObject) -> ImportRes {
    let min = self.opt_i64_bound(obj, "minimum", true)?;
    let max = self.opt_i64_bound(obj, "maximum", false)?;
    let exclusive_min = self.opt_i64_bound(obj, "exclusiveMinimum", false)?;
    let exclusive_max = self.opt_i64_bound(obj, "exclusiveMaximum", true)?;
    let multiple_of = match obj.get("multipleOf") {
      None => None,
      Some(ConfigValue::Int(i)) if *i > 0 => Some(*i),
      Some(ConfigValue::Float(f)) if f64_as_exact_i64(*f).is_some_and(|i| i > 0) => f64_as_exact_i64(*f),
      Some(_) => return Err(self.err(SchemaErrorCode::InvalidSchema, "multipleOf for integer must be a positive integer")),
    };
    Ok(Box::new(SchemaType::from(SchemaKind::Integer { min, max, exclusive_min, exclusive_max, multiple_of })))
  }
  #[inline(never)]
  fn import_number_kind(&self, obj: &ConfigObject) -> ImportRes {
    let min = self.opt_f64(obj, "minimum")?;
    let max = self.opt_f64(obj, "maximum")?;
    let exclusive_min = self.opt_f64(obj, "exclusiveMinimum")?;
    let exclusive_max = self.opt_f64(obj, "exclusiveMaximum")?;
    let multiple_of = self.opt_f64(obj, "multipleOf")?;
    if multiple_of.is_some_and(|m| m <= 0.0) {
      return Err(self.err(SchemaErrorCode::InvalidSchema, "multipleOf must be greater than 0"));
    }
    Ok(Box::new(SchemaType::from(SchemaKind::Number { min, max, exclusive_min, exclusive_max, multiple_of })))
  }
  #[inline(never)]
  fn import_string_kind(&self, obj: &ConfigObject, consumed_str_enum: Option<&mut bool>) -> ImportRes {
    let min_len = self.opt_usize(obj, "minLength")?;
    let max_len = self.opt_usize(obj, "maxLength")?;
    let format = match self.opt_str(obj, "format")? {
      None => None,
      Some(name) => Some(StringFormat::from_name(name).ok_or_else(|| self.err(SchemaErrorCode::InvalidSchema, format!("unsupported JSON Schema format {name:?}")))?),
    };
    let one_of = if let Some(consumed) = consumed_str_enum
      && let Some(ConfigValue::Array(arr)) = obj.get("enum")
      && arr.iter().all(|v| matches!(v, ConfigValue::String(_)))
    {
      *consumed = true;
      Some(arr.iter().filter_map(|v| v.as_str().map(str::to_owned)).collect())
    } else {
      None
    };
    Ok(Box::new(SchemaType::from(SchemaKind::String { min_len, max_len, one_of, format, starts_with: None, ends_with: None, contains: None, trim: false, case: None })))
  }
  #[inline(never)]
  fn box_kind(kind: SchemaKind) -> Box<SchemaType> {
    Box::new(SchemaType::from(kind))
  }
  #[inline(never)]
  fn import_array_kind(&mut self, obj: &ConfigObject, depth: usize) -> ImportRes {
    let min_items = self.opt_usize(obj, "minItems")?;
    let max_items = self.opt_usize(obj, "maxItems")?;
    let unique_items = self.opt_bool(obj, "uniqueItems")?.unwrap_or(false);
    let contains = obj.get("contains").map(|cv| self.import_at_key("contains", cv, depth + 1)).transpose()?;
    let min_contains = self.opt_usize(obj, "minContains")?;
    let max_contains = self.opt_usize(obj, "maxContains")?;
    if let Some(pv) = obj.get("prefixItems") {
      let Some(arr) = pv.as_array() else {
        return Err(self.err(SchemaErrorCode::InvalidSchema, "prefixItems must be an array"));
      };
      let ptr_before_kw = self.ptr.len();
      append_ptr_token(&mut self.ptr, "prefixItems");
      let mut prefix_items = Vec::with_capacity(arr.len());
      self.path.push(PathSegment::Key("prefixItems".to_owned()));
      for (i, s) in arr.iter().enumerate() {
        let ptr_before_idx = self.ptr.len();
        _ = write!(self.ptr, "/{i}");
        self.path.push(PathSegment::Index(i));
        let res = self.import(s, depth + 1);
        self.path.pop();
        self.ptr.truncate(ptr_before_idx);
        match res {
          Ok(v) => prefix_items.push(*v),
          Err(e) => {
            self.ptr.truncate(ptr_before_kw);
            self.path.pop();
            return Err(e);
          }
        }
      }
      self.ptr.truncate(ptr_before_kw);
      self.path.pop();
      let rest = match obj.get("items") {
        None | Some(ConfigValue::Bool(true)) => TupleRest::Open,
        Some(ConfigValue::Bool(false)) => TupleRest::Closed,
        Some(iv) => TupleRest::Schema(self.import_at_key("items", iv, depth + 1)?),
      };
      return Ok(Self::box_kind(SchemaKind::Tuple { prefix_items, rest, min_items, max_items, unique_items, contains, min_contains, max_contains }));
    }
    if matches!(obj.get("items"), Some(ConfigValue::Bool(false))) {
      return Ok(Self::box_kind(SchemaKind::Tuple { prefix_items: Vec::new(), rest: TupleRest::Closed, min_items, max_items, unique_items, contains, min_contains, max_contains }));
    }
    let items = match obj.get("items") {
      None | Some(ConfigValue::Bool(true)) => Box::new(SchemaType::any()),
      Some(iv) => self.import_at_key("items", iv, depth + 1)?,
    };
    Ok(Self::box_kind(SchemaKind::Array { items, min_items, max_items, unique_items, contains, min_contains, max_contains }))
  }
  #[inline(never)]
  fn import_object_kind(&mut self, obj: &ConfigObject, depth: usize) -> ImportRes {
    let min_properties = self.opt_usize(obj, "minProperties")?;
    let max_properties = self.opt_usize(obj, "maxProperties")?;
    let mut req_set = HashSet::new();
    let mut req_list = Vec::new();
    if let Some(rv) = obj.get("required") {
      let Some(arr) = rv.as_array() else {
        return Err(self.err(SchemaErrorCode::InvalidSchema, "required must be an array"));
      };
      for (i, item) in arr.iter().enumerate() {
        let Some(s) = item.as_str() else {
          return self.with_key("required", |t| t.with_idx(i, |t2| Err(t2.err(SchemaErrorCode::InvalidSchema, "required entry must be a string"))));
        };
        if req_set.insert(s.to_owned()) {
          req_list.push(s.to_owned());
        }
      }
    }
    let mut fields = BTreeMap::new();
    if let Some(pv) = obj.get("properties") {
      let Some(pobj) = pv.as_object_ref() else {
        return Err(self.err(SchemaErrorCode::InvalidSchema, "properties must be an object"));
      };
      let ptr_before_props = self.ptr.len();
      append_ptr_token(&mut self.ptr, "properties");
      self.path.push(PathSegment::Key("properties".to_owned()));
      for (k, prop_val) in pobj.as_slice() {
        let schema = match self.import_at_key(k, prop_val, depth + 1) {
          Ok(s) => *s,
          Err(e) => {
            self.ptr.truncate(ptr_before_props);
            self.path.pop();
            return Err(e);
          }
        };
        let mut field = Field::new(schema, req_set.contains(k.as_str()));
        if let Some(po) = prop_val.as_object_ref() {
          if let Some(def) = po.get("default") {
            field.default = Some(def.clone());
          }
          if let Some(ConfigValue::String(desc)) = po.get("description") {
            field.description = Some(desc.clone());
          }
        }
        fields.insert(k.clone(), field);
      }
      self.ptr.truncate(ptr_before_props);
      self.path.pop();
    }
    let additional = match obj.get("additionalProperties") {
      None | Some(ConfigValue::Bool(true)) => ObjectAdditional::Open,
      Some(ConfigValue::Bool(false)) => ObjectAdditional::Closed,
      Some(av) => ObjectAdditional::Schema(self.import_at_key("additionalProperties", av, depth + 1)?),
    };
    let unlisted_req: Vec<String> = req_list.into_iter().filter(|k| !fields.contains_key(k)).collect();
    let mut req_companion = None;
    if !unlisted_req.is_empty() {
      if matches!(additional, ObjectAdditional::Open) {
        for req_key in unlisted_req {
          fields.insert(req_key, Field::new(SchemaType::any(), true));
        }
      } else {
        let req_fields: BTreeMap<String, Field> = unlisted_req.into_iter().map(|k| (k, Field::new(SchemaType::any(), true))).collect();
        req_companion = Some(SchemaType::from(SchemaKind::Object {
          fields: req_fields,
          additional: ObjectAdditional::Open,
          min_properties: None,
          max_properties: None,
          dependent_required: BTreeMap::new(),
          dependent_schemas: BTreeMap::new(),
        }));
      }
    }
    let mut dependent_required = BTreeMap::new();
    if let Some(drv) = obj.get("dependentRequired") {
      let Some(drobj) = drv.as_object_ref() else {
        return Err(self.err(SchemaErrorCode::InvalidSchema, "dependentRequired must be an object"));
      };
      for (k, v) in drobj.as_slice() {
        let Some(arr) = v.as_array() else {
          return Err(self.err(SchemaErrorCode::InvalidSchema, format!("dependentRequired.{k} must be an array")));
        };
        let mut reqs = Vec::with_capacity(arr.len());
        for item in arr {
          let Some(s) = item.as_str() else {
            return Err(self.err(SchemaErrorCode::InvalidSchema, format!("dependentRequired.{k} entries must be strings")));
          };
          reqs.push(s.to_owned());
        }
        dependent_required.insert(k.clone(), reqs);
      }
    }
    let mut dependent_schemas = BTreeMap::new();
    if let Some(dsv) = obj.get("dependentSchemas") {
      let Some(dsobj) = dsv.as_object_ref() else {
        return Err(self.err(SchemaErrorCode::InvalidSchema, "dependentSchemas must be an object"));
      };
      let ptr_before_deps = self.ptr.len();
      append_ptr_token(&mut self.ptr, "dependentSchemas");
      self.path.push(PathSegment::Key("dependentSchemas".to_owned()));
      for (k, v) in dsobj.as_slice() {
        let s = match self.import_at_key(k, v, depth + 1) {
          Ok(s) => *s,
          Err(e) => {
            self.ptr.truncate(ptr_before_deps);
            self.path.pop();
            return Err(e);
          }
        };
        dependent_schemas.insert(k.clone(), s);
      }
      self.ptr.truncate(ptr_before_deps);
      self.path.pop();
    }
    let main_schema = if fields.is_empty()
      && dependent_required.is_empty()
      && dependent_schemas.is_empty()
      && let ObjectAdditional::Schema(values) = additional
    {
      SchemaType::from(SchemaKind::Map { values, min_properties, max_properties })
    } else {
      SchemaType::from(SchemaKind::Object { fields, additional, min_properties, max_properties, dependent_required, dependent_schemas })
    };
    Ok(Box::new(match req_companion {
      Some(comp) => SchemaType::all_of(vec![main_schema, comp]),
      None => main_schema,
    }))
  }
}

fn guard_object() -> SchemaType {
  SchemaType::object().lenient().build()
}
fn guard_array() -> SchemaType {
  SchemaType::tuple(Vec::new()).open().build()
}

fn has_object_kw(obj: &ConfigObject) -> bool {
  ["properties", "required", "additionalProperties", "minProperties", "maxProperties", "dependentRequired", "dependentSchemas"].iter().any(|k| obj.contains_key(k))
}
fn has_array_kw(obj: &ConfigObject) -> bool {
  ["items", "prefixItems", "minItems", "maxItems", "uniqueItems", "contains", "minContains", "maxContains"].iter().any(|k| obj.contains_key(k))
}
fn has_string_kw(obj: &ConfigObject) -> bool {
  ["minLength", "maxLength", "format"].iter().any(|k| obj.contains_key(k))
}
fn has_number_kw(obj: &ConfigObject) -> bool {
  ["minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf"].iter().any(|k| obj.contains_key(k))
}

fn collect_unguarded_refs<'a>(schema: &'a SchemaType, out: &mut Vec<&'a str>) {
  match schema.kind() {
    SchemaKind::Ref(name) => out.push(name.as_str()),
    SchemaKind::Object { dependent_schemas, .. } => {
      dependent_schemas.values().for_each(|ds| collect_unguarded_refs(ds, out));
    }
    SchemaKind::Union { variants } | SchemaKind::OneOf { variants } | SchemaKind::AllOf { variants } | SchemaKind::DiscriminatedUnion { variants, .. } => {
      variants.iter().for_each(|v| collect_unguarded_refs(v, out));
    }
    SchemaKind::Optional { inner } | SchemaKind::Not { inner } => collect_unguarded_refs(inner, out),
    SchemaKind::Conditional { if_schema, then_schema, else_schema } => {
      collect_unguarded_refs(if_schema, out);
      if let Some(t) = then_schema {
        collect_unguarded_refs(t, out);
      }
      if let Some(e) = else_schema {
        collect_unguarded_refs(e, out);
      }
    }
    SchemaKind::Defs { root, .. } => collect_unguarded_refs(root, out),
    SchemaKind::Pipe { from, to } => {
      collect_unguarded_refs(from, out);
      collect_unguarded_refs(to, out);
    }
    _ => {}
  }
}

fn check_unguarded_cycles(defs: &BTreeMap<String, SchemaType>) -> Result<(), String> {
  // 0 = unvisited, 1 = visiting, 2 = done
  let mut state: BTreeMap<&str, u8> = BTreeMap::new();
  let mut refs = Vec::new();
  for start in defs.keys() {
    if state.get(start.as_str()).copied().unwrap_or(0) != 0 {
      continue;
    }
    let mut stack: Vec<(&str, bool)> = vec![(start.as_str(), false)];
    while let Some((cur, expanded)) = stack.pop() {
      if expanded {
        state.insert(cur, 2);
        continue;
      }
      match state.get(cur).copied().unwrap_or(0) {
        2 => continue,
        1 => return Err(format!("unguarded cyclic $ref involving \"{cur}\"")),
        _ => {}
      }
      state.insert(cur, 1);
      stack.push((cur, true));
      if let Some(s) = defs.get(cur) {
        refs.clear();
        collect_unguarded_refs(s, &mut refs);
        for &target in &refs {
          if defs.contains_key(target) {
            if state.get(target).copied().unwrap_or(0) == 1 {
              return Err(format!("unguarded cyclic $ref involving \"{target}\""));
            }
            if state.get(target).copied().unwrap_or(0) == 0 {
              stack.push((target, false));
            }
          }
        }
      }
    }
  }
  Ok(())
}
