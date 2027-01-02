use super::{Field, MAX_SCHEMA_DEPTH, MAX_SCHEMA_NODES, ObjectAdditional, SchemaError, SchemaErrorCode, SchemaKind, SchemaMeta, SchemaType, StringFormat, TupleRest};
use crate::value::{ConfigObject, ConfigValue, PathSegment, f64_as_exact_i64};
use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;

impl SchemaType {
  pub fn from_json_schema(value: &ConfigValue) -> Result<Self, SchemaError> {
    let mut imp = Importer { nodes: 0, path: Vec::new(), scopes: Vec::new() };
    imp.import(value, 0).map(|b| *b).map_err(|e| *e)
  }

  pub fn from_json_schema_str(json: &str) -> Result<Self, SchemaError> {
    let val = parse_json(json).map_err(|e| *e)?;
    Self::from_json_schema(&val)
  }
}

type ImportErr = Box<SchemaError>;
type ImportRes<T = Box<SchemaType>> = Result<T, ImportErr>;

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

struct JsonParser<'a> {
  b: &'a [u8],
  pos: usize,
  nodes: usize,
}

impl<'a> JsonParser<'a> {
  fn err(&self, code: SchemaErrorCode, msg: impl Into<String>) -> ImportErr {
    make_err(code, Vec::new(), msg)
  }
  fn skip_ws(&mut self) {
    while self.pos < self.b.len() && matches!(self.b[self.pos], b' ' | b'\t' | b'\r' | b'\n') {
      self.pos += 1;
    }
  }
  fn peek(&self) -> Option<u8> {
    self.b.get(self.pos).copied()
  }
  fn expect_bytes(&mut self, lit: &[u8]) -> ImportRes<()> {
    if self.b[self.pos..].starts_with(lit) {
      self.pos += lit.len();
      Ok(())
    } else {
      Err(self.err(SchemaErrorCode::InvalidSchema, format!("invalid JSON token at byte {}", self.pos)))
    }
  }
  fn parse_value(&mut self, depth: usize) -> ImportRes<ConfigValue> {
    if depth >= MAX_SCHEMA_DEPTH {
      return Err(self.err(SchemaErrorCode::MaxDepthExceeded, format!("JSON nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})")));
    }
    if self.nodes >= MAX_SCHEMA_NODES * 4 {
      return Err(self.err(SchemaErrorCode::MaxNodesExceeded, format!("JSON node limit exceeded (limit: {})", MAX_SCHEMA_NODES * 4)));
    }
    self.nodes += 1;
    self.skip_ws();
    match self.peek() {
      Some(b'n') => self.expect_bytes(b"null").map(|()| ConfigValue::Null),
      Some(b't') => self.expect_bytes(b"true").map(|()| ConfigValue::Bool(true)),
      Some(b'f') => self.expect_bytes(b"false").map(|()| ConfigValue::Bool(false)),
      Some(b'"') => self.parse_string().map(ConfigValue::String),
      Some(b'[') => self.parse_array(depth + 1),
      Some(b'{') => self.parse_object(depth + 1),
      Some(b'-' | b'0'..=b'9') => self.parse_number(),
      _ => Err(self.err(SchemaErrorCode::InvalidSchema, format!("unexpected JSON byte at offset {}", self.pos))),
    }
  }
  fn parse_hex4(&mut self) -> ImportRes<u16> {
    if self.pos + 4 > self.b.len() {
      return Err(self.err(SchemaErrorCode::InvalidSchema, "truncated unicode escape in JSON string"));
    }
    let s = std::str::from_utf8(&self.b[self.pos..self.pos + 4]).map_err(|_| self.err(SchemaErrorCode::InvalidSchema, "invalid UTF-8 in unicode escape"))?;
    self.pos += 4;
    u16::from_str_radix(s, 16).map_err(|_| self.err(SchemaErrorCode::InvalidSchema, format!("invalid unicode escape \\u{s}")))
  }
  fn parse_string(&mut self) -> ImportRes<String> {
    self.pos += 1; // opening '"'
    let start = self.pos;
    let mut out: Option<String> = None;
    let mut seg_start = start;
    while self.pos < self.b.len() {
      match self.b[self.pos] {
        b'"' => {
          let tail = std::str::from_utf8(&self.b[seg_start..self.pos]).map_err(|_| self.err(SchemaErrorCode::InvalidSchema, "invalid UTF-8 in JSON string"))?;
          self.pos += 1;
          return Ok(match out {
            None => tail.to_owned(),
            Some(mut s) => {
              s.push_str(tail);
              s
            }
          });
        }
        b'\\' => {
          let head = std::str::from_utf8(&self.b[seg_start..self.pos]).map_err(|_| self.err(SchemaErrorCode::InvalidSchema, "invalid UTF-8 in JSON string"))?;
          let buf = out.get_or_insert_with(String::new);
          buf.push_str(head);
          self.pos += 1;
          let esc = self.peek().ok_or_else(|| self.err(SchemaErrorCode::InvalidSchema, "unterminated escape in JSON string"))?;
          self.pos += 1;
          match esc {
            b'"' => buf.push('"'),
            b'\\' => buf.push('\\'),
            b'/' => buf.push('/'),
            b'b' => buf.push('\u{0008}'),
            b'f' => buf.push('\u{000C}'),
            b'n' => buf.push('\n'),
            b'r' => buf.push('\r'),
            b't' => buf.push('\t'),
            b'u' => {
              let cp = self.parse_hex4()?;
              let ch = if (0xD800..=0xDBFF).contains(&cp) {
                if !self.b[self.pos..].starts_with(b"\\u") {
                  return Err(self.err(SchemaErrorCode::InvalidSchema, "unpaired high surrogate in JSON string"));
                }
                self.pos += 2;
                let lo = self.parse_hex4()?;
                if !(0xDC00..=0xDFFF).contains(&lo) {
                  return Err(self.err(SchemaErrorCode::InvalidSchema, "invalid low surrogate in JSON string"));
                }
                let combined = 0x10000 + (((u32::from(cp) - 0xD800) << 10) | (u32::from(lo) - 0xDC00));
                char::from_u32(combined).ok_or_else(|| self.err(SchemaErrorCode::InvalidSchema, "invalid surrogate pair"))?
              } else {
                char::from_u32(u32::from(cp)).ok_or_else(|| self.err(SchemaErrorCode::InvalidSchema, "unpaired low surrogate in JSON string"))?
              };
              buf.push(ch);
            }
            _ => return Err(self.err(SchemaErrorCode::InvalidSchema, format!("invalid JSON escape \\{}", esc as char))),
          }
          seg_start = self.pos;
        }
        0..=0x1F => return Err(self.err(SchemaErrorCode::InvalidSchema, "unescaped control character in JSON string")),
        _ => self.pos += 1,
      }
    }
    Err(self.err(SchemaErrorCode::InvalidSchema, "unterminated JSON string"))
  }
  fn parse_number(&mut self) -> ImportRes<ConfigValue> {
    let start = self.pos;
    if self.peek() == Some(b'-') {
      self.pos += 1;
    }
    match self.peek() {
      Some(b'0') => self.pos += 1,
      Some(b'1'..=b'9') => {
        self.pos += 1;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
          self.pos += 1;
        }
      }
      _ => return Err(self.err(SchemaErrorCode::InvalidSchema, format!("invalid JSON number at offset {start}"))),
    }
    let mut is_float = false;
    if self.peek() == Some(b'.') {
      is_float = true;
      self.pos += 1;
      if !self.peek().is_some_and(|c| c.is_ascii_digit()) {
        return Err(self.err(SchemaErrorCode::InvalidSchema, format!("invalid JSON fraction at offset {}", self.pos)));
      }
      while self.peek().is_some_and(|c| c.is_ascii_digit()) {
        self.pos += 1;
      }
    }
    if matches!(self.peek(), Some(b'e' | b'E')) {
      is_float = true;
      self.pos += 1;
      if matches!(self.peek(), Some(b'+' | b'-')) {
        self.pos += 1;
      }
      if !self.peek().is_some_and(|c| c.is_ascii_digit()) {
        return Err(self.err(SchemaErrorCode::InvalidSchema, format!("invalid JSON exponent at offset {}", self.pos)));
      }
      while self.peek().is_some_and(|c| c.is_ascii_digit()) {
        self.pos += 1;
      }
    }
    let raw = std::str::from_utf8(&self.b[start..self.pos]).map_err(|_| self.err(SchemaErrorCode::InvalidSchema, "invalid UTF-8 in number"))?;
    if !is_float && let Ok(i) = raw.parse::<i64>() {
      return Ok(ConfigValue::Int(i));
    }
    let f = raw.parse::<f64>().map_err(|_| self.err(SchemaErrorCode::InvalidSchema, format!("invalid JSON number {raw}")))?;
    if !f.is_finite() {
      return Err(self.err(SchemaErrorCode::NonFiniteNumber, format!("non-finite JSON number {raw}")));
    }
    Ok(ConfigValue::Float(f))
  }
  fn parse_array(&mut self, depth: usize) -> ImportRes<ConfigValue> {
    self.pos += 1;
    let mut items = Vec::new();
    self.skip_ws();
    if self.peek() == Some(b']') {
      self.pos += 1;
      return Ok(ConfigValue::Array(items));
    }
    loop {
      items.push(self.parse_value(depth)?);
      self.skip_ws();
      match self.peek() {
        Some(b',') => self.pos += 1,
        Some(b']') => {
          self.pos += 1;
          return Ok(ConfigValue::Array(items));
        }
        _ => return Err(self.err(SchemaErrorCode::InvalidSchema, format!("expected ',' or ']' at offset {}", self.pos))),
      }
    }
  }
  fn parse_object(&mut self, depth: usize) -> ImportRes<ConfigValue> {
    self.pos += 1;
    let mut entries = Vec::new();
    self.skip_ws();
    if self.peek() == Some(b'}') {
      self.pos += 1;
      return Ok(ConfigValue::Object(ConfigObject::new()));
    }
    loop {
      self.skip_ws();
      if self.peek() != Some(b'"') {
        return Err(self.err(SchemaErrorCode::InvalidSchema, format!("expected object key string at offset {}", self.pos)));
      }
      let key = self.parse_string()?;
      self.skip_ws();
      if self.peek() != Some(b':') {
        return Err(self.err(SchemaErrorCode::InvalidSchema, format!("expected ':' after key {key:?} at offset {}", self.pos)));
      }
      self.pos += 1;
      let val = self.parse_value(depth)?;
      entries.push((key, val));
      self.skip_ws();
      match self.peek() {
        Some(b',') => self.pos += 1,
        Some(b'}') => {
          self.pos += 1;
          return Ok(ConfigValue::Object(ConfigObject::from_entries(entries)));
        }
        _ => return Err(self.err(SchemaErrorCode::InvalidSchema, format!("expected ',' or '}}' at offset {}", self.pos))),
      }
    }
  }
}

fn parse_json(input: &str) -> ImportRes<ConfigValue> {
  let mut p = JsonParser { b: input.as_bytes(), pos: 0, nodes: 0 };
  let val = p.parse_value(0)?;
  p.skip_ws();
  if p.pos != p.b.len() {
    return Err(p.err(SchemaErrorCode::InvalidSchema, format!("trailing data at byte {}", p.pos)));
  }
  Ok(val)
}

struct Importer {
  nodes: usize,
  path: Vec<PathSegment>,
  scopes: Vec<HashSet<String>>,
}

impl Importer {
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
  fn has_def(&self, name: &str) -> bool {
    self.scopes.iter().rev().any(|s| s.contains(name))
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
  fn opt_str<'a>(&self, obj: &'a ConfigObject, key: &str) -> ImportRes<Option<&'a str>> {
    match obj.get(key) {
      None => Ok(None),
      Some(ConfigValue::String(s)) => Ok(Some(s.as_str())),
      Some(_) => Err(self.err(SchemaErrorCode::InvalidSchema, format!("{key} must be a string"))),
    }
  }
  fn import(&mut self, value: &ConfigValue, depth: usize) -> ImportRes {
    if depth >= MAX_SCHEMA_DEPTH {
      return Err(self.err(SchemaErrorCode::MaxDepthExceeded, format!("JSON Schema nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})")));
    }
    if self.nodes >= MAX_SCHEMA_NODES {
      return Err(self.err(SchemaErrorCode::MaxNodesExceeded, format!("JSON Schema node limit exceeded (limit: {MAX_SCHEMA_NODES})")));
    }
    self.nodes += 1;
    match value {
      ConfigValue::Bool(true) => Ok(Box::new(SchemaType::any())),
      ConfigValue::Bool(false) => Ok(Box::new(SchemaType::never())),
      ConfigValue::Object(obj) => self.import_object_schema(obj, depth),
      other => Err(self.err(SchemaErrorCode::InvalidSchema, format!("JSON Schema must be a boolean or object, got {}", other.kind()))),
    }
  }
  fn import_object_schema(&mut self, obj: &ConfigObject, depth: usize) -> ImportRes {
    let has_defs = obj.contains_key("$defs") || obj.contains_key("definitions");
    let mut local_defs = if has_defs { Some(self.import_defs(obj, depth)?) } else { None };
    let res = self.import_object_body(obj, depth, local_defs.take());
    if has_defs {
      self.scopes.pop();
    }
    res
  }
  #[inline(never)]
  fn import_defs(&mut self, obj: &ConfigObject, depth: usize) -> ImportRes<BTreeMap<String, SchemaType>> {
    let mut scope_names = HashSet::new();
    for dk in ["$defs", "definitions"] {
      if let Some(dv) = obj.get(dk) {
        let Some(dobj) = dv.as_object_ref() else {
          return Err(self.err(SchemaErrorCode::InvalidSchema, format!("{dk} must be an object")));
        };
        for (name, _) in dobj.as_slice() {
          scope_names.insert(name.clone());
        }
      }
    }
    self.scopes.push(scope_names);
    let mut local_defs = BTreeMap::new();
    for dk in ["$defs", "definitions"] {
      if let Some(dobj) = obj.get(dk).and_then(ConfigValue::as_object_ref) {
        self.path.push(PathSegment::Key(dk.to_owned()));
        for (name, ds) in dobj.as_slice() {
          self.path.push(PathSegment::Key(name.clone()));
          let imported = self.import(ds, depth + 1);
          self.path.pop();
          match imported {
            Ok(s) => {
              local_defs.insert(name.clone(), *s);
            }
            Err(e) => {
              self.path.pop();
              self.scopes.pop();
              return Err(e);
            }
          }
        }
        self.path.pop();
      }
    }
    if let Err(msg) = check_unguarded_cycles(&local_defs) {
      self.scopes.pop();
      return Err(self.err(SchemaErrorCode::InvalidSchema, msg));
    }
    Ok(local_defs)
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
        let mut variants = Vec::with_capacity(arr.len());
        self.path.push(PathSegment::Key(kw.to_owned()));
        for (i, s) in arr.iter().enumerate() {
          self.path.push(PathSegment::Index(i));
          let res = self.import(s, depth + 1);
          self.path.pop();
          match res {
            Ok(v) => variants.push(*v),
            Err(e) => {
              self.path.pop();
              return Err(e);
            }
          }
        }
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
  fn finish_object_body(mut parts: Vec<SchemaType>, local_defs: Option<BTreeMap<String, SchemaType>>, meta: Option<Box<SchemaMeta>>) -> Box<SchemaType> {
    let mut schema = match parts.len() {
      0 => SchemaType::any(),
      1 => parts.pop().unwrap(),
      _ => SchemaType::all_of(parts),
    };
    if let Some(defs) = local_defs
      && !defs.is_empty()
    {
      schema = SchemaType::defs(defs, schema);
    }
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
  fn import_object_body(&mut self, obj: &ConfigObject, depth: usize, local_defs: Option<BTreeMap<String, SchemaType>>) -> ImportRes {
    let meta = self.extract_meta(obj)?;
    let mut parts: Vec<SchemaType> = Vec::new();
    if let Some(rv) = obj.get("$ref") {
      let r = rv.as_str().ok_or_else(|| self.err(SchemaErrorCode::InvalidSchema, "$ref must be a string"))?;
      let name = parse_local_ref(r).ok_or_else(|| self.err(SchemaErrorCode::UnresolvedRef, format!("unsupported or external $ref {r:?}")))?;
      if !self.has_def(&name) {
        return Err(self.err(SchemaErrorCode::UnresolvedRef, format!("unresolved $ref {r:?}")));
      }
      Self::push_res(&mut parts, Ok(Box::new(SchemaType::ref_def(name))))?;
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
    Ok(Self::finish_object_body(parts, local_defs, meta))
  }
  fn import_at_key(&mut self, key: &str, v: &ConfigValue, depth: usize) -> ImportRes {
    self.path.push(PathSegment::Key(key.to_owned()));
    let r = self.import(v, depth);
    self.path.pop();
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
  fn import_string_kind(&self, obj: &ConfigObject, consumed_str_enum: Option<&mut bool>) -> ImportRes {
    let min_len = self.opt_usize(obj, "minLength")?;
    let max_len = self.opt_usize(obj, "maxLength")?;
    let format = self.opt_str(obj, "format")?.and_then(StringFormat::from_name);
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
      let mut prefix_items = Vec::with_capacity(arr.len());
      self.path.push(PathSegment::Key("prefixItems".to_owned()));
      for (i, s) in arr.iter().enumerate() {
        self.path.push(PathSegment::Index(i));
        let res = self.import(s, depth + 1);
        self.path.pop();
        match res {
          Ok(v) => prefix_items.push(*v),
          Err(e) => {
            self.path.pop();
            return Err(e);
          }
        }
      }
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
      self.path.push(PathSegment::Key("properties".to_owned()));
      for (k, prop_val) in pobj.as_slice() {
        let schema = match self.import_at_key(k, prop_val, depth + 1) {
          Ok(s) => *s,
          Err(e) => {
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
      self.path.pop();
    }
    for req_key in req_list {
      fields.entry(req_key).or_insert_with(|| Field::new(SchemaType::any(), true));
    }
    let additional = match obj.get("additionalProperties") {
      None | Some(ConfigValue::Bool(true)) => ObjectAdditional::Open,
      Some(ConfigValue::Bool(false)) => ObjectAdditional::Closed,
      Some(av) => ObjectAdditional::Schema(self.import_at_key("additionalProperties", av, depth + 1)?),
    };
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
      self.path.push(PathSegment::Key("dependentSchemas".to_owned()));
      for (k, v) in dsobj.as_slice() {
        let s = match self.import_at_key(k, v, depth + 1) {
          Ok(s) => *s,
          Err(e) => {
            self.path.pop();
            return Err(e);
          }
        };
        dependent_schemas.insert(k.clone(), s);
      }
      self.path.pop();
    }
    if fields.is_empty()
      && dependent_required.is_empty()
      && dependent_schemas.is_empty()
      && let ObjectAdditional::Schema(values) = additional
    {
      return Ok(Box::new(SchemaType::from(SchemaKind::Map { values, min_properties, max_properties })));
    }
    Ok(Box::new(SchemaType::from(SchemaKind::Object { fields, additional, min_properties, max_properties, dependent_required, dependent_schemas })))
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

fn parse_local_ref(r: &str) -> Option<String> {
  let rest = r.strip_prefix("#/$defs/").or_else(|| r.strip_prefix("#/definitions/"))?;
  if rest.is_empty() || rest.contains('/') {
    return None;
  }
  let mut out = String::with_capacity(rest.len());
  let mut chars = rest.chars();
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

fn collect_unguarded_refs<'a>(schema: &'a SchemaType, out: &mut Vec<&'a str>) {
  match schema.kind() {
    SchemaKind::Ref(name) => out.push(name.as_str()),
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
