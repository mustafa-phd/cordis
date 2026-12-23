use crate::{ConfigObject, ConfigValue, cmp_i64_f64};
use hashbrown::{HashMap as FastMap, HashSet as FastSet};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::fmt::{self, Write as _};

#[doc(hidden)]
pub const MAX_SCHEMA_DEPTH: usize = 128;
const OBJECT_INDEX_THRESHOLD: usize = 8;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SchemaType {
  Any,
  Null,
  Boolean,
  Number { min: Option<f64>, max: Option<f64>, integer: bool },
  String { min_len: Option<usize>, max_len: Option<usize>, one_of: Option<Vec<std::string::String>> },
  Array { items: Box<SchemaType>, max_items: Option<usize> },
  Object { fields: BTreeMap<std::string::String, Field>, strict: bool },
  Union { variants: Vec<SchemaType> },
  Optional { inner: Box<SchemaType> },
  Map { values: Box<SchemaType> },
  Integer { min: Option<i64>, max: Option<i64> },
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
    let hr = s.is_human_readable();
    let (emit_def, emit_desc) = (!hr || self.default.is_some(), !hr || self.description.is_some());
    let mut st = s.serialize_struct("Field", 2 + usize::from(emit_def) + usize::from(emit_desc))?;
    st.serialize_field("schema", &self.schema)?;
    st.serialize_field("required", &self.required)?;
    if emit_def {
      st.serialize_field("default", &self.default)?;
    }
    if emit_desc {
      st.serialize_field("description", &self.description)?;
    }
    st.end()
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaError {
  pub path: String,
  pub message: String,
}
impl fmt::Display for SchemaError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "{}: {}", self.path, self.message)
  }
}
impl std::error::Error for SchemaError {}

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

pub trait Schema {
  fn schema() -> SchemaType;
}
macro_rules! impl_schemas {
  (prim: { $($t:ty => $e:expr;)* } maps: $($m:ident),*; sints: $($s:ty),*; uints: $($u:ty),*) => {
    $(impl Schema for $t { fn schema() -> SchemaType { $e } })*
    $(impl<T: Schema> Schema for $m<String, T> { fn schema() -> SchemaType { SchemaType::Map { values: Box::new(T::schema()) } } })*
    $(impl Schema for $s { fn schema() -> SchemaType { SchemaType::Integer { min: Some(<$s>::MIN as i64), max: Some(<$s>::MAX as i64) } } })*
    $(impl Schema for $u { fn schema() -> SchemaType { SchemaType::Integer { min: Some(0), max: Some(<$u>::MAX as i64) } } })*
    impl<T: Schema> Schema for Option<T> { fn schema() -> SchemaType { SchemaType::Optional { inner: Box::new(T::schema()) } } }
    impl<T: Schema> Schema for Vec<T> { fn schema() -> SchemaType { SchemaType::Array { items: Box::new(T::schema()), max_items: None } } }
  };
}
impl_schemas! {
  prim: {
    () => SchemaType::Union { variants: vec![SchemaType::Null, SchemaType::Object { fields: BTreeMap::new(), strict: true }] };
    bool => SchemaType::Boolean;
    String => SchemaType::String { min_len: None, max_len: None, one_of: None };
    ConfigValue => SchemaType::Any;
    f32 => SchemaType::Number { min: None, max: None, integer: false };
    f64 => SchemaType::Number { min: None, max: None, integer: false };
    u64 => SchemaType::Integer { min: Some(0), max: Some(i64::MAX) };
    usize => SchemaType::Integer { min: Some(0), max: Some(i64::try_from(usize::MAX).unwrap_or(i64::MAX)) };
  }
  maps: BTreeMap, HashMap;
  sints: i8, i16, i32, i64, isize;
  uints: u8, u16, u32
}

#[derive(Clone, Copy)]
enum PathSeg<'a> {
  Field(&'a str),
  Index(usize),
}

struct Ctx<'a> {
  root: &'a str,
  segs: Vec<PathSeg<'a>>,
  errs: Vec<SchemaError>,
  stop: bool,
  probe: bool,
  failed: bool,
  max_depth: usize,
}
impl<'a> Ctx<'a> {
  fn new(root: &'a str, stop: bool) -> Self {
    Self { root, segs: Vec::new(), errs: Vec::new(), stop, probe: false, failed: false, max_depth: 0 }
  }
  fn probe() -> Self {
    Self { root: "", segs: Vec::new(), errs: Vec::new(), stop: true, probe: true, failed: false, max_depth: 0 }
  }
  fn done(&self) -> bool {
    self.stop && self.failed
  }
  fn format_path(&self) -> String {
    let cap = self.root.len()
      + self
        .segs
        .iter()
        .map(|s| match s {
          PathSeg::Field(k) => 1 + k.len(),
          PathSeg::Index(_) => 8,
        })
        .sum::<usize>();
    let mut out = String::with_capacity(cap);
    out.push_str(self.root);
    for &seg in &self.segs {
      match seg {
        PathSeg::Field(k) => {
          out.push('.');
          out.push_str(k);
        }
        PathSeg::Index(i) => {
          let _ = write!(out, "[{i}]");
        }
      }
    }
    out
  }
  fn fail(&mut self, message: impl FnOnce() -> String) -> bool {
    self.failed = true;
    if !self.probe {
      self.errs.push(SchemaError { path: self.format_path(), message: message() });
    }
    self.stop
  }
  fn at(&mut self, seg: PathSeg<'a>, f: impl FnOnce(&mut Self)) -> bool {
    if self.probe {
      f(self);
    } else {
      self.segs.push(seg);
      f(self);
      self.segs.pop();
    }
    self.done()
  }
  fn at_field(&mut self, key: &'a str, f: impl FnOnce(&mut Self)) -> bool {
    self.at(PathSeg::Field(key), f)
  }
  fn at_index(&mut self, idx: usize, f: impl FnOnce(&mut Self)) -> bool {
    self.at(PathSeg::Index(idx), f)
  }
}

#[derive(Debug, Clone, Copy)]
enum NumericBound {
  Int(i64),
  Float(f64),
}
impl fmt::Display for NumericBound {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Int(i) => write!(f, "{i}"),
      Self::Float(v) => write!(f, "{v}"),
    }
  }
}
impl NumericBound {
  #[inline]
  fn cmp_int(self, i: i64) -> Option<Ordering> {
    match self {
      Self::Int(b) => Some(i.cmp(&b)),
      Self::Float(b) => cmp_i64_f64(i, b),
    }
  }
  #[inline]
  fn cmp_float(self, f: f64) -> Option<Ordering> {
    match self {
      Self::Int(b) => cmp_i64_f64(b, f).map(Ordering::reverse),
      Self::Float(b) => f.partial_cmp(&b),
    }
  }
}

macro_rules! reject_if {
  ($c:expr, $cond:expr, $($arg:tt)+) => { if $cond && $c.fail(|| format!($($arg)+)) { return; } };
  ($c:expr, $opt:expr => |$m:ident| $cond:expr, $($arg:tt)+) => { if let Some($m) = $opt { reject_if!($c, $cond, $($arg)+); } };
}
fn check_int(i: i64, min: Option<NumericBound>, max: Option<NumericBound>, c: &mut Ctx<'_>) {
  reject_if!(c, min => |m| m.cmp_int(i) == Some(Ordering::Less), "{i} is below the minimum {m}");
  reject_if!(c, max => |m| m.cmp_int(i) == Some(Ordering::Greater), "{i} is above the maximum {m}");
}
fn check_float(f: f64, min: Option<NumericBound>, max: Option<NumericBound>, integer: bool, c: &mut Ctx<'_>) {
  if !f.is_finite() {
    c.fail(|| format!("expected finite number, got {f}"));
    return;
  }
  reject_if!(c, integer && f.fract() != 0.0, "expected integer, got {f}");
  reject_if!(c, min => |m| m.cmp_float(f) == Some(Ordering::Less), "{f} is below the minimum {m}");
  reject_if!(c, max => |m| m.cmp_float(f) == Some(Ordering::Greater), "{f} is above the maximum {m}");
}
fn check_str_len(s: &str, min_len: Option<usize>, max_len: Option<usize>, c: &mut Ctx<'_>) -> bool {
  let len = if s.is_ascii() { s.len() } else { s.chars().count() };
  if let Some(m) = min_len
    && len < m
    && c.fail(|| format!("string shorter than {m} chars"))
  {
    return true;
  }
  if let Some(m) = max_len
    && len > m
    && c.fail(|| format!("string longer than {m} chars"))
  {
    return true;
  }
  false
}
#[inline]
fn value_kind_idx(val: &ConfigValue) -> usize {
  match val {
    ConfigValue::Null => 0,
    ConfigValue::Bool(_) => 1,
    ConfigValue::Int(_) | ConfigValue::Float(_) => 2,
    ConfigValue::String(_) => 3,
    ConfigValue::Array(_) => 4,
    ConfigValue::Object(_) => 5,
  }
}

enum OneOf<'n> {
  List(&'n [String]),
  Compiled(&'n FastSet<String>, &'n str),
}
enum ObjectFields<'n, F> {
  Map(&'n BTreeMap<String, F>),
  Compiled { fields: &'n [(String, F)], index: Option<&'n FastSet<String>> },
}
enum FieldIter<'n, F> {
  Map(std::collections::btree_map::Iter<'n, String, F>),
  Slice(std::slice::Iter<'n, (String, F)>),
}
impl<'n, F> Iterator for FieldIter<'n, F> {
  type Item = (&'n str, &'n F);
  fn next(&mut self) -> Option<Self::Item> {
    match self {
      Self::Map(it) => it.next().map(|(k, v)| (k.as_str(), v)),
      Self::Slice(it) => it.next().map(|(k, v)| (k.as_str(), v)),
    }
  }
}
impl<'n, F> ObjectFields<'n, F> {
  fn iter(&self) -> FieldIter<'n, F> {
    match self {
      Self::Map(m) => FieldIter::Map(m.iter()),
      Self::Compiled { fields, .. } => FieldIter::Slice(fields.iter()),
    }
  }
  fn contains_key(&self, key: &str) -> bool {
    match self {
      Self::Map(m) => m.contains_key(key),
      Self::Compiled { index: Some(set), .. } => set.contains(key),
      Self::Compiled { fields, index: None } => fields.iter().any(|(k, _)| k == key),
    }
  }
}
enum NodeView<'n, N: EvalNode> {
  Any,
  Null,
  Boolean,
  Number { min: Option<NumericBound>, max: Option<NumericBound>, integer: bool },
  String { min_len: Option<usize>, max_len: Option<usize>, one_of: Option<OneOf<'n>> },
  Array { items: &'n N, max_items: Option<usize> },
  Object { fields: ObjectFields<'n, N::Field>, strict: bool },
  Map { values: &'n N },
  Optional { inner: &'n N },
  Union { variants: &'n [N], by_kind: Option<&'n [Vec<usize>; 6]>, discriminator: Option<&'n UnionDiscriminator> },
}
impl<N: EvalNode> NodeView<'_, N> {
  fn name(&self) -> &'static str {
    match self {
      Self::Any => "any",
      Self::Null => "null",
      Self::Boolean => "boolean",
      Self::Number { .. } => "number",
      Self::String { .. } => "string",
      Self::Array { .. } => "array",
      Self::Object { .. } => "object",
      Self::Union { .. } => "union",
      Self::Optional { .. } => "optional",
      Self::Map { .. } => "map",
    }
  }
}

enum DefaultView<'a> {
  Resolved { value: &'a ConfigValue, depth: usize },
  Raw(&'a ConfigValue),
}

trait FieldView {
  type Node: EvalNode;
  fn schema(&self) -> &Self::Node;
  fn required(&self) -> bool;
  fn default(&self) -> Option<DefaultView<'_>>;
}
trait EvalNode: Sized {
  type Field: FieldView<Node = Self>;
  fn has_defaults(&self) -> bool;
  fn may_match(&self, val: &ConfigValue, d: usize) -> bool;
  fn view(&self) -> NodeView<'_, Self>;
}

fn eval_at<'a, N: EvalNode, const RESOLVE: bool>(node: &'a N, v: &'a ConfigValue, c: &mut Ctx<'a>, d: usize, out: &mut Option<ConfigValue>) {
  let res = eval::<N, RESOLVE>(node, v, c, d + 1);
  if RESOLVE
    && !c.failed
    && let Cow::Owned(u) = res
  {
    *out = Some(u);
  }
}

fn try_merged<T>(a: &[usize], b: &[usize], mut f: impl FnMut(usize) -> Option<T>) -> Option<T> {
  let (mut i, mut j) = (0, 0);
  while i < a.len() && j < b.len() {
    let idx = if a[i] < b[j] {
      let x = a[i];
      i += 1;
      x
    } else {
      let x = b[j];
      j += 1;
      x
    };
    if let Some(res) = f(idx) {
      return Some(res);
    }
  }
  for &idx in &a[i..] {
    if let Some(res) = f(idx) {
      return Some(res);
    }
  }
  for &idx in &b[j..] {
    if let Some(res) = f(idx) {
      return Some(res);
    }
  }
  None
}

fn eval<'a, N: EvalNode, const RESOLVE: bool>(node: &'a N, val: &'a ConfigValue, c: &mut Ctx<'a>, d: usize) -> Cow<'a, ConfigValue> {
  use ConfigValue as V;
  if RESOLVE && !node.has_defaults() {
    eval::<N, false>(node, val, c, d);
    return Cow::Borrowed(val);
  }
  if c.done() {
    return Cow::Borrowed(val);
  }
  if d >= MAX_SCHEMA_DEPTH {
    c.fail(|| format!("schema validation nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})"));
    return Cow::Borrowed(val);
  }
  c.max_depth = c.max_depth.max(d);
  let view = node.view();
  match (&view, val) {
    (NodeView::Any, _) | (NodeView::Null, V::Null) | (NodeView::Boolean, V::Bool(_)) | (NodeView::Optional { .. }, V::Null) => Cow::Borrowed(val),
    (NodeView::Number { min, max, .. }, V::Int(i)) => {
      check_int(*i, *min, *max, c);
      Cow::Borrowed(val)
    }
    (NodeView::Number { min, max, integer }, V::Float(f)) => {
      check_float(*f, *min, *max, *integer, c);
      Cow::Borrowed(val)
    }
    (NodeView::String { min_len, max_len, one_of }, V::String(s)) => {
      if !check_str_len(s, *min_len, *max_len, c)
        && let Some(o) = one_of
      {
        match o {
          OneOf::List(a) if !a.iter().any(|x| x == s) => _ = c.fail(|| format!("value must be one of {a:?}")),
          OneOf::Compiled(set, msg) if !set.contains(s.as_str()) => _ = c.fail(|| (*msg).to_owned()),
          _ => {}
        }
      }
      Cow::Borrowed(val)
    }
    (NodeView::Array { items, max_items }, V::Array(arr)) => {
      if let Some(m) = max_items
        && arr.len() > *m
        && c.fail(|| format!("more than {m} items"))
      {
        return Cow::Borrowed(val);
      }
      let mut out: Option<Vec<ConfigValue>> = None;
      for (i, v) in arr.iter().enumerate() {
        let mut updated = None;
        if c.at_index(i, |c| eval_at::<N, RESOLVE>(items, v, c, d, &mut updated)) {
          return Cow::Borrowed(val);
        }
        if RESOLVE && !c.failed {
          if let Some(vec) = &mut out {
            vec.push(updated.unwrap_or_else(|| v.clone()));
          } else if let Some(u) = updated {
            let mut vec = Vec::with_capacity(arr.len());
            vec.extend_from_slice(&arr[..i]);
            vec.push(u);
            out = Some(vec);
          }
        }
      }
      if RESOLVE && !c.failed { out.map_or(Cow::Borrowed(val), |a| Cow::Owned(V::Array(a))) } else { Cow::Borrowed(val) }
    }
    (NodeView::Object { fields, strict }, V::Object(entries)) => {
      let mut matched = 0usize;
      let mut updates: Option<Vec<Option<ConfigValue>>> = None;
      let mut appends: Vec<(String, ConfigValue)> = Vec::new();
      for (k, f) in fields.iter() {
        match entries.pos(k) {
          Some(pos) => {
            matched += 1;
            let v = &entries[pos].1;
            let mut updated = None;
            if c.at_field(k, |c| eval_at::<N, RESOLVE>(f.schema(), v, c, d, &mut updated)) {
              return Cow::Borrowed(val);
            }
            if RESOLVE
              && !c.failed
              && let Some(u) = updated
            {
              updates.get_or_insert_with(|| vec![None; entries.len()])[pos] = Some(u);
            }
          }
          None => {
            if RESOLVE && let Some(def) = f.default() {
              match def {
                DefaultView::Resolved { value, depth } if d + 1 + depth < MAX_SCHEMA_DEPTH => {
                  c.max_depth = c.max_depth.max(d + 1 + depth);
                  if !c.failed {
                    appends.push((k.to_owned(), value.clone()));
                  }
                }
                DefaultView::Resolved { value: def, .. } | DefaultView::Raw(def) => {
                  let mut inserted = None;
                  if c.at_field(k, |c| {
                    let res = eval::<N, true>(f.schema(), def, c, d + 1);
                    if !c.failed {
                      inserted = Some(res.into_owned());
                    }
                  }) {
                    return Cow::Borrowed(val);
                  }
                  if let Some(u) = inserted {
                    appends.push((k.to_owned(), u));
                  }
                }
              }
            } else if f.required() && c.fail(|| format!("missing required field \"{k}\"")) {
              return Cow::Borrowed(val);
            }
          }
        }
      }
      if *strict && matched != entries.len() {
        for (u, _) in entries {
          if !fields.contains_key(u) && c.fail(|| format!("unknown field \"{u}\"")) {
            return Cow::Borrowed(val);
          }
        }
      }
      if RESOLVE && !c.failed && (updates.is_some() || !appends.is_empty()) { Cow::Owned(V::Object(entries.with_updates_and_appends(updates, appends))) } else { Cow::Borrowed(val) }
    }
    (NodeView::Map { values }, V::Object(entries)) => {
      let slice = entries.as_slice();
      let mut out: Option<Vec<(String, ConfigValue)>> = None;
      for (i, (k, v)) in slice.iter().enumerate() {
        let mut updated = None;
        if c.at_field(k.as_str(), |c| eval_at::<N, RESOLVE>(values, v, c, d, &mut updated)) {
          return Cow::Borrowed(val);
        }
        if RESOLVE && !c.failed {
          if let Some(vec) = &mut out {
            vec.push((k.clone(), updated.unwrap_or_else(|| v.clone())));
          } else if let Some(u) = updated {
            let mut vec = Vec::with_capacity(slice.len());
            vec.extend_from_slice(&slice[..i]);
            vec.push((k.clone(), u));
            out = Some(vec);
          }
        }
      }
      if RESOLVE && !c.failed { out.map_or(Cow::Borrowed(val), |e| Cow::Owned(V::Object(entries.with_entries_like(e)))) } else { Cow::Borrowed(val) }
    }
    (NodeView::Optional { inner }, v) => eval::<N, RESOLVE>(inner, v, c, d + 1),
    (NodeView::Union { variants, by_kind, discriminator }, v) => {
      let try_var = |var: &'a N| {
        if !var.may_match(v, d + 1) {
          return None;
        }
        let mut vc = Ctx::probe();
        let cand = eval::<N, RESOLVE>(var, v, &mut vc, d + 1);
        (!vc.failed).then_some((cand, vc.max_depth))
      };
      if let (Some(disc), V::Object(entries)) = (discriminator, v) {
        let (tagged, fallback) = disc.candidates(entries);
        if let Some((cand, max_d)) = try_merged(tagged, fallback, |idx| try_var(&variants[idx])) {
          c.max_depth = c.max_depth.max(max_d);
          return cand;
        }
      } else if let Some(by_kind) = by_kind {
        for &idx in &by_kind[value_kind_idx(v)] {
          if let Some((cand, max_d)) = try_var(&variants[idx]) {
            c.max_depth = c.max_depth.max(max_d);
            return cand;
          }
        }
      } else {
        for var in *variants {
          if let Some((cand, max_d)) = try_var(var) {
            c.max_depth = c.max_depth.max(max_d);
            return cand;
          }
        }
      }
      if c.probe {
        c.failed = true;
        return Cow::Borrowed(val);
      }
      let base = c.format_path();
      let mut reasons = Vec::with_capacity(variants.len());
      for var in *variants {
        let mut vc = Ctx::new(&base, true);
        eval::<N, false>(var, v, &mut vc, d + 1);
        if RESOLVE && !vc.failed {
          eval::<N, true>(var, v, &mut vc, d + 1);
        }
        if let Some(e0) = vc.errs.pop() {
          reasons.push(if e0.path == base { e0.message } else { format!("{}: {}", e0.path, e0.message) });
        }
      }
      let s = if reasons.is_empty() { String::new() } else { format!(" ({})", reasons.join("; ")) };
      c.fail(|| format!("no union variant matched a {}{s}", v.kind()));
      Cow::Borrowed(val)
    }
    (_, got) => {
      c.fail(|| format!("expected {}, got {}", view.name(), got.kind()));
      Cow::Borrowed(val)
    }
  }
}

fn validate_node<N: EvalNode>(node: &N, value: &ConfigValue) -> Result<(), SchemaError> {
  let mut c = Ctx::new("$", true);
  eval::<N, false>(node, value, &mut c, 0);
  c.errs.into_iter().next().map_or(Ok(()), Err)
}
fn validate_all_at_node<N: EvalNode>(node: &N, value: &ConfigValue, path: &str) -> Result<(), Vec<SchemaError>> {
  let mut c = Ctx::new(path, false);
  eval::<N, false>(node, value, &mut c, 0);
  (!c.failed).then_some(()).ok_or(c.errs)
}
fn resolve_node<N: EvalNode>(node: &N, value: &ConfigValue) -> Result<ConfigValue, Vec<SchemaError>> {
  let mut c = Ctx::new("$", false);
  let resolved = eval::<N, true>(node, value, &mut c, 0);
  (!c.failed).then(|| resolved.into_owned()).ok_or(c.errs)
}

impl FieldView for Field {
  type Node = SchemaType;
  fn schema(&self) -> &SchemaType {
    &self.schema
  }
  fn required(&self) -> bool {
    self.required
  }
  fn default(&self) -> Option<DefaultView<'_>> {
    self.default.as_ref().map(DefaultView::Raw)
  }
}
impl EvalNode for SchemaType {
  type Field = Field;
  fn has_defaults(&self) -> bool {
    true
  }
  fn may_match(&self, val: &ConfigValue, d: usize) -> bool {
    use ConfigValue as V;
    if d >= MAX_SCHEMA_DEPTH {
      return false;
    }
    match self {
      Self::Any => true,
      Self::Null => matches!(val, V::Null),
      Self::Boolean => matches!(val, V::Bool(_)),
      Self::Number { .. } | Self::Integer { .. } => matches!(val, V::Int(_) | V::Float(_)),
      Self::String { .. } => matches!(val, V::String(_)),
      Self::Array { max_items, .. } => matches!(val, V::Array(a) if max_items.is_none_or(|m| a.len() <= m)),
      Self::Map { .. } => matches!(val, V::Object(_)),
      Self::Optional { inner } => matches!(val, V::Null) || inner.may_match(val, d + 1),
      Self::Union { variants } => variants.iter().any(|v| v.may_match(val, d + 1)),
      Self::Object { fields, strict } => {
        let V::Object(entries) = val else { return false };
        if fields.iter().any(|(k, f)| f.required && f.default.is_none() && !entries.contains_key(k.as_str())) {
          return false;
        }
        !*strict || entries.iter().all(|(u, _)| fields.contains_key(u))
      }
    }
  }
  fn view(&self) -> NodeView<'_, Self> {
    match self {
      Self::Any => NodeView::Any,
      Self::Null => NodeView::Null,
      Self::Boolean => NodeView::Boolean,
      Self::Number { min, max, integer } => NodeView::Number { min: min.map(NumericBound::Float), max: max.map(NumericBound::Float), integer: *integer },
      Self::Integer { min, max } => NodeView::Number { min: min.map(NumericBound::Int), max: max.map(NumericBound::Int), integer: true },
      Self::String { min_len, max_len, one_of } => NodeView::String { min_len: *min_len, max_len: *max_len, one_of: one_of.as_deref().map(OneOf::List) },
      Self::Array { items, max_items } => NodeView::Array { items, max_items: *max_items },
      Self::Object { fields, strict } => NodeView::Object { fields: ObjectFields::Map(fields), strict: *strict },
      Self::Map { values } => NodeView::Map { values },
      Self::Optional { inner } => NodeView::Optional { inner },
      Self::Union { variants } => NodeView::Union { variants, by_kind: None, discriminator: None },
    }
  }
}

const JSON_SCHEMA_DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";

impl SchemaType {
  pub fn object() -> ObjectBuilder {
    ObjectBuilder { fields: BTreeMap::new(), strict: true, last: None }
  }
  pub fn compile(&self) -> CompiledSchema {
    CompiledSchema { root: CompiledNode::compile(self) }
  }
  pub fn name(&self) -> &'static str {
    self.view().name()
  }
  pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> {
    validate_node(self, value)
  }
  pub fn validate_all(&self, value: &ConfigValue) -> Result<(), Vec<SchemaError>> {
    validate_all_at_node(self, value, "$")
  }
  pub fn validate_all_at(&self, value: &ConfigValue, path: &str) -> Result<(), Vec<SchemaError>> {
    validate_all_at_node(self, value, path)
  }
  pub fn resolve(&self, value: &ConfigValue) -> Result<ConfigValue, Vec<SchemaError>> {
    resolve_node(self, value)
  }
  pub fn to_json_schema(&self, title: Option<&str>, description: Option<&str>) -> ConfigValue {
    let mut entries = Vec::with_capacity(6);
    entries.push(("$schema".into(), ConfigValue::String(JSON_SCHEMA_DRAFT_2020_12.into())));
    if let Some(t) = title {
      entries.push(("title".into(), ConfigValue::String(t.into())));
    }
    if let Some(d) = description {
      entries.push(("description".into(), ConfigValue::String(d.into())));
    }
    self.write_json_schema(0, &mut entries);
    ConfigValue::object(entries)
  }
  fn to_json_schema_node(&self, depth: usize) -> ConfigValue {
    let mut entries = Vec::new();
    self.write_json_schema(depth, &mut entries);
    ConfigValue::object(entries)
  }
  fn write_json_schema(&self, depth: usize, out: &mut Vec<(String, ConfigValue)>) {
    use ConfigValue as V;
    if depth >= MAX_SCHEMA_DEPTH {
      return;
    }
    let int_len = |n: usize| V::Int(i64::try_from(n).unwrap_or(i64::MAX));
    match self {
      Self::Any => {}
      Self::Null => out.push(("type".into(), V::String("null".into()))),
      Self::Boolean => out.push(("type".into(), V::String("boolean".into()))),
      Self::Number { min, max, integer } => {
        out.push(("type".into(), V::String(if *integer { "integer" } else { "number" }.into())));
        if let Some(m) = min.filter(|v| v.is_finite()) {
          out.push(("minimum".into(), V::Float(m)));
        }
        if let Some(m) = max.filter(|v| v.is_finite()) {
          out.push(("maximum".into(), V::Float(m)));
        }
      }
      Self::Integer { min, max } => {
        out.push(("type".into(), V::String("integer".into())));
        if let Some(m) = min {
          out.push(("minimum".into(), V::Int(*m)));
        }
        if let Some(m) = max {
          out.push(("maximum".into(), V::Int(*m)));
        }
      }
      Self::String { min_len, max_len, one_of } => {
        out.push(("type".into(), V::String("string".into())));
        if let Some(m) = min_len {
          out.push(("minLength".into(), int_len(*m)));
        }
        if let Some(m) = max_len {
          out.push(("maxLength".into(), int_len(*m)));
        }
        if let Some(vals) = one_of {
          out.push(("enum".into(), V::Array(vals.iter().cloned().map(V::String).collect())));
        }
      }
      Self::Array { items, max_items } => {
        out.push(("type".into(), V::String("array".into())));
        out.push(("items".into(), items.to_json_schema_node(depth + 1)));
        if let Some(m) = max_items {
          out.push(("maxItems".into(), int_len(*m)));
        }
      }
      Self::Object { fields, strict } => {
        out.push(("type".into(), V::String("object".into())));
        let mut props = Vec::with_capacity(fields.len());
        let mut required = Vec::new();
        for (name, field) in fields {
          let mut prop = Vec::new();
          field.schema.write_json_schema(depth + 1, &mut prop);
          if let Some(desc) = &field.description {
            prop.push(("description".into(), V::String(desc.clone())));
          }
          if let Some(def) = &field.default {
            prop.push(("default".into(), def.clone()));
          }
          props.push((name.clone(), V::object(prop)));
          if field.required {
            required.push(V::String(name.clone()));
          }
        }
        out.push(("properties".into(), V::object(props)));
        if !required.is_empty() {
          out.push(("required".into(), V::Array(required)));
        }
        if *strict {
          out.push(("additionalProperties".into(), V::Bool(false)));
        }
      }
      Self::Union { variants } => {
        out.push(("anyOf".into(), V::Array(variants.iter().map(|v| v.to_json_schema_node(depth + 1)).collect())));
      }
      Self::Optional { inner } => {
        out.push(("anyOf".into(), V::Array(vec![inner.to_json_schema_node(depth + 1), V::object(vec![("type".into(), V::String("null".into()))])])));
      }
      Self::Map { values } => {
        out.push(("type".into(), V::String("object".into())));
        out.push(("additionalProperties".into(), values.to_json_schema_node(depth + 1)));
      }
    }
  }
}

#[derive(Debug, Clone)]
pub struct CompiledSchema {
  root: CompiledNode,
}
#[derive(Debug, Clone)]
struct CompiledNode {
  kind: CompiledKind,
  has_defaults: bool,
  kind_mask: u8,
}
#[derive(Debug, Clone)]
enum CompiledDefault {
  Resolved { value: ConfigValue, depth: usize },
  Raw(ConfigValue),
}
#[derive(Debug, Clone)]
struct CompiledField {
  schema: CompiledNode,
  required: bool,
  default: Option<CompiledDefault>,
}
#[derive(Debug, Clone)]
struct UnionDiscriminator {
  field: String,
  by_tag: FastMap<String, Vec<usize>>,
  fallback: Vec<usize>,
}
impl UnionDiscriminator {
  fn candidates(&self, entries: &ConfigObject) -> (&[usize], &[usize]) {
    let tagged = entries.get(&self.field).and_then(ConfigValue::as_str).and_then(|tag| self.by_tag.get(tag)).map_or(&[][..], Vec::as_slice);
    (tagged, self.fallback.as_slice())
  }
}

#[derive(Debug, Clone)]
enum CompiledKind {
  Any,
  Null,
  Boolean,
  Number { min: Option<NumericBound>, max: Option<NumericBound>, integer: bool },
  String { min_len: Option<usize>, max_len: Option<usize>, one_of: Option<(FastSet<String>, String)> },
  Array { items: Box<CompiledNode>, max_items: Option<usize> },
  Object { fields: Vec<(String, CompiledField)>, field_index: Option<FastSet<String>>, required_no_default: Vec<String>, strict: bool },
  Union { variants: Vec<CompiledNode>, by_kind: [Vec<usize>; 6], discriminator: Option<UnionDiscriminator> },
  Optional { inner: Box<CompiledNode> },
  Map { values: Box<CompiledNode> },
}

impl CompiledSchema {
  pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> {
    validate_node(&self.root, value)
  }
  pub fn validate_all(&self, value: &ConfigValue) -> Result<(), Vec<SchemaError>> {
    validate_all_at_node(&self.root, value, "$")
  }
  pub fn validate_all_at(&self, value: &ConfigValue, path: &str) -> Result<(), Vec<SchemaError>> {
    validate_all_at_node(&self.root, value, path)
  }
  pub fn resolve(&self, value: &ConfigValue) -> Result<ConfigValue, Vec<SchemaError>> {
    resolve_node(&self.root, value)
  }
}

impl FieldView for CompiledField {
  type Node = CompiledNode;
  fn schema(&self) -> &CompiledNode {
    &self.schema
  }
  fn required(&self) -> bool {
    self.required
  }
  fn default(&self) -> Option<DefaultView<'_>> {
    self.default.as_ref().map(|d| match d {
      CompiledDefault::Resolved { value, depth } => DefaultView::Resolved { value, depth: *depth },
      CompiledDefault::Raw(v) => DefaultView::Raw(v),
    })
  }
}
impl EvalNode for CompiledNode {
  type Field = CompiledField;
  fn has_defaults(&self) -> bool {
    self.has_defaults
  }
  fn may_match(&self, val: &ConfigValue, d: usize) -> bool {
    use ConfigValue as V;
    if d >= MAX_SCHEMA_DEPTH || (self.kind_mask & (1 << value_kind_idx(val))) == 0 {
      return false;
    }
    match &self.kind {
      CompiledKind::Array { max_items, .. } => matches!(val, V::Array(a) if max_items.is_none_or(|m| a.len() <= m)),
      CompiledKind::Optional { inner } => matches!(val, V::Null) || inner.may_match(val, d + 1),
      CompiledKind::Union { variants, by_kind, discriminator } => {
        if let (Some(disc), V::Object(entries)) = (discriminator, val) {
          let (tagged, fallback) = disc.candidates(entries);
          try_merged(tagged, fallback, |i| variants[i].may_match(val, d + 1).then_some(())).is_some()
        } else {
          by_kind[value_kind_idx(val)].iter().any(|&i| variants[i].may_match(val, d + 1))
        }
      }
      CompiledKind::Object { fields, field_index, required_no_default, strict } => {
        let V::Object(entries) = val else { return false };
        if required_no_default.iter().any(|k| !entries.contains_key(k.as_str())) {
          return false;
        }
        !*strict || entries.iter().all(|(u, _)| field_index.as_ref().map_or_else(|| fields.iter().any(|(k, _)| k == u), |set| set.contains(u)))
      }
      _ => true,
    }
  }
  fn view(&self) -> NodeView<'_, Self> {
    match &self.kind {
      CompiledKind::Any => NodeView::Any,
      CompiledKind::Null => NodeView::Null,
      CompiledKind::Boolean => NodeView::Boolean,
      CompiledKind::Number { min, max, integer } => NodeView::Number { min: *min, max: *max, integer: *integer },
      CompiledKind::String { min_len, max_len, one_of } => NodeView::String { min_len: *min_len, max_len: *max_len, one_of: one_of.as_ref().map(|(s, m)| OneOf::Compiled(s, m.as_str())) },
      CompiledKind::Array { items, max_items } => NodeView::Array { items, max_items: *max_items },
      CompiledKind::Object { fields, field_index, strict, .. } => NodeView::Object { fields: ObjectFields::Compiled { fields, index: field_index.as_ref() }, strict: *strict },
      CompiledKind::Map { values } => NodeView::Map { values },
      CompiledKind::Optional { inner } => NodeView::Optional { inner },
      CompiledKind::Union { variants, by_kind, discriminator } => NodeView::Union { variants, by_kind: Some(by_kind), discriminator: discriminator.as_ref() },
    }
  }
}

fn discriminator_tags(field: &CompiledField) -> Option<&FastSet<String>> {
  if field.required
    && field.default.is_none()
    && let CompiledKind::String { one_of: Some((set, _)), .. } = &field.schema.kind
    && !set.is_empty()
  {
    Some(set)
  } else {
    None
  }
}

fn build_union_discriminator(variants: &[CompiledNode], obj_indices: &[usize]) -> Option<UnionDiscriminator> {
  if obj_indices.len() < 2 {
    return None;
  }
  let mut stats: BTreeMap<&str, (usize, FastMap<&str, usize>)> = BTreeMap::new();
  for &idx in obj_indices {
    if let CompiledKind::Object { fields, .. } = &variants[idx].kind {
      for (k, f) in fields {
        if let Some(set) = discriminator_tags(f) {
          let (covered, counts) = stats.entry(k.as_str()).or_default();
          *covered += 1;
          for tag in set {
            *counts.entry(tag.as_str()).or_insert(0) += 1;
          }
        }
      }
    }
  }
  let mut best: Option<(&str, usize, usize)> = None;
  for (field, (covered, counts)) in stats {
    let max_bucket = counts.values().copied().max().unwrap_or(0);
    let worst = (obj_indices.len() - covered) + max_bucket;
    if best.is_none_or(|(_, bw, bc)| (worst, usize::MAX - covered) < (bw, usize::MAX - bc)) {
      best = Some((field, worst, covered));
    }
  }
  let best_field = best?.0;
  let mut by_tag: FastMap<String, Vec<usize>> = FastMap::new();
  let mut fallback = Vec::new();
  for &idx in obj_indices {
    if let CompiledKind::Object { fields, .. } = &variants[idx].kind
      && let Ok(pos) = fields.binary_search_by(|(k, _)| k.as_str().cmp(best_field))
      && let Some(set) = discriminator_tags(&fields[pos].1)
    {
      for tag in set {
        by_tag.entry(tag.clone()).or_default().push(idx);
      }
    } else {
      fallback.push(idx);
    }
  }
  Some(UnionDiscriminator { field: best_field.to_owned(), by_tag, fallback })
}

impl CompiledNode {
  fn compile(schema: &SchemaType) -> Self {
    match schema {
      SchemaType::Any => Self { kind: CompiledKind::Any, has_defaults: false, kind_mask: 0b11_1111 },
      SchemaType::Null => Self { kind: CompiledKind::Null, has_defaults: false, kind_mask: 1 << 0 },
      SchemaType::Boolean => Self { kind: CompiledKind::Boolean, has_defaults: false, kind_mask: 1 << 1 },
      SchemaType::Number { min, max, integer } => {
        Self { kind: CompiledKind::Number { min: min.map(NumericBound::Float), max: max.map(NumericBound::Float), integer: *integer }, has_defaults: false, kind_mask: 1 << 2 }
      }
      SchemaType::Integer { min, max } => {
        Self { kind: CompiledKind::Number { min: min.map(NumericBound::Int), max: max.map(NumericBound::Int), integer: true }, has_defaults: false, kind_mask: 1 << 2 }
      }
      SchemaType::String { min_len, max_len, one_of } => {
        let compiled_one_of = one_of.as_ref().map(|a| (a.iter().cloned().collect::<FastSet<_>>(), format!("value must be one of {a:?}")));
        Self { kind: CompiledKind::String { min_len: *min_len, max_len: *max_len, one_of: compiled_one_of }, has_defaults: false, kind_mask: 1 << 3 }
      }
      SchemaType::Array { items, max_items } => {
        let items = Self::compile(items);
        let has_defaults = items.has_defaults;
        Self { kind: CompiledKind::Array { items: Box::new(items), max_items: *max_items }, has_defaults, kind_mask: 1 << 4 }
      }
      SchemaType::Object { fields, strict } => {
        let (mut compiled_fields, mut required_no_default, mut has_defaults) = (Vec::with_capacity(fields.len()), Vec::new(), false);
        for (k, f) in fields {
          let cs = Self::compile(&f.schema);
          if f.default.is_some() || cs.has_defaults {
            has_defaults = true;
          }
          if f.required && f.default.is_none() {
            required_no_default.push(k.clone());
          }
          let default = f.default.as_ref().map(|def| {
            let mut c = Ctx::probe();
            let res = eval::<CompiledNode, true>(&cs, def, &mut c, 0);
            if !c.failed { CompiledDefault::Resolved { value: res.into_owned(), depth: c.max_depth } } else { CompiledDefault::Raw(def.clone()) }
          });
          compiled_fields.push((k.clone(), CompiledField { schema: cs, required: f.required, default }));
        }
        let field_index = (*strict && compiled_fields.len() > OBJECT_INDEX_THRESHOLD).then(|| compiled_fields.iter().map(|(k, _)| k.clone()).collect());
        Self { kind: CompiledKind::Object { fields: compiled_fields, field_index, required_no_default, strict: *strict }, has_defaults, kind_mask: 1 << 5 }
      }
      SchemaType::Union { variants } => {
        let (mut compiled, mut by_kind, mut has_defaults, mut kind_mask) = (Vec::with_capacity(variants.len()), <[Vec<usize>; 6]>::default(), false, 0u8);
        for (i, v) in variants.iter().enumerate() {
          let cv = Self::compile(v);
          has_defaults |= cv.has_defaults;
          kind_mask |= cv.kind_mask;
          for (k, bucket) in by_kind.iter_mut().enumerate() {
            if (cv.kind_mask & (1 << k)) != 0 {
              bucket.push(i);
            }
          }
          compiled.push(cv);
        }
        let discriminator = build_union_discriminator(&compiled, &by_kind[5]);
        Self { kind: CompiledKind::Union { variants: compiled, by_kind, discriminator }, has_defaults, kind_mask }
      }
      SchemaType::Optional { inner } => {
        let inner = Self::compile(inner);
        let (has_defaults, kind_mask) = (inner.has_defaults, (1 << 0) | inner.kind_mask);
        Self { kind: CompiledKind::Optional { inner: Box::new(inner) }, has_defaults, kind_mask }
      }
      SchemaType::Map { values } => {
        let values = Self::compile(values);
        let has_defaults = values.has_defaults;
        Self { kind: CompiledKind::Map { values: Box::new(values) }, has_defaults, kind_mask: 1 << 5 }
      }
    }
  }
}
