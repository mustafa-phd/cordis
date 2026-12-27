use crate::format::check_format;
use crate::schema::{Field, MAX_SCHEMA_DEPTH, MAX_SCHEMA_NODES, ObjectAdditional, SchemaType, StringFormat};
use crate::value::{ConfigObject, ConfigValue, I64_MIN_F64, PathSegment, SlotTable, cmp_i64_f64, deep_equal, f64_as_exact_i64, hash_config_value, hash_seed, hash_str_with_seed, wymix};
use serde::{Deserialize, Serialize};
use std::{cell::RefCell, cmp::Ordering, collections::HashMap, fmt};
const MAX_EVAL_STEPS: usize = 16_384;
const INDEX_THRESHOLD: usize = 8;
const NO_IDX: u32 = u32::MAX;
const ADDL_OPEN: u32 = u32::MAX - 1;
const NUM_INT: u8 = 1;
const NUM_MIN: u8 = 2;
const NUM_MAX: u8 = 4;
const NUM_EMIN: u8 = 8;
const NUM_EMAX: u8 = 16;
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
type RawError = (Vec<PathSegment>, Result<String, (&'static str, Vec<(String, String)>, usize)>);
type EvalErr = Option<Box<RawError>>;
#[cold]
fn into_schema_error(raw: EvalErr) -> SchemaError {
  use fmt::Write as _;
  let Some(raw) = raw else { return SchemaError { path: "$".into(), message: String::new() } };
  let ((segs, msg), mut path) = (*raw, String::from("$"));
  segs.iter().rev().for_each(|s| {
    _ = match s {
      PathSegment::Key(k) => write!(path, ".{k}"),
      PathSegment::Index(i) => write!(path, "[{i}]"),
    }
  });
  let message = match msg {
    Ok(m) => m,
    Err((k, r, _)) if r.is_empty() => format!("no union variant matched a {k}"),
    Err((k, r, t)) => {
      let body = r.into_iter().map(|(sp, m)| if sp == "$" { m } else { format!("{path}{}: {m}", &sp[1..]) }).collect::<Vec<_>>().join("; ");
      format!("no union variant matched a {k} ({body}{})", if t > 8 { format!("; ... and {} more", t - 8) } else { String::new() })
    }
  };
  SchemaError { path, message }
}
#[inline(always)]
fn err_plain<const SILENT: bool>(msg: impl FnOnce() -> String) -> EvalErr {
  (!SILENT).then(|| Box::new((Vec::new(), Ok(msg()))))
}
#[cold]
#[inline(never)]
fn push_key(mut err: EvalErr, k: &str) -> EvalErr {
  _ = err.as_mut().map(|e| e.0.push(PathSegment::Key(k.to_owned())));
  err
}
#[cold]
#[inline(never)]
fn push_idx_seg(mut err: EvalErr, i: usize) -> EvalErr {
  _ = err.as_mut().map(|e| e.0.push(PathSegment::Index(i)));
  err
}
#[cold]
#[inline(never)]
fn err_prop_name(err: EvalErr, key: &str) -> EvalErr {
  let se = into_schema_error(err);
  Some(Box::new((Vec::new(), Ok(format!("invalid property name \"{key}\": {}", se.message)))))
}
#[inline(always)]
fn err_key<const SILENT: bool>(err: EvalErr, k: &str) -> EvalErr {
  if SILENT { None } else { push_key(err, k) }
}
#[inline(always)]
fn err_idx<const SILENT: bool>(err: EvalErr, i: usize) -> EvalErr {
  if SILENT { None } else { push_idx_seg(err, i) }
}
#[cold]
fn limit_err(step: bool) -> String {
  if step { format!("schema evaluation step budget exceeded (limit: {MAX_EVAL_STEPS})") } else { format!("schema validation nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})") }
}
#[inline(always)]
fn consume_step<const SILENT: bool>(steps: &mut usize) -> Result<(), EvalErr> {
  (*steps > 0).then(|| *steps -= 1).ok_or_else(|| err_plain::<SILENT>(|| limit_err(true)))
}
fn push_idx<T>(v: &mut Vec<T>, x: T) -> u32 {
  (v.push(x), v.len() as u32 - 1).1
}
#[inline(always)]
fn eq_span(bytes: &[u8], (s, e): Span, key: &[u8]) -> bool {
  let (s, e) = (s as usize, e as usize);
  e - s == key.len() && &bytes[s..e] == key
}
#[cold]
fn float_int_err(f: f64, req_int: bool) -> Option<String> {
  match f {
    f if !f.is_finite() => Some(format!("expected finite number, got {f}")),
    f if req_int && !(I64_MIN_F64..-I64_MIN_F64).contains(&f) => Some(format!("{f} is outside 64-bit signed integer range")),
    f if req_int && (f as i64) as f64 != f => Some(format!("expected integer, got {f}")),
    _ => None,
  }
}
#[cfg_attr(not(debug_assertions), inline(always))]
fn check_i64<const SILENT: bool>(val: &ConfigValue, (min, max, mult): (i64, i64, Option<i64>)) -> Result<(), EvalErr> {
  let bnd = |v: &dyn fmt::Display, i: i64| format!("{v} {} {}", if i < min { "is below the minimum" } else { "is above the maximum" }, if i < min { min } else { max });
  let i = match *val {
    ConfigValue::Int(i) if i >= min && i <= max => i,
    ConfigValue::Float(f) if f64_as_exact_i64(f).is_some_and(|i| i >= min && i <= max) => f as i64,
    ConfigValue::Int(i) => return Err(err_plain::<SILENT>(|| bnd(&i, i))),
    ConfigValue::Float(f) => return Err(err_plain::<SILENT>(|| float_int_err(f, true).unwrap_or_else(|| bnd(&f, f as i64)))),
    _ => return Err(err_plain::<SILENT>(|| format!("expected number, got {}", val.kind()))),
  };
  mult
    .filter(|&s| s <= 0 || i % s != 0)
    .map_or(Ok(()), |s| Err(err_plain::<SILENT>(|| if s <= 0 { format!("invalid multipleOf {s}: expected positive integer") } else { format!("{i} is not a multiple of {s}") })))
}
trait EvalMode: Default {
  const RESOLVE: bool;
  fn from_opt(o: Option<ConfigValue>) -> Self;
}
impl EvalMode for () {
  const RESOLVE: bool = false;
  fn from_opt(_: Option<ConfigValue>) {}
}
impl EvalMode for Option<ConfigValue> {
  const RESOLVE: bool = true;
  fn from_opt(o: Option<ConfigValue>) -> Self {
    o
  }
}
fn check_f64<const SILENT: bool>(val: &ConfigValue, (min, max, flags, mult): (f64, f64, u8, Option<f64>)) -> Result<(), EvalErr> {
  let (o_min, o_max) = match *val {
    ConfigValue::Float(f) => float_int_err(f, (flags & NUM_INT) != 0).map_or(Ok((f.partial_cmp(&min), f.partial_cmp(&max))), |m| Err(err_plain::<SILENT>(|| m)))?,
    ConfigValue::Int(_) if (flags & (NUM_MIN | NUM_MAX)) == 0 => (Some(Ordering::Equal), Some(Ordering::Equal)),
    ConfigValue::Int(i) if i.unsigned_abs() <= (1u64 << 53) => ((i as f64).partial_cmp(&min), (i as f64).partial_cmp(&max)),
    ConfigValue::Int(i) => (cmp_i64_f64(i, min), cmp_i64_f64(i, max)),
    _ => return Err(err_plain::<SILENT>(|| format!("expected number, got {}", val.kind()))),
  };
  for (has, ord, b, bad, excl, is_min) in
    [((flags & NUM_MIN) != 0, o_min, min, Ordering::Less, (flags & NUM_EMIN) != 0, true), ((flags & NUM_MAX) != 0, o_max, max, Ordering::Greater, (flags & NUM_EMAX) != 0, false)]
  {
    if has && !ord.is_some_and(|o| o != bad && (!excl || o != Ordering::Equal)) {
      let msg = ["is above the maximum", "must be less than", "is below the minimum", "must be greater than"][usize::from(is_min) * 2 + usize::from(excl)];
      return Err(err_plain::<SILENT>(|| match (ord, val) {
        (None, _) => format!("invalid {} bound {b}", if is_min { "minimum" } else { "maximum" }),
        (_, ConfigValue::Float(f)) => format!("{f} {msg} {b}"),
        (_, ConfigValue::Int(i)) => format!("{i} {msg} {b}"),
        _ => String::new(),
      }));
    }
  }
  let Some(step) = mult else { return Ok(()) };
  (step.is_finite() && step > 0.0).then_some(()).ok_or_else(|| err_plain::<SILENT>(|| format!("invalid multipleOf {step}: expected positive finite number")))?;
  let is_mult = |f: f64| f == 0.0 || if !(f / step).is_finite() { (f % step) == 0.0 } else { (f - (f / step).round() * step).abs() <= (8.0 * f64::EPSILON * f.abs().max(step)).min(step * 0.25) };
  match *val {
    ConfigValue::Int(i) => f64_as_exact_i64(step).map_or_else(|| (!is_mult(i as f64)).then(|| (i as f64).to_string()), |si| (i % si != 0).then(|| i.to_string())),
    ConfigValue::Float(f) if f.is_finite() && !is_mult(f) => Some(f.to_string()),
    _ => None,
  }
  .map_or(Ok(()), |s| Err(err_plain::<SILENT>(|| format!("{s} is not a multiple of {step}"))))
}
#[cfg_attr(not(debug_assertions), inline(always))]
fn check_str<const SILENT: bool>(s: &str, min_len: usize, max_len: usize, format: Option<StringFormat>) -> Result<(), EvalErr> {
  let (blen, clen) = (s.len(), || if s.is_ascii() { s.len() } else { s.bytes().filter(|&b| (b as i8) >= -64).count() });
  if blen < min_len || (((min_len > 1 && blen < min_len.saturating_mul(4)) || blen > max_len) && !(min_len..=max_len).contains(&clen())) {
    return Err(err_plain::<SILENT>(|| if blen < min_len || clen() < min_len { format!("string shorter than {min_len} chars") } else { format!("string longer than {max_len} chars") }));
  }
  format.filter(|&fmt| !check_format(fmt, s)).map_or(Ok(()), |fmt| Err(err_plain::<SILENT>(|| format!("string does not match format \"{}\"", fmt.as_str()))))
}
#[cfg_attr(not(debug_assertions), inline(always))]
fn check_len<const SILENT: bool>(len: usize, min: usize, max: usize, noun: &str) -> Result<(), EvalErr> {
  if len < min || len > max { Err(err_plain::<SILENT>(|| if len < min { format!("fewer than {min} {noun}") } else { format!("more than {max} {noun}") })) } else { Ok(()) }
}
#[cfg_attr(not(debug_assertions), inline(always))]
fn check_unique<const SILENT: bool>(arr: &[ConfigValue]) -> Result<(), EvalErr> {
  let dup = if arr.len() <= INDEX_THRESHOLD {
    (1..arr.len()).find(|&i| arr[..i].iter().any(|p| deep_equal(p, &arr[i])))
  } else {
    let mut t = SlotTable::with_capacity(arr.len());
    arr.iter().enumerate().find_map(|(i, it)| {
      let h = hash_config_value(it);
      t.lookup_or_empty(h, |p| deep_equal(&arr[p], it)).map_or_else(|pos| (t.set_slot(pos, h, i), None).1, |_| Some(i))
    })
  };
  dup.map_or(Ok(()), |i| Err(err_idx::<SILENT>(err_plain::<SILENT>(|| "duplicate array item".to_owned()), i)))
}
fn cow_vec<'a, T: Clone>(out: &'a mut Option<Vec<T>>, prefix: &[T], cap: usize) -> &'a mut Vec<T> {
  out.get_or_insert_with(|| {
    let mut v = Vec::with_capacity(cap);
    v.extend_from_slice(prefix);
    v
  })
}
type Span = (u32, u32);
type CompiledField = (Span, u32, u32);
type CompiledStrSet = (Span, Option<(u64, SlotTable)>);
type CompiledObject = (Span, u32, Span, usize, usize, u32, u32, u32);
type DetectedTag<'a> = (&'a str, u64, Vec<&'a str>, Option<(u64, SlotTable)>);
#[inline(never)]
fn all_ints_in_range(arr: &[ConfigValue], min: i64, max: i64) -> bool {
  let (lo, span, (chunks, rem)) = (min as u64, (max as u64).wrapping_sub(min as u64), arr.as_chunks::<8>());
  #[inline(always)]
  fn scan(c: &[[ConfigValue; 8]], r: &[ConfigValue], ok: impl Fn(&ConfigValue) -> bool) -> bool {
    c.iter().all(|x| ok(&x[0]) & ok(&x[1]) & ok(&x[2]) & ok(&x[3]) & ok(&x[4]) & ok(&x[5]) & ok(&x[6]) & ok(&x[7])) && r.iter().all(ok)
  }
  if min == 0 {
    scan(chunks, rem, |v| matches!(*v, ConfigValue::Int(n) if (n as u64) <= span))
  } else {
    scan(chunks, rem, |v| matches!(*v, ConfigValue::Int(n) if (n as u64).wrapping_sub(lo) <= span))
  }
}
fn tag_of(f: &Field) -> Option<&str> {
  (f.required && f.default.is_none()).then(|| match &f.schema {
    SchemaType::String { min_len, max_len, one_of: Some(vs), format }
      if vs.len() == 1 && ((min_len.is_none() && max_len.is_none() && format.is_none()) || check_str::<true>(&vs[0], min_len.unwrap_or(0), max_len.unwrap_or(usize::MAX), *format).is_ok()) =>
    {
      Some(vs[0].as_str())
    }
    SchemaType::Const(ConfigValue::String(s)) => Some(s.as_str()),
    _ => None,
  })?
}
fn detect_tag(variants: &[SchemaType]) -> Option<DetectedTag<'_>> {
  let SchemaType::Object { fields: first, .. } = (variants.len() >= 2).then(|| variants.first()).flatten()? else { return None };
  let seed = hash_seed();
  'cand: for (k, _) in first.iter().filter(|(_, f)| tag_of(f).is_some()) {
    let (mut tags, mut table) = (Vec::with_capacity(variants.len()), (variants.len() >= INDEX_THRESHOLD).then(|| SlotTable::with_capacity(variants.len())));
    for var in variants {
      let SchemaType::Object { fields, .. } = var else { return None };
      let Some(tag) = fields.get(k).and_then(tag_of) else { continue 'cand };
      if let Some(t) = &mut table {
        let h = hash_str_with_seed(tag, seed);
        let Err(pos) = t.lookup_or_empty(h, |i| tags[i] == tag) else { continue 'cand };
        t.set_slot(pos, h, tags.len());
      } else if tags.contains(&tag) {
        continue 'cand;
      }
      tags.push(tag);
    }
    return Some((k.as_str(), hash_str_with_seed(k, seed), tags, table.map(|t| (seed, t))));
  }
  None
}
#[cfg_attr(not(debug_assertions), inline(always))]
fn find_span<T>(lookup: Option<&(u64, SlotTable)>, bytes: &[u8], items: &[T], span: impl Fn(&T) -> Span, key: &str) -> Option<usize> {
  lookup.map_or_else(|| items.iter().position(|x| eq_span(bytes, span(x), key.as_bytes())), |(s, t)| t.get_hashed(hash_str_with_seed(key, *s), |i| eq_span(bytes, span(&items[i]), key.as_bytes())))
}
#[derive(Debug, Clone, Copy)]
enum CompiledNode {
  Boolean,
  Number(u32),
  Integer32(i32, i32),
  Integer(u32),
  String(u32, u32),
  StringConst(Span),
  StringRule(u32),
  Tuple(u32),
  Object(u32, bool),
  Union(u32),
  AllOf(Span),
  Optional(u32),
  Const(u32),
  Enum(u32),
  Conditional(u32),
  Ref(u32),
  UnresolvedRef(Span),
  PropertyNames(u32, u32),
  Limit(bool),
}
const _: () = assert!(std::mem::size_of::<CompiledNode>() <= 16);
#[derive(Debug, Clone, Default)]
pub struct CompiledSchema {
  nodes: Vec<CompiledNode>,
  has_defaults: Vec<bool>,
  numbers: Vec<(f64, f64, u8, Option<f64>)>,
  integers: Vec<(i64, i64, Option<i64>)>,
  objects: Vec<CompiledObject>,
  obj_lookups: Vec<(u64, SlotTable)>,
  bitmasks: Vec<u64>,
  fields: Vec<CompiledField>,
  defaults: Vec<(u32, ConfigValue, u8, bool)>,
  unions: Vec<(Span, bool, u8, [u32; 6], u32)>,
  union_tags: Vec<(Span, u64, CompiledStrSet)>,
  variants: Vec<(u32, u8)>,
  str_rules: Vec<(usize, usize, Option<StringFormat>, Option<CompiledStrSet>)>,
  vals: Vec<ConfigValue>,
  enums: Vec<(Span, Option<SlotTable>)>,
  tuples: Vec<(Span, u32, usize, usize, bool)>,
  strings: String,
  str_spans: Vec<Span>,
  dep_reqs: Vec<(Span, Span)>,
  conditionals: Vec<(u32, u32, u32)>,
}
impl CompiledSchema {
  #[inline(always)]
  fn str_at(&self, (s, e): Span) -> &str {
    &self.strings[s as usize..e as usize]
  }
  fn push_str(&mut self, s: &str) -> Span {
    let st = self.strings.len() as u32;
    self.strings.push_str(s);
    (st, self.strings.len() as u32)
  }
  #[inline(always)]
  fn variant_slice(&self, (s, e): Span) -> &[(u32, u8)] {
    &self.variants[s as usize..e as usize]
  }
  #[inline]
  pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> {
    self.eval_val::<false>(0, value, 0, &mut { MAX_EVAL_STEPS }).map_err(into_schema_error)
  }
  pub fn resolve(&self, value: &ConfigValue) -> Result<ConfigValue, SchemaError> {
    if !self.has_defaults[0] {
      self.validate(value).map(|()| value.clone())
    } else {
      self.eval_node::<false, Option<ConfigValue>>(0, value, 0, &mut { MAX_EVAL_STEPS }).map(|o| o.unwrap_or_else(|| value.clone())).map_err(into_schema_error)
    }
  }
  fn push_str_set<'a>(&mut self, vals: impl IntoIterator<Item = &'a str, IntoIter: ExactSizeIterator>, lookup: Option<(u64, SlotTable)>) -> CompiledStrSet {
    let (iter, start) = (vals.into_iter(), self.str_spans.len() as u32);
    self.str_spans.reserve(iter.len());
    for v in iter {
      let sp = self.push_str(v);
      self.str_spans.push(sp);
    }
    ((start, self.str_spans.len() as u32), lookup)
  }
  fn compile_from(schema: &SchemaType) -> Self {
    let (nodes, has_defaults, fields, bitmasks) = (Vec::with_capacity(64), Vec::with_capacity(64), Vec::with_capacity(32), Vec::with_capacity(64));
    let mut c = Self { nodes, has_defaults, fields, bitmasks, strings: String::with_capacity(256), ..Self::default() };
    let (mut defs, mut has_refs) = (HashMap::new(), false);
    if c.compile_node(schema, 0, &mut defs, &mut has_refs).is_none() {
      return Self { nodes: vec![CompiledNode::Limit(true)], has_defaults: vec![false], ..Self::default() };
    }
    _ = has_refs.then(|| c.propagate_has_defaults());
    c.compute_union_kind_masks();
    for di in (0..c.defaults.len()).rev() {
      let (node, sd) = (c.defaults[di].0, usize::from(c.defaults[di].2));
      if !c.has_defaults[node as usize] && sd < MAX_SCHEMA_DEPTH && c.validate_leaf(node, &c.defaults[di].1) {
        c.defaults[di].3 = true;
      } else if let Ok(out) = c.eval_node::<true, Option<ConfigValue>>(node, &c.defaults[di].1, sd, &mut { MAX_EVAL_STEPS }) {
        c.defaults[di].3 = true;
        _ = out.map(|v| c.defaults[di].1 = v);
      }
    }
    c
  }
  fn compute_union_kind_masks(&mut self) {
    if self.unions.iter().all(|u| u.4 != NO_IDX) {
      return;
    }
    let mut masks = vec![0u8; self.nodes.len()];
    while (0..self.nodes.len()).rev().fold(false, |ch, i| {
      let m = match self.nodes[i] {
        CompiledNode::Boolean => 2,
        CompiledNode::Number(_) | CompiledNode::Integer32(..) | CompiledNode::Integer(_) => 4,
        CompiledNode::String(..) | CompiledNode::StringConst(_) | CompiledNode::StringRule(_) => 8,
        CompiledNode::Tuple(_) => 16,
        CompiledNode::Object(..) => 32,
        CompiledNode::Optional(inner) => 1 | masks[inner as usize],
        CompiledNode::Ref(t) | CompiledNode::PropertyNames(t, _) => masks[t as usize],
        CompiledNode::Union(uid) => self.variant_slice(self.unions[uid as usize].0).iter().fold(0u8, |a, &(v, _)| a | masks[v as usize]),
        CompiledNode::AllOf(vspan) => self.variant_slice(vspan).iter().fold(63u8, |a, &(v, _)| a & masks[v as usize]),
        CompiledNode::Const(ci) => 1u8 << self.vals[ci as usize].kind_idx(),
        CompiledNode::Enum(ei) => self.vals[self.enums[ei as usize].0.0 as usize..self.enums[ei as usize].0.1 as usize].iter().fold(0u8, |a, v| a | (1u8 << v.kind_idx())),
        CompiledNode::Conditional(ci) => {
          let (ic, tc, ec) = self.conditionals[ci as usize];
          (if tc != NO_IDX { masks[ic as usize] & masks[tc as usize] } else { masks[ic as usize] }) | if ec != NO_IDX { masks[ec as usize] } else { 63 }
        }
        CompiledNode::UnresolvedRef(_) | CompiledNode::Limit(_) => 63,
      };
      if m != masks[i] { (masks[i] = m, true).1 } else { ch }
    }) {}
    for u in self.unions.iter_mut().filter(|u| u.4 == NO_IDX) {
      let (s, e, mut all, mut twice) = (u.0.0 as usize, u.0.1 as usize, 0u8, 0u8);
      self.variants[s..e].iter_mut().for_each(|(v, vm)| (*vm, twice, all) = (masks[*v as usize], twice | (all & masks[*v as usize]), all | masks[*v as usize]));
      u.2 = all;
      u.3 = std::array::from_fn(|k| (((all & !twice) & (1u8 << k)) != 0).then(|| self.variants[s..e].iter().find_map(|&(v, m)| ((m & (1u8 << k)) != 0).then_some(v))).flatten().unwrap_or(NO_IDX));
    }
  }
  fn propagate_has_defaults(&mut self) {
    while (0..self.nodes.len()).fold(false, |ch, i| {
      let has = |n: u32| n < ADDL_OPEN && self.has_defaults[n as usize];
      let any = |sp: Span| self.variant_slice(sp).iter().any(|&(v, _)| has(v));
      let hd = !self.has_defaults[i]
        && match self.nodes[i] {
          CompiledNode::Ref(t) | CompiledNode::Optional(t) | CompiledNode::PropertyNames(t, _) => has(t),
          CompiledNode::Object(oid, _) => self.fields[self.objects[oid as usize].0.0 as usize..self.objects[oid as usize].0.1 as usize].iter().any(|cf| has(cf.1)) || has(self.objects[oid as usize].1),
          CompiledNode::Union(uid) => any(self.unions[uid as usize].0),
          CompiledNode::AllOf(vspan) => any(vspan),
          CompiledNode::Tuple(tid) => any(self.tuples[tid as usize].0) || has(self.tuples[tid as usize].1),
          CompiledNode::Conditional(ci) => has(self.conditionals[ci as usize].1) || has(self.conditionals[ci as usize].2),
          _ => false,
        };
      if hd { (self.has_defaults[i] = true, true).1 } else { ch }
    }) {}
  }
  fn compile_node<'a>(&mut self, s: &'a SchemaType, d: usize, defs: &mut HashMap<&'a str, u32>, hr: &mut bool) -> Option<(u32, bool)> {
    let idx = (self.nodes.len() < MAX_SCHEMA_NODES).then(|| (self.has_defaults.push(false), push_idx(&mut self.nodes, CompiledNode::Boolean)).1)?;
    Some((idx, self.compile_into_slot(idx as usize, s, d, defs, hr)?))
  }
  fn compile_into_slot<'a>(&mut self, idx: usize, schema: &'a SchemaType, depth: usize, defs: &mut HashMap<&'a str, u32>, hr: &mut bool) -> Option<bool> {
    if depth >= MAX_SCHEMA_DEPTH {
      self.nodes[idx] = CompiledNode::Limit(false);
      return Some(false);
    }
    let (node, has_def) = match schema {
      SchemaType::Boolean => (CompiledNode::Boolean, false),
      SchemaType::Number { min, max, integer, exclusive_min, exclusive_max, multiple_of } => {
        let pick = |incl: Option<f64>, excl: Option<f64>, hb: u8, eb: u8, is_min: bool| match (incl, excl) {
          (Some(a), Some(b)) if !a.is_nan() && (b.is_nan() || if is_min { b >= a } else { b <= a }) => (b, hb | eb),
          (Some(a), _) => (a, hb),
          (None, Some(b)) => (b, hb | eb),
          _ => (0.0, 0),
        };
        let ((lo, fl), (hi, fh)) = (pick(*min, *exclusive_min, NUM_MIN, NUM_EMIN, true), pick(*max, *exclusive_max, NUM_MAX, NUM_EMAX, false));
        (CompiledNode::Number(push_idx(&mut self.numbers, (lo, hi, u8::from(*integer) | fl | fh, *multiple_of))), false)
      }
      SchemaType::Integer { min, max, exclusive_min, exclusive_max, multiple_of } => {
        let (a, b) = (min.unwrap_or(i64::MIN), max.unwrap_or(i64::MAX));
        let (lo, hi) =
          if *exclusive_min == Some(i64::MAX) || *exclusive_max == Some(i64::MIN) { (1, 0) } else { (exclusive_min.map_or(a, |e| a.max(e + 1)), exclusive_max.map_or(b, |e| b.min(e - 1))) };
        let n = multiple_of.is_none().then(|| i32::try_from(lo).ok().zip(i32::try_from(hi).ok())).flatten();
        (n.map_or_else(|| CompiledNode::Integer(push_idx(&mut self.integers, (lo, hi, *multiple_of))), |(a, b)| CompiledNode::Integer32(a, b)), false)
      }
      SchemaType::String { min_len: None, max_len: None, one_of: Some(vs), format: None } if vs.len() == 1 => (CompiledNode::StringConst(self.push_str(&vs[0])), false),
      SchemaType::String { min_len, max_len, one_of: None, format: None } if min_len.is_none_or(|n| n <= u32::MAX as usize) && max_len.is_none_or(|n| n < u32::MAX as usize) => {
        (CompiledNode::String(min_len.unwrap_or(0) as u32, max_len.map_or(u32::MAX, |n| n as u32)), false)
      }
      SchemaType::String { min_len, max_len, one_of, format } => {
        let s = hash_seed();
        let set = one_of.as_ref().map(|vs| self.push_str_set(vs.iter().map(String::as_str), (vs.len() >= INDEX_THRESHOLD).then(|| (s, SlotTable::build(vs.len(), |i| hash_str_with_seed(&vs[i], s))))));
        (CompiledNode::StringRule(push_idx(&mut self.str_rules, (min_len.unwrap_or(0), max_len.unwrap_or(usize::MAX), *format, set))), false)
      }
      SchemaType::Array { items, max_items, min_items, unique_items } => {
        let (c, hd) = self.compile_node(items, depth + 1, defs, hr)?;
        (CompiledNode::Tuple(push_idx(&mut self.tuples, ((0, 0), c, min_items.unwrap_or(0), max_items.unwrap_or(usize::MAX), *unique_items))), hd)
      }
      SchemaType::Optional { inner } => self.compile_node(inner, depth + 1, defs, hr).map(|(c, hd)| (CompiledNode::Optional(c), hd))?,
      SchemaType::Map { values, min_properties, max_properties } => {
        let ((c, hd), ms) = (self.compile_node(values, depth + 1, defs, hr)?, (self.bitmasks.extend_from_slice(&[0, 0]), self.bitmasks.len() as u32 - 2).1);
        (CompiledNode::Object(push_idx(&mut self.objects, ((0, 0), c, (0, 0), min_properties.unwrap_or(0), max_properties.unwrap_or(usize::MAX), NO_IDX, ms, NO_IDX)), true), hd)
      }
      SchemaType::Object { fields, additional, min_properties, max_properties, dependent_required } => {
        let (fs, flen, ms, mut any_def) = (self.fields.len(), fields.len(), self.bitmasks.len(), false);
        (self.nodes.len().saturating_add(flen) <= MAX_SCHEMA_NODES).then_some(())?;
        let words = flen.div_ceil(64).max(1);
        self.bitmasks.resize(ms + words * 2, 0);
        self.fields.resize(fs + flen, ((0, 0), 0, NO_IDX));
        self.nodes.reserve(flen);
        for (i, (k, f)) in fields.iter().enumerate() {
          let (bit, sp, (cn, chd)) = (1u64 << (i & 63), self.push_str(k), self.compile_node(&f.schema, depth + 1, defs, hr)?);
          _ = f.required.then(|| self.bitmasks[ms + (i >> 6)] |= bit);
          let def_idx = f.default.as_ref().map_or(NO_IDX, |d| {
            any_def = true;
            self.bitmasks[ms + words + (i >> 6)] |= bit;
            push_idx(&mut self.defaults, (cn, d.clone(), (depth + 1) as u8, false))
          });
          any_def |= chd;
          self.fields[fs + i] = (sp, cn, def_idx);
        }
        let addl = additional.as_opt().map_or(Some(ADDL_OPEN), |o| o.map_or(Some(NO_IDX), |s| self.compile_node(s, depth + 1, defs, hr).map(|(n, hd)| (any_def |= hd, n).1)))?;
        let (fs_s, st) = (&self.fields[fs..fs + flen], &self.strings);
        let lookup = (flen > INDEX_THRESHOLD)
          .then(hash_seed)
          .map_or(NO_IDX, |s| push_idx(&mut self.obj_lookups, (s, SlotTable::build(flen, |i| hash_str_with_seed(&st[fs_s[i].0.0 as usize..fs_s[i].0.1 as usize], s)))));
        let dep_start = self.dep_reqs.len() as u32;
        for (t, r) in dependent_required.iter().filter(|(_, r)| !r.is_empty()) {
          let (ts, rs) = (self.push_str(t), self.push_str_set(r.iter().map(String::as_str), None).0);
          self.dep_reqs.push((ts, rs));
        }
        let obj = ((fs as u32, (fs + flen) as u32), addl, (dep_start, self.dep_reqs.len() as u32), min_properties.unwrap_or(0), max_properties.unwrap_or(usize::MAX), lookup, ms as u32, NO_IDX);
        (CompiledNode::Object(push_idx(&mut self.objects, obj), false), any_def)
      }
      SchemaType::Union { variants } | SchemaType::OneOf { variants } => {
        let tag_idx = detect_tag(variants).map_or(NO_IDX, |(f, h, tags, l)| {
          self.objects.reserve(variants.len());
          let (sp, set) = (self.push_str(f), self.push_str_set(tags, l));
          push_idx(&mut self.union_tags, (sp, h, set))
        });
        let fm = if tag_idx != NO_IDX { 32 } else { 0 };
        let (vspan, any_def) = self.compile_variants(variants, depth + 1, fm, defs, hr)?;
        (CompiledNode::Union(push_idx(&mut self.unions, (vspan, matches!(schema, SchemaType::OneOf { .. }), fm, [NO_IDX; 6], tag_idx))), any_def)
      }
      SchemaType::AllOf { variants } => self.compile_variants(variants, depth + 1, 63, defs, hr).map(|(v, hd)| (CompiledNode::AllOf(v), hd))?,
      SchemaType::Tuple { prefix_items, rest, min_items, max_items, unique_items } => {
        let ((prefix, mut any_def), max) = (self.compile_variants(prefix_items, depth + 1, 63, defs, hr)?, max_items.unwrap_or(usize::MAX));
        let (rest_node, fmax) = rest
          .as_opt()
          .map_or(Some((NO_IDX, max)), |o| o.map_or(Some((NO_IDX, max.min(prefix_items.len()))), |s| self.compile_node(s, depth + 1, defs, hr).map(|(rn, rhd)| (any_def |= rhd, (rn, max)).1)))?;
        (CompiledNode::Tuple(push_idx(&mut self.tuples, (prefix, rest_node, min_items.unwrap_or(0), fmax, *unique_items))), any_def)
      }
      SchemaType::Const(v) => (CompiledNode::Const(push_idx(&mut self.vals, v.clone())), false),
      SchemaType::Enum(vals) => {
        let (start, tbl) = (self.vals.len() as u32, (vals.len() >= INDEX_THRESHOLD).then(|| SlotTable::build(vals.len(), |i| hash_config_value(&vals[i]))));
        (self.vals.extend_from_slice(vals), (CompiledNode::Enum(push_idx(&mut self.enums, ((start, self.vals.len() as u32), tbl))), false)).1
      }
      SchemaType::Conditional { if_schema, then_schema, else_schema } => {
        let mut opt = |s: Option<&'a SchemaType>| s.map_or(Some((NO_IDX, false)), |s| self.compile_node(s, depth + 1, defs, hr));
        let ((if_n, _), (then_n, thd), (else_n, ehd)) = (opt(Some(if_schema))?, opt(then_schema.as_deref())?, opt(else_schema.as_deref())?);
        (CompiledNode::Conditional(push_idx(&mut self.conditionals, (if_n, then_n, else_n))), thd | ehd)
      }
      SchemaType::Ref(name) => {
        if let Some(t) = defs.get(name.as_str()).copied() {
          (*hr = true, (CompiledNode::Ref(t), self.has_defaults[t as usize])).1
        } else {
          (CompiledNode::UnresolvedRef(self.push_str(name)), false)
        }
      }
      SchemaType::Defs { defs: local, root } => {
        (self.nodes.len().saturating_add(local.len()) <= MAX_SCHEMA_NODES).then_some(())?;
        let (mut undo, mut slots) = (Vec::with_capacity(local.len()), Vec::with_capacity(local.len()));
        for (name, def_s) in local {
          let slot = (self.has_defaults.push(false), push_idx(&mut self.nodes, CompiledNode::Boolean)).1;
          undo.push((name.as_str(), defs.insert(name.as_str(), slot)));
          slots.push((slot as usize, def_s));
        }
        slots.into_iter().try_for_each(|(s, ds)| self.compile_into_slot(s, ds, depth + 1, defs, hr).map(|_| ()))?;
        let hd = self.compile_into_slot(idx, root, depth + 1, defs, hr)?;
        undo.into_iter().rev().for_each(|(k, p)| _ = if let Some(p) = p { defs.insert(k, p) } else { defs.remove(k) });
        return Some(hd);
      }
      SchemaType::PropertyNames { inner, names } => {
        let (names_n, _) = self.compile_node(names, depth + 1, defs, hr)?;
        if matches!(&**inner, SchemaType::Object { .. } | SchemaType::Map { .. }) {
          let hd = self.compile_into_slot(idx, inner, depth, defs, hr)?;
          if let CompiledNode::Object(oid, _) = self.nodes[idx] {
            self.objects[oid as usize].7 = names_n;
          }
          return Some(hd);
        }
        let (in_n, hd) = self.compile_node(inner, depth + 1, defs, hr)?;
        (CompiledNode::PropertyNames(in_n, names_n), hd)
      }
    };
    (self.nodes[idx], self.has_defaults[idx]) = (node, has_def);
    Some(has_def)
  }
  fn compile_variants<'a>(&mut self, variants: &'a [SchemaType], child_depth: usize, fixed_mask: u8, defs: &mut HashMap<&'a str, u32>, hr: &mut bool) -> Option<(Span, bool)> {
    let (start, len, mut any_def) = (self.variants.len(), variants.len(), false);
    (self.nodes.len().saturating_add(len) <= MAX_SCHEMA_NODES).then_some(())?;
    self.variants.resize(start + len, (0, fixed_mask));
    self.nodes.reserve(len);
    for (i, v) in variants.iter().enumerate() {
      let (vn, vhd) = self.compile_node(v, child_depth, defs, hr)?;
      any_def |= vhd;
      self.variants[start + i].0 = vn;
    }
    Some(((start as u32, (start + len) as u32), any_def))
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn eval_val<const SILENT: bool>(&self, node: u32, val: &ConfigValue, d: usize, steps: &mut usize) -> Result<(), EvalErr> {
    if self.validate_leaf(node, val) { Ok(()) } else { self.eval_node::<SILENT, ()>(node, val, d, steps) }
  }
  #[inline(never)]
  fn check_prop_name<const SILENT: bool>(&self, names_node: u32, key: &str, d: usize, steps: &mut usize) -> Result<(), EvalErr> {
    if d >= MAX_SCHEMA_DEPTH {
      return Err(err_plain::<SILENT>(|| limit_err(false)));
    }
    let res = match self.nodes[names_node as usize] {
      CompiledNode::String(min_l, max_l) => check_str::<SILENT>(key, min_l as usize, if max_l == u32::MAX { usize::MAX } else { max_l as usize }, None),
      CompiledNode::StringConst(sp) => {
        eq_span(self.strings.as_bytes(), sp, key.as_bytes()).then_some(()).ok_or_else(|| err_plain::<SILENT>(|| format!("value must be one of [{:?}]", self.str_at(sp))))
      }
      CompiledNode::StringRule(ri) => {
        if self.check_str_rule_fast(ri, key) {
          Ok(())
        } else {
          let (mn, mx, fmt, set) = &self.str_rules[ri as usize];
          check_str::<SILENT>(key, *mn, *mx, *fmt).and_then(|()| {
            set.as_ref().filter(|(sp, l)| find_span(l.as_ref(), self.strings.as_bytes(), &self.str_spans[sp.0 as usize..sp.1 as usize], |&x| x, key).is_none()).map_or(Ok(()), |(sp, _)| {
              Err(err_plain::<SILENT>(|| format!("value must be one of {:?}", self.str_spans[sp.0 as usize..sp.1 as usize].iter().map(|&x| self.str_at(x)).collect::<Vec<_>>())))
            })
          })
        }
      }
      _ => self.eval_val::<SILENT>(names_node, &ConfigValue::String(key.to_owned()), d, steps),
    };
    res.map_err(|e| if SILENT { None } else { err_prop_name(e, key) })
  }
  #[cold]
  fn check_dep_req<const SILENT: bool>(&self, obj: &CompiledObject, fields: &[CompiledField], seen: &[u64], entries: &ConfigObject) -> Result<(), EvalErr> {
    let lookup = (obj.5 != NO_IDX).then(|| &self.obj_lookups[obj.5 as usize]);
    let has = |name: &str| find_span(lookup, self.strings.as_bytes(), fields, |cf| cf.0, name).map_or_else(|| entries.contains_key(name), |fi| (seen[fi >> 6] & (1u64 << (fi & 63))) != 0);
    self.dep_reqs[obj.2.0 as usize..obj.2.1 as usize].iter().try_for_each(|&(t, r)| {
      let trig = self.str_at(t);
      let miss = has(trig).then(|| self.str_spans[r.0 as usize..r.1 as usize].iter().map(|&sp| self.str_at(sp)).find(|x| !has(x))).flatten();
      miss.map_or(Ok(()), |req| Err(err_plain::<SILENT>(|| format!("missing required field \"{req}\" (required by \"{trig}\")"))))
    })
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn eval_object_fast<const SILENT: bool>(&self, obj: &CompiledObject, fields: &[CompiledField], bytes: &[u8], entries: &ConfigObject, d: usize, steps: &mut usize) -> Result<(), EvalErr> {
    let slice = entries.as_slice();
    if slice.len() == fields.len() {
      for ((k, v), &cf) in slice.iter().zip(fields) {
        if !eq_span(bytes, cf.0, k.as_bytes()) {
          return self.eval_object_slow::<SILENT, ()>(obj, entries, d, steps);
        }
        if !self.validate_leaf(cf.1, v) {
          self.eval_node::<SILENT, ()>(cf.1, v, d + 1, steps).map_err(|e| err_key::<SILENT>(e, k))?;
        }
      }
      return Ok(());
    }
    self.eval_object_slow::<SILENT, ()>(obj, entries, d, steps)
  }
  #[inline(never)]
  fn eval_object_slow<const SILENT: bool, M: EvalMode>(&self, obj: &CompiledObject, entries: &ConfigObject, d: usize, steps: &mut usize) -> Result<M, EvalErr> {
    let (fields, slice, bytes) = (&self.fields[obj.0.0 as usize..obj.0.1 as usize], entries.as_slice(), self.strings.as_bytes());
    let (mw, lookup) = (fields.len().div_ceil(64).max(1), (obj.5 != NO_IDX).then(|| &self.obj_lookups[obj.5 as usize]));
    check_len::<SILENT>(entries.len(), if M::RESOLVE { 0 } else { obj.3 }, obj.4, "properties")?;
    (!(SILENT && obj.1 == NO_IDX && entries.len() > fields.len())).then_some(()).ok_or(None)?;
    let (mut s1, mut large) = ([0u64; 1], Vec::new());
    let seen = if mw == 1 { &mut s1[..] } else { (large.resize(mw, 0), &mut large[..]).1 };
    let (mut first_unknown, mut out, target_cap, mut cursor, child_depth) = (None::<&str>, None::<Vec<(String, ConfigValue)>>, entries.len().max(fields.len()), 0usize, d + 1);
    for (i, (k, v)) in slice.iter().enumerate() {
      if obj.7 != NO_IDX {
        self.check_prop_name::<SILENT>(obj.7, k, child_depth, steps)?;
      }
      let node_id = if let Some(idx) = if cursor < fields.len() && eq_span(bytes, fields[cursor].0, k.as_bytes()) { Some(cursor) } else { find_span(lookup, bytes, fields, |cf| cf.0, k) } {
        (cursor = if idx < cursor { usize::MAX } else { idx + 1 }, seen[idx >> 6] |= 1u64 << (idx & 63), fields[idx].1).2
      } else if obj.1 >= ADDL_OPEN {
        (!SILENT || obj.1 != NO_IDX).then_some(()).ok_or(None)?;
        _ = (obj.1 == NO_IDX).then(|| first_unknown.get_or_insert(k.as_str()));
        continue;
      } else {
        obj.1
      };
      if !M::RESOLVE || !self.has_defaults[node_id as usize] {
        (if child_depth < MAX_SCHEMA_DEPTH { self.eval_val::<SILENT>(node_id, v, child_depth, steps) } else { Err(err_plain::<SILENT>(|| limit_err(false))) }).map_err(|e| err_key::<SILENT>(e, k))?;
      } else if let Some(u) = self.eval_node::<SILENT, Option<ConfigValue>>(node_id, v, child_depth, steps).map_err(|e| err_key::<SILENT>(e, k))? {
        cow_vec(&mut out, slice, target_cap)[i].1 = u;
      }
    }
    let (req_m, def_m) = (&self.bitmasks[obj.6 as usize..obj.6 as usize + mw], &self.bitmasks[obj.6 as usize + mw..obj.6 as usize + mw * 2]);
    for (wi, ((&r, &dm), &s)) in req_m.iter().zip(def_m).zip(seen.iter()).enumerate() {
      let missing = (if M::RESOLVE { r & !dm } else { r }) & !s;
      (missing == 0).then_some(()).ok_or_else(|| err_plain::<SILENT>(|| format!("missing required field \"{}\"", self.str_at(fields[(wi << 6) + missing.trailing_zeros() as usize].0))))?;
      let mut rem = if M::RESOLVE { dm & !s } else { 0 };
      while rem != 0 {
        let (name_sp, node_id, def_idx) = fields[(wi << 6) + rem.trailing_zeros() as usize];
        let (cd, fname) = ((rem &= rem - 1, &self.defaults[def_idx as usize]).1, self.str_at(name_sp));
        if obj.7 != NO_IDX {
          self.check_prop_name::<SILENT>(obj.7, fname, child_depth, steps)?;
        }
        let resolved =
          if cd.3 { None } else { self.eval_node::<SILENT, Option<ConfigValue>>(node_id, &cd.1, child_depth, steps).map_err(|e| err_key::<SILENT>(e, fname))? }.unwrap_or_else(|| cd.1.clone());
        cow_vec(&mut out, slice, target_cap).push((fname.to_owned(), resolved));
      }
    }
    first_unknown.map_or(Ok(()), |u| Err(err_plain::<SILENT>(|| format!("unknown field \"{u}\""))))?;
    if obj.2.0 != obj.2.1 {
      _ = M::RESOLVE.then(|| seen.iter_mut().zip(def_m).for_each(|(s, &dm)| *s |= dm));
      self.check_dep_req::<SILENT>(obj, fields, seen, entries)?;
    }
    M::RESOLVE.then(|| check_len::<SILENT>(out.as_ref().map_or(entries.len(), Vec::len), obj.3, obj.4, "properties")).transpose()?;
    Ok(M::from_opt(out.map(|e| ConfigValue::Object(ConfigObject::from_deduped(e, None)))))
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn validate_leaf(&self, node: u32, val: &ConfigValue) -> bool {
    use ConfigValue as V;
    match (self.nodes[node as usize], val) {
      (CompiledNode::Boolean, V::Bool(_)) | (CompiledNode::Optional(_), V::Null) => true,
      (CompiledNode::Integer32(lo, hi), V::Int(i)) => *i >= i64::from(lo) && *i <= i64::from(hi),
      (CompiledNode::Integer(ix), V::Int(i)) => self.integers[ix as usize].2.is_none() && *i >= self.integers[ix as usize].0 && *i <= self.integers[ix as usize].1,
      (CompiledNode::Number(nx), V::Float(f)) => {
        let (min, max, fl, m) = self.numbers[nx as usize];
        m.is_none()
          && f.is_finite()
          && (fl & NUM_INT) == 0
          && ((fl & NUM_MIN) == 0 || if (fl & NUM_EMIN) != 0 { *f > min } else { *f >= min })
          && ((fl & NUM_MAX) == 0 || if (fl & NUM_EMAX) != 0 { *f < max } else { *f <= max })
      }
      (CompiledNode::String(min_l, max_l), V::String(s)) => min_l <= 1 && s.len() >= min_l as usize && (max_l == u32::MAX || s.len() <= max_l as usize),
      (CompiledNode::StringConst(sp), V::String(s)) => eq_span(self.strings.as_bytes(), sp, s.as_bytes()),
      (CompiledNode::StringRule(ri), V::String(s)) => self.check_str_rule_fast(ri, s),
      _ => false,
    }
  }
  #[inline(never)]
  fn check_str_rule_fast(&self, ri: u32, s: &str) -> bool {
    let (lo, hi, fmt, set) = &self.str_rules[ri as usize];
    fmt.is_none()
      && *lo <= 1
      && s.len() >= *lo
      && s.len() <= *hi
      && set.as_ref().is_none_or(|(sp, l)| find_span(l.as_ref(), self.strings.as_bytes(), &self.str_spans[sp.0 as usize..sp.1 as usize], |&x| x, s).is_some())
  }
  fn node_name(&self, node: u32) -> &'static str {
    use CompiledNode as N;
    match self.nodes[node as usize] {
      N::Boolean => "boolean",
      N::Number(_) | N::Integer32(..) | N::Integer(_) => "number",
      N::String(..) | N::StringConst(_) | N::StringRule(_) => "string",
      N::Tuple(_) => "array",
      N::Object(_, is_map) => ["object", "map"][usize::from(is_map)],
      N::Union(uid) => ["union", "oneOf"][usize::from(self.unions[uid as usize].1)],
      N::AllOf(_) => "allOf",
      N::Optional(_) => "optional",
      N::Const(_) => "const",
      N::Enum(_) => "enum",
      N::Conditional(_) => "conditional",
      N::Ref(_) | N::UnresolvedRef(_) => "ref",
      N::PropertyNames(t, _) => self.node_name(t),
      N::Limit(_) => "schema",
    }
  }
  #[inline(always)]
  fn obj_fast_ok(&self, obj: &CompiledObject, d: usize) -> bool {
    obj.2.0 == obj.2.1 && obj.7 == NO_IDX && d + 1 < MAX_SCHEMA_DEPTH && (obj.3..=obj.4).contains(&((obj.0.1 - obj.0.0) as usize))
  }
  #[inline(never)]
  fn validate_obj_arr<const SILENT: bool>(&self, oid: u32, arr: &[ConfigValue], d: usize, base: usize, steps: &mut usize) -> Result<(), EvalErr> {
    let (obj, bytes) = (&self.objects[oid as usize], self.strings.as_bytes());
    let fields = &self.fields[obj.0.0 as usize..obj.0.1 as usize];
    for (i, it) in arr.iter().enumerate() {
      let ConfigValue::Object(e) = it else { return Err(err_idx::<SILENT>(err_plain::<SILENT>(|| format!("expected object, got {}", it.kind())), base + i)) };
      self.eval_object_fast::<SILENT>(obj, fields, bytes, e, d + 1, steps).map_err(|e| err_idx::<SILENT>(e, base + i))?;
    }
    Ok(())
  }
  #[inline(never)]
  fn validate_array_items<const SILENT: bool>(&self, items: u32, arr: &[ConfigValue], d: usize, base: usize, steps: &mut usize) -> Result<(), EvalErr> {
    (arr.is_empty() || d + 1 < MAX_SCHEMA_DEPTH).then_some(()).ok_or_else(|| err_idx::<SILENT>(err_plain::<SILENT>(|| limit_err(false)), base))?;
    match self.nodes[items as usize] {
      CompiledNode::Integer32(lo, hi) if lo <= hi && all_ints_in_range(arr, i64::from(lo), i64::from(hi)) => Ok(()),
      CompiledNode::Integer(ix) if matches!(self.integers[ix as usize], (lo, hi, None) if lo <= hi && all_ints_in_range(arr, lo, hi)) => Ok(()),
      CompiledNode::Object(oid, false) if self.obj_fast_ok(&self.objects[oid as usize], d + 1) => self.validate_obj_arr::<SILENT>(oid, arr, d, base, steps),
      CompiledNode::Union(uid) => arr.iter().enumerate().try_for_each(|(i, it)| self.eval_union::<SILENT, ()>(uid, it, d + 1, steps).map_err(|e| err_idx::<SILENT>(e, base + i))),
      _ => arr.iter().enumerate().try_for_each(|(i, it)| self.eval_val::<SILENT>(items, it, d + 1, steps).map_err(|e| err_idx::<SILENT>(e, base + i))),
    }
  }
  #[cold]
  fn union_none<const SILENT: bool, M: EvalMode>(&self, vspan: Span, v: &ConfigValue, d: usize, steps: &mut usize) -> Result<M, EvalErr> {
    (*steps > 0).then_some(()).ok_or_else(|| err_plain::<SILENT>(|| limit_err(true)))?;
    (!SILENT).then_some(()).ok_or(None)?;
    let (vbit, at_limit, vs, mut reasons) = (1u8 << v.kind_idx(), d + 1 >= MAX_SCHEMA_DEPTH, self.variant_slice(vspan), Vec::new());
    for &(var, mask) in vs.iter().take(8) {
      if !at_limit && (mask & vbit) == 0 {
        let (mut leaf, mut ld) = (var, d + 1);
        while ld < MAX_SCHEMA_DEPTH
          && let CompiledNode::Optional(i) | CompiledNode::Ref(i) = self.nodes[leaf as usize]
        {
          (leaf, ld) = (i, ld + 1);
        }
        reasons.push(("$".into(), format!("expected {}, got {}", if ld >= MAX_SCHEMA_DEPTH { "schema" } else { self.node_name(leaf) }, v.kind())));
      } else if let Err(raw) = self.eval_node::<false, M>(var, v, d + 1, steps) {
        let e = into_schema_error(raw);
        reasons.push((e.path, e.message));
      }
    }
    Err(Some(Box::new((Vec::new(), Err((v.kind(), reasons, vs.len()))))))
  }
  fn eval_union<const SILENT: bool, M: EvalMode>(&self, uid: u32, v: &ConfigValue, d: usize, steps: &mut usize) -> Result<M, EvalErr> {
    consume_step::<SILENT>(steps)?;
    let ((vspan, exclusive, all_mask, unique_by_kind, tag_idx), cd) = (&self.unions[uid as usize], d + 1);
    let try_m = |var: u32, steps: &mut usize| if !M::RESOLVE { self.eval_val::<true>(var, v, cd, steps).ok().map(|()| M::default()) } else { self.eval_node::<true, M>(var, v, cd, steps).ok() };
    if *tag_idx != NO_IDX {
      let ConfigValue::Object(entries) = v else { return self.union_none::<SILENT, M>(*vspan, v, d, steps) };
      let ((field_sp, hash, (sp, l)), slice, bytes) = (&self.union_tags[*tag_idx as usize], entries.as_slice(), self.strings.as_bytes());
      let field_str = self.str_at(*field_sp);
      if let Some(pos) = entries.pos(field_str, Some(*hash))
        && let Some(tv) = slice[pos].1.as_str()
        && let Some(vi) = find_span(l.as_ref(), bytes, &self.str_spans[sp.0 as usize..sp.1 as usize], |&s| s, tv)
      {
        let var = self.variant_slice(*vspan)[vi].0;
        if !M::RESOLVE
          && slice.len() == 2
          && cd + 1 < MAX_SCHEMA_DEPTH
          && let CompiledNode::Object(oid, false) = self.nodes[var as usize]
        {
          let (obj, (ek, ev)) = (&self.objects[oid as usize], &slice[1 - pos]);
          let f = &self.fields[obj.0.0 as usize..obj.0.1 as usize];
          let fi = usize::from(f.len() == 2 && eq_span(bytes, f[0].0, field_str.as_bytes()));
          if f.len() == 2
            && obj.2.0 == obj.2.1
            && obj.7 == NO_IDX
            && (obj.3..=obj.4).contains(&2)
            && eq_span(bytes, f[fi].0, ek.as_bytes())
            && self.eval_val::<true>(f[fi].1, ev, cd + 1, steps).is_ok()
          {
            return Ok(M::default());
          }
        }
        return try_m(var, steps).map_or_else(|| self.union_none::<SILENT, M>(*vspan, v, d, steps), Ok);
      }
      return self.union_none::<SILENT, M>(*vspan, v, d, steps);
    }
    let (kidx, at_limit) = (v.kind_idx(), cd >= MAX_SCHEMA_DEPTH);
    if !at_limit && unique_by_kind[kidx] != NO_IDX {
      return try_m(unique_by_kind[kidx], steps).ok_or(()).or_else(|()| self.union_none::<SILENT, M>(*vspan, v, d, steps));
    }
    let (vbit, mut matched) = (1u8 << kidx, None::<M>);
    for &(var, _) in self.variant_slice(*vspan).iter().filter(|&&(_, m)| at_limit || ((*all_mask & vbit) != 0 && (m & vbit) != 0)) {
      if let Some(m) = try_m(var, steps) {
        matched.is_none().then_some(()).ok_or_else(|| err_plain::<SILENT>(|| format!("value matched more than one oneOf variant for a {}", v.kind())))?;
        if *exclusive { matched = Some(m) } else { return Ok(m) }
      } else {
        (*steps > 0).then_some(()).ok_or_else(|| err_plain::<SILENT>(|| limit_err(true)))?;
      }
    }
    matched.map_or_else(|| self.union_none::<SILENT, M>(*vspan, v, d, steps), Ok)
  }
  fn eval_node<const SILENT: bool, M: EvalMode>(&self, mut node: u32, val: &ConfigValue, mut d: usize, steps: &mut usize) -> Result<M, EvalErr> {
    use ConfigValue as V;
    loop {
      if M::RESOLVE && !self.has_defaults[node as usize] {
        return self.eval_node::<SILENT, ()>(node, val, d, steps).map(|()| M::default());
      }
      (d < MAX_SCHEMA_DEPTH).then_some(()).ok_or_else(|| err_plain::<SILENT>(|| limit_err(false)))?;
      return match (self.nodes[node as usize], val) {
        (CompiledNode::Boolean, V::Bool(_)) | (CompiledNode::Optional(_), V::Null) => Ok(M::default()),
        (CompiledNode::Integer32(lo, hi), V::Int(_) | V::Float(_)) => check_i64::<SILENT>(val, (i64::from(lo), i64::from(hi), None)).map(|()| M::default()),
        (CompiledNode::Integer(ix), V::Int(_) | V::Float(_)) => check_i64::<SILENT>(val, self.integers[ix as usize]).map(|()| M::default()),
        (CompiledNode::Number(nx), V::Int(_) | V::Float(_)) => check_f64::<SILENT>(val, self.numbers[nx as usize]).map(|()| M::default()),
        (CompiledNode::String(min_l, max_l), V::String(s)) => check_str::<SILENT>(s, min_l as usize, if max_l == u32::MAX { usize::MAX } else { max_l as usize }, None).map(|()| M::default()),
        (CompiledNode::StringConst(sp), V::String(s)) => {
          eq_span(self.strings.as_bytes(), sp, s.as_bytes()).then(M::default).ok_or_else(|| err_plain::<SILENT>(|| format!("value must be one of [{:?}]", self.str_at(sp))))
        }
        (CompiledNode::StringRule(ri), V::String(s)) => {
          let (mn, mx, fmt, set) = &self.str_rules[ri as usize];
          check_str::<SILENT>(s, *mn, *mx, *fmt)?;
          set.as_ref().filter(|(sp, l)| find_span(l.as_ref(), self.strings.as_bytes(), &self.str_spans[sp.0 as usize..sp.1 as usize], |&x| x, s).is_none()).map_or(Ok(M::default()), |(sp, _)| {
            Err(err_plain::<SILENT>(|| format!("value must be one of {:?}", self.str_spans[sp.0 as usize..sp.1 as usize].iter().map(|&x| self.str_at(x)).collect::<Vec<_>>())))
          })
        }
        (CompiledNode::Const(ci), v) => deep_equal(&self.vals[ci as usize], v).then(M::default).ok_or_else(|| err_plain::<SILENT>(|| format!("value must equal {:?}", self.vals[ci as usize]))),
        (CompiledNode::Enum(ei), v) => {
          let (sp, t) = &self.enums[ei as usize];
          let sl = &self.vals[sp.0 as usize..sp.1 as usize];
          let ok = t.as_ref().map_or_else(|| sl.iter().any(|x| deep_equal(x, v)), |t| t.get_hashed(hash_config_value(v), |i| deep_equal(&sl[i], v)).is_some());
          ok.then(M::default).ok_or_else(|| err_plain::<SILENT>(|| format!("value must be one of {sl:?}")))
        }
        (CompiledNode::Tuple(tid), V::Array(arr)) => {
          let (prefix, rest, min, max, unique) = self.tuples[tid as usize];
          let (_, ps, mut out) = (check_len::<SILENT>(arr.len(), min, max, "items")?, self.variant_slice(prefix), None::<Vec<ConfigValue>>);
          if !M::RESOLVE {
            let plen = arr.len().min(ps.len());
            (plen == 0 || d + 1 < MAX_SCHEMA_DEPTH).then_some(()).ok_or_else(|| err_idx::<SILENT>(err_plain::<SILENT>(|| limit_err(false)), 0))?;
            ps[..plen].iter().zip(&arr[..plen]).enumerate().try_for_each(|(i, (&(n, _), it))| self.eval_val::<SILENT>(n, it, d + 1, steps).map_err(|e| err_idx::<SILENT>(e, i)))?;
            (rest != NO_IDX && arr.len() > ps.len()).then(|| self.validate_array_items::<SILENT>(rest, &arr[ps.len()..], d, ps.len(), steps)).transpose()?;
          } else {
            arr.iter().enumerate().try_for_each(|(i, item)| {
              ps.get(i).map(|&(n, _)| n).or((rest != NO_IDX).then_some(rest)).map_or(Ok(()), |n| {
                self.eval_node::<SILENT, Option<ConfigValue>>(n, item, d + 1, steps).map_err(|e| err_idx::<SILENT>(e, i)).map(|o| _ = o.map(|io| cow_vec(&mut out, arr, arr.len())[i] = io))
              })
            })?;
          }
          unique.then(|| check_unique::<SILENT>(out.as_deref().unwrap_or(arr))).transpose()?;
          Ok(M::from_opt(out.map(V::Array)))
        }
        (CompiledNode::Object(oid, _), V::Object(entries)) => {
          let obj = &self.objects[oid as usize];
          if !M::RESOLVE && self.obj_fast_ok(obj, d) {
            self.eval_object_fast::<SILENT>(obj, &self.fields[obj.0.0 as usize..obj.0.1 as usize], self.strings.as_bytes(), entries, d, steps).map(|()| M::default())
          } else {
            self.eval_object_slow::<SILENT, M>(obj, entries, d, steps)
          }
        }
        (CompiledNode::Optional(inner) | CompiledNode::Ref(inner), _) => {
          matches!(self.nodes[node as usize], CompiledNode::Ref(_)).then(|| consume_step::<SILENT>(steps)).transpose()?;
          ((node, d) = (inner, d + 1));
          continue;
        }
        (CompiledNode::Union(uid), v) => self.eval_union::<SILENT, M>(uid, v, d, steps),
        (CompiledNode::AllOf(vspan), v) => {
          consume_step::<SILENT>(steps)?;
          if !M::RESOLVE {
            self.variant_slice(vspan).iter().try_for_each(|&(var, _)| self.eval_val::<SILENT>(var, v, d + 1, steps)).map(|()| M::default())
          } else {
            self
              .variant_slice(vspan)
              .iter()
              .try_fold(None::<ConfigValue>, |cur, &(var, _)| self.eval_node::<SILENT, Option<ConfigValue>>(var, cur.as_ref().unwrap_or(v), d + 1, steps).map(|o| o.or(cur)))
              .map(M::from_opt)
          }
        }
        (CompiledNode::Conditional(ci), v) => {
          consume_step::<SILENT>(steps)?;
          (d + 1 < MAX_SCHEMA_DEPTH).then_some(()).ok_or_else(|| err_plain::<SILENT>(|| limit_err(false)))?;
          let (if_n, then_n, else_n) = self.conditionals[ci as usize];
          let branch = if self.eval_node::<true, ()>(if_n, v, d + 1, steps).is_ok() { then_n } else { (*steps > 0).then_some(else_n).ok_or_else(|| err_plain::<SILENT>(|| limit_err(true)))? };
          let Some(b) = (branch != NO_IDX).then_some(branch) else { return Ok(M::default()) };
          (node, d) = (b, d + 1);
          continue;
        }
        (CompiledNode::PropertyNames(in_n, names_n), v) => {
          if let V::Object(entries) = v {
            for (k, _) in entries.as_slice() {
              self.check_prop_name::<SILENT>(names_n, k, d + 1, steps)?;
            }
          }
          (node, d) = (in_n, d + 1);
          continue;
        }
        (CompiledNode::UnresolvedRef(sp), _) => Err(err_plain::<SILENT>(|| format!("unresolved schema reference \"{}\"", self.str_at(sp)))),
        (CompiledNode::Limit(node), _) => Err(err_plain::<SILENT>(|| if node { format!("schema node limit exceeded (limit: {MAX_SCHEMA_NODES})") } else { limit_err(false) })),
        (_, got) => Err(err_plain::<SILENT>(|| format!("expected {}, got {}", self.node_name(node), got.kind()))),
      };
    }
  }
}
fn hash_mix(h: &mut (u64, u64, usize), v: u64) {
  h.0 = (h.0 ^ v).wrapping_mul(0x517c_c1b7_2722_0a95);
  h.1 = h.1.wrapping_add(v).rotate_left(17) ^ h.0;
}
#[inline(always)]
fn hash_bw(min: Option<usize>, max: Option<usize>) -> u64 {
  (min.unwrap_or(0) as u64) ^ (max.unwrap_or(usize::MAX) as u64).rotate_left(31)
}
#[inline(always)]
fn hash_leaf(schema: &SchemaType, seed: u64) -> Option<u64> {
  let oi = |v: Option<i64>| v.map_or(0, |x| (x as u64) ^ 0x517c_c1b7_2722_0a95);
  let of = |v: Option<f64>| v.map_or(0, |x| (if x.is_nan() { u64::MAX } else { x.to_bits() }) ^ 0x9e37_79b9_7f4a_7c15);
  let m5 = |v: [u64; 5]| v[0].rotate_left(7) ^ v[1].rotate_left(19) ^ v[2].rotate_left(31) ^ v[3].rotate_left(43) ^ v[4].rotate_left(53);
  Some(match schema {
    SchemaType::Boolean => 1,
    SchemaType::Number { min: a, max: b, integer: i, exclusive_min: c, exclusive_max: e, multiple_of: m } => 2 ^ (u64::from(*i) << 5) ^ m5([*a, *b, *c, *e, *m].map(of)),
    SchemaType::Integer { min: a, max: b, exclusive_min: c, exclusive_max: e, multiple_of: m } => 3 ^ m5([*a, *b, *c, *e, *m].map(oi)),
    SchemaType::String { min_len, max_len, one_of: None, format } => 4 ^ hash_bw(*min_len, *max_len) ^ (format.map_or(0, |f| (f as u64) + 1) << 56),
    SchemaType::String { min_len: None, max_len: None, one_of: Some(vs), format: None } if vs.len() == 1 => 0x4004 ^ hash_str_with_seed(&vs[0], seed),
    SchemaType::Const(v) => 13 ^ hash_config_value(v),
    SchemaType::Ref(name) => 16 ^ hash_str_with_seed(name, seed),
    _ => return None,
  })
}
fn hash_schema(h: &mut (u64, u64, usize), schema: &SchemaType, d: usize, seed: u64) {
  if d >= MAX_SCHEMA_DEPTH || h.2 == 0 {
    return hash_mix(h, if d >= MAX_SCHEMA_DEPTH { 0xDEAD_0001 } else { 0xDEAD_0002 });
  }
  h.2 -= 1;
  if let Some(w) = hash_leaf(schema, seed) {
    return hash_mix(h, w);
  }
  let extra = |h: &mut _, t: u64, s: Option<&SchemaType>| (hash_mix(h, t), _ = s.map(|s| hash_schema(h, s, d + 1, seed))).1;
  let opt_s = |h: &mut _, base: u64, o: Option<Option<&SchemaType>>| extra(h, base + o.map_or(2, |s| if s.is_some() { 3 } else { 1 }), o.flatten());
  match schema {
    SchemaType::String { min_len, max_len, one_of, format } => {
      hash_mix(h, 4 ^ hash_bw(*min_len, *max_len) ^ (format.map_or(0, |f| (f as u64) + 1) << 56) ^ one_of.as_ref().map_or(0, |v| ((v.len() as u64) << 16) | (1u64 << 63)));
      one_of.iter().flatten().for_each(|v| hash_mix(h, hash_str_with_seed(v, seed)));
    }
    SchemaType::Array { items, max_items, min_items, unique_items } => extra(h, 5 ^ (u64::from(*unique_items) << 8) ^ hash_bw(*min_items, *max_items), Some(items)),
    SchemaType::Object { fields, additional, min_properties, max_properties, dependent_required } => {
      hash_mix(h, 6 ^ ((fields.len() as u64) << 16) ^ hash_bw(*min_properties, *max_properties));
      for (k, f) in fields {
        let w = hash_str_with_seed(k, seed) ^ (u64::from(f.required) << 61) ^ f.default.as_ref().map_or(0, |def| hash_config_value(def).rotate_left(11) ^ (1u64 << 62));
        match (d + 1 < MAX_SCHEMA_DEPTH && h.2 > 0).then(|| hash_leaf(&f.schema, seed)).flatten() {
          Some(lw) => (h.2 -= 1, hash_mix(h, w ^ lw.rotate_left(23))).1,
          None => (hash_mix(h, w), hash_schema(h, &f.schema, d + 1, seed)).1,
        }
      }
      opt_s(h, 0xA0, additional.as_opt());
      dependent_required.iter().for_each(|(k, r)| (hash_mix(h, 0xD1 ^ hash_str_with_seed(k, seed) ^ ((r.len() as u64) << 32)), r.iter().for_each(|x| hash_mix(h, hash_str_with_seed(x, seed)))).1);
    }
    SchemaType::Union { variants } | SchemaType::OneOf { variants } | SchemaType::AllOf { variants } => {
      hash_mix(h, (if matches!(schema, SchemaType::Union { .. }) { 7 } else { 8 + u64::from(matches!(schema, SchemaType::AllOf { .. })) }) ^ ((variants.len() as u64) << 16));
      variants.iter().for_each(|v| hash_schema(h, v, d + 1, seed));
    }
    SchemaType::Optional { inner } => extra(h, 10, Some(inner)),
    SchemaType::Map { values, min_properties, max_properties } => extra(h, 11 ^ hash_bw(*min_properties, *max_properties), Some(values)),
    SchemaType::Tuple { prefix_items, rest, min_items, max_items, unique_items } => {
      hash_mix(h, 12 ^ (u64::from(*unique_items) << 8) ^ ((prefix_items.len() as u64) << 16) ^ hash_bw(*min_items, *max_items));
      (prefix_items.iter().for_each(|p| hash_schema(h, p, d + 1, seed)), opt_s(h, 0xB0, rest.as_opt())).1
    }
    SchemaType::Enum(vals) => (hash_mix(h, 14 ^ ((vals.len() as u64) << 16)), vals.iter().for_each(|v| hash_mix(h, hash_config_value(v)))).1,
    SchemaType::Conditional { if_schema, then_schema, else_schema } => {
      hash_mix(h, 15 ^ (u64::from(then_schema.is_some()) << 8) ^ (u64::from(else_schema.is_some()) << 9));
      std::iter::once(if_schema.as_ref()).chain(then_schema.as_deref()).chain(else_schema.as_deref()).for_each(|s| hash_schema(h, s, d + 1, seed));
    }
    SchemaType::Defs { defs, root } => {
      hash_mix(h, 17 ^ ((defs.len() as u64) << 16));
      (defs.iter().for_each(|(k, v)| extra(h, hash_str_with_seed(k, seed), Some(v))), hash_schema(h, root, d + 1, seed)).1
    }
    SchemaType::PropertyNames { inner, names } => {
      hash_mix(h, 18);
      hash_schema(h, inner, d + 1, seed);
      hash_schema(h, names, d + 1, seed);
    }
    _ => {}
  }
}
type CompiledCacheEntry = (usize, (u64, u64), CompiledSchema);
thread_local! { static COMPILED_CACHE: RefCell<([Option<CompiledCacheEntry>; 8], usize)> = const { RefCell::new(([const { None }; 8], 0)) }; }
fn with_compiled<T>(schema: &SchemaType, run: impl Fn(&CompiledSchema) -> T) -> T {
  let ptr = (schema as *const SchemaType) as usize;
  if let Ok(Some(res)) = COMPILED_CACHE.try_with(|cell| {
    let ((slots, next), seed) = (&mut *cell.try_borrow_mut().ok()?, hash_seed());
    let mut h = (seed ^ 0x9e37_79b9_7f4a_7c15, seed.wrapping_mul(0xbf58_476d_1ce4_e5b9) ^ 0x94d0_49bb_1331_11eb, MAX_SCHEMA_NODES * 2);
    hash_schema(&mut h, schema, 0, seed);
    let fp = (wymix(h.0, h.1), wymix(h.1 ^ 0xa076_1d64_78bd_642f, h.0));
    let slot =
      slots.iter().position(|s| matches!(s, Some(e) if e.0 == ptr || e.1 == fp)).or_else(|| slots.iter().position(Option::is_none)).unwrap_or_else(|| (*next = (*next + 1) & 7, (*next + 7) & 7).1);
    _ = (!slots[slot].as_ref().is_some_and(|e| e.1 == fp)).then(|| slots[slot] = Some((ptr, fp, CompiledSchema::compile_from(schema))));
    (slots.swap(0, slot), Some(run(&slots[0].as_ref()?.2))).1
  }) {
    return res;
  }
  run(&CompiledSchema::compile_from(schema))
}
#[inline(always)]
fn fast_leaf(schema: &SchemaType, val: &ConfigValue) -> Option<bool> {
  use ConfigValue as V;
  Some(match (schema, val) {
    (SchemaType::Boolean, V::Bool(_)) | (SchemaType::Optional { .. }, V::Null) => true,
    (SchemaType::Integer { min, max, exclusive_min: None, exclusive_max: None, multiple_of: None }, V::Int(i)) => min.is_none_or(|m| *i >= m) && max.is_none_or(|m| *i <= m),
    (SchemaType::Number { min, max, integer: false, exclusive_min: None, exclusive_max: None, multiple_of: None }, V::Float(f)) => {
      f.is_finite() && min.is_none_or(|m| *f >= m) && max.is_none_or(|m| *f <= m)
    }
    (SchemaType::String { min_len, max_len, one_of, format: None }, V::String(s)) if min_len.unwrap_or(0) <= 1 => {
      s.len() >= min_len.unwrap_or(0) && s.len() <= max_len.unwrap_or(usize::MAX) && one_of.as_ref().is_none_or(|vs| vs.len() <= INDEX_THRESHOLD && vs.iter().any(|x| x == s))
    }
    _ => return None,
  })
}
fn fast_eval<const RESOLVE: bool>(schema: &SchemaType, val: &ConfigValue, d: usize, budget: &mut usize) -> Option<Option<ConfigValue>> {
  use ConfigValue as V;
  (d < MAX_SCHEMA_DEPTH && *budget > 0).then_some(())?;
  *budget -= 1;
  if let Some(ok) = fast_leaf(schema, val) {
    return ok.then_some(None);
  }
  match (schema, val) {
    (SchemaType::Optional { inner }, v) => fast_eval::<RESOLVE>(inner, v, d + 1, budget),
    (SchemaType::Array { items: it, max_items: mx, min_items: mn, unique_items: false }, V::Array(arr)) if arr.len() >= mn.unwrap_or(0) && arr.len() <= mx.unwrap_or(usize::MAX) && arr.len() <= 16 => {
      arr.iter().all(|x| matches!(fast_eval::<RESOLVE>(it, x, d + 1, budget), Some(None))).then_some(None)
    }
    (SchemaType::Map { values, min_properties: None, max_properties: None }, V::Object(entries)) if entries.len() <= 16 => {
      entries.iter().all(|(_, v)| matches!(fast_eval::<RESOLVE>(values, v, d + 1, budget), Some(None))).then_some(None)
    }
    (SchemaType::Union { variants }, V::Object(entries)) if (2..=64).contains(&variants.len()) && d + 2 < MAX_SCHEMA_DEPTH => {
      let SchemaType::Object { fields: first, .. } = &variants[0] else { return None };
      let k = first.iter().find_map(|(k, f)| tag_of(f).is_some().then_some(k.as_str()))?;
      let tv = entries.get(k)?.as_str()?;
      variants.iter().find_map(|var| match var {
        SchemaType::Object { fields, .. } => fields.get(k).and_then(tag_of).map_or(Some(None), |tag| (tag == tv).then(|| fast_eval::<RESOLVE>(var, val, d + 1, budget))),
        _ => Some(None),
      })?
    }
    (SchemaType::Object { fields, additional: ObjectAdditional::Closed, min_properties: None, max_properties: None, dependent_required: dr }, V::Object(entries))
      if dr.is_empty() && entries.len() <= fields.len() && fields.len() <= *budget && (fields.is_empty() || d + 1 < MAX_SCHEMA_DEPTH) =>
    {
      let (slice, mut cursor, mut matched, mut out) = ((*budget -= fields.len(), entries.as_slice()).1, 0usize, 0usize, None::<Vec<(String, ConfigValue)>>);
      if !RESOLVE && slice.len() == fields.len() {
        let mut ok = true;
        for ((k, f), (ek, ev)) in fields.iter().zip(slice) {
          if ek != k {
            ok = false;
            break;
          }
          if !fast_leaf(&f.schema, ev).unwrap_or_else(|| (*budget += 1, fast_eval::<false>(&f.schema, ev, d + 1, budget).is_some()).1) {
            return None;
          }
        }
        if ok {
          return Some(None);
        }
      }
      let mut eval_f = |s: &SchemaType, v: &ConfigValue| fast_leaf(s, v).map_or_else(|| (*budget += 1, fast_eval::<RESOLVE>(s, v, d + 1, budget)).1, |ok| ok.then_some(None));
      for (k, f) in fields {
        if let Some(pos) = if slice.get(cursor).is_some_and(|(ek, _)| ek == k) { (cursor += 1, Some(cursor - 1)).1 } else { entries.pos(k, None) } {
          matched += 1;
          _ = eval_f(&f.schema, &slice[pos].1)?.map(|u| cow_vec(&mut out, slice, fields.len())[pos].1 = u);
        } else if let Some(def) = f.default.as_ref().filter(|_| RESOLVE) {
          cow_vec(&mut out, slice, fields.len()).push((k.clone(), eval_f(&f.schema, def)?.unwrap_or_else(|| def.clone())));
        } else {
          (!f.required).then_some(())?;
        }
      }
      (matched == slice.len()).then(|| out.map(|e| V::Object(ConfigObject::from_deduped(e, None))))
    }
    _ => None,
  }
}
impl SchemaType {
  fn fast_ok<const R: bool>(&self, v: &ConfigValue) -> Option<Option<ConfigValue>> {
    match (self, v) {
      (Self::Object { .. } | Self::Union { .. }, _) => fast_eval::<R>(self, v, 0, &mut 64),
      (Self::String { min_len: None, max_len: None, one_of: Some(vs), format: None }, ConfigValue::String(s)) if vs.len() <= 64 && vs.iter().any(|x| x == s) => Some(None),
      _ => None,
    }
  }
  pub fn compile(&self) -> CompiledSchema {
    CompiledSchema::compile_from(self)
  }
  pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> {
    if self.fast_ok::<false>(value).is_some() { Ok(()) } else { with_compiled(self, |c| c.validate(value)) }
  }
  pub fn resolve(&self, value: &ConfigValue) -> Result<ConfigValue, SchemaError> {
    self.fast_ok::<true>(value).map_or_else(|| with_compiled(self, |c| c.resolve(value)), |o| Ok(o.unwrap_or_else(|| value.clone())))
  }
}
