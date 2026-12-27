use crate::format::check_format;
use crate::schema::{Field, MAX_SCHEMA_DEPTH, MAX_SCHEMA_NODES, ObjectAdditional, SchemaType, StringFormat, TupleRest};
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
  let (segs, msg) = *raw.unwrap();
  let mut path = String::from("$");
  segs.iter().rev().for_each(|s| {
    _ = if let PathSegment::Key(k) = s {
      write!(path, ".{k}")
    } else if let PathSegment::Index(i) = s {
      write!(path, "[{i}]")
    } else {
      Ok(())
    }
  });
  let message = match msg {
    Ok(m) => m,
    Err((k, r, _)) if r.is_empty() => format!("no union variant matched a {k}"),
    Err((k, r, t)) => {
      let f: Vec<_> = r.into_iter().map(|(sp, m)| if sp == "$" { m } else { format!("{path}{}: {m}", &sp[1..]) }).collect();
      format!("no union variant matched a {k} ({}{})", f.join("; "), if t > 8 { format!("; ... and {} more", t - 8) } else { String::new() })
    }
  };
  SchemaError { path, message }
}
#[inline(always)]
fn err_plain<const SILENT: bool>(msg: impl FnOnce() -> String) -> EvalErr {
  (!SILENT).then(|| Box::new((Vec::new(), Ok(msg()))))
}
#[cold]
fn push_seg(mut err: EvalErr, seg: PathSegment) -> EvalErr {
  (_ = err.as_mut().map(|e| e.0.push(seg)), err).1
}
#[inline(always)]
fn err_field<const SILENT: bool>(err: EvalErr, k: &str) -> EvalErr {
  if SILENT { None } else { push_seg(err, PathSegment::Key(k.to_owned())) }
}
#[inline(always)]
fn err_idx<const SILENT: bool>(err: EvalErr, i: usize) -> EvalErr {
  if SILENT { None } else { push_seg(err, PathSegment::Index(i)) }
}
#[cold]
fn limit_err(step: bool) -> String {
  if step { format!("schema evaluation step budget exceeded (limit: {MAX_EVAL_STEPS})") } else { format!("schema validation nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})") }
}
#[inline(always)]
fn consume_step<const SILENT: bool>(steps: &mut usize) -> Result<(), EvalErr> {
  if *steps == 0 { Err(err_plain::<SILENT>(|| limit_err(true))) } else { (*steps -= 1, Ok(())).1 }
}
#[inline]
fn val_kind_idx(v: &ConfigValue) -> usize {
  match v {
    ConfigValue::Null => 0,
    ConfigValue::Bool(_) => 1,
    ConfigValue::Int(_) | ConfigValue::Float(_) => 2,
    ConfigValue::String(_) => 3,
    ConfigValue::Array(_) => 4,
    ConfigValue::Object(_) => 5,
  }
}
fn push_idx<T>(v: &mut Vec<T>, x: T) -> u32 {
  (v.push(x), v.len() as u32 - 1).1
}
#[inline(always)]
fn eq_span(bytes: &[u8], (s, e): Span, key: &[u8]) -> bool {
  e.wrapping_sub(s) as usize == key.len() && bytes.get(s as usize..e as usize) == Some(key)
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
  let bound = |v: &dyn fmt::Display, i: i64| format!("{v} {} {}", if i < min { "is below the minimum" } else { "is above the maximum" }, if i < min { min } else { max });
  let i = match *val {
    ConfigValue::Int(i) => Some(i),
    ConfigValue::Float(f) => f64_as_exact_i64(f),
    _ => None,
  }
  .filter(|&i| i >= min && i <= max)
  .ok_or_else(|| {
    err_plain::<SILENT>(|| match *val {
      ConfigValue::Int(i) => bound(&i, i),
      ConfigValue::Float(f) => float_int_err(f, true).unwrap_or_else(|| bound(&f, f as i64)),
      _ => format!("expected number, got {}", val.kind()),
    })
  })?;
  match mult {
    Some(s) if s <= 0 => Err(err_plain::<SILENT>(|| format!("invalid multipleOf {s}: expected positive integer"))),
    Some(s) if i % s != 0 => Err(err_plain::<SILENT>(|| format!("{i} is not a multiple of {s}"))),
    _ => Ok(()),
  }
}
#[inline(always)]
fn all_chunks8(arr: &[ConfigValue], ok: impl Fn(&ConfigValue) -> bool) -> bool {
  let (chunks, rem) = arr.as_chunks::<8>();
  chunks.iter().all(|c| ok(&c[0]) & ok(&c[1]) & ok(&c[2]) & ok(&c[3]) & ok(&c[4]) & ok(&c[5]) & ok(&c[6]) & ok(&c[7])) && rem.iter().all(ok)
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

#[inline(never)]
fn all_ints_in_range(arr: &[ConfigValue], min: i64, max: i64) -> bool {
  let (lo, span) = (min as u64, (max as u64).wrapping_sub(min as u64));
  if min == 0 {
    all_chunks8(arr, |v| matches!(*v, ConfigValue::Int(n) if (n as u64) <= max as u64))
  } else {
    all_chunks8(arr, |v| matches!(*v, ConfigValue::Int(n) if (n as u64).wrapping_sub(lo) <= span))
  }
}
fn check_f64<const SILENT: bool>(val: &ConfigValue, (min, max, flags, mult): (f64, f64, u8, Option<f64>)) -> Result<(), EvalErr> {
  let (_, o_min, o_max) = match *val {
    ConfigValue::Float(f) => (float_int_err(f, (flags & NUM_INT) != 0).map_or(Ok(()), |m| Err(err_plain::<SILENT>(|| m)))?, f.partial_cmp(&min), f.partial_cmp(&max)),
    ConfigValue::Int(_) if (flags & (NUM_MIN | NUM_MAX)) == 0 => ((), Some(Ordering::Equal), Some(Ordering::Equal)),
    ConfigValue::Int(i) if i.unsigned_abs() <= (1u64 << 53) => ((), (i as f64).partial_cmp(&min), (i as f64).partial_cmp(&max)),
    ConfigValue::Int(i) => ((), cmp_i64_f64(i, min), cmp_i64_f64(i, max)),
    _ => return Err(err_plain::<SILENT>(|| format!("expected number, got {}", val.kind()))),
  };
  const MSGS: [&str; 4] = ["is above the maximum", "must be less than", "is below the minimum", "must be greater than"];
  let chk = |has: bool, ord: Option<Ordering>, b, bad, excl: bool, is_min: bool| -> Result<(), EvalErr> {
    (!has || ord.is_some_and(|o| o != bad && (!excl || o != Ordering::Equal))).then_some(()).ok_or_else(|| {
      let msg = MSGS[usize::from(is_min) * 2 + usize::from(excl)];
      err_plain::<SILENT>(|| match (ord, val) {
        (None, _) => format!("invalid {} bound {b}", if is_min { "minimum" } else { "maximum" }),
        (Some(_), ConfigValue::Float(f)) => format!("{f} {msg} {b}"),
        (Some(_), ConfigValue::Int(i)) => format!("{i} {msg} {b}"),
        _ => String::new(),
      })
    })
  };
  chk((flags & NUM_MIN) != 0, o_min, min, Ordering::Less, (flags & NUM_EMIN) != 0, true)?;
  chk((flags & NUM_MAX) != 0, o_max, max, Ordering::Greater, (flags & NUM_EMAX) != 0, false)?;
  let Some(step) = mult else { return Ok(()) };
  (step.is_finite() && step > 0.0).then_some(()).ok_or_else(|| err_plain::<SILENT>(|| format!("invalid multipleOf {step}: expected positive finite number")))?;
  let is_mult = |f: f64| {
    f == 0.0 || {
      let q = f / step;
      if !q.is_finite() { (f % step) == 0.0 } else { (f - q.round() * step).abs() <= (8.0 * f64::EPSILON * f.abs().max(step)).min(step * 0.25) }
    }
  };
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
fn check_unique<const SILENT: bool>(unique: bool, arr: &[ConfigValue]) -> Result<(), EvalErr> {
  let dup = unique.then(|| {
    if arr.len() <= INDEX_THRESHOLD {
      (1..arr.len()).find(|&i| arr[..i].iter().any(|p| deep_equal(p, &arr[i])))
    } else {
      let mut t = SlotTable::with_capacity(arr.len());
      arr.iter().enumerate().find_map(|(i, item)| {
        let h = hash_config_value(item);
        t.lookup_or_empty(h, |p| deep_equal(&arr[p], item)).map_or_else(|pos| (t.set_slot(pos, h, i), None).1, |_| Some(i))
      })
    }
  });
  dup.flatten().map_or(Ok(()), |i| Err(err_idx::<SILENT>(err_plain::<SILENT>(|| "duplicate array item".to_owned()), i)))
}
fn cow_vec<'a, T: Clone>(out: &'a mut Option<Vec<T>>, prefix: &[T], cap: usize) -> &'a mut Vec<T> {
  out.get_or_insert_with(|| {
    let mut v = Vec::with_capacity(cap);
    (v.extend_from_slice(prefix), v).1
  })
}

type Span = (u32, u32);
type CompiledField = (Span, u32, u32);
type CompiledStrSet = (Span, Option<(u64, SlotTable)>);
type CompiledUnion = (Span, bool, u8, [u32; 6], u32);
type CompiledObject = (Span, u32, Span, usize, usize, u32, u64, u64, u32);
type DetectedTag<'a> = (&'a str, u64, Vec<&'a str>, Option<(u64, SlotTable)>);

fn detect_tag(variants: &[SchemaType]) -> Option<DetectedTag<'_>> {
  fn tag_of(f: &Field) -> Option<&str> {
    (f.required && f.default.is_none()).then(|| match &f.schema {
      SchemaType::String { one_of: Some(vs), .. } if vs.len() == 1 => Some(vs[0].as_str()),
      SchemaType::Const(ConfigValue::String(s)) => Some(s.as_str()),
      _ => None,
    })?
  }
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
  let kb = key.as_bytes();
  match lookup {
    None => items.iter().position(|x| eq_span(bytes, span(x), kb)),
    Some((seed, t)) => t.get_hashed(hash_str_with_seed(key, *seed), |i| eq_span(bytes, span(&items[i]), kb)),
  }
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
  Object(u32),
  Union(u32),
  AllOf(Span),
  Optional(u32),
  Map(u32),
  Const(u32),
  Enum(u32),
  Conditional(u32),
  Ref(u32),
  UnresolvedRef(Span),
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
  unions: Vec<CompiledUnion>,
  union_tags: Vec<(Span, u64, CompiledStrSet)>,
  variants: Vec<u32>,
  variant_masks: Vec<u8>,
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
    (self.strings.push_str(s), (st, self.strings.len() as u32)).1
  }
  #[inline(always)]
  fn obj_fields(&self, obj: &CompiledObject) -> &[CompiledField] {
    &self.fields[obj.0.0 as usize..obj.0.1 as usize]
  }
  #[inline(always)]
  fn variant_slice(&self, (s, e): Span) -> &[u32] {
    &self.variants[s as usize..e as usize]
  }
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
    let iter = vals.into_iter();
    let start = (self.str_spans.reserve(iter.len()), self.str_spans.len() as u32).1;
    iter.for_each(|v| {
      let sp = self.push_str(v);
      self.str_spans.push(sp);
    });
    ((start, self.str_spans.len() as u32), lookup)
  }
  fn compile_from(schema: &SchemaType) -> Self {
    let mut c = Self { nodes: Vec::with_capacity(32), has_defaults: Vec::with_capacity(32), fields: Vec::with_capacity(16), strings: String::with_capacity(128), ..Self::default() };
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
    if !self.unions.iter().any(|u| u.4 == NO_IDX) {
      return;
    }
    let mut masks = vec![0u8; self.nodes.len()];
    while (0..self.nodes.len()).rev().fold(false, |ch, i| {
      let m = match self.nodes[i] {
        CompiledNode::Boolean => 2,
        CompiledNode::Number(_) | CompiledNode::Integer32(..) | CompiledNode::Integer(_) => 4,
        CompiledNode::String(..) | CompiledNode::StringConst(_) | CompiledNode::StringRule(_) => 8,
        CompiledNode::Tuple(_) => 16,
        CompiledNode::Object(_) | CompiledNode::Map(_) => 32,
        CompiledNode::Optional(inner) => 1 | masks[inner as usize],
        CompiledNode::Ref(t) => masks[t as usize],
        CompiledNode::Union(uid) => self.variant_slice(self.unions[uid as usize].0).iter().fold(0u8, |a, &v| a | masks[v as usize]),
        CompiledNode::AllOf(vspan) => self.variant_slice(vspan).iter().fold(63u8, |a, &v| a & masks[v as usize]),
        CompiledNode::Const(ci) => 1u8 << val_kind_idx(&self.vals[ci as usize]),
        CompiledNode::Enum(ei) => self.vals[self.enums[ei as usize].0.0 as usize..self.enums[ei as usize].0.1 as usize].iter().fold(0u8, |a, v| a | (1u8 << val_kind_idx(v))),
        CompiledNode::Conditional(ci) => {
          let (if_n, t, e) = self.conditionals[ci as usize];
          (if t != NO_IDX { masks[if_n as usize] & masks[t as usize] } else { masks[if_n as usize] }) | (if e != NO_IDX { masks[e as usize] } else { 63 })
        }
        CompiledNode::UnresolvedRef(_) | CompiledNode::Limit(_) => 63,
      };
      if m != masks[i] { (masks[i] = m, true).1 } else { ch }
    }) {}
    for u in self.unions.iter_mut().filter(|u| u.4 == NO_IDX) {
      let (s, e, mut all, mut twice) = (u.0.0 as usize, u.0.1 as usize, 0u8, 0u8);
      (s..e).for_each(|idx| {
        let m = masks[self.variants[idx] as usize];
        (self.variant_masks[idx], twice, all) = (m, twice | (all & m), all | m);
      });
      (u.2, u.3) =
        (all, std::array::from_fn(|k| if ((all & !twice) & (1u8 << k)) != 0 { self.variants[s + self.variant_masks[s..e].iter().position(|&m| (m & (1u8 << k)) != 0).unwrap()] } else { NO_IDX }));
    }
  }
  fn propagate_has_defaults(&mut self) {
    while (0..self.nodes.len()).fold(false, |ch, i| {
      let any = |vs: &[u32]| vs.iter().any(|&v| self.has_defaults[v as usize]);
      let hd = !self.has_defaults[i]
        && match self.nodes[i] {
          CompiledNode::Ref(t) | CompiledNode::Optional(t) => self.has_defaults[t as usize],
          CompiledNode::Object(oid) | CompiledNode::Map(oid) => {
            let o = &self.objects[oid as usize];
            self.obj_fields(o).iter().any(|cf| self.has_defaults[cf.1 as usize]) || (o.1 < ADDL_OPEN && self.has_defaults[o.1 as usize])
          }
          CompiledNode::Union(uid) => any(self.variant_slice(self.unions[uid as usize].0)),
          CompiledNode::AllOf(vspan) => any(self.variant_slice(vspan)),
          CompiledNode::Tuple(tid) => any(self.variant_slice(self.tuples[tid as usize].0)) || (self.tuples[tid as usize].1 != NO_IDX && self.has_defaults[self.tuples[tid as usize].1 as usize]),
          CompiledNode::Conditional(ci) => [self.conditionals[ci as usize].1, self.conditionals[ci as usize].2].into_iter().any(|n| n != NO_IDX && self.has_defaults[n as usize]),
          _ => false,
        };
      if hd { (self.has_defaults[i] = true, true).1 } else { ch }
    }) {}
  }
  fn compile_node<'a>(&mut self, s: &'a SchemaType, d: usize, defs: &mut HashMap<&'a str, u32>, hr: &mut bool) -> Option<(u32, bool)> {
    let idx = (self.nodes.len() < MAX_SCHEMA_NODES).then(|| (self.nodes.push(CompiledNode::Boolean), self.has_defaults.push(false), self.nodes.len() as u32 - 1).2)?;
    Some((idx, self.compile_into_slot(idx as usize, s, d, defs, hr)?))
  }
  fn compile_into_slot<'a>(&mut self, idx: usize, schema: &'a SchemaType, depth: usize, defs: &mut HashMap<&'a str, u32>, hr: &mut bool) -> Option<bool> {
    if depth >= MAX_SCHEMA_DEPTH {
      return (self.nodes[idx] = CompiledNode::Limit(false), Some(false)).1;
    }
    let (node, has_def) = match schema {
      SchemaType::Boolean => (CompiledNode::Boolean, false),
      SchemaType::Number { min, max, integer, exclusive_min, exclusive_max, multiple_of } => {
        (CompiledNode::Number(push_idx(&mut self.numbers, fold_f64_bounds(*min, *max, *integer, *exclusive_min, *exclusive_max, *multiple_of))), false)
      }
      SchemaType::Integer { min, max, exclusive_min, exclusive_max, multiple_of } => {
        let (lo, hi) = fold_i64_bounds(*min, *max, *exclusive_min, *exclusive_max);
        let n = multiple_of.is_none().then(|| i32::try_from(lo).ok().zip(i32::try_from(hi).ok())).flatten();
        (n.map_or_else(|| CompiledNode::Integer(push_idx(&mut self.integers, (lo, hi, *multiple_of))), |(a, b)| CompiledNode::Integer32(a, b)), false)
      }
      SchemaType::String { min_len: None, max_len: None, one_of: Some(vs), format: None } if vs.len() == 1 => (CompiledNode::StringConst(self.push_str(&vs[0])), false),
      SchemaType::String { min_len, max_len, one_of: None, format: None } if min_len.is_none_or(|n| n <= u32::MAX as usize) && max_len.is_none_or(|n| n < u32::MAX as usize) => {
        (CompiledNode::String(min_len.unwrap_or(0) as u32, max_len.map_or(u32::MAX, |n| n as u32)), false)
      }
      SchemaType::String { min_len, max_len, one_of, format } => {
        let set = one_of.as_ref().map(|vs| {
          let seed = hash_seed();
          self.push_str_set(vs.iter().map(String::as_str), (vs.len() >= INDEX_THRESHOLD).then(|| (seed, SlotTable::build(vs.len(), |i| hash_str_with_seed(&vs[i], seed)))))
        });
        (CompiledNode::StringRule(push_idx(&mut self.str_rules, (min_len.unwrap_or(0), max_len.unwrap_or(usize::MAX), *format, set))), false)
      }
      SchemaType::Array { items, max_items, min_items, unique_items } => self
        .compile_node(items, depth + 1, defs, hr)
        .map(|(c, hd)| (CompiledNode::Tuple(push_idx(&mut self.tuples, ((0, 0), c, min_items.unwrap_or(0), max_items.unwrap_or(usize::MAX), *unique_items))), hd))?,
      SchemaType::Optional { inner } => self.compile_node(inner, depth + 1, defs, hr).map(|(c, hd)| (CompiledNode::Optional(c), hd))?,
      SchemaType::Map { values, min_properties, max_properties } => self
        .compile_node(values, depth + 1, defs, hr)
        .map(|(c, hd)| (CompiledNode::Map(push_idx(&mut self.objects, ((0, 0), c, (0, 0), min_properties.unwrap_or(0), max_properties.unwrap_or(usize::MAX), NO_IDX, 0, 0, 0))), hd))?,
      SchemaType::Object { fields, additional, min_properties, max_properties, dependent_required } => {
        let (fs, flen) = (self.fields.len(), fields.len());
        (self.nodes.len().saturating_add(flen) <= MAX_SCHEMA_NODES).then_some(())?;
        let (mut req_lo, mut def_lo, mut any_def, ms, words) = (0u64, 0u64, false, if flen > 64 { self.bitmasks.len() } else { 0 }, flen.div_ceil(64).max(1));
        _ = (flen > 64).then(|| self.bitmasks.resize(ms + words * 2, 0));
        self.fields.reserve(flen);
        self.nodes.reserve(flen);
        self.has_defaults.reserve(flen);
        for (i, (k, f)) in fields.iter().enumerate() {
          let bit = 1u64 << (i & 63);
          _ = f.required.then(|| *(if flen <= 64 { &mut req_lo } else { &mut self.bitmasks[ms + (i >> 6)] }) |= bit);
          let def_idx = f.default.as_ref().map_or(NO_IDX, |d| {
            any_def = true;
            *(if flen <= 64 { &mut def_lo } else { &mut self.bitmasks[ms + words + (i >> 6)] }) |= bit;
            push_idx(&mut self.defaults, (0, d.clone(), (depth + 1) as u8, false))
          });
          let sp = self.push_str(k);
          self.fields.push((sp, 0, def_idx));
        }
        for (i, f) in fields.values().enumerate() {
          let (cn, chd) = self.compile_node(&f.schema, depth + 1, defs, hr)?;
          let cf = &mut self.fields[fs + i];
          any_def |= chd;
          cf.1 = cn;
          _ = (cf.2 != NO_IDX).then(|| self.defaults[cf.2 as usize].0 = cn);
        }
        let addl = match additional {
          ObjectAdditional::Schema(s) => self.compile_node(s, depth + 1, defs, hr).map(|(an, ahd)| (any_def |= ahd, an).1)?,
          ObjectAdditional::Open => ADDL_OPEN,
          ObjectAdditional::Closed => NO_IDX,
        };
        let (fields_s, strings) = (&self.fields[fs..fs + flen], &self.strings);
        let lookup = (flen > INDEX_THRESHOLD)
          .then(|| (hash_seed(),))
          .map_or(NO_IDX, |(seed,)| push_idx(&mut self.obj_lookups, (seed, SlotTable::build(flen, |i| hash_str_with_seed(&strings[fields_s[i].0.0 as usize..fields_s[i].0.1 as usize], seed)))));
        let dep_start = self.dep_reqs.len() as u32;
        for (t, r) in dependent_required.iter().filter(|(_, r)| !r.is_empty()) {
          let (ts, sp) = (self.push_str(t), self.push_str_set(r.iter().map(String::as_str), None).0);
          self.dep_reqs.push((ts, sp));
        }
        let obj =
          ((fs as u32, (fs + flen) as u32), addl, (dep_start, self.dep_reqs.len() as u32), min_properties.unwrap_or(0), max_properties.unwrap_or(usize::MAX), lookup, req_lo, def_lo, ms as u32);
        (CompiledNode::Object(push_idx(&mut self.objects, obj)), any_def)
      }
      SchemaType::Union { variants } | SchemaType::OneOf { variants } => {
        let tag_idx = detect_tag(variants).map_or(NO_IDX, |(f, h, tags, l)| {
          self.objects.reserve(variants.len());
          let tag = (self.push_str(f), h, self.push_str_set(tags, l));
          push_idx(&mut self.union_tags, tag)
        });
        let (fm, (vspan, any_def)) = (if tag_idx != NO_IDX { 32 } else { 0 }, self.compile_variants(variants, depth + 1, if tag_idx != NO_IDX { 32 } else { 0 }, defs, hr)?);
        (CompiledNode::Union(push_idx(&mut self.unions, (vspan, matches!(schema, SchemaType::OneOf { .. }), fm, [NO_IDX; 6], tag_idx))), any_def)
      }
      SchemaType::AllOf { variants } => self.compile_variants(variants, depth + 1, 63, defs, hr).map(|(v, hd)| (CompiledNode::AllOf(v), hd))?,
      SchemaType::Tuple { prefix_items, rest, min_items, max_items, unique_items } => {
        let ((prefix, mut any_def), max) = (self.compile_variants(prefix_items, depth + 1, 63, defs, hr)?, max_items.unwrap_or(usize::MAX));
        let (rest_node, fmax) = match rest {
          TupleRest::Schema(s) => self.compile_node(s, depth + 1, defs, hr).map(|(rn, rhd)| (any_def |= rhd, (rn, max)).1)?,
          TupleRest::Closed => (NO_IDX, max.min(prefix_items.len())),
          TupleRest::Open => (NO_IDX, max),
        };
        (CompiledNode::Tuple(push_idx(&mut self.tuples, (prefix, rest_node, min_items.unwrap_or(0), fmax, *unique_items))), any_def)
      }
      SchemaType::Const(v) => (CompiledNode::Const(push_idx(&mut self.vals, v.clone())), false),
      SchemaType::Enum(vals) => {
        let start = self.vals.len() as u32;
        let tbl = (self.vals.extend_from_slice(vals), (vals.len() >= INDEX_THRESHOLD).then(|| SlotTable::build(vals.len(), |i| hash_config_value(&vals[i])))).1;
        (CompiledNode::Enum(push_idx(&mut self.enums, ((start, self.vals.len() as u32), tbl))), false)
      }
      SchemaType::Conditional { if_schema, then_schema, else_schema } => {
        let (if_n, _) = self.compile_node(if_schema, depth + 1, defs, hr)?;
        let (then_n, thd) = then_schema.as_deref().map_or(Some((NO_IDX, false)), |s| self.compile_node(s, depth + 1, defs, hr))?;
        let (else_n, ehd) = else_schema.as_deref().map_or(Some((NO_IDX, false)), |s| self.compile_node(s, depth + 1, defs, hr))?;
        (CompiledNode::Conditional(push_idx(&mut self.conditionals, (if_n, then_n, else_n))), thd | ehd)
      }
      SchemaType::Ref(name) => match defs.get(name.as_str()).copied() {
        Some(t) => (*hr = true, (CompiledNode::Ref(t), self.has_defaults[t as usize])).1,
        None => (CompiledNode::UnresolvedRef(self.push_str(name)), false),
      },
      SchemaType::Defs { defs: local, root } => {
        (self.nodes.len().saturating_add(local.len()) <= MAX_SCHEMA_NODES).then_some(())?;
        let (mut undo, mut slots) = (Vec::with_capacity(local.len()), Vec::with_capacity(local.len()));
        for (name, def_s) in local {
          let slot = (self.nodes.push(CompiledNode::Boolean), self.has_defaults.push(false), self.nodes.len() as u32 - 1).2;
          undo.push((name.as_str(), defs.insert(name.as_str(), slot)));
          slots.push((slot as usize, def_s));
        }
        slots.into_iter().try_for_each(|(s, ds)| self.compile_into_slot(s, ds, depth + 1, defs, hr).map(|_| ()))?;
        let hd = self.compile_into_slot(idx, root, depth + 1, defs, hr)?;
        return (undo.into_iter().rev().for_each(|(k, p)| _ = if let Some(p) = p { defs.insert(k, p) } else { defs.remove(k) }), Some(hd)).1;
      }
    };
    ((self.nodes[idx], self.has_defaults[idx]) = (node, has_def), Some(has_def)).1
  }
  fn compile_variants<'a>(&mut self, variants: &'a [SchemaType], child_depth: usize, fixed_mask: u8, defs: &mut HashMap<&'a str, u32>, hr: &mut bool) -> Option<(Span, bool)> {
    let (start, len, mut any_def) = (self.variants.len(), variants.len(), false);
    (self.nodes.len().saturating_add(len) <= MAX_SCHEMA_NODES).then_some(())?;
    self.variants.resize(start + len, 0);
    self.variant_masks.resize(start + len, fixed_mask);
    self.nodes.reserve(len);
    self.has_defaults.reserve(len);
    for (i, v) in variants.iter().enumerate() {
      let (vn, vhd) = self.compile_node(v, child_depth, defs, hr)?;
      any_def |= vhd;
      self.variants[start + i] = vn;
    }
    Some(((start as u32, (start + len) as u32), any_def))
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn eval_val<const SILENT: bool>(&self, node: u32, val: &ConfigValue, d: usize, steps: &mut usize) -> Result<(), EvalErr> {
    if self.validate_leaf(node, val) { Ok(()) } else { self.eval_node::<SILENT, ()>(node, val, d, steps) }
  }
  #[cold]
  fn check_dep_req<const SILENT: bool>(&self, obj: &CompiledObject, fields: &[CompiledField], seen: &[u64], entries: &ConfigObject) -> Result<(), EvalErr> {
    let lookup = (obj.5 != NO_IDX).then(|| &self.obj_lookups[obj.5 as usize]);
    let has_key = |name: &str| find_span(lookup, self.strings.as_bytes(), fields, |cf| cf.0, name).map_or_else(|| entries.contains_key(name), |fi| (seen[fi >> 6] & (1u64 << (fi & 63))) != 0);
    self.dep_reqs[obj.2.0 as usize..obj.2.1 as usize].iter().try_for_each(|&(trig_sp, req_sp)| {
      let trig = self.str_at(trig_sp);
      has_key(trig)
        .then(|| self.str_spans[req_sp.0 as usize..req_sp.1 as usize].iter().map(|&sp| self.str_at(sp)).find(|r| !has_key(r)))
        .flatten()
        .map_or(Ok(()), |req| Err(err_plain::<SILENT>(|| format!("missing required field \"{req}\" (required by \"{trig}\")"))))
    })
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn eval_object<const SILENT: bool, M: EvalMode>(&self, obj: &CompiledObject, entries: &ConfigObject, d: usize, steps: &mut usize) -> Result<M, EvalErr> {
    let (fields, slice, bytes) = (self.obj_fields(obj), entries.as_slice(), self.strings.as_bytes());
    if !M::RESOLVE && slice.len() == fields.len() && obj.2.0 == obj.2.1 && d + 1 < MAX_SCHEMA_DEPTH && (obj.3..=obj.4).contains(&fields.len()) {
      for ((k, v), &cf) in slice.iter().zip(fields) {
        if !eq_span(bytes, cf.0, k.as_bytes()) {
          return self.eval_object_slow::<SILENT, M>(obj, entries, d, steps);
        }
        self.eval_val::<SILENT>(cf.1, v, d + 1, steps).map_err(|e| err_field::<SILENT>(e, k))?;
      }
      return Ok(M::default());
    }
    self.eval_object_slow::<SILENT, M>(obj, entries, d, steps)
  }
  #[inline(never)]
  fn eval_object_slow<const SILENT: bool, M: EvalMode>(&self, obj: &CompiledObject, entries: &ConfigObject, d: usize, steps: &mut usize) -> Result<M, EvalErr> {
    let (fields, slice, bytes) = (self.obj_fields(obj), entries.as_slice(), self.strings.as_bytes());
    let (mw, lookup) = (fields.len().div_ceil(64).max(1), (obj.5 != NO_IDX).then(|| &self.obj_lookups[obj.5 as usize]));
    check_len::<SILENT>(entries.len(), if M::RESOLVE { 0 } else { obj.3 }, obj.4, "properties")?;
    (!(SILENT && obj.1 == NO_IDX && entries.len() > fields.len())).then_some(()).ok_or(None)?;
    let (mut s1, mut large) = ([0u64; 1], Vec::new());
    let seen = if mw == 1 { &mut s1[..] } else { (large.resize(mw, 0), &mut large[..]).1 };
    let (mut first_unknown, mut out, target_cap, mut cursor, child_depth) = (None::<&str>, None::<Vec<(String, ConfigValue)>>, entries.len().max(fields.len()), 0usize, d + 1);
    for (i, (k, v)) in slice.iter().enumerate() {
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
        (if child_depth < MAX_SCHEMA_DEPTH { self.eval_val::<SILENT>(node_id, v, child_depth, steps) } else { Err(err_plain::<SILENT>(|| limit_err(false))) })
          .map_err(|e| err_field::<SILENT>(e, k))?;
      } else if let Some(u) = self.eval_node::<SILENT, Option<ConfigValue>>(node_id, v, child_depth, steps).map_err(|e| err_field::<SILENT>(e, k))? {
        cow_vec(&mut out, slice, target_cap)[i].1 = u;
      }
    }
    let (req_m, def_m) = if mw == 1 {
      (std::slice::from_ref(&obj.6), std::slice::from_ref(&obj.7))
    } else {
      (&self.bitmasks[obj.8 as usize..obj.8 as usize + mw], &self.bitmasks[obj.8 as usize + mw..obj.8 as usize + mw * 2])
    };
    for (wi, ((&r, &dm), &s)) in req_m.iter().zip(def_m).zip(seen.iter()).enumerate() {
      let missing = (if M::RESOLVE { r & !dm } else { r }) & !s;
      (missing == 0).then_some(()).ok_or_else(|| err_plain::<SILENT>(|| format!("missing required field \"{}\"", self.str_at(fields[(wi << 6) + missing.trailing_zeros() as usize].0))))?;
      let mut rem = if M::RESOLVE { dm & !s } else { 0 };
      while rem != 0 {
        let (name_sp, node_id, def_idx) = fields[(wi << 6) + rem.trailing_zeros() as usize];
        let (cd, fname) = ((rem &= rem - 1, &self.defaults[def_idx as usize]).1, self.str_at(name_sp));
        let resolved = if cd.3 {
          cd.1.clone()
        } else {
          self.eval_node::<SILENT, Option<ConfigValue>>(node_id, &cd.1, child_depth, steps).map_err(|e| err_field::<SILENT>(e, fname))?.unwrap_or_else(|| cd.1.clone())
        };
        cow_vec(&mut out, slice, target_cap).push((fname.to_owned(), resolved));
      }
    }
    first_unknown.map_or(Ok(()), |u| Err(err_plain::<SILENT>(|| format!("unknown field \"{u}\""))))?;
    if obj.2.0 != obj.2.1 {
      _ = M::RESOLVE.then(|| seen.iter_mut().zip(def_m).for_each(|(s, &dm)| *s |= dm));
      self.check_dep_req::<SILENT>(obj, fields, seen, entries)?;
    }
    M::RESOLVE.then(|| check_len::<SILENT>(out.as_ref().map_or(entries.len(), Vec::len), obj.3, obj.4, "properties")).transpose()?;
    Ok(M::from_opt(out.map(|e| ConfigValue::Object(ConfigObject::from_unique_entries(e)))))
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
      N::Object(_) => "object",
      N::Union(uid) => ["union", "oneOf"][usize::from(self.unions[uid as usize].1)],
      N::AllOf(_) => "allOf",
      N::Optional(_) => "optional",
      N::Map(_) => "map",
      N::Const(_) => "const",
      N::Enum(_) => "enum",
      N::Conditional(_) => "conditional",
      N::Ref(_) | N::UnresolvedRef(_) => "ref",
      N::Limit(_) => "schema",
    }
  }
  #[inline(never)]
  fn validate_obj_arr<const SILENT: bool>(&self, oid: u32, arr: &[ConfigValue], d: usize, base: usize, steps: &mut usize) -> Result<(), EvalErr> {
    let obj = &self.objects[oid as usize];
    for (i, item) in arr.iter().enumerate() {
      let ConfigValue::Object(entries) = item else { return Err(err_idx::<SILENT>(err_plain::<SILENT>(|| format!("expected object, got {}", item.kind())), base + i)) };
      self.eval_object::<SILENT, ()>(obj, entries, d + 1, steps).map_err(|e| err_idx::<SILENT>(e, base + i))?;
    }
    Ok(())
  }
  #[inline(never)]
  fn validate_array_items<const SILENT: bool>(&self, items: u32, arr: &[ConfigValue], d: usize, base: usize, steps: &mut usize) -> Result<(), EvalErr> {
    (arr.is_empty() || d + 1 < MAX_SCHEMA_DEPTH).then_some(()).ok_or_else(|| err_idx::<SILENT>(err_plain::<SILENT>(|| limit_err(false)), base))?;
    match self.nodes[items as usize] {
      CompiledNode::Integer32(lo, hi) => self.validate_int_arr::<SILENT>(arr, i64::from(lo), i64::from(hi), base),
      CompiledNode::Integer(ix) if self.integers[ix as usize].2.is_none() => self.validate_int_arr::<SILENT>(arr, self.integers[ix as usize].0, self.integers[ix as usize].1, base),
      CompiledNode::Object(oid) => self.validate_obj_arr::<SILENT>(oid, arr, d, base, steps),
      CompiledNode::Union(uid) => arr.iter().enumerate().try_for_each(|(i, item)| self.eval_union::<SILENT, ()>(uid, item, d + 1, steps).map_err(|e| err_idx::<SILENT>(e, base + i))),
      _ => arr.iter().enumerate().try_for_each(|(i, item)| self.eval_val::<SILENT>(items, item, d + 1, steps).map_err(|e| err_idx::<SILENT>(e, base + i))),
    }
  }
  #[inline(never)]
  fn validate_int_arr<const SILENT: bool>(&self, arr: &[ConfigValue], lo: i64, hi: i64, base: usize) -> Result<(), EvalErr> {
    if lo <= hi && all_ints_in_range(arr, lo, hi) { Ok(()) } else { arr.iter().enumerate().try_for_each(|(i, it)| check_i64::<SILENT>(it, (lo, hi, None)).map_err(|e| err_idx::<SILENT>(e, base + i))) }
  }
  #[cold]
  fn union_none<const SILENT: bool, M: EvalMode>(&self, vspan: Span, v: &ConfigValue, d: usize, steps: &mut usize) -> Result<M, EvalErr> {
    (*steps > 0).then_some(()).ok_or_else(|| err_plain::<SILENT>(|| limit_err(true)))?;
    (!SILENT).then_some(()).ok_or(None)?;
    let (vbit, at_limit, vs) = (1u8 << val_kind_idx(v), d + 1 >= MAX_SCHEMA_DEPTH, self.variant_slice(vspan));
    let mut reasons = Vec::with_capacity(8.min(vs.len()));
    for (&var, &mask) in vs.iter().zip(&self.variant_masks[vspan.0 as usize..vspan.1 as usize]).take(8) {
      if !at_limit && (mask & vbit) == 0 {
        let (mut leaf, mut ld) = (var, d + 1);
        while ld < MAX_SCHEMA_DEPTH
          && let CompiledNode::Optional(inner) | CompiledNode::Ref(inner) = self.nodes[leaf as usize]
        {
          (leaf, ld) = (inner, ld + 1);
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
      if let Some(pos) = entries.pos_hashed(field_str, *hash)
        && let Some(tv) = slice[pos].1.as_str()
        && let Some(vi) = find_span(l.as_ref(), bytes, &self.str_spans[sp.0 as usize..sp.1 as usize], |&s| s, tv)
      {
        let var = self.variant_slice(*vspan)[vi];
        if !M::RESOLVE
          && slice.len() == 2
          && cd + 1 < MAX_SCHEMA_DEPTH
          && let CompiledNode::Object(oid) = self.nodes[var as usize]
        {
          let (obj, (ek, ev)) = (&self.objects[oid as usize], &slice[1 - pos]);
          let f = self.obj_fields(obj);
          let fi = (f.len() == 2 && obj.2.0 == obj.2.1 && (obj.3..=obj.4).contains(&2)).then(|| usize::from(eq_span(bytes, f[0].0, field_str.as_bytes())));
          if let Some(fi) = fi
            && eq_span(bytes, f[fi].0, ek.as_bytes())
            && self.eval_val::<true>(f[fi].1, ev, cd + 1, steps).is_ok()
          {
            return Ok(M::default());
          }
        }
        if let Some(m) = try_m(var, steps) {
          return Ok(m);
        }
      }
      return self.union_none::<SILENT, M>(*vspan, v, d, steps);
    }
    let (kidx, at_limit) = (val_kind_idx(v), cd >= MAX_SCHEMA_DEPTH);
    if !at_limit && unique_by_kind[kidx] != NO_IDX {
      let uniq = unique_by_kind[kidx];
      return if !M::RESOLVE { self.eval_val::<true>(uniq, v, cd, steps).map(|()| M::default()) } else { self.eval_node::<true, M>(uniq, v, cd, steps) }
        .or_else(|_| self.union_none::<SILENT, M>(*vspan, v, d, steps));
    }
    if !at_limit && (*all_mask & (1u8 << kidx)) == 0 {
      return self.union_none::<SILENT, M>(*vspan, v, d, steps);
    }
    let (vbit, mut matched) = (1u8 << kidx, None::<M>);
    for (&var, _) in self.variant_slice(*vspan).iter().zip(&self.variant_masks[vspan.0 as usize..vspan.1 as usize]).filter(|&(_, &m)| at_limit || (m & vbit) != 0) {
      if let Some(m) = try_m(var, steps) {
        matched.is_none().then_some(()).ok_or_else(|| err_plain::<SILENT>(|| format!("value matched more than one oneOf variant for a {}", v.kind())))?;
        matched = Some(m);
        if !*exclusive {
          break;
        }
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
          let (min_len, max_len, format, set) = &self.str_rules[ri as usize];
          check_str::<SILENT>(s, *min_len, *max_len, *format)?;
          set.as_ref().filter(|(sp, l)| find_span(l.as_ref(), self.strings.as_bytes(), &self.str_spans[sp.0 as usize..sp.1 as usize], |&x| x, s).is_none()).map_or(Ok(M::default()), |(sp, _)| {
            Err(err_plain::<SILENT>(|| format!("value must be one of {:?}", self.str_spans[sp.0 as usize..sp.1 as usize].iter().map(|&x| self.str_at(x)).collect::<Vec<_>>())))
          })
        }
        (CompiledNode::Const(ci), v) => deep_equal(&self.vals[ci as usize], v).then(M::default).ok_or_else(|| err_plain::<SILENT>(|| format!("value must equal {:?}", self.vals[ci as usize]))),
        (CompiledNode::Enum(ei), v) => {
          let ((_, t), sl) = (&self.enums[ei as usize], &self.vals[self.enums[ei as usize].0.0 as usize..self.enums[ei as usize].0.1 as usize]);
          t.as_ref()
            .map_or_else(|| sl.iter().any(|x| deep_equal(x, v)), |t| t.get_hashed(hash_config_value(v), |i| deep_equal(&sl[i], v)).is_some())
            .then(M::default)
            .ok_or_else(|| err_plain::<SILENT>(|| format!("value must be one of {sl:?}")))
        }
        (CompiledNode::Tuple(tid), V::Array(arr)) => {
          let (prefix, rest, min, max, unique) = self.tuples[tid as usize];
          let (_, ps) = (check_len::<SILENT>(arr.len(), min, max, "items")?, self.variant_slice(prefix));
          if !M::RESOLVE || (ps.is_empty() && (rest == NO_IDX || !self.has_defaults[rest as usize])) {
            let plen = arr.len().min(ps.len());
            (plen == 0 || d + 1 < MAX_SCHEMA_DEPTH).then_some(()).ok_or_else(|| err_idx::<SILENT>(err_plain::<SILENT>(|| limit_err(false)), 0))?;
            ps[..plen].iter().zip(&arr[..plen]).enumerate().try_for_each(|(i, (&item_n, item))| self.eval_val::<SILENT>(item_n, item, d + 1, steps).map_err(|e| err_idx::<SILENT>(e, i)))?;
            (rest != NO_IDX && arr.len() > ps.len()).then(|| self.validate_array_items::<SILENT>(rest, &arr[ps.len()..], d, ps.len(), steps)).transpose()?;
            check_unique::<SILENT>(unique, arr).map(|()| M::default())
          } else {
            let mut out = None;
            for (i, item) in arr.iter().enumerate() {
              if let Some(n) = ps.get(i).copied().or((rest != NO_IDX).then_some(rest))
                && let Some(io) = self.eval_node::<SILENT, Option<ConfigValue>>(n, item, d + 1, steps).map_err(|e| err_idx::<SILENT>(e, i))?
              {
                cow_vec(&mut out, arr, arr.len())[i] = io;
              }
            }
            check_unique::<SILENT>(unique, out.as_deref().unwrap_or(arr)).map(|()| M::from_opt(out.map(V::Array)))
          }
        }
        (CompiledNode::Object(oid) | CompiledNode::Map(oid), V::Object(entries)) => self.eval_object::<SILENT, M>(&self.objects[oid as usize], entries, d, steps),
        (CompiledNode::Optional(inner) | CompiledNode::Ref(inner), _) => {
          matches!(self.nodes[node as usize], CompiledNode::Ref(_)).then(|| consume_step::<SILENT>(steps)).transpose()?;
          ((node, d) = (inner, d + 1));
          continue;
        }
        (CompiledNode::Union(uid), v) => self.eval_union::<SILENT, M>(uid, v, d, steps),
        (CompiledNode::AllOf(vspan), v) => {
          consume_step::<SILENT>(steps)?;
          if !M::RESOLVE {
            self.variant_slice(vspan).iter().try_for_each(|&var| self.eval_val::<SILENT>(var, v, d + 1, steps)).map(|()| M::default())
          } else {
            self
              .variant_slice(vspan)
              .iter()
              .try_fold(None::<ConfigValue>, |cur, &var| self.eval_node::<SILENT, Option<ConfigValue>>(var, cur.as_ref().unwrap_or(v), d + 1, steps).map(|o| o.or(cur)))
              .map(M::from_opt)
          }
        }
        (CompiledNode::Conditional(ci), v) => {
          consume_step::<SILENT>(steps)?;
          (d + 1 < MAX_SCHEMA_DEPTH).then_some(()).ok_or_else(|| err_plain::<SILENT>(|| limit_err(false)))?;
          let (if_n, then_n, else_n) = self.conditionals[ci as usize];
          let branch = if self.eval_node::<true, ()>(if_n, v, d + 1, steps).is_ok() { then_n } else { (*steps > 0).then_some(else_n).ok_or_else(|| err_plain::<SILENT>(|| limit_err(true)))? };
          if branch == NO_IDX {
            return Ok(M::default());
          }
          ((node, d) = (branch, d + 1));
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
fn hash_bw(min: Option<usize>, max: Option<usize>) -> u64 {
  (min.unwrap_or(0) as u64) ^ (max.unwrap_or(usize::MAX) as u64).rotate_left(31)
}
fn hash_leaf(schema: &SchemaType, seed: u64) -> Option<u64> {
  let oi = |v: Option<i64>| v.map_or(0, |x| (x as u64) ^ 0x517c_c1b7_2722_0a95);
  let of = |v: Option<f64>| v.map_or(0, |x| (if x.is_nan() { u64::MAX } else { x.to_bits() }) ^ 0x9e37_79b9_7f4a_7c15);
  Some(match schema {
    SchemaType::Boolean => 1,
    SchemaType::Number { min, max, integer, exclusive_min, exclusive_max, multiple_of } => {
      2 ^ (u64::from(*integer) << 5) ^ of(*min).rotate_left(7) ^ of(*max).rotate_left(19) ^ of(*exclusive_min).rotate_left(31) ^ of(*exclusive_max).rotate_left(43) ^ of(*multiple_of).rotate_left(53)
    }
    SchemaType::Integer { min, max, exclusive_min, exclusive_max, multiple_of } => {
      3 ^ oi(*min).rotate_left(7) ^ oi(*max).rotate_left(19) ^ oi(*exclusive_min).rotate_left(31) ^ oi(*exclusive_max).rotate_left(43) ^ oi(*multiple_of).rotate_left(53)
    }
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
  match schema {
    SchemaType::String { min_len, max_len, one_of, format } => {
      hash_mix(h, 4 ^ hash_bw(*min_len, *max_len) ^ (format.map_or(0, |f| (f as u64) + 1) << 56) ^ one_of.as_ref().map_or(0, |v| ((v.len() as u64) << 16) | (1u64 << 63)));
      one_of.iter().flatten().for_each(|v| hash_mix(h, hash_str_with_seed(v, seed)));
    }
    SchemaType::Array { items, max_items, min_items, unique_items } => (hash_mix(h, 5 ^ (u64::from(*unique_items) << 8) ^ hash_bw(*min_items, *max_items)), hash_schema(h, items, d + 1, seed)).1,
    SchemaType::Object { fields, additional, min_properties, max_properties, dependent_required } => {
      hash_mix(h, 6 ^ ((fields.len() as u64) << 16) ^ hash_bw(*min_properties, *max_properties));
      for (k, f) in fields {
        let w = hash_str_with_seed(k, seed) ^ (u64::from(f.required) << 61) ^ f.default.as_ref().map_or(0, |def| hash_config_value(def).rotate_left(11) ^ (1u64 << 62));
        match (d + 1 < MAX_SCHEMA_DEPTH && h.2 > 0).then(|| hash_leaf(&f.schema, seed)).flatten() {
          Some(lw) => (h.2 -= 1, hash_mix(h, w ^ lw.rotate_left(23))).1,
          None => (hash_mix(h, w), hash_schema(h, &f.schema, d + 1, seed)).1,
        }
      }
      hash_extra(h, 0xA1, matches!(additional, ObjectAdditional::Open), if let ObjectAdditional::Schema(s) = additional { Some(s) } else { None }, d, seed);
      if !dependent_required.is_empty() {
        hash_mix(h, 0xD1 ^ ((dependent_required.len() as u64) << 16));
        dependent_required.iter().for_each(|(k, r)| (hash_mix(h, hash_str_with_seed(k, seed) ^ ((r.len() as u64) << 32)), r.iter().for_each(|x| hash_mix(h, hash_str_with_seed(x, seed)))).1);
      }
    }
    SchemaType::Union { variants } | SchemaType::OneOf { variants } | SchemaType::AllOf { variants } => {
      hash_mix(h, (if matches!(schema, SchemaType::Union { .. }) { 7 } else { 8 + u64::from(matches!(schema, SchemaType::AllOf { .. })) }) ^ ((variants.len() as u64) << 16));
      variants.iter().for_each(|v| hash_schema(h, v, d + 1, seed));
    }
    SchemaType::Optional { inner } => (hash_mix(h, 10), hash_schema(h, inner, d + 1, seed)).1,
    SchemaType::Map { values, min_properties, max_properties } => (hash_mix(h, 11 ^ hash_bw(*min_properties, *max_properties)), hash_schema(h, values, d + 1, seed)).1,
    SchemaType::Tuple { prefix_items, rest, min_items, max_items, unique_items } => {
      hash_mix(h, 12 ^ (u64::from(*unique_items) << 8) ^ ((prefix_items.len() as u64) << 16) ^ hash_bw(*min_items, *max_items));
      prefix_items.iter().for_each(|p| hash_schema(h, p, d + 1, seed));
      hash_extra(h, 0xB1, matches!(rest, TupleRest::Open), if let TupleRest::Schema(s) = rest { Some(s) } else { None }, d, seed);
    }
    SchemaType::Enum(vals) => (hash_mix(h, 14 ^ ((vals.len() as u64) << 16)), vals.iter().for_each(|v| hash_mix(h, hash_config_value(v)))).1,
    SchemaType::Conditional { if_schema, then_schema, else_schema } => {
      hash_mix(h, 15 ^ (u64::from(then_schema.is_some()) << 8) ^ (u64::from(else_schema.is_some()) << 9));
      std::iter::once(if_schema.as_ref()).chain(then_schema.as_deref()).chain(else_schema.as_deref()).for_each(|s| hash_schema(h, s, d + 1, seed));
    }
    SchemaType::Defs { defs, root } => {
      hash_mix(h, 17 ^ ((defs.len() as u64) << 16));
      defs.iter().for_each(|(k, v)| (hash_mix(h, hash_str_with_seed(k, seed)), hash_schema(h, v, d + 1, seed)).1);
      hash_schema(h, root, d + 1, seed);
    }
    _ => {}
  }
}

fn hash_extra(h: &mut (u64, u64, usize), base: u64, open: bool, s: Option<&SchemaType>, d: usize, seed: u64) {
  hash_mix(h, base + if s.is_some() { 2 } else { u64::from(open) });
  _ = s.map(|s| hash_schema(h, s, d + 1, seed));
}
fn fold_i64_bounds(min: Option<i64>, max: Option<i64>, emin: Option<i64>, emax: Option<i64>) -> (i64, i64) {
  if emin == Some(i64::MAX) || emax == Some(i64::MIN) {
    (1, 0)
  } else {
    (emin.map_or(min.unwrap_or(i64::MIN), |e| min.unwrap_or(i64::MIN).max(e + 1)), emax.map_or(max.unwrap_or(i64::MAX), |e| max.unwrap_or(i64::MAX).min(e - 1)))
  }
}
fn fold_f64_bounds(min: Option<f64>, max: Option<f64>, integer: bool, emin: Option<f64>, emax: Option<f64>, mult: Option<f64>) -> (f64, f64, u8, Option<f64>) {
  let pick = |incl: Option<f64>, excl: Option<f64>, hb: u8, eb: u8, is_min: bool| match (incl, excl) {
    (Some(a), Some(_)) if a.is_nan() => (a, hb),
    (Some(a), Some(b)) if b.is_nan() || (if is_min { b >= a } else { b <= a }) => (b, hb | eb),
    (Some(a), _) => (a, hb),
    (None, Some(b)) => (b, hb | eb),
    (None, None) => (0.0, 0),
  };
  let ((lo, fl), (hi, fh)) = (pick(min, emin, NUM_MIN, NUM_EMIN, true), pick(max, emax, NUM_MAX, NUM_EMAX, false));
  (lo, hi, u8::from(integer) | fl | fh, mult)
}

type CompiledCacheEntry = (usize, (u64, u64), CompiledSchema);
thread_local! { static COMPILED_CACHE: RefCell<([Option<CompiledCacheEntry>; 8], usize)> = const { RefCell::new(([const { None }; 8], 0)) }; }
fn with_compiled<T>(schema: &SchemaType, run: impl Fn(&CompiledSchema) -> T) -> T {
  let ptr = (schema as *const SchemaType) as usize;
  COMPILED_CACHE
    .try_with(|cell| {
      let ((slots, next), seed) = (&mut *cell.try_borrow_mut().ok()?, hash_seed());
      let mut h = (seed ^ 0x9e37_79b9_7f4a_7c15, seed.wrapping_mul(0xbf58_476d_1ce4_e5b9) ^ 0x94d0_49bb_1331_11eb, MAX_SCHEMA_NODES * 2);
      hash_schema(&mut h, schema, 0, seed);
      let fp = (wymix(h.0, h.1), wymix(h.1 ^ 0xa076_1d64_78bd_642f, h.0));
      let slot = match slots.iter().position(|s| matches!(s, Some(e) if e.0 == ptr || e.1 == fp)) {
        Some(i) if slots[i].as_ref().is_some_and(|e| e.1 == fp) => i,
        opt => {
          let i = opt.or_else(|| slots.iter().position(Option::is_none)).unwrap_or_else(|| (*next = (*next + 1) & 7, (*next + 7) & 7).1);
          (slots[i] = Some((ptr, fp, CompiledSchema::compile_from(schema))), i).1
        }
      };
      (slots.swap(0, slot), Some(run(&slots[0].as_ref()?.2))).1
    })
    .ok()
    .flatten()
    .unwrap_or_else(|| run(&CompiledSchema::compile_from(schema)))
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
    (SchemaType::Array { items, max_items, min_items, unique_items: false }, V::Array(arr))
      if arr.len() >= min_items.unwrap_or(0) && arr.len() <= max_items.unwrap_or(usize::MAX) && arr.len() <= 16 =>
    {
      arr.iter().all(|it| matches!(fast_eval::<RESOLVE>(items, it, d + 1, budget), Some(None))).then_some(None)
    }
    (SchemaType::Map { values, min_properties: None, max_properties: None }, V::Object(entries)) if entries.len() <= 16 => {
      entries.iter().all(|(_, v)| matches!(fast_eval::<RESOLVE>(values, v, d + 1, budget), Some(None))).then_some(None)
    }
    (SchemaType::Object { fields, additional: ObjectAdditional::Closed, min_properties: None, max_properties: None, dependent_required }, V::Object(entries))
      if dependent_required.is_empty() && entries.len() <= fields.len() && fields.len() <= *budget && (fields.is_empty() || d + 1 < MAX_SCHEMA_DEPTH) =>
    {
      let (slice, mut cursor, mut matched, mut out) = ((*budget -= fields.len(), entries.as_slice()).1, 0usize, 0usize, None::<Vec<(String, ConfigValue)>>);
      for (k, f) in fields {
        if let Some(pos) = if slice.get(cursor).is_some_and(|(ek, _)| ek == k) { (cursor += 1, Some(cursor - 1)).1 } else { entries.pos(k) } {
          matched += 1;
          fast_leaf(&f.schema, &slice[pos].1)
            .unwrap_or_else(|| (*budget += 1, fast_eval::<RESOLVE>(&f.schema, &slice[pos].1, d + 1, budget).is_some_and(|u| (u.map(|u| cow_vec(&mut out, slice, fields.len())[pos].1 = u), true).1)).1)
            .then_some(())?;
        } else if let Some(def) = f.default.as_ref().filter(|_| RESOLVE) {
          let rv =
            fast_leaf(&f.schema, def).map_or_else(|| (*budget += 1, fast_eval::<true>(&f.schema, def, d + 1, budget).map(|o| o.unwrap_or_else(|| def.clone()))).1, |ok| ok.then(|| def.clone()))?;
          cow_vec(&mut out, slice, fields.len()).push((k.clone(), rv));
        } else {
          (!f.required).then_some(())?;
        }
      }
      (matched == slice.len()).then(|| out.map(|e| V::Object(ConfigObject::from_unique_entries(e))))
    }
    _ => None,
  }
}

pub fn validate_value(schema: &SchemaType, value: &ConfigValue) -> Result<(), SchemaError> {
  if matches!(schema, SchemaType::Object { .. }) && fast_eval::<false>(schema, value, 0, &mut 64).is_some() { Ok(()) } else { with_compiled(schema, |c| c.validate(value)) }
}
pub fn resolve_value(schema: &SchemaType, value: &ConfigValue) -> Result<ConfigValue, SchemaError> {
  matches!(schema, SchemaType::Object { .. })
    .then(|| fast_eval::<true>(schema, value, 0, &mut 64))
    .flatten()
    .map_or_else(|| with_compiled(schema, |c| c.resolve(value)), |o| Ok(o.unwrap_or_else(|| value.clone())))
}
pub fn compile_schema(schema: &SchemaType) -> CompiledSchema {
  CompiledSchema::compile_from(schema)
}
impl SchemaType {
  pub fn compile(&self) -> CompiledSchema {
    compile_schema(self)
  }
  pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> {
    validate_value(self, value)
  }
  pub fn resolve(&self, value: &ConfigValue) -> Result<ConfigValue, SchemaError> {
    resolve_value(self, value)
  }
}
