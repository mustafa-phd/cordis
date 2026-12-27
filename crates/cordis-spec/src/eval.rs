use crate::format::check_format;
use crate::schema::{Field, MAX_SCHEMA_DEPTH, MAX_SCHEMA_NODES, ObjectAdditional, SchemaType, StringFormat, TupleRest};
use crate::value::{ConfigObject, ConfigValue, I64_MIN_F64, SlotTable, cmp_i64_f64, deep_equal, f64_as_exact_i64, hash_config_value, hash_seed, hash_str_with_seed, wymix};
use serde::{Deserialize, Serialize};
use std::{
  cell::RefCell,
  cmp::Ordering,
  collections::HashMap,
  fmt::{self, Write as _},
};

const MAX_UNION_REASONS: usize = 8;
const MAX_EVAL_STEPS: usize = 16_384;
const INDEX_THRESHOLD: usize = 8;
const COMPILED_CACHE_SLOTS: usize = 8;
const NO_IDX: u32 = u32::MAX;
const ADDL_CLOSED: u32 = u32::MAX;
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

enum Seg {
  Field(String),
  Index(usize),
}
enum ErrorMsg {
  Plain(String),
  Union { kind: &'static str, reasons: Vec<(String, String)>, total: usize },
}
struct RawError {
  rev_segs: Vec<Seg>,
  msg: ErrorMsg,
}
impl RawError {
  #[cold]
  #[inline(never)]
  fn boxed(m: String) -> Box<Self> {
    Box::new(Self { rev_segs: Vec::new(), msg: ErrorMsg::Plain(m) })
  }
  #[cold]
  #[inline(never)]
  fn into_schema_error(self) -> SchemaError {
    let path = self.rev_segs.iter().rev().fold(String::from("$"), |mut p, s| {
      let _ = match s {
        Seg::Field(k) => write!(p, ".{k}"),
        Seg::Index(i) => write!(p, "[{i}]"),
      };
      p
    });
    let message = match self.msg {
      ErrorMsg::Plain(m) => m,
      ErrorMsg::Union { kind, reasons, .. } if reasons.is_empty() => format!("no union variant matched a {kind}"),
      ErrorMsg::Union { kind, reasons, total } => {
        let fmt: Vec<_> = reasons.into_iter().map(|(sp, m)| if sp == "$" { m } else { format!("{path}{}: {m}", &sp[1..]) }).collect();
        let extra = if total > MAX_UNION_REASONS { format!("; ... and {} more", total - MAX_UNION_REASONS) } else { String::new() };
        format!("no union variant matched a {kind} ({}{extra})", fmt.join("; "))
      }
    };
    SchemaError { path, message }
  }
}

trait EvalMode: Sized {
  type Err;
  const SILENT: bool;
  fn err_raw(raw: impl FnOnce() -> Box<RawError>) -> Self::Err;
  fn err_field(err: Self::Err, k: &str) -> Self::Err;
  fn err_idx(err: Self::Err, i: usize) -> Self::Err;
  #[inline]
  fn err_plain(msg: impl FnOnce() -> String) -> Self::Err {
    Self::err_raw(|| RawError::boxed(msg()))
  }
}
struct Detailed;
impl EvalMode for Detailed {
  type Err = Box<RawError>;
  const SILENT: bool = false;
  #[inline]
  fn err_raw(raw: impl FnOnce() -> Box<RawError>) -> Self::Err {
    raw()
  }
  #[cold]
  #[inline(never)]
  fn err_field(mut err: Self::Err, k: &str) -> Self::Err {
    err.rev_segs.push(Seg::Field(k.to_owned()));
    err
  }
  #[cold]
  #[inline(never)]
  fn err_idx(mut err: Self::Err, i: usize) -> Self::Err {
    err.rev_segs.push(Seg::Index(i));
    err
  }
}
struct Silent;
impl EvalMode for Silent {
  type Err = ();
  const SILENT: bool = true;
  #[inline]
  fn err_raw(_: impl FnOnce() -> Box<RawError>) {}
  #[inline]
  fn err_field(_: (), _: &str) {}
  #[inline]
  fn err_idx(_: (), _: usize) {}
}

trait EvalKind {
  const RESOLVE: bool;
  type Out: Default;
  fn from_opt(v: Option<ConfigValue>) -> Self::Out;
}
struct Validate;
impl EvalKind for Validate {
  const RESOLVE: bool = false;
  type Out = ();
  #[inline]
  fn from_opt(_: Option<ConfigValue>) {}
}
struct Resolve;
impl EvalKind for Resolve {
  const RESOLVE: bool = true;
  type Out = Option<ConfigValue>;
  #[inline]
  fn from_opt(v: Option<ConfigValue>) -> Option<ConfigValue> {
    v
  }
}

#[cold]
#[inline(never)]
fn depth_err() -> String {
  format!("schema validation nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})")
}
#[cold]
#[inline(never)]
fn step_limit_err() -> String {
  format!("schema evaluation step budget exceeded (limit: {MAX_EVAL_STEPS})")
}
#[inline(always)]
fn consume_step<M: EvalMode>(steps: &mut usize) -> Result<(), M::Err> {
  if *steps == 0 {
    Err(M::err_plain(step_limit_err))
  } else {
    *steps -= 1;
    Ok(())
  }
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
  v.push(x);
  v.len() as u32 - 1
}
#[inline(always)]
fn eq_span(bytes: &[u8], (s, e): Span, key: &[u8]) -> bool {
  let (s, e) = (s as usize, e as usize);
  e.wrapping_sub(s) == key.len() && bytes.get(s..e) == Some(key)
}
#[inline(always)]
fn slice_str(strings: &str, (s, e): Span) -> &str {
  &strings[s as usize..e as usize]
}
#[inline]
fn extract_string_tag(f: &Field) -> Option<&str> {
  match &f.schema {
    SchemaType::String { one_of: Some(vs), .. } if f.required && f.default.is_none() && vs.len() == 1 => Some(&vs[0]),
    SchemaType::Const(ConfigValue::String(s)) if f.required && f.default.is_none() => Some(s.as_str()),
    _ => None,
  }
}

#[cold]
#[inline(never)]
fn float_int_err(f: f64, require_int: bool) -> Option<String> {
  if !f.is_finite() {
    Some(format!("expected finite number, got {f}"))
  } else if require_int && !(I64_MIN_F64..-I64_MIN_F64).contains(&f) {
    Some(format!("{f} is outside 64-bit signed integer range"))
  } else if require_int && (f as i64) as f64 != f {
    Some(format!("expected integer, got {f}"))
  } else {
    None
  }
}
#[cold]
#[inline(never)]
fn check_i64_err(val: &ConfigValue, min: i64, max: i64) -> Box<RawError> {
  RawError::boxed(match *val {
    ConfigValue::Int(i) if i < min => format!("{i} is below the minimum {min}"),
    ConfigValue::Int(i) => format!("{i} is above the maximum {max}"),
    ConfigValue::Float(f) => float_int_err(f, true).unwrap_or_else(|| if (f as i64) < min { format!("{f} is below the minimum {min}") } else { format!("{f} is above the maximum {max}") }),
    _ => format!("expected number, got {}", val.kind()),
  })
}
#[cfg_attr(not(debug_assertions), inline(always))]
fn check_i64<M: EvalMode>(val: &ConfigValue, min: i64, max: i64, mult: Option<i64>) -> Result<(), M::Err> {
  let Some(i) = (match *val {
    ConfigValue::Int(i) => Some(i),
    ConfigValue::Float(f) => f64_as_exact_i64(f),
    _ => None,
  })
  .filter(|&i| i >= min && i <= max) else {
    return Err(M::err_raw(|| check_i64_err(val, min, max)));
  };
  if let Some(step) = mult {
    if step <= 0 {
      return Err(M::err_plain(|| format!("invalid multipleOf {step}: expected positive integer")));
    }
    if i % step != 0 {
      return Err(M::err_plain(|| format!("{i} is not a multiple of {step}")));
    }
  }
  Ok(())
}
#[inline(never)]
fn all_ints_in_range(arr: &[ConfigValue], min: i64, max: i64) -> bool {
  let check = |ok: fn(&ConfigValue, u64, u64) -> bool, lo: u64, span: u64| {
    let (chunks, rem) = arr.as_chunks::<8>();
    chunks.iter().all(|c| ok(&c[0], lo, span) & ok(&c[1], lo, span) & ok(&c[2], lo, span) & ok(&c[3], lo, span) & ok(&c[4], lo, span) & ok(&c[5], lo, span) & ok(&c[6], lo, span) & ok(&c[7], lo, span))
      && rem.iter().all(|v| ok(v, lo, span))
  };
  if min == 0 {
    check(|v, _, hi| matches!(*v, ConfigValue::Int(n) if (n as u64) <= hi), 0, max as u64)
  } else {
    check(|v, lo, span| matches!(*v, ConfigValue::Int(n) if (n as u64).wrapping_sub(lo) <= span), min as u64, (max as u64).wrapping_sub(min as u64))
  }
}
#[cold]
#[inline(never)]
fn validate_int_slice_slow<M: EvalMode>(arr: &[ConfigValue], min: i64, max: i64, base: usize) -> Result<(), M::Err> {
  arr.iter().enumerate().try_for_each(|(i, item)| check_i64::<M>(item, min, max, None).map_err(|e| M::err_idx(e, base + i)))
}
#[cfg_attr(not(debug_assertions), inline(always))]
fn validate_int_slice<M: EvalMode>(arr: &[ConfigValue], min: i64, max: i64, base: usize) -> Result<(), M::Err> {
  if min <= max && all_ints_in_range(arr, min, max) { Ok(()) } else { validate_int_slice_slow::<M>(arr, min, max, base) }
}
#[cold]
#[inline(never)]
fn check_f64_bound_err(val: &ConfigValue, b: f64, is_min: bool, excl: bool, invalid: bool) -> Box<RawError> {
  if invalid {
    return RawError::boxed(format!("invalid {} bound {b}", if is_min { "minimum" } else { "maximum" }));
  }
  let fv = match *val {
    ConfigValue::Float(f) => f.to_string(),
    ConfigValue::Int(i) => i.to_string(),
    _ => String::new(),
  };
  let rel = match (is_min, excl) {
    (true, true) => "must be greater than",
    (true, false) => "is below the minimum",
    (false, true) => "must be less than",
    (false, false) => "is above the maximum",
  };
  RawError::boxed(format!("{fv} {rel} {b}"))
}
fn check_f64<M: EvalMode>(val: &ConfigValue, min: f64, max: f64, flags: u8, mult: Option<f64>) -> Result<(), M::Err> {
  let (o_min, o_max) = match *val {
    ConfigValue::Float(f) => {
      if let Some(m) = float_int_err(f, (flags & NUM_INT) != 0) {
        return Err(M::err_plain(|| m));
      }
      (f.partial_cmp(&min), f.partial_cmp(&max))
    }
    ConfigValue::Int(_) if (flags & (NUM_MIN | NUM_MAX)) == 0 => (Some(Ordering::Equal), Some(Ordering::Equal)),
    ConfigValue::Int(i) if i.unsigned_abs() <= (1u64 << 53) => ((i as f64).partial_cmp(&min), (i as f64).partial_cmp(&max)),
    ConfigValue::Int(i) => (cmp_i64_f64(i, min), cmp_i64_f64(i, max)),
    _ => return Err(M::err_plain(|| format!("expected number, got {}", val.kind()))),
  };
  for (has, ord, b, bad, excl, is_min) in
    [((flags & NUM_MIN) != 0, o_min, min, Ordering::Less, (flags & NUM_EMIN) != 0, true), ((flags & NUM_MAX) != 0, o_max, max, Ordering::Greater, (flags & NUM_EMAX) != 0, false)]
  {
    if has && ord.is_none_or(|o| o == bad || (excl && o == Ordering::Equal)) {
      return Err(M::err_raw(|| check_f64_bound_err(val, b, is_min, excl, ord.is_none())));
    }
  }
  let Some(step) = mult else { return Ok(()) };
  if !step.is_finite() || step <= 0.0 {
    return Err(M::err_plain(|| format!("invalid multipleOf {step}: expected positive finite number")));
  }
  let is_mult = |f: f64| {
    f == 0.0 || {
      let q = f / step;
      if !q.is_finite() { (f % step) == 0.0 } else { (f - q.round() * step).abs() <= (8.0 * f64::EPSILON * f.abs().max(step)).min(step * 0.25) }
    }
  };
  let bad = match *val {
    ConfigValue::Int(i) => match f64_as_exact_i64(step) {
      Some(si) if i % si != 0 => Some(i.to_string()),
      None if !is_mult(i as f64) => Some((i as f64).to_string()),
      _ => None,
    },
    ConfigValue::Float(f) if f.is_finite() && !is_mult(f) => Some(f.to_string()),
    _ => None,
  };
  bad.map_or(Ok(()), |s| Err(M::err_plain(|| format!("{s} is not a multiple of {step}"))))
}
#[cfg_attr(not(debug_assertions), inline(always))]
fn check_str<M: EvalMode>(s: &str, min_len: usize, max_len: usize, format: Option<StringFormat>) -> Result<(), M::Err> {
  let blen = s.len();
  let clen = || if s.is_ascii() { blen } else { s.bytes().filter(|&b| (b as i8) >= -64).count() };
  if blen < min_len || (((min_len > 1 && blen < min_len.saturating_mul(4)) || blen > max_len) && !(min_len..=max_len).contains(&clen())) {
    return Err(M::err_plain(|| if blen < min_len || clen() < min_len { format!("string shorter than {min_len} chars") } else { format!("string longer than {max_len} chars") }));
  }
  if let Some(fmt) = format
    && !check_format(fmt, s)
  {
    return Err(M::err_plain(|| format!("string does not match format \"{}\"", fmt.as_str())));
  }
  Ok(())
}
#[cfg_attr(not(debug_assertions), inline(always))]
fn check_len<M: EvalMode>(len: usize, min: usize, max: usize, noun: &str) -> Result<(), M::Err> {
  if len < min || len > max { Err(M::err_plain(|| if len < min { format!("fewer than {min} {noun}") } else { format!("more than {max} {noun}") })) } else { Ok(()) }
}
#[cfg_attr(not(debug_assertions), inline(always))]
fn check_unique<M: EvalMode>(unique_items: bool, arr: &[ConfigValue]) -> Result<(), M::Err> {
  if !unique_items {
    return Ok(());
  }
  let dup = if arr.len() <= INDEX_THRESHOLD {
    (1..arr.len()).find(|&i| arr[..i].iter().any(|p| deep_equal(p, &arr[i])))
  } else {
    let mut t = SlotTable::with_capacity(arr.len());
    arr.iter().enumerate().find_map(|(i, item)| {
      let h = hash_config_value(item);
      match t.lookup_or_empty(h, |p| deep_equal(&arr[p], item)) {
        Ok(_) => Some(i),
        Err(pos) => (t.set_slot(pos, h, i), None).1,
      }
    })
  };
  dup.map_or(Ok(()), |i| Err(M::err_idx(M::err_plain(|| "duplicate array item".to_owned()), i)))
}
fn cow_push<T: Clone>(out: &mut Option<Vec<T>>, prefix: &[T], i: usize, val: T) {
  out
    .get_or_insert_with(|| {
      let mut v = Vec::with_capacity(prefix.len());
      v.extend_from_slice(&prefix[..i]);
      v
    })
    .push(val);
}

type Span = (u32, u32);
type CompiledField = (Span, u32, u32);
type CompiledStrSet = (Span, u64, Option<SlotTable>);
type CompiledEnum = (Span, Option<SlotTable>);
type CompiledTag = (Span, u64, CompiledStrSet);
type CompiledStrRule = (usize, usize, Option<StringFormat>, bool, Option<CompiledStrSet>);
type CompiledUnion = (Span, bool, u8, [u32; 6], Option<CompiledTag>);
type CompiledDefault = (u32, ConfigValue, u8, bool);
type DetectedTag<'a> = (&'a str, u64, u64, Vec<&'a str>, Option<SlotTable>);

fn detect_tag(variants: &[SchemaType]) -> Option<DetectedTag<'_>> {
  let SchemaType::Object { fields: first, .. } = (variants.len() >= 2).then(|| variants.first()).flatten()? else { return None };
  let seed = hash_seed();
  'cand: for (k, _) in first.iter().filter(|(_, f)| extract_string_tag(f).is_some()) {
    let (mut tags, mut table) = (Vec::with_capacity(variants.len()), (variants.len() >= INDEX_THRESHOLD).then(|| SlotTable::with_capacity(variants.len())));
    for var in variants {
      let SchemaType::Object { fields, .. } = var else { return None };
      let Some(tag) = fields.get(k).and_then(extract_string_tag) else { continue 'cand };
      match &mut table {
        Some(t) => {
          let h = hash_str_with_seed(tag, seed);
          let Err(pos) = t.lookup_or_empty(h, |i| tags[i] == tag) else { continue 'cand };
          t.set_slot(pos, h, tags.len());
        }
        None if tags.contains(&tag) => continue 'cand,
        None => {}
      }
      tags.push(tag);
    }
    return Some((k.as_str(), hash_str_with_seed(k, seed), seed, tags, table));
  }
  None
}
#[cfg_attr(not(debug_assertions), inline(always))]
fn find_str_set((spans_sp, seed, table): &CompiledStrSet, bytes: &[u8], spans: &[Span], key: &str) -> Option<usize> {
  let (kb, s) = (key.as_bytes(), &spans[spans_sp.0 as usize..spans_sp.1 as usize]);
  match table {
    None => s.iter().position(|&sp| eq_span(bytes, sp, kb)),
    Some(t) => t.get_hashed(hash_str_with_seed(key, *seed), |i| eq_span(bytes, s[i], kb)),
  }
}

#[derive(Debug, Clone)]
struct CompiledObject {
  fields: Span,
  additional: u32,
  dep_reqs: Span,
  min_properties: usize,
  max_properties: usize,
  lookup: Option<(u64, SlotTable)>,
  req_inline: [u64; 1],
  def_inline: [u64; 1],
  wide_masks: Option<Box<(Vec<u64>, Vec<u64>)>>,
}
impl CompiledObject {
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn find_field(&self, bytes: &[u8], fields: &[CompiledField], key: &str) -> Option<usize> {
    let kb = key.as_bytes();
    match &self.lookup {
      None => fields.iter().position(|cf| eq_span(bytes, cf.0, kb)),
      Some((seed, t)) => t.get_hashed(hash_str_with_seed(key, *seed), |i| eq_span(bytes, fields[i].0, kb)),
    }
  }
  #[inline(always)]
  fn masks(&self) -> (&[u64], &[u64]) {
    self.wide_masks.as_deref().map_or((&self.req_inline, &self.def_inline), |(r, d)| (r.as_slice(), d.as_slice()))
  }
}

#[derive(Debug, Clone, Copy)]
enum CompiledNode {
  Boolean,
  Number(u32),
  Integer32 { min: i32, max: i32 },
  Integer(u32),
  String { min_len: u32, max_len: u32, format: Option<StringFormat> },
  StringConst(Span),
  StringRule(u32),
  Array(u32),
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
  DepthExceeded,
  NodeLimitExceeded,
}
const _: () = assert!(std::mem::size_of::<CompiledNode>() <= 16);

#[derive(Debug, Clone, Default)]
pub struct CompiledSchema {
  nodes: Vec<CompiledNode>,
  has_defaults: Vec<bool>,
  numbers: Vec<(f64, f64, u8, Option<f64>)>,
  integers_ex: Vec<(i64, i64, Option<i64>)>,
  seqs: Vec<(u32, usize, usize, bool)>,
  objects: Vec<CompiledObject>,
  fields: Vec<CompiledField>,
  defaults: Vec<CompiledDefault>,
  unions: Vec<CompiledUnion>,
  variants: Vec<u32>,
  variant_masks: Vec<u8>,
  str_rules: Vec<CompiledStrRule>,
  vals: Vec<ConfigValue>,
  enums: Vec<CompiledEnum>,
  tuples: Vec<(Span, u32, usize, usize, bool)>,
  strings: String,
  str_spans: Vec<Span>,
  dep_reqs: Vec<(Span, Span)>,
  conditionals: Vec<(u32, u32, u32)>,
}

impl CompiledSchema {
  fn push_str(&mut self, s: &str) -> Span {
    let start = self.strings.len() as u32;
    self.strings.push_str(s);
    (start, self.strings.len() as u32)
  }
  #[inline(always)]
  fn obj_fields(&self, obj: &CompiledObject) -> &[CompiledField] {
    &self.fields[obj.fields.0 as usize..obj.fields.1 as usize]
  }
  #[inline(always)]
  fn variant_slice(&self, (s, e): Span) -> &[u32] {
    &self.variants[s as usize..e as usize]
  }
  pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> {
    self.eval_node::<Detailed, Validate>(0, value, 0, &mut { MAX_EVAL_STEPS }).map_err(|e| e.into_schema_error())
  }
  pub fn resolve(&self, value: &ConfigValue) -> Result<ConfigValue, SchemaError> {
    if !self.has_defaults[0] {
      return self.validate(value).map(|()| value.clone());
    }
    self.eval_node::<Detailed, Resolve>(0, value, 0, &mut { MAX_EVAL_STEPS }).map(|o| o.unwrap_or_else(|| value.clone())).map_err(|e| e.into_schema_error())
  }
  fn push_str_set<'a>(&mut self, vals: impl IntoIterator<Item = &'a str>, seed: u64, table: Option<SlotTable>) -> CompiledStrSet {
    let start = self.str_spans.len() as u32;
    for v in vals {
      let sp = self.push_str(v);
      self.str_spans.push(sp);
    }
    ((start, self.str_spans.len() as u32), seed, table)
  }
  fn compile_from(schema: &SchemaType) -> Self {
    let mut c = Self { nodes: Vec::with_capacity(32), has_defaults: Vec::with_capacity(32), fields: Vec::with_capacity(16), strings: String::with_capacity(128), ..Self::default() };
    let (mut defs, mut has_refs) = (HashMap::new(), false);
    if c.compile_node(schema, 0, &mut defs, &mut has_refs).is_none() {
      c.nodes = vec![CompiledNode::NodeLimitExceeded];
      c.has_defaults = vec![false];
      return c;
    }
    if has_refs {
      c.propagate_has_defaults();
    }
    c.compute_union_kind_masks();
    for di in (0..c.defaults.len()).rev() {
      let (node, start_d) = (c.defaults[di].0, usize::from(c.defaults[di].2));
      if !c.has_defaults[node as usize]
        && start_d < MAX_SCHEMA_DEPTH
        && let Some(res) = c.validate_leaf::<Silent>(node, &c.defaults[di].1)
      {
        c.defaults[di].3 = res.is_ok();
      } else if let Ok(out) = c.eval_node::<Silent, Resolve>(node, &c.defaults[di].1, start_d, &mut { MAX_EVAL_STEPS }) {
        if let Some(v) = out {
          c.defaults[di].1 = v;
        }
        c.defaults[di].3 = true;
      }
    }
    c
  }
  fn compute_union_kind_masks(&mut self) {
    if !self.unions.iter().any(|u| u.4.is_none()) {
      return;
    }
    let mut masks = vec![0u8; self.nodes.len()];
    while {
      let mut changed = false;
      for i in (0..self.nodes.len()).rev() {
        let m = match self.nodes[i] {
          CompiledNode::Boolean => 2,
          CompiledNode::Number(_) | CompiledNode::Integer32 { .. } | CompiledNode::Integer(_) => 4,
          CompiledNode::String { .. } | CompiledNode::StringConst(_) | CompiledNode::StringRule(_) => 8,
          CompiledNode::Array(_) | CompiledNode::Tuple(_) => 16,
          CompiledNode::Object(_) | CompiledNode::Map(_) => 32,
          CompiledNode::Optional(inner) => 1 | masks[inner as usize],
          CompiledNode::Ref(t) => masks[t as usize],
          CompiledNode::Union(uid) => self.variant_slice(self.unions[uid as usize].0).iter().fold(0u8, |a, &v| a | masks[v as usize]),
          CompiledNode::AllOf(vspan) => self.variant_slice(vspan).iter().fold(63u8, |a, &v| a & masks[v as usize]),
          CompiledNode::Const(ci) => 1u8 << val_kind_idx(&self.vals[ci as usize]),
          CompiledNode::Enum(ei) => {
            let (s, e) = self.enums[ei as usize].0;
            self.vals[s as usize..e as usize].iter().fold(0u8, |a, v| a | (1u8 << val_kind_idx(v)))
          }
          CompiledNode::Conditional(ci) => {
            let (if_n, t, e) = self.conditionals[ci as usize];
            (if t != NO_IDX { masks[if_n as usize] & masks[t as usize] } else { masks[if_n as usize] }) | (if e != NO_IDX { masks[e as usize] } else { 63 })
          }
          CompiledNode::UnresolvedRef(_) | CompiledNode::DepthExceeded | CompiledNode::NodeLimitExceeded => 63,
        };
        if m != masks[i] {
          masks[i] = m;
          changed = true;
        }
      }
      changed
    } {}
    for union in self.unions.iter_mut().filter(|u| u.4.is_none()) {
      let (s, e) = (union.0.0 as usize, union.0.1 as usize);
      let (mut all, mut twice, mut uniq) = (0u8, 0u8, [NO_IDX; 6]);
      for idx in s..e {
        let m = masks[self.variants[idx] as usize];
        self.variant_masks[idx] = m;
        twice |= all & m;
        all |= m;
      }
      let ub = all & !twice;
      for (k, slot) in uniq.iter_mut().enumerate() {
        if (ub & (1u8 << k)) != 0
          && let Some(rel) = self.variant_masks[s..e].iter().position(|&m| (m & (1u8 << k)) != 0)
        {
          *slot = self.variants[s + rel];
        }
      }
      (union.2, union.3) = (all, uniq);
    }
  }
  fn propagate_has_defaults(&mut self) {
    while {
      let mut changed = false;
      for i in 0..self.nodes.len() {
        if self.has_defaults[i] {
          continue;
        }
        let hd = match self.nodes[i] {
          CompiledNode::Ref(t) | CompiledNode::Optional(t) => self.has_defaults[t as usize],
          CompiledNode::Array(op) | CompiledNode::Map(op) => self.has_defaults[self.seqs[op as usize].0 as usize],
          CompiledNode::Object(oid) => {
            let obj = &self.objects[oid as usize];
            self.obj_fields(obj).iter().any(|cf| self.has_defaults[cf.1 as usize]) || (obj.additional < ADDL_OPEN && self.has_defaults[obj.additional as usize])
          }
          CompiledNode::Union(uid) => self.variant_slice(self.unions[uid as usize].0).iter().any(|&v| self.has_defaults[v as usize]),
          CompiledNode::AllOf(vspan) => self.variant_slice(vspan).iter().any(|&v| self.has_defaults[v as usize]),
          CompiledNode::Tuple(tid) => {
            let (prefix, rest, ..) = self.tuples[tid as usize];
            self.variant_slice(prefix).iter().any(|&v| self.has_defaults[v as usize]) || (rest != NO_IDX && self.has_defaults[rest as usize])
          }
          CompiledNode::Conditional(ci) => {
            let (_, t, e) = self.conditionals[ci as usize];
            (t != NO_IDX && self.has_defaults[t as usize]) || (e != NO_IDX && self.has_defaults[e as usize])
          }
          _ => false,
        };
        if hd {
          self.has_defaults[i] = true;
          changed = true;
        }
      }
      changed
    } {}
  }
  fn alloc_slot(&mut self) -> Option<u32> {
    (self.nodes.len() < MAX_SCHEMA_NODES).then(|| {
      let idx = self.nodes.len() as u32;
      self.nodes.push(CompiledNode::Boolean);
      self.has_defaults.push(false);
      idx
    })
  }
  fn compile_node<'a>(&mut self, s: &'a SchemaType, d: usize, defs: &mut HashMap<&'a str, u32>, hr: &mut bool) -> Option<(u32, bool)> {
    let idx = self.alloc_slot()?;
    Some((idx, self.compile_into_slot(idx as usize, s, d, defs, hr)?))
  }
  fn compile_into_slot<'a>(&mut self, idx: usize, schema: &'a SchemaType, depth: usize, defs: &mut HashMap<&'a str, u32>, hr: &mut bool) -> Option<bool> {
    if depth >= MAX_SCHEMA_DEPTH {
      self.nodes[idx] = CompiledNode::DepthExceeded;
      return Some(false);
    }
    let (node, has_def) = match schema {
      SchemaType::Boolean => (CompiledNode::Boolean, false),
      SchemaType::Number { min, max, integer, exclusive_min, exclusive_max, multiple_of } => {
        let (lo, hi, flags) = fold_f64_bounds(*min, *max, *integer, *exclusive_min, *exclusive_max);
        (CompiledNode::Number(push_idx(&mut self.numbers, (lo, hi, flags, *multiple_of))), false)
      }
      SchemaType::Integer { min, max, exclusive_min, exclusive_max, multiple_of } => {
        let (lo, hi) = fold_i64_bounds(*min, *max, *exclusive_min, *exclusive_max);
        let n = if multiple_of.is_none()
          && let (Ok(min), Ok(max)) = (i32::try_from(lo), i32::try_from(hi))
        {
          CompiledNode::Integer32 { min, max }
        } else {
          CompiledNode::Integer(push_idx(&mut self.integers_ex, (lo, hi, *multiple_of)))
        };
        (n, false)
      }
      SchemaType::String { min_len, max_len, one_of: None, format } => {
        let (lo, hi) = (min_len.unwrap_or(0), max_len.unwrap_or(usize::MAX));
        let n = if lo <= u32::MAX as usize && max_len.is_none_or(|m| m < u32::MAX as usize) {
          CompiledNode::String { min_len: lo as u32, max_len: max_len.map_or(u32::MAX, |m| m as u32), format: *format }
        } else {
          CompiledNode::StringRule(push_idx(&mut self.str_rules, (lo, hi, *format, true, None)))
        };
        (n, false)
      }
      SchemaType::String { min_len, max_len, one_of: Some(vals), format } => {
        if min_len.is_none() && max_len.is_none() && format.is_none() && vals.len() == 1 {
          (CompiledNode::StringConst(self.push_str(&vals[0])), false)
        } else {
          let seed = hash_seed();
          let table = (vals.len() >= INDEX_THRESHOLD).then(|| SlotTable::build(vals.len(), |i| hash_str_with_seed(&vals[i], seed)));
          let set = self.push_str_set(vals.iter().map(String::as_str), seed, table);
          let hc = min_len.is_some() || max_len.is_some() || format.is_some();
          (CompiledNode::StringRule(push_idx(&mut self.str_rules, (min_len.unwrap_or(0), max_len.unwrap_or(usize::MAX), *format, hc, Some(set)))), false)
        }
      }
      SchemaType::Array { items, max_items, min_items, unique_items } => {
        let (c, hd) = self.compile_node(items, depth + 1, defs, hr)?;
        (CompiledNode::Array(push_idx(&mut self.seqs, (c, min_items.unwrap_or(0), max_items.unwrap_or(usize::MAX), *unique_items))), hd)
      }
      SchemaType::Optional { inner } => {
        let (c, hd) = self.compile_node(inner, depth + 1, defs, hr)?;
        (CompiledNode::Optional(c), hd)
      }
      SchemaType::Map { values, min_properties, max_properties } => {
        let (c, hd) = self.compile_node(values, depth + 1, defs, hr)?;
        (CompiledNode::Map(push_idx(&mut self.seqs, (c, min_properties.unwrap_or(0), max_properties.unwrap_or(usize::MAX), false))), hd)
      }
      SchemaType::Object { fields, additional, min_properties, max_properties, dependent_required } => {
        let (fields_start, fields_len) = (self.fields.len(), fields.len());
        if self.nodes.len().saturating_add(fields_len) > MAX_SCHEMA_NODES {
          return None;
        }
        let (mut req_mask, mut def_mask, mut any_def) = (0u64, 0u64, false);
        let mut wide = (fields_len > 64).then(|| Box::new((vec![0u64; fields_len.div_ceil(64)], vec![0u64; fields_len.div_ceil(64)])));
        self.fields.reserve(fields_len);
        for (i, (k, f)) in fields.iter().enumerate() {
          if f.required {
            wide.as_mut().map_or_else(|| req_mask |= 1u64 << i, |w| w.0[i >> 6] |= 1u64 << (i & 63));
          }
          let def_idx = f.default.as_ref().map_or(NO_IDX, |dval| {
            const _: () = assert!(MAX_SCHEMA_DEPTH <= u8::MAX as usize);
            any_def = true;
            wide.as_mut().map_or_else(|| def_mask |= 1u64 << i, |w| w.1[i >> 6] |= 1u64 << (i & 63));
            push_idx(&mut self.defaults, (0, dval.clone(), (depth + 1) as u8, false))
          });
          let name = self.push_str(k);
          self.fields.push((name, 0, def_idx));
        }
        for (i, f) in fields.values().enumerate() {
          let (cn, chd) = self.compile_node(&f.schema, depth + 1, defs, hr)?;
          any_def |= chd;
          let cf = &mut self.fields[fields_start + i];
          cf.1 = cn;
          if cf.2 != NO_IDX {
            self.defaults[cf.2 as usize].0 = cn;
          }
        }
        let additional = match additional {
          ObjectAdditional::Closed => ADDL_CLOSED,
          ObjectAdditional::Open => ADDL_OPEN,
          ObjectAdditional::Schema(s) => {
            let (an, ahd) = self.compile_node(s, depth + 1, defs, hr)?;
            any_def |= ahd;
            an
          }
        };
        let fields_end = fields_start + fields_len;
        let lookup = (fields_len > INDEX_THRESHOLD).then(|| {
          let (seed, fs) = (hash_seed(), &self.fields[fields_start..fields_end]);
          (seed, SlotTable::build(fs.len(), |i| hash_str_with_seed(slice_str(&self.strings, fs[i].0), seed)))
        });
        let dep_start = self.dep_reqs.len() as u32;
        for (trig, reqs) in dependent_required.iter().filter(|(_, r)| !r.is_empty()) {
          let (ts, start) = (self.push_str(trig), self.str_spans.len() as u32);
          for r in reqs {
            let sp = self.push_str(r);
            self.str_spans.push(sp);
          }
          self.dep_reqs.push((ts, (start, self.str_spans.len() as u32)));
        }
        let oid = push_idx(
          &mut self.objects,
          CompiledObject {
            fields: (fields_start as u32, fields_end as u32),
            additional,
            dep_reqs: (dep_start, self.dep_reqs.len() as u32),
            min_properties: min_properties.unwrap_or(0),
            max_properties: max_properties.unwrap_or(usize::MAX),
            lookup,
            req_inline: [req_mask],
            def_inline: [def_mask],
            wide_masks: wide,
          },
        );
        (CompiledNode::Object(oid), any_def)
      }
      SchemaType::Union { variants } | SchemaType::OneOf { variants } => {
        let tag = detect_tag(variants).map(|(f, h, seed, tags, t)| (self.push_str(f), h, self.push_str_set(tags, seed, t)));
        let fixed_mask = if tag.is_some() { 32 } else { 0 };
        let (vspan, any_def) = self.compile_variants(variants, depth + 1, fixed_mask, defs, hr)?;
        (CompiledNode::Union(push_idx(&mut self.unions, (vspan, matches!(schema, SchemaType::OneOf { .. }), fixed_mask, [NO_IDX; 6], tag))), any_def)
      }
      SchemaType::AllOf { variants } => {
        let (vspan, any_def) = self.compile_variants(variants, depth + 1, 63, defs, hr)?;
        (CompiledNode::AllOf(vspan), any_def)
      }
      SchemaType::Tuple { prefix_items, rest, min_items, max_items, unique_items } => {
        let (prefix, mut any_def) = self.compile_variants(prefix_items, depth + 1, 63, defs, hr)?;
        let (rest_node, folded_max) = match rest {
          TupleRest::Closed => (NO_IDX, max_items.unwrap_or(usize::MAX).min(prefix_items.len())),
          TupleRest::Open => (NO_IDX, max_items.unwrap_or(usize::MAX)),
          TupleRest::Schema(s) => {
            let (rn, rhd) = self.compile_node(s, depth + 1, defs, hr)?;
            any_def |= rhd;
            (rn, max_items.unwrap_or(usize::MAX))
          }
        };
        (CompiledNode::Tuple(push_idx(&mut self.tuples, (prefix, rest_node, min_items.unwrap_or(0), folded_max, *unique_items))), any_def)
      }
      SchemaType::Const(v) => (CompiledNode::Const(push_idx(&mut self.vals, v.clone())), false),
      SchemaType::Enum(vals) => {
        let start = self.vals.len() as u32;
        self.vals.extend(vals.iter().cloned());
        let table = (vals.len() >= INDEX_THRESHOLD).then(|| SlotTable::build(vals.len(), |i| hash_config_value(&vals[i])));
        (CompiledNode::Enum(push_idx(&mut self.enums, ((start, self.vals.len() as u32), table))), false)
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
        if self.nodes.len().saturating_add(local.len()) > MAX_SCHEMA_NODES {
          return None;
        }
        let (mut undo, mut slots) = (Vec::with_capacity(local.len()), Vec::with_capacity(local.len()));
        for (name, def_s) in local {
          let slot = self.alloc_slot()?;
          undo.push((name.as_str(), defs.insert(name.as_str(), slot)));
          slots.push((slot as usize, def_s));
        }
        for (slot, def_s) in slots {
          self.compile_into_slot(slot, def_s, depth + 1, defs, hr)?;
        }
        let hd = self.compile_into_slot(idx, root, depth + 1, defs, hr)?;
        for (k, prev) in undo.into_iter().rev() {
          if let Some(p) = prev {
            defs.insert(k, p);
          } else {
            defs.remove(k);
          }
        }
        return Some(hd);
      }
    };
    self.nodes[idx] = node;
    self.has_defaults[idx] = has_def;
    Some(has_def)
  }
  fn compile_variants<'a>(&mut self, variants: &'a [SchemaType], child_depth: usize, fixed_mask: u8, defs: &mut HashMap<&'a str, u32>, hr: &mut bool) -> Option<(Span, bool)> {
    let (start, len, mut any_def) = (self.variants.len(), variants.len(), false);
    if self.nodes.len().saturating_add(len) > MAX_SCHEMA_NODES {
      return None;
    }
    self.variants.resize(start + len, 0);
    self.variant_masks.resize(start + len, fixed_mask);
    for (i, v) in variants.iter().enumerate() {
      let (vn, vhd) = self.compile_node(v, child_depth, defs, hr)?;
      any_def |= vhd;
      self.variants[start + i] = vn;
    }
    Some(((start as u32, (start + len) as u32), any_def))
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn eval_val<M: EvalMode>(&self, node: u32, val: &ConfigValue, d: usize, steps: &mut usize) -> Result<(), M::Err> {
    self.validate_leaf::<M>(node, val).unwrap_or_else(|| self.eval_node::<M, Validate>(node, val, d, steps))
  }
  #[cold]
  #[inline(never)]
  fn check_dep_req<M: EvalMode>(&self, obj: &CompiledObject, fields: &[CompiledField], seen: &[u64], entries: &ConfigObject) -> Result<(), M::Err> {
    let bytes = self.strings.as_bytes();
    let has_key = |name: &str| obj.find_field(bytes, fields, name).map_or_else(|| entries.contains_key(name), |fi| (seen[fi >> 6] & (1u64 << (fi & 63))) != 0);
    for &(trig_sp, req_sp) in &self.dep_reqs[obj.dep_reqs.0 as usize..obj.dep_reqs.1 as usize] {
      let trig = slice_str(&self.strings, trig_sp);
      if has_key(trig) {
        for &rsp in &self.str_spans[req_sp.0 as usize..req_sp.1 as usize] {
          let req = slice_str(&self.strings, rsp);
          if !has_key(req) {
            return Err(M::err_plain(|| format!("missing required field \"{req}\" (required by \"{trig}\")")));
          }
        }
      }
    }
    Ok(())
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn eval_object_fast<M: EvalMode>(&self, obj: &CompiledObject, fields: &[CompiledField], entries: &ConfigObject, d: usize, fast_ok: bool, steps: &mut usize) -> Result<(), M::Err> {
    let (slice, bytes) = (entries.as_slice(), self.strings.as_bytes());
    if fast_ok && slice.len() == fields.len() {
      for (fi, ((k, v), &cf)) in slice.iter().zip(fields).enumerate() {
        if !eq_span(bytes, cf.0, k.as_bytes()) {
          return self.eval_object_fallback::<M, Validate>(obj, entries, d, fi, steps);
        }
        self.eval_val::<M>(cf.1, v, d + 1, steps).map_err(|e| M::err_field(e, k))?;
      }
      return Ok(());
    }
    self.eval_object_fallback::<M, Validate>(obj, entries, d, 0, steps)
  }
  #[inline(never)]
  fn eval_object_fallback<M: EvalMode, K: EvalKind>(&self, obj: &CompiledObject, entries: &ConfigObject, d: usize, start: usize, steps: &mut usize) -> Result<K::Out, M::Err> {
    let n = (obj.fields.1 - obj.fields.0) as usize;
    if n <= 64 {
      self.eval_object_with::<M, K>(obj, entries, d, start, &mut [0u64; 1], steps)
    } else if n <= 256 {
      self.eval_object_with::<M, K>(obj, entries, d, start, &mut [0u64; 4], steps)
    } else {
      self.eval_object_with::<M, K>(obj, entries, d, start, &mut vec![0u64; n.div_ceil(64)], steps)
    }
  }
  fn eval_object_with<M: EvalMode, K: EvalKind>(&self, obj: &CompiledObject, entries: &ConfigObject, d: usize, start: usize, seen: &mut [u64], steps: &mut usize) -> Result<K::Out, M::Err> {
    let fields = self.obj_fields(obj);
    if K::RESOLVE || start == 0 {
      if !K::RESOLVE {
        check_len::<M>(entries.len(), obj.min_properties, obj.max_properties, "properties")?;
      } else if entries.len() > obj.max_properties {
        return Err(M::err_plain(|| format!("more than {} properties", obj.max_properties)));
      }
      if M::SILENT && obj.additional == ADDL_CLOSED && entries.len() > fields.len() {
        return Err(M::err_plain(String::new));
      }
    } else {
      seen[..start >> 6].fill(u64::MAX);
      if (start & 63) != 0 {
        seen[start >> 6] = (1u64 << (start & 63)) - 1;
      }
    }
    let (bytes, slice, mut first_unknown, mut out, target_cap, mut cursor, child_depth) =
      (self.strings.as_bytes(), entries.as_slice(), None::<&str>, None::<Vec<(String, ConfigValue)>>, entries.len().max(fields.len()), start, d + 1);
    let depth_ok = child_depth < MAX_SCHEMA_DEPTH;
    for (rel_i, (k, v)) in slice[start..].iter().enumerate() {
      let i = start + rel_i;
      let node_id = if cursor < fields.len() && eq_span(bytes, fields[cursor].0, k.as_bytes()) {
        let idx = cursor;
        cursor += 1;
        seen[idx >> 6] |= 1u64 << (idx & 63);
        fields[idx].1
      } else if let Some(idx) = obj.find_field(bytes, fields, k) {
        cursor = if idx < cursor { usize::MAX } else { idx + 1 };
        seen[idx >> 6] |= 1u64 << (idx & 63);
        fields[idx].1
      } else if obj.additional == ADDL_CLOSED {
        if M::SILENT {
          return Err(M::err_plain(String::new));
        }
        first_unknown.get_or_insert(k.as_str());
        continue;
      } else if obj.additional == ADDL_OPEN {
        continue;
      } else {
        obj.additional
      };
      if !K::RESOLVE || !self.has_defaults[node_id as usize] {
        (if depth_ok { self.eval_val::<M>(node_id, v, child_depth, steps) } else { Err(M::err_plain(depth_err)) }).map_err(|e| M::err_field(e, k))?;
      } else if let Some(u) = self.eval_node::<M, Resolve>(node_id, v, child_depth, steps).map_err(|e| M::err_field(e, k))? {
        out.get_or_insert_with(|| {
          let mut vec = Vec::with_capacity(target_cap);
          vec.extend_from_slice(slice);
          vec
        })[i]
          .1 = u;
      }
    }
    let (req_m, def_m) = obj.masks();
    for (wi, ((&r, &dm), &s)) in req_m.iter().zip(def_m).zip(seen.iter()).enumerate() {
      let missing = (if K::RESOLVE { r & !dm } else { r }) & !s;
      if missing != 0 {
        return Err(M::err_plain(|| format!("missing required field \"{}\"", slice_str(&self.strings, fields[(wi << 6) + missing.trailing_zeros() as usize].0))));
      }
    }
    if K::RESOLVE {
      for (wi, (&dm, &s)) in def_m.iter().zip(seen.iter()).enumerate() {
        let mut rem = dm & !s;
        if rem != 0 {
          let dst = out.get_or_insert_with(|| {
            let mut v = Vec::with_capacity(target_cap);
            v.extend_from_slice(slice);
            v
          });
          while rem != 0 {
            let (name_sp, node_id, def_idx) = fields[(wi << 6) + rem.trailing_zeros() as usize];
            rem &= rem - 1;
            let (cd, fname) = (&self.defaults[def_idx as usize], slice_str(&self.strings, name_sp));
            let resolved = if cd.3 { cd.1.clone() } else { self.eval_node::<M, Resolve>(node_id, &cd.1, child_depth, steps).map_err(|e| M::err_field(e, fname))?.unwrap_or_else(|| cd.1.clone()) };
            dst.push((fname.to_owned(), resolved));
          }
        }
      }
    }
    if let Some(u) = first_unknown {
      return Err(M::err_plain(|| format!("unknown field \"{u}\"")));
    }
    if obj.dep_reqs.0 != obj.dep_reqs.1 {
      if K::RESOLVE {
        seen.iter_mut().zip(def_m).for_each(|(s, &dm)| *s |= dm);
      }
      self.check_dep_req::<M>(obj, fields, seen, entries)?;
    }
    if K::RESOLVE {
      check_len::<M>(out.as_ref().map_or(entries.len(), Vec::len), obj.min_properties, obj.max_properties, "properties")?;
    }
    Ok(if K::RESOLVE { K::from_opt(out.map(|e| ConfigValue::Object(ConfigObject::from_unique_entries(e)))) } else { K::Out::default() })
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn validate_leaf<M: EvalMode>(&self, node: u32, val: &ConfigValue) -> Option<Result<(), M::Err>> {
    use ConfigValue as V;
    match (self.nodes[node as usize], val) {
      (CompiledNode::Boolean, V::Bool(_)) | (CompiledNode::Optional(_), V::Null) => Some(Ok(())),
      (CompiledNode::Integer32 { min, max }, V::Int(i)) => {
        let (lo, hi) = (i64::from(min), i64::from(max));
        Some(if *i >= lo && *i <= hi { Ok(()) } else { Err(M::err_raw(|| check_i64_err(val, lo, hi))) })
      }
      (CompiledNode::Number(nx), V::Float(f)) => {
        let (min, max, flags, mult) = self.numbers[nx as usize];
        (mult.is_none()
          && f.is_finite()
          && (flags & NUM_INT) == 0
          && ((flags & NUM_MIN) == 0 || if (flags & NUM_EMIN) != 0 { *f > min } else { *f >= min })
          && ((flags & NUM_MAX) == 0 || if (flags & NUM_EMAX) != 0 { *f < max } else { *f <= max }))
        .then_some(Ok(()))
      }
      (CompiledNode::String { min_len, max_len, format: None }, V::String(s)) if min_len <= 1 && s.len() >= min_len as usize && s.len() <= max_len as usize => Some(Ok(())),
      (CompiledNode::StringConst(sp), V::String(s)) => {
        Some(if eq_span(self.strings.as_bytes(), sp, s.as_bytes()) { Ok(()) } else { Err(M::err_plain(|| format!("value must be one of [{:?}]", slice_str(&self.strings, sp)))) })
      }
      (CompiledNode::StringRule(ri), V::String(s)) => {
        let (_, _, _, hc, set) = &self.str_rules[ri as usize];
        (!*hc && set.as_ref().is_some_and(|set| find_str_set(set, self.strings.as_bytes(), &self.str_spans, s).is_some())).then_some(Ok(()))
      }
      _ => None,
    }
  }
  fn node_name(&self, node: u32) -> &'static str {
    use CompiledNode as N;
    match self.nodes[node as usize] {
      N::Boolean => "boolean",
      N::Number(_) | N::Integer32 { .. } | N::Integer(_) => "number",
      N::String { .. } | N::StringConst(_) | N::StringRule(_) => "string",
      N::Array(_) | N::Tuple(_) => "array",
      N::Object(_) => "object",
      N::Union(uid) => {
        if self.unions[uid as usize].1 {
          "oneOf"
        } else {
          "union"
        }
      }
      N::AllOf(_) => "allOf",
      N::Optional(_) => "optional",
      N::Map(_) => "map",
      N::Const(_) => "const",
      N::Enum(_) => "enum",
      N::Conditional(_) => "conditional",
      N::Ref(_) | N::UnresolvedRef(_) => "ref",
      N::DepthExceeded | N::NodeLimitExceeded => "schema",
    }
  }
  #[inline]
  fn validate_array_items<M: EvalMode>(&self, items: u32, arr: &[ConfigValue], d: usize, base: usize, steps: &mut usize) -> Result<(), M::Err> {
    if arr.is_empty() {
      return Ok(());
    }
    if d + 1 >= MAX_SCHEMA_DEPTH {
      return Err(M::err_idx(M::err_plain(depth_err), base));
    }
    match self.nodes[items as usize] {
      CompiledNode::Integer32 { min, max } => validate_int_slice::<M>(arr, i64::from(min), i64::from(max), base),
      CompiledNode::Integer(ix) if self.integers_ex[ix as usize].2.is_none() => validate_int_slice::<M>(arr, self.integers_ex[ix as usize].0, self.integers_ex[ix as usize].1, base),
      CompiledNode::Object(obj_idx) => {
        let obj = &self.objects[obj_idx as usize];
        let (fields, bytes) = (self.obj_fields(obj), self.strings.as_bytes());
        let fast_ok = obj.dep_reqs.0 == obj.dep_reqs.1 && d + 2 < MAX_SCHEMA_DEPTH && fields.len() >= obj.min_properties && fields.len() <= obj.max_properties;
        arr.iter().enumerate().try_for_each(|(i, item)| {
          let ConfigValue::Object(entries) = item else { return Err(M::err_idx(M::err_plain(|| format!("expected object, got {}", item.kind())), base + i)) };
          let slice = entries.as_slice();
          if fast_ok && slice.len() == fields.len() {
            for (fi, ((k, v), &cf)) in slice.iter().zip(fields).enumerate() {
              if !eq_span(bytes, cf.0, k.as_bytes()) {
                return self.eval_object_fallback::<M, Validate>(obj, entries, d + 1, fi, steps).map_err(|e| M::err_idx(e, base + i));
              }
              self.eval_val::<M>(cf.1, v, d + 2, steps).map_err(|e| M::err_idx(M::err_field(e, k), base + i))?;
            }
            return Ok(());
          }
          self.eval_object_fallback::<M, Validate>(obj, entries, d + 1, 0, steps).map_err(|e| M::err_idx(e, base + i))
        })
      }
      CompiledNode::Union(uid) => arr.iter().enumerate().try_for_each(|(i, item)| self.eval_union::<M, Validate>(uid, item, d + 1, steps).map_err(|e| M::err_idx(e, base + i))),
      _ => arr.iter().enumerate().try_for_each(|(i, item)| self.eval_node::<M, Validate>(items, item, d + 1, steps).map_err(|e| M::err_idx(e, base + i))),
    }
  }
  #[cold]
  #[inline(never)]
  fn union_none<M: EvalMode, K: EvalKind>(&self, vspan: Span, v: &ConfigValue, d: usize, steps: &mut usize) -> Result<K::Out, M::Err> {
    if *steps == 0 {
      return Err(M::err_plain(step_limit_err));
    }
    if M::SILENT {
      return Err(M::err_plain(String::new));
    }
    Err(M::err_raw(|| {
      let (vbit, at_limit, vs) = (1u8 << val_kind_idx(v), d + 1 >= MAX_SCHEMA_DEPTH, self.variant_slice(vspan));
      let mut reasons = Vec::with_capacity(MAX_UNION_REASONS.min(vs.len()));
      for (&var, &mask) in vs.iter().zip(&self.variant_masks[vspan.0 as usize..vspan.1 as usize]).take(MAX_UNION_REASONS) {
        if !at_limit && (mask & vbit) == 0 {
          let (mut leaf, mut ld) = (var, d + 1);
          while ld < MAX_SCHEMA_DEPTH {
            match self.nodes[leaf as usize] {
              CompiledNode::Optional(inner) | CompiledNode::Ref(inner) => (leaf, ld) = (inner, ld + 1),
              _ => break,
            }
          }
          reasons.push(("$".into(), format!("expected {}, got {}", if ld >= MAX_SCHEMA_DEPTH { "schema" } else { self.node_name(leaf) }, v.kind())));
        } else if let Err(raw) = self.eval_node::<Detailed, K>(var, v, d + 1, steps) {
          let e = raw.into_schema_error();
          reasons.push((e.path, e.message));
        }
      }
      Box::new(RawError { rev_segs: Vec::new(), msg: ErrorMsg::Union { kind: v.kind(), reasons, total: vs.len() } })
    }))
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn eval_union<M: EvalMode, K: EvalKind>(&self, uid: u32, v: &ConfigValue, d: usize, steps: &mut usize) -> Result<K::Out, M::Err> {
    consume_step::<M>(steps)?;
    let (vspan, exclusive, all_mask, unique_by_kind, tag) = &self.unions[uid as usize];
    let child_depth = d + 1;
    let try_match = |var: u32, steps: &mut usize| {
      if !K::RESOLVE { self.eval_val::<Silent>(var, v, child_depth, steps).ok().map(|()| K::Out::default()) } else { self.eval_node::<Silent, K>(var, v, child_depth, steps).ok() }
    };
    let probe: Option<Result<K::Out, ()>> = if let Some((field_sp, hash, set)) = tag {
      let ConfigValue::Object(entries) = v else {
        return self.union_none::<M, K>(*vspan, v, d, steps);
      };
      let tag_name = slice_str(&self.strings, *field_sp);
      entries
        .pos_hashed(tag_name, *hash)
        .and_then(|tag_pos| {
          let idx = find_str_set(set, self.strings.as_bytes(), &self.str_spans, entries.as_slice()[tag_pos].1.as_str()?)?;
          let var = self.variant_slice(*vspan)[idx];
          if !K::RESOLVE
            && child_depth + 1 < MAX_SCHEMA_DEPTH
            && entries.len() == 2
            && let CompiledNode::Object(oid) = self.nodes[var as usize]
          {
            let (obj, bytes) = (&self.objects[oid as usize], self.strings.as_bytes());
            let fields = self.obj_fields(obj);
            if obj.additional == ADDL_CLOSED && obj.dep_reqs.0 == obj.dep_reqs.1 && fields.len() == 2 && (obj.min_properties..=obj.max_properties).contains(&2) {
              let tfi = usize::from(!eq_span(bytes, fields[0].0, tag_name.as_bytes()));
              if matches!(self.nodes[fields[tfi].1 as usize], CompiledNode::StringConst(_) | CompiledNode::Const(_)) {
                let ((ok, ov), other) = (&entries.as_slice()[1 - tag_pos], fields[1 - tfi]);
                return (eq_span(bytes, other.0, ok.as_bytes()) && self.eval_val::<Silent>(other.1, ov, child_depth + 1, steps).is_ok()).then(K::Out::default);
              }
            }
          }
          try_match(var, steps)
        })
        .map(Ok)
    } else {
      let (kidx, at_limit) = (val_kind_idx(v), child_depth >= MAX_SCHEMA_DEPTH);
      if !at_limit && (*all_mask & (1u8 << kidx)) == 0 {
        None
      } else if !at_limit && unique_by_kind[kidx] != NO_IDX {
        try_match(unique_by_kind[kidx], steps).map(Ok)
      } else {
        let (vbit, mut matched) = (1u8 << kidx, None::<Result<K::Out, ()>>);
        for (&var, &m) in self.variant_slice(*vspan).iter().zip(&self.variant_masks[vspan.0 as usize..vspan.1 as usize]) {
          if !at_limit && (m & vbit) == 0 {
            continue;
          }
          if let Some(m) = try_match(var, steps) {
            if matched.is_some() {
              matched = Some(Err(()));
              break;
            }
            matched = Some(Ok(m));
            if !*exclusive {
              break;
            }
          } else if *steps == 0 {
            return Err(M::err_plain(step_limit_err));
          }
        }
        matched
      }
    };
    match probe {
      Some(Ok(m)) => Ok(m),
      Some(Err(())) => Err(M::err_plain(|| format!("value matched more than one oneOf variant for a {}", v.kind()))),
      None => self.union_none::<M, K>(*vspan, v, d, steps),
    }
  }
  fn resolve_seq<M: EvalMode>(&self, unique: bool, arr: &[ConfigValue], d: usize, steps: &mut usize, mut item_schema: impl FnMut(usize) -> Option<u32>) -> Result<Option<ConfigValue>, M::Err> {
    let mut out: Option<Vec<ConfigValue>> = None;
    for (i, item) in arr.iter().enumerate() {
      let Some(item_node) = item_schema(i) else {
        if let Some(v) = &mut out {
          v.push(item.clone());
        }
        continue;
      };
      let item_out = self.eval_node::<M, Resolve>(item_node, item, d + 1, steps).map_err(|e| M::err_idx(e, i))?;
      if out.is_some() || item_out.is_some() {
        cow_push(&mut out, arr, i, item_out.unwrap_or_else(|| item.clone()));
      }
    }
    check_unique::<M>(unique, out.as_deref().unwrap_or(arr))?;
    Ok(out.map(ConfigValue::Array))
  }
  fn eval_node<M: EvalMode, K: EvalKind>(&self, mut node: u32, val: &ConfigValue, mut d: usize, steps: &mut usize) -> Result<K::Out, M::Err> {
    use ConfigValue as V;
    loop {
      if K::RESOLVE && !self.has_defaults[node as usize] {
        return self.eval_node::<M, Validate>(node, val, d, steps).map(|()| K::Out::default());
      }
      if d >= MAX_SCHEMA_DEPTH {
        return Err(M::err_plain(depth_err));
      }
      if !matches!(val, V::Array(_) | V::Object(_))
        && let Some(res) = self.validate_leaf::<M>(node, val)
      {
        return res.map(|()| K::Out::default());
      }
      return match (self.nodes[node as usize], val) {
        (CompiledNode::Integer32 { min, max }, V::Int(_) | V::Float(_)) => check_i64::<M>(val, i64::from(min), i64::from(max), None).map(|()| K::Out::default()),
        (CompiledNode::Integer(ix), V::Int(_) | V::Float(_)) => {
          let (min, max, m) = self.integers_ex[ix as usize];
          check_i64::<M>(val, min, max, m).map(|()| K::Out::default())
        }
        (CompiledNode::Number(nx), V::Int(_) | V::Float(_)) => {
          let (min, max, flags, m) = self.numbers[nx as usize];
          check_f64::<M>(val, min, max, flags, m).map(|()| K::Out::default())
        }
        (CompiledNode::String { min_len, max_len, format }, V::String(s)) => {
          check_str::<M>(s, min_len as usize, if max_len == u32::MAX { usize::MAX } else { max_len as usize }, format).map(|()| K::Out::default())
        }
        (CompiledNode::StringRule(ri), V::String(s)) => {
          let (min_len, max_len, format, hc, set) = &self.str_rules[ri as usize];
          if *hc {
            check_str::<M>(s, *min_len, *max_len, *format)?;
          }
          match set {
            Some(set) if find_str_set(set, self.strings.as_bytes(), &self.str_spans, s).is_none() => {
              Err(M::err_plain(|| format!("value must be one of {:?}", self.str_spans[set.0.0 as usize..set.0.1 as usize].iter().map(|&sp| slice_str(&self.strings, sp)).collect::<Vec<_>>())))
            }
            _ => Ok(K::Out::default()),
          }
        }
        (CompiledNode::Const(ci), v) => {
          let exp = &self.vals[ci as usize];
          if deep_equal(exp, v) { Ok(K::Out::default()) } else { Err(M::err_plain(|| format!("value must equal {exp:?}"))) }
        }
        (CompiledNode::Enum(ei), v) => {
          let (span, table) = &self.enums[ei as usize];
          let slice = &self.vals[span.0 as usize..span.1 as usize];
          let found = match table {
            None => slice.iter().any(|x| deep_equal(x, v)),
            Some(t) => t.get_hashed(hash_config_value(v), |i| deep_equal(&slice[i], v)).is_some(),
          };
          if found { Ok(K::Out::default()) } else { Err(M::err_plain(|| format!("value must be one of {slice:?}"))) }
        }
        (CompiledNode::Array(op_idx), V::Array(arr)) => {
          let (items, min, max, unique) = self.seqs[op_idx as usize];
          check_len::<M>(arr.len(), min, max, "items")?;
          if !K::RESOLVE || !self.has_defaults[items as usize] {
            self.validate_array_items::<M>(items, arr, d, 0, steps)?;
            check_unique::<M>(unique, arr)?;
            Ok(K::Out::default())
          } else {
            self.resolve_seq::<M>(unique, arr, d, steps, |_| Some(items)).map(K::from_opt)
          }
        }
        (CompiledNode::Tuple(tid), V::Array(arr)) => {
          let (prefix, rest, min, max, unique) = self.tuples[tid as usize];
          check_len::<M>(arr.len(), min, max, "items")?;
          let ps = self.variant_slice(prefix);
          if !K::RESOLVE {
            let (plen, cd) = (arr.len().min(ps.len()), d + 1);
            if plen > 0 && cd >= MAX_SCHEMA_DEPTH {
              return Err(M::err_idx(M::err_plain(depth_err), 0));
            }
            for (i, (&item_n, item)) in ps[..plen].iter().zip(&arr[..plen]).enumerate() {
              self.eval_val::<M>(item_n, item, cd, steps).map_err(|e| M::err_idx(e, i))?;
            }
            if rest != NO_IDX && arr.len() > ps.len() {
              self.validate_array_items::<M>(rest, &arr[ps.len()..], d, ps.len(), steps)?;
            }
            check_unique::<M>(unique, arr)?;
            Ok(K::Out::default())
          } else {
            self.resolve_seq::<M>(unique, arr, d, steps, |i| ps.get(i).copied().or((rest != NO_IDX).then_some(rest))).map(K::from_opt)
          }
        }
        (CompiledNode::Object(obj_idx), V::Object(entries)) => {
          let obj = &self.objects[obj_idx as usize];
          if !K::RESOLVE {
            let fields = self.obj_fields(obj);
            let fast_ok = obj.dep_reqs.0 == obj.dep_reqs.1 && d + 1 < MAX_SCHEMA_DEPTH && fields.len() >= obj.min_properties && fields.len() <= obj.max_properties;
            self.eval_object_fast::<M>(obj, fields, entries, d, fast_ok, steps).map(|()| K::Out::default())
          } else {
            self.eval_object_fallback::<M, K>(obj, entries, d, 0, steps)
          }
        }
        (CompiledNode::Map(op_idx), V::Object(entries)) => {
          let (values, min, max, _) = self.seqs[op_idx as usize];
          check_len::<M>(entries.len(), min, max, "properties")?;
          if !K::RESOLVE || !self.has_defaults[values as usize] {
            let depth_ok = d + 1 < MAX_SCHEMA_DEPTH;
            entries.iter().try_for_each(|(k, v)| (if depth_ok { self.eval_val::<M>(values, v, d + 1, steps) } else { Err(M::err_plain(depth_err)) }).map_err(|e| M::err_field(e, k)))?;
            Ok(K::Out::default())
          } else {
            let mut map_out: Option<Vec<(String, ConfigValue)>> = None;
            for (i, (k, v)) in entries.iter().enumerate() {
              let v_out = self.eval_node::<M, Resolve>(values, v, d + 1, steps).map_err(|e| M::err_field(e, k))?;
              if map_out.is_some() || v_out.is_some() {
                cow_push(&mut map_out, entries, i, (k.clone(), v_out.unwrap_or_else(|| v.clone())));
              }
            }
            Ok(K::from_opt(map_out.map(|e| V::Object(ConfigObject::from_unique_entries(e)))))
          }
        }
        (CompiledNode::Optional(inner), _) => {
          node = inner;
          d += 1;
          continue;
        }
        (CompiledNode::Ref(inner), _) => {
          consume_step::<M>(steps)?;
          node = inner;
          d += 1;
          continue;
        }
        (CompiledNode::Union(uid), v) => self.eval_union::<M, K>(uid, v, d, steps),
        (CompiledNode::AllOf(vspan), v) => {
          consume_step::<M>(steps)?;
          let mut cur: Option<ConfigValue> = None;
          for &var in self.variant_slice(vspan) {
            if !K::RESOLVE {
              self.eval_node::<M, Validate>(var, v, d + 1, steps)?;
            } else if let Some(owned) = cur.take() {
              cur = Some(self.eval_node::<M, Resolve>(var, &owned, d + 1, steps)?.unwrap_or(owned));
            } else {
              cur = self.eval_node::<M, Resolve>(var, v, d + 1, steps)?;
            }
          }
          Ok(if K::RESOLVE { K::from_opt(cur) } else { K::Out::default() })
        }
        (CompiledNode::Conditional(ci), v) => {
          consume_step::<M>(steps)?;
          if d + 1 >= MAX_SCHEMA_DEPTH {
            return Err(M::err_plain(depth_err));
          }
          let (if_n, then_n, else_n) = self.conditionals[ci as usize];
          let branch = if self.eval_node::<Silent, Validate>(if_n, v, d + 1, steps).is_ok() {
            then_n
          } else if *steps == 0 {
            return Err(M::err_plain(step_limit_err));
          } else {
            else_n
          };
          if branch == NO_IDX {
            return Ok(K::Out::default());
          }
          node = branch;
          d += 1;
          continue;
        }
        (CompiledNode::UnresolvedRef(sp), _) => Err(M::err_plain(|| format!("unresolved schema reference \"{}\"", slice_str(&self.strings, sp)))),
        (CompiledNode::DepthExceeded, _) => Err(M::err_plain(depth_err)),
        (CompiledNode::NodeLimitExceeded, _) => Err(M::err_plain(|| format!("schema node limit exceeded (limit: {MAX_SCHEMA_NODES})"))),
        (_, got) => Err(M::err_plain(|| format!("expected {}, got {}", self.node_name(node), got.kind()))),
      };
    }
  }
}

#[inline(always)]
fn hash_mix(h: &mut (u64, u64, usize), v: u64) {
  h.0 = (h.0 ^ v).wrapping_mul(0x517c_c1b7_2722_0a95);
  h.1 = h.1.wrapping_add(v).rotate_left(17) ^ h.0;
}
#[inline(always)]
fn hash_bw(min: Option<usize>, max: Option<usize>) -> u64 {
  (min.unwrap_or(0) as u64) ^ (max.unwrap_or(usize::MAX) as u64).rotate_left(31)
}
#[inline(always)]
fn hash_val_word(v: &ConfigValue, seed: u64) -> u64 {
  match v {
    ConfigValue::Null => 0x1001,
    ConfigValue::Bool(b) => 0x2000 | u64::from(*b),
    ConfigValue::Int(i) => (*i as u64) ^ 0x3002,
    ConfigValue::Float(f) => (if f.is_nan() { u64::MAX } else { f.to_bits() }) ^ 0x3003,
    ConfigValue::String(s) => hash_str_with_seed(s, seed) ^ 0x4001,
    _ => hash_config_value(v),
  }
}
fn hash_schema(h: &mut (u64, u64, usize), schema: &SchemaType, d: usize, seed: u64) {
  if d >= MAX_SCHEMA_DEPTH || h.2 == 0 {
    return hash_mix(h, if d >= MAX_SCHEMA_DEPTH { 0xDEAD_0001 } else { 0xDEAD_0002 });
  }
  h.2 -= 1;
  let oi = |v: Option<i64>| v.map_or(0, |x| (x as u64) ^ 0x517c_c1b7_2722_0a95);
  let of = |v: Option<f64>| v.map_or(0, |x| (if x.is_nan() { u64::MAX } else { x.to_bits() }) ^ 0x9e37_79b9_7f4a_7c15);
  match schema {
    SchemaType::Boolean => hash_mix(h, 1),
    SchemaType::Number { min, max, integer, exclusive_min, exclusive_max, multiple_of } => hash_mix(
      h,
      2 ^ (u64::from(*integer) << 5) ^ of(*min).rotate_left(7) ^ of(*max).rotate_left(19) ^ of(*exclusive_min).rotate_left(31) ^ of(*exclusive_max).rotate_left(43) ^ of(*multiple_of).rotate_left(53),
    ),
    SchemaType::Integer { min, max, exclusive_min, exclusive_max, multiple_of } => {
      hash_mix(h, 3 ^ oi(*min).rotate_left(7) ^ oi(*max).rotate_left(19) ^ oi(*exclusive_min).rotate_left(31) ^ oi(*exclusive_max).rotate_left(43) ^ oi(*multiple_of).rotate_left(53))
    }
    SchemaType::String { min_len, max_len, one_of, format } => {
      hash_mix(h, 4 ^ hash_bw(*min_len, *max_len) ^ (format.map_or(0, |f| (f as u64) + 1) << 56) ^ one_of.as_ref().map_or(0, |v| ((v.len() as u64) << 16) | (1u64 << 63)));
      one_of.iter().flatten().for_each(|v| hash_mix(h, hash_str_with_seed(v, seed)));
    }
    SchemaType::Array { items, max_items, min_items, unique_items } => (hash_mix(h, 5 ^ (u64::from(*unique_items) << 8) ^ hash_bw(*min_items, *max_items)), hash_schema(h, items, d + 1, seed)).1,
    SchemaType::Object { fields, additional, min_properties, max_properties, dependent_required } => {
      hash_mix(h, 6 ^ ((fields.len() as u64) << 16) ^ hash_bw(*min_properties, *max_properties));
      for (k, f) in fields {
        let w = hash_str_with_seed(k, seed) ^ (u64::from(f.required) << 61) ^ f.default.as_ref().map_or(0, |def| hash_val_word(def, seed).rotate_left(11) ^ (1u64 << 62));
        if d + 1 < MAX_SCHEMA_DEPTH && h.2 > 0 {
          match &f.schema {
            SchemaType::Boolean => {
              h.2 -= 1;
              hash_mix(h, w ^ 0x1111_0001);
              continue;
            }
            SchemaType::Integer { min, max, exclusive_min, exclusive_max, multiple_of } => {
              h.2 -= 1;
              hash_mix(
                h,
                w ^ 0x3333_0003 ^ oi(*min).rotate_left(7) ^ oi(*max).rotate_left(19) ^ oi(*exclusive_min).rotate_left(31) ^ oi(*exclusive_max).rotate_left(43) ^ oi(*multiple_of).rotate_left(53),
              );
              continue;
            }
            SchemaType::String { min_len, max_len, one_of: None, format } => {
              h.2 -= 1;
              hash_mix(h, w ^ 0x4444_0004 ^ hash_bw(*min_len, *max_len) ^ (format.map_or(0, |f| (f as u64) + 1) << 56));
              continue;
            }
            _ => {}
          }
        }
        hash_mix(h, w);
        hash_schema(h, &f.schema, d + 1, seed);
      }
      match additional {
        ObjectAdditional::Closed => hash_mix(h, 0xA1),
        ObjectAdditional::Open => hash_mix(h, 0xA2),
        ObjectAdditional::Schema(s) => (hash_mix(h, 0xA3), hash_schema(h, s, d + 1, seed)).1,
      }
      if !dependent_required.is_empty() {
        hash_mix(h, 0xD1 ^ ((dependent_required.len() as u64) << 16));
        for (k, reqs) in dependent_required {
          hash_mix(h, hash_str_with_seed(k, seed) ^ ((reqs.len() as u64) << 32));
          reqs.iter().for_each(|r| hash_mix(h, hash_str_with_seed(r, seed)));
        }
      }
    }
    SchemaType::Union { variants } | SchemaType::OneOf { variants } | SchemaType::AllOf { variants } => {
      hash_mix(
        h,
        match schema {
          SchemaType::Union { .. } => 7,
          SchemaType::OneOf { .. } => 8,
          _ => 9,
        } ^ ((variants.len() as u64) << 16),
      );
      variants.iter().for_each(|v| hash_schema(h, v, d + 1, seed));
    }
    SchemaType::Optional { inner } => (hash_mix(h, 10), hash_schema(h, inner, d + 1, seed)).1,
    SchemaType::Map { values, min_properties, max_properties } => (hash_mix(h, 11 ^ hash_bw(*min_properties, *max_properties)), hash_schema(h, values, d + 1, seed)).1,
    SchemaType::Tuple { prefix_items, rest, min_items, max_items, unique_items } => {
      hash_mix(h, 12 ^ (u64::from(*unique_items) << 8) ^ ((prefix_items.len() as u64) << 16) ^ hash_bw(*min_items, *max_items));
      prefix_items.iter().for_each(|p| hash_schema(h, p, d + 1, seed));
      match rest {
        TupleRest::Closed => hash_mix(h, 0xB1),
        TupleRest::Open => hash_mix(h, 0xB2),
        TupleRest::Schema(s) => (hash_mix(h, 0xB3), hash_schema(h, s, d + 1, seed)).1,
      }
    }
    SchemaType::Const(v) => hash_mix(h, 13 ^ hash_val_word(v, seed)),
    SchemaType::Enum(vals) => {
      hash_mix(h, 14 ^ ((vals.len() as u64) << 16));
      vals.iter().for_each(|v| hash_mix(h, hash_val_word(v, seed)));
    }
    SchemaType::Conditional { if_schema, then_schema, else_schema } => {
      hash_mix(h, 15 ^ (u64::from(then_schema.is_some()) << 8) ^ (u64::from(else_schema.is_some()) << 9));
      hash_schema(h, if_schema, d + 1, seed);
      then_schema.iter().chain(else_schema.iter()).for_each(|s| hash_schema(h, s, d + 1, seed));
    }
    SchemaType::Ref(name) => hash_mix(h, 16 ^ hash_str_with_seed(name, seed)),
    SchemaType::Defs { defs, root } => {
      hash_mix(h, 17 ^ ((defs.len() as u64) << 16));
      defs.iter().for_each(|(k, v)| (hash_mix(h, hash_str_with_seed(k, seed)), hash_schema(h, v, d + 1, seed)).1);
      hash_schema(h, root, d + 1, seed);
    }
  }
}

#[inline(always)]
fn fold_i64_bounds(min: Option<i64>, max: Option<i64>, emin: Option<i64>, emax: Option<i64>) -> (i64, i64) {
  if emin == Some(i64::MAX) || emax == Some(i64::MIN) {
    (1, 0)
  } else {
    (emin.map_or(min.unwrap_or(i64::MIN), |e| min.unwrap_or(i64::MIN).max(e + 1)), emax.map_or(max.unwrap_or(i64::MAX), |e| max.unwrap_or(i64::MAX).min(e - 1)))
  }
}
#[inline(always)]
fn fold_f64_bounds(min: Option<f64>, max: Option<f64>, integer: bool, emin: Option<f64>, emax: Option<f64>) -> (f64, f64, u8) {
  let pick = |incl: Option<f64>, excl: Option<f64>, hb: u8, eb: u8, is_min: bool| match (incl, excl) {
    (Some(a), Some(_)) if a.is_nan() => (a, hb),
    (Some(a), Some(b)) if b.is_nan() || (if is_min { b >= a } else { b <= a }) => (b, hb | eb),
    (Some(a), _) => (a, hb),
    (None, Some(b)) => (b, hb | eb),
    (None, None) => (0.0, 0),
  };
  let ((lo, fl), (hi, fh)) = (pick(min, emin, NUM_MIN, NUM_EMIN, true), pick(max, emax, NUM_MAX, NUM_EMAX, false));
  (lo, hi, u8::from(integer) | fl | fh)
}

#[inline(always)]
fn count_extra_nodes(schema: &SchemaType, rem: &mut usize, d: usize) -> bool {
  if matches!(schema, SchemaType::Boolean | SchemaType::Integer { .. } | SchemaType::Number { .. } | SchemaType::String { .. } | SchemaType::Const(_) | SchemaType::Enum(_) | SchemaType::Ref(_)) {
    return true;
  }
  if d >= MAX_SCHEMA_DEPTH {
    return false;
  }
  let take = |r: &mut usize, n: usize| (n <= *r).then(|| *r -= n).is_some();
  match schema {
    SchemaType::Array { items, .. } => take(rem, 1) && count_extra_nodes(items, rem, d + 1),
    SchemaType::Optional { inner } => take(rem, 1) && count_extra_nodes(inner, rem, d + 1),
    SchemaType::Map { values, .. } => take(rem, 1) && count_extra_nodes(values, rem, d + 1),
    SchemaType::Object { fields, additional, .. } => {
      let extra = usize::from(matches!(additional, ObjectAdditional::Schema(_)));
      take(rem, fields.len() + extra)
        && fields.values().all(|f| count_extra_nodes(&f.schema, rem, d + 1))
        && match additional {
          ObjectAdditional::Schema(s) => count_extra_nodes(s, rem, d + 1),
          _ => true,
        }
    }
    _ => false,
  }
}

#[inline]
fn fast_validate_leaf(schema: &SchemaType, value: &ConfigValue) -> Option<bool> {
  use ConfigValue as V;
  match (schema, value) {
    (SchemaType::Boolean, V::Bool(_)) | (SchemaType::Optional { .. }, V::Null) => Some(true),
    (SchemaType::Integer { min, max, exclusive_min, exclusive_max, multiple_of }, V::Int(_) | V::Float(_)) => {
      let (lo, hi) = fold_i64_bounds(*min, *max, *exclusive_min, *exclusive_max);
      Some(check_i64::<Silent>(value, lo, hi, *multiple_of).is_ok())
    }
    (SchemaType::Number { min, max, integer, exclusive_min, exclusive_max, multiple_of }, V::Int(_) | V::Float(_)) => {
      let (lo, hi, flags) = fold_f64_bounds(*min, *max, *integer, *exclusive_min, *exclusive_max);
      Some(check_f64::<Silent>(value, lo, hi, flags, *multiple_of).is_ok())
    }
    (SchemaType::String { min_len, max_len, one_of: None, format }, V::String(s)) => {
      Some((min_len.is_none() && max_len.is_none() && format.is_none()) || check_str::<Silent>(s, min_len.unwrap_or(0), max_len.unwrap_or(usize::MAX), *format).is_ok())
    }
    (SchemaType::String { min_len: None, max_len: None, one_of: Some(vals), format: None }, V::String(s)) if vals.len() < INDEX_THRESHOLD => Some(vals.iter().any(|v| v == s)),
    _ => None,
  }
}

fn fast_eval_obj<K: EvalKind>(
  fields: &std::collections::BTreeMap<String, Field>, min_props: Option<usize>, max_props: Option<usize>, entries: &ConfigObject, d: usize, rem: &mut usize,
) -> Option<K::Out> {
  let slice = entries.as_slice();
  if fields.len() > *rem || slice.len() > fields.len() || (!K::RESOLVE && slice.len() < min_props.unwrap_or(0)) || slice.len() > max_props.unwrap_or(usize::MAX) {
    return None;
  }
  *rem -= fields.len();
  let (mut out, mut matched, mut hint, cap, depth_ok) = (None::<Vec<(String, ConfigValue)>>, 0usize, 0usize, slice.len().max(fields.len()), d + 1 < MAX_SCHEMA_DEPTH);
  for (k, f) in fields {
    let pos =
      (matched < slice.len()).then(|| if slice.get(hint).is_some_and(|(ek, _)| ek == k) { Some(hint) } else { entries.pos_hashed(k, crate::value::hash_str(k)) }.inspect(|&i| hint = i + 1)).flatten();
    if let Some(i) = pos {
      matched += 1;
      if !depth_ok {
        return None;
      }
      let v = &slice[i].1;
      if let Some(ok) = fast_validate_leaf(&f.schema, v) {
        if !ok || (matches!(f.schema, SchemaType::Optional { .. }) && !count_extra_nodes(&f.schema, rem, d + 1)) {
          return None;
        }
      } else if let (SchemaType::Object { fields: cf, additional: ObjectAdditional::Closed, min_properties: cmin, max_properties: cmax, dependent_required: cdep }, ConfigValue::Object(ce)) =
        (&f.schema, v)
        && cdep.is_empty()
      {
        if K::RESOLVE {
          if let Some(u) = fast_eval_obj::<Resolve>(cf, *cmin, *cmax, ce, d + 1, rem)? {
            let buf = out.get_or_insert_with(|| {
              let mut v = Vec::with_capacity(cap);
              v.extend_from_slice(slice);
              v
            });
            buf[i].1 = u;
          }
        } else {
          fast_eval_obj::<Validate>(cf, *cmin, *cmax, ce, d + 1, rem)?;
        }
      } else if !count_extra_nodes(&f.schema, rem, d + 1)
        || d + 2 >= MAX_SCHEMA_DEPTH
        || !match (&f.schema, v) {
          (SchemaType::Optional { inner }, v) => fast_validate_leaf(inner, v) == Some(true),
          (SchemaType::Array { items, min_items, max_items, unique_items: false }, ConfigValue::Array(arr)) if arr.len() < 16 => {
            arr.len() >= min_items.unwrap_or(0) && arr.len() <= max_items.unwrap_or(usize::MAX) && arr.iter().all(|it| fast_validate_leaf(items, it) == Some(true))
          }
          (SchemaType::Map { values, min_properties, max_properties }, ConfigValue::Object(e)) if e.len() < 16 => {
            e.len() >= min_properties.unwrap_or(0) && e.len() <= max_properties.unwrap_or(usize::MAX) && e.iter().all(|(_, mv)| fast_validate_leaf(values, mv) == Some(true))
          }
          _ => false,
        }
      {
        return None;
      }
    } else if K::RESOLVE
      && let Some(def) = &f.default
    {
      if !depth_ok || fast_validate_leaf(&f.schema, def) != Some(true) || (matches!(f.schema, SchemaType::Optional { .. }) && !count_extra_nodes(&f.schema, rem, d + 1)) {
        return None;
      }
      out
        .get_or_insert_with(|| {
          let mut v = Vec::with_capacity(cap);
          v.extend_from_slice(slice);
          v
        })
        .push((k.clone(), def.clone()));
    } else if f.required || !count_extra_nodes(&f.schema, rem, d + 1) {
      return None;
    }
  }
  if matched != slice.len() {
    return None;
  }
  if K::RESOLVE {
    let n = out.as_ref().map_or(slice.len(), Vec::len);
    if n < min_props.unwrap_or(0) || n > max_props.unwrap_or(usize::MAX) {
      return None;
    }
  }
  Some(if K::RESOLVE { K::from_opt(out.map(|e| ConfigValue::Object(ConfigObject::from_unique_entries(e)))) } else { K::Out::default() })
}

type CompiledCacheEntry = (usize, (u64, u64), CompiledSchema);
thread_local! {
  static COMPILED_CACHE: RefCell<([Option<CompiledCacheEntry>; COMPILED_CACHE_SLOTS], usize)> = const { RefCell::new(([const { None }; COMPILED_CACHE_SLOTS], 0)) };
}
fn with_compiled<T>(schema: &SchemaType, run: impl Fn(&CompiledSchema) -> T) -> T {
  let ptr = (schema as *const SchemaType) as usize;
  if let Ok(Some(res)) = COMPILED_CACHE.try_with(|cell| {
    let mut cache = cell.try_borrow_mut().ok()?;
    let (slots, next) = &mut *cache;
    let seed = hash_seed();
    let mut h = (seed ^ 0x9e37_79b9_7f4a_7c15, seed.wrapping_mul(0xbf58_476d_1ce4_e5b9) ^ 0x94d0_49bb_1331_11eb, MAX_SCHEMA_NODES * 2);
    hash_schema(&mut h, schema, 0, seed);
    let fp = (wymix(h.0, h.1), wymix(h.1 ^ 0xa076_1d64_78bd_642f, h.0));
    let hit = if matches!(&slots[0], Some(e) if e.0 == ptr) { Some(0) } else { slots[1..].iter().position(|s| matches!(s, Some(e) if e.0 == ptr)).map(|i| i + 1) };
    let slot = if let Some(i) = hit {
      if slots[i].as_ref().is_some_and(|e| e.1 != fp) {
        slots[i] = Some((ptr, fp, CompiledSchema::compile_from(schema)));
      }
      i
    } else if let Some(i) = slots.iter().position(|s| matches!(s, Some(e) if e.1 == fp)) {
      i
    } else {
      let i = slots.iter().position(Option::is_none).unwrap_or_else(|| {
        let idx = *next;
        *next = (idx + 1) & (COMPILED_CACHE_SLOTS - 1);
        idx
      });
      slots[i] = Some((ptr, fp, CompiledSchema::compile_from(schema)));
      i
    };
    if slot != 0 {
      slots.swap(0, slot);
    }
    Some(run(&slots[0].as_ref()?.2))
  }) {
    res
  } else {
    run(&CompiledSchema::compile_from(schema))
  }
}

pub fn validate_value(schema: &SchemaType, value: &ConfigValue) -> Result<(), SchemaError> {
  if let (SchemaType::Object { fields, additional: ObjectAdditional::Closed, min_properties, max_properties, dependent_required }, ConfigValue::Object(entries)) = (schema, value)
    && dependent_required.is_empty()
    && fields.len() >= 2
    && fast_eval_obj::<Validate>(fields, *min_properties, *max_properties, entries, 0, &mut (MAX_SCHEMA_NODES - 1)).is_some()
  {
    return Ok(());
  }
  with_compiled(schema, |c| c.validate(value))
}
pub fn resolve_value(schema: &SchemaType, value: &ConfigValue) -> Result<ConfigValue, SchemaError> {
  if let (SchemaType::Object { fields, additional: ObjectAdditional::Closed, min_properties, max_properties, dependent_required }, ConfigValue::Object(entries)) = (schema, value)
    && dependent_required.is_empty()
    && fields.len() >= 2
    && let Some(resolved) = fast_eval_obj::<Resolve>(fields, *min_properties, *max_properties, entries, 0, &mut (MAX_SCHEMA_NODES - 1))
  {
    return Ok(resolved.unwrap_or_else(|| value.clone()));
  }
  with_compiled(schema, |c| c.resolve(value))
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
