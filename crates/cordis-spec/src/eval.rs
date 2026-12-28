use crate::format::check_format;
use crate::schema::{Field, MAX_SCHEMA_DEPTH, MAX_SCHEMA_NODES, SchemaKind, SchemaType, StringFormat};
use crate::value::{
  ConfigObject, ConfigValue, I64_MIN_F64, PathSegment, SlotTable, cmp_i64_f64, deep_equal_budgeted, f64_as_exact_i64, hash_config_value_budgeted, hash_seed, hash_str_with_seed, unique_hash_seed,
};
use serde::{Deserialize, Serialize};
use std::{cmp::Ordering, collections::HashMap, fmt};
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
enum ErrBody {
  Msg(String),
  Union(&'static str, Vec<(String, String)>, usize),
  Fatal(FatalKind),
}
type RawError = (Vec<PathSegment>, ErrBody);
#[derive(Debug, Clone, Copy)]
enum FatalKind {
  StepBudget,
  MaxDepth,
  MaxNodes,
  UnresolvedRef(Span),
}
enum EvalErr {
  Mismatch(Option<Box<RawError>>),
  Fatal(FatalKind),
}
const _: () = assert!(std::mem::size_of::<Result<(), EvalErr>>() <= 16);
impl EvalErr {
  #[inline(always)]
  fn is_fatal(&self) -> bool {
    match self {
      Self::Fatal(_) => true,
      Self::Mismatch(Some(b)) => matches!(b.1, ErrBody::Fatal(_)),
      Self::Mismatch(None) => false,
    }
  }
}
#[cold]
fn push_path(path: &mut String, segs: &[PathSegment]) {
  use fmt::Write as _;
  segs.iter().rev().for_each(|s| {
    _ = match s {
      PathSegment::Key(k) => write!(path, ".{k}"),
      PathSegment::Index(i) => write!(path, "[{i}]"),
    }
  });
}
#[cold]
fn into_schema_error(schema: &CompiledSchema, raw: EvalErr) -> SchemaError {
  let mut path = String::from("$");
  match raw {
    EvalErr::Fatal(k) => SchemaError { path, message: schema.format_fatal(k) },
    EvalErr::Mismatch(None) => SchemaError { path, message: String::new() },
    EvalErr::Mismatch(Some(raw)) => {
      let (segs, msg) = *raw;
      push_path(&mut path, &segs);
      let message = match msg {
        ErrBody::Msg(m) => m,
        ErrBody::Fatal(k) => schema.format_fatal(k),
        ErrBody::Union(k, r, _) if r.is_empty() => format!("no union variant matched a {k}"),
        ErrBody::Union(k, r, t) => {
          let body = r.into_iter().map(|(sp, m)| if sp == "$" { m } else { format!("{path}{}: {m}", &sp[1..]) }).collect::<Vec<_>>().join("; ");
          format!("no union variant matched a {k} ({body}{})", if t > 8 { format!("; ... and {} more", t - 8) } else { String::new() })
        }
      };
      SchemaError { path, message }
    }
  }
}
#[inline(always)]
fn err_plain<const SILENT: bool>(msg: impl FnOnce() -> String) -> EvalErr {
  EvalErr::Mismatch((!SILENT).then(|| Box::new((Vec::new(), ErrBody::Msg(msg())))))
}
#[cold]
#[inline(never)]
fn push_seg(err: EvalErr, seg: PathSegment) -> EvalErr {
  match err {
    EvalErr::Mismatch(Some(mut e)) => (e.0.push(seg), EvalErr::Mismatch(Some(e))).1,
    EvalErr::Mismatch(None) => EvalErr::Mismatch(None),
    EvalErr::Fatal(k) => EvalErr::Mismatch(Some(Box::new((vec![seg], ErrBody::Fatal(k))))),
  }
}
#[inline(always)]
fn err_key<const SILENT: bool>(err: EvalErr, k: &str) -> EvalErr {
  if SILENT { err } else { push_seg(err, PathSegment::Key(k.to_owned())) }
}
#[inline(always)]
fn err_idx<const SILENT: bool>(err: EvalErr, i: usize) -> EvalErr {
  if SILENT { err } else { push_seg(err, PathSegment::Index(i)) }
}
#[cold]
#[inline(never)]
fn step_budget_err(steps: &mut usize) -> EvalErr {
  *steps = 0;
  EvalErr::Fatal(FatalKind::StepBudget)
}
#[inline(always)]
fn consume_steps(steps: &mut usize, n: usize) -> Result<(), EvalErr> {
  if *steps >= n {
    *steps -= n;
    Ok(())
  } else {
    Err(step_budget_err(steps))
  }
}
#[inline(always)]
fn consume_step(steps: &mut usize) -> Result<(), EvalErr> {
  consume_steps(steps, 1)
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
  fn into_opt(self) -> Option<ConfigValue>;
}
impl EvalMode for () {
  const RESOLVE: bool = false;
  fn from_opt(_: Option<ConfigValue>) {}
  fn into_opt(self) -> Option<ConfigValue> {
    None
  }
}
impl EvalMode for Option<ConfigValue> {
  const RESOLVE: bool = true;
  fn from_opt(o: Option<ConfigValue>) -> Self {
    o
  }
  fn into_opt(self) -> Option<ConfigValue> {
    self
  }
}
struct EvalBitSet {
  inline: u64,
  extra: Vec<u64>,
}
impl EvalBitSet {
  const fn new() -> Self {
    Self { inline: 0, extra: Vec::new() }
  }
  #[inline(always)]
  fn set(&mut self, i: usize) {
    if i < 64 {
      self.inline |= 1u64 << i;
    } else {
      let w = (i >> 6) - 1;
      if w >= self.extra.len() {
        self.extra.resize(w + 1, 0);
      }
      self.extra[w] |= 1u64 << (i & 63);
    }
  }
  #[inline(always)]
  fn get(&self, i: usize) -> bool {
    if i < 64 { (self.inline & (1u64 << i)) != 0 } else { self.extra.get((i >> 6) - 1).is_some_and(|&w| (w & (1u64 << (i & 63))) != 0) }
  }
  fn set_prefix(&mut self, n: usize) {
    if n == 0 {
      return;
    }
    if n < 64 {
      self.inline |= (1u64 << n) - 1;
    } else {
      self.inline = u64::MAX;
      let rem = n - 64;
      let (full, tail) = (rem >> 6, rem & 63);
      let need = full + usize::from(tail != 0);
      if self.extra.len() < need {
        self.extra.resize(need, 0);
      }
      self.extra[..full].fill(u64::MAX);
      if tail != 0 {
        self.extra[full] |= (1u64 << tail) - 1;
      }
    }
  }
  fn union_with(&mut self, other: &Self) {
    self.inline |= other.inline;
    if other.extra.len() > self.extra.len() {
      self.extra.resize(other.extra.len(), 0);
    }
    self.extra.iter_mut().zip(&other.extra).for_each(|(a, &b)| *a |= b);
  }
  fn first_unset(&self, len: usize) -> Option<usize> {
    if len == 0 {
      return None;
    }
    let low_mask = if len >= 64 { u64::MAX } else { (1u64 << len) - 1 };
    let miss = (!self.inline) & low_mask;
    if miss != 0 {
      return Some(miss.trailing_zeros() as usize);
    }
    if len <= 64 {
      return None;
    }
    let rem = len - 64;
    for w in 0..rem.div_ceil(64) {
      let mask = if (w + 1) * 64 <= rem { u64::MAX } else { (1u64 << (rem & 63)) - 1 };
      let m = (!self.extra.get(w).copied().unwrap_or(0)) & mask;
      if m != 0 {
        return Some(64 + (w << 6) + m.trailing_zeros() as usize);
      }
    }
    None
  }
}
trait Annotator {
  const ACTIVE: bool;
  fn mark(&mut self, idx: usize);
}
impl Annotator for () {
  const ACTIVE: bool = false;
  #[inline(always)]
  fn mark(&mut self, _: usize) {}
}
impl Annotator for &mut EvalBitSet {
  const ACTIVE: bool = true;
  #[inline(always)]
  fn mark(&mut self, idx: usize) {
    self.set(idx);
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
#[inline(always)]
fn budget_err(step: bool) -> EvalErr {
  EvalErr::Fatal(if step { FatalKind::StepBudget } else { FatalKind::MaxDepth })
}
#[cfg_attr(not(debug_assertions), inline(always))]
fn check_unique<const SILENT: bool>(arr: &[ConfigValue], d: usize, steps: &mut usize) -> Result<(), EvalErr> {
  consume_steps(steps, arr.len())?;
  let item_d = d + 1;
  let dup = if arr.len() <= INDEX_THRESHOLD {
    let mut found = None;
    'outer: for i in 1..arr.len() {
      for p in &arr[..i] {
        if deep_equal_budgeted(p, &arr[i], item_d, steps).map_err(budget_err)? {
          found = Some(i);
          break 'outer;
        }
      }
    }
    found
  } else {
    let (seed, mut t, mut found) = (unique_hash_seed(), SlotTable::with_capacity(arr.len()), None);
    for (i, it) in arr.iter().enumerate() {
      let h = hash_config_value_budgeted(it, item_d, seed, steps).map_err(budget_err)?;
      match t.try_lookup_or_empty(h, steps, || EvalErr::Fatal(FatalKind::StepBudget), |p, s| deep_equal_budgeted(&arr[p], it, item_d, s).map_err(budget_err))? {
        Ok(_) => {
          found = Some(i);
          break;
        }
        Err(pos) => t.set_slot(pos, h, i),
      }
    }
    found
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
type CompiledEnum = (Span, u8, Option<(u64, SlotTable)>);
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
  (f.required && f.default.is_none()).then(|| match f.schema.kind() {
    SchemaKind::String { min_len, max_len, one_of: Some(vs), format }
      if vs.len() == 1 && ((min_len.is_none() && max_len.is_none() && format.is_none()) || check_str::<true>(&vs[0], min_len.unwrap_or(0), max_len.unwrap_or(usize::MAX), *format).is_ok()) =>
    {
      Some(vs[0].as_str())
    }
    SchemaKind::Const(ConfigValue::String(s)) => Some(s.as_str()),
    _ => None,
  })?
}
fn detect_tag(variants: &[SchemaType]) -> Option<DetectedTag<'_>> {
  let SchemaKind::Object { fields: first, .. } = (variants.len() >= 2).then(|| variants.first()).flatten()?.kind() else { return None };
  let seed = hash_seed();
  'cand: for (k, _) in first.iter().filter(|(_, f)| tag_of(f).is_some()) {
    let (mut tags, mut table) = (Vec::with_capacity(variants.len()), (variants.len() >= INDEX_THRESHOLD).then(|| SlotTable::with_capacity(variants.len())));
    for var in variants {
      let SchemaKind::Object { fields, .. } = var.kind() else { return None };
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
  Not(u32),
  UnevaluatedProperties(u32, u32),
  UnevaluatedItems(u32, u32),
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
  defaults: Vec<(u32, ConfigValue, u8)>,
  unions: Vec<(Span, bool, u8, [u32; 6], u32)>,
  union_tags: Vec<(Span, u64, CompiledStrSet)>,
  variants: Vec<(u32, u8)>,
  str_rules: Vec<(usize, usize, Option<StringFormat>, Option<CompiledStrSet>)>,
  vals: Vec<ConfigValue>,
  enums: Vec<CompiledEnum>,
  tuples: Vec<(Span, u32, usize, usize, bool, u32)>,
  strings: String,
  str_spans: Vec<Span>,
  dep_reqs: Vec<(Span, Span)>,
  conditionals: Vec<(u32, u32, u32)>,
  tuple_contains: Vec<(u32, usize, usize)>,
  node_names: Vec<&'static str>,
}
impl CompiledSchema {
  #[cold]
  fn format_fatal(&self, kind: FatalKind) -> String {
    match kind {
      FatalKind::StepBudget => format!("schema evaluation step budget exceeded (limit: {MAX_EVAL_STEPS})"),
      FatalKind::MaxDepth => format!("schema validation nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})"),
      FatalKind::MaxNodes => format!("schema node limit exceeded (limit: {MAX_SCHEMA_NODES})"),
      FatalKind::UnresolvedRef(sp) => format!("unresolved schema reference \"{}\"", self.str_at(sp)),
    }
  }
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
    self.eval_val::<false>(0, value, 0, &mut { MAX_EVAL_STEPS }).map_err(|e| into_schema_error(self, e))
  }
  pub fn resolve(&self, value: &ConfigValue) -> Result<ConfigValue, SchemaError> {
    if !self.has_defaults[0] {
      self.validate(value).map(|()| value.clone())
    } else {
      self.eval_node::<false, Option<ConfigValue>>(0, value, 0, &mut { MAX_EVAL_STEPS }).map(|o| o.unwrap_or_else(|| value.clone())).map_err(|e| into_schema_error(self, e))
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
    let (nodes, node_names, has_defaults, fields, bitmasks) = (Vec::with_capacity(64), Vec::with_capacity(64), Vec::with_capacity(64), Vec::with_capacity(32), Vec::with_capacity(64));
    let mut c = Self { nodes, node_names, has_defaults, fields, bitmasks, strings: String::with_capacity(256), ..Self::default() };
    let (mut defs, mut has_refs) = (HashMap::new(), false);
    if c.compile_node(schema, 0, &mut defs, &mut has_refs).is_none() {
      return Self { nodes: vec![CompiledNode::Limit(true)], node_names: vec!["schema"], has_defaults: vec![false], ..Self::default() };
    }
    _ = has_refs.then(|| c.propagate_has_defaults());
    c.compute_union_kind_masks();
    let static_depths: Vec<u8> = c.defaults.iter_mut().map(|d| std::mem::replace(&mut d.2, 0)).collect();
    for di in (0..c.defaults.len()).rev() {
      let (node, sd) = (c.defaults[di].0, usize::from(static_depths[di]));
      if !c.has_defaults[node as usize] && sd < MAX_SCHEMA_DEPTH && c.validate_leaf(node, &c.defaults[di].1) {
        c.defaults[di].2 = MAX_SCHEMA_DEPTH as u8;
      } else if let Ok(out) = c.eval_node::<true, Option<ConfigValue>>(node, &c.defaults[di].1, sd, &mut { MAX_EVAL_STEPS }) {
        _ = out.map(|v| c.defaults[di].1 = v);
        let mut lim = (sd + 1).min(MAX_SCHEMA_DEPTH);
        if has_refs && lim < MAX_SCHEMA_DEPTH {
          let (mut lo, mut hi) = (lim, MAX_SCHEMA_DEPTH);
          while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if c.eval_node::<true, ()>(node, &c.defaults[di].1, mid, &mut { MAX_EVAL_STEPS }).is_ok() {
              lo = mid + 1;
            } else {
              hi = mid;
            }
          }
          lim = lo;
        }
        c.defaults[di].2 = lim as u8;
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
        CompiledNode::Ref(t) | CompiledNode::PropertyNames(t, _) | CompiledNode::UnevaluatedProperties(t, _) | CompiledNode::UnevaluatedItems(t, _) => masks[t as usize],
        CompiledNode::Union(uid) => self.variant_slice(self.unions[uid as usize].0).iter().fold(0u8, |a, &(v, _)| a | masks[v as usize]),
        CompiledNode::AllOf(vspan) => self.variant_slice(vspan).iter().fold(63u8, |a, &(v, _)| a & masks[v as usize]),
        CompiledNode::Const(ci) => 1u8 << self.vals[ci as usize].kind_idx(),
        CompiledNode::Enum(ei) => self.enums[ei as usize].1,
        CompiledNode::Conditional(ci) => {
          let (ic, tc, ec) = self.conditionals[ci as usize];
          (if tc != NO_IDX { masks[ic as usize] & masks[tc as usize] } else { masks[ic as usize] }) | if ec != NO_IDX { masks[ec as usize] } else { 63 }
        }
        CompiledNode::Not(_) | CompiledNode::UnresolvedRef(_) | CompiledNode::Limit(_) => 63,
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
          CompiledNode::UnevaluatedProperties(t, p) | CompiledNode::UnevaluatedItems(t, p) => has(t) || has(p),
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
    let idx = (self.nodes.len() < MAX_SCHEMA_NODES).then(|| (self.node_names.push("schema"), self.has_defaults.push(false), push_idx(&mut self.nodes, CompiledNode::Boolean)).2)?;
    Some((idx, self.compile_into_slot(idx as usize, s, d, defs, hr)?))
  }
  fn compile_contains<'a>(
    &mut self, contains: Option<&'a SchemaType>, min_contains: Option<usize>, max_contains: Option<usize>, depth: usize, defs: &mut HashMap<&'a str, u32>, hr: &mut bool,
  ) -> Option<u32> {
    let Some(cs) = contains else { return Some(NO_IDX) };
    let (cn, _) = self.compile_node(cs, depth + 1, defs, hr)?;
    Some(push_idx(&mut self.tuple_contains, (cn, min_contains.unwrap_or(1), max_contains.unwrap_or(usize::MAX))))
  }
  fn compile_into_slot<'a>(&mut self, idx: usize, schema: &'a SchemaType, depth: usize, defs: &mut HashMap<&'a str, u32>, hr: &mut bool) -> Option<bool> {
    if depth >= MAX_SCHEMA_DEPTH {
      self.nodes[idx] = CompiledNode::Limit(false);
      self.node_names[idx] = "schema";
      return Some(false);
    }
    self.node_names[idx] = schema.name();
    let (node, has_def) = match schema.kind() {
      SchemaKind::Boolean => (CompiledNode::Boolean, false),
      SchemaKind::Number { min, max, integer, exclusive_min, exclusive_max, multiple_of } => {
        let pick = |incl: Option<f64>, excl: Option<f64>, hb: u8, eb: u8, is_min: bool| match (incl, excl) {
          (Some(a), Some(b)) if !a.is_nan() && (b.is_nan() || if is_min { b >= a } else { b <= a }) => (b, hb | eb),
          (Some(a), _) => (a, hb),
          (None, Some(b)) => (b, hb | eb),
          _ => (0.0, 0),
        };
        let ((lo, fl), (hi, fh)) = (pick(*min, *exclusive_min, NUM_MIN, NUM_EMIN, true), pick(*max, *exclusive_max, NUM_MAX, NUM_EMAX, false));
        (CompiledNode::Number(push_idx(&mut self.numbers, (lo, hi, u8::from(*integer) | fl | fh, *multiple_of))), false)
      }
      SchemaKind::Integer { min, max, exclusive_min, exclusive_max, multiple_of } => {
        let (a, b) = (min.unwrap_or(i64::MIN), max.unwrap_or(i64::MAX));
        let (lo, hi) =
          if *exclusive_min == Some(i64::MAX) || *exclusive_max == Some(i64::MIN) { (1, 0) } else { (exclusive_min.map_or(a, |e| a.max(e + 1)), exclusive_max.map_or(b, |e| b.min(e - 1))) };
        let n = multiple_of.is_none().then(|| i32::try_from(lo).ok().zip(i32::try_from(hi).ok())).flatten();
        (n.map_or_else(|| CompiledNode::Integer(push_idx(&mut self.integers, (lo, hi, *multiple_of))), |(a, b)| CompiledNode::Integer32(a, b)), false)
      }
      SchemaKind::String { min_len: None, max_len: None, one_of: Some(vs), format: None } if vs.len() == 1 => (CompiledNode::StringConst(self.push_str(&vs[0])), false),
      SchemaKind::String { min_len, max_len, one_of: None, format: None } if min_len.is_none_or(|n| n <= u32::MAX as usize) && max_len.is_none_or(|n| n < u32::MAX as usize) => {
        (CompiledNode::String(min_len.unwrap_or(0) as u32, max_len.map_or(u32::MAX, |n| n as u32)), false)
      }
      SchemaKind::String { min_len, max_len, one_of, format } => {
        let s = hash_seed();
        let set = one_of.as_ref().map(|vs| self.push_str_set(vs.iter().map(String::as_str), (vs.len() >= INDEX_THRESHOLD).then(|| (s, SlotTable::build(vs.len(), |i| hash_str_with_seed(&vs[i], s))))));
        (CompiledNode::StringRule(push_idx(&mut self.str_rules, (min_len.unwrap_or(0), max_len.unwrap_or(usize::MAX), *format, set))), false)
      }
      SchemaKind::Array { items, max_items, min_items, unique_items, contains, min_contains, max_contains } => {
        let (c, hd) = self.compile_node(items, depth + 1, defs, hr)?;
        let cidx = self.compile_contains(contains.as_deref(), *min_contains, *max_contains, depth, defs, hr)?;
        (CompiledNode::Tuple(push_idx(&mut self.tuples, ((0, 0), c, min_items.unwrap_or(0), max_items.unwrap_or(usize::MAX), *unique_items, cidx))), hd)
      }
      SchemaKind::Optional { inner } => self.compile_node(inner, depth + 1, defs, hr).map(|(c, hd)| (CompiledNode::Optional(c), hd))?,
      SchemaKind::Map { values, min_properties, max_properties } => {
        let ((c, hd), ms) = (self.compile_node(values, depth + 1, defs, hr)?, (self.bitmasks.extend_from_slice(&[0, 0]), self.bitmasks.len() as u32 - 2).1);
        (CompiledNode::Object(push_idx(&mut self.objects, ((0, 0), c, (0, 0), min_properties.unwrap_or(0), max_properties.unwrap_or(usize::MAX), NO_IDX, ms, NO_IDX)), true), hd)
      }
      SchemaKind::Object { fields, additional, min_properties, max_properties, dependent_required } => {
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
            push_idx(&mut self.defaults, (cn, d.clone(), (depth + 1) as u8))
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
      SchemaKind::Union { variants } | SchemaKind::OneOf { variants } => {
        let tag_idx = detect_tag(variants).map_or(NO_IDX, |(f, h, tags, l)| {
          self.objects.reserve(variants.len());
          let (sp, set) = (self.push_str(f), self.push_str_set(tags, l));
          push_idx(&mut self.union_tags, (sp, h, set))
        });
        let fm = if tag_idx != NO_IDX { 32 } else { 0 };
        let (vspan, any_def) = self.compile_variants(variants, depth + 1, fm, defs, hr)?;
        (CompiledNode::Union(push_idx(&mut self.unions, (vspan, matches!(schema.kind(), SchemaKind::OneOf { .. }), fm, [NO_IDX; 6], tag_idx))), any_def)
      }
      SchemaKind::AllOf { variants } => self.compile_variants(variants, depth + 1, 63, defs, hr).map(|(v, hd)| (CompiledNode::AllOf(v), hd))?,
      SchemaKind::Tuple { prefix_items, rest, min_items, max_items, unique_items, contains, min_contains, max_contains } => {
        let ((prefix, mut any_def), max) = (self.compile_variants(prefix_items, depth + 1, 63, defs, hr)?, max_items.unwrap_or(usize::MAX));
        let (rest_node, fmax) = rest
          .as_opt()
          .map_or(Some((NO_IDX, max)), |o| o.map_or(Some((NO_IDX, max.min(prefix_items.len()))), |s| self.compile_node(s, depth + 1, defs, hr).map(|(rn, rhd)| (any_def |= rhd, (rn, max)).1)))?;
        let cidx = self.compile_contains(contains.as_deref(), *min_contains, *max_contains, depth, defs, hr)?;
        (CompiledNode::Tuple(push_idx(&mut self.tuples, (prefix, rest_node, min_items.unwrap_or(0), fmax, *unique_items, cidx))), any_def)
      }
      SchemaKind::Const(v) => (CompiledNode::Const(push_idx(&mut self.vals, v.clone())), false),
      SchemaKind::Enum(vals) => {
        let (start, mask) = (self.vals.len() as u32, vals.iter().fold(0u8, |a, v| a | (1u8 << v.kind_idx())));
        let tbl = (vals.len() >= INDEX_THRESHOLD)
          .then(|| {
            let (seed, mut budget) = (hash_seed(), vals.len().saturating_add(MAX_EVAL_STEPS));
            vals.iter().map(|v| hash_config_value_budgeted(v, depth, seed, &mut budget)).collect::<Result<Vec<_>, _>>().ok().map(|hs| (seed, SlotTable::build(hs.len(), |i| hs[i])))
          })
          .flatten();
        (self.vals.extend_from_slice(vals), (CompiledNode::Enum(push_idx(&mut self.enums, ((start, self.vals.len() as u32), mask, tbl))), false)).1
      }
      SchemaKind::Conditional { if_schema, then_schema, else_schema } => {
        let mut opt = |s: Option<&'a SchemaType>| s.map_or(Some((NO_IDX, false)), |s| self.compile_node(s, depth + 1, defs, hr));
        let ((if_n, _), (then_n, thd), (else_n, ehd)) = (opt(Some(if_schema))?, opt(then_schema.as_deref())?, opt(else_schema.as_deref())?);
        (CompiledNode::Conditional(push_idx(&mut self.conditionals, (if_n, then_n, else_n))), thd | ehd)
      }
      SchemaKind::Ref(name) => {
        if let Some(t) = defs.get(name.as_str()).copied() {
          (*hr = true, (CompiledNode::Ref(t), self.has_defaults[t as usize])).1
        } else {
          (CompiledNode::UnresolvedRef(self.push_str(name)), false)
        }
      }
      SchemaKind::Defs { defs: local, root } => {
        (self.nodes.len().saturating_add(local.len()) <= MAX_SCHEMA_NODES).then_some(())?;
        let (mut undo, mut slots) = (Vec::with_capacity(local.len()), Vec::with_capacity(local.len()));
        for (name, def_s) in local {
          let slot = (self.node_names.push("schema"), self.has_defaults.push(false), push_idx(&mut self.nodes, CompiledNode::Boolean)).2;
          undo.push((name.as_str(), defs.insert(name.as_str(), slot)));
          slots.push((slot as usize, def_s));
        }
        slots.into_iter().try_for_each(|(s, ds)| self.compile_into_slot(s, ds, depth + 1, defs, hr).map(|_| ()))?;
        let hd = self.compile_into_slot(idx, root, depth + 1, defs, hr)?;
        undo.into_iter().rev().for_each(|(k, p)| _ = if let Some(p) = p { defs.insert(k, p) } else { defs.remove(k) });
        return Some(hd);
      }
      SchemaKind::PropertyNames { inner, names } => {
        let (names_n, _) = self.compile_node(names, depth + 1, defs, hr)?;
        if matches!(inner.kind(), SchemaKind::Object { .. } | SchemaKind::Map { .. }) {
          let hd = self.compile_into_slot(idx, inner, depth, defs, hr)?;
          if let CompiledNode::Object(oid, _) = self.nodes[idx] {
            self.objects[oid as usize].7 = names_n;
          }
          return Some(hd);
        }
        let (in_n, hd) = self.compile_node(inner, depth + 1, defs, hr)?;
        (CompiledNode::PropertyNames(in_n, names_n), hd)
      }
      SchemaKind::Not { inner } => self.compile_node(inner, depth + 1, defs, hr).map(|(c, _)| (CompiledNode::Not(c), false))?,
      SchemaKind::UnevaluatedProperties { inner, unevaluated } => {
        let (in_n, mut hd) = self.compile_node(inner, depth + 1, defs, hr)?;
        let pol = unevaluated.as_opt().map_or(Some(ADDL_OPEN), |o| o.map_or(Some(NO_IDX), |s| self.compile_node(s, depth + 1, defs, hr).map(|(n, shd)| (hd |= shd, n).1)))?;
        (CompiledNode::UnevaluatedProperties(in_n, pol), hd)
      }
      SchemaKind::UnevaluatedItems { inner, unevaluated } => {
        let (in_n, mut hd) = self.compile_node(inner, depth + 1, defs, hr)?;
        let pol = unevaluated.as_opt().map_or(Some(ADDL_OPEN), |o| o.map_or(Some(NO_IDX), |s| self.compile_node(s, depth + 1, defs, hr).map(|(n, shd)| (hd |= shd, n).1)))?;
        (CompiledNode::UnevaluatedItems(in_n, pol), hd)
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
    if d >= MAX_SCHEMA_DEPTH {
      return Err(EvalErr::Fatal(FatalKind::MaxDepth));
    }
    if self.validate_leaf(node, val) { Ok(()) } else { self.eval_node::<SILENT, ()>(node, val, d, steps) }
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn check_str_node<const SILENT: bool>(&self, node: CompiledNode, s: &str) -> Option<Result<(), EvalErr>> {
    Some(match node {
      CompiledNode::String(min_l, max_l) => check_str::<SILENT>(s, min_l as usize, if max_l == u32::MAX { usize::MAX } else { max_l as usize }, None),
      CompiledNode::StringConst(sp) => eq_span(self.strings.as_bytes(), sp, s.as_bytes()).then_some(()).ok_or_else(|| err_plain::<SILENT>(|| format!("value must be one of [{:?}]", self.str_at(sp)))),
      CompiledNode::StringRule(ri) => {
        let (mn, mx, fmt, set) = &self.str_rules[ri as usize];
        check_str::<SILENT>(s, *mn, *mx, *fmt).and_then(|()| {
          set.as_ref().filter(|(sp, l)| find_span(l.as_ref(), self.strings.as_bytes(), &self.str_spans[sp.0 as usize..sp.1 as usize], |&x| x, s).is_none()).map_or(Ok(()), |(sp, _)| {
            Err(err_plain::<SILENT>(|| format!("value must be one of {:?}", self.str_spans[sp.0 as usize..sp.1 as usize].iter().map(|&x| self.str_at(x)).collect::<Vec<_>>())))
          })
        })
      }
      _ => return None,
    })
  }
  #[inline(never)]
  fn check_prop_name<const SILENT: bool>(&self, names_node: u32, key: &str, d: usize, steps: &mut usize) -> Result<(), EvalErr> {
    consume_step(steps)?;
    if d >= MAX_SCHEMA_DEPTH {
      return Err(EvalErr::Fatal(FatalKind::MaxDepth));
    }
    let res = self.check_str_node::<SILENT>(self.nodes[names_node as usize], key).unwrap_or_else(|| self.eval_val::<SILENT>(names_node, &ConfigValue::String(key.to_owned()), d, steps));
    res.map_err(|e| if e.is_fatal() { e } else { err_plain::<SILENT>(|| format!("invalid property name \"{key}\": {}", into_schema_error(self, e).message)) })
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
      consume_steps(steps, slice.len())?;
      for ((k, v), &cf) in slice.iter().zip(fields) {
        if !eq_span(bytes, cf.0, k.as_bytes()) {
          return self.eval_object_slow::<SILENT, (), ()>(obj, entries, d, steps, ());
        }
        if !self.validate_leaf(cf.1, v) {
          self.eval_node::<SILENT, ()>(cf.1, v, d + 1, steps).map_err(|e| err_key::<SILENT>(e, k))?;
        }
      }
      return Ok(());
    }
    self.eval_object_slow::<SILENT, (), ()>(obj, entries, d, steps, ())
  }
  #[inline(never)]
  fn eval_object_slow<const SILENT: bool, M: EvalMode, A: Annotator>(&self, obj: &CompiledObject, entries: &ConfigObject, d: usize, steps: &mut usize, mut ann: A) -> Result<M, EvalErr> {
    let (fields, slice, bytes) = (&self.fields[obj.0.0 as usize..obj.0.1 as usize], entries.as_slice(), self.strings.as_bytes());
    let (mw, lookup) = (fields.len().div_ceil(64).max(1), (obj.5 != NO_IDX).then(|| &self.obj_lookups[obj.5 as usize]));
    check_len::<SILENT>(entries.len(), if M::RESOLVE { 0 } else { obj.3 }, obj.4, "properties")?;
    (!(SILENT && obj.1 == NO_IDX && entries.len() > fields.len())).then_some(()).ok_or(EvalErr::Mismatch(None))?;
    consume_steps(steps, slice.len())?;
    let (mut s1, mut large) = ([0u64; 1], Vec::new());
    let seen = if mw == 1 { &mut s1[..] } else { (large.resize(mw, 0), &mut large[..]).1 };
    let (mut first_unknown, mut out, target_cap, mut cursor, child_depth) = (None::<&str>, None::<Vec<(String, ConfigValue)>>, entries.len().max(fields.len()), 0usize, d + 1);
    for (i, (k, v)) in slice.iter().enumerate() {
      if obj.7 != NO_IDX {
        self.check_prop_name::<SILENT>(obj.7, k, child_depth, steps)?;
      }
      let node_id = if let Some(idx) = if cursor < fields.len() && eq_span(bytes, fields[cursor].0, k.as_bytes()) { Some(cursor) } else { find_span(lookup, bytes, fields, |cf| cf.0, k) } {
        ann.mark(i);
        (cursor = if idx < cursor { usize::MAX } else { idx + 1 }, seen[idx >> 6] |= 1u64 << (idx & 63), fields[idx].1).2
      } else if obj.1 >= ADDL_OPEN {
        (!SILENT || obj.1 != NO_IDX).then_some(()).ok_or(EvalErr::Mismatch(None))?;
        _ = (obj.1 == NO_IDX).then(|| first_unknown.get_or_insert(k.as_str()));
        continue;
      } else {
        ann.mark(i);
        obj.1
      };
      if !M::RESOLVE || !self.has_defaults[node_id as usize] {
        self.eval_val::<SILENT>(node_id, v, child_depth, steps).map_err(|e| err_key::<SILENT>(e, k))?;
      } else if let Some(u) = self.eval_node::<SILENT, Option<ConfigValue>>(node_id, v, child_depth, steps).map_err(|e| err_key::<SILENT>(e, k))? {
        cow_vec(&mut out, slice, target_cap)[i].1 = u;
      }
    }
    let (req_m, def_m) = (&self.bitmasks[obj.6 as usize..obj.6 as usize + mw], &self.bitmasks[obj.6 as usize + mw..obj.6 as usize + mw * 2]);
    for (wi, ((&r, &dm), &s)) in req_m.iter().zip(def_m).zip(seen.iter()).enumerate() {
      let missing = (if M::RESOLVE { r & !dm } else { r }) & !s;
      (missing == 0).then_some(()).ok_or_else(|| err_plain::<SILENT>(|| format!("missing required field \"{}\"", self.str_at(fields[(wi << 6) + missing.trailing_zeros() as usize].0))))?;
      let mut rem = if M::RESOLVE { dm & !s } else { 0 };
      if rem != 0 {
        consume_steps(steps, rem.count_ones() as usize)?;
      }
      while rem != 0 {
        let (name_sp, node_id, def_idx) = fields[(wi << 6) + rem.trailing_zeros() as usize];
        let (cd, fname) = ((rem &= rem - 1, &self.defaults[def_idx as usize]).1, self.str_at(name_sp));
        if obj.7 != NO_IDX {
          self.check_prop_name::<SILENT>(obj.7, fname, child_depth, steps)?;
        }
        let resolved =
          if child_depth < usize::from(cd.2) { None } else { self.eval_node::<SILENT, Option<ConfigValue>>(node_id, &cd.1, child_depth, steps).map_err(|e| err_key::<SILENT>(e, fname))? }
            .unwrap_or_else(|| cd.1.clone());
        let vec = cow_vec(&mut out, slice, target_cap);
        ann.mark(vec.len());
        vec.push((fname.to_owned(), resolved));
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
  #[inline(always)]
  fn node_name(&self, node: u32) -> &'static str {
    self.node_names[node as usize]
  }
  #[cold]
  #[inline(never)]
  fn check_contains<const SILENT: bool, A: Annotator>(&self, cidx: u32, arr: &[ConfigValue], d: usize, steps: &mut usize, mut ann: A) -> Result<(), EvalErr> {
    let (cnode, min, max) = self.tuple_contains[cidx as usize];
    if min > max {
      return Err(err_plain::<SILENT>(|| format!("unsatisfiable contains bounds (minContains {min} > maxContains {max})")));
    }
    if !A::ACTIVE && min == 0 && max == usize::MAX {
      return Ok(());
    }
    if arr.len() < min {
      return Err(err_plain::<SILENT>(|| format!("fewer than {min} matching items for contains")));
    }
    if arr.is_empty() {
      return Ok(());
    }
    if d + 1 >= MAX_SCHEMA_DEPTH {
      return Err(EvalErr::Fatal(FatalKind::MaxDepth));
    }
    let mut matches = 0usize;
    for (i, item) in arr.iter().enumerate() {
      consume_step(steps)?;
      match self.eval_val::<true>(cnode, item, d + 1, steps) {
        Ok(()) => {
          ann.mark(i);
          matches += 1;
          if matches > max {
            return Err(err_plain::<SILENT>(|| format!("more than {max} matching items for contains")));
          }
          if !A::ACTIVE && max == usize::MAX && matches >= min {
            return Ok(());
          }
        }
        Err(e) if e.is_fatal() => return Err(e),
        Err(_) => {}
      }
      if matches + (arr.len() - i - 1) < min {
        return Err(err_plain::<SILENT>(|| format!("fewer than {min} matching items for contains")));
      }
    }
    Ok(())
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
    (arr.is_empty() || d + 1 < MAX_SCHEMA_DEPTH).then_some(()).ok_or_else(|| err_idx::<SILENT>(EvalErr::Fatal(FatalKind::MaxDepth), base))?;
    consume_steps(steps, arr.len())?;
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
    (*steps > 0).then_some(()).ok_or(EvalErr::Fatal(FatalKind::StepBudget))?;
    (!SILENT).then_some(()).ok_or(EvalErr::Mismatch(None))?;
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
        if raw.is_fatal() {
          return Err(raw);
        }
        let e = into_schema_error(self, raw);
        reasons.push((e.path, e.message));
      }
    }
    Err(EvalErr::Mismatch(Some(Box::new((Vec::new(), ErrBody::Union(v.kind(), reasons, vs.len()))))))
  }
  fn eval_union<const SILENT: bool, M: EvalMode>(&self, uid: u32, v: &ConfigValue, d: usize, steps: &mut usize) -> Result<M, EvalErr> {
    consume_step(steps)?;
    let ((vspan, exclusive, all_mask, unique_by_kind, tag_idx), cd) = (&self.unions[uid as usize], d + 1);
    let try_m =
      |var: u32, steps: &mut usize| -> Result<M, EvalErr> { if !M::RESOLVE { self.eval_val::<true>(var, v, cd, steps).map(|()| M::default()) } else { self.eval_node::<true, M>(var, v, cd, steps) } };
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
          if f.len() == 2 && obj.2.0 == obj.2.1 && obj.7 == NO_IDX && (obj.3..=obj.4).contains(&2) && eq_span(bytes, f[fi].0, ek.as_bytes()) {
            match self.eval_val::<true>(f[fi].1, ev, cd + 1, steps) {
              Ok(()) => return Ok(M::default()),
              Err(e) if e.is_fatal() => return Err(e),
              Err(_) => {}
            }
          }
        }
        return match try_m(var, steps) {
          Ok(m) => Ok(m),
          Err(e) if e.is_fatal() => Err(e),
          Err(_) => self.union_none::<SILENT, M>(*vspan, v, d, steps),
        };
      }
      return self.union_none::<SILENT, M>(*vspan, v, d, steps);
    }
    let (kidx, at_limit) = (v.kind_idx(), cd >= MAX_SCHEMA_DEPTH);
    if !at_limit && unique_by_kind[kidx] != NO_IDX {
      return match try_m(unique_by_kind[kidx], steps) {
        Ok(m) => Ok(m),
        Err(e) if e.is_fatal() => Err(e),
        Err(_) => self.union_none::<SILENT, M>(*vspan, v, d, steps),
      };
    }
    let (vbit, mut matched) = (1u8 << kidx, None::<M>);
    for &(var, _) in self.variant_slice(*vspan).iter().filter(|&&(_, m)| at_limit || ((*all_mask & vbit) != 0 && (m & vbit) != 0)) {
      match try_m(var, steps) {
        Ok(m) => {
          matched.is_none().then_some(()).ok_or_else(|| err_plain::<SILENT>(|| format!("value matched more than one oneOf variant for a {}", v.kind())))?;
          if *exclusive { matched = Some(m) } else { return Ok(m) }
        }
        Err(e) if e.is_fatal() => return Err(e),
        Err(_) => {}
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
      if d >= MAX_SCHEMA_DEPTH {
        return Err(EvalErr::Fatal(FatalKind::MaxDepth));
      }
      return match (self.nodes[node as usize], val) {
        (CompiledNode::Boolean, V::Bool(_)) | (CompiledNode::Optional(_), V::Null) => Ok(M::default()),
        (CompiledNode::Integer32(lo, hi), V::Int(_) | V::Float(_)) => check_i64::<SILENT>(val, (i64::from(lo), i64::from(hi), None)).map(|()| M::default()),
        (CompiledNode::Integer(ix), V::Int(_) | V::Float(_)) => check_i64::<SILENT>(val, self.integers[ix as usize]).map(|()| M::default()),
        (CompiledNode::Number(nx), V::Int(_) | V::Float(_)) => check_f64::<SILENT>(val, self.numbers[nx as usize]).map(|()| M::default()),
        (n @ (CompiledNode::String(..) | CompiledNode::StringConst(_) | CompiledNode::StringRule(_)), V::String(s)) => self.check_str_node::<SILENT>(n, s).unwrap_or(Ok(())).map(|()| M::default()),
        (CompiledNode::Const(ci), v) => deep_equal_budgeted(&self.vals[ci as usize], v, d, steps)
          .map_err(budget_err)?
          .then(M::default)
          .ok_or_else(|| err_plain::<SILENT>(|| format!("value must equal {:?}", self.vals[ci as usize]))),
        (CompiledNode::Enum(ei), v) => {
          consume_step(steps)?;
          let (sp, mask, t) = &self.enums[ei as usize];
          let sl = &self.vals[sp.0 as usize..sp.1 as usize];
          let ok = if (mask & (1u8 << v.kind_idx())) == 0 {
            false
          } else if let Some((seed, t)) = t {
            let h = hash_config_value_budgeted(v, d, *seed, steps).map_err(budget_err)?;
            t.try_lookup_or_empty(h, steps, || EvalErr::Fatal(FatalKind::StepBudget), |i, s| deep_equal_budgeted(&sl[i], v, d, s).map_err(budget_err))?.is_ok()
          } else {
            let mut hit = false;
            for x in sl {
              if deep_equal_budgeted(x, v, d, steps).map_err(budget_err)? {
                hit = true;
                break;
              }
            }
            hit
          };
          ok.then(M::default).ok_or_else(|| err_plain::<SILENT>(|| format!("value must be one of {sl:?}")))
        }
        (CompiledNode::Tuple(tid), V::Array(arr)) => {
          let (prefix, rest, min, max, unique, cidx) = self.tuples[tid as usize];
          let (_, ps, mut out) = (check_len::<SILENT>(arr.len(), min, max, "items")?, self.variant_slice(prefix), None::<Vec<ConfigValue>>);
          let head = if M::RESOLVE { arr.len() } else { arr.len().min(ps.len()) };
          if head > 0 {
            consume_steps(steps, head)?;
            for (i, item) in arr[..head].iter().enumerate() {
              let Some(n) = ps.get(i).map(|&(n, _)| n).or((rest != NO_IDX).then_some(rest)) else { continue };
              if !M::RESOLVE {
                self.eval_val::<SILENT>(n, item, d + 1, steps).map_err(|e| err_idx::<SILENT>(e, i))?;
              } else if let Some(io) = self.eval_node::<SILENT, Option<ConfigValue>>(n, item, d + 1, steps).map_err(|e| err_idx::<SILENT>(e, i))? {
                cow_vec(&mut out, arr, arr.len())[i] = io;
              }
            }
          }
          if !M::RESOLVE && rest != NO_IDX && arr.len() > ps.len() {
            self.validate_array_items::<SILENT>(rest, &arr[ps.len()..], d, ps.len(), steps)?;
          }
          let cur = out.as_deref().unwrap_or(arr);
          unique.then(|| check_unique::<SILENT>(cur, d, steps)).transpose()?;
          if cidx != NO_IDX {
            self.check_contains::<SILENT, ()>(cidx, cur, d, steps, ())?;
          }
          Ok(M::from_opt(out.map(V::Array)))
        }
        (CompiledNode::Object(oid, _), V::Object(entries)) => {
          let obj = &self.objects[oid as usize];
          if !M::RESOLVE && self.obj_fast_ok(obj, d) {
            self.eval_object_fast::<SILENT>(obj, &self.fields[obj.0.0 as usize..obj.0.1 as usize], self.strings.as_bytes(), entries, d, steps).map(|()| M::default())
          } else {
            self.eval_object_slow::<SILENT, M, ()>(obj, entries, d, steps, ())
          }
        }
        (CompiledNode::Optional(inner) | CompiledNode::Ref(inner), _) => {
          matches!(self.nodes[node as usize], CompiledNode::Ref(_)).then(|| consume_step(steps)).transpose()?;
          ((node, d) = (inner, d + 1));
          continue;
        }
        (CompiledNode::Union(uid), v) => self.eval_union::<SILENT, M>(uid, v, d, steps),
        (CompiledNode::AllOf(vspan), v) => {
          consume_step(steps)?;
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
          consume_step(steps)?;
          if d + 1 >= MAX_SCHEMA_DEPTH {
            return Err(EvalErr::Fatal(FatalKind::MaxDepth));
          }
          let (if_n, then_n, else_n) = self.conditionals[ci as usize];
          let branch = match self.eval_node::<true, ()>(if_n, v, d + 1, steps) {
            Ok(()) => then_n,
            Err(e) if e.is_fatal() => return Err(e),
            Err(_) => else_n,
          };
          let Some(b) = (branch != NO_IDX).then_some(branch) else { return Ok(M::default()) };
          (node, d) = (b, d + 1);
          continue;
        }
        (CompiledNode::PropertyNames(in_n, names_n), v) => {
          let in_len = if let V::Object(entries) = v {
            consume_steps(steps, entries.len())?;
            for (k, _) in entries.as_slice() {
              self.check_prop_name::<SILENT>(names_n, k, d + 1, steps)?;
            }
            entries.len()
          } else {
            0
          };
          if !M::RESOLVE {
            (node, d) = (in_n, d + 1);
            continue;
          }
          let out = self.eval_node::<SILENT, Option<ConfigValue>>(in_n, v, d + 1, steps)?;
          if let Some(V::Object(ref resolved)) = out
            && let Some(added) = resolved.as_slice().get(in_len..)
            && !added.is_empty()
          {
            consume_steps(steps, added.len())?;
            for (k, _) in added {
              self.check_prop_name::<SILENT>(names_n, k, d + 1, steps)?;
            }
          }
          Ok(M::from_opt(out))
        }
        (CompiledNode::Not(inner), v) => {
          consume_step(steps)?;
          if d + 1 >= MAX_SCHEMA_DEPTH {
            return Err(EvalErr::Fatal(FatalKind::MaxDepth));
          }
          match self.eval_val::<true>(inner, v, d + 1, steps) {
            Ok(()) => Err(err_plain::<SILENT>(|| "value matched negated schema".to_owned())),
            Err(e) if e.is_fatal() => Err(e),
            Err(_) => Ok(M::default()),
          }
        }
        (CompiledNode::UnevaluatedProperties(in_n, pol), V::Object(_)) => self.eval_unevaluated_props::<SILENT, M>(in_n, pol, val, d, steps, None),
        (CompiledNode::UnevaluatedItems(in_n, pol), V::Array(_)) => self.eval_unevaluated_items::<SILENT, M>(in_n, pol, val, d, steps, None),
        (CompiledNode::UnevaluatedProperties(in_n, _) | CompiledNode::UnevaluatedItems(in_n, _), _) => {
          consume_step(steps)?;
          (node, d) = (in_n, d + 1);
          continue;
        }
        (CompiledNode::UnresolvedRef(sp), _) => Err(EvalErr::Fatal(FatalKind::UnresolvedRef(sp))),
        (CompiledNode::Limit(node), _) => Err(EvalErr::Fatal(if node { FatalKind::MaxNodes } else { FatalKind::MaxDepth })),
        (_, got) => Err(err_plain::<SILENT>(|| format!("expected {}, got {}", self.node_name(node), got.kind()))),
      };
    }
  }
  #[inline(never)]
  fn eval_unevaluated_props<const SILENT: bool, M: EvalMode>(&self, in_n: u32, pol: u32, val: &ConfigValue, d: usize, steps: &mut usize, parent: Option<&mut EvalBitSet>) -> Result<M, EvalErr> {
    consume_step(steps)?;
    if d + 1 >= MAX_SCHEMA_DEPTH {
      return Err(EvalErr::Fatal(FatalKind::MaxDepth));
    }
    let mut local = EvalBitSet::new();
    let mut out = self.eval_annotated::<SILENT, M, true>(in_n, val, d + 1, steps, &mut local)?.into_opt();
    let ConfigValue::Object(orig) = val else { unreachable!() };
    let cur_obj = match &out {
      Some(ConfigValue::Object(o)) => o,
      _ => orig,
    };
    let slice = cur_obj.as_slice();
    if pol == NO_IDX {
      if let Some(i) = local.first_unset(slice.len()) {
        let k = &slice[i].0;
        return Err(err_key::<SILENT>(err_plain::<SILENT>(|| format!("unevaluated property \"{k}\" is not allowed")), k));
      }
    } else if pol == ADDL_OPEN {
      if parent.is_some() {
        local.set_prefix(slice.len());
      }
    } else {
      let mut resolved_entries: Option<Vec<(String, ConfigValue)>> = None;
      for (i, (k, v)) in slice.iter().enumerate() {
        if local.get(i) {
          continue;
        }
        consume_step(steps)?;
        if !M::RESOLVE || !self.has_defaults[pol as usize] {
          self.eval_val::<SILENT>(pol, v, d + 1, steps).map_err(|e| err_key::<SILENT>(e, k))?;
        } else if let Some(u) = self.eval_node::<SILENT, Option<ConfigValue>>(pol, v, d + 1, steps).map_err(|e| err_key::<SILENT>(e, k))? {
          cow_vec(&mut resolved_entries, slice, slice.len())[i].1 = u;
        }
        local.set(i);
      }
      if let Some(entries) = resolved_entries {
        out = Some(ConfigValue::Object(ConfigObject::from_deduped(entries, None)));
      }
    }
    if let Some(p) = parent {
      p.union_with(&local);
    }
    Ok(M::from_opt(out))
  }
  #[inline(never)]
  fn eval_unevaluated_items<const SILENT: bool, M: EvalMode>(&self, in_n: u32, pol: u32, val: &ConfigValue, d: usize, steps: &mut usize, parent: Option<&mut EvalBitSet>) -> Result<M, EvalErr> {
    consume_step(steps)?;
    if d + 1 >= MAX_SCHEMA_DEPTH {
      return Err(EvalErr::Fatal(FatalKind::MaxDepth));
    }
    let mut local = EvalBitSet::new();
    let mut out = self.eval_annotated::<SILENT, M, false>(in_n, val, d + 1, steps, &mut local)?.into_opt();
    let ConfigValue::Array(orig) = val else { unreachable!() };
    let cur_arr: &[ConfigValue] = match &out {
      Some(ConfigValue::Array(a)) => a,
      _ => orig,
    };
    if pol == NO_IDX {
      if let Some(i) = local.first_unset(cur_arr.len()) {
        return Err(err_idx::<SILENT>(err_plain::<SILENT>(|| format!("unevaluated item at index {i} is not allowed")), i));
      }
    } else if pol == ADDL_OPEN {
      if parent.is_some() {
        local.set_prefix(cur_arr.len());
      }
    } else {
      let mut resolved_items: Option<Vec<ConfigValue>> = None;
      for (i, item) in cur_arr.iter().enumerate() {
        if local.get(i) {
          continue;
        }
        consume_step(steps)?;
        if !M::RESOLVE || !self.has_defaults[pol as usize] {
          self.eval_val::<SILENT>(pol, item, d + 1, steps).map_err(|e| err_idx::<SILENT>(e, i))?;
        } else if let Some(u) = self.eval_node::<SILENT, Option<ConfigValue>>(pol, item, d + 1, steps).map_err(|e| err_idx::<SILENT>(e, i))? {
          cow_vec(&mut resolved_items, cur_arr, cur_arr.len())[i] = u;
        }
        local.set(i);
      }
      if let Some(items) = resolved_items {
        out = Some(ConfigValue::Array(items));
      }
    }
    if let Some(p) = parent {
      p.union_with(&local);
    }
    Ok(M::from_opt(out))
  }
  fn eval_union_annotated<const SILENT: bool, M: EvalMode, const TRACK_OBJ: bool>(&self, uid: u32, v: &ConfigValue, d: usize, steps: &mut usize, bits: &mut EvalBitSet) -> Result<M, EvalErr> {
    consume_step(steps)?;
    let ((vspan, exclusive, all_mask, unique_by_kind, tag_idx), cd) = (&self.unions[uid as usize], d + 1);
    if *tag_idx != NO_IDX {
      let ConfigValue::Object(entries) = v else { return self.union_none::<SILENT, M>(*vspan, v, d, steps) };
      let ((field_sp, hash, (sp, l)), slice, bytes) = (&self.union_tags[*tag_idx as usize], entries.as_slice(), self.strings.as_bytes());
      if let Some(pos) = entries.pos(self.str_at(*field_sp), Some(*hash))
        && let Some(tv) = slice[pos].1.as_str()
        && let Some(vi) = find_span(l.as_ref(), bytes, &self.str_spans[sp.0 as usize..sp.1 as usize], |&s| s, tv)
      {
        let var = self.variant_slice(*vspan)[vi].0;
        let mut vb = EvalBitSet::new();
        return match self.eval_annotated::<true, M, TRACK_OBJ>(var, v, cd, steps, &mut vb) {
          Ok(m) => {
            bits.union_with(&vb);
            Ok(m)
          }
          Err(e) if e.is_fatal() => Err(e),
          Err(_) => self.union_none::<SILENT, M>(*vspan, v, d, steps),
        };
      }
      return self.union_none::<SILENT, M>(*vspan, v, d, steps);
    }
    let (kidx, at_limit) = (v.kind_idx(), cd >= MAX_SCHEMA_DEPTH);
    if !at_limit && unique_by_kind[kidx] != NO_IDX {
      let mut vb = EvalBitSet::new();
      return match self.eval_annotated::<true, M, TRACK_OBJ>(unique_by_kind[kidx], v, cd, steps, &mut vb) {
        Ok(m) => {
          bits.union_with(&vb);
          Ok(m)
        }
        Err(e) if e.is_fatal() => Err(e),
        Err(_) => self.union_none::<SILENT, M>(*vspan, v, d, steps),
      };
    }
    let (vbit, mut matched, mut merged) = (1u8 << kidx, None::<M>, EvalBitSet::new());
    for &(var, _) in self.variant_slice(*vspan).iter().filter(|&&(_, m)| at_limit || ((*all_mask & vbit) != 0 && (m & vbit) != 0)) {
      let mut vb = EvalBitSet::new();
      if matched.is_none() {
        match self.eval_annotated::<true, M, TRACK_OBJ>(var, v, cd, steps, &mut vb) {
          Ok(m) => {
            matched = Some(m);
            merged.union_with(&vb);
          }
          Err(e) if e.is_fatal() => return Err(e),
          Err(_) => {}
        }
      } else {
        match self.eval_annotated::<true, (), TRACK_OBJ>(var, v, cd, steps, &mut vb) {
          Ok(()) => {
            if *exclusive {
              return Err(err_plain::<SILENT>(|| format!("value matched more than one oneOf variant for a {}", v.kind())));
            }
            merged.union_with(&vb);
          }
          Err(e) if e.is_fatal() => return Err(e),
          Err(_) => {}
        }
      }
    }
    if let Some(m) = matched {
      bits.union_with(&merged);
      Ok(m)
    } else {
      self.union_none::<SILENT, M>(*vspan, v, d, steps)
    }
  }
  fn eval_annotated<const SILENT: bool, M: EvalMode, const TRACK_OBJ: bool>(&self, mut node: u32, val: &ConfigValue, mut d: usize, steps: &mut usize, bits: &mut EvalBitSet) -> Result<M, EvalErr> {
    use ConfigValue as V;
    loop {
      if M::RESOLVE && !self.has_defaults[node as usize] {
        return self.eval_annotated::<SILENT, (), TRACK_OBJ>(node, val, d, steps, bits).map(|()| M::default());
      }
      if d >= MAX_SCHEMA_DEPTH {
        return Err(EvalErr::Fatal(FatalKind::MaxDepth));
      }
      return match (self.nodes[node as usize], val) {
        (CompiledNode::Object(oid, _), V::Object(entries)) if TRACK_OBJ => {
          let mut local = EvalBitSet::new();
          let out = self.eval_object_slow::<SILENT, M, _>(&self.objects[oid as usize], entries, d, steps, &mut local)?;
          bits.union_with(&local);
          Ok(out)
        }
        (CompiledNode::Tuple(tid), V::Array(arr)) if !TRACK_OBJ => {
          let (prefix, rest, min, max, unique, cidx) = self.tuples[tid as usize];
          let (_, ps, mut out) = (check_len::<SILENT>(arr.len(), min, max, "items")?, self.variant_slice(prefix), None::<Vec<ConfigValue>>);
          let head = if M::RESOLVE { arr.len() } else { arr.len().min(ps.len()) };
          if head > 0 {
            consume_steps(steps, head)?;
            for (i, item) in arr[..head].iter().enumerate() {
              let Some(n) = ps.get(i).map(|&(n, _)| n).or((rest != NO_IDX).then_some(rest)) else { continue };
              if !M::RESOLVE {
                self.eval_val::<SILENT>(n, item, d + 1, steps).map_err(|e| err_idx::<SILENT>(e, i))?;
              } else if let Some(io) = self.eval_node::<SILENT, Option<ConfigValue>>(n, item, d + 1, steps).map_err(|e| err_idx::<SILENT>(e, i))? {
                cow_vec(&mut out, arr, arr.len())[i] = io;
              }
            }
          }
          if !M::RESOLVE && rest != NO_IDX && arr.len() > ps.len() {
            self.validate_array_items::<SILENT>(rest, &arr[ps.len()..], d, ps.len(), steps)?;
          }
          let cur = out.as_deref().unwrap_or(arr);
          unique.then(|| check_unique::<SILENT>(cur, d, steps)).transpose()?;
          let mut local = EvalBitSet::new();
          if rest != NO_IDX {
            local.set_prefix(cur.len());
            if cidx != NO_IDX {
              self.check_contains::<SILENT, ()>(cidx, cur, d, steps, ())?;
            }
          } else {
            local.set_prefix(ps.len().min(cur.len()));
            if cidx != NO_IDX {
              self.check_contains::<SILENT, _>(cidx, cur, d, steps, &mut local)?;
            }
          }
          bits.union_with(&local);
          Ok(M::from_opt(out.map(V::Array)))
        }
        (CompiledNode::Optional(inner) | CompiledNode::Ref(inner), _) => {
          matches!(self.nodes[node as usize], CompiledNode::Ref(_)).then(|| consume_step(steps)).transpose()?;
          ((node, d) = (inner, d + 1));
          continue;
        }
        (CompiledNode::Union(uid), v) => self.eval_union_annotated::<SILENT, M, TRACK_OBJ>(uid, v, d, steps, bits),
        (CompiledNode::AllOf(vspan), v) => {
          consume_step(steps)?;
          let mut local = EvalBitSet::new();
          if !M::RESOLVE {
            self.variant_slice(vspan).iter().try_for_each(|&(var, _)| self.eval_annotated::<SILENT, (), TRACK_OBJ>(var, v, d + 1, steps, &mut local))?;
            bits.union_with(&local);
            Ok(M::default())
          } else {
            let res = self.variant_slice(vspan).iter().try_fold(None::<ConfigValue>, |cur, &(var, _)| {
              self.eval_annotated::<SILENT, Option<ConfigValue>, TRACK_OBJ>(var, cur.as_ref().unwrap_or(v), d + 1, steps, &mut local).map(|o| o.or(cur))
            })?;
            bits.union_with(&local);
            Ok(M::from_opt(res))
          }
        }
        (CompiledNode::Conditional(ci), v) => {
          consume_step(steps)?;
          if d + 1 >= MAX_SCHEMA_DEPTH {
            return Err(EvalErr::Fatal(FatalKind::MaxDepth));
          }
          let (if_n, then_n, else_n) = self.conditionals[ci as usize];
          let mut if_bits = EvalBitSet::new();
          match self.eval_annotated::<true, (), TRACK_OBJ>(if_n, v, d + 1, steps, &mut if_bits) {
            Ok(()) => {
              if then_n == NO_IDX {
                bits.union_with(&if_bits);
                return Ok(M::default());
              }
              let mut then_bits = EvalBitSet::new();
              let out = self.eval_annotated::<SILENT, M, TRACK_OBJ>(then_n, v, d + 1, steps, &mut then_bits)?;
              bits.union_with(&if_bits);
              bits.union_with(&then_bits);
              Ok(out)
            }
            Err(e) if e.is_fatal() => Err(e),
            Err(_) => {
              let Some(b) = (else_n != NO_IDX).then_some(else_n) else { return Ok(M::default()) };
              (node, d) = (b, d + 1);
              continue;
            }
          }
        }
        (CompiledNode::PropertyNames(in_n, names_n), v) => {
          let in_len = if let V::Object(entries) = v {
            consume_steps(steps, entries.len())?;
            for (k, _) in entries.as_slice() {
              self.check_prop_name::<SILENT>(names_n, k, d + 1, steps)?;
            }
            entries.len()
          } else {
            0
          };
          if !M::RESOLVE {
            (node, d) = (in_n, d + 1);
            continue;
          }
          let mut local = EvalBitSet::new();
          let out = self.eval_annotated::<SILENT, Option<ConfigValue>, TRACK_OBJ>(in_n, v, d + 1, steps, &mut local)?;
          if let Some(V::Object(ref resolved)) = out
            && let Some(added) = resolved.as_slice().get(in_len..)
            && !added.is_empty()
          {
            consume_steps(steps, added.len())?;
            for (k, _) in added {
              self.check_prop_name::<SILENT>(names_n, k, d + 1, steps)?;
            }
          }
          bits.union_with(&local);
          Ok(M::from_opt(out))
        }
        (CompiledNode::UnevaluatedProperties(in_n, pol), V::Object(_)) if TRACK_OBJ => self.eval_unevaluated_props::<SILENT, M>(in_n, pol, val, d, steps, Some(bits)),
        (CompiledNode::UnevaluatedItems(in_n, pol), V::Array(_)) if !TRACK_OBJ => self.eval_unevaluated_items::<SILENT, M>(in_n, pol, val, d, steps, Some(bits)),
        (CompiledNode::UnevaluatedProperties(in_n, _) | CompiledNode::UnevaluatedItems(in_n, _), _) => {
          consume_step(steps)?;
          (node, d) = (in_n, d + 1);
          continue;
        }
        _ => self.eval_node::<SILENT, M>(node, val, d, steps),
      };
    }
  }
}
impl SchemaType {
  #[inline]
  fn compiled(&self) -> &CompiledSchema {
    if let Some(c) = self.compiled.get() { c } else { self.compiled_slow() }
  }
  #[cold]
  #[inline(never)]
  fn compiled_slow(&self) -> &CompiledSchema {
    self.compiled.get_or_init(|| Box::new(CompiledSchema::compile_from(self)))
  }
  pub fn compile(&self) -> CompiledSchema {
    CompiledSchema::compile_from(self)
  }
  #[inline]
  pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> {
    self.compiled().validate(value)
  }
  #[inline]
  pub fn resolve(&self, value: &ConfigValue) -> Result<ConfigValue, SchemaError> {
    self.compiled().resolve(value)
  }
}
