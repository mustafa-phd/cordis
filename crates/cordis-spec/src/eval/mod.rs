mod compile;
mod validate;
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
const MASK_FATAL: u8 = 64;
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
const _: () = assert!(size_of::<Result<(), EvalErr>>() <= 16);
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
struct StackBuf([u8; 32], usize);
impl fmt::Write for StackBuf {
  fn write_str(&mut self, s: &str) -> fmt::Result {
    let end = self.1 + s.len();
    if end > self.0.len() {
      return Err(fmt::Error);
    }
    self.0[self.1..end].copy_from_slice(s.as_bytes());
    self.1 = end;
    Ok(())
  }
}
fn decimal_int_divisor(step: f64) -> Option<u64> {
  use fmt::Write as _;
  let mut buf = StackBuf([0; 32], 0);
  write!(buf, "{step:e}").ok()?;
  let bytes = &buf.0[..buf.1];
  let e_pos = bytes.iter().position(|&b| b == b'e')?;
  let (mut p, mut frac, mut in_frac) = (0u64, 0i32, false);
  for &b in &bytes[..e_pos] {
    if b == b'.' {
      in_frac = true;
    } else if b.is_ascii_digit() {
      p = p.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
      frac += i32::from(in_frac);
    }
  }
  let exp = std::str::from_utf8(&bytes[e_pos + 1..]).ok()?.parse::<i32>().ok()?;
  let e10 = exp.checked_sub(frac)?;
  if p == 0 || e10 >= 0 {
    return None;
  }
  let q = (-e10) as u32;
  p >>= p.trailing_zeros().min(q);
  let mut rem5 = q;
  while rem5 > 0 && p.is_multiple_of(5) {
    p /= 5;
    rem5 -= 1;
  }
  Some(p)
}
#[derive(Debug, Clone, Copy)]
enum IntMult {
  Any,
  ZeroOnly,
  Mask(u64),
  Div(u64),
  DivOr(u64, u64),
}
impl IntMult {
  #[inline(always)]
  fn matches(self, i: i64) -> bool {
    let a = i.unsigned_abs();
    match self {
      Self::Any => true,
      Self::ZeroOnly => a == 0,
      Self::Mask(mask) => (a & mask) == 0,
      Self::Div(d) => a.is_multiple_of(d),
      Self::DivOr(d, m) => a.is_multiple_of(d) || a.is_multiple_of(m),
    }
  }
}
#[derive(Debug, Clone, Copy)]
struct CompiledMult {
  step: f64,
  quarter: f64,
  int_mult: Option<IntMult>,
}
impl CompiledMult {
  fn compile(step: f64) -> Self {
    if !(step.is_finite() && step > 0.0) {
      return Self { step, quarter: 0.0, int_mult: None };
    }
    let bits = step.to_bits();
    let (exp, frac) = (((bits >> 52) & 0x7ff) as i32, bits & ((1u64 << 52) - 1));
    let (m, e) = if exp == 0 { (frac, -1074) } else { ((1u64 << 52) | frac, exp - 1075) };
    let tz = m.trailing_zeros();
    let (m_odd, e_adj) = (m >> tz, e + tz as i32);
    let int_mult = if e_adj >= 0 {
      if e_adj < 64 && m_odd <= ((1u64 << 63) >> e_adj) {
        let d = m_odd << e_adj;
        if d == 1 {
          IntMult::Any
        } else if d.is_power_of_two() {
          IntMult::Mask(d - 1)
        } else {
          IntMult::Div(d)
        }
      } else {
        IntMult::ZeroOnly
      }
    } else if m_odd == 1 {
      IntMult::Any
    } else {
      match decimal_int_divisor(step) {
        Some(1) => IntMult::Any,
        Some(d) if m_odd.is_multiple_of(d) => IntMult::Div(d),
        Some(d) => IntMult::DivOr(d, m_odd),
        None => IntMult::Div(m_odd),
      }
    };
    Self { step, quarter: step * 0.25, int_mult: Some(int_mult) }
  }
  #[inline(always)]
  fn matches_i64(self, i: i64) -> bool {
    self.int_mult.is_some_and(|im| im.matches(i))
  }
  #[inline(always)]
  fn matches_f64(self, f: f64) -> bool {
    self.int_mult.is_some()
      && (f == 0.0 || {
        let q = f / self.step;
        if !q.is_finite() { (f % self.step) == 0.0 } else { (f - q.round() * self.step).abs() <= (8.0 * f64::EPSILON * f.abs().max(self.step)).min(self.quarter) }
      })
  }
}
fn check_f64<const SILENT: bool>(val: &ConfigValue, (min, max, flags): (f64, f64, u8), mult: Option<CompiledMult>) -> Result<(), EvalErr> {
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
  let Some(mult) = mult else { return Ok(()) };
  let Some(im) = mult.int_mult else { return Err(err_plain::<SILENT>(|| format!("invalid multipleOf {}: expected positive finite number", mult.step))) };
  match *val {
    ConfigValue::Int(i) if !im.matches(i) => Some(i.to_string()),
    ConfigValue::Float(f) if f.is_finite() && !mult.matches_f64(f) => Some(f.to_string()),
    _ => None,
  }
  .map_or(Ok(()), |s| Err(err_plain::<SILENT>(|| format!("{s} is not a multiple of {}", mult.step))))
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
fn check_str_affixes<const SILENT: bool>(s: &str, starts_with: Option<&str>, ends_with: Option<&str>, contains: Option<&str>) -> Result<(), EvalErr> {
  if let Some(prefix) = starts_with
    && !s.starts_with(prefix)
  {
    return Err(err_plain::<SILENT>(|| format!("string must start with {prefix:?}")));
  }
  if let Some(suffix) = ends_with
    && !s.ends_with(suffix)
  {
    return Err(err_plain::<SILENT>(|| format!("string must end with {suffix:?}")));
  }
  if let Some(needle) = contains
    && !s.contains(needle)
  {
    return Err(err_plain::<SILENT>(|| format!("string must contain {needle:?}")));
  }
  Ok(())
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
#[derive(Debug, Clone, Copy)]
struct CompiledObject {
  fields: Span,
  addl: u32,
  dep_reqs: Span,
  dep_schemas: Span,
  min_props: usize,
  max_props: usize,
  lookup: u32,
  masks: u32,
}
type DetectedTag<'a> = (&'a str, u64, Vec<&'a str>, Option<(u64, SlotTable)>);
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
  StringEnum(u32),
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
  Not(u32),
  Limit(bool),
}
const _: () = assert!(size_of::<CompiledNode>() <= 16);
#[derive(Debug, Clone)]
struct CompiledStrRule {
  min_len: usize,
  max_len: usize,
  format: Option<StringFormat>,
  one_of: Option<CompiledStrSet>,
  starts_with: Option<Span>,
  ends_with: Option<Span>,
  contains: Option<Span>,
}
#[derive(Debug, Clone, Copy)]
struct CompiledNumber {
  min: f64,
  max: f64,
  flags: u8,
  mult: u32,
}
#[derive(Debug, Clone, Copy)]
struct CompiledUnion {
  variants: Span,
  exclusive: bool,
  all_mask: u8,
  unique_by_kind: [u32; 6],
  tag_idx: u32,
}
#[derive(Debug, Clone, Copy)]
struct CompiledTuple {
  prefix: Span,
  rest: u32,
  min_items: usize,
  max_items: usize,
  unique_items: bool,
  contains: u32,
}
#[derive(Debug, Clone, Default)]
pub struct CompiledSchema {
  nodes: Vec<CompiledNode>,
  has_defaults: Vec<bool>,
  numbers: Vec<CompiledNumber>,
  mults: Vec<CompiledMult>,
  integers: Vec<(i64, i64, Option<i64>)>,
  objects: Vec<CompiledObject>,
  obj_lookups: Vec<(u64, SlotTable)>,
  bitmasks: Vec<u64>,
  fields: Vec<CompiledField>,
  defaults: Vec<(u32, ConfigValue, u8)>,
  unions: Vec<CompiledUnion>,
  union_tags: Vec<(Span, u64, CompiledStrSet)>,
  variants: Vec<(u32, u8)>,
  str_enums: Vec<CompiledStrSet>,
  str_rules: Vec<CompiledStrRule>,
  vals: Vec<ConfigValue>,
  enums: Vec<CompiledEnum>,
  tuples: Vec<CompiledTuple>,
  strings: String,
  str_spans: Vec<Span>,
  dep_reqs: Vec<(Span, Span)>,
  dep_schemas: Vec<(Span, u32)>,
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
  #[inline(always)]
  fn variant_slice(&self, (s, e): Span) -> &[(u32, u8)] {
    &self.variants[s as usize..e as usize]
  }
  #[inline(always)]
  fn field_slice(&self, (s, e): Span) -> &[CompiledField] {
    &self.fields[s as usize..e as usize]
  }
  #[inline(always)]
  fn span_slice(&self, (s, e): Span) -> &[Span] {
    &self.str_spans[s as usize..e as usize]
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
}
impl SchemaType {
  #[inline]
  fn compiled(&self) -> &CompiledSchema {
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
