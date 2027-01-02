mod combinators;
mod compile;
mod object;
mod validate;
use crate::format::check_format;
use crate::schema::{Field, MAX_SCHEMA_DEPTH, MAX_SCHEMA_NODES, ObjectAdditional, RefinementContext, SchemaHook, SchemaKind, SchemaType, StringCase, StringFormat};
use crate::value::{
  ConfigObject, ConfigValue, EMPTY_SLOT, I64_MIN_F64, PathSegment, SlotTable, cmp_i64_f64, deep_equal_budgeted, f64_as_exact_i64, hash_config_value_budgeted, hash_seed, hash_str_with_seed,
  set_slot_in, slot_table_cap, try_lookup_or_empty_slice,
};
use serde::{Deserialize, Serialize};
use std::{borrow::Cow, cell::Cell, cmp::Ordering, collections::HashMap, fmt};
const MAX_EVAL_STEPS: usize = 16_384;
const INDEX_THRESHOLD: usize = 8;
const MAX_UNIQUE_SCRATCH: usize = 4_096;
const NO_IDX: u32 = u32::MAX;
const ADDL_OPEN: u32 = u32::MAX - 1;
const ADDL_STRIP: u32 = u32::MAX - 2;
const NUM_MIN: u8 = 2;
const NUM_MAX: u8 = 4;
const NUM_EMIN: u8 = 8;
const NUM_EMAX: u8 = 16;
const MASK_FATAL: u8 = 64;
const FLAG_RESOLVE: u8 = 1;
const FLAG_TRANSFORM: u8 = 2;
const FLAG_CUSTOM_TRANSFORM: u8 = 4;
thread_local! {
  static UNIQUE_SCRATCH: Cell<Vec<u32>> = const { Cell::new(Vec::new()) };
}
macro_rules! error_codes {
  ($($v:ident => $s:literal),+ $(,)?) => {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum SchemaErrorCode { $($v,)+ }
    impl SchemaErrorCode {
      pub const fn as_str(self) -> &'static str { match self { $(Self::$v => $s,)+ } }
    }
    impl fmt::Display for SchemaErrorCode {
      fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.as_str()) }
    }
  };
}
error_codes!(
  TypeMismatch => "type_mismatch",
  NonFiniteNumber => "non_finite_number",
  NotInteger => "not_integer",
  Minimum => "minimum",
  Maximum => "maximum",
  MultipleOf => "multiple_of",
  MinLength => "min_length",
  MaxLength => "max_length",
  Format => "format",
  StartsWith => "starts_with",
  EndsWith => "ends_with",
  StringContains => "string_contains",
  ConstMismatch => "const_mismatch",
  EnumMismatch => "enum_mismatch",
  MinItems => "min_items",
  MaxItems => "max_items",
  UniqueItems => "unique_items",
  Contains => "contains",
  MinProperties => "min_properties",
  MaxProperties => "max_properties",
  MissingRequired => "missing_required",
  UnknownField => "unknown_field",
  DependentRequired => "dependent_required",
  UnionNoMatch => "union_no_match",
  InvalidDiscriminator => "invalid_discriminator",
  OneOfAmbiguous => "one_of_ambiguous",
  NotMatched => "not_matched",
  InvalidSchema => "invalid_schema",
  StepBudgetExceeded => "step_budget_exceeded",
  MaxDepthExceeded => "max_depth_exceeded",
  MaxNodesExceeded => "max_nodes_exceeded",
  UnresolvedRef => "unresolved_ref",
  Custom => "custom",
);
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaError {
  pub code: SchemaErrorCode,
  pub path: String,
  pub segments: Vec<PathSegment>,
  pub message: String,
}
impl fmt::Display for SchemaError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "{}: {}", self.path, self.message)
  }
}
impl std::error::Error for SchemaError {}
enum ErrBody {
  Msg(SchemaErrorCode, String),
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
  InvalidSchema(Span),
  InvalidIntMult(u32),
  InvalidFloatBound(u32, bool),
  InvalidFloatMult(u32),
  InvalidContains(u32),
}
impl FatalKind {
  const fn code(self) -> SchemaErrorCode {
    match self {
      Self::StepBudget => SchemaErrorCode::StepBudgetExceeded,
      Self::MaxDepth => SchemaErrorCode::MaxDepthExceeded,
      Self::MaxNodes => SchemaErrorCode::MaxNodesExceeded,
      Self::UnresolvedRef(_) => SchemaErrorCode::UnresolvedRef,
      Self::InvalidSchema(_) | Self::InvalidIntMult(_) | Self::InvalidFloatBound(..) | Self::InvalidFloatMult(_) | Self::InvalidContains(_) => SchemaErrorCode::InvalidSchema,
    }
  }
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
  segs.iter().for_each(|s| {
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
    EvalErr::Fatal(k) => SchemaError { code: k.code(), path, segments: Vec::new(), message: schema.format_fatal(k) },
    EvalErr::Mismatch(None) => SchemaError { code: SchemaErrorCode::TypeMismatch, path, segments: Vec::new(), message: String::new() },
    EvalErr::Mismatch(Some(raw)) => {
      let (mut segments, msg) = *raw;
      segments.reverse();
      push_path(&mut path, &segments);
      let (code, message) = match msg {
        ErrBody::Msg(c, m) => (c, m),
        ErrBody::Fatal(k) => (k.code(), schema.format_fatal(k)),
        ErrBody::Union(k, r, _) if r.is_empty() => (SchemaErrorCode::UnionNoMatch, format!("no union variant matched a {k}")),
        ErrBody::Union(k, r, t) => {
          let body = r.into_iter().map(|(sp, m)| if sp == "$" { m } else { format!("{path}{}: {m}", &sp[1..]) }).collect::<Vec<_>>().join("; ");
          (SchemaErrorCode::UnionNoMatch, format!("no union variant matched a {k} ({body}{})", if t > 8 { format!("; ... and {} more", t - 8) } else { String::new() }))
        }
      };
      SchemaError { code, path, segments, message }
    }
  }
}
#[inline(always)]
fn err_plain<const SILENT: bool>(code: SchemaErrorCode, msg: impl FnOnce() -> String) -> EvalErr {
  EvalErr::Mismatch((!SILENT).then(|| Box::new((Vec::new(), ErrBody::Msg(code, msg())))))
}
#[cold]
fn err_type<const SILENT: bool>(expected: &str, got: &ConfigValue) -> EvalErr {
  err_plain::<SILENT>(SchemaErrorCode::TypeMismatch, || format!("expected {expected}, got {}", got.kind()))
}
#[cold]
fn err_non_finite<const SILENT: bool>(f: f64) -> EvalErr {
  err_plain::<SILENT>(SchemaErrorCode::NonFiniteNumber, || format!("expected finite number, got {f}"))
}
#[cold]
fn err_unknown_field<const SILENT: bool>(field: &str) -> EvalErr {
  err_plain::<SILENT>(SchemaErrorCode::UnknownField, || format!("unknown field \"{field}\""))
}
#[cold]
fn err_one_of_ambiguous<const SILENT: bool>(val: &ConfigValue) -> EvalErr {
  err_plain::<SILENT>(SchemaErrorCode::OneOfAmbiguous, || format!("value matched more than one oneOf variant for a {}", val.kind()))
}
#[cfg_attr(not(debug_assertions), inline(always))]
fn check_depth(d: usize) -> Result<(), EvalErr> {
  if d >= MAX_SCHEMA_DEPTH { Err(EvalErr::Fatal(FatalKind::MaxDepth)) } else { Ok(()) }
}
#[cold]
#[inline(never)]
fn err_custom<const SILENT: bool>(mut rel_path: Vec<PathSegment>, msg: String) -> EvalErr {
  if SILENT {
    return EvalErr::Mismatch(None);
  }
  rel_path.reverse();
  EvalErr::Mismatch(Some(Box::new((rel_path, ErrBody::Msg(SchemaErrorCode::Custom, msg)))))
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
fn float_int_err(f: f64) -> Option<(SchemaErrorCode, String)> {
  match f {
    f if !f.is_finite() => Some((SchemaErrorCode::NonFiniteNumber, format!("expected finite number, got {f}"))),
    f if !(I64_MIN_F64..-I64_MIN_F64).contains(&f) => Some((SchemaErrorCode::NotInteger, format!("{f} is outside 64-bit signed integer range"))),
    f if (f as i64) as f64 != f => Some((SchemaErrorCode::NotInteger, format!("expected integer, got {f}"))),
    _ => None,
  }
}
#[cfg_attr(not(debug_assertions), inline(always))]
fn check_i64<const SILENT: bool>(val: &ConfigValue, (min, max, mult): (i64, i64, Option<i64>), ix: u32) -> Result<(), EvalErr> {
  let bnd = |v: &dyn fmt::Display, i: i64| {
    (
      if i < min { SchemaErrorCode::Minimum } else { SchemaErrorCode::Maximum },
      format!("{v} {} {}", if i < min { "is below the minimum" } else { "is above the maximum" }, if i < min { min } else { max }),
    )
  };
  let i = match *val {
    ConfigValue::Int(i) if i >= min && i <= max => i,
    ConfigValue::Float(f) if f64_as_exact_i64(f).is_some_and(|i| i >= min && i <= max) => f as i64,
    ConfigValue::Int(i) => {
      let (c, m) = bnd(&i, i);
      return Err(err_plain::<SILENT>(c, || m));
    }
    ConfigValue::Float(f) => {
      let (c, m) = float_int_err(f).unwrap_or_else(|| bnd(&f, f as i64));
      return Err(err_plain::<SILENT>(c, || m));
    }
    _ => return Err(err_type::<SILENT>("number", val)),
  };
  match mult {
    Some(s) if s <= 0 => Err(EvalErr::Fatal(FatalKind::InvalidIntMult(ix))),
    Some(s) if i % s != 0 => Err(err_plain::<SILENT>(SchemaErrorCode::MultipleOf, || format!("{i} is not a multiple of {s}"))),
    _ => Ok(()),
  }
}
trait EvalMode: Default {
  const APPLY_DEFAULTS: bool;
  const CARRY_VALUE: bool;
  const NEEDED_FLAGS: u8;
  fn from_opt(o: Option<ConfigValue>) -> Self;
  fn into_opt(self) -> Option<ConfigValue>;
}
impl EvalMode for () {
  const APPLY_DEFAULTS: bool = false;
  const CARRY_VALUE: bool = false;
  const NEEDED_FLAGS: u8 = 0;
  fn from_opt(_: Option<ConfigValue>) {}
  fn into_opt(self) -> Option<ConfigValue> {
    None
  }
}
#[derive(Default)]
struct TransformOut(Option<ConfigValue>);
impl EvalMode for TransformOut {
  const APPLY_DEFAULTS: bool = false;
  const CARRY_VALUE: bool = true;
  const NEEDED_FLAGS: u8 = FLAG_TRANSFORM;
  fn from_opt(o: Option<ConfigValue>) -> Self {
    Self(o)
  }
  fn into_opt(self) -> Option<ConfigValue> {
    self.0
  }
}
impl EvalMode for Option<ConfigValue> {
  const APPLY_DEFAULTS: bool = true;
  const CARRY_VALUE: bool = true;
  const NEEDED_FLAGS: u8 = FLAG_RESOLVE | FLAG_TRANSFORM;
  fn from_opt(o: Option<ConfigValue>) -> Self {
    o
  }
  fn into_opt(self) -> Option<ConfigValue> {
    self
  }
}
fn decimal_int_divisor(step: f64) -> Option<u64> {
  let formatted = format!("{step:e}");
  let bytes = formatted.as_bytes();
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
fn check_f64<const SILENT: bool>(val: &ConfigValue, nx: u32, (min, max, flags): (f64, f64, u8), mult_idx: u32, mult: Option<CompiledMult>) -> Result<(), EvalErr> {
  let (o_min, o_max) = match *val {
    ConfigValue::Float(f) if !f.is_finite() => return Err(err_non_finite::<SILENT>(f)),
    ConfigValue::Float(f) => (f.partial_cmp(&min), f.partial_cmp(&max)),
    ConfigValue::Int(_) if (flags & (NUM_MIN | NUM_MAX)) == 0 => (Some(Ordering::Equal), Some(Ordering::Equal)),
    ConfigValue::Int(i) if i.unsigned_abs() <= (1u64 << 53) => ((i as f64).partial_cmp(&min), (i as f64).partial_cmp(&max)),
    ConfigValue::Int(i) => (cmp_i64_f64(i, min), cmp_i64_f64(i, max)),
    _ => return Err(err_type::<SILENT>("number", val)),
  };
  for (has, ord, b, bad, excl, is_min) in
    [((flags & NUM_MIN) != 0, o_min, min, Ordering::Less, (flags & NUM_EMIN) != 0, true), ((flags & NUM_MAX) != 0, o_max, max, Ordering::Greater, (flags & NUM_EMAX) != 0, false)]
  {
    if has && !ord.is_some_and(|o| o != bad && (!excl || o != Ordering::Equal)) {
      if ord.is_none() {
        return Err(EvalErr::Fatal(FatalKind::InvalidFloatBound(nx, is_min)));
      }
      let code = if is_min { SchemaErrorCode::Minimum } else { SchemaErrorCode::Maximum };
      let msg = ["is above the maximum", "must be less than", "is below the minimum", "must be greater than"][usize::from(is_min) * 2 + usize::from(excl)];
      return Err(err_plain::<SILENT>(code, || match val {
        ConfigValue::Float(f) => format!("{f} {msg} {b}"),
        ConfigValue::Int(i) => format!("{i} {msg} {b}"),
        _ => String::new(),
      }));
    }
  }
  let Some(mult) = mult else { return Ok(()) };
  let Some(im) = mult.int_mult else { return Err(EvalErr::Fatal(FatalKind::InvalidFloatMult(mult_idx))) };
  match *val {
    ConfigValue::Int(i) if !im.matches(i) => Some(i.to_string()),
    ConfigValue::Float(f) if !mult.matches_f64(f) => Some(f.to_string()),
    _ => None,
  }
  .map_or(Ok(()), |s| Err(err_plain::<SILENT>(SchemaErrorCode::MultipleOf, || format!("{s} is not a multiple of {}", mult.step))))
}
#[cfg_attr(not(debug_assertions), inline(always))]
fn check_str<const SILENT: bool>(s: &str, min_len: usize, max_len: usize, format: Option<StringFormat>) -> Result<(), EvalErr> {
  let (blen, clen) = (s.len(), || if s.is_ascii() { s.len() } else { s.bytes().filter(|&b| (b as i8) >= -64).count() });
  if blen < min_len || (((min_len > 1 && blen < min_len.saturating_mul(4)) || blen > max_len) && !(min_len..=max_len).contains(&clen())) {
    let short = blen < min_len || clen() < min_len;
    return Err(err_plain::<SILENT>(if short { SchemaErrorCode::MinLength } else { SchemaErrorCode::MaxLength }, || {
      if short { format!("string shorter than {min_len} chars") } else { format!("string longer than {max_len} chars") }
    }));
  }
  format.filter(|&fmt| !check_format(fmt, s)).map_or(Ok(()), |fmt| Err(err_plain::<SILENT>(SchemaErrorCode::Format, || format!("string does not match format \"{}\"", fmt.as_str()))))
}
#[cfg_attr(not(debug_assertions), inline(always))]
fn check_str_affixes<const SILENT: bool>(s: &str, starts_with: Option<&str>, ends_with: Option<&str>, contains: Option<&str>) -> Result<(), EvalErr> {
  for (pat, pred, code, verb) in [
    (starts_with, (|a, b| a.starts_with(b)) as fn(&str, &str) -> bool, SchemaErrorCode::StartsWith, "start with"),
    (ends_with, (|a, b| a.ends_with(b)) as fn(&str, &str) -> bool, SchemaErrorCode::EndsWith, "end with"),
    (contains, (|a, b| a.contains(b)) as fn(&str, &str) -> bool, SchemaErrorCode::StringContains, "contain"),
  ] {
    if let Some(p) = pat
      && !pred(s, p)
    {
      return Err(err_plain::<SILENT>(code, || format!("string must {verb} {p:?}")));
    }
  }
  Ok(())
}
#[cfg_attr(not(debug_assertions), inline(always))]
fn check_len<const SILENT: bool>(len: usize, min: usize, max: usize, items: bool) -> Result<(), EvalErr> {
  if len < min {
    Err(err_plain::<SILENT>(if items { SchemaErrorCode::MinItems } else { SchemaErrorCode::MinProperties }, || format!("fewer than {min} {}", if items { "items" } else { "properties" })))
  } else if len > max {
    Err(err_plain::<SILENT>(if items { SchemaErrorCode::MaxItems } else { SchemaErrorCode::MaxProperties }, || format!("more than {max} {}", if items { "items" } else { "properties" })))
  } else {
    Ok(())
  }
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
    let (seed, cap) = (hash_seed(), slot_table_cap(arr.len()));
    let mut scratch = UNIQUE_SCRATCH.try_with(Cell::take).unwrap_or_default();
    if scratch.len() < cap {
      scratch.resize(cap, EMPTY_SLOT);
    }
    let slots = &mut scratch[..cap];
    slots.fill(EMPTY_SLOT);
    let res = (|| {
      for (i, it) in arr.iter().enumerate() {
        let h = hash_config_value_budgeted(it, item_d, seed, steps).map_err(budget_err)?;
        match try_lookup_or_empty_slice(slots, h, steps, || EvalErr::Fatal(FatalKind::StepBudget), |p, s| deep_equal_budgeted(&arr[p], it, item_d, s).map_err(budget_err))? {
          Ok(_) => return Ok(Some(i)),
          Err(pos) => set_slot_in(slots, pos, h, i),
        }
      }
      Ok(None)
    })();
    if scratch.capacity() <= MAX_UNIQUE_SCRATCH {
      _ = UNIQUE_SCRATCH.try_with(|c| c.set(scratch));
    }
    res?
  };
  dup.map_or(Ok(()), |i| Err(err_idx::<SILENT>(err_plain::<SILENT>(SchemaErrorCode::UniqueItems, || "duplicate array item".to_owned()), i)))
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
#[derive(Debug, Clone, Copy)]
struct CompiledDepReq {
  trig_field: u32,
  trig_span: Span,
  req_mask_off: u32,
  extra_reqs: Span,
}
#[derive(Debug, Clone, Copy)]
struct CompiledDepSchema {
  trig_field: u32,
  trig_span: Span,
  sub_node: u32,
}
#[derive(Debug, Clone)]
struct CompiledUnionTag {
  field: Span,
  hash: u64,
  tags: CompiledStrSet,
  field_indices: u32,
}
type DetectedTag<'a> = (&'a str, u64, Vec<&'a str>, Option<(u64, SlotTable)>);
#[cfg_attr(not(debug_assertions), inline(always))]
fn find_span<T>(lookup: Option<&(u64, SlotTable)>, bytes: &[u8], items: &[T], span: impl Fn(&T) -> Span, key: &str) -> Option<usize> {
  lookup.map_or_else(|| items.iter().position(|x| eq_span(bytes, span(x), key.as_bytes())), |(s, t)| t.get_hashed(hash_str_with_seed(key, *s), |i| eq_span(bytes, span(&items[i]), key.as_bytes())))
}
#[derive(Debug, Clone, Copy)]
enum CompiledNode {
  Null,
  Any,
  Never,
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
  InvalidSchema(Span),
  Not(u32),
  Refine(u32),
  Fallback(u32),
  Coerce(u32),
  Pipe(u32),
  Limit(bool),
}
const _: () = assert!(size_of::<CompiledNode>() <= 16);
#[derive(Debug, Clone, Copy)]
struct CompiledRefine {
  inner: u32,
  funcs: Span,
}
#[derive(Clone)]
struct RefineHook(SchemaHook);
impl fmt::Debug for RefineHook {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("RefineHook(..)")
  }
}
#[derive(Debug, Clone)]
struct CompiledStrRule {
  min_len: usize,
  max_len: usize,
  format: Option<StringFormat>,
  one_of: Option<CompiledStrSet>,
  starts_with: Option<Span>,
  ends_with: Option<Span>,
  contains: Option<Span>,
  trim: bool,
  case: Option<StringCase>,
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
  discriminated: bool,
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
#[derive(Debug, Clone)]
struct CompiledDefault {
  node: u32,
  raw: ConfigValue,
  cached: Option<ConfigValue>,
  cache_until: u8,
}
#[derive(Debug, Clone, Default)]
pub struct CompiledSchema {
  nodes: Vec<CompiledNode>,
  node_flags: Vec<u8>,
  numbers: Vec<CompiledNumber>,
  mults: Vec<CompiledMult>,
  integers: Vec<(i64, i64, Option<i64>)>,
  objects: Vec<CompiledObject>,
  obj_lookups: Vec<(u64, SlotTable)>,
  bitmasks: Vec<u64>,
  fields: Vec<CompiledField>,
  defaults: Vec<CompiledDefault>,
  unions: Vec<CompiledUnion>,
  union_tags: Vec<CompiledUnionTag>,
  tag_field_indices: Vec<u32>,
  variants: Vec<(u32, u8)>,
  str_enums: Vec<CompiledStrSet>,
  str_rules: Vec<CompiledStrRule>,
  vals: Vec<ConfigValue>,
  enums: Vec<CompiledEnum>,
  tuples: Vec<CompiledTuple>,
  strings: String,
  str_spans: Vec<Span>,
  dep_reqs: Vec<CompiledDepReq>,
  dep_schemas: Vec<CompiledDepSchema>,
  conditionals: Vec<(u32, u32, u32)>,
  tuple_contains: Vec<(u32, usize, usize)>,
  refines: Vec<CompiledRefine>,
  refine_fns: Vec<RefineHook>,
  pipes: Vec<(u32, u32)>,
  fallbacks: Vec<(u32, ConfigValue)>,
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
      FatalKind::InvalidSchema(sp) => self.str_at(sp).to_owned(),
      FatalKind::InvalidIntMult(ix) => format!("invalid multipleOf {}: expected positive integer", self.integers[ix as usize].2.unwrap_or(0)),
      FatalKind::InvalidFloatBound(nx, is_min) => {
        let num = self.numbers[nx as usize];
        format!("invalid {} bound {}", if is_min { "minimum" } else { "maximum" }, if is_min { num.min } else { num.max })
      }
      FatalKind::InvalidFloatMult(mx) => format!("invalid multipleOf {}: expected positive finite number", self.mults[mx as usize].step),
      FatalKind::InvalidContains(cx) => {
        let (_, min, max) = self.tuple_contains[cx as usize];
        format!("unsatisfiable contains bounds (minContains {min} > maxContains {max})")
      }
    }
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn obj_lookup(&self, obj: &CompiledObject) -> Option<&(u64, SlotTable)> {
    (obj.lookup != NO_IDX).then(|| &self.obj_lookups[obj.lookup as usize])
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
  #[cold]
  fn format_tag_list(&self, set: &CompiledStrSet) -> String {
    let mut out = String::new();
    for (i, &sp) in self.span_slice(set.0).iter().enumerate() {
      if i > 0 {
        out.push_str(", ");
      }
      out.push('"');
      out.push_str(self.str_at(sp));
      out.push('"');
    }
    out
  }
  #[inline]
  pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> {
    self.eval_val::<false>(0, value, 0, &mut { MAX_EVAL_STEPS }).map_err(|e| into_schema_error(self, e))
  }
  #[inline(always)]
  fn resolve_opt(&self, value: &ConfigValue) -> Result<Option<ConfigValue>, SchemaError> {
    if self.node_flags[0] == 0 {
      self.validate(value).map(|()| None)
    } else {
      self.eval_node::<false, Option<ConfigValue>>(0, value, 0, &mut { MAX_EVAL_STEPS }).map_err(|e| into_schema_error(self, e))
    }
  }
  #[inline]
  pub fn resolve_cow<'a>(&self, value: &'a ConfigValue) -> Result<Cow<'a, ConfigValue>, SchemaError> {
    self.resolve_opt(value).map(|o| o.map_or(Cow::Borrowed(value), Cow::Owned))
  }
  #[inline]
  pub fn resolve_owned(&self, mut value: ConfigValue) -> Result<ConfigValue, SchemaError> {
    if self.node_flags[0] == 0 {
      self.validate(&value).map(|()| value)
    } else {
      self.eval_node_owned(0, &mut value, 0, &mut { MAX_EVAL_STEPS }).map(|()| value).map_err(|e| into_schema_error(self, e))
    }
  }
  #[inline]
  pub fn resolve(&self, value: &ConfigValue) -> Result<ConfigValue, SchemaError> {
    self.resolve_cow(value).map(Cow::into_owned)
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
  pub fn resolve_cow<'a>(&self, value: &'a ConfigValue) -> Result<Cow<'a, ConfigValue>, SchemaError> {
    self.compiled().resolve_cow(value)
  }
  #[inline]
  pub fn resolve_owned(&self, value: ConfigValue) -> Result<ConfigValue, SchemaError> {
    self.compiled().resolve_owned(value)
  }
  #[inline]
  pub fn resolve(&self, value: &ConfigValue) -> Result<ConfigValue, SchemaError> {
    self.compiled().resolve(value)
  }
}
