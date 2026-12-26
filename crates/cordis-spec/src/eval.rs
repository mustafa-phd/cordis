use crate::format::check_format;
use crate::schema::{Field, MAX_SCHEMA_DEPTH, ObjectAdditional, SchemaType, StringFormat, TupleRest};
use crate::value::{
  ConfigObject, ConfigValue, I64_MIN_F64, SlotTable, SmallStrTable, cmp_i64_f64, deep_equal, f64_as_exact_i64, hash_config_value, hash_seed, hash_str_with_seed, key_fp, swar_match_mask,
};
use serde::{Deserialize, Serialize};
use std::{
  borrow::Cow,
  cell::RefCell,
  cmp::Ordering,
  collections::BTreeMap,
  fmt::{self, Write as _},
  ops::ControlFlow,
};

const MAX_UNION_REASONS: usize = 8;
const ONE_OF_INDEX_THRESHOLD: usize = 8;
const OBJECT_FIELD_HASH_THRESHOLD: usize = 8;
const UNIQUE_LINEAR_THRESHOLD: usize = 8;
const ARRAY_COMPILE_THRESHOLD: usize = 16;
const AST_CACHE_SLOTS: usize = 8;
const INLINE_MASKS: usize = 16;
const NO_UNIQUE: u32 = u32::MAX;
const ADDL_CLOSED: u32 = u32::MAX;
const ADDL_OPEN: u32 = u32::MAX - 1;
const NUM_INTEGER: u8 = 1;
pub(super) const NUM_HAS_MIN: u8 = 2;
pub(super) const NUM_HAS_MAX: u8 = 4;
pub(super) const NUM_EXCL_MIN: u8 = 8;
pub(super) const NUM_EXCL_MAX: u8 = 16;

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

#[cold]
#[inline(never)]
fn depth_err() -> String {
  format!("schema validation nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})")
}

#[derive(Clone, Copy)]
pub(super) enum PathPart<'a> {
  Field(&'a str),
  Index(usize),
}
pub(super) fn format_json_path<'a>(segs: impl IntoIterator<Item = PathPart<'a>>) -> String {
  let mut path = String::from("$");
  for s in segs {
    let _ = match s {
      PathPart::Field(k) => write!(path, ".{k}"),
      PathPart::Index(i) => write!(path, "[{i}]"),
    };
  }
  path
}

enum Seg<'a> {
  Field(&'a str),
  OwnedField(String),
  Index(usize),
}
impl Seg<'_> {
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn as_part(&self) -> PathPart<'_> {
    match self {
      Self::Field(k) => PathPart::Field(k),
      Self::OwnedField(k) => PathPart::Field(k.as_str()),
      Self::Index(i) => PathPart::Index(*i),
    }
  }
}
enum ErrorMsg {
  Plain(String),
  Union { kind: &'static str, reasons: Vec<(String, String)>, total: usize },
}
struct RawError<'a> {
  rev_segs: Vec<Seg<'a>>,
  msg: ErrorMsg,
}
impl<'a> RawError<'a> {
  #[cold]
  #[inline(never)]
  fn boxed(message: String) -> Box<Self> {
    Box::new(Self { rev_segs: Vec::new(), msg: ErrorMsg::Plain(message) })
  }
  #[cold]
  #[inline(never)]
  fn at(seg: Seg<'a>, message: String) -> Box<Self> {
    Box::new(Self { rev_segs: vec![seg], msg: ErrorMsg::Plain(message) })
  }
  #[cold]
  #[inline(never)]
  fn into_owned_segs(self) -> Box<RawError<'static>> {
    let rev_segs = self.rev_segs.into_iter().map(|s| match s {
      Seg::Field(k) => Seg::OwnedField(k.to_owned()),
      Seg::OwnedField(k) => Seg::OwnedField(k),
      Seg::Index(i) => Seg::Index(i),
    });
    Box::new(RawError { rev_segs: rev_segs.collect(), msg: self.msg })
  }
  #[cold]
  #[inline(never)]
  fn into_schema_error(self) -> SchemaError {
    let path = format_json_path(self.rev_segs.iter().rev().map(Seg::as_part));
    let message = match self.msg {
      ErrorMsg::Plain(m) => m,
      ErrorMsg::Union { kind, reasons, .. } if reasons.is_empty() => format!("no union variant matched a {kind}"),
      ErrorMsg::Union { kind, reasons, total } => {
        let fmt: Vec<String> = reasons.into_iter().map(|(sp, m)| if sp == "$" { m } else { format!("{path}{}: {m}", &sp[1..]) }).collect();
        let extra = if total > MAX_UNION_REASONS { format!("; ... and {} more", total - MAX_UNION_REASONS) } else { String::new() };
        format!("no union variant matched a {kind} ({}{extra})", fmt.join("; "))
      }
    };
    SchemaError { path, message }
  }
}

trait EvalMode<'a>: Sized {
  type Err;
  const SILENT: bool;
  fn err_raw(raw: impl FnOnce() -> Box<RawError<'a>>) -> Self::Err;
  fn push_seg(err: Self::Err, seg: Seg<'a>) -> Self::Err;
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn err_plain(msg: impl FnOnce() -> String) -> Self::Err {
    Self::err_raw(|| RawError::boxed(msg()))
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn err_at(seg: Seg<'a>, msg: impl FnOnce() -> String) -> Self::Err {
    Self::err_raw(|| RawError::at(seg, msg()))
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn err_union(kind: &'static str, reasons: Vec<(String, String)>, total: usize) -> Self::Err {
    Self::err_raw(|| Box::new(RawError { rev_segs: Vec::new(), msg: ErrorMsg::Union { kind, reasons, total } }))
  }
}
struct Detailed;
impl<'a> EvalMode<'a> for Detailed {
  type Err = Box<RawError<'a>>;
  const SILENT: bool = false;
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn err_raw(raw: impl FnOnce() -> Box<RawError<'a>>) -> Self::Err {
    raw()
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn push_seg(mut err: Self::Err, seg: Seg<'a>) -> Self::Err {
    err.rev_segs.push(seg);
    err
  }
}
struct Silent;
impl<'a> EvalMode<'a> for Silent {
  type Err = ();
  const SILENT: bool = true;
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn err_raw(_: impl FnOnce() -> Box<RawError<'a>>) {}
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn push_seg(_: (), _: Seg<'a>) {}
}

#[cfg_attr(not(debug_assertions), inline(always))]
fn first_unset_word<const EXCL_DEF: bool>(req: u64, def: u64, seen: u64, base: usize) -> Option<usize> {
  let m = (if EXCL_DEF { req & !def } else { req }) & !seen;
  (m != 0).then(|| base + m.trailing_zeros() as usize)
}
#[cfg_attr(not(debug_assertions), inline(always))]
fn bit_scan<E>(mut rem: u64, base: usize, mut f: impl FnMut(usize) -> Result<(), E>) -> Result<(), E> {
  while rem != 0 {
    f(base + rem.trailing_zeros() as usize)?;
    rem &= rem - 1;
  }
  Ok(())
}

trait FieldBitSet {
  fn set(&mut self, i: usize);
  fn first_unset<const EXCL_DEF: bool>(&self, obj: &CompiledObject) -> Option<usize>;
  fn for_each_unset_def<E>(&self, obj: &CompiledObject, f: impl FnMut(usize) -> Result<(), E>) -> Result<(), E>;
}
struct InlineBits(u64);
impl FieldBitSet for InlineBits {
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn set(&mut self, i: usize) {
    self.0 |= 1u64 << i;
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn first_unset<const EXCL_DEF: bool>(&self, obj: &CompiledObject) -> Option<usize> {
    first_unset_word::<EXCL_DEF>(obj.req_inline, obj.def_inline, self.0, 0)
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn for_each_unset_def<E>(&self, obj: &CompiledObject, f: impl FnMut(usize) -> Result<(), E>) -> Result<(), E> {
    bit_scan(obj.def_inline & !self.0, 0, f)
  }
}
struct SliceBits<T>(T);
impl<T: AsRef<[u64]> + AsMut<[u64]>> FieldBitSet for SliceBits<T> {
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn set(&mut self, i: usize) {
    self.0.as_mut()[i >> 6] |= 1u64 << (i & 63);
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn first_unset<const EXCL_DEF: bool>(&self, obj: &CompiledObject) -> Option<usize> {
    let w = obj.wide_masks.as_ref()?;
    w.0.iter().zip(&w.1).zip(self.0.as_ref()).enumerate().find_map(|(wi, ((&r, &d), &s))| first_unset_word::<EXCL_DEF>(r, d, s, wi << 6))
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn for_each_unset_def<E>(&self, obj: &CompiledObject, mut f: impl FnMut(usize) -> Result<(), E>) -> Result<(), E> {
    let Some(w) = &obj.wide_masks else { return Ok(()) };
    for (wi, (&d, &s)) in w.1.iter().zip(self.0.as_ref()).enumerate() {
      bit_scan(d & !s, wi << 6, &mut f)?;
    }
    Ok(())
  }
}

// ---------- Value Kind & Primitive Checkers ----------

#[cfg_attr(not(debug_assertions), inline(always))]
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
#[cfg_attr(not(debug_assertions), inline(always))]
fn val_bit(v: &ConfigValue) -> u8 {
  1u8 << val_kind_idx(v)
}

#[cfg_attr(not(debug_assertions), inline(always))]
pub(super) fn fold_i64_bounds(min: Option<i64>, max: Option<i64>, excl_min: Option<i64>, excl_max: Option<i64>) -> (i64, i64) {
  let lo = match excl_min {
    Some(i64::MAX) => return (1, 0),
    Some(e) => min.unwrap_or(i64::MIN).max(e + 1),
    None => min.unwrap_or(i64::MIN),
  };
  let hi = match excl_max {
    Some(i64::MIN) => return (1, 0),
    Some(e) => max.unwrap_or(i64::MAX).min(e - 1),
    None => max.unwrap_or(i64::MAX),
  };
  (lo, hi)
}
#[cfg_attr(not(debug_assertions), inline(always))]
pub(super) fn fold_f64_bounds(min: Option<f64>, max: Option<f64>, integer: bool, excl_min: Option<f64>, excl_max: Option<f64>) -> (f64, f64, u8) {
  let pick = |incl: Option<f64>, excl: Option<f64>, hb: u8, eb: u8, is_min: bool| match (incl, excl) {
    (Some(a), Some(_)) if a.is_nan() => (a, hb),
    (Some(a), Some(b)) if b.is_nan() || (if is_min { b >= a } else { b <= a }) => (b, hb | eb),
    (Some(a), _) => (a, hb),
    (None, Some(b)) => (b, hb | eb),
    (None, None) => (0.0, 0),
  };
  let ((lo, fl), (hi, fh)) = (pick(min, excl_min, NUM_HAS_MIN, NUM_EXCL_MIN, true), pick(max, excl_max, NUM_HAS_MAX, NUM_EXCL_MAX, false));
  (lo, hi, u8::from(integer) | fl | fh)
}

#[cfg_attr(not(debug_assertions), inline(always))]
fn check_i64_ok(val: &ConfigValue, min: i64, max: i64) -> bool {
  match *val {
    ConfigValue::Int(i) => i >= min && i <= max,
    ConfigValue::Float(f) => f64_as_exact_i64(f).is_some_and(|i| i >= min && i <= max),
    _ => false,
  }
}
#[cfg_attr(not(debug_assertions), inline(always))]
fn check_i64_multiple_of<'a, M: EvalMode<'a>>(val: &ConfigValue, step: i64) -> Result<(), M::Err> {
  if step <= 0 {
    return Err(M::err_plain(|| format!("invalid multipleOf {step}: expected positive integer")));
  }
  let i = match *val {
    ConfigValue::Int(i) => i,
    ConfigValue::Float(f) => f as i64,
    _ => return Ok(()),
  };
  if i % step != 0 {
    return Err(M::err_plain(|| format!("{i} is not a multiple of {step}")));
  }
  Ok(())
}
#[inline]
fn check_f64_multiple_of<'a, M: EvalMode<'a>>(val: &ConfigValue, step: f64) -> Result<(), M::Err> {
  if !step.is_finite() || step <= 0.0 {
    return Err(M::err_plain(|| format!("invalid multipleOf {step}: expected positive finite number")));
  }
  let (f, ok) = match *val {
    ConfigValue::Int(i) => {
      if let Some(si) = f64_as_exact_i64(step) {
        if i % si == 0 {
          return Ok(());
        }
        return Err(M::err_plain(|| format!("{i} is not a multiple of {step}")));
      }
      let f = i as f64;
      (f, is_f64_multiple(f, step))
    }
    ConfigValue::Float(f) if f.is_finite() => (f, is_f64_multiple(f, step)),
    _ => return Ok(()),
  };
  if !ok {
    return Err(M::err_plain(|| format!("{f} is not a multiple of {step}")));
  }
  Ok(())
}
#[cfg_attr(not(debug_assertions), inline(always))]
fn is_f64_multiple(f: f64, step: f64) -> bool {
  if f == 0.0 {
    return true;
  }
  let q = f / step;
  if !q.is_finite() {
    return (f % step) == 0.0;
  }
  let diff = (f - q.round() * step).abs();
  let tol = (8.0 * f64::EPSILON * f.abs().max(step)).min(step * 0.25);
  diff <= tol
}
#[cold]
#[inline(never)]
fn check_i64_at<'a>(val: &ConfigValue, min: i64, max: i64, idx: usize) -> Box<RawError<'a>> {
  let mut e = check_i64_err(val, min, max);
  e.rev_segs.push(Seg::Index(idx));
  e
}
#[cold]
#[inline(never)]
fn check_i64_err<'a>(val: &ConfigValue, min: i64, max: i64) -> Box<RawError<'a>> {
  match *val {
    ConfigValue::Int(i) => RawError::boxed(if i < min { format!("{i} is below the minimum {min}") } else { format!("{i} is above the maximum {max}") }),
    ConfigValue::Float(f) if !f.is_finite() => RawError::boxed(format!("expected finite number, got {f}")),
    ConfigValue::Float(f) if !(I64_MIN_F64..-I64_MIN_F64).contains(&f) => RawError::boxed(format!("{f} is outside 64-bit signed integer range")),
    ConfigValue::Float(f) if (f as i64) as f64 != f => RawError::boxed(format!("expected integer, got {f}")),
    ConfigValue::Float(f) => RawError::boxed(if (f as i64) < min { format!("{f} is below the minimum {min}") } else { format!("{f} is above the maximum {max}") }),
    _ => RawError::boxed(format!("expected number, got {}", val.kind())),
  }
}

#[inline(never)]
fn all_ints_in_range(arr: &[ConfigValue], min: i64, max: i64) -> bool {
  let check_all = |ok: &dyn Fn(&ConfigValue) -> bool| {
    let (chunks, rem) = arr.as_chunks::<8>();
    chunks.iter().all(|c| ok(&c[0]) & ok(&c[1]) & ok(&c[2]) & ok(&c[3]) & ok(&c[4]) & ok(&c[5]) & ok(&c[6]) & ok(&c[7])) && rem.iter().all(ok)
  };
  if min == 0 {
    let hi = max as u64;
    return check_all(&|v| matches!(*v, ConfigValue::Int(n) if (n as u64) <= hi));
  }
  let (lo, span) = (min as u64, (max as u64).wrapping_sub(min as u64));
  check_all(&|v| matches!(*v, ConfigValue::Int(n) if (n as u64).wrapping_sub(lo) <= span))
}

#[cold]
#[inline(never)]
fn validate_int_slice_slow<'a, M: EvalMode<'a>>(arr: &'a [ConfigValue], min: i64, max: i64, base_idx: usize) -> Result<(), M::Err> {
  for (i, item) in arr.iter().enumerate() {
    if !check_i64_ok(item, min, max) {
      return Err(M::err_raw(|| check_i64_at(item, min, max, base_idx + i)));
    }
  }
  Ok(())
}

#[cfg_attr(not(debug_assertions), inline(always))]
fn validate_int_slice<'a, M: EvalMode<'a>>(arr: &'a [ConfigValue], min: i64, max: i64, base_idx: usize) -> Result<(), M::Err> {
  if min <= max && all_ints_in_range(arr, min, max) {
    return Ok(());
  }
  validate_int_slice_slow::<M>(arr, min, max, base_idx)
}

#[cfg_attr(not(debug_assertions), inline(always))]
fn check_f64_ok(val: &ConfigValue, min: f64, max: f64, flags: u8) -> bool {
  let check_f = |f: f64| {
    ((flags & NUM_HAS_MIN) == 0 || if (flags & NUM_EXCL_MIN) != 0 { f > min } else { f >= min }) && ((flags & NUM_HAS_MAX) == 0 || if (flags & NUM_EXCL_MAX) != 0 { f < max } else { f <= max })
  };
  match *val {
    ConfigValue::Int(_) if (flags & (NUM_HAS_MIN | NUM_HAS_MAX)) == 0 => true,
    ConfigValue::Int(i) if i.unsigned_abs() <= (1u64 << 53) => check_f(i as f64),
    ConfigValue::Int(i) => {
      ((flags & NUM_HAS_MIN) == 0 || matches!(cmp_i64_f64(i, min), Some(Ordering::Greater)) || ((flags & NUM_EXCL_MIN) == 0 && cmp_i64_f64(i, min) == Some(Ordering::Equal)))
        && ((flags & NUM_HAS_MAX) == 0 || matches!(cmp_i64_f64(i, max), Some(Ordering::Less)) || ((flags & NUM_EXCL_MAX) == 0 && cmp_i64_f64(i, max) == Some(Ordering::Equal)))
    }
    ConfigValue::Float(f) => f.is_finite() && ((flags & NUM_INTEGER) == 0 || f64_as_exact_i64(f).is_some()) && check_f(f),
    _ => false,
  }
}
#[cold]
#[inline(never)]
fn check_f64_err<'a>(val: &ConfigValue, min: f64, max: f64, flags: u8) -> Box<RawError<'a>> {
  let (fv, o_min, o_max) = match *val {
    ConfigValue::Float(f) if !f.is_finite() => return RawError::boxed(format!("expected finite number, got {f}")),
    ConfigValue::Float(f) if (flags & NUM_INTEGER) != 0 && !(I64_MIN_F64..-I64_MIN_F64).contains(&f) => return RawError::boxed(format!("{f} is outside 64-bit signed integer range")),
    ConfigValue::Float(f) if (flags & NUM_INTEGER) != 0 && (f as i64) as f64 != f => return RawError::boxed(format!("expected integer, got {f}")),
    ConfigValue::Float(f) => (f.to_string(), f.partial_cmp(&min), f.partial_cmp(&max)),
    ConfigValue::Int(i) => (i.to_string(), cmp_i64_f64(i, min), cmp_i64_f64(i, max)),
    _ => return RawError::boxed(format!("expected number, got {}", val.kind())),
  };
  for (has, ord, b, bad, excl, is_min) in
    [((flags & NUM_HAS_MIN) != 0, o_min, min, Ordering::Less, (flags & NUM_EXCL_MIN) != 0, true), ((flags & NUM_HAS_MAX) != 0, o_max, max, Ordering::Greater, (flags & NUM_EXCL_MAX) != 0, false)]
  {
    if !has {
      continue;
    }
    match ord {
      None => return RawError::boxed(format!("invalid {} bound {b}", if is_min { "minimum" } else { "maximum" })),
      Some(o) if o == bad || (excl && o == Ordering::Equal) => {
        return RawError::boxed(match (is_min, excl) {
          (true, true) => format!("{fv} must be greater than {b}"),
          (true, false) => format!("{fv} is below the minimum {b}"),
          (false, true) => format!("{fv} must be less than {b}"),
          (false, false) => format!("{fv} is above the maximum {b}"),
        });
      }
      _ => {}
    }
  }
  RawError::boxed(format!("expected number, got {}", val.kind()))
}

#[cfg_attr(not(debug_assertions), inline(always))]
fn check_i64<'a, M: EvalMode<'a>>(val: &ConfigValue, min: i64, max: i64, mult: Option<i64>) -> Result<(), M::Err> {
  if !check_i64_ok(val, min, max) {
    return Err(M::err_raw(|| check_i64_err(val, min, max)));
  }
  match mult {
    Some(step) => check_i64_multiple_of::<M>(val, step),
    None => Ok(()),
  }
}
#[cfg_attr(not(debug_assertions), inline(always))]
fn check_f64<'a, M: EvalMode<'a>>(val: &ConfigValue, min: f64, max: f64, flags: u8, mult: Option<f64>) -> Result<(), M::Err> {
  if !check_f64_ok(val, min, max, flags) {
    return Err(M::err_raw(|| check_f64_err(val, min, max, flags)));
  }
  match mult {
    Some(step) => check_f64_multiple_of::<M>(val, step),
    None => Ok(()),
  }
}

#[cfg_attr(not(debug_assertions), inline(always))]
fn check_str<'a, M: EvalMode<'a>>(s: &str, min_len: usize, max_len: usize, format: Option<StringFormat>) -> Result<(), M::Err> {
  let blen = s.len();
  let len_ok = blen >= min_len
    && (!(blen < min_len.saturating_mul(4) || blen > max_len) || {
      let clen = if s.is_ascii() { blen } else { s.bytes().filter(|&b| (b as i8) >= -64).count() };
      clen >= min_len && clen <= max_len
    });
  if !len_ok {
    return Err(M::err_raw(|| check_str_len_err(s, min_len, max_len)));
  }
  if let Some(fmt) = format
    && !check_format(fmt, s)
  {
    return Err(M::err_plain(|| format!("string does not match format \"{}\"", fmt.as_str())));
  }
  Ok(())
}
#[cold]
#[inline(never)]
fn check_str_len_err<'a>(s: &str, min_len: usize, max_len: usize) -> Box<RawError<'a>> {
  let clen = if s.is_ascii() || s.len() < min_len { s.len() } else { s.bytes().filter(|&b| (b as i8) >= -64).count() };
  RawError::boxed(if clen < min_len { format!("string shorter than {min_len} chars") } else { format!("string longer than {max_len} chars") })
}

#[cfg_attr(not(debug_assertions), inline(always))]
fn check_arr_len<'a, M: EvalMode<'a>>(len: usize, min: usize, max: usize) -> Result<(), M::Err> {
  if len < min {
    return Err(M::err_plain(|| format!("fewer than {min} items")));
  }
  if len > max {
    return Err(M::err_plain(|| format!("more than {max} items")));
  }
  Ok(())
}

#[cfg_attr(not(debug_assertions), inline(always))]
fn check_obj_props<'a, M: EvalMode<'a>>(len: usize, min: usize, max: usize) -> Result<(), M::Err> {
  if len < min {
    return Err(M::err_plain(|| format!("fewer than {min} properties")));
  }
  if len > max {
    return Err(M::err_plain(|| format!("more than {max} properties")));
  }
  Ok(())
}

fn find_duplicate_idx(arr: &[ConfigValue]) -> Option<usize> {
  if arr.len() <= UNIQUE_LINEAR_THRESHOLD {
    return (1..arr.len()).find(|&i| arr[..i].iter().any(|prev| deep_equal(prev, &arr[i])));
  }
  let mut table = SlotTable::with_capacity(arr.len());
  for (i, item) in arr.iter().enumerate() {
    let h = hash_config_value(item);
    match table.lookup_or_empty(h, |prev| deep_equal(&arr[prev], item)) {
      Ok(_) => return Some(i),
      Err(pos) => table.set_slot(pos, h, i),
    }
  }
  None
}

#[cfg_attr(not(debug_assertions), inline(always))]
fn check_unique<'a, M: EvalMode<'a>>(unique_items: bool, arr: &[ConfigValue]) -> Result<(), M::Err> {
  if unique_items && let Some(dup_idx) = find_duplicate_idx(arr) {
    return Err(M::err_at(Seg::Index(dup_idx), || "duplicate array item".to_owned()));
  }
  Ok(())
}

#[cfg_attr(not(debug_assertions), inline(always))]
fn cow_into_owned(c: Cow<'_, ConfigValue>) -> Option<ConfigValue> {
  match c {
    Cow::Owned(v) => Some(v),
    Cow::Borrowed(_) => None,
  }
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
fn clone_entries<'a>(out: &'a mut Option<Vec<(String, ConfigValue)>>, entries: &ConfigObject, cap: usize) -> &'a mut Vec<(String, ConfigValue)> {
  out.get_or_insert_with(|| {
    let mut v = Vec::with_capacity(cap);
    v.extend_from_slice(entries.as_slice());
    v
  })
}

#[derive(Debug, Clone)]
enum Masks {
  Inline([u8; INLINE_MASKS]),
  Heap(Vec<u8>),
}
impl Masks {
  fn from_variants(variants: &[SchemaType]) -> (u8, [u32; 6], Self) {
    let (mut all, mut twice) = (0u8, 0u8);
    let mut masks = if variants.len() <= INLINE_MASKS { Self::Inline([0u8; INLINE_MASKS]) } else { Self::Heap(vec![0u8; variants.len()]) };
    let dst = match &mut masks {
      Self::Inline(a) => &mut a[..variants.len()],
      Self::Heap(v) => v.as_mut_slice(),
    };
    for (slot, v) in dst.iter_mut().zip(variants) {
      *slot = compute_kind_mask(v, 0);
      twice |= all & *slot;
      all |= *slot;
    }
    let (mut unique, mut u_mask) = ([NO_UNIQUE; 6], all & !twice);
    while u_mask != 0 {
      let k = u_mask.trailing_zeros() as usize;
      u_mask &= u_mask - 1;
      if let Some(i) = (0..variants.len()).find(|&i| (masks.get(i) & (1u8 << k)) != 0) {
        unique[k] = i as u32;
      }
    }
    (all, unique, masks)
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn get(&self, idx: usize) -> u8 {
    match self {
      Self::Inline(a) => a[idx],
      Self::Heap(v) => v[idx],
    }
  }
}

#[inline]
fn extract_string_tag(field: &Field) -> Option<&str> {
  match &field.schema {
    SchemaType::String { one_of: Some(vals), .. } if field.required && field.default.is_none() && vals.len() == 1 => Some(&vals[0]),
    _ => None,
  }
}

struct DetectedTag<'a> {
  field: &'a str,
  hash: u64,
  seed: u64,
  tags: Vec<&'a str>,
  table: Option<SlotTable>,
}

fn detect_tag(variants: &[SchemaType]) -> Option<DetectedTag<'_>> {
  let SchemaType::Object { fields: first, .. } = (variants.len() >= 2).then(|| variants.first()).flatten()? else { return None };
  let seed = hash_seed();
  'cand: for (k, f) in first {
    if extract_string_tag(f).is_none() {
      continue;
    }
    let mut seen = SmallStrTable::with_capacity_and_seed(variants.len(), seed);
    for var in variants {
      let SchemaType::Object { fields, .. } = var else { return None };
      let Some(tag) = fields.get(k).and_then(extract_string_tag) else { continue 'cand };
      if !seen.insert_if_absent(tag, ()) {
        continue 'cand;
      }
    }
    let tags = seen.entries.into_iter().map(|(t, ())| t).collect();
    return Some(DetectedTag { field: k.as_str(), hash: hash_str_with_seed(k, seed), seed, tags, table: seen.table });
  }
  None
}

#[cfg(feature = "json-schema-import")]
pub(super) fn can_match_null(s: &SchemaType) -> bool {
  (compute_kind_mask(s, 0) & 1) != 0
}
fn compute_kind_mask(s: &SchemaType, d: usize) -> u8 {
  if d >= MAX_SCHEMA_DEPTH {
    return 63;
  }
  match s {
    SchemaType::Boolean => 2,
    SchemaType::Number { .. } | SchemaType::Integer { .. } => 4,
    SchemaType::String { .. } => 8,
    SchemaType::Array { .. } | SchemaType::Tuple { .. } => 16,
    SchemaType::Object { .. } | SchemaType::Map { .. } => 32,
    SchemaType::Optional { inner } => 1 | compute_kind_mask(inner, d + 1),
    SchemaType::Union { variants } | SchemaType::OneOf { variants } => variants.iter().fold(0u8, |acc, v| acc | compute_kind_mask(v, d + 1)),
    SchemaType::AllOf { variants } => variants.iter().fold(63u8, |acc, v| acc & compute_kind_mask(v, d + 1)),
  }
}

type Span = (u32, u32);

#[cfg_attr(not(debug_assertions), inline(always))]
fn eq_span(bytes: &[u8], (start, len): Span, key: &[u8]) -> bool {
  len as usize == key.len() && bytes.get(start as usize..start as usize + key.len()) == Some(key)
}
#[cfg_attr(not(debug_assertions), inline(always))]
fn slice_str(strings: &str, (start, len): Span) -> &str {
  &strings[start as usize..(start + len) as usize]
}

#[derive(Debug, Clone)]
struct CompiledStrSet {
  spans: Span,
  seed: u64,
  table: Option<SlotTable>,
}
impl CompiledStrSet {
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn find(&self, bytes: &[u8], spans: &[Span], key: &str) -> Option<usize> {
    let (kb, s) = (key.as_bytes(), &spans[self.spans.0 as usize..(self.spans.0 + self.spans.1) as usize]);
    match &self.table {
      None => s.iter().position(|&sp| eq_span(bytes, sp, kb)),
      Some(t) => t.get_hashed(hash_str_with_seed(key, self.seed), |i| eq_span(bytes, s[i], kb)),
    }
  }
}

#[derive(Debug, Clone)]
struct CompiledOneOf {
  min_len: usize,
  max_len: usize,
  format: Option<StringFormat>,
  has_str_checks: bool,
  set: CompiledStrSet,
}
impl CompiledOneOf {
  #[cold]
  fn format_values(&self, strings: &str, spans: &[Span]) -> String {
    let vals: Vec<&str> = spans[self.set.spans.0 as usize..(self.set.spans.0 + self.set.spans.1) as usize].iter().map(|&sp| slice_str(strings, sp)).collect();
    format!("value must be one of {vals:?}")
  }
}

#[derive(Debug, Clone)]
struct CompiledTag {
  field: Span,
  hash: u64,
  set: CompiledStrSet,
}
#[derive(Debug, Clone)]
struct CompiledUnion {
  variants: Span,
  all_mask: u8,
  unique_by_kind: [u32; 6],
  masks: Masks,
  tag: Option<CompiledTag>,
}
#[derive(Debug, Clone, Copy)]
struct CompiledArray {
  items: u32,
  min_items: usize,
  max_items: usize,
  unique_items: bool,
}
#[derive(Debug, Clone, Copy)]
struct CompiledTuple {
  prefix: Span,
  rest: u32,
  min_items: usize,
  max_items: usize,
  unique_items: bool,
}
#[derive(Debug, Clone, Copy)]
struct CompiledField {
  name: Span,
  node: u32,
  default_idx: u32,
}
#[derive(Debug, Clone)]
struct CompiledDefault {
  node: u32,
  value: ConfigValue,
  depth: u8,
  pre_resolved: bool,
}
#[derive(Debug, Clone, Copy)]
struct CompiledNumberEx {
  min: f64,
  max: f64,
  flags: u8,
  multiple_of: f64,
}
#[derive(Debug, Clone, Copy)]
struct CompiledIntegerEx {
  min: i64,
  max: i64,
  multiple_of: i64,
}
#[derive(Debug, Clone, Copy)]
struct CompiledMapEx {
  values: u32,
  min_properties: usize,
  max_properties: usize,
}
#[derive(Debug, Clone)]
struct CompiledObject {
  fields: Span,
  additional: u32,
  min_properties: usize,
  max_properties: usize,
  small_fps: u64,
  lookup: Option<(u64, SlotTable)>,
  req_inline: u64,
  def_inline: u64,
  wide_masks: Option<Box<(Vec<u64>, Vec<u64>)>>,
}
impl CompiledObject {
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn find_field(&self, bytes: &[u8], fields: &[CompiledField], key: &str) -> Option<usize> {
    let kb = key.as_bytes();
    match &self.lookup {
      None => {
        let mut m = swar_match_mask(self.small_fps, key_fp(kb), fields.len());
        while m != 0 {
          let i = (m.trailing_zeros() >> 3) as usize;
          if eq_span(bytes, fields[i].name, kb) {
            return Some(i);
          }
          m &= m - 1;
        }
        None
      }
      Some((seed, t)) => t.get_hashed(hash_str_with_seed(key, *seed), |i| eq_span(bytes, fields[i].name, kb)),
    }
  }
}

#[derive(Debug, Clone, Copy)]
enum CompiledNode {
  Boolean,
  Number { min: f64, max: f64, flags: u8 },
  NumberEx(u32),
  Integer { min: i64, max: i64 },
  IntegerEx(u32),
  String { min_len: usize, max_len: usize, format: Option<StringFormat> },
  StringConst(Span),
  StringOneOf(u32),
  Array { items: u32, max_items: usize },
  ArrayEx(u32),
  Tuple(u32),
  Object(u32),
  Union(u32),
  OneOf(u32),
  AllOf(Span),
  Optional(u32),
  Map(u32),
  MapEx(u32),
  DepthExceeded,
}
const _: () = assert!(std::mem::size_of::<CompiledNode>() <= 24);
impl CompiledNode {
  fn name(self) -> &'static str {
    match self {
      Self::Boolean => "boolean",
      Self::Number { .. } | Self::NumberEx(_) | Self::Integer { .. } | Self::IntegerEx(_) => "number",
      Self::String { .. } | Self::StringConst(_) | Self::StringOneOf(_) => "string",
      Self::Array { .. } | Self::ArrayEx(_) | Self::Tuple(_) => "array",
      Self::Object(_) => "object",
      Self::Union(_) => "union",
      Self::OneOf(_) => "oneOf",
      Self::AllOf(_) => "allOf",
      Self::Optional(_) => "optional",
      Self::Map(_) | Self::MapEx(_) => "map",
      Self::DepthExceeded => "schema",
    }
  }
}

enum UnionProbe<T> {
  Matched(T),
  Ambiguous,
  None,
}

#[derive(Debug, Clone, Default)]
pub struct CompiledSchema {
  nodes: Vec<CompiledNode>,
  has_defaults: Vec<bool>,
  numbers_ex: Vec<CompiledNumberEx>,
  integers_ex: Vec<CompiledIntegerEx>,
  maps_ex: Vec<CompiledMapEx>,
  objects: Vec<CompiledObject>,
  fields: Vec<CompiledField>,
  defaults: Vec<CompiledDefault>,
  unions: Vec<CompiledUnion>,
  variants: Vec<u32>,
  one_ofs: Vec<CompiledOneOf>,
  arrays: Vec<CompiledArray>,
  tuples: Vec<CompiledTuple>,
  strings: String,
  str_spans: Vec<Span>,
}

impl CompiledSchema {
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn push_str(&mut self, s: &str) -> Span {
    let start = self.strings.len() as u32;
    self.strings.push_str(s);
    (start, s.len() as u32)
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn obj_fields(&self, obj: &CompiledObject) -> &[CompiledField] {
    &self.fields[obj.fields.0 as usize..(obj.fields.0 + obj.fields.1) as usize]
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn variant_slice(&self, (start, len): Span) -> &[u32] {
    &self.variants[start as usize..(start + len) as usize]
  }
  fn push_str_set<'a>(&mut self, vals: impl IntoIterator<Item = &'a str>, seed: u64, table: Option<SlotTable>) -> CompiledStrSet {
    let start = self.str_spans.len() as u32;
    for v in vals {
      let span = self.push_str(v);
      self.str_spans.push(span);
    }
    CompiledStrSet { spans: (start, self.str_spans.len() as u32 - start), seed, table }
  }
  fn compile_from(schema: &SchemaType) -> Self {
    Self::compile_from_at(schema, 0)
  }
  fn compile_from_at(schema: &SchemaType, start_depth: usize) -> Self {
    let mut compiled = Self { nodes: Vec::with_capacity(32), has_defaults: Vec::with_capacity(32), fields: Vec::with_capacity(16), strings: String::with_capacity(128), ..Self::default() };
    compiled.compile_node(schema, start_depth);
    if !compiled.defaults.is_empty() {
      compiled.pre_resolve_defaults();
    }
    compiled
  }
  fn compile_node(&mut self, schema: &SchemaType, depth: usize) -> (u32, bool) {
    let idx = self.nodes.len();
    if depth >= MAX_SCHEMA_DEPTH {
      self.nodes.push(CompiledNode::DepthExceeded);
      self.has_defaults.push(false);
      return (idx as u32, false);
    }
    self.nodes.push(CompiledNode::Boolean);
    self.has_defaults.push(false);
    let (node, has_def) = match schema {
      SchemaType::Boolean => (CompiledNode::Boolean, false),
      SchemaType::Number { min, max, integer, exclusive_min, exclusive_max, multiple_of } => {
        let (min, max, flags) = fold_f64_bounds(*min, *max, *integer, *exclusive_min, *exclusive_max);
        match *multiple_of {
          None => (CompiledNode::Number { min, max, flags }, false),
          Some(multiple_of) => {
            self.numbers_ex.push(CompiledNumberEx { min, max, flags, multiple_of });
            (CompiledNode::NumberEx(self.numbers_ex.len() as u32 - 1), false)
          }
        }
      }
      SchemaType::Integer { min, max, exclusive_min, exclusive_max, multiple_of } => {
        let (min, max) = fold_i64_bounds(*min, *max, *exclusive_min, *exclusive_max);
        match *multiple_of {
          None => (CompiledNode::Integer { min, max }, false),
          Some(multiple_of) => {
            self.integers_ex.push(CompiledIntegerEx { min, max, multiple_of });
            (CompiledNode::IntegerEx(self.integers_ex.len() as u32 - 1), false)
          }
        }
      }
      SchemaType::String { min_len, max_len, one_of: None, format } => (CompiledNode::String { min_len: min_len.unwrap_or(0), max_len: max_len.unwrap_or(usize::MAX), format: *format }, false),
      SchemaType::String { min_len, max_len, one_of: Some(vals), format } => {
        if min_len.is_none() && max_len.is_none() && format.is_none() && vals.len() == 1 {
          (CompiledNode::StringConst(self.push_str(&vals[0])), false)
        } else {
          let seed = hash_seed();
          let table = (vals.len() >= ONE_OF_INDEX_THRESHOLD).then(|| SlotTable::build(vals.len(), |i| hash_str_with_seed(&vals[i], seed)));
          let set = self.push_str_set(vals.iter().map(String::as_str), seed, table);
          let has_str_checks = min_len.is_some() || max_len.is_some() || format.is_some();
          self.one_ofs.push(CompiledOneOf { min_len: min_len.unwrap_or(0), max_len: max_len.unwrap_or(usize::MAX), format: *format, has_str_checks, set });
          (CompiledNode::StringOneOf(self.one_ofs.len() as u32 - 1), false)
        }
      }
      SchemaType::Array { items, max_items, min_items, unique_items } => {
        let ((child, hd), min_items, max_items) = (self.compile_node(items, depth + 1), min_items.unwrap_or(0), max_items.unwrap_or(usize::MAX));
        if min_items == 0 && !*unique_items {
          (CompiledNode::Array { items: child, max_items }, hd)
        } else {
          self.arrays.push(CompiledArray { items: child, min_items, max_items, unique_items: *unique_items });
          (CompiledNode::ArrayEx(self.arrays.len() as u32 - 1), hd)
        }
      }
      SchemaType::Optional { inner } => {
        let (c, hd) = self.compile_node(inner, depth + 1);
        (CompiledNode::Optional(c), hd)
      }
      SchemaType::Map { values, min_properties, max_properties } => {
        let (c, hd) = self.compile_node(values, depth + 1);
        if min_properties.is_none() && max_properties.is_none() {
          (CompiledNode::Map(c), hd)
        } else {
          self.maps_ex.push(CompiledMapEx { values: c, min_properties: min_properties.unwrap_or(0), max_properties: max_properties.unwrap_or(usize::MAX) });
          (CompiledNode::MapEx(self.maps_ex.len() as u32 - 1), hd)
        }
      }
      SchemaType::Object { fields, additional, min_properties, max_properties } => {
        let (fields_start, fields_len) = (self.fields.len(), fields.len());
        let (mut req_inline, mut def_inline, mut any_def) = (0u64, 0u64, false);
        let mut wide = (fields_len > 64).then(|| Box::new((vec![0u64; fields_len.div_ceil(64)], vec![0u64; fields_len.div_ceil(64)])));
        self.fields.reserve(fields_len);
        for (i, (k, f)) in fields.iter().enumerate() {
          if f.required {
            wide.as_mut().map_or_else(|| req_inline |= 1u64 << i, |w| w.0[i >> 6] |= 1u64 << (i & 63));
          }
          let default_idx = f.default.as_ref().map_or(NO_UNIQUE, |dval| {
            const _: () = assert!(MAX_SCHEMA_DEPTH <= u8::MAX as usize);
            any_def = true;
            wide.as_mut().map_or_else(|| def_inline |= 1u64 << i, |w| w.1[i >> 6] |= 1u64 << (i & 63));
            self.defaults.push(CompiledDefault { node: 0, value: dval.clone(), depth: (depth + 1) as u8, pre_resolved: false });
            self.defaults.len() as u32 - 1
          });
          let name = self.push_str(k);
          self.fields.push(CompiledField { name, node: 0, default_idx });
        }
        for (i, f) in fields.values().enumerate() {
          let (cn, chd) = self.compile_node(&f.schema, depth + 1);
          any_def |= chd;
          let cf = &mut self.fields[fields_start + i];
          cf.node = cn;
          if cf.default_idx != NO_UNIQUE {
            self.defaults[cf.default_idx as usize].node = cn;
          }
        }
        let addl_node = match additional {
          ObjectAdditional::Closed => ADDL_CLOSED,
          ObjectAdditional::Open => ADDL_OPEN,
          ObjectAdditional::Schema(s) => {
            let (an, ahd) = self.compile_node(s, depth + 1);
            any_def |= ahd;
            an
          }
        };
        let fs = &self.fields[fields_start..fields_start + fields_len];
        let (small_fps, lookup) = if fs.len() > OBJECT_FIELD_HASH_THRESHOLD {
          let seed = hash_seed();
          (0u64, Some((seed, SlotTable::build(fs.len(), |i| hash_str_with_seed(slice_str(&self.strings, fs[i].name), seed)))))
        } else {
          let mut fps = 0u64;
          for (i, cf) in fs.iter().enumerate() {
            fps |= u64::from(key_fp(slice_str(&self.strings, cf.name).as_bytes())) << (i << 3);
          }
          (fps, None)
        };
        self.objects.push(CompiledObject {
          fields: (fields_start as u32, fields_len as u32),
          additional: addl_node,
          min_properties: min_properties.unwrap_or(0),
          max_properties: max_properties.unwrap_or(usize::MAX),
          small_fps,
          lookup,
          req_inline,
          def_inline,
          wide_masks: wide,
        });
        (CompiledNode::Object(self.objects.len() as u32 - 1), any_def)
      }
      SchemaType::Union { variants } | SchemaType::OneOf { variants } => {
        let (all_mask, mut unique_by_kind, masks) = Masks::from_variants(variants);
        let tag = detect_tag(variants).map(|t| CompiledTag { field: self.push_str(t.field), hash: t.hash, set: self.push_str_set(t.tags, t.seed, t.table) });
        let (vspan, any_def) = self.compile_variants(variants, depth + 1);
        let vslice = self.variant_slice(vspan);
        for slot in &mut unique_by_kind {
          if *slot != NO_UNIQUE {
            *slot = vslice[*slot as usize];
          }
        }
        self.unions.push(CompiledUnion { variants: vspan, all_mask, unique_by_kind, masks, tag });
        let uid = self.unions.len() as u32 - 1;
        (if matches!(schema, SchemaType::OneOf { .. }) { CompiledNode::OneOf(uid) } else { CompiledNode::Union(uid) }, any_def)
      }
      SchemaType::AllOf { variants } => {
        let (vspan, any_def) = self.compile_variants(variants, depth + 1);
        (CompiledNode::AllOf(vspan), any_def)
      }
      SchemaType::Tuple { prefix_items, rest, min_items, max_items, unique_items } => {
        let (prefix, mut any_def) = self.compile_variants(prefix_items, depth + 1);
        let (rest_node, folded_max) = match rest {
          TupleRest::Closed => (NO_UNIQUE, max_items.unwrap_or(usize::MAX).min(prefix_items.len())),
          TupleRest::Open => (NO_UNIQUE, max_items.unwrap_or(usize::MAX)),
          TupleRest::Schema(s) => {
            let (rn, rhd) = self.compile_node(s, depth + 1);
            any_def |= rhd;
            (rn, max_items.unwrap_or(usize::MAX))
          }
        };
        self.tuples.push(CompiledTuple { prefix, rest: rest_node, min_items: min_items.unwrap_or(0), max_items: folded_max, unique_items: *unique_items });
        (CompiledNode::Tuple(self.tuples.len() as u32 - 1), any_def)
      }
    };
    self.nodes[idx] = node;
    self.has_defaults[idx] = has_def;
    (idx as u32, has_def)
  }
  fn compile_variants(&mut self, variants: &[SchemaType], child_depth: usize) -> (Span, bool) {
    let (start, len, mut any_def) = (self.variants.len(), variants.len(), false);
    self.variants.resize(start + len, 0);
    for (i, v) in variants.iter().enumerate() {
      let (vn, vhd) = self.compile_node(v, child_depth);
      any_def |= vhd;
      self.variants[start + i] = vn;
    }
    ((start as u32, len as u32), any_def)
  }
  fn pre_resolve_defaults(&mut self) {
    for di in (0..self.defaults.len()).rev() {
      let (node, start_d) = (self.defaults[di].node, usize::from(self.defaults[di].depth));
      if let Ok(resolved) = resolve_node::<Self, Silent>(self, node, &self.defaults[di].value, start_d) {
        if let Cow::Owned(v) = resolved {
          self.defaults[di].value = v;
        }
        self.defaults[di].pre_resolved = true;
      }
    }
  }

  #[inline(never)]
  fn eval_object_wide<'v, M: EvalMode<'v>, const RESOLVE: bool>(
    &self, obj: &CompiledObject, fields: &[CompiledField], entries: &'v ConfigObject, d: usize, out: &mut Option<Vec<(String, ConfigValue)>>,
  ) -> Result<(), M::Err> {
    if fields.len() <= 256 {
      self.eval_object_with::<M, _, RESOLVE>(obj, fields, entries, d, SliceBits([0u64; 4]), out)
    } else {
      self.eval_object_with::<M, _, RESOLVE>(obj, fields, entries, d, SliceBits(vec![0u64; fields.len().div_ceil(64)]), out)
    }
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn eval_object<'v, M: EvalMode<'v>, const RESOLVE: bool>(&self, obj: &CompiledObject, entries: &'v ConfigObject, d: usize, out_val: &mut Option<ConfigValue>) -> Result<(), M::Err> {
    let fields = self.obj_fields(obj);
    let mut out = None;
    if fields.len() <= 64 {
      self.eval_object_with::<M, _, RESOLVE>(obj, fields, entries, d, InlineBits(0), &mut out)?;
    } else {
      self.eval_object_wide::<M, RESOLVE>(obj, fields, entries, d, &mut out)?;
    }
    if RESOLVE && let Some(e) = out {
      *out_val = Some(ConfigValue::Object(ConfigObject::from_unique_entries(e)));
    }
    Ok(())
  }
  fn eval_object_with<'v, M: EvalMode<'v>, B: FieldBitSet, const RESOLVE: bool>(
    &self, obj: &CompiledObject, fields: &[CompiledField], entries: &'v ConfigObject, d: usize, mut seen: B, out: &mut Option<Vec<(String, ConfigValue)>>,
  ) -> Result<(), M::Err> {
    check_obj_props::<M>(entries.len(), obj.min_properties, obj.max_properties)?;
    if M::SILENT && obj.additional == ADDL_CLOSED && entries.len() > fields.len() {
      return Err(M::err_plain(String::new));
    }
    let (bytes, mut first_unknown, target_cap, mut cursor, child_depth) = (self.strings.as_bytes(), None::<&'v str>, entries.len().max(fields.len()), 0usize, d + 1);
    let depth_ok = child_depth < MAX_SCHEMA_DEPTH;
    for (i, (k, v)) in entries.as_slice().iter().enumerate() {
      let node_id = if cursor < fields.len() && eq_span(bytes, fields[cursor].name, k.as_bytes()) {
        let idx = cursor;
        cursor += 1;
        seen.set(idx);
        fields[idx].node
      } else if let Some(idx) = obj.find_field(bytes, fields, k) {
        cursor = if idx < cursor { usize::MAX } else { idx + 1 };
        seen.set(idx);
        fields[idx].node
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
      if !RESOLVE || !self.has_defaults[node_id as usize] {
        let res = if depth_ok {
          match self.validate_leaf::<M>(node_id, v) {
            Some(r) => r,
            None => validate_node::<Self, M>(self, node_id, v, child_depth),
          }
        } else {
          Err(M::err_plain(depth_err))
        };
        if let Err(e) = res {
          return Err(M::push_seg(e, Seg::Field(k.as_str())));
        }
      } else {
        match resolve_node::<Self, M>(self, node_id, v, child_depth) {
          Ok(Cow::Owned(u)) => clone_entries(out, entries, target_cap)[i].1 = u,
          Ok(Cow::Borrowed(_)) => {}
          Err(e) => return Err(M::push_seg(e, Seg::Field(k.as_str()))),
        }
      }
    }
    if let Some(fi) = seen.first_unset::<RESOLVE>(obj) {
      return Err(M::err_plain(|| format!("missing required field \"{}\"", slice_str(&self.strings, fields[fi].name))));
    }
    if RESOLVE {
      seen.for_each_unset_def(obj, |fi| self.resolve_field_default::<M>(fields[fi], clone_entries(out, entries, target_cap), d))?;
    }
    if let Some(u) = first_unknown {
      return Err(M::err_plain(|| format!("unknown field \"{u}\"")));
    }
    Ok(())
  }
  fn resolve_field_default<'v, M: EvalMode<'v>>(&self, f: CompiledField, out_vec: &mut Vec<(String, ConfigValue)>, d: usize) -> Result<(), M::Err> {
    let (cd, fname) = (&self.defaults[f.default_idx as usize], slice_str(&self.strings, f.name));
    let resolved = if cd.pre_resolved { cd.value.clone() } else { resolve_owned_val::<Self, M>(self, f.node, &cd.value, d + 1, Some(fname))?.unwrap_or_else(|| cd.value.clone()) };
    out_vec.push((fname.to_owned(), resolved));
    Ok(())
  }
  pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> {
    validate_node::<Self, Detailed>(self, 0, value, 0).map_err(|e| e.into_schema_error())
  }
  pub fn resolve(&self, value: &ConfigValue) -> Result<ConfigValue, SchemaError> {
    if !self.has_defaults[0] {
      return self.validate(value).map(|()| value.clone());
    }
    resolve_node::<Self, Detailed>(self, 0, value, 0).map(Cow::into_owned).map_err(|e| e.into_schema_error())
  }
}

#[derive(Clone, Copy)]
enum NodeOp<N: Copy> {
  StringOneOf,
  Array(N),
  Tuple,
  Object,
  Map(N),
  Optional(N),
  Union,
  OneOf,
  AllOf,
  Leaf,
}

trait SchemaEngine: Sized {
  type Node: Copy;
  fn validate_leaf<'v, M: EvalMode<'v>>(&self, node: Self::Node, val: &'v ConfigValue) -> Option<Result<(), M::Err>>;
  fn node_op(&self, node: Self::Node) -> NodeOp<Self::Node>;
  fn node_name(&self, node: Self::Node) -> &'static str;
  fn has_defaults(&self, _: Self::Node) -> bool {
    true
  }
  fn subtree_has_defaults(&self, node: Self::Node, _: usize) -> bool {
    self.has_defaults(node)
  }
  fn int_bounds(&self, node: Self::Node) -> Option<(i64, i64)>;
  fn plain_str_bounds(&self, node: Self::Node) -> Option<(usize, usize, Option<StringFormat>)>;
  fn array_bounds(&self, node: Self::Node) -> (usize, usize, bool);
  fn map_bounds(&self, node: Self::Node) -> (usize, usize);
  fn tuple_info(&self, node: Self::Node) -> (usize, usize, bool, usize, Option<Self::Node>);
  fn tuple_item(&self, node: Self::Node, idx: usize) -> Option<Self::Node>;
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn validate_tuple_prefix<'v, M: EvalMode<'v>>(&self, node: Self::Node, prefix: &'v [ConfigValue], d: usize) -> Result<(), M::Err> {
    for (i, item) in prefix.iter().enumerate() {
      if let Some(item_node) = self.tuple_item(node, i) {
        self.validate_leaf::<M>(item_node, item).unwrap_or_else(|| validate_node::<Self, M>(self, item_node, item, d)).map_err(|e| M::push_seg(e, Seg::Index(i)))?;
      }
    }
    Ok(())
  }
  fn check_string_one_of<'v, M: EvalMode<'v>>(&self, _: Self::Node, _: &str) -> Result<(), M::Err> {
    Ok(())
  }
  fn eval_object<'v, M: EvalMode<'v>, const RESOLVE: bool>(&self, node: Self::Node, entries: &'v ConfigObject, d: usize, out: &mut Option<ConfigValue>) -> Option<Result<(), M::Err>>;
  fn validate_array_fast<'v, M: EvalMode<'v>>(&self, items: Self::Node, arr: &'v [ConfigValue], d: usize) -> Option<Result<(), M::Err>>;
  fn resolve_array_fast<'v, M: EvalMode<'v>>(&self, _: Self::Node, _: Self::Node, _: &'v [ConfigValue], _: &'v ConfigValue, _: usize) -> Option<Result<Cow<'v, ConfigValue>, M::Err>> {
    None
  }
  fn visit_variants<R>(&self, node: Self::Node, vbit: u8, filter: bool, need_mask: bool, f: impl FnMut(Self::Node, u8) -> ControlFlow<R>) -> ControlFlow<R>;
  fn variant_count(&self, node: Self::Node) -> usize;
  fn probe_union_fast<T>(&self, _: Self::Node, _: &ConfigValue, _: usize, _: impl FnMut(Self::Node) -> Option<T>) -> Option<UnionProbe<T>> {
    None
  }
}

impl SchemaEngine for CompiledSchema {
  type Node = u32;
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn validate_leaf<'v, M: EvalMode<'v>>(&self, node: u32, val: &'v ConfigValue) -> Option<Result<(), M::Err>> {
    use ConfigValue as V;
    match (self.nodes[node as usize], val) {
      (CompiledNode::Boolean, V::Bool(_)) | (CompiledNode::Optional(_), V::Null) => Some(Ok(())),
      (CompiledNode::Integer { min, max }, V::Int(_) | V::Float(_)) => Some(check_i64::<M>(val, min, max, None)),
      (CompiledNode::IntegerEx(ix), V::Int(_) | V::Float(_)) => {
        let n = self.integers_ex[ix as usize];
        Some(check_i64::<M>(val, n.min, n.max, Some(n.multiple_of)))
      }
      (CompiledNode::Number { min, max, flags }, V::Int(_) | V::Float(_)) => Some(check_f64::<M>(val, min, max, flags, None)),
      (CompiledNode::NumberEx(nx), V::Int(_) | V::Float(_)) => {
        let n = self.numbers_ex[nx as usize];
        Some(check_f64::<M>(val, n.min, n.max, n.flags, Some(n.multiple_of)))
      }
      (CompiledNode::String { min_len, max_len, format }, V::String(s)) => Some(check_str::<M>(s, min_len, max_len, format)),
      (CompiledNode::StringConst(sp), V::String(s)) => {
        Some(if eq_span(self.strings.as_bytes(), sp, s.as_bytes()) { Ok(()) } else { Err(M::err_plain(|| format!("value must be one of [{:?}]", slice_str(&self.strings, sp)))) })
      }
      _ => None,
    }
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn node_op(&self, node: u32) -> NodeOp<u32> {
    match self.nodes[node as usize] {
      CompiledNode::StringOneOf(_) => NodeOp::StringOneOf,
      CompiledNode::Array { items, .. } => NodeOp::Array(items),
      CompiledNode::ArrayEx(aid) => NodeOp::Array(self.arrays[aid as usize].items),
      CompiledNode::Tuple(_) => NodeOp::Tuple,
      CompiledNode::Object(_) => NodeOp::Object,
      CompiledNode::Map(values) => NodeOp::Map(values),
      CompiledNode::MapEx(mid) => NodeOp::Map(self.maps_ex[mid as usize].values),
      CompiledNode::Optional(inner) => NodeOp::Optional(inner),
      CompiledNode::Union(_) => NodeOp::Union,
      CompiledNode::OneOf(_) => NodeOp::OneOf,
      CompiledNode::AllOf(_) => NodeOp::AllOf,
      _ => NodeOp::Leaf,
    }
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn node_name(&self, node: u32) -> &'static str {
    self.nodes[node as usize].name()
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn has_defaults(&self, node: u32) -> bool {
    self.has_defaults[node as usize]
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn int_bounds(&self, node: u32) -> Option<(i64, i64)> {
    let CompiledNode::Integer { min, max } = self.nodes[node as usize] else { return None };
    Some((min, max))
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn plain_str_bounds(&self, node: u32) -> Option<(usize, usize, Option<StringFormat>)> {
    let CompiledNode::String { min_len, max_len, format } = self.nodes[node as usize] else { return None };
    Some((min_len, max_len, format))
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn array_bounds(&self, node: u32) -> (usize, usize, bool) {
    match self.nodes[node as usize] {
      CompiledNode::Array { max_items, .. } => (0, max_items, false),
      CompiledNode::ArrayEx(aid) => {
        let a = self.arrays[aid as usize];
        (a.min_items, a.max_items, a.unique_items)
      }
      _ => (0, usize::MAX, false),
    }
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn map_bounds(&self, node: u32) -> (usize, usize) {
    match self.nodes[node as usize] {
      CompiledNode::MapEx(mid) => {
        let m = self.maps_ex[mid as usize];
        (m.min_properties, m.max_properties)
      }
      _ => (0, usize::MAX),
    }
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn tuple_info(&self, node: u32) -> (usize, usize, bool, usize, Option<u32>) {
    let CompiledNode::Tuple(tid) = self.nodes[node as usize] else { return (0, usize::MAX, false, 0, None) };
    let t = self.tuples[tid as usize];
    (t.min_items, t.max_items, t.unique_items, t.prefix.1 as usize, (t.rest != NO_UNIQUE).then_some(t.rest))
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn tuple_item(&self, node: u32, idx: usize) -> Option<u32> {
    let CompiledNode::Tuple(tid) = self.nodes[node as usize] else { return None };
    self.variant_slice(self.tuples[tid as usize].prefix).get(idx).copied()
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn check_string_one_of<'v, M: EvalMode<'v>>(&self, node: u32, s: &str) -> Result<(), M::Err> {
    let CompiledNode::StringOneOf(oi) = self.nodes[node as usize] else { return Ok(()) };
    let o = &self.one_ofs[oi as usize];
    if o.has_str_checks {
      check_str::<M>(s, o.min_len, o.max_len, o.format)?;
    }
    o.set.find(self.strings.as_bytes(), &self.str_spans, s).map(|_| ()).ok_or_else(|| M::err_plain(|| o.format_values(&self.strings, &self.str_spans)))
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn eval_object<'v, M: EvalMode<'v>, const RESOLVE: bool>(&self, node: u32, entries: &'v ConfigObject, d: usize, out: &mut Option<ConfigValue>) -> Option<Result<(), M::Err>> {
    let CompiledNode::Object(obj_idx) = self.nodes[node as usize] else { return None };
    Some(self.eval_object::<M, RESOLVE>(&self.objects[obj_idx as usize], entries, d, out))
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn validate_array_fast<'v, M: EvalMode<'v>>(&self, items: u32, arr: &'v [ConfigValue], d: usize) -> Option<Result<(), M::Err>> {
    let CompiledNode::Object(obj_idx) = self.nodes[items as usize] else { return None };
    let obj = &self.objects[obj_idx as usize];
    for (i, item) in arr.iter().enumerate() {
      let ConfigValue::Object(entries) = item else { return Some(Err(M::err_at(Seg::Index(i), || format!("expected object, got {}", item.kind())))) };
      if let Err(e) = self.eval_object::<M, false>(obj, entries, d + 1, &mut None) {
        return Some(Err(M::push_seg(e, Seg::Index(i))));
      }
    }
    Some(Ok(()))
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn visit_variants<R>(&self, node: u32, vbit: u8, filter: bool, _: bool, mut f: impl FnMut(u32, u8) -> ControlFlow<R>) -> ControlFlow<R> {
    match self.nodes[node as usize] {
      CompiledNode::Union(uid) | CompiledNode::OneOf(uid) => {
        let u = &self.unions[uid as usize];
        for (idx, &var) in self.variant_slice(u.variants).iter().enumerate() {
          let m = u.masks.get(idx);
          if !filter || (m & vbit) != 0 {
            f(var, m)?;
          }
        }
      }
      CompiledNode::AllOf(vspan) => {
        for &var in self.variant_slice(vspan) {
          f(var, 63)?;
        }
      }
      _ => {}
    }
    ControlFlow::Continue(())
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn variant_count(&self, node: u32) -> usize {
    match self.nodes[node as usize] {
      CompiledNode::Union(uid) | CompiledNode::OneOf(uid) => self.unions[uid as usize].variants.1 as usize,
      CompiledNode::AllOf(vspan) => vspan.1 as usize,
      _ => 0,
    }
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn probe_union_fast<T>(&self, node: u32, v: &ConfigValue, d: usize, mut try_match: impl FnMut(u32) -> Option<T>) -> Option<UnionProbe<T>> {
    let (CompiledNode::Union(uid) | CompiledNode::OneOf(uid)) = self.nodes[node as usize] else { return None };
    let u = &self.unions[uid as usize];
    if let Some(t) = &u.tag {
      let matched = match v {
        ConfigValue::Object(entries) => entries
          .get_hashed(slice_str(&self.strings, t.field), t.hash)
          .and_then(ConfigValue::as_str)
          .and_then(|s| t.set.find(self.strings.as_bytes(), &self.str_spans, s))
          .and_then(|idx| try_match(self.variant_slice(u.variants)[idx])),
        _ => None,
      };
      return Some(matched.map_or(UnionProbe::None, UnionProbe::Matched));
    }
    let (kidx, at_limit) = (val_kind_idx(v), d + 1 >= MAX_SCHEMA_DEPTH);
    if !at_limit && (u.all_mask & (1u8 << kidx)) == 0 {
      return Some(UnionProbe::None);
    }
    if !at_limit && u.unique_by_kind[kidx] != NO_UNIQUE {
      return Some(try_match(u.unique_by_kind[kidx]).map_or(UnionProbe::None, UnionProbe::Matched));
    }
    None
  }
}

struct SmallPtrCache<T> {
  slots: [Option<(usize, usize, T)>; AST_CACHE_SLOTS],
  next: usize,
}
impl<T> SmallPtrCache<T> {
  const fn new() -> Self {
    Self { slots: [const { None }; AST_CACHE_SLOTS], next: 0 }
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn get_mut(&mut self, ptr: usize, len: usize) -> Option<&mut T> {
    if let Some((p, l, _)) = &self.slots[0]
      && *p == ptr
      && *l == len
    {
      return self.slots[0].as_mut().map(|e| &mut e.2);
    }
    for i in 1..AST_CACHE_SLOTS {
      if let Some((p, l, _)) = &self.slots[i]
        && *p == ptr
        && *l == len
      {
        self.slots.swap(0, i);
        return self.slots[0].as_mut().map(|e| &mut e.2);
      }
    }
    None
  }
  #[cold]
  fn put(&mut self, ptr: usize, len: usize, val: T) {
    let idx = self.slots.iter().position(Option::is_none).unwrap_or_else(|| {
      let s = self.next;
      self.next = (self.next + 1) & (AST_CACHE_SLOTS - 1);
      s
    });
    self.slots[idx] = Some((ptr, len, val));
    if idx != 0 {
      self.slots.swap(0, idx);
    }
  }
}

struct AstOneOfIndex {
  seed: u64,
  table: SlotTable,
}
impl AstOneOfIndex {
  fn build(vals: &[String]) -> Self {
    let seed = hash_seed();
    Self { seed, table: SlotTable::build(vals.len(), |i| hash_str_with_seed(&vals[i], seed)) }
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn contains(&self, vals: &[String], s: &str) -> bool {
    self.table.get_hashed(hash_str_with_seed(s, self.seed), |i| vals[i] == s).is_some()
  }
}

#[cfg_attr(not(debug_assertions), inline(always))]
fn variant_tag_eq(var: &SchemaType, field: &str, expected: &str) -> bool {
  let SchemaType::Object { fields, .. } = var else { return false };
  fields.get(field).and_then(extract_string_tag) == Some(expected)
}

struct AstTagIndex {
  field: String,
  hash: u64,
  seed: u64,
  table: Option<SlotTable>,
  first_tag: String,
  last_tag: String,
}
impl AstTagIndex {
  fn build(variants: &[SchemaType]) -> Option<Self> {
    let dt = detect_tag(variants)?;
    Some(Self { field: dt.field.to_owned(), hash: dt.hash, seed: dt.seed, table: dt.table, first_tag: (*dt.tags.first()?).to_owned(), last_tag: (*dt.tags.last()?).to_owned() })
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn lookup(&self, variants: &[SchemaType], entries: &ConfigObject) -> Option<usize> {
    let val_tag = entries.get_hashed(&self.field, self.hash).and_then(ConfigValue::as_str)?;
    match &self.table {
      Some(t) => t.get_hashed(hash_str_with_seed(val_tag, self.seed), |i| variant_tag_eq(&variants[i], &self.field, val_tag)),
      None => variants.iter().position(|v| variant_tag_eq(v, &self.field, val_tag)),
    }
  }
}

thread_local! {
  static AST_ONE_OF_CACHE: RefCell<SmallPtrCache<AstOneOfIndex>> = const { RefCell::new(SmallPtrCache::new()) };
  static AST_UNION_CACHE: RefCell<SmallPtrCache<Option<AstTagIndex>>> = const { RefCell::new(SmallPtrCache::new()) };
}

#[inline]
fn ast_one_of_contains(vals: &[String], s: &str) -> bool {
  if vals.len() < ONE_OF_INDEX_THRESHOLD {
    return vals.iter().any(|v| v == s);
  }
  let (ptr, len) = (vals.as_ptr() as usize, vals.len());
  if let Ok(Some(found)) = AST_ONE_OF_CACHE.try_with(|cell| {
    let mut cache = cell.try_borrow_mut().ok()?;
    if let Some(idx) = cache.get_mut(ptr, len) {
      if idx.contains(vals, s) {
        return Some(true);
      }
      if vals.iter().any(|v| v == s) {
        *idx = AstOneOfIndex::build(vals);
        return Some(true);
      }
      return Some(false);
    }
    let idx = AstOneOfIndex::build(vals);
    let hit = idx.contains(vals, s);
    cache.put(ptr, len, idx);
    Some(hit)
  }) {
    return found;
  }
  vals.iter().any(|v| v == s)
}

fn schema_has_defaults(schema: &SchemaType, d: usize) -> bool {
  if d >= MAX_SCHEMA_DEPTH {
    return false;
  }
  match schema {
    SchemaType::Boolean | SchemaType::Number { .. } | SchemaType::Integer { .. } | SchemaType::String { .. } => false,
    SchemaType::Array { items, .. } => schema_has_defaults(items, d + 1),
    SchemaType::Map { values, .. } => schema_has_defaults(values, d + 1),
    SchemaType::Optional { inner } => schema_has_defaults(inner, d + 1),
    SchemaType::Object { fields, additional, .. } => {
      fields.values().any(|f| f.default.is_some() || schema_has_defaults(&f.schema, d + 1)) || matches!(additional, ObjectAdditional::Schema(s) if schema_has_defaults(s, d + 1))
    }
    SchemaType::Union { variants } | SchemaType::OneOf { variants } | SchemaType::AllOf { variants } => variants.iter().any(|v| schema_has_defaults(v, d + 1)),
    SchemaType::Tuple { prefix_items, rest, .. } => prefix_items.iter().any(|v| schema_has_defaults(v, d + 1)) || matches!(rest, TupleRest::Schema(s) if schema_has_defaults(s, d + 1)),
  }
}

#[cfg_attr(not(debug_assertions), inline(always))]
fn should_compile_array_item(mut items: &SchemaType) -> bool {
  for _ in 0..MAX_SCHEMA_DEPTH {
    match items {
      SchemaType::Optional { inner } => items = inner,
      SchemaType::Object { .. } | SchemaType::Union { .. } | SchemaType::OneOf { .. } | SchemaType::AllOf { .. } | SchemaType::Array { .. } | SchemaType::Tuple { .. } | SchemaType::Map { .. } => {
        return true;
      }
      SchemaType::String { one_of: Some(vals), .. } => return vals.len() >= ONE_OF_INDEX_THRESHOLD,
      _ => return false,
    }
  }
  false
}

#[inline(never)]
fn validate_array_compiled<'v, M: EvalMode<'v>>(items: &SchemaType, arr: &'v [ConfigValue], d: usize) -> Result<(), M::Err> {
  validate_array_items::<CompiledSchema, M>(&CompiledSchema::compile_from_at(items, d + 1), 0, arr, d)
}

#[inline(never)]
fn resolve_array_compiled<'v, M: EvalMode<'v>>(bounds: (usize, usize, bool), items: &SchemaType, arr: &'v [ConfigValue], val: &'v ConfigValue, d: usize) -> Result<Cow<'v, ConfigValue>, M::Err> {
  let compiled = CompiledSchema::compile_from_at(items, d + 1);
  resolve_seq::<CompiledSchema, M>(&compiled, bounds, arr, val, d, |_| Some(0))
}

#[inline(never)]
fn lookup_ast_union_tag(variants: &[SchemaType], entries: &ConfigObject) -> Option<usize> {
  let (ptr, len) = (variants.as_ptr() as usize, variants.len());
  AST_UNION_CACHE
    .try_with(|cell| {
      let mut cache = cell.try_borrow_mut().ok()?;
      if let Some(entry) = cache.get_mut(ptr, len) {
        if let Some(tag) = entry {
          if let Some(i) = tag.lookup(variants, entries) {
            return Some(i);
          }
          if !variant_tag_eq(&variants[0], &tag.field, &tag.first_tag) || !variant_tag_eq(&variants[len - 1], &tag.field, &tag.last_tag) {
            *entry = AstTagIndex::build(variants);
            return entry.as_ref().and_then(|t| t.lookup(variants, entries));
          }
        }
        return None;
      }
      let built = AstTagIndex::build(variants);
      let res = built.as_ref().and_then(|t| t.lookup(variants, entries));
      cache.put(ptr, len, built);
      res
    })
    .ok()
    .flatten()
}

#[inline(never)]
fn scan_ast_oneof_tag(variants: &[SchemaType], entries: &ConfigObject) -> Option<Option<usize>> {
  let SchemaType::Object { fields: first, .. } = variants.first()? else { return None };
  for (k, f) in first {
    if extract_string_tag(f).is_none() {
      continue;
    }
    let val_tag = entries.get(k).and_then(ConfigValue::as_str);
    let (mut match_idx, mut all_tagged) = (None::<usize>, true);
    for (i, var) in variants.iter().enumerate() {
      let SchemaType::Object { fields, .. } = var else { return None };
      let Some(t) = fields.get(k).and_then(extract_string_tag) else {
        all_tagged = false;
        break;
      };
      if val_tag == Some(t) {
        if match_idx.is_some() {
          return None;
        }
        match_idx = Some(i);
      }
    }
    if all_tagged {
      return Some(match_idx);
    }
  }
  None
}
struct AstEngine<'s>(std::marker::PhantomData<&'s SchemaType>);

#[cold]
#[inline(never)]
fn eval_object_ast_err<'s, 'v, const RESOLVE: bool>(
  fields: &'s BTreeMap<String, Field>, additional: &'s ObjectAdditional, (min_props, max_props): (usize, usize), entries: &'v ConfigObject, d: usize,
) -> Box<RawError<'v>> {
  if let Err(e) = check_obj_props::<Detailed>(entries.len(), min_props, max_props) {
    return e;
  }
  let eng = AstEngine(std::marker::PhantomData);
  let mut first_unknown = None::<&'v str>;
  for (k, v) in entries {
    let schema = match fields.get(k) {
      Some(f) => &f.schema,
      None => match additional {
        ObjectAdditional::Closed => {
          first_unknown.get_or_insert(k.as_str());
          continue;
        }
        ObjectAdditional::Open => continue,
        ObjectAdditional::Schema(s) => s.as_ref(),
      },
    };
    if let Some(e) = if RESOLVE { resolve_node::<AstEngine<'s>, Detailed>(&eng, schema, v, d + 1).err() } else { validate_node::<AstEngine<'s>, Detailed>(&eng, schema, v, d + 1).err() } {
      return Detailed::push_seg(e, Seg::Field(k));
    }
  }
  for (k, f) in fields {
    if f.required && (!RESOLVE || f.default.is_none()) && entries.pos(k).is_none() {
      return RawError::boxed(format!("missing required field \"{k}\""));
    }
  }
  if RESOLVE {
    for (k, f) in fields {
      if let Some(def) = &f.default
        && entries.pos(k).is_none()
        && let Err(e) = resolve_node::<AstEngine<'s>, Detailed>(&eng, &f.schema, def, d + 1)
      {
        return Detailed::push_seg(e.into_owned_segs(), Seg::OwnedField(k.clone()));
      }
    }
  }
  RawError::boxed(first_unknown.map_or_else(String::new, |u| format!("unknown field \"{u}\"")))
}

impl<'s> AstEngine<'s> {
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn eval_field<const RESOLVE: bool>(&self, schema: &'s SchemaType, v: &ConfigValue, d: usize, depth_ok: bool) -> Result<Option<ConfigValue>, ()> {
    if depth_ok && let Some(res) = self.validate_leaf::<Silent>(schema, v) {
      return res.map(|()| None);
    }
    if RESOLVE { resolve_node::<Self, Silent>(self, schema, v, d + 1).map(cow_into_owned) } else { validate_node::<Self, Silent>(self, schema, v, d + 1).map(|()| None) }
  }
  fn eval_object_ast<'v, M: EvalMode<'v>, const RESOLVE: bool>(
    &self, fields: &'s BTreeMap<String, Field>, additional: &'s ObjectAdditional, prop_bounds: (usize, usize), entries: &'v ConfigObject, d: usize, out_val: &mut Option<ConfigValue>,
  ) -> Result<(), M::Err> {
    let slice = entries.as_slice();
    check_obj_props::<M>(slice.len(), prop_bounds.0, prop_bounds.1)?;
    let err = || M::err_raw(|| eval_object_ast_err::<RESOLVE>(fields, additional, prop_bounds, entries, d));
    if matches!(additional, ObjectAdditional::Closed) && slice.len() > fields.len() {
      return Err(err());
    }
    let (mut out, mut matched, mut hint, target_cap, depth_ok) = (None::<Vec<(String, ConfigValue)>>, 0usize, 0usize, slice.len().max(fields.len()), d + 1 < MAX_SCHEMA_DEPTH);
    for (k, f) in fields {
      let pos = (matched < slice.len()).then(|| if slice.get(hint).is_some_and(|(ek, _)| ek == k) { Some(hint) } else { entries.pos(k) }.inspect(|&i| hint = i + 1)).flatten();
      if let Some(i) = pos {
        matched += 1;
        let Ok(updated) = self.eval_field::<RESOLVE>(&f.schema, &slice[i].1, d, depth_ok) else { return Err(err()) };
        if RESOLVE && let Some(u) = updated {
          clone_entries(&mut out, entries, target_cap)[i].1 = u;
        }
      } else if RESOLVE && let Some(def) = &f.default {
        let val = if depth_ok && let Some(res) = self.validate_leaf::<Silent>(&f.schema, def) {
          if res.is_err() {
            return Err(err());
          }
          def.clone()
        } else {
          let Ok(resolved) = resolve_node::<Self, Silent>(self, &f.schema, def, d + 1) else { return Err(err()) };
          resolved.into_owned()
        };
        clone_entries(&mut out, entries, target_cap).push((k.clone(), val));
      } else if f.required {
        return Err(err());
      }
    }
    if matched != slice.len() {
      match additional {
        ObjectAdditional::Closed => return Err(err()),
        ObjectAdditional::Open => {}
        ObjectAdditional::Schema(catchall) => {
          for (i, (k, v)) in slice.iter().enumerate() {
            if !fields.contains_key(k) {
              let Ok(updated) = self.eval_field::<RESOLVE>(catchall, v, d, depth_ok) else { return Err(err()) };
              if RESOLVE && let Some(u) = updated {
                clone_entries(&mut out, entries, target_cap)[i].1 = u;
              }
            }
          }
        }
      }
    }
    if RESOLVE && let Some(e) = out {
      *out_val = Some(ConfigValue::Object(ConfigObject::from_unique_entries(e)));
    }
    Ok(())
  }
}

impl<'s> SchemaEngine for AstEngine<'s> {
  type Node = &'s SchemaType;
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn validate_leaf<'v, M: EvalMode<'v>>(&self, node: &'s SchemaType, val: &'v ConfigValue) -> Option<Result<(), M::Err>> {
    use ConfigValue as V;
    match (node, val) {
      (SchemaType::Boolean, V::Bool(_)) | (SchemaType::Optional { .. }, V::Null) => Some(Ok(())),
      (SchemaType::Integer { min, max, exclusive_min, exclusive_max, multiple_of }, V::Int(_) | V::Float(_)) => {
        let (lo, hi) = fold_i64_bounds(*min, *max, *exclusive_min, *exclusive_max);
        Some(check_i64::<M>(val, lo, hi, *multiple_of))
      }
      (SchemaType::Number { min, max, integer, exclusive_min, exclusive_max, multiple_of }, V::Int(_) | V::Float(_)) => {
        let (lo, hi, flags) = fold_f64_bounds(*min, *max, *integer, *exclusive_min, *exclusive_max);
        Some(check_f64::<M>(val, lo, hi, flags, *multiple_of))
      }
      (SchemaType::String { min_len, max_len, one_of, format }, V::String(s)) => {
        if (min_len.is_some() || max_len.is_some() || format.is_some())
          && let Err(e) = check_str::<M>(s, min_len.unwrap_or(0), max_len.unwrap_or(usize::MAX), *format)
        {
          return Some(Err(e));
        }
        if let Some(vals) = one_of
          && !ast_one_of_contains(vals, s)
        {
          return Some(Err(M::err_plain(|| format!("value must be one of {vals:?}"))));
        }
        Some(Ok(()))
      }
      _ => None,
    }
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn node_op(&self, node: &'s SchemaType) -> NodeOp<&'s SchemaType> {
    match node {
      SchemaType::Array { items, .. } => NodeOp::Array(items.as_ref()),
      SchemaType::Tuple { .. } => NodeOp::Tuple,
      SchemaType::Object { .. } => NodeOp::Object,
      SchemaType::Map { values, .. } => NodeOp::Map(values.as_ref()),
      SchemaType::Optional { inner } => NodeOp::Optional(inner.as_ref()),
      SchemaType::Union { .. } => NodeOp::Union,
      SchemaType::OneOf { .. } => NodeOp::OneOf,
      SchemaType::AllOf { .. } => NodeOp::AllOf,
      _ => NodeOp::Leaf,
    }
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn node_name(&self, node: &'s SchemaType) -> &'static str {
    node.name()
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn subtree_has_defaults(&self, node: &'s SchemaType, d: usize) -> bool {
    schema_has_defaults(node, d)
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn int_bounds(&self, node: &'s SchemaType) -> Option<(i64, i64)> {
    let SchemaType::Integer { min, max, exclusive_min, exclusive_max, multiple_of: None } = node else { return None };
    Some(fold_i64_bounds(*min, *max, *exclusive_min, *exclusive_max))
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn plain_str_bounds(&self, node: &'s SchemaType) -> Option<(usize, usize, Option<StringFormat>)> {
    let SchemaType::String { min_len, max_len, one_of: None, format } = node else { return None };
    Some((min_len.unwrap_or(0), max_len.unwrap_or(usize::MAX), *format))
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn array_bounds(&self, node: &'s SchemaType) -> (usize, usize, bool) {
    let SchemaType::Array { min_items, max_items, unique_items, .. } = node else { return (0, usize::MAX, false) };
    (min_items.unwrap_or(0), max_items.unwrap_or(usize::MAX), *unique_items)
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn map_bounds(&self, node: &'s SchemaType) -> (usize, usize) {
    let SchemaType::Map { min_properties, max_properties, .. } = node else { return (0, usize::MAX) };
    (min_properties.unwrap_or(0), max_properties.unwrap_or(usize::MAX))
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn tuple_info(&self, node: &'s SchemaType) -> (usize, usize, bool, usize, Option<&'s SchemaType>) {
    let SchemaType::Tuple { prefix_items, rest, min_items, max_items, unique_items } = node else { return (0, usize::MAX, false, 0, None) };
    let (max, rest_node) = match rest {
      TupleRest::Closed => (max_items.unwrap_or(usize::MAX).min(prefix_items.len()), None),
      TupleRest::Open => (max_items.unwrap_or(usize::MAX), None),
      TupleRest::Schema(s) => (max_items.unwrap_or(usize::MAX), Some(s.as_ref())),
    };
    (min_items.unwrap_or(0), max, *unique_items, prefix_items.len(), rest_node)
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn tuple_item(&self, node: &'s SchemaType, idx: usize) -> Option<&'s SchemaType> {
    let SchemaType::Tuple { prefix_items, .. } = node else { return None };
    prefix_items.get(idx)
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn eval_object<'v, M: EvalMode<'v>, const RESOLVE: bool>(&self, node: &'s SchemaType, entries: &'v ConfigObject, d: usize, out: &mut Option<ConfigValue>) -> Option<Result<(), M::Err>> {
    let SchemaType::Object { fields, additional, min_properties, max_properties } = node else { return None };
    Some(self.eval_object_ast::<M, RESOLVE>(fields, additional, (min_properties.unwrap_or(0), max_properties.unwrap_or(usize::MAX)), entries, d, out))
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn validate_array_fast<'v, M: EvalMode<'v>>(&self, items: &'s SchemaType, arr: &'v [ConfigValue], d: usize) -> Option<Result<(), M::Err>> {
    if arr.len() >= ARRAY_COMPILE_THRESHOLD && d + 1 < MAX_SCHEMA_DEPTH && should_compile_array_item(items) {
      return Some(validate_array_compiled::<M>(items, arr, d));
    }
    None
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn resolve_array_fast<'v, M: EvalMode<'v>>(
    &self, node: &'s SchemaType, items: &'s SchemaType, arr: &'v [ConfigValue], val: &'v ConfigValue, d: usize,
  ) -> Option<Result<Cow<'v, ConfigValue>, M::Err>> {
    let bounds = self.array_bounds(node);
    if arr.len() >= ARRAY_COMPILE_THRESHOLD && arr.len() >= bounds.0 && arr.len() <= bounds.1 && d + 1 < MAX_SCHEMA_DEPTH && should_compile_array_item(items) {
      return Some(resolve_array_compiled::<M>(bounds, items, arr, val, d));
    }
    None
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn visit_variants<R>(&self, node: &'s SchemaType, vbit: u8, filter: bool, need_mask: bool, mut f: impl FnMut(&'s SchemaType, u8) -> ControlFlow<R>) -> ControlFlow<R> {
    let (SchemaType::Union { variants } | SchemaType::OneOf { variants } | SchemaType::AllOf { variants }) = node else { return ControlFlow::Continue(()) };
    for v in variants {
      let m = if filter || need_mask { compute_kind_mask(v, 0) } else { 63 };
      if !filter || (m & vbit) != 0 {
        f(v, m)?;
      }
    }
    ControlFlow::Continue(())
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn variant_count(&self, node: &'s SchemaType) -> usize {
    match node {
      SchemaType::Union { variants } | SchemaType::OneOf { variants } | SchemaType::AllOf { variants } => variants.len(),
      _ => 0,
    }
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn probe_union_fast<T>(&self, node: &'s SchemaType, v: &ConfigValue, d: usize, mut try_match: impl FnMut(&'s SchemaType) -> Option<T>) -> Option<UnionProbe<T>> {
    if d + 1 >= MAX_SCHEMA_DEPTH {
      return None;
    }
    let ConfigValue::Object(entries) = v else { return None };
    match node {
      SchemaType::Union { variants } if variants.len() >= 2 && matches!(variants.first(), Some(SchemaType::Object { .. })) => {
        lookup_ast_union_tag(variants, entries).and_then(|i| try_match(&variants[i])).map(UnionProbe::Matched)
      }
      SchemaType::OneOf { variants } if variants.len() >= 2 => scan_ast_oneof_tag(variants, entries).map(|opt| opt.and_then(|i| try_match(&variants[i])).map_or(UnionProbe::None, UnionProbe::Matched)),
      _ => None,
    }
  }
}

#[cfg_attr(not(debug_assertions), inline(always))]
fn validate_array_items<'v, E: SchemaEngine, M: EvalMode<'v>>(eng: &E, items: E::Node, arr: &'v [ConfigValue], d: usize) -> Result<(), M::Err> {
  if arr.is_empty() {
    return Ok(());
  }
  if d + 1 >= MAX_SCHEMA_DEPTH {
    return Err(M::err_at(Seg::Index(0), depth_err));
  }
  if let Some(res) = eng.validate_array_fast::<M>(items, arr, d) {
    return res;
  }
  if let Some((min, max)) = eng.int_bounds(items) {
    validate_int_slice::<M>(arr, min, max, 0)?;
  } else if let Some((min_len, max_len, format)) = eng.plain_str_bounds(items) {
    for (i, item) in arr.iter().enumerate() {
      let ConfigValue::String(s) = item else { return Err(M::err_at(Seg::Index(i), || format!("expected string, got {}", item.kind()))) };
      check_str::<M>(s, min_len, max_len, format).map_err(|e| M::push_seg(e, Seg::Index(i)))?;
    }
  } else {
    for (i, item) in arr.iter().enumerate() {
      validate_node::<E, M>(eng, items, item, d + 1).map_err(|e| M::push_seg(e, Seg::Index(i)))?;
    }
  }
  Ok(())
}

fn validate_tuple<'v, E: SchemaEngine, M: EvalMode<'v>>(eng: &E, node: E::Node, arr: &'v [ConfigValue], d: usize) -> Result<(), M::Err> {
  let (min, max, unique, prefix_total, rest) = eng.tuple_info(node);
  check_arr_len::<M>(arr.len(), min, max)?;
  let (prefix_len, child_depth) = (arr.len().min(prefix_total), d + 1);
  if (prefix_len > 0 || (rest.is_some() && arr.len() > prefix_total)) && child_depth >= MAX_SCHEMA_DEPTH {
    return Err(M::err_at(Seg::Index(0), depth_err));
  }
  eng.validate_tuple_prefix::<M>(node, &arr[..prefix_len], child_depth)?;
  if let Some(rest_node) = rest
    && arr.len() > prefix_total
  {
    let rest_slice = &arr[prefix_total..];
    if let Some((lo, hi)) = eng.int_bounds(rest_node) {
      validate_int_slice::<M>(rest_slice, lo, hi, prefix_total)?;
    } else {
      for (i, item) in rest_slice.iter().enumerate() {
        validate_node::<E, M>(eng, rest_node, item, child_depth).map_err(|e| M::push_seg(e, Seg::Index(prefix_total + i)))?;
      }
    }
  }
  check_unique::<M>(unique, arr)
}

#[cold]
fn collect_union_reasons<E: SchemaEngine, const RESOLVE: bool>(eng: &E, node: E::Node, v: &ConfigValue, d: usize) -> Vec<(String, String)> {
  let (vbit, at_limit, mut idx) = (val_bit(v), d + 1 >= MAX_SCHEMA_DEPTH, 0usize);
  let mut reasons = Vec::with_capacity(eng.variant_count(node).min(MAX_UNION_REASONS));
  let _ = eng.visit_variants(node, 63, false, true, |var, mask| {
    if idx >= MAX_UNION_REASONS {
      return ControlFlow::Break(());
    }
    idx += 1;
    if !at_limit && (mask & vbit) == 0 {
      let (mut leaf, mut ld) = (var, d + 1);
      while let NodeOp::Optional(inner) = eng.node_op(leaf)
        && ld < MAX_SCHEMA_DEPTH
      {
        (leaf, ld) = (inner, ld + 1);
      }
      reasons.push(("$".into(), format!("expected {}, got {}", if ld >= MAX_SCHEMA_DEPTH { "schema" } else { eng.node_name(leaf) }, v.kind())));
    } else if let Some(raw) = if RESOLVE { resolve_node::<E, Detailed>(eng, var, v, d + 1).err() } else { validate_node::<E, Detailed>(eng, var, v, d + 1).err() } {
      let e = raw.into_schema_error();
      reasons.push((e.path, e.message));
    }
    ControlFlow::Continue(())
  });
  reasons
}

#[cfg_attr(not(debug_assertions), inline(always))]
fn eval_union<'v, E: SchemaEngine, M: EvalMode<'v>, T, const RESOLVE: bool, const EXCLUSIVE: bool>(
  eng: &E, node: E::Node, v: &'v ConfigValue, d: usize, mut try_match: impl FnMut(E::Node) -> Option<T>,
) -> Result<T, M::Err> {
  let child_depth = d + 1;
  let probe = eng.probe_union_fast(node, v, d, &mut try_match).unwrap_or_else(|| {
    let mut matched_one = None::<T>;
    match eng.visit_variants(node, val_bit(v), child_depth < MAX_SCHEMA_DEPTH, false, |var, _| {
      if matched_one.is_none() {
        if let Some(m) = try_match(var) {
          if !EXCLUSIVE {
            return ControlFlow::Break(UnionProbe::Matched(m));
          }
          matched_one = Some(m);
        }
      } else if if RESOLVE { resolve_node::<E, Silent>(eng, var, v, child_depth).is_ok() } else { validate_node::<E, Silent>(eng, var, v, child_depth).is_ok() } {
        return ControlFlow::Break(UnionProbe::Ambiguous);
      }
      ControlFlow::Continue(())
    }) {
      ControlFlow::Break(p) => p,
      ControlFlow::Continue(()) => matched_one.map_or(UnionProbe::None, UnionProbe::Matched),
    }
  });
  match probe {
    UnionProbe::Matched(m) => Ok(m),
    UnionProbe::Ambiguous => Err(M::err_plain(|| format!("value matched more than one oneOf variant for a {}", v.kind()))),
    UnionProbe::None if M::SILENT => Err(M::err_plain(String::new)),
    UnionProbe::None => Err(M::err_union(v.kind(), collect_union_reasons::<E, RESOLVE>(eng, node, v, d), eng.variant_count(node))),
  }
}

#[cfg_attr(not(debug_assertions), inline(always))]
fn validate_union<'v, E: SchemaEngine, M: EvalMode<'v>, const EXCLUSIVE: bool>(eng: &E, node: E::Node, v: &'v ConfigValue, d: usize) -> Result<(), M::Err> {
  let child_depth = d + 1;
  eval_union::<E, M, (), false, EXCLUSIVE>(eng, node, v, d, |var| {
    if child_depth < MAX_SCHEMA_DEPTH {
      if let ConfigValue::Object(entries) = v {
        if let Some(res) = eng.eval_object::<Silent, false>(var, entries, child_depth, &mut None) {
          return res.ok();
        }
      } else if let Some(res) = eng.validate_leaf::<Silent>(var, v) {
        return res.ok();
      }
    }
    validate_node::<E, Silent>(eng, var, v, child_depth).ok()
  })
}

fn validate_node<'v, E: SchemaEngine, M: EvalMode<'v>>(eng: &E, node: E::Node, val: &'v ConfigValue, d: usize) -> Result<(), M::Err> {
  use ConfigValue as V;
  if d >= MAX_SCHEMA_DEPTH {
    return Err(M::err_plain(depth_err));
  }
  if !matches!(val, V::Array(_) | V::Object(_))
    && let Some(res) = eng.validate_leaf::<M>(node, val)
  {
    return res;
  }
  match (eng.node_op(node), val) {
    (NodeOp::StringOneOf, V::String(s)) => eng.check_string_one_of::<M>(node, s),
    (NodeOp::Array(items), V::Array(arr)) => {
      let (min, max, unique) = eng.array_bounds(node);
      check_arr_len::<M>(arr.len(), min, max)?;
      validate_array_items::<E, M>(eng, items, arr, d)?;
      check_unique::<M>(unique, arr)
    }
    (NodeOp::Tuple, V::Array(arr)) => validate_tuple::<E, M>(eng, node, arr, d),
    (NodeOp::Object, V::Object(entries)) => eng.eval_object::<M, false>(node, entries, d, &mut None).unwrap_or(Ok(())),
    (NodeOp::Map(values), V::Object(entries)) => {
      let (min, max) = eng.map_bounds(node);
      check_obj_props::<M>(entries.len(), min, max)?;
      entries.iter().try_for_each(|(k, v)| validate_node::<E, M>(eng, values, v, d + 1).map_err(|e| M::push_seg(e, Seg::Field(k))))
    }
    (NodeOp::Optional(inner), v) => validate_node::<E, M>(eng, inner, v, d + 1),
    (NodeOp::Union, v) => validate_union::<E, M, false>(eng, node, v, d),
    (NodeOp::OneOf, v) => validate_union::<E, M, true>(eng, node, v, d),
    (NodeOp::AllOf, v) => match eng.visit_variants(node, 63, false, false, |var, _| match validate_node::<E, M>(eng, var, v, d + 1) {
      Ok(()) => ControlFlow::Continue(()),
      Err(e) => ControlFlow::Break(e),
    }) {
      ControlFlow::Continue(()) => Ok(()),
      ControlFlow::Break(e) => Err(e),
    },
    (_, got) => Err(M::err_plain(|| format!("expected {}, got {}", eng.node_name(node), got.kind()))),
  }
}

fn resolve_seq<'v, E: SchemaEngine, M: EvalMode<'v>>(
  eng: &E, (min, max, unique): (usize, usize, bool), arr: &'v [ConfigValue], val: &'v ConfigValue, d: usize, mut item_schema: impl FnMut(usize) -> Option<E::Node>,
) -> Result<Cow<'v, ConfigValue>, M::Err> {
  check_arr_len::<M>(arr.len(), min, max)?;
  let mut out: Option<Vec<ConfigValue>> = None;
  for (i, item) in arr.iter().enumerate() {
    let Some(item_node) = item_schema(i) else {
      if let Some(v) = &mut out {
        v.push(item.clone());
      }
      continue;
    };
    let res = resolve_node::<E, M>(eng, item_node, item, d + 1).map_err(|e| M::push_seg(e, Seg::Index(i)))?;
    if out.is_some() || matches!(res, Cow::Owned(_)) {
      cow_push(&mut out, arr, i, res.into_owned());
    }
  }
  check_unique::<M>(unique, out.as_deref().unwrap_or(arr))?;
  Ok(out.map_or(Cow::Borrowed(val), |v| Cow::Owned(ConfigValue::Array(v))))
}

fn resolve_owned_val<'v, E: SchemaEngine, M: EvalMode<'v>>(eng: &E, node: E::Node, val: &ConfigValue, d: usize, field: Option<&str>) -> Result<Option<ConfigValue>, M::Err> {
  if M::SILENT {
    resolve_node::<E, Silent>(eng, node, val, d).map(cow_into_owned).map_err(|()| M::err_plain(String::new))
  } else {
    resolve_node::<E, Detailed>(eng, node, val, d).map(cow_into_owned).map_err(|e| {
      M::err_raw(|| {
        let owned = e.into_owned_segs();
        match field {
          Some(f) => Detailed::push_seg(owned, Seg::OwnedField(f.to_owned())),
          None => owned,
        }
      })
    })
  }
}

fn resolve_node<'v, E: SchemaEngine, M: EvalMode<'v>>(eng: &E, node: E::Node, val: &'v ConfigValue, d: usize) -> Result<Cow<'v, ConfigValue>, M::Err> {
  if !eng.has_defaults(node) {
    validate_node::<E, M>(eng, node, val, d)?;
    return Ok(Cow::Borrowed(val));
  }
  use ConfigValue as V;
  if d >= MAX_SCHEMA_DEPTH {
    return Err(M::err_plain(depth_err));
  }
  if !matches!(val, V::Array(_) | V::Object(_))
    && let Some(res) = eng.validate_leaf::<M>(node, val)
  {
    return res.map(|()| Cow::Borrowed(val));
  }
  match (eng.node_op(node), val) {
    (NodeOp::StringOneOf, V::String(s)) => eng.check_string_one_of::<M>(node, s).map(|()| Cow::Borrowed(val)),
    (NodeOp::Array(items), V::Array(arr)) => {
      if !eng.subtree_has_defaults(items, d + 1) {
        let (min, max, unique) = eng.array_bounds(node);
        check_arr_len::<M>(arr.len(), min, max)?;
        validate_array_items::<E, M>(eng, items, arr, d)?;
        check_unique::<M>(unique, arr)?;
        return Ok(Cow::Borrowed(val));
      }
      if let Some(res) = eng.resolve_array_fast::<M>(node, items, arr, val, d) {
        return res;
      }
      resolve_seq::<E, M>(eng, eng.array_bounds(node), arr, val, d, |_| Some(items))
    }
    (NodeOp::Tuple, V::Array(arr)) => {
      let (min, max, unique, _, rest) = eng.tuple_info(node);
      resolve_seq::<E, M>(eng, (min, max, unique), arr, val, d, |i| eng.tuple_item(node, i).or(rest))
    }
    (NodeOp::Object, V::Object(entries)) => {
      let mut out = None;
      eng.eval_object::<M, true>(node, entries, d, &mut out).unwrap_or(Ok(()))?;
      Ok(out.map_or(Cow::Borrowed(val), Cow::Owned))
    }
    (NodeOp::Map(values), V::Object(entries)) => {
      let (min, max) = eng.map_bounds(node);
      check_obj_props::<M>(entries.len(), min, max)?;
      if !eng.subtree_has_defaults(values, d + 1) {
        entries.iter().try_for_each(|(k, v)| validate_node::<E, M>(eng, values, v, d + 1).map_err(|e| M::push_seg(e, Seg::Field(k))))?;
        return Ok(Cow::Borrowed(val));
      }
      let mut out: Option<Vec<(String, ConfigValue)>> = None;
      for (i, (k, v)) in entries.iter().enumerate() {
        let res = resolve_node::<E, M>(eng, values, v, d + 1).map_err(|e| M::push_seg(e, Seg::Field(k)))?;
        if out.is_some() || matches!(res, Cow::Owned(_)) {
          cow_push(&mut out, entries, i, (k.clone(), res.into_owned()));
        }
      }
      Ok(out.map_or(Cow::Borrowed(val), |e| Cow::Owned(V::Object(ConfigObject::from_unique_entries(e)))))
    }
    (NodeOp::Optional(inner), v) => resolve_node::<E, M>(eng, inner, v, d + 1),
    (NodeOp::Union, v) => eval_union::<E, M, _, true, false>(eng, node, v, d, |var| resolve_node::<E, Silent>(eng, var, v, d + 1).ok()),
    (NodeOp::OneOf, v) => eval_union::<E, M, _, true, true>(eng, node, v, d, |var| resolve_node::<E, Silent>(eng, var, v, d + 1).ok()),
    (NodeOp::AllOf, v) => {
      let mut cur = Cow::Borrowed(v);
      match eng.visit_variants(node, 63, false, false, |var, _| {
        let next = match std::mem::replace(&mut cur, Cow::Borrowed(v)) {
          Cow::Borrowed(bv) => resolve_node::<E, M>(eng, var, bv, d + 1),
          Cow::Owned(owned) => resolve_owned_val::<E, M>(eng, var, &owned, d + 1, None).map(|n| Cow::Owned(n.unwrap_or(owned))),
        };
        match next {
          Ok(c) => {
            cur = c;
            ControlFlow::Continue(())
          }
          Err(e) => ControlFlow::Break(e),
        }
      }) {
        ControlFlow::Continue(()) => Ok(cur),
        ControlFlow::Break(e) => Err(e),
      }
    }
    (_, got) => Err(M::err_plain(|| format!("expected {}, got {}", eng.node_name(node), got.kind()))),
  }
}

impl SchemaType {
  pub fn compile(&self) -> CompiledSchema {
    CompiledSchema::compile_from(self)
  }
  pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> {
    validate_node::<AstEngine<'_>, Detailed>(&AstEngine(std::marker::PhantomData), self, value, 0).map_err(|e| e.into_schema_error())
  }
  pub fn resolve(&self, value: &ConfigValue) -> Result<ConfigValue, SchemaError> {
    if !matches!(self, Self::Union { variants } | Self::OneOf { variants } if variants.len() > 8) && !schema_has_defaults(self, 0) {
      return self.validate(value).map(|()| value.clone());
    }
    resolve_node::<AstEngine<'_>, Detailed>(&AstEngine(std::marker::PhantomData), self, value, 0).map(Cow::into_owned).map_err(|e| e.into_schema_error())
  }
}
