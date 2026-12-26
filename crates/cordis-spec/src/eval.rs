use crate::format::check_format;
use crate::schema::{Field, MAX_SCHEMA_DEPTH, ObjectAdditional, SchemaType, StringFormat, TupleRest};
use crate::value::{
  ConfigObject, ConfigValue, I64_MIN_F64, SlotTable, SmallStrTable, cmp_i64_f64, deep_equal, f64_as_exact_i64, hash_config_value, hash_seed, hash_str_with_seed, key_fp, swar_match_mask,
};
use serde::{Deserialize, Serialize};
use std::{
  cell::RefCell,
  cmp::Ordering,
  collections::BTreeMap,
  fmt::{self, Write as _},
  ops::ControlFlow,
  thread::LocalKey,
};

const MAX_UNION_REASONS: usize = 8;
const ONE_OF_INDEX_THRESHOLD: usize = 8;
const OBJECT_FIELD_HASH_THRESHOLD: usize = 8;
const UNIQUE_LINEAR_THRESHOLD: usize = 8;
const ARRAY_COMPILE_THRESHOLD: usize = 16;
const AST_CACHE_SLOTS: usize = 8;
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

#[derive(Clone, Copy)]
pub(super) enum PathPart<'a> {
  Field(&'a str),
  Index(usize),
}
pub(super) fn format_json_path<'a>(segs: impl IntoIterator<Item = PathPart<'a>>) -> String {
  segs.into_iter().fold(String::from("$"), |mut p, s| {
    let _ = match s {
      PathPart::Field(k) => write!(p, ".{k}"),
      PathPart::Index(i) => write!(p, "[{i}]"),
    };
    p
  })
}

enum Seg<'a> {
  Field(&'a str),
  OwnedField(String),
  Index(usize),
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
  fn into_owned_segs(self) -> Box<RawError<'static>> {
    let rev_segs = self
      .rev_segs
      .into_iter()
      .map(|s| match s {
        Seg::Field(k) => Seg::OwnedField(k.to_owned()),
        Seg::OwnedField(k) => Seg::OwnedField(k),
        Seg::Index(i) => Seg::Index(i),
      })
      .collect();
    Box::new(RawError { rev_segs, msg: self.msg })
  }
  #[cold]
  #[inline(never)]
  fn into_schema_error(self) -> SchemaError {
    let path = format_json_path(self.rev_segs.iter().rev().map(|s| match s {
      Seg::Field(k) => PathPart::Field(k),
      Seg::OwnedField(k) => PathPart::Field(k.as_str()),
      Seg::Index(i) => PathPart::Index(*i),
    }));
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
  #[inline]
  fn err_plain(msg: impl FnOnce() -> String) -> Self::Err {
    Self::err_raw(|| RawError::boxed(msg()))
  }
  #[inline]
  fn err_at(seg: Seg<'a>, msg: impl FnOnce() -> String) -> Self::Err {
    Self::push_seg(Self::err_plain(msg), seg)
  }
}
trait EvalKind {
  const RESOLVE: bool;
  type Out: Default;
  fn from_opt(v: Option<ConfigValue>) -> Self::Out;
  fn into_opt(out: Self::Out) -> Option<ConfigValue>;
}
macro_rules! eval_tags {
  ($($t:item)+) => { $($t)+ };
}
eval_tags! {
  impl fmt::Display for SchemaError { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{}: {}", self.path, self.message) } }
  impl std::error::Error for SchemaError {}
  #[cold] #[inline(never)] fn depth_err() -> String { format!("schema validation nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})") }
  #[inline] fn val_kind_idx(v: &ConfigValue) -> usize { match v { ConfigValue::Null => 0, ConfigValue::Bool(_) => 1, ConfigValue::Int(_) | ConfigValue::Float(_) => 2, ConfigValue::String(_) => 3, ConfigValue::Array(_) => 4, ConfigValue::Object(_) => 5 } }
  #[inline] fn val_bit(v: &ConfigValue) -> u8 { 1u8 << val_kind_idx(v) }
  fn push_idx<T>(v: &mut Vec<T>, x: T) -> u32 { v.push(x); v.len() as u32 - 1 }
  #[inline(always)] fn eq_span(bytes: &[u8], (start, len): Span, key: &[u8]) -> bool { len as usize == key.len() && bytes.get(start as usize..start as usize + key.len()) == Some(key) }
  #[inline(always)] fn slice_str(strings: &str, (start, len): Span) -> &str { &strings[start as usize..(start + len) as usize] }
  #[inline] fn extract_string_tag(field: &Field) -> Option<&str> { match &field.schema { SchemaType::String { one_of: Some(vals), .. } if field.required && field.default.is_none() && vals.len() == 1 => Some(&vals[0]), SchemaType::Const(ConfigValue::String(s)) if field.required && field.default.is_none() => Some(s.as_str()), _ => None } }
  #[cfg(feature = "json-schema-import")] pub(super) fn can_match_null(s: &SchemaType) -> bool { (compute_kind_mask(s, 0) & 1) != 0 }
  fn variant_tag_eq(var: &SchemaType, field: &str, expected: &str) -> bool { matches!(var, SchemaType::Object { fields, .. } if fields.get(field).and_then(extract_string_tag) == Some(expected)) }
  fn build_ast_tag(variants: &[SchemaType]) -> Option<AstTagIndex> { let (f, h, seed, tags, t) = detect_tag(variants)?; Some((f.to_owned(), h, seed, t, (*tags.first()?).to_owned(), (*tags.last()?).to_owned())) }
  #[inline(never)] fn eval_array_compiled<'v, M: EvalMode<'v>, K: EvalKind>(unique: bool, items: &SchemaType, arr: &'v [ConfigValue], d: usize) -> Result<K::Out, M::Err> {
    let c = CompiledSchema::compile_from_at(items, d + 1);
    if K::RESOLVE { resolve_seq::<CompiledSchema, M>(&c, unique, arr, d, |_| Some(0)).map(K::from_opt) } else { validate_array_items::<CompiledSchema, M>(&c, 0, arr, d).map(|()| K::Out::default()) }
  }
  struct Detailed;
  impl<'a> EvalMode<'a> for Detailed {
    type Err = Box<RawError<'a>>; const SILENT: bool = false;
    #[inline] fn err_raw(raw: impl FnOnce() -> Box<RawError<'a>>) -> Self::Err { raw() }
    #[inline] fn push_seg(mut err: Self::Err, seg: Seg<'a>) -> Self::Err { err.rev_segs.push(seg); err }
  }
  struct Silent;
  impl<'a> EvalMode<'a> for Silent {
    type Err = (); const SILENT: bool = true;
    #[inline] fn err_raw(_: impl FnOnce() -> Box<RawError<'a>>) {}
    #[inline] fn push_seg(_: (), _: Seg<'a>) {}
  }
  struct Validate;
  impl EvalKind for Validate {
    const RESOLVE: bool = false; type Out = ();
    #[inline] fn from_opt(_: Option<ConfigValue>) {}
    #[inline] fn into_opt((): ()) -> Option<ConfigValue> { None }
  }
  struct Resolve;
  impl EvalKind for Resolve {
    const RESOLVE: bool = true; type Out = Option<ConfigValue>;
    #[inline] fn from_opt(v: Option<ConfigValue>) -> Option<ConfigValue> { v }
    #[inline] fn into_opt(out: Option<ConfigValue>) -> Option<ConfigValue> { out }
  }
}

#[inline]
pub(super) fn fold_i64_bounds(min: Option<i64>, max: Option<i64>, excl_min: Option<i64>, excl_max: Option<i64>) -> (i64, i64) {
  if excl_min == Some(i64::MAX) || excl_max == Some(i64::MIN) {
    return (1, 0);
  }
  (excl_min.map_or(min.unwrap_or(i64::MIN), |e| min.unwrap_or(i64::MIN).max(e + 1)), excl_max.map_or(max.unwrap_or(i64::MAX), |e| max.unwrap_or(i64::MAX).min(e - 1)))
}
#[inline]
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

#[cfg_attr(not(debug_assertions), inline(always))]
fn check_i64_ok(val: &ConfigValue, min: i64, max: i64) -> bool {
  match *val {
    ConfigValue::Int(i) => i >= min && i <= max,
    ConfigValue::Float(f) => f64_as_exact_i64(f).is_some_and(|i| i >= min && i <= max),
    _ => false,
  }
}
#[cold]
#[inline(never)]
fn check_i64_err<'a>(val: &ConfigValue, min: i64, max: i64) -> Box<RawError<'a>> {
  RawError::boxed(match *val {
    ConfigValue::Int(i) if i < min => format!("{i} is below the minimum {min}"),
    ConfigValue::Int(i) => format!("{i} is above the maximum {max}"),
    ConfigValue::Float(f) => float_int_err(f, true).unwrap_or_else(|| if (f as i64) < min { format!("{f} is below the minimum {min}") } else { format!("{f} is above the maximum {max}") }),
    _ => format!("expected number, got {}", val.kind()),
  })
}
#[cfg_attr(not(debug_assertions), inline(always))]
fn check_i64<'a, M: EvalMode<'a>>(val: &ConfigValue, min: i64, max: i64, mult: Option<i64>) -> Result<(), M::Err> {
  if !check_i64_ok(val, min, max) {
    return Err(M::err_raw(|| check_i64_err(val, min, max)));
  }
  if let Some(step) = mult {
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
  }
  Ok(())
}

#[inline(never)]
fn all_ints_in_range(arr: &[ConfigValue], min: i64, max: i64) -> bool {
  let check_all = |ok: &dyn Fn(&ConfigValue) -> bool| {
    let (chunks, rem) = arr.as_chunks::<8>();
    chunks.iter().all(|c| ok(&c[0]) & ok(&c[1]) & ok(&c[2]) & ok(&c[3]) & ok(&c[4]) & ok(&c[5]) & ok(&c[6]) & ok(&c[7])) && rem.iter().all(ok)
  };
  if min == 0 {
    return check_all(&|v| matches!(*v, ConfigValue::Int(n) if (n as u64) <= max as u64));
  }
  let (lo, span) = (min as u64, (max as u64).wrapping_sub(min as u64));
  check_all(&|v| matches!(*v, ConfigValue::Int(n) if (n as u64).wrapping_sub(lo) <= span))
}
#[cold]
#[inline(never)]
fn validate_int_slice_slow<'a, M: EvalMode<'a>>(arr: &'a [ConfigValue], min: i64, max: i64, base_idx: usize) -> Result<(), M::Err> {
  arr.iter().enumerate().try_for_each(|(i, item)| if check_i64_ok(item, min, max) { Ok(()) } else { Err(M::push_seg(M::err_raw(|| check_i64_err(item, min, max)), Seg::Index(base_idx + i))) })
}
#[cfg_attr(not(debug_assertions), inline(always))]
fn validate_int_slice<'a, M: EvalMode<'a>>(arr: &'a [ConfigValue], min: i64, max: i64, base_idx: usize) -> Result<(), M::Err> {
  if min <= max && all_ints_in_range(arr, min, max) { Ok(()) } else { validate_int_slice_slow::<M>(arr, min, max, base_idx) }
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
    ConfigValue::Float(f) => match float_int_err(f, (flags & NUM_INTEGER) != 0) {
      Some(m) => return RawError::boxed(m),
      None => (f.to_string(), f.partial_cmp(&min), f.partial_cmp(&max)),
    },
    ConfigValue::Int(i) => (i.to_string(), cmp_i64_f64(i, min), cmp_i64_f64(i, max)),
    _ => return RawError::boxed(format!("expected number, got {}", val.kind())),
  };
  for (has, ord, b, bad, excl, is_min) in
    [((flags & NUM_HAS_MIN) != 0, o_min, min, Ordering::Less, (flags & NUM_EXCL_MIN) != 0, true), ((flags & NUM_HAS_MAX) != 0, o_max, max, Ordering::Greater, (flags & NUM_EXCL_MAX) != 0, false)]
  {
    match (has, ord) {
      (true, None) => return RawError::boxed(format!("invalid {} bound {b}", if is_min { "minimum" } else { "maximum" })),
      (true, Some(o)) if o == bad || (excl && o == Ordering::Equal) => {
        let rel = match (is_min, excl) {
          (true, true) => "must be greater than",
          (true, false) => "is below the minimum",
          (false, true) => "must be less than",
          (false, false) => "is above the maximum",
        };
        return RawError::boxed(format!("{fv} {rel} {b}"));
      }
      _ => {}
    }
  }
  RawError::boxed(format!("expected number, got {}", val.kind()))
}
fn check_f64_multiple_of<'a, M: EvalMode<'a>>(val: &ConfigValue, step: f64) -> Result<(), M::Err> {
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
fn check_f64<'a, M: EvalMode<'a>>(val: &ConfigValue, min: f64, max: f64, flags: u8, mult: Option<f64>) -> Result<(), M::Err> {
  if !check_f64_ok(val, min, max, flags) {
    return Err(M::err_raw(|| check_f64_err(val, min, max, flags)));
  }
  mult.map_or(Ok(()), |step| check_f64_multiple_of::<M>(val, step))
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
fn check_len<'a, M: EvalMode<'a>>(len: usize, min: usize, max: usize, noun: &str) -> Result<(), M::Err> {
  if len < min || len > max { Err(M::err_plain(|| if len < min { format!("fewer than {min} {noun}") } else { format!("more than {max} {noun}") })) } else { Ok(()) }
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

type DetectedTag<'a> = (&'a str, u64, u64, Vec<&'a str>, Option<SlotTable>);
fn detect_tag(variants: &[SchemaType]) -> Option<DetectedTag<'_>> {
  let SchemaType::Object { fields: first, .. } = (variants.len() >= 2).then(|| variants.first()).flatten()? else { return None };
  let seed = hash_seed();
  'cand: for (k, _) in first.iter().filter(|(_, f)| extract_string_tag(f).is_some()) {
    let mut seen = SmallStrTable::with_capacity_and_seed(variants.len(), seed);
    for var in variants {
      let SchemaType::Object { fields, .. } = var else { return None };
      if !fields.get(k).and_then(extract_string_tag).is_some_and(|tag| seen.insert_if_absent(tag, ())) {
        continue 'cand;
      }
    }
    return Some((k.as_str(), hash_str_with_seed(k, seed), seed, seen.entries.into_iter().map(|(t, ())| t).collect(), seen.table));
  }
  None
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
    SchemaType::Const(v) => val_bit(v),
    SchemaType::Enum(vals) => vals.iter().fold(0u8, |acc, v| acc | val_bit(v)),
  }
}

type Span = (u32, u32);
type CompiledField = (Span, u32, u32);
type CompiledStrSet = (Span, u64, Option<SlotTable>);
type CompiledEnum = (Span, Option<SlotTable>);
type CompiledTag = (Span, u64, CompiledStrSet);
type CompiledOneOf = (usize, usize, Option<StringFormat>, bool, CompiledStrSet);
type CompiledUnion = (Span, u8, [u32; 6], Option<CompiledTag>);
type CompiledDefault = (u32, ConfigValue, u8, bool);

#[cfg_attr(not(debug_assertions), inline(always))]
fn find_str_set((spans_sp, seed, table): &CompiledStrSet, bytes: &[u8], spans: &[Span], key: &str) -> Option<usize> {
  let (kb, s) = (key.as_bytes(), &spans[spans_sp.0 as usize..(spans_sp.0 + spans_sp.1) as usize]);
  match table {
    None => s.iter().position(|&sp| eq_span(bytes, sp, kb)),
    Some(t) => t.get_hashed(hash_str_with_seed(key, *seed), |i| eq_span(bytes, s[i], kb)),
  }
}
#[cfg_attr(not(debug_assertions), inline(always))]
fn compiled_enum_contains((span, table): &CompiledEnum, vals: &[ConfigValue], target: &ConfigValue) -> bool {
  let slice = &vals[span.0 as usize..(span.0 + span.1) as usize];
  match table {
    None => slice.iter().any(|v| deep_equal(v, target)),
    Some(t) => t.get_hashed(hash_config_value(target), |i| deep_equal(&slice[i], target)).is_some(),
  }
}

#[derive(Debug, Clone)]
struct CompiledObject {
  fields: Span,
  additional: u32,
  min_properties: usize,
  max_properties: usize,
  small_fps: u64,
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
      None => {
        let mut m = swar_match_mask(self.small_fps, key_fp(kb), fields.len());
        while m != 0 {
          let i = (m.trailing_zeros() >> 3) as usize;
          if eq_span(bytes, fields[i].0, kb) {
            return Some(i);
          }
          m &= m - 1;
        }
        None
      }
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
  Integer { min: i64, max: i64 },
  IntegerEx(u32),
  String { min_len: usize, max_len: usize, format: Option<StringFormat> },
  StringConst(Span),
  StringOneOf(u32),
  Array(u32),
  Tuple(u32),
  Object(u32),
  Union(u32),
  OneOf(u32),
  AllOf(Span),
  Optional(u32),
  Map(u32),
  Const(u32),
  Enum(u32),
  DepthExceeded,
}
const _: () = assert!(std::mem::size_of::<CompiledNode>() <= 24);

enum UnionProbe<T> {
  Matched(T),
  Ambiguous,
  None,
}

#[derive(Debug, Clone, Default)]
pub struct CompiledSchema {
  nodes: Vec<CompiledNode>,
  has_defaults: Vec<bool>,
  numbers: Vec<(f64, f64, u8, Option<f64>)>,
  integers_ex: Vec<(i64, i64, i64)>,
  ops: Vec<NodeOp<u32>>,
  objects: Vec<CompiledObject>,
  fields: Vec<CompiledField>,
  defaults: Vec<CompiledDefault>,
  unions: Vec<CompiledUnion>,
  variants: Vec<u32>,
  variant_masks: Vec<u8>,
  one_ofs: Vec<CompiledOneOf>,
  consts: Vec<ConfigValue>,
  enums: Vec<CompiledEnum>,
  enum_vals: Vec<ConfigValue>,
  tuples: Vec<(Span, u32, usize, usize, bool)>,
  strings: String,
  str_spans: Vec<Span>,
}
impl CompiledSchema {
  eval_tags! {
    fn push_str(&mut self, s: &str) -> Span { let start = self.strings.len() as u32; self.strings.push_str(s); (start, s.len() as u32) }
    #[inline(always)] fn obj_fields(&self, obj: &CompiledObject) -> &[CompiledField] { &self.fields[obj.fields.0 as usize..(obj.fields.0 + obj.fields.1) as usize] }
    #[inline(always)] fn variant_slice(&self, (start, len): Span) -> &[u32] { &self.variants[start as usize..(start + len) as usize] }
    pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> { eval_node::<Self, Detailed, Validate>(self, 0, value, 0).map_err(|e| e.into_schema_error()) }
    pub fn resolve(&self, value: &ConfigValue) -> Result<ConfigValue, SchemaError> {
      if !self.has_defaults[0] { return self.validate(value).map(|()| value.clone()); }
      eval_node::<Self, Detailed, Resolve>(self, 0, value, 0).map(|o| o.unwrap_or_else(|| value.clone())).map_err(|e| e.into_schema_error())
    }
  }
  fn push_str_set<'a>(&mut self, vals: impl IntoIterator<Item = &'a str>, seed: u64, table: Option<SlotTable>) -> CompiledStrSet {
    let start = self.str_spans.len() as u32;
    for v in vals {
      let sp = self.push_str(v);
      self.str_spans.push(sp);
    }
    ((start, self.str_spans.len() as u32 - start), seed, table)
  }
  fn compile_from_at(schema: &SchemaType, start_depth: usize) -> Self {
    let mut compiled = Self { nodes: Vec::with_capacity(32), has_defaults: Vec::with_capacity(32), fields: Vec::with_capacity(16), strings: String::with_capacity(128), ..Self::default() };
    compiled.compile_node(schema, start_depth);
    for di in (0..compiled.defaults.len()).rev() {
      let (node, start_d) = (compiled.defaults[di].0, usize::from(compiled.defaults[di].2));
      if let Ok(out) = eval_node::<Self, Silent, Resolve>(&compiled, node, &compiled.defaults[di].1, start_d) {
        if let Some(v) = out {
          compiled.defaults[di].1 = v;
        }
        compiled.defaults[di].3 = true;
      }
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
        (CompiledNode::Number(push_idx(&mut self.numbers, (min, max, flags, *multiple_of))), false)
      }
      SchemaType::Integer { min, max, exclusive_min, exclusive_max, multiple_of } => {
        let (min, max) = fold_i64_bounds(*min, *max, *exclusive_min, *exclusive_max);
        (multiple_of.map_or(CompiledNode::Integer { min, max }, |m| CompiledNode::IntegerEx(push_idx(&mut self.integers_ex, (min, max, m)))), false)
      }
      SchemaType::String { min_len, max_len, one_of: None, format } => (CompiledNode::String { min_len: min_len.unwrap_or(0), max_len: max_len.unwrap_or(usize::MAX), format: *format }, false),
      SchemaType::String { min_len, max_len, one_of: Some(vals), format } => {
        if min_len.is_none() && max_len.is_none() && format.is_none() && vals.len() == 1 {
          (CompiledNode::StringConst(self.push_str(&vals[0])), false)
        } else {
          let seed = hash_seed();
          let table = (vals.len() >= ONE_OF_INDEX_THRESHOLD).then(|| SlotTable::build(vals.len(), |i| hash_str_with_seed(&vals[i], seed)));
          let set = self.push_str_set(vals.iter().map(String::as_str), seed, table);
          let hc = min_len.is_some() || max_len.is_some() || format.is_some();
          (CompiledNode::StringOneOf(push_idx(&mut self.one_ofs, (min_len.unwrap_or(0), max_len.unwrap_or(usize::MAX), *format, hc, set))), false)
        }
      }
      SchemaType::Array { items, max_items, min_items, unique_items } => {
        let (c, hd) = self.compile_node(items, depth + 1);
        (CompiledNode::Array(push_idx(&mut self.ops, NodeOp::Array(c, min_items.unwrap_or(0), max_items.unwrap_or(usize::MAX), *unique_items))), hd)
      }
      SchemaType::Optional { inner } => {
        let (c, hd) = self.compile_node(inner, depth + 1);
        (CompiledNode::Optional(c), hd)
      }
      SchemaType::Map { values, min_properties, max_properties } => {
        let (c, hd) = self.compile_node(values, depth + 1);
        (CompiledNode::Map(push_idx(&mut self.ops, NodeOp::Map(c, min_properties.unwrap_or(0), max_properties.unwrap_or(usize::MAX)))), hd)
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
          let def_idx = f.default.as_ref().map_or(NO_UNIQUE, |dval| {
            const _: () = assert!(MAX_SCHEMA_DEPTH <= u8::MAX as usize);
            any_def = true;
            wide.as_mut().map_or_else(|| def_inline |= 1u64 << i, |w| w.1[i >> 6] |= 1u64 << (i & 63));
            push_idx(&mut self.defaults, (0, dval.clone(), (depth + 1) as u8, false))
          });
          let name = self.push_str(k);
          self.fields.push((name, 0, def_idx));
        }
        for (i, f) in fields.values().enumerate() {
          let (cn, chd) = self.compile_node(&f.schema, depth + 1);
          any_def |= chd;
          let cf = &mut self.fields[fields_start + i];
          cf.1 = cn;
          if cf.2 != NO_UNIQUE {
            self.defaults[cf.2 as usize].0 = cn;
          }
        }
        let additional = match additional {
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
          (0u64, Some((seed, SlotTable::build(fs.len(), |i| hash_str_with_seed(slice_str(&self.strings, fs[i].0), seed)))))
        } else {
          (fs.iter().enumerate().fold(0u64, |fps, (i, cf)| fps | (u64::from(key_fp(slice_str(&self.strings, cf.0).as_bytes())) << (i << 3))), None)
        };
        let oid = push_idx(
          &mut self.objects,
          CompiledObject {
            fields: (fields_start as u32, fields_len as u32),
            additional,
            min_properties: min_properties.unwrap_or(0),
            max_properties: max_properties.unwrap_or(usize::MAX),
            small_fps,
            lookup,
            req_inline: [req_inline],
            def_inline: [def_inline],
            wide_masks: wide,
          },
        );
        (CompiledNode::Object(oid), any_def)
      }
      SchemaType::Union { variants } | SchemaType::OneOf { variants } => {
        let tag = detect_tag(variants).map(|(f, h, seed, tags, t)| (self.push_str(f), h, self.push_str_set(tags, seed, t)));
        let (vspan, any_def) = self.compile_variants(variants, depth + 1, true);
        let (mut all_mask, mut twice, mut unique_by_kind) = (0u8, 0u8, [NO_UNIQUE; 6]);
        let (ms, vs) = (&self.variant_masks[vspan.0 as usize..(vspan.0 + vspan.1) as usize], &self.variants[vspan.0 as usize..(vspan.0 + vspan.1) as usize]);
        for &m in ms {
          twice |= all_mask & m;
          all_mask |= m;
        }
        for (k, slot) in unique_by_kind.iter_mut().enumerate() {
          if ((all_mask & !twice) & (1u8 << k)) != 0
            && let Some(i) = ms.iter().position(|&m| (m & (1u8 << k)) != 0)
          {
            *slot = vs[i];
          }
        }
        let uid = push_idx(&mut self.unions, (vspan, all_mask, unique_by_kind, tag));
        (if matches!(schema, SchemaType::OneOf { .. }) { CompiledNode::OneOf(uid) } else { CompiledNode::Union(uid) }, any_def)
      }
      SchemaType::AllOf { variants } => {
        let (vspan, any_def) = self.compile_variants(variants, depth + 1, false);
        (CompiledNode::AllOf(vspan), any_def)
      }
      SchemaType::Tuple { prefix_items, rest, min_items, max_items, unique_items } => {
        let (prefix, mut any_def) = self.compile_variants(prefix_items, depth + 1, false);
        let (rest_node, folded_max) = match rest {
          TupleRest::Closed => (NO_UNIQUE, max_items.unwrap_or(usize::MAX).min(prefix_items.len())),
          TupleRest::Open => (NO_UNIQUE, max_items.unwrap_or(usize::MAX)),
          TupleRest::Schema(s) => {
            let (rn, rhd) = self.compile_node(s, depth + 1);
            any_def |= rhd;
            (rn, max_items.unwrap_or(usize::MAX))
          }
        };
        (CompiledNode::Tuple(push_idx(&mut self.tuples, (prefix, rest_node, min_items.unwrap_or(0), folded_max, *unique_items))), any_def)
      }
      SchemaType::Const(v) => (CompiledNode::Const(push_idx(&mut self.consts, v.clone())), false),
      SchemaType::Enum(vals) => {
        let start = self.enum_vals.len() as u32;
        self.enum_vals.extend(vals.iter().cloned());
        let table = (vals.len() >= ONE_OF_INDEX_THRESHOLD).then(|| SlotTable::build(vals.len(), |i| hash_config_value(&vals[i])));
        (CompiledNode::Enum(push_idx(&mut self.enums, ((start, vals.len() as u32), table))), false)
      }
    };
    self.nodes[idx] = node;
    self.has_defaults[idx] = has_def;
    (idx as u32, has_def)
  }
  fn compile_variants(&mut self, variants: &[SchemaType], child_depth: usize, with_masks: bool) -> (Span, bool) {
    let (start, len, mut any_def) = (self.variants.len(), variants.len(), false);
    self.variants.resize(start + len, 0);
    self.variant_masks.resize(start + len, 63);
    for (i, v) in variants.iter().enumerate() {
      let (vn, vhd) = self.compile_node(v, child_depth);
      any_def |= vhd;
      self.variants[start + i] = vn;
      if with_masks {
        self.variant_masks[start + i] = compute_kind_mask(v, 0);
      }
    }
    ((start as u32, len as u32), any_def)
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn eval_object<'v, M: EvalMode<'v>, K: EvalKind>(&self, obj: &CompiledObject, entries: &'v ConfigObject, d: usize) -> Result<K::Out, M::Err> {
    let fields = self.obj_fields(obj);
    if fields.len() <= 64 {
      self.eval_object_with::<M, K>(obj, fields, entries, d, &mut [0u64; 1])
    } else if fields.len() <= 256 {
      self.eval_object_with::<M, K>(obj, fields, entries, d, &mut [0u64; 4])
    } else {
      self.eval_object_with::<M, K>(obj, fields, entries, d, &mut vec![0u64; fields.len().div_ceil(64)])
    }
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn eval_object_with<'v, M: EvalMode<'v>, K: EvalKind>(&self, obj: &CompiledObject, fields: &[CompiledField], entries: &'v ConfigObject, d: usize, seen: &mut [u64]) -> Result<K::Out, M::Err> {
    if !K::RESOLVE {
      check_len::<M>(entries.len(), obj.min_properties, obj.max_properties, "properties")?;
    } else if entries.len() > obj.max_properties {
      return Err(M::err_plain(|| format!("more than {} properties", obj.max_properties)));
    }
    if M::SILENT && obj.additional == ADDL_CLOSED && entries.len() > fields.len() {
      return Err(M::err_plain(String::new));
    }
    let (bytes, mut first_unknown, mut out, target_cap, mut cursor, child_depth) =
      (self.strings.as_bytes(), None::<&'v str>, None::<Vec<(String, ConfigValue)>>, entries.len().max(fields.len()), 0usize, d + 1);
    let depth_ok = child_depth < MAX_SCHEMA_DEPTH;
    for (i, (k, v)) in entries.as_slice().iter().enumerate() {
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
        let res = if depth_ok { self.validate_leaf::<M>(node_id, v).unwrap_or_else(|| eval_node::<Self, M, Validate>(self, node_id, v, child_depth)) } else { Err(M::err_plain(depth_err)) };
        res.map_err(|e| M::push_seg(e, Seg::Field(k.as_str())))?;
      } else if let Some(u) = eval_node::<Self, M, Resolve>(self, node_id, v, child_depth).map_err(|e| M::push_seg(e, Seg::Field(k.as_str())))? {
        clone_entries(&mut out, entries, target_cap)[i].1 = u;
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
        while rem != 0 {
          let (name_sp, node_id, def_idx) = fields[(wi << 6) + rem.trailing_zeros() as usize];
          rem &= rem - 1;
          let (cd, fname) = (&self.defaults[def_idx as usize], slice_str(&self.strings, name_sp));
          let resolved = if cd.3 { cd.1.clone() } else { resolve_owned_val::<Self, M>(self, node_id, &cd.1, d + 1, Some(fname))?.unwrap_or_else(|| cd.1.clone()) };
          clone_entries(&mut out, entries, target_cap).push((fname.to_owned(), resolved));
        }
      }
    }
    if let Some(u) = first_unknown {
      return Err(M::err_plain(|| format!("unknown field \"{u}\"")));
    }
    if K::RESOLVE {
      check_len::<M>(out.as_ref().map_or(entries.len(), Vec::len), obj.min_properties, obj.max_properties, "properties")?;
    }
    Ok(if K::RESOLVE { K::from_opt(out.map(|e| ConfigValue::Object(ConfigObject::from_unique_entries(e)))) } else { K::Out::default() })
  }
}

#[derive(Debug, Clone, Copy)]
enum NodeOp<N: Copy> {
  Array(N, usize, usize, bool),
  Tuple(usize, usize, bool, usize, Option<N>),
  Object,
  Map(N, usize, usize),
  Optional(N),
  Union(bool),
  AllOf,
  Leaf,
}
#[derive(Clone, Copy)]
enum ElemFast {
  Int(i64, i64),
  Str(usize, usize, Option<StringFormat>),
  Other,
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
  fn elem_fast(&self, node: Self::Node) -> ElemFast;
  fn tuple_item(&self, node: Self::Node, idx: usize) -> Option<Self::Node>;
  fn eval_object<'v, M: EvalMode<'v>, K: EvalKind>(&self, node: Self::Node, entries: &'v ConfigObject, d: usize) -> Option<Result<K::Out, M::Err>>;
  fn eval_array_fast<'v, M: EvalMode<'v>, K: EvalKind>(&self, unique: bool, items: Self::Node, arr: &'v [ConfigValue], d: usize) -> Option<Result<K::Out, M::Err>>;
  fn visit_variants<R>(&self, node: Self::Node, vbit: u8, filter: bool, need_mask: bool, f: impl FnMut(Self::Node, u8) -> ControlFlow<R>) -> ControlFlow<R>;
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
        let (min, max, m) = self.integers_ex[ix as usize];
        Some(check_i64::<M>(val, min, max, Some(m)))
      }
      (CompiledNode::Number(nx), V::Int(_) | V::Float(_)) => {
        let (min, max, flags, m) = self.numbers[nx as usize];
        Some(check_f64::<M>(val, min, max, flags, m))
      }
      (CompiledNode::String { min_len, max_len, format }, V::String(s)) => Some(check_str::<M>(s, min_len, max_len, format)),
      (CompiledNode::StringConst(sp), V::String(s)) => {
        Some(if eq_span(self.strings.as_bytes(), sp, s.as_bytes()) { Ok(()) } else { Err(M::err_plain(|| format!("value must be one of [{:?}]", slice_str(&self.strings, sp)))) })
      }
      (CompiledNode::StringOneOf(oi), V::String(s)) => {
        let (min_len, max_len, format, hc, set) = &self.one_ofs[oi as usize];
        if *hc && let Err(e) = check_str::<M>(s, *min_len, *max_len, *format) {
          return Some(Err(e));
        }
        Some(find_str_set(set, self.strings.as_bytes(), &self.str_spans, s).map(|_| ()).ok_or_else(|| {
          M::err_plain(|| format!("value must be one of {:?}", self.str_spans[set.0.0 as usize..(set.0.0 + set.0.1) as usize].iter().map(|&sp| slice_str(&self.strings, sp)).collect::<Vec<_>>()))
        }))
      }
      (CompiledNode::Const(ci), v) => {
        let expected = &self.consts[ci as usize];
        Some(if deep_equal(expected, v) { Ok(()) } else { Err(M::err_plain(|| format!("value must equal {expected:?}"))) })
      }
      (CompiledNode::Enum(ei), v) => {
        let ce = &self.enums[ei as usize];
        Some(if compiled_enum_contains(ce, &self.enum_vals, v) {
          Ok(())
        } else {
          Err(M::err_plain(|| format!("value must be one of {:?}", &self.enum_vals[ce.0.0 as usize..(ce.0.0 + ce.0.1) as usize])))
        })
      }
      _ => None,
    }
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn node_op(&self, node: u32) -> NodeOp<u32> {
    match self.nodes[node as usize] {
      CompiledNode::Array(i) | CompiledNode::Map(i) => self.ops[i as usize],
      CompiledNode::Tuple(tid) => {
        let (prefix, rest, min, max, uniq) = self.tuples[tid as usize];
        NodeOp::Tuple(min, max, uniq, prefix.1 as usize, (rest != NO_UNIQUE).then_some(rest))
      }
      CompiledNode::Object(_) => NodeOp::Object,
      CompiledNode::Optional(inner) => NodeOp::Optional(inner),
      CompiledNode::Union(_) => NodeOp::Union(false),
      CompiledNode::OneOf(_) => NodeOp::Union(true),
      CompiledNode::AllOf(_) => NodeOp::AllOf,
      _ => NodeOp::Leaf,
    }
  }
  fn node_name(&self, node: u32) -> &'static str {
    use CompiledNode as N;
    match self.nodes[node as usize] {
      N::Boolean => "boolean",
      N::Number(_) | N::Integer { .. } | N::IntegerEx(_) => "number",
      N::String { .. } | N::StringConst(_) | N::StringOneOf(_) => "string",
      N::Array(_) | N::Tuple(_) => "array",
      N::Object(_) => "object",
      N::Union(_) => "union",
      N::OneOf(_) => "oneOf",
      N::AllOf(_) => "allOf",
      N::Optional(_) => "optional",
      N::Map(_) => "map",
      N::Const(_) => "const",
      N::Enum(_) => "enum",
      N::DepthExceeded => "schema",
    }
  }
  eval_tags! {
    #[inline(always)] fn has_defaults(&self, node: u32) -> bool { self.has_defaults[node as usize] }
    #[inline] fn elem_fast(&self, node: u32) -> ElemFast { match self.nodes[node as usize] { CompiledNode::Integer { min, max } => ElemFast::Int(min, max), CompiledNode::String { min_len, max_len, format } => ElemFast::Str(min_len, max_len, format), _ => ElemFast::Other } }
    #[inline] fn tuple_item(&self, node: u32, idx: usize) -> Option<u32> { let CompiledNode::Tuple(tid) = self.nodes[node as usize] else { return None }; self.variant_slice(self.tuples[tid as usize].0).get(idx).copied() }
    #[cfg_attr(not(debug_assertions), inline(always))] fn eval_object<'v, M: EvalMode<'v>, K: EvalKind>(&self, node: u32, entries: &'v ConfigObject, d: usize) -> Option<Result<K::Out, M::Err>> { let CompiledNode::Object(obj_idx) = self.nodes[node as usize] else { return None }; Some(self.eval_object::<M, K>(&self.objects[obj_idx as usize], entries, d)) }
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn eval_array_fast<'v, M: EvalMode<'v>, K: EvalKind>(&self, _: bool, items: u32, arr: &'v [ConfigValue], d: usize) -> Option<Result<K::Out, M::Err>> {
    let CompiledNode::Object(obj_idx) = self.nodes[items as usize] else { return None };
    if K::RESOLVE {
      return None;
    }
    let obj = &self.objects[obj_idx as usize];
    for (i, item) in arr.iter().enumerate() {
      let ConfigValue::Object(entries) = item else { return Some(Err(M::err_at(Seg::Index(i), || format!("expected object, got {}", item.kind())))) };
      if let Err(e) = self.eval_object::<M, Validate>(obj, entries, d + 1) {
        return Some(Err(M::push_seg(e, Seg::Index(i))));
      }
    }
    Some(Ok(K::Out::default()))
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn visit_variants<R>(&self, node: u32, vbit: u8, filter: bool, _: bool, mut f: impl FnMut(u32, u8) -> ControlFlow<R>) -> ControlFlow<R> {
    match self.nodes[node as usize] {
      CompiledNode::Union(uid) | CompiledNode::OneOf(uid) => {
        let sp = self.unions[uid as usize].0;
        for (&var, &m) in self.variant_slice(sp).iter().zip(&self.variant_masks[sp.0 as usize..(sp.0 + sp.1) as usize]) {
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
  fn probe_union_fast<T>(&self, node: u32, v: &ConfigValue, d: usize, mut try_match: impl FnMut(u32) -> Option<T>) -> Option<UnionProbe<T>> {
    let (CompiledNode::Union(uid) | CompiledNode::OneOf(uid)) = self.nodes[node as usize] else { return None };
    let (vspan, all_mask, unique_by_kind, tag) = &self.unions[uid as usize];
    if let Some((field_sp, hash, set)) = tag {
      let matched = match v {
        ConfigValue::Object(entries) => entries
          .get_hashed(slice_str(&self.strings, *field_sp), *hash)
          .and_then(ConfigValue::as_str)
          .and_then(|s| find_str_set(set, self.strings.as_bytes(), &self.str_spans, s))
          .and_then(|idx| try_match(self.variant_slice(*vspan)[idx])),
        _ => None,
      };
      return Some(matched.map_or(UnionProbe::None, UnionProbe::Matched));
    }
    let (kidx, at_limit) = (val_kind_idx(v), d + 1 >= MAX_SCHEMA_DEPTH);
    if !at_limit && (*all_mask & (1u8 << kidx)) == 0 {
      return Some(UnionProbe::None);
    }
    (!at_limit && unique_by_kind[kidx] != NO_UNIQUE).then(|| try_match(unique_by_kind[kidx]).map_or(UnionProbe::None, UnionProbe::Matched))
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
  #[inline]
  fn with_tls<R>(key: &'static LocalKey<RefCell<Self>>, ptr: usize, len: usize, build: impl FnOnce() -> T, query: impl FnOnce(&mut T, bool) -> R) -> Option<R> {
    key
      .try_with(|cell| {
        let mut c = cell.try_borrow_mut().ok()?;
        let (idx, hit) = match c.slots.iter().position(|s| matches!(s, Some((p, l, _)) if *p == ptr && *l == len)) {
          Some(i) => (i, true),
          None => {
            let idx = c.slots.iter().position(Option::is_none).unwrap_or_else(|| {
              let s = c.next;
              c.next = (s + 1) & (AST_CACHE_SLOTS - 1);
              s
            });
            c.slots[idx] = Some((ptr, len, build()));
            (idx, false)
          }
        };
        c.slots.swap(0, idx);
        c.slots[0].as_mut().map(|e| query(&mut e.2, hit))
      })
      .ok()
      .flatten()
  }
}

type AstTagIndex = (String, u64, u64, Option<SlotTable>, String, String);
fn lookup_ast_tag(idx: &AstTagIndex, variants: &[SchemaType], entries: &ConfigObject) -> Option<usize> {
  let val_tag = entries.get_hashed(&idx.0, idx.1).and_then(ConfigValue::as_str)?;
  match &idx.3 {
    Some(t) => t.get_hashed(hash_str_with_seed(val_tag, idx.2), |i| variant_tag_eq(&variants[i], &idx.0, val_tag)),
    None => variants.iter().position(|v| variant_tag_eq(v, &idx.0, val_tag)),
  }
}

thread_local! {
  static AST_ONE_OF_CACHE: RefCell<SmallPtrCache<(u64, SlotTable)>> = const { RefCell::new(SmallPtrCache::new()) };
  static AST_ENUM_CACHE: RefCell<SmallPtrCache<SlotTable>> = const { RefCell::new(SmallPtrCache::new()) };
  static AST_UNION_CACHE: RefCell<SmallPtrCache<Option<AstTagIndex>>> = const { RefCell::new(SmallPtrCache::new()) };
}

#[inline]
fn ast_one_of_contains(vals: &[String], s: &str) -> bool {
  if vals.len() < ONE_OF_INDEX_THRESHOLD {
    return vals.iter().any(|v| v == s);
  }
  let build = || {
    let seed = hash_seed();
    (seed, SlotTable::build(vals.len(), |i| hash_str_with_seed(&vals[i], seed)))
  };
  SmallPtrCache::with_tls(&AST_ONE_OF_CACHE, vals.as_ptr() as usize, vals.len(), build, |idx, cached| {
    if idx.1.get_hashed(hash_str_with_seed(s, idx.0), |i| vals[i] == s).is_some() {
      return true;
    }
    let hit = cached && vals.iter().any(|v| v == s);
    if hit {
      *idx = build();
    }
    hit
  })
  .unwrap_or_else(|| vals.iter().any(|v| v == s))
}

#[inline]
fn ast_enum_contains(vals: &[ConfigValue], target: &ConfigValue) -> bool {
  if vals.len() < ONE_OF_INDEX_THRESHOLD {
    return vals.iter().any(|v| deep_equal(v, target));
  }
  let build = || SlotTable::build(vals.len(), |i| hash_config_value(&vals[i]));
  SmallPtrCache::with_tls(&AST_ENUM_CACHE, vals.as_ptr() as usize, vals.len(), build, |table, cached| {
    if table.get_hashed(hash_config_value(target), |i| deep_equal(&vals[i], target)).is_some() {
      return true;
    }
    let hit = cached && vals.iter().any(|v| deep_equal(v, target));
    if hit {
      *table = build();
    }
    hit
  })
  .unwrap_or_else(|| vals.iter().any(|v| deep_equal(v, target)))
}

fn schema_has_defaults(schema: &SchemaType, d: usize) -> bool {
  if d >= MAX_SCHEMA_DEPTH {
    return false;
  }
  match schema {
    SchemaType::Boolean | SchemaType::Number { .. } | SchemaType::Integer { .. } | SchemaType::String { .. } | SchemaType::Const(_) | SchemaType::Enum(_) => false,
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

fn should_compile_array_item(mut items: &SchemaType) -> bool {
  for _ in 0..MAX_SCHEMA_DEPTH {
    match items {
      SchemaType::Optional { inner } => items = inner,
      SchemaType::String { one_of: Some(vals), .. } => return vals.len() >= ONE_OF_INDEX_THRESHOLD,
      SchemaType::Enum(vals) => return vals.len() >= ONE_OF_INDEX_THRESHOLD,
      SchemaType::Boolean | SchemaType::Number { .. } | SchemaType::Integer { .. } | SchemaType::String { .. } | SchemaType::Const(_) => return false,
      _ => return true,
    }
  }
  false
}

#[inline(never)]
fn lookup_ast_union_tag(variants: &[SchemaType], entries: &ConfigObject) -> Option<usize> {
  SmallPtrCache::with_tls(
    &AST_UNION_CACHE,
    variants.as_ptr() as usize,
    variants.len(),
    || build_ast_tag(variants),
    |entry, cached| {
      let stale = {
        let tag = entry.as_ref()?;
        if let Some(i) = lookup_ast_tag(tag, variants, entries) {
          return Some(i);
        }
        cached && (!variant_tag_eq(&variants[0], &tag.0, &tag.4) || !variant_tag_eq(&variants[variants.len() - 1], &tag.0, &tag.5))
      };
      if stale {
        *entry = build_ast_tag(variants);
        return entry.as_ref().and_then(|t| lookup_ast_tag(t, variants, entries));
      }
      None
    },
  )
  .flatten()
}

#[inline(never)]
fn scan_ast_oneof_tag(variants: &[SchemaType], entries: &ConfigObject) -> Option<Option<usize>> {
  let SchemaType::Object { fields: first, .. } = variants.first()? else { return None };
  'cand: for (k, _) in first.iter().filter(|(_, f)| extract_string_tag(f).is_some()) {
    let (val_tag, mut match_idx) = (entries.get(k).and_then(ConfigValue::as_str), None::<usize>);
    for (i, var) in variants.iter().enumerate() {
      let SchemaType::Object { fields, .. } = var else { return None };
      let Some(t) = fields.get(k).and_then(extract_string_tag) else { continue 'cand };
      if val_tag == Some(t) && match_idx.replace(i).is_some() {
        return None;
      }
    }
    return Some(match_idx);
  }
  None
}

struct AstEngine<'s>(std::marker::PhantomData<&'s SchemaType>);

#[cold]
#[inline(never)]
fn eval_object_ast_err<'s, 'v, K: EvalKind>(
  fields: &'s BTreeMap<String, Field>, additional: &'s ObjectAdditional, (min_props, max_props): (usize, usize), entries: &'v ConfigObject, d: usize,
) -> Box<RawError<'v>> {
  if !K::RESOLVE {
    if let Err(e) = check_len::<Detailed>(entries.len(), min_props, max_props, "properties") {
      return e;
    }
  } else if entries.len() > max_props {
    return RawError::boxed(format!("more than {max_props} properties"));
  }
  let (eng, mut first_unknown) = (AstEngine(std::marker::PhantomData), None::<&'v str>);
  for (k, v) in entries {
    let schema = match (fields.get(k), additional) {
      (Some(f), _) => &f.schema,
      (None, ObjectAdditional::Closed) => {
        first_unknown.get_or_insert(k.as_str());
        continue;
      }
      (None, ObjectAdditional::Open) => continue,
      (None, ObjectAdditional::Schema(s)) => s.as_ref(),
    };
    if let Err(e) = eval_node::<AstEngine<'s>, Detailed, K>(&eng, schema, v, d + 1) {
      return Detailed::push_seg(e, Seg::Field(k));
    }
  }
  if let Some((k, _)) = fields.iter().find(|(k, f)| f.required && (!K::RESOLVE || f.default.is_none()) && entries.pos(k).is_none()) {
    return RawError::boxed(format!("missing required field \"{k}\""));
  }
  let mut final_len = entries.len();
  if K::RESOLVE {
    for (k, f) in fields.iter().filter(|(k, _)| entries.pos(k).is_none()) {
      if let Some(def) = &f.default {
        if let Err(e) = eval_node::<AstEngine<'s>, Detailed, Resolve>(&eng, &f.schema, def, d + 1) {
          return Detailed::push_seg(e.into_owned_segs(), Seg::OwnedField(k.clone()));
        }
        final_len += 1;
      }
    }
  }
  if let Some(u) = first_unknown {
    return RawError::boxed(format!("unknown field \"{u}\""));
  }
  if K::RESOLVE
    && let Err(e) = check_len::<Detailed>(final_len, min_props, max_props, "properties")
  {
    return e;
  }
  RawError::boxed(String::new())
}

impl<'s> AstEngine<'s> {
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn eval_field<K: EvalKind>(&self, schema: &'s SchemaType, v: &ConfigValue, d: usize, depth_ok: bool) -> Result<K::Out, ()> {
    if depth_ok && let Some(res) = self.validate_leaf::<Silent>(schema, v) { res.map(|()| K::Out::default()) } else { eval_node::<Self, Silent, K>(self, schema, v, d + 1) }
  }
  fn eval_object_ast<'v, M: EvalMode<'v>, K: EvalKind>(
    &self, fields: &'s BTreeMap<String, Field>, additional: &'s ObjectAdditional, prop_bounds: (usize, usize), entries: &'v ConfigObject, d: usize,
  ) -> Result<K::Out, M::Err> {
    let slice = entries.as_slice();
    if !K::RESOLVE {
      check_len::<M>(slice.len(), prop_bounds.0, prop_bounds.1, "properties")?;
    } else if slice.len() > prop_bounds.1 {
      return Err(M::err_plain(|| format!("more than {} properties", prop_bounds.1)));
    }
    let err = || M::err_raw(|| eval_object_ast_err::<K>(fields, additional, prop_bounds, entries, d));
    if matches!(additional, ObjectAdditional::Closed) && slice.len() > fields.len() {
      return Err(err());
    }
    let (mut out, mut matched, mut hint, target_cap, depth_ok) = (None::<Vec<(String, ConfigValue)>>, 0usize, 0usize, slice.len().max(fields.len()), d + 1 < MAX_SCHEMA_DEPTH);
    for (k, f) in fields {
      let pos = (matched < slice.len()).then(|| if slice.get(hint).is_some_and(|(ek, _)| ek == k) { Some(hint) } else { entries.pos(k) }.inspect(|&i| hint = i + 1)).flatten();
      if let Some(i) = pos {
        matched += 1;
        let Ok(updated) = self.eval_field::<K>(&f.schema, &slice[i].1, d, depth_ok) else { return Err(err()) };
        if let Some(u) = K::into_opt(updated) {
          clone_entries(&mut out, entries, target_cap)[i].1 = u;
        }
      } else if K::RESOLVE
        && let Some(def) = &f.default
      {
        let Ok(updated) = self.eval_field::<Resolve>(&f.schema, def, d, depth_ok) else { return Err(err()) };
        clone_entries(&mut out, entries, target_cap).push((k.clone(), updated.unwrap_or_else(|| def.clone())));
      } else if f.required {
        return Err(err());
      }
    }
    if matched != slice.len() {
      match additional {
        ObjectAdditional::Closed => return Err(err()),
        ObjectAdditional::Open => {}
        ObjectAdditional::Schema(catchall) => {
          for (i, (_, v)) in slice.iter().enumerate().filter(|(_, (k, _))| !fields.contains_key(k)) {
            let Ok(updated) = self.eval_field::<K>(catchall, v, d, depth_ok) else { return Err(err()) };
            if let Some(u) = K::into_opt(updated) {
              clone_entries(&mut out, entries, target_cap)[i].1 = u;
            }
          }
        }
      }
    }
    if K::RESOLVE {
      check_len::<M>(out.as_ref().map_or(slice.len(), Vec::len), prop_bounds.0, prop_bounds.1, "properties")?;
    }
    Ok(if K::RESOLVE { K::from_opt(out.map(|e| ConfigValue::Object(ConfigObject::from_unique_entries(e)))) } else { K::Out::default() })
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
      (SchemaType::Const(expected), v) => Some(if deep_equal(expected, v) { Ok(()) } else { Err(M::err_plain(|| format!("value must equal {expected:?}"))) }),
      (SchemaType::Enum(vals), v) => Some(if ast_enum_contains(vals, v) { Ok(()) } else { Err(M::err_plain(|| format!("value must be one of {vals:?}"))) }),
      _ => None,
    }
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn node_op(&self, node: &'s SchemaType) -> NodeOp<&'s SchemaType> {
    match node {
      SchemaType::Array { items, min_items, max_items, unique_items } => NodeOp::Array(items.as_ref(), min_items.unwrap_or(0), max_items.unwrap_or(usize::MAX), *unique_items),
      SchemaType::Tuple { prefix_items, rest, min_items, max_items, unique_items } => {
        let (max, rest_node) = match rest {
          TupleRest::Closed => (max_items.unwrap_or(usize::MAX).min(prefix_items.len()), None),
          TupleRest::Open => (max_items.unwrap_or(usize::MAX), None),
          TupleRest::Schema(s) => (max_items.unwrap_or(usize::MAX), Some(s.as_ref())),
        };
        NodeOp::Tuple(min_items.unwrap_or(0), max, *unique_items, prefix_items.len(), rest_node)
      }
      SchemaType::Object { .. } => NodeOp::Object,
      SchemaType::Map { values, min_properties, max_properties } => NodeOp::Map(values.as_ref(), min_properties.unwrap_or(0), max_properties.unwrap_or(usize::MAX)),
      SchemaType::Optional { inner } => NodeOp::Optional(inner.as_ref()),
      SchemaType::Union { .. } => NodeOp::Union(false),
      SchemaType::OneOf { .. } => NodeOp::Union(true),
      SchemaType::AllOf { .. } => NodeOp::AllOf,
      _ => NodeOp::Leaf,
    }
  }
  eval_tags! {
    fn node_name(&self, node: &'s SchemaType) -> &'static str { node.name() }
    fn subtree_has_defaults(&self, node: &'s SchemaType, d: usize) -> bool { schema_has_defaults(node, d) }
    #[inline] fn tuple_item(&self, node: &'s SchemaType, idx: usize) -> Option<&'s SchemaType> { if let SchemaType::Tuple { prefix_items, .. } = node { prefix_items.get(idx) } else { None } }
    #[cfg_attr(not(debug_assertions), inline(always))] fn eval_object<'v, M: EvalMode<'v>, K: EvalKind>(&self, node: &'s SchemaType, entries: &'v ConfigObject, d: usize) -> Option<Result<K::Out, M::Err>> { let SchemaType::Object { fields, additional, min_properties, max_properties } = node else { return None }; Some(self.eval_object_ast::<M, K>(fields, additional, (min_properties.unwrap_or(0), max_properties.unwrap_or(usize::MAX)), entries, d)) }
    #[cfg_attr(not(debug_assertions), inline(always))] fn eval_array_fast<'v, M: EvalMode<'v>, K: EvalKind>(&self, unique: bool, items: &'s SchemaType, arr: &'v [ConfigValue], d: usize) -> Option<Result<K::Out, M::Err>> { (arr.len() >= ARRAY_COMPILE_THRESHOLD && d + 1 < MAX_SCHEMA_DEPTH && should_compile_array_item(items)).then(|| eval_array_compiled::<M, K>(unique, items, arr, d)) }
  }
  #[inline]
  fn elem_fast(&self, node: &'s SchemaType) -> ElemFast {
    match node {
      SchemaType::Integer { min, max, exclusive_min, exclusive_max, multiple_of: None } => {
        let (lo, hi) = fold_i64_bounds(*min, *max, *exclusive_min, *exclusive_max);
        ElemFast::Int(lo, hi)
      }
      SchemaType::String { min_len, max_len, one_of: None, format } => ElemFast::Str(min_len.unwrap_or(0), max_len.unwrap_or(usize::MAX), *format),
      _ => ElemFast::Other,
    }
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
  if let Some(res) = eng.eval_array_fast::<M, Validate>(false, items, arr, d) {
    return res;
  }
  match eng.elem_fast(items) {
    ElemFast::Int(min, max) => validate_int_slice::<M>(arr, min, max, 0),
    ElemFast::Str(min_len, max_len, format) => arr.iter().enumerate().try_for_each(|(i, item)| {
      let ConfigValue::String(s) = item else { return Err(M::err_at(Seg::Index(i), || format!("expected string, got {}", item.kind()))) };
      check_str::<M>(s, min_len, max_len, format).map_err(|e| M::push_seg(e, Seg::Index(i)))
    }),
    ElemFast::Other => arr.iter().enumerate().try_for_each(|(i, item)| eval_node::<E, M, Validate>(eng, items, item, d + 1).map_err(|e| M::push_seg(e, Seg::Index(i)))),
  }
}

fn validate_tuple<'v, E: SchemaEngine, M: EvalMode<'v>>(
  eng: &E, node: E::Node, (min, max, unique, prefix_total, rest): (usize, usize, bool, usize, Option<E::Node>), arr: &'v [ConfigValue], d: usize,
) -> Result<(), M::Err> {
  check_len::<M>(arr.len(), min, max, "items")?;
  let (prefix_len, child_depth) = (arr.len().min(prefix_total), d + 1);
  if (prefix_len > 0 || (rest.is_some() && arr.len() > prefix_total)) && child_depth >= MAX_SCHEMA_DEPTH {
    return Err(M::err_at(Seg::Index(0), depth_err));
  }
  for (i, item) in arr[..prefix_len].iter().enumerate() {
    if let Some(item_node) = eng.tuple_item(node, i) {
      eng.validate_leaf::<M>(item_node, item).unwrap_or_else(|| eval_node::<E, M, Validate>(eng, item_node, item, child_depth)).map_err(|e| M::push_seg(e, Seg::Index(i)))?;
    }
  }
  if let Some(rest_node) = rest
    && arr.len() > prefix_total
  {
    let rest_slice = &arr[prefix_total..];
    if let ElemFast::Int(lo, hi) = eng.elem_fast(rest_node) {
      validate_int_slice::<M>(rest_slice, lo, hi, prefix_total)?;
    } else {
      rest_slice.iter().enumerate().try_for_each(|(i, item)| eval_node::<E, M, Validate>(eng, rest_node, item, child_depth).map_err(|e| M::push_seg(e, Seg::Index(prefix_total + i))))?;
    }
  }
  check_unique::<M>(unique, arr)
}

#[cold]
fn collect_union_reasons<E: SchemaEngine, K: EvalKind>(eng: &E, node: E::Node, v: &ConfigValue, d: usize) -> (Vec<(String, String)>, usize) {
  let (vbit, at_limit, mut total) = (val_bit(v), d + 1 >= MAX_SCHEMA_DEPTH, 0usize);
  let mut reasons = Vec::with_capacity(MAX_UNION_REASONS);
  let _ = eng.visit_variants(node, 63, false, true, |var, mask| {
    total += 1;
    if total > MAX_UNION_REASONS {
      return ControlFlow::Continue(());
    }
    if !at_limit && (mask & vbit) == 0 {
      let (mut leaf, mut ld) = (var, d + 1);
      while let NodeOp::Optional(inner) = eng.node_op(leaf)
        && ld < MAX_SCHEMA_DEPTH
      {
        (leaf, ld) = (inner, ld + 1);
      }
      reasons.push(("$".into(), format!("expected {}, got {}", if ld >= MAX_SCHEMA_DEPTH { "schema" } else { eng.node_name(leaf) }, v.kind())));
    } else if let Err(raw) = eval_node::<E, Detailed, K>(eng, var, v, d + 1) {
      let e = raw.into_schema_error();
      reasons.push((e.path, e.message));
    }
    ControlFlow::Continue::<()>(())
  });
  (reasons, total)
}

#[cfg_attr(not(debug_assertions), inline(always))]
fn eval_union<'v, E: SchemaEngine, M: EvalMode<'v>, K: EvalKind>(eng: &E, node: E::Node, v: &'v ConfigValue, d: usize, exclusive: bool) -> Result<K::Out, M::Err> {
  let child_depth = d + 1;
  let mut try_match = |var: E::Node| -> Option<K::Out> {
    if !K::RESOLVE && child_depth < MAX_SCHEMA_DEPTH {
      if let ConfigValue::Object(entries) = v {
        if let Some(res) = eng.eval_object::<Silent, K>(var, entries, child_depth) {
          return res.ok();
        }
      } else if let Some(res) = eng.validate_leaf::<Silent>(var, v) {
        return res.ok().map(|()| K::Out::default());
      }
    }
    eval_node::<E, Silent, K>(eng, var, v, child_depth).ok()
  };
  let probe = eng.probe_union_fast(node, v, d, &mut try_match).unwrap_or_else(|| {
    let mut matched_one = None::<K::Out>;
    match eng.visit_variants(node, val_bit(v), child_depth < MAX_SCHEMA_DEPTH, false, |var, _| {
      if matched_one.is_none() {
        if let Some(m) = try_match(var) {
          if !exclusive {
            return ControlFlow::Break(UnionProbe::Matched(m));
          }
          matched_one = Some(m);
        }
      } else if eval_node::<E, Silent, K>(eng, var, v, child_depth).is_ok() {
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
    UnionProbe::None => Err(M::err_raw(|| {
      let (reasons, total) = collect_union_reasons::<E, K>(eng, node, v, d);
      Box::new(RawError { rev_segs: Vec::new(), msg: ErrorMsg::Union { kind: v.kind(), reasons, total } })
    })),
  }
}

fn resolve_seq<'v, E: SchemaEngine, M: EvalMode<'v>>(
  eng: &E, unique: bool, arr: &'v [ConfigValue], d: usize, mut item_schema: impl FnMut(usize) -> Option<E::Node>,
) -> Result<Option<ConfigValue>, M::Err> {
  let mut out: Option<Vec<ConfigValue>> = None;
  for (i, item) in arr.iter().enumerate() {
    let Some(item_node) = item_schema(i) else {
      if let Some(v) = &mut out {
        v.push(item.clone());
      }
      continue;
    };
    let item_out = eval_node::<E, M, Resolve>(eng, item_node, item, d + 1).map_err(|e| M::push_seg(e, Seg::Index(i)))?;
    if out.is_some() || item_out.is_some() {
      cow_push(&mut out, arr, i, item_out.unwrap_or_else(|| item.clone()));
    }
  }
  check_unique::<M>(unique, out.as_deref().unwrap_or(arr))?;
  Ok(out.map(ConfigValue::Array))
}

fn resolve_owned_val<'v, E: SchemaEngine, M: EvalMode<'v>>(eng: &E, node: E::Node, val: &ConfigValue, d: usize, field: Option<&str>) -> Result<Option<ConfigValue>, M::Err> {
  if M::SILENT {
    eval_node::<E, Silent, Resolve>(eng, node, val, d).map_err(|()| M::err_plain(String::new))
  } else {
    eval_node::<E, Detailed, Resolve>(eng, node, val, d).map_err(|e| {
      M::err_raw(|| {
        let o = e.into_owned_segs();
        if let Some(f) = field { Detailed::push_seg(o, Seg::OwnedField(f.to_owned())) } else { o }
      })
    })
  }
}

fn eval_node<'v, E: SchemaEngine, M: EvalMode<'v>, K: EvalKind>(eng: &E, node: E::Node, val: &'v ConfigValue, d: usize) -> Result<K::Out, M::Err> {
  if K::RESOLVE && !eng.has_defaults(node) {
    return eval_node::<E, M, Validate>(eng, node, val, d).map(|()| K::Out::default());
  }
  use ConfigValue as V;
  if d >= MAX_SCHEMA_DEPTH {
    return Err(M::err_plain(depth_err));
  }
  if !matches!(val, V::Array(_) | V::Object(_))
    && let Some(res) = eng.validate_leaf::<M>(node, val)
  {
    return res.map(|()| K::Out::default());
  }
  match (eng.node_op(node), val) {
    (NodeOp::Array(items, min, max, unique), V::Array(arr)) => {
      check_len::<M>(arr.len(), min, max, "items")?;
      if !K::RESOLVE || !eng.subtree_has_defaults(items, d + 1) {
        validate_array_items::<E, M>(eng, items, arr, d)?;
        check_unique::<M>(unique, arr)?;
        Ok(K::Out::default())
      } else {
        eng.eval_array_fast::<M, K>(unique, items, arr, d).unwrap_or_else(|| resolve_seq::<E, M>(eng, unique, arr, d, |_| Some(items)).map(K::from_opt))
      }
    }
    (NodeOp::Tuple(min, max, unique, prefix_total, rest), V::Array(arr)) => {
      if !K::RESOLVE {
        validate_tuple::<E, M>(eng, node, (min, max, unique, prefix_total, rest), arr, d).map(|()| K::Out::default())
      } else {
        check_len::<M>(arr.len(), min, max, "items")?;
        resolve_seq::<E, M>(eng, unique, arr, d, |i| eng.tuple_item(node, i).or(rest)).map(K::from_opt)
      }
    }
    (NodeOp::Object, V::Object(entries)) => eng.eval_object::<M, K>(node, entries, d).unwrap_or_else(|| Ok(K::Out::default())),
    (NodeOp::Map(values, min, max), V::Object(entries)) => {
      check_len::<M>(entries.len(), min, max, "properties")?;
      if !K::RESOLVE || !eng.subtree_has_defaults(values, d + 1) {
        entries.iter().try_for_each(|(k, v)| eval_node::<E, M, Validate>(eng, values, v, d + 1).map_err(|e| M::push_seg(e, Seg::Field(k))))?;
        Ok(K::Out::default())
      } else {
        let mut map_out: Option<Vec<(String, ConfigValue)>> = None;
        for (i, (k, v)) in entries.iter().enumerate() {
          let v_out = eval_node::<E, M, Resolve>(eng, values, v, d + 1).map_err(|e| M::push_seg(e, Seg::Field(k)))?;
          if map_out.is_some() || v_out.is_some() {
            cow_push(&mut map_out, entries, i, (k.clone(), v_out.unwrap_or_else(|| v.clone())));
          }
        }
        Ok(K::from_opt(map_out.map(|e| V::Object(ConfigObject::from_unique_entries(e)))))
      }
    }
    (NodeOp::Optional(inner), v) => eval_node::<E, M, K>(eng, inner, v, d + 1),
    (NodeOp::Union(exclusive), v) => eval_union::<E, M, K>(eng, node, v, d, exclusive),
    (NodeOp::AllOf, v) => {
      let mut cur: Option<ConfigValue> = None;
      match eng.visit_variants(node, 63, false, false, |var, _| {
        let res = if !K::RESOLVE {
          eval_node::<E, M, Validate>(eng, var, v, d + 1)
        } else if let Some(owned) = cur.take() {
          resolve_owned_val::<E, M>(eng, var, &owned, d + 1, None).map(|n| cur = Some(n.unwrap_or(owned)))
        } else {
          eval_node::<E, M, Resolve>(eng, var, v, d + 1).map(|n| cur = n)
        };
        res.map_or_else(ControlFlow::Break, |()| ControlFlow::Continue(()))
      }) {
        ControlFlow::Continue(()) => Ok(if K::RESOLVE { K::from_opt(cur) } else { K::Out::default() }),
        ControlFlow::Break(e) => Err(e),
      }
    }
    (NodeOp::Leaf, V::Array(_) | V::Object(_)) => match eng.validate_leaf::<M>(node, val) {
      Some(res) => res.map(|()| K::Out::default()),
      None => Err(M::err_plain(|| format!("expected {}, got {}", eng.node_name(node), val.kind()))),
    },
    (_, got) => Err(M::err_plain(|| format!("expected {}, got {}", eng.node_name(node), got.kind()))),
  }
}

eval_tags! {
  impl SchemaType {
    pub fn compile(&self) -> CompiledSchema { CompiledSchema::compile_from_at(self, 0) }
    pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> { eval_node::<AstEngine<'_>, Detailed, Validate>(&AstEngine(std::marker::PhantomData), self, value, 0).map_err(|e| e.into_schema_error()) }
    pub fn resolve(&self, value: &ConfigValue) -> Result<ConfigValue, SchemaError> {
      if !matches!(self, Self::Union { variants } | Self::OneOf { variants } if variants.len() > 8) && !schema_has_defaults(self, 0) { return self.validate(value).map(|()| value.clone()); }
      eval_node::<AstEngine<'_>, Detailed, Resolve>(&AstEngine(std::marker::PhantomData), self, value, 0).map(|o| o.unwrap_or_else(|| value.clone())).map_err(|e| e.into_schema_error())
    }
  }
}
