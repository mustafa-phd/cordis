use crate::format::check_format;
use crate::schema::{Field, MAX_SCHEMA_DEPTH, MAX_SCHEMA_NODES, ObjectAdditional, SchemaType, StringFormat, TupleRest};
use crate::value::{ConfigObject, ConfigValue, I64_MIN_F64, SlotTable, cmp_i64_f64, deep_equal, f64_as_exact_i64, hash_config_value, hash_seed, hash_str_with_seed, key_fp, swar_match_mask, wymix};
use serde::{Deserialize, Serialize};
use std::{
  cell::RefCell,
  cmp::Ordering,
  collections::HashMap,
  fmt::{self, Write as _},
  ops::ControlFlow,
};

const MAX_UNION_REASONS: usize = 8;
const MAX_EVAL_STEPS: usize = 16_384;
const ONE_OF_INDEX_THRESHOLD: usize = 8;
const OBJECT_FIELD_HASH_THRESHOLD: usize = 8;
const UNIQUE_LINEAR_THRESHOLD: usize = 8;
const COMPILED_CACHE_SLOTS: usize = 8;
const NO_UNIQUE: u32 = u32::MAX;
const ADDL_CLOSED: u32 = u32::MAX;
const ADDL_OPEN: u32 = u32::MAX - 1;
const NUM_INTEGER: u8 = 1;
const NUM_HAS_MIN: u8 = 2;
const NUM_HAS_MAX: u8 = 4;
const NUM_EXCL_MIN: u8 = 8;
const NUM_EXCL_MAX: u8 = 16;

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
    Box::new(RawError {
      rev_segs: self
        .rev_segs
        .into_iter()
        .map(|s| match s {
          Seg::Field(k) => Seg::OwnedField(k.to_owned()),
          Seg::OwnedField(k) => Seg::OwnedField(k),
          Seg::Index(i) => Seg::Index(i),
        })
        .collect(),
      msg: self.msg,
    })
  }
  #[cold]
  #[inline(never)]
  fn into_schema_error(self) -> SchemaError {
    let path = self.rev_segs.iter().rev().fold(String::from("$"), |mut p, s| {
      let _ = match s {
        Seg::Field(k) => write!(p, ".{k}"),
        Seg::OwnedField(k) => write!(p, ".{k}"),
        Seg::Index(i) => write!(p, "[{i}]"),
      };
      p
    });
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
}
#[cold]
#[inline(never)]
fn depth_err() -> String {
  format!("schema validation nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})")
}
#[cold]
#[inline(never)]
fn node_limit_err() -> String {
  format!("schema node limit exceeded (limit: {MAX_SCHEMA_NODES})")
}
#[cold]
#[inline(never)]
fn step_limit_err() -> String {
  format!("schema evaluation step budget exceeded (limit: {MAX_EVAL_STEPS})")
}
#[inline(always)]
fn consume_step<'a, M: EvalMode<'a>>(steps: &mut usize) -> Result<(), M::Err> {
  if *steps == 0 {
    return Err(M::err_plain(step_limit_err));
  }
  *steps -= 1;
  Ok(())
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
#[inline]
fn val_bit(v: &ConfigValue) -> u8 {
  1u8 << val_kind_idx(v)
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
fn extract_string_tag(field: &Field) -> Option<&str> {
  match &field.schema {
    SchemaType::String { one_of: Some(vals), .. } if field.required && field.default.is_none() && vals.len() == 1 => Some(&vals[0]),
    SchemaType::Const(ConfigValue::String(s)) if field.required && field.default.is_none() => Some(s.as_str()),
    _ => None,
  }
}
struct Detailed;
impl<'a> EvalMode<'a> for Detailed {
  type Err = Box<RawError<'a>>;
  const SILENT: bool = false;
  #[inline]
  fn err_raw(raw: impl FnOnce() -> Box<RawError<'a>>) -> Self::Err {
    raw()
  }
  #[inline]
  fn push_seg(mut err: Self::Err, seg: Seg<'a>) -> Self::Err {
    err.rev_segs.push(seg);
    err
  }
}
struct Silent;
impl<'a> EvalMode<'a> for Silent {
  type Err = ();
  const SILENT: bool = true;
  #[inline]
  fn err_raw(_: impl FnOnce() -> Box<RawError<'a>>) {}
  #[inline]
  fn push_seg(_: (), _: Seg<'a>) {}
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
#[inline]
fn fold_i64_bounds(min: Option<i64>, max: Option<i64>, excl_min: Option<i64>, excl_max: Option<i64>) -> (i64, i64) {
  if excl_min == Some(i64::MAX) || excl_max == Some(i64::MIN) {
    return (1, 0);
  }
  (excl_min.map_or(min.unwrap_or(i64::MIN), |e| min.unwrap_or(i64::MIN).max(e + 1)), excl_max.map_or(max.unwrap_or(i64::MAX), |e| max.unwrap_or(i64::MAX).min(e - 1)))
}
#[inline]
fn fold_f64_bounds(min: Option<f64>, max: Option<f64>, integer: bool, excl_min: Option<f64>, excl_max: Option<f64>) -> (f64, f64, u8) {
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
#[inline(always)]
fn check_chunks(arr: &[ConfigValue], ok: impl Fn(&ConfigValue) -> bool) -> bool {
  let (chunks, rem) = arr.as_chunks::<8>();
  chunks.iter().all(|c| ok(&c[0]) & ok(&c[1]) & ok(&c[2]) & ok(&c[3]) & ok(&c[4]) & ok(&c[5]) & ok(&c[6]) & ok(&c[7])) && rem.iter().all(ok)
}
#[inline(never)]
fn all_ints_in_range(arr: &[ConfigValue], min: i64, max: i64) -> bool {
  if min == 0 {
    return check_chunks(arr, |v| matches!(*v, ConfigValue::Int(n) if (n as u64) <= max as u64));
  }
  let (lo, span) = (min as u64, (max as u64).wrapping_sub(min as u64));
  check_chunks(arr, |v| matches!(*v, ConfigValue::Int(n) if (n as u64).wrapping_sub(lo) <= span))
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
    && (!((min_len > 1 && blen < min_len.saturating_mul(4)) || blen > max_len) || {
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
fn set_resolved_entry(out: &mut Option<Vec<(String, ConfigValue)>>, entries: &ConfigObject, cap: usize, i: usize, val: ConfigValue) {
  if let Some(v) = out {
    v[i].1 = val;
  } else {
    let s = entries.as_slice();
    let mut v = Vec::with_capacity(cap);
    v.extend_from_slice(&s[..i]);
    v.push((s[i].0.clone(), val));
    v.extend_from_slice(&s[i + 1..]);
    *out = Some(v);
  }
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

type Span = (u32, u32);
type CompiledField = (Span, u32, u32);
type CompiledStrSet = (Span, u64, Option<SlotTable>);
type CompiledEnum = (Span, Option<SlotTable>);
type CompiledTag = (Span, u64, CompiledStrSet);
type CompiledOneOf = (usize, usize, Option<StringFormat>, bool, CompiledStrSet);
type CompiledUnion = (Span, u8, [u32; 6], Option<CompiledTag>);
type CompiledDefault = (u32, ConfigValue, u8, bool);
type DetectedTag<'a> = (&'a str, u64, u64, Vec<&'a str>, Option<SlotTable>);

fn detect_tag(variants: &[SchemaType]) -> Option<DetectedTag<'_>> {
  let SchemaType::Object { fields: first, .. } = (variants.len() >= 2).then(|| variants.first()).flatten()? else { return None };
  let seed = hash_seed();
  'cand: for (k, _) in first.iter().filter(|(_, f)| extract_string_tag(f).is_some()) {
    let (mut tags, mut table) = (Vec::with_capacity(variants.len()), (variants.len() >= ONE_OF_INDEX_THRESHOLD).then(|| SlotTable::with_capacity(variants.len())));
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

#[cfg_attr(not(debug_assertions), inline(always))]
fn compiled_enum_contains((span, table): &CompiledEnum, vals: &[ConfigValue], target: &ConfigValue) -> bool {
  let slice = &vals[span.0 as usize..span.1 as usize];
  match table {
    None => slice.iter().any(|v| deep_equal(v, target)),
    Some(t) => t.get_hashed(hash_config_value(target), |i| deep_equal(&slice[i], target)).is_some(),
  }
}

#[derive(Debug, Clone)]
struct CompiledDepRule {
  trigger_field: u32,
  trigger_name: Span,
  req_inline: u64,
  req_wide: Vec<u64>,
  extra_reqs: Vec<Span>,
}

#[derive(Debug, Clone)]
struct CompiledDepReq {
  trigger_inline_mask: u64,
  has_extra_triggers: bool,
  rules: Vec<CompiledDepRule>,
}

#[derive(Debug, Clone)]
struct CompiledObject {
  fields: Span,
  additional: u32,
  dep_req: u32,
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
  Integer32 { min: i32, max: i32 },
  Integer(u32),
  String { min_len: u32, max_len: u32, format: Option<StringFormat> },
  StringEx(u32),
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
  Conditional(u32),
  Ref(u32),
  UnresolvedRef(Span),
  DepthExceeded,
  NodeLimitExceeded,
}
const _: () = assert!(std::mem::size_of::<CompiledNode>() <= 16);

#[derive(Default)]
struct CompileEnv<'a> {
  defs: HashMap<&'a str, u32>,
  has_refs: bool,
}

enum UnionProbe<T> {
  Matched(T),
  Ambiguous,
  None,
}

#[derive(Debug, Clone, Copy)]
enum SeqOp {
  Array(u32, usize, usize, bool),
  Map(u32, usize, usize),
}

#[derive(Debug, Clone, Default)]
pub struct CompiledSchema {
  nodes: Vec<CompiledNode>,
  has_defaults: Vec<bool>,
  numbers: Vec<(f64, f64, u8, Option<f64>)>,
  integers_ex: Vec<(i64, i64, Option<i64>)>,
  ops: Vec<SeqOp>,
  objects: Vec<CompiledObject>,
  fields: Vec<CompiledField>,
  defaults: Vec<CompiledDefault>,
  unions: Vec<CompiledUnion>,
  variants: Vec<u32>,
  variant_masks: Vec<u8>,
  one_ofs: Vec<CompiledOneOf>,
  strings_ex: Vec<(usize, usize, Option<StringFormat>)>,
  consts: Vec<ConfigValue>,
  enums: Vec<CompiledEnum>,
  enum_vals: Vec<ConfigValue>,
  tuples: Vec<(Span, u32, usize, usize, bool)>,
  strings: String,
  str_spans: Vec<Span>,
  dep_reqs: Vec<CompiledDepReq>,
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
    let mut steps = MAX_EVAL_STEPS;
    self.eval_node::<Detailed, Validate>(0, value, 0, &mut steps).map_err(|e| e.into_schema_error())
  }
  pub fn resolve(&self, value: &ConfigValue) -> Result<ConfigValue, SchemaError> {
    if !self.has_defaults[0] {
      return self.validate(value).map(|()| value.clone());
    }
    let mut steps = MAX_EVAL_STEPS;
    self.eval_node::<Detailed, Resolve>(0, value, 0, &mut steps).map(|o| o.unwrap_or_else(|| value.clone())).map_err(|e| e.into_schema_error())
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
    let mut compiled = Self { nodes: Vec::with_capacity(32), has_defaults: Vec::with_capacity(32), fields: Vec::with_capacity(16), strings: String::with_capacity(128), ..Self::default() };
    let mut env = CompileEnv::default();
    if compiled.compile_node(schema, 0, &mut env).is_none() {
      if compiled.nodes.is_empty() {
        compiled.nodes.push(CompiledNode::NodeLimitExceeded);
        compiled.has_defaults.push(false);
      } else {
        compiled.nodes[0] = CompiledNode::NodeLimitExceeded;
        compiled.has_defaults[0] = false;
      }
      return compiled;
    }
    if env.has_refs {
      compiled.propagate_has_defaults();
    }
    compiled.compute_union_kind_masks();
    for di in (0..compiled.defaults.len()).rev() {
      let (node, start_d) = (compiled.defaults[di].0, usize::from(compiled.defaults[di].2));
      if !compiled.has_defaults[node as usize]
        && start_d < MAX_SCHEMA_DEPTH
        && let Some(res) = compiled.validate_leaf::<Silent>(node, &compiled.defaults[di].1)
      {
        if res.is_ok() {
          compiled.defaults[di].3 = true;
        }
        continue;
      }
      let mut steps = MAX_EVAL_STEPS;
      if let Ok(out) = compiled.eval_node::<Silent, Resolve>(node, &compiled.defaults[di].1, start_d, &mut steps) {
        if let Some(v) = out {
          compiled.defaults[di].1 = v;
        }
        compiled.defaults[di].3 = true;
      }
    }
    compiled
  }
  fn compute_union_kind_masks(&mut self) {
    if !self.unions.iter().any(|u| u.3.is_none()) {
      return;
    }
    let n = self.nodes.len();
    let mut masks = vec![0u8; n];
    loop {
      let mut changed = false;
      for i in (0..n).rev() {
        let m = match self.nodes[i] {
          CompiledNode::Boolean => 2,
          CompiledNode::Number(_) | CompiledNode::Integer32 { .. } | CompiledNode::Integer(_) => 4,
          CompiledNode::String { .. } | CompiledNode::StringEx(_) | CompiledNode::StringConst(_) | CompiledNode::StringOneOf(_) => 8,
          CompiledNode::Array(_) | CompiledNode::Tuple(_) => 16,
          CompiledNode::Object(_) | CompiledNode::Map(_) => 32,
          CompiledNode::Optional(inner) => 1 | masks[inner as usize],
          CompiledNode::Ref(target) => masks[target as usize],
          CompiledNode::Union(uid) | CompiledNode::OneOf(uid) => self.variant_slice(self.unions[uid as usize].0).iter().fold(0u8, |acc, &v| acc | masks[v as usize]),
          CompiledNode::AllOf(vspan) => self.variant_slice(vspan).iter().fold(63u8, |acc, &v| acc & masks[v as usize]),
          CompiledNode::Const(ci) => val_bit(&self.consts[ci as usize]),
          CompiledNode::Enum(ei) => {
            let (s, e) = self.enums[ei as usize].0;
            self.enum_vals[s as usize..e as usize].iter().fold(0u8, |acc, v| acc | val_bit(v))
          }
          CompiledNode::Conditional(ci) => {
            let (if_n, then_n, else_n) = self.conditionals[ci as usize];
            let if_m = masks[if_n as usize];
            let then_m = if then_n != NO_UNIQUE { if_m & masks[then_n as usize] } else { if_m };
            let else_m = if else_n != NO_UNIQUE { masks[else_n as usize] } else { 63 };
            then_m | else_m
          }
          CompiledNode::UnresolvedRef(_) | CompiledNode::DepthExceeded | CompiledNode::NodeLimitExceeded => 63,
        };
        if m != masks[i] {
          masks[i] = m;
          changed = true;
        }
      }
      if !changed {
        break;
      }
    }
    for union in &mut self.unions {
      if union.3.is_some() {
        continue;
      }
      let (s, e) = (union.0.0 as usize, union.0.1 as usize);
      let (mut all_mask, mut twice, mut unique_by_kind) = (0u8, 0u8, [NO_UNIQUE; 6]);
      for idx in s..e {
        let m = masks[self.variants[idx] as usize];
        self.variant_masks[idx] = m;
        twice |= all_mask & m;
        all_mask |= m;
      }
      let unique_bits = all_mask & !twice;
      if unique_bits != 0 {
        for (k, slot) in unique_by_kind.iter_mut().enumerate() {
          if (unique_bits & (1u8 << k)) != 0
            && let Some(rel) = self.variant_masks[s..e].iter().position(|&m| (m & (1u8 << k)) != 0)
          {
            *slot = self.variants[s + rel];
          }
        }
      }
      union.1 = all_mask;
      union.2 = unique_by_kind;
    }
  }
  fn propagate_has_defaults(&mut self) {
    loop {
      let mut changed = false;
      for i in 0..self.nodes.len() {
        if self.has_defaults[i] {
          continue;
        }
        let hd = match self.nodes[i] {
          CompiledNode::Ref(t) | CompiledNode::Optional(t) => self.has_defaults[t as usize],
          CompiledNode::Array(op) => matches!(self.ops[op as usize], SeqOp::Array(c, ..) if self.has_defaults[c as usize]),
          CompiledNode::Map(op) => matches!(self.ops[op as usize], SeqOp::Map(c, ..) if self.has_defaults[c as usize]),
          CompiledNode::Object(oid) => {
            let obj = &self.objects[oid as usize];
            self.obj_fields(obj).iter().any(|cf| self.has_defaults[cf.1 as usize]) || (obj.additional != ADDL_CLOSED && obj.additional != ADDL_OPEN && self.has_defaults[obj.additional as usize])
          }
          CompiledNode::Union(uid) | CompiledNode::OneOf(uid) => self.variant_slice(self.unions[uid as usize].0).iter().any(|&v| self.has_defaults[v as usize]),
          CompiledNode::AllOf(vspan) => self.variant_slice(vspan).iter().any(|&v| self.has_defaults[v as usize]),
          CompiledNode::Tuple(tid) => {
            let (prefix, rest, ..) = self.tuples[tid as usize];
            self.variant_slice(prefix).iter().any(|&v| self.has_defaults[v as usize]) || (rest != NO_UNIQUE && self.has_defaults[rest as usize])
          }
          CompiledNode::Conditional(ci) => {
            let (_, then_n, else_n) = self.conditionals[ci as usize];
            (then_n != NO_UNIQUE && self.has_defaults[then_n as usize]) || (else_n != NO_UNIQUE && self.has_defaults[else_n as usize])
          }
          _ => false,
        };
        if hd {
          self.has_defaults[i] = true;
          changed = true;
        }
      }
      if !changed {
        break;
      }
    }
  }
  fn alloc_slot(&mut self) -> Option<u32> {
    if self.nodes.len() >= MAX_SCHEMA_NODES {
      return None;
    }
    let idx = self.nodes.len() as u32;
    self.nodes.push(CompiledNode::Boolean);
    self.has_defaults.push(false);
    Some(idx)
  }
  fn compile_node<'a>(&mut self, schema: &'a SchemaType, depth: usize, env: &mut CompileEnv<'a>) -> Option<(u32, bool)> {
    let idx = self.alloc_slot()?;
    let hd = self.compile_into_slot(idx as usize, schema, depth, env)?;
    Some((idx, hd))
  }
  fn compile_into_slot<'a>(&mut self, idx: usize, schema: &'a SchemaType, depth: usize, env: &mut CompileEnv<'a>) -> Option<bool> {
    if depth >= MAX_SCHEMA_DEPTH {
      self.nodes[idx] = CompiledNode::DepthExceeded;
      return Some(false);
    }
    let (node, has_def) = match schema {
      SchemaType::Boolean => (CompiledNode::Boolean, false),
      SchemaType::Number { min, max, integer, exclusive_min, exclusive_max, multiple_of } => {
        let (min, max, flags) = fold_f64_bounds(*min, *max, *integer, *exclusive_min, *exclusive_max);
        (CompiledNode::Number(push_idx(&mut self.numbers, (min, max, flags, *multiple_of))), false)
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
          CompiledNode::StringEx(push_idx(&mut self.strings_ex, (lo, hi, *format)))
        };
        (n, false)
      }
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
        let (c, hd) = self.compile_node(items, depth + 1, env)?;
        (CompiledNode::Array(push_idx(&mut self.ops, SeqOp::Array(c, min_items.unwrap_or(0), max_items.unwrap_or(usize::MAX), *unique_items))), hd)
      }
      SchemaType::Optional { inner } => {
        let (c, hd) = self.compile_node(inner, depth + 1, env)?;
        (CompiledNode::Optional(c), hd)
      }
      SchemaType::Map { values, min_properties, max_properties } => {
        let (c, hd) = self.compile_node(values, depth + 1, env)?;
        (CompiledNode::Map(push_idx(&mut self.ops, SeqOp::Map(c, min_properties.unwrap_or(0), max_properties.unwrap_or(usize::MAX)))), hd)
      }
      SchemaType::Object { fields, additional, min_properties, max_properties, dependent_required } => {
        let (fields_start, fields_len) = (self.fields.len(), fields.len());
        if self.nodes.len().saturating_add(fields_len) > MAX_SCHEMA_NODES {
          return None;
        }
        let (mut req_mask, mut def_mask, mut small_fps, mut any_def) = (0u64, 0u64, 0u64, false);
        let mut wide = (fields_len > 64).then(|| Box::new((vec![0u64; fields_len.div_ceil(64)], vec![0u64; fields_len.div_ceil(64)])));
        self.fields.reserve(fields_len);
        for (i, (k, f)) in fields.iter().enumerate() {
          if f.required {
            wide.as_mut().map_or_else(|| req_mask |= 1u64 << i, |w| w.0[i >> 6] |= 1u64 << (i & 63));
          }
          let def_idx = f.default.as_ref().map_or(NO_UNIQUE, |dval| {
            const _: () = assert!(MAX_SCHEMA_DEPTH <= u8::MAX as usize);
            any_def = true;
            wide.as_mut().map_or_else(|| def_mask |= 1u64 << i, |w| w.1[i >> 6] |= 1u64 << (i & 63));
            push_idx(&mut self.defaults, (0, dval.clone(), (depth + 1) as u8, false))
          });
          if fields_len <= OBJECT_FIELD_HASH_THRESHOLD {
            small_fps |= u64::from(key_fp(k.as_bytes())) << (i << 3);
          }
          let name = self.push_str(k);
          self.fields.push((name, 0, def_idx));
        }
        for (i, f) in fields.values().enumerate() {
          let (cn, chd) = self.compile_node(&f.schema, depth + 1, env)?;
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
            let (an, ahd) = self.compile_node(s, depth + 1, env)?;
            any_def |= ahd;
            an
          }
        };
        let fields_end = fields_start + fields_len;
        let lookup = (fields_len > OBJECT_FIELD_HASH_THRESHOLD).then(|| {
          let seed = hash_seed();
          let fs = &self.fields[fields_start..fields_end];
          (seed, SlotTable::build(fs.len(), |i| hash_str_with_seed(slice_str(&self.strings, fs[i].0), seed)))
        });
        let dep_req = if dependent_required.is_empty() {
          NO_UNIQUE
        } else {
          let mut trigger_inline_mask = 0u64;
          let mut has_extra_triggers = false;
          let mut rules = Vec::with_capacity(dependent_required.len());
          let words = fields_len.div_ceil(64);
          let find_idx = |name: &str| fields.keys().position(|k| k == name);
          for (trig, reqs) in dependent_required {
            if reqs.is_empty() {
              continue;
            }
            let (trigger_field, trigger_name) = match find_idx(trig) {
              Some(ti) => {
                if fields_len <= 64 {
                  trigger_inline_mask |= 1u64 << ti;
                } else {
                  has_extra_triggers = true;
                }
                (ti as u32, self.fields[fields_start + ti].0)
              }
              None => {
                has_extra_triggers = true;
                (NO_UNIQUE, self.push_str(trig))
              }
            };
            let mut req_inline = 0u64;
            let mut req_wide = if fields_len > 64 { vec![0u64; words] } else { Vec::new() };
            let mut extra_reqs = Vec::new();
            for r in reqs {
              match find_idx(r) {
                Some(ri) if fields_len <= 64 => req_inline |= 1u64 << ri,
                Some(ri) => req_wide[ri >> 6] |= 1u64 << (ri & 63),
                None => extra_reqs.push(self.push_str(r)),
              }
            }
            rules.push(CompiledDepRule { trigger_field, trigger_name, req_inline, req_wide, extra_reqs });
          }
          if rules.is_empty() { NO_UNIQUE } else { push_idx(&mut self.dep_reqs, CompiledDepReq { trigger_inline_mask, has_extra_triggers, rules }) }
        };
        let oid = push_idx(
          &mut self.objects,
          CompiledObject {
            fields: (fields_start as u32, fields_end as u32),
            additional,
            min_properties: min_properties.unwrap_or(0),
            max_properties: max_properties.unwrap_or(usize::MAX),
            small_fps,
            lookup,
            req_inline: [req_mask],
            def_inline: [def_mask],
            wide_masks: wide,
            dep_req,
          },
        );
        (CompiledNode::Object(oid), any_def)
      }
      SchemaType::Union { variants } | SchemaType::OneOf { variants } => {
        if self.nodes.len().saturating_add(variants.len()) > MAX_SCHEMA_NODES {
          return None;
        }
        let tag = detect_tag(variants).map(|(f, h, seed, tags, t)| (self.push_str(f), h, self.push_str_set(tags, seed, t)));
        let fixed_mask = if tag.is_some() { 32 } else { 0 };
        let (vspan, any_def) = self.compile_variants(variants, depth + 1, fixed_mask, env)?;
        let uid = push_idx(&mut self.unions, (vspan, fixed_mask, [NO_UNIQUE; 6], tag));
        (if matches!(schema, SchemaType::OneOf { .. }) { CompiledNode::OneOf(uid) } else { CompiledNode::Union(uid) }, any_def)
      }
      SchemaType::AllOf { variants } => {
        let (vspan, any_def) = self.compile_variants(variants, depth + 1, 63, env)?;
        (CompiledNode::AllOf(vspan), any_def)
      }
      SchemaType::Tuple { prefix_items, rest, min_items, max_items, unique_items } => {
        let (prefix, mut any_def) = self.compile_variants(prefix_items, depth + 1, 63, env)?;
        let (rest_node, folded_max) = match rest {
          TupleRest::Closed => (NO_UNIQUE, max_items.unwrap_or(usize::MAX).min(prefix_items.len())),
          TupleRest::Open => (NO_UNIQUE, max_items.unwrap_or(usize::MAX)),
          TupleRest::Schema(s) => {
            let (rn, rhd) = self.compile_node(s, depth + 1, env)?;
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
        (CompiledNode::Enum(push_idx(&mut self.enums, ((start, self.enum_vals.len() as u32), table))), false)
      }
      SchemaType::Conditional { if_schema, then_schema, else_schema } => {
        let (if_n, _) = self.compile_node(if_schema, depth + 1, env)?;
        let (then_n, then_hd) = match then_schema.as_deref() {
          Some(s) => self.compile_node(s, depth + 1, env)?,
          None => (NO_UNIQUE, false),
        };
        let (else_n, else_hd) = match else_schema.as_deref() {
          Some(s) => self.compile_node(s, depth + 1, env)?,
          None => (NO_UNIQUE, false),
        };
        (CompiledNode::Conditional(push_idx(&mut self.conditionals, (if_n, then_n, else_n))), then_hd | else_hd)
      }
      SchemaType::Ref(name) => match env.defs.get(name.as_str()).copied() {
        Some(target) => {
          env.has_refs = true;
          (CompiledNode::Ref(target), self.has_defaults[target as usize])
        }
        None => (CompiledNode::UnresolvedRef(self.push_str(name)), false),
      },
      SchemaType::Defs { defs, root } => {
        if self.nodes.len().saturating_add(defs.len()) > MAX_SCHEMA_NODES {
          return None;
        }
        let mut undo = Vec::with_capacity(defs.len());
        let mut slots = Vec::with_capacity(defs.len());
        for (name, def_schema) in defs {
          let slot_idx = self.alloc_slot()?;
          undo.push((name.as_str(), env.defs.insert(name.as_str(), slot_idx)));
          slots.push((slot_idx as usize, def_schema));
        }
        for (slot_idx, def_schema) in slots {
          self.compile_into_slot(slot_idx, def_schema, depth + 1, env)?;
        }
        let hd = self.compile_into_slot(idx, root, depth + 1, env)?;
        for (k, prev) in undo.into_iter().rev() {
          if let Some(p) = prev {
            env.defs.insert(k, p);
          } else {
            env.defs.remove(k);
          }
        }
        return Some(hd);
      }
    };
    self.nodes[idx] = node;
    self.has_defaults[idx] = has_def;
    Some(has_def)
  }
  fn compile_variants<'a>(&mut self, variants: &'a [SchemaType], child_depth: usize, fixed_mask: u8, env: &mut CompileEnv<'a>) -> Option<(Span, bool)> {
    let (start, len, mut any_def) = (self.variants.len(), variants.len(), false);
    if self.nodes.len().saturating_add(len) > MAX_SCHEMA_NODES {
      return None;
    }
    self.variants.resize(start + len, 0);
    self.variant_masks.resize(start + len, fixed_mask);
    for (i, v) in variants.iter().enumerate() {
      let (vn, vhd) = self.compile_node(v, child_depth, env)?;
      any_def |= vhd;
      self.variants[start + i] = vn;
    }
    Some(((start as u32, (start + len) as u32), any_def))
  }
  #[cold]
  #[inline(never)]
  fn check_dep_req<'v, M: EvalMode<'v>>(&self, dep_id: u32, fields: &[CompiledField], seen: &[u64], entries: &ConfigObject) -> Result<(), M::Err> {
    let dep = &self.dep_reqs[dep_id as usize];
    if !dep.has_extra_triggers && (seen[0] & dep.trigger_inline_mask) == 0 {
      return Ok(());
    }
    for rule in &dep.rules {
      let triggered = if rule.trigger_field != NO_UNIQUE {
        let ti = rule.trigger_field as usize;
        (seen[ti >> 6] & (1u64 << (ti & 63))) != 0
      } else {
        entries.contains_key(slice_str(&self.strings, rule.trigger_name))
      };
      if !triggered {
        continue;
      }
      if rule.req_wide.is_empty() {
        let missing = rule.req_inline & !seen[0];
        if missing != 0 {
          return Err(M::err_plain(|| {
            format!("missing required field \"{}\" (required by \"{}\")", slice_str(&self.strings, fields[missing.trailing_zeros() as usize].0), slice_str(&self.strings, rule.trigger_name))
          }));
        }
      } else {
        for (wi, (&r, &s)) in rule.req_wide.iter().zip(seen.iter()).enumerate() {
          let missing = r & !s;
          if missing != 0 {
            return Err(M::err_plain(|| {
              format!(
                "missing required field \"{}\" (required by \"{}\")",
                slice_str(&self.strings, fields[(wi << 6) + missing.trailing_zeros() as usize].0),
                slice_str(&self.strings, rule.trigger_name)
              )
            }));
          }
        }
      }
      for &req_sp in &rule.extra_reqs {
        let req_name = slice_str(&self.strings, req_sp);
        if !entries.contains_key(req_name) {
          return Err(M::err_plain(|| format!("missing required field \"{req_name}\" (required by \"{}\")", slice_str(&self.strings, rule.trigger_name))));
        }
      }
    }
    Ok(())
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn eval_object<'v, M: EvalMode<'v>, K: EvalKind>(&self, obj: &CompiledObject, entries: &'v ConfigObject, d: usize, steps: &mut usize) -> Result<K::Out, M::Err> {
    if !K::RESOLVE {
      let (fields, slice, bytes) = (self.obj_fields(obj), entries.as_slice(), self.strings.as_bytes());
      if slice.len() == fields.len() && d + 1 < MAX_SCHEMA_DEPTH && obj.dep_req == NO_UNIQUE {
        check_len::<M>(slice.len(), obj.min_properties, obj.max_properties, "properties")?;
        for (i, ((k, v), &cf)) in slice.iter().zip(fields).enumerate() {
          if !eq_span(bytes, cf.0, k.as_bytes()) {
            return self.eval_object_fallback::<M, K>(obj, entries, d, i, steps);
          }
          let res = self.validate_leaf::<M>(cf.1, v).unwrap_or_else(|| self.eval_node::<M, Validate>(cf.1, v, d + 1, steps));
          res.map_err(|e| M::push_seg(e, Seg::Field(k.as_str())))?;
        }
        return Ok(K::Out::default());
      }
    }
    self.eval_object_fallback::<M, K>(obj, entries, d, 0, steps)
  }
  #[inline(never)]
  fn eval_object_fallback<'v, M: EvalMode<'v>, K: EvalKind>(&self, obj: &CompiledObject, entries: &'v ConfigObject, d: usize, start: usize, steps: &mut usize) -> Result<K::Out, M::Err> {
    if start != 0 || obj.wide_masks.is_some() {
      return self.eval_object_bailout::<M, K>(obj, entries, d, start, steps);
    }
    let fields = self.obj_fields(obj);
    if !K::RESOLVE {
      check_len::<M>(entries.len(), obj.min_properties, obj.max_properties, "properties")?;
    } else if entries.len() > obj.max_properties {
      return Err(M::err_plain(|| format!("more than {} properties", obj.max_properties)));
    }
    if M::SILENT && obj.additional == ADDL_CLOSED && entries.len() > fields.len() {
      return Err(M::err_plain(String::new));
    }
    let (bytes, slice, mut first_unknown, mut out, target_cap, mut cursor, child_depth) =
      (self.strings.as_bytes(), entries.as_slice(), None::<&'v str>, None::<Vec<(String, ConfigValue)>>, entries.len().max(fields.len()), 0usize, d + 1);
    let mut seen = 0u64;
    let depth_ok = child_depth < MAX_SCHEMA_DEPTH;
    for (i, (k, v)) in slice.iter().enumerate() {
      let node_id = if cursor < fields.len() && eq_span(bytes, fields[cursor].0, k.as_bytes()) {
        let idx = cursor;
        cursor += 1;
        seen |= 1u64 << idx;
        fields[idx].1
      } else if let Some(idx) = obj.find_field(bytes, fields, k) {
        cursor = if idx < cursor { usize::MAX } else { idx + 1 };
        seen |= 1u64 << idx;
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
        let res = if depth_ok { self.validate_leaf::<M>(node_id, v).unwrap_or_else(|| self.eval_node::<M, Validate>(node_id, v, child_depth, steps)) } else { Err(M::err_plain(depth_err)) };
        res.map_err(|e| M::push_seg(e, Seg::Field(k.as_str())))?;
      } else if let Some(u) = self.eval_node::<M, Resolve>(node_id, v, child_depth, steps).map_err(|e| M::push_seg(e, Seg::Field(k.as_str())))? {
        set_resolved_entry(&mut out, entries, target_cap, i, u);
      }
    }
    let (r, dm) = (obj.req_inline[0], obj.def_inline[0]);
    let missing = (if K::RESOLVE { r & !dm } else { r }) & !seen;
    if missing != 0 {
      return Err(M::err_plain(|| format!("missing required field \"{}\"", slice_str(&self.strings, fields[missing.trailing_zeros() as usize].0))));
    }
    if K::RESOLVE {
      let mut rem = dm & !seen;
      if rem != 0 {
        let dst = clone_entries(&mut out, entries, target_cap);
        while rem != 0 {
          let (name_sp, node_id, def_idx) = fields[rem.trailing_zeros() as usize];
          rem &= rem - 1;
          let (cd, fname) = (&self.defaults[def_idx as usize], slice_str(&self.strings, name_sp));
          let resolved = if cd.3 { cd.1.clone() } else { self.resolve_owned_val::<M>(node_id, &cd.1, child_depth, Some(fname), steps)?.unwrap_or_else(|| cd.1.clone()) };
          dst.push((fname.to_owned(), resolved));
        }
      }
    }
    if let Some(u) = first_unknown {
      return Err(M::err_plain(|| format!("unknown field \"{u}\"")));
    }
    if obj.dep_req != NO_UNIQUE {
      let eff = if K::RESOLVE { seen | dm } else { seen };
      self.check_dep_req::<M>(obj.dep_req, fields, &[eff], entries)?;
    }
    if K::RESOLVE {
      check_len::<M>(out.as_ref().map_or(entries.len(), Vec::len), obj.min_properties, obj.max_properties, "properties")?;
    }
    Ok(if K::RESOLVE { K::from_opt(out.map(|e| ConfigValue::Object(ConfigObject::from_unique_entries(e)))) } else { K::Out::default() })
  }
  #[cold]
  #[inline(never)]
  fn eval_object_bailout<'v, M: EvalMode<'v>, K: EvalKind>(&self, obj: &CompiledObject, entries: &'v ConfigObject, d: usize, start: usize, steps: &mut usize) -> Result<K::Out, M::Err> {
    let n = (obj.fields.1 - obj.fields.0) as usize;
    if n <= 64 {
      self.eval_object_with::<M, K>(obj, entries, d, start, &mut [0u64; 1], steps)
    } else if n <= 256 {
      self.eval_object_with::<M, K>(obj, entries, d, start, &mut [0u64; 4], steps)
    } else {
      self.eval_object_with::<M, K>(obj, entries, d, start, &mut vec![0u64; n.div_ceil(64)], steps)
    }
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn eval_object_with<'v, M: EvalMode<'v>, K: EvalKind>(&self, obj: &CompiledObject, entries: &'v ConfigObject, d: usize, start: usize, seen: &mut [u64], steps: &mut usize) -> Result<K::Out, M::Err> {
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
      let full = start >> 6;
      seen[..full].fill(u64::MAX);
      let rem = start & 63;
      if rem != 0 {
        seen[full] = (1u64 << rem) - 1;
      }
    }
    let (bytes, slice, mut first_unknown, mut out, target_cap, mut cursor, child_depth) =
      (self.strings.as_bytes(), entries.as_slice(), None::<&'v str>, None::<Vec<(String, ConfigValue)>>, entries.len().max(fields.len()), start, d + 1);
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
        let res = if depth_ok { self.validate_leaf::<M>(node_id, v).unwrap_or_else(|| self.eval_node::<M, Validate>(node_id, v, child_depth, steps)) } else { Err(M::err_plain(depth_err)) };
        res.map_err(|e| M::push_seg(e, Seg::Field(k.as_str())))?;
      } else if let Some(u) = self.eval_node::<M, Resolve>(node_id, v, child_depth, steps).map_err(|e| M::push_seg(e, Seg::Field(k.as_str())))? {
        set_resolved_entry(&mut out, entries, target_cap, i, u);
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
          let dst = clone_entries(&mut out, entries, target_cap);
          while rem != 0 {
            let (name_sp, node_id, def_idx) = fields[(wi << 6) + rem.trailing_zeros() as usize];
            rem &= rem - 1;
            let (cd, fname) = (&self.defaults[def_idx as usize], slice_str(&self.strings, name_sp));
            let resolved = if cd.3 { cd.1.clone() } else { self.resolve_owned_val::<M>(node_id, &cd.1, child_depth, Some(fname), steps)?.unwrap_or_else(|| cd.1.clone()) };
            dst.push((fname.to_owned(), resolved));
          }
        }
      }
    }
    if let Some(u) = first_unknown {
      return Err(M::err_plain(|| format!("unknown field \"{u}\"")));
    }
    if obj.dep_req != NO_UNIQUE {
      if K::RESOLVE {
        for (s, &dm) in seen.iter_mut().zip(def_m.iter()) {
          *s |= dm;
        }
      }
      self.check_dep_req::<M>(obj.dep_req, fields, seen, entries)?;
    }
    if K::RESOLVE {
      check_len::<M>(out.as_ref().map_or(entries.len(), Vec::len), obj.min_properties, obj.max_properties, "properties")?;
    }
    Ok(if K::RESOLVE { K::from_opt(out.map(|e| ConfigValue::Object(ConfigObject::from_unique_entries(e)))) } else { K::Out::default() })
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn validate_leaf<'v, M: EvalMode<'v>>(&self, node: u32, val: &'v ConfigValue) -> Option<Result<(), M::Err>> {
    use ConfigValue as V;
    match (self.nodes[node as usize], val) {
      (CompiledNode::Boolean, V::Bool(_)) | (CompiledNode::Optional(_), V::Null) => Some(Ok(())),
      (CompiledNode::Integer32 { min, max }, V::Int(i)) => {
        let (lo, hi) = (i64::from(min), i64::from(max));
        Some(if *i >= lo && *i <= hi { Ok(()) } else { Err(M::err_raw(|| check_i64_err(val, lo, hi))) })
      }
      (CompiledNode::String { min_len, max_len, format: None }, V::String(s)) if min_len <= 1 && s.len() >= min_len as usize && s.len() <= max_len as usize => Some(Ok(())),
      (CompiledNode::Number(nx), V::Float(f)) => {
        let (min, max, flags, m) = self.numbers[nx as usize];
        if m.is_none()
          && f.is_finite()
          && (flags & NUM_INTEGER) == 0
          && ((flags & NUM_HAS_MIN) == 0 || if (flags & NUM_EXCL_MIN) != 0 { *f > min } else { *f >= min })
          && ((flags & NUM_HAS_MAX) == 0 || if (flags & NUM_EXCL_MAX) != 0 { *f < max } else { *f <= max })
        {
          return Some(Ok(()));
        }
        Some(self.validate_leaf_slow_num::<M>(nx, val))
      }
      (CompiledNode::StringConst(sp), V::String(s)) => {
        Some(if eq_span(self.strings.as_bytes(), sp, s.as_bytes()) { Ok(()) } else { Err(M::err_plain(|| format!("value must be one of [{:?}]", slice_str(&self.strings, sp)))) })
      }
      (CompiledNode::StringOneOf(oi), V::String(s)) => {
        let (_, _, _, hc, set) = &self.one_ofs[oi as usize];
        if !*hc && find_str_set(set, self.strings.as_bytes(), &self.str_spans, s).is_some() {
          return Some(Ok(()));
        }
        Some(self.validate_leaf_slow_oneof::<M>(oi, s))
      }
      (CompiledNode::Integer32 { .. } | CompiledNode::Integer(_) | CompiledNode::Number(_), V::Int(_) | V::Float(_))
      | (CompiledNode::String { .. } | CompiledNode::StringEx(_), V::String(_))
      | (CompiledNode::Const(_) | CompiledNode::Enum(_), _) => Some(self.validate_leaf_slow::<M>(node, val)),
      _ => None,
    }
  }
  #[cold]
  #[inline(never)]
  fn validate_leaf_slow_num<'v, M: EvalMode<'v>>(&self, nx: u32, val: &'v ConfigValue) -> Result<(), M::Err> {
    let (min, max, flags, m) = self.numbers[nx as usize];
    check_f64::<M>(val, min, max, flags, m)
  }
  #[cold]
  #[inline(never)]
  fn validate_leaf_slow_oneof<'v, M: EvalMode<'v>>(&self, oi: u32, s: &'v str) -> Result<(), M::Err> {
    let (min_len, max_len, format, hc, set) = &self.one_ofs[oi as usize];
    if *hc {
      check_str::<M>(s, *min_len, *max_len, *format)?;
    }
    find_str_set(set, self.strings.as_bytes(), &self.str_spans, s)
      .map(|_| ())
      .ok_or_else(|| M::err_plain(|| format!("value must be one of {:?}", self.str_spans[set.0.0 as usize..set.0.1 as usize].iter().map(|&sp| slice_str(&self.strings, sp)).collect::<Vec<_>>())))
  }
  #[inline(never)]
  fn validate_leaf_slow<'v, M: EvalMode<'v>>(&self, node: u32, val: &'v ConfigValue) -> Result<(), M::Err> {
    use ConfigValue as V;
    match (self.nodes[node as usize], val) {
      (CompiledNode::Integer32 { min, max }, V::Int(_) | V::Float(_)) => check_i64::<M>(val, i64::from(min), i64::from(max), None),
      (CompiledNode::Integer(ix), V::Int(_) | V::Float(_)) => {
        let (min, max, m) = self.integers_ex[ix as usize];
        check_i64::<M>(val, min, max, m)
      }
      (CompiledNode::Number(nx), V::Int(_) | V::Float(_)) => {
        let (min, max, flags, m) = self.numbers[nx as usize];
        check_f64::<M>(val, min, max, flags, m)
      }
      (CompiledNode::String { min_len, max_len, format }, V::String(s)) => check_str::<M>(s, min_len as usize, if max_len == u32::MAX { usize::MAX } else { max_len as usize }, format),
      (CompiledNode::StringEx(sx), V::String(s)) => {
        let (min_len, max_len, format) = self.strings_ex[sx as usize];
        check_str::<M>(s, min_len, max_len, format)
      }
      (CompiledNode::Const(ci), v) => {
        let expected = &self.consts[ci as usize];
        if deep_equal(expected, v) { Ok(()) } else { Err(M::err_plain(|| format!("value must equal {expected:?}"))) }
      }
      (CompiledNode::Enum(ei), v) => {
        let ce = &self.enums[ei as usize];
        if compiled_enum_contains(ce, &self.enum_vals, v) { Ok(()) } else { Err(M::err_plain(|| format!("value must be one of {:?}", &self.enum_vals[ce.0.0 as usize..ce.0.1 as usize]))) }
      }
      _ => Err(M::err_plain(|| format!("expected {}, got {}", self.node_name(node), val.kind()))),
    }
  }
  fn node_name(&self, node: u32) -> &'static str {
    use CompiledNode as N;
    match self.nodes[node as usize] {
      N::Boolean => "boolean",
      N::Number(_) | N::Integer32 { .. } | N::Integer(_) => "number",
      N::String { .. } | N::StringEx(_) | N::StringConst(_) | N::StringOneOf(_) => "string",
      N::Array(_) | N::Tuple(_) => "array",
      N::Object(_) => "object",
      N::Union(_) => "union",
      N::OneOf(_) => "oneOf",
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
  #[inline(always)]
  fn int_range_node(&self, node: u32) -> Option<(i64, i64)> {
    match self.nodes[node as usize] {
      CompiledNode::Integer32 { min, max } => Some((i64::from(min), i64::from(max))),
      CompiledNode::Integer(ix) if self.integers_ex[ix as usize].2.is_none() => Some((self.integers_ex[ix as usize].0, self.integers_ex[ix as usize].1)),
      _ => None,
    }
  }
  #[inline]
  fn validate_array_items<'v, M: EvalMode<'v>>(&self, items: u32, arr: &'v [ConfigValue], d: usize, steps: &mut usize) -> Result<(), M::Err> {
    if arr.is_empty() {
      return Ok(());
    }
    if d + 1 >= MAX_SCHEMA_DEPTH {
      return Err(M::err_at(Seg::Index(0), depth_err));
    }
    if let Some((min, max)) = self.int_range_node(items) {
      return validate_int_slice::<M>(arr, min, max, 0);
    }
    match self.nodes[items as usize] {
      CompiledNode::Object(obj_idx) => {
        let obj = &self.objects[obj_idx as usize];
        let (fields, bytes) = (self.obj_fields(obj), self.strings.as_bytes());
        let fast_ok = obj.dep_req == NO_UNIQUE && d + 2 < MAX_SCHEMA_DEPTH && fields.len() >= obj.min_properties && fields.len() <= obj.max_properties;
        arr.iter().enumerate().try_for_each(|(i, item)| {
          let ConfigValue::Object(entries) = item else { return Err(M::err_at(Seg::Index(i), || format!("expected object, got {}", item.kind()))) };
          let slice = entries.as_slice();
          if fast_ok && slice.len() == fields.len() {
            for (fi, ((k, v), &cf)) in slice.iter().zip(fields).enumerate() {
              if !eq_span(bytes, cf.0, k.as_bytes()) {
                return self.eval_object_fallback::<M, Validate>(obj, entries, d + 1, fi, steps).map_err(|e| M::push_seg(e, Seg::Index(i)));
              }
              let res = self.validate_leaf::<M>(cf.1, v).unwrap_or_else(|| self.eval_node::<M, Validate>(cf.1, v, d + 2, steps));
              res.map_err(|e| M::push_seg(M::push_seg(e, Seg::Field(k.as_str())), Seg::Index(i)))?;
            }
            return Ok(());
          }
          self.eval_object_fallback::<M, Validate>(obj, entries, d + 1, 0, steps).map_err(|e| M::push_seg(e, Seg::Index(i)))
        })
      }
      CompiledNode::String { min_len: 0, max_len: u32::MAX, format: None } => {
        arr.iter().enumerate().try_for_each(|(i, item)| if matches!(item, ConfigValue::String(_)) { Ok(()) } else { Err(M::err_at(Seg::Index(i), || format!("expected string, got {}", item.kind()))) })
      }
      CompiledNode::String { min_len, max_len, format } => {
        let hi = if max_len == u32::MAX { usize::MAX } else { max_len as usize };
        arr.iter().enumerate().try_for_each(|(i, item)| {
          let ConfigValue::String(s) = item else { return Err(M::err_at(Seg::Index(i), || format!("expected string, got {}", item.kind()))) };
          check_str::<M>(s, min_len as usize, hi, format).map_err(|e| M::push_seg(e, Seg::Index(i)))
        })
      }
      CompiledNode::Union(uid) => arr.iter().enumerate().try_for_each(|(i, item)| self.eval_union::<M, Validate>(uid, item, d + 1, false, steps).map_err(|e| M::push_seg(e, Seg::Index(i)))),
      _ => arr.iter().enumerate().try_for_each(|(i, item)| self.eval_node::<M, Validate>(items, item, d + 1, steps).map_err(|e| M::push_seg(e, Seg::Index(i)))),
    }
  }
  fn validate_tuple<'v, M: EvalMode<'v>>(&self, (prefix, rest, min, max, unique): (Span, u32, usize, usize, bool), arr: &'v [ConfigValue], d: usize, steps: &mut usize) -> Result<(), M::Err> {
    check_len::<M>(arr.len(), min, max, "items")?;
    let (prefix_slice, child_depth) = (self.variant_slice(prefix), d + 1);
    let prefix_len = arr.len().min(prefix_slice.len());
    if (prefix_len > 0 || (rest != NO_UNIQUE && arr.len() > prefix_slice.len())) && child_depth >= MAX_SCHEMA_DEPTH {
      return Err(M::err_at(Seg::Index(0), depth_err));
    }
    for (i, (&item_node, item)) in prefix_slice[..prefix_len].iter().zip(&arr[..prefix_len]).enumerate() {
      self.validate_leaf::<M>(item_node, item).unwrap_or_else(|| self.eval_node::<M, Validate>(item_node, item, child_depth, steps)).map_err(|e| M::push_seg(e, Seg::Index(i)))?;
    }
    if rest != NO_UNIQUE && arr.len() > prefix_slice.len() {
      let rest_slice = &arr[prefix_slice.len()..];
      if let CompiledNode::Integer32 { min, max } = self.nodes[rest as usize] {
        let (lo, hi) = (i64::from(min), i64::from(max));
        let ok = lo <= hi
          && if rest_slice.len() < 8 {
            let (base, span) = (lo as u64, (hi as u64).wrapping_sub(lo as u64));
            rest_slice.iter().all(|v| matches!(*v, ConfigValue::Int(n) if (n as u64).wrapping_sub(base) <= span))
          } else {
            all_ints_in_range(rest_slice, lo, hi)
          };
        if !ok {
          validate_int_slice_slow::<M>(rest_slice, lo, hi, prefix_slice.len())?;
        }
      } else if let Some((lo, hi)) = self.int_range_node(rest) {
        validate_int_slice::<M>(rest_slice, lo, hi, prefix_slice.len())?;
      } else {
        rest_slice.iter().enumerate().try_for_each(|(i, item)| self.eval_node::<M, Validate>(rest, item, child_depth, steps).map_err(|e| M::push_seg(e, Seg::Index(prefix_slice.len() + i))))?;
      }
    }
    check_unique::<M>(unique, arr)
  }
  #[cold]
  fn collect_union_reasons<K: EvalKind>(&self, vspan: Span, v: &ConfigValue, d: usize, steps: &mut usize) -> (Vec<(String, String)>, usize) {
    let (vbit, at_limit, vs) = (val_bit(v), d + 1 >= MAX_SCHEMA_DEPTH, self.variant_slice(vspan));
    let ms = &self.variant_masks[vspan.0 as usize..vspan.1 as usize];
    let mut reasons = Vec::with_capacity(MAX_UNION_REASONS.min(vs.len()));
    for (&var, &mask) in vs.iter().zip(ms).take(MAX_UNION_REASONS) {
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
    (reasons, vs.len())
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn eval_union<'v, M: EvalMode<'v>, K: EvalKind>(&self, uid: u32, v: &'v ConfigValue, d: usize, exclusive: bool, steps: &mut usize) -> Result<K::Out, M::Err> {
    consume_step::<M>(steps)?;
    let (vspan, all_mask, unique_by_kind, tag) = &self.unions[uid as usize];
    let child_depth = d + 1;
    let try_match = |var: u32, steps: &mut usize| -> Option<K::Out> {
      if !K::RESOLVE && child_depth < MAX_SCHEMA_DEPTH {
        if let ConfigValue::Object(entries) = v {
          if let CompiledNode::Object(obj_idx) = self.nodes[var as usize] {
            return self.eval_object::<Silent, K>(&self.objects[obj_idx as usize], entries, child_depth, steps).ok();
          }
        } else if let Some(res) = self.validate_leaf::<Silent>(var, v) {
          return res.ok().map(|()| K::Out::default());
        }
      }
      self.eval_node::<Silent, K>(var, v, child_depth, steps).ok()
    };
    let probe = if let Some((field_sp, hash, set)) = tag {
      let matched = match v {
        ConfigValue::Object(entries) => {
          let tag_name = slice_str(&self.strings, *field_sp);
          entries.pos_hashed(tag_name, *hash).and_then(|tag_pos| {
            let s = entries.as_slice()[tag_pos].1.as_str()?;
            let idx = find_str_set(set, self.strings.as_bytes(), &self.str_spans, s)?;
            let var = self.variant_slice(*vspan)[idx];
            if !K::RESOLVE
              && child_depth + 1 < MAX_SCHEMA_DEPTH
              && entries.len() == 2
              && let CompiledNode::Object(obj_idx) = self.nodes[var as usize]
            {
              let obj = &self.objects[obj_idx as usize];
              let fields = self.obj_fields(obj);
              if obj.additional == ADDL_CLOSED && obj.dep_req == NO_UNIQUE && fields.len() == 2 && 2 >= obj.min_properties && 2 <= obj.max_properties {
                let bytes = self.strings.as_bytes();
                let tag_fi = usize::from(!eq_span(bytes, fields[0].0, tag_name.as_bytes()));
                if matches!(self.nodes[fields[tag_fi].1 as usize], CompiledNode::StringConst(_) | CompiledNode::Const(_)) {
                  let (ok, ov) = &entries.as_slice()[1 - tag_pos];
                  let other = fields[1 - tag_fi];
                  if eq_span(bytes, other.0, ok.as_bytes()) {
                    let res = self.validate_leaf::<Silent>(other.1, ov).unwrap_or_else(|| self.eval_node::<Silent, Validate>(other.1, ov, child_depth + 1, steps));
                    return res.ok().map(|()| K::Out::default());
                  }
                  return None;
                }
              }
            }
            try_match(var, steps)
          })
        }
        _ => None,
      };
      matched.map_or(UnionProbe::None, UnionProbe::Matched)
    } else {
      let (kidx, at_limit) = (val_kind_idx(v), child_depth >= MAX_SCHEMA_DEPTH);
      if !at_limit && (*all_mask & (1u8 << kidx)) == 0 {
        UnionProbe::None
      } else if !at_limit && unique_by_kind[kidx] != NO_UNIQUE {
        try_match(unique_by_kind[kidx], steps).map_or(UnionProbe::None, UnionProbe::Matched)
      } else {
        let vbit = 1u8 << kidx;
        let mut matched_one = None::<K::Out>;
        let mut res = None;
        for (&var, &m) in self.variant_slice(*vspan).iter().zip(&self.variant_masks[vspan.0 as usize..vspan.1 as usize]) {
          if !at_limit && (m & vbit) == 0 {
            continue;
          }
          if matched_one.is_none() {
            if let Some(m) = try_match(var, steps) {
              if !exclusive {
                res = Some(UnionProbe::Matched(m));
                break;
              }
              matched_one = Some(m);
            } else if *steps == 0 {
              return Err(M::err_plain(step_limit_err));
            }
          } else if self.eval_node::<Silent, K>(var, v, child_depth, steps).is_ok() {
            res = Some(UnionProbe::Ambiguous);
            break;
          } else if *steps == 0 {
            return Err(M::err_plain(step_limit_err));
          }
        }
        res.unwrap_or_else(|| matched_one.map_or(UnionProbe::None, UnionProbe::Matched))
      }
    };
    match probe {
      UnionProbe::Matched(m) => Ok(m),
      UnionProbe::Ambiguous => Err(M::err_plain(|| format!("value matched more than one oneOf variant for a {}", v.kind()))),
      UnionProbe::None if *steps == 0 => Err(M::err_plain(step_limit_err)),
      UnionProbe::None if M::SILENT => Err(M::err_plain(String::new)),
      UnionProbe::None => Err(M::err_raw(|| {
        let (reasons, total) = self.collect_union_reasons::<K>(*vspan, v, d, steps);
        Box::new(RawError { rev_segs: Vec::new(), msg: ErrorMsg::Union { kind: v.kind(), reasons, total } })
      })),
    }
  }
  fn resolve_seq<'v, M: EvalMode<'v>>(
    &self, unique: bool, arr: &'v [ConfigValue], d: usize, steps: &mut usize, mut item_schema: impl FnMut(usize) -> Option<u32>,
  ) -> Result<Option<ConfigValue>, M::Err> {
    let mut out: Option<Vec<ConfigValue>> = None;
    for (i, item) in arr.iter().enumerate() {
      let Some(item_node) = item_schema(i) else {
        if let Some(v) = &mut out {
          v.push(item.clone());
        }
        continue;
      };
      let item_out = self.eval_node::<M, Resolve>(item_node, item, d + 1, steps).map_err(|e| M::push_seg(e, Seg::Index(i)))?;
      if out.is_some() || item_out.is_some() {
        cow_push(&mut out, arr, i, item_out.unwrap_or_else(|| item.clone()));
      }
    }
    check_unique::<M>(unique, out.as_deref().unwrap_or(arr))?;
    Ok(out.map(ConfigValue::Array))
  }
  fn resolve_owned_val<'v, M: EvalMode<'v>>(&self, node: u32, val: &ConfigValue, d: usize, field: Option<&str>, steps: &mut usize) -> Result<Option<ConfigValue>, M::Err> {
    if M::SILENT {
      self.eval_node::<Silent, Resolve>(node, val, d, steps).map_err(|()| M::err_plain(String::new))
    } else {
      self.eval_node::<Detailed, Resolve>(node, val, d, steps).map_err(|e| {
        M::err_raw(|| {
          let o = e.into_owned_segs();
          if let Some(f) = field { Detailed::push_seg(o, Seg::OwnedField(f.to_owned())) } else { o }
        })
      })
    }
  }
  #[cold]
  #[inline(never)]
  fn eval_conditional_branch(&self, ci: u32, v: &ConfigValue, d: usize, steps: &mut usize) -> Result<u32, bool> {
    if d + 1 >= MAX_SCHEMA_DEPTH {
      return Err(false);
    }
    let (if_n, then_n, else_n) = self.conditionals[ci as usize];
    if self.eval_node::<Silent, Validate>(if_n, v, d + 1, steps).is_ok() {
      Ok(then_n)
    } else if *steps == 0 {
      Err(true)
    } else {
      Ok(else_n)
    }
  }
  fn eval_node<'v, M: EvalMode<'v>, K: EvalKind>(&self, mut node: u32, val: &'v ConfigValue, mut d: usize, steps: &mut usize) -> Result<K::Out, M::Err> {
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
        (CompiledNode::Array(op_idx), V::Array(arr)) => {
          let SeqOp::Array(items, min, max, unique) = self.ops[op_idx as usize] else { return Ok(K::Out::default()) };
          check_len::<M>(arr.len(), min, max, "items")?;
          if !K::RESOLVE || !self.has_defaults[items as usize] {
            self.validate_array_items::<M>(items, arr, d, steps)?;
            check_unique::<M>(unique, arr)?;
            Ok(K::Out::default())
          } else {
            self.resolve_seq::<M>(unique, arr, d, steps, |_| Some(items)).map(K::from_opt)
          }
        }
        (CompiledNode::Tuple(tid), V::Array(arr)) => {
          let tuple = self.tuples[tid as usize];
          if !K::RESOLVE {
            self.validate_tuple::<M>(tuple, arr, d, steps).map(|()| K::Out::default())
          } else {
            let (prefix, rest, min, max, unique) = tuple;
            check_len::<M>(arr.len(), min, max, "items")?;
            let prefix_slice = self.variant_slice(prefix);
            let rest_opt = (rest != NO_UNIQUE).then_some(rest);
            self.resolve_seq::<M>(unique, arr, d, steps, |i| prefix_slice.get(i).copied().or(rest_opt)).map(K::from_opt)
          }
        }
        (CompiledNode::Object(obj_idx), V::Object(entries)) => self.eval_object::<M, K>(&self.objects[obj_idx as usize], entries, d, steps),
        (CompiledNode::Map(op_idx), V::Object(entries)) => {
          let SeqOp::Map(values, min, max) = self.ops[op_idx as usize] else { return Ok(K::Out::default()) };
          check_len::<M>(entries.len(), min, max, "properties")?;
          if !K::RESOLVE || !self.has_defaults[values as usize] {
            let child_depth = d + 1;
            let depth_ok = child_depth < MAX_SCHEMA_DEPTH;
            entries.iter().try_for_each(|(k, v)| {
              let res = if depth_ok { self.validate_leaf::<M>(values, v).unwrap_or_else(|| self.eval_node::<M, Validate>(values, v, child_depth, steps)) } else { Err(M::err_plain(depth_err)) };
              res.map_err(|e| M::push_seg(e, Seg::Field(k)))
            })?;
            Ok(K::Out::default())
          } else {
            let mut map_out: Option<Vec<(String, ConfigValue)>> = None;
            for (i, (k, v)) in entries.iter().enumerate() {
              let v_out = self.eval_node::<M, Resolve>(values, v, d + 1, steps).map_err(|e| M::push_seg(e, Seg::Field(k)))?;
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
        (CompiledNode::Union(uid), v) => self.eval_union::<M, K>(uid, v, d, false, steps),
        (CompiledNode::OneOf(uid), v) => self.eval_union::<M, K>(uid, v, d, true, steps),
        (CompiledNode::AllOf(vspan), v) => {
          consume_step::<M>(steps)?;
          let mut cur: Option<ConfigValue> = None;
          match self.variant_slice(vspan).iter().try_for_each(|&var| {
            let res = if !K::RESOLVE {
              self.eval_node::<M, Validate>(var, v, d + 1, steps)
            } else if let Some(owned) = cur.take() {
              self.resolve_owned_val::<M>(var, &owned, d + 1, None, steps).map(|n| cur = Some(n.unwrap_or(owned)))
            } else {
              self.eval_node::<M, Resolve>(var, v, d + 1, steps).map(|n| cur = n)
            };
            res.map_or_else(ControlFlow::Break, |()| ControlFlow::Continue(()))
          }) {
            ControlFlow::Continue(()) => Ok(if K::RESOLVE { K::from_opt(cur) } else { K::Out::default() }),
            ControlFlow::Break(e) => Err(e),
          }
        }
        (CompiledNode::Const(_) | CompiledNode::Enum(_), V::Array(_) | V::Object(_)) => self.validate_leaf_slow::<M>(node, val).map(|()| K::Out::default()),
        (CompiledNode::Conditional(ci), v) => {
          consume_step::<M>(steps)?;
          match self.eval_conditional_branch(ci, v, d, steps) {
            Err(false) => return Err(M::err_plain(depth_err)),
            Err(true) => return Err(M::err_plain(step_limit_err)),
            Ok(NO_UNIQUE) => Ok(K::Out::default()),
            Ok(branch) => {
              node = branch;
              d += 1;
              continue;
            }
          }
        }
        (CompiledNode::UnresolvedRef(sp), _) => Err(M::err_plain(|| format!("unresolved schema reference \"{}\"", slice_str(&self.strings, sp)))),
        (CompiledNode::DepthExceeded, _) => Err(M::err_plain(depth_err)),
        (CompiledNode::NodeLimitExceeded, _) => Err(M::err_plain(node_limit_err)),
        (_, got) => Err(M::err_plain(|| format!("expected {}, got {}", self.node_name(node), got.kind()))),
      };
    }
  }
}

struct SchemaHasher(u64, u64, usize);

impl SchemaHasher {
  #[inline(always)]
  fn mix(&mut self, v: u64) {
    self.0 = (self.0 ^ v).wrapping_mul(0x517c_c1b7_2722_0a95);
    self.1 = self.1.wrapping_add(v).rotate_left(17) ^ self.0;
  }
  #[inline(always)]
  fn val_word(v: &ConfigValue, seed: u64) -> u64 {
    match v {
      ConfigValue::Null => 0x1001,
      ConfigValue::Bool(b) => 0x2000 | u64::from(*b),
      ConfigValue::Int(i) => (*i as u64) ^ 0x3002,
      ConfigValue::Float(f) => (if f.is_nan() { u64::MAX } else { f.to_bits() }) ^ 0x3003,
      ConfigValue::String(s) => hash_str_with_seed(s, seed) ^ 0x4001,
      _ => hash_config_value(v),
    }
  }
  #[inline(always)]
  fn bounds_word(min: Option<usize>, max: Option<usize>) -> u64 {
    if min.is_some() || max.is_some() { (min.unwrap_or(0) as u64) ^ (max.unwrap_or(usize::MAX) as u64).rotate_left(31) ^ 0x3003_0003 } else { 0 }
  }
  fn hash_schema(&mut self, schema: &SchemaType, d: usize) {
    if d >= MAX_SCHEMA_DEPTH {
      return self.mix(0xDEAD_0001);
    }
    if self.2 == 0 {
      return self.mix(0xDEAD_0002);
    }
    self.2 -= 1;
    let opt_i = |v: Option<i64>| v.map_or(0, |x| (x as u64) ^ 0x517c_c1b7_2722_0a95);
    let opt_f = |v: Option<f64>| v.map_or(0, |x| (if x.is_nan() { u64::MAX } else { x.to_bits() }) ^ 0x9e37_79b9_7f4a_7c15);
    match schema {
      SchemaType::Boolean => self.mix(1),
      SchemaType::Integer { min, max, exclusive_min, exclusive_max, multiple_of } => {
        self.mix(3 ^ opt_i(*min).rotate_left(7) ^ opt_i(*max).rotate_left(19) ^ opt_i(*exclusive_min).rotate_left(31) ^ opt_i(*exclusive_max).rotate_left(43) ^ opt_i(*multiple_of).rotate_left(53));
      }
      SchemaType::Number { min, max, integer, exclusive_min, exclusive_max, multiple_of } => {
        self.mix(
          2 ^ (u64::from(*integer) << 5)
            ^ opt_f(*min).rotate_left(7)
            ^ opt_f(*max).rotate_left(19)
            ^ opt_f(*exclusive_min).rotate_left(31)
            ^ opt_f(*exclusive_max).rotate_left(43)
            ^ opt_f(*multiple_of).rotate_left(53),
        );
      }
      SchemaType::String { min_len, max_len, one_of, format } => {
        self.mix(
          4 ^ ((min_len.unwrap_or(0) as u64) << 8)
            ^ (max_len.unwrap_or(usize::MAX) as u64).rotate_left(29)
            ^ (format.map_or(0, |f| (f as u64) + 1) << 56)
            ^ one_of.as_ref().map_or(0, |v| ((v.len() as u64) << 16) | (1u64 << 63)),
        );
        if let Some(vals) = one_of {
          vals.iter().for_each(|v| self.mix(hash_str_with_seed(v, self.0)));
        }
      }
      SchemaType::Array { items, max_items, min_items, unique_items } => {
        self.mix(5 ^ (u64::from(*unique_items) << 8) ^ Self::bounds_word(*min_items, *max_items));
        self.hash_schema(items, d + 1);
      }
      SchemaType::Object { fields, additional, min_properties, max_properties, dependent_required } => {
        self.mix(6 ^ ((fields.len() as u64) << 16) ^ Self::bounds_word(*min_properties, *max_properties));
        for (k, f) in fields {
          let mut w = hash_str_with_seed(k, self.0) ^ (u64::from(f.required) << 61);
          if let Some(def) = &f.default {
            w ^= Self::val_word(def, self.0).rotate_left(11) ^ (1u64 << 62);
          }
          self.mix(w);
          self.hash_schema(&f.schema, d + 1);
        }
        match additional {
          ObjectAdditional::Closed => self.mix(0xA1),
          ObjectAdditional::Open => self.mix(0xA2),
          ObjectAdditional::Schema(s) => {
            self.mix(0xA3);
            self.hash_schema(s, d + 1);
          }
        }
        if !dependent_required.is_empty() {
          self.mix(0xD1 ^ ((dependent_required.len() as u64) << 16));
          for (k, reqs) in dependent_required {
            self.mix(hash_str_with_seed(k, self.0) ^ ((reqs.len() as u64) << 32));
            for r in reqs {
              self.mix(hash_str_with_seed(r, self.0));
            }
          }
        }
      }
      SchemaType::Union { variants } | SchemaType::OneOf { variants } | SchemaType::AllOf { variants } => {
        let tag = if matches!(schema, SchemaType::Union { .. }) {
          7
        } else if matches!(schema, SchemaType::OneOf { .. }) {
          8
        } else {
          9
        };
        self.mix(tag ^ ((variants.len() as u64) << 16));
        variants.iter().for_each(|v| self.hash_schema(v, d + 1));
      }
      SchemaType::Optional { inner } => {
        self.mix(10);
        self.hash_schema(inner, d + 1);
      }
      SchemaType::Map { values, min_properties, max_properties } => {
        self.mix(11 ^ Self::bounds_word(*min_properties, *max_properties));
        self.hash_schema(values, d + 1);
      }
      SchemaType::Tuple { prefix_items, rest, min_items, max_items, unique_items } => {
        self.mix(12 ^ (u64::from(*unique_items) << 8) ^ ((prefix_items.len() as u64) << 16) ^ Self::bounds_word(*min_items, *max_items));
        prefix_items.iter().for_each(|p| self.hash_schema(p, d + 1));
        match rest {
          TupleRest::Closed => self.mix(0xB1),
          TupleRest::Open => self.mix(0xB2),
          TupleRest::Schema(s) => {
            self.mix(0xB3);
            self.hash_schema(s, d + 1);
          }
        }
      }
      SchemaType::Const(v) => self.mix(13 ^ Self::val_word(v, self.0)),
      SchemaType::Enum(vals) => {
        self.mix(14 ^ ((vals.len() as u64) << 16));
        vals.iter().for_each(|v| self.mix(Self::val_word(v, self.0)));
      }
      SchemaType::Conditional { if_schema, then_schema, else_schema } => {
        self.mix(15 ^ (u64::from(then_schema.is_some()) << 8) ^ (u64::from(else_schema.is_some()) << 9));
        self.hash_schema(if_schema, d + 1);
        if let Some(t) = then_schema {
          self.hash_schema(t, d + 1);
        }
        if let Some(e) = else_schema {
          self.hash_schema(e, d + 1);
        }
      }
      SchemaType::Ref(name) => self.mix(16 ^ hash_str_with_seed(name, self.0)),
      SchemaType::Defs { defs, root } => {
        self.mix(17 ^ ((defs.len() as u64) << 16));
        for (k, v) in defs {
          self.mix(hash_str_with_seed(k, self.0));
          self.hash_schema(v, d + 1);
        }
        self.hash_schema(root, d + 1);
      }
    }
  }
}

fn schema_fingerprint(schema: &SchemaType) -> (u64, u64) {
  let seed = hash_seed();
  let mut h = SchemaHasher(seed ^ 0x9e37_79b9_7f4a_7c15, seed.wrapping_mul(0xbf58_476d_1ce4_e5b9) ^ 0x94d0_49bb_1331_11eb, MAX_SCHEMA_NODES * 2);
  h.hash_schema(schema, 0);
  (wymix(h.0, h.1), wymix(h.1 ^ 0xa076_1d64_78bd_642f, h.0))
}

#[inline(always)]
fn count_extra_nodes(schema: &SchemaType, remaining: &mut usize, d: usize) -> bool {
  if matches!(schema, SchemaType::Boolean | SchemaType::Integer { .. } | SchemaType::Number { .. } | SchemaType::String { .. } | SchemaType::Const(_) | SchemaType::Enum(_) | SchemaType::Ref(_)) {
    return true;
  }
  count_extra_nodes_slow(schema, remaining, d)
}

fn count_extra_nodes_slow(schema: &SchemaType, remaining: &mut usize, d: usize) -> bool {
  if d >= MAX_SCHEMA_DEPTH {
    return false;
  }
  let take = |rem: &mut usize, n: usize| {
    if n > *rem {
      return false;
    }
    *rem -= n;
    true
  };
  match schema {
    SchemaType::Boolean | SchemaType::Integer { .. } | SchemaType::Number { .. } | SchemaType::String { .. } | SchemaType::Const(_) | SchemaType::Enum(_) | SchemaType::Ref(_) => true,
    SchemaType::Array { items, .. } => take(remaining, 1) && count_extra_nodes(items, remaining, d + 1),
    SchemaType::Optional { inner } => take(remaining, 1) && count_extra_nodes(inner, remaining, d + 1),
    SchemaType::Map { values, .. } => take(remaining, 1) && count_extra_nodes(values, remaining, d + 1),
    SchemaType::Object { fields, additional, .. } => {
      if !take(remaining, fields.len()) {
        return false;
      }
      for f in fields.values() {
        if !count_extra_nodes(&f.schema, remaining, d + 1) {
          return false;
        }
      }
      match additional {
        ObjectAdditional::Closed | ObjectAdditional::Open => true,
        ObjectAdditional::Schema(s) => take(remaining, 1) && count_extra_nodes(s, remaining, d + 1),
      }
    }
    SchemaType::Union { variants } | SchemaType::OneOf { variants } | SchemaType::AllOf { variants } => {
      take(remaining, variants.len()) && variants.iter().all(|v| count_extra_nodes(v, remaining, d + 1))
    }
    SchemaType::Tuple { prefix_items, rest, .. } => {
      if !take(remaining, prefix_items.len()) || !prefix_items.iter().all(|p| count_extra_nodes(p, remaining, d + 1)) {
        return false;
      }
      match rest {
        TupleRest::Closed | TupleRest::Open => true,
        TupleRest::Schema(s) => take(remaining, 1) && count_extra_nodes(s, remaining, d + 1),
      }
    }
    SchemaType::Conditional { if_schema, then_schema, else_schema } => {
      take(remaining, 1)
        && count_extra_nodes(if_schema, remaining, d + 1)
        && then_schema.as_deref().is_none_or(|s| take(remaining, 1) && count_extra_nodes(s, remaining, d + 1))
        && else_schema.as_deref().is_none_or(|s| take(remaining, 1) && count_extra_nodes(s, remaining, d + 1))
    }
    SchemaType::Defs { defs, root } => take(remaining, defs.len()) && defs.values().all(|v| count_extra_nodes(v, remaining, d + 1)) && count_extra_nodes(root, remaining, d + 1),
  }
}

#[inline(always)]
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
    (SchemaType::String { min_len: None, max_len: None, one_of: Some(vals), format: None }, V::String(s)) if vals.len() < ONE_OF_INDEX_THRESHOLD => Some(vals.iter().any(|v| v == s)),
    _ => None,
  }
}

fn fast_eval_obj<K: EvalKind, const HAS_COMPILED: bool>(
  compiled: Option<(&CompiledSchema, u32)>, fields: &std::collections::BTreeMap<String, Field>, min_props: Option<usize>, max_props: Option<usize>, entries: &ConfigObject, d: usize,
  remaining: &mut usize,
) -> Option<K::Out> {
  let slice = entries.as_slice();
  if (!HAS_COMPILED && fields.len() > *remaining) || slice.len() > fields.len() || (!K::RESOLVE && slice.len() < min_props.unwrap_or(0)) || slice.len() > max_props.unwrap_or(usize::MAX) {
    return None;
  }
  if !HAS_COMPILED {
    *remaining -= fields.len();
  }
  let (mut out, mut matched, mut hint, target_cap, depth_ok) = (None::<Vec<(String, ConfigValue)>>, 0usize, 0usize, slice.len().max(fields.len()), d + 1 < MAX_SCHEMA_DEPTH);
  for (fi, (k, f)) in fields.iter().enumerate() {
    let pos = (matched < slice.len()).then(|| if slice.get(hint).is_some_and(|(ek, _)| ek == k) { Some(hint) } else { entries.pos(k) }.inspect(|&i| hint = i + 1)).flatten();
    if let Some(i) = pos {
      matched += 1;
      if !depth_ok {
        return None;
      }
      let v = &slice[i].1;
      if let Some(ok) = fast_validate_leaf(&f.schema, v) {
        if !ok || (!HAS_COMPILED && matches!(f.schema, SchemaType::Optional { .. }) && !count_extra_nodes(&f.schema, remaining, d + 1)) {
          return None;
        }
      } else if K::RESOLVE {
        if let (SchemaType::Object { fields: cf, additional: ObjectAdditional::Closed, min_properties: cmin, max_properties: cmax, dependent_required: cdep }, ConfigValue::Object(ce)) = (&f.schema, v)
          && cdep.is_empty()
        {
          if let Some(u) = fast_eval_obj::<Resolve, false>(None, cf, *cmin, *cmax, ce, d + 1, remaining)? {
            set_resolved_entry(&mut out, entries, target_cap, i, u);
          }
        } else if (!HAS_COMPILED && !count_extra_nodes(&f.schema, remaining, d + 1)) || !fast_validate_no_defs(&f.schema, v, d + 1) {
          return None;
        }
      } else if !HAS_COMPILED {
        if let (SchemaType::Object { fields: cf, additional: ObjectAdditional::Closed, min_properties: cmin, max_properties: cmax, dependent_required: cdep }, ConfigValue::Object(ce)) = (&f.schema, v)
          && cdep.is_empty()
        {
          fast_eval_obj::<Validate, false>(None, cf, *cmin, *cmax, ce, d + 1, remaining)?;
        } else if !count_extra_nodes(&f.schema, remaining, d + 1) || !fast_validate_live(None, &f.schema, v, d + 1) {
          return None;
        }
      } else {
        let child = compiled.and_then(|(c, n)| match c.nodes[n as usize] {
          CompiledNode::Object(oid) if (c.objects[oid as usize].fields.1 - c.objects[oid as usize].fields.0) as usize == fields.len() => Some((c, c.obj_fields(&c.objects[oid as usize])[fi].1)),
          _ => None,
        });
        if !fast_validate_live(child, &f.schema, v, d + 1) {
          return None;
        }
      }
    } else if K::RESOLVE
      && let Some(def) = &f.default
    {
      if !depth_ok || fast_validate_leaf(&f.schema, def) != Some(true) || (!HAS_COMPILED && matches!(f.schema, SchemaType::Optional { .. }) && !count_extra_nodes(&f.schema, remaining, d + 1)) {
        return None;
      }
      clone_entries(&mut out, entries, target_cap).push((k.clone(), def.clone()));
    } else if f.required || (!HAS_COMPILED && !count_extra_nodes(&f.schema, remaining, d + 1)) {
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

fn fast_validate_no_defs(schema: &SchemaType, value: &ConfigValue, d: usize) -> bool {
  if d + 1 >= MAX_SCHEMA_DEPTH {
    return false;
  }
  match (schema, value) {
    (SchemaType::Optional { inner }, v) => fast_validate_leaf(inner, v) == Some(true),
    (SchemaType::Array { items, min_items, max_items, unique_items: false }, ConfigValue::Array(arr)) if arr.len() < 16 => {
      arr.len() >= min_items.unwrap_or(0) && arr.len() <= max_items.unwrap_or(usize::MAX) && arr.iter().all(|it| fast_validate_leaf(items, it) == Some(true))
    }
    (SchemaType::Map { values, min_properties, max_properties }, ConfigValue::Object(entries)) if entries.len() < 16 => {
      entries.len() >= min_properties.unwrap_or(0) && entries.len() <= max_properties.unwrap_or(usize::MAX) && entries.iter().all(|(_, v)| fast_validate_leaf(values, v) == Some(true))
    }
    _ => false,
  }
}

fn fast_validate_live(compiled: Option<(&CompiledSchema, u32)>, schema: &SchemaType, value: &ConfigValue, d: usize) -> bool {
  if d >= MAX_SCHEMA_DEPTH {
    return false;
  }
  if let Some(ok) = fast_validate_leaf(schema, value) {
    return ok;
  }
  use ConfigValue as V;
  match (schema, value) {
    (SchemaType::String { min_len, max_len, one_of: Some(vals), format }, V::String(s)) => {
      if (min_len.is_some() || max_len.is_some() || format.is_some()) && check_str::<Silent>(s, min_len.unwrap_or(0), max_len.unwrap_or(usize::MAX), *format).is_err() {
        return false;
      }
      if vals.len() < ONE_OF_INDEX_THRESHOLD {
        vals.iter().any(|v| v == s)
      } else if let Some((c, n)) = compiled
        && let CompiledNode::StringOneOf(oi) = c.nodes[n as usize]
      {
        match &c.one_ofs[oi as usize].4 {
          (_, seed, Some(t)) => t.get_hashed(hash_str_with_seed(s, *seed), |i| vals.get(i).is_some_and(|v| v == s)).is_some(),
          _ => vals.iter().any(|v| v == s),
        }
      } else {
        false
      }
    }
    (SchemaType::Optional { inner }, v) => fast_validate_live(
      compiled.and_then(|(c, n)| match c.nodes[n as usize] {
        CompiledNode::Optional(ch) => Some((c, ch)),
        _ => None,
      }),
      inner,
      v,
      d + 1,
    ),
    (SchemaType::Union { variants }, V::Object(entries)) => {
      let Some((c, n)) = compiled else { return false };
      let CompiledNode::Union(uid) = c.nodes[n as usize] else { return false };
      let (vspan, _, _, Some((field_sp, hash, set))) = &c.unions[uid as usize] else { return false };
      let Some(tag_s) = entries.get_hashed(slice_str(&c.strings, *field_sp), *hash).and_then(V::as_str) else { return false };
      let Some(idx) = find_str_set(set, c.strings.as_bytes(), &c.str_spans, tag_s) else { return false };
      variants.get(idx).is_some_and(|v| fast_validate_live(c.variant_slice(*vspan).get(idx).map(|&vn| (c, vn)), v, value, d + 1))
    }
    (SchemaType::Array { items, min_items, max_items, unique_items: false }, V::Array(arr)) if arr.len() < 16 => {
      if arr.len() < min_items.unwrap_or(0) || arr.len() > max_items.unwrap_or(usize::MAX) {
        return false;
      }
      let item = compiled.and_then(|(c, n)| match c.nodes[n as usize] {
        CompiledNode::Array(op) => match c.ops[op as usize] {
          SeqOp::Array(ch, ..) => Some((c, ch)),
          _ => None,
        },
        _ => None,
      });
      arr.iter().all(|it| fast_validate_live(item, items, it, d + 1))
    }
    (SchemaType::Map { values, min_properties, max_properties }, V::Object(entries)) if entries.len() < 16 => {
      entries.len() >= min_properties.unwrap_or(0) && entries.len() <= max_properties.unwrap_or(usize::MAX) && entries.iter().all(|(_, v)| fast_validate_live(None, values, v, d + 1))
    }
    (SchemaType::Object { fields, additional: ObjectAdditional::Closed, min_properties, max_properties, dependent_required }, V::Object(entries)) if dependent_required.is_empty() => {
      let mut dummy = MAX_SCHEMA_NODES;
      fast_eval_obj::<Validate, true>(compiled, fields, *min_properties, *max_properties, entries, d, &mut dummy).is_some()
    }
    (SchemaType::Ref(_) | SchemaType::Defs { .. }, _) => false,
    _ => false,
  }
}

#[inline]
fn fast_resolve_union(c: &CompiledSchema, variants: &[SchemaType], value: &ConfigValue, entries: &ConfigObject) -> Option<ConfigValue> {
  let CompiledNode::Union(uid) = c.nodes[0] else { return None };
  let (vspan, _, _, Some((field_sp, hash, set))) = &c.unions[uid as usize] else { return None };
  if variants.len() != (vspan.1 - vspan.0) as usize {
    return None;
  }
  let tag_name = slice_str(&c.strings, *field_sp);
  let tag_pos = entries.pos_hashed(tag_name, *hash)?;
  let tag_s = entries.as_slice()[tag_pos].1.as_str()?;
  let idx = find_str_set(set, c.strings.as_bytes(), &c.str_spans, tag_s)?;
  let SchemaType::Object { fields, additional: ObjectAdditional::Closed, min_properties, max_properties, dependent_required } = variants.get(idx)? else { return None };
  if !dependent_required.is_empty() {
    return None;
  }
  let resolved = if entries.len() == 2 && fields.len() == 2 && 2 >= min_properties.unwrap_or(0) && 2 <= max_properties.unwrap_or(usize::MAX) {
    let mut it = fields.iter();
    let (k0, f0) = it.next()?;
    let (k1, f1) = it.next()?;
    let (tag_f, other_k, other_f) = if k0 == tag_name {
      (f0, k1, f1)
    } else if k1 == tag_name {
      (f1, k0, f0)
    } else {
      return None;
    };
    if fast_validate_leaf(&tag_f.schema, &entries.as_slice()[tag_pos].1) != Some(true) {
      return None;
    }
    let (ok, ov) = &entries.as_slice()[1 - tag_pos];
    if ok != other_k || fast_validate_leaf(&other_f.schema, ov) != Some(true) {
      return None;
    }
    None
  } else {
    let mut dummy = MAX_SCHEMA_NODES;
    fast_eval_obj::<Resolve, true>(None, fields, *min_properties, *max_properties, entries, 1, &mut dummy)?
  };
  if (resolved.is_some() || variants.len() <= 16)
    && !variants[..idx].iter().all(|v| matches!(v, SchemaType::Object { fields, .. } if fields.get(tag_name).and_then(extract_string_tag).is_some_and(|t| t != tag_s)))
  {
    return None;
  }
  Some(resolved.unwrap_or_else(|| value.clone()))
}

type CompiledCacheEntry = (usize, (u64, u64), CompiledSchema);

struct CompiledCache {
  slots: [Option<CompiledCacheEntry>; COMPILED_CACHE_SLOTS],
  next: usize,
}

impl CompiledCache {
  const fn new() -> Self {
    Self { slots: [const { None }; COMPILED_CACHE_SLOTS], next: 0 }
  }
  #[inline(always)]
  fn find_slot(&mut self, ptr: usize) -> bool {
    if matches!(&self.slots[0], Some(e) if e.0 == ptr) {
      return true;
    }
    let Some(i) = self.slots[1..].iter().position(|s| matches!(s, Some(e) if e.0 == ptr)) else { return false };
    self.slots.swap(0, i + 1);
    true
  }
  #[inline]
  fn get_or_compile(&mut self, schema: &SchemaType, ptr: usize, has_slot: bool) -> &CompiledSchema {
    let fp = schema_fingerprint(schema);
    if has_slot {
      if matches!(&self.slots[0], Some(e) if e.1 != fp) {
        self.slots[0] = Some((ptr, fp, CompiledSchema::compile_from(schema)));
      }
    } else {
      let slot = self.slots.iter().position(Option::is_none).unwrap_or_else(|| {
        let s = self.next;
        self.next = (s + 1) & (COMPILED_CACHE_SLOTS - 1);
        s
      });
      self.slots[slot] = Some((ptr, fp, CompiledSchema::compile_from(schema)));
      if slot != 0 {
        self.slots.swap(0, slot);
      }
    }
    &self.slots[0].get_or_insert_with(|| (ptr, fp, CompiledSchema::compile_from(schema))).2
  }
}

fn with_compiled<T>(schema: &SchemaType, fast: impl FnOnce(&CompiledSchema) -> Option<T>, run: impl Fn(&CompiledSchema) -> T) -> T {
  let ptr = (schema as *const SchemaType) as usize;
  if let Ok(Some(res)) = COMPILED_CACHE.try_with(|cell| {
    let mut cache = cell.try_borrow_mut().ok()?;
    let has = cache.find_slot(ptr);
    let compiled = cache.get_or_compile(schema, ptr, has);
    Some(fast(compiled).unwrap_or_else(|| run(compiled)))
  }) {
    return res;
  }
  run(&CompiledSchema::compile_from(schema))
}

thread_local! {
  static COMPILED_CACHE: RefCell<CompiledCache> = const { RefCell::new(CompiledCache::new()) };
}

impl SchemaType {
  pub fn compile(&self) -> CompiledSchema {
    CompiledSchema::compile_from(self)
  }
  pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> {
    if let (Self::Object { fields, additional: ObjectAdditional::Closed, min_properties, max_properties, dependent_required }, ConfigValue::Object(entries)) = (self, value)
      && dependent_required.is_empty()
      && fields.len() >= 2
    {
      let mut remaining = MAX_SCHEMA_NODES - 1;
      if fast_eval_obj::<Validate, false>(None, fields, *min_properties, *max_properties, entries, 0, &mut remaining).is_some() {
        return Ok(());
      }
    }
    with_compiled(self, |c| (!matches!(c.nodes[0], CompiledNode::NodeLimitExceeded) && fast_validate_live(Some((c, 0)), self, value, 0)).then_some(Ok(())), |c| c.validate(value))
  }
  pub fn resolve(&self, value: &ConfigValue) -> Result<ConfigValue, SchemaError> {
    if let (Self::Object { fields, additional: ObjectAdditional::Closed, min_properties, max_properties, dependent_required }, ConfigValue::Object(entries)) = (self, value)
      && dependent_required.is_empty()
      && fields.len() >= 2
    {
      let mut remaining = MAX_SCHEMA_NODES - 1;
      if let Some(resolved) = fast_eval_obj::<Resolve, false>(None, fields, *min_properties, *max_properties, entries, 0, &mut remaining) {
        return Ok(resolved.unwrap_or_else(|| value.clone()));
      }
    }
    with_compiled(
      self,
      |c| match (self, value) {
        (Self::String { .. }, _) => fast_validate_live(Some((c, 0)), self, value, 0).then(|| Ok(value.clone())),
        (Self::Union { variants }, ConfigValue::Object(entries)) => fast_resolve_union(c, variants, value, entries).map(Ok),
        _ => None,
      },
      |c| c.resolve(value),
    )
  }
}
