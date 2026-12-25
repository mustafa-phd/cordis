use crate::format::check_format;
use crate::schema::{Field, MAX_SCHEMA_DEPTH, SchemaType, StringFormat, TupleRest};
use crate::value::{ConfigObject, ConfigValue, I64_MIN_F64, SlotTable, cmp_i64_f64, deep_equal, hash_config_value, hash_seed, hash_str, hash_str_with_seed, key_fp, swar_match_mask};
use serde::{Deserialize, Serialize};
use std::{
  borrow::Cow,
  cmp::Ordering,
  collections::BTreeMap,
  fmt::{self, Write as _},
};

const MAX_UNION_REASONS: usize = 8;
const ONE_OF_INDEX_THRESHOLD: usize = 8;
const TAG_HASH_THRESHOLD: usize = 8;
const OBJECT_FIELD_HASH_THRESHOLD: usize = 8;
const UNIQUE_LINEAR_THRESHOLD: usize = 8;
const INLINE_MASKS: usize = 16;
const NO_UNIQUE: u32 = u32::MAX;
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

#[cold]
#[inline(never)]
fn depth_err() -> String {
  format!("schema validation nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})")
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
    let mut path = String::from("$");
    for s in self.rev_segs.iter().rev() {
      let _ = match s {
        Seg::Field(k) => write!(path, ".{k}"),
        Seg::OwnedField(k) => write!(path, ".{k}"),
        Seg::Index(i) => write!(path, "[{i}]"),
      };
    }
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
  #[inline(always)]
  fn err_plain(msg: impl FnOnce() -> String) -> Self::Err {
    Self::err_raw(|| RawError::boxed(msg()))
  }
  #[inline(always)]
  fn err_at(seg: Seg<'a>, msg: impl FnOnce() -> String) -> Self::Err {
    Self::err_raw(|| RawError::at(seg, msg()))
  }
  #[inline(always)]
  fn err_union(kind: &'static str, reasons: Vec<(String, String)>, total: usize) -> Self::Err {
    Self::err_raw(|| Box::new(RawError { rev_segs: Vec::new(), msg: ErrorMsg::Union { kind, reasons, total } }))
  }
}
struct Detailed;
impl<'a> EvalMode<'a> for Detailed {
  type Err = Box<RawError<'a>>;
  const SILENT: bool = false;
  #[inline(always)]
  fn err_raw(raw: impl FnOnce() -> Box<RawError<'a>>) -> Self::Err {
    raw()
  }
  #[inline(always)]
  fn push_seg(mut err: Self::Err, seg: Seg<'a>) -> Self::Err {
    err.rev_segs.push(seg);
    err
  }
}
struct Silent;
impl<'a> EvalMode<'a> for Silent {
  type Err = ();
  const SILENT: bool = true;
  #[inline(always)]
  fn err_raw(_: impl FnOnce() -> Box<RawError<'a>>) {}
  #[inline(always)]
  fn push_seg(_: (), _: Seg<'a>) {}
}

trait FieldBitSet {
  fn set(&mut self, i: usize);
  fn first_unset<const EXCL_DEF: bool>(&self, obj: &CompiledObject) -> Option<usize>;
  fn for_each_unset_def<E>(&self, obj: &CompiledObject, f: impl FnMut(usize) -> Result<(), E>) -> Result<(), E>;
}
struct InlineBits(u64);
impl FieldBitSet for InlineBits {
  #[inline(always)]
  fn set(&mut self, i: usize) {
    self.0 |= 1u64 << i;
  }
  #[inline(always)]
  fn first_unset<const EXCL_DEF: bool>(&self, obj: &CompiledObject) -> Option<usize> {
    let m = (if EXCL_DEF { obj.req_inline & !obj.def_inline } else { obj.req_inline }) & !self.0;
    (m != 0).then(|| m.trailing_zeros() as usize)
  }
  #[inline(always)]
  fn for_each_unset_def<E>(&self, obj: &CompiledObject, mut f: impl FnMut(usize) -> Result<(), E>) -> Result<(), E> {
    let mut rem = obj.def_inline & !self.0;
    while rem != 0 {
      f(rem.trailing_zeros() as usize)?;
      rem &= rem - 1;
    }
    Ok(())
  }
}
struct InlineBits256([u64; 4]);
impl FieldBitSet for InlineBits256 {
  #[inline(always)]
  fn set(&mut self, i: usize) {
    self.0[i >> 6] |= 1u64 << (i & 63);
  }
  #[inline(always)]
  fn first_unset<const EXCL_DEF: bool>(&self, obj: &CompiledObject) -> Option<usize> {
    let w = obj.wide_masks.as_ref()?;
    w.0.iter().zip(&w.1).zip(&self.0).enumerate().find_map(|(wi, ((&r, &d), &s))| {
      let m = (if EXCL_DEF { r & !d } else { r }) & !s;
      (m != 0).then(|| (wi << 6) + m.trailing_zeros() as usize)
    })
  }
  #[inline(always)]
  fn for_each_unset_def<E>(&self, obj: &CompiledObject, mut f: impl FnMut(usize) -> Result<(), E>) -> Result<(), E> {
    let Some(w) = &obj.wide_masks else { return Ok(()) };
    for (wi, (&d, &s)) in w.1.iter().zip(&self.0).enumerate() {
      let mut rem = d & !s;
      while rem != 0 {
        f((wi << 6) + rem.trailing_zeros() as usize)?;
        rem &= rem - 1;
      }
    }
    Ok(())
  }
}
struct WideBits(Vec<u64>);
impl FieldBitSet for WideBits {
  #[inline(always)]
  fn set(&mut self, i: usize) {
    self.0[i >> 6] |= 1u64 << (i & 63);
  }
  #[inline(always)]
  fn first_unset<const EXCL_DEF: bool>(&self, obj: &CompiledObject) -> Option<usize> {
    let w = obj.wide_masks.as_ref()?;
    w.0.iter().zip(&w.1).zip(&self.0).enumerate().find_map(|(wi, ((&r, &d), &s))| {
      let m = (if EXCL_DEF { r & !d } else { r }) & !s;
      (m != 0).then(|| (wi << 6) + m.trailing_zeros() as usize)
    })
  }
  #[inline(always)]
  fn for_each_unset_def<E>(&self, obj: &CompiledObject, mut f: impl FnMut(usize) -> Result<(), E>) -> Result<(), E> {
    let Some(w) = &obj.wide_masks else { return Ok(()) };
    for (wi, (&d, &s)) in w.1.iter().zip(&self.0).enumerate() {
      let mut rem = d & !s;
      while rem != 0 {
        f((wi << 6) + rem.trailing_zeros() as usize)?;
        rem &= rem - 1;
      }
    }
    Ok(())
  }
}

// ---------- Value Kind & Primitive Checkers ----------

#[inline(always)]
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
#[inline(always)]
fn val_bit(v: &ConfigValue) -> u8 {
  1u8 << val_kind_idx(v)
}

#[inline(always)]
fn fold_i64_bounds(min: Option<i64>, max: Option<i64>, excl_min: Option<i64>, excl_max: Option<i64>) -> (i64, i64) {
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
#[inline(always)]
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

#[inline(always)]
fn check_i64_ok(val: &ConfigValue, min: i64, max: i64) -> bool {
  match *val {
    ConfigValue::Int(i) => i >= min && i <= max,
    ConfigValue::Float(f) => f.is_finite() && (I64_MIN_F64..-I64_MIN_F64).contains(&f) && (f as i64) as f64 == f && (f as i64) >= min && (f as i64) <= max,
    _ => false,
  }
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
  let (chunks, rem) = arr.as_chunks::<8>();
  if min == 0 {
    let hi = max as u64;
    let ok = |v: &ConfigValue| matches!(*v, ConfigValue::Int(n) if (n as u64) <= hi);
    return chunks.iter().all(|c| ok(&c[0]) & ok(&c[1]) & ok(&c[2]) & ok(&c[3]) & ok(&c[4]) & ok(&c[5]) & ok(&c[6]) & ok(&c[7])) && rem.iter().all(ok);
  }
  let (lo, span) = (min as u64, (max as u64).wrapping_sub(min as u64));
  let ok = |v: &ConfigValue| matches!(*v, ConfigValue::Int(n) if (n as u64).wrapping_sub(lo) <= span);
  chunks.iter().all(|c| ok(&c[0]) & ok(&c[1]) & ok(&c[2]) & ok(&c[3]) & ok(&c[4]) & ok(&c[5]) & ok(&c[6]) & ok(&c[7])) && rem.iter().all(ok)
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

#[inline(always)]
fn validate_int_slice<'a, M: EvalMode<'a>>(arr: &'a [ConfigValue], min: i64, max: i64, base_idx: usize) -> Result<(), M::Err> {
  if min <= max && all_ints_in_range(arr, min, max) {
    return Ok(());
  }
  validate_int_slice_slow::<M>(arr, min, max, base_idx)
}

#[inline(always)]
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
    ConfigValue::Float(f) => f.is_finite() && ((flags & NUM_INTEGER) == 0 || ((I64_MIN_F64..-I64_MIN_F64).contains(&f) && (f as i64) as f64 == f)) && check_f(f),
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

#[inline(always)]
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

#[inline(always)]
fn check_arr_len<'a, M: EvalMode<'a>>(len: usize, min: usize, max: usize) -> Result<(), M::Err> {
  if len < min {
    return Err(M::err_plain(|| format!("fewer than {min} items")));
  }
  if len > max {
    return Err(M::err_plain(|| format!("more than {max} items")));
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
  #[inline(always)]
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

fn detect_tag(variants: &[SchemaType]) -> Option<(&str, u64, Vec<&str>, Option<SlotTable>)> {
  let SchemaType::Object { fields: first, .. } = (variants.len() >= 2).then(|| variants.first()).flatten()? else { return None };
  let seed = hash_seed();
  'cand: for (k, f) in first {
    if extract_string_tag(f).is_none() {
      continue;
    }
    let mut table = (variants.len() > TAG_HASH_THRESHOLD).then(|| SlotTable::with_capacity(variants.len()));
    let mut tags = Vec::with_capacity(variants.len());
    for var in variants {
      let SchemaType::Object { fields, .. } = var else { return None };
      let Some(tag) = fields.get(k).and_then(extract_string_tag) else { continue 'cand };
      match &mut table {
        Some(t) => {
          let h = hash_str_with_seed(tag, seed);
          match t.lookup_or_empty(h, |i| tags[i] == tag) {
            Ok(_) => continue 'cand,
            Err(pos) => t.set_slot(pos, h, tags.len()),
          }
        }
        None if tags.contains(&tag) => continue 'cand,
        None => {}
      }
      tags.push(tag);
    }
    return Some((k.as_str(), hash_str_with_seed(k, seed), tags, table));
  }
  None
}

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

#[inline(always)]
fn eq_span(bytes: &[u8], (start, len): Span, key: &[u8]) -> bool {
  len as usize == key.len() && bytes.get(start as usize..start as usize + key.len()) == Some(key)
}
#[inline(always)]
fn slice_str(strings: &str, (start, len): Span) -> &str {
  &strings[start as usize..(start + len) as usize]
}

#[derive(Debug, Clone)]
struct CompiledStrSet {
  spans: Span,
  table: Option<SlotTable>,
}
impl CompiledStrSet {
  #[inline(always)]
  fn find(&self, bytes: &[u8], spans: &[Span], key: &str) -> Option<usize> {
    let (kb, base) = (key.as_bytes(), self.spans.0 as usize);
    match &self.table {
      None => spans[base..base + self.spans.1 as usize].iter().position(|&sp| eq_span(bytes, sp, kb)),
      Some(t) => t.get_hashed(hash_str(key), |i| spans.get(base + i).is_some_and(|&sp| eq_span(bytes, sp, kb))),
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
#[derive(Debug, Clone)]
struct CompiledObject {
  fields: Span,
  strict: bool,
  small_fps: u64,
  lookup: Option<SlotTable>,
  req_inline: u64,
  def_inline: u64,
  wide_masks: Option<Box<(Vec<u64>, Vec<u64>)>>,
}
impl CompiledObject {
  #[inline(always)]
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
      Some(t) => t.get_hashed(hash_str(key), |i| eq_span(bytes, fields[i].name, kb)),
    }
  }
}

#[derive(Debug, Clone, Copy)]
enum CompiledNode {
  Boolean,
  Number { min: f64, max: f64, flags: u8 },
  Integer { min: i64, max: i64 },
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
  DepthExceeded,
}
impl CompiledNode {
  fn name(self) -> &'static str {
    match self {
      Self::Boolean => "boolean",
      Self::Number { .. } | Self::Integer { .. } => "number",
      Self::String { .. } | Self::StringConst(_) | Self::StringOneOf(_) => "string",
      Self::Array { .. } | Self::ArrayEx(_) | Self::Tuple(_) => "array",
      Self::Object(_) => "object",
      Self::Union(_) => "union",
      Self::OneOf(_) => "oneOf",
      Self::AllOf(_) => "allOf",
      Self::Optional(_) => "optional",
      Self::Map(_) => "map",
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
  #[inline(always)]
  fn push_str(&mut self, s: &str) -> Span {
    let start = self.strings.len() as u32;
    self.strings.push_str(s);
    (start, s.len() as u32)
  }
  #[inline(always)]
  fn obj_fields(&self, obj: &CompiledObject) -> &[CompiledField] {
    &self.fields[obj.fields.0 as usize..(obj.fields.0 + obj.fields.1) as usize]
  }
  #[inline(always)]
  fn variant_slice(&self, (start, len): Span) -> &[u32] {
    &self.variants[start as usize..(start + len) as usize]
  }
  fn push_str_set<'a>(&mut self, vals: impl IntoIterator<Item = &'a str>, table: Option<SlotTable>) -> CompiledStrSet {
    let start = self.str_spans.len() as u32;
    for v in vals {
      let span = self.push_str(v);
      self.str_spans.push(span);
    }
    CompiledStrSet { spans: (start, self.str_spans.len() as u32 - start), table }
  }
  fn compile_from(schema: &SchemaType) -> Self {
    let mut compiled = Self { nodes: Vec::with_capacity(32), has_defaults: Vec::with_capacity(32), fields: Vec::with_capacity(16), strings: String::with_capacity(128), ..Self::default() };
    compiled.compile_node(schema, 0);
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
      SchemaType::Number { min, max, integer, exclusive_min, exclusive_max } => {
        let (min, max, flags) = fold_f64_bounds(*min, *max, *integer, *exclusive_min, *exclusive_max);
        (CompiledNode::Number { min, max, flags }, false)
      }
      SchemaType::Integer { min, max, exclusive_min, exclusive_max } => {
        let (min, max) = fold_i64_bounds(*min, *max, *exclusive_min, *exclusive_max);
        (CompiledNode::Integer { min, max }, false)
      }
      SchemaType::String { min_len, max_len, one_of: None, format } => (CompiledNode::String { min_len: min_len.unwrap_or(0), max_len: max_len.unwrap_or(usize::MAX), format: *format }, false),
      SchemaType::String { min_len, max_len, one_of: Some(vals), format } => {
        if min_len.is_none() && max_len.is_none() && format.is_none() && vals.len() == 1 {
          (CompiledNode::StringConst(self.push_str(&vals[0])), false)
        } else {
          let seed = hash_seed();
          let table = (vals.len() >= ONE_OF_INDEX_THRESHOLD).then(|| SlotTable::build(vals.len(), |i| hash_str_with_seed(&vals[i], seed)));
          let set = self.push_str_set(vals.iter().map(String::as_str), table);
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
      SchemaType::Map { values } => {
        let (c, hd) = self.compile_node(values, depth + 1);
        (CompiledNode::Map(c), hd)
      }
      SchemaType::Object { fields, strict } => {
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
        let fs = &self.fields[fields_start..fields_start + fields_len];
        let (small_fps, lookup) = if fs.len() > OBJECT_FIELD_HASH_THRESHOLD {
          let seed = hash_seed();
          (0u64, Some(SlotTable::build(fs.len(), |i| hash_str_with_seed(slice_str(&self.strings, fs[i].name), seed))))
        } else {
          let mut fps = 0u64;
          for (i, cf) in fs.iter().enumerate() {
            fps |= u64::from(key_fp(slice_str(&self.strings, cf.name).as_bytes())) << (i << 3);
          }
          (fps, None)
        };
        self.objects.push(CompiledObject { fields: (fields_start as u32, fields_len as u32), strict: *strict, small_fps, lookup, req_inline, def_inline, wide_masks: wide });
        (CompiledNode::Object(self.objects.len() as u32 - 1), any_def)
      }
      SchemaType::Union { variants } | SchemaType::OneOf { variants } => {
        let (all_mask, mut unique_by_kind, masks) = Masks::from_variants(variants);
        let tag = detect_tag(variants).map(|(field, hash, tags, table)| CompiledTag { field: self.push_str(field), hash, set: self.push_str_set(tags, table) });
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
      if let Ok(resolved) = self.resolve_node::<Silent>(node, &self.defaults[di].value, start_d) {
        if let Cow::Owned(v) = resolved {
          self.defaults[di].value = v;
        }
        self.defaults[di].pre_resolved = true;
      }
    }
  }

  #[inline(always)]
  fn probe_union<T, const EXCLUSIVE: bool>(&self, u: &CompiledUnion, v: &ConfigValue, d: usize, mut try_match: impl FnMut(u32) -> Option<T>, mut try_second: impl FnMut(u32) -> bool) -> UnionProbe<T> {
    let (kidx, vbit, at_limit) = (val_kind_idx(v), val_bit(v), d + 1 >= MAX_SCHEMA_DEPTH);
    if !at_limit && (u.all_mask & vbit) == 0 {
      return UnionProbe::None;
    }
    let variants = self.variant_slice(u.variants);
    if let (Some(t), ConfigValue::Object(entries)) = (&u.tag, v) {
      let matched = entries
        .pos_hashed(slice_str(&self.strings, t.field), t.hash)
        .and_then(|i| entries[i].1.as_str())
        .and_then(|s| t.set.find(self.strings.as_bytes(), &self.str_spans, s))
        .and_then(|idx| try_match(variants[idx]));
      return matched.map_or(UnionProbe::None, UnionProbe::Matched);
    }
    if !at_limit && u.unique_by_kind[kidx] != NO_UNIQUE {
      return try_match(u.unique_by_kind[kidx]).map_or(UnionProbe::None, UnionProbe::Matched);
    }
    let mut matched_one: Option<T> = None;
    for (idx, &var_id) in variants.iter().enumerate() {
      if !at_limit && (u.masks.get(idx) & vbit) == 0 {
        continue;
      }
      if matched_one.is_none() {
        if let Some(m) = try_match(var_id) {
          if !EXCLUSIVE {
            return UnionProbe::Matched(m);
          }
          matched_one = Some(m);
        }
      } else if try_second(var_id) {
        return UnionProbe::Ambiguous;
      }
    }
    matched_one.map_or(UnionProbe::None, UnionProbe::Matched)
  }

  #[cold]
  fn collect_union_reasons<'a>(&'a self, u: &'a CompiledUnion, v: &'a ConfigValue, d: usize, mut eval_err: impl FnMut(u32) -> Option<Box<RawError<'a>>>) -> Vec<(String, String)> {
    let (vbit, at_limit, variants) = (val_bit(v), d + 1 >= MAX_SCHEMA_DEPTH, self.variant_slice(u.variants));
    let mut reasons = Vec::with_capacity(variants.len().min(MAX_UNION_REASONS));
    for (idx, &var_id) in variants.iter().take(MAX_UNION_REASONS).enumerate() {
      if !at_limit && (u.masks.get(idx) & vbit) == 0 {
        let (mut leaf, mut ld) = (var_id, d + 1);
        while let CompiledNode::Optional(inner) = self.nodes[leaf as usize]
          && ld < MAX_SCHEMA_DEPTH
        {
          (leaf, ld) = (inner, ld + 1);
        }
        reasons.push(("$".into(), format!("expected {}, got {}", self.nodes[leaf as usize].name(), v.kind())));
      } else if let Some(raw) = eval_err(var_id) {
        let e = raw.into_schema_error();
        reasons.push((e.path, e.message));
      }
    }
    reasons
  }

  #[inline(always)]
  fn eval_union<'a, M: EvalMode<'a>, T, const EXCLUSIVE: bool>(
    &'a self, u: &'a CompiledUnion, v: &'a ConfigValue, d: usize, try_match: impl FnMut(u32) -> Option<T>, try_second: impl FnMut(u32) -> bool, eval_err: impl FnMut(u32) -> Option<Box<RawError<'a>>>,
  ) -> Result<T, M::Err> {
    match self.probe_union::<T, EXCLUSIVE>(u, v, d, try_match, try_second) {
      UnionProbe::Matched(m) => Ok(m),
      UnionProbe::Ambiguous => Err(M::err_plain(|| format!("value matched more than one oneOf variant for a {}", v.kind()))),
      UnionProbe::None if M::SILENT => Err(M::err_plain(String::new)),
      UnionProbe::None => Err(M::err_union(v.kind(), self.collect_union_reasons(u, v, d, eval_err), u.variants.1 as usize)),
    }
  }

  #[inline(always)]
  fn validate_leaf_inline<'a, M: EvalMode<'a>>(&'a self, node: CompiledNode, val: &'a ConfigValue) -> Option<Result<(), M::Err>> {
    use ConfigValue as V;
    match (node, val) {
      (CompiledNode::DepthExceeded, _) => Some(Err(M::err_plain(depth_err))),
      (CompiledNode::Boolean, V::Bool(_)) | (CompiledNode::Optional(_), V::Null) => Some(Ok(())),
      (CompiledNode::Integer { min, max }, V::Int(_) | V::Float(_)) => Some(check_i64_ok(val, min, max).then_some(()).ok_or_else(|| M::err_raw(|| check_i64_err(val, min, max)))),
      (CompiledNode::Number { min, max, flags }, V::Int(_) | V::Float(_)) => Some(check_f64_ok(val, min, max, flags).then_some(()).ok_or_else(|| M::err_raw(|| check_f64_err(val, min, max, flags)))),
      (CompiledNode::String { min_len, max_len, format }, V::String(s)) => Some(check_str::<M>(s, min_len, max_len, format)),
      (CompiledNode::StringConst(sp), V::String(s)) => {
        if eq_span(self.strings.as_bytes(), sp, s.as_bytes()) {
          Some(Ok(()))
        } else {
          Some(Err(M::err_plain(|| format!("value must be one of [{:?}]", slice_str(&self.strings, sp)))))
        }
      }
      _ => None,
    }
  }
  #[inline(always)]
  fn validate_object<'a, M: EvalMode<'a>>(&'a self, obj: &'a CompiledObject, entries: &'a ConfigObject, d: usize) -> Result<(), M::Err> {
    let fields = self.obj_fields(obj);
    if fields.len() <= 64 {
      self.validate_object_with::<M, _>(obj, fields, entries, d, InlineBits(0))
    } else if fields.len() <= 256 {
      self.validate_object_with::<M, _>(obj, fields, entries, d, InlineBits256([0u64; 4]))
    } else {
      self.validate_object_with::<M, _>(obj, fields, entries, d, WideBits(vec![0u64; fields.len().div_ceil(64)]))
    }
  }
  fn validate_object_with<'a, M: EvalMode<'a>, B: FieldBitSet>(&'a self, obj: &'a CompiledObject, fields: &[CompiledField], entries: &'a ConfigObject, d: usize, mut seen: B) -> Result<(), M::Err> {
    if M::SILENT && obj.strict && entries.len() > fields.len() {
      return Err(M::err_plain(String::new));
    }
    let (bytes, mut first_unknown, mut cursor, child_depth) = (self.strings.as_bytes(), None::<&'a str>, 0usize, d + 1);
    let depth_ok = child_depth < MAX_SCHEMA_DEPTH;
    for (k, v) in entries.as_slice() {
      let fi = if cursor < fields.len() && eq_span(bytes, fields[cursor].name, k.as_bytes()) {
        let idx = cursor;
        cursor += 1;
        idx
      } else if let Some(idx) = obj.find_field(bytes, fields, k) {
        cursor = if idx < cursor { usize::MAX } else { idx + 1 };
        idx
      } else {
        if obj.strict {
          if M::SILENT {
            return Err(M::err_plain(String::new));
          }
          first_unknown.get_or_insert(k.as_str());
        }
        continue;
      };
      seen.set(fi);
      let f = fields[fi];
      let res = if depth_ok {
        match self.validate_leaf_inline::<M>(self.nodes[f.node as usize], v) {
          Some(r) => r,
          None => self.validate_node::<M>(f.node, v, child_depth),
        }
      } else {
        Err(M::err_plain(depth_err))
      };
      if let Err(e) = res {
        return Err(M::push_seg(e, Seg::Field(slice_str(&self.strings, f.name))));
      }
    }
    if let Some(fi) = seen.first_unset::<false>(obj) {
      return Err(M::err_plain(|| format!("missing required field \"{}\"", slice_str(&self.strings, fields[fi].name))));
    }
    if let Some(u) = first_unknown {
      return Err(M::err_plain(|| format!("unknown field \"{u}\"")));
    }
    Ok(())
  }
  #[inline(always)]
  fn validate_array_items<'a, M: EvalMode<'a>>(&'a self, items: u32, arr: &'a [ConfigValue], d: usize) -> Result<(), M::Err> {
    if arr.is_empty() {
      return Ok(());
    }
    if d + 1 >= MAX_SCHEMA_DEPTH {
      return Err(M::err_at(Seg::Index(0), depth_err));
    }
    match self.nodes[items as usize] {
      CompiledNode::Integer { min, max } => validate_int_slice::<M>(arr, min, max, 0)?,
      CompiledNode::Object(obj_idx) => {
        let obj = &self.objects[obj_idx as usize];
        for (i, item) in arr.iter().enumerate() {
          let ConfigValue::Object(entries) = item else { return Err(M::err_at(Seg::Index(i), || format!("expected object, got {}", item.kind()))) };
          if let Err(e) = self.validate_object::<M>(obj, entries, d + 1) {
            return Err(M::push_seg(e, Seg::Index(i)));
          }
        }
      }
      _ => {
        for (i, item) in arr.iter().enumerate() {
          if let Err(e) = self.validate_node::<M>(items, item, d + 1) {
            return Err(M::push_seg(e, Seg::Index(i)));
          }
        }
      }
    }
    Ok(())
  }
  fn validate_tuple<'a, M: EvalMode<'a>>(&'a self, t: CompiledTuple, arr: &'a [ConfigValue], d: usize) -> Result<(), M::Err> {
    check_arr_len::<M>(arr.len(), t.min_items, t.max_items)?;
    let prefix = self.variant_slice(t.prefix);
    let prefix_len = arr.len().min(prefix.len());
    let child_depth = d + 1;
    if (prefix_len > 0 || (t.rest != NO_UNIQUE && arr.len() > prefix.len())) && child_depth >= MAX_SCHEMA_DEPTH {
      return Err(M::err_at(Seg::Index(0), depth_err));
    }
    for (i, (&node_id, item)) in prefix[..prefix_len].iter().zip(&arr[..prefix_len]).enumerate() {
      let res = match self.validate_leaf_inline::<M>(self.nodes[node_id as usize], item) {
        Some(r) => r,
        None => self.validate_node::<M>(node_id, item, child_depth),
      };
      if let Err(e) = res {
        return Err(M::push_seg(e, Seg::Index(i)));
      }
    }
    if t.rest != NO_UNIQUE && arr.len() > prefix.len() {
      let rest_slice = &arr[prefix.len()..];
      match self.nodes[t.rest as usize] {
        CompiledNode::Integer { min, max } => validate_int_slice::<M>(rest_slice, min, max, prefix.len())?,
        _ => {
          for (i, item) in rest_slice.iter().enumerate() {
            if let Err(e) = self.validate_node::<M>(t.rest, item, child_depth) {
              return Err(M::push_seg(e, Seg::Index(prefix.len() + i)));
            }
          }
        }
      }
    }
    if t.unique_items
      && let Some(dup_idx) = find_duplicate_idx(arr)
    {
      return Err(M::err_at(Seg::Index(dup_idx), || "duplicate array item".to_owned()));
    }
    Ok(())
  }
  #[inline(always)]
  fn validate_union<'a, M: EvalMode<'a>, const EXCLUSIVE: bool>(&'a self, uid: u32, v: &'a ConfigValue, d: usize) -> Result<(), M::Err> {
    let u = &self.unions[uid as usize];
    let child_depth = d + 1;
    self.eval_union::<M, (), EXCLUSIVE>(
      u,
      v,
      d,
      |id| {
        if child_depth < MAX_SCHEMA_DEPTH {
          let node = self.nodes[id as usize];
          if let (CompiledNode::Object(obj_idx), ConfigValue::Object(entries)) = (node, v) {
            return self.validate_object::<Silent>(&self.objects[obj_idx as usize], entries, child_depth).ok();
          }
          if let Some(res) = self.validate_leaf_inline::<Silent>(node, v) {
            return res.ok();
          }
        }
        self.validate_node::<Silent>(id, v, child_depth).ok()
      },
      |id| self.validate_node::<Silent>(id, v, child_depth).is_ok(),
      |id| self.validate_node::<Detailed>(id, v, child_depth).err(),
    )
  }
  fn validate_node<'a, M: EvalMode<'a>>(&'a self, node_id: u32, val: &'a ConfigValue, d: usize) -> Result<(), M::Err> {
    use ConfigValue as V;
    if d >= MAX_SCHEMA_DEPTH {
      return Err(M::err_plain(depth_err));
    }
    let node = self.nodes[node_id as usize];
    match (node, val) {
      (CompiledNode::DepthExceeded, _) => Err(M::err_plain(depth_err)),
      (CompiledNode::Boolean, V::Bool(_)) | (CompiledNode::Optional(_), V::Null) => Ok(()),
      (CompiledNode::Integer { min, max }, V::Int(_) | V::Float(_)) => check_i64_ok(val, min, max).then_some(()).ok_or_else(|| M::err_raw(|| check_i64_err(val, min, max))),
      (CompiledNode::Number { min, max, flags }, V::Int(_) | V::Float(_)) => check_f64_ok(val, min, max, flags).then_some(()).ok_or_else(|| M::err_raw(|| check_f64_err(val, min, max, flags))),
      (CompiledNode::String { min_len, max_len, format }, V::String(s)) => check_str::<M>(s, min_len, max_len, format),
      (CompiledNode::StringConst(sp), V::String(s)) => {
        if eq_span(self.strings.as_bytes(), sp, s.as_bytes()) {
          Ok(())
        } else {
          Err(M::err_plain(|| format!("value must be one of [{:?}]", slice_str(&self.strings, sp))))
        }
      }
      (CompiledNode::StringOneOf(oi), V::String(s)) => {
        let o = &self.one_ofs[oi as usize];
        if o.has_str_checks {
          check_str::<M>(s, o.min_len, o.max_len, o.format)?;
        }
        o.set.find(self.strings.as_bytes(), &self.str_spans, s).map(|_| ()).ok_or_else(|| M::err_plain(|| o.format_values(&self.strings, &self.str_spans)))
      }
      (CompiledNode::Array { items, max_items }, V::Array(arr)) => {
        if arr.len() > max_items {
          return Err(M::err_plain(|| format!("more than {max_items} items")));
        }
        self.validate_array_items::<M>(items, arr, d)
      }
      (CompiledNode::ArrayEx(aid), V::Array(arr)) => {
        let a = self.arrays[aid as usize];
        check_arr_len::<M>(arr.len(), a.min_items, a.max_items)?;
        self.validate_array_items::<M>(a.items, arr, d)?;
        if a.unique_items
          && let Some(dup_idx) = find_duplicate_idx(arr)
        {
          return Err(M::err_at(Seg::Index(dup_idx), || "duplicate array item".to_owned()));
        }
        Ok(())
      }
      (CompiledNode::Tuple(tid), V::Array(arr)) => self.validate_tuple::<M>(self.tuples[tid as usize], arr, d),
      (CompiledNode::Object(obj_idx), V::Object(entries)) => self.validate_object::<M>(&self.objects[obj_idx as usize], entries, d),
      (CompiledNode::Map(values), V::Object(entries)) => entries.iter().try_for_each(|(k, v)| self.validate_node::<M>(values, v, d + 1).map_err(|e| M::push_seg(e, Seg::Field(k)))),
      (CompiledNode::Optional(inner), v) => self.validate_node::<M>(inner, v, d + 1),
      (CompiledNode::Union(uid), v) => self.validate_union::<M, false>(uid, v, d),
      (CompiledNode::OneOf(uid), v) => self.validate_union::<M, true>(uid, v, d),
      (CompiledNode::AllOf(vspan), v) => self.variant_slice(vspan).iter().try_for_each(|&var_id| self.validate_node::<M>(var_id, v, d + 1)),
      (_, got) => Err(M::err_plain(|| format!("expected {}, got {}", node.name(), got.kind()))),
    }
  }

  fn resolve_field_default<'a, M: EvalMode<'a>>(&'a self, f: CompiledField, out_vec: &mut Vec<(String, ConfigValue)>, d: usize) -> Result<(), M::Err> {
    let (cd, fname) = (&self.defaults[f.default_idx as usize], slice_str(&self.strings, f.name));
    let resolved = if cd.pre_resolved { Cow::Borrowed(&cd.value) } else { self.resolve_node::<M>(f.node, &cd.value, d + 1).map_err(|e| M::push_seg(e, Seg::Field(fname)))? };
    out_vec.push((fname.to_owned(), resolved.into_owned()));
    Ok(())
  }
  fn resolve_object<'a, M: EvalMode<'a>>(&'a self, obj: &'a CompiledObject, entries: &'a ConfigObject, val: &'a ConfigValue, d: usize) -> Result<Cow<'a, ConfigValue>, M::Err> {
    let fields = self.obj_fields(obj);
    if fields.len() <= 64 {
      self.resolve_object_with::<M, _>(obj, fields, entries, val, d, InlineBits(0))
    } else if fields.len() <= 256 {
      self.resolve_object_with::<M, _>(obj, fields, entries, val, d, InlineBits256([0u64; 4]))
    } else {
      self.resolve_object_with::<M, _>(obj, fields, entries, val, d, WideBits(vec![0u64; fields.len().div_ceil(64)]))
    }
  }
  fn resolve_object_with<'a, M: EvalMode<'a>, B: FieldBitSet>(
    &'a self, obj: &'a CompiledObject, fields: &[CompiledField], entries: &'a ConfigObject, val: &'a ConfigValue, d: usize, mut seen: B,
  ) -> Result<Cow<'a, ConfigValue>, M::Err> {
    if M::SILENT && obj.strict && entries.len() > fields.len() {
      return Err(M::err_plain(String::new));
    }
    let (bytes, mut out, mut first_unknown, target_cap, mut cursor, child_depth) =
      (self.strings.as_bytes(), None::<Vec<(String, ConfigValue)>>, None::<&'a str>, entries.len().max(fields.len()), 0usize, d + 1);
    let depth_ok = child_depth < MAX_SCHEMA_DEPTH;
    for (i, (k, v)) in entries.as_slice().iter().enumerate() {
      let fi = if cursor < fields.len() && eq_span(bytes, fields[cursor].name, k.as_bytes()) {
        let idx = cursor;
        cursor += 1;
        idx
      } else if let Some(idx) = obj.find_field(bytes, fields, k) {
        cursor = if idx < cursor { usize::MAX } else { idx + 1 };
        idx
      } else {
        if obj.strict {
          if M::SILENT {
            return Err(M::err_plain(String::new));
          }
          first_unknown.get_or_insert(k.as_str());
        }
        continue;
      };
      seen.set(fi);
      let f = fields[fi];
      if !self.has_defaults[f.node as usize] {
        let res = if depth_ok {
          match self.validate_leaf_inline::<M>(self.nodes[f.node as usize], v) {
            Some(r) => r,
            None => self.validate_node::<M>(f.node, v, child_depth),
          }
        } else {
          Err(M::err_plain(depth_err))
        };
        if let Err(e) = res {
          return Err(M::push_seg(e, Seg::Field(slice_str(&self.strings, f.name))));
        }
      } else {
        match self.resolve_node::<M>(f.node, v, child_depth) {
          Ok(Cow::Owned(u)) => clone_entries(&mut out, entries, target_cap)[i].1 = u,
          Ok(Cow::Borrowed(_)) => {}
          Err(e) => return Err(M::push_seg(e, Seg::Field(slice_str(&self.strings, f.name)))),
        }
      }
    }
    if let Some(fi) = seen.first_unset::<true>(obj) {
      return Err(M::err_plain(|| format!("missing required field \"{}\"", slice_str(&self.strings, fields[fi].name))));
    }
    seen.for_each_unset_def(obj, |fi| self.resolve_field_default::<M>(fields[fi], clone_entries(&mut out, entries, target_cap), d))?;
    if let Some(u) = first_unknown {
      return Err(M::err_plain(|| format!("unknown field \"{u}\"")));
    }
    Ok(out.map_or(Cow::Borrowed(val), |e| Cow::Owned(ConfigValue::Object(ConfigObject::from_unique_entries(e)))))
  }
  fn resolve_array<'a, M: EvalMode<'a>>(&'a self, a: CompiledArray, arr: &'a [ConfigValue], val: &'a ConfigValue, d: usize) -> Result<Cow<'a, ConfigValue>, M::Err> {
    check_arr_len::<M>(arr.len(), a.min_items, a.max_items)?;
    let mut out: Option<Vec<ConfigValue>> = None;
    for (i, item) in arr.iter().enumerate() {
      let res = self.resolve_node::<M>(a.items, item, d + 1).map_err(|e| M::push_seg(e, Seg::Index(i)))?;
      if out.is_some() || matches!(res, Cow::Owned(_)) {
        cow_push(&mut out, arr, i, res.into_owned());
      }
    }
    if a.unique_items
      && let Some(dup_idx) = find_duplicate_idx(out.as_deref().unwrap_or(arr))
    {
      return Err(M::err_at(Seg::Index(dup_idx), || "duplicate array item".to_owned()));
    }
    Ok(out.map_or(Cow::Borrowed(val), |v| Cow::Owned(ConfigValue::Array(v))))
  }
  fn resolve_tuple<'a, M: EvalMode<'a>>(&'a self, t: CompiledTuple, arr: &'a [ConfigValue], val: &'a ConfigValue, d: usize) -> Result<Cow<'a, ConfigValue>, M::Err> {
    check_arr_len::<M>(arr.len(), t.min_items, t.max_items)?;
    let prefix = self.variant_slice(t.prefix);
    let mut out: Option<Vec<ConfigValue>> = None;
    for (i, item) in arr.iter().enumerate() {
      let node_id = match prefix.get(i) {
        Some(&id) => id,
        None if t.rest != NO_UNIQUE => t.rest,
        None => {
          if let Some(v) = &mut out {
            v.push(item.clone());
          }
          continue;
        }
      };
      let res = self.resolve_node::<M>(node_id, item, d + 1).map_err(|e| M::push_seg(e, Seg::Index(i)))?;
      if out.is_some() || matches!(res, Cow::Owned(_)) {
        cow_push(&mut out, arr, i, res.into_owned());
      }
    }
    if t.unique_items
      && let Some(dup_idx) = find_duplicate_idx(out.as_deref().unwrap_or(arr))
    {
      return Err(M::err_at(Seg::Index(dup_idx), || "duplicate array item".to_owned()));
    }
    Ok(out.map_or(Cow::Borrowed(val), |v| Cow::Owned(ConfigValue::Array(v))))
  }
  fn resolve_union<'a, M: EvalMode<'a>, const EXCLUSIVE: bool>(&'a self, uid: u32, v: &'a ConfigValue, d: usize) -> Result<Cow<'a, ConfigValue>, M::Err> {
    let u = &self.unions[uid as usize];
    self.eval_union::<M, _, EXCLUSIVE>(
      u,
      v,
      d,
      |id| self.resolve_node::<Silent>(id, v, d + 1).ok(),
      |id| self.resolve_node::<Silent>(id, v, d + 1).is_ok(),
      |id| self.resolve_node::<Detailed>(id, v, d + 1).err(),
    )
  }
  fn resolve_node<'a, M: EvalMode<'a>>(&'a self, node_id: u32, val: &'a ConfigValue, d: usize) -> Result<Cow<'a, ConfigValue>, M::Err> {
    if !self.has_defaults[node_id as usize] {
      self.validate_node::<M>(node_id, val, d)?;
      return Ok(Cow::Borrowed(val));
    }
    use ConfigValue as V;
    if d >= MAX_SCHEMA_DEPTH {
      return Err(M::err_plain(depth_err));
    }
    let node = self.nodes[node_id as usize];
    match (node, val) {
      (CompiledNode::Optional(_), V::Null) => Ok(Cow::Borrowed(val)),
      (CompiledNode::Array { items, max_items }, V::Array(arr)) => self.resolve_array::<M>(CompiledArray { items, min_items: 0, max_items, unique_items: false }, arr, val, d),
      (CompiledNode::ArrayEx(aid), V::Array(arr)) => self.resolve_array::<M>(self.arrays[aid as usize], arr, val, d),
      (CompiledNode::Tuple(tid), V::Array(arr)) => self.resolve_tuple::<M>(self.tuples[tid as usize], arr, val, d),
      (CompiledNode::Object(obj_idx), V::Object(entries)) => self.resolve_object::<M>(&self.objects[obj_idx as usize], entries, val, d),
      (CompiledNode::Map(values), V::Object(entries)) => {
        let mut out: Option<Vec<(String, ConfigValue)>> = None;
        for (i, (k, v)) in entries.iter().enumerate() {
          let res = self.resolve_node::<M>(values, v, d + 1).map_err(|e| M::push_seg(e, Seg::Field(k)))?;
          if out.is_some() || matches!(res, Cow::Owned(_)) {
            cow_push(&mut out, entries, i, (k.clone(), res.into_owned()));
          }
        }
        Ok(out.map_or(Cow::Borrowed(val), |e| Cow::Owned(V::Object(ConfigObject::from_unique_entries(e)))))
      }
      (CompiledNode::Optional(inner), v) => self.resolve_node::<M>(inner, v, d + 1),
      (CompiledNode::Union(uid), v) => self.resolve_union::<M, false>(uid, v, d),
      (CompiledNode::OneOf(uid), v) => self.resolve_union::<M, true>(uid, v, d),
      (CompiledNode::AllOf(vspan), v) => self.variant_slice(vspan).iter().try_fold(Cow::Borrowed(v), |cur, &var_id| match cur {
        Cow::Borrowed(bv) => self.resolve_node::<M>(var_id, bv, d + 1),
        Cow::Owned(owned) => {
          let next = if M::SILENT {
            self.resolve_node::<Silent>(var_id, &owned, d + 1).map_err(|()| M::err_plain(String::new))?
          } else {
            self.resolve_node::<Detailed>(var_id, &owned, d + 1).map_err(|e| M::err_raw(|| e.into_owned_segs()))?
          };
          Ok(Cow::Owned(if let Cow::Owned(nv) = next { nv } else { owned }))
        }
      }),
      (_, got) => Err(M::err_plain(|| format!("expected {}, got {}", node.name(), got.kind()))),
    }
  }
  pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> {
    self.validate_node::<Detailed>(0, value, 0).map_err(|e| e.into_schema_error())
  }
  pub fn resolve(&self, value: &ConfigValue) -> Result<ConfigValue, SchemaError> {
    if !self.has_defaults[0] {
      return self.validate(value).map(|()| value.clone());
    }
    self.resolve_node::<Detailed>(0, value, 0).map(Cow::into_owned).map_err(|e| e.into_schema_error())
  }
}

#[cold]
fn collect_union_reasons_direct<const RESOLVE: bool>(variants: &[SchemaType], v: &ConfigValue, d: usize) -> Vec<(String, String)> {
  let (vbit, at_limit) = (val_bit(v), d + 1 >= MAX_SCHEMA_DEPTH);
  let mut reasons = Vec::with_capacity(variants.len().min(MAX_UNION_REASONS));
  for var in variants.iter().take(MAX_UNION_REASONS) {
    if !at_limit && (compute_kind_mask(var, 0) & vbit) == 0 {
      let (mut leaf, mut ld) = (var, d + 1);
      while let SchemaType::Optional { inner } = leaf
        && ld < MAX_SCHEMA_DEPTH
      {
        (leaf, ld) = (inner, ld + 1);
      }
      let name = if ld >= MAX_SCHEMA_DEPTH { "schema" } else { leaf.name() };
      reasons.push(("$".into(), format!("expected {name}, got {}", v.kind())));
    } else if let Err(raw) = eval_direct::<Detailed, RESOLVE>(var, v, d + 1) {
      let e = raw.into_schema_error();
      reasons.push((e.path, e.message));
    }
  }
  reasons
}

fn eval_union_direct<'a, M: EvalMode<'a>, const RESOLVE: bool, const EXCLUSIVE: bool>(variants: &'a [SchemaType], val: &'a ConfigValue, d: usize) -> Result<Cow<'a, ConfigValue>, M::Err> {
  let (vbit, at_limit) = (val_bit(val), d + 1 >= MAX_SCHEMA_DEPTH);
  let mut matched_one: Option<Cow<'a, ConfigValue>> = None;
  for var in variants {
    if !at_limit && (compute_kind_mask(var, 0) & vbit) == 0 {
      continue;
    }
    if matched_one.is_none() {
      if let Ok(m) = eval_direct::<Silent, RESOLVE>(var, val, d + 1) {
        if !EXCLUSIVE {
          return Ok(m);
        }
        matched_one = Some(m);
      }
    } else if eval_direct::<Silent, RESOLVE>(var, val, d + 1).is_ok() {
      return Err(M::err_plain(|| format!("value matched more than one oneOf variant for a {}", val.kind())));
    }
  }
  if let Some(m) = matched_one {
    return Ok(m);
  }
  if M::SILENT {
    return Err(M::err_plain(String::new));
  }
  Err(M::err_union(val.kind(), collect_union_reasons_direct::<RESOLVE>(variants, val, d), variants.len()))
}

#[cold]
#[inline(never)]
fn eval_object_direct_err<'a, const RESOLVE: bool>(fields: &'a BTreeMap<String, Field>, strict: bool, entries: &'a ConfigObject, d: usize) -> Box<RawError<'a>> {
  let mut first_unknown = None::<&'a str>;
  for (k, v) in entries {
    let Some(f) = fields.get(k) else {
      if strict {
        first_unknown.get_or_insert(k.as_str());
      }
      continue;
    };
    if let Err(e) = eval_direct::<Detailed, RESOLVE>(&f.schema, v, d + 1) {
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
        && let Err(e) = eval_direct::<Detailed, true>(&f.schema, def, d + 1)
      {
        return Detailed::push_seg(e, Seg::Field(k));
      }
    }
  }
  if let Some(u) = first_unknown {
    return RawError::boxed(format!("unknown field \"{u}\""));
  }
  RawError::boxed(String::new())
}

#[inline(always)]
fn eval_leaf_direct_ok(schema: &SchemaType, val: &ConfigValue) -> Option<bool> {
  use ConfigValue as V;
  match (schema, val) {
    (SchemaType::Boolean, V::Bool(_)) | (SchemaType::Optional { .. }, V::Null) => Some(true),
    (SchemaType::Integer { min, max, exclusive_min, exclusive_max }, V::Int(_) | V::Float(_)) => {
      let (lo, hi) = fold_i64_bounds(*min, *max, *exclusive_min, *exclusive_max);
      Some(check_i64_ok(val, lo, hi))
    }
    (SchemaType::Number { min, max, integer, exclusive_min, exclusive_max }, V::Int(_) | V::Float(_)) => {
      let (lo, hi, flags) = fold_f64_bounds(*min, *max, *integer, *exclusive_min, *exclusive_max);
      Some(check_f64_ok(val, lo, hi, flags))
    }
    (SchemaType::String { min_len, max_len, one_of: None, format }, V::String(s)) => Some(check_str::<Silent>(s, min_len.unwrap_or(0), max_len.unwrap_or(usize::MAX), *format).is_ok()),
    _ => None,
  }
}

fn eval_object_direct<'a, M: EvalMode<'a>, const RESOLVE: bool>(
  fields: &'a BTreeMap<String, Field>, strict: bool, entries: &'a ConfigObject, val: &'a ConfigValue, d: usize,
) -> Result<Cow<'a, ConfigValue>, M::Err> {
  let slice = entries.as_slice();
  if strict && slice.len() > fields.len() {
    return Err(M::err_raw(|| eval_object_direct_err::<RESOLVE>(fields, strict, entries, d)));
  }
  let (mut out, mut matched, mut hint, target_cap, depth_ok) = (None::<Vec<(String, ConfigValue)>>, 0usize, 0usize, slice.len().max(fields.len()), d + 1 < MAX_SCHEMA_DEPTH);
  for (k, f) in fields {
    let pos = if matched < slice.len() {
      if slice.get(hint).is_some_and(|(ek, _)| ek == k) {
        let i = hint;
        hint += 1;
        Some(i)
      } else {
        entries.pos(k).inspect(|&i| hint = i + 1)
      }
    } else {
      None
    };
    if let Some(i) = pos {
      matched += 1;
      let fv = &slice[i].1;
      if depth_ok && let Some(ok) = eval_leaf_direct_ok(&f.schema, fv) {
        if !ok {
          return Err(M::err_raw(|| eval_object_direct_err::<RESOLVE>(fields, strict, entries, d)));
        }
      } else {
        match eval_direct::<Silent, RESOLVE>(&f.schema, fv, d + 1) {
          Ok(res) => {
            if RESOLVE && let Cow::Owned(u) = res {
              clone_entries(&mut out, entries, target_cap)[i].1 = u;
            }
          }
          Err(()) => return Err(M::err_raw(|| eval_object_direct_err::<RESOLVE>(fields, strict, entries, d))),
        }
      }
    } else if RESOLVE && let Some(def) = &f.default {
      match eval_direct::<Silent, true>(&f.schema, def, d + 1) {
        Ok(resolved) => clone_entries(&mut out, entries, target_cap).push((k.clone(), resolved.into_owned())),
        Err(()) => return Err(M::err_raw(|| eval_object_direct_err::<RESOLVE>(fields, strict, entries, d))),
      }
    } else if f.required {
      return Err(M::err_raw(|| eval_object_direct_err::<RESOLVE>(fields, strict, entries, d)));
    }
  }
  if strict && matched != slice.len() {
    return Err(M::err_raw(|| eval_object_direct_err::<RESOLVE>(fields, strict, entries, d)));
  }
  Ok(out.map_or(Cow::Borrowed(val), |e| Cow::Owned(ConfigValue::Object(ConfigObject::from_unique_entries(e)))))
}

fn eval_array_direct<'a, M: EvalMode<'a>, const RESOLVE: bool>(
  items: &'a SchemaType, bounds: (usize, usize, bool), arr: &'a [ConfigValue], val: &'a ConfigValue, d: usize,
) -> Result<Cow<'a, ConfigValue>, M::Err> {
  let (min_items, max_items, unique_items) = bounds;
  check_arr_len::<M>(arr.len(), min_items, max_items)?;
  let mut out: Option<Vec<ConfigValue>> = None;
  if !RESOLVE {
    if !arr.is_empty() {
      if d + 1 >= MAX_SCHEMA_DEPTH {
        return Err(M::err_at(Seg::Index(0), depth_err));
      }
      if let SchemaType::Integer { min, max, exclusive_min, exclusive_max } = items {
        let (lo, hi) = fold_i64_bounds(*min, *max, *exclusive_min, *exclusive_max);
        validate_int_slice::<M>(arr, lo, hi, 0)?;
      } else {
        for (i, item) in arr.iter().enumerate() {
          eval_direct::<M, false>(items, item, d + 1).map_err(|e| M::push_seg(e, Seg::Index(i)))?;
        }
      }
    }
  } else {
    for (i, item) in arr.iter().enumerate() {
      let res = eval_direct::<M, true>(items, item, d + 1).map_err(|e| M::push_seg(e, Seg::Index(i)))?;
      if out.is_some() || matches!(res, Cow::Owned(_)) {
        cow_push(&mut out, arr, i, res.into_owned());
      }
    }
  }
  if unique_items && let Some(dup_idx) = find_duplicate_idx(out.as_deref().unwrap_or(arr)) {
    return Err(M::err_at(Seg::Index(dup_idx), || "duplicate array item".to_owned()));
  }
  Ok(out.map_or(Cow::Borrowed(val), |v| Cow::Owned(ConfigValue::Array(v))))
}

fn eval_tuple_direct<'a, M: EvalMode<'a>, const RESOLVE: bool>(
  prefix_items: &'a [SchemaType], rest: &'a TupleRest, bounds: (usize, usize, bool), arr: &'a [ConfigValue], val: &'a ConfigValue, d: usize,
) -> Result<Cow<'a, ConfigValue>, M::Err> {
  let (min_items, max_items, unique_items) = bounds;
  let folded_max = match rest {
    TupleRest::Closed => max_items.min(prefix_items.len()),
    TupleRest::Open | TupleRest::Schema(_) => max_items,
  };
  check_arr_len::<M>(arr.len(), min_items, folded_max)?;
  let mut out: Option<Vec<ConfigValue>> = None;
  for (i, item) in arr.iter().enumerate() {
    let item_schema = match prefix_items.get(i) {
      Some(s) => s,
      None => match rest {
        TupleRest::Schema(s) => s.as_ref(),
        TupleRest::Closed | TupleRest::Open => {
          if RESOLVE && let Some(v) = &mut out {
            v.push(item.clone());
          }
          continue;
        }
      },
    };
    let res = eval_direct::<M, RESOLVE>(item_schema, item, d + 1).map_err(|e| M::push_seg(e, Seg::Index(i)))?;
    if RESOLVE && (out.is_some() || matches!(res, Cow::Owned(_))) {
      cow_push(&mut out, arr, i, res.into_owned());
    }
  }
  if unique_items && let Some(dup_idx) = find_duplicate_idx(out.as_deref().unwrap_or(arr)) {
    return Err(M::err_at(Seg::Index(dup_idx), || "duplicate array item".to_owned()));
  }
  Ok(out.map_or(Cow::Borrowed(val), |v| Cow::Owned(ConfigValue::Array(v))))
}

fn eval_direct<'a, M: EvalMode<'a>, const RESOLVE: bool>(schema: &'a SchemaType, val: &'a ConfigValue, d: usize) -> Result<Cow<'a, ConfigValue>, M::Err> {
  use ConfigValue as V;
  if d >= MAX_SCHEMA_DEPTH {
    return Err(M::err_plain(depth_err));
  }
  match (schema, val) {
    (SchemaType::Boolean, V::Bool(_)) | (SchemaType::Optional { .. }, V::Null) => Ok(Cow::Borrowed(val)),
    (SchemaType::Integer { min, max, exclusive_min, exclusive_max }, V::Int(_) | V::Float(_)) => {
      let (lo, hi) = fold_i64_bounds(*min, *max, *exclusive_min, *exclusive_max);
      check_i64_ok(val, lo, hi).then_some(Cow::Borrowed(val)).ok_or_else(|| M::err_raw(|| check_i64_err(val, lo, hi)))
    }
    (SchemaType::Number { min, max, integer, exclusive_min, exclusive_max }, V::Int(_) | V::Float(_)) => {
      let (lo, hi, flags) = fold_f64_bounds(*min, *max, *integer, *exclusive_min, *exclusive_max);
      check_f64_ok(val, lo, hi, flags).then_some(Cow::Borrowed(val)).ok_or_else(|| M::err_raw(|| check_f64_err(val, lo, hi, flags)))
    }
    (SchemaType::String { min_len, max_len, one_of, format }, V::String(s)) => {
      check_str::<M>(s, min_len.unwrap_or(0), max_len.unwrap_or(usize::MAX), *format)?;
      if let Some(vals) = one_of
        && !vals.iter().any(|v| v == s)
      {
        return Err(M::err_plain(|| format!("value must be one of {vals:?}")));
      }
      Ok(Cow::Borrowed(val))
    }
    (SchemaType::Array { items, max_items, min_items, unique_items }, V::Array(arr)) => {
      eval_array_direct::<M, RESOLVE>(items, (min_items.unwrap_or(0), max_items.unwrap_or(usize::MAX), *unique_items), arr, val, d)
    }
    (SchemaType::Tuple { prefix_items, rest, min_items, max_items, unique_items }, V::Array(arr)) => {
      eval_tuple_direct::<M, RESOLVE>(prefix_items, rest, (min_items.unwrap_or(0), max_items.unwrap_or(usize::MAX), *unique_items), arr, val, d)
    }
    (SchemaType::Object { fields, strict }, V::Object(entries)) => eval_object_direct::<M, RESOLVE>(fields, *strict, entries, val, d),
    (SchemaType::Map { values }, V::Object(entries)) => {
      let mut out: Option<Vec<(String, ConfigValue)>> = None;
      for (i, (k, v)) in entries.iter().enumerate() {
        let res = eval_direct::<M, RESOLVE>(values, v, d + 1).map_err(|e| M::push_seg(e, Seg::Field(k)))?;
        if RESOLVE && (out.is_some() || matches!(res, Cow::Owned(_))) {
          cow_push(&mut out, entries, i, (k.clone(), res.into_owned()));
        }
      }
      Ok(out.map_or(Cow::Borrowed(val), |e| Cow::Owned(V::Object(ConfigObject::from_unique_entries(e)))))
    }
    (SchemaType::Optional { inner }, v) => eval_direct::<M, RESOLVE>(inner, v, d + 1),
    (SchemaType::Union { variants }, v) => eval_union_direct::<M, RESOLVE, false>(variants, v, d),
    (SchemaType::OneOf { variants }, v) => eval_union_direct::<M, RESOLVE, true>(variants, v, d),
    (SchemaType::AllOf { variants }, v) if !RESOLVE => {
      variants.iter().try_for_each(|var| eval_direct::<M, false>(var, v, d + 1).map(|_| ()))?;
      Ok(Cow::Borrowed(val))
    }
    (SchemaType::AllOf { variants }, v) => variants.iter().try_fold(Cow::Borrowed(v), |cur, var| match cur {
      Cow::Borrowed(bv) => eval_direct::<M, true>(var, bv, d + 1),
      Cow::Owned(owned) => {
        let next = if M::SILENT {
          eval_direct::<Silent, true>(var, &owned, d + 1).map_err(|()| M::err_plain(String::new))?
        } else {
          eval_direct::<Detailed, true>(var, &owned, d + 1).map_err(|e| M::err_raw(|| e.into_owned_segs()))?
        };
        Ok(Cow::Owned(if let Cow::Owned(nv) = next { nv } else { owned }))
      }
    }),
    (_, got) => Err(M::err_plain(|| format!("expected {}, got {}", schema.name(), got.kind()))),
  }
}

impl SchemaType {
  pub fn compile(&self) -> CompiledSchema {
    CompiledSchema::compile_from(self)
  }
  pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> {
    eval_direct::<Detailed, false>(self, value, 0).map(|_| ()).map_err(|e| e.into_schema_error())
  }
  pub fn resolve(&self, value: &ConfigValue) -> Result<ConfigValue, SchemaError> {
    eval_direct::<Detailed, true>(self, value, 0).map(Cow::into_owned).map_err(|e| e.into_schema_error())
  }
}
