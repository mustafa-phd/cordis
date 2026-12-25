use crate::schema::{Field, MAX_SCHEMA_DEPTH, SchemaType};
use crate::value::{ConfigObject, ConfigValue, I64_MIN_F64, SlotTable, cmp_i64_f64, hash_str};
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
const OBJECT_FIELD_HASH_THRESHOLD: usize = 4;
const INLINE_MASKS: usize = 16;
const NO_UNIQUE: u32 = u32::MAX;
const NUM_INTEGER: u8 = 1;
const NUM_HAS_MIN: u8 = 2;
const NUM_HAS_MAX: u8 = 4;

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

#[derive(Clone, Copy)]
enum Seg<'a> {
  Field(&'a str),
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
type ValRes<'a> = Result<(), Box<RawError<'a>>>;
type ResVal<'a> = Result<Cow<'a, ConfigValue>, Box<RawError<'a>>>;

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
  fn into_schema_error(self) -> SchemaError {
    let mut path = String::from("$");
    for s in self.rev_segs.iter().rev() {
      let _ = match s {
        Seg::Field(k) => write!(path, ".{k}"),
        Seg::Index(i) => write!(path, "[{i}]"),
      };
    }
    let message = match self.msg {
      ErrorMsg::Plain(m) => m,
      ErrorMsg::Union { kind, reasons, total } => {
        if reasons.is_empty() {
          format!("no union variant matched a {kind}")
        } else {
          let formatted: Vec<String> = reasons.into_iter().map(|(sp, m)| if sp == "$" { m } else { format!("{path}{}: {m}", &sp[1..]) }).collect();
          if total > MAX_UNION_REASONS {
            format!("no union variant matched a {kind} ({}; ... and {} more)", formatted.join("; "), total - MAX_UNION_REASONS)
          } else {
            format!("no union variant matched a {kind} ({})", formatted.join("; "))
          }
        }
      }
    };
    SchemaError { path, message }
  }
}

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
fn num_flags(min: Option<f64>, max: Option<f64>, integer: bool) -> (f64, f64, u8) {
  let mut f = u8::from(integer);
  let lo = match min {
    Some(v) => {
      f |= NUM_HAS_MIN;
      v
    }
    None => 0.0,
  };
  let hi = match max {
    Some(v) => {
      f |= NUM_HAS_MAX;
      v
    }
    None => 0.0,
  };
  (lo, hi, f)
}

#[inline(always)]
fn check_i64_ok(val: &ConfigValue, min: i64, max: i64) -> bool {
  match *val {
    ConfigValue::Int(i) => i >= min && i <= max,
    ConfigValue::Float(f) => {
      f.is_finite() && (I64_MIN_F64..-I64_MIN_F64).contains(&f) && {
        let i = f as i64;
        (i as f64) == f && i >= min && i <= max
      }
    }
    _ => false,
  }
}
#[cold]
#[inline(never)]
fn check_i64_err<'a>(val: &ConfigValue, min: i64, max: i64) -> Box<RawError<'a>> {
  match *val {
    ConfigValue::Int(i) => {
      if i < min {
        RawError::boxed(format!("{i} is below the minimum {min}"))
      } else {
        RawError::boxed(format!("{i} is above the maximum {max}"))
      }
    }
    ConfigValue::Float(f) => {
      if !f.is_finite() {
        RawError::boxed(format!("expected finite number, got {f}"))
      } else if !(I64_MIN_F64..-I64_MIN_F64).contains(&f) {
        RawError::boxed(format!("{f} is outside 64-bit signed integer range"))
      } else if (f as i64) as f64 != f {
        RawError::boxed(format!("expected integer, got {f}"))
      } else if (f as i64) < min {
        RawError::boxed(format!("{f} is below the minimum {min}"))
      } else {
        RawError::boxed(format!("{f} is above the maximum {max}"))
      }
    }
    _ => RawError::boxed(format!("expected number, got {}", val.kind())),
  }
}

#[inline(always)]
fn check_f64_ok(val: &ConfigValue, min: f64, max: f64, flags: u8) -> bool {
  match *val {
    ConfigValue::Int(i) => {
      if (flags & (NUM_HAS_MIN | NUM_HAS_MAX)) == 0 {
        return true;
      }
      if i.unsigned_abs() <= (1u64 << 53) {
        let f = i as f64;
        ((flags & NUM_HAS_MIN) == 0 || f >= min) && ((flags & NUM_HAS_MAX) == 0 || f <= max)
      } else {
        ((flags & NUM_HAS_MIN) == 0 || matches!(cmp_i64_f64(i, min), Some(Ordering::Equal | Ordering::Greater)))
          && ((flags & NUM_HAS_MAX) == 0 || matches!(cmp_i64_f64(i, max), Some(Ordering::Equal | Ordering::Less)))
      }
    }
    ConfigValue::Float(f) => {
      if !f.is_finite() {
        return false;
      }
      if (flags & NUM_INTEGER) != 0 && (!(I64_MIN_F64..-I64_MIN_F64).contains(&f) || (f as i64) as f64 != f) {
        return false;
      }
      ((flags & NUM_HAS_MIN) == 0 || f >= min) && ((flags & NUM_HAS_MAX) == 0 || f <= max)
    }
    _ => false,
  }
}
#[cold]
#[inline(never)]
fn check_f64_err<'a>(val: &ConfigValue, min: f64, max: f64, flags: u8) -> Box<RawError<'a>> {
  let integer = (flags & NUM_INTEGER) != 0;
  if let ConfigValue::Float(f) = *val {
    let in_i64 = (I64_MIN_F64..-I64_MIN_F64).contains(&f);
    if !f.is_finite() {
      return RawError::boxed(format!("expected finite number, got {f}"));
    } else if integer && in_i64 && (f as i64) as f64 != f {
      return RawError::boxed(format!("expected integer, got {f}"));
    } else if integer && !in_i64 {
      return RawError::boxed(format!("{f} is outside 64-bit signed integer range"));
    }
  } else if !matches!(val, ConfigValue::Int(_)) {
    return RawError::boxed(format!("expected number, got {}", val.kind()));
  }
  let cmp = |b: f64| match *val {
    ConfigValue::Int(i) => cmp_i64_f64(i, b),
    ConfigValue::Float(f) => f.partial_cmp(&b),
    _ => None,
  };
  let fmt_val = || match val {
    ConfigValue::Int(i) => i.to_string(),
    ConfigValue::Float(f) => f.to_string(),
    _ => String::new(),
  };
  if (flags & NUM_HAS_MIN) != 0 {
    match cmp(min) {
      Some(Ordering::Less) => return RawError::boxed(format!("{} is below the minimum {min}", fmt_val())),
      None => return RawError::boxed(format!("invalid minimum bound {min}")),
      _ => {}
    }
  }
  if (flags & NUM_HAS_MAX) != 0 {
    match cmp(max) {
      Some(Ordering::Greater) => return RawError::boxed(format!("{} is above the maximum {max}", fmt_val())),
      None => return RawError::boxed(format!("invalid maximum bound {max}")),
      _ => {}
    }
  }
  RawError::boxed(format!("expected number, got {}", val.kind()))
}

#[inline(always)]
fn check_str_len_ok(s: &str, min_len: usize, max_len: usize) -> bool {
  let blen = s.len();
  if blen < min_len {
    return false;
  }
  if blen < min_len.saturating_mul(4) || blen > max_len {
    let clen = if s.is_ascii() { blen } else { s.bytes().filter(|&b| (b as i8) >= -64).count() };
    return clen >= min_len && clen <= max_len;
  }
  true
}
#[cold]
#[inline(never)]
fn check_str_len_err<'a>(s: &str, min_len: usize, max_len: usize) -> Box<RawError<'a>> {
  let clen = if s.is_ascii() || s.len() < min_len { s.len() } else { s.bytes().filter(|&b| (b as i8) >= -64).count() };
  if clen < min_len { RawError::boxed(format!("string shorter than {min_len} chars")) } else { RawError::boxed(format!("string longer than {max_len} chars")) }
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

#[derive(Debug, Clone)]
enum Masks {
  Inline([u8; INLINE_MASKS]),
  Heap(Vec<u8>),
}
impl Masks {
  fn from_variants(variants: &[SchemaType]) -> (u8, [u32; 6], Self) {
    let (mut all, mut seen_twice) = (0u8, 0u8);
    let masks = if variants.len() <= INLINE_MASKS {
      let mut arr = [0u8; INLINE_MASKS];
      for (i, v) in variants.iter().enumerate() {
        let m = compute_kind_mask(v, 0);
        arr[i] = m;
        seen_twice |= all & m;
        all |= m;
      }
      Self::Inline(arr)
    } else {
      let mut vec = Vec::with_capacity(variants.len());
      for v in variants {
        let m = compute_kind_mask(v, 0);
        vec.push(m);
        seen_twice |= all & m;
        all |= m;
      }
      Self::Heap(vec)
    };
    let mut unique = [NO_UNIQUE; 6];
    let mut u_mask = all & !seen_twice;
    while u_mask != 0 {
      let k = u_mask.trailing_zeros() as usize;
      u_mask &= u_mask - 1;
      let bit = 1u8 << k;
      for i in 0..variants.len() {
        if (masks.get(i) & bit) != 0 {
          unique[k] = i as u32;
          break;
        }
      }
    }
    (all, unique, masks)
  }
  #[inline(always)]
  fn get(&self, idx: usize) -> u8 {
    match self {
      Self::Inline(arr) => arr[idx],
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

enum TagLookup<'a> {
  Linear(Vec<(&'a str, usize)>),
  Hashed { entries: Vec<(&'a str, usize)>, table: SlotTable },
}
impl<'a> TagLookup<'a> {
  #[inline]
  fn get(&self, key: &str) -> Option<usize> {
    match self {
      Self::Linear(v) => v.iter().find_map(|&(k, idx)| (k == key).then_some(idx)),
      Self::Hashed { entries, table } => table.get_hashed(hash_str(key), |i| entries[i].0 == key).map(|i| entries[i].1),
    }
  }
}

fn detect_tag(variants: &[SchemaType]) -> Option<(&str, u64, TagLookup<'_>)> {
  let SchemaType::Object { fields: first, .. } = (variants.len() >= 2).then(|| variants.first()).flatten()? else { return None };
  'cand: for (k, f) in first {
    if extract_string_tag(f).is_none() {
      continue;
    }
    if variants.len() <= TAG_HASH_THRESHOLD {
      let mut entries = Vec::with_capacity(variants.len());
      for (idx, var) in variants.iter().enumerate() {
        let SchemaType::Object { fields, .. } = var else { return None };
        let Some(tag) = fields.get(k).and_then(extract_string_tag) else { continue 'cand };
        if entries.iter().any(|&(t, _)| t == tag) {
          continue 'cand;
        }
        entries.push((tag, idx));
      }
      return Some((k.as_str(), hash_str(k), TagLookup::Linear(entries)));
    }
    let mut table = SlotTable::with_capacity(variants.len());
    let mut entries: Vec<(&str, usize)> = Vec::with_capacity(variants.len());
    for (idx, var) in variants.iter().enumerate() {
      let SchemaType::Object { fields, .. } = var else { return None };
      let Some(tag) = fields.get(k).and_then(extract_string_tag) else { continue 'cand };
      let h = hash_str(tag);
      match table.lookup_or_empty(h, |i| entries[i].0 == tag) {
        Ok(_) => continue 'cand,
        Err(slot_pos) => {
          table.set_slot(slot_pos, h, entries.len());
          entries.push((tag, idx));
        }
      }
    }
    return Some((k.as_str(), hash_str(k), TagLookup::Hashed { entries, table }));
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
    SchemaType::Array { .. } => 16,
    SchemaType::Object { .. } | SchemaType::Map { .. } => 32,
    SchemaType::Optional { inner } => 1 | compute_kind_mask(inner, d + 1),
    SchemaType::Union { variants } | SchemaType::OneOf { variants } => variants.iter().fold(0u8, |acc, v| acc | compute_kind_mask(v, d + 1)),
  }
}

struct UnionPlan<'a> {
  all_mask: u8,
  unique_by_kind: [u32; 6],
  masks: Masks,
  tag: Option<(&'a str, u64, TagLookup<'a>)>,
}
struct OneOfIndex<'a> {
  table: SlotTable,
  allowed: &'a [String],
}
impl<'a> OneOfIndex<'a> {
  fn build(allowed: &'a [String]) -> Self {
    Self { table: SlotTable::build(allowed.len(), |i| hash_str(&allowed[i])), allowed }
  }
  #[inline]
  fn contains(&self, s: &str) -> bool {
    self.table.get_hashed(hash_str(s), |i| self.allowed[i] == s).is_some()
  }
}
struct ObjectPlan<'a> {
  fields: Vec<(&'a str, &'a Field)>,
  lookup: Option<SlotTable>,
  req_inline: u64,
  wide_req: Option<Vec<u64>>,
}
impl<'a> ObjectPlan<'a> {
  fn build(map: &'a BTreeMap<String, Field>) -> Self {
    let mut fields = Vec::with_capacity(map.len());
    let mut req_inline = 0u64;
    let mut wide_req = (map.len() > 64).then(|| vec![0u64; map.len().div_ceil(64)]);
    for (i, (k, f)) in map.iter().enumerate() {
      if f.required {
        if let Some(w) = &mut wide_req {
          w[i >> 6] |= 1u64 << (i & 63);
        } else {
          req_inline |= 1u64 << i;
        }
      }
      fields.push((k.as_str(), f));
    }
    let lookup = (fields.len() > OBJECT_FIELD_HASH_THRESHOLD).then(|| SlotTable::build(fields.len(), |i| hash_str(fields[i].0)));
    Self { fields, lookup, req_inline, wide_req }
  }
  #[inline]
  fn find_field(&self, key: &str) -> Option<usize> {
    match &self.lookup {
      None => self.fields.iter().position(|&(k, _)| k == key),
      Some(t) => t.get_hashed(hash_str(key), |i| self.fields[i].0 == key),
    }
  }
}

#[derive(Default)]
struct EvalCtx<'a> {
  unions: Vec<(usize, UnionPlan<'a>)>,
  one_ofs: Vec<(usize, OneOfIndex<'a>)>,
  objects: Vec<(usize, ObjectPlan<'a>)>,
  seen_one_of: Option<usize>,
  seen_object: Option<usize>,
}
impl<'a> EvalCtx<'a> {
  #[inline]
  fn union_plan_idx(&mut self, variants: &'a [SchemaType]) -> usize {
    let key = variants.as_ptr() as usize;
    if let Some(i) = self.unions.iter().position(|(k, _)| *k == key) {
      return i;
    }
    let (all_mask, unique_by_kind, masks) = Masks::from_variants(variants);
    let plan = UnionPlan { all_mask, unique_by_kind, masks, tag: detect_tag(variants) };
    let idx = self.unions.len();
    self.unions.push((key, plan));
    idx
  }
  #[inline]
  fn one_of_contains(&mut self, allowed: &'a [String], s: &str) -> bool {
    if allowed.len() < ONE_OF_INDEX_THRESHOLD {
      return allowed.iter().any(|x| x == s);
    }
    let key = allowed.as_ptr() as usize;
    if let Some((_, idx)) = self.one_ofs.iter().find(|(k, _)| *k == key) {
      return idx.contains(s);
    }
    if self.seen_one_of != Some(key) {
      self.seen_one_of = Some(key);
      return allowed.iter().any(|x| x == s);
    }
    let idx = OneOfIndex::build(allowed);
    let found = idx.contains(s);
    self.one_ofs.push((key, idx));
    found
  }
  #[inline]
  fn object_plan_idx(&mut self, fields: &'a BTreeMap<String, Field>) -> Option<usize> {
    let key = (fields as *const BTreeMap<String, Field>) as usize;
    if let Some(i) = self.objects.iter().position(|(k, _)| *k == key) {
      return Some(i);
    }
    if self.seen_object != Some(key) {
      self.seen_object = Some(key);
      return None;
    }
    let idx = self.objects.len();
    self.objects.push((key, ObjectPlan::build(fields)));
    Some(idx)
  }
}

// ---------- Uncompiled SchemaType validation (zero-Cow) & resolution ----------

#[inline]
fn validate_schema_at<'a>(seg: Seg<'a>, schema: &'a SchemaType, val: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize) -> ValRes<'a> {
  match validate_schema(schema, val, ctx, d) {
    Ok(()) => Ok(()),
    Err(mut e) => {
      e.rev_segs.push(seg);
      Err(e)
    }
  }
}

fn validate_schema_object_plan<'a>(plan_idx: usize, strict: bool, entries: &'a ConfigObject, ctx: &mut EvalCtx<'a>, d: usize) -> ValRes<'a> {
  let flen = ctx.objects[plan_idx].1.fields.len();
  if flen <= 64 {
    let mut seen = 0u64;
    for (k, v) in entries {
      let found = {
        let plan = &ctx.objects[plan_idx].1;
        plan.find_field(k).map(|fi| (fi, plan.fields[fi]))
      };
      let Some((fi, (fname, f))) = found else {
        if strict {
          return Err(RawError::boxed(format!("unknown field \"{k}\"")));
        }
        continue;
      };
      seen |= 1u64 << fi;
      validate_schema_at(Seg::Field(fname), &f.schema, v, ctx, d + 1)?;
    }
    let missing = ctx.objects[plan_idx].1.req_inline & !seen;
    if missing != 0 {
      let fi = missing.trailing_zeros() as usize;
      return Err(RawError::boxed(format!("missing required field \"{}\"", ctx.objects[plan_idx].1.fields[fi].0)));
    }
    return Ok(());
  }
  let mut seen = vec![0u64; flen.div_ceil(64)];
  for (k, v) in entries {
    let found = {
      let plan = &ctx.objects[plan_idx].1;
      plan.find_field(k).map(|fi| (fi, plan.fields[fi]))
    };
    let Some((fi, (fname, f))) = found else {
      if strict {
        return Err(RawError::boxed(format!("unknown field \"{k}\"")));
      }
      continue;
    };
    seen[fi >> 6] |= 1u64 << (fi & 63);
    validate_schema_at(Seg::Field(fname), &f.schema, v, ctx, d + 1)?;
  }
  if let Some(req) = &ctx.objects[plan_idx].1.wide_req {
    for (w, (&r, &sw)) in req.iter().zip(&seen).enumerate() {
      let m = r & !sw;
      if m != 0 {
        let fi = (w << 6) + m.trailing_zeros() as usize;
        return Err(RawError::boxed(format!("missing required field \"{}\"", ctx.objects[plan_idx].1.fields[fi].0)));
      }
    }
  }
  Ok(())
}

fn validate_schema_union<'a, const EXCLUSIVE: bool>(variants: &'a [SchemaType], v: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize) -> ValRes<'a> {
  let (kidx, vbit, at_limit, plan_idx) = (val_kind_idx(v), val_bit(v), d + 1 >= MAX_SCHEMA_DEPTH, ctx.union_plan_idx(variants));
  let (all_mask, unique, tagged) = {
    let plan = &ctx.unions[plan_idx].1;
    let tagged = match (&plan.tag, v) {
      (Some((tk, th, map)), ConfigValue::Object(entries)) => Some(entries.pos_hashed(tk, *th).and_then(|i| entries[i].1.as_str()).and_then(|s| map.get(s))),
      _ => None,
    };
    (plan.all_mask, plan.unique_by_kind[kidx], tagged)
  };
  if at_limit || (all_mask & vbit) != 0 {
    if let Some(Some(idx)) = tagged {
      if validate_schema_silent(&variants[idx], v, ctx, d + 1) {
        return Ok(());
      }
    } else if tagged.is_none() && !at_limit && unique != NO_UNIQUE {
      if validate_schema_silent(&variants[unique as usize], v, ctx, d + 1) {
        return Ok(());
      }
    } else if tagged.is_none() {
      let mut matched_one = false;
      for (idx, var) in variants.iter().enumerate() {
        if (at_limit || (ctx.unions[plan_idx].1.masks.get(idx) & vbit) != 0) && validate_schema_silent(var, v, ctx, d + 1) {
          if !EXCLUSIVE {
            return Ok(());
          }
          if matched_one {
            return Err(RawError::boxed(format!("value matched more than one oneOf variant for a {}", v.kind())));
          }
          matched_one = true;
        }
      }
      if matched_one {
        return Ok(());
      }
    }
  }
  let count = variants.len().min(MAX_UNION_REASONS);
  let mut reasons = Vec::with_capacity(count);
  for (idx, var) in variants.iter().take(count).enumerate() {
    if !at_limit && (ctx.unions[plan_idx].1.masks.get(idx) & vbit) == 0 {
      let (mut leaf, mut ld) = (var, d + 1);
      while let SchemaType::Optional { inner } = leaf
        && ld < MAX_SCHEMA_DEPTH
      {
        (leaf, ld) = (inner, ld + 1);
      }
      reasons.push(("$".into(), format!("expected {}, got {}", leaf.name(), v.kind())));
    } else if let Err(raw) = validate_schema(var, v, ctx, d + 1) {
      let e = raw.into_schema_error();
      reasons.push((e.path, e.message));
    }
  }
  Err(Box::new(RawError { rev_segs: Vec::new(), msg: ErrorMsg::Union { kind: v.kind(), reasons, total: variants.len() } }))
}

fn validate_schema<'a>(schema: &'a SchemaType, val: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize) -> ValRes<'a> {
  use ConfigValue as V;
  if d >= MAX_SCHEMA_DEPTH {
    return Err(RawError::boxed(format!("schema validation nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})")));
  }
  match (schema, val) {
    (SchemaType::Boolean, V::Bool(_)) | (SchemaType::Optional { .. }, V::Null) => Ok(()),
    (SchemaType::Number { min, max, integer }, V::Int(_) | V::Float(_)) => {
      let (lo, hi, flags) = num_flags(*min, *max, *integer);
      if check_f64_ok(val, lo, hi, flags) { Ok(()) } else { Err(check_f64_err(val, lo, hi, flags)) }
    }
    (SchemaType::Integer { min, max }, V::Int(_) | V::Float(_)) => {
      let (lo, hi) = (min.unwrap_or(i64::MIN), max.unwrap_or(i64::MAX));
      if check_i64_ok(val, lo, hi) { Ok(()) } else { Err(check_i64_err(val, lo, hi)) }
    }
    (SchemaType::String { min_len, max_len, one_of }, V::String(s)) => {
      let (lo, hi) = (min_len.unwrap_or(0), max_len.unwrap_or(usize::MAX));
      if !check_str_len_ok(s, lo, hi) {
        return Err(check_str_len_err(s, lo, hi));
      }
      if let Some(a) = one_of
        && !ctx.one_of_contains(a, s)
      {
        return Err(RawError::boxed(format!("value must be one of {a:?}")));
      }
      Ok(())
    }
    (SchemaType::Array { items, max_items }, V::Array(arr)) => {
      if let Some(m) = *max_items
        && arr.len() > m
      {
        return Err(RawError::boxed(format!("more than {m} items")));
      }
      if arr.is_empty() {
        return Ok(());
      }
      if d + 1 >= MAX_SCHEMA_DEPTH {
        return Err(RawError::at(Seg::Index(0), format!("schema validation nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})")));
      }
      match items.as_ref() {
        SchemaType::Integer { min, max } => {
          let (lo, hi) = (min.unwrap_or(i64::MIN), max.unwrap_or(i64::MAX));
          for (i, item) in arr.iter().enumerate() {
            if !check_i64_ok(item, lo, hi) {
              let mut e = check_i64_err(item, lo, hi);
              e.rev_segs.push(Seg::Index(i));
              return Err(e);
            }
          }
          Ok(())
        }
        SchemaType::Boolean => {
          for (i, item) in arr.iter().enumerate() {
            if !matches!(item, V::Bool(_)) {
              return Err(RawError::at(Seg::Index(i), format!("expected boolean, got {}", item.kind())));
            }
          }
          Ok(())
        }
        _ => {
          for (i, item) in arr.iter().enumerate() {
            validate_schema_at(Seg::Index(i), items, item, ctx, d + 1)?;
          }
          Ok(())
        }
      }
    }
    (SchemaType::Object { fields, strict }, V::Object(entries)) => {
      if let Some(plan_idx) = ctx.object_plan_idx(fields) {
        return validate_schema_object_plan(plan_idx, *strict, entries, ctx, d);
      }
      let mut matched = 0usize;
      for (k, f) in fields {
        match (matched < entries.len()).then(|| entries.pos(k)).flatten() {
          Some(i) => {
            matched += 1;
            validate_schema_at(Seg::Field(k), &f.schema, &entries[i].1, ctx, d + 1)?;
          }
          None if f.required => return Err(RawError::boxed(format!("missing required field \"{k}\""))),
          None => {}
        }
      }
      if *strict
        && matched != entries.len()
        && let Some((u, _)) = entries.iter().find(|(u, _)| !fields.contains_key(u))
      {
        return Err(RawError::boxed(format!("unknown field \"{u}\"")));
      }
      Ok(())
    }
    (SchemaType::Map { values }, V::Object(entries)) => {
      for (k, v) in entries {
        validate_schema_at(Seg::Field(k), values, v, ctx, d + 1)?;
      }
      Ok(())
    }
    (SchemaType::Optional { inner }, v) => validate_schema(inner, v, ctx, d + 1),
    (SchemaType::Union { variants }, v) => validate_schema_union::<false>(variants, v, ctx, d),
    (SchemaType::OneOf { variants }, v) => validate_schema_union::<true>(variants, v, ctx, d),
    (_, got) => Err(RawError::boxed(format!("expected {}, got {}", schema.name(), got.kind()))),
  }
}

fn validate_schema_silent<'a>(schema: &'a SchemaType, val: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize) -> bool {
  use ConfigValue as V;
  if d >= MAX_SCHEMA_DEPTH {
    return false;
  }
  match (schema, val) {
    (SchemaType::Boolean, V::Bool(_)) | (SchemaType::Optional { .. }, V::Null) => true,
    (SchemaType::Number { min, max, integer }, V::Int(_) | V::Float(_)) => {
      let (lo, hi, flags) = num_flags(*min, *max, *integer);
      check_f64_ok(val, lo, hi, flags)
    }
    (SchemaType::Integer { min, max }, V::Int(_) | V::Float(_)) => check_i64_ok(val, min.unwrap_or(i64::MIN), max.unwrap_or(i64::MAX)),
    (SchemaType::String { min_len, max_len, one_of }, V::String(s)) => {
      check_str_len_ok(s, min_len.unwrap_or(0), max_len.unwrap_or(usize::MAX)) && one_of.as_ref().is_none_or(|a| ctx.one_of_contains(a, s))
    }
    (SchemaType::Array { items, max_items }, V::Array(arr)) => max_items.is_none_or(|m| arr.len() <= m) && arr.iter().all(|item| validate_schema_silent(items, item, ctx, d + 1)),
    (SchemaType::Object { fields, strict }, V::Object(entries)) => {
      if *strict && entries.len() > fields.len() {
        return false;
      }
      let mut matched = 0usize;
      for (k, f) in fields {
        match (matched < entries.len()).then(|| entries.pos(k)).flatten() {
          Some(i) => {
            matched += 1;
            if !validate_schema_silent(&f.schema, &entries[i].1, ctx, d + 1) {
              return false;
            }
          }
          None if f.required => return false,
          None => {}
        }
      }
      !*strict || matched == entries.len()
    }
    (SchemaType::Map { values }, V::Object(entries)) => entries.iter().all(|(_, v)| validate_schema_silent(values, v, ctx, d + 1)),
    (SchemaType::Optional { inner }, v) => validate_schema_silent(inner, v, ctx, d + 1),
    (SchemaType::Union { variants }, v) => validate_schema_union_silent::<false>(variants, v, ctx, d),
    (SchemaType::OneOf { variants }, v) => validate_schema_union_silent::<true>(variants, v, ctx, d),
    _ => false,
  }
}

fn validate_schema_union_silent<'a, const EXCLUSIVE: bool>(variants: &'a [SchemaType], v: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize) -> bool {
  let (kidx, vbit, at_limit, plan_idx) = (val_kind_idx(v), val_bit(v), d + 1 >= MAX_SCHEMA_DEPTH, ctx.union_plan_idx(variants));
  let (all_mask, unique, tagged) = {
    let plan = &ctx.unions[plan_idx].1;
    let tagged = match (&plan.tag, v) {
      (Some((tk, th, map)), ConfigValue::Object(entries)) => Some(entries.pos_hashed(tk, *th).and_then(|i| entries[i].1.as_str()).and_then(|s| map.get(s))),
      _ => None,
    };
    (plan.all_mask, plan.unique_by_kind[kidx], tagged)
  };
  if !at_limit && (all_mask & vbit) == 0 {
    return false;
  }
  if let Some(Some(idx)) = tagged {
    return validate_schema_silent(&variants[idx], v, ctx, d + 1);
  }
  if tagged.is_some() {
    return false;
  }
  if !at_limit && unique != NO_UNIQUE {
    return validate_schema_silent(&variants[unique as usize], v, ctx, d + 1);
  }
  let mut matched_one = false;
  for (idx, var) in variants.iter().enumerate() {
    if (at_limit || (ctx.unions[plan_idx].1.masks.get(idx) & vbit) != 0) && validate_schema_silent(var, v, ctx, d + 1) {
      if !EXCLUSIVE {
        return true;
      }
      if matched_one {
        return false;
      }
      matched_one = true;
    }
  }
  matched_one
}

#[inline]
fn resolve_schema_at<'a, const SILENT: bool, const BUILD: bool>(seg: Seg<'a>, schema: &'a SchemaType, val: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize) -> ResVal<'a> {
  match resolve_schema::<SILENT, BUILD>(schema, val, ctx, d) {
    Ok(v) => Ok(v),
    Err(mut e) => {
      if !SILENT {
        e.rev_segs.push(seg);
      }
      Err(e)
    }
  }
}

fn resolve_schema_union<'a, const EXCLUSIVE: bool, const SILENT: bool, const BUILD: bool>(variants: &'a [SchemaType], v: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize) -> ResVal<'a> {
  let (kidx, vbit, at_limit, plan_idx) = (val_kind_idx(v), val_bit(v), d + 1 >= MAX_SCHEMA_DEPTH, ctx.union_plan_idx(variants));
  let (all_mask, unique, tagged) = {
    let plan = &ctx.unions[plan_idx].1;
    let tagged = match (&plan.tag, v) {
      (Some((tk, th, map)), ConfigValue::Object(entries)) => Some(entries.pos_hashed(tk, *th).and_then(|i| entries[i].1.as_str()).and_then(|s| map.get(s))),
      _ => None,
    };
    (plan.all_mask, plan.unique_by_kind[kidx], tagged)
  };
  if at_limit || (all_mask & vbit) != 0 {
    let range = match tagged {
      Some(Some(idx)) => idx..idx + 1,
      Some(None) => 0..0,
      None if !at_limit && unique != NO_UNIQUE => unique as usize..unique as usize + 1,
      None => 0..variants.len(),
    };
    let single = tagged.is_some() || (!at_limit && unique != NO_UNIQUE);
    let mut matched_one: Option<Cow<'a, ConfigValue>> = None;
    for idx in range {
      if single || at_limit || (ctx.unions[plan_idx].1.masks.get(idx) & vbit) != 0 {
        if !EXCLUSIVE {
          if let Ok(matched) = resolve_schema::<true, BUILD>(&variants[idx], v, ctx, d + 1) {
            return Ok(matched);
          }
        } else if matched_one.is_none() {
          if let Ok(matched) = resolve_schema::<true, BUILD>(&variants[idx], v, ctx, d + 1) {
            if single {
              return Ok(matched);
            }
            matched_one = Some(matched);
          }
        } else if resolve_schema::<true, false>(&variants[idx], v, ctx, d + 1).is_ok() {
          return Err(if SILENT { RawError::boxed(String::new()) } else { RawError::boxed(format!("value matched more than one oneOf variant for a {}", v.kind())) });
        }
      }
    }
    if let Some(matched) = matched_one {
      return Ok(matched);
    }
  }
  if SILENT {
    return Err(RawError::boxed(String::new()));
  }
  let count = variants.len().min(MAX_UNION_REASONS);
  let mut reasons = Vec::with_capacity(count);
  for (idx, var) in variants.iter().take(count).enumerate() {
    if !at_limit && (ctx.unions[plan_idx].1.masks.get(idx) & vbit) == 0 {
      let (mut leaf, mut ld) = (var, d + 1);
      while let SchemaType::Optional { inner } = leaf
        && ld < MAX_SCHEMA_DEPTH
      {
        (leaf, ld) = (inner, ld + 1);
      }
      reasons.push(("$".into(), format!("expected {}, got {}", leaf.name(), v.kind())));
    } else if let Err(raw) = resolve_schema::<false, false>(var, v, ctx, d + 1) {
      let e = raw.into_schema_error();
      reasons.push((e.path, e.message));
    }
  }
  Err(Box::new(RawError { rev_segs: Vec::new(), msg: ErrorMsg::Union { kind: v.kind(), reasons, total: variants.len() } }))
}

fn resolve_schema<'a, const SILENT: bool, const BUILD: bool>(schema: &'a SchemaType, val: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize) -> ResVal<'a> {
  use ConfigValue as V;
  if d >= MAX_SCHEMA_DEPTH {
    return Err(if SILENT { RawError::boxed(String::new()) } else { RawError::boxed(format!("schema validation nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})")) });
  }
  match (schema, val) {
    (SchemaType::Boolean, V::Bool(_)) | (SchemaType::Optional { .. }, V::Null) => Ok(Cow::Borrowed(val)),
    (SchemaType::Number { min, max, integer }, V::Int(_) | V::Float(_)) => {
      let (lo, hi, flags) = num_flags(*min, *max, *integer);
      if check_f64_ok(val, lo, hi, flags) { Ok(Cow::Borrowed(val)) } else { Err(if SILENT { RawError::boxed(String::new()) } else { check_f64_err(val, lo, hi, flags) }) }
    }
    (SchemaType::Integer { min, max }, V::Int(_) | V::Float(_)) => {
      let (lo, hi) = (min.unwrap_or(i64::MIN), max.unwrap_or(i64::MAX));
      if check_i64_ok(val, lo, hi) { Ok(Cow::Borrowed(val)) } else { Err(if SILENT { RawError::boxed(String::new()) } else { check_i64_err(val, lo, hi) }) }
    }
    (SchemaType::String { min_len, max_len, one_of }, V::String(s)) => {
      let (lo, hi) = (min_len.unwrap_or(0), max_len.unwrap_or(usize::MAX));
      if !check_str_len_ok(s, lo, hi) {
        return Err(if SILENT { RawError::boxed(String::new()) } else { check_str_len_err(s, lo, hi) });
      }
      if let Some(a) = one_of
        && !ctx.one_of_contains(a, s)
      {
        return Err(if SILENT { RawError::boxed(String::new()) } else { RawError::boxed(format!("value must be one of {a:?}")) });
      }
      Ok(Cow::Borrowed(val))
    }
    (SchemaType::Array { items, max_items }, V::Array(arr)) => {
      if let Some(m) = *max_items
        && arr.len() > m
      {
        return Err(if SILENT { RawError::boxed(String::new()) } else { RawError::boxed(format!("more than {m} items")) });
      }
      let mut out: Option<Vec<ConfigValue>> = None;
      for (i, item) in arr.iter().enumerate() {
        let res = resolve_schema_at::<SILENT, BUILD>(Seg::Index(i), items, item, ctx, d + 1)?;
        if BUILD && (out.is_some() || matches!(res, Cow::Owned(_))) {
          cow_push(&mut out, arr, i, res.into_owned());
        }
      }
      Ok(out.map_or(Cow::Borrowed(val), |a| Cow::Owned(V::Array(a))))
    }
    (SchemaType::Object { fields, strict }, V::Object(entries)) => {
      if *strict && entries.len() > fields.len() && SILENT {
        return Err(RawError::boxed(String::new()));
      }
      let (mut out, mut matched): (Option<Vec<(String, ConfigValue)>>, usize) = (None, 0);
      let target_cap = if BUILD { entries.len().max(fields.len()) } else { 0 };
      for (k, f) in fields {
        match (matched < entries.len()).then(|| entries.pos(k)).flatten() {
          Some(i) => {
            matched += 1;
            let res = resolve_schema_at::<SILENT, BUILD>(Seg::Field(k), &f.schema, &entries[i].1, ctx, d + 1)?;
            if BUILD && let Cow::Owned(u) = res {
              out.get_or_insert_with(|| {
                let mut v = Vec::with_capacity(target_cap);
                v.extend_from_slice(entries.as_slice());
                v
              })[i]
                .1 = u;
            }
          }
          None if let Some(def) = &f.default => {
            let res = resolve_schema_at::<SILENT, BUILD>(Seg::Field(k), &f.schema, def, ctx, d + 1)?;
            if BUILD {
              out
                .get_or_insert_with(|| {
                  let mut v = Vec::with_capacity(target_cap);
                  v.extend_from_slice(entries.as_slice());
                  v
                })
                .push((k.clone(), res.into_owned()));
            }
          }
          None if f.required => return Err(if SILENT { RawError::boxed(String::new()) } else { RawError::boxed(format!("missing required field \"{k}\"")) }),
          None => {}
        }
      }
      if *strict
        && matched != entries.len()
        && let Some((u, _)) = entries.iter().find(|(u, _)| !fields.contains_key(u))
      {
        return Err(if SILENT { RawError::boxed(String::new()) } else { RawError::boxed(format!("unknown field \"{u}\"")) });
      }
      Ok(out.map_or(Cow::Borrowed(val), |e| Cow::Owned(V::Object(ConfigObject::from_unique_entries(e)))))
    }
    (SchemaType::Map { values }, V::Object(entries)) => {
      let mut out: Option<Vec<(String, ConfigValue)>> = None;
      for (i, (k, v)) in entries.iter().enumerate() {
        let res = resolve_schema_at::<SILENT, BUILD>(Seg::Field(k), values, v, ctx, d + 1)?;
        if BUILD && (out.is_some() || matches!(res, Cow::Owned(_))) {
          cow_push(&mut out, entries, i, (k.clone(), res.into_owned()));
        }
      }
      Ok(out.map_or(Cow::Borrowed(val), |e| Cow::Owned(V::Object(ConfigObject::from_unique_entries(e)))))
    }
    (SchemaType::Optional { inner }, v) => resolve_schema::<SILENT, BUILD>(inner, v, ctx, d + 1),
    (SchemaType::Union { variants }, v) => resolve_schema_union::<false, SILENT, BUILD>(variants, v, ctx, d),
    (SchemaType::OneOf { variants }, v) => resolve_schema_union::<true, SILENT, BUILD>(variants, v, ctx, d),
    (_, got) => Err(if SILENT { RawError::boxed(String::new()) } else { RawError::boxed(format!("expected {}, got {}", schema.name(), got.kind())) }),
  }
}

// ---------- Flat-Arena CompiledSchema ----------

#[inline(always)]
fn eq_span(bytes: &[u8], start: u32, len: u32, key: &[u8]) -> bool {
  len as usize == key.len() && bytes.get(start as usize..start as usize + key.len()) == Some(key)
}

#[derive(Debug, Clone)]
struct CompiledOneOf {
  min_len: usize,
  max_len: usize,
  spans_start: u32,
  spans_len: u32,
  table: Option<SlotTable>,
}
impl CompiledOneOf {
  #[inline(always)]
  fn contains(&self, bytes: &[u8], spans: &[(u32, u32)], s: &str) -> bool {
    let sb = s.as_bytes();
    let base = self.spans_start as usize;
    match &self.table {
      None => spans[base..base + self.spans_len as usize].iter().any(|&(st, ln)| eq_span(bytes, st, ln, sb)),
      Some(t) => t.get_hashed(hash_str(s), |i| spans.get(base + i).is_some_and(|&(st, ln)| eq_span(bytes, st, ln, sb))).is_some(),
    }
  }
  #[cold]
  #[inline(never)]
  fn format_values(&self, strings: &str, spans: &[(u32, u32)]) -> String {
    let slice = &spans[self.spans_start as usize..self.spans_start as usize + self.spans_len as usize];
    let vals: Vec<&str> = slice.iter().map(|&(st, ln)| &strings[st as usize..(st + ln) as usize]).collect();
    format!("value must be one of {vals:?}")
  }
}

#[derive(Debug, Clone)]
struct CompiledTag {
  field_start: u32,
  field_len: u32,
  hash: u64,
  spans_start: u32,
  spans_len: u32,
  table: Option<SlotTable>,
}
impl CompiledTag {
  #[inline(always)]
  fn field_name<'a>(&self, strings: &'a str) -> &'a str {
    &strings[self.field_start as usize..(self.field_start + self.field_len) as usize]
  }
  #[inline(always)]
  fn get(&self, bytes: &[u8], spans: &[(u32, u32)], key: &str) -> Option<usize> {
    let kb = key.as_bytes();
    let base = self.spans_start as usize;
    match &self.table {
      None => spans[base..base + self.spans_len as usize].iter().position(|&(st, ln)| eq_span(bytes, st, ln, kb)),
      Some(t) => t.get_hashed(hash_str(key), |i| spans.get(base + i).is_some_and(|&(st, ln)| eq_span(bytes, st, ln, kb))),
    }
  }
}

#[derive(Debug, Clone)]
struct CompiledUnion {
  variants_start: u32,
  variants_len: u32,
  all_mask: u8,
  unique_by_kind: [u32; 6],
  masks: Masks,
  tag: Option<CompiledTag>,
}

#[derive(Debug, Clone, Copy)]
struct CompiledField {
  name_start: u32,
  name_len: u32,
  node: u32,
  default_idx: u32,
}
impl CompiledField {
  #[inline(always)]
  fn name(self, strings: &str) -> &str {
    &strings[self.name_start as usize..(self.name_start + self.name_len) as usize]
  }
}

#[derive(Debug, Clone)]
struct CompiledDefault {
  node: u32,
  value: ConfigValue,
  resolved_depth: Option<u8>,
}

#[derive(Debug, Clone)]
struct CompiledObject {
  fields_start: u32,
  fields_len: u32,
  strict: bool,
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
      None => fields.iter().position(|f| eq_span(bytes, f.name_start, f.name_len, kb)),
      Some(t) => t.get_hashed(hash_str(key), |i| eq_span(bytes, fields[i].name_start, fields[i].name_len, kb)),
    }
  }
}

#[derive(Debug, Clone, Copy)]
enum CompiledNode {
  Boolean,
  Number { min: f64, max: f64, flags: u8 },
  Integer { min: i64, max: i64 },
  String { min_len: usize, max_len: usize },
  StringOneOf(u32),
  Array { items: u32, max_items: usize },
  Object(u32),
  Union(u32),
  OneOf(u32),
  Optional(u32),
  Map(u32),
}
impl CompiledNode {
  fn name(self) -> &'static str {
    match self {
      Self::Boolean => "boolean",
      Self::Number { .. } | Self::Integer { .. } => "number",
      Self::String { .. } | Self::StringOneOf(_) => "string",
      Self::Array { .. } => "array",
      Self::Object(_) => "object",
      Self::Union(_) => "union",
      Self::OneOf(_) => "oneOf",
      Self::Optional(_) => "optional",
      Self::Map(_) => "map",
    }
  }
}

#[derive(Debug, Clone)]
pub struct CompiledSchema {
  nodes: Vec<CompiledNode>,
  has_defaults: Vec<bool>,
  objects: Vec<CompiledObject>,
  fields: Vec<CompiledField>,
  defaults: Vec<CompiledDefault>,
  unions: Vec<CompiledUnion>,
  variants: Vec<u32>,
  one_ofs: Vec<CompiledOneOf>,
  strings: String,
  str_spans: Vec<(u32, u32)>,
}
impl CompiledSchema {
  #[inline(always)]
  fn push_str(&mut self, s: &str) -> (u32, u32) {
    let start = self.strings.len() as u32;
    self.strings.push_str(s);
    (start, s.len() as u32)
  }
  #[inline(always)]
  fn obj_fields(&self, obj: &CompiledObject) -> &[CompiledField] {
    let start = obj.fields_start as usize;
    &self.fields[start..start + obj.fields_len as usize]
  }
  #[inline(always)]
  fn union_variants(&self, u: &CompiledUnion) -> &[u32] {
    let start = u.variants_start as usize;
    &self.variants[start..start + u.variants_len as usize]
  }
  fn compile_node(&mut self, schema: &SchemaType) -> (u32, bool) {
    let idx = self.nodes.len();
    self.nodes.push(CompiledNode::Boolean);
    self.has_defaults.push(false);
    let (node, has_def) = match schema {
      SchemaType::Boolean => (CompiledNode::Boolean, false),
      SchemaType::Number { min, max, integer } => {
        let (lo, hi, flags) = num_flags(*min, *max, *integer);
        (CompiledNode::Number { min: lo, max: hi, flags }, false)
      }
      SchemaType::Integer { min, max } => (CompiledNode::Integer { min: min.unwrap_or(i64::MIN), max: max.unwrap_or(i64::MAX) }, false),
      SchemaType::String { min_len, max_len, one_of: None } => (CompiledNode::String { min_len: min_len.unwrap_or(0), max_len: max_len.unwrap_or(usize::MAX) }, false),
      SchemaType::String { min_len, max_len, one_of: Some(vals) } => {
        let spans_start = self.str_spans.len() as u32;
        let spans_len = vals.len() as u32;
        for v in vals {
          let span = self.push_str(v);
          self.str_spans.push(span);
        }
        let table = (vals.len() >= ONE_OF_INDEX_THRESHOLD).then(|| SlotTable::build(vals.len(), |i| hash_str(&vals[i])));
        let id = self.one_ofs.len() as u32;
        self.one_ofs.push(CompiledOneOf { min_len: min_len.unwrap_or(0), max_len: max_len.unwrap_or(usize::MAX), spans_start, spans_len, table });
        (CompiledNode::StringOneOf(id), false)
      }
      SchemaType::Array { items, max_items } => {
        let (child, hd) = self.compile_node(items);
        (CompiledNode::Array { items: child, max_items: max_items.unwrap_or(usize::MAX) }, hd)
      }
      SchemaType::Optional { inner } => {
        let (child, hd) = self.compile_node(inner);
        (CompiledNode::Optional(child), hd)
      }
      SchemaType::Map { values } => {
        let (child, hd) = self.compile_node(values);
        (CompiledNode::Map(child), hd)
      }
      SchemaType::Object { fields, strict } => {
        let fields_start = self.fields.len();
        let fields_len = fields.len();
        let mut req_inline = 0u64;
        let mut def_inline = 0u64;
        let mut wide_masks = (fields_len > 64).then(|| {
          let words = fields_len.div_ceil(64);
          Box::new((vec![0u64; words], vec![0u64; words]))
        });
        let mut any_def = false;
        self.fields.reserve(fields_len);
        for (i, (k, f)) in fields.iter().enumerate() {
          if f.required {
            if let Some(w) = &mut wide_masks {
              w.0[i >> 6] |= 1u64 << (i & 63);
            } else {
              req_inline |= 1u64 << i;
            }
          }
          let default_idx = match &f.default {
            Some(def) => {
              any_def = true;
              if let Some(w) = &mut wide_masks {
                w.1[i >> 6] |= 1u64 << (i & 63);
              } else {
                def_inline |= 1u64 << i;
              }
              let di = self.defaults.len() as u32;
              self.defaults.push(CompiledDefault { node: 0, value: def.clone(), resolved_depth: None });
              di
            }
            None => NO_UNIQUE,
          };
          let (name_start, name_len) = self.push_str(k);
          self.fields.push(CompiledField { name_start, name_len, node: 0, default_idx });
        }
        for (i, f) in fields.values().enumerate() {
          let (cn, chd) = self.compile_node(&f.schema);
          any_def |= chd;
          let cf = &mut self.fields[fields_start + i];
          cf.node = cn;
          if cf.default_idx != NO_UNIQUE {
            self.defaults[cf.default_idx as usize].node = cn;
          }
        }
        let strings = &self.strings;
        let fs = &self.fields[fields_start..fields_start + fields_len];
        let lookup = (fs.len() > OBJECT_FIELD_HASH_THRESHOLD).then(|| SlotTable::build(fs.len(), |i| hash_str(fs[i].name(strings))));
        let obj_id = self.objects.len() as u32;
        self.objects.push(CompiledObject { fields_start: fields_start as u32, fields_len: fields_len as u32, strict: *strict, lookup, req_inline, def_inline, wide_masks });
        (CompiledNode::Object(obj_id), any_def)
      }
      SchemaType::Union { variants } | SchemaType::OneOf { variants } => {
        let (all_mask, unique_by_kind, masks) = Masks::from_variants(variants);
        let tag = detect_tag(variants).map(|(field, hash, lookup)| {
          let (field_start, field_len) = self.push_str(field);
          let spans_start = self.str_spans.len() as u32;
          let (entries, table) = match lookup {
            TagLookup::Linear(entries) => (entries, None),
            TagLookup::Hashed { entries, table } => (entries, Some(table)),
          };
          let spans_len = entries.len() as u32;
          self.str_spans.reserve(entries.len());
          for (k, _) in entries {
            let span = self.push_str(k);
            self.str_spans.push(span);
          }
          CompiledTag { field_start, field_len, hash, spans_start, spans_len, table }
        });
        let variants_start = self.variants.len();
        let variants_len = variants.len();
        self.variants.resize(variants_start + variants_len, 0);
        let mut any_def = false;
        for (i, v) in variants.iter().enumerate() {
          let (vn, vhd) = self.compile_node(v);
          any_def |= vhd;
          self.variants[variants_start + i] = vn;
        }
        let uid = self.unions.len() as u32;
        self.unions.push(CompiledUnion { variants_start: variants_start as u32, variants_len: variants_len as u32, all_mask, unique_by_kind, masks, tag });
        let node = if matches!(schema, SchemaType::OneOf { .. }) { CompiledNode::OneOf(uid) } else { CompiledNode::Union(uid) };
        (node, any_def)
      }
    };
    self.nodes[idx] = node;
    self.has_defaults[idx] = has_def;
    (idx as u32, has_def)
  }
  fn pre_resolve_defaults(&mut self) {
    for di in 0..self.defaults.len() {
      let node = self.defaults[di].node;
      let mut max_d = 0usize;
      if let Ok(resolved) = self.resolve_for_precompile(node, &self.defaults[di].value, 0, &mut max_d)
        && max_d < MAX_SCHEMA_DEPTH
      {
        if let Cow::Owned(v) = resolved {
          self.defaults[di].value = v;
        }
        self.defaults[di].resolved_depth = Some(max_d as u8);
      }
    }
  }
  fn resolve_for_precompile<'a>(&'a self, node_id: u32, val: &'a ConfigValue, d: usize, max_d: &mut usize) -> Result<Cow<'a, ConfigValue>, ()> {
    if d >= MAX_SCHEMA_DEPTH {
      return Err(());
    }
    *max_d = (*max_d).max(d);
    match (self.nodes[node_id as usize], val) {
      (CompiledNode::Boolean, ConfigValue::Bool(_)) | (CompiledNode::Optional(_), ConfigValue::Null) => Ok(Cow::Borrowed(val)),
      (CompiledNode::Integer { min, max }, ConfigValue::Int(_) | ConfigValue::Float(_)) => {
        if check_i64_ok(val, min, max) {
          Ok(Cow::Borrowed(val))
        } else {
          Err(())
        }
      }
      (CompiledNode::Number { min, max, flags }, ConfigValue::Int(_) | ConfigValue::Float(_)) => {
        if check_f64_ok(val, min, max, flags) {
          Ok(Cow::Borrowed(val))
        } else {
          Err(())
        }
      }
      (CompiledNode::String { min_len, max_len }, ConfigValue::String(s)) => {
        if check_str_len_ok(s, min_len, max_len) {
          Ok(Cow::Borrowed(val))
        } else {
          Err(())
        }
      }
      (CompiledNode::StringOneOf(oi), ConfigValue::String(s)) => {
        let o = &self.one_ofs[oi as usize];
        if check_str_len_ok(s, o.min_len, o.max_len) && o.contains(self.strings.as_bytes(), &self.str_spans, s) { Ok(Cow::Borrowed(val)) } else { Err(()) }
      }
      (CompiledNode::Optional(inner), v) => self.resolve_for_precompile(inner, v, d + 1, max_d),
      _ => {
        // For compound defaults (Array/Object/Map/Union), use full resolver & measure value depth.
        let res = self.resolve_node::<true, true>(node_id, val, d).map_err(|_| ())?;
        *max_d = (*max_d).max(d + value_nesting_depth(res.as_ref()));
        Ok(res)
      }
    }
  }

  // ---- Zero-Cow Validation Path (8-byte ValRes<'a>) ----
  #[inline(always)]
  fn validate_at<'a>(&'a self, seg: Seg<'a>, node: u32, val: &'a ConfigValue, d: usize) -> ValRes<'a> {
    match self.validate_node(node, val, d) {
      Ok(()) => Ok(()),
      Err(mut e) => {
        e.rev_segs.push(seg);
        Err(e)
      }
    }
  }
  fn validate_object<'a>(&'a self, obj: &'a CompiledObject, entries: &'a ConfigObject, d: usize) -> ValRes<'a> {
    let fields = self.obj_fields(obj);
    let bytes = self.strings.as_bytes();
    if fields.len() <= 64 {
      let mut seen = 0u64;
      for (k, v) in entries {
        let Some(fi) = obj.find_field(bytes, fields, k) else {
          if obj.strict {
            return Err(RawError::boxed(format!("unknown field \"{k}\"")));
          }
          continue;
        };
        seen |= 1u64 << fi;
        let f = fields[fi];
        if let Err(mut e) = self.validate_node(f.node, v, d + 1) {
          e.rev_segs.push(Seg::Field(f.name(&self.strings)));
          return Err(e);
        }
      }
      let missing = obj.req_inline & !seen;
      if missing != 0 {
        let fi = missing.trailing_zeros() as usize;
        return Err(RawError::boxed(format!("missing required field \"{}\"", fields[fi].name(&self.strings))));
      }
      return Ok(());
    }
    let mut seen = vec![0u64; fields.len().div_ceil(64)];
    for (k, v) in entries {
      let Some(fi) = obj.find_field(bytes, fields, k) else {
        if obj.strict {
          return Err(RawError::boxed(format!("unknown field \"{k}\"")));
        }
        continue;
      };
      seen[fi >> 6] |= 1u64 << (fi & 63);
      let f = fields[fi];
      if let Err(mut e) = self.validate_node(f.node, v, d + 1) {
        e.rev_segs.push(Seg::Field(f.name(&self.strings)));
        return Err(e);
      }
    }
    if let Some(wide) = &obj.wide_masks {
      for (w, (&r, &sw)) in wide.0.iter().zip(&seen).enumerate() {
        let m = r & !sw;
        if m != 0 {
          let fi = (w << 6) + m.trailing_zeros() as usize;
          return Err(RawError::boxed(format!("missing required field \"{}\"", fields[fi].name(&self.strings))));
        }
      }
    }
    Ok(())
  }
  fn validate_union<'a, const EXCLUSIVE: bool>(&'a self, u: &'a CompiledUnion, v: &'a ConfigValue, d: usize) -> ValRes<'a> {
    let (kidx, vbit, at_limit) = (val_kind_idx(v), val_bit(v), d + 1 >= MAX_SCHEMA_DEPTH);
    let variants = self.union_variants(u);
    if at_limit || (u.all_mask & vbit) != 0 {
      if let (Some(t), ConfigValue::Object(entries)) = (&u.tag, v) {
        if let Some(idx) = entries.pos_hashed(t.field_name(&self.strings), t.hash).and_then(|i| entries[i].1.as_str()).and_then(|s| t.get(self.strings.as_bytes(), &self.str_spans, s))
          && self.validate_silent(variants[idx], v, d + 1)
        {
          return Ok(());
        }
      } else if !at_limit && u.unique_by_kind[kidx] != NO_UNIQUE {
        if self.validate_silent(variants[u.unique_by_kind[kidx] as usize], v, d + 1) {
          return Ok(());
        }
      } else {
        let mut matched_one = false;
        for (idx, &var_id) in variants.iter().enumerate() {
          if (at_limit || (u.masks.get(idx) & vbit) != 0) && self.validate_silent(var_id, v, d + 1) {
            if !EXCLUSIVE {
              return Ok(());
            }
            if matched_one {
              return Err(RawError::boxed(format!("value matched more than one oneOf variant for a {}", v.kind())));
            }
            matched_one = true;
          }
        }
        if matched_one {
          return Ok(());
        }
      }
    }
    let count = variants.len().min(MAX_UNION_REASONS);
    let mut reasons = Vec::with_capacity(count);
    for (idx, &var_id) in variants.iter().take(count).enumerate() {
      if !at_limit && (u.masks.get(idx) & vbit) == 0 {
        let (mut leaf, mut ld) = (var_id, d + 1);
        while let CompiledNode::Optional(inner) = self.nodes[leaf as usize]
          && ld < MAX_SCHEMA_DEPTH
        {
          (leaf, ld) = (inner, ld + 1);
        }
        reasons.push(("$".into(), format!("expected {}, got {}", self.nodes[leaf as usize].name(), v.kind())));
      } else if let Err(raw) = self.validate_node(var_id, v, d + 1) {
        let e = raw.into_schema_error();
        reasons.push((e.path, e.message));
      }
    }
    Err(Box::new(RawError { rev_segs: Vec::new(), msg: ErrorMsg::Union { kind: v.kind(), reasons, total: variants.len() } }))
  }
  fn validate_node<'a>(&'a self, node_id: u32, val: &'a ConfigValue, d: usize) -> ValRes<'a> {
    use ConfigValue as V;
    if d >= MAX_SCHEMA_DEPTH {
      return Err(RawError::boxed(format!("schema validation nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})")));
    }
    let node = self.nodes[node_id as usize];
    match (node, val) {
      (CompiledNode::Boolean, V::Bool(_)) | (CompiledNode::Optional(_), V::Null) => Ok(()),
      (CompiledNode::Integer { min, max }, V::Int(_) | V::Float(_)) => {
        if check_i64_ok(val, min, max) {
          Ok(())
        } else {
          Err(check_i64_err(val, min, max))
        }
      }
      (CompiledNode::Number { min, max, flags }, V::Int(_) | V::Float(_)) => {
        if check_f64_ok(val, min, max, flags) {
          Ok(())
        } else {
          Err(check_f64_err(val, min, max, flags))
        }
      }
      (CompiledNode::String { min_len, max_len }, V::String(s)) => {
        if check_str_len_ok(s, min_len, max_len) {
          Ok(())
        } else {
          Err(check_str_len_err(s, min_len, max_len))
        }
      }
      (CompiledNode::StringOneOf(oi), V::String(s)) => {
        let o = &self.one_ofs[oi as usize];
        if !check_str_len_ok(s, o.min_len, o.max_len) {
          return Err(check_str_len_err(s, o.min_len, o.max_len));
        }
        if !o.contains(self.strings.as_bytes(), &self.str_spans, s) {
          return Err(RawError::boxed(o.format_values(&self.strings, &self.str_spans)));
        }
        Ok(())
      }
      (CompiledNode::Array { items, max_items }, V::Array(arr)) => {
        if arr.len() > max_items {
          return Err(RawError::boxed(format!("more than {max_items} items")));
        }
        if arr.is_empty() {
          return Ok(());
        }
        if d + 1 >= MAX_SCHEMA_DEPTH {
          return Err(RawError::at(Seg::Index(0), format!("schema validation nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})")));
        }
        match self.nodes[items as usize] {
          CompiledNode::Integer { min, max } => {
            for (i, item) in arr.iter().enumerate() {
              if !check_i64_ok(item, min, max) {
                let mut e = check_i64_err(item, min, max);
                e.rev_segs.push(Seg::Index(i));
                return Err(e);
              }
            }
            Ok(())
          }
          CompiledNode::Boolean => {
            for (i, item) in arr.iter().enumerate() {
              if !matches!(item, V::Bool(_)) {
                return Err(RawError::at(Seg::Index(i), format!("expected boolean, got {}", item.kind())));
              }
            }
            Ok(())
          }
          CompiledNode::Number { min, max, flags } => {
            for (i, item) in arr.iter().enumerate() {
              if !check_f64_ok(item, min, max, flags) {
                let mut e = check_f64_err(item, min, max, flags);
                e.rev_segs.push(Seg::Index(i));
                return Err(e);
              }
            }
            Ok(())
          }
          CompiledNode::String { min_len, max_len } => {
            for (i, item) in arr.iter().enumerate() {
              let V::String(s) = item else {
                return Err(RawError::at(Seg::Index(i), format!("expected string, got {}", item.kind())));
              };
              if !check_str_len_ok(s, min_len, max_len) {
                let mut e = check_str_len_err(s, min_len, max_len);
                e.rev_segs.push(Seg::Index(i));
                return Err(e);
              }
            }
            Ok(())
          }
          CompiledNode::Object(obj_idx) => {
            let obj = &self.objects[obj_idx as usize];
            for (i, item) in arr.iter().enumerate() {
              let V::Object(entries) = item else {
                return Err(RawError::at(Seg::Index(i), format!("expected object, got {}", item.kind())));
              };
              if let Err(mut e) = self.validate_object(obj, entries, d + 1) {
                e.rev_segs.push(Seg::Index(i));
                return Err(e);
              }
            }
            Ok(())
          }
          _ => {
            for (i, item) in arr.iter().enumerate() {
              self.validate_at(Seg::Index(i), items, item, d + 1)?;
            }
            Ok(())
          }
        }
      }
      (CompiledNode::Object(obj_idx), V::Object(entries)) => self.validate_object(&self.objects[obj_idx as usize], entries, d),
      (CompiledNode::Map(values), V::Object(entries)) => {
        for (k, v) in entries {
          self.validate_at(Seg::Field(k), values, v, d + 1)?;
        }
        Ok(())
      }
      (CompiledNode::Optional(inner), v) => self.validate_node(inner, v, d + 1),
      (CompiledNode::Union(uid), v) => self.validate_union::<false>(&self.unions[uid as usize], v, d),
      (CompiledNode::OneOf(uid), v) => self.validate_union::<true>(&self.unions[uid as usize], v, d),
      (_, got) => Err(RawError::boxed(format!("expected {}, got {}", node.name(), got.kind()))),
    }
  }

  // ---- Silent 1-byte bool Validation Path (for Union/OneOf probing) ----
  fn validate_silent(&self, node_id: u32, val: &ConfigValue, d: usize) -> bool {
    use ConfigValue as V;
    if d >= MAX_SCHEMA_DEPTH {
      return false;
    }
    match (self.nodes[node_id as usize], val) {
      (CompiledNode::Boolean, V::Bool(_)) | (CompiledNode::Optional(_), V::Null) => true,
      (CompiledNode::Integer { min, max }, V::Int(_) | V::Float(_)) => check_i64_ok(val, min, max),
      (CompiledNode::Number { min, max, flags }, V::Int(_) | V::Float(_)) => check_f64_ok(val, min, max, flags),
      (CompiledNode::String { min_len, max_len }, V::String(s)) => check_str_len_ok(s, min_len, max_len),
      (CompiledNode::StringOneOf(oi), V::String(s)) => {
        let o = &self.one_ofs[oi as usize];
        check_str_len_ok(s, o.min_len, o.max_len) && o.contains(self.strings.as_bytes(), &self.str_spans, s)
      }
      (CompiledNode::Array { items, max_items }, V::Array(arr)) => arr.len() <= max_items && arr.iter().all(|item| self.validate_silent(items, item, d + 1)),
      (CompiledNode::Object(obj_idx), V::Object(entries)) => {
        let obj = &self.objects[obj_idx as usize];
        let fields = self.obj_fields(obj);
        if obj.strict && entries.len() > fields.len() {
          return false;
        }
        let bytes = self.strings.as_bytes();
        if fields.len() <= 64 {
          let mut seen = 0u64;
          for (k, v) in entries {
            let Some(fi) = obj.find_field(bytes, fields, k) else {
              if obj.strict {
                return false;
              }
              continue;
            };
            seen |= 1u64 << fi;
            if !self.validate_silent(fields[fi].node, v, d + 1) {
              return false;
            }
          }
          return (obj.req_inline & !seen) == 0;
        }
        let mut seen = vec![0u64; fields.len().div_ceil(64)];
        for (k, v) in entries {
          let Some(fi) = obj.find_field(bytes, fields, k) else {
            if obj.strict {
              return false;
            }
            continue;
          };
          seen[fi >> 6] |= 1u64 << (fi & 63);
          if !self.validate_silent(fields[fi].node, v, d + 1) {
            return false;
          }
        }
        obj.wide_masks.as_ref().is_none_or(|wide| wide.0.iter().zip(&seen).all(|(&r, &sw)| (r & !sw) == 0))
      }
      (CompiledNode::Map(values), V::Object(entries)) => entries.iter().all(|(_, v)| self.validate_silent(values, v, d + 1)),
      (CompiledNode::Optional(inner), v) => self.validate_silent(inner, v, d + 1),
      (CompiledNode::Union(uid), v) => self.validate_union_silent::<false>(&self.unions[uid as usize], v, d),
      (CompiledNode::OneOf(uid), v) => self.validate_union_silent::<true>(&self.unions[uid as usize], v, d),
      _ => false,
    }
  }
  fn validate_union_silent<const EXCLUSIVE: bool>(&self, u: &CompiledUnion, v: &ConfigValue, d: usize) -> bool {
    let (kidx, vbit, at_limit) = (val_kind_idx(v), val_bit(v), d + 1 >= MAX_SCHEMA_DEPTH);
    if !at_limit && (u.all_mask & vbit) == 0 {
      return false;
    }
    let variants = self.union_variants(u);
    if let (Some(t), ConfigValue::Object(entries)) = (&u.tag, v) {
      return entries
        .pos_hashed(t.field_name(&self.strings), t.hash)
        .and_then(|i| entries[i].1.as_str())
        .and_then(|s| t.get(self.strings.as_bytes(), &self.str_spans, s))
        .is_some_and(|idx| self.validate_silent(variants[idx], v, d + 1));
    }
    if !at_limit && u.unique_by_kind[kidx] != NO_UNIQUE {
      return self.validate_silent(variants[u.unique_by_kind[kidx] as usize], v, d + 1);
    }
    let mut matched_one = false;
    for (idx, &var_id) in variants.iter().enumerate() {
      if (at_limit || (u.masks.get(idx) & vbit) != 0) && self.validate_silent(var_id, v, d + 1) {
        if !EXCLUSIVE {
          return true;
        }
        if matched_one {
          return false;
        }
        matched_one = true;
      }
    }
    matched_one
  }

  // ---- Resolution Path (delegates to validate_node whenever !has_defaults) ----
  #[inline]
  fn resolve_at<'a, const SILENT: bool, const BUILD: bool>(&'a self, seg: Seg<'a>, node: u32, val: &'a ConfigValue, d: usize) -> ResVal<'a> {
    match self.resolve_node::<SILENT, BUILD>(node, val, d) {
      Ok(v) => Ok(v),
      Err(mut e) => {
        if !SILENT {
          e.rev_segs.push(seg);
        }
        Err(e)
      }
    }
  }
  fn resolve_field_default<'a, const SILENT: bool, const BUILD: bool>(&'a self, f: CompiledField, out_vec: Option<&mut Vec<(String, ConfigValue)>>, d: usize) -> ValRes<'a> {
    if f.default_idx == NO_UNIQUE {
      return Ok(());
    }
    let cd = &self.defaults[f.default_idx as usize];
    let fname = f.name(&self.strings);
    if let Some(rel_d) = cd.resolved_depth
      && d + 1 + usize::from(rel_d) < MAX_SCHEMA_DEPTH
    {
      if let Some(vec) = out_vec {
        vec.push((fname.to_owned(), cd.value.clone()));
      }
      return Ok(());
    }
    let res = self.resolve_at::<SILENT, BUILD>(Seg::Field(fname), f.node, &cd.value, d + 1)?;
    if let Some(vec) = out_vec {
      vec.push((fname.to_owned(), res.into_owned()));
    }
    Ok(())
  }
  fn resolve_object<'a, const SILENT: bool, const BUILD: bool>(&'a self, obj: &'a CompiledObject, entries: &'a ConfigObject, val: &'a ConfigValue, d: usize) -> ResVal<'a> {
    let fields = self.obj_fields(obj);
    let bytes = self.strings.as_bytes();
    if obj.strict && entries.len() > fields.len() && SILENT {
      return Err(RawError::boxed(String::new()));
    }
    let mut out: Option<Vec<(String, ConfigValue)>> = None;
    let target_cap = if BUILD { entries.len().max(fields.len()) } else { 0 };
    if fields.len() <= 64 {
      let mut seen = 0u64;
      for (i, (k, v)) in entries.iter().enumerate() {
        let Some(fi) = obj.find_field(bytes, fields, k) else {
          if obj.strict {
            return Err(if SILENT { RawError::boxed(String::new()) } else { RawError::boxed(format!("unknown field \"{k}\"")) });
          }
          continue;
        };
        seen |= 1u64 << fi;
        let f = fields[fi];
        if !self.has_defaults[f.node as usize] {
          if SILENT {
            if !self.validate_silent(f.node, v, d + 1) {
              return Err(RawError::boxed(String::new()));
            }
          } else if let Err(mut e) = self.validate_node(f.node, v, d + 1) {
            e.rev_segs.push(Seg::Field(f.name(&self.strings)));
            return Err(e);
          }
        } else {
          let res = match self.resolve_node::<SILENT, BUILD>(f.node, v, d + 1) {
            Ok(v) => v,
            Err(mut e) => {
              if !SILENT {
                e.rev_segs.push(Seg::Field(f.name(&self.strings)));
              }
              return Err(e);
            }
          };
          if BUILD && let Cow::Owned(u) = res {
            out.get_or_insert_with(|| {
              let mut vec = Vec::with_capacity(target_cap);
              vec.extend_from_slice(entries.as_slice());
              vec
            })[i]
              .1 = u;
          }
        }
      }
      let missing_req = obj.req_inline & !obj.def_inline & !seen;
      if missing_req != 0 {
        let fi = missing_req.trailing_zeros() as usize;
        return Err(if SILENT { RawError::boxed(String::new()) } else { RawError::boxed(format!("missing required field \"{}\"", fields[fi].name(&self.strings))) });
      }
      let mut rem_def = obj.def_inline & !seen;
      if rem_def != 0 {
        if BUILD {
          let vec = out.get_or_insert_with(|| {
            let mut v = Vec::with_capacity(target_cap);
            v.extend_from_slice(entries.as_slice());
            v
          });
          while rem_def != 0 {
            let fi = rem_def.trailing_zeros() as usize;
            rem_def &= rem_def - 1;
            self.resolve_field_default::<SILENT, true>(fields[fi], Some(vec), d)?;
          }
        } else {
          while rem_def != 0 {
            let fi = rem_def.trailing_zeros() as usize;
            rem_def &= rem_def - 1;
            self.resolve_field_default::<SILENT, false>(fields[fi], None, d)?;
          }
        }
      }
      return Ok(out.map_or(Cow::Borrowed(val), |e| Cow::Owned(ConfigValue::Object(ConfigObject::from_unique_entries(e)))));
    }
    let mut seen = vec![0u64; fields.len().div_ceil(64)];
    for (i, (k, v)) in entries.iter().enumerate() {
      let Some(fi) = obj.find_field(bytes, fields, k) else {
        if obj.strict {
          return Err(if SILENT { RawError::boxed(String::new()) } else { RawError::boxed(format!("unknown field \"{k}\"")) });
        }
        continue;
      };
      seen[fi >> 6] |= 1u64 << (fi & 63);
      let f = fields[fi];
      if !self.has_defaults[f.node as usize] {
        if SILENT {
          if !self.validate_silent(f.node, v, d + 1) {
            return Err(RawError::boxed(String::new()));
          }
        } else if let Err(mut e) = self.validate_node(f.node, v, d + 1) {
          e.rev_segs.push(Seg::Field(f.name(&self.strings)));
          return Err(e);
        }
      } else {
        let res = match self.resolve_node::<SILENT, BUILD>(f.node, v, d + 1) {
          Ok(v) => v,
          Err(mut e) => {
            if !SILENT {
              e.rev_segs.push(Seg::Field(f.name(&self.strings)));
            }
            return Err(e);
          }
        };
        if BUILD && let Cow::Owned(u) = res {
          out.get_or_insert_with(|| {
            let mut vec = Vec::with_capacity(target_cap);
            vec.extend_from_slice(entries.as_slice());
            vec
          })[i]
            .1 = u;
        }
      }
    }
    if let Some(wide) = &obj.wide_masks {
      for (w, ((&r, &ex), &sw)) in wide.0.iter().zip(&wide.1).zip(&seen).enumerate() {
        let m = r & !ex & !sw;
        if m != 0 {
          let fi = (w << 6) + m.trailing_zeros() as usize;
          return Err(if SILENT { RawError::boxed(String::new()) } else { RawError::boxed(format!("missing required field \"{}\"", fields[fi].name(&self.strings))) });
        }
      }
      for (w, (&dw, &sw)) in wide.1.iter().zip(&seen).enumerate() {
        let mut rem = dw & !sw;
        if rem != 0 {
          if BUILD {
            let vec = out.get_or_insert_with(|| {
              let mut v = Vec::with_capacity(target_cap);
              v.extend_from_slice(entries.as_slice());
              v
            });
            while rem != 0 {
              let fi = (w << 6) + rem.trailing_zeros() as usize;
              rem &= rem - 1;
              self.resolve_field_default::<SILENT, true>(fields[fi], Some(vec), d)?;
            }
          } else {
            while rem != 0 {
              let fi = (w << 6) + rem.trailing_zeros() as usize;
              rem &= rem - 1;
              self.resolve_field_default::<SILENT, false>(fields[fi], None, d)?;
            }
          }
        }
      }
    }
    Ok(out.map_or(Cow::Borrowed(val), |e| Cow::Owned(ConfigValue::Object(ConfigObject::from_unique_entries(e)))))
  }
  fn resolve_union<'a, const EXCLUSIVE: bool, const SILENT: bool, const BUILD: bool>(&'a self, u: &'a CompiledUnion, v: &'a ConfigValue, d: usize) -> ResVal<'a> {
    let (kidx, vbit, at_limit) = (val_kind_idx(v), val_bit(v), d + 1 >= MAX_SCHEMA_DEPTH);
    let variants = self.union_variants(u);
    let tagged = match (&u.tag, v) {
      (Some(t), ConfigValue::Object(entries)) => {
        Some(entries.pos_hashed(t.field_name(&self.strings), t.hash).and_then(|i| entries[i].1.as_str()).and_then(|s| t.get(self.strings.as_bytes(), &self.str_spans, s)))
      }
      _ => None,
    };
    if at_limit || (u.all_mask & vbit) != 0 {
      let range = match tagged {
        Some(Some(idx)) => idx..idx + 1,
        Some(None) => 0..0,
        None if !at_limit && u.unique_by_kind[kidx] != NO_UNIQUE => u.unique_by_kind[kidx] as usize..u.unique_by_kind[kidx] as usize + 1,
        None => 0..variants.len(),
      };
      let single = tagged.is_some() || (!at_limit && u.unique_by_kind[kidx] != NO_UNIQUE);
      let mut matched_one: Option<Cow<'a, ConfigValue>> = None;
      for idx in range {
        if single || at_limit || (u.masks.get(idx) & vbit) != 0 {
          if !EXCLUSIVE {
            if let Ok(matched) = self.resolve_node::<true, BUILD>(variants[idx], v, d + 1) {
              return Ok(matched);
            }
          } else if matched_one.is_none() {
            if let Ok(matched) = self.resolve_node::<true, BUILD>(variants[idx], v, d + 1) {
              if single {
                return Ok(matched);
              }
              matched_one = Some(matched);
            }
          } else if self.resolve_node::<true, false>(variants[idx], v, d + 1).is_ok() {
            return Err(if SILENT { RawError::boxed(String::new()) } else { RawError::boxed(format!("value matched more than one oneOf variant for a {}", v.kind())) });
          }
        }
      }
      if let Some(matched) = matched_one {
        return Ok(matched);
      }
    }
    if SILENT {
      return Err(RawError::boxed(String::new()));
    }
    let count = variants.len().min(MAX_UNION_REASONS);
    let mut reasons = Vec::with_capacity(count);
    for (idx, &var_id) in variants.iter().take(count).enumerate() {
      if !at_limit && (u.masks.get(idx) & vbit) == 0 {
        let (mut leaf, mut ld) = (var_id, d + 1);
        while let CompiledNode::Optional(inner) = self.nodes[leaf as usize]
          && ld < MAX_SCHEMA_DEPTH
        {
          (leaf, ld) = (inner, ld + 1);
        }
        reasons.push(("$".into(), format!("expected {}, got {}", self.nodes[leaf as usize].name(), v.kind())));
      } else if let Err(raw) = self.resolve_node::<false, false>(var_id, v, d + 1) {
        let e = raw.into_schema_error();
        reasons.push((e.path, e.message));
      }
    }
    Err(Box::new(RawError { rev_segs: Vec::new(), msg: ErrorMsg::Union { kind: v.kind(), reasons, total: variants.len() } }))
  }
  fn resolve_node<'a, const SILENT: bool, const BUILD: bool>(&'a self, node_id: u32, val: &'a ConfigValue, d: usize) -> ResVal<'a> {
    if !self.has_defaults[node_id as usize] {
      if SILENT {
        return if self.validate_silent(node_id, val, d) { Ok(Cow::Borrowed(val)) } else { Err(RawError::boxed(String::new())) };
      }
      self.validate_node(node_id, val, d)?;
      return Ok(Cow::Borrowed(val));
    }
    use ConfigValue as V;
    if d >= MAX_SCHEMA_DEPTH {
      return Err(if SILENT { RawError::boxed(String::new()) } else { RawError::boxed(format!("schema validation nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})")) });
    }
    let node = self.nodes[node_id as usize];
    match (node, val) {
      (CompiledNode::Optional(_), V::Null) => Ok(Cow::Borrowed(val)),
      (CompiledNode::Array { items, max_items }, V::Array(arr)) => {
        if arr.len() > max_items {
          return Err(if SILENT { RawError::boxed(String::new()) } else { RawError::boxed(format!("more than {max_items} items")) });
        }
        let mut out: Option<Vec<ConfigValue>> = None;
        for (i, item) in arr.iter().enumerate() {
          let res = self.resolve_at::<SILENT, BUILD>(Seg::Index(i), items, item, d + 1)?;
          if BUILD && (out.is_some() || matches!(res, Cow::Owned(_))) {
            cow_push(&mut out, arr, i, res.into_owned());
          }
        }
        Ok(out.map_or(Cow::Borrowed(val), |a| Cow::Owned(V::Array(a))))
      }
      (CompiledNode::Object(obj_idx), V::Object(entries)) => self.resolve_object::<SILENT, BUILD>(&self.objects[obj_idx as usize], entries, val, d),
      (CompiledNode::Map(values), V::Object(entries)) => {
        let mut out: Option<Vec<(String, ConfigValue)>> = None;
        for (i, (k, v)) in entries.iter().enumerate() {
          let res = self.resolve_at::<SILENT, BUILD>(Seg::Field(k), values, v, d + 1)?;
          if BUILD && (out.is_some() || matches!(res, Cow::Owned(_))) {
            cow_push(&mut out, entries, i, (k.clone(), res.into_owned()));
          }
        }
        Ok(out.map_or(Cow::Borrowed(val), |e| Cow::Owned(V::Object(ConfigObject::from_unique_entries(e)))))
      }
      (CompiledNode::Optional(inner), v) => self.resolve_node::<SILENT, BUILD>(inner, v, d + 1),
      (CompiledNode::Union(uid), v) => self.resolve_union::<false, SILENT, BUILD>(&self.unions[uid as usize], v, d),
      (CompiledNode::OneOf(uid), v) => self.resolve_union::<true, SILENT, BUILD>(&self.unions[uid as usize], v, d),
      (_, got) => Err(if SILENT { RawError::boxed(String::new()) } else { RawError::boxed(format!("expected {}, got {}", node.name(), got.kind())) }),
    }
  }
  pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> {
    self.validate_node(0, value, 0).map_err(|e| e.into_schema_error())
  }
  pub fn resolve(&self, value: &ConfigValue) -> Result<ConfigValue, SchemaError> {
    if !self.has_defaults[0] {
      self.validate_node(0, value, 0).map_err(|e| e.into_schema_error())?;
      return Ok(value.clone());
    }
    self.resolve_node::<false, true>(0, value, 0).map(Cow::into_owned).map_err(|e| e.into_schema_error())
  }
}

fn value_nesting_depth(val: &ConfigValue) -> usize {
  match val {
    ConfigValue::Array(a) => 1 + a.iter().map(value_nesting_depth).max().unwrap_or(0),
    ConfigValue::Object(o) => 1 + o.iter().map(|(_, v)| value_nesting_depth(v)).max().unwrap_or(0),
    _ => 0,
  }
}

impl SchemaType {
  pub fn compile(&self) -> CompiledSchema {
    let mut compiled = CompiledSchema {
      nodes: Vec::with_capacity(16),
      has_defaults: Vec::with_capacity(16),
      objects: Vec::new(),
      fields: Vec::new(),
      defaults: Vec::new(),
      unions: Vec::new(),
      variants: Vec::new(),
      one_ofs: Vec::new(),
      strings: String::new(),
      str_spans: Vec::new(),
    };
    compiled.compile_node(self);
    if !compiled.defaults.is_empty() {
      compiled.pre_resolve_defaults();
    }
    compiled
  }
  pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> {
    validate_schema(self, value, &mut EvalCtx::default(), 0).map_err(|e| e.into_schema_error())
  }
  pub fn resolve(&self, value: &ConfigValue) -> Result<ConfigValue, SchemaError> {
    resolve_schema::<false, true>(self, value, &mut EvalCtx::default(), 0).map(Cow::into_owned).map_err(|e| e.into_schema_error())
  }
}
