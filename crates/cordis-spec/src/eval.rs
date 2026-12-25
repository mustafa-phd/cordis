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
impl<'a> RawError<'a> {
  #[cold]
  #[inline(never)]
  fn new(message: String) -> Self {
    Self { rev_segs: Vec::new(), msg: ErrorMsg::Plain(message) }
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

#[derive(Debug, Clone)]
enum Masks {
  Inline([u8; INLINE_MASKS]),
  Heap(Vec<u8>),
}
impl Masks {
  fn from_variants(variants: &[SchemaType]) -> (u8, Self) {
    let mut all = 0u8;
    if variants.len() <= INLINE_MASKS {
      let mut arr = [0u8; INLINE_MASKS];
      for (i, v) in variants.iter().enumerate() {
        let m = compute_kind_mask(v, 0);
        arr[i] = m;
        all |= m;
      }
      (all, Self::Inline(arr))
    } else {
      let mut vec = Vec::with_capacity(variants.len());
      for v in variants {
        let m = compute_kind_mask(v, 0);
        vec.push(m);
        all |= m;
      }
      (all, Self::Heap(vec))
    }
  }
  #[inline]
  fn get(&self, idx: usize) -> u8 {
    match self {
      Self::Inline(arr) => arr[idx],
      Self::Heap(v) => v[idx],
    }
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

struct UnionPlan<'a> {
  all_mask: u8,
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

#[derive(Default)]
struct EvalCtx<'a> {
  unions: Vec<(usize, UnionPlan<'a>)>,
  one_ofs: Vec<(usize, OneOfIndex<'a>)>,
  seen_one_of: Option<usize>,
}
impl<'a> EvalCtx<'a> {
  #[inline]
  fn union_plan_idx(&mut self, variants: &'a [SchemaType]) -> usize {
    let key = variants.as_ptr() as usize;
    if let Some(i) = self.unions.iter().position(|(k, _)| *k == key) {
      return i;
    }
    let (all_mask, masks) = Masks::from_variants(variants);
    let plan = UnionPlan { all_mask, masks, tag: detect_tag(variants) };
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
}

#[inline]
fn val_bit(v: &ConfigValue) -> u8 {
  match v {
    ConfigValue::Null => 1,
    ConfigValue::Bool(_) => 2,
    ConfigValue::Int(_) | ConfigValue::Float(_) => 4,
    ConfigValue::String(_) => 8,
    ConfigValue::Array(_) => 16,
    ConfigValue::Object(_) => 32,
  }
}
#[inline]
fn extract_string_tag(field: &Field) -> Option<&str> {
  match &field.schema {
    SchemaType::String { one_of: Some(vals), .. } if field.required && field.default.is_none() && vals.len() == 1 => Some(&vals[0]),
    _ => None,
  }
}
enum EvalErr<'a> {
  Silent,
  Full(Box<RawError<'a>>),
}
impl<'a> EvalErr<'a> {
  #[cold]
  #[inline(never)]
  fn into_schema_error(self) -> SchemaError {
    match self {
      Self::Silent => SchemaError { path: String::new(), message: String::new() },
      Self::Full(e) => e.into_schema_error(),
    }
  }
}
#[inline]
fn fail<'a, T, const SILENT: bool>(msg: impl FnOnce() -> String) -> Result<T, EvalErr<'a>> {
  Err(if SILENT { EvalErr::Silent } else { EvalErr::Full(Box::new(RawError::new(msg()))) })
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
#[inline]
fn eval_at<'a, const RESOLVE: bool, const SILENT: bool, const BUILD: bool>(
  seg: Seg<'a>, schema: &'a SchemaType, val: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize,
) -> Result<Cow<'a, ConfigValue>, EvalErr<'a>> {
  match eval::<RESOLVE, SILENT, BUILD>(schema, val, ctx, d) {
    Ok(v) => Ok(v),
    Err(mut e) => {
      if !SILENT && let EvalErr::Full(ref mut raw) = e {
        raw.rev_segs.push(seg);
      }
      Err(e)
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
      match table.lookup_or_empty(hash_str(tag), |i| entries[i].0 == tag) {
        Ok(_) => continue 'cand,
        Err(slot_pos) => {
          table.set_slot(slot_pos, entries.len());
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
#[inline]
fn check_number<'a, T: fmt::Display, const SILENT: bool>(
  val: &'a ConfigValue, min: Option<(Option<Ordering>, T)>, max: Option<(Option<Ordering>, T)>, integer: bool,
) -> Result<Cow<'a, ConfigValue>, EvalErr<'a>> {
  if let ConfigValue::Float(f) = *val {
    let in_i64 = (I64_MIN_F64..-I64_MIN_F64).contains(&f);
    if !f.is_finite() {
      return fail::<_, SILENT>(|| format!("expected finite number, got {f}"));
    } else if integer && in_i64 && (f as i64) as f64 != f {
      return fail::<_, SILENT>(|| format!("expected integer, got {f}"));
    } else if integer && !in_i64 {
      return fail::<_, SILENT>(|| format!("{f} is outside 64-bit signed integer range"));
    }
  }
  for (bound, bad, label, kind) in [(min, Ordering::Less, "below the minimum", "minimum"), (max, Ordering::Greater, "above the maximum", "maximum")] {
    if let Some((ord, m)) = bound {
      if ord == Some(bad) {
        return fail::<_, SILENT>(|| {
          format!(
            "{} is {label} {m}",
            match val {
              ConfigValue::Int(i) => i.to_string(),
              ConfigValue::Float(f) => f.to_string(),
              _ => String::new(),
            }
          )
        });
      } else if ord.is_none() {
        return fail::<_, SILENT>(|| format!("invalid {kind} bound {m}"));
      }
    }
  }
  Ok(Cow::Borrowed(val))
}
#[inline]
fn check_f64_number<'a, const SILENT: bool>(val: &'a ConfigValue, min: Option<f64>, max: Option<f64>, integer: bool) -> Result<Cow<'a, ConfigValue>, EvalErr<'a>> {
  let cmp = |b: f64| match *val {
    ConfigValue::Int(i) => (cmp_i64_f64(i, b), b),
    ConfigValue::Float(f) => (f.partial_cmp(&b), b),
    _ => (None, b),
  };
  check_number::<f64, SILENT>(val, min.map(cmp), max.map(cmp), integer)
}
#[inline]
fn check_i64_number<'a, const SILENT: bool>(val: &'a ConfigValue, min: Option<i64>, max: Option<i64>) -> Result<Cow<'a, ConfigValue>, EvalErr<'a>> {
  let cmp = |b: i64| match *val {
    ConfigValue::Int(i) => (Some(i.cmp(&b)), b),
    ConfigValue::Float(f) => (cmp_i64_f64(b, f).map(Ordering::reverse), b),
    _ => (None, b),
  };
  check_number::<i64, SILENT>(val, min.map(cmp), max.map(cmp), true)
}
#[inline]
fn check_string_len<'a, const SILENT: bool>(s: &str, min_len: Option<usize>, max_len: Option<usize>) -> Result<(), EvalErr<'a>> {
  let need_min = min_len.is_some_and(|m| s.len() < m.saturating_mul(4));
  let need_max = max_len.is_some_and(|m| s.len() > m);
  if need_min || need_max {
    let len = if s.is_ascii() || min_len.is_some_and(|m| s.len() < m) { s.len() } else { s.chars().count() };
    if let Some(m) = min_len
      && len < m
    {
      return fail::<_, SILENT>(|| format!("string shorter than {m} chars"));
    }
    if let Some(m) = max_len
      && len > m
    {
      return fail::<_, SILENT>(|| format!("string longer than {m} chars"));
    }
  }
  Ok(())
}
fn eval_object<'a, const RESOLVE: bool, const SILENT: bool, const BUILD: bool>(
  fields: &'a BTreeMap<String, Field>, strict: bool, entries: &'a ConfigObject, val: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize,
) -> Result<Cow<'a, ConfigValue>, EvalErr<'a>> {
  if strict && entries.len() > fields.len() && SILENT {
    return fail::<_, true>(String::new);
  }
  let (mut out, mut matched): (Option<Vec<(String, ConfigValue)>>, usize) = (None, 0);
  let target_cap = if BUILD { entries.len().max(fields.len()) } else { 0 };
  for (k, f) in fields {
    match (matched < entries.len()).then(|| entries.pos(k)).flatten() {
      Some(i) => {
        matched += 1;
        let res = eval_at::<RESOLVE, SILENT, BUILD>(Seg::Field(k), &f.schema, &entries[i].1, ctx, d + 1)?;
        if BUILD && let Cow::Owned(u) = res {
          out.get_or_insert_with(|| {
            let mut v = Vec::with_capacity(target_cap);
            v.extend_from_slice(entries.as_slice());
            v
          })[i]
            .1 = u;
        }
      }
      None if RESOLVE && let Some(def) = &f.default => {
        let res = eval_at::<true, SILENT, BUILD>(Seg::Field(k), &f.schema, def, ctx, d + 1)?;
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
      None if f.required => return fail::<_, SILENT>(|| format!("missing required field \"{k}\"")),
      None => {}
    }
  }
  if strict
    && matched != entries.len()
    && let Some((u, _)) = entries.iter().find(|(u, _)| !fields.contains_key(u))
  {
    return fail::<_, SILENT>(|| format!("unknown field \"{u}\""));
  }
  Ok(out.map_or(Cow::Borrowed(val), |e| Cow::Owned(ConfigValue::Object(ConfigObject::from_unique_entries(e)))))
}
fn eval_union<'a, const EXCLUSIVE: bool, const RESOLVE: bool, const SILENT: bool, const BUILD: bool>(
  variants: &'a [SchemaType], v: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize,
) -> Result<Cow<'a, ConfigValue>, EvalErr<'a>> {
  let (vbit, at_limit, plan_idx) = (val_bit(v), d + 1 >= MAX_SCHEMA_DEPTH, ctx.union_plan_idx(variants));
  let (all_mask, tagged) = {
    let plan = &ctx.unions[plan_idx].1;
    let tagged = match (&plan.tag, v) {
      (Some((tk, th, map)), ConfigValue::Object(entries)) => Some(entries.pos_hashed(tk, *th).and_then(|i| entries[i].1.as_str()).and_then(|s| map.get(s))),
      _ => None,
    };
    (plan.all_mask, tagged)
  };
  if at_limit || (all_mask & vbit) != 0 {
    let range = match tagged {
      Some(Some(idx)) => idx..idx + 1,
      Some(None) => 0..0,
      None => 0..variants.len(),
    };
    let mut matched_one: Option<Cow<'a, ConfigValue>> = None;
    for idx in range {
      if tagged.is_some() || at_limit || (ctx.unions[plan_idx].1.masks.get(idx) & vbit) != 0 {
        if !EXCLUSIVE {
          if let Ok(matched) = eval::<RESOLVE, true, BUILD>(&variants[idx], v, ctx, d + 1) {
            return Ok(matched);
          }
        } else if matched_one.is_none() {
          if let Ok(matched) = eval::<RESOLVE, true, BUILD>(&variants[idx], v, ctx, d + 1) {
            if tagged.is_some() {
              return Ok(matched);
            }
            matched_one = Some(matched);
          }
        } else if eval::<RESOLVE, true, false>(&variants[idx], v, ctx, d + 1).is_ok() {
          return fail::<_, SILENT>(|| format!("value matched more than one oneOf variant for a {}", v.kind()));
        }
      }
    }
    if let Some(matched) = matched_one {
      return Ok(matched);
    }
  }
  if SILENT {
    return fail::<_, true>(String::new);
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
    } else if let Err(raw) = eval::<RESOLVE, false, false>(var, v, ctx, d + 1) {
      let e = raw.into_schema_error();
      reasons.push((e.path, e.message));
    }
  }
  Err(EvalErr::Full(Box::new(RawError { rev_segs: Vec::new(), msg: ErrorMsg::Union { kind: v.kind(), reasons, total: variants.len() } })))
}
fn eval<'a, const RESOLVE: bool, const SILENT: bool, const BUILD: bool>(schema: &'a SchemaType, val: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize) -> Result<Cow<'a, ConfigValue>, EvalErr<'a>> {
  use ConfigValue as V;
  if d >= MAX_SCHEMA_DEPTH {
    return fail::<_, SILENT>(|| format!("schema validation nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})"));
  }
  match (schema, val) {
    (SchemaType::Boolean, V::Bool(_)) | (SchemaType::Optional { .. }, V::Null) => Ok(Cow::Borrowed(val)),
    (SchemaType::Number { min, max, integer }, V::Int(_) | V::Float(_)) => check_f64_number::<SILENT>(val, *min, *max, *integer),
    (SchemaType::Integer { min, max }, V::Int(_) | V::Float(_)) => check_i64_number::<SILENT>(val, *min, *max),
    (SchemaType::String { min_len, max_len, one_of }, V::String(s)) => {
      check_string_len::<SILENT>(s, *min_len, *max_len)?;
      if let Some(a) = one_of
        && !ctx.one_of_contains(a, s)
      {
        return fail::<_, SILENT>(|| format!("value must be one of {a:?}"));
      }
      Ok(Cow::Borrowed(val))
    }
    (SchemaType::Array { items, max_items }, V::Array(arr)) => {
      if let Some(m) = *max_items
        && arr.len() > m
      {
        return fail::<_, SILENT>(|| format!("more than {m} items"));
      }
      let mut out: Option<Vec<ConfigValue>> = None;
      for (i, item) in arr.iter().enumerate() {
        let res = eval_at::<RESOLVE, SILENT, BUILD>(Seg::Index(i), items, item, ctx, d + 1)?;
        if BUILD && (out.is_some() || matches!(res, Cow::Owned(_))) {
          cow_push(&mut out, arr, i, res.into_owned());
        }
      }
      Ok(out.map_or(Cow::Borrowed(val), |a| Cow::Owned(V::Array(a))))
    }
    (SchemaType::Object { fields, strict }, V::Object(entries)) => eval_object::<RESOLVE, SILENT, BUILD>(fields, *strict, entries, val, ctx, d),
    (SchemaType::Map { values }, V::Object(entries)) => {
      let mut out: Option<Vec<(String, ConfigValue)>> = None;
      for (i, (k, v)) in entries.iter().enumerate() {
        let res = eval_at::<RESOLVE, SILENT, BUILD>(Seg::Field(k), values, v, ctx, d + 1)?;
        if BUILD && (out.is_some() || matches!(res, Cow::Owned(_))) {
          cow_push(&mut out, entries, i, (k.clone(), res.into_owned()));
        }
      }
      Ok(out.map_or(Cow::Borrowed(val), |e| Cow::Owned(V::Object(ConfigObject::from_unique_entries(e)))))
    }
    (SchemaType::Optional { inner }, v) => eval::<RESOLVE, SILENT, BUILD>(inner, v, ctx, d + 1),
    (SchemaType::Union { variants }, v) => eval_union::<false, RESOLVE, SILENT, BUILD>(variants, v, ctx, d),
    (SchemaType::OneOf { variants }, v) => eval_union::<true, RESOLVE, SILENT, BUILD>(variants, v, ctx, d),
    (_, got) => fail::<_, SILENT>(|| format!("expected {}, got {}", schema.name(), got.kind())),
  }
}

#[derive(Debug, Clone)]
enum FieldMask {
  Inline(u64),
  Heap(Vec<u64>),
}
impl FieldMask {
  fn new(len: usize) -> Self {
    if len <= 64 { Self::Inline(0) } else { Self::Heap(vec![0; len.div_ceil(64)]) }
  }
  #[inline]
  fn set(&mut self, i: usize) {
    match self {
      Self::Inline(m) => *m |= 1u64 << i,
      Self::Heap(v) => v[i >> 6] |= 1u64 << (i & 63),
    }
  }
  #[inline]
  fn first_missing(&self, seen: &Self, exclude: Option<&Self>) -> Option<usize> {
    match (self, seen, exclude) {
      (Self::Inline(req), Self::Inline(s), None) => {
        let m = *req & !*s;
        (m != 0).then(|| m.trailing_zeros() as usize)
      }
      (Self::Inline(req), Self::Inline(s), Some(Self::Inline(ex))) => {
        let m = *req & !*ex & !*s;
        (m != 0).then(|| m.trailing_zeros() as usize)
      }
      (Self::Heap(req), Self::Heap(s), ex) => {
        for (w, (&r, &sw)) in req.iter().zip(s).enumerate() {
          let ex_w = match ex {
            Some(Self::Heap(ev)) => ev[w],
            _ => 0,
          };
          let m = r & !ex_w & !sw;
          if m != 0 {
            return Some((w << 6) + m.trailing_zeros() as usize);
          }
        }
        None
      }
      _ => None,
    }
  }
  #[inline]
  fn try_for_each_missing<E>(&self, seen: &Self, mut f: impl FnMut(usize) -> Result<(), E>) -> Result<(), E> {
    match (self, seen) {
      (Self::Inline(mask), Self::Inline(s)) => {
        let mut rem = *mask & !*s;
        while rem != 0 {
          let i = rem.trailing_zeros() as usize;
          rem &= rem - 1;
          f(i)?;
        }
      }
      (Self::Heap(mask), Self::Heap(s)) => {
        for (w, (&mw, &sw)) in mask.iter().zip(s).enumerate() {
          let mut rem = mw & !sw;
          while rem != 0 {
            let i = (w << 6) + rem.trailing_zeros() as usize;
            rem &= rem - 1;
            f(i)?;
          }
        }
      }
      _ => {}
    }
    Ok(())
  }
}

#[derive(Debug, Clone)]
struct CompiledOneOf {
  values: Vec<String>,
  table: Option<SlotTable>,
}
impl CompiledOneOf {
  fn compile(values: &[String]) -> Self {
    let table = (values.len() >= ONE_OF_INDEX_THRESHOLD).then(|| SlotTable::build(values.len(), |i| hash_str(&values[i])));
    Self { values: values.to_vec(), table }
  }
  #[inline]
  fn contains(&self, s: &str) -> bool {
    match &self.table {
      None => self.values.iter().any(|x| x == s),
      Some(t) => t.get_hashed(hash_str(s), |i| self.values[i] == s).is_some(),
    }
  }
}

#[derive(Debug, Clone)]
struct CompiledTag {
  field: String,
  hash: u64,
  entries: Vec<(String, usize)>,
  table: Option<SlotTable>,
}
impl CompiledTag {
  #[inline]
  fn get(&self, key: &str) -> Option<usize> {
    match &self.table {
      None => self.entries.iter().find_map(|(k, idx)| (k == key).then_some(*idx)),
      Some(t) => t.get_hashed(hash_str(key), |i| self.entries[i].0 == key).map(|i| self.entries[i].1),
    }
  }
}

#[derive(Debug, Clone)]
struct CompiledUnion {
  variants: Vec<u32>,
  all_mask: u8,
  masks: Masks,
  tag: Option<CompiledTag>,
}

#[derive(Debug, Clone)]
struct CompiledField {
  name: String,
  node: u32,
  default: Option<ConfigValue>,
}

#[derive(Debug, Clone)]
struct CompiledObject {
  fields: Vec<CompiledField>,
  strict: bool,
  lookup: Option<SlotTable>,
  req_mask: FieldMask,
  def_mask: FieldMask,
}
impl CompiledObject {
  #[inline]
  fn find_field(&self, key: &str) -> Option<usize> {
    match &self.lookup {
      None => self.fields.iter().position(|f| f.name == key),
      Some(t) => t.get_hashed(hash_str(key), |i| self.fields[i].name == key),
    }
  }
}

#[derive(Debug, Clone)]
enum CompiledNode {
  Boolean,
  Number { min: Option<f64>, max: Option<f64>, integer: bool },
  Integer { min: Option<i64>, max: Option<i64> },
  String { min_len: Option<usize>, max_len: Option<usize>, one_of: Option<CompiledOneOf> },
  Array { items: u32, max_items: Option<usize> },
  Object(Box<CompiledObject>),
  Union(Box<CompiledUnion>),
  OneOf(Box<CompiledUnion>),
  Optional { inner: u32 },
  Map { values: u32 },
}
impl CompiledNode {
  fn name(&self) -> &'static str {
    match self {
      Self::Boolean => "boolean",
      Self::Number { .. } | Self::Integer { .. } => "number",
      Self::String { .. } => "string",
      Self::Array { .. } => "array",
      Self::Object(_) => "object",
      Self::Union(_) => "union",
      Self::OneOf(_) => "oneOf",
      Self::Optional { .. } => "optional",
      Self::Map { .. } => "map",
    }
  }
}

#[derive(Debug, Clone)]
pub struct CompiledSchema {
  nodes: Vec<CompiledNode>,
}
impl CompiledSchema {
  fn compile_node(schema: &SchemaType, nodes: &mut Vec<CompiledNode>) -> u32 {
    let idx = nodes.len();
    nodes.push(CompiledNode::Boolean);
    let node = match schema {
      SchemaType::Boolean => CompiledNode::Boolean,
      SchemaType::Number { min, max, integer } => CompiledNode::Number { min: *min, max: *max, integer: *integer },
      SchemaType::Integer { min, max } => CompiledNode::Integer { min: *min, max: *max },
      SchemaType::String { min_len, max_len, one_of } => CompiledNode::String { min_len: *min_len, max_len: *max_len, one_of: one_of.as_deref().map(CompiledOneOf::compile) },
      SchemaType::Array { items, max_items } => CompiledNode::Array { items: Self::compile_node(items, nodes), max_items: *max_items },
      SchemaType::Optional { inner } => CompiledNode::Optional { inner: Self::compile_node(inner, nodes) },
      SchemaType::Map { values } => CompiledNode::Map { values: Self::compile_node(values, nodes) },
      SchemaType::Object { fields, strict } => {
        let mut cfields = Vec::with_capacity(fields.len());
        let (mut req_mask, mut def_mask) = (FieldMask::new(fields.len()), FieldMask::new(fields.len()));
        for (i, (k, f)) in fields.iter().enumerate() {
          if f.required {
            req_mask.set(i);
          }
          if f.default.is_some() {
            def_mask.set(i);
          }
          cfields.push(CompiledField { name: k.clone(), node: Self::compile_node(&f.schema, nodes), default: f.default.clone() });
        }
        let lookup = (cfields.len() > OBJECT_FIELD_HASH_THRESHOLD).then(|| SlotTable::build(cfields.len(), |i| hash_str(&cfields[i].name)));
        CompiledNode::Object(Box::new(CompiledObject { fields: cfields, strict: *strict, lookup, req_mask, def_mask }))
      }
      SchemaType::Union { variants } | SchemaType::OneOf { variants } => {
        let (all_mask, masks) = Masks::from_variants(variants);
        let tag = detect_tag(variants).map(|(field, hash, lookup)| match lookup {
          TagLookup::Linear(entries) => CompiledTag { field: field.to_owned(), hash, entries: entries.into_iter().map(|(k, i)| (k.to_owned(), i)).collect(), table: None },
          TagLookup::Hashed { entries, table } => CompiledTag { field: field.to_owned(), hash, entries: entries.into_iter().map(|(k, i)| (k.to_owned(), i)).collect(), table: Some(table) },
        });
        let cvariants = variants.iter().map(|v| Self::compile_node(v, nodes)).collect();
        let compiled = Box::new(CompiledUnion { variants: cvariants, all_mask, masks, tag });
        if matches!(schema, SchemaType::OneOf { .. }) { CompiledNode::OneOf(compiled) } else { CompiledNode::Union(compiled) }
      }
    };
    nodes[idx] = node;
    idx as u32
  }
  #[inline]
  fn eval_at<'a, const RESOLVE: bool, const SILENT: bool, const BUILD: bool>(&'a self, seg: Seg<'a>, node: u32, val: &'a ConfigValue, d: usize) -> Result<Cow<'a, ConfigValue>, EvalErr<'a>> {
    match self.eval_node::<RESOLVE, SILENT, BUILD>(node, val, d) {
      Ok(v) => Ok(v),
      Err(mut e) => {
        if !SILENT && let EvalErr::Full(ref mut raw) = e {
          raw.rev_segs.push(seg);
        }
        Err(e)
      }
    }
  }
  fn eval_object<'a, const RESOLVE: bool, const SILENT: bool, const BUILD: bool>(
    &'a self, obj: &'a CompiledObject, entries: &'a ConfigObject, val: &'a ConfigValue, d: usize,
  ) -> Result<Cow<'a, ConfigValue>, EvalErr<'a>> {
    if obj.strict && entries.len() > obj.fields.len() && SILENT {
      return fail::<_, true>(String::new);
    }
    let mut seen = FieldMask::new(obj.fields.len());
    let mut out: Option<Vec<(String, ConfigValue)>> = None;
    let target_cap = if BUILD { entries.len().max(obj.fields.len()) } else { 0 };
    for (i, (k, v)) in entries.iter().enumerate() {
      let Some(fi) = obj.find_field(k) else {
        if obj.strict {
          return fail::<_, SILENT>(|| format!("unknown field \"{k}\""));
        }
        continue;
      };
      seen.set(fi);
      let f = &obj.fields[fi];
      let res = self.eval_at::<RESOLVE, SILENT, BUILD>(Seg::Field(&f.name), f.node, v, d + 1)?;
      if BUILD && let Cow::Owned(u) = res {
        out.get_or_insert_with(|| {
          let mut vec = Vec::with_capacity(target_cap);
          vec.extend_from_slice(entries.as_slice());
          vec
        })[i]
          .1 = u;
      }
    }
    if let Some(fi) = obj.req_mask.first_missing(&seen, RESOLVE.then_some(&obj.def_mask)) {
      return fail::<_, SILENT>(|| format!("missing required field \"{}\"", obj.fields[fi].name));
    }
    if RESOLVE {
      obj.def_mask.try_for_each_missing(&seen, |fi| {
        let f = &obj.fields[fi];
        let Some(def) = &f.default else { return Ok(()) };
        let res = self.eval_at::<true, SILENT, BUILD>(Seg::Field(&f.name), f.node, def, d + 1)?;
        if BUILD {
          out
            .get_or_insert_with(|| {
              let mut vec = Vec::with_capacity(target_cap);
              vec.extend_from_slice(entries.as_slice());
              vec
            })
            .push((f.name.clone(), res.into_owned()));
        }
        Ok(())
      })?;
    }
    Ok(out.map_or(Cow::Borrowed(val), |e| Cow::Owned(ConfigValue::Object(ConfigObject::from_unique_entries(e)))))
  }
  fn eval_union<'a, const EXCLUSIVE: bool, const RESOLVE: bool, const SILENT: bool, const BUILD: bool>(
    &'a self, u: &'a CompiledUnion, v: &'a ConfigValue, d: usize,
  ) -> Result<Cow<'a, ConfigValue>, EvalErr<'a>> {
    let (vbit, at_limit) = (val_bit(v), d + 1 >= MAX_SCHEMA_DEPTH);
    let tagged = match (&u.tag, v) {
      (Some(t), ConfigValue::Object(entries)) => Some(entries.pos_hashed(&t.field, t.hash).and_then(|i| entries[i].1.as_str()).and_then(|s| t.get(s))),
      _ => None,
    };
    if at_limit || (u.all_mask & vbit) != 0 {
      let range = match tagged {
        Some(Some(idx)) => idx..idx + 1,
        Some(None) => 0..0,
        None => 0..u.variants.len(),
      };
      let mut matched_one: Option<Cow<'a, ConfigValue>> = None;
      for idx in range {
        if tagged.is_some() || at_limit || (u.masks.get(idx) & vbit) != 0 {
          if !EXCLUSIVE {
            if let Ok(matched) = self.eval_node::<RESOLVE, true, BUILD>(u.variants[idx], v, d + 1) {
              return Ok(matched);
            }
          } else if matched_one.is_none() {
            if let Ok(matched) = self.eval_node::<RESOLVE, true, BUILD>(u.variants[idx], v, d + 1) {
              if tagged.is_some() {
                return Ok(matched);
              }
              matched_one = Some(matched);
            }
          } else if self.eval_node::<RESOLVE, true, false>(u.variants[idx], v, d + 1).is_ok() {
            return fail::<_, SILENT>(|| format!("value matched more than one oneOf variant for a {}", v.kind()));
          }
        }
      }
      if let Some(matched) = matched_one {
        return Ok(matched);
      }
    }
    if SILENT {
      return fail::<_, true>(String::new);
    }
    let count = u.variants.len().min(MAX_UNION_REASONS);
    let mut reasons = Vec::with_capacity(count);
    for (idx, &var_id) in u.variants.iter().take(count).enumerate() {
      if !at_limit && (u.masks.get(idx) & vbit) == 0 {
        let (mut leaf, mut ld) = (var_id, d + 1);
        while let CompiledNode::Optional { inner } = &self.nodes[leaf as usize]
          && ld < MAX_SCHEMA_DEPTH
        {
          (leaf, ld) = (*inner, ld + 1);
        }
        reasons.push(("$".into(), format!("expected {}, got {}", self.nodes[leaf as usize].name(), v.kind())));
      } else if let Err(raw) = self.eval_node::<RESOLVE, false, false>(var_id, v, d + 1) {
        let e = raw.into_schema_error();
        reasons.push((e.path, e.message));
      }
    }
    Err(EvalErr::Full(Box::new(RawError { rev_segs: Vec::new(), msg: ErrorMsg::Union { kind: v.kind(), reasons, total: u.variants.len() } })))
  }
  fn eval_node<'a, const RESOLVE: bool, const SILENT: bool, const BUILD: bool>(&'a self, node_id: u32, val: &'a ConfigValue, d: usize) -> Result<Cow<'a, ConfigValue>, EvalErr<'a>> {
    use ConfigValue as V;
    if d >= MAX_SCHEMA_DEPTH {
      return fail::<_, SILENT>(|| format!("schema validation nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})"));
    }
    let node = &self.nodes[node_id as usize];
    match (node, val) {
      (CompiledNode::Boolean, V::Bool(_)) | (CompiledNode::Optional { .. }, V::Null) => Ok(Cow::Borrowed(val)),
      (CompiledNode::Number { min, max, integer }, V::Int(_) | V::Float(_)) => check_f64_number::<SILENT>(val, *min, *max, *integer),
      (CompiledNode::Integer { min, max }, V::Int(_) | V::Float(_)) => check_i64_number::<SILENT>(val, *min, *max),
      (CompiledNode::String { min_len, max_len, one_of }, V::String(s)) => {
        check_string_len::<SILENT>(s, *min_len, *max_len)?;
        if let Some(a) = one_of
          && !a.contains(s)
        {
          return fail::<_, SILENT>(|| format!("value must be one of {:?}", a.values));
        }
        Ok(Cow::Borrowed(val))
      }
      (CompiledNode::Array { items, max_items }, V::Array(arr)) => {
        if let Some(m) = *max_items
          && arr.len() > m
        {
          return fail::<_, SILENT>(|| format!("more than {m} items"));
        }
        let mut out: Option<Vec<ConfigValue>> = None;
        for (i, item) in arr.iter().enumerate() {
          let res = self.eval_at::<RESOLVE, SILENT, BUILD>(Seg::Index(i), *items, item, d + 1)?;
          if BUILD && (out.is_some() || matches!(res, Cow::Owned(_))) {
            cow_push(&mut out, arr, i, res.into_owned());
          }
        }
        Ok(out.map_or(Cow::Borrowed(val), |a| Cow::Owned(V::Array(a))))
      }
      (CompiledNode::Object(obj), V::Object(entries)) => self.eval_object::<RESOLVE, SILENT, BUILD>(obj, entries, val, d),
      (CompiledNode::Map { values }, V::Object(entries)) => {
        let mut out: Option<Vec<(String, ConfigValue)>> = None;
        for (i, (k, v)) in entries.iter().enumerate() {
          let res = self.eval_at::<RESOLVE, SILENT, BUILD>(Seg::Field(k), *values, v, d + 1)?;
          if BUILD && (out.is_some() || matches!(res, Cow::Owned(_))) {
            cow_push(&mut out, entries, i, (k.clone(), res.into_owned()));
          }
        }
        Ok(out.map_or(Cow::Borrowed(val), |e| Cow::Owned(V::Object(ConfigObject::from_unique_entries(e)))))
      }
      (CompiledNode::Optional { inner }, v) => self.eval_node::<RESOLVE, SILENT, BUILD>(*inner, v, d + 1),
      (CompiledNode::Union(u), v) => self.eval_union::<false, RESOLVE, SILENT, BUILD>(u, v, d),
      (CompiledNode::OneOf(u), v) => self.eval_union::<true, RESOLVE, SILENT, BUILD>(u, v, d),
      (_, got) => fail::<_, SILENT>(|| format!("expected {}, got {}", node.name(), got.kind())),
    }
  }
  pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> {
    self.eval_node::<false, false, false>(0, value, 0).map(|_| ()).map_err(|e| e.into_schema_error())
  }
  pub fn resolve(&self, value: &ConfigValue) -> Result<ConfigValue, SchemaError> {
    self.eval_node::<true, false, true>(0, value, 0).map(Cow::into_owned).map_err(|e| e.into_schema_error())
  }
}

impl SchemaType {
  pub fn compile(&self) -> CompiledSchema {
    let mut nodes = Vec::new();
    CompiledSchema::compile_node(self, &mut nodes);
    CompiledSchema { nodes }
  }
  pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> {
    eval::<false, false, false>(self, value, &mut EvalCtx::default(), 0).map(|_| ()).map_err(|e| e.into_schema_error())
  }
  pub fn resolve(&self, value: &ConfigValue) -> Result<ConfigValue, SchemaError> {
    eval::<true, false, true>(self, value, &mut EvalCtx::default(), 0).map(Cow::into_owned).map_err(|e| e.into_schema_error())
  }
}
