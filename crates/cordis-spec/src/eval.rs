use crate::schema::{Field, MAX_SCHEMA_DEPTH, SchemaType};
use crate::value::{ConfigObject, ConfigValue, I64_MIN_F64, cmp_i64_f64, hash_str};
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
const INLINE_MASKS: usize = 16;
const EMPTY_U32: u32 = u32::MAX;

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
  Hashed { entries: Vec<(&'a str, usize)>, slots: Vec<u32>, mask: usize },
}
impl<'a> TagLookup<'a> {
  #[inline]
  fn get(&self, key: &str) -> Option<usize> {
    match self {
      Self::Linear(v) => v.iter().find_map(|&(k, idx)| (k == key).then_some(idx)),
      Self::Hashed { entries, slots, mask } => {
        let mut pos = (hash_str(key) as usize) & *mask;
        loop {
          let slot = slots[pos];
          if slot == EMPTY_U32 {
            return None;
          }
          let (k, idx) = entries[slot as usize];
          if k == key {
            return Some(idx);
          }
          pos = (pos + 1) & *mask;
        }
      }
    }
  }
}

struct UnionPlan<'a> {
  all_mask: u8,
  masks: Masks,
  tag: Option<(&'a str, u64, TagLookup<'a>)>,
}

struct ObjectFieldPlan<'a> {
  key: &'a str,
  hash: u64,
  field: &'a Field,
}

struct OneOfIndex<'a> {
  slots: Vec<u32>,
  mask: usize,
  allowed: &'a [String],
}
impl<'a> OneOfIndex<'a> {
  fn build(allowed: &'a [String]) -> Self {
    let len = allowed.len().saturating_mul(10).div_ceil(7).max(8).next_power_of_two();
    let mask = len - 1;
    let mut slots = vec![EMPTY_U32; len];
    for (i, s) in allowed.iter().enumerate() {
      let mut pos = (hash_str(s) as usize) & mask;
      while slots[pos] != EMPTY_U32 {
        pos = (pos + 1) & mask;
      }
      slots[pos] = i as u32;
    }
    Self { slots, mask, allowed }
  }
  #[inline]
  fn contains(&self, s: &str) -> bool {
    let mut pos = (hash_str(s) as usize) & self.mask;
    loop {
      let slot = self.slots[pos];
      if slot == EMPTY_U32 {
        return false;
      }
      if self.allowed[slot as usize] == s {
        return true;
      }
      pos = (pos + 1) & self.mask;
    }
  }
}

#[derive(Default)]
struct EvalCtx<'a> {
  unions: Vec<(usize, UnionPlan<'a>)>,
  one_ofs: Vec<(usize, OneOfIndex<'a>)>,
  objects: Vec<(usize, Vec<ObjectFieldPlan<'a>>)>,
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
  fn object_plan_idx(&mut self, fields: &'a BTreeMap<String, Field>) -> usize {
    let key = (fields as *const BTreeMap<String, Field>) as usize;
    if let Some(i) = self.objects.iter().position(|(k, _)| *k == key) {
      return i;
    }
    let mut plan = Vec::with_capacity(fields.len());
    for (k, f) in fields {
      plan.push(ObjectFieldPlan { key: k.as_str(), hash: hash_str(k), field: f });
    }
    let idx = self.objects.len();
    self.objects.push((key, plan));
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
    let len = variants.len().saturating_mul(10).div_ceil(7).max(8).next_power_of_two();
    let mask = len - 1;
    let mut slots = vec![EMPTY_U32; len];
    let mut entries = Vec::with_capacity(variants.len());
    for (idx, var) in variants.iter().enumerate() {
      let SchemaType::Object { fields, .. } = var else { return None };
      let Some(tag) = fields.get(k).and_then(extract_string_tag) else { continue 'cand };
      let mut pos = (hash_str(tag) as usize) & mask;
      loop {
        let slot = slots[pos];
        if slot == EMPTY_U32 {
          slots[pos] = entries.len() as u32;
          entries.push((tag, idx));
          break;
        }
        if entries[slot as usize].0 == tag {
          continue 'cand;
        }
        pos = (pos + 1) & mask;
      }
    }
    return Some((k.as_str(), hash_str(k), TagLookup::Hashed { entries, slots, mask }));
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
    SchemaType::Array { .. } => 16,
    SchemaType::Object { .. } | SchemaType::Map { .. } => 32,
    SchemaType::Optional { inner } => 1 | compute_kind_mask(inner, d + 1),
    SchemaType::Union { variants } => variants.iter().fold(0u8, |acc, v| acc | compute_kind_mask(v, d + 1)),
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
fn eval_object<'a, const RESOLVE: bool, const SILENT: bool, const BUILD: bool>(
  fields: &'a BTreeMap<String, Field>, strict: bool, entries: &'a ConfigObject, val: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize,
) -> Result<Cow<'a, ConfigValue>, EvalErr<'a>> {
  if strict && entries.len() > fields.len() && SILENT {
    return fail::<_, true>(String::new);
  }
  let plan_idx = ctx.object_plan_idx(fields);
  let plan_len = ctx.objects[plan_idx].1.len();
  let (mut out, mut matched): (Option<Vec<(String, ConfigValue)>>, usize) = (None, 0);
  let target_cap = if BUILD { entries.len().max(plan_len) } else { 0 };
  for p_i in 0..plan_len {
    let (k, h, f) = {
      let p = &ctx.objects[plan_idx].1[p_i];
      (p.key, p.hash, p.field)
    };
    match (matched < entries.len()).then(|| entries.pos_hashed(k, h)).flatten() {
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
            .push((k.to_owned(), res.into_owned()));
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
fn eval_union<'a, const RESOLVE: bool, const SILENT: bool, const BUILD: bool>(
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
    for idx in range {
      if (tagged.is_some() || at_limit || (ctx.unions[plan_idx].1.masks.get(idx) & vbit) != 0)
        && let Ok(matched) = eval::<RESOLVE, true, BUILD>(&variants[idx], v, ctx, d + 1)
      {
        return Ok(matched);
      }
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
    (SchemaType::Number { min, max, integer }, V::Int(_) | V::Float(_)) => {
      let cmp = |b: f64| match *val {
        V::Int(i) => (cmp_i64_f64(i, b), b),
        V::Float(f) => (f.partial_cmp(&b), b),
        _ => (None, b),
      };
      check_number::<f64, SILENT>(val, min.map(cmp), max.map(cmp), *integer)
    }
    (SchemaType::Integer { min, max }, V::Int(_) | V::Float(_)) => {
      let cmp = |b: i64| match *val {
        V::Int(i) => (Some(i.cmp(&b)), b),
        V::Float(f) => (cmp_i64_f64(b, f).map(Ordering::reverse), b),
        _ => (None, b),
      };
      check_number::<i64, SILENT>(val, min.map(cmp), max.map(cmp), true)
    }
    (SchemaType::String { min_len, max_len, one_of }, V::String(s)) => {
      let need_min = min_len.is_some_and(|m| s.len() < m.saturating_mul(4));
      let need_max = max_len.is_some_and(|m| s.len() > m);
      if need_min || need_max {
        let len = if s.is_ascii() || min_len.is_some_and(|m| s.len() < m) { s.len() } else { s.chars().count() };
        if let Some(m) = *min_len
          && len < m
        {
          return fail::<_, SILENT>(|| format!("string shorter than {m} chars"));
        }
        if let Some(m) = *max_len
          && len > m
        {
          return fail::<_, SILENT>(|| format!("string longer than {m} chars"));
        }
      }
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
    (SchemaType::Union { variants }, v) => eval_union::<RESOLVE, SILENT, BUILD>(variants, v, ctx, d),
    (_, got) => fail::<_, SILENT>(|| format!("expected {}, got {}", schema.name(), got.kind())),
  }
}
impl SchemaType {
  pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> {
    eval::<false, false, false>(self, value, &mut EvalCtx::default(), 0).map(|_| ()).map_err(|e| e.into_schema_error())
  }
  pub fn resolve(&self, value: &ConfigValue) -> Result<ConfigValue, SchemaError> {
    eval::<true, false, true>(self, value, &mut EvalCtx::default(), 0).map(Cow::into_owned).map_err(|e| e.into_schema_error())
  }
}
