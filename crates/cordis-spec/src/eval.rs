use crate::schema::{Field, MAX_SCHEMA_DEPTH, SchemaType};
use crate::value::{ConfigObject, ConfigValue, I64_MIN_F64, cmp_i64_f64};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::{self, Write as _};

const MAX_UNION_REASONS: usize = 8;
const ONE_OF_INDEX_THRESHOLD: usize = 24;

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
struct UnionPlan<'a> {
  all_mask: u8,
  masks: Vec<u8>,
  tag: Option<(&'a str, HashMap<&'a str, usize>)>,
}
#[derive(Default)]
struct EvalCtx<'a> {
  segs: Vec<Seg<'a>>,
  base_len: usize,
  unions: HashMap<usize, UnionPlan<'a>>,
  one_ofs: HashMap<usize, HashSet<&'a str>>,
}
impl<'a> EvalCtx<'a> {
  fn union_plan(&mut self, variants: &'a [SchemaType]) -> &UnionPlan<'a> {
    self.unions.entry(variants.as_ptr() as usize).or_insert_with(|| {
      let masks: Vec<u8> = variants.iter().map(|v| compute_kind_mask(v, 0)).collect();
      let all_mask = masks.iter().copied().fold(0u8, |a, b| a | b);
      UnionPlan { all_mask, masks, tag: detect_tag(variants) }
    })
  }
  fn one_of_contains(&mut self, allowed: &'a [String], s: &str) -> bool {
    if allowed.len() < ONE_OF_INDEX_THRESHOLD {
      return allowed.iter().any(|x| x == s);
    }
    self.one_ofs.entry(allowed.as_ptr() as usize).or_insert_with(|| allowed.iter().map(String::as_str).collect()).contains(s)
  }
}

fns! {
  fn is_whole_f64(f: f64) -> bool { !(I64_MIN_F64..-I64_MIN_F64).contains(&f) || (f as i64) as f64 == f }
  fn val_bit(v: &ConfigValue) -> u8 { match v { ConfigValue::Null => 1, ConfigValue::Bool(_) => 2, ConfigValue::Int(_) | ConfigValue::Float(_) => 4, ConfigValue::String(_) => 8, ConfigValue::Array(_) => 16, ConfigValue::Object(_) => 32 } }
  fn is_tag_field(field: &Field) -> bool { field.required && field.default.is_none() && matches!(&field.schema, SchemaType::String { one_of: Some(vals), .. } if vals.len() == 1) }
  fn extract_string_tag(field: &Field) -> Option<&str> { is_tag_field(field).then(|| match &field.schema { SchemaType::String { one_of: Some(vals), .. } => vals.first().map(String::as_str), _ => None }).flatten() }
  #[inline] fn fail<T, const SILENT: bool>(ctx: &EvalCtx<'_>, msg: impl FnOnce() -> String) -> Result<T, SchemaError> { Err(if SILENT { SchemaError { path: String::new(), message: String::new() } } else { SchemaError { path: format_path(&ctx.segs, ctx.base_len), message: msg() } }) }
  fn num_str(v: &ConfigValue) -> String { match v { ConfigValue::Int(i) => i.to_string(), ConfigValue::Float(f) => f.to_string(), _ => String::new() } }
  fn cow_push<T: Clone>(out: &mut Option<Vec<T>>, prefix: &[T], i: usize, val: T) { if let Some(v) = out { v.push(val); } else { let mut v = Vec::with_capacity(prefix.len()); v.extend_from_slice(&prefix[..i]); v.push(val); *out = Some(v); } }
  fn format_path(segs: &[Seg<'_>], from: usize) -> String { let mut out = String::from("$"); for s in &segs[from.min(segs.len())..] { let _ = match s { Seg::Field(k) => write!(out, ".{k}"), Seg::Index(i) => write!(out, "[{i}]") }; } out }
  fn eval_at<'a, const RESOLVE: bool, const SILENT: bool, const BUILD: bool>(seg: Seg<'a>, schema: &'a SchemaType, val: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize) -> Result<Cow<'a, ConfigValue>, SchemaError> {
    if SILENT { return eval::<RESOLVE, true, BUILD>(schema, val, ctx, d); } ctx.segs.push(seg); let res = eval::<RESOLVE, false, BUILD>(schema, val, ctx, d); ctx.segs.pop(); res
  }
  fn eval_isolated<'a, const RESOLVE: bool>(var: &'a SchemaType, v: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize) -> Result<Cow<'a, ConfigValue>, SchemaError> {
    let (sl, sb) = (ctx.segs.len(), ctx.base_len); ctx.base_len = sl; let res = eval::<RESOLVE, false, false>(var, v, ctx, d + 1); ctx.segs.truncate(sl); ctx.base_len = sb; res
  }
}

fn detect_tag(variants: &[SchemaType]) -> Option<(&str, HashMap<&str, usize>)> {
  if variants.len() < 2 {
    return None;
  }
  let SchemaType::Object { fields: first, .. } = variants.first()? else {
    return None;
  };
  'cand: for (k, f) in first {
    if extract_string_tag(f).is_none() {
      continue;
    }
    let mut map = HashMap::with_capacity(variants.len());
    for (idx, var) in variants.iter().enumerate() {
      let SchemaType::Object { fields, .. } = var else {
        return None;
      };
      let Some(tag) = fields.get(k).and_then(extract_string_tag) else {
        continue 'cand;
      };
      if map.insert(tag, idx).is_some() {
        continue 'cand;
      }
    }
    return Some((k.as_str(), map));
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

fn check_number<'a, T: fmt::Display, const SILENT: bool>(
  val: &'a ConfigValue, min: Option<(Option<Ordering>, T)>, max: Option<(Option<Ordering>, T)>, integer: bool, ctx: &EvalCtx<'a>,
) -> Result<Cow<'a, ConfigValue>, SchemaError> {
  if let ConfigValue::Float(f) = *val {
    if !f.is_finite() {
      return fail::<_, SILENT>(ctx, || format!("expected finite number, got {f}"));
    } else if integer && !is_whole_f64(f) {
      return fail::<_, SILENT>(ctx, || format!("expected integer, got {f}"));
    } else if integer && !(I64_MIN_F64..-I64_MIN_F64).contains(&f) {
      return fail::<_, SILENT>(ctx, || format!("{f} is outside 64-bit signed integer range"));
    }
  }
  for (bound, bad, label, kind) in [(min, Ordering::Less, "below the minimum", "minimum"), (max, Ordering::Greater, "above the maximum", "maximum")] {
    if let Some((ord, m)) = bound {
      if ord == Some(bad) {
        return fail::<_, SILENT>(ctx, || format!("{} is {label} {m}", num_str(val)));
      } else if ord.is_none() {
        return fail::<_, SILENT>(ctx, || format!("invalid {kind} bound {m}"));
      }
    }
  }
  Ok(Cow::Borrowed(val))
}

fn eval_object<'a, const RESOLVE: bool, const SILENT: bool, const BUILD: bool>(
  fields: &'a BTreeMap<String, Field>, strict: bool, entries: &'a ConfigObject, val: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize,
) -> Result<Cow<'a, ConfigValue>, SchemaError> {
  if strict && entries.len() > fields.len() && SILENT {
    return fail::<_, true>(ctx, String::new);
  }
  let (mut updates, mut appends, mut matched) = (Vec::new(), Vec::new(), 0usize);
  for (k, f) in fields {
    match if matched < entries.len() { entries.pos(k) } else { None } {
      Some(i) => {
        matched += 1;
        let res = eval_at::<RESOLVE, SILENT, BUILD>(Seg::Field(k), &f.schema, &entries[i].1, ctx, d + 1)?;
        if BUILD && let Cow::Owned(u) = res {
          updates.push((i, u));
        }
      }
      None if RESOLVE && let Some(def) = &f.default => {
        let res = eval_at::<true, SILENT, BUILD>(Seg::Field(k), &f.schema, def, ctx, d + 1)?;
        if BUILD {
          appends.push((k.as_str(), res.into_owned()));
        }
      }
      None if f.required => return fail::<_, SILENT>(ctx, || format!("missing required field \"{k}\"")),
      None => {}
    }
  }
  if strict && matched != entries.len() {
    for (u, _) in entries {
      if !fields.contains_key(u) {
        return fail::<_, SILENT>(ctx, || format!("unknown field \"{u}\""));
      }
    }
  }
  if !BUILD || (updates.is_empty() && appends.is_empty()) {
    return Ok(Cow::Borrowed(val));
  }
  let mut out = Vec::with_capacity(entries.len() + appends.len());
  if updates.is_empty() {
    out.extend_from_slice(entries.as_slice());
  } else {
    updates.sort_unstable_by_key(|(i, _)| *i);
    let mut upd = updates.into_iter().peekable();
    for (i, (k, v)) in entries.iter().enumerate() {
      out.push((k.clone(), upd.next_if(|(idx, _)| *idx == i).map_or_else(|| v.clone(), |(_, u)| u)));
    }
  }
  out.extend(appends.into_iter().map(|(k, v)| (k.to_owned(), v)));
  Ok(Cow::Owned(ConfigValue::Object(ConfigObject::from_unique_entries(out))))
}

fn eval_union<'a, const RESOLVE: bool, const SILENT: bool, const BUILD: bool>(
  variants: &'a [SchemaType], v: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize,
) -> Result<Cow<'a, ConfigValue>, SchemaError> {
  let (vbit, at_limit, key) = (val_bit(v), d + 1 >= MAX_SCHEMA_DEPTH, variants.as_ptr() as usize);
  let (all_mask, tagged) = {
    let plan = ctx.union_plan(variants);
    let tagged = match (&plan.tag, v) {
      (Some((tk, map)), ConfigValue::Object(entries)) => Some(entries.get(tk).and_then(ConfigValue::as_str).and_then(|s| map.get(s).copied())),
      _ => None,
    };
    (plan.all_mask, tagged)
  };
  if at_limit || (all_mask & vbit) != 0 {
    if let Some(target) = tagged {
      if let Some(idx) = target
        && let Ok(matched) = eval::<RESOLVE, true, BUILD>(&variants[idx], v, ctx, d + 1)
      {
        return Ok(matched);
      }
    } else {
      for (idx, var) in variants.iter().enumerate() {
        if (at_limit || (ctx.unions[&key].masks[idx] & vbit) != 0)
          && let Ok(matched) = eval::<RESOLVE, true, BUILD>(var, v, ctx, d + 1)
        {
          return Ok(matched);
        }
      }
    }
  }
  if SILENT {
    return fail::<_, true>(ctx, String::new);
  }
  let (mut base, count) = (None, variants.len().min(MAX_UNION_REASONS));
  let mut reasons = Vec::with_capacity(count);
  for (idx, var) in variants.iter().take(count).enumerate() {
    if !at_limit && (ctx.unions[&key].masks[idx] & vbit) == 0 {
      let (mut leaf, mut ld) = (var, d + 1);
      while let SchemaType::Optional { inner } = leaf
        && ld < MAX_SCHEMA_DEPTH
      {
        (leaf, ld) = (inner, ld + 1);
      }
      reasons.push(format!("expected {}, got {}", leaf.name(), v.kind()));
    } else if let Err(e) = eval_isolated::<RESOLVE>(var, v, ctx, d) {
      reasons.push(if e.path == "$" { e.message } else { format!("{}{}: {}", base.get_or_insert_with(|| format_path(&ctx.segs, ctx.base_len)), &e.path[1..], e.message) });
    }
  }
  let s = if reasons.is_empty() {
    String::new()
  } else if variants.len() > MAX_UNION_REASONS {
    format!(" ({}; ... and {} more)", reasons.join("; "), variants.len() - MAX_UNION_REASONS)
  } else {
    format!(" ({})", reasons.join("; "))
  };
  fail::<_, false>(ctx, || format!("no union variant matched a {}{s}", v.kind()))
}

fn eval<'a, const RESOLVE: bool, const SILENT: bool, const BUILD: bool>(schema: &'a SchemaType, val: &'a ConfigValue, ctx: &mut EvalCtx<'a>, d: usize) -> Result<Cow<'a, ConfigValue>, SchemaError> {
  use ConfigValue as V;
  if d >= MAX_SCHEMA_DEPTH {
    return fail::<_, SILENT>(ctx, || format!("schema validation nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})"));
  }
  match (schema, val) {
    (SchemaType::Boolean, V::Bool(_)) | (SchemaType::Optional { .. }, V::Null) => Ok(Cow::Borrowed(val)),
    (SchemaType::Number { min, max, integer }, V::Int(_) | V::Float(_)) => {
      let cmp = |b: f64| match *val {
        V::Int(i) => (cmp_i64_f64(i, b), b),
        V::Float(f) => (f.partial_cmp(&b), b),
        _ => (None, b),
      };
      check_number::<f64, SILENT>(val, min.map(cmp), max.map(cmp), *integer, ctx)
    }
    (SchemaType::Integer { min, max }, V::Int(_) | V::Float(_)) => {
      let cmp = |b: i64| match *val {
        V::Int(i) => (Some(i.cmp(&b)), b),
        V::Float(f) => (cmp_i64_f64(b, f).map(Ordering::reverse), b),
        _ => (None, b),
      };
      check_number::<i64, SILENT>(val, min.map(cmp), max.map(cmp), true, ctx)
    }
    (SchemaType::String { min_len, max_len, one_of }, V::String(s)) => {
      if min_len.is_some() || max_len.is_some_and(|m| s.len() > m) {
        let len = if s.is_ascii() || min_len.is_some_and(|m| s.len() < m) { s.len() } else { s.chars().count() };
        if let Some(m) = *min_len
          && len < m
        {
          return fail::<_, SILENT>(ctx, || format!("string shorter than {m} chars"));
        }
        if let Some(m) = *max_len
          && len > m
        {
          return fail::<_, SILENT>(ctx, || format!("string longer than {m} chars"));
        }
      }
      if let Some(a) = one_of
        && !ctx.one_of_contains(a, s)
      {
        return fail::<_, SILENT>(ctx, || format!("value must be one of {a:?}"));
      }
      Ok(Cow::Borrowed(val))
    }
    (SchemaType::Array { items, max_items }, V::Array(arr)) => {
      if let Some(m) = *max_items
        && arr.len() > m
      {
        return fail::<_, SILENT>(ctx, || format!("more than {m} items"));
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
    (_, got) => fail::<_, SILENT>(ctx, || format!("expected {}, got {}", schema.name(), got.kind())),
  }
}

impl SchemaType {
  fns! {
    pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> { eval::<false, false, false>(self, value, &mut EvalCtx::default(), 0).map(|_| ()) }
    pub fn resolve(&self, value: &ConfigValue) -> Result<ConfigValue, SchemaError> { eval::<true, false, true>(self, value, &mut EvalCtx::default(), 0).map(Cow::into_owned) }
  }
}
