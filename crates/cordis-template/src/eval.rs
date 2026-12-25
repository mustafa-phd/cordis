use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

use cordis_ssr::TemplateValue;

use crate::error::{SourceSpan, TemplateError, VmErrorKind};
use crate::ir::{BinOp, ExprId, ExprNode, Frontmatter, HostEntry, HostRegistry, PropSchema, VmLimits};

const DEC_PAIRS: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

#[inline]
pub(crate) fn push_i64_str(out: &mut String, v: i64) {
  let mut u = if v < 0 {
    out.push('-');
    v.unsigned_abs()
  } else {
    v as u64
  };
  if u < 10 {
    out.push((b'0' + u as u8) as char);
    return;
  }
  let mut tmp = [0u8; 20];
  let mut pos = 20usize;
  while u >= 100 {
    let rem = ((u % 100) as usize) * 2;
    u /= 100;
    pos -= 2;
    tmp[pos] = DEC_PAIRS[rem];
    tmp[pos + 1] = DEC_PAIRS[rem + 1];
  }
  if u >= 10 {
    let rem = (u as usize) * 2;
    pos -= 2;
    tmp[pos] = DEC_PAIRS[rem];
    tmp[pos + 1] = DEC_PAIRS[rem + 1];
  } else {
    pos -= 1;
    tmp[pos] = b'0' + u as u8;
  }
  if let Ok(s) = std::str::from_utf8(&tmp[pos..]) {
    out.push_str(s);
  }
}

#[inline]
fn push_template_val(out: &mut String, v: &TemplateValue) {
  match v {
    TemplateValue::String(s) => out.push_str(s),
    TemplateValue::Int(n) => push_i64_str(out, *n),
    TemplateValue::Bool(true) => out.push_str("true"),
    TemplateValue::Bool(false) => out.push_str("false"),
    TemplateValue::Null => {}
    other => {
      let _ = write!(out, "{other}");
    }
  }
}

#[derive(Debug, Clone)]
pub struct VmBudget {
  limits: VmLimits,
  fuel_remaining: u64,
  loop_iterations: usize,
  allocations: usize,
  depth: usize,
  cancel: Option<Arc<AtomicBool>>,
}
impl VmBudget {
  pub const fn new(limits: VmLimits) -> Self {
    Self { limits, fuel_remaining: limits.max_fuel, loop_iterations: 0, allocations: 0, depth: 0, cancel: None }
  }
  pub fn with_cancel_flag(mut self, cancel: impl Into<Option<Arc<AtomicBool>>>) -> Self {
    self.cancel = cancel.into();
    self
  }
  pub fn set_cancel_flag(&mut self, cancel: impl Into<Option<Arc<AtomicBool>>>) {
    self.cancel = cancel.into();
  }
  #[inline]
  pub(crate) fn check_cancelled(&self, sp: SourceSpan) -> Result<(), TemplateError> {
    (!self.cancel.as_deref().is_some_and(|f| f.load(AtomicOrdering::Relaxed))).then_some(()).ok_or_else(|| TemplateError::vm(VmErrorKind::Cancelled, sp))
  }
  #[inline]
  pub(crate) const fn remaining_alloc(&self) -> usize {
    self.limits.max_allocations.saturating_sub(self.allocations)
  }
  #[inline]
  fn enter_depth(&mut self, sp: SourceSpan) -> Result<(), TemplateError> {
    (self.depth < self.limits.max_depth).then(|| self.depth += 1).ok_or_else(|| TemplateError::vm(VmErrorKind::DepthExceeded { limit: self.limits.max_depth }, sp))
  }
  #[inline]
  pub fn charge_fuel(&mut self, units: u64, sp: SourceSpan) -> Result<(), TemplateError> {
    if self.fuel_remaining == self.limits.max_fuel {
      self.check_cancelled(sp)?;
    }
    self.fuel_remaining = self.fuel_remaining.checked_sub(units).ok_or_else(|| TemplateError::vm(VmErrorKind::FuelExhausted { limit: self.limits.max_fuel }, sp))?;
    Ok(())
  }
  #[inline]
  pub fn charge_loop_iteration(&mut self, sp: SourceSpan) -> Result<(), TemplateError> {
    if self.loop_iterations & 15 == 0 {
      self.check_cancelled(sp)?;
    }
    self.loop_iterations = self.loop_iterations.saturating_add(1);
    (self.loop_iterations <= self.limits.max_loop_iterations).then_some(()).ok_or_else(|| TemplateError::vm(VmErrorKind::LoopLimitExceeded { limit: self.limits.max_loop_iterations }, sp))
  }
  #[inline]
  pub(crate) fn charge_alloc(&mut self, units: usize, sp: SourceSpan) -> Result<(), TemplateError> {
    self.allocations = self.allocations.saturating_add(units);
    (self.allocations <= self.limits.max_allocations).then_some(()).ok_or_else(|| TemplateError::vm(VmErrorKind::AllocationLimitExceeded { limit: self.limits.max_allocations }, sp))
  }
}

#[inline]
pub(crate) fn charge_extra(budget: &mut VmBudget, need: usize, precharged: usize, sp: SourceSpan) -> Result<(), TemplateError> {
  if need > precharged {
    budget.charge_alloc(need - precharged, sp)?;
  }
  Ok(())
}

#[allow(clippy::large_enum_variant)]
pub(crate) enum InlineMap<'a, V, const N: usize> {
  Inline { entries: [Option<(&'a str, V)>; N], len: usize },
  Heap(HashMap<&'a str, V>),
}
impl<'a, V, const N: usize> InlineMap<'a, V, N> {
  pub(crate) const fn new() -> Self {
    Self::Inline { entries: [const { None }; N], len: 0 }
  }
  pub(crate) fn get(&self, key: &str) -> Option<&V> {
    match self {
      Self::Inline { entries, len } => entries[..*len].iter().flatten().find_map(|(k, v)| (*k == key).then_some(v)),
      Self::Heap(m) => m.get(key),
    }
  }
  pub(crate) fn insert(&mut self, key: &'a str, val: V) {
    match self {
      Self::Inline { entries, len } => {
        for (k, v) in entries[..*len].iter_mut().flatten() {
          if *k == key {
            *v = val;
            return;
          }
        }
        if *len < N {
          entries[*len] = Some((key, val));
          *len += 1;
          return;
        }
        let mut map = HashMap::with_capacity(N * 2);
        for slot in entries.iter_mut() {
          if let Some((k, v)) = slot.take() {
            map.insert(k, v);
          }
        }
        map.insert(key, val);
        *self = Self::Heap(map);
      }
      Self::Heap(m) => {
        m.insert(key, val);
      }
    }
  }
}

impl<'a> InlineMap<'a, Cow<'a, TemplateValue>, 8> {
  pub(crate) fn as_props(&self) -> Props<'_> {
    match self {
      Self::Inline { entries, len } => Props::Inline(&entries[..*len]),
      Self::Heap(m) => Props::Map(m),
    }
  }
}

#[allow(clippy::large_enum_variant)]
pub(crate) enum LocalSlots<'a> {
  Empty,
  Inline { slots: [Option<Cow<'a, TemplateValue>>; 4], len: usize },
  Heap(Vec<Option<Cow<'a, TemplateValue>>>),
}
impl<'a> LocalSlots<'a> {
  fn with_len(len: usize) -> Self {
    if len == 0 {
      Self::Empty
    } else if len <= 4 {
      Self::Inline { slots: [const { None }; 4], len }
    } else {
      Self::Heap(vec![None; len])
    }
  }
  #[inline]
  pub(crate) fn as_slice(&self) -> &[Option<Cow<'a, TemplateValue>>] {
    match self {
      Self::Empty => &[],
      Self::Inline { slots, len } => &slots[..*len],
      Self::Heap(v) => v.as_slice(),
    }
  }
  #[inline]
  fn set(&mut self, slot: usize, val: Cow<'a, TemplateValue>) {
    match self {
      Self::Empty => {}
      Self::Inline { slots, .. } => {
        if let Some(s) = slots.get_mut(slot) {
          *s = Some(val);
        }
      }
      Self::Heap(v) => {
        if let Some(s) = v.get_mut(slot) {
          *s = Some(val);
        }
      }
    }
  }
}

fn cmp_i64_f64(i: i64, f: f64) -> Option<Ordering> {
  const I64_MIN_F64: f64 = i64::MIN as f64;
  if f.is_nan() {
    None
  } else if f < I64_MIN_F64 {
    Some(Ordering::Greater)
  } else if f >= -I64_MIN_F64 {
    Some(Ordering::Less)
  } else {
    let ti = f as i64;
    match i.cmp(&ti) {
      Ordering::Equal => 0.0_f64.partial_cmp(&(f - ti as f64)),
      ord => Some(ord),
    }
  }
}

#[derive(Clone, Copy)]
pub(crate) enum Props<'a> {
  Root(&'a HashMap<String, TemplateValue>),
  Empty,
  Single(&'a str, &'a TemplateValue),
  Inline(&'a [Option<(&'a str, Cow<'a, TemplateValue>)>]),
  Map(&'a HashMap<&'a str, Cow<'a, TemplateValue>>),
}
impl<'a> Props<'a> {
  fn get(&self, name: &str) -> Option<&'a TemplateValue> {
    match self {
      Self::Root(m) => m.get(name),
      Self::Empty => None,
      Self::Single(k, v) => (*k == name).then_some(*v),
      Self::Inline(entries) => entries.iter().flatten().find_map(|(k, v)| (*k == name).then_some(v.as_ref())),
      Self::Map(m) => m.get(name).map(Cow::as_ref),
    }
  }
  fn for_each_merged(&self, schema: Option<&'a PropSchema>, mut f: impl FnMut(&str, &TemplateValue) -> bool) {
    match self {
      Self::Root(m) if m.iter().any(|(k, v)| f(k, v)) => return,
      Self::Single(k, v) if f(k, v) => return,
      Self::Inline(entries) if entries.iter().flatten().any(|(k, v)| f(k, v.as_ref())) => return,
      Self::Map(m) if m.iter().any(|(k, v)| f(k, v.as_ref())) => return,
      _ => {}
    }
    if let Some(s) = schema {
      let _ = s.iter().filter_map(|(k, v)| v.as_ref().map(|d| (k, d))).any(|(k, d)| self.get(k).is_none() && f(k, d));
    }
  }
}

enum EvalVal<'a, 'e> {
  Borrowed(&'a TemplateValue),
  Local(&'e TemplateValue),
  Owned(TemplateValue),
}
impl<'a, 'e> EvalVal<'a, 'e> {
  const fn as_ref(&self) -> &TemplateValue {
    match self {
      Self::Borrowed(v) => v,
      Self::Local(v) => v,
      Self::Owned(v) => v,
    }
  }
  fn into_cow(self) -> Cow<'e, TemplateValue>
  where
    'a: 'e,
  {
    match self {
      Self::Borrowed(v) => Cow::Borrowed(v),
      Self::Local(v) => Cow::Borrowed(v),
      Self::Owned(v) => Cow::Owned(v),
    }
  }
  fn into_long_cow(self, budget: &mut VmBudget, sp: SourceSpan) -> Result<Cow<'a, TemplateValue>, TemplateError> {
    match self {
      Self::Borrowed(v) => Ok(Cow::Borrowed(v)),
      Self::Owned(v) => Ok(Cow::Owned(v)),
      Self::Local(v) => {
        budget.charge_alloc(v.alloc_weight_capped(budget.remaining_alloc()), sp)?;
        Ok(Cow::Owned(v.clone()))
      }
    }
  }
  fn map_get(self, k: &str) -> Self {
    match self {
      Self::Borrowed(TemplateValue::Map(m)) => m.get(k).map_or(Self::Owned(TemplateValue::Null), Self::Borrowed),
      Self::Local(TemplateValue::Map(m)) => m.get(k).map_or(Self::Owned(TemplateValue::Null), Self::Local),
      Self::Owned(TemplateValue::Map(mut m)) => Self::Owned(m.remove(k).unwrap_or(TemplateValue::Null)),
      _ => unreachable!(),
    }
  }
  fn list_get(self, i: i64) -> Self {
    let idx = usize::try_from(i).ok();
    match self {
      Self::Borrowed(TemplateValue::List(xs)) => idx.and_then(|u| xs.get(u)).map_or(Self::Owned(TemplateValue::Null), Self::Borrowed),
      Self::Local(TemplateValue::List(xs)) => idx.and_then(|u| xs.get(u)).map_or(Self::Owned(TemplateValue::Null), Self::Local),
      Self::Owned(TemplateValue::List(mut xs)) => Self::Owned(idx.filter(|&u| u < xs.len()).map_or(TemplateValue::Null, |u| xs.swap_remove(u))),
      _ => unreachable!(),
    }
  }
}

pub(crate) struct EvalEnv<'a, 'b> {
  pub(crate) exprs: &'a [ExprNode],
  pub(crate) props: Props<'a>,
  pub(crate) prop_schema: Option<&'a PropSchema>,
  pub(crate) fm_slots: &'b [Option<Cow<'a, TemplateValue>>],
}
impl<'a, 'b> EvalEnv<'a, 'b> {
  #[inline]
  fn get_prop(&self, name: &str) -> Option<&'a TemplateValue> {
    self.props.get(name).or_else(|| self.prop_schema.and_then(|s| s.get(name)?.as_ref()))
  }
  #[inline]
  fn lookup_local<'e>(&'e self, mut frames: Option<&'e LoopFrame<'e>>, slot: u32) -> Option<EvalVal<'a, 'e>>
  where
    'b: 'e,
  {
    let idx = slot as usize;
    if idx < self.fm_slots.len() {
      return self.fm_slots[idx].as_ref().map(|v| match v {
        Cow::Borrowed(b) => EvalVal::Borrowed(b),
        Cow::Owned(o) => EvalVal::Local(o),
      });
    }
    while let Some(f) = frames {
      if f.item_slot == slot {
        return Some(EvalVal::Local(f.item));
      }
      if f.index_slot == Some(slot) {
        return Some(EvalVal::Local(&f.index));
      }
      frames = f.parent;
    }
    None
  }
}

pub(crate) struct LoopFrame<'a> {
  pub(crate) item_slot: u32,
  pub(crate) item: &'a TemplateValue,
  pub(crate) index_slot: Option<u32>,
  pub(crate) index: TemplateValue,
  pub(crate) parent: Option<&'a LoopFrame<'a>>,
}

pub(crate) fn run_frontmatter<'a>(
  fm: &'a Frontmatter, exprs: &'a [ExprNode], fm_slots: u32, props: Props<'a>, prop_schema: Option<&'a PropSchema>, hosts: &HostRegistry, budget: &mut VmBudget,
) -> Result<LocalSlots<'a>, TemplateError> {
  let mut slots = LocalSlots::with_len(fm_slots as usize);
  for &(slot, expr, sp) in &fm.bindings {
    let val = eval_expr_val(expr, &EvalEnv { exprs, props, prop_schema, fm_slots: slots.as_slice() }, None, hosts, budget, sp)?.into_long_cow(budget, sp)?;
    slots.set(slot as usize, val);
  }
  Ok(slots)
}

#[cold]
#[inline(never)]
fn expr_oob_err(id: u32) -> TemplateError {
  TemplateError::Codec(format!("expression index {id} out of bounds"))
}

#[inline]
fn eval_expr_val<'a, 'e>(
  expr: ExprId, env: &'e EvalEnv<'a, 'e>, frames: Option<&'e LoopFrame<'e>>, hosts: &HostRegistry, budget: &mut VmBudget, sp: SourceSpan,
) -> Result<EvalVal<'a, 'e>, TemplateError>
where
  'a: 'e,
{
  budget.enter_depth(sp)?;
  let res = eval_expr_inner(expr, env, frames, hosts, budget, sp);
  budget.depth = budget.depth.saturating_sub(1);
  res
}

#[inline]
pub(crate) fn eval_expr<'a>(
  expr: ExprId, env: &'a EvalEnv<'a, 'a>, frames: Option<&'a LoopFrame<'a>>, hosts: &HostRegistry, budget: &mut VmBudget, sp: SourceSpan,
) -> Result<Cow<'a, TemplateValue>, TemplateError> {
  eval_expr_val(expr, env, frames, hosts, budget, sp).map(EvalVal::into_cow)
}

#[inline]
fn eval_field<'a, 'e>(v: EvalVal<'a, 'e>, field: &str, sp: SourceSpan) -> Result<EvalVal<'a, 'e>, TemplateError> {
  match v.as_ref() {
    TemplateValue::Map(_) => Ok(v.map_get(field)),
    TemplateValue::Null => Ok(EvalVal::Owned(TemplateValue::Null)),
    TemplateValue::List(xs) if field == "length" => Ok(EvalVal::Owned(TemplateValue::Int(xs.len() as i64))),
    TemplateValue::String(s) if field == "length" => Ok(EvalVal::Owned(TemplateValue::Int(s.len() as i64))),
    o => Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot access `.{field}` on {}", o.type_name())), sp)),
  }
}

#[inline]
fn eval_index<'a, 'e>(v: EvalVal<'a, 'e>, idx: &TemplateValue, sp: SourceSpan) -> Result<EvalVal<'a, 'e>, TemplateError> {
  match (v.as_ref(), idx) {
    (TemplateValue::Map(_), TemplateValue::String(k)) => Ok(v.map_get(k)),
    (TemplateValue::List(_), TemplateValue::Int(i)) => Ok(v.list_get(*i)),
    (TemplateValue::Null, _) => Ok(EvalVal::Owned(TemplateValue::Null)),
    (t, i) => Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot index {} with {}", t.type_name(), i.type_name())), sp)),
  }
}

fn eval_expr_inner<'a, 'e>(
  expr_id: ExprId, env: &'e EvalEnv<'a, 'e>, frames: Option<&'e LoopFrame<'e>>, hosts: &HostRegistry, budget: &mut VmBudget, sp: SourceSpan,
) -> Result<EvalVal<'a, 'e>, TemplateError>
where
  'a: 'e,
{
  budget.charge_fuel(1, sp)?;
  let Some(node) = env.exprs.get(expr_id.0 as usize) else {
    return Err(expr_oob_err(expr_id.0));
  };
  match node {
    ExprNode::Literal(v) => Ok(EvalVal::Borrowed(v)),
    ExprNode::Local(slot) => Ok(env.lookup_local(frames, *slot).unwrap_or(EvalVal::Owned(TemplateValue::Null))),
    ExprNode::Var(name) => Ok(env.get_prop(name).map_or(EvalVal::Owned(TemplateValue::Null), EvalVal::Borrowed)),
    ExprNode::PropsMap => {
      if let Some(v) = env.get_prop("props") {
        return Ok(EvalVal::Borrowed(v));
      }
      let (mut total, limit) = (1usize, budget.remaining_alloc());
      env.props.for_each_merged(env.prop_schema, |k, v| {
        total = total.saturating_add(k.len().max(1)).saturating_add(v.alloc_weight_capped(limit.saturating_sub(total)));
        total > limit
      });
      budget.charge_alloc(total, sp)?;
      let mut merged = BTreeMap::new();
      env.props.for_each_merged(env.prop_schema, |k, v| {
        merged.insert(k.to_owned(), v.clone());
        false
      });
      Ok(EvalVal::Owned(TemplateValue::Map(merged)))
    }
    ExprNode::PropField(field) => {
      if let Some(v) = env.get_prop("props") {
        budget.enter_depth(sp)?;
        let fuel_res = budget.charge_fuel(1, sp);
        budget.depth = budget.depth.saturating_sub(1);
        fuel_res?;
        eval_field(EvalVal::Borrowed(v), field, sp)
      } else {
        Ok(env.get_prop(field).map_or(EvalVal::Owned(TemplateValue::Null), EvalVal::Borrowed))
      }
    }
    ExprNode::Field(base, field) => {
      let v = eval_expr_val(*base, env, frames, hosts, budget, sp)?;
      eval_field(v, field, sp)
    }
    ExprNode::PropIndex(idx_expr) => {
      if let Some(v) = env.get_prop("props") {
        budget.enter_depth(sp)?;
        let fuel_res = budget.charge_fuel(1, sp);
        budget.depth = budget.depth.saturating_sub(1);
        fuel_res?;
        let idx = eval_expr_val(*idx_expr, env, frames, hosts, budget, sp)?;
        eval_index(EvalVal::Borrowed(v), idx.as_ref(), sp)
      } else {
        match eval_expr_val(*idx_expr, env, frames, hosts, budget, sp)?.as_ref() {
          TemplateValue::String(k) => Ok(env.get_prop(k).map_or(EvalVal::Owned(TemplateValue::Null), EvalVal::Borrowed)),
          o => Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot index map with {}", o.type_name())), sp)),
        }
      }
    }
    ExprNode::Index(base, idx_expr) => {
      let (v, idx) = (eval_expr_val(*base, env, frames, hosts, budget, sp)?, eval_expr_val(*idx_expr, env, frames, hosts, budget, sp)?);
      eval_index(v, idx.as_ref(), sp)
    }
    ExprNode::Not(inner) => Ok(EvalVal::Owned(TemplateValue::Bool(!eval_expr_val(*inner, env, frames, hosts, budget, sp)?.as_ref().is_truthy()))),
    ExprNode::Neg(inner) => match eval_expr_val(*inner, env, frames, hosts, budget, sp)?.as_ref() {
      TemplateValue::Int(n) => n.checked_neg().map(|v| EvalVal::Owned(TemplateValue::Int(v))).ok_or_else(|| TemplateError::vm(VmErrorKind::ArithmeticError("integer negation overflow".into()), sp)),
      TemplateValue::Float(f) => Ok(EvalVal::Owned(TemplateValue::Float(-*f))),
      o => Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot negate {}", o.type_name())), sp)),
    },
    ExprNode::Ternary { cond, then_expr, else_expr } => {
      eval_expr_val(if eval_expr_val(*cond, env, frames, hosts, budget, sp)?.as_ref().is_truthy() { *then_expr } else { *else_expr }, env, frames, hosts, budget, sp)
    }
    ExprNode::Binary { op: op @ (BinOp::Or | BinOp::And), left, right } => {
      let l = eval_expr_val(*left, env, frames, hosts, budget, sp)?;
      if l.as_ref().is_truthy() == (*op == BinOp::Or) { Ok(l) } else { eval_expr_val(*right, env, frames, hosts, budget, sp) }
    }
    ExprNode::Binary { op, left, right } => {
      let (l, r) = (eval_expr_val(*left, env, frames, hosts, budget, sp)?, eval_expr_val(*right, env, frames, hosts, budget, sp)?);
      let (la, ra) = (l.as_ref(), r.as_ref());
      let res = match op {
        BinOp::Eq | BinOp::Ne => TemplateValue::Bool(eval_value_eq(la, ra, budget, sp)? ^ (*op == BinOp::Ne)),
        BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
          let ord = match (la, ra) {
            (TemplateValue::Int(x), TemplateValue::Int(y)) => Some(x.cmp(y)),
            (TemplateValue::Int(x), TemplateValue::Float(y)) => cmp_i64_f64(*x, *y),
            (TemplateValue::Float(x), TemplateValue::Int(y)) => cmp_i64_f64(*y, *x).map(Ordering::reverse),
            (TemplateValue::Float(x), TemplateValue::Float(y)) => x.partial_cmp(y),
            (TemplateValue::String(x), TemplateValue::String(y)) => Some(eval_str_cmp(x, y, budget, sp)?),
            _ => return Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot compare {} and {}", la.type_name(), ra.type_name())), sp)),
          };
          TemplateValue::Bool(ord.is_some_and(|o| {
            matches!((op, o), (BinOp::Lt, Ordering::Less) | (BinOp::Le, Ordering::Less | Ordering::Equal) | (BinOp::Gt, Ordering::Greater) | (BinOp::Ge, Ordering::Greater | Ordering::Equal))
          }))
        }
        BinOp::Add if matches!(la, TemplateValue::String(_)) || matches!(ra, TemplateValue::String(_)) => {
          let rem = budget.remaining_alloc();
          let pre = la.alloc_weight_capped(rem).saturating_add(ra.alloc_weight_capped(rem));
          budget.charge_alloc(pre, sp)?;
          let s = match (l, r) {
            (EvalVal::Owned(TemplateValue::String(mut a)), EvalVal::Owned(TemplateValue::String(b))) => {
              a.push_str(&b);
              a
            }
            (EvalVal::Owned(TemplateValue::String(mut a)), EvalVal::Borrowed(TemplateValue::String(b))) => {
              a.push_str(b);
              a
            }
            (EvalVal::Borrowed(TemplateValue::String(a)), EvalVal::Borrowed(TemplateValue::String(b))) => {
              let mut s = String::with_capacity(a.len() + b.len());
              s.push_str(a);
              s.push_str(b);
              s
            }
            (EvalVal::Borrowed(TemplateValue::String(a)), EvalVal::Owned(TemplateValue::String(b))) => {
              let mut s = String::with_capacity(a.len() + b.len());
              s.push_str(a);
              s.push_str(&b);
              s
            }
            (EvalVal::Owned(TemplateValue::String(mut a)), r) => {
              push_template_val(&mut a, r.as_ref());
              a
            }
            (l, r) => match (l.as_ref(), r.as_ref()) {
              (TemplateValue::String(a), TemplateValue::String(b)) => {
                let mut s = String::with_capacity(a.len() + b.len());
                s.push_str(a);
                s.push_str(b);
                s
              }
              (TemplateValue::String(a), rv) => {
                let mut s = String::with_capacity(a.len() + 20);
                s.push_str(a);
                push_template_val(&mut s, rv);
                s
              }
              (lv, TemplateValue::String(b)) => {
                let mut s = String::with_capacity(b.len() + 20);
                push_template_val(&mut s, lv);
                s.push_str(b);
                s
              }
              _ => unreachable!(),
            },
          };
          charge_extra(budget, s.len(), pre, sp)?;
          TemplateValue::String(s)
        }
        BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod => eval_numeric_binop(*op, la, ra, sp)?,
        BinOp::Or | BinOp::And => unreachable!(),
      };
      Ok(EvalVal::Owned(res))
    }
    ExprNode::Call { name, args } => {
      budget.check_cancelled(sp)?;
      let entry = hosts.get(name).ok_or_else(|| TemplateError::vm(VmErrorKind::UnknownHostFunction(name.clone()), sp))?;
      let out = match entry {
        HostEntry::Slice(func) => match args.as_slice() {
          [] => func(&[]),
          [only] => {
            let v = eval_expr_val(*only, env, frames, hosts, budget, sp)?;
            func(std::slice::from_ref(v.as_ref()))
          }
          _ => {
            let evaluated: Vec<_> = args.iter().map(|&a| eval_expr_owned(a, env, frames, hosts, budget, sp)).collect::<Result<_, _>>()?;
            func(&evaluated)
          }
        },
        HostEntry::Ref(func) => match args.len() {
          0 => func(&[]),
          n if n <= 8 => {
            let mut vals: [Option<EvalVal<'_, '_>>; 8] = [const { None }; 8];
            for (slot, &a) in vals.iter_mut().zip(args.iter()) {
              *slot = Some(eval_expr_val(a, env, frames, hosts, budget, sp)?);
            }
            let mut refs: [&TemplateValue; 8] = [&TemplateValue::Null; 8];
            for (r, v) in refs.iter_mut().zip(vals.iter().take(n)) {
              if let Some(val) = v {
                *r = val.as_ref();
              }
            }
            func(&refs[..n])
          }
          _ => {
            let vals: Vec<_> = args.iter().map(|&a| eval_expr_val(a, env, frames, hosts, budget, sp)).collect::<Result<_, _>>()?;
            let refs: Vec<&TemplateValue> = vals.iter().map(EvalVal::as_ref).collect();
            func(&refs)
          }
        },
      }
      .map_err(|m| TemplateError::vm(VmErrorKind::HostCallFailed(m), sp))?;
      budget.check_cancelled(sp)?;
      budget.charge_alloc(out.alloc_weight_capped(budget.remaining_alloc()), sp)?;
      Ok(EvalVal::Owned(out))
    }
    ExprNode::List(items) => {
      let out: Vec<_> = items.iter().map(|&i| eval_expr_owned(i, env, frames, hosts, budget, sp)).collect::<Result<_, _>>()?;
      budget.charge_alloc(out.len().max(1), sp)?;
      Ok(EvalVal::Owned(TemplateValue::List(out)))
    }
  }
}

pub(crate) const STR_CMP_CHUNK: usize = 64;

fn eval_str_cmp(a: &str, b: &str, budget: &mut VmBudget, sp: SourceSpan) -> Result<Ordering, TemplateError> {
  let (ab, bb, mut off) = (a.as_bytes(), b.as_bytes(), 0usize);
  let min_len = ab.len().min(bb.len());
  while off < min_len {
    if off & 4095 == 0 {
      budget.check_cancelled(sp)?;
    }
    budget.charge_fuel(1, sp)?;
    let end = (off + STR_CMP_CHUNK).min(min_len);
    match ab[off..end].cmp(&bb[off..end]) {
      Ordering::Equal => off = end,
      ord => return Ok(ord),
    }
  }
  Ok(ab.len().cmp(&bb.len()))
}

#[inline]
fn eval_scalar_eq(left: &TemplateValue, right: &TemplateValue, budget: &mut VmBudget, sp: SourceSpan) -> Result<Option<bool>, TemplateError> {
  let seq_eq = |a: usize, b: usize| if a != b { Some(false) } else { (a == 0).then_some(true) };
  Ok(match (left, right) {
    (TemplateValue::Null, TemplateValue::Null) => Some(true),
    (TemplateValue::Bool(a), TemplateValue::Bool(b)) => Some(a == b),
    (TemplateValue::Int(a), TemplateValue::Int(b)) => Some(a == b),
    (TemplateValue::Float(a), TemplateValue::Float(b)) => Some(a == b),
    (TemplateValue::Int(a), TemplateValue::Float(b)) | (TemplateValue::Float(b), TemplateValue::Int(a)) => Some(cmp_i64_f64(*a, *b) == Some(Ordering::Equal)),
    (TemplateValue::String(a), TemplateValue::String(b)) => Some(a.len() == b.len() && eval_str_cmp(a, b, budget, sp)? == Ordering::Equal),
    (TemplateValue::List(a), TemplateValue::List(b)) => seq_eq(a.len(), b.len()),
    (TemplateValue::Map(a), TemplateValue::Map(b)) => seq_eq(a.len(), b.len()),
    _ => Some(false),
  })
}

#[inline]
fn eval_value_eq(left: &TemplateValue, right: &TemplateValue, budget: &mut VmBudget, sp: SourceSpan) -> Result<bool, TemplateError> {
  if let Some(eq) = eval_scalar_eq(left, right, budget, sp)? {
    return Ok(eq);
  }
  eval_value_eq_nested(left, right, budget, sp)
}

fn eval_value_eq_nested(left: &TemplateValue, right: &TemplateValue, budget: &mut VmBudget, sp: SourceSpan) -> Result<bool, TemplateError> {
  let mut stack = vec![(left, right, budget.depth)];
  while let Some((l, r, depth)) = stack.pop() {
    if let Some(eq) = eval_scalar_eq(l, r, budget, sp)? {
      if !eq {
        return Ok(false);
      }
      continue;
    }
    let next = depth.saturating_add(1);
    (next <= budget.limits.max_depth).then_some(()).ok_or_else(|| TemplateError::vm(VmErrorKind::DepthExceeded { limit: budget.limits.max_depth }, sp))?;
    match (l, r) {
      (TemplateValue::List(a), TemplateValue::List(b)) => {
        budget.charge_fuel(a.len() as u64, sp)?;
        stack.extend(a.iter().zip(b.iter()).rev().map(|(x, y)| (x, y, next)));
      }
      (TemplateValue::Map(a), TemplateValue::Map(b)) => {
        budget.charge_fuel(a.len() as u64, sp)?;
        for ((ka, va), (kb, vb)) in a.iter().zip(b.iter()) {
          if ka.len() != kb.len() || eval_str_cmp(ka, kb, budget, sp)? != Ordering::Equal {
            return Ok(false);
          }
          stack.push((va, vb, next));
        }
      }
      _ => unreachable!(),
    }
  }
  Ok(true)
}

fn eval_numeric_binop(op: BinOp, l: &TemplateValue, r: &TemplateValue, sp: SourceSpan) -> Result<TemplateValue, TemplateError> {
  let (zero_err, ovf, verb) = match op {
    BinOp::Add => (None, "addition", "add"),
    BinOp::Sub => (None, "subtraction", "subtract"),
    BinOp::Mul => (None, "multiplication", "multiply"),
    BinOp::Div => (Some("division by zero"), "division", "divide"),
    BinOp::Mod => (Some("modulo by zero"), "modulo", "compute modulo of"),
    _ => unreachable!(),
  };
  let arith_err = |msg: String| TemplateError::vm(VmErrorKind::ArithmeticError(msg), sp);
  if let (TemplateValue::Int(a), TemplateValue::Int(b)) = (l, r) {
    if let Some(msg) = zero_err.filter(|_| *b == 0) {
      return Err(arith_err(msg.into()));
    }
    return match op {
      BinOp::Add => a.checked_add(*b),
      BinOp::Sub => a.checked_sub(*b),
      BinOp::Mul => a.checked_mul(*b),
      BinOp::Div => a.checked_div(*b),
      BinOp::Mod => a.checked_rem(*b),
      _ => unreachable!(),
    }
    .map(TemplateValue::Int)
    .ok_or_else(|| arith_err(format!("integer {ovf} overflow")));
  }
  let as_f64 = |v: &TemplateValue| match v {
    TemplateValue::Int(n) => Some(*n as f64),
    TemplateValue::Float(f) => Some(*f),
    _ => None,
  };
  let (x, y) = as_f64(l).zip(as_f64(r)).ok_or_else(|| TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot {verb} {} and {}", l.type_name(), r.type_name())), sp))?;
  if let Some(msg) = zero_err.filter(|_| y == 0.0) {
    return Err(arith_err(msg.into()));
  }
  Ok(TemplateValue::Float(match op {
    BinOp::Add => x + y,
    BinOp::Sub => x - y,
    BinOp::Mul => x * y,
    BinOp::Div => x / y,
    BinOp::Mod => x % y,
    _ => unreachable!(),
  }))
}

fn eval_expr_owned(expr: ExprId, env: &EvalEnv<'_, '_>, frames: Option<&LoopFrame<'_>>, hosts: &HostRegistry, budget: &mut VmBudget, sp: SourceSpan) -> Result<TemplateValue, TemplateError> {
  match eval_expr_val(expr, env, frames, hosts, budget, sp)? {
    EvalVal::Owned(v) => Ok(v),
    v => {
      let r = v.as_ref();
      budget.charge_alloc(r.alloc_weight_capped(budget.remaining_alloc()), sp)?;
      Ok(r.clone())
    }
  }
}
