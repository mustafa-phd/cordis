use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

use cordis_ssr::TemplateValue;

use crate::error::{SourceSpan, TemplateError, VmErrorKind};
use crate::ir::{BinOp, ExecProgram, ExprId, ExprInstr, ExprNode, Frontmatter, HostEntry, HostRegistry, PropSchema, VmLimits};

#[inline]
pub(crate) fn push_i64_str(out: &mut String, v: i64) {
  let mut buf = [0u8; 21];
  if let Ok(s) = std::str::from_utf8(cordis_integrity::ascii::fmt_i64(v, &mut buf)) {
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

const FUEL_CANCEL_STRIDE: u64 = 64;

#[derive(Debug, Clone)]
pub struct VmBudget {
  limits: VmLimits,
  fuel_remaining: u64,
  cancel_floor: u64,
  loop_iterations: usize,
  allocations: usize,
  depth: usize,
  cancel: Option<Arc<AtomicBool>>,
}
impl VmBudget {
  pub const fn new(limits: VmLimits) -> Self {
    Self { limits, fuel_remaining: limits.max_fuel, cancel_floor: 0, loop_iterations: 0, allocations: 0, depth: 0, cancel: None }
  }
  pub fn with_cancel_flag(mut self, cancel: impl Into<Option<Arc<AtomicBool>>>) -> Self {
    self.set_cancel_flag(cancel);
    self
  }
  pub fn set_cancel_flag(&mut self, cancel: impl Into<Option<Arc<AtomicBool>>>) {
    self.cancel = cancel.into();
    self.cancel_floor = if self.cancel.is_some() { if self.fuel_remaining == self.limits.max_fuel { u64::MAX } else { self.fuel_remaining & !(FUEL_CANCEL_STRIDE - 1) } } else { 0 };
  }
  #[inline]
  pub(crate) fn check_cancelled(&self, sp: SourceSpan) -> Result<(), TemplateError> {
    if self.cancel.as_deref().is_some_and(|f| f.load(AtomicOrdering::Relaxed)) {
      return Err(TemplateError::vm(VmErrorKind::Cancelled, sp));
    }
    Ok(())
  }
  #[inline]
  pub(crate) const fn remaining_alloc(&self) -> usize {
    self.limits.max_allocations.saturating_sub(self.allocations)
  }
  #[inline]
  pub(crate) fn check_depth(&self, extra: usize, sp: SourceSpan) -> Result<(), TemplateError> {
    if self.depth.saturating_add(extra) <= self.limits.max_depth { Ok(()) } else { Err(TemplateError::vm(VmErrorKind::DepthExceeded { limit: self.limits.max_depth }, sp)) }
  }
  #[inline]
  fn enter_depth(&mut self, sp: SourceSpan) -> Result<(), TemplateError> {
    if self.depth < self.limits.max_depth {
      self.depth += 1;
      Ok(())
    } else {
      Err(TemplateError::vm(VmErrorKind::DepthExceeded { limit: self.limits.max_depth }, sp))
    }
  }
  #[cold]
  #[inline(never)]
  fn charge_fuel_exhausted(&self, sp: SourceSpan) -> Result<(), TemplateError> {
    self.check_cancelled(sp)?;
    Err(TemplateError::vm(VmErrorKind::FuelExhausted { limit: self.limits.max_fuel }, sp))
  }
  #[cold]
  #[inline(never)]
  fn charge_fuel_stride(&mut self, next: u64, sp: SourceSpan) -> Result<(), TemplateError> {
    self.check_cancelled(sp)?;
    self.cancel_floor = next & !(FUEL_CANCEL_STRIDE - 1);
    Ok(())
  }
  #[inline]
  pub fn charge_fuel(&mut self, units: u64, sp: SourceSpan) -> Result<(), TemplateError> {
    let Some(next) = self.fuel_remaining.checked_sub(units) else {
      return self.charge_fuel_exhausted(sp);
    };
    self.fuel_remaining = next;
    if next < self.cancel_floor || (units == 0 && self.cancel_floor == u64::MAX) {
      return self.charge_fuel_stride(next, sp);
    }
    Ok(())
  }
  #[inline]
  pub fn charge_loop_iteration(&mut self, sp: SourceSpan) -> Result<(), TemplateError> {
    if self.cancel.is_some() && self.loop_iterations & 15 == 0 {
      self.check_cancelled(sp)?;
    }
    self.loop_iterations = self.loop_iterations.saturating_add(1);
    if self.loop_iterations <= self.limits.max_loop_iterations { Ok(()) } else { Err(TemplateError::vm(VmErrorKind::LoopLimitExceeded { limit: self.limits.max_loop_iterations }, sp)) }
  }
  #[inline]
  pub(crate) fn charge_alloc(&mut self, units: usize, sp: SourceSpan) -> Result<(), TemplateError> {
    let next = self.allocations.saturating_add(units);
    self.allocations = next;
    if next <= self.limits.max_allocations { Ok(()) } else { Err(TemplateError::vm(VmErrorKind::AllocationLimitExceeded { limit: self.limits.max_allocations }, sp)) }
  }
  #[inline]
  pub(crate) fn has_batch_headroom(&self, fuel: u64, alloc: usize, max_depth: usize) -> bool {
    self.depth.saturating_add(max_depth) <= self.limits.max_depth
      && self.allocations.saturating_add(alloc) <= self.limits.max_allocations
      && self.cancel_floor != u64::MAX
      && self.fuel_remaining.checked_sub(fuel).is_some_and(|next| next >= self.cancel_floor)
  }
  #[inline]
  pub(crate) fn commit_batch_unchecked(&mut self, fuel: u64, alloc: usize) {
    self.fuel_remaining -= fuel;
    self.allocations += alloc;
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

#[derive(Clone, Copy)]
pub(crate) enum SlotVal<'a> {
  Empty,
  Ref(&'a TemplateValue),
  Int(i64),
}

#[allow(clippy::large_enum_variant)]
pub(crate) enum SlotTable<'a> {
  Empty,
  Inline4 { slots: [SlotVal<'a>; 4], len: usize },
  Inline16 { slots: [SlotVal<'a>; 16], len: usize },
  Heap(Vec<SlotVal<'a>>),
}
impl<'a> SlotTable<'a> {
  #[inline]
  pub(crate) fn new_budgeted(len: usize, budget: &mut VmBudget, sp: SourceSpan) -> Result<Self, TemplateError> {
    if len == 0 {
      Ok(Self::Empty)
    } else if len <= 4 {
      Ok(Self::Inline4 { slots: [SlotVal::Empty; 4], len })
    } else if len <= 16 {
      Ok(Self::Inline16 { slots: [SlotVal::Empty; 16], len })
    } else {
      budget.charge_alloc(len.saturating_mul(std::mem::size_of::<SlotVal<'_>>()), sp)?;
      Ok(Self::Heap(vec![SlotVal::Empty; len]))
    }
  }
  #[inline]
  pub(crate) fn from_slice_budgeted(src: &[SlotVal<'a>], budget: &mut VmBudget, sp: SourceSpan) -> Result<Self, TemplateError> {
    let len = src.len();
    if len == 0 {
      Ok(Self::Empty)
    } else if len <= 4 {
      let mut slots = [SlotVal::Empty; 4];
      slots[..len].copy_from_slice(src);
      Ok(Self::Inline4 { slots, len })
    } else if len <= 16 {
      let mut slots = [SlotVal::Empty; 16];
      slots[..len].copy_from_slice(src);
      Ok(Self::Inline16 { slots, len })
    } else {
      budget.charge_alloc(len.saturating_mul(std::mem::size_of::<SlotVal<'_>>()), sp)?;
      Ok(Self::Heap(src.to_vec()))
    }
  }
  #[inline]
  pub(crate) fn as_slice(&self) -> &[SlotVal<'a>] {
    match self {
      Self::Empty => &[],
      Self::Inline4 { slots, len } => &slots[..*len],
      Self::Inline16 { slots, len } => &slots[..*len],
      Self::Heap(v) => v.as_slice(),
    }
  }
  #[inline]
  pub(crate) fn as_mut_slice(&mut self) -> &mut [SlotVal<'a>] {
    match self {
      Self::Empty => &mut [],
      Self::Inline4 { slots, len } => &mut slots[..*len],
      Self::Inline16 { slots, len } => &mut slots[..*len],
      Self::Heap(v) => v.as_mut_slice(),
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
  #[inline]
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

pub(crate) enum EvalVal<'a, 'e> {
  Borrowed(&'a TemplateValue),
  Local(&'e TemplateValue),
  Owned(TemplateValue),
}
impl<'a, 'e> EvalVal<'a, 'e> {
  #[inline]
  pub(crate) const fn as_ref(&self) -> &TemplateValue {
    match self {
      Self::Borrowed(v) => v,
      Self::Local(v) => v,
      Self::Owned(v) => v,
    }
  }
  #[inline]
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

#[derive(Clone, Copy)]
pub(crate) enum SlotsView<'a, 'e> {
  Table(&'e [SlotVal<'e>]),
  Locals(&'e [Option<Cow<'a, TemplateValue>>]),
}

pub(crate) struct EvalEnv<'a, 'e> {
  pub(crate) exprs: &'a [ExprNode],
  pub(crate) props: Props<'a>,
  pub(crate) prop_schema: Option<&'a PropSchema>,
  pub(crate) slots: SlotsView<'a, 'e>,
}
impl<'a, 'e> EvalEnv<'a, 'e> {
  #[inline]
  pub(crate) fn get_prop(&self, name: &str) -> Option<&'a TemplateValue> {
    self.props.get(name).or_else(|| self.prop_schema.and_then(|s| s.get(name)?.as_ref()))
  }
  #[inline]
  pub(crate) fn slot_table_slice(&self) -> &'e [SlotVal<'e>] {
    match self.slots {
      SlotsView::Table(s) => s,
      SlotsView::Locals(_) => &[],
    }
  }
  #[inline]
  pub(crate) fn get_slot(&self, slot: u32) -> SlotVal<'e> {
    match self.slots {
      SlotsView::Table(s) => s.get(slot as usize).copied().unwrap_or(SlotVal::Empty),
      SlotsView::Locals(s) => match s.get(slot as usize) {
        Some(Some(v)) => SlotVal::Ref(v.as_ref()),
        _ => SlotVal::Empty,
      },
    }
  }
  #[inline]
  fn lookup_local(&self, slot: u32) -> EvalVal<'a, 'e> {
    match self.get_slot(slot) {
      SlotVal::Empty => EvalVal::Owned(TemplateValue::Null),
      SlotVal::Ref(v) => EvalVal::Local(v),
      SlotVal::Int(n) => EvalVal::Owned(TemplateValue::Int(n)),
    }
  }
}

pub(crate) fn run_frontmatter<'a>(
  fm: &'a Frontmatter, exprs: &'a [ExprNode], fm_slots: u32, props: Props<'a>, prop_schema: Option<&'a PropSchema>, hosts: &HostRegistry, budget: &mut VmBudget,
) -> Result<LocalSlots<'a>, TemplateError> {
  let mut slots = LocalSlots::with_len(fm_slots as usize);
  for &(slot, expr, sp) in &fm.bindings {
    let env = EvalEnv { exprs, props, prop_schema, slots: SlotsView::Locals(slots.as_slice()) };
    let val = eval_expr_val(expr, &env, hosts, budget, sp)?.into_long_cow(budget, sp)?;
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
pub(crate) fn eval_expr_val<'a, 'e>(expr: ExprId, env: &'e EvalEnv<'a, 'e>, hosts: &HostRegistry, budget: &mut VmBudget, sp: SourceSpan) -> Result<EvalVal<'a, 'e>, TemplateError>
where
  'a: 'e,
{
  match env.exprs.get(expr.0 as usize) {
    Some(ExprNode::Literal(v)) => {
      budget.check_depth(1, sp)?;
      budget.charge_fuel(1, sp)?;
      Ok(EvalVal::Borrowed(v))
    }
    Some(ExprNode::Local(slot)) => {
      budget.check_depth(1, sp)?;
      budget.charge_fuel(1, sp)?;
      Ok(env.lookup_local(*slot))
    }
    Some(ExprNode::Field(base, field)) if matches!(env.exprs.get(base.0 as usize), Some(ExprNode::Local(_))) => {
      if let Some(ExprNode::Local(slot)) = env.exprs.get(base.0 as usize) {
        budget.check_depth(2, sp)?;
        budget.charge_fuel(2, sp)?;
        eval_field(env.lookup_local(*slot), field, sp)
      } else {
        unreachable!()
      }
    }
    _ => {
      budget.enter_depth(sp)?;
      let res = eval_expr_inner(expr, env, hosts, budget, sp);
      budget.depth = budget.depth.saturating_sub(1);
      res
    }
  }
}

#[inline]
pub(crate) fn eval_expr<'a>(expr: ExprId, env: &'a EvalEnv<'a, 'a>, hosts: &HostRegistry, budget: &mut VmBudget, sp: SourceSpan) -> Result<Cow<'a, TemplateValue>, TemplateError> {
  eval_expr_val(expr, env, hosts, budget, sp).map(EvalVal::into_cow)
}

pub(crate) enum FastVal<'a, 'e> {
  Null,
  Bool(bool),
  Int(i64),
  Float(f64),
  Str(&'a str),
  Ref(&'e TemplateValue),
  Owned(TemplateValue),
}
impl<'a, 'e> FastVal<'a, 'e> {
  #[inline]
  fn from_ref(v: &'e TemplateValue) -> Self {
    match v {
      TemplateValue::Null => Self::Null,
      TemplateValue::Bool(b) => Self::Bool(*b),
      TemplateValue::Int(n) => Self::Int(*n),
      TemplateValue::Float(f) => Self::Float(*f),
      _ => Self::Ref(v),
    }
  }
  #[inline]
  fn is_truthy(&self) -> bool {
    match self {
      Self::Null => false,
      Self::Bool(b) => *b,
      Self::Int(n) => *n != 0,
      Self::Float(f) => *f != 0.0 && !f.is_nan(),
      Self::Str(s) => !s.is_empty(),
      Self::Ref(v) => v.is_truthy(),
      Self::Owned(v) => v.is_truthy(),
    }
  }
  #[inline]
  fn as_str(&self) -> Option<&str> {
    match self {
      Self::Str(s) => Some(s),
      Self::Ref(TemplateValue::String(s)) | Self::Owned(TemplateValue::String(s)) => Some(s.as_str()),
      _ => None,
    }
  }
  fn type_name(&self) -> &'static str {
    match self {
      Self::Null => "null",
      Self::Bool(_) => "bool",
      Self::Int(_) => "int",
      Self::Float(_) => "float",
      Self::Str(_) => "string",
      Self::Ref(v) => v.type_name(),
      Self::Owned(v) => v.type_name(),
    }
  }
  fn into_template_value(self) -> TemplateValue {
    match self {
      Self::Null => TemplateValue::Null,
      Self::Bool(b) => TemplateValue::Bool(b),
      Self::Int(n) => TemplateValue::Int(n),
      Self::Float(f) => TemplateValue::Float(f),
      Self::Str(s) => TemplateValue::String(s.to_owned()),
      Self::Ref(v) => v.clone(),
      Self::Owned(v) => v,
    }
  }
  fn push_to_string(&self, out: &mut String) {
    match self {
      Self::Null => {}
      Self::Bool(true) => out.push_str("true"),
      Self::Bool(false) => out.push_str("false"),
      Self::Int(n) => push_i64_str(out, *n),
      Self::Float(f) => {
        let _ = write!(out, "{}", TemplateValue::Float(*f));
      }
      Self::Str(s) => out.push_str(s),
      Self::Ref(v) => push_template_val(out, v),
      Self::Owned(v) => push_template_val(out, v),
    }
  }
  fn alloc_weight_capped(&self, cap: usize) -> usize {
    match self {
      Self::Null | Self::Bool(_) | Self::Int(_) | Self::Float(_) => 1,
      Self::Str(s) => s.len().max(1),
      Self::Ref(v) => v.alloc_weight_capped(cap),
      Self::Owned(v) => v.alloc_weight_capped(cap),
    }
  }
}

#[inline]
fn fast_field<'a, 'e>(val: FastVal<'a, 'e>, field: &str, sp: SourceSpan) -> Result<FastVal<'a, 'e>, TemplateError> {
  match val {
    FastVal::Ref(TemplateValue::Map(m)) => Ok(m.get(field).map_or(FastVal::Null, FastVal::from_ref)),
    FastVal::Owned(TemplateValue::Map(mut m)) => Ok(m.remove(field).map_or(FastVal::Null, FastVal::Owned)),
    FastVal::Null => Ok(FastVal::Null),
    FastVal::Ref(TemplateValue::List(xs)) if field == "length" => Ok(FastVal::Int(xs.len() as i64)),
    FastVal::Owned(TemplateValue::List(xs)) if field == "length" => Ok(FastVal::Int(xs.len() as i64)),
    FastVal::Str(s) if field == "length" => Ok(FastVal::Int(s.len() as i64)),
    FastVal::Ref(TemplateValue::String(s)) if field == "length" => Ok(FastVal::Int(s.len() as i64)),
    FastVal::Owned(TemplateValue::String(s)) if field == "length" => Ok(FastVal::Int(s.len() as i64)),
    o => Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot access `.{field}` on {}", o.type_name())), sp)),
  }
}

#[inline]
fn fast_eq(l: &FastVal<'_, '_>, r: &FastVal<'_, '_>, budget: &mut VmBudget, sp: SourceSpan) -> Result<bool, TemplateError> {
  match (l, r) {
    (FastVal::Int(a), FastVal::Int(b)) => Ok(a == b),
    (FastVal::Bool(a), FastVal::Bool(b)) => Ok(a == b),
    (FastVal::Null, FastVal::Null) => Ok(true),
    (FastVal::Float(a), FastVal::Float(b)) => Ok(a == b),
    (FastVal::Int(a), FastVal::Float(b)) | (FastVal::Float(b), FastVal::Int(a)) => Ok(cmp_i64_f64(*a, *b) == Some(Ordering::Equal)),
    _ => {
      if let (Some(a), Some(b)) = (l.as_str(), r.as_str()) {
        return Ok(a.len() == b.len() && eval_str_cmp(a, b, budget, sp)? == Ordering::Equal);
      }
      match (l, r) {
        (FastVal::Ref(a), FastVal::Ref(b)) => eval_value_eq(a, b, budget, sp),
        (FastVal::Ref(a), FastVal::Owned(b)) | (FastVal::Owned(b), FastVal::Ref(a)) => eval_value_eq(a, b, budget, sp),
        (FastVal::Owned(a), FastVal::Owned(b)) => eval_value_eq(a, b, budget, sp),
        _ => Ok(false),
      }
    }
  }
}

pub(crate) fn eval_expr_prog<'a, 'e>(
  prog: &'a ExecProgram, prog_idx: u32, env: &'e EvalEnv<'a, 'e>, slot_slice: &'e [SlotVal<'e>], budget: &mut VmBudget, sp: SourceSpan, precharged: bool,
) -> Result<FastVal<'a, 'e>, TemplateError>
where
  'a: 'e,
{
  let ep = prog.expr_progs[prog_idx as usize];
  if !precharged {
    budget.check_depth(ep.max_depth as usize, sp)?;
    budget.charge_fuel(u64::from(ep.static_fuel), sp)?;
  }
  let instrs = &prog.expr_instrs[ep.start as usize..ep.end as usize];
  let mut stack: [FastVal<'a, 'e>; 32] = [const { FastVal::Null }; 32];
  let mut top = 0usize;
  let mut pc = 0usize;
  while pc < instrs.len() {
    match instrs[pc] {
      ExprInstr::PushInt(n) => {
        stack[top] = FastVal::Int(n);
        top += 1;
      }
      ExprInstr::PushFloat(f) => {
        stack[top] = FastVal::Float(f);
        top += 1;
      }
      ExprInstr::PushBool(b) => {
        stack[top] = FastVal::Bool(b);
        top += 1;
      }
      ExprInstr::PushNull => {
        stack[top] = FastVal::Null;
        top += 1;
      }
      ExprInstr::PushStr { off, len } => {
        stack[top] = FastVal::Str(prog.pool_str(off, len));
        top += 1;
      }
      ExprInstr::LoadLocal(slot) => {
        stack[top] = match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
          SlotVal::Int(n) => FastVal::Int(n),
          SlotVal::Ref(v) => FastVal::from_ref(v),
          SlotVal::Empty => FastVal::Null,
        };
        top += 1;
      }
      ExprInstr::LoadLocalField { slot, field_off, field_len } => {
        let field = prog.pool_str(field_off, field_len);
        stack[top] = match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
          SlotVal::Ref(TemplateValue::Map(m)) => m.get(field).map_or(FastVal::Null, FastVal::from_ref),
          SlotVal::Empty | SlotVal::Ref(TemplateValue::Null) => FastVal::Null,
          SlotVal::Ref(v) => fast_field(FastVal::Ref(v), field, sp)?,
          SlotVal::Int(n) => fast_field(FastVal::Int(n), field, sp)?,
        };
        top += 1;
      }
      ExprInstr::LoadPropField { field_off, field_len, check_props_key } => {
        let field = prog.pool_str(field_off, field_len);
        stack[top] = if check_props_key && let Some(pv) = env.get_prop("props") {
          budget.check_depth(1, sp)?;
          budget.charge_fuel(1, sp)?;
          fast_field(FastVal::Ref(pv), field, sp)?
        } else {
          env.get_prop(field).map_or(FastVal::Null, FastVal::from_ref)
        };
        top += 1;
      }
      ExprInstr::Field { field_off, field_len } => {
        let base = std::mem::replace(&mut stack[top - 1], FastVal::Null);
        stack[top - 1] = fast_field(base, prog.pool_str(field_off, field_len), sp)?;
      }
      ExprInstr::Not => {
        let b = !stack[top - 1].is_truthy();
        stack[top - 1] = FastVal::Bool(b);
      }
      ExprInstr::Neg => {
        stack[top - 1] = match &stack[top - 1] {
          FastVal::Int(n) => FastVal::Int(n.checked_neg().ok_or_else(|| TemplateError::vm(VmErrorKind::ArithmeticError("integer negation overflow".into()), sp))?),
          FastVal::Float(f) => FastVal::Float(-*f),
          o => return Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot negate {}", o.type_name())), sp)),
        };
      }
      ExprInstr::Bin(op) => {
        let r = std::mem::replace(&mut stack[top - 1], FastVal::Null);
        let l = std::mem::replace(&mut stack[top - 2], FastVal::Null);
        top -= 1;
        stack[top - 1] = match (op, &l, &r) {
          (BinOp::Add, FastVal::Int(a), FastVal::Int(b)) => FastVal::Int(a.checked_add(*b).ok_or_else(|| TemplateError::vm(VmErrorKind::ArithmeticError("integer addition overflow".into()), sp))?),
          (BinOp::Sub, FastVal::Int(a), FastVal::Int(b)) => FastVal::Int(a.checked_sub(*b).ok_or_else(|| TemplateError::vm(VmErrorKind::ArithmeticError("integer subtraction overflow".into()), sp))?),
          (BinOp::Mul, FastVal::Int(a), FastVal::Int(b)) => {
            FastVal::Int(a.checked_mul(*b).ok_or_else(|| TemplateError::vm(VmErrorKind::ArithmeticError("integer multiplication overflow".into()), sp))?)
          }
          (BinOp::Div, FastVal::Int(a), FastVal::Int(b)) => {
            if *b == 0 {
              return Err(TemplateError::vm(VmErrorKind::ArithmeticError("division by zero".into()), sp));
            }
            FastVal::Int(a.checked_div(*b).ok_or_else(|| TemplateError::vm(VmErrorKind::ArithmeticError("integer division overflow".into()), sp))?)
          }
          (BinOp::Mod, FastVal::Int(a), FastVal::Int(b)) => {
            if *b == 0 {
              return Err(TemplateError::vm(VmErrorKind::ArithmeticError("modulo by zero".into()), sp));
            }
            FastVal::Int(a.checked_rem(*b).ok_or_else(|| TemplateError::vm(VmErrorKind::ArithmeticError("integer modulo overflow".into()), sp))?)
          }
          (BinOp::Lt, FastVal::Int(a), FastVal::Int(b)) => FastVal::Bool(a < b),
          (BinOp::Le, FastVal::Int(a), FastVal::Int(b)) => FastVal::Bool(a <= b),
          (BinOp::Gt, FastVal::Int(a), FastVal::Int(b)) => FastVal::Bool(a > b),
          (BinOp::Ge, FastVal::Int(a), FastVal::Int(b)) => FastVal::Bool(a >= b),
          (BinOp::Eq, _, _) => FastVal::Bool(fast_eq(&l, &r, budget, sp)?),
          (BinOp::Ne, _, _) => FastVal::Bool(!fast_eq(&l, &r, budget, sp)?),
          (BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge, _, _) => {
            let ord = match (&l, &r) {
              (FastVal::Int(x), FastVal::Float(y)) => cmp_i64_f64(*x, *y),
              (FastVal::Float(x), FastVal::Int(y)) => cmp_i64_f64(*y, *x).map(Ordering::reverse),
              (FastVal::Float(x), FastVal::Float(y)) => x.partial_cmp(y),
              _ => match (l.as_str(), r.as_str()) {
                (Some(x), Some(y)) => Some(eval_str_cmp(x, y, budget, sp)?),
                _ => return Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot compare {} and {}", l.type_name(), r.type_name())), sp)),
              },
            };
            FastVal::Bool(ord.is_some_and(|o| {
              matches!((op, o), (BinOp::Lt, Ordering::Less) | (BinOp::Le, Ordering::Less | Ordering::Equal) | (BinOp::Gt, Ordering::Greater) | (BinOp::Ge, Ordering::Greater | Ordering::Equal))
            }))
          }
          (BinOp::Add, _, _) if l.as_str().is_some() || r.as_str().is_some() => {
            let rem = budget.remaining_alloc();
            let pre = l.alloc_weight_capped(rem).saturating_add(r.alloc_weight_capped(rem));
            budget.charge_alloc(pre, sp)?;
            let s = match (l, r) {
              (FastVal::Owned(TemplateValue::String(mut a)), r) => {
                r.push_to_string(&mut a);
                a
              }
              (l, r) => {
                let cap = l.as_str().map_or(20, str::len) + r.as_str().map_or(20, str::len);
                let mut s = String::with_capacity(cap);
                l.push_to_string(&mut s);
                r.push_to_string(&mut s);
                s
              }
            };
            charge_extra(budget, s.len(), pre, sp)?;
            FastVal::Owned(TemplateValue::String(s))
          }
          (BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod, _, _) => {
            let lv = l.into_template_value();
            let rv = r.into_template_value();
            FastVal::Owned(eval_numeric_binop_float(op, &lv, &rv, sp)?)
          }
          (BinOp::Or | BinOp::And, _, _) => unreachable!(),
        };
      }
      ExprInstr::JumpIfFalse { target } => {
        let cond = std::mem::replace(&mut stack[top - 1], FastVal::Null);
        top -= 1;
        if !cond.is_truthy() {
          pc = target as usize;
          continue;
        }
      }
      ExprInstr::ShortCircuit { is_or, target } => {
        if stack[top - 1].is_truthy() == is_or {
          pc = target as usize;
          continue;
        }
        stack[top - 1] = FastVal::Null;
        top -= 1;
      }
      ExprInstr::Jump { target } => {
        pc = target as usize;
        continue;
      }
      ExprInstr::ChargeFuel(f) => {
        budget.charge_fuel(u64::from(f), sp)?;
      }
    }
    pc += 1;
  }
  Ok(std::mem::replace(&mut stack[0], FastVal::Null))
}

#[inline]
pub(crate) fn eval_field<'a, 'e>(v: EvalVal<'a, 'e>, field: &str, sp: SourceSpan) -> Result<EvalVal<'a, 'e>, TemplateError> {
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

fn eval_expr_inner<'a, 'e>(expr_id: ExprId, env: &'e EvalEnv<'a, 'e>, hosts: &HostRegistry, budget: &mut VmBudget, sp: SourceSpan) -> Result<EvalVal<'a, 'e>, TemplateError>
where
  'a: 'e,
{
  budget.charge_fuel(1, sp)?;
  let Some(node) = env.exprs.get(expr_id.0 as usize) else {
    return Err(expr_oob_err(expr_id.0));
  };
  match node {
    ExprNode::Literal(_) | ExprNode::Local(_) => unreachable!(),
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
        budget.check_depth(1, sp)?;
        budget.charge_fuel(1, sp)?;
        eval_field(EvalVal::Borrowed(v), field, sp)
      } else {
        Ok(env.get_prop(field).map_or(EvalVal::Owned(TemplateValue::Null), EvalVal::Borrowed))
      }
    }
    ExprNode::Field(base, field) => {
      let v = eval_expr_val(*base, env, hosts, budget, sp)?;
      eval_field(v, field, sp)
    }
    ExprNode::PropIndex(idx_expr) => {
      if let Some(v) = env.get_prop("props") {
        budget.check_depth(1, sp)?;
        budget.charge_fuel(1, sp)?;
        let idx = eval_expr_val(*idx_expr, env, hosts, budget, sp)?;
        eval_index(EvalVal::Borrowed(v), idx.as_ref(), sp)
      } else {
        match eval_expr_val(*idx_expr, env, hosts, budget, sp)?.as_ref() {
          TemplateValue::String(k) => Ok(env.get_prop(k).map_or(EvalVal::Owned(TemplateValue::Null), EvalVal::Borrowed)),
          o => Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot index map with {}", o.type_name())), sp)),
        }
      }
    }
    ExprNode::Index(base, idx_expr) => {
      let (v, idx) = (eval_expr_val(*base, env, hosts, budget, sp)?, eval_expr_val(*idx_expr, env, hosts, budget, sp)?);
      eval_index(v, idx.as_ref(), sp)
    }
    ExprNode::Not(inner) => Ok(EvalVal::Owned(TemplateValue::Bool(!eval_expr_val(*inner, env, hosts, budget, sp)?.as_ref().is_truthy()))),
    ExprNode::Neg(inner) => match eval_expr_val(*inner, env, hosts, budget, sp)?.as_ref() {
      TemplateValue::Int(n) => n.checked_neg().map(|v| EvalVal::Owned(TemplateValue::Int(v))).ok_or_else(|| TemplateError::vm(VmErrorKind::ArithmeticError("integer negation overflow".into()), sp)),
      TemplateValue::Float(f) => Ok(EvalVal::Owned(TemplateValue::Float(-*f))),
      o => Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot negate {}", o.type_name())), sp)),
    },
    ExprNode::Ternary { cond, then_expr, else_expr } => eval_expr_val(if eval_expr_val(*cond, env, hosts, budget, sp)?.as_ref().is_truthy() { *then_expr } else { *else_expr }, env, hosts, budget, sp),
    ExprNode::Binary { op: op @ (BinOp::Or | BinOp::And), left, right } => {
      let l = eval_expr_val(*left, env, hosts, budget, sp)?;
      if l.as_ref().is_truthy() == (*op == BinOp::Or) { Ok(l) } else { eval_expr_val(*right, env, hosts, budget, sp) }
    }
    ExprNode::Binary { op, left, right } => {
      let (l, r) = (eval_expr_val(*left, env, hosts, budget, sp)?, eval_expr_val(*right, env, hosts, budget, sp)?);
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
            (EvalVal::Owned(TemplateValue::String(mut a)), r) => {
              push_template_val(&mut a, r.as_ref());
              a
            }
            (l, r) => {
              let (lv, rv) = (l.as_ref(), r.as_ref());
              let cap = match (lv, rv) {
                (TemplateValue::String(a), TemplateValue::String(b)) => a.len() + b.len(),
                (TemplateValue::String(a), _) => a.len() + 20,
                (_, TemplateValue::String(b)) => b.len() + 20,
                _ => unreachable!(),
              };
              let mut s = String::with_capacity(cap);
              push_template_val(&mut s, lv);
              push_template_val(&mut s, rv);
              s
            }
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
            let v = eval_expr_val(*only, env, hosts, budget, sp)?;
            func(std::slice::from_ref(v.as_ref()))
          }
          _ => {
            let evaluated: Vec<_> = args.iter().map(|&a| eval_expr_owned(a, env, hosts, budget, sp)).collect::<Result<_, _>>()?;
            func(&evaluated)
          }
        },
        HostEntry::Ref(func) => match args.len() {
          0 => func(&[]),
          n if n <= 8 => {
            let mut vals: [Option<EvalVal<'_, '_>>; 8] = [const { None }; 8];
            for (slot, &a) in vals.iter_mut().zip(args.iter()) {
              *slot = Some(eval_expr_val(a, env, hosts, budget, sp)?);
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
            let vals: Vec<_> = args.iter().map(|&a| eval_expr_val(a, env, hosts, budget, sp)).collect::<Result<_, _>>()?;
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
      let out: Vec<_> = items.iter().map(|&i| eval_expr_owned(i, env, hosts, budget, sp)).collect::<Result<_, _>>()?;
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

#[inline]
fn eval_numeric_binop(op: BinOp, l: &TemplateValue, r: &TemplateValue, sp: SourceSpan) -> Result<TemplateValue, TemplateError> {
  if let (TemplateValue::Int(a), TemplateValue::Int(b)) = (l, r) {
    return match op {
      BinOp::Add => a.checked_add(*b).map(TemplateValue::Int).ok_or_else(|| TemplateError::vm(VmErrorKind::ArithmeticError("integer addition overflow".into()), sp)),
      BinOp::Sub => a.checked_sub(*b).map(TemplateValue::Int).ok_or_else(|| TemplateError::vm(VmErrorKind::ArithmeticError("integer subtraction overflow".into()), sp)),
      BinOp::Mul => a.checked_mul(*b).map(TemplateValue::Int).ok_or_else(|| TemplateError::vm(VmErrorKind::ArithmeticError("integer multiplication overflow".into()), sp)),
      BinOp::Div if *b == 0 => Err(TemplateError::vm(VmErrorKind::ArithmeticError("division by zero".into()), sp)),
      BinOp::Div => a.checked_div(*b).map(TemplateValue::Int).ok_or_else(|| TemplateError::vm(VmErrorKind::ArithmeticError("integer division overflow".into()), sp)),
      BinOp::Mod if *b == 0 => Err(TemplateError::vm(VmErrorKind::ArithmeticError("modulo by zero".into()), sp)),
      BinOp::Mod => a.checked_rem(*b).map(TemplateValue::Int).ok_or_else(|| TemplateError::vm(VmErrorKind::ArithmeticError("integer modulo overflow".into()), sp)),
      _ => unreachable!(),
    };
  }
  eval_numeric_binop_float(op, l, r, sp)
}

#[cold]
#[inline(never)]
fn eval_numeric_binop_float(op: BinOp, l: &TemplateValue, r: &TemplateValue, sp: SourceSpan) -> Result<TemplateValue, TemplateError> {
  let (zero_err, verb) = match op {
    BinOp::Add => (None, "add"),
    BinOp::Sub => (None, "subtract"),
    BinOp::Mul => (None, "multiply"),
    BinOp::Div => (Some("division by zero"), "divide"),
    BinOp::Mod => (Some("modulo by zero"), "compute modulo of"),
    _ => unreachable!(),
  };
  let as_f64 = |v: &TemplateValue| match v {
    TemplateValue::Int(n) => Some(*n as f64),
    TemplateValue::Float(f) => Some(*f),
    _ => None,
  };
  let (x, y) = as_f64(l).zip(as_f64(r)).ok_or_else(|| TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot {verb} {} and {}", l.type_name(), r.type_name())), sp))?;
  if let Some(msg) = zero_err.filter(|_| y == 0.0) {
    return Err(TemplateError::vm(VmErrorKind::ArithmeticError(msg.into()), sp));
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

fn eval_expr_owned(expr: ExprId, env: &EvalEnv<'_, '_>, hosts: &HostRegistry, budget: &mut VmBudget, sp: SourceSpan) -> Result<TemplateValue, TemplateError> {
  match eval_expr_val(expr, env, hosts, budget, sp)? {
    EvalVal::Owned(v) => Ok(v),
    v => {
      let r = v.as_ref();
      budget.charge_alloc(r.alloc_weight_capped(budget.remaining_alloc()), sp)?;
      Ok(r.clone())
    }
  }
}
