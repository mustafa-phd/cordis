use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

use cordis_ssr::TemplateValue;

use crate::error::{SourceSpan, TemplateError, VmErrorKind};
use crate::ir::{BinOp, ExecProgram, ExprInstr, FastPropArg, HostEntry, HostRegistry, MAX_EXPR_STACK, PropSchema, VmLimits};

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
  pub(crate) fn check_cancelled(&self, sp: SourceSpan) -> Result<(), TemplateError> {
    if self.cancel.as_deref().is_some_and(|f| f.load(AtomicOrdering::Relaxed)) {
      return Err(TemplateError::vm(VmErrorKind::Cancelled, sp));
    }
    Ok(())
  }
  #[inline]
  pub(crate) fn remaining_alloc(&self) -> usize {
    self.limits.max_allocations.saturating_sub(self.allocations)
  }
  #[inline]
  pub(crate) fn check_depth(&self, extra: usize, sp: SourceSpan) -> Result<(), TemplateError> {
    if self.depth.saturating_add(extra) <= self.limits.max_depth { Ok(()) } else { Err(TemplateError::vm(VmErrorKind::DepthExceeded { limit: self.limits.max_depth }, sp)) }
  }
  #[inline]
  pub(crate) fn charge_alloc(&mut self, units: usize, sp: SourceSpan) -> Result<(), TemplateError> {
    let next = self.allocations.saturating_add(units);
    self.allocations = next;
    if next <= self.limits.max_allocations { Ok(()) } else { Err(TemplateError::vm(VmErrorKind::AllocationLimitExceeded { limit: self.limits.max_allocations }, sp)) }
  }
  #[inline]
  pub(crate) fn charge_extra(&mut self, need: usize, precharged: usize, sp: SourceSpan) -> Result<(), TemplateError> {
    if need > precharged {
      self.charge_alloc(need - precharged, sp)?;
    }
    Ok(())
  }
  #[inline]
  pub(crate) fn charge_str_fuel(&mut self, len: usize, sp: SourceSpan) -> Result<(), TemplateError> {
    self.charge_fuel(len.div_ceil(STR_CMP_CHUNK) as u64, sp)
  }
  #[inline]
  pub(crate) fn charge_loop_batch(&mut self, max_count: usize, fuel: u64, alloc: usize, max_depth: usize, sp: SourceSpan) -> Result<usize, TemplateError> {
    if max_count == 0 || self.depth.saturating_add(max_depth) > self.limits.max_depth || self.cancel_floor == u64::MAX {
      return Ok(0);
    }
    let avail_iters = self.limits.max_loop_iterations.saturating_sub(self.loop_iterations);
    if avail_iters == 0 {
      return Ok(0);
    }
    let mut k = max_count.min(avail_iters);
    if self.cancel.is_some() {
      self.check_cancelled(sp)?;
      k = k.min(16);
    }
    let avail_fuel = self.fuel_remaining.saturating_sub(self.cancel_floor);
    if let Some(cap) = avail_fuel.checked_div(fuel) {
      k = k.min(usize::try_from(cap).unwrap_or(usize::MAX));
    }
    let avail_alloc = self.limits.max_allocations.saturating_sub(self.allocations);
    if let Some(cap) = avail_alloc.checked_div(alloc) {
      k = k.min(cap);
    }
    if k > 0 {
      self.loop_iterations += k;
      self.fuel_remaining -= fuel.saturating_mul(k as u64);
      self.allocations += alloc.saturating_mul(k);
    }
    Ok(k)
  }
  #[inline]
  pub(crate) fn has_batch_headroom(&self, fuel: u64, alloc: usize, max_depth: usize) -> bool {
    self.cancel_floor != u64::MAX
      && self.depth.saturating_add(max_depth) <= self.limits.max_depth
      && self.fuel_remaining.saturating_sub(self.cancel_floor) >= fuel
      && self.limits.max_allocations.saturating_sub(self.allocations) >= alloc
  }
  #[inline]
  pub(crate) fn commit_batch_unchecked(&mut self, fuel: u64, alloc: usize) {
    self.fuel_remaining -= fuel;
    self.allocations += alloc;
  }
}

#[allow(clippy::large_enum_variant)]
pub(crate) enum LocalSlots<'a> {
  Empty,
  Inline { slots: [Option<Cow<'a, TemplateValue>>; 4], len: usize },
  Heap(Vec<Option<Cow<'a, TemplateValue>>>),
}
impl<'a> LocalSlots<'a> {
  fn with_len_budgeted(len: usize, budget: &mut VmBudget, sp: SourceSpan) -> Result<Self, TemplateError> {
    if len == 0 {
      Ok(Self::Empty)
    } else if len <= 4 {
      Ok(Self::Inline { slots: [const { None }; 4], len })
    } else {
      budget.charge_alloc(len.saturating_mul(std::mem::size_of::<usize>()), sp)?;
      Ok(Self::Heap(vec![None; len]))
    }
  }
  #[inline]
  fn as_slice(&self) -> &[Option<Cow<'a, TemplateValue>>] {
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

impl<'a> std::ops::Deref for LocalSlots<'a> {
  type Target = [Option<Cow<'a, TemplateValue>>];
  #[inline]
  fn deref(&self) -> &Self::Target {
    self.as_slice()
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

pub(crate) struct MappedProps<'a> {
  pub(crate) prog: &'a ExecProgram,
  pub(crate) prop_keys: &'a [(u32, u32, FastPropArg)],
  pub(crate) vals: &'a [Cow<'a, TemplateValue>],
  pub(crate) map: &'a [u16],
}

#[derive(Clone, Copy)]
pub(crate) enum Props<'a> {
  Root(&'a HashMap<String, TemplateValue>),
  Empty,
  Single(&'a str, &'a TemplateValue),
  Slice(&'a [(&'a str, Cow<'a, TemplateValue>)]),
  Mapped(&'a MappedProps<'a>),
}
impl<'a> Props<'a> {
  #[inline]
  fn get(&self, name: &str) -> Option<&'a TemplateValue> {
    match self {
      Self::Root(m) => m.get(name),
      Self::Empty => None,
      Self::Single(k, v) => (*k == name).then_some(*v),
      Self::Slice(s) => s.iter().find(|&&(k, _)| k.len() == name.len() && k == name).map(|(_, v)| v.as_ref()),
      Self::Mapped(mp) => mp.prop_keys.iter().enumerate().find(|(_, (ko, kl, _))| *kl as usize == name.len() && mp.prog.pool_str(*ko, *kl) == name).and_then(|(i, _)| mp.vals.get(i).map(Cow::as_ref)),
    }
  }
  fn for_each_merged(&self, schema: Option<&'a PropSchema>, mut f: impl FnMut(&str, &TemplateValue) -> bool) {
    match self {
      Self::Root(m) if m.iter().any(|(k, v)| f(k, v)) => return,
      Self::Single(k, v) if f(k, v) => return,
      Self::Slice(s) if s.iter().any(|(k, v)| f(k, v.as_ref())) => return,
      Self::Mapped(mp) if mp.prop_keys.iter().zip(mp.vals).any(|(&(ko, kl, _), v)| f(mp.prog.pool_str(ko, kl), v.as_ref())) => return,
      _ => {}
    }
    if let Some(s) = schema {
      let _ = s.iter().filter_map(|(k, v)| v.as_ref().map(|d| (k, d))).any(|(k, d)| self.get(k).is_none() && f(k, d));
    }
  }
}

#[derive(Clone, Copy)]
enum SlotsView<'a, 'e> {
  Table(&'e [SlotVal<'e>]),
  Locals(&'e [Option<Cow<'a, TemplateValue>>]),
}

pub(crate) struct EvalEnv<'a, 'e> {
  props: Props<'a>,
  prop_schema: Option<&'a PropSchema>,
  slots: SlotsView<'a, 'e>,
}
impl<'a, 'e> EvalEnv<'a, 'e> {
  #[inline]
  pub(crate) fn with_table(props: Props<'a>, prop_schema: Option<&'a PropSchema>, slots: &'e [SlotVal<'e>]) -> Self {
    Self { props, prop_schema, slots: SlotsView::Table(slots) }
  }
  #[inline]
  pub(crate) fn rebind_table<'n>(&self, slots: &'n [SlotVal<'n>]) -> EvalEnv<'a, 'n> {
    EvalEnv { props: self.props, prop_schema: self.prop_schema, slots: SlotsView::Table(slots) }
  }
  #[inline]
  pub(crate) fn get_prop(&self, name: &str) -> Option<&'a TemplateValue> {
    self.props.get(name).or_else(|| self.prop_schema.and_then(|s| s.get(name)?.as_ref()))
  }
  #[inline]
  pub(crate) fn get_prop_by_id(&self, prop_id: u32, prog: &ExecProgram) -> Option<&'a TemplateValue> {
    if let Props::Mapped(mp) = self.props {
      if let Some(&src) = mp.map.get(prop_id as usize)
        && src != u16::MAX
      {
        return Some(mp.vals[src as usize].as_ref());
      }
      return self.prop_schema.and_then(|s| s.get(prog.prop_name(prop_id))?.as_ref());
    }
    self.get_prop(prog.prop_name(prop_id))
  }
  #[inline]
  pub(crate) fn get_prop_field(&self, prop_id: u32, prog: &ExecProgram, check_props_key: bool) -> (Option<&'a TemplateValue>, bool) {
    if check_props_key {
      match (self.props, self.prop_schema) {
        (Props::Mapped(mp), None) => {
          let v = mp.map.get(prop_id as usize).copied().filter(|&s| s != u16::MAX).map(|s| mp.vals[s as usize].as_ref());
          return (v, false);
        }
        (Props::Single(k, v), None) if k != "props" => {
          let name = prog.prop_name(prop_id);
          return ((k == name).then_some(v), false);
        }
        _ => {
          if let Some(pv) = self.get_prop("props") {
            return (Some(pv), true);
          }
        }
      }
    }
    (self.get_prop_by_id(prop_id, prog), false)
  }
  #[inline]
  pub(crate) fn slot_table_slice(&self) -> &'e [SlotVal<'e>] {
    match self.slots {
      SlotsView::Table(s) => s,
      SlotsView::Locals(_) => &[],
    }
  }
  #[inline]
  fn get_slot(&self, slot: u32) -> SlotVal<'e> {
    match self.slots {
      SlotsView::Table(s) => s.get(slot as usize).copied().unwrap_or(SlotVal::Empty),
      SlotsView::Locals(s) => match s.get(slot as usize) {
        Some(Some(v)) => SlotVal::Ref(v.as_ref()),
        _ => SlotVal::Empty,
      },
    }
  }
}

pub(crate) fn run_frontmatter<'a>(
  prog: &'a ExecProgram, fm_slots: u32, props: Props<'a>, prop_schema: Option<&'a PropSchema>, hosts: &HostRegistry, budget: &mut VmBudget,
) -> Result<LocalSlots<'a>, TemplateError> {
  let mut slots = LocalSlots::with_len_budgeted(fm_slots as usize, budget, SourceSpan::default())?;
  for &(slot, prog_idx, sp_idx) in prog.fm_bindings() {
    let sp = prog.span(sp_idx);
    let env = EvalEnv { props, prop_schema, slots: SlotsView::Locals(slots.as_slice()) };
    let val = eval_expr_prog(prog, prog_idx, &env, hosts, budget, sp, false)?.into_long_cow(budget, sp)?;
    slots.set(slot as usize, val);
  }
  Ok(slots)
}

#[cold]
#[inline(never)]
fn expr_oob_err(id: u32) -> TemplateError {
  TemplateError::Codec(format!("expression index {id} out of bounds"))
}

pub(crate) enum FastVal<'a, 'e> {
  Null,
  Bool(bool),
  Int(i64),
  Float(f64),
  Str(&'a str),
  Borrowed(&'a TemplateValue),
  Local(&'e TemplateValue),
  Owned(TemplateValue),
}
impl<'a, 'e> FastVal<'a, 'e> {
  #[inline]
  pub(crate) fn from_borrowed(v: &'a TemplateValue) -> Self {
    match v {
      TemplateValue::Null => Self::Null,
      TemplateValue::Bool(b) => Self::Bool(*b),
      TemplateValue::Int(n) => Self::Int(*n),
      TemplateValue::Float(f) => Self::Float(*f),
      _ => Self::Borrowed(v),
    }
  }
  #[inline]
  pub(crate) fn from_local(v: &'e TemplateValue) -> Self {
    match v {
      TemplateValue::Null => Self::Null,
      TemplateValue::Bool(b) => Self::Bool(*b),
      TemplateValue::Int(n) => Self::Int(*n),
      TemplateValue::Float(f) => Self::Float(*f),
      _ => Self::Local(v),
    }
  }
  #[inline]
  pub(crate) fn is_truthy(&self) -> bool {
    match self {
      Self::Null => false,
      Self::Bool(b) => *b,
      Self::Int(n) => *n != 0,
      Self::Float(f) => *f != 0.0 && !f.is_nan(),
      Self::Str(s) => !s.is_empty(),
      Self::Borrowed(v) => v.is_truthy(),
      Self::Local(v) => v.is_truthy(),
      Self::Owned(v) => v.is_truthy(),
    }
  }
  #[inline]
  pub(crate) fn type_name(&self) -> &'static str {
    match self {
      Self::Null => "null",
      Self::Bool(_) => "bool",
      Self::Int(_) => "int",
      Self::Float(_) => "float",
      Self::Str(_) => "string",
      Self::Borrowed(v) => v.type_name(),
      Self::Local(v) => v.type_name(),
      Self::Owned(v) => v.type_name(),
    }
  }
  #[inline]
  pub(crate) fn into_cow_budgeted(self, budget: &mut VmBudget, sp: SourceSpan) -> Result<Cow<'e, TemplateValue>, TemplateError>
  where
    'a: 'e,
  {
    match self {
      Self::Null => Ok(Cow::Borrowed(&TemplateValue::Null)),
      Self::Bool(b) => Ok(Cow::Owned(TemplateValue::Bool(b))),
      Self::Int(n) => Ok(Cow::Owned(TemplateValue::Int(n))),
      Self::Float(f) => Ok(Cow::Owned(TemplateValue::Float(f))),
      Self::Str(s) => {
        budget.charge_alloc(s.len().max(1), sp)?;
        Ok(Cow::Owned(TemplateValue::String(s.to_owned())))
      }
      Self::Borrowed(v) => Ok(Cow::Borrowed(v)),
      Self::Local(v) => Ok(Cow::Borrowed(v)),
      Self::Owned(v) => Ok(Cow::Owned(v)),
    }
  }
  #[inline]
  pub(crate) fn field(self, field: &str, sp: SourceSpan) -> Result<Self, TemplateError> {
    fast_field(self, field, sp)
  }
  #[inline]
  fn from_owned(v: TemplateValue) -> Self {
    match v {
      TemplateValue::Null => Self::Null,
      TemplateValue::Bool(b) => Self::Bool(b),
      TemplateValue::Int(n) => Self::Int(n),
      TemplateValue::Float(f) => Self::Float(f),
      other => Self::Owned(other),
    }
  }
  #[inline]
  fn as_str(&self) -> Option<&str> {
    match self {
      Self::Str(s) => Some(s),
      Self::Borrowed(TemplateValue::String(s)) | Self::Local(TemplateValue::String(s)) | Self::Owned(TemplateValue::String(s)) => Some(s.as_str()),
      _ => None,
    }
  }
  fn into_long_cow(self, budget: &mut VmBudget, sp: SourceSpan) -> Result<Cow<'a, TemplateValue>, TemplateError> {
    match self {
      Self::Null => Ok(Cow::Owned(TemplateValue::Null)),
      Self::Bool(b) => Ok(Cow::Owned(TemplateValue::Bool(b))),
      Self::Int(n) => Ok(Cow::Owned(TemplateValue::Int(n))),
      Self::Float(f) => Ok(Cow::Owned(TemplateValue::Float(f))),
      Self::Str(s) => {
        budget.charge_alloc(s.len().max(1), sp)?;
        Ok(Cow::Owned(TemplateValue::String(s.to_owned())))
      }
      Self::Borrowed(v) => Ok(Cow::Borrowed(v)),
      Self::Owned(v) => Ok(Cow::Owned(v)),
      Self::Local(v) => {
        budget.charge_alloc(v.alloc_weight_capped(budget.remaining_alloc()), sp)?;
        Ok(Cow::Owned(v.clone()))
      }
    }
  }
  fn into_owned_budgeted(self, budget: &mut VmBudget, sp: SourceSpan) -> Result<TemplateValue, TemplateError> {
    match self {
      Self::Owned(v) => Ok(v),
      Self::Null => {
        budget.charge_alloc(1, sp)?;
        Ok(TemplateValue::Null)
      }
      Self::Bool(b) => {
        budget.charge_alloc(1, sp)?;
        Ok(TemplateValue::Bool(b))
      }
      Self::Int(n) => {
        budget.charge_alloc(1, sp)?;
        Ok(TemplateValue::Int(n))
      }
      Self::Float(f) => {
        budget.charge_alloc(1, sp)?;
        Ok(TemplateValue::Float(f))
      }
      Self::Str(s) => {
        budget.charge_alloc(s.len().max(1), sp)?;
        Ok(TemplateValue::String(s.to_owned()))
      }
      Self::Borrowed(v) => {
        budget.charge_alloc(v.alloc_weight_capped(budget.remaining_alloc()), sp)?;
        Ok(v.clone())
      }
      Self::Local(v) => {
        budget.charge_alloc(v.alloc_weight_capped(budget.remaining_alloc()), sp)?;
        Ok(v.clone())
      }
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
      Self::Borrowed(v) => push_template_val(out, v),
      Self::Local(v) => push_template_val(out, v),
      Self::Owned(v) => push_template_val(out, v),
    }
  }
  fn alloc_weight_capped(&self, cap: usize) -> usize {
    match self {
      Self::Null | Self::Bool(_) | Self::Int(_) | Self::Float(_) => 1,
      Self::Str(s) => s.len().max(1),
      Self::Borrowed(v) => v.alloc_weight_capped(cap),
      Self::Local(v) => v.alloc_weight_capped(cap),
      Self::Owned(v) => v.alloc_weight_capped(cap),
    }
  }
}

#[inline]
fn fast_field<'a, 'e>(val: FastVal<'a, 'e>, field: &str, sp: SourceSpan) -> Result<FastVal<'a, 'e>, TemplateError> {
  match val {
    FastVal::Borrowed(TemplateValue::Map(m)) => Ok(m.get(field).map_or(FastVal::Null, FastVal::from_borrowed)),
    FastVal::Local(TemplateValue::Map(m)) => Ok(m.get(field).map_or(FastVal::Null, FastVal::from_local)),
    FastVal::Owned(TemplateValue::Map(mut m)) => Ok(m.remove(field).map_or(FastVal::Null, FastVal::from_owned)),
    FastVal::Null => Ok(FastVal::Null),
    FastVal::Borrowed(TemplateValue::List(xs)) | FastVal::Local(TemplateValue::List(xs)) if field == "length" => Ok(FastVal::Int(xs.len() as i64)),
    FastVal::Owned(TemplateValue::List(xs)) if field == "length" => Ok(FastVal::Int(xs.len() as i64)),
    FastVal::Str(s) if field == "length" => Ok(FastVal::Int(s.len() as i64)),
    FastVal::Borrowed(TemplateValue::String(s)) | FastVal::Local(TemplateValue::String(s)) if field == "length" => Ok(FastVal::Int(s.len() as i64)),
    FastVal::Owned(TemplateValue::String(s)) if field == "length" => Ok(FastVal::Int(s.len() as i64)),
    o => Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot access `.{field}` on {}", o.type_name())), sp)),
  }
}

#[inline]
fn fast_index<'a, 'e>(val: FastVal<'a, 'e>, idx: &FastVal<'_, '_>, sp: SourceSpan) -> Result<FastVal<'a, 'e>, TemplateError> {
  match val {
    FastVal::Null => Ok(FastVal::Null),
    FastVal::Borrowed(TemplateValue::Map(m)) => match idx.as_str() {
      Some(k) => Ok(m.get(k).map_or(FastVal::Null, FastVal::from_borrowed)),
      None => Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot index map with {}", idx.type_name())), sp)),
    },
    FastVal::Local(TemplateValue::Map(m)) => match idx.as_str() {
      Some(k) => Ok(m.get(k).map_or(FastVal::Null, FastVal::from_local)),
      None => Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot index map with {}", idx.type_name())), sp)),
    },
    FastVal::Owned(TemplateValue::Map(mut m)) => match idx.as_str() {
      Some(k) => Ok(m.remove(k).map_or(FastVal::Null, FastVal::from_owned)),
      None => Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot index map with {}", idx.type_name())), sp)),
    },
    FastVal::Borrowed(TemplateValue::List(xs)) => match idx {
      FastVal::Int(i) => Ok(usize::try_from(*i).ok().and_then(|u| xs.get(u)).map_or(FastVal::Null, FastVal::from_borrowed)),
      _ => Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot index list with {}", idx.type_name())), sp)),
    },
    FastVal::Local(TemplateValue::List(xs)) => match idx {
      FastVal::Int(i) => Ok(usize::try_from(*i).ok().and_then(|u| xs.get(u)).map_or(FastVal::Null, FastVal::from_local)),
      _ => Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot index list with {}", idx.type_name())), sp)),
    },
    FastVal::Owned(TemplateValue::List(mut xs)) => match idx {
      FastVal::Int(i) => Ok(usize::try_from(*i).ok().filter(|&u| u < xs.len()).map_or(FastVal::Null, |u| FastVal::from_owned(xs.swap_remove(u)))),
      _ => Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot index list with {}", idx.type_name())), sp)),
    },
    o => Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot index {} with {}", o.type_name(), idx.type_name())), sp)),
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
        (FastVal::Borrowed(a) | FastVal::Local(a), FastVal::Borrowed(b) | FastVal::Local(b)) => eval_value_eq(a, b, budget, sp),
        (FastVal::Borrowed(a) | FastVal::Local(a), FastVal::Owned(b)) | (FastVal::Owned(b), FastVal::Borrowed(a) | FastVal::Local(a)) => eval_value_eq(a, b, budget, sp),
        (FastVal::Owned(a), FastVal::Owned(b)) => eval_value_eq(a, b, budget, sp),
        _ => Ok(false),
      }
    }
  }
}

#[cold]
#[inline(never)]
fn stack_bounds_err(limit: usize, sp: SourceSpan) -> TemplateError {
  TemplateError::vm(VmErrorKind::DepthExceeded { limit }, sp)
}

#[inline]
fn stack_push<'a, 'e>(stack: &mut [FastVal<'a, 'e>], top: &mut usize, val: FastVal<'a, 'e>, sp: SourceSpan) -> Result<(), TemplateError> {
  let limit = stack.len().min(MAX_EXPR_STACK);
  let slot = stack.get_mut(*top).ok_or_else(|| stack_bounds_err(limit, sp))?;
  *slot = val;
  *top += 1;
  Ok(())
}

#[inline]
fn stack_top_mut<'a, 'e, 's>(stack: &'s mut [FastVal<'a, 'e>], top: usize, sp: SourceSpan) -> Result<&'s mut FastVal<'a, 'e>, TemplateError> {
  let limit = stack.len().min(MAX_EXPR_STACK);
  top.checked_sub(1).and_then(|i| stack.get_mut(i)).ok_or_else(|| stack_bounds_err(limit, sp))
}

#[inline]
fn stack_pop<'a, 'e>(stack: &mut [FastVal<'a, 'e>], top: &mut usize, sp: SourceSpan) -> Result<FastVal<'a, 'e>, TemplateError> {
  let limit = stack.len().min(MAX_EXPR_STACK);
  let idx = top.checked_sub(1).ok_or_else(|| stack_bounds_err(limit, sp))?;
  let slot = stack.get_mut(idx).ok_or_else(|| stack_bounds_err(limit, sp))?;
  *top = idx;
  Ok(std::mem::replace(slot, FastVal::Null))
}

pub(crate) fn eval_expr_prog<'a, 'e>(
  prog: &'a ExecProgram, prog_idx: u32, env: &'e EvalEnv<'a, 'e>, hosts: &HostRegistry, budget: &mut VmBudget, sp: SourceSpan, precharged: bool,
) -> Result<FastVal<'a, 'e>, TemplateError>
where
  'a: 'e,
{
  let (instrs, static_fuel, max_depth, max_stack) = prog.expr_prog(prog_idx);
  if !precharged {
    budget.check_depth(max_depth as usize, sp)?;
    budget.charge_fuel(u64::from(static_fuel), sp)?;
  }
  if max_stack <= 4 {
    let mut stack: [FastVal<'a, 'e>; 4] = [const { FastVal::Null }; 4];
    eval_expr_prog_with_stack(&mut stack, prog, instrs, env, hosts, budget, sp)
  } else if max_stack <= 8 {
    let mut stack: [FastVal<'a, 'e>; 8] = [const { FastVal::Null }; 8];
    eval_expr_prog_with_stack(&mut stack, prog, instrs, env, hosts, budget, sp)
  } else if max_stack <= 16 {
    let mut stack: [FastVal<'a, 'e>; 16] = [const { FastVal::Null }; 16];
    eval_expr_prog_with_stack(&mut stack, prog, instrs, env, hosts, budget, sp)
  } else if max_stack <= 32 {
    let mut stack: [FastVal<'a, 'e>; 32] = [const { FastVal::Null }; 32];
    eval_expr_prog_with_stack(&mut stack, prog, instrs, env, hosts, budget, sp)
  } else {
    if max_stack as usize > MAX_EXPR_STACK {
      return Err(stack_bounds_err(MAX_EXPR_STACK, sp));
    }
    budget.charge_alloc(max_stack as usize, sp)?;
    let mut stack = Vec::with_capacity(max_stack as usize);
    stack.resize_with(max_stack as usize, || FastVal::Null);
    eval_expr_prog_with_stack(&mut stack, prog, instrs, env, hosts, budget, sp)
  }
}

fn eval_expr_prog_with_stack<'a, 'e>(
  stack: &mut [FastVal<'a, 'e>], prog: &'a ExecProgram, instrs: &[ExprInstr], env: &'e EvalEnv<'a, 'e>, hosts: &HostRegistry, budget: &mut VmBudget, sp: SourceSpan,
) -> Result<FastVal<'a, 'e>, TemplateError>
where
  'a: 'e,
{
  let mut top = 0usize;
  let mut pc = 0usize;
  while pc < instrs.len() {
    match instrs[pc] {
      ExprInstr::PushInt(n) => stack_push(stack, &mut top, FastVal::Int(n), sp)?,
      ExprInstr::PushFloat(f) => stack_push(stack, &mut top, FastVal::Float(f), sp)?,
      ExprInstr::PushBool(b) => stack_push(stack, &mut top, FastVal::Bool(b), sp)?,
      ExprInstr::PushNull => stack_push(stack, &mut top, FastVal::Null, sp)?,
      ExprInstr::PushStr { off, len } => stack_push(stack, &mut top, FastVal::Str(prog.pool_str(off, len)), sp)?,
      ExprInstr::PushConst(idx) => stack_push(stack, &mut top, FastVal::from_borrowed(prog.const_val(idx)), sp)?,
      ExprInstr::LoadLocal(slot) => {
        let v = match env.get_slot(slot) {
          SlotVal::Int(n) => FastVal::Int(n),
          SlotVal::Ref(v) => FastVal::from_local(v),
          SlotVal::Empty => FastVal::Null,
        };
        stack_push(stack, &mut top, v, sp)?;
      }
      ExprInstr::LoadLocalField { slot, field_off, field_len } => {
        let field = prog.pool_str(field_off, field_len);
        let v = match env.get_slot(slot) {
          SlotVal::Ref(TemplateValue::Map(m)) => m.get(field).map_or(FastVal::Null, FastVal::from_local),
          SlotVal::Empty | SlotVal::Ref(TemplateValue::Null) => FastVal::Null,
          SlotVal::Ref(v) => fast_field(FastVal::from_local(v), field, sp)?,
          SlotVal::Int(n) => fast_field(FastVal::Int(n), field, sp)?,
        };
        stack_push(stack, &mut top, v, sp)?;
      }
      ExprInstr::LoadPropsMap => {
        let v = if let Some(v) = env.get_prop("props") {
          FastVal::from_borrowed(v)
        } else {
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
          FastVal::Owned(TemplateValue::Map(merged))
        };
        stack_push(stack, &mut top, v, sp)?;
      }
      ExprInstr::LoadPropField { prop_id, check_props_key } => {
        let v = match env.get_prop_field(prop_id, prog, check_props_key) {
          (Some(pv), true) => {
            budget.check_depth(1, sp)?;
            budget.charge_fuel(1, sp)?;
            fast_field(FastVal::from_borrowed(pv), prog.prop_name(prop_id), sp)?
          }
          (Some(v), false) => FastVal::from_borrowed(v),
          (None, _) => FastVal::Null,
        };
        stack_push(stack, &mut top, v, sp)?;
      }
      ExprInstr::Field { field_off, field_len } => {
        let slot = stack_top_mut(stack, top, sp)?;
        let base = std::mem::replace(slot, FastVal::Null);
        *slot = fast_field(base, prog.pool_str(field_off, field_len), sp)?;
      }
      ExprInstr::Index => {
        let idx = stack_pop(stack, &mut top, sp)?;
        let slot = stack_top_mut(stack, top, sp)?;
        let base = std::mem::replace(slot, FastVal::Null);
        *slot = fast_index(base, &idx, sp)?;
      }
      ExprInstr::PropIndex => {
        let slot = stack_top_mut(stack, top, sp)?;
        let idx = std::mem::replace(slot, FastVal::Null);
        *slot = if let Some(pv) = env.get_prop("props") {
          budget.check_depth(1, sp)?;
          budget.charge_fuel(1, sp)?;
          fast_index(FastVal::from_borrowed(pv), &idx, sp)?
        } else {
          match idx.as_str() {
            Some(k) => env.get_prop(k).map_or(FastVal::Null, FastVal::from_borrowed),
            None => return Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot index map with {}", idx.type_name())), sp)),
          }
        };
      }
      ExprInstr::Not => {
        let slot = stack_top_mut(stack, top, sp)?;
        *slot = FastVal::Bool(!slot.is_truthy());
      }
      ExprInstr::Neg => {
        let slot = stack_top_mut(stack, top, sp)?;
        *slot = match slot {
          FastVal::Int(n) => FastVal::Int(n.checked_neg().ok_or_else(|| TemplateError::vm(VmErrorKind::ArithmeticError("integer negation overflow".into()), sp))?),
          FastVal::Float(f) => FastVal::Float(-*f),
          o => return Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot negate {}", o.type_name())), sp)),
        };
      }
      ExprInstr::Bin(op) => {
        if top >= 2
          && let (FastVal::Int(a), FastVal::Int(b)) = (&stack[top - 2], &stack[top - 1])
        {
          let (a, b) = (*a, *b);
          stack[top - 2] = match op {
            BinOp::Add => FastVal::Int(a.checked_add(b).ok_or_else(|| TemplateError::vm(VmErrorKind::ArithmeticError("integer addition overflow".into()), sp))?),
            BinOp::Sub => FastVal::Int(a.checked_sub(b).ok_or_else(|| TemplateError::vm(VmErrorKind::ArithmeticError("integer subtraction overflow".into()), sp))?),
            BinOp::Mul => FastVal::Int(a.checked_mul(b).ok_or_else(|| TemplateError::vm(VmErrorKind::ArithmeticError("integer multiplication overflow".into()), sp))?),
            BinOp::Div => {
              if b == 0 {
                return Err(TemplateError::vm(VmErrorKind::ArithmeticError("division by zero".into()), sp));
              }
              FastVal::Int(a.checked_div(b).ok_or_else(|| TemplateError::vm(VmErrorKind::ArithmeticError("integer division overflow".into()), sp))?)
            }
            BinOp::Mod => {
              if b == 0 {
                return Err(TemplateError::vm(VmErrorKind::ArithmeticError("modulo by zero".into()), sp));
              }
              FastVal::Int(a.checked_rem(b).ok_or_else(|| TemplateError::vm(VmErrorKind::ArithmeticError("integer modulo overflow".into()), sp))?)
            }
            BinOp::Lt => FastVal::Bool(a < b),
            BinOp::Le => FastVal::Bool(a <= b),
            BinOp::Gt => FastVal::Bool(a > b),
            BinOp::Ge => FastVal::Bool(a >= b),
            BinOp::Eq => FastVal::Bool(a == b),
            BinOp::Ne => FastVal::Bool(a != b),
            BinOp::Or | BinOp::And => unreachable!(),
          };
          top -= 1;
          pc += 1;
          continue;
        }
        let r = stack_pop(stack, &mut top, sp)?;
        let slot = stack_top_mut(stack, top, sp)?;
        let l = std::mem::replace(slot, FastVal::Null);
        *slot = match (op, &l, &r) {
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
            budget.charge_extra(s.len(), pre, sp)?;
            FastVal::Owned(TemplateValue::String(s))
          }
          (BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod, _, _) => FastVal::Float(eval_numeric_binop_float(op, &l, &r, sp)?),
          (BinOp::Or | BinOp::And, _, _) => unreachable!(),
        };
      }
      ExprInstr::JumpIfFalse { target } => {
        let cond = stack_pop(stack, &mut top, sp)?;
        if !cond.is_truthy() {
          pc = target as usize;
          continue;
        }
      }
      ExprInstr::ShortCircuit { is_or, target } => {
        let slot = stack_top_mut(stack, top, sp)?;
        if slot.is_truthy() == is_or {
          pc = target as usize;
          continue;
        }
        *slot = FastVal::Null;
        top -= 1;
      }
      ExprInstr::Jump { target } => {
        pc = target as usize;
        continue;
      }
      ExprInstr::BranchGuard { fuel, max_depth } => {
        budget.check_depth(max_depth as usize, sp)?;
        budget.charge_fuel(u64::from(fuel), sp)?;
      }
      ExprInstr::CheckHost { name_off, name_len } => {
        budget.check_cancelled(sp)?;
        let name = prog.pool_str(name_off, name_len);
        if hosts.get(name).is_none() {
          return Err(TemplateError::vm(VmErrorKind::UnknownHostFunction(name.to_owned()), sp));
        }
      }
      ExprInstr::Call { name_off, name_len, argc } => {
        let name = prog.pool_str(name_off, name_len);
        let entry = hosts.get(name).ok_or_else(|| TemplateError::vm(VmErrorKind::UnknownHostFunction(name.to_owned()), sp))?;
        let n = argc as usize;
        let limit = stack.len().min(MAX_EXPR_STACK);
        let base = top.checked_sub(n).ok_or_else(|| stack_bounds_err(limit, sp))?;
        let args_slice = stack.get_mut(base..top).ok_or_else(|| stack_bounds_err(limit, sp))?;
        let out = match entry {
          HostEntry::Slice(func) => match n {
            0 => func(&[]),
            1 => {
              let v = std::mem::replace(&mut args_slice[0], FastVal::Null).into_cow_budgeted(budget, sp)?;
              func(std::slice::from_ref(v.as_ref()))
            }
            _ => {
              budget.charge_alloc(n, sp)?;
              let mut evaluated = Vec::with_capacity(n);
              for item in args_slice {
                let v = std::mem::replace(item, FastVal::Null);
                evaluated.push(v.into_owned_budgeted(budget, sp)?);
              }
              func(&evaluated)
            }
          },
          HostEntry::Ref(func) => match n {
            0 => func(&[]),
            n if n <= 8 => {
              let mut vals: [Cow<'_, TemplateValue>; 8] = [const { Cow::Borrowed(&TemplateValue::Null) }; 8];
              for (dst, item) in vals.iter_mut().zip(args_slice) {
                *dst = std::mem::replace(item, FastVal::Null).into_cow_budgeted(budget, sp)?;
              }
              let mut refs: [&TemplateValue; 8] = [&TemplateValue::Null; 8];
              for (r, v) in refs.iter_mut().zip(&vals[..n]) {
                *r = v.as_ref();
              }
              func(&refs[..n])
            }
            _ => {
              budget.charge_alloc(n, sp)?;
              let mut vals = Vec::with_capacity(n);
              for item in args_slice {
                vals.push(std::mem::replace(item, FastVal::Null).into_cow_budgeted(budget, sp)?);
              }
              let refs: Vec<&TemplateValue> = vals.iter().map(Cow::as_ref).collect();
              func(&refs)
            }
          },
        }
        .map_err(|m| TemplateError::vm(VmErrorKind::HostCallFailed(m), sp))?;
        budget.check_cancelled(sp)?;
        budget.charge_alloc(out.alloc_weight_capped(budget.remaining_alloc()), sp)?;
        top = base;
        stack_push(stack, &mut top, FastVal::from_owned(out), sp)?;
      }
      ExprInstr::MakeList(count) => {
        let n = count as usize;
        let limit = stack.len().min(MAX_EXPR_STACK);
        let base = top.checked_sub(n).ok_or_else(|| stack_bounds_err(limit, sp))?;
        let items_slice = stack.get_mut(base..top).ok_or_else(|| stack_bounds_err(limit, sp))?;
        budget.charge_alloc(n.max(1), sp)?;
        let mut out = Vec::with_capacity(n);
        for item in items_slice {
          let v = std::mem::replace(item, FastVal::Null);
          out.push(v.into_owned_budgeted(budget, sp)?);
        }
        top = base;
        stack_push(stack, &mut top, FastVal::Owned(TemplateValue::List(out)), sp)?;
      }
      ExprInstr::OobErr(id) => return Err(expr_oob_err(id)),
      ExprInstr::StackOverflowErr => return Err(stack_bounds_err(MAX_EXPR_STACK, sp)),
    }
    pc += 1;
  }
  Ok(stack.first_mut().map_or(FastVal::Null, |slot| std::mem::replace(slot, FastVal::Null)))
}

const STR_CMP_CHUNK: usize = 64;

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

#[cold]
#[inline(never)]
fn eval_numeric_binop_float(op: BinOp, l: &FastVal<'_, '_>, r: &FastVal<'_, '_>, sp: SourceSpan) -> Result<f64, TemplateError> {
  let (zero_err, verb) = match op {
    BinOp::Add => (None, "add"),
    BinOp::Sub => (None, "subtract"),
    BinOp::Mul => (None, "multiply"),
    BinOp::Div => (Some("division by zero"), "divide"),
    BinOp::Mod => (Some("modulo by zero"), "compute modulo of"),
    _ => unreachable!(),
  };
  let as_f64 = |v: &FastVal<'_, '_>| match v {
    FastVal::Int(n) => Some(*n as f64),
    FastVal::Float(f) => Some(*f),
    _ => None,
  };
  let (x, y) = as_f64(l).zip(as_f64(r)).ok_or_else(|| TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot {verb} {} and {}", l.type_name(), r.type_name())), sp))?;
  if let Some(msg) = zero_err.filter(|_| y == 0.0) {
    return Err(TemplateError::vm(VmErrorKind::ArithmeticError(msg.into()), sp));
  }
  Ok(match op {
    BinOp::Add => x + y,
    BinOp::Sub => x - y,
    BinOp::Mul => x * y,
    BinOp::Div => x / y,
    BinOp::Mod => x % y,
    _ => unreachable!(),
  })
}
