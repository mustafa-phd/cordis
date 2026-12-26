use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

use cordis_ssr::TemplateValue;

use crate::error::{SourceSpan, TemplateError, VmErrorKind};
use crate::ir::{BinOp, ExecProgram, ExprInstr, FastPropArg, HostEntry, HostRegistry, MAX_EXPR_STACK, PropSchema, StrSpan, VmLimits};

const FUEL_CANCEL_STRIDE: u64 = 64;
const STR_CMP_CHUNK: usize = 64;
pub(crate) static NULL_VALUE: TemplateValue = TemplateValue::Null;

#[inline]
pub(crate) fn push_i64_str(out: &mut String, v: i64) {
  let mut buf = [0u8; 21];
  if let Ok(s) = std::str::from_utf8(cordis_integrity::ascii::fmt_i64(v, &mut buf)) {
    out.push_str(s);
  }
}

#[inline]
fn is_compound_val(v: &FastVal<'_, '_>) -> bool {
  matches!(v.as_tv(), Some(TemplateValue::List(_) | TemplateValue::Map(_)))
}

fn precheck_container(len: usize, depth: usize, budget: &mut VmBudget, sp: SourceSpan) -> Result<(), TemplateError> {
  budget.check_depth(depth + 1, sp)?;
  if (len as u64) > budget.fuel_remaining {
    return budget.charge_fuel(len as u64, sp);
  }
  if len > budget.remaining_alloc() {
    return budget.charge_alloc(len, sp);
  }
  budget.charge_alloc(1, sp)
}

fn format_compound_into(root: &TemplateValue, out: &mut String, budget: &mut VmBudget, sp: SourceSpan) -> Result<(), TemplateError> {
  enum Frame<'a> {
    Val(&'a TemplateValue, usize),
    Sep(&'static str),
    Key(&'a str),
  }
  let mut stack = vec![Frame::Val(root, 0)];
  while let Some(item) = stack.pop() {
    budget.charge_fuel(1, sp)?;
    match item {
      Frame::Sep(s) => {
        budget.charge_alloc(s.len(), sp)?;
        out.push_str(s);
      }
      Frame::Key(k) => {
        budget.charge_alloc(k.len().saturating_add(2), sp)?;
        out.push_str(k);
        out.push_str(": ");
      }
      Frame::Val(v, depth) => match v {
        TemplateValue::Float(f) if f.is_finite() => {
          let before = out.len();
          let _ = write!(out, "{f}");
          if let Err(e) = budget.charge_alloc(out.len() - before, sp) {
            out.truncate(before);
            return Err(e);
          }
        }
        TemplateValue::Null | TemplateValue::Float(_) => {
          budget.charge_alloc(4, sp)?;
          out.push_str("null");
        }
        TemplateValue::Bool(b) => {
          let s = if *b { "true" } else { "false" };
          budget.charge_alloc(s.len(), sp)?;
          out.push_str(s);
        }
        TemplateValue::Int(n) => {
          let mut buf = [0u8; 21];
          if let Ok(s) = std::str::from_utf8(cordis_integrity::ascii::fmt_i64(*n, &mut buf)) {
            budget.charge_alloc(s.len(), sp)?;
            out.push_str(s);
          }
        }
        TemplateValue::String(s) => {
          budget.charge_alloc(s.len(), sp)?;
          out.push_str(s);
        }
        TemplateValue::List(xs) => {
          precheck_container(xs.len(), depth, budget, sp)?;
          out.push('[');
          stack.push(Frame::Sep("]"));
          for (i, x) in xs.iter().enumerate().rev() {
            stack.push(Frame::Val(x, depth + 1));
            if i > 0 {
              stack.push(Frame::Sep(", "));
            }
          }
        }
        TemplateValue::Map(m) => {
          precheck_container(m.len(), depth, budget, sp)?;
          out.push('{');
          stack.push(Frame::Sep("}"));
          for (i, (k, val)) in m.iter().enumerate().rev() {
            stack.extend([Frame::Val(val, depth + 1), Frame::Key(k)]);
            if i > 0 {
              stack.push(Frame::Sep(", "));
            }
          }
        }
      },
    }
  }
  Ok(())
}

pub(crate) fn format_compound_value(root: &TemplateValue, budget: &mut VmBudget, sp: SourceSpan) -> Result<String, TemplateError> {
  let mut out = String::new();
  format_compound_into(root, &mut out, budget, sp)?;
  Ok(out)
}

#[inline]
fn push_template_val(out: &mut String, v: &TemplateValue) {
  match v {
    TemplateValue::String(s) => out.push_str(s),
    TemplateValue::Int(n) => push_i64_str(out, *n),
    TemplateValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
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
  cancel_floor: u64,
  loop_iterations: usize,
  alloc_remaining: usize,
  depth: usize,
  cancel: Option<Arc<AtomicBool>>,
}
impl VmBudget {
  pub const fn new(limits: VmLimits) -> Self {
    Self { limits, fuel_remaining: limits.max_fuel, cancel_floor: 0, loop_iterations: 0, alloc_remaining: limits.max_allocations, depth: 0, cancel: None }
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
  #[cold]
  #[inline(never)]
  pub(crate) fn alloc_exceeded(&mut self, sp: SourceSpan) -> Result<(), TemplateError> {
    self.alloc_remaining = 0;
    Err(TemplateError::vm(VmErrorKind::AllocationLimitExceeded { limit: self.limits.max_allocations }, sp))
  }
  #[inline(always)]
  pub(crate) fn sub_alloc_sat(&mut self, units: usize) {
    self.alloc_remaining = self.alloc_remaining.saturating_sub(units);
  }
  #[inline]
  pub fn charge_fuel(&mut self, units: u64, sp: SourceSpan) -> Result<(), TemplateError> {
    let Some(next) = self.fuel_remaining.checked_sub(units) else { return self.charge_fuel_exhausted(sp) };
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
    (self.loop_iterations <= self.limits.max_loop_iterations).then_some(()).ok_or_else(|| TemplateError::vm(VmErrorKind::LoopLimitExceeded { limit: self.limits.max_loop_iterations }, sp))
  }
  #[inline]
  pub(crate) fn check_cancelled(&self, sp: SourceSpan) -> Result<(), TemplateError> {
    (!self.cancel.as_deref().is_some_and(|f| f.load(AtomicOrdering::Relaxed))).then_some(()).ok_or_else(|| TemplateError::vm(VmErrorKind::Cancelled, sp))
  }
  #[inline]
  pub(crate) fn remaining_alloc(&self) -> usize {
    self.alloc_remaining
  }
  #[inline]
  pub(crate) fn check_depth(&self, extra: usize, sp: SourceSpan) -> Result<(), TemplateError> {
    (self.depth.saturating_add(extra) <= self.limits.max_depth).then_some(()).ok_or_else(|| TemplateError::vm(VmErrorKind::DepthExceeded { limit: self.limits.max_depth }, sp))
  }
  #[inline]
  pub(crate) fn charge_alloc(&mut self, units: usize, sp: SourceSpan) -> Result<(), TemplateError> {
    match self.alloc_remaining.checked_sub(units) {
      Some(rem) => {
        self.alloc_remaining = rem;
        Ok(())
      }
      None => self.alloc_exceeded(sp),
    }
  }
  #[inline]
  pub(crate) fn charge_extra(&mut self, need: usize, precharged: usize, sp: SourceSpan) -> Result<(), TemplateError> {
    if need > precharged { self.charge_alloc(need - precharged, sp) } else { Ok(()) }
  }
  #[inline]
  pub(crate) fn charge_str_fuel(&mut self, len: usize, sp: SourceSpan) -> Result<(), TemplateError> {
    self.charge_fuel(len.div_ceil(STR_CMP_CHUNK) as u64, sp)
  }
  #[inline]
  pub(crate) fn charge_loop_batch(&mut self, max_count: usize, fuel: u64, alloc: usize, max_depth: usize, sp: SourceSpan) -> Result<usize, TemplateError> {
    let avail_iters = self.limits.max_loop_iterations.saturating_sub(self.loop_iterations);
    if max_count == 0 || avail_iters == 0 || self.depth.saturating_add(max_depth) > self.limits.max_depth || self.cancel_floor == u64::MAX {
      return Ok(0);
    }
    let mut k = max_count.min(avail_iters);
    if self.cancel.is_some() {
      self.check_cancelled(sp)?;
      k = k.min(16);
    }
    if let Some(cap) = self.fuel_remaining.saturating_sub(self.cancel_floor).checked_div(fuel) {
      k = k.min(usize::try_from(cap).unwrap_or(usize::MAX));
    }
    if let Some(cap) = self.alloc_remaining.checked_div(alloc) {
      k = k.min(cap);
    }
    if k > 0 {
      (self.loop_iterations, self.fuel_remaining, self.alloc_remaining) =
        (self.loop_iterations + k, self.fuel_remaining - fuel.saturating_mul(k as u64), self.alloc_remaining - alloc.saturating_mul(k));
    }
    Ok(k)
  }
  #[inline]
  pub(crate) fn try_commit_batch(&mut self, fuel: u64, alloc: usize, max_depth: usize) -> bool {
    let ok =
      self.cancel_floor != u64::MAX && self.depth.saturating_add(max_depth) <= self.limits.max_depth && self.fuel_remaining.saturating_sub(self.cancel_floor) >= fuel && self.alloc_remaining >= alloc;
    if ok {
      (self.fuel_remaining, self.alloc_remaining) = (self.fuel_remaining - fuel, self.alloc_remaining - alloc);
    }
    ok
  }
}

#[allow(clippy::large_enum_variant)]
enum LocalSlots<'a> {
  Empty,
  Inline([Option<Cow<'a, TemplateValue>>; 4], usize),
  Heap(Vec<Option<Cow<'a, TemplateValue>>>),
}
impl<'a> LocalSlots<'a> {
  fn as_slice(&self) -> &[Option<Cow<'a, TemplateValue>>] {
    match self {
      Self::Empty => &[],
      Self::Inline(s, len) => &s[..*len],
      Self::Heap(v) => v,
    }
  }
  fn as_mut_slice(&mut self) -> &mut [Option<Cow<'a, TemplateValue>>] {
    match self {
      Self::Empty => &mut [],
      Self::Inline(s, len) => &mut s[..*len],
      Self::Heap(v) => v,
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
  Inline4([SlotVal<'a>; 4], usize),
  Inline16([SlotVal<'a>; 16], usize),
  Heap(Vec<SlotVal<'a>>),
}
impl<'a> SlotTable<'a> {
  #[inline]
  fn new_budgeted(len: usize, budget: &mut VmBudget, sp: SourceSpan) -> Result<Self, TemplateError> {
    match len {
      0 => Ok(Self::Empty),
      1..=4 => Ok(Self::Inline4([SlotVal::Empty; 4], len)),
      5..=16 => Ok(Self::Inline16([SlotVal::Empty; 16], len)),
      _ => {
        budget.charge_alloc(len.saturating_mul(std::mem::size_of::<SlotVal<'_>>()), sp)?;
        Ok(Self::Heap(vec![SlotVal::Empty; len]))
      }
    }
  }
  #[inline]
  pub fn from_slice_budgeted(src: &[SlotVal<'a>], budget: &mut VmBudget, sp: SourceSpan) -> Result<Self, TemplateError> {
    let mut table = Self::new_budgeted(src.len(), budget, sp)?;
    table.copy_from_slice(src);
    Ok(table)
  }
}
impl<'a> std::ops::Deref for SlotTable<'a> {
  type Target = [SlotVal<'a>];
  #[inline]
  fn deref(&self) -> &[SlotVal<'a>] {
    match self {
      Self::Empty => &[],
      Self::Inline4(s, len) => &s[..*len],
      Self::Inline16(s, len) => &s[..*len],
      Self::Heap(v) => v,
    }
  }
}
impl<'a> std::ops::DerefMut for SlotTable<'a> {
  #[inline]
  fn deref_mut(&mut self) -> &mut [SlotVal<'a>] {
    match self {
      Self::Empty => &mut [],
      Self::Inline4(s, len) => &mut s[..*len],
      Self::Inline16(s, len) => &mut s[..*len],
      Self::Heap(v) => v,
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
  prog: &'a ExecProgram,
  prop_keys: &'a [(StrSpan, FastPropArg)],
  vals: &'a [Cow<'a, TemplateValue>],
  map: &'a [u16],
}
impl<'a> MappedProps<'a> {
  #[inline]
  pub fn new(prog: &'a ExecProgram, prop_keys: &'a [(StrSpan, FastPropArg)], vals: &'a [Cow<'a, TemplateValue>], map: &'a [u16]) -> Self {
    Self { prog, prop_keys, vals, map }
  }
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
      Self::Mapped(mp) => mp.prop_keys.iter().enumerate().find(|(_, (ks, _))| ks.1 as usize == name.len() && mp.prog.pool_str(*ks) == name).and_then(|(i, _)| mp.vals.get(i).map(Cow::as_ref)),
    }
  }
  fn for_each_merged(&self, schema: Option<&'a PropSchema>, mut f: impl FnMut(&str, &TemplateValue) -> bool) {
    let stop = match self {
      Self::Root(m) => m.iter().any(|(k, v)| f(k, v)),
      Self::Single(k, v) => f(k, v),
      Self::Slice(s) => s.iter().any(|(k, v)| f(k, v.as_ref())),
      Self::Mapped(mp) => mp.prop_keys.iter().zip(mp.vals).any(|(&(ks, _), v)| f(mp.prog.pool_str(ks), v.as_ref())),
      Self::Empty => false,
    };
    if !stop && let Some(s) = schema {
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
  pub fn with_table(props: Props<'a>, prop_schema: Option<&'a PropSchema>, slots: &'e [SlotVal<'e>]) -> Self {
    Self { props, prop_schema, slots: SlotsView::Table(slots) }
  }
  #[inline]
  pub fn rebind_table<'n>(&self, slots: &'n [SlotVal<'n>]) -> EvalEnv<'a, 'n> {
    EvalEnv { props: self.props, prop_schema: self.prop_schema, slots: SlotsView::Table(slots) }
  }
  #[inline]
  fn get_prop(&self, name: &str) -> Option<&'a TemplateValue> {
    self.props.get(name).or_else(|| self.prop_schema.and_then(|s| s.get(name)?.as_ref()))
  }
  #[inline]
  fn get_prop_by_id(&self, prop_id: u32, prog: &ExecProgram) -> Option<&'a TemplateValue> {
    if let Props::Mapped(mp) = self.props {
      if let Some(&src) = mp.map.get(prop_id as usize)
        && src != u16::MAX
        && let Some(v) = mp.vals.get(src as usize)
      {
        return Some(v.as_ref());
      }
      return self.prop_schema.and_then(|s| s.get(prog.prop_name(prop_id))?.as_ref());
    }
    self.get_prop(prog.prop_name(prop_id))
  }
  #[inline]
  pub fn get_prop_field(&self, prop_id: u32, prog: &ExecProgram, check_props_key: bool) -> (Option<&'a TemplateValue>, bool) {
    if check_props_key {
      match (self.props, self.prop_schema) {
        (Props::Mapped(mp), None) => return (mp.map.get(prop_id as usize).copied().filter(|&s| s != u16::MAX).and_then(|s| mp.vals.get(s as usize).map(Cow::as_ref)), false),
        (Props::Single(k, v), None) if k != "props" => return ((k == prog.prop_name(prop_id)).then_some(v), false),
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
  pub fn slot_table_slice(&self) -> &'e [SlotVal<'e>] {
    match self.slots {
      SlotsView::Table(s) => s,
      SlotsView::Locals(_) => &[],
    }
  }
  #[inline]
  fn get_slot(&self, slot: u32) -> SlotVal<'e> {
    match self.slots {
      SlotsView::Table(s) => s.get(slot as usize).copied().unwrap_or(SlotVal::Empty),
      SlotsView::Locals(s) => s.get(slot as usize).and_then(Option::as_ref).map_or(SlotVal::Empty, |v| SlotVal::Ref(v.as_ref())),
    }
  }
}

fn run_frontmatter<'a>(
  prog: &'a ExecProgram, fm_slots: u32, props: Props<'a>, prop_schema: Option<&'a PropSchema>, hosts: &HostRegistry, budget: &mut VmBudget,
) -> Result<LocalSlots<'a>, TemplateError> {
  let len = fm_slots as usize;
  let mut slots = match len {
    0 => LocalSlots::Empty,
    1..=4 => LocalSlots::Inline([const { None }; 4], len),
    _ => {
      budget.charge_alloc(len.saturating_mul(std::mem::size_of::<usize>()), SourceSpan::default())?;
      LocalSlots::Heap(vec![None; len])
    }
  };
  for &(slot, prog_idx, sp_idx) in &prog.fm_bindings {
    let sp = prog.span(sp_idx);
    let env = EvalEnv { props, prop_schema, slots: SlotsView::Locals(slots.as_slice()) };
    let val = eval_expr_prog(prog, prog_idx, &env, hosts, budget, sp, false)?.into_long_cow(budget, sp)?;
    if let Some(cell) = slots.as_mut_slice().get_mut(slot as usize) {
      *cell = Some(val);
    }
  }
  Ok(slots)
}

#[inline]
#[allow(clippy::too_many_arguments)]
pub(crate) fn with_slot_env<'a, S, R>(
  state: &mut S, budget_of: impl Fn(&mut S) -> &mut VmBudget, prog: &'a ExecProgram, fm_slots: u32, max_slots: u32, props: Props<'a>, prop_schema: Option<&'a PropSchema>, hosts: &HostRegistry,
  f: impl FnOnce(&mut S, &EvalEnv<'a, '_>) -> Result<R, TemplateError>,
) -> Result<R, TemplateError> {
  if prog.fm_bindings.is_empty() {
    if max_slots == 0 {
      return f(state, &EvalEnv::with_table(props, prop_schema, &[]));
    }
    let slot_table = SlotTable::new_budgeted(max_slots as usize, budget_of(state), SourceSpan::default())?;
    return f(state, &EvalEnv::with_table(props, prop_schema, &slot_table));
  }
  with_frontmatter_slot_env(state, budget_of, prog, fm_slots, max_slots, props, prop_schema, hosts, f)
}

#[allow(clippy::too_many_arguments)]
fn with_frontmatter_slot_env<'a, S, R>(
  state: &mut S, budget_of: impl Fn(&mut S) -> &mut VmBudget, prog: &'a ExecProgram, fm_slots: u32, max_slots: u32, props: Props<'a>, prop_schema: Option<&'a PropSchema>, hosts: &HostRegistry,
  f: impl FnOnce(&mut S, &EvalEnv<'a, '_>) -> Result<R, TemplateError>,
) -> Result<R, TemplateError> {
  let fm = run_frontmatter(prog, fm_slots, props, prop_schema, hosts, budget_of(state))?;
  let mut slot_table = SlotTable::new_budgeted(max_slots as usize, budget_of(state), SourceSpan::default())?;
  for (dst, src) in slot_table.iter_mut().zip(fm.as_slice().iter()) {
    if let Some(v) = src {
      *dst = SlotVal::Ref(v.as_ref());
    }
  }
  f(state, &EvalEnv::with_table(props, prop_schema, &slot_table))
}

#[inline]
pub(crate) fn eval_slot_field<'e>(sv: SlotVal<'e>, field: &str, sp: SourceSpan) -> Result<FastVal<'static, 'e>, TemplateError> {
  match sv {
    SlotVal::Ref(v) => fast_field(FastVal::from_local(v), field, sp),
    SlotVal::Int(n) => fast_field(FastVal::Int(n), field, sp),
    SlotVal::Empty => Ok(FastVal::Null),
  }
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
  fn from_borrowed(v: &'a TemplateValue) -> Self {
    Self::from_ref(v, Self::Borrowed)
  }
  #[inline]
  fn from_local(v: &'e TemplateValue) -> Self {
    Self::from_ref(v, Self::Local)
  }
  #[inline(always)]
  fn from_ref<'r>(v: &'r TemplateValue, wrap: impl FnOnce(&'r TemplateValue) -> Self) -> Self {
    match v {
      TemplateValue::Null => Self::Null,
      TemplateValue::Bool(b) => Self::Bool(*b),
      TemplateValue::Int(n) => Self::Int(*n),
      TemplateValue::Float(f) => Self::Float(*f),
      _ => wrap(v),
    }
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
  #[inline(always)]
  fn as_tv(&self) -> Option<&TemplateValue> {
    match self {
      Self::Borrowed(v) => Some(v),
      Self::Local(v) => Some(v),
      Self::Owned(v) => Some(v),
      _ => None,
    }
  }
  #[inline]
  pub fn is_truthy(&self) -> bool {
    match self {
      Self::Null => false,
      Self::Bool(b) => *b,
      Self::Int(n) => *n != 0,
      Self::Float(f) => *f != 0.0 && !f.is_nan(),
      Self::Str(s) => !s.is_empty(),
      _ => self.as_tv().is_some_and(TemplateValue::is_truthy),
    }
  }
  #[inline]
  pub fn type_name(&self) -> &'static str {
    match self {
      Self::Null => "null",
      Self::Bool(_) => "bool",
      Self::Int(_) => "int",
      Self::Float(_) => "float",
      Self::Str(_) => "string",
      _ => self.as_tv().map_or("null", TemplateValue::type_name),
    }
  }
  #[inline]
  fn as_str(&self) -> Option<&str> {
    match self {
      Self::Str(s) => Some(s),
      _ => match self.as_tv() {
        Some(TemplateValue::String(s)) => Some(s.as_str()),
        _ => None,
      },
    }
  }
  #[inline]
  fn clone_tv_budgeted(v: &TemplateValue, budget: &mut VmBudget, sp: SourceSpan) -> Result<TemplateValue, TemplateError> {
    budget.charge_alloc(v.alloc_weight_capped(budget.remaining_alloc()), sp)?;
    Ok(v.clone())
  }
  #[inline]
  fn own_str_budgeted(s: &str, budget: &mut VmBudget, sp: SourceSpan) -> Result<TemplateValue, TemplateError> {
    budget.charge_alloc(s.len().max(1), sp)?;
    Ok(TemplateValue::String(s.to_owned()))
  }
  #[inline(always)]
  fn try_into_scalar(&self) -> Option<TemplateValue> {
    match *self {
      Self::Null => Some(TemplateValue::Null),
      Self::Bool(b) => Some(TemplateValue::Bool(b)),
      Self::Int(n) => Some(TemplateValue::Int(n)),
      Self::Float(f) => Some(TemplateValue::Float(f)),
      _ => None,
    }
  }
  #[inline]
  pub fn into_cow_budgeted(self, budget: &mut VmBudget, sp: SourceSpan) -> Result<Cow<'e, TemplateValue>, TemplateError>
  where
    'a: 'e,
  {
    match self {
      Self::Null => Ok(Cow::Borrowed(&NULL_VALUE)),
      Self::Borrowed(v) => Ok(Cow::Borrowed(v)),
      Self::Local(v) => Ok(Cow::Borrowed(v)),
      Self::Owned(v) => Ok(Cow::Owned(v)),
      Self::Str(s) => Self::own_str_budgeted(s, budget, sp).map(Cow::Owned),
      scalar => Ok(Cow::Owned(scalar.try_into_scalar().unwrap_or(TemplateValue::Null))),
    }
  }
  fn into_long_cow(self, budget: &mut VmBudget, sp: SourceSpan) -> Result<Cow<'a, TemplateValue>, TemplateError> {
    match self {
      Self::Borrowed(v) => Ok(Cow::Borrowed(v)),
      Self::Owned(v) => Ok(Cow::Owned(v)),
      Self::Str(s) => Self::own_str_budgeted(s, budget, sp).map(Cow::Owned),
      Self::Local(v) => Self::clone_tv_budgeted(v, budget, sp).map(Cow::Owned),
      scalar => Ok(Cow::Owned(scalar.try_into_scalar().unwrap_or(TemplateValue::Null))),
    }
  }
  fn into_owned_budgeted(self, budget: &mut VmBudget, sp: SourceSpan) -> Result<TemplateValue, TemplateError> {
    match self {
      Self::Owned(v) => Ok(v),
      Self::Borrowed(v) => Self::clone_tv_budgeted(v, budget, sp),
      Self::Local(v) => Self::clone_tv_budgeted(v, budget, sp),
      Self::Str(s) => Self::own_str_budgeted(s, budget, sp),
      scalar => {
        budget.charge_alloc(1, sp)?;
        Ok(scalar.try_into_scalar().unwrap_or(TemplateValue::Null))
      }
    }
  }
  fn push_to_string_budgeted(&self, out: &mut String, budget: &mut VmBudget, sp: SourceSpan) -> Result<(), TemplateError> {
    if let Some(v @ (TemplateValue::List(_) | TemplateValue::Map(_))) = self.as_tv() {
      return format_compound_into(v, out, budget, sp);
    }
    let before = out.len();
    if let Some(s) = self.as_str() {
      budget.charge_alloc(s.len(), sp)?;
      out.push_str(s);
      return Ok(());
    }
    self.push_to_string(out);
    if out.len() > before
      && let Err(e) = budget.charge_alloc(out.len() - before, sp)
    {
      out.truncate(before);
      return Err(e);
    }
    Ok(())
  }
  fn push_to_string(&self, out: &mut String) {
    match self {
      Self::Null => {}
      Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
      Self::Int(n) => push_i64_str(out, *n),
      Self::Float(f) => {
        let _ = write!(out, "{}", TemplateValue::Float(*f));
      }
      Self::Str(s) => out.push_str(s),
      _ => {
        if let Some(v) = self.as_tv() {
          push_template_val(out, v);
        }
      }
    }
  }
  fn alloc_weight_capped(&self, cap: usize) -> usize {
    match self {
      Self::Null | Self::Bool(_) | Self::Int(_) | Self::Float(_) => 1,
      Self::Str(s) => s.len().max(1),
      _ => self.as_tv().map_or(1, |v| v.alloc_weight_capped(cap)),
    }
  }
}

#[inline]
fn fast_field<'a, 'e>(mut val: FastVal<'a, 'e>, field: &str, sp: SourceSpan) -> Result<FastVal<'a, 'e>, TemplateError> {
  match val {
    FastVal::Borrowed(TemplateValue::Map(m)) => Ok(m.get(field).map_or(FastVal::Null, FastVal::from_borrowed)),
    FastVal::Local(TemplateValue::Map(m)) => Ok(m.get(field).map_or(FastVal::Null, FastVal::from_local)),
    FastVal::Owned(TemplateValue::Map(ref mut m)) => Ok(m.remove(field).map_or(FastVal::Null, FastVal::from_owned)),
    FastVal::Null => Ok(FastVal::Null),
    _ if field == "length" => match val.as_tv() {
      Some(TemplateValue::List(xs)) => Ok(FastVal::Int(xs.len() as i64)),
      Some(TemplateValue::String(s)) => Ok(FastVal::Int(s.len() as i64)),
      _ => match val {
        FastVal::Str(s) => Ok(FastVal::Int(s.len() as i64)),
        other => Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot access `.{field}` on {}", other.type_name())), sp)),
      },
    },
    o => Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot access `.{field}` on {}", o.type_name())), sp)),
  }
}

#[inline]
fn fast_index<'a, 'e>(mut val: FastVal<'a, 'e>, idx: &FastVal<'_, '_>, sp: SourceSpan) -> Result<FastVal<'a, 'e>, TemplateError> {
  match val {
    FastVal::Null => Ok(FastVal::Null),
    FastVal::Borrowed(TemplateValue::List(_)) | FastVal::Local(TemplateValue::List(_)) | FastVal::Owned(TemplateValue::List(_)) => {
      let FastVal::Int(i) = idx else { return Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot index list with {}", idx.type_name())), sp)) };
      let u = usize::try_from(*i).ok();
      match val {
        FastVal::Borrowed(TemplateValue::List(xs)) => Ok(u.and_then(|j| xs.get(j)).map_or(FastVal::Null, FastVal::from_borrowed)),
        FastVal::Local(TemplateValue::List(xs)) => Ok(u.and_then(|j| xs.get(j)).map_or(FastVal::Null, FastVal::from_local)),
        FastVal::Owned(TemplateValue::List(ref mut xs)) => Ok(u.filter(|&j| j < xs.len()).map_or(FastVal::Null, |j| FastVal::from_owned(xs.swap_remove(j)))),
        _ => unreachable!(),
      }
    }
    FastVal::Borrowed(TemplateValue::Map(_)) | FastVal::Local(TemplateValue::Map(_)) | FastVal::Owned(TemplateValue::Map(_)) => {
      let Some(k) = idx.as_str() else { return Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot index map with {}", idx.type_name())), sp)) };
      fast_field(val, k, sp)
    }
    o => Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot index {}", o.type_name())), sp)),
  }
}

#[inline]
fn fast_eq(l: &FastVal<'_, '_>, r: &FastVal<'_, '_>, budget: &mut VmBudget, sp: SourceSpan) -> Result<bool, TemplateError> {
  if let (Some(a), Some(b)) = (l.as_str(), r.as_str()) {
    return Ok(a.len() == b.len() && eval_str_cmp(a, b, budget, sp)? == Ordering::Equal);
  }
  match (l, r) {
    (FastVal::Null, FastVal::Null) => Ok(true),
    (FastVal::Bool(a), FastVal::Bool(b)) => Ok(a == b),
    (FastVal::Int(a), FastVal::Int(b)) => Ok(a == b),
    (FastVal::Float(a), FastVal::Float(b)) => Ok(a == b),
    (FastVal::Int(a), FastVal::Float(b)) | (FastVal::Float(b), FastVal::Int(a)) => Ok(cmp_i64_f64(*a, *b) == Some(Ordering::Equal)),
    _ => match (l.as_tv(), r.as_tv()) {
      (Some(a), Some(b)) => eval_value_eq(a, b, budget, sp),
      _ => Ok(false),
    },
  }
}

#[cold]
#[inline(never)]
fn stack_bounds_err(limit: usize, sp: SourceSpan) -> TemplateError {
  TemplateError::vm(VmErrorKind::DepthExceeded { limit }, sp)
}

#[inline]
fn stack_push<'a, 'e>(stack: &mut [FastVal<'a, 'e>], top: &mut usize, val: FastVal<'a, 'e>, sp: SourceSpan) -> Result<(), TemplateError> {
  let Some(slot) = stack.get_mut(*top) else { return Err(stack_bounds_err(stack.len().min(MAX_EXPR_STACK), sp)) };
  *slot = val;
  *top += 1;
  Ok(())
}
#[inline]
fn stack_top_mut<'a, 'e, 's>(stack: &'s mut [FastVal<'a, 'e>], top: usize, sp: SourceSpan) -> Result<&'s mut FastVal<'a, 'e>, TemplateError> {
  let lim = stack.len().min(MAX_EXPR_STACK);
  top.checked_sub(1).and_then(|idx| stack.get_mut(idx)).ok_or_else(|| stack_bounds_err(lim, sp))
}
#[inline]
fn stack_pop<'a, 'e>(stack: &mut [FastVal<'a, 'e>], top: &mut usize, sp: SourceSpan) -> Result<FastVal<'a, 'e>, TemplateError> {
  let lim = stack.len().min(MAX_EXPR_STACK);
  let idx = top.checked_sub(1).ok_or_else(|| stack_bounds_err(lim, sp))?;
  let Some(slot) = stack.get_mut(idx) else { return Err(stack_bounds_err(lim, sp)) };
  *top = idx;
  Ok(std::mem::replace(slot, FastVal::Null))
}
#[inline]
fn stack_tail_mut<'a, 'e, 's>(stack: &'s mut [FastVal<'a, 'e>], top: usize, n: usize, sp: SourceSpan) -> Result<(usize, &'s mut [FastVal<'a, 'e>]), TemplateError> {
  let lim = stack.len().min(MAX_EXPR_STACK);
  let base = top.checked_sub(n).ok_or_else(|| stack_bounds_err(lim, sp))?;
  Ok((base, stack.get_mut(base..top).ok_or_else(|| stack_bounds_err(lim, sp))?))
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
  macro_rules! run_fixed {
    ($($n:literal),+) => {
      $(if max_stack <= $n {
        let mut stack: [FastVal<'a, 'e>; $n] = [const { FastVal::Null }; $n];
        return eval_expr_prog_with_stack(&mut stack, prog, instrs, env, hosts, budget, sp);
      })+
    };
  }
  run_fixed!(4, 8, 16, 32);
  if max_stack as usize > MAX_EXPR_STACK {
    return Err(stack_bounds_err(MAX_EXPR_STACK, sp));
  }
  budget.charge_alloc(max_stack as usize, sp)?;
  let mut stack = Vec::with_capacity(max_stack as usize);
  stack.resize_with(max_stack as usize, || FastVal::Null);
  eval_expr_prog_with_stack(&mut stack, prog, instrs, env, hosts, budget, sp)
}

fn eval_expr_prog_with_stack<'a, 'e>(
  stack: &mut [FastVal<'a, 'e>], prog: &'a ExecProgram, instrs: &[ExprInstr], env: &'e EvalEnv<'a, 'e>, hosts: &HostRegistry, budget: &mut VmBudget, sp: SourceSpan,
) -> Result<FastVal<'a, 'e>, TemplateError>
where
  'a: 'e,
{
  let (mut top, mut pc) = (0usize, 0usize);
  while let Some(&instr) = instrs.get(pc) {
    match instr {
      ExprInstr::PushInt(n) => stack_push(stack, &mut top, FastVal::Int(n), sp)?,
      ExprInstr::PushFloat(f) => stack_push(stack, &mut top, FastVal::Float(f), sp)?,
      ExprInstr::PushBool(b) => stack_push(stack, &mut top, FastVal::Bool(b), sp)?,
      ExprInstr::PushNull => stack_push(stack, &mut top, FastVal::Null, sp)?,
      ExprInstr::PushStr(s) => stack_push(stack, &mut top, FastVal::Str(prog.pool_str(s)), sp)?,
      ExprInstr::PushConst(idx) => stack_push(stack, &mut top, FastVal::from_borrowed(prog.const_val(idx)), sp)?,
      ExprInstr::LoadLocal(slot) => {
        let v = match env.get_slot(slot) {
          SlotVal::Int(n) => FastVal::Int(n),
          SlotVal::Ref(v) => FastVal::from_local(v),
          SlotVal::Empty => FastVal::Null,
        };
        stack_push(stack, &mut top, v, sp)?;
      }
      ExprInstr::LoadLocalField(slot, fspan) => {
        let field = prog.pool_str(fspan);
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
      ExprInstr::LoadPropField(prop_id, check_props_key) => {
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
      ExprInstr::Field(fspan) => {
        let slot = stack_top_mut(stack, top, sp)?;
        let base = std::mem::replace(slot, FastVal::Null);
        *slot = fast_field(base, prog.pool_str(fspan), sp)?;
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
          let k = idx.as_str().ok_or_else(|| TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot index map with {}", idx.type_name())), sp))?;
          env.get_prop(k).map_or(FastVal::Null, FastVal::from_borrowed)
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
          stack[top - 2] = eval_int_binop(op, *a, *b, sp)?;
          top -= 1;
          pc += 1;
          continue;
        }
        let r = stack_pop(stack, &mut top, sp)?;
        let slot = stack_top_mut(stack, top, sp)?;
        let l = std::mem::replace(slot, FastVal::Null);
        *slot = eval_bin_slow(op, l, r, budget, sp)?;
      }
      ExprInstr::BinIntImm(op, imm) => {
        let slot = stack_top_mut(stack, top, sp)?;
        let b = i64::from(imm);
        if let FastVal::Int(a) = *slot {
          *slot = eval_int_binop(op, a, b, sp)?;
        } else {
          let l = std::mem::replace(slot, FastVal::Null);
          *slot = eval_bin_slow(op, l, FastVal::Int(b), budget, sp)?;
        }
      }
      ExprInstr::JumpIfFalse(target) => {
        let cond = if top > 0
          && let FastVal::Bool(b) = stack[top - 1]
        {
          top -= 1;
          b
        } else {
          stack_pop(stack, &mut top, sp)?.is_truthy()
        };
        if !cond {
          pc = target as usize;
          continue;
        }
      }
      ExprInstr::ShortCircuit(is_or, target) => {
        let slot = stack_top_mut(stack, top, sp)?;
        let truthy = match *slot {
          FastVal::Bool(b) => b,
          _ => slot.is_truthy(),
        };
        if truthy == is_or {
          pc = target as usize;
          continue;
        }
        *slot = FastVal::Null;
        top -= 1;
      }
      ExprInstr::Jump(target) => {
        pc = target as usize;
        continue;
      }
      ExprInstr::BranchGuard(fuel, max_depth) => {
        budget.check_depth(max_depth as usize, sp)?;
        budget.charge_fuel(u64::from(fuel), sp)?;
      }
      ExprInstr::CheckHost(nspan) => {
        budget.check_cancelled(sp)?;
        let name = prog.pool_str(nspan);
        if !hosts.contains_key(name) {
          return Err(TemplateError::vm(VmErrorKind::UnknownHostFunction(name.to_owned()), sp));
        }
      }
      ExprInstr::Call(nspan, argc) => {
        let name = prog.pool_str(nspan);
        let entry = hosts.get(name).ok_or_else(|| TemplateError::vm(VmErrorKind::UnknownHostFunction(name.to_owned()), sp))?;
        let (n, (base, args_slice)) = (argc as usize, stack_tail_mut(stack, top, argc as usize, sp)?);
        let out = match entry {
          HostEntry::Slice(func) => match n {
            0 => func(&[]),
            1 => func(std::slice::from_ref(std::mem::replace(&mut args_slice[0], FastVal::Null).into_cow_budgeted(budget, sp)?.as_ref())),
            _ => {
              budget.charge_alloc(n, sp)?;
              let mut ev = Vec::with_capacity(n);
              for item in args_slice {
                ev.push(std::mem::replace(item, FastVal::Null).into_owned_budgeted(budget, sp)?);
              }
              func(&ev)
            }
          },
          HostEntry::Ref(func) => match n {
            0 => func(&[]),
            1..=8 => {
              let mut vals: [Cow<'_, TemplateValue>; 8] = [const { Cow::Borrowed(&TemplateValue::Null) }; 8];
              for (dst, item) in vals.iter_mut().zip(args_slice) {
                *dst = std::mem::replace(item, FastVal::Null).into_cow_budgeted(budget, sp)?;
              }
              let refs: [&TemplateValue; 8] = std::array::from_fn(|i| vals[i].as_ref());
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
        let (n, (base, items_slice)) = (count as usize, stack_tail_mut(stack, top, count as usize, sp)?);
        budget.charge_alloc(n.max(1), sp)?;
        let mut out = Vec::with_capacity(n);
        for item in items_slice {
          out.push(std::mem::replace(item, FastVal::Null).into_owned_budgeted(budget, sp)?);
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

#[inline(always)]
fn eval_int_binop<'a, 'e>(op: BinOp, a: i64, b: i64, sp: SourceSpan) -> Result<FastVal<'a, 'e>, TemplateError> {
  #[cold]
  #[inline(never)]
  fn arith(msg: &str, sp: SourceSpan) -> TemplateError {
    TemplateError::vm(VmErrorKind::ArithmeticError(msg.into()), sp)
  }
  Ok(match op {
    BinOp::Add => FastVal::Int(a.checked_add(b).ok_or_else(|| arith("integer addition overflow", sp))?),
    BinOp::Sub => FastVal::Int(a.checked_sub(b).ok_or_else(|| arith("integer subtraction overflow", sp))?),
    BinOp::Mul => FastVal::Int(a.checked_mul(b).ok_or_else(|| arith("integer multiplication overflow", sp))?),
    BinOp::Div if b == 0 => return Err(arith("division by zero", sp)),
    BinOp::Div => FastVal::Int(a.checked_div(b).ok_or_else(|| arith("integer division overflow", sp))?),
    BinOp::Mod if b == 0 => return Err(arith("modulo by zero", sp)),
    BinOp::Mod => FastVal::Int(a.checked_rem(b).ok_or_else(|| arith("integer modulo overflow", sp))?),
    BinOp::Lt => FastVal::Bool(a < b),
    BinOp::Le => FastVal::Bool(a <= b),
    BinOp::Gt => FastVal::Bool(a > b),
    BinOp::Ge => FastVal::Bool(a >= b),
    BinOp::Eq => FastVal::Bool(a == b),
    BinOp::Ne => FastVal::Bool(a != b),
    BinOp::Or | BinOp::And => unreachable!(),
  })
}

#[cold]
#[inline(never)]
fn eval_bin_slow<'a, 'e>(op: BinOp, mut l: FastVal<'a, 'e>, r: FastVal<'a, 'e>, budget: &mut VmBudget, sp: SourceSpan) -> Result<FastVal<'a, 'e>, TemplateError> {
  Ok(match op {
    BinOp::Eq => FastVal::Bool(fast_eq(&l, &r, budget, sp)?),
    BinOp::Ne => FastVal::Bool(!fast_eq(&l, &r, budget, sp)?),
    BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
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
    BinOp::Add if l.as_str().is_some() || r.as_str().is_some() => {
      let compound = is_compound_val(&l) || is_compound_val(&r);
      let pre = if compound {
        0
      } else {
        let rem = budget.remaining_alloc();
        let p = l.alloc_weight_capped(rem).saturating_add(r.alloc_weight_capped(rem));
        budget.charge_alloc(p, sp)?;
        p
      };
      let mut s = match l {
        FastVal::Owned(TemplateValue::String(ref mut a)) => core::mem::take(a),
        other => {
          let mut buf = if compound { String::new() } else { String::with_capacity(other.as_str().map_or(20, str::len) + r.as_str().map_or(20, str::len)) };
          if compound {
            other.push_to_string_budgeted(&mut buf, budget, sp)?;
          } else {
            other.push_to_string(&mut buf);
          }
          buf
        }
      };
      if compound {
        r.push_to_string_budgeted(&mut s, budget, sp)?;
      } else {
        r.push_to_string(&mut s);
        budget.charge_extra(s.len(), pre, sp)?;
      }
      FastVal::Owned(TemplateValue::String(s))
    }
    BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod => FastVal::Float(eval_numeric_binop_float(op, &l, &r, sp)?),
    BinOp::Or | BinOp::And => unreachable!(),
  })
}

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

fn eval_value_eq(left: &TemplateValue, right: &TemplateValue, budget: &mut VmBudget, sp: SourceSpan) -> Result<bool, TemplateError> {
  if let Some(eq) = eval_scalar_eq(left, right, budget, sp)? {
    return Ok(eq);
  }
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
