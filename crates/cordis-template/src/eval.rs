use std::{
  borrow::Cow,
  cmp::Ordering,
  collections::{BTreeMap, HashMap},
  fmt::Write as _,
  sync::{
    Arc,
    atomic::{AtomicBool, Ordering as AtomicOrdering},
  },
};

use cordis_ssr::TemplateValue;

use crate::{
  error::{SourceSpan, TemplateError, VmErrorKind},
  ir::{BinOp, ExecProgram, ExprInstr, FastPropArg, HostEntry, HostRegistry, MAX_EXPR_STACK, PropSchema, SimpleRef, StrSpan, VmLimits},
};

const FUEL_CANCEL_STRIDE: u64 = 64;
const STR_CMP_CHUNK: usize = 64;
pub(crate) static NULL_VALUE: TemplateValue = TemplateValue::Null;

#[inline(always)]
pub(crate) fn fmt_i64_buf(buf: &mut [u8; 21], v: i64) -> &str {
  std::str::from_utf8(cordis_integrity::ascii::fmt_i64(v, buf)).unwrap_or("")
}

#[inline(always)]
pub(crate) fn push_i64_str(out: &mut String, v: i64) {
  out.push_str(fmt_i64_buf(&mut [0u8; 21], v));
}

fn push_budgeted_str(out: &mut String, s: &str, budget: &mut VmBudget, sp: SourceSpan) -> Result<(), TemplateError> {
  budget.charge_alloc(s.len(), sp)?;
  out.push_str(s);
  Ok(())
}

fn push_budgeted_fmt(out: &mut String, budget: &mut VmBudget, sp: SourceSpan, f: impl FnOnce(&mut String)) -> Result<(), TemplateError> {
  let before = out.len();
  f(out);
  budget.charge_alloc(out.len() - before, sp).inspect_err(|_| out.truncate(before))
}

fn precheck_container(len: usize, depth: usize, budget: &mut VmBudget, sp: SourceSpan) -> Result<(), TemplateError> {
  budget.check_depth(depth + 1, sp)?;
  if (len as u64) > budget.fuel_remaining {
    return budget.charge_fuel(len as u64, sp);
  }
  budget.charge_alloc(if len > budget.remaining_alloc() { len } else { 1 }, sp)
}

pub(crate) fn format_compound_value(root: &TemplateValue, budget: &mut VmBudget, sp: SourceSpan) -> Result<String, TemplateError> {
  enum Frame<'a> {
    Val(&'a TemplateValue, usize),
    Str(&'a str),
  }
  let (mut out, mut stack) = (String::new(), vec![Frame::Val(root, 0)]);
  while let Some(item) = stack.pop() {
    budget.charge_fuel(1, sp)?;
    match item {
      Frame::Str(s) => push_budgeted_str(&mut out, s, budget, sp)?,
      Frame::Val(v, depth) => match v {
        TemplateValue::Float(f) if f.is_finite() => push_budgeted_fmt(&mut out, budget, sp, |o| _ = write!(o, "{f}"))?,
        TemplateValue::Null | TemplateValue::Float(_) => push_budgeted_str(&mut out, "null", budget, sp)?,
        TemplateValue::Bool(b) => push_budgeted_str(&mut out, if *b { "true" } else { "false" }, budget, sp)?,
        TemplateValue::Int(n) => push_budgeted_fmt(&mut out, budget, sp, |o| push_i64_str(o, *n))?,
        TemplateValue::String(s) => push_budgeted_str(&mut out, s, budget, sp)?,
        TemplateValue::List(xs) => {
          precheck_container(xs.len(), depth, budget, sp)?;
          out.push('[');
          stack.push(Frame::Str("]"));
          for (i, x) in xs.iter().enumerate().rev() {
            stack.push(Frame::Val(x, depth + 1));
            stack.extend((i > 0).then_some(Frame::Str(", ")));
          }
        }
        TemplateValue::Map(m) => {
          precheck_container(m.len(), depth, budget, sp)?;
          out.push('{');
          stack.push(Frame::Str("}"));
          for (i, (k, val)) in m.iter().enumerate().rev() {
            stack.extend([Frame::Val(val, depth + 1), Frame::Str(": "), Frame::Str(k)]);
            stack.extend((i > 0).then_some(Frame::Str(", ")));
          }
        }
      },
    }
  }
  Ok(out)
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
    if next < self.cancel_floor || (units == 0 && self.cancel_floor == u64::MAX) { self.charge_fuel_stride(next, sp) } else { Ok(()) }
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
    let Some(rem) = self.alloc_remaining.checked_sub(units) else { return self.alloc_exceeded(sp) };
    self.alloc_remaining = rem;
    Ok(())
  }
  #[inline]
  pub(crate) fn charge_extra(&mut self, need: usize, precharged: usize, sp: SourceSpan) -> Result<(), TemplateError> {
    if need > precharged { self.charge_alloc(need - precharged, sp) } else { Ok(()) }
  }
  #[inline(always)]
  pub(crate) fn charge_str_fuel_lazy(&mut self, len: usize, sp: impl FnOnce() -> SourceSpan) -> Result<(), TemplateError> {
    let units = len.div_ceil(STR_CMP_CHUNK) as u64;
    if let Some(next) = self.fuel_remaining.checked_sub(units)
      && next >= self.cancel_floor
      && (units != 0 || self.cancel_floor != u64::MAX)
    {
      self.fuel_remaining = next;
      return Ok(());
    }
    self.charge_fuel(units, sp())
  }
  pub(crate) fn charge_loop_batch(&mut self, max_count: usize, fuel: u64, alloc: usize, max_depth: usize, sp: SourceSpan) -> Result<usize, TemplateError> {
    let avail = self.limits.max_loop_iterations.saturating_sub(self.loop_iterations);
    if max_count == 0 || avail == 0 || self.depth.saturating_add(max_depth) > self.limits.max_depth || self.cancel_floor == u64::MAX {
      return Ok(0);
    }
    let mut k = max_count.min(avail);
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

#[derive(Clone, Copy, Default)]
pub(crate) enum SlotVal<'a> {
  #[default]
  Empty,
  Ref(&'a TemplateValue),
  Int(i64),
}

#[allow(clippy::large_enum_variant)]
pub(crate) enum InlineSlots<T, const N: usize> {
  Empty,
  Inline([T; N], usize),
  Heap(Vec<T>),
}
type LocalSlots<'a> = InlineSlots<Option<Cow<'a, TemplateValue>>, 4>;
pub(crate) type SlotTable<'a> = InlineSlots<SlotVal<'a>, 16>;

impl<T, const N: usize> InlineSlots<T, N> {
  #[inline]
  pub(crate) fn new_with(len: usize, elem_bytes: usize, init: impl Fn() -> T, budget: &mut VmBudget, sp: SourceSpan) -> Result<Self, TemplateError> {
    if len == 0 {
      Ok(Self::Empty)
    } else if len <= N {
      Ok(Self::Inline(std::array::from_fn(|_| init()), len))
    } else {
      budget.charge_alloc(len.saturating_mul(elem_bytes), sp)?;
      Ok(Self::Heap((0..len).map(|_| init()).collect()))
    }
  }
}
impl<'a> SlotTable<'a> {
  #[inline]
  pub(crate) fn new_budgeted(len: usize, budget: &mut VmBudget, sp: SourceSpan) -> Result<Self, TemplateError> {
    Self::new_with(len, std::mem::size_of::<SlotVal<'_>>(), SlotVal::default, budget, sp)
  }
  #[inline]
  pub fn from_slice_budgeted(src: &[SlotVal<'a>], budget: &mut VmBudget, sp: SourceSpan) -> Result<Self, TemplateError> {
    let mut table = Self::new_budgeted(src.len(), budget, sp)?;
    table.copy_from_slice(src);
    Ok(table)
  }
}
impl<T, const N: usize> std::ops::Deref for InlineSlots<T, N> {
  type Target = [T];
  #[inline]
  fn deref(&self) -> &[T] {
    match self {
      Self::Empty => &[],
      Self::Inline(s, len) => &s[..*len],
      Self::Heap(v) => v,
    }
  }
}
impl<T, const N: usize> std::ops::DerefMut for InlineSlots<T, N> {
  #[inline]
  fn deref_mut(&mut self) -> &mut [T] {
    match self {
      Self::Empty => &mut [],
      Self::Inline(s, len) => &mut s[..*len],
      Self::Heap(v) => v,
    }
  }
}

fn cmp_i64_f64(i: i64, f: f64) -> Option<Ordering> {
  const MIN_F: f64 = i64::MIN as f64;
  if f.is_nan() {
    None
  } else if f < MIN_F {
    Some(Ordering::Greater)
  } else if f >= -MIN_F {
    Some(Ordering::Less)
  } else {
    let ti = f as i64;
    match i.cmp(&ti) {
      Ordering::Equal => 0.0_f64.partial_cmp(&(f - ti as f64)),
      ord => Some(ord),
    }
  }
}

pub(crate) struct MappedProps<'a>(pub &'a ExecProgram, pub &'a [(StrSpan, FastPropArg)], pub &'a [Cow<'a, TemplateValue>], pub Option<&'a [u16]>);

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
      Self::Mapped(mp) => mp.1.iter().enumerate().find(|(_, (ks, _))| ks.1 as usize == name.len() && mp.0.pool_str(*ks) == name).and_then(|(i, _)| mp.2.get(i).map(Cow::as_ref)),
    }
  }
  fn for_each_merged(&self, schema: Option<&'a PropSchema>, mut f: impl FnMut(&str, &TemplateValue) -> bool) {
    let stop = match self {
      Self::Root(m) => m.iter().any(|(k, v)| f(k, v)),
      Self::Empty => false,
      Self::Single(k, v) => f(k, v),
      Self::Slice(s) => s.iter().any(|(k, v)| f(k, v.as_ref())),
      Self::Mapped(mp) => mp.1.iter().zip(mp.2).any(|(&(ks, _), v)| f(mp.0.pool_str(ks), v.as_ref())),
    };
    if !stop && let Some(s) = schema {
      let _ = s.iter().filter_map(|(k, v)| v.as_ref().map(|d| (k, d))).any(|(k, d)| self.get(k).is_none() && f(k, d));
    }
  }
}

pub(crate) struct EvalEnv<'a, 'e> {
  props: Props<'a>,
  prop_schema: Option<&'a PropSchema>,
  slots: &'e [SlotVal<'e>],
}
impl<'a, 'e> EvalEnv<'a, 'e> {
  #[inline]
  pub fn with_table(props: Props<'a>, prop_schema: Option<&'a PropSchema>, slots: &'e [SlotVal<'e>]) -> Self {
    Self { props, prop_schema, slots }
  }
  #[inline]
  pub fn rebind_table<'n>(&self, slots: &'n [SlotVal<'n>]) -> EvalEnv<'a, 'n> {
    EvalEnv { props: self.props, prop_schema: self.prop_schema, slots }
  }
  #[inline]
  fn get_prop(&self, name: &str) -> Option<&'a TemplateValue> {
    self.props.get(name).or_else(|| self.prop_schema.and_then(|s| s.get(name)?.as_ref()))
  }
  #[inline]
  fn get_prop_by_id(&self, prop_id: u32, prog: &ExecProgram) -> Option<&'a TemplateValue> {
    if let Props::Mapped(mp) = self.props
      && let Some(map) = mp.3
    {
      if let Some(&src) = map.get(prop_id as usize)
        && src != u16::MAX
        && let Some(v) = mp.2.get(src as usize)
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
        (Props::Mapped(mp), None) if let Some(map) = mp.3 => return (map.get(prop_id as usize).copied().filter(|&s| s != u16::MAX).and_then(|s| mp.2.get(s as usize).map(Cow::as_ref)), false),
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
  #[inline(always)]
  pub fn slot_table_slice(&self) -> &'e [SlotVal<'e>] {
    self.slots
  }
}

pub(crate) fn fill_slot_table<'s>(dst: &mut [SlotVal<'s>], src: &'s [Option<Cow<'_, TemplateValue>>]) {
  dst.iter_mut().zip(src).for_each(|(d, s)| {
    if let Some(v) = s {
      *d = SlotVal::Ref(v.as_ref())
    }
  });
}

#[inline(never)]
pub(crate) fn run_frontmatter<'a>(
  prog: &'a ExecProgram, fm_slots: u32, props: Props<'a>, prop_schema: Option<&'a PropSchema>, hosts: &HostRegistry, budget: &mut VmBudget,
) -> Result<LocalSlots<'a>, TemplateError> {
  let (n, mut slots) = (fm_slots as usize, LocalSlots::new_with(fm_slots as usize, std::mem::size_of::<usize>(), || None, budget, SourceSpan::default())?);
  for &(slot, prog_idx, sp_idx) in &prog.fm_bindings {
    let (sp, mut view_inline, mut view_heap) = (prog.span(sp_idx), [SlotVal::Empty; 16], Vec::new());
    let view: &mut [SlotVal<'_>] = if n <= 16 {
      &mut view_inline[..n]
    } else {
      view_heap.resize(n, SlotVal::Empty);
      &mut view_heap
    };
    fill_slot_table(view, &slots);
    let val = eval_expr_prog(prog, prog_idx, &EvalEnv::with_table(props, prop_schema, view), hosts, budget, sp, false)?.into_long_cow(budget, sp)?;
    if let Some(cell) = slots.get_mut(slot as usize) {
      *cell = Some(val);
    }
  }
  Ok(slots)
}

#[cold]
#[inline(never)]
pub(crate) fn eval_slot_field<'e>(sv: SlotVal<'e>, field: &str, sp: SourceSpan) -> Result<FastVal<'static, 'e>, TemplateError> {
  match sv {
    SlotVal::Empty => Ok(FastVal::Null),
    SlotVal::Ref(v) => fast_field(FastVal::from_local(v), field, sp),
    SlotVal::Int(n) => fast_field(FastVal::Int(n), field, sp),
  }
}

#[derive(Clone, Copy)]
pub(crate) enum SimpleVal<'a> {
  Null,
  Int(i64),
  Val(&'a TemplateValue),
}

#[cold]
#[inline(never)]
fn type_err(msg: String, sp: SourceSpan) -> TemplateError {
  TemplateError::vm(VmErrorKind::TypeMismatch(msg), sp)
}
#[cold]
#[inline(never)]
fn arith_err(msg: &str, sp: SourceSpan) -> TemplateError {
  TemplateError::vm(VmErrorKind::ArithmeticError(msg.into()), sp)
}
#[cold]
#[inline(never)]
fn field_err(field: &str, ty: &str, sp: SourceSpan) -> TemplateError {
  type_err(format!("cannot access `.{field}` on {ty}"), sp)
}

#[inline(always)]
fn tv_field<'a>(v: &'a TemplateValue, field: &str, prog: &ExecProgram, span: u32) -> Result<SimpleVal<'a>, TemplateError> {
  match v {
    TemplateValue::Map(m) => Ok(m.get(field).map_or(SimpleVal::Null, SimpleVal::Val)),
    TemplateValue::Null => Ok(SimpleVal::Null),
    TemplateValue::List(xs) if field == "length" => Ok(SimpleVal::Int(xs.len() as i64)),
    TemplateValue::String(s) if field == "length" => Ok(SimpleVal::Int(s.len() as i64)),
    _ => Err(field_err(field, v.type_name(), prog.span(span))),
  }
}

#[inline(always)]
pub(crate) fn eval_simple_ref<'p, 'e, const EXTRA_FUEL: u64, const CHARGE: bool>(
  budget: &mut VmBudget, target: SimpleRef, prog: &'p ExecProgram, env: &'e EvalEnv<'p, 'e>, slot_slice: &'e [SlotVal<'e>], span: u32,
) -> Result<SimpleVal<'e>, TemplateError>
where
  'p: 'e,
{
  if CHARGE {
    let (d, f) = if matches!(target, SimpleRef::LocalField(..)) { (2, 2) } else { (1, 1) };
    if !budget.try_commit_batch(f + EXTRA_FUEL, 0, d) {
      let sp = prog.span(span);
      budget.check_depth(d, sp)?;
      budget.charge_fuel(f + EXTRA_FUEL, sp)?;
    }
  }
  match target {
    SimpleRef::Local(slot) => Ok(match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
      SlotVal::Ref(v) => SimpleVal::Val(v),
      SlotVal::Int(n) => SimpleVal::Int(n),
      SlotVal::Empty => SimpleVal::Null,
    }),
    SimpleRef::LocalField(slot, field_span) => {
      let field = prog.pool_str(field_span);
      match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
        SlotVal::Ref(v) => tv_field(v, field, prog, span),
        SlotVal::Empty => Ok(SimpleVal::Null),
        SlotVal::Int(_) => Err(field_err(field, "int", prog.span(span))),
      }
    }
    SimpleRef::PropField(prop_id, check_props_key) => match env.get_prop_field(prop_id, prog, check_props_key) {
      (Some(pv), true) => {
        if CHARGE {
          let sp = prog.span(span);
          budget.check_depth(1, sp)?;
          budget.charge_fuel(1, sp)?;
        }
        tv_field(pv, prog.prop_name(prop_id), prog, span)
      }
      (Some(v), false) => Ok(SimpleVal::Val(v)),
      (None, _) => Ok(SimpleVal::Null),
    },
  }
}

pub(crate) enum FastVal<'a, 'e> {
  Null,
  Bool(bool),
  Int(i64),
  Float(f64),
  Str(&'a str),
  Borrowed(&'a TemplateValue),
  Local(&'e TemplateValue),
  Owned(Box<TemplateValue>),
}
impl<'a, 'e> FastVal<'a, 'e> {
  #[inline]
  pub(crate) fn from_borrowed(v: &'a TemplateValue) -> Self {
    Self::from_ref(v, Self::Borrowed)
  }
  #[inline]
  pub(crate) fn from_local(v: &'e TemplateValue) -> Self {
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
  fn from_owned(v: TemplateValue) -> Self {
    match v {
      TemplateValue::Null => Self::Null,
      TemplateValue::Bool(b) => Self::Bool(b),
      TemplateValue::Int(n) => Self::Int(n),
      TemplateValue::Float(f) => Self::Float(f),
      other => Self::Owned(Box::new(other)),
    }
  }
  #[inline(always)]
  pub(crate) fn as_tv(&self) -> Option<&TemplateValue> {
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
  pub(crate) fn as_str(&self) -> Option<&str> {
    match self {
      Self::Str(s) => Some(s),
      _ => self.as_tv().and_then(|v| if let TemplateValue::String(s) = v { Some(s.as_str()) } else { None }),
    }
  }
  fn clone_tv_budgeted(v: &TemplateValue, budget: &mut VmBudget, sp: SourceSpan) -> Result<TemplateValue, TemplateError> {
    budget.charge_alloc(v.alloc_weight_capped(budget.remaining_alloc()), sp)?;
    Ok(v.clone())
  }
  fn own_str_budgeted(s: &str, budget: &mut VmBudget, sp: SourceSpan) -> Result<TemplateValue, TemplateError> {
    budget.charge_alloc(s.len().max(1), sp)?;
    Ok(TemplateValue::String(s.to_owned()))
  }
  #[inline(always)]
  fn scalar_tv(&self) -> TemplateValue {
    match *self {
      Self::Bool(b) => TemplateValue::Bool(b),
      Self::Int(n) => TemplateValue::Int(n),
      Self::Float(f) => TemplateValue::Float(f),
      _ => TemplateValue::Null,
    }
  }
  fn into_cow_budgeted_inner<'r>(
    self, budget: &mut VmBudget, sp: SourceSpan, borrow_local: impl FnOnce(&'e TemplateValue, &mut VmBudget, SourceSpan) -> Result<Cow<'r, TemplateValue>, TemplateError>,
  ) -> Result<Cow<'r, TemplateValue>, TemplateError>
  where
    'a: 'r,
  {
    match self {
      Self::Borrowed(v) => Ok(Cow::Borrowed(v)),
      Self::Owned(v) => Ok(Cow::Owned(*v)),
      Self::Str(s) => Self::own_str_budgeted(s, budget, sp).map(Cow::Owned),
      Self::Local(v) => borrow_local(v, budget, sp),
      Self::Null => Ok(Cow::Borrowed(&NULL_VALUE)),
      scalar => Ok(Cow::Owned(scalar.scalar_tv())),
    }
  }
  #[inline]
  pub fn into_cow_budgeted(self, budget: &mut VmBudget, sp: SourceSpan) -> Result<Cow<'e, TemplateValue>, TemplateError>
  where
    'a: 'e,
  {
    self.into_cow_budgeted_inner(budget, sp, |v, _, _| Ok(Cow::Borrowed(v)))
  }
  fn into_long_cow(self, budget: &mut VmBudget, sp: SourceSpan) -> Result<Cow<'a, TemplateValue>, TemplateError> {
    self.into_cow_budgeted_inner(budget, sp, |v, b, s| Self::clone_tv_budgeted(v, b, s).map(Cow::Owned))
  }
  fn into_owned_budgeted(self, budget: &mut VmBudget, sp: SourceSpan) -> Result<TemplateValue, TemplateError> {
    match self {
      Self::Owned(v) => Ok(*v),
      Self::Str(s) => Self::own_str_budgeted(s, budget, sp),
      other => {
        if let Some(v) = other.as_tv() {
          Self::clone_tv_budgeted(v, budget, sp)
        } else {
          budget.charge_alloc(1, sp)?;
          Ok(other.scalar_tv())
        }
      }
    }
  }
  fn push_to_string_budgeted(&self, out: &mut String, budget: &mut VmBudget, sp: SourceSpan) -> Result<(), TemplateError> {
    match self {
      Self::Null => Ok(()),
      Self::Bool(b) => push_budgeted_str(out, if *b { "true" } else { "false" }, budget, sp),
      Self::Str(s) => push_budgeted_str(out, s, budget, sp),
      Self::Int(n) => push_budgeted_fmt(out, budget, sp, |o| push_i64_str(o, *n)),
      Self::Float(f) => push_budgeted_fmt(out, budget, sp, |o| _ = write!(o, "{}", TemplateValue::Float(*f))),
      _ => match self.as_tv() {
        Some(TemplateValue::String(s)) => push_budgeted_str(out, s, budget, sp),
        Some(v @ (TemplateValue::List(_) | TemplateValue::Map(_))) => {
          let s = format_compound_value(v, budget, sp)?;
          out.push_str(&s);
          Ok(())
        }
        _ => Ok(()),
      },
    }
  }
}

fn fast_field<'a, 'e>(val: FastVal<'a, 'e>, field: &str, sp: SourceSpan) -> Result<FastVal<'a, 'e>, TemplateError> {
  match val {
    FastVal::Borrowed(TemplateValue::Map(m)) => Ok(m.get(field).map_or(FastVal::Null, FastVal::from_borrowed)),
    FastVal::Local(TemplateValue::Map(m)) => Ok(m.get(field).map_or(FastVal::Null, FastVal::from_local)),
    FastVal::Null => Ok(FastVal::Null),
    FastVal::Owned(mut b) if matches!(b.as_ref(), TemplateValue::Map(_)) => {
      let TemplateValue::Map(m) = b.as_mut() else { return Ok(FastVal::Null) };
      Ok(m.remove(field).map_or(FastVal::Null, FastVal::from_owned))
    }
    _ if field == "length" => match (val.as_str(), val.as_tv()) {
      (Some(s), _) => Ok(FastVal::Int(s.len() as i64)),
      (_, Some(TemplateValue::List(xs))) => Ok(FastVal::Int(xs.len() as i64)),
      _ => Err(field_err(field, val.type_name(), sp)),
    },
    o => Err(field_err(field, o.type_name(), sp)),
  }
}

fn fast_index<'a, 'e>(val: FastVal<'a, 'e>, idx: &FastVal<'_, '_>, sp: SourceSpan) -> Result<FastVal<'a, 'e>, TemplateError> {
  match val {
    FastVal::Null => Ok(FastVal::Null),
    _ if matches!(val.as_tv(), Some(TemplateValue::List(_))) => {
      let FastVal::Int(i) = idx else { return Err(type_err(format!("cannot index list with {}", idx.type_name()), sp)) };
      let u = usize::try_from(*i).ok();
      Ok(match val {
        FastVal::Borrowed(TemplateValue::List(xs)) => u.and_then(|j| xs.get(j)).map_or(FastVal::Null, FastVal::from_borrowed),
        FastVal::Local(TemplateValue::List(xs)) => u.and_then(|j| xs.get(j)).map_or(FastVal::Null, FastVal::from_local),
        FastVal::Owned(mut b) => match b.as_mut() {
          TemplateValue::List(xs) => u.filter(|&j| j < xs.len()).map_or(FastVal::Null, |j| FastVal::from_owned(xs.swap_remove(j))),
          _ => FastVal::Null,
        },
        _ => FastVal::Null,
      })
    }
    _ if matches!(val.as_tv(), Some(TemplateValue::Map(_))) => fast_field(val, idx.as_str().ok_or_else(|| type_err(format!("cannot index map with {}", idx.type_name()), sp))?, sp),
    o => Err(type_err(format!("cannot index {}", o.type_name()), sp)),
  }
}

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
#[inline(always)]
fn stack_push<'a, 'e>(stack: &mut [FastVal<'a, 'e>], top: &mut usize, val: FastVal<'a, 'e>, sp: SourceSpan) -> Result<(), TemplateError> {
  let Some(slot) = stack.get_mut(*top) else { return Err(stack_bounds_err(stack.len().min(MAX_EXPR_STACK), sp)) };
  *slot = val;
  *top += 1;
  Ok(())
}
#[inline(always)]
fn stack_top_mut<'a, 'e, 's>(stack: &'s mut [FastVal<'a, 'e>], top: usize, sp: SourceSpan) -> Result<&'s mut FastVal<'a, 'e>, TemplateError> {
  let lim = stack.len().min(MAX_EXPR_STACK);
  top.checked_sub(1).and_then(|i| stack.get_mut(i)).ok_or_else(|| stack_bounds_err(lim, sp))
}
#[inline(always)]
fn stack_pop<'a, 'e>(stack: &mut [FastVal<'a, 'e>], top: &mut usize, sp: SourceSpan) -> Result<FastVal<'a, 'e>, TemplateError> {
  let slot = stack_top_mut(stack, *top, sp)?;
  *top -= 1;
  Ok(std::mem::replace(slot, FastVal::Null))
}
#[inline(always)]
fn map_top<'a, 'e>(stack: &mut [FastVal<'a, 'e>], top: usize, sp: SourceSpan, f: impl FnOnce(FastVal<'a, 'e>) -> Result<FastVal<'a, 'e>, TemplateError>) -> Result<(), TemplateError> {
  let slot = stack_top_mut(stack, top, sp)?;
  let val = std::mem::replace(slot, FastVal::Null);
  let _: () = *slot = f(val)?;
  Ok(())
}
fn stack_tail_mut<'a, 'e, 's>(stack: &'s mut [FastVal<'a, 'e>], top: usize, n: usize, sp: SourceSpan) -> Result<(usize, &'s mut [FastVal<'a, 'e>]), TemplateError> {
  let lim = stack.len().min(MAX_EXPR_STACK);
  top.checked_sub(n).and_then(|base| stack.get_mut(base..top).map(|s| (base, s))).ok_or_else(|| stack_bounds_err(lim, sp))
}

fn drain_owned(slice: &mut [FastVal<'_, '_>], budget: &mut VmBudget, sp: SourceSpan) -> Result<Vec<TemplateValue>, TemplateError> {
  slice.iter_mut().map(|x| std::mem::replace(x, FastVal::Null).into_owned_budgeted(budget, sp)).collect()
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
  run_fixed!(2, 4, 8, 16, 32);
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
  let (mut top, mut pc, slot_slice) = (0usize, 0usize, env.slot_table_slice());
  while let Some(&instr) = instrs.get(pc) {
    match instr {
      ExprInstr::PushInt(n) => stack_push(stack, &mut top, FastVal::Int(n), sp)?,
      ExprInstr::PushFloat(f) => stack_push(stack, &mut top, FastVal::Float(f), sp)?,
      ExprInstr::PushBool(b) => stack_push(stack, &mut top, FastVal::Bool(b), sp)?,
      ExprInstr::PushNull => stack_push(stack, &mut top, FastVal::Null, sp)?,
      ExprInstr::PushStr(s) => stack_push(stack, &mut top, FastVal::Str(prog.pool_str(s)), sp)?,
      ExprInstr::PushConst(idx) => stack_push(stack, &mut top, FastVal::from_borrowed(prog.const_val(idx)), sp)?,
      ExprInstr::LoadLocal(slot) => {
        let v = match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
          SlotVal::Int(n) => FastVal::Int(n),
          SlotVal::Ref(v) => FastVal::from_local(v),
          SlotVal::Empty => FastVal::Null,
        };
        stack_push(stack, &mut top, v, sp)?;
      }
      ExprInstr::LoadLocalField(slot, fspan) => {
        let field = prog.pool_str(fspan);
        let v = match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
          SlotVal::Ref(TemplateValue::Map(m)) => m.get(field).map_or(FastVal::Null, FastVal::from_local),
          SlotVal::Empty | SlotVal::Ref(TemplateValue::Null) => FastVal::Null,
          other => eval_slot_field(other, field, sp)?,
        };
        stack_push(stack, &mut top, v, sp)?;
      }
      ExprInstr::LoadPropsMap => {
        let v = if let Some(v) = env.get_prop("props") {
          FastVal::from_borrowed(v)
        } else {
          let (mut total, limit, mut merged) = (1usize, budget.remaining_alloc(), BTreeMap::new());
          env.props.for_each_merged(env.prop_schema, |k, v| {
            total = total.saturating_add(k.len().max(1)).saturating_add(v.alloc_weight_capped(limit.saturating_sub(total)));
            total > limit
          });
          budget.charge_alloc(total, sp)?;
          env.props.for_each_merged(env.prop_schema, |k, v| {
            merged.insert(k.to_owned(), v.clone());
            false
          });
          FastVal::Owned(Box::new(TemplateValue::Map(merged)))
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
      ExprInstr::Field(fspan) => map_top(stack, top, sp, |base| fast_field(base, prog.pool_str(fspan), sp))?,
      ExprInstr::Index => {
        let idx = stack_pop(stack, &mut top, sp)?;
        map_top(stack, top, sp, |base| fast_index(base, &idx, sp))?;
      }
      ExprInstr::PropIndex => map_top(stack, top, sp, |idx| {
        if let Some(pv) = env.get_prop("props") {
          budget.check_depth(1, sp)?;
          budget.charge_fuel(1, sp)?;
          fast_index(FastVal::from_borrowed(pv), &idx, sp)
        } else {
          let k = idx.as_str().ok_or_else(|| type_err(format!("cannot index map with {}", idx.type_name()), sp))?;
          Ok(env.get_prop(k).map_or(FastVal::Null, FastVal::from_borrowed))
        }
      })?,
      ExprInstr::Not => map_top(stack, top, sp, |v| Ok(FastVal::Bool(!v.is_truthy())))?,
      ExprInstr::Neg => map_top(stack, top, sp, |v| match v {
        FastVal::Int(n) => Ok(FastVal::Int(n.checked_neg().ok_or_else(|| arith_err("integer negation overflow", sp))?)),
        FastVal::Float(f) => Ok(FastVal::Float(-f)),
        o => Err(type_err(format!("cannot negate {}", o.type_name()), sp)),
      })?,
      ExprInstr::Bin(op) => {
        if top >= 2
          && let (FastVal::Int(a), FastVal::Int(b)) = (&stack[top - 2], &stack[top - 1])
        {
          (stack[top - 2], top, pc) = (eval_int_binop(op, *a, *b, sp)?, top - 1, pc + 1);
          continue;
        }
        let r = stack_pop(stack, &mut top, sp)?;
        map_top(stack, top, sp, |l| eval_bin_slow(op, l, r, budget, sp))?;
      }
      ExprInstr::BinIntImm(op, imm) => {
        let (slot, b) = (stack_top_mut(stack, top, sp)?, i64::from(imm));
        *slot = if let FastVal::Int(a) = *slot {
          eval_int_binop(op, a, b, sp)?
        } else {
          let l = std::mem::replace(slot, FastVal::Null);
          eval_bin_slow(op, l, FastVal::Int(b), budget, sp)?
        };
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
        (*slot, top) = (FastVal::Null, top - 1);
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
        hosts.contains_key(name).then_some(()).ok_or_else(|| TemplateError::vm(VmErrorKind::UnknownHostFunction(name.to_owned()), sp))?;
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
              func(&drain_owned(args_slice, budget, sp)?)
            }
          },
          HostEntry::Ref(func) if n == 0 => func(&[]),
          HostEntry::Ref(func) if n <= 8 => {
            let mut vals: [Cow<'_, TemplateValue>; 8] = [const { Cow::Borrowed(&NULL_VALUE) }; 8];
            for (dst, item) in vals.iter_mut().zip(args_slice) {
              *dst = std::mem::replace(item, FastVal::Null).into_cow_budgeted(budget, sp)?;
            }
            let refs: [&TemplateValue; 8] = std::array::from_fn(|i| vals[i].as_ref());
            func(&refs[..n])
          }
          HostEntry::Ref(func) => {
            budget.charge_alloc(n, sp)?;
            let vals = args_slice.iter_mut().map(|item| std::mem::replace(item, FastVal::Null).into_cow_budgeted(budget, sp)).collect::<Result<Vec<_>, _>>()?;
            func(&vals.iter().map(Cow::as_ref).collect::<Vec<_>>())
          }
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
        let out = drain_owned(items_slice, budget, sp)?;
        top = base;
        stack_push(stack, &mut top, FastVal::Owned(Box::new(TemplateValue::List(out))), sp)?;
      }
      ExprInstr::OobErr(id) => return Err(TemplateError::Codec(format!("expression index {id} out of bounds"))),
      ExprInstr::StackOverflowErr => return Err(stack_bounds_err(MAX_EXPR_STACK, sp)),
    }
    pc += 1;
  }
  Ok(stack.first_mut().map_or(FastVal::Null, |slot| std::mem::replace(slot, FastVal::Null)))
}

#[inline(always)]
fn eval_int_binop<'a, 'e>(op: BinOp, a: i64, b: i64, sp: SourceSpan) -> Result<FastVal<'a, 'e>, TemplateError> {
  Ok(match op {
    BinOp::Add => FastVal::Int(a.checked_add(b).ok_or_else(|| arith_err("integer addition overflow", sp))?),
    BinOp::Sub => FastVal::Int(a.checked_sub(b).ok_or_else(|| arith_err("integer subtraction overflow", sp))?),
    BinOp::Mul => FastVal::Int(a.checked_mul(b).ok_or_else(|| arith_err("integer multiplication overflow", sp))?),
    BinOp::Div if b == 0 => return Err(arith_err("division by zero", sp)),
    BinOp::Div => FastVal::Int(a.checked_div(b).ok_or_else(|| arith_err("integer division overflow", sp))?),
    BinOp::Mod if b == 0 => return Err(arith_err("modulo by zero", sp)),
    BinOp::Mod => FastVal::Int(a.checked_rem(b).ok_or_else(|| arith_err("integer modulo overflow", sp))?),
    BinOp::Lt => FastVal::Bool(a < b),
    BinOp::Le => FastVal::Bool(a <= b),
    BinOp::Gt => FastVal::Bool(a > b),
    BinOp::Ge => FastVal::Bool(a >= b),
    BinOp::Eq => FastVal::Bool(a == b),
    BinOp::Ne => FastVal::Bool(a != b),
    BinOp::Or | BinOp::And => return Err(type_err("invalid integer operator".into(), sp)),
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
          _ => return Err(type_err(format!("cannot compare {} and {}", l.type_name(), r.type_name()), sp)),
        },
      };
      FastVal::Bool(ord.is_some_and(|o| {
        matches!((op, o), (BinOp::Lt, Ordering::Less) | (BinOp::Le, Ordering::Less | Ordering::Equal) | (BinOp::Gt, Ordering::Greater) | (BinOp::Ge, Ordering::Greater | Ordering::Equal))
      }))
    }
    BinOp::Add if l.as_str().is_some() || r.as_str().is_some() => {
      let mut s = if let FastVal::Owned(ref mut b) = l
        && let TemplateValue::String(a) = b.as_mut()
      {
        budget.charge_alloc(a.len(), sp)?;
        core::mem::take(a)
      } else {
        let mut buf = String::with_capacity(l.as_str().map_or(16, str::len) + r.as_str().map_or(16, str::len));
        l.push_to_string_budgeted(&mut buf, budget, sp)?;
        buf
      };
      r.push_to_string_budgeted(&mut s, budget, sp)?;
      FastVal::Owned(Box::new(TemplateValue::String(s)))
    }
    BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod => {
      let as_f64 = |v: &FastVal<'_, '_>| match *v {
        FastVal::Int(n) => Some(n as f64),
        FastVal::Float(f) => Some(f),
        _ => None,
      };
      let Some((x, y)) = as_f64(&l).zip(as_f64(&r)) else {
        let verb = [("add", BinOp::Add), ("subtract", BinOp::Sub), ("multiply", BinOp::Mul), ("divide", BinOp::Div)].iter().find_map(|&(s, k)| (k == op).then_some(s)).unwrap_or("compute modulo of");
        return Err(type_err(format!("cannot {verb} {} and {}", l.type_name(), r.type_name()), sp));
      };
      FastVal::Float(match op {
        BinOp::Add => x + y,
        BinOp::Sub => x - y,
        BinOp::Mul => x * y,
        BinOp::Div | BinOp::Mod if y == 0.0 => return Err(arith_err(if op == BinOp::Div { "division by zero" } else { "modulo by zero" }, sp)),
        BinOp::Div => x / y,
        _ => x % y,
      })
    }
    BinOp::Or | BinOp::And => return Err(type_err("invalid binary operator".into(), sp)),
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

fn eval_value_eq(left: &TemplateValue, right: &TemplateValue, budget: &mut VmBudget, sp: SourceSpan) -> Result<bool, TemplateError> {
  let mut stack = vec![(left, right, budget.depth)];
  while let Some((l, r, depth)) = stack.pop() {
    let charge = |n: usize, b: &mut VmBudget| -> Result<(), TemplateError> {
      b.check_depth(depth.saturating_sub(b.depth) + 1, sp)?;
      b.charge_fuel(n as u64, sp)
    };
    match (l, r) {
      (TemplateValue::List(a), TemplateValue::List(b)) if a.len() != b.len() => return Ok(false),
      (TemplateValue::Map(a), TemplateValue::Map(b)) if a.len() != b.len() => return Ok(false),
      (TemplateValue::List(a), TemplateValue::List(b)) if !a.is_empty() => (charge(a.len(), budget)?, stack.extend(a.iter().zip(b).rev().map(|(x, y)| (x, y, depth + 1)))).1,
      (TemplateValue::Map(a), TemplateValue::Map(b)) if !a.is_empty() => {
        charge(a.len(), budget)?;
        for ((ka, va), (kb, vb)) in a.iter().zip(b) {
          if ka.len() != kb.len() || eval_str_cmp(ka, kb, budget, sp)? != Ordering::Equal {
            return Ok(false);
          }
          stack.push((va, vb, depth + 1));
        }
      }
      (TemplateValue::List(_), TemplateValue::List(_)) | (TemplateValue::Map(_), TemplateValue::Map(_)) => {}
      _ if !fast_eq(&FastVal::from_local(l), &FastVal::from_local(r), budget, sp)? => return Ok(false),
      _ => {}
    }
  }
  Ok(true)
}
