use crate::{
  cache::{ResolvedPlan, ScopeMap, ScopedComponents},
  error::{SourceSpan, TemplateError, VmErrorKind},
  ir::{
    AsyncSlotProducer, BinOp, BlockBatch, CompiledTemplate, ComponentExec, ComponentLibrary, DEFAULT_SLOT, EscapeContext, ExecOp, ExecProgram, ExprInstr, FastPropArg, GuardedTarget, HostEntry,
    HostRegistry, MAX_EXPR_STACK, PropSchema, SanitizedAttrKind, SimpleRef, VmLimits,
  },
  render::TemplateSlotResolverService,
};
use cordis_spec::cmp_i64_f64;
use cordis_ssr::{AbortSignal, RenderOptions, SsrError, TemplateValue, is_blocked_fragment_id, write_escaped_attr, write_escaped_text};
use std::{
  borrow::Cow,
  cell::RefCell,
  cmp::Ordering,
  collections::{BTreeMap, HashMap},
  fmt::Write as _,
  path::Path,
  sync::{
    Arc,
    atomic::{AtomicBool, Ordering as AtomicOrdering},
  },
};
const FUEL_CANCEL_STRIDE: u64 = 64;
const STR_CMP_CHUNK: usize = 64;
const COMP_CACHE_SIZE: usize = 32;
static NULL_VALUE: TemplateValue = TemplateValue::Null;
#[inline(always)]
fn fmt_i64_buf(buf: &mut [u8; 21], v: i64) -> &str {
  std::str::from_utf8(cordis_integrity::ascii::fmt_i64(v, buf)).unwrap_or("")
}
#[inline(always)]
pub(crate) fn push_i64_str(out: &mut String, v: i64) {
  out.push_str(fmt_i64_buf(&mut [0u8; 21], v));
}
#[inline(always)]
pub(crate) fn check_not_cancelled(cancel: Option<&Arc<AtomicBool>>) -> Result<(), TemplateError> {
  if cancel.is_some_and(|f| f.load(AtomicOrdering::Acquire)) { Err(TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default())) } else { Ok(()) }
}
pub(crate) fn notify_ssr_err(opts: &RenderOptions, err: SsrError) -> TemplateError {
  (opts.notify_error(&err), TemplateError::Render(err.to_string())).1
}
#[inline(always)]
pub(crate) fn check_ready(cancel: Option<&Arc<AtomicBool>>, opts: &RenderOptions) -> Result<(), TemplateError> {
  check_not_cancelled(cancel)?;
  if opts.abort_signal.as_ref().is_some_and(AbortSignal::is_aborted) { Err(notify_ssr_err(opts, SsrError::Aborted)) } else { Ok(()) }
}
#[inline(always)]
pub(crate) fn check_max_output_with_opts(len: usize, opts: &RenderOptions) -> Result<(), TemplateError> {
  if let Some(max) = opts.max_output_bytes.filter(|&m| len > m) { Err(notify_ssr_err(opts, SsrError::Limit(format!("output exceeded max_output_bytes ({max})")))) } else { Ok(()) }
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
  abort: Option<AbortSignal>,
}
impl VmBudget {
  pub const fn new(limits: VmLimits) -> Self {
    Self { limits, fuel_remaining: limits.max_fuel, cancel_floor: 0, loop_iterations: 0, alloc_remaining: limits.max_allocations, depth: 0, cancel: None, abort: None }
  }
  pub fn with_cancel_flag(mut self, cancel: impl Into<Option<Arc<AtomicBool>>>) -> Self {
    (self.set_cancel_flag(cancel), self).1
  }
  pub fn set_cancel_flag(&mut self, cancel: impl Into<Option<Arc<AtomicBool>>>) {
    self.cancel = cancel.into();
    self.refresh_cancel_floor();
  }
  fn set_abort_signal(&mut self, abort: Option<AbortSignal>) {
    self.abort = abort;
    self.refresh_cancel_floor();
  }
  fn refresh_cancel_floor(&mut self) {
    self.cancel_floor =
      if self.cancel.is_some() || self.abort.is_some() { if self.fuel_remaining == self.limits.max_fuel { u64::MAX } else { self.fuel_remaining & !(FUEL_CANCEL_STRIDE - 1) } } else { 0 };
  }
  #[cold]
  #[inline(never)]
  fn charge_fuel_slow(&mut self, units: u64, sp: SourceSpan) -> Result<(), TemplateError> {
    self.check_cancelled(sp)?;
    let next = self.fuel_remaining.checked_sub(units).ok_or_else(|| vm_err(VmErrorKind::FuelExhausted { limit: self.limits.max_fuel }, sp))?;
    (self.fuel_remaining, self.cancel_floor) = (next, next & !(FUEL_CANCEL_STRIDE - 1));
    Ok(())
  }
  #[cold]
  #[inline(never)]
  fn alloc_exceeded(&mut self, sp: SourceSpan) -> Result<(), TemplateError> {
    (self.alloc_remaining = 0, Err(vm_err(VmErrorKind::AllocationLimitExceeded { limit: self.limits.max_allocations }, sp))).1
  }
  #[inline]
  pub fn charge_fuel(&mut self, units: u64, sp: SourceSpan) -> Result<(), TemplateError> {
    match self.fuel_remaining.checked_sub(units) {
      Some(next) if next >= self.cancel_floor && (units != 0 || self.cancel_floor != u64::MAX) => {
        let _: () = self.fuel_remaining = next;
        Ok(())
      }
      _ => self.charge_fuel_slow(units, sp),
    }
  }
  #[inline]
  pub fn charge_loop_iteration(&mut self, sp: SourceSpan) -> Result<(), TemplateError> {
    ((self.cancel.is_some() || self.abort.is_some()) && self.loop_iterations & 15 == 0).then(|| self.check_cancelled(sp)).transpose()?;
    self.loop_iterations = self.loop_iterations.saturating_add(1);
    (self.loop_iterations <= self.limits.max_loop_iterations).then_some(()).ok_or_else(|| vm_err(VmErrorKind::LoopLimitExceeded { limit: self.limits.max_loop_iterations }, sp))
  }
  #[inline]
  fn check_cancelled(&self, sp: SourceSpan) -> Result<(), TemplateError> {
    let cancelled = self.cancel.as_deref().is_some_and(|f| f.load(AtomicOrdering::Relaxed)) || self.abort.as_ref().is_some_and(AbortSignal::is_aborted);
    (!cancelled).then_some(()).ok_or_else(|| vm_err(VmErrorKind::Cancelled, sp))
  }
  #[inline]
  fn check_depth(&self, extra: usize, sp: SourceSpan) -> Result<(), TemplateError> {
    (self.depth.saturating_add(extra) <= self.limits.max_depth).then_some(()).ok_or_else(|| vm_err(VmErrorKind::DepthExceeded { limit: self.limits.max_depth }, sp))
  }
  #[inline]
  fn charge_alloc(&mut self, units: usize, sp: SourceSpan) -> Result<(), TemplateError> {
    match self.alloc_remaining.checked_sub(units) {
      Some(rem) => {
        let _: () = self.alloc_remaining = rem;
        Ok(())
      }
      None => self.alloc_exceeded(sp),
    }
  }
  #[inline(always)]
  fn charge_str_fuel_lazy(&mut self, len: usize, sp: impl FnOnce() -> SourceSpan) -> Result<(), TemplateError> {
    let units = len.div_ceil(STR_CMP_CHUNK) as u64;
    match self.fuel_remaining.checked_sub(units) {
      Some(next) if next >= self.cancel_floor && (units != 0 || self.cancel_floor != u64::MAX) => {
        let _: () = self.fuel_remaining = next;
        Ok(())
      }
      _ => self.charge_fuel_slow(units, sp()),
    }
  }
  fn charge_loop_batch(&mut self, max_count: usize, fuel: u64, alloc: usize, max_depth: usize, sp: SourceSpan) -> Result<usize, TemplateError> {
    let avail = self.limits.max_loop_iterations.saturating_sub(self.loop_iterations);
    if max_count == 0 || avail == 0 || self.depth.saturating_add(max_depth) > self.limits.max_depth || self.cancel_floor == u64::MAX {
      return Ok(0);
    }
    let mut k = max_count.min(avail);
    if self.cancel.is_some() || self.abort.is_some() {
      self.check_cancelled(sp)?;
      k = k.min(16);
    }
    k = self.fuel_remaining.saturating_sub(self.cancel_floor).checked_div(fuel).map_or(k, |c| k.min(usize::try_from(c).unwrap_or(usize::MAX)));
    k = self.alloc_remaining.checked_div(alloc).map_or(k, |c| k.min(c));
    (k > 0).then(|| {
      (self.loop_iterations, self.fuel_remaining, self.alloc_remaining) =
        (self.loop_iterations + k, self.fuel_remaining - fuel.saturating_mul(k as u64), self.alloc_remaining - alloc.saturating_mul(k))
    });
    Ok(k)
  }
  #[inline(always)]
  fn try_commit_batch(&mut self, fuel: u64, alloc: usize, max_depth: usize) -> bool {
    let ok =
      self.cancel_floor != u64::MAX && self.depth.saturating_add(max_depth) <= self.limits.max_depth && self.fuel_remaining.saturating_sub(self.cancel_floor) >= fuel && self.alloc_remaining >= alloc;
    ok.then(|| (self.fuel_remaining, self.alloc_remaining) = (self.fuel_remaining - fuel, self.alloc_remaining - alloc)).is_some()
  }
}
fn push_budgeted_str(out: &mut String, s: &str, budget: &mut VmBudget, sp: SourceSpan) -> Result<(), TemplateError> {
  budget.charge_alloc(s.len(), sp).map(|()| out.push_str(s))
}
fn push_budgeted_fmt(out: &mut String, budget: &mut VmBudget, sp: SourceSpan, f: impl FnOnce(&mut String)) -> Result<(), TemplateError> {
  let before = out.len();
  f(out);
  budget.charge_alloc(out.len() - before, sp).inspect_err(|_| out.truncate(before))
}
fn format_compound_value(root: &TemplateValue, budget: &mut VmBudget, sp: SourceSpan) -> Result<String, TemplateError> {
  let (mut out, mut stack) = (String::new(), vec![Ok((root, 0usize))]);
  let enter = |len: usize, d: usize, b: &mut VmBudget| -> Result<(), TemplateError> {
    b.check_depth(d + 1, sp)?;
    if (len as u64) > b.fuel_remaining { b.charge_fuel(len as u64, sp) } else { b.charge_alloc(if len > b.alloc_remaining { len } else { 1 }, sp) }
  };
  while let Some(item) = stack.pop() {
    budget.charge_fuel(1, sp)?;
    match item {
      Err(s) => push_budgeted_str(&mut out, s, budget, sp)?,
      Ok((v, d)) => match v {
        TemplateValue::Float(f) if f.is_finite() => push_budgeted_fmt(&mut out, budget, sp, |o| _ = write!(o, "{f}"))?,
        TemplateValue::Null | TemplateValue::Float(_) => push_budgeted_str(&mut out, "null", budget, sp)?,
        TemplateValue::Bool(b) => push_budgeted_str(&mut out, if *b { "true" } else { "false" }, budget, sp)?,
        TemplateValue::Int(n) => push_budgeted_fmt(&mut out, budget, sp, |o| push_i64_str(o, *n))?,
        TemplateValue::String(s) => push_budgeted_str(&mut out, s, budget, sp)?,
        TemplateValue::List(xs) => {
          enter(xs.len(), d, budget)?;
          out.push('[');
          stack.push(Err("]"));
          xs.iter().enumerate().rev().for_each(|(i, x)| _ = (stack.push(Ok((x, d + 1))), stack.extend((i > 0).then_some(Err(", ")))));
        }
        TemplateValue::Map(m) => {
          enter(m.len(), d, budget)?;
          out.push('{');
          stack.push(Err("}"));
          m.iter().enumerate().rev().for_each(|(i, (k, val))| _ = (stack.extend([Ok((val, d + 1)), Err(": "), Err(k)]), stack.extend((i > 0).then_some(Err(", ")))));
        }
      },
    }
  }
  Ok(out)
}
#[derive(Clone, Copy, Default)]
enum SlotVal<'a> {
  #[default]
  Empty,
  Ref(&'a TemplateValue),
  Int(i64),
}
impl<'a> SlotVal<'a> {
  #[inline(always)]
  fn to_fast(self) -> FastVal<'static, 'a> {
    match self {
      Self::Ref(v) => FastVal::from_local(v),
      Self::Int(n) => FastVal::Int(n),
      Self::Empty => FastVal::Null,
    }
  }
}
enum InlineSlots<T, const N: usize> {
  Empty,
  Inline([T; N], usize),
  Heap(Vec<T>),
}
impl<T, const N: usize> InlineSlots<T, N> {
  #[inline]
  fn new_with(len: usize, elem_bytes: usize, init: impl Fn() -> T, budget: &mut VmBudget, sp: SourceSpan) -> Result<Self, TemplateError> {
    match len {
      0 => Ok(Self::Empty),
      l if l <= N => Ok(Self::Inline(std::array::from_fn(|_| init()), l)),
      l => (budget.charge_alloc(l.saturating_mul(elem_bytes), sp)?, Ok(Self::Heap((0..l).map(|_| init()).collect()))).1,
    }
  }
  #[inline]
  fn as_slice(&self) -> &[T] {
    match self {
      Self::Empty => &[],
      Self::Inline(s, l) => &s[..*l],
      Self::Heap(v) => v,
    }
  }
  #[inline]
  fn as_mut_slice(&mut self) -> &mut [T] {
    match self {
      Self::Empty => &mut [],
      Self::Inline(s, l) => &mut s[..*l],
      Self::Heap(v) => v,
    }
  }
}
struct MappedProps<'a>(&'a ExecProgram, &'a [((u32, u32), FastPropArg)], &'a [Cow<'a, TemplateValue>], Option<&'a [u8]>, Option<&'a [u32]>);
#[derive(Clone, Copy)]
enum Props<'a> {
  Empty,
  Root(&'a HashMap<String, TemplateValue>),
  Single(&'a str, &'a TemplateValue),
  Slice(&'a [(&'a str, Cow<'a, TemplateValue>)], Option<&'a HashMap<&'a str, usize>>),
  Mapped(&'a MappedProps<'a>),
}
impl<'a> Props<'a> {
  #[inline]
  fn get(&self, name: &str) -> Option<&'a TemplateValue> {
    match self {
      Self::Empty => None,
      Self::Root(m) => m.get(name),
      Self::Single(k, v) => (*k == name).then_some(*v),
      Self::Slice(s, Some(idx)) => idx.get(name).and_then(|&i| s.get(i)).map(|(_, v)| v.as_ref()),
      Self::Slice(s, None) => s.iter().find(|&&(k, _)| k.len() == name.len() && k == name).map(|(_, v)| v.as_ref()),
      Self::Mapped(mp) => {
        if let Some(order) = mp.4 {
          order.binary_search_by(|&i| mp.0.pool_str(mp.1[i as usize].0).cmp(name)).ok().and_then(|pos| mp.2.get(order[pos] as usize).map(Cow::as_ref))
        } else {
          mp.1.iter().enumerate().find(|(_, (ks, _))| ks.1 as usize == name.len() && mp.0.pool_str(*ks) == name).and_then(|(i, _)| mp.2.get(i).map(Cow::as_ref))
        }
      }
    }
  }
  fn for_each_merged(&self, schema: Option<&'a PropSchema>, mut f: impl FnMut(&'a str, &'a TemplateValue) -> bool) {
    let stop = match self {
      Self::Empty => false,
      Self::Root(m) => m.iter().any(|(k, v)| f(k, v)),
      Self::Single(k, v) => f(k, v),
      Self::Slice(s, _) => s.iter().any(|(k, v)| f(k, v.as_ref())),
      Self::Mapped(mp) => mp.1.iter().zip(mp.2).any(|(&(ks, _), v)| f(mp.0.pool_str(ks), v.as_ref())),
    };
    if !stop && let Some(s) = schema {
      let _ = s.iter().filter_map(|(k, v)| v.as_ref().map(|d| (k, d))).any(|(k, d)| self.get(k).is_none() && f(k, d));
    }
  }
}
struct EvalEnv<'a, 'e> {
  props: Props<'a>,
  prop_schema: Option<&'a PropSchema>,
  slots: &'e [SlotVal<'e>],
}
impl<'a, 'e> EvalEnv<'a, 'e> {
  #[inline]
  fn get_prop(&self, name: &str) -> Option<&'a TemplateValue> {
    self.props.get(name).or_else(|| self.prop_schema.and_then(|s| s.get(name)?.as_ref()))
  }
  #[inline]
  fn get_prop_field(&self, prop_id: u32, prog: &ExecProgram, check_props_key: bool) -> (Option<&'a TemplateValue>, bool) {
    let mapped = |mp: &MappedProps<'a>| mp.3.map(|m| m.get(prop_id as usize).copied().filter(|&s| s != u8::MAX).and_then(|s| mp.2.get(s as usize).map(Cow::as_ref)));
    if check_props_key {
      match (self.props, self.prop_schema) {
        (Props::Empty, None) => return (None, false),
        (Props::Mapped(mp), None) if let Some(v) = mapped(mp) => return (v, false),
        (Props::Single(k, v), None) if k != "props" => return ((k == prog.prop_name(prop_id)).then_some(v), false),
        _ => {
          if let Some(pv) = self.get_prop("props") {
            return (Some(pv), true);
          }
        }
      }
    }
    let val = if let Props::Mapped(mp) = self.props
      && let Some(v) = mapped(mp)
    {
      v.or_else(|| self.prop_schema.and_then(|s| s.get(prog.prop_name(prop_id))?.as_ref()))
    } else {
      self.get_prop(prog.prop_name(prop_id))
    };
    (val, false)
  }
}
fn fill_slot_table<'s>(dst: &mut [SlotVal<'s>], src: &'s [Option<Cow<'_, TemplateValue>>]) {
  dst.iter_mut().zip(src).filter_map(|(d, s)| s.as_ref().map(|v| (d, v))).for_each(|(d, v)| *d = SlotVal::Ref(v.as_ref()));
}
#[inline(never)]
fn run_frontmatter<'a>(
  prog: &'a ExecProgram, fm_slots: u32, props: Props<'a>, prop_schema: Option<&'a PropSchema>, hosts: &HostRegistry, budget: &mut VmBudget,
) -> Result<InlineSlots<Option<Cow<'a, TemplateValue>>, 4>, TemplateError> {
  let (n, mut slots) = (fm_slots as usize, InlineSlots::new_with(fm_slots as usize, std::mem::size_of::<usize>(), || None, budget, SourceSpan::default())?);
  for &(slot, prog_idx, sp_idx) in &prog.fm_bindings {
    let (sp, mut vi, mut vh) = (prog.span(sp_idx), [SlotVal::Empty; 16], Vec::new());
    let view = if n <= 16 { &mut vi[..n] } else { (vh.resize(n, SlotVal::Empty), &mut vh).1 };
    fill_slot_table(view, slots.as_slice());
    let val = eval_expr_prog(prog, prog_idx, &EvalEnv { props, prop_schema, slots: view }, hosts, budget, sp, false)?.into_cow_cloned(budget, sp)?;
    if let Some(c) = slots.as_mut_slice().get_mut(slot as usize) {
      *c = Some(val);
    }
  }
  Ok(slots)
}
#[cold]
fn vm_err(kind: VmErrorKind, sp: SourceSpan) -> TemplateError {
  TemplateError::vm(kind, sp)
}
#[cold]
fn field_err(field: &str, ty: &str, sp: SourceSpan) -> TemplateError {
  vm_err(VmErrorKind::TypeMismatch(format!("cannot access `.{field}` on {ty}")), sp)
}
#[inline(always)]
fn tv_field<'a>(v: &'a TemplateValue, field: &str, prog: &ExecProgram, span: u32) -> Result<SlotVal<'a>, TemplateError> {
  match v {
    TemplateValue::Map(m) => Ok(m.get(field).map_or(SlotVal::Empty, SlotVal::Ref)),
    TemplateValue::Null => Ok(SlotVal::Empty),
    TemplateValue::List(xs) if field == "length" => Ok(SlotVal::Int(xs.len() as i64)),
    TemplateValue::String(s) if field == "length" => Ok(SlotVal::Int(s.len() as i64)),
    other => Err(field_err(field, other.type_name(), prog.span(span))),
  }
}
#[inline(always)]
fn eval_simple_ref<'p, 'e, const EXTRA_FUEL: u64, const CHARGE: bool>(
  budget: &mut VmBudget, target: SimpleRef, prog: &'p ExecProgram, env: &'e EvalEnv<'p, 'e>, slot_slice: &'e [SlotVal<'e>], span: u32,
) -> Result<SlotVal<'e>, TemplateError>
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
    SimpleRef::Local(slot) => Ok(slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty)),
    SimpleRef::LocalField(slot, field_span) => match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
      SlotVal::Ref(v) => tv_field(v, prog.pool_str(field_span), prog, span),
      SlotVal::Empty => Ok(SlotVal::Empty),
      SlotVal::Int(_) => Err(field_err(prog.pool_str(field_span), "int", prog.span(span))),
    },
    SimpleRef::PropField(prop_id, check_props_key) => match env.get_prop_field(prop_id, prog, check_props_key) {
      (Some(pv), true) => {
        if CHARGE {
          let sp = prog.span(span);
          budget.check_depth(1, sp)?;
          budget.charge_fuel(1, sp)?;
        }
        tv_field(pv, prog.prop_name(prop_id), prog, span)
      }
      (Some(v), false) => Ok(SlotVal::Ref(v)),
      (None, _) => Ok(SlotVal::Empty),
    },
  }
}
enum FastVal<'a, 'e> {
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
  fn from_borrowed(v: &'a TemplateValue) -> Self {
    Self::from_ref(v, Self::Borrowed)
  }
  #[inline]
  fn from_local(v: &'e TemplateValue) -> Self {
    Self::from_ref(v, Self::Local)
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
  fn as_tv(&self) -> Option<&TemplateValue> {
    match self {
      Self::Borrowed(v) => Some(v),
      Self::Local(v) => Some(v),
      Self::Owned(v) => Some(v),
      _ => None,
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
      _ => self.as_tv().is_some_and(TemplateValue::is_truthy),
    }
  }
  fn type_name(&self) -> &'static str {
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
    if let Self::Str(s) = self { Some(s) } else { self.as_tv().and_then(|v| if let TemplateValue::String(s) = v { Some(s.as_str()) } else { None }) }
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
  fn into_cow_cloned(self, budget: &mut VmBudget, sp: SourceSpan) -> Result<Cow<'a, TemplateValue>, TemplateError> {
    match self {
      Self::Local(v) => (budget.charge_alloc(v.alloc_weight_capped(budget.alloc_remaining), sp)?, Ok(Cow::Owned(v.clone()))).1,
      Self::Borrowed(v) => Ok(Cow::Borrowed(v)),
      Self::Owned(v) => Ok(Cow::Owned(*v)),
      Self::Str(s) => (budget.charge_alloc(s.len().max(1), sp)?, Ok(Cow::Owned(TemplateValue::String(s.to_owned())))).1,
      Self::Null => Ok(Cow::Borrowed(&NULL_VALUE)),
      scalar => Ok(Cow::Owned(scalar.scalar_tv())),
    }
  }
  #[inline]
  fn into_cow_budgeted(self, budget: &mut VmBudget, sp: SourceSpan) -> Result<Cow<'e, TemplateValue>, TemplateError>
  where
    'a: 'e,
  {
    if let Self::Local(v) = self { Ok(Cow::Borrowed(v)) } else { self.into_cow_cloned(budget, sp) }
  }
  fn into_owned_budgeted(self, budget: &mut VmBudget, sp: SourceSpan) -> Result<TemplateValue, TemplateError> {
    match self {
      Self::Owned(v) => Ok(*v),
      Self::Str(s) => (budget.charge_alloc(s.len().max(1), sp)?, Ok(TemplateValue::String(s.to_owned()))).1,
      other => match other.as_tv() {
        Some(v) => (budget.charge_alloc(v.alloc_weight_capped(budget.alloc_remaining), sp)?, Ok(v.clone())).1,
        None => (budget.charge_alloc(1, sp)?, Ok(other.scalar_tv())).1,
      },
    }
  }
  fn push_to_string_budgeted(&self, out: &mut String, budget: &mut VmBudget, sp: SourceSpan) -> Result<(), TemplateError> {
    match self.fmt_kind() {
      FmtVal::Null => Ok(()),
      FmtVal::Scalar(s) | FmtVal::Str(s) => push_budgeted_str(out, s, budget, sp),
      FmtVal::Int(n) => push_budgeted_fmt(out, budget, sp, |o| push_i64_str(o, n)),
      FmtVal::Float(f) => push_budgeted_fmt(out, budget, sp, |o| _ = write!(o, "{}", TemplateValue::Float(f))),
      FmtVal::Compound(v) => format_compound_value(v, budget, sp).map(|s| out.push_str(&s)),
    }
  }
  #[inline(always)]
  fn fmt_kind(&self) -> FmtVal<'_> {
    match self {
      Self::Null => FmtVal::Null,
      Self::Bool(b) => FmtVal::Scalar(if *b { "true" } else { "false" }),
      Self::Int(n) => FmtVal::Int(*n),
      Self::Float(f) => FmtVal::Float(*f),
      Self::Str(s) => FmtVal::Str(s),
      _ => match self.as_tv() {
        Some(TemplateValue::String(s)) => FmtVal::Str(s),
        Some(v @ (TemplateValue::List(_) | TemplateValue::Map(_))) => FmtVal::Compound(v),
        _ => FmtVal::Null,
      },
    }
  }
}
enum FmtVal<'a> {
  Null,
  Scalar(&'static str),
  Int(i64),
  Float(f64),
  Str(&'a str),
  Compound(&'a TemplateValue),
}
fn fast_field<'a, 'e>(val: FastVal<'a, 'e>, field: &str, sp: SourceSpan) -> Result<FastVal<'a, 'e>, TemplateError> {
  match val {
    FastVal::Borrowed(TemplateValue::Map(m)) => Ok(m.get(field).map_or(FastVal::Null, FastVal::from_borrowed)),
    FastVal::Local(TemplateValue::Map(m)) => Ok(m.get(field).map_or(FastVal::Null, FastVal::from_local)),
    FastVal::Null => Ok(FastVal::Null),
    FastVal::Owned(mut b) if matches!(b.as_ref(), TemplateValue::Map(_)) => {
      Ok(if let TemplateValue::Map(m) = b.as_mut() { m.remove(field).map_or(FastVal::Null, FastVal::from_owned) } else { FastVal::Null })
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
      let FastVal::Int(i) = idx else { return Err(vm_err(VmErrorKind::TypeMismatch(format!("cannot index list with {}", idx.type_name())), sp)) };
      let u = usize::try_from(*i).ok();
      Ok(match val {
        FastVal::Borrowed(TemplateValue::List(xs)) => u.and_then(|j| xs.get(j)).map_or(FastVal::Null, FastVal::from_borrowed),
        FastVal::Local(TemplateValue::List(xs)) => u.and_then(|j| xs.get(j)).map_or(FastVal::Null, FastVal::from_local),
        FastVal::Owned(mut b) => {
          if let TemplateValue::List(xs) = b.as_mut() {
            u.filter(|&j| j < xs.len()).map_or(FastVal::Null, |j| FastVal::from_owned(xs.swap_remove(j)))
          } else {
            FastVal::Null
          }
        }
        _ => FastVal::Null,
      })
    }
    _ if matches!(val.as_tv(), Some(TemplateValue::Map(_))) => {
      fast_field(val, idx.as_str().ok_or_else(|| vm_err(VmErrorKind::TypeMismatch(format!("cannot index map with {}", idx.type_name())), sp))?, sp)
    }
    o => Err(vm_err(VmErrorKind::TypeMismatch(format!("cannot index {}", o.type_name())), sp)),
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
    _ => l.as_tv().zip(r.as_tv()).map_or(Ok(false), |(a, b)| eval_value_eq(a, b, budget, sp)),
  }
}
#[inline(always)]
fn stack_push<'a, 'e>(stack: &mut [FastVal<'a, 'e>], top: &mut usize, val: FastVal<'a, 'e>, sp: SourceSpan) -> Result<(), TemplateError> {
  let Some(slot) = stack.get_mut(*top) else { return Err(vm_err(VmErrorKind::DepthExceeded { limit: stack.len().min(MAX_EXPR_STACK) }, sp)) };
  (*slot = val, *top += 1, Ok(())).2
}
#[inline(always)]
fn stack_top_mut<'a, 'e, 's>(stack: &'s mut [FastVal<'a, 'e>], top: usize, sp: SourceSpan) -> Result<&'s mut FastVal<'a, 'e>, TemplateError> {
  let lim = stack.len().min(MAX_EXPR_STACK);
  top.checked_sub(1).and_then(|i| stack.get_mut(i)).ok_or_else(|| vm_err(VmErrorKind::DepthExceeded { limit: lim }, sp))
}
#[inline(always)]
fn stack_pop<'a, 'e>(stack: &mut [FastVal<'a, 'e>], top: &mut usize, sp: SourceSpan) -> Result<FastVal<'a, 'e>, TemplateError> {
  let slot = stack_top_mut(stack, *top, sp)?;
  (*top -= 1, Ok(std::mem::replace(slot, FastVal::Null))).1
}
#[inline(always)]
fn map_top<'a, 'e>(stack: &mut [FastVal<'a, 'e>], top: usize, sp: SourceSpan, f: impl FnOnce(FastVal<'a, 'e>) -> Result<FastVal<'a, 'e>, TemplateError>) -> Result<(), TemplateError> {
  let slot = stack_top_mut(stack, top, sp)?;
  let val = std::mem::replace(slot, FastVal::Null);
  (*slot = f(val)?, Ok(())).1
}
#[inline(always)]
fn stack_pop_slice<'a, 'e, 's>(stack: &'s mut [FastVal<'a, 'e>], top: &mut usize, n: usize, sp: SourceSpan) -> Result<&'s mut [FastVal<'a, 'e>], TemplateError> {
  let (lim, end) = (stack.len().min(MAX_EXPR_STACK), *top);
  let base = end.checked_sub(n).ok_or_else(|| vm_err(VmErrorKind::DepthExceeded { limit: lim }, sp))?;
  (*top = base, stack.get_mut(base..end).ok_or_else(|| vm_err(VmErrorKind::DepthExceeded { limit: lim }, sp))).1
}
fn drain_owned(slice: &mut [FastVal<'_, '_>], budget: &mut VmBudget, sp: SourceSpan) -> Result<Vec<TemplateValue>, TemplateError> {
  slice.iter_mut().map(|x| std::mem::replace(x, FastVal::Null).into_owned_budgeted(budget, sp)).collect()
}
fn eval_expr_prog<'a, 'e>(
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
  match max_stack as usize {
    0..=4 => eval_expr_prog_with_stack(&mut [const { FastVal::Null }; 4], prog, instrs, env, hosts, budget, sp),
    5..=16 => eval_expr_prog_with_stack(&mut [const { FastVal::Null }; 16], prog, instrs, env, hosts, budget, sp),
    n if n <= MAX_EXPR_STACK => (budget.charge_alloc(n, sp)?, eval_expr_prog_with_stack(&mut (0..n).map(|_| FastVal::Null).collect::<Vec<_>>(), prog, instrs, env, hosts, budget, sp)).1,
    _ => Err(vm_err(VmErrorKind::DepthExceeded { limit: MAX_EXPR_STACK }, sp)),
  }
}
fn eval_expr_prog_with_stack<'a, 'e>(
  stack: &mut [FastVal<'a, 'e>], prog: &'a ExecProgram, instrs: &[ExprInstr], env: &'e EvalEnv<'a, 'e>, hosts: &HostRegistry, budget: &mut VmBudget, sp: SourceSpan,
) -> Result<FastVal<'a, 'e>, TemplateError>
where
  'a: 'e,
{
  let (mut top, mut pc, slot_slice) = (0usize, 0usize, env.slots);
  while let Some(&instr) = instrs.get(pc) {
    match instr {
      ExprInstr::PushInt(n) => stack_push(stack, &mut top, FastVal::Int(n), sp)?,
      ExprInstr::PushFloat(f) => stack_push(stack, &mut top, FastVal::Float(f), sp)?,
      ExprInstr::PushBool(b) => stack_push(stack, &mut top, FastVal::Bool(b), sp)?,
      ExprInstr::PushNull => stack_push(stack, &mut top, FastVal::Null, sp)?,
      ExprInstr::PushStr(s) => stack_push(stack, &mut top, FastVal::Str(prog.pool_str(s)), sp)?,
      ExprInstr::PushConst(idx) => stack_push(stack, &mut top, FastVal::from_borrowed(prog.const_val(idx)), sp)?,
      ExprInstr::LoadLocal(slot) => stack_push(stack, &mut top, slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty).to_fast(), sp)?,
      ExprInstr::LoadLocalField(slot, fspan) => {
        let v = match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
          SlotVal::Ref(TemplateValue::Map(m)) => m.get(prog.pool_str(fspan)).map_or(FastVal::Null, FastVal::from_local),
          SlotVal::Empty | SlotVal::Ref(TemplateValue::Null) => FastVal::Null,
          other => fast_field(other.to_fast(), prog.pool_str(fspan), sp)?,
        };
        stack_push(stack, &mut top, v, sp)?;
      }
      ExprInstr::LoadPropsMap => {
        let v = if let Some(v) = env.get_prop("props") {
          FastVal::from_borrowed(v)
        } else {
          let (mut total, limit, mut merged) = (1usize, budget.alloc_remaining, BTreeMap::new());
          env.props.for_each_merged(env.prop_schema, |k, v| {
            total = total.saturating_add(k.len().max(1)).saturating_add(v.alloc_weight_capped(limit.saturating_sub(total)));
            total > limit
          });
          budget.charge_alloc(total, sp)?;
          env.props.for_each_merged(env.prop_schema, |k, v| (merged.insert(k.to_owned(), v.clone()), false).1);
          FastVal::Owned(Box::new(TemplateValue::Map(merged)))
        };
        stack_push(stack, &mut top, v, sp)?;
      }
      ExprInstr::LoadPropField(prop_id, check_props_key) => {
        let v = match env.get_prop_field(prop_id, prog, check_props_key) {
          (Some(pv), true) => ((budget.check_depth(1, sp)?, budget.charge_fuel(1, sp)?), fast_field(FastVal::from_borrowed(pv), prog.prop_name(prop_id), sp)?).1,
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
          Ok(((budget.check_depth(1, sp)?, budget.charge_fuel(1, sp)?), fast_index(FastVal::from_borrowed(pv), &idx, sp)?).1)
        } else {
          let k = idx.as_str().ok_or_else(|| vm_err(VmErrorKind::TypeMismatch(format!("cannot index map with {}", idx.type_name())), sp))?;
          Ok(env.get_prop(k).map_or(FastVal::Null, FastVal::from_borrowed))
        }
      })?,
      ExprInstr::Not => map_top(stack, top, sp, |v| Ok(FastVal::Bool(!v.is_truthy())))?,
      ExprInstr::Neg => map_top(stack, top, sp, |v| match v {
        FastVal::Int(n) => Ok(FastVal::Int(n.checked_neg().ok_or_else(|| vm_err(VmErrorKind::ArithmeticError("integer negation overflow".into()), sp))?)),
        FastVal::Float(f) => Ok(FastVal::Float(-f)),
        o => Err(vm_err(VmErrorKind::TypeMismatch(format!("cannot negate {}", o.type_name())), sp)),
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
        *slot = if let FastVal::Int(a) = *slot { eval_int_binop(op, a, b, sp)? } else { eval_bin_slow(op, std::mem::replace(slot, FastVal::Null), FastVal::Int(b), budget, sp)? };
      }
      ExprInstr::JumpIfFalse(target) => {
        let cond = if top > 0
          && let FastVal::Bool(b) = stack[top - 1]
        {
          (top -= 1, b).1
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
        if (if let FastVal::Bool(b) = *slot { b } else { slot.is_truthy() }) == is_or {
          pc = target as usize;
          continue;
        }
        (*slot, top) = (FastVal::Null, top - 1);
      }
      ExprInstr::Jump(target) => {
        pc = target as usize;
        continue;
      }
      ExprInstr::BranchGuard(fuel, max_depth) => _ = (budget.check_depth(max_depth as usize, sp)?, budget.charge_fuel(u64::from(fuel), sp)?),
      ExprInstr::CheckHost(nspan) => {
        let name = (budget.check_cancelled(sp)?, prog.pool_str(nspan)).1;
        hosts.contains_key(name).then_some(()).ok_or_else(|| vm_err(VmErrorKind::UnknownHostFunction(name.to_owned()), sp))?;
      }
      ExprInstr::Call(nspan, argc) => {
        let (name, n) = (prog.pool_str(nspan), argc as usize);
        let (entry, args_slice) = (hosts.get(name).ok_or_else(|| vm_err(VmErrorKind::UnknownHostFunction(name.to_owned()), sp))?, stack_pop_slice(stack, &mut top, n, sp)?);
        let out = match entry {
          HostEntry::Slice(func) if n == 0 => func(&[]),
          HostEntry::Slice(func) if n == 1 => func(std::slice::from_ref(std::mem::replace(&mut args_slice[0], FastVal::Null).into_cow_budgeted(budget, sp)?.as_ref())),
          HostEntry::Slice(func) => (budget.charge_alloc(n, sp)?, func(&drain_owned(args_slice, budget, sp)?)).1,
          HostEntry::Ref(func) if n == 0 => func(&[]),
          HostEntry::Ref(func) if n <= 8 => {
            let mut vals = [const { Cow::Borrowed(&NULL_VALUE) }; 8];
            for (dst, item) in vals.iter_mut().zip(args_slice) {
              *dst = std::mem::replace(item, FastVal::Null).into_cow_budgeted(budget, sp)?;
            }
            let refs: [&TemplateValue; 8] = std::array::from_fn(|i| vals[i].as_ref());
            func(&refs[..n])
          }
          HostEntry::Ref(func) => {
            let vals = (budget.charge_alloc(n, sp)?, args_slice.iter_mut().map(|item| std::mem::replace(item, FastVal::Null).into_cow_budgeted(budget, sp)).collect::<Result<Vec<_>, _>>()?).1;
            func(&vals.iter().map(Cow::as_ref).collect::<Vec<_>>())
          }
          HostEntry::Postcard { func, max_payload_bytes } => {
            let owned = if n == 0 { Vec::new() } else { (budget.charge_alloc(n, sp)?, drain_owned(args_slice, budget, sp)?).1 };
            call_postcard_host(func, &owned, *max_payload_bytes)
          }
        }
        .map_err(|m| vm_err(VmErrorKind::HostCallFailed(m), sp))?;
        budget.check_cancelled(sp)?;
        budget.charge_alloc(out.alloc_weight_capped(budget.alloc_remaining), sp)?;
        stack_push(stack, &mut top, FastVal::from_owned(out), sp)?;
      }
      ExprInstr::MakeList(count) => {
        let items = (budget.charge_alloc((count as usize).max(1), sp)?, stack_pop_slice(stack, &mut top, count as usize, sp)?).1;
        let out = drain_owned(items, budget, sp)?;
        stack_push(stack, &mut top, FastVal::Owned(Box::new(TemplateValue::List(out))), sp)?;
      }
      ExprInstr::OobErr(id) => return Err(TemplateError::Codec(format!("expression index {id} out of bounds"))),
      ExprInstr::StackOverflowErr => return Err(vm_err(VmErrorKind::DepthExceeded { limit: MAX_EXPR_STACK }, sp)),
    }
    pc += 1;
  }
  Ok(stack.first_mut().map_or(FastVal::Null, |slot| std::mem::replace(slot, FastVal::Null)))
}
#[inline(always)]
fn eval_int_binop<'a, 'e>(op: BinOp, a: i64, b: i64, sp: SourceSpan) -> Result<FastVal<'a, 'e>, TemplateError> {
  let ae = |m: &str| vm_err(VmErrorKind::ArithmeticError(m.into()), sp);
  Ok(match op {
    BinOp::Add => FastVal::Int(a.checked_add(b).ok_or_else(|| ae("integer addition overflow"))?),
    BinOp::Sub => FastVal::Int(a.checked_sub(b).ok_or_else(|| ae("integer subtraction overflow"))?),
    BinOp::Mul => FastVal::Int(a.checked_mul(b).ok_or_else(|| ae("integer multiplication overflow"))?),
    BinOp::Div if b == 0 => return Err(ae("division by zero")),
    BinOp::Div => FastVal::Int(a.checked_div(b).ok_or_else(|| ae("integer division overflow"))?),
    BinOp::Mod if b == 0 => return Err(ae("modulo by zero")),
    BinOp::Mod => FastVal::Int(a.checked_rem(b).ok_or_else(|| ae("integer modulo overflow"))?),
    BinOp::Lt => FastVal::Bool(a < b),
    BinOp::Le => FastVal::Bool(a <= b),
    BinOp::Gt => FastVal::Bool(a > b),
    BinOp::Ge => FastVal::Bool(a >= b),
    BinOp::Eq => FastVal::Bool(a == b),
    BinOp::Ne => FastVal::Bool(a != b),
    BinOp::Or | BinOp::And => return Err(vm_err(VmErrorKind::TypeMismatch("invalid integer operator".into()), sp)),
  })
}
#[cold]
fn eval_bin_slow<'a, 'e>(op: BinOp, mut l: FastVal<'a, 'e>, r: FastVal<'a, 'e>, budget: &mut VmBudget, sp: SourceSpan) -> Result<FastVal<'a, 'e>, TemplateError> {
  Ok(match op {
    BinOp::Eq | BinOp::Ne => FastVal::Bool(fast_eq(&l, &r, budget, sp)? ^ (op == BinOp::Ne)),
    BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
      let ord = match (&l, &r) {
        (FastVal::Int(x), FastVal::Float(y)) => cmp_i64_f64(*x, *y),
        (FastVal::Float(x), FastVal::Int(y)) => cmp_i64_f64(*y, *x).map(Ordering::reverse),
        (FastVal::Float(x), FastVal::Float(y)) => x.partial_cmp(y),
        _ => match (l.as_str(), r.as_str()) {
          (Some(x), Some(y)) => Some(eval_str_cmp(x, y, budget, sp)?),
          _ => return Err(vm_err(VmErrorKind::TypeMismatch(format!("cannot compare {} and {}", l.type_name(), r.type_name())), sp)),
        },
      };
      FastVal::Bool(ord.is_some_and(|o| {
        matches!((op, o), (BinOp::Lt, Ordering::Less) | (BinOp::Le, Ordering::Less | Ordering::Equal) | (BinOp::Gt, Ordering::Greater) | (BinOp::Ge, Ordering::Greater | Ordering::Equal))
      }))
    }
    BinOp::Add if l.as_str().is_some() || r.as_str().is_some() => {
      let min_len = l.as_str().map_or(0, str::len).saturating_add(r.as_str().map_or(0, str::len));
      if min_len > budget.alloc_remaining {
        budget.charge_alloc(min_len, sp)?;
      }
      let mut s = if let FastVal::Owned(ref mut b) = l
        && let TemplateValue::String(a) = b.as_mut()
      {
        (budget.charge_alloc(a.len(), sp)?, core::mem::take(a)).1
      } else {
        let cap = l.as_str().map_or(16, str::len).saturating_add(r.as_str().map_or(16, str::len)).min(budget.alloc_remaining);
        let mut buf = String::with_capacity(cap);
        (l.push_to_string_budgeted(&mut buf, budget, sp)?, buf).1
      };
      (r.push_to_string_budgeted(&mut s, budget, sp)?, FastVal::Owned(Box::new(TemplateValue::String(s)))).1
    }
    BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod => {
      let as_f64 = |v: &FastVal<'_, '_>| match *v {
        FastVal::Int(n) => Some(n as f64),
        FastVal::Float(f) => Some(f),
        _ => None,
      };
      let Some((x, y)) = as_f64(&l).zip(as_f64(&r)) else {
        let verb = [("add", BinOp::Add), ("subtract", BinOp::Sub), ("multiply", BinOp::Mul), ("divide", BinOp::Div)].iter().find_map(|&(s, k)| (k == op).then_some(s)).unwrap_or("compute modulo of");
        return Err(vm_err(VmErrorKind::TypeMismatch(format!("cannot {verb} {} and {}", l.type_name(), r.type_name())), sp));
      };
      FastVal::Float(match op {
        BinOp::Add => x + y,
        BinOp::Sub => x - y,
        BinOp::Mul => x * y,
        BinOp::Div | BinOp::Mod if y == 0.0 => return Err(vm_err(VmErrorKind::ArithmeticError(if op == BinOp::Div { "division by zero" } else { "modulo by zero" }.into()), sp)),
        BinOp::Div => x / y,
        _ => x % y,
      })
    }
    BinOp::Or | BinOp::And => return Err(vm_err(VmErrorKind::TypeMismatch("invalid binary operator".into()), sp)),
  })
}
fn eval_str_cmp(a: &str, b: &str, budget: &mut VmBudget, sp: SourceSpan) -> Result<Ordering, TemplateError> {
  let (ab, bb, mut off) = (a.as_bytes(), b.as_bytes(), 0usize);
  let min_len = ab.len().min(bb.len());
  while off < min_len {
    (off & 4095 == 0).then(|| budget.check_cancelled(sp)).transpose()?;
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
    let charge = |n: usize, b: &mut VmBudget| b.check_depth(depth.saturating_sub(b.depth) + 1, sp).and_then(|()| b.charge_fuel(n as u64, sp));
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
fn call_postcard_host(func: &crate::ir::HostPostcardFn, args: &[TemplateValue], max_payload_bytes: usize) -> Result<TemplateValue, String> {
  use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_DEPTH, decode_postcard_with_limits, encode_postcard_bounded};
  let encoded = encode_postcard_bounded(args, max_payload_bytes).map_err(|e| e.to_string())?;
  let resp = func(&encoded)?;
  decode_postcard_with_limits::<TemplateValue>(&resp, max_payload_bytes, DEFAULT_MAX_POSTCARD_DEPTH).map_err(|e| e.to_string())
}
fn encode_slot_props(env: &EvalEnv<'_, '_>, budget: &mut VmBudget) -> Result<Arc<[u8]>, TemplateError> {
  let mut props = BTreeMap::new();
  env.props.for_each_merged(env.prop_schema, |k, v| {
    props.insert(k, v);
    false
  });
  if props.is_empty() {
    return Ok(Arc::from([]));
  }
  let bytes = cordis_integrity::codec::encode_postcard_bounded(&props, cordis_integrity::codec::DEFAULT_MAX_POSTCARD_BYTES).map_err(|e| TemplateError::Codec(e.to_string()))?;
  budget.charge_alloc(bytes.len(), SourceSpan::default())?;
  Ok(Arc::from(bytes))
}
#[derive(Clone)]
pub(crate) enum PendingSource {
  AsyncSlot(AsyncSlotProducer),
  Resolver(TemplateSlotResolverService, Arc<str>, Arc<[u8]>),
}
#[derive(Clone)]
pub(crate) enum Seg {
  Ready(String),
  Pending(Option<Arc<SegBuf>>, PendingSource),
}
impl Seg {
  pub fn as_str(&self) -> Option<&str> {
    if let Self::Ready(s) = self { Some(s) } else { None }
  }
}
#[derive(Clone, Default)]
pub(crate) struct SegBuf {
  pub buf: String,
  pub segs: Vec<Seg>,
}
impl SegBuf {
  pub fn is_empty(&self) -> bool {
    self.segs.is_empty() && self.buf.is_empty()
  }
  fn approx_len(&self) -> usize {
    self.segs.iter().fold(self.buf.len(), |a, s| match s {
      Seg::Ready(t) => a.saturating_add(t.len()),
      Seg::Pending(fb, _) => a.saturating_add(1).saturating_add(fb.as_deref().map_or(0, Self::approx_len)),
    })
  }
  pub fn push_loading_text(&self, out: &mut String) {
    self.segs.iter().for_each(|s| match s {
      Seg::Ready(t) => out.push_str(t),
      Seg::Pending(Some(fb), _) => fb.push_loading_text(out),
      Seg::Pending(None, _) => {}
    });
    out.push_str(&self.buf);
  }
  fn push_pending(&mut self, budget: &mut VmBudget, allow_async: bool, fb: Option<Arc<Self>>, source: PendingSource) -> Result<(), TemplateError> {
    allow_async.then_some(()).ok_or_else(|| TemplateError::Render("template contains async slots; use render_to_string_async or render_stream".into()))?;
    budget.charge_alloc(1usize.saturating_add(fb.as_deref().map_or(0, Self::approx_len)), SourceSpan::default())?;
    ((!self.buf.is_empty()).then(|| self.segs.push(Seg::Ready(std::mem::take(&mut self.buf)))), self.segs.push(Seg::Pending(fb, source)), Ok(())).2
  }
  fn append_from(&mut self, src: &Self, budget: &mut VmBudget, allow_async: bool) -> Result<(), TemplateError> {
    for seg in &src.segs {
      match seg {
        Seg::Ready(s) if !s.is_empty() => (budget.charge_alloc(s.len(), SourceSpan::default())?, self.buf.push_str(s)).1,
        Seg::Pending(fb, p) => self.push_pending(budget, allow_async, fb.clone(), p.clone())?,
        Seg::Ready(_) => {}
      }
    }
    (!src.buf.is_empty()).then(|| budget.charge_alloc(src.buf.len(), SourceSpan::default()).map(|()| self.buf.push_str(&src.buf))).transpose().map(|_| ())
  }
}
#[cold]
#[inline(never)]
fn write_escaped_slow(
  affix: (&str, &str), s: &str, precharged: usize, budget: &mut VmBudget, prog_span: (&ExecProgram, u32), buf: &mut String, escape_fn: fn(&str, &mut String),
) -> Result<(), TemplateError> {
  let ((prefix, suffix), (prog, span)) = (affix, prog_span);
  let (sp, min_len) = (prog.span(span), prefix.len().saturating_add(s.len()).saturating_add(suffix.len()));
  if min_len > precharged && min_len - precharged > budget.alloc_remaining {
    return budget.charge_alloc(min_len - precharged, sp);
  }
  let before = buf.len();
  buf.push_str(prefix);
  escape_fn(s, buf);
  buf.push_str(suffix);
  let need = buf.len() - before;
  if need > precharged { budget.charge_alloc(need - precharged, sp).inspect_err(|_| buf.truncate(before)) } else { Ok(()) }
}
#[inline(always)]
fn write_optimistic_charged(
  max_out: usize, precharged: usize, budget: &mut VmBudget, buf: &mut String, fast: impl FnOnce(&mut String), slow: impl FnOnce(&mut VmBudget, &mut String) -> Result<(), TemplateError>,
) -> Result<(), TemplateError> {
  if max_out <= budget.alloc_remaining.saturating_add(precharged) {
    let before = buf.len();
    fast(buf);
    budget.alloc_remaining = budget.alloc_remaining.saturating_sub((buf.len() - before).saturating_sub(precharged));
    Ok(())
  } else {
    slow(budget, buf)
  }
}
#[inline(always)]
fn write_escaped_fast<const ATTR: bool, const QUOTE: bool>(s: &str, precharged: usize, budget: &mut VmBudget, prog: &ExecProgram, span: u32, buf: &mut String) -> Result<(), TemplateError> {
  if !QUOTE && s.is_empty() {
    return Ok(());
  }
  let q = if QUOTE { "\"" } else { "" };
  let esc = if ATTR { write_escaped_attr } else { write_escaped_text };
  write_optimistic_charged(
    s.len().saturating_mul(6).saturating_add(usize::from(QUOTE) * 2),
    precharged,
    budget,
    buf,
    |buf| {
      if QUOTE {
        buf.push('"');
      }
      esc(s, buf);
      if QUOTE {
        buf.push('"');
      }
    },
    |budget, buf| write_escaped_slow((q, q), s, precharged, budget, (prog, span), buf, esc),
  )
}
#[cold]
#[inline(never)]
fn write_sanitized_slow(s: &str, kind: SanitizedAttrKind, precharged: usize, budget: &mut VmBudget, prog: &ExecProgram, span: u32, buf: &mut String) -> Result<(), TemplateError> {
  let (before, mut credit) = (buf.len(), precharged);
  kind
    .visit(s, &mut |seg| {
      let seg_start = buf.len();
      write_escaped_slow(("", ""), seg, credit, budget, (prog, span), buf, write_escaped_attr)?;
      credit = credit.saturating_sub(buf.len() - seg_start);
      Ok(())
    })
    .inspect_err(|_| buf.truncate(before))
}
#[inline(always)]
fn write_sanitized_charged(s: &str, kind: SanitizedAttrKind, precharged: usize, budget: &mut VmBudget, prog: &ExecProgram, span: u32, buf: &mut String) -> Result<(), TemplateError> {
  if s.is_empty() {
    return Ok(());
  }
  budget.charge_str_fuel_lazy(s.len(), || prog.span(span))?;
  if kind == SanitizedAttrKind::Url && (s.starts_with("https://") || s.starts_with("http://")) && !s.as_bytes().last().is_some_and(u8::is_ascii_whitespace) {
    return write_escaped_fast::<true, false>(s, precharged, budget, prog, span, buf);
  }
  write_optimistic_charged(s.len().saturating_mul(6), precharged, budget, buf, |buf| kind.write_escaped(s, buf), |budget, buf| write_sanitized_slow(s, kind, precharged, budget, prog, span, buf))
}
#[inline]
fn write_str_ctx(s: &str, budget: &mut VmBudget, prog: &ExecProgram, span: u32, buf: &mut String, ctx: Option<EscapeContext>, precharged: usize) -> Result<(), TemplateError> {
  match ctx {
    Some(EscapeContext::Text) => write_escaped_fast::<false, false>(s, precharged, budget, prog, span, buf),
    Some(EscapeContext::AttrQuoted) => write_escaped_fast::<true, false>(s, precharged, budget, prog, span, buf),
    Some(EscapeContext::AttrUnquoted) => write_escaped_fast::<true, true>(s, precharged, budget, prog, span, buf),
    Some(c) => SanitizedAttrKind::from_escape_context(c).map_or(Ok(()), |k| write_sanitized_charged(s, k, precharged, budget, prog, span, buf)),
    None if !s.is_empty() => {
      if s.len() > precharged {
        budget.charge_alloc(s.len() - precharged, prog.span(span))?;
      }
      (buf.push_str(s), Ok(())).1
    }
    None => Ok(()),
  }
}
#[inline(always)]
fn write_raw_charged(s: &str, quote: bool, budget: &mut VmBudget, prog: &ExecProgram, span: u32, buf: &mut String) -> Result<(), TemplateError> {
  let need = s.len() + usize::from(quote) * 2;
  if need > budget.alloc_remaining {
    return budget.alloc_exceeded(prog.span(span));
  }
  budget.alloc_remaining -= need;
  if quote {
    buf.push('"');
  }
  buf.push_str(s);
  if quote {
    buf.push('"');
  }
  Ok(())
}
#[inline(always)]
fn write_null(budget: &mut VmBudget, prog: &ExecProgram, span: u32, buf: &mut String, ctx: Option<EscapeContext>) -> Result<(), TemplateError> {
  if ctx == Some(EscapeContext::AttrUnquoted) { write_raw_charged("\"\"", false, budget, prog, span, buf) } else { Ok(()) }
}
#[inline(always)]
fn push_i64_batched(n: i64, budget: &mut VmBudget, prog: &ExecProgram, span: u32, buf: &mut String) -> Result<(), TemplateError> {
  let mut num = [0u8; 21];
  let s = fmt_i64_buf(&mut num, n);
  if s.len() <= budget.alloc_remaining {
    budget.alloc_remaining -= s.len();
    buf.push_str(s);
    Ok(())
  } else {
    budget.alloc_exceeded(prog.span(span))
  }
}
#[inline(always)]
fn write_i64(n: i64, budget: &mut VmBudget, prog: &ExecProgram, span: u32, buf: &mut String, ctx: Option<EscapeContext>) -> Result<(), TemplateError> {
  if ctx == Some(EscapeContext::AttrUnquoted) { write_raw_charged(fmt_i64_buf(&mut [0u8; 21], n), true, budget, prog, span, buf) } else { push_i64_batched(n, budget, prog, span, buf) }
}
#[inline]
#[allow(clippy::too_many_arguments)]
fn write_guarded_str(pq: &str, quote: char, s: &str, precharged: usize, budget: &mut VmBudget, prog: &ExecProgram, span: u32, buf: &mut String) -> Result<(), TemplateError> {
  budget.charge_str_fuel_lazy(s.len(), || prog.span(span))?;
  if is_blocked_fragment_id(s) {
    return Ok(());
  }
  let mut qb = [0u8; 4];
  let q = if quote == '"' { "\"" } else { quote.encode_utf8(&mut qb) };
  write_optimistic_charged(
    pq.len().saturating_add(q.len()).saturating_add(s.len().saturating_mul(6)),
    precharged,
    budget,
    buf,
    |buf| {
      buf.push_str(pq);
      write_escaped_attr(s, buf);
      buf.push_str(q);
    },
    |budget, buf| write_escaped_slow((pq, q), s, precharged, budget, (prog, span), buf, write_escaped_attr),
  )
}
#[cold]
#[inline(never)]
fn write_val_slow(w: Option<EscapeContext>, v: &TemplateValue, budget: &mut VmBudget, prog: &ExecProgram, span: u32, buf: &mut String) -> Result<(), TemplateError> {
  let (s, pre) = if matches!(v, TemplateValue::Float(_)) {
    (format!("{v}"), 0)
  } else {
    let s = format_compound_value(v, budget, prog.span(span))?;
    let l = s.len();
    (s, l)
  };
  write_str_ctx(&s, budget, prog, span, buf, w, pre)
}
#[inline(always)]
fn write_val(w: Option<EscapeContext>, v: &TemplateValue, budget: &mut VmBudget, prog: &ExecProgram, span: u32, buf: &mut String) -> Result<(), TemplateError> {
  write_fast_val(w, &FastVal::from_local(v), budget, prog, span, buf)
}
#[inline]
fn write_fast_val(w: Option<EscapeContext>, v: &FastVal<'_, '_>, budget: &mut VmBudget, prog: &ExecProgram, span: u32, buf: &mut String) -> Result<(), TemplateError> {
  match v.fmt_kind() {
    FmtVal::Null => write_null(budget, prog, span, buf, w),
    FmtVal::Scalar(s) => write_raw_charged(s, w == Some(EscapeContext::AttrUnquoted), budget, prog, span, buf),
    FmtVal::Int(n) => write_i64(n, budget, prog, span, buf, w),
    FmtVal::Float(f) => write_val_slow(w, &TemplateValue::Float(f), budget, prog, span, buf),
    FmtVal::Str(s) => write_str_ctx(s, budget, prog, span, buf, w, 0),
    FmtVal::Compound(other) => write_val_slow(w, other, budget, prog, span, buf),
  }
}
#[inline]
fn write_guarded_simple(pq: &str, quote: char, v: SlotVal<'_>, budget: &mut VmBudget, prog: &ExecProgram, span: u32, buf: &mut String) -> Result<(), TemplateError> {
  let (sp, mut num) = (prog.span(span), [0u8; 21]);
  let scalar = match v.to_fast().fmt_kind() {
    FmtVal::Null => return Ok(()),
    FmtVal::Str(s) => return write_guarded_str(pq, quote, s, 0, budget, prog, span, buf),
    FmtVal::Scalar(s) => s,
    FmtVal::Int(n) => fmt_i64_buf(&mut num, n),
    FmtVal::Float(f) => return write_guarded_str(pq, quote, &format!("{f}"), 0, budget, prog, span, buf),
    FmtVal::Compound(tv) => {
      let s = format_compound_value(tv, budget, sp)?;
      return write_guarded_str(pq, quote, &s, s.len(), budget, prog, span, buf);
    }
  };
  budget.charge_fuel(1, sp)?;
  budget.charge_alloc(pq.len().saturating_add(scalar.len()).saturating_add(quote.len_utf8()), sp)?;
  (buf.push_str(pq), buf.push_str(scalar), buf.push(quote), Ok(())).3
}
enum SlotState {
  Unrendered,
  Empty,
  Buffered(Box<SegBuf>),
}
#[derive(Clone, Copy)]
struct FrameScope<'a>(Option<&'a Path>, Option<&'a ScopeMap>);
#[derive(Clone, Copy)]
struct EvalFrame<'a> {
  prog: &'a ExecProgram,
  scope: FrameScope<'a>,
  plan_node: Option<u32>,
  env: &'a EvalEnv<'a, 'a>,
  slots: Option<&'a SlotScope<'a>>,
}
type ComponentSlot = ((u32, u32), (u32, u32), BlockBatch);
struct SlotScope<'a> {
  prog: &'a ExecProgram,
  slots: &'a [ComponentSlot],
  states: &'a [RefCell<SlotState>],
  slot_map: Option<&'a [u8]>,
  parent: EvalFrame<'a>,
}
impl<'a> SlotScope<'a> {
  #[inline(always)]
  fn find_lazy<'k>(&self, outlet_idx: u32, key: impl FnOnce() -> &'k str) -> Option<(usize, &'a ComponentSlot)> {
    let idx = if let Some(&mapped) = self.slot_map.and_then(|m| m.get(outlet_idx as usize)) {
      (mapped != u8::MAX).then_some(mapped as usize)?
    } else {
      let key = key();
      self.slots.iter().position(|s| s.0.1 as usize == key.len() && self.prog.pool_str(s.0) == key)?
    };
    Some((idx, &self.slots[idx]))
  }
}
#[derive(Clone, Copy)]
pub(crate) struct EvalCtx<'a> {
  pub components: &'a ComponentLibrary,
  pub hosts: &'a HostRegistry,
  pub limits: VmLimits,
  pub max_component_depth: usize,
  pub max_output_bytes: Option<usize>,
  pub async_slots: Option<&'a HashMap<String, AsyncSlotProducer>>,
  pub slot_resolver: Option<&'a TemplateSlotResolverService>,
  pub scoped_components: Option<&'a ScopedComponents>,
  pub resolved_plan: Option<&'a ResolvedPlan>,
  pub components_overridden: bool,
  pub cancel: Option<&'a Arc<AtomicBool>>,
  pub abort: Option<&'a AbortSignal>,
}
#[derive(Clone, Copy)]
struct CachedCall<'a>(*const ExecProgram, *const ScopeMap, bool, u32, &'a CompiledTemplate, &'a ExecProgram, Option<&'a Path>, [u8; 8], u8, [u8; 8], u8);
#[derive(Clone, Copy)]
struct ChildTarget<'a>(&'a CompiledTemplate, &'a ExecProgram, Option<&'a Path>, Option<u32>);
struct Eval<'b, 'a> {
  budget: &'b mut VmBudget,
  ctx: &'b EvalCtx<'a>,
  root_path: Option<&'a Path>,
  depth: usize,
  op_depth: usize,
  allow_async: bool,
  raw_attr_mode: bool,
  scratch: SegBuf,
  comp_cache: Option<Box<[Option<CachedCall<'a>>; COMP_CACHE_SIZE]>>,
}
impl<'a> Eval<'_, 'a> {
  #[inline(always)]
  fn with_op_depth<T>(&mut self, sp: SourceSpan, f: impl FnOnce(&mut Self) -> Result<T, TemplateError>) -> Result<T, TemplateError> {
    if self.op_depth >= self.ctx.limits.max_depth {
      return Err(vm_err(VmErrorKind::DepthExceeded { limit: self.ctx.limits.max_depth }, sp));
    }
    self.op_depth += 1;
    let r = f(self);
    (self.op_depth -= 1, r).1
  }
  #[inline]
  fn exec_maybe_batched(&mut self, range: (u32, u32), extra_fuel: u64, batch: BlockBatch, frame: EvalFrame<'_>, out: &mut SegBuf) -> Result<(), TemplateError> {
    if batch.straight_line && !self.raw_attr_mode && self.budget.try_commit_batch(extra_fuel + u64::from(batch.static_fuel), batch.static_bytes as usize, usize::from(batch.max_depth)) {
      return exec_straight_line(frame.prog.ops_slice(range), frame.prog, frame.env, self.ctx.hosts, self.budget, &mut out.buf);
    }
    (extra_fuel > 0).then(|| self.budget.charge_fuel(extra_fuel, SourceSpan::default())).transpose()?;
    self.exec_ops(frame.prog.ops_slice(range), frame, out)
  }
  fn eval_buffered(&mut self, range: (u32, u32), frame: EvalFrame<'_>, sp: SourceSpan, raw_attr: bool, allow_async: bool, bump_depth: bool) -> Result<SegBuf, TemplateError> {
    let mut tmp = std::mem::take(&mut self.scratch);
    tmp.buf.clear();
    tmp.segs.clear();
    let (prev_async, prev_raw) = (std::mem::replace(&mut self.allow_async, allow_async), std::mem::replace(&mut self.raw_attr_mode, raw_attr));
    self.depth += usize::from(bump_depth);
    let r = self.with_op_depth(sp, |e| e.exec_ops(frame.prog.ops_slice(range), frame, &mut tmp));
    (self.depth, self.allow_async, self.raw_attr_mode) = (self.depth - usize::from(bump_depth), prev_async, prev_raw);
    r.map(|()| tmp)
  }
  fn with_buffered_str<T>(
    &mut self, range: (u32, u32), frame: EvalFrame<'_>, out: &mut SegBuf, sp: SourceSpan, f: impl FnOnce(&mut Self, &str, &mut SegBuf) -> Result<T, TemplateError>,
  ) -> Result<T, TemplateError> {
    let tmp = self.eval_buffered(range, frame, sp, true, false, false)?;
    let res = f(self, &tmp.buf, out);
    (self.scratch.buf.capacity() < tmp.buf.capacity()).then(|| self.scratch = tmp);
    res
  }
  #[inline(always)]
  fn eval_child(&mut self, t: ChildTarget<'_>, props: Props<'_>, slots: Option<&SlotScope<'_>>, out: &mut SegBuf) -> Result<(), TemplateError> {
    if t.1.max_slots == 0 && t.1.fm_bindings.is_empty() && t.0.prop_schema.is_empty() && self.depth < self.ctx.max_component_depth {
      self.budget.check_cancelled(SourceSpan::default())?;
      if t.1.root_batch.straight_line
        && !self.raw_attr_mode
        && self.budget.try_commit_batch(1 + u64::from(t.1.root_batch.static_fuel), t.1.root_batch.static_bytes as usize, usize::from(t.1.root_batch.max_depth))
      {
        return exec_straight_line(t.1.ops_slice(t.1.root_range), t.1, &EvalEnv { props, prop_schema: None, slots: &[] }, self.ctx.hosts, self.budget, &mut out.buf);
      }
      self.budget.charge_fuel(1, SourceSpan::default())?;
      let scope = FrameScope(t.2, (t.3.is_none() && !t.0.imports.is_empty()).then(|| self.ctx.scoped_components.zip(t.2).and_then(|(sc, p)| sc.scope_map(p))).flatten());
      self.depth += 1;
      let env = EvalEnv { props, prop_schema: None, slots: &[] };
      let res = self.exec_ops(t.1.ops_slice(t.1.root_range), EvalFrame { prog: t.1, scope, plan_node: t.3, env: &env, slots }, out);
      self.depth -= 1;
      return res;
    }
    self.depth += 1;
    let res = self.eval_tpl(t.0, t.1, t.2, t.3, props, slots, out);
    self.depth -= 1;
    res
  }
  #[inline]
  #[allow(clippy::too_many_arguments)]
  fn eval_tpl(
    &mut self, tpl: &CompiledTemplate, prog: &ExecProgram, cur_path: Option<&Path>, plan_node: Option<u32>, props: Props<'_>, slots: Option<&SlotScope<'_>>, out: &mut SegBuf,
  ) -> Result<(), TemplateError> {
    self.budget.check_cancelled(SourceSpan::default())?;
    if self.depth > self.ctx.max_component_depth {
      return Err(TemplateError::Render(format!("maximum component nesting depth ({}) exceeded", self.ctx.max_component_depth)));
    }
    let prop_schema = (!tpl.prop_schema.is_empty()).then_some(&tpl.prop_schema);
    if prog.max_slots == 0
      && prog.fm_bindings.is_empty()
      && prog.root_batch.straight_line
      && !self.raw_attr_mode
      && self.budget.try_commit_batch(1 + u64::from(prog.root_batch.static_fuel), prog.root_batch.static_bytes as usize, usize::from(prog.root_batch.max_depth))
    {
      return exec_straight_line(prog.ops_slice(prog.root_range), prog, &EvalEnv { props, prop_schema, slots: &[] }, self.ctx.hosts, self.budget, &mut out.buf);
    }
    self.budget.charge_fuel(1, SourceSpan::default())?;
    let scope = FrameScope(cur_path, (plan_node.is_none() && !tpl.imports.is_empty()).then(|| self.ctx.scoped_components.zip(cur_path).and_then(|(sc, p)| sc.scope_map(p))).flatten());
    if prog.max_slots == 0 && prog.fm_bindings.is_empty() {
      let env = EvalEnv { props, prop_schema, slots: &[] };
      return self.exec_ops(prog.ops_slice(prog.root_range), EvalFrame { prog, scope, plan_node, env: &env, slots }, out);
    }
    self.eval_tpl_with_slots(tpl, prog, scope, plan_node, props, prop_schema, slots, out)
  }
  #[inline(never)]
  #[allow(clippy::too_many_arguments)]
  fn eval_tpl_with_slots(
    &mut self, tpl: &CompiledTemplate, prog: &ExecProgram, scope: FrameScope<'_>, plan_node: Option<u32>, props: Props<'_>, prop_schema: Option<&PropSchema>, slots: Option<&SlotScope<'_>>,
    out: &mut SegBuf,
  ) -> Result<(), TemplateError> {
    let fm = (!prog.fm_bindings.is_empty()).then(|| run_frontmatter(prog, tpl.fm_slots, props, prop_schema, self.ctx.hosts, self.budget)).transpose()?;
    let mut table = InlineSlots::<SlotVal<'_>, 16>::new_with(prog.max_slots as usize, std::mem::size_of::<SlotVal<'_>>(), SlotVal::default, self.budget, SourceSpan::default())?;
    if let Some(f) = fm.as_ref() {
      fill_slot_table(table.as_mut_slice(), f.as_slice());
    }
    let env = EvalEnv { props, prop_schema, slots: table.as_slice() };
    self.exec_maybe_batched(prog.root_range, 0, prog.root_batch, EvalFrame { prog, scope, plan_node, env: &env, slots }, out)
  }
  fn run_loop_slice<'b>(&mut self, lp_idx: u32, sp: SourceSpan, slice: &'b [TemplateValue], frame: EvalFrame<'b>, out: &mut SegBuf) -> Result<(), TemplateError> {
    let (_, item_slot, index_slot, _, body, _, est_body_bytes, batch) = frame.prog.loops[lp_idx as usize];
    if est_body_bytes > 0 {
      out.buf.reserve(slice.len().saturating_mul(est_body_bytes as usize).min(self.budget.alloc_remaining));
    }
    let mut table = InlineSlots::<SlotVal<'b>, 16>::new_with(frame.env.slots.len(), std::mem::size_of::<SlotVal<'_>>(), SlotVal::default, self.budget, sp)?;
    let slot_buf: &mut [SlotVal<'b>] = table.as_mut_slice();
    slot_buf.copy_from_slice(frame.env.slots);
    let (item_idx, idx_slot, can_batch, body_ops) =
      (item_slot as usize, index_slot.map(|s| s as usize).filter(|&s| s < slot_buf.len()), batch.straight_line && !self.raw_attr_mode, frame.prog.ops_slice(body));
    let has_item = item_idx < slot_buf.len();
    self.with_op_depth(sp, |e| {
      let mut i = 0;
      while i < slice.len() {
        if can_batch {
          let chunk = e.budget.charge_loop_batch(slice.len() - i, u64::from(batch.static_fuel), batch.static_bytes as usize, usize::from(batch.max_depth), sp)?;
          if chunk > 0 {
            let (prog, hosts, buf) = (frame.prog, e.ctx.hosts, &mut out.buf);
            for elem in &slice[i..i + chunk] {
              if let Some(s) = idx_slot {
                slot_buf[s] = SlotVal::Int(i as i64);
              }
              if has_item {
                slot_buf[item_idx] = SlotVal::Ref(elem);
              }
              let iter_env = EvalEnv { props: frame.env.props, prop_schema: frame.env.prop_schema, slots: slot_buf };
              exec_straight_line(body_ops, prog, &iter_env, hosts, e.budget, buf)?;
              i += 1;
            }
            continue;
          }
        }
        e.budget.charge_loop_iteration(sp)?;
        if let Some(s) = idx_slot {
          slot_buf[s] = SlotVal::Int(i as i64);
        }
        if has_item {
          slot_buf[item_idx] = SlotVal::Ref(&slice[i]);
        }
        let iter_env = EvalEnv { props: frame.env.props, prop_schema: frame.env.prop_schema, slots: slot_buf };
        e.exec_ops(body_ops, EvalFrame { env: &iter_env, ..frame }, out)?;
        i += 1;
      }
      Ok(())
    })
  }
  fn exec_ops(&mut self, ops: &[ExecOp], frame: EvalFrame<'_>, out: &mut SegBuf) -> Result<(), TemplateError> {
    let EvalFrame { prog, env, slots, .. } = frame;
    let (slot_slice, hosts) = (env.slots, self.ctx.hosts);
    for &op in ops {
      match op {
        ExecOp::GuardedAttr(idx) if let (pq_sp, quote, GuardedTarget::Parts(parts), span) = prog.guarded[idx as usize] => {
          self.budget.charge_fuel(1, SourceSpan::default())?;
          let pq = prog.pool_str(pq_sp);
          self.with_buffered_str(parts, frame, out, prog.span(span), |e, combined, dst| write_guarded_str(pq, quote, combined, combined.len(), e.budget, prog, span, &mut dst.buf))?;
        }
        ExecOp::StaticHtml(_)
        | ExecOp::WriteLocalField { .. }
        | ExecOp::WriteRef { .. }
        | ExecOp::WriteLocalAddInt { .. }
        | ExecOp::WriteLocalFieldTernary(_)
        | ExecOp::WriteExpr { .. }
        | ExecOp::GuardedAttr(_) => exec_leaf_op::<false>(op, prog, env, slot_slice, hosts, self.budget, &mut out.buf, self.raw_attr_mode)?,
        ExecOp::BatchRun(idx) => {
          let (r, b) = prog.batches[idx as usize];
          self.exec_maybe_batched(r, 0, b, frame, out)?;
        }
        ExecOp::SanitizedAttr(idx) => {
          let (kind, parts, span) = (self.budget.charge_fuel(1, SourceSpan::default())?, prog.sanitized[idx as usize]).1;
          self.with_buffered_str(parts, frame, out, prog.span(span), |e, combined, dst| write_sanitized_charged(combined, kind, combined.len(), e.budget, prog, span, &mut dst.buf))?;
        }
        ExecOp::Cond(idx) => {
          self.budget.charge_fuel(1, SourceSpan::default())?;
          let (branches, else_range, default_span) = &prog.conds[idx as usize];
          let mut target = (prog.span(*default_span), *else_range);
          for &(cprog, sp_idx, brange) in branches {
            let sp = prog.span(sp_idx);
            if eval_expr_prog(prog, cprog, env, hosts, self.budget, sp, false)?.is_truthy() {
              target = (sp, brange);
              break;
            }
          }
          self.with_op_depth(target.0, |e| e.exec_ops(prog.ops_slice(target.1), frame, out))?;
        }
        ExecOp::Loop(idx) => {
          let (iter_prog, _, _, span, _, else_range, _, _) = (self.budget.charge_fuel(1, SourceSpan::default())?, prog.loops[idx as usize]).1;
          let sp = prog.span(span);
          let val = eval_expr_prog(prog, iter_prog, env, hosts, self.budget, sp, false)?;
          let slice: &[TemplateValue] = match &val {
            FastVal::Borrowed(TemplateValue::List(xs)) | FastVal::Local(TemplateValue::List(xs)) => xs,
            FastVal::Owned(b) if let TemplateValue::List(xs) = b.as_ref() => xs,
            FastVal::Null => &[],
            o => return Err(vm_err(VmErrorKind::TypeMismatch(format!("cannot iterate over {}", o.type_name())), sp)),
          };
          if slice.is_empty() { self.with_op_depth(sp, |e| e.exec_ops(prog.ops_slice(else_range), frame, out))? } else { self.run_loop_slice(idx, sp, slice, frame, out)? }
        }
        ExecOp::SlotOutlet(idx) => {
          if let Some(slot_scope) = slots
            && let Some((slot_idx, slot_info)) = slot_scope.find_lazy(idx, || prog.slots[idx as usize].0.map_or(DEFAULT_SLOT, |n| prog.pool_str(n)))
          {
            if slot_scope.states.is_empty() {
              let (seg_idx, before) = (out.segs.len(), out.buf.len());
              if slot_info.2.straight_line
                && !self.raw_attr_mode
                && self.op_depth < self.ctx.limits.max_depth
                && self.budget.try_commit_batch(1 + u64::from(slot_info.2.static_fuel), slot_info.2.static_bytes as usize, usize::from(slot_info.2.max_depth))
              {
                exec_straight_line(slot_scope.parent.prog.ops_slice(slot_info.1), slot_scope.parent.prog, slot_scope.parent.env, hosts, self.budget, &mut out.buf)?;
              } else {
                self.budget.charge_fuel(1, SourceSpan::default())?;
                self.with_op_depth(SourceSpan::default(), |e| e.exec_maybe_batched(slot_info.1, 0, slot_info.2, slot_scope.parent, out))?;
              }
              (out.segs.len() == seg_idx && out.buf.len() == before).then(|| self.exec_slot_fallback(idx, frame, out)).transpose()?;
            } else {
              self.budget.charge_fuel(1, SourceSpan::default())?;
              self.exec_slot_buffered(idx, slot_idx, slot_info, frame, slot_scope, out)?;
            }
          } else {
            self.budget.charge_fuel(1, SourceSpan::default())?;
            self.exec_slot_fallback(idx, frame, out)?;
          }
        }
        ExecOp::ComponentCall(idx) => _ = (self.budget.charge_fuel(1, SourceSpan::default())?, self.exec_component_call(idx, frame, out)?),
      }
    }
    Ok(())
  }
  #[inline(never)]
  fn exec_slot_buffered(&mut self, idx: u32, slot_idx: usize, slot_info: &ComponentSlot, frame: EvalFrame<'_>, slot_scope: &SlotScope<'_>, out: &mut SegBuf) -> Result<(), TemplateError> {
    let cell = &slot_scope.states[slot_idx];
    let state = cell.borrow();
    let handled = match &*state {
      SlotState::Buffered(buf) => (out.append_from(buf, self.budget, self.allow_async)?, true).1,
      SlotState::Empty => false,
      SlotState::Unrendered => {
        drop(state);
        let (seg_idx, start_pos) = (out.segs.len(), out.buf.len());
        self.with_op_depth(SourceSpan::default(), |e| e.exec_maybe_batched(slot_info.1, 0, slot_info.2, slot_scope.parent, out))?;
        let produced = out.segs.len() != seg_idx || out.buf.len() != start_pos;
        *cell.borrow_mut() = if !produced {
          SlotState::Empty
        } else if out.segs.len() == seg_idx {
          self.budget.charge_alloc(out.buf.len() - start_pos, SourceSpan::default())?;
          SlotState::Buffered(Box::new(SegBuf { buf: out.buf[start_pos..].to_owned(), segs: Vec::new() }))
        } else {
          let seg_cost = |seg: &Seg| match seg {
            Seg::Ready(s) => s.len().max(1),
            Seg::Pending(fb, _) => 1usize.saturating_add(fb.as_deref().map_or(0, SegBuf::approx_len)),
          };
          let first_cost = match &out.segs[seg_idx] {
            Seg::Ready(s) => s.len().saturating_sub(start_pos),
            pending @ Seg::Pending(..) => seg_cost(pending),
          };
          let tail_cost = out.segs[seg_idx + 1..].iter().fold(0usize, |acc, seg| acc.saturating_add(seg_cost(seg)));
          let total_cost = out.buf.len().saturating_add(first_cost).saturating_add(tail_cost).max(1);
          self.budget.charge_alloc(total_cost, SourceSpan::default())?;
          let first = match &out.segs[seg_idx] {
            Seg::Ready(s) => (s.len() > start_pos).then(|| Seg::Ready(s[start_pos..].to_owned())),
            pending @ Seg::Pending(..) => Some(pending.clone()),
          };
          SlotState::Buffered(Box::new(SegBuf { buf: out.buf.clone(), segs: first.into_iter().chain(out.segs[seg_idx + 1..].iter().cloned()).collect() }))
        };
        produced
      }
    };
    ((!handled).then(|| self.exec_slot_fallback(idx, frame, out)).transpose()?, Ok(())).1
  }
  #[inline(never)]
  fn exec_slot_fallback(&mut self, idx: u32, frame: EvalFrame<'_>, out: &mut SegBuf) -> Result<(), TemplateError> {
    let (name, fallback) = frame.prog.slots[idx as usize];
    let key = name.map_or(DEFAULT_SLOT, |n| frame.prog.pool_str(n));
    let pending = if let Some(p) = self.ctx.async_slots.and_then(|m| m.get(key)) {
      Some(PendingSource::AsyncSlot(Arc::clone(p)))
    } else if let Some(s) = name.map(|n| frame.prog.pool_str(n))
      && let Some(r) = self.ctx.slot_resolver.filter(|r| r.has_provider_for(s))
    {
      Some(PendingSource::Resolver(r.clone(), Arc::<str>::from(s), encode_slot_props(frame.env, self.budget)?))
    } else {
      None
    };
    if let Some(src) = pending {
      let fb = if fallback.0 >= fallback.1 || !self.allow_async || self.depth >= self.ctx.max_component_depth {
        None
      } else if let [ExecOp::StaticHtml(sp)] = frame.prog.ops_slice(fallback) {
        self.budget.charge_fuel(1, SourceSpan::default())?;
        (sp.1 > 0).then(|| self.budget.charge_alloc(sp.1 as usize, SourceSpan::default()).map(|()| Arc::new(SegBuf { buf: frame.prog.pool_str(*sp).to_owned(), segs: Vec::new() }))).transpose()?
      } else {
        let tmp = self.eval_buffered(fallback, frame, SourceSpan::default(), false, true, true)?;
        (!tmp.is_empty()).then(|| Arc::new(tmp))
      };
      out.push_pending(self.budget, self.allow_async, fb, src)?;
    } else if fallback.0 < fallback.1 {
      self.depth += 1;
      let r = self.with_op_depth(SourceSpan::default(), |e| e.exec_ops(frame.prog.ops_slice(fallback), frame, out));
      (self.depth -= 1, r?).1
    }
    Ok(())
  }
  fn exec_component_call(&mut self, idx: u32, frame: EvalFrame<'_>, out: &mut SegBuf) -> Result<(), TemplateError> {
    let EvalFrame { prog, scope, plan_node, .. } = frame;
    let comp = &prog.components[idx as usize];
    if let Some((tpl, cprog, path, cnode, pm, sm)) = self.ctx.resolved_plan.zip(plan_node).and_then(|(p, n)| p.call(n, idx)) {
      return self.dispatch_component_call(frame, comp, ChildTarget(tpl, cprog, path, Some(cnode)), pm, sm, out);
    } else if self.ctx.resolved_plan.is_some() && plan_node.is_some() {
      return Err(TemplateError::Render(format!("component `<{}>` is not registered", prog.pool_str(comp.name))));
    }
    let (prog_ptr, scope_map_ptr) = (std::ptr::from_ref(prog), scope.1.map_or(std::ptr::null(), std::ptr::from_ref));
    let allow_flat = !(self.ctx.scoped_components.is_some() && scope.0.is_some() && self.root_path != scope.0);
    let h = (prog_ptr as usize).wrapping_mul(0x9e37_79b9) ^ (idx as usize).wrapping_mul(0x517c_c1b7);
    let cache_slot = ((h >> 6) ^ h) & (COMP_CACHE_SIZE - 1);
    let (mut pbuf, mut sbuf) = ([u8::MAX; 8], [u8::MAX; 8]);
    let (target, plen, slen) = if let Some(h) = self.comp_cache.as_deref().and_then(|c| c[cache_slot].as_ref()).filter(|h| h.0 == prog_ptr && h.3 == idx && h.1 == scope_map_ptr && h.2 == allow_flat) {
      (pbuf, sbuf) = (h.7, h.9);
      (ChildTarget(h.4, h.5, h.6, None), if comp.props.len() > 1 { h.8 } else { 0 }, if !comp.slots.is_empty() { h.10 } else { 0 })
    } else {
      self.resolve_component_miss(prog, idx, cache_slot, scope, allow_flat, comp, &mut pbuf, &mut sbuf)?
    };
    self.dispatch_component_call(frame, comp, target, (plen > 0).then_some(&pbuf[..plen as usize]), (slen > 0).then_some(&sbuf[..slen as usize]), out)
  }
  #[inline(always)]
  fn dispatch_component_call(
    &mut self, frame: EvalFrame<'_>, comp: &ComponentExec, target: ChildTarget<'_>, prop_map: Option<&[u8]>, slot_map: Option<&[u8]>, out: &mut SegBuf,
  ) -> Result<(), TemplateError> {
    if comp.slots.is_empty() {
      return self.dispatch_component_props(frame, comp, target, prop_map, None, out);
    }
    if target.1.single_use_slots {
      return self.dispatch_component_props(frame, comp, target, prop_map, Some(&SlotScope { prog: frame.prog, slots: &comp.slots, states: &[], slot_map, parent: frame }), out);
    }
    self.dispatch_component_buffered_slots(frame, comp, target, prop_map, slot_map, out)
  }
  #[inline(never)]
  fn dispatch_component_buffered_slots(
    &mut self, frame: EvalFrame<'_>, comp: &ComponentExec, target: ChildTarget<'_>, prop_map: Option<&[u8]>, slot_map: Option<&[u8]>, out: &mut SegBuf,
  ) -> Result<(), TemplateError> {
    let states = InlineSlots::<_, 4>::new_with(comp.slots.len(), std::mem::size_of::<RefCell<SlotState>>(), || RefCell::new(SlotState::Unrendered), self.budget, SourceSpan::default())?;
    self.dispatch_component_props(frame, comp, target, prop_map, Some(&SlotScope { prog: frame.prog, slots: &comp.slots, states: states.as_slice(), slot_map, parent: frame }), out)
  }
  #[inline]
  fn dispatch_component_props(
    &mut self, frame: EvalFrame<'_>, comp: &ComponentExec, target: ChildTarget<'_>, prop_map: Option<&[u8]>, slot_scope: Option<&SlotScope<'_>>, out: &mut SegBuf,
  ) -> Result<(), TemplateError> {
    match comp.props.as_slice() {
      [] => self.eval_child(target, Props::Empty, slot_scope, out),
      [(k, v)] => {
        let val = self.resolve_fast_prop_arg(frame.prog, v, frame.env, frame.env.slots)?;
        self.eval_child(target, Props::Single(frame.prog.pool_str(*k), val.as_ref()), slot_scope, out)
      }
      _ => self.exec_component_multi_props(frame, comp, target, prop_map, slot_scope, out),
    }
  }
  #[cold]
  #[allow(clippy::too_many_arguments)]
  fn resolve_component_miss(
    &mut self, prog: &ExecProgram, idx: u32, cache_slot: usize, scope: FrameScope<'_>, allow_flat: bool, comp: &ComponentExec, pbuf: &mut [u8; 8], sbuf: &mut [u8; 8],
  ) -> Result<(ChildTarget<'a>, u8, u8), TemplateError> {
    let name = prog.pool_str(comp.name);
    let resolve_flat = || self.ctx.components.get(name).map(|dt| (self.ctx.scoped_components.and_then(|s| s.resolve_fallback(name, &dt.hash).map(Arc::as_ref)), dt.as_ref()));
    let (child_path, child) = if allow_flat && self.ctx.components_overridden {
      resolve_flat()
    } else if let Some(sc) = self.ctx.scoped_components {
      sc.resolve_in_scope(self.ctx.components, scope.0.and_then(|p| sc.scope_map(p)), allow_flat, name).map(|(p, t)| (p.map(Arc::as_ref), t.as_ref()))
    } else {
      allow_flat.then(resolve_flat).flatten()
    }
    .ok_or_else(|| TemplateError::Render(format!("component `<{name}>` is not registered")))?;
    let cprog = child.exec_program()?;
    let (plen, slen) = prog.fill_call_maps(comp, cprog, pbuf, sbuf);
    let (prog_ptr, scope_map_ptr) = (std::ptr::from_ref(prog), scope.1.map_or(std::ptr::null(), std::ptr::from_ref));
    self.comp_cache.get_or_insert_with(|| Box::new([None; COMP_CACHE_SIZE]))[cache_slot] =
      Some(CachedCall(prog_ptr, scope_map_ptr, allow_flat, idx, child, cprog, child_path, *pbuf, plen, *sbuf, slen));
    Ok((ChildTarget(child, cprog, child_path, None), plen, slen))
  }
  #[inline(always)]
  fn resolve_fast_prop_arg<'p, 'e>(&mut self, prog: &'p ExecProgram, arg: &'p FastPropArg, env: &'e EvalEnv<'p, 'e>, slot_slice: &'e [SlotVal<'e>]) -> Result<Cow<'e, TemplateValue>, TemplateError>
  where
    'p: 'e,
  {
    match arg {
      FastPropArg::Static(s) => Ok(Cow::Borrowed(s)),
      FastPropArg::Ref { target, span } => Ok(match eval_simple_ref::<0, true>(self.budget, *target, prog, env, slot_slice, *span)? {
        SlotVal::Ref(v) => Cow::Borrowed(v),
        SlotVal::Int(n) => Cow::Owned(TemplateValue::Int(n)),
        SlotVal::Empty => Cow::Borrowed(&NULL_VALUE),
      }),
      FastPropArg::Expr { prog_idx, span } => {
        let sp = prog.span(*span);
        eval_expr_prog(prog, *prog_idx, env, self.ctx.hosts, self.budget, sp, false)?.into_cow_budgeted(self.budget, sp)
      }
    }
  }
  #[inline(always)]
  fn exec_mapped_stack<const N: usize>(
    &mut self, frame: EvalFrame<'_>, props: &[((u32, u32), FastPropArg)], target: ChildTarget<'_>, prop_map: Option<&[u8]>, slot_scope: Option<&SlotScope<'_>>, out: &mut SegBuf,
  ) -> Result<(), TemplateError> {
    let mut vals = [const { Cow::Borrowed(&NULL_VALUE) }; N];
    for (dst, (_, v)) in vals.iter_mut().zip(props) {
      *dst = self.resolve_fast_prop_arg(frame.prog, v, frame.env, frame.env.slots)?;
    }
    self.eval_child(target, Props::Mapped(&MappedProps(frame.prog, props, &vals[..props.len()], prop_map, None)), slot_scope, out)
  }
  fn exec_component_multi_props(
    &mut self, frame: EvalFrame<'_>, comp: &ComponentExec, target: ChildTarget<'_>, prop_map: Option<&[u8]>, slot_scope: Option<&SlotScope<'_>>, out: &mut SegBuf,
  ) -> Result<(), TemplateError> {
    let (props, slot_slice) = (comp.props.as_slice(), frame.env.slots);
    if !comp.has_dup_props {
      return match props.len() {
        2 => self.exec_mapped_stack::<2>(frame, props, target, prop_map, slot_scope, out),
        3 => self.exec_mapped_stack::<3>(frame, props, target, prop_map, slot_scope, out),
        4 => self.exec_mapped_stack::<4>(frame, props, target, prop_map, slot_scope, out),
        5..=8 => self.exec_mapped_stack::<8>(frame, props, target, prop_map, slot_scope, out),
        _ => {
          self.budget.charge_alloc(props.len().saturating_mul(std::mem::size_of::<Cow<'_, TemplateValue>>()), SourceSpan::default())?;
          let vals = props.iter().map(|(_, v)| self.resolve_fast_prop_arg(frame.prog, v, frame.env, slot_slice)).collect::<Result<Vec<_>, _>>()?;
          self.eval_child(target, Props::Mapped(&MappedProps(frame.prog, props, &vals, prop_map, comp.prop_order.as_deref())), slot_scope, out)
        }
      };
    }
    self.budget.charge_alloc(props.len().saturating_mul(std::mem::size_of::<(&str, Cow<'_, TemplateValue>)>()), SourceSpan::default())?;
    let mut pairs: Vec<(&str, Cow<'_, TemplateValue>)> = Vec::with_capacity(props.len());
    if props.len() > 8 {
      let mut idx_map: HashMap<&str, usize> = HashMap::with_capacity(props.len());
      for &(kspan, ref v) in props {
        let (k, val) = (frame.prog.pool_str(kspan), self.resolve_fast_prop_arg(frame.prog, v, frame.env, slot_slice)?);
        if let Some(&pos) = idx_map.get(k) {
          pairs[pos].1 = val;
        } else {
          idx_map.insert(k, pairs.len());
          pairs.push((k, val));
        }
      }
      return self.eval_child(target, Props::Slice(&pairs, Some(&idx_map)), slot_scope, out);
    }
    for &(kspan, ref v) in props {
      let (k, val) = (frame.prog.pool_str(kspan), self.resolve_fast_prop_arg(frame.prog, v, frame.env, slot_slice)?);
      if let Some((_, slot)) = pairs.iter_mut().find(|(ek, _)| *ek == k) { *slot = val } else { pairs.push((k, val)) }
    }
    self.eval_child(target, Props::Slice(&pairs, None), slot_scope, out)
  }
}
#[cold]
#[inline(never)]
fn write_slot_field_slow(sv: SlotVal<'_>, field: (u32, u32), ctx: Option<EscapeContext>, budget: &mut VmBudget, prog: &ExecProgram, span: u32, buf: &mut String) -> Result<(), TemplateError> {
  write_fast_val(ctx, &fast_field(sv.to_fast(), prog.pool_str(field), prog.span(span))?, budget, prog, span, buf)
}
#[cold]
#[inline(never)]
fn slot_field_truthy_slow(sv: SlotVal<'_>, field: (u32, u32), prog: &ExecProgram, span: u32) -> Result<bool, TemplateError> {
  Ok(fast_field(sv.to_fast(), prog.pool_str(field), prog.span(span))?.is_truthy())
}
#[inline]
#[allow(clippy::too_many_arguments)]
fn exec_leaf_op<const FAST: bool>(
  op: ExecOp, prog: &ExecProgram, env: &EvalEnv<'_, '_>, slot_slice: &[SlotVal<'_>], hosts: &HostRegistry, budget: &mut VmBudget, buf: &mut String, raw_attr: bool,
) -> Result<(), TemplateError> {
  let eff = |ctx| if FAST || !raw_attr { ctx } else { None };
  match op {
    ExecOp::StaticHtml(span) => {
      (!FAST).then(|| budget.charge_fuel(1, SourceSpan::default())).transpose()?;
      if span.1 > 0 {
        (!FAST).then(|| budget.charge_alloc(span.1 as usize, SourceSpan::default())).transpose()?;
        buf.push_str(prog.pool_str(span));
      }
    }
    ExecOp::WriteLocalField { slot, field, ctx, span } => {
      let wctx = eff(ctx);
      if !FAST && !budget.try_commit_batch(3, 0, 2) {
        let sp = prog.span(span);
        budget.check_depth(2, sp)?;
        budget.charge_fuel(3, sp)?;
      }
      match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
        SlotVal::Ref(TemplateValue::Map(m)) => match m.get(prog.pool_str(field)) {
          Some(TemplateValue::String(s)) => match wctx {
            Some(EscapeContext::Text) => write_escaped_fast::<false, false>(s, 0, budget, prog, span, buf)?,
            Some(EscapeContext::AttrQuoted) => write_escaped_fast::<true, false>(s, 0, budget, prog, span, buf)?,
            Some(EscapeContext::AttrUnquoted) => write_escaped_fast::<true, true>(s, 0, budget, prog, span, buf)?,
            Some(EscapeContext::UrlAttr) => write_sanitized_charged(s, SanitizedAttrKind::Url, 0, budget, prog, span, buf)?,
            _ => write_str_ctx(s, budget, prog, span, buf, wctx, 0)?,
          },
          Some(TemplateValue::Int(n)) => write_i64(*n, budget, prog, span, buf, wctx)?,
          Some(v) => write_val(wctx, v, budget, prog, span, buf)?,
          None => write_null(budget, prog, span, buf, wctx)?,
        },
        SlotVal::Empty | SlotVal::Ref(TemplateValue::Null) => write_null(budget, prog, span, buf, wctx)?,
        other => write_slot_field_slow(other, field, wctx, budget, prog, span, buf)?,
      }
    }
    ExecOp::WriteRef { target: SimpleRef::Local(slot), ctx: Some(EscapeContext::Text), span } if FAST => match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
      SlotVal::Ref(TemplateValue::String(s)) => write_escaped_fast::<false, false>(s, 0, budget, prog, span, buf)?,
      SlotVal::Int(n) | SlotVal::Ref(&TemplateValue::Int(n)) => push_i64_batched(n, budget, prog, span, buf)?,
      SlotVal::Ref(v) => write_val(Some(EscapeContext::Text), v, budget, prog, span, buf)?,
      SlotVal::Empty => {}
    },
    ExecOp::WriteRef { target, ctx, span } => {
      let wctx = eff(ctx);
      match if FAST { eval_simple_ref::<1, false>(budget, target, prog, env, slot_slice, span)? } else { eval_simple_ref::<1, true>(budget, target, prog, env, slot_slice, span)? } {
        SlotVal::Ref(v) => write_val(wctx, v, budget, prog, span, buf)?,
        SlotVal::Int(n) => write_i64(n, budget, prog, span, buf, wctx)?,
        SlotVal::Empty => write_null(budget, prog, span, buf, wctx)?,
      }
    }
    ExecOp::WriteLocalAddInt { slot, imm, fallback_prog, ctx, span } => {
      let wctx = eff(ctx);
      let fast_int = match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
        SlotVal::Int(n) => Some(n),
        SlotVal::Ref(TemplateValue::Int(n)) => Some(*n),
        _ => None,
      };
      if let Some(sum) = fast_int.and_then(|n| n.checked_add(i64::from(imm))) {
        (!FAST).then(|| (budget.check_depth(2, prog.span(span)), budget.charge_fuel(4, prog.span(span)))).map(|(a, b)| a.and(b)).transpose()?;
        write_i64(sum, budget, prog, span, buf, wctx)?;
      } else {
        (!FAST).then(|| budget.charge_fuel(1, SourceSpan::default())).transpose()?;
        let val = eval_expr_prog(prog, fallback_prog, env, hosts, budget, prog.span(span), FAST)?;
        write_fast_val(wctx, &val, budget, prog, span, buf)?;
      }
    }
    ExecOp::WriteLocalFieldTernary(idx) => {
      let (slot, field_sp, then_prog, else_prog, then_str, else_str, has_pre, ctx, span) = prog.ternaries[idx as usize];
      if !FAST {
        let sp = prog.span(span);
        budget.check_depth(2, sp)?;
        budget.charge_fuel(5, sp)?;
      }
      let truthy = match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
        SlotVal::Ref(TemplateValue::Map(m)) => m.get(prog.pool_str(field_sp)).is_some_and(TemplateValue::is_truthy),
        SlotVal::Empty | SlotVal::Ref(TemplateValue::Null) => false,
        other => slot_field_truthy_slow(other, field_sp, prog, span)?,
      };
      if has_pre && (FAST || !raw_attr) {
        let chosen = prog.pool_str(if truthy { then_str } else { else_str });
        if !chosen.is_empty() {
          write_raw_charged(chosen, false, budget, prog, span, buf)?;
        }
      } else {
        let val = eval_expr_prog(prog, if truthy { then_prog } else { else_prog }, env, hosts, budget, prog.span(span), true)?;
        write_fast_val(eff(ctx), &val, budget, prog, span, buf)?;
      }
    }
    ExecOp::WriteExpr { prog_idx, ctx, span } => {
      (!FAST).then(|| budget.charge_fuel(1, SourceSpan::default())).transpose()?;
      let val = eval_expr_prog(prog, prog_idx, env, hosts, budget, prog.span(span), FAST)?;
      write_fast_val(eff(ctx), &val, budget, prog, span, buf)?;
    }
    ExecOp::GuardedAttr(idx) => {
      let (pq_sp, quote, target, span) = prog.guarded[idx as usize];
      if let GuardedTarget::Ref(r) = target {
        let v = if FAST { eval_simple_ref::<1, false>(budget, r, prog, env, slot_slice, span)? } else { eval_simple_ref::<1, true>(budget, r, prog, env, slot_slice, span)? };
        write_guarded_simple(prog.pool_str(pq_sp), quote, v, budget, prog, span, buf)?;
      }
    }
    _ => {}
  }
  Ok(())
}
fn exec_straight_line(ops: &[ExecOp], prog: &ExecProgram, env: &EvalEnv<'_, '_>, hosts: &HostRegistry, budget: &mut VmBudget, buf: &mut String) -> Result<(), TemplateError> {
  ops.iter().try_for_each(|&op| exec_leaf_op::<true>(op, prog, env, env.slots, hosts, budget, buf, false))
}
pub(crate) fn eval_root(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &EvalCtx<'_>, allow_async: bool) -> Result<SegBuf, TemplateError> {
  let cap = tpl.estimated_size.min(ctx.limits.max_allocations).min(ctx.max_output_bytes.unwrap_or(usize::MAX));
  let (mut seg_buf, mut budget) = (SegBuf { buf: String::with_capacity(cap), segs: Vec::new() }, VmBudget::new(ctx.limits));
  ctx.cancel.into_iter().for_each(|c| budget.set_cancel_flag(Some(Arc::clone(c))));
  ctx.abort.into_iter().for_each(|a| budget.set_abort_signal(Some(a.clone())));
  let (root_plan, root_prog, root_path) = match ctx.resolved_plan.and_then(|p| p.root_prog(tpl)) {
    Some((prog, path)) => (Some(0u32), prog, path),
    None => (None, tpl.exec_program()?, ctx.scoped_components.and_then(|sc| sc.root_path_for(tpl))),
  };
  let mut ev = Eval { budget: &mut budget, ctx, root_path, depth: 0, op_depth: 0, allow_async, raw_attr_mode: false, scratch: SegBuf::default(), comp_cache: None };
  (ev.eval_tpl(tpl, root_prog, root_path, root_plan, Props::Root(props), None, &mut seg_buf)?, Ok(seg_buf)).1
}
#[inline]
pub(crate) fn eval_to_string(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &EvalCtx<'_>, opts: &RenderOptions) -> Result<String, TemplateError> {
  check_ready(None, opts)?;
  let html = eval_root(tpl, props, ctx, false)
    .map_err(|e| {
      if matches!(e, TemplateError::Vm { kind: VmErrorKind::Cancelled, .. }) && opts.abort_signal.as_ref().is_some_and(AbortSignal::is_aborted) { notify_ssr_err(opts, SsrError::Aborted) } else { e }
    })?
    .buf;
  (check_ready(None, opts)?, check_max_output_with_opts(html.len(), opts)?, Ok(html)).2
}
