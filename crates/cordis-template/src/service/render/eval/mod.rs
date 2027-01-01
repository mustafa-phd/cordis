mod expr;
mod html;
mod ops;

use super::{super::AsyncSlotProducer, TemplateSlotResolverService};
use crate::{
  cache::{ResolvedPlan, ScopedComponents},
  error::{SourceSpan, TemplateError, VmErrorKind},
  ir::{CompiledTemplate, ComponentLibrary, ExecProgram, FastPropArg, HostEntry, HostRegistry, PropSchema, VmLimits},
};
use cordis_ssr::{__internal::CleanHtmlValidator, AbortSignal, RenderOptions, SsrError, TemplateChunkFlags, TemplateValue};
use std::{
  borrow::Cow,
  collections::HashMap,
  sync::{
    Arc,
    atomic::{AtomicBool, Ordering as AtomicOrdering},
  },
};

use self::{
  expr::{FastVal, vm_err},
  ops::{ChildTarget, Eval, TplCall},
};

const FUEL_CANCEL_STRIDE: u64 = 64;
const STR_CMP_CHUNK: usize = 64;
static NULL_VALUE: TemplateValue = TemplateValue::Null;

const DEC_DIGITS_STR: &str = "\
0001020304050607080910111213141516171819\
2021222324252627282930313233343536373839\
4041424344454647484950515253545556575859\
6061626364656667686970717273747576777879\
8081828384858687888990919293949596979899";

#[inline(always)]
pub(super) fn i64_decimal_len(v: i64) -> usize {
  let n = v.unsigned_abs();
  let digits = if n < 10_000 {
    if n < 100 {
      if n < 10 { 1 } else { 2 }
    } else if n < 1_000 {
      3
    } else {
      4
    }
  } else if n < 100_000_000 {
    if n < 1_000_000 {
      if n < 100_000 { 5 } else { 6 }
    } else if n < 10_000_000 {
      7
    } else {
      8
    }
  } else if n < 1_000_000_000_000 {
    if n < 10_000_000_000 {
      if n < 1_000_000_000 { 9 } else { 10 }
    } else if n < 100_000_000_000 {
      11
    } else {
      12
    }
  } else if n < 10_000_000_000_000_000 {
    if n < 100_000_000_000_000 {
      if n < 10_000_000_000_000 { 13 } else { 14 }
    } else if n < 1_000_000_000_000_000 {
      15
    } else {
      16
    }
  } else if n < 1_000_000_000_000_000_000 {
    if n < 100_000_000_000_000_000 { 17 } else { 18 }
  } else if n < 10_000_000_000_000_000_000 {
    19
  } else {
    20
  };
  digits + usize::from(v < 0)
}

#[inline(always)]
fn push_u64_small(out: &mut String, n: u64) {
  if n < 10 {
    out.push((b'0' + n as u8) as char);
  } else {
    let d = (n as usize) * 2;
    out.push_str(&DEC_DIGITS_STR[d..d + 2]);
  }
}

#[cold]
#[inline(never)]
fn push_u64_large(out: &mut String, mut n: u64) {
  let mut pairs = [0u8; 10];
  let mut idx = 10usize;
  while n >= 100 {
    idx -= 1;
    pairs[idx] = (n % 100) as u8;
    n /= 100;
  }
  push_u64_small(out, n);
  for &p in &pairs[idx..] {
    let d = usize::from(p) * 2;
    out.push_str(&DEC_DIGITS_STR[d..d + 2]);
  }
}

#[inline(always)]
pub(super) fn push_i64_str(out: &mut String, v: i64) {
  if v < 0 {
    out.push('-');
  }
  let n = v.unsigned_abs();
  if n < 100 {
    push_u64_small(out, n);
  } else if n < 10_000 {
    push_u64_small(out, n / 100);
    let lo = (n % 100) as usize * 2;
    out.push_str(&DEC_DIGITS_STR[lo..lo + 2]);
  } else if n < 1_000_000 {
    push_u64_small(out, n / 10_000);
    let r = (n % 10_000) as usize;
    let mid = (r / 100) * 2;
    let lo = (r % 100) * 2;
    out.push_str(&DEC_DIGITS_STR[mid..mid + 2]);
    out.push_str(&DEC_DIGITS_STR[lo..lo + 2]);
  } else {
    push_u64_large(out, n);
  }
}

#[inline(always)]
pub(super) fn check_not_cancelled(cancel: Option<&Arc<AtomicBool>>) -> Result<(), TemplateError> {
  if cancel.is_some_and(|f| f.load(AtomicOrdering::Acquire)) { Err(TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default())) } else { Ok(()) }
}

pub(in crate::service) fn notify_ssr_err(opts: &RenderOptions, err: &SsrError) -> TemplateError {
  (opts.notify_error(err), TemplateError::Render(err.to_string())).1
}

#[inline(always)]
pub(super) fn check_ready(cancel: Option<&Arc<AtomicBool>>, opts: &RenderOptions) -> Result<(), TemplateError> {
  check_not_cancelled(cancel)?;
  if opts.abort_signal.as_ref().is_some_and(AbortSignal::is_aborted) { Err(notify_ssr_err(opts, &SsrError::Aborted)) } else { Ok(()) }
}

#[inline]
pub(super) fn resolve_eval_nonce(opts: &RenderOptions) -> Result<(Option<&str>, bool), TemplateError> {
  match opts.validate_nonce() {
    Ok(nonce) => Ok((nonce, false)),
    Err(err) if opts.nonce.is_some() => Err(notify_ssr_err(opts, &err)),
    Err(_) => Ok((None, true)),
  }
}

#[inline(always)]
pub(super) fn check_max_output_with_opts(len: usize, opts: &RenderOptions) -> Result<(), TemplateError> {
  if let Some(max) = opts.max_output_bytes.filter(|&m| len > m) { Err(notify_ssr_err(opts, &SsrError::Limit(format!("output exceeded max_output_bytes ({max})")))) } else { Ok(()) }
}

pub(super) fn map_eval_err(e: TemplateError, opts: &RenderOptions) -> TemplateError {
  match e {
    TemplateError::Vm { kind: VmErrorKind::OutputLimitExceeded { limit }, .. } => notify_ssr_err(opts, &SsrError::Limit(format!("output exceeded max_output_bytes ({limit})"))),
    TemplateError::Vm { kind: VmErrorKind::Cancelled, .. } if opts.abort_signal.as_ref().is_some_and(AbortSignal::is_aborted) => notify_ssr_err(opts, &SsrError::Aborted),
    other => other,
  }
}

#[derive(Debug, Clone)]
pub struct VmBudget {
  limits: VmLimits,
  fuel_remaining: u64,
  cancel_floor: u64,
  loop_iterations: usize,
  alloc_remaining: usize,
  max_output_bytes: Option<usize>,
  output_remaining: usize,
  depth: usize,
  cancel: Option<Arc<AtomicBool>>,
  abort: Option<AbortSignal>,
}

impl VmBudget {
  pub const fn new(limits: VmLimits) -> Self {
    Self {
      limits,
      fuel_remaining: limits.max_fuel,
      cancel_floor: 0,
      loop_iterations: 0,
      alloc_remaining: limits.max_allocations,
      max_output_bytes: None,
      output_remaining: usize::MAX,
      depth: 0,
      cancel: None,
      abort: None,
    }
  }
  fn set_max_output_bytes(&mut self, max: Option<usize>) {
    (self.max_output_bytes, self.output_remaining) = (max, max.unwrap_or(usize::MAX));
  }
  #[inline(always)]
  fn suspend_output_budget(&mut self) -> (Option<usize>, usize) {
    (self.max_output_bytes.take(), std::mem::replace(&mut self.output_remaining, usize::MAX))
  }
  #[inline(always)]
  fn restore_output_budget(&mut self, prev: (Option<usize>, usize)) {
    (self.max_output_bytes, self.output_remaining) = prev;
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
  #[cold]
  #[inline(never)]
  fn output_exceeded(&mut self, sp: SourceSpan) -> Result<(), TemplateError> {
    (self.output_remaining = 0, Err(vm_err(VmErrorKind::OutputLimitExceeded { limit: self.max_output_bytes.unwrap_or(usize::MAX) }, sp))).1
  }
  #[inline(always)]
  fn charge_output(&mut self, bytes: usize, sp: SourceSpan) -> Result<(), TemplateError> {
    if self.max_output_bytes.is_none() {
      return Ok(());
    }
    match self.output_remaining.checked_sub(bytes) {
      Some(rem) => {
        self.output_remaining = rem;
        Ok(())
      }
      None => self.output_exceeded(sp),
    }
  }
  #[inline(always)]
  fn sub_output_unchecked(&mut self, bytes: usize) {
    if self.max_output_bytes.is_some() {
      self.output_remaining = self.output_remaining.saturating_sub(bytes);
    }
  }
  #[inline(always)]
  fn charge_fuel_lazy(&mut self, units: u64, sp: impl FnOnce() -> SourceSpan) -> Result<(), TemplateError> {
    match self.fuel_remaining.checked_sub(units) {
      Some(next) if next >= self.cancel_floor && (units != 0 || self.cancel_floor != u64::MAX) => {
        let _: () = self.fuel_remaining = next;
        Ok(())
      }
      _ => self.charge_fuel_slow(units, sp()),
    }
  }
  #[inline]
  pub fn charge_fuel(&mut self, units: u64, sp: SourceSpan) -> Result<(), TemplateError> {
    self.charge_fuel_lazy(units, || sp)
  }
  #[inline]
  pub fn charge_loop_iteration(&mut self, sp: SourceSpan) -> Result<(), TemplateError> {
    ((self.cancel.is_some() || self.abort.is_some()) && self.loop_iterations & 15 == 0).then(|| self.check_cancelled(sp)).transpose()?;
    self.loop_iterations = self.loop_iterations.saturating_add(1);
    (self.loop_iterations <= self.limits.max_loop_iterations).then_some(()).ok_or_else(|| vm_err(VmErrorKind::LoopLimitExceeded { limit: self.limits.max_loop_iterations }, sp))
  }
  #[inline(always)]
  fn has_cancel(&self) -> bool {
    self.cancel.is_some() || self.abort.is_some()
  }
  #[inline]
  fn check_cancelled(&self, sp: SourceSpan) -> Result<(), TemplateError> {
    if !self.has_cancel() {
      return Ok(());
    }
    let cancelled = self.cancel.as_deref().is_some_and(|f| f.load(AtomicOrdering::Relaxed)) || self.abort.as_ref().is_some_and(AbortSignal::is_aborted);
    (!cancelled).then_some(()).ok_or_else(|| vm_err(VmErrorKind::Cancelled, sp))
  }
  #[inline]
  fn check_depth(&self, extra: usize, sp: SourceSpan) -> Result<(), TemplateError> {
    (self.depth.saturating_add(extra) <= self.limits.max_depth).then_some(()).ok_or_else(|| vm_err(VmErrorKind::DepthExceeded { limit: self.limits.max_depth }, sp))
  }
  #[inline(always)]
  fn enter_depth(&mut self, sp: SourceSpan) -> Result<(), TemplateError> {
    if self.depth >= self.limits.max_depth {
      return Err(vm_err(VmErrorKind::DepthExceeded { limit: self.limits.max_depth }, sp));
    }
    self.depth += 1;
    Ok(())
  }
  #[inline(always)]
  fn exit_depth(&mut self) {
    self.depth -= 1;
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
    self.charge_fuel_lazy(len.div_ceil(STR_CMP_CHUNK) as u64, sp)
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
    if self.max_output_bytes.is_some() {
      k = self.output_remaining.checked_div(alloc).map_or(k, |c| k.min(c));
    }
    (k > 0).then(|| {
      let bytes = alloc.saturating_mul(k);
      (self.loop_iterations, self.fuel_remaining, self.alloc_remaining) = (self.loop_iterations + k, self.fuel_remaining - fuel.saturating_mul(k as u64), self.alloc_remaining - bytes);
      self.sub_output_unchecked(bytes);
    });
    Ok(k)
  }
  #[inline(always)]
  fn try_commit_batch(&mut self, fuel: u64, alloc: usize, max_depth: usize) -> bool {
    let ok = self.cancel_floor != u64::MAX
      && self.depth.saturating_add(max_depth) <= self.limits.max_depth
      && self.fuel_remaining.saturating_sub(self.cancel_floor) >= fuel
      && self.alloc_remaining >= alloc
      && self.output_remaining >= alloc;
    ok.then(|| {
      (self.fuel_remaining, self.alloc_remaining) = (self.fuel_remaining - fuel, self.alloc_remaining - alloc);
      self.sub_output_unchecked(alloc);
    })
    .is_some()
  }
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

struct MappedProps<'a> {
  program: &'a ExecProgram,
  entries: &'a [((u32, u32), FastPropArg)],
  values: &'a [Cow<'a, TemplateValue>],
  prop_map: Option<&'a [u8]>,
  sorted_order: Option<&'a [u32]>,
}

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
        if let Some(order) = mp.sorted_order {
          order.binary_search_by(|&i| mp.program.pool_str(mp.entries[i as usize].0).cmp(name)).ok().and_then(|pos| mp.values.get(order[pos] as usize).map(Cow::as_ref))
        } else {
          mp.entries.iter().enumerate().find(|(_, (ks, _))| ks.1 as usize == name.len() && mp.program.pool_str(*ks) == name).and_then(|(i, _)| mp.values.get(i).map(Cow::as_ref))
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
      Self::Mapped(mp) => mp.entries.iter().zip(mp.values).any(|(&(ks, _), v)| f(mp.program.pool_str(ks), v.as_ref())),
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
  nonce: Option<&'a str>,
  require_nonce: bool,
}

impl<'a, 'e> EvalEnv<'a, 'e> {
  #[inline]
  fn get_prop(&self, name: &str) -> Option<&'a TemplateValue> {
    self.props.get(name).or_else(|| self.prop_schema.and_then(|s| s.get(name)?.as_ref()))
  }
  #[inline]
  fn get_prop_field(&self, prop_id: u32, prog: &ExecProgram, check_props_key: bool) -> (Option<&'a TemplateValue>, bool) {
    let mapped = |mp: &MappedProps<'a>| mp.prop_map.map(|m| m.get(prop_id as usize).copied().filter(|&s| s != u8::MAX).and_then(|s| mp.values.get(s as usize).map(Cow::as_ref)));
    let prop_name = || prog.pool_str(prog.view().prop_names[prop_id as usize]);
    if check_props_key {
      match (self.props, self.prop_schema) {
        (Props::Empty, None) => return (None, false),
        (Props::Mapped(mp), None) if let Some(v) = mapped(mp) => return (v, false),
        (Props::Single(k, v), None) if k != "props" => return ((k == prop_name()).then_some(v), false),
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
      v.or_else(|| self.prop_schema.and_then(|s| s.get(prop_name())?.as_ref()))
    } else {
      self.get_prop(prop_name())
    };
    (val, false)
  }
}

#[derive(Clone)]
pub(super) enum PendingSource {
  AsyncSlot(AsyncSlotProducer),
  Resolver(TemplateSlotResolverService, Arc<str>, Arc<[u8]>),
}

#[derive(Clone)]
pub(super) enum Seg {
  Ready(String, TemplateChunkFlags),
  Pending(Option<Arc<SegBuf>>, PendingSource),
}

impl Seg {
  pub(super) fn as_str(&self) -> Option<&str> {
    if let Self::Ready(s, _) = self { Some(s) } else { None }
  }
  fn approx_len(&self) -> usize {
    match self {
      Self::Ready(t, _) => t.len(),
      Self::Pending(fb, _) => 1usize.saturating_add(fb.as_deref().map_or(0, SegBuf::approx_len)),
    }
  }
}

#[derive(Clone)]
pub(super) struct SegBuf {
  pub buf: String,
  pub buf_flags: TemplateChunkFlags,
  pub segs: Vec<Seg>,
}

impl Default for SegBuf {
  fn default() -> Self {
    Self { buf: String::new(), buf_flags: CleanHtmlValidator::default().finish(), segs: Vec::new() }
  }
}

impl SegBuf {
  #[inline(always)]
  pub(super) fn empty() -> Self {
    Self { buf: String::new(), buf_flags: TemplateChunkFlags::EMPTY, segs: Vec::new() }
  }
  pub(super) fn is_empty(&self) -> bool {
    self.segs.is_empty() && self.buf.is_empty()
  }
  fn approx_len(&self) -> usize {
    self.segs.iter().fold(self.buf.len(), |a, s| a.saturating_add(s.approx_len()))
  }
  pub(super) fn push_loading_text(&self, out: &mut String) -> TemplateChunkFlags {
    let mut flags = self.buf_flags;
    self.segs.iter().for_each(|s| match s {
      Seg::Ready(t, f) => {
        flags = flags.intersect(*f);
        out.push_str(t);
      }
      Seg::Pending(Some(fb), _) => flags = flags.intersect(fb.push_loading_text(out)),
      Seg::Pending(None, _) => {}
    });
    out.push_str(&self.buf);
    flags
  }
  fn push_pending(&mut self, budget: &mut VmBudget, allow_async: bool, fb: Option<Arc<Self>>, source: PendingSource) -> Result<(), TemplateError> {
    allow_async.then_some(()).ok_or_else(|| TemplateError::Render("template contains async slots; use render_to_string_async or render_stream".into()))?;
    budget.charge_alloc(1usize.saturating_add(fb.as_deref().map_or(0, Self::approx_len)), SourceSpan::default())?;
    ((!self.buf.is_empty()).then(|| self.segs.push(Seg::Ready(std::mem::take(&mut self.buf), self.buf_flags))), self.segs.push(Seg::Pending(fb, source)), Ok(())).2
  }
  fn append_from(&mut self, src: &Self, budget: &mut VmBudget, allow_async: bool) -> Result<(), TemplateError> {
    self.buf_flags = self.buf_flags.intersect(src.buf_flags);
    for seg in &src.segs {
      match seg {
        Seg::Ready(s, flags) if !s.is_empty() => {
          self.buf_flags = self.buf_flags.intersect(*flags);
          budget.charge_alloc(s.len(), SourceSpan::default())?;
          budget.charge_output(s.len(), SourceSpan::default())?;
          self.buf.push_str(s);
        }
        Seg::Pending(fb, p) => self.push_pending(budget, allow_async, fb.clone(), p.clone())?,
        Seg::Ready(_, flags) => self.buf_flags = self.buf_flags.intersect(*flags),
      }
    }
    if !src.buf.is_empty() {
      budget.charge_alloc(src.buf.len(), SourceSpan::default())?;
      budget.charge_output(src.buf.len(), SourceSpan::default())?;
      self.buf.push_str(&src.buf);
    }
    Ok(())
  }
}

#[derive(Clone, Copy)]
struct HostLookup<'a> {
  global: Option<&'a HostRegistry>,
  scoped: Option<&'a HostRegistry>,
}

impl<'a> HostLookup<'a> {
  #[inline(always)]
  fn contains_key(self, name: &str) -> bool {
    self.scoped.is_some_and(|s| s.contains_key(name)) || self.global.is_some_and(|g| g.contains_key(name))
  }
  #[inline(always)]
  fn get(self, name: &str) -> Option<&'a HostEntry> {
    self.scoped.and_then(|s| s.get(name)).or_else(|| self.global.and_then(|g| g.get(name)))
  }
}

#[derive(Clone, Copy)]
pub(super) struct EvalCtx<'a> {
  pub components: &'a ComponentLibrary,
  pub hosts: Option<&'a HostRegistry>,
  pub scoped_hosts: Option<&'a HostRegistry>,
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
  pub nonce: Option<&'a str>,
  pub require_nonce: bool,
}

impl<'a> EvalCtx<'a> {
  #[inline(always)]
  fn host_lookup(&self) -> HostLookup<'a> {
    HostLookup { global: self.hosts, scoped: self.scoped_hosts }
  }
}

#[inline]
pub(super) fn eval_root(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &EvalCtx<'_>, allow_async: bool) -> Result<SegBuf, TemplateError> {
  if ctx.cancel.is_some() {
    check_not_cancelled(ctx.cancel)?;
  }
  let cap = tpl.estimated_size.min(ctx.limits.max_allocations).min(ctx.max_output_bytes.unwrap_or(usize::MAX));
  let (mut seg_buf, mut budget) = (SegBuf { buf: String::with_capacity(cap), buf_flags: tpl.chunk_flags(), segs: Vec::new() }, VmBudget::new(ctx.limits));
  budget.set_max_output_bytes(ctx.max_output_bytes);
  if let Some(c) = ctx.cancel {
    budget.set_cancel_flag(Some(Arc::clone(c)));
  }
  if let Some(a) = ctx.abort {
    budget.set_abort_signal(Some(a.clone()));
  }
  let (root_plan, root_prog, root_path) = match ctx.resolved_plan.and_then(|p| p.root_prog(tpl)) {
    Some((prog, path)) => (Some(0u32), prog, path),
    None => (None, tpl.exec_prog().as_ref(), ctx.scoped_components.and_then(|sc| sc.root_path_for(tpl))),
  };
  let mut ev = Eval::new(&mut budget, ctx, root_path, allow_async);
  (ev.eval_tpl(TplCall { target: ChildTarget(tpl, root_prog, root_path, root_plan), props: Props::Root(props), slots: None }, &mut seg_buf)?, Ok(seg_buf)).1
}

#[inline]
pub(super) fn eval_to_chunk(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &EvalCtx<'_>, opts: &RenderOptions) -> Result<(String, TemplateChunkFlags), TemplateError> {
  let has_cancel = ctx.cancel.is_some() || opts.abort_signal.is_some();
  if has_cancel {
    check_ready(ctx.cancel, opts)?;
  }
  let seg_buf = eval_root(tpl, props, ctx, false).map_err(|e| map_eval_err(e, opts))?;
  if has_cancel {
    check_ready(ctx.cancel, opts)?;
  }
  check_max_output_with_opts(seg_buf.buf.len(), opts)?;
  Ok((seg_buf.buf, seg_buf.buf_flags))
}
