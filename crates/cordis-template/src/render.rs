use std::{
  borrow::Cow,
  cell::RefCell,
  collections::HashMap,
  path::Path,
  pin::Pin,
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering as AtomicOrdering},
  },
  task::{Context, Poll},
};

use cordis_core::lock;
use cordis_ssr::{
  AbortSignal, ErrorMode, FALLBACK, Html, HtmlStream, PageInfo, RenderHead, RenderOptions, SsrError, TemplateValue, fragment, h, is_blocked_fragment_id, raw, render_stream_with_options,
  render_to_string_with_options, try_suspense_with_fallback, write_escaped_attr, write_escaped_text,
};
use futures_util::{future::BoxFuture, stream::Stream};

use crate::{
  cache::{ResolvedPlan, ScopeMap, ScopedComponents, fill_prop_map, fill_slot_map},
  error::{SourceSpan, TemplateError, VmErrorKind},
  eval::{
    EvalEnv, FastVal, InlineSlots, MappedProps, NULL_VALUE, Props, SimpleVal, SlotTable, SlotVal, VmBudget, eval_expr_prog, eval_simple_ref, eval_slot_field, fill_slot_table, fmt_i64_buf,
    format_compound_value, run_frontmatter,
  },
  ir::{
    AsyncSlotProducer, BlockBatch, CompiledTemplate, ComponentExec, ComponentLibrary, ComponentSlot, DEFAULT_MAX_COMPONENT_DEPTH, DEFAULT_SLOT, EscapeContext, ExecOp, ExecProgram, FastPropArg,
    GuardedTarget, HostRegistry, OpRange, SanitizedAttrKind, StrSpan, VmLimits, WriteCtx,
  },
};

pub const SERVICE_TEMPLATE_SLOT_RESOLVER: &str = "std:template:slot-resolver";
pub type SlotFuture = BoxFuture<'static, Result<Option<String>, TemplateError>>;

pub trait TemplateSlotResolver: Send + Sync + 'static {
  fn has_providers(&self) -> bool;
  fn has_provider_for(&self, _slot_name: &str) -> bool {
    self.has_providers()
  }
  fn has_head_hooks(&self) -> Option<bool> {
    None
  }
  fn resolve_slot(&self, slot_name: &str) -> SlotFuture;
}

#[derive(Clone)]
pub struct TemplateSlotResolverService(Arc<dyn TemplateSlotResolver>);
impl TemplateSlotResolverService {
  pub fn new(resolver: Arc<dyn TemplateSlotResolver>) -> Self {
    Self(resolver)
  }
  pub fn has_providers(&self) -> bool {
    self.0.has_providers()
  }
  pub fn has_provider_for(&self, slot_name: &str) -> bool {
    self.0.has_provider_for(slot_name)
  }
  pub fn has_head_hooks(&self) -> Option<bool> {
    self.0.has_head_hooks()
  }
  pub fn resolve_slot(&self, slot_name: &str) -> SlotFuture {
    self.0.resolve_slot(slot_name)
  }
}

#[derive(Clone)]
pub struct RenderContext {
  pub components: Arc<ComponentLibrary>,
  pub hosts: Arc<HostRegistry>,
  pub limits: VmLimits,
  pub options: RenderOptions,
  pub max_component_depth: usize,
  pub async_slots: HashMap<String, AsyncSlotProducer>,
  slot_resolver: Option<TemplateSlotResolverService>,
  scoped_components: Option<Arc<ScopedComponents>>,
  resolved_plan: Option<Arc<ResolvedPlan>>,
  base_components: Option<Arc<ComponentLibrary>>,
  cancel: Option<Arc<AtomicBool>>,
}
impl Default for RenderContext {
  fn default() -> Self {
    Self::new()
  }
}
impl RenderContext {
  pub fn new() -> Self {
    Self::from_resolved(Arc::new(ComponentLibrary::new()), Arc::new(HostRegistry::new()), VmLimits::default(), RenderOptions::default(), None, None)
  }
  pub fn with_options(mut self, o: RenderOptions) -> Self {
    self.options = o;
    self
  }
  pub fn with_cancel_flag(mut self, cancel: impl Into<Option<Arc<AtomicBool>>>) -> Self {
    self.cancel = cancel.into();
    self
  }
  pub fn set_cancel_flag(&mut self, cancel: impl Into<Option<Arc<AtomicBool>>>) {
    self.cancel = cancel.into();
  }
  pub fn with_async_slot<F, Fut>(mut self, name: impl Into<String>, producer: F) -> Self
  where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<String, TemplateError>> + Send + 'static,
  {
    self.async_slots.insert(name.into(), Arc::new(move || Box::pin(producer())));
    self
  }
  pub fn with_slot_resolver(mut self, resolver: TemplateSlotResolverService) -> Self {
    self.slot_resolver = Some(resolver);
    self
  }
  pub fn set_slot_resolver(&mut self, resolver: Option<TemplateSlotResolverService>) {
    self.slot_resolver = resolver;
  }
  pub(crate) fn from_resolved(
    components: Arc<ComponentLibrary>, hosts: Arc<HostRegistry>, limits: VmLimits, options: RenderOptions, scoped_components: Option<Arc<ScopedComponents>>, resolved_plan: Option<Arc<ResolvedPlan>>,
  ) -> Self {
    let base_components = (scoped_components.is_some() || resolved_plan.is_some()).then(|| Arc::clone(&components));
    let (max_component_depth, async_slots, slot_resolver, cancel) = (DEFAULT_MAX_COMPONENT_DEPTH, HashMap::new(), None, None);
    Self { components, hosts, limits, options, max_component_depth, async_slots, slot_resolver, scoped_components, resolved_plan, base_components, cancel }
  }
}

#[derive(Clone)]
enum PendingSource {
  AsyncSlot(AsyncSlotProducer),
  Resolver(TemplateSlotResolverService, Arc<str>),
}
#[derive(Clone)]
enum Seg {
  Ready(String),
  Pending(Option<Arc<SegBuf>>, PendingSource),
}
impl Seg {
  fn as_str(&self) -> Option<&str> {
    if let Self::Ready(s) = self { Some(s) } else { None }
  }
}

#[derive(Clone, Default)]
pub(crate) struct SegBuf {
  buf: String,
  segs: Vec<Seg>,
}
impl SegBuf {
  fn is_empty(&self) -> bool {
    self.segs.is_empty() && self.buf.is_empty()
  }
  fn approx_len(&self) -> usize {
    self.segs.iter().fold(self.buf.len(), |a, s| match s {
      Seg::Ready(t) => a.saturating_add(t.len()),
      Seg::Pending(fb, _) => a.saturating_add(1).saturating_add(fb.as_deref().map_or(0, Self::approx_len)),
    })
  }
  fn push_loading_text(&self, out: &mut String) {
    for s in &self.segs {
      match s {
        Seg::Ready(t) => out.push_str(t),
        Seg::Pending(Some(fb), _) => fb.push_loading_text(out),
        Seg::Pending(None, _) => {}
      }
    }
    out.push_str(&self.buf);
  }
  fn push_pending(&mut self, budget: &mut VmBudget, allow_async: bool, fb: Option<Arc<Self>>, source: PendingSource) -> Result<(), TemplateError> {
    if !allow_async {
      return Err(TemplateError::Render("template contains async slots; use render_to_string_async or render_stream".into()));
    }
    budget.charge_alloc(1usize.saturating_add(fb.as_deref().map_or(0, Self::approx_len)), SourceSpan::default())?;
    if !self.buf.is_empty() {
      self.segs.push(Seg::Ready(std::mem::take(&mut self.buf)));
    }
    self.segs.push(Seg::Pending(fb, source));
    Ok(())
  }
  fn append_from(&mut self, src: &Self, budget: &mut VmBudget, allow_async: bool) -> Result<(), TemplateError> {
    for seg in &src.segs {
      match seg {
        Seg::Ready(s) if !s.is_empty() => (budget.charge_alloc(s.len(), SourceSpan::default())?, self.buf.push_str(s)).1,
        Seg::Pending(fb, p) => self.push_pending(budget, allow_async, fb.clone(), p.clone())?,
        Seg::Ready(_) => {}
      }
    }
    if !src.buf.is_empty() {
      budget.charge_alloc(src.buf.len(), SourceSpan::default())?;
      self.buf.push_str(&src.buf);
    }
    Ok(())
  }
}

#[cold]
#[inline(never)]
fn write_escaped_slow(
  affix: (&str, &str), s: &str, precharged: usize, budget: &mut VmBudget, prog_span: (&ExecProgram, u32), buf: &mut String, escape_fn: fn(&str, &mut String),
) -> Result<(), TemplateError> {
  let ((prefix, suffix), (prog, span)) = (affix, prog_span);
  let (sp, min_len) = (prog.span(span), prefix.len().saturating_add(s.len()).saturating_add(suffix.len()));
  if min_len > precharged && min_len - precharged > budget.remaining_alloc() {
    return budget.charge_alloc(min_len - precharged, sp);
  }
  let before = buf.len();
  buf.push_str(prefix);
  escape_fn(s, buf);
  buf.push_str(suffix);
  budget.charge_extra(buf.len() - before, precharged, sp).inspect_err(|_| buf.truncate(before))
}

#[inline(always)]
fn write_escaped_fast<const ATTR: bool, const QUOTE: bool>(s: &str, precharged: usize, budget: &mut VmBudget, prog: &ExecProgram, span: u32, buf: &mut String) -> Result<(), TemplateError> {
  if !QUOTE && s.is_empty() {
    return Ok(());
  }
  let esc = if ATTR { write_escaped_attr } else { write_escaped_text };
  if s.len().saturating_mul(6).saturating_add(usize::from(QUOTE) * 2) <= budget.remaining_alloc().saturating_add(precharged) {
    let (before, q) = (buf.len(), QUOTE.then_some('"'));
    buf.extend(q);
    esc(s, buf);
    buf.extend(q);
    budget.sub_alloc_sat((buf.len() - before).saturating_sub(precharged));
    return Ok(());
  }
  let q = if QUOTE { "\"" } else { "" };
  write_escaped_slow((q, q), s, precharged, budget, (prog, span), buf, esc)
}

#[inline(never)]
fn write_sanitized_visit(s: &str, kind: SanitizedAttrKind, precharged: usize, budget: &mut VmBudget, prog: &ExecProgram, span: u32, buf: &mut String) -> Result<(), TemplateError> {
  let before = buf.len();
  if s.len().saturating_mul(6) <= budget.remaining_alloc().saturating_add(precharged) {
    kind.write_escaped(s, buf);
    budget.sub_alloc_sat((buf.len() - before).saturating_sub(precharged));
    return Ok(());
  }
  let mut credit = precharged;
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
  write_sanitized_visit(s, kind, precharged, budget, prog, span, buf)
}

#[inline]
fn write_str_ctx(s: &str, budget: &mut VmBudget, prog: &ExecProgram, span: u32, buf: &mut String, ctx: WriteCtx, precharged: usize) -> Result<(), TemplateError> {
  match ctx {
    Some(EscapeContext::Text) => write_escaped_fast::<false, false>(s, precharged, budget, prog, span, buf),
    Some(EscapeContext::AttrQuoted) => write_escaped_fast::<true, false>(s, precharged, budget, prog, span, buf),
    Some(EscapeContext::AttrUnquoted) => write_escaped_fast::<true, true>(s, precharged, budget, prog, span, buf),
    Some(EscapeContext::UrlAttr) => write_sanitized_charged(s, SanitizedAttrKind::Url, precharged, budget, prog, span, buf),
    Some(EscapeContext::SrcsetAttr) => write_sanitized_charged(s, SanitizedAttrKind::Srcset, precharged, budget, prog, span, buf),
    Some(EscapeContext::StyleAttr) => write_sanitized_charged(s, SanitizedAttrKind::Style, precharged, budget, prog, span, buf),
    None if !s.is_empty() => {
      budget.charge_extra(s.len(), precharged, prog.span(span))?;
      buf.push_str(s);
      Ok(())
    }
    None => Ok(()),
  }
}

#[inline(always)]
fn write_raw_charged(s: &str, quote: bool, budget: &mut VmBudget, prog: &ExecProgram, span: u32, buf: &mut String) -> Result<(), TemplateError> {
  let need = s.len() + usize::from(quote) * 2;
  if need > budget.remaining_alloc() {
    return budget.alloc_exceeded(prog.span(span));
  }
  budget.sub_alloc_sat(need);
  let q = quote.then_some('"');
  buf.extend(q);
  buf.push_str(s);
  buf.extend(q);
  Ok(())
}

#[inline]
fn write_null(budget: &mut VmBudget, prog: &ExecProgram, span: u32, buf: &mut String, ctx: WriteCtx) -> Result<(), TemplateError> {
  if ctx == Some(EscapeContext::AttrUnquoted) { write_raw_charged("\"\"", false, budget, prog, span, buf) } else { Ok(()) }
}

#[inline(always)]
fn write_i64(n: i64, budget: &mut VmBudget, prog: &ExecProgram, span: u32, buf: &mut String, ctx: WriteCtx) -> Result<(), TemplateError> {
  write_raw_charged(fmt_i64_buf(&mut [0u8; 21], n), ctx == Some(EscapeContext::AttrUnquoted), budget, prog, span, buf)
}

fn write_guarded_str(pq_quote: (&str, char), s: &str, precharged: usize, budget: &mut VmBudget, prog: &ExecProgram, span: u32, buf: &mut String) -> Result<(), TemplateError> {
  let (pq, quote) = pq_quote;
  budget.charge_str_fuel_lazy(s.len(), || prog.span(span))?;
  if is_blocked_fragment_id(s) {
    return Ok(());
  }
  let max_out = pq.len().saturating_add(quote.len_utf8()).saturating_add(s.len().saturating_mul(6));
  if max_out <= budget.remaining_alloc().saturating_add(precharged) {
    let before = buf.len();
    buf.push_str(pq);
    write_escaped_attr(s, buf);
    buf.push(quote);
    budget.sub_alloc_sat((buf.len() - before).saturating_sub(precharged));
    return Ok(());
  }
  write_escaped_slow((pq, quote.encode_utf8(&mut [0u8; 4])), s, precharged, budget, (prog, span), buf, write_escaped_attr)
}

#[cold]
#[inline(never)]
fn format_slow_val(v: &TemplateValue, budget: &mut VmBudget, sp: SourceSpan) -> Result<(String, usize), TemplateError> {
  if matches!(v, TemplateValue::Float(_)) {
    Ok((format!("{v}"), 0))
  } else {
    format_compound_value(v, budget, sp).map(|s| {
      let len = s.len();
      (s, len)
    })
  }
}

#[cold]
#[inline(never)]
fn write_val_slow(w: WriteCtx, v: &TemplateValue, budget: &mut VmBudget, prog: &ExecProgram, span: u32, buf: &mut String) -> Result<(), TemplateError> {
  let (s, pre) = format_slow_val(v, budget, prog.span(span))?;
  write_str_ctx(&s, budget, prog, span, buf, w, pre)
}

#[inline]
fn write_val(w: WriteCtx, v: &TemplateValue, budget: &mut VmBudget, prog: &ExecProgram, span: u32, buf: &mut String) -> Result<(), TemplateError> {
  match v {
    TemplateValue::String(s) => write_str_ctx(s, budget, prog, span, buf, w, 0),
    TemplateValue::Int(n) => write_i64(*n, budget, prog, span, buf, w),
    TemplateValue::Null => write_null(budget, prog, span, buf, w),
    TemplateValue::Bool(b) => write_raw_charged(if *b { "true" } else { "false" }, w == Some(EscapeContext::AttrUnquoted), budget, prog, span, buf),
    other => write_val_slow(w, other, budget, prog, span, buf),
  }
}

#[inline]
fn write_fast_val(w: WriteCtx, v: &FastVal<'_, '_>, budget: &mut VmBudget, prog: &ExecProgram, span: u32, buf: &mut String) -> Result<(), TemplateError> {
  match v {
    FastVal::Null => write_null(budget, prog, span, buf, w),
    FastVal::Bool(b) => write_raw_charged(if *b { "true" } else { "false" }, w == Some(EscapeContext::AttrUnquoted), budget, prog, span, buf),
    FastVal::Int(n) => write_i64(*n, budget, prog, span, buf, w),
    FastVal::Float(f) => write_val_slow(w, &TemplateValue::Float(*f), budget, prog, span, buf),
    FastVal::Str(s) => write_str_ctx(s, budget, prog, span, buf, w, 0),
    _ => v.as_tv().map_or(Ok(()), |tv| write_val(w, tv, budget, prog, span, buf)),
  }
}

fn write_guarded_fast(pq: &str, quote: char, v: &FastVal<'_, '_>, budget: &mut VmBudget, prog: &ExecProgram, span: u32, buf: &mut String) -> Result<(), TemplateError> {
  if let Some(s) = v.as_str() {
    return write_guarded_str((pq, quote), s, 0, budget, prog, span, buf);
  }
  let (sp, mut num) = (prog.span(span), [0u8; 21]);
  let scalar = match *v {
    FastVal::Null => return Ok(()),
    FastVal::Bool(b) => {
      if b {
        "true"
      } else {
        "false"
      }
    }
    FastVal::Int(n) => fmt_i64_buf(&mut num, n),
    _ => {
      let tmp_f;
      let tv = if let FastVal::Float(f) = *v {
        tmp_f = TemplateValue::Float(f);
        &tmp_f
      } else if let Some(t) = v.as_tv() {
        t
      } else {
        return Ok(());
      };
      let (s, pre) = format_slow_val(tv, budget, sp)?;
      return write_guarded_str((pq, quote), &s, pre, budget, prog, span, buf);
    }
  };
  budget.charge_fuel(1, sp)?;
  budget.charge_alloc(pq.len().saturating_add(scalar.len()).saturating_add(quote.len_utf8()), sp)?;
  buf.push_str(pq);
  buf.push_str(scalar);
  buf.push(quote);
  Ok(())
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

struct SlotScope<'a> {
  prog: &'a ExecProgram,
  slots: &'a [ComponentSlot],
  states: &'a [RefCell<SlotState>],
  slot_map: Option<&'a [u16]>,
  parent: EvalFrame<'a>,
}
impl<'a> SlotScope<'a> {
  #[inline(always)]
  fn find_lazy<'k>(&self, outlet_idx: u32, key: impl FnOnce() -> &'k str) -> Option<(usize, &'a ComponentSlot)> {
    let idx = if let Some(&mapped) = self.slot_map.and_then(|m| m.get(outlet_idx as usize)) {
      (mapped != u16::MAX).then_some(mapped as usize)?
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
}
impl<'a> EvalCtx<'a> {
  pub(crate) fn from_render_context(c: &'a RenderContext) -> Self {
    let over = c.base_components.as_ref().is_some_and(|b| !Arc::ptr_eq(b, &c.components));
    let (components, hosts, limits, max_component_depth, max_output_bytes) = (&*c.components, &*c.hosts, c.limits, c.max_component_depth, c.options.max_output_bytes);
    let (async_slots, slot_resolver, scoped_components) = (Some(&c.async_slots), c.slot_resolver.as_ref().filter(|r| r.has_providers()), c.scoped_components.as_deref());
    let (resolved_plan, components_overridden, cancel) = ((!over).then_some(c.resolved_plan.as_deref()).flatten(), over, c.cancel.as_ref());
    Self { components, hosts, limits, max_component_depth, max_output_bytes, async_slots, slot_resolver, scoped_components, resolved_plan, components_overridden, cancel }
  }
}

const COMP_CACHE_SIZE: usize = 32;
#[inline]
fn comp_cache_slot(prog_ptr: *const ExecProgram, call_idx: u32) -> usize {
  let h = (prog_ptr as usize).wrapping_mul(0x9e37_79b9) ^ (call_idx as usize).wrapping_mul(0x517c_c1b7);
  ((h >> 6) ^ h) & (COMP_CACHE_SIZE - 1)
}

#[derive(Clone, Copy)]
struct CachedCall<'a>(*const ExecProgram, *const ScopeMap, bool, u32, &'a CompiledTemplate, &'a ExecProgram, Option<&'a Path>, [u16; 8], u8, [u16; 8], u8);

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
      return Err(TemplateError::vm(VmErrorKind::DepthExceeded { limit: self.ctx.limits.max_depth }, sp));
    }
    self.op_depth += 1;
    let r = f(self);
    self.op_depth -= 1;
    r
  }
  #[inline]
  fn exec_maybe_batched(&mut self, range: OpRange, extra_fuel: u64, batch: BlockBatch, frame: EvalFrame<'_>, out: &mut SegBuf) -> Result<(), TemplateError> {
    let total_fuel = extra_fuel + u64::from(batch.static_fuel);
    if batch.straight_line && !self.raw_attr_mode && self.budget.try_commit_batch(total_fuel, batch.static_bytes as usize, usize::from(batch.max_depth)) {
      return exec_straight_line(frame.prog.ops_slice(range), frame.prog, frame.env, self.ctx.hosts, self.budget, &mut out.buf);
    }
    if extra_fuel > 0 {
      self.budget.charge_fuel(extra_fuel, SourceSpan::default())?;
    }
    self.exec_ops(frame.prog.ops_slice(range), frame, out)
  }
  fn eval_buffered(&mut self, range: OpRange, frame: EvalFrame<'_>, sp: SourceSpan, raw_attr: bool, allow_async: bool, bump_depth: bool) -> Result<SegBuf, TemplateError> {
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
    &mut self, range: OpRange, frame: EvalFrame<'_>, out: &mut SegBuf, sp: SourceSpan, f: impl FnOnce(&mut Self, &str, &mut SegBuf) -> Result<T, TemplateError>,
  ) -> Result<T, TemplateError> {
    let tmp = self.eval_buffered(range, frame, sp, true, false, false)?;
    let res = f(self, &tmp.buf, out);
    if self.scratch.buf.capacity() < tmp.buf.capacity() {
      self.scratch = tmp;
    }
    res
  }
  #[inline(always)]
  fn eval_child(&mut self, t: ChildTarget<'_>, props: Props<'_>, slots: Option<&SlotScope<'_>>, out: &mut SegBuf) -> Result<(), TemplateError> {
    if t.1.root_batch.straight_line && t.1.max_slots == 0 && t.1.fm_bindings.is_empty() && t.0.prop_schema.is_empty() && !self.raw_attr_mode && self.depth < self.ctx.max_component_depth {
      self.budget.check_cancelled(SourceSpan::default())?;
      if self.budget.try_commit_batch(1 + u64::from(t.1.root_batch.static_fuel), t.1.root_batch.static_bytes as usize, usize::from(t.1.root_batch.max_depth)) {
        return exec_straight_line(t.1.ops_slice(t.1.root_range), t.1, &EvalEnv::with_table(props, None, &[]), self.ctx.hosts, self.budget, &mut out.buf);
      }
    }
    self.depth += 1;
    let res = self.eval_tpl(t.0, t.1, t.2, t.3, props, slots, out);
    self.depth -= 1;
    res
  }
  #[allow(clippy::too_many_arguments)]
  fn eval_tpl(
    &mut self, tpl: &CompiledTemplate, prog: &ExecProgram, cur_path: Option<&Path>, plan_node: Option<u32>, props: Props<'_>, slots: Option<&SlotScope<'_>>, out: &mut SegBuf,
  ) -> Result<(), TemplateError> {
    self.budget.check_cancelled(SourceSpan::default())?;
    if self.depth > self.ctx.max_component_depth {
      return Err(TemplateError::Render(format!("maximum component nesting depth ({}) exceeded", self.ctx.max_component_depth)));
    }
    let prop_schema = (!tpl.prop_schema.is_empty()).then_some(&tpl.prop_schema);
    if prog.max_slots == 0 && prog.fm_bindings.is_empty() && prog.root_batch.straight_line && !self.raw_attr_mode {
      let env = EvalEnv::with_table(props, prop_schema, &[]);
      if self.budget.try_commit_batch(1 + u64::from(prog.root_batch.static_fuel), prog.root_batch.static_bytes as usize, usize::from(prog.root_batch.max_depth)) {
        return exec_straight_line(prog.ops_slice(prog.root_range), prog, &env, self.ctx.hosts, self.budget, &mut out.buf);
      }
    }
    self.budget.charge_fuel(1, SourceSpan::default())?;
    let scope = FrameScope(cur_path, (plan_node.is_none() && !tpl.imports.is_empty()).then(|| self.ctx.scoped_components.zip(cur_path).and_then(|(sc, p)| sc.scope_map(p))).flatten());
    if prog.max_slots == 0 && prog.fm_bindings.is_empty() {
      let env = EvalEnv::with_table(props, prop_schema, &[]);
      return self.exec_ops(prog.ops_slice(prog.root_range), EvalFrame { prog, scope, plan_node, env: &env, slots }, out);
    }
    self.eval_tpl_with_slots(tpl, prog, scope, plan_node, props, slots, out)
  }
  #[inline(never)]
  #[allow(clippy::too_many_arguments)]
  fn eval_tpl_with_slots(
    &mut self, tpl: &CompiledTemplate, prog: &ExecProgram, scope: FrameScope<'_>, plan_node: Option<u32>, props: Props<'_>, slots: Option<&SlotScope<'_>>, out: &mut SegBuf,
  ) -> Result<(), TemplateError> {
    let ps = (!tpl.prop_schema.is_empty()).then_some(&tpl.prop_schema);
    let fm = (!prog.fm_bindings.is_empty()).then(|| run_frontmatter(prog, tpl.fm_slots, props, ps, self.ctx.hosts, self.budget)).transpose()?;
    let mut table = SlotTable::new_budgeted(prog.max_slots as usize, self.budget, SourceSpan::default())?;
    if let Some(ref fm) = fm {
      fill_slot_table(&mut table, fm);
    }
    let env = EvalEnv::with_table(props, ps, &table);
    self.exec_maybe_batched(prog.root_range, 0, prog.root_batch, EvalFrame { prog, scope, plan_node, env: &env, slots }, out)
  }
  fn run_loop_slice<'b>(&mut self, lp_idx: u32, sp: SourceSpan, slice: &'b [TemplateValue], frame: EvalFrame<'b>, out: &mut SegBuf) -> Result<(), TemplateError> {
    let (_, item_slot, index_slot, _, body, _, est_body_bytes, batch) = frame.prog.loops[lp_idx as usize];
    if est_body_bytes > 0 {
      out.buf.reserve(slice.len().saturating_mul(est_body_bytes as usize).min(self.budget.remaining_alloc()));
    }
    let mut table = SlotTable::from_slice_budgeted(frame.env.slot_table_slice(), self.budget, sp)?;
    let slot_buf: &mut [SlotVal<'b>] = &mut table;
    let (item_idx, idx_slot, can_batch, body_ops) =
      (item_slot as usize, index_slot.map(|s| s as usize).filter(|&s| s < slot_buf.len()), batch.straight_line && !self.raw_attr_mode, frame.prog.ops_slice(body));
    let has_item = item_idx < slot_buf.len();
    self.with_op_depth(sp, |e| {
      let mut i = 0;
      let bind = |slots: &mut [SlotVal<'b>], idx: usize, elem: &'b TemplateValue| {
        if let Some(s) = idx_slot {
          slots[s] = SlotVal::Int(idx as i64);
        }
        if has_item {
          slots[item_idx] = SlotVal::Ref(elem);
        }
      };
      while i < slice.len() {
        if can_batch {
          let chunk = e.budget.charge_loop_batch(slice.len() - i, u64::from(batch.static_fuel), batch.static_bytes as usize, usize::from(batch.max_depth), sp)?;
          if chunk > 0 {
            let (prog, hosts, buf) = (frame.prog, e.ctx.hosts, &mut out.buf);
            for elem in &slice[i..i + chunk] {
              bind(slot_buf, i, elem);
              let iter_env = frame.env.rebind_table(slot_buf);
              for &op in body_ops {
                exec_leaf_op::<true>(op, prog, &iter_env, slot_buf, hosts, e.budget, buf, false)?;
              }
              i += 1;
            }
            continue;
          }
        }
        e.budget.charge_loop_iteration(sp)?;
        bind(slot_buf, i, &slice[i]);
        let iter_env = frame.env.rebind_table(slot_buf);
        e.exec_ops(body_ops, EvalFrame { env: &iter_env, ..frame }, out)?;
        i += 1;
      }
      Ok(())
    })
  }
  fn exec_ops(&mut self, ops: &[ExecOp], frame: EvalFrame<'_>, out: &mut SegBuf) -> Result<(), TemplateError> {
    let EvalFrame { prog, env, slots, .. } = frame;
    let (slot_slice, hosts) = (env.slot_table_slice(), self.ctx.hosts);
    for &op in ops {
      match op {
        ExecOp::GuardedAttr(idx) if let (pq_sp, quote, GuardedTarget::Parts(parts), span) = prog.guarded[idx as usize] => {
          self.budget.charge_fuel(1, SourceSpan::default())?;
          let pq = prog.pool_str(pq_sp);
          self.with_buffered_str(parts, frame, out, prog.span(span), |e, combined, dst| write_guarded_str((pq, quote), combined, combined.len(), e.budget, prog, span, &mut dst.buf))?;
        }
        ExecOp::StaticHtml(_) | ExecOp::WriteRef { .. } | ExecOp::WriteLocalAddInt { .. } | ExecOp::WriteLocalFieldTernary(_) | ExecOp::WriteExpr { .. } | ExecOp::GuardedAttr(_) => {
          exec_leaf_op::<false>(op, prog, env, slot_slice, hosts, self.budget, &mut out.buf, self.raw_attr_mode)?
        }
        ExecOp::BatchRun(idx) => {
          let (range, batch) = prog.batches[idx as usize];
          self.exec_maybe_batched(range, 0, batch, frame, out)?;
        }
        ExecOp::SanitizedAttr(idx) => {
          self.budget.charge_fuel(1, SourceSpan::default())?;
          let (kind, parts, span) = prog.sanitized[idx as usize];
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
          self.budget.charge_fuel(1, SourceSpan::default())?;
          let (iter_prog, _, _, span, _, else_range, _, _) = prog.loops[idx as usize];
          let sp = prog.span(span);
          let val = eval_expr_prog(prog, iter_prog, env, hosts, self.budget, sp, false)?;
          let slice: &[TemplateValue] = match &val {
            FastVal::Borrowed(TemplateValue::List(xs)) | FastVal::Local(TemplateValue::List(xs)) => xs,
            FastVal::Owned(b) if let TemplateValue::List(xs) = b.as_ref() => xs,
            FastVal::Null => &[],
            o => return Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot iterate over {}", o.type_name())), sp)),
          };
          if slice.is_empty() { self.with_op_depth(sp, |e| e.exec_ops(prog.ops_slice(else_range), frame, out))? } else { self.run_loop_slice(idx, sp, slice, frame, out)? }
        }
        ExecOp::SlotOutlet(idx) => {
          self.budget.charge_fuel(1, SourceSpan::default())?;
          if let Some(slot_scope) = slots
            && let Some((slot_idx, slot_info)) = slot_scope.find_lazy(idx, || prog.slots[idx as usize].0.map_or(DEFAULT_SLOT, |n| prog.pool_str(n)))
          {
            if slot_scope.states.is_empty() {
              let (seg_idx, before) = (out.segs.len(), out.buf.len());
              if slot_info.2.straight_line
                && !self.raw_attr_mode
                && self.op_depth < self.ctx.limits.max_depth
                && self.budget.try_commit_batch(u64::from(slot_info.2.static_fuel), slot_info.2.static_bytes as usize, usize::from(slot_info.2.max_depth))
              {
                exec_straight_line(slot_scope.parent.prog.ops_slice(slot_info.1), slot_scope.parent.prog, slot_scope.parent.env, hosts, self.budget, &mut out.buf)?;
              } else {
                self.with_op_depth(SourceSpan::default(), |e| e.exec_maybe_batched(slot_info.1, 0, slot_info.2, slot_scope.parent, out))?;
              }
              if out.segs.len() == seg_idx && out.buf.len() == before {
                self.exec_slot_fallback(idx, frame, out)?;
              }
            } else {
              self.exec_slot_buffered(idx, slot_idx, slot_info, frame, slot_scope, out)?;
            }
          } else {
            self.exec_slot_fallback(idx, frame, out)?;
          }
        }
        ExecOp::ComponentCall(idx) => {
          self.budget.charge_fuel(1, SourceSpan::default())?;
          self.exec_component_call(idx, frame, out)?;
        }
      }
    }
    Ok(())
  }
  fn eval_async_fallback(&mut self, fallback: OpRange, frame: EvalFrame<'_>) -> Result<Option<Arc<SegBuf>>, TemplateError> {
    if fallback.0 >= fallback.1 || !self.allow_async || self.depth >= self.ctx.max_component_depth {
      return Ok(None);
    }
    if let [ExecOp::StaticHtml(sp)] = frame.prog.ops_slice(fallback) {
      self.budget.charge_fuel(1, SourceSpan::default())?;
      if sp.1 > 0 {
        self.budget.charge_alloc(sp.1 as usize, SourceSpan::default())?;
      }
      return Ok((sp.1 > 0).then(|| Arc::new(SegBuf { buf: frame.prog.pool_str(*sp).to_owned(), segs: Vec::new() })));
    }
    let tmp = self.eval_buffered(fallback, frame, SourceSpan::default(), false, true, true)?;
    Ok((!tmp.is_empty()).then(|| Arc::new(tmp)))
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
          SlotState::Buffered(Box::new(SegBuf { buf: out.buf[start_pos..].to_owned(), segs: Vec::new() }))
        } else {
          let first = matches!(&out.segs[seg_idx], Seg::Ready(s) if s.len() > start_pos).then(|| Seg::Ready(out.segs[seg_idx].as_str().unwrap_or("")[start_pos..].to_owned()));
          SlotState::Buffered(Box::new(SegBuf { buf: out.buf.clone(), segs: first.into_iter().chain(out.segs[seg_idx + 1..].iter().cloned()).collect() }))
        };
        produced
      }
    };
    if !handled {
      self.exec_slot_fallback(idx, frame, out)?;
    }
    Ok(())
  }
  #[inline(never)]
  fn exec_slot_fallback(&mut self, idx: u32, frame: EvalFrame<'_>, out: &mut SegBuf) -> Result<(), TemplateError> {
    let (name, fallback) = frame.prog.slots[idx as usize];
    let key = name.map_or(DEFAULT_SLOT, |n| frame.prog.pool_str(n));
    let pending = self
      .ctx
      .async_slots
      .and_then(|m| m.get(key))
      .map(|p| PendingSource::AsyncSlot(Arc::clone(p)))
      .or_else(|| name.map(|n| frame.prog.pool_str(n)).and_then(|s| self.ctx.slot_resolver.filter(|r| r.has_provider_for(s)).map(|r| PendingSource::Resolver(r.clone(), Arc::<str>::from(s)))));
    if let Some(src) = pending {
      let fb = self.eval_async_fallback(fallback, frame)?;
      out.push_pending(self.budget, self.allow_async, fb, src)?;
    } else if fallback.0 < fallback.1 {
      self.depth += 1;
      let r = self.with_op_depth(SourceSpan::default(), |e| e.exec_ops(frame.prog.ops_slice(fallback), frame, out));
      self.depth -= 1;
      r?;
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
    let cache_slot = comp_cache_slot(prog_ptr, idx);
    if let Some(h) = self.comp_cache.as_deref().and_then(|c| c[cache_slot].as_ref()).filter(|h| h.0 == prog_ptr && h.3 == idx && h.1 == scope_map_ptr && h.2 == allow_flat) {
      let (target, plen, slen) = (ChildTarget(h.4, h.5, h.6, None), if comp.props.len() > 1 { h.8 as usize } else { 0 }, if !comp.slots.is_empty() { h.10 as usize } else { 0 });
      if plen == 0 && slen == 0 {
        return self.dispatch_component_call(frame, comp, target, None, None, out);
      }
      let (pbuf, sbuf) = (h.7, h.9);
      return self.dispatch_component_call(frame, comp, target, (plen > 0).then_some(&pbuf[..plen]), (slen > 0).then_some(&sbuf[..slen]), out);
    }
    let (mut pbuf, mut sbuf) = ([u16::MAX; 8], [u16::MAX; 8]);
    let (target, plen, slen) = self.resolve_component_miss(prog, idx, cache_slot, scope, allow_flat, comp, &mut pbuf, &mut sbuf)?;
    self.dispatch_component_call(frame, comp, target, (plen > 0).then_some(&pbuf[..plen as usize]), (slen > 0).then_some(&sbuf[..slen as usize]), out)
  }
  #[inline(always)]
  fn dispatch_component_call(
    &mut self, frame: EvalFrame<'_>, comp: &ComponentExec, target: ChildTarget<'_>, prop_map: Option<&[u16]>, slot_map: Option<&[u16]>, out: &mut SegBuf,
  ) -> Result<(), TemplateError> {
    if comp.slots.is_empty() {
      return self.dispatch_component_props(frame, comp, target, prop_map, None, out);
    }
    if target.1.single_use_slots {
      return self.dispatch_component_props(frame, comp, target, prop_map, Some(&SlotScope { prog: frame.prog, slots: &comp.slots, states: &[], slot_map, parent: frame }), out);
    }
    let states = InlineSlots::<_, 4>::new_with(comp.slots.len(), std::mem::size_of::<RefCell<SlotState>>(), || RefCell::new(SlotState::Unrendered), self.budget, SourceSpan::default())?;
    self.dispatch_component_props(frame, comp, target, prop_map, Some(&SlotScope { prog: frame.prog, slots: &comp.slots, states: &states, slot_map, parent: frame }), out)
  }
  #[inline]
  fn dispatch_component_props(
    &mut self, frame: EvalFrame<'_>, comp: &ComponentExec, target: ChildTarget<'_>, prop_map: Option<&[u16]>, slot_scope: Option<&SlotScope<'_>>, out: &mut SegBuf,
  ) -> Result<(), TemplateError> {
    match comp.props.as_slice() {
      [] => self.eval_child(target, Props::Empty, slot_scope, out),
      [(k, v)] => {
        let val = self.resolve_fast_prop_arg(frame.prog, v, frame.env, frame.env.slot_table_slice())?;
        self.eval_child(target, Props::Single(frame.prog.pool_str(*k), val.as_ref()), slot_scope, out)
      }
      _ => self.exec_component_multi_props(frame, comp, target, prop_map, slot_scope, out),
    }
  }
  #[cold]
  #[inline(never)]
  #[allow(clippy::too_many_arguments)]
  fn resolve_component_miss(
    &mut self, prog: &ExecProgram, idx: u32, cache_slot: usize, scope: FrameScope<'_>, allow_flat: bool, comp: &ComponentExec, pbuf: &mut [u16; 8], sbuf: &mut [u16; 8],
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
    let (mut plen, mut slen) = (0u8, 0u8);
    if !comp.has_dup_props && !comp.has_props_key && comp.props.len() > 1 && comp.props.len() <= u16::MAX as usize && (1..=8).contains(&cprog.prop_names.len()) {
      fill_prop_map(prog, &comp.props, cprog, pbuf);
      plen = cprog.prop_names.len() as u8;
    }
    if !comp.slots.is_empty() && comp.slots.len() < u16::MAX as usize && (1..=8).contains(&cprog.slots.len()) {
      fill_slot_map(prog, &comp.slots, cprog, sbuf);
      slen = cprog.slots.len() as u8;
    }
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
        SimpleVal::Val(v) => Cow::Borrowed(v),
        SimpleVal::Int(n) => Cow::Owned(TemplateValue::Int(n)),
        SimpleVal::Null => Cow::Borrowed(&NULL_VALUE),
      }),
      FastPropArg::Expr { prog_idx, span } => {
        let sp = prog.span(*span);
        eval_expr_prog(prog, *prog_idx, env, self.ctx.hosts, self.budget, sp, false)?.into_cow_budgeted(self.budget, sp)
      }
    }
  }
  #[inline(always)]
  fn exec_mapped_stack<const N: usize>(
    &mut self, frame: EvalFrame<'_>, props: &[(StrSpan, FastPropArg)], target: ChildTarget<'_>, prop_map: Option<&[u16]>, slot_scope: Option<&SlotScope<'_>>, out: &mut SegBuf,
  ) -> Result<(), TemplateError> {
    let (slot_slice, mut vals) = (frame.env.slot_table_slice(), [const { Cow::Borrowed(&NULL_VALUE) }; N]);
    for (dst, (_, v)) in vals.iter_mut().zip(props) {
      *dst = self.resolve_fast_prop_arg(frame.prog, v, frame.env, slot_slice)?;
    }
    self.eval_child(target, Props::Mapped(&MappedProps(frame.prog, props, &vals[..props.len()], prop_map)), slot_scope, out)
  }
  fn exec_component_multi_props(
    &mut self, frame: EvalFrame<'_>, comp: &ComponentExec, target: ChildTarget<'_>, prop_map: Option<&[u16]>, slot_scope: Option<&SlotScope<'_>>, out: &mut SegBuf,
  ) -> Result<(), TemplateError> {
    let (props, slot_slice) = (comp.props.as_slice(), frame.env.slot_table_slice());
    if !comp.has_dup_props {
      return match props.len() {
        2 => self.exec_mapped_stack::<2>(frame, props, target, prop_map, slot_scope, out),
        3 => self.exec_mapped_stack::<3>(frame, props, target, prop_map, slot_scope, out),
        4 => self.exec_mapped_stack::<4>(frame, props, target, prop_map, slot_scope, out),
        5..=8 => self.exec_mapped_stack::<8>(frame, props, target, prop_map, slot_scope, out),
        _ => {
          self.budget.charge_alloc(props.len().saturating_mul(std::mem::size_of::<Cow<'_, TemplateValue>>()), SourceSpan::default())?;
          let vals = props.iter().map(|(_, v)| self.resolve_fast_prop_arg(frame.prog, v, frame.env, slot_slice)).collect::<Result<Vec<_>, _>>()?;
          self.eval_child(target, Props::Mapped(&MappedProps(frame.prog, props, &vals, prop_map)), slot_scope, out)
        }
      };
    }
    self.budget.charge_alloc(props.len().saturating_mul(std::mem::size_of::<(&str, Cow<'_, TemplateValue>)>()), SourceSpan::default())?;
    let mut pairs: Vec<(&str, Cow<'_, TemplateValue>)> = Vec::with_capacity(props.len());
    for &(kspan, ref v) in props {
      let (k, val) = (frame.prog.pool_str(kspan), self.resolve_fast_prop_arg(frame.prog, v, frame.env, slot_slice)?);
      if let Some((_, slot)) = pairs.iter_mut().find(|(ek, _)| *ek == k) { *slot = val } else { pairs.push((k, val)) }
    }
    self.eval_child(target, Props::Slice(&pairs), slot_scope, out)
  }
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn write_expr_val(
  prog: &ExecProgram, span: u32, expr_idx: u32, env: &EvalEnv<'_, '_>, hosts: &HostRegistry, budget: &mut VmBudget, ctx: WriteCtx, skip_fuel: bool, buf: &mut String,
) -> Result<(), TemplateError> {
  let val = eval_expr_prog(prog, expr_idx, env, hosts, budget, prog.span(span), skip_fuel)?;
  write_fast_val(ctx, &val, budget, prog, span, buf)
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn exec_leaf_op<const FAST: bool>(
  op: ExecOp, prog: &ExecProgram, env: &EvalEnv<'_, '_>, slot_slice: &[SlotVal<'_>], hosts: &HostRegistry, budget: &mut VmBudget, buf: &mut String, raw_attr: bool,
) -> Result<(), TemplateError> {
  let eff = |ctx: WriteCtx| if FAST || !raw_attr { ctx } else { None };
  match op {
    ExecOp::StaticHtml(span) => {
      if !FAST {
        budget.charge_fuel(1, SourceSpan::default())?;
      }
      if span.1 > 0 {
        if !FAST {
          budget.charge_alloc(span.1 as usize, SourceSpan::default())?;
        }
        buf.push_str(prog.pool_str(span));
      }
    }
    ExecOp::WriteRef { target: crate::ir::SimpleRef::LocalField(slot, field), ctx, span } if FAST => {
      let fname = prog.pool_str(field);
      match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
        SlotVal::Ref(TemplateValue::Map(m)) => match m.get(fname) {
          Some(TemplateValue::String(s)) if ctx == Some(EscapeContext::Text) => write_escaped_fast::<false, false>(s, 0, budget, prog, span, buf)?,
          Some(TemplateValue::String(s)) if ctx == Some(EscapeContext::UrlAttr) => write_sanitized_charged(s, SanitizedAttrKind::Url, 0, budget, prog, span, buf)?,
          Some(TemplateValue::Int(n)) => write_i64(*n, budget, prog, span, buf, ctx)?,
          Some(v) => write_val(ctx, v, budget, prog, span, buf)?,
          None => write_null(budget, prog, span, buf, ctx)?,
        },
        SlotVal::Empty | SlotVal::Ref(TemplateValue::Null) => write_null(budget, prog, span, buf, ctx)?,
        other => write_fast_val(ctx, &eval_slot_field(other, fname, prog.span(span))?, budget, prog, span, buf)?,
      }
    }
    ExecOp::WriteRef { target, ctx, span } => {
      let wctx = eff(ctx);
      let val = if FAST { eval_simple_ref::<1, false>(budget, target, prog, env, slot_slice, span)? } else { eval_simple_ref::<1, true>(budget, target, prog, env, slot_slice, span)? };
      match val {
        SimpleVal::Val(tv) => write_val(wctx, tv, budget, prog, span, buf)?,
        SimpleVal::Int(n) => write_i64(n, budget, prog, span, buf, wctx)?,
        SimpleVal::Null => write_null(budget, prog, span, buf, wctx)?,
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
        if !FAST {
          let sp = prog.span(span);
          budget.check_depth(2, sp)?;
          budget.charge_fuel(4, sp)?;
        }
        write_i64(sum, budget, prog, span, buf, wctx)?;
      } else {
        if !FAST {
          budget.charge_fuel(1, SourceSpan::default())?;
        }
        write_expr_val(prog, span, fallback_prog, env, hosts, budget, wctx, FAST, buf)?;
      }
    }
    ExecOp::WriteLocalFieldTernary(idx) => {
      let (slot, field_sp, then_prog, else_prog, then_str, else_str, has_pre, ctx, span) = prog.ternaries[idx as usize];
      if !FAST {
        let sp = prog.span(span);
        budget.check_depth(2, sp)?;
        budget.charge_fuel(5, sp)?;
      }
      let truthy = slot_field_truthy(slot_slice, slot, prog.pool_str(field_sp), || prog.span(span))?;
      if has_pre && (FAST || !raw_attr) {
        let chosen = prog.pool_str(if truthy { then_str } else { else_str });
        if !chosen.is_empty() {
          write_raw_charged(chosen, false, budget, prog, span, buf)?;
        }
      } else {
        write_expr_val(prog, span, if truthy { then_prog } else { else_prog }, env, hosts, budget, eff(ctx), true, buf)?;
      }
    }
    ExecOp::WriteExpr { prog_idx, ctx, span } => {
      if !FAST {
        budget.charge_fuel(1, SourceSpan::default())?;
      }
      write_expr_val(prog, span, prog_idx, env, hosts, budget, eff(ctx), FAST, buf)?;
    }
    ExecOp::GuardedAttr(idx) => {
      let (pq_sp, quote, target, span) = prog.guarded[idx as usize];
      if let GuardedTarget::Ref(r) = target {
        let pq = prog.pool_str(pq_sp);
        match if FAST { eval_simple_ref::<1, false>(budget, r, prog, env, slot_slice, span)? } else { eval_simple_ref::<1, true>(budget, r, prog, env, slot_slice, span)? } {
          SimpleVal::Val(TemplateValue::String(s)) => write_guarded_str((pq, quote), s, 0, budget, prog, span, buf)?,
          SimpleVal::Val(v) => write_guarded_fast(pq, quote, &FastVal::from_local(v), budget, prog, span, buf)?,
          SimpleVal::Int(n) => write_guarded_fast(pq, quote, &FastVal::Int(n), budget, prog, span, buf)?,
          SimpleVal::Null => {}
        }
      }
    }
    _ => {}
  }
  Ok(())
}

fn exec_straight_line(ops: &[ExecOp], prog: &ExecProgram, env: &EvalEnv<'_, '_>, hosts: &HostRegistry, budget: &mut VmBudget, buf: &mut String) -> Result<(), TemplateError> {
  let slot_slice = env.slot_table_slice();
  for &op in ops {
    exec_leaf_op::<true>(op, prog, env, slot_slice, hosts, budget, buf, false)?;
  }
  Ok(())
}

#[inline(always)]
fn slot_field_truthy(slot_slice: &[SlotVal<'_>], slot: u32, field: &str, sp: impl FnOnce() -> SourceSpan) -> Result<bool, TemplateError> {
  Ok(match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
    SlotVal::Ref(TemplateValue::Map(m)) => m.get(field).is_some_and(TemplateValue::is_truthy),
    SlotVal::Empty | SlotVal::Ref(TemplateValue::Null) => false,
    other => eval_slot_field(other, field, sp())?.is_truthy(),
  })
}

#[inline(always)]
fn check_not_cancelled(cancel: Option<&Arc<AtomicBool>>) -> Result<(), TemplateError> {
  if cancel.is_some_and(|f| f.load(AtomicOrdering::Acquire)) { Err(TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default())) } else { Ok(()) }
}

#[derive(Clone, Default)]
pub(crate) struct SlotErrorStore {
  errors: Arc<Mutex<Vec<TemplateError>>>,
  cancelled: Arc<AtomicBool>,
}
impl SlotErrorStore {
  fn record(&self, err: TemplateError) {
    let is_cancel = matches!(err, TemplateError::Vm { kind: VmErrorKind::Cancelled, .. });
    if is_cancel {
      self.cancelled.store(true, AtomicOrdering::Release);
    }
    let mut g = lock::lock(&self.errors);
    if is_cancel || g.len() < 64 {
      g.push(err);
    }
  }
  fn take_first(&self, pred: impl Fn(&TemplateError) -> bool) -> Option<TemplateError> {
    let mut g = lock::lock(&self.errors);
    g.iter().position(pred).map(|i| g.remove(i))
  }
  fn take_cancelled(&self) -> Option<TemplateError> {
    self
      .cancelled
      .load(AtomicOrdering::Acquire)
      .then(|| self.take_first(|e| matches!(e, TemplateError::Vm { kind: VmErrorKind::Cancelled, .. })).unwrap_or_else(|| TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default())))
  }
}

fn poll_cancellable<T>(cancel: Option<&Arc<AtomicBool>>, slot_errors: Option<&SlotErrorStore>, poll_inner: impl FnOnce() -> Poll<T>) -> Result<Poll<T>, TemplateError> {
  let check = || slot_errors.and_then(SlotErrorStore::take_cancelled).or_else(|| check_not_cancelled(cancel).err()).map_or(Ok(()), Err);
  check()?;
  let poll = poll_inner();
  check()?;
  Ok(poll)
}

enum StreamInner {
  Ready(Option<String>),
  Ssr(HtmlStream),
}

#[cfg(not(target_arch = "wasm32"))]
type StreamPermit = Option<tokio::sync::OwnedSemaphorePermit>;
#[cfg(target_arch = "wasm32")]
type StreamPermit = ();

pub struct TemplateStream {
  inner: Option<StreamInner>,
  cancel: Option<Arc<AtomicBool>>,
  slot_errors: Option<SlotErrorStore>,
  permit: StreamPermit,
}
impl TemplateStream {
  fn from_inner(inner: Option<StreamInner>, cancel: Option<Arc<AtomicBool>>, slot_errors: Option<SlotErrorStore>) -> Self {
    Self { inner, cancel, slot_errors, permit: StreamPermit::default() }
  }
  pub(crate) fn new(inner: HtmlStream, cancel: Option<Arc<AtomicBool>>, slot_errors: SlotErrorStore) -> Self {
    Self::from_inner(Some(StreamInner::Ssr(inner)), cancel, Some(slot_errors))
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn with_permit(mut self, permit: tokio::sync::OwnedSemaphorePermit) -> Self {
    self.permit = Some(permit);
    self
  }
  fn ready(html: String, cancel: Option<Arc<AtomicBool>>) -> Self {
    Self::from_inner((!html.is_empty()).then_some(StreamInner::Ready(Some(html))), cancel, None)
  }
  fn finish(&mut self, item: Option<Result<String, TemplateError>>) -> Poll<Option<Result<String, TemplateError>>> {
    (self.inner, self.permit) = (None, StreamPermit::default());
    Poll::Ready(item)
  }
}
impl Stream for TemplateStream {
  type Item = Result<String, TemplateError>;
  fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    let this = self.get_mut();
    let Some(inner) = this.inner.as_mut() else { return this.finish(None) };
    match inner {
      StreamInner::Ready(slot) => match check_not_cancelled(this.cancel.as_ref()) {
        Err(err) => this.finish(Some(Err(err))),
        Ok(()) => slot.take().map_or_else(|| this.finish(None), |s| Poll::Ready(Some(Ok(s)))),
      },
      StreamInner::Ssr(ssr) => match poll_cancellable(this.cancel.as_ref(), this.slot_errors.as_ref(), || Pin::new(ssr).poll_next(cx)) {
        Err(err) => this.finish(Some(Err(err))),
        Ok(Poll::Ready(Some(Ok(chunk)))) => Poll::Ready(Some(Ok(chunk))),
        Ok(Poll::Ready(Some(Err(e)))) => this.finish(Some(Err(map_ssr_err_with_slot(e, this.slot_errors.as_ref())))),
        Ok(Poll::Ready(None)) => this.finish(None),
        Ok(Poll::Pending) => Poll::Pending,
      },
    }
  }
}

pub(crate) fn map_ssr_err_with_slot(e: SsrError, slot_errors: Option<&SlotErrorStore>) -> TemplateError {
  match e {
    SsrError::Deferred(m) => slot_errors.and_then(|s| s.take_first(|err| err.to_string() == m)).unwrap_or(TemplateError::Render(m)),
    SsrError::Timeout(m) => TemplateError::Render(if m.contains("timed out") { m } else { format!("suspense boundary timed out ({m})") }),
    o => TemplateError::Render(o.to_string()),
  }
}

fn notify_ssr_err(opts: &RenderOptions, err: SsrError) -> TemplateError {
  opts.notify_error(&err);
  TemplateError::Render(err.to_string())
}

#[inline(always)]
fn check_not_aborted(opts: &RenderOptions) -> Result<(), TemplateError> {
  if opts.abort_signal.as_ref().is_some_and(AbortSignal::is_aborted) { Err(notify_ssr_err(opts, SsrError::Aborted)) } else { Ok(()) }
}
#[inline(always)]
fn check_ready(cancel: Option<&Arc<AtomicBool>>, opts: &RenderOptions) -> Result<(), TemplateError> {
  check_not_cancelled(cancel)?;
  check_not_aborted(opts)
}

fn check_max_output_with_opts(len: usize, opts: &RenderOptions) -> Result<(), TemplateError> {
  if let Some(max) = opts.max_output_bytes.filter(|&m| len > m) { Err(notify_ssr_err(opts, SsrError::Limit(format!("output exceeded max_output_bytes ({max})")))) } else { Ok(()) }
}

pub(crate) fn eval_root(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &EvalCtx<'_>, allow_async: bool) -> Result<SegBuf, TemplateError> {
  let cap = tpl.estimated_size.min(ctx.limits.max_allocations).min(ctx.max_output_bytes.unwrap_or(usize::MAX));
  let (mut seg_buf, mut budget) = (SegBuf { buf: String::with_capacity(cap), segs: Vec::new() }, VmBudget::new(ctx.limits));
  if let Some(c) = ctx.cancel {
    budget.set_cancel_flag(Arc::clone(c));
  }
  let (root_plan, root_prog, root_path) = match ctx.resolved_plan.and_then(|p| p.root_prog(tpl)) {
    Some((prog, path)) => (Some(0u32), prog, path),
    None => (None, tpl.exec_program()?, ctx.scoped_components.and_then(|sc| sc.root_path_for(tpl))),
  };
  let mut ev = Eval { budget: &mut budget, ctx, root_path, depth: 0, op_depth: 0, allow_async, raw_attr_mode: false, scratch: SegBuf::default(), comp_cache: None };
  ev.eval_tpl(tpl, root_prog, root_path, root_plan, Props::Root(props), None, &mut seg_buf)?;
  Ok(seg_buf)
}

#[inline]
pub(crate) fn eval_to_string(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &EvalCtx<'_>, opts: &RenderOptions) -> Result<String, TemplateError> {
  check_not_aborted(opts)?;
  let html = eval_root(tpl, props, ctx, false)?.buf;
  check_not_aborted(opts)?;
  check_max_output_with_opts(html.len(), opts)?;
  Ok(html)
}

#[inline]
pub(crate) fn has_bootstrap(opts: &RenderOptions) -> bool {
  !opts.bootstrap_scripts.is_empty() || !opts.bootstrap_modules.is_empty()
}

pub(crate) fn render_raw_via_ssr_sync(html: String, opts: &RenderOptions) -> Result<String, TemplateError> {
  let node = if html.is_empty() { Html::Empty } else { raw(html) };
  futures_util::FutureExt::now_or_never(render_to_string_with_options(node, opts))
    .ok_or_else(|| TemplateError::Render("synchronous SSR render unexpectedly yielded pending".into()))?
    .map_err(|e| TemplateError::Render(e.to_string()))
}

pub fn render_to_string(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<String, TemplateError> {
  let html = eval_to_string(tpl, props, &EvalCtx::from_render_context(ctx), &ctx.options)?;
  if !has_bootstrap(&ctx.options) { Ok(html) } else { render_raw_via_ssr_sync(html, &ctx.options) }
}

pub fn render_stream(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<TemplateStream, TemplateError> {
  if ctx.options.abort_signal.as_ref().is_some_and(AbortSignal::is_aborted) {
    check_not_cancelled(ctx.cancel.as_ref())?;
    return Ok(TemplateStream::new(render_stream_with_options(Html::Empty, ctx.options.clone()), ctx.cancel.clone(), SlotErrorStore::default()));
  }
  let seg_buf = eval_root(tpl, props, &EvalCtx::from_render_context(ctx), true)?;
  let o = &ctx.options;
  if seg_buf.segs.is_empty() && !has_bootstrap(o) && o.abort_signal.is_none() && o.on_shell_ready.is_none() && o.on_all_ready.is_none() && o.max_output_bytes.is_none_or(|m| seg_buf.buf.len() <= m) {
    check_not_cancelled(ctx.cancel.as_ref())?;
    return Ok(TemplateStream::ready(seg_buf.buf, ctx.cancel.clone()));
  }
  let slot_errors = SlotErrorStore::default();
  let html = seg_buf_to_ssr_html(seg_buf, ctx.cancel.as_ref(), true, Some(&slot_errors));
  Ok(TemplateStream::new(render_stream_with_options(html, ctx.options.clone()), ctx.cancel.clone(), slot_errors))
}

pub(crate) async fn await_cancellable<T>(fut: impl std::future::Future<Output = Result<T, SsrError>>, cancel: Option<&Arc<AtomicBool>>, slot_errors: &SlotErrorStore) -> Result<T, TemplateError> {
  let mut fut = std::pin::pin!(fut);
  std::future::poll_fn(|cx| match poll_cancellable(cancel, Some(slot_errors), || fut.as_mut().poll(cx)) {
    Err(err) => Poll::Ready(Err(err)),
    Ok(Poll::Ready(res)) => Poll::Ready(res.map_err(|e| map_ssr_err_with_slot(e, Some(slot_errors)))),
    Ok(Poll::Pending) => Poll::Pending,
  })
  .await
}

pub(crate) async fn resolve_async_segments(mut seg_buf: SegBuf, ctx: &RenderContext) -> Result<String, TemplateError> {
  let (opts, bootstrap) = (&ctx.options, has_bootstrap(&ctx.options));
  if !bootstrap && seg_buf.segs.is_empty() && opts.max_output_bytes.is_none_or(|max| seg_buf.buf.len() <= max) {
    check_ready(ctx.cancel.as_ref(), opts)?;
    return Ok(seg_buf.buf);
  }
  let mut pending = seg_buf.segs.iter().enumerate().filter(|(_, s)| s.as_str().is_none());
  if !bootstrap
    && opts.error_fallback.is_none()
    && opts.max_suspense_boundaries.is_none_or(|m| m >= 1)
    && let (Some((pi, Seg::Pending(fb, _))), None) = (pending.next(), pending.next())
    && fb.as_deref().is_none_or(|f| f.segs.is_empty())
  {
    check_ready(ctx.cancel.as_ref(), opts)?;
    let total_static = seg_buf.segs.iter().filter_map(Seg::as_str).map(str::len).fold(seg_buf.buf.len(), usize::saturating_add);
    check_max_output_with_opts(total_static, opts)?;
    let Seg::Pending(fb, src) = std::mem::replace(&mut seg_buf.segs[pi], Seg::Ready(String::new())) else { return Ok(String::new()) };
    let fb_str = fb.as_deref().map_or("", |f| f.buf.as_str());
    let mut deferred_err = None;
    let slot_fut = async {
      let mut fut: BoxFuture<'_, Result<String, TemplateError>> = match src {
        PendingSource::AsyncSlot(p) => p(),
        PendingSource::Resolver(r, n) => Box::pin(async move { r.resolve_slot(&n).await.map(|o| o.unwrap_or_else(|| fb_str.to_owned())) }),
      };
      std::future::poll_fn(|cx| poll_cancellable(ctx.cancel.as_ref(), None, || fut.as_mut().poll(cx)).unwrap_or_else(|e| Poll::Ready(Err(e)))).await.map_err(|err| {
        let msg = err.to_string();
        deferred_err = Some(err);
        SsrError::Deferred(msg)
      })
    };
    let slot_html = match opts.await_boundary(slot_fut).await {
      Ok(html) => html,
      Err(SsrError::Aborted) => return Err(notify_ssr_err(opts, SsrError::Aborted)),
      Err(err) => {
        if let Some(e) = deferred_err.take_if(|e| matches!(&err, SsrError::Deferred(_)) && matches!(e, TemplateError::Vm { kind: VmErrorKind::Cancelled, .. })) {
          return Err(e);
        }
        let (ssr_err, tpl_err) = match err {
          SsrError::Timeout(_) => (SsrError::Timeout("suspense boundary timed out".into()), TemplateError::Render("suspense boundary timed out".into())),
          SsrError::Deferred(m) => (SsrError::Deferred(m.clone()), deferred_err.take().unwrap_or(TemplateError::Render(m))),
          other => (SsrError::Deferred(other.to_string()), TemplateError::Render(other.to_string())),
        };
        opts.notify_error(&ssr_err);
        if opts.error_mode == ErrorMode::Strict {
          return Err(tpl_err);
        }
        if fb_str.is_empty() { FALLBACK } else { fb_str }.to_owned()
      }
    };
    let total = total_static.saturating_add(slot_html.len());
    check_max_output_with_opts(total, opts)?;
    let mut out =
      (pi == 1).then(|| seg_buf.segs.first_mut().and_then(|s| if let Seg::Ready(first) = std::mem::replace(s, Seg::Ready(String::new())) { Some(first) } else { None })).flatten().unwrap_or_default();
    out.reserve(total.saturating_sub(out.len()));
    seg_buf.segs.into_iter().enumerate().for_each(|(i, seg)| out.push_str(if i == pi { &slot_html } else { seg.as_str().unwrap_or("") }));
    out.push_str(&seg_buf.buf);
    return Ok(out);
  }
  let slot_errors = SlotErrorStore::default();
  let html = seg_buf_to_ssr_html(seg_buf, ctx.cancel.as_ref(), false, Some(&slot_errors));
  await_cancellable(render_to_string_with_options(html, opts), ctx.cancel.as_ref(), &slot_errors).await
}

pub async fn render_to_string_async(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<String, TemplateError> {
  check_ready(ctx.cancel.as_ref(), &ctx.options)?;
  resolve_async_segments(eval_root(tpl, props, &EvalCtx::from_render_context(ctx), true)?, ctx).await
}

pub(crate) fn render_to_ssr_html_inner(
  tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext, include_loading: bool, slot_errors: Option<&SlotErrorStore>,
) -> Result<Html, TemplateError> {
  Ok(seg_buf_to_ssr_html(eval_root(tpl, props, &EvalCtx::from_render_context(ctx), true)?, ctx.cancel.as_ref(), include_loading, slot_errors))
}

fn pending_to_ssr_html(fb: Option<Arc<SegBuf>>, src: PendingSource, cancel: Option<&Arc<AtomicBool>>, include_loading: bool, slot_errors: Option<&SlotErrorStore>) -> Html {
  let (non_empty_fb, mut loading_s) = (fb.filter(|f| !f.is_empty()), String::new());
  if include_loading && let Some(f) = non_empty_fb.as_ref() {
    f.push_loading_text(&mut loading_s);
  }
  let loading = if loading_s.is_empty() { Html::Empty } else { raw(loading_s) };
  let fb_html = || non_empty_fb.as_ref().map(|f| seg_buf_to_ssr_html((**f).clone(), cancel, include_loading, slot_errors));
  let (err_fb, none_fb, cancel_cl, slot_errors_cl) = (fb_html(), matches!(src, PendingSource::Resolver(..)).then(fb_html).flatten(), cancel.cloned(), slot_errors.cloned());
  try_suspense_with_fallback(
    loading,
    err_fb,
    Box::pin(async move {
      let record_err = |err: TemplateError| {
        let msg = err.to_string();
        slot_errors_cl.as_ref().inspect(|s| s.record(err));
        SsrError::Deferred(msg)
      };
      check_not_cancelled(cancel_cl.as_ref()).map_err(record_err)?;
      let resolved = match src {
        PendingSource::AsyncSlot(prod) => prod().await.map(raw),
        PendingSource::Resolver(resolver, slot_name) => resolver.resolve_slot(&slot_name).await.map(|opt| opt.map_or_else(|| none_fb.unwrap_or(Html::Empty), raw)),
      };
      check_not_cancelled(cancel_cl.as_ref()).map_err(record_err)?;
      resolved.map_err(record_err)
    }),
  )
}

fn seg_buf_to_ssr_html(seg_buf: SegBuf, cancel: Option<&Arc<AtomicBool>>, include_loading: bool, slot_errors: Option<&SlotErrorStore>) -> Html {
  if seg_buf.segs.is_empty() {
    return if seg_buf.buf.is_empty() { Html::Empty } else { raw(seg_buf.buf) };
  }
  let (mut nodes, mut pending_raw) = (Vec::with_capacity(seg_buf.segs.len() + 1), None::<String>);
  for seg in seg_buf.segs.into_iter().chain((!seg_buf.buf.is_empty()).then_some(Seg::Ready(seg_buf.buf))) {
    match seg {
      Seg::Ready(s) if !s.is_empty() => pending_raw.get_or_insert_default().push_str(&s),
      Seg::Pending(fb, src) => (nodes.extend(pending_raw.take().map(raw)), nodes.push(pending_to_ssr_html(fb, src, cancel, include_loading, slot_errors))).1,
      Seg::Ready(_) => {}
    }
  }
  nodes.extend(pending_raw.map(raw));
  if nodes.len() <= 1 { nodes.pop().unwrap_or(Html::Empty) } else { fragment(nodes) }
}

pub async fn render_via_ssr_document_stream_async(
  t: &CompiledTemplate, p: &HashMap<String, TemplateValue>, c: &RenderContext, lang: &'static str, page: &PageInfo, head: &RenderHead,
) -> Result<TemplateStream, TemplateError> {
  check_ready(c.cancel.as_ref(), &c.options)?;
  let slot_errors = SlotErrorStore::default();
  let body = render_to_ssr_html_inner(t, p, c, true, Some(&slot_errors))?;
  let doc = await_cancellable(head.document_async_with_options(lang, page, h("body").child(body), &c.options), c.cancel.as_ref(), &slot_errors).await?;
  Ok(TemplateStream::new(render_stream_with_options(doc, c.options.clone()), c.cancel.clone(), slot_errors))
}
