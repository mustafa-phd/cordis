use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use cordis_core::lock;
use cordis_integrity::Blake3Hash;
use cordis_ssr::{
  Html, HtmlStream, PageInfo, RenderHead, RenderOptions, SsrError, TemplateValue, fragment, h, is_blocked_fragment_id, is_dom_id_attr, is_event_handler_attr, is_reserved_cordis_attr, is_srcdoc_attr,
  is_srcset_attr, is_url_attr, raw, render_stream_with_options, render_to_string_with_options, try_suspense_with_fallback, visit_sanitized_srcset_attr, visit_sanitized_url_attr, write_escaped_attr,
  write_escaped_text,
};
use futures_util::{future::BoxFuture, stream::Stream};

use crate::error::{SourceSpan, TemplateError, VmErrorKind};
use crate::eval::{EvalEnv, InlineMap, LoopFrame, Props, STR_CMP_CHUNK, VmBudget, charge_extra, eval_expr, push_i64, run_frontmatter};
use crate::ir::{AsyncSlotProducer, CompiledTemplate, ComponentLibrary, DEFAULT_MAX_COMPONENT_DEPTH, DEFAULT_SLOT, EscapeContext, HostRegistry, IrOp, PropArg, SanitizedAttrKind, VmLimits};

pub(crate) type ScopeMap = HashMap<Arc<str>, (Arc<Path>, Arc<CompiledTemplate>)>;
pub(crate) type ScopedByPath = HashMap<Arc<Path>, ScopeMap>;

#[derive(Clone, Default)]
pub(crate) struct ScopedComponents {
  pub(crate) root: Option<Arc<Path>>,
  pub(crate) by_path: ScopedByPath,
  pub(crate) hash_to_path: HashMap<Blake3Hash, Option<Arc<Path>>>,
  pub(crate) flat_paths: HashMap<Arc<str>, (Blake3Hash, Arc<Path>)>,
}
impl ScopedComponents {
  fn resolve_fallback_path(&self, name: &str, hash: &Blake3Hash) -> Option<&Path> {
    self.flat_paths.get(name).filter(|(h, _)| h == hash).map(|(_, p)| p.as_ref()).or_else(|| self.hash_to_path.get(hash).and_then(Option::as_deref))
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
  scoped_components: Option<Arc<ScopedComponents>>,
  cancel: Option<Arc<AtomicBool>>,
}
impl Default for RenderContext {
  fn default() -> Self {
    Self::new()
  }
}
impl RenderContext {
  pub fn new() -> Self {
    Self::from_parts(Arc::new(ComponentLibrary::new()), Arc::new(HostRegistry::new()), VmLimits::default(), RenderOptions::default(), None)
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
  pub(crate) fn from_parts(components: Arc<ComponentLibrary>, hosts: Arc<HostRegistry>, limits: VmLimits, options: RenderOptions, scoped_components: Option<Arc<ScopedComponents>>) -> Self {
    Self { components, hosts, limits, options, max_component_depth: DEFAULT_MAX_COMPONENT_DEPTH, async_slots: HashMap::new(), scoped_components, cancel: None }
  }
}

enum Seg {
  Ready(String),
  Pending(Option<Arc<str>>, AsyncSlotProducer),
}
#[inline]
fn out_buf(segs: &mut Vec<Seg>) -> &mut String {
  if !matches!(segs.last(), Some(Seg::Ready(_))) {
    segs.push(Seg::Ready(String::new()));
  }
  match segs.last_mut() {
    Some(Seg::Ready(b)) => b,
    _ => unreachable!(),
  }
}
fn push_pending(segs: &mut Vec<Seg>, budget: &mut VmBudget, allow_async: bool, fb: Option<Arc<str>>, producer: AsyncSlotProducer) -> Result<(), TemplateError> {
  if !allow_async {
    return Err(TemplateError::Render("template contains async slots; use render_to_string_async or render_stream".into()));
  }
  budget.charge_alloc(1usize.saturating_add(fb.as_deref().map_or(0, str::len)), SourceSpan::default())?;
  segs.push(Seg::Pending(fb, producer));
  Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WriteMode {
  Raw,
  Escaped(EscapeContext),
}

fn write_charged(min_len: usize, precharged: usize, quote: bool, budget: &mut VmBudget, sp: SourceSpan, segs: &mut Vec<Seg>, write_fn: impl FnOnce(&mut String)) -> Result<(), TemplateError> {
  if min_len == 0 {
    return Ok(());
  }
  if min_len > precharged && min_len - precharged > budget.remaining_alloc() {
    return budget.charge_alloc(min_len - precharged, sp);
  }
  let buf = out_buf(segs);
  let before = buf.len();
  if quote {
    buf.push('"');
  }
  write_fn(buf);
  if quote {
    buf.push('"');
  }
  if let Err(e) = charge_extra(budget, buf.len() - before, precharged, sp) {
    buf.truncate(before);
    return Err(e);
  }
  Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttrPolicy {
  Strip,
  DomId,
  Sanitize(SanitizedAttrKind),
  Normal,
}

pub(crate) fn classify_html_attr(name: &str) -> AttrPolicy {
  if is_reserved_cordis_attr(name) || is_event_handler_attr(name) || is_srcdoc_attr(name) {
    AttrPolicy::Strip
  } else if is_dom_id_attr(name) {
    AttrPolicy::DomId
  } else if is_url_attr(name) {
    AttrPolicy::Sanitize(SanitizedAttrKind::Url)
  } else if is_srcset_attr(name) {
    AttrPolicy::Sanitize(SanitizedAttrKind::Srcset)
  } else {
    AttrPolicy::Normal
  }
}

pub(crate) fn write_sanitized_attr_value(val: &str, kind: SanitizedAttrKind, out: &mut String) {
  let mut emit = |seg: &str| -> Result<(), std::convert::Infallible> {
    write_escaped_attr(seg, out);
    Ok(())
  };
  let _ = match kind {
    SanitizedAttrKind::Url => visit_sanitized_url_attr(val, &mut emit),
    SanitizedAttrKind::Srcset => visit_sanitized_srcset_attr(val, &mut emit),
  };
}

fn write_sanitized_charged(s: &str, srcset: bool, precharged: usize, budget: &mut VmBudget, sp: SourceSpan, segs: &mut Vec<Seg>) -> Result<(), TemplateError> {
  if s.is_empty() {
    return Ok(());
  }
  budget.charge_fuel(s.len().div_ceil(STR_CMP_CHUNK) as u64, sp)?;
  let buf = out_buf(segs);
  let (before, mut credit) = (buf.len(), precharged);
  let mut emit = |seg: &str| -> Result<(), TemplateError> {
    if seg.len() > credit && seg.len() - credit > budget.remaining_alloc() {
      return budget.charge_alloc(seg.len() - credit, sp);
    }
    let seg_start = buf.len();
    write_escaped_attr(seg, buf);
    let written = buf.len() - seg_start;
    if written > credit {
      budget.charge_alloc(written - credit, sp)?;
      credit = 0;
    } else {
      credit -= written;
    }
    Ok(())
  };
  let res = if srcset { visit_sanitized_srcset_attr(s, &mut emit) } else { visit_sanitized_url_attr(s, &mut emit) };
  if res.is_err() {
    buf.truncate(before);
  }
  res
}

fn write_str_mode(s: &str, budget: &mut VmBudget, sp: SourceSpan, segs: &mut Vec<Seg>, mode: WriteMode, precharged: usize) -> Result<(), TemplateError> {
  match mode {
    WriteMode::Raw if !s.is_empty() => {
      charge_extra(budget, s.len(), precharged, sp)?;
      out_buf(segs).push_str(s);
      Ok(())
    }
    WriteMode::Escaped(ctx @ (EscapeContext::Text | EscapeContext::AttrQuoted | EscapeContext::AttrUnquoted)) => {
      let quote = ctx == EscapeContext::AttrUnquoted;
      let esc = if ctx == EscapeContext::Text { write_escaped_text } else { write_escaped_attr };
      write_charged(s.len().saturating_add(if quote { 2 } else { 0 }), precharged, quote, budget, sp, segs, |buf| {
        if !s.is_empty() {
          esc(s, buf);
        }
      })
    }
    WriteMode::Escaped(ctx @ (EscapeContext::UrlAttr | EscapeContext::SrcsetAttr)) => write_sanitized_charged(s, ctx == EscapeContext::SrcsetAttr, precharged, budget, sp, segs),
    WriteMode::Raw | WriteMode::Escaped(EscapeContext::ForbiddenAttr) => Ok(()),
  }
}

fn write_val(v: &TemplateValue, budget: &mut VmBudget, sp: SourceSpan, segs: &mut Vec<Seg>, mode: WriteMode) -> Result<(), TemplateError> {
  if mode == WriteMode::Escaped(EscapeContext::ForbiddenAttr) {
    return Ok(());
  }
  let quote = mode == WriteMode::Escaped(EscapeContext::AttrUnquoted);
  match v {
    TemplateValue::Null if quote => {
      budget.charge_alloc(2, sp)?;
      out_buf(segs).push_str("\"\"");
      Ok(())
    }
    TemplateValue::Null => Ok(()),
    TemplateValue::Bool(b) => write_str_mode(if *b { "true" } else { "false" }, budget, sp, segs, mode, 0),
    TemplateValue::Int(n) => write_charged(if quote { 3 } else { 1 }, 0, quote, budget, sp, segs, |buf| push_i64(buf, *n)),
    TemplateValue::Float(_) => write_charged(if quote { 3 } else { 1 }, 0, quote, budget, sp, segs, |buf| {
      let _ = write!(buf, "{v}");
    }),
    TemplateValue::String(s) => write_str_mode(s, budget, sp, segs, mode, 0),
    other => {
      let pre = other.alloc_weight_capped(budget.remaining_alloc());
      budget.charge_alloc(pre, sp)?;
      write_str_mode(&other.to_json_string(), budget, sp, segs, mode, pre)
    }
  }
}

type SegPos = (usize, usize);

#[inline]
fn seg_pos(segs: &[Seg]) -> SegPos {
  match segs.last() {
    Some(Seg::Ready(s)) => (segs.len() - 1, s.len()),
    _ => (segs.len(), 0),
  }
}

struct OutputBuf<'a> {
  segs: &'a mut Vec<Seg>,
  main_ref: Option<&'a [Seg]>,
}

fn copy_seg_range(src: Option<&[Seg]>, start: SegPos, end: SegPos, dst: &mut Vec<Seg>, budget: &mut VmBudget, allow_async: bool) -> Result<(), TemplateError> {
  if start == end {
    return Ok(());
  }
  let last = if end.1 > 0 { end.0 } else { end.0.saturating_sub(1) };
  for idx in start.0..=last {
    match src.map_or_else(|| &dst[idx], |s| &s[idx]) {
      Seg::Ready(s) => {
        let (lo, hi) = (if idx == start.0 { start.1 } else { 0 }, if idx == end.0 { end.1 } else { s.len() });
        if hi > lo {
          budget.charge_alloc(hi - lo, SourceSpan::default())?;
          if let Some(Seg::Ready(t)) = src.and_then(|sl| sl.get(idx)) {
            out_buf(dst).push_str(&t[lo..hi]);
          } else {
            let copy = s[lo..hi].to_owned();
            out_buf(dst).push_str(&copy);
          }
        }
      }
      Seg::Pending(fb, prod) => push_pending(dst, budget, allow_async, fb.as_ref().map(Arc::clone), Arc::clone(prod))?,
    }
  }
  Ok(())
}

enum SlotState {
  Unrendered,
  Empty,
  InMain(SegPos, SegPos),
  Buffered(Vec<Seg>),
}

#[derive(Clone, Copy)]
struct FrameScope<'a> {
  path: Option<&'a Path>,
  map: Option<&'a ScopeMap>,
}

#[derive(Clone, Copy)]
struct EvalFrame<'a> {
  scope: FrameScope<'a>,
  env: &'a EvalEnv<'a, 'a>,
  frames: Option<&'a LoopFrame<'a>>,
  slots: Option<&'a SlotScope<'a>>,
}

const INLINE_SLOTS_CAP: usize = 4;
type SlotEntry<'a> = (&'a str, &'a [IrOp], RefCell<SlotState>);

#[allow(clippy::large_enum_variant)]
enum SlotStates<'a> {
  Single(SlotEntry<'a>),
  Inline { entries: [Option<SlotEntry<'a>>; INLINE_SLOTS_CAP], len: usize },
  Map(HashMap<&'a str, (&'a [IrOp], RefCell<SlotState>)>),
}

struct SlotScope<'a> {
  states: SlotStates<'a>,
  parent: EvalFrame<'a>,
}
impl<'a> SlotScope<'a> {
  fn new(slots: &'a BTreeMap<String, Vec<IrOp>>, parent: EvalFrame<'a>) -> Self {
    let states = if slots.len() == 1
      && let Some((k, ops)) = slots.iter().next()
    {
      SlotStates::Single((k.as_str(), ops.as_slice(), RefCell::new(SlotState::Unrendered)))
    } else if slots.len() <= INLINE_SLOTS_CAP {
      let mut entries: [Option<SlotEntry<'a>>; INLINE_SLOTS_CAP] = [const { None }; INLINE_SLOTS_CAP];
      let mut len = 0;
      for (k, ops) in slots {
        entries[len] = Some((k.as_str(), ops.as_slice(), RefCell::new(SlotState::Unrendered)));
        len += 1;
      }
      SlotStates::Inline { entries, len }
    } else {
      SlotStates::Map(slots.iter().map(|(k, ops)| (k.as_str(), (ops.as_slice(), RefCell::new(SlotState::Unrendered)))).collect())
    };
    Self { states, parent }
  }
  fn get(&self, key: &str) -> Option<(&'a [IrOp], &RefCell<SlotState>)> {
    match &self.states {
      SlotStates::Single((k, ops, cell)) => (*k == key).then_some((*ops, cell)),
      SlotStates::Inline { entries, len } => entries[..*len].iter().flatten().find_map(|(k, ops, cell)| (*k == key).then_some((*ops, cell))),
      SlotStates::Map(m) => m.get(key).map(|(ops, cell)| (*ops, cell)),
    }
  }
}

#[derive(Clone, Copy)]
pub(crate) struct EvalCtx<'a> {
  pub(crate) components: &'a ComponentLibrary,
  pub(crate) hosts: &'a HostRegistry,
  pub(crate) limits: VmLimits,
  pub(crate) max_component_depth: usize,
  pub(crate) async_slots: Option<&'a HashMap<String, AsyncSlotProducer>>,
  pub(crate) scoped_components: Option<&'a ScopedComponents>,
  pub(crate) cancel: Option<&'a Arc<AtomicBool>>,
}
impl<'a> EvalCtx<'a> {
  fn from_render_context(ctx: &'a RenderContext) -> Self {
    Self {
      components: &ctx.components,
      hosts: &ctx.hosts,
      limits: ctx.limits,
      max_component_depth: ctx.max_component_depth,
      async_slots: Some(&ctx.async_slots),
      scoped_components: ctx.scoped_components.as_deref(),
      cancel: ctx.cancel.as_ref(),
    }
  }
}

struct Eval<'a> {
  budget: &'a mut VmBudget,
  ctx: EvalCtx<'a>,
  root_path: Option<&'a Path>,
  depth: usize,
  op_depth: usize,
  allow_async: bool,
  raw_attr_mode: bool,
  scratch: Vec<Seg>,
}
impl Eval<'_> {
  fn with_op_depth<T>(&mut self, sp: SourceSpan, f: impl FnOnce(&mut Self) -> Result<T, TemplateError>) -> Result<T, TemplateError> {
    if self.op_depth >= self.ctx.limits.max_depth {
      return Err(TemplateError::vm(VmErrorKind::DepthExceeded { limit: self.ctx.limits.max_depth }, sp));
    }
    self.op_depth += 1;
    let r = f(self);
    self.op_depth -= 1;
    r
  }
  fn eval_buffered(&mut self, ops: &[IrOp], frame: EvalFrame<'_>, out: &OutputBuf<'_>, sp: SourceSpan, raw_attr: bool, bump_depth: bool) -> Result<Vec<Seg>, TemplateError> {
    let mut tmp_segs = std::mem::take(&mut self.scratch);
    if let Some(Seg::Ready(s)) = tmp_segs.first_mut() {
      s.clear();
      tmp_segs.truncate(1);
    } else {
      tmp_segs.clear();
    }
    let mut tmp_out = OutputBuf { segs: &mut tmp_segs, main_ref: out.main_ref.or(Some(out.segs.as_slice())) };
    let (prev_async, prev_raw) = (std::mem::replace(&mut self.allow_async, false), std::mem::replace(&mut self.raw_attr_mode, raw_attr));
    self.depth += usize::from(bump_depth);
    let r = self.with_op_depth(sp, |e| e.ops(ops, frame, &mut tmp_out));
    self.depth -= usize::from(bump_depth);
    (self.allow_async, self.raw_attr_mode) = (prev_async, prev_raw);
    r?;
    Ok(tmp_segs)
  }
  fn with_buffered_str<T>(
    &mut self, ops: &[IrOp], frame: EvalFrame<'_>, out: &mut OutputBuf<'_>, sp: SourceSpan, f: impl FnOnce(&mut Self, &str, &mut Vec<Seg>) -> Result<T, TemplateError>,
  ) -> Result<T, TemplateError> {
    let segs = self.eval_buffered(ops, frame, out, sp, true, false)?;
    let res = match segs.last() {
      Some(Seg::Ready(s)) => f(self, s, out.segs),
      _ => f(self, "", out.segs),
    };
    if self.scratch.is_empty() {
      self.scratch = segs;
    }
    res
  }
  fn eval_child(&mut self, child: &CompiledTemplate, child_path: Option<&Path>, props: Props<'_>, slots: Option<&SlotScope<'_>>, out: &mut OutputBuf<'_>) -> Result<(), TemplateError> {
    self.depth += 1;
    let res = self.eval_tpl(child, child_path, props, slots, out);
    self.depth -= 1;
    res
  }
  fn eval_tpl(&mut self, tpl: &CompiledTemplate, cur_path: Option<&Path>, props: Props<'_>, slots: Option<&SlotScope<'_>>, out: &mut OutputBuf<'_>) -> Result<(), TemplateError> {
    self.budget.charge_fuel(1, SourceSpan::default())?;
    if self.depth > self.ctx.max_component_depth {
      return Err(TemplateError::Render(format!("maximum component nesting depth ({}) exceeded", self.ctx.max_component_depth)));
    }
    let scope = FrameScope { path: cur_path, map: self.ctx.scoped_components.zip(cur_path).and_then(|(sc, p)| sc.by_path.get(p)) };
    let locals = tpl.frontmatter.as_ref().filter(|fm| !fm.bindings.is_empty()).map(|fm| run_frontmatter(fm, props, Some(&tpl.prop_schema), self.ctx.hosts, self.budget)).transpose()?;
    let env = EvalEnv { props, prop_schema: Some(&tpl.prop_schema), locals: locals.as_ref() };
    self.ops(&tpl.ops, EvalFrame { scope, env: &env, frames: None, slots }, out)
  }
  fn ops(&mut self, ops: &[IrOp], frame: EvalFrame<'_>, out: &mut OutputBuf<'_>) -> Result<(), TemplateError> {
    let EvalFrame { scope, env, frames, slots } = frame;
    for op in ops {
      self.budget.charge_fuel(1, SourceSpan::default())?;
      match op {
        IrOp::StaticHtml(h) if !h.is_empty() => {
          self.budget.charge_alloc(h.len(), SourceSpan::default())?;
          out_buf(out.segs).push_str(h);
        }
        IrOp::StaticHtml(_) => {}
        IrOp::TextExpr { expr, span, context } => {
          let mode = if self.raw_attr_mode { WriteMode::Raw } else { WriteMode::Escaped(*context) };
          if mode != WriteMode::Escaped(EscapeContext::ForbiddenAttr) {
            let val = eval_expr(expr, env, frames, self.ctx.hosts, self.budget, *span)?;
            write_val(val.as_ref(), self.budget, *span, out.segs, mode)?;
          }
        }
        IrOp::RawExpr { expr, span } => {
          let val = eval_expr(expr, env, frames, self.ctx.hosts, self.budget, *span)?;
          write_val(val.as_ref(), self.budget, *span, out.segs, WriteMode::Raw)?;
        }
        IrOp::SanitizedAttr { kind, parts, span } => {
          let ctx = if *kind == SanitizedAttrKind::Url { EscapeContext::UrlAttr } else { EscapeContext::SrcsetAttr };
          self.with_buffered_str(parts, frame, out, *span, |e, combined, dst| write_str_mode(combined, e.budget, *span, dst, WriteMode::Escaped(ctx), 0))?;
        }
        IrOp::GuardedAttr { prefix, quote, parts, span } => {
          self.with_buffered_str(parts, frame, out, *span, |e, combined, dst| {
            e.budget.charge_fuel(combined.len().div_ceil(STR_CMP_CHUNK) as u64, *span)?;
            if !is_blocked_fragment_id(combined) {
              let min_len = prefix.len().saturating_add(combined.len()).saturating_add(2);
              write_charged(min_len, 0, false, e.budget, *span, dst, |buf| {
                buf.push_str(prefix);
                buf.push(*quote);
                write_escaped_attr(combined, buf);
                buf.push(*quote);
              })?;
            }
            Ok(())
          })?;
        }
        IrOp::Conditional { branches, else_ops } => {
          let mut target = (branches.first().map_or_else(SourceSpan::default, |(_, s, _)| *s), else_ops.as_slice());
          for (cond, sp, bops) in branches {
            if eval_expr(cond, env, frames, self.ctx.hosts, self.budget, *sp)?.is_truthy() {
              target = (*sp, bops.as_slice());
              break;
            }
          }
          self.with_op_depth(target.0, |e| e.ops(target.1, frame, out))?;
        }
        IrOp::Loop { iterable, item, index, span, body, else_ops } => {
          let val = eval_expr(iterable, env, frames, self.ctx.hosts, self.budget, *span)?;
          let slice: &[TemplateValue] = match val.as_ref() {
            TemplateValue::List(xs) => xs,
            TemplateValue::Null => &[],
            o => return Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot iterate over {}", o.type_name())), *span)),
          };
          if slice.is_empty() {
            self.with_op_depth(*span, |e| e.ops(else_ops, frame, out))?;
          } else {
            let mut lf = LoopFrame { item_name: item, item: &slice[0], index_name: index.as_deref(), index: TemplateValue::Int(0), parent: frames };
            for (i, elem) in slice.iter().enumerate() {
              self.budget.charge_loop_iteration(*span)?;
              (lf.item, lf.index) = (elem, TemplateValue::Int(i as i64));
              self.with_op_depth(*span, |e| e.ops(body, EvalFrame { frames: Some(&lf), ..frame }, out))?;
            }
          }
        }
        IrOp::SlotOutlet { name, fallback } => {
          let key = name.as_deref().unwrap_or(DEFAULT_SLOT);
          let mut handled = false;
          if let Some(slot_scope) = slots
            && let Some((sops, state_cell)) = slot_scope.get(key)
          {
            let slot_parent = slot_scope.parent;
            let state = state_cell.borrow();
            match &*state {
              SlotState::Unrendered => {
                drop(state);
                let start = seg_pos(out.segs);
                self.with_op_depth(SourceSpan::default(), |e| e.ops(sops, slot_parent, out))?;
                let end = seg_pos(out.segs);
                let next = if start == end {
                  SlotState::Empty
                } else {
                  handled = true;
                  if out.main_ref.is_none() {
                    SlotState::InMain(start, end)
                  } else {
                    let mut buf = Vec::new();
                    copy_seg_range(Some(out.segs), start, end, &mut buf, self.budget, true)?;
                    SlotState::Buffered(buf)
                  }
                };
                *state_cell.borrow_mut() = next;
              }
              SlotState::Empty => {}
              SlotState::InMain(start, end) => {
                let (start, end) = (*start, *end);
                drop(state);
                handled = true;
                copy_seg_range(out.main_ref, start, end, out.segs, self.budget, self.allow_async)?;
              }
              SlotState::Buffered(buf) => {
                handled = true;
                copy_seg_range(Some(buf), (0, 0), seg_pos(buf), out.segs, self.budget, self.allow_async)?;
              }
            }
          }
          if !handled {
            if let Some(prod) = self.ctx.async_slots.and_then(|m| m.get(key)) {
              let fb = if !fallback.is_empty() && self.allow_async && self.depth < self.ctx.max_component_depth {
                self.eval_buffered(fallback, frame, out, SourceSpan::default(), false, true)?.pop().and_then(|s| match s {
                  Seg::Ready(t) if !t.is_empty() => Some(Arc::from(t)),
                  _ => None,
                })
              } else {
                None
              };
              push_pending(out.segs, self.budget, self.allow_async, fb, Arc::clone(prod))?;
            } else if !fallback.is_empty() {
              self.depth += 1;
              let r = self.with_op_depth(SourceSpan::default(), |e| e.ops(fallback, frame, out));
              self.depth -= 1;
              r?;
            }
          }
        }
        IrOp::ComponentCall { name, props, slots: cs } => {
          let scoped_hit = scope.map.and_then(|m| m.get(name.as_str())).map(|(dp, dt)| (Some(dp.as_ref()), dt.as_ref()));
          let allow_flat = !(self.ctx.scoped_components.is_some() && scope.path.is_some() && self.root_path != scope.path);
          let (child_path, child) = scoped_hit
            .or_else(|| allow_flat.then(|| self.ctx.components.get(name).map(|dt| (self.ctx.scoped_components.and_then(|s| s.resolve_fallback_path(name, &dt.hash)), dt.as_ref()))).flatten())
            .ok_or_else(|| TemplateError::Render(format!("component `<{name}>` is not registered")))?;
          let slot_scope = (!cs.is_empty()).then(|| SlotScope::new(cs, frame));
          if props.is_empty() {
            self.eval_child(child, child_path, Props::Empty, slot_scope.as_ref(), out)?;
          } else {
            let mut cp = InlineMap::new();
            for (k, v) in props {
              let val = match v {
                PropArg::Static(s) => Cow::Borrowed(s),
                PropArg::Expr { expr, span } => eval_expr(expr, env, frames, self.ctx.hosts, self.budget, *span)?,
              };
              cp.insert(k.as_str(), val);
            }
            self.eval_child(child, child_path, cp.as_props(), slot_scope.as_ref(), out)?;
          }
        }
      }
    }
    Ok(())
  }
}

#[inline]
fn is_cancelled(cancel: Option<&Arc<AtomicBool>>) -> bool {
  cancel.is_some_and(|f| f.load(AtomicOrdering::Acquire))
}

const MAX_RECORDED_SLOT_ERRORS: usize = 64;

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
    if is_cancel || g.len() < MAX_RECORDED_SLOT_ERRORS {
      g.push(err);
    }
  }
  fn take_matching(&self, msg: &str) -> Option<TemplateError> {
    let mut g = lock::lock(&self.errors);
    let idx = g.iter().position(|e| e.to_string() == msg)?;
    Some(g.remove(idx))
  }
  fn take_cancelled(&self) -> Option<TemplateError> {
    if !self.cancelled.load(AtomicOrdering::Acquire) {
      return None;
    }
    let mut g = lock::lock(&self.errors);
    if let Some(idx) = g.iter().position(|e| matches!(e, TemplateError::Vm { kind: VmErrorKind::Cancelled, .. })) {
      Some(g.remove(idx))
    } else {
      Some(TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default()))
    }
  }
}

fn take_cancel_error(cancel: Option<&Arc<AtomicBool>>, slot_errors: Option<&SlotErrorStore>) -> Option<TemplateError> {
  if let Some(err) = slot_errors.and_then(SlotErrorStore::take_cancelled) {
    return Some(err);
  }
  is_cancelled(cancel).then(|| TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default()))
}

fn poll_cancellable<T>(cancel: Option<&Arc<AtomicBool>>, slot_errors: Option<&SlotErrorStore>, poll_inner: impl FnOnce() -> Poll<T>) -> Result<Poll<T>, TemplateError> {
  if let Some(err) = take_cancel_error(cancel, slot_errors) {
    return Err(err);
  }
  let poll = poll_inner();
  if let Some(err) = take_cancel_error(cancel, slot_errors) {
    return Err(err);
  }
  Ok(poll)
}

pub struct TemplateStream {
  inner: Option<HtmlStream>,
  cancel: Option<Arc<AtomicBool>>,
  slot_errors: Option<SlotErrorStore>,
  #[cfg(not(target_arch = "wasm32"))]
  permit: Option<tokio::sync::OwnedSemaphorePermit>,
}
impl TemplateStream {
  pub(crate) fn new(inner: HtmlStream, cancel: Option<Arc<AtomicBool>>, slot_errors: SlotErrorStore) -> Self {
    Self {
      inner: Some(inner),
      cancel,
      slot_errors: Some(slot_errors),
      #[cfg(not(target_arch = "wasm32"))]
      permit: None,
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn with_permit(mut self, permit: tokio::sync::OwnedSemaphorePermit) -> Self {
    self.permit = Some(permit);
    self
  }
  fn clear_permit(&mut self) {
    #[cfg(not(target_arch = "wasm32"))]
    {
      self.permit = None;
    }
  }
}
impl Stream for TemplateStream {
  type Item = Result<String, TemplateError>;
  fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    let this = self.get_mut();
    let Some(inner) = this.inner.as_mut() else {
      this.clear_permit();
      return Poll::Ready(None);
    };
    match poll_cancellable(this.cancel.as_ref(), this.slot_errors.as_ref(), || Pin::new(inner).poll_next(cx)) {
      Err(err) => {
        this.inner = None;
        this.clear_permit();
        Poll::Ready(Some(Err(err)))
      }
      Ok(Poll::Ready(Some(r))) => Poll::Ready(Some(r.map_err(|e| map_ssr_err_with_slot(e, this.slot_errors.as_ref())))),
      Ok(Poll::Ready(None)) => {
        this.inner = None;
        this.clear_permit();
        Poll::Ready(None)
      }
      Ok(Poll::Pending) => Poll::Pending,
    }
  }
}

fn map_ssr_err_with_slot(e: SsrError, slot_errors: Option<&SlotErrorStore>) -> TemplateError {
  match e {
    SsrError::Deferred(m) => slot_errors.and_then(|s| s.take_matching(&m)).unwrap_or(TemplateError::Render(m)),
    SsrError::Timeout(m) => TemplateError::Render(m),
    o => TemplateError::Render(o.to_string()),
  }
}

fn eval_root(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: EvalCtx<'_>, allow_async: bool) -> Result<Vec<Seg>, TemplateError> {
  let cap = tpl.estimated_size.min(ctx.limits.max_allocations);
  let (mut segs, mut budget) = (vec![Seg::Ready(String::with_capacity(cap))], VmBudget::new(ctx.limits).with_cancel_flag(ctx.cancel.map(Arc::clone)));
  let root_path = ctx.scoped_components.and_then(|sc| sc.root.as_deref().or_else(|| sc.hash_to_path.get(&tpl.hash).and_then(Option::as_deref)));
  let mut out = OutputBuf { segs: &mut segs, main_ref: None };
  Eval { budget: &mut budget, ctx, root_path, depth: 0, op_depth: 0, allow_async, raw_attr_mode: false, scratch: Vec::new() }.eval_tpl(tpl, root_path, Props::Root(props), None, &mut out)?;
  Ok(segs)
}

pub(crate) fn eval_to_string(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: EvalCtx<'_>) -> Result<String, TemplateError> {
  Ok(match eval_root(tpl, props, ctx, false)?.pop() {
    Some(Seg::Ready(s)) => s,
    _ => String::new(),
  })
}

pub fn render_to_string(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<String, TemplateError> {
  eval_to_string(tpl, props, EvalCtx::from_render_context(ctx))
}

pub fn render_stream(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<TemplateStream, TemplateError> {
  let slot_errors = SlotErrorStore::default();
  let html = render_to_ssr_html_inner(tpl, props, ctx, true, Some(&slot_errors))?;
  Ok(TemplateStream::new(render_stream_with_options(html, ctx.options.clone()), ctx.cancel.clone(), slot_errors))
}

async fn await_cancellable<T>(fut: impl std::future::Future<Output = Result<T, SsrError>>, cancel: Option<&Arc<AtomicBool>>, slot_errors: &SlotErrorStore) -> Result<T, TemplateError> {
  let mut fut = std::pin::pin!(fut);
  std::future::poll_fn(|cx| match poll_cancellable(cancel, Some(slot_errors), || fut.as_mut().poll(cx)) {
    Err(err) => Poll::Ready(Err(err)),
    Ok(Poll::Ready(res)) => Poll::Ready(res.map_err(|e| map_ssr_err_with_slot(e, Some(slot_errors)))),
    Ok(Poll::Pending) => Poll::Pending,
  })
  .await
}

pub async fn render_to_string_async(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<String, TemplateError> {
  let slot_errors = SlotErrorStore::default();
  let html = render_to_ssr_html_inner(tpl, props, ctx, false, Some(&slot_errors))?;
  await_cancellable(render_to_string_with_options(html, &ctx.options), ctx.cancel.as_ref(), &slot_errors).await
}

pub(crate) fn render_to_ssr_html_inner(
  tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext, include_loading: bool, slot_errors: Option<&SlotErrorStore>,
) -> Result<Html, TemplateError> {
  let mut nodes: Vec<Html> = eval_root(tpl, props, EvalCtx::from_render_context(ctx), true)?
    .into_iter()
    .filter_map(|seg| match seg {
      Seg::Ready(s) if s.is_empty() => None,
      Seg::Ready(s) => Some(raw(s)),
      Seg::Pending(fb, prod) => {
        let cancel = ctx.cancel.clone();
        let slot_errors = slot_errors.cloned();
        let mapped: BoxFuture<'static, Result<Html, SsrError>> = Box::pin(async move {
          let record_err = |err: TemplateError| {
            let msg = err.to_string();
            if let Some(store) = &slot_errors {
              store.record(err);
            }
            SsrError::Deferred(msg)
          };
          if is_cancelled(cancel.as_ref()) {
            return Err(record_err(TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default())));
          }
          let res = prod().await;
          if is_cancelled(cancel.as_ref()) {
            return Err(record_err(TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default())));
          }
          res.map(raw).map_err(record_err)
        });
        let (loading, err_fb) = fb.filter(|f| !f.is_empty()).map_or((Html::Empty, None), |s| (if include_loading { raw(s.to_string()) } else { Html::Empty }, Some(raw(s.to_string()))));
        Some(try_suspense_with_fallback(loading, err_fb, mapped))
      }
    })
    .collect();
  Ok(match nodes.len() {
    0 => Html::Empty,
    1 => nodes.pop().unwrap_or(Html::Empty),
    _ => fragment(nodes),
  })
}

pub async fn render_via_ssr_document_stream_async(
  t: &CompiledTemplate, p: &HashMap<String, TemplateValue>, c: &RenderContext, lang: &'static str, page: &PageInfo, head: &RenderHead,
) -> Result<TemplateStream, TemplateError> {
  if is_cancelled(c.cancel.as_ref()) {
    return Err(TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default()));
  }
  let slot_errors = SlotErrorStore::default();
  let body = render_to_ssr_html_inner(t, p, c, true, Some(&slot_errors))?;
  let doc = await_cancellable(head.document_async_with_options(lang, page, h("body").child(body), &c.options), c.cancel.as_ref(), &slot_errors).await?;
  Ok(TemplateStream::new(render_stream_with_options(doc, c.options.clone()), c.cancel.clone(), slot_errors))
}
