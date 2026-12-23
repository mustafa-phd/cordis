//! Unified buffered and streaming IR renderer backed by `cordis-ssr`.

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use cordis_integrity::Blake3Hash;
use cordis_ssr::{
  Html, HtmlStream, PageInfo, RenderHead, RenderOptions, SsrError, fragment, h, raw, render_stream_with_options, render_to_string_with_options, sanitize_srcset_attr, sanitize_url_attr,
  try_suspense_with_fallback, write_escaped_attr, write_escaped_text,
};
use futures_util::{future::BoxFuture, stream::Stream};

use crate::eval::{EvalEnv, HostRegistry, LoopFrame, Props, VmBudget, VmLimits, eval_expr, run_frontmatter};
use crate::ir::{CompiledTemplate, ComponentLibrary, DEFAULT_SLOT, EscapeContext, IrOp, PropArg, SanitizedAttrKind};
use crate::{SourceSpan, TemplateError, TemplateValue, VmErrorKind};

pub const DEFAULT_MAX_COMPONENT_DEPTH: usize = 32;
pub type AsyncSlotProducer = Arc<dyn Fn() -> BoxFuture<'static, Result<String, TemplateError>> + Send + Sync>;

#[derive(Clone, Default)]
pub(crate) struct ScopedComponents {
  pub(crate) root: Option<PathBuf>,
  pub(crate) by_path: HashMap<PathBuf, HashMap<String, (PathBuf, Arc<CompiledTemplate>)>>,
  pub(crate) hash_to_path: HashMap<Blake3Hash, PathBuf>,
}

#[derive(Clone)]
pub struct RenderContext {
  pub components: Arc<ComponentLibrary>,
  pub hosts: Arc<HostRegistry>,
  pub limits: VmLimits,
  pub options: RenderOptions,
  pub max_component_depth: usize,
  pub async_slots: HashMap<String, AsyncSlotProducer>,
  pub(crate) scoped_components: Option<Arc<ScopedComponents>>,
}
impl Default for RenderContext {
  fn default() -> Self {
    Self::new()
  }
}
impl RenderContext {
  pub fn new() -> Self {
    Self {
      components: Arc::new(ComponentLibrary::new()),
      hosts: Arc::new(HostRegistry::new()),
      limits: VmLimits::default(),
      options: RenderOptions::default(),
      max_component_depth: DEFAULT_MAX_COMPONENT_DEPTH,
      async_slots: HashMap::new(),
      scoped_components: None,
    }
  }
  pub fn with_options(mut self, o: RenderOptions) -> Self {
    self.options = o;
    self
  }
  pub fn with_async_slot<F, Fut>(mut self, name: impl Into<String>, producer: F) -> Self
  where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<String, TemplateError>> + Send + 'static,
  {
    self.async_slots.insert(name.into(), Arc::new(move || Box::pin(producer())));
    self
  }
}

enum Seg {
  Ready(String),
  Pending(Option<String>, AsyncSlotProducer),
}
fn out_buf(segs: &mut Vec<Seg>) -> &mut String {
  if !matches!(segs.last(), Some(Seg::Ready(_))) {
    segs.push(Seg::Ready(String::new()));
  }
  match segs.last_mut() {
    Some(Seg::Ready(b)) => b,
    _ => unreachable!(),
  }
}
fn push_pending(segs: &mut Vec<Seg>, allow_async: bool, fb: Option<String>, producer: AsyncSlotProducer) -> Result<(), TemplateError> {
  if !allow_async {
    return Err(TemplateError::Render("template contains async slots; use render_to_string_async or render_stream".into()));
  }
  segs.push(Seg::Pending(fb, producer));
  Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WriteMode {
  Raw,
  Escaped(EscapeContext),
}

fn charge_extra(budget: &mut VmBudget, need: usize, precharged: usize, sp: SourceSpan) -> Result<(), TemplateError> {
  if need > precharged {
    budget.charge_alloc(need - precharged, sp)?;
  }
  Ok(())
}

fn write_escaped_charged(s: &str, budget: &mut VmBudget, sp: SourceSpan, segs: &mut Vec<Seg>, precharged: usize, quote: bool, write_fn: fn(&str, &mut String)) -> Result<(), TemplateError> {
  let min_len = s.len().saturating_add(if quote { 2 } else { 0 });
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
  if !s.is_empty() {
    write_fn(s, buf);
  }
  if quote {
    buf.push('"');
  }
  let written = buf.len() - before;
  if let Err(e) = charge_extra(budget, written, precharged, sp) {
    buf.truncate(before);
    return Err(e);
  }
  Ok(())
}

fn write_str_mode(s: &str, budget: &mut VmBudget, sp: SourceSpan, segs: &mut Vec<Seg>, mode: WriteMode, precharged: usize) -> Result<(), TemplateError> {
  match mode {
    WriteMode::Raw if !s.is_empty() => {
      charge_extra(budget, s.len(), precharged, sp)?;
      out_buf(segs).push_str(s);
    }
    WriteMode::Escaped(EscapeContext::Text) => write_escaped_charged(s, budget, sp, segs, precharged, false, write_escaped_text)?,
    WriteMode::Escaped(EscapeContext::AttrQuoted) => write_escaped_charged(s, budget, sp, segs, precharged, false, write_escaped_attr)?,
    WriteMode::Escaped(EscapeContext::AttrUnquoted) => write_escaped_charged(s, budget, sp, segs, precharged, true, write_escaped_attr)?,
    WriteMode::Escaped(EscapeContext::UrlAttr) => write_escaped_charged(&sanitize_url_attr(s), budget, sp, segs, precharged, false, write_escaped_attr)?,
    WriteMode::Escaped(EscapeContext::SrcsetAttr) => write_escaped_charged(&sanitize_srcset_attr(s), budget, sp, segs, precharged, false, write_escaped_attr)?,
    WriteMode::Raw | WriteMode::Escaped(EscapeContext::ForbiddenAttr) => {}
  }
  Ok(())
}

fn write_val(v: &TemplateValue, budget: &mut VmBudget, sp: SourceSpan, segs: &mut Vec<Seg>, mode: WriteMode) -> Result<(), TemplateError> {
  if mode == WriteMode::Escaped(EscapeContext::ForbiddenAttr) {
    return Ok(());
  }
  match v {
    TemplateValue::Null => {
      if mode == WriteMode::Escaped(EscapeContext::AttrUnquoted) {
        budget.charge_alloc(2, sp)?;
        out_buf(segs).push_str("\"\"");
      }
    }
    TemplateValue::Bool(b) => {
      let s = if *b { "true" } else { "false" };
      write_str_mode(s, budget, sp, segs, mode, 0)?;
    }
    TemplateValue::Int(_) | TemplateValue::Float(_) => {
      let s = v.to_string();
      write_str_mode(&s, budget, sp, segs, mode, 0)?;
    }
    TemplateValue::String(s) => {
      write_str_mode(s, budget, sp, segs, mode, 0)?;
    }
    other => {
      let pre = other.alloc_weight_capped(budget.remaining_alloc());
      budget.charge_alloc(pre, sp)?;
      let s = other.to_json_string();
      write_str_mode(&s, budget, sp, segs, mode, pre)?;
    }
  }
  Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct SegPos {
  seg_idx: usize,
  byte_off: usize,
}
fn seg_pos(segs: &[Seg]) -> SegPos {
  match segs.last() {
    Some(Seg::Ready(s)) => SegPos { seg_idx: segs.len() - 1, byte_off: s.len() },
    _ => SegPos { seg_idx: segs.len(), byte_off: 0 },
  }
}

struct OutputBuf<'a> {
  segs: &'a mut Vec<Seg>,
  main_ref: Option<&'a [Seg]>,
}
impl OutputBuf<'_> {
  const fn is_main(&self) -> bool {
    self.main_ref.is_none()
  }
}

fn snapshot_seg_range(src: &[Seg], start: SegPos, end: SegPos) -> Vec<Seg> {
  let mut out = Vec::new();
  let last_idx = if end.byte_off > 0 { end.seg_idx } else { end.seg_idx.saturating_sub(1) };
  for (idx, seg) in src.iter().enumerate().take(last_idx + 1).skip(start.seg_idx) {
    match seg {
      Seg::Ready(s) => {
        let lo = if idx == start.seg_idx { start.byte_off } else { 0 };
        let hi = if idx == end.seg_idx { end.byte_off } else { s.len() };
        if hi > lo {
          out_buf(&mut out).push_str(&s[lo..hi]);
        }
      }
      Seg::Pending(fb, prod) => out.push(Seg::Pending(fb.clone(), Arc::clone(prod))),
    }
  }
  out
}

fn replay_seg_range_disjoint(src: &[Seg], start: SegPos, end: SegPos, dst: &mut Vec<Seg>, budget: &mut VmBudget, allow_async: bool) -> Result<(), TemplateError> {
  let last_idx = if end.byte_off > 0 { end.seg_idx } else { end.seg_idx.saturating_sub(1) };
  for (idx, seg) in src.iter().enumerate().take(last_idx + 1).skip(start.seg_idx) {
    match seg {
      Seg::Ready(s) => {
        let lo = if idx == start.seg_idx { start.byte_off } else { 0 };
        let hi = if idx == end.seg_idx { end.byte_off } else { s.len() };
        if hi > lo {
          budget.charge_alloc(hi - lo, SourceSpan::default())?;
          out_buf(dst).push_str(&s[lo..hi]);
        }
      }
      Seg::Pending(fb, prod) => push_pending(dst, allow_async, fb.clone(), Arc::clone(prod))?,
    }
  }
  Ok(())
}

fn replay_seg_range_in_place(segs: &mut Vec<Seg>, start: SegPos, end: SegPos, budget: &mut VmBudget, allow_async: bool) -> Result<(), TemplateError> {
  let last_idx = if end.byte_off > 0 { end.seg_idx } else { end.seg_idx.saturating_sub(1) };
  for idx in start.seg_idx..=last_idx {
    match &segs[idx] {
      Seg::Ready(s) => {
        let lo = if idx == start.seg_idx { start.byte_off } else { 0 };
        let hi = if idx == end.seg_idx { end.byte_off } else { s.len() };
        if hi > lo {
          budget.charge_alloc(hi - lo, SourceSpan::default())?;
          let copy = s[lo..hi].to_owned();
          out_buf(segs).push_str(&copy);
        }
      }
      Seg::Pending(fb, prod) => {
        let (fb, prod) = (fb.clone(), Arc::clone(prod));
        push_pending(segs, allow_async, fb, prod)?;
      }
    }
  }
  Ok(())
}

fn replay_buffered_segs(buf: &[Seg], dst: &mut Vec<Seg>, budget: &mut VmBudget, allow_async: bool) -> Result<(), TemplateError> {
  for s in buf {
    match s {
      Seg::Ready(t) if !t.is_empty() => {
        budget.charge_alloc(t.len(), SourceSpan::default())?;
        out_buf(dst).push_str(t);
      }
      Seg::Ready(_) => {}
      Seg::Pending(fb, prod) => push_pending(dst, allow_async, fb.clone(), Arc::clone(prod))?,
    }
  }
  Ok(())
}

enum SlotState {
  Unrendered,
  Empty,
  InMain { start: SegPos, end: SegPos },
  Buffered(Vec<Seg>),
}

enum SlotStates {
  Single(RefCell<SlotState>),
  Many(Vec<RefCell<SlotState>>),
}

struct SlotScope<'a> {
  slots: &'a BTreeMap<String, Vec<IrOp>>,
  states: SlotStates,
  cur_path: Option<&'a Path>,
  env: &'a EvalEnv<'a>,
  frames: Option<&'a LoopFrame<'a>>,
  parent_slots: Option<&'a SlotScope<'a>>,
}
impl<'a> SlotScope<'a> {
  fn new(slots: &'a BTreeMap<String, Vec<IrOp>>, cur_path: Option<&'a Path>, env: &'a EvalEnv<'a>, frames: Option<&'a LoopFrame<'a>>, parent_slots: Option<&'a SlotScope<'a>>) -> Self {
    let states = if slots.len() == 1 {
      SlotStates::Single(RefCell::new(SlotState::Unrendered))
    } else {
      let mut v = Vec::with_capacity(slots.len());
      for _ in 0..slots.len() {
        v.push(RefCell::new(SlotState::Unrendered));
      }
      SlotStates::Many(v)
    };
    Self { slots, states, cur_path, env, frames, parent_slots }
  }
  fn get(&self, key: &str) -> Option<(&'a [IrOp], &RefCell<SlotState>)> {
    match &self.states {
      SlotStates::Single(cell) => self.slots.iter().next().filter(|(k, _)| k.as_str() == key).map(|(_, ops)| (ops.as_slice(), cell)),
      SlotStates::Many(cells) => self.slots.iter().enumerate().find(|(_, (k, _))| k.as_str() == key).map(|(idx, (_, ops))| (ops.as_slice(), &cells[idx])),
    }
  }
}

struct Eval<'a> {
  budget: &'a mut VmBudget,
  ctx: &'a RenderContext,
  depth: usize,
  op_depth: usize,
  allow_async: bool,
  raw_attr_mode: bool,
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
  fn eval_tpl(&mut self, tpl: &CompiledTemplate, cur_path: Option<&Path>, props: Props<'_>, slots: Option<&SlotScope<'_>>, out: &mut OutputBuf<'_>) -> Result<(), TemplateError> {
    self.budget.consume_fuel(SourceSpan::default())?;
    if self.depth > self.ctx.max_component_depth {
      return Err(TemplateError::Render(format!("maximum component nesting depth ({}) exceeded", self.ctx.max_component_depth)));
    }
    let mut env = EvalEnv { props, prop_schema: Some(&tpl.prop_schema), locals: HashMap::new() };
    if let Some(fm) = &tpl.frontmatter {
      run_frontmatter(fm, &mut env, &self.ctx.hosts, self.budget)?;
    }
    self.ops(&tpl.ops, cur_path, &env, None, slots, out)
  }
  fn ops(&mut self, ops: &[IrOp], cur_path: Option<&Path>, env: &EvalEnv<'_>, frames: Option<&LoopFrame<'_>>, slots: Option<&SlotScope<'_>>, out: &mut OutputBuf<'_>) -> Result<(), TemplateError> {
    for op in ops {
      self.budget.consume_fuel(SourceSpan::default())?;
      match op {
        IrOp::StaticHtml(h) if !h.is_empty() => {
          self.budget.charge_alloc(h.len(), SourceSpan::default())?;
          out_buf(out.segs).push_str(h);
        }
        IrOp::StaticHtml(_) => {}
        IrOp::TextExpr { expr, span, context } => {
          let mode = if self.raw_attr_mode { WriteMode::Raw } else { WriteMode::Escaped(*context) };
          if mode != WriteMode::Escaped(EscapeContext::ForbiddenAttr) {
            let val = eval_expr(expr, env, frames, &self.ctx.hosts, self.budget, *span)?;
            write_val(val.as_ref(), self.budget, *span, out.segs, mode)?;
          }
        }
        IrOp::RawExpr { expr, span } => {
          let val = eval_expr(expr, env, frames, &self.ctx.hosts, self.budget, *span)?;
          write_val(val.as_ref(), self.budget, *span, out.segs, WriteMode::Raw)?;
        }
        IrOp::SanitizedAttr { kind, parts, span } => {
          let mut tmp_segs = Vec::new();
          let main_ref = out.main_ref.or(Some(out.segs.as_slice()));
          let mut tmp_out = OutputBuf { segs: &mut tmp_segs, main_ref };
          let (prev_async, prev_raw) = (self.allow_async, self.raw_attr_mode);
          self.allow_async = false;
          self.raw_attr_mode = true;
          let r = self.with_op_depth(*span, |e| e.ops(parts, cur_path, env, frames, slots, &mut tmp_out));
          (self.allow_async, self.raw_attr_mode) = (prev_async, prev_raw);
          r?;
          let mut combined = String::new();
          for seg in tmp_segs {
            if let Seg::Ready(s) = seg {
              combined.push_str(&s);
            }
          }
          let cleaned = match kind {
            SanitizedAttrKind::Url => sanitize_url_attr(&combined),
            SanitizedAttrKind::Srcset => sanitize_srcset_attr(&combined),
          };
          write_escaped_charged(&cleaned, self.budget, *span, out.segs, 0, false, write_escaped_attr)?;
        }
        IrOp::Conditional { branches, else_ops } => {
          let chosen = branches.iter().find_map(|(cond, sp, bops)| match eval_expr(cond, env, frames, &self.ctx.hosts, self.budget, *sp) {
            Ok(v) if v.is_truthy() => Some(Ok((*sp, bops.as_slice()))),
            Ok(_) => None,
            Err(e) => Some(Err(e)),
          });
          let (sp, target) = match chosen.transpose()? {
            Some((sp, bops)) => (sp, bops),
            None => (branches.first().map_or_else(SourceSpan::default, |(_, s, _)| *s), else_ops.as_slice()),
          };
          self.with_op_depth(sp, |e| e.ops(target, cur_path, env, frames, slots, out))?;
        }
        IrOp::Loop { iterable, item, index, span, body, else_ops } => {
          let val = eval_expr(iterable, env, frames, &self.ctx.hosts, self.budget, *span)?;
          let slice: &[TemplateValue] = match val.as_ref() {
            TemplateValue::List(xs) => xs,
            TemplateValue::Null => &[],
            o => return Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot iterate over {}", o.type_name())), *span)),
          };
          if slice.is_empty() {
            self.with_op_depth(*span, |e| e.ops(else_ops, cur_path, env, frames, slots, out))?;
          } else {
            let mut frame = LoopFrame { item_name: item, item: &slice[0], index_name: index.as_deref(), index: TemplateValue::Int(0), parent: frames };
            for (i, elem) in slice.iter().enumerate() {
              self.budget.charge_loop_iteration(*span)?;
              (frame.item, frame.index) = (elem, TemplateValue::Int(i as i64));
              self.with_op_depth(*span, |e| e.ops(body, cur_path, env, Some(&frame), slots, out))?;
            }
          }
        }
        IrOp::SlotOutlet { name, fallback } => {
          let key = name.as_deref().unwrap_or(DEFAULT_SLOT);
          let mut handled = false;
          if let Some(scope) = slots
            && let Some((sops, state_cell)) = scope.get(key)
          {
            let tag = match &*state_cell.borrow() {
              SlotState::Unrendered => 0u8,
              SlotState::Empty => 1u8,
              SlotState::InMain { .. } => 2u8,
              SlotState::Buffered(_) => 3u8,
            };
            match tag {
              0 => {
                let start = seg_pos(out.segs);
                self.with_op_depth(SourceSpan::default(), |e| e.ops(sops, scope.cur_path, scope.env, scope.frames, scope.parent_slots, out))?;
                let end = seg_pos(out.segs);
                if start == end {
                  *state_cell.borrow_mut() = SlotState::Empty;
                } else {
                  handled = true;
                  *state_cell.borrow_mut() = if out.is_main() { SlotState::InMain { start, end } } else { SlotState::Buffered(snapshot_seg_range(out.segs, start, end)) };
                }
              }
              1 => {}
              2 => {
                handled = true;
                let (start, end) = match *state_cell.borrow() {
                  SlotState::InMain { start, end } => (start, end),
                  _ => unreachable!(),
                };
                if let Some(main) = out.main_ref {
                  replay_seg_range_disjoint(main, start, end, out.segs, self.budget, self.allow_async)?;
                } else {
                  replay_seg_range_in_place(out.segs, start, end, self.budget, self.allow_async)?;
                }
              }
              _ => {
                handled = true;
                let borrowed = state_cell.borrow();
                if let SlotState::Buffered(buf) = &*borrowed {
                  replay_buffered_segs(buf, out.segs, self.budget, self.allow_async)?;
                }
              }
            }
          }
          if !handled {
            if let Some(prod) = self.ctx.async_slots.get(key) {
              let fb = if !fallback.is_empty() && self.allow_async && self.depth < self.ctx.max_component_depth {
                let (mut fb_segs, prev) = (Vec::new(), std::mem::replace(&mut self.allow_async, false));
                let main_ref = out.main_ref.or(Some(out.segs.as_slice()));
                let mut fb_out = OutputBuf { segs: &mut fb_segs, main_ref };
                self.depth += 1;
                let r = self.with_op_depth(SourceSpan::default(), |e| e.ops(fallback, cur_path, env, frames, slots, &mut fb_out));
                (self.depth, self.allow_async) = (self.depth - 1, prev);
                r?;
                fb_segs.pop().and_then(|s| match s {
                  Seg::Ready(t) if !t.is_empty() => Some(t),
                  _ => None,
                })
              } else {
                None
              };
              push_pending(out.segs, self.allow_async, fb, Arc::clone(prod))?;
            } else if !fallback.is_empty() {
              self.depth += 1;
              let r = self.with_op_depth(SourceSpan::default(), |e| e.ops(fallback, cur_path, env, frames, slots, out));
              self.depth -= 1;
              r?;
            }
          }
        }
        IrOp::ComponentCall { name, props, slots: cs } => {
          let (child_path, child) = match (self.ctx.scoped_components.as_deref(), cur_path) {
            (Some(sc), Some(p)) if self.depth > 0 => sc.by_path.get(p).and_then(|m| m.get(name)).map(|(dp, dt)| (Some(dp.as_path()), dt.as_ref())),
            (Some(sc), Some(p)) => sc
              .by_path
              .get(p)
              .and_then(|m| m.get(name))
              .map(|(dp, dt)| (Some(dp.as_path()), dt.as_ref()))
              .or_else(|| self.ctx.components.get(name).map(|dt| (sc.hash_to_path.get(&dt.hash).map(PathBuf::as_path), dt.as_ref()))),
            (sc, _) => self.ctx.components.get(name).map(|dt| (sc.and_then(|s| s.hash_to_path.get(&dt.hash).map(PathBuf::as_path)), dt.as_ref())),
          }
          .ok_or_else(|| TemplateError::Render(format!("component `<{name}>` is not registered")))?;
          let slot_scope = (!cs.is_empty()).then(|| SlotScope::new(cs, cur_path, env, frames, slots));
          if props.is_empty() {
            self.depth += 1;
            let res = self.eval_tpl(child, child_path, Props::Empty, slot_scope.as_ref(), out);
            self.depth -= 1;
            res?;
          } else if props.len() <= 16 {
            let mut cp: Vec<(&str, Cow<'_, TemplateValue>)> = Vec::with_capacity(props.len());
            for (k, v) in props {
              let val = match v {
                PropArg::Static(s) => Cow::Borrowed(s),
                PropArg::Expr { expr, span } => eval_expr(expr, env, frames, &self.ctx.hosts, self.budget, *span)?,
              };
              cp.push((k.as_str(), val));
            }
            self.depth += 1;
            let res = self.eval_tpl(child, child_path, Props::Slice(&cp), slot_scope.as_ref(), out);
            self.depth -= 1;
            res?;
          } else {
            let mut cp: HashMap<&str, Cow<'_, TemplateValue>> = HashMap::with_capacity(props.len());
            for (k, v) in props {
              let val = match v {
                PropArg::Static(s) => Cow::Borrowed(s),
                PropArg::Expr { expr, span } => eval_expr(expr, env, frames, &self.ctx.hosts, self.budget, *span)?,
              };
              cp.insert(k.as_str(), val);
            }
            self.depth += 1;
            let res = self.eval_tpl(child, child_path, Props::Map(&cp), slot_scope.as_ref(), out);
            self.depth -= 1;
            res?;
          }
        }
      }
    }
    Ok(())
  }
}

pub struct TemplateStream {
  inner: HtmlStream,
}
impl Stream for TemplateStream {
  type Item = Result<String, TemplateError>;
  fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    Pin::new(&mut self.inner).poll_next(cx).map(|o| o.map(|r| r.map_err(map_ssr_err)))
  }
}

fn map_ssr_err(e: SsrError) -> TemplateError {
  match e {
    SsrError::Deferred(m) | SsrError::Timeout(m) => TemplateError::Render(m),
    o => TemplateError::Render(o.to_string()),
  }
}
fn eval_root(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext, allow_async: bool) -> Result<Vec<Seg>, TemplateError> {
  let cap = tpl.estimated_size.min(ctx.limits.max_allocations);
  let (mut segs, mut budget) = (vec![Seg::Ready(String::with_capacity(cap))], VmBudget::new(ctx.limits));
  let root_path = ctx.scoped_components.as_deref().and_then(|sc| sc.root.as_deref().or_else(|| sc.hash_to_path.get(&tpl.hash).map(PathBuf::as_path)));
  let mut out = OutputBuf { segs: &mut segs, main_ref: None };
  Eval { budget: &mut budget, ctx, depth: 0, op_depth: 0, allow_async, raw_attr_mode: false }.eval_tpl(tpl, root_path, Props::Root(props), None, &mut out)?;
  Ok(segs)
}
pub fn render_to_string(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<String, TemplateError> {
  Ok(match eval_root(tpl, props, ctx, false)?.pop() {
    Some(Seg::Ready(s)) => s,
    _ => String::new(),
  })
}
pub fn render_stream(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<TemplateStream, TemplateError> {
  Ok(TemplateStream { inner: render_stream_with_options(render_to_ssr_html(tpl, props, ctx)?, ctx.options.clone()) })
}
pub async fn render_to_string_async(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<String, TemplateError> {
  render_to_string_with_options(render_to_ssr_html(tpl, props, ctx)?, &ctx.options).await.map_err(map_ssr_err)
}
pub fn render_to_ssr_html(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<Html, TemplateError> {
  let mut nodes: Vec<Html> = eval_root(tpl, props, ctx, true)?
    .into_iter()
    .filter_map(|seg| match seg {
      Seg::Ready(s) if s.is_empty() => None,
      Seg::Ready(s) => Some(raw(s)),
      Seg::Pending(fb, prod) => {
        let fut = prod();
        let mapped: BoxFuture<'static, Result<Html, SsrError>> = Box::pin(async move { fut.await.map(raw).map_err(|e| SsrError::Deferred(e.to_string())) });
        let (loading, err_fb) = fb.filter(|f| !f.is_empty()).map_or((Html::Empty, None), |s| (raw(s.clone()), Some(raw(s))));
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
) -> Result<HtmlStream, TemplateError> {
  let doc = head.document_async_with_options(lang, page, h("body").child(render_to_ssr_html(t, p, c)?), &c.options).await.map_err(map_ssr_err)?;
  Ok(render_stream_with_options(doc, c.options.clone()))
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
mod server_impl {
  use super::*;
  use crate::runtime::TemplateService;
  use cordis_core::Context as CordisContext;
  use cordis_server::{HttpError, HttpMiddleware, HttpRoute, Request, RouteOptions, RoutePath, Server, ServerError};

  fn mount<F: Fn(&Request) -> HashMap<String, TemplateValue> + Send + Sync + 'static>(
    ctx: &CordisContext, path: impl Into<RoutePath>, template_id: impl Into<String>, props_fn: F, stream: bool,
  ) -> Result<Arc<HttpRoute>, TemplateError> {
    let server = ctx.get_service::<Server>().ok_or_else(|| TemplateError::Render("cordis-server `Server` service is not registered".into()))?;
    let templates = ctx.get_service::<TemplateService>().ok_or_else(|| TemplateError::Render("std:template `TemplateService` is not registered".into()))?;
    let (tid, pfn) = (Arc::<str>::from(template_id.into()), Arc::new(props_fn));
    let h: HttpMiddleware = Arc::new(move |req, res, _| {
      let (t, id, f) = (templates.clone(), Arc::clone(&tid), Arc::clone(&pfn));
      Box::pin(async move {
        let map_e = |e: TemplateError| match e {
          TemplateError::Cache(m) => HttpError::new(404, Some(m)).into(),
          o => ServerError::internal(o.to_string()),
        };
        if stream {
          let (tpl, rc) = t.resolve_for_render(id.as_ref()).map_err(map_e)?;
          res.set_html_stream_with_options(render_to_ssr_html(&tpl, &f(&req), &rc).map_err(map_e)?, rc.options);
        } else {
          res.set_html(&t.render(id.as_ref(), &f(&req)).map_err(map_e)?.html);
        }
        Ok(None)
      })
    });
    server.get(ctx, path, h, RouteOptions::new()).map_err(|e| TemplateError::Render(e.to_string()))
  }
  pub fn mount_template_route<F: Fn(&Request) -> HashMap<String, TemplateValue> + Send + Sync + 'static>(
    ctx: &CordisContext, path: impl Into<RoutePath>, template_id: impl Into<String>, props_fn: F,
  ) -> Result<Arc<HttpRoute>, TemplateError> {
    mount(ctx, path, template_id, props_fn, false)
  }
  pub fn mount_template_stream_route<F: Fn(&Request) -> HashMap<String, TemplateValue> + Send + Sync + 'static>(
    ctx: &CordisContext, path: impl Into<RoutePath>, template_id: impl Into<String>, props_fn: F,
  ) -> Result<Arc<HttpRoute>, TemplateError> {
    mount(ctx, path, template_id, props_fn, true)
  }
}
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
pub use server_impl::{mount_template_route, mount_template_stream_route};
