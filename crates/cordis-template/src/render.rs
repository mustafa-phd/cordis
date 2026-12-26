use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use cordis_core::lock;
use cordis_ssr::{
  AbortSignal, ErrorMode, FALLBACK, Html, HtmlStream, PageInfo, RenderHead, RenderOptions, SsrError, TemplateValue, fragment, h, is_blocked_fragment_id, raw, render_stream_with_options,
  render_to_string_with_options, try_suspense_with_fallback, visit_sanitized_srcset_attr, visit_sanitized_style_attr, visit_sanitized_url_attr, write_escaped_attr, write_escaped_text,
};
use futures_util::{future::BoxFuture, stream::Stream};

use crate::cache::{ResolvedPlan, ScopeMap, ScopedComponents, fill_prop_map, fill_slot_map};
use crate::error::{SourceSpan, TemplateError, VmErrorKind};
use crate::eval::{EvalEnv, FastVal, MappedProps, NULL_VALUE, Props, SlotTable, SlotVal, VmBudget, eval_expr_prog, eval_slot_field, format_compound_value, push_i64_str, with_slot_env};
use crate::ir::{
  AsyncSlotProducer, BlockBatch, CompiledTemplate, ComponentLibrary, ComponentSlot, DEFAULT_MAX_COMPONENT_DEPTH, DEFAULT_SLOT, ExecOp, ExecProgram, FastPropArg, GuardedTarget, HostRegistry, OpRange,
  SanitizedAttrKind, SimpleRef, StrSpan, VmLimits, WriteCtx,
};

pub const SERVICE_TEMPLATE_SLOT_RESOLVER: &str = "std:template:slot-resolver";

pub type SlotFuture = BoxFuture<'static, Result<Option<String>, TemplateError>>;

pub trait TemplateSlotResolver: Send + Sync + 'static {
  fn has_providers(&self) -> bool;
  fn has_provider_for(&self, slot_name: &str) -> bool {
    let _ = slot_name;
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
    Self {
      components,
      hosts,
      limits,
      options,
      max_component_depth: DEFAULT_MAX_COMPONENT_DEPTH,
      async_slots: HashMap::new(),
      slot_resolver: None,
      scoped_components,
      resolved_plan,
      base_components,
      cancel: None,
    }
  }
}

#[derive(Clone)]
enum SlotFallback {
  Static(Arc<str>),
  Dynamic(Arc<SegBuf>),
}
impl SlotFallback {
  fn approx_len(&self) -> usize {
    match self {
      Self::Static(s) => s.len(),
      Self::Dynamic(sb) => sb.approx_len(),
    }
  }
  fn is_empty(&self) -> bool {
    match self {
      Self::Static(s) => s.is_empty(),
      Self::Dynamic(sb) => sb.segs.is_empty() && sb.buf.is_empty(),
    }
  }
  fn push_loading_text(&self, out: &mut String) {
    match self {
      Self::Static(s) => out.push_str(s),
      Self::Dynamic(sb) => sb.push_loading_text(out),
    }
  }
}

#[derive(Clone)]
enum PendingSource {
  AsyncSlot(AsyncSlotProducer),
  Resolver(TemplateSlotResolverService, Arc<str>),
}

enum Seg {
  Ready(String),
  Shared(Arc<str>),
  Pending(Option<SlotFallback>, PendingSource),
}
impl Seg {
  #[inline]
  fn as_str(&self) -> Option<&str> {
    match self {
      Self::Ready(s) => Some(s),
      Self::Shared(s) => Some(s),
      Self::Pending(..) => None,
    }
  }
  fn clone_non_ready(&self) -> Self {
    match self {
      Self::Shared(a) => Self::Shared(Arc::clone(a)),
      Self::Pending(fb, src) => Self::Pending(fb.clone(), src.clone()),
      Self::Ready(s) => Self::Ready(s.clone()),
    }
  }
}

#[derive(Default)]
pub(crate) struct SegBuf {
  buf: String,
  segs: Vec<Seg>,
}
impl SegBuf {
  fn with_capacity(cap: usize) -> Self {
    Self { buf: String::with_capacity(cap), segs: Vec::new() }
  }
  #[inline]
  fn pos(&self) -> SegPos {
    (self.segs.len(), self.buf.len())
  }
  fn push_seg(&mut self, seg: Seg) {
    if !self.buf.is_empty() {
      self.segs.push(Seg::Ready(std::mem::take(&mut self.buf)));
    }
    self.segs.push(seg);
  }
  fn clear(&mut self) {
    self.buf.clear();
    self.segs.clear();
  }
  fn has_pending(&self) -> bool {
    self.segs.iter().any(|s| matches!(s, Seg::Pending(..)))
  }
  fn approx_len(&self) -> usize {
    self.segs.iter().fold(self.buf.len(), |acc, seg| match seg {
      Seg::Ready(s) => acc.saturating_add(s.len()),
      Seg::Shared(s) => acc.saturating_add(s.len()),
      Seg::Pending(fb, _) => acc.saturating_add(1).saturating_add(fb.as_ref().map_or(0, SlotFallback::approx_len)),
    })
  }
  fn push_loading_text(&self, out: &mut String) {
    for seg in &self.segs {
      match seg {
        Seg::Ready(s) => out.push_str(s),
        Seg::Shared(s) => out.push_str(s),
        Seg::Pending(Some(fb), _) => fb.push_loading_text(out),
        Seg::Pending(None, _) => {}
      }
    }
    out.push_str(&self.buf);
  }
  fn into_segs(mut self) -> Vec<Seg> {
    if !self.buf.is_empty() {
      self.segs.push(Seg::Ready(std::mem::take(&mut self.buf)));
    }
    self.segs
  }
  fn into_string(self) -> String {
    if self.segs.is_empty() {
      return self.buf;
    }
    let mut segs = self.into_segs();
    if segs.len() == 1 {
      return match segs.pop() {
        Some(Seg::Ready(s)) => s,
        Some(Seg::Shared(s)) => s.to_string(),
        _ => String::new(),
      };
    }
    let mut out = String::with_capacity(segs.iter().filter_map(Seg::as_str).map(str::len).fold(0usize, usize::saturating_add));
    segs.iter().filter_map(Seg::as_str).for_each(|s| out.push_str(s));
    out
  }
}

fn push_pending(out: &mut SegBuf, budget: &mut VmBudget, allow_async: bool, fb: Option<SlotFallback>, source: PendingSource) -> Result<(), TemplateError> {
  if !allow_async {
    return Err(TemplateError::Render("template contains async slots; use render_to_string_async or render_stream".into()));
  }
  budget.charge_alloc(1usize.saturating_add(fb.as_ref().map_or(0, SlotFallback::approx_len)), SourceSpan::default())?;
  out.push_seg(Seg::Pending(fb, source));
  Ok(())
}

#[inline]
fn write_charged(min_len: usize, precharged: usize, quote: bool, budget: &mut VmBudget, sp: SourceSpan, buf: &mut String, write_fn: impl FnOnce(&mut String)) -> Result<(), TemplateError> {
  if min_len == 0 {
    return Ok(());
  }
  if min_len > precharged && min_len - precharged > budget.remaining_alloc() {
    return budget.charge_alloc(min_len - precharged, sp);
  }
  let before = buf.len();
  if quote {
    buf.push('"');
  }
  write_fn(buf);
  if quote {
    buf.push('"');
  }
  if let Err(e) = budget.charge_extra(buf.len() - before, precharged, sp) {
    buf.truncate(before);
    return Err(e);
  }
  Ok(())
}

const SRCSET_FLAGS: [u8; 256] = {
  let mut t = [0u8; 256];
  let mut i = 0usize;
  while i < 256 {
    let c = i as u8;
    let mut f = 0u8;
    if c <= 0x20 || c == 0x7f || c == b',' {
      f |= 1;
    }
    if c < 0x20 || c == 0x7f || c == b'(' {
      f |= 2;
    }
    if matches!(c, b'&' | b'<' | b'>' | b'"' | b'\'') {
      f |= 4;
    }
    t[i] = f;
    i += 1;
  }
  t
};

#[inline]
fn write_escaped_fast(s: &str, quote: bool, precharged: usize, budget: &mut VmBudget, sp: SourceSpan, buf: &mut String, escape_fn: impl FnOnce(&str, &mut String)) -> Result<(), TemplateError> {
  if !quote && s.is_empty() {
    return Ok(());
  }
  let max_out = s.len().saturating_mul(6).saturating_add(if quote { 2 } else { 0 });
  if precharged == 0 && max_out <= budget.remaining_alloc() {
    let before = buf.len();
    if quote {
      buf.push('"');
    }
    escape_fn(s, buf);
    if quote {
      buf.push('"');
    }
    budget.sub_alloc_sat(buf.len() - before);
    return Ok(());
  }
  let min_len = s.len().saturating_add(if quote { 2 } else { 0 });
  write_charged(min_len, precharged, quote, budget, sp, buf, |b| escape_fn(s, b))
}

#[inline]
fn try_write_fast_http_srcset(s: &str, buf: &mut String) -> bool {
  let (b, mut i, mut esc) = (s.as_bytes(), 0usize, 0u8);
  while i < b.len() {
    while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b',') {
      i += 1;
    }
    if i >= b.len() {
      break;
    }
    if b[i..].starts_with(b"https://") {
      i += 8;
    } else if b[i..].starts_with(b"http://") {
      i += 7;
    } else {
      return false;
    }
    let mut url_flags = 0u8;
    while i < b.len() && !b[i].is_ascii_whitespace() {
      url_flags |= SRCSET_FLAGS[b[i] as usize];
      i += 1;
    }
    if url_flags & 1 != 0 {
      return false;
    }
    let mut desc_flags = 0u8;
    while i < b.len() && b[i] != b',' {
      desc_flags |= SRCSET_FLAGS[b[i] as usize];
      i += 1;
    }
    if desc_flags & 2 != 0 {
      return false;
    }
    esc |= (url_flags | desc_flags) & 4;
    i += usize::from(i < b.len() && b[i] == b',');
  }
  if esc != 0 {
    write_escaped_attr(s, buf);
  } else {
    buf.push_str(s);
  }
  true
}

fn write_sanitized_charged(s: &str, kind: SanitizedAttrKind, precharged: usize, budget: &mut VmBudget, sp: SourceSpan, buf: &mut String) -> Result<(), TemplateError> {
  if s.is_empty() {
    return Ok(());
  }
  budget.charge_str_fuel(s.len(), sp)?;
  let b = s.as_bytes();
  let is_http = b.starts_with(b"https://") || b.starts_with(b"http://");
  if kind == SanitizedAttrKind::Url && is_http && !b.last().is_some_and(u8::is_ascii_whitespace) {
    return write_escaped_fast(s, false, precharged, budget, sp, buf, write_escaped_attr);
  }
  if kind == SanitizedAttrKind::Srcset && is_http {
    if precharged == 0 && s.len().saturating_mul(6) <= budget.remaining_alloc() {
      let before = buf.len();
      if try_write_fast_http_srcset(s, buf) {
        budget.sub_alloc_sat(buf.len() - before);
        return Ok(());
      }
    } else {
      if s.len() > precharged && s.len() - precharged > budget.remaining_alloc() {
        return budget.charge_alloc(s.len() - precharged, sp);
      }
      let before = buf.len();
      if try_write_fast_http_srcset(s, buf) {
        if let Err(e) = budget.charge_extra(buf.len() - before, precharged, sp) {
          buf.truncate(before);
          return Err(e);
        }
        return Ok(());
      }
    }
  }
  let mut credit = precharged;
  let before = buf.len();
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
  let res = match kind {
    SanitizedAttrKind::Url => visit_sanitized_url_attr(s, &mut emit),
    SanitizedAttrKind::Srcset => visit_sanitized_srcset_attr(s, &mut emit),
    SanitizedAttrKind::Style => visit_sanitized_style_attr(s, &mut emit),
  };
  if res.is_err() {
    buf.truncate(before);
  }
  res
}

#[inline]
fn write_str_ctx(s: &str, budget: &mut VmBudget, sp: SourceSpan, buf: &mut String, ctx: WriteCtx, precharged: usize) -> Result<(), TemplateError> {
  match ctx {
    WriteCtx::Text => write_escaped_fast(s, false, precharged, budget, sp, buf, write_escaped_text),
    WriteCtx::AttrQuoted => write_escaped_fast(s, false, precharged, budget, sp, buf, write_escaped_attr),
    WriteCtx::AttrUnquoted => write_escaped_fast(s, true, precharged, budget, sp, buf, write_escaped_attr),
    WriteCtx::UrlAttr => write_sanitized_charged(s, SanitizedAttrKind::Url, precharged, budget, sp, buf),
    WriteCtx::SrcsetAttr => write_sanitized_charged(s, SanitizedAttrKind::Srcset, precharged, budget, sp, buf),
    WriteCtx::StyleAttr => write_sanitized_charged(s, SanitizedAttrKind::Style, precharged, budget, sp, buf),
    WriteCtx::Raw if !s.is_empty() => {
      budget.charge_extra(s.len(), precharged, sp)?;
      buf.push_str(s);
      Ok(())
    }
    WriteCtx::Raw => Ok(()),
  }
}

#[inline]
fn write_null(budget: &mut VmBudget, sp: SourceSpan, buf: &mut String, ctx: WriteCtx) -> Result<(), TemplateError> {
  if ctx == WriteCtx::AttrUnquoted {
    budget.charge_alloc(2, sp)?;
    buf.push_str("\"\"");
  }
  Ok(())
}

#[inline]
fn write_i64(n: i64, budget: &mut VmBudget, sp: SourceSpan, buf: &mut String, ctx: WriteCtx) -> Result<(), TemplateError> {
  if ctx != WriteCtx::AttrUnquoted && budget.remaining_alloc() >= 20 {
    let before = buf.len();
    push_i64_str(buf, n);
    budget.sub_alloc_sat(buf.len() - before);
    return Ok(());
  }
  let quote = ctx == WriteCtx::AttrUnquoted;
  write_charged(if quote { 3 } else { 1 }, 0, quote, budget, sp, buf, |b| push_i64_str(b, n))
}

#[inline]
fn push_guarded_raw(pq: &str, quote: char, s: &str, budget: &mut VmBudget, sp: SourceSpan, buf: &mut String) -> Result<(), TemplateError> {
  budget.charge_alloc(pq.len().saturating_add(s.len()).saturating_add(quote.len_utf8()), sp)?;
  buf.push_str(pq);
  buf.push_str(s);
  buf.push(quote);
  Ok(())
}

#[inline]
fn write_guarded_i64(pq: &str, quote: char, n: i64, budget: &mut VmBudget, sp: SourceSpan, buf: &mut String) -> Result<(), TemplateError> {
  budget.charge_fuel(1, sp)?;
  let mut num_buf = [0u8; 21];
  let Ok(s) = std::str::from_utf8(cordis_integrity::ascii::fmt_i64(n, &mut num_buf)) else { return Ok(()) };
  push_guarded_raw(pq, quote, s, budget, sp, buf)
}

const GUARDED_ID_FLAGS: [u8; 256] = {
  let mut t = [0u8; 256];
  let mut i = 0usize;
  while i < 256 {
    let c = i as u8;
    let mut f = 0u8;
    if !c.is_ascii_alphabetic() && c != b'_' {
      f |= 1;
    }
    if matches!(c, b'&' | b'<' | b'>' | b'"' | b'\'') {
      f |= 2;
    }
    t[i] = f;
    i += 1;
  }
  t
};

#[inline]
fn write_guarded_str(pq: &str, quote: char, s: &str, precharged: usize, budget: &mut VmBudget, sp: SourceSpan, buf: &mut String) -> Result<(), TemplateError> {
  budget.charge_str_fuel(s.len(), sp)?;
  let b = s.as_bytes();
  if precharged == 0
    && let (Some(&first), Some(&last)) = (b.first(), b.last())
    && (0x21..=0x7E).contains(&first)
    && (0x21..=0x7E).contains(&last)
    && !matches!(first, b'c' | b'C' | b'$')
  {
    let flags = b.iter().fold(0u8, |acc, &c| acc | GUARDED_ID_FLAGS[c as usize]);
    if flags == 1 {
      return push_guarded_raw(pq, quote, s, budget, sp, buf);
    }
  }
  if !is_blocked_fragment_id(s) {
    let min_len = pq.len().saturating_add(s.len()).saturating_add(quote.len_utf8());
    write_charged(min_len, precharged, false, budget, sp, buf, |b| {
      b.push_str(pq);
      write_escaped_attr(s, b);
      b.push(quote);
    })?;
  }
  Ok(())
}

trait ValWriter: Copy {
  fn write_null(self, budget: &mut VmBudget, sp: SourceSpan, buf: &mut String) -> Result<(), TemplateError>;
  fn write_bool(self, b: bool, budget: &mut VmBudget, sp: SourceSpan, buf: &mut String) -> Result<(), TemplateError>;
  fn write_i64(self, n: i64, budget: &mut VmBudget, sp: SourceSpan, buf: &mut String) -> Result<(), TemplateError>;
  fn write_str(self, s: &str, budget: &mut VmBudget, sp: SourceSpan, buf: &mut String) -> Result<(), TemplateError>;
  fn write_slow(self, v: &TemplateValue, budget: &mut VmBudget, sp: SourceSpan, buf: &mut String) -> Result<(), TemplateError>;
}

#[derive(Clone, Copy)]
struct GuardedWriter<'a>(&'a str, char);

impl ValWriter for GuardedWriter<'_> {
  #[inline]
  fn write_null(self, _: &mut VmBudget, _: SourceSpan, _: &mut String) -> Result<(), TemplateError> {
    Ok(())
  }
  #[inline]
  fn write_bool(self, b: bool, budget: &mut VmBudget, sp: SourceSpan, buf: &mut String) -> Result<(), TemplateError> {
    budget.charge_fuel(1, sp)?;
    push_guarded_raw(self.0, self.1, if b { "true" } else { "false" }, budget, sp, buf)
  }
  #[inline]
  fn write_i64(self, n: i64, budget: &mut VmBudget, sp: SourceSpan, buf: &mut String) -> Result<(), TemplateError> {
    write_guarded_i64(self.0, self.1, n, budget, sp, buf)
  }
  #[inline]
  fn write_str(self, s: &str, budget: &mut VmBudget, sp: SourceSpan, buf: &mut String) -> Result<(), TemplateError> {
    write_guarded_str(self.0, self.1, s, 0, budget, sp, buf)
  }
  #[cold]
  #[inline(never)]
  fn write_slow(self, v: &TemplateValue, budget: &mut VmBudget, sp: SourceSpan, buf: &mut String) -> Result<(), TemplateError> {
    match v {
      TemplateValue::Float(_) => {
        let mut s = String::new();
        let _ = write!(s, "{v}");
        write_guarded_str(self.0, self.1, &s, 0, budget, sp, buf)
      }
      other => {
        let formatted = format_compound_value(other, budget, sp)?;
        write_guarded_str(self.0, self.1, &formatted, formatted.len(), budget, sp, buf)
      }
    }
  }
}

impl ValWriter for WriteCtx {
  #[inline]
  fn write_null(self, budget: &mut VmBudget, sp: SourceSpan, buf: &mut String) -> Result<(), TemplateError> {
    write_null(budget, sp, buf, self)
  }
  #[inline]
  fn write_bool(self, b: bool, budget: &mut VmBudget, sp: SourceSpan, buf: &mut String) -> Result<(), TemplateError> {
    write_str_ctx(if b { "true" } else { "false" }, budget, sp, buf, self, 0)
  }
  #[inline]
  fn write_i64(self, n: i64, budget: &mut VmBudget, sp: SourceSpan, buf: &mut String) -> Result<(), TemplateError> {
    write_i64(n, budget, sp, buf, self)
  }
  #[inline]
  fn write_str(self, s: &str, budget: &mut VmBudget, sp: SourceSpan, buf: &mut String) -> Result<(), TemplateError> {
    write_str_ctx(s, budget, sp, buf, self, 0)
  }
  #[cold]
  #[inline(never)]
  fn write_slow(self, v: &TemplateValue, budget: &mut VmBudget, sp: SourceSpan, buf: &mut String) -> Result<(), TemplateError> {
    let quote = self == WriteCtx::AttrUnquoted;
    match v {
      TemplateValue::Float(_) => write_charged(if quote { 3 } else { 1 }, 0, quote, budget, sp, buf, |b| {
        let _ = write!(b, "{v}");
      }),
      other => {
        let formatted = format_compound_value(other, budget, sp)?;
        write_str_ctx(&formatted, budget, sp, buf, self, formatted.len())
      }
    }
  }
}

#[inline]
fn write_val_with<W: ValWriter>(w: W, v: &TemplateValue, budget: &mut VmBudget, sp: SourceSpan, buf: &mut String) -> Result<(), TemplateError> {
  match v {
    TemplateValue::String(s) => w.write_str(s, budget, sp, buf),
    TemplateValue::Int(n) => w.write_i64(*n, budget, sp, buf),
    TemplateValue::Null => w.write_null(budget, sp, buf),
    TemplateValue::Bool(b) => w.write_bool(*b, budget, sp, buf),
    other => w.write_slow(other, budget, sp, buf),
  }
}

#[inline]
fn write_fast_val_with<W: ValWriter>(w: W, v: &FastVal<'_, '_>, budget: &mut VmBudget, sp: SourceSpan, buf: &mut String) -> Result<(), TemplateError> {
  match v {
    FastVal::Null => w.write_null(budget, sp, buf),
    FastVal::Bool(b) => w.write_bool(*b, budget, sp, buf),
    FastVal::Int(n) => w.write_i64(*n, budget, sp, buf),
    FastVal::Float(f) => w.write_slow(&TemplateValue::Float(*f), budget, sp, buf),
    FastVal::Str(s) => w.write_str(s, budget, sp, buf),
    FastVal::Borrowed(tv) | FastVal::Local(tv) => write_val_with(w, tv, budget, sp, buf),
    FastVal::Owned(tv) => write_val_with(w, tv, budget, sp, buf),
  }
}

type SegPos = (usize, usize);

struct OutputBuf<'a> {
  out: &'a mut SegBuf,
  main_ref: Option<&'a SegBuf>,
}

enum SegItem<'a> {
  Str(&'a str),
  Shared(&'a Arc<str>),
  Pending(&'a Option<SlotFallback>, &'a PendingSource),
}

#[inline]
fn seg_buf_item(sb: &SegBuf, idx: usize) -> SegItem<'_> {
  match sb.segs.get(idx) {
    Some(Seg::Ready(s)) => SegItem::Str(s),
    Some(Seg::Shared(a)) => SegItem::Shared(a),
    Some(Seg::Pending(fb, p)) => SegItem::Pending(fb, p),
    None => SegItem::Str(&sb.buf),
  }
}

#[inline]
fn seg_range_bounds(start: SegPos, end: SegPos) -> Option<(usize, usize)> {
  (start != end).then(|| (start.0, if end.1 > 0 { end.0 } else { end.0.saturating_sub(1) }))
}

fn take_seg_item(sb: &SegBuf, idx: usize, start: SegPos, end: SegPos, budget: &mut VmBudget, allow_async: bool) -> Result<Option<Seg>, TemplateError> {
  match seg_buf_item(sb, idx) {
    SegItem::Str(s) => {
      let (lo, hi) = (if idx == start.0 { start.1 } else { 0 }, if idx == end.0 { end.1 } else { s.len() });
      if hi <= lo {
        return Ok(None);
      }
      budget.charge_alloc(hi - lo, SourceSpan::default())?;
      Ok(Some(Seg::Shared(Arc::from(&s[lo..hi]))))
    }
    SegItem::Shared(a) => {
      budget.charge_alloc(a.len(), SourceSpan::default())?;
      Ok(Some(Seg::Shared(Arc::clone(a))))
    }
    SegItem::Pending(fb, src) => {
      if !allow_async {
        return Err(TemplateError::Render("template contains async slots; use render_to_string_async or render_stream".into()));
      }
      budget.charge_alloc(1usize.saturating_add(fb.as_ref().map_or(0, SlotFallback::approx_len)), SourceSpan::default())?;
      Ok(Some(Seg::Pending(fb.clone(), src.clone())))
    }
  }
}

fn copy_seg_range(src: Option<&SegBuf>, start: SegPos, end: SegPos, dst: &mut SegBuf, budget: &mut VmBudget, allow_async: bool) -> Result<(), TemplateError> {
  let Some((first, last)) = seg_range_bounds(start, end) else { return Ok(()) };
  for idx in first..=last {
    if let Some(sb) = src
      && let SegItem::Str(s) = seg_buf_item(sb, idx)
    {
      let (lo, hi) = (if idx == start.0 { start.1 } else { 0 }, if idx == end.0 { end.1 } else { s.len() });
      if hi > lo {
        budget.charge_alloc(hi - lo, SourceSpan::default())?;
        dst.buf.push_str(&s[lo..hi]);
      }
      continue;
    }
    if let Some(seg) = take_seg_item(src.unwrap_or(dst), idx, start, end, budget, allow_async)? {
      dst.push_seg(seg);
    }
  }
  Ok(())
}

fn promote_in_main(src: Option<&SegBuf>, start: SegPos, end: SegPos, dst: &mut SegBuf, budget: &mut VmBudget, allow_async: bool) -> Result<SlotState, TemplateError> {
  let Some((first, last)) = seg_range_bounds(start, end) else { return Ok(SlotState::Empty) };
  if first == last {
    return Ok(match take_seg_item(src.unwrap_or(dst), first, start, end, budget, allow_async)? {
      None => SlotState::Empty,
      Some(Seg::Shared(shared)) => {
        dst.push_seg(Seg::Shared(Arc::clone(&shared)));
        SlotState::Shared(shared)
      }
      Some(seg) => {
        dst.push_seg(seg.clone_non_ready());
        SlotState::Buffered(Box::new(SegBuf { buf: String::new(), segs: vec![seg] }))
      }
    });
  }
  let count = last - first + 1;
  budget.charge_alloc(count.saturating_mul(std::mem::size_of::<Seg>()), SourceSpan::default())?;
  let mut buf = Vec::with_capacity(count);
  for idx in first..=last {
    if let Some(seg) = take_seg_item(src.unwrap_or(dst), idx, start, end, budget, allow_async)? {
      buf.push(seg);
    }
  }
  buf.iter().for_each(|seg| dst.push_seg(seg.clone_non_ready()));
  Ok(SlotState::Buffered(Box::new(SegBuf { buf: String::new(), segs: buf })))
}

enum SlotState {
  Unrendered,
  Empty,
  InMain(SegPos, SegPos),
  Shared(Arc<str>),
  Buffered(Box<SegBuf>),
}

#[derive(Clone, Copy)]
struct FrameScope<'a> {
  path: Option<&'a Path>,
  map: Option<&'a ScopeMap>,
}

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
  #[inline]
  fn find(&self, outlet_idx: u32, key: &str) -> Option<(usize, &'a ComponentSlot)> {
    let idx = if let Some(map) = self.slot_map
      && let Some(&mapped) = map.get(outlet_idx as usize)
    {
      if mapped == u16::MAX {
        return None;
      }
      mapped as usize
    } else {
      self.slots.iter().position(|s| s.name.1 as usize == key.len() && self.prog.pool_str(s.name) == key)?
    };
    Some((idx, &self.slots[idx]))
  }
}

#[derive(Clone, Copy)]
pub(crate) struct EvalCtx<'a> {
  components: &'a ComponentLibrary,
  hosts: &'a HostRegistry,
  limits: VmLimits,
  max_component_depth: usize,
  max_output_bytes: Option<usize>,
  async_slots: Option<&'a HashMap<String, AsyncSlotProducer>>,
  slot_resolver: Option<&'a TemplateSlotResolverService>,
  scoped_components: Option<&'a ScopedComponents>,
  resolved_plan: Option<&'a ResolvedPlan>,
  components_overridden: bool,
  cancel: Option<&'a Arc<AtomicBool>>,
}
impl<'a> EvalCtx<'a> {
  #[allow(clippy::too_many_arguments)]
  pub fn new(
    components: &'a ComponentLibrary, hosts: &'a HostRegistry, limits: VmLimits, max_component_depth: usize, max_output_bytes: Option<usize>, scoped_components: Option<&'a ScopedComponents>,
    resolved_plan: Option<&'a ResolvedPlan>, cancel: Option<&'a Arc<AtomicBool>>,
  ) -> Self {
    Self { components, hosts, limits, max_component_depth, max_output_bytes, async_slots: None, slot_resolver: None, scoped_components, resolved_plan, components_overridden: false, cancel }
  }
  fn from_render_context(ctx: &'a RenderContext) -> Self {
    let components_overridden = ctx.base_components.as_ref().is_some_and(|base| !Arc::ptr_eq(base, &ctx.components));
    Self {
      async_slots: Some(&ctx.async_slots),
      slot_resolver: ctx.slot_resolver.as_ref().filter(|r| r.has_providers()),
      components_overridden,
      ..Self::new(
        &ctx.components,
        &ctx.hosts,
        ctx.limits,
        ctx.max_component_depth,
        ctx.options.max_output_bytes,
        ctx.scoped_components.as_deref(),
        (!components_overridden).then_some(ctx.resolved_plan.as_deref()).flatten(),
        ctx.cancel.as_ref(),
      )
    }
  }
}

const COMP_CACHE_SIZE: usize = 32;

#[inline]
fn comp_cache_slot(prog_ptr: *const ExecProgram, call_idx: u32) -> usize {
  let h = (prog_ptr as usize).wrapping_mul(0x9e37_79b9) ^ (call_idx as usize).wrapping_mul(0x517c_c1b7);
  ((h >> 6) ^ h) & (COMP_CACHE_SIZE - 1)
}

#[derive(Clone, Copy)]
struct CachedCall<'a> {
  prog_ptr: *const ExecProgram,
  scope_map_ptr: *const ScopeMap,
  allow_flat: bool,
  call_idx: u32,
  child: &'a CompiledTemplate,
  child_prog: &'a ExecProgram,
  child_path: Option<&'a Path>,
  prop_map: [u16; 8],
  prop_map_len: u8,
  slot_map: [u16; 8],
  slot_map_len: u8,
}

#[derive(Clone, Copy)]
struct PropEvalCtx<'a, 'e> {
  prog: &'a ExecProgram,
  env: &'e EvalEnv<'a, 'e>,
  slot_slice: &'e [SlotVal<'e>],
}

#[derive(Clone, Copy)]
struct ChildTarget<'a> {
  tpl: &'a CompiledTemplate,
  prog: &'a ExecProgram,
  path: Option<&'a Path>,
  plan_node: Option<u32>,
}

enum RefVal<'a> {
  Null,
  Int(i64),
  Val(&'a TemplateValue),
}

fn append_self_range_tl(buf: &mut String, start: usize, end: usize) {
  const MAX_TL_CAP: usize = 64 * 1024;
  thread_local! {
    static COPY_SCRATCH: RefCell<String> = const { RefCell::new(String::new()) };
  }
  buf.reserve(end - start);
  let mut copy_with = |scratch: &mut String| {
    let mut pos = start;
    while pos < end {
      let avail = (end - pos).min(MAX_TL_CAP);
      let cut = if pos + avail < end { buf.floor_char_boundary(pos + avail) - pos } else { avail };
      let cut = if cut == 0 { buf[pos..].chars().next().map_or(0, char::len_utf8) } else { cut };
      scratch.clear();
      scratch.push_str(&buf[pos..pos + cut]);
      buf.push_str(scratch);
      pos += cut;
    }
    scratch.clear();
    scratch.shrink_to(MAX_TL_CAP);
  };
  if !COPY_SCRATCH.with(|cell| cell.try_borrow_mut().map(|mut s| copy_with(&mut s)).is_ok()) {
    copy_with(&mut String::new());
  }
}

#[cold]
#[inline(never)]
fn field_err(field: &str, ty: &str, sp: SourceSpan) -> TemplateError {
  TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot access `.{field}` on {ty}")), sp)
}

#[inline(always)]
fn tv_field_lookup<'b>(v: &'b TemplateValue, field: &str, sp: SourceSpan) -> Result<RefVal<'b>, TemplateError> {
  match v {
    TemplateValue::Map(m) => Ok(m.get(field).map_or(RefVal::Null, RefVal::Val)),
    TemplateValue::Null => Ok(RefVal::Null),
    TemplateValue::List(xs) if field == "length" => Ok(RefVal::Int(xs.len() as i64)),
    TemplateValue::String(s) if field == "length" => Ok(RefVal::Int(s.len() as i64)),
    _ => Err(field_err(field, v.type_name(), sp)),
  }
}

#[inline(always)]
fn eval_simple_ref_inner<'p, 'e, const EXTRA_FUEL: u64, const CHARGE: bool>(
  budget: &mut VmBudget, target: SimpleRef, prog: &'p ExecProgram, env: &'e EvalEnv<'p, 'e>, slot_slice: &'e [SlotVal<'e>], sp: SourceSpan,
) -> Result<RefVal<'e>, TemplateError>
where
  'p: 'e,
{
  match target {
    SimpleRef::Local(slot) => {
      if CHARGE {
        budget.check_depth(1, sp)?;
        budget.charge_fuel(1 + EXTRA_FUEL, sp)?;
      }
      Ok(match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
        SlotVal::Ref(v) => RefVal::Val(v),
        SlotVal::Int(n) => RefVal::Int(n),
        SlotVal::Empty => RefVal::Null,
      })
    }
    SimpleRef::LocalField(slot, field_span) => {
      if CHARGE {
        budget.check_depth(2, sp)?;
        budget.charge_fuel(2 + EXTRA_FUEL, sp)?;
      }
      let field = prog.pool_str(field_span);
      match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
        SlotVal::Ref(v) => tv_field_lookup(v, field, sp),
        SlotVal::Empty => Ok(RefVal::Null),
        SlotVal::Int(_) => Err(field_err(field, "int", sp)),
      }
    }
    SimpleRef::PropField(prop_id, check_props_key) => {
      if CHARGE {
        budget.check_depth(1, sp)?;
        budget.charge_fuel(1 + EXTRA_FUEL, sp)?;
      }
      match env.get_prop_field(prop_id, prog, check_props_key) {
        (Some(pv), true) => {
          if CHARGE {
            budget.check_depth(1, sp)?;
            budget.charge_fuel(1, sp)?;
          }
          tv_field_lookup(pv, prog.prop_name(prop_id), sp)
        }
        (Some(v), false) => Ok(RefVal::Val(v)),
        (None, _) => Ok(RefVal::Null),
      }
    }
  }
}

#[inline(always)]
fn push_i64_batched(n: i64, ctx: WriteCtx, budget: &mut VmBudget, prog: &ExecProgram, span: u32, buf: &mut String) -> Result<(), TemplateError> {
  if ctx != WriteCtx::AttrUnquoted && budget.remaining_alloc() >= 20 {
    let before = buf.len();
    push_i64_str(buf, n);
    budget.sub_alloc_sat(buf.len() - before);
    Ok(())
  } else {
    write_i64(n, budget, prog.span(span), buf, ctx)
  }
}

fn exec_batched_ops(ops: &[ExecOp], prog: &ExecProgram, env: &EvalEnv<'_, '_>, hosts: &HostRegistry, budget: &mut VmBudget, buf: &mut String) -> Result<(), TemplateError> {
  let slot_slice = env.slot_table_slice();
  for &op in ops {
    match op {
      ExecOp::StaticHtml(span) => {
        if span.1 > 0 {
          buf.push_str(prog.pool_str(span));
        }
      }
      ExecOp::WriteLocalField { slot, field, ctx, span } => {
        let fname = prog.pool_str(field);
        match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
          SlotVal::Ref(TemplateValue::Map(m)) => match m.get(fname) {
            Some(TemplateValue::String(s)) if ctx == WriteCtx::Text => {
              if !s.is_empty() {
                if s.len().saturating_mul(6) <= budget.remaining_alloc() {
                  let before = buf.len();
                  write_escaped_text(s, buf);
                  budget.sub_alloc_sat(buf.len() - before);
                } else {
                  write_str_ctx(s, budget, prog.span(span), buf, WriteCtx::Text, 0)?;
                }
              }
            }
            Some(TemplateValue::Int(n)) => push_i64_batched(*n, ctx, budget, prog, span, buf)?,
            Some(v) => write_val_with(ctx, v, budget, prog.span(span), buf)?,
            None => write_null(budget, prog.span(span), buf, ctx)?,
          },
          SlotVal::Empty | SlotVal::Ref(TemplateValue::Null) => write_null(budget, prog.span(span), buf, ctx)?,
          other => {
            let sp = prog.span(span);
            let res = eval_slot_field(other, fname, sp)?;
            write_fast_val_with(ctx, &res, budget, sp, buf)?;
          }
        }
      }
      ExecOp::WriteRef { target, ctx, span } => {
        let sp = prog.span(span);
        match eval_simple_ref_inner::<1, false>(budget, target, prog, env, slot_slice, sp)? {
          RefVal::Val(v) => write_val_with(ctx, v, budget, sp, buf)?,
          RefVal::Int(n) => write_i64(n, budget, sp, buf, ctx)?,
          RefVal::Null => write_null(budget, sp, buf, ctx)?,
        }
      }
      ExecOp::WriteLocalAddInt { slot, imm, fallback_prog, ctx, span } => {
        let fast_int = match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
          SlotVal::Int(n) => Some(n),
          SlotVal::Ref(TemplateValue::Int(n)) => Some(*n),
          _ => None,
        };
        if let Some(sum) = fast_int.and_then(|n| n.checked_add(i64::from(imm))) {
          push_i64_batched(sum, ctx, budget, prog, span, buf)?;
        } else {
          let sp = prog.span(span);
          let val = eval_expr_prog(prog, fallback_prog, env, hosts, budget, sp, true)?;
          write_fast_val_with(ctx, &val, budget, sp, buf)?;
        }
      }
      ExecOp::WriteLocalFieldTernary(idx) => {
        let t = prog.ternaries[idx as usize];
        let field = prog.pool_str(t.field);
        let truthy = match slot_slice.get(t.slot as usize).copied().unwrap_or(SlotVal::Empty) {
          SlotVal::Ref(TemplateValue::Map(m)) => m.get(field).is_some_and(TemplateValue::is_truthy),
          SlotVal::Empty | SlotVal::Ref(TemplateValue::Null) => false,
          other => eval_slot_field(other, field, prog.span(t.span))?.is_truthy(),
        };
        if t.has_pre_rendered {
          let chosen = prog.pool_str(if truthy { t.then_str } else { t.else_str });
          if !chosen.is_empty() {
            if chosen.len() <= budget.remaining_alloc() {
              budget.sub_alloc_sat(chosen.len());
              buf.push_str(chosen);
            } else {
              return budget.alloc_exceeded(prog.span(t.span));
            }
          }
        } else {
          let sp = prog.span(t.span);
          let val = eval_expr_prog(prog, if truthy { t.then_prog } else { t.else_prog }, env, hosts, budget, sp, true)?;
          write_fast_val_with(t.ctx, &val, budget, sp, buf)?;
        }
      }
      ExecOp::WriteExpr { prog_idx, ctx, span } => {
        let sp = prog.span(span);
        let val = eval_expr_prog(prog, prog_idx, env, hosts, budget, sp, true)?;
        write_fast_val_with(ctx, &val, budget, sp, buf)?;
      }
      ExecOp::GuardedAttrExpr(idx) => {
        let g = prog.guarded_exprs[idx as usize];
        let (pq, sp) = (prog.pool_str(g.prefix_quote), prog.span(g.span));
        let gw = GuardedWriter(pq, g.quote);
        let GuardedTarget::Ref(r) = g.target else { unreachable!() };
        match eval_simple_ref_inner::<1, false>(budget, r, prog, env, slot_slice, sp)? {
          RefVal::Val(v) => write_val_with(gw, v, budget, sp, buf)?,
          RefVal::Int(n) => write_guarded_i64(pq, g.quote, n, budget, sp, buf)?,
          RefVal::Null => {}
        }
      }
      _ => unreachable!(),
    }
  }
  Ok(())
}

struct Eval<'b, 'a> {
  budget: &'b mut VmBudget,
  ctx: EvalCtx<'a>,
  root_path: Option<&'a Path>,
  depth: usize,
  op_depth: usize,
  allow_async: bool,
  raw_attr_mode: bool,
  scratch: SegBuf,
  comp_cache: Option<Box<[Option<CachedCall<'a>>; COMP_CACHE_SIZE]>>,
}
impl<'a> Eval<'_, 'a> {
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
  fn write_ctx(&self, ctx: WriteCtx) -> WriteCtx {
    if self.raw_attr_mode { WriteCtx::Raw } else { ctx }
  }
  #[cold]
  #[inline(never)]
  fn write_local_field_slow(&mut self, sv: SlotVal<'_>, fname: &str, sp: SourceSpan, buf: &mut String, wctx: WriteCtx) -> Result<(), TemplateError> {
    let res = eval_slot_field(sv, fname, sp)?;
    write_fast_val_with(wctx, &res, self.budget, sp, buf)
  }
  #[inline]
  fn exec_maybe_batched(&mut self, range: OpRange, extra_fuel: u64, batch: BlockBatch, frame: EvalFrame<'_>, out: &mut OutputBuf<'_>) -> Result<(), TemplateError> {
    let total_fuel = extra_fuel + u64::from(batch.static_fuel);
    if batch.straight_line && !self.raw_attr_mode && self.budget.try_commit_batch(total_fuel, batch.static_bytes as usize, usize::from(batch.max_depth)) {
      return exec_batched_ops(frame.prog.ops_slice(range), frame.prog, frame.env, self.ctx.hosts, self.budget, &mut out.out.buf);
    }
    if extra_fuel > 0 {
      self.budget.charge_fuel(extra_fuel, SourceSpan::default())?;
    }
    self.exec_range(range, frame, out)
  }
  #[allow(clippy::too_many_arguments)]
  fn eval_buffered(&mut self, range: OpRange, frame: EvalFrame<'_>, out: &OutputBuf<'_>, sp: SourceSpan, raw_attr: bool, allow_async: bool, bump_depth: bool) -> Result<SegBuf, TemplateError> {
    let mut tmp = std::mem::take(&mut self.scratch);
    tmp.clear();
    let mut tmp_out = OutputBuf { out: &mut tmp, main_ref: out.main_ref.or(Some(out.out)) };
    let (prev_async, prev_raw) = (std::mem::replace(&mut self.allow_async, allow_async), std::mem::replace(&mut self.raw_attr_mode, raw_attr));
    self.depth += usize::from(bump_depth);
    let r = self.with_op_depth(sp, |e| e.exec_range(range, frame, &mut tmp_out));
    self.depth -= usize::from(bump_depth);
    (self.allow_async, self.raw_attr_mode) = (prev_async, prev_raw);
    r?;
    Ok(tmp)
  }
  fn with_buffered_str<T>(
    &mut self, range: OpRange, frame: EvalFrame<'_>, out: &mut OutputBuf<'_>, sp: SourceSpan, f: impl FnOnce(&mut Self, &str, &mut SegBuf) -> Result<T, TemplateError>,
  ) -> Result<T, TemplateError> {
    let tmp = self.eval_buffered(range, frame, out, sp, true, false, false)?;
    if tmp.segs.is_empty() {
      let res = f(self, &tmp.buf, out.out);
      if self.scratch.buf.capacity() < tmp.buf.capacity() {
        self.scratch = tmp;
      }
      res
    } else {
      f(self, &tmp.into_string(), out.out)
    }
  }
  #[inline(always)]
  fn eval_child(&mut self, target: ChildTarget<'_>, props: Props<'_>, slots: Option<&SlotScope<'_>>, out: &mut OutputBuf<'_>) -> Result<(), TemplateError> {
    self.depth += 1;
    let res = self.eval_tpl(target.tpl, target.prog, target.path, target.plan_node, props, slots, out);
    self.depth -= 1;
    res
  }
  #[allow(clippy::too_many_arguments)]
  fn eval_tpl(
    &mut self, tpl: &CompiledTemplate, prog: &ExecProgram, cur_path: Option<&Path>, plan_node: Option<u32>, props: Props<'_>, slots: Option<&SlotScope<'_>>, out: &mut OutputBuf<'_>,
  ) -> Result<(), TemplateError> {
    self.budget.check_cancelled(SourceSpan::default())?;
    if self.depth > self.ctx.max_component_depth {
      return Err(TemplateError::Render(format!("maximum component nesting depth ({}) exceeded", self.ctx.max_component_depth)));
    }
    let scope = FrameScope { path: cur_path, map: (plan_node.is_none() && !tpl.imports.is_empty()).then(|| self.ctx.scoped_components.zip(cur_path).and_then(|(sc, p)| sc.scope_map(p))).flatten() };
    let prop_schema = (!tpl.prop_schema.is_empty()).then_some(&tpl.prop_schema);
    if prog.max_slots == 0 && prog.fm_bindings.is_empty() {
      let env = EvalEnv::with_table(props, prop_schema, &[]);
      return self.exec_maybe_batched(prog.root_range, 1, prog.root_batch, EvalFrame { prog, scope, plan_node, env: &env, slots }, out);
    }
    self.budget.charge_fuel(1, SourceSpan::default())?;
    self.eval_tpl_with_slots(tpl, prog, scope, plan_node, props, slots, out)
  }
  #[inline(never)]
  #[allow(clippy::too_many_arguments)]
  fn eval_tpl_with_slots(
    &mut self, tpl: &CompiledTemplate, prog: &ExecProgram, scope: FrameScope<'_>, plan_node: Option<u32>, props: Props<'_>, slots: Option<&SlotScope<'_>>, out: &mut OutputBuf<'_>,
  ) -> Result<(), TemplateError> {
    let prop_schema = (!tpl.prop_schema.is_empty()).then_some(&tpl.prop_schema);
    let hosts = self.ctx.hosts;
    with_slot_env(
      self,
      |this| this.budget,
      prog,
      tpl.fm_slots,
      prog.max_slots,
      props,
      prop_schema,
      hosts,
      |this, env| this.exec_maybe_batched(prog.root_range, 0, prog.root_batch, EvalFrame { prog, scope, plan_node, env, slots }, out),
    )
  }
  fn run_loop_slice<'b>(&mut self, lp_idx: u32, sp: SourceSpan, slice: &'b [TemplateValue], frame: EvalFrame<'b>, out: &mut OutputBuf<'_>) -> Result<(), TemplateError> {
    let lp = frame.prog.loops[lp_idx as usize];
    let batch = lp.batch;
    if lp.est_body_bytes > 0 {
      out.out.buf.reserve(slice.len().saturating_mul(lp.est_body_bytes as usize).min(self.budget.remaining_alloc()));
    }
    let mut table = SlotTable::from_slice_budgeted(frame.env.slot_table_slice(), self.budget, sp)?;
    let slot_buf: &mut [SlotVal<'b>] = &mut table;
    let (item_idx, index_slot, can_batch) = (lp.item_slot as usize, lp.has_index.then_some(lp.index_slot as usize), batch.straight_line && !self.raw_attr_mode);
    let body_ops = frame.prog.ops_slice(lp.body);
    let bind = |slots: &mut [SlotVal<'b>], idx: usize, elem: &'b TemplateValue| {
      if let Some(c) = index_slot.and_then(|s| slots.get_mut(s)) {
        *c = SlotVal::Int(idx as i64);
      }
      if let Some(c) = slots.get_mut(item_idx) {
        *c = SlotVal::Ref(elem);
      }
    };
    self.with_op_depth(sp, |e| {
      let mut i = 0usize;
      while i < slice.len() {
        if can_batch {
          let chunk = e.budget.charge_loop_batch(slice.len() - i, u64::from(batch.static_fuel), batch.static_bytes as usize, usize::from(batch.max_depth), sp)?;
          if chunk > 0 {
            let (prog, hosts, buf) = (frame.prog, e.ctx.hosts, &mut out.out.buf);
            for elem in &slice[i..i + chunk] {
              bind(slot_buf, i, elem);
              exec_batched_ops(body_ops, prog, &frame.env.rebind_table(slot_buf), hosts, e.budget, buf)?;
              i += 1;
            }
            continue;
          }
        }
        e.budget.charge_loop_iteration(sp)?;
        bind(slot_buf, i, &slice[i]);
        let iter_env = frame.env.rebind_table(slot_buf);
        e.exec_range(lp.body, EvalFrame { env: &iter_env, ..frame }, out)?;
        i += 1;
      }
      Ok(())
    })
  }
  fn exec_range(&mut self, range: OpRange, frame: EvalFrame<'_>, out: &mut OutputBuf<'_>) -> Result<(), TemplateError> {
    let EvalFrame { prog, env, slots, .. } = frame;
    let slot_slice = env.slot_table_slice();
    for &op in prog.ops_slice(range) {
      match op {
        ExecOp::StaticHtml(span) => {
          self.budget.charge_fuel(1, SourceSpan::default())?;
          if span.1 > 0 {
            self.budget.charge_alloc(span.1 as usize, SourceSpan::default())?;
            out.out.buf.push_str(prog.pool_str(span));
          }
        }
        ExecOp::WriteLocalField { slot, field, ctx, span } => {
          let (sp, wctx) = (prog.span(span), self.write_ctx(ctx));
          self.budget.check_depth(2, sp)?;
          self.budget.charge_fuel(3, sp)?;
          let fname = prog.pool_str(field);
          match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
            SlotVal::Ref(TemplateValue::Map(m)) => match m.get(fname) {
              Some(v) => write_val_with(wctx, v, self.budget, sp, &mut out.out.buf)?,
              None => write_null(self.budget, sp, &mut out.out.buf, wctx)?,
            },
            SlotVal::Empty | SlotVal::Ref(TemplateValue::Null) => write_null(self.budget, sp, &mut out.out.buf, wctx)?,
            other => self.write_local_field_slow(other, fname, sp, &mut out.out.buf, wctx)?,
          }
        }
        ExecOp::WriteRef { target, ctx, span } => {
          let (sp, wctx) = (prog.span(span), self.write_ctx(ctx));
          match eval_simple_ref_inner::<1, true>(self.budget, target, prog, env, slot_slice, sp)? {
            RefVal::Val(v) => write_val_with(wctx, v, self.budget, sp, &mut out.out.buf)?,
            RefVal::Int(n) => write_i64(n, self.budget, sp, &mut out.out.buf, wctx)?,
            RefVal::Null => write_null(self.budget, sp, &mut out.out.buf, wctx)?,
          }
        }
        ExecOp::WriteLocalAddInt { slot, imm, fallback_prog, ctx, span } => {
          let (sp, wctx) = (prog.span(span), self.write_ctx(ctx));
          let fast_int = match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
            SlotVal::Int(n) => Some(n),
            SlotVal::Ref(TemplateValue::Int(n)) => Some(*n),
            _ => None,
          };
          if let Some(sum) = fast_int.and_then(|n| n.checked_add(i64::from(imm))) {
            self.budget.check_depth(2, sp)?;
            self.budget.charge_fuel(4, sp)?;
            write_i64(sum, self.budget, sp, &mut out.out.buf, wctx)?;
          } else {
            self.budget.charge_fuel(1, SourceSpan::default())?;
            let val = eval_expr_prog(prog, fallback_prog, env, self.ctx.hosts, self.budget, sp, false)?;
            write_fast_val_with(wctx, &val, self.budget, sp, &mut out.out.buf)?;
          }
        }
        ExecOp::WriteLocalFieldTernary(idx) => {
          let t = prog.ternaries[idx as usize];
          let sp = prog.span(t.span);
          self.budget.check_depth(2, sp)?;
          self.budget.charge_fuel(5, sp)?;
          let field = prog.pool_str(t.field);
          let truthy = match slot_slice.get(t.slot as usize).copied().unwrap_or(SlotVal::Empty) {
            SlotVal::Ref(TemplateValue::Map(m)) => m.get(field).is_some_and(TemplateValue::is_truthy),
            SlotVal::Empty | SlotVal::Ref(TemplateValue::Null) => false,
            other => eval_slot_field(other, field, sp)?.is_truthy(),
          };
          if t.has_pre_rendered && !self.raw_attr_mode {
            let chosen = prog.pool_str(if truthy { t.then_str } else { t.else_str });
            if !chosen.is_empty() {
              self.budget.charge_alloc(chosen.len(), sp)?;
              out.out.buf.push_str(chosen);
            }
          } else {
            let val = eval_expr_prog(prog, if truthy { t.then_prog } else { t.else_prog }, env, self.ctx.hosts, self.budget, sp, true)?;
            write_fast_val_with(self.write_ctx(t.ctx), &val, self.budget, sp, &mut out.out.buf)?;
          }
        }
        ExecOp::WriteExpr { prog_idx, ctx, span } => {
          self.budget.charge_fuel(1, SourceSpan::default())?;
          let sp = prog.span(span);
          let val = eval_expr_prog(prog, prog_idx, env, self.ctx.hosts, self.budget, sp, false)?;
          write_fast_val_with(self.write_ctx(ctx), &val, self.budget, sp, &mut out.out.buf)?;
        }
        ExecOp::BatchRun(idx) => {
          let seg = prog.batches[idx as usize];
          if !self.raw_attr_mode && self.budget.try_commit_batch(u64::from(seg.batch.static_fuel), seg.batch.static_bytes as usize, usize::from(seg.batch.max_depth)) {
            exec_batched_ops(prog.ops_slice(seg.range), prog, env, self.ctx.hosts, self.budget, &mut out.out.buf)?;
          } else {
            self.exec_range(seg.range, frame, out)?;
          }
        }
        ExecOp::GuardedAttrExpr(idx) => {
          let g = prog.guarded_exprs[idx as usize];
          let (pq, sp) = (prog.pool_str(g.prefix_quote), prog.span(g.span));
          let gw = GuardedWriter(pq, g.quote);
          match g.target {
            GuardedTarget::Ref(r) => match eval_simple_ref_inner::<1, true>(self.budget, r, prog, env, slot_slice, sp)? {
              RefVal::Val(v) => write_val_with(gw, v, self.budget, sp, &mut out.out.buf)?,
              RefVal::Int(n) => write_guarded_i64(pq, g.quote, n, self.budget, sp, &mut out.out.buf)?,
              RefVal::Null => {}
            },
            GuardedTarget::Expr(prog_idx) => {
              self.budget.charge_fuel(1, SourceSpan::default())?;
              let val = eval_expr_prog(prog, prog_idx, env, self.ctx.hosts, self.budget, sp, false)?;
              write_fast_val_with(gw, &val, self.budget, sp, &mut out.out.buf)?;
            }
          }
        }
        ExecOp::SanitizedAttr(idx) => {
          self.budget.charge_fuel(1, SourceSpan::default())?;
          let s = prog.sanitized[idx as usize];
          let sp = prog.span(s.span);
          let ctx = match s.kind {
            SanitizedAttrKind::Url => WriteCtx::UrlAttr,
            SanitizedAttrKind::Srcset => WriteCtx::SrcsetAttr,
            SanitizedAttrKind::Style => WriteCtx::StyleAttr,
          };
          self.with_buffered_str(s.parts, frame, out, sp, |e, combined, dst| write_str_ctx(combined, e.budget, sp, &mut dst.buf, ctx, combined.len()))?;
        }
        ExecOp::GuardedAttr(idx) => {
          self.budget.charge_fuel(1, SourceSpan::default())?;
          let g = prog.guarded[idx as usize];
          let (prefix, sp) = (prog.pool_str(g.prefix), prog.span(g.span));
          self.with_buffered_str(g.parts, frame, out, sp, |e, combined, dst| {
            e.budget.charge_str_fuel(combined.len(), sp)?;
            if !is_blocked_fragment_id(combined) {
              write_charged(prefix.len().saturating_add(combined.len()).saturating_add(2), combined.len(), false, e.budget, sp, &mut dst.buf, |buf| {
                buf.push_str(prefix);
                buf.push(g.quote);
                write_escaped_attr(combined, buf);
                buf.push(g.quote);
              })?;
            }
            Ok(())
          })?;
        }
        ExecOp::Cond(idx) => {
          self.budget.charge_fuel(1, SourceSpan::default())?;
          let c = &prog.conds[idx as usize];
          let mut target = (prog.span(c.default_span), c.else_range);
          for &(cprog, sp_idx, brange) in &c.branches {
            let sp = prog.span(sp_idx);
            if eval_expr_prog(prog, cprog, env, self.ctx.hosts, self.budget, sp, false)?.is_truthy() {
              target = (sp, brange);
              break;
            }
          }
          self.with_op_depth(target.0, |e| e.exec_range(target.1, frame, out))?;
        }
        ExecOp::Loop(idx) => {
          self.budget.charge_fuel(1, SourceSpan::default())?;
          let lp = prog.loops[idx as usize];
          let sp = prog.span(lp.span);
          let val = eval_expr_prog(prog, lp.iterable_prog, env, self.ctx.hosts, self.budget, sp, false)?;
          let slice: &[TemplateValue] = match &val {
            FastVal::Borrowed(TemplateValue::List(xs)) | FastVal::Local(TemplateValue::List(xs)) | FastVal::Owned(TemplateValue::List(xs)) => xs,
            FastVal::Null => &[],
            o => return Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot iterate over {}", o.type_name())), sp)),
          };
          if slice.is_empty() {
            self.with_op_depth(sp, |e| e.exec_range(lp.else_range, frame, out))?;
          } else {
            self.run_loop_slice(idx, sp, slice, frame, out)?;
          }
        }
        ExecOp::SlotOutlet(idx) => {
          self.budget.charge_fuel(1, SourceSpan::default())?;
          self.exec_slot_outlet(idx, frame, slots, out)?;
        }
        ExecOp::ComponentCall(idx) => {
          self.budget.charge_fuel(1, SourceSpan::default())?;
          self.exec_component_call(idx, frame, out)?;
        }
      }
    }
    Ok(())
  }
  fn eval_async_fallback(&mut self, fallback: OpRange, frame: EvalFrame<'_>, out: &OutputBuf<'_>) -> Result<Option<SlotFallback>, TemplateError> {
    if fallback.0 >= fallback.1 || !self.allow_async || self.depth >= self.ctx.max_component_depth {
      return Ok(None);
    }
    if let [ExecOp::StaticHtml(span)] = frame.prog.ops_slice(fallback) {
      if self.op_depth >= self.ctx.limits.max_depth {
        return Err(TemplateError::vm(VmErrorKind::DepthExceeded { limit: self.ctx.limits.max_depth }, SourceSpan::default()));
      }
      self.budget.charge_fuel(1, SourceSpan::default())?;
      if span.1 == 0 {
        return Ok(None);
      }
      self.budget.charge_alloc(span.1 as usize, SourceSpan::default())?;
      return Ok(Some(SlotFallback::Static(Arc::from(frame.prog.pool_str(*span)))));
    }
    let tmp = self.eval_buffered(fallback, frame, out, SourceSpan::default(), false, true, true)?;
    if tmp.has_pending() {
      return Ok(Some(SlotFallback::Dynamic(Arc::new(tmp))));
    }
    let combined = tmp.into_string();
    Ok((!combined.is_empty()).then(|| SlotFallback::Static(Arc::from(combined))))
  }
  fn exec_slot_outlet(&mut self, idx: u32, frame: EvalFrame<'_>, slots: Option<&SlotScope<'_>>, out: &mut OutputBuf<'_>) -> Result<(), TemplateError> {
    let slot_exec = frame.prog.slots[idx as usize];
    let (name, fallback) = (slot_exec.name_span(), slot_exec.fallback);
    let key = name.map_or(DEFAULT_SLOT, |n| frame.prog.pool_str(n));
    let mut handled = false;
    if let Some(slot_scope) = slots
      && let Some((slot_idx, slot_info)) = slot_scope.find(idx, key)
    {
      if let Some(state_cell) = slot_scope.states.get(slot_idx) {
        let state = state_cell.borrow();
        match &*state {
          SlotState::Unrendered => {
            drop(state);
            let start = out.out.pos();
            self.with_op_depth(SourceSpan::default(), |e| e.exec_maybe_batched(slot_info.range, 0, slot_info.batch, slot_scope.parent, out))?;
            let end = out.out.pos();
            *state_cell.borrow_mut() = if start == end {
              SlotState::Empty
            } else {
              handled = true;
              if out.main_ref.is_none() {
                SlotState::InMain(start, end)
              } else {
                let mut buf = SegBuf::default();
                copy_seg_range(Some(out.out), start, end, &mut buf, self.budget, true)?;
                SlotState::Buffered(Box::new(buf))
              }
            };
          }
          SlotState::Empty => {}
          SlotState::InMain(start, end) => {
            let (start, end) = (*start, *end);
            drop(state);
            handled = true;
            if out.main_ref.is_none() && start.0 == end.0 && start.0 == out.out.segs.len() {
              if end.1 > start.1 {
                self.budget.charge_alloc(end.1 - start.1, SourceSpan::default())?;
                append_self_range_tl(&mut out.out.buf, start.1, end.1);
              }
            } else {
              *state_cell.borrow_mut() = promote_in_main(out.main_ref, start, end, out.out, self.budget, self.allow_async)?;
            }
          }
          SlotState::Shared(arc) => {
            let arc = Arc::clone(arc);
            drop(state);
            handled = true;
            self.budget.charge_alloc(arc.len(), SourceSpan::default())?;
            out.out.push_seg(Seg::Shared(arc));
          }
          SlotState::Buffered(buf) => {
            handled = true;
            copy_seg_range(Some(buf), (0, 0), buf.pos(), out.out, self.budget, self.allow_async)?;
          }
        }
      } else {
        let start = out.out.pos();
        self.with_op_depth(SourceSpan::default(), |e| e.exec_maybe_batched(slot_info.range, 0, slot_info.batch, slot_scope.parent, out))?;
        handled = out.out.pos() != start;
      }
    }
    if !handled {
      if let Some(prod) = self.ctx.async_slots.and_then(|m| m.get(key)) {
        let fb = self.eval_async_fallback(fallback, frame, out)?;
        push_pending(out.out, self.budget, self.allow_async, fb, PendingSource::AsyncSlot(Arc::clone(prod)))?;
      } else if let Some(slot_name) = name.map(|n| frame.prog.pool_str(n))
        && let Some(resolver) = self.ctx.slot_resolver
        && resolver.has_provider_for(slot_name)
      {
        let fb = self.eval_async_fallback(fallback, frame, out)?;
        push_pending(out.out, self.budget, self.allow_async, fb, PendingSource::Resolver(resolver.clone(), Arc::<str>::from(slot_name)))?;
      } else if fallback.0 < fallback.1 {
        self.depth += 1;
        let r = self.with_op_depth(SourceSpan::default(), |e| e.exec_range(fallback, frame, out));
        self.depth -= 1;
        r?;
      }
    }
    Ok(())
  }
  fn exec_component_call(&mut self, idx: u32, frame: EvalFrame<'_>, out: &mut OutputBuf<'_>) -> Result<(), TemplateError> {
    let EvalFrame { prog, scope, plan_node, env, .. } = frame;
    let eval_ctx = PropEvalCtx { prog, env, slot_slice: env.slot_table_slice() };
    let comp = &prog.components[idx as usize];
    if let Some(plan) = self.ctx.resolved_plan
      && let Some(node_idx) = plan_node
    {
      let (child_tpl, child_prog, child_path, child_node_idx, prop_map, slot_map) =
        plan.call(node_idx, idx).ok_or_else(|| TemplateError::Render(format!("component `<{}>` is not registered", prog.pool_str(comp.name))))?;
      let target = ChildTarget { tpl: child_tpl, prog: child_prog, path: child_path, plan_node: Some(child_node_idx) };
      return self.dispatch_component_call(eval_ctx, frame, comp, target, prop_map, slot_map, out);
    }
    let (prog_ptr, scope_map_ptr) = (std::ptr::from_ref(prog), scope.map.map_or(std::ptr::null(), std::ptr::from_ref));
    let allow_flat = !(self.ctx.scoped_components.is_some() && scope.path.is_some() && self.root_path != scope.path);
    let cache_slot = comp_cache_slot(prog_ptr, idx);
    let hit = self.comp_cache.as_deref().and_then(|c| c[cache_slot].as_ref()).filter(|h| h.prog_ptr == prog_ptr && h.call_idx == idx && h.scope_map_ptr == scope_map_ptr && h.allow_flat == allow_flat);
    if let Some(hit) = hit {
      let target = ChildTarget { tpl: hit.child, prog: hit.child_prog, path: hit.child_path, plan_node: None };
      let copy_map = |use_map: bool, src: &[u16; 8], len: u8, dst: &mut [u16; 8]| -> usize {
        let n = if use_map { len as usize } else { 0 };
        dst[..n].copy_from_slice(&src[..n]);
        n
      };
      let mut pbuf = [0u16; 8];
      let mut sbuf = [0u16; 8];
      let plen = copy_map(comp.props.len() > 1, &hit.prop_map, hit.prop_map_len, &mut pbuf);
      let slen = copy_map(!comp.slots.is_empty(), &hit.slot_map, hit.slot_map_len, &mut sbuf);
      return self.dispatch_component_call(eval_ctx, frame, comp, target, (plen > 0).then_some(&pbuf[..plen]), (slen > 0).then_some(&sbuf[..slen]), out);
    }
    let mut inline_prop_buf = [u16::MAX; 8];
    let mut inline_slot_buf = [u16::MAX; 8];
    let (target, plen, slen) = self.resolve_component_miss(prog, idx, cache_slot, scope, allow_flat, comp, &mut inline_prop_buf, &mut inline_slot_buf)?;
    self.dispatch_component_call(eval_ctx, frame, comp, target, (plen > 0).then_some(&inline_prop_buf[..plen as usize]), (slen > 0).then_some(&inline_slot_buf[..slen as usize]), out)
  }
  #[inline(always)]
  #[allow(clippy::too_many_arguments)]
  fn dispatch_component_call(
    &mut self, eval_ctx: PropEvalCtx<'_, '_>, frame: EvalFrame<'_>, comp: &crate::ir::ComponentExec, target: ChildTarget<'_>, prop_map: Option<&[u16]>, slot_map: Option<&[u16]>,
    out: &mut OutputBuf<'_>,
  ) -> Result<(), TemplateError> {
    let (comp_props, comp_slots, has_dup_props) = (&comp.props, &comp.slots, comp.has_dup_props);
    if comp_slots.is_empty() {
      return self.dispatch_component_props(eval_ctx, comp_props, target, prop_map, has_dup_props, None, out);
    }
    if target.prog.single_use_slots {
      return self.dispatch_component_props(eval_ctx, comp_props, target, prop_map, has_dup_props, Some(&SlotScope { prog: frame.prog, slots: comp_slots, states: &[], slot_map, parent: frame }), out);
    }
    macro_rules! run_slots {
      ($states:expr) => {
        self.dispatch_component_props(eval_ctx, comp_props, target, prop_map, has_dup_props, Some(&SlotScope { prog: frame.prog, slots: comp_slots, states: $states, slot_map, parent: frame }), out)
      };
    }
    match comp_slots.len() {
      1 => run_slots!(&[RefCell::new(SlotState::Unrendered)]),
      2..=4 => run_slots!(&[const { RefCell::new(SlotState::Unrendered) }; 4][..comp_slots.len()]),
      n => {
        self.budget.charge_alloc(n.saturating_mul(std::mem::size_of::<RefCell<SlotState>>()), SourceSpan::default())?;
        let states: Vec<_> = (0..n).map(|_| RefCell::new(SlotState::Unrendered)).collect();
        run_slots!(&states)
      }
    }
  }
  #[cold]
  #[inline(never)]
  #[allow(clippy::too_many_arguments)]
  fn resolve_component_miss(
    &mut self, prog: &ExecProgram, idx: u32, cache_slot: usize, scope: FrameScope<'_>, allow_flat: bool, comp: &crate::ir::ComponentExec, inline_prop_buf: &mut [u16; 8],
    inline_slot_buf: &mut [u16; 8],
  ) -> Result<(ChildTarget<'a>, u8, u8), TemplateError> {
    let name = prog.pool_str(comp.name);
    let (child_path, child) = if allow_flat && self.ctx.components_overridden {
      self.ctx.components.get(name).map(|dt| (self.ctx.scoped_components.and_then(|s| s.resolve_fallback(name, &dt.hash).map(Arc::as_ref)), dt.as_ref()))
    } else {
      self
        .ctx
        .scoped_components
        .zip(scope.path)
        .and_then(|(sc, p)| sc.scope_map(p))
        .and_then(|m| m.get(name))
        .map(|(dp, dt)| (Some(dp.as_ref()), dt.as_ref()))
        .or_else(|| allow_flat.then(|| self.ctx.components.get(name).map(|dt| (self.ctx.scoped_components.and_then(|s| s.resolve_fallback(name, &dt.hash).map(Arc::as_ref)), dt.as_ref()))).flatten())
    }
    .ok_or_else(|| TemplateError::Render(format!("component `<{name}>` is not registered")))?;
    let cprog = child.exec_program()?;
    let mut prop_map_len = 0u8;
    if !comp.has_dup_props && !comp.has_props_key && comp.props.len() > 1 && comp.props.len() <= u16::MAX as usize && (1..=8).contains(&cprog.prop_names.len()) {
      fill_prop_map(prog, &comp.props, cprog, inline_prop_buf);
      prop_map_len = cprog.prop_names.len() as u8;
    }
    let mut slot_map_len = 0u8;
    if !comp.slots.is_empty() && comp.slots.len() < u16::MAX as usize && (1..=8).contains(&cprog.slots.len()) {
      fill_slot_map(prog, &comp.slots, cprog, inline_slot_buf);
      slot_map_len = cprog.slots.len() as u8;
    }
    let (prog_ptr, scope_map_ptr) = (std::ptr::from_ref(prog), scope.map.map_or(std::ptr::null(), std::ptr::from_ref));
    let cache = self.comp_cache.get_or_insert_with(|| Box::new([None; COMP_CACHE_SIZE]));
    cache[cache_slot] =
      Some(CachedCall { prog_ptr, scope_map_ptr, allow_flat, call_idx: idx, child, child_prog: cprog, child_path, prop_map: *inline_prop_buf, prop_map_len, slot_map: *inline_slot_buf, slot_map_len });
    Ok((ChildTarget { tpl: child, prog: cprog, path: child_path, plan_node: None }, prop_map_len, slot_map_len))
  }
  #[inline]
  #[allow(clippy::too_many_arguments)]
  fn dispatch_component_props(
    &mut self, eval_ctx: PropEvalCtx<'_, '_>, comp_props: &[(StrSpan, FastPropArg)], target: ChildTarget<'_>, prop_map: Option<&[u16]>, has_dup_props: bool, slot_scope: Option<&SlotScope<'_>>,
    out: &mut OutputBuf<'_>,
  ) -> Result<(), TemplateError> {
    match comp_props {
      [] => self.eval_child(target, Props::Empty, slot_scope, out),
      [(k, v)] => {
        let val = self.resolve_fast_prop_arg(eval_ctx.prog, v, eval_ctx.env, eval_ctx.slot_slice)?;
        self.eval_child(target, Props::Single(eval_ctx.prog.pool_str(*k), val.as_ref()), slot_scope, out)
      }
      _ => self.exec_component_multi_props(eval_ctx, comp_props, target, prop_map, has_dup_props, slot_scope, out),
    }
  }
  #[inline(always)]
  fn resolve_fast_prop_arg<'p, 'e>(&mut self, prog: &'p ExecProgram, arg: &'p FastPropArg, env: &'e EvalEnv<'p, 'e>, slot_slice: &'e [SlotVal<'e>]) -> Result<Cow<'e, TemplateValue>, TemplateError>
  where
    'p: 'e,
  {
    match arg {
      FastPropArg::Static(s) => Ok(Cow::Borrowed(s)),
      FastPropArg::Ref { target, span } => Ok(match eval_simple_ref_inner::<0, true>(self.budget, *target, prog, env, slot_slice, prog.span(*span))? {
        RefVal::Val(v) => Cow::Borrowed(v),
        RefVal::Int(n) => Cow::Owned(TemplateValue::Int(n)),
        RefVal::Null => Cow::Borrowed(&NULL_VALUE),
      }),
      FastPropArg::Expr { prog_idx, span } => {
        let sp = prog.span(*span);
        eval_expr_prog(prog, *prog_idx, env, self.ctx.hosts, self.budget, sp, false)?.into_cow_budgeted(self.budget, sp)
      }
    }
  }
  #[inline(always)]
  fn exec_mapped_stack<const N: usize>(
    &mut self, eval_ctx: PropEvalCtx<'_, '_>, props: &[(StrSpan, FastPropArg)], target: ChildTarget<'_>, map: &[u16], slot_scope: Option<&SlotScope<'_>>, out: &mut OutputBuf<'_>,
  ) -> Result<(), TemplateError> {
    let mut vals: [Cow<'_, TemplateValue>; N] = [const { Cow::Borrowed(&TemplateValue::Null) }; N];
    for (dst, (_, v)) in vals.iter_mut().zip(props) {
      *dst = self.resolve_fast_prop_arg(eval_ctx.prog, v, eval_ctx.env, eval_ctx.slot_slice)?;
    }
    self.eval_child(target, Props::Mapped(&MappedProps::new(eval_ctx.prog, props, &vals[..props.len()], map)), slot_scope, out)
  }
  #[inline(always)]
  fn exec_slice_stack<const N: usize>(
    &mut self, eval_ctx: PropEvalCtx<'_, '_>, props: &[(StrSpan, FastPropArg)], target: ChildTarget<'_>, has_dup_props: bool, slot_scope: Option<&SlotScope<'_>>, out: &mut OutputBuf<'_>,
  ) -> Result<(), TemplateError> {
    let mut pairs: [(&str, Cow<'_, TemplateValue>); N] = [const { ("", Cow::Borrowed(&TemplateValue::Null)) }; N];
    let mut len = 0usize;
    for &(kspan, ref v) in props {
      let (k, val) = (eval_ctx.prog.pool_str(kspan), self.resolve_fast_prop_arg(eval_ctx.prog, v, eval_ctx.env, eval_ctx.slot_slice)?);
      if has_dup_props && let Some((_, slot)) = pairs[..len].iter_mut().find(|(ek, _)| *ek == k) {
        *slot = val;
      } else {
        pairs[len] = (k, val);
        len += 1;
      }
    }
    self.eval_child(target, Props::Slice(&pairs[..len]), slot_scope, out)
  }
  #[allow(clippy::too_many_arguments)]
  fn exec_component_multi_props(
    &mut self, eval_ctx: PropEvalCtx<'_, '_>, props: &[(StrSpan, FastPropArg)], target: ChildTarget<'_>, prop_map: Option<&[u16]>, has_dup_props: bool, slot_scope: Option<&SlotScope<'_>>,
    out: &mut OutputBuf<'_>,
  ) -> Result<(), TemplateError> {
    if let Some(map) = prop_map {
      return match props.len() {
        2 => self.exec_mapped_stack::<2>(eval_ctx, props, target, map, slot_scope, out),
        3 => self.exec_mapped_stack::<3>(eval_ctx, props, target, map, slot_scope, out),
        4 => self.exec_mapped_stack::<4>(eval_ctx, props, target, map, slot_scope, out),
        5..=8 => self.exec_mapped_stack::<8>(eval_ctx, props, target, map, slot_scope, out),
        _ => {
          self.budget.charge_alloc(props.len().saturating_mul(std::mem::size_of::<Cow<'_, TemplateValue>>()), SourceSpan::default())?;
          let mut vals = Vec::with_capacity(props.len());
          for (_, v) in props {
            vals.push(self.resolve_fast_prop_arg(eval_ctx.prog, v, eval_ctx.env, eval_ctx.slot_slice)?);
          }
          self.eval_child(target, Props::Mapped(&MappedProps::new(eval_ctx.prog, props, &vals, map)), slot_scope, out)
        }
      };
    }
    match props.len() {
      0..=2 => self.exec_slice_stack::<2>(eval_ctx, props, target, has_dup_props, slot_scope, out),
      3..=4 => self.exec_slice_stack::<4>(eval_ctx, props, target, has_dup_props, slot_scope, out),
      5..=8 => self.exec_slice_stack::<8>(eval_ctx, props, target, has_dup_props, slot_scope, out),
      _ => {
        self.budget.charge_alloc(props.len().saturating_mul(std::mem::size_of::<(&str, Cow<'_, TemplateValue>)>()), SourceSpan::default())?;
        let mut pairs: Vec<(&str, Cow<'_, TemplateValue>)> = Vec::with_capacity(props.len());
        let mut seen = has_dup_props.then(|| HashMap::<&str, usize>::with_capacity(props.len()));
        for &(kspan, ref v) in props {
          let (k, val) = (eval_ctx.prog.pool_str(kspan), self.resolve_fast_prop_arg(eval_ctx.prog, v, eval_ctx.env, eval_ctx.slot_slice)?);
          if let Some(map) = seen.as_mut() {
            if let Some(&idx) = map.get(k) {
              pairs[idx].1 = val;
            } else {
              map.insert(k, pairs.len());
              pairs.push((k, val));
            }
          } else {
            pairs.push((k, val));
          }
        }
        self.eval_child(target, Props::Slice(&pairs), slot_scope, out)
      }
    }
  }
}

#[inline]
fn is_cancelled(cancel: Option<&Arc<AtomicBool>>) -> bool {
  cancel.is_some_and(|f| f.load(AtomicOrdering::Acquire))
}

#[inline]
fn check_not_cancelled(cancel: Option<&Arc<AtomicBool>>) -> Result<(), TemplateError> {
  if is_cancelled(cancel) { Err(TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default())) } else { Ok(()) }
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

fn take_cancel_error(cancel: Option<&Arc<AtomicBool>>, slot_errors: Option<&SlotErrorStore>) -> Option<TemplateError> {
  slot_errors.and_then(SlotErrorStore::take_cancelled).or_else(|| is_cancelled(cancel).then(|| TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default())))
}

fn poll_cancellable<T>(cancel: Option<&Arc<AtomicBool>>, slot_errors: Option<&SlotErrorStore>, poll_inner: impl FnOnce() -> Poll<T>) -> Result<Poll<T>, TemplateError> {
  take_cancel_error(cancel, slot_errors).map_or(Ok(()), Err)?;
  let poll = poll_inner();
  take_cancel_error(cancel, slot_errors).map_or(Ok(poll), Err)
}

enum StreamInner {
  Ready(Option<String>),
  Ssr(HtmlStream),
}

pub struct TemplateStream {
  inner: Option<StreamInner>,
  cancel: Option<Arc<AtomicBool>>,
  slot_errors: Option<SlotErrorStore>,
  #[cfg(not(target_arch = "wasm32"))]
  permit: Option<tokio::sync::OwnedSemaphorePermit>,
}
impl TemplateStream {
  pub(crate) fn new(inner: HtmlStream, cancel: Option<Arc<AtomicBool>>, slot_errors: SlotErrorStore) -> Self {
    Self {
      inner: Some(StreamInner::Ssr(inner)),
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
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  pub(crate) fn map_ssr_err(e: SsrError, slot_errors: Option<&SlotErrorStore>) -> TemplateError {
    map_ssr_err_with_slot(e, slot_errors)
  }
  fn ready(html: String, cancel: Option<Arc<AtomicBool>>) -> Self {
    Self {
      inner: (!html.is_empty()).then_some(StreamInner::Ready(Some(html))),
      cancel,
      slot_errors: None,
      #[cfg(not(target_arch = "wasm32"))]
      permit: None,
    }
  }
  fn finish(&mut self, item: Option<Result<String, TemplateError>>) -> Poll<Option<Result<String, TemplateError>>> {
    self.inner = None;
    #[cfg(not(target_arch = "wasm32"))]
    {
      self.permit = None;
    }
    Poll::Ready(item)
  }
}
impl Stream for TemplateStream {
  type Item = Result<String, TemplateError>;
  fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    let this = self.get_mut();
    let Some(inner) = this.inner.as_mut() else { return this.finish(None) };
    match inner {
      StreamInner::Ready(slot) => {
        if let Some(err) = take_cancel_error(this.cancel.as_ref(), None) {
          return this.finish(Some(Err(err)));
        }
        slot.take().map_or_else(|| this.finish(None), |s| Poll::Ready(Some(Ok(s))))
      }
      StreamInner::Ssr(ssr) => match poll_cancellable(this.cancel.as_ref(), this.slot_errors.as_ref(), || Pin::new(ssr).poll_next(cx)) {
        Err(err) => this.finish(Some(Err(err))),
        Ok(Poll::Ready(Some(Ok(chunk)))) => Poll::Ready(Some(Ok(chunk))),
        Ok(Poll::Ready(Some(Err(e)))) => {
          let err = map_ssr_err_with_slot(e, this.slot_errors.as_ref());
          this.finish(Some(Err(err)))
        }
        Ok(Poll::Ready(None)) => this.finish(None),
        Ok(Poll::Pending) => Poll::Pending,
      },
    }
  }
}

fn map_ssr_err_with_slot(e: SsrError, slot_errors: Option<&SlotErrorStore>) -> TemplateError {
  match e {
    SsrError::Deferred(m) => slot_errors.and_then(|s| s.take_first(|err| err.to_string() == m)).unwrap_or(TemplateError::Render(m)),
    SsrError::Timeout(m) => TemplateError::Render(m),
    o => TemplateError::Render(o.to_string()),
  }
}

fn check_max_output(len: usize, max_output_bytes: Option<usize>, opts: Option<&RenderOptions>) -> Result<(), TemplateError> {
  if let Some(max) = max_output_bytes
    && len > max
  {
    let err = SsrError::Limit(format!("output exceeded max_output_bytes ({max})"));
    if let Some(o) = opts {
      o.notify_error(&err);
    }
    return Err(TemplateError::Render(err.to_string()));
  }
  Ok(())
}

fn check_max_output_with_opts(len: usize, opts: &RenderOptions) -> Result<(), TemplateError> {
  check_max_output(len, opts.max_output_bytes, Some(opts))
}

fn eval_root(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: EvalCtx<'_>, allow_async: bool) -> Result<SegBuf, TemplateError> {
  let cap = tpl.estimated_size.min(ctx.limits.max_allocations).min(ctx.max_output_bytes.unwrap_or(usize::MAX));
  let (mut seg_buf, mut budget) = (SegBuf::with_capacity(cap), VmBudget::new(ctx.limits).with_cancel_flag(ctx.cancel.map(Arc::clone)));
  let (root_plan, root_prog, root_path) = match ctx.resolved_plan.and_then(|p| p.root_prog(tpl)) {
    Some((prog, path)) => (Some(0u32), prog, path),
    None => (None, tpl.exec_program()?, ctx.scoped_components.and_then(|sc| sc.root_path_for(tpl))),
  };
  let mut out = OutputBuf { out: &mut seg_buf, main_ref: None };
  Eval { budget: &mut budget, ctx, root_path, depth: 0, op_depth: 0, allow_async, raw_attr_mode: false, scratch: SegBuf::default(), comp_cache: None }.eval_tpl(
    tpl,
    root_prog,
    root_path,
    root_plan,
    Props::Root(props),
    None,
    &mut out,
  )?;
  Ok(seg_buf)
}

pub(crate) fn eval_to_string(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: EvalCtx<'_>) -> Result<String, TemplateError> {
  let html = eval_root(tpl, props, ctx, false)?.into_string();
  check_max_output(html.len(), ctx.max_output_bytes, None)?;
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
  let html = eval_to_string(tpl, props, EvalCtx::from_render_context(ctx))?;
  if !has_bootstrap(&ctx.options) {
    return Ok(html);
  }
  render_raw_via_ssr_sync(html, &ctx.options)
}

pub fn render_stream(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<TemplateStream, TemplateError> {
  let seg_buf = eval_root(tpl, props, EvalCtx::from_render_context(ctx), true)?;
  if seg_buf.segs.is_empty() && !has_bootstrap(&ctx.options) && ctx.options.abort_signal.is_none() && ctx.options.max_output_bytes.is_none_or(|max| seg_buf.buf.len() <= max) {
    check_not_cancelled(ctx.cancel.as_ref())?;
    return Ok(TemplateStream::ready(seg_buf.buf, ctx.cancel.clone()));
  }
  let slot_errors = SlotErrorStore::default();
  let html = seg_buf_to_ssr_html(seg_buf, ctx, true, Some(&slot_errors));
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

enum SingleSlotErr {
  Cancelled(TemplateError),
  Aborted,
  Timeout(String),
  Deferred(TemplateError),
}

async fn await_single_slot(source: PendingSource, static_fb: Option<&str>, cancel: Option<&Arc<AtomicBool>>, opts: &RenderOptions) -> Result<String, SingleSlotErr> {
  check_not_cancelled(cancel).map_err(SingleSlotErr::Cancelled)?;
  let mut deferred_err: Option<TemplateError> = None;
  let slot_fut = async {
    let res = match source {
      PendingSource::AsyncSlot(prod) => {
        let mut fut = prod();
        std::future::poll_fn(|cx| match poll_cancellable(cancel, None, || fut.as_mut().poll(cx)) {
          Err(err) => Poll::Ready(Err(err)),
          Ok(Poll::Ready(res)) => Poll::Ready(res),
          Ok(Poll::Pending) => Poll::Pending,
        })
        .await
      }
      PendingSource::Resolver(resolver, slot_name) => {
        let mut fut = resolver.resolve_slot(&slot_name);
        std::future::poll_fn(|cx| match poll_cancellable(cancel, None, || fut.as_mut().poll(cx)) {
          Err(err) => Poll::Ready(Err(err)),
          Ok(Poll::Ready(Ok(opt))) => Poll::Ready(Ok(opt.unwrap_or_else(|| static_fb.map_or_else(String::new, str::to_owned)))),
          Ok(Poll::Ready(Err(err))) => Poll::Ready(Err(err)),
          Ok(Poll::Pending) => Poll::Pending,
        })
        .await
      }
    };
    res.map_err(|err| {
      let msg = err.to_string();
      deferred_err = Some(err);
      SsrError::Deferred(msg)
    })
  };
  match opts.await_boundary(slot_fut).await {
    Ok(html) => Ok(html),
    Err(SsrError::Aborted) => Err(SingleSlotErr::Aborted),
    Err(SsrError::Timeout(_)) => Err(SingleSlotErr::Timeout("suspense boundary timed out".into())),
    Err(SsrError::Deferred(msg)) => match deferred_err.take() {
      Some(err @ TemplateError::Vm { kind: VmErrorKind::Cancelled, .. }) => Err(SingleSlotErr::Cancelled(err)),
      Some(err) => Err(SingleSlotErr::Deferred(err)),
      None => Err(SingleSlotErr::Deferred(TemplateError::Render(msg))),
    },
    Err(other) => Err(SingleSlotErr::Deferred(TemplateError::Render(other.to_string()))),
  }
}

pub(crate) fn eval_async_segments(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<SegBuf, TemplateError> {
  eval_root(tpl, props, EvalCtx::from_render_context(ctx), true)
}

pub(crate) async fn resolve_async_segments(mut seg_buf: SegBuf, ctx: &RenderContext) -> Result<String, TemplateError> {
  let notify_aborted = || {
    let err = SsrError::Aborted;
    ctx.options.notify_error(&err);
    TemplateError::Render(err.to_string())
  };
  let bootstrap = has_bootstrap(&ctx.options);
  if !bootstrap && seg_buf.segs.is_empty() && ctx.options.max_output_bytes.is_none_or(|max| seg_buf.buf.len() <= max) {
    check_not_cancelled(ctx.cancel.as_ref())?;
    if ctx.options.abort_signal.as_ref().is_some_and(AbortSignal::is_aborted) {
      return Err(notify_aborted());
    }
    return Ok(seg_buf.buf);
  }
  if !bootstrap {
    let mut pending_count = 0usize;
    let mut pending_idx = 0usize;
    let mut total_static = seg_buf.buf.len();
    let mut has_dynamic_fb = false;
    for (i, seg) in seg_buf.segs.iter().enumerate() {
      if let Some(s) = seg.as_str() {
        total_static = total_static.saturating_add(s.len());
      } else {
        if matches!(seg, Seg::Pending(Some(SlotFallback::Dynamic(_)), _)) {
          has_dynamic_fb = true;
        }
        pending_count += 1;
        pending_idx = i;
      }
    }
    if pending_count == 1 && !has_dynamic_fb && ctx.options.error_fallback.is_none() && ctx.options.max_suspense_boundaries.is_none_or(|m| m >= 1) {
      if ctx.options.abort_signal.as_ref().is_some_and(AbortSignal::is_aborted) {
        return Err(notify_aborted());
      }
      check_max_output_with_opts(total_static, &ctx.options)?;
      let handle_slot_err = |ssr_err: SsrError, tpl_err: TemplateError, fb: Option<&str>| -> Result<String, TemplateError> {
        ctx.options.notify_error(&ssr_err);
        if ctx.options.error_mode == ErrorMode::Strict { Err(tpl_err) } else { Ok(fb.filter(|f| !f.is_empty()).map_or_else(|| FALLBACK.to_owned(), str::to_owned)) }
      };
      let slot_html = match std::mem::replace(&mut seg_buf.segs[pending_idx], Seg::Ready(String::new())) {
        Seg::Pending(fb, src) => {
          let static_fb = match fb {
            Some(SlotFallback::Static(s)) => Some(s),
            _ => None,
          };
          match await_single_slot(src, static_fb.as_deref(), ctx.cancel.as_ref(), &ctx.options).await {
            Ok(s) => s,
            Err(SingleSlotErr::Cancelled(err)) => return Err(err),
            Err(SingleSlotErr::Aborted) => return Err(notify_aborted()),
            Err(SingleSlotErr::Timeout(msg)) => handle_slot_err(SsrError::Timeout(msg.clone()), TemplateError::Render(msg), static_fb.as_deref())?,
            Err(SingleSlotErr::Deferred(err)) => handle_slot_err(SsrError::Deferred(err.to_string()), err, static_fb.as_deref())?,
          }
        }
        _ => String::new(),
      };
      let total = total_static.saturating_add(slot_html.len());
      check_max_output_with_opts(total, &ctx.options)?;
      if pending_idx == 1
        && let Some(Seg::Ready(mut first)) = seg_buf.segs.first_mut().map(|s| std::mem::replace(s, Seg::Ready(String::new())))
      {
        first.reserve(total.saturating_sub(first.len()));
        first.push_str(&slot_html);
        for seg in seg_buf.segs.into_iter().skip(2) {
          first.push_str(seg.as_str().unwrap_or(""));
        }
        first.push_str(&seg_buf.buf);
        return Ok(first);
      }
      let mut resolved = String::with_capacity(total);
      for (i, seg) in seg_buf.segs.into_iter().enumerate() {
        resolved.push_str(if i == pending_idx { &slot_html } else { seg.as_str().unwrap_or("") });
      }
      resolved.push_str(&seg_buf.buf);
      return Ok(resolved);
    }
  }
  let slot_errors = SlotErrorStore::default();
  let html = seg_buf_to_ssr_html(seg_buf, ctx, false, Some(&slot_errors));
  await_cancellable(render_to_string_with_options(html, &ctx.options), ctx.cancel.as_ref(), &slot_errors).await
}

pub async fn render_to_string_async(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<String, TemplateError> {
  let seg_buf = eval_async_segments(tpl, props, ctx)?;
  resolve_async_segments(seg_buf, ctx).await
}

pub(crate) fn render_to_ssr_html_inner(
  tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext, include_loading: bool, slot_errors: Option<&SlotErrorStore>,
) -> Result<Html, TemplateError> {
  Ok(seg_buf_to_ssr_html(eval_root(tpl, props, EvalCtx::from_render_context(ctx), true)?, ctx, include_loading, slot_errors))
}

fn fallback_to_ssr_html(fb: &SlotFallback, cancel: Option<&Arc<AtomicBool>>, include_loading: bool, slot_errors: Option<&SlotErrorStore>) -> Html {
  match fb {
    SlotFallback::Static(s) if s.is_empty() => Html::Empty,
    SlotFallback::Static(s) => raw(s.to_string()),
    SlotFallback::Dynamic(sb) => seg_buf_ref_to_ssr_html(sb, cancel, include_loading, slot_errors),
  }
}

fn pending_to_ssr_html(fb: Option<SlotFallback>, src: PendingSource, cancel: Option<&Arc<AtomicBool>>, include_loading: bool, slot_errors: Option<&SlotErrorStore>) -> Html {
  let non_empty_fb = fb.filter(|f| !f.is_empty());
  let loading = if include_loading {
    non_empty_fb
      .as_ref()
      .map(|f| {
        let mut s = String::new();
        f.push_loading_text(&mut s);
        if s.is_empty() { Html::Empty } else { raw(s) }
      })
      .unwrap_or(Html::Empty)
  } else {
    Html::Empty
  };
  let err_fb = non_empty_fb.as_ref().map(|f| fallback_to_ssr_html(f, cancel, include_loading, slot_errors));
  let none_fb = matches!(src, PendingSource::Resolver(..)).then(|| non_empty_fb.as_ref().map(|f| fallback_to_ssr_html(f, cancel, include_loading, slot_errors))).flatten();
  let (cancel_cl, slot_errors_cl) = (cancel.cloned(), slot_errors.cloned());
  let mapped: BoxFuture<'static, Result<Html, SsrError>> = Box::pin(async move {
    let record_err = |err: TemplateError| {
      let msg = err.to_string();
      if let Some(s) = slot_errors_cl.as_ref() {
        s.record(err);
      }
      SsrError::Deferred(msg)
    };
    check_not_cancelled(cancel_cl.as_ref()).map_err(record_err)?;
    match src {
      PendingSource::AsyncSlot(prod) => {
        let res = prod().await;
        check_not_cancelled(cancel_cl.as_ref()).map_err(record_err)?;
        res.map(raw).map_err(record_err)
      }
      PendingSource::Resolver(resolver, slot_name) => {
        let res = resolver.resolve_slot(&slot_name).await;
        check_not_cancelled(cancel_cl.as_ref()).map_err(record_err)?;
        match res.map_err(record_err)? {
          Some(s) => Ok(raw(s)),
          None => Ok(none_fb.unwrap_or(Html::Empty)),
        }
      }
    }
  });
  try_suspense_with_fallback(loading, err_fb, mapped)
}

fn seg_buf_ref_to_ssr_html(seg_buf: &SegBuf, cancel: Option<&Arc<AtomicBool>>, include_loading: bool, slot_errors: Option<&SlotErrorStore>) -> Html {
  if seg_buf.segs.is_empty() {
    return if seg_buf.buf.is_empty() { Html::Empty } else { raw(seg_buf.buf.clone()) };
  }
  let (mut nodes, mut pending_raw): (Vec<Html>, Option<String>) = (Vec::with_capacity(seg_buf.segs.len() + 1), None);
  let flush_raw = |nodes: &mut Vec<Html>, pending: &mut Option<String>| {
    if let Some(s) = pending.take().filter(|s| !s.is_empty()) {
      nodes.push(raw(s));
    }
  };
  for seg in &seg_buf.segs {
    match seg {
      Seg::Ready(s) if !s.is_empty() => pending_raw.get_or_insert_with(String::new).push_str(s),
      Seg::Shared(s) if !s.is_empty() => pending_raw.get_or_insert_with(String::new).push_str(s),
      Seg::Ready(_) | Seg::Shared(_) => {}
      Seg::Pending(fb, src) => {
        flush_raw(&mut nodes, &mut pending_raw);
        nodes.push(pending_to_ssr_html(fb.clone(), src.clone(), cancel, include_loading, slot_errors));
      }
    }
  }
  if !seg_buf.buf.is_empty() {
    pending_raw.get_or_insert_with(String::new).push_str(&seg_buf.buf);
  }
  flush_raw(&mut nodes, &mut pending_raw);
  match nodes.len() {
    0 => Html::Empty,
    1 => nodes.pop().unwrap_or(Html::Empty),
    _ => fragment(nodes),
  }
}

fn seg_buf_to_ssr_html(seg_buf: SegBuf, ctx: &RenderContext, include_loading: bool, slot_errors: Option<&SlotErrorStore>) -> Html {
  if seg_buf.segs.is_empty() {
    return if seg_buf.buf.is_empty() { Html::Empty } else { raw(seg_buf.buf) };
  }
  let segs = seg_buf.into_segs();
  let (mut nodes, mut pending_raw): (Vec<Html>, Option<String>) = (Vec::with_capacity(segs.len()), None);
  let flush_raw = |nodes: &mut Vec<Html>, pending: &mut Option<String>| {
    if let Some(s) = pending.take().filter(|s| !s.is_empty()) {
      nodes.push(raw(s));
    }
  };
  for seg in segs {
    match seg {
      Seg::Ready(s) if !s.is_empty() => match &mut pending_raw {
        Some(buf) => buf.push_str(&s),
        None => pending_raw = Some(s),
      },
      Seg::Shared(s) if !s.is_empty() => pending_raw.get_or_insert_with(String::new).push_str(&s),
      Seg::Ready(_) | Seg::Shared(_) => {}
      Seg::Pending(fb, src) => {
        flush_raw(&mut nodes, &mut pending_raw);
        nodes.push(pending_to_ssr_html(fb, src, ctx.cancel.as_ref(), include_loading, slot_errors));
      }
    }
  }
  flush_raw(&mut nodes, &mut pending_raw);
  match nodes.len() {
    0 => Html::Empty,
    1 => nodes.pop().unwrap_or(Html::Empty),
    _ => fragment(nodes),
  }
}

pub async fn render_via_ssr_document_stream_async(
  t: &CompiledTemplate, p: &HashMap<String, TemplateValue>, c: &RenderContext, lang: &'static str, page: &PageInfo, head: &RenderHead,
) -> Result<TemplateStream, TemplateError> {
  check_not_cancelled(c.cancel.as_ref())?;
  let slot_errors = SlotErrorStore::default();
  let body = render_to_ssr_html_inner(t, p, c, true, Some(&slot_errors))?;
  let doc = await_cancellable(head.document_async_with_options(lang, page, h("body").child(body), &c.options), c.cancel.as_ref(), &slot_errors).await?;
  Ok(TemplateStream::new(render_stream_with_options(doc, c.options.clone()), c.cancel.clone(), slot_errors))
}
