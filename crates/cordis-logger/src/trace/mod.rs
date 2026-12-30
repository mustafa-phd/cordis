mod context;
mod fields;
mod lifecycle;
mod tracestate;

use std::cell::Cell;
use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::{
  Arc, OnceLock,
  atomic::{AtomicU64, Ordering},
};
use std::task::{Context, Poll};

use arc_swap::ArcSwapOption;
pub use context::{SpanContext, TRACE_FLAG_SAMPLED};
pub use fields::{SpanFields, SpanFieldsIter};
pub(crate) use fields::{SpanFieldsArc, SpanMeta};
pub use lifecycle::SpanEvents;
pub use tracestate::{MAX_TRACESTATE_BYTES, MAX_TRACESTATE_ENTRIES, TraceState, TraceStateIter};

use fields::{DynamicSpanFields, build_span_fields};
use lifecycle::{MonotonicTime, SpanLifecycle, drop_span_lifecycle, enter_span_lifecycle};

use crate::message::{LogValue, MAX_LOG_BINDINGS, MAX_LOG_KEY_BYTES, MAX_LOG_VALUE_DEPTH};
use crate::service::Logger;

pub const MAX_SPAN_NAME_BYTES: usize = 256;
pub const MAX_SPAN_FIELDS: usize = MAX_LOG_BINDINGS;
pub const MAX_SPAN_KEY_BYTES: usize = MAX_LOG_KEY_BYTES;
pub const MAX_SPAN_CHAIN_DEPTH: usize = 16;
pub const MAX_SPAN_VALUE_DEPTH: usize = MAX_LOG_VALUE_DEPTH;

struct SpanSlot {
  // 0 = inactive, 1 = active (no meta), 2 = active (with meta); Drop-free for fast ELF TLS.
  state: Cell<u8>,
  ctx: Cell<SpanContext>,
}
thread_local! {
  static CURRENT_SPAN: SpanSlot = const { SpanSlot { state: Cell::new(0), ctx: Cell::new(SpanContext::EMPTY) } };
  static CURRENT_SPAN_META: Cell<Option<Arc<SpanMeta>>> = const { Cell::new(None) };
}

pub(crate) fn with_current_span<R>(f: impl FnOnce(Option<(SpanContext, Option<&SpanMeta>)>) -> R) -> R {
  let Ok((state, ctx)) = CURRENT_SPAN.try_with(|s| (s.state.get(), s.ctx.get())) else { return f(None) };
  if state != 2 {
    return f((state == 1).then_some((ctx, None)));
  }
  struct Restore(Option<Arc<SpanMeta>>);
  impl Drop for Restore {
    fn drop(&mut self) {
      let _ = CURRENT_SPAN_META.try_with(|m| m.set(self.0.take()));
    }
  }
  let g = Restore(CURRENT_SPAN_META.try_with(Cell::take).ok().flatten());
  f(Some((ctx, g.0.as_deref())))
}

pub struct SpanGuard {
  prev: SpanContext,
  prev_meta: Option<Arc<SpanMeta>>,
  prev_state: u8,
  cur_state: u8,
  lifecycle: Option<Arc<SpanLifecycle>>,
  entered_at: Option<MonotonicTime>,
  _not_send_sync: PhantomData<Rc<()>>,
}
impl Drop for SpanGuard {
  #[inline(always)]
  fn drop(&mut self) {
    if self.cur_state == 0 {
      return;
    }
    let elapsed_ns = self.entered_at.map(MonotonicTime::elapsed_ns);
    let _ = CURRENT_SPAN.try_with(|s| {
      if self.prev_state != 0 {
        s.ctx.set(self.prev);
      }
      s.state.set(self.prev_state);
    });
    if ((self.cur_state | self.prev_state) & 2) != 0 {
      let _ = CURRENT_SPAN_META.try_with(|m| m.set(self.prev_meta.take()));
    }
    if let Some(lc) = self.lifecycle.take() {
      drop_span_lifecycle(lc, elapsed_ns);
    }
  }
}

#[derive(Debug, Clone)]
pub struct Span {
  context: SpanContext,
  meta: Option<Arc<SpanMeta>>,
  lifecycle: Option<Arc<SpanLifecycle>>,
}
impl PartialEq for Span {
  fn eq(&self, other: &Self) -> bool {
    self.context == other.context
      && match (self.meta.as_deref(), other.meta.as_deref()) {
        (Some(a), Some(b)) => a == b,
        _ => self.with_meta_ref(|a| other.with_meta_ref(|b| a == b).unwrap_or(false)).unwrap_or_else(|| other.with_meta_ref(|_| false).unwrap_or(true)),
      }
  }
}

impl Span {
  fn with_meta(context: SpanContext, parent_names: Option<&Arc<[Arc<str>]>>, name: impl Into<Arc<str>>, fields: Option<SpanFieldsArc>, tracestate: Option<Arc<TraceState>>) -> Self {
    let arc = name.into();
    let name = if arc.len() <= MAX_SPAN_NAME_BYTES { arc } else { Arc::from(&arc[..arc.floor_char_boundary(MAX_SPAN_NAME_BYTES)]) };
    let names = match parent_names {
      Some(p) if p.len() >= MAX_SPAN_CHAIN_DEPTH => Arc::clone(p),
      Some(p) if !p.is_empty() => p.iter().cloned().chain(std::iter::once(Arc::clone(&name))).collect(),
      _ => Arc::from([Arc::clone(&name)]),
    };
    Self { context, meta: Some(Arc::new(SpanMeta { name: Some(name), names, fields, tracestate, dynamic: OnceLock::new() })), lifecycle: None }
  }

  #[inline]
  fn with_meta_ref<R>(&self, f: impl FnOnce(&SpanMeta) -> R) -> Option<R> {
    if let Some(m) = self.meta.as_deref() { Some(f(m)) } else { self.lifecycle.as_ref().and_then(|lc| lc.meta.load_full()).map(|m| f(&m)) }
  }

  fn with_current_fields<R>(&self, f: impl FnOnce(&SpanFieldsArc) -> R) -> Option<R> {
    self.with_meta_ref(|meta| {
      if let Some(d) = meta.dynamic.get() {
        if d.dirty.load(Ordering::Acquire) {
          let _ = meta.materialize_dynamic(d);
        }
        let guard = d.snapshot.load();
        if let Some(arc) = guard.as_ref() {
          return Some(f(arc));
        }
      }
      meta.fields.as_ref().map(f)
    })?
  }

  pub const fn from_context(context: SpanContext) -> Self {
    Self { context, meta: None, lifecycle: None }
  }
  pub const fn new(trace_id: [u8; 16], span_id: [u8; 8], trace_flags: u8) -> Self {
    Self::from_context(SpanContext::new(trace_id, span_id, trace_flags))
  }
  pub fn with_logger(mut self, logger: &Logger) -> Self {
    if !self.context.is_valid() {
      return self;
    }
    let events = logger.service().span_events();
    if events.is_empty() {
      self.lifecycle = None;
      return self;
    }
    let lc =
      Arc::new(SpanLifecycle { logger: logger.clone(), context: self.context, meta: ArcSwapOption::new(self.meta.clone()), events, created_at: MonotonicTime::now(), busy_ns: AtomicU64::new(0) });
    if events.contains(SpanEvents::NEW) {
      lc.emit("new", None);
    }
    self.lifecycle = Some(lc);
    self
  }
  pub fn from_traceparent(header: &str) -> Option<Self> {
    Some(Self::from_context(SpanContext::from_traceparent(header)?.child()))
  }
  pub fn from_traceparent_named(header: &str, name: impl Into<Arc<str>>) -> Option<Self> {
    Self::from_traceparent_named_with_fields(header, name, std::iter::empty::<(&str, LogValue)>())
  }
  pub fn from_traceparent_named_with_fields<K: Into<String>>(header: &str, name: impl Into<Arc<str>>, fields: impl IntoIterator<Item = (K, LogValue)>) -> Option<Self> {
    Self::from_trace_headers_with_fields(header, None, name, fields)
  }
  pub fn from_trace_headers(traceparent: &str, tracestate: Option<&str>, name: impl Into<Arc<str>>) -> Option<Self> {
    Self::from_trace_headers_with_fields(traceparent, tracestate, name, std::iter::empty::<(&str, LogValue)>())
  }
  pub fn from_trace_headers_with_fields<K: Into<String>>(traceparent: &str, tracestate: Option<&str>, name: impl Into<Arc<str>>, fields: impl IntoIterator<Item = (K, LogValue)>) -> Option<Self> {
    let ctx = SpanContext::from_traceparent(traceparent)?.child();
    let ts = tracestate.and_then(TraceState::parse).filter(|ts| !ts.is_empty()).map(Arc::new);
    Some(Self::with_meta(ctx, None, name, build_span_fields(None, fields), ts))
  }
  pub fn root() -> Self {
    Self::from_context(SpanContext::generate())
  }
  pub fn named(name: impl Into<Arc<str>>) -> Self {
    Self::named_with_fields(name, std::iter::empty::<(&str, LogValue)>())
  }
  pub fn current_or_root() -> Self {
    Self::current().map_or_else(Self::root, |s| s.child())
  }
  pub fn current_or_root_named(name: impl Into<Arc<str>>) -> Self {
    Self::current_or_root_named_with_fields(name, std::iter::empty::<(&str, LogValue)>())
  }
  pub fn current() -> Option<Self> {
    CURRENT_SPAN.try_with(|s| (s.state.get(), s.ctx.get())).ok().and_then(|(st, context)| {
      (st != 0).then(|| Self { context, meta: (st == 2).then(|| CURRENT_SPAN_META.try_with(|m| m.take().inspect(|c| m.set(Some(Arc::clone(c))))).ok().flatten()).flatten(), lifecycle: None })
    })
  }
  pub fn named_with_fields<K: Into<String>>(name: impl Into<Arc<str>>, fields: impl IntoIterator<Item = (K, LogValue)>) -> Self {
    Self::with_meta(SpanContext::generate(), None, name, build_span_fields(None, fields), None)
  }
  pub fn from_context_named<K: Into<String>>(context: SpanContext, name: impl Into<Arc<str>>, fields: impl IntoIterator<Item = (K, LogValue)>) -> Self {
    Self::with_meta(context, None, name, build_span_fields(None, fields), None)
  }
  pub fn current_or_root_named_with_fields<K: Into<String>>(name: impl Into<Arc<str>>, fields: impl IntoIterator<Item = (K, LogValue)>) -> Self {
    if let Some(s) = Self::current() { s.child_named_with_fields(name, fields) } else { Self::named_with_fields(name, fields) }
  }
  pub fn child_named_with_fields<K: Into<String>>(&self, name: impl Into<Arc<str>>, fields: impl IntoIterator<Item = (K, LogValue)>) -> Self {
    let (parent_names, parent_fields, parent_ts) =
      if self.context.is_valid() { self.with_meta_ref(|m| (Some(Arc::clone(&m.names)), m.current_fields_arc(), m.current_tracestate())).unwrap_or((None, None, None)) } else { (None, None, None) };
    Self::with_meta(self.context.child(), parent_names.as_ref(), name, build_span_fields(parent_fields.as_ref(), fields), parent_ts)
  }
  pub fn child_named(&self, name: impl Into<Arc<str>>) -> Self {
    self.child_named_with_fields(name, std::iter::empty::<(&str, LogValue)>())
  }
  /// Dynamically attaches or updates a structured field on this span after creation.
  ///
  /// Recorded fields propagate to nested logs emitted while the span is entered, child spans
  /// created afterward, and subsequent span lifecycle events (including `exit` and `close`).
  /// No-op on unnamed context-only spans (`Span::root`, `Span::from_context`).
  pub fn record(&self, key: impl Into<String>, value: impl Into<LogValue>) -> &Self {
    self.record_fields(std::iter::once((key.into(), value.into())))
  }
  /// Dynamically attaches or updates multiple structured fields on this span in a single update.
  pub fn record_fields<K: Into<String>>(&self, fields: impl IntoIterator<Item = (K, LogValue)>) -> &Self {
    self.with_meta_ref(|meta| meta.record_fields(fields));
    self
  }
  pub fn field(&self, key: &str) -> Option<LogValue> {
    self.with_meta_ref(|m| m.current_fields_arc().and_then(|n| n.get(key).cloned())).flatten()
  }
  pub fn child(&self) -> Self {
    let meta = self
      .context
      .is_valid()
      .then(|| {
        self.with_meta_ref(|m| Arc::new(SpanMeta { name: m.name.clone(), names: Arc::clone(&m.names), fields: m.current_fields_arc(), tracestate: m.current_tracestate(), dynamic: OnceLock::new() }))
      })
      .flatten();
    Self { context: self.context.child(), meta, lifecycle: None }
  }

  pub fn with_tracestate(mut self, tracestate: TraceState) -> Self {
    let ts = (!tracestate.is_empty()).then(|| Arc::new(tracestate));
    let mut existing = self.meta.take();
    if existing.is_none()
      && let Some(lc) = &self.lifecycle
    {
      existing = lc.meta.load_full();
    }
    self.meta = match existing {
      Some(mut arc) => {
        if let Some(m) = Arc::get_mut(&mut arc) {
          let shared_dyn = m.dynamic.get().is_some_and(|d| Arc::strong_count(d) > 1);
          let keep = m.name.is_some() || !m.names.is_empty() || m.current_fields_arc().is_some() || ts.is_some() || shared_dyn;
          if let Some(d) = m.dynamic.get()
            && (shared_dyn || d.tracestate_overridden.load(Ordering::Relaxed))
          {
            d.set_tracestate(ts.clone());
          }
          if keep {
            m.tracestate = ts;
            Some(arc)
          } else {
            None
          }
        } else {
          let d = Arc::clone(arc.dynamic.get_or_init(DynamicSpanFields::new));
          d.set_tracestate(ts.clone());
          Some(Arc::new(SpanMeta { name: arc.name.clone(), names: Arc::clone(&arc.names), fields: arc.fields.clone(), tracestate: ts, dynamic: OnceLock::from(d) }))
        }
      }
      None => ts.map(|tracestate| Arc::new(SpanMeta { name: None, names: Arc::from([]), fields: None, tracestate: Some(tracestate), dynamic: OnceLock::new() })),
    };
    if let Some(lc) = &self.lifecycle {
      lc.meta.store(self.meta.clone());
    }
    self
  }

  pub const fn context(&self) -> SpanContext {
    self.context
  }
  pub const fn trace_id(&self) -> [u8; 16] {
    self.context.trace_id
  }
  pub const fn span_id(&self) -> [u8; 8] {
    self.context.span_id
  }
  pub const fn parent_span_id(&self) -> Option<[u8; 8]> {
    self.context.parent_span_id()
  }
  pub const fn trace_flags(&self) -> u8 {
    self.context.trace_flags
  }
  pub fn to_traceparent(&self) -> Option<String> {
    self.context.to_traceparent()
  }
  pub fn tracestate(&self) -> Option<&TraceState> {
    self.meta.as_deref().and_then(|m| m.tracestate.as_deref())
  }
  pub fn to_tracestate(&self) -> Option<String> {
    self.with_meta_ref(SpanMeta::current_tracestate).flatten().filter(|ts| !ts.is_empty()).map(|ts| ts.as_str().to_owned())
  }
  pub fn to_trace_headers(&self) -> Option<(String, Option<String>)> {
    self.to_traceparent().map(|tp| (tp, self.to_tracestate()))
  }
  pub fn name(&self) -> Option<&str> {
    self.meta.as_deref().and_then(|m| m.name.as_deref())
  }
  pub fn span_names(&self) -> &[Arc<str>] {
    self.meta.as_deref().map_or(&[], |m| &m.names)
  }
  pub fn fields(&self) -> SpanFields {
    SpanFields { node: self.with_meta_ref(SpanMeta::current_fields_arc).flatten() }
  }
  pub fn fields_strong_count(&self) -> usize {
    self.with_current_fields(Arc::strong_count).unwrap_or(0)
  }
  pub fn fields_chain_depth(&self) -> usize {
    self.with_current_fields(|n| usize::from(n.depth)).unwrap_or(0)
  }

  #[inline(always)]
  pub fn enter(&self) -> SpanGuard {
    if !self.context.is_valid() {
      return SpanGuard { prev: SpanContext::EMPTY, prev_meta: None, prev_state: 0, cur_state: 0, lifecycle: None, entered_at: None, _not_send_sync: PhantomData };
    }
    let meta = self.meta.clone().or_else(|| self.lifecycle.as_ref().and_then(|lc| lc.meta.load_full()));
    let cur_state = 1 + u8::from(meta.is_some());
    let (prev, prev_state) = CURRENT_SPAN.try_with(|s| (s.ctx.replace(self.context), s.state.replace(cur_state))).unwrap_or((SpanContext::EMPTY, 0));
    let prev_meta = if ((cur_state | prev_state) & 2) != 0 { CURRENT_SPAN_META.try_with(|m| m.replace(meta)).ok().flatten() } else { None };
    let mut guard = SpanGuard { prev, prev_meta, prev_state, cur_state, lifecycle: None, entered_at: None, _not_send_sync: PhantomData };
    if let Some(lc) = &self.lifecycle {
      let (lifecycle, entered_at) = enter_span_lifecycle(lc);
      guard.lifecycle = lifecycle;
      guard.entered_at = entered_at;
    }
    guard
  }
  #[inline]
  pub fn in_scope<F: FnOnce() -> R, R>(&self, f: F) -> R {
    let _guard = self.enter();
    f()
  }
}

pub struct Instrumented<F> {
  inner: Pin<Box<F>>,
  span: Span,
}
impl<F> Instrumented<F> {
  #[inline]
  pub fn new(inner: F, span: Span) -> Self {
    Self { inner: Box::pin(inner), span }
  }
  pub fn span(&self) -> Span {
    self.span.clone()
  }
  pub fn inner(&self) -> &F {
    self.inner.as_ref().get_ref()
  }
  pub fn into_inner_pinned(self) -> Pin<Box<F>> {
    self.inner
  }
}
impl<F: Unpin> Instrumented<F> {
  pub fn into_inner(self) -> F {
    *Pin::into_inner(self.inner)
  }
}
impl<F: Future> Future for Instrumented<F> {
  type Output = F::Output;
  #[inline]
  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    let this = &mut *self;
    let _guard = this.span.enter();
    this.inner.as_mut().poll(cx)
  }
}

pub trait Instrument: Future + Sized {
  fn instrument(self, span: Span) -> Instrumented<Self>;
}
impl<F: Future> Instrument for F {
  #[inline]
  fn instrument(self, span: Span) -> Instrumented<Self> {
    Instrumented::new(self, span)
  }
}
