use std::cell::Cell;
use std::collections::hash_map::RandomState;
use std::future::Future;
use std::hash::BuildHasher as _;
use std::marker::PhantomData;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll};

use crate::message::{FlatBindingsArc, LogValue};

/// W3C Trace Context `sampled` flag (`0x01`).
pub const TRACE_FLAG_SAMPLED: u8 = 0x01;

#[inline]
const fn splitmix64(mut x: u64) -> u64 {
  x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
  x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
  x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
  x ^ (x >> 31)
}

fn next_nonzero_u64() -> u64 {
  static SEED: LazyLock<u64> = LazyLock::new(|| {
    #[cfg(not(target_arch = "wasm32"))]
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64);
    #[cfg(target_arch = "wasm32")]
    let now = cordis_core::now_epoch_ms();
    RandomState::new().hash_one(now) ^ now.rotate_left(17)
  });
  static COUNTER: AtomicU64 = AtomicU64::new(1);
  let raw = splitmix64((*SEED).wrapping_add(COUNTER.fetch_add(1, Ordering::Relaxed).wrapping_mul(0x9E37_79B9_7F4A_7C15)));
  if raw == 0 { 1 } else { raw }
}

/// Compact W3C / OpenTelemetry trace context carried on log records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SpanContext {
  trace_id: [u8; 16],
  span_id: [u8; 8],
  trace_flags: u8,
}

impl SpanContext {
  const EMPTY: Self = Self { trace_id: [0; 16], span_id: [0; 8], trace_flags: 0 };

  pub const fn new(trace_id: [u8; 16], span_id: [u8; 8], trace_flags: u8) -> Self {
    Self { trace_id, span_id, trace_flags }
  }
  pub fn generate() -> Self {
    let (hi, lo) = (next_nonzero_u64().to_be_bytes(), next_nonzero_u64().to_be_bytes());
    let mut trace_id = [0u8; 16];
    trace_id[..8].copy_from_slice(&hi);
    trace_id[8..].copy_from_slice(&lo);
    Self { trace_id, span_id: next_nonzero_u64().to_be_bytes(), trace_flags: TRACE_FLAG_SAMPLED }
  }
  pub fn child(&self) -> Self {
    if !self.is_valid() {
      return Self::generate();
    }
    let mut sid = next_nonzero_u64().to_be_bytes();
    if sid == self.span_id {
      sid = next_nonzero_u64().to_be_bytes();
    }
    Self { trace_id: self.trace_id, span_id: sid, trace_flags: self.trace_flags }
  }
  #[inline]
  pub const fn trace_id(&self) -> [u8; 16] {
    self.trace_id
  }
  #[inline]
  pub const fn span_id(&self) -> [u8; 8] {
    self.span_id
  }
  #[inline]
  pub const fn trace_flags(&self) -> u8 {
    self.trace_flags
  }
  #[inline]
  pub const fn is_valid(&self) -> bool {
    u128::from_ne_bytes(self.trace_id) != 0 && u64::from_ne_bytes(self.span_id) != 0
  }
  #[inline]
  pub const fn is_sampled(&self) -> bool {
    (self.trace_flags & TRACE_FLAG_SAMPLED) != 0
  }
  #[inline]
  pub fn current() -> Option<Self> {
    current_span_context()
  }
}

#[derive(Debug, PartialEq)]
pub(crate) struct SpanMeta {
  pub(crate) name: Arc<str>,
  pub(crate) fields: Option<FlatBindingsArc>,
}

fn build_flat_fields<K: Into<String>>(parent: Option<&FlatBindingsArc>, extra: impl IntoIterator<Item = (K, LogValue)>) -> Option<FlatBindingsArc> {
  let mut items: Vec<(String, LogValue)> = extra.into_iter().map(|(k, v)| (k.into(), v)).collect();
  if items.is_empty() {
    return parent.cloned();
  }
  if items.len() >= 2 {
    items.sort_by(|a, b| a.0.cmp(&b.0));
    items.dedup_by(|later, earlier| {
      let eq = later.0 == earlier.0;
      if eq {
        std::mem::swap(earlier, later);
      }
      eq
    });
  }
  let Some(parent) = parent.filter(|p| !p.is_empty()) else {
    return Some(Arc::new(items));
  };
  let mut p_iter = parent.iter().peekable();
  let mut c_iter = items.into_iter().peekable();
  let mut merged = Vec::with_capacity(parent.len() + c_iter.len());
  while let (Some(&p), Some(c)) = (p_iter.peek(), c_iter.peek()) {
    match p.0.cmp(&c.0) {
      std::cmp::Ordering::Less => {
        merged.push(p.clone());
        p_iter.next();
      }
      std::cmp::Ordering::Equal => {
        if let Some(cv) = c_iter.next() {
          merged.push(cv);
        }
        p_iter.next();
      }
      std::cmp::Ordering::Greater => {
        if let Some(cv) = c_iter.next() {
          merged.push(cv);
        }
      }
    }
  }
  merged.extend(p_iter.cloned());
  merged.extend(c_iter);
  Some(Arc::new(merged))
}

struct SpanSlot {
  active: Cell<bool>,
  has_meta: Cell<bool>,
  ctx: Cell<SpanContext>,
}

thread_local! {
  static CURRENT_SPAN: SpanSlot = const { SpanSlot { active: Cell::new(false), has_meta: Cell::new(false), ctx: Cell::new(SpanContext::EMPTY) } };
  static CURRENT_SPAN_META: Cell<Option<Arc<SpanMeta>>> = const { Cell::new(None) };
}

#[inline]
pub(crate) fn current_span_context() -> Option<SpanContext> {
  CURRENT_SPAN.try_with(|slot| slot.active.get().then(|| slot.ctx.get())).ok().flatten()
}

#[inline]
fn current_span_parts() -> Option<(SpanContext, Option<Arc<SpanMeta>>)> {
  let (active, has_meta, ctx) = CURRENT_SPAN.try_with(|slot| (slot.active.get(), slot.has_meta.get(), slot.ctx.get())).ok()?;
  if !active {
    return None;
  }
  let meta = if has_meta {
    CURRENT_SPAN_META
      .try_with(|m| {
        let cur = m.take();
        let cloned = cur.clone();
        m.set(cur);
        cloned
      })
      .ok()
      .flatten()
  } else {
    None
  };
  Some((ctx, meta))
}

#[inline]
pub(crate) fn with_current_span<R>(f: impl FnOnce(Option<(SpanContext, Option<&SpanMeta>)>) -> R) -> R {
  let Ok((active, has_meta, ctx)) = CURRENT_SPAN.try_with(|slot| (slot.active.get(), slot.has_meta.get(), slot.ctx.get())) else {
    return f(None);
  };
  if !active {
    return f(None);
  }
  if !has_meta {
    return f(Some((ctx, None)));
  }
  struct RestoreMeta(Option<Arc<SpanMeta>>);
  impl Drop for RestoreMeta {
    #[inline]
    fn drop(&mut self) {
      let _ = CURRENT_SPAN_META.try_with(|m| m.set(self.0.take()));
    }
  }
  let guard = RestoreMeta(CURRENT_SPAN_META.try_with(Cell::take).ok().flatten());
  f(Some((ctx, guard.0.as_deref())))
}

/// Panic-safe RAII guard restoring the previous thread-local span on drop.
pub struct SpanGuard {
  prev: Option<SpanContext>,
  prev_meta: Option<Arc<SpanMeta>>,
  active: bool,
  had_meta: bool,
  _not_send_sync: PhantomData<Rc<()>>,
}

impl Drop for SpanGuard {
  #[inline]
  fn drop(&mut self) {
    if !self.active {
      return;
    }
    let prev_has_meta = self.prev_meta.is_some();
    let _ = CURRENT_SPAN.try_with(|slot| match self.prev {
      Some(ctx) => {
        slot.ctx.set(ctx);
        slot.has_meta.set(prev_has_meta);
        slot.active.set(true);
      }
      None => {
        slot.active.set(false);
        slot.has_meta.set(false);
      }
    });
    if self.had_meta || prev_has_meta {
      let prev_meta = self.prev_meta.take();
      let _ = CURRENT_SPAN_META.try_with(|m| m.set(prev_meta));
    }
  }
}

/// Span handle for O(1) sync (`in_scope`) and async (`Instrument`) propagation,
/// with optional immutable span name and pre-flattened scoped fields.
#[derive(Debug, Clone, PartialEq)]
pub struct Span {
  context: SpanContext,
  meta: Option<Arc<SpanMeta>>,
}

impl Span {
  #[inline]
  pub const fn from_context(context: SpanContext) -> Self {
    Self { context, meta: None }
  }
  #[inline]
  pub const fn new(trace_id: [u8; 16], span_id: [u8; 8], trace_flags: u8) -> Self {
    Self { context: SpanContext::new(trace_id, span_id, trace_flags), meta: None }
  }
  pub fn root() -> Self {
    Self { context: SpanContext::generate(), meta: None }
  }
  pub fn named(name: impl Into<Arc<str>>) -> Self {
    Self { context: SpanContext::generate(), meta: Some(Arc::new(SpanMeta { name: name.into(), fields: None })) }
  }
  pub fn named_with_fields<K: Into<String>>(name: impl Into<Arc<str>>, fields: impl IntoIterator<Item = (K, LogValue)>) -> Self {
    Self { context: SpanContext::generate(), meta: Some(Arc::new(SpanMeta { name: name.into(), fields: build_flat_fields(None, fields) })) }
  }
  pub fn from_context_named<K: Into<String>>(context: SpanContext, name: impl Into<Arc<str>>, fields: impl IntoIterator<Item = (K, LogValue)>) -> Self {
    Self { context, meta: Some(Arc::new(SpanMeta { name: name.into(), fields: build_flat_fields(None, fields) })) }
  }
  pub fn child(&self) -> Self {
    let meta = self.context.is_valid().then(|| self.meta.clone()).flatten();
    Self { context: self.context.child(), meta }
  }
  pub fn child_named(&self, name: impl Into<Arc<str>>) -> Self {
    let fields = self.context.is_valid().then(|| self.meta.as_deref().and_then(|m| m.fields.clone())).flatten();
    Self { context: self.context.child(), meta: Some(Arc::new(SpanMeta { name: name.into(), fields })) }
  }
  pub fn child_named_with_fields<K: Into<String>>(&self, name: impl Into<Arc<str>>, fields: impl IntoIterator<Item = (K, LogValue)>) -> Self {
    let parent_fields = if self.context.is_valid() { self.meta.as_deref().and_then(|m| m.fields.as_ref()) } else { None };
    Self { context: self.context.child(), meta: Some(Arc::new(SpanMeta { name: name.into(), fields: build_flat_fields(parent_fields, fields) })) }
  }
  #[inline]
  pub fn current() -> Option<Self> {
    current_span_parts().map(|(context, meta)| Self { context, meta })
  }
  pub fn current_or_root() -> Self {
    match current_span_parts() {
      Some((ctx, meta)) => Self { context: ctx.child(), meta },
      None => Self::root(),
    }
  }
  pub fn current_or_root_named(name: impl Into<Arc<str>>) -> Self {
    match current_span_parts() {
      Some((ctx, meta)) => {
        let fields = meta.as_deref().and_then(|m| m.fields.clone());
        Self { context: ctx.child(), meta: Some(Arc::new(SpanMeta { name: name.into(), fields })) }
      }
      None => Self::named(name),
    }
  }
  pub fn current_or_root_named_with_fields<K: Into<String>>(name: impl Into<Arc<str>>, fields: impl IntoIterator<Item = (K, LogValue)>) -> Self {
    match current_span_parts() {
      Some((ctx, meta)) => {
        let parent_fields = meta.as_deref().and_then(|m| m.fields.as_ref());
        Self { context: ctx.child(), meta: Some(Arc::new(SpanMeta { name: name.into(), fields: build_flat_fields(parent_fields, fields) })) }
      }
      None => Self::named_with_fields(name, fields),
    }
  }
  #[inline]
  pub const fn context(&self) -> SpanContext {
    self.context
  }
  #[inline]
  pub const fn trace_id(&self) -> [u8; 16] {
    self.context.trace_id
  }
  #[inline]
  pub const fn span_id(&self) -> [u8; 8] {
    self.context.span_id
  }
  #[inline]
  pub const fn trace_flags(&self) -> u8 {
    self.context.trace_flags
  }
  #[inline]
  pub fn name(&self) -> Option<&str> {
    self.meta.as_deref().map(|m| m.name.as_ref())
  }
  #[inline]
  pub fn fields(&self) -> &[(String, LogValue)] {
    self.meta.as_deref().and_then(|m| m.fields.as_deref()).map_or(&[], Vec::as_slice)
  }
  #[inline]
  pub fn field(&self, key: &str) -> Option<&LogValue> {
    let slice = self.fields();
    slice.binary_search_by(|(k, _)| k.as_str().cmp(key)).ok().map(|i| &slice[i].1)
  }
  #[inline]
  pub fn enter(&self) -> SpanGuard {
    if !self.context.is_valid() {
      return SpanGuard { prev: None, prev_meta: None, active: false, had_meta: false, _not_send_sync: PhantomData };
    }
    let next_has_meta = self.meta.is_some();
    let (prev, prev_has_meta) = CURRENT_SPAN
      .try_with(|slot| {
        let was_active = slot.active.replace(true);
        let prev_ctx = slot.ctx.replace(self.context);
        let prev_has_meta = slot.has_meta.replace(next_has_meta);
        (was_active.then_some(prev_ctx), was_active && prev_has_meta)
      })
      .unwrap_or((None, false));
    let prev_meta = if prev_has_meta || next_has_meta {
      let next_meta = self.meta.clone();
      CURRENT_SPAN_META.try_with(|m| m.replace(next_meta)).ok().flatten().filter(|_| prev_has_meta)
    } else {
      None
    };
    SpanGuard { prev, prev_meta, active: true, had_meta: next_has_meta, _not_send_sync: PhantomData }
  }
  #[inline]
  pub fn in_scope<F: FnOnce() -> R, R>(&self, f: F) -> R {
    let _guard = self.enter();
    f()
  }
}

/// Future wrapper that enters a [`Span`] around each [`Future::poll`] call.
pub struct Instrumented<F> {
  inner: Pin<Box<F>>,
  span: Span,
}
impl<F> Instrumented<F> {
  #[inline]
  pub fn span(&self) -> Span {
    self.span.clone()
  }
  #[inline]
  pub fn inner(&self) -> &F {
    &self.inner
  }
  #[inline]
  pub fn into_inner(self) -> Pin<Box<F>> {
    self.inner
  }
}
impl<F: Future> Future for Instrumented<F> {
  type Output = F::Output;
  #[inline]
  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    let _guard = self.span.enter();
    self.inner.as_mut().poll(cx)
  }
}

/// Extension trait attaching a [`Span`] to any [`Future`] across `.await` points.
pub trait Instrument: Future + Sized {
  fn instrument(self, span: Span) -> Instrumented<Self>;
}
impl<F: Future> Instrument for F {
  #[inline]
  fn instrument(self, span: Span) -> Instrumented<Self> {
    Instrumented { inner: Box::pin(self), span }
  }
}
