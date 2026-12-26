use std::cell::Cell;
use std::collections::hash_map::RandomState;
use std::fmt;
use std::future::Future;
use std::hash::BuildHasher as _;
use std::marker::PhantomData;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll};

use crate::message::{LogValue, approx_entries_bytes};

/// W3C Trace Context `sampled` flag (`0x01`).
pub const TRACE_FLAG_SAMPLED: u8 = 0x01;
/// Maximum byte length of a span name (UTF-8-safe truncation).
pub const MAX_SPAN_NAME_BYTES: usize = 256;
/// Maximum total fields retained across a span chain.
pub const MAX_SPAN_FIELDS: usize = 64;
/// Maximum byte length of a span field key (UTF-8-safe truncation).
pub const MAX_SPAN_KEY_BYTES: usize = 128;
/// Maximum parent-linked node depth for span field chains.
pub const MAX_SPAN_CHAIN_DEPTH: usize = 16;
/// Maximum nesting depth for `LogValue` containers stored in span fields.
pub const MAX_SPAN_VALUE_DEPTH: usize = 16;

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

pub(crate) type SpanFieldsArc = Arc<SpanFieldNode>;

#[derive(Debug)]
pub(crate) struct SpanFieldNode {
  pub(crate) parent: Option<SpanFieldsArc>,
  pub(crate) entries: Box<[(String, LogValue)]>,
  pub(crate) depth: u8,
  pub(crate) total_entries: usize,
  pub(crate) approx_bytes: usize,
}

impl SpanFieldNode {
  #[inline]
  pub(crate) fn get(&self, key: &str) -> Option<&LogValue> {
    let mut cur = Some(self);
    while let Some(node) = cur {
      if let Ok(i) = node.entries.binary_search_by(|(k, _)| k.as_str().cmp(key)) {
        return Some(&node.entries[i].1);
      }
      cur = node.parent.as_deref();
    }
    None
  }

  #[inline]
  pub(crate) fn collect_layers<'a>(&'a self, out: &mut [&'a [(String, LogValue)]]) -> usize {
    let mut n = 0usize;
    let mut cur = Some(self);
    while let Some(node) = cur {
      if !node.entries.is_empty() && n < out.len() {
        out[n] = &node.entries;
        n += 1;
      }
      cur = node.parent.as_deref();
    }
    out[..n].reverse();
    n
  }

  #[inline]
  pub(crate) fn iter(&self) -> SpanFieldsIter<'_> {
    let mut layers: [&[(String, LogValue)]; MAX_SPAN_CHAIN_DEPTH] = [&[]; MAX_SPAN_CHAIN_DEPTH];
    let count = self.collect_layers(&mut layers) as u8;
    SpanFieldsIter { layers, count }
  }
}

impl PartialEq for SpanFieldNode {
  fn eq(&self, other: &Self) -> bool {
    std::ptr::eq(self, other) || self.iter().eq(other.iter())
  }
}

/// Borrowed view over a [`Span`]'s effective scoped fields (child overrides parent).
#[derive(Clone, Copy)]
pub struct SpanFields<'a> {
  node: Option<&'a SpanFieldNode>,
}

impl<'a> SpanFields<'a> {
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.node.is_none()
  }

  #[inline]
  pub fn len(&self) -> usize {
    match self.node {
      None => 0,
      Some(n) if n.parent.is_none() => n.entries.len(),
      Some(n) => n.iter().count(),
    }
  }

  #[inline]
  pub fn get(&self, key: &str) -> Option<&'a LogValue> {
    self.node.and_then(|n| n.get(key))
  }

  #[inline]
  pub fn iter(&self) -> SpanFieldsIter<'a> {
    match self.node {
      Some(n) => n.iter(),
      None => SpanFieldsIter { layers: [&[]; MAX_SPAN_CHAIN_DEPTH], count: 0 },
    }
  }
}

impl PartialEq for SpanFields<'_> {
  fn eq(&self, other: &Self) -> bool {
    match (self.node, other.node) {
      (None, None) => true,
      (Some(a), Some(b)) => a == b,
      _ => false,
    }
  }
}

impl fmt::Debug for SpanFields<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_map().entries(self.iter()).finish()
  }
}

impl<'a> IntoIterator for SpanFields<'a> {
  type Item = (&'a str, &'a LogValue);
  type IntoIter = SpanFieldsIter<'a>;
  fn into_iter(self) -> Self::IntoIter {
    self.iter()
  }
}

impl<'a> IntoIterator for &SpanFields<'a> {
  type Item = (&'a str, &'a LogValue);
  type IntoIter = SpanFieldsIter<'a>;
  fn into_iter(self) -> Self::IntoIter {
    self.iter()
  }
}

/// Sorted, deduplicated iterator over a [`Span`]'s effective fields.
pub struct SpanFieldsIter<'a> {
  layers: [&'a [(String, LogValue)]; MAX_SPAN_CHAIN_DEPTH],
  count: u8,
}

impl<'a> Iterator for SpanFieldsIter<'a> {
  type Item = (&'a str, &'a LogValue);
  #[inline]
  fn next(&mut self) -> Option<Self::Item> {
    let layers = &mut self.layers[..self.count as usize];
    let mut min_key: Option<&'a str> = None;
    for layer in layers.iter() {
      if let Some(first) = layer.first() {
        let k = first.0.as_str();
        if min_key.is_none_or(|m| k < m) {
          min_key = Some(k);
        }
      }
    }
    let key = min_key?;
    let mut val: Option<&'a LogValue> = None;
    for layer in layers.iter_mut() {
      if let Some((first, rest)) = layer.split_first()
        && first.0.as_str() == key
      {
        *layer = rest;
        val = Some(&first.1);
      }
    }
    val.map(|v| (key, v))
  }
}

#[derive(Debug, PartialEq)]
pub(crate) struct SpanMeta {
  pub(crate) name: Arc<str>,
  pub(crate) fields: Option<SpanFieldsArc>,
}

#[inline]
fn bound_span_name(name: impl Into<Arc<str>>) -> Arc<str> {
  let arc = name.into();
  if arc.len() <= MAX_SPAN_NAME_BYTES {
    return arc;
  }
  let end = arc.floor_char_boundary(MAX_SPAN_NAME_BYTES);
  Arc::from(&arc[..end])
}

#[inline]
fn truncate_utf8_owned(mut s: String, max_bytes: usize) -> String {
  if s.len() > max_bytes {
    let end = s.floor_char_boundary(max_bytes);
    s.truncate(end);
  }
  s
}

fn clamp_log_value_depth(val: LogValue, depth: usize) -> LogValue {
  match val {
    LogValue::Array(items) => {
      if depth >= MAX_SPAN_VALUE_DEPTH {
        LogValue::Null
      } else {
        LogValue::Array(items.into_iter().map(|v| clamp_log_value_depth(v, depth + 1)).collect())
      }
    }
    LogValue::Object(map) => {
      if depth >= MAX_SPAN_VALUE_DEPTH {
        LogValue::Null
      } else {
        LogValue::Object(map.into_iter().map(|(k, v)| (truncate_utf8_owned(k, MAX_SPAN_KEY_BYTES), clamp_log_value_depth(v, depth + 1))).collect())
      }
    }
    other => other,
  }
}

fn build_span_fields<K: Into<String>>(parent: Option<&SpanFieldsArc>, extra: impl IntoIterator<Item = (K, LogValue)>) -> Option<SpanFieldsArc> {
  let parent_depth = parent.map_or(0usize, |p| usize::from(p.depth));
  let parent_total = parent.map_or(0usize, |p| p.total_entries);
  if parent_depth >= MAX_SPAN_CHAIN_DEPTH || parent_total >= MAX_SPAN_FIELDS {
    return parent.cloned();
  }
  let remaining = MAX_SPAN_FIELDS - parent_total;
  let mut items: Vec<(String, LogValue)> = Vec::new();
  for (k, v) in extra {
    let k = truncate_utf8_owned(k.into(), MAX_SPAN_KEY_BYTES);
    let v = clamp_log_value_depth(v, 0);
    if let Some(existing) = items.iter_mut().find(|(ek, _)| *ek == k) {
      existing.1 = v;
    } else if items.len() < remaining {
      items.push((k, v));
    } else {
      break;
    }
  }
  if items.is_empty() {
    return parent.cloned();
  }
  if items.len() >= 2 {
    items.sort_unstable_by(|a, b| a.0.cmp(&b.0));
  }
  let entries = items.into_boxed_slice();
  let node_bytes = approx_entries_bytes(&entries);
  let total_entries = parent_total + entries.len();
  let approx_bytes = parent.map_or(0usize, |p| p.approx_bytes).saturating_add(node_bytes);
  Some(Arc::new(SpanFieldNode { parent: parent.cloned(), entries, depth: (parent_depth + 1) as u8, total_entries, approx_bytes }))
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
    Self { context: SpanContext::generate(), meta: Some(Arc::new(SpanMeta { name: bound_span_name(name), fields: None })) }
  }
  pub fn named_with_fields<K: Into<String>>(name: impl Into<Arc<str>>, fields: impl IntoIterator<Item = (K, LogValue)>) -> Self {
    Self { context: SpanContext::generate(), meta: Some(Arc::new(SpanMeta { name: bound_span_name(name), fields: build_span_fields(None, fields) })) }
  }
  pub fn from_context_named<K: Into<String>>(context: SpanContext, name: impl Into<Arc<str>>, fields: impl IntoIterator<Item = (K, LogValue)>) -> Self {
    Self { context, meta: Some(Arc::new(SpanMeta { name: bound_span_name(name), fields: build_span_fields(None, fields) })) }
  }
  pub fn child(&self) -> Self {
    let meta = self.context.is_valid().then(|| self.meta.clone()).flatten();
    Self { context: self.context.child(), meta }
  }
  pub fn child_named(&self, name: impl Into<Arc<str>>) -> Self {
    let fields = self.context.is_valid().then(|| self.meta.as_deref().and_then(|m| m.fields.clone())).flatten();
    Self { context: self.context.child(), meta: Some(Arc::new(SpanMeta { name: bound_span_name(name), fields })) }
  }
  pub fn child_named_with_fields<K: Into<String>>(&self, name: impl Into<Arc<str>>, fields: impl IntoIterator<Item = (K, LogValue)>) -> Self {
    let parent_fields = if self.context.is_valid() { self.meta.as_deref().and_then(|m| m.fields.as_ref()) } else { None };
    Self { context: self.context.child(), meta: Some(Arc::new(SpanMeta { name: bound_span_name(name), fields: build_span_fields(parent_fields, fields) })) }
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
        Self { context: ctx.child(), meta: Some(Arc::new(SpanMeta { name: bound_span_name(name), fields })) }
      }
      None => Self::named(name),
    }
  }
  pub fn current_or_root_named_with_fields<K: Into<String>>(name: impl Into<Arc<str>>, fields: impl IntoIterator<Item = (K, LogValue)>) -> Self {
    match current_span_parts() {
      Some((ctx, meta)) => {
        let parent_fields = meta.as_deref().and_then(|m| m.fields.as_ref());
        Self { context: ctx.child(), meta: Some(Arc::new(SpanMeta { name: bound_span_name(name), fields: build_span_fields(parent_fields, fields) })) }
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
  pub fn fields(&self) -> SpanFields<'_> {
    SpanFields { node: self.meta.as_deref().and_then(|m| m.fields.as_deref()) }
  }
  #[inline]
  pub fn field(&self, key: &str) -> Option<&LogValue> {
    self.meta.as_deref().and_then(|m| m.fields.as_deref()).and_then(|n| n.get(key))
  }
  #[doc(hidden)]
  pub fn fields_strong_count(&self) -> usize {
    self.meta.as_deref().and_then(|m| m.fields.as_ref()).map_or(0, Arc::strong_count)
  }
  #[doc(hidden)]
  pub fn fields_chain_depth(&self) -> usize {
    self.meta.as_deref().and_then(|m| m.fields.as_deref()).map_or(0, |n| usize::from(n.depth))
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
