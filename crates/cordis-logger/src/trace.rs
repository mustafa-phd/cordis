use std::cell::Cell;
use std::collections::hash_map::RandomState;
use std::fmt;
use std::future::Future;
use std::hash::BuildHasher as _;
use std::marker::PhantomData;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::{
  Arc, LazyLock,
  atomic::{AtomicU64, Ordering},
};
use std::task::{Context, Poll};

use crate::message::{LogValue, MergedLayersIter, approx_entries_bytes};
#[cfg(not(target_arch = "wasm32"))]
use crate::message::{MAX_TLS_POOL_BINDING_BYTES, MAX_TLS_POOL_BINDING_ENTRIES};

pub const TRACE_FLAG_SAMPLED: u8 = 0x01;
pub const MAX_SPAN_NAME_BYTES: usize = 256;
pub const MAX_SPAN_FIELDS: usize = 64;
pub const MAX_SPAN_KEY_BYTES: usize = 128;
pub const MAX_SPAN_CHAIN_DEPTH: usize = 16;
pub const MAX_SPAN_VALUE_DEPTH: usize = 16;

fn next_nonzero_u64() -> u64 {
  static SEED: LazyLock<u64> = LazyLock::new(|| {
    #[cfg(not(target_arch = "wasm32"))]
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64);
    #[cfg(target_arch = "wasm32")]
    let now = cordis_core::now_epoch_ms();
    RandomState::new().hash_one(now) ^ now.rotate_left(17)
  });
  static COUNTER: AtomicU64 = AtomicU64::new(1);
  let mut x = (*SEED).wrapping_add(COUNTER.fetch_add(1, Ordering::Relaxed).wrapping_mul(0x9E37_79B9_7F4A_7C15)).wrapping_add(0x9E37_79B9_7F4A_7C15);
  x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
  x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
  (x ^ (x >> 31)).max(1)
}
macro_rules! impl_accessors {
  (const fn => $($m:ident($($p:ident: $pt:ty),*) -> $t:ty: $e:expr);+ $(;)?) => { $(pub const fn $m($($p: $pt),*) -> $t { $e })+ };
  (fn => $($m:ident($($p:ident: $pt:ty),*) -> $t:ty: $e:expr);+ $(;)?) => { $(pub fn $m($($p: $pt),*) -> $t { $e })+ };
  (fields $f:ident => $($m:ident($($p:ident: $pt:ty),*): $e:expr);+ $(;)?) => { $(pub fn $m<K: Into<String>>($($p: $pt,)* $f: impl IntoIterator<Item = (K, LogValue)>) -> Self { $e })+ };
  (const $self:ident => $($m:ident -> $t:ty: $e:expr);+ $(;)?) => { $(pub const fn $m(&$self) -> $t { $e })+ };
  ($self:ident => $($m:ident($($p:ident: $pt:ty),*) -> $t:ty: $e:expr);+ $(;)?) => { $(pub fn $m(&$self, $($p: $pt),*) -> $t { $e })+ };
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
  impl_accessors!(const fn => new(trace_id: [u8; 16], span_id: [u8; 8], trace_flags: u8) -> Self: Self { trace_id, span_id, trace_flags });
  impl_accessors!(fn =>
    generate() -> Self: Self { trace_id: ((u128::from(next_nonzero_u64()) << 64) | u128::from(next_nonzero_u64())).to_be_bytes(), span_id: next_nonzero_u64().to_be_bytes(), trace_flags: TRACE_FLAG_SAMPLED };
    current() -> Option<Self>: CURRENT_SPAN.try_with(|s| (s.state.get() != 0).then(|| s.ctx.get())).ok().flatten();
  );
  pub fn child(&self) -> Self {
    if !self.is_valid() {
      return Self::generate();
    }
    let sid = next_nonzero_u64().to_be_bytes();
    Self { trace_id: self.trace_id, span_id: if sid == self.span_id { next_nonzero_u64().to_be_bytes() } else { sid }, trace_flags: self.trace_flags }
  }
  impl_accessors!(const self =>
    trace_id -> [u8; 16]: self.trace_id;
    span_id -> [u8; 8]: self.span_id;
    trace_flags -> u8: self.trace_flags;
    is_valid -> bool: u128::from_ne_bytes(self.trace_id) != 0 && u64::from_ne_bytes(self.span_id) != 0;
    is_sampled -> bool: (self.trace_flags & TRACE_FLAG_SAMPLED) != 0;
  );
}
pub(crate) type SpanFieldsArc = Arc<SpanFieldNode>;
#[derive(Debug)]
pub(crate) struct SpanFieldNode {
  parent: Option<SpanFieldsArc>,
  entries: Box<[(String, LogValue)]>,
  depth: u8,
  total_entries: usize,
  approx_bytes: usize,
}
impl SpanFieldNode {
  #[inline]
  pub(crate) fn single_entries(&self) -> Option<&[(String, LogValue)]> {
    self.parent.is_none().then_some(&self.entries)
  }
  #[cfg(not(target_arch = "wasm32"))]
  #[inline]
  pub(crate) fn exceeds_pool_limits(&self) -> bool {
    self.total_entries > MAX_TLS_POOL_BINDING_ENTRIES || self.approx_bytes > MAX_TLS_POOL_BINDING_BYTES
  }
  pub(crate) fn get(&self, key: &str) -> Option<&LogValue> {
    std::iter::successors(Some(self), |n| n.parent.as_deref()).find_map(|n| n.entries.binary_search_by(|(k, _)| k.as_str().cmp(key)).ok().map(|i| &n.entries[i].1))
  }
  pub(crate) fn collect_layers<'a>(&'a self, out: &mut [&'a [(String, LogValue)]]) -> usize {
    let n = std::iter::successors(Some(self), |node| node.parent.as_deref()).filter(|node| !node.entries.is_empty()).zip(out.iter_mut()).map(|(node, slot)| *slot = &node.entries).count();
    out[..n].reverse();
    n
  }
  fn iter(&self) -> SpanFieldsIter<'_> {
    let mut layers = [&[][..]; MAX_SPAN_CHAIN_DEPTH];
    let count = self.collect_layers(&mut layers) as u8;
    SpanFieldsIter::from_layers(layers, count)
  }
}
impl PartialEq for SpanFieldNode {
  fn eq(&self, other: &Self) -> bool {
    std::ptr::eq(self, other) || self.iter().eq(other.iter())
  }
}
#[derive(Clone, Copy, PartialEq)]
pub struct SpanFields<'a> {
  node: Option<&'a SpanFieldNode>,
}
impl<'a> SpanFields<'a> {
  impl_accessors!(self =>
    is_empty() -> bool: self.node.is_none();
    len() -> usize: self.node.map_or(0, |n| n.single_entries().map_or_else(|| n.iter().count(), |e| e.len()));
    iter() -> SpanFieldsIter<'a>: self.node.map_or(SpanFieldsIter::from_layers([&[]; MAX_SPAN_CHAIN_DEPTH], 0), SpanFieldNode::iter);
    get(key: &str) -> Option<&'a LogValue>: self.node.and_then(|n| n.get(key));
  );
}
impl fmt::Debug for SpanFields<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_map().entries(self.iter()).finish()
  }
}
macro_rules! impl_span_fields_into_iter {
  ($($t:ty),+) => { $(impl<'a> IntoIterator for $t { type Item = (&'a str, &'a LogValue); type IntoIter = SpanFieldsIter<'a>; fn into_iter(self) -> Self::IntoIter { self.iter() } })+ };
}
impl_span_fields_into_iter!(SpanFields<'a>, &SpanFields<'a>);
pub type SpanFieldsIter<'a> = MergedLayersIter<'a, MAX_SPAN_CHAIN_DEPTH>;
#[derive(Debug, PartialEq)]
pub(crate) struct SpanMeta {
  pub(crate) name: Arc<str>,
  pub(crate) fields: Option<SpanFieldsArc>,
}
fn clamp_log_value_depth(val: LogValue, depth: usize) -> LogValue {
  match val {
    LogValue::Array(_) | LogValue::Object(_) if depth >= MAX_SPAN_VALUE_DEPTH => LogValue::Null,
    LogValue::Array(items) => LogValue::Array(items.into_iter().map(|v| clamp_log_value_depth(v, depth + 1)).collect()),
    LogValue::Object(map) => LogValue::Object(
      map
        .into_iter()
        .map(|(mut k, v)| {
          k.truncate(k.floor_char_boundary(MAX_SPAN_KEY_BYTES.min(k.len())));
          (k, clamp_log_value_depth(v, depth + 1))
        })
        .collect(),
    ),
    other => other,
  }
}
fn build_span_fields<K: Into<String>>(parent: Option<&SpanFieldsArc>, extra: impl IntoIterator<Item = (K, LogValue)>) -> Option<SpanFieldsArc> {
  let (parent_depth, parent_total) = parent.map_or((0, 0), |p| (usize::from(p.depth), p.total_entries));
  if parent_depth >= MAX_SPAN_CHAIN_DEPTH || parent_total >= MAX_SPAN_FIELDS {
    return parent.cloned();
  }
  let (rem, mut items) = (MAX_SPAN_FIELDS - parent_total, Vec::<(String, LogValue)>::new());
  for (k, v) in extra {
    let (mut k, v) = (k.into(), clamp_log_value_depth(v, 0));
    k.truncate(k.floor_char_boundary(MAX_SPAN_KEY_BYTES.min(k.len())));
    if let Some(ex) = items.iter_mut().find(|(ek, _)| *ek == k) {
      ex.1 = v;
    } else if items.len() < rem {
      items.push((k, v));
    } else {
      break;
    }
  }
  if items.is_empty() {
    return parent.cloned();
  }
  items.sort_unstable_by(|a, b| a.0.cmp(&b.0));
  let entries = items.into_boxed_slice();
  let approx_bytes = parent.map_or(0, |p| p.approx_bytes).saturating_add(approx_entries_bytes(&entries));
  Some(Arc::new(SpanFieldNode { parent: parent.cloned(), total_entries: parent_total + entries.len(), entries, depth: (parent_depth + 1) as u8, approx_bytes }))
}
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
  _not_send_sync: PhantomData<Rc<()>>,
}
impl Drop for SpanGuard {
  #[inline(always)]
  fn drop(&mut self) {
    if self.cur_state == 0 {
      return;
    }
    let _ = CURRENT_SPAN.try_with(|s| {
      if self.prev_state != 0 {
        s.ctx.set(self.prev);
      }
      s.state.set(self.prev_state);
    });
    if ((self.cur_state | self.prev_state) & 2) != 0 {
      let _ = CURRENT_SPAN_META.try_with(|m| m.set(self.prev_meta.take()));
    }
  }
}
#[derive(Debug, Clone, PartialEq)]
pub struct Span {
  context: SpanContext,
  meta: Option<Arc<SpanMeta>>,
}
impl Span {
  fn with_meta(context: SpanContext, name: impl Into<Arc<str>>, fields: Option<SpanFieldsArc>) -> Self {
    let arc = name.into();
    let name = if arc.len() <= MAX_SPAN_NAME_BYTES { arc } else { Arc::from(&arc[..arc.floor_char_boundary(MAX_SPAN_NAME_BYTES)]) };
    Self { context, meta: Some(Arc::new(SpanMeta { name, fields })) }
  }
  fn meta_fields(&self) -> Option<&SpanFieldsArc> {
    self.meta.as_deref().and_then(|m| m.fields.as_ref())
  }
  impl_accessors!(const fn =>
    from_context(context: SpanContext) -> Self: Self { context, meta: None };
    new(trace_id: [u8; 16], span_id: [u8; 8], trace_flags: u8) -> Self: Self::from_context(SpanContext::new(trace_id, span_id, trace_flags));
  );
  impl_accessors!(fn =>
    root() -> Self: Self::from_context(SpanContext::generate());
    named(name: impl Into<Arc<str>>) -> Self: Self::with_meta(SpanContext::generate(), name, None);
    current_or_root() -> Self: Self::current().map_or_else(Self::root, |s| s.child());
    current_or_root_named(name: impl Into<Arc<str>>) -> Self: if let Some(s) = Self::current() { s.child_named(name) } else { Self::named(name) };
    current() -> Option<Self>: CURRENT_SPAN.try_with(|s| (s.state.get(), s.ctx.get())).ok().and_then(|(st, context)| (st != 0).then(|| Self { context, meta: (st == 2).then(|| CURRENT_SPAN_META.try_with(|m| m.take().inspect(|c| m.set(Some(Arc::clone(c))))).ok().flatten()).flatten() }));
  );
  impl_accessors!(fields fields =>
    named_with_fields(name: impl Into<Arc<str>>): Self::with_meta(SpanContext::generate(), name, build_span_fields(None, fields));
    from_context_named(context: SpanContext, name: impl Into<Arc<str>>): Self::with_meta(context, name, build_span_fields(None, fields));
    current_or_root_named_with_fields(name: impl Into<Arc<str>>): if let Some(s) = Self::current() { s.child_named_with_fields(name, fields) } else { Self::named_with_fields(name, fields) };
  );
  pub fn child_named_with_fields<K: Into<String>>(&self, name: impl Into<Arc<str>>, fields: impl IntoIterator<Item = (K, LogValue)>) -> Self {
    Self::with_meta(self.context.child(), name, build_span_fields(self.context.is_valid().then(|| self.meta_fields()).flatten(), fields))
  }
  impl_accessors!(const self =>
    context -> SpanContext: self.context;
    trace_id -> [u8; 16]: self.context.trace_id;
    span_id -> [u8; 8]: self.context.span_id;
    trace_flags -> u8: self.context.trace_flags;
  );
  impl_accessors!(self =>
    child() -> Self: Self { context: self.context.child(), meta: self.context.is_valid().then(|| self.meta.clone()).flatten() };
    child_named(name: impl Into<Arc<str>>) -> Self: Self::with_meta(self.context.child(), name, self.context.is_valid().then(|| self.meta_fields().cloned()).flatten());
    name() -> Option<&str>: self.meta.as_deref().map(|m| m.name.as_ref());
    fields() -> SpanFields<'_>: SpanFields { node: self.meta_fields().map(Arc::as_ref) };
    field(key: &str) -> Option<&LogValue>: self.meta_fields().and_then(|n| n.get(key));
    fields_strong_count() -> usize: self.meta_fields().map_or(0, Arc::strong_count);
    fields_chain_depth() -> usize: self.meta_fields().map_or(0, |n| usize::from(n.depth));
  );
  #[inline(always)]
  pub fn enter(&self) -> SpanGuard {
    if !self.context.is_valid() {
      return SpanGuard { prev: SpanContext::EMPTY, prev_meta: None, prev_state: 0, cur_state: 0, _not_send_sync: PhantomData };
    }
    let cur_state = 1 + u8::from(self.meta.is_some());
    let (prev, prev_state) = CURRENT_SPAN.try_with(|s| (s.ctx.replace(self.context), s.state.replace(cur_state))).unwrap_or((SpanContext::EMPTY, 0));
    let prev_meta = if ((cur_state | prev_state) & 2) != 0 { CURRENT_SPAN_META.try_with(|m| m.replace(self.meta.clone())).ok().flatten() } else { None };
    SpanGuard { prev, prev_meta, prev_state, cur_state, _not_send_sync: PhantomData }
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
  impl_accessors!(self => span() -> Span: self.span.clone(); inner() -> &F: &self.inner);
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
pub trait Instrument: Future + Sized {
  fn instrument(self, span: Span) -> Instrumented<Self>;
}
impl<F: Future> Instrument for F {
  #[inline]
  fn instrument(self, span: Span) -> Instrumented<Self> {
    Instrumented { inner: Box::pin(self), span }
  }
}
