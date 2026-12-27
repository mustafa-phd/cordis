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

use cordis_integrity::HEX_LOWER;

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
const fn decode_hex_nibble(b: u8) -> Option<u8> {
  match b {
    b'0'..=b'9' => Some(b - b'0'),
    b'a'..=b'f' => Some(b - b'a' + 10),
    _ => None,
  }
}

const fn decode_hex_byte(hi: u8, lo: u8) -> Option<u8> {
  match (decode_hex_nibble(hi), decode_hex_nibble(lo)) {
    (Some(h), Some(l)) => Some((h << 4) | l),
    _ => None,
  }
}

fn decode_hex_bytes<const N: usize>(src: &[u8]) -> Option<[u8; N]> {
  let mut out = [0u8; N];
  for (i, slot) in out.iter_mut().enumerate() {
    *slot = decode_hex_byte(src[i * 2], src[i * 2 + 1])?;
  }
  Some(out)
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
    Self { trace_id: ((u128::from(next_nonzero_u64()) << 64) | u128::from(next_nonzero_u64())).to_be_bytes(), span_id: next_nonzero_u64().to_be_bytes(), trace_flags: TRACE_FLAG_SAMPLED }
  }

  pub fn current() -> Option<Self> {
    CURRENT_SPAN.try_with(|s| (s.state.get() != 0).then(|| s.ctx.get())).ok().flatten()
  }

  pub fn from_traceparent(header: &str) -> Option<Self> {
    let bytes = header.trim_matches([' ', '\t']).as_bytes();
    if bytes.len() < 55 || bytes[2] != b'-' || bytes[35] != b'-' || bytes[52] != b'-' {
      return None;
    }
    let version = decode_hex_byte(bytes[0], bytes[1])?;
    if version == 0xff {
      return None;
    }
    if version == 0x00 {
      if bytes.len() != 55 {
        return None;
      }
    } else if bytes.len() != 55 && (bytes.len() <= 56 || bytes[55] != b'-') {
      return None;
    }
    let trace_id = decode_hex_bytes::<16>(&bytes[3..35])?;
    let span_id = decode_hex_bytes::<8>(&bytes[36..52])?;
    let trace_flags = decode_hex_byte(bytes[53], bytes[54])?;
    let ctx = Self { trace_id, span_id, trace_flags };
    ctx.is_valid().then_some(ctx)
  }

  pub fn to_traceparent(&self) -> Option<String> {
    if !self.is_valid() {
      return None;
    }
    let mut out = String::with_capacity(55);
    out.push_str("00-");
    for &b in &self.trace_id {
      out.push(HEX_LOWER[(b >> 4) as usize] as char);
      out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
    }
    out.push('-');
    for &b in &self.span_id {
      out.push(HEX_LOWER[(b >> 4) as usize] as char);
      out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
    }
    out.push('-');
    out.push(HEX_LOWER[(self.trace_flags >> 4) as usize] as char);
    out.push(HEX_LOWER[(self.trace_flags & 0x0f) as usize] as char);
    Some(out)
  }

  pub fn child(&self) -> Self {
    if !self.is_valid() {
      return Self::generate();
    }
    let sid = next_nonzero_u64().to_be_bytes();
    Self { trace_id: self.trace_id, span_id: if sid == self.span_id { next_nonzero_u64().to_be_bytes() } else { sid }, trace_flags: self.trace_flags }
  }

  pub const fn trace_id(&self) -> [u8; 16] {
    self.trace_id
  }

  pub const fn span_id(&self) -> [u8; 8] {
    self.span_id
  }

  pub const fn trace_flags(&self) -> u8 {
    self.trace_flags
  }

  pub const fn is_valid(&self) -> bool {
    u128::from_ne_bytes(self.trace_id) != 0 && u64::from_ne_bytes(self.span_id) != 0
  }

  pub const fn is_sampled(&self) -> bool {
    (self.trace_flags & TRACE_FLAG_SAMPLED) != 0
  }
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
  pub fn is_empty(&self) -> bool {
    self.node.is_none()
  }

  pub fn len(&self) -> usize {
    self.node.map_or(0, |n| n.single_entries().map_or_else(|| n.iter().count(), |e| e.len()))
  }

  pub fn iter(&self) -> SpanFieldsIter<'a> {
    self.node.map_or(SpanFieldsIter::from_layers([&[]; MAX_SPAN_CHAIN_DEPTH], 0), SpanFieldNode::iter)
  }

  pub fn get(&self, key: &str) -> Option<&'a LogValue> {
    self.node.and_then(|n| n.get(key))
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
  pub const fn from_context(context: SpanContext) -> Self {
    Self { context, meta: None }
  }

  pub const fn new(trace_id: [u8; 16], span_id: [u8; 8], trace_flags: u8) -> Self {
    Self::from_context(SpanContext::new(trace_id, span_id, trace_flags))
  }

  pub fn from_traceparent(header: &str) -> Option<Self> {
    Some(Self::from_context(SpanContext::from_traceparent(header)?.child()))
  }

  pub fn to_traceparent(&self) -> Option<String> {
    self.context.to_traceparent()
  }

  pub fn root() -> Self {
    Self::from_context(SpanContext::generate())
  }

  pub fn named(name: impl Into<Arc<str>>) -> Self {
    Self::with_meta(SpanContext::generate(), name, None)
  }

  pub fn current_or_root() -> Self {
    Self::current().map_or_else(Self::root, |s| s.child())
  }

  pub fn current_or_root_named(name: impl Into<Arc<str>>) -> Self {
    if let Some(s) = Self::current() { s.child_named(name) } else { Self::named(name) }
  }

  pub fn current() -> Option<Self> {
    CURRENT_SPAN
      .try_with(|s| (s.state.get(), s.ctx.get()))
      .ok()
      .and_then(|(st, context)| (st != 0).then(|| Self { context, meta: (st == 2).then(|| CURRENT_SPAN_META.try_with(|m| m.take().inspect(|c| m.set(Some(Arc::clone(c))))).ok().flatten()).flatten() }))
  }

  pub fn named_with_fields<K: Into<String>>(name: impl Into<Arc<str>>, fields: impl IntoIterator<Item = (K, LogValue)>) -> Self {
    Self::with_meta(SpanContext::generate(), name, build_span_fields(None, fields))
  }

  pub fn from_context_named<K: Into<String>>(context: SpanContext, name: impl Into<Arc<str>>, fields: impl IntoIterator<Item = (K, LogValue)>) -> Self {
    Self::with_meta(context, name, build_span_fields(None, fields))
  }

  pub fn current_or_root_named_with_fields<K: Into<String>>(name: impl Into<Arc<str>>, fields: impl IntoIterator<Item = (K, LogValue)>) -> Self {
    if let Some(s) = Self::current() { s.child_named_with_fields(name, fields) } else { Self::named_with_fields(name, fields) }
  }

  pub fn child_named_with_fields<K: Into<String>>(&self, name: impl Into<Arc<str>>, fields: impl IntoIterator<Item = (K, LogValue)>) -> Self {
    Self::with_meta(self.context.child(), name, build_span_fields(self.context.is_valid().then(|| self.meta_fields()).flatten(), fields))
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

  pub const fn trace_flags(&self) -> u8 {
    self.context.trace_flags
  }

  pub fn child(&self) -> Self {
    Self { context: self.context.child(), meta: self.context.is_valid().then(|| self.meta.clone()).flatten() }
  }

  pub fn child_named(&self, name: impl Into<Arc<str>>) -> Self {
    Self::with_meta(self.context.child(), name, self.context.is_valid().then(|| self.meta_fields().cloned()).flatten())
  }

  pub fn name(&self) -> Option<&str> {
    self.meta.as_deref().map(|m| m.name.as_ref())
  }

  pub fn fields(&self) -> SpanFields<'_> {
    SpanFields { node: self.meta_fields().map(Arc::as_ref) }
  }

  pub fn field(&self, key: &str) -> Option<&LogValue> {
    self.meta_fields().and_then(|n| n.get(key))
  }

  pub fn fields_strong_count(&self) -> usize {
    self.meta_fields().map_or(0, Arc::strong_count)
  }

  pub fn fields_chain_depth(&self) -> usize {
    self.meta_fields().map_or(0, |n| usize::from(n.depth))
  }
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
  pub fn span(&self) -> Span {
    self.span.clone()
  }

  pub fn inner(&self) -> &F {
    &self.inner
  }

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
