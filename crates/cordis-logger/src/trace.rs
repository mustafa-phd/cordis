use std::cell::Cell;
use std::collections::hash_map::RandomState;
use std::fmt;
use std::future::Future;
use std::hash::BuildHasher as _;
use std::marker::PhantomData;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::{
  Arc, LazyLock, Mutex, OnceLock,
  atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::task::{Context, Poll};

use arc_swap::ArcSwapOption;
use cordis_core::lock::lock;
use cordis_integrity::codec::{decode_hex_array, encode_hex_lower};

use crate::message::{LogValue, MAX_LOG_BINDINGS, MAX_LOG_KEY_BYTES, MAX_LOG_TOTAL_BYTES, MAX_LOG_VALUE_DEPTH, MergedLayersIter, approx_entries_bytes, clamp_entries_into, clamp_entries_into_sorted};
#[cfg(not(target_arch = "wasm32"))]
use crate::message::{MAX_TLS_POOL_BINDING_BYTES, MAX_TLS_POOL_BINDING_ENTRIES};
use crate::service::Logger;

pub const TRACE_FLAG_SAMPLED: u8 = 0x01;
pub const MAX_SPAN_NAME_BYTES: usize = 256;
pub const MAX_SPAN_FIELDS: usize = MAX_LOG_BINDINGS;
pub const MAX_SPAN_KEY_BYTES: usize = MAX_LOG_KEY_BYTES;
pub const MAX_SPAN_CHAIN_DEPTH: usize = 16;
pub const MAX_SPAN_VALUE_DEPTH: usize = MAX_LOG_VALUE_DEPTH;

/// Bitflag mask controlling automatic span lifecycle log events.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct SpanEvents(u8);
impl SpanEvents {
  pub const NONE: Self = Self(0);
  pub const NEW: Self = Self(1 << 0);
  pub const ENTER: Self = Self(1 << 1);
  pub const EXIT: Self = Self(1 << 2);
  pub const CLOSE: Self = Self(1 << 3);
  pub const ACTIVE: Self = Self(Self::ENTER.0 | Self::EXIT.0);
  pub const FULL: Self = Self(Self::NEW.0 | Self::ENTER.0 | Self::EXIT.0 | Self::CLOSE.0);

  #[inline]
  pub const fn from_bits(bits: u8) -> Self {
    Self(bits & Self::FULL.0)
  }
  #[inline]
  pub const fn bits(self) -> u8 {
    self.0
  }
  #[inline]
  pub const fn is_empty(self) -> bool {
    self.0 == 0
  }
  #[inline]
  pub const fn contains(self, other: Self) -> bool {
    (self.0 & other.0) == other.0
  }
}
macro_rules! impl_span_event_bitops {
  ($(($t:ident, $f:ident, $op:tt, $at:ident, $af:ident, $aop:tt)),+) => {
    $(impl std::ops::$t for SpanEvents { type Output = Self; #[inline] fn $f(self, rhs: Self) -> Self { Self(self.0 $op rhs.0) } }
      impl std::ops::$at for SpanEvents { #[inline] fn $af(&mut self, rhs: Self) { self.0 $aop rhs.0; } })+
  };
}
impl_span_event_bitops!((BitOr, bitor, |, BitOrAssign, bitor_assign, |=), (BitAnd, bitand, &, BitAndAssign, bitand_assign, &=));

#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Copy)]
struct MonotonicTime(std::time::Instant);
#[cfg(target_arch = "wasm32")]
#[derive(Clone, Copy)]
struct MonotonicTime(u64);
impl MonotonicTime {
  #[inline]
  fn now() -> Self {
    #[cfg(not(target_arch = "wasm32"))]
    {
      Self(std::time::Instant::now())
    }
    #[cfg(target_arch = "wasm32")]
    {
      Self(cordis_core::now_epoch_ms())
    }
  }
  #[inline]
  fn elapsed_ns(self) -> u64 {
    #[cfg(not(target_arch = "wasm32"))]
    {
      u64::try_from(self.0.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }
    #[cfg(target_arch = "wasm32")]
    {
      cordis_core::now_epoch_ms().saturating_sub(self.0).saturating_mul(1_000_000)
    }
  }
}

thread_local! {
  static IN_SPAN_EVENT: Cell<bool> = const { Cell::new(false) };
}

struct SpanLifecycle {
  logger: Logger,
  context: SpanContext,
  meta: Option<Arc<SpanMeta>>,
  events: SpanEvents,
  created_at: MonotonicTime,
  busy_ns: AtomicU64,
}
impl fmt::Debug for SpanLifecycle {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("SpanLifecycle").field("events", &self.events).field("busy_ns", &self.busy_ns.load(Ordering::Relaxed)).finish()
  }
}
impl SpanLifecycle {
  fn emit(&self, event: &'static str, timing: Option<(u64, u64)>) {
    struct Reset;
    impl Drop for Reset {
      fn drop(&mut self) {
        let _ = IN_SPAN_EVENT.try_with(|f| f.set(false));
      }
    }
    if !IN_SPAN_EVENT.try_with(|f| !f.replace(true)).unwrap_or(false) {
      return;
    }
    let _reset = Reset;
    self.logger.emit_span_event(self.context, self.meta.as_deref(), event, timing);
  }
}
impl Drop for SpanLifecycle {
  fn drop(&mut self) {
    if self.events.contains(SpanEvents::CLOSE) {
      let total_ns = self.created_at.elapsed_ns();
      let busy_ns = self.busy_ns.load(Ordering::Relaxed);
      let idle_ns = total_ns.saturating_sub(busy_ns);
      self.emit("close", Some((busy_ns, idle_ns)));
    }
  }
}

#[cold]
#[inline(never)]
fn enter_span_lifecycle(lc: &Arc<SpanLifecycle>) -> (Option<Arc<SpanLifecycle>>, Option<MonotonicTime>) {
  if lc.events.contains(SpanEvents::ENTER) {
    lc.emit("enter", None);
  }
  let need_drop = lc.events.contains(SpanEvents::EXIT) || lc.events.contains(SpanEvents::CLOSE);
  let entered_at = lc.events.contains(SpanEvents::CLOSE).then(MonotonicTime::now);
  (need_drop.then(|| Arc::clone(lc)), entered_at)
}

#[cold]
#[inline(never)]
fn drop_span_lifecycle(lc: Arc<SpanLifecycle>, elapsed_ns: Option<u64>) {
  if let Some(ns) = elapsed_ns {
    lc.busy_ns.fetch_add(ns, Ordering::Relaxed);
  }
  if lc.events.contains(SpanEvents::EXIT) {
    lc.emit("exit", None);
  }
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
  let mut x = (*SEED).wrapping_add(COUNTER.fetch_add(1, Ordering::Relaxed).wrapping_mul(0x9E37_79B9_7F4A_7C15)).wrapping_add(0x9E37_79B9_7F4A_7C15);
  x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
  x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
  (x ^ (x >> 31)).max(1)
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
    let trimmed = header.trim_matches([' ', '\t']);
    let bytes = trimmed.as_bytes();
    if bytes.len() < 55 || bytes[2] != b'-' || bytes[35] != b'-' || bytes[52] != b'-' || bytes[..55].iter().any(|b| !b.is_ascii() || b.is_ascii_uppercase()) {
      return None;
    }
    let [version] = decode_hex_array::<1>(&trimmed[..2]).ok()?;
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
    let trace_id = decode_hex_array::<16>(&trimmed[3..35]).ok()?;
    let span_id = decode_hex_array::<8>(&trimmed[36..52]).ok()?;
    let [trace_flags] = decode_hex_array::<1>(&trimmed[53..55]).ok()?;
    let ctx = Self { trace_id, span_id, trace_flags };
    ctx.is_valid().then_some(ctx)
  }

  pub fn to_traceparent(&self) -> Option<String> {
    self.is_valid().then(|| format!("00-{}-{}-{}", encode_hex_lower(&self.trace_id), encode_hex_lower(&self.span_id), encode_hex_lower(&[self.trace_flags])))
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
  #[inline]
  pub(crate) const fn approx_bytes(&self) -> usize {
    self.approx_bytes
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
#[derive(Clone, PartialEq)]
pub struct SpanFields {
  node: Option<SpanFieldsArc>,
}
impl SpanFields {
  pub fn is_empty(&self) -> bool {
    self.node.is_none()
  }

  pub fn len(&self) -> usize {
    self.node.as_deref().map_or(0, |n| n.single_entries().map_or_else(|| n.iter().count(), |e| e.len()))
  }

  pub fn iter(&self) -> SpanFieldsIter<'_> {
    self.node.as_deref().map_or(SpanFieldsIter::from_layers([&[]; MAX_SPAN_CHAIN_DEPTH], 0), SpanFieldNode::iter)
  }

  pub fn get(&self, key: &str) -> Option<&LogValue> {
    self.node.as_deref().and_then(|n| n.get(key))
  }
}
impl fmt::Debug for SpanFields {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_map().entries(self.iter()).finish()
  }
}
impl<'a> IntoIterator for &'a SpanFields {
  type Item = (&'a str, &'a LogValue);
  type IntoIter = SpanFieldsIter<'a>;

  fn into_iter(self) -> Self::IntoIter {
    self.iter()
  }
}
pub type SpanFieldsIter<'a> = MergedLayersIter<'a, MAX_SPAN_CHAIN_DEPTH>;
struct DynamicEntries {
  entries: Vec<(String, LogValue)>,
  approx_bytes: usize,
}
struct DynamicSpanFields {
  state: Mutex<DynamicEntries>,
  dirty: AtomicBool,
  snapshot: ArcSwapOption<SpanFieldNode>,
}
impl DynamicSpanFields {
  fn new() -> Self {
    Self { state: Mutex::new(DynamicEntries { entries: Vec::new(), approx_bytes: 0 }), dirty: AtomicBool::new(false), snapshot: ArcSwapOption::empty() }
  }
}
impl fmt::Debug for DynamicSpanFields {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("DynamicSpanFields").field("snapshot", &self.snapshot.load()).field("dirty", &self.dirty.load(Ordering::Relaxed)).finish()
  }
}
#[derive(Debug)]
pub(crate) struct SpanMeta {
  pub(crate) name: Arc<str>,
  pub(crate) names: Arc<[Arc<str>]>,
  pub(crate) fields: Option<SpanFieldsArc>,
  dynamic: OnceLock<DynamicSpanFields>,
}
impl PartialEq for SpanMeta {
  fn eq(&self, other: &Self) -> bool {
    std::ptr::eq(self, other) || (self.name == other.name && self.names == other.names && self.current_fields_arc() == other.current_fields_arc())
  }
}
impl SpanMeta {
  #[inline(always)]
  pub(crate) fn dynamic_fields(&self) -> Option<SpanFieldsArc> {
    let d = self.dynamic.get()?;
    if d.dirty.load(Ordering::Acquire) {
      return self.materialize_dynamic(d);
    }
    d.snapshot.load_full()
  }

  #[cold]
  #[inline(never)]
  fn materialize_dynamic(&self, d: &DynamicSpanFields) -> Option<SpanFieldsArc> {
    let state = lock(&d.state);
    if !d.dirty.load(Ordering::Acquire) {
      return d.snapshot.load_full();
    }
    if state.entries.is_empty() {
      d.dirty.store(false, Ordering::Release);
      return None;
    }
    let (parent, base_total, base_bytes, depth) = match self.fields.as_deref() {
      Some(leaf) if usize::from(leaf.depth) >= MAX_SPAN_CHAIN_DEPTH => {
        let (gp_total, gp_bytes) = leaf.parent.as_deref().map_or((0, 0), |gp| (gp.total_entries, gp.approx_bytes));
        (leaf.parent.clone(), gp_total, gp_bytes, leaf.depth)
      }
      Some(p) => (self.fields.clone(), p.total_entries, p.approx_bytes, p.depth + 1),
      None => (None, 0, 0, 1),
    };
    let boxed = state.entries.clone().into_boxed_slice();
    let approx_bytes = base_bytes.saturating_add(state.approx_bytes);
    let node = Arc::new(SpanFieldNode { parent, total_entries: base_total + boxed.len(), entries: boxed, depth, approx_bytes });
    d.snapshot.store(Some(Arc::clone(&node)));
    d.dirty.store(false, Ordering::Release);
    Some(node)
  }

  fn current_fields_arc(&self) -> Option<SpanFieldsArc> {
    self.dynamic_fields().or_else(|| self.fields.clone())
  }

  #[cold]
  #[inline(never)]
  fn record_fields<K: Into<String>>(&self, fields: impl IntoIterator<Item = (K, LogValue)>) {
    let mut iter = fields.into_iter().peekable();
    if iter.peek().is_none() {
      return;
    }
    let dyn_fields = self.dynamic.get_or_init(DynamicSpanFields::new);
    let mut state = lock(&dyn_fields.state);
    let (parent_depth, parent_total, parent_bytes) = self.fields.as_deref().map_or((0, 0, 0), |p| (usize::from(p.depth), p.total_entries, p.approx_bytes));
    let (base_total, base_bytes) = if parent_depth >= MAX_SPAN_CHAIN_DEPTH {
      let Some(leaf) = self.fields.as_deref() else {
        return;
      };
      if state.entries.is_empty() && !leaf.entries.is_empty() {
        state.entries.extend(leaf.entries.iter().cloned());
        state.approx_bytes = approx_entries_bytes(&state.entries);
      }
      leaf.parent.as_deref().map_or((0, 0), |gp| (gp.total_entries, gp.approx_bytes))
    } else {
      (parent_total, parent_bytes)
    };
    let mut rem_bytes = MAX_LOG_TOTAL_BYTES.saturating_sub(base_bytes).saturating_sub(state.approx_bytes);
    let max_entries = MAX_SPAN_FIELDS.saturating_sub(base_total);
    let DynamicEntries { entries, approx_bytes } = &mut *state;
    let changed = clamp_entries_into_sorted(entries, iter, max_entries, &mut rem_bytes, approx_bytes);
    if changed && !entries.is_empty() {
      dyn_fields.dirty.store(true, Ordering::Release);
    }
  }
}
fn build_span_fields<K: Into<String>>(parent: Option<&SpanFieldsArc>, extra: impl IntoIterator<Item = (K, LogValue)>) -> Option<SpanFieldsArc> {
  let (parent_depth, parent_total, parent_bytes) = parent.map_or((0, 0, 0), |p| (usize::from(p.depth), p.total_entries, p.approx_bytes));
  let mut rem_bytes = MAX_LOG_TOTAL_BYTES.saturating_sub(parent_bytes);
  if parent_depth >= MAX_SPAN_CHAIN_DEPTH || parent_total >= MAX_SPAN_FIELDS || rem_bytes == 0 {
    return parent.cloned();
  }
  let mut items = Vec::new();
  clamp_entries_into(&mut items, extra, MAX_SPAN_FIELDS - parent_total, &mut rem_bytes);
  if items.is_empty() {
    return parent.cloned();
  }
  items.sort_unstable_by(|a, b| a.0.cmp(&b.0));
  let entries = items.into_boxed_slice();
  let approx_bytes = parent_bytes.saturating_add(approx_entries_bytes(&entries));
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
    self.context == other.context && self.meta == other.meta
  }
}
macro_rules! span_getters {
  (const: $($fn_name:ident -> $ty:ty : $($path:ident).+),* $(,)?) => {
    $(pub const fn $fn_name(&self) -> $ty { self.$($path).+ })*
  };
  ($($fn_name:ident -> $ty:ty : |$s:ident| $body:expr),* $(,)?) => {
    $(pub fn $fn_name(&self) -> $ty { let $s = self; $body })*
  };
}
impl Span {
  fn with_meta(context: SpanContext, parent_names: Option<&Arc<[Arc<str>]>>, name: impl Into<Arc<str>>, fields: Option<SpanFieldsArc>) -> Self {
    let arc = name.into();
    let name = if arc.len() <= MAX_SPAN_NAME_BYTES { arc } else { Arc::from(&arc[..arc.floor_char_boundary(MAX_SPAN_NAME_BYTES)]) };
    let names = match parent_names {
      Some(p) if p.len() >= MAX_SPAN_CHAIN_DEPTH => Arc::clone(p),
      Some(p) => p.iter().cloned().chain(std::iter::once(Arc::clone(&name))).collect(),
      None => Arc::from([Arc::clone(&name)]),
    };
    Self { context, meta: Some(Arc::new(SpanMeta { name, names, fields, dynamic: OnceLock::new() })), lifecycle: None }
  }
  fn with_current_fields<R>(&self, f: impl FnOnce(&SpanFieldsArc) -> R) -> Option<R> {
    let meta = self.meta.as_deref()?;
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
    let lc = Arc::new(SpanLifecycle { logger: logger.clone(), context: self.context, meta: self.meta.clone(), events, created_at: MonotonicTime::now(), busy_ns: AtomicU64::new(0) });
    if events.contains(SpanEvents::NEW) {
      lc.emit("new", None);
    }
    self.lifecycle = Some(lc);
    self
  }
  pub fn from_traceparent(header: &str) -> Option<Self> {
    Some(Self::from_context(SpanContext::from_traceparent(header)?.child()))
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
    Self::with_meta(SpanContext::generate(), None, name, build_span_fields(None, fields))
  }
  pub fn from_context_named<K: Into<String>>(context: SpanContext, name: impl Into<Arc<str>>, fields: impl IntoIterator<Item = (K, LogValue)>) -> Self {
    Self::with_meta(context, None, name, build_span_fields(None, fields))
  }
  pub fn current_or_root_named_with_fields<K: Into<String>>(name: impl Into<Arc<str>>, fields: impl IntoIterator<Item = (K, LogValue)>) -> Self {
    if let Some(s) = Self::current() { s.child_named_with_fields(name, fields) } else { Self::named_with_fields(name, fields) }
  }
  pub fn child_named_with_fields<K: Into<String>>(&self, name: impl Into<Arc<str>>, fields: impl IntoIterator<Item = (K, LogValue)>) -> Self {
    let parent_meta = self.context.is_valid().then_some(self.meta.as_deref()).flatten();
    let parent_fields = parent_meta.and_then(SpanMeta::current_fields_arc);
    Self::with_meta(self.context.child(), parent_meta.map(|m| &m.names), name, build_span_fields(parent_fields.as_ref(), fields))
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
    if let Some(meta) = self.meta.as_deref() {
      meta.record_fields(fields);
    }
    self
  }
  pub fn field(&self, key: &str) -> Option<LogValue> {
    self.meta.as_deref().and_then(SpanMeta::current_fields_arc).and_then(|n| n.get(key).cloned())
  }
  pub fn child(&self) -> Self {
    let meta = self
      .context
      .is_valid()
      .then(|| self.meta.as_deref().map(|m| Arc::new(SpanMeta { name: Arc::clone(&m.name), names: Arc::clone(&m.names), fields: m.current_fields_arc(), dynamic: OnceLock::new() })))
      .flatten();
    Self { context: self.context.child(), meta, lifecycle: None }
  }
  span_getters!(
    const:
      context -> SpanContext: context,
      trace_id -> [u8; 16]: context.trace_id,
      span_id -> [u8; 8]: context.span_id,
      trace_flags -> u8: context.trace_flags,
  );
  span_getters!(
    to_traceparent -> Option<String>: |s| s.context.to_traceparent(),
    name -> Option<&str>: |s| s.meta.as_deref().map(|m| m.name.as_ref()),
    span_names -> &[Arc<str>]: |s| s.meta.as_deref().map_or(&[], |m| &m.names),
    fields -> SpanFields: |s| SpanFields { node: s.meta.as_deref().and_then(SpanMeta::current_fields_arc) },
    fields_strong_count -> usize: |s| s.with_current_fields(Arc::strong_count).unwrap_or(0),
  );

  pub fn fields_chain_depth(&self) -> usize {
    self.with_current_fields(|n| usize::from(n.depth)).unwrap_or(0)
  }
  #[inline(always)]
  pub fn enter(&self) -> SpanGuard {
    if !self.context.is_valid() {
      return SpanGuard { prev: SpanContext::EMPTY, prev_meta: None, prev_state: 0, cur_state: 0, lifecycle: None, entered_at: None, _not_send_sync: PhantomData };
    }
    let cur_state = 1 + u8::from(self.meta.is_some());
    let (prev, prev_state) = CURRENT_SPAN.try_with(|s| (s.ctx.replace(self.context), s.state.replace(cur_state))).unwrap_or((SpanContext::EMPTY, 0));
    let prev_meta = if ((cur_state | prev_state) & 2) != 0 { CURRENT_SPAN_META.try_with(|m| m.replace(self.meta.clone())).ok().flatten() } else { None };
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
  inner: F,
  span: Span,
}
impl<F> Instrumented<F> {
  #[inline]
  pub fn new(inner: F, span: Span) -> Self {
    Self { inner, span }
  }

  pub fn span(&self) -> Span {
    self.span.clone()
  }

  pub fn inner(&self) -> &F {
    &self.inner
  }

  pub fn into_inner(self) -> F {
    self.inner
  }
}
impl<F: Future + Unpin> Future for Instrumented<F> {
  type Output = F::Output;
  #[inline]
  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    let this = &mut *self;
    let _guard = this.span.enter();
    Pin::new(&mut this.inner).poll(cx)
  }
}
pub trait Instrument: Future + Sized {
  fn instrument(self, span: Span) -> impl Future<Output = Self::Output>;
}
impl<F: Future> Instrument for F {
  #[inline]
  async fn instrument(self, span: Span) -> Self::Output {
    let mut fut = std::pin::pin!(self);
    std::future::poll_fn(|cx| {
      let _guard = span.enter();
      fut.as_mut().poll(cx)
    })
    .await
  }
}
