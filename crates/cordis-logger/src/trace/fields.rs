use std::fmt;
use std::sync::{
  Arc, Mutex, OnceLock,
  atomic::{AtomicBool, Ordering},
};

use arc_swap::ArcSwapOption;
use cordis_core::lock::lock;

use super::{MAX_SPAN_CHAIN_DEPTH, MAX_SPAN_FIELDS, TraceState};
use crate::message::{LogValue, MAX_LOG_TOTAL_BYTES, MergedLayersIter, approx_entries_bytes, clamp_entries_into_sorted};
#[cfg(not(target_arch = "wasm32"))]
use crate::message::{MAX_TLS_POOL_BINDING_BYTES, MAX_TLS_POOL_BINDING_ENTRIES};

pub(crate) type SpanFieldsArc = Arc<SpanFieldNode>;

#[derive(Debug)]
pub(crate) struct SpanFieldNode {
  parent: Option<SpanFieldsArc>,
  entries: Box<[(String, LogValue)]>,
  pub(super) depth: u8,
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
  pub(super) node: Option<SpanFieldsArc>,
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
pub(super) struct DynamicSpanFields {
  state: Mutex<DynamicEntries>,
  pub(super) dirty: AtomicBool,
  pub(super) snapshot: ArcSwapOption<SpanFieldNode>,
  pub(super) tracestate_overridden: AtomicBool,
  pub(super) tracestate: ArcSwapOption<TraceState>,
}
impl DynamicSpanFields {
  pub(super) fn new() -> Arc<Self> {
    Arc::new(Self {
      state: Mutex::new(DynamicEntries { entries: Vec::with_capacity(4), approx_bytes: 0 }),
      dirty: AtomicBool::new(false),
      snapshot: ArcSwapOption::empty(),
      tracestate_overridden: AtomicBool::new(false),
      tracestate: ArcSwapOption::empty(),
    })
  }

  #[inline]
  pub(super) fn set_tracestate(&self, ts: Option<Arc<TraceState>>) {
    self.tracestate.store(ts);
    self.tracestate_overridden.store(true, Ordering::Release);
  }
}
impl fmt::Debug for DynamicSpanFields {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("DynamicSpanFields")
      .field("snapshot", &self.snapshot.load())
      .field("dirty", &self.dirty.load(Ordering::Relaxed))
      .field("tracestate_overridden", &self.tracestate_overridden.load(Ordering::Relaxed))
      .field("tracestate", &self.tracestate.load())
      .finish()
  }
}

#[derive(Debug)]
pub(crate) struct SpanMeta {
  pub(crate) name: Option<Arc<str>>,
  pub(crate) names: Arc<[Arc<str>]>,
  pub(crate) fields: Option<SpanFieldsArc>,
  pub(crate) tracestate: Option<Arc<TraceState>>,
  pub(super) dynamic: OnceLock<Arc<DynamicSpanFields>>,
}
impl PartialEq for SpanMeta {
  fn eq(&self, other: &Self) -> bool {
    std::ptr::eq(self, other)
      || (self.name == other.name && self.names == other.names && self.current_tracestate() == other.current_tracestate() && self.current_fields_arc() == other.current_fields_arc())
  }
}
impl SpanMeta {
  #[inline(always)]
  pub(crate) fn current_tracestate(&self) -> Option<Arc<TraceState>> {
    if let Some(d) = self.dynamic.get()
      && d.tracestate_overridden.load(Ordering::Acquire)
    {
      return d.tracestate.load_full();
    }
    self.tracestate.clone()
  }

  #[cfg(not(target_arch = "wasm32"))]
  #[inline(always)]
  pub(crate) fn assign_tracestate(&self, slot: &mut Option<Arc<TraceState>>) {
    if let Some(d) = self.dynamic.get()
      && d.tracestate_overridden.load(Ordering::Acquire)
    {
      let guard = d.tracestate.load();
      crate::message::assign_arc(slot, guard.as_ref());
      return;
    }
    crate::message::assign_arc(slot, self.tracestate.as_ref());
  }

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
  pub(super) fn materialize_dynamic(&self, d: &DynamicSpanFields) -> Option<SpanFieldsArc> {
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

  pub(super) fn current_fields_arc(&self) -> Option<SpanFieldsArc> {
    self.dynamic_fields().or_else(|| self.fields.clone())
  }

  pub(super) fn record_fields<K: Into<String>>(&self, fields: impl IntoIterator<Item = (K, LogValue)>) {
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
    let changed = clamp_entries_into_sorted(entries, iter, max_entries, &mut rem_bytes, Some(approx_bytes));
    if changed && !entries.is_empty() {
      dyn_fields.dirty.store(true, Ordering::Release);
    }
  }
}

pub(super) fn build_span_fields<K: Into<String>>(parent: Option<&SpanFieldsArc>, extra: impl IntoIterator<Item = (K, LogValue)>) -> Option<SpanFieldsArc> {
  let (parent_depth, parent_total, parent_bytes) = parent.map_or((0, 0, 0), |p| (usize::from(p.depth), p.total_entries, p.approx_bytes));
  let mut rem_bytes = MAX_LOG_TOTAL_BYTES.saturating_sub(parent_bytes);
  if parent_depth >= MAX_SPAN_CHAIN_DEPTH || parent_total >= MAX_SPAN_FIELDS || rem_bytes == 0 {
    return parent.cloned();
  }
  let mut items = Vec::new();
  clamp_entries_into_sorted(&mut items, extra, MAX_SPAN_FIELDS - parent_total, &mut rem_bytes, None);
  if items.is_empty() {
    return parent.cloned();
  }
  let entries = items.into_boxed_slice();
  let approx_bytes = parent_bytes.saturating_add(approx_entries_bytes(&entries));
  Some(Arc::new(SpanFieldNode { parent: parent.cloned(), total_entries: parent_total + entries.len(), entries, depth: (parent_depth + 1) as u8, approx_bytes }))
}
