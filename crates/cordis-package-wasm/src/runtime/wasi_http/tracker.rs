use super::resources::{CapturedOutgoingResponse, CapturedResponseError};
use crate::runtime::store::HostHeapBudget;
use cordis_core::lock::lock;
use cordis_integrity::fxhash::{FxHashMap, FxHashSet};
use std::sync::{
  Arc, Mutex, Weak,
  atomic::{AtomicUsize, Ordering},
};
use tokio::sync::OwnedSemaphorePermit;
use wasmtime::component::Resource;
use wasmtime_wasi::{
  ResourceTable,
  p2::{DynInputStream, DynOutputStream, DynPollable},
};

fn delete_typed_resource<T: Send + 'static>(table: &mut ResourceTable, rep: u32) -> bool {
  matches!(table.delete(Resource::<T>::new_own(rep)), Err(wasmtime_wasi::ResourceTableError::HasChildren))
}

fn collect_child_pollables<T: Send + 'static>(table: &ResourceTable, parent_rep: u32, out: &mut FxHashSet<usize>) {
  if let Ok(children) = table.iter_children(&Resource::<T>::new_borrow(parent_rep)) {
    for child in children {
      if let Some(p) = child.downcast_ref::<DynPollable>() {
        out.insert(std::ptr::from_ref(p) as usize);
      }
    }
  }
}

fn parent_has_exact_child<T: Send + 'static>(table: &ResourceTable, parent_rep: u32, pollable_rep: u32) -> bool {
  let Ok(target) = table.get(&Resource::<DynPollable>::new_borrow(pollable_rep)) else {
    return false;
  };
  table.iter_children(&Resource::<T>::new_borrow(parent_rep)).is_ok_and(|mut children| children.any(|child| child.downcast_ref::<DynPollable>().is_some_and(|p| std::ptr::eq(p, target))))
}

struct TrackedChildPollable {
  pollable_rep: u32,
  parent_rep: u32,
  has_exact_child: fn(&ResourceTable, u32, u32) -> bool,
}

struct TrackedStream {
  rep: u32,
  alive: Weak<()>,
  is_output: bool,
}

struct TrackedTypedResource {
  rep: u32,
  delete: fn(&mut ResourceTable, u32) -> bool,
}

struct TaskEntry {
  handle: Option<tokio::task::AbortHandle>,
  permit: Arc<Mutex<Option<OwnedSemaphorePermit>>>,
}

struct TaskSlab {
  entries: FxHashMap<usize, TaskEntry>,
  next_id: usize,
  active: Arc<AtomicUsize>,
}

pub(super) struct TaskSlotGuard {
  slab: Arc<Mutex<TaskSlab>>,
  slot_idx: Option<usize>,
}

pub(in super::super) struct WasiHttpTaskTracker {
  task_slab: Option<(Arc<Mutex<TaskSlab>>, Arc<AtomicUsize>)>,
  child_pollables: FxHashMap<u32, TrackedChildPollable>,
  parent_children: FxHashMap<u32, Vec<u32>>,
  streams: FxHashMap<u32, TrackedStream>,
  resources: FxHashMap<u32, TrackedTypedResource>,
  heap_budget: HostHeapBudget,
  pub(super) buffered_response: Option<Result<CapturedOutgoingResponse, CapturedResponseError>>,
  peak_tracked: usize,
  pub(super) streaming_response: bool,
  pub(super) chain_depth: u8,
}

impl TrackedChildPollable {
  fn delete_from(&self, table: &mut ResourceTable) {
    if (self.has_exact_child)(table, self.parent_rep, self.pollable_rep) {
      let _ = delete_typed_resource::<DynPollable>(table, self.pollable_rep);
    }
  }
}

impl TrackedStream {
  fn delete_from(&self, table: &mut ResourceTable) -> bool {
    if self.alive.strong_count() == 0 {
      return false;
    }
    if self.is_output { delete_typed_resource::<DynOutputStream>(table, self.rep) } else { delete_typed_resource::<DynInputStream>(table, self.rep) }
  }
  fn collect_child_pollables(&self, table: &ResourceTable, out: &mut FxHashSet<usize>) {
    if self.alive.strong_count() == 0 {
      return;
    }
    if self.is_output { collect_child_pollables::<DynOutputStream>(table, self.rep, out) } else { collect_child_pollables::<DynInputStream>(table, self.rep, out) }
  }
}

impl TaskSlab {
  fn new(active: Arc<AtomicUsize>) -> Self {
    Self { entries: FxHashMap::default(), next_id: 0, active }
  }
  fn reserve(&mut self, permit: Arc<Mutex<Option<OwnedSemaphorePermit>>>) -> usize {
    let id = self.next_id;
    self.next_id = self.next_id.wrapping_add(1);
    self.entries.insert(id, TaskEntry { handle: None, permit });
    self.active.fetch_add(1, Ordering::Release);
    id
  }
  fn set_handle(&mut self, id: usize, handle: tokio::task::AbortHandle) {
    if let Some(entry) = self.entries.get_mut(&id) {
      entry.handle = Some(handle);
    }
  }
  fn release(&mut self, id: usize) {
    if self.entries.remove(&id).is_some() {
      let _ = self.active.try_update(Ordering::AcqRel, Ordering::Acquire, |cur| Some(cur.saturating_sub(1)));
    }
  }
  fn abort_all(&mut self) {
    for (_, entry) in self.entries.drain() {
      if let Some(handle) = entry.handle {
        handle.abort();
      }
      let _ = lock(&entry.permit).take();
    }
    self.active.store(0, Ordering::Release);
  }
}

impl Drop for TaskSlotGuard {
  fn drop(&mut self) {
    if let Some(idx) = self.slot_idx.take() {
      lock(&self.slab).release(idx);
    }
  }
}

impl WasiHttpTaskTracker {
  pub(in super::super) fn new(heap_budget: HostHeapBudget) -> Self {
    Self {
      task_slab: None,
      child_pollables: FxHashMap::default(),
      parent_children: FxHashMap::default(),
      streams: FxHashMap::default(),
      resources: FxHashMap::default(),
      heap_budget,
      buffered_response: None,
      peak_tracked: 0,
      streaming_response: false,
      chain_depth: 0,
    }
  }
  #[inline]
  pub(super) fn budget(&self) -> &HostHeapBudget {
    &self.heap_budget
  }
  #[inline]
  fn has_active_tasks(&self) -> bool {
    self.task_slab.as_ref().is_some_and(|(_, active)| active.load(Ordering::Acquire) > 0)
  }
  #[inline]
  pub(in super::super) fn is_active(&self) -> bool {
    self.streaming_response || self.buffered_response.is_some() || !self.child_pollables.is_empty() || !self.streams.is_empty() || !self.resources.is_empty() || self.has_active_tasks()
  }
  #[inline]
  pub(super) fn is_streaming_response(&self) -> bool {
    self.streaming_response
  }
  pub(in super::super) fn peak_tracked(&self) -> usize {
    self.peak_tracked
  }
  #[inline]
  pub(in super::super) fn take_buffered_response(&mut self) -> Option<Result<CapturedOutgoingResponse, CapturedResponseError>> {
    self.buffered_response.take()
  }
  #[inline]
  fn record_peak(&mut self) {
    self.peak_tracked = self.peak_tracked.max(self.resources.len() + self.streams.len() + self.child_pollables.len())
  }
  pub(super) fn reserve_task_slot(&mut self, permit: Arc<Mutex<Option<OwnedSemaphorePermit>>>) -> (usize, TaskSlotGuard) {
    let (slab, _) = self.task_slab.get_or_insert_with(|| {
      let active = Arc::new(AtomicUsize::new(0));
      (Arc::new(Mutex::new(TaskSlab::new(Arc::clone(&active)))), active)
    });
    let idx = lock(slab).reserve(permit);
    (idx, TaskSlotGuard { slab: Arc::clone(slab), slot_idx: Some(idx) })
  }
  pub(super) fn bind_task_handle(&self, idx: usize, handle: tokio::task::AbortHandle) {
    if let Some((slab, _)) = &self.task_slab {
      lock(slab).set_handle(idx, handle);
    }
  }
  #[inline]
  pub(super) fn untrack_resource(&mut self, rep: u32) {
    self.remove_rep_from_maps(rep);
    if !self.parent_children.is_empty() {
      self.parent_children.remove(&rep);
    }
  }
  pub(in super::super) fn abort_all(&mut self) {
    if let Some((slab, active)) = &self.task_slab
      && active.load(Ordering::Acquire) > 0
    {
      lock(slab).abort_all();
    }
  }
  fn remove_rep_from_maps(&mut self, rep: u32) {
    if !self.child_pollables.is_empty() {
      self.child_pollables.remove(&rep);
    }
    if !self.streams.is_empty() {
      self.streams.remove(&rep);
    }
    if !self.resources.is_empty() {
      self.resources.remove(&rep);
    }
  }
  pub(super) fn track_stream(&mut self, rep: u32, token: &Arc<()>, is_output: bool) {
    self.remove_rep_from_maps(rep);
    self.streams.insert(rep, TrackedStream { rep, alive: Arc::downgrade(token), is_output });
    self.record_peak();
  }
  /// Aborts all in-flight outbound HTTP tasks and deletes only transient per-call
  /// `wasi:http` resources from `table` in topological order (child pollables -> streams -> parents),
  /// preserving persistent WASI stdio and preopen handles.
  pub(in super::super) fn reset(&mut self, table: &mut ResourceTable) {
    (self.streaming_response, self.buffered_response) = (false, None);
    let has_tasks = self.has_active_tasks();
    if !has_tasks && self.child_pollables.is_empty() && self.streams.is_empty() && self.resources.is_empty() {
      return;
    }
    if has_tasks {
      self.abort_all();
    }
    self.parent_children.clear();
    self.child_pollables.drain().for_each(|(_, e)| e.delete_from(table));
    let deferred: Vec<_> = self.streams.drain().filter_map(|(_, e)| e.delete_from(table).then_some(e)).collect();
    if !deferred.is_empty() {
      let mut child_ptrs = FxHashSet::default();
      deferred.iter().for_each(|e| e.collect_child_pollables(table, &mut child_ptrs));
      if !child_ptrs.is_empty() {
        let reps: Vec<u32> = table.iter_mut().filter_map(|(r, e)| child_ptrs.contains(&(std::ptr::from_ref(e.downcast_ref::<DynPollable>()?) as usize)).then_some(r)).collect();
        reps.into_iter().for_each(|r| {
          let _ = delete_typed_resource::<DynPollable>(table, r);
        });
      }
      deferred.into_iter().for_each(|e| {
        let _ = e.delete_from(table);
      });
    }
    self.resources.drain().for_each(|(_, e)| {
      let _ = (e.delete)(table, e.rep);
    });
  }
  pub(super) fn push_resource<T: Send + 'static>(&mut self, table: &mut ResourceTable, val: T) -> Result<Resource<T>, wasmtime_wasi::ResourceTableError> {
    let res = table.push(val)?;
    self.remove_rep_from_maps(res.rep());
    self.resources.insert(res.rep(), TrackedTypedResource { rep: res.rep(), delete: delete_typed_resource::<T> });
    self.record_peak();
    Ok(res)
  }
  pub(super) fn track_child_pollable<P: Send + 'static>(&mut self, pollable_rep: u32, parent_rep: u32) {
    self.remove_rep_from_maps(pollable_rep);
    self.child_pollables.insert(pollable_rep, TrackedChildPollable { pollable_rep, parent_rep, has_exact_child: parent_has_exact_child::<P> });
    self.parent_children.entry(parent_rep).or_default().push(pollable_rep);
    self.record_peak();
  }
}

impl Drop for WasiHttpTaskTracker {
  fn drop(&mut self) {
    self.abort_all()
  }
}
