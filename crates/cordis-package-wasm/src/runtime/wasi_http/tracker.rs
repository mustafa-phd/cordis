use super::{
  HOST_HEAP_BUDGET_ERR,
  resources::{CapturedOutgoingResponse, CapturedResponseError},
};
use crate::runtime::store::{HostHeapBudget, HostHeapReservation};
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

const WASI_HTTP_HANDLE_META_BYTES: usize = 64;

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

enum TrackedHandle {
  Resource { delete: fn(&mut ResourceTable, u32) -> bool },
  Stream { alive: Weak<()>, is_output: bool },
  ChildPollable { parent_rep: u32, has_exact_child: fn(&ResourceTable, u32, u32) -> bool },
}

fn delete_stream(table: &mut ResourceTable, rep: u32, alive: &Weak<()>, is_output: bool) -> bool {
  if alive.strong_count() == 0 {
    return false;
  }
  if is_output { delete_typed_resource::<DynOutputStream>(table, rep) } else { delete_typed_resource::<DynInputStream>(table, rep) }
}

fn collect_stream_child_pollables(table: &ResourceTable, rep: u32, alive: &Weak<()>, is_output: bool, out: &mut FxHashSet<usize>) {
  if alive.strong_count() == 0 {
    return;
  }
  if is_output { collect_child_pollables::<DynOutputStream>(table, rep, out) } else { collect_child_pollables::<DynInputStream>(table, rep, out) }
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
  handles: FxHashMap<u32, TrackedHandle>,
  handle_meta: HostHeapReservation,
  heap_budget: HostHeapBudget,
  max_resources: usize,
  pub(super) buffered_response: Option<Result<CapturedOutgoingResponse, CapturedResponseError>>,
  pub(super) streaming_response: bool,
  pub(super) chain_depth: u8,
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
  pub(in super::super) fn new(heap_budget: HostHeapBudget, max_resources: usize) -> Self {
    let handle_meta = heap_budget.empty_reservation();
    Self { task_slab: None, handles: FxHashMap::default(), handle_meta, heap_budget, max_resources: max_resources.max(1), buffered_response: None, streaming_response: false, chain_depth: 0 }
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
    self.streaming_response || self.buffered_response.is_some() || !self.handles.is_empty() || self.has_active_tasks()
  }
  #[inline]
  pub(super) fn is_streaming_response(&self) -> bool {
    self.streaming_response
  }
  #[inline]
  pub(in super::super) fn take_buffered_response(&mut self) -> Option<Result<CapturedOutgoingResponse, CapturedResponseError>> {
    self.buffered_response.take()
  }
  fn prune_stale_handles(&mut self, table: &ResourceTable) {
    let before = self.handles.len();
    self.handles.retain(|&rep, handle| match handle {
      TrackedHandle::Resource { .. } => true,
      TrackedHandle::Stream { alive, .. } => alive.strong_count() > 0,
      TrackedHandle::ChildPollable { parent_rep, has_exact_child } => has_exact_child(table, *parent_rep, rep),
    });
    let pruned = before - self.handles.len();
    if pruned > 0 {
      self.handle_meta.shrink(pruned * WASI_HTTP_HANDLE_META_BYTES);
    }
  }
  fn reserve_handle_slot(&mut self, table: &ResourceTable) -> wasmtime::Result<()> {
    if self.handles.len() < self.max_resources && self.handle_meta.try_grow(WASI_HTTP_HANDLE_META_BYTES) {
      return Ok(());
    }
    self.prune_stale_handles(table);
    if self.handles.len() >= self.max_resources {
      return Err(wasmtime::Error::msg(format!("WASI HTTP resource limit exceeded (max {})", self.max_resources)));
    }
    if !self.handle_meta.try_grow(WASI_HTTP_HANDLE_META_BYTES) {
      return Err(wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR));
    }
    Ok(())
  }
  fn insert_existing_rep(&mut self, table: &ResourceTable, rep: u32, handle: TrackedHandle) -> wasmtime::Result<()> {
    if self.handles.len() < self.max_resources && self.handle_meta.try_grow(WASI_HTTP_HANDLE_META_BYTES) {
      if self.handles.insert(rep, handle).is_some() {
        self.handle_meta.shrink(WASI_HTTP_HANDLE_META_BYTES);
      }
      return Ok(());
    }
    if let Some(slot) = self.handles.get_mut(&rep) {
      *slot = handle;
      return Ok(());
    }
    self.reserve_handle_slot(table)?;
    if self.handles.insert(rep, handle).is_some() {
      self.handle_meta.shrink(WASI_HTTP_HANDLE_META_BYTES);
    }
    Ok(())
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
    if self.handles.remove(&rep).is_some() {
      self.handle_meta.shrink(WASI_HTTP_HANDLE_META_BYTES);
    }
  }
  fn abort_all(&self) {
    if let Some((slab, active)) = &self.task_slab
      && active.load(Ordering::Acquire) > 0
    {
      lock(slab).abort_all();
    }
  }
  pub(super) fn track_stream(&mut self, table: &mut ResourceTable, rep: u32, token: &Arc<()>, is_output: bool) -> wasmtime::Result<()> {
    let handle = TrackedHandle::Stream { alive: Arc::downgrade(token), is_output };
    if let Err(e) = self.insert_existing_rep(table, rep, handle) {
      if is_output {
        let _ = delete_typed_resource::<DynOutputStream>(table, rep);
      } else {
        let _ = delete_typed_resource::<DynInputStream>(table, rep);
      }
      return Err(e);
    }
    Ok(())
  }
  /// Aborts all in-flight outbound HTTP tasks and deletes only transient per-call
  /// `wasi:http` resources from `table` in topological order (child pollables -> streams -> parents),
  /// preserving persistent WASI stdio and preopen handles.
  pub(in super::super) fn reset(&mut self, table: &mut ResourceTable) {
    (self.streaming_response, self.buffered_response) = (false, None);
    let has_tasks = self.has_active_tasks();
    if !has_tasks && self.handles.is_empty() {
      return;
    }
    if has_tasks {
      self.abort_all();
    }
    let mut streams = Vec::new();
    let mut resources = Vec::new();
    for (rep, handle) in self.handles.drain() {
      match handle {
        TrackedHandle::ChildPollable { parent_rep, has_exact_child } => {
          if has_exact_child(table, parent_rep, rep) {
            let _ = delete_typed_resource::<DynPollable>(table, rep);
          }
        }
        TrackedHandle::Stream { alive, is_output } => streams.push((rep, alive, is_output)),
        TrackedHandle::Resource { delete } => resources.push((rep, delete)),
      }
    }
    self.handle_meta.release_all();
    if !streams.is_empty() {
      let deferred: Vec<_> = streams.into_iter().filter(|(rep, alive, is_output)| delete_stream(table, *rep, alive, *is_output)).collect();
      if !deferred.is_empty() {
        let mut child_ptrs = FxHashSet::default();
        for (rep, alive, is_output) in &deferred {
          collect_stream_child_pollables(table, *rep, alive, *is_output, &mut child_ptrs);
        }
        if !child_ptrs.is_empty() {
          let reps: Vec<u32> = table.iter_mut().filter_map(|(r, e)| child_ptrs.contains(&(std::ptr::from_ref(e.downcast_ref::<DynPollable>()?) as usize)).then_some(r)).collect();
          for r in reps {
            let _ = delete_typed_resource::<DynPollable>(table, r);
          }
        }
        for (rep, alive, is_output) in deferred {
          let _ = delete_stream(table, rep, &alive, is_output);
        }
      }
    }
    for (rep, delete) in resources {
      let _ = delete(table, rep);
    }
  }
  pub(super) fn push_resource<T: Send + 'static>(&mut self, table: &mut ResourceTable, val: T) -> wasmtime::Result<Resource<T>> {
    self.reserve_handle_slot(table)?;
    let res = match table.push(val) {
      Ok(r) => r,
      Err(e) => {
        self.handle_meta.shrink(WASI_HTTP_HANDLE_META_BYTES);
        return Err(e.into());
      }
    };
    if self.handles.insert(res.rep(), TrackedHandle::Resource { delete: delete_typed_resource::<T> }).is_some() {
      self.handle_meta.shrink(WASI_HTTP_HANDLE_META_BYTES);
    }
    Ok(res)
  }
  pub(super) fn track_child_pollable<P: Send + 'static>(&mut self, table: &mut ResourceTable, pollable_rep: u32, parent_rep: u32) -> wasmtime::Result<()> {
    let handle = TrackedHandle::ChildPollable { parent_rep, has_exact_child: parent_has_exact_child::<P> };
    if let Err(e) = self.insert_existing_rep(table, pollable_rep, handle) {
      let _ = delete_typed_resource::<DynPollable>(table, pollable_rep);
      return Err(e);
    }
    Ok(())
  }
}

impl Drop for WasiHttpTaskTracker {
  fn drop(&mut self) {
    self.abort_all()
  }
}
