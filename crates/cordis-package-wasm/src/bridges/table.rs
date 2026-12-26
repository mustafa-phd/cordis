use crate::WasmRpcCallerContext;
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Default)]
pub(super) struct OwnerCounts(HashMap<Option<u64>, usize>);

impl OwnerCounts {
  pub(super) fn count(&self, owner: Option<u64>) -> usize {
    self.0.get(&owner).copied().unwrap_or(0)
  }

  pub(super) fn inc(&mut self, owner: Option<u64>) {
    *self.0.entry(owner).or_insert(0) += 1;
  }

  pub(super) fn dec(&mut self, owner: Option<u64>) {
    if let Some(c) = self.0.get_mut(&owner) {
      if *c <= 1 {
        self.0.remove(&owner);
      } else {
        *c -= 1;
      }
    }
  }
}

pub(super) fn dispose_cleanup(slot: &mut Option<cordis_core::Disposable>) {
  if let Some(d) = slot.take() {
    let _ = d.dispose_sync();
  }
}

pub(super) struct OwnedBridgeEntry<T> {
  pub(super) owner: Option<u64>,
  pub(super) value: T,
  pub(super) disposer: Option<cordis_core::Disposable>,
}

impl<T> OwnedBridgeEntry<T> {
  pub(super) fn into_value_and_detach(mut self) -> T {
    dispose_cleanup(&mut self.disposer);
    self.value
  }

  pub(super) fn into_value_without_detach(mut self) -> T {
    let _ = self.disposer.take();
    self.value
  }
}

pub(super) struct OwnedBridgeTable<T> {
  entries: HashMap<u64, OwnedBridgeEntry<T>>,
  counts: OwnerCounts,
}

impl<T> Default for OwnedBridgeTable<T> {
  fn default() -> Self {
    Self { entries: HashMap::new(), counts: OwnerCounts::default() }
  }
}

impl<T> OwnedBridgeTable<T> {
  #[cfg(any(feature = "bridge-server", feature = "bridge-ssr"))]
  pub(super) fn len(&self) -> usize {
    self.entries.len()
  }

  pub(super) fn count(&self, owner: Option<u64>) -> usize {
    self.counts.count(owner)
  }

  pub(super) fn reserve(&mut self, owner: Option<u64>) {
    self.counts.inc(owner);
  }

  pub(super) fn release_reservation(&mut self, owner: Option<u64>) {
    self.counts.dec(owner);
  }

  pub(super) fn insert_reserved(&mut self, id: u64, owner: Option<u64>, value: T) {
    self.entries.insert(id, OwnedBridgeEntry { owner, value, disposer: None });
  }

  #[cfg(any(feature = "bridge-server", feature = "bridge-timer", feature = "bridge-ssr"))]
  pub(super) fn insert(&mut self, id: u64, owner: Option<u64>, value: T) {
    self.entries.insert(id, OwnedBridgeEntry { owner, value, disposer: None });
    self.counts.inc(owner);
  }

  #[cfg(any(feature = "bridge-timer", feature = "bridge-ssr"))]
  pub(super) fn get(&self, id: u64) -> Option<&T> {
    self.entries.get(&id).map(|e| &e.value)
  }

  #[cfg(any(feature = "bridge-server", feature = "bridge-timer"))]
  pub(super) fn get_mut(&mut self, id: u64) -> Option<&mut T> {
    self.entries.get_mut(&id).map(|e| &mut e.value)
  }

  pub(super) fn is_accessible_by(&self, id: u64, is_host: bool, caller_owner: Option<u64>) -> bool {
    self.entries.get(&id).is_some_and(|e| is_host || e.owner == caller_owner)
  }

  #[cfg(any(feature = "bridge-http", feature = "bridge-timer"))]
  pub(super) fn get_entry(&self, id: u64) -> Option<&OwnedBridgeEntry<T>> {
    self.entries.get(&id)
  }

  #[cfg(feature = "bridge-timer")]
  pub(super) fn iter(&self) -> impl Iterator<Item = (u64, &OwnedBridgeEntry<T>)> {
    self.entries.iter().map(|(&id, e)| (id, e))
  }

  pub(super) fn get_owned(&self, id: u64, caller: &WasmRpcCallerContext, label: &str) -> Result<T, String>
  where
    T: Clone,
  {
    let Some(entry) = self.entries.get(&id) else {
      return Err(format!("{label} {id} not found or already closed"));
    };
    if !caller.is_host() && entry.owner != caller.owner_id() {
      return Err(format!("{label} {id} does not belong to caller"));
    }
    Ok(entry.value.clone())
  }

  #[cfg(feature = "bridge-server")]
  pub(super) fn iter_mut(&mut self) -> impl Iterator<Item = (u64, &mut T)> {
    self.entries.iter_mut().map(|(&id, e)| (id, &mut e.value))
  }

  #[cfg(feature = "bridge-server")]
  pub(super) fn values_mut(&mut self) -> impl Iterator<Item = &mut T> {
    self.entries.values_mut().map(|e| &mut e.value)
  }

  pub(super) fn remove(&mut self, id: u64) -> Option<OwnedBridgeEntry<T>> {
    let entry = self.entries.remove(&id)?;
    self.counts.dec(entry.owner);
    Some(entry)
  }

  pub(super) fn attach_disposer(&mut self, id: u64, disposer: cordis_core::Disposable) -> Option<cordis_core::Disposable> {
    if let Some(entry) = self.entries.get_mut(&id) {
      entry.disposer = Some(disposer);
      None
    } else {
      Some(disposer)
    }
  }
}

pub(super) struct BridgeCleanupTarget<'a, S> {
  pub(super) ctx: Option<&'a cordis_core::Context>,
  pub(super) state: &'a Arc<std::sync::Mutex<S>>,
  pub(super) id: u64,
  pub(super) label: &'static str,
  pub(super) kind: &'static str,
}

pub(super) fn register_bridge_cleanup<S, T, A, R, D>(target: BridgeCleanupTarget<'_, S>, mut access: A, remove_entry: R, on_remove: D) -> Result<(), String>
where
  S: Send + 'static,
  A: FnMut(&mut S) -> &mut OwnedBridgeTable<T>,
  R: Fn(&mut S, u64) -> Option<OwnedBridgeEntry<T>> + Send + Sync + Clone + 'static,
  D: Fn(T) + Send + Sync + Clone + 'static,
{
  let BridgeCleanupTarget { ctx, state, id, label, kind } = target;
  let Some(ctx) = ctx else {
    return Ok(());
  };
  let st = Arc::clone(state);
  let rm = remove_entry.clone();
  let cleanup_fn = on_remove.clone();
  match ctx.effect(
    move || {
      let st = Arc::clone(&st);
      let rm = rm.clone();
      let cleanup_fn = cleanup_fn.clone();
      Ok(cordis_core::EffectOutput::sync(move || {
        let removed = rm(&mut cordis_core::lock::lock(&st), id);
        if let Some(entry) = removed {
          cleanup_fn(entry.into_value_without_detach());
        }
        Ok(())
      }))
    },
    Some(label),
  ) {
    Ok(disposable) => {
      let orphaned = access(&mut cordis_core::lock::lock(state)).attach_disposer(id, disposable);
      if let Some(d) = orphaned {
        let _ = d.dispose_sync();
      }
      Ok(())
    }
    Err(err) => {
      let removed = remove_entry(&mut cordis_core::lock::lock(state), id);
      if let Some(entry) = removed {
        on_remove(entry.into_value_without_detach());
      }
      Err(format!("failed to register {kind} cleanup on plugin fiber: {err}"))
    }
  }
}

pub(super) fn remove_owned_entry<S, T>(
  state: &std::sync::Mutex<S>, id: u64, caller: &WasmRpcCallerContext, table: impl FnOnce(&S) -> &OwnedBridgeTable<T>, remove: impl FnOnce(&mut S, u64) -> Option<OwnedBridgeEntry<T>>,
  cleanup: impl FnOnce(T),
) -> bool {
  let removed = {
    let mut g = cordis_core::lock::lock(state);
    if table(&g).is_accessible_by(id, caller.is_host(), caller.owner_id()) { remove(&mut g, id) } else { None }
  };
  match removed {
    Some(entry) => {
      cleanup(entry.into_value_and_detach());
      true
    }
    None => false,
  }
}

#[cfg(feature = "bridge-timer")]
pub(super) use crate::stores::MAX_DURATION_MS;
pub(super) use crate::stores::postcard_varint_len;

pub(super) struct BridgeQuotaReservation<S, T, A: Fn(&mut S) -> &mut OwnedBridgeTable<T>> {
  registry: Arc<std::sync::Mutex<S>>,
  owner: Option<u64>,
  access: A,
  committed: bool,
  _marker: std::marker::PhantomData<T>,
}

impl<S, T, A: Fn(&mut S) -> &mut OwnedBridgeTable<T>> BridgeQuotaReservation<S, T, A> {
  pub(super) fn acquire(registry: &Arc<std::sync::Mutex<S>>, owner: Option<u64>, max_open: usize, access: A, err_msg: impl FnOnce() -> String) -> Result<Self, String> {
    let mut g = cordis_core::lock::lock(registry);
    let table = access(&mut g);
    if table.count(owner) >= max_open {
      return Err(err_msg());
    }
    table.reserve(owner);
    Ok(Self { registry: Arc::clone(registry), owner, access, committed: false, _marker: std::marker::PhantomData })
  }

  #[cfg(feature = "bridge-http")]
  pub(super) fn registry(&self) -> &Arc<std::sync::Mutex<S>> {
    &self.registry
  }

  pub(super) fn commit(mut self, id: u64, value: T) {
    (self.access)(&mut cordis_core::lock::lock(&self.registry)).insert_reserved(id, self.owner, value);
    self.committed = true;
  }
}

impl<S, T, A: Fn(&mut S) -> &mut OwnedBridgeTable<T>> Drop for BridgeQuotaReservation<S, T, A> {
  fn drop(&mut self) {
    if !self.committed {
      (self.access)(&mut cordis_core::lock::lock(&self.registry)).release_reservation(self.owner);
    }
  }
}

pub(super) struct TaskAbortGuard<F: FnOnce()> {
  abort_handle: Option<tokio::task::AbortHandle>,
  on_drop: Option<F>,
}

impl<F: FnOnce()> TaskAbortGuard<F> {
  pub(super) fn new(abort_handle: tokio::task::AbortHandle, on_drop: F) -> Self {
    Self { abort_handle: Some(abort_handle), on_drop: Some(on_drop) }
  }

  #[cfg(feature = "bridge-http")]
  pub(super) fn abort_now(&mut self) {
    if let Some(abort) = self.abort_handle.take() {
      abort.abort();
    }
  }

  pub(super) fn disarm(&mut self) {
    self.abort_handle = None;
    self.on_drop = None;
  }
}

impl<F: FnOnce()> Drop for TaskAbortGuard<F> {
  fn drop(&mut self) {
    if let Some(abort) = self.abort_handle.take() {
      abort.abort();
    }
    if let Some(on_drop) = self.on_drop.take() {
      on_drop();
    }
  }
}

pub(super) enum StreamWriteOutcome {
  Written(u32),
  Overflow,
  Closed,
  Timeout,
}

pub(super) async fn send_bounded_stream_chunk<Item, Err>(
  tx: &tokio::sync::mpsc::Sender<Result<Item, Err>>, bytes_written: &mut usize, max_total_bytes: usize, deadline: tokio::time::Instant, len: usize, make_item: impl FnOnce() -> Item, err_prefix: &str,
) -> Result<StreamWriteOutcome, String> {
  let Some(next_total) = bytes_written.checked_add(len).filter(|&t| t <= max_total_bytes) else {
    return Ok(StreamWriteOutcome::Overflow);
  };
  if len > 0 {
    match tokio::time::timeout_at(deadline, tx.send(Ok(make_item()))).await {
      Ok(Ok(())) => *bytes_written = next_total,
      Ok(Err(_)) => return Ok(StreamWriteOutcome::Closed),
      Err(_) => return Ok(StreamWriteOutcome::Timeout),
    }
  }
  u32::try_from(len).map(StreamWriteOutcome::Written).map_err(|_| format!("{err_prefix} ({len} bytes) exceeds u32::MAX"))
}
