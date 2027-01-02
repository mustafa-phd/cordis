use super::{
  ServiceVisibility, ValueCheckFn,
  binding::{ServiceBinding, SlotData},
  registry::ServiceRegistryInner,
  tls::{OverrideMode, SVC_SHARDS, TypedBucket},
};
use crate::{
  context::Context,
  reflect::RealmId,
  utils::{AnyArc, CachePadded, IdPath, RealmMap, SingleOrMap, lock::lock},
};
use arc_swap::ArcSwap;
use std::sync::{Arc, LazyLock, Mutex};

#[derive(Clone)]
pub(super) struct OverrideEntry {
  pub(super) id: u64,
  pub(super) scope_path: IdPath,
  pub(super) value: AnyArc,
  pub(super) check: Option<ValueCheckFn>,
  pub(super) binding: Arc<ServiceBinding>,
}
type OverrideShardMap = RealmMap<Arc<[OverrideEntry]>>;
static EMPTY_OVERRIDE_SHARD: LazyLock<Arc<OverrideShardMap>> = LazyLock::new(|| Arc::new(OverrideShardMap::default()));
struct OverrideShard {
  write_lock: Mutex<usize>,
  entries: ArcSwap<OverrideShardMap>,
}
pub(super) struct OverrideRegistry {
  shards: [CachePadded<OverrideShard>; SVC_SHARDS],
}
impl Default for OverrideRegistry {
  fn default() -> Self {
    Self { shards: std::array::from_fn(|_| CachePadded(OverrideShard { write_lock: Mutex::new(0), entries: ArcSwap::new(Arc::clone(&EMPTY_OVERRIDE_SHARD)) })) }
  }
}
impl OverrideRegistry {
  pub(super) fn insert(&self, si: usize, name: Arc<str>, realm: RealmId, entry: OverrideEntry, bucket: &TypedBucket) {
    let shard = &self.shards[si & (SVC_SHARDS - 1)];
    let old = {
      let mut count = lock(&shard.write_lock);
      let mut next_map = (**shard.entries.load()).clone();
      let mut next = next_map.get(&name, realm).map(|v| v.to_vec()).unwrap_or_default();
      let key = (entry.scope_path.len(), entry.id);
      let pos = next.partition_point(|e| (e.scope_path.len(), e.id) > key);
      next.insert(pos, entry);
      next_map.insert(name, realm, Arc::from(next));
      let old = shard.entries.swap(Arc::new(next_map));
      *count += 1;
      bucket.set_overrides_and_bump(true);
      old
    };
    drop(old);
  }
  fn remove(&self, si: usize, name: &str, realm: RealmId, id: u64, bucket: &TypedBucket) -> bool {
    let shard = &self.shards[si & (SVC_SHARDS - 1)];
    let (removed, old) = {
      let mut count = lock(&shard.write_lock);
      let cur = shard.entries.load();
      let Some(list) = cur.get(name, realm) else { return false };
      let Some(pos) = list.iter().position(|e| e.id == id) else { return false };
      let mut next_map = (**cur).clone();
      let mut next = list.to_vec();
      next.remove(pos);
      if next.is_empty() {
        next_map.remove(name, realm);
      } else {
        next_map.insert(Arc::from(name), realm, Arc::from(next));
      }
      let old = shard.entries.swap(Arc::new(next_map));
      *count = count.saturating_sub(1);
      bucket.set_overrides_and_bump(*count > 0);
      (true, old)
    };
    drop(old);
    removed
  }
  #[inline]
  fn lookup(&self, ctx: &Context, (si, name, realm): (usize, &str, RealmId), mode: OverrideMode, (slot_check, extra_check): (Option<ValueCheckFn>, Option<ValueCheckFn>)) -> Option<OverrideEntry> {
    let guard = self.shards[si & (SVC_SHARDS - 1)].entries.load();
    let list = guard.get(name, realm)?;
    let caller_path = ctx.fiber().ancestor_ids();
    let (strict_ancestor, require_ready) = match mode {
      OverrideMode::Normal => (false, false),
      OverrideMode::StrictAncestor { require_ready } => (true, require_ready),
    };
    list
      .iter()
      .find(|e| {
        (!strict_ancestor || (e.scope_path.len() < caller_path.len() && !e.binding.is_closing()))
          && e.scope_path.is_ancestor_of(caller_path)
          && (!require_ready || e.binding.ctx.fiber().is_ready())
          && e.check.or_else(|| extra_check.is_none().then_some(slot_check).flatten()).is_none_or(|c| c(e.value.as_ref(), ctx))
          && extra_check.is_none_or(|c| c(e.value.as_ref(), ctx))
      })
      .cloned()
  }
  #[inline]
  fn has_id(&self, si: usize, name: &str, realm: RealmId, id: u64) -> bool {
    self.shards[si & (SVC_SHARDS - 1)].entries.load().get(name, realm).is_some_and(|list| list.iter().any(|e| e.id == id))
  }
}

impl ServiceRegistryInner {
  #[inline]
  pub(super) fn override_registry(&self) -> &OverrideRegistry {
    self.overrides.get_or_init(|| Box::new(OverrideRegistry::default()))
  }
  #[inline(always)]
  pub(super) fn has_any_overrides(&self) -> bool {
    self.overrides.get().is_some()
  }
  #[inline(always)]
  pub(super) fn has_shard_overrides(&self, si: usize) -> bool {
    self.by_type[si & (SVC_SHARDS - 1)].has_overrides()
  }
  #[inline]
  fn slot_check_in_realm(&self, name: &str, si: usize, realm: RealmId) -> Option<ValueCheckFn> {
    let guard = self.by_name[si & (SVC_SHARDS - 1)].load();
    let cell = guard.get(name, realm)?;
    let e_guard = cell.load();
    e_guard.as_deref().filter(|e| !matches!(e.data, SlotData::Reserved)).and_then(|e| e.check)
  }
  #[inline]
  pub(super) fn lookup_override_in_realm(&self, ctx: &Context, name: &str, si: usize, realm: RealmId, mode: OverrideMode, extra_check: Option<ValueCheckFn>) -> Option<OverrideEntry> {
    let reg = self.overrides.get()?;
    let slot_check = self.slot_check_in_realm(name, si, realm);
    reg.lookup(ctx, (si, name, realm), mode, (slot_check, extra_check))
  }
  #[inline]
  pub(super) fn has_ready_override_in_realm(&self, name: &str, si: usize, realm: RealmId) -> bool {
    self
      .overrides
      .get()
      .is_some_and(|reg| reg.shards[si & (SVC_SHARDS - 1)].entries.load().get(name, realm).is_some_and(|list| list.iter().any(|e| !e.binding.is_closing() && e.binding.ctx.fiber().is_ready())))
  }
  #[inline]
  pub(super) fn has_override_id(&self, name: &str, name_hash: u64, realm: RealmId, id: u64) -> bool {
    let si = self.shard_idx(name_hash, realm);
    self.has_shard_overrides(si) && self.overrides.get().is_some_and(|reg| reg.has_id(si, name, realm, id))
  }
  fn remove_override(&self, name: &str, name_hash: u64, realm: RealmId, id: u64) -> bool {
    let si = self.shard_idx(name_hash, realm);
    self.overrides.get().is_some_and(|reg| reg.remove(si, name, realm, id, &self.by_type[si]))
  }
  #[inline]
  pub(crate) fn notify_if_active_override(&self, binding: &ServiceBinding) {
    if self.has_override_id(&binding.name, binding.name_hash, binding.realm, binding.id) {
      self.notify_service_change(&binding.ctx, &binding.name, binding.realm, ServiceVisibility::Private);
    }
  }
  #[inline]
  pub(crate) fn unregister_override(&self, binding: &Arc<ServiceBinding>, notify: bool) -> (bool, bool) {
    let removed = self.remove_override(&binding.name, binding.name_hash, binding.realm, binding.id);
    binding.ctx.fiber().remove_override_binding(binding.id);
    if !removed {
      return (false, false);
    }
    let (first_dep, rest_deps) = {
      let mut d = lock(&binding.dependents);
      d.0 = true;
      match &d.1 {
        SingleOrMap::Empty => (None, Vec::new()),
        SingleOrMap::Single(_, v) => (Some(v.clone()), Vec::new()),
        SingleOrMap::Map(m) => (None, m.values().cloned().collect()),
      }
    };
    let had_deps = first_dep.is_some() || !rest_deps.is_empty();
    if notify {
      self.notify_service_change_with_deps(&binding.ctx, &binding.name, binding.realm, ServiceVisibility::Private, first_dep, rest_deps);
    } else {
      first_dep.into_iter().chain(rest_deps).for_each(|f| f.wake_for_service(false));
    }
    (true, had_deps)
  }
}
