use super::{
  NEXT_BINDING_ID, NEXT_REG_ID, ServiceVisibility,
  binding::{MAX_ALIAS_HOPS, ReservedSlot, ServiceBinding, SlotData, SlotEntry, WeakFiberBuckets, prune_realm_map, weak_alive},
  init::{AsyncInitCoordinator, InitCoordinator},
  overrides::OverrideRegistry,
  tls::{EMPTY_NAMED_SHARD, EMPTY_TYPED_SHARD, NamedShard, SVC_SHARDS, SVC_TLS_CACHE, SVC_TLS_DROP_GEN, TypedBucket},
};
use crate::{
  context::Context,
  fiber::Fiber,
  inspect::{ServiceInfo, ServiceTarget},
  reflect::RealmId,
  utils::{
    CachePadded, FastBuildHasher, FastMap, HASH_GOLDEN_RATIO, RealmMap, hash_str_const,
    lock::{lock, read},
  },
};
use arc_swap::{ArcSwap, ArcSwapOption};
use std::{
  borrow::Cow,
  hash::BuildHasher,
  sync::{
    Arc, Mutex, OnceLock, RwLock,
    atomic::{AtomicU64, AtomicUsize, Ordering},
  },
};

pub(crate) struct ServiceRegistryInner {
  pub(super) id: u64,
  pub(super) seed: u64,
  pub(super) shard_locks: [CachePadded<Mutex<()>>; SVC_SHARDS],
  pub(super) by_name: [CachePadded<ArcSwap<NamedShard>>; SVC_SHARDS],
  pub(super) by_type: [CachePadded<TypedBucket>; SVC_SHARDS],
  pub(super) watcher_count: CachePadded<AtomicUsize>,
  pub(super) watchers: RwLock<WeakFiberBuckets>,
  pub(super) contender_count: AtomicUsize,
  pub(super) contenders: Mutex<WeakFiberBuckets>,
  pub(super) alias_count: CachePadded<AtomicUsize>,
  pub(super) reverse_aliases: RwLock<RealmMap<FastMap<u64, Arc<SlotEntry>>>>,
  pub(super) lazy_coord: InitCoordinator,
  pub(super) async_coord: AsyncInitCoordinator,
  pub(super) multi: OnceLock<Box<super::multi::MultiRegistry>>,
  pub(super) keyed: OnceLock<Box<super::keyed::KeyedRegistry>>,
  pub(super) decorators: OnceLock<Box<super::decorator::DecoratorRegistry>>,
  pub(super) overrides: OnceLock<Box<OverrideRegistry>>,
}

impl Drop for ServiceRegistryInner {
  fn drop(&mut self) {
    SVC_TLS_DROP_GEN.fetch_add(1, Ordering::Release);
    let id = self.id;
    _ = SVC_TLS_CACHE.try_with(|c| c.clear_registry(id));
  }
}

impl Default for ServiceRegistryInner {
  fn default() -> Self {
    let (id, seed, shard_locks) = (NEXT_REG_ID.fetch_add(1, Ordering::Relaxed), FastBuildHasher::default().hash_one(HASH_GOLDEN_RATIO), std::array::from_fn(|_| CachePadded(Mutex::new(()))));
    let by_name = std::array::from_fn(|_| CachePadded(ArcSwap::new(Arc::clone(&EMPTY_NAMED_SHARD))));
    let by_type = std::array::from_fn(|_| {
      CachePadded(TypedBucket { single: ArcSwapOption::empty(), map: ArcSwap::new(Arc::clone(&EMPTY_TYPED_SHARD)), ver: AtomicU64::new(0), override_count: AtomicUsize::new(0) })
    });
    let (watcher_count, watchers, contender_count, contenders) = (CachePadded(AtomicUsize::new(0)), RwLock::default(), AtomicUsize::new(0), Mutex::default());
    let (alias_count, reverse_aliases, lazy_coord, async_coord) = (CachePadded(AtomicUsize::new(0)), RwLock::default(), InitCoordinator::default(), AsyncInitCoordinator::default());
    Self {
      id,
      seed,
      shard_locks,
      by_name,
      by_type,
      watcher_count,
      watchers,
      contender_count,
      contenders,
      alias_count,
      reverse_aliases,
      lazy_coord,
      async_coord,
      multi: OnceLock::new(),
      keyed: OnceLock::new(),
      decorators: OnceLock::new(),
      overrides: OnceLock::new(),
    }
  }
}

impl ServiceRegistryInner {
  #[inline]
  pub(super) fn multi_registry(&self) -> &super::multi::MultiRegistry {
    self.multi.get_or_init(|| Box::new(super::multi::MultiRegistry::default()))
  }
  #[inline]
  pub(super) fn keyed_registry(&self) -> &super::keyed::KeyedRegistry {
    self.keyed.get_or_init(|| Box::new(super::keyed::KeyedRegistry::default()))
  }
  #[inline]
  pub(super) fn decorator_registry(&self) -> &super::decorator::DecoratorRegistry {
    self.decorators.get_or_init(|| Box::new(super::decorator::DecoratorRegistry::default()))
  }
  pub(super) fn register_contenders<'a>(&self, fiber: &Fiber, keys: impl IntoIterator<Item = (&'a Arc<str>, RealmId)>) {
    let (mut cs, weak) = (lock(&self.contenders), fiber.downgrade());
    for (name, realm) in keys {
      prune_realm_map(&mut cs, name, realm, None, Some(weak_alive));
      cs.with_entry_or_default(Arc::clone(name), realm, |m| m.insert(fiber.id(), weak.clone()));
    }
    self.contender_count.store(cs.len(), Ordering::Release);
  }
  #[inline]
  pub(crate) fn is_slot_occupied_by_other(&self, name: &str, realm: RealmId, fiber_id: u64) -> bool {
    self.by_name[self.shard_idx(hash_str_const(name), realm)].load().get(name, realm).and_then(|c| c.load_full()).is_some_and(|e| e.provider.id() != fiber_id)
  }
  #[inline]
  pub(crate) fn reserve_slots(&self, fiber: &Fiber, ctx: &Context, provide: &[String]) -> Result<Vec<ReservedSlot>, Vec<String>> {
    struct ReserveTarget {
      name: Arc<str>,
      name_hash: u64,
      realm: RealmId,
      shard_idx: usize,
    }
    let mut targets: Vec<ReserveTarget> = Vec::with_capacity(provide.len());
    for name in provide {
      let realm = ctx.realm_id(name);
      if !targets.iter().any(|t| t.realm == realm && t.name.as_ref() == name.as_str()) {
        let name_hash = hash_str_const(name);
        targets.push(ReserveTarget { name: Arc::from(name.as_str()), name_hash, realm, shard_idx: self.shard_idx(name_hash, realm) });
      }
    }
    let mut shards: Vec<usize> = targets.iter().map(|t| t.shard_idx).collect();
    shards.sort_unstable();
    shards.dedup();
    let (res, contender_keys) = {
      let _guards: Vec<_> = shards.iter().map(|&si| lock(&self.shard_locks[si])).collect();
      let mut contended_keys: Vec<(Arc<str>, RealmId)> = Vec::new();
      for target in &targets {
        if self.by_name[target.shard_idx].load().get(&target.name, target.realm).and_then(|c| c.load_full()).is_some_and(|ex| ex.provider.id() != fiber.id()) {
          contended_keys.push((Arc::clone(&target.name), target.realm));
        }
      }
      if !contended_keys.is_empty() {
        self.register_contenders(fiber, contended_keys.iter().map(|(n, r)| (n, *r)));
        let names = contended_keys.iter().map(|(n, _)| n.as_ref().to_owned()).collect();
        (Err(names), contended_keys)
      } else {
        let mut reserved = Vec::with_capacity(targets.len());
        for ReserveTarget { name, name_hash, realm, shard_idx: si } in targets {
          let guard = self.by_name[si].load();
          if let Some(ex) = guard.get(&name, realm).and_then(|c| c.load_full()) {
            if matches!(ex.data, SlotData::Reserved) && ex.provider.id() == fiber.id() {
              reserved.push((name, realm, ex.binding.id));
            }
            continue;
          }
          let bid = NEXT_BINDING_ID.fetch_add(1, Ordering::Relaxed);
          let binding = ServiceBinding::new(bid, name_hash, Arc::clone(&name), ctx.clone(), realm, ServiceVisibility::Public, (SlotData::Reserved, None, None));
          let entry =
            Arc::new(SlotEntry { provider_is_root: fiber.is_root(), visibility: ServiceVisibility::Public, data: SlotData::Reserved, typed_key: None, check: None, binding, provider: fiber.clone() });
          drop(self.write_slot(si, &guard, &name, realm, None, entry));
          reserved.push((name, realm, bid));
        }
        (Ok(reserved), Vec::new())
      }
    };
    if !contender_keys.is_empty() && !fiber.record_contender_keys(&contender_keys) {
      self.remove_contender(fiber.id(), &contender_keys);
    }
    res
  }
  #[inline]
  pub(super) fn clear_slot<T>(&self, si: usize, name: &str, realm: RealmId, pred: impl FnOnce(&SlotEntry) -> bool, on_clear: impl FnOnce(&SlotEntry) -> T) -> Option<(Option<Arc<SlotEntry>>, T)> {
    let (_w, cur) = (lock(&self.shard_locks[si]), self.by_name[si].load());
    cur.get(name, realm).and_then(|cell| {
      let e = cell.load_full().filter(|e| pred(e))?;
      let extra = on_clear(&e);
      Some((cell.swap(None), extra))
    })
  }
  #[inline]
  pub(crate) fn release_reservations(&self, reserved: &[ReservedSlot], wake: bool) -> Vec<(Arc<str>, RealmId)> {
    let mut released = Vec::new();
    for (name, realm, bid) in reserved {
      let si = self.shard_idx(hash_str_const(name), *realm);
      if self.clear_slot(si, name, *realm, |e| matches!(e.data, SlotData::Reserved) && e.binding.id == *bid, |_| ()).is_some() {
        released.push((Arc::clone(name), *realm));
      }
    }
    if wake {
      for (name, realm) in &released {
        self.wake_contenders(name, *realm);
      }
    }
    released
  }
  #[inline]
  pub(crate) fn snapshot_services(&self) -> Vec<ServiceInfo> {
    let mut entries = Vec::new();
    for shard in &self.by_name {
      let map = shard.load();
      for cell in map.values() {
        if let Some(entry) = cell.load_full().filter(|e| !matches!(e.data, SlotData::Reserved)) {
          entries.push(entry);
        }
      }
    }
    let decorators = self.decorators.get();
    let mut out: Vec<ServiceInfo> = entries
      .iter()
      .map(|e| ServiceInfo {
        name: e.binding.name.as_ref().to_owned(),
        realm: e.binding.realm,
        provider_fiber_id: e.provider.id(),
        kind: e.data.kind(),
        visibility: e.visibility,
        alias_target: e.data.alias_target(),
        aliases: Vec::new(),
        contenders: Vec::new(),
        decorators: decorators.map_or_else(Vec::new, |d| d.inspect_info(&e.binding.name, e.binding.realm)),
      })
      .collect();
    if self.alias_count.load(Ordering::Acquire) > 0 {
      let rev = read(&self.reverse_aliases);
      for info in &mut out {
        if let Some(bucket) = rev.get(&info.name, info.realm) {
          info.aliases = bucket.values().map(|a| ServiceTarget { name: a.binding.name.as_ref().to_owned(), realm: a.binding.realm }).collect();
          info.aliases.sort_unstable();
          info.aliases.dedup();
        }
      }
    }
    if self.contender_count.load(Ordering::Acquire) > 0 {
      let cs = lock(&self.contenders);
      for info in &mut out {
        if let Some(bucket) = cs.get(&info.name, info.realm) {
          info.contenders = bucket.iter().filter(|(_, w)| w.is_alive()).map(|(&id, _)| id).collect();
          info.contenders.sort_unstable();
          info.contenders.dedup();
        }
      }
    }
    out.sort_unstable_by(|a, b| a.name.cmp(&b.name).then_with(|| a.realm.cmp(&b.realm)).then_with(|| a.provider_fiber_id.cmp(&b.provider_fiber_id)));
    out
  }
  #[inline]
  pub(crate) fn resolve_provider_fiber_id(&self, name: &str, realm: RealmId) -> Option<u64> {
    let (mut cur_name, mut cur_hash, mut cur_realm) = (Cow::Borrowed(name), hash_str_const(name), realm);
    for _ in 0..=MAX_ALIAS_HOPS {
      let entry = self.by_name[self.shard_idx(cur_hash, cur_realm)].load().get(cur_name.as_ref(), cur_realm).and_then(|c| c.load_full())?;
      if matches!(entry.data, SlotData::Reserved) || !entry.provider.is_ready() {
        return None;
      }
      match &entry.data {
        SlotData::Alias { target, target_hash, target_realm } => (cur_name, cur_hash, cur_realm) = (Cow::Owned(target.as_ref().to_owned()), *target_hash, *target_realm),
        _ => return Some(entry.provider.id()),
      }
    }
    None
  }
}
