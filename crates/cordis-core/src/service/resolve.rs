use super::{
  Scoped, Service, ServiceChangePayload, ServiceEvent, ValueCheckFn,
  init::{AsyncFactoryFn, LazyFactoryFn, LazySlot},
  registry::{
    BindingChain, CopyInlineVec, HopChecks, MAX_ALIAS_HOPS, MakeWeakFn, NamedShard, NamedSlotLookup, OldTypedSlot, PreparedSlotLookup, RemovedTypedSlot, SVC_SHARDS, SVC_TLS_CACHE, SVC_TLS_FAST_WEAK,
    ServiceBinding, ServiceRegistryInner, SlotData, SlotEntry, SlotLookup, SvcTlsSlot, TypedEntry, empty_hop_checks, provider_visible_to, prune_realm_map, svc_tls_idx, weak_alive,
  },
};
use crate::{
  context::{Context, PaddedLease, tls_lease_shard},
  fiber::Fiber,
  reflect::{Inject, RealmId, resolve_admission},
  utils::{
    AnyArc, CoreError, FastMap, FastSet, SingleOrMap, hash_str_const,
    lock::{lock, read, write},
  },
};
use arc_swap::ArcSwapOption;
use std::{
  any::{Any, TypeId, type_name},
  ops::ControlFlow::{Break, Continue},
  sync::{Arc, Weak, atomic::Ordering},
};

type AsyncSlotTarget = (Arc<ServiceBinding>, SlotData, HopChecks, Option<ValueCheckFn>, Option<TypeId>, Option<bool>);

impl ServiceRegistryInner {
  #[inline]
  fn check_and_apply<T: Any + Send + Sync + 'static, R>(ctx: &Context, name: &str, value: &AnyArc, check: Option<ValueCheckFn>, f: impl FnOnce(&AnyArc, &T) -> R) -> Result<R, CoreError> {
    if check.is_some_and(|c| !c(value.as_ref(), ctx)) {
      Err(CoreError::NotProvided(name.to_owned()))
    } else {
      value.downcast_ref::<T>().map(|s| f(value, s)).ok_or_else(|| CoreError::TypeMismatch { service: name.to_owned(), expected: type_name::<T>().to_owned() })
    }
  }
  #[inline(always)]
  pub(super) fn shard_idx(&self, name_hash: u64, realm: RealmId) -> usize {
    let h = if realm.raw() == 0 { name_hash ^ self.seed } else { (name_hash ^ self.seed ^ realm.raw().wrapping_mul(0x517c_c1b7_2722_0a95)).wrapping_mul(0x517c_c1b7_2722_0a95) };
    ((h ^ (h >> 32)) as usize) & (SVC_SHARDS - 1)
  }
  #[inline(always)]
  fn tls_lookup<S: Service, R>(&self, ctx: &Context, on_hit: impl FnOnce(&SvcTlsSlot, usize, u32) -> Option<R>, on_root_uniso: impl FnOnce(usize) -> Option<R>) -> Option<R> {
    let (name_hash, tid, iso_id) = (const { hash_str_const(S::NAME) }, TypeId::of::<S>(), ctx.inner.isolate_id);
    if ctx.inner.is_root_fiber {
      if iso_id == 0 {
        return on_root_uniso(self.shard_idx(name_hash, RealmId::SHARED));
      }
      let tls_idx = svc_tls_idx(self.id, name_hash, iso_id);
      return SVC_TLS_CACHE
        .try_with(|c| {
          let sl = &c[tls_idx];
          (sl.iso_id.get() == iso_id && sl.reg_id.get() == self.id && sl.tid.get() == tid).then(|| {
            let sf = sl.shard_and_flags.get();
            on_hit(sl, (sf as usize) & (SVC_SHARDS - 1), sf)
          })?
        })
        .ok()
        .flatten();
    }
    let (fiber, (se, ve)) = (ctx.fiber(), ctx.inner.root.adm_epochs(name_hash));
    let (fid, ep_tag, tls_idx) = (fiber.id(), se ^ ve.rotate_left(32), svc_tls_idx(self.id, name_hash, iso_id));
    SVC_TLS_CACHE
      .try_with(|c| {
        let sl = &c[tls_idx];
        if sl.iso_id.get() == iso_id && sl.reg_id.get() == self.id && sl.tid.get() == tid && sl.adm_fiber_id.get() == fid && sl.adm_ep_tag.get() == ep_tag {
          let sf = sl.shard_and_flags.get();
          if (sf >> 31) == 0 || fiber.is_active_or_unloading() {
            return on_hit(sl, (sf as usize) & (SVC_SHARDS - 1), sf);
          }
        }
        None
      })
      .ok()
      .flatten()
  }
  #[inline(always)]
  fn fast_typed_slot<S: Service>(&self, ctx: &Context) -> Option<(usize, RealmId)> {
    self.tls_lookup::<S, _>(ctx, |sl, si, _| Some((si, sl.realm.get())), |si| Some((si, RealmId::SHARED)))
  }
  pub(crate) fn has_binding_id(&self, name: &str, realm: RealmId, id: u64) -> bool {
    self.by_name[self.shard_idx(hash_str_const(name), realm)].load().get(name, realm).is_some_and(|c| c.load().as_deref().is_some_and(|e| e.binding.id == id))
  }
  pub(crate) fn notify_service_change(&self, ctx: &Context, name: &str, realm: RealmId) {
    self.notify_service_change_with_deps(ctx, name, realm, None, Vec::new());
  }
  #[cold]
  #[inline(never)]
  pub(super) fn checked_resolve_hashed<T: Any + Send + Sync + 'static, R>(
    &self, ctx: &Context, name: &str, name_hash: u64, typed: Option<TypeId>, make_weak: Option<MakeWeakFn>, f: impl FnOnce(&AnyArc, &T) -> R,
  ) -> Result<R, CoreError> {
    self.resolve_slot_hashed(ctx, name, name_hash, typed, make_weak, |val, chk| Self::check_and_apply(ctx, name, val, chk, f))
  }
  pub(super) fn resolve_named_scoped<S: Any + Send + Sync + 'static>(&self, ctx: &Context, name: &str, name_hash: u64) -> Result<Scoped<S>, CoreError> {
    self.checked_resolve_hashed::<S, _>(ctx, name, name_hash, None, None, |v, _| Self::to_scoped::<S>(ctx, name, v))?
  }
  #[cold]
  #[inline(never)]
  fn resolve_typed_slow<S: Service>(&self, ctx: &Context) -> Result<Scoped<S>, CoreError> {
    self
      .checked_resolve_hashed::<S, _>(ctx, S::NAME, const { hash_str_const(S::NAME) }, Some(TypeId::of::<S>()), Some(TypedEntry::weak_lease_for::<S>), |v, _| Self::to_scoped::<S>(ctx, S::NAME, v))?
  }
  pub(crate) fn remove_contender(&self, fid: u64, keys: &[(Arc<str>, RealmId)]) {
    if self.contender_count.load(Ordering::Acquire) != 0 {
      let mut cs = lock(&self.contenders);
      keys.iter().for_each(|(n, r)| prune_realm_map(&mut cs, n, *r, Some(fid), Some(weak_alive)));
      self.contender_count.store(cs.len(), Ordering::Release);
    }
  }
  fn materialize_data(&self, ctx: &Context, binding: &Arc<ServiceBinding>, data: SlotData) -> Result<Option<AnyArc>, CoreError> {
    match data {
      SlotData::Eager(v) => Ok(Some(v)),
      SlotData::Lazy(lazy) => self.materialize_slot(binding, &lazy).map(Some),
      SlotData::Transient(transient) => transient.create().map(Some),
      SlotData::Scoped(scoped) => scoped.get_or_init_scoped(ctx).map(Some),
      SlotData::AsyncLazy(_) | SlotData::AsyncTransient(_) | SlotData::AsyncScoped(_) => Err(CoreError::AsyncResolutionRequired(binding.name.as_ref().to_owned())),
      SlotData::Alias { .. } => Ok(None),
    }
  }
  async fn materialize_data_async(&self, ctx: &Context, binding: &Arc<ServiceBinding>, data: SlotData) -> Result<Option<AnyArc>, CoreError> {
    match data {
      SlotData::AsyncLazy(lazy) => self.materialize_async_slot(binding, &lazy).await.map(Some),
      SlotData::AsyncTransient(transient) => transient.create_async().await.map(Some),
      SlotData::AsyncScoped(scoped) => scoped.get_or_init_scoped_async(ctx, &self.async_coord).await.map(Some),
      sync => self.materialize_data(ctx, binding, sync),
    }
  }
  pub(crate) fn lookup_slot(&self, name: &str, realm: RealmId, check_ctx: &Context, strict: bool) -> Option<BindingChain> {
    self
      .resolve_named_slot(
        check_ctx,
        NamedSlotLookup { shard_idx: self.shard_idx(hash_str_const(name), realm), name, realm, allow_unmaterialized_lazy: true },
        |e| e.provider.is_ready() || (!strict && e.provider.is_ancestor_of(check_ctx.fiber())),
        |b, ch, val, chk, _, _| Ok(val.is_none_or(|v| chk.is_none_or(|c| c(v.as_ref(), check_ctx))).then(|| ch.unwrap_or_else(|| BindingChain::single(Arc::clone(b))))),
      )
      .ok()
      .flatten()
      .flatten()
  }
  pub(super) fn remove_type_slot(&self, si: usize, tid: TypeId, realm: RealmId, bid: u64) -> Option<RemovedTypedSlot> {
    let slot = &self.by_type[si];
    let cur = slot.map.load();
    let cell = cur.get(&(tid, realm))?;
    if !cell.load().as_deref().is_some_and(|e| e.binding_id == bid) {
      return None;
    }
    let old_single = slot.single.load().as_deref().is_some_and(|e| e.tid == tid && e.realm == realm && e.binding_id == bid).then(|| slot.single.swap(None)).flatten();
    let old = cell.swap(None);
    slot.ver.fetch_add(1, Ordering::Release);
    Some((old, old_single))
  }
  pub(super) fn remove_reverse_alias(&self, target: &str, target_realm: RealmId, bid: u64) {
    if self.alias_count.load(Ordering::Acquire) != 0 {
      let mut rev = write(&self.reverse_aliases);
      prune_realm_map(&mut rev, target, target_realm, Some(bid), None);
      self.alias_count.store(rev.len(), Ordering::Release);
    }
  }
  fn notify_service_change_with_deps(&self, ctx: &Context, name: &str, realm: RealmId, ef: Option<Fiber>, er: Vec<Fiber>) {
    let deps = self.collect_dependent_aliases(name, realm);
    self.notify_single_service_change(ctx, name, realm, ef, er);
    deps.iter().filter(|a| a.binding.ctx.fiber().is_ready()).for_each(|a| self.notify_single_service_change(&a.binding.ctx, &a.binding.name, a.binding.realm, None, Vec::new()));
  }
  pub(crate) fn unregister_binding(&self, binding: &Arc<ServiceBinding>, notify: bool) -> (bool, bool) {
    self.unregister_binding_with_detach(binding, notify, None)
  }
  #[inline(always)]
  fn with_typed_entry<R>(&self, si: usize, tid: TypeId, realm: RealmId, f: impl FnOnce(&TypedEntry, u64) -> R) -> Option<R> {
    let slot = &self.by_type[si & (SVC_SHARDS - 1)];
    let ver = slot.ver.load(Ordering::Acquire);
    let sguard = slot.single.load();
    if let Some(e) = sguard.as_deref().filter(|e| e.tid == tid && e.realm == realm) {
      return Some(f(e, ver));
    }
    drop(sguard);
    let guard = slot.map.load();
    let cell = guard.get(&(tid, realm))?;
    let eguard = cell.load();
    eguard.as_deref().map(|e| f(e, ver))
  }
  #[inline(always)]
  fn lookup_typed_bucket<S: Service, R, F: FnOnce(&AnyArc, &S) -> R>(&self, ctx: &Context, si: usize, realm: RealmId, f: F) -> Result<R, F> {
    let mut f = Some(f);
    if let Some(Some(res)) = self.with_typed_entry(si, TypeId::of::<S>(), realm, |e, _| {
      (provider_visible_to(e.provider_is_root, &e.provider, ctx) && (!S::HAS_CHECK || e.check.is_none() || e.value.downcast_ref::<S>().is_some_and(|s| s.check(ctx))))
        .then(|| e.value.downcast_ref::<S>().and_then(|svc| f.take().map(|f| f(&e.value, svc))))
        .flatten()
    }) {
      return Ok(res);
    }
    Err(f.unwrap())
  }
  #[inline(always)]
  fn lookup_typed_bucket_leased<S: Service>(&self, ctx: &Context, si: usize, realm: RealmId) -> Option<Arc<PaddedLease<Arc<S>>>> {
    let shard = tls_lease_shard();
    self
      .with_typed_entry(si, TypeId::of::<S>(), realm, |e, _| {
        (provider_visible_to(e.provider_is_root, &e.provider, ctx) && (!S::HAS_CHECK || e.check.is_none() || e.value.downcast_ref::<S>().is_some_and(|s| s.check(ctx))))
          .then(|| e.lease_for::<S>(shard).map(Arc::clone))
          .flatten()
      })
      .flatten()
  }
  #[inline(always)]
  pub(super) fn checked_resolve_typed<S: Service, R>(&self, ctx: &Context, mut f: impl FnOnce(&AnyArc, &S) -> R) -> Result<R, CoreError> {
    if let Some((si, realm)) = self.fast_typed_slot::<S>(ctx) {
      match self.lookup_typed_bucket::<S, R, _>(ctx, si, realm, f) {
        Ok(res) => return Ok(res),
        Err(orig) => f = orig,
      }
    }
    self.checked_resolve_hashed::<S, R>(ctx, S::NAME, const { hash_str_const(S::NAME) }, Some(TypeId::of::<S>()), None, f)
  }
  #[inline(always)]
  fn to_scoped<T: Any + Send + Sync + 'static>(ctx: &Context, name: &str, v: &AnyArc) -> Result<Scoped<T>, CoreError> {
    Arc::clone(v).downcast::<T>().map(|service| Scoped::from_direct(service, ctx.clone())).map_err(|_| CoreError::TypeMismatch { service: name.to_owned(), expected: type_name::<T>().to_owned() })
  }
  #[inline(always)]
  fn try_resolve_typed_fast<S: Service>(&self, ctx: &Context) -> Option<Scoped<S>> {
    match self.tls_lookup::<S, Result<Arc<PaddedLease<Arc<S>>>, (usize, RealmId)>>(
      ctx,
      |sl, si, sf| {
        if !S::HAS_CHECK
          && (sf & SVC_TLS_FAST_WEAK) != 0
          && self.by_type[si].ver.load(Ordering::Acquire) == sl.shard_ver.get()
          && let Some(a) = sl.weak.borrow().as_ref().and_then(Weak::upgrade)
          && let Ok(lease) = a.downcast::<PaddedLease<Arc<S>>>()
        {
          Some(Ok(lease))
        } else {
          Some(Err((si, sl.realm.get())))
        }
      },
      |si| Some(Err((si, RealmId::SHARED))),
    ) {
      Some(Ok(lease)) => Some(Scoped::from_leased(lease, ctx.clone_leased())),
      Some(Err((si, realm))) => self.lookup_typed_bucket_leased::<S>(ctx, si, realm).map(|lease| Scoped::from_leased(lease, ctx.clone_leased())),
      None => None,
    }
  }
  #[inline(always)]
  pub(super) fn resolve_typed<S: Service>(&self, ctx: &Context) -> Result<Scoped<S>, CoreError> {
    if let Some(scoped) = self.try_resolve_typed_fast::<S>(ctx) {
      return Ok(scoped);
    }
    self.resolve_typed_slow::<S>(ctx)
  }
  pub(super) async fn resolve_typed_async<S: Service>(&self, ctx: &Context) -> Result<Scoped<S>, CoreError> {
    if let Some(scoped) = self.try_resolve_typed_fast::<S>(ctx) {
      return Ok(scoped);
    }
    self.resolve_slot_hashed_async::<S>(ctx, S::NAME, const { hash_str_const(S::NAME) }, Some(TypeId::of::<S>()), Some(TypedEntry::weak_lease_for::<S>)).await
  }
  pub(super) async fn resolve_named_scoped_async<S: Any + Send + Sync + 'static>(&self, ctx: &Context, name: &str, name_hash: u64) -> Result<Scoped<S>, CoreError> {
    self.resolve_slot_hashed_async::<S>(ctx, name, name_hash, None, None).await
  }
  fn checks_pass(checks: &HopChecks, val: &AnyArc, ctx: &Context) -> bool {
    checks.iter().all(|f| f(val.as_ref(), ctx))
  }
  pub(crate) fn wake_contenders(&self, name: &str, realm: RealmId) {
    if self.contender_count.load(Ordering::Acquire) != 0 && self.by_name[self.shard_idx(hash_str_const(name), realm)].load().get(name, realm).is_none_or(|c| c.load().is_none()) {
      let fibers: Vec<Fiber> = {
        let mut cs = lock(&self.contenders);
        let rm = cs.remove(name, realm);
        self.contender_count.store(cs.len(), Ordering::Release);
        rm.into_iter().flat_map(FastMap::into_values).filter_map(|w| w.upgrade().map(|inner| Fiber { inner })).collect()
      };
      fibers.into_iter().for_each(|f| f.retry_contender());
    }
  }
  fn set_type_slot(&self, si: usize, tid: TypeId, realm: RealmId, entry: Arc<TypedEntry>) -> OldTypedSlot {
    let slot = &self.by_type[si];
    let cur = slot.map.load();
    if let Some(cell) = cur.get(&(tid, realm)) {
      let old = cell.swap(Some(Arc::clone(&entry)));
      let old_single = slot.single.swap(Some(entry));
      slot.ver.fetch_add(1, Ordering::Release);
      return (None, old, old_single);
    }
    let mut next = (**cur).clone();
    if next.len() >= 16 {
      next.retain_kv_mut(|_, c| c.load().is_some());
    }
    next.insert((tid, realm), Arc::new(ArcSwapOption::from(Some(Arc::clone(&entry)))));
    let old_map = slot.map.swap(Arc::new(next));
    let old_single = slot.single.swap(Some(entry));
    slot.ver.fetch_add(1, Ordering::Release);
    (Some(old_map), None, old_single)
  }
  pub(super) fn write_slot(
    &self, shard_idx: usize, cur: &NamedShard, name: &Arc<str>, realm: RealmId, typed_key: Option<TypeId>, entry: Arc<SlotEntry>,
  ) -> (Option<Arc<NamedShard>>, Option<Arc<SlotEntry>>, Option<OldTypedSlot>) {
    let old_typed = typed_key.and_then(|tid| match &entry.data {
      SlotData::Eager(val) => {
        Some(self.set_type_slot(shard_idx, tid, realm, Arc::new(TypedEntry::new(tid, realm, entry.provider_is_root, Arc::clone(val), entry.check, entry.binding.id, entry.provider.clone()))))
      }
      _ => None,
    });
    if let Some(cell) = cur.get(name, realm) {
      return (None, cell.swap(Some(entry)), old_typed);
    }
    let mut next = cur.clone();
    if next.len() >= 16 {
      next.retain(|c| c.load().is_some());
    }
    next.insert(Arc::clone(name), realm, Arc::new(ArcSwapOption::from(Some(entry))));
    (Some(self.by_name[shard_idx].swap(Arc::new(next))), None, old_typed)
  }
  fn remove_from_table(&self, binding: &ServiceBinding) -> bool {
    let si = self.shard_idx(binding.name_hash, binding.realm);
    let old = {
      let (_w, cur) = (lock(&self.shard_locks[si]), self.by_name[si].load());
      cur.get(&binding.name, binding.realm).and_then(|cell| {
        let e = cell.load_full().filter(|e| e.binding.id == binding.id)?;
        let ot = e.typed_key.and_then(|t| self.remove_type_slot(si, t, binding.realm, binding.id));
        let oe = cell.swap(None);
        Some((oe, ot))
      })
    };
    old.is_some()
  }
  pub(crate) fn update_watchers(&self, fiber: &Fiber, ctx: &Context, old_inject: &Inject, new_inject: &Inject) {
    if !old_inject.is_empty() || !new_inject.is_empty() {
      let (mut w, fid, weak) = (write(&self.watchers), fiber.id(), Arc::downgrade(&fiber.inner));
      old_inject.keys().filter(|n| !new_inject.contains(n)).for_each(|name| prune_realm_map(&mut w, name, ctx.realm_id(name), Some(fid), None));
      new_inject.keys().filter(|n| !old_inject.contains(n)).for_each(|name| _ = w.entry_or_default(Arc::from(name), ctx.realm_id(name)).insert(fid, Weak::clone(&weak)));
      self.watcher_count.store(w.len(), Ordering::Release);
    }
  }
  #[cold]
  fn promote_lazy_slot(&self, binding: &Arc<ServiceBinding>, val: &AnyArc) {
    let si = self.shard_idx(binding.name_hash, binding.realm);
    let old = {
      let (_w, cur) = (lock(&self.shard_locks[si]), self.by_name[si].load());
      cur.get(&binding.name, binding.realm).and_then(|c| c.load_full()).filter(|e| e.binding.id == binding.id && matches!(e.data, SlotData::Lazy(_) | SlotData::AsyncLazy(_))).map(|e| {
        let old_val = {
          let mut bv = write(&binding.val);
          matches!(bv.0, SlotData::Lazy(_) | SlotData::AsyncLazy(_)).then(|| std::mem::replace(&mut bv.0, SlotData::Eager(Arc::clone(val))))
        };
        (old_val, self.write_slot(si, &cur, &binding.name, binding.realm, e.typed_key, Arc::new(SlotEntry { data: SlotData::Eager(Arc::clone(val)), ..(*e).clone() })))
      })
    };
    let promoted = old.is_some();
    drop(old);
    if promoted && binding.ctx.fiber().is_ready() {
      self.notify_service_change(&binding.ctx, &binding.name, binding.realm);
    }
  }
  #[cold]
  fn materialize_slot(&self, binding: &Arc<ServiceBinding>, lazy: &LazySlot<LazyFactoryFn>) -> Result<AnyArc, CoreError> {
    let val = lazy.get_or_init(&self.lazy_coord)?;
    self.promote_lazy_slot(binding, &val);
    Ok(val)
  }
  #[cold]
  async fn materialize_async_slot(&self, binding: &Arc<ServiceBinding>, lazy: &LazySlot<AsyncFactoryFn>) -> Result<AnyArc, CoreError> {
    let val = lazy.get_or_init_async(&self.async_coord).await?;
    self.promote_lazy_slot(binding, &val);
    Ok(val)
  }
  pub(super) fn collect_dependent_aliases(&self, name: &str, realm: RealmId) -> Vec<Arc<SlotEntry>> {
    if self.alias_count.load(Ordering::Acquire) == 0 {
      return Vec::new();
    }
    let (rev, mut out, mut seen, mut queue, mut head) = (read(&self.reverse_aliases), Vec::new(), FastSet::default(), Vec::<(Arc<str>, RealmId, usize)>::new(), 0usize);
    let (mut cn, mut cr, mut depth) = (name, realm, 0usize);
    loop {
      for link in rev.get(cn, cr).into_iter().flat_map(FastMap::values) {
        if seen.insert(link.binding.id) {
          (depth + 1 < MAX_ALIAS_HOPS).then(|| queue.push((Arc::clone(&link.binding.name), link.binding.realm, depth + 1)));
          out.push(Arc::clone(link));
        }
      }
      let Some((n, r, d)) = queue.get(head) else { break };
      (cn, cr, depth, head) = (n, *r, *d, head + 1);
    }
    out
  }
  fn walk_alias_hops<T>(&self, mut cur: (Arc<str>, u64, RealmId), mut step: impl FnMut(usize, &str, &SlotEntry) -> std::ops::ControlFlow<T>) -> Result<T, (Arc<str>, bool)> {
    for hop in 1..=MAX_ALIAS_HOPS {
      let guard = self.by_name[self.shard_idx(cur.1, cur.2)].load();
      let Some(cell) = guard.get(&cur.0, cur.2) else { return Err((cur.0, false)) };
      let e_guard = cell.load();
      let Some(e) = e_guard.as_deref() else { return Err((cur.0, false)) };
      if let Break(out) = step(hop, &cur.0, e) {
        return Ok(out);
      }
      let SlotData::Alias { target, target_hash, target_realm } = &e.data else { return Err((cur.0, false)) };
      cur = (Arc::clone(target), *target_hash, *target_realm);
    }
    Err((cur.0, true))
  }
  pub(super) fn check_alias_cycle(&self, alias_name: &str, alias_realm: RealmId, target_name: &str, target_hash: u64, target_realm: RealmId, component: Option<String>) -> Result<(), CoreError> {
    if alias_name == target_name && alias_realm == target_realm {
      return Err(CoreError::CircularDependency { component, cycle: vec![alias_name.to_owned(), target_name.to_owned()] });
    }
    let mut path: Vec<(Arc<str>, RealmId)> = vec![(Arc::from(alias_name), alias_realm), (Arc::from(target_name), target_realm)];
    match self.walk_alias_hops((Arc::from(target_name), target_hash, target_realm), |_, _, e| {
      let SlotData::Alias { target: nn, target_realm: nr, .. } = &e.data else { return Break(Ok(())) };
      let hit = path.iter().any(|(n, r)| n.as_ref() == nn.as_ref() && *r == *nr);
      path.push((Arc::clone(nn), *nr));
      if hit { Break(Err(())) } else { Continue(()) }
    }) {
      Ok(Ok(())) | Err((_, false)) => Ok(()),
      Ok(Err(())) | Err((_, true)) => Err(CoreError::CircularDependency { component, cycle: path.into_iter().map(|(n, _)| n.as_ref().to_owned()).collect() }),
    }
  }
  fn resolve_alias_chain(
    &self, first_binding: &Arc<ServiceBinding>, first_check: Option<ValueCheckFn>, target: &Arc<str>, target_hash: u64, target_realm: RealmId, is_visible: impl Fn(&SlotEntry) -> bool,
  ) -> Result<(BindingChain, SlotData, HopChecks), Option<Vec<String>>> {
    let mut visited = CopyInlineVec::<u64, { MAX_ALIAS_HOPS + 1 }>::new(0);
    visited.push(first_binding.id);
    let mut inters: [Option<Arc<ServiceBinding>>; MAX_ALIAS_HOPS] = [const { None }; MAX_ALIAS_HOPS];
    inters[0] = Some(Arc::clone(first_binding));
    let mut inter_len: u8 = 1;
    let mut checks = empty_hop_checks();
    if let Some(c) = first_check {
      checks.push(c);
    }
    match self.walk_alias_hops((Arc::clone(target), target_hash, target_realm), |_hop, cn, e| {
      if !is_visible(e) {
        return Break(Err(None));
      } else if visited.as_slice().contains(&e.binding.id) {
        return Break(Err(Some(vec![first_binding.name.as_ref().to_owned(), cn.to_owned()])));
      }
      visited.push(e.binding.id);
      if let Some(c) = e.check {
        checks.push(c);
      }
      if matches!(e.data, SlotData::Alias { .. }) {
        let idx = inter_len as usize;
        if idx < MAX_ALIAS_HOPS {
          inters[idx] = Some(Arc::clone(&e.binding));
          inter_len += 1;
        }
        Continue(())
      } else {
        let mut out_inters: [Option<Arc<ServiceBinding>>; MAX_ALIAS_HOPS] = [const { None }; MAX_ALIAS_HOPS];
        for (dst, src) in out_inters.iter_mut().zip(inters.iter_mut()).take(inter_len as usize) {
          *dst = src.take();
        }
        Break(Ok((BindingChain { terminal: Arc::clone(&e.binding), intermediates: out_inters, inter_len }, e.data.clone(), checks)))
      }
    }) {
      Ok(res) => res,
      Err((_, false)) => Err(None),
      Err((cur, true)) => Err(Some(vec![first_binding.name.as_ref().to_owned(), cur.as_ref().to_owned()])),
    }
  }
  #[inline]
  fn populate_tls_cache(&self, l: SlotLookup<'_>, tid: TypeId, shard_idx: usize, fast_weak: Option<(u64, Weak<dyn Any + Send + Sync>)>) {
    _ = SVC_TLS_CACHE.try_with(|c| {
      let sl = &c[svc_tls_idx(self.id, l.1, l.5)];
      sl.reg_id.set(self.id);
      sl.iso_id.set(l.5);
      sl.tid.set(tid);
      sl.realm.set(l.4);
      sl.adm_fiber_id.set(l.6.0);
      sl.adm_ep_tag.set(l.6.1 ^ l.6.2.rotate_left(32));
      let base = (shard_idx as u32) | ((l.6.3 as u32) << 31);
      let (flags, w) = fast_weak.map_or((base, None), |(ver, w)| (sl.shard_ver.set(ver), (base | SVC_TLS_FAST_WEAK, Some(w))).1);
      *sl.weak.borrow_mut() = w;
      sl.shard_and_flags.set(flags);
    });
  }
  fn resolve_alias_or_err(
    &self, ctx: &Context, binding: &Arc<ServiceBinding>, check: Option<ValueCheckFn>, target: (&Arc<str>, u64, RealmId), is_vis: impl Fn(&SlotEntry) -> bool,
  ) -> Result<Option<(BindingChain, SlotData, HopChecks)>, CoreError> {
    match self.resolve_alias_chain(binding, check, target.0, target.1, target.2, is_vis) {
      Ok(res) => Ok(Some(res)),
      Err(None) => Ok(None),
      Err(Some(cycle)) => Err(CoreError::CircularDependency { component: Some(ctx.fiber().name()), cycle }),
    }
  }
  #[inline]
  fn verify_checks_and_return(checks: &HopChecks, val: Option<AnyArc>, ctx: &Context, name: &str) -> Result<Option<AnyArc>, CoreError> {
    let Some(val) = val else { return Ok(None) };
    if !Self::checks_pass(checks, &val, ctx) {
      return Err(CoreError::NotProvided(name.to_owned()));
    }
    Ok(Some(val))
  }
  #[inline]
  fn resolve_named_slot<R>(
    &self, ctx: &Context, target: NamedSlotLookup<'_>, is_vis: impl Fn(&SlotEntry) -> bool,
    on_found: impl FnOnce(&Arc<ServiceBinding>, Option<BindingChain>, Option<&AnyArc>, Option<ValueCheckFn>, Option<TypeId>, Option<bool>) -> Result<R, CoreError>,
  ) -> Result<Option<R>, CoreError> {
    let (binding, data, check, typed_key) = {
      let guard = self.by_name[target.shard_idx].load();
      let Some(cell) = guard.get(target.name, target.realm) else { return Ok(None) };
      let e_guard = cell.load();
      let Some(e) = e_guard.as_deref().filter(|e| is_vis(e)) else { return Ok(None) };
      match &e.data {
        SlotData::Eager(val) => return on_found(&e.binding, None, Some(val), e.check, e.typed_key, None).map(Some),
        d if target.allow_unmaterialized_lazy && d.is_deferred() && (e.check.is_none() || d.defers_check()) => {
          return on_found(&e.binding, None, None, None, e.typed_key, Some(false)).map(Some);
        }
        _ => (Arc::clone(&e.binding), e.data.clone(), e.check, e.typed_key),
      }
    };
    match data {
      SlotData::Alias { target: alias_target, target_hash, target_realm } => {
        let Some((chain, td, checks)) = self.resolve_alias_or_err(ctx, &binding, check, (&alias_target, target_hash, target_realm), is_vis)? else {
          return Ok(None);
        };
        let target_b = Arc::clone(chain.terminal());
        if target.allow_unmaterialized_lazy && td.is_deferred() && (checks.is_empty() || td.defers_check()) {
          return on_found(&target_b, Some(chain), None, None, typed_key, Some(true)).map(Some);
        }
        let Some(val) = Self::verify_checks_and_return(&checks, self.materialize_data(ctx, &target_b, td)?, ctx, target.name)? else {
          return Ok(None);
        };
        on_found(&target_b, Some(chain), Some(&val), None, typed_key, Some(true)).map(Some)
      }
      other => {
        let slow_alias = matches!(other, SlotData::Lazy(_)).then_some(false);
        let Some(val) = self.materialize_data(ctx, &binding, other)? else { return Ok(None) };
        on_found(&binding, None, Some(&val), check, typed_key, slow_alias).map(Some)
      }
    }
  }
  #[inline(always)]
  fn lookup_typed_and_cache(&self, ctx: &Context, si: usize, l: SlotLookup<'_>) -> Option<Option<(AnyArc, Option<ValueCheckFn>)>> {
    let tid = l.2?;
    self.with_typed_entry(si, tid, l.4, |e, ver| {
      if !provider_visible_to(e.provider_is_root, &e.provider, ctx) {
        return None;
      }
      let fast_weak = (e.provider_is_root && e.check.is_none() && self.by_type[si].ver.load(Ordering::Acquire) == ver).then(|| l.3.and_then(|mk| mk(e, tls_lease_shard())).map(|w| (ver, w))).flatten();
      self.populate_tls_cache(l, tid, si, fast_weak);
      Some((Arc::clone(&e.value), e.check))
    })
  }
  #[inline]
  fn cache_slow_typed(&self, si: usize, l: SlotLookup<'_>, typed_key: Option<TypeId>, slow_alias: Option<bool>) {
    if let Some(via_alias) = slow_alias
      && let Some(tid) = l.2.filter(|&t| typed_key == Some(t) && (!via_alias || self.by_type[si].map.load().get(&(t, l.4)).is_some_and(|c| c.load().is_some())))
    {
      self.populate_tls_cache(l, tid, si, None);
    }
  }
  #[inline(always)]
  fn prepare_slot_lookup(&self, ctx: &Context, name: &str, name_hash: u64) -> Result<PreparedSlotLookup, CoreError> {
    if ctx.inner.is_root_fiber {
      return Ok((if ctx.inner.isolate_id == 0 { RealmId::SHARED } else { ctx.realm_id(name) }, (0, 0, 0, false), None));
    }
    let ((realm, iso_ver), (struct_ep, svc_ep)) = (ctx.realm_and_version(name), ctx.inner.root.adm_epochs(name_hash));
    let adm = resolve_admission(ctx, name, realm, iso_ver);
    let (af, opt) = adm.as_ref(ctx.fiber()).ok_or_else(|| CoreError::NotInjected(name.to_owned()))?;
    if af.is_some_and(|f_adm| !opt && !f_adm.is_active_or_unloading()) {
      return Err(CoreError::InactiveContext(name.to_owned()));
    }
    Ok((realm, adm.tls_cache_meta(ctx.fiber().id(), struct_ep, svc_ep), af.cloned()))
  }
  fn resolve_bound_dep(af: Option<&Fiber>, name: &str, realm: RealmId) -> Result<(Arc<ServiceBinding>, SlotData, HopChecks), CoreError> {
    let miss = || CoreError::NotProvided(name.to_owned());
    let chain = af.and_then(|af| read(&af.inner.data).dependencies.get(name, realm).cloned()).ok_or_else(miss)?;
    let bound = Arc::clone(chain.terminal());
    let mut checks = empty_hop_checks();
    for hop in chain.iter() {
      if let Some(c) = read(&hop.val).2 {
        checks.push(c);
      }
    }
    let slot = match &read(&bound.val).0 {
      SlotData::Alias { .. } => return Err(miss()),
      other => other.clone(),
    };
    Ok((bound, slot, checks))
  }
  #[inline]
  fn with_slot_and_cache<R>(&self, ctx: &Context, l: SlotLookup<'_>, f: impl FnOnce(&AnyArc, Option<ValueCheckFn>) -> Result<R, CoreError>) -> Result<Option<R>, CoreError> {
    let si = self.shard_idx(l.1, l.4);
    if let Some(hit) = self.lookup_typed_and_cache(ctx, si, l) {
      return hit.map(|(val, chk)| f(&val, chk)).transpose();
    }
    self.resolve_named_slot(
      ctx,
      NamedSlotLookup { shard_idx: si, name: l.0, realm: l.4, allow_unmaterialized_lazy: false },
      |e| provider_visible_to(e.provider_is_root, &e.provider, ctx),
      |_, _, val, chk, typed_key, slow_alias| {
        self.cache_slow_typed(si, l, typed_key, slow_alias);
        f(val.ok_or_else(|| CoreError::NotProvided(l.0.to_owned()))?, chk)
      },
    )
  }
  #[inline]
  fn resolve_slot_hashed<R>(
    &self, ctx: &Context, name: &str, name_hash: u64, typed: Option<TypeId>, make_weak: Option<MakeWeakFn>, f: impl FnOnce(&AnyArc, Option<ValueCheckFn>) -> Result<R, CoreError>,
  ) -> Result<R, CoreError> {
    let (realm, tls_meta, af) = self.prepare_slot_lookup(ctx, name, name_hash)?;
    let miss = || CoreError::NotProvided(name.to_owned());
    let mut f = Some(f);
    if let Some(res) = self.with_slot_and_cache(ctx, (name, name_hash, typed, make_weak, realm, ctx.inner.isolate_id, tls_meta), |val, chk| f.take().ok_or_else(miss)?(val, chk))? {
      return Ok(res);
    }
    let (bound, slot, checks) = Self::resolve_bound_dep(af.as_ref(), name, realm)?;
    let val = Self::verify_checks_and_return(&checks, self.materialize_data(ctx, &bound, slot)?, ctx, name)?.ok_or_else(miss)?;
    f.ok_or_else(miss)?(&val, None)
  }
  fn load_async_slot_target(&self, ctx: &Context, si: usize, name: &str, realm: RealmId) -> Result<Option<AsyncSlotTarget>, CoreError> {
    let loaded = {
      let guard = self.by_name[si].load();
      guard.get(name, realm).and_then(|c| c.load_full()).filter(|e| provider_visible_to(e.provider_is_root, &e.provider, ctx)).map(|e| (Arc::clone(&e.binding), e.data.clone(), e.check, e.typed_key))
    };
    let Some((binding, data, check, typed_key)) = loaded else { return Ok(None) };
    match data {
      SlotData::Alias { target, target_hash, target_realm } => Ok(
        self
          .resolve_alias_or_err(ctx, &binding, check, (&target, target_hash, target_realm), |e| provider_visible_to(e.provider_is_root, &e.provider, ctx))?
          .map(|(chain, td, checks)| (Arc::clone(chain.terminal()), td, checks, None, typed_key, Some(true))),
      ),
      other => {
        let slow_alias = matches!(other, SlotData::Lazy(_) | SlotData::AsyncLazy(_)).then_some(false);
        Ok(Some((binding, other, empty_hop_checks(), check, typed_key, slow_alias)))
      }
    }
  }
  async fn resolve_slot_hashed_async<T: Any + Send + Sync + 'static>(
    &self, ctx: &Context, name: &str, name_hash: u64, typed: Option<TypeId>, make_weak: Option<MakeWeakFn>,
  ) -> Result<Scoped<T>, CoreError> {
    let (realm, tls_meta, af_opt) = self.prepare_slot_lookup(ctx, name, name_hash)?;
    let (miss, l) = (|| CoreError::NotProvided(name.to_owned()), (name, name_hash, typed, make_weak, realm, ctx.inner.isolate_id, tls_meta));
    let si = self.shard_idx(name_hash, realm);
    let to_scoped = |val: &AnyArc, chk| Self::check_and_apply::<T, _>(ctx, name, val, chk, |v, _| Self::to_scoped::<T>(ctx, name, v))?;
    if let Some(Some((val, chk))) = self.lookup_typed_and_cache(ctx, si, l) {
      return to_scoped(&val, chk);
    }
    if let Some((bound, data, checks, chk, typed_key, slow_alias)) = self.load_async_slot_target(ctx, si, name, realm)?
      && let Some(val) = Self::verify_checks_and_return(&checks, self.materialize_data_async(ctx, &bound, data).await?, ctx, name)?
    {
      self.cache_slow_typed(si, l, typed_key, slow_alias);
      return to_scoped(&val, chk);
    }
    let (bound, slot, checks) = Self::resolve_bound_dep(af_opt.as_ref(), name, realm)?;
    let val = Self::verify_checks_and_return(&checks, self.materialize_data_async(ctx, &bound, slot).await?, ctx, name)?.ok_or_else(miss)?;
    to_scoped(&val, None)
  }
  fn notify_single_service_change(&self, ctx: &Context, name: &str, realm: RealmId, mut extra_first: Option<Fiber>, extra_rest: Vec<Fiber>) {
    if self.watcher_count.load(Ordering::Acquire) != 0 {
      let (mut live, mut has_dead) = (Vec::new(), false);
      for w in read(&self.watchers).get(name, realm).into_iter().flat_map(FastMap::values) {
        if let Some(inner) = w.upgrade() {
          let f = Fiber { inner };
          extra_first.as_ref().is_some_and(|e| e.id() == f.id()).then(|| extra_first = None);
          live.push(f);
        } else {
          has_dead = true;
        }
      }
      if has_dead {
        let mut w = write(&self.watchers);
        prune_realm_map(&mut w, name, realm, None, Some(weak_alive));
        self.watcher_count.store(w.len(), Ordering::Release);
      }
      live.into_iter().for_each(|f| f.trigger_reevaluate());
    }
    (ctx.has_any_hooks() && ctx.has_hooks_of::<ServiceEvent>()).then(|| _ = ctx.emit::<ServiceEvent>(&ServiceChangePayload { name: name.to_owned(), realm }));
    extra_first.into_iter().chain(extra_rest).for_each(|f| f.trigger_reevaluate());
  }
  pub(crate) fn unregister_binding_with_detach(&self, binding: &Arc<ServiceBinding>, notify: bool, detach: Option<(crate::utils::chain::Key, u64)>) -> (bool, bool) {
    let removed = self.remove_from_table(binding);
    if removed
      && self.alias_count.load(Ordering::Acquire) != 0
      && let SlotData::Alias { target, target_realm, .. } = &read(&binding.val).0
    {
      self.remove_reverse_alias(target, *target_realm, binding.id);
    }
    binding.ctx.fiber().remove_provision(binding, detach);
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
      self.notify_service_change_with_deps(&binding.ctx, &binding.name, binding.realm, first_dep, rest_deps);
    } else {
      first_dep.into_iter().chain(rest_deps).for_each(|f| f.trigger_reevaluate());
    }
    (true, had_deps)
  }
}
