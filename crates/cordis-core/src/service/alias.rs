use super::{
  InternalServiceEvent, InternalServicePayload, ServiceChangePayload, ServiceEvent, ServiceVisibility, ValueCheckFn,
  registry::{
    BindingChain, CopyInlineVec, HopChecks, MAX_ALIAS_HOPS, OldTypedSlot, OverrideMode, RemovedTypedSlot, SVC_SHARDS, ServiceBinding, ServiceRegistryInner, SlotData, SlotEntry, TypedEntry,
    empty_hop_checks, prune_realm_map, weak_alive,
  },
};
use crate::{
  context::Context,
  fiber::Fiber,
  reflect::{Inject, RealmId},
  utils::{
    AnyArc, CoreError, FastMap, FastSet, SingleOrMap, hash_str_const,
    lock::{lock, read, write},
  },
};
use arc_swap::ArcSwapOption;
use std::{
  any::TypeId,
  ops::ControlFlow::{Break, Continue},
  sync::{Arc, atomic::Ordering},
};

impl ServiceRegistryInner {
  pub(super) fn has_binding_id(&self, name: &str, realm: RealmId, id: u64) -> bool {
    self.by_name[self.shard_idx(hash_str_const(name), realm)].load().get(name, realm).is_some_and(|c| c.load().as_deref().is_some_and(|e| e.binding.id == id))
  }
  pub(super) fn notify_service_change(&self, ctx: &Context, name: &str, realm: RealmId, visibility: ServiceVisibility) {
    self.notify_service_change_with_deps(ctx, name, realm, visibility, None, Vec::new());
  }
  #[inline]
  pub(crate) fn remove_contender(&self, fid: u64, keys: &[(Arc<str>, RealmId)]) {
    if self.contender_count.load(Ordering::Acquire) != 0 {
      let mut cs = lock(&self.contenders);
      keys.iter().for_each(|(n, r)| prune_realm_map(&mut cs, n, *r, Some(fid), Some(weak_alive)));
      self.contender_count.store(cs.len(), Ordering::Release);
    }
  }
  pub(super) fn remove_type_slot(&self, si: usize, tid: TypeId, realm: RealmId, bid: u64) -> Option<RemovedTypedSlot> {
    let slot = &self.by_type[si];
    let cur = slot.map.load();
    let cell = cur.get(&(tid, realm))?;
    if !cell.load().as_deref().is_some_and(|e| e.binding.id == bid) {
      return None;
    }
    let old_single = slot.single.load().as_deref().is_some_and(|e| e.tid == tid && e.realm == realm && e.binding.id == bid).then(|| slot.single.swap(None)).flatten();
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
  pub(super) fn notify_service_change_with_deps(&self, ctx: &Context, name: &str, realm: RealmId, visibility: ServiceVisibility, ef: Option<Fiber>, er: Vec<Fiber>) {
    let deps = self.collect_dependent_aliases(name, realm);
    self.notify_single_service_change(ctx, name, realm, visibility, ef, er);
    deps.iter().filter(|a| a.binding.ctx.fiber().is_ready()).for_each(|a| self.notify_single_service_change(&a.binding.ctx, &a.binding.name, a.binding.realm, a.visibility, None, Vec::new()));
  }
  #[inline]
  pub(crate) fn wake_contenders(&self, name: &str, realm: RealmId) {
    if self.contender_count.load(Ordering::Acquire) != 0 && self.by_name[self.shard_idx(hash_str_const(name), realm)].load().get(name, realm).is_none_or(|c| c.load().is_none()) {
      let fibers: Vec<Fiber> = {
        let mut cs = lock(&self.contenders);
        let rm = cs.remove(name, realm);
        self.contender_count.store(cs.len(), Ordering::Release);
        rm.into_iter().flat_map(FastMap::into_values).filter_map(|w| w.upgrade()).collect()
      };
      fibers.into_iter().for_each(|f| f.wake_for_service(true));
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
    &self, shard_idx: usize, cur: &super::registry::NamedShard, name: &Arc<str>, realm: RealmId, typed_key: Option<TypeId>, entry: Arc<SlotEntry>,
  ) -> (Option<Arc<super::registry::NamedShard>>, Option<Arc<SlotEntry>>, Option<OldTypedSlot>) {
    let old_typed = typed_key.and_then(|tid| match &entry.data {
      SlotData::Eager(val) => Some(self.set_type_slot(shard_idx, tid, realm, Arc::new(TypedEntry::from_slot(tid, realm, &entry, Arc::clone(val))))),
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
  #[inline]
  pub(crate) fn update_watchers(&self, fiber: &Fiber, ctx: &Context, old_inject: &Inject, new_inject: &Inject) {
    if !old_inject.is_empty() || !new_inject.is_empty() {
      let (mut w, fid, weak) = (write(&self.watchers), fiber.id(), fiber.downgrade());
      old_inject.keys().filter(|n| !new_inject.contains(n)).for_each(|name| prune_realm_map(&mut w, name, ctx.realm_id(name), Some(fid), None));
      new_inject.keys().filter(|n| !old_inject.contains(n)).for_each(|name| _ = w.with_entry_or_default(Arc::from(name), ctx.realm_id(name), |m| m.insert(fid, weak.clone())));
      self.watcher_count.store(w.len(), Ordering::Release);
    }
  }
  fn collect_dependent_aliases(&self, name: &str, realm: RealmId) -> Vec<Arc<SlotEntry>> {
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
      let Some(e) = e_guard.as_deref().filter(|e| !matches!(e.data, SlotData::Reserved)) else { return Err((cur.0, false)) };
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
  #[allow(clippy::too_many_arguments)]
  fn resolve_alias_chain(
    &self, ctx: &Context, override_mode: OverrideMode, first_binding: &Arc<ServiceBinding>, first_check: Option<ValueCheckFn>, target: &Arc<str>, target_hash: u64, target_realm: RealmId,
    is_visible: impl Fn(&SlotEntry) -> bool,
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
    let mut cur = (Arc::clone(target), target_hash, target_realm);
    for _hop in 1..=MAX_ALIAS_HOPS {
      let si = self.shard_idx(cur.1, cur.2);
      if self.has_shard_overrides(si)
        && let Some(ov) = self.lookup_override_in_realm(ctx, &cur.0, si, cur.2, override_mode, None)
      {
        if visited.as_slice().contains(&ov.binding.id) {
          return Err(Some(vec![first_binding.name.as_ref().to_owned(), cur.0.as_ref().to_owned()]));
        }
        return Ok((BindingChain { terminal: ov.binding, intermediates: inters, inter_len }, SlotData::Eager(ov.value), checks));
      }
      let guard = self.by_name[si].load();
      let Some(cell) = guard.get(&cur.0, cur.2) else { return Err(None) };
      let e_guard = cell.load();
      let Some(e) = e_guard.as_deref().filter(|e| !matches!(e.data, SlotData::Reserved)) else { return Err(None) };
      if !is_visible(e) {
        return Err(None);
      } else if visited.as_slice().contains(&e.binding.id) {
        return Err(Some(vec![first_binding.name.as_ref().to_owned(), cur.0.as_ref().to_owned()]));
      }
      visited.push(e.binding.id);
      if let Some(c) = e.check {
        checks.push(c);
      }
      if let SlotData::Alias { target: next_target, target_hash: next_hash, target_realm: next_realm } = &e.data {
        let idx = inter_len as usize;
        if idx < MAX_ALIAS_HOPS {
          inters[idx] = Some(Arc::clone(&e.binding));
          inter_len += 1;
        }
        cur = (Arc::clone(next_target), *next_hash, *next_realm);
      } else {
        return Ok((BindingChain { terminal: Arc::clone(&e.binding), intermediates: inters, inter_len }, e.data.clone(), checks));
      }
    }
    Err(Some(vec![first_binding.name.as_ref().to_owned(), cur.0.as_ref().to_owned()]))
  }
  pub(super) fn resolve_alias_or_err(
    &self, ctx: &Context, override_mode: OverrideMode, binding: &Arc<ServiceBinding>, check: Option<ValueCheckFn>, target: (&Arc<str>, u64, RealmId), is_vis: impl Fn(&SlotEntry) -> bool,
  ) -> Result<Option<(BindingChain, SlotData, HopChecks)>, CoreError> {
    match self.resolve_alias_chain(ctx, override_mode, binding, check, target.0, target.1, target.2, is_vis) {
      Ok(res) => Ok(Some(res)),
      Err(None) => Ok(None),
      Err(Some(cycle)) => Err(CoreError::CircularDependency { component: Some(ctx.fiber().name()), cycle }),
    }
  }
  #[inline]
  pub(super) fn verify_checks_and_return(checks: &HopChecks, val: Option<AnyArc>, ctx: &Context, name: &str) -> Result<Option<AnyArc>, CoreError> {
    let Some(val) = val else { return Ok(None) };
    if !checks.iter().all(|f| f(val.as_ref(), ctx)) {
      return Err(CoreError::NotProvided(name.to_owned()));
    }
    Ok(Some(val))
  }
  fn is_service_ready(&self, name: &str, realm: RealmId) -> bool {
    let si = self.shard_idx(hash_str_const(name), realm);
    if self.by_name[si]
      .load()
      .get(name, realm)
      .and_then(|c| c.load_full())
      .is_some_and(|e| !matches!(e.data, SlotData::Reserved) && !e.binding.is_closing() && (e.provider_is_root || e.provider.is_ready()))
    {
      return true;
    }
    self.has_shard_overrides(si) && self.has_ready_override_in_realm(name, si, realm)
  }
  fn notify_single_service_change(&self, ctx: &Context, name: &str, realm: RealmId, visibility: ServiceVisibility, mut extra_first: Option<Fiber>, extra_rest: Vec<Fiber>) {
    if self.watcher_count.load(Ordering::Acquire) != 0 {
      let (mut live, mut has_dead) = (Vec::new(), false);
      let provider = ctx.fiber();
      for w in read(&self.watchers).get(name, realm).into_iter().flat_map(FastMap::values) {
        if let Some(f) = w.upgrade() {
          if visibility == ServiceVisibility::Private && !provider.is_ancestor_of(&f) {
            continue;
          }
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
      live.into_iter().for_each(|f| f.wake_for_service(false));
    }
    _ = ctx.emit_with::<ServiceEvent>(|| ServiceChangePayload { name: name.to_owned(), realm });
    ctx.emit_internal_with::<InternalServiceEvent>(|| InternalServicePayload { name: name.to_owned(), realm, ready: self.is_service_ready(name, realm) });
    extra_first.into_iter().chain(extra_rest).for_each(|f| f.wake_for_service(false));
  }
  #[inline]
  pub(crate) fn begin_unregister_binding(&self, binding: &Arc<ServiceBinding>, notify: bool) -> (bool, bool) {
    let (first_dep, rest_deps) = {
      let mut d = lock(&binding.dependents);
      if d.0 || !self.has_binding_id(&binding.name, binding.realm, binding.id) {
        return (false, false);
      }
      d.0 = true;
      binding.closing.store(true, Ordering::Release);
      match &d.1 {
        SingleOrMap::Empty => (None, Vec::new()),
        SingleOrMap::Single(_, v) => (Some(v.clone()), Vec::new()),
        SingleOrMap::Map(m) => (None, m.values().cloned().collect()),
      }
    };
    let si = self.shard_idx(binding.name_hash, binding.realm);
    self.by_type[si].ver.fetch_add(1, Ordering::Release);
    let had_deps = first_dep.is_some() || !rest_deps.is_empty();
    if notify {
      self.notify_service_change_with_deps(&binding.ctx, &binding.name, binding.realm, binding.visibility, first_dep, rest_deps);
    } else {
      first_dep.into_iter().chain(rest_deps).for_each(|f| f.wake_for_service(false));
    }
    (true, had_deps)
  }
  #[inline]
  pub(crate) fn finish_unregister_binding(&self, binding: &Arc<ServiceBinding>, detach: Option<(crate::utils::Key, u64)>) -> bool {
    let removed = self.remove_from_table(binding);
    if removed
      && self.alias_count.load(Ordering::Acquire) != 0
      && let SlotData::Alias { target, target_realm, .. } = &read(&binding.val).0
    {
      self.remove_reverse_alias(target, *target_realm, binding.id);
    }
    binding.ctx.fiber().remove_provision(binding, detach);
    removed
  }
  #[inline]
  pub(crate) fn unregister_binding(&self, binding: &Arc<ServiceBinding>, notify: bool, detach: Option<(crate::utils::Key, u64)>) -> (bool, bool) {
    let (_, had_deps) = self.begin_unregister_binding(binding, notify);
    let removed = self.finish_unregister_binding(binding, detach);
    (removed, removed && had_deps)
  }
  #[inline(always)]
  pub(super) fn shard_idx(&self, name_hash: u64, realm: RealmId) -> usize {
    let h = if realm.raw() == 0 { name_hash ^ self.seed } else { (name_hash ^ self.seed ^ realm.raw().wrapping_mul(crate::utils::FAST_HASH_K)).wrapping_mul(crate::utils::FAST_HASH_K) };
    ((h ^ (h >> 32)) as usize) & (SVC_SHARDS - 1)
  }
}
