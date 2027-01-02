use super::{
  CombinedLease, Scoped, Service, ServiceVisibility, ValueCheckFn,
  binding::{BindingChain, HopChecks, ServiceBinding, SlotData, SlotEntry, binding_visible_to, empty_hop_checks, entry_visible_to, provider_visible_to},
  init::{AsyncFactoryFn, LazyFactoryFn, LazySlot},
  overrides::OverrideEntry,
  registry::ServiceRegistryInner,
  tls::{
    MakeLeaseFn, NamedSlotLookup, OverrideMode, PreparedSlotLookup, SVC_SHARDS, SVC_TLS_ANCESTOR_ADM, SVC_TLS_CACHE, SVC_TLS_COMBINED, SVC_TLS_DROP_GEN, SVC_TLS_FAST_WEAK, SVC_TLS_SETS,
    SVC_TLS_SKIP_ADM, SlotLookup, SvcTlsCache, SvcTlsCold, SvcTlsHot, TYPED_VER_HAS_OVERRIDES, TlsCacheMeta, TypedEntry, svc_tls_set,
  },
  typed_check_if_match,
};
use crate::{
  context::Context,
  fiber::{Fiber, FiberState, WeakFiber},
  reflect::{RealmId, resolve_admission},
  utils::{
    AnyArc, CachePadded, CoreError, hash_str_const,
    lock::{lock, read, write},
  },
};
use std::{
  any::{Any, TypeId, type_name},
  sync::{Arc, Weak, atomic::Ordering},
};

struct AsyncSlotTarget {
  binding: Arc<ServiceBinding>,
  chain: Option<BindingChain>,
  data: SlotData,
  checks: HopChecks,
  value_check: Option<ValueCheckFn>,
  typed_key: Option<TypeId>,
  slow_alias: Option<bool>,
}

struct FastLeaseEntry {
  shard_ver: u64,
  weak: Weak<dyn Any + Send + Sync>,
  combined: bool,
  skip_adm: bool,
}

impl ServiceRegistryInner {
  #[cold]
  #[inline(never)]
  fn ancestor_adm_alive(cold: &SvcTlsCold) -> bool {
    cold.adm_ancestor.borrow().as_ref().and_then(WeakFiber::upgrade).is_some_and(|f| f.is_active_or_unloading())
  }
  #[inline(always)]
  fn check_tls_adm(cold: &SvcTlsCold, sf: u32, fiber: &Fiber) -> bool {
    if (sf & SVC_TLS_ANCESTOR_ADM) != 0 { fiber.state() != FiberState::Disposed && ((sf >> 31) == 0 || Self::ancestor_adm_alive(cold)) } else { (sf >> 31) == 0 || fiber.is_active_or_unloading() }
  }
  #[inline]
  fn check_and_apply<T: Any + Send + Sync + 'static, R>(ctx: &Context, name: &str, value: &AnyArc, check: Option<ValueCheckFn>, f: impl FnOnce(&AnyArc, &T) -> R) -> Result<R, CoreError> {
    if check.is_some_and(|c| !c(value.as_ref(), ctx)) {
      Err(CoreError::NotProvided(name.to_owned()))
    } else {
      value.downcast_ref::<T>().map(|s| f(value, s)).ok_or_else(|| CoreError::TypeMismatch { service: name.to_owned(), expected: type_name::<T>().to_owned() })
    }
  }
  #[inline(always)]
  fn scan_tls_set<R>(
    &self, set_idx: usize, ctx_ptr: usize, iso_id: u64, tid: TypeId, mut check: impl FnMut(&SvcTlsHot, &SvcTlsCold, u32) -> bool,
    mut on_hit: impl FnMut(&SvcTlsHot, &SvcTlsCold, usize, u32, usize) -> Option<R>,
  ) -> Option<R> {
    SVC_TLS_CACHE
      .try_with(|c| {
        let (hots, colds) = (&c.hot[set_idx], &c.cold[set_idx]);
        for i in 0..2 {
          let (h, co) = (&hots[i], &colds[i]);
          if h.ctx_ptr.get() == ctx_ptr && co.iso_id.get() == iso_id && co.reg_id.get() == self.id && h.tid.get() == tid {
            let sf = h.shard_and_flags.get();
            if check(h, co, sf)
              && let Some(r) = on_hit(h, co, (sf as usize) & (SVC_SHARDS - 1), sf, c.lease_shard())
            {
              return Some(r);
            }
          }
        }
        None
      })
      .ok()
      .flatten()
  }
  #[inline(always)]
  fn tls_lookup<S: Service, R>(
    &self, ctx: &Context, use_tls_for_root: bool, on_hit: impl FnMut(&SvcTlsHot, &SvcTlsCold, usize, u32, usize) -> Option<R>, on_root_uniso: impl FnOnce(usize) -> Option<R>,
  ) -> Option<R> {
    let (name_hash, tid, iso_id, ctx_ptr) = (const { hash_str_const(S::NAME) }, TypeId::of::<S>(), ctx.inner.isolate_id, ctx.inner_ptr());
    if ctx.inner.is_root_fiber {
      if iso_id == 0 && !use_tls_for_root {
        return on_root_uniso(self.shard_idx(name_hash, RealmId::SHARED));
      }
      return self.scan_tls_set(svc_tls_set(self.id, name_hash, ctx_ptr), ctx_ptr, iso_id, tid, |_, _, _| true, on_hit);
    }
    let (fiber, set_idx) = (ctx.fiber(), svc_tls_set(self.id, name_hash, ctx_ptr));
    let fid = fiber.id();
    if ctx.inner.is_derived_root {
      return self.scan_tls_set(set_idx, ctx_ptr, iso_id, tid, |_, co, _| co.adm_fiber_id.get() == fid && fiber.is_active_or_unloading(), on_hit);
    }
    let (se, ve) = ctx.inner.root.adm_epochs(name_hash);
    let ep_tag = se ^ ve.rotate_left(32);
    self.scan_tls_set(set_idx, ctx_ptr, iso_id, tid, |_, co, sf| co.adm_fiber_id.get() == fid && co.adm_ep_tag.get() == ep_tag && Self::check_tls_adm(co, sf, fiber), on_hit)
  }
  #[inline(always)]
  fn fast_typed_slot<S: Service>(&self, ctx: &Context) -> Option<(usize, RealmId)> {
    self.tls_lookup::<S, _>(ctx, false, |_, co, si, _, _| Some((si, co.realm.get())), |si| Some((si, RealmId::SHARED)))
  }
  #[cold]
  #[inline(never)]
  fn lookup_seeded_checked(ctx: &Context, name: &str, name_hash: u64) -> Option<Result<(AnyArc, Option<ValueCheckFn>), CoreError>> {
    let store = ctx.scoped_instances().filter(|s| s.has_seeds())?;
    let realm = match Self::prepare_slot_lookup(ctx, name, name_hash) {
      Ok((realm, _, _)) => realm,
      Err(e) => return Some(Err(e)),
    };
    store.get_seeded(name, realm).transpose()
  }
  #[cold]
  #[inline(never)]
  fn lookup_override_checked(&self, ctx: &Context, name: &str, name_hash: u64, extra_check: Option<ValueCheckFn>) -> Option<Result<OverrideEntry, CoreError>> {
    let realm = ctx.realm_id(name);
    let si = self.shard_idx(name_hash, realm);
    if !self.has_shard_overrides(si) {
      return None;
    }
    if let Err(e) = Self::prepare_slot_lookup(ctx, name, name_hash) {
      return Some(Err(e));
    }
    self.lookup_override_in_realm(ctx, name, si, realm, OverrideMode::Normal, extra_check).map(Ok)
  }
  #[inline]
  fn try_seeded_or_override<T: Any + Send + Sync + 'static, R>(
    &self, ctx: &Context, name: &str, name_hash: u64, extra_check: Option<ValueCheckFn>, f: impl FnOnce(&AnyArc, &T) -> R,
  ) -> Option<Result<R, CoreError>> {
    if ctx.has_scoped_seeds()
      && let Some(res) = Self::lookup_seeded_checked(ctx, name, name_hash)
    {
      return Some(res.and_then(|(val, chk)| Self::check_and_apply(ctx, name, &val, chk, f)));
    }
    if self.has_any_overrides()
      && let Some(ov) = self.lookup_override_checked(ctx, name, name_hash, extra_check)
    {
      return Some(ov.and_then(|ov| Self::check_and_apply(ctx, name, &ov.value, None, f)));
    }
    None
  }
  #[cold]
  #[inline(never)]
  pub(super) fn checked_resolve_hashed<T: Any + Send + Sync + 'static, R>(
    &self, ctx: &Context, (name, name_hash): (&str, u64), (typed, make_lease, extra_check): (Option<TypeId>, Option<MakeLeaseFn>, Option<ValueCheckFn>), f: impl FnOnce(&AnyArc, &T) -> R,
  ) -> Result<R, CoreError> {
    let mut f = Some(f);
    if let Some(res) = self.try_seeded_or_override::<T, R>(ctx, name, name_hash, extra_check, |v, s| (f.take().expect("closure available"))(v, s)) {
      return res;
    }
    self.resolve_slot_hashed(ctx, name, name_hash, typed, make_lease, |val, chk| Self::check_and_apply(ctx, name, val, chk, f.take().expect("closure available")))
  }
  pub(super) fn resolve_named_scoped<S: Any + Send + Sync + 'static>(&self, ctx: &Context, name: &str, name_hash: u64) -> Result<Scoped<S>, CoreError> {
    self.checked_resolve_hashed::<S, _>(ctx, (name, name_hash), (None, None, None), |v, _| Self::to_scoped::<S>(ctx, name, v))?
  }
  #[cold]
  #[inline(never)]
  fn resolve_typed_slow<S: Service>(&self, ctx: &Context) -> Result<Scoped<S>, CoreError> {
    let extra = S::HAS_CHECK.then_some(typed_check_if_match::<S> as ValueCheckFn);
    self.checked_resolve_hashed::<S, _>(ctx, (S::NAME, const { hash_str_const(S::NAME) }), (Some(TypeId::of::<S>()), Some(TypedEntry::weak_lease_for::<S>), extra), |v, _| {
      Self::to_scoped::<S>(ctx, S::NAME, v)
    })?
  }
  fn materialize_data(&self, ctx: &Context, binding: &Arc<ServiceBinding>, data: SlotData) -> Result<Option<AnyArc>, CoreError> {
    match data {
      SlotData::Eager(v) => Ok(Some(v)),
      SlotData::StaleEager => self.recompose_stale_eager(binding).map(Some),
      SlotData::Lazy(lazy) => self.materialize_slot(binding, &lazy).map(Some),
      SlotData::Transient(transient) => self.apply_decorators(&binding.name, binding.realm, transient.create(ctx)?, &binding.ctx, binding.visibility).map(Some),
      SlotData::Scoped(scoped) => self.apply_decorators(&binding.name, binding.realm, scoped.get_or_init_scoped(ctx, &self.lazy_coord)?, &binding.ctx, binding.visibility).map(Some),
      SlotData::AsyncLazy(_) | SlotData::AsyncTransient(_) | SlotData::AsyncScoped(_) => Err(CoreError::AsyncResolutionRequired(binding.name.as_ref().to_owned())),
      SlotData::Alias { .. } | SlotData::Reserved => Ok(None),
    }
  }
  async fn materialize_data_async(&self, ctx: &Context, binding: &Arc<ServiceBinding>, data: SlotData) -> Result<Option<AnyArc>, CoreError> {
    match data {
      SlotData::AsyncLazy(lazy) => self.materialize_async_slot(binding, &lazy).await.map(Some),
      SlotData::AsyncTransient(transient) => self.apply_decorators(&binding.name, binding.realm, transient.create_async(ctx).await?, &binding.ctx, binding.visibility).map(Some),
      SlotData::AsyncScoped(scoped) => self.apply_decorators(&binding.name, binding.realm, scoped.get_or_init_scoped_async(ctx, &self.async_coord).await?, &binding.ctx, binding.visibility).map(Some),
      sync => self.materialize_data(ctx, binding, sync),
    }
  }
  #[inline]
  pub(crate) fn lookup_slot(&self, name: &str, realm: RealmId, check_ctx: &Context, strict: bool) -> Option<BindingChain> {
    let si = self.shard_idx(hash_str_const(name), realm);
    let override_mode = OverrideMode::StrictAncestor { require_ready: strict };
    if self.has_shard_overrides(si)
      && let Some(ov) = self.lookup_override_in_realm(check_ctx, name, si, realm, override_mode, None)
    {
      return Some(BindingChain::single(ov.binding));
    }
    self
      .resolve_named_slot(
        check_ctx,
        NamedSlotLookup { shard_idx: si, name, realm, allow_unmaterialized_lazy: true, override_mode },
        |e| {
          !e.binding.is_closing()
            && match e.visibility {
              ServiceVisibility::Public => e.provider.is_ready() || (!strict && e.provider.is_ancestor_of(check_ctx.fiber())),
              ServiceVisibility::Private => e.provider.is_ancestor_of(check_ctx.fiber()) && (!strict || e.provider.is_ready()),
            }
        },
        |b, ch, val, chk, _, _| Ok(val.is_none_or(|v| chk.is_none_or(|c| c(v.as_ref(), check_ctx))).then(|| ch.unwrap_or_else(|| BindingChain::single(Arc::clone(b))))),
      )
      .ok()
      .flatten()
      .flatten()
  }
  #[inline(always)]
  fn with_typed_entry<const LOAD_VER: bool, Ctx, R>(&self, si: usize, tid: TypeId, realm: RealmId, ctx: Ctx, f: impl FnOnce(&TypedEntry, u64, Ctx) -> Result<R, Ctx>) -> Result<R, Ctx> {
    let slot = &self.by_type[si & (SVC_SHARDS - 1)];
    let ver = if LOAD_VER { slot.ver.load(Ordering::Acquire) } else { 0 };
    let sguard = slot.single.load();
    if let Some(e) = sguard.as_deref().filter(|e| e.tid == tid && e.realm == realm) {
      return f(e, ver, ctx);
    }
    drop(sguard);
    let guard = slot.map.load();
    let Some(cell) = guard.get(&(tid, realm)) else {
      return Err(ctx);
    };
    let eguard = cell.load();
    match eguard.as_deref() {
      Some(e) => f(e, ver, ctx),
      None => Err(ctx),
    }
  }
  #[inline(always)]
  fn typed_entry_fast_visible<S: Service>(e: &TypedEntry, ctx: &Context) -> bool {
    !e.binding.is_closing()
      && provider_visible_to(e.provider_is_root, e.visibility, &e.provider, ctx)
      && (!S::HAS_CHECK || e.check.is_none() || e.value.downcast_ref::<S>().is_some_and(|s| s.check(ctx)))
  }
  #[inline(always)]
  fn lookup_typed_bucket<S: Service, R, F: FnOnce(&AnyArc, &S) -> R>(&self, ctx: &Context, si: usize, realm: RealmId, f: F) -> Result<R, F> {
    self.with_typed_entry::<false, _, _>(si, TypeId::of::<S>(), realm, f, |e, _, f| {
      if Self::typed_entry_fast_visible::<S>(e, ctx)
        && let Some(svc) = e.value.downcast_ref::<S>()
      {
        return Ok(f(&e.value, svc));
      }
      Err(f)
    })
  }
  #[inline(always)]
  fn lookup_typed_bucket_leased<S: Service>(&self, ctx: &Context, si: usize, realm: RealmId, shard: usize) -> Option<Arc<CachePadded<Arc<S>>>> {
    self
      .with_typed_entry::<false, _, _>(si, TypeId::of::<S>(), realm, (), |e, _, ()| Ok(Self::typed_entry_fast_visible::<S>(e, ctx).then(|| e.lease_for::<S>(shard).map(Arc::clone)).flatten()))
      .ok()
      .flatten()
  }
  #[inline(always)]
  pub(super) fn checked_resolve_typed<S: Service, R>(&self, ctx: &Context, mut f: impl FnOnce(&AnyArc, &S) -> R) -> Result<R, CoreError> {
    if !ctx.has_scoped_seeds()
      && let Some((si, realm)) = self.fast_typed_slot::<S>(ctx)
      && !self.has_shard_overrides(si)
    {
      match self.lookup_typed_bucket::<S, R, _>(ctx, si, realm, f) {
        Ok(res) => return Ok(res),
        Err(orig) => f = orig,
      }
    }
    let extra = S::HAS_CHECK.then_some(typed_check_if_match::<S> as ValueCheckFn);
    self.checked_resolve_hashed::<S, R>(ctx, (S::NAME, const { hash_str_const(S::NAME) }), (Some(TypeId::of::<S>()), None, extra), f)
  }
  #[inline(always)]
  fn to_scoped<T: Any + Send + Sync + 'static>(ctx: &Context, name: &str, v: &AnyArc) -> Result<Scoped<T>, CoreError> {
    Arc::clone(v).downcast::<T>().map(|service| Scoped::from_direct(service, ctx.clone())).map_err(|_| CoreError::TypeMismatch { service: name.to_owned(), expected: type_name::<T>().to_owned() })
  }
  #[inline(always)]
  fn upgrade_slot_weak(hot: &SvcTlsHot) -> Option<AnyArc> {
    hot.weak.borrow().as_ref().and_then(Weak::upgrade)
  }
  #[cold]
  #[inline(never)]
  fn try_resolve_typed_non_combined<S: Service>(&self, ctx: &Context) -> Option<Scoped<S>> {
    if ctx.inner.scoped_instances.is_some() {
      return None;
    }
    let (si, realm, lease_shard) = self.tls_lookup::<S, _>(ctx, true, |_, co, si, sf, ls| ((sf & SVC_TLS_FAST_WEAK) == 0).then(|| (si, co.realm.get(), ls)), |_| None)?;
    if self.has_shard_overrides(si) {
      return None;
    }
    self.lookup_typed_bucket_leased::<S>(ctx, si, realm, lease_shard).map(|lease| Scoped::from_leased(lease, ctx.clone()))
  }
  #[inline(always)]
  fn check_fast_slot(&self, ctx: &Context, hot: &SvcTlsHot, cold: &SvcTlsCold, name_hash: u64, tid: TypeId, ctx_ptr: usize) -> Option<(AnyArc, bool)> {
    let sf = hot.shard_and_flags.get();
    if (sf & SVC_TLS_FAST_WEAK) == 0 || hot.ctx_ptr.get() != ctx_ptr || hot.tid.get() != tid {
      return None;
    }
    let combined = (sf & SVC_TLS_COMBINED) != 0;
    if !combined
      && (ctx.inner.scoped_instances.is_some()
        || cold.reg_id.get() != self.id
        || cold.iso_id.get() != ctx.inner.isolate_id
        || cold.adm_fiber_id.get() != if ctx.inner.is_root_fiber { 0 } else { ctx.fiber().id() })
    {
      return None;
    }
    let si = (sf as usize) & (SVC_SHARDS - 1);
    let ok = if (sf & SVC_TLS_SKIP_ADM) != 0 {
      (sf >> 31) == 0 || ctx.fiber().is_active_or_unloading_fast()
    } else {
      let (se, ve) = ctx.inner.root.adm_epochs(name_hash);
      cold.adm_ep_tag.get() == (se ^ ve.rotate_left(32)) && Self::check_tls_adm(cold, sf, ctx.fiber())
    };
    if !ok || self.by_type[si].ver.load(Ordering::Acquire) != hot.shard_ver.get() {
      return None;
    }
    Self::upgrade_slot_weak(hot).map(|arc| (arc, combined))
  }
  #[inline(always)]
  fn try_resolve_typed_fast<S: Service>(&self, ctx: &Context) -> Option<Scoped<S>> {
    if !S::HAS_CHECK {
      let (name_hash, tid, ctx_ptr) = (const { hash_str_const(S::NAME) }, TypeId::of::<S>(), ctx.inner_ptr());
      let set_idx = svc_tls_set(self.id, name_hash, ctx_ptr);
      let fast = SVC_TLS_CACHE
        .try_with(|c| {
          let si = set_idx & (SVC_TLS_SETS - 1);
          let (hots, colds) = (&c.hot[si], &c.cold[si]);
          if let Some(hit) = self.check_fast_slot(ctx, &hots[0], &colds[0], name_hash, tid, ctx_ptr) {
            return Some(hit);
          }
          if let Some(hit) = self.check_fast_slot(ctx, &hots[1], &colds[1], name_hash, tid, ctx_ptr) {
            c.promote_way1(si);
            return Some(hit);
          }
          None
        })
        .ok()
        .flatten();
      if let Some((arc, combined)) = fast {
        let scoped = if combined {
          arc.downcast::<CachePadded<CombinedLease<S>>>().ok().map(Scoped::from_combined)
        } else {
          arc.downcast::<CachePadded<Arc<S>>>().ok().map(|lease| Scoped::from_leased(lease, ctx.clone()))
        };
        if scoped.is_some() {
          return scoped;
        }
      }
    }
    self.try_resolve_typed_non_combined::<S>(ctx)
  }
  #[inline(always)]
  pub(super) fn resolve_typed<S: Service>(&self, ctx: &Context) -> Result<Scoped<S>, CoreError> {
    if let Some(scoped) = self.try_resolve_typed_fast::<S>(ctx) {
      return Ok(scoped);
    }
    self.resolve_typed_slow::<S>(ctx)
  }
  pub(super) async fn resolve_typed_async<S: Service>(&self, ctx: &Context) -> Result<Scoped<S>, CoreError> {
    let has_seeds = ctx.has_scoped_seeds();
    if has_seeds && let Some(res) = Self::lookup_seeded_checked(ctx, S::NAME, const { hash_str_const(S::NAME) }) {
      let (val, chk) = res?;
      return Self::check_and_apply::<S, _>(ctx, S::NAME, &val, chk, |v, _| Self::to_scoped::<S>(ctx, S::NAME, v))?;
    }
    if !has_seeds && let Some(scoped) = self.try_resolve_typed_fast::<S>(ctx) {
      return Ok(scoped);
    }
    if self.has_any_overrides()
      && let Some(ov) = self.lookup_override_checked(ctx, S::NAME, const { hash_str_const(S::NAME) }, S::HAS_CHECK.then_some(typed_check_if_match::<S> as ValueCheckFn))
    {
      let ov = ov?;
      return Self::to_scoped::<S>(ctx, S::NAME, &ov.value);
    }
    self.resolve_slot_hashed_async::<S>(ctx, S::NAME, const { hash_str_const(S::NAME) }, Some(TypeId::of::<S>()), Some(TypedEntry::weak_lease_for::<S>)).await
  }
  pub(super) async fn resolve_named_scoped_async<S: Any + Send + Sync + 'static>(&self, ctx: &Context, name: &str, name_hash: u64) -> Result<Scoped<S>, CoreError> {
    if let Some(res) = self.try_seeded_or_override::<S, _>(ctx, name, name_hash, None, |v, _| Self::to_scoped::<S>(ctx, name, v)) {
      return res?;
    }
    self.resolve_slot_hashed_async::<S>(ctx, name, name_hash, None, None).await
  }
  #[cold]
  fn promote_lazy_slot(&self, binding: &Arc<ServiceBinding>, val: &AnyArc) -> Result<AnyArc, CoreError> {
    let si = self.shard_idx(binding.name_hash, binding.realm);
    let (promoted, out, old) = loop {
      let (published, dec_ver) =
        if self.decorators.get().is_some() { self.compose_for_slot(&binding.name, binding.realm, Arc::clone(val), &binding.ctx, binding.visibility)? } else { (Arc::clone(val), 0) };
      let (_w, cur) = (lock(&self.shard_locks[si]), self.by_name[si].load());
      let Some(e) = cur.get(&binding.name, binding.realm).and_then(|c| c.load_full()).filter(|e| e.binding.id == binding.id) else {
        break (false, published, None);
      };
      match &e.data {
        SlotData::Lazy(_) | SlotData::AsyncLazy(_) => {
          if self.decorator_version(&binding.name, binding.realm) != dec_ver {
            continue;
          }
          let old_val = {
            let mut bv = write(&binding.val);
            matches!(bv.0, SlotData::Lazy(_) | SlotData::AsyncLazy(_)).then(|| {
              binding.base_ver.fetch_add(1, Ordering::Release);
              std::mem::replace(&mut bv.0, SlotData::Eager(Arc::clone(val)))
            })
          };
          let written = self.write_slot(si, &cur, &binding.name, binding.realm, e.typed_key, Arc::new(SlotEntry { data: SlotData::Eager(Arc::clone(&published)), ..(*e).clone() }));
          break (true, published, Some((old_val, written)));
        }
        SlotData::Eager(existing) => break (false, Arc::clone(existing), None),
        _ => break (false, published, None),
      }
    };
    drop(old);
    if promoted && binding.ctx.fiber().is_ready() {
      self.notify_service_change(&binding.ctx, &binding.name, binding.realm, binding.visibility);
    }
    Ok(out)
  }
  #[cold]
  fn materialize_slot(&self, binding: &Arc<ServiceBinding>, lazy: &LazySlot<LazyFactoryFn>) -> Result<AnyArc, CoreError> {
    let val = lazy.get_or_init(&self.lazy_coord)?;
    self.promote_lazy_slot(binding, &val)
  }
  #[cold]
  async fn materialize_async_slot(&self, binding: &Arc<ServiceBinding>, lazy: &LazySlot<AsyncFactoryFn>) -> Result<AnyArc, CoreError> {
    let val = lazy.get_or_init_async(&self.async_coord).await?;
    self.promote_lazy_slot(binding, &val)
  }
  #[inline]
  fn populate_tls_cache(&self, ctx: &Context, l: &SlotLookup<'_>, tid: TypeId, shard_idx: usize, fast_lease: Option<FastLeaseEntry>) {
    if l.tls_meta.adm_fiber_id == u64::MAX || ctx.inner.scoped_instances.is_some() {
      return;
    }
    let is_ancestor = l.tls_meta.adm_ancestor.is_some();
    if is_ancestor && ctx.inner.root.adm_epochs(l.name_hash) != (l.tls_meta.struct_ep, l.tls_meta.svc_ep) {
      return;
    }
    let ctx_ptr = ctx.inner_ptr();
    _ = SVC_TLS_CACHE.try_with(|c| {
      if SVC_TLS_DROP_GEN.load(Ordering::Relaxed) != c.drop_gen.get() {
        c.sweep_other_registries(self.id);
      }
      let set_idx = svc_tls_set(self.id, l.name_hash, ctx_ptr);
      let (hots, colds) = (&c.hot[set_idx], &c.cold[set_idx]);
      let way_idx = if let Some(i) = (0..2).find(|&i| hots[i].ctx_ptr.get() == ctx_ptr && hots[i].tid.get() == tid && colds[i].reg_id.get() == self.id) {
        i
      } else if let Some(i) = (0..2).find(|&i| colds[i].adm_fiber_id.get() == u64::MAX) {
        i
      } else {
        let i = (c.next_way[set_idx].get() as usize) & 1;
        c.next_way[set_idx].set((i ^ 1) as u8);
        i
      };
      let (h, co) = (&hots[way_idx], &colds[way_idx]);
      co.reg_id.set(self.id);
      co.iso_id.set(l.isolate_id);
      h.tid.set(tid);
      co.realm.set(l.realm);
      co.adm_fiber_id.set(l.tls_meta.adm_fiber_id);
      co.adm_ep_tag.set(l.tls_meta.struct_ep ^ l.tls_meta.svc_ep.rotate_left(32));
      h.ctx_ptr.set(ctx_ptr);
      let base = (shard_idx as u32) | ((l.tls_meta.require_active as u32) << 31) | if is_ancestor { SVC_TLS_ANCESTOR_ADM } else { 0 };
      let (flags, w_arc) = match fast_lease {
        Some(FastLeaseEntry { shard_ver, weak, combined, skip_adm }) => {
          h.shard_ver.set(shard_ver);
          let extra = SVC_TLS_FAST_WEAK | if combined { SVC_TLS_COMBINED } else { 0 } | if skip_adm { SVC_TLS_SKIP_ADM } else { 0 };
          (base | extra, Some(weak))
        }
        None => (base, None),
      };
      co.adm_ancestor.replace(l.tls_meta.adm_ancestor.clone());
      h.weak.replace(w_arc);
      h.shard_and_flags.set(flags);
    });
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
      let Some(e) = e_guard.as_deref().filter(|e| !matches!(e.data, SlotData::Reserved) && is_vis(e)) else { return Ok(None) };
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
        let Some((chain, td, checks)) = self.resolve_alias_or_err(ctx, target.override_mode, &binding, check, (&alias_target, target_hash, target_realm), is_vis)? else {
          return Ok(None);
        };
        let target_b = Arc::clone(chain.terminal());
        if target.allow_unmaterialized_lazy && !matches!(td, SlotData::StaleEager) && (checks.is_empty() || (td.is_deferred() && td.defers_check())) {
          return on_found(&target_b, Some(chain), None, None, typed_key, Some(true)).map(Some);
        }
        let raw = self.materialize_data(ctx, &target_b, td)?.map(|v| self.apply_alias_decorators(&chain, v)).transpose()?;
        let Some(val) = Self::verify_checks_and_return(&checks, raw, ctx, target.name)? else {
          return Ok(None);
        };
        on_found(&target_b, Some(chain), Some(&val), None, typed_key, Some(true)).map(Some)
      }
      other => {
        let slow_alias = matches!(other, SlotData::Lazy(_) | SlotData::StaleEager).then_some(false);
        let Some(val) = self.materialize_data(ctx, &binding, other)? else { return Ok(None) };
        on_found(&binding, None, Some(&val), check, typed_key, slow_alias).map(Some)
      }
    }
  }
  #[inline(always)]
  fn lookup_typed_and_cache(&self, ctx: &Context, si: usize, l: &SlotLookup<'_>) -> Option<Option<(AnyArc, Option<ValueCheckFn>)>> {
    let tid = l.typed?;
    let allow_cache = !self.has_shard_overrides(si);
    self
      .with_typed_entry::<true, _, _>(si, tid, l.realm, (), |e, ver, ()| {
        if !entry_visible_to(e.provider_is_root, e.visibility, &e.provider, &e.binding, ctx) {
          return Ok(None);
        }
        if allow_cache && !e.binding.is_closing() && provider_visible_to(e.provider_is_root, e.visibility, &e.provider, ctx) {
          let always_vis = e.provider_is_root || (e.visibility == ServiceVisibility::Public && e.provider.is_derived_root() && e.provider.is_ready()) || e.provider.is_ancestor_of(ctx.fiber());
          let fast_lease = (always_vis && e.check.is_none() && (ver & TYPED_VER_HAS_OVERRIDES) == 0 && self.by_type[si].ver.load(Ordering::Acquire) == ver)
            .then(|| {
              let shard = SVC_TLS_CACHE.try_with(SvcTlsCache::lease_shard).unwrap_or(0);
              let skip_adm = l.tls_meta.adm_ancestor.is_none() && (ctx.inner.is_root_fiber || ctx.inner.is_derived_root || ctx.ptr_eq(&e.provider_ctx));
              l.make_lease.and_then(|mk| mk(e, shard, ctx)).map(|(weak, combined)| FastLeaseEntry { shard_ver: ver, weak, combined, skip_adm })
            })
            .flatten();
          self.populate_tls_cache(ctx, l, tid, si, fast_lease);
        }
        Ok(Some((Arc::clone(&e.value), e.check)))
      })
      .ok()
  }
  #[inline]
  fn cache_slow_typed(&self, ctx: &Context, si: usize, l: &SlotLookup<'_>, typed_key: Option<TypeId>, slow_alias: Option<bool>) {
    if !self.has_shard_overrides(si)
      && let Some(via_alias) = slow_alias
      && let Some(tid) = l.typed.filter(|&t| typed_key == Some(t) && (!via_alias || self.by_type[si].map.load().get(&(t, l.realm)).is_some_and(|c| c.load().is_some())))
    {
      self.populate_tls_cache(ctx, l, tid, si, None);
    }
  }
  #[inline(always)]
  fn prepare_slot_lookup(ctx: &Context, name: &str, name_hash: u64) -> Result<PreparedSlotLookup, CoreError> {
    if ctx.inner.is_root_fiber {
      return Ok((
        if ctx.inner.isolate_id == 0 { RealmId::SHARED } else { ctx.realm_id(name) },
        TlsCacheMeta { adm_fiber_id: 0, struct_ep: 0, svc_ep: 0, require_active: false, adm_ancestor: None },
        None,
      ));
    }
    if ctx.inner.is_derived_root {
      let fiber = ctx.fiber();
      if !fiber.is_active_or_unloading() {
        return Err(CoreError::InactiveContext(name.to_owned()));
      }
      return Ok((ctx.realm_id(name), TlsCacheMeta { adm_fiber_id: fiber.id(), struct_ep: 0, svc_ep: 0, require_active: true, adm_ancestor: None }, Some(fiber.clone())));
    }
    if ctx.fiber().state() == FiberState::Disposed {
      return Err(CoreError::InactiveContext(name.to_owned()));
    }
    let ((realm, iso_ver), (struct_ep, svc_ep)) = (ctx.realm_and_version(name), ctx.inner.root.adm_epochs(name_hash));
    let adm = resolve_admission(ctx, name, realm, iso_ver);
    let (af, opt) = adm.as_ref(ctx.fiber()).ok_or_else(|| CoreError::NotInjected(name.to_owned()))?;
    if af.is_some_and(|f_adm| !opt && !f_adm.is_active_or_unloading()) {
      return Err(CoreError::InactiveContext(name.to_owned()));
    }
    Ok((realm, TlsCacheMeta::from_admission(&adm, ctx.fiber().id(), struct_ep, svc_ep), af.cloned()))
  }
  fn resolve_bound_dep(af: Option<&Fiber>, name: &str, realm: RealmId) -> Result<(BindingChain, SlotData, HopChecks), CoreError> {
    let miss = || CoreError::NotProvided(name.to_owned());
    let chain = af.and_then(|af| af.bound_dependency_chain(name, realm)).ok_or_else(miss)?;
    let mut checks = empty_hop_checks();
    for hop in chain.iter() {
      if let Some(c) = read(&hop.val).2 {
        checks.push(c);
      }
    }
    let slot = match &read(&chain.terminal().val).0 {
      SlotData::Alias { .. } => return Err(miss()),
      other => other.clone(),
    };
    Ok((chain, slot, checks))
  }
  #[inline]
  fn with_slot_and_cache<R>(&self, ctx: &Context, l: &SlotLookup<'_>, f: impl FnOnce(&AnyArc, Option<ValueCheckFn>) -> Result<R, CoreError>) -> Result<Option<R>, CoreError> {
    let si = self.shard_idx(l.name_hash, l.realm);
    if let Some(hit) = self.lookup_typed_and_cache(ctx, si, l) {
      return hit.map(|(val, chk)| f(&val, chk)).transpose();
    }
    self.resolve_named_slot(
      ctx,
      NamedSlotLookup { shard_idx: si, name: l.name, realm: l.realm, allow_unmaterialized_lazy: false, override_mode: OverrideMode::Normal },
      |e| binding_visible_to(e, ctx),
      |_, _, val, chk, typed_key, slow_alias| {
        self.cache_slow_typed(ctx, si, l, typed_key, slow_alias);
        f(val.ok_or_else(|| CoreError::NotProvided(l.name.to_owned()))?, chk)
      },
    )
  }
  fn finalize_bound_dep(&self, ctx: &Context, name: &str, chain: &BindingChain, checks: &HopChecks, is_eager: bool, materialized: Option<AnyArc>) -> Result<AnyArc, CoreError> {
    let bound = chain.terminal();
    let raw = match materialized {
      Some(v) => {
        let v = if is_eager { self.apply_decorators(&bound.name, bound.realm, v, &bound.ctx, bound.visibility)? } else { v };
        Some(self.apply_alias_decorators(chain, v)?)
      }
      None => None,
    };
    Self::verify_checks_and_return(checks, raw, ctx, name)?.ok_or_else(|| CoreError::NotProvided(name.to_owned()))
  }
  #[inline]
  fn resolve_slot_hashed<R>(
    &self, ctx: &Context, name: &str, name_hash: u64, typed: Option<TypeId>, make_lease: Option<MakeLeaseFn>, f: impl FnOnce(&AnyArc, Option<ValueCheckFn>) -> Result<R, CoreError>,
  ) -> Result<R, CoreError> {
    let (realm, tls_meta, af) = Self::prepare_slot_lookup(ctx, name, name_hash)?;
    let miss = || CoreError::NotProvided(name.to_owned());
    let mut f = Some(f);
    let lookup = SlotLookup { name, name_hash, typed, make_lease, realm, isolate_id: ctx.inner.isolate_id, tls_meta };
    if let Some(res) = self.with_slot_and_cache(ctx, &lookup, |val, chk| f.take().ok_or_else(miss)?(val, chk))? {
      return Ok(res);
    }
    let (chain, slot, checks) = Self::resolve_bound_dep(af.as_ref(), name, realm)?;
    let is_eager = matches!(slot, SlotData::Eager(_));
    let materialized = self.materialize_data(ctx, chain.terminal(), slot)?;
    let val = self.finalize_bound_dep(ctx, name, &chain, &checks, is_eager, materialized)?;
    f.ok_or_else(miss)?(&val, None)
  }
  fn load_async_slot_target(&self, ctx: &Context, si: usize, name: &str, realm: RealmId) -> Result<Option<AsyncSlotTarget>, CoreError> {
    let loaded = {
      let guard = self.by_name[si].load();
      guard
        .get(name, realm)
        .and_then(|c| c.load_full())
        .filter(|e| !matches!(e.data, SlotData::Reserved) && binding_visible_to(e, ctx))
        .map(|e| (Arc::clone(&e.binding), e.data.clone(), e.check, e.typed_key))
    };
    let Some((binding, data, check, typed_key)) = loaded else { return Ok(None) };
    match data {
      SlotData::Alias { target, target_hash, target_realm } => {
        Ok(self.resolve_alias_or_err(ctx, OverrideMode::Normal, &binding, check, (&target, target_hash, target_realm), |e| binding_visible_to(e, ctx))?.map(|(chain, data, checks)| AsyncSlotTarget {
          binding: Arc::clone(chain.terminal()),
          chain: Some(chain),
          data,
          checks,
          value_check: None,
          typed_key,
          slow_alias: Some(true),
        }))
      }
      other => {
        let slow_alias = matches!(other, SlotData::Lazy(_) | SlotData::AsyncLazy(_) | SlotData::StaleEager).then_some(false);
        Ok(Some(AsyncSlotTarget { binding, chain: None, data: other, checks: empty_hop_checks(), value_check: check, typed_key, slow_alias }))
      }
    }
  }
  async fn resolve_slot_hashed_async<T: Any + Send + Sync + 'static>(
    &self, ctx: &Context, name: &str, name_hash: u64, typed: Option<TypeId>, make_lease: Option<MakeLeaseFn>,
  ) -> Result<Scoped<T>, CoreError> {
    let (realm, tls_meta, af_opt) = Self::prepare_slot_lookup(ctx, name, name_hash)?;
    let l = SlotLookup { name, name_hash, typed, make_lease, realm, isolate_id: ctx.inner.isolate_id, tls_meta };
    let si = self.shard_idx(name_hash, realm);
    let to_scoped = |val: &AnyArc, chk| Self::check_and_apply::<T, _>(ctx, name, val, chk, |v, _| Self::to_scoped::<T>(ctx, name, v))?;
    if let Some(Some((val, chk))) = self.lookup_typed_and_cache(ctx, si, &l) {
      return to_scoped(&val, chk);
    }
    if let Some(AsyncSlotTarget { binding: bound, chain, data, checks, value_check: chk, typed_key, slow_alias }) = self.load_async_slot_target(ctx, si, name, realm)? {
      let raw = match (self.materialize_data_async(ctx, &bound, data).await?, &chain) {
        (Some(v), Some(ch)) => Some(self.apply_alias_decorators(ch, v)?),
        (other, _) => other,
      };
      if let Some(val) = Self::verify_checks_and_return(&checks, raw, ctx, name)? {
        self.cache_slow_typed(ctx, si, &l, typed_key, slow_alias);
        return to_scoped(&val, chk);
      }
    }
    let (chain, slot, checks) = Self::resolve_bound_dep(af_opt.as_ref(), name, realm)?;
    let is_eager = matches!(slot, SlotData::Eager(_));
    let materialized = self.materialize_data_async(ctx, chain.terminal(), slot).await?;
    let val = self.finalize_bound_dep(ctx, name, &chain, &checks, is_eager, materialized)?;
    to_scoped(&val, None)
  }
}
