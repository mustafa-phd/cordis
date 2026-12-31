use super::{
  CombinedLease, Scoped, Service, ValueCheckFn,
  init::{AsyncFactoryFn, LazyFactoryFn, LazySlot},
  registry::{
    BindingChain, HopChecks, MakeWeakFn, NamedSlotLookup, PreparedSlotLookup, SVC_SHARDS, SVC_TLS_ANCESTOR_ADM, SVC_TLS_CACHE, SVC_TLS_COMBINED, SVC_TLS_FAST_WEAK, SVC_TLS_SKIP_ADM, ServiceBinding,
    ServiceRegistryInner, SlotData, SlotEntry, SlotLookup, SvcTlsSlot, TlsCacheMeta, TypedEntry, empty_hop_checks, provider_visible_to, svc_tls_set,
  },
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
enum FastOwnedHit<S: ?Sized> {
  Leased(Arc<CachePadded<Arc<S>>>),
  Bucket(usize, RealmId, usize),
}

impl ServiceRegistryInner {
  #[inline(always)]
  fn ancestor_adm_alive(sl: &SvcTlsSlot) -> bool {
    sl.adm_ancestor.borrow().as_ref().and_then(WeakFiber::upgrade).is_some_and(|f| f.is_active_or_unloading())
  }
  #[inline(always)]
  fn check_tls_adm(sl: &SvcTlsSlot, sf: u32, fiber: &Fiber) -> bool {
    if (sf & SVC_TLS_ANCESTOR_ADM) != 0 { fiber.state() != FiberState::Disposed && ((sf >> 31) == 0 || Self::ancestor_adm_alive(sl)) } else { (sf >> 31) == 0 || fiber.is_active_or_unloading() }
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
  fn tls_lookup<S: Service, R>(
    &self, ctx: &Context, use_tls_for_root: bool, on_hit: impl FnOnce(&SvcTlsSlot, usize, u32, usize) -> Option<R>, on_root_uniso: impl FnOnce(usize) -> Option<R>,
  ) -> Option<R> {
    let (name_hash, tid, iso_id, ctx_ptr) = (const { hash_str_const(S::NAME) }, TypeId::of::<S>(), ctx.inner.isolate_id, ctx.inner_ptr());
    if ctx.inner.is_root_fiber {
      if iso_id == 0 && !use_tls_for_root {
        return on_root_uniso(self.shard_idx(name_hash, RealmId::SHARED));
      }
      let set_idx = svc_tls_set(self.id, name_hash, ctx_ptr);
      return SVC_TLS_CACHE
        .try_with(|c| {
          for sl in &c.sets[set_idx].ways {
            if sl.ctx_ptr.get() == ctx_ptr && sl.iso_id.get() == iso_id && sl.reg_id.get() == self.id && sl.tid.get() == tid {
              let sf = sl.shard_and_flags.get();
              return on_hit(sl, (sf as usize) & (SVC_SHARDS - 1), sf, c.lease_shard());
            }
          }
          None
        })
        .ok()
        .flatten();
    }
    let (fiber, set_idx) = (ctx.fiber(), svc_tls_set(self.id, name_hash, ctx_ptr));
    let fid = fiber.id();
    if ctx.inner.is_derived_root {
      return SVC_TLS_CACHE
        .try_with(|c| {
          for sl in &c.sets[set_idx].ways {
            if sl.ctx_ptr.get() == ctx_ptr && sl.iso_id.get() == iso_id && sl.reg_id.get() == self.id && sl.tid.get() == tid && sl.adm_fiber_id.get() == fid && fiber.is_active_or_unloading() {
              let sf = sl.shard_and_flags.get();
              return on_hit(sl, (sf as usize) & (SVC_SHARDS - 1), sf, c.lease_shard());
            }
          }
          None
        })
        .ok()
        .flatten();
    }
    let (se, ve) = ctx.inner.root.adm_epochs(name_hash);
    let ep_tag = se ^ ve.rotate_left(32);
    SVC_TLS_CACHE
      .try_with(|c| {
        for sl in &c.sets[set_idx].ways {
          if sl.ctx_ptr.get() == ctx_ptr && sl.iso_id.get() == iso_id && sl.reg_id.get() == self.id && sl.tid.get() == tid && sl.adm_fiber_id.get() == fid && sl.adm_ep_tag.get() == ep_tag {
            let sf = sl.shard_and_flags.get();
            if Self::check_tls_adm(sl, sf, fiber) {
              return on_hit(sl, (sf as usize) & (SVC_SHARDS - 1), sf, c.lease_shard());
            }
          }
        }
        None
      })
      .ok()
      .flatten()
  }
  #[inline(always)]
  fn fast_typed_slot<S: Service>(&self, ctx: &Context) -> Option<(usize, RealmId)> {
    self.tls_lookup::<S, _>(ctx, false, |sl, si, _, _| Some((si, sl.realm.get())), |si| Some((si, RealmId::SHARED)))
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
  fn materialize_data(&self, ctx: &Context, binding: &Arc<ServiceBinding>, data: SlotData) -> Result<Option<AnyArc>, CoreError> {
    match data {
      SlotData::Eager(v) => Ok(Some(v)),
      SlotData::StaleEager => self.recompose_stale_eager(binding).map(Some),
      SlotData::Lazy(lazy) => self.materialize_slot(binding, &lazy).map(Some),
      SlotData::Transient(transient) => self.apply_decorators(&binding.name, binding.realm, transient.create()?).map(Some),
      SlotData::Scoped(scoped) => self.apply_decorators(&binding.name, binding.realm, scoped.get_or_init_scoped(ctx, &self.lazy_coord)?).map(Some),
      SlotData::AsyncLazy(_) | SlotData::AsyncTransient(_) | SlotData::AsyncScoped(_) => Err(CoreError::AsyncResolutionRequired(binding.name.as_ref().to_owned())),
      SlotData::Alias { .. } => Ok(None),
    }
  }
  async fn materialize_data_async(&self, ctx: &Context, binding: &Arc<ServiceBinding>, data: SlotData) -> Result<Option<AnyArc>, CoreError> {
    match data {
      SlotData::AsyncLazy(lazy) => self.materialize_async_slot(binding, &lazy).await.map(Some),
      SlotData::AsyncTransient(transient) => self.apply_decorators(&binding.name, binding.realm, transient.create_async().await?).map(Some),
      SlotData::AsyncScoped(scoped) => self.apply_decorators(&binding.name, binding.realm, scoped.get_or_init_scoped_async(ctx, &self.async_coord).await?).map(Some),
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
  fn lookup_typed_bucket<S: Service, R, F: FnOnce(&AnyArc, &S) -> R>(&self, ctx: &Context, si: usize, realm: RealmId, f: F) -> Result<R, F> {
    self.with_typed_entry::<false, _, _>(si, TypeId::of::<S>(), realm, f, |e, _, f| {
      if provider_visible_to(e.provider_is_root, &e.provider, ctx)
        && (!S::HAS_CHECK || e.check.is_none() || e.value.downcast_ref::<S>().is_some_and(|s| s.check(ctx)))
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
      .with_typed_entry::<false, _, _>(si, TypeId::of::<S>(), realm, (), |e, _, ()| {
        Ok(
          (provider_visible_to(e.provider_is_root, &e.provider, ctx) && (!S::HAS_CHECK || e.check.is_none() || e.value.downcast_ref::<S>().is_some_and(|s| s.check(ctx))))
            .then(|| e.lease_for::<S>(shard).map(Arc::clone))
            .flatten(),
        )
      })
      .ok()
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
  fn upgrade_slot_weak(sl: &SvcTlsSlot) -> Option<AnyArc> {
    sl.weak.borrow().as_ref().and_then(Weak::upgrade)
  }
  #[inline(always)]
  fn try_tls_leased_or_bucket<S: Service>(&self, sl: &SvcTlsSlot, si: usize, sf: u32, lease_shard: usize) -> FastOwnedHit<S> {
    if !S::HAS_CHECK
      && (sf & SVC_TLS_FAST_WEAK) != 0
      && (sf & SVC_TLS_COMBINED) == 0
      && self.by_type[si].ver.load(Ordering::Acquire) == sl.shard_ver.get()
      && let Some(Ok(lease)) = Self::upgrade_slot_weak(sl).map(Arc::downcast::<CachePadded<Arc<S>>>)
    {
      return FastOwnedHit::Leased(lease);
    }
    FastOwnedHit::Bucket(si, sl.realm.get(), lease_shard)
  }
  #[cold]
  #[inline(never)]
  fn try_resolve_typed_non_combined<S: Service>(&self, ctx: &Context, name_hash: u64, tid: TypeId, iso_id: u64, ctx_ptr: usize, set_idx: usize) -> Option<Scoped<S>> {
    let hit = SVC_TLS_CACHE
      .try_with(|c| {
        for sl in &c.sets[set_idx].ways {
          let sf = sl.shard_and_flags.get();
          if (sf & SVC_TLS_COMBINED) != 0 || sl.ctx_ptr.get() != ctx_ptr || sl.iso_id.get() != iso_id || sl.reg_id.get() != self.id || sl.tid.get() != tid {
            continue;
          }
          let si = (sf as usize) & (SVC_SHARDS - 1);
          if ctx.inner.is_root_fiber {
            return Some(self.try_tls_leased_or_bucket::<S>(sl, si, sf, c.lease_shard()));
          }
          let fiber = ctx.fiber();
          if sl.adm_fiber_id.get() != fiber.id() {
            continue;
          }
          let adm_ok = if ctx.inner.is_derived_root {
            fiber.is_active_or_unloading()
          } else {
            let (se, ve) = ctx.inner.root.adm_epochs(name_hash);
            sl.adm_ep_tag.get() == (se ^ ve.rotate_left(32)) && Self::check_tls_adm(sl, sf, fiber)
          };
          if adm_ok {
            return Some(self.try_tls_leased_or_bucket::<S>(sl, si, sf, c.lease_shard()));
          }
        }
        None
      })
      .ok()
      .flatten();
    match hit {
      Some(FastOwnedHit::Leased(lease)) => Some(Scoped::from_leased(lease, ctx.clone())),
      Some(FastOwnedHit::Bucket(si, realm, lease_shard)) => self.lookup_typed_bucket_leased::<S>(ctx, si, realm, lease_shard).map(|lease| Scoped::from_leased(lease, ctx.clone())),
      _ => None,
    }
  }
  #[inline(always)]
  fn check_fast_slot<S: Service>(&self, ctx: &Context, sl: &SvcTlsSlot, name_hash: u64, tid: TypeId, iso_id: u64, ctx_ptr: usize) -> Option<Scoped<S>> {
    let sf = sl.shard_and_flags.get();
    if (sf & SVC_TLS_FAST_WEAK) != 0 && sl.ctx_ptr.get() == ctx_ptr && sl.tid.get() == tid && sl.adm_fiber_id.get() != u64::MAX {
      let is_combined = (sf & SVC_TLS_COMBINED) != 0;
      if !is_combined {
        let fid_ok = if ctx.inner.is_root_fiber { sl.adm_fiber_id.get() == 0 } else { sl.adm_fiber_id.get() == ctx.fiber().id() };
        if !fid_ok || sl.iso_id.get() != iso_id || sl.reg_id.get() != self.id {
          return None;
        }
      }
      let si = (sf as usize) & (SVC_SHARDS - 1);
      let ok = if (sf & SVC_TLS_SKIP_ADM) != 0 {
        ((sf >> 31) == 0 || ctx.fiber().is_active_or_unloading()) && self.by_type[si].ver.load(Ordering::Acquire) == sl.shard_ver.get()
      } else {
        let (se, ve) = ctx.inner.root.adm_epochs(name_hash);
        sl.adm_ep_tag.get() == (se ^ ve.rotate_left(32)) && Self::check_tls_adm(sl, sf, ctx.fiber()) && self.by_type[si].ver.load(Ordering::Acquire) == sl.shard_ver.get()
      };
      if ok {
        if is_combined {
          if let Some(Ok(comb)) = Self::upgrade_slot_weak(sl).map(Arc::downcast::<CachePadded<CombinedLease<S>>>) {
            return Some(Scoped::from_combined(comb));
          }
        } else if let Some(Ok(lease)) = Self::upgrade_slot_weak(sl).map(Arc::downcast::<CachePadded<Arc<S>>>) {
          return Some(Scoped::from_leased(lease, ctx.clone()));
        }
      }
    }
    None
  }
  #[inline(never)]
  fn check_fast_way1<S: Service>(&self, ctx: &Context, sl: &SvcTlsSlot, name_hash: u64, tid: TypeId, iso_id: u64, ctx_ptr: usize) -> Option<Scoped<S>> {
    self.check_fast_slot::<S>(ctx, sl, name_hash, tid, iso_id, ctx_ptr)
  }
  #[inline(always)]
  fn try_resolve_typed_fast<S: Service>(&self, ctx: &Context) -> Option<Scoped<S>> {
    let (name_hash, tid, iso_id, ctx_ptr) = (const { hash_str_const(S::NAME) }, TypeId::of::<S>(), ctx.inner.isolate_id, ctx.inner_ptr());
    let set_idx = svc_tls_set(self.id, name_hash, ctx_ptr);
    if !S::HAS_CHECK {
      let fast = SVC_TLS_CACHE
        .try_with(|c| {
          let ways = &c.sets[set_idx].ways;
          if let Some(hit) = self.check_fast_slot::<S>(ctx, &ways[0], name_hash, tid, iso_id, ctx_ptr) {
            return Some(hit);
          }
          self.check_fast_way1::<S>(ctx, &ways[1], name_hash, tid, iso_id, ctx_ptr)
        })
        .ok()
        .flatten();
      if fast.is_some() {
        return fast;
      }
    }
    self.try_resolve_typed_non_combined::<S>(ctx, name_hash, tid, iso_id, ctx_ptr, set_idx)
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
  #[cold]
  fn promote_lazy_slot(&self, binding: &Arc<ServiceBinding>, val: &AnyArc) -> Result<AnyArc, CoreError> {
    let si = self.shard_idx(binding.name_hash, binding.realm);
    let (promoted, out, old) = loop {
      let (published, dec_ver) = if self.decorators.get().is_some() { self.compose_for_slot(&binding.name, binding.realm, Arc::clone(val))? } else { (Arc::clone(val), 0) };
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
      self.notify_service_change(&binding.ctx, &binding.name, binding.realm);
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
  fn populate_tls_cache(&self, ctx: &Context, l: &SlotLookup<'_>, tid: TypeId, shard_idx: usize, fast_weak: Option<(u64, Weak<dyn Any + Send + Sync>, bool, bool)>) {
    if l.tls_meta.adm_fiber_id == u64::MAX {
      return;
    }
    let is_ancestor = l.tls_meta.adm_ancestor.is_some();
    if is_ancestor && ctx.inner.root.adm_epochs(l.name_hash) != (l.tls_meta.struct_ep, l.tls_meta.svc_ep) {
      return;
    }
    let ctx_ptr = ctx.inner_ptr();
    _ = SVC_TLS_CACHE.try_with(|c| {
      let set = &c.sets[svc_tls_set(self.id, l.name_hash, ctx_ptr)];
      let way_idx = if let Some(i) = set.ways.iter().position(|w| w.ctx_ptr.get() == ctx_ptr && w.tid.get() == tid && w.reg_id.get() == self.id) {
        i
      } else if let Some(i) = set.ways.iter().position(|w| w.adm_fiber_id.get() == u64::MAX) {
        i
      } else {
        let i = (set.next_way.get() as usize) & 1;
        set.next_way.set((i ^ 1) as u8);
        i
      };
      let sl = &set.ways[way_idx];
      sl.reg_id.set(self.id);
      sl.iso_id.set(l.isolate_id);
      sl.tid.set(tid);
      sl.realm.set(l.realm);
      sl.adm_fiber_id.set(l.tls_meta.adm_fiber_id);
      sl.adm_ep_tag.set(l.tls_meta.struct_ep ^ l.tls_meta.svc_ep.rotate_left(32));
      sl.ctx_ptr.set(ctx_ptr);
      let base = (shard_idx as u32) | ((l.tls_meta.require_active as u32) << 31) | if is_ancestor { SVC_TLS_ANCESTOR_ADM } else { 0 };
      let (flags, w) = match fast_weak {
        Some((ver, w, combined, skip_adm)) => {
          sl.shard_ver.set(ver);
          let extra = SVC_TLS_FAST_WEAK | if combined { SVC_TLS_COMBINED } else { 0 } | if skip_adm { SVC_TLS_SKIP_ADM } else { 0 };
          (base | extra, Some(w))
        }
        None => (base, None),
      };
      sl.adm_ancestor.replace(l.tls_meta.adm_ancestor.clone());
      sl.weak.replace(w);
      sl.shard_and_flags.set(flags);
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
    self
      .with_typed_entry::<true, _, _>(si, tid, l.realm, (), |e, ver, ()| {
        if !provider_visible_to(e.provider_is_root, &e.provider, ctx) {
          return Ok(None);
        }
        let always_vis = e.provider_is_root || (e.provider.is_derived_root() && e.provider.is_ready()) || e.provider.is_ancestor_of(ctx.fiber());
        let fast_weak = (always_vis && e.check.is_none() && self.by_type[si].ver.load(Ordering::Acquire) == ver)
          .then(|| {
            let shard = SVC_TLS_CACHE.try_with(super::registry::SvcTlsCache::lease_shard).unwrap_or(0);
            let skip_adm = l.tls_meta.adm_ancestor.is_none() && (ctx.inner.is_root_fiber || ctx.inner.is_derived_root || ctx.ptr_eq(&e.provider_ctx));
            l.make_weak.and_then(|mk| mk(e, shard, ctx)).map(|(w, combined)| (ver, w, combined, skip_adm))
          })
          .flatten();
        self.populate_tls_cache(ctx, l, tid, si, fast_weak);
        Ok(Some((Arc::clone(&e.value), e.check)))
      })
      .ok()
  }
  #[inline]
  fn cache_slow_typed(&self, ctx: &Context, si: usize, l: &SlotLookup<'_>, typed_key: Option<TypeId>, slow_alias: Option<bool>) {
    if let Some(via_alias) = slow_alias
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
    Ok((realm, adm.tls_cache_meta(ctx.fiber().id(), struct_ep, svc_ep), af.cloned()))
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
      NamedSlotLookup { shard_idx: si, name: l.name, realm: l.realm, allow_unmaterialized_lazy: false },
      |e| provider_visible_to(e.provider_is_root, &e.provider, ctx),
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
        let v = if is_eager { self.apply_decorators(&bound.name, bound.realm, v)? } else { v };
        Some(self.apply_alias_decorators(chain, v)?)
      }
      None => None,
    };
    Self::verify_checks_and_return(checks, raw, ctx, name)?.ok_or_else(|| CoreError::NotProvided(name.to_owned()))
  }
  #[inline]
  fn resolve_slot_hashed<R>(
    &self, ctx: &Context, name: &str, name_hash: u64, typed: Option<TypeId>, make_weak: Option<MakeWeakFn>, f: impl FnOnce(&AnyArc, Option<ValueCheckFn>) -> Result<R, CoreError>,
  ) -> Result<R, CoreError> {
    let (realm, tls_meta, af) = Self::prepare_slot_lookup(ctx, name, name_hash)?;
    let miss = || CoreError::NotProvided(name.to_owned());
    let mut f = Some(f);
    let lookup = SlotLookup { name, name_hash, typed, make_weak, realm, isolate_id: ctx.inner.isolate_id, tls_meta };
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
      guard.get(name, realm).and_then(|c| c.load_full()).filter(|e| provider_visible_to(e.provider_is_root, &e.provider, ctx)).map(|e| (Arc::clone(&e.binding), e.data.clone(), e.check, e.typed_key))
    };
    let Some((binding, data, check, typed_key)) = loaded else { return Ok(None) };
    match data {
      SlotData::Alias { target, target_hash, target_realm } => Ok(
        self
          .resolve_alias_or_err(ctx, &binding, check, (&target, target_hash, target_realm), |e| provider_visible_to(e.provider_is_root, &e.provider, ctx))?
          .map(|(chain, data, checks)| AsyncSlotTarget { binding: Arc::clone(chain.terminal()), chain: Some(chain), data, checks, value_check: None, typed_key, slow_alias: Some(true) }),
      ),
      other => {
        let slow_alias = matches!(other, SlotData::Lazy(_) | SlotData::AsyncLazy(_) | SlotData::StaleEager).then_some(false);
        Ok(Some(AsyncSlotTarget { binding, chain: None, data: other, checks: empty_hop_checks(), value_check: check, typed_key, slow_alias }))
      }
    }
  }
  async fn resolve_slot_hashed_async<T: Any + Send + Sync + 'static>(
    &self, ctx: &Context, name: &str, name_hash: u64, typed: Option<TypeId>, make_weak: Option<MakeWeakFn>,
  ) -> Result<Scoped<T>, CoreError> {
    let (realm, tls_meta, af_opt) = Self::prepare_slot_lookup(ctx, name, name_hash)?;
    let l = SlotLookup { name, name_hash, typed, make_weak, realm, isolate_id: ctx.inner.isolate_id, tls_meta };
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
