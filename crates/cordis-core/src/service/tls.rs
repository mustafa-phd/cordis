use super::{
  CombinedLease, Service, ServiceVisibility, ValueCheckFn,
  binding::{ServiceBinding, SlotEntry},
};
use crate::{
  context::{Context, LEASE_SHARDS},
  fiber::{Fiber, WeakFiber},
  reflect::{AdmResolution, RealmId},
  utils::{
    AnyArc, CachePadded, FAST_HASH_K, FastMap, HASH_GOLDEN_RATIO, RealmMap, SingleOrMap,
    lock::{read, write},
  },
};
use arc_swap::{ArcSwap, ArcSwapOption};
use std::{
  any::{Any, TypeId},
  cell::{Cell, RefCell},
  collections::VecDeque,
  sync::{
    Arc, LazyLock, OnceLock, RwLock, Weak,
    atomic::{AtomicU64, Ordering},
  },
};

pub(super) const SVC_SHARDS: usize = 128;
pub(super) const SVC_TLS_SETS: usize = 16;
const SVC_TLS_WAYS: usize = 2;
pub(super) static SVC_TLS_DROP_GEN: AtomicU64 = AtomicU64::new(0);

pub(super) const SVC_TLS_FAST_WEAK: u32 = 1 << 30;
pub(super) const SVC_TLS_COMBINED: u32 = 1 << 29;
pub(super) const SVC_TLS_SKIP_ADM: u32 = 1 << 28;
pub(super) const SVC_TLS_ANCESTOR_ADM: u32 = 1 << 27;

#[inline(always)]
pub(super) fn svc_tls_set(reg_id: u64, name_hash: u64, ctx_ptr: usize) -> usize {
  let h = reg_id.wrapping_mul(HASH_GOLDEN_RATIO) ^ name_hash ^ ((ctx_ptr as u64) >> 4).wrapping_mul(FAST_HASH_K);
  ((h ^ (h >> 32)) as usize) & (SVC_TLS_SETS - 1)
}

pub(super) struct SvcTlsHot {
  pub(super) ctx_ptr: Cell<usize>,
  pub(super) tid: Cell<TypeId>,
  pub(super) shard_ver: Cell<u64>,
  pub(super) shard_and_flags: Cell<u32>,
  pub(super) weak: RefCell<Option<Weak<dyn Any + Send + Sync>>>,
}
const _: () = assert!(size_of::<SvcTlsHot>() <= 64);
impl SvcTlsHot {
  const fn empty() -> Self {
    Self { ctx_ptr: Cell::new(0), tid: Cell::new(TypeId::of::<()>()), shard_ver: Cell::new(0), shard_and_flags: Cell::new(0), weak: RefCell::new(None) }
  }
}

pub(super) struct SvcTlsCold {
  pub(super) reg_id: Cell<u64>,
  pub(super) iso_id: Cell<u64>,
  pub(super) realm: Cell<RealmId>,
  pub(super) adm_fiber_id: Cell<u64>,
  pub(super) adm_ep_tag: Cell<u64>,
  pub(super) adm_ancestor: RefCell<Option<WeakFiber>>,
}
impl SvcTlsCold {
  const fn empty() -> Self {
    Self { reg_id: Cell::new(0), iso_id: Cell::new(0), realm: Cell::new(RealmId::SHARED), adm_fiber_id: Cell::new(u64::MAX), adm_ep_tag: Cell::new(0), adm_ancestor: RefCell::new(None) }
  }
}

pub(super) struct SvcTlsCache {
  lease_shard: Cell<u8>,
  pub(super) drop_gen: Cell<u64>,
  pub(super) next_way: [Cell<u8>; SVC_TLS_SETS],
  pub(super) hot: [[SvcTlsHot; SVC_TLS_WAYS]; SVC_TLS_SETS],
  pub(super) cold: [[SvcTlsCold; SVC_TLS_WAYS]; SVC_TLS_SETS],
}
impl SvcTlsCache {
  const fn empty() -> Self {
    Self {
      lease_shard: Cell::new(u8::MAX),
      drop_gen: Cell::new(0),
      next_way: [const { Cell::new(0) }; SVC_TLS_SETS],
      hot: [const { [const { SvcTlsHot::empty() }; SVC_TLS_WAYS] }; SVC_TLS_SETS],
      cold: [const { [const { SvcTlsCold::empty() }; SVC_TLS_WAYS] }; SVC_TLS_SETS],
    }
  }
  #[inline]
  fn clear_entry(&self, si: usize, wi: usize) -> bool {
    let Ok(mut g) = self.hot[si][wi].weak.try_borrow_mut() else { return false };
    *g = None;
    self.hot[si][wi].ctx_ptr.set(0);
    self.hot[si][wi].shard_and_flags.set(0);
    self.cold[si][wi].reg_id.set(0);
    self.cold[si][wi].adm_fiber_id.set(u64::MAX);
    _ = self.cold[si][wi].adm_ancestor.try_borrow_mut().map(|mut a| *a = None);
    true
  }
  #[cold]
  #[inline(never)]
  pub(super) fn clear_registry(&self, reg_id: u64) {
    for si in 0..SVC_TLS_SETS {
      for wi in 0..SVC_TLS_WAYS {
        if self.cold[si][wi].reg_id.get() == reg_id {
          _ = self.clear_entry(si, wi);
        }
      }
    }
  }
  #[cold]
  #[inline(never)]
  pub(super) fn sweep_other_registries(&self, keep_reg_id: u64) {
    let gen_now = SVC_TLS_DROP_GEN.load(Ordering::Acquire);
    let mut all_swept = true;
    for si in 0..SVC_TLS_SETS {
      for wi in 0..SVC_TLS_WAYS {
        let rid = self.cold[si][wi].reg_id.get();
        if rid != 0 && rid != keep_reg_id && !self.clear_entry(si, wi) {
          all_swept = false;
        }
      }
    }
    if all_swept {
      self.drop_gen.set(gen_now);
    }
  }
  #[cold]
  #[inline(never)]
  pub(super) fn promote_way1(&self, set_idx: usize) {
    let [h0, h1] = &self.hot[set_idx];
    h0.ctx_ptr.swap(&h1.ctx_ptr);
    h0.tid.swap(&h1.tid);
    h0.shard_ver.swap(&h1.shard_ver);
    h0.shard_and_flags.swap(&h1.shard_and_flags);
    h0.weak.swap(&h1.weak);
    let [c0, c1] = &self.cold[set_idx];
    c0.reg_id.swap(&c1.reg_id);
    c0.iso_id.swap(&c1.iso_id);
    c0.realm.swap(&c1.realm);
    c0.adm_fiber_id.swap(&c1.adm_fiber_id);
    c0.adm_ep_tag.swap(&c1.adm_ep_tag);
    c0.adm_ancestor.swap(&c1.adm_ancestor);
  }
  #[inline(always)]
  pub(super) fn lease_shard(&self) -> usize {
    let s = self.lease_shard.get();
    if s != u8::MAX { s as usize } else { self.init_lease_shard() }
  }
  #[cold]
  #[inline(never)]
  fn init_lease_shard(&self) -> usize {
    let s = crate::context::next_lease_shard();
    self.lease_shard.set(s as u8);
    s
  }
}
thread_local! { pub(super) static SVC_TLS_CACHE: SvcTlsCache = const { SvcTlsCache::empty() }; }

const MAX_DERIVED_COMBINED_LEASES: usize = 64;
#[derive(Default)]
struct ChildCombinedState {
  map: FastMap<usize, Arc<dyn Any + Send + Sync>>,
  derived_ring: VecDeque<usize>,
}
type ChildCombinedMap = RwLock<ChildCombinedState>;
type ChildCombinedTable<S> = Box<[OnceLock<Arc<CachePadded<CombinedLease<S>>>>; LEASE_SHARDS]>;
pub(super) type NamedCell = Arc<ArcSwapOption<SlotEntry>>;
pub(super) type NamedShard = RealmMap<NamedCell>;

pub(super) struct TypedEntry {
  pub(super) tid: TypeId,
  pub(super) realm: RealmId,
  pub(super) provider_is_root: bool,
  pub(super) visibility: ServiceVisibility,
  pub(super) value: AnyArc,
  pub(super) check: Option<ValueCheckFn>,
  pub(super) binding: Arc<ServiceBinding>,
  pub(super) provider: Fiber,
  pub(super) provider_ctx: Context,
  leases: OnceLock<Box<dyn Any + Send + Sync>>,
  combined_leases: OnceLock<Box<dyn Any + Send + Sync>>,
  child_combined: OnceLock<Arc<ChildCombinedMap>>,
}
type LeaseTable<T> = Option<Box<[OnceLock<Arc<CachePadded<T>>>; LEASE_SHARDS]>>;
impl TypedEntry {
  pub(super) fn from_slot(tid: TypeId, realm: RealmId, entry: &SlotEntry, value: AnyArc) -> Self {
    Self {
      tid,
      realm,
      provider_is_root: entry.provider_is_root,
      visibility: entry.visibility,
      value,
      check: entry.check,
      binding: Arc::clone(&entry.binding),
      provider: entry.provider.clone(),
      provider_ctx: entry.binding.ctx.clone(),
      leases: OnceLock::new(),
      combined_leases: OnceLock::new(),
      child_combined: OnceLock::new(),
    }
  }
  #[inline]
  fn get_or_init_lease<'a, S: Service, T: Send + Sync + 'static>(
    cell: &'a OnceLock<Box<dyn Any + Send + Sync>>, value: &AnyArc, shard: usize, build: impl FnOnce(Arc<S>) -> T,
  ) -> Option<&'a Arc<CachePadded<T>>> {
    let table = cell.get_or_init(|| {
      let boxed: LeaseTable<T> = value.is::<S>().then(|| Box::new(std::array::from_fn(|_| OnceLock::new())));
      Box::new(boxed) as Box<dyn Any + Send + Sync>
    });
    let arr = table.downcast_ref::<LeaseTable<T>>()?.as_deref()?;
    let slot = &arr[shard];
    if let Some(a) = slot.get() {
      return Some(a);
    }
    let svc = Arc::clone(value).downcast::<S>().ok()?;
    Some(slot.get_or_init(|| Arc::new(CachePadded(build(svc)))))
  }
  #[inline]
  pub(super) fn lease_for<S: Service>(&self, shard: usize) -> Option<&Arc<CachePadded<Arc<S>>>> {
    Self::get_or_init_lease::<S, Arc<S>>(&self.leases, &self.value, shard, |svc| svc)
  }
  #[inline]
  fn combined_lease_for<S: Service>(&self, shard: usize) -> Option<&Arc<CachePadded<CombinedLease<S>>>> {
    Self::get_or_init_lease::<S, CombinedLease<S>>(&self.combined_leases, &self.value, shard, |service| CombinedLease { service, use_site: self.provider_ctx.clone() })
  }
  fn downgrade_any<T: Send + Sync + 'static>(a: &Arc<T>) -> Weak<dyn Any + Send + Sync> {
    Arc::downgrade(a) as Weak<dyn Any + Send + Sync>
  }
  fn child_combined_weak<S: Service>(slot: &OnceLock<Arc<CachePadded<CombinedLease<S>>>>, svc: Arc<S>, ctx: &Context) -> Weak<dyn Any + Send + Sync> {
    Self::downgrade_any(slot.get_or_init(|| Arc::new(CachePadded(CombinedLease { service: svc, use_site: ctx.clone() }))))
  }
  pub(super) fn weak_lease_for<S: Service>(&self, shard: usize, ctx: &Context) -> Option<(Weak<dyn Any + Send + Sync>, bool)> {
    if ctx.ptr_eq(&self.provider_ctx) {
      return self.combined_lease_for::<S>(shard).map(|a| (Self::downgrade_any(a), true));
    }
    if !ctx.inner.is_root_fiber && (!ctx.inner.is_derived_root || ctx.can_cache_derived_combined_lease()) {
      let ctx_ptr = ctx.inner_ptr();
      if let Some(map) = self.child_combined.get() {
        let guard = read(map);
        if let Some(arr) = guard.map.get(&ctx_ptr).and_then(|t| t.downcast_ref::<ChildCombinedTable<S>>()) {
          let weak = match arr[shard].get() {
            Some(existing) => Self::downgrade_any(existing),
            None => Self::child_combined_weak(&arr[shard], Arc::clone(&self.value).downcast::<S>().ok()?, ctx),
          };
          return Some((weak, true));
        }
      }
      let is_derived = ctx.inner.is_derived_root;
      let weak = ctx.fiber().attach_child_lease(ctx, || {
        let Ok(svc) = Arc::clone(&self.value).downcast::<S>() else { return (None, None) };
        let map = self.child_combined.get_or_init(|| Arc::new(RwLock::new(ChildCombinedState::default())));
        let mut mg = write(map);
        if let Some(existing) = mg.map.get(&ctx_ptr).and_then(|t| t.downcast_ref::<ChildCombinedTable<S>>()) {
          (Some(Self::child_combined_weak(&existing[shard], svc, ctx)), None)
        } else {
          let mut evicted = None;
          if is_derived {
            while mg.derived_ring.len() >= MAX_DERIVED_COMBINED_LEASES {
              let Some(old_ptr) = mg.derived_ring.pop_front() else { break };
              if let Some(old_table) = mg.map.remove(&old_ptr) {
                evicted = Some(old_table);
                break;
              }
            }
            mg.derived_ring.push_back(ctx_ptr);
          }
          let arr: ChildCombinedTable<S> = Box::new(std::array::from_fn(|_| OnceLock::new()));
          let new_weak = Self::child_combined_weak(&arr[shard], svc, ctx);
          let entry_arc: Arc<dyn Any + Send + Sync> = Arc::new(arr);
          let alive: Weak<dyn Any + Send + Sync> = Arc::downgrade(&entry_arc);
          let entry_weak = alive.clone();
          mg.map.insert(ctx_ptr, entry_arc);
          drop(mg);
          drop(evicted);
          let weak_map = Arc::downgrade(map);
          let cleanup: Box<dyn FnOnce() + Send + Sync> = Box::new(move || {
            if let Some(orig) = entry_weak.upgrade()
              && let Some(m) = weak_map.upgrade()
            {
              let removed = {
                let mut g = write(&m);
                if g.map.get(&ctx_ptr).is_some_and(|cur| Arc::ptr_eq(cur, &orig)) { g.map.remove(&ctx_ptr) } else { None }
              };
              drop(removed);
            }
          });
          (Some(new_weak), Some((alive, cleanup)))
        }
      });
      if let Some(w) = weak.flatten() {
        return Some((w, true));
      }
    }
    self.lease_for::<S>(shard).map(|a| (Self::downgrade_any(a), false))
  }
}

pub(super) type MakeLeaseFn = fn(&TypedEntry, usize, &Context) -> Option<(Weak<dyn Any + Send + Sync>, bool)>;
pub(super) type TypedCell = Arc<ArcSwapOption<TypedEntry>>;
pub(super) type TypedShard = SingleOrMap<(TypeId, RealmId), TypedCell>;
pub(super) type OldTypedSlot = (Option<Arc<TypedShard>>, Option<Arc<TypedEntry>>, Option<Arc<TypedEntry>>);
pub(super) type RemovedTypedSlot = (Option<Arc<TypedEntry>>, Option<Arc<TypedEntry>>);
pub(super) static EMPTY_NAMED_SHARD: LazyLock<Arc<NamedShard>> = LazyLock::new(|| Arc::new(NamedShard::default()));
pub(super) static EMPTY_TYPED_SHARD: LazyLock<Arc<TypedShard>> = LazyLock::new(|| Arc::new(TypedShard::Empty));

pub(super) struct TlsCacheMeta {
  pub(super) adm_fiber_id: u64,
  pub(super) struct_ep: u64,
  pub(super) svc_ep: u64,
  pub(super) require_active: bool,
  pub(super) adm_ancestor: Option<WeakFiber>,
}
impl TlsCacheMeta {
  #[inline]
  pub(super) fn from_admission(adm: &AdmResolution, fiber_id: u64, struct_ep: u64, svc_ep: u64) -> Self {
    match adm {
      AdmResolution::None(_) => Self { adm_fiber_id: fiber_id, struct_ep, svc_ep, require_active: false, adm_ancestor: None },
      AdmResolution::SelfFiber(opt) => Self { adm_fiber_id: fiber_id, struct_ep, svc_ep, require_active: !*opt, adm_ancestor: None },
      AdmResolution::Ancestor(f_adm, opt) => Self { adm_fiber_id: fiber_id, struct_ep, svc_ep, require_active: !*opt, adm_ancestor: Some(f_adm.downgrade()) },
      AdmResolution::Denied => Self { adm_fiber_id: u64::MAX, struct_ep: 0, svc_ep: 0, require_active: false, adm_ancestor: None },
    }
  }
}

pub(super) type PreparedSlotLookup = (RealmId, TlsCacheMeta, Option<Fiber>);
pub(super) struct SlotLookup<'a> {
  pub(super) name: &'a str,
  pub(super) name_hash: u64,
  pub(super) typed: Option<TypeId>,
  pub(super) make_lease: Option<MakeLeaseFn>,
  pub(super) realm: RealmId,
  pub(super) isolate_id: u64,
  pub(super) tls_meta: TlsCacheMeta,
}

#[derive(Clone, Copy)]
pub(super) enum OverrideMode {
  Normal,
  StrictAncestor { require_ready: bool },
}

#[derive(Clone, Copy)]
pub(super) struct NamedSlotLookup<'a> {
  pub(super) shard_idx: usize,
  pub(super) name: &'a str,
  pub(super) realm: RealmId,
  pub(super) allow_unmaterialized_lazy: bool,
  pub(super) override_mode: OverrideMode,
}

pub(super) const TYPED_VER_HAS_OVERRIDES: u64 = 1 << 63;
const TYPED_VER_MASK: u64 = !TYPED_VER_HAS_OVERRIDES;

pub(super) struct TypedBucket {
  pub(super) single: ArcSwapOption<TypedEntry>,
  pub(super) map: ArcSwap<TypedShard>,
  pub(super) ver: AtomicU64,
}
impl TypedBucket {
  #[inline(always)]
  pub(super) fn bump_ver(&self) {
    _ = self.ver.try_update(Ordering::Release, Ordering::Relaxed, |v| Some((v & TYPED_VER_HAS_OVERRIDES) | (v.wrapping_add(1) & TYPED_VER_MASK)));
  }
  #[inline(always)]
  pub(super) fn set_overrides_and_bump(&self, has_overrides: bool) {
    let flag = if has_overrides { TYPED_VER_HAS_OVERRIDES } else { 0 };
    _ = self.ver.try_update(Ordering::AcqRel, Ordering::Acquire, |v| Some(flag | (v.wrapping_add(1) & TYPED_VER_MASK)));
  }
  #[inline(always)]
  pub(super) fn has_overrides(&self) -> bool {
    (self.ver.load(Ordering::Acquire) & TYPED_VER_HAS_OVERRIDES) != 0
  }
}
