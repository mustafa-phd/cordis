use crate::{
  context::Context,
  fiber::{Fiber, FiberInner},
  service::Service,
  utils::{AnyArc, CoreError, InlineStr, SingleOrMap, lock::read},
};
use serde::{Deserialize, Serialize};
use std::{
  any::{Any, type_name},
  sync::{
    Arc, LazyLock, Weak,
    atomic::{AtomicU64, Ordering},
  },
};

static NEXT_REALM_ID: AtomicU64 = AtomicU64::new(1);
pub(super) static NEXT_ISOLATE_VER: AtomicU64 = AtomicU64::new(1);
static EMPTY_INJECT: LazyLock<Arc<Inject>> = LazyLock::new(|| Arc::new(Inject::default()));
#[inline]
pub(super) fn empty_inject() -> Arc<Inject> {
  Arc::clone(&EMPTY_INJECT)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RealmId(u64);
impl RealmId {
  pub const SHARED: Self = Self(0);
  pub fn new() -> Self {
    Self(NEXT_REALM_ID.fetch_add(1, Ordering::Relaxed))
  }
  pub fn raw(&self) -> u64 {
    self.0
  }
  pub fn is_shared(&self) -> bool {
    self.0 == 0
  }
}
impl_default_new!(RealmId);

pub(super) struct InterceptLink {
  pub(super) parent: Option<Arc<InterceptLink>>,
  pub(super) value: AnyArc,
  pub(super) depth: usize,
}
impl Drop for InterceptLink {
  fn drop(&mut self) {
    let mut cur = self.parent.take();
    while let Some(arc) = cur {
      cur = Arc::try_unwrap(arc).ok().and_then(|mut l| l.parent.take());
    }
  }
}

#[derive(Clone)]
struct InjectEntry {
  required: bool,
  metadata: Option<AnyArc>,
}
#[derive(Clone, Default)]
pub struct Inject {
  entries: Vec<(InlineStr, InjectEntry)>,
  required_count: usize,
}
impl<const N: usize> From<[&str; N]> for Inject {
  fn from(n: [&str; N]) -> Self {
    Self::from_names(n)
  }
}
macro_rules! inject_builders {
  ($($svc:ident, $meta:ident, $name:ident, $nmeta:ident => $req:expr;)+) => {
    $(
      #[inline] pub fn $svc<S: Service>(self) -> Self { self.insert(InlineStr::Borrowed(S::NAME), $req, None) }
      #[inline] pub fn $meta<S: Service>(self, metadata: S::Metadata) -> Self { self.insert(InlineStr::Borrowed(S::NAME), $req, Some(Arc::new(metadata))) }
      #[inline] pub fn $name(self, name: impl AsRef<str>) -> Self { self.insert(InlineStr::from_str(name.as_ref()), $req, None) }
      #[inline] pub fn $nmeta<M: Any + Send + Sync + 'static>(self, name: impl AsRef<str>, metadata: M) -> Self { self.insert(InlineStr::from_str(name.as_ref()), $req, Some(Arc::new(metadata))) }
    )+
  };
}
impl Inject {
  #[inline]
  pub fn empty() -> Self {
    Self::default()
  }
  #[inline]
  pub fn of<S: Service>() -> Self {
    Self::empty().require::<S>()
  }
  pub fn from_names<I: IntoIterator<Item = S>, S: Into<String>>(names: I) -> Self {
    names.into_iter().fold(Self::empty(), |inj, n| inj.insert(InlineStr::from_str(&n.into()), true, None))
  }
  #[inline]
  fn find(&self, name: &str) -> Option<&InjectEntry> {
    if self.entries.len() <= 8 {
      self.entries.iter().find(|(k, _)| k.as_str() == name).map(|(_, e)| e)
    } else {
      self.entries.binary_search_by(|(k, _)| k.as_str().cmp(name)).ok().map(|i| &self.entries[i].1)
    }
  }
  #[inline]
  fn insert(mut self, name: InlineStr, required: bool, metadata: Option<AnyArc>) -> Self {
    let (entry, mut was_req) = (InjectEntry { required, metadata }, false);
    match self.entries.binary_search_by(|(k, _)| k.as_str().cmp(name.as_str())) {
      Ok(idx) => {
        was_req = self.entries[idx].1.required;
        self.entries[idx].1 = entry;
      }
      Err(idx) => self.entries.insert(idx, (name, entry)),
    }
    self.required_count = self.required_count + usize::from(required) - usize::from(was_req);
    self
  }
  inject_builders! {
    require, require_meta, with_name, with_named_meta => true;
    optional, optional_meta, optional_name, optional_named_meta => false;
  }
  pub fn contains(&self, name: &str) -> bool {
    self.find(name).is_some()
  }
  pub fn names(&self) -> Vec<String> {
    self.keys().map(str::to_owned).collect()
  }
  pub(super) fn is_empty(&self) -> bool {
    self.entries.is_empty()
  }
  pub(super) fn has_required(&self) -> bool {
    self.required_count > 0
  }
  pub(super) fn requirement(&self, name: &str) -> Option<bool> {
    self.find(name).map(|e| e.required)
  }
  pub(super) fn keys(&self) -> impl Iterator<Item = &str> {
    self.entries.iter().map(|(k, _)| k.as_str())
  }
  pub(super) fn required_names(&self) -> impl Iterator<Item = &str> {
    self.entries.iter().filter(|(_, e)| e.required).map(|(k, _)| k.as_str())
  }
  pub(super) fn optional_names(&self) -> impl Iterator<Item = &str> {
    self.entries.iter().filter(|(_, e)| !e.required).map(|(k, _)| k.as_str())
  }
  pub(super) fn get_metadata<M: Clone + Send + Sync + 'static>(&self, name: &str) -> Option<M> {
    self.find(name)?.metadata.as_ref()?.downcast_ref::<M>().cloned()
  }
}
impl_from! { &str => Inject: |n| Self::empty().with_name(n); String => Inject: |n| Self::empty().with_name(n); Vec<String> => Inject: |n| Self::from_names(n); Vec<&str> => Inject: |n| Self::from_names(n); &[&str] => Inject: |n| Self::from_names(n.iter().copied()); }

const ADM_CACHE_CAP: usize = 512;
const FAST_ADM_ISO_LIMIT: u64 = 1u64 << 56;
const FAST_ADM_KEY_MASK: u64 = (1u64 << 61) - 1;

#[derive(Clone, Copy)]
pub(super) enum AdmHit {
  Denied,
  None(bool),
  SelfFiber(bool),
}
impl AdmHit {
  #[inline]
  const fn encode_meta(self, len: u8, iso_ver: u64) -> u64 {
    let (kind, opt) = match self {
      Self::Denied => (0u64, 0u64),
      Self::None(o) => (1, o as u64),
      Self::SelfFiber(o) => (2, o as u64),
    };
    iso_ver | ((len as u64) << 56) | (kind << 61) | (opt << 63)
  }
  #[inline]
  const fn decode_meta(meta: u64) -> Self {
    let opt = (meta >> 63) != 0;
    match (meta >> 61) & 3 {
      1 => Self::None(opt),
      2 => Self::SelfFiber(opt),
      _ => Self::Denied,
    }
  }
}

#[derive(Clone)]
enum AdmCached {
  Hit(AdmHit),
  Ancestor(Weak<FiberInner>, bool),
}
impl AdmCached {
  fn to_resolution(&self) -> Option<AdmResolution> {
    match self {
      Self::Hit(h) => Some(AdmResolution::Hit(*h)),
      Self::Ancestor(w, opt) => w.upgrade().map(|inner| AdmResolution::Ancestor(Fiber { inner }, *opt)),
    }
  }
}

type AdmRealmEntries = SingleOrMap<(RealmId, u64), (u64, AdmCached)>;

#[derive(Clone)]
pub(super) struct FiberAdmCache {
  struct_epoch: u64,
  entries: SingleOrMap<Arc<str>, AdmRealmEntries>,
  len: usize,
}
impl FiberAdmCache {
  #[inline]
  fn get(&self, struct_ep: u64, svc_ep: u64, name: &str, realm: RealmId, iso_ver: u64) -> Option<&AdmCached> {
    (self.struct_epoch == struct_ep).then(|| self.entries.get(name)?.get(&(realm, iso_ver)).and_then(|(ep, v)| (*ep == svc_ep).then_some(v))).flatten()
  }
  fn insert(&mut self, name: &str, realm: RealmId, iso_ver: u64, svc_epoch: u64, val: AdmCached) {
    let inner = if let Some(inner) = self.entries.get_mut(name) { inner } else { self.entries.entry_or_default(Arc::from(name)) };
    self.len += usize::from(inner.insert((realm, iso_ver), (svc_epoch, val)).is_none());
  }
}

pub(super) fn downcast_cfg<C: Any + Send + Sync + 'static>(name: &str, cfg: AnyArc) -> Result<Arc<C>, CoreError> {
  cfg.downcast::<C>().map_err(|_| CoreError::custom(format!("component `{name}` config type mismatch, expected `{}`", type_name::<C>())))
}
pub(super) fn declared_provisions(ctx: &Context, provide: &[String]) -> Vec<(String, RealmId)> {
  provide.iter().map(|n| (n.clone(), ctx.realm_id(n))).collect()
}

#[repr(align(64))]
pub(super) struct FastAdmSlot {
  seq: AtomicU64,
  struct_ep: AtomicU64,
  svc_ep: AtomicU64,
  realm: AtomicU64,
  iso_meta: AtomicU64,
  w: [AtomicU64; 3],
}
impl FastAdmSlot {
  pub(super) const fn new() -> Self {
    Self { seq: AtomicU64::new(0), struct_ep: AtomicU64::new(0), svc_ep: AtomicU64::new(0), realm: AtomicU64::new(0), iso_meta: AtomicU64::new(0), w: [const { AtomicU64::new(0) }; 3] }
  }
  #[inline]
  fn try_get(&self, struct_ep: u64, svc_ep: u64, packed: (u8, [u64; 3]), realm: RealmId, iso_ver: u64) -> Option<AdmHit> {
    let s1 = (iso_ver < FAST_ADM_ISO_LIMIT).then(|| self.seq.load(Ordering::Acquire)).filter(|&s| s != 0 && (s & 1) == 0)?;
    let im = self.iso_meta.load(Ordering::Relaxed);
    let ok = self.struct_ep.load(Ordering::Relaxed) == struct_ep
      && self.svc_ep.load(Ordering::Relaxed) == svc_ep
      && self.realm.load(Ordering::Relaxed) == realm.raw()
      && (im & FAST_ADM_KEY_MASK) == (iso_ver | ((packed.0 as u64) << 56))
      && self.w.iter().zip(packed.1).all(|(a, v)| a.load(Ordering::Relaxed) == v);
    if !ok {
      return None;
    }
    std::sync::atomic::fence(Ordering::Acquire);
    (self.seq.load(Ordering::Relaxed) == s1).then(|| AdmHit::decode_meta(im))
  }
  fn store(&self, struct_ep: u64, svc_ep: u64, packed: (u8, [u64; 3]), realm: RealmId, iso_ver: u64, hit: AdmHit) {
    let s = self.seq.load(Ordering::Relaxed);
    if iso_ver >= FAST_ADM_ISO_LIMIT || (s & 1) != 0 || self.seq.compare_exchange(s, s.wrapping_add(1), Ordering::Acquire, Ordering::Relaxed).is_err() {
      return;
    }
    std::sync::atomic::fence(Ordering::Release);
    self.struct_ep.store(struct_ep, Ordering::Relaxed);
    self.svc_ep.store(svc_ep, Ordering::Relaxed);
    self.realm.store(realm.raw(), Ordering::Relaxed);
    self.iso_meta.store(hit.encode_meta(packed.0, iso_ver), Ordering::Relaxed);
    self.w.iter().zip(packed.1).for_each(|(slot, val)| slot.store(val, Ordering::Relaxed));
    self.seq.store(s.wrapping_add(2), Ordering::Release);
  }
}

pub(super) enum AdmResolution {
  Hit(AdmHit),
  Ancestor(Fiber, bool),
}
impl AdmResolution {
  pub(super) fn as_ref<'a>(&'a self, self_fiber: &'a Fiber) -> Option<(Option<&'a Fiber>, bool)> {
    match self {
      Self::Hit(AdmHit::Denied) => None,
      Self::Hit(AdmHit::None(opt)) => Some((None, *opt)),
      Self::Hit(AdmHit::SelfFiber(opt)) => Some((Some(self_fiber), *opt)),
      Self::Ancestor(f, opt) => Some((Some(f), *opt)),
    }
  }
  pub(super) fn tls_cache_meta(&self, fiber_id: u64, struct_ep: u64, svc_ep: u64) -> (u64, u64, u64, bool) {
    match self {
      Self::Hit(AdmHit::None(_)) => (fiber_id, struct_ep, svc_ep, false),
      Self::Hit(AdmHit::SelfFiber(opt)) => (fiber_id, struct_ep, svc_ep, !*opt),
      _ => (u64::MAX, 0, 0, false),
    }
  }
}

#[inline]
pub(super) fn resolve_admission_hashed(ctx: &Context, name: &str, name_hash: u64, packed: Option<(u8, [u64; 3])>, realm: RealmId, iso_ver: u64) -> AdmResolution {
  if ctx.is_root() {
    return AdmResolution::Hit(AdmHit::None(false));
  }
  let (fiber, (struct_ep, svc_ep)) = (ctx.fiber(), ctx.inner.root.adm_epochs(name_hash));
  if let Some(hit) = packed.and_then(|p| fiber.inner.fast_adm.try_get(struct_ep, svc_ep, p, realm, iso_ver)) {
    return AdmResolution::Hit(hit);
  }
  resolve_admission_slow(ctx, fiber, name, packed, realm, iso_ver, struct_ep, svc_ep)
}
#[cold]
#[allow(clippy::too_many_arguments)]
fn resolve_admission_slow(ctx: &Context, fiber: &Fiber, name: &str, packed: Option<(u8, [u64; 3])>, realm: RealmId, iso_ver: u64, struct_ep: u64, svc_ep: u64) -> AdmResolution {
  if let Some(hit) = fiber.inner.adm_cache.load().as_ref().and_then(|c| c.get(struct_ep, svc_ep, name, realm, iso_ver)).and_then(AdmCached::to_resolution) {
    if let (Some(p), AdmResolution::Hit(fast)) = (packed, &hit) {
      fiber.inner.fast_adm.store(struct_ep, svc_ep, p, realm, iso_ver, *fast);
    }
    return hit;
  }
  let (prefix, mut cur, mut res) = (name.split_once('.').map(|(p, _)| p), Some(ctx), AdmResolution::Hit(AdmHit::Denied));
  while let Some(cur_ctx) = cur.filter(|c| c.realm_and_version(name).1 == iso_ver) {
    let f = cur_ctx.fiber();
    let check_inject = !f.is_root() && f.inner.parent.as_ref().map_or(0, |p| p.realm_and_version(name).1) == iso_ver;
    let d = read(&f.inner.data);
    let adm_for = |opt: bool| if f.id() == fiber.id() { AdmResolution::Hit(AdmHit::SelfFiber(opt)) } else { AdmResolution::Ancestor(f.clone(), opt) };
    if d.provisions.contains(name, realm) {
      res = adm_for(false);
      break;
    }
    if check_inject && let Some(req) = d.inject.requirement(name).or_else(|| prefix.and_then(|p| d.inject.requirement(p))) {
      res = adm_for(!req);
      break;
    }
    drop(d);
    cur = (!f.is_root() && check_inject).then(|| f.inner.parent.as_ref()).flatten();
  }
  let stored = match &res {
    AdmResolution::Hit(h) => {
      if let Some(p) = packed {
        fiber.inner.fast_adm.store(struct_ep, svc_ep, p, realm, iso_ver, *h);
      }
      AdmCached::Hit(*h)
    }
    AdmResolution::Ancestor(af, opt) => AdmCached::Ancestor(Arc::downgrade(&af.inner), *opt),
  };
  fiber.inner.adm_cache.rcu(|cur| {
    let mut next = match cur.as_deref() {
      Some(c) if c.struct_epoch == struct_ep && c.len < ADM_CACHE_CAP => c.clone(),
      _ => FiberAdmCache { struct_epoch: struct_ep, entries: SingleOrMap::Empty, len: 0 },
    };
    next.insert(name, realm, iso_ver, svc_ep, stored.clone());
    Some(Arc::new(next))
  });
  res
}
#[inline]
pub(super) fn check_admission_hashed(ctx: &Context, name: &str, name_hash: u64, packed: Option<(u8, [u64; 3])>) -> Option<(Option<Fiber>, bool)> {
  let (realm, iso_ver) = ctx.realm_and_version(name);
  resolve_admission_hashed(ctx, name, name_hash, packed, realm, iso_ver).as_ref(ctx.fiber()).map(|(af, opt)| (af.cloned(), opt))
}
