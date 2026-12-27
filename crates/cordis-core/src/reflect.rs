use crate::{
  context::Context,
  fiber::{Fiber, FiberInner},
  service::Service,
  utils::{AnyArc, CoreError, SingleOrMap, lock::read},
};
use serde::{Deserialize, Serialize};
use std::{
  any::{Any, type_name},
  borrow::Cow,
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

#[derive(Clone, Default)]
pub struct Inject {
  entries: Vec<(Cow<'static, str>, bool, Option<AnyArc>)>,
  required_count: usize,
}
impl<const N: usize> From<[&str; N]> for Inject {
  fn from(n: [&str; N]) -> Self {
    Self::from_names(n)
  }
}
impl Inject {
  pub fn empty() -> Self {
    Self::default()
  }
  pub fn of<S: Service>() -> Self {
    Self::empty().require::<S>()
  }
  pub fn from_names<I: IntoIterator<Item = S>, S: Into<String>>(names: I) -> Self {
    names.into_iter().fold(Self::empty(), |inj, n| inj.insert(Cow::Owned(n.into()), true, None))
  }
  fn find(&self, name: &str) -> Option<(bool, &Option<AnyArc>)> {
    let i = if self.entries.len() <= 8 { self.entries.iter().position(|(k, _, _)| k.as_ref() == name)? } else { self.entries.binary_search_by(|(k, _, _)| k.as_ref().cmp(name)).ok()? };
    Some((self.entries[i].1, &self.entries[i].2))
  }
  fn insert(mut self, name: Cow<'static, str>, required: bool, metadata: Option<AnyArc>) -> Self {
    let was_req = match self.entries.binary_search_by(|(k, _, _)| k.as_ref().cmp(name.as_ref())) {
      Ok(i) => {
        self.entries[i].2 = metadata;
        std::mem::replace(&mut self.entries[i].1, required)
      }
      Err(i) => {
        self.entries.insert(i, (name, required, metadata));
        false
      }
    };
    self.required_count = self.required_count + usize::from(required) - usize::from(was_req);
    self
  }
  #[inline]
  pub fn require<S: Service>(self) -> Self {
    self.insert(Cow::Borrowed(S::NAME), true, None)
  }
  #[inline]
  pub fn require_meta<S: Service>(self, metadata: S::Metadata) -> Self {
    self.insert(Cow::Borrowed(S::NAME), true, Some(Arc::new(metadata)))
  }
  #[inline]
  pub fn with_name(self, name: impl AsRef<str>) -> Self {
    self.insert(Cow::Owned(name.as_ref().to_owned()), true, None)
  }
  #[inline]
  pub fn with_named_meta<M: Any + Send + Sync + 'static>(self, name: impl AsRef<str>, metadata: M) -> Self {
    self.insert(Cow::Owned(name.as_ref().to_owned()), true, Some(Arc::new(metadata)))
  }
  #[inline]
  pub fn optional<S: Service>(self) -> Self {
    self.insert(Cow::Borrowed(S::NAME), false, None)
  }
  #[inline]
  pub fn optional_meta<S: Service>(self, metadata: S::Metadata) -> Self {
    self.insert(Cow::Borrowed(S::NAME), false, Some(Arc::new(metadata)))
  }
  #[inline]
  pub fn optional_name(self, name: impl AsRef<str>) -> Self {
    self.insert(Cow::Owned(name.as_ref().to_owned()), false, None)
  }
  #[inline]
  pub fn optional_named_meta<M: Any + Send + Sync + 'static>(self, name: impl AsRef<str>, metadata: M) -> Self {
    self.insert(Cow::Owned(name.as_ref().to_owned()), false, Some(Arc::new(metadata)))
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
    self.find(name).map(|(r, _)| r)
  }
  pub(super) fn keys(&self) -> impl Iterator<Item = &str> {
    self.entries.iter().map(|(k, _, _)| k.as_ref())
  }
  pub(super) fn names_by(&self, required: bool) -> impl Iterator<Item = &str> {
    self.entries.iter().filter(move |(_, r, _)| *r == required).map(|(k, _, _)| k.as_ref())
  }
  pub(super) fn get_metadata<M: Clone + Send + Sync + 'static>(&self, name: &str) -> Option<M> {
    self.find(name)?.1.as_ref()?.downcast_ref::<M>().cloned()
  }
}
impl_from! {
  &str => Inject: |n| Self::empty().with_name(n);
  String => Inject: |n| Self::empty().with_name(n);
  Vec<String> => Inject: |n| Self::from_names(n);
  Vec<&str> => Inject: |n| Self::from_names(n);
  &[&str] => Inject: |n| Self::from_names(n.iter().copied());
}

const ADM_CACHE_CAP: usize = 512;

#[derive(Clone)]
pub(super) enum AdmResult<F> {
  Denied,
  None(bool),
  SelfFiber(bool),
  Ancestor(F, bool),
}
type AdmCached = AdmResult<Weak<FiberInner>>;
pub(super) type AdmResolution = AdmResult<Fiber>;

impl<F> AdmResult<F> {
  fn try_map_fiber<G>(&self, f: impl FnOnce(&F) -> Option<G>) -> Option<AdmResult<G>> {
    Some(match self {
      Self::Denied => AdmResult::Denied,
      Self::None(o) => AdmResult::None(*o),
      Self::SelfFiber(o) => AdmResult::SelfFiber(*o),
      Self::Ancestor(x, o) => AdmResult::Ancestor(f(x)?, *o),
    })
  }
}
impl AdmResolution {
  pub(super) fn as_ref<'a>(&'a self, self_fiber: &'a Fiber) -> Option<(Option<&'a Fiber>, bool)> {
    match self {
      Self::Denied => None,
      Self::None(o) => Some((None, *o)),
      Self::SelfFiber(o) => Some((Some(self_fiber), *o)),
      Self::Ancestor(f, o) => Some((Some(f), *o)),
    }
  }
  pub(super) fn tls_cache_meta(&self, fiber_id: u64, struct_ep: u64, svc_ep: u64) -> (u64, u64, u64, bool) {
    match self {
      Self::None(_) => (fiber_id, struct_ep, svc_ep, false),
      Self::SelfFiber(opt) => (fiber_id, struct_ep, svc_ep, !*opt),
      _ => (u64::MAX, 0, 0, false),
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

pub(super) fn downcast_cfg<C: Any + Send + Sync + 'static>(name: &str, cfg: AnyArc) -> Result<Arc<C>, CoreError> {
  cfg.downcast::<C>().map_err(|_| CoreError::custom(format!("component `{name}` config type mismatch, expected `{}`", type_name::<C>())))
}
pub(super) fn declared_provisions(ctx: &Context, provide: &[String]) -> Vec<(String, RealmId)> {
  provide.iter().map(|n| (n.clone(), ctx.realm_id(n))).collect()
}

#[inline]
pub(super) fn resolve_admission_hashed(ctx: &Context, name: &str, name_hash: u64, realm: RealmId, iso_ver: u64) -> AdmResolution {
  if ctx.inner.is_root {
    return AdmResolution::None(false);
  }
  let (fiber, (struct_ep, svc_ep)) = (ctx.fiber(), ctx.inner.root.adm_epochs(name_hash));
  if let Some(hit) = fiber
    .inner
    .adm_cache
    .load()
    .as_ref()
    .filter(|c| c.struct_epoch == struct_ep)
    .and_then(|c| c.entries.get(name)?.get(&(realm, iso_ver)))
    .filter(|(ep, _)| *ep == svc_ep)
    .and_then(|(_, v)| v.try_map_fiber(|w| w.upgrade().map(|inner| Fiber { inner })))
  {
    return hit;
  }
  resolve_admission_slow(ctx, fiber, name, realm, iso_ver, struct_ep, svc_ep)
}
#[cold]
fn resolve_admission_slow(ctx: &Context, fiber: &Fiber, name: &str, realm: RealmId, iso_ver: u64, struct_ep: u64, svc_ep: u64) -> AdmResolution {
  let (prefix, mut cur, mut res) = (name.split_once('.').map(|(p, _)| p), Some(ctx), AdmResolution::Denied);
  while let Some(cur_ctx) = cur.filter(|c| c.realm_and_version(name).1 == iso_ver) {
    let f = cur_ctx.fiber();
    let check_inject = !f.is_root() && f.inner.parent.as_ref().map_or(0, |p| p.realm_and_version(name).1) == iso_ver;
    let adm = {
      let d = read(&f.inner.data);
      if d.provisions.contains(name, realm) {
        Some(false)
      } else if check_inject {
        d.inject.as_deref().and_then(|i| i.requirement(name).or_else(|| prefix.and_then(|p| i.requirement(p)))).map(|req| !req)
      } else {
        None
      }
    };
    if let Some(opt) = adm {
      res = if f.id() == fiber.id() { AdmResolution::SelfFiber(opt) } else { AdmResolution::Ancestor(f.clone(), opt) };
      break;
    }
    cur = (!f.is_root() && check_inject).then(|| f.inner.parent.as_ref()).flatten();
  }
  let stored = res.try_map_fiber(|af| Some(Arc::downgrade(&af.inner))).unwrap_or(AdmCached::Denied);
  fiber.inner.adm_cache.rcu(|cur| {
    let mut next = match cur.as_deref() {
      Some(c) if c.struct_epoch == struct_ep && c.len < ADM_CACHE_CAP => c.clone(),
      _ => FiberAdmCache { struct_epoch: struct_ep, entries: SingleOrMap::Empty, len: 0 },
    };
    let inner = if let Some(inner) = next.entries.get_mut(name) { inner } else { next.entries.entry_or_default(Arc::from(name)) };
    (next.len += usize::from(inner.insert((realm, iso_ver), (svc_ep, stored.clone())).is_none()), Some(Arc::new(next))).1
  });
  res
}
#[inline]
pub(super) fn check_admission_hashed(ctx: &Context, name: &str, name_hash: u64) -> Option<(Option<Fiber>, bool)> {
  let (realm, iso_ver) = ctx.realm_and_version(name);
  resolve_admission_hashed(ctx, name, name_hash, realm, iso_ver).as_ref(ctx.fiber()).map(|(af, opt)| (af.cloned(), opt))
}
