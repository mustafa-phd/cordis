use crate::{
  context::Context,
  fiber::{Fiber, FiberInner},
  service::Service,
  utils::{AnyArc, CoreError, FastMap, lock::read},
};
use serde::{Deserialize, Serialize};
use std::{
  any::{Any, type_name},
  borrow::Cow,
  collections::HashMap,
  sync::{
    Arc, Weak,
    atomic::{AtomicU64, Ordering},
  },
};

static NEXT_REALM_ID: AtomicU64 = AtomicU64::new(1);
pub(super) static NEXT_ISOLATE_VER: AtomicU64 = AtomicU64::new(1);
pub(super) type IsolateMap = FastMap<Cow<'static, str>, (RealmId, u64)>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RealmId(u64);
impl RealmId {
  pub const SHARED: Self = Self(0);
  pub fn new() -> Self {
    Self(NEXT_REALM_ID.fetch_add(1, Ordering::Relaxed))
  }
  pub fn raw(self) -> u64 {
    self.0
  }
  pub fn is_shared(self) -> bool {
    self.0 == 0
  }
}
impl_default_new!(RealmId);

pub(super) struct InterceptLink {
  pub(super) parent: Option<Arc<InterceptLink>>,
  pub(super) name: Cow<'static, str>,
  pub(super) value: AnyArc,
}
impl Drop for InterceptLink {
  fn drop(&mut self) {
    let mut cur = self.parent.take();
    while let Some(arc) = cur {
      match Arc::try_unwrap(arc) {
        Ok(mut link) => cur = link.parent.take(),
        Err(_) => break,
      }
    }
  }
}

#[derive(Clone)]
struct InjectEntry {
  required: bool,
  metadata: Option<AnyArc>,
}

#[derive(Clone)]
pub struct Inject {
  entries: HashMap<String, InjectEntry>,
  pub(super) required: Arc<[String]>,
  pub(super) optional: Arc<[String]>,
}
impl Default for Inject {
  fn default() -> Self {
    Self { entries: HashMap::new(), required: Arc::from([]), optional: Arc::from([]) }
  }
}
impl<const N: usize> From<[&str; N]> for Inject {
  fn from(n: [&str; N]) -> Self {
    Self::from_names(n)
  }
}
macro_rules! inject_builders {
  ($($svc:ident, $meta:ident, $name:ident, $nmeta:ident => $req:expr;)+) => {
    $(
      pub fn $svc<S: Service>(self) -> Self { self.insert(S::NAME.to_owned(), $req, None) }
      pub fn $meta<S: Service>(self, metadata: S::Metadata) -> Self { self.$nmeta(S::NAME, metadata) }
      pub fn $name(self, name: impl Into<String>) -> Self { self.insert(name.into(), $req, None) }
      pub fn $nmeta<M: Any + Send + Sync + 'static>(self, name: impl Into<String>, metadata: M) -> Self { self.insert(name.into(), $req, Some(Arc::new(metadata))) }
    )+
  };
}
impl Inject {
  fn rebuild_slices(&mut self) {
    let (mut req, mut opt): (Vec<String>, Vec<String>) =
      (self.entries.iter().filter(|(_, e)| e.required).map(|(k, _)| k.clone()).collect(), self.entries.iter().filter(|(_, e)| !e.required).map(|(k, _)| k.clone()).collect());
    req.sort();
    opt.sort();
    (self.required, self.optional) = (Arc::from(req), Arc::from(opt));
  }
  pub fn empty() -> Self {
    Self::default()
  }
  pub fn of<S: Service>() -> Self {
    Self::empty().require::<S>()
  }
  pub fn from_names<I: IntoIterator<Item = S>, S: Into<String>>(names: I) -> Self {
    let mut inj = Self { entries: names.into_iter().map(|n| (n.into(), InjectEntry { required: true, metadata: None })).collect(), ..Self::default() };
    inj.rebuild_slices();
    inj
  }
  fn insert(mut self, name: String, required: bool, metadata: Option<AnyArc>) -> Self {
    self.entries.insert(name, InjectEntry { required, metadata });
    self.rebuild_slices();
    self
  }
  inject_builders! {
    require, require_meta, with_name, with_named_meta => true;
    optional, optional_meta, optional_name, optional_named_meta => false;
  }
  getters! { |s|
    pub fn contains(&self, name: &str) -> bool => s.entries.contains_key(name);
    pub(super) fn is_empty(&self) -> bool => s.entries.is_empty();
    pub(super) fn has_required(&self) -> bool => !s.required.is_empty();
    pub(super) fn requirement(&self, name: &str) -> Option<bool> => s.entries.get(name).map(|e| e.required);
    pub(super) fn keys(&self) -> impl Iterator<Item = &str> => s.entries.keys().map(String::as_str);
  }
  pub fn names(&self) -> Vec<String> {
    let mut v: Vec<_> = self.entries.keys().cloned().collect();
    v.sort();
    v
  }
  pub(super) fn get_metadata<M: Clone + Send + Sync + 'static>(&self, name: &str) -> Option<M> {
    self.entries.get(name)?.metadata.as_ref()?.downcast_ref::<M>().cloned()
  }
}
impl_from! { &str => Inject: |n| Self::empty().with_name(n); String => Inject: |n| Self::empty().with_name(n); Vec<String> => Inject: |n| Self::from_names(n); Vec<&str> => Inject: |n| Self::from_names(n); &[&str] => Inject: |n| Self::from_names(n.iter().copied()); }

const ADM_CACHE_CAP: usize = 512;
const ADM_SMALL_CAP: usize = 8;

#[derive(Clone)]
enum AdmTarget {
  None,
  SelfFiber,
  Ancestor(Weak<FiberInner>),
}
type AdmVal = Option<(AdmTarget, bool)>;

#[derive(Clone)]
struct AdmEntry {
  name: Arc<str>,
  realm: RealmId,
  iso_ver: u64,
  svc_epoch: u64,
  val: AdmVal,
}

type AdmMap = FastMap<Arc<str>, FastMap<(RealmId, u64), (u64, AdmVal)>>;

#[derive(Clone)]
enum AdmEntries {
  Small(Vec<AdmEntry>),
  Map(AdmMap, usize),
}

#[derive(Clone)]
pub(super) struct FiberAdmCache {
  struct_epoch: u64,
  entries: AdmEntries,
}
impl FiberAdmCache {
  fn new(struct_epoch: u64) -> Self {
    Self { struct_epoch, entries: AdmEntries::Small(Vec::new()) }
  }
  fn len(&self) -> usize {
    match &self.entries {
      AdmEntries::Small(v) => v.len(),
      AdmEntries::Map(_, len) => *len,
    }
  }
  #[inline]
  fn get(&self, struct_ep: u64, svc_ep: u64, name: &str, realm: RealmId, iso_ver: u64) -> Option<&AdmVal> {
    if self.struct_epoch != struct_ep {
      return None;
    }
    match &self.entries {
      AdmEntries::Small(v) => v.iter().find(|e| e.realm == realm && e.iso_ver == iso_ver && e.name.as_ref() == name).and_then(|e| (e.svc_epoch == svc_ep).then_some(&e.val)),
      AdmEntries::Map(m, _) => m.get(name)?.get(&(realm, iso_ver)).and_then(|(ep, v)| (*ep == svc_ep).then_some(v)),
    }
  }
  fn insert(&mut self, name: &str, realm: RealmId, iso_ver: u64, svc_epoch: u64, val: AdmVal) {
    if let AdmEntries::Small(v) = &mut self.entries {
      if let Some(e) = v.iter_mut().find(|e| e.realm == realm && e.iso_ver == iso_ver && e.name.as_ref() == name) {
        (e.svc_epoch, e.val) = (svc_epoch, val);
        return;
      }
      if v.len() < ADM_SMALL_CAP {
        v.push(AdmEntry { name: Arc::from(name), realm, iso_ver, svc_epoch, val });
        return;
      }
      let mut m = AdmMap::default();
      let mut len = 0;
      for e in v.drain(..) {
        if m.entry(e.name).or_default().insert((e.realm, e.iso_ver), (e.svc_epoch, e.val)).is_none() {
          len += 1;
        }
      }
      self.entries = AdmEntries::Map(m, len);
    }
    if let AdmEntries::Map(m, len) = &mut self.entries {
      let inner = if let Some(inner) = m.get_mut(name) { inner } else { m.entry(Arc::from(name)).or_default() };
      if inner.insert((realm, iso_ver), (svc_epoch, val)).is_none() {
        *len += 1;
      }
    }
  }
}

pub(super) fn downcast_cfg<C: Any + Send + Sync + 'static>(name: &str, cfg: AnyArc) -> Result<Arc<C>, CoreError> {
  cfg.downcast::<C>().map_err(|_| CoreError::custom(format!("component `{name}` config type mismatch, expected `{}`", type_name::<C>())))
}
pub(super) fn declared_provisions(ctx: &Context, provide: &[String]) -> Vec<(String, RealmId)> {
  provide.iter().map(|n| (n.clone(), ctx.realm_id(n))).collect()
}
#[inline]
pub(super) fn with_admission<R>(ctx: &Context, name: &str, realm: RealmId, iso_ver: u64, f: impl FnOnce(Option<(Option<&Fiber>, bool)>) -> R) -> R {
  let fiber = ctx.fiber();
  if fiber.is_root() {
    return f(Some((None, false)));
  }
  let (struct_ep, svc_ep) = ctx.inner.root.adm_epoch(name);
  let guard = fiber.inner.adm_cache.load();
  if let Some(cache) = guard.as_ref()
    && let Some(val) = cache.get(struct_ep, svc_ep, name, realm, iso_ver)
  {
    match val {
      None => return f(None),
      Some((AdmTarget::None, opt)) => return f(Some((None, *opt))),
      Some((AdmTarget::SelfFiber, opt)) => return f(Some((Some(fiber), *opt))),
      Some((AdmTarget::Ancestor(w), opt)) => {
        if let Some(inner) = w.upgrade() {
          let anc = Fiber { inner };
          return f(Some((Some(&anc), *opt)));
        }
      }
    }
  }
  drop(guard);
  let res = compute_and_cache_admission(ctx, fiber, name, realm, iso_ver, struct_ep, svc_ep);
  f(res.as_ref().map(|(af, opt)| (af.as_ref(), *opt)))
}
#[cold]
fn compute_and_cache_admission(ctx: &Context, fiber: &Fiber, name: &str, realm: RealmId, iso_ver: u64, struct_ep: u64, svc_ep: u64) -> Option<(Option<Fiber>, bool)> {
  let (prefix, mut cur, mut res) = (name.split_once('.').map(|(p, _)| p), Some(ctx), None);
  while let Some(cur_ctx) = cur {
    if cur_ctx.realm_and_version(name).1 != iso_ver {
      break;
    }
    let f = cur_ctx.fiber();
    let check_inject = !f.is_root() && f.inner.parent.as_ref().map_or(0, |p| p.realm_and_version(name).1) == iso_ver;
    let d = read(&f.inner.data);
    if d.provisions.contains(name, realm) {
      res = Some((Some(f.clone()), false));
      break;
    }
    if check_inject && let Some(req) = d.inject.requirement(name).or_else(|| prefix.and_then(|p| d.inject.requirement(p))) {
      res = Some((Some(f.clone()), !req));
      break;
    }
    drop(d);
    cur = (!f.is_root() && check_inject).then(|| f.inner.parent.as_ref()).flatten();
  }
  let stored: AdmVal = res.as_ref().map(|(af, opt)| {
    let target = match af {
      None => AdmTarget::None,
      Some(af) if af.id() == fiber.id() => AdmTarget::SelfFiber,
      Some(af) => AdmTarget::Ancestor(Arc::downgrade(&af.inner)),
    };
    (target, *opt)
  });
  fiber.inner.adm_cache.rcu(|cur| {
    let mut next = match cur.as_deref() {
      Some(c) if c.struct_epoch == struct_ep && c.len() < ADM_CACHE_CAP => c.clone(),
      _ => FiberAdmCache::new(struct_ep),
    };
    next.insert(name, realm, iso_ver, svc_ep, stored.clone());
    Some(Arc::new(next))
  });
  res
}
pub(super) fn check_admission(ctx: &Context, name: &str) -> Option<(Option<Fiber>, bool)> {
  let (realm, iso_ver) = ctx.realm_and_version(name);
  with_admission(ctx, name, realm, iso_ver, |adm| adm.map(|(af, opt)| (af.cloned(), opt)))
}
