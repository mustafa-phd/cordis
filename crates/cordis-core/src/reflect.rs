use crate::context::Context;
use crate::fiber::{Fiber, FiberInner};
use crate::service::Service;
use crate::utils::lock::{read, write};
use crate::utils::{AnyArc, CoreError};
use serde::{Deserialize, Serialize};
use std::any::{Any, type_name};
use std::borrow::{Borrow, Cow};
use std::collections::{HashMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};

static NEXT_REALM_ID: AtomicU64 = AtomicU64::new(1);
pub(super) static NEXT_ISOLATE_VER: AtomicU64 = AtomicU64::new(1);

pub(super) type IsolateMap = HashMap<Cow<'static, str>, (RealmId, u64)>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RealmId(u64);
impl RealmId {
  pub const SHARED: Self = Self(0);
  fns! { pub fn new() -> Self { Self(NEXT_REALM_ID.fetch_add(1, Ordering::Relaxed)) } pub fn raw(self) -> u64 { self.0 } pub fn is_shared(self) -> bool { self.0 == 0 } }
}
impl_default_new!(RealmId);

pub(super) struct InterceptLink {
  pub(super) parent: Option<Arc<InterceptLink>>,
  pub(super) name: Cow<'static, str>,
  pub(super) value: AnyArc,
}
fns! { impl Drop for InterceptLink { fn drop(&mut self) { let mut cur = self.parent.take(); while let Some(arc) = cur { match Arc::try_unwrap(arc) { Ok(mut link) => cur = link.parent.take(), Err(_) => break } } } } }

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
fns! {
  impl Default for Inject { fn default() -> Self { Self { entries: HashMap::new(), required: Arc::from([]), optional: Arc::from([]) } } }
  impl<const N: usize> From<[&str; N]> for Inject { fn from(n: [&str; N]) -> Self { Self::from_names(n) } }
}
impl Inject {
  fns! {
    fn rebuild_slices(&mut self) {
      let (mut req, mut opt): (Vec<String>, Vec<String>) = (self.entries.iter().filter(|(_, e)| e.required).map(|(k, _)| k.clone()).collect(), self.entries.iter().filter(|(_, e)| !e.required).map(|(k, _)| k.clone()).collect());
      req.sort(); opt.sort();
      (self.required, self.optional) = (Arc::from(req), Arc::from(opt));
    }
    pub fn empty() -> Self { Self::default() }
    pub fn of<S: Service>() -> Self { Self::empty().require::<S>() }
    pub fn from_names<I: IntoIterator<Item = S>, S: Into<String>>(names: I) -> Self { let mut inj = Self { entries: names.into_iter().map(|n| (n.into(), InjectEntry { required: true, metadata: None })).collect(), ..Self::default() }; inj.rebuild_slices(); inj }
    fn insert(mut self, name: String, required: bool, metadata: Option<AnyArc>) -> Self { self.entries.insert(name, InjectEntry { required, metadata }); self.rebuild_slices(); self }
    pub fn require<S: Service>(self) -> Self { self.insert(S::NAME.to_owned(), true, None) }
    pub fn require_meta<S: Service>(self, metadata: S::Metadata) -> Self { self.with_named_meta(S::NAME, metadata) }
    pub fn with_name(self, name: impl Into<String>) -> Self { self.insert(name.into(), true, None) }
    pub fn with_named_meta<M: Any + Send + Sync + 'static>(self, name: impl Into<String>, metadata: M) -> Self { self.insert(name.into(), true, Some(Arc::new(metadata))) }
    pub fn optional<S: Service>(self) -> Self { self.insert(S::NAME.to_owned(), false, None) }
    pub fn optional_meta<S: Service>(self, metadata: S::Metadata) -> Self { self.optional_named_meta(S::NAME, metadata) }
    pub fn optional_name(self, name: impl Into<String>) -> Self { self.insert(name.into(), false, None) }
    pub fn optional_named_meta<M: Any + Send + Sync + 'static>(self, name: impl Into<String>, metadata: M) -> Self { self.insert(name.into(), false, Some(Arc::new(metadata))) }
    pub fn contains(&self, name: &str) -> bool { self.entries.contains_key(name) }
    #[inline] pub(super) fn is_empty(&self) -> bool { self.entries.is_empty() }
    #[inline] pub(super) fn has_required(&self) -> bool { !self.required.is_empty() }
    pub(super) fn requirement(&self, name: &str) -> Option<bool> { self.entries.get(name).map(|e| e.required) }
    pub fn names(&self) -> Vec<String> { let mut v: Vec<_> = self.entries.keys().cloned().collect(); v.sort(); v }
    pub(super) fn keys(&self) -> impl Iterator<Item = &str> { self.entries.keys().map(String::as_str) }
    pub(super) fn get_metadata<M: Clone + Send + Sync + 'static>(&self, name: &str) -> Option<M> { self.entries.get(name)?.metadata.as_ref()?.downcast_ref::<M>().cloned() }
  }
}
impl_from! { &str => Inject: |n| Self::empty().with_name(n); String => Inject: |n| Self::empty().with_name(n); Vec<String> => Inject: |n| Self::from_names(n); Vec<&str> => Inject: |n| Self::from_names(n); &[&str] => Inject: |n| Self::from_names(n.iter().copied()); }

const ADM_CACHE_CAP: usize = 512;

trait AdmLookup {
  fn as_parts(&self) -> (&str, RealmId, u64);
}
impl PartialEq for dyn AdmLookup + '_ {
  fn eq(&self, other: &Self) -> bool {
    self.as_parts() == other.as_parts()
  }
}
impl Eq for dyn AdmLookup + '_ {}
impl Hash for dyn AdmLookup + '_ {
  fn hash<H: Hasher>(&self, state: &mut H) {
    self.as_parts().hash(state);
  }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct AdmKey(Arc<str>, RealmId, u64);
impl AdmLookup for AdmKey {
  fn as_parts(&self) -> (&str, RealmId, u64) {
    (&self.0, self.1, self.2)
  }
}
impl<'a> Borrow<dyn AdmLookup + 'a> for AdmKey {
  fn borrow(&self) -> &(dyn AdmLookup + 'a) {
    self
  }
}
struct AdmKeyRef<'a>(&'a str, RealmId, u64);
impl AdmLookup for AdmKeyRef<'_> {
  fn as_parts(&self) -> (&str, RealmId, u64) {
    (self.0, self.1, self.2)
  }
}

type AdmVal = Option<(Option<Weak<FiberInner>>, bool)>;

#[derive(Default)]
pub(super) struct FiberAdmCache {
  epoch: u64,
  map: HashMap<AdmKey, AdmVal>,
  order: VecDeque<AdmKey>,
}
impl FiberAdmCache {
  fn get(&self, epoch: u64, name: &str, realm: RealmId, iso_ver: u64) -> Option<Option<(Option<Fiber>, bool)>> {
    if self.epoch != epoch {
      return None;
    }
    let q = AdmKeyRef(name, realm, iso_ver);
    match self.map.get(&q as &dyn AdmLookup)? {
      None => Some(None),
      Some((None, opt)) => Some(Some((None, *opt))),
      Some((Some(w), opt)) => Some(Some((Some(Fiber { inner: w.upgrade()? }), *opt))),
    }
  }
  fn insert(&mut self, epoch: u64, name: &str, realm: RealmId, iso_ver: u64, val: &Option<(Option<Fiber>, bool)>) {
    if self.epoch != epoch {
      self.map.clear();
      self.order.clear();
      self.epoch = epoch;
    }
    let key = AdmKey(Arc::from(name), realm, iso_ver);
    let stored = val.as_ref().map(|(f, opt)| (f.as_ref().map(|f| Arc::downgrade(&f.inner)), *opt));
    if let std::collections::hash_map::Entry::Occupied(mut e) = self.map.entry(key.clone()) {
      e.insert(stored);
      return;
    }
    if self.map.len() >= ADM_CACHE_CAP
      && let Some(old) = self.order.pop_front()
    {
      self.map.remove(&old);
    }
    self.order.push_back(key.clone());
    self.map.insert(key, stored);
  }
}

fns! {
  pub(super) fn downcast_cfg<C: Any + Send + Sync + 'static>(name: &str, cfg: AnyArc) -> Result<Arc<C>, CoreError> { cfg.downcast::<C>().map_err(|_| CoreError::custom(format!("component `{name}` config type mismatch, expected `{}`", type_name::<C>()))) }
  pub(super) fn declared_provisions(ctx: &Context, provide: &[String]) -> Vec<(String, RealmId)> { provide.iter().map(|n| (n.clone(), ctx.realm_id(n))).collect() }
  pub(super) fn check_admission(ctx: &Context, name: &str) -> Option<(Option<Fiber>, bool)> {
    let fiber = ctx.fiber();
    if fiber.is_root() { return Some((None, false)); }
    let ((realm, iso_ver), epoch) = (ctx.realm_and_version(name), ctx.inner.root.adm_epoch.load(Ordering::Acquire));
    if let Some(hit) = read(&fiber.inner.adm_cache).get(epoch, name, realm, iso_ver) { return hit; }
    let (prefix, mut cur, mut res) = (name.split_once('.').map(|(p, _)| p), Some(ctx), None);
    while let Some(cur_ctx) = cur {
      if cur_ctx.realm_and_version(name).1 != iso_ver { break; }
      let f = cur_ctx.fiber();
      let check_inject = !f.is_root() && f.inner.parent.as_ref().map_or(0, |p| p.realm_and_version(name).1) == iso_ver;
      let d = read(&f.inner.data);
      if d.provisions.contains(name, realm) { res = Some((Some(f.clone()), false)); break; }
      if check_inject && let Some(req) = d.inject.requirement(name).or_else(|| prefix.and_then(|p| d.inject.requirement(p))) { res = Some((Some(f.clone()), !req)); break; }
      drop(d);
      cur = (!f.is_root() && check_inject).then(|| f.inner.parent.as_ref()).flatten();
    }
    write(&fiber.inner.adm_cache).insert(epoch, name, realm, iso_ver, &res);
    res
  }
}
