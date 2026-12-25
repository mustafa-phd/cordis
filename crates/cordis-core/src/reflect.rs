use crate::{
  context::Context,
  fiber::{Fiber, FiberInner},
  service::Service,
  utils::{AnyArc, CoreError, FastMap, hash_str_const, lock::read, pack_short_name},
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

#[derive(Clone)]
struct IsolateEntry {
  hash: u64,
  name: Cow<'static, str>,
  realm: RealmId,
  ver: u64,
}

#[derive(Clone)]
pub(super) struct IsolateTable {
  mask: usize,
  len: usize,
  slots: Vec<Option<IsolateEntry>>,
}
impl Default for IsolateTable {
  fn default() -> Self {
    Self { mask: 3, len: 0, slots: vec![None; 4] }
  }
}
impl IsolateTable {
  #[inline(always)]
  fn slot_idx(hash: u64, mask: usize) -> usize {
    ((hash ^ (hash >> 32)) as usize) & mask
  }
  #[inline(always)]
  pub(super) fn get_hashed(&self, name: &str, name_hash: u64) -> Option<(RealmId, u64)> {
    let mut idx = Self::slot_idx(name_hash, self.mask);
    loop {
      match &self.slots[idx] {
        Some(e) if e.hash == name_hash && e.name.as_ref() == name => return Some((e.realm, e.ver)),
        Some(_) => idx = (idx + 1) & self.mask,
        None => return None,
      }
    }
  }
  #[inline]
  pub(super) fn get(&self, name: &str) -> Option<(RealmId, u64)> {
    self.get_hashed(name, hash_str_const(name))
  }
  fn grow(&mut self) {
    let new_cap = self.slots.len() * 2;
    let new_mask = new_cap - 1;
    let mut new_slots = vec![None; new_cap];
    for entry in self.slots.drain(..).flatten() {
      let mut idx = Self::slot_idx(entry.hash, new_mask);
      while new_slots[idx].is_some() {
        idx = (idx + 1) & new_mask;
      }
      new_slots[idx] = Some(entry);
    }
    self.mask = new_mask;
    self.slots = new_slots;
  }
  pub(super) fn insert(&mut self, name: Cow<'static, str>, val: (RealmId, u64)) {
    let hash = hash_str_const(name.as_ref());
    if (self.len + 1) * 2 > self.slots.len() {
      self.grow();
    }
    let mut idx = Self::slot_idx(hash, self.mask);
    loop {
      match &mut self.slots[idx] {
        Some(e) if e.hash == hash && e.name.as_ref() == name.as_ref() => {
          (e.realm, e.ver) = val;
          return;
        }
        Some(_) => idx = (idx + 1) & self.mask,
        slot @ None => {
          *slot = Some(IsolateEntry { hash, name, realm: val.0, ver: val.1 });
          self.len += 1;
          return;
        }
      }
    }
  }
}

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
fn empty_str_slice() -> Arc<[String]> {
  static EMPTY: std::sync::OnceLock<Arc<[String]>> = std::sync::OnceLock::new();
  Arc::clone(EMPTY.get_or_init(|| Arc::from([])))
}

impl Default for Inject {
  fn default() -> Self {
    Self { entries: HashMap::new(), required: empty_str_slice(), optional: empty_str_slice() }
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
#[derive(Clone, Copy)]
enum FastAdmHit {
  Denied,
  None(bool),
  SelfFiber(bool),
}
impl FastAdmHit {
  #[inline]
  const fn encode_meta(self, len: u8, iso_ver: u64) -> u64 {
    let (kind, opt): (u64, u64) = match self {
      Self::Denied => (0, 0),
      Self::None(o) => (1, o as u64),
      Self::SelfFiber(o) => (2, o as u64),
    };
    iso_ver | ((len as u64) << 56) | (kind << 61) | (opt << 63)
  }
  #[inline]
  const fn decode_meta(meta: u64) -> Self {
    let kind = (meta >> 61) & 3;
    let opt = (meta >> 63) != 0;
    match kind {
      1 => Self::None(opt),
      2 => Self::SelfFiber(opt),
      _ => Self::Denied,
    }
  }
}

const FAST_ADM_ISO_LIMIT: u64 = 1u64 << 56;
const FAST_ADM_KEY_MASK: u64 = (1u64 << 61) - 1;

#[repr(align(64))]
pub(super) struct FastAdmSlot {
  seq: AtomicU64,
  struct_ep: AtomicU64,
  svc_ep: AtomicU64,
  realm: AtomicU64,
  iso_meta: AtomicU64,
  w0: AtomicU64,
  w1: AtomicU64,
  w2: AtomicU64,
}
impl FastAdmSlot {
  pub(super) const fn new() -> Self {
    Self {
      seq: AtomicU64::new(0),
      struct_ep: AtomicU64::new(0),
      svc_ep: AtomicU64::new(0),
      realm: AtomicU64::new(0),
      iso_meta: AtomicU64::new(0),
      w0: AtomicU64::new(0),
      w1: AtomicU64::new(0),
      w2: AtomicU64::new(0),
    }
  }
  #[inline]
  fn try_get(&self, struct_ep: u64, svc_ep: u64, packed: (u8, [u64; 3]), realm: RealmId, iso_ver: u64) -> Option<FastAdmHit> {
    if iso_ver >= FAST_ADM_ISO_LIMIT {
      return None;
    }
    let s1 = self.seq.load(Ordering::Acquire);
    if s1 == 0 || (s1 & 1) != 0 {
      return None;
    }
    let se = self.struct_ep.load(Ordering::Relaxed);
    let ve = self.svc_ep.load(Ordering::Relaxed);
    let r = self.realm.load(Ordering::Relaxed);
    let im = self.iso_meta.load(Ordering::Relaxed);
    let w0 = self.w0.load(Ordering::Relaxed);
    let w1 = self.w1.load(Ordering::Relaxed);
    let w2 = self.w2.load(Ordering::Relaxed);
    std::sync::atomic::fence(Ordering::Acquire);
    if self.seq.load(Ordering::Relaxed) != s1 {
      return None;
    }
    let expected_key = iso_ver | ((packed.0 as u64) << 56);
    if se == struct_ep && ve == svc_ep && r == realm.raw() && (im & FAST_ADM_KEY_MASK) == expected_key && w0 == packed.1[0] && w1 == packed.1[1] && w2 == packed.1[2] {
      Some(FastAdmHit::decode_meta(im))
    } else {
      None
    }
  }
  fn store(&self, struct_ep: u64, svc_ep: u64, packed: (u8, [u64; 3]), realm: RealmId, iso_ver: u64, hit: FastAdmHit) {
    if iso_ver >= FAST_ADM_ISO_LIMIT {
      return;
    }
    let s = self.seq.load(Ordering::Relaxed);
    if (s & 1) != 0 || self.seq.compare_exchange(s, s.wrapping_add(1), Ordering::Acquire, Ordering::Relaxed).is_err() {
      return;
    }
    self.struct_ep.store(struct_ep, Ordering::Relaxed);
    self.svc_ep.store(svc_ep, Ordering::Relaxed);
    self.realm.store(realm.raw(), Ordering::Relaxed);
    self.iso_meta.store(hit.encode_meta(packed.0, iso_ver), Ordering::Relaxed);
    self.w0.store(packed.1[0], Ordering::Relaxed);
    self.w1.store(packed.1[1], Ordering::Relaxed);
    self.w2.store(packed.1[2], Ordering::Relaxed);
    self.seq.store(s.wrapping_add(2), Ordering::Release);
  }
}

pub(super) enum AdmResolution {
  Denied,
  None(bool),
  SelfFiber(bool),
  Ancestor(Fiber, bool),
}
impl AdmResolution {
  #[inline]
  pub(super) fn as_ref<'a>(&'a self, self_fiber: &'a Fiber) -> Option<(Option<&'a Fiber>, bool)> {
    match self {
      Self::Denied => None,
      Self::None(opt) => Some((None, *opt)),
      Self::SelfFiber(opt) => Some((Some(self_fiber), *opt)),
      Self::Ancestor(f, opt) => Some((Some(f), *opt)),
    }
  }
}

#[inline]
pub(super) fn resolve_admission_hashed(ctx: &Context, name: &str, name_hash: u64, packed: Option<(u8, [u64; 3])>, realm: RealmId, iso_ver: u64) -> AdmResolution {
  if ctx.is_root() {
    return AdmResolution::None(false);
  }
  let fiber = ctx.fiber();
  let (struct_ep, svc_ep) = ctx.inner.root.adm_epoch_hashed(name_hash);
  if let Some(packed) = packed
    && let Some(hit) = fiber.inner.fast_adm.try_get(struct_ep, svc_ep, packed, realm, iso_ver)
  {
    return match hit {
      FastAdmHit::Denied => AdmResolution::Denied,
      FastAdmHit::None(opt) => AdmResolution::None(opt),
      FastAdmHit::SelfFiber(opt) => AdmResolution::SelfFiber(opt),
    };
  }
  resolve_admission_slow(ctx, fiber, name, packed, realm, iso_ver, struct_ep, svc_ep)
}
#[cold]
#[allow(clippy::too_many_arguments)]
fn resolve_admission_slow(ctx: &Context, fiber: &Fiber, name: &str, packed: Option<(u8, [u64; 3])>, realm: RealmId, iso_ver: u64, struct_ep: u64, svc_ep: u64) -> AdmResolution {
  let cached = {
    let guard = fiber.inner.adm_cache.load();
    guard.as_ref().and_then(|cache| cache.get(struct_ep, svc_ep, name, realm, iso_ver)).and_then(|val| match val {
      None => Some(AdmResolution::Denied),
      Some((AdmTarget::None, opt)) => Some(AdmResolution::None(*opt)),
      Some((AdmTarget::SelfFiber, opt)) => Some(AdmResolution::SelfFiber(*opt)),
      Some((AdmTarget::Ancestor(w), opt)) => w.upgrade().map(|inner| AdmResolution::Ancestor(Fiber { inner }, *opt)),
    })
  };
  if let Some(hit) = cached {
    return hit;
  }
  match compute_and_cache_admission(ctx, fiber, name, packed, realm, iso_ver, struct_ep, svc_ep) {
    None => AdmResolution::Denied,
    Some((None, opt)) => AdmResolution::None(opt),
    Some((Some(af), opt)) if af.id() == fiber.id() => AdmResolution::SelfFiber(opt),
    Some((Some(af), opt)) => AdmResolution::Ancestor(af, opt),
  }
}
#[cold]
#[allow(clippy::too_many_arguments)]
fn compute_and_cache_admission(ctx: &Context, fiber: &Fiber, name: &str, packed: Option<(u8, [u64; 3])>, realm: RealmId, iso_ver: u64, struct_ep: u64, svc_ep: u64) -> Option<(Option<Fiber>, bool)> {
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
  if let Some(packed) = packed {
    let fast_hit = match &stored {
      None => Some(FastAdmHit::Denied),
      Some((AdmTarget::None, opt)) => Some(FastAdmHit::None(*opt)),
      Some((AdmTarget::SelfFiber, opt)) => Some(FastAdmHit::SelfFiber(*opt)),
      Some((AdmTarget::Ancestor(_), _)) => None,
    };
    if let Some(hit) = fast_hit {
      fiber.inner.fast_adm.store(struct_ep, svc_ep, packed, realm, iso_ver, hit);
    }
  }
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
  let res = resolve_admission_hashed(ctx, name, hash_str_const(name), pack_short_name(name), realm, iso_ver);
  res.as_ref(ctx.fiber()).map(|(af, opt)| (af.cloned(), opt))
}
