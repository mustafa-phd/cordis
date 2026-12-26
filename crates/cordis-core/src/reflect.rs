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
  sync::{
    Arc, Weak,
    atomic::{AtomicU64, Ordering},
  },
};

static NEXT_REALM_ID: AtomicU64 = AtomicU64::new(1);
pub(super) static NEXT_ISOLATE_VER: AtomicU64 = AtomicU64::new(1);

static EMPTY_INJECT: std::sync::LazyLock<Arc<Inject>> = std::sync::LazyLock::new(|| Arc::new(Inject::default()));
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
enum SmallName {
  Borrowed(&'static str),
  Inline(crate::utils::InlineStr),
}
impl SmallName {
  #[inline]
  fn from_str(s: &str) -> Self {
    Self::Inline(crate::utils::InlineStr::from_str(s))
  }
  #[inline]
  fn as_str(&self) -> &str {
    match self {
      Self::Borrowed(s) => s,
      Self::Inline(s) => s.as_str(),
    }
  }
}

#[derive(Clone)]
struct InjectEntry {
  required: bool,
  metadata: Option<AnyArc>,
}

#[derive(Clone)]
#[allow(clippy::large_enum_variant)]
enum InjectEntries {
  Inline { len: u8, items: [Option<(SmallName, InjectEntry)>; 4] },
  Many(Vec<(SmallName, InjectEntry)>),
}
impl Default for InjectEntries {
  #[inline]
  fn default() -> Self {
    Self::Inline { len: 0, items: [const { None }; 4] }
  }
}
impl InjectEntries {
  #[inline]
  fn is_empty(&self) -> bool {
    match self {
      Self::Inline { len, .. } => *len == 0,
      Self::Many(v) => v.is_empty(),
    }
  }
  #[inline]
  fn find(&self, name: &str) -> Option<&InjectEntry> {
    match self {
      Self::Inline { len, items } => items[..usize::from(*len)].iter().flatten().find(|(k, _)| k.as_str() == name).map(|(_, e)| e),
      Self::Many(v) => {
        if v.len() <= 8 {
          v.iter().find(|(k, _)| k.as_str() == name).map(|(_, e)| e)
        } else {
          v.binary_search_by(|(k, _)| k.as_str().cmp(name)).ok().map(|i| &v[i].1)
        }
      }
    }
  }
  fn iter(&self) -> InjectIter<'_> {
    match self {
      Self::Inline { len, items } => InjectIter::Inline(items[..usize::from(*len)].iter()),
      Self::Many(v) => InjectIter::Many(v.iter()),
    }
  }
}
enum InjectIter<'a> {
  Inline(std::slice::Iter<'a, Option<(SmallName, InjectEntry)>>),
  Many(std::slice::Iter<'a, (SmallName, InjectEntry)>),
}
impl<'a> Iterator for InjectIter<'a> {
  type Item = (&'a str, &'a InjectEntry);
  #[inline]
  fn next(&mut self) -> Option<Self::Item> {
    match self {
      Self::Inline(it) => it.find_map(|o| o.as_ref().map(|(k, e)| (k.as_str(), e))),
      Self::Many(it) => it.next().map(|(k, e)| (k.as_str(), e)),
    }
  }
}

#[derive(Clone, Default)]
pub struct Inject {
  entries: InjectEntries,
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
      #[inline]
      pub fn $svc<S: Service>(self) -> Self { self.insert(SmallName::Borrowed(S::NAME), $req, None) }
      #[inline]
      pub fn $meta<S: Service>(self, metadata: S::Metadata) -> Self { self.insert(SmallName::Borrowed(S::NAME), $req, Some(Arc::new(metadata))) }
      #[inline]
      pub fn $name(self, name: impl AsRef<str>) -> Self { self.insert(SmallName::from_str(name.as_ref()), $req, None) }
      #[inline]
      pub fn $nmeta<M: Any + Send + Sync + 'static>(self, name: impl AsRef<str>, metadata: M) -> Self { self.insert(SmallName::from_str(name.as_ref()), $req, Some(Arc::new(metadata))) }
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
    Self { entries: InjectEntries::Inline { len: 1, items: [Some((SmallName::Borrowed(S::NAME), InjectEntry { required: true, metadata: None })), None, None, None] }, required_count: 1 }
  }
  pub fn from_names<I: IntoIterator<Item = S>, S: Into<String>>(names: I) -> Self {
    let mut inj = Self::empty();
    for n in names {
      let s = n.into();
      inj = inj.insert(SmallName::from_str(&s), true, None);
    }
    inj
  }
  #[inline]
  fn insert(mut self, name: SmallName, required: bool, metadata: Option<AnyArc>) -> Self {
    match &mut self.entries {
      InjectEntries::Inline { len, items } => {
        let n = usize::from(*len);
        let key = name.as_str();
        for slot in items[..n].iter_mut().flatten() {
          if slot.0.as_str() == key {
            let was_req = slot.1.required;
            slot.1 = InjectEntry { required, metadata };
            if was_req != required {
              if required {
                self.required_count += 1;
              } else {
                self.required_count -= 1;
              }
            }
            return self;
          }
        }
        if n < 4 {
          items[n] = Some((name, InjectEntry { required, metadata }));
          *len += 1;
          if required {
            self.required_count += 1;
          }
          return self;
        }
        let mut v = Vec::with_capacity(8);
        for slot in items.iter_mut() {
          if let Some(item) = slot.take() {
            v.push(item);
          }
        }
        v.push((name, InjectEntry { required, metadata }));
        v.sort_unstable_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
        if required {
          self.required_count += 1;
        }
        self.entries = InjectEntries::Many(v);
      }
      InjectEntries::Many(v) => match v.binary_search_by(|(k, _)| k.as_str().cmp(name.as_str())) {
        Ok(idx) => {
          let was_req = v[idx].1.required;
          v[idx].1 = InjectEntry { required, metadata };
          if was_req != required {
            if required {
              self.required_count += 1;
            } else {
              self.required_count -= 1;
            }
          }
        }
        Err(idx) => {
          if required {
            self.required_count += 1;
          }
          v.insert(idx, (name, InjectEntry { required, metadata }));
        }
      },
    }
    self
  }
  inject_builders! {
    require, require_meta, with_name, with_named_meta => true;
    optional, optional_meta, optional_name, optional_named_meta => false;
  }
  #[inline]
  fn find_entry(&self, name: &str) -> Option<&InjectEntry> {
    self.entries.find(name)
  }
  getters! { |s|
    pub fn contains(&self, name: &str) -> bool => s.find_entry(name).is_some();
    pub(super) fn is_empty(&self) -> bool => s.entries.is_empty();
    pub(super) fn has_required(&self) -> bool => s.required_count > 0;
    pub(super) fn requirement(&self, name: &str) -> Option<bool> => s.find_entry(name).map(|e| e.required);
    pub(super) fn keys(&self) -> impl Iterator<Item = &str> => s.entries.iter().map(|(k, _)| k);
    pub(super) fn required_names(&self) -> impl Iterator<Item = &str> => s.entries.iter().filter(|(_, e)| e.required).map(|(k, _)| k);
    pub(super) fn optional_names(&self) -> impl Iterator<Item = &str> => s.entries.iter().filter(|(_, e)| !e.required).map(|(k, _)| k);
  }
  pub fn names(&self) -> Vec<String> {
    let mut out: Vec<String> = self.entries.iter().map(|(k, _)| k.to_owned()).collect();
    if matches!(self.entries, InjectEntries::Inline { .. }) {
      out.sort_unstable();
    }
    out
  }
  pub(super) fn get_metadata<M: Clone + Send + Sync + 'static>(&self, name: &str) -> Option<M> {
    self.find_entry(name)?.metadata.as_ref()?.downcast_ref::<M>().cloned()
  }
}
impl_from! { &str => Inject: |n| Self::empty().with_name(n); String => Inject: |n| Self::empty().with_name(n); Vec<String> => Inject: |n| Self::from_names(n); Vec<&str> => Inject: |n| Self::from_names(n); &[&str] => Inject: |n| Self::from_names(n.iter().copied()); }

const ADM_CACHE_CAP: usize = 512;
const ADM_SMALL_CAP: usize = 8;

#[derive(Clone, Copy)]
pub(super) enum AdmHit {
  Denied,
  None(bool),
  SelfFiber(bool),
}
impl AdmHit {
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

#[derive(Clone)]
struct AdmEntry {
  name: Arc<str>,
  realm: RealmId,
  iso_ver: u64,
  svc_epoch: u64,
  val: AdmCached,
}

type AdmMap = FastMap<Arc<str>, FastMap<(RealmId, u64), (u64, AdmCached)>>;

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
  fn get(&self, struct_ep: u64, svc_ep: u64, name: &str, realm: RealmId, iso_ver: u64) -> Option<&AdmCached> {
    if self.struct_epoch != struct_ep {
      return None;
    }
    match &self.entries {
      AdmEntries::Small(v) => v.iter().find(|e| e.realm == realm && e.iso_ver == iso_ver && e.name.as_ref() == name).and_then(|e| (e.svc_epoch == svc_ep).then_some(&e.val)),
      AdmEntries::Map(m, _) => m.get(name)?.get(&(realm, iso_ver)).and_then(|(ep, v)| (*ep == svc_ep).then_some(v)),
    }
  }
  fn insert(&mut self, name: &str, realm: RealmId, iso_ver: u64, svc_epoch: u64, val: AdmCached) {
    if let AdmEntries::Small(v) = &mut self.entries {
      if let Some(e) = v.iter_mut().find(|e| e.realm == realm && e.iso_ver == iso_ver && e.name.as_ref() == name) {
        (e.svc_epoch, e.val) = (svc_epoch, val);
        return;
      }
      if v.len() < ADM_SMALL_CAP {
        v.push(AdmEntry { name: Arc::from(name), realm, iso_ver, svc_epoch, val });
        return;
      }
      let (mut m, mut len) = (AdmMap::default(), 0);
      for e in v.drain(..) {
        len += usize::from(m.entry(e.name).or_default().insert((e.realm, e.iso_ver), (e.svc_epoch, e.val)).is_none());
      }
      self.entries = AdmEntries::Map(m, len);
    }
    if let AdmEntries::Map(m, len) = &mut self.entries {
      let inner = if let Some(inner) = m.get_mut(name) { inner } else { m.entry(Arc::from(name)).or_default() };
      *len += usize::from(inner.insert((realm, iso_ver), (svc_epoch, val)).is_none());
    }
  }
}

pub(super) fn downcast_cfg<C: Any + Send + Sync + 'static>(name: &str, cfg: AnyArc) -> Result<Arc<C>, CoreError> {
  cfg.downcast::<C>().map_err(|_| CoreError::custom(format!("component `{name}` config type mismatch, expected `{}`", type_name::<C>())))
}
pub(super) fn declared_provisions(ctx: &Context, provide: &[String]) -> Vec<(String, RealmId)> {
  provide.iter().map(|n| (n.clone(), ctx.realm_id(n))).collect()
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
  fn try_get(&self, struct_ep: u64, svc_ep: u64, packed: (u8, [u64; 3]), realm: RealmId, iso_ver: u64) -> Option<AdmHit> {
    if iso_ver >= FAST_ADM_ISO_LIMIT {
      return None;
    }
    let s1 = self.seq.load(Ordering::Acquire);
    if s1 == 0 || (s1 & 1) != 0 {
      return None;
    }
    let expected_key = iso_ver | ((packed.0 as u64) << 56);
    let se = self.struct_ep.load(Ordering::Relaxed);
    let ve = self.svc_ep.load(Ordering::Relaxed);
    let r = self.realm.load(Ordering::Relaxed);
    let im = self.iso_meta.load(Ordering::Relaxed);
    let w0 = self.w0.load(Ordering::Relaxed);
    let w1 = self.w1.load(Ordering::Relaxed);
    let w2 = self.w2.load(Ordering::Relaxed);
    if se != struct_ep || ve != svc_ep || r != realm.raw() || (im & FAST_ADM_KEY_MASK) != expected_key || w0 != packed.1[0] || w1 != packed.1[1] || w2 != packed.1[2] {
      return None;
    }
    std::sync::atomic::fence(Ordering::Acquire);
    (self.seq.load(Ordering::Relaxed) == s1).then(|| AdmHit::decode_meta(im))
  }
  fn store(&self, struct_ep: u64, svc_ep: u64, packed: (u8, [u64; 3]), realm: RealmId, iso_ver: u64, hit: AdmHit) {
    if iso_ver >= FAST_ADM_ISO_LIMIT {
      return;
    }
    let s = self.seq.load(Ordering::Relaxed);
    if (s & 1) != 0 || self.seq.compare_exchange(s, s.wrapping_add(1), Ordering::Acquire, Ordering::Relaxed).is_err() {
      return;
    }
    std::sync::atomic::fence(Ordering::Release);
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
  Hit(AdmHit),
  Ancestor(Fiber, bool),
}
impl AdmResolution {
  #[inline]
  pub(super) fn as_ref<'a>(&'a self, self_fiber: &'a Fiber) -> Option<(Option<&'a Fiber>, bool)> {
    match self {
      Self::Hit(AdmHit::Denied) => None,
      Self::Hit(AdmHit::None(opt)) => Some((None, *opt)),
      Self::Hit(AdmHit::SelfFiber(opt)) => Some((Some(self_fiber), *opt)),
      Self::Ancestor(f, opt) => Some((Some(f), *opt)),
    }
  }
  #[inline]
  pub(super) fn tls_cache_meta(&self, fiber_id: u64, struct_ep: u64, svc_ep: u64) -> (u64, u64, u64, bool) {
    match self {
      Self::Hit(AdmHit::None(_)) => (fiber_id, struct_ep, svc_ep, false),
      Self::Hit(AdmHit::SelfFiber(opt)) => (fiber_id, struct_ep, svc_ep, !*opt),
      _ => (u64::MAX, 0, 0, false),
    }
  }
}

#[derive(Clone, Copy)]
struct AdmQuery<'a> {
  name: &'a str,
  packed: Option<(u8, [u64; 3])>,
  realm: RealmId,
  iso_ver: u64,
  struct_ep: u64,
  svc_ep: u64,
}
#[inline]
pub(super) fn resolve_admission_hashed(ctx: &Context, name: &str, name_hash: u64, packed: Option<(u8, [u64; 3])>, realm: RealmId, iso_ver: u64) -> AdmResolution {
  if ctx.is_root() {
    return AdmResolution::Hit(AdmHit::None(false));
  }
  let fiber = ctx.fiber();
  let (struct_ep, svc_ep) = ctx.inner.root.adm_epochs(name_hash);
  if let Some(packed) = packed
    && let Some(hit) = fiber.inner.fast_adm.try_get(struct_ep, svc_ep, packed, realm, iso_ver)
  {
    return AdmResolution::Hit(hit);
  }
  resolve_admission_slow(ctx, fiber, AdmQuery { name, packed, realm, iso_ver, struct_ep, svc_ep })
}
#[cold]
fn resolve_admission_slow(ctx: &Context, fiber: &Fiber, q: AdmQuery<'_>) -> AdmResolution {
  if let Some(hit) = fiber.inner.adm_cache.load().as_ref().and_then(|c| c.get(q.struct_ep, q.svc_ep, q.name, q.realm, q.iso_ver)).and_then(AdmCached::to_resolution) {
    if let (Some(packed), AdmResolution::Hit(fast)) = (q.packed, &hit) {
      fiber.inner.fast_adm.store(q.struct_ep, q.svc_ep, packed, q.realm, q.iso_ver, *fast);
    }
    return hit;
  }
  let (prefix, mut cur, mut res) = (q.name.split_once('.').map(|(p, _)| p), Some(ctx), AdmResolution::Hit(AdmHit::Denied));
  while let Some(cur_ctx) = cur {
    if cur_ctx.realm_and_version(q.name).1 != q.iso_ver {
      break;
    }
    let f = cur_ctx.fiber();
    let check_inject = !f.is_root() && f.inner.parent.as_ref().map_or(0, |p| p.realm_and_version(q.name).1) == q.iso_ver;
    let d = read(&f.inner.data);
    if d.provisions.contains(q.name, q.realm) {
      res = if f.id() == fiber.id() { AdmResolution::Hit(AdmHit::SelfFiber(false)) } else { AdmResolution::Ancestor(f.clone(), false) };
      break;
    }
    if check_inject && let Some(req) = d.inject.requirement(q.name).or_else(|| prefix.and_then(|p| d.inject.requirement(p))) {
      res = if f.id() == fiber.id() { AdmResolution::Hit(AdmHit::SelfFiber(!req)) } else { AdmResolution::Ancestor(f.clone(), !req) };
      break;
    }
    drop(d);
    cur = (!f.is_root() && check_inject).then(|| f.inner.parent.as_ref()).flatten();
  }
  let stored = match &res {
    AdmResolution::Hit(h) => {
      if let Some(packed) = q.packed {
        fiber.inner.fast_adm.store(q.struct_ep, q.svc_ep, packed, q.realm, q.iso_ver, *h);
      }
      AdmCached::Hit(*h)
    }
    AdmResolution::Ancestor(af, opt) => AdmCached::Ancestor(Arc::downgrade(&af.inner), *opt),
  };
  fiber.inner.adm_cache.rcu(|cur| {
    let mut next = match cur.as_deref() {
      Some(c) if c.struct_epoch == q.struct_ep && c.len() < ADM_CACHE_CAP => c.clone(),
      _ => FiberAdmCache::new(q.struct_ep),
    };
    next.insert(q.name, q.realm, q.iso_ver, q.svc_ep, stored.clone());
    Some(Arc::new(next))
  });
  res
}
pub(super) fn check_admission(ctx: &Context, name: &str) -> Option<(Option<Fiber>, bool)> {
  let (realm, iso_ver) = ctx.realm_and_version(name);
  let res = resolve_admission_hashed(ctx, name, hash_str_const(name), pack_short_name(name), realm, iso_ver);
  res.as_ref(ctx.fiber()).map(|(af, opt)| (af.cloned(), opt))
}
