use crate::{
  context::Context,
  fiber::Fiber,
  service::{Service, TlsCacheMeta},
  utils::{AnyArc, CoreError},
};
use serde::{Deserialize, Serialize};
use std::{
  any::{Any, type_name},
  borrow::Cow,
  sync::{
    Arc, LazyLock,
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

macro_rules! impl_inject_builders {
  ($(($req:expr, $svc:ident, $svc_meta:ident, $named:ident, $named_meta:ident)),+ $(,)?) => {
    $(
      #[inline]
      pub fn $svc<S: Service>(self) -> Self { self.insert(Cow::Borrowed(S::NAME), $req, None) }
      #[inline]
      pub fn $svc_meta<S: Service>(self, metadata: S::Metadata) -> Self { self.insert(Cow::Borrowed(S::NAME), $req, Some(Arc::new(metadata))) }
      #[inline]
      pub fn $named(self, name: impl AsRef<str>) -> Self { self.insert(Cow::Owned(name.as_ref().to_owned()), $req, None) }
      #[inline]
      pub fn $named_meta<M: Any + Send + Sync + 'static>(self, name: impl AsRef<str>, metadata: M) -> Self { self.insert(Cow::Owned(name.as_ref().to_owned()), $req, Some(Arc::new(metadata))) }
    )+
  };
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
  impl_inject_builders!((true, require, require_meta, with_name, with_named_meta), (false, optional, optional_meta, optional_name, optional_named_meta));
  pub fn contains(&self, name: &str) -> bool {
    self.find(name).is_some()
  }
  pub fn names(&self) -> Vec<String> {
    self.keys().map(str::to_owned).collect()
  }
  pub fn iter(&self) -> impl Iterator<Item = (&str, bool)> + '_ {
    self.entries.iter().map(|(k, r, _)| (k.as_ref(), *r))
  }
  pub fn filter_keys(&self, mut allow: impl FnMut(&str) -> bool) -> Self {
    let mut entries = Vec::with_capacity(self.entries.len());
    let mut required_count = 0usize;
    for (k, req, meta) in &self.entries {
      if allow(k.as_ref()) {
        required_count += usize::from(*req);
        entries.push((k.clone(), *req, meta.clone()));
      }
    }
    Self { entries, required_count }
  }
  pub fn retain(&mut self, mut predicate: impl FnMut(&str) -> bool) {
    let mut required_count = 0usize;
    self.entries.retain(|(k, req, _)| {
      let keep = predicate(k.as_ref());
      if keep {
        required_count += usize::from(*req);
      }
      keep
    });
    self.required_count = required_count;
  }
  pub fn is_empty(&self) -> bool {
    self.entries.is_empty()
  }
  pub fn merge(self, other: &Self) -> Self {
    if other.entries.is_empty() {
      return self;
    }
    if self.entries.is_empty() {
      return other.clone();
    }
    let mut entries = Vec::with_capacity(self.entries.len() + other.entries.len());
    let mut required_count = 0usize;
    let mut it_a = self.entries.into_iter().peekable();
    let mut it_b = other.entries.iter().peekable();
    while let (Some(a), Some(b)) = (it_a.peek(), it_b.peek()) {
      match a.0.as_ref().cmp(b.0.as_ref()) {
        std::cmp::Ordering::Less => {
          if let Some(a) = it_a.next() {
            required_count += usize::from(a.1);
            entries.push(a);
          }
        }
        std::cmp::Ordering::Greater => {
          if let Some((k, req, meta)) = it_b.next() {
            required_count += usize::from(*req);
            entries.push((k.clone(), *req, meta.clone()));
          }
        }
        std::cmp::Ordering::Equal => {
          if let (Some((k_a, req_a, meta_a)), Some((_, req_b, meta_b))) = (it_a.next(), it_b.next()) {
            let req = req_a || *req_b;
            required_count += usize::from(req);
            entries.push((k_a, req, meta_a.or_else(|| meta_b.clone())));
          }
        }
      }
    }
    for a in it_a {
      required_count += usize::from(a.1);
      entries.push(a);
    }
    for (k, req, meta) in it_b {
      required_count += usize::from(*req);
      entries.push((k.clone(), *req, meta.clone()));
    }
    Self { entries, required_count }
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

#[derive(Clone)]
pub(super) enum AdmResolution {
  Denied,
  None(bool),
  SelfFiber(bool),
  Ancestor(Fiber, bool),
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
  pub(super) fn tls_cache_meta(&self, fiber_id: u64, struct_ep: u64, svc_ep: u64) -> TlsCacheMeta {
    match self {
      Self::None(_) => TlsCacheMeta { adm_fiber_id: fiber_id, struct_ep, svc_ep, require_active: false, adm_ancestor: None },
      Self::SelfFiber(opt) => TlsCacheMeta { adm_fiber_id: fiber_id, struct_ep, svc_ep, require_active: !*opt, adm_ancestor: None },
      Self::Ancestor(f_adm, opt) => TlsCacheMeta { adm_fiber_id: fiber_id, struct_ep, svc_ep, require_active: !*opt, adm_ancestor: Some(f_adm.downgrade()) },
      Self::Denied => TlsCacheMeta { adm_fiber_id: u64::MAX, struct_ep: 0, svc_ep: 0, require_active: false, adm_ancestor: None },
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
pub(super) fn resolve_admission(ctx: &Context, name: &str, realm: RealmId, iso_ver: u64) -> AdmResolution {
  if ctx.inner.is_root_fiber {
    return AdmResolution::None(false);
  }
  let fiber = ctx.fiber();
  if fiber.is_derived_root() {
    return AdmResolution::SelfFiber(false);
  }
  let (prefix, mut cur) = (name.split_once('.').map(|(p, _)| p), Some(ctx));
  while let Some(cur_ctx) = cur.filter(|c| c.realm_and_version(name).1 == iso_ver) {
    let f = cur_ctx.fiber();
    let (adm, next) = f.check_admission_step(name, prefix, realm, iso_ver);
    if let Some(opt) = adm {
      return if f.id() == fiber.id() { AdmResolution::SelfFiber(opt) } else { AdmResolution::Ancestor(f.clone(), opt) };
    }
    cur = next;
  }
  AdmResolution::Denied
}
#[inline]
pub(super) fn check_admission(ctx: &Context, name: &str) -> Option<(Option<Fiber>, bool)> {
  let (realm, iso_ver) = ctx.realm_and_version(name);
  resolve_admission(ctx, name, realm, iso_ver).as_ref(ctx.fiber()).map(|(af, opt)| (af.cloned(), opt))
}
