use super::{NEXT_BINDING_ID, Scoped, Service, ValueCheckFn, registry::provider_visible_to, typed_check};
use crate::{
  context::Context,
  fiber::{Disposable, Fiber},
  reflect::RealmId,
  utils::{AnyArc, CoreError, RealmMap, lock::lock},
};
use arc_swap::ArcSwap;
use std::{
  any::Any,
  sync::{
    Arc, LazyLock, Mutex, OnceLock,
    atomic::{AtomicBool, Ordering},
  },
};

#[derive(Clone)]
struct MultiEntry {
  id: u64,
  priority: i32,
  provider_is_root: bool,
  provider: Fiber,
  value: AnyArc,
  check: Option<ValueCheckFn>,
}
impl MultiEntry {
  #[inline(always)]
  fn visible_to(&self, ctx: &Context) -> bool {
    provider_visible_to(self.provider_is_root, &self.provider, ctx) && self.check.is_none_or(|c| c(self.value.as_ref(), ctx))
  }
}

struct MultiBucket {
  entries: Arc<[MultiEntry]>,
  all_fast: bool,
  typed_fast: OnceLock<Box<dyn Any + Send + Sync>>,
}
impl MultiBucket {
  fn new(entries: Vec<MultiEntry>) -> Arc<Self> {
    let all_fast = entries.iter().all(|e| e.provider_is_root && e.check.is_none());
    Arc::new(Self { entries: Arc::from(entries), all_fast, typed_fast: OnceLock::new() })
  }
  #[inline]
  fn fast_typed_slice<S: Service>(&self) -> Option<&[Arc<S>]> {
    if !self.all_fast {
      return None;
    }
    let boxed = self.typed_fast.get_or_init(|| {
      let vals: Option<Box<[Arc<S>]>> = self.entries.iter().map(|e| Arc::clone(&e.value).downcast::<S>().ok()).collect();
      Box::new(vals) as Box<dyn Any + Send + Sync>
    });
    boxed.downcast_ref::<Option<Box<[Arc<S>]>>>()?.as_deref()
  }
}

static EMPTY_MULTI_MAP: LazyLock<Arc<RealmMap<Arc<MultiBucket>>>> = LazyLock::new(|| Arc::new(RealmMap::default()));

pub(super) struct MultiRegistry {
  write_lock: Mutex<()>,
  buckets: ArcSwap<RealmMap<Arc<MultiBucket>>>,
}
impl Default for MultiRegistry {
  fn default() -> Self {
    Self { write_lock: Mutex::new(()), buckets: ArcSwap::new(Arc::clone(&EMPTY_MULTI_MAP)) }
  }
}
impl MultiRegistry {
  fn insert(&self, name: Arc<str>, realm: RealmId, entry: MultiEntry) {
    let old = {
      let _lk = lock(&self.write_lock);
      let mut next = (**self.buckets.load()).clone();
      let mut list = next.get(&name, realm).map_or_else(Vec::new, |b| b.entries.to_vec());
      let pos = list.partition_point(|e| (e.priority, e.id) <= (entry.priority, entry.id));
      list.insert(pos, entry);
      next.insert(name, realm, MultiBucket::new(list));
      self.buckets.swap(Arc::new(next))
    };
    drop(old);
  }
  fn remove(&self, name: &str, realm: RealmId, id: u64) {
    let old = {
      let _lk = lock(&self.write_lock);
      let cur = self.buckets.load();
      let Some(bucket) = cur.get(name, realm) else { return };
      let Some(pos) = bucket.entries.iter().position(|e| e.id == id) else { return };
      let mut next = (**cur).clone();
      if bucket.entries.len() == 1 {
        next.remove(name, realm);
      } else {
        let mut list = bucket.entries.to_vec();
        list.remove(pos);
        next.insert(Arc::from(name), realm, MultiBucket::new(list));
      }
      self.buckets.swap(Arc::new(next))
    };
    drop(old);
  }
  #[inline(always)]
  fn get_bucket(&self, name: &str, realm: RealmId) -> Option<Arc<MultiBucket>> {
    self.buckets.load().get(name, realm).cloned()
  }
}

impl Context {
  fn provide_multi_inner(&self, name: Arc<str>, value: AnyArc, priority: i32, check: Option<ValueCheckFn>) -> Result<Disposable, CoreError> {
    let fiber = self.fiber();
    fiber.assert_running_generation(self.generation())?;
    let realm = self.realm_id(&name);
    let id = NEXT_BINDING_ID.fetch_add(1, Ordering::Relaxed);
    let entry = MultiEntry { id, priority, provider_is_root: fiber.is_root(), provider: fiber.clone(), value, check };
    let reg = Arc::clone(&self.inner.root.services);
    reg.multi_registry().insert(Arc::clone(&name), realm, entry);
    let removed = Arc::new(AtomicBool::new(false));
    let (r_cb, n_cb, rm_cb) = (Arc::clone(&reg), Arc::clone(&name), Arc::clone(&removed));
    self
      .on_dispose(move || {
        if !rm_cb.swap(true, Ordering::AcqRel) {
          r_cb.multi_registry().remove(&n_cb, realm, id);
        }
        Ok(())
      })
      .inspect_err(|_| {
        if !removed.swap(true, Ordering::AcqRel) {
          reg.multi_registry().remove(&name, realm, id);
        }
      })
  }
  pub fn provide_multi<S: Service>(&self, value: Arc<S>) -> Result<Disposable, CoreError> {
    self.provide_multi_priority(value, 0)
  }
  pub fn provide_multi_priority<S: Service>(&self, value: Arc<S>, priority: i32) -> Result<Disposable, CoreError> {
    self.provide_multi_inner(Arc::from(S::NAME), value as AnyArc, priority, S::HAS_CHECK.then_some(typed_check::<S> as ValueCheckFn))
  }
  pub fn provide_multi_named<T: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<T>) -> Result<Disposable, CoreError> {
    self.provide_multi_named_priority(name, value, 0)
  }
  pub fn provide_multi_named_priority<T: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<T>, priority: i32) -> Result<Disposable, CoreError> {
    self.provide_multi_inner(Arc::from(name.into()), value as AnyArc, priority, None)
  }
  fn load_multi_bucket(&self, name: &str) -> Result<Option<Arc<MultiBucket>>, CoreError> {
    self.fiber().assert_running_generation(self.generation()).map_err(|_| CoreError::InactiveContext(name.to_owned()))?;
    Ok(self.inner.root.services.multi.get().and_then(|m| m.get_bucket(name, self.realm_id(name))))
  }
  pub fn with_multi_services<S: Service, R>(&self, f: impl FnOnce(&[Arc<S>]) -> R) -> Result<R, CoreError> {
    let Some(bucket) = self.load_multi_bucket(S::NAME)? else { return Ok(f(&[])) };
    if let Some(slice) = bucket.fast_typed_slice::<S>() {
      return Ok(f(slice));
    }
    let vals: Vec<Arc<S>> = bucket.entries.iter().filter(|e| e.visible_to(self)).filter_map(|e| Arc::clone(&e.value).downcast::<S>().ok()).collect();
    Ok(f(&vals))
  }
  pub fn multi_services<S: Service>(&self) -> Result<Vec<Scoped<S>>, CoreError> {
    self.with_multi_services::<S, _>(|vals| vals.iter().map(|s| Scoped::from_direct(Arc::clone(s), self.clone())).collect())
  }
  pub fn multi_services_named<T: Any + Send + Sync + 'static>(&self, name: &str) -> Result<Vec<Arc<T>>, CoreError> {
    let Some(bucket) = self.load_multi_bucket(name)? else { return Ok(Vec::new()) };
    Ok(bucket.entries.iter().filter(|e| e.visible_to(self)).filter_map(|e| Arc::clone(&e.value).downcast::<T>().ok()).collect())
  }
  pub fn multi_service_count<S: Service>(&self) -> Result<usize, CoreError> {
    self.with_multi_services::<S, _>(|vals| vals.len())
  }
  pub fn multi_service_count_named(&self, name: &str) -> Result<usize, CoreError> {
    let Some(bucket) = self.load_multi_bucket(name)? else { return Ok(0) };
    Ok(bucket.entries.iter().filter(|e| e.visible_to(self)).count())
  }
}
