use super::{
  NEXT_BINDING_ID, Service,
  registry::{ServiceRegistryInner, SlotData, SlotEntry},
};
use crate::{
  context::Context,
  fiber::Disposable,
  reflect::RealmId,
  utils::{
    AnyArc, CoreError, RealmMap, catch_sync, hash_str_const,
    lock::{lock, read},
  },
};
use arc_swap::{ArcSwap, Guard};
use std::{
  any::{Any, type_name},
  sync::{
    Arc, LazyLock, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
  },
};

pub(super) type DecoratorFn = dyn Fn(&Context, AnyArc) -> Result<AnyArc, CoreError> + Send + Sync;

#[derive(Clone)]
pub(super) struct DecoratorEntry {
  pub(super) id: u64,
  pub(super) priority: i32,
  pub(super) fiber_id: u64,
  pub(super) ctx: Context,
  pub(super) transform: Arc<DecoratorFn>,
}

pub(super) struct DecoratorBucket {
  pub(super) version: u64,
  pub(super) entries: Arc<[DecoratorEntry]>,
}

static EMPTY_DECORATOR_MAP: LazyLock<Arc<RealmMap<Arc<DecoratorBucket>>>> = LazyLock::new(|| Arc::new(RealmMap::default()));

pub(super) struct DecoratorRegistry {
  write_lock: Mutex<()>,
  next_version: AtomicU64,
  buckets: ArcSwap<RealmMap<Arc<DecoratorBucket>>>,
}
impl Default for DecoratorRegistry {
  fn default() -> Self {
    Self { write_lock: Mutex::new(()), next_version: AtomicU64::new(1), buckets: ArcSwap::new(Arc::clone(&EMPTY_DECORATOR_MAP)) }
  }
}
impl DecoratorRegistry {
  fn insert(&self, name: Arc<str>, realm: RealmId, entry: DecoratorEntry) {
    let old = {
      let _lk = lock(&self.write_lock);
      let mut next = (**self.buckets.load()).clone();
      let mut list = next.get(&name, realm).map_or_else(Vec::new, |b| b.entries.to_vec());
      let pos = list.partition_point(|e| (e.priority, e.id) <= (entry.priority, entry.id));
      list.insert(pos, entry);
      let version = self.next_version.fetch_add(1, Ordering::AcqRel);
      next.insert(name, realm, Arc::new(DecoratorBucket { version, entries: Arc::from(list) }));
      self.buckets.swap(Arc::new(next))
    };
    drop(old);
  }
  fn remove(&self, name: &str, realm: RealmId, id: u64) -> bool {
    let old = {
      let _lk = lock(&self.write_lock);
      let cur = self.buckets.load();
      let Some(bucket) = cur.get(name, realm) else { return false };
      let Some(pos) = bucket.entries.iter().position(|e| e.id == id) else { return false };
      let mut next = (**cur).clone();
      if bucket.entries.len() == 1 {
        next.remove(name, realm);
      } else {
        let mut list = bucket.entries.to_vec();
        list.remove(pos);
        let version = self.next_version.fetch_add(1, Ordering::AcqRel);
        next.insert(Arc::from(name), realm, Arc::new(DecoratorBucket { version, entries: Arc::from(list) }));
      }
      self.buckets.swap(Arc::new(next))
    };
    drop(old);
    true
  }
  #[inline(always)]
  pub(super) fn get_bucket(&self, name: &str, realm: RealmId) -> Option<Arc<DecoratorBucket>> {
    self.buckets.load().get(name, realm).cloned()
  }
  #[inline(always)]
  pub(super) fn version(&self, name: &str, realm: RealmId) -> u64 {
    self.buckets.load().get(name, realm).map_or(0, |b| b.version)
  }
  #[inline(always)]
  pub(super) fn snapshot_map(&self) -> Guard<Arc<RealmMap<Arc<DecoratorBucket>>>> {
    self.buckets.load()
  }
}

fn box_decorator<T: Any + Send + Sync + 'static, F: Fn(&Context, Arc<T>) -> Result<Arc<T>, CoreError> + Send + Sync + 'static>(name: Arc<str>, decorator: F) -> Arc<DecoratorFn> {
  Arc::new(move |ctx, val| {
    let typed = val.downcast::<T>().map_err(|_| CoreError::TypeMismatch { service: name.as_ref().to_owned(), expected: type_name::<T>().to_owned() })?;
    catch_sync(&name, || decorator(ctx, typed)).map(|v| v as AnyArc)
  })
}

fn apply_decorator_chain(entries: &[DecoratorEntry], base: AnyArc, scoped_caller: Option<&Context>) -> Result<AnyArc, CoreError> {
  let mut cur = base;
  for entry in entries {
    cur = if let Some(caller) = scoped_caller.filter(|c| c.inner.scoped_instances.is_some()) {
      let exec_ctx = entry.ctx.scoped_exec_ctx(caller);
      (entry.transform)(&exec_ctx, cur)?
    } else {
      (entry.transform)(&entry.ctx, cur)?
    };
  }
  Ok(cur)
}

impl ServiceRegistryInner {
  #[inline]
  pub(super) fn decorator_registry(&self) -> &DecoratorRegistry {
    self.decorators.get_or_init(|| Box::new(DecoratorRegistry::default()))
  }
  #[inline(always)]
  pub(super) fn decorator_version(&self, name: &str, realm: RealmId) -> u64 {
    self.decorators.get().map_or(0, |r| r.version(name, realm))
  }
  #[inline]
  pub(super) fn compose_initial(&self, name: &str, realm: RealmId, base: &AnyArc) -> Result<(u64, AnyArc), CoreError> {
    let Some(bucket) = self.decorators.get().and_then(|r| r.get_bucket(name, realm)) else {
      return Ok((0, Arc::clone(base)));
    };
    let published = apply_decorator_chain(&bucket.entries, Arc::clone(base), None)?;
    Ok((bucket.version, published))
  }
  #[inline]
  pub(super) fn decorate_if_present(&self, name: &str, realm: RealmId, value: AnyArc, scoped_caller: Option<&Context>) -> Result<AnyArc, CoreError> {
    let Some(bucket) = self.decorators.get().and_then(|r| r.get_bucket(name, realm)) else {
      return Ok(value);
    };
    apply_decorator_chain(&bucket.entries, value, scoped_caller)
  }
  pub(super) fn recompose_slot(&self, name: &str, realm: RealmId) -> Result<bool, CoreError> {
    let si = self.shard_idx(hash_str_const(name), realm);
    loop {
      let (binding, base_val, typed_key, check, provider_is_root, provider, ver, entries) = {
        let _w = lock(&self.shard_locks[si]);
        let cur = self.by_name[si].load();
        let Some(entry) = cur.get(name, realm).and_then(|c| c.load_full()) else {
          return Ok(false);
        };
        let bv = read(&entry.binding.val);
        let SlotData::Eager(base_val) = &bv.0 else {
          return Ok(false);
        };
        let (ver, entries) = match self.decorators.get().and_then(|r| r.get_bucket(name, realm)) {
          Some(b) => (b.version, Some(Arc::clone(&b.entries))),
          None => (0, None),
        };
        (Arc::clone(&entry.binding), Arc::clone(base_val), bv.1, bv.2, entry.provider_is_root, entry.provider.clone(), ver, entries)
      };
      let published = match entries {
        Some(ref list) => apply_decorator_chain(list, Arc::clone(&base_val), None)?,
        None => Arc::clone(&base_val),
      };
      let old = {
        let _w = lock(&self.shard_locks[si]);
        let cur = self.by_name[si].load();
        let Some(entry) = cur.get(name, realm).and_then(|c| c.load_full()) else {
          return Ok(false);
        };
        if entry.binding.id != binding.id {
          continue;
        }
        let bv = read(&entry.binding.val);
        let SlotData::Eager(cur_base) = &bv.0 else {
          return Ok(false);
        };
        if !Arc::ptr_eq(cur_base, &base_val) || bv.1 != typed_key {
          continue;
        }
        if self.decorator_version(name, realm) != ver {
          continue;
        }
        let new_entry = Arc::new(SlotEntry { provider_is_root, data: SlotData::Eager(published), typed_key, check, binding: Arc::clone(&binding), provider });
        Some(self.write_slot(si, &cur, &binding.name, realm, typed_key, new_entry))
      };
      drop(old);
      return Ok(true);
    }
  }
}

impl Context {
  fn decorate_inner(&self, name: Arc<str>, transform: Arc<DecoratorFn>, priority: i32) -> Result<Disposable, CoreError> {
    let fiber = self.fiber();
    fiber.assert_running_generation(self.generation())?;
    let realm = self.realm_id(&name);
    let id = NEXT_BINDING_ID.fetch_add(1, Ordering::Relaxed);
    let entry = DecoratorEntry { id, priority, fiber_id: fiber.id(), ctx: self.clone(), transform };
    let reg = Arc::clone(&self.inner.root.services);
    reg.decorator_registry().insert(Arc::clone(&name), realm, entry);
    if let Err(err) = reg.recompose_slot(&name, realm) {
      reg.decorator_registry().remove(&name, realm, id);
      return Err(err);
    }
    let removed = Arc::new(AtomicBool::new(false));
    let (r_cb, n_cb, ctx_cb, rm_cb) = (Arc::clone(&reg), Arc::clone(&name), self.clone(), Arc::clone(&removed));
    let disp = self
      .on_dispose(move || {
        if !rm_cb.swap(true, Ordering::AcqRel) {
          r_cb.decorator_registry().remove(&n_cb, realm, id);
          let res = r_cb.recompose_slot(&n_cb, realm);
          r_cb.notify_service_change(&ctx_cb, &n_cb, realm);
          res?;
        }
        Ok(())
      })
      .inspect_err(|_| {
        if !removed.swap(true, Ordering::AcqRel) {
          reg.decorator_registry().remove(&name, realm, id);
          _ = reg.recompose_slot(&name, realm);
        }
      })?;
    reg.notify_service_change(self, &name, realm);
    Ok(disp)
  }
  pub fn decorate<S: Service, F: Fn(&Context, Arc<S>) -> Result<Arc<S>, CoreError> + Send + Sync + 'static>(&self, decorator: F) -> Result<Disposable, CoreError> {
    self.decorate_priority(decorator, 0)
  }
  pub fn decorate_priority<S: Service, F: Fn(&Context, Arc<S>) -> Result<Arc<S>, CoreError> + Send + Sync + 'static>(&self, decorator: F, priority: i32) -> Result<Disposable, CoreError> {
    let name: Arc<str> = Arc::from(S::NAME);
    self.decorate_inner(Arc::clone(&name), box_decorator(name, decorator), priority)
  }
  pub fn decorate_named<T: Any + Send + Sync + 'static, F: Fn(&Context, Arc<T>) -> Result<Arc<T>, CoreError> + Send + Sync + 'static>(
    &self, name: impl Into<String>, decorator: F,
  ) -> Result<Disposable, CoreError> {
    self.decorate_named_priority(name, decorator, 0)
  }
  pub fn decorate_named_priority<T: Any + Send + Sync + 'static, F: Fn(&Context, Arc<T>) -> Result<Arc<T>, CoreError> + Send + Sync + 'static>(
    &self, name: impl Into<String>, decorator: F, priority: i32,
  ) -> Result<Disposable, CoreError> {
    let name: Arc<str> = Arc::from(name.into());
    self.decorate_inner(Arc::clone(&name), box_decorator(name, decorator), priority)
  }
}
