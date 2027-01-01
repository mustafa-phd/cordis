use super::{
  NEXT_BINDING_ID, Service,
  bucket::{RealmBucket, RealmBucketRegistry, SortedRealmEntry},
  registry::{BindingChain, ServiceBinding, ServiceRegistryInner, SlotData, SlotEntry},
};
use crate::{
  context::Context,
  fiber::Disposable,
  inspect::ServiceDecoratorInfo,
  reflect::RealmId,
  utils::{
    AnyArc, CoreError, catch_sync, hash_str_const,
    lock::{lock, read},
  },
};
use std::{
  any::{Any, type_name},
  sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
  },
};

type DecoratorFn = dyn Fn(AnyArc, &Context) -> Result<AnyArc, CoreError> + Send + Sync;

#[derive(Clone)]
struct DecoratorEntry {
  id: u64,
  priority: i32,
  fiber_id: u64,
  ctx: Context,
  transform: Arc<DecoratorFn>,
}
impl SortedRealmEntry for DecoratorEntry {
  #[inline(always)]
  fn id(&self) -> u64 {
    self.id
  }
  #[inline(always)]
  fn priority(&self) -> i32 {
    self.priority
  }
}

struct DecoratorBucket {
  version: u64,
  entries: Arc<[DecoratorEntry]>,
}
impl RealmBucket for DecoratorBucket {
  type Entry = DecoratorEntry;
  #[inline(always)]
  fn entries(&self) -> &[DecoratorEntry] {
    &self.entries
  }
}

pub(super) struct DecoratorRegistry {
  inner: RealmBucketRegistry<DecoratorBucket>,
  next_version: AtomicU64,
}
impl Default for DecoratorRegistry {
  fn default() -> Self {
    Self { inner: RealmBucketRegistry::default(), next_version: AtomicU64::new(1) }
  }
}
impl DecoratorRegistry {
  fn build_bucket(&self, entries: Vec<DecoratorEntry>) -> Arc<DecoratorBucket> {
    let version = self.next_version.fetch_add(1, Ordering::Relaxed);
    Arc::new(DecoratorBucket { version, entries: Arc::from(entries) })
  }
  fn insert(&self, name: Arc<str>, realm: RealmId, entry: DecoratorEntry) {
    self.inner.insert_with(name, realm, entry, |list| self.build_bucket(list));
  }
  fn remove(&self, name: &str, realm: RealmId, id: u64) -> bool {
    self.inner.remove_with(name, realm, id, |list| self.build_bucket(list))
  }
  #[inline(always)]
  fn with_bucket<R>(&self, name: &str, realm: RealmId, f: impl FnOnce(&DecoratorBucket) -> R) -> Option<R> {
    self.inner.with_bucket(name, realm, f)
  }
  #[inline(always)]
  fn get_bucket(&self, name: &str, realm: RealmId) -> Option<Arc<DecoratorBucket>> {
    self.inner.get_bucket(name, realm)
  }
  pub(super) fn inspect_info(&self, name: &str, realm: RealmId) -> Vec<ServiceDecoratorInfo> {
    self.with_bucket(name, realm, |b| b.entries.iter().map(|e| ServiceDecoratorInfo { fiber_id: e.fiber_id, priority: e.priority }).collect()).unwrap_or_default()
  }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SlotPresence {
  Absent,
  Deferred,
  EagerUpdated,
}

fn compose_chain(name: &str, mut val: AnyArc, entries: &[DecoratorEntry]) -> Result<AnyArc, CoreError> {
  for entry in entries {
    val = catch_sync(name, || (entry.transform)(val, &entry.ctx))?;
  }
  Ok(val)
}

impl ServiceRegistryInner {
  #[inline(always)]
  fn snapshot_decorators(&self, name: &str, realm: RealmId) -> Option<Arc<DecoratorBucket>> {
    self.decorators.get().and_then(|reg| reg.get_bucket(name, realm))
  }
  #[inline(always)]
  pub(super) fn decorator_version(&self, name: &str, realm: RealmId) -> u64 {
    self.decorators.get().and_then(|reg| reg.with_bucket(name, realm, |b| b.version)).unwrap_or(0)
  }
  pub(super) fn compose_for_slot(&self, name: &str, realm: RealmId, base: AnyArc) -> Result<(AnyArc, u64), CoreError> {
    match self.snapshot_decorators(name, realm) {
      Some(bucket) => compose_chain(name, base, &bucket.entries).map(|v| (v, bucket.version)),
      None => Ok((base, 0)),
    }
  }
  #[inline]
  pub(super) fn apply_decorators(&self, name: &str, realm: RealmId, base: AnyArc) -> Result<AnyArc, CoreError> {
    let Some(bucket) = self.snapshot_decorators(name, realm) else {
      return Ok(base);
    };
    compose_chain(name, base, &bucket.entries)
  }
  #[inline]
  pub(super) fn apply_alias_decorators(&self, chain: &BindingChain, mut val: AnyArc) -> Result<AnyArc, CoreError> {
    if self.decorators.get().is_none() {
      return Ok(val);
    }
    for hop in chain.intermediates[..chain.inter_len as usize].iter().rev().flatten() {
      val = self.apply_decorators(&hop.name, hop.realm, val)?;
    }
    Ok(val)
  }
  fn invalidate_eager_slot(&self, si: usize, name: &str, realm: RealmId, binding: &ServiceBinding, base_ver: u64, dec_ver: u64) -> bool {
    let old = {
      let (_w, guard) = (lock(&self.shard_locks[si]), self.by_name[si].load());
      let Some(cur_entry) = guard.get(name, realm).and_then(|c| c.load_full()) else {
        return false;
      };
      if cur_entry.binding.id != binding.id
        || cur_entry.binding.base_ver.load(Ordering::Acquire) != base_ver
        || self.decorator_version(name, realm) != dec_ver
        || !matches!(cur_entry.data, SlotData::Eager(_))
      {
        return false;
      }
      let removed_typed = cur_entry.typed_key.and_then(|tid| self.remove_type_slot(si, tid, realm, binding.id));
      let new_entry = Arc::new(SlotEntry { data: SlotData::StaleEager, ..(*cur_entry).clone() });
      let written = self.write_slot(si, &guard, &cur_entry.binding.name, realm, None, new_entry);
      Some((removed_typed, written))
    };
    let invalidated = old.is_some();
    drop(old);
    invalidated
  }
  #[cold]
  pub(super) fn recompose_stale_eager(&self, binding: &Arc<ServiceBinding>) -> Result<AnyArc, CoreError> {
    let si = self.shard_idx(binding.name_hash, binding.realm);
    loop {
      let base_ver = binding.base_ver.load(Ordering::Acquire);
      let base_val = match &read(&binding.val).0 {
        SlotData::Eager(v) => Arc::clone(v),
        _ => return Err(CoreError::NotProvided(binding.name.as_ref().to_owned())),
      };
      let (published, dec_ver) = self.compose_for_slot(&binding.name, binding.realm, base_val)?;
      let (out, old) = {
        let (_w, guard) = (lock(&self.shard_locks[si]), self.by_name[si].load());
        let Some(cur_entry) = guard.get(&binding.name, binding.realm).and_then(|c| c.load_full()) else {
          return Ok(published);
        };
        if cur_entry.binding.id != binding.id {
          return Ok(published);
        }
        match &cur_entry.data {
          SlotData::StaleEager => {
            if cur_entry.binding.base_ver.load(Ordering::Acquire) != base_ver || self.decorator_version(&binding.name, binding.realm) != dec_ver {
              continue;
            }
            let new_entry = Arc::new(SlotEntry { data: SlotData::Eager(Arc::clone(&published)), ..(*cur_entry).clone() });
            let written = self.write_slot(si, &guard, &cur_entry.binding.name, binding.realm, cur_entry.typed_key, new_entry);
            (published, Some(written))
          }
          SlotData::Eager(existing) => (Arc::clone(existing), None),
          _ => (published, None),
        }
      };
      drop(old);
      return Ok(out);
    }
  }
  fn recompose_eager_slot(&self, name: &str, realm: RealmId, invalidate_on_err: bool) -> Result<SlotPresence, (CoreError, bool)> {
    let si = self.shard_idx(hash_str_const(name), realm);
    loop {
      let Some(entry) = self.by_name[si].load().get(name, realm).and_then(|c| c.load_full()) else {
        return Ok(SlotPresence::Absent);
      };
      let binding = Arc::clone(&entry.binding);
      let base_ver = binding.base_ver.load(Ordering::Acquire);
      let base_val = match &read(&binding.val).0 {
        SlotData::Eager(v) => Arc::clone(v),
        _ => return Ok(SlotPresence::Deferred),
      };
      let dec_ver_before = self.decorator_version(name, realm);
      let (published, dec_ver) = match self.compose_for_slot(name, realm, base_val) {
        Ok(pair) => pair,
        Err(err) => {
          if self.decorator_version(name, realm) != dec_ver_before {
            continue;
          }
          let invalidated = invalidate_on_err && self.invalidate_eager_slot(si, name, realm, &binding, base_ver, dec_ver_before);
          return Err((err, invalidated));
        }
      };
      let old = {
        let (_w, guard) = (lock(&self.shard_locks[si]), self.by_name[si].load());
        let Some(cur_entry) = guard.get(name, realm).and_then(|c| c.load_full()) else {
          return Ok(SlotPresence::Absent);
        };
        if cur_entry.binding.id != binding.id || cur_entry.binding.base_ver.load(Ordering::Acquire) != base_ver || self.decorator_version(name, realm) != dec_ver {
          continue;
        }
        let new_entry = Arc::new(SlotEntry { data: SlotData::Eager(published), ..(*cur_entry).clone() });
        self.write_slot(si, &guard, &cur_entry.binding.name, realm, cur_entry.typed_key, new_entry)
      };
      drop(old);
      return Ok(SlotPresence::EagerUpdated);
    }
  }
  pub(crate) fn dispose_decorator(&self, ctx: &Context, name: &str, realm: RealmId, id: u64) -> Result<(), CoreError> {
    if self.decorator_registry().remove(name, realm, id) {
      match self.recompose_eager_slot(name, realm, true) {
        Ok(SlotPresence::Absent) => {}
        Ok(_) => self.notify_service_change(ctx, name, realm, super::ServiceVisibility::Public),
        Err((err, invalidated)) => {
          if invalidated {
            self.notify_service_change(ctx, name, realm, super::ServiceVisibility::Public);
          }
          return Err(err);
        }
      }
    }
    Ok(())
  }
}

fn box_decorator<T: Any + Send + Sync + 'static, F: Fn(Arc<T>, &Context) -> Result<Arc<T>, CoreError> + Send + Sync + 'static>(name: Arc<str>, f: F) -> Arc<DecoratorFn> {
  Arc::new(move |val: AnyArc, ctx: &Context| {
    let typed = val.downcast::<T>().map_err(|_| CoreError::TypeMismatch { service: name.as_ref().to_owned(), expected: type_name::<T>().to_owned() })?;
    f(typed, ctx).map(|out| out as AnyArc)
  })
}

impl Context {
  fn decorate_inner(&self, name: &Arc<str>, priority: i32, transform: Arc<DecoratorFn>) -> Result<Disposable, CoreError> {
    let fiber = self.fiber();
    fiber.assert_running_generation(self.generation())?;
    let realm = self.realm_id(name);
    let id = NEXT_BINDING_ID.fetch_add(1, Ordering::Relaxed);
    let entry = DecoratorEntry { id, priority, fiber_id: fiber.id(), ctx: self.clone(), transform };
    let reg = Arc::clone(&self.inner.root.services);
    reg.decorator_registry().insert(Arc::clone(name), realm, entry);
    let presence = match reg.recompose_eager_slot(name, realm, false) {
      Ok(p) => p,
      Err((err, _)) => {
        reg.decorator_registry().remove(name, realm, id);
        if matches!(reg.recompose_eager_slot(name, realm, true), Err((_, true))) {
          reg.notify_service_change(self, name, realm, super::ServiceVisibility::Public);
        }
        return Err(err);
      }
    };
    let disp = fiber.attach_decorator(self, Arc::clone(&reg), Arc::clone(name), realm, id).inspect_err(|_| {
      if reg.decorator_registry().remove(name, realm, id) && matches!(reg.recompose_eager_slot(name, realm, true), Err((_, true))) {
        reg.notify_service_change(self, name, realm, super::ServiceVisibility::Public);
      }
    })?;
    if presence != SlotPresence::Absent {
      reg.notify_service_change(self, name, realm, super::ServiceVisibility::Public);
    }
    Ok(disp)
  }
  pub fn decorate<S: Service, F: Fn(Arc<S>, &Context) -> Result<Arc<S>, CoreError> + Send + Sync + 'static>(&self, decorator: F) -> Result<Disposable, CoreError> {
    self.decorate_priority::<S, F>(0, decorator)
  }
  pub fn decorate_priority<S: Service, F: Fn(Arc<S>, &Context) -> Result<Arc<S>, CoreError> + Send + Sync + 'static>(&self, priority: i32, decorator: F) -> Result<Disposable, CoreError> {
    let name: Arc<str> = Arc::from(S::NAME);
    self.decorate_inner(&name, priority, box_decorator(Arc::clone(&name), decorator))
  }
  pub fn decorate_named<T: Any + Send + Sync + 'static, F: Fn(Arc<T>, &Context) -> Result<Arc<T>, CoreError> + Send + Sync + 'static>(
    &self, name: impl Into<String>, decorator: F,
  ) -> Result<Disposable, CoreError> {
    self.decorate_named_priority::<T, F>(name, 0, decorator)
  }
  pub fn decorate_named_priority<T: Any + Send + Sync + 'static, F: Fn(Arc<T>, &Context) -> Result<Arc<T>, CoreError> + Send + Sync + 'static>(
    &self, name: impl Into<String>, priority: i32, decorator: F,
  ) -> Result<Disposable, CoreError> {
    let name: Arc<str> = Arc::from(name.into());
    self.decorate_inner(&name, priority, box_decorator(Arc::clone(&name), decorator))
  }
}
