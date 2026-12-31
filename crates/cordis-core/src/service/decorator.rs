use super::{
  NEXT_BINDING_ID, Service,
  registry::{BindingChain, ServiceBinding, ServiceRegistryInner, SlotData, SlotEntry},
};
use crate::{
  context::Context,
  fiber::Disposable,
  inspect::ServiceDecoratorInfo,
  reflect::RealmId,
  utils::{
    AnyArc, CoreError, RealmMap, catch_sync, hash_str_const,
    lock::{lock, read},
  },
};
use arc_swap::ArcSwap;
use std::{
  any::{Any, type_name},
  sync::{
    Arc, LazyLock, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
  },
};

type DecoratorFn = dyn Fn(AnyArc, &Context) -> Result<AnyArc, CoreError> + Send + Sync;

#[derive(Clone)]
pub(super) struct DecoratorEntry {
  id: u64,
  priority: i32,
  fiber_id: u64,
  ctx: Context,
  transform: Arc<DecoratorFn>,
}

pub(super) struct DecoratorBucket {
  pub(super) version: u64,
  pub(super) entries: Arc<[DecoratorEntry]>,
}

static EMPTY_DECORATOR_MAP: LazyLock<Arc<RealmMap<Arc<DecoratorBucket>>>> = LazyLock::new(|| Arc::new(RealmMap::default()));

pub(super) struct DecoratorRegistry {
  write_lock: Mutex<()>,
  buckets: ArcSwap<RealmMap<Arc<DecoratorBucket>>>,
  next_version: AtomicU64,
}
impl Default for DecoratorRegistry {
  fn default() -> Self {
    Self { write_lock: Mutex::new(()), buckets: ArcSwap::new(Arc::clone(&EMPTY_DECORATOR_MAP)), next_version: AtomicU64::new(1) }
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
      let version = self.next_version.fetch_add(1, Ordering::Relaxed);
      next.insert(name, realm, Arc::new(DecoratorBucket { version, entries: Arc::from(list) }));
      self.buckets.swap(Arc::new(next))
    };
    drop(old);
  }
  fn remove(&self, name: &str, realm: RealmId, id: u64) -> bool {
    let (removed, old) = {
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
        let version = self.next_version.fetch_add(1, Ordering::Relaxed);
        next.insert(Arc::from(name), realm, Arc::new(DecoratorBucket { version, entries: Arc::from(list) }));
      }
      (true, self.buckets.swap(Arc::new(next)))
    };
    drop(old);
    removed
  }
  #[inline(always)]
  fn get_bucket(&self, name: &str, realm: RealmId) -> Option<Arc<DecoratorBucket>> {
    self.buckets.load().get(name, realm).cloned()
  }
  pub(super) fn inspect_info(&self, name: &str, realm: RealmId) -> Vec<ServiceDecoratorInfo> {
    self.get_bucket(name, realm).map_or_else(Vec::new, |b| b.entries.iter().map(|e| ServiceDecoratorInfo { fiber_id: e.fiber_id, priority: e.priority }).collect())
  }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SlotPresence {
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
  pub(super) fn snapshot_decorators(&self, name: &str, realm: RealmId) -> Option<Arc<DecoratorBucket>> {
    self.decorators.get().and_then(|reg| reg.get_bucket(name, realm))
  }
  #[inline(always)]
  pub(super) fn decorator_version(&self, name: &str, realm: RealmId) -> u64 {
    self.snapshot_decorators(name, realm).map_or(0, |b| b.version)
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
  pub(super) fn recompose_eager_slot(&self, name: &str, realm: RealmId, invalidate_on_err: bool) -> Result<SlotPresence, (CoreError, bool)> {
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
}

fn box_decorator<T: Any + Send + Sync + 'static, F: Fn(Arc<T>, &Context) -> Result<Arc<T>, CoreError> + Send + Sync + 'static>(name: Arc<str>, f: F) -> Arc<DecoratorFn> {
  Arc::new(move |val: AnyArc, ctx: &Context| {
    let typed = val.downcast::<T>().map_err(|_| CoreError::TypeMismatch { service: name.as_ref().to_owned(), expected: type_name::<T>().to_owned() })?;
    f(typed, ctx).map(|out| out as AnyArc)
  })
}

impl Context {
  fn decorate_inner(&self, name: Arc<str>, priority: i32, transform: Arc<DecoratorFn>) -> Result<Disposable, CoreError> {
    let fiber = self.fiber();
    fiber.assert_running_generation(self.generation())?;
    let realm = self.realm_id(&name);
    let id = NEXT_BINDING_ID.fetch_add(1, Ordering::Relaxed);
    let entry = DecoratorEntry { id, priority, fiber_id: fiber.id(), ctx: self.clone(), transform };
    let reg = Arc::clone(&self.inner.root.services);
    reg.decorator_registry().insert(Arc::clone(&name), realm, entry);
    let presence = match reg.recompose_eager_slot(&name, realm, false) {
      Ok(p) => p,
      Err((err, _)) => {
        reg.decorator_registry().remove(&name, realm, id);
        if matches!(reg.recompose_eager_slot(&name, realm, true), Err((_, true))) {
          reg.notify_service_change(self, &name, realm);
        }
        return Err(err);
      }
    };
    let removed = Arc::new(AtomicBool::new(false));
    let (r_cb, n_cb, rm_cb, ctx_cb) = (Arc::clone(&reg), Arc::clone(&name), Arc::clone(&removed), self.clone());
    let disp = self
      .on_dispose(move || {
        if !rm_cb.swap(true, Ordering::AcqRel) && r_cb.decorator_registry().remove(&n_cb, realm, id) {
          match r_cb.recompose_eager_slot(&n_cb, realm, true) {
            Ok(SlotPresence::Absent) => {}
            Ok(_) => r_cb.notify_service_change(&ctx_cb, &n_cb, realm),
            Err((err, invalidated)) => {
              if invalidated {
                r_cb.notify_service_change(&ctx_cb, &n_cb, realm);
              }
              return Err(err);
            }
          }
        }
        Ok(())
      })
      .inspect_err(|_| {
        if !removed.swap(true, Ordering::AcqRel) && reg.decorator_registry().remove(&name, realm, id) && matches!(reg.recompose_eager_slot(&name, realm, true), Err((_, true))) {
          reg.notify_service_change(self, &name, realm);
        }
      })?;
    if presence != SlotPresence::Absent {
      reg.notify_service_change(self, &name, realm);
    }
    Ok(disp)
  }
  pub fn decorate<S: Service, F: Fn(Arc<S>, &Context) -> Result<Arc<S>, CoreError> + Send + Sync + 'static>(&self, decorator: F) -> Result<Disposable, CoreError> {
    self.decorate_priority::<S, F>(0, decorator)
  }
  pub fn decorate_priority<S: Service, F: Fn(Arc<S>, &Context) -> Result<Arc<S>, CoreError> + Send + Sync + 'static>(&self, priority: i32, decorator: F) -> Result<Disposable, CoreError> {
    let name: Arc<str> = Arc::from(S::NAME);
    self.decorate_inner(Arc::clone(&name), priority, box_decorator(name, decorator))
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
    self.decorate_inner(Arc::clone(&name), priority, box_decorator(name, decorator))
  }
}
