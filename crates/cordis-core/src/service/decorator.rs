use super::{
  NEXT_BINDING_ID, Service, ServiceVisibility,
  binding::{BindingChain, ServiceBinding, SlotData, SlotEntry},
  bucket::{RealmBucket, RealmBucketRegistry, SortedRealmEntry},
  registry::ServiceRegistryInner,
};
use crate::{
  context::Context,
  fiber::{Disposable, Fiber},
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
  pub(super) fn inspect_info(&self, name: &str, realm: RealmId) -> Vec<ServiceDecoratorInfo> {
    self.inner.with_bucket(name, realm, |b| b.entries.iter().map(|e| ServiceDecoratorInfo { fiber_id: e.fiber_id, priority: e.priority }).collect()).unwrap_or_default()
  }
}

type SlotTarget = (Context, ServiceVisibility);
type RecomposeResult = Result<Option<(Option<AnyArc>, SlotTarget)>, (CoreError, Option<SlotTarget>)>;

#[inline(always)]
fn decorator_visible(visibility: ServiceVisibility, provider: &Fiber, dec_ctx: &Context) -> bool {
  match visibility {
    ServiceVisibility::Public => true,
    ServiceVisibility::Private => provider.is_ancestor_of(dec_ctx.fiber()),
  }
}

fn compose_chain(name: &str, mut val: AnyArc, entries: &[DecoratorEntry], visibility: ServiceVisibility, provider: &Fiber) -> Result<AnyArc, CoreError> {
  for entry in entries {
    if !decorator_visible(visibility, provider, &entry.ctx) {
      continue;
    }
    val = catch_sync(name, || (entry.transform)(val, &entry.ctx))?;
  }
  Ok(val)
}

impl ServiceRegistryInner {
  #[inline(always)]
  fn snapshot_decorators(&self, name: &str, realm: RealmId) -> Option<Arc<DecoratorBucket>> {
    self.decorators.get().and_then(|reg| reg.inner.get_bucket(name, realm))
  }
  #[inline(always)]
  pub(super) fn decorator_version(&self, name: &str, realm: RealmId) -> u64 {
    self.decorators.get().and_then(|reg| reg.inner.with_bucket(name, realm, |b| b.version)).unwrap_or(0)
  }
  pub(super) fn compose_for_slot(&self, name: &str, realm: RealmId, base: AnyArc, provider_ctx: &Context, visibility: ServiceVisibility) -> Result<(AnyArc, u64), CoreError> {
    match self.snapshot_decorators(name, realm) {
      Some(bucket) => compose_chain(name, base, &bucket.entries, visibility, provider_ctx.fiber()).map(|v| (v, bucket.version)),
      None => Ok((base, 0)),
    }
  }
  #[inline]
  pub(super) fn apply_decorators(&self, name: &str, realm: RealmId, base: AnyArc, provider_ctx: &Context, visibility: ServiceVisibility) -> Result<AnyArc, CoreError> {
    let Some(bucket) = self.snapshot_decorators(name, realm) else {
      return Ok(base);
    };
    compose_chain(name, base, &bucket.entries, visibility, provider_ctx.fiber())
  }
  #[inline]
  pub(super) fn apply_alias_decorators(&self, chain: &BindingChain, mut val: AnyArc) -> Result<AnyArc, CoreError> {
    if self.decorators.get().is_none() {
      return Ok(val);
    }
    for hop in chain.intermediates[..chain.inter_len as usize].iter().rev().flatten() {
      val = self.apply_decorators(&hop.name, hop.realm, val, &hop.ctx, hop.visibility)?;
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
  fn recompose_eager_inner(&self, si: usize, name: &str, realm: RealmId, target: Option<&Arc<ServiceBinding>>, caller: Option<&Context>, invalidate_on_err: bool) -> RecomposeResult {
    loop {
      let binding = match target {
        Some(b) => Arc::clone(b),
        None => match self.by_name[si].load().get(name, realm).and_then(|c| c.load_full()) {
          Some(e) => Arc::clone(&e.binding),
          None => return Ok(None),
        },
      };
      if let Some(c) = caller
        && !decorator_visible(binding.visibility, binding.ctx.fiber(), c)
      {
        return Ok(None);
      }
      let target_info = || (binding.ctx.clone(), binding.visibility);
      let base_ver = binding.base_ver.load(Ordering::Acquire);
      let base_val = match &read(&binding.val).0 {
        SlotData::Eager(v) => Arc::clone(v),
        _ => return Ok(Some((None, target_info()))),
      };
      let dec_ver_before = self.decorator_version(name, realm);
      let (published, dec_ver) = match self.compose_for_slot(name, realm, base_val, &binding.ctx, binding.visibility) {
        Ok(pair) => pair,
        Err(err) => {
          if target.is_none() && self.decorator_version(name, realm) != dec_ver_before {
            continue;
          }
          let invalidated = (invalidate_on_err && self.invalidate_eager_slot(si, name, realm, &binding, base_ver, dec_ver_before)).then(target_info);
          return Err((err, invalidated));
        }
      };
      let (out, old) = {
        let (_w, guard) = (lock(&self.shard_locks[si]), self.by_name[si].load());
        let Some(cur) = guard.get(name, realm).and_then(|c| c.load_full()) else {
          return Ok(target.map(|_| (Some(published), target_info())));
        };
        let same_ver = cur.binding.id == binding.id && cur.binding.base_ver.load(Ordering::Acquire) == base_ver && self.decorator_version(name, realm) == dec_ver;
        let should_write = if target.is_some() {
          if cur.binding.id != binding.id {
            return Ok(Some((Some(published), target_info())));
          }
          match &cur.data {
            SlotData::StaleEager if !same_ver => continue,
            SlotData::StaleEager => true,
            SlotData::Eager(existing) => return Ok(Some((Some(Arc::clone(existing)), target_info()))),
            _ => false,
          }
        } else if !same_ver {
          continue;
        } else {
          true
        };
        let old = should_write.then(|| {
          let new_entry = Arc::new(SlotEntry { data: SlotData::Eager(Arc::clone(&published)), ..(*cur).clone() });
          self.write_slot(si, &guard, &cur.binding.name, realm, cur.typed_key, new_entry)
        });
        (published, old)
      };
      drop(old);
      return Ok(Some((Some(out), target_info())));
    }
  }
  #[cold]
  pub(super) fn recompose_stale_eager(&self, binding: &Arc<ServiceBinding>) -> Result<AnyArc, CoreError> {
    let si = self.shard_idx(binding.name_hash, binding.realm);
    match self.recompose_eager_inner(si, &binding.name, binding.realm, Some(binding), None, false) {
      Ok(Some((Some(val), _))) => Ok(val),
      Ok(_) => Err(CoreError::NotProvided(binding.name.as_ref().to_owned())),
      Err((err, _)) => Err(err),
    }
  }
  fn recompose_eager_slot(&self, name: &str, realm: RealmId, caller: &Context, invalidate_on_err: bool) -> Result<Option<SlotTarget>, (CoreError, Option<SlotTarget>)> {
    let si = self.shard_idx(hash_str_const(name), realm);
    self.recompose_eager_inner(si, name, realm, None, Some(caller), invalidate_on_err).map(|r| r.map(|(_, t)| t))
  }
  pub(crate) fn dispose_decorator(&self, ctx: &Context, name: &str, realm: RealmId, id: u64) -> Result<(), CoreError> {
    let reg = self.decorator_registry();
    if reg.inner.remove_with(name, realm, id, |list| reg.build_bucket(list)) {
      match self.recompose_eager_slot(name, realm, ctx, true) {
        Ok(None) => {}
        Ok(Some((provider_ctx, vis))) => self.notify_service_change(&provider_ctx, name, realm, vis),
        Err((err, invalidated)) => {
          if let Some((provider_ctx, vis)) = invalidated {
            self.notify_service_change(&provider_ctx, name, realm, vis);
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
    let dec_reg = reg.decorator_registry();
    dec_reg.inner.insert_with(Arc::clone(name), realm, entry, |list| dec_reg.build_bucket(list));
    let rollback = || {
      let dec_reg = reg.decorator_registry();
      if dec_reg.inner.remove_with(name, realm, id, |list| dec_reg.build_bucket(list))
        && let Err((_, Some((provider_ctx, vis)))) = reg.recompose_eager_slot(name, realm, self, true)
      {
        reg.notify_service_change(&provider_ctx, name, realm, vis);
      }
    };
    let target = match reg.recompose_eager_slot(name, realm, self, false) {
      Ok(t) => t,
      Err((err, _)) => {
        rollback();
        return Err(err);
      }
    };
    let disp = fiber.attach_decorator(self, Arc::clone(&reg), Arc::clone(name), realm, id).inspect_err(|_| rollback())?;
    if let Some((provider_ctx, vis)) = target {
      reg.notify_service_change(&provider_ctx, name, realm, vis);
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
