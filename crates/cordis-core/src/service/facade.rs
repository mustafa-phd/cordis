use super::{
  MultiLifetime, NEXT_BINDING_ID, Scoped, Service, ServiceChangePayload, ServiceEvent, ServiceVisibility, ValueCheckFn,
  binding::{ServiceBinding, SlotData, SlotEntry, SlotSource, binding_visible_to, box_async_factory, box_sync_factory},
  init::{FactorySlot, LazySlot},
  overrides::OverrideEntry,
  tls::OverrideMode,
  typed_check,
};
use crate::{
  context::Context,
  fiber::{Disposable, Fiber},
  utils::{
    AnyArc, CoreError, EffectLabel, hash_str_const,
    lock::{lock, write},
  },
};
use std::{
  any::{Any, TypeId},
  future::Future,
  sync::{Arc, atomic::Ordering},
};

macro_rules! impl_provide_factory {
  ($(($typed:ident, $named:ident, $variant:ident)),+ $(,)?) => {
    $(
      pub fn $typed<S: Service, F: Fn(&Context) -> Result<Arc<S>, CoreError> + Send + Sync + 'static>(&self, factory: F) -> Result<Disposable, CoreError> {
        self.provide_typed::<S>(SlotSource::$variant(box_sync_factory(factory)), ServiceVisibility::Public)
      }
      pub fn $named<T: Any + Send + Sync + 'static, F: Fn(&Context) -> Result<Arc<T>, CoreError> + Send + Sync + 'static>(
        &self, name: impl Into<String>, factory: F,
      ) -> Result<Disposable, CoreError> {
        self.provide_slot(Arc::from(name.into()), None, SlotSource::$variant(box_sync_factory(factory)), None, true, ServiceVisibility::Public)
      }
    )+
  };
  (async: $(($typed:ident, $named:ident, $variant:ident)),+ $(,)?) => {
    $(
      pub fn $typed<S: Service, F: Fn(Context) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<Arc<S>, CoreError>> + Send + 'static>(&self, factory: F) -> Result<Disposable, CoreError> {
        self.provide_typed::<S>(SlotSource::$variant(box_async_factory(factory)), ServiceVisibility::Public)
      }
      pub fn $named<T: Any + Send + Sync + 'static, F: Fn(Context) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<Arc<T>, CoreError>> + Send + 'static>(
        &self, name: impl Into<String>, factory: F,
      ) -> Result<Disposable, CoreError> {
        self.provide_slot(Arc::from(name.into()), None, SlotSource::$variant(box_async_factory(factory)), None, true, ServiceVisibility::Public)
      }
    )+
  };
  (tagged: $typed:ident, $named:ident, $variant:ident; async_tagged: $atyped:ident, $anamed:ident, $avariant:ident) => {
    pub fn $typed<S: Service, F: Fn(&Context) -> Result<Arc<S>, CoreError> + Send + Sync + 'static>(&self, tag: impl Into<String>, factory: F) -> Result<Disposable, CoreError> {
      self.provide_typed::<S>(SlotSource::$variant(Arc::from(tag.into()), box_sync_factory(factory)), ServiceVisibility::Public)
    }
    pub fn $named<T: Any + Send + Sync + 'static, F: Fn(&Context) -> Result<Arc<T>, CoreError> + Send + Sync + 'static>(
      &self, name: impl Into<String>, tag: impl Into<String>, factory: F,
    ) -> Result<Disposable, CoreError> {
      self.provide_slot(Arc::from(name.into()), None, SlotSource::$variant(Arc::from(tag.into()), box_sync_factory(factory)), None, true, ServiceVisibility::Public)
    }
    pub fn $atyped<S: Service, F: Fn(Context) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<Arc<S>, CoreError>> + Send + 'static>(
      &self, tag: impl Into<String>, factory: F,
    ) -> Result<Disposable, CoreError> {
      self.provide_typed::<S>(SlotSource::$avariant(Arc::from(tag.into()), box_async_factory(factory)), ServiceVisibility::Public)
    }
    pub fn $anamed<T: Any + Send + Sync + 'static, F: Fn(Context) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<Arc<T>, CoreError>> + Send + 'static>(
      &self, name: impl Into<String>, tag: impl Into<String>, factory: F,
    ) -> Result<Disposable, CoreError> {
      self.provide_slot(Arc::from(name.into()), None, SlotSource::$avariant(Arc::from(tag.into()), box_async_factory(factory)), None, true, ServiceVisibility::Public)
    }
  };
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProvideMode {
  Contender,
  Strict,
  IfAbsent,
}

impl Context {
  pub fn service_provider(&self, name: &str) -> Option<Fiber> {
    let reg = &self.inner.root.services;
    let r = self.realm_id(name);
    let si = reg.shard_idx(hash_str_const(name), r);
    if reg.has_shard_overrides(si)
      && let Some(ov) = reg.lookup_override_in_realm(self, name, si, r, OverrideMode::Normal, None)
    {
      return Some(ov.binding.ctx.fiber().clone());
    }
    reg.by_name[si].load().get(name, r).and_then(|c| c.load_full()).filter(|e| !matches!(e.data, SlotData::Reserved) && binding_visible_to(e, self)).map(|e| e.provider.clone())
  }
  #[inline(always)]
  pub fn service<S: Service>(&self) -> Result<Scoped<S>, CoreError> {
    self.inner.root.services.resolve_typed::<S>(self)
  }
  pub fn service_named<S: Any + Send + Sync + 'static>(&self, name: &str) -> Result<Scoped<S>, CoreError> {
    self.inner.root.services.resolve_named_scoped::<S>(self, name, hash_str_const(name))
  }
  #[inline(always)]
  pub fn get_service<S: Service>(&self) -> Option<Scoped<S>> {
    self.service::<S>().ok()
  }
  pub fn get_named<S: Any + Send + Sync + 'static>(&self, name: &str) -> Option<Scoped<S>> {
    self.service_named::<S>(name).ok()
  }
  pub async fn service_async<S: Service>(&self) -> Result<Scoped<S>, CoreError> {
    self.inner.root.services.resolve_typed_async::<S>(self).await
  }
  pub async fn service_named_async<S: Any + Send + Sync + 'static>(&self, name: &str) -> Result<Scoped<S>, CoreError> {
    self.inner.root.services.resolve_named_scoped_async::<S>(self, name, hash_str_const(name)).await
  }
  pub async fn get_service_async<S: Service>(&self) -> Option<Scoped<S>> {
    self.service_async::<S>().await.ok()
  }
  pub async fn get_named_async<S: Any + Send + Sync + 'static>(&self, name: &str) -> Option<Scoped<S>> {
    self.service_named_async::<S>(name).await.ok()
  }
  #[inline(always)]
  pub fn with_service<S: Service, R>(&self, f: impl FnOnce(&S) -> R) -> Result<R, CoreError> {
    self.inner.root.services.checked_resolve_typed::<S, R>(self, |_, v| f(v))
  }
  pub fn with_service_named<T: Any + Send + Sync + 'static, R>(&self, name: &str, f: impl FnOnce(&T) -> R) -> Result<R, CoreError> {
    self.inner.root.services.checked_resolve_hashed::<T, R>(self, (name, hash_str_const(name)), (None, None, None), |_, v| f(v))
  }
  pub fn provide<S: Service>(&self, service: Arc<S>) -> Result<Disposable, CoreError> {
    self.provide_with_visibility(service, ServiceVisibility::Public)
  }
  pub fn provide_private<S: Service>(&self, service: Arc<S>) -> Result<Disposable, CoreError> {
    self.provide_with_visibility(service, ServiceVisibility::Private)
  }
  pub fn provide_with_visibility<S: Service>(&self, service: Arc<S>, visibility: ServiceVisibility) -> Result<Disposable, CoreError> {
    self.provide_typed::<S>(SlotSource::Data(SlotData::Eager(service)), visibility)
  }
  pub fn try_provide<S: Service>(&self, service: Arc<S>) -> Result<Option<Disposable>, CoreError> {
    self.try_provide_with_visibility(service, ServiceVisibility::Public)
  }
  pub fn try_provide_private<S: Service>(&self, service: Arc<S>) -> Result<Option<Disposable>, CoreError> {
    self.try_provide_with_visibility(service, ServiceVisibility::Private)
  }
  pub fn try_provide_with_visibility<S: Service>(&self, service: Arc<S>, visibility: ServiceVisibility) -> Result<Option<Disposable>, CoreError> {
    self.provide_slot_inner(
      Arc::from(S::NAME),
      Some(TypeId::of::<S>()),
      SlotSource::Data(SlotData::Eager(service)),
      S::HAS_CHECK.then_some(typed_check::<S> as ValueCheckFn),
      visibility,
      ProvideMode::IfAbsent,
    )
  }
  pub fn provide_named<T: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<T>) -> Result<Disposable, CoreError> {
    self.provide_named_with_visibility(name, value, ServiceVisibility::Public)
  }
  pub fn provide_named_private<T: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<T>) -> Result<Disposable, CoreError> {
    self.provide_named_with_visibility(name, value, ServiceVisibility::Private)
  }
  pub fn provide_named_with_visibility<T: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<T>, visibility: ServiceVisibility) -> Result<Disposable, CoreError> {
    self.provide_slot(Arc::from(name.into()), None, SlotSource::Data(SlotData::Eager(value)), None, true, visibility)
  }
  pub fn try_provide_named<T: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<T>) -> Result<Option<Disposable>, CoreError> {
    self.try_provide_named_with_visibility(name, value, ServiceVisibility::Public)
  }
  pub fn try_provide_named_private<T: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<T>) -> Result<Option<Disposable>, CoreError> {
    self.try_provide_named_with_visibility(name, value, ServiceVisibility::Private)
  }
  pub fn try_provide_named_with_visibility<T: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<T>, visibility: ServiceVisibility) -> Result<Option<Disposable>, CoreError> {
    self.provide_slot_inner(Arc::from(name.into()), None, SlotSource::Data(SlotData::Eager(value)), None, visibility, ProvideMode::IfAbsent)
  }
  fn override_inner(&self, name: Arc<str>, value: AnyArc, check: Option<ValueCheckFn>) -> Result<Disposable, CoreError> {
    let fiber = self.fiber();
    fiber.assert_running_generation(self.generation())?;
    let realm = self.realm_id(&name);
    let id = NEXT_BINDING_ID.fetch_add(1, Ordering::Relaxed);
    let name_hash = hash_str_const(&name);
    let reg = Arc::clone(&self.inner.root.services);
    let si = reg.shard_idx(name_hash, realm);
    let binding = ServiceBinding::new_override(id, name_hash, Arc::clone(&name), self.clone(), realm, (SlotData::Eager(Arc::clone(&value)), None, check));
    reg.override_registry().insert(si, name, realm, OverrideEntry { id, scope_path: fiber.ancestor_ids().clone(), value, check, binding: Arc::clone(&binding) }, &reg.by_type[si]);
    fiber
      .attach_override(self, Arc::clone(&reg), Arc::clone(&binding))
      .map(|disp| (fiber.is_ready().then(|| reg.notify_service_change(self, &binding.name, realm, ServiceVisibility::Private)), disp).1)
      .inspect_err(|_| _ = reg.unregister_override(&binding, false))
  }
  pub fn override_service<S: Service>(&self, value: Arc<S>) -> Result<Disposable, CoreError> {
    self.override_inner(Arc::from(S::NAME), value as AnyArc, S::HAS_CHECK.then_some(typed_check::<S> as ValueCheckFn))
  }
  pub fn override_service_named<S: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<S>) -> Result<Disposable, CoreError> {
    self.override_inner(Arc::from(name.into()), value as AnyArc, None)
  }
  impl_provide_factory!((provide_lazy, provide_named_lazy, Lazy), (provide_transient, provide_named_transient, Transient), (provide_scoped, provide_named_scoped, Scoped),);
  impl_provide_factory!(
    async:
    (provide_lazy_async, provide_named_lazy_async, AsyncLazy),
    (provide_transient_async, provide_named_transient_async, AsyncTransient),
    (provide_scoped_async, provide_named_scoped_async, AsyncScoped),
  );
  impl_provide_factory!(
    tagged: provide_tagged_scoped, provide_named_tagged_scoped, TaggedScoped;
    async_tagged: provide_tagged_scoped_async, provide_named_tagged_scoped_async, AsyncTaggedScoped
  );
  pub fn provide_private_factory<S: Service, F: Fn(&Context) -> Result<Arc<S>, CoreError> + Send + Sync + 'static>(&self, lifetime: MultiLifetime, factory: F) -> Result<Disposable, CoreError> {
    let f = box_sync_factory(factory);
    let src = match lifetime {
      MultiLifetime::Lazy => SlotSource::Lazy(f),
      MultiLifetime::Transient => SlotSource::Transient(f),
      MultiLifetime::Scoped => SlotSource::Scoped(f),
    };
    self.provide_typed::<S>(src, ServiceVisibility::Private)
  }
  pub fn provide_private_factory_async<S: Service, F: Fn(Context) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<Arc<S>, CoreError>> + Send + 'static>(
    &self, lifetime: MultiLifetime, factory: F,
  ) -> Result<Disposable, CoreError> {
    let f = box_async_factory(factory);
    let src = match lifetime {
      MultiLifetime::Lazy => SlotSource::AsyncLazy(f),
      MultiLifetime::Transient => SlotSource::AsyncTransient(f),
      MultiLifetime::Scoped => SlotSource::AsyncScoped(f),
    };
    self.provide_typed::<S>(src, ServiceVisibility::Private)
  }
  pub fn provide_alias<S: Service>(&self, target: impl AsRef<str>) -> Result<Disposable, CoreError> {
    self.provide_typed::<S>(SlotSource::Data(self.alias_data(target.as_ref())), ServiceVisibility::Public)
  }
  pub fn provide_private_alias<S: Service>(&self, target: impl AsRef<str>) -> Result<Disposable, CoreError> {
    self.provide_typed::<S>(SlotSource::Data(self.alias_data(target.as_ref())), ServiceVisibility::Private)
  }
  pub fn provide_named_alias(&self, alias: impl AsRef<str>, target: impl AsRef<str>) -> Result<Disposable, CoreError> {
    self.provide_slot(Arc::from(alias.as_ref()), None, SlotSource::Data(self.alias_data(target.as_ref())), None, true, ServiceVisibility::Public)
  }
  pub fn provide_named_private_alias(&self, alias: impl AsRef<str>, target: impl AsRef<str>) -> Result<Disposable, CoreError> {
    self.provide_slot(Arc::from(alias.as_ref()), None, SlotSource::Data(self.alias_data(target.as_ref())), None, true, ServiceVisibility::Private)
  }
  pub fn set_service<S: Service>(&self, value: Arc<S>) -> Result<(), CoreError> {
    self.set_inner(S::NAME, Some(TypeId::of::<S>()), &(value as AnyArc), S::HAS_CHECK.then_some(typed_check::<S> as ValueCheckFn))
  }
  pub fn on_service<F: Fn(&ServiceChangePayload) -> Result<(), CoreError> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError> {
    self.on_default::<ServiceEvent, _>(l)
  }
  fn provide_typed<S: Service>(&self, src: SlotSource, visibility: ServiceVisibility) -> Result<Disposable, CoreError> {
    self.provide_slot(Arc::from(S::NAME), Some(TypeId::of::<S>()), src, S::HAS_CHECK.then_some(typed_check::<S> as ValueCheckFn), true, visibility)
  }
  fn alias_data(&self, target: &str) -> SlotData {
    let target: Arc<str> = Arc::from(target);
    SlotData::Alias { target_hash: hash_str_const(&target), target_realm: self.realm_id(&target), target }
  }
  pub fn set_named<T: Any + Send + Sync + 'static>(&self, name: impl AsRef<str>, value: Arc<T>) -> Result<(), CoreError> {
    let (nr, val): (&str, AnyArc) = (name.as_ref(), value);
    match self.set_inner(nr, None, &val, None) {
      Err(CoreError::CannotSetWithoutProvide(_)) => match self.provide_slot(Arc::from(nr), None, SlotSource::Data(SlotData::Eager(Arc::clone(&val))), None, false, ServiceVisibility::Public) {
        Ok(_) => Ok(()),
        Err(CoreError::AlreadyRegistered { .. }) => self.set_inner(nr, None, &val, None),
        Err(e) => Err(e),
      },
      res => res,
    }
  }
  fn set_inner(&self, name: &str, typed_key: Option<TypeId>, value: &AnyArc, check: Option<ValueCheckFn>) -> Result<(), CoreError> {
    self.fiber().assert_running_generation(self.generation()).map_err(|_| CoreError::InactiveContext(name.to_owned()))?;
    let (inner, realm) = (&self.inner.root.services, self.realm_id(name));
    let si = inner.shard_idx(hash_str_const(name), realm);
    let check_owner = |entry: &SlotEntry| -> Result<(), CoreError> {
      let binding = &entry.binding;
      if binding.ctx.fiber().id() != self.fiber().id() {
        Err(CoreError::CannotSetInMultipleFibers(name.to_owned()))
      } else if binding.ctx.generation() != self.generation() || self.fiber().assert_running_generation(self.generation()).is_err() {
        Err(CoreError::InactiveContext(name.to_owned()))
      } else {
        Ok(())
      }
    };
    let old = loop {
      let (published, dec_ver) = if inner.decorators.get().is_some() {
        let Some(entry) = inner.by_name[si].load().get(name, realm).and_then(|c| c.load_full()).filter(|e| !matches!(e.data, SlotData::Reserved)) else {
          return Err(CoreError::CannotSetWithoutProvide(name.to_owned()));
        };
        check_owner(&entry)?;
        inner.compose_for_slot(name, realm, Arc::clone(value), &entry.binding.ctx, entry.binding.visibility)?
      } else {
        (Arc::clone(value), 0)
      };
      let (_w, guard) = (lock(&inner.shard_locks[si]), inner.by_name[si].load());
      let Some(entry) = guard.get(name, realm).and_then(|c| c.load_full()).filter(|e| !matches!(e.data, SlotData::Reserved)) else {
        return Err(CoreError::CannotSetWithoutProvide(name.to_owned()));
      };
      check_owner(&entry)?;
      if inner.decorator_version(name, realm) != dec_ver {
        continue;
      }
      let binding = &entry.binding;
      let old_val = std::mem::replace(&mut *write(&binding.val), (SlotData::Eager(Arc::clone(value)), typed_key, check));
      binding.base_ver.fetch_add(1, Ordering::Release);
      let removed_old = (old_val.1 != typed_key).then(|| old_val.1.and_then(|t| inner.remove_type_slot(si, t, realm, binding.id))).flatten();
      let new_entry = Arc::new(SlotEntry { data: SlotData::Eager(published), typed_key, check, ..(*entry).clone() });
      break (binding.id, binding.visibility, old_val, removed_old, inner.write_slot(si, &guard, &binding.name, realm, typed_key, new_entry));
    };
    if let SlotData::Alias { target, target_realm, .. } = &old.2.0 {
      inner.remove_reverse_alias(target, *target_realm, old.0);
    }
    let visibility = old.1;
    drop(old);
    self.fiber().is_ready().then(|| inner.notify_service_change(self, name, realm, visibility));
    Ok(())
  }
  fn provide_slot(
    &self, name: Arc<str>, typed_key: Option<TypeId>, src: SlotSource, check: Option<ValueCheckFn>, register_contender: bool, visibility: ServiceVisibility,
  ) -> Result<Disposable, CoreError> {
    let mode = if register_contender { ProvideMode::Contender } else { ProvideMode::Strict };
    match self.provide_slot_inner(name, typed_key, src, check, visibility, mode)? {
      Some(disp) => Ok(disp),
      None => Err(CoreError::custom("unexpected absent disposable on strict provide")),
    }
  }
  fn provide_slot_inner(
    &self, name: Arc<str>, typed_key: Option<TypeId>, src: SlotSource, check: Option<ValueCheckFn>, visibility: ServiceVisibility, mode: ProvideMode,
  ) -> Result<Option<Disposable>, CoreError> {
    let (inner, realm, fiber) = (&self.inner.root.services, self.realm_id(&name), self.fiber());
    if let SlotSource::Data(SlotData::Alias { target, target_hash, target_realm }) = &src {
      inner.check_alias_cycle(&name, realm, target, *target_hash, *target_realm, Some(fiber.name()))?;
    }
    fiber.assert_running_generation(self.generation())?;
    let name_hash = hash_str_const(&name);
    let si = inner.shard_idx(name_hash, realm);
    if mode == ProvideMode::IfAbsent && inner.by_name[si].load().get(&name, realm).and_then(|c| c.load_full()).is_some_and(|e| !(matches!(e.data, SlotData::Reserved) && e.provider.id() == fiber.id()))
    {
      return Ok(None);
    }
    let binding_id = NEXT_BINDING_ID.fetch_add(1, Ordering::Relaxed);
    let data = match src {
      SlotSource::Data(d) => d,
      SlotSource::Lazy(f) => SlotData::Lazy(Arc::new(LazySlot::new(f, binding_id, Arc::clone(&name), self.clone()))),
      SlotSource::Transient(f) => SlotData::Transient(Arc::new(FactorySlot::new(f, binding_id, Arc::clone(&name), self.clone()))),
      SlotSource::Scoped(f) => SlotData::Scoped(Arc::new(FactorySlot::new(f, binding_id, Arc::clone(&name), self.clone()))),
      SlotSource::TaggedScoped(tag, f) => SlotData::Scoped(Arc::new(FactorySlot::new_tagged(f, binding_id, Arc::clone(&name), self.clone(), tag))),
      SlotSource::AsyncLazy(f) => SlotData::AsyncLazy(Arc::new(LazySlot::new(f, binding_id, Arc::clone(&name), self.clone()))),
      SlotSource::AsyncTransient(f) => SlotData::AsyncTransient(Arc::new(FactorySlot::new(f, binding_id, Arc::clone(&name), self.clone()))),
      SlotSource::AsyncScoped(f) => SlotData::AsyncScoped(Arc::new(FactorySlot::new(f, binding_id, Arc::clone(&name), self.clone()))),
      SlotSource::AsyncTaggedScoped(tag, f) => SlotData::AsyncScoped(Arc::new(FactorySlot::new_tagged(f, binding_id, Arc::clone(&name), self.clone(), tag))),
    };
    if !fiber.is_root() {
      fiber.validate_provide(&name, realm)?;
    }
    let binding = ServiceBinding::new(binding_id, name_hash, Arc::clone(&name), self.clone(), realm, visibility, (data.clone(), typed_key, check));
    let alias_info = match &data {
      SlotData::Alias { target, target_hash, target_realm } => Some((Arc::clone(target), *target_hash, *target_realm)),
      _ => None,
    };
    let (conflict, old_slot, slot_entry) = loop {
      let (pub_data, dec_ver) = match &data {
        SlotData::Eager(base)
          if inner.decorators.get().is_some()
            && inner.by_name[si].load().get(&name, realm).and_then(|c| c.load_full()).is_none_or(|e| matches!(e.data, SlotData::Reserved) && e.provider.id() == fiber.id()) =>
        {
          let (published, ver) = inner.compose_for_slot(&name, realm, Arc::clone(base), self, visibility)?;
          (SlotData::Eager(published), ver)
        }
        _ => (data.clone(), 0),
      };
      let slot_entry = Arc::new(SlotEntry { provider_is_root: fiber.is_root(), visibility, data: pub_data, typed_key, check, binding: Arc::clone(&binding), provider: fiber.clone() });
      let (_w, guard) = (lock(&inner.shard_locks[si]), inner.by_name[si].load());
      if let Some(ex) = guard.get(&name, realm).and_then(|c| c.load_full()).filter(|e| !(matches!(e.data, SlotData::Reserved) && e.provider.id() == fiber.id())) {
        if mode == ProvideMode::IfAbsent {
          return Ok(None);
        }
        let ex = &ex.binding;
        let registered = mode == ProvideMode::Contender && !fiber.is_root() && ex.ctx.fiber().id() != fiber.id();
        if registered {
          inner.register_contenders(fiber, [(&name, realm)]);
        }
        break (Some((ex.ctx.fiber().name(), registered)), None, slot_entry);
      }
      if matches!(&data, SlotData::Eager(_)) && inner.decorator_version(&name, realm) != dec_ver {
        continue;
      }
      break (None, Some(inner.write_slot(si, &guard, &name, realm, typed_key, Arc::clone(&slot_entry))), slot_entry);
    };
    drop(old_slot);
    if let Some((owner_name, registered)) = conflict {
      if registered && !fiber.record_contender_key(&name, realm) {
        inner.remove_contender(fiber.id(), &[(Arc::clone(&name), realm)]);
      }
      return Err(CoreError::AlreadyRegistered { service: name.as_ref().to_owned(), owner: owner_name });
    }
    let rollback = || (_ = inner.unregister_binding(&binding, false, None), inner.wake_contenders(&binding.name, binding.realm)).0;
    if let Some((target, target_hash, target_realm)) = alias_info {
      let mut rev = write(&inner.reverse_aliases);
      rev.with_entry_or_default(Arc::clone(&target), target_realm, |m| m.insert(slot_entry.binding.id, slot_entry));
      inner.alias_count.store(rev.len(), Ordering::Release);
      drop(rev);
      if let Err(err) = inner.check_alias_cycle(&name, realm, &target, target_hash, target_realm, Some(fiber.name())) {
        return Err((rollback(), err).1);
      }
    }
    fiber
      .attach_provider(self, Arc::clone(inner), Arc::clone(&binding), EffectLabel::Shared(name))
      .map(|disp| Some((fiber.is_ready().then(|| inner.notify_service_change(self, &binding.name, realm, visibility)), disp).1))
      .inspect_err(|_| rollback())
  }
}
