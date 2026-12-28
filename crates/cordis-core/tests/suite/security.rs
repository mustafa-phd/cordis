use cordis_core::{
  Component, Context, CoreError, EffectOutput, EventKey, EventListenerObserver, EventOptions, FiberSnapshot, FiberState, Inject, ListenerEvent, RootHandle, Service, ServiceProvider, SyncMode,
};
use std::sync::{
  Arc, Mutex,
  atomic::{AtomicUsize, Ordering},
};

struct SecretSvc(&'static str);
impl Service for SecretSvc {
  const NAME: &'static str = "sec.secret";
  type Metadata = ();
}

struct SecEvent;
impl EventKey for SecEvent {
  const NAME: &'static str = "sec:ev";
  type Mode = SyncMode;
  type Payload = u32;
  type Output = ();
}

struct SecGlobalEvent;
impl EventKey for SecGlobalEvent {
  const NAME: &'static str = "sec:global";
  type Mode = SyncMode;
  type Payload = u32;
  type Output = ();
}

struct SecOnlyA;
impl EventKey for SecOnlyA {
  const NAME: &'static str = "sec:only-a";
  type Mode = SyncMode;
  type Payload = u32;
  type Output = ();
}

struct SecOnlyB;
impl EventKey for SecOnlyB {
  const NAME: &'static str = "sec:only-b";
  type Mode = SyncMode;
  type Payload = u32;
  type Output = ();
}

struct CountingObserver(Arc<AtomicUsize>);
impl EventListenerObserver for CountingObserver {
  fn on_enter(&self, _listener: &ListenerEvent<'_>) {
    self.0.fetch_add(1, Ordering::Relaxed);
  }
}

#[tokio::test]
async fn root_handle_constructs_runtime_and_child_contexts_cannot_escalate() {
  let root = RootHandle::new();
  let other = RootHandle::new();
  assert!(root.context().fiber().is_root());
  assert_ne!(root.runtime_id(), other.runtime_id());

  let seen_child = Arc::new(Mutex::new(None::<(bool, u64)>));
  let sc = Arc::clone(&seen_child);
  let child_fiber = root
    .use_component(Component::new(move |ctx| {
      *sc.lock().unwrap() = Some((ctx.fiber().is_root(), ctx.runtime_id()));
      Ok(EffectOutput::None)
    }))
    .unwrap();
  assert_eq!(child_fiber.settle().await, FiberSnapshot::Active);
  assert_eq!(*seen_child.lock().unwrap(), Some((false, root.runtime_id())));

  child_fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn get_service_and_get_named_enforce_inject_admission_and_realm_isolation() {
  let root = RootHandle::new();
  let provider = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(SecretSvc("top-secret")))?;
        ctx.provide_named("sec.named", Arc::new(42u32))?;
        Ok(EffectOutput::None)
      })
      .with_name("provider"),
    )
    .unwrap();
  assert_eq!(provider.settle().await, FiberSnapshot::Active);

  // RootHandle-minted root Context bypasses Inject admission.
  assert_eq!(root.get_service::<SecretSvc>().unwrap().0, "top-secret");
  assert_eq!(*root.get_named::<u32>("sec.named").unwrap(), 42);

  // Sibling without Inject is denied by both get_service and get_named.
  let uninjected_res = Arc::new(Mutex::new(None::<(bool, bool)>));
  let ur = Arc::clone(&uninjected_res);
  let uninjected = root
    .use_component(
      Component::new(move |ctx| {
        *ur.lock().unwrap() = Some((ctx.get_service::<SecretSvc>().is_some(), ctx.get_named::<u32>("sec.named").is_some()));
        Ok(EffectOutput::None)
      })
      .with_name("uninjected"),
    )
    .unwrap();
  assert_eq!(uninjected.settle().await, FiberSnapshot::Active);
  assert_eq!(*uninjected_res.lock().unwrap(), Some((false, false)));

  // Sibling with Inject is admitted.
  let injected_res = Arc::new(Mutex::new(None::<(&'static str, u32)>));
  let ir = Arc::clone(&injected_res);
  let injected = root
    .use_component(
      Component::new(move |ctx| {
        let s = ctx.get_service::<SecretSvc>().unwrap().0;
        let n = *ctx.get_named::<u32>("sec.named").unwrap();
        *ir.lock().unwrap() = Some((s, n));
        Ok(EffectOutput::None)
      })
      .with_name("injected")
      .with_inject(Inject::from_names([SecretSvc::NAME, "sec.named"])),
    )
    .unwrap();
  assert_eq!(injected.settle().await, FiberSnapshot::Active);
  assert_eq!(*injected_res.lock().unwrap(), Some(("top-secret", 42)));

  // Child in an isolated realm is denied even with optional Inject.
  let isolated_ctx = root.isolate::<SecretSvc>(None).isolate_named("sec.named", None);
  let iso_res = Arc::new(Mutex::new(None::<(bool, bool)>));
  let isor = Arc::clone(&iso_res);
  let isolated = isolated_ctx
    .use_component(
      Component::new(move |ctx| {
        *isor.lock().unwrap() = Some((ctx.get_service::<SecretSvc>().is_some(), ctx.get_named::<u32>("sec.named").is_some()));
        Ok(EffectOutput::None)
      })
      .with_name("isolated")
      .with_inject(Inject::empty().optional_name(SecretSvc::NAME).optional_name("sec.named")),
    )
    .unwrap();
  assert_eq!(isolated.settle().await, FiberSnapshot::Active);
  assert_eq!(*iso_res.lock().unwrap(), Some((false, false)));

  for f in [isolated, injected, uninjected, provider] {
    f.dispose().await.unwrap();
  }
}

#[tokio::test]
async fn get_service_and_get_named_deny_inactive_or_disposed_fibers() {
  let root = RootHandle::new();
  let provider = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(SecretSvc("live")))?;
        ctx.provide_named("sec.named", Arc::new(7u32))?;
        Ok(EffectOutput::None)
      })
      .with_name("provider"),
    )
    .unwrap();
  assert_eq!(provider.settle().await, FiberSnapshot::Active);

  let captured = Arc::new(Mutex::new(None::<Context>));
  let cap = Arc::clone(&captured);
  let consumer = root
    .use_component(
      Component::new(move |ctx| {
        *cap.lock().unwrap() = Some(ctx);
        Ok(EffectOutput::None)
      })
      .with_name("consumer")
      .with_inject(Inject::from_names([SecretSvc::NAME, "sec.named"])),
    )
    .unwrap();
  assert_eq!(consumer.settle().await, FiberSnapshot::Active);

  let child_ctx = captured.lock().unwrap().clone().unwrap();
  assert_eq!(child_ctx.get_service::<SecretSvc>().unwrap().0, "live");
  assert_eq!(*child_ctx.get_named::<u32>("sec.named").unwrap(), 7);

  // Disposing the consumer fiber immediately revokes service access on its captured Context.
  consumer.dispose().await.unwrap();
  assert!(child_ctx.get_service::<SecretSvc>().is_none());
  assert!(child_ctx.get_named::<u32>("sec.named").is_none());

  // Disposing the provider revokes access for an active optional consumer as well.
  let opt_captured = Arc::new(Mutex::new(None::<Context>));
  let oc = Arc::clone(&opt_captured);
  let opt_consumer = root
    .use_component(
      Component::new(move |ctx| {
        *oc.lock().unwrap() = Some(ctx);
        Ok(EffectOutput::None)
      })
      .with_name("opt-consumer")
      .with_inject(Inject::empty().optional_name(SecretSvc::NAME).optional_name("sec.named")),
    )
    .unwrap();
  assert_eq!(opt_consumer.settle().await, FiberSnapshot::Active);
  let opt_ctx = opt_captured.lock().unwrap().clone().unwrap();
  assert!(opt_ctx.get_service::<SecretSvc>().is_some());

  provider.dispose().await.unwrap();
  assert!(opt_ctx.get_service::<SecretSvc>().is_none());
  assert!(opt_ctx.get_named::<u32>("sec.named").is_none());

  opt_consumer.dispose().await.unwrap();
}

#[tokio::test]
async fn service_provider_on_context_is_read_only_and_root_handle_returns_raw_fiber() {
  let root = RootHandle::new();
  let provider_fiber = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(SecretSvc("owned")))?;
        Ok(EffectOutput::None)
      })
      .with_name("provider"),
    )
    .unwrap();
  assert_eq!(provider_fiber.settle().await, FiberSnapshot::Active);

  let observed = Arc::new(Mutex::new(None::<ServiceProvider>));
  let obs = Arc::clone(&observed);
  let sibling = root
    .use_component(
      Component::new(move |ctx| {
        *obs.lock().unwrap() = ctx.service_provider(SecretSvc::NAME);
        Ok(EffectOutput::None)
      })
      .with_name("sibling"),
    )
    .unwrap();
  assert_eq!(sibling.settle().await, FiberSnapshot::Active);

  let meta = observed.lock().unwrap().clone().expect("sibling sees read-only ServiceProvider");
  assert_eq!(meta.id(), provider_fiber.id());
  assert_eq!(meta.state(), FiberState::Active);
  assert!(!meta.is_disposed());
  assert!(!meta.is_root());
  assert!(meta.parent().expect("provider has root parent").is_root());
  assert_eq!(meta.settle().await, FiberSnapshot::Active);

  // RootHandle retains raw Fiber lookup and lifecycle control.
  let raw = root.service_provider(SecretSvc::NAME).expect("root sees raw Fiber");
  assert_eq!(raw.id(), provider_fiber.id());
  raw.dispose().await.unwrap();
  assert!(meta.is_disposed());
  assert_eq!(meta.state(), FiberState::Disposed);

  sibling.dispose().await.unwrap();
}

#[tokio::test]
async fn child_context_event_inspection_and_removal_are_strictly_scoped() {
  let root = RootHandle::new();
  let root_hits = Arc::new(AtomicUsize::new(0));
  let global_hits = Arc::new(AtomicUsize::new(0));
  let a_hits = Arc::new(AtomicUsize::new(0));
  let b_hits = Arc::new(AtomicUsize::new(0));
  let b_only_hits = Arc::new(AtomicUsize::new(0));

  let rh = Arc::clone(&root_hits);
  let _d_root = root
    .on::<SecEvent, _>(
      move |_| {
        rh.fetch_add(1, Ordering::Relaxed);
        Ok::<(), CoreError>(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let gh = Arc::clone(&global_hits);
  let _d_global = root
    .on::<SecGlobalEvent, _>(
      move |_| {
        gh.fetch_add(1, Ordering::Relaxed);
        Ok::<(), CoreError>(())
      },
      EventOptions::default().with_global(true),
    )
    .unwrap();

  let scope_a = root.with_child_scope();
  let scope_b = root.with_child_scope();

  let ah = Arc::clone(&a_hits);
  let _d_a1 = scope_a
    .on::<SecEvent, _>(
      move |_| {
        ah.fetch_add(1, Ordering::Relaxed);
        Ok::<(), CoreError>(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let _d_a2 = scope_a.on::<SecOnlyA, _>(|_| Ok::<(), CoreError>(()), EventOptions::default()).unwrap();

  let bh = Arc::clone(&b_hits);
  let _d_b1 = scope_b
    .on::<SecEvent, _>(
      move |_| {
        bh.fetch_add(1, Ordering::Relaxed);
        Ok::<(), CoreError>(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let boh = Arc::clone(&b_only_hits);
  let _d_b2 = scope_b
    .on::<SecOnlyB, _>(
      move |_| {
        boh.fetch_add(1, Ordering::Relaxed);
        Ok::<(), CoreError>(())
      },
      EventOptions::default(),
    )
    .unwrap();

  // Scoped inspection on scope_a sees matching listeners (its own scope + ancestor/global),
  // NEVER sibling scope_b listeners.
  let mut a_names = scope_a.event_names();
  a_names.sort();
  assert_eq!(a_names, vec![SecEvent::NAME, SecGlobalEvent::NAME, SecOnlyA::NAME]);
  assert_eq!(scope_a.listeners(SecEvent::NAME).len(), 2);
  assert_eq!(scope_a.all_listeners().len(), 4);
  assert_eq!(scope_a.listener_count(SecEvent::NAME), 2);
  assert!(scope_a.has_hooks(SecOnlyA::NAME));
  assert!(!scope_a.has_hooks(SecOnlyB::NAME));

  // Unscoped inspection on RootHandle sees ALL scopes.
  let mut all_names = root.event_names();
  all_names.sort();
  assert_eq!(all_names, vec![SecEvent::NAME, SecGlobalEvent::NAME, SecOnlyA::NAME, SecOnlyB::NAME]);
  assert_eq!(root.listeners(SecEvent::NAME).len(), 3);
  assert_eq!(root.all_listeners().len(), 6);
  assert_eq!(root.listener_count(SecEvent::NAME), 3);

  // Removing listeners on scope_a wipes ONLY scope_a's own listeners, leaving root, global, and scope_b intact.
  assert_eq!(scope_a.remove_all_listeners(Some(SecEvent::NAME)), 1);
  assert_eq!(scope_a.listener_count(SecEvent::NAME), 1);
  assert_eq!(scope_a.all_listeners().len(), 3);
  assert_eq!(root.listener_count(SecEvent::NAME), 2);

  assert_eq!(scope_a.remove_all_listeners(None), 1);
  assert!(!scope_a.has_hooks(SecOnlyA::NAME));
  assert_eq!(scope_a.all_listeners().len(), 2);
  assert_eq!(root.all_listeners().len(), 4);

  scope_b.emit::<SecEvent>(&1).unwrap();
  root.emit::<SecGlobalEvent>(&1).unwrap();
  scope_b.emit::<SecOnlyB>(&1).unwrap();
  assert_eq!(a_hits.load(Ordering::Relaxed), 0);
  assert_eq!(root_hits.load(Ordering::Relaxed), 1);
  assert_eq!(b_hits.load(Ordering::Relaxed), 1);
  assert_eq!(global_hits.load(Ordering::Relaxed), 1);
  assert_eq!(b_only_hits.load(Ordering::Relaxed), 1);

  // RootHandle::remove_all_listeners wipes across all scopes.
  root.remove_all_listeners(Some(SecEvent::NAME));
  assert_eq!(root.listener_count(SecEvent::NAME), 0);
  assert_eq!(scope_b.listener_count(SecEvent::NAME), 0);
}

#[tokio::test]
async fn root_handle_global_event_bus_mutators_work_across_scopes() {
  let root = RootHandle::new();
  let observed_ops = Arc::new(AtomicUsize::new(0));
  let max_warnings = Arc::new(AtomicUsize::new(0));

  root.set_event_listener_observer(CountingObserver(Arc::clone(&observed_ops)));
  let mw = Arc::clone(&max_warnings);
  root.set_max_listeners(1);
  root.set_max_listeners_hook(move |_| {
    mw.fetch_add(1, Ordering::Relaxed);
  });
  root.set_event_tracing(true);
  root.set_event_trace_limit(8);

  let child = root.with_child_scope();
  let d1 = child.on::<SecEvent, _>(|_| Ok::<(), CoreError>(()), EventOptions::default()).unwrap();
  let d2 = child.on::<SecEvent, _>(|_| Ok::<(), CoreError>(()), EventOptions::default()).unwrap();
  child.emit::<SecEvent>(&99).unwrap();

  assert!(observed_ops.load(Ordering::Relaxed) >= 2);
  assert_eq!(max_warnings.load(Ordering::Relaxed), 1);
  assert!(!root.event_trace_report().is_empty());

  root.clear_event_trace();
  assert!(root.event_trace_report().is_empty());
  root.clear_event_listener_observer();
  root.clear_max_listeners_hook();
  root.set_event_tracing(false);

  d1.dispose_sync().unwrap();
  d2.dispose_sync().unwrap();
}
