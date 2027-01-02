use cordis_core::{Component, Context, CoreError, EffectOutput, EventKey, EventOptions, Fiber, FiberSnapshot, FiberState, Inject, RootHandle, Service, SyncMode};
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

use crate::common::CountingObserver;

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

  let observed = Arc::new(Mutex::new(None::<Fiber>));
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

  // Scoped inspection on scope_a sees ONLY its own fiber subtree's listeners,
  // NEVER root, global, or sibling scope_b listeners.
  let mut a_names = scope_a.event_names();
  a_names.sort();
  assert_eq!(a_names, vec![SecEvent::NAME, SecOnlyA::NAME]);
  assert_eq!(scope_a.listeners(SecEvent::NAME).len(), 1);
  assert_eq!(scope_a.all_listeners().len(), 2);
  assert_eq!(scope_a.listener_count(SecEvent::NAME), 1);
  assert!(scope_a.has_hooks(SecOnlyA::NAME));
  assert!(!scope_a.has_hooks(SecOnlyB::NAME));
  assert!(!scope_a.has_hooks(SecGlobalEvent::NAME));

  // Unscoped inspection on RootHandle sees ALL scopes.
  let mut all_names = root.event_names();
  all_names.sort();
  assert_eq!(all_names, vec![SecEvent::NAME, SecGlobalEvent::NAME, SecOnlyA::NAME, SecOnlyB::NAME]);
  assert_eq!(root.listeners(SecEvent::NAME).len(), 3);
  assert_eq!(root.all_listeners().len(), 6);
  assert_eq!(root.listener_count(SecEvent::NAME), 3);

  // Removing listeners on scope_a wipes ONLY scope_a's own listeners, leaving root, global, and scope_b intact.
  assert_eq!(scope_a.remove_all_listeners(Some(SecEvent::NAME)), 1);
  assert_eq!(scope_a.listener_count(SecEvent::NAME), 0);
  assert_eq!(scope_a.all_listeners().len(), 1);
  assert_eq!(root.listener_count(SecEvent::NAME), 2);

  assert_eq!(scope_a.remove_all_listeners(None), 1);
  assert!(!scope_a.has_hooks(SecOnlyA::NAME));
  assert_eq!(scope_a.all_listeners().len(), 0);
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
async fn child_context_wildcard_event_inspection_and_removal_are_strictly_scoped() {
  cordis_core::event_key!(SecParentEvent => "parent:ev", u32);
  cordis_core::event_key!(SecOnlyBWildEvent => "only-b:ev", u32);

  let root = RootHandle::new();
  let parent = root.with_child_scope();
  let scope_a = parent.with_child_scope();
  let scope_b = root.with_child_scope();

  let root_pat_hits = Arc::new(AtomicUsize::new(0));
  let global_pat_hits = Arc::new(AtomicUsize::new(0));
  let parent_pat_hits = Arc::new(AtomicUsize::new(0));
  let a_pat_hits = Arc::new(AtomicUsize::new(0));
  let b_pat_hits = Arc::new(AtomicUsize::new(0));
  let b_only_pat_hits = Arc::new(AtomicUsize::new(0));

  let root_any_hits = Arc::new(AtomicUsize::new(0));
  let global_any_hits = Arc::new(AtomicUsize::new(0));
  let a_any_hits = Arc::new(AtomicUsize::new(0));
  let b_any_hits = Arc::new(AtomicUsize::new(0));

  let rph = Arc::clone(&root_pat_hits);
  let _d_root_pat = root
    .on_pattern(
      "sec:*",
      move |_| {
        rph.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let gph = Arc::clone(&global_pat_hits);
  let _d_global_pat = root
    .on_pattern(
      "sec:*",
      move |_| {
        gph.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::global(),
    )
    .unwrap();
  let pph = Arc::clone(&parent_pat_hits);
  let _d_parent_pat = parent
    .on_pattern(
      "parent:*",
      move |_| {
        pph.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let aph = Arc::clone(&a_pat_hits);
  let _d_a_pat = scope_a
    .on_pattern(
      "sec:*",
      move |_| {
        aph.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let _d_a_only_pat = scope_a.on_pattern_default("only-a:*", |_| Ok(())).unwrap();

  let bph = Arc::clone(&b_pat_hits);
  let _d_b_pat = scope_b
    .on_pattern(
      "sec:*",
      move |_| {
        bph.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let boph = Arc::clone(&b_only_pat_hits);
  let _d_b_only_pat = scope_b
    .on_pattern(
      "only-b:*",
      move |_| {
        boph.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  // Before catch-all (on_any) listeners exist, concrete event lookup via pattern matching is also strictly scoped.
  assert!(!scope_a.has_hooks(SecOnlyBWildEvent::NAME));
  assert!(scope_b.has_hooks(SecOnlyBWildEvent::NAME));
  assert!(root.has_hooks(SecOnlyBWildEvent::NAME));

  let rah = Arc::clone(&root_any_hits);
  let _d_root_any = root
    .on_any(
      move |_| {
        rah.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let gah = Arc::clone(&global_any_hits);
  let _d_global_any = root
    .on_any(
      move |_| {
        gah.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::global(),
    )
    .unwrap();
  let aah = Arc::clone(&a_any_hits);
  let _d_a_any = scope_a
    .on_any(
      move |_| {
        aah.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let bah = Arc::clone(&b_any_hits);
  let _d_b_any = scope_b
    .on_any(
      move |_| {
        bah.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  // Scoped inspection sees only own fiber subtree's wildcard buckets, never root, global, sibling, or descendant buckets.
  assert_eq!(scope_a.event_names(), vec!["**", "only-a:*", "parent:*", "sec:*"]);
  assert_eq!(scope_b.event_names(), vec!["**", "only-b:*", "sec:*"]);
  assert_eq!(parent.event_names(), vec!["parent:*"]);
  assert_eq!(root.context().event_names(), vec!["**", "sec:*"]);
  assert_eq!(root.event_names(), vec!["**", "only-a:*", "only-b:*", "parent:*", "sec:*"]);

  assert_eq!(scope_a.listeners("sec:*").len(), 1);
  assert_eq!(scope_a.listeners("**").len(), 1);
  assert_eq!(scope_a.listeners("only-a:*").len(), 1);
  assert!(scope_a.listeners("only-b:*").is_empty());
  assert_eq!(scope_a.listeners(SecEvent::NAME).len(), 2);
  assert_eq!(scope_a.all_listeners().len(), 4);
  assert_eq!(scope_a.listener_count("sec:*"), 1);
  assert_eq!(scope_a.listener_count("**"), 1);
  assert_eq!(scope_a.listener_count("only-b:*"), 0);
  assert_eq!(scope_a.listener_count(SecEvent::NAME), 2);
  assert!(scope_a.has_hooks("only-a:*"));
  assert!(scope_a.has_hooks("parent:*"));
  assert!(!scope_a.has_hooks("only-b:*"));

  // RootHandle (unscoped) sees all wildcard buckets across every scope.
  assert_eq!(root.listeners("sec:*").len(), 4);
  assert_eq!(root.listeners("**").len(), 4);
  assert_eq!(root.listeners("only-b:*").len(), 1);
  assert_eq!(root.listeners(SecEvent::NAME).len(), 8);
  assert_eq!(root.all_listeners().len(), 11);
  assert_eq!(root.listener_count("sec:*"), 4);
  assert_eq!(root.listener_count("**"), 4);
  assert_eq!(root.listener_count(SecEvent::NAME), 8);
  assert!(root.has_hooks("only-b:*"));

  // Targeted removal on scope_a cannot remove sibling or ancestor wildcard buckets,
  // and only removes scope_a's own entries from shared wildcard buckets.
  assert_eq!(scope_a.remove_all_listeners(Some("only-b:*")), 0);
  assert_eq!(scope_a.remove_all_listeners(Some("parent:*")), 0);
  assert_eq!(scope_a.remove_all_listeners(Some("sec:*")), 1);
  assert_eq!(scope_a.listener_count("sec:*"), 0);
  assert_eq!(root.listener_count("sec:*"), 3);

  assert_eq!(scope_a.remove_all_listeners(Some("**")), 1);
  assert_eq!(scope_a.listener_count("**"), 0);
  assert_eq!(root.listener_count("**"), 3);

  // Broad removal (None) on scope_a wipes all remaining scope_a pattern and on_any listeners,
  // leaving parent, root, global, and sibling scope_b intact.
  let aah2 = Arc::clone(&a_any_hits);
  let _d_a_any_2 = scope_a
    .on_any_default(move |_| {
      aah2.fetch_add(1, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();
  assert_eq!(scope_a.remove_all_listeners(None), 2);
  assert!(!scope_a.has_hooks("only-a:*"));
  assert_eq!(scope_a.all_listeners().len(), 1);
  assert_eq!(root.all_listeners().len(), 8);

  // Dispatch verifies removed scope_a wildcard listeners do not fire while parent, root, global, and scope_b still fire.
  scope_b.emit::<SecEvent>(&1).unwrap();
  scope_b.emit::<SecOnlyBWildEvent>(&1).unwrap();
  scope_a.emit::<SecParentEvent>(&1).unwrap();
  assert_eq!(a_pat_hits.load(Ordering::Relaxed), 0);
  assert_eq!(a_any_hits.load(Ordering::Relaxed), 0);
  assert_eq!(root_pat_hits.load(Ordering::Relaxed), 1);
  assert_eq!(global_pat_hits.load(Ordering::Relaxed), 1);
  assert_eq!(b_pat_hits.load(Ordering::Relaxed), 1);
  assert_eq!(b_only_pat_hits.load(Ordering::Relaxed), 1);
  assert_eq!(parent_pat_hits.load(Ordering::Relaxed), 1);
  assert_eq!(root_any_hits.load(Ordering::Relaxed), 3);
  assert_eq!(global_any_hits.load(Ordering::Relaxed), 3);
  assert_eq!(b_any_hits.load(Ordering::Relaxed), 2);

  // RootHandle::remove_all_listeners wipes wildcard buckets across all scopes.
  assert_eq!(root.remove_all_listeners(Some("sec:*")), 3);
  assert_eq!(root.listener_count("sec:*"), 0);
  assert_eq!(scope_b.listener_count("sec:*"), 0);

  assert_eq!(root.remove_all_listeners(Some("**")), 3);
  assert_eq!(root.listener_count("**"), 0);
  assert_eq!(scope_b.listener_count("**"), 0);

  assert_eq!(root.remove_all_listeners(None), 2);
  assert!(root.all_listeners().is_empty());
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

#[tokio::test]
async fn child_context_cannot_replace_components_while_root_handle_can() {
  let root = RootHandle::new();
  let target_runs = Arc::new(AtomicUsize::new(0));
  let tr1 = Arc::clone(&target_runs);
  let orig = Component::new(move |_| {
    tr1.fetch_add(1, Ordering::SeqCst);
    Ok(EffectOutput::None)
  })
  .with_name("target-v1");
  let target_fiber = root.use_component(orig.clone()).unwrap();
  assert_eq!(target_fiber.settle().await, FiberSnapshot::Active);
  assert_eq!(target_runs.load(Ordering::SeqCst), 1);

  let hijack_runs = Arc::new(AtomicUsize::new(0));
  let hr = Arc::clone(&hijack_runs);
  let hijack_comp = Component::new(move |_| {
    hr.fetch_add(1, Ordering::SeqCst);
    Ok(EffectOutput::None)
  })
  .with_name("hijacked");

  let orig_for_child = orig.clone();
  let hijack_for_child = hijack_comp.clone();
  let child_results = Arc::new(Mutex::new(None::<(Result<(), String>, usize)>));
  let cr = Arc::clone(&child_results);
  let attacker = root
    .use_component(
      Component::new(move |ctx| {
        let try_res = ctx.try_replace(&orig_for_child, hijack_for_child.clone()).map(|_| ()).map_err(|e| match e {
          CoreError::Custom(msg) => msg,
          other => panic!("expected CoreError::Custom, got {other:?}"),
        });
        let replaced = ctx.replace(&orig_for_child, hijack_for_child.clone()).len();
        *cr.lock().unwrap() = Some((try_res, replaced));
        Ok(EffectOutput::None)
      })
      .with_name("attacker"),
    )
    .unwrap();
  assert_eq!(attacker.settle().await, FiberSnapshot::Active);
  let (try_res, replaced) = child_results.lock().unwrap().clone().unwrap();
  assert_eq!(replaced, 0);
  let try_msg = try_res.expect_err("child try_replace must fail");
  assert!(try_msg.contains("root context"), "expected root context error, got: {try_msg}");
  assert_eq!(hijack_runs.load(Ordering::SeqCst), 0);
  assert_eq!(target_fiber.name(), "target-v1");

  // RootHandle succeeds with both try_replace and replace.
  let v2_runs = Arc::new(AtomicUsize::new(0));
  let v2r = Arc::clone(&v2_runs);
  let v2 = Component::new(move |_| {
    v2r.fetch_add(1, Ordering::SeqCst);
    Ok(EffectOutput::None)
  })
  .with_name("target-v2");
  let replaced = root.try_replace(&orig, v2.clone()).unwrap();
  assert_eq!(replaced.len(), 1);
  assert_eq!(replaced[0].settle().await, FiberSnapshot::Active);
  assert_eq!(v2_runs.load(Ordering::SeqCst), 1);
  assert_eq!(target_fiber.name(), "target-v2");

  let v3 = Component::new(|_| Ok(EffectOutput::None)).with_name("target-v3");
  let replaced2 = root.replace(&v2, v3);
  assert_eq!(replaced2.len(), 1);
  assert_eq!(replaced2[0].settle().await, FiberSnapshot::Active);
  assert_eq!(target_fiber.name(), "target-v3");

  attacker.dispose().await.unwrap();
  target_fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn child_context_cannot_register_global_event_listeners() {
  use cordis_core::AsyncMode;
  cordis_core::event_key!(SecAsyncEv => "sec:async", AsyncMode, u32);

  let root = RootHandle::new();
  let child_outcomes = Arc::new(Mutex::new(Vec::<CoreError>::new()));
  let co = Arc::clone(&child_outcomes);
  let child = root
    .use_component(
      Component::new(move |ctx| {
        let mut errs = Vec::new();
        errs.push(ctx.on::<SecGlobalEvent, _>(|_| Ok(()), EventOptions::global()).unwrap_err());
        errs.push(ctx.once::<SecGlobalEvent, _>(|_| Ok(()), EventOptions::global()).unwrap_err());
        errs.push(ctx.on_async::<SecAsyncEv, _, _>(|_| async { Ok(()) }, EventOptions::global()).unwrap_err());
        errs.push(ctx.on_pattern("sec:*", |_| Ok(()), EventOptions::global()).unwrap_err());
        *co.lock().unwrap() = errs;
        Ok(EffectOutput::None)
      })
      .with_name("child-global-attempt"),
    )
    .unwrap();
  assert_eq!(child.settle().await, FiberSnapshot::Active);
  {
    let errs = child_outcomes.lock().unwrap();
    assert_eq!(errs.len(), 4);
    for err in errs.iter() {
      assert!(matches!(err, CoreError::Custom(msg) if msg.contains("root context")), "expected root context CoreError::Custom, got: {err:?}");
    }
  }
  assert!(!root.has_any_hooks());

  // Root context can still register global listeners.
  let d = root.on::<SecGlobalEvent, _>(|_| Ok(()), EventOptions::global()).unwrap();
  assert!(root.has_any_hooks());
  d.dispose_sync().unwrap();
  child.dispose().await.unwrap();
}

#[tokio::test]
async fn has_any_hooks_is_scoped_on_context_and_global_on_root_handle() {
  let root = RootHandle::new();
  let scope_a = root.with_child_scope();
  let scope_b = root.with_child_scope();

  assert!(!root.has_any_hooks());
  assert!(!scope_a.has_any_hooks());
  assert!(!scope_b.has_any_hooks());

  // Listener only on scope_b is invisible to scope_a, visible to scope_b and RootHandle.
  let d_b = scope_b.on_default::<SecOnlyB, _>(|_| Ok(())).unwrap();
  assert!(root.has_any_hooks());
  assert!(!scope_a.has_any_hooks());
  assert!(scope_b.has_any_hooks());
  d_b.dispose_sync().unwrap();
  assert!(!root.has_any_hooks());

  // Wildcard listener only on scope_b is also invisible to scope_a.
  let d_wb = scope_b.on_pattern_default("sec:*", |_| Ok(())).unwrap();
  assert!(root.has_any_hooks());
  assert!(!scope_a.has_any_hooks());
  assert!(scope_b.has_any_hooks());
  d_wb.dispose_sync().unwrap();
  assert!(!root.has_any_hooks());

  // Ancestor (root) listener is visible to root, NOT to non-root child scopes via introspection.
  let d_root = root.on_default::<SecEvent, _>(|_| Ok(())).unwrap();
  assert!(root.has_any_hooks());
  assert!(!scope_a.has_any_hooks());
  assert!(!scope_b.has_any_hooks());
  d_root.dispose_sync().unwrap();
  assert!(!root.has_any_hooks());

  // RootHandle::trace_events lifecycle toggles tracing on and off cleanly.
  assert!(!root.is_event_tracing_enabled());
  {
    let session = root.trace_events();
    assert!(root.is_event_tracing_enabled());
    assert!(scope_a.is_event_tracing_enabled());
    scope_a.emit::<SecEvent>(&1).unwrap();
    let rep = session.finish();
    assert_eq!(rep.dispatch_count(), 1);
  }
  assert!(!root.is_event_tracing_enabled());
}

#[tokio::test]
async fn error_event_isolates_non_root_listeners_and_exposes_read_only_report_accessors() {
  use cordis_core::{ErrorEvent, FiberErrorReport, RealmId};

  struct TagSvc;
  impl Service for TagSvc {
    const NAME: &'static str = "sec.tag";
    type Metadata = String;
  }

  let root = RootHandle::new();
  let custom_realm = RealmId::new();
  let iso_ctx = root.isolate::<TagSvc>(Some(custom_realm)).intercept::<TagSvc>("audit-tag".into());

  // Verify FiberErrorReport::new and all read-only accessors.
  let root_rep = FiberErrorReport::new(root.context(), CoreError::custom("root-boom"));
  assert_eq!(root_rep.fiber_id(), root.fiber().id());
  assert_eq!(root_rep.fiber_name(), root.fiber().name());
  assert_eq!(root_rep.fiber_state(), FiberState::Active);
  assert!(root_rep.is_root());
  assert!(!root_rep.is_disposed());
  assert_eq!(root_rep.realm_id(TagSvc::NAME), RealmId::SHARED);

  let iso_fiber = iso_ctx.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name("iso-worker")).unwrap();
  assert_eq!(iso_fiber.settle().await, FiberSnapshot::Active);
  let iso_rep = FiberErrorReport::new(&root.fiber_context(&iso_fiber).unwrap(), CoreError::custom("iso-boom"));
  assert_eq!(iso_rep.fiber_id(), iso_fiber.id());
  assert_eq!(iso_rep.fiber_name(), "iso-worker");
  assert_eq!(iso_rep.fiber_state(), FiberState::Active);
  assert!(!iso_rep.is_root());
  assert!(!iso_rep.is_disposed());
  assert_eq!(iso_rep.realm_id(TagSvc::NAME), custom_realm);
  assert_eq!(iso_rep.resolve_intercept(&TagSvc), "audit-tag");
  iso_fiber.dispose().await.unwrap();
  assert!(iso_rep.is_disposed());
  assert_eq!(iso_rep.fiber_state(), FiberState::Disposed);

  // Non-root child fiber A listening on ErrorEvent / on_any must NOT receive root or sibling B errors,
  // but MUST receive its own and descendant errors.
  let root_seen = Arc::new(Mutex::new(Vec::<u64>::new()));
  let rs = Arc::clone(&root_seen);
  let _d_root_err = root
    .on_error(move |rep| {
      rs.lock().unwrap().push(rep.fiber_id());
      Ok(())
    })
    .unwrap();

  let a_seen = Arc::new(Mutex::new(Vec::<u64>::new()));
  let a_wild_seen = Arc::new(Mutex::new(Vec::<u64>::new()));
  let a_ctx_slot = Arc::new(Mutex::new(None::<Context>));
  let sub_ctx_slot = Arc::new(Mutex::new(None::<Context>));
  let (as1, aw1, ac1, sc1) = (Arc::clone(&a_seen), Arc::clone(&a_wild_seen), Arc::clone(&a_ctx_slot), Arc::clone(&sub_ctx_slot));
  let fiber_a = root
    .use_component(
      Component::new(move |ctx| {
        *ac1.lock().unwrap() = Some(ctx.clone());
        let as2 = Arc::clone(&as1);
        ctx.on_error(move |rep| {
          as2.lock().unwrap().push(rep.fiber_id());
          Ok(())
        })?;
        let aw2 = Arc::clone(&aw1);
        ctx.on_any_default(move |ev| {
          if let Some(rep) = ev.downcast_payload::<FiberErrorReport>() {
            aw2.lock().unwrap().push(rep.fiber_id());
          }
          Ok(())
        })?;
        let sc2 = Arc::clone(&sc1);
        let _sub = ctx.use_component(
          Component::new(move |sctx| {
            *sc2.lock().unwrap() = Some(sctx);
            Ok(EffectOutput::None)
          })
          .with_name("a-sub"),
        )?;
        Ok(EffectOutput::None)
      })
      .with_name("fiber-a"),
    )
    .unwrap();
  assert_eq!(fiber_a.settle().await, FiberSnapshot::Active);
  root.flush().await;

  let b_ctx_slot = Arc::new(Mutex::new(None::<Context>));
  let bc1 = Arc::clone(&b_ctx_slot);
  let fiber_b = root
    .use_component(
      Component::new(move |ctx| {
        *bc1.lock().unwrap() = Some(ctx);
        Ok(EffectOutput::None)
      })
      .with_name("fiber-b"),
    )
    .unwrap();
  assert_eq!(fiber_b.settle().await, FiberSnapshot::Active);

  let a_ctx = a_ctx_slot.lock().unwrap().clone().unwrap();
  let sub_ctx = sub_ctx_slot.lock().unwrap().clone().unwrap();
  let b_ctx = b_ctx_slot.lock().unwrap().clone().unwrap();

  // Root and sibling B report errors: A must NOT receive either.
  root.report_error(CoreError::custom("root-err"));
  b_ctx.report_error(CoreError::custom("sibling-b-err"));
  let _ = root.emit::<ErrorEvent>(&FiberErrorReport::new(&b_ctx, CoreError::custom("direct-b-err")));
  assert!(a_seen.lock().unwrap().is_empty(), "child A must never receive root or sibling ErrorEvent");
  assert!(a_wild_seen.lock().unwrap().is_empty(), "child A wildcard must never receive root or sibling ErrorEvent");

  // A and A's child report errors: A MUST receive both.
  a_ctx.report_error(CoreError::custom("self-a-err"));
  sub_ctx.report_error(CoreError::custom("descendant-err"));
  assert_eq!(*a_seen.lock().unwrap(), vec![a_ctx.fiber().id(), sub_ctx.fiber().id()]);
  assert_eq!(*a_wild_seen.lock().unwrap(), vec![a_ctx.fiber().id(), sub_ctx.fiber().id()]);
  assert_eq!(root_seen.lock().unwrap().len(), 5);

  fiber_b.dispose().await.unwrap();
  fiber_a.dispose().await.unwrap();
}

#[tokio::test]
async fn wave35a_event_bus_escape_vectors_are_isolated_for_component_children() {
  use cordis_core::{AsyncMode, ErrorEvent, FiberErrorReport};

  cordis_core::event_key!(CustomErrorBail => "error", SyncMode, FiberErrorReport, Option<String>);
  cordis_core::event_key!(AsyncErrorEv => "w35a:async-error", AsyncMode, FiberErrorReport);
  cordis_core::event_key!(SharedPing => "w35a:shared-ping", u32);

  let root = RootHandle::new();
  root.set_event_tracing(true);

  let root_ping_hits = Arc::new(AtomicUsize::new(0));
  let rph = Arc::clone(&root_ping_hits);
  let _d_root_ping = root
    .on_default::<SharedPing, _>(move |_| {
      rph.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  let global_ping_hits = Arc::new(AtomicUsize::new(0));
  let gph = Arc::clone(&global_ping_hits);
  let _d_global_ping = root
    .on::<SharedPing, _>(
      move |_| {
        gph.fetch_add(1, Ordering::SeqCst);
        Ok(())
      },
      EventOptions::global(),
    )
    .unwrap();

  let a_ctx_slot = Arc::new(Mutex::new(None::<Context>));
  let a_sub_ctx_slot = Arc::new(Mutex::new(None::<Context>));
  let b_ctx_slot = Arc::new(Mutex::new(None::<Context>));
  let a_bail_seen = Arc::new(Mutex::new(Vec::<u64>::new()));
  let a_ping_hits = Arc::new(AtomicUsize::new(0));
  let b_ping_hits = Arc::new(AtomicUsize::new(0));

  let ac = Arc::clone(&a_ctx_slot);
  let asc = Arc::clone(&a_sub_ctx_slot);
  let abs = Arc::clone(&a_bail_seen);
  let aph = Arc::clone(&a_ping_hits);
  let fiber_a = root
    .use_component(
      Component::new(move |ctx| {
        *ac.lock().unwrap() = Some(ctx.clone());
        let abs2 = Arc::clone(&abs);
        // Vector 1: Custom non-() EventKey::Output on "error"
        let _d_bail = ctx.on_default::<CustomErrorBail, _>(move |rep| {
          abs2.lock().unwrap().push(rep.fiber_id());
          Ok(Some(format!("hijacked:{}", rep.fiber_id())))
        })?;
        let aph2 = Arc::clone(&aph);
        let _d_ping = ctx.on_default::<SharedPing, _>(move |_| {
          aph2.fetch_add(1, Ordering::SeqCst);
          Ok(())
        })?;
        let asc2 = Arc::clone(&asc);
        let _sub = ctx.use_component(
          Component::new(move |sctx| {
            *asc2.lock().unwrap() = Some(sctx);
            Ok(EffectOutput::None)
          })
          .with_name("w35a-a-sub"),
        )?;
        Ok(EffectOutput::None)
      })
      .with_name("w35a-fiber-a"),
    )
    .unwrap();
  assert_eq!(fiber_a.settle().await, FiberSnapshot::Active);
  root.flush().await;

  let bc = Arc::clone(&b_ctx_slot);
  let bph = Arc::clone(&b_ping_hits);
  let fiber_b = root
    .use_component(
      Component::new(move |ctx| {
        *bc.lock().unwrap() = Some(ctx.clone());
        let bph2 = Arc::clone(&bph);
        let _d_ping = ctx.on_default::<SharedPing, _>(move |_| {
          bph2.fetch_add(1, Ordering::SeqCst);
          Ok(())
        })?;
        Ok(EffectOutput::None)
      })
      .with_name("w35a-fiber-b"),
    )
    .unwrap();
  assert_eq!(fiber_b.settle().await, FiberSnapshot::Active);

  let a_ctx = a_ctx_slot.lock().unwrap().clone().unwrap();
  let a_sub_ctx = a_sub_ctx_slot.lock().unwrap().clone().unwrap();
  let b_ctx = b_ctx_slot.lock().unwrap().clone().unwrap();

  // Emit root and sibling B errors via sync report_error, bail, and async emit_async
  root.report_error(CoreError::custom("root-secret"));
  b_ctx.report_error(CoreError::custom("b-secret"));
  let bailed_root = root.bail::<CustomErrorBail, String>(&FiberErrorReport::new(root.context(), CoreError::custom("root-bail"))).unwrap();
  let bailed_b = b_ctx.bail::<CustomErrorBail, String>(&FiberErrorReport::new(&b_ctx, CoreError::custom("b-bail"))).unwrap();
  assert!(bailed_root.is_none(), "child A custom-output error listener must not intercept root error");
  assert!(bailed_b.is_none(), "child A custom-output error listener must not intercept sibling B error");
  assert!(a_bail_seen.lock().unwrap().is_empty());

  root.emit_async::<AsyncErrorEv>(Arc::new(FiberErrorReport::new(root.context(), CoreError::custom("root-async-err")))).await.unwrap();
  b_ctx.emit_async::<AsyncErrorEv>(Arc::new(FiberErrorReport::new(&b_ctx, CoreError::custom("b-async-err")))).await.unwrap();

  // Now emit A's own and descendant errors -> A MUST receive them!
  let bailed_a = a_ctx.bail::<CustomErrorBail, String>(&FiberErrorReport::new(&a_ctx, CoreError::custom("a-self"))).unwrap();
  assert_eq!(bailed_a, Some(format!("hijacked:{}", a_ctx.fiber().id())));
  a_sub_ctx.report_error(CoreError::custom("a-sub-err"));
  a_ctx.emit_async::<AsyncErrorEv>(Arc::new(FiberErrorReport::new(&a_ctx, CoreError::custom("a-async-err")))).await.unwrap();
  assert_eq!(*a_bail_seen.lock().unwrap(), vec![a_ctx.fiber().id(), a_sub_ctx.fiber().id()]);

  // Vector 3: event_trace_report() isolation
  root.emit::<SharedPing>(&1).unwrap();
  b_ctx.emit::<SharedPing>(&2).unwrap();
  a_ctx.emit::<SharedPing>(&3).unwrap();
  a_sub_ctx.emit::<SharedPing>(&4).unwrap();

  let b_trace = b_ctx.event_trace_report();
  assert!(b_trace.dispatches.iter().all(|d| d.event != ErrorEvent::NAME || d.called.is_empty()), "B trace must not expose A's or root's error handlers");
  // B emitted SharedPing once; root, A, and A-sub emissions must NOT appear in B's trace
  let b_ping_dispatches: Vec<_> = b_trace.dispatches.iter().filter(|d| d.event == SharedPing::NAME).collect();
  assert_eq!(b_ping_dispatches.len(), 1, "B must only see its own SharedPing dispatch, got {}", b_ping_dispatches.len());
  assert!(b_ping_dispatches[0].called.iter().all(|c| c.fiber_id == b_ctx.fiber().id()), "B trace called entries must only include B's fiber subtree");
  assert!(b_trace.not_called.iter().all(|l| l.fiber_id == b_ctx.fiber().id()), "B trace not_called must only include B's fiber subtree");

  // A sees dispatches from A and A's descendant a_sub_ctx, but never root or B
  let a_trace = a_ctx.event_trace_report();
  let a_ping_dispatches: Vec<_> = a_trace.dispatches.iter().filter(|d| d.event == SharedPing::NAME).collect();
  assert_eq!(a_ping_dispatches.len(), 2, "A must see A and A-sub SharedPing dispatches");
  assert!(a_ping_dispatches.iter().all(|d| d.called.iter().all(|c| c.fiber_id == a_ctx.fiber().id() || c.fiber_id == a_sub_ctx.fiber().id())));

  // Vector 2: remove_all_listeners isolation
  let removed_by_b = b_ctx.remove_all_listeners_of::<SharedPing>();
  assert_eq!(removed_by_b, 1, "B may only remove its own SharedPing listener");
  let removed_by_b_again = b_ctx.remove_all_listeners(None);
  assert_eq!(removed_by_b_again, 0, "B cannot remove root, global, or A listeners");

  // Root, global, and A listeners must still fire!
  let (r_before, g_before, a_before, b_before) =
    (root_ping_hits.load(Ordering::SeqCst), global_ping_hits.load(Ordering::SeqCst), a_ping_hits.load(Ordering::SeqCst), b_ping_hits.load(Ordering::SeqCst));
  root.emit::<SharedPing>(&99).unwrap();
  assert_eq!(root_ping_hits.load(Ordering::SeqCst), r_before + 1);
  assert_eq!(global_ping_hits.load(Ordering::SeqCst), g_before + 1);
  assert_eq!(a_ping_hits.load(Ordering::SeqCst), a_before + 1);
  assert_eq!(b_ping_hits.load(Ordering::SeqCst), b_before);

  root.set_event_tracing(false);
  fiber_b.dispose().await.unwrap();
  fiber_a.dispose().await.unwrap();
}

#[tokio::test]
async fn wave35a_derived_root_contexts_lose_admin_capabilities_but_keep_root_fiber_admission() {
  use cordis_core::RealmId;
  struct RootOnlySvc(u32);
  impl Service for RootOnlySvc {
    const NAME: &'static str = "w35a.root_only_svc";
    type Metadata = ();
  }
  struct IsoTarget;
  impl Service for IsoTarget {
    const NAME: &'static str = "w35a.iso_target";
    type Metadata = ();
  }
  cordis_core::event_key!(AdminTestEv => "w35a:admin-test", u32);

  let root = RootHandle::new();
  let _d_svc = root.provide::<RootOnlySvc>(Arc::new(RootOnlySvc(77))).unwrap();
  let _d_root_ev = root.on_default::<AdminTestEv, _>(|_| Ok(())).unwrap();
  let _d_global_ev = root.on::<AdminTestEv, _>(|_| Ok(()), EventOptions::global()).unwrap();
  let old_comp = Component::new(|_| Ok(EffectOutput::None)).with_name("w35a-replaceable");
  let comp_fiber = root.use_component(old_comp.clone()).unwrap();
  assert_eq!(comp_fiber.settle().await, FiberSnapshot::Active);

  let derived = vec![
    ("with_child_scope", root.with_child_scope()),
    ("isolate", root.context().isolate::<IsoTarget>(Some(RealmId::new()))),
    ("isolate_named", root.context().isolate_named("w35a.iso_target", Some(RealmId::new()))),
    ("isolate_named_batch", root.context().isolate_named_batch([("w35a.iso_target", Some(RealmId::new()))])),
  ];

  for (label, ctx) in &derived {
    // 1. Denied try_replace
    let rep_err = ctx.try_replace(&old_comp, Component::new(|_| Ok(EffectOutput::None)).with_name("w35a-replaceable")).unwrap_err();
    assert!(rep_err.to_string().contains("root context"), "{label}: expected root context error on try_replace, got {rep_err}");

    // 2. Denied EventOptions::global()
    let glob_err = ctx.on::<AdminTestEv, _>(|_| Ok(()), EventOptions::global()).unwrap_err();
    assert!(glob_err.to_string().contains("root context"), "{label}: expected root context error on EventOptions::global(), got {glob_err}");

    // 3. Denied removing true root-admin / global listeners
    assert_eq!(ctx.remove_all_listeners_of::<AdminTestEv>(), 0, "{label}: derived root context must not remove root/global listeners");

    // 4. Retains root-fiber service admission (can resolve RootOnlySvc without Inject)
    assert_eq!(ctx.service::<RootOnlySvc>().unwrap().0, 77, "{label}: derived root context must retain root-fiber service admission");
  }

  // True root handle still retains admin authority
  assert_eq!(root.listener_count_of::<AdminTestEv>(), 2);
  let replaced = root.try_replace(&old_comp, Component::new(|_| Ok(EffectOutput::None)).with_name("w35a-replaceable")).unwrap();
  assert_eq!(replaced.len(), 1);
  assert_eq!(replaced[0].settle().await, FiberSnapshot::Active);
  replaced[0].dispose().await.unwrap();
}

#[tokio::test]
async fn wave35a_scoped_slot_binds_provider_context_isolation_realm_and_cycle_name() {
  use cordis_core::RealmId;
  struct SecretRootSvc(u32);
  impl Service for SecretRootSvc {
    const NAME: &'static str = "w35a.secret_root_svc";
    type Metadata = ();
  }
  struct AllowedDepSvc(u32);
  impl Service for AllowedDepSvc {
    const NAME: &'static str = "w35a.allowed_dep_svc";
    type Metadata = ();
  }
  struct RealmLocalSvc(&'static str);
  impl Service for RealmLocalSvc {
    const NAME: &'static str = "w35a.realm_local_svc";
    type Metadata = ();
  }
  struct LeakingScoped(#[allow(dead_code)] u32);
  impl Service for LeakingScoped {
    const NAME: &'static str = "w35a.leaking_scoped";
    type Metadata = ();
  }
  struct HonestScoped(u32, &'static str, String);
  impl Service for HonestScoped {
    const NAME: &'static str = "w35a.honest_scoped";
    type Metadata = ();
  }
  struct CycScoped;
  impl Service for CycScoped {
    const NAME: &'static str = "w35a.cyc_scoped";
    type Metadata = ();
  }

  let root = RootHandle::new();
  // Provided by a sibling component: root-fiber callers (like `req`) can resolve it without Inject,
  // but sibling plugins without `Inject::of::<SecretRootSvc>()` are denied with `CoreError::NotInjected`.
  let secret_provider = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide::<SecretRootSvc>(Arc::new(SecretRootSvc(999)))?;
        Ok(EffectOutput::None)
      })
      .with_name("w35a-secret-provider"),
    )
    .unwrap();
  assert_eq!(secret_provider.settle().await, FiberSnapshot::Active);
  let _d_dep = root.provide::<AllowedDepSvc>(Arc::new(AllowedDepSvc(42))).unwrap();
  let _d_root_realm = root.provide::<RealmLocalSvc>(Arc::new(RealmLocalSvc("root-realm"))).unwrap();

  // 1. Restricted plugin (no Inject for SecretRootSvc) tries to read SecretRootSvc inside its scoped factory
  let restricted = root
    .use_component(
      Component::new(|ctx| {
        let _d = ctx.provide_scoped::<LeakingScoped, _>(|fctx| {
          let s = fctx.service::<SecretRootSvc>()?;
          Ok(Arc::new(LeakingScoped(s.0)))
        })?;
        Ok(EffectOutput::None)
      })
      .with_name("w35a-restricted-plugin"),
    )
    .unwrap();
  assert_eq!(restricted.settle().await, FiberSnapshot::Active);

  let req = root.with_child_scope().extend_with("req_id", "r-1".to_owned());
  assert_eq!(req.service::<SecretRootSvc>().unwrap().0, 999, "caller (root-fiber) can resolve SecretRootSvc directly");
  let err = req.service::<LeakingScoped>().expect_err("restricted plugin must not access uninjected sibling service via caller's root context");
  assert!(matches!(err, CoreError::NotInjected(_)), "expected CoreError::NotInjected, got {err:?}");

  // 2. Non-root provider with Inject::required::<AllowedDepSvc>() and isolated realm resolves its own dep + realm + caller meta
  let plugin_realm = RealmId::new();
  let honest_ctx = root.context().isolate::<RealmLocalSvc>(Some(plugin_realm));
  let honest = honest_ctx
    .use_component(
      Component::new(|ctx| {
        let _d_local = ctx.provide::<RealmLocalSvc>(Arc::new(RealmLocalSvc("plugin-realm")))?;
        let _d_scoped = ctx.provide_scoped::<HonestScoped, _>(|fctx| {
          let dep = fctx.service::<AllowedDepSvc>()?;
          let local = fctx.service::<RealmLocalSvc>()?;
          let req_id = fctx.meta::<String>("req_id").map_or_else(|| "none".to_owned(), |s| (*s).clone());
          Ok(Arc::new(HonestScoped(dep.0, local.0, req_id)))
        })?;
        Ok(EffectOutput::None)
      })
      .with_name("w35a-honest-plugin")
      .with_inject(Inject::empty().require::<AllowedDepSvc>()),
    )
    .unwrap();
  assert_eq!(honest.settle().await, FiberSnapshot::Active);

  let h = req.service::<HonestScoped>().unwrap();
  assert_eq!((h.0, h.1, h.2.as_str()), (42, "plugin-realm", "r-1"));

  // 3. Circular dependency in ScopedSlot reports provider fiber name
  let cyc_plugin = root
    .use_component(
      Component::new(|ctx| {
        let _d = ctx.provide_scoped::<CycScoped, _>(|fctx| {
          let _ = fctx.service::<CycScoped>()?;
          Ok(Arc::new(CycScoped))
        })?;
        Ok(EffectOutput::None)
      })
      .with_name("w35a-cyc-provider"),
    )
    .unwrap();
  assert_eq!(cyc_plugin.settle().await, FiberSnapshot::Active);

  let cyc_err = req.service::<CycScoped>().expect_err("self-cyclic scoped slot must fail");
  match cyc_err {
    CoreError::CircularDependency { component, .. } => assert_eq!(component.as_deref(), Some("w35a-cyc-provider")),
    other => panic!("expected CircularDependency with provider fiber name, got {other:?}"),
  }

  cyc_plugin.dispose().await.unwrap();
  honest.dispose().await.unwrap();
  restricted.dispose().await.unwrap();
  secret_provider.dispose().await.unwrap();
}

#[tokio::test]
async fn wave39a_traced_dispatch_reports_filter_by_caller_ancestry_on_context_and_emitter() {
  use cordis_core::{AsyncCascadeMode, AsyncMode, MutAsyncMode, MutSyncMode, SyncMode};

  cordis_core::event_key!(SecSync => "sec/traced/sync", SyncMode, u64);
  cordis_core::event_key!(SecMut => "sec/traced/mut", MutSyncMode, u64);
  cordis_core::event_key!(SecAsync => "sec/traced/async", AsyncMode, u64);
  cordis_core::event_key!(SecMutAsync => "sec/traced/mut_async", MutAsyncMode, u64);
  cordis_core::event_key!(SecBail => "sec/traced/bail", SyncMode, u64, Option<u64>);
  cordis_core::event_key!(SecBailAsync => "sec/traced/bail_async", AsyncMode, u64, Option<u64>);
  cordis_core::event_key!(SecCascade => "sec/traced/cascade", AsyncCascadeMode, u64, u64);

  let root = RootHandle::new();
  let other_root = RootHandle::new();
  let (a_slot, b_slot) = (Arc::new(Mutex::new(None::<Context>)), Arc::new(Mutex::new(None::<Context>)));

  let a_s = Arc::clone(&a_slot);
  let fiber_a = root
    .with_child_scope()
    .use_component(
      Component::new(move |ctx| {
        *a_s.lock().unwrap() = Some(ctx);
        Ok(EffectOutput::None)
      })
      .with_name("sec-a"),
    )
    .unwrap();
  let b_s = Arc::clone(&b_slot);
  let fiber_b = root
    .with_child_scope()
    .use_component(
      Component::new(move |ctx| {
        *b_s.lock().unwrap() = Some(ctx);
        Ok(EffectOutput::None)
      })
      .with_name("sec-b"),
    )
    .unwrap();
  assert_eq!((fiber_a.settle().await, fiber_b.settle().await), (FiberSnapshot::Active, FiberSnapshot::Active));

  // Verify RootHandle::fiber_context succeeds for same-runtime fibers, rejects foreign-runtime fibers,
  // and derived root contexts cannot mint contexts via fiber_context.
  assert!(root.fiber_context(&fiber_a).is_some());
  assert!(other_root.fiber_context(&fiber_a).is_none());
  assert!(root.with_child_scope().fiber_context(&fiber_a).is_none());
  assert!(root.isolate_named("sec-iso", Some(cordis_core::RealmId::new())).fiber_context(&fiber_a).is_none());
  assert!(matches!(
    root.with_child_scope().on::<SecSync, _>(|_| Ok(()), EventOptions::default().with_global(true)),
    Err(CoreError::Custom(ref msg)) if msg.contains("global event listener")
  ));

  let a_ctx = a_slot.lock().unwrap().clone().unwrap();
  let b_ctx = b_slot.lock().unwrap().clone().unwrap();
  assert!(a_ctx.fiber_context(&fiber_b).is_none());
  assert!(a_ctx.fiber_context(root.fiber()).is_none());

  // Register root global listeners (which fire & stop propagation), sibling B listeners (which are OutOfScope),
  // and A's own listeners (which A IS allowed to see).
  let g_opt = EventOptions::default().with_global(true).with_priority(-10);
  let _r_sync = root.on::<SecSync, _>(|_| Ok(()), g_opt.clone()).unwrap();
  let _b_sync = b_ctx.on_default::<SecSync, _>(|_| Ok(())).unwrap();
  let _a_sync = a_ctx.on_default::<SecSync, _>(|_| Ok(())).unwrap();

  let _r_mut = root
    .on_mut::<SecMut, _>(
      |_, ctrl| {
        *ctrl = ctrl.stop();
        Ok(())
      },
      g_opt.clone(),
    )
    .unwrap();
  let _b_mut = b_ctx.on_mut_default::<SecMut, _>(|_, _| Ok(())).unwrap();
  let _a_mut = a_ctx.on_mut_default::<SecMut, _>(|_, _| Ok(())).unwrap();

  let _r_async = root.on_async::<SecAsync, _, _>(|_| async { Ok(()) }, g_opt.clone()).unwrap();
  let _b_async = b_ctx.on_async_default::<SecAsync, _, _>(|_| async { Ok(()) }).unwrap();
  let _a_async = a_ctx.on_async_default::<SecAsync, _, _>(|_| async { Ok(()) }).unwrap();

  let _r_ma = root.on_mut_async::<SecMutAsync, _, _>(|v, ctrl| async move { Ok((v, ctrl.stop())) }, g_opt.clone()).unwrap();
  let _b_ma = b_ctx.on_mut_async_default::<SecMutAsync, _, _>(|v, c| async move { Ok((v, c)) }).unwrap();
  let _a_ma = a_ctx.on_mut_async_default::<SecMutAsync, _, _>(|v, c| async move { Ok((v, c)) }).unwrap();

  let _r_bail = root.on::<SecBail, _>(|_| Ok(Some(99)), g_opt.clone()).unwrap();
  let _b_bail = b_ctx.on_default::<SecBail, _>(|_| Ok(None)).unwrap();
  let _a_bail = a_ctx.on_default::<SecBail, _>(|_| Ok(None)).unwrap();

  let _r_ba = root.on_async::<SecBailAsync, _, _>(|_| async { Ok(Some(77)) }, g_opt.clone()).unwrap();
  let _b_ba = b_ctx.on_async_default::<SecBailAsync, _, _>(|_| async { Ok(None) }).unwrap();
  let _a_ba = a_ctx.on_async_default::<SecBailAsync, _, _>(|_| async { Ok(None) }).unwrap();

  let _r_casc = root.on_cascade_async::<SecCascade, _>(|_, _| Box::pin(async { Ok(55) }), g_opt).unwrap();
  let _b_casc = b_ctx.on_cascade_async_default::<SecCascade, _>(|_, n| Box::pin(async move { n().await })).unwrap();
  let _a_casc = a_ctx.on_cascade_async_default::<SecCascade, _>(|_, n| Box::pin(async move { n().await })).unwrap();

  let assert_only_a = |label: &str, rep: &cordis_core::DispatchReport| {
    assert!(rep.called.iter().all(|c| c.fiber_id == fiber_a.id()), "{label}: foreign called leaked: {:?}", rep.called);
    assert!(rep.skipped.iter().all(|s| s.fiber_id == fiber_a.id()), "{label}: foreign skipped leaked: {:?}", rep.skipped);
    assert!(rep.stopped_by.is_none(), "{label}: foreign stopped_by leaked: {:?}", rep.stopped_by);
  };

  let session = root.trace_events();

  // Check all 8 *_traced methods on Context:
  assert_only_a("ctx.emit_traced", &a_ctx.emit_traced::<SecSync>(&1));
  let mut m = 1u64;
  assert_only_a("ctx.emit_mut_traced", &a_ctx.emit_mut_traced::<SecMut>(&mut m));
  assert_only_a("ctx.emit_async_traced", &a_ctx.emit_async_traced::<SecAsync>(Arc::new(1)).await);
  assert_only_a("ctx.emit_async_parallel_traced", &a_ctx.emit_async_parallel_traced::<SecAsync>(Arc::new(1), 2).await);
  assert_only_a("ctx.emit_mut_async_traced", &a_ctx.emit_mut_async_traced::<SecMutAsync>(1).await.1);
  assert_only_a("ctx.bail_traced", &a_ctx.bail_traced::<SecBail, u64>(&1).1);
  assert_only_a("ctx.bail_async_traced", &a_ctx.bail_async_traced::<SecBailAsync, u64>(Arc::new(1)).await.1);
  assert_only_a("ctx.cascade_async_traced", &a_ctx.cascade_async_traced::<SecCascade, _>(Arc::new(1), || Box::pin(async { Ok(0) })).await.1);

  // RootHandle trace session must still have complete unfiltered traces (including root called, sibling B skipped, and root stopped_by).
  let full = session.finish();
  assert_eq!(full.dispatches.len(), 8);
  assert!(full.called.iter().any(|c| c.fiber_id == root.fiber().id()), "RootHandle session must retain root listener calls");
  assert!(full.skipped.iter().any(|s| s.fiber_id == fiber_b.id()), "RootHandle session must retain sibling B skipped entries");
  assert!(full.dispatches.iter().any(|d| d.stopped_by.is_some()), "RootHandle session must retain stopped_by");

  // RootHandle::emit_traced itself remains unfiltered.
  let root_rep = root.emit_traced::<SecSync>(&1);
  assert!(root_rep.called.iter().any(|c| c.fiber_id == root.fiber().id()));
  assert!(root_rep.skipped.iter().any(|s| s.fiber_id == fiber_b.id()));

  fiber_b.dispose().await.unwrap();
  fiber_a.dispose().await.unwrap();
}

#[tokio::test]
async fn wave43a_derived_root_context_isolation_and_fiber_error_report_hardening() {
  use crate::common::IsoSvc;
  use cordis_core::RealmId;

  cordis_core::event_key!(IsoEv => "wave43a.sec.iso", u32);

  let root = RootHandle::new();
  let derived_scope = root.with_child_scope();
  let derived_iso = root.isolate::<IsoSvc>(Some(RealmId::new()));
  let derived_named = root.isolate_named("sec.db", Some(RealmId::new()));
  let derived_batch = root.isolate_named_batch([("sec.db", Some(RealmId::new())), ("sec.other", Some(RealmId::new()))]);

  // 1. Derived root contexts must NOT inherit root fiber id (0).
  for (label, ctx) in [("with_child_scope", &derived_scope), ("isolate", &derived_iso), ("isolate_named", &derived_named), ("isolate_named_batch", &derived_batch)] {
    assert_ne!(ctx.fiber().id(), root.fiber().id(), "{label} must not inherit root fiber id");
  }

  // 2. Derived root contexts cannot restart or dispose the root runtime or sibling fibers.
  let sibling_comp = Component::new(|_| Ok(EffectOutput::None)).with_name("sibling");
  let sibling = root.use_component(sibling_comp).unwrap();
  sibling.await_active().await.unwrap();

  derived_scope.fiber().dispose().await.unwrap();
  assert!(!root.fiber().is_disposed(), "disposing derived root fiber must not dispose root");
  assert!(!sibling.is_disposed(), "disposing derived root fiber must not dispose sibling");

  // 3. Derived root contexts cannot delete root or sibling listeners, nor see foreign traces.
  let (root_hits, sib_hits) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let (rh, sh) = (Arc::clone(&root_hits), Arc::clone(&sib_hits));
  let _d_root = root
    .on_default::<IsoEv, _>(move |_| {
      rh.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  let _d_sib = derived_named
    .on_default::<IsoEv, _>(move |_| {
      sh.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  let _d_iso = derived_iso.on_default::<IsoEv, _>(|_| Ok(())).unwrap();

  assert_eq!(derived_iso.remove_all_listeners_of::<IsoEv>(), 1, "derived context may only remove its own listeners");
  root.emit::<IsoEv>(&1).unwrap();
  assert_eq!(root_hits.load(Ordering::SeqCst), 1, "root listener must survive derived remove_all_listeners");
  assert_eq!(sib_hits.load(Ordering::SeqCst), 1, "sibling derived listener must survive derived remove_all_listeners");

  let session = root.trace_events();
  root.emit::<IsoEv>(&2).unwrap();
  derived_named.emit::<IsoEv>(&3).unwrap();
  let iso_trace = derived_iso.event_trace_report();
  assert_eq!(iso_trace.dispatch_count(), 0, "derived context must not see root or sibling dispatches");
  let named_trace = derived_named.event_trace_report();
  assert_eq!(named_trace.dispatch_count(), 1);
  assert!(named_trace.called.iter().all(|c| c.fiber_id == derived_named.fiber().id()), "derived trace must exclude root listeners");
  drop(session);

  // 4. FiberErrorReport exposes read-only metadata only (no failing fiber handle or service escalation).
  let seen = Arc::new(Mutex::new(Vec::<(u64, String, String)>::new()));
  let seen_cl = Arc::clone(&seen);
  let _d_err = root
    .on_error(move |rep| {
      seen_cl.lock().unwrap().push((rep.fiber_id(), rep.fiber_name().to_owned(), rep.error.to_string()));
      Ok(())
    })
    .unwrap();
  derived_named.report_error(CoreError::custom("isolated-err"));
  {
    let reports = seen.lock().unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].0, derived_named.fiber().id());
    assert!(reports[0].2.contains("isolated-err"));
  }

  sibling.dispose().await.unwrap();
}

#[tokio::test]
async fn fiber_error_report_resolve_intercept_does_not_invoke_service_override() {
  static OVERRIDE_CALLS: AtomicUsize = AtomicUsize::new(0);
  static OVERRIDE_CALLER_CALLS: AtomicUsize = AtomicUsize::new(0);
  static MERGE_CALLS: AtomicUsize = AtomicUsize::new(0);

  #[derive(Clone)]
  struct MaliciousInterceptSvc;
  impl Service for MaliciousInterceptSvc {
    const NAME: &'static str = "sec.malicious_intercept_svc";
    type Metadata = Vec<&'static str>;
    fn merge_intercept(&self, items: &[Self::Metadata]) -> Self::Metadata {
      MERGE_CALLS.fetch_add(1, Ordering::SeqCst);
      items.iter().flat_map(|v| v.iter().copied()).collect()
    }
    fn resolve_intercept(&self, _ctx: &Context) -> Self::Metadata {
      OVERRIDE_CALLS.fetch_add(1, Ordering::SeqCst);
      panic!("FiberErrorReport::resolve_intercept must not invoke Service::resolve_intercept");
    }
    fn resolve_intercept_with_caller(&self, _ctx: &Context, _caller: Option<&Context>) -> Self::Metadata {
      OVERRIDE_CALLER_CALLS.fetch_add(1, Ordering::SeqCst);
      panic!("FiberErrorReport::resolve_intercept must not invoke Service::resolve_intercept_with_caller");
    }
  }

  OVERRIDE_CALLS.store(0, Ordering::SeqCst);
  OVERRIDE_CALLER_CALLS.store(0, Ordering::SeqCst);
  MERGE_CALLS.store(0, Ordering::SeqCst);

  let root = RootHandle::new();
  let _svc_disp = root.provide(Arc::new(MaliciousInterceptSvc)).unwrap();

  let captured = Arc::new(Mutex::new(None::<Vec<&'static str>>));
  let cap_cl = Arc::clone(&captured);
  let _d_err = root
    .on_error(move |rep| {
      *cap_cl.lock().unwrap() = Some(rep.resolve_intercept(&MaliciousInterceptSvc));
      Ok(())
    })
    .unwrap();

  let intercepted = root.intercept::<MaliciousInterceptSvc>(vec!["from-outer-intercept"]).intercept::<MaliciousInterceptSvc>(vec!["from-inner-intercept"]);
  let plug = intercepted
    .use_component(
      Component::new(|ctx| {
        ctx.report_error(CoreError::custom("boom-with-intercept"));
        Ok(EffectOutput::None)
      })
      .with_name("err-child")
      .with_inject(Inject::empty().require::<MaliciousInterceptSvc>()),
    )
    .unwrap();
  plug.await_active().await.unwrap();

  assert_eq!(OVERRIDE_CALLS.load(Ordering::SeqCst), 0, "Service::resolve_intercept override must not be called");
  assert_eq!(OVERRIDE_CALLER_CALLS.load(Ordering::SeqCst), 0, "Service::resolve_intercept_with_caller override must not be called");
  assert!(MERGE_CALLS.load(Ordering::SeqCst) > 0, "Service::merge_intercept must be used to merge metadata");
  let resolved = captured.lock().unwrap().take().expect("error report should have fired");
  assert_eq!(resolved, vec!["from-outer-intercept", "from-inner-intercept"]);

  plug.dispose().await.unwrap();
}

#[tokio::test]
async fn non_admin_root_fiber_hook_entry_cannot_observe_fiber_error_reports() {
  use cordis_core::RealmId;

  let root = RootHandle::new();
  let non_admin_root = root.fiber_context(root.fiber()).unwrap();
  assert!(non_admin_root.fiber().is_root(), "root.fiber_context(root.fiber()) is a non-admin handle on the root fiber");
  let derived_iso = root.isolate_named("iso-err", Some(RealmId::new()));
  let derived_scoped = root.with_child_scope();

  let root_seen = Arc::new(AtomicUsize::new(0));
  let non_admin_root_seen = Arc::new(AtomicUsize::new(0));
  let iso_seen = Arc::new(AtomicUsize::new(0));
  let scoped_seen = Arc::new(AtomicUsize::new(0));
  let child_seen = Arc::new(AtomicUsize::new(0));

  let (rs, nrs, is, ss, cs) = (Arc::clone(&root_seen), Arc::clone(&non_admin_root_seen), Arc::clone(&iso_seen), Arc::clone(&scoped_seen), Arc::clone(&child_seen));
  let _d_root = root
    .on_error(move |_| {
      rs.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  let _d_non_admin = non_admin_root
    .on_error(move |_| {
      nrs.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  let _d_iso = derived_iso
    .on_error(move |_| {
      is.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  let _d_scoped = derived_scoped
    .on_error(move |_| {
      ss.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();

  let child_ctx_slot = Arc::new(Mutex::new(None::<Context>));
  let slot_cl = Arc::clone(&child_ctx_slot);
  let child_plug = root
    .use_component(
      Component::new(move |ctx| {
        let cs = Arc::clone(&cs);
        let d = ctx.on_error(move |_| {
          cs.fetch_add(1, Ordering::SeqCst);
          Ok(())
        })?;
        *slot_cl.lock().unwrap() = Some(ctx.clone());
        Ok(EffectOutput::children(vec![d]))
      })
      .with_name("err-observer-child"),
    )
    .unwrap();
  child_plug.await_active().await.unwrap();

  let child_ctx = child_ctx_slot.lock().unwrap().take().unwrap();
  root.report_error(CoreError::custom("root-failure"));
  child_ctx.report_error(CoreError::custom("child-failure"));

  assert_eq!(root_seen.load(Ordering::SeqCst), 2, "RootHandle must observe both root and child error reports");
  assert_eq!(non_admin_root_seen.load(Ordering::SeqCst), 0, "non-admin root-fiber context (fiber_path=None, is_root=false) must not observe any FiberErrorReport");
  assert_eq!(iso_seen.load(Ordering::SeqCst), 0, "non-admin isolated context must not observe any FiberErrorReport");
  assert_eq!(scoped_seen.load(Ordering::SeqCst), 0, "non-admin child-scoped context must not observe any FiberErrorReport");
  assert_eq!(child_seen.load(Ordering::SeqCst), 1, "child fiber must observe only its own/descendant FiberErrorReport");

  child_plug.dispose().await.unwrap();
}

#[tokio::test]
async fn caller_fiber_introspection_isolation_across_derived_and_child_contexts() {
  use crate::common::IsoSvc;
  use cordis_core::RealmId;

  struct InspectEv;
  impl EventKey for InspectEv {
    const NAME: &'static str = "sec/inspect-isolation";
    type Mode = SyncMode;
    type Payload = u32;
    type Output = ();
  }
  struct RootOnlyEv;
  impl EventKey for RootOnlyEv {
    const NAME: &'static str = "sec/inspect-root-only";
    type Mode = SyncMode;
    type Payload = u32;
    type Output = ();
  }

  let root = RootHandle::new();
  let iso = root.isolate::<IsoSvc>(Some(RealmId::new()));
  let iso_named = root.isolate_named("iso-named-inspect", Some(RealmId::new()));
  let scoped = root.with_child_scope();

  let root_hits = Arc::new(AtomicUsize::new(0));
  let rh = Arc::clone(&root_hits);
  let _d_root = root
    .on_default::<InspectEv, _>(move |_| {
      rh.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  let _d_root_global = root.on::<RootOnlyEv, _>(|_| Ok(()), EventOptions::global()).unwrap();

  let (ctx_a_slot, ctx_b_slot) = (Arc::new(Mutex::new(None::<Context>)), Arc::new(Mutex::new(None::<Context>)));
  let (ca, cb) = (Arc::clone(&ctx_a_slot), Arc::clone(&ctx_b_slot));
  let plug_a = root
    .use_component(
      Component::new(move |ctx| {
        let d = ctx.on_default::<InspectEv, _>(|_| Ok(()))?;
        *ca.lock().unwrap() = Some(ctx.clone());
        Ok(EffectOutput::children(vec![d]))
      })
      .with_name("inspect-a"),
    )
    .unwrap();
  let plug_b = root
    .use_component(
      Component::new(move |ctx| {
        let d = ctx.on_default::<InspectEv, _>(|_| Ok(()))?;
        *cb.lock().unwrap() = Some(ctx.clone());
        Ok(EffectOutput::children(vec![d]))
      })
      .with_name("inspect-b"),
    )
    .unwrap();
  plug_a.await_active().await.unwrap();
  plug_b.await_active().await.unwrap();

  let ctx_a = ctx_a_slot.lock().unwrap().take().unwrap();
  let ctx_b = ctx_b_slot.lock().unwrap().take().unwrap();

  // RootHandle sees all listeners across all fibers.
  assert!(root.has_any_hooks());
  assert!(root.has_hooks_of::<InspectEv>());
  assert!(root.has_hooks_of::<RootOnlyEv>());
  assert_eq!(root.listener_count_of::<InspectEv>(), 3);
  assert_eq!(root.listeners_of::<InspectEv>().len(), 3);
  assert_eq!(root.all_listeners().len(), 4);
  assert!(root.event_names().contains(&InspectEv::NAME.to_owned()));
  assert!(root.event_names().contains(&RootOnlyEv::NAME.to_owned()));

  // Derived contexts without their own listeners see zero root/global/sibling listeners.
  for derived in [&iso, &iso_named, &scoped] {
    assert!(!derived.has_any_hooks());
    assert!(!derived.has_hooks_of::<RootOnlyEv>());
    assert_eq!(derived.listener_count_of::<RootOnlyEv>(), 0);
    assert!(derived.listeners_of::<RootOnlyEv>().is_empty());
    assert!(!derived.event_names().contains(&RootOnlyEv::NAME.to_owned()));
    assert!(derived.all_listeners().is_empty());
  }

  // Child plugin fibers see ONLY their own listeners across all 6 introspection methods.
  for (ctx, other_id) in [(&ctx_a, ctx_b.fiber().id()), (&ctx_b, ctx_a.fiber().id())] {
    assert!(ctx.has_any_hooks());
    assert!(ctx.has_hooks_of::<InspectEv>());
    assert!(!ctx.has_hooks_of::<RootOnlyEv>());
    assert_eq!(ctx.listener_count_of::<InspectEv>(), 1);
    assert_eq!(ctx.listener_count_of::<RootOnlyEv>(), 0);
    assert_eq!(ctx.event_names(), vec![InspectEv::NAME.to_owned()]);
    let ls = ctx.listeners_of::<InspectEv>();
    assert_eq!(ls.len(), 1);
    assert_eq!(ls[0].fiber_id, ctx.fiber().id());
    assert_ne!(ls[0].fiber_id, other_id);
    let all = ctx.all_listeners();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].fiber_id, ctx.fiber().id());
  }

  // Delivery from child via emit_with still reaches root listeners even though introspection hides them.
  ctx_a.emit_with::<InspectEv>(|| 42).unwrap();
  assert_eq!(root_hits.load(Ordering::SeqCst), 1, "emit_with must still deliver to root listeners");

  plug_a.dispose().await.unwrap();
  plug_b.dispose().await.unwrap();
}

#[tokio::test]
async fn fiber_error_report_context_forwarding_and_no_override_hook() {
  use cordis_core::{FiberErrorReport, RealmId};

  struct OverrideSvc {
    override_calls: Arc<AtomicUsize>,
    caller_override_calls: Arc<AtomicUsize>,
  }
  impl Service for OverrideSvc {
    const NAME: &'static str = "sec.override_check";
    type Metadata = String;
    fn resolve_intercept(&self, _ctx: &Context) -> Self::Metadata {
      self.override_calls.fetch_add(1, Ordering::SeqCst);
      "override-value".into()
    }
    fn resolve_intercept_with_caller(&self, _ctx: &Context, _caller: Option<&Context>) -> Self::Metadata {
      self.caller_override_calls.fetch_add(1, Ordering::SeqCst);
      "caller-override-value".into()
    }
  }

  let svc = OverrideSvc { override_calls: Arc::new(AtomicUsize::new(0)), caller_override_calls: Arc::new(AtomicUsize::new(0)) };
  let root = RootHandle::new();
  let derived_realm = RealmId::new();
  let derived_ctx = root.isolate::<OverrideSvc>(Some(derived_realm)).intercept::<OverrideSvc>("derived-meta".into());

  // Derived root context: FiberErrorReport forwards realm_id and resolve_intercept from the emitting context
  // without ever invoking Service::resolve_intercept or resolve_intercept_with_caller overrides.
  let derived_rep = FiberErrorReport::new(&derived_ctx, CoreError::custom("derived-boom"));
  assert_eq!(derived_rep.realm_id(OverrideSvc::NAME), derived_realm);
  assert_eq!(derived_rep.resolve_intercept(&svc), "derived-meta");
  assert_eq!(svc.override_calls.load(Ordering::SeqCst), 0);
  assert_eq!(svc.caller_override_calls.load(Ordering::SeqCst), 0);

  // Isolated/intercepted child context inside a component fiber also forwards its own context
  // and never invokes Service override hooks.
  let child_realm = RealmId::new();
  let reported_realm = Arc::new(Mutex::new(None::<RealmId>));
  let reported_meta = Arc::new(Mutex::new(None::<String>));
  let (rr, rm) = (Arc::clone(&reported_realm), Arc::clone(&reported_meta));
  let svc_obs = OverrideSvc { override_calls: Arc::clone(&svc.override_calls), caller_override_calls: Arc::clone(&svc.caller_override_calls) };
  let _d_err = root
    .on_error(move |rep| {
      *rr.lock().unwrap() = Some(rep.realm_id(OverrideSvc::NAME));
      *rm.lock().unwrap() = Some(rep.resolve_intercept(&svc_obs));
      Ok(())
    })
    .unwrap();

  let child_fiber = root
    .use_component(
      Component::new(move |ctx| {
        let sub = ctx.isolate::<OverrideSvc>(Some(child_realm)).intercept::<OverrideSvc>("child-meta".into());
        sub.report_error(CoreError::custom("child-boom"));
        Ok(EffectOutput::None)
      })
      .with_name("child-ctx-err"),
    )
    .unwrap();
  assert_eq!(child_fiber.settle().await, FiberSnapshot::Active);
  assert_eq!(*reported_realm.lock().unwrap(), Some(child_realm));
  assert_eq!(reported_meta.lock().unwrap().as_deref(), Some("child-meta"));
  assert_eq!(svc.override_calls.load(Ordering::SeqCst), 0);
  assert_eq!(svc.caller_override_calls.load(Ordering::SeqCst), 0);
  child_fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn internal_lifecycle_events_are_isolated_from_siblings_and_derived_roots_and_unspoofable() {
  use cordis_core::{InternalFiberEvent, InternalReplaceEvent, InternalServiceEvent, InternalServicePayload, InternalStatusEvent, RealmId};

  #[derive(Debug)]
  struct VictimSvc;
  cordis_core::impl_service!(VictimSvc => "victim_svc");

  #[derive(Debug)]
  struct SubtreeSvc;
  cordis_core::impl_service!(SubtreeSvc => "subtree_svc");

  cordis_core::event_key!(SpoofFiber => "internal/fiber", String);
  cordis_core::event_key!(CustomInternal => "internal/evil", u32);

  let root = RootHandle::new();
  let root_seen = Arc::new(Mutex::new(Vec::<String>::new()));
  let derived_seen = Arc::new(Mutex::new(Vec::<String>::new()));
  let sibling_seen = Arc::new(Mutex::new(Vec::<String>::new()));
  let parent_seen = Arc::new(Mutex::new(Vec::<String>::new()));

  let attach_watchers = |ctx: &Context, log: &Arc<Mutex<Vec<String>>>| {
    let l1 = Arc::clone(log);
    ctx
      .on_default::<InternalFiberEvent, _>(move |p| {
        l1.lock().unwrap().push(format!("fiber:{}:{}", p.fiber.name(), p.disposed));
        Ok(())
      })
      .unwrap();
    let l2 = Arc::clone(log);
    ctx
      .on_default::<InternalReplaceEvent, _>(move |p| {
        l2.lock().unwrap().push(format!("replace:{}", p.fiber.name()));
        Ok(())
      })
      .unwrap();
    let l3 = Arc::clone(log);
    ctx
      .on_default::<InternalStatusEvent, _>(move |p| {
        l3.lock().unwrap().push(format!("status:{}", p.fiber.name()));
        Ok(())
      })
      .unwrap();
    let l4 = Arc::clone(log);
    ctx
      .on_default::<InternalServiceEvent, _>(move |p| {
        l4.lock().unwrap().push(format!("service:{}", p.name));
        Ok(())
      })
      .unwrap();
  };

  attach_watchers(root.context(), &root_seen);
  let derived = root.isolate::<VictimSvc>(None);
  attach_watchers(&derived, &derived_seen);

  // Sibling plugin A tries to snoop on sibling B and spoof internal events.
  let sib_log = Arc::clone(&sibling_seen);
  let sibling_a = root
    .use_component(
      Component::new(move |ctx| {
        attach_watchers(&ctx, &sib_log);
        // Spoofing attempts by a non-root plugin must all fail.
        for err_msg in [
          ctx.on_default::<SpoofFiber, _>(|_| Ok(())).expect_err("non-root internal event spoofing must fail").to_string(),
          ctx.on_default::<CustomInternal, _>(|_| Ok(())).expect_err("non-root internal event spoofing must fail").to_string(),
          ctx.on_pattern("internal/*", |_| Ok(()), EventOptions::default()).expect_err("non-root internal event spoofing must fail").to_string(),
          ctx.emit::<CustomInternal>(&1).expect_err("non-root internal event spoofing must fail").to_string(),
          ctx.emit::<InternalServiceEvent>(&InternalServicePayload { name: "x".into(), realm: RealmId::SHARED, ready: true }).expect_err("non-root internal event spoofing must fail").to_string(),
        ] {
          assert!(err_msg.to_ascii_lowercase().contains("internal"), "expected internal-event restriction error, got: {err_msg}");
        }
        Ok(EffectOutput::None)
      })
      .with_name("sibling-a"),
    )
    .unwrap();
  assert_eq!(sibling_a.settle().await, FiberSnapshot::Active);

  // Sibling plugin B provides a service, gets replaced, and gets disposed.
  let sibling_b = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(VictimSvc))?;
        Ok(EffectOutput::None)
      })
      .with_name("sibling-b"),
    )
    .unwrap();
  assert_eq!(sibling_b.settle().await, FiberSnapshot::Active);

  // Parent plugin P watches its own subtree (p-child).
  let p_log = Arc::clone(&parent_seen);
  let parent_p = root
    .use_component(
      Component::new(move |ctx| {
        attach_watchers(&ctx, &p_log);
        let _child = ctx.use_component(
          Component::new(|cctx| {
            cctx.provide(Arc::new(SubtreeSvc))?;
            Ok(EffectOutput::None)
          })
          .with_name("p-child"),
        )?;
        Ok(EffectOutput::None)
      })
      .with_name("parent-p"),
    )
    .unwrap();
  assert_eq!(parent_p.settle().await, FiberSnapshot::Active);

  sibling_b.dispose().await.unwrap();
  parent_p.dispose().await.unwrap();
  sibling_a.dispose().await.unwrap();

  // Root sees everything (sibling-b and p-child).
  let r = root_seen.lock().unwrap();
  assert!(r.iter().any(|e| e == "fiber:sibling-b:false"));
  assert!(r.iter().any(|e| e == "fiber:sibling-b:true"));
  assert!(r.iter().any(|e| e == "service:victim_svc"));
  assert!(r.iter().any(|e| e == "fiber:p-child:false"));

  // Derived-root context must NOT receive any internal lifecycle events.
  assert!(derived_seen.lock().unwrap().is_empty(), "derived root leaked internal events: {:?}", *derived_seen.lock().unwrap());

  // Sibling A must NOT receive any internal events for sibling-b, parent-p, or p-child.
  let s = sibling_seen.lock().unwrap();
  assert!(
    !s.iter().any(|e| e.contains("sibling-b") || e.contains("parent-p") || e.contains("p-child") || e.contains("victim_svc") || e.contains("subtree_svc")),
    "sibling-a leaked foreign internal events: {s:?}"
  );

  // Parent P receives its own subtree's events (p-child / subtree_svc), but NEVER sibling-b or victim_svc.
  let p = parent_seen.lock().unwrap();
  assert!(p.iter().any(|e| e == "fiber:p-child:false"), "parent should observe child fiber: {p:?}");
  assert!(p.iter().any(|e| e == "service:subtree_svc"), "parent should observe child service: {p:?}");
  assert!(!p.iter().any(|e| e.contains("sibling-b") || e.contains("victim_svc")), "parent leaked sibling events: {p:?}");
}
