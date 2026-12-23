use cordis_core::{AccessErrorKind, Component, Context, EffectOutput, FiberSnapshot, FiberState, RealmId, Service};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

// ---------------------------------------------------------------------------
// Bug 1: Fiber startup deadlock when Service::check reads fiber state
// ---------------------------------------------------------------------------

struct AuxThresholdSvc {
  min_level: u32,
}

impl Service for AuxThresholdSvc {
  const NAME: &'static str = "aux-threshold-svc";
  type Metadata = ();
}

struct CheckReadsFiberSvc {
  checks: AtomicUsize,
}

impl Service for CheckReadsFiberSvc {
  const NAME: &'static str = "check-reads-fiber-svc";
  type Metadata = ();

  fn check(&self, dependent_ctx: &Context) -> bool {
    self.checks.fetch_add(1, Ordering::SeqCst);
    let fiber = dependent_ctx.fiber();
    let level = fiber.config().downcast::<u32>().map(|v| *v).unwrap_or(0);
    let has_inject = fiber.inject().contains(Self::NAME);
    let min_level = dependent_ctx.get_service::<AuxThresholdSvc>().map_or(u32::MAX, |s| s.min_level);
    has_inject && level >= min_level
  }
}

#[tokio::test]
async fn service_check_reading_fiber_state_does_not_deadlock_on_startup() {
  let root = Context::new();
  let _aux = root.provide(Arc::new(AuxThresholdSvc { min_level: 5 })).unwrap();
  let guarded = Arc::new(CheckReadsFiberSvc { checks: AtomicUsize::new(0) });
  let _guarded = root.provide(Arc::clone(&guarded)).unwrap();

  let observed = Arc::new(AtomicUsize::new(0));
  let observed_c = Arc::clone(&observed);
  let passing_comp = Component::with_config::<u32, _>(move |ctx, cfg| {
    let svc = ctx.service::<CheckReadsFiberSvc>()?;
    assert!(svc.checks.load(Ordering::SeqCst) > 0);
    observed_c.store(*cfg as usize, Ordering::SeqCst);
    Ok(EffectOutput::None)
  })
  .with_name("PassingConsumer")
  .with_inject([CheckReadsFiberSvc::NAME]);

  let passing = root.use_component_with(passing_comp, Arc::new(10u32), Default::default()).unwrap();
  tokio::time::timeout(Duration::from_secs(2), passing.await_active()).await.expect("fiber startup must not deadlock when Service::check reads fiber state").unwrap();
  assert_eq!(observed.load(Ordering::SeqCst), 10);

  let gated_observed = Arc::new(AtomicUsize::new(0));
  let gated_c = Arc::clone(&gated_observed);
  let gated_comp = Component::with_config::<u32, _>(move |ctx, cfg| {
    let _svc = ctx.service::<CheckReadsFiberSvc>()?;
    gated_c.store(*cfg as usize, Ordering::SeqCst);
    Ok(EffectOutput::None)
  })
  .with_name("GatedConsumer")
  .with_inject([CheckReadsFiberSvc::NAME]);

  let gated = root.use_component_with(gated_comp, Arc::new(2u32), Default::default()).unwrap();
  let snap = tokio::time::timeout(Duration::from_secs(2), gated.settle()).await.expect("pending settle must not deadlock when Service::check reads fiber state");
  assert_eq!(snap, FiberSnapshot::Pending { missing: vec![CheckReadsFiberSvc::NAME.to_owned()] });
  assert_eq!(gated_observed.load(Ordering::SeqCst), 0);

  // Updating config and notifying service watchers so Service::check re-evaluates must activate without deadlocking.
  tokio::time::timeout(Duration::from_secs(2), gated.update(Arc::new(7u32))).await.expect("update must not deadlock when Service::check reads fiber state").unwrap();
  root.services().notify(&[CheckReadsFiberSvc::NAME]);
  tokio::time::timeout(Duration::from_secs(2), gated.await_active()).await.expect("re-evaluation after notify must not deadlock").unwrap();
  assert_eq!(gated.state(), FiberState::Active);
  assert_eq!(gated_observed.load(Ordering::SeqCst), 7);
}

// ---------------------------------------------------------------------------
// Bug 2: Child fibers missing non-root parent services added after mounting
// ---------------------------------------------------------------------------

struct LateParentSvc {
  tag: &'static str,
}

impl Service for LateParentSvc {
  const NAME: &'static str = "late-parent-svc";
  type Metadata = ();
}

#[tokio::test]
async fn child_and_grandchild_fibers_see_non_root_parent_services_added_after_mounting() {
  let root = Context::new();
  let child_slot = Arc::new(Mutex::new(None));
  let grandchild_slot = Arc::new(Mutex::new(None));
  let isolated_child_slot = Arc::new(Mutex::new(None));

  let child_slot_c = Arc::clone(&child_slot);
  let grandchild_slot_c = Arc::clone(&grandchild_slot);
  let isolated_slot_c = Arc::clone(&isolated_child_slot);

  let parent = root
    .use_component(
      Component::new(move |parent_ctx| {
        let gc_slot = Arc::clone(&grandchild_slot_c);
        let child = parent_ctx.use_component(
          Component::new(move |child_ctx| {
            let gc = child_ctx.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name("Grandchild"))?;
            *gc_slot.lock().unwrap() = Some(gc);
            Ok(EffectOutput::None)
          })
          .with_name("Child"),
        )?;
        *child_slot_c.lock().unwrap() = Some(child);

        let iso_child = parent_ctx.isolate::<LateParentSvc>(Some(RealmId::new())).use_component(Component::new(|_| Ok(EffectOutput::None)).with_name("IsolatedChild"))?;
        *isolated_slot_c.lock().unwrap() = Some(iso_child);
        Ok(EffectOutput::None)
      })
      .with_name("NonRootParent"),
    )
    .unwrap();

  parent.await_active().await.unwrap();
  let child = child_slot.lock().unwrap().clone().expect("child mounted");
  child.await_active().await.unwrap();
  let grandchild = grandchild_slot.lock().unwrap().clone().expect("grandchild mounted");
  grandchild.await_active().await.unwrap();
  let iso_child = isolated_child_slot.lock().unwrap().clone().expect("isolated child mounted");
  iso_child.await_active().await.unwrap();

  // Before the non-root parent provides the service, children do not have admission.
  assert_eq!(child.ctx().service::<LateParentSvc>().unwrap_err().kind, AccessErrorKind::NotInjected);
  assert_eq!(grandchild.ctx().service::<LateParentSvc>().unwrap_err().kind, AccessErrorKind::NotInjected);

  // Now the non-root parent provides both typed and named services AFTER mounting its children.
  let typed_disp = parent.ctx().provide(Arc::new(LateParentSvc { tag: "late-v1" })).unwrap();
  let named_disp = parent.ctx().provide_named("late-named-svc", Arc::new(42u32)).unwrap();

  assert_eq!(child.ctx().service::<LateParentSvc>().unwrap().tag, "late-v1");
  assert_eq!(grandchild.ctx().service::<LateParentSvc>().unwrap().tag, "late-v1");
  assert_eq!(*child.ctx().service_named::<u32>("late-named-svc").unwrap(), 42);
  assert_eq!(*grandchild.ctx().service_named::<u32>("late-named-svc").unwrap(), 42);

  // An isolated child in a different realm must remain isolated from the parent's default-realm provision.
  assert_eq!(iso_child.ctx().service::<LateParentSvc>().unwrap_err().kind, AccessErrorKind::NotInjected);

  // Once the parent disposes the provision, children no longer see it.
  typed_disp.dispose().await.unwrap();
  named_disp.dispose().await.unwrap();
  assert_eq!(child.ctx().service::<LateParentSvc>().unwrap_err().kind, AccessErrorKind::NotInjected);
  assert_eq!(grandchild.ctx().service::<LateParentSvc>().unwrap_err().kind, AccessErrorKind::NotInjected);
}

// ---------------------------------------------------------------------------
// Bug 3: Raw event bus dropping ServiceEvent and prematurely consuming `once`
// ---------------------------------------------------------------------------

#[cfg(feature = "raw-events")]
mod raw_event_regressions {
  use cordis_core::{AsyncMode, Context, EventKey, EventOptions, RealmId, Service, ServiceChangePayload, ServiceEvent, SyncMode, decode_postcard, encode_postcard};
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::sync::{Arc, Mutex};

  struct RawNotifiedSvc;
  impl Service for RawNotifiedSvc {
    const NAME: &'static str = "raw-notified-svc";
    type Metadata = ();
  }

  struct NoCodecSyncEv;
  impl EventKey for NoCodecSyncEv {
    const NAME: &'static str = "test.no-codec-sync-once";
    type Mode = SyncMode;
    type Payload = u32;
    type Output = ();
  }

  struct AsyncOnceEv;
  impl EventKey for AsyncOnceEv {
    const NAME: &'static str = "test.async-once-raw-skip";
    type Mode = AsyncMode;
    type Payload = u32;
    type Output = ();
  }

  struct CodecSyncEv;
  impl EventKey for CodecSyncEv {
    const NAME: &'static str = "test.codec-sync-once";
    type Mode = SyncMode;
    type Payload = String;
    type Output = ();
  }

  #[tokio::test]
  async fn raw_listener_receives_service_event_without_typed_service_listener() {
    let root = Context::new();
    root.events().register_codec::<ServiceEvent>();

    let received = Arc::new(Mutex::new(Vec::<ServiceChangePayload>::new()));
    let received_c = Arc::clone(&received);
    let _sub = root
      .events()
      .on_raw(
        ServiceEvent::NAME,
        move |bytes| {
          let payload: ServiceChangePayload = decode_postcard(&bytes).map_err(|e| cordis_core::CoreError::custom(e.to_string()))?;
          received_c.lock().unwrap().push(payload);
          Ok(())
        },
        EventOptions::default(),
      )
      .unwrap();

    assert!(root.has_hooks_of::<ServiceEvent>());
    assert_eq!(root.listener_count_of::<ServiceEvent>(), 1);

    let disp = root.provide(Arc::new(RawNotifiedSvc)).unwrap();
    root.set_service(Arc::new(RawNotifiedSvc)).unwrap();
    disp.dispose().await.unwrap();

    let events = received.lock().unwrap().clone();
    assert_eq!(
      events,
      vec![
        ServiceChangePayload { name: RawNotifiedSvc::NAME.to_owned(), realm: RealmId::SHARED },
        ServiceChangePayload { name: RawNotifiedSvc::NAME.to_owned(), realm: RealmId::SHARED },
        ServiceChangePayload { name: RawNotifiedSvc::NAME.to_owned(), realm: RealmId::SHARED },
      ]
    );
  }

  #[tokio::test]
  async fn emit_raw_does_not_consume_skipped_once_listeners() {
    let root = Context::new();

    // 1. Codec-less `once` sync listener must NOT be consumed by emit_raw.
    let sync_calls = Arc::new(AtomicUsize::new(0));
    let sync_calls_c = Arc::clone(&sync_calls);
    let _sync_once = root
      .once::<NoCodecSyncEv, _>(
        move |val| {
          assert_eq!(*val, 77);
          sync_calls_c.fetch_add(1, Ordering::SeqCst);
          Ok(())
        },
        EventOptions::default(),
      )
      .unwrap();

    root.events().emit_raw(NoCodecSyncEv::NAME, Arc::from(&b"ignored"[..])).unwrap();
    assert_eq!(sync_calls.load(Ordering::SeqCst), 0);
    assert_eq!(root.listener_count_of::<NoCodecSyncEv>(), 1);

    root.emit::<NoCodecSyncEv>(&77).unwrap();
    assert_eq!(sync_calls.load(Ordering::SeqCst), 1);
    assert_eq!(root.listener_count_of::<NoCodecSyncEv>(), 0);

    // 2. Incompatible `once_async` listener must NOT be consumed by emit_raw.
    root.events().register_codec::<AsyncOnceEv>();
    let async_calls = Arc::new(AtomicUsize::new(0));
    let async_calls_c = Arc::clone(&async_calls);
    let _async_once = root
      .once_async::<AsyncOnceEv, _, _>(
        move |val| {
          let calls = Arc::clone(&async_calls_c);
          async move {
            assert_eq!(*val, 99);
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
          }
        },
        EventOptions::default(),
      )
      .unwrap();

    let raw_async = Arc::from(encode_postcard(&99u32).unwrap());
    root.events().emit_raw(AsyncOnceEv::NAME, raw_async).unwrap();
    assert_eq!(async_calls.load(Ordering::SeqCst), 0);
    assert_eq!(root.listener_count_of::<AsyncOnceEv>(), 1);

    root.emit_async::<AsyncOnceEv>(Arc::new(99)).await.unwrap();
    assert_eq!(async_calls.load(Ordering::SeqCst), 1);
    assert_eq!(root.listener_count_of::<AsyncOnceEv>(), 0);

    // 3. `once` sync listener with codec must NOT be consumed if raw payload fails to decode.
    root.events().register_codec::<CodecSyncEv>();
    let codec_calls = Arc::new(AtomicUsize::new(0));
    let codec_calls_c = Arc::clone(&codec_calls);
    let _codec_once = root
      .once::<CodecSyncEv, _>(
        move |val| {
          assert_eq!(val.as_str(), "ok");
          codec_calls_c.fetch_add(1, Ordering::SeqCst);
          Ok(())
        },
        EventOptions::default(),
      )
      .unwrap();

    assert!(root.events().emit_raw(CodecSyncEv::NAME, Arc::from(&[0xff, 0xff, 0xff][..])).is_err());
    assert_eq!(codec_calls.load(Ordering::SeqCst), 0);
    assert_eq!(root.listener_count_of::<CodecSyncEv>(), 1);

    let valid_raw = Arc::from(encode_postcard("ok").unwrap());
    root.events().emit_raw(CodecSyncEv::NAME, valid_raw).unwrap();
    assert_eq!(codec_calls.load(Ordering::SeqCst), 1);
    assert_eq!(root.listener_count_of::<CodecSyncEv>(), 0);
  }
}

// ---------------------------------------------------------------------------
// Bug 4: ServiceRegistry::set stale check/typed_key and retained old Arc<S>
// ---------------------------------------------------------------------------

struct GateSvc {
  allow: bool,
  tag: &'static str,
}

impl Service for GateSvc {
  const NAME: &'static str = "gate-replace-svc";
  type Metadata = ();

  fn check(&self, _dependent_ctx: &Context) -> bool {
    self.allow
  }
}

struct AltGateSvc {
  allow: bool,
  code: u32,
}

impl Service for AltGateSvc {
  const NAME: &'static str = GateSvc::NAME;
  type Metadata = ();

  fn check(&self, _dependent_ctx: &Context) -> bool {
    self.allow
  }
}

#[tokio::test]
async fn service_set_updates_check_upgrades_named_slot_and_drops_replaced_arc() {
  let root = Context::new();

  // 1. Provide with check() returning false, verify replacement updates check() and drops old Arc immediately.
  let v1 = Arc::new(GateSvc { allow: false, tag: "v1" });
  let v1_weak = Arc::downgrade(&v1);
  let disp = root.provide(v1).unwrap();
  assert!(v1_weak.strong_count() > 0);
  assert!(root.get_service::<GateSvc>().is_none());

  let observed = Arc::new(Mutex::new(Vec::<&'static str>::new()));
  let observed_c = Arc::clone(&observed);
  let consumer = root
    .use_component(
      Component::new(move |ctx| {
        let svc = ctx.service::<GateSvc>()?;
        observed_c.lock().unwrap().push(svc.tag);
        Ok(EffectOutput::None)
      })
      .with_name("GateConsumer")
      .with_inject([GateSvc::NAME]),
    )
    .unwrap();

  let snap = tokio::time::timeout(Duration::from_secs(2), consumer.settle()).await.unwrap();
  assert_eq!(snap, FiberSnapshot::Pending { missing: vec![GateSvc::NAME.to_owned()] });

  // Replace with allow=true: old Arc<GateSvc> must drop immediately and consumer must activate.
  let v2 = Arc::new(GateSvc { allow: true, tag: "v2" });
  let v2_weak = Arc::downgrade(&v2);
  root.set_service(v2).unwrap();
  assert_eq!(v1_weak.strong_count(), 0, "replaced Arc<S> must be dropped immediately");
  assert_eq!(root.get_service::<GateSvc>().unwrap().tag, "v2");

  tokio::time::timeout(Duration::from_secs(2), consumer.await_active()).await.unwrap().unwrap();
  assert_eq!(*observed.lock().unwrap(), vec!["v2"]);

  // Replace with allow=false: consumer must return to Pending and v2 must drop immediately.
  root.set_service(Arc::new(GateSvc { allow: false, tag: "v3" })).unwrap();
  assert_eq!(v2_weak.strong_count(), 0, "v2 Arc<S> must be dropped immediately after second set");
  assert!(root.get_service::<GateSvc>().is_none());
  let snap2 = tokio::time::timeout(Duration::from_secs(2), consumer.settle()).await.unwrap();
  assert_eq!(snap2, FiberSnapshot::Pending { missing: vec![GateSvc::NAME.to_owned()] });

  consumer.dispose().await.unwrap();
  disp.dispose().await.unwrap();

  // 2. Upgrade a provide_named slot via ServiceRegistry::set and then replace with a different Service type sharing NAME.
  let raw_initial = Arc::new(123u32);
  let raw_weak = Arc::downgrade(&raw_initial);
  let named_disp = root.provide_named(GateSvc::NAME, raw_initial).unwrap();
  assert_eq!(*root.get_named::<u32>(GateSvc::NAME).unwrap(), 123);

  let upgraded = Arc::new(GateSvc { allow: true, tag: "upgraded" });
  let upgraded_weak = Arc::downgrade(&upgraded);
  root.set_service(upgraded).unwrap();
  assert_eq!(raw_weak.strong_count(), 0, "replaced named Arc must drop immediately");
  assert_eq!(root.get_service::<GateSvc>().unwrap().tag, "upgraded");

  // Replacing with AltGateSvc (same NAME, different TypeId) must remove the superseded GateSvc typed slot.
  let alt = Arc::new(AltGateSvc { allow: true, code: 777 });
  let alt_weak = Arc::downgrade(&alt);
  root.set_service(alt).unwrap();
  assert_eq!(upgraded_weak.strong_count(), 0, "superseded typed Arc must drop immediately");
  assert!(root.get_service::<GateSvc>().is_none(), "superseded SlotId::Typed must be removed");
  assert_eq!(root.get_service::<AltGateSvc>().unwrap().code, 777);

  // Disposing the original provide_named handle must clean up the updated SlotId::Typed(AltGateSvc).
  named_disp.dispose().await.unwrap();
  assert_eq!(alt_weak.strong_count(), 0);
  assert!(root.get_service::<AltGateSvc>().is_none());
  assert!(root.get_named::<AltGateSvc>(GateSvc::NAME).is_none());
}

// ---------------------------------------------------------------------------
// Bug 5: Fiber::update on the root fiber hanging or corrupting root state
// ---------------------------------------------------------------------------

struct RootKeepAliveSvc {
  id: u32,
}

impl Service for RootKeepAliveSvc {
  const NAME: &'static str = "root-keep-alive-svc";
  type Metadata = ();
}

#[tokio::test]
async fn root_fiber_update_completes_with_and_without_hooks_and_preserves_state() {
  let root = Context::new();
  let _svc_disp = root.provide(Arc::new(RootKeepAliveSvc { id: 9 })).unwrap();
  let effect_disposed = Arc::new(AtomicUsize::new(0));
  let effect_disposed_c = Arc::clone(&effect_disposed);
  let _eff = root
    .effect(
      move || {
        Ok(EffectOutput::sync(move || {
          effect_disposed_c.fetch_add(1, Ordering::SeqCst);
          Ok(())
        }))
      },
      Some("root-keep-alive"),
    )
    .unwrap();

  let gen_before = root.fiber().generation();
  let scope_before = root.fiber().ctx().scope();

  // 1. Update root without any FiberUpdateEvent hooks.
  tokio::time::timeout(Duration::from_secs(2), root.fiber().update(Arc::new(42u32))).await.expect("root update without hooks must not hang").unwrap();
  assert_eq!(root.fiber().state(), FiberState::Active);
  assert_eq!(*root.fiber().config().downcast::<u32>().unwrap(), 42);
  assert_eq!(root.fiber().generation(), gen_before);
  assert_eq!(root.fiber().ctx().scope(), scope_before);
  assert_eq!(root.fiber().ctx().fiber(), root.fiber());
  assert_eq!(root.get_service::<RootKeepAliveSvc>().unwrap().id, 9);
  assert_eq!(effect_disposed.load(Ordering::SeqCst), 0);

  // 2. Register FiberUpdateEvent hook on root covering in-place handling, next().await, and rejection.
  let hook_seen = Arc::new(Mutex::new(Vec::<u32>::new()));
  let hook_seen_c = Arc::clone(&hook_seen);
  let _hook = root
    .fiber()
    .on_update(move |cfg, next| {
      let seen = Arc::clone(&hook_seen_c);
      Box::pin(async move {
        let val = *cfg.downcast::<u32>().expect("u32 config");
        seen.lock().unwrap().push(val);
        if val < 100 {
          Ok(())
        } else if val == 100 {
          next().await
        } else {
          Err(cordis_core::CoreError::custom("root update rejected"))
        }
      })
    })
    .unwrap();

  // In-place hook handling.
  tokio::time::timeout(Duration::from_secs(2), root.fiber().update(Arc::new(50u32))).await.expect("root update with in-place hook must not hang").unwrap();
  assert_eq!(root.fiber().state(), FiberState::Active);
  assert_eq!(*root.fiber().config().downcast::<u32>().unwrap(), 50);
  assert_eq!(root.fiber().generation(), gen_before);
  assert_eq!(root.fiber().ctx().scope(), scope_before);
  assert_eq!(root.get_service::<RootKeepAliveSvc>().unwrap().id, 9);
  assert_eq!(effect_disposed.load(Ordering::SeqCst), 0);

  // Hook delegating to next().await.
  tokio::time::timeout(Duration::from_secs(2), root.fiber().update(Arc::new(100u32))).await.expect("root update with next() hook must not hang").unwrap();
  assert_eq!(root.fiber().state(), FiberState::Active);
  assert_eq!(*root.fiber().config().downcast::<u32>().unwrap(), 100);
  assert_eq!(root.fiber().generation(), gen_before);
  assert_eq!(root.fiber().ctx().scope(), scope_before);
  assert_eq!(root.get_service::<RootKeepAliveSvc>().unwrap().id, 9);
  assert_eq!(effect_disposed.load(Ordering::SeqCst), 0);

  // Hook rejecting update preserves previous config and Active state.
  let err = tokio::time::timeout(Duration::from_secs(2), root.fiber().update(Arc::new(200u32))).await.expect("rejected root update must not hang").unwrap_err();
  assert!(err.to_string().contains("root update rejected"), "got: {err}");
  assert_eq!(root.fiber().state(), FiberState::Active);
  assert_eq!(*root.fiber().config().downcast::<u32>().unwrap(), 100);
  assert_eq!(root.fiber().generation(), gen_before);
  assert_eq!(root.fiber().ctx().scope(), scope_before);
  assert_eq!(effect_disposed.load(Ordering::SeqCst), 0);
  assert_eq!(*hook_seen.lock().unwrap(), vec![50, 100, 200]);
}

// ---------------------------------------------------------------------------
// Bug 6: EventBus shared-name mixed typed keys & multi-topic O(1) snapshots
// ---------------------------------------------------------------------------

mod event_bus_regressions {
  use cordis_core::{Context, EventKey, EventOptions, SyncMode};
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::sync::{Arc, Mutex};

  struct SharedTopicVoid;
  impl EventKey for SharedTopicVoid {
    const NAME: &'static str = "regression/shared-typed-topic";
    type Mode = SyncMode;
    type Payload = u32;
    type Output = ();
  }

  struct SharedTopicOpt;
  impl EventKey for SharedTopicOpt {
    const NAME: &'static str = SharedTopicVoid::NAME;
    type Mode = SyncMode;
    type Payload = u32;
    type Output = Option<u32>;
  }

  struct SharedTopicStr;
  impl EventKey for SharedTopicStr {
    const NAME: &'static str = SharedTopicVoid::NAME;
    type Mode = SyncMode;
    type Payload = String;
    type Output = ();
  }

  struct TopicAlpha;
  impl EventKey for TopicAlpha {
    const NAME: &'static str = "regression/multi-topic/alpha";
    type Mode = SyncMode;
    type Payload = u32;
    type Output = ();
  }

  struct TopicBeta;
  impl EventKey for TopicBeta {
    const NAME: &'static str = "regression/multi-topic/beta";
    type Mode = SyncMode;
    type Payload = u32;
    type Output = ();
  }

  struct TopicGamma;
  impl EventKey for TopicGamma {
    const NAME: &'static str = "regression/multi-topic/gamma";
    type Mode = SyncMode;
    type Payload = u32;
    type Output = ();
  }

  #[test]
  fn shared_name_distinct_typed_keys_cache_mixed_fallback_and_recover() {
    let root = Context::new();
    let void_hits = Arc::new(Mutex::new(Vec::<u32>::new()));
    let opt_hits = Arc::new(Mutex::new(Vec::<u32>::new()));

    let vh = Arc::clone(&void_hits);
    let d_void = root
      .on::<SharedTopicVoid, _>(
        move |v| {
          vh.lock().unwrap().push(*v);
          Ok(())
        },
        EventOptions::default(),
      )
      .unwrap();

    let oh = Arc::clone(&opt_hits);
    let d_opt = root
      .on::<SharedTopicOpt, _>(
        move |v| {
          oh.lock().unwrap().push(*v);
          Ok(Some(*v * 2))
        },
        EventOptions::default(),
      )
      .unwrap();

    assert_eq!(root.listener_count_of::<SharedTopicVoid>(), 2);
    assert_eq!(root.listener_count_of::<SharedTopicOpt>(), 2);

    // Repeated emits with SharedTopicVoid hit the cached mixed fallback and deliver to both listeners.
    for i in 1..=20u32 {
      root.emit::<SharedTopicVoid>(&i).unwrap();
    }
    assert_eq!(void_hits.lock().unwrap().len(), 20);
    assert_eq!(opt_hits.lock().unwrap().len(), 20);

    // Adding a third distinct payload type reports a mismatch for that listener while still delivering to matching ones.
    let str_hits = Arc::new(AtomicUsize::new(0));
    let sh = Arc::clone(&str_hits);
    let d_str = root
      .on::<SharedTopicStr, _>(
        move |_| {
          sh.fetch_add(1, Ordering::SeqCst);
          Ok(())
        },
        EventOptions::default(),
      )
      .unwrap();

    let agg = root.emit::<SharedTopicVoid>(&99).unwrap_err();
    assert_eq!(agg.errors.len(), 1);
    assert!(agg.errors[0].contains("type mismatch"), "got: {}", agg.errors[0]);
    assert_eq!(*void_hits.lock().unwrap().last().unwrap(), 99);
    assert_eq!(*opt_hits.lock().unwrap().last().unwrap(), 99);
    assert_eq!(str_hits.load(Ordering::SeqCst), 0);

    // Emitting SharedTopicStr delivers to d_str and reports mismatches for the two u32 listeners.
    let agg_str = root.emit::<SharedTopicStr>(&"hello".to_owned()).unwrap_err();
    assert_eq!(agg_str.errors.len(), 2);
    assert_eq!(str_hits.load(Ordering::SeqCst), 1);

    // Disposing the mismatched listeners restores clean typed fast-path delivery.
    d_str.dispose_sync().unwrap();
    d_opt.dispose_sync().unwrap();
    assert_eq!(root.listener_count_of::<SharedTopicVoid>(), 1);
    root.emit::<SharedTopicVoid>(&123).unwrap();
    assert_eq!(*void_hits.lock().unwrap().last().unwrap(), 123);

    d_void.dispose_sync().unwrap();
    assert_eq!(root.listener_count_of::<SharedTopicVoid>(), 0);
    assert_eq!(root.listener_count_of::<SharedTopicOpt>(), 0);
    assert_eq!(root.listener_count_of::<SharedTopicStr>(), 0);
  }

  #[test]
  fn multi_topic_insert_remove_once_and_concurrent_mutations() {
    let root = Context::new();
    let alpha_hits = Arc::new(AtomicUsize::new(0));
    let beta_hits = Arc::new(AtomicUsize::new(0));
    let gamma_once_hits = Arc::new(AtomicUsize::new(0));

    let ah = Arc::clone(&alpha_hits);
    let d_alpha = root
      .on::<TopicAlpha, _>(
        move |_| {
          ah.fetch_add(1, Ordering::Relaxed);
          Ok(())
        },
        EventOptions::default(),
      )
      .unwrap();

    let bh = Arc::clone(&beta_hits);
    let d_beta = root
      .on::<TopicBeta, _>(
        move |_| {
          bh.fetch_add(1, Ordering::Relaxed);
          Ok(())
        },
        EventOptions::default(),
      )
      .unwrap();

    // Concurrent churn across multiple topics (insert, once, remove, last-hook removal, and emits).
    let threads: Vec<_> = (0..4)
      .map(|tid| {
        let root = root.clone();
        let gh = Arc::clone(&gamma_once_hits);
        std::thread::spawn(move || {
          for i in 0..200u32 {
            let d1 = root.on::<TopicAlpha, _>(|_| Ok(()), EventOptions::default()).unwrap();
            let gh_c = Arc::clone(&gh);
            let _d_once = root
              .once::<TopicGamma, _>(
                move |_| {
                  gh_c.fetch_add(1, Ordering::Relaxed);
                  Ok(())
                },
                EventOptions::default(),
              )
              .unwrap();
            root.emit::<TopicAlpha>(&i).unwrap();
            root.emit::<TopicBeta>(&i).unwrap();
            root.emit::<TopicGamma>(&((tid as u32) * 1000 + i)).unwrap();
            d1.dispose_sync().unwrap();
          }
        })
      })
      .collect();

    for t in threads {
      t.join().unwrap();
    }

    assert_eq!(alpha_hits.load(Ordering::Relaxed), 4 * 200);
    assert_eq!(beta_hits.load(Ordering::Relaxed), 4 * 200);
    assert_eq!(gamma_once_hits.load(Ordering::Relaxed), 4 * 200);
    assert_eq!(root.listener_count_of::<TopicAlpha>(), 1);
    assert_eq!(root.listener_count_of::<TopicBeta>(), 1);
    assert_eq!(root.listener_count_of::<TopicGamma>(), 0);

    // Removing the last hook of each topic clears counts and allows clean re-registration.
    d_alpha.dispose_sync().unwrap();
    d_beta.dispose_sync().unwrap();
    assert!(!root.has_hooks_of::<TopicAlpha>());
    assert!(!root.has_hooks_of::<TopicBeta>());
    assert!(!root.has_hooks_of::<TopicGamma>());

    let re_hit = Arc::new(AtomicUsize::new(0));
    let rh = Arc::clone(&re_hit);
    let d_re = root
      .once::<TopicGamma, _>(
        move |v| {
          rh.fetch_add(*v as usize, Ordering::SeqCst);
          Ok(())
        },
        EventOptions::default(),
      )
      .unwrap();
    root.emit::<TopicGamma>(&7).unwrap();
    root.emit::<TopicGamma>(&7).unwrap();
    assert_eq!(re_hit.load(Ordering::SeqCst), 7);
    assert!(!root.has_hooks_of::<TopicGamma>());
    d_re.dispose_sync().unwrap();
  }
}
