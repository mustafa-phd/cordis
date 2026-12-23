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
