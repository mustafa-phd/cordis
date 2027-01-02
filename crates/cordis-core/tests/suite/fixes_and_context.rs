use cordis_core::{
  Component, Context, CoreError, Disposable, EffectOutput, EventKey, EventOptions, EventTraceSession, Fiber, Inject, InternalFiberEvent, InternalReplaceEvent, InternalServiceEvent,
  InternalStatusEvent, RootHandle, Scoped, Service, SyncMode,
};
use std::sync::{
  Arc, Mutex,
  atomic::{AtomicUsize, Ordering},
};

struct TestSvc(u64);
impl Service for TestSvc {
  const NAME: &'static str = "fc/test-svc";
  type Metadata = ();
}

struct AltSvc(u64);
impl Service for AltSvc {
  const NAME: &'static str = "fc/alt-svc";
  type Metadata = ();
}

struct PlainEv;
impl EventKey for PlainEv {
  const NAME: &'static str = "fc/plain-ev";
  type Mode = SyncMode;
  type Payload = u64;
  type Output = ();
}

struct OtherEv;
impl EventKey for OtherEv {
  const NAME: &'static str = "fc/other-ev";
  type Mode = SyncMode;
  type Payload = u64;
  type Output = ();
}

struct CustomInternalEv;
impl EventKey for CustomInternalEv {
  const NAME: &'static str = "internal/fc-custom";
  type Mode = SyncMode;
  type Payload = u64;
  type Output = ();
}

struct BailEv;
impl EventKey for BailEv {
  const NAME: &'static str = "fc/bail-ev";
  type Mode = SyncMode;
  type Payload = u64;
  type Output = Option<String>;
}

struct InternalBailEv;
impl EventKey for InternalBailEv {
  const NAME: &'static str = "internal/fc-bail";
  type Mode = SyncMode;
  type Payload = u64;
  type Output = Option<u64>;
}

fn assert_send_sync<T: Send + Sync>() {}

#[tokio::test]
async fn send_sync_auto_traits_and_nested_async_future() {
  assert_send_sync::<Context>();
  assert_send_sync::<RootHandle>();
  assert_send_sync::<Fiber>();
  assert_send_sync::<Disposable>();
  assert_send_sync::<Scoped<TestSvc>>();
  assert_send_sync::<EventTraceSession>();

  let root = RootHandle::new();
  let ctx = root.context().clone();
  let disp = ctx.provide(Arc::new(TestSvc(42))).unwrap();
  let fiber = ctx.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name("send-sync-fiber")).unwrap();

  let handle = tokio::spawn(async move {
    fiber.await_active().await.unwrap();
    let svc = ctx.service::<TestSvc>().unwrap();
    assert_eq!(svc.0, 42);
    let inner = tokio::spawn(async move {
      disp.dispose().await.unwrap();
      fiber.dispose().await.unwrap();
    });
    inner.await.unwrap();
  });
  handle.await.unwrap();
}

#[tokio::test]
async fn internal_event_counters_fast_path_and_toggle() {
  let root = Context::new();
  // Register non-internal listeners so live_hooks > 0 while internal_counts are all 0.
  let plain_hits = Arc::new(AtomicUsize::new(0));
  let ph = Arc::clone(&plain_hits);
  let _d_plain = root
    .on_default::<PlainEv, _>(move |_| {
      ph.fetch_add(1, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();

  // Mount, replace, provide service, and dispose with zero internal listeners.
  let f0 = root.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name("no-int-0")).unwrap();
  f0.await_active().await.unwrap();
  f0.dispose().await.unwrap();
  let d_svc0 = root.provide(Arc::new(TestSvc(1))).unwrap();
  d_svc0.dispose().await.unwrap();

  // Now attach listeners to all 4 reserved internal events + custom internal/* event.
  let fiber_hits = Arc::new(AtomicUsize::new(0));
  let status_hits = Arc::new(AtomicUsize::new(0));
  let replace_hits = Arc::new(AtomicUsize::new(0));
  let service_hits = Arc::new(AtomicUsize::new(0));
  let custom_hits = Arc::new(AtomicUsize::new(0));

  let (fh, sh, rh, svh, ch) = (Arc::clone(&fiber_hits), Arc::clone(&status_hits), Arc::clone(&replace_hits), Arc::clone(&service_hits), Arc::clone(&custom_hits));
  let d_fiber = root
    .on_default::<InternalFiberEvent, _>(move |_| {
      fh.fetch_add(1, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();
  let d_status = root
    .on_default::<InternalStatusEvent, _>(move |_| {
      sh.fetch_add(1, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();
  let d_replace = root
    .on_default::<InternalReplaceEvent, _>(move |_| {
      rh.fetch_add(1, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();
  let d_service = root
    .on_default::<InternalServiceEvent, _>(move |_| {
      svh.fetch_add(1, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();
  let d_custom = root
    .on_default::<CustomInternalEv, _>(move |_| {
      ch.fetch_add(1, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();

  let f1 = root.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name("int-1")).unwrap();
  f1.await_active().await.unwrap();
  let d_svc1 = root.provide(Arc::new(TestSvc(2))).unwrap();
  root.emit::<CustomInternalEv>(&99).unwrap();
  f1.dispose().await.unwrap();
  d_svc1.dispose().await.unwrap();

  assert!(fiber_hits.load(Ordering::Relaxed) >= 2);
  assert!(status_hits.load(Ordering::Relaxed) >= 2);
  assert!(service_hits.load(Ordering::Relaxed) >= 2);
  assert_eq!(custom_hits.load(Ordering::Relaxed), 1);

  // Dispose internal listeners and verify counts drop back to 0 (no further hits).
  d_fiber.dispose_sync().unwrap();
  d_status.dispose_sync().unwrap();
  d_replace.dispose_sync().unwrap();
  d_service.dispose_sync().unwrap();
  d_custom.dispose_sync().unwrap();

  let (f_before, s_before, sv_before, c_before) = (fiber_hits.load(Ordering::Relaxed), status_hits.load(Ordering::Relaxed), service_hits.load(Ordering::Relaxed), custom_hits.load(Ordering::Relaxed));
  let f2 = root.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name("int-2")).unwrap();
  f2.await_active().await.unwrap();
  f2.dispose().await.unwrap();
  let d_svc2 = root.provide(Arc::new(TestSvc(3))).unwrap();
  d_svc2.dispose().await.unwrap();
  root.emit::<CustomInternalEv>(&100).unwrap();

  assert_eq!(fiber_hits.load(Ordering::Relaxed), f_before);
  assert_eq!(status_hits.load(Ordering::Relaxed), s_before);
  assert_eq!(service_hits.load(Ordering::Relaxed), sv_before);
  assert_eq!(custom_hits.load(Ordering::Relaxed), c_before);
  assert_eq!(replace_hits.load(Ordering::Relaxed), 0);
}

#[test]
fn lazy_load_topic_snap_handles_unrelated_queries_and_dirty_topics() {
  let root = Context::new();
  let hits_plain = Arc::new(AtomicUsize::new(0));
  let hp = Arc::clone(&hits_plain);
  // Insert PlainEv (dirty/pending) without emitting it yet.
  let _d1 = root
    .on_default::<PlainEv, _>(move |v| {
      hp.fetch_add(*v as usize, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();

  // Query/emit an unrelated topic that has no listeners.
  assert!(!root.has_hooks_of::<OtherEv>());
  root.emit::<OtherEv>(&1).unwrap();

  // PlainEv must still deliver cleanly when actually emitted later.
  root.emit::<PlainEv>(&7).unwrap();
  assert_eq!(hits_plain.load(Ordering::Relaxed), 7);

  // Add second topic and query an absent topic before emitting the second topic.
  let hits_other = Arc::new(AtomicUsize::new(0));
  let ho = Arc::clone(&hits_other);
  let _d2 = root
    .on_default::<OtherEv, _>(move |v| {
      ho.fetch_add(*v as usize, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();
  assert!(!root.has_hooks("fc/nonexistent-topic"));
  root.emit::<OtherEv>(&5).unwrap();
  assert_eq!(hits_other.load(Ordering::Relaxed), 5);
}

#[tokio::test]
async fn typed_service_override_flag_and_scoped_seed_tls_safety() {
  let root = Context::new();
  let _d_base = root.provide(Arc::new(TestSvc(10))).unwrap();
  let _d_alt = root.provide(Arc::new(AltSvc(100))).unwrap();

  // Prime TLS on root and child fiber.
  assert_eq!(root.service::<TestSvc>().unwrap().0, 10);
  assert_eq!(root.service::<TestSvc>().unwrap().0, 10);
  assert_eq!(root.service::<AltSvc>().unwrap().0, 100);

  let child_f = root.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name("ov-child").with_inject(Inject::from([TestSvc::NAME]))).unwrap();
  child_f.await_active().await.unwrap();
  let child_ctx = root.fiber_context(&child_f).unwrap();
  assert_eq!(child_ctx.service::<TestSvc>().unwrap().0, 10);
  assert_eq!(child_ctx.service::<TestSvc>().unwrap().0, 10);

  // Add first override: bit 63 set, TLS invalidated.
  let ov1 = root.override_service(Arc::new(TestSvc(20))).unwrap();
  assert_eq!(root.service::<TestSvc>().unwrap().0, 20);
  assert_eq!(child_ctx.service::<TestSvc>().unwrap().0, 20);

  // Add nested override on child fiber.
  let ov2 = child_ctx.override_service(Arc::new(TestSvc(30))).unwrap();
  assert_eq!(root.service::<TestSvc>().unwrap().0, 20);
  assert_eq!(child_ctx.service::<TestSvc>().unwrap().0, 30);

  // Dispose child override; root override still active (bit 63 remains set).
  ov2.dispose().await.unwrap();
  assert_eq!(child_ctx.service::<TestSvc>().unwrap().0, 20);
  assert_eq!(root.service::<TestSvc>().unwrap().0, 20);

  // Dispose root override; bit 63 clears and base service resolves again.
  ov1.dispose().await.unwrap();
  assert_eq!(root.service::<TestSvc>().unwrap().0, 10);
  assert_eq!(child_ctx.service::<TestSvc>().unwrap().0, 10);
  assert_eq!(child_ctx.service::<TestSvc>().unwrap().0, 10);

  // Scoped seeds must never be bypassed by TLS cache (including across repeated scope creation).
  for i in 1..=8u64 {
    let scoped = child_ctx.with_child_scope();
    // Before seeding, resolves parent service (must not populate TLS for scoped ctx).
    assert_eq!(scoped.service::<TestSvc>().unwrap().0, 10);
    scoped.seed_scoped(Arc::new(TestSvc(1000 + i))).unwrap();
    assert_eq!(scoped.service::<TestSvc>().unwrap().0, 1000 + i);
    scoped.dispose_scope().await.unwrap();
  }
  assert_eq!(child_ctx.service::<TestSvc>().unwrap().0, 10);
}

#[tokio::test]
async fn meta_event_listener_errors_route_to_error_event_with_recursion_guard() {
  let root = Context::new();
  let captured = Arc::new(Mutex::new(Vec::<String>::new()));
  let cap = Arc::clone(&captured);
  let _d_err = root
    .on_error(move |rep| {
      cap.lock().unwrap().push(rep.error.to_string());
      Ok(())
    })
    .unwrap();

  // Failing NewListenerEvent handler routes to ErrorEvent.
  let d_new = root.on_new_listener(|_| Err(CoreError::custom("new-listener-boom"))).unwrap();
  let d_plain = root.on_default::<PlainEv, _>(|_| Ok(())).unwrap();
  {
    let errs = captured.lock().unwrap();
    assert_eq!(errs.len(), 1);
    assert!(errs[0].contains("new-listener-boom"), "unexpected error: {}", errs[0]);
  }
  d_new.dispose_sync().unwrap();

  // Failing RemoveListenerEvent handler routes to ErrorEvent on dispose_sync.
  let d_rem = root.on_remove_listener(|_| Err(CoreError::custom("remove-listener-boom"))).unwrap();
  d_plain.dispose_sync().unwrap();
  {
    let errs = captured.lock().unwrap();
    assert_eq!(errs.len(), 2);
    assert!(errs[1].contains("remove-listener-boom"), "unexpected error: {}", errs[1]);
  }

  // Once listener auto-removal routes RemoveListenerEvent failure to ErrorEvent.
  let _d_once = root.once::<PlainEv, _>(|_| Ok(()), EventOptions::default()).unwrap();
  root.emit::<PlainEv>(&1).unwrap();
  {
    let errs = captured.lock().unwrap();
    assert_eq!(errs.len(), 3);
    assert!(errs[2].contains("remove-listener-boom"), "unexpected error: {}", errs[2]);
  }

  // remove_all_listeners routes RemoveListenerEvent failure to ErrorEvent.
  let _d_other = root.on_default::<OtherEv, _>(|_| Ok(())).unwrap();
  assert_eq!(root.remove_all_listeners_of::<OtherEv>(), 1);
  {
    let errs = captured.lock().unwrap();
    assert_eq!(errs.len(), 4);
    assert!(errs[3].contains("remove-listener-boom"), "unexpected error: {}", errs[3]);
  }
  d_rem.dispose_sync().unwrap();

  // Recursion guard: on_error registers a listener while NewListenerEvent always fails -> no infinite loop.
  let rec_root = Context::new();
  let error_calls = Arc::new(AtomicUsize::new(0));
  let ec = Arc::clone(&error_calls);
  let rec_ctx = rec_root.clone();
  let _d_rec_err = rec_root
    .on_error(move |_| {
      ec.fetch_add(1, Ordering::Relaxed);
      // Re-entrantly register another listener inside on_error; its NewListenerEvent will also fail.
      let _ = rec_ctx.on_default::<OtherEv, _>(|_| Ok(()));
      Err(CoreError::custom("on-error-also-failed"))
    })
    .unwrap();
  let _d_rec_new = rec_root.on_new_listener(|_| Err(CoreError::custom("recursive-new-boom"))).unwrap();
  let _d_trigger = rec_root.on_default::<PlainEv, _>(|_| Ok(())).unwrap();
  assert_eq!(error_calls.load(Ordering::Relaxed), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ambient_context_async_and_sync_propagation() {
  assert!(Context::try_current().is_none());
  assert!(Context::current().is_err());

  let root = Context::new();
  let _d = root.provide(Arc::new(TestSvc(77))).unwrap();
  let child = root.extend_with("req_id", 123u64);

  // Async propagation across await points and nested scopes.
  let out = root
    .run_in_scope(async {
      assert!(Context::current().unwrap().ptr_eq(&root));
      tokio::task::yield_now().await;
      assert_eq!(Context::current().unwrap().service::<TestSvc>().unwrap().0, 77);

      let inner = child
        .run_in_scope(async {
          tokio::task::yield_now().await;
          let cur = Context::current().unwrap();
          assert!(cur.ptr_eq(&child));
          *cur.meta::<u64>("req_id").unwrap()
        })
        .await;
      assert_eq!(inner, 123);
      // Outer restored after inner scope ends.
      assert!(Context::current().unwrap().ptr_eq(&root));

      // Sync scope nested inside async scope overrides and restores cleanly.
      let sync_val = child.with_scope(|| {
        assert!(Context::current().unwrap().ptr_eq(&child));
        *Context::current().unwrap().meta::<u64>("req_id").unwrap()
      });
      assert_eq!(sync_val, 123);
      assert!(Context::current().unwrap().ptr_eq(&root));
      inner
    })
    .await;
  assert_eq!(out, 123);
  assert!(Context::try_current().is_none());

  // Spawned task with run_in_scope propagates without borrowing &Context.
  let spawned = tokio::spawn(child.run_in_scope(async {
    tokio::task::yield_now().await;
    *Context::current().unwrap().meta::<u64>("req_id").unwrap()
  }));
  assert_eq!(spawned.await.unwrap(), 123);

  // RAII enter_scope guard restores on drop.
  {
    let _g1 = root.enter_scope();
    assert!(Context::current().unwrap().ptr_eq(&root));
    {
      let _g2 = child.enter_scope();
      assert!(Context::current().unwrap().ptr_eq(&child));
    }
    assert!(Context::current().unwrap().ptr_eq(&root));
  }
  assert!(Context::try_current().is_none());
}

#[test]
fn bail_with_lazy_payload_and_internal_guard() {
  let root = Context::new();
  let calls = Arc::new(AtomicUsize::new(0));

  // No listeners -> make_payload is NOT invoked.
  let c = Arc::clone(&calls);
  let res = root
    .bail_with::<BailEv, String>(|| {
      c.fetch_add(1, Ordering::Relaxed);
      10
    })
    .unwrap();
  assert_eq!(res, None);
  assert_eq!(calls.load(Ordering::Relaxed), 0);

  // Register a listener that returns None, and a second that returns Some.
  let second_ran = Arc::new(AtomicUsize::new(0));
  let third_ran = Arc::new(AtomicUsize::new(0));
  let _d1 = root.on_default::<BailEv, _>(|_| Ok(None)).unwrap();
  let s2 = Arc::clone(&second_ran);
  let _d2 = root
    .on_default::<BailEv, _>(move |v| {
      s2.fetch_add(1, Ordering::Relaxed);
      Ok(Some(format!("handled-{v}")))
    })
    .unwrap();
  let s3 = Arc::clone(&third_ran);
  let _d3 = root
    .on_default::<BailEv, _>(move |_| {
      s3.fetch_add(1, Ordering::Relaxed);
      Ok(Some("unreachable".to_owned()))
    })
    .unwrap();

  let c2 = Arc::clone(&calls);
  let res = root
    .bail_with::<BailEv, String>(|| {
      c2.fetch_add(1, Ordering::Relaxed);
      42
    })
    .unwrap();
  assert_eq!(res.as_deref(), Some("handled-42"));
  assert_eq!(calls.load(Ordering::Relaxed), 1);
  assert_eq!(second_ran.load(Ordering::Relaxed), 1);
  assert_eq!(third_ran.load(Ordering::Relaxed), 0);

  // Non-root context attempting internal event bail_with must fail check_can_emit before calling make_payload.
  let non_root = root.with_child_scope();
  let internal_calls = Arc::new(AtomicUsize::new(0));
  let ic = Arc::clone(&internal_calls);
  let err = non_root
    .bail_with::<InternalBailEv, u64>(|| {
      ic.fetch_add(1, Ordering::Relaxed);
      1
    })
    .unwrap_err();
  assert!(err.to_string().contains("requires a root context"));
  assert_eq!(internal_calls.load(Ordering::Relaxed), 0);
}
