use std::sync::{
  Arc, Barrier, Mutex,
  atomic::{AtomicBool, AtomicUsize, Ordering},
};

use cordis_core::{AsyncCascadeMode, Component, Context, CoreError, EffectOutput, EventOptions, FiberSnapshot, FiberState, MutSyncMode, RealmId, Service};

cordis_core::event_key!(RegSyncEv => "reg/sync", u64);
cordis_core::event_key!(RegMutEv => "reg/mut", MutSyncMode, u64);
cordis_core::event_key!(RegCascadeEv => "reg/cascade", AsyncCascadeMode, u64, u64);
cordis_core::event_key!(RegWildA => "wreg/a", u64);
cordis_core::event_key!(RegWildB => "wreg/b", u64);

struct RegSvc {
  val: u64,
  dropped: Option<Arc<AtomicUsize>>,
}
impl Drop for RegSvc {
  fn drop(&mut self) {
    if let Some(d) = &self.dropped {
      d.fetch_add(1, Ordering::SeqCst);
    }
  }
}
cordis_core::impl_service!(RegSvc => "reg-svc");

struct ScopedTrackerSvc;
cordis_core::impl_service!(ScopedTrackerSvc => "reg-scoped-tracker");

struct AliasTargetSvc(u64);
cordis_core::impl_service!(AliasTargetSvc => "reg-alias-target");

#[tokio::test]
async fn derived_root_disposes_resources_on_root_dispose() {
  let root = Context::new();
  let dispose_hits = Arc::new(AtomicUsize::new(0));
  let listener_hits = Arc::new(AtomicUsize::new(0));

  let d_scope = root.with_child_scope();
  let d_iso = root.isolate::<RegSvc>(Some(RealmId::new()));
  let d_named = root.isolate_named("custom-iso", Some(RealmId::new()));
  let d_batch = root.isolate_named_batch([("batch-a", Some(RealmId::new()))]);

  let dh_scoped = Arc::clone(&dispose_hits);
  let _scoped_prov = root
    .provide_scoped::<ScopedTrackerSvc, _>(move |exec_ctx| {
      let dh = Arc::clone(&dh_scoped);
      exec_ctx.on_dispose(move || {
        dh.fetch_add(1, Ordering::SeqCst);
        Ok(())
      })?;
      Ok(Arc::new(ScopedTrackerSvc))
    })
    .unwrap();
  let _ = d_scope.service::<ScopedTrackerSvc>().unwrap();

  for ctx in [&d_scope, &d_iso, &d_named, &d_batch] {
    let dh = Arc::clone(&dispose_hits);
    ctx
      .on_dispose(move || {
        dh.fetch_add(1, Ordering::SeqCst);
        Ok(())
      })
      .unwrap();
    let lh = Arc::clone(&listener_hits);
    ctx
      .on_default::<RegSyncEv, _>(move |_| {
        lh.fetch_add(1, Ordering::SeqCst);
        Ok(())
      })
      .unwrap();
  }

  let svc_dropped = Arc::new(AtomicUsize::new(0));
  d_iso.provide(Arc::new(RegSvc { val: 42, dropped: Some(Arc::clone(&svc_dropped)) })).unwrap();
  assert_eq!(d_iso.service::<RegSvc>().unwrap().val, 42);

  let child_disposed = Arc::new(AtomicBool::new(false));
  let cd = Arc::clone(&child_disposed);
  let child_fiber = d_named
    .use_component(Component::new(move |_| {
      let cd = Arc::clone(&cd);
      Ok(EffectOutput::sync(move || {
        cd.store(true, Ordering::SeqCst);
        Ok(())
      }))
    }))
    .unwrap();
  child_fiber.await_active().await.unwrap();

  let task_fut = d_batch.fiber().task(async { 7usize }).unwrap();
  assert_eq!(task_fut.await, 7);

  root.emit::<RegSyncEv>(&1).unwrap();
  assert_eq!(listener_hits.load(Ordering::SeqCst), 3);
  d_scope.emit::<RegSyncEv>(&1).unwrap();
  assert_eq!(listener_hits.load(Ordering::SeqCst), 7);

  root.fiber().dispose().await.unwrap();

  assert_eq!(dispose_hits.load(Ordering::SeqCst), 5, "all 4 derived roots + scoped_exec_ctx must run on_dispose");
  assert!(child_disposed.load(Ordering::SeqCst), "child component on derived root must be disposed");
  assert_eq!(svc_dropped.load(Ordering::SeqCst), 1, "service provided on derived root must be dropped");
  assert!(matches!(d_iso.service::<RegSvc>(), Err(CoreError::NotProvided(_) | CoreError::InactiveContext(_))));

  for ctx in [&d_scope, &d_iso, &d_named, &d_batch] {
    assert!(ctx.fiber().is_disposed());
    assert_eq!(ctx.fiber().state(), FiberState::Disposed);
  }
  assert!(child_fiber.is_disposed());

  listener_hits.store(0, Ordering::SeqCst);
  root.emit::<RegSyncEv>(&2).unwrap();
  d_scope.emit::<RegSyncEv>(&2).unwrap();
  assert_eq!(listener_hits.load(Ordering::SeqCst), 0, "all derived listeners must be removed on root dispose");
}

#[tokio::test]
async fn unattached_derived_root_expires_on_root_dispose_and_rejects_registrations() {
  let root = Context::new();
  let unused_scope = root.with_child_scope();
  let unused_iso = root.isolate::<RegSvc>(Some(RealmId::new()));

  assert!(!unused_scope.fiber().is_disposed());
  assert_eq!(unused_scope.fiber().state(), FiberState::Active);

  root.fiber().dispose().await.unwrap();

  for ctx in [&unused_scope, &unused_iso] {
    assert!(ctx.fiber().is_disposed());
    assert_eq!(ctx.fiber().state(), FiberState::Disposed);
    assert_eq!(ctx.fiber().snapshot(), FiberSnapshot::Disposed);
    assert!(matches!(ctx.on_dispose(|| Ok(())), Err(CoreError::Disposed)));
    assert!(matches!(ctx.on_default::<RegSyncEv, _>(|_| Ok(())), Err(CoreError::Disposed)));
    assert!(matches!(ctx.effect(|| Ok(EffectOutput::None), Some("e")), Err(CoreError::Disposed)));
    assert!(matches!(ctx.provide(Arc::new(RegSvc { val: 1, dropped: None })), Err(CoreError::Disposed)));
    assert!(matches!(ctx.fiber().task(async {}), Err(CoreError::Disposed)));
    assert!(ctx.fiber().signal().is_aborted());
  }

  // New derived contexts created after root restart work normally.
  let fresh = root.with_child_scope();
  assert!(!fresh.fiber().is_disposed());
  let ran = Arc::new(AtomicBool::new(false));
  let r = Arc::clone(&ran);
  fresh
    .on_dispose(move || {
      r.store(true, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  root.fiber().dispose().await.unwrap();
  assert!(ran.load(Ordering::SeqCst));
}

#[tokio::test]
async fn unattached_derived_root_lifecycle_methods_reject_after_root_dispose_and_restart() {
  // 1. After root.fiber().dispose().await: each lifecycle method must reject a fresh
  //    unattached derived root (both with_child_scope and isolate) with CoreError::Disposed.
  {
    let root = Context::new();
    let scope_await = root.with_child_scope();
    let scope_restart = root.with_child_scope();
    let scope_update = root.with_child_scope();
    let iso_await = root.isolate::<RegSvc>(Some(RealmId::new()));
    let iso_restart = root.isolate::<RegSvc>(Some(RealmId::new()));
    let iso_update = root.isolate::<RegSvc>(Some(RealmId::new()));

    root.fiber().dispose().await.unwrap();

    for ctx in [&scope_await, &iso_await] {
      assert!(matches!(ctx.fiber().await_active().await, Err(CoreError::Disposed)));
      assert!(ctx.fiber().is_disposed());
      assert_eq!(ctx.fiber().state(), FiberState::Disposed);
    }
    for ctx in [&scope_restart, &iso_restart] {
      assert!(matches!(ctx.fiber().restart(), Err(CoreError::Disposed)));
      assert!(ctx.fiber().is_disposed());
      assert_eq!(ctx.fiber().state(), FiberState::Disposed);
    }
    for ctx in [&scope_update, &iso_update] {
      assert!(matches!(ctx.fiber().update(Arc::new(42u32)).await, Err(CoreError::Disposed)));
      assert!(ctx.fiber().is_disposed());
      assert_eq!(ctx.fiber().state(), FiberState::Disposed);
    }
  }

  // 2. After root.fiber().restart() + settle: each lifecycle method must reject a fresh
  //    unattached derived root (both with_child_scope and isolate) with CoreError::Disposed.
  {
    let root = Context::new();
    let scope_await = root.with_child_scope();
    let scope_restart = root.with_child_scope();
    let scope_update = root.with_child_scope();
    let iso_await = root.isolate::<RegSvc>(Some(RealmId::new()));
    let iso_restart = root.isolate::<RegSvc>(Some(RealmId::new()));
    let iso_update = root.isolate::<RegSvc>(Some(RealmId::new()));

    root.fiber().restart().unwrap();
    root.fiber().settle().await;

    for ctx in [&scope_await, &iso_await] {
      assert!(matches!(ctx.fiber().await_active().await, Err(CoreError::Disposed)));
      assert!(ctx.fiber().is_disposed());
      assert_eq!(ctx.fiber().state(), FiberState::Disposed);
    }
    for ctx in [&scope_restart, &iso_restart] {
      assert!(matches!(ctx.fiber().restart(), Err(CoreError::Disposed)));
      assert!(ctx.fiber().is_disposed());
      assert_eq!(ctx.fiber().state(), FiberState::Disposed);
    }
    for ctx in [&scope_update, &iso_update] {
      assert!(matches!(ctx.fiber().update(Arc::new(99u32)).await, Err(CoreError::Disposed)));
      assert!(ctx.fiber().is_disposed());
      assert_eq!(ctx.fiber().state(), FiberState::Disposed);
    }
  }

  // 3. Live unattached derived roots succeed on await_active, restart, and update,
  //    and subsequently dispose cleanly when root disposes.
  {
    let root = Context::new();
    let live_scope = root.with_child_scope();
    let live_iso = root.isolate::<RegSvc>(Some(RealmId::new()));

    for ctx in [&live_scope, &live_iso] {
      ctx.fiber().await_active().await.unwrap();
      ctx.fiber().restart().unwrap();
      ctx.fiber().await_active().await.unwrap();
      ctx.fiber().update(Arc::new(123u32)).await.unwrap();
      assert_eq!(ctx.fiber().config().downcast_ref::<u32>(), Some(&123u32));
      assert!(!ctx.fiber().is_disposed());
      assert_eq!(ctx.fiber().state(), FiberState::Active);
    }

    root.fiber().dispose().await.unwrap();

    for ctx in [&live_scope, &live_iso] {
      assert!(ctx.fiber().is_disposed());
      assert_eq!(ctx.fiber().state(), FiberState::Disposed);
      assert!(matches!(ctx.fiber().await_active().await, Err(CoreError::Disposed)));
      assert!(matches!(ctx.fiber().restart(), Err(CoreError::Disposed)));
      assert!(matches!(ctx.fiber().update(Arc::new(456u32)).await, Err(CoreError::Disposed)));
    }
  }
}

#[tokio::test]
async fn unused_derived_root_contexts_do_not_leak_and_explicit_dispose_is_isolated() {
  let root = Context::new();
  for i in 0..2_000u32 {
    let _ephemeral_scope = root.with_child_scope();
    let _ephemeral_iso = root.isolate_named(format!("ephemeral-{i}"), Some(RealmId::new()));
  }

  let sib_a = root.with_child_scope();
  let sib_b = root.with_child_scope();
  let a_disposed = Arc::new(AtomicBool::new(false));
  let b_disposed = Arc::new(AtomicBool::new(false));
  let (ad, bd) = (Arc::clone(&a_disposed), Arc::clone(&b_disposed));
  sib_a
    .on_dispose(move || {
      ad.store(true, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  sib_b
    .on_dispose(move || {
      bd.store(true, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();

  sib_a.fiber().dispose().await.unwrap();
  assert!(a_disposed.load(Ordering::SeqCst));
  assert!(sib_a.fiber().is_disposed());
  assert!(!b_disposed.load(Ordering::SeqCst));
  assert!(!sib_b.fiber().is_disposed());
  assert!(!root.fiber().is_disposed());

  root.fiber().dispose().await.unwrap();
  assert!(b_disposed.load(Ordering::SeqCst));
  assert!(sib_b.fiber().is_disposed());
}

#[test]
fn sync_and_mut_sync_two_listener_and_50_listener_fast_paths() {
  // 1-listener emit_mut propagation stop
  {
    let root = Context::new();
    let _d = root
      .on_mut_default::<RegMutEv, _>(|p, c| {
        *p += 10;
        c.stop_propagation();
        Ok(())
      })
      .unwrap();
    let mut val = 5;
    assert!(root.emit_mut::<RegMutEv>(&mut val).unwrap());
    assert_eq!(val, 15);
  }

  // 2-listener emit_mut propagation stop on first skips second
  {
    let root = Context::new();
    let second_ran = Arc::new(AtomicBool::new(false));
    let sr = Arc::clone(&second_ran);
    let _d1 = root
      .on_mut::<RegMutEv, _>(
        |p, c| {
          *p += 1;
          c.stop_propagation();
          Ok(())
        },
        EventOptions::priority(1),
      )
      .unwrap();
    let _d2 = root
      .on_mut::<RegMutEv, _>(
        move |p, _| {
          sr.store(true, Ordering::SeqCst);
          *p += 100;
          Ok(())
        },
        EventOptions::priority(2),
      )
      .unwrap();
    let mut val = 0;
    assert!(root.emit_mut::<RegMutEv>(&mut val).unwrap());
    assert_eq!(val, 1);
    assert!(!second_ran.load(Ordering::SeqCst));
  }

  // 2-listener sync emit: mid-dispatch disposal of listener 2 by listener 1
  {
    let root = Context::new();
    let d2_slot: Arc<Mutex<Option<cordis_core::Disposable>>> = Arc::new(Mutex::new(None));
    let d2_cl = Arc::clone(&d2_slot);
    let hits = Arc::new(AtomicUsize::new(0));
    let h1 = Arc::clone(&hits);
    let h2 = Arc::clone(&hits);
    let _d1 = root
      .on::<RegSyncEv, _>(
        move |_| {
          h1.fetch_add(1, Ordering::SeqCst);
          if let Some(d) = d2_cl.lock().unwrap().take() {
            d.dispose_sync().unwrap();
          }
          Ok(())
        },
        EventOptions::priority(1),
      )
      .unwrap();
    let d2 = root
      .on::<RegSyncEv, _>(
        move |_| {
          h2.fetch_add(10, Ordering::SeqCst);
          Ok(())
        },
        EventOptions::priority(2),
      )
      .unwrap();
    *d2_slot.lock().unwrap() = Some(d2);
    root.emit::<RegSyncEv>(&1).unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 1, "disposed 2nd listener must not run");
  }

  // 2-listener sync emit: panic in listener 1 still runs listener 2 and aggregates errors
  {
    let root = Context::new();
    let h2 = Arc::new(AtomicUsize::new(0));
    let h2_cl = Arc::clone(&h2);
    let _d1 = root.on::<RegSyncEv, _>(|_| panic!("boom-first"), EventOptions::priority(1)).unwrap();
    let _d2 = root
      .on::<RegSyncEv, _>(
        move |_| {
          h2_cl.fetch_add(1, Ordering::SeqCst);
          Err(CoreError::custom("err-second"))
        },
        EventOptions::priority(2),
      )
      .unwrap();
    let err = root.emit::<RegSyncEv>(&1).unwrap_err();
    assert_eq!(h2.load(Ordering::SeqCst), 1);
    assert_eq!(err.errors.len(), 2);
    assert!(err.errors[0].contains("boom-first"));
    assert!(err.errors[1].contains("err-second"));
  }

  // 50-listener sync emit: mid-dispatch disposal + panic recovery + AggregateError
  {
    let root = Context::new();
    let hits = Arc::new(AtomicUsize::new(0));
    let victim_slot: Arc<Mutex<Option<cordis_core::Disposable>>> = Arc::new(Mutex::new(None));
    let mut handles = Vec::new();
    for i in 0..50usize {
      let h = Arc::clone(&hits);
      let vs = Arc::clone(&victim_slot);
      let d = root
        .on::<RegSyncEv, _>(
          move |_| {
            h.fetch_add(1, Ordering::SeqCst);
            if i == 10
              && let Some(v) = vs.lock().unwrap().take()
            {
              v.dispose_sync().unwrap();
            }
            assert!(i != 25, "panic-25");
            Ok(())
          },
          EventOptions::priority(i as i32),
        )
        .unwrap();
      if i == 40 {
        *victim_slot.lock().unwrap() = Some(d);
      } else {
        handles.push(d);
      }
    }
    let err = root.emit::<RegSyncEv>(&7).unwrap_err();
    assert_eq!(hits.load(Ordering::SeqCst), 49, "victim #40 skipped, all other 49 ran");
    assert_eq!(err.errors.len(), 1);
    assert!(err.errors[0].contains("panic-25"));
  }
}

#[tokio::test]
async fn sharded_service_lookup_8t_concurrent_immediate_drop_and_send_sync() {
  let root = Context::new();
  let dropped_v1 = Arc::new(AtomicUsize::new(0));
  let dropped_v2 = Arc::new(AtomicUsize::new(0));
  let disp = root.provide(Arc::new(RegSvc { val: 100, dropped: Some(Arc::clone(&dropped_v1)) })).unwrap();

  let mut leaf = root.clone();
  for depth in 0..8 {
    let mut comp = Component::new(|_| Ok(EffectOutput::None)).with_name(format!("ShardedDepth{depth}"));
    if depth == 7 {
      comp = comp.with_inject([RegSvc::NAME]);
    }
    let f = leaf.use_component(comp).unwrap();
    f.await_active().await.unwrap();
    leaf = root.fiber_context(&f).unwrap();
  }

  let barrier = Arc::new(Barrier::new(8));
  let mut threads = Vec::new();
  for _ in 0..8 {
    let (r, l, b) = (root.clone(), leaf.clone(), Arc::clone(&barrier));
    threads.push(std::thread::spawn(move || {
      b.wait();
      for _ in 0..5_000 {
        assert_eq!(r.service::<RegSvc>().unwrap().val, 100);
        assert_eq!(l.service::<RegSvc>().unwrap().val, 100);
      }
    }));
  }
  for t in threads {
    t.join().unwrap();
  }

  // Cross-task Send + Sync check on Scoped<RegSvc>
  let scoped = root.service::<RegSvc>().unwrap();
  let task_val = tokio::spawn(async move {
    let cloned = scoped.clone();
    assert_eq!(cloned.inner().val, 100);
    assert_eq!(cloned.caller().runtime_id(), scoped.caller().runtime_id());
    cloned.into_inner().val
  })
  .await
  .unwrap();
  assert_eq!(task_val, 100);

  // Replacement immediately drops v1 and invalidates TLS caches.
  root.set_service(Arc::new(RegSvc { val: 200, dropped: Some(Arc::clone(&dropped_v2)) })).unwrap();
  assert_eq!(dropped_v1.load(Ordering::SeqCst), 1, "replaced service must drop immediately");
  assert_eq!(root.service::<RegSvc>().unwrap().val, 200);
  assert_eq!(leaf.service::<RegSvc>().unwrap().val, 200);

  disp.dispose().await.unwrap();
  assert_eq!(dropped_v2.load(Ordering::SeqCst), 1, "disposed service must drop immediately");
  assert!(matches!(root.service::<RegSvc>(), Err(CoreError::NotProvided(_))));
}

#[tokio::test]
async fn eight_hop_alias_chain_inline_resolution_and_fiber_reevaluation() {
  let root = Context::new();
  let _target = root.provide(Arc::new(AliasTargetSvc(77))).unwrap();
  let mut aliases = Vec::new();
  let mut prev = AliasTargetSvc::NAME.to_owned();
  for hop in (0..8).rev() {
    let name = format!("alias-hop-{hop}");
    aliases.push(root.provide_named_alias(&name, &prev).unwrap());
    prev = name;
  }

  let apply_count = Arc::new(AtomicUsize::new(0));
  let ac = Arc::clone(&apply_count);
  let consumer = root
    .use_component(
      Component::new(move |ctx| {
        let svc = ctx.service_named::<AliasTargetSvc>("alias-hop-0")?;
        assert_eq!(svc.0, 77);
        ac.fetch_add(1, Ordering::SeqCst);
        Ok(EffectOutput::None)
      })
      .with_inject(["alias-hop-0"]),
    )
    .unwrap();
  consumer.await_active().await.unwrap();
  assert_eq!(apply_count.load(Ordering::SeqCst), 1);

  // Dispose an intermediate hop (alias-hop-4) -> consumer transitions to Pending; re-provide -> re-applies.
  let mid_disp = aliases.remove(3);
  mid_disp.dispose().await.unwrap();
  assert_eq!(consumer.settle().await.state(), FiberState::Pending);

  let _restored = root.provide_named_alias("alias-hop-4", "alias-hop-5").unwrap();
  consumer.await_active().await.unwrap();
  assert_eq!(apply_count.load(Ordering::SeqCst), 2);
}

#[test]
fn wildcard_concurrent_warmup_epoch_invalidation_and_zero_pattern_churn() {
  let root = Context::new();
  let hits = Arc::new(AtomicUsize::new(0));

  // 0-pattern churn: register and dispose a single wildcard pattern repeatedly.
  for i in 0..200u64 {
    let h = Arc::clone(&hits);
    let d = root
      .on_pattern_default("wreg/*", move |_| {
        h.fetch_add(1, Ordering::Relaxed);
        Ok(())
      })
      .unwrap();
    root.emit::<RegWildA>(&i).unwrap();
    d.dispose_sync().unwrap();
    root.emit::<RegWildA>(&i).unwrap();
  }
  assert_eq!(hits.load(Ordering::SeqCst), 200);

  // Concurrent warmup + epoch invalidation across threads.
  let h = Arc::clone(&hits);
  let d_main = root
    .on_pattern_default("wreg/*", move |_| {
      h.fetch_add(1, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();
  let barrier = Arc::new(Barrier::new(5));
  let mut threads = Vec::new();
  for t in 0..4 {
    let (r, b) = (root.clone(), Arc::clone(&barrier));
    threads.push(std::thread::spawn(move || {
      b.wait();
      for i in 0..500u64 {
        if (i + t) % 2 == 0 {
          r.emit::<RegWildA>(&i).unwrap();
        } else {
          r.emit::<RegWildB>(&i).unwrap();
        }
      }
    }));
  }
  let (r_mut, b_mut) = (root.clone(), Arc::clone(&barrier));
  threads.push(std::thread::spawn(move || {
    b_mut.wait();
    for _ in 0..50 {
      let d = r_mut.on_pattern_default("wreg/**", |_| Ok(())).unwrap();
      d.dispose_sync().unwrap();
    }
  }));
  for th in threads {
    th.join().unwrap();
  }
  d_main.dispose_sync().unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 2_200);
}

#[tokio::test]
async fn cascade_async_1_2_3_layers_double_next_mid_dispose_and_scope_filtering() {
  // 2-layer inline fast path: ordering + double next() rejection
  {
    let root = Context::new();
    let _d1 = root
      .on_cascade_async::<RegCascadeEv, _>(
        |p, next| {
          Box::pin(async move {
            let v = next().await?;
            let dup = next().await.expect_err("duplicate next() must be rejected on layer 0");
            assert!(dup.to_string().contains("next"), "unexpected duplicate next error on layer 0: {dup}");
            Ok(v * 10 + *p)
          })
        },
        EventOptions::priority(1),
      )
      .unwrap();
    let _d2 = root
      .on_cascade_async::<RegCascadeEv, _>(
        |p, next| {
          Box::pin(async move {
            let v = next().await?;
            let dup = next().await.expect_err("duplicate next() must be rejected on layer 1");
            assert!(dup.to_string().contains("next"), "unexpected duplicate next error on layer 1: {dup}");
            Ok(v + *p)
          })
        },
        EventOptions::priority(2),
      )
      .unwrap();
    let res = root.cascade_async::<RegCascadeEv, _>(Arc::new(2), || Box::pin(std::future::ready(Ok(5)))).await.unwrap();
    assert_eq!(res, (5 + 2) * 10 + 2);
  }

  // 2-layer mid-cascade disposal: layer 0 disposes layer 1 before calling next()
  {
    let root = Context::new();
    let d2_slot: Arc<Mutex<Option<cordis_core::Disposable>>> = Arc::new(Mutex::new(None));
    let d2_cl = Arc::clone(&d2_slot);
    let _d1 = root
      .on_cascade_async::<RegCascadeEv, _>(
        move |_, next| {
          let d2_cl = Arc::clone(&d2_cl);
          Box::pin(async move {
            if let Some(d) = d2_cl.lock().unwrap().take() {
              d.dispose_sync().unwrap();
            }
            next().await
          })
        },
        EventOptions::priority(1),
      )
      .unwrap();
    let d2 = root
      .on_cascade_async::<RegCascadeEv, _>(
        |_, next| {
          Box::pin(async move {
            let v = next().await?;
            Ok(v + 999)
          })
        },
        EventOptions::priority(2),
      )
      .unwrap();
    *d2_slot.lock().unwrap() = Some(d2);
    let res = root.cascade_async::<RegCascadeEv, _>(Arc::new(1), || Box::pin(std::future::ready(Ok(42)))).await.unwrap();
    assert_eq!(res, 42, "disposed layer 1 must be skipped");
  }

  // 2-layer scope filtering: only child-scoped listener matches child emit, root emit skips child listener
  {
    let root = Context::new();
    let child = root.with_child_scope();
    let _d_root = root.on_cascade_async::<RegCascadeEv, _>(|_, next| Box::pin(async move { Ok(next().await? + 1) }), EventOptions::priority(1)).unwrap();
    let _d_child = child.on_cascade_async::<RegCascadeEv, _>(|_, next| Box::pin(async move { Ok(next().await? + 10) }), EventOptions::priority(2)).unwrap();
    let r_root = root.cascade_async::<RegCascadeEv, _>(Arc::new(0), || Box::pin(std::future::ready(Ok(100)))).await.unwrap();
    let r_child = child.cascade_async::<RegCascadeEv, _>(Arc::new(0), || Box::pin(std::future::ready(Ok(100)))).await.unwrap();
    assert_eq!(r_root, 101);
    assert_eq!(r_child, 111);
  }

  // 3-layer cascade_async: ordering, duplicate next() after short-circuit, mid-flight disposal, panic recovery, scope filtering
  {
    let root = Context::new();
    for p in 1..=3 {
      let _ = root.on_cascade_async::<RegCascadeEv, _>(move |_, next| Box::pin(async move { Ok(next().await? + p) }), EventOptions::priority(p as i32)).unwrap();
    }
    let res = root.cascade_async::<RegCascadeEv, _>(Arc::new(0), || Box::pin(std::future::ready(Ok(10)))).await.unwrap();
    assert_eq!(res, 16);
  }
  {
    // 3-layer duplicate next() after middle layer short-circuits without calling next()
    let root = Context::new();
    let _d1 = root
      .on_cascade_async::<RegCascadeEv, _>(
        |_, next| {
          Box::pin(async move {
            let v = next().await?;
            assert_eq!(v, 77);
            let dup = next().await.expect_err("3-layer duplicate next() after short-circuit must fail");
            assert!(dup.to_string().contains("next"));
            Ok(v)
          })
        },
        EventOptions::priority(1),
      )
      .unwrap();
    let _d2 = root.on_cascade_async::<RegCascadeEv, _>(|_, _next| Box::pin(std::future::ready(Ok(77))), EventOptions::priority(2)).unwrap();
    let _d3 = root.on_cascade_async::<RegCascadeEv, _>(|_, next| Box::pin(async move { Ok(next().await? + 1) }), EventOptions::priority(3)).unwrap();
    let res = root.cascade_async::<RegCascadeEv, _>(Arc::new(0), || Box::pin(std::future::ready(Ok(999)))).await.unwrap();
    assert_eq!(res, 77);
  }
  {
    // 3-layer mid-flight disposal of layers 1 and 2 + panic recovery + scope filtering
    let root = Context::new();
    let child = root.with_child_scope();
    let d2_slot: Arc<Mutex<Option<cordis_core::Disposable>>> = Arc::new(Mutex::new(None));
    let d2_cl = Arc::clone(&d2_slot);
    let _d1 = root
      .on_cascade_async::<RegCascadeEv, _>(
        move |_, next| {
          let d2_cl = Arc::clone(&d2_cl);
          Box::pin(async move {
            if let Some(d) = d2_cl.lock().unwrap().take() {
              d.dispose_sync().unwrap();
            }
            Ok(next().await? + 1)
          })
        },
        EventOptions::priority(1),
      )
      .unwrap();
    let d2 = root.on_cascade_async::<RegCascadeEv, _>(|_, next| Box::pin(async move { Ok(next().await? + 100) }), EventOptions::priority(2)).unwrap();
    *d2_slot.lock().unwrap() = Some(d2);
    let _d3_child = child.on_cascade_async::<RegCascadeEv, _>(|_, next| Box::pin(async move { Ok(next().await? + 10) }), EventOptions::priority(3)).unwrap();
    assert_eq!(root.cascade_async::<RegCascadeEv, _>(Arc::new(0), || Box::pin(std::future::ready(Ok(5)))).await.unwrap(), 6);
    assert_eq!(child.cascade_async::<RegCascadeEv, _>(Arc::new(0), || Box::pin(std::future::ready(Ok(5)))).await.unwrap(), 16);

    // Panic in 3-layer cascade is recovered as CoreError
    let p_root = Context::new();
    let _p1 = p_root.on_cascade_async::<RegCascadeEv, _>(|_, next| Box::pin(async move { next().await }), EventOptions::priority(1)).unwrap();
    let _p2 = p_root
      .on_cascade_async::<RegCascadeEv, _>(
        |_, _| {
          Box::pin(async move {
            panic!("cascade-3-boom");
          })
        },
        EventOptions::priority(2),
      )
      .unwrap();
    let _p3 = p_root.on_cascade_async::<RegCascadeEv, _>(|_, next| Box::pin(async move { next().await }), EventOptions::priority(3)).unwrap();
    let err = p_root.cascade_async::<RegCascadeEv, _>(Arc::new(0), || Box::pin(std::future::ready(Ok(1)))).await.unwrap_err();
    assert!(err.to_string().contains("cascade-3-boom"), "unexpected panic err: {err}");
  }

  // 4-layer cascade_async: ordering, duplicate next() after short-circuit, mid-flight disposal, panic recovery, scope filtering
  {
    let root = Context::new();
    let child = root.with_child_scope();
    let d3_slot: Arc<Mutex<Option<cordis_core::Disposable>>> = Arc::new(Mutex::new(None));
    let d3_cl = Arc::clone(&d3_slot);
    let _d1 = root
      .on_cascade_async::<RegCascadeEv, _>(
        move |_, next| {
          let d3_cl = Arc::clone(&d3_cl);
          Box::pin(async move {
            if let Some(d) = d3_cl.lock().unwrap().take() {
              d.dispose_sync().unwrap();
            }
            let v = next().await?;
            let dup = next().await.expect_err("4-layer duplicate next() must fail");
            assert!(dup.to_string().contains("next"));
            Ok(v + 1)
          })
        },
        EventOptions::priority(1),
      )
      .unwrap();
    let _d2 = root.on_cascade_async::<RegCascadeEv, _>(|_, next| Box::pin(async move { Ok(next().await? + 2) }), EventOptions::priority(2)).unwrap();
    let d3 = root.on_cascade_async::<RegCascadeEv, _>(|_, next| Box::pin(async move { Ok(next().await? + 1000) }), EventOptions::priority(3)).unwrap();
    *d3_slot.lock().unwrap() = Some(d3);
    let _d4_child = child.on_cascade_async::<RegCascadeEv, _>(|_, next| Box::pin(async move { Ok(next().await? + 4) }), EventOptions::priority(4)).unwrap();
    assert_eq!(root.cascade_async::<RegCascadeEv, _>(Arc::new(0), || Box::pin(std::future::ready(Ok(10)))).await.unwrap(), 13);
    assert_eq!(child.cascade_async::<RegCascadeEv, _>(Arc::new(0), || Box::pin(std::future::ready(Ok(10)))).await.unwrap(), 17);
  }
}

#[tokio::test]
async fn disposed_derived_root_rejects_service_lookups_on_tls_hit_and_miss() {
  let root = Context::new();
  let _prov = root.provide(Arc::new(RegSvc { val: 7, dropped: None })).unwrap();
  let captured_exec: Arc<Mutex<Option<Context>>> = Arc::new(Mutex::new(None));
  let cap_cl = Arc::clone(&captured_exec);
  let _scoped_prov = root
    .provide_scoped::<ScopedTrackerSvc, _>(move |exec_ctx| {
      *cap_cl.lock().unwrap() = Some(exec_ctx.clone());
      Ok(Arc::new(ScopedTrackerSvc))
    })
    .unwrap();

  let d_scope = root.with_child_scope();
  let _ = d_scope.service::<ScopedTrackerSvc>().unwrap();
  let d_exec = captured_exec.lock().unwrap().take().unwrap();
  let d_iso = root.isolate::<AliasTargetSvc>(Some(RealmId::new()));
  let d_named = root.isolate_named("liveness-iso", Some(RealmId::new()));
  let d_batch = root.isolate_named_batch([("liveness-batch", Some(RealmId::new()))]);

  for (label, ctx) in [("with_child_scope", &d_scope), ("isolate", &d_iso), ("isolate_named", &d_named), ("isolate_named_batch", &d_batch), ("scoped_exec_ctx", &d_exec)] {
    // Warm TLS cache while active
    assert_eq!(ctx.service::<RegSvc>().unwrap().val, 7, "{label}: active service lookup must succeed");
    assert_eq!(ctx.with_service::<RegSvc, _>(|s| s.val).unwrap(), 7, "{label}: active with_service must succeed");

    // Dispose derived root fiber directly
    ctx.fiber().dispose().await.unwrap();

    // TLS hit paths (typed) and TLS miss / named paths must all return CoreError::InactiveContext
    assert!(matches!(ctx.service::<RegSvc>(), Err(CoreError::InactiveContext(_))), "{label}: disposed service() must return InactiveContext");
    assert!(matches!(ctx.with_service::<RegSvc, _>(|s| s.val), Err(CoreError::InactiveContext(_))), "{label}: disposed with_service() must return InactiveContext");
    assert!(matches!(ctx.service_async::<RegSvc>().await, Err(CoreError::InactiveContext(_))), "{label}: disposed service_async() must return InactiveContext");
    assert!(matches!(ctx.service_named::<RegSvc>(RegSvc::NAME), Err(CoreError::InactiveContext(_))), "{label}: disposed service_named() must return InactiveContext");
    assert!(matches!(ctx.with_service_named::<RegSvc, _>(RegSvc::NAME, |s| s.val), Err(CoreError::InactiveContext(_))), "{label}: disposed with_service_named() must return InactiveContext");
    assert!(matches!(ctx.service_named_async::<RegSvc>(RegSvc::NAME).await, Err(CoreError::InactiveContext(_))), "{label}: disposed service_named_async() must return InactiveContext");
  }

  // Unattached derived root expired via root.fiber().dispose() must also fail on both TLS hit and TLS miss
  let unattached = root.with_child_scope();
  assert_eq!(unattached.service::<RegSvc>().unwrap().val, 7);
  assert_eq!(unattached.with_service::<RegSvc, _>(|s| s.val).unwrap(), 7);

  root.fiber().dispose().await.unwrap();
  // Re-provide on restarted root so slot exists; expired unattached derived context must still fail with InactiveContext
  let _prov2 = root.provide(Arc::new(RegSvc { val: 9, dropped: None })).unwrap();
  assert!(matches!(unattached.service::<RegSvc>(), Err(CoreError::InactiveContext(_))));
  assert!(matches!(unattached.with_service::<RegSvc, _>(|s| s.val), Err(CoreError::InactiveContext(_))));
  assert!(matches!(unattached.service_named::<RegSvc>(RegSvc::NAME), Err(CoreError::InactiveContext(_))));
  assert_eq!(root.service::<RegSvc>().unwrap().val, 9);
}

#[tokio::test]
async fn child_component_under_derived_root_enforces_inject_admission() {
  let root = Context::new();
  let _prov = root.provide(Arc::new(RegSvc { val: 55, dropped: None })).unwrap();

  let derived = root.with_child_scope();
  let uninjected = derived
    .use_component(Component::new(|ctx| {
      let err = ctx.service::<RegSvc>().expect_err("uninjected child under derived root must be denied");
      assert!(matches!(err, CoreError::NotInjected(_)), "expected NotInjected, got {err:?}");
      Ok(EffectOutput::None)
    }))
    .unwrap();
  uninjected.await_active().await.unwrap();

  let injected = derived
    .use_component(
      Component::new(|ctx| {
        assert_eq!(ctx.service::<RegSvc>()?.val, 55);
        Ok(EffectOutput::None)
      })
      .with_inject([RegSvc::NAME]),
    )
    .unwrap();
  injected.await_active().await.unwrap();

  derived.fiber().dispose().await.unwrap();
  assert!(uninjected.is_disposed());
  assert!(injected.is_disposed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_replace_provide_dispose_and_cycle_detection_no_deadlock() {
  tokio::time::timeout(std::time::Duration::from_secs(15), async {
    let root = Context::new();
    let _d_err = root.on_error(|_| Ok(())).unwrap();

    let comp_a = Component::new(|ctx| {
      let _ = ctx.provide_named("lock.svc.a", Arc::new(1u32));
      Ok(EffectOutput::None)
    })
    .with_name("lock-comp-a")
    .with_provide(["lock.svc.a"]);

    let comp_b = Component::new(|ctx| {
      let _ = ctx.provide_named("lock.svc.b", Arc::new(2u32));
      Ok(EffectOutput::None)
    })
    .with_name("lock-comp-b")
    .with_inject(["lock.svc.a"])
    .with_provide(["lock.svc.b"]);

    let fa = root.use_component(comp_a.clone()).unwrap();
    let fb = root.use_component(comp_b.clone()).unwrap();
    fa.await_active().await.unwrap();
    fb.await_active().await.unwrap();

    let replaced = Arc::new(AtomicUsize::new(0));
    let cycle_rejected = Arc::new(AtomicUsize::new(0));
    let churn_disposed = Arc::new(AtomicUsize::new(0));

    let r1 = root.clone();
    let ca1 = comp_a.clone();
    let rep_cnt = Arc::clone(&replaced);
    let t_replace = tokio::spawn(async move {
      let mut cur = ca1;
      for i in 0..64u32 {
        let next = Component::new(move |ctx| {
          let _ = ctx.provide_named("lock.svc.a", Arc::new(i + 10));
          Ok(EffectOutput::None)
        })
        .with_name(format!("lock-comp-a-{i}"))
        .with_provide(["lock.svc.a"]);
        if r1.try_replace(&cur, next.clone()).is_ok_and(|fibers| !fibers.is_empty()) {
          rep_cnt.fetch_add(1, Ordering::SeqCst);
        }
        cur = next;
        tokio::task::yield_now().await;
      }
    });

    let r2 = root.clone();
    let cyc_cnt = Arc::clone(&cycle_rejected);
    let t_cycle_checks = tokio::spawn(async move {
      for i in 0..64u32 {
        // Attempt cyclic component mount (provides a, injects b) which exercises CycleDfs::visit + provides_in_realm.
        let cyclic = Component::new(|ctx| {
          let _ = ctx.provide_named("lock.svc.a", Arc::new(0u32));
          Ok(EffectOutput::None)
        })
        .with_name(format!("lock-cyclic-{i}"))
        .with_inject(["lock.svc.b"])
        .with_provide(["lock.svc.a"]);
        match r2.use_component(cyclic) {
          Ok(f) => {
            f.dispose().await.unwrap();
          }
          Err(CoreError::CircularDependency { .. }) => {
            cyc_cnt.fetch_add(1, Ordering::SeqCst);
          }
          Err(other) => panic!("unexpected error on cyclic mount: {other:?}"),
        }
        tokio::task::yield_now().await;
      }
    });

    let r3 = root.clone();
    let ch_cnt = Arc::clone(&churn_disposed);
    let t_churn = tokio::spawn(async move {
      for i in 0..64u32 {
        let c = Component::new(move |ctx| {
          let _ = ctx.provide_named(format!("lock.tmp.{i}"), Arc::new(i));
          Ok(EffectOutput::None)
        })
        .with_name(format!("lock-tmp-{i}"))
        .with_inject(["lock.svc.a"]);
        let f = r3.use_component(c).unwrap();
        f.dispose().await.unwrap();
        assert!(f.is_disposed());
        ch_cnt.fetch_add(1, Ordering::SeqCst);
      }
    });

    t_replace.await.unwrap();
    t_cycle_checks.await.unwrap();
    t_churn.await.unwrap();

    assert_eq!(replaced.load(Ordering::SeqCst), 64, "all sequential component replacements must succeed");
    assert_eq!(cycle_rejected.load(Ordering::SeqCst), 64, "all cyclic component mounts must be rejected with CircularDependency");
    assert_eq!(churn_disposed.load(Ordering::SeqCst), 64, "all churn components must mount and dispose cleanly");

    fb.dispose().await.unwrap();
    fa.dispose().await.unwrap();
    assert!(fb.is_disposed());
    assert!(fa.is_disposed());
    assert!(matches!(root.service_named::<u32>("lock.svc.a"), Err(CoreError::NotProvided(_))));
    assert!(matches!(root.service_named::<u32>("lock.svc.b"), Err(CoreError::NotProvided(_))));
  })
  .await
  .expect("concurrent replace/provide/dispose/cycle detection timed out or deadlocked");
}

#[test]
fn context_size_equals_arc_size() {
  assert_eq!(size_of::<Context>(), size_of::<Arc<()>>());
}

#[tokio::test]
async fn ancestor_admission_tls_cache_required_optional_and_invalidation() {
  struct AuxSvc;
  cordis_core::impl_service!(AuxSvc => "reg-aux-svc");

  // 1. Required ancestor admission: warm TLS on grandchild, then test descendant disposal (without own inject/provisions)
  //    and ancestor suspension/disposal.
  {
    let root = Context::new();
    let _p_reg = root.provide(Arc::new(RegSvc { val: 77, dropped: None })).unwrap();
    let p_aux = root.provide(Arc::new(AuxSvc)).unwrap();

    let anc_comp = Component::new(|_| Ok(EffectOutput::None)).with_name("anc-req").with_inject(cordis_core::Inject::empty().require::<RegSvc>().require::<AuxSvc>());
    let anc = root.use_component(anc_comp).unwrap();
    anc.await_active().await.unwrap();
    let anc_ctx = root.fiber_context(&anc).unwrap();

    let mid = anc_ctx.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name("mid-req")).unwrap();
    mid.await_active().await.unwrap();
    let mid_ctx = root.fiber_context(&mid).unwrap();

    // Descendant A: dispose descendant without own inject or provisions.
    let leaf_a = mid_ctx.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name("leaf-a")).unwrap();
    leaf_a.await_active().await.unwrap();
    let leaf_a_ctx = root.fiber_context(&leaf_a).unwrap();

    for _ in 0..4 {
      assert_eq!(leaf_a_ctx.service::<RegSvc>().unwrap().val, 77);
      assert_eq!(leaf_a_ctx.with_service::<RegSvc, _>(|s| s.val).unwrap(), 77);
    }
    leaf_a.dispose().await.unwrap();
    assert!(matches!(leaf_a_ctx.service::<RegSvc>(), Err(CoreError::InactiveContext(_))));
    assert!(matches!(leaf_a_ctx.with_service::<RegSvc, _>(|s| s.val), Err(CoreError::InactiveContext(_))));

    // Descendant B: suspend admitting ancestor by removing AuxSvc, then dispose ancestor.
    let leaf_b = mid_ctx.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name("leaf-b")).unwrap();
    leaf_b.await_active().await.unwrap();
    let leaf_b_ctx = root.fiber_context(&leaf_b).unwrap();

    for _ in 0..4 {
      assert_eq!(leaf_b_ctx.service::<RegSvc>().unwrap().val, 77);
      assert_eq!(leaf_b_ctx.with_service::<RegSvc, _>(|s| s.val).unwrap(), 77);
    }

    p_aux.dispose().await.unwrap();
    root.flush().await;
    assert_eq!(anc.state(), FiberState::Pending);
    assert!(matches!(leaf_b_ctx.service::<RegSvc>(), Err(CoreError::InactiveContext(_))));
    assert!(matches!(leaf_b_ctx.with_service::<RegSvc, _>(|s| s.val), Err(CoreError::InactiveContext(_))));

    anc.dispose().await.unwrap();
    assert!(matches!(leaf_b_ctx.service::<RegSvc>(), Err(CoreError::InactiveContext(_) | CoreError::NotInjected(_))));
    assert!(matches!(leaf_b_ctx.with_service::<RegSvc, _>(|s| s.val), Err(CoreError::InactiveContext(_) | CoreError::NotInjected(_))));
  }

  // 2. Optional ancestor admission: descendant disposal and ancestor disposal invalidate TLS.
  {
    let root = Context::new();
    let _p_reg = root.provide(Arc::new(RegSvc { val: 88, dropped: None })).unwrap();

    let anc = root.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name("anc-opt").with_inject(cordis_core::Inject::empty().optional::<RegSvc>())).unwrap();
    anc.await_active().await.unwrap();
    let anc_ctx = root.fiber_context(&anc).unwrap();

    let leaf_a = anc_ctx.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name("leaf-opt-a")).unwrap();
    leaf_a.await_active().await.unwrap();
    let leaf_a_ctx = root.fiber_context(&leaf_a).unwrap();

    for _ in 0..4 {
      assert_eq!(leaf_a_ctx.service::<RegSvc>().unwrap().val, 88);
      assert_eq!(leaf_a_ctx.with_service::<RegSvc, _>(|s| s.val).unwrap(), 88);
    }
    leaf_a.dispose().await.unwrap();
    assert!(matches!(leaf_a_ctx.service::<RegSvc>(), Err(CoreError::InactiveContext(_))));
    assert!(matches!(leaf_a_ctx.with_service::<RegSvc, _>(|s| s.val), Err(CoreError::InactiveContext(_))));

    let leaf_b = anc_ctx.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name("leaf-opt-b")).unwrap();
    leaf_b.await_active().await.unwrap();
    let leaf_b_ctx = root.fiber_context(&leaf_b).unwrap();
    for _ in 0..4 {
      assert_eq!(leaf_b_ctx.service::<RegSvc>().unwrap().val, 88);
      assert_eq!(leaf_b_ctx.with_service::<RegSvc, _>(|s| s.val).unwrap(), 88);
    }
    anc.dispose().await.unwrap();
    assert!(matches!(leaf_b_ctx.service::<RegSvc>(), Err(CoreError::InactiveContext(_) | CoreError::NotInjected(_))));
    assert!(matches!(leaf_b_ctx.with_service::<RegSvc, _>(|s| s.val), Err(CoreError::InactiveContext(_) | CoreError::NotInjected(_))));
  }

  // 3. Runtime replace_runtime invalidates cached ancestor admission.
  {
    let root = Context::new();
    let _p_reg = root.provide(Arc::new(RegSvc { val: 99, dropped: None })).unwrap();

    let anc_v1 = Component::new(|_| Ok(EffectOutput::None)).with_name("anc-replace").with_inject(cordis_core::Inject::empty().require::<RegSvc>());
    let anc = root.use_component(anc_v1.clone()).unwrap();
    anc.await_active().await.unwrap();
    let anc_ctx = root.fiber_context(&anc).unwrap();

    let leaf = anc_ctx.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name("leaf-replace")).unwrap();
    leaf.await_active().await.unwrap();
    let leaf_ctx = root.fiber_context(&leaf).unwrap();

    for _ in 0..4 {
      assert_eq!(leaf_ctx.service::<RegSvc>().unwrap().val, 99);
      assert_eq!(leaf_ctx.with_service::<RegSvc, _>(|s| s.val).unwrap(), 99);
    }

    let anc_v2 = Component::new(|_| Ok(EffectOutput::None)).with_name("anc-replace-v2");
    root.try_replace(&anc_v1, anc_v2).unwrap();
    root.flush().await;

    assert!(matches!(leaf_ctx.service::<RegSvc>(), Err(CoreError::NotInjected(_) | CoreError::InactiveContext(_))));
    assert!(matches!(leaf_ctx.with_service::<RegSvc, _>(|s| s.val), Err(CoreError::NotInjected(_) | CoreError::InactiveContext(_))));
    anc.dispose().await.unwrap();
  }
}

#[test]
fn single_listener_emit_sync_never_fires_after_concurrent_dispose() {
  cordis_core::event_key!(SingleDisposeRaceEv => "reg/single-dispose-race", bool);

  let root = Context::new();
  for _ in 0..400 {
    let post_dispose_hits = Arc::new(AtomicUsize::new(0));
    let disposed = Arc::new(AtomicBool::new(false));
    let hits_cb = Arc::clone(&post_dispose_hits);
    let disp = root
      .on_default::<SingleDisposeRaceEv, _>(move |after_dispose| {
        if *after_dispose {
          hits_cb.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
      })
      .unwrap();

    // Warm fast snapshot path on this thread.
    root.emit::<SingleDisposeRaceEv>(&false).unwrap();

    let bar = Arc::new(Barrier::new(3));
    let mut readers = Vec::with_capacity(2);
    for _ in 0..2 {
      let r = root.clone();
      let b = Arc::clone(&bar);
      let d_flag = Arc::clone(&disposed);
      readers.push(std::thread::spawn(move || {
        // Warm reader thread before racing.
        r.emit::<SingleDisposeRaceEv>(&false).unwrap();
        b.wait();
        for _ in 0..200 {
          let after = d_flag.load(Ordering::Acquire);
          r.emit::<SingleDisposeRaceEv>(&after).unwrap();
        }
      }));
    }

    bar.wait();
    disp.dispose_sync().unwrap();
    disposed.store(true, Ordering::Release);

    for th in readers {
      th.join().unwrap();
    }
    assert_eq!(post_dispose_hits.load(Ordering::SeqCst), 0, "disposed single listener must never fire for emits started after dispose_sync() returned");
  }
}

#[test]
fn mono_50_listener_sync_dispatch_zst_and_stateful_ordering_dispose_and_panic() {
  // 1. Stateless ZST monomorphic 50-listener dispatch + mid-emit disposal + panic aggregation
  {
    static ZST_HITS: AtomicUsize = AtomicUsize::new(0);
    cordis_core::event_key!(MonoZstEv => "reg/mono-50-zst", usize);
    let root = Context::new();
    let mut disps = Vec::with_capacity(50);
    for i in 0..50usize {
      disps.push(
        root
          .on::<MonoZstEv, _>(
            |v| {
              ZST_HITS.fetch_add(*v, Ordering::Relaxed);
              Ok(())
            },
            EventOptions::priority(50 - i as i32),
          )
          .unwrap(),
      );
    }
    ZST_HITS.store(0, Ordering::SeqCst);
    root.emit::<MonoZstEv>(&2).unwrap();
    assert_eq!(ZST_HITS.load(Ordering::SeqCst), 100);

    // Dispose half and re-emit
    for d in disps.drain(..25) {
      d.dispose_sync().unwrap();
    }
    ZST_HITS.store(0, Ordering::SeqCst);
    root.emit::<MonoZstEv>(&1).unwrap();
    assert_eq!(ZST_HITS.load(Ordering::SeqCst), 25);

    // ZST monomorphic panicking listeners aggregate all panics
    cordis_core::event_key!(MonoZstPanicEv => "reg/mono-50-zst-panic", usize);
    let p_root = Context::new();
    let _p_disps: Vec<_> = (0..10)
      .map(|i| {
        p_root
          .on::<MonoZstPanicEv, _>(
            |v| {
              assert!(*v != 1, "zst-boom");
              Ok(())
            },
            EventOptions::priority(i),
          )
          .unwrap()
      })
      .collect();
    let agg = p_root.emit::<MonoZstPanicEv>(&1).unwrap_err();
    assert_eq!(agg.errors.len(), 10);
  }

  // 2. Stateful monomorphic 50-listener dispatch: priority order, mid-emit disposal, panic aggregation
  {
    cordis_core::event_key!(MonoStatefulEv => "reg/mono-50-stateful", usize);
    let root = Context::new();
    let order = Arc::new(Mutex::new(Vec::<usize>::new()));
    let victim_slot: Arc<Mutex<Option<cordis_core::Disposable>>> = Arc::new(Mutex::new(None));
    let mut disps = Vec::with_capacity(50);
    for i in (0..50usize).rev() {
      let ord = Arc::clone(&order);
      let vs = Arc::clone(&victim_slot);
      disps.push(
        root
          .on::<MonoStatefulEv, _>(
            move |mode| {
              ord.lock().unwrap().push(i);
              if *mode == 1
                && i == 10
                && let Some(d) = vs.lock().unwrap().take()
              {
                d.dispose_sync().unwrap();
              }
              assert!(!(*mode == 2 && (i == 5 || i == 40)), "stateful-boom-{i}");
              Ok(())
            },
            EventOptions::priority(i as i32),
          )
          .unwrap(),
      );
    }
    // Lower-numeric-priority-first ordering
    root.emit::<MonoStatefulEv>(&0).unwrap();
    assert_eq!(*order.lock().unwrap(), (0..50).collect::<Vec<_>>());
    order.lock().unwrap().clear();

    // Mid-emit disposal of listener #30 by listener #10 (disps is in reverse registration order: index 50-1-30 = 19)
    let victim = disps.remove(19);
    *victim_slot.lock().unwrap() = Some(victim);
    root.emit::<MonoStatefulEv>(&1).unwrap();
    let ran = std::mem::take(&mut *order.lock().unwrap());
    assert_eq!(ran.len(), 49);
    assert!(!ran.contains(&30), "disposed listener #30 must not run mid-emit");

    // Panic aggregation across remaining 49 stateful listeners
    let agg = root.emit::<MonoStatefulEv>(&2).unwrap_err();
    assert_eq!(agg.errors.len(), 2);
    assert!(agg.errors.iter().any(|e| e.contains("stateful-boom-5")));
    assert!(agg.errors.iter().any(|e| e.contains("stateful-boom-40")));
  }
}

#[test]
fn wave2_scoped_repr_is_24_bytes_inline() {
  assert_eq!(size_of::<cordis_core::Scoped<()>>(), 3 * size_of::<usize>());
  assert_eq!(size_of::<cordis_core::Scoped<u64>>(), 3 * size_of::<usize>());
}

#[tokio::test]
async fn wave2_derived_root_combined_lease_and_clean_disposal() {
  struct DerivedSvc(u64);
  impl Service for DerivedSvc {
    const NAME: &'static str = "wave2/derived-svc";
    type Metadata = ();
  }

  let root = Context::new();
  let _prov = root.provide::<DerivedSvc>(Arc::new(DerivedSvc(77))).unwrap();
  let token = Arc::new(123u64);
  let weak_tok = Arc::downgrade(&token);

  let derived = root.with_child_scope();
  let _effect = derived
    .effect(
      move || {
        Ok(EffectOutput::sync(move || {
          let _keep = &token;
          Ok(())
        }))
      },
      None,
    )
    .unwrap();

  for _ in 0..8 {
    let s = derived.service::<DerivedSvc>().unwrap();
    assert_eq!(s.0, 77);
  }

  derived.fiber().dispose().await.unwrap();
  drop(derived);
  assert_eq!(weak_tok.strong_count(), 0, "derived-root fiber must not be pinned by TypedEntry::child_combined after disposal");
}

#[test]
fn wave2_svc_tls_way1_collision_promotion_across_isolated_realms() {
  use crate::common::IsoSvc;

  let root = Context::new();
  let _root_p = root.provide::<IsoSvc>(Arc::new(IsoSvc(0))).unwrap();
  // Create 32 isolated realms (> 16 TLS sets) to guarantee way-1 collisions and promotion.
  let mut ctxs = Vec::with_capacity(32);
  let mut _provs = Vec::with_capacity(32);
  for i in 1..=32 {
    let iso = root.isolate_named(IsoSvc::NAME, None);
    _provs.push(iso.provide::<IsoSvc>(Arc::new(IsoSvc(i))).unwrap());
    ctxs.push(iso);
  }

  for round in 0..4 {
    for (idx, ctx) in ctxs.iter().enumerate() {
      let expected = idx + 1;
      for _ in 0..3 {
        let s = ctx.service::<IsoSvc>().unwrap();
        assert_eq!(s.0, expected, "round {round} realm {expected} leaked cross-realm service");
      }
    }
    assert_eq!(root.service::<IsoSvc>().unwrap().0, 0);
  }
}

#[tokio::test]
async fn wave2_mixed_lifo_disposable_slots_scoped_children_and_concurrent_replace_dispose() {
  // 1. Mixed LIFO disposal of DisposableSlot::Child and DisposableSlot::Entry
  let root = Context::new();
  let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));
  let parent = root
    .use_component(Component::new({
      let order = Arc::clone(&order);
      move |ctx| {
        let o1 = Arc::clone(&order);
        let _e1 = ctx.effect(
          move || {
            let o = Arc::clone(&o1);
            Ok(EffectOutput::sync(move || {
              o.lock().unwrap().push("entry-1");
              Ok(())
            }))
          },
          None,
        )?;
        let o2 = Arc::clone(&order);
        let _c1 = ctx.use_component(Component::new(move |_| {
          let o = Arc::clone(&o2);
          Ok(EffectOutput::sync(move || {
            o.lock().unwrap().push("child-1");
            Ok(())
          }))
        }))?;
        let o3 = Arc::clone(&order);
        let _e2 = ctx.effect(
          move || {
            let o = Arc::clone(&o3);
            Ok(EffectOutput::sync(move || {
              o.lock().unwrap().push("entry-2");
              Ok(())
            }))
          },
          None,
        )?;
        let o4 = Arc::clone(&order);
        let _c2 = ctx.use_component(Component::new(move |_| {
          let o = Arc::clone(&o4);
          Ok(EffectOutput::sync(move || {
            o.lock().unwrap().push("child-2");
            Ok(())
          }))
        }))?;
        Ok(EffectOutput::None)
      }
    }))
    .unwrap();
  parent.await_active().await.unwrap();
  parent.dispose().await.unwrap();
  assert_eq!(*order.lock().unwrap(), vec!["child-2", "entry-2", "child-1", "entry-1"]);

  // 2. Scoped child fiber disposal cleans up when scope is disposed
  let scoped_cleaned = Arc::new(AtomicUsize::new(0));
  let sc = Arc::clone(&scoped_cleaned);
  let scoped_ctx = root.with_child_scope();
  let child_f = scoped_ctx
    .use_component(Component::new(move |_| {
      let c = Arc::clone(&sc);
      Ok(EffectOutput::sync(move || {
        c.fetch_add(1, Ordering::SeqCst);
        Ok(())
      }))
    }))
    .unwrap();
  child_f.await_active().await.unwrap();
  scoped_ctx.dispose_scope().await.unwrap();
  assert_eq!(scoped_cleaned.load(Ordering::SeqCst), 1);

  // 3. Concurrent try_replace + dispose across threads without deadlock
  let root_h = cordis_core::RootHandle::new();
  let rctx = root_h.context();
  let comp = Component::new(|_| Ok(EffectOutput::None)).with_static_name("wave2/replace-race");
  let mut fibers = Vec::new();
  for _ in 0..32 {
    let f = rctx.use_component(comp.clone()).unwrap();
    f.await_active().await.unwrap();
    fibers.push(f);
  }
  let bar = Arc::new(Barrier::new(2));
  let b1 = Arc::clone(&bar);
  let rh_clone = root_h.clone();
  let comp_clone = comp.clone();
  let t_rep = std::thread::spawn(move || {
    b1.wait();
    for _ in 0..16 {
      let next = Component::new(|_| Ok(EffectOutput::None)).with_static_name("wave2/replace-race");
      let _ = rh_clone.try_replace(&comp_clone, next);
    }
  });
  let b2 = Arc::clone(&bar);
  let t_disp = std::thread::spawn(move || {
    let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
    b2.wait();
    rt.block_on(async {
      for f in fibers {
        let _ = f.dispose().await;
      }
    });
  });
  t_rep.join().unwrap();
  t_disp.join().unwrap();
}

#[test]
fn wave2_reentrant_emit_sync_and_bus_drop_reclamation() {
  cordis_core::event_key!(ReentEv => "wave2/reent-ev", u32);
  let hits = Arc::new(AtomicUsize::new(0));
  let token = Arc::new(99u64);
  let weak_tok = Arc::downgrade(&token);
  {
    let root = Context::new();
    let r2 = Arc::new(Mutex::new(Some(root.clone())));
    let r2_cl = Arc::clone(&r2);
    let h = Arc::clone(&hits);
    let _d = root
      .on_default::<ReentEv, _>(move |depth| {
        let _keep = &token;
        h.fetch_add(1, Ordering::SeqCst);
        if *depth < 3 {
          let next = r2_cl.lock().unwrap().clone();
          if let Some(c) = next {
            c.emit::<ReentEv>(&(*depth + 1)).unwrap();
          }
        }
        Ok(())
      })
      .unwrap();
    root.emit::<ReentEv>(&0).unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 4);
    r2.lock().unwrap().take();
  }
  assert_eq!(weak_tok.strong_count(), 0, "dropping EventBus must immediately reclaim cached TLS strong snapshot");
}

#[test]
fn wave2_inject_filter_keys_and_component_with_provide_dedup() {
  struct MetaSvc;
  impl Service for MetaSvc {
    const NAME: &'static str = "svc.meta";
    type Metadata = u32;
  }

  let inj = cordis_core::Inject::empty().require_meta::<MetaSvc>(42).with_name("svc.req").optional_name("svc.opt").optional_name("svc.drop");

  let filtered = inj.filter_keys(|k| k != "svc.drop");
  assert!(filtered.contains("svc.meta"));
  assert!(filtered.contains("svc.req"));
  assert!(filtered.contains("svc.opt"));
  assert!(!filtered.contains("svc.drop"));
  let pairs: Vec<(&str, bool)> = filtered.iter().collect();
  assert_eq!(pairs, vec![("svc.meta", true), ("svc.opt", false), ("svc.req", true)]);

  // Filtering out all required keys leaves only optional entries
  let opt_only = inj.filter_keys(|k| k == "svc.opt");
  assert_eq!(opt_only.iter().collect::<Vec<_>>(), vec![("svc.opt", false)]);

  // Component::with_provide deduplicates while preserving order
  let comp = Component::new(|_| Ok(EffectOutput::None)).with_provide(["b", "a", "b", "c", "a"]);
  assert_eq!(comp.provide_deps(), &["b".to_owned(), "a".to_owned(), "c".to_owned()]);
}

#[tokio::test]
async fn effect_entry_async_scope_store_priority_and_rollback_wakeup() {
  let root = Context::new();
  let async_disposed = Arc::new(AtomicUsize::new(0));
  let ad = Arc::clone(&async_disposed);
  let _scoped_prov = root
    .provide_scoped::<ScopedTrackerSvc, _>(move |exec_ctx| {
      let ad = Arc::clone(&ad);
      exec_ctx.effect(
        move || {
          Ok(EffectOutput::async_fn(move || async move {
            tokio::task::yield_now().await;
            ad.fetch_add(1, Ordering::SeqCst);
            Ok(())
          }))
        },
        None,
      )?;
      Ok(Arc::new(ScopedTrackerSvc))
    })
    .unwrap();

  // Case 1: Fiber has both a failing sibling sync disposer AND an async ScopeStore child.
  // Disposing the fiber must fall back to async disposal and run the async ScopeStore cleanup.
  let f1 = root
    .use_component(Component::new(|ctx| {
      let scope = ctx.with_child_scope();
      let _ = scope.service::<ScopedTrackerSvc>()?;
      ctx.on_dispose(|| Err(CoreError::custom("sibling sync err")))?;
      Ok(EffectOutput::None)
    }))
    .unwrap();
  f1.await_active().await.unwrap();
  f1.dispose().await.unwrap();
  assert_eq!(async_disposed.load(Ordering::SeqCst), 1, "async ScopeStore must run even when sibling sync disposer errors");

  // Case 2: Child scope with async disposer racing dispose_sync vs dispose().await across threads.
  for _ in 0..40 {
    let scope = root.with_child_scope();
    let ran = Arc::new(AtomicUsize::new(0));
    let start = Arc::new(Barrier::new(3));

    let s_attach = scope.clone();
    let r_attach = Arc::clone(&ran);
    let b_attach = Arc::clone(&start);
    let t_attach = std::thread::spawn(move || {
      b_attach.wait();
      let _ = s_attach.effect(
        move || {
          Ok(EffectOutput::async_fn(move || async move {
            tokio::task::yield_now().await;
            r_attach.fetch_add(1, Ordering::SeqCst);
            Ok(())
          }))
        },
        None,
      );
    });

    let s_sync = scope.clone();
    let b_sync = Arc::clone(&start);
    let t_sync = std::thread::spawn(move || {
      b_sync.wait();
      let _ = s_sync.dispose_scope_sync();
    });

    let s_async = scope.clone();
    start.wait();
    s_async.dispose_scope().await.unwrap();
    t_attach.join().unwrap();
    t_sync.join().unwrap();

    // If the async disposer was attached before disposal committed, it must have run once.
    // Either way, calling dispose_scope again must be idempotent and never run it twice.
    scope.dispose_scope().await.unwrap();
    assert!(ran.load(Ordering::SeqCst) <= 1, "async scope disposer must never run more than once");
    assert!(scope.is_scope_disposed());
  }

  // Case 3: Concurrent Disposable::dispose().await racing with sync rollback on a fiber effect.
  let f2 = root
    .use_component(Component::new(|ctx| {
      let scope = ctx.with_child_scope();
      let _ = scope.service::<ScopedTrackerSvc>()?;
      let d_fail = ctx.on_dispose(|| Err(CoreError::custom("root sync fail")))?;
      Ok(EffectOutput::children(vec![d_fail]))
    }))
    .unwrap();
  f2.await_active().await.unwrap();
  f2.dispose().await.unwrap();
  assert_eq!(async_disposed.load(Ordering::SeqCst), 2, "restored async ScopeStore must be disposed when sibling/root sync disposer errors");
}

#[tokio::test]
async fn scope_store_three_state_concurrent_sync_and_async_disposal_never_leaks() {
  let root = Context::new();
  for _ in 0..50 {
    let scope = root.with_child_scope();
    let cleaned = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&cleaned);
    let _disp = scope
      .effect(
        move || {
          Ok(EffectOutput::async_fn(move || async move {
            tokio::task::yield_now().await;
            c.fetch_add(1, Ordering::SeqCst);
            Ok(())
          }))
        },
        None,
      )
      .unwrap();

    let barrier = Arc::new(Barrier::new(2));
    let s1 = scope.clone();
    let b1 = Arc::clone(&barrier);
    let sync_handle = std::thread::spawn(move || {
      b1.wait();
      s1.dispose_scope_sync()
    });

    barrier.wait();
    scope.dispose_scope().await.unwrap();
    let sync_res = sync_handle.join().unwrap();
    assert!(matches!(sync_res, Ok(()) | Err(CoreError::AsyncDisposalRequired)));
    assert_eq!(cleaned.load(Ordering::SeqCst), 1, "async disposable in ScopeStore must run exactly once");
  }
}

#[tokio::test]
async fn inject_retain_preserves_order_required_count_and_metadata() {
  struct RetainMetaSvc;
  impl Service for RetainMetaSvc {
    const NAME: &'static str = "retain.meta";
    type Metadata = u32;
  }

  let mut inj = cordis_core::Inject::empty().require_meta::<RetainMetaSvc>(77).with_name("retain.req").optional_name("retain.opt").optional_name("retain.drop");
  inj.retain(|k| k != "retain.drop");
  assert!(inj.contains("retain.meta"));
  assert!(inj.contains("retain.req"));
  assert!(inj.contains("retain.opt"));
  assert!(!inj.contains("retain.drop"));
  assert_eq!(inj.iter().collect::<Vec<_>>(), vec![("retain.meta", true), ("retain.opt", false), ("retain.req", true)]);

  // Verify metadata is preserved on retained entry when used in a real component.
  let root = Context::new();
  root.provide(Arc::new(RetainMetaSvc)).unwrap();
  root.provide_named("retain.req", Arc::new(1u32)).unwrap();
  let observed_meta = Arc::new(AtomicUsize::new(0));
  let om = Arc::clone(&observed_meta);
  let f1 = root
    .use_component(
      Component::new(move |ctx| {
        let svc = ctx.service::<RetainMetaSvc>()?;
        om.store(svc.resolve_intercept() as usize, Ordering::SeqCst);
        Ok(EffectOutput::None)
      })
      .with_inject(inj.clone()),
    )
    .unwrap();
  f1.await_active().await.unwrap();
  assert_eq!(observed_meta.load(Ordering::SeqCst), 77, "Inject::retain must preserve service metadata");

  // Retaining only optional keys updates required_count to 0 so component activates without missing providers.
  inj.retain(|k| k == "retain.opt");
  assert_eq!(inj.iter().collect::<Vec<_>>(), vec![("retain.opt", false)]);
  let f2 = root.use_component(Component::new(|_| Ok(EffectOutput::None)).with_inject(inj)).unwrap();
  f2.await_active().await.unwrap();
  assert_eq!(f2.state(), FiberState::Active);
}

#[tokio::test]
async fn isolated_provide_releases_base_realm_reservation_on_commit() {
  struct IsoReservedSvc(u64);
  cordis_core::impl_service!(IsoReservedSvc => "reg.iso.reserved");

  let root = Context::new();
  let iso_realm = RealmId::new();
  let started = Arc::new(tokio::sync::Notify::new());
  let proceed = Arc::new(tokio::sync::Notify::new());

  let s1 = Arc::clone(&started);
  let p1 = Arc::clone(&proceed);
  let comp_iso = Component::new_async(move |ctx| {
    let s = Arc::clone(&s1);
    let p = Arc::clone(&p1);
    async move {
      s.notify_one();
      p.notified().await;
      let iso = ctx.isolate::<IsoReservedSvc>(Some(iso_realm));
      iso.provide(Arc::new(IsoReservedSvc(10)))?;
      Ok(EffectOutput::None)
    }
  })
  .with_name("iso-provider")
  .provide_service::<IsoReservedSvc>();

  let f_iso = root.use_component(comp_iso).unwrap();
  started.notified().await;

  // Register a contender while f_iso still holds the base-realm SlotData::Reserved entry.
  let comp_base = Component::new(|ctx| {
    ctx.provide(Arc::new(IsoReservedSvc(20)))?;
    Ok(EffectOutput::None)
  })
  .with_name("base-contender")
  .provide_service::<IsoReservedSvc>();
  let f_base = root.use_component(comp_base).unwrap();
  tokio::task::yield_now().await;
  assert_eq!(f_base.state(), FiberState::Pending, "contender must wait while base-realm slot is reserved");

  // Finish f_iso: it provided only in the isolated realm, so commit must fail, clean up its isolated provision, release the base-realm reservation, and wake f_base.
  proceed.notify_one();
  assert!(f_iso.await_active().await.is_err());
  assert_eq!(f_iso.state(), FiberState::Failed);
  f_base.await_active().await.unwrap();

  assert_eq!(root.service::<IsoReservedSvc>().unwrap().0, 20);
  assert!(root.isolate::<IsoReservedSvc>(Some(iso_realm)).get_service::<IsoReservedSvc>().is_none());

  // Disposing f_base allows a subsequent fiber to register in the base realm as well.
  f_base.dispose().await.unwrap();
  let f_next = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(IsoReservedSvc(30)))?;
        Ok(EffectOutput::None)
      })
      .with_name("base-next")
      .provide_service::<IsoReservedSvc>(),
    )
    .unwrap();
  f_next.await_active().await.unwrap();
  assert_eq!(root.service::<IsoReservedSvc>().unwrap().0, 30);
}

#[tokio::test]
async fn sync_isolated_provide_releases_base_realm_reservation_on_commit() {
  let root = Context::new();
  let iso_realm = RealmId::new();
  let iso_fiber = root
    .use_component(
      Component::new(move |ctx| {
        let iso = ctx.isolate::<RegSvc>(Some(iso_realm));
        iso.provide(Arc::new(RegSvc { val: 11, dropped: None }))?;
        Ok(EffectOutput::None)
      })
      .with_name("IsoProvider")
      .with_provide([RegSvc::NAME]),
    )
    .unwrap();
  assert!(iso_fiber.await_active().await.is_err());
  assert_eq!(iso_fiber.state(), FiberState::Failed);
  assert!(root.isolate::<RegSvc>(Some(iso_realm)).get_service::<RegSvc>().is_none());

  let base_fiber = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(RegSvc { val: 22, dropped: None }))?;
        Ok(EffectOutput::None)
      })
      .with_name("BaseProvider")
      .with_provide([RegSvc::NAME]),
    )
    .unwrap();
  base_fiber.await_active().await.unwrap();

  assert_eq!(root.service::<RegSvc>().unwrap().val, 22);
}

#[tokio::test]
async fn declared_provide_must_match_declared_realm() {
  struct DbSvc(&'static str);
  cordis_core::impl_service!(DbSvc => "db");

  let root = Context::new();
  let child_realm = RealmId::new();

  // Providing "db" only in an isolated child realm does not fulfill a shared-realm declaration.
  let mismatched_shared = root
    .use_component(
      Component::new(move |ctx| {
        ctx.isolate::<DbSvc>(Some(child_realm)).provide(Arc::new(DbSvc("child-only")))?;
        Ok(EffectOutput::None)
      })
      .with_name("MismatchedSharedDb")
      .with_provide(["db"]),
    )
    .unwrap();
  let err = mismatched_shared.await_active().await.unwrap_err();
  assert!(err.to_string().contains("db"), "unexpected error: {err}");
  assert_eq!(mismatched_shared.state(), FiberState::Failed);
  assert!(root.get_service::<DbSvc>().is_none());
  assert!(root.isolate::<DbSvc>(Some(child_realm)).get_service::<DbSvc>().is_none());

  // Providing "db" in the declared shared realm activates normally.
  let shared_provider = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(DbSvc("shared")))?;
        Ok(EffectOutput::None)
      })
      .with_name("SharedDb")
      .with_provide(["db"]),
    )
    .unwrap();
  shared_provider.await_active().await.unwrap();
  assert_eq!(shared_provider.state(), FiberState::Active);
  assert_eq!(root.service::<DbSvc>().unwrap().0, "shared");

  // Mounting on an already-isolated context resolves the declared realm to that isolated realm.
  let iso_realm = RealmId::new();
  let iso_ctx = root.isolate::<DbSvc>(Some(iso_realm));
  let nested_realm = RealmId::new();

  let mismatched_iso = iso_ctx
    .use_component(
      Component::new(move |ctx| {
        ctx.isolate::<DbSvc>(Some(nested_realm)).provide(Arc::new(DbSvc("nested-only")))?;
        Ok(EffectOutput::None)
      })
      .with_name("MismatchedIsoDb")
      .with_provide(["db"]),
    )
    .unwrap();
  let err = mismatched_iso.await_active().await.unwrap_err();
  assert!(err.to_string().contains("db"), "unexpected error: {err}");
  assert_eq!(mismatched_iso.state(), FiberState::Failed);
  assert!(iso_ctx.get_service::<DbSvc>().is_none());

  let iso_provider = iso_ctx
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(DbSvc("isolated")))?;
        Ok(EffectOutput::None)
      })
      .with_name("IsolatedDb")
      .with_provide(["db"]),
    )
    .unwrap();
  iso_provider.await_active().await.unwrap();
  assert_eq!(iso_provider.state(), FiberState::Active);
  assert_eq!(iso_ctx.service::<DbSvc>().unwrap().0, "isolated");
  assert_eq!(root.service::<DbSvc>().unwrap().0, "shared");
}

#[tokio::test]
async fn replace_runtime_releases_pending_service_reservations() {
  struct ReplaceReservedSvc(u64);
  cordis_core::impl_service!(ReplaceReservedSvc => "reg.replace.reserved");

  let root = Context::new();
  let entered = Arc::new(tokio::sync::Notify::new());
  let release_v1 = Arc::new(tokio::sync::Notify::new());
  let v2_ran = Arc::new(AtomicBool::new(false));

  let e1 = Arc::clone(&entered);
  let r1 = Arc::clone(&release_v1);
  let comp_v1 = Component::new_async(move |_ctx| {
    let e = Arc::clone(&e1);
    let r = Arc::clone(&r1);
    async move {
      e.notify_one();
      r.notified().await;
      Ok(EffectOutput::None)
    }
  })
  .with_name("replace-res-v1")
  .provide_service::<ReplaceReservedSvc>();

  let f_a = root.use_component(comp_v1.clone()).unwrap();
  entered.notified().await;

  let f_b = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(ReplaceReservedSvc(42)))?;
        Ok(EffectOutput::None)
      })
      .with_name("replace-res-contender")
      .provide_service::<ReplaceReservedSvc>(),
    )
    .unwrap();
  tokio::task::yield_now().await;
  assert_eq!(f_b.state(), FiberState::Pending, "contender must block while v1 holds reservation");

  // Replace v1 with v2 that drops the declared service while v1 is still suspended in apply.
  let v2_flag = Arc::clone(&v2_ran);
  let comp_v2 = Component::new(move |_| {
    v2_flag.store(true, Ordering::SeqCst);
    Ok(EffectOutput::None)
  })
  .with_name("replace-res-v2");
  root.try_replace(&comp_v1, comp_v2).unwrap();

  // replace_runtime must release the pending reservation and wake f_b immediately, even before v1 unblocks.
  f_b.await_active().await.unwrap();
  assert_eq!(root.service::<ReplaceReservedSvc>().unwrap().0, 42);

  release_v1.notify_one();
  f_a.settle().await;
  f_a.await_active().await.unwrap();
  assert!(v2_ran.load(Ordering::SeqCst));
  assert_eq!(root.service::<ReplaceReservedSvc>().unwrap().0, 42);
}

#[tokio::test]
async fn service_override_restarts_active_subtree_consumers_and_reverts_on_dispose() {
  struct OvSvc(&'static str);
  cordis_core::impl_service!(OvSvc => "reg.ov.precedence");

  let root = Context::new();
  let _base = root.provide(Arc::new(OvSvc("base"))).unwrap();

  let mid_ctx_slot = Arc::new(Mutex::new(None));
  let mcs = Arc::clone(&mid_ctx_slot);
  let mid_fiber = root
    .use_component(Component::new(move |ctx| {
      *mcs.lock().unwrap() = Some(ctx);
      Ok(EffectOutput::None)
    }))
    .unwrap();
  mid_fiber.await_active().await.unwrap();
  let mid = mid_ctx_slot.lock().unwrap().take().unwrap();

  let sibling_seen = Arc::new(Mutex::new(Vec::<&'static str>::new()));
  let ss = Arc::clone(&sibling_seen);
  let sibling_fiber = root
    .use_component(
      Component::new(move |ctx| {
        ss.lock().unwrap().push(ctx.service::<OvSvc>()?.0);
        Ok(EffectOutput::None)
      })
      .with_inject([OvSvc::NAME]),
    )
    .unwrap();
  sibling_fiber.await_active().await.unwrap();
  assert_eq!(*sibling_seen.lock().unwrap(), vec!["base"]);

  let sub_seen = Arc::new(Mutex::new(Vec::<&'static str>::new()));
  let sub_applied = Arc::new(tokio::sync::Notify::new());
  let unload_entered = Arc::new(tokio::sync::Notify::new());
  let allow_unload = Arc::new(tokio::sync::Notify::new());
  let gate_unload = Arc::new(AtomicBool::new(false));

  let (sn, sa, ue, au, gu) = (Arc::clone(&sub_seen), Arc::clone(&sub_applied), Arc::clone(&unload_entered), Arc::clone(&allow_unload), Arc::clone(&gate_unload));
  let sub_fiber = mid
    .use_component(
      Component::new(move |ctx| {
        sn.lock().unwrap().push(ctx.service::<OvSvc>()?.0);
        sa.notify_one();
        let (ue2, au2, gu2) = (Arc::clone(&ue), Arc::clone(&au), Arc::clone(&gu));
        Ok(EffectOutput::async_fn(move || async move {
          if gu2.load(Ordering::SeqCst) {
            ue2.notify_one();
            au2.notified().await;
          }
          Ok(())
        }))
      })
      .with_inject([OvSvc::NAME]),
    )
    .unwrap();
  sub_fiber.await_active().await.unwrap();
  sub_applied.notified().await;
  assert_eq!(*sub_seen.lock().unwrap(), vec!["base"]);

  // Installing an override on `mid` must restart active subtree consumers to bind to the override,
  // while leaving sibling consumers outside the subtree untouched.
  let ov = mid.override_service(Arc::new(OvSvc("override"))).unwrap();
  sub_applied.notified().await;
  sub_fiber.await_active().await.unwrap();
  assert_eq!(*sub_seen.lock().unwrap(), vec!["base", "override"]);
  assert_eq!(*sibling_seen.lock().unwrap(), vec!["base"]);

  // A new consumer mounted while the override is active also binds to the override.
  let late_seen = Arc::new(Mutex::new(Vec::<&'static str>::new()));
  let late_applied = Arc::new(tokio::sync::Notify::new());
  let (ls, la) = (Arc::clone(&late_seen), Arc::clone(&late_applied));
  let late_fiber = mid
    .use_component(
      Component::new(move |ctx| {
        ls.lock().unwrap().push(ctx.service::<OvSvc>()?.0);
        la.notify_one();
        Ok(EffectOutput::None)
      })
      .with_inject([OvSvc::NAME]),
    )
    .unwrap();
  late_fiber.await_active().await.unwrap();
  late_applied.notified().await;
  assert_eq!(*late_seen.lock().unwrap(), vec!["override"]);

  // Sync disposal must be rejected because active dependents are bound to the override.
  assert!(matches!(ov.dispose_sync(), Err(CoreError::AsyncDisposalRequired)));

  // Async disposal waits for dependent teardown and reverts both subtree consumers back to base.
  gate_unload.store(true, Ordering::SeqCst);
  let dispose_task = tokio::spawn(async move { ov.dispose().await });
  unload_entered.notified().await;
  assert!(!dispose_task.is_finished(), "override disposal must wait for dependent async teardown");
  allow_unload.notify_one();
  dispose_task.await.unwrap().unwrap();

  sub_applied.notified().await;
  sub_fiber.await_active().await.unwrap();
  late_applied.notified().await;
  late_fiber.await_active().await.unwrap();

  assert_eq!(*sub_seen.lock().unwrap(), vec!["base", "override", "base"]);
  assert_eq!(*late_seen.lock().unwrap(), vec!["override", "base"]);
  assert_eq!(*sibling_seen.lock().unwrap(), vec!["base"]);
}

#[tokio::test]
async fn service_override_check_false_shadows_base_and_reverts_on_dispose() {
  struct CheckedOvSvc(u32);
  impl Service for CheckedOvSvc {
    const NAME: &'static str = "reg.ov.checked";
    const HAS_CHECK: bool = true;
    type Metadata = ();
    fn check(&self, _ctx: &Context) -> bool {
      self.0 > 0
    }
  }

  let root = Context::new();
  let _base = root.provide(Arc::new(CheckedOvSvc(1))).unwrap();

  let seen = Arc::new(Mutex::new(Vec::<u32>::new()));
  let applied = Arc::new(tokio::sync::Notify::new());
  let (sn, ap) = (Arc::clone(&seen), Arc::clone(&applied));
  let child = root
    .use_component(
      Component::new(move |ctx| {
        sn.lock().unwrap().push(ctx.service::<CheckedOvSvc>()?.0);
        ap.notify_one();
        Ok(EffectOutput::None)
      })
      .with_inject([CheckedOvSvc::NAME]),
    )
    .unwrap();
  child.await_active().await.unwrap();
  applied.notified().await;
  assert_eq!(*seen.lock().unwrap(), vec![1]);

  // Override whose `check` returns false falls back to the passing base provider, keeping consumer Active.
  let bad_ov = root.override_service(Arc::new(CheckedOvSvc(0))).unwrap();
  assert_eq!(child.settle().await.state(), FiberState::Active);
  assert_eq!(root.service::<CheckedOvSvc>().unwrap().0, 1);

  // A passing override takes precedence over the base provider and reverts on disposal.
  let good_ov = root.override_service(Arc::new(CheckedOvSvc(2))).unwrap();
  applied.notified().await;
  child.await_active().await.unwrap();
  assert_eq!(*seen.lock().unwrap(), vec![1, 2]);

  good_ov.dispose().await.unwrap();
  applied.notified().await;
  child.await_active().await.unwrap();
  assert_eq!(*seen.lock().unwrap(), vec![1, 2, 1]);
  bad_ov.dispose().await.unwrap();
}

#[tokio::test]
async fn nested_subtree_service_overrides_nearest_active_ancestor_wins() {
  struct NestedOvSvc(&'static str);
  cordis_core::impl_service!(NestedOvSvc => "reg.ov.nested");

  let root = Context::new();
  let _base = root.provide(Arc::new(NestedOvSvc("base"))).unwrap();

  async fn mount_scope(parent: &Context) -> Context {
    let slot = Arc::new(Mutex::new(None));
    let s = Arc::clone(&slot);
    let f = parent
      .use_component(Component::new(move |ctx| {
        *s.lock().unwrap() = Some(ctx);
        Ok(EffectOutput::None)
      }))
      .unwrap();
    f.await_active().await.unwrap();
    slot.lock().unwrap().take().unwrap()
  }

  let mid = mount_scope(&root).await;
  let inner = mount_scope(&mid).await;

  let leaf_seen = Arc::new(Mutex::new(Vec::<&'static str>::new()));
  let leaf_applied = Arc::new(tokio::sync::Notify::new());
  let (ls, la) = (Arc::clone(&leaf_seen), Arc::clone(&leaf_applied));
  let leaf = inner
    .use_component(
      Component::new(move |ctx| {
        ls.lock().unwrap().push(ctx.service::<NestedOvSvc>()?.0);
        la.notify_one();
        Ok(EffectOutput::None)
      })
      .with_inject([NestedOvSvc::NAME]),
    )
    .unwrap();
  leaf.await_active().await.unwrap();
  leaf_applied.notified().await;
  assert_eq!(*leaf_seen.lock().unwrap(), vec!["base"]);

  // Outer subtree override on `mid` takes precedence over `root` base.
  let ov_mid = mid.override_service(Arc::new(NestedOvSvc("mid"))).unwrap();
  leaf_applied.notified().await;
  leaf.await_active().await.unwrap();
  assert_eq!(*leaf_seen.lock().unwrap(), vec!["base", "mid"]);

  // Inner subtree override on `inner` takes precedence over `mid`.
  let ov_inner = inner.override_service(Arc::new(NestedOvSvc("inner"))).unwrap();
  leaf_applied.notified().await;
  leaf.await_active().await.unwrap();
  assert_eq!(*leaf_seen.lock().unwrap(), vec!["base", "mid", "inner"]);

  // Disposing `inner` reverts `leaf` back to `mid`.
  ov_inner.dispose().await.unwrap();
  leaf_applied.notified().await;
  leaf.await_active().await.unwrap();
  assert_eq!(*leaf_seen.lock().unwrap(), vec!["base", "mid", "inner", "mid"]);

  // Re-installing an inner override, then disposing `mid` first leaves `leaf` on `inner2`,
  // and disposing `inner2` reverts `leaf` directly back to `base`.
  let ov_inner2 = inner.override_service(Arc::new(NestedOvSvc("inner2"))).unwrap();
  leaf_applied.notified().await;
  leaf.await_active().await.unwrap();
  assert_eq!(*leaf_seen.lock().unwrap(), vec!["base", "mid", "inner", "mid", "inner2"]);

  ov_mid.dispose().await.unwrap();
  leaf.settle().await;
  assert_eq!(*leaf_seen.lock().unwrap(), vec!["base", "mid", "inner", "mid", "inner2"]);

  ov_inner2.dispose().await.unwrap();
  leaf_applied.notified().await;
  leaf.await_active().await.unwrap();
  assert_eq!(*leaf_seen.lock().unwrap(), vec!["base", "mid", "inner", "mid", "inner2", "base"]);
}

#[test]
fn eventbus_trace_drop_eviction_preserves_evicted_epoch_and_parent_scope() {
  use cordis_core::{EventKey, RootHandle, SyncMode};

  struct DropEvictEv;
  impl EventKey for DropEvictEv {
    const NAME: &'static str = "reg/trace-drop-evict";
    type Mode = SyncMode;
    type Payload = u32;
    type Output = ();
  }

  let root = RootHandle::new();
  let _l = root.on_default::<DropEvictEv, _>(|_| Ok(())).unwrap();
  root.set_event_trace_limit(1);
  root.set_event_tracing(true);
  // Keep an active session so clear_event_trace advances trace_epoch rather than resetting buffers.
  let session = root.trace_events();

  let branch_a = root.with_child_scope();
  let branch_b = root.with_child_scope();

  // Fill dropped_log (4096) + dropped_by_origin (4096) with distinct child scopes under branch_a in epoch 1.
  // Total emits in epoch 1 = 1 (retained in dispatches) + 4096 (dropped_log) + 4096 (dropped_by_origin) = 8193.
  for i in 0..8193u32 {
    let leaf = branch_a.with_child_scope();
    leaf.emit::<DropEvictEv>(&i).unwrap();
  }

  // Advance manual trace epoch while session keeps epoch 1 alive in dropped_by_origin.
  root.clear_event_trace();

  // Emit 16 dispatches in distinct child scopes under branch_b in epoch 2.
  // Each new origin overflows dropped_by_origin (> 4096) and evicts an epoch-1 branch_a origin.
  const BRANCH_B_EMITS: u64 = 16;
  for i in 0..BRANCH_B_EMITS as u32 {
    let leaf = branch_b.with_child_scope();
    leaf.emit::<DropEvictEv>(&i).unwrap();
  }

  // branch_b's manual report (epoch >= 2, scope = branch_b) must only reflect branch_b's own drops,
  // never the evicted epoch-1 branch_a counts.
  let rep_b = branch_b.event_trace_report();
  assert_eq!(rep_b.dispatches.len(), 1);
  assert_eq!(rep_b.dropped_dispatches, BRANCH_B_EMITS - 1, "evicted epoch-1 branch_a drops leaked into epoch-2 branch_b report");

  // Session started before epoch 1 still accounts for every dropped dispatch across both branches.
  let rep_session = session.report();
  assert_eq!(rep_session.dispatches.len(), 1);
  assert_eq!(rep_session.dropped_dispatches, 8193 + BRANCH_B_EMITS - 1);
}

#[tokio::test]
async fn eventbus_cascade_trace_isolates_outer_panic_after_catching_child_panic() {
  use cordis_core::EventKey;
  use futures_util::FutureExt;
  use std::panic::AssertUnwindSafe;

  struct CascadeCatchEv;
  impl EventKey for CascadeCatchEv {
    const NAME: &'static str = "reg/cascade-catch-unwind";
    type Mode = AsyncCascadeMode;
    type Payload = &'static str;
    type Output = u32;
  }

  // Case 1: outer wraps `async { next().await }` in catch_unwind (TrackedNextFut dropped while panicking),
  // catches child panic, and then panics itself.
  let root = Context::new();
  let _outer = root
    .on_cascade_async::<CascadeCatchEv, _>(
      |_p, next| {
        Box::pin(async move {
          let caught = AssertUnwindSafe(async { next().await }).catch_unwind().await;
          assert!(caught.is_err());
          panic!("outer-boom-wrapped");
        })
      },
      EventOptions::default().with_priority(1).with_label("outer"),
    )
    .unwrap();
  let _child = root
    .on_cascade_async::<CascadeCatchEv, _>(
      |_p, _next| {
        Box::pin(async move {
          panic!("child-boom-wrapped");
        })
      },
      EventOptions::default().with_priority(2).with_label("child"),
    )
    .unwrap();

  let (res, report) = root.cascade_async_traced::<CascadeCatchEv, _>(Arc::new("case1"), || Box::pin(std::future::ready(Ok(1u32)))).await;
  assert!(res.is_err());
  let outer_trace = report.called.iter().find(|t| t.label.as_deref() == Some("outer")).expect("outer trace");
  let child_trace = report.called.iter().find(|t| t.label.as_deref() == Some("child")).expect("child trace");
  assert!(child_trace.error.as_deref().is_some_and(|e| e.contains("child-boom-wrapped")), "child error: {:?}", child_trace.error);
  assert!(outer_trace.error.as_deref().is_some_and(|e| e.contains("outer-boom-wrapped")), "outer error: {:?}", outer_trace.error);

  // Case 2: outer holds `let mut f = next()` across catch_unwind, drops `f` normally, then panics itself.
  let root2 = Context::new();
  let _outer2 = root2
    .on_cascade_async::<CascadeCatchEv, _>(
      |_p, next| {
        Box::pin(async move {
          let mut f = next();
          let caught = AssertUnwindSafe(&mut f).catch_unwind().await;
          assert!(caught.is_err());
          drop(f);
          panic!("outer-boom-held");
        })
      },
      EventOptions::default().with_priority(1).with_label("outer"),
    )
    .unwrap();
  let _child2 = root2
    .on_cascade_async::<CascadeCatchEv, _>(
      |_p, _next| {
        Box::pin(async move {
          panic!("child-boom-held");
        })
      },
      EventOptions::default().with_priority(2).with_label("child"),
    )
    .unwrap();

  let (res2, report2) = root2.cascade_async_traced::<CascadeCatchEv, _>(Arc::new("case2"), || Box::pin(std::future::ready(Ok(2u32)))).await;
  assert!(res2.is_err());
  let outer_trace2 = report2.called.iter().find(|t| t.label.as_deref() == Some("outer")).expect("outer trace");
  let child_trace2 = report2.called.iter().find(|t| t.label.as_deref() == Some("child")).expect("child trace");
  assert!(child_trace2.error.as_deref().is_some_and(|e| e.contains("child-boom-held")), "child error: {:?}", child_trace2.error);
  assert!(outer_trace2.error.as_deref().is_some_and(|e| e.contains("outer-boom-held")), "outer error: {:?}", outer_trace2.error);

  // Case 3: outer does NOT catch child panic — child panic propagates through outer without double-blaming outer.
  let root3 = Context::new();
  let _outer3 = root3.on_cascade_async::<CascadeCatchEv, _>(|_p, next| Box::pin(async move { next().await }), EventOptions::default().with_priority(1).with_label("outer")).unwrap();
  let _child3 = root3
    .on_cascade_async::<CascadeCatchEv, _>(
      |_p, _next| {
        Box::pin(async move {
          panic!("child-propagate");
        })
      },
      EventOptions::default().with_priority(2).with_label("child"),
    )
    .unwrap();

  let (res3, report3) = root3.cascade_async_traced::<CascadeCatchEv, _>(Arc::new("case3"), || Box::pin(std::future::ready(Ok(3u32)))).await;
  assert!(res3.is_err());
  let outer_trace3 = report3.called.iter().find(|t| t.label.as_deref() == Some("outer")).expect("outer trace");
  let child_trace3 = report3.called.iter().find(|t| t.label.as_deref() == Some("child")).expect("child trace");
  assert!(child_trace3.error.as_deref().is_some_and(|e| e.contains("child-propagate")), "child error: {:?}", child_trace3.error);
  assert_eq!(outer_trace3.error, None, "propagated child panic should not be misattributed to outer");
}

#[tokio::test]
async fn eventbus_wildcard_cache_sync_does_not_resurrect_disposed_async_wildcard() {
  use cordis_core::{AsyncMode, EventKey, SyncMode};

  struct WildSyncIsoEv;
  impl EventKey for WildSyncIsoEv {
    const NAME: &'static str = "iso/wild-mode";
    type Mode = SyncMode;
    type Payload = u32;
    type Output = ();
  }
  struct WildAsyncIsoEv;
  impl EventKey for WildAsyncIsoEv {
    const NAME: &'static str = "iso/wild-mode";
    type Mode = AsyncMode;
    type Payload = u32;
    type Output = ();
  }

  let root = Context::new();
  let _exact = root.on_default::<WildSyncIsoEv, _>(|_| Ok(())).unwrap();
  let sync_hits = Arc::new(AtomicUsize::new(0));
  let sh = Arc::clone(&sync_hits);
  let _sync_wild = root
    .on_pattern_default("iso/*", move |_| {
      sh.fetch_add(1, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();

  let async_sentinel = Arc::new(());
  let async_weak = Arc::downgrade(&async_sentinel);
  let async_hits = Arc::new(AtomicUsize::new(0));
  let ah = Arc::clone(&async_hits);
  let d_async = root
    .on_pattern_async_default("iso/*", move |_| {
      let _keep = Arc::clone(&async_sentinel);
      let ah = Arc::clone(&ah);
      async move {
        ah.fetch_add(1, Ordering::Relaxed);
        Ok(())
      }
    })
    .unwrap();

  // Populate async wildcard cache on the shared HookSnap (exact sync listener triggers mismatch error,
  // while the async wildcard listener still executes and populates wild_cache[1]).
  let _ = root.emit_async::<WildAsyncIsoEv>(Arc::new(1)).await;
  assert_eq!(async_hits.load(Ordering::Relaxed), 1);

  // Dispose async wildcard listener, then run sync emit which populates/uses the sync wildcard cache.
  d_async.dispose_sync().unwrap();
  root.emit::<WildSyncIsoEv>(&2).unwrap();
  assert_eq!(sync_hits.load(Ordering::Relaxed), 2);
  assert_eq!(async_weak.strong_count(), 0, "disposed async wildcard closure must not be retained by wildcard caches");

  // Subsequent async emit must not see the disposed async wildcard.
  let _ = root.emit_async::<WildAsyncIsoEv>(Arc::new(3)).await;
  assert_eq!(async_hits.load(Ordering::Relaxed), 1);
  assert_eq!(async_weak.strong_count(), 0);
}

#[test]
fn context_scope_guard_out_of_order_drop_preserves_outer_context() {
  let root = Context::new();
  let ctx_a = root.with_child_scope();
  let ctx_b = root.with_child_scope();

  assert!(Context::try_current().is_none());
  let g_a = ctx_a.enter_scope();
  assert_eq!(Context::current().unwrap().scope_tag(), ctx_a.scope_tag());
  let g_b = ctx_b.enter_scope();
  assert_eq!(Context::current().unwrap().scope_tag(), ctx_b.scope_tag());

  // Drop outer guard while inner guard is still active.
  drop(g_a);
  assert_eq!(Context::current().unwrap().scope_tag(), ctx_b.scope_tag(), "dropping outer guard out-of-order must not pop inner guard");

  drop(g_b);
  assert!(Context::try_current().is_none(), "ambient stack must be empty after both guards drop");
}

#[tokio::test]
async fn run_in_scope_async_precedence_uses_poll_time_sequence() {
  let root = Context::new();
  let ctx_a = root.with_child_scope();
  let ctx_b = root.with_child_scope();

  // Construct the future BEFORE entering the sync guard for ctx_b.
  let fut = ctx_a.run_in_scope(async { Context::try_current() });

  // Poll the future while ctx_b's sync guard is active; poll-time seq must win for ctx_a.
  let observed = {
    let _g_b = ctx_b.enter_scope();
    assert_eq!(Context::current().unwrap().scope_tag(), ctx_b.scope_tag());
    let inside = fut.await;
    assert_eq!(Context::current().unwrap().scope_tag(), ctx_b.scope_tag());
    inside
  };

  assert_eq!(observed.as_ref().map(|c| c.scope_tag()), Some(ctx_a.scope_tag()), "run_in_scope polled inside a sync guard must see its own context");
  assert!(Context::try_current().is_none());
}

#[tokio::test]
async fn try_provide_registers_atomically_when_absent_without_error_or_reload() {
  use std::sync::Barrier;

  #[derive(Debug)]
  struct TrySvc(u32);
  impl Service for TrySvc {
    const NAME: &'static str = "try-provide-svc";
    type Metadata = ();
  }

  let root = Context::new();
  let d1 = root.try_provide(Arc::new(TrySvc(1))).unwrap().expect("first try_provide must register");
  assert_eq!(root.service::<TrySvc>().unwrap().0, 1);

  // Second try_provide returns Ok(None) without AlreadyRegistered error or mutating value.
  assert!(root.try_provide(Arc::new(TrySvc(2))).unwrap().is_none());
  assert_eq!(root.service::<TrySvc>().unwrap().0, 1);

  // Named try_provide behaves identically.
  let dn1 = root.try_provide_named("try-named", Arc::new(10u32)).unwrap().expect("first named try_provide");
  assert!(root.try_provide_named("try-named", Arc::new(20u32)).unwrap().is_none());
  assert_eq!(*root.get_named::<u32>("try-named").unwrap(), 10);

  // Private try_provide isolates to child fiber subtree and returns Ok(None) on duplicate.
  #[derive(Debug)]
  struct PrivTrySvc(u32);
  impl Service for PrivTrySvc {
    const NAME: &'static str = "try-provide-priv-svc";
    type Metadata = ();
  }

  let captured = Arc::new(std::sync::Mutex::new(None));
  let cap = Arc::clone(&captured);
  let _child_fiber = root
    .use_component(
      Component::new(move |ctx| {
        *cap.lock().unwrap() = Some(ctx);
        Ok(EffectOutput::None)
      })
      .with_name("try-priv-child"),
    )
    .unwrap();
  let child_ctx = captured.lock().unwrap().take().expect("child fiber context");
  let dp1 = child_ctx.try_provide_private(Arc::new(PrivTrySvc(99))).unwrap().expect("private try_provide");
  assert!(child_ctx.try_provide_private(Arc::new(PrivTrySvc(100))).unwrap().is_none());
  assert_eq!(child_ctx.service::<PrivTrySvc>().unwrap().0, 99);
  assert!(matches!(root.service::<PrivTrySvc>(), Err(CoreError::NotProvided(_))));

  dp1.dispose().await.unwrap();
  dn1.dispose().await.unwrap();
  d1.dispose().await.unwrap();

  // After disposal, try_provide succeeds again.
  let d3 = root.try_provide(Arc::new(TrySvc(3))).unwrap().expect("try_provide after dispose");
  assert_eq!(root.service::<TrySvc>().unwrap().0, 3);
  d3.dispose().await.unwrap();

  // Multi-threaded race: exactly one thread wins, zero errors.
  let barrier = Arc::new(Barrier::new(8));
  let winners = Arc::new(AtomicUsize::new(0));
  let mut handles = Vec::new();
  for i in 0..8u32 {
    let ctx = root.clone();
    let b = Arc::clone(&barrier);
    let w = Arc::clone(&winners);
    handles.push(std::thread::spawn(move || {
      b.wait();
      match ctx.try_provide(Arc::new(TrySvc(100 + i))) {
        Ok(Some(d)) => {
          w.fetch_add(1, Ordering::Relaxed);
          Some(d)
        }
        Ok(None) => None,
        Err(e) => panic!("try_provide must not error on contention: {e}"),
      }
    }));
  }
  let mut disps = Vec::new();
  for h in handles {
    if let Some(d) = h.join().unwrap() {
      disps.push(d);
    }
  }
  assert_eq!(winners.load(Ordering::Relaxed), 1, "exactly one contender must win try_provide");
  assert_eq!(disps.len(), 1);
  for d in disps {
    d.dispose().await.unwrap();
  }
}

#[tokio::test]
async fn wildcard_non_root_cannot_intercept_internal_events() {
  use cordis_core::{AsyncMode, EventKey, SyncMode};

  struct InternalAuditSync;
  impl EventKey for InternalAuditSync {
    const NAME: &'static str = "internal/audit-sync";
    type Mode = SyncMode;
    type Payload = u32;
    type Output = ();
  }
  struct InternalAuditAsync;
  impl EventKey for InternalAuditAsync {
    const NAME: &'static str = "internal/audit-async";
    type Mode = AsyncMode;
    type Payload = u32;
    type Output = ();
  }

  let root = Context::new();
  let child_ctx = root.with_child_scope();

  let child_hits = Arc::new(AtomicUsize::new(0));
  let ch1 = Arc::clone(&child_hits);
  let _c_any = child_ctx
    .on_any_default(move |_| {
      ch1.fetch_add(1, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();
  let ch2 = Arc::clone(&child_hits);
  let _c_pat = child_ctx
    .on_pattern_default("*/*", move |_| {
      ch2.fetch_add(1, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();
  let ch3 = Arc::clone(&child_hits);
  let _c_async = child_ctx
    .on_any_async_default(move |_| {
      let ch3 = Arc::clone(&ch3);
      async move {
        ch3.fetch_add(1, Ordering::Relaxed);
        Ok(())
      }
    })
    .unwrap();

  let root_hits = Arc::new(AtomicUsize::new(0));
  let rh1 = Arc::clone(&root_hits);
  let _r_any = root
    .on_any_default(move |ev| {
      if ev.name == InternalAuditSync::NAME || ev.name == InternalAuditAsync::NAME {
        rh1.fetch_add(1, Ordering::Relaxed);
      }
      Ok(())
    })
    .unwrap();

  root.emit::<InternalAuditSync>(&1).unwrap();
  root.emit_async::<InternalAuditAsync>(Arc::new(2)).await.unwrap();

  assert_eq!(child_hits.load(Ordering::Relaxed), 0, "non-root wildcard listeners must never intercept internal/* events");
  assert_eq!(root_hits.load(Ordering::Relaxed), 2, "root wildcard listener should still receive internal/* events");
  assert!(!child_ctx.has_hooks(InternalAuditSync::NAME));
  assert_eq!(child_ctx.listener_count(InternalAuditSync::NAME), 0);
}

#[test]
fn bail_with_skips_closure_and_wildcard_trace_when_only_wildcards_exist() {
  use cordis_core::{EventKey, RootHandle, SyncMode};

  struct BailWildOnlyEv;
  impl EventKey for BailWildOnlyEv {
    const NAME: &'static str = "bail/wild-only";
    type Mode = SyncMode;
    type Payload = u32;
    type Output = Option<u32>;
  }

  let root = RootHandle::new();
  root.set_event_tracing(true);
  let _wild = root.on_any_default(|_| Ok(())).unwrap();

  let closure_calls = Arc::new(AtomicUsize::new(0));
  let cc = Arc::clone(&closure_calls);
  let res = root
    .bail_with::<BailWildOnlyEv, _>(|| {
      cc.fetch_add(1, Ordering::Relaxed);
      42
    })
    .unwrap();

  assert_eq!(res, None);
  assert_eq!(closure_calls.load(Ordering::Relaxed), 0, "bail_with must not evaluate payload closure when only wildcards exist");

  let report = root.event_trace_report();
  assert!(report.dispatches.iter().flat_map(|d| d.skipped.iter()).all(|s| !s.wildcard), "bail_with must not record skipped wildcards: {:?}", report.dispatches);
}

#[test]
fn trace_overflow_eviction_preserves_dropped_counts_for_child_scopes() {
  use cordis_core::{EventKey, RootHandle, SyncMode};

  struct TraceFloodEv;
  impl EventKey for TraceFloodEv {
    const NAME: &'static str = "trace/flood";
    type Mode = SyncMode;
    type Payload = ();
    type Output = ();
  }

  let root = RootHandle::new();
  root.set_event_trace_limit(1);
  root.set_event_tracing(true);

  let child_ctx = root.with_child_scope();
  let _session = root.trace_events();

  // Emit enough dispatches across distinct scopes/epochs to force overflow map eviction
  // (MAX_DROPPED_TRACE_LOG = 4096, MAX_DROPPED_TRACE_ORIGINS = 4096).
  for _ in 0..4200u32 {
    let sub = root.with_child_scope();
    sub.emit::<TraceFloodEv>(&()).unwrap();
  }
  // Also emit from child_ctx and push past dropped_log + overflow.
  child_ctx.emit::<TraceFloodEv>(&()).unwrap();
  for _ in 0..4200u32 {
    root.emit::<TraceFloodEv>(&()).unwrap();
  }

  let child_rep = child_ctx.event_trace_report();
  assert!(child_rep.dropped_dispatches > 0, "child scope must preserve non-zero dropped_dispatches after overflow eviction");
  assert!(child_rep.is_truncated());
}

#[tokio::test]
async fn cascade_async_traced_preserves_outer_panic_with_identical_static_string() {
  use cordis_core::{AsyncCascadeMode, EventKey};
  use futures_util::FutureExt;

  struct CascadeSameStrEv;
  impl EventKey for CascadeSameStrEv {
    const NAME: &'static str = "cascade/same-static-str";
    type Mode = AsyncCascadeMode;
    type Payload = ();
    type Output = u32;
  }

  let root = Context::new();
  let _outer = root
    .on_cascade_async::<CascadeSameStrEv, _>(
      |_, next| {
        Box::pin(async move {
          let caught = std::panic::AssertUnwindSafe(next()).catch_unwind().await;
          assert!(caught.is_err());
          tokio::task::yield_now().await;
          panic!("identical-static-boom");
        })
      },
      EventOptions::default().with_priority(1).with_label("outer"),
    )
    .unwrap();
  let _inner_mw = root
    .on_cascade_async::<CascadeSameStrEv, _>(
      |_, _next| {
        Box::pin(async move {
          panic!("identical-static-boom");
        })
      },
      EventOptions::default().with_priority(2).with_label("inner-mw"),
    )
    .unwrap();

  let (res, report) = root.cascade_async_traced::<CascadeSameStrEv, _>(Arc::new(()), || Box::pin(std::future::ready(Ok(1)))).await;
  assert!(res.is_err());
  let outer_trace = report.called.iter().find(|t| t.label.as_deref() == Some("outer")).expect("outer trace");
  let inner_trace = report.called.iter().find(|t| t.label.as_deref() == Some("inner-mw")).expect("inner-mw trace");
  assert!(inner_trace.error.as_deref().is_some_and(|e| e.contains("identical-static-boom")));
  assert!(outer_trace.error.as_deref().is_some_and(|e| e.contains("identical-static-boom")), "outer middleware panic with identical static string must not be lost: {:?}", outer_trace.error);
}

#[test]
fn event_shard_unregistered_lookup_flushes_pending_inserts_cleanly() {
  use cordis_core::{EventKey, SyncMode};

  struct RegEv;
  impl EventKey for RegEv {
    const NAME: &'static str = "shard-flush/registered";
    type Mode = SyncMode;
    type Payload = u32;
    type Output = ();
  }
  struct UnregEv;
  impl EventKey for UnregEv {
    const NAME: &'static str = "shard-flush/unregistered";
    type Mode = SyncMode;
    type Payload = u32;
    type Output = ();
  }

  let root = Context::new();
  let hits = Arc::new(AtomicUsize::new(0));
  let h = Arc::clone(&hits);
  let _d = root
    .on_default::<RegEv, _>(move |v| {
      h.fetch_add(*v as usize, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();

  // Repeatedly query/emit unregistered topic before ever emitting RegEv.
  for _ in 0..100 {
    assert!(!root.has_hooks(UnregEv::NAME));
    root.emit::<UnregEv>(&1).unwrap();
  }
  // Registered event must still fire properly.
  root.emit::<RegEv>(&7).unwrap();
  assert_eq!(hits.load(Ordering::Relaxed), 7);
}
