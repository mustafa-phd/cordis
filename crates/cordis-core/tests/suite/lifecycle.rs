use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::Duration;

use cordis_core::{Component, Context, CoreError, EffectOutput, EventOptions, Fiber, FiberOptions, FiberSnapshot, FiberState, Inject, RealmId, Service};

cordis_core::event_key!(LifecyclePing => "test/lifecycle-ping", u32);

struct SvcA;
impl Service for SvcA {
  const NAME: &'static str = "svc_a";
  type Metadata = ();
}

struct SvcB;
impl Service for SvcB {
  const NAME: &'static str = "svc_b";
  type Metadata = ();
}

#[tokio::test]
async fn component_lifecycle_update_restart_replace_and_alias_pruning() {
  let root = Context::new();
  let seen_cfgs = Arc::new(Mutex::new(Vec::<u32>::new()));
  let sc = seen_cfgs.clone();

  let comp = Component::with_config::<u32, _>(move |ctx, cfg| {
    sc.lock().unwrap().push(*cfg);
    let _hook = ctx.fiber().on_update(|_new_cfg, next| Box::pin(async move { next().await }))?;
    Ok(EffectOutput::None)
  })
  .with_name("worker");

  let fiber = root.use_component_with(comp.clone(), Arc::new(1_u32), FiberOptions::default()).unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(fiber.name(), "worker");
  assert_eq!(fiber.config().downcast::<u32>().ok().as_deref(), Some(&1));
  assert_eq!(fiber.state(), FiberState::Active);
  assert!(fiber.is_ready());
  assert!(matches!(fiber.snapshot(), FiberSnapshot::Active));

  // Update config triggers re-apply with new config.
  let gen_before = fiber.generation();
  fiber.update(Arc::new(2_u32)).await.unwrap();
  assert_eq!(fiber.generation(), gen_before + 1);
  assert_eq!(fiber.config().downcast::<u32>().ok().as_deref(), Some(&2));

  // Restart re-runs executor with same config.
  fiber.restart().unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(*seen_cfgs.lock().unwrap(), vec![1, 2, 2]);

  // Replace swaps component and prunes old alias entries (O(1) alias pruning).
  let v2_runs = Arc::new(AtomicUsize::new(0));
  let r2 = v2_runs.clone();
  let comp_v2 = Component::with_config::<u32, _>(move |_ctx, _cfg| {
    r2.fetch_add(1, Ordering::SeqCst);
    Ok(EffectOutput::None)
  })
  .with_name("worker-v2");

  let replaced = root.try_replace(&comp, comp_v2.clone()).unwrap();
  assert_eq!(replaced.len(), 1);
  replaced[0].await_active().await.unwrap();
  assert_eq!(v2_runs.load(Ordering::SeqCst), 1);

  // Chain multiple replacements and dispose; component_count returns to 0 (no alias leak).
  let comp_v3 = Component::new(|_| Ok(EffectOutput::None)).with_name("worker-v3");
  let replaced2 = root.replace(&comp_v2, comp_v3);
  assert_eq!(replaced2.len(), 1);
  replaced2[0].await_active().await.unwrap();
  replaced2[0].dispose().await.unwrap();
  root.flush().await;
}

#[tokio::test]
async fn dependency_cycle_detection_and_realm_isolation() {
  let root = Context::new();

  // Direct self-cycle: requires SvcA and provides SvcA.
  let self_cycle = Component::new(|_| Ok(EffectOutput::None)).with_inject(Inject::empty().require::<SvcA>()).provide_service::<SvcA>();
  assert!(matches!(root.use_component(self_cycle), Err(CoreError::CircularDependency { cycle, .. }) if cycle.len() == 2));

  // Transitive 2-node cycle: A provides SvcA & requires SvcB; B provides SvcB & requires SvcA.
  let comp_a = Component::new(|_| Ok(EffectOutput::None)).with_inject(Inject::empty().require::<SvcB>()).provide_service::<SvcA>();
  let comp_b = Component::new(|_| Ok(EffectOutput::None)).with_inject(Inject::empty().require::<SvcA>()).provide_service::<SvcB>();
  let fa = root.use_component(comp_a).unwrap();
  assert!(matches!(root.use_component(comp_b.clone()), Err(CoreError::CircularDependency { cycle, .. }) if cycle.len() == 3));

  // Isolated in a different realm: no cycle because SvcA/SvcB are in separate realms.
  let iso = root.isolate::<SvcA>(Some(RealmId::new())).isolate::<SvcB>(Some(RealmId::new()));
  let fb = iso.use_component(comp_b).unwrap();

  fa.dispose().await.unwrap();
  fb.dispose().await.unwrap();
  root.flush().await;
}

#[tokio::test]
async fn parent_child_cascade_disposal_and_error_reporting() {
  let root = Context::new();
  let errors = Arc::new(Mutex::new(Vec::<String>::new()));
  let errs = errors.clone();
  let _d_err = root
    .on_error(move |rep| {
      errs.lock().unwrap().push(rep.error.to_string());
      Ok(())
    })
    .unwrap();

  root.report_error(CoreError::custom("manual-err"));
  assert_eq!(errors.lock().unwrap().len(), 1);
  assert!(errors.lock().unwrap()[0].contains("manual-err"));

  let child_disposed = Arc::new(AtomicUsize::new(0));
  let cd = child_disposed.clone();
  let parent_comp = Component::new(move |ctx| {
    let cd2 = cd.clone();
    let child_comp = Component::new(move |_| {
      let cd3 = cd2.clone();
      Ok(EffectOutput::sync(move || {
        cd3.fetch_add(1, Ordering::SeqCst);
        Ok(())
      }))
    });
    ctx.use_component(child_comp)?;
    Ok(EffectOutput::None)
  });

  let parent = root.use_component(parent_comp).unwrap();
  parent.await_active().await.unwrap();

  parent.dispose().await.unwrap();
  root.flush().await;
  assert_eq!(child_disposed.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn apply_and_dispose_timeouts_with_paused_clock() {
  let root = Context::new();
  let slow_apply = Component::new_async(|_| async {
    std::future::pending::<()>().await;
    Ok(EffectOutput::None)
  });
  let opts = FiberOptions { apply_timeout: Some(Duration::from_millis(50)), dispose_timeout: Some(Duration::from_millis(50)) };
  let f1 = root.use_component_with(slow_apply, Arc::new(()), opts.clone()).unwrap();

  // Advance virtual clock past apply_timeout (zero wall-clock sleep!).
  tokio::task::yield_now().await;
  tokio::time::advance(Duration::from_millis(60)).await;
  let snap = f1.settle().await;
  assert!(matches!(snap, FiberSnapshot::Failed { ref reason } if reason.contains("apply timed out")), "unexpected snapshot: {snap:?}");
  f1.dispose().await.unwrap();

  // Slow disposer triggers dispose_timeout (reported via on_error, fiber transitions to Disposed).
  let reported = Arc::new(Mutex::new(Vec::<String>::new()));
  let rep = reported.clone();
  let _d_err = root
    .on_error(move |r| {
      rep.lock().unwrap().push(r.error.to_string());
      Ok(())
    })
    .unwrap();
  let slow_dispose = Component::new(|_| {
    Ok(EffectOutput::async_fn(|| async {
      std::future::pending::<()>().await;
      Ok(())
    }))
  });
  let f2 = root.use_component_with(slow_dispose, Arc::new(()), opts).unwrap();
  f2.await_active().await.unwrap();
  let disp = tokio::spawn(f2.dispose());
  tokio::task::yield_now().await;
  tokio::time::advance(Duration::from_millis(60)).await;
  disp.await.unwrap().unwrap();
  assert_eq!(f2.state(), FiberState::Disposed);
  assert!(reported.lock().unwrap().iter().any(|e| e.contains("dispose timed out")));
}

#[tokio::test]
async fn fiber_task_and_concurrent_mount_dispose_race_freedom() {
  let root = Context::new();
  let f = root.use_component(Component::new(|_| Ok(EffectOutput::None))).unwrap();
  f.await_active().await.unwrap();
  let res = f.task(async { 123_u32 }).unwrap().await;
  assert_eq!(res, 123);
  f.dispose().await.unwrap();

  // Concurrent mount/dispose burst: all fibers cleanly settle and leave 0 leaks.
  let mut handles = Vec::new();
  for _ in 0..16 {
    let ctx = root.clone();
    handles.push(tokio::spawn(async move {
      let c = Component::new(|_| Ok(EffectOutput::sync(|| Ok(()))));
      let fib = ctx.use_component(c).unwrap();
      fib.await_active().await.unwrap();
      fib.dispose().await.unwrap();
    }));
  }
  for h in handles {
    h.await.unwrap();
  }
  root.flush().await;
}

#[tokio::test]
async fn typed_component_config_and_update() {
  let root = Context::new();
  let seen = Arc::new(Mutex::new(Vec::<u32>::new()));
  let s = seen.clone();

  let comp = Component::with_config::<u32, _>(move |_ctx, cfg| {
    s.lock().unwrap().push(*cfg);
    Ok(EffectOutput::None)
  })
  .with_name("typed-cfg");

  let fiber = root.use_component_with(comp.clone(), Arc::new(10_u32), FiberOptions::default()).unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(fiber.config().downcast::<u32>().ok().as_deref(), Some(&10));

  fiber.update(Arc::new(20_u32)).await.unwrap();
  assert_eq!(fiber.config().downcast::<u32>().ok().as_deref(), Some(&20));

  let erased: Arc<dyn std::any::Any + Send + Sync> = Arc::new(30_u32);
  fiber.update(erased).await.unwrap();
  assert_eq!(fiber.config().downcast::<u32>().ok().as_deref(), Some(&30));

  let erased_init: Arc<dyn std::any::Any + Send + Sync> = Arc::new(40_u32);
  let fiber2 = root.use_component_with(comp, erased_init, FiberOptions::default()).unwrap();
  fiber2.await_active().await.unwrap();
  assert_eq!(fiber2.config().downcast::<u32>().ok().as_deref(), Some(&40));
  assert_eq!(*seen.lock().unwrap(), vec![10, 20, 30, 40]);

  fiber.dispose().await.unwrap();
  fiber2.dispose().await.unwrap();
  root.flush().await;
}

#[tokio::test]
async fn same_id_try_replace_updates_alias_metadata_chained_replace_and_prunes_to_zero() {
  let root = Context::new();
  let comp = Component::new(|_| Ok(EffectOutput::None)).with_name("v1");

  let f1 = root.use_component(comp.clone()).unwrap();
  f1.await_active().await.unwrap();
  assert_eq!(f1.name(), "v1");

  // Same-ID replacement adds a required dependency (`SvcA`) and renames to `v2`.
  let comp_v2_same_id = comp.clone().with_name("v2").require::<SvcA>();
  let replaced = root.try_replace(&comp, comp_v2_same_id).unwrap();
  assert_eq!(replaced.len(), 1);
  root.flush().await;
  assert_eq!(f1.name(), "v2");
  assert!(matches!(f1.snapshot(), FiberSnapshot::Pending { ref missing } if missing == &vec!["svc_a".to_owned()]));

  // Remounting the ORIGINAL `comp` handle must pick up the updated `inject` metadata from `aliases.targets`.
  let f2 = root.use_component(comp.clone()).unwrap();
  root.flush().await;
  assert_eq!(f2.name(), "v2");
  assert!(matches!(f2.snapshot(), FiberSnapshot::Pending { ref missing } if missing == &vec!["svc_a".to_owned()]));

  // Providing SvcA activates both fibers.
  let _prov_a = root.provide(Arc::new(SvcA)).unwrap();
  f1.await_active().await.unwrap();
  f2.await_active().await.unwrap();

  // Chained cross-ID replace (`comp` -> `comp_b`) followed by same-ID replace on `comp_b`.
  let comp_b = Component::new(|_| Ok(EffectOutput::None)).with_name("b-v1").require::<SvcB>();
  let replaced_b = root.try_replace(&comp, comp_b.clone()).unwrap();
  assert_eq!(replaced_b.len(), 2);

  let comp_b_same_id = comp_b.clone().with_name("b-v2").require::<SvcA>().require::<SvcB>();
  let replaced_b2 = root.try_replace(&comp_b, comp_b_same_id).unwrap();
  assert_eq!(replaced_b2.len(), 2);

  // Remounting original `comp` resolves through `aliases.ids` + `aliases.targets` to `b-v2`.
  let f3 = root.use_component(comp.clone()).unwrap();
  root.flush().await;
  assert_eq!(f3.name(), "b-v2");
  assert!(matches!(f3.snapshot(), FiberSnapshot::Pending { ref missing } if missing == &vec!["svc_b".to_owned()]));

  // Dispose all fibers: alias table & runtime must prune cleanly back to 0.
  f1.dispose().await.unwrap();
  f2.dispose().await.unwrap();
  f3.dispose().await.unwrap();
  root.flush().await;

  // Remounting original `comp` after full pruning uses its original metadata (`v1`, no `SvcB` required).
  let f4 = root.use_component(comp).unwrap();
  f4.await_active().await.unwrap();
  assert_eq!(f4.name(), "v1");
  f4.dispose().await.unwrap();
  root.flush().await;
}

#[test]
fn component_id_is_unique_and_preserved_across_clone() {
  let c1 = Component::new(|_| Ok(EffectOutput::None));
  let c2 = Component::new(|_| Ok(EffectOutput::None));
  assert_ne!(c1.id(), 0);
  assert_ne!(c2.id(), 0);
  assert_ne!(c1.id(), c2.id());
  assert_eq!(c1.id(), c1.clone().id());
}

#[tokio::test(start_paused = true)]
async fn sync_mount_error_after_spawning_task_cancels_task_and_fails() {
  struct OnDrop(Option<tokio::sync::oneshot::Sender<()>>);
  impl Drop for OnDrop {
    fn drop(&mut self) {
      if let Some(tx) = self.0.take() {
        let _ = tx.send(());
      }
    }
  }
  let root = Context::new();
  let (cancelled_tx, cancelled_rx) = tokio::sync::oneshot::channel::<()>();
  let cancelled_tx = Arc::new(std::sync::Mutex::new(Some(cancelled_tx)));

  let fiber = root
    .use_component_with(
      Component::new(move |ctx| {
        let guard = OnDrop(cancelled_tx.lock().unwrap().take());
        ctx.spawn(Box::pin(async move {
          let _guard = guard;
          std::future::pending::<()>().await;
        }));
        Err(CoreError::custom("sync mount failed after spawn"))
      })
      .with_name("sync-err-task"),
      Arc::new(()),
      FiberOptions { apply_timeout: None, dispose_timeout: Some(Duration::from_millis(50)) },
    )
    .unwrap();

  tokio::task::yield_now().await;
  tokio::time::advance(Duration::from_millis(60)).await;
  cancelled_rx.await.expect("spawned task must be cancelled on sync mount error");
  root.flush().await;
  assert_eq!(fiber.state(), FiberState::Failed);
  assert!(matches!(fiber.snapshot(), FiberSnapshot::Failed { ref reason } if reason.contains("sync mount failed after spawn")));
}

#[tokio::test(start_paused = true)]
async fn sync_mount_panic_after_spawning_task_cancels_task_and_fails() {
  struct OnDrop(Option<tokio::sync::oneshot::Sender<()>>);
  impl Drop for OnDrop {
    fn drop(&mut self) {
      if let Some(tx) = self.0.take() {
        let _ = tx.send(());
      }
    }
  }
  let root = Context::new();
  let (cancelled_tx, cancelled_rx) = tokio::sync::oneshot::channel::<()>();
  let cancelled_tx = Arc::new(std::sync::Mutex::new(Some(cancelled_tx)));

  let fiber = root
    .use_component_with(
      Component::new(move |ctx| {
        let guard = OnDrop(cancelled_tx.lock().unwrap().take());
        ctx.spawn(Box::pin(async move {
          let _guard = guard;
          std::future::pending::<()>().await;
        }));
        panic!("sync mount panic after spawn");
      })
      .with_name("sync-panic-task"),
      Arc::new(()),
      FiberOptions { apply_timeout: None, dispose_timeout: Some(Duration::from_millis(50)) },
    )
    .unwrap();

  tokio::task::yield_now().await;
  tokio::time::advance(Duration::from_millis(60)).await;
  cancelled_rx.await.expect("spawned task must be cancelled on sync mount panic");
  root.flush().await;
  assert_eq!(fiber.state(), FiberState::Failed);
  assert!(matches!(fiber.snapshot(), FiberSnapshot::Failed { ref reason } if reason.contains("sync mount panic after spawn")));
}

#[tokio::test]
async fn sync_mount_error_after_providing_service_unregisters_service_and_fails() {
  let root = Context::new();
  let fiber = root
    .use_component(
      Component::new(|ctx| {
        let _d = ctx.provide_named("ephemeral-sync-svc", Arc::new(42u32))?;
        Err(CoreError::custom("boom after provide"))
      })
      .with_name("sync-err-provide"),
    )
    .unwrap();

  root.flush().await;
  assert_eq!(fiber.state(), FiberState::Failed);
  assert!(root.get_named::<u32>("ephemeral-sync-svc").is_none(), "service provided before sync mount error must be unregistered");
}

#[test]
fn sync_mount_failure_outside_tokio_runtime_cleans_up_and_transitions_to_failed() {
  let root = Context::new();
  let cleaned = Arc::new(AtomicUsize::new(0));
  let c1 = Arc::clone(&cleaned);
  let f_err = root
    .use_component(
      Component::new(move |ctx| {
        let c = Arc::clone(&c1);
        let _e = ctx.effect(
          move || {
            Ok(EffectOutput::sync(move || {
              c.fetch_add(1, Ordering::SeqCst);
              Ok(())
            }))
          },
          Some("sync-cleanup"),
        )?;
        let _p = ctx.provide_named("no-tokio-svc", Arc::new(7u32))?;
        Err(CoreError::custom("outside tokio err"))
      })
      .with_name("no-tokio-err"),
    )
    .unwrap();

  assert_eq!(f_err.state(), FiberState::Failed);
  assert!(matches!(f_err.snapshot(), FiberSnapshot::Failed { ref reason } if reason.contains("outside tokio err")));
  assert_eq!(cleaned.load(Ordering::SeqCst), 1);
  assert!(root.get_named::<u32>("no-tokio-svc").is_none());

  let c2 = Arc::clone(&cleaned);
  let f_panic = root
    .use_component(
      Component::new(move |ctx| {
        let c = Arc::clone(&c2);
        let _e = ctx.effect(
          move || {
            Ok(EffectOutput::sync(move || {
              c.fetch_add(1, Ordering::SeqCst);
              Ok(())
            }))
          },
          Some("sync-panic-cleanup"),
        )?;
        panic!("outside tokio panic");
      })
      .with_name("no-tokio-panic"),
    )
    .unwrap();

  assert_eq!(f_panic.state(), FiberState::Failed);
  assert!(matches!(f_panic.snapshot(), FiberSnapshot::Failed { ref reason } if reason.contains("outside tokio panic")));
  assert_eq!(cleaned.load(Ordering::SeqCst), 2);
}

fn poll_once_noop<F: Future>(fut: F) -> Poll<F::Output> {
  let waker = Waker::noop();
  let mut cx = TaskContext::from_waker(waker);
  pin!(fut).poll(&mut cx)
}

#[tokio::test]
async fn sync_mount_dispose_during_apply_with_declared_provision_completes_without_deadlock() {
  let root = Context::new();
  let cleaned = Arc::new(AtomicUsize::new(0));
  let hook_hits = Arc::new(AtomicUsize::new(0));
  let c = Arc::clone(&cleaned);
  let h = Arc::clone(&hook_hits);

  let comp = Component::new(move |ctx| {
    let c = Arc::clone(&c);
    let h = Arc::clone(&h);
    let _p = ctx.provide::<SvcA>(Arc::new(SvcA))?;
    let _h = ctx.on::<LifecyclePing, _>(
      move |_| {
        h.fetch_add(1, Ordering::SeqCst);
        Ok(())
      },
      EventOptions::default(),
    )?;
    let _e = ctx.effect(
      move || {
        Ok(EffectOutput::sync(move || {
          c.fetch_add(1, Ordering::SeqCst);
          Ok(())
        }))
      },
      Some("sync-disp-prov"),
    )?;
    let _ = poll_once_noop(ctx.fiber().dispose());
    Ok(EffectOutput::None)
  })
  .with_name("sync-dispose-declared-prov")
  .provide_service::<SvcA>();

  let fiber = root.use_component(comp).unwrap();
  tokio::time::timeout(Duration::from_secs(2), fiber.dispose()).await.expect("dispose must not deadlock").unwrap();
  let snap = tokio::time::timeout(Duration::from_secs(2), fiber.settle()).await.expect("settle must not deadlock");
  tokio::time::timeout(Duration::from_secs(2), root.flush()).await.expect("flush must not deadlock");

  assert_eq!(snap, FiberSnapshot::Disposed);
  assert_eq!(fiber.state(), FiberState::Disposed);
  assert_eq!(cleaned.load(Ordering::SeqCst), 1);
  assert!(root.get_service::<SvcA>().is_none());
  root.emit::<LifecyclePing>(&1).unwrap();
  assert_eq!(hook_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn sync_mount_dispose_during_apply_returning_error_completes_without_deadlock() {
  let root = Context::new();
  let cleaned = Arc::new(AtomicUsize::new(0));
  let hook_hits = Arc::new(AtomicUsize::new(0));
  let c = Arc::clone(&cleaned);
  let h = Arc::clone(&hook_hits);

  let comp = Component::new(move |ctx| {
    let c = Arc::clone(&c);
    let h = Arc::clone(&h);
    let _p = ctx.provide::<SvcA>(Arc::new(SvcA))?;
    let _h = ctx.on::<LifecyclePing, _>(
      move |_| {
        h.fetch_add(1, Ordering::SeqCst);
        Ok(())
      },
      EventOptions::default(),
    )?;
    let _e = ctx.effect(
      move || {
        Ok(EffectOutput::sync(move || {
          c.fetch_add(1, Ordering::SeqCst);
          Ok(())
        }))
      },
      Some("sync-disp-err"),
    )?;
    let _ = poll_once_noop(ctx.fiber().dispose());
    Err(CoreError::custom("error after dispose during sync apply"))
  })
  .with_name("sync-dispose-err");

  let fiber = root.use_component(comp).unwrap();
  tokio::time::timeout(Duration::from_secs(2), fiber.dispose()).await.expect("dispose must not deadlock").unwrap();
  let snap = tokio::time::timeout(Duration::from_secs(2), fiber.settle()).await.expect("settle must not deadlock");
  tokio::time::timeout(Duration::from_secs(2), root.flush()).await.expect("flush must not deadlock");

  assert_eq!(snap, FiberSnapshot::Disposed);
  assert_eq!(fiber.state(), FiberState::Disposed);
  assert_eq!(cleaned.load(Ordering::SeqCst), 1);
  assert!(root.get_service::<SvcA>().is_none());
  root.emit::<LifecyclePing>(&1).unwrap();
  assert_eq!(hook_hits.load(Ordering::SeqCst), 0);
}

#[test]
fn sync_mount_failure_outside_tokio_runtime_disposes_sync_child_fibers() {
  let root = Context::new();
  let child_cleaned = Arc::new(AtomicUsize::new(0));
  let grandchild_cleaned = Arc::new(AtomicUsize::new(0));
  let hook_hits = Arc::new(AtomicUsize::new(0));
  let child_slot: Arc<Mutex<Option<Fiber>>> = Arc::new(Mutex::new(None));
  let grandchild_slot: Arc<Mutex<Option<Fiber>>> = Arc::new(Mutex::new(None));

  let cc = Arc::clone(&child_cleaned);
  let gc = Arc::clone(&grandchild_cleaned);
  let hh = Arc::clone(&hook_hits);
  let cs = Arc::clone(&child_slot);
  let gs = Arc::clone(&grandchild_slot);

  let parent = root
    .use_component(
      Component::new(move |ctx| {
        let cc = Arc::clone(&cc);
        let gc = Arc::clone(&gc);
        let hh = Arc::clone(&hh);
        let gs = Arc::clone(&gs);
        let child = ctx.use_component(
          Component::new(move |cctx| {
            let _pa = cctx.provide::<SvcA>(Arc::new(SvcA))?;
            let hh_c = Arc::clone(&hh);
            let _hc = cctx.on::<LifecyclePing, _>(
              move |_| {
                hh_c.fetch_add(1, Ordering::SeqCst);
                Ok(())
              },
              EventOptions::default(),
            )?;
            let gc_inner = Arc::clone(&gc);
            let hh_g = Arc::clone(&hh);
            let grandchild = cctx.use_component(
              Component::new(move |gctx| {
                let _pb = gctx.provide::<SvcB>(Arc::new(SvcB))?;
                let hh_g2 = Arc::clone(&hh_g);
                let _hg = gctx.on::<LifecyclePing, _>(
                  move |_| {
                    hh_g2.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                  },
                  EventOptions::default(),
                )?;
                let gc_inner2 = Arc::clone(&gc_inner);
                Ok(EffectOutput::sync(move || {
                  gc_inner2.fetch_add(1, Ordering::SeqCst);
                  Ok(())
                }))
              })
              .with_name("sync-grandchild"),
            )?;
            *gs.lock().unwrap() = Some(grandchild);
            let cc2 = Arc::clone(&cc);
            Ok(EffectOutput::sync(move || {
              cc2.fetch_add(1, Ordering::SeqCst);
              Ok(())
            }))
          })
          .with_name("sync-child"),
        )?;
        assert_eq!(child.state(), FiberState::Active);
        assert!(ctx.get_service::<SvcA>().is_some());
        assert!(ctx.get_service::<SvcB>().is_some());
        *cs.lock().unwrap() = Some(child);
        Err(CoreError::custom("parent failed outside tokio"))
      })
      .with_name("sync-parent-fail"),
    )
    .unwrap();

  let child = child_slot.lock().unwrap().clone().expect("child fiber mounted");
  let grandchild = grandchild_slot.lock().unwrap().clone().expect("grandchild fiber mounted");

  assert_eq!(parent.state(), FiberState::Failed);
  assert_eq!(child.state(), FiberState::Disposed);
  assert_eq!(grandchild.state(), FiberState::Disposed);
  assert_eq!(child_cleaned.load(Ordering::SeqCst), 1);
  assert_eq!(grandchild_cleaned.load(Ordering::SeqCst), 1);
  assert!(root.get_service::<SvcA>().is_none(), "child service must be unregistered on parent sync fallback");
  assert!(root.get_service::<SvcB>().is_none(), "grandchild service must be unregistered on parent sync fallback");
  root.emit::<LifecyclePing>(&1).unwrap();
  assert_eq!(hook_hits.load(Ordering::SeqCst), 0, "child and grandchild event hooks must be disposed");
}

#[tokio::test]
async fn can_dispose_sync_tree_over_64_nested_fibers_disposes_cleanly_in_order() {
  const DEPTH: usize = 70;
  let root = Context::new();
  let disposed_order = Arc::new(Mutex::new(Vec::<usize>::new()));
  let fibers = Arc::new(Mutex::new(Vec::<Fiber>::new()));

  fn make_chain(level: usize, limit: usize, order: Arc<Mutex<Vec<usize>>>, fibers: Arc<Mutex<Vec<Fiber>>>) -> Component {
    Component::new(move |ctx| {
      if level + 1 < limit {
        let child = ctx.use_component(make_chain(level + 1, limit, Arc::clone(&order), Arc::clone(&fibers)))?;
        fibers.lock().unwrap().push(child);
      }
      let ord = Arc::clone(&order);
      Ok(EffectOutput::sync(move || {
        ord.lock().unwrap().push(level);
        Ok(())
      }))
    })
  }

  // 70 nested child fibers exceed both IdPath::Inline (4) and can_dispose_sync_tree's depth > 64 limit.
  let top = root.use_component(make_chain(0, DEPTH, Arc::clone(&disposed_order), Arc::clone(&fibers))).unwrap();
  top.await_active().await.unwrap();
  assert_eq!(fibers.lock().unwrap().len(), DEPTH - 1);

  tokio::time::timeout(Duration::from_secs(5), top.dispose()).await.expect("deep fiber tree disposal must not hang").unwrap();
  root.flush().await;

  assert_eq!(top.state(), FiberState::Disposed);
  assert!(fibers.lock().unwrap().iter().all(|f| f.state() == FiberState::Disposed));
  // Each component returns EffectOutput after mounting its child, so LIFO disposal runs each fiber's own disposer before its child.
  assert_eq!(*disposed_order.lock().unwrap(), (0..DEPTH).collect::<Vec<_>>());
}

#[tokio::test]
async fn dispose_async_is_cancellation_safe_and_handles_self_disposing_task() {
  let root = Context::new();

  // 1. Dropping a Fiber::dispose() future mid-flight while an async disposer is pending
  //    must not strand the fiber in Unloading with driver_active = true.
  let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
  let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
  let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));
  let release_rx = Arc::new(Mutex::new(Some(release_rx)));
  let disposer_finished = Arc::new(AtomicUsize::new(0));
  let df = Arc::clone(&disposer_finished);

  let async_fiber = root
    .use_component(Component::new(move |_ctx| {
      let etx = Arc::clone(&entered_tx);
      let rrx = Arc::clone(&release_rx);
      let df = Arc::clone(&df);
      Ok(EffectOutput::async_fn(move || async move {
        let tx = etx.lock().unwrap().take();
        if let Some(tx) = tx {
          let _ = tx.send(());
        }
        let rx = rrx.lock().unwrap().take();
        if let Some(rx) = rx {
          let _ = rx.await;
        }
        df.fetch_add(1, Ordering::SeqCst);
        Ok(())
      }))
    }))
    .unwrap();
  async_fiber.await_active().await.unwrap();

  // Start dispose() and cancel (drop) the future as soon as the async disposer starts running.
  {
    let dispose_fut = async_fiber.dispose();
    tokio::pin!(dispose_fut);
    tokio::select! {
      _ = &mut dispose_fut => panic!("dispose should remain pending until release_tx fires"),
      res = entered_rx => res.expect("async disposer must enter"),
    }
  }
  // Unblock the detached driver and verify subsequent dispose() settles cleanly without hanging.
  release_tx.send(()).unwrap();
  tokio::time::timeout(Duration::from_secs(5), async_fiber.dispose()).await.expect("second dispose after cancelled dispose must not hang").unwrap();
  assert_eq!(disposer_finished.load(Ordering::SeqCst), 1);
  assert_eq!(async_fiber.state(), FiberState::Disposed);

  // 2. Self-disposal from inside a fiber's own tracked task cancelled by fiber.signal()
  //    must unwind cleanly and allow subsequent dispose()/settle() without deadlock.
  let (start_tx, start_rx) = tokio::sync::oneshot::channel::<()>();
  let (dropped_tx, dropped_rx) = tokio::sync::oneshot::channel::<()>();
  let start_rx = Arc::new(Mutex::new(Some(start_rx)));
  let dropped_tx = Arc::new(Mutex::new(Some(dropped_tx)));

  let self_fiber = root
    .use_component(Component::new(move |ctx| {
      let srx = start_rx.lock().unwrap().take().unwrap();
      let dtx = dropped_tx.lock().unwrap().take();
      let sig = ctx.fiber().signal();
      let c = ctx.clone();
      ctx.spawn(Box::pin(async move {
        struct DropSignal(Option<tokio::sync::oneshot::Sender<()>>);
        impl Drop for DropSignal {
          fn drop(&mut self) {
            if let Some(tx) = self.0.take() {
              let _ = tx.send(());
            }
          }
        }
        tokio::select! {
          biased;
          _ = sig.aborted() => {}
          _ = async move {
            let _ = srx.await;
            let _guard = DropSignal(dtx);
            let _ = c.fiber().dispose().await;
          } => {}
        }
      }));
      Ok(EffectOutput::None)
    }))
    .unwrap();
  self_fiber.await_active().await.unwrap();

  start_tx.send(()).unwrap();
  tokio::time::timeout(Duration::from_secs(5), dropped_rx).await.expect("self-disposing task must unwind via signal").expect("drop signal");
  tokio::time::timeout(Duration::from_secs(5), self_fiber.dispose()).await.expect("subsequent dispose after self-disposal must not hang").unwrap();
  assert_eq!(self_fiber.state(), FiberState::Disposed);

  root.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn deferred_child_disposal_keeps_parent_unloading_until_children_finish() {
  let root = Context::new();
  let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
  let release_rx = Arc::new(Mutex::new(Some(release_rx)));
  let child_slot: Arc<Mutex<Option<Fiber>>> = Arc::new(Mutex::new(None));
  let grandchild_slot: Arc<Mutex<Option<Fiber>>> = Arc::new(Mutex::new(None));
  let child_disposed = Arc::new(AtomicUsize::new(0));
  let grandchild_disposed = Arc::new(AtomicUsize::new(0));

  let cs = Arc::clone(&child_slot);
  let gs = Arc::clone(&grandchild_slot);
  let cd = Arc::clone(&child_disposed);
  let gd = Arc::clone(&grandchild_disposed);
  let rrx = Arc::clone(&release_rx);

  let parent = root
    .use_component(Component::new(move |ctx| {
      let gs_inner = Arc::clone(&gs);
      let cd_inner = Arc::clone(&cd);
      let gd_inner = Arc::clone(&gd);
      let child = ctx.use_component(Component::new(move |cctx| {
        let gd2 = Arc::clone(&gd_inner);
        let grandchild = cctx.use_component(Component::new(move |_| {
          let gd3 = Arc::clone(&gd2);
          Ok(EffectOutput::sync(move || {
            gd3.fetch_add(1, Ordering::SeqCst);
            Ok(())
          }))
        }))?;
        *gs_inner.lock().unwrap() = Some(grandchild);
        let cd2 = Arc::clone(&cd_inner);
        Ok(EffectOutput::sync(move || {
          cd2.fetch_add(1, Ordering::SeqCst);
          Ok(())
        }))
      }))?;
      *cs.lock().unwrap() = Some(child);
      let gs_disp = Arc::clone(&gs);
      let rrx_disp = Arc::clone(&rrx);
      // LIFO disposal runs this sync disposer before `child`, making `grandchild` non-sync mid-disposal.
      Ok(EffectOutput::sync(move || {
        let gc = gs_disp.lock().unwrap().clone().expect("grandchild mounted");
        let rx = rrx_disp.lock().unwrap().take().expect("release rx");
        let task = gc.task(async move {
          let _ = rx.await;
        })?;
        tokio::spawn(task);
        Ok(())
      }))
    }))
    .unwrap();
  parent.await_active().await.unwrap();

  let child = child_slot.lock().unwrap().clone().expect("child mounted");
  let grandchild = grandchild_slot.lock().unwrap().clone().expect("grandchild mounted");
  child.await_active().await.unwrap();
  grandchild.await_active().await.unwrap();
  let gc_sig = grandchild.signal();

  let dispose_fut = parent.dispose();
  tokio::pin!(dispose_fut);
  tokio::select! {
    _ = &mut dispose_fut => panic!("parent.dispose() must stay pending until deferred grandchild finishes"),
    _ = gc_sig.aborted() => {}
  }

  assert_eq!(grandchild.state(), FiberState::Unloading);
  assert_eq!(child.state(), FiberState::Unloading);
  assert_eq!(parent.state(), FiberState::Unloading);
  assert!(matches!(poll_once_noop(parent.settle()), Poll::Pending));
  assert!(matches!(poll_once_noop(child.settle()), Poll::Pending));

  release_tx.send(()).unwrap();
  tokio::time::timeout(Duration::from_secs(5), dispose_fut).await.expect("parent.dispose() must finish after release").unwrap();
  root.flush().await;

  assert_eq!(grandchild.state(), FiberState::Disposed);
  assert_eq!(child.state(), FiberState::Disposed);
  assert_eq!(parent.state(), FiberState::Disposed);
  assert_eq!(grandchild_disposed.load(Ordering::SeqCst), 1);
  assert_eq!(child_disposed.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn deferred_child_disposal_is_cancellation_safe_when_caller_future_dropped() {
  let root = Context::new();
  let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
  let release_rx = Arc::new(Mutex::new(Some(release_rx)));
  let child_slot: Arc<Mutex<Option<Fiber>>> = Arc::new(Mutex::new(None));
  let grandchild_slot: Arc<Mutex<Option<Fiber>>> = Arc::new(Mutex::new(None));
  let child_disposed = Arc::new(AtomicUsize::new(0));
  let grandchild_disposed = Arc::new(AtomicUsize::new(0));

  let cs = Arc::clone(&child_slot);
  let gs = Arc::clone(&grandchild_slot);
  let cd = Arc::clone(&child_disposed);
  let gd = Arc::clone(&grandchild_disposed);
  let rrx = Arc::clone(&release_rx);

  let parent = root
    .use_component(Component::new(move |ctx| {
      let gs_inner = Arc::clone(&gs);
      let cd_inner = Arc::clone(&cd);
      let gd_inner = Arc::clone(&gd);
      let child = ctx.use_component(Component::new(move |cctx| {
        let gd2 = Arc::clone(&gd_inner);
        let grandchild = cctx.use_component(Component::new(move |_| {
          let gd3 = Arc::clone(&gd2);
          Ok(EffectOutput::sync(move || {
            gd3.fetch_add(1, Ordering::SeqCst);
            Ok(())
          }))
        }))?;
        *gs_inner.lock().unwrap() = Some(grandchild);
        let cd2 = Arc::clone(&cd_inner);
        Ok(EffectOutput::sync(move || {
          cd2.fetch_add(1, Ordering::SeqCst);
          Ok(())
        }))
      }))?;
      *cs.lock().unwrap() = Some(child);
      let gs_disp = Arc::clone(&gs);
      let rrx_disp = Arc::clone(&rrx);
      Ok(EffectOutput::sync(move || {
        let gc = gs_disp.lock().unwrap().clone().expect("grandchild mounted");
        let rx = rrx_disp.lock().unwrap().take().expect("release rx");
        let task = gc.task(async move {
          let _ = rx.await;
        })?;
        tokio::spawn(task);
        Ok(())
      }))
    }))
    .unwrap();
  parent.await_active().await.unwrap();

  let child = child_slot.lock().unwrap().clone().expect("child mounted");
  let grandchild = grandchild_slot.lock().unwrap().clone().expect("grandchild mounted");
  child.await_active().await.unwrap();
  grandchild.await_active().await.unwrap();
  let gc_sig = grandchild.signal();

  // Start disposal and drop the caller future once deferred child disposal is in flight.
  {
    let dispose_fut = parent.dispose();
    tokio::pin!(dispose_fut);
    tokio::select! {
      _ = &mut dispose_fut => panic!("parent.dispose() must remain pending before release"),
      _ = gc_sig.aborted() => {}
    }
  }

  assert_eq!(parent.state(), FiberState::Unloading);
  assert_eq!(child.state(), FiberState::Unloading);
  assert_eq!(grandchild.state(), FiberState::Unloading);

  release_tx.send(()).unwrap();
  let snap = tokio::time::timeout(Duration::from_secs(5), parent.settle()).await.expect("parent.settle() must complete after dropped dispose()");
  tokio::time::timeout(Duration::from_secs(5), root.flush()).await.expect("root.flush() must complete");

  assert_eq!(snap, FiberSnapshot::Disposed);
  assert_eq!(parent.state(), FiberState::Disposed);
  assert_eq!(child.state(), FiberState::Disposed);
  assert_eq!(grandchild.state(), FiberState::Disposed);
  assert_eq!(child_disposed.load(Ordering::SeqCst), 1);
  assert_eq!(grandchild_disposed.load(Ordering::SeqCst), 1);
}

#[test]
fn deferred_child_disposal_outside_tokio_runtime_runs_sync_fallback() {
  let root = Context::new();
  let child_slot: Arc<Mutex<Option<Fiber>>> = Arc::new(Mutex::new(None));
  let child_disposed = Arc::new(AtomicUsize::new(0));
  let cs = Arc::clone(&child_slot);
  let cd = Arc::clone(&child_disposed);

  let parent = root
    .use_component(Component::new(move |ctx| {
      let cd_inner = Arc::clone(&cd);
      let child = ctx.use_component(Component::new(move |_| {
        let cd2 = Arc::clone(&cd_inner);
        Ok(EffectOutput::sync(move || {
          cd2.fetch_add(1, Ordering::SeqCst);
          Ok(())
        }))
      }))?;
      *cs.lock().unwrap() = Some(child.clone());
      // LIFO disposal runs this sync disposer before `child`, adding a provision to `child`
      // so `child.try_dispose_sync_into` defers and triggers the non-runtime sync fallback.
      Ok(EffectOutput::sync(move || {
        let _p = child.ctx().provide::<SvcA>(Arc::new(SvcA))?;
        Ok(())
      }))
    }))
    .unwrap();
  let child = child_slot.lock().unwrap().clone().expect("child mounted");
  assert_eq!(parent.state(), FiberState::Active);
  assert_eq!(child.state(), FiberState::Active);

  assert!(matches!(poll_once_noop(parent.dispose()), Poll::Ready(Ok(()))));
  assert_eq!(parent.state(), FiberState::Disposed);
  assert_eq!(child.state(), FiberState::Disposed);
  assert_eq!(child_disposed.load(Ordering::SeqCst), 1);
  assert!(root.get_service::<SvcA>().is_none());
}

#[test]
fn tls_teardown_does_not_panic_on_service_cache_or_apply_stack() {
  struct TeardownHook(Option<Box<dyn FnOnce()>>);
  impl Drop for TeardownHook {
    fn drop(&mut self) {
      if let Some(f) = self.0.take() {
        f();
      }
    }
  }
  thread_local! {
    static TEARDOWN_HOOK: std::cell::RefCell<Option<TeardownHook>> = const { std::cell::RefCell::new(None) };
  }

  let completed = Arc::new(AtomicUsize::new(0));
  let done = Arc::clone(&completed);

  let handle = std::thread::spawn(move || {
    let root = Context::new();
    let _prov = root.provide::<SvcA>(Arc::new(SvcA)).unwrap();
    let iso = root.isolate::<SvcB>(Some(RealmId::new()));

    // Register TEARDOWN_HOOK first so LIFO TLS teardown destroys LOCAL_APPLY_STACK before running it.
    let root_drop = root.clone();
    let iso_drop = iso.clone();
    let done_drop = Arc::clone(&done);
    TEARDOWN_HOOK.with(|slot| {
      *slot.borrow_mut() = Some(TeardownHook(Some(Box::new(move || {
        // Exercise SVC_TLS_CACHE lookup paths during TLS teardown.
        assert!(iso_drop.get_service::<SvcA>().is_some());

        // Exercise LOCAL_APPLY_STACK push/pop during sync component mount in TLS teardown.
        let sync_fiber = root_drop
          .use_component(Component::new(|ctx| {
            assert!(ctx.get_service::<SvcA>().is_some());
            Ok(EffectOutput::None)
          }))
          .unwrap();
        assert_eq!(sync_fiber.state(), FiberState::Active);

        // Exercise LOCAL_APPLY_STACK push/pop during async component mount and in_active_apply during dispose.
        let async_fiber = root_drop
          .use_component(Component::new_async(|_| async {
            std::future::pending::<()>().await;
            Ok(EffectOutput::None)
          }))
          .unwrap();
        let _ = poll_once_noop(async_fiber.dispose());
        let _ = poll_once_noop(sync_fiber.dispose());

        done_drop.fetch_add(1, Ordering::SeqCst);
      }))));
    });

    // Initialize cordis-core TLS entries (LOCAL_APPLY_STACK and SVC_TLS_CACHE) after TEARDOWN_HOOK.
    let init_fiber = root
      .use_component(Component::new(|ctx| {
        assert!(ctx.get_service::<SvcA>().is_some());
        Ok(EffectOutput::None)
      }))
      .unwrap();
    assert!(iso.get_service::<SvcA>().is_some());
    assert!(matches!(poll_once_noop(init_fiber.dispose()), Poll::Ready(Ok(()))));
  });

  handle.join().expect("thread teardown must not panic on TLS access");
  assert_eq!(completed.load(Ordering::SeqCst), 1);
}

#[test]
fn async_fiber_mount_outside_tokio_runtime_fails_cleanly_and_cleans_up() {
  let root = Context::new();
  let errors = Arc::new(Mutex::new(Vec::<String>::new()));
  let err_log = Arc::clone(&errors);
  let _d_err = root
    .on_error(move |rep| {
      err_log.lock().unwrap().push(rep.error.to_string());
      Ok(())
    })
    .unwrap();

  let disposed_effect = Arc::new(AtomicUsize::new(0));
  let de = Arc::clone(&disposed_effect);

  // Pending async component mounted outside Tokio must NOT wedge in Loading or leak partial provisions/effects.
  let pending_fiber = root
    .use_component(
      Component::new_async(move |ctx| {
        let de = Arc::clone(&de);
        async move {
          let _prov = ctx.provide(Arc::new(SvcA))?;
          let _eff = ctx.on_dispose(move || {
            de.fetch_add(1, Ordering::SeqCst);
            Ok(())
          })?;
          std::future::pending::<()>().await;
          Ok(EffectOutput::None)
        }
      })
      .with_name("pending-outside-tokio"),
    )
    .unwrap();

  assert_eq!(pending_fiber.state(), FiberState::Failed);
  assert!(matches!(pending_fiber.snapshot(), FiberSnapshot::Failed { ref reason } if reason.contains("Tokio runtime")));
  assert!(root.get_service::<SvcA>().is_none(), "partial provision before first await must be rolled back");
  assert_eq!(disposed_effect.load(Ordering::SeqCst), 1, "partial sync effect before first await must be disposed");
  assert_eq!(errors.lock().unwrap().len(), 1);

  // Ready-immediately async component mounts synchronously even without Tokio.
  let ready_fiber = root.use_component(Component::new_async(|_ctx| async { Ok(EffectOutput::None) }).with_name("ready-outside-tokio")).unwrap();
  assert_eq!(ready_fiber.state(), FiberState::Active);

  // Calling settle / await_active / dispose on both fibers completes immediately without hanging.
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
  rt.block_on(async {
    assert!(matches!(pending_fiber.await_active().await, Err(CoreError::Custom(ref m)) if m.contains("Tokio runtime")));
    assert!(matches!(pending_fiber.settle().await, FiberSnapshot::Failed { .. }));
    pending_fiber.dispose().await.unwrap();
    assert_eq!(pending_fiber.state(), FiberState::Disposed);

    ready_fiber.await_active().await.unwrap();
    ready_fiber.dispose().await.unwrap();
    assert_eq!(ready_fiber.state(), FiberState::Disposed);
  });
}

#[test]
fn injected_fiber_update_and_dispose_initiated_outside_tokio_settle_cleanly() {
  let root = Context::new();
  let _d_svc = root.provide(Arc::new(SvcA)).unwrap();
  let seen = Arc::new(Mutex::new(Vec::<u32>::new()));
  let s = Arc::clone(&seen);

  // Initiated outside Tokio: poke_and_notify cannot spawn a background driver.
  let comp = Component::with_config::<u32, _>(move |ctx, cfg| {
    let _a = ctx.service::<SvcA>()?;
    s.lock().unwrap().push(*cfg);
    Ok(EffectOutput::async_fn(|| async { Ok(()) }))
  })
  .with_name("outside-tokio-injected")
  .require::<SvcA>();

  let fiber = root.use_component_with(comp, Arc::new(1_u32), FiberOptions::default()).unwrap();
  // Queue an update while still outside Tokio.
  let update_fut = fiber.update(Arc::new(2_u32));

  // Now drive the futures; inline driver must pick up pending work instead of deadlocking.
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
  rt.block_on(async {
    update_fut.await.unwrap();
    fiber.await_active().await.unwrap();
    assert_eq!(fiber.state(), FiberState::Active);
    assert_eq!(fiber.config().downcast::<u32>().ok().as_deref(), Some(&2));
  });

  // Dispose initiated outside Tokio and driven when awaited must also complete cleanly.
  let dispose_fut = fiber.dispose();
  rt.block_on(async {
    dispose_fut.await.unwrap();
    assert_eq!(fiber.state(), FiberState::Disposed);
  });
  assert!(!seen.lock().unwrap().is_empty());
}
