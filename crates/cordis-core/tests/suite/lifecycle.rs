use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::Duration;

use cordis_core::{Component, Context, CoreError, EffectOutput, EventOptions, Fiber, FiberOptions, FiberSnapshot, FiberState, Inject, RealmId};

cordis_core::event_key!(LifecyclePing => "test/lifecycle-ping", u32);
struct SvcA;
cordis_core::impl_service!(SvcA => "svc_a");
struct SvcB;
cordis_core::impl_service!(SvcB => "svc_b");

struct OnDrop(Option<Box<dyn FnOnce() + Send>>);
impl Drop for OnDrop {
  fn drop(&mut self) {
    if let Some(f) = self.0.take() {
      f();
    }
  }
}

use crate::common::noop_comp;
fn poll_once_noop<F: Future>(fut: F) -> Poll<F::Output> {
  pin!(fut).poll(&mut TaskContext::from_waker(Waker::noop()))
}

#[tokio::test]
async fn component_lifecycle_update_restart_replace_and_alias_pruning() {
  let (root, seen_cfgs) = (Context::new(), Arc::new(Mutex::new(Vec::<u32>::new())));
  let sc = seen_cfgs.clone();
  let comp = Component::with_config::<u32, _>(move |ctx, cfg| {
    sc.lock().unwrap().push(*cfg);
    let _hook = ctx.fiber().on_update(|_, next| Box::pin(async move { next().await }))?;
    Ok(EffectOutput::None)
  })
  .with_name("worker");

  let fiber = root.use_component_with(comp.clone(), Arc::new(1_u32), FiberOptions::default()).unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!((fiber.name().as_str(), fiber.config().downcast::<u32>().ok().as_deref(), fiber.state(), fiber.is_ready()), ("worker", Some(&1), FiberState::Active, true));
  assert!(matches!(fiber.snapshot(), FiberSnapshot::Active));

  let gen_before = fiber.generation();
  fiber.update(Arc::new(2_u32)).await.unwrap();
  assert_eq!((fiber.generation(), fiber.config().downcast::<u32>().ok().as_deref()), (gen_before + 1, Some(&2)));

  fiber.restart().unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(*seen_cfgs.lock().unwrap(), vec![1, 2, 2]);

  let v2_runs = Arc::new(AtomicUsize::new(0));
  let r2 = v2_runs.clone();
  let comp_v2 = Component::with_config::<u32, _>(move |_, _| {
    r2.fetch_add(1, Ordering::SeqCst);
    Ok(EffectOutput::None)
  })
  .with_name("worker-v2");
  let replaced = root.try_replace(&comp, comp_v2.clone()).unwrap();
  assert_eq!(replaced.len(), 1);
  replaced[0].await_active().await.unwrap();
  assert_eq!(v2_runs.load(Ordering::SeqCst), 1);

  let replaced2 = root.replace(&comp_v2, noop_comp().with_name("worker-v3"));
  assert_eq!(replaced2.len(), 1);
  replaced2[0].await_active().await.unwrap();
  replaced2[0].dispose().await.unwrap();
  root.flush().await;
}

#[tokio::test]
async fn dependency_cycle_detection_and_realm_isolation() {
  let root = Context::new();
  let self_cycle = noop_comp().with_inject(Inject::empty().require::<SvcA>()).provide_service::<SvcA>();
  assert!(matches!(root.use_component(self_cycle), Err(CoreError::CircularDependency { cycle, .. }) if cycle.len() == 2));

  let comp_a = noop_comp().with_inject(Inject::empty().require::<SvcB>()).provide_service::<SvcA>();
  let comp_b = noop_comp().with_inject(Inject::empty().require::<SvcA>()).provide_service::<SvcB>();
  let fa = root.use_component(comp_a).unwrap();
  assert!(matches!(root.use_component(comp_b.clone()), Err(CoreError::CircularDependency { cycle, .. }) if cycle.len() == 3));

  let fb = root.isolate::<SvcA>(Some(RealmId::new())).isolate::<SvcB>(Some(RealmId::new())).use_component(comp_b).unwrap();
  fa.dispose().await.unwrap();
  fb.dispose().await.unwrap();
  root.flush().await;
}

#[tokio::test]
async fn parent_child_cascade_disposal_and_error_reporting() {
  let (root, errors) = (Context::new(), Arc::new(Mutex::new(Vec::<String>::new())));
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
  let parent = root
    .use_component(Component::new(move |ctx| {
      let cd2 = cd.clone();
      ctx.use_component(Component::new(move |_| {
        let cd3 = cd2.clone();
        Ok(EffectOutput::sync(move || {
          cd3.fetch_add(1, Ordering::SeqCst);
          Ok(())
        }))
      }))?;
      Ok(EffectOutput::None)
    }))
    .unwrap();
  parent.await_active().await.unwrap();
  parent.dispose().await.unwrap();
  root.flush().await;
  assert_eq!(child_disposed.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn apply_and_dispose_timeouts_with_paused_clock() {
  let root = Context::new();
  let opts = FiberOptions { apply_timeout: Some(Duration::from_millis(50)), dispose_timeout: Some(Duration::from_millis(50)) };
  let f1 = root
    .use_component_with(
      Component::new_async(|_| async {
        std::future::pending::<()>().await;
        Ok(EffectOutput::None)
      }),
      Arc::new(()),
      opts.clone(),
    )
    .unwrap();
  tokio::task::yield_now().await;
  tokio::time::advance(Duration::from_millis(60)).await;
  let snap = f1.settle().await;
  assert!(matches!(snap, FiberSnapshot::Failed { ref reason } if reason.contains("apply timed out")), "unexpected snapshot: {snap:?}");
  f1.dispose().await.unwrap();

  let reported = Arc::new(Mutex::new(Vec::<String>::new()));
  let rep = reported.clone();
  let _d_err = root
    .on_error(move |r| {
      rep.lock().unwrap().push(r.error.to_string());
      Ok(())
    })
    .unwrap();
  let f2 = root
    .use_component_with(
      Component::new(|_| {
        Ok(EffectOutput::async_fn(|| async {
          std::future::pending::<()>().await;
          Ok(())
        }))
      }),
      Arc::new(()),
      opts,
    )
    .unwrap();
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
  let f = root.use_component(noop_comp()).unwrap();
  f.await_active().await.unwrap();
  assert_eq!(f.task(async { 123_u32 }).unwrap().await, 123);
  f.dispose().await.unwrap();

  let handles: Vec<_> = (0..16)
    .map(|_| {
      let ctx = root.clone();
      tokio::spawn(async move {
        let fib = ctx.use_component(Component::new(|_| Ok(EffectOutput::sync(|| Ok(()))))).unwrap();
        fib.await_active().await.unwrap();
        fib.dispose().await.unwrap();
      })
    })
    .collect();
  for h in handles {
    h.await.unwrap();
  }
  root.flush().await;
}

#[tokio::test]
async fn typed_component_config_and_update() {
  let (root, seen) = (Context::new(), Arc::new(Mutex::new(Vec::<u32>::new())));
  let s = seen.clone();
  let comp = Component::with_config::<u32, _>(move |_, cfg| {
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
  let comp = noop_comp().with_name("v1");
  let f1 = root.use_component(comp.clone()).unwrap();
  f1.await_active().await.unwrap();
  assert_eq!(f1.name(), "v1");

  assert_eq!(root.try_replace(&comp, comp.clone().with_name("v2").require::<SvcA>()).unwrap().len(), 1);
  root.flush().await;
  assert_eq!(f1.name(), "v2");
  assert!(matches!(f1.snapshot(), FiberSnapshot::Pending { ref missing, ref contended } if missing == &vec!["svc_a".to_owned()] && contended.is_empty()));

  let f2 = root.use_component(comp.clone()).unwrap();
  root.flush().await;
  assert_eq!(f2.name(), "v2");
  assert!(matches!(f2.snapshot(), FiberSnapshot::Pending { ref missing, ref contended } if missing == &vec!["svc_a".to_owned()] && contended.is_empty()));

  let _prov_a = root.provide(Arc::new(SvcA)).unwrap();
  f1.await_active().await.unwrap();
  f2.await_active().await.unwrap();

  let comp_b = noop_comp().with_name("b-v1").require::<SvcB>();
  assert_eq!(root.try_replace(&comp, comp_b.clone()).unwrap().len(), 2);
  assert_eq!(root.try_replace(&comp_b, comp_b.clone().with_name("b-v2").require::<SvcA>().require::<SvcB>()).unwrap().len(), 2);

  let f3 = root.use_component(comp.clone()).unwrap();
  root.flush().await;
  assert_eq!(f3.name(), "b-v2");
  assert!(matches!(f3.snapshot(), FiberSnapshot::Pending { ref missing, ref contended } if missing == &vec!["svc_b".to_owned()] && contended.is_empty()));

  for f in [f1, f2, f3] {
    f.dispose().await.unwrap();
  }
  root.flush().await;

  let f4 = root.use_component(comp).unwrap();
  f4.await_active().await.unwrap();
  assert_eq!(f4.name(), "v1");
  f4.dispose().await.unwrap();
  root.flush().await;
}

#[test]
fn component_id_is_unique_and_preserved_across_clone() {
  let (c1, c2) = (noop_comp(), noop_comp());
  assert!(c1.id() != 0 && c2.id() != 0 && c1.id() != c2.id() && c1.id() == c1.clone().id());
}

async fn assert_sync_mount_cancels_spawned_task(should_panic: bool, name: &str, expected: &'static str) {
  let root = Context::new();
  let (tx, rx) = tokio::sync::oneshot::channel::<()>();
  let tx = Arc::new(Mutex::new(Some(tx)));
  let fiber = root
    .use_component_with(
      Component::new(move |ctx| {
        let guard = OnDrop(tx.lock().unwrap().take().map(|t| Box::new(move || _ = t.send(())) as Box<dyn FnOnce() + Send>));
        ctx.spawn(Box::pin(async move {
          let _g = guard;
          std::future::pending::<()>().await;
        }));
        assert!(!should_panic, "{expected}");
        Err(CoreError::custom(expected))
      })
      .with_name(name),
      Arc::new(()),
      FiberOptions { apply_timeout: None, dispose_timeout: Some(Duration::from_millis(50)) },
    )
    .unwrap();
  tokio::task::yield_now().await;
  tokio::time::advance(Duration::from_millis(60)).await;
  rx.await.expect("spawned task must be cancelled");
  root.flush().await;
  assert_eq!(fiber.state(), FiberState::Failed);
  assert!(matches!(fiber.snapshot(), FiberSnapshot::Failed { ref reason } if reason.contains(expected)));
}

#[tokio::test(start_paused = true)]
async fn sync_mount_error_after_spawning_task_cancels_task_and_fails() {
  assert_sync_mount_cancels_spawned_task(false, "sync-err-task", "sync mount failed after spawn").await;
}

#[tokio::test(start_paused = true)]
async fn sync_mount_panic_after_spawning_task_cancels_task_and_fails() {
  assert_sync_mount_cancels_spawned_task(true, "sync-panic-task", "sync mount panic after spawn").await;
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
  assert!(root.get_named::<u32>("ephemeral-sync-svc").is_none());
}

#[test]
fn sync_mount_failure_outside_tokio_runtime_cleans_up_and_transitions_to_failed() {
  let (root, cleaned) = (Context::new(), Arc::new(AtomicUsize::new(0)));
  let (c1, c2) = (Arc::clone(&cleaned), Arc::clone(&cleaned));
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
  assert_eq!((f_err.state(), cleaned.load(Ordering::SeqCst)), (FiberState::Failed, 1));
  assert!(matches!(f_err.snapshot(), FiberSnapshot::Failed { ref reason } if reason.contains("outside tokio err")));
  assert!(root.get_named::<u32>("no-tokio-svc").is_none());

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
  assert_eq!((f_panic.state(), cleaned.load(Ordering::SeqCst)), (FiberState::Failed, 2));
  assert!(matches!(f_panic.snapshot(), FiberSnapshot::Failed { ref reason } if reason.contains("outside tokio panic")));
}

async fn assert_sync_dispose_during_apply(return_err: bool, declare_prov: bool) {
  let (root, cleaned, hook_hits) = (Context::new(), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let (c, h) = (Arc::clone(&cleaned), Arc::clone(&hook_hits));
  let mut comp = Component::new(move |ctx| {
    let (c, h) = (Arc::clone(&c), Arc::clone(&h));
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
      Some("sync-disp"),
    )?;
    let _ = poll_once_noop(ctx.fiber().dispose());
    if return_err { Err(CoreError::custom("error after dispose during sync apply")) } else { Ok(EffectOutput::None) }
  });
  if declare_prov {
    comp = comp.provide_service::<SvcA>();
  }
  let fiber = root.use_component(comp).unwrap();
  tokio::time::timeout(Duration::from_secs(2), fiber.dispose()).await.expect("dispose must not deadlock").unwrap();
  let snap = tokio::time::timeout(Duration::from_secs(2), fiber.settle()).await.expect("settle must not deadlock");
  tokio::time::timeout(Duration::from_secs(2), root.flush()).await.expect("flush must not deadlock");
  assert_eq!((snap, fiber.state(), cleaned.load(Ordering::SeqCst)), (FiberSnapshot::Disposed, FiberState::Disposed, 1));
  assert!(root.get_service::<SvcA>().is_none());
  root.emit::<LifecyclePing>(&1).unwrap();
  assert_eq!(hook_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn sync_mount_dispose_during_apply_with_declared_provision_completes_without_deadlock() {
  assert_sync_dispose_during_apply(false, true).await;
}

#[tokio::test]
async fn sync_mount_dispose_during_apply_returning_error_completes_without_deadlock() {
  assert_sync_dispose_during_apply(true, false).await;
}

#[test]
fn sync_mount_failure_outside_tokio_runtime_disposes_sync_child_fibers() {
  let root = Context::new();
  let (child_cleaned, grandchild_cleaned, hook_hits) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let (child_slot, grandchild_slot) = (Arc::new(Mutex::new(None::<Fiber>)), Arc::new(Mutex::new(None::<Fiber>)));
  let (cc, gc, hh, cs, gs) = (Arc::clone(&child_cleaned), Arc::clone(&grandchild_cleaned), Arc::clone(&hook_hits), Arc::clone(&child_slot), Arc::clone(&grandchild_slot));

  let root_chk = root.clone();
  let parent = root
    .use_component(
      Component::new(move |ctx| {
        let (cc, gc, hh, gs, gs_chk, root_chk) = (Arc::clone(&cc), Arc::clone(&gc), Arc::clone(&hh), Arc::clone(&gs), Arc::clone(&gs), root_chk.clone());
        let child = ctx.use_component(
          Component::new(move |cctx| {
            let _pa = cctx.provide::<SvcA>(Arc::new(SvcA))?;
            let (hh_c, gc_in, hh_g) = (Arc::clone(&hh), Arc::clone(&gc), Arc::clone(&hh));
            let _hc = cctx.on::<LifecyclePing, _>(
              move |_| {
                hh_c.fetch_add(1, Ordering::SeqCst);
                Ok(())
              },
              EventOptions::default(),
            )?;
            let grandchild = cctx.use_component(
              Component::new(move |gctx| {
                let _pb = gctx.provide::<SvcB>(Arc::new(SvcB))?;
                let (hh_g2, gc2) = (Arc::clone(&hh_g), Arc::clone(&gc_in));
                let _hg = gctx.on::<LifecyclePing, _>(
                  move |_| {
                    hh_g2.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                  },
                  EventOptions::default(),
                )?;
                Ok(EffectOutput::sync(move || {
                  gc2.fetch_add(1, Ordering::SeqCst);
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
        assert!(
          child.state() == FiberState::Active
            && root_chk.fiber_context(&child).unwrap().get_service::<SvcA>().is_some()
            && root_chk.fiber_context(gs_chk.lock().unwrap().as_ref().unwrap()).unwrap().get_service::<SvcB>().is_some()
        );
        *cs.lock().unwrap() = Some(child);
        Err(CoreError::custom("parent failed outside tokio"))
      })
      .with_name("sync-parent-fail"),
    )
    .unwrap();

  let (child, grandchild) = (child_slot.lock().unwrap().clone().unwrap(), grandchild_slot.lock().unwrap().clone().unwrap());
  assert_eq!((parent.state(), child.state(), grandchild.state()), (FiberState::Failed, FiberState::Disposed, FiberState::Disposed));
  assert_eq!((child_cleaned.load(Ordering::SeqCst), grandchild_cleaned.load(Ordering::SeqCst)), (1, 1));
  assert!(root.get_service::<SvcA>().is_none() && root.get_service::<SvcB>().is_none());
  root.emit::<LifecyclePing>(&1).unwrap();
  assert_eq!(hook_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn can_dispose_sync_tree_over_64_nested_fibers_disposes_cleanly_in_order() {
  const DEPTH: usize = 70;
  let (root, disposed_order, fibers) = (Context::new(), Arc::new(Mutex::new(Vec::<usize>::new())), Arc::new(Mutex::new(Vec::<Fiber>::new())));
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
  let top = root.use_component(make_chain(0, DEPTH, Arc::clone(&disposed_order), Arc::clone(&fibers))).unwrap();
  top.await_active().await.unwrap();
  assert_eq!(fibers.lock().unwrap().len(), DEPTH - 1);
  tokio::time::timeout(Duration::from_secs(5), top.dispose()).await.expect("deep fiber tree disposal must not hang").unwrap();
  root.flush().await;
  assert_eq!(top.state(), FiberState::Disposed);
  assert!(fibers.lock().unwrap().iter().all(|f| f.state() == FiberState::Disposed));
  assert_eq!(*disposed_order.lock().unwrap(), (0..DEPTH).collect::<Vec<_>>());
}

#[tokio::test]
async fn dispose_async_is_cancellation_safe_and_handles_self_disposing_task() {
  let root = Context::new();
  let ((etx, erx), (rtx, rrx)) = (tokio::sync::oneshot::channel::<()>(), tokio::sync::oneshot::channel::<()>());
  let (etx, rrx, disposer_finished) = (Arc::new(Mutex::new(Some(etx))), Arc::new(Mutex::new(Some(rrx))), Arc::new(AtomicUsize::new(0)));
  let df = Arc::clone(&disposer_finished);
  let async_fiber = root
    .use_component(Component::new(move |_| {
      let (etx, rrx, df) = (Arc::clone(&etx), Arc::clone(&rrx), Arc::clone(&df));
      Ok(EffectOutput::async_fn(move || async move {
        if let Some(tx) = etx.lock().unwrap().take() {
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

  {
    let fut = async_fiber.dispose();
    tokio::pin!(fut);
    tokio::select! { _ = &mut fut => panic!("dispose should remain pending"), res = erx => res.expect("async disposer must enter") }
  }
  rtx.send(()).unwrap();
  tokio::time::timeout(Duration::from_secs(5), async_fiber.dispose()).await.expect("second dispose must not hang").unwrap();
  assert_eq!((disposer_finished.load(Ordering::SeqCst), async_fiber.state()), (1, FiberState::Disposed));

  let ((stx, srx), (dtx, drx)) = (tokio::sync::oneshot::channel::<()>(), tokio::sync::oneshot::channel::<()>());
  let (srx, dtx) = (Arc::new(Mutex::new(Some(srx))), Arc::new(Mutex::new(Some(dtx))));
  let self_fiber = root
    .use_component(Component::new(move |ctx| {
      let (srx, dtx, sig, c) = (srx.lock().unwrap().take().unwrap(), dtx.lock().unwrap().take(), ctx.fiber().signal(), ctx.clone());
      ctx.spawn(Box::pin(async move {
        tokio::select! {
          biased;
          _ = sig.aborted() => {}
          _ = async move {
            let _ = srx.await;
            let _g = OnDrop(dtx.map(|t| Box::new(move || _ = t.send(())) as Box<dyn FnOnce() + Send>));
            let _ = c.fiber().dispose().await;
          } => {}
        }
      }));
      Ok(EffectOutput::None)
    }))
    .unwrap();
  self_fiber.await_active().await.unwrap();
  stx.send(()).unwrap();
  tokio::time::timeout(Duration::from_secs(5), drx).await.expect("self-disposing task must unwind").expect("drop signal");
  tokio::time::timeout(Duration::from_secs(5), self_fiber.dispose()).await.expect("subsequent dispose must not hang").unwrap();
  assert_eq!(self_fiber.state(), FiberState::Disposed);
  root.fiber().dispose().await.unwrap();
}

async fn run_deferred_child_disposal(drop_caller_future: bool) {
  let root = Context::new();
  let (rtx, rrx) = tokio::sync::oneshot::channel::<()>();
  let (rrx, child_slot, grandchild_slot) = (Arc::new(Mutex::new(Some(rrx))), Arc::new(Mutex::new(None::<Fiber>)), Arc::new(Mutex::new(None::<Fiber>)));
  let (child_disposed, grandchild_disposed) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let (cs, gs, cd, gd, rrx_c) = (Arc::clone(&child_slot), Arc::clone(&grandchild_slot), Arc::clone(&child_disposed), Arc::clone(&grandchild_disposed), Arc::clone(&rrx));

  let parent = root
    .use_component(Component::new(move |ctx| {
      let (gs_in, cd_in, gd_in) = (Arc::clone(&gs), Arc::clone(&cd), Arc::clone(&gd));
      let child = ctx.use_component(Component::new(move |cctx| {
        let gd2 = Arc::clone(&gd_in);
        *gs_in.lock().unwrap() = Some(cctx.use_component(Component::new(move |_| {
          let gd3 = Arc::clone(&gd2);
          Ok(EffectOutput::sync(move || {
            gd3.fetch_add(1, Ordering::SeqCst);
            Ok(())
          }))
        }))?);
        let cd2 = Arc::clone(&cd_in);
        Ok(EffectOutput::sync(move || {
          cd2.fetch_add(1, Ordering::SeqCst);
          Ok(())
        }))
      }))?;
      *cs.lock().unwrap() = Some(child);
      let (gs_d, rrx_d) = (Arc::clone(&gs), Arc::clone(&rrx_c));
      Ok(EffectOutput::sync(move || {
        let (gc, rx) = (gs_d.lock().unwrap().clone().unwrap(), rrx_d.lock().unwrap().take().unwrap());
        tokio::spawn(gc.task(async move {
          let _ = rx.await;
        })?);
        Ok(())
      }))
    }))
    .unwrap();
  parent.await_active().await.unwrap();
  let (child, grandchild) = (child_slot.lock().unwrap().clone().unwrap(), grandchild_slot.lock().unwrap().clone().unwrap());
  child.await_active().await.unwrap();
  grandchild.await_active().await.unwrap();
  let gc_sig = grandchild.signal();

  if drop_caller_future {
    {
      let fut = parent.dispose();
      tokio::pin!(fut);
      tokio::select! { _ = &mut fut => panic!("parent.dispose() must stay pending"), _ = gc_sig.aborted() => {} }
    }
    assert_eq!((parent.state(), child.state(), grandchild.state()), (FiberState::Unloading, FiberState::Unloading, FiberState::Unloading));
    rtx.send(()).unwrap();
    let snap = tokio::time::timeout(Duration::from_secs(5), parent.settle()).await.expect("parent.settle() must complete");
    tokio::time::timeout(Duration::from_secs(5), root.flush()).await.expect("root.flush() must complete");
    assert_eq!(snap, FiberSnapshot::Disposed);
  } else {
    let fut = parent.dispose();
    tokio::pin!(fut);
    tokio::select! { _ = &mut fut => panic!("parent.dispose() must stay pending"), _ = gc_sig.aborted() => {} }
    assert_eq!((grandchild.state(), child.state(), parent.state()), (FiberState::Unloading, FiberState::Unloading, FiberState::Unloading));
    assert!(matches!(poll_once_noop(parent.settle()), Poll::Pending) && matches!(poll_once_noop(child.settle()), Poll::Pending));
    rtx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), fut).await.expect("parent.dispose() must finish").unwrap();
    root.flush().await;
  }
  assert_eq!((grandchild.state(), child.state(), parent.state()), (FiberState::Disposed, FiberState::Disposed, FiberState::Disposed));
  assert_eq!((grandchild_disposed.load(Ordering::SeqCst), child_disposed.load(Ordering::SeqCst)), (1, 1));
}

#[tokio::test]
async fn deferred_child_disposal_keeps_parent_unloading_until_children_finish() {
  run_deferred_child_disposal(false).await;
}

#[tokio::test]
async fn deferred_child_disposal_is_cancellation_safe_when_caller_future_dropped() {
  run_deferred_child_disposal(true).await;
}

#[test]
fn deferred_child_disposal_outside_tokio_runtime_runs_sync_fallback() {
  let (root, child_slot, child_disposed): (_, Arc<Mutex<Option<Fiber>>>, _) = (Context::new(), Arc::default(), Arc::new(AtomicUsize::new(0)));
  let (cs, cd, root_c) = (Arc::clone(&child_slot), Arc::clone(&child_disposed), root.clone());
  let parent = root
    .use_component(Component::new(move |ctx| {
      let (cd_in, root_c) = (Arc::clone(&cd), root_c.clone());
      let child = ctx.use_component(Component::new(move |_| {
        let cd2 = Arc::clone(&cd_in);
        Ok(EffectOutput::sync(move || {
          cd2.fetch_add(1, Ordering::SeqCst);
          Ok(())
        }))
      }))?;
      *cs.lock().unwrap() = Some(child.clone());
      Ok(EffectOutput::sync(move || {
        let _p = root_c.fiber_context(&child).unwrap().provide::<SvcA>(Arc::new(SvcA))?;
        Ok(())
      }))
    }))
    .unwrap();
  let child = child_slot.lock().unwrap().clone().unwrap();
  assert_eq!((parent.state(), child.state()), (FiberState::Active, FiberState::Active));
  assert!(matches!(poll_once_noop(parent.dispose()), Poll::Ready(Ok(()))));
  assert_eq!((parent.state(), child.state(), child_disposed.load(Ordering::SeqCst)), (FiberState::Disposed, FiberState::Disposed, 1));
  assert!(root.get_service::<SvcA>().is_none());
}

#[test]
fn tls_teardown_does_not_panic_on_service_cache_or_apply_stack() {
  thread_local! { static TEARDOWN_HOOK: std::cell::RefCell<Option<OnDrop>> = const { std::cell::RefCell::new(None) }; }
  let (completed, done) = {
    let c = Arc::new(AtomicUsize::new(0));
    (Arc::clone(&c), c)
  };
  std::thread::spawn(move || {
    let root = Context::new();
    let _prov = root.provide::<SvcA>(Arc::new(SvcA)).unwrap();
    let iso = root.isolate::<SvcB>(Some(RealmId::new()));
    let (rd, id, dd) = (root.clone(), iso.clone(), Arc::clone(&done));
    TEARDOWN_HOOK.with(|slot| {
      *slot.borrow_mut() = Some(OnDrop(Some(Box::new(move || {
        assert!(id.get_service::<SvcA>().is_some());
        let sf = rd
          .use_component(Component::new(|ctx| {
            assert!(ctx.get_service::<SvcA>().is_some());
            Ok(EffectOutput::None)
          }))
          .unwrap();
        assert_eq!(sf.state(), FiberState::Active);
        let af = rd
          .use_component(Component::new_async(|_| async {
            std::future::pending::<()>().await;
            Ok(EffectOutput::None)
          }))
          .unwrap();
        let _ = (poll_once_noop(af.dispose()), poll_once_noop(sf.dispose()));
        dd.fetch_add(1, Ordering::SeqCst);
      }))))
    });
    let init = root
      .use_component(Component::new(|ctx| {
        assert!(ctx.get_service::<SvcA>().is_some());
        Ok(EffectOutput::None)
      }))
      .unwrap();
    assert!(iso.get_service::<SvcA>().is_some() && matches!(poll_once_noop(init.dispose()), Poll::Ready(Ok(()))));
  })
  .join()
  .expect("thread teardown must not panic on TLS access");
  assert_eq!(completed.load(Ordering::SeqCst), 1);
}

#[test]
fn async_fiber_mount_outside_tokio_runtime_fails_cleanly_and_cleans_up() {
  let (root, errors, disposed_effect) = (Context::new(), Arc::new(Mutex::new(Vec::<String>::new())), Arc::new(AtomicUsize::new(0)));
  let (err_log, de) = (Arc::clone(&errors), Arc::clone(&disposed_effect));
  let _d_err = root
    .on_error(move |rep| {
      err_log.lock().unwrap().push(rep.error.to_string());
      Ok(())
    })
    .unwrap();

  let body_ran = Arc::new(AtomicUsize::new(0));
  let br = Arc::clone(&body_ran);
  let pending_fiber = root
    .use_component(
      Component::new_async(move |ctx| {
        let (de, br) = (Arc::clone(&de), Arc::clone(&br));
        async move {
          br.fetch_add(1, Ordering::SeqCst);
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
  assert_eq!((pending_fiber.state(), body_ran.load(Ordering::SeqCst), disposed_effect.load(Ordering::SeqCst), errors.lock().unwrap().len()), (FiberState::Failed, 0, 0, 1));
  assert!(matches!(pending_fiber.snapshot(), FiberSnapshot::Failed { ref reason } if reason.contains("Tokio runtime")));
  assert!(root.get_service::<SvcA>().is_none());

  let ready_ran = Arc::new(AtomicUsize::new(0));
  let rr = Arc::clone(&ready_ran);
  let ready_fiber = root
    .use_component(
      Component::new_async(move |_| {
        let rr = Arc::clone(&rr);
        async move {
          rr.fetch_add(1, Ordering::SeqCst);
          Ok(EffectOutput::None)
        }
      })
      .with_name("ready-outside-tokio"),
    )
    .unwrap();
  assert_eq!((ready_fiber.state(), ready_ran.load(Ordering::SeqCst), errors.lock().unwrap().len()), (FiberState::Failed, 0, 2));
  assert!(matches!(ready_fiber.snapshot(), FiberSnapshot::Failed { ref reason } if reason.contains("Tokio runtime")));

  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
  rt.block_on(async {
    assert!(matches!(pending_fiber.await_active().await, Err(CoreError::Custom(ref m)) if m.contains("Tokio runtime")));
    assert!(matches!(pending_fiber.settle().await, FiberSnapshot::Failed { .. }));
    assert!(matches!(ready_fiber.await_active().await, Err(CoreError::Custom(ref m)) if m.contains("Tokio runtime")));
    pending_fiber.dispose().await.unwrap();
    ready_fiber.dispose().await.unwrap();
    assert_eq!((pending_fiber.state(), ready_fiber.state()), (FiberState::Disposed, FiberState::Disposed));
  });
}

#[test]
fn injected_fiber_update_and_dispose_initiated_outside_tokio_settle_cleanly() {
  let (root, seen) = (Context::new(), Arc::new(Mutex::new(Vec::<u32>::new())));
  let _d_svc = root.provide(Arc::new(SvcA)).unwrap();
  let s = Arc::clone(&seen);
  let comp = Component::with_config::<u32, _>(move |ctx, cfg| {
    let _a = ctx.service::<SvcA>()?;
    s.lock().unwrap().push(*cfg);
    Ok(EffectOutput::async_fn(|| async { Ok(()) }))
  })
  .with_name("outside-tokio-injected")
  .require::<SvcA>();

  let fiber = root.use_component_with(comp, Arc::new(1_u32), FiberOptions::default()).unwrap();
  let update_fut = fiber.update(Arc::new(2_u32));
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
  rt.block_on(async {
    update_fut.await.unwrap();
    fiber.await_active().await.unwrap();
    assert_eq!((fiber.state(), fiber.config().downcast::<u32>().ok().as_deref()), (FiberState::Active, Some(&2)));
  });
  let dispose_fut = fiber.dispose();
  rt.block_on(async {
    dispose_fut.await.unwrap();
    assert_eq!(fiber.state(), FiberState::Disposed);
  });
  assert!(!seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn try_replace_prunes_empty_runtime_without_deadlock_deterministic_and_concurrent() {
  let root = Context::new();
  let c1 = Component::new(|_| Ok(EffectOutput::None)).with_name("c1");
  let c2 = Component::new(|_| Ok(EffectOutput::None)).with_name("c2");
  let c3 = Component::new(|_| Ok(EffectOutput::None)).with_name("c3");

  // Deterministic case: begin_dispose marks fiber disposed while still in runtime.fibers,
  // triggering prune_runtime_if_empty inside try_replace.
  let f1 = root.use_component(c1.clone()).unwrap();
  f1.await_active().await.unwrap();
  f1.begin_dispose();
  let replaced = tokio::time::timeout(Duration::from_secs(5), async { root.try_replace(&c1, c2.clone()) }).await.expect("try_replace must not self-deadlock when pruning empty runtime").unwrap();
  assert_eq!(replaced.len(), 1);
  f1.dispose().await.unwrap();

  // Subsequent mount and try_replace on the root must succeed cleanly.
  let f2 = root.use_component(c2.clone()).unwrap();
  f2.await_active().await.unwrap();
  let replaced2 = tokio::time::timeout(Duration::from_secs(5), async { root.try_replace(&c2, c3.clone()) }).await.expect("subsequent try_replace must not deadlock").unwrap();
  assert_eq!(replaced2.len(), 1);
  f2.dispose().await.unwrap();

  // Concurrent race between fiber disposal and try_replace.
  for _ in 0..20 {
    let ca = Component::new(|_| Ok(EffectOutput::None)).with_name("race-a");
    let cb = Component::new(|_| Ok(EffectOutput::None)).with_name("race-b");
    let fa = root.use_component(ca.clone()).unwrap();
    fa.await_active().await.unwrap();

    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let (b1, b2) = (Arc::clone(&barrier), Arc::clone(&barrier));
    let (fa_disp, root_rep, ca_rep, cb_rep) = (fa.clone(), root.clone(), ca.clone(), cb.clone());

    let t1 = tokio::spawn(async move {
      b1.wait().await;
      fa_disp.dispose().await
    });
    let t2 = tokio::spawn(async move {
      b2.wait().await;
      root_rep.try_replace(&ca_rep, cb_rep)
    });

    let (r1, r2) = tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(t1, t2) }).await.expect("concurrent dispose + try_replace must not deadlock");
    r1.unwrap().unwrap();
    r2.unwrap().unwrap();
  }
}

#[tokio::test]
async fn fiber_spawn_rejects_non_running_states_pending_unloading_and_failed() {
  let root = Context::new();

  // 1. Pending state (waiting on missing required service)
  let pending_fiber = root.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name("pending-spawn").require::<SvcA>()).unwrap();
  assert_eq!(pending_fiber.state(), FiberState::Pending);
  let (ran_pending, dropped_pending) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  {
    let (r, d) = (Arc::clone(&ran_pending), Arc::clone(&dropped_pending));
    let guard = OnDrop(Some(Box::new(move || {
      d.fetch_add(1, Ordering::SeqCst);
    })));
    root.fiber_context(&pending_fiber).unwrap().spawn(Box::pin(async move {
      let _g = guard;
      r.fetch_add(1, Ordering::SeqCst);
    }));
  }
  assert_eq!((ran_pending.load(Ordering::SeqCst), dropped_pending.load(Ordering::SeqCst)), (0, 1));
  pending_fiber.dispose().await.unwrap();
  assert_eq!(pending_fiber.state(), FiberState::Disposed);

  // 2. Unloading state (during async teardown)
  let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
  let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
  let started_slot = Arc::new(Mutex::new(Some(started_tx)));
  let release_slot = Arc::new(Mutex::new(Some(release_rx)));
  let unloading_fiber = root
    .use_component(
      Component::new(move |_| {
        let (st, rl) = (Arc::clone(&started_slot), Arc::clone(&release_slot));
        Ok(EffectOutput::async_fn(move || async move {
          let tx = st.lock().unwrap().take();
          if let Some(tx) = tx {
            let _ = tx.send(());
          }
          let rx = rl.lock().unwrap().take();
          if let Some(rx) = rx {
            let _ = rx.await;
          }
          Ok(())
        }))
      })
      .with_name("unloading-spawn"),
    )
    .unwrap();
  unloading_fiber.await_active().await.unwrap();

  let disp_handle = tokio::spawn({
    let f = unloading_fiber.clone();
    async move { f.dispose().await }
  });
  started_rx.await.unwrap();
  assert_eq!(unloading_fiber.state(), FiberState::Unloading);

  let (ran_unloading, dropped_unloading) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  {
    let (r, d) = (Arc::clone(&ran_unloading), Arc::clone(&dropped_unloading));
    let guard = OnDrop(Some(Box::new(move || {
      d.fetch_add(1, Ordering::SeqCst);
    })));
    root.fiber_context(&unloading_fiber).unwrap().spawn(Box::pin(async move {
      let _g = guard;
      r.fetch_add(1, Ordering::SeqCst);
    }));
  }
  assert_eq!((ran_unloading.load(Ordering::SeqCst), dropped_unloading.load(Ordering::SeqCst)), (0, 1));
  let _ = release_tx.send(());
  disp_handle.await.unwrap().unwrap();
  assert_eq!(unloading_fiber.state(), FiberState::Disposed);

  // 3. Failed state
  let failed_fiber = root.use_component(Component::new(|_| Err(CoreError::custom("apply failed"))).with_name("failed-spawn")).unwrap();
  assert_eq!(failed_fiber.state(), FiberState::Failed);
  let (ran_failed, dropped_failed) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  {
    let (r, d) = (Arc::clone(&ran_failed), Arc::clone(&dropped_failed));
    let guard = OnDrop(Some(Box::new(move || {
      d.fetch_add(1, Ordering::SeqCst);
    })));
    root.fiber_context(&failed_fiber).unwrap().spawn(Box::pin(async move {
      let _g = guard;
      r.fetch_add(1, Ordering::SeqCst);
    }));
  }
  assert_eq!((ran_failed.load(Ordering::SeqCst), dropped_failed.load(Ordering::SeqCst)), (0, 1));
  failed_fiber.dispose().await.unwrap();
  assert_eq!(failed_fiber.state(), FiberState::Disposed);
}

#[tokio::test]
async fn disposable_async_dispose_concurrent_callers_and_fiber_dispose_wait_for_completion() {
  let root = Context::new();
  let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
  let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
  let finished = Arc::new(AtomicUsize::new(0));
  let disp_slot = Arc::new(Mutex::new(None));

  let (st, rl, fin, ds) = (Arc::new(Mutex::new(Some(started_tx))), Arc::new(Mutex::new(Some(release_rx))), Arc::clone(&finished), Arc::clone(&disp_slot));
  let fiber = root
    .use_component(
      Component::new(move |ctx| {
        let (st, rl, fin) = (Arc::clone(&st), Arc::clone(&rl), Arc::clone(&fin));
        let d = ctx.effect(
          move || {
            Ok(EffectOutput::async_fn(move || async move {
              let tx = st.lock().unwrap().take();
              if let Some(tx) = tx {
                let _ = tx.send(());
              }
              let rx = rl.lock().unwrap().take();
              if let Some(rx) = rx {
                let _ = rx.await;
              }
              fin.fetch_add(1, Ordering::SeqCst);
              Ok(())
            }))
          },
          Some("gated-async-effect"),
        )?;
        *ds.lock().unwrap() = Some(d);
        Ok(EffectOutput::None)
      })
      .with_name("concurrent-disposable-owner"),
    )
    .unwrap();
  fiber.await_active().await.unwrap();

  let d1 = disp_slot.lock().unwrap().take().unwrap();
  let d2 = d1.clone();

  let h1 = tokio::spawn(async move { d1.dispose().await });
  started_rx.await.unwrap();

  // Start second Disposable::dispose and Fiber::dispose while the async disposer is still in flight.
  let h2 = tokio::spawn(async move { d2.dispose().await });
  let hf = tokio::spawn({
    let f = fiber.clone();
    async move { f.dispose().await }
  });
  tokio::task::yield_now().await;
  assert_eq!(finished.load(Ordering::SeqCst), 0);
  assert!(!h1.is_finished() && !h2.is_finished() && !hf.is_finished());

  let _ = release_tx.send(());
  h1.await.unwrap().unwrap();
  h2.await.unwrap().unwrap();
  hf.await.unwrap().unwrap();
  assert_eq!(finished.load(Ordering::SeqCst), 1);
  assert_eq!(fiber.state(), FiberState::Disposed);
}

#[tokio::test]
async fn disposable_async_dispose_is_cancellation_safe_when_caller_dropped_mid_await() {
  let root = Context::new();
  let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
  let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
  let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
  let finished = Arc::new(AtomicUsize::new(0));

  let (st, rl, dn, fin) = (Arc::new(Mutex::new(Some(started_tx))), Arc::new(Mutex::new(Some(release_rx))), Arc::new(Mutex::new(Some(done_tx))), Arc::clone(&finished));
  let d1 = root
    .effect(
      move || {
        Ok(EffectOutput::async_fn(move || async move {
          let tx = st.lock().unwrap().take();
          if let Some(tx) = tx {
            let _ = tx.send(());
          }
          let rx = rl.lock().unwrap().take();
          if let Some(rx) = rx {
            let _ = rx.await;
          }
          fin.fetch_add(1, Ordering::SeqCst);
          let tx = dn.lock().unwrap().take();
          if let Some(tx) = tx {
            let _ = tx.send(());
          }
          Ok(())
        }))
      },
      Some("cancel-safe-effect"),
    )
    .unwrap();
  let d2 = d1.clone();

  // Drop caller future mid-await as soon as the disposer has started.
  tokio::select! {
    _ = d1.dispose() => panic!("dispose should still be waiting on release_rx"),
    _ = started_rx => {}
  }
  assert_eq!(finished.load(Ordering::SeqCst), 0);

  // Release the underlying spawned disposer; it must complete despite caller drop.
  let _ = release_tx.send(());
  done_rx.await.unwrap();
  assert_eq!(finished.load(Ordering::SeqCst), 1);
  d2.dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn disposable_async_dispose_enforces_owner_timeout_and_unblocks_waiters() {
  let root = Context::new();
  let disp_slot = Arc::new(Mutex::new(None));
  let ds = Arc::clone(&disp_slot);
  let fiber = root
    .use_component_with(
      Component::new(move |ctx| {
        let d = ctx.effect(|| Ok(EffectOutput::async_fn(|| async { std::future::pending::<Result<(), CoreError>>().await })), Some("hung-disposer"))?;
        *ds.lock().unwrap() = Some(d);
        Ok(EffectOutput::None)
      })
      .with_name("timeout-owner"),
      Arc::new(()),
      FiberOptions { dispose_timeout: Some(Duration::from_millis(50)), ..Default::default() },
    )
    .unwrap();
  fiber.await_active().await.unwrap();

  let d1 = disp_slot.lock().unwrap().take().unwrap();
  let d2 = d1.clone();

  let h1 = tokio::spawn(async move { d1.dispose().await });
  let h2 = tokio::spawn(async move { d2.dispose().await });

  tokio::time::advance(Duration::from_millis(60)).await;
  let r1 = h1.await.unwrap();
  let r2 = h2.await.unwrap();
  assert!(matches!(r1, Err(CoreError::Timeout { .. })) || matches!(r2, Err(CoreError::Timeout { .. })), "expected one caller to observe CoreError::Timeout, got r1={r1:?}, r2={r2:?}");
  fiber.dispose().await.unwrap();
  assert_eq!(fiber.state(), FiberState::Disposed);
}

#[tokio::test]
async fn high_fanout_component_fiber_registration_replace_and_disposal() {
  const TOTAL: usize = 1_500;
  let root = Context::new();
  let v1_runs = Arc::new(AtomicUsize::new(0));
  let v1_disposed = Arc::new(AtomicUsize::new(0));
  let (r1, d1) = (Arc::clone(&v1_runs), Arc::clone(&v1_disposed));
  let comp_v1 = Component::new(move |_| {
    r1.fetch_add(1, Ordering::Relaxed);
    let d1 = Arc::clone(&d1);
    Ok(EffectOutput::sync(move || {
      d1.fetch_add(1, Ordering::Relaxed);
      Ok(())
    }))
  })
  .with_name("fanout-v1");

  let mut fibers = Vec::with_capacity(TOTAL);
  for _ in 0..TOTAL {
    fibers.push(root.use_component(comp_v1.clone()).unwrap());
  }
  for f in &fibers {
    f.await_active().await.unwrap();
  }
  assert_eq!(v1_runs.load(Ordering::SeqCst), TOTAL);

  // Dispose the first 500 fibers in FIFO order (worst case for Vec::remove(0) shift).
  let remaining = fibers.split_off(500);
  for f in fibers {
    f.dispose().await.unwrap();
    assert_eq!(f.state(), FiberState::Disposed);
  }
  assert_eq!(v1_disposed.load(Ordering::SeqCst), 500);

  // Replace the shared component across all 1,000 remaining fibers; verify deterministic ID order.
  let v2_runs = Arc::new(AtomicUsize::new(0));
  let v2_disposed = Arc::new(AtomicUsize::new(0));
  let (r2, d2) = (Arc::clone(&v2_runs), Arc::clone(&v2_disposed));
  let comp_v2 = Component::new(move |_| {
    r2.fetch_add(1, Ordering::Relaxed);
    let d2 = Arc::clone(&d2);
    Ok(EffectOutput::sync(move || {
      d2.fetch_add(1, Ordering::Relaxed);
      Ok(())
    }))
  })
  .with_name("fanout-v2");

  let replaced = root.try_replace(&comp_v1, comp_v2.clone()).unwrap();
  assert_eq!(replaced.len(), TOTAL - 500);
  let expected_ids: Vec<u64> = remaining.iter().map(Fiber::id).collect();
  let replaced_ids: Vec<u64> = replaced.iter().map(Fiber::id).collect();
  assert_eq!(replaced_ids, expected_ids);
  for f in &replaced {
    f.await_active().await.unwrap();
    assert_eq!(f.name(), "fanout-v2");
  }
  assert_eq!(v1_disposed.load(Ordering::SeqCst), TOTAL);
  assert_eq!(v2_runs.load(Ordering::SeqCst), TOTAL - 500);

  // Dispose remaining fibers in interleaved (front/back) order and verify runtime prunes cleanly.
  let mut front = 0usize;
  let mut back = remaining.len();
  while front < back {
    remaining[front].dispose().await.unwrap();
    front += 1;
    if front < back {
      back -= 1;
      remaining[back].dispose().await.unwrap();
    }
  }
  root.flush().await;
  assert_eq!(v2_disposed.load(Ordering::SeqCst), TOTAL - 500);
  assert!(root.try_replace(&comp_v2, noop_comp()).unwrap().is_empty());
  assert!(root.try_replace(&comp_v1, noop_comp()).unwrap().is_empty());
}

#[tokio::test]
async fn wave43a_try_replace_unmounted_and_disposed_component_redirects_future_mounts() {
  let root = cordis_core::RootHandle::new();

  // 1. Replace a component that has NEVER been mounted, then mount the old handle.
  let (a_runs, b_runs) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let (ar, br) = (Arc::clone(&a_runs), Arc::clone(&b_runs));
  let comp_a = Component::new(move |_| {
    ar.fetch_add(1, Ordering::SeqCst);
    Ok(EffectOutput::None)
  })
  .with_name("unmounted-a");
  let comp_b = Component::new(move |_| {
    br.fetch_add(1, Ordering::SeqCst);
    Ok(EffectOutput::None)
  })
  .with_name("replacement-b");

  assert!(root.try_replace(&comp_a, comp_b).unwrap().is_empty());
  let f1 = root.use_component(comp_a).unwrap();
  f1.await_active().await.unwrap();
  assert_eq!(a_runs.load(Ordering::SeqCst), 0);
  assert_eq!(b_runs.load(Ordering::SeqCst), 1);
  assert_eq!(f1.name(), "replacement-b");
  f1.dispose().await.unwrap();

  // 2. Mount a component, dispose it completely, replace it while unmounted, then mount again.
  let (c_runs, d_runs) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let (cr, dr) = (Arc::clone(&c_runs), Arc::clone(&d_runs));
  let comp_c = Component::new(move |_| {
    cr.fetch_add(1, Ordering::SeqCst);
    Ok(EffectOutput::None)
  })
  .with_name("disposed-c");
  let comp_d = Component::new(move |_| {
    dr.fetch_add(1, Ordering::SeqCst);
    Ok(EffectOutput::None)
  })
  .with_name("replacement-d");

  let f_c = root.use_component(comp_c.clone()).unwrap();
  f_c.await_active().await.unwrap();
  assert_eq!(c_runs.load(Ordering::SeqCst), 1);
  f_c.dispose().await.unwrap();
  root.flush().await;

  assert!(root.try_replace(&comp_c, comp_d).unwrap().is_empty());
  let f2 = root.use_component(comp_c).unwrap();
  f2.await_active().await.unwrap();
  assert_eq!(c_runs.load(Ordering::SeqCst), 1);
  assert_eq!(d_runs.load(Ordering::SeqCst), 1);
  assert_eq!(f2.name(), "replacement-d");
  f2.dispose().await.unwrap();

  // 3. Chained replacement on unmounted components: e -> f -> g.
  let g_runs = Arc::new(AtomicUsize::new(0));
  let gr = Arc::clone(&g_runs);
  let comp_e = Component::new(|_| Ok(EffectOutput::None)).with_name("chain-e");
  let comp_f = Component::new(|_| Ok(EffectOutput::None)).with_name("chain-f");
  let comp_g = Component::new(move |_| {
    gr.fetch_add(1, Ordering::SeqCst);
    Ok(EffectOutput::None)
  })
  .with_name("chain-g");
  assert!(root.try_replace(&comp_e, comp_f.clone()).unwrap().is_empty());
  assert!(root.try_replace(&comp_f, comp_g).unwrap().is_empty());
  let f3 = root.use_component(comp_e).unwrap();
  f3.await_active().await.unwrap();
  assert_eq!(g_runs.load(Ordering::SeqCst), 1);
  assert_eq!(f3.name(), "chain-g");
  f3.dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_dispose_defers_dependency_detachment_until_on_dispose_finishes() {
  use cordis_core::Service;
  use std::sync::atomic::AtomicBool;
  struct SyncOrderDb {
    closed: Arc<AtomicBool>,
  }
  cordis_core::impl_service!(SyncOrderDb => "sync.order.db");

  let root = Context::new();
  let db_closed = Arc::new(AtomicBool::new(false));
  let closed_in_prov = Arc::clone(&db_closed);
  let provider = root
    .use_component(Component::new(move |ctx| {
      let c = Arc::clone(&closed_in_prov);
      ctx.provide(Arc::new(SyncOrderDb { closed: Arc::clone(&c) }))?;
      ctx.on_dispose(move || {
        c.store(true, Ordering::SeqCst);
        Ok(())
      })?;
      Ok(EffectOutput::None)
    }))
    .unwrap();
  provider.await_active().await.unwrap();

  let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
  let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
  let entered_slot = Arc::new(Mutex::new(Some(entered_tx)));
  let release_slot = Arc::new(Mutex::new(Some(release_rx)));
  let observed_in_dispose = Arc::new(Mutex::new(None::<Result<bool, CoreError>>));
  let obs_in = Arc::clone(&observed_in_dispose);

  let consumer = root
    .use_component(
      Component::new(move |ctx| {
        assert!(!ctx.service::<SyncOrderDb>()?.closed.load(Ordering::SeqCst));
        let (c2, etx, rrx, obs) = (ctx.clone(), Arc::clone(&entered_slot), Arc::clone(&release_slot), Arc::clone(&obs_in));
        ctx.on_dispose(move || {
          if let Some(tx) = etx.lock().unwrap().take() {
            let _ = tx.send(());
          }
          if let Some(rx) = rrx.lock().unwrap().take() {
            let _ = rx.recv();
          }
          let res = c2.service::<SyncOrderDb>().map(|db| db.closed.load(Ordering::SeqCst));
          *obs.lock().unwrap() = Some(res);
          Ok(())
        })?;
        Ok(EffectOutput::None)
      })
      .with_inject([SyncOrderDb::NAME]),
    )
    .unwrap();
  consumer.await_active().await.unwrap();

  let c_handle = tokio::task::spawn_blocking({
    let c = consumer.clone();
    let handle = tokio::runtime::Handle::current();
    move || handle.block_on(c.dispose())
  });
  entered_rx.await.unwrap();

  let p_task = tokio::spawn({
    let p = provider.clone();
    async move { p.dispose().await }
  });
  while root.get_service::<SyncOrderDb>().is_some() {
    tokio::task::yield_now().await;
  }
  assert!(!db_closed.load(Ordering::SeqCst), "provider must not run teardown while consumer sync on_dispose is active");

  release_tx.send(()).unwrap();
  c_handle.await.unwrap().unwrap();
  p_task.await.unwrap().unwrap();

  assert_eq!(*observed_in_dispose.lock().unwrap(), Some(Ok(false)), "consumer sync on_dispose must still resolve bound dependency before provider closes it");
  assert!(db_closed.load(Ordering::SeqCst));
}

#[tokio::test]
async fn sync_dispose_deferred_async_child_keeps_parent_dependency_attached() {
  use cordis_core::Service;
  use std::sync::atomic::AtomicBool;
  struct DeferredChildDb;
  cordis_core::impl_service!(DeferredChildDb => "sync.deferred.child.db");

  let root = Context::new();
  let db_closed = Arc::new(AtomicBool::new(false));
  let c_prov = Arc::clone(&db_closed);
  let provider = root
    .use_component(Component::new(move |ctx| {
      ctx.provide(Arc::new(DeferredChildDb))?;
      let c = Arc::clone(&c_prov);
      ctx.on_dispose(move || {
        c.store(true, Ordering::SeqCst);
        Ok(())
      })?;
      Ok(EffectOutput::None)
    }))
    .unwrap();
  provider.await_active().await.unwrap();

  let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
  let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
  let etx = Arc::new(Mutex::new(Some(entered_tx)));
  let rrx = Arc::new(Mutex::new(Some(release_rx)));
  let parent = root
    .use_component(
      Component::new(move |ctx| {
        let _ = ctx.service::<DeferredChildDb>()?;
        let (etx, rrx) = (Arc::clone(&etx), Arc::clone(&rrx));
        ctx.use_component(Component::new(move |_| {
          let (etx, rrx) = (Arc::clone(&etx), Arc::clone(&rrx));
          Ok(EffectOutput::async_disposer(move || {
            let tx = etx.lock().unwrap().take();
            let rx = rrx.lock().unwrap().take();
            Box::pin(async move {
              if let Some(tx) = tx {
                let _ = tx.send(());
              }
              if let Some(rx) = rx {
                let _ = rx.await;
              }
              Ok(())
            })
          }))
        }))?;
        Ok(EffectOutput::None)
      })
      .with_inject([DeferredChildDb::NAME]),
    )
    .unwrap();
  parent.await_active().await.unwrap();

  let parent_disp = tokio::spawn({
    let p = parent.clone();
    async move { p.dispose().await }
  });
  entered_rx.await.unwrap();

  let prov_disp = tokio::spawn({
    let p = provider.clone();
    async move { p.dispose().await }
  });
  while root.get_service::<DeferredChildDb>().is_some() {
    tokio::task::yield_now().await;
  }
  assert!(!db_closed.load(Ordering::SeqCst), "provider must wait for deferred async child disposal to finish");

  let _ = release_tx.send(());
  parent_disp.await.unwrap().unwrap();
  prov_disp.await.unwrap().unwrap();
  assert!(db_closed.load(Ordering::SeqCst));
}

#[tokio::test]
async fn sync_dispose_empty_disposables_fast_path_detaches_dependencies() {
  use cordis_core::Service;
  struct FastPathDb;
  cordis_core::impl_service!(FastPathDb => "sync.fast.path.db");

  let root = Context::new();
  let provider = root
    .use_component(Component::new(|ctx| {
      ctx.provide(Arc::new(FastPathDb))?;
      Ok(EffectOutput::None)
    }))
    .unwrap();
  provider.await_active().await.unwrap();

  let consumer = root
    .use_component(
      Component::new(|ctx| {
        let _ = ctx.service::<FastPathDb>()?;
        Ok(EffectOutput::None)
      })
      .with_inject([FastPathDb::NAME]),
    )
    .unwrap();
  consumer.await_active().await.unwrap();

  consumer.dispose().await.unwrap();
  assert!(consumer.is_disposed());
  provider.dispose().await.unwrap();
  assert!(provider.is_disposed());
}

#[test]
fn sync_fallback_dispose_preserves_bound_dep_during_on_dispose() {
  use cordis_core::Service;
  struct FallbackDb(u32);
  cordis_core::impl_service!(FallbackDb => "sync.fallback.db");

  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
  let (root, provider, consumer, observed) = rt.block_on(async {
    let root = Context::new();
    let provider = root
      .use_component(Component::new(|ctx| {
        ctx.provide(Arc::new(FallbackDb(42)))?;
        Ok(EffectOutput::None)
      }))
      .unwrap();
    provider.await_active().await.unwrap();

    let observed = Arc::new(Mutex::new(None::<Result<u32, CoreError>>));
    let obs = Arc::clone(&observed);
    let consumer = root
      .use_component(
        Component::new(move |ctx| {
          let _ = ctx.service::<FallbackDb>()?;
          let (c2, obs) = (ctx.clone(), Arc::clone(&obs));
          ctx.on_dispose(move || {
            *obs.lock().unwrap() = Some(c2.service::<FallbackDb>().map(|d| d.0));
            Ok(())
          })?;
          Ok(EffectOutput::None)
        })
        .with_inject([FallbackDb::NAME]),
      )
      .unwrap();
    consumer.await_active().await.unwrap();
    (root, provider, consumer, observed)
  });

  // Dispose outside any Tokio runtime to exercise the sync non-Tokio path.
  let mut fut = std::pin::pin!(consumer.dispose());
  let mut cx = std::task::Context::from_waker(Waker::noop());
  assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
  assert_eq!(*observed.lock().unwrap(), Some(Ok(42)));
  assert!(consumer.is_disposed());
  rt.block_on(provider.dispose()).unwrap();
  drop(root);
}

#[tokio::test]
async fn derived_root_restart_advances_generation_before_async_cleanup() {
  let root = Context::new();
  let entered = Arc::new(tokio::sync::Notify::new());
  let release = Arc::new(tokio::sync::Notify::new());
  let (e1, r1) = (Arc::clone(&entered), Arc::clone(&release));
  let _d = root
    .effect(
      move || {
        let (e, r) = (Arc::clone(&e1), Arc::clone(&r1));
        Ok(EffectOutput::async_fn(move || async move {
          e.notify_one();
          r.notified().await;
          Ok(())
        }))
      },
      None,
    )
    .unwrap();

  let stale_unattached = root.with_child_scope();
  let stale_attaching = root.with_child_scope();

  root.fiber().restart().unwrap();
  entered.notified().await;

  // Root generation has already advanced before async cleanup completes:
  // unattached stale derived root reports disposed & not ready immediately.
  assert!(stale_unattached.fiber().is_disposed());
  assert!(!stale_unattached.fiber().is_ready());

  // Late attachment on a stale derived root must fail with Disposed and mark it disposed.
  assert!(matches!(stale_attaching.on_dispose(|| Ok(())), Err(CoreError::Disposed)));
  assert!(stale_attaching.fiber().is_disposed());

  // A freshly derived root created after generation advance attaches cleanly.
  let fresh = root.with_child_scope();
  assert!(!fresh.fiber().is_disposed());
  let fresh_effect = fresh.on_dispose(|| Ok(())).unwrap();

  release.notify_one();
  assert_eq!(root.fiber().settle().await, FiberSnapshot::Active);
  fresh_effect.dispose().await.unwrap();
}

#[tokio::test]
async fn async_component_oneshot_waker_on_first_poll_becomes_active() {
  use std::{
    future::Future,
    pin::Pin,
    sync::atomic::AtomicBool,
    task::{Context as TaskContext, Poll, Waker},
  };

  struct OneShotWakerFuture {
    armed: bool,
    ready: Arc<AtomicBool>,
    slot: Arc<Mutex<Option<Waker>>>,
    armed_notify: Arc<tokio::sync::Notify>,
  }
  impl Future for OneShotWakerFuture {
    type Output = Result<EffectOutput, CoreError>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
      if self.ready.load(Ordering::Acquire) {
        return Poll::Ready(Ok(EffectOutput::None));
      }
      if !self.armed {
        self.armed = true;
        *self.slot.lock().unwrap() = Some(cx.waker().clone());
        self.armed_notify.notify_one();
      }
      Poll::Pending
    }
  }

  let root = Context::new();
  let ready = Arc::new(AtomicBool::new(false));
  let slot = Arc::new(Mutex::new(None::<Waker>));
  let armed_notify = Arc::new(tokio::sync::Notify::new());
  let (r1, s1, n1) = (Arc::clone(&ready), Arc::clone(&slot), Arc::clone(&armed_notify));

  let fiber = root
    .use_component(Component::new_async(move |_| OneShotWakerFuture { armed: false, ready: Arc::clone(&r1), slot: Arc::clone(&s1), armed_notify: Arc::clone(&n1) }).with_name("oneshot-waker"))
    .unwrap();

  armed_notify.notified().await;
  ready.store(true, Ordering::Release);
  slot.lock().unwrap().take().expect("first poll must register a real Tokio waker").wake();

  fiber.await_active().await.unwrap();
  assert_eq!(fiber.state(), FiberState::Active);
  fiber.dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn async_component_apply_timeout_unified_for_ready_and_pending() {
  let root = Context::new();
  let opts = FiberOptions { apply_timeout: Some(Duration::from_millis(50)), dispose_timeout: None };
  let pending_fiber = root
    .use_component_with(
      Component::new_async(|_| async {
        std::future::pending::<()>().await;
        Ok(EffectOutput::None)
      })
      .with_name("pending-timeout"),
      Arc::new(()),
      opts.clone(),
    )
    .unwrap();
  let ready_fiber = root.use_component_with(Component::new_async(|_| async { Ok(EffectOutput::None) }).with_name("ready-timeout"), Arc::new(()), opts).unwrap();

  ready_fiber.await_active().await.unwrap();
  assert_eq!(ready_fiber.state(), FiberState::Active);

  tokio::time::advance(Duration::from_millis(60)).await;
  assert!(matches!(pending_fiber.settle().await, FiberSnapshot::Failed { ref reason } if reason.contains("timed out")));

  ready_fiber.dispose().await.unwrap();
  pending_fiber.dispose().await.unwrap();
}

async fn assert_on_update_pre_restart_failure(should_panic: bool, expected: &'static str) {
  let (root, cleanup_count, errors) = (Context::new(), Arc::new(AtomicUsize::new(0)), Arc::new(Mutex::new(Vec::<String>::new())));
  let (cc, errs) = (Arc::clone(&cleanup_count), Arc::clone(&errors));
  let _d_err = root
    .on_error(move |rep| {
      errs.lock().unwrap().push(rep.error.to_string());
      Ok(())
    })
    .unwrap();

  let comp = Component::with_config::<u32, _>(move |ctx, _| {
    let _prov = ctx.provide(Arc::new(SvcA))?;
    let c = Arc::clone(&cc);
    let _eff = ctx.on_dispose(move || {
      c.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })?;
    let _hook = ctx.fiber().on_update(move |_, _next| {
      Box::pin(async move {
        assert!(!should_panic, "{expected}");
        Err(CoreError::custom(expected))
      })
    })?;
    Ok(EffectOutput::None)
  })
  .with_name("update-pre-fail");

  let fiber = root.use_component_with(comp, Arc::new(1_u32), FiberOptions::default()).unwrap();
  fiber.await_active().await.unwrap();
  assert!(root.get_service::<SvcA>().is_some());

  let err = fiber.update(Arc::new(2_u32)).await.expect_err("pre-restart update hook failure must return Err");
  assert!(err.to_string().contains(expected), "unexpected error: {err}");
  assert_eq!(fiber.state(), FiberState::Failed);
  assert!(matches!(fiber.snapshot(), FiberSnapshot::Failed { ref reason } if reason.contains(expected)));
  assert!(root.get_service::<SvcA>().is_none());
  assert_eq!(cleanup_count.load(Ordering::SeqCst), 1);
  assert_eq!(fiber.config().downcast::<u32>().ok().as_deref(), Some(&1));
  let reported = errors.lock().unwrap().clone();
  assert_eq!(reported.len(), 1, "expected exactly 1 on_error report, got: {reported:?}");
  assert!(reported[0].contains(expected));

  fiber.dispose().await.unwrap();
  root.flush().await;
}

#[tokio::test]
async fn on_update_error_before_next_unloads_fails_and_reports_once() {
  assert_on_update_pre_restart_failure(false, "update hook failed before next").await;
}

#[tokio::test]
async fn on_update_panic_before_next_unloads_fails_and_reports_once() {
  assert_on_update_pre_restart_failure(true, "update hook panicked before next").await;
}

#[tokio::test]
async fn on_update_error_after_next_keeps_new_generation_active_and_reports_once() {
  let (root, cleanup_count, errors) = (Context::new(), Arc::new(AtomicUsize::new(0)), Arc::new(Mutex::new(Vec::<String>::new())));
  let (cc, errs) = (Arc::clone(&cleanup_count), Arc::clone(&errors));
  let _d_err = root
    .on_error(move |rep| {
      errs.lock().unwrap().push(rep.error.to_string());
      Ok(())
    })
    .unwrap();

  let comp = Component::with_config::<u32, _>(move |ctx, cfg| {
    let _prov = ctx.provide_named("post-restart-svc", Arc::new(*cfg))?;
    let c = Arc::clone(&cc);
    let _eff = ctx.on_dispose(move || {
      c.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })?;
    let _hook = ctx.fiber().on_update(|_, next| {
      Box::pin(async move {
        next().await?;
        Err(CoreError::custom("update hook failed after next"))
      })
    })?;
    Ok(EffectOutput::None)
  })
  .with_name("update-post-fail");

  let fiber = root.use_component_with(comp, Arc::new(1_u32), FiberOptions::default()).unwrap();
  fiber.await_active().await.unwrap();
  let gen_before = fiber.generation();

  let err = fiber.update(Arc::new(2_u32)).await.expect_err("post-restart update hook failure must return Err");
  assert!(err.to_string().contains("update hook failed after next"));
  assert_eq!(fiber.state(), FiberState::Active);
  assert_eq!(fiber.generation(), gen_before + 1);
  assert_eq!(fiber.config().downcast::<u32>().ok().as_deref(), Some(&2));
  assert_eq!(root.get_named::<u32>("post-restart-svc").as_deref(), Some(&2));
  assert_eq!(cleanup_count.load(Ordering::SeqCst), 1);
  let reported = errors.lock().unwrap().clone();
  assert_eq!(reported.len(), 1, "expected exactly 1 on_error report, got: {reported:?}");
  assert!(reported[0].contains("update hook failed after next"));

  fiber.dispose().await.unwrap();
  root.flush().await;
}

#[tokio::test]
async fn on_update_restart_failure_propagates_without_double_reporting() {
  let (root, errors) = (Context::new(), Arc::new(Mutex::new(Vec::<String>::new())));
  let errs = Arc::clone(&errors);
  let _d_err = root
    .on_error(move |rep| {
      errs.lock().unwrap().push(rep.error.to_string());
      Ok(())
    })
    .unwrap();

  let comp = Component::with_config::<u32, _>(move |ctx, cfg| {
    if *cfg == 2 {
      return Err(CoreError::custom("restart apply failed"));
    }
    let _hook = ctx.fiber().on_update(|_, next| Box::pin(async move { next().await }))?;
    Ok(EffectOutput::None)
  })
  .with_name("update-restart-fail");

  let fiber = root.use_component_with(comp, Arc::new(1_u32), FiberOptions::default()).unwrap();
  fiber.await_active().await.unwrap();

  let err = fiber.update(Arc::new(2_u32)).await.expect_err("failed restart must propagate Err");
  assert!(err.to_string().contains("restart apply failed"), "unexpected error: {err}");
  assert_eq!(fiber.state(), FiberState::Failed);
  let reported = errors.lock().unwrap().clone();
  assert_eq!(reported.len(), 1, "restart failure must not be double-reported, got: {reported:?}");
  assert!(reported[0].contains("restart apply failed"));

  fiber.dispose().await.unwrap();
  root.flush().await;
}

#[tokio::test]
async fn root_fiber_on_update_error_before_next_stays_active_and_reports_once() {
  let (root, errors) = (Context::new(), Arc::new(Mutex::new(Vec::<String>::new())));
  let errs = Arc::clone(&errors);
  let _d_err = root
    .on_error(move |rep| {
      errs.lock().unwrap().push(rep.error.to_string());
      Ok(())
    })
    .unwrap();

  root.fiber().update(Arc::new(10_u32)).await.unwrap();
  assert_eq!(root.fiber().config().downcast::<u32>().ok().as_deref(), Some(&10));

  let _hook = root.fiber().on_update(|_, _next| Box::pin(async move { Err(CoreError::custom("root update hook failed")) })).unwrap();

  let err = root.fiber().update(Arc::new(20_u32)).await.expect_err("root update hook failure must return Err");
  assert!(err.to_string().contains("root update hook failed"));
  assert_eq!(root.fiber().state(), FiberState::Active);
  assert_eq!(root.fiber().config().downcast::<u32>().ok().as_deref(), Some(&10));
  let reported = errors.lock().unwrap().clone();
  assert_eq!(reported.len(), 1, "expected exactly 1 on_error report, got: {reported:?}");
  assert!(reported[0].contains("root update hook failed"));
}

#[tokio::test]
async fn start_deadline_overflow_apply_and_dispose_timeout_duration_max() {
  let root = Context::new();
  let (applied, disposed) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let (a, d) = (Arc::clone(&applied), Arc::clone(&disposed));

  let comp = Component::new_async(move |_| {
    let (a, d) = (Arc::clone(&a), Arc::clone(&d));
    async move {
      tokio::task::yield_now().await;
      a.fetch_add(1, Ordering::SeqCst);
      Ok(EffectOutput::async_fn(move || async move {
        tokio::task::yield_now().await;
        d.fetch_add(1, Ordering::SeqCst);
        Ok(())
      }))
    }
  })
  .with_name("duration-max-timeout");

  let opts = FiberOptions { apply_timeout: Some(Duration::MAX), dispose_timeout: Some(Duration::MAX) };
  let fiber = root.use_component_with(comp, Arc::new(()), opts).unwrap();

  let snap = tokio::time::timeout(Duration::from_secs(5), fiber.settle()).await.expect("fiber.settle() must not hang on Duration::MAX apply_timeout");
  assert_eq!(snap, FiberSnapshot::Active);
  fiber.await_active().await.unwrap();
  tokio::time::timeout(Duration::from_secs(5), root.flush()).await.expect("root.flush() must not hang after Duration::MAX apply");
  assert_eq!(applied.load(Ordering::SeqCst), 1);

  tokio::time::timeout(Duration::from_secs(5), fiber.dispose()).await.expect("fiber.dispose() must not hang on Duration::MAX dispose_timeout").unwrap();
  let snap = tokio::time::timeout(Duration::from_secs(5), fiber.settle()).await.expect("fiber.settle() must not hang after dispose");
  assert_eq!(snap, FiberSnapshot::Disposed);
  tokio::time::timeout(Duration::from_secs(5), root.flush()).await.expect("root.flush() must not hang after Duration::MAX dispose");
  assert_eq!(disposed.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn try_replace_and_use_component_with_modified_clone_of_mounted_component_avoids_split_brain() {
  let root = Context::new();
  let (runs_a, runs_b) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let (ra, rb) = (Arc::clone(&runs_a), Arc::clone(&runs_b));

  let comp_a = Component::new(move |_| {
    ra.fetch_add(1, Ordering::SeqCst);
    Ok(EffectOutput::None)
  })
  .with_name("a");
  let comp_b = Component::new(move |_| {
    rb.fetch_add(1, Ordering::SeqCst);
    Ok(EffectOutput::None)
  })
  .with_name("b_v1");

  assert_eq!(comp_b.id(), comp_b.clone().id());
  let comp_b_v2 = comp_b.clone().with_name("b_v2").require::<SvcA>();
  assert_ne!(comp_b_v2.id(), comp_b.id());
  assert_ne!(comp_b.clone().with_static_name("b_s").id(), comp_b.id());
  assert_ne!(comp_b.clone().with_inject(Inject::empty().require::<SvcA>()).id(), comp_b.id());
  assert_ne!(comp_b.clone().with_provide(["svc_a"]).id(), comp_b.id());
  assert_ne!(comp_b.clone().provide_service::<SvcA>().id(), comp_b.id());
  assert_ne!(comp_b.clone().optional::<SvcA>().id(), comp_b.id());
  assert_ne!(comp_b.clone().require_name("svc_a").id(), comp_b.id());
  assert_ne!(comp_b.clone().optional_name("svc_a").id(), comp_b.id());

  let fiber_a = root.use_component(comp_a.clone()).unwrap();
  let fiber_b = root.use_component(comp_b.clone()).unwrap();
  fiber_a.await_active().await.unwrap();
  fiber_b.await_active().await.unwrap();
  assert_eq!((runs_a.load(Ordering::SeqCst), runs_b.load(Ordering::SeqCst)), (1, 1));

  let replaced = root.try_replace(&comp_a, comp_b_v2).unwrap();
  assert_eq!(replaced.len(), 1);
  root.flush().await;

  assert_eq!(fiber_a.name(), "b_v2");
  assert!(matches!(fiber_a.snapshot(), FiberSnapshot::Pending { ref missing, ref contended } if missing == &vec!["svc_a".to_owned()] && contended.is_empty()));
  assert_eq!((fiber_b.name().as_str(), fiber_b.state(), runs_b.load(Ordering::SeqCst)), ("b_v1", FiberState::Active, 1));

  let _prov_a = root.provide(Arc::new(SvcA)).unwrap();
  fiber_a.await_active().await.unwrap();
  assert_eq!((fiber_a.name().as_str(), fiber_a.state(), runs_b.load(Ordering::SeqCst)), ("b_v2", FiberState::Active, 2));
  assert_eq!((fiber_b.name().as_str(), fiber_b.state()), ("b_v1", FiberState::Active));

  let fiber_b_v3 = root.use_component(comp_b.clone().with_name("b_v3").require::<SvcB>()).unwrap();
  root.flush().await;
  assert_eq!(fiber_b_v3.name(), "b_v3");
  assert!(matches!(fiber_b_v3.snapshot(), FiberSnapshot::Pending { ref missing, ref contended } if missing == &vec!["svc_b".to_owned()] && contended.is_empty()));
  assert_eq!((fiber_b.name().as_str(), fiber_b.state()), ("b_v1", FiberState::Active));

  for f in [fiber_a, fiber_b, fiber_b_v3] {
    f.dispose().await.unwrap();
  }
  root.flush().await;
}

#[tokio::test]
async fn try_replace_modified_clone_cycle_detection_and_unmodified_clone_reuse() {
  let root = Context::new();
  let comp_a = noop_comp().with_name("a").require::<SvcB>().provide_service::<SvcA>();
  let comp_b = noop_comp().with_name("b").require::<SvcA>();

  let fa = root.use_component(comp_a).unwrap();
  let fb = root.use_component(comp_b.clone()).unwrap();
  root.flush().await;

  let cyclic = comp_b.clone().with_name("b_cyclic").provide_service::<SvcB>();
  assert!(matches!(root.try_replace(&comp_b, cyclic), Err(CoreError::CircularDependency { cycle, .. }) if cycle.len() == 3));
  assert_eq!(fb.name(), "b");

  let runs_y = Arc::new(AtomicUsize::new(0));
  let ry = Arc::clone(&runs_y);
  let comp_x = noop_comp().with_name("x");
  let comp_y = Component::new(move |_| {
    ry.fetch_add(1, Ordering::SeqCst);
    Ok(EffectOutput::None)
  })
  .with_name("y");
  let fx = root.use_component(comp_x.clone()).unwrap();
  let fy = root.use_component(comp_y.clone()).unwrap();
  fx.await_active().await.unwrap();
  fy.await_active().await.unwrap();
  assert_eq!(runs_y.load(Ordering::SeqCst), 1);

  let replaced = root.try_replace(&comp_x, comp_y.clone()).unwrap();
  assert_eq!(replaced.len(), 1);
  fx.await_active().await.unwrap();
  assert_eq!((fx.name().as_str(), fy.name().as_str(), runs_y.load(Ordering::SeqCst)), ("y", "y", 2));

  for f in [fa, fb, fx, fy] {
    f.dispose().await.unwrap();
  }
  root.flush().await;
}

#[tokio::test]
async fn restart_during_async_apply_aborts_signal_synchronously_and_reloads_cleanly() {
  let (root, errors) = (Context::new(), Arc::new(Mutex::new(Vec::<String>::new())));
  let errs = Arc::clone(&errors);
  let _d_err = root
    .on_error(move |rep| {
      errs.lock().unwrap().push(rep.error.to_string());
      Ok(())
    })
    .unwrap();

  let ((enter_tx, enter_rx), (release_tx, release_rx)) = (tokio::sync::oneshot::channel::<()>(), tokio::sync::oneshot::channel::<()>());
  let (enter_tx, release_rx) = (Arc::new(Mutex::new(Some(enter_tx))), Arc::new(Mutex::new(Some(release_rx))));
  let (runs, cleaned) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let (et, rr, r, cl) = (Arc::clone(&enter_tx), Arc::clone(&release_rx), Arc::clone(&runs), Arc::clone(&cleaned));

  let comp = Component::new_async(move |ctx| {
    let (et, rr, r, cl) = (Arc::clone(&et), Arc::clone(&rr), Arc::clone(&r), Arc::clone(&cl));
    async move {
      let attempt = r.fetch_add(1, Ordering::SeqCst);
      if attempt == 0 {
        let sig = ctx.fiber().signal();
        let _eff = ctx.on_dispose(move || {
          cl.fetch_add(1, Ordering::SeqCst);
          Ok(())
        })?;
        if let Some(tx) = et.lock().unwrap().take() {
          let _ = tx.send(());
        }
        sig.aborted().await;
        let rx = rr.lock().unwrap().take();
        if let Some(rx) = rx {
          let _ = rx.await;
        }
        return Err(CoreError::Aborted);
      }
      Ok(EffectOutput::None)
    }
  })
  .with_name("restart-async-apply");

  let fiber = root.use_component(comp).unwrap();
  tokio::time::timeout(Duration::from_secs(5), enter_rx).await.expect("apply must enter").unwrap();
  let sig_before = fiber.signal();
  assert!(!sig_before.is_aborted());

  fiber.restart().unwrap();
  assert!(sig_before.is_aborted(), "restart() must abort active signal synchronously");
  assert!(fiber.signal().is_aborted(), "Fiber::signal() must return an already-aborted signal while restart is pending");

  release_tx.send(()).unwrap();
  tokio::time::timeout(Duration::from_secs(5), fiber.await_active()).await.expect("reloaded fiber must become active").unwrap();
  assert_eq!((fiber.state(), runs.load(Ordering::SeqCst), cleaned.load(Ordering::SeqCst)), (FiberState::Active, 2, 1));
  assert!(errors.lock().unwrap().is_empty(), "cooperative abort must not report errors: {:?}", *errors.lock().unwrap());

  fiber.dispose().await.unwrap();
  root.flush().await;
}

#[tokio::test]
async fn try_replace_during_async_apply_aborts_signal_synchronously_and_loads_replacement() {
  let (root, errors) = (Context::new(), Arc::new(Mutex::new(Vec::<String>::new())));
  let errs = Arc::clone(&errors);
  let _d_err = root
    .on_error(move |rep| {
      errs.lock().unwrap().push(rep.error.to_string());
      Ok(())
    })
    .unwrap();

  let (enter_tx, enter_rx) = tokio::sync::oneshot::channel::<()>();
  let enter_tx = Arc::new(Mutex::new(Some(enter_tx)));
  let (cleaned, v2_runs) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let (et, cl, r2) = (Arc::clone(&enter_tx), Arc::clone(&cleaned), Arc::clone(&v2_runs));

  let comp_v1 = Component::new_async(move |ctx| {
    let (et, cl) = (Arc::clone(&et), Arc::clone(&cl));
    async move {
      let sig = ctx.fiber().signal();
      let _eff = ctx.on_dispose(move || {
        cl.fetch_add(1, Ordering::SeqCst);
        Ok(())
      })?;
      if let Some(tx) = et.lock().unwrap().take() {
        let _ = tx.send(());
      }
      sig.aborted().await;
      Err(CoreError::Aborted)
    }
  })
  .with_name("replace-v1");

  let comp_v2 = Component::new(move |_| {
    r2.fetch_add(1, Ordering::SeqCst);
    Ok(EffectOutput::None)
  })
  .with_name("replace-v2");

  let fiber = root.use_component(comp_v1.clone()).unwrap();
  tokio::time::timeout(Duration::from_secs(5), enter_rx).await.expect("v1 apply must enter").unwrap();
  let sig_before = fiber.signal();
  assert!(!sig_before.is_aborted());

  let replaced = root.try_replace(&comp_v1, comp_v2).unwrap();
  assert_eq!(replaced.len(), 1);
  assert!(sig_before.is_aborted(), "try_replace must abort active signal synchronously");

  tokio::time::timeout(Duration::from_secs(5), fiber.await_active()).await.expect("replaced fiber must become active").unwrap();
  assert_eq!((fiber.name().as_str(), fiber.state(), cleaned.load(Ordering::SeqCst), v2_runs.load(Ordering::SeqCst)), ("replace-v2", FiberState::Active, 1, 1));
  assert!(errors.lock().unwrap().is_empty(), "hot-replace abort must not report errors: {:?}", *errors.lock().unwrap());

  fiber.dispose().await.unwrap();
  root.flush().await;
}

#[tokio::test]
async fn restart_during_async_update_aborts_signal_synchronously_and_reloads_cleanly() {
  let (root, errors) = (Context::new(), Arc::new(Mutex::new(Vec::<String>::new())));
  let errs = Arc::clone(&errors);
  let _d_err = root
    .on_error(move |rep| {
      errs.lock().unwrap().push(rep.error.to_string());
      Ok(())
    })
    .unwrap();

  let (enter_tx, enter_rx) = tokio::sync::oneshot::channel::<()>();
  let enter_tx = Arc::new(Mutex::new(Some(enter_tx)));
  let (runs, cleaned) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let (et, r, cl) = (Arc::clone(&enter_tx), Arc::clone(&runs), Arc::clone(&cleaned));

  let comp = Component::with_config::<u32, _>(move |ctx, _| {
    let attempt = r.fetch_add(1, Ordering::SeqCst);
    if attempt == 0 {
      let (et, cl) = (Arc::clone(&et), Arc::clone(&cl));
      let _eff = ctx.on_dispose(move || {
        cl.fetch_add(1, Ordering::SeqCst);
        Ok(())
      })?;
      let fiber_c = ctx.fiber().clone();
      let _hook = ctx.fiber().on_update(move |_, _next| {
        let (et, f) = (Arc::clone(&et), fiber_c.clone());
        Box::pin(async move {
          let sig = f.signal();
          if let Some(tx) = et.lock().unwrap().take() {
            let _ = tx.send(());
          }
          sig.aborted().await;
          Err(CoreError::Aborted)
        })
      })?;
    }
    Ok(EffectOutput::None)
  })
  .with_name("restart-async-update");

  let fiber = root.use_component_with(comp, Arc::new(1_u32), FiberOptions::default()).unwrap();
  fiber.await_active().await.unwrap();

  let upd = tokio::spawn(fiber.update(Arc::new(2_u32)));
  tokio::time::timeout(Duration::from_secs(5), enter_rx).await.expect("on_update must enter").unwrap();
  let sig_before = fiber.signal();
  assert!(!sig_before.is_aborted());

  fiber.restart().unwrap();
  assert!(sig_before.is_aborted(), "restart() during update must abort signal synchronously");

  let upd_res = tokio::time::timeout(Duration::from_secs(5), upd).await.expect("update must settle").unwrap();
  assert!(matches!(upd_res, Err(CoreError::Aborted)));
  tokio::time::timeout(Duration::from_secs(5), fiber.await_active()).await.expect("fiber must reload to Active").unwrap();
  assert_eq!((fiber.state(), runs.load(Ordering::SeqCst), cleaned.load(Ordering::SeqCst)), (FiberState::Active, 2, 1));
  assert!(errors.lock().unwrap().is_empty(), "update abort must not report errors: {:?}", *errors.lock().unwrap());

  fiber.dispose().await.unwrap();
  root.flush().await;
}

#[tokio::test]
async fn superseded_non_cancellation_error_reports_without_blocking_reload_and_current_epoch_aborted_fails() {
  let (root, errors) = (Context::new(), Arc::new(Mutex::new(Vec::<String>::new())));
  let errs = Arc::clone(&errors);
  let _d_err = root
    .on_error(move |rep| {
      errs.lock().unwrap().push(rep.error.to_string());
      Ok(())
    })
    .unwrap();

  // 1. Superseded apply returning non-cancellation error reports error and still reloads to Active.
  let ((enter_tx, enter_rx), (release_tx, release_rx)) = (tokio::sync::oneshot::channel::<()>(), tokio::sync::oneshot::channel::<()>());
  let (enter_tx, release_rx) = (Arc::new(Mutex::new(Some(enter_tx))), Arc::new(Mutex::new(Some(release_rx))));
  let (runs, cleaned) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let (et, rr, r, cl) = (Arc::clone(&enter_tx), Arc::clone(&release_rx), Arc::clone(&runs), Arc::clone(&cleaned));

  let apply_fiber = root
    .use_component(
      Component::new_async(move |ctx| {
        let (et, rr, r, cl) = (Arc::clone(&et), Arc::clone(&rr), Arc::clone(&r), Arc::clone(&cl));
        async move {
          let attempt = r.fetch_add(1, Ordering::SeqCst);
          if attempt == 0 {
            let _eff = ctx.on_dispose(move || {
              cl.fetch_add(1, Ordering::SeqCst);
              Ok(())
            })?;
            if let Some(tx) = et.lock().unwrap().take() {
              let _ = tx.send(());
            }
            let rx = rr.lock().unwrap().take();
            if let Some(rx) = rx {
              let _ = rx.await;
            }
            return Err(CoreError::custom("superseded apply boom"));
          }
          Ok(EffectOutput::None)
        }
      })
      .with_name("superseded-apply-err"),
    )
    .unwrap();

  tokio::time::timeout(Duration::from_secs(5), enter_rx).await.expect("apply must enter").unwrap();
  apply_fiber.restart().unwrap();
  release_tx.send(()).unwrap();
  tokio::time::timeout(Duration::from_secs(5), apply_fiber.await_active()).await.expect("apply_fiber must reload to Active").unwrap();
  assert_eq!((apply_fiber.state(), runs.load(Ordering::SeqCst), cleaned.load(Ordering::SeqCst)), (FiberState::Active, 2, 1));
  assert!(errors.lock().unwrap().iter().any(|e| e.contains("superseded apply boom")));

  // 2. Superseded update returning non-cancellation error reports error and still reloads to Active.
  let ((u_enter_tx, u_enter_rx), (u_rel_tx, u_rel_rx)) = (tokio::sync::oneshot::channel::<()>(), tokio::sync::oneshot::channel::<()>());
  let (u_enter_tx, u_rel_rx) = (Arc::new(Mutex::new(Some(u_enter_tx))), Arc::new(Mutex::new(Some(u_rel_rx))));
  let u_runs = Arc::new(AtomicUsize::new(0));
  let (uet, urr, ur) = (Arc::clone(&u_enter_tx), Arc::clone(&u_rel_rx), Arc::clone(&u_runs));

  let upd_fiber = root
    .use_component_with(
      Component::with_config::<u32, _>(move |ctx, _| {
        if ur.fetch_add(1, Ordering::SeqCst) == 0 {
          let (uet, urr) = (Arc::clone(&uet), Arc::clone(&urr));
          let _hook = ctx.fiber().on_update(move |_, _next| {
            let (uet, urr) = (Arc::clone(&uet), Arc::clone(&urr));
            Box::pin(async move {
              if let Some(tx) = uet.lock().unwrap().take() {
                let _ = tx.send(());
              }
              let rx = urr.lock().unwrap().take();
              if let Some(rx) = rx {
                let _ = rx.await;
              }
              Err(CoreError::custom("superseded update boom"))
            })
          })?;
        }
        Ok(EffectOutput::None)
      })
      .with_name("superseded-update-err"),
      Arc::new(1_u32),
      FiberOptions::default(),
    )
    .unwrap();
  upd_fiber.await_active().await.unwrap();

  let upd = tokio::spawn(upd_fiber.update(Arc::new(2_u32)));
  tokio::time::timeout(Duration::from_secs(5), u_enter_rx).await.expect("update hook must enter").unwrap();
  upd_fiber.restart().unwrap();
  u_rel_tx.send(()).unwrap();
  let upd_res = tokio::time::timeout(Duration::from_secs(5), upd).await.expect("update must settle").unwrap();
  assert!(matches!(upd_res, Err(CoreError::Custom(ref m)) if m.contains("superseded update boom")));
  tokio::time::timeout(Duration::from_secs(5), upd_fiber.await_active()).await.expect("upd_fiber must reload to Active").unwrap();
  assert_eq!((upd_fiber.state(), u_runs.load(Ordering::SeqCst)), (FiberState::Active, 2));
  assert!(errors.lock().unwrap().iter().any(|e| e.contains("superseded update boom")));

  // 3. Current-epoch hook returning CoreError::Aborted without an aborted signal still records Failed and reports error.
  let err_count_before = errors.lock().unwrap().len();
  let aborted_fiber = root.use_component(Component::new_async(|_| async { Err(CoreError::Aborted) }).with_name("unaborted-aborted-err")).unwrap();
  let snap = tokio::time::timeout(Duration::from_secs(5), aborted_fiber.settle()).await.expect("aborted_fiber must settle");
  assert!(matches!(snap, FiberSnapshot::Failed { .. }), "expected Failed snapshot, got: {snap:?}");
  assert_eq!(aborted_fiber.state(), FiberState::Failed);
  assert_eq!(errors.lock().unwrap().len(), err_count_before + 1);

  for f in [apply_fiber, upd_fiber, aborted_fiber] {
    f.dispose().await.unwrap();
  }
  root.flush().await;
}

#[tokio::test]
async fn fiber_set_inject_narrowing_adding_optional_failed_and_error_guards() {
  use cordis_core::Service;
  use std::sync::atomic::AtomicBool;
  struct DynA;
  cordis_core::impl_service!(DynA => "dyn.a");
  struct DynB;
  cordis_core::impl_service!(DynB => "dyn.b");
  struct DynC;
  cordis_core::impl_service!(DynC => "dyn.c");
  struct DynOpt;
  cordis_core::impl_service!(DynOpt => "dyn.opt");

  let root = Context::new();

  // 1. Root fiber and derived root fiber reject set_inject.
  assert!(root.fiber().set_inject(Inject::of::<DynA>()).is_err());
  let derived = root.extend();
  assert!(derived.fiber().set_inject(Inject::of::<DynA>()).is_err());

  // 2. Disposed fiber returns CoreError::Disposed and leaves inject unchanged.
  let disp_fiber = root.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name("disposed-set-inject")).unwrap();
  disp_fiber.await_active().await.unwrap();
  disp_fiber.dispose().await.unwrap();
  assert!(matches!(disp_fiber.set_inject(Inject::of::<DynA>()), Err(CoreError::Disposed)));
  assert!(disp_fiber.inject().is_empty());

  // 3. Disjointness (declared & live provisions) and cycle detection reject without mutating inject.
  let prov_a = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(DynA))?;
        Ok(EffectOutput::None)
      })
      .with_name("prov-a")
      .provide_service::<DynA>(),
    )
    .unwrap();
  prov_a.await_active().await.unwrap();

  let prov_b = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(DynB))?;
        Ok(EffectOutput::None)
      })
      .with_name("prov-b")
      .require::<DynA>()
      .provide_service::<DynB>(),
    )
    .unwrap();
  prov_b.await_active().await.unwrap();

  // Self-disjointness (declared provision).
  assert!(prov_a.set_inject(Inject::of::<DynA>()).is_err());
  assert!(prov_a.inject().is_empty());
  // Cycle: prov_a provides DynA, prov_b requires DynA and provides DynB -> prov_a requiring DynB forms cycle.
  assert!(matches!(prov_a.set_inject(Inject::of::<DynB>()), Err(CoreError::CircularDependency { .. })));
  assert!(prov_a.inject().is_empty());

  // Live (undeclared) provision disjointness.
  let live_prov = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(DynC))?;
        Ok(EffectOutput::None)
      })
      .with_name("live-prov-c"),
    )
    .unwrap();
  live_prov.await_active().await.unwrap();
  assert!(live_prov.set_inject(Inject::of::<DynC>()).is_err());
  assert!(live_prov.inject().is_empty());

  // 4. Narrowing required dependencies keeps Active + same generation, enforces immediate admission, and detaches removed provider.
  let runs = Arc::new(AtomicUsize::new(0));
  let saved_ctx: Arc<Mutex<Option<Context>>> = Arc::new(Mutex::new(None));
  let (r_c, ctx_c) = (Arc::clone(&runs), Arc::clone(&saved_ctx));
  let consumer = root
    .use_component(
      Component::new(move |ctx| {
        r_c.fetch_add(1, Ordering::SeqCst);
        let _a = ctx.service::<DynA>()?;
        *ctx_c.lock().unwrap() = Some(ctx);
        Ok(EffectOutput::None)
      })
      .with_name("dyn-consumer")
      .require::<DynA>()
      .require::<DynB>(),
    )
    .unwrap();
  consumer.await_active().await.unwrap();
  let gen_before = consumer.generation();
  assert_eq!(runs.load(Ordering::SeqCst), 1);

  // Narrow from [DynA, DynB] -> [DynA].
  consumer.set_inject(Inject::of::<DynA>()).unwrap();
  assert_eq!(consumer.inject().names(), vec![DynA::NAME.to_owned()]);
  // Active execution keeps its committed view until live reconciliation settles.
  let cctx = saved_ctx.lock().unwrap().clone().unwrap();
  assert!(cctx.service::<DynB>().is_ok());
  assert!(cctx.service::<DynA>().is_ok());

  let snap = consumer.settle().await;
  assert_eq!((snap, consumer.state(), consumer.generation(), runs.load(Ordering::SeqCst)), (FiberSnapshot::Active, FiberState::Active, gen_before, 1));
  // Admission rejects removed service DynB once live reconciliation commits.
  assert!(matches!(cctx.service::<DynB>(), Err(CoreError::NotInjected(_))));
  assert!(cctx.service::<DynA>().is_ok());

  // Disposing prov_b must NOT block or unload consumer since DynB dependent was detached.
  tokio::time::timeout(Duration::from_secs(5), prov_b.dispose()).await.expect("prov_b dispose must not stall").unwrap();
  assert_eq!((consumer.state(), consumer.generation(), runs.load(Ordering::SeqCst)), (FiberState::Active, gen_before, 1));

  // 5. Adding an unavailable optional dependency stays Active with same generation; providing it later reloads.
  consumer.set_inject(Inject::of::<DynA>().optional::<DynOpt>()).unwrap();
  assert_eq!(consumer.settle().await, FiberSnapshot::Active);
  assert_eq!((consumer.generation(), runs.load(Ordering::SeqCst)), (gen_before, 1));

  let opt_disp = root.provide(Arc::new(DynOpt)).unwrap();
  consumer.await_active().await.unwrap();
  let gen_after_opt = consumer.generation();
  assert!(gen_after_opt > gen_before);
  assert_eq!(runs.load(Ordering::SeqCst), 2);

  // Removing optional dependency keeps Active with same generation.
  consumer.set_inject(Inject::of::<DynA>()).unwrap();
  assert_eq!(consumer.settle().await, FiberSnapshot::Active);
  assert_eq!((consumer.generation(), runs.load(Ordering::SeqCst)), (gen_after_opt, 2));
  opt_disp.dispose().await.unwrap();

  // 6. Adding an already-available required dependency reloads so the component observes it.
  consumer.set_inject(Inject::of::<DynA>().require::<DynC>()).unwrap();
  consumer.await_active().await.unwrap();
  let gen_after_add_c = consumer.generation();
  assert!(gen_after_add_c > gen_after_opt);
  assert_eq!(runs.load(Ordering::SeqCst), 3);
  assert!(saved_ctx.lock().unwrap().as_ref().unwrap().service::<DynC>().is_ok());

  // 7. Adding a missing required dependency unloads to Pending with missing service listed, then reloads once provided.
  consumer.set_inject(Inject::of::<DynA>().require::<DynB>()).unwrap();
  let pending_snap = consumer.settle().await;
  assert_eq!(pending_snap, FiberSnapshot::Pending { missing: vec![DynB::NAME.to_owned()], contended: Vec::new() });
  assert_eq!(consumer.state(), FiberState::Pending);

  let d_b = root.provide(Arc::new(DynB)).unwrap();
  consumer.await_active().await.unwrap();
  assert!(consumer.generation() > gen_after_add_c);
  assert_eq!(runs.load(Ordering::SeqCst), 4);

  // 8. Failed fiber stays Failed on set_inject while persisting new inject for future restart.
  let fail_flag = Arc::new(AtomicBool::new(true));
  let ff = Arc::clone(&fail_flag);
  let fail_fiber = root
    .use_component(
      Component::new(move |ctx| {
        if ff.load(Ordering::SeqCst) {
          return Err(CoreError::custom("initial failure"));
        }
        let _c = ctx.service::<DynC>()?;
        Ok(EffectOutput::None)
      })
      .with_name("failed-set-inject"),
    )
    .unwrap();
  assert_eq!(fail_fiber.state(), FiberState::Failed);
  fail_fiber.set_inject(Inject::of::<DynC>()).unwrap();
  assert_eq!(fail_fiber.state(), FiberState::Failed);
  assert_eq!(fail_fiber.inject().names(), vec![DynC::NAME.to_owned()]);
  assert!(matches!(fail_fiber.settle().await, FiberSnapshot::Failed { .. }));

  fail_flag.store(false, Ordering::SeqCst);
  fail_fiber.restart().unwrap();
  fail_fiber.await_active().await.unwrap();
  assert_eq!(fail_fiber.state(), FiberState::Active);

  for f in [fail_fiber, consumer, live_prov, prov_a] {
    f.dispose().await.unwrap();
  }
  d_b.dispose().await.unwrap();
  root.flush().await;
}

#[tokio::test]
async fn committed_inject_preserves_unloading_disposer_isolates_uncommitted_and_defers_metadata() {
  #[derive(Clone, Default, Debug, PartialEq, Eq)]
  struct MetaVal(u32);
  struct SvcOld;
  impl cordis_core::Service for SvcOld {
    const NAME: &'static str = "ci-old-svc";
    type Metadata = MetaVal;
  }
  struct SvcNew;
  impl cordis_core::Service for SvcNew {
    const NAME: &'static str = "ci-new-svc";
    type Metadata = MetaVal;
  }

  let root = Context::new();
  let prov = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(SvcOld))?;
        ctx.provide(Arc::new(SvcNew))?;
        Ok(EffectOutput::None)
      })
      .with_name("ci-provider"),
    )
    .unwrap();
  prov.await_active().await.unwrap();

  let (unload_tx, unload_rx) = tokio::sync::oneshot::channel::<()>();
  let unload_tx = Arc::new(Mutex::new(Some(unload_tx)));
  let (resume_tx, resume_rx) = tokio::sync::oneshot::channel::<()>();
  let resume_rx = Arc::new(Mutex::new(Some(resume_rx)));
  let disposer_saw = Arc::new(Mutex::new(None::<(bool, bool, MetaVal)>));
  let saved_ctx: Arc<Mutex<Option<Context>>> = Arc::new(Mutex::new(None));

  let (utx, rrx, dsaw, sctx) = (Arc::clone(&unload_tx), Arc::clone(&resume_rx), Arc::clone(&disposer_saw), Arc::clone(&saved_ctx));
  let fiber = root
    .use_component(
      Component::new(move |ctx| {
        *sctx.lock().unwrap() = Some(ctx.clone());
        let (utx, rrx, dsaw) = (Arc::clone(&utx), Arc::clone(&rrx), Arc::clone(&dsaw));
        let dctx = ctx.clone();
        Ok(EffectOutput::async_fn(move || async move {
          let tx = utx.lock().unwrap().take();
          if let Some(tx) = tx {
            let _ = tx.send(());
          }
          let rx = rrx.lock().unwrap().take();
          if let Some(rx) = rx {
            let _ = rx.await;
          }
          let old_ok = dctx.service::<SvcOld>().is_ok();
          let new_denied = matches!(dctx.service::<SvcNew>(), Err(CoreError::NotInjected(_)));
          let meta = dctx.service::<SvcOld>().map(|s| s.resolve_intercept()).unwrap_or_default();
          *dsaw.lock().unwrap() = Some((old_ok, new_denied, meta));
          Ok(())
        }))
      })
      .with_name("committed-inject-worker")
      .with_inject(Inject::empty().require_meta::<SvcOld>(MetaVal(11))),
    )
    .unwrap();
  fiber.await_active().await.unwrap();

  // Trigger reload by switching from SvcOld(11) to SvcNew(22).
  fiber.set_inject(Inject::empty().require_meta::<SvcNew>(MetaVal(22))).unwrap();
  let _ = unload_rx.await;

  // While Unloading, active context still sees committed SvcOld(11) and denies uncommitted SvcNew.
  let active_ctx = saved_ctx.lock().unwrap().clone().unwrap();
  assert!(active_ctx.service::<SvcOld>().is_ok());
  assert_eq!(active_ctx.service::<SvcOld>().unwrap().resolve_intercept(), MetaVal(11));
  assert!(matches!(active_ctx.service::<SvcNew>(), Err(CoreError::NotInjected(_))));

  let _ = resume_tx.send(());
  fiber.await_active().await.unwrap();
  assert_eq!(*disposer_saw.lock().unwrap(), Some((true, true, MetaVal(11))));
  assert_eq!(saved_ctx.lock().unwrap().as_ref().unwrap().service::<SvcNew>().unwrap().resolve_intercept(), MetaVal(22));

  // Fast-loading fiber (initially empty inject) calling set_inject must not leak new service before reload commits.
  let fast_ctx: Arc<Mutex<Option<Context>>> = Arc::new(Mutex::new(None));
  let fc = Arc::clone(&fast_ctx);
  let fast_fiber = root
    .use_component(
      Component::new(move |ctx| {
        *fc.lock().unwrap() = Some(ctx);
        Ok(EffectOutput::None)
      })
      .with_name("fast-loader"),
    )
    .unwrap();
  fast_fiber.await_active().await.unwrap();
  let fctx_before = fast_ctx.lock().unwrap().clone().unwrap();
  fast_fiber.set_inject(Inject::of::<SvcNew>()).unwrap();
  // Before settle, fast-loaded execution has empty committed view -> SvcNew is denied.
  assert!(matches!(fctx_before.service::<SvcNew>(), Err(CoreError::NotInjected(_))));
  fast_fiber.await_active().await.unwrap();
  assert!(fast_ctx.lock().unwrap().as_ref().unwrap().service::<SvcNew>().is_ok());

  fiber.dispose().await.unwrap();
  fast_fiber.dispose().await.unwrap();
  prov.dispose().await.unwrap();
  root.flush().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_set_inject_replace_runtime_and_dispose_serializes_watchers() {
  struct WatchedA;
  impl cordis_core::Service for WatchedA {
    const NAME: &'static str = "watch-ser-a";
    type Metadata = ();
  }
  struct WatchedB;
  impl cordis_core::Service for WatchedB {
    const NAME: &'static str = "watch-ser-b";
    type Metadata = ();
  }

  let root = Context::new();
  for round in 0..16u32 {
    let f = root.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name(format!("watch-race-{round}")).require::<WatchedA>()).unwrap();
    let b = Arc::new(std::sync::Barrier::new(3));
    let (f1, f2, b1, b2) = (f.clone(), f.clone(), Arc::clone(&b), Arc::clone(&b));
    let t1 = std::thread::spawn(move || {
      b1.wait();
      let _ = f1.set_inject(Inject::of::<WatchedB>());
    });
    let t2 = std::thread::spawn(move || {
      b2.wait();
      let _ = f2.set_inject(Inject::of::<WatchedA>().require::<WatchedB>());
    });
    b.wait();
    if round % 2 == 0 {
      let _ = f.dispose().await;
    }
    t1.join().unwrap();
    t2.join().unwrap();
    if round % 2 != 0 {
      // Surviving fiber must still wake when both services are provided.
      let da = root.provide(Arc::new(WatchedA)).unwrap();
      let db = root.provide(Arc::new(WatchedB)).unwrap();
      f.await_active().await.unwrap();
      assert_eq!(f.state(), FiberState::Active);
      f.dispose().await.unwrap();
      da.dispose().await.unwrap();
      db.dispose().await.unwrap();
    }
  }
  root.flush().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn off_runtime_pokes_never_deadlock_concurrent_update_settle_or_dispose() {
  struct OffRtDep;
  impl cordis_core::Service for OffRtDep {
    const NAME: &'static str = "off-rt-dep";
    type Metadata = ();
  }

  let rt = tokio::runtime::Handle::current();

  // Case 1: Root created on a Tokio runtime; off-Tokio threads race restart() and set_inject()
  // against concurrent update(), settle(), and dispose() calls.
  for round in 0..24usize {
    let root = Context::new();
    let _dep = root.provide(Arc::new(OffRtDep)).unwrap();
    let runs = Arc::new(AtomicUsize::new(0));
    let r = Arc::clone(&runs);
    let fiber = root
      .use_component(Component::new(move |_| {
        r.fetch_add(1, Ordering::AcqRel);
        Ok(EffectOutput::None)
      }))
      .unwrap();
    fiber.await_active().await.unwrap();

    let barrier = Arc::new(std::sync::Barrier::new(4));
    let (f1, b1) = (fiber.clone(), Arc::clone(&barrier));
    let t_restart = std::thread::spawn(move || {
      b1.wait();
      for _ in 0..4 {
        let _ = f1.restart();
      }
    });
    let (f2, b2) = (fiber.clone(), Arc::clone(&barrier));
    let t_inject = std::thread::spawn(move || {
      b2.wait();
      let _ = f2.set_inject(Inject::of::<OffRtDep>());
      let _ = f2.set_inject(Inject::default());
    });
    let (f3, b3, rt3) = (fiber.clone(), Arc::clone(&barrier), rt.clone());
    let t_update = std::thread::spawn(move || {
      b3.wait();
      rt3.block_on(f3.update(Arc::new(round)))
    });
    let (f4, b4, rt4) = (fiber.clone(), Arc::clone(&barrier), rt.clone());
    let t_settle_or_dispose = std::thread::spawn(move || {
      b4.wait();
      if round % 3 == 0 {
        let _ = rt4.block_on(f4.dispose());
      } else {
        let _ = rt4.block_on(f4.settle());
      }
    });

    t_restart.join().unwrap();
    t_inject.join().unwrap();
    let _ = t_update.join().unwrap();
    t_settle_or_dispose.join().unwrap();
    if round % 3 != 0 {
      fiber.await_active().await.unwrap();
      fiber.dispose().await.unwrap();
    }
    root.flush().await;
  }

  // Case 2: Root created completely off-Tokio (no runtime handle observed yet);
  // off-Tokio pokes race with update()/settle() on a Tokio runtime.
  for round in 0..16usize {
    let (root, fiber) = std::thread::spawn(|| {
      let root = Context::new();
      let fiber = root.use_component(Component::new(|_| Ok(EffectOutput::None))).unwrap();
      (root, fiber)
    })
    .join()
    .unwrap();

    let barrier = Arc::new(std::sync::Barrier::new(3));
    let (f1, b1) = (fiber.clone(), Arc::clone(&barrier));
    let t_poke = std::thread::spawn(move || {
      b1.wait();
      for _ in 0..4 {
        let _ = f1.restart();
      }
    });
    let (f2, b2, rt2) = (fiber.clone(), Arc::clone(&barrier), rt.clone());
    let t_update = std::thread::spawn(move || {
      b2.wait();
      rt2.block_on(f2.update(Arc::new(round)))
    });
    barrier.wait();
    let _ = fiber.settle().await;
    t_poke.join().unwrap();
    t_update.join().unwrap().unwrap();
    fiber.await_active().await.unwrap();
    fiber.dispose().await.unwrap();
    root.flush().await;
  }
}

#[test]
fn off_runtime_sync_driver_preserves_pending_work_and_recovers_after_runtime_shutdown() {
  // 1. Mount a sync component completely off-Tokio whose apply calls restart() on itself
  // so finish_sync_driver_locked sees has_pending_work(d) == true with no Tokio runtime.
  let runs = Arc::new(AtomicUsize::new(0));
  let r = Arc::clone(&runs);
  let root = Context::new();
  let fiber = root
    .use_component(Component::new(move |ctx| {
      if r.fetch_add(1, Ordering::AcqRel) == 0 {
        ctx.fiber().restart()?;
      }
      Ok(EffectOutput::None)
    }))
    .unwrap();
  assert_eq!(runs.load(Ordering::Acquire), 1);

  // Pending work must NOT have been silently dropped; settle() on a Tokio runtime must drive it.
  let rt1 = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
  rt1.block_on(async {
    fiber.await_active().await.unwrap();
  });
  assert_eq!(runs.load(Ordering::Acquire), 2);

  // 2. Shut down rt1, then poke the fiber off-Tokio (which attempts to spawn on the shut-down cached handle).
  drop(rt1);
  fiber.restart().unwrap();

  // 3. A subsequent settle() / update() on a new Tokio runtime must recover and drive the fiber.
  let rt2 = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
  rt2.block_on(async {
    fiber.await_active().await.unwrap();
    assert_eq!(runs.load(Ordering::Acquire), 3);
    fiber.update(Arc::new(42usize)).await.unwrap();
    assert_eq!(runs.load(Ordering::Acquire), 4);
    fiber.dispose().await.unwrap();
    root.flush().await;
  });
}

#[tokio::test]
async fn two_phase_unload_provider_task_waiting_on_dependent_teardown_avoids_timeout() {
  use cordis_core::Service;
  use std::sync::atomic::AtomicBool;
  struct TaskDepSvc;
  cordis_core::impl_service!(TaskDepSvc => "two_phase.task_dep");

  let root = Context::new();
  let (dep_done_tx, dep_done_rx) = tokio::sync::oneshot::channel::<()>();
  let dep_done_rx = Arc::new(Mutex::new(Some(dep_done_rx)));
  let dep_done_tx = Arc::new(Mutex::new(Some(dep_done_tx)));
  let task_finished = Arc::new(AtomicBool::new(false));
  let tf = Arc::clone(&task_finished);

  let provider = root
    .use_component_with(
      Component::new(move |ctx| {
        ctx.provide(Arc::new(TaskDepSvc))?;
        let rx = dep_done_rx.lock().unwrap().take().unwrap();
        let tf_c = Arc::clone(&tf);
        ctx.spawn(Box::pin(async move {
          let _ = rx.await;
          tf_c.store(true, Ordering::SeqCst);
        }));
        Ok(EffectOutput::None)
      }),
      Arc::new(()),
      FiberOptions { dispose_timeout: Some(Duration::from_millis(500)), ..Default::default() },
    )
    .unwrap();
  provider.await_active().await.unwrap();

  let dependent = root
    .use_component(
      Component::new(move |ctx| {
        let _ = ctx.service::<TaskDepSvc>()?;
        let tx = Arc::clone(&dep_done_tx);
        ctx.on_dispose(move || {
          if let Some(tx) = tx.lock().unwrap().take() {
            let _ = tx.send(());
          }
          Ok(())
        })?;
        Ok(EffectOutput::None)
      })
      .with_inject([TaskDepSvc::NAME]),
    )
    .unwrap();
  dependent.await_active().await.unwrap();

  provider.dispose().await.expect("provider task waiting on dependent teardown must unload before dispose_timeout");
  assert!(task_finished.load(Ordering::SeqCst));
  assert_eq!(provider.state(), FiberState::Disposed);
  dependent.dispose().await.unwrap();
}

#[tokio::test]
async fn two_phase_unload_dependent_and_child_resolve_unloading_provider_while_root_sees_none() {
  use cordis_core::Service;
  use std::sync::atomic::AtomicBool;
  struct UnloadingReadSvc {
    tag: &'static str,
  }
  cordis_core::impl_service!(UnloadingReadSvc => "two_phase.unloading_read");

  let root = Context::new();
  let db_closed = Arc::new(AtomicBool::new(false));
  let dbc = Arc::clone(&db_closed);
  let provider = root
    .use_component(Component::new(move |ctx| {
      ctx.provide(Arc::new(UnloadingReadSvc { tag: "alive" }))?;
      let c = Arc::clone(&dbc);
      ctx.on_dispose(move || {
        c.store(true, Ordering::SeqCst);
        Ok(())
      })?;
      Ok(EffectOutput::None)
    }))
    .unwrap();
  provider.await_active().await.unwrap();
  let provider_id = provider.id();

  let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
  let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
  let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));
  let release_rx = Arc::new(Mutex::new(Some(release_rx)));
  let dep_results = Arc::new(Mutex::new(None::<(&'static str, &'static str, &'static str, Option<u64>, Option<u64>, bool)>));
  let child_results = Arc::new(Mutex::new(None::<(&'static str, Option<u64>)>));
  let dr = Arc::clone(&dep_results);
  let cr = Arc::clone(&child_results);

  let dependent = root
    .use_component(
      Component::new(move |ctx| {
        let _ = ctx.service::<UnloadingReadSvc>()?;
        let cr_in = Arc::clone(&cr);
        let child = ctx.use_component(Component::new(move |cctx| {
          let c2 = cctx.clone();
          let cr_out = Arc::clone(&cr_in);
          cctx.on_dispose(move || {
            let tag = c2.service::<UnloadingReadSvc>()?.tag;
            let pid = c2.service_provider(UnloadingReadSvc::NAME).map(|f| f.id());
            *cr_out.lock().unwrap() = Some((tag, pid));
            Ok(())
          })?;
          Ok(EffectOutput::None)
        }))?;
        let _ = child;
        let (c2, etx, rrx, dr_out) = (ctx.clone(), Arc::clone(&entered_tx), Arc::clone(&release_rx), Arc::clone(&dr));
        let dbc_in = Arc::clone(&db_closed);
        ctx.effect(
          move || {
            Ok(EffectOutput::async_fn(move || async move {
              let tx = etx.lock().unwrap().take();
              if let Some(tx) = tx {
                let _ = tx.send(());
              }
              let rx = rrx.lock().unwrap().take();
              if let Some(rx) = rx {
                let _ = rx.await;
              }
              let sync_tag = c2.service::<UnloadingReadSvc>()?.tag;
              let async_tag = c2.service_async::<UnloadingReadSvc>().await?.tag;
              let named_tag = c2.service_named::<UnloadingReadSvc>(UnloadingReadSvc::NAME)?.tag;
              let prov_id = c2.service_provider(UnloadingReadSvc::NAME).map(|f| f.id());
              let ext_prov_id = c2.extend().service_provider(UnloadingReadSvc::NAME).map(|f| f.id());
              let closed_now = dbc_in.load(Ordering::SeqCst);
              *dr_out.lock().unwrap() = Some((sync_tag, async_tag, named_tag, prov_id, ext_prov_id, closed_now));
              Ok(())
            }))
          },
          Some("dep-async-dispose"),
        )?;
        Ok(EffectOutput::None)
      })
      .with_inject([UnloadingReadSvc::NAME]),
    )
    .unwrap();
  dependent.await_active().await.unwrap();

  let p_task = tokio::spawn({
    let p = provider.clone();
    async move { p.dispose().await }
  });
  entered_rx.await.unwrap();

  assert!(root.get_service::<UnloadingReadSvc>().is_none(), "root.get_service must return None while provider is unloading");
  assert!(root.service_provider(UnloadingReadSvc::NAME).is_none(), "root.service_provider must return None while provider is unloading");

  release_tx.send(()).unwrap();
  p_task.await.unwrap().unwrap();

  assert_eq!(*dep_results.lock().unwrap(), Some(("alive", "alive", "alive", Some(provider_id), Some(provider_id), false)));
  assert_eq!(*child_results.lock().unwrap(), Some(("alive", Some(provider_id))));
  dependent.dispose().await.unwrap();
}

#[tokio::test]
async fn two_phase_unload_concurrent_provide_fails_already_registered_until_unload_finishes() {
  use cordis_core::Service;
  struct ContendSvc;
  cordis_core::impl_service!(ContendSvc => "two_phase.contend");

  let root = Context::new();
  let (dep_entered_tx, dep_entered_rx) = tokio::sync::oneshot::channel::<()>();
  let (dep_release_tx, dep_release_rx) = tokio::sync::oneshot::channel::<()>();
  let (disp_entered_tx, disp_entered_rx) = tokio::sync::oneshot::channel::<()>();
  let (disp_release_tx, disp_release_rx) = tokio::sync::oneshot::channel::<()>();
  let dep_entered_tx = Arc::new(Mutex::new(Some(dep_entered_tx)));
  let dep_release_rx = Arc::new(Mutex::new(Some(dep_release_rx)));
  let disp_entered_tx = Arc::new(Mutex::new(Some(disp_entered_tx)));
  let disp_release_rx = Arc::new(Mutex::new(Some(disp_release_rx)));

  let provider = root
    .use_component(Component::new(move |ctx| {
      ctx.provide(Arc::new(ContendSvc))?;
      let (etx, rrx) = (Arc::clone(&disp_entered_tx), Arc::clone(&disp_release_rx));
      ctx.effect(
        move || {
          Ok(EffectOutput::async_fn(move || async move {
            let tx = etx.lock().unwrap().take();
            if let Some(tx) = tx {
              let _ = tx.send(());
            }
            let rx = rrx.lock().unwrap().take();
            if let Some(rx) = rx {
              let _ = rx.await;
            }
            Ok(())
          }))
        },
        Some("prov-async-dispose"),
      )?;
      Ok(EffectOutput::None)
    }))
    .unwrap();
  provider.await_active().await.unwrap();

  let dependent = root
    .use_component(
      Component::new(move |ctx| {
        let _ = ctx.service::<ContendSvc>()?;
        let (etx, rrx) = (Arc::clone(&dep_entered_tx), Arc::clone(&dep_release_rx));
        ctx.effect(
          move || {
            Ok(EffectOutput::async_fn(move || async move {
              let tx = etx.lock().unwrap().take();
              if let Some(tx) = tx {
                let _ = tx.send(());
              }
              let rx = rrx.lock().unwrap().take();
              if let Some(rx) = rx {
                let _ = rx.await;
              }
              Ok(())
            }))
          },
          Some("dep-contend-dispose"),
        )?;
        Ok(EffectOutput::None)
      })
      .with_inject([ContendSvc::NAME]),
    )
    .unwrap();
  dependent.await_active().await.unwrap();

  let p_task = tokio::spawn({
    let p = provider.clone();
    async move { p.dispose().await }
  });
  dep_entered_rx.await.unwrap();

  assert!(root.get_service::<ContendSvc>().is_none());
  assert!(matches!(root.provide(Arc::new(ContendSvc)), Err(CoreError::AlreadyRegistered { .. })), "slot must remain occupied while dependents unload");

  dep_release_tx.send(()).unwrap();
  disp_entered_rx.await.unwrap();
  assert!(matches!(root.provide(Arc::new(ContendSvc)), Err(CoreError::AlreadyRegistered { .. })), "slot must remain occupied while provider disposers run");

  disp_release_tx.send(()).unwrap();
  p_task.await.unwrap().unwrap();

  // Slot is now free; verify standalone Disposable::dispose also uses two-phase unregistration.
  let disp = root.provide(Arc::new(ContendSvc)).expect("slot must be free after unloading finishes");
  let (s_entered_tx, s_entered_rx) = tokio::sync::oneshot::channel::<()>();
  let (s_release_tx, s_release_rx) = tokio::sync::oneshot::channel::<()>();
  let s_entered_tx = Arc::new(Mutex::new(Some(s_entered_tx)));
  let s_release_rx = Arc::new(Mutex::new(Some(s_release_rx)));
  let standalone_dep_ok = Arc::new(std::sync::atomic::AtomicBool::new(false));
  let sdok = Arc::clone(&standalone_dep_ok);

  let dep2 = root
    .use_component(
      Component::new(move |ctx| {
        let _ = ctx.service::<ContendSvc>()?;
        let (c2, etx, rrx, ok) = (ctx.clone(), Arc::clone(&s_entered_tx), Arc::clone(&s_release_rx), Arc::clone(&sdok));
        ctx.effect(
          move || {
            Ok(EffectOutput::async_fn(move || async move {
              let tx = etx.lock().unwrap().take();
              if let Some(tx) = tx {
                let _ = tx.send(());
              }
              let rx = rrx.lock().unwrap().take();
              if let Some(rx) = rx {
                let _ = rx.await;
              }
              let got = c2.service::<ContendSvc>().is_ok() && c2.service_provider(ContendSvc::NAME).is_some();
              ok.store(got, Ordering::SeqCst);
              Ok(())
            }))
          },
          Some("standalone-dep-dispose"),
        )?;
        Ok(EffectOutput::None)
      })
      .with_inject([ContendSvc::NAME]),
    )
    .unwrap();
  dep2.await_active().await.unwrap();

  let d_task = tokio::spawn(async move { disp.dispose().await });
  s_entered_rx.await.unwrap();
  assert!(root.get_service::<ContendSvc>().is_none());
  assert!(matches!(root.provide(Arc::new(ContendSvc)), Err(CoreError::AlreadyRegistered { .. })), "standalone dispose must keep slot occupied until dependents finish");

  s_release_tx.send(()).unwrap();
  d_task.await.unwrap().unwrap();
  assert!(standalone_dep_ok.load(Ordering::SeqCst));
  let disp2 = root.provide(Arc::new(ContendSvc)).expect("slot must be free after standalone dispose finishes");
  disp2.dispose().await.unwrap();
  dependent.dispose().await.unwrap();
  dep2.dispose().await.unwrap();
}

#[tokio::test]
async fn context_intercept_epoch_root_derived_and_structural_bumps() {
  use cordis_core::Service;
  struct EpochSvc;
  cordis_core::impl_service!(EpochSvc => "two_phase.epoch");

  let root = Context::new();
  assert_eq!(root.intercept_epoch::<EpochSvc>(), (0, 0));
  let derived = root.isolate::<EpochSvc>(None);
  assert_eq!(derived.intercept_epoch::<EpochSvc>(), (0, 0));

  let _disp = root.provide(Arc::new(EpochSvc)).unwrap();
  let observer = root.use_component(Component::new(|_| Ok(EffectOutput::None))).unwrap();
  observer.await_active().await.unwrap();
  let obs_ctx = root.fiber_context(&observer).unwrap();

  let ep_before = obs_ctx.intercept_epoch::<EpochSvc>();
  let consumer = root
    .use_component(
      Component::new(|ctx| {
        let _ = ctx.service::<EpochSvc>()?;
        Ok(EffectOutput::None)
      })
      .with_inject([EpochSvc::NAME]),
    )
    .unwrap();
  consumer.await_active().await.unwrap();
  let ep_after_commit = obs_ctx.intercept_epoch::<EpochSvc>();
  assert!(ep_after_commit.0 > ep_before.0, "commit_and_apply writing committed_inject must bump structural epoch");

  consumer.dispose().await.unwrap();
  let ep_after_dispose = obs_ctx.intercept_epoch::<EpochSvc>();
  assert!(ep_after_dispose.0 > ep_after_commit.0, "disposing consumer must bump structural epoch");
  observer.dispose().await.unwrap();
}
