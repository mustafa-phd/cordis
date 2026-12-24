use crate::common::noop_component;
use crate::{define_event, define_service};
use cordis_core::{Component, Context, CoreError, Disposable, EffectOutput, EventKey, EventOptions, FiberOptions, FiberSnapshot, FiberState, Inject, Service, SyncMode};
use std::any::Any;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use tokio::sync::Notify;

define_service!(SvcA(u32), "reload_typed");
define_service!(SvcB(&'static str), "reload_typed");
define_service!(FooService(usize), "foo");
define_service!(EchoService(u32), "echo");

struct TrackedProvider {
  closed: Arc<AtomicBool>,
  timeline: Arc<Mutex<Vec<String>>>,
}

impl Service for TrackedProvider {
  const NAME: &'static str = "foo";
  type Metadata = ();
}

impl TrackedProvider {
  fn read(&self) {
    let state = if self.closed.load(Ordering::SeqCst) { "closed" } else { "open" };
    self.timeline.lock().unwrap().push(format!("consumer read: {state}"));
  }
}

struct PayloadConfig {
  _bytes: Vec<u8>,
}

struct DropProbe;

fn gated_dependent(svc: &'static str, entered: &Arc<Notify>, release: &Arc<Notify>) -> Component {
  let (entered, release) = (Arc::clone(entered), Arc::clone(release));
  Component::new(move |_ctx| {
    let (entered, release) = (Arc::clone(&entered), Arc::clone(&release));
    Ok(EffectOutput::async_disposer(move || {
      Box::pin(async move {
        entered.notify_one();
        release.notified().await;
        Ok(())
      })
    }))
  })
  .with_name("SlowDependent")
  .with_inject([svc])
}

fn named_provider<T: Send + Sync + Clone + 'static>(comp_name: &str, svc_name: &'static str, val: T) -> Component {
  Component::new(move |ctx| {
    ctx.provide_named(svc_name, Arc::new(val.clone()))?;
    Ok(EffectOutput::None)
  })
  .with_name(comp_name)
}

// ============================================================================
// Provider hot reload and contenders
// ============================================================================

#[tokio::test]
async fn replacement_provider_admitted_while_retiring_holder_is_unloading() {
  let root = Context::new();
  let (release_dep, dep_entered_dispose) = (Arc::new(Notify::new()), Arc::new(Notify::new()));

  let primary_fiber = root.use_component(named_provider("PrimaryCache", "cache", 100u32)).unwrap();
  primary_fiber.await_active().await.unwrap();

  let dep_fiber = root.use_component(gated_dependent("cache", &dep_entered_dispose, &release_dep)).unwrap();
  dep_fiber.await_active().await.unwrap();

  let dispose_fut = primary_fiber.dispose();
  tokio::pin!(dispose_fut);
  tokio::select! {
    res = &mut dispose_fut => panic!("primary should still be waiting for slow dependent: {res:?}"),
    () = dep_entered_dispose.notified() => {}
  }
  assert_eq!(primary_fiber.state(), FiberState::Unloading, "expected primary fiber to be Unloading while dependent tears down");

  let replacement_fiber = root.use_component(named_provider("ReplacementCache", "cache", 200u32)).unwrap();
  replacement_fiber.await_active().await.unwrap();
  assert_eq!(replacement_fiber.state(), FiberState::Active);
  assert_eq!(*root.service_named::<u32>("cache").unwrap(), 200);

  release_dep.notify_one();
  dispose_fut.await.unwrap();
  assert_eq!(primary_fiber.state(), FiberState::Disposed);
  assert_eq!(*root.service_named::<u32>("cache").unwrap(), 200);
}

#[tokio::test]
async fn replacement_with_different_type_clears_stale_typed_store_entry() {
  let root = Context::new();
  let (release_dep, dep_entered_dispose) = (Arc::new(Notify::new()), Arc::new(Notify::new()));

  let primary_fiber = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(SvcA(1)))?;
        Ok(EffectOutput::None)
      })
      .with_name("PrimaryTyped"),
    )
    .unwrap();
  primary_fiber.await_active().await.unwrap();
  assert_eq!(root.service::<SvcA>().unwrap().0, 1);

  let dep_fiber = root.use_component(gated_dependent("reload_typed", &dep_entered_dispose, &release_dep)).unwrap();
  dep_fiber.await_active().await.unwrap();

  let dispose_fut = primary_fiber.dispose();
  tokio::pin!(dispose_fut);
  tokio::select! {
    res = &mut dispose_fut => panic!("primary disposed prematurely: {res:?}"),
    () = dep_entered_dispose.notified() => {}
  }
  assert_eq!(primary_fiber.state(), FiberState::Unloading);

  let rep_fiber = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(SvcB("v2")))?;
        Ok(EffectOutput::None)
      })
      .with_name("ReplacementTyped"),
    )
    .unwrap();
  rep_fiber.await_active().await.unwrap();

  assert!(root.services().get::<SvcA>().is_none());
  assert_eq!(root.service::<SvcB>().unwrap().0, "v2");

  release_dep.notify_one();
  dispose_fut.await.unwrap();
  assert_eq!(root.service::<SvcB>().unwrap().0, "v2");
}

#[tokio::test]
async fn failed_contender_restarts_automatically_when_active_holder_disposes() {
  let root = Context::new();
  let _err_sub = root.components().on_error(|_| Ok(())).unwrap();

  let primary_fiber = root.use_component(named_provider("PrimaryDb", "db", "primary")).unwrap();
  primary_fiber.await_active().await.unwrap();

  let backup_fiber = root.use_component(named_provider("BackupDb", "db", "backup")).unwrap();
  let err = backup_fiber.await_active().await.unwrap_err();
  assert!(matches!(err, CoreError::AlreadyRegistered { .. }));
  assert_eq!(backup_fiber.state(), FiberState::Failed);

  primary_fiber.dispose().await.unwrap();
  backup_fiber.await_active().await.unwrap();
  assert_eq!(backup_fiber.state(), FiberState::Active);
  assert_eq!(*root.service_named::<&'static str>("db").unwrap(), "backup");
}

#[tokio::test]
async fn disposed_contender_is_skipped_cleanly_on_holder_disposal() {
  let root = Context::new();
  let _err_sub = root.components().on_error(|_| Ok(())).unwrap();
  let attempts = Arc::new(AtomicUsize::new(0));

  let primary_fiber = root.use_component(named_provider("PrimaryQueue", "queue", 1u32)).unwrap();
  primary_fiber.await_active().await.unwrap();

  let attempts_cb = Arc::clone(&attempts);
  let contender_fiber = root
    .use_component(
      Component::new(move |ctx| {
        attempts_cb.fetch_add(1, Ordering::SeqCst);
        ctx.provide_named("queue", Arc::new(2u32))?;
        Ok(EffectOutput::None)
      })
      .with_name("DisposedContender"),
    )
    .unwrap();
  assert!(contender_fiber.await_active().await.is_err());
  assert_eq!(contender_fiber.state(), FiberState::Failed);
  assert_eq!(attempts.load(Ordering::SeqCst), 1);

  contender_fiber.dispose().await.unwrap();
  assert_eq!(contender_fiber.state(), FiberState::Disposed);

  primary_fiber.dispose().await.unwrap();
  root.flush().await;
  assert_eq!(contender_fiber.state(), FiberState::Disposed);
  assert_eq!(attempts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn duplicate_provide_by_same_fiber_does_not_register_self_as_contender() {
  let root = Context::new();
  let _err_sub = root.components().on_error(|_| Ok(())).unwrap();
  let runs = Arc::new(AtomicUsize::new(0));
  let runs_cb = Arc::clone(&runs);

  let fiber = root
    .use_component(
      Component::new(move |ctx| {
        runs_cb.fetch_add(1, Ordering::SeqCst);
        ctx.provide_named("singleton", Arc::new(1u32))?;
        ctx.provide_named("singleton", Arc::new(2u32))?;
        Ok(EffectOutput::None)
      })
      .with_name("DuplicateProvider"),
    )
    .unwrap();
  let err = fiber.await_active().await.unwrap_err();
  assert!(matches!(err, CoreError::AlreadyRegistered { .. }));
  assert_eq!(fiber.state(), FiberState::Failed);

  root.flush().await;
  assert_eq!(fiber.state(), FiberState::Failed);
  assert_eq!(runs.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn contenders_transfer_across_hot_reload_and_retry_when_replacement_disposes() {
  let root = Context::new();
  let _err_sub = root.components().on_error(|_| Ok(())).unwrap();
  let (release_dep, dep_entered_dispose) = (Arc::new(Notify::new()), Arc::new(Notify::new()));

  let primary_fiber = root.use_component(named_provider("PrimaryBroker", "broker", "v1")).unwrap();
  primary_fiber.await_active().await.unwrap();

  let contender_fiber = root.use_component(named_provider("BackupBroker", "broker", "backup")).unwrap();
  assert!(contender_fiber.await_active().await.is_err());
  assert_eq!(contender_fiber.state(), FiberState::Failed);

  let (release_for_dep, entered_for_dep) = (Arc::clone(&release_dep), Arc::clone(&dep_entered_dispose));
  let block_first_dispose = Arc::new(AtomicBool::new(true));
  let dep_fiber = root
    .use_component(
      Component::new(move |_ctx| {
        if !block_first_dispose.swap(false, Ordering::SeqCst) {
          return Ok(EffectOutput::None);
        }
        let (release, entered) = (Arc::clone(&release_for_dep), Arc::clone(&entered_for_dep));
        Ok(EffectOutput::async_disposer(move || {
          Box::pin(async move {
            entered.notify_one();
            release.notified().await;
            Ok(())
          })
        }))
      })
      .with_inject(["broker"]),
    )
    .unwrap();
  dep_fiber.await_active().await.unwrap();

  let dispose_primary = primary_fiber.dispose();
  tokio::pin!(dispose_primary);
  tokio::select! {
    res = &mut dispose_primary => panic!("primary should wait on slow dependent: {res:?}"),
    () = dep_entered_dispose.notified() => {}
  }
  assert_eq!(primary_fiber.state(), FiberState::Unloading);

  let replacement_fiber = root.use_component(named_provider("ReplacementBroker", "broker", "v2")).unwrap();
  replacement_fiber.await_active().await.unwrap();

  release_dep.notify_one();
  dispose_primary.await.unwrap();
  root.flush().await;
  assert_eq!(contender_fiber.state(), FiberState::Failed);
  assert_eq!(*root.service_named::<&'static str>("broker").unwrap(), "v2");

  replacement_fiber.dispose().await.unwrap();
  contender_fiber.await_active().await.unwrap();
  assert_eq!(contender_fiber.state(), FiberState::Active);
  assert_eq!(*root.service_named::<&'static str>("broker").unwrap(), "backup");
}

#[tokio::test]
async fn contender_paused_in_async_cleanup_retries_automatically_when_incumbent_disposes() {
  let root = Context::new();
  let _err_sub = root.components().on_error(|_| Ok(())).unwrap();
  let (entered_cleanup, release_cleanup) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
  let attempts = Arc::new(AtomicUsize::new(0));

  let primary_fiber = root.use_component(named_provider("PrimaryAsyncRace", "async_race_svc", "primary")).unwrap();
  primary_fiber.await_active().await.unwrap();

  let (entered_cb, release_cb, attempts_cb) = (Arc::clone(&entered_cleanup), Arc::clone(&release_cleanup), Arc::clone(&attempts));
  let contender_fiber = root
    .use_component(
      Component::new(move |ctx| {
        let attempt = attempts_cb.fetch_add(1, Ordering::SeqCst) + 1;
        if attempt == 1 {
          let (entered, release) = (Arc::clone(&entered_cb), Arc::clone(&release_cb));
          ctx.effect(
            move || {
              Ok(EffectOutput::async_disposer(move || {
                Box::pin(async move {
                  entered.notify_one();
                  release.notified().await;
                  Ok(())
                })
              }))
            },
            Some("slow_cleanup"),
          )?;
        }
        ctx.provide_named("async_race_svc", Arc::new("contender"))?;
        Ok(EffectOutput::None)
      })
      .with_name("ContenderAsyncRace"),
    )
    .unwrap();

  entered_cleanup.notified().await;
  assert_eq!(contender_fiber.state(), FiberState::Loading);

  primary_fiber.dispose().await.unwrap();
  assert_eq!(primary_fiber.state(), FiberState::Disposed);

  release_cleanup.notify_one();
  contender_fiber.await_active().await.unwrap();
  assert_eq!(contender_fiber.state(), FiberState::Active);
  assert_eq!(attempts.load(Ordering::SeqCst), 2);
  assert_eq!(*root.service_named::<&'static str>("async_race_svc").unwrap(), "contender");
}

#[tokio::test]
async fn loading_contender_catching_already_registered_clears_retry_flag_without_spurious_restart() {
  let root = Context::new();
  let (caught_err, proceed_apply) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
  let attempts = Arc::new(AtomicUsize::new(0));

  let primary_fiber = root.use_component(named_provider("PrimaryCatchRace", "catch_race_svc", "primary")).unwrap();
  primary_fiber.await_active().await.unwrap();

  let (caught_cb, proceed_cb, attempts_cb) = (Arc::clone(&caught_err), Arc::clone(&proceed_apply), Arc::clone(&attempts));
  let contender_fiber = root
    .use_component(
      Component::from_executor(Arc::new(move |ctx, _| {
        let (caught, proceed, attempts) = (Arc::clone(&caught_cb), Arc::clone(&proceed_cb), Arc::clone(&attempts_cb));
        Box::pin(async move {
          attempts.fetch_add(1, Ordering::SeqCst);
          assert!(ctx.provide_named("catch_race_svc", Arc::new("contender")).is_err());
          caught.notify_one();
          proceed.notified().await;
          Ok(EffectOutput::None)
        })
      }))
      .with_name("ContenderCatchRace"),
    )
    .unwrap();

  caught_err.notified().await;
  assert_eq!(contender_fiber.state(), FiberState::Loading);

  primary_fiber.dispose().await.unwrap();
  proceed_apply.notify_one();
  contender_fiber.await_active().await.unwrap();
  root.flush().await;
  assert_eq!(contender_fiber.state(), FiberState::Active);
  assert_eq!(attempts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn contender_disposed_before_async_cleanup_finishes_stays_disposed_without_restart() {
  let root = Context::new();
  let _err_sub = root.components().on_error(|_| Ok(())).unwrap();
  let (entered_cleanup, release_cleanup) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
  let attempts = Arc::new(AtomicUsize::new(0));

  let primary_fiber = root.use_component(named_provider("PrimaryDisposeRace", "dispose_race_svc", "primary")).unwrap();
  primary_fiber.await_active().await.unwrap();

  let (entered_cb, release_cb, attempts_cb) = (Arc::clone(&entered_cleanup), Arc::clone(&release_cleanup), Arc::clone(&attempts));
  let contender_fiber = root
    .use_component(
      Component::new(move |ctx| {
        attempts_cb.fetch_add(1, Ordering::SeqCst);
        let (entered, release) = (Arc::clone(&entered_cb), Arc::clone(&release_cb));
        ctx.effect(
          move || {
            Ok(EffectOutput::async_disposer(move || {
              Box::pin(async move {
                entered.notify_one();
                release.notified().await;
                Ok(())
              })
            }))
          },
          Some("slow_cleanup"),
        )?;
        ctx.provide_named("dispose_race_svc", Arc::new("contender"))?;
        Ok(EffectOutput::None)
      })
      .with_name("ContenderDisposeRace"),
    )
    .unwrap();

  entered_cleanup.notified().await;
  assert_eq!(contender_fiber.state(), FiberState::Loading);

  primary_fiber.dispose().await.unwrap();

  let dispose_fut = contender_fiber.dispose();
  tokio::pin!(dispose_fut);
  assert!(futures_util::poll!(&mut dispose_fut).is_pending(), "dispose must wait for in-flight cleanup");
  release_cleanup.notify_one();
  dispose_fut.await.unwrap();
  root.flush().await;

  assert_eq!(contender_fiber.state(), FiberState::Disposed);
  assert_eq!(attempts.load(Ordering::SeqCst), 1);
}

// ============================================================================
// Service disposal ordering and resource retention
// ============================================================================

#[tokio::test]
async fn retains_provider_resources_during_consumer_cleanup() {
  let root = Context::new();
  let timeline = Arc::new(Mutex::new(Vec::new()));
  let closed = Arc::new(AtomicBool::new(false));
  let gate = Arc::new(Notify::new());

  let (c_p, t_p) = (Arc::clone(&closed), Arc::clone(&timeline));
  let provider = root
    .use_component(Component::new(move |ctx| {
      ctx.provide(Arc::new(TrackedProvider { closed: Arc::clone(&c_p), timeline: Arc::clone(&t_p) }))?;
      let (c_d, t_d) = (Arc::clone(&c_p), Arc::clone(&t_p));
      Ok(EffectOutput::sync(move || {
        c_d.store(true, Ordering::SeqCst);
        t_d.lock().unwrap().push("provider closed".to_owned());
        Ok(())
      }))
    }))
    .unwrap();
  provider.await_active().await.unwrap();

  let gate_c = Arc::clone(&gate);
  let consumer = root
    .inject(["foo"], move |ctx| {
      let (g, c) = (Arc::clone(&gate_c), ctx.clone());
      Ok(EffectOutput::async_disposer(move || {
        Box::pin(async move {
          g.notified().await;
          c.service::<TrackedProvider>().unwrap().read();
          Ok(())
        })
      }))
    })
    .unwrap();
  consumer.await_active().await.unwrap();

  let dispose_task = provider.dispose();
  tokio::pin!(dispose_task);
  tokio::select! {
    _ = &mut dispose_task => panic!("provider should not finish before consumer gate opens"),
    _ = root.tick() => {}
  }
  assert!(!closed.load(Ordering::SeqCst));

  gate.notify_one();
  dispose_task.await.unwrap();
  assert!(closed.load(Ordering::SeqCst));
  assert_eq!(*timeline.lock().unwrap(), vec!["consumer read: open", "provider closed"]);
}

#[tokio::test]
async fn retains_transitive_dependencies_while_middle_consumer_drains() {
  let root = Context::new();
  let timeline = Arc::new(Mutex::new(Vec::new()));
  let closed = Arc::new(AtomicBool::new(false));
  let gate = Arc::new(Notify::new());
  let (c_p, t_p, t_leaf, g_leaf) = (Arc::clone(&closed), Arc::clone(&timeline), Arc::clone(&timeline), Arc::clone(&gate));

  let owner = root
    .use_component(Component::new(move |ctx| {
      let (c1, t1) = (Arc::clone(&c_p), Arc::clone(&t_p));
      ctx.use_component(Component::new(move |c| {
        c.provide(Arc::new(TrackedProvider { closed: Arc::clone(&c1), timeline: Arc::clone(&t1) }))?;
        let (c2, t2) = (Arc::clone(&c1), Arc::clone(&t1));
        Ok(EffectOutput::sync(move || {
          c2.store(true, Ordering::SeqCst);
          t2.lock().unwrap().push("provider closed".to_owned());
          Ok(())
        }))
      }))?;

      ctx.inject(["foo"], |c| {
        c.provide_named("bar", Arc::new(()))?;
        let c_disp = c.clone();
        Ok(EffectOutput::sync(move || {
          c_disp.service::<TrackedProvider>().unwrap().read();
          Ok(())
        }))
      })?;

      let (t3, g3) = (Arc::clone(&t_leaf), Arc::clone(&g_leaf));
      ctx.inject(["bar"], move |_c| {
        let (t4, g4) = (Arc::clone(&t3), Arc::clone(&g3));
        Ok(EffectOutput::async_disposer(move || {
          Box::pin(async move {
            t4.lock().unwrap().push("consumer draining".to_owned());
            g4.notified().await;
            t4.lock().unwrap().push("consumer finished".to_owned());
            Ok(())
          })
        }))
      })?;

      Ok(EffectOutput::None)
    }))
    .unwrap();

  owner.await_active().await.unwrap();
  root.flush().await;

  let dispose_task = owner.dispose();
  tokio::pin!(dispose_task);
  tokio::select! {
    _ = &mut dispose_task => panic!("owner should wait for transitive drain"),
    _ = root.tick() => {}
  }
  assert!(!closed.load(Ordering::SeqCst));

  gate.notify_one();
  dispose_task.await.unwrap();
  assert_eq!(*timeline.lock().unwrap(), vec!["consumer draining", "consumer finished", "consumer read: open", "provider closed"]);
}

#[tokio::test]
async fn releases_dependencies_after_cleanup_error_and_keeps_provider_listeners_alive() {
  define_event!(CustomEvent, "custom-event", SyncMode, ());

  let root = Context::new();
  let timeline = Arc::new(Mutex::new(Vec::new()));
  let closed = Arc::new(AtomicBool::new(false));
  let received = Arc::new(AtomicBool::new(false));
  let reported = Arc::new(Mutex::new(Vec::new()));

  let rep_cb = Arc::clone(&reported);
  let _err_disp = root
    .components()
    .on_error(move |report| {
      rep_cb.lock().unwrap().push(report.error.to_string());
      Ok(())
    })
    .unwrap();

  let (c_p, t_p, r_p) = (Arc::clone(&closed), Arc::clone(&timeline), Arc::clone(&received));
  let provider = root
    .use_component(Component::new(move |ctx| {
      ctx.provide(Arc::new(TrackedProvider { closed: Arc::clone(&c_p), timeline: Arc::clone(&t_p) }))?;
      let r = Arc::clone(&r_p);
      ctx.on::<CustomEvent, _>(
        move |_| {
          r.store(true, Ordering::SeqCst);
          Ok(())
        },
        EventOptions::default(),
      )?;
      let (c_d, t_d) = (Arc::clone(&c_p), Arc::clone(&t_p));
      Ok(EffectOutput::sync(move || {
        c_d.store(true, Ordering::SeqCst);
        t_d.lock().unwrap().push("provider closed".to_owned());
        Ok(())
      }))
    }))
    .unwrap();
  provider.await_active().await.unwrap();

  let consumer = root
    .inject(["foo"], |ctx| {
      let c = ctx.clone();
      Ok(EffectOutput::sync(move || {
        c.service::<TrackedProvider>().unwrap().read();
        c.emit::<CustomEvent>(&()).unwrap();
        Err(CoreError::custom("cleanup failed"))
      }))
    })
    .unwrap();
  consumer.await_active().await.unwrap();

  provider.dispose().await.unwrap();
  assert!(received.load(Ordering::SeqCst));
  assert_eq!(*timeline.lock().unwrap(), vec!["consumer read: open", "provider closed"]);
  let items = reported.lock().unwrap();
  assert_eq!(items.len(), 1);
  assert!(items[0].starts_with("cleanup failed (at "), "unexpected reported error: {}", items[0]);
}

// ============================================================================
// Core fiber lifecycle states and recovery
// ============================================================================

#[tokio::test]
async fn fiber_lifecycle_states_and_transitions() {
  let root = Context::new();
  let started = Arc::new(AtomicUsize::new(0));
  let disposed = Arc::new(AtomicUsize::new(0));
  let (started_cb, disposed_cb) = (Arc::clone(&started), Arc::clone(&disposed));

  let comp = Component::new(move |_ctx| {
    started_cb.fetch_add(1, Ordering::SeqCst);
    let disposed_inner = Arc::clone(&disposed_cb);
    Ok(EffectOutput::sync(move || {
      disposed_inner.fetch_add(1, Ordering::SeqCst);
      Ok(())
    }))
  })
  .with_name("demo")
  .with_inject(Inject::empty().require::<FooService>());

  let fiber = root.use_component(comp).unwrap();
  assert_eq!(fiber.name(), "demo");
  assert_eq!(fiber.settle().await, FiberSnapshot::Pending { missing: vec!["foo".to_owned()] });
  assert_eq!(fiber.state(), FiberState::Pending);
  assert!(!fiber.is_ready());

  let err = fiber.await_active().await.unwrap_err();
  assert_eq!(err, CoreError::Pending(vec!["foo".to_owned()]));

  assert!(matches!(fiber.ctx().service::<FooService>().unwrap_err(), CoreError::InactiveContext(_)));

  let _provide_dispose = root.provide(Arc::new(FooService(42))).unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(fiber.state(), FiberState::Active);
  assert!(fiber.is_ready());
  assert_eq!(started.load(Ordering::SeqCst), 1);
  assert_eq!(disposed.load(Ordering::SeqCst), 0);

  fiber.restart().unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(started.load(Ordering::SeqCst), 2);
  assert_eq!(disposed.load(Ordering::SeqCst), 1);

  fiber.dispose().await.unwrap();
  assert_eq!(fiber.state(), FiberState::Disposed);
  assert_eq!(disposed.load(Ordering::SeqCst), 2);

  assert_eq!(fiber.restart().unwrap_err(), CoreError::Disposed);
  assert_eq!(fiber.await_active().await.unwrap_err(), CoreError::Disposed);
}

#[tokio::test]
async fn fiber_failure_and_recovery_via_restart() {
  let root = Context::new();
  let errors = Arc::new(Mutex::new(Vec::new()));
  let errors_cb = Arc::clone(&errors);
  root
    .components()
    .on_error(move |report| {
      errors_cb.lock().unwrap().push(report.error.to_string());
      Ok(())
    })
    .unwrap();

  let attempt = Arc::new(AtomicUsize::new(0));
  let attempt_cb = Arc::clone(&attempt);
  let comp = Component::new(move |_ctx| if attempt_cb.fetch_add(1, Ordering::SeqCst) == 0 { Err(CoreError::custom("boom")) } else { Ok(EffectOutput::None) });

  let fiber = root.use_component(comp).unwrap();
  match fiber.settle().await {
    FiberSnapshot::Failed { reason } => assert!(reason.starts_with("boom (at "), "unexpected failure reason: {reason}"),
    other => panic!("expected FiberSnapshot::Failed, got {other:?}"),
  }
  assert_eq!(fiber.state(), FiberState::Failed);
  {
    let recorded = errors.lock().unwrap();
    assert_eq!(recorded.len(), 1);
    assert!(recorded[0].starts_with("boom (at "), "unexpected error: {}", recorded[0]);
  }

  fiber.restart().unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(fiber.state(), FiberState::Active);
}

#[tokio::test]
async fn root_fiber_dispose_restarts_and_clears_effects() {
  let root = Context::new();
  let cleaned = Arc::new(AtomicUsize::new(0));
  let cleaned_cb = Arc::clone(&cleaned);
  root
    .effect(
      move || {
        Ok(EffectOutput::sync(move || {
          cleaned_cb.fetch_add(1, Ordering::SeqCst);
          Ok(())
        }))
      },
      Some("root-effect"),
    )
    .unwrap();

  root.fiber().dispose().await.unwrap();
  assert_eq!(cleaned.load(Ordering::SeqCst), 1);
  assert_eq!(root.fiber().state(), FiberState::Active);
}

// ============================================================================
// Fiber disposal memory reclamation and effect ownership
// ============================================================================

#[tokio::test]
async fn disposing_100_child_components_drops_all_64kib_configs() {
  let root = Context::new();
  let mut weak_configs: Vec<Weak<PayloadConfig>> = Vec::with_capacity(100);

  for i in 0..100 {
    let cfg = Arc::new(PayloadConfig { _bytes: vec![i as u8; 64 * 1024] });
    weak_configs.push(Arc::downgrade(&cfg));
    let comp = Component::with_config::<PayloadConfig, _>(|_ctx, _cfg| Ok(EffectOutput::None)).with_name(format!("child-{i}"));
    let fiber = root.use_component_with(comp, cfg as Arc<dyn Any + Send + Sync>, FiberOptions::default()).unwrap();
    fiber.await_active().await.unwrap();
    fiber.dispose().await.unwrap();
    drop(fiber);
  }

  assert_eq!(weak_configs.iter().filter(|weak| weak.upgrade().is_some()).count(), 0, "all 100 disposed child 64 KiB configs must be dropped");
}

#[tokio::test]
async fn disposing_child_with_inject_services_drops_config_and_runtime() {
  let root = Context::new();
  let provider_fiber = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(EchoService(42)))?;
        Ok(EffectOutput::None)
      })
      .with_name("echo-provider"),
    )
    .unwrap();
  provider_fiber.await_active().await.unwrap();

  let cfg = Arc::new(PayloadConfig { _bytes: vec![7u8; 64 * 1024] });
  let weak_cfg = Arc::downgrade(&cfg);
  let comp = Component::with_config::<PayloadConfig, _>(|ctx, _cfg| {
    assert_eq!(ctx.service::<EchoService>().unwrap().0, 42);
    assert!(ctx.service_named::<EchoService>(EchoService::NAME).is_ok());
    Ok(EffectOutput::None)
  })
  .with_name("echo-consumer")
  .with_inject([EchoService::NAME]);

  let fiber = root.use_component_with(comp.clone(), cfg as Arc<dyn Any + Send + Sync>, FiberOptions::default()).unwrap();
  fiber.await_active().await.unwrap();

  let runtime = root.components().get(&comp).expect("active child fiber should have a ComponentRuntime");
  let weak_runtime = Arc::downgrade(&runtime);
  drop(runtime);

  fiber.dispose().await.unwrap();
  drop(fiber);

  assert!(weak_cfg.upgrade().is_none(), "child config must drop after dispose when inject populated local_admission and admission_cache");
  assert!(weak_runtime.upgrade().is_none(), "child ComponentRuntime must drop after dispose");
}

#[tokio::test]
async fn leaked_disposable_does_not_pin_disposed_child_fiber_or_config() {
  let root = Context::new();
  let cfg = Arc::new(PayloadConfig { _bytes: vec![1u8; 64 * 1024] });
  let weak_cfg = Arc::downgrade(&cfg);

  let probe = Arc::new(DropProbe);
  let weak_probe = Arc::downgrade(&probe);
  let scoped_parent = root.extend_with("probe", Arc::clone(&probe));
  drop(probe);

  let leaked_slot: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));
  let disposer_ran = Arc::new(AtomicBool::new(false));
  let (leaked_slot_clone, disposer_ran_clone) = (Arc::clone(&leaked_slot), Arc::clone(&disposer_ran));

  let comp = Component::with_config::<PayloadConfig, _>(move |ctx, _cfg| {
    let ran = Arc::clone(&disposer_ran_clone);
    let disposable = ctx.fiber().effect(
      move || {
        Ok(EffectOutput::sync(move || {
          ran.store(true, Ordering::SeqCst);
          Ok(())
        }))
      },
      Some("leaked-effect"),
    )?;
    ctx.fiber().leak(&disposable);
    *leaked_slot_clone.lock().unwrap() = Some(disposable);
    Ok(EffectOutput::None)
  })
  .with_name("leaking-child");

  let fiber = scoped_parent.use_component_with(comp, cfg as Arc<dyn Any + Send + Sync>, FiberOptions::default()).unwrap();
  drop(scoped_parent);

  fiber.await_active().await.unwrap();
  fiber.dispose().await.unwrap();
  drop(fiber);

  let leaked_disposable = leaked_slot.lock().unwrap().take().expect("component should have stored leaked disposable");
  assert!(!disposer_ran.load(Ordering::SeqCst), "leaked disposable must not have been disposed automatically on fiber teardown");
  assert!(weak_cfg.upgrade().is_none(), "disposed child config must drop while leaked disposable stays alive");
  assert!(weak_probe.upgrade().is_none(), "disposed child fiber must drop while leaked disposable stays alive");

  leaked_disposable.dispose().await.unwrap();
  assert!(disposer_ran.load(Ordering::SeqCst), "disposing leaked disposable afterward must execute its disposer");
}

#[tokio::test]
async fn inspecting_ctx_and_config_after_dispose_does_not_panic_or_reintroduce_cycle() {
  let root = Context::new();
  let cfg = Arc::new(PayloadConfig { _bytes: vec![9u8; 64 * 1024] });
  let weak_cfg = Arc::downgrade(&cfg);

  let probe = Arc::new(DropProbe);
  let weak_probe = Arc::downgrade(&probe);
  let scoped_parent = root.extend_with("probe", Arc::clone(&probe));
  drop(probe);

  let comp = Component::with_config::<PayloadConfig, _>(|_ctx, _cfg| Ok(EffectOutput::None)).with_name("inspect-after-dispose");
  let fiber = scoped_parent.use_component_with(comp, cfg as Arc<dyn Any + Send + Sync>, FiberOptions::default()).unwrap();
  drop(scoped_parent);

  fiber.await_active().await.unwrap();
  let fiber_id = fiber.id();

  fiber.dispose().await.unwrap();
  assert_eq!(fiber.state(), FiberState::Disposed);
  assert!(weak_cfg.upgrade().is_none(), "config payload should already be released after dispose");

  let disposed_ctx = fiber.ctx();
  let disposed_cfg = fiber.config();
  assert_eq!(disposed_ctx.fiber().id(), fiber_id);
  assert_eq!(disposed_ctx.fiber().state(), FiberState::Disposed);
  assert!(disposed_ctx.meta::<Arc<DropProbe>>("probe").is_some());
  assert!(disposed_cfg.downcast_ref::<()>().is_some());
  let _ = disposed_ctx.root();

  drop(disposed_ctx);
  drop(disposed_cfg);
  drop(fiber);
  assert!(weak_probe.upgrade().is_none(), "fiber must drop once transient Context and Fiber handles are dropped");
}

#[tokio::test]
async fn teardown_hooks_see_active_context_and_root_restart_reuses_root_fiber() {
  let root = Context::new();
  let saw_ctx_in_effect_disposer = Arc::new(AtomicBool::new(false));
  let effect_flag = Arc::clone(&saw_ctx_in_effect_disposer);

  let fiber = root
    .use_component_with(
      Component::new(move |ctx| {
        let (fiber, flag) = (ctx.fiber().clone(), Arc::clone(&effect_flag));
        Ok(EffectOutput::async_disposer(move || {
          Box::pin(async move {
            if fiber.ctx().fiber().id() == fiber.id() {
              flag.store(true, Ordering::SeqCst);
            }
            Ok(())
          })
        }))
      })
      .with_name("teardown-visibility"),
      Arc::new(()),
      FiberOptions::default(),
    )
    .unwrap();
  fiber.await_active().await.unwrap();
  fiber.dispose().await.unwrap();
  assert!(saw_ctx_in_effect_disposer.load(Ordering::SeqCst));

  let gen_before = root.fiber().generation();
  root.fiber().dispose().await.unwrap();
  assert_eq!(root.fiber().state(), FiberState::Active);
  assert!(root.fiber().generation() > gen_before);
  assert_eq!(root.fiber().ctx().fiber().id(), 0);
}

#[tokio::test]
async fn leaking_parent_effect_preserves_adopted_children_on_fiber_dispose() {
  let root = Context::new();
  let disposed_log: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
  let leaked_parent: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));
  let (log_comp, leaked_slot) = (Arc::clone(&disposed_log), Arc::clone(&leaked_parent));

  let fiber = root
    .use_component(
      Component::new(move |ctx| {
        let make_child = |tag: &'static str| {
          let log = Arc::clone(&log_comp);
          ctx.fiber().effect(
            move || {
              Ok(EffectOutput::sync(move || {
                log.lock().unwrap().push(tag);
                Ok(())
              }))
            },
            Some(tag),
          )
        };
        let child1 = make_child("child1")?;
        let child2 = make_child("child2")?;
        let parent = ctx.fiber().effect(move || Ok(EffectOutput::Children(vec![child1, child2])), Some("parent"))?;
        ctx.fiber().leak(&parent);
        *leaked_slot.lock().unwrap() = Some(parent);
        Ok(EffectOutput::None)
      })
      .with_name("leak-parent-with-children"),
    )
    .unwrap();
  fiber.await_active().await.unwrap();
  fiber.dispose().await.unwrap();
  drop(fiber);

  assert!(disposed_log.lock().unwrap().is_empty(), "adopted children of a leaked parent effect must not be disposed when the fiber disposes");
  let parent = leaked_parent.lock().unwrap().take().expect("leaked parent disposable must be stored");
  parent.dispose().await.unwrap();
  assert_eq!(*disposed_log.lock().unwrap(), vec!["child2", "child1"]);
}

#[tokio::test]
async fn early_parent_disposal_removes_adopted_child_slots_from_fiber_disposables() {
  let root = Context::new();
  let (probe_same, probe_other) = (Arc::new(DropProbe), Arc::new(DropProbe));
  let (weak_same, weak_other) = (Arc::downgrade(&probe_same), Arc::downgrade(&probe_other));

  let other_fiber = root.use_component(noop_component("other-owner")).unwrap();
  other_fiber.await_active().await.unwrap();

  let (child_same_ran, child_other_ran) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
  let child_other = other_fiber
    .effect(
      {
        let (ran, probe) = (Arc::clone(&child_other_ran), Arc::clone(&probe_other));
        move || {
          Ok(EffectOutput::sync(move || {
            let _keep = probe;
            ran.store(true, Ordering::SeqCst);
            Ok(())
          }))
        }
      },
      Some("child-from-other-fiber"),
    )
    .unwrap();
  drop(probe_other);

  let parent_slot: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));
  let parent_slot_cb = Arc::clone(&parent_slot);
  let child_same_ran_cb = Arc::clone(&child_same_ran);
  let child_other_slot = Arc::new(Mutex::new(Some(child_other)));
  let probe_same_slot = Arc::new(Mutex::new(Some(probe_same)));

  let fiber_a = root
    .use_component(
      Component::new(move |ctx| {
        let probe = probe_same_slot.lock().unwrap().take().unwrap();
        let ran = Arc::clone(&child_same_ran_cb);
        let child_same = ctx.fiber().effect(
          move || {
            Ok(EffectOutput::sync(move || {
              let _keep = probe;
              ran.store(true, Ordering::SeqCst);
              Ok(())
            }))
          },
          Some("child-from-same-fiber"),
        )?;
        let child_other = child_other_slot.lock().unwrap().take().unwrap();
        let parent = ctx.fiber().effect(move || Ok(EffectOutput::Children(vec![child_same, child_other])), Some("parent-effect"))?;
        *parent_slot_cb.lock().unwrap() = Some(parent);
        Ok(EffectOutput::None)
      })
      .with_name("adopting-owner"),
    )
    .unwrap();
  fiber_a.await_active().await.unwrap();

  let parent = parent_slot.lock().unwrap().take().unwrap();
  parent.dispose().await.unwrap();
  drop(parent);

  assert!(child_same_ran.load(Ordering::SeqCst));
  assert!(child_other_ran.load(Ordering::SeqCst));
  assert!(weak_same.upgrade().is_none(), "disposing parent early must detach adopted child from same fiber's disposables");
  assert!(weak_other.upgrade().is_none(), "disposing parent early must detach adopted child from previous owner fiber's disposables");

  fiber_a.dispose().await.unwrap();
  other_fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn fired_once_listeners_detach_from_fiber_disposables_and_drop_payloads() {
  define_event!(OnceEvent, "test/once-detach", SyncMode, ());

  let root = Context::new();
  let (mut weak_probes, mut disposables) = (Vec::new(), Vec::new());

  for _ in 0..16 {
    let probe = Arc::new(DropProbe);
    weak_probes.push(Arc::downgrade(&probe));
    let d = root
      .once::<OnceEvent, _>(
        move |_| {
          let _keep = &probe;
          Ok(())
        },
        EventOptions::default(),
      )
      .unwrap();
    disposables.push(d);
  }

  assert_eq!(root.events().listener_count(OnceEvent::NAME), 16);
  root.emit::<OnceEvent>(&()).unwrap();
  assert_eq!(root.events().listener_count(OnceEvent::NAME), 0);
  assert_eq!(weak_probes.iter().filter(|w| w.upgrade().is_some()).count(), 0, "fired once listeners must detach EffectEntry and drop captured payloads immediately");

  for d in disposables {
    d.dispose_sync().unwrap();
  }
}

#[tokio::test]
async fn disposed_contenders_drop_handles_and_prune_buckets_while_incumbent_stays_active() {
  let root = Context::new();
  let _err_sub = root.components().on_error(|_| Ok(())).unwrap();

  let incumbent = root.use_component(named_provider("IncumbentSvc", "contended_svc", 1u32)).unwrap();
  incumbent.await_active().await.unwrap();

  let mut weak_cfgs: Vec<Weak<PayloadConfig>> = Vec::new();
  let mut weak_parent_probes: Vec<Weak<DropProbe>> = Vec::new();

  for i in 0..16u32 {
    let cfg = Arc::new(PayloadConfig { _bytes: vec![i as u8; 64 * 1024] });
    weak_cfgs.push(Arc::downgrade(&cfg));
    let probe = Arc::new(DropProbe);
    weak_parent_probes.push(Arc::downgrade(&probe));
    let scoped_parent = root.extend_with("parent_probe", Arc::clone(&probe));
    drop(probe);

    let comp = Component::with_config::<PayloadConfig, _>(move |ctx, _cfg| {
      ctx.provide_named("contended_svc", Arc::new(i + 10))?;
      Ok(EffectOutput::None)
    })
    .with_name(format!("ChurnContender-{i}"));

    let contender = scoped_parent.use_component_with(comp, cfg as Arc<dyn Any + Send + Sync>, FiberOptions::default()).unwrap();
    drop(scoped_parent);

    assert!(contender.await_active().await.is_err());
    assert_eq!(contender.state(), FiberState::Failed);

    contender.dispose().await.unwrap();
    assert_eq!(contender.state(), FiberState::Disposed);
    assert!(weak_cfgs.last().unwrap().upgrade().is_none(), "disposed contender config must drop immediately");

    drop(contender);
    assert!(weak_parent_probes.last().unwrap().upgrade().is_none(), "disposed contender FiberInner and parent context chain must drop once handle is dropped");
  }

  assert_eq!(incumbent.state(), FiberState::Active);
  assert_eq!(weak_cfgs.iter().filter(|w| w.upgrade().is_some()).count(), 0);
  assert_eq!(weak_parent_probes.iter().filter(|w| w.upgrade().is_some()).count(), 0);

  // Verify a live contender still wakes and takes over when the incumbent disposes.
  let backup = root.use_component(named_provider("LiveBackupSvc", "contended_svc", 99u32)).unwrap();
  assert!(backup.await_active().await.is_err());
  assert_eq!(backup.state(), FiberState::Failed);

  incumbent.dispose().await.unwrap();
  backup.await_active().await.unwrap();
  assert_eq!(backup.state(), FiberState::Active);
  assert_eq!(*root.service_named::<u32>("contended_svc").unwrap(), 99);
}

// ============================================================================
// Fiber readiness gating for service visibility
// ============================================================================

define_service!(ReadyGateSvc(u32), "ready_gate_svc");

#[tokio::test]
async fn service_hidden_while_provider_loading_and_activates_dependents_on_ready() {
  use cordis_core::ServiceEvent;

  let root = Context::new();
  let provided = Arc::new(Notify::new());
  let release = Arc::new(Notify::new());
  let events = Arc::new(Mutex::new(Vec::<String>::new()));
  let events_cb = Arc::clone(&events);
  let _sub = root
    .on::<ServiceEvent, _>(
      move |p| {
        events_cb.lock().unwrap().push(p.name.clone());
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let (provided_cb, release_cb) = (Arc::clone(&provided), Arc::clone(&release));
  let provider = root
    .use_component(
      Component::with_config_async::<(), _>(move |ctx, _| {
        let (provided, release) = (Arc::clone(&provided_cb), Arc::clone(&release_cb));
        Box::pin(async move {
          ctx.provide(Arc::new(ReadyGateSvc(7)))?;
          ctx.provide_named("ready_gate_named", Arc::new(70u32))?;
          provided.notify_one();
          release.notified().await;
          Ok(EffectOutput::None)
        })
      })
      .with_name("AsyncLoadingProvider")
      .with_provide([ReadyGateSvc::NAME, "ready_gate_named"]),
    )
    .unwrap();

  provided.notified().await;
  assert_eq!(provider.state(), FiberState::Loading);
  assert!(!provider.is_ready());

  // External and root lookups must see unready services as unavailable.
  assert!(root.get_service::<ReadyGateSvc>().is_none());
  assert!(matches!(root.service::<ReadyGateSvc>(), Err(CoreError::NotProvided(_))));
  assert!(root.get_named::<u32>("ready_gate_named").is_none());
  assert!(matches!(root.service_named::<u32>("ready_gate_named"), Err(CoreError::NotProvided(_))));
  assert!(events.lock().unwrap().is_empty(), "provide during Loading must not emit ServiceEvent");

  // Dependent fiber stays Pending while provider is Loading.
  let dep_runs = Arc::new(AtomicUsize::new(0));
  let observed = Arc::new(AtomicUsize::new(0));
  let (dep_runs_cb, observed_cb) = (Arc::clone(&dep_runs), Arc::clone(&observed));
  let dep = root
    .use_component(
      Component::new(move |ctx| {
        dep_runs_cb.fetch_add(1, Ordering::SeqCst);
        let svc = ctx.service::<ReadyGateSvc>()?;
        observed_cb.store(svc.0 as usize, Ordering::SeqCst);
        Ok(EffectOutput::None)
      })
      .with_name("WaitingDependent")
      .with_inject([ReadyGateSvc::NAME]),
    )
    .unwrap();

  assert_eq!(dep.settle().await, FiberSnapshot::Pending { missing: vec![ReadyGateSvc::NAME.to_owned()] });
  assert_eq!(dep_runs.load(Ordering::SeqCst), 0);

  // Completing apply transitions provider to Active, wakes watchers, and activates dependent.
  release.notify_one();
  provider.await_active().await.unwrap();
  assert!(provider.is_ready());
  dep.await_active().await.unwrap();

  assert_eq!(dep_runs.load(Ordering::SeqCst), 1);
  assert_eq!(observed.load(Ordering::SeqCst), 7);
  assert_eq!(root.get_service::<ReadyGateSvc>().unwrap().0, 7);
  assert_eq!(root.service::<ReadyGateSvc>().unwrap().0, 7);
  assert_eq!(*root.get_named::<u32>("ready_gate_named").unwrap(), 70);
  let emitted = events.lock().unwrap().clone();
  assert!(emitted.contains(&ReadyGateSvc::NAME.to_owned()));
  assert!(emitted.contains(&"ready_gate_named".to_owned()));
}

#[tokio::test]
async fn loading_provider_and_descendants_retain_self_access_and_set_during_apply() {
  use cordis_core::ServiceEvent;

  let root = Context::new();
  let events = Arc::new(AtomicUsize::new(0));
  let events_cb = Arc::clone(&events);
  let _sub = root
    .on::<ServiceEvent, _>(
      move |_| {
        events_cb.fetch_add(1, Ordering::SeqCst);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let checked = Arc::new(Notify::new());
  let release = Arc::new(Notify::new());
  let child_saw = Arc::new(AtomicUsize::new(0));
  let (checked_cb, release_cb, child_saw_cb) = (Arc::clone(&checked), Arc::clone(&release), Arc::clone(&child_saw));

  let provider = root
    .use_component(
      Component::with_config_async::<(), _>(move |ctx, _| {
        let (checked, release, child_saw) = (Arc::clone(&checked_cb), Arc::clone(&release_cb), Arc::clone(&child_saw_cb));
        Box::pin(async move {
          ctx.provide(Arc::new(ReadyGateSvc(1)))?;
          ctx.provide_named("self_named", Arc::new(10u32))?;

          // Direct self-access during Loading.
          assert_eq!(ctx.get_service::<ReadyGateSvc>().unwrap().0, 1);
          assert_eq!(ctx.service::<ReadyGateSvc>().unwrap().0, 1);
          assert_eq!(*ctx.get_named::<u32>("self_named").unwrap(), 10);
          assert_eq!(*ctx.service_named::<u32>("self_named").unwrap(), 10);

          // Mutating own services via set during Loading stays visible to self.
          ctx.set_service(Arc::new(ReadyGateSvc(2)))?;
          ctx.set_named("self_named", Arc::new(20u32))?;
          assert_eq!(ctx.get_service::<ReadyGateSvc>().unwrap().0, 2);
          assert_eq!(*ctx.get_named::<u32>("self_named").unwrap(), 20);

          // Derived context and descendant fiber retain O(1) self-access.
          let derived = ctx.extend();
          assert_eq!(derived.get_service::<ReadyGateSvc>().unwrap().0, 2);
          assert_eq!(derived.service::<ReadyGateSvc>().unwrap().0, 2);

          // Isolation boundary still hides own provision.
          assert!(ctx.isolate::<ReadyGateSvc>(None).get_service::<ReadyGateSvc>().is_none());

          let child_saw_inner = Arc::clone(&child_saw);
          let child = ctx
            .use_component(
              Component::new(move |cctx| {
                let t = cctx.get_service::<ReadyGateSvc>().expect("descendant must see loading ancestor provision").0;
                let s = cctx.service::<ReadyGateSvc>()?.0;
                let n = *cctx.get_named::<u32>("self_named").expect("descendant must see loading ancestor named provision");
                assert_eq!(t, 2);
                assert_eq!(s, 2);
                assert_eq!(n, 20);
                child_saw_inner.store((t + n) as usize, Ordering::SeqCst);
                Ok(EffectOutput::None)
              })
              .with_name("DescendantReader"),
            )
            .unwrap();
          child.await_active().await.unwrap();

          checked.notify_one();
          release.notified().await;
          Ok(EffectOutput::None)
        })
      })
      .with_name("SelfAccessProvider"),
    )
    .unwrap();

  checked.notified().await;
  assert_eq!(child_saw.load(Ordering::SeqCst), 22);
  assert!(root.get_service::<ReadyGateSvc>().is_none());
  assert!(root.get_named::<u32>("self_named").is_none());
  assert_eq!(events.load(Ordering::SeqCst), 0, "provide and set during Loading must not emit ServiceEvent");

  release.notify_one();
  provider.await_active().await.unwrap();
  assert_eq!(root.service::<ReadyGateSvc>().unwrap().0, 2);
  assert_eq!(*root.service_named::<u32>("self_named").unwrap(), 20);
  assert_eq!(events.load(Ordering::SeqCst), 2, "becoming Active should emit one ServiceEvent per live provision");
}

#[tokio::test]
async fn failed_or_incomplete_loading_provider_cleans_up_without_waking_dependents() {
  use cordis_core::ServiceEvent;

  let root = Context::new();
  let _err_sub = root.components().on_error(|_| Ok(())).unwrap();
  let events = Arc::new(AtomicUsize::new(0));
  let events_cb = Arc::clone(&events);
  let _svc_sub = root
    .on::<ServiceEvent, _>(
      move |_| {
        events_cb.fetch_add(1, Ordering::SeqCst);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let dep_runs = Arc::new(AtomicUsize::new(0));
  let dep_val = Arc::new(AtomicUsize::new(0));
  let (dep_runs_cb, dep_val_cb) = (Arc::clone(&dep_runs), Arc::clone(&dep_val));
  let dep = root
    .use_component(
      Component::new(move |ctx| {
        dep_runs_cb.fetch_add(1, Ordering::SeqCst);
        dep_val_cb.store(ctx.service::<ReadyGateSvc>()?.0 as usize, Ordering::SeqCst);
        Ok(EffectOutput::None)
      })
      .with_name("GuardedDependent")
      .with_inject([ReadyGateSvc::NAME]),
    )
    .unwrap();
  assert_eq!(dep.settle().await, FiberSnapshot::Pending { missing: vec![ReadyGateSvc::NAME.to_owned()] });

  // Case 1: Provider fails missing declared provision validation.
  let incomplete = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(ReadyGateSvc(11)))?;
        Ok(EffectOutput::None)
      })
      .with_name("IncompleteProvider")
      .with_provide([ReadyGateSvc::NAME, "missing_declared_svc"]),
    )
    .unwrap();
  assert!(incomplete.await_active().await.is_err());
  assert_eq!(incomplete.state(), FiberState::Failed);
  root.flush().await;
  assert_eq!(dep_runs.load(Ordering::SeqCst), 0, "dependent must never run when provider fails missing_provs");
  assert_eq!(events.load(Ordering::SeqCst), 0, "failed loading provider must not emit ServiceEvent");
  assert_eq!(dep.state(), FiberState::Pending);

  // Case 2: Async provider provides service, detects contender conflict immediately, then fails apply.
  let provided = Arc::new(Notify::new());
  let release = Arc::new(Notify::new());
  let (provided_cb, release_cb) = (Arc::clone(&provided), Arc::clone(&release));
  let failing = root
    .use_component(
      Component::with_config_async::<(), _>(move |ctx, _| {
        let (provided, release) = (Arc::clone(&provided_cb), Arc::clone(&release_cb));
        Box::pin(async move {
          ctx.provide(Arc::new(ReadyGateSvc(12)))?;
          provided.notify_one();
          release.notified().await;
          Err(CoreError::custom("startup boom"))
        })
      })
      .with_name("FailingAsyncProvider"),
    )
    .unwrap();

  provided.notified().await;
  assert_eq!(failing.state(), FiberState::Loading);

  // Competing contender still sees AlreadyRegistered immediately and registers as contender.
  let contender = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(ReadyGateSvc(99)))?;
        Ok(EffectOutput::None)
      })
      .with_name("ContendingBackupProvider"),
    )
    .unwrap();
  let err = contender.await_active().await.unwrap_err();
  assert!(matches!(err, CoreError::AlreadyRegistered { .. }));
  assert_eq!(dep_runs.load(Ordering::SeqCst), 0);
  assert_eq!(events.load(Ordering::SeqCst), 0);

  // Failing provider cleans up and wakes contender, which activates and wakes dependent once with value 99.
  release.notify_one();
  assert!(failing.await_active().await.is_err());
  assert_eq!(failing.state(), FiberState::Failed);
  contender.await_active().await.unwrap();
  dep.await_active().await.unwrap();
  assert_eq!(dep_runs.load(Ordering::SeqCst), 1);
  assert_eq!(dep_val.load(Ordering::SeqCst), 99);
}

#[tokio::test]
async fn updating_provider_keeps_service_visible_without_spurious_restarts() {
  use cordis_core::ServiceEvent;

  let root = Context::new();
  let entered_update = Arc::new(Notify::new());
  let release_update = Arc::new(Notify::new());
  let (entered_cb, release_cb) = (Arc::clone(&entered_update), Arc::clone(&release_update));

  let provider = root
    .use_component_with(
      Component::with_config::<u32, _>(move |ctx, _cfg| {
        ctx.provide(Arc::new(ReadyGateSvc(55)))?;
        let (entered, release) = (Arc::clone(&entered_cb), Arc::clone(&release_cb));
        ctx.fiber().on_update(move |_new_cfg, _next| {
          let (entered, release) = (Arc::clone(&entered), Arc::clone(&release));
          Box::pin(async move {
            entered.notify_one();
            release.notified().await;
            Ok(())
          })
        })?;
        Ok(EffectOutput::None)
      })
      .with_name("InPlaceUpdatingProvider"),
      Arc::new(1u32),
      FiberOptions::default(),
    )
    .unwrap();
  provider.await_active().await.unwrap();

  let dep_runs = Arc::new(AtomicUsize::new(0));
  let dep_runs_cb = Arc::clone(&dep_runs);
  let dep = root
    .use_component(
      Component::new(move |ctx| {
        dep_runs_cb.fetch_add(1, Ordering::SeqCst);
        assert_eq!(ctx.service::<ReadyGateSvc>()?.0, 55);
        Ok(EffectOutput::None)
      })
      .with_name("SteadyDependent")
      .with_inject([ReadyGateSvc::NAME]),
    )
    .unwrap();
  dep.await_active().await.unwrap();
  assert_eq!(dep_runs.load(Ordering::SeqCst), 1);

  let service_events = Arc::new(AtomicUsize::new(0));
  let service_events_cb = Arc::clone(&service_events);
  let _sub = root
    .on::<ServiceEvent, _>(
      move |_| {
        service_events_cb.fetch_add(1, Ordering::SeqCst);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let update_fut = provider.update(Arc::new(2u32));
  tokio::pin!(update_fut);
  tokio::select! {
    res = &mut update_fut => panic!("update finished before release: {res:?}"),
    () = entered_update.notified() => {}
  }

  assert_eq!(provider.state(), FiberState::Updating);
  assert!(provider.is_ready(), "Fiber::is_ready must remain true during FiberState::Updating");
  assert_eq!(root.get_service::<ReadyGateSvc>().unwrap().0, 55);
  assert_eq!(root.service::<ReadyGateSvc>().unwrap().0, 55);
  assert_eq!(dep.state(), FiberState::Active);
  assert_eq!(dep_runs.load(Ordering::SeqCst), 1);
  assert_eq!(service_events.load(Ordering::SeqCst), 0);

  release_update.notify_one();
  update_fut.await.unwrap();
  root.flush().await;

  assert_eq!(provider.state(), FiberState::Active);
  assert!(provider.is_ready());
  assert_eq!(dep.state(), FiberState::Active);
  assert_eq!(dep_runs.load(Ordering::SeqCst), 1, "Active <-> Updating transitions must not restart dependents");
  assert_eq!(service_events.load(Ordering::SeqCst), 0, "Active <-> Updating transitions must not emit spurious ServiceEvents");
}
