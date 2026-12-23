use cordis_core::{AccessErrorKind, Component, Context, CoreErrorKind, EffectOutput, FiberState, Service};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tokio::sync::Notify;

#[derive(Debug)]
struct SvcA(u32);
impl Service for SvcA {
  const NAME: &'static str = "reload_typed";
  type Metadata = ();
}

#[derive(Debug)]
struct SvcB(&'static str);
impl Service for SvcB {
  const NAME: &'static str = "reload_typed";
  type Metadata = ();
}

#[tokio::test]
async fn replacement_provider_admitted_while_retiring_holder_is_unloading() {
  let root = Context::new();
  let release_dep = Arc::new(Notify::new());
  let dep_entered_dispose = Arc::new(Notify::new());

  let primary = Component::new(|ctx| {
    ctx.provide_named("cache", Arc::new(100u32))?;
    Ok(EffectOutput::None)
  })
  .with_name("PrimaryCache");

  let primary_fiber = root.use_component(primary).unwrap();
  primary_fiber.await_active().await.unwrap();

  // Dependent fiber holds an async disposer that blocks until `release_dep` is notified,
  // keeping `primary_fiber` in `FiberState::Unloading` while waiting for dependents.
  let release_for_dep = Arc::clone(&release_dep);
  let entered_for_dep = Arc::clone(&dep_entered_dispose);
  let dependent = Component::new(move |_ctx| {
    let release = Arc::clone(&release_for_dep);
    let entered = Arc::clone(&entered_for_dep);
    Ok(EffectOutput::async_disposer(move || {
      Box::pin(async move {
        entered.notify_one();
        release.notified().await;
        Ok(())
      })
    }))
  })
  .with_name("SlowDependent")
  .with_inject(["cache"]);

  let dep_fiber = root.use_component(dependent).unwrap();
  dep_fiber.await_active().await.unwrap();

  // Start disposing primary; it transitions to `Unloading` and waits on `dep_fiber`.
  let dispose_fut = primary_fiber.dispose();
  tokio::pin!(dispose_fut);

  // Wait until dependent enters its async disposer, guaranteeing primary is Unloading.
  tokio::select! {
      res = &mut dispose_fut => panic!("primary should still be waiting for slow dependent: {res:?}"),
      () = dep_entered_dispose.notified() => {}
  }
  assert_eq!(primary_fiber.state(), FiberState::Unloading, "expected primary fiber to be Unloading while dependent tears down");

  // Register replacement provider while primary is still `Unloading`.
  let replacement = Component::new(|ctx| {
    ctx.provide_named("cache", Arc::new(200u32))?;
    Ok(EffectOutput::None)
  })
  .with_name("ReplacementCache");

  let replacement_fiber = root.use_component(replacement).unwrap();
  replacement_fiber.await_active().await.unwrap();
  assert_eq!(replacement_fiber.state(), FiberState::Active);

  // Replacement value is immediately visible.
  let val = root.service_named::<u32>("cache").unwrap();
  assert_eq!(*val, 200);

  // Now let the slow dependent finish teardown so primary completes disposal.
  release_dep.notify_one();
  dispose_fut.await.unwrap();
  assert_eq!(primary_fiber.state(), FiberState::Disposed);

  // Retiring primary's disposer must NOT delete the replacement entry.
  let val_after = root.service_named::<u32>("cache").unwrap();
  assert_eq!(*val_after, 200);
}

#[tokio::test]
async fn replacement_with_different_type_clears_stale_typed_store_entry() {
  let root = Context::new();
  let release_dep = Arc::new(Notify::new());
  let dep_entered_dispose = Arc::new(Notify::new());

  let primary = Component::new(|ctx| {
    ctx.provide(Arc::new(SvcA(1)))?;
    Ok(EffectOutput::None)
  })
  .with_name("PrimaryTyped");

  let primary_fiber = root.use_component(primary).unwrap();
  primary_fiber.await_active().await.unwrap();
  assert_eq!(root.service::<SvcA>().unwrap().0, 1);

  let release_for_dep = Arc::clone(&release_dep);
  let entered_for_dep = Arc::clone(&dep_entered_dispose);
  let dep = Component::new(move |_ctx| {
    let release = Arc::clone(&release_for_dep);
    let entered = Arc::clone(&entered_for_dep);
    Ok(EffectOutput::async_disposer(move || {
      Box::pin(async move {
        entered.notify_one();
        release.notified().await;
        Ok(())
      })
    }))
  })
  .with_inject(["reload_typed"]);

  let dep_fiber = root.use_component(dep).unwrap();
  dep_fiber.await_active().await.unwrap();

  let dispose_fut = primary_fiber.dispose();
  tokio::pin!(dispose_fut);
  tokio::select! {
      res = &mut dispose_fut => panic!("primary disposed prematurely: {res:?}"),
      () = dep_entered_dispose.notified() => {}
  }
  assert_eq!(primary_fiber.state(), FiberState::Unloading);

  // Replace with a different concrete Rust type under the same service name.
  let replacement = Component::new(|ctx| {
    ctx.provide(Arc::new(SvcB("v2")))?;
    Ok(EffectOutput::None)
  })
  .with_name("ReplacementTyped");

  let rep_fiber = root.use_component(replacement).unwrap();
  rep_fiber.await_active().await.unwrap();

  // Old type must no longer be served from stale `typed_store`; new type is served.
  assert!(root.services().get::<SvcA>().is_none());
  let new_svc = root.service::<SvcB>().unwrap();
  assert_eq!(new_svc.0, "v2");

  release_dep.notify_one();
  dispose_fut.await.unwrap();
  assert_eq!(root.service::<SvcB>().unwrap().0, "v2");
}

#[tokio::test]
async fn failed_contender_restarts_automatically_when_active_holder_disposes() {
  let root = Context::new();
  let _err_sub = root.components().on_error(|_| Ok(())).unwrap();

  let primary = Component::new(|ctx| {
    ctx.provide_named("db", Arc::new("primary"))?;
    Ok(EffectOutput::None)
  })
  .with_name("PrimaryDb");

  let backup = Component::new(|ctx| {
    ctx.provide_named("db", Arc::new("backup"))?;
    Ok(EffectOutput::None)
  })
  .with_name("BackupDb");

  let primary_fiber = root.use_component(primary).unwrap();
  primary_fiber.await_active().await.unwrap();

  let backup_fiber = root.use_component(backup).unwrap();
  let err = backup_fiber.await_active().await.unwrap_err();
  match err.kind() {
    CoreErrorKind::Access(ae) => assert_eq!(ae.kind, AccessErrorKind::AlreadyRegistered),
    other => panic!("expected AlreadyRegistered, got {other:?}"),
  }
  assert_eq!(backup_fiber.state(), FiberState::Failed);

  // Disposing primary should release "db" and automatically restart backup_fiber.
  primary_fiber.dispose().await.unwrap();
  backup_fiber.await_active().await.unwrap();
  assert_eq!(backup_fiber.state(), FiberState::Active);

  let db = root.service_named::<&'static str>("db").unwrap();
  assert_eq!(*db, "backup");
}

#[tokio::test]
async fn disposed_contender_is_skipped_cleanly_on_holder_disposal() {
  let root = Context::new();
  let _err_sub = root.components().on_error(|_| Ok(())).unwrap();
  let attempts = Arc::new(AtomicUsize::new(0));

  let primary = Component::new(|ctx| {
    ctx.provide_named("queue", Arc::new(1u32))?;
    Ok(EffectOutput::None)
  })
  .with_name("PrimaryQueue");

  let attempts_cb = Arc::clone(&attempts);
  let contender = Component::new(move |ctx| {
    attempts_cb.fetch_add(1, Ordering::SeqCst);
    ctx.provide_named("queue", Arc::new(2u32))?;
    Ok(EffectOutput::None)
  })
  .with_name("DisposedContender");

  let primary_fiber = root.use_component(primary).unwrap();
  primary_fiber.await_active().await.unwrap();

  let contender_fiber = root.use_component(contender).unwrap();
  assert!(contender_fiber.await_active().await.is_err());
  assert_eq!(contender_fiber.state(), FiberState::Failed);
  assert_eq!(attempts.load(Ordering::SeqCst), 1);

  // Dispose contender before primary disposes.
  contender_fiber.dispose().await.unwrap();
  assert_eq!(contender_fiber.state(), FiberState::Disposed);

  // Disposing primary must skip the disposed contender without error or re-execution.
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

  let dup = Component::new(move |ctx| {
    runs_cb.fetch_add(1, Ordering::SeqCst);
    ctx.provide_named("singleton", Arc::new(1u32))?;
    // Second provide on the same key by the same fiber fails with AlreadyRegistered.
    ctx.provide_named("singleton", Arc::new(2u32))?;
    Ok(EffectOutput::None)
  })
  .with_name("DuplicateProvider");

  let fiber = root.use_component(dup).unwrap();
  let err = fiber.await_active().await.unwrap_err();
  match err.kind() {
    CoreErrorKind::Access(ae) => assert_eq!(ae.kind, AccessErrorKind::AlreadyRegistered),
    other => panic!("expected AlreadyRegistered, got {other:?}"),
  }
  assert_eq!(fiber.state(), FiberState::Failed);

  // Flush to ensure the fiber does NOT spuriously self-restart in a loop.
  root.flush().await;
  assert_eq!(fiber.state(), FiberState::Failed);
  assert_eq!(runs.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn contenders_transfer_across_hot_reload_and_retry_when_replacement_disposes() {
  let root = Context::new();
  let _err_sub = root.components().on_error(|_| Ok(())).unwrap();
  let release_dep = Arc::new(Notify::new());
  let dep_entered_dispose = Arc::new(Notify::new());

  let primary = Component::new(|ctx| {
    ctx.provide_named("broker", Arc::new("v1"))?;
    Ok(EffectOutput::None)
  })
  .with_name("PrimaryBroker");

  let primary_fiber = root.use_component(primary).unwrap();
  primary_fiber.await_active().await.unwrap();

  // Contender fails while primary is active and is recorded on primary's ServiceImpl.
  let contender = Component::new(|ctx| {
    ctx.provide_named("broker", Arc::new("backup"))?;
    Ok(EffectOutput::None)
  })
  .with_name("BackupBroker");
  let contender_fiber = root.use_component(contender).unwrap();
  assert!(contender_fiber.await_active().await.is_err());
  assert_eq!(contender_fiber.state(), FiberState::Failed);

  // Slow dependent keeps primary in `Unloading` during hot reload.
  let release_for_dep = Arc::clone(&release_dep);
  let entered_for_dep = Arc::clone(&dep_entered_dispose);
  let block_first_dispose = Arc::new(AtomicBool::new(true));
  let dep = Component::new(move |_ctx| {
    if !block_first_dispose.swap(false, Ordering::SeqCst) {
      return Ok(EffectOutput::None);
    }
    let release = Arc::clone(&release_for_dep);
    let entered = Arc::clone(&entered_for_dep);
    Ok(EffectOutput::async_disposer(move || {
      Box::pin(async move {
        entered.notify_one();
        release.notified().await;
        Ok(())
      })
    }))
  })
  .with_inject(["broker"]);
  let dep_fiber = root.use_component(dep).unwrap();
  dep_fiber.await_active().await.unwrap();

  let dispose_primary = primary_fiber.dispose();
  tokio::pin!(dispose_primary);
  tokio::select! {
      res = &mut dispose_primary => panic!("primary should wait on slow dependent: {res:?}"),
      () = dep_entered_dispose.notified() => {}
  }
  assert_eq!(primary_fiber.state(), FiberState::Unloading);

  // Hot-reload replacement registers while primary is Unloading, inheriting contenders.
  let replacement = Component::new(|ctx| {
    ctx.provide_named("broker", Arc::new("v2"))?;
    Ok(EffectOutput::None)
  })
  .with_name("ReplacementBroker");
  let replacement_fiber = root.use_component(replacement).unwrap();
  replacement_fiber.await_active().await.unwrap();

  // Primary finishes unloading; replacement holds the key so contender stays Failed.
  release_dep.notify_one();
  dispose_primary.await.unwrap();
  root.flush().await;
  assert_eq!(contender_fiber.state(), FiberState::Failed);
  assert_eq!(*root.service_named::<&'static str>("broker").unwrap(), "v2");

  // Once replacement disposes, the transferred contender restarts and claims the key.
  replacement_fiber.dispose().await.unwrap();
  contender_fiber.await_active().await.unwrap();
  assert_eq!(contender_fiber.state(), FiberState::Active);
  assert_eq!(*root.service_named::<&'static str>("broker").unwrap(), "backup");
}

#[tokio::test]
async fn contender_paused_in_async_cleanup_retries_automatically_when_incumbent_disposes() {
  let root = Context::new();
  let _err_sub = root.components().on_error(|_| Ok(())).unwrap();
  let entered_cleanup = Arc::new(Notify::new());
  let release_cleanup = Arc::new(Notify::new());
  let attempts = Arc::new(AtomicUsize::new(0));

  let primary = Component::new(|ctx| {
    ctx.provide_named("async_race_svc", Arc::new("primary"))?;
    Ok(EffectOutput::None)
  })
  .with_name("PrimaryAsyncRace");
  let primary_fiber = root.use_component(primary).unwrap();
  primary_fiber.await_active().await.unwrap();

  let entered_cb = Arc::clone(&entered_cleanup);
  let release_cb = Arc::clone(&release_cleanup);
  let attempts_cb = Arc::clone(&attempts);
  let contender = Component::new(move |ctx| {
    let attempt = attempts_cb.fetch_add(1, Ordering::SeqCst) + 1;
    if attempt == 1 {
      let entered = Arc::clone(&entered_cb);
      let release = Arc::clone(&release_cb);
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
  .with_name("ContenderAsyncRace");

  let contender_fiber = root.use_component(contender).unwrap();

  // Wait until contender fails provide_named and pauses inside its async effect disposer while still Loading.
  entered_cleanup.notified().await;
  assert_eq!(contender_fiber.state(), FiberState::Loading);

  // Dispose incumbent while contender is still Loading inside async cleanup.
  primary_fiber.dispose().await.unwrap();
  assert_eq!(primary_fiber.state(), FiberState::Disposed);

  // Release contender cleanup -> deferred contender wakeup must automatically restart and claim the slot.
  release_cleanup.notify_one();
  contender_fiber.await_active().await.unwrap();
  assert_eq!(contender_fiber.state(), FiberState::Active);
  assert_eq!(attempts.load(Ordering::SeqCst), 2);
  assert_eq!(*root.service_named::<&'static str>("async_race_svc").unwrap(), "contender");
}

#[tokio::test]
async fn loading_contender_catching_already_registered_clears_retry_flag_without_spurious_restart() {
  let root = Context::new();
  let caught_err = Arc::new(Notify::new());
  let proceed_apply = Arc::new(Notify::new());
  let attempts = Arc::new(AtomicUsize::new(0));

  let primary = Component::new(|ctx| {
    ctx.provide_named("catch_race_svc", Arc::new("primary"))?;
    Ok(EffectOutput::None)
  })
  .with_name("PrimaryCatchRace");
  let primary_fiber = root.use_component(primary).unwrap();
  primary_fiber.await_active().await.unwrap();

  let caught_cb = Arc::clone(&caught_err);
  let proceed_cb = Arc::clone(&proceed_apply);
  let attempts_cb = Arc::clone(&attempts);
  let contender = Component::from_executor(Arc::new(move |ctx, _| {
    let caught = Arc::clone(&caught_cb);
    let proceed = Arc::clone(&proceed_cb);
    let attempts = Arc::clone(&attempts_cb);
    Box::pin(async move {
      attempts.fetch_add(1, Ordering::SeqCst);
      // Collide with incumbent, registering as contender, then swallow the error and return Ok.
      let res = ctx.provide_named("catch_race_svc", Arc::new("contender"));
      assert!(res.is_err());
      caught.notify_one();
      proceed.notified().await;
      Ok(EffectOutput::None)
    })
  }))
  .with_name("ContenderCatchRace");

  let contender_fiber = root.use_component(contender).unwrap();
  caught_err.notified().await;
  assert_eq!(contender_fiber.state(), FiberState::Loading);

  // Incumbent disposes while contender is still Loading, setting retry_on_failure_gen.
  primary_fiber.dispose().await.unwrap();

  // Contender returns Ok -> must clear retry flag and reach Active without any spurious restart.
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
  let entered_cleanup = Arc::new(Notify::new());
  let release_cleanup = Arc::new(Notify::new());
  let attempts = Arc::new(AtomicUsize::new(0));

  let primary = Component::new(|ctx| {
    ctx.provide_named("dispose_race_svc", Arc::new("primary"))?;
    Ok(EffectOutput::None)
  })
  .with_name("PrimaryDisposeRace");
  let primary_fiber = root.use_component(primary).unwrap();
  primary_fiber.await_active().await.unwrap();

  let entered_cb = Arc::clone(&entered_cleanup);
  let release_cb = Arc::clone(&release_cleanup);
  let attempts_cb = Arc::clone(&attempts);
  let contender = Component::new(move |ctx| {
    attempts_cb.fetch_add(1, Ordering::SeqCst);
    let entered = Arc::clone(&entered_cb);
    let release = Arc::clone(&release_cb);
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
  .with_name("ContenderDisposeRace");

  let contender_fiber = root.use_component(contender).unwrap();
  entered_cleanup.notified().await;
  assert_eq!(contender_fiber.state(), FiberState::Loading);

  // Incumbent disposes, flagging contender for deferred retry.
  primary_fiber.dispose().await.unwrap();

  // Dispose contender before its async cleanup finishes.
  let dispose_fut = contender_fiber.dispose();
  tokio::pin!(dispose_fut);
  assert!(futures_util::poll!(&mut dispose_fut).is_pending(), "dispose must wait for in-flight cleanup");
  release_cleanup.notify_one();
  dispose_fut.await.unwrap();
  root.flush().await;

  assert_eq!(contender_fiber.state(), FiberState::Disposed);
  assert_eq!(attempts.load(Ordering::SeqCst), 1);
}
