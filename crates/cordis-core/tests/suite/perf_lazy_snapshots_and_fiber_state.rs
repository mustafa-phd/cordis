use cordis_core::{AsyncMode, Component, Context, CoreError, CoreErrorKind, EffectOutput, EventKey, EventOptions, FiberErrorCode, FiberOptions, FiberState, Inject, SyncMode};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;

struct BatchSyncEvent;
impl EventKey for BatchSyncEvent {
  const NAME: &'static str = "perf/batch-sync";
  type Mode = SyncMode;
  type Payload = u64;
  type Output = ();
}

struct BatchAsyncEvent;
impl EventKey for BatchAsyncEvent {
  const NAME: &'static str = "perf/batch-async";
  type Mode = AsyncMode;
  type Payload = u64;
  type Output = ();
}

#[test]
fn lazy_event_snapshots_1000_listeners_counts_prepend_and_once() {
  let root = Context::new();
  let fired = Arc::new(AtomicUsize::new(0));
  let mut disposables = Vec::with_capacity(1_000);

  // Batch insert 1,000 listeners on a single EventKey without any emit.
  for i in 0..1_000usize {
    let f = Arc::clone(&fired);
    let d = root
      .on::<BatchSyncEvent, _>(
        move |_| {
          f.fetch_add(1, Ordering::Relaxed);
          Ok(())
        },
        EventOptions::default(),
      )
      .unwrap();
    disposables.push(d);
    if i == 0 || i == 499 || i == 999 {
      assert_eq!(root.listener_count_of::<BatchSyncEvent>(), i + 1);
      assert_eq!(root.events().listener_count(BatchSyncEvent::NAME), i + 1);
      assert!(root.has_hooks_of::<BatchSyncEvent>());
      assert!(root.events().has_hooks(BatchSyncEvent::NAME));
    }
  }

  // First emit lazily builds snapshot and fires all 1,000 listeners.
  root.emit::<BatchSyncEvent>(&1).unwrap();
  assert_eq!(fired.load(Ordering::Relaxed), 1_000);

  // Second emit reuses published snapshot.
  root.emit::<BatchSyncEvent>(&2).unwrap();
  assert_eq!(fired.load(Ordering::Relaxed), 2_000);

  // Batch remove 500 listeners and verify atomic counts before any emit.
  for d in disposables.drain(..500) {
    d.dispose_sync().unwrap();
  }
  assert_eq!(root.listener_count_of::<BatchSyncEvent>(), 500);
  assert_eq!(root.events().listener_count(BatchSyncEvent::NAME), 500);

  // Emit rebuilds lazily with 500 remaining listeners.
  root.emit::<BatchSyncEvent>(&3).unwrap();
  assert_eq!(fired.load(Ordering::Relaxed), 2_500);

  // Remove remaining 500 listeners; bucket empties cleanly.
  for d in disposables {
    d.dispose_sync().unwrap();
  }
  assert_eq!(root.listener_count_of::<BatchSyncEvent>(), 0);
  assert_eq!(root.events().listener_count(BatchSyncEvent::NAME), 0);
  assert!(!root.has_hooks_of::<BatchSyncEvent>());
  assert!(!root.events().has_hooks(BatchSyncEvent::NAME));

  // Verify prepend ordering and once self-removal across lazy invalidations.
  let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));
  let o1 = Arc::clone(&order);
  let d1 = root
    .on::<BatchSyncEvent, _>(
      move |_| {
        o1.lock().unwrap().push("append-1");
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let o2 = Arc::clone(&order);
  let _d_once = root
    .once::<BatchSyncEvent, _>(
      move |_| {
        o2.lock().unwrap().push("once-prepend");
        Ok(())
      },
      EventOptions::prepend(),
    )
    .unwrap();
  let o3 = Arc::clone(&order);
  let d3 = root
    .on::<BatchSyncEvent, _>(
      move |_| {
        o3.lock().unwrap().push("prepend-2");
        Ok(())
      },
      EventOptions::prepend(),
    )
    .unwrap();

  assert_eq!(root.listener_count_of::<BatchSyncEvent>(), 3);
  assert_eq!(root.events().listener_count(BatchSyncEvent::NAME), 3);

  root.emit::<BatchSyncEvent>(&10).unwrap();
  assert_eq!(*order.lock().unwrap(), vec!["prepend-2", "once-prepend", "append-1"]);
  // `once` self-removal immediately decrements atomic count.
  assert_eq!(root.listener_count_of::<BatchSyncEvent>(), 2);
  assert_eq!(root.events().listener_count(BatchSyncEvent::NAME), 2);

  order.lock().unwrap().clear();
  root.emit::<BatchSyncEvent>(&11).unwrap();
  assert_eq!(*order.lock().unwrap(), vec!["prepend-2", "append-1"]);

  d1.dispose_sync().unwrap();
  d3.dispose_sync().unwrap();
  assert_eq!(root.listener_count_of::<BatchSyncEvent>(), 0);
}

#[tokio::test]
async fn lazy_event_snapshots_once_async_self_removal() {
  let root = Context::new();
  let hits = Arc::new(AtomicUsize::new(0));

  let h1 = Arc::clone(&hits);
  let _once_disp = root
    .events()
    .once_async::<BatchAsyncEvent, _, _>(
      move |_| {
        let h1 = Arc::clone(&h1);
        async move {
          h1.fetch_add(1, Ordering::SeqCst);
          Ok(())
        }
      },
      EventOptions::default(),
    )
    .unwrap();
  let h2 = Arc::clone(&hits);
  let persist_disp = root
    .events()
    .on_async::<BatchAsyncEvent, _, _>(
      move |_| {
        let h2 = Arc::clone(&h2);
        async move {
          h2.fetch_add(10, Ordering::SeqCst);
          Ok(())
        }
      },
      EventOptions::default(),
    )
    .unwrap();

  assert_eq!(root.listener_count_of::<BatchAsyncEvent>(), 2);
  root.events().emit_async::<BatchAsyncEvent>(Arc::new(1)).await.unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 11);
  assert_eq!(root.listener_count_of::<BatchAsyncEvent>(), 1);

  root.events().emit_async::<BatchAsyncEvent>(Arc::new(2)).await.unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 21);

  persist_disp.dispose_sync().unwrap();
  assert_eq!(root.listener_count_of::<BatchAsyncEvent>(), 0);
}

#[cfg(feature = "raw-events")]
#[test]
fn lazy_event_snapshots_raw_events_emit_after_mutation() {
  struct RawMutationEvent;
  impl EventKey for RawMutationEvent {
    const NAME: &'static str = "perf/raw-mutation";
    type Mode = SyncMode;
    type Payload = u64;
    type Output = ();
  }

  let root = Context::new();
  root.events().register_codec::<RawMutationEvent>();

  let log = Arc::new(Mutex::new(Vec::<String>::new()));
  let l1 = Arc::clone(&log);
  let d_raw1 = root
    .events()
    .on_raw(
      RawMutationEvent::NAME,
      move |bytes| {
        let v: u64 = cordis_core::decode_postcard(&bytes).unwrap();
        l1.lock().unwrap().push(format!("raw1:{v}"));
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  assert_eq!(root.events().listener_count(RawMutationEvent::NAME), 1);
  let payload: Arc<[u8]> = cordis_core::encode_postcard(&7u64).unwrap().into();

  // First raw emit builds snapshot lazily via snapshot_by_name.
  root.events().emit_raw(RawMutationEvent::NAME, Arc::clone(&payload)).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["raw1:7"]);

  // Mutate bucket by adding a typed listener and a prepended raw listener.
  let l2 = Arc::clone(&log);
  let d_typed = root
    .on::<RawMutationEvent, _>(
      move |v| {
        l2.lock().unwrap().push(format!("typed:{v}"));
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let l3 = Arc::clone(&log);
  let d_raw2 = root
    .events()
    .on_raw(
      RawMutationEvent::NAME,
      move |bytes| {
        let v: u64 = cordis_core::decode_postcard(&bytes).unwrap();
        l3.lock().unwrap().push(format!("raw2:{v}"));
        Ok(())
      },
      EventOptions::prepend(),
    )
    .unwrap();

  assert_eq!(root.events().listener_count(RawMutationEvent::NAME), 3);
  assert_eq!(root.listener_count_of::<RawMutationEvent>(), 3);

  log.lock().unwrap().clear();
  root.events().emit_raw(RawMutationEvent::NAME, Arc::clone(&payload)).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["raw2:7", "raw1:7", "typed:7"]);

  // Remove first raw listener and emit typed event to verify mixed fallback rebuild.
  d_raw1.dispose_sync().unwrap();
  assert_eq!(root.events().listener_count(RawMutationEvent::NAME), 2);
  log.lock().unwrap().clear();
  root.emit::<RawMutationEvent>(&9).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["raw2:9", "typed:9"]);

  d_typed.dispose_sync().unwrap();
  d_raw2.dispose_sync().unwrap();
  assert_eq!(root.events().listener_count(RawMutationEvent::NAME), 0);
}

#[tokio::test]
async fn lazy_fiber_events_and_abort_signal_behave_correctly_on_demand() {
  let root = Context::new();

  // 1. Lightweight fiber that never calls events() or signal() works across mount, update, and dispose.
  let apply_runs = Arc::new(AtomicUsize::new(0));
  let ar = Arc::clone(&apply_runs);
  let light = root
    .use_component_with(
      Component::with_config::<u32, _>(move |_ctx, cfg| {
        ar.fetch_add(*cfg as usize, Ordering::SeqCst);
        Ok(EffectOutput::None)
      }),
      Arc::new(1u32),
      FiberOptions::default(),
    )
    .unwrap();
  light.await_active().await.unwrap();
  assert_eq!(apply_runs.load(Ordering::SeqCst), 1);

  light.update(Arc::new(5u32)).await.unwrap();
  assert_eq!(apply_runs.load(Ordering::SeqCst), 6);
  light.dispose().await.unwrap();
  assert_eq!(light.state(), FiberState::Disposed);
  assert!(light.signal().is_aborted(), "signal() after disposal must be already aborted");

  // 2. Fiber that lazily calls signal() and on_update() gets abort notifications and update hooks.
  let aborted_count = Arc::new(AtomicUsize::new(0));
  let ac = Arc::clone(&aborted_count);
  let hook_seen = Arc::new(AtomicUsize::new(0));
  let hs = Arc::clone(&hook_seen);
  let hook_disp_slot = Arc::new(Mutex::new(None));
  let hds = Arc::clone(&hook_disp_slot);

  let rich = root
    .use_component_with(
      Component::with_config::<u32, _>(move |ctx, _cfg| {
        let sig = ctx.fiber().signal();
        assert!(!sig.is_aborted(), "signal() during apply must not be aborted");
        let ac = Arc::clone(&ac);
        sig.on_abort(move || {
          ac.fetch_add(1, Ordering::SeqCst);
        });
        let hs = Arc::clone(&hs);
        let d = ctx.fiber().on_update(move |cfg, _next| {
          let hs = Arc::clone(&hs);
          Box::pin(async move {
            hs.fetch_add(*cfg.downcast_ref::<u32>().unwrap() as usize, Ordering::SeqCst);
            Ok(())
          })
        })?;
        *hds.lock().unwrap() = Some(d);
        Ok(EffectOutput::None)
      })
      .with_name("RichLazyFiber"),
      Arc::new(10u32),
      FiberOptions::default(),
    )
    .unwrap();
  rich.await_active().await.unwrap();

  let active_sig = rich.signal();
  assert!(!active_sig.is_aborted());

  // Update is handled in-place by lazy on_update hook without aborting signal.
  rich.update(Arc::new(20u32)).await.unwrap();
  assert_eq!(hook_seen.load(Ordering::SeqCst), 20);
  assert!(!active_sig.is_aborted());
  assert_eq!(aborted_count.load(Ordering::SeqCst), 0);

  // Dispose the update hook; next update falls back to restart and aborts the previous signal.
  hook_disp_slot.lock().unwrap().take().unwrap().dispose_sync().unwrap();
  rich.update(Arc::new(30u32)).await.unwrap();
  assert!(active_sig.is_aborted(), "previous generation signal must abort on restart");
  assert_eq!(aborted_count.load(Ordering::SeqCst), 1);

  let next_sig = rich.signal();
  assert!(!next_sig.is_aborted());
  rich.dispose().await.unwrap();
  assert!(next_sig.is_aborted(), "active signal must abort on dispose");
  assert_eq!(aborted_count.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn sync_disposers_bypass_timeout_while_async_disposers_and_tasks_enforce_it() {
  let root = Context::new();
  let reported = Arc::new(Mutex::new(Vec::<CoreError>::new()));
  let rep_cb = Arc::clone(&reported);
  let _err_sub = root
    .components()
    .on_error(move |report| {
      rep_cb.lock().unwrap().push(report.error.clone());
      Ok(())
    })
    .unwrap();

  // 1. Sync disposers run directly in LIFO order and report errors without timing out.
  let sync_order = Arc::new(Mutex::new(Vec::<usize>::new()));
  let so = Arc::clone(&sync_order);
  let sync_fiber = root
    .use_component_with(
      Component::new(move |ctx| {
        for i in 1..=3usize {
          let so = Arc::clone(&so);
          ctx.effect(
            move || {
              Ok(EffectOutput::sync(move || {
                so.lock().unwrap().push(i);
                if i == 2 {
                  return Err(CoreError::custom("sync-disposer-err"));
                }
                Ok(())
              }))
            },
            Some("sync-step"),
          )?;
        }
        Ok(EffectOutput::None)
      })
      .with_name("SyncOnlyFiber"),
      Arc::new(()),
      FiberOptions { apply_timeout: None, dispose_timeout: Some(Duration::from_millis(10)) },
    )
    .unwrap();
  sync_fiber.await_active().await.unwrap();
  sync_fiber.dispose().await.unwrap();
  assert_eq!(*sync_order.lock().unwrap(), vec![3, 2, 1]);
  assert!(reported.lock().unwrap().iter().any(|e| e.to_string().contains("sync-disposer-err")));
  assert!(!reported.lock().unwrap().iter().any(|e| matches!(e.kind(), CoreErrorKind::Fiber(fe) if fe.code == FiberErrorCode::Timeout)), "sync-only disposal must not emit timeout errors");

  // 2. Async disposer still enforces dispose_timeout.
  reported.lock().unwrap().clear();
  let async_fiber = root
    .use_component_with(
      Component::new(|_| {
        Ok(EffectOutput::async_disposer(|| {
          Box::pin(async {
            std::future::pending::<()>().await;
            Ok(())
          })
        }))
      })
      .with_name("HungAsyncDisposer"),
      Arc::new(()),
      FiberOptions { apply_timeout: None, dispose_timeout: Some(Duration::from_millis(25)) },
    )
    .unwrap();
  async_fiber.await_active().await.unwrap();
  async_fiber.dispose().await.unwrap();
  assert_eq!(async_fiber.state(), FiberState::Disposed);
  assert!(reported.lock().unwrap().iter().any(|e| matches!(e.kind(), CoreErrorKind::Fiber(fe) if fe.code == FiberErrorCode::Timeout)), "hung async disposer must enforce dispose_timeout");

  // 3. Active Fiber::task still enforces dispose_timeout.
  reported.lock().unwrap().clear();
  let task_fiber = root
    .use_component_with(
      Component::new(|ctx| {
        let fut = ctx.fiber().task(std::future::pending::<()>())?;
        tokio::spawn(fut);
        Ok(EffectOutput::None)
      })
      .with_name("HungTaskFiber"),
      Arc::new(()),
      FiberOptions { apply_timeout: None, dispose_timeout: Some(Duration::from_millis(25)) },
    )
    .unwrap();
  task_fiber.await_active().await.unwrap();
  task_fiber.dispose().await.unwrap();
  assert_eq!(task_fiber.state(), FiberState::Disposed);
  assert!(reported.lock().unwrap().iter().any(|e| matches!(e.kind(), CoreErrorKind::Fiber(fe) if fe.code == FiberErrorCode::Timeout)), "active Fiber::task must enforce dispose_timeout");

  // 4. Detached sync disposer during async apply runs synchronously without timeout.
  reported.lock().unwrap().clear();
  let entered = Arc::new(Notify::new());
  let release = Arc::new(Notify::new());
  let detached_ran = Arc::new(AtomicBool::new(false));
  let en = Arc::clone(&entered);
  let rel = Arc::clone(&release);
  let dr = Arc::clone(&detached_ran);
  let detached_fiber = root
    .use_component_with(
      Component::with_config_async::<(), _>(move |_ctx, _| {
        let en = Arc::clone(&en);
        let rel = Arc::clone(&rel);
        let dr = Arc::clone(&dr);
        Box::pin(async move {
          en.notify_one();
          rel.notified().await;
          Ok(EffectOutput::sync(move || {
            dr.store(true, Ordering::SeqCst);
            Ok(())
          }))
        })
      })
      .with_name("DetachedSyncDisposer"),
      Arc::new(()),
      FiberOptions { apply_timeout: None, dispose_timeout: Some(Duration::from_millis(25)) },
    )
    .unwrap();
  entered.notified().await;
  let disp_fut = detached_fiber.dispose();
  tokio::pin!(disp_fut);
  tokio::select! {
    _ = &mut disp_fut => panic!("dispose should wait for apply"),
    _ = tokio::task::yield_now() => {}
  }
  release.notify_one();
  disp_fut.await.unwrap();
  assert!(detached_ran.load(Ordering::SeqCst), "detached sync disposer must run");
  assert!(reported.lock().unwrap().is_empty(), "unexpected errors: {:?}", reported.lock().unwrap());
}

#[tokio::test]
async fn replace_component_from_non_empty_inject_to_empty_inject_clears_deps_cleanly() {
  let root = Context::new();

  // Case 1: Pending fiber waiting on `dep_a` is replaced by a component with empty Inject.
  let v1 = Component::new(|_| Ok(EffectOutput::None)).with_name("NeedsDep").with_inject(["dep_a"]);
  let v2 = Component::new(|_| Ok(EffectOutput::None)).with_name("NoDeps").with_inject(Inject::empty());

  let fiber = root.use_component(v1.clone()).unwrap();
  let snap = fiber.settle().await;
  assert_eq!(snap.state(), FiberState::Pending);

  let replaced = root.components().replace(&v1, v2.clone());
  assert_eq!(replaced.len(), 1);
  fiber.await_active().await.unwrap();
  assert_eq!(fiber.state(), FiberState::Active);

  // Providing and removing `dep_a` must not disturb the replaced fiber (no stranded watchers).
  let gen_before = fiber.generation();
  let dep_disp = root.provide_named("dep_a", Arc::new(1u32)).unwrap();
  root.flush().await;
  dep_disp.dispose().await.unwrap();
  root.flush().await;
  assert_eq!(fiber.state(), FiberState::Active);
  assert_eq!(fiber.generation(), gen_before);
  fiber.dispose().await.unwrap();

  // Case 2: Active fiber with satisfied `dep_b` is replaced by a component with empty Inject,
  // then `dep_b` is disposed; replaced fiber must remain Active.
  let dep_b = root.provide_named("dep_b", Arc::new(2u32)).unwrap();
  let v3 = Component::new(|_| Ok(EffectOutput::None)).with_name("ActiveWithDep").with_inject(["dep_b"]);
  let v4 = Component::new(|_| Ok(EffectOutput::None)).with_name("ActiveNoDeps");

  let fiber2 = root.use_component(v3.clone()).unwrap();
  fiber2.await_active().await.unwrap();
  root.components().replace(&v3, v4);
  fiber2.await_active().await.unwrap();

  let gen2 = fiber2.generation();
  dep_b.dispose().await.unwrap();
  root.flush().await;
  assert_eq!(fiber2.state(), FiberState::Active);
  assert_eq!(fiber2.generation(), gen2);
  fiber2.dispose().await.unwrap();
}
