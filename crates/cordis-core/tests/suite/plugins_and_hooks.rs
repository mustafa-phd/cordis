use crate::common::postcard_roundtrip;
use cordis_core::{Component, Context, CoreError, EffectOutput, FiberOptions, FiberSnapshot, FiberState, RealmId};
use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context as TaskContext, Poll, Wake, Waker};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

fn record_errors(root: &Context) -> Arc<Mutex<Vec<String>>> {
  let errors = Arc::new(Mutex::new(Vec::new()));
  let errors_cb = Arc::clone(&errors);
  root
    .components()
    .on_error(move |report| {
      errors_cb.lock().unwrap().push(report.error.to_string());
      Ok(())
    })
    .unwrap();
  errors
}

#[tokio::test(start_paused = true)]
async fn fiber_update_propagates_apply_timeout_and_concurrent_disposal() {
  // 1. Apply timeout during Fiber::update
  {
    let root = Context::new();
    let _err_sub = root.components().on_error(|_| Ok(())).unwrap();
    let comp = Component::with_config_async::<bool, _>(|_ctx, hang| {
      Box::pin(async move {
        if *hang {
          std::future::pending::<()>().await;
        }
        Ok(EffectOutput::None)
      })
    })
    .with_name("TimeoutOnUpdate");

    let fiber = root.use_component_with(comp, Arc::new(false), FiberOptions { apply_timeout: Some(Duration::from_millis(40)), dispose_timeout: None }).unwrap();
    fiber.await_active().await.unwrap();

    let err = fiber.update(Arc::new(true)).await.unwrap_err();
    assert!(matches!(err, CoreError::Timeout { .. }), "got: {err:?}");
    assert_eq!(fiber.state(), FiberState::Failed);
  }

  // 2. Concurrent disposal during Fiber::update
  {
    let root = Context::new();
    let entered_apply = Arc::new(Notify::new());
    let release_apply = Arc::new(Notify::new());
    let entered_cb = Arc::clone(&entered_apply);
    let release_cb = Arc::clone(&release_apply);

    let comp = Component::with_config_async::<u32, _>(move |_ctx, ver| {
      let entered = Arc::clone(&entered_cb);
      let release = Arc::clone(&release_cb);
      Box::pin(async move {
        if *ver == 2 {
          entered.notify_one();
          release.notified().await;
        }
        Ok(EffectOutput::None)
      })
    })
    .with_name("DisposeDuringUpdate");

    let fiber = root.use_component_with(comp, Arc::new(1u32), FiberOptions::default()).unwrap();
    fiber.await_active().await.unwrap();

    let update_fut = fiber.update(Arc::new(2u32));
    tokio::pin!(update_fut);

    tokio::select! {
      res = &mut update_fut => panic!("update finished before apply was released: {res:?}"),
      () = entered_apply.notified() => {}
    }

    let dispose_fut = fiber.dispose();
    tokio::pin!(dispose_fut);
    assert!(futures_util::poll!(&mut dispose_fut).is_pending(), "dispose must wait for in-flight update apply");
    release_apply.notify_one();

    let err = update_fut.await.unwrap_err();
    dispose_fut.await.unwrap();
    assert_eq!(err, CoreError::Disposed);
    assert_eq!(fiber.state(), FiberState::Disposed);
  }
}

// ============================================================================
// Effect trees, abort signals, config updates, component replace, and serde
// ============================================================================

#[tokio::test]
async fn effect_trees_leak_and_reverse_disposal_order() {
  let root = Context::new();
  let order = Arc::new(Mutex::new(Vec::new()));
  let leaked_handle: Arc<Mutex<Option<cordis_core::Disposable>>> = Arc::new(Mutex::new(None));
  let (o1, o2, o3, lh) = (Arc::clone(&order), Arc::clone(&order), Arc::clone(&order), Arc::clone(&leaked_handle));

  let fiber = root
    .use_component(Component::new(move |ctx| {
      let push_effect = |o: Arc<Mutex<Vec<&'static str>>>, tag: &'static str, name: &'static str| {
        ctx.effect(
          move || {
            Ok(EffectOutput::sync(move || {
              o.lock().unwrap().push(tag);
              Ok(())
            }))
          },
          Some(name),
        )
      };
      let a = push_effect(Arc::clone(&o1), "a", "effect-a")?;
      let b = push_effect(Arc::clone(&o2), "b", "effect-b")?;
      let leaked = push_effect(Arc::clone(&o3), "leaked", "effect-leaked")?;
      ctx.fiber().leak(&leaked);
      *lh.lock().unwrap() = Some(leaked);
      Ok(EffectOutput::children(vec![a, b]))
    }))
    .unwrap();

  fiber.await_active().await.unwrap();
  fiber.dispose().await.unwrap();
  assert_eq!(*order.lock().unwrap(), vec!["b", "a"]);

  let leaked = leaked_handle.lock().unwrap().take().unwrap();
  leaked.dispose().await.unwrap();
  assert_eq!(*order.lock().unwrap(), vec!["b", "a", "leaked"]);
}

#[tokio::test]
async fn fiber_tasks_and_abort_signal_semantics() {
  let root = Context::new();
  let gate = Arc::new(Notify::new());
  let timeline = Arc::new(Mutex::new(Vec::new()));
  let t_disp = Arc::clone(&timeline);

  let fiber = root
    .use_component(Component::new(move |ctx| {
      let td = Arc::clone(&t_disp);
      ctx.effect(
        move || {
          Ok(EffectOutput::sync(move || {
            td.lock().unwrap().push("disposed");
            Ok(())
          }))
        },
        Some("cleanup"),
      )?;
      Ok(EffectOutput::None)
    }))
    .unwrap();
  fiber.await_active().await.unwrap();

  let signal = fiber.signal();
  assert!(!signal.is_aborted());
  let t_abort = Arc::clone(&timeline);
  let fiber_for_abort = fiber.clone();
  signal.on_abort(move || {
    t_abort.lock().unwrap().push("aborted");
    assert_eq!(fiber_for_abort.task(async {}).err().unwrap(), CoreError::NotRunning);
  });

  let g_task = Arc::clone(&gate);
  let t_task = Arc::clone(&timeline);
  let task_fut = fiber
    .task(async move {
      g_task.notified().await;
      t_task.lock().unwrap().push("task-done");
      42
    })
    .unwrap();

  let dispose_fut = fiber.dispose();
  tokio::pin!(dispose_fut);
  tokio::pin!(task_fut);

  tokio::select! {
    _ = &mut dispose_fut => panic!("dispose should wait for active task"),
    _ = root.tick() => {}
  }
  assert!(signal.is_aborted());
  assert_eq!(*timeline.lock().unwrap(), vec!["aborted"]);

  gate.notify_one();
  let (task_val, dispose_res) = tokio::join!(task_fut, dispose_fut);
  assert_eq!(task_val, 42);
  dispose_res.unwrap();
  assert_eq!(*timeline.lock().unwrap(), vec!["aborted", "task-done", "disposed"]);
}

#[tokio::test]
async fn config_in_place_update_and_restart() {
  let root = Context::new();
  let applied = Arc::new(Mutex::new(Vec::new()));
  let runs = Arc::new(AtomicUsize::new(0));

  let comp = Component::with_config::<i32, _>({
    let applied = Arc::clone(&applied);
    let runs = Arc::clone(&runs);
    move |ctx, cfg| {
      runs.fetch_add(1, Ordering::SeqCst);
      applied.lock().unwrap().push(*cfg);
      let applied_upd = Arc::clone(&applied);
      ctx.fiber().on_update(move |new_cfg, next| {
        let applied_upd = Arc::clone(&applied_upd);
        Box::pin(async move {
          let val = *new_cfg.downcast_ref::<i32>().unwrap();
          if val == 99 {
            return next().await;
          }
          applied_upd.lock().unwrap().push(val);
          Ok(())
        })
      })?;
      Ok(EffectOutput::None)
    }
  });

  let fiber = root.use_component_with(comp, Arc::new(1i32), FiberOptions::default()).unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(*applied.lock().unwrap(), vec![1]);
  assert_eq!(runs.load(Ordering::SeqCst), 1);

  fiber.update(Arc::new(20i32)).await.unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(runs.load(Ordering::SeqCst), 1);
  assert_eq!(*applied.lock().unwrap(), vec![1, 20]);

  fiber.update(Arc::new(99i32)).await.unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(runs.load(Ordering::SeqCst), 2);
  assert_eq!(*applied.lock().unwrap(), vec![1, 20, 99]);
}

#[tokio::test]
async fn component_registry_replace_and_namespaces() {
  let root = Context::new();
  let log = Arc::new(Mutex::new(Vec::new()));

  let log_old = Arc::clone(&log);
  let old = Component::with_config::<i32, _>(move |_ctx, cfg| {
    log_old.lock().unwrap().push(format!("old:{}", *cfg));
    let l = Arc::clone(&log_old);
    Ok(EffectOutput::sync(move || {
      l.lock().unwrap().push("old:dispose".to_owned());
      Ok(())
    }))
  });

  let log_new = Arc::clone(&log);
  let next = Component::with_config::<i32, _>(move |_ctx, cfg| {
    log_new.lock().unwrap().push(format!("new:{}", *cfg));
    Ok(EffectOutput::None)
  });

  let fiber = root.use_component_with(old.clone(), Arc::new(7i32), FiberOptions::default()).unwrap();
  let orig_id = fiber.id();
  fiber.await_active().await.unwrap();

  let replaced = root.components().replace(&old, next.clone());
  assert_eq!(replaced.len(), 1);
  assert_eq!(replaced[0].id(), orig_id);
  fiber.await_active().await.unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["old:7", "old:dispose", "new:7"]);

  let fiber2 = root.use_component_with(old, Arc::new(8i32), FiberOptions::default()).unwrap();
  fiber2.await_active().await.unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["old:7", "old:dispose", "new:7", "new:8"]);

  root
    .use_component(Component::new(|ctx| {
      ctx.provide_named("std:counter", Arc::new(42i32))?;
      Ok(EffectOutput::None)
    }))
    .unwrap()
    .await_active()
    .await
    .unwrap();
  assert_eq!(*root.service_named::<i32>("std:counter").unwrap().inner(), Arc::new(42i32));

  root
    .use_component(Component::new(|ctx| {
      assert!(matches!(ctx.service_named::<i32>("std:counter").unwrap_err(), CoreError::NotInjected(_)));
      Ok(EffectOutput::None)
    }))
    .unwrap()
    .await_active()
    .await
    .unwrap();
}

#[test]
fn postcard_binary_serde_round_trip_for_core_metadata_types() {
  postcard_roundtrip(&FiberSnapshot::Pending { missing: vec!["database".to_owned(), "logger".to_owned()] });
  postcard_roundtrip(&RealmId::new());
  postcard_roundtrip(&CoreError::aborted());
}

// ============================================================================
// Minimal std::task waker-driven native executor (NO Tokio runtime)
// ============================================================================

struct ThreadWaker {
  notified: Mutex<bool>,
  cvar: Condvar,
}

impl ThreadWaker {
  fn new() -> Arc<Self> {
    Arc::new(Self { notified: Mutex::new(false), cvar: Condvar::new() })
  }

  fn wait_timeout(&self, timeout: Duration) -> bool {
    let mut guard = self.notified.lock().unwrap();
    let deadline = Instant::now() + timeout;
    while !*guard {
      let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
        return false;
      };
      let (g, res) = self.cvar.wait_timeout(guard, rem).unwrap();
      guard = g;
      if res.timed_out() && !*guard {
        return false;
      }
    }
    *guard = false;
    true
  }
}

impl Wake for ThreadWaker {
  fn wake(self: Arc<Self>) {
    self.wake_by_ref();
  }
  fn wake_by_ref(self: &Arc<Self>) {
    *self.notified.lock().unwrap() = true;
    self.cvar.notify_one();
  }
}

fn block_on_non_tokio<F: Future>(fut: F, timeout: Duration) -> F::Output {
  assert!(tokio::runtime::Handle::try_current().is_err(), "must run outside any Tokio runtime");
  let waker_state = ThreadWaker::new();
  let waker = Waker::from(Arc::clone(&waker_state));
  let mut cx = TaskContext::from_waker(&waker);
  let mut fut = pin!(fut);
  let deadline = Instant::now() + timeout;
  loop {
    match fut.as_mut().poll(&mut cx) {
      Poll::Ready(out) => return out,
      Poll::Pending => {
        let rem = deadline.checked_duration_since(Instant::now()).expect("non-Tokio future hung past deadline");
        assert!(waker_state.wait_timeout(rem), "non-Tokio future received no wakeup before deadline");
      }
    }
  }
}

struct ExternalGate {
  ready: AtomicBool,
  waker: Mutex<Option<Waker>>,
  polled: Mutex<bool>,
  polled_cvar: Condvar,
}

impl ExternalGate {
  fn new() -> Arc<Self> {
    Arc::new(Self { ready: AtomicBool::new(false), waker: Mutex::new(None), polled: Mutex::new(false), polled_cvar: Condvar::new() })
  }

  fn wait_until_polled(&self) {
    let mut g = self.polled.lock().unwrap();
    while !*g {
      g = self.polled_cvar.wait(g).unwrap();
    }
  }

  fn trigger(&self) {
    self.ready.store(true, Ordering::Release);
    if let Some(w) = self.waker.lock().unwrap().take() {
      w.wake();
    }
  }

  async fn wait(&self) {
    futures_util::future::poll_fn(|cx| {
      if self.ready.load(Ordering::Acquire) {
        return Poll::Ready(());
      }
      *self.waker.lock().unwrap() = Some(cx.waker().clone());
      {
        let mut p = self.polled.lock().unwrap();
        if !*p {
          *p = true;
          self.polled_cvar.notify_all();
        }
      }
      if self.ready.load(Ordering::Acquire) { Poll::Ready(()) } else { Poll::Pending }
    })
    .await;
  }
}

#[test]
fn non_tokio_flush_completes_for_mounted_fibers_and_spawned_tasks() {
  let root = Context::new();
  let applied = Arc::new(AtomicUsize::new(0));
  let spawned_done = Arc::new(AtomicBool::new(false));
  let gate = ExternalGate::new();

  let applied_cb = Arc::clone(&applied);
  let gate_cb = Arc::clone(&gate);
  let comp = Component::with_config_async::<u32, _>(move |_ctx, cfg| {
    let (applied, gate) = (Arc::clone(&applied_cb), Arc::clone(&gate_cb));
    Box::pin(async move {
      gate.wait().await;
      applied.store(*cfg as usize, Ordering::SeqCst);
      Ok(EffectOutput::None)
    })
  })
  .with_name("non-tokio-comp");

  let fiber = root.use_component_with(comp, Arc::new(42u32), FiberOptions::default()).unwrap();

  let bg_gate = ExternalGate::new();
  let bg_gate_wait = Arc::clone(&bg_gate);
  let spawned_done_cb = Arc::clone(&spawned_done);
  root.spawn(Box::pin(async move {
    bg_gate_wait.wait().await;
    spawned_done_cb.store(true, Ordering::SeqCst);
  }));

  let (gate_t, bg_gate_t) = (Arc::clone(&gate), Arc::clone(&bg_gate));
  let handle = std::thread::spawn(move || {
    gate_t.wait_until_polled();
    gate_t.trigger();
    bg_gate_t.wait_until_polled();
    bg_gate_t.trigger();
  });

  block_on_non_tokio(root.flush(), Duration::from_secs(3));
  handle.join().unwrap();

  assert_eq!(fiber.state(), FiberState::Active);
  assert_eq!(applied.load(Ordering::SeqCst), 42);
  assert!(spawned_done.load(Ordering::SeqCst));
}

#[test]
fn non_tokio_fiber_and_plugin_update_and_dispose_complete_promptly() {
  let root = Context::new();
  let seen = Arc::new(Mutex::new(Vec::<u32>::new()));
  let seen_cb = Arc::clone(&seen);
  let disposed = Arc::new(AtomicUsize::new(0));
  let disposed_cb = Arc::clone(&disposed);

  let comp = Component::with_config::<u32, _>(move |_ctx, cfg| {
    seen_cb.lock().unwrap().push(*cfg);
    let disposed = Arc::clone(&disposed_cb);
    Ok(EffectOutput::async_disposer(move || {
      let gate = ExternalGate::new();
      let gate_t = Arc::clone(&gate);
      std::thread::spawn(move || {
        gate_t.wait_until_polled();
        gate_t.trigger();
      });
      Box::pin(async move {
        gate.wait().await;
        disposed.fetch_add(1, Ordering::SeqCst);
        Ok(())
      })
    }))
  })
  .with_name("non-tokio-updatable");

  let fiber = root.use_component_with(comp, Arc::new(1u32), FiberOptions::default()).unwrap();
  block_on_non_tokio(fiber.await_active(), Duration::from_secs(3)).unwrap();
  assert_eq!(*seen.lock().unwrap(), vec![1]);

  block_on_non_tokio(fiber.update(Arc::new(2u32)), Duration::from_secs(3)).unwrap();
  assert_eq!(fiber.state(), FiberState::Active);
  assert_eq!(*seen.lock().unwrap(), vec![1, 2]);
  assert_eq!(disposed.load(Ordering::SeqCst), 1);

  block_on_non_tokio(fiber.dispose(), Duration::from_secs(3)).unwrap();
  assert_eq!(fiber.state(), FiberState::Disposed);
  assert_eq!(disposed.load(Ordering::SeqCst), 2);
}

#[test]
fn non_tokio_self_and_ancestor_disposal_during_apply_do_not_deadlock() {
  let root = Context::new();
  let errors = record_errors(&root);

  // Case 1: Self-disposal during async apply on a non-Tokio executor.
  let self_disposer_ran = Arc::new(AtomicUsize::new(0));
  let self_disposer_cb = Arc::clone(&self_disposer_ran);
  let self_gate = ExternalGate::new();
  let self_gate_bg = Arc::clone(&self_gate);
  let self_thread = std::thread::spawn(move || {
    self_gate_bg.wait_until_polled();
    self_gate_bg.trigger();
  });

  let self_comp = Component::with_config_async::<(), _>(move |ctx, _| {
    let (disposer_ran, gate) = (Arc::clone(&self_disposer_cb), Arc::clone(&self_gate));
    Box::pin(async move {
      ctx.effect(
        move || {
          Ok(EffectOutput::sync(move || {
            disposer_ran.fetch_add(1, Ordering::SeqCst);
            Ok(())
          }))
        },
        Some("non-tokio-self-dispose-effect"),
      )?;
      gate.wait().await;
      ctx.fiber().dispose().await?;
      Ok(EffectOutput::None)
    })
  })
  .with_name("NonTokioSelfDispose");

  let self_fiber = root.use_component_with(self_comp, Arc::new(()), FiberOptions { apply_timeout: None, dispose_timeout: None }).unwrap();
  let snap = block_on_non_tokio(self_fiber.settle(), Duration::from_secs(3));
  self_thread.join().unwrap();
  assert_eq!(snap.state(), FiberState::Disposed);
  assert_eq!(self_fiber.state(), FiberState::Disposed);
  assert_eq!(self_disposer_ran.load(Ordering::SeqCst), 1);

  // Case 2: Child disposes its ancestor during async apply on a non-Tokio executor.
  let parent_disposer_ran = Arc::new(AtomicUsize::new(0));
  let parent_disposer_cb = Arc::clone(&parent_disposer_ran);
  let child_gate = ExternalGate::new();
  let child_gate_bg = Arc::clone(&child_gate);
  let child_thread = std::thread::spawn(move || {
    child_gate_bg.wait_until_polled();
    child_gate_bg.trigger();
  });

  let parent_comp = Component::with_config_async::<(), _>(move |ctx, _| {
    let (disposer_ran, gate) = (Arc::clone(&parent_disposer_cb), Arc::clone(&child_gate));
    Box::pin(async move {
      ctx.effect(
        move || {
          Ok(EffectOutput::sync(move || {
            disposer_ran.fetch_add(1, Ordering::SeqCst);
            Ok(())
          }))
        },
        Some("non-tokio-parent-effect"),
      )?;
      let parent_fiber = ctx.fiber().clone();
      let child_comp = Component::with_config_async::<(), _>(move |_child_ctx, _| {
        let (parent_fiber, gate) = (parent_fiber.clone(), Arc::clone(&gate));
        Box::pin(async move {
          gate.wait().await;
          parent_fiber.dispose().await?;
          Ok(EffectOutput::None)
        })
      })
      .with_name("NonTokioChildDisposesParent");
      let child = ctx.use_component(child_comp)?;
      let _ = child.settle().await;
      Ok(EffectOutput::None)
    })
  })
  .with_name("NonTokioParentDisposedByChild");

  let parent_fiber = root.use_component_with(parent_comp, Arc::new(()), FiberOptions { apply_timeout: None, dispose_timeout: None }).unwrap();
  let parent_snap = block_on_non_tokio(parent_fiber.settle(), Duration::from_secs(3));
  child_thread.join().unwrap();
  assert_eq!(parent_snap.state(), FiberState::Disposed);
  assert_eq!(parent_fiber.state(), FiberState::Disposed);
  assert_eq!(parent_disposer_ran.load(Ordering::SeqCst), 1);
  assert!(errors.lock().unwrap().is_empty(), "unexpected errors: {:?}", errors.lock().unwrap());
}

#[tokio::test]
async fn root_dispose_from_descendant_apply_and_dispose_from_on_update_do_not_deadlock() {
  // (a) Descendant async apply disposing root fiber with timeouts disabled.
  let root = Context::new();
  let errors = record_errors(&root);
  let effect_disposed = Arc::new(AtomicUsize::new(0));
  let effect_disposed_cb = Arc::clone(&effect_disposed);
  let child = root
    .use_component_with(
      Component::with_config_async::<(), _>(move |ctx, _| {
        let disposed = Arc::clone(&effect_disposed_cb);
        Box::pin(async move {
          ctx.effect(
            move || {
              Ok(EffectOutput::sync(move || {
                disposed.fetch_add(1, Ordering::SeqCst);
                Ok(())
              }))
            },
            Some("root-dispose-child-effect"),
          )?;
          ctx.root().fiber().dispose().await?;
          Ok(EffectOutput::None)
        })
      })
      .with_name("ChildDisposesRoot"),
      Arc::new(()),
      FiberOptions { apply_timeout: None, dispose_timeout: None },
    )
    .unwrap();
  let snap = tokio::time::timeout(Duration::from_secs(3), child.settle()).await.expect("descendant disposing root must not deadlock");
  assert_eq!(snap.state(), FiberState::Disposed);
  assert_eq!(child.state(), FiberState::Disposed);
  assert_eq!(effect_disposed.load(Ordering::SeqCst), 1);
  assert!(errors.lock().unwrap().is_empty(), "unexpected errors: {:?}", errors.lock().unwrap());

  // (b) on_update hook calling self dispose().await.
  let root2 = Context::new();
  let self_fiber = root2
    .use_component_with(
      Component::with_config::<u32, _>(|ctx, _| {
        let f = ctx.fiber().clone();
        ctx.fiber().on_update(move |_cfg, _next| {
          let f = f.clone();
          Box::pin(async move { f.dispose().await })
        })?;
        Ok(EffectOutput::None)
      })
      .with_name("OnUpdateSelfDispose"),
      Arc::new(1u32),
      FiberOptions { apply_timeout: None, dispose_timeout: None },
    )
    .unwrap();
  self_fiber.await_active().await.unwrap();
  let upd_res = tokio::time::timeout(Duration::from_secs(3), self_fiber.update(Arc::new(2u32))).await.expect("on_update self-dispose must not deadlock");
  let _ = upd_res;
  let snap = tokio::time::timeout(Duration::from_secs(3), self_fiber.settle()).await.expect("self_fiber must settle to Disposed");
  assert_eq!(snap.state(), FiberState::Disposed);
  assert_eq!(self_fiber.state(), FiberState::Disposed);

  // (c) Child on_update hook calling ancestor dispose().await.
  let root3 = Context::new();
  let child_slot: Arc<Mutex<Option<cordis_core::Fiber>>> = Arc::new(Mutex::new(None));
  let child_slot_cb = Arc::clone(&child_slot);
  let parent_fiber = root3
    .use_component_with(
      Component::new(move |ctx| {
        let parent = ctx.fiber().clone();
        let child = ctx.use_component_with(
          Component::with_config::<u32, _>(move |child_ctx, _| {
            let parent = parent.clone();
            child_ctx.fiber().on_update(move |_cfg, _next| {
              let parent = parent.clone();
              Box::pin(async move { parent.dispose().await })
            })?;
            Ok(EffectOutput::None)
          })
          .with_name("OnUpdateChildDisposesParent"),
          Arc::new(1u32),
          FiberOptions { apply_timeout: None, dispose_timeout: None },
        )?;
        *child_slot_cb.lock().unwrap() = Some(child);
        Ok(EffectOutput::None)
      })
      .with_name("OnUpdateParent"),
      Arc::new(()),
      FiberOptions { apply_timeout: None, dispose_timeout: None },
    )
    .unwrap();
  parent_fiber.await_active().await.unwrap();
  let child_fiber = child_slot.lock().unwrap().take().unwrap();
  child_fiber.await_active().await.unwrap();

  let upd_res = tokio::time::timeout(Duration::from_secs(3), child_fiber.update(Arc::new(2u32))).await.expect("on_update ancestor-dispose must not deadlock");
  let _ = upd_res;
  let parent_snap = tokio::time::timeout(Duration::from_secs(3), parent_fiber.settle()).await.expect("parent_fiber must settle to Disposed");
  assert_eq!(parent_snap.state(), FiberState::Disposed);
  assert_eq!(child_fiber.state(), FiberState::Disposed);
}

#[test]
fn non_tokio_root_dispose_during_apply_and_on_update_dispose_do_not_deadlock() {
  // Case 1: Descendant async apply disposes root on a non-Tokio executor.
  let root = Context::new();
  let gate = ExternalGate::new();
  let gate_bg = Arc::clone(&gate);
  let t1 = std::thread::spawn(move || {
    gate_bg.wait_until_polled();
    gate_bg.trigger();
  });
  let child = root
    .use_component_with(
      Component::with_config_async::<(), _>(move |ctx, _| {
        let gate = Arc::clone(&gate);
        Box::pin(async move {
          gate.wait().await;
          ctx.root().fiber().dispose().await?;
          Ok(EffectOutput::None)
        })
      })
      .with_name("NonTokioChildDisposesRoot"),
      Arc::new(()),
      FiberOptions { apply_timeout: None, dispose_timeout: None },
    )
    .unwrap();
  let snap = block_on_non_tokio(child.settle(), Duration::from_secs(3));
  t1.join().unwrap();
  assert_eq!(snap.state(), FiberState::Disposed);

  // Case 2: on_update self-dispose on a non-Tokio executor.
  let root2 = Context::new();
  let upd_gate = ExternalGate::new();
  let upd_gate_bg = Arc::clone(&upd_gate);
  let t2 = std::thread::spawn(move || {
    upd_gate_bg.wait_until_polled();
    upd_gate_bg.trigger();
  });
  let f = root2
    .use_component_with(
      Component::with_config::<u32, _>(move |ctx, _| {
        let (f, gate) = (ctx.fiber().clone(), Arc::clone(&upd_gate));
        ctx.fiber().on_update(move |_cfg, _next| {
          let (f, gate) = (f.clone(), Arc::clone(&gate));
          Box::pin(async move {
            gate.wait().await;
            f.dispose().await
          })
        })?;
        Ok(EffectOutput::None)
      })
      .with_name("NonTokioOnUpdateSelfDispose"),
      Arc::new(1u32),
      FiberOptions { apply_timeout: None, dispose_timeout: None },
    )
    .unwrap();
  block_on_non_tokio(f.await_active(), Duration::from_secs(3)).unwrap();
  let _ = block_on_non_tokio(f.update(Arc::new(2u32)), Duration::from_secs(3));
  let snap = block_on_non_tokio(f.settle(), Duration::from_secs(3));
  t2.join().unwrap();
  assert_eq!(snap.state(), FiberState::Disposed);
}

#[test]
fn non_tokio_service_and_provider_disposal_poll_deferred_dependents() {
  // Case 1: Direct service disposal via provide_named Disposable with active async dependent.
  let root = Context::new();
  let svc_disp = root.provide_named("direct_deferred_svc", Arc::new(1u32)).unwrap();
  let dep1_teardown = Arc::new(AtomicUsize::new(0));
  let dep1_teardown_cb = Arc::clone(&dep1_teardown);
  let gate1 = ExternalGate::new();
  let gate1_cb = Arc::clone(&gate1);
  let dep1 = root
    .use_component(
      Component::new(move |_ctx| {
        let (teardown, gate) = (Arc::clone(&dep1_teardown_cb), Arc::clone(&gate1_cb));
        Ok(EffectOutput::async_disposer(move || {
          Box::pin(async move {
            gate.wait().await;
            teardown.fetch_add(1, Ordering::SeqCst);
            Ok(())
          })
        }))
      })
      .with_name("NonTokioDirectDependent")
      .with_inject(["direct_deferred_svc"]),
    )
    .unwrap();
  block_on_non_tokio(dep1.await_active(), Duration::from_secs(3)).unwrap();

  let gate1_bg = Arc::clone(&gate1);
  let t1 = std::thread::spawn(move || {
    gate1_bg.wait_until_polled();
    gate1_bg.trigger();
  });
  block_on_non_tokio(svc_disp.dispose(), Duration::from_secs(3)).unwrap();
  t1.join().unwrap();
  assert_eq!(dep1_teardown.load(Ordering::SeqCst), 1);
  assert_eq!(dep1.state(), FiberState::Pending);

  // Case 2: Provider fiber disposal via cleanup_effects_and_deps with active async dependent.
  let root2 = Context::new();
  let provider = root2
    .use_component(
      Component::new(|ctx| {
        ctx.provide_named("fiber_deferred_svc", Arc::new(2u32))?;
        Ok(EffectOutput::None)
      })
      .with_name("NonTokioDeferredProvider"),
    )
    .unwrap();
  block_on_non_tokio(provider.await_active(), Duration::from_secs(3)).unwrap();

  let dep2_teardown = Arc::new(AtomicUsize::new(0));
  let dep2_teardown_cb = Arc::clone(&dep2_teardown);
  let gate2 = ExternalGate::new();
  let gate2_cb = Arc::clone(&gate2);
  let dep2 = root2
    .use_component(
      Component::new(move |_ctx| {
        let (teardown, gate) = (Arc::clone(&dep2_teardown_cb), Arc::clone(&gate2_cb));
        Ok(EffectOutput::async_disposer(move || {
          Box::pin(async move {
            gate.wait().await;
            teardown.fetch_add(1, Ordering::SeqCst);
            Ok(())
          })
        }))
      })
      .with_name("NonTokioFiberDependent")
      .with_inject(["fiber_deferred_svc"]),
    )
    .unwrap();
  block_on_non_tokio(dep2.await_active(), Duration::from_secs(3)).unwrap();

  let gate2_bg = Arc::clone(&gate2);
  let t2 = std::thread::spawn(move || {
    gate2_bg.wait_until_polled();
    gate2_bg.trigger();
  });
  block_on_non_tokio(provider.dispose(), Duration::from_secs(3)).unwrap();
  t2.join().unwrap();
  assert_eq!(provider.state(), FiberState::Disposed);
  assert_eq!(dep2_teardown.load(Ordering::SeqCst), 1);
  assert_eq!(dep2.state(), FiberState::Pending);
}
