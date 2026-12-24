use crate::common::{
  Counter, EventLog, Flag, Gate, apply_timeout_opts, async_disposer, mount, mount_with, no_timeouts, postcard_roundtrip, provide_named_component, record_errors, silence_errors, sync_component,
};
use cordis_core::{Component, Context, CoreError, Disposable, EffectOutput, Fiber, FiberOptions, FiberSnapshot, FiberState, RealmId};
use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context as TaskContext, Poll, Wake, Waker};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tokio::sync::Notify;

#[tokio::test(start_paused = true)]
async fn fiber_update_propagates_apply_timeout_and_concurrent_disposal() {
  // 1. Apply timeout during Fiber::update
  {
    let root = Context::new();
    let _err_sub = silence_errors(&root);
    let comp = Component::with_config_async::<bool, _>(|_ctx, hang| {
      Box::pin(async move {
        if *hang {
          std::future::pending::<()>().await;
        }
        Ok(EffectOutput::None)
      })
    })
    .with_name("TimeoutOnUpdate");

    let fiber = mount_with(&root, comp, false, apply_timeout_opts(40)).await;
    let err = fiber.update(Arc::new(true)).await.unwrap_err();
    assert!(matches!(err, CoreError::Timeout { .. }), "got: {err:?}");
    assert_eq!(fiber.state(), FiberState::Failed);
  }

  // 2. Concurrent disposal during Fiber::update
  {
    let root = Context::new();
    let gate = Gate::new();
    let g = gate.clone();

    let comp = Component::with_config_async::<u32, _>(move |_ctx, ver| {
      let g = g.clone();
      Box::pin(async move {
        if *ver == 2 {
          g.notify_entered();
          g.wait_release().await;
        }
        Ok(EffectOutput::None)
      })
    })
    .with_name("DisposeDuringUpdate");

    let fiber = mount_with(&root, comp, 1u32, FiberOptions::default()).await;
    let update_fut = fiber.update(Arc::new(2u32));
    tokio::pin!(update_fut);

    tokio::select! {
      res = &mut update_fut => panic!("update finished before apply was released: {res:?}"),
      () = gate.wait_entered() => {}
    }

    let dispose_fut = fiber.dispose();
    tokio::pin!(dispose_fut);
    assert!(futures_util::poll!(&mut dispose_fut).is_pending(), "dispose must wait for in-flight update apply");
    gate.release_one();

    assert_eq!(update_fut.await.unwrap_err(), CoreError::Disposed);
    dispose_fut.await.unwrap();
    assert_eq!(fiber.state(), FiberState::Disposed);
  }
}

// ============================================================================
// Effect trees, abort signals, config updates, component replace, and serde
// ============================================================================

#[tokio::test]
async fn effect_trees_leak_and_reverse_disposal_order() {
  let root = Context::new();
  let order = EventLog::new();
  let leaked_handle: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));
  let (o, lh) = (order.clone(), Arc::clone(&leaked_handle));

  let fiber = mount(
    &root,
    Component::new(move |ctx| {
      let push_effect = |tag: &'static str, name: &'static str| {
        let o = o.clone();
        ctx.effect(
          move || {
            Ok(EffectOutput::sync(move || {
              o.push(tag);
              Ok(())
            }))
          },
          Some(name),
        )
      };
      let a = push_effect("a", "effect-a")?;
      let b = push_effect("b", "effect-b")?;
      let leaked = push_effect("leaked", "effect-leaked")?;
      ctx.fiber().leak(&leaked);
      *lh.lock().unwrap() = Some(leaked);
      Ok(EffectOutput::children(vec![a, b]))
    }),
  )
  .await;

  fiber.dispose().await.unwrap();
  assert_eq!(order.snapshot(), vec!["b", "a"]);

  let leaked = leaked_handle.lock().unwrap().take().unwrap();
  leaked.dispose().await.unwrap();
  assert_eq!(order.snapshot(), vec!["b", "a", "leaked"]);
}

#[tokio::test]
async fn fiber_tasks_and_abort_signal_semantics() {
  let root = Context::new();
  let gate = Arc::new(Notify::new());
  let timeline = EventLog::new();
  let t_disp = timeline.clone();

  let fiber = mount(
    &root,
    sync_component("cleanup-owner", move |ctx| {
      let td = t_disp.clone();
      ctx.effect(
        move || {
          Ok(EffectOutput::sync(move || {
            td.push("disposed");
            Ok(())
          }))
        },
        Some("cleanup"),
      )?;
      Ok(())
    }),
  )
  .await;

  let signal = fiber.signal();
  assert!(!signal.is_aborted());
  let (t_abort, fiber_for_abort) = (timeline.clone(), fiber.clone());
  signal.on_abort(move || {
    t_abort.push("aborted");
    assert_eq!(fiber_for_abort.task(async {}).err().unwrap(), CoreError::NotRunning);
  });

  let (g_task, t_task) = (Arc::clone(&gate), timeline.clone());
  let task_fut = fiber
    .task(async move {
      g_task.notified().await;
      t_task.push("task-done");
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
  assert_eq!(timeline.snapshot(), vec!["aborted"]);

  gate.notify_one();
  let (task_val, dispose_res) = tokio::join!(task_fut, dispose_fut);
  assert_eq!(task_val, 42);
  dispose_res.unwrap();
  assert_eq!(timeline.snapshot(), vec!["aborted", "task-done", "disposed"]);
}

#[tokio::test]
async fn config_in_place_update_and_restart() {
  let root = Context::new();
  let applied = EventLog::new();
  let runs = Counter::new();

  let (a, r) = (applied.clone(), runs.clone());
  let comp = Component::with_config::<i32, _>(move |ctx, cfg| {
    r.inc();
    a.push(*cfg);
    let a_upd = a.clone();
    ctx.fiber().on_update(move |new_cfg, next| {
      let a_upd = a_upd.clone();
      Box::pin(async move {
        let val = *new_cfg.downcast_ref::<i32>().unwrap();
        if val == 99 {
          return next().await;
        }
        a_upd.push(val);
        Ok(())
      })
    })?;
    Ok(EffectOutput::None)
  });

  let fiber = mount_with(&root, comp, 1i32, FiberOptions::default()).await;
  assert_eq!((applied.snapshot(), runs.get()), (vec![1], 1));

  fiber.update(Arc::new(20i32)).await.unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!((runs.get(), applied.snapshot()), (1, vec![1, 20]));

  fiber.update(Arc::new(99i32)).await.unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!((runs.get(), applied.snapshot()), (2, vec![1, 20, 99]));
}

#[tokio::test]
async fn component_registry_replace_and_namespaces() {
  let root = Context::new();
  let log = EventLog::new();

  let log_old = log.clone();
  let old = Component::with_config::<i32, _>(move |_ctx, cfg| {
    log_old.push(format!("old:{}", *cfg));
    let l = log_old.clone();
    Ok(EffectOutput::sync(move || {
      l.push("old:dispose".to_owned());
      Ok(())
    }))
  });

  let log_new = log.clone();
  let next = Component::with_config::<i32, _>(move |_ctx, cfg| {
    log_new.push(format!("new:{}", *cfg));
    Ok(EffectOutput::None)
  });

  let fiber = mount_with(&root, old.clone(), 7i32, FiberOptions::default()).await;
  let orig_id = fiber.id();

  let replaced = root.components().replace(&old, next);
  assert_eq!((replaced.len(), replaced[0].id()), (1, orig_id));
  fiber.await_active().await.unwrap();
  assert_eq!(log.snapshot(), vec!["old:7", "old:dispose", "new:7"]);

  let _fiber2 = mount_with(&root, old, 8i32, FiberOptions::default()).await;
  assert_eq!(log.snapshot(), vec!["old:7", "old:dispose", "new:7", "new:8"]);

  mount(&root, provide_named_component("std-prov", "std:counter", 42i32)).await;
  assert_eq!(*root.service_named::<i32>("std:counter").unwrap().inner(), Arc::new(42i32));

  mount(
    &root,
    sync_component("std-check", |ctx| {
      assert!(matches!(ctx.service_named::<i32>("std:counter").unwrap_err(), CoreError::NotInjected(_)));
      Ok(())
    }),
  )
  .await;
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

  fn spawn_trigger(self: &Arc<Self>) -> JoinHandle<()> {
    let gate = Arc::clone(self);
    std::thread::spawn(move || {
      gate.wait_until_polled();
      gate.trigger();
    })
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
  let applied = Counter::new();
  let spawned_done = Flag::new();
  let (gate, bg_gate) = (ExternalGate::new(), ExternalGate::new());

  let (applied_cb, gate_cb) = (applied.clone(), Arc::clone(&gate));
  let comp = Component::with_config_async::<u32, _>(move |_ctx, cfg| {
    let (applied, gate) = (applied_cb.clone(), Arc::clone(&gate_cb));
    Box::pin(async move {
      gate.wait().await;
      applied.set(*cfg as usize);
      Ok(EffectOutput::None)
    })
  })
  .with_name("non-tokio-comp");

  let fiber = root.use_component_with(comp, Arc::new(42u32), FiberOptions::default()).unwrap();

  let (bg_gate_wait, spawned_done_cb) = (Arc::clone(&bg_gate), spawned_done.clone());
  root.spawn(Box::pin(async move {
    bg_gate_wait.wait().await;
    spawned_done_cb.set();
  }));

  let handle = std::thread::spawn(move || {
    gate.wait_until_polled();
    gate.trigger();
    bg_gate.wait_until_polled();
    bg_gate.trigger();
  });

  block_on_non_tokio(root.flush(), Duration::from_secs(3));
  handle.join().unwrap();

  assert_eq!((fiber.state(), applied.get(), spawned_done.get()), (FiberState::Active, 42, true));
}

#[test]
fn non_tokio_fiber_and_plugin_update_and_dispose_complete_promptly() {
  let root = Context::new();
  let seen = EventLog::new();
  let disposed = Counter::new();
  let (seen_cb, disposed_cb) = (seen.clone(), disposed.clone());

  let comp = Component::with_config::<u32, _>(move |_ctx, cfg| {
    seen_cb.push(*cfg);
    let disposed = disposed_cb.clone();
    Ok(async_disposer(move || async move {
      let gate = ExternalGate::new();
      let _t = gate.spawn_trigger();
      gate.wait().await;
      disposed.inc();
      Ok(())
    }))
  })
  .with_name("non-tokio-updatable");

  let fiber = root.use_component_with(comp, Arc::new(1u32), FiberOptions::default()).unwrap();
  block_on_non_tokio(fiber.await_active(), Duration::from_secs(3)).unwrap();
  assert_eq!(seen.snapshot(), vec![1]);

  block_on_non_tokio(fiber.update(Arc::new(2u32)), Duration::from_secs(3)).unwrap();
  assert_eq!((fiber.state(), seen.snapshot(), disposed.get()), (FiberState::Active, vec![1, 2], 1));

  block_on_non_tokio(fiber.dispose(), Duration::from_secs(3)).unwrap();
  assert_eq!((fiber.state(), disposed.get()), (FiberState::Disposed, 2));
}

#[test]
fn non_tokio_self_and_ancestor_disposal_during_apply_do_not_deadlock() {
  let root = Context::new();
  let errors = record_errors(&root);

  // Case 1: Self-disposal during async apply on a non-Tokio executor.
  let self_disposer_ran = Counter::new();
  let self_gate = ExternalGate::new();
  let self_thread = self_gate.spawn_trigger();

  let (dr, gate) = (self_disposer_ran.clone(), Arc::clone(&self_gate));
  let self_comp = Component::new_async(move |ctx| {
    let (dr, gate) = (dr.clone(), Arc::clone(&gate));
    async move {
      ctx.effect(
        move || {
          Ok(EffectOutput::sync(move || {
            dr.inc();
            Ok(())
          }))
        },
        Some("non-tokio-self-dispose-effect"),
      )?;
      gate.wait().await;
      ctx.fiber().dispose().await?;
      Ok(EffectOutput::None)
    }
  })
  .with_name("NonTokioSelfDispose");

  let self_fiber = root.use_component_with(self_comp, Arc::new(()), no_timeouts()).unwrap();
  let snap = block_on_non_tokio(self_fiber.settle(), Duration::from_secs(3));
  self_thread.join().unwrap();
  assert_eq!((snap.state(), self_fiber.state(), self_disposer_ran.get()), (FiberState::Disposed, FiberState::Disposed, 1));

  // Case 2: Child disposes its ancestor during async apply on a non-Tokio executor.
  let parent_disposer_ran = Counter::new();
  let child_gate = ExternalGate::new();
  let child_thread = child_gate.spawn_trigger();

  let (dr, gate) = (parent_disposer_ran.clone(), Arc::clone(&child_gate));
  let parent_comp = Component::new_async(move |ctx| {
    let (dr, gate) = (dr.clone(), Arc::clone(&gate));
    async move {
      ctx.effect(
        move || {
          Ok(EffectOutput::sync(move || {
            dr.inc();
            Ok(())
          }))
        },
        Some("non-tokio-parent-effect"),
      )?;
      let parent_fiber = ctx.fiber().clone();
      let child_comp = Component::new_async(move |_child_ctx| {
        let (parent_fiber, gate) = (parent_fiber.clone(), Arc::clone(&gate));
        async move {
          gate.wait().await;
          parent_fiber.dispose().await?;
          Ok(EffectOutput::None)
        }
      })
      .with_name("NonTokioChildDisposesParent");
      let _ = ctx.use_component(child_comp)?.settle().await;
      Ok(EffectOutput::None)
    }
  })
  .with_name("NonTokioParentDisposedByChild");

  let parent_fiber = root.use_component_with(parent_comp, Arc::new(()), no_timeouts()).unwrap();
  let parent_snap = block_on_non_tokio(parent_fiber.settle(), Duration::from_secs(3));
  child_thread.join().unwrap();
  assert_eq!((parent_snap.state(), parent_fiber.state(), parent_disposer_ran.get()), (FiberState::Disposed, FiberState::Disposed, 1));
  assert!(errors.is_empty(), "unexpected errors: {:?}", errors.snapshot());
}

#[tokio::test]
async fn root_dispose_from_descendant_apply_and_dispose_from_on_update_do_not_deadlock() {
  // (a) Descendant async apply disposing root fiber with timeouts disabled.
  let root = Context::new();
  let errors = record_errors(&root);
  let effect_disposed = Counter::new();
  let disposed = effect_disposed.clone();
  let child = root
    .use_component_with(
      Component::new_async(move |ctx| {
        let disposed = disposed.clone();
        async move {
          ctx.effect(
            move || {
              Ok(EffectOutput::sync(move || {
                disposed.inc();
                Ok(())
              }))
            },
            Some("root-dispose-child-effect"),
          )?;
          ctx.root().fiber().dispose().await?;
          Ok(EffectOutput::None)
        }
      })
      .with_name("ChildDisposesRoot"),
      Arc::new(()),
      no_timeouts(),
    )
    .unwrap();
  let snap = tokio::time::timeout(Duration::from_secs(3), child.settle()).await.expect("descendant disposing root must not deadlock");
  assert_eq!((snap.state(), child.state(), effect_disposed.get()), (FiberState::Disposed, FiberState::Disposed, 1));
  assert!(errors.is_empty(), "unexpected errors: {:?}", errors.snapshot());

  // (b) on_update hook calling self dispose().await.
  let root2 = Context::new();
  let self_fiber = mount_with(
    &root2,
    Component::with_config::<u32, _>(|ctx, _| {
      let f = ctx.fiber().clone();
      ctx.fiber().on_update(move |_cfg, _next| {
        let f = f.clone();
        Box::pin(async move { f.dispose().await })
      })?;
      Ok(EffectOutput::None)
    })
    .with_name("OnUpdateSelfDispose"),
    1u32,
    no_timeouts(),
  )
  .await;
  let _ = tokio::time::timeout(Duration::from_secs(3), self_fiber.update(Arc::new(2u32))).await.expect("on_update self-dispose must not deadlock");
  let snap = tokio::time::timeout(Duration::from_secs(3), self_fiber.settle()).await.expect("self_fiber must settle to Disposed");
  assert_eq!((snap.state(), self_fiber.state()), (FiberState::Disposed, FiberState::Disposed));

  // (c) Child on_update hook calling ancestor dispose().await.
  let root3 = Context::new();
  let child_slot: Arc<Mutex<Option<Fiber>>> = Arc::new(Mutex::new(None));
  let child_slot_cb = Arc::clone(&child_slot);
  let parent_fiber = mount_with(
    &root3,
    sync_component("OnUpdateParent", move |ctx| {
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
        no_timeouts(),
      )?;
      *child_slot_cb.lock().unwrap() = Some(child);
      Ok(())
    }),
    (),
    no_timeouts(),
  )
  .await;
  let child_fiber = child_slot.lock().unwrap().take().unwrap();
  child_fiber.await_active().await.unwrap();

  let _ = tokio::time::timeout(Duration::from_secs(3), child_fiber.update(Arc::new(2u32))).await.expect("on_update ancestor-dispose must not deadlock");
  let parent_snap = tokio::time::timeout(Duration::from_secs(3), parent_fiber.settle()).await.expect("parent_fiber must settle to Disposed");
  assert_eq!((parent_snap.state(), child_fiber.state()), (FiberState::Disposed, FiberState::Disposed));
}

#[test]
fn non_tokio_root_dispose_during_apply_and_on_update_dispose_do_not_deadlock() {
  // Case 1: Descendant async apply disposes root on a non-Tokio executor.
  let root = Context::new();
  let gate = ExternalGate::new();
  let t1 = gate.spawn_trigger();
  let child = root
    .use_component_with(
      Component::new_async(move |ctx| {
        let gate = Arc::clone(&gate);
        async move {
          gate.wait().await;
          ctx.root().fiber().dispose().await?;
          Ok(EffectOutput::None)
        }
      })
      .with_name("NonTokioChildDisposesRoot"),
      Arc::new(()),
      no_timeouts(),
    )
    .unwrap();
  let snap = block_on_non_tokio(child.settle(), Duration::from_secs(3));
  t1.join().unwrap();
  assert_eq!(snap.state(), FiberState::Disposed);

  // Case 2: on_update self-dispose on a non-Tokio executor.
  let root2 = Context::new();
  let upd_gate = ExternalGate::new();
  let t2 = upd_gate.spawn_trigger();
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
      no_timeouts(),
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
  let make_gated_dep = |name: &'static str, svc: &'static str, gate: &Arc<ExternalGate>, teardown: &Counter| {
    let (gate, teardown) = (Arc::clone(gate), teardown.clone());
    Component::new(move |_ctx| {
      let (gate, teardown) = (Arc::clone(&gate), teardown.clone());
      Ok(async_disposer(move || async move {
        gate.wait().await;
        teardown.inc();
        Ok(())
      }))
    })
    .with_name(name)
    .with_inject([svc])
  };

  // Case 1: Direct service disposal via provide_named Disposable with active async dependent.
  let root = Context::new();
  let svc_disp = root.provide_named("direct_deferred_svc", Arc::new(1u32)).unwrap();
  let (dep1_teardown, gate1) = (Counter::new(), ExternalGate::new());
  let dep1 = root.use_component(make_gated_dep("NonTokioDirectDependent", "direct_deferred_svc", &gate1, &dep1_teardown)).unwrap();
  block_on_non_tokio(dep1.await_active(), Duration::from_secs(3)).unwrap();

  let t1 = gate1.spawn_trigger();
  block_on_non_tokio(svc_disp.dispose(), Duration::from_secs(3)).unwrap();
  t1.join().unwrap();
  assert_eq!((dep1_teardown.get(), dep1.state()), (1, FiberState::Pending));

  // Case 2: Provider fiber disposal via cleanup_effects_and_deps with active async dependent.
  let root2 = Context::new();
  let provider = root2.use_component(provide_named_component("NonTokioDeferredProvider", "fiber_deferred_svc", 2u32)).unwrap();
  block_on_non_tokio(provider.await_active(), Duration::from_secs(3)).unwrap();

  let (dep2_teardown, gate2) = (Counter::new(), ExternalGate::new());
  let dep2 = root2.use_component(make_gated_dep("NonTokioFiberDependent", "fiber_deferred_svc", &gate2, &dep2_teardown)).unwrap();
  block_on_non_tokio(dep2.await_active(), Duration::from_secs(3)).unwrap();

  let t2 = gate2.spawn_trigger();
  block_on_non_tokio(provider.dispose(), Duration::from_secs(3)).unwrap();
  t2.join().unwrap();
  assert_eq!((provider.state(), dep2_teardown.get(), dep2.state()), (FiberState::Disposed, 1, FiberState::Pending));
}
