use cordis_core::{Component, Context, CoreError, EffectOutput, FiberOptions, FiberState, Inject, Plugin, RuntimeObservation};
use std::borrow::Cow;
use std::error::Error;
use std::fmt;
use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context as TaskContext, Poll, Wake, Waker};
use std::time::{Duration, Instant};

// ============================================================================
// Minimal real std::task waker-driven native executor (NO Tokio runtime!)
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

/// Real async gate woken from a background OS thread (without Tokio).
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

// ============================================================================
// 1. Non-Tokio flush, update, and dispose tests
// ============================================================================

#[test]
fn non_tokio_flush_completes_for_mounted_fibers_and_spawned_tasks() {
  let root = Context::new();
  let applied = Arc::new(AtomicUsize::new(0));
  let spawned_done = Arc::new(AtomicBool::new(false));
  let gate = ExternalGate::new();

  let applied_cb = Arc::clone(&applied);
  let gate_cb = Arc::clone(&gate);
  let comp = Component::with_config_async::<u32, _>(move |_ctx, cfg| {
    let applied = Arc::clone(&applied_cb);
    let gate = Arc::clone(&gate_cb);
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

  let gate_t = Arc::clone(&gate);
  let bg_gate_t = Arc::clone(&bg_gate);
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

  // Fiber::update must complete promptly outside Tokio (previously hung forever).
  block_on_non_tokio(fiber.update(Arc::new(2u32)), Duration::from_secs(3)).unwrap();
  assert_eq!(fiber.state(), FiberState::Active);
  assert_eq!(*seen.lock().unwrap(), vec![1, 2]);
  assert_eq!(disposed.load(Ordering::SeqCst), 1);

  // Fiber::dispose must also complete promptly outside Tokio.
  block_on_non_tokio(fiber.dispose(), Duration::from_secs(3)).unwrap();
  assert_eq!(fiber.state(), FiberState::Disposed);
  assert_eq!(disposed.load(Ordering::SeqCst), 2);
}

#[test]
fn non_tokio_self_and_ancestor_disposal_during_apply_do_not_deadlock() {
  let root = Context::new();
  let errors = Arc::new(Mutex::new(Vec::<String>::new()));
  let errors_cb = Arc::clone(&errors);
  let _err_sub = root
    .components()
    .on_error(move |report| {
      errors_cb.lock().unwrap().push(report.error.to_string());
      Ok(())
    })
    .unwrap();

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
    let disposer_ran = Arc::clone(&self_disposer_cb);
    let gate = Arc::clone(&self_gate);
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
    let disposer_ran = Arc::clone(&parent_disposer_cb);
    let gate = Arc::clone(&child_gate);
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
        let parent_fiber = parent_fiber.clone();
        let gate = Arc::clone(&gate);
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

// ============================================================================
// 2. Typed Plugin on_update hooks and prepared config access tests
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct TestErr(String);
impl fmt::Display for TestErr {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.0)
  }
}
impl Error for TestErr {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PortInput {
  port: u16,
  tag: String,
}

struct PortPlugin {
  applied: Arc<Mutex<Vec<PortInput>>>,
  config_seen_in_apply: Arc<Mutex<Vec<PortInput>>>,
}

impl Plugin for PortPlugin {
  type Config = u16;
  type Input = PortInput;
  type PrepareError = TestErr;
  type ApplyError = TestErr;

  fn name(&self) -> Cow<'_, str> {
    Cow::Borrowed("port-plugin")
  }

  fn prepare(&self, port: u16) -> Result<PortInput, TestErr> {
    if port == 0 {
      return Err(TestErr("port must be > 0".into()));
    }
    Ok(PortInput { port, tag: format!("raw-{port}") })
  }

  async fn apply(&self, ctx: Context, input: &PortInput) -> Result<EffectOutput, TestErr> {
    self.applied.lock().unwrap().push(input.clone());
    // Typed prepared config access on Context without manual downcasting.
    let from_ctx = ctx.config::<PortInput>().expect("ctx.config::<PortInput>() must return prepared input");
    self.config_seen_in_apply.lock().unwrap().push((*from_ctx).clone());
    Ok(EffectOutput::None)
  }
}

#[tokio::test]
async fn typed_plugin_input_and_async_on_update_transform_and_commit() {
  let root = Context::new();
  let applied = Arc::new(Mutex::new(Vec::new()));
  let config_seen = Arc::new(Mutex::new(Vec::new()));

  let pf = root.use_plugin_default(PortPlugin { applied: Arc::clone(&applied), config_seen_in_apply: Arc::clone(&config_seen) }, 8000).unwrap();
  pf.await_active().await.unwrap();

  // Typed prepared input access on PluginFiber without manual downcasting.
  assert_eq!(pf.input().as_deref(), Some(&PortInput { port: 8000, tag: "raw-8000".into() }));
  assert_eq!(*config_seen.lock().unwrap(), vec![PortInput { port: 8000, tag: "raw-8000".into() }]);

  // Register chained typed async hooks without Box::pin or .downcast().
  // Hook 1: rejects port == 9999, commits port < 5000 in-place with transformed tag, otherwise adds +100 and forwards.
  let _h1 = pf
    .on_update(|input, next| async move {
      if input.port == 9999 {
        return Err(CoreError::custom("port 9999 forbidden"));
      }
      if input.port < 5000 {
        next.commit(PortInput { port: input.port, tag: format!("in-place-{}", input.port) });
        return Ok(());
      }
      next.call(PortInput { port: input.port + 100, tag: format!("{}+h1", input.tag) }).await
    })
    .unwrap();

  // Hook 2: sees Hook 1's transformed input, adds +1, and forwards to default restart.
  let _h2 = pf.on_update(|input, next| async move { next.call(PortInput { port: input.port + 1, tag: format!("{}+h2", input.tag) }).await }).unwrap();

  // 1. In-place transformed commit (no restart).
  let gen_before = pf.generation();
  pf.update(3000).await.unwrap();
  assert_eq!(pf.generation(), gen_before, "in-place hook must not restart fiber");
  assert_eq!(pf.state(), FiberState::Active);
  assert_eq!(pf.input().as_deref(), Some(&PortInput { port: 3000, tag: "in-place-3000".into() }));

  // 2. Error propagation preserves previous committed input and Active state.
  let err = pf.update(9999).await.unwrap_err();
  assert!(err.to_string().contains("port 9999 forbidden"));
  assert_eq!(pf.state(), FiberState::Active);
  assert_eq!(pf.input().as_deref(), Some(&PortInput { port: 3000, tag: "in-place-3000".into() }));

  // 3. Chained transformation passes modified input through both hooks into restart apply() and commits it.
  pf.update(8000).await.unwrap();
  assert_eq!(pf.state(), FiberState::Active);
  assert!(pf.generation() > gen_before);
  let expected = PortInput { port: 8101, tag: "raw-8000+h1+h2".into() };
  assert_eq!(pf.input().as_deref(), Some(&expected));
  assert_eq!(applied.lock().unwrap().last(), Some(&expected));
  assert_eq!(config_seen.lock().unwrap().last(), Some(&expected));

  // 4. After disposal, pf.input() safely returns None.
  pf.dispose().await.unwrap();
  assert_eq!(pf.input(), None);
}

#[tokio::test]
async fn typed_sync_on_update_and_context_on_update_work_with_untyped_interop() {
  struct HookPlugin {
    applied: Arc<Mutex<Vec<PortInput>>>,
    untyped_seen: Arc<Mutex<Vec<u16>>>,
  }

  impl Plugin for HookPlugin {
    type Config = u16;
    type Input = PortInput;
    type PrepareError = TestErr;
    type ApplyError = TestErr;

    fn prepare(&self, port: u16) -> Result<PortInput, TestErr> {
      Ok(PortInput { port, tag: "init".into() })
    }

    async fn apply(&self, ctx: Context, input: &PortInput) -> Result<EffectOutput, TestErr> {
      self.applied.lock().unwrap().push(input.clone());
      // Sync typed hook registered on Context: handles port == 100 in-place, rejects 200, transforms others (+10).
      ctx
        .on_update_sync::<PortInput, _>(|inp| {
          if inp.port == 100 {
            return Ok(None);
          }
          if inp.port == 200 {
            return Err(CoreError::custom("sync rejected 200"));
          }
          Ok(Some(PortInput { port: inp.port + 10, tag: "sync-xform".into() }))
        })
        .map_err(|e| TestErr(e.to_string()))?;

      // Legacy untyped Fiber::on_update registered after typed hook sees the transformed payload!
      let untyped_seen = Arc::clone(&self.untyped_seen);
      ctx
        .fiber()
        .on_update(move |cfg, next| {
          let untyped_seen = Arc::clone(&untyped_seen);
          Box::pin(async move {
            let p = cfg.downcast::<PortInput>().expect("untyped hook sees transformed PortInput");
            untyped_seen.lock().unwrap().push(p.port);
            next().await
          })
        })
        .map_err(|e| TestErr(e.to_string()))?;

      Ok(EffectOutput::None)
    }
  }

  let root = Context::new();
  let applied = Arc::new(Mutex::new(Vec::new()));
  let untyped_seen = Arc::new(Mutex::new(Vec::new()));
  let pf = root.use_plugin_default(HookPlugin { applied: Arc::clone(&applied), untyped_seen: Arc::clone(&untyped_seen) }, 50).unwrap();
  pf.await_active().await.unwrap();
  let gen1 = pf.generation();

  // In-place sync return Ok(None) commits without restarting.
  pf.update(100).await.unwrap();
  assert_eq!(pf.generation(), gen1);
  assert_eq!(pf.input().as_deref(), Some(&PortInput { port: 100, tag: "init".into() }));

  // Sync error preserves previous input.
  assert!(pf.update(200).await.is_err());
  assert_eq!(pf.input().as_deref(), Some(&PortInput { port: 100, tag: "init".into() }));

  // Sync transform Ok(Some(...)) forwards to legacy untyped hook and restarts with transformed input.
  pf.update(300).await.unwrap();
  assert_eq!(*untyped_seen.lock().unwrap(), vec![310]);
  assert_eq!(pf.input().as_deref(), Some(&PortInput { port: 310, tag: "sync-xform".into() }));
  assert_eq!(applied.lock().unwrap().last(), Some(&PortInput { port: 310, tag: "sync-xform".into() }));
}

// ============================================================================
// 3. Push runtime lifecycle observation tests
// ============================================================================

#[tokio::test]
async fn observe_runtime_delivers_admission_state_transitions_and_removal() {
  let root = Context::new();
  let events = Arc::new(Mutex::new(Vec::<RuntimeObservation>::new()));
  let events_cb = Arc::clone(&events);

  let sub = root
    .observe_runtime(move |obs| {
      events_cb.lock().unwrap().push(obs.clone());
    })
    .unwrap();

  let comp = Component::new(|ctx| {
    let _ = ctx.on_update::<u32, _, _>(|_inp, _next| async { Ok(()) })?;
    Ok(EffectOutput::None)
  })
  .with_name("observed-comp")
  .with_inject(Inject::empty().with_name("dep-a"));

  // Admit while dep-a is missing -> FiberAdmitted (remains Pending).
  let fiber = root.use_component_with(comp, Arc::new(1u32), FiberOptions::default()).unwrap();
  let fid = fiber.id();
  root.flush().await;
  assert_eq!(fiber.state(), FiberState::Pending);

  // Provide dep-a -> Pending -> Loading -> Active.
  let _prov = root.provide_named("dep-a", Arc::new(1u8)).unwrap();
  fiber.await_active().await.unwrap();

  // In-place update -> Active -> Updating -> Active.
  fiber.update(Arc::new(2u32)).await.unwrap();

  // Dispose -> Active -> Unloading -> Disposed -> FiberRemoved.
  fiber.dispose().await.unwrap();

  let captured = events.lock().unwrap().clone();
  assert_eq!(
    captured,
    vec![
      RuntimeObservation::FiberAdmitted { fiber_id: fid, parent_id: 0, name: "observed-comp".into() },
      RuntimeObservation::FiberStateChanged { fiber_id: fid, name: "observed-comp".into(), previous: FiberState::Pending, current: FiberState::Loading },
      RuntimeObservation::FiberStateChanged { fiber_id: fid, name: "observed-comp".into(), previous: FiberState::Loading, current: FiberState::Active },
      RuntimeObservation::FiberStateChanged { fiber_id: fid, name: "observed-comp".into(), previous: FiberState::Active, current: FiberState::Updating },
      RuntimeObservation::FiberStateChanged { fiber_id: fid, name: "observed-comp".into(), previous: FiberState::Updating, current: FiberState::Active },
      RuntimeObservation::FiberStateChanged { fiber_id: fid, name: "observed-comp".into(), previous: FiberState::Active, current: FiberState::Unloading },
      RuntimeObservation::FiberStateChanged { fiber_id: fid, name: "observed-comp".into(), previous: FiberState::Unloading, current: FiberState::Disposed },
      RuntimeObservation::FiberRemoved { fiber_id: fid, name: "observed-comp".into() },
    ]
  );

  // Unregistering stops further observations.
  sub.dispose_sync().unwrap();
  events.lock().unwrap().clear();

  let f2 = root.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name("after-unsub")).unwrap();
  f2.await_active().await.unwrap();
  f2.dispose().await.unwrap();
  assert!(events.lock().unwrap().is_empty());
}

#[tokio::test]
async fn observe_runtime_reentrant_callbacks_do_not_deadlock_and_panics_are_isolated() {
  let root = Context::new();
  let root_reentrant = root.clone();
  let spawned_child = Arc::new(AtomicBool::new(false));
  let spawned_child_cb = Arc::clone(&spawned_child);
  let after_panic_count = Arc::new(AtomicUsize::new(0));
  let after_panic_cb = Arc::clone(&after_panic_count);

  // Observer 1: reentrantly reads dependency_graph() and mounts another fiber on first admission.
  let _s1 = root
    .observe_runtime(move |obs| {
      let _graph = root_reentrant.dependency_graph();
      if matches!(obs, RuntimeObservation::FiberAdmitted { name, .. } if name == "trigger") && !spawned_child_cb.swap(true, Ordering::SeqCst) {
        let _ = root_reentrant.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name("reentrant-child"));
      }
    })
    .unwrap();

  // Observer 2: always panics.
  let _s2 = root.observe_runtime(|_| panic!("observer boom")).unwrap();

  // Observer 3: still receives every event cleanly despite Observer 2 panicking.
  let _s3 = root
    .observe_runtime(move |_| {
      after_panic_cb.fetch_add(1, Ordering::SeqCst);
    })
    .unwrap();

  let f = root.use_component(Component::new(|_| Ok(EffectOutput::None)).with_name("trigger")).unwrap();
  f.await_active().await.unwrap();
  root.flush().await;

  assert!(spawned_child.load(Ordering::SeqCst));
  assert!(after_panic_count.load(Ordering::SeqCst) >= 6);
  let graph = root.dependency_graph();
  assert!(graph.nodes.iter().any(|n| n.name == "reentrant-child" && n.state == FiberState::Active));
}
