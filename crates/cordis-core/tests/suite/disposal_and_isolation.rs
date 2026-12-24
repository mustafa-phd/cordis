use crate::common::noop_component;
use crate::{define_event, define_service};
use cordis_core::{
  AsyncCascadeMode, Component, Context, CoreError, DEFAULT_APPLY_TIMEOUT, DEFAULT_DISPOSE_TIMEOUT, Disposable, EffectOutput, EventKey, EventOptions, FiberOptions, FiberSnapshot, FiberState, SyncMode,
};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

define_service!(DummyService, "dummy");
define_event!(PingEvent, "test/ping", SyncMode, ());
define_event!(SyncPing, "test/sync-ping", SyncMode, u32);
define_event!(SyncBail, "test/sync-bail", SyncMode, u32, Option<u32>);
define_event!(AsyncCascade, "test/async-cascade", AsyncCascadeMode, u32, u32);

fn push_sync_effect<T: Send + Sync + Clone + 'static>(root: &Context, order: &Arc<Mutex<Vec<T>>>, value: T, name: &str) -> Disposable {
  let ord = Arc::clone(order);
  root
    .fiber()
    .effect(
      move || {
        let ord = Arc::clone(&ord);
        let value = value.clone();
        Ok(EffectOutput::sync(move || {
          ord.lock().unwrap().push(value);
          Ok(())
        }))
      },
      Some(name),
    )
    .unwrap()
}

// ============================================================================
// Sync/async disposal semantics and error reporting
// ============================================================================

#[tokio::test]
async fn service_handle_rejects_dispose_sync_and_recovers_with_dispose_await() {
  let root = Context::new();
  let handle = root.provide(Arc::new(DummyService)).unwrap();
  assert!(root.services().get::<DummyService>().is_some());

  let err = handle.dispose_sync().expect_err("service handle must reject dispose_sync");
  assert_eq!(err, CoreError::AsyncDisposalRequired);
  assert!(root.services().get::<DummyService>().is_some());

  handle.dispose().await.unwrap();
  assert!(root.services().get::<DummyService>().is_none());
}

#[tokio::test]
async fn nested_async_disposer_rejects_dispose_sync_without_running_siblings_and_recovers() {
  let root = Context::new();
  let order = Arc::new(Mutex::new(Vec::new()));

  let sync_child = push_sync_effect(&root, &order, "sync-child", "sync-child");
  let o2 = Arc::clone(&order);
  let async_child = root
    .fiber()
    .effect(
      move || {
        let o = Arc::clone(&o2);
        Ok(EffectOutput::async_disposer(move || {
          Box::pin(async move {
            o.lock().unwrap().push("async-child");
            Ok(())
          })
        }))
      },
      Some("async-child"),
    )
    .unwrap();
  let tail_sync_child = push_sync_effect(&root, &order, "tail-sync-child", "tail-sync-child");
  let composite = root.fiber().effect(move || Ok(EffectOutput::children(vec![sync_child, async_child, tail_sync_child])), Some("composite")).unwrap();

  let err = composite.dispose_sync().expect_err("composite containing async child must reject dispose_sync");
  assert_eq!(err, CoreError::AsyncDisposalRequired);
  assert!(order.lock().unwrap().is_empty());

  composite.dispose().await.unwrap();
  assert_eq!(*order.lock().unwrap(), vec!["tail-sync-child", "async-child", "sync-child"]);
}

#[tokio::test]
async fn sync_only_effect_tree_and_event_listeners_dispose_in_lifo_order() {
  let root = Context::new();
  let order = Arc::new(Mutex::new(Vec::new()));
  let hits = Arc::new(AtomicUsize::new(0));

  let child_a = push_sync_effect(&root, &order, "a", "a");
  let hits_cb = Arc::clone(&hits);
  let listener = root
    .on::<PingEvent, _>(
      move |_| {
        hits_cb.fetch_add(1, Ordering::SeqCst);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let child_b = push_sync_effect(&root, &order, "b", "b");
  let parent = root.fiber().effect(move || Ok(EffectOutput::children(vec![child_a, listener, child_b])), Some("parent")).unwrap();

  root.emit::<PingEvent>(&()).unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 1);

  parent.dispose_sync().unwrap();
  assert_eq!(*order.lock().unwrap(), vec!["b", "a"]);

  root.emit::<PingEvent>(&()).unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 1);
  parent.dispose_sync().unwrap();
}

#[tokio::test]
async fn dispose_sync_succeeds_after_async_child_was_already_disposed() {
  let root = Context::new();
  let ran = Arc::new(AtomicBool::new(false));
  let ran_cb = Arc::clone(&ran);

  let async_child = root
    .fiber()
    .effect(
      move || {
        let r = Arc::clone(&ran_cb);
        Ok(EffectOutput::async_disposer(move || {
          Box::pin(async move {
            r.store(true, Ordering::SeqCst);
            Ok(())
          })
        }))
      },
      Some("async-child"),
    )
    .unwrap();

  let async_child_ref = async_child.clone();
  let parent = root.fiber().effect(move || Ok(EffectOutput::children(vec![async_child])), Some("parent")).unwrap();

  async_child_ref.dispose().await.unwrap();
  assert!(ran.load(Ordering::SeqCst));
  parent.dispose_sync().unwrap();
}

const SUBPROCESS_ENV: &str = "CORDIS_TEST_REPORT_ERROR_SUBPROCESS";

fn run_stderr_subprocess(test_name: &str) -> String {
  let exe = std::env::current_exe().expect("failed to locate test binary");
  let full_name = format!("disposal_and_isolation::{test_name}");
  let output = Command::new(exe).env(SUBPROCESS_ENV, "1").arg("--exact").arg(&full_name).arg("--nocapture").output().expect("failed to spawn test subprocess");
  assert!(output.status.success(), "subprocess {full_name} failed:\nstdout: {}\nstderr: {}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
  String::from_utf8_lossy(&output.stderr).into_owned()
}

#[tokio::test]
async fn report_error_writes_to_stderr_when_no_listener_is_registered() {
  if std::env::var_os(SUBPROCESS_ENV).is_none() {
    let stderr = run_stderr_subprocess("report_error_writes_to_stderr_when_no_listener_is_registered");
    assert!(stderr.contains("failing-plugin"), "expected fiber name in stderr, got: {stderr:?}");
    assert!(stderr.contains("fiber #"), "expected fiber id in stderr, got: {stderr:?}");
    assert!(stderr.contains("boom without listener"), "expected error message in stderr, got: {stderr:?}");
    return;
  }

  let root = Context::new();
  let fiber = root.use_component(Component::new(|_ctx| Err(CoreError::custom("boom without listener"))).with_name("failing-plugin")).unwrap();
  root.flush().await;
  assert_eq!(fiber.state(), FiberState::Failed);
}

#[tokio::test]
async fn report_error_suppresses_stderr_when_listener_succeeds_and_falls_back_after_dispose() {
  if std::env::var_os(SUBPROCESS_ENV).is_none() {
    let stderr = run_stderr_subprocess("report_error_suppresses_stderr_when_listener_succeeds_and_falls_back_after_dispose");
    assert!(!stderr.contains("handled error"), "stderr should be suppressed when on_error succeeds, got: {stderr:?}");
    assert!(stderr.contains("after-dispose-plugin") && stderr.contains("unhandled after dispose"), "stderr should log error after on_error listener is disposed, got: {stderr:?}");
    return;
  }

  let root = Context::new();
  let captured = Arc::new(Mutex::new(Vec::new()));
  let captured_cb = Arc::clone(&captured);

  let err_disp = root
    .components()
    .on_error(move |report| {
      captured_cb.lock().unwrap().push(format!("{}: {}", report.fiber.name(), report.error));
      Ok(())
    })
    .unwrap();

  let f1 = root.use_component(Component::new(|_ctx| Err(CoreError::custom("handled error"))).with_name("handled-plugin")).unwrap();
  root.flush().await;
  assert_eq!(f1.state(), FiberState::Failed);
  {
    let items = captured.lock().unwrap();
    assert_eq!(items.len(), 1);
    assert!(items[0].starts_with("handled-plugin: handled error (at "), "unexpected captured error: {}", items[0]);
  }

  err_disp.dispose_sync().unwrap();

  let f2 = root.use_component(Component::new(|_ctx| Err(CoreError::custom("unhandled after dispose"))).with_name("after-dispose-plugin")).unwrap();
  root.flush().await;
  assert_eq!(f2.state(), FiberState::Failed);
}

#[tokio::test]
async fn report_error_writes_original_and_listener_failure_to_stderr_when_listener_errors() {
  if std::env::var_os(SUBPROCESS_ENV).is_none() {
    let stderr = run_stderr_subprocess("report_error_writes_original_and_listener_failure_to_stderr_when_listener_errors");
    assert!(stderr.contains("broken-listener-plugin"), "expected fiber name in stderr, got: {stderr:?}");
    assert!(stderr.contains("original failure"), "expected original error in stderr, got: {stderr:?}");
    assert!(stderr.contains("listener crashed"), "expected listener error in stderr, got: {stderr:?}");
    return;
  }

  let root = Context::new();
  let _err_disp = root.components().on_error(|_report| Err(CoreError::custom("listener crashed"))).unwrap();
  let fiber = root.use_component(Component::new(|_ctx| Err(CoreError::custom("original failure"))).with_name("broken-listener-plugin")).unwrap();
  root.flush().await;
  assert_eq!(fiber.state(), FiberState::Failed);
}

#[tokio::test]
async fn component_config_downcast_errors_include_component_name_and_expected_type() {
  struct ExpectedConfig;

  let root = Context::new();
  let captured = Arc::new(Mutex::new(Vec::new()));
  let captured_cb = Arc::clone(&captured);
  let _disp = root
    .components()
    .on_error(move |report| {
      captured_cb.lock().unwrap().push(report.error.to_string());
      Ok(())
    })
    .unwrap();

  let sync_fiber = root
    .components()
    .use_component_with(Component::with_config::<ExpectedConfig, _>(|_ctx, _cfg| Ok(EffectOutput::None)).with_name("sync-cfg-plugin"), Arc::new(42u32), FiberOptions::default())
    .unwrap();
  let async_fiber = root
    .components()
    .use_component_with(
      Component::with_config_async::<ExpectedConfig, _>(|_ctx, _cfg| Box::pin(async { Ok(EffectOutput::None) })).with_name("async-cfg-plugin"),
      Arc::new("wrong-config".to_owned()),
      FiberOptions::default(),
    )
    .unwrap();

  root.flush().await;
  assert_eq!(sync_fiber.state(), FiberState::Failed);
  assert_eq!(async_fiber.state(), FiberState::Failed);

  let errors = captured.lock().unwrap();
  assert_eq!(errors.len(), 2, "expected 2 errors, got: {errors:?}");
  let expected_type = std::any::type_name::<ExpectedConfig>();
  assert!(errors[0].contains("sync-cfg-plugin") && errors[0].contains(expected_type), "expected sync component name and type in: {}", errors[0]);
  assert!(errors[1].contains("async-cfg-plugin") && errors[1].contains(expected_type), "expected async component name and type in: {}", errors[1]);
}

#[tokio::test]
async fn fiber_effects_preserve_ascending_metadata_and_lifo_unload_after_leaks_and_disposals() {
  let root = Context::new();
  let fiber = root.use_component(noop_component("lifo-fiber")).unwrap();
  root.flush().await;
  assert_eq!(fiber.state(), FiberState::Active);

  let order = Arc::new(Mutex::new(Vec::<usize>::new()));
  let mut disposables = Vec::new();
  for i in 1..=6 {
    let ord = Arc::clone(&order);
    let label = format!("e{i}");
    disposables.push(
      fiber
        .effect(
          move || {
            let ord = Arc::clone(&ord);
            Ok(EffectOutput::sync(move || {
              ord.lock().unwrap().push(i);
              Ok(())
            }))
          },
          Some(&label),
        )
        .unwrap(),
    );
  }

  disposables[1].dispose_sync().unwrap();
  fiber.leak(&disposables[4]);

  fiber.dispose().await.unwrap();
  assert_eq!(*order.lock().unwrap(), vec![2, 6, 4, 3, 1]);

  disposables[4].dispose_sync().unwrap();
  assert_eq!(*order.lock().unwrap(), vec![2, 6, 4, 3, 1, 5]);
}

#[tokio::test]
async fn batched_effect_output_children_leaks_all_children_and_disposes_lifo() {
  let root = Context::new();
  let order = Arc::new(Mutex::new(Vec::<usize>::new()));

  let children: Vec<_> = (0..64usize).map(|i| push_sync_effect(&root, &order, i, &format!("child-{i}"))).collect();
  let parent = root.fiber().effect(move || Ok(EffectOutput::children(children)), Some("batch-parent")).unwrap();

  parent.dispose_sync().unwrap();
  assert_eq!(*order.lock().unwrap(), (0..64usize).rev().collect::<Vec<_>>());
}

#[tokio::test]
async fn self_dispose_during_async_apply_disposes_returned_effect_outputs_without_spurious_failure() {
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

  let sync_ran = Arc::new(AtomicBool::new(false));
  let sync_cb = Arc::clone(&sync_ran);
  let f_sync = root
    .use_component(
      Component::with_config_async::<(), _>(move |ctx, _| {
        let ran = Arc::clone(&sync_cb);
        Box::pin(async move {
          ctx.fiber().dispose().await?;
          Ok(EffectOutput::sync(move || {
            ran.store(true, Ordering::SeqCst);
            Ok(())
          }))
        })
      })
      .with_name("self-dispose-sync-output"),
    )
    .unwrap();
  assert_eq!(f_sync.settle().await.state(), FiberState::Disposed);
  assert!(sync_ran.load(Ordering::SeqCst), "returned EffectOutput::sync must run on mid-apply disposal");

  let async_ran = Arc::new(AtomicBool::new(false));
  let async_cb = Arc::clone(&async_ran);
  let f_async = root
    .use_component(
      Component::with_config_async::<(), _>(move |ctx, _| {
        let ran = Arc::clone(&async_cb);
        Box::pin(async move {
          ctx.fiber().dispose().await?;
          Ok(EffectOutput::async_disposer(move || {
            Box::pin(async move {
              tokio::task::yield_now().await;
              ran.store(true, Ordering::SeqCst);
              Ok(())
            })
          }))
        })
      })
      .with_name("self-dispose-async-output"),
    )
    .unwrap();
  assert_eq!(f_async.settle().await.state(), FiberState::Disposed);
  assert!(async_ran.load(Ordering::SeqCst), "returned EffectOutput::async_disposer must run on mid-apply disposal");

  let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));
  let order_cb = Arc::clone(&order);
  let f_children = root
    .use_component(
      Component::with_config_async::<(), _>(move |ctx, _| {
        let order = Arc::clone(&order_cb);
        Box::pin(async move {
          let (o1, o2) = (Arc::clone(&order), Arc::clone(&order));
          let c1 = ctx.fiber().effect(
            move || {
              Ok(EffectOutput::sync(move || {
                o1.lock().unwrap().push("c1");
                Ok(())
              }))
            },
            Some("c1"),
          )?;
          let c2 = ctx.fiber().effect(
            move || {
              Ok(EffectOutput::async_disposer(move || {
                Box::pin(async move {
                  o2.lock().unwrap().push("c2");
                  Ok(())
                })
              }))
            },
            Some("c2"),
          )?;
          ctx.fiber().dispose().await?;
          Ok(EffectOutput::children(vec![c1, c2]))
        })
      })
      .with_name("self-dispose-children-output"),
    )
    .unwrap();
  assert_eq!(f_children.settle().await.state(), FiberState::Disposed);
  assert_eq!(*order.lock().unwrap(), vec!["c2", "c1"], "returned EffectOutput::children must dispose in LIFO order");
  assert!(errors.lock().unwrap().is_empty(), "unexpected errors during self-disposal: {:?}", errors.lock().unwrap());
}

// ============================================================================
// Iterative synchronous disposal
// ============================================================================

#[test]
fn dispose_sync_handles_deep_nested_chain_iteratively_in_lifo_order() {
  const DEPTH: usize = 2_000;
  let root = Context::new();
  let order = Arc::new(Mutex::new(Vec::with_capacity(DEPTH)));

  let mut current = push_sync_effect(&root, &order, 0usize, "depth-0");
  for depth in 1..DEPTH {
    let sibling = push_sync_effect(&root, &order, depth, "leaf");
    current = root.fiber().effect(move || Ok(EffectOutput::children(vec![current, sibling])), Some("wrapper")).unwrap();
  }

  current.dispose_sync().unwrap();
  assert_eq!(*order.lock().unwrap(), (0..DEPTH).rev().collect::<Vec<_>>());
}

#[test]
fn dispose_sync_nested_tree_preserves_lifo_order_and_deduplicates_handles() {
  let root = Context::new();
  let order = Arc::new(Mutex::new(Vec::new()));

  let a1 = push_sync_effect(&root, &order, "a1", "a1");
  let a2 = push_sync_effect(&root, &order, "a2", "a2");
  let branch_a = root.fiber().effect(move || Ok(EffectOutput::children(vec![a1, a2])), Some("branch-a")).unwrap();

  let b1 = push_sync_effect(&root, &order, "b1", "b1");
  let b2 = push_sync_effect(&root, &order, "b2", "b2");
  let b2_dup = b2.clone();
  let branch_b = root.fiber().effect(move || Ok(EffectOutput::children(vec![b1, b2_dup, b2])), Some("branch-b")).unwrap();

  let parent = root.fiber().effect(move || Ok(EffectOutput::children(vec![branch_a, branch_b])), Some("parent")).unwrap();
  parent.dispose_sync().unwrap();
  assert_eq!(*order.lock().unwrap(), vec!["b2", "b1", "a2", "a1"]);
}

#[test]
fn dispose_sync_retains_first_error_and_disposes_remaining_nodes() {
  let root = Context::new();
  let order = Arc::new(Mutex::new(Vec::new()));

  let o1 = Arc::clone(&order);
  let first_registered = root
    .fiber()
    .effect(
      move || {
        let ord = Arc::clone(&o1);
        Ok(EffectOutput::sync(move || {
          ord.lock().unwrap().push("first-registered");
          Err(CoreError::custom("second-error-in-lifo"))
        }))
      },
      Some("first-registered"),
    )
    .unwrap();

  let o2 = Arc::clone(&order);
  let middle = root
    .fiber()
    .effect(
      move || {
        let ord = Arc::clone(&o2);
        Ok(EffectOutput::sync(move || {
          ord.lock().unwrap().push("middle");
          Err(CoreError::custom("first-error-in-lifo"))
        }))
      },
      Some("middle"),
    )
    .unwrap();

  let last_registered = push_sync_effect(&root, &order, "last-registered", "last-registered");
  let nested = root.fiber().effect(move || Ok(EffectOutput::children(vec![first_registered, middle])), Some("nested")).unwrap();
  let parent = root.fiber().effect(move || Ok(EffectOutput::children(vec![nested, last_registered])), Some("parent")).unwrap();

  let err = parent.dispose_sync().expect_err("expected first LIFO error to be returned");
  assert!(err.to_string().contains("first-error-in-lifo"), "expected first LIFO error, got: {err}");
  assert_eq!(*order.lock().unwrap(), vec!["last-registered", "middle", "first-registered"]);
}

#[test]
fn dispose_sync_captures_panics_via_catch_unwind_and_continues_teardown() {
  let root = Context::new();
  let order = Arc::new(Mutex::new(Vec::new()));

  let o1 = Arc::clone(&order);
  let surviving = root
    .fiber()
    .effect(
      move || {
        let ord = Arc::clone(&o1);
        Ok(EffectOutput::sync(move || {
          ord.lock().unwrap().push("surviving");
          Err(CoreError::custom("later-error"))
        }))
      },
      Some("surviving"),
    )
    .unwrap();

  let o2 = Arc::clone(&order);
  let panicking = root
    .fiber()
    .effect(
      move || {
        let ord = Arc::clone(&o2);
        Ok(EffectOutput::sync(move || {
          ord.lock().unwrap().push("panicking");
          panic!("disposer exploded");
        }))
      },
      Some("panicking"),
    )
    .unwrap();

  let branch = root.fiber().effect(move || Ok(EffectOutput::children(vec![surviving, panicking])), Some("branch")).unwrap();
  let parent = root.fiber().effect(move || Ok(EffectOutput::children(vec![branch])), Some("parent")).unwrap();

  let err = parent.dispose_sync().expect_err("panic in sync disposer must be captured as CoreError");
  let msg = err.to_string();
  assert!(msg.contains("sync disposer") && msg.contains("disposer exploded"), "expected panic error message, got: {msg}");
  assert_eq!(*order.lock().unwrap(), vec!["panicking", "surviving"]);
}

#[tokio::test]
async fn dispose_sync_deep_tree_with_pre_disposed_async_child_succeeds() {
  let root = Context::new();
  let order = Arc::new(Mutex::new(Vec::new()));

  let o_async = Arc::clone(&order);
  let async_child = root
    .fiber()
    .effect(
      move || {
        let ord = Arc::clone(&o_async);
        Ok(EffectOutput::async_disposer(move || {
          Box::pin(async move {
            ord.lock().unwrap().push("async-leaf");
            Ok(())
          })
        }))
      },
      Some("async-leaf"),
    )
    .unwrap();
  let async_ref = async_child.clone();
  let sync_sibling = push_sync_effect(&root, &order, "sync-sibling", "sync-sibling");

  let mut current = root.fiber().effect(move || Ok(EffectOutput::children(vec![async_child, sync_sibling])), Some("mixed-branch")).unwrap();
  for _ in 0..128 {
    current = root.fiber().effect(move || Ok(EffectOutput::children(vec![current])), Some("wrap")).unwrap();
  }

  let err = current.dispose_sync().expect_err("deep live async child must reject dispose_sync");
  assert_eq!(err, CoreError::AsyncDisposalRequired);
  assert!(order.lock().unwrap().is_empty());

  async_ref.dispose().await.unwrap();
  assert_eq!(*order.lock().unwrap(), vec!["async-leaf"]);

  current.dispose_sync().unwrap();
  assert_eq!(*order.lock().unwrap(), vec!["async-leaf", "sync-sibling"]);
}

// ============================================================================
// Panic isolation, stale contexts, and apply/dispose timeouts
// ============================================================================

#[tokio::test]
async fn panicking_sync_plugin_rolls_back_partial_effects_and_transitions_to_failed() {
  let root = Context::new();
  let rolled_back = Arc::new(Mutex::new(Vec::<usize>::new()));
  let reported = Arc::new(Mutex::new(Vec::<CoreError>::new()));
  let reported_cb = Arc::clone(&reported);
  root
    .components()
    .on_error(move |report| {
      reported_cb.lock().unwrap().push(report.error.clone());
      Ok(())
    })
    .unwrap();

  let rb = Arc::clone(&rolled_back);
  let fiber = root
    .use_component(
      Component::new(move |ctx| {
        let (rb1, rb2) = (Arc::clone(&rb), Arc::clone(&rb));
        ctx.effect(
          move || {
            Ok(EffectOutput::sync(move || {
              rb1.lock().unwrap().push(1);
              Ok(())
            }))
          },
          Some("partial-1"),
        )?;
        ctx.effect(
          move || {
            Ok(EffectOutput::sync(move || {
              rb2.lock().unwrap().push(2);
              Ok(())
            }))
          },
          Some("partial-2"),
        )?;
        panic!("sync plugin explosion");
      })
      .with_name("sync-panicker"),
    )
    .unwrap();

  let snap = fiber.settle().await;
  assert_eq!(fiber.state(), FiberState::Failed);
  match snap {
    FiberSnapshot::Failed { reason } => assert!(reason.contains("sync plugin explosion"), "unexpected failure reason: {reason}"),
    other => panic!("expected Failed snapshot, got {other:?}"),
  }
  assert_eq!(*rolled_back.lock().unwrap(), vec![2, 1]);
  assert!(reported.lock().unwrap().iter().any(|e| matches!(e, CoreError::Panic(msg) if msg.contains("sync plugin explosion"))));

  let healthy = root.use_component(Component::new(|_ctx| Ok(EffectOutput::None))).unwrap();
  healthy.await_active().await.unwrap();
  assert_eq!(healthy.state(), FiberState::Active);
}

#[tokio::test]
async fn panicking_async_plugin_rolls_back_partial_effects_and_transitions_to_failed() {
  let root = Context::new();
  let rolled_back = Arc::new(AtomicBool::new(false));
  let rb = Arc::clone(&rolled_back);

  let fiber = root
    .use_component(
      Component::with_config_async::<(), _>(move |ctx, _| {
        let rb_inner = Arc::clone(&rb);
        Box::pin(async move {
          ctx.effect(
            move || {
              Ok(EffectOutput::sync(move || {
                rb_inner.store(true, Ordering::SeqCst);
                Ok(())
              }))
            },
            Some("async-partial"),
          )?;
          tokio::task::yield_now().await;
          panic!("async plugin explosion");
        })
      })
      .with_name("async-panicker"),
    )
    .unwrap();

  let snap = fiber.settle().await;
  assert_eq!(fiber.state(), FiberState::Failed);
  match snap {
    FiberSnapshot::Failed { reason } => assert!(reason.contains("async plugin explosion"), "unexpected failure reason: {reason}"),
    other => panic!("expected Failed snapshot, got {other:?}"),
  }
  assert!(rolled_back.load(Ordering::SeqCst));
}

#[test]
fn panicking_sync_disposer_returns_panic_error_and_runs_siblings_in_lifo() {
  let root = Context::new();
  let order = Arc::new(Mutex::new(Vec::<usize>::new()));

  let d1 = push_sync_effect(&root, &order, 1usize, "d1");
  let o2 = Arc::clone(&order);
  let d2 = root
    .effect(
      move || {
        Ok(EffectOutput::sync(move || {
          o2.lock().unwrap().push(2);
          panic!("sync disposer boom");
        }))
      },
      Some("d2"),
    )
    .unwrap();
  let d3 = push_sync_effect(&root, &order, 3usize, "d3");
  let group = root.effect(move || Ok(EffectOutput::children(vec![d1, d2, d3])), Some("group")).unwrap();

  let err = group.dispose_sync().unwrap_err();
  assert!(matches!(err, CoreError::Panic(ref msg) if msg.contains("sync disposer boom")), "expected CoreError::Panic, got {err:?}");
  assert_eq!(*order.lock().unwrap(), vec![3, 2, 1]);
}

#[tokio::test]
async fn panicking_async_disposer_returns_panic_error_and_runs_siblings_in_lifo() {
  let root = Context::new();
  let order = Arc::new(Mutex::new(Vec::<usize>::new()));

  let make_async = |val: usize, should_panic: bool, name: &'static str| {
    let ord = Arc::clone(&order);
    root
      .effect(
        move || {
          let ord = Arc::clone(&ord);
          Ok(EffectOutput::async_disposer(move || {
            Box::pin(async move {
              ord.lock().unwrap().push(val);
              if should_panic {
                tokio::task::yield_now().await;
                panic!("async disposer boom");
              }
              Ok(())
            })
          }))
        },
        Some(name),
      )
      .unwrap()
  };

  let (d1, d2, d3) = (make_async(1, false, "a1"), make_async(2, true, "a2"), make_async(3, false, "a3"));
  let group = root.effect(move || Ok(EffectOutput::children(vec![d1, d2, d3])), Some("async-group")).unwrap();

  let err = group.dispose().await.unwrap_err();
  assert!(matches!(err, CoreError::Panic(ref msg) if msg.contains("async disposer boom")), "expected CoreError::Panic, got {err:?}");
  assert_eq!(*order.lock().unwrap(), vec![3, 2, 1]);
}

#[test]
fn panicking_sync_event_listener_reports_aggregate_error_and_runs_siblings() {
  let root = Context::new();
  let ran = Arc::new(Mutex::new(Vec::<usize>::new()));

  for (id, should_panic) in [(1usize, false), (2, true), (3, false)] {
    let r = Arc::clone(&ran);
    root
      .on::<SyncPing, _>(
        move |_| {
          r.lock().unwrap().push(id);
          if should_panic {
            panic!("sync listener boom");
          }
          Ok(())
        },
        EventOptions::default(),
      )
      .unwrap();
  }

  let agg = root.emit::<SyncPing>(&7).unwrap_err();
  assert_eq!(*ran.lock().unwrap(), vec![1, 2, 3]);
  assert_eq!(agg.event, SyncPing::NAME);
  assert_eq!(agg.errors.len(), 1);
  assert!(agg.errors[0].contains("sync listener boom"));
}

#[tokio::test]
async fn panicking_bail_and_cascade_listeners_isolate_panics() {
  let root = Context::new();

  root.on::<SyncBail, _>(|_| panic!("bail boom"), EventOptions::default()).unwrap();
  assert!(matches!(root.events().bail::<SyncBail, _>(&1).unwrap_err(), CoreError::Panic(m) if m.contains("bail boom")));

  root.events().on_cascade_async::<AsyncCascade, _>(|_, _| Box::pin(async { panic!("async cascade boom") }), EventOptions::default()).unwrap();
  assert!(matches!(root.events().cascade_async::<AsyncCascade, _>(Arc::new(1), || Box::pin(async { Ok(1) })).await.unwrap_err(), CoreError::Panic(m) if m.contains("async cascade boom")));
}

#[tokio::test]
async fn stale_context_from_epoch_1_is_rejected_after_fiber_reloads_into_epoch_2() {
  let root = Context::new();
  let captured_ctxs: Arc<Mutex<Vec<Context>>> = Arc::new(Mutex::new(Vec::new()));
  let captured_cb = Arc::clone(&captured_ctxs);

  let fiber = root
    .use_component(
      Component::new(move |ctx| {
        captured_cb.lock().unwrap().push(ctx);
        Ok(EffectOutput::None)
      })
      .with_name("reloadable"),
    )
    .unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(fiber.generation(), 1);

  let epoch1_ctx = captured_ctxs.lock().unwrap()[0].clone();
  let epoch1_derived = epoch1_ctx.extend().isolate_named("custom", None);
  assert_eq!(epoch1_ctx.generation(), 1);
  assert_eq!(epoch1_derived.generation(), 1);

  fiber.restart().unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(fiber.generation(), 2);

  let epoch2_ctx = captured_ctxs.lock().unwrap()[1].clone();
  assert_eq!(epoch2_ctx.generation(), 2);

  let setup_ran = Arc::new(AtomicBool::new(false));
  let setup_ran_cb = Arc::clone(&setup_ran);
  let err = epoch1_ctx
    .effect(
      move || {
        setup_ran_cb.store(true, Ordering::SeqCst);
        Ok(EffectOutput::None)
      },
      Some("stale-effect"),
    )
    .unwrap_err();
  assert!(!setup_ran.load(Ordering::SeqCst));
  assert!(matches!(err, CoreError::StaleContext { .. }), "got: {err:?}");

  assert!(matches!(epoch1_derived.on::<SyncPing, _>(|_| Ok(()), EventOptions::default()).unwrap_err(), CoreError::StaleContext { .. }));
  assert!(matches!(epoch1_ctx.provide_named("stale_svc", Arc::new(1u32)).unwrap_err(), CoreError::StaleContext { .. }));

  let err = match epoch1_ctx.use_component(Component::new(|_| Ok(EffectOutput::None))) {
    Err(err) => err,
    Ok(_) => panic!("stale context should not register child component"),
  };
  assert!(matches!(err, CoreError::StaleContext { .. }), "got: {err:?}");

  epoch2_ctx.effect(|| Ok(EffectOutput::None), Some("fresh-effect")).unwrap();
  epoch2_ctx.on::<SyncPing, _>(|_| Ok(()), EventOptions::default()).unwrap();
}

#[tokio::test(start_paused = true)]
async fn apply_timeout_aborts_hung_executor_rolls_back_partial_effects_and_fails() {
  let root = Context::new();
  let partial_cleaned = Arc::new(AtomicBool::new(false));
  let pc = Arc::clone(&partial_cleaned);

  let comp = Component::with_config_async::<(), _>(move |ctx, _| {
    let pc_inner = Arc::clone(&pc);
    Box::pin(async move {
      ctx.effect(
        move || {
          Ok(EffectOutput::sync(move || {
            pc_inner.store(true, Ordering::SeqCst);
            Ok(())
          }))
        },
        Some("partial-before-hang"),
      )?;
      futures_util::future::pending::<()>().await;
      Ok(EffectOutput::None)
    })
  })
  .with_name("hung-apply");

  let fiber = root.use_component_with(comp, Arc::new(()), FiberOptions { apply_timeout: Some(Duration::from_millis(25)), ..Default::default() }).unwrap();
  let snap = fiber.settle().await;
  assert_eq!(fiber.state(), FiberState::Failed);
  match snap {
    FiberSnapshot::Failed { reason } => assert!(reason.contains("apply timed out"), "unexpected failure reason: {reason}"),
    other => panic!("expected Failed snapshot, got {other:?}"),
  }
  assert!(partial_cleaned.load(Ordering::SeqCst), "partial effects registered before timeout must be rolled back");
}

#[tokio::test(start_paused = true)]
async fn dispose_timeout_aborts_hung_disposer_cleans_siblings_and_fails_on_reload() {
  let root = Context::new();
  let sibling_cleaned = Arc::new(AtomicUsize::new(0));
  let sc = Arc::clone(&sibling_cleaned);

  let comp = Component::new(move |ctx| {
    let sc_inner = Arc::clone(&sc);
    ctx.effect(
      move || {
        Ok(EffectOutput::sync(move || {
          sc_inner.fetch_add(1, Ordering::SeqCst);
          Ok(())
        }))
      },
      Some("healthy-sibling"),
    )?;
    ctx.effect(
      || {
        Ok(EffectOutput::async_disposer(|| {
          Box::pin(async {
            futures_util::future::pending::<()>().await;
            Ok(())
          })
        }))
      },
      Some("hung-disposer"),
    )?;
    Ok(EffectOutput::None)
  })
  .with_name("hung-dispose");

  let fiber = root.use_component_with(comp, Arc::new(()), FiberOptions { dispose_timeout: Some(Duration::from_millis(25)), ..Default::default() }).unwrap();
  fiber.await_active().await.unwrap();

  fiber.restart().unwrap();
  let snap = fiber.settle().await;
  assert_eq!(fiber.state(), FiberState::Failed);
  match snap {
    FiberSnapshot::Failed { reason } => assert!(reason.contains("dispose timed out"), "unexpected failure reason: {reason}"),
    other => panic!("expected Failed snapshot, got {other:?}"),
  }
  assert_eq!(sibling_cleaned.load(Ordering::SeqCst), 1);
  assert_eq!(DEFAULT_APPLY_TIMEOUT, Duration::from_millis(10_000));
  assert_eq!(DEFAULT_DISPOSE_TIMEOUT, Duration::from_millis(10_000));
}

// ============================================================================
// Inline idle fiber disposal & ephemeral on-demand fiber drivers
// ============================================================================

#[tokio::test]
async fn inline_idle_disposal_runs_on_caller_thread_and_cleans_parent_chain() {
  let root = Context::new();
  let cleaned = Arc::new(AtomicUsize::new(0));
  let mut fibers = Vec::with_capacity(64);
  for i in 0..64usize {
    let cleaned_c = Arc::clone(&cleaned);
    let comp = Component::new(move |ctx| {
      ctx.on::<PingEvent, _>(|_| Ok(()), EventOptions::default())?;
      let c = Arc::clone(&cleaned_c);
      ctx.effect(
        move || {
          Ok(EffectOutput::sync(move || {
            c.fetch_add(1, Ordering::SeqCst);
            Ok(())
          }))
        },
        Some("cleanup"),
      )?;
      Ok(EffectOutput::None)
    })
    .with_name(format!("idle-fiber-{i}"));
    fibers.push(root.use_component(comp).unwrap());
  }
  root.flush().await;
  assert_eq!(root.listener_count_of::<PingEvent>(), 64);

  for f in &fibers {
    assert_eq!(f.state(), FiberState::Active);
    f.dispose().await.unwrap();
    assert_eq!(f.state(), FiberState::Disposed);
  }
  assert_eq!(cleaned.load(Ordering::SeqCst), 64);
  assert_eq!(root.listener_count_of::<PingEvent>(), 0);
  root.flush().await;
}

#[tokio::test]
async fn concurrent_disposal_races_on_idle_and_active_fibers_converge_to_disposed() {
  let root = Context::new();
  let cleanups = Arc::new(AtomicUsize::new(0));
  for _ in 0..16 {
    let c = Arc::clone(&cleanups);
    let fiber = root
      .use_component(
        Component::new(move |ctx| {
          let c2 = Arc::clone(&c);
          ctx.effect(
            move || {
              Ok(EffectOutput::async_disposer(move || {
                Box::pin(async move {
                  tokio::task::yield_now().await;
                  c2.fetch_add(1, Ordering::SeqCst);
                  Ok(())
                })
              }))
            },
            Some("async-cleanup"),
          )?;
          Ok(EffectOutput::None)
        })
        .with_name("race-idle"),
      )
      .unwrap();
    fiber.await_active().await.unwrap();
    let f1 = fiber.clone();
    let f2 = fiber.clone();
    let (r1, r2) = tokio::join!(f1.dispose(), f2.dispose());
    r1.unwrap();
    r2.unwrap();
    assert_eq!(fiber.state(), FiberState::Disposed);
  }
  assert_eq!(cleanups.load(Ordering::SeqCst), 16);
  root.flush().await;
}

#[tokio::test]
async fn self_dispose_inside_apply_and_parent_dispose_from_child_apply_never_deadlock() {
  let root = Context::new();
  let self_fiber = root
    .use_component(
      Component::with_config_async::<(), _>(|ctx, _| {
        Box::pin(async move {
          ctx.fiber().dispose().await?;
          Ok(EffectOutput::None)
        })
      })
      .with_name("self-dispose-apply"),
    )
    .unwrap();
  root.flush().await;
  assert_eq!(self_fiber.state(), FiberState::Disposed);

  let parent = root.use_component(noop_component("parent-target")).unwrap();
  parent.await_active().await.unwrap();
  let parent_to_dispose = parent.clone();
  let child = parent
    .ctx()
    .use_component(
      Component::with_config_async::<(), _>(move |_ctx, _| {
        let p = parent_to_dispose.clone();
        Box::pin(async move {
          p.dispose().await?;
          Ok(EffectOutput::None)
        })
      })
      .with_name("child-disposes-parent"),
    )
    .unwrap();
  root.flush().await;
  assert_eq!(parent.state(), FiberState::Disposed);
  assert_eq!(child.state(), FiberState::Disposed);
}

#[tokio::test]
async fn ephemeral_driver_respawns_on_post_rest_update_and_restart() {
  let root = Context::new();
  let applies = Arc::new(AtomicUsize::new(0));
  let updates = Arc::new(AtomicUsize::new(0));
  let a = Arc::clone(&applies);
  let u = Arc::clone(&updates);

  let comp = Component::with_config::<u32, _>(move |ctx, _cfg| {
    a.fetch_add(1, Ordering::SeqCst);
    let u2 = Arc::clone(&u);
    ctx.fiber().on_update(move |cfg, _next| {
      let u2 = Arc::clone(&u2);
      Box::pin(async move {
        let val = *cfg.downcast::<u32>().expect("u32 config");
        u2.store(val as usize, Ordering::SeqCst);
        Ok(())
      })
    })?;
    Ok(EffectOutput::None)
  })
  .with_name("ephemeral-respawn");

  let fiber = root.use_component_with(comp, Arc::new(1u32), FiberOptions::default()).unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(applies.load(Ordering::SeqCst), 1);

  // Driver has exited on Step::Rest; update must spawn a fresh ephemeral driver.
  fiber.update(Arc::new(42u32)).await.unwrap();
  assert_eq!(updates.load(Ordering::SeqCst), 42);
  assert_eq!(fiber.state(), FiberState::Active);

  // Driver has exited again; restart must spawn a fresh ephemeral driver.
  fiber.restart().unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(applies.load(Ordering::SeqCst), 2);

  fiber.dispose().await.unwrap();
  assert_eq!(fiber.state(), FiberState::Disposed);
  root.flush().await;
}

#[tokio::test]
async fn dropping_inline_dispose_future_mid_async_cleanup_hands_off_to_driver_and_flushes() {
  let root = Context::new();
  let started = Arc::new(tokio::sync::Notify::new());
  let release = Arc::new(tokio::sync::Notify::new());
  let started_c = Arc::clone(&started);
  let release_c = Arc::clone(&release);

  let fiber = root
    .use_component(
      Component::new(move |ctx| {
        let s = Arc::clone(&started_c);
        let r = Arc::clone(&release_c);
        ctx.effect(
          move || {
            Ok(EffectOutput::async_disposer(move || {
              Box::pin(async move {
                s.notify_one();
                r.notified().await;
                Ok(())
              })
            }))
          },
          Some("gated-disposer"),
        )?;
        Ok(EffectOutput::None)
      })
      .with_name("cancel-inline-dispose"),
    )
    .unwrap();
  fiber.await_active().await.unwrap();

  let mut dispose_fut = fiber.dispose();
  // Poll until the async disposer starts and suspends, then drop the future early.
  tokio::select! {
    _ = &mut dispose_fut => panic!("dispose should have suspended on gated disposer"),
    _ = started.notified() => {}
  }
  drop(dispose_fut);

  // Disposal runs on the detached runtime driver; releasing the gated disposer lets it finish cleanly and flush().
  release.notify_one();
  tokio::time::timeout(Duration::from_secs(2), root.flush()).await.expect("flush must not hang after cancelled dispose");
  assert_eq!(fiber.state(), FiberState::Disposed);
}

#[tokio::test]
async fn cancel_dispose_during_pending_task_completes_cleanup_and_wakes_contender() {
  let root = Context::new();
  let task_started = Arc::new(tokio::sync::Notify::new());
  let release_task = Arc::new(tokio::sync::Notify::new());
  let task_finished = Arc::new(AtomicBool::new(false));
  let disposer_ran = Arc::new(AtomicBool::new(false));

  let (ts, rt, tf, dr) = (Arc::clone(&task_started), Arc::clone(&release_task), Arc::clone(&task_finished), Arc::clone(&disposer_ran));
  let provider = root
    .use_component(
      Component::new(move |ctx| {
        ctx.provide_named("cancel_task_svc", Arc::new("primary"))?;
        let dr_c = Arc::clone(&dr);
        ctx.effect(
          move || {
            Ok(EffectOutput::sync(move || {
              dr_c.store(true, Ordering::SeqCst);
              Ok(())
            }))
          },
          Some("provider-sync-disposer"),
        )?;
        let (ts_c, rt_c, tf_c) = (Arc::clone(&ts), Arc::clone(&rt), Arc::clone(&tf));
        let fut = ctx.fiber().task(async move {
          ts_c.notify_one();
          rt_c.notified().await;
          tf_c.store(true, Ordering::SeqCst);
        })?;
        tokio::spawn(fut);
        Ok(EffectOutput::None)
      })
      .with_name("CancelTaskProvider")
      .with_provide(["cancel_task_svc"]),
    )
    .unwrap();
  provider.await_active().await.unwrap();
  task_started.notified().await;

  let contender = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide_named("cancel_task_svc", Arc::new("backup"))?;
        Ok(EffectOutput::None)
      })
      .with_name("CancelTaskContender")
      .with_provide(["cancel_task_svc"]),
    )
    .unwrap();
  assert!(matches!(contender.await_active().await.unwrap_err(), CoreError::AlreadyRegistered { .. }));

  let mut dispose_fut = provider.dispose();
  tokio::select! {
    _ = &mut dispose_fut => panic!("dispose should have suspended on pending task"),
    _ = tokio::task::yield_now() => {}
  }
  drop(dispose_fut);

  release_task.notify_waiters();
  tokio::time::timeout(Duration::from_secs(2), root.flush()).await.expect("flush must complete after cancelled dispose during pending task");

  assert_eq!(provider.state(), FiberState::Disposed);
  assert!(task_finished.load(Ordering::SeqCst), "fiber task must finish cleanly");
  assert!(disposer_ran.load(Ordering::SeqCst), "provider disposer must not be leaked when dispose() is dropped");
  contender.await_active().await.unwrap();
  assert_eq!(*root.service_named::<&'static str>("cancel_task_svc").unwrap(), "backup");
}

#[tokio::test]
async fn cancel_dispose_during_dependent_release_completes_cleanup_and_wakes_contender() {
  let root = Context::new();
  let disposer_ran = Arc::new(AtomicBool::new(false));
  let dep_disposing = Arc::new(tokio::sync::Notify::new());
  let release_dep = Arc::new(tokio::sync::Notify::new());

  let dr = Arc::clone(&disposer_ran);
  let provider = root
    .use_component(
      Component::new(move |ctx| {
        ctx.provide_named("cancel_dep_svc", Arc::new("primary"))?;
        let dr_c = Arc::clone(&dr);
        ctx.effect(
          move || {
            Ok(EffectOutput::sync(move || {
              dr_c.store(true, Ordering::SeqCst);
              Ok(())
            }))
          },
          Some("provider-disposer"),
        )?;
        Ok(EffectOutput::None)
      })
      .with_name("CancelDepProvider")
      .with_provide(["cancel_dep_svc"]),
    )
    .unwrap();
  provider.await_active().await.unwrap();

  let contender = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide_named("cancel_dep_svc", Arc::new("backup"))?;
        Ok(EffectOutput::None)
      })
      .with_name("CancelDepContender")
      .with_provide(["cancel_dep_svc"]),
    )
    .unwrap();
  assert!(matches!(contender.await_active().await.unwrap_err(), CoreError::AlreadyRegistered { .. }));

  let (dd, rd) = (Arc::clone(&dep_disposing), Arc::clone(&release_dep));
  let dependent = root
    .use_component(
      Component::new(move |_| {
        let (dd_c, rd_c) = (Arc::clone(&dd), Arc::clone(&rd));
        Ok(EffectOutput::async_disposer(move || {
          Box::pin(async move {
            dd_c.notify_one();
            rd_c.notified().await;
            Ok(())
          })
        }))
      })
      .with_name("CancelDepConsumer")
      .with_inject(["cancel_dep_svc"]),
    )
    .unwrap();
  dependent.await_active().await.unwrap();

  let mut dispose_fut = provider.dispose();
  tokio::select! {
    _ = &mut dispose_fut => panic!("dispose should have suspended waiting for dependent release"),
    _ = dep_disposing.notified() => {}
  }
  drop(dispose_fut);

  release_dep.notify_waiters();
  tokio::time::timeout(Duration::from_secs(2), root.flush()).await.expect("flush must complete after cancelled dispose during dependent release");

  assert_eq!(provider.state(), FiberState::Disposed);
  assert!(disposer_ran.load(Ordering::SeqCst), "provider disposer must run even after dispose() future is dropped");
  contender.await_active().await.unwrap();
  assert_eq!(*root.service_named::<&'static str>("cancel_dep_svc").unwrap(), "backup");
}

#[tokio::test]
async fn cancel_dispose_during_async_disposer_completes_cleanup_and_wakes_contender() {
  let root = Context::new();
  let disposer_started = Arc::new(tokio::sync::Notify::new());
  let release_disposer = Arc::new(tokio::sync::Notify::new());
  let async_disposer_finished = Arc::new(AtomicBool::new(false));
  let earlier_disposer_ran = Arc::new(AtomicBool::new(false));

  let (ds, rd, adf, edr) = (Arc::clone(&disposer_started), Arc::clone(&release_disposer), Arc::clone(&async_disposer_finished), Arc::clone(&earlier_disposer_ran));
  let provider = root
    .use_component(
      Component::new(move |ctx| {
        ctx.provide_named("cancel_async_disp_svc", Arc::new("primary"))?;
        let edr_c = Arc::clone(&edr);
        ctx.effect(
          move || {
            Ok(EffectOutput::sync(move || {
              edr_c.store(true, Ordering::SeqCst);
              Ok(())
            }))
          },
          Some("earlier-sync-disposer"),
        )?;
        let (ds_c, rd_c, adf_c) = (Arc::clone(&ds), Arc::clone(&rd), Arc::clone(&adf));
        ctx.effect(
          move || {
            Ok(EffectOutput::async_disposer(move || {
              Box::pin(async move {
                ds_c.notify_one();
                rd_c.notified().await;
                adf_c.store(true, Ordering::SeqCst);
                Ok(())
              })
            }))
          },
          Some("gated-async-disposer"),
        )?;
        Ok(EffectOutput::None)
      })
      .with_name("CancelAsyncDisposerProvider")
      .with_provide(["cancel_async_disp_svc"]),
    )
    .unwrap();
  provider.await_active().await.unwrap();

  let contender = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide_named("cancel_async_disp_svc", Arc::new("backup"))?;
        Ok(EffectOutput::None)
      })
      .with_name("CancelAsyncDisposerContender")
      .with_provide(["cancel_async_disp_svc"]),
    )
    .unwrap();
  assert!(matches!(contender.await_active().await.unwrap_err(), CoreError::AlreadyRegistered { .. }));

  let mut dispose_fut = provider.dispose();
  tokio::select! {
    _ = &mut dispose_fut => panic!("dispose should have suspended on gated async disposer"),
    _ = disposer_started.notified() => {}
  }
  drop(dispose_fut);

  release_disposer.notify_waiters();
  tokio::time::timeout(Duration::from_secs(2), root.flush()).await.expect("flush must complete after cancelled dispose during async disposer");

  assert_eq!(provider.state(), FiberState::Disposed);
  assert!(async_disposer_finished.load(Ordering::SeqCst), "gated async disposer must finish running on driver");
  assert!(earlier_disposer_ran.load(Ordering::SeqCst), "remaining disposers must not be leaked when dispose() is dropped");
  contender.await_active().await.unwrap();
  assert_eq!(*root.service_named::<&'static str>("cancel_async_disp_svc").unwrap(), "backup");
}

#[tokio::test]
async fn dropping_context_reclaims_root_state_and_failed_component_mount_reclaims_config() {
  // 1. Dropping all Context handles after dispose().await reclaims RootState, services, and child configs.
  let (svc_weak, cfg_weak) = {
    let root = Context::new();
    let svc_res = Arc::new(42u64);
    let svc_weak = Arc::downgrade(&svc_res);
    let _svc_disp = root.provide_named("reclaim_svc", svc_res).unwrap();

    let cfg = Arc::new("child-config".to_owned());
    let cfg_weak = Arc::downgrade(&cfg);
    let child = root.use_component_with(Component::with_config::<String, _>(|_ctx, _cfg| Ok(EffectOutput::None)).with_name("reclaim-child"), cfg, FiberOptions::default()).unwrap();
    child.await_active().await.unwrap();
    let child_ctx = child.ctx();

    // Dropping the original root Context while a child Context survives keeps root() valid.
    drop(root);
    drop(child);
    let recovered_root = child_ctx.root();
    assert!(recovered_root.fiber().is_root());
    recovered_root.fiber().dispose().await.unwrap();
    (svc_weak, cfg_weak)
  };
  assert!(svc_weak.upgrade().is_none(), "service resource must be reclaimed after dispose and dropping Context");
  assert!(cfg_weak.upgrade().is_none(), "child config must be reclaimed after dispose and dropping Context");

  // 2. Dropping Context without calling dispose() also breaks the RootState <-> root_fiber cycle.
  let (meta_weak, effect_weak) = {
    let res = Arc::new(99u64);
    let meta_weak = Arc::downgrade(&res);
    let root = Context::new().extend_with("resource", res);
    let eff_res = Arc::new(123u64);
    let effect_weak = Arc::downgrade(&eff_res);
    let _disp = root
      .effect(
        move || {
          let held = Arc::clone(&eff_res);
          Ok(EffectOutput::sync(move || {
            let _ = &held;
            Ok(())
          }))
        },
        Some("held-resource"),
      )
      .unwrap();
    (meta_weak, effect_weak)
  };
  assert!(meta_weak.upgrade().is_none(), "context metadata must be reclaimed without calling dispose()");
  assert!(effect_weak.upgrade().is_none(), "root fiber effect disposer must be reclaimed without calling dispose()");

  // 3. Failed use_component_with (disposed parent and stale generation) reclaims Fiber and config.
  let root = Context::new();
  let parent = root.use_component(noop_component("parent-for-fail-mount")).unwrap();
  parent.await_active().await.unwrap();
  let stale_parent_ctx = parent.ctx();
  parent.restart().unwrap();
  parent.await_active().await.unwrap();

  let stale_cfg = Arc::new("stale-cfg".to_owned());
  let stale_cfg_weak = Arc::downgrade(&stale_cfg);
  let Err(err) = stale_parent_ctx.use_component_with(noop_component("stale-child"), stale_cfg, FiberOptions::default()) else {
    panic!("stale parent context must fail use_component_with");
  };
  assert!(matches!(err, CoreError::StaleContext { .. }), "expected StaleContext, got {err:?}");
  assert!(stale_cfg_weak.upgrade().is_none(), "config must be reclaimed after StaleContext mount failure");

  let disposed_parent_ctx = parent.ctx();
  parent.dispose().await.unwrap();
  let disposed_cfg = Arc::new("disposed-cfg".to_owned());
  let disposed_cfg_weak = Arc::downgrade(&disposed_cfg);
  let Err(err) = disposed_parent_ctx.use_component_with(noop_component("disposed-child"), disposed_cfg, FiberOptions::default()) else {
    panic!("disposed parent context must fail use_component_with");
  };
  assert_eq!(err, CoreError::Disposed);
  assert!(disposed_cfg_weak.upgrade().is_none(), "config must be reclaimed after Disposed mount failure");
}

#[tokio::test]
async fn try_replace_during_unloading_async_disposer_does_not_leak_provider_or_watcher_buckets() {
  let root = Context::new();
  let _dep = root.provide_named("orig_dep", Arc::new(1u32)).unwrap();

  let disposer_started = Arc::new(tokio::sync::Notify::new());
  let release_disposer = Arc::new(tokio::sync::Notify::new());
  let (ds, rd) = (Arc::clone(&disposer_started), Arc::clone(&release_disposer));

  let old_comp = Component::new(move |ctx| {
    ctx.provide_named("orig_prov", Arc::new("v1"))?;
    let (ds_c, rd_c) = (Arc::clone(&ds), Arc::clone(&rd));
    ctx.effect(
      move || {
        Ok(EffectOutput::async_disposer(move || {
          Box::pin(async move {
            ds_c.notify_one();
            rd_c.notified().await;
            Ok(())
          })
        }))
      },
      Some("gated-replace-disposer"),
    )?;
    Ok(EffectOutput::None)
  })
  .with_name("ReplaceDuringUnload")
  .with_inject(["orig_dep"])
  .with_provide(["orig_prov"]);

  let fiber = root.use_component(old_comp.clone()).unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(root.components().provider_bucket_count(), 1);
  assert_eq!(root.components().subscriber_bucket_count(), 1);

  let mut dispose_fut = fiber.dispose();
  tokio::select! {
    _ = &mut dispose_fut => panic!("dispose should suspend on gated async disposer"),
    _ = disposer_started.notified() => {}
  }
  assert_eq!(fiber.state(), FiberState::Unloading);

  let new_comp = Component::new(|ctx| {
    ctx.provide_named("replacement_prov", Arc::new("v2"))?;
    Ok(EffectOutput::None)
  })
  .with_name("ReplaceDuringUnloadV2")
  .with_inject(["replacement_dep"])
  .with_provide(["replacement_prov"]);

  root.components().try_replace(&old_comp, new_comp).unwrap();

  release_disposer.notify_waiters();
  dispose_fut.await.unwrap();
  root.flush().await;

  assert_eq!(fiber.state(), FiberState::Disposed);
  assert_eq!(root.components().provider_bucket_count(), 0, "provider buckets must be empty after unloading fiber finishes");
  assert_eq!(root.components().subscriber_bucket_count(), 0, "watcher buckets must be empty after unloading fiber finishes");
}
