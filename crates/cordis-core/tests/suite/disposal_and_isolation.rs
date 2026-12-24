use crate::common::{
  Counter, EventLog, Flag, Gate, async_disposer, failing_component, gated_dependent, mount, mount_with, noop_component, provide_named_component, push_sync_effect, record_errors, sync_component,
};
use crate::{define_event, define_service};
use cordis_core::{
  AsyncCascadeMode, Component, Context, CoreError, DEFAULT_APPLY_TIMEOUT, DEFAULT_DISPOSE_TIMEOUT, EffectOutput, EventKey, EventOptions, FiberOptions, FiberSnapshot, FiberState, SyncMode,
};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

define_service!(DummyService, "dummy");
define_event!(PingEvent, "test/ping", SyncMode, ());
define_event!(SyncPing, "test/sync-ping", SyncMode, u32);
define_event!(SyncBail, "test/sync-bail", SyncMode, u32, Option<u32>);
define_event!(AsyncCascade, "test/async-cascade", AsyncCascadeMode, u32, u32);

fn push_async_effect<T: Send + Sync + Clone + 'static>(root: &Context, log: &EventLog<T>, value: T, name: &str) -> cordis_core::Disposable {
  let log = log.clone();
  root
    .fiber()
    .effect(
      move || {
        let (log, value) = (log.clone(), value.clone());
        Ok(async_disposer(move || async move {
          log.push(value);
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
  assert!(root.get_service::<DummyService>().is_some());

  assert_eq!(handle.dispose_sync().expect_err("service handle must reject dispose_sync"), CoreError::AsyncDisposalRequired);
  assert!(root.get_service::<DummyService>().is_some());

  handle.dispose().await.unwrap();
  assert!(root.get_service::<DummyService>().is_none());
}

#[tokio::test]
async fn nested_async_disposer_rejects_dispose_sync_without_running_siblings_and_recovers() {
  let root = Context::new();
  let order = EventLog::new();

  let sync_child = push_sync_effect(&root, &order, "sync-child", "sync-child");
  let async_child = push_async_effect(&root, &order, "async-child", "async-child");
  let tail_sync_child = push_sync_effect(&root, &order, "tail-sync-child", "tail-sync-child");
  let composite = root.fiber().effect(move || Ok(EffectOutput::children(vec![sync_child, async_child, tail_sync_child])), Some("composite")).unwrap();

  assert_eq!(composite.dispose_sync().expect_err("composite containing async child must reject dispose_sync"), CoreError::AsyncDisposalRequired);
  assert!(order.is_empty());

  composite.dispose().await.unwrap();
  assert_eq!(order.snapshot(), vec!["tail-sync-child", "async-child", "sync-child"]);
}

#[tokio::test]
async fn sync_only_effect_tree_and_event_listeners_dispose_in_lifo_order() {
  let root = Context::new();
  let order = EventLog::new();
  let hits = Counter::new();

  let child_a = push_sync_effect(&root, &order, "a", "a");
  let h = hits.clone();
  let listener = root
    .on::<PingEvent, _>(
      move |_| {
        h.inc();
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let child_b = push_sync_effect(&root, &order, "b", "b");
  let parent = root.fiber().effect(move || Ok(EffectOutput::children(vec![child_a, listener, child_b])), Some("parent")).unwrap();

  root.emit::<PingEvent>(&()).unwrap();
  assert_eq!(hits.get(), 1);

  parent.dispose_sync().unwrap();
  assert_eq!(order.snapshot(), vec!["b", "a"]);

  root.emit::<PingEvent>(&()).unwrap();
  assert_eq!(hits.get(), 1);
  parent.dispose_sync().unwrap();
}

#[tokio::test]
async fn dispose_sync_succeeds_after_async_child_was_already_disposed() {
  let root = Context::new();
  let ran = Flag::new();
  let r = ran.clone();

  let async_child = root
    .fiber()
    .effect(
      move || {
        let r = r.clone();
        Ok(async_disposer(move || async move {
          r.set();
          Ok(())
        }))
      },
      Some("async-child"),
    )
    .unwrap();

  let async_child_ref = async_child.clone();
  let parent = root.fiber().effect(move || Ok(EffectOutput::children(vec![async_child])), Some("parent")).unwrap();

  async_child_ref.dispose().await.unwrap();
  assert!(ran.get());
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
    for expected in ["failing-plugin", "fiber #", "boom without listener"] {
      assert!(stderr.contains(expected), "expected {expected:?} in stderr, got: {stderr:?}");
    }
    return;
  }

  let root = Context::new();
  let fiber = root.use_component(failing_component("failing-plugin", "boom without listener")).unwrap();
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
  let captured = EventLog::new();
  let captured_cb = captured.clone();

  let err_disp = root
    .on_error(move |report| {
      captured_cb.push(format!("{}: {}", report.fiber.name(), report.error));
      Ok(())
    })
    .unwrap();

  let f1 = root.use_component(failing_component("handled-plugin", "handled error")).unwrap();
  root.flush().await;
  assert_eq!(f1.state(), FiberState::Failed);
  let items = captured.snapshot();
  assert_eq!(items.len(), 1);
  assert!(items[0].starts_with("handled-plugin: handled error (at "), "unexpected captured error: {}", items[0]);

  err_disp.dispose_sync().unwrap();

  let f2 = root.use_component(failing_component("after-dispose-plugin", "unhandled after dispose")).unwrap();
  root.flush().await;
  assert_eq!(f2.state(), FiberState::Failed);
}

#[tokio::test]
async fn report_error_writes_original_and_listener_failure_to_stderr_when_listener_errors() {
  if std::env::var_os(SUBPROCESS_ENV).is_none() {
    let stderr = run_stderr_subprocess("report_error_writes_original_and_listener_failure_to_stderr_when_listener_errors");
    for expected in ["broken-listener-plugin", "original failure", "listener crashed"] {
      assert!(stderr.contains(expected), "expected {expected:?} in stderr, got: {stderr:?}");
    }
    return;
  }

  let root = Context::new();
  let _err_disp = root.on_error(|_report| Err(CoreError::custom("listener crashed"))).unwrap();
  let fiber = root.use_component(failing_component("broken-listener-plugin", "original failure")).unwrap();
  root.flush().await;
  assert_eq!(fiber.state(), FiberState::Failed);
}

#[tokio::test]
async fn component_config_downcast_errors_include_component_name_and_expected_type() {
  struct ExpectedConfig;

  let root = Context::new();
  let captured = record_errors(&root);

  let sync_fiber =
    root.use_component_with(Component::with_config::<ExpectedConfig, _>(|_ctx, _cfg| Ok(EffectOutput::None)).with_name("sync-cfg-plugin"), Arc::new(42u32), FiberOptions::default()).unwrap();
  let async_fiber = root
    .use_component_with(
      Component::with_config_async::<ExpectedConfig, _>(|_ctx, _cfg| Box::pin(async { Ok(EffectOutput::None) })).with_name("async-cfg-plugin"),
      Arc::new("wrong-config".to_owned()),
      FiberOptions::default(),
    )
    .unwrap();

  root.flush().await;
  assert_eq!((sync_fiber.state(), async_fiber.state()), (FiberState::Failed, FiberState::Failed));

  let errors = captured.snapshot();
  assert_eq!(errors.len(), 2, "expected 2 errors, got: {errors:?}");
  let expected_type = std::any::type_name::<ExpectedConfig>();
  assert!(errors[0].contains("sync-cfg-plugin") && errors[0].contains(expected_type), "expected sync component name and type in: {}", errors[0]);
  assert!(errors[1].contains("async-cfg-plugin") && errors[1].contains(expected_type), "expected async component name and type in: {}", errors[1]);
}

#[tokio::test]
async fn fiber_effects_preserve_ascending_metadata_and_lifo_unload_after_leaks_and_disposals() {
  let root = Context::new();
  let fiber = mount(&root, noop_component("lifo-fiber")).await;

  let order = EventLog::new();
  let disposables: Vec<_> = (1..=6usize)
    .map(|i| {
      let ord = order.clone();
      fiber
        .effect(
          move || {
            let ord = ord.clone();
            Ok(EffectOutput::sync(move || {
              ord.push(i);
              Ok(())
            }))
          },
          Some(&format!("e{i}")),
        )
        .unwrap()
    })
    .collect();

  disposables[1].dispose_sync().unwrap();
  fiber.leak(&disposables[4]);

  fiber.dispose().await.unwrap();
  assert_eq!(order.snapshot(), vec![2, 6, 4, 3, 1]);

  disposables[4].dispose_sync().unwrap();
  assert_eq!(order.snapshot(), vec![2, 6, 4, 3, 1, 5]);
}

#[tokio::test]
async fn batched_effect_output_children_leaks_all_children_and_disposes_lifo() {
  let root = Context::new();
  let order = EventLog::new();

  let children: Vec<_> = (0..64usize).map(|i| push_sync_effect(&root, &order, i, &format!("child-{i}"))).collect();
  let parent = root.fiber().effect(move || Ok(EffectOutput::children(children)), Some("batch-parent")).unwrap();

  parent.dispose_sync().unwrap();
  assert_eq!(order.snapshot(), (0..64usize).rev().collect::<Vec<_>>());
}

#[tokio::test]
async fn self_dispose_during_async_apply_disposes_returned_effect_outputs_without_spurious_failure() {
  let root = Context::new();
  let errors = record_errors(&root);

  let sync_ran = Flag::new();
  let sync_cb = sync_ran.clone();
  let f_sync = root
    .use_component(
      Component::new_async(move |ctx| {
        let ran = sync_cb.clone();
        async move {
          ctx.fiber().dispose().await?;
          Ok(EffectOutput::sync(move || {
            ran.set();
            Ok(())
          }))
        }
      })
      .with_name("self-dispose-sync-output"),
    )
    .unwrap();
  assert_eq!(f_sync.settle().await.state(), FiberState::Disposed);
  assert!(sync_ran.get(), "returned EffectOutput::sync must run on mid-apply disposal");

  let async_ran = Flag::new();
  let async_cb = async_ran.clone();
  let f_async = root
    .use_component(
      Component::new_async(move |ctx| {
        let ran = async_cb.clone();
        async move {
          ctx.fiber().dispose().await?;
          Ok(async_disposer(move || async move {
            tokio::task::yield_now().await;
            ran.set();
            Ok(())
          }))
        }
      })
      .with_name("self-dispose-async-output"),
    )
    .unwrap();
  assert_eq!(f_async.settle().await.state(), FiberState::Disposed);
  assert!(async_ran.get(), "returned EffectOutput::async_disposer must run on mid-apply disposal");

  let order = EventLog::new();
  let order_cb = order.clone();
  let f_children = root
    .use_component(
      Component::new_async(move |ctx| {
        let order = order_cb.clone();
        async move {
          let (o1, o2) = (order.clone(), order.clone());
          let c1 = ctx.fiber().effect(
            move || {
              Ok(EffectOutput::sync(move || {
                o1.push("c1");
                Ok(())
              }))
            },
            Some("c1"),
          )?;
          let c2 = ctx.fiber().effect(
            move || {
              Ok(async_disposer(move || async move {
                o2.push("c2");
                Ok(())
              }))
            },
            Some("c2"),
          )?;
          ctx.fiber().dispose().await?;
          Ok(EffectOutput::children(vec![c1, c2]))
        }
      })
      .with_name("self-dispose-children-output"),
    )
    .unwrap();
  assert_eq!(f_children.settle().await.state(), FiberState::Disposed);
  assert_eq!(order.snapshot(), vec!["c2", "c1"], "returned EffectOutput::children must dispose in LIFO order");
  assert!(errors.is_empty(), "unexpected errors during self-disposal: {:?}", errors.snapshot());
}

// ============================================================================
// Iterative synchronous disposal
// ============================================================================

#[test]
fn dispose_sync_handles_deep_nested_chain_iteratively_in_lifo_order() {
  const DEPTH: usize = 2_000;
  let root = Context::new();
  let order = EventLog::new();

  let mut current = push_sync_effect(&root, &order, 0usize, "depth-0");
  for depth in 1..DEPTH {
    let sibling = push_sync_effect(&root, &order, depth, "leaf");
    current = root.fiber().effect(move || Ok(EffectOutput::children(vec![current, sibling])), Some("wrapper")).unwrap();
  }

  current.dispose_sync().unwrap();
  assert_eq!(order.snapshot(), (0..DEPTH).rev().collect::<Vec<_>>());
}

#[test]
fn dispose_sync_nested_tree_preserves_lifo_order_and_deduplicates_handles() {
  let root = Context::new();
  let order = EventLog::new();

  let a1 = push_sync_effect(&root, &order, "a1", "a1");
  let a2 = push_sync_effect(&root, &order, "a2", "a2");
  let branch_a = root.fiber().effect(move || Ok(EffectOutput::children(vec![a1, a2])), Some("branch-a")).unwrap();

  let b1 = push_sync_effect(&root, &order, "b1", "b1");
  let b2 = push_sync_effect(&root, &order, "b2", "b2");
  let b2_dup = b2.clone();
  let branch_b = root.fiber().effect(move || Ok(EffectOutput::children(vec![b1, b2_dup, b2])), Some("branch-b")).unwrap();

  let parent = root.fiber().effect(move || Ok(EffectOutput::children(vec![branch_a, branch_b])), Some("parent")).unwrap();
  parent.dispose_sync().unwrap();
  assert_eq!(order.snapshot(), vec!["b2", "b1", "a2", "a1"]);
}

#[test]
fn dispose_sync_retains_first_error_and_disposes_remaining_nodes() {
  let root = Context::new();
  let order = EventLog::new();

  let make_err = |tag: &'static str, msg: &'static str| {
    let ord = order.clone();
    root
      .fiber()
      .effect(
        move || {
          let ord = ord.clone();
          Ok(EffectOutput::sync(move || {
            ord.push(tag);
            Err(CoreError::custom(msg))
          }))
        },
        Some(tag),
      )
      .unwrap()
  };

  let first_registered = make_err("first-registered", "second-error-in-lifo");
  let middle = make_err("middle", "first-error-in-lifo");
  let last_registered = push_sync_effect(&root, &order, "last-registered", "last-registered");
  let nested = root.fiber().effect(move || Ok(EffectOutput::children(vec![first_registered, middle])), Some("nested")).unwrap();
  let parent = root.fiber().effect(move || Ok(EffectOutput::children(vec![nested, last_registered])), Some("parent")).unwrap();

  let err = parent.dispose_sync().expect_err("expected first LIFO error to be returned");
  assert!(err.to_string().contains("first-error-in-lifo"), "expected first LIFO error, got: {err}");
  assert_eq!(order.snapshot(), vec!["last-registered", "middle", "first-registered"]);
}

#[test]
fn dispose_sync_captures_panics_via_catch_unwind_and_continues_teardown() {
  let root = Context::new();
  let order = EventLog::new();

  let o1 = order.clone();
  let surviving = root
    .fiber()
    .effect(
      move || {
        let ord = o1.clone();
        Ok(EffectOutput::sync(move || {
          ord.push("surviving");
          Err(CoreError::custom("later-error"))
        }))
      },
      Some("surviving"),
    )
    .unwrap();

  let o2 = order.clone();
  let panicking = root
    .fiber()
    .effect(
      move || {
        let ord = o2.clone();
        Ok(EffectOutput::sync(move || {
          ord.push("panicking");
          panic!("disposer exploded");
        }))
      },
      Some("panicking"),
    )
    .unwrap();

  let branch = root.fiber().effect(move || Ok(EffectOutput::children(vec![surviving, panicking])), Some("branch")).unwrap();
  let parent = root.fiber().effect(move || Ok(EffectOutput::children(vec![branch])), Some("parent")).unwrap();

  let msg = parent.dispose_sync().expect_err("panic in sync disposer must be captured as CoreError").to_string();
  assert!(msg.contains("sync disposer") && msg.contains("disposer exploded"), "expected panic error message, got: {msg}");
  assert_eq!(order.snapshot(), vec!["panicking", "surviving"]);
}

#[tokio::test]
async fn dispose_sync_deep_tree_with_pre_disposed_async_child_succeeds() {
  let root = Context::new();
  let order = EventLog::new();

  let async_child = push_async_effect(&root, &order, "async-leaf", "async-leaf");
  let async_ref = async_child.clone();
  let sync_sibling = push_sync_effect(&root, &order, "sync-sibling", "sync-sibling");

  let mut current = root.fiber().effect(move || Ok(EffectOutput::children(vec![async_child, sync_sibling])), Some("mixed-branch")).unwrap();
  for _ in 0..128 {
    current = root.fiber().effect(move || Ok(EffectOutput::children(vec![current])), Some("wrap")).unwrap();
  }

  assert_eq!(current.dispose_sync().expect_err("deep live async child must reject dispose_sync"), CoreError::AsyncDisposalRequired);
  assert!(order.is_empty());

  async_ref.dispose().await.unwrap();
  assert_eq!(order.snapshot(), vec!["async-leaf"]);

  current.dispose_sync().unwrap();
  assert_eq!(order.snapshot(), vec!["async-leaf", "sync-sibling"]);
}

// ============================================================================
// Panic isolation, stale contexts, and apply/dispose timeouts
// ============================================================================

#[tokio::test]
async fn panicking_sync_plugin_rolls_back_partial_effects_and_transitions_to_failed() {
  let root = Context::new();
  let rolled_back = EventLog::new();
  let reported = EventLog::<CoreError>::new();
  let reported_cb = reported.clone();
  root
    .on_error(move |report| {
      reported_cb.push(report.error.clone());
      Ok(())
    })
    .unwrap();

  let rb = rolled_back.clone();
  let fiber = root
    .use_component(
      Component::new(move |ctx| {
        for (i, label) in [(1usize, "partial-1"), (2, "partial-2")] {
          let rb = rb.clone();
          ctx.effect(
            move || {
              Ok(EffectOutput::sync(move || {
                rb.push(i);
                Ok(())
              }))
            },
            Some(label),
          )?;
        }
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
  assert_eq!(rolled_back.snapshot(), vec![2, 1]);
  assert!(reported.snapshot().iter().any(|e| matches!(e, CoreError::Panic(msg) if msg.contains("sync plugin explosion"))));

  let healthy = mount(&root, noop_component("healthy")).await;
  assert_eq!(healthy.state(), FiberState::Active);
}

#[tokio::test]
async fn panicking_async_plugin_rolls_back_partial_effects_and_transitions_to_failed() {
  let root = Context::new();
  let rolled_back = Flag::new();
  let rb = rolled_back.clone();

  let fiber = root
    .use_component(
      Component::new_async(move |ctx| {
        let rb = rb.clone();
        async move {
          ctx.effect(
            move || {
              Ok(EffectOutput::sync(move || {
                rb.set();
                Ok(())
              }))
            },
            Some("async-partial"),
          )?;
          tokio::task::yield_now().await;
          panic!("async plugin explosion");
        }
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
  assert!(rolled_back.get());
}

#[test]
fn panicking_sync_disposer_returns_panic_error_and_runs_siblings_in_lifo() {
  let root = Context::new();
  let order = EventLog::new();

  let d1 = push_sync_effect(&root, &order, 1usize, "d1");
  let o2 = order.clone();
  let d2 = root
    .effect(
      move || {
        Ok(EffectOutput::sync(move || {
          o2.push(2);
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
  assert_eq!(order.snapshot(), vec![3, 2, 1]);
}

#[tokio::test]
async fn panicking_async_disposer_returns_panic_error_and_runs_siblings_in_lifo() {
  let root = Context::new();
  let order = EventLog::new();

  let make_async = |val: usize, should_panic: bool, name: &'static str| {
    let ord = order.clone();
    root
      .effect(
        move || {
          let ord = ord.clone();
          Ok(async_disposer(move || async move {
            ord.push(val);
            if should_panic {
              tokio::task::yield_now().await;
              panic!("async disposer boom");
            }
            Ok(())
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
  assert_eq!(order.snapshot(), vec![3, 2, 1]);
}

#[test]
fn panicking_sync_event_listener_reports_aggregate_error_and_runs_siblings() {
  let root = Context::new();
  let ran = EventLog::new();

  for (id, should_panic) in [(1usize, false), (2, true), (3, false)] {
    let r = ran.clone();
    root
      .on::<SyncPing, _>(
        move |_| {
          r.push(id);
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
  assert_eq!(ran.snapshot(), vec![1, 2, 3]);
  assert_eq!((agg.event.as_str(), agg.errors.len()), (SyncPing::NAME, 1));
  assert!(agg.errors[0].contains("sync listener boom"));
}

#[tokio::test]
async fn panicking_bail_and_cascade_listeners_isolate_panics() {
  let root = Context::new();

  root.on::<SyncBail, _>(|_| panic!("bail boom"), EventOptions::default()).unwrap();
  assert!(matches!(root.bail::<SyncBail, _>(&1).unwrap_err(), CoreError::Panic(m) if m.contains("bail boom")));

  root.on_cascade_async::<AsyncCascade, _>(|_, _| Box::pin(async { panic!("async cascade boom") }), EventOptions::default()).unwrap();
  assert!(matches!(root.cascade_async::<AsyncCascade, _>(Arc::new(1), || Box::pin(async { Ok(1) })).await.unwrap_err(), CoreError::Panic(m) if m.contains("async cascade boom")));
}

#[tokio::test]
async fn stale_context_from_epoch_1_is_rejected_after_fiber_reloads_into_epoch_2() {
  let root = Context::new();
  let captured_ctxs = EventLog::new();
  let captured_cb = captured_ctxs.clone();

  let fiber = mount(
    &root,
    sync_component("reloadable", move |ctx| {
      captured_cb.push(ctx);
      Ok(())
    }),
  )
  .await;
  assert_eq!(fiber.generation(), 1);

  let epoch1_ctx = captured_ctxs.snapshot()[0].clone();
  let epoch1_derived = epoch1_ctx.extend().isolate_named("custom", None);
  assert_eq!((epoch1_ctx.generation(), epoch1_derived.generation()), (1, 1));

  fiber.restart().unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(fiber.generation(), 2);

  let epoch2_ctx = captured_ctxs.snapshot()[1].clone();
  assert_eq!(epoch2_ctx.generation(), 2);

  let setup_ran = Flag::new();
  let setup_ran_cb = setup_ran.clone();
  let err = epoch1_ctx
    .effect(
      move || {
        setup_ran_cb.set();
        Ok(EffectOutput::None)
      },
      Some("stale-effect"),
    )
    .unwrap_err();
  assert!(!setup_ran.get());
  assert!(matches!(err, CoreError::StaleContext { .. }), "got: {err:?}");
  assert!(matches!(epoch1_derived.on::<SyncPing, _>(|_| Ok(()), EventOptions::default()).unwrap_err(), CoreError::StaleContext { .. }));
  assert!(matches!(epoch1_ctx.provide_named("stale_svc", Arc::new(1u32)).unwrap_err(), CoreError::StaleContext { .. }));
  assert!(matches!(epoch1_ctx.use_component(noop_component("stale-child")).expect_err("stale context should not register child component"), CoreError::StaleContext { .. }));

  epoch2_ctx.effect(|| Ok(EffectOutput::None), Some("fresh-effect")).unwrap();
  epoch2_ctx.on::<SyncPing, _>(|_| Ok(()), EventOptions::default()).unwrap();
}

#[tokio::test(start_paused = true)]
async fn apply_timeout_aborts_hung_executor_rolls_back_partial_effects_and_fails() {
  let root = Context::new();
  let partial_cleaned = Flag::new();
  let pc = partial_cleaned.clone();

  let comp = Component::new_async(move |ctx| {
    let pc = pc.clone();
    async move {
      ctx.effect(
        move || {
          Ok(EffectOutput::sync(move || {
            pc.set();
            Ok(())
          }))
        },
        Some("partial-before-hang"),
      )?;
      futures_util::future::pending::<()>().await;
      Ok(EffectOutput::None)
    }
  })
  .with_name("hung-apply");

  let fiber = root.use_component_with(comp, Arc::new(()), FiberOptions { apply_timeout: Some(Duration::from_millis(25)), ..Default::default() }).unwrap();
  let snap = fiber.settle().await;
  assert_eq!(fiber.state(), FiberState::Failed);
  match snap {
    FiberSnapshot::Failed { reason } => assert!(reason.contains("apply timed out"), "unexpected failure reason: {reason}"),
    other => panic!("expected Failed snapshot, got {other:?}"),
  }
  assert!(partial_cleaned.get(), "partial effects registered before timeout must be rolled back");
}

#[tokio::test(start_paused = true)]
async fn dispose_timeout_aborts_hung_disposer_cleans_siblings_and_fails_on_reload() {
  let root = Context::new();
  let sibling_cleaned = Counter::new();
  let sc = sibling_cleaned.clone();

  let comp = sync_component("hung-dispose", move |ctx| {
    let sc = sc.clone();
    ctx.effect(
      move || {
        Ok(EffectOutput::sync(move || {
          sc.inc();
          Ok(())
        }))
      },
      Some("healthy-sibling"),
    )?;
    ctx.effect(
      || {
        Ok(async_disposer(|| async {
          futures_util::future::pending::<()>().await;
          Ok(())
        }))
      },
      Some("hung-disposer"),
    )?;
    Ok(())
  });

  let fiber = mount_with(&root, comp, (), FiberOptions { dispose_timeout: Some(Duration::from_millis(25)), ..Default::default() }).await;

  fiber.restart().unwrap();
  let snap = fiber.settle().await;
  assert_eq!(fiber.state(), FiberState::Failed);
  match snap {
    FiberSnapshot::Failed { reason } => assert!(reason.contains("dispose timed out"), "unexpected failure reason: {reason}"),
    other => panic!("expected Failed snapshot, got {other:?}"),
  }
  assert_eq!(sibling_cleaned.get(), 1);
  assert_eq!((DEFAULT_APPLY_TIMEOUT, DEFAULT_DISPOSE_TIMEOUT), (Duration::from_millis(10_000), Duration::from_millis(10_000)));
}

// ============================================================================
// Inline idle fiber disposal & ephemeral on-demand fiber drivers
// ============================================================================

#[tokio::test]
async fn inline_idle_disposal_runs_on_caller_thread_and_cleans_parent_chain() {
  let root = Context::new();
  let cleaned = Counter::new();
  let fibers: Vec<_> = (0..64usize)
    .map(|i| {
      let c = cleaned.clone();
      root
        .use_component(sync_component(&format!("idle-fiber-{i}"), move |ctx| {
          ctx.on::<PingEvent, _>(|_| Ok(()), EventOptions::default())?;
          let c = c.clone();
          ctx.effect(
            move || {
              Ok(EffectOutput::sync(move || {
                c.inc();
                Ok(())
              }))
            },
            Some("cleanup"),
          )?;
          Ok(())
        }))
        .unwrap()
    })
    .collect();
  root.flush().await;
  assert_eq!(root.listener_count_of::<PingEvent>(), 64);

  for f in &fibers {
    assert_eq!(f.state(), FiberState::Active);
    f.dispose().await.unwrap();
    assert_eq!(f.state(), FiberState::Disposed);
  }
  assert_eq!((cleaned.get(), root.listener_count_of::<PingEvent>()), (64, 0));
  root.flush().await;
}

#[tokio::test]
async fn concurrent_disposal_races_on_idle_and_active_fibers_converge_to_disposed() {
  let root = Context::new();
  let cleanups = Counter::new();
  for _ in 0..16 {
    let c = cleanups.clone();
    let fiber = mount(
      &root,
      sync_component("race-idle", move |ctx| {
        let c = c.clone();
        ctx.effect(
          move || {
            Ok(async_disposer(move || async move {
              tokio::task::yield_now().await;
              c.inc();
              Ok(())
            }))
          },
          Some("async-cleanup"),
        )?;
        Ok(())
      }),
    )
    .await;
    let (r1, r2) = tokio::join!(fiber.clone().dispose(), fiber.clone().dispose());
    r1.unwrap();
    r2.unwrap();
    assert_eq!(fiber.state(), FiberState::Disposed);
  }
  assert_eq!(cleanups.get(), 16);
  root.flush().await;
}

#[tokio::test]
async fn self_dispose_inside_apply_and_parent_dispose_from_child_apply_never_deadlock() {
  let root = Context::new();
  let self_fiber = root
    .use_component(
      Component::new_async(|ctx| async move {
        ctx.fiber().dispose().await?;
        Ok(EffectOutput::None)
      })
      .with_name("self-dispose-apply"),
    )
    .unwrap();
  root.flush().await;
  assert_eq!(self_fiber.state(), FiberState::Disposed);

  let parent = mount(&root, noop_component("parent-target")).await;
  let parent_to_dispose = parent.clone();
  let child = parent
    .ctx()
    .use_component(
      Component::new_async(move |_ctx| {
        let p = parent_to_dispose.clone();
        async move {
          p.dispose().await?;
          Ok(EffectOutput::None)
        }
      })
      .with_name("child-disposes-parent"),
    )
    .unwrap();
  root.flush().await;
  assert_eq!((parent.state(), child.state()), (FiberState::Disposed, FiberState::Disposed));
}

#[tokio::test]
async fn ephemeral_driver_respawns_on_post_rest_update_and_restart() {
  let root = Context::new();
  let (applies, updates) = (Counter::new(), Counter::new());
  let (a, u) = (applies.clone(), updates.clone());

  let comp = Component::with_config::<u32, _>(move |ctx, _cfg| {
    a.inc();
    let u2 = u.clone();
    ctx.fiber().on_update(move |cfg, _next| {
      let u2 = u2.clone();
      Box::pin(async move {
        u2.set(*cfg.downcast::<u32>().expect("u32 config") as usize);
        Ok(())
      })
    })?;
    Ok(EffectOutput::None)
  })
  .with_name("ephemeral-respawn");

  let fiber = mount_with(&root, comp, 1u32, FiberOptions::default()).await;
  assert_eq!(applies.get(), 1);

  fiber.update(Arc::new(42u32)).await.unwrap();
  assert_eq!((updates.get(), fiber.state()), (42, FiberState::Active));

  fiber.restart().unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(applies.get(), 2);

  fiber.dispose().await.unwrap();
  assert_eq!(fiber.state(), FiberState::Disposed);
  root.flush().await;
}

#[tokio::test]
async fn dropping_inline_dispose_future_mid_async_cleanup_hands_off_to_driver_and_flushes() {
  let root = Context::new();
  let gate = Gate::new();
  let g = gate.clone();

  let fiber = mount(
    &root,
    sync_component("cancel-inline-dispose", move |ctx| {
      let g = g.clone();
      ctx.effect(
        move || {
          Ok(async_disposer(move || async move {
            g.notify_entered();
            g.wait_release().await;
            Ok(())
          }))
        },
        Some("gated-disposer"),
      )?;
      Ok(())
    }),
  )
  .await;

  let mut dispose_fut = fiber.dispose();
  tokio::select! {
    _ = &mut dispose_fut => panic!("dispose should have suspended on gated disposer"),
    _ = gate.wait_entered() => {}
  }
  drop(dispose_fut);

  gate.release_one();
  tokio::time::timeout(Duration::from_secs(2), root.flush()).await.expect("flush must not hang after cancelled dispose");
  assert_eq!(fiber.state(), FiberState::Disposed);
}

#[tokio::test]
async fn cancel_dispose_during_pending_task_completes_cleanup_and_wakes_contender() {
  let root = Context::new();
  let gate = Gate::new();
  let (task_finished, disposer_ran) = (Flag::new(), Flag::new());

  let (g, tf, dr) = (gate.clone(), task_finished.clone(), disposer_ran.clone());
  let provider = mount(
    &root,
    sync_component("CancelTaskProvider", move |ctx| {
      ctx.provide_named("cancel_task_svc", Arc::new("primary"))?;
      let dr = dr.clone();
      ctx.effect(
        move || {
          Ok(EffectOutput::sync(move || {
            dr.set();
            Ok(())
          }))
        },
        Some("provider-sync-disposer"),
      )?;
      let (g, tf) = (g.clone(), tf.clone());
      tokio::spawn(ctx.fiber().task(async move {
        g.notify_entered();
        g.wait_release().await;
        tf.set();
      })?);
      Ok(())
    })
    .with_provide(["cancel_task_svc"]),
  )
  .await;
  gate.wait_entered().await;

  let contender = root.use_component(provide_named_component("CancelTaskContender", "cancel_task_svc", "backup").with_provide(["cancel_task_svc"])).unwrap();
  assert!(matches!(contender.await_active().await.unwrap_err(), CoreError::AlreadyRegistered { .. }));

  let mut dispose_fut = provider.dispose();
  tokio::select! {
    _ = &mut dispose_fut => panic!("dispose should have suspended on pending task"),
    _ = tokio::task::yield_now() => {}
  }
  drop(dispose_fut);

  gate.release_all();
  tokio::time::timeout(Duration::from_secs(2), root.flush()).await.expect("flush must complete after cancelled dispose during pending task");

  assert_eq!(provider.state(), FiberState::Disposed);
  assert!(task_finished.get(), "fiber task must finish cleanly");
  assert!(disposer_ran.get(), "provider disposer must not be leaked when dispose() is dropped");
  contender.await_active().await.unwrap();
  assert_eq!(*root.service_named::<&'static str>("cancel_task_svc").unwrap(), "backup");
}

#[tokio::test]
async fn cancel_dispose_during_dependent_release_completes_cleanup_and_wakes_contender() {
  let root = Context::new();
  let (disposer_ran, gate) = (Flag::new(), Gate::new());

  let dr = disposer_ran.clone();
  let provider = mount(
    &root,
    sync_component("CancelDepProvider", move |ctx| {
      ctx.provide_named("cancel_dep_svc", Arc::new("primary"))?;
      let dr = dr.clone();
      ctx.effect(
        move || {
          Ok(EffectOutput::sync(move || {
            dr.set();
            Ok(())
          }))
        },
        Some("provider-disposer"),
      )?;
      Ok(())
    })
    .with_provide(["cancel_dep_svc"]),
  )
  .await;

  let contender = root.use_component(provide_named_component("CancelDepContender", "cancel_dep_svc", "backup").with_provide(["cancel_dep_svc"])).unwrap();
  assert!(matches!(contender.await_active().await.unwrap_err(), CoreError::AlreadyRegistered { .. }));

  let _dependent = mount(&root, gated_dependent("cancel_dep_svc", &gate)).await;

  let mut dispose_fut = provider.dispose();
  tokio::select! {
    _ = &mut dispose_fut => panic!("dispose should have suspended waiting for dependent release"),
    _ = gate.wait_entered() => {}
  }
  drop(dispose_fut);

  gate.release_all();
  tokio::time::timeout(Duration::from_secs(2), root.flush()).await.expect("flush must complete after cancelled dispose during dependent release");

  assert_eq!(provider.state(), FiberState::Disposed);
  assert!(disposer_ran.get(), "provider disposer must run even after dispose() future is dropped");
  contender.await_active().await.unwrap();
  assert_eq!(*root.service_named::<&'static str>("cancel_dep_svc").unwrap(), "backup");
}

#[tokio::test]
async fn cancel_dispose_during_async_disposer_completes_cleanup_and_wakes_contender() {
  let root = Context::new();
  let gate = Gate::new();
  let (async_disposer_finished, earlier_disposer_ran) = (Flag::new(), Flag::new());

  let (g, adf, edr) = (gate.clone(), async_disposer_finished.clone(), earlier_disposer_ran.clone());
  let provider = mount(
    &root,
    sync_component("CancelAsyncDisposerProvider", move |ctx| {
      ctx.provide_named("cancel_async_disp_svc", Arc::new("primary"))?;
      let edr = edr.clone();
      ctx.effect(
        move || {
          Ok(EffectOutput::sync(move || {
            edr.set();
            Ok(())
          }))
        },
        Some("earlier-sync-disposer"),
      )?;
      let (g, adf) = (g.clone(), adf.clone());
      ctx.effect(
        move || {
          Ok(async_disposer(move || async move {
            g.notify_entered();
            g.wait_release().await;
            adf.set();
            Ok(())
          }))
        },
        Some("gated-async-disposer"),
      )?;
      Ok(())
    })
    .with_provide(["cancel_async_disp_svc"]),
  )
  .await;

  let contender = root.use_component(provide_named_component("CancelAsyncDisposerContender", "cancel_async_disp_svc", "backup").with_provide(["cancel_async_disp_svc"])).unwrap();
  assert!(matches!(contender.await_active().await.unwrap_err(), CoreError::AlreadyRegistered { .. }));

  let mut dispose_fut = provider.dispose();
  tokio::select! {
    _ = &mut dispose_fut => panic!("dispose should have suspended on gated async disposer"),
    _ = gate.wait_entered() => {}
  }
  drop(dispose_fut);

  gate.release_all();
  tokio::time::timeout(Duration::from_secs(2), root.flush()).await.expect("flush must complete after cancelled dispose during async disposer");

  assert_eq!(provider.state(), FiberState::Disposed);
  assert!(async_disposer_finished.get(), "gated async disposer must finish running on driver");
  assert!(earlier_disposer_ran.get(), "remaining disposers must not be leaked when dispose() is dropped");
  contender.await_active().await.unwrap();
  assert_eq!(*root.service_named::<&'static str>("cancel_async_disp_svc").unwrap(), "backup");
}

#[tokio::test]
async fn dropping_context_reclaims_root_state_and_failed_component_mount_reclaims_config() {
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

    drop((root, child));
    let recovered_root = child_ctx.root();
    assert!(recovered_root.fiber().is_root());
    recovered_root.fiber().dispose().await.unwrap();
    (svc_weak, cfg_weak)
  };
  assert!(svc_weak.upgrade().is_none(), "service resource must be reclaimed after dispose and dropping Context");
  assert!(cfg_weak.upgrade().is_none(), "child config must be reclaimed after dispose and dropping Context");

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

  let root = Context::new();
  let parent = mount(&root, noop_component("parent-for-fail-mount")).await;
  let stale_parent_ctx = parent.ctx();
  parent.restart().unwrap();
  parent.await_active().await.unwrap();

  let stale_cfg = Arc::new("stale-cfg".to_owned());
  let stale_cfg_weak = Arc::downgrade(&stale_cfg);
  let err = stale_parent_ctx.use_component_with(noop_component("stale-child"), stale_cfg, FiberOptions::default()).expect_err("stale parent context must fail use_component_with");
  assert!(matches!(err, CoreError::StaleContext { .. }), "expected StaleContext, got {err:?}");
  assert!(stale_cfg_weak.upgrade().is_none(), "config must be reclaimed after StaleContext mount failure");

  let disposed_parent_ctx = parent.ctx();
  parent.dispose().await.unwrap();
  let disposed_cfg = Arc::new("disposed-cfg".to_owned());
  let disposed_cfg_weak = Arc::downgrade(&disposed_cfg);
  let err = disposed_parent_ctx.use_component_with(noop_component("disposed-child"), disposed_cfg, FiberOptions::default()).expect_err("disposed parent context must fail use_component_with");
  assert_eq!(err, CoreError::Disposed);
  assert!(disposed_cfg_weak.upgrade().is_none(), "config must be reclaimed after Disposed mount failure");
}

#[tokio::test]
async fn try_replace_during_unloading_async_disposer_does_not_leak_provider_or_watcher_buckets() {
  let root = Context::new();
  let _dep = root.provide_named("orig_dep", Arc::new(1u32)).unwrap();

  let gate = Gate::new();
  let g = gate.clone();

  let old_comp = sync_component("ReplaceDuringUnload", move |ctx| {
    ctx.provide_named("orig_prov", Arc::new("v1"))?;
    let g = g.clone();
    ctx.effect(
      move || {
        Ok(async_disposer(move || async move {
          g.notify_entered();
          g.wait_release().await;
          Ok(())
        }))
      },
      Some("gated-replace-disposer"),
    )?;
    Ok(())
  })
  .with_inject(["orig_dep"])
  .with_provide(["orig_prov"]);

  let fiber = mount(&root, old_comp.clone()).await;
  assert_eq!((root.provider_bucket_count(), root.subscriber_bucket_count()), (1, 1));

  let mut dispose_fut = fiber.dispose();
  tokio::select! {
    _ = &mut dispose_fut => panic!("dispose should suspend on gated async disposer"),
    _ = gate.wait_entered() => {}
  }
  assert_eq!(fiber.state(), FiberState::Unloading);

  let new_comp = provide_named_component("ReplaceDuringUnloadV2", "replacement_prov", "v2").with_inject(["replacement_dep"]).with_provide(["replacement_prov"]);
  root.try_replace(&old_comp, new_comp).unwrap();

  gate.release_all();
  dispose_fut.await.unwrap();
  root.flush().await;

  assert_eq!(fiber.state(), FiberState::Disposed);
  assert_eq!(root.provider_bucket_count(), 0, "provider buckets must be empty after unloading fiber finishes");
  assert_eq!(root.subscriber_bucket_count(), 0, "watcher buckets must be empty after unloading fiber finishes");
}

#[tokio::test]
async fn scoped_on_error_does_not_swallow_root_or_sibling_errors_and_once_fallback_logs_stderr() {
  if std::env::var_os(SUBPROCESS_ENV).is_none() {
    let stderr = run_stderr_subprocess("scoped_on_error_does_not_swallow_root_or_sibling_errors_and_once_fallback_logs_stderr");
    assert!(stderr.contains("root-direct-err"), "root error must fall back to stderr when only child has on_error, got: {stderr:?}");
    assert!(stderr.contains("sibling-boom"), "sibling error must fall back to stderr when only other child has on_error, got: {stderr:?}");
    assert!(!stderr.contains("child-handled-boom"), "child-scoped error must be handled and suppressed from stderr, got: {stderr:?}");
    assert!(stderr.contains("after-once-boom"), "error after consumed once listener must fall back to stderr, got: {stderr:?}");
    assert!(!stderr.contains("first-once-boom"), "first error consumed by once listener must be suppressed from stderr, got: {stderr:?}");
    return;
  }

  let root = Context::new();
  let child_a = root.with_child_scope();
  let child_b = root.with_child_scope();
  let seen_a = EventLog::<String>::new();
  let seen_a_cb = seen_a.clone();

  let d_a = child_a
    .on_error(move |report| {
      seen_a_cb.push(report.error.to_string());
      Ok(())
    })
    .unwrap();

  // Global listener_count_of still reports 1 across scopes.
  assert!(root.has_hooks_of::<cordis_core::ErrorEvent>());
  assert_eq!(root.listener_count_of::<cordis_core::ErrorEvent>(), 1);

  // Root and sibling errors must NOT be swallowed by child_a's on_error.
  root.report_error(CoreError::custom("root-direct-err"));
  let sib = child_b.use_component(failing_component("sibling-plugin", "sibling-boom")).unwrap();
  root.flush().await;
  assert_eq!(sib.state(), FiberState::Failed);
  assert!(seen_a.is_empty(), "child_a listener must not receive root or sibling errors");

  // Descendant error in child_a's scope IS handled by child_a's on_error.
  let sub_a = child_a.use_component(failing_component("child-a-plugin", "child-handled-boom")).unwrap();
  root.flush().await;
  assert_eq!(sub_a.state(), FiberState::Failed);
  assert_eq!(seen_a.len(), 1);
  d_a.dispose_sync().unwrap();

  // A `once` ErrorEvent listener handles the first error; the second falls back to stderr.
  let once_hits = Counter::new();
  let once_hits_cb = once_hits.clone();
  root
    .once::<cordis_core::ErrorEvent, _>(
      move |_| {
        once_hits_cb.inc();
        Ok(())
      },
      cordis_core::EventOptions::default(),
    )
    .unwrap();
  root.report_error(CoreError::custom("first-once-boom"));
  root.report_error(CoreError::custom("after-once-boom"));
  assert_eq!(once_hits.get(), 1);
}
