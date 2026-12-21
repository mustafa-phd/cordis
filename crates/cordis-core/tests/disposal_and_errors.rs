use cordis_core::{
    Component, Context, CoreError, EffectOutput, EventKey, EventOptions, FiberErrorCode,
    FiberOptions, FiberState, Service, SyncMode,
};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

struct DummyService;
impl Service for DummyService {
    const NAME: &'static str = "dummy";
    type Metadata = ();
}

struct PingEvent;
impl EventKey for PingEvent {
    const NAME: &'static str = "test/ping";
    type Mode = SyncMode;
    type Payload = ();
    type Output = ();
}

#[tokio::test]
async fn service_handle_rejects_dispose_sync_and_recovers_with_dispose_await() {
    let root = Context::new();
    let handle = root.provide(Arc::new(DummyService)).unwrap();

    assert!(root.services().get::<DummyService>().is_some());

    let err = handle
        .dispose_sync()
        .expect_err("service handle must reject dispose_sync");
    match err {
        CoreError::Fiber(fe) => assert_eq!(fe.code, FiberErrorCode::AsyncDisposalRequired),
        other => panic!("expected Fiber(AsyncDisposalRequired), got {other:?}"),
    }

    // Service and effect remain intact after rejected dispose_sync.
    assert!(root.services().get::<DummyService>().is_some());
    assert!(!root.fiber().get_effects().is_empty());

    // Subsequent dispose().await performs full teardown and on_finalize.
    handle.dispose().await.unwrap();
    assert!(root.services().get::<DummyService>().is_none());
    assert!(root.fiber().get_effects().is_empty());
}

#[tokio::test]
async fn nested_async_disposer_rejects_dispose_sync_without_running_siblings_and_recovers() {
    let root = Context::new();
    let order = Arc::new(Mutex::new(Vec::new()));

    let o1 = Arc::clone(&order);
    let sync_child = root
        .fiber()
        .effect(
            move || {
                let o = Arc::clone(&o1);
                Ok(EffectOutput::sync(move || {
                    o.lock().unwrap().push("sync-child");
                    Ok(())
                }))
            },
            Some("sync-child"),
        )
        .unwrap();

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

    let o3 = Arc::clone(&order);
    let tail_sync_child = root
        .fiber()
        .effect(
            move || {
                let o = Arc::clone(&o3);
                Ok(EffectOutput::sync(move || {
                    o.lock().unwrap().push("tail-sync-child");
                    Ok(())
                }))
            },
            Some("tail-sync-child"),
        )
        .unwrap();

    let composite = root
        .fiber()
        .effect(
            move || {
                Ok(EffectOutput::children(vec![
                    sync_child,
                    async_child,
                    tail_sync_child,
                ]))
            },
            Some("composite"),
        )
        .unwrap();

    let err = composite
        .dispose_sync()
        .expect_err("composite containing async child must reject dispose_sync");
    match err {
        CoreError::Fiber(fe) => assert_eq!(fe.code, FiberErrorCode::AsyncDisposalRequired),
        other => panic!("expected Fiber(AsyncDisposalRequired), got {other:?}"),
    }

    // No sibling sync disposer ran and composite is still registered on the fiber.
    assert!(order.lock().unwrap().is_empty());
    assert_eq!(root.fiber().get_effects().len(), 1);

    // Subsequent dispose().await runs all children in LIFO order and finalizes.
    composite.dispose().await.unwrap();
    assert_eq!(
        *order.lock().unwrap(),
        vec!["tail-sync-child", "async-child", "sync-child"]
    );
    assert!(root.fiber().get_effects().is_empty());
}

#[tokio::test]
async fn sync_only_effect_tree_and_event_listeners_dispose_in_lifo_order() {
    let root = Context::new();
    let order = Arc::new(Mutex::new(Vec::new()));
    let hits = Arc::new(AtomicUsize::new(0));

    let o1 = Arc::clone(&order);
    let child_a = root
        .fiber()
        .effect(
            move || {
                let o = Arc::clone(&o1);
                Ok(EffectOutput::sync(move || {
                    o.lock().unwrap().push("a");
                    Ok(())
                }))
            },
            Some("a"),
        )
        .unwrap();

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

    let o2 = Arc::clone(&order);
    let child_b = root
        .fiber()
        .effect(
            move || {
                let o = Arc::clone(&o2);
                Ok(EffectOutput::sync(move || {
                    o.lock().unwrap().push("b");
                    Ok(())
                }))
            },
            Some("b"),
        )
        .unwrap();

    let parent = root
        .fiber()
        .effect(
            move || Ok(EffectOutput::children(vec![child_a, listener, child_b])),
            Some("parent"),
        )
        .unwrap();

    root.emit::<PingEvent>(&()).unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    parent.dispose_sync().unwrap();
    assert_eq!(*order.lock().unwrap(), vec!["b", "a"]);
    assert!(root.fiber().get_effects().is_empty());

    // Listener was synchronously unregistered.
    root.emit::<PingEvent>(&()).unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Second dispose_sync is an idempotent no-op.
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
    let parent = root
        .fiber()
        .effect(
            move || Ok(EffectOutput::children(vec![async_child])),
            Some("parent"),
        )
        .unwrap();

    // Dispose the async child first.
    async_child_ref.dispose().await.unwrap();
    assert!(ran.load(Ordering::SeqCst));

    // Parent no longer has any undisposed async disposer, so dispose_sync succeeds.
    parent.dispose_sync().unwrap();
    assert!(root.fiber().get_effects().is_empty());
}

const SUBPROCESS_ENV: &str = "CORDIS_TEST_REPORT_ERROR_SUBPROCESS";

fn run_stderr_subprocess(test_name: &str) -> String {
    let exe = std::env::current_exe().expect("failed to locate test binary");
    let output = Command::new(exe)
        .env(SUBPROCESS_ENV, "1")
        .arg("--exact")
        .arg(test_name)
        .arg("--nocapture")
        .output()
        .expect("failed to spawn test subprocess");
    assert!(
        output.status.success(),
        "subprocess {test_name} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[tokio::test]
async fn report_error_writes_to_stderr_when_no_listener_is_registered() {
    if std::env::var_os(SUBPROCESS_ENV).is_none() {
        let stderr =
            run_stderr_subprocess("report_error_writes_to_stderr_when_no_listener_is_registered");
        assert!(
            stderr.contains("failing-plugin"),
            "expected fiber name in stderr, got: {stderr:?}"
        );
        assert!(
            stderr.contains("fiber #"),
            "expected fiber id in stderr, got: {stderr:?}"
        );
        assert!(
            stderr.contains("boom without listener"),
            "expected error message in stderr, got: {stderr:?}"
        );
        return;
    }

    let root = Context::new();
    let fiber = root
        .use_component(
            Component::new(|_ctx| Err(CoreError::custom("boom without listener")))
                .with_name("failing-plugin"),
        )
        .unwrap();
    root.flush().await;
    assert_eq!(fiber.state(), FiberState::Failed);
}

#[tokio::test]
async fn report_error_suppresses_stderr_when_listener_succeeds_and_falls_back_after_dispose() {
    if std::env::var_os(SUBPROCESS_ENV).is_none() {
        let stderr = run_stderr_subprocess(
            "report_error_suppresses_stderr_when_listener_succeeds_and_falls_back_after_dispose",
        );
        assert!(
            !stderr.contains("handled error"),
            "stderr should be suppressed when on_error succeeds, got: {stderr:?}"
        );
        assert!(
            stderr.contains("after-dispose-plugin") && stderr.contains("unhandled after dispose"),
            "stderr should log error after on_error listener is disposed, got: {stderr:?}"
        );
        return;
    }

    let root = Context::new();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_cb = Arc::clone(&captured);

    let err_disp = root
        .components()
        .on_error(move |report| {
            captured_cb
                .lock()
                .unwrap()
                .push(format!("{}: {}", report.fiber.name(), report.error));
            Ok(())
        })
        .unwrap();

    let f1 = root
        .use_component(
            Component::new(|_ctx| Err(CoreError::custom("handled error")))
                .with_name("handled-plugin"),
        )
        .unwrap();
    root.flush().await;
    assert_eq!(f1.state(), FiberState::Failed);
    {
        let items = captured.lock().unwrap();
        assert_eq!(items.len(), 1);
        assert!(
            items[0].starts_with("handled-plugin: handled error (at "),
            "unexpected captured error: {}",
            items[0]
        );
    }

    // Dispose the on_error listener; subsequent errors must fall back to stderr.
    err_disp.dispose_sync().unwrap();

    let f2 = root
        .use_component(
            Component::new(|_ctx| Err(CoreError::custom("unhandled after dispose")))
                .with_name("after-dispose-plugin"),
        )
        .unwrap();
    root.flush().await;
    assert_eq!(f2.state(), FiberState::Failed);
}

#[tokio::test]
async fn report_error_writes_original_and_listener_failure_to_stderr_when_listener_errors() {
    if std::env::var_os(SUBPROCESS_ENV).is_none() {
        let stderr = run_stderr_subprocess(
            "report_error_writes_original_and_listener_failure_to_stderr_when_listener_errors",
        );
        assert!(
            stderr.contains("broken-listener-plugin"),
            "expected fiber name in stderr, got: {stderr:?}"
        );
        assert!(
            stderr.contains("original failure"),
            "expected original error in stderr, got: {stderr:?}"
        );
        assert!(
            stderr.contains("listener crashed"),
            "expected listener error in stderr, got: {stderr:?}"
        );
        return;
    }

    let root = Context::new();
    let _err_disp = root
        .components()
        .on_error(|_report| Err(CoreError::custom("listener crashed")))
        .unwrap();

    let fiber = root
        .use_component(
            Component::new(|_ctx| Err(CoreError::custom("original failure")))
                .with_name("broken-listener-plugin"),
        )
        .unwrap();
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
        .use_component_with(
            Component::with_config::<ExpectedConfig, _>(|_ctx, _cfg| Ok(EffectOutput::None))
                .with_name("sync-cfg-plugin"),
            Arc::new(42u32),
            FiberOptions::default(),
        )
        .unwrap();

    let async_fiber = root
        .components()
        .use_component_with(
            Component::with_config_async::<ExpectedConfig, _>(|_ctx, _cfg| {
                Box::pin(async { Ok(EffectOutput::None) })
            })
            .with_name("async-cfg-plugin"),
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

    assert!(
        errors[0].contains("sync-cfg-plugin") && errors[0].contains(expected_type),
        "expected sync component name and type in: {}",
        errors[0]
    );
    assert!(
        errors[1].contains("async-cfg-plugin") && errors[1].contains(expected_type),
        "expected async component name and type in: {}",
        errors[1]
    );
}

#[tokio::test]
async fn fiber_effects_preserve_ascending_metadata_and_lifo_unload_after_leaks_and_disposals() {
    let root = Context::new();
    let fiber = root
        .use_component(Component::new(|_ctx| Ok(EffectOutput::None)).with_name("lifo-fiber"))
        .unwrap();
    root.flush().await;
    assert_eq!(fiber.state(), FiberState::Active);

    let order = Arc::new(Mutex::new(Vec::<usize>::new()));
    let mut disposables = Vec::new();
    for i in 1..=6 {
        let ord = Arc::clone(&order);
        let label = format!("e{i}");
        let d = fiber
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
            .unwrap();
        disposables.push(d);
    }

    let labels: Vec<Option<String>> = fiber
        .get_effects()
        .into_iter()
        .map(|meta| meta.label)
        .collect();
    assert_eq!(
        labels,
        vec![
            Some("e1".to_owned()),
            Some("e2".to_owned()),
            Some("e3".to_owned()),
            Some("e4".to_owned()),
            Some("e5".to_owned()),
            Some("e6".to_owned()),
        ]
    );

    // Manually dispose e2 and leak e5 out of order.
    disposables[1].dispose_sync().unwrap();
    fiber.leak(&disposables[4]);

    let remaining_labels: Vec<Option<String>> = fiber
        .get_effects()
        .into_iter()
        .map(|meta| meta.label)
        .collect();
    assert_eq!(
        remaining_labels,
        vec![
            Some("e1".to_owned()),
            Some("e3".to_owned()),
            Some("e4".to_owned()),
            Some("e6".to_owned()),
        ]
    );

    // Unloading the fiber disposes remaining effects in strict LIFO order (6, 4, 3, 1),
    // skipping the leaked e5.
    fiber.dispose().await.unwrap();
    assert_eq!(*order.lock().unwrap(), vec![2, 6, 4, 3, 1]);

    // Leaked e5 can still be disposed manually afterwards.
    disposables[4].dispose_sync().unwrap();
    assert_eq!(*order.lock().unwrap(), vec![2, 6, 4, 3, 1, 5]);
}

#[tokio::test]
async fn batched_effect_output_children_leaks_all_children_and_disposes_lifo() {
    let root = Context::new();
    let order = Arc::new(Mutex::new(Vec::<usize>::new()));

    let mut children = Vec::with_capacity(64);
    for i in 0..64usize {
        let ord = Arc::clone(&order);
        let label = format!("child-{i}");
        let d = root
            .fiber()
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
            .unwrap();
        children.push(d);
    }
    assert_eq!(root.fiber().get_effects().len(), 64);

    let parent = root
        .fiber()
        .effect(
            move || Ok(EffectOutput::children(children)),
            Some("batch-parent"),
        )
        .unwrap();

    // All 64 children were detached from the fiber's top-level disposables in one batch
    // and replaced by the single parent entry.
    let effects = root.fiber().get_effects();
    assert_eq!(effects.len(), 1);
    assert_eq!(effects[0].label.as_deref(), Some("batch-parent"));
    assert_eq!(effects[0].children.len(), 64);

    parent.dispose_sync().unwrap();
    assert!(root.fiber().get_effects().is_empty());
    assert_eq!(
        *order.lock().unwrap(),
        (0..64usize).rev().collect::<Vec<_>>()
    );
}

#[test]
fn dispose_sync_handles_deep_nested_chain_iteratively_in_lifo_order() {
    const DEPTH: usize = 2_000;
    let root = Context::new();
    let order = Arc::new(Mutex::new(Vec::with_capacity(DEPTH)));

    let leaf_order = Arc::clone(&order);
    let mut current = root
        .fiber()
        .effect(
            move || {
                let ord = Arc::clone(&leaf_order);
                Ok(EffectOutput::sync(move || {
                    ord.lock().unwrap().push(0);
                    Ok(())
                }))
            },
            Some("depth-0"),
        )
        .unwrap();

    for depth in 1..DEPTH {
        let ord = Arc::clone(&order);
        let sibling = root
            .fiber()
            .effect(
                move || {
                    let ord = Arc::clone(&ord);
                    Ok(EffectOutput::sync(move || {
                        ord.lock().unwrap().push(depth);
                        Ok(())
                    }))
                },
                Some("leaf"),
            )
            .unwrap();
        current = root
            .fiber()
            .effect(
                move || Ok(EffectOutput::children(vec![current, sibling])),
                Some("wrapper"),
            )
            .unwrap();
    }

    current.dispose_sync().unwrap();
    assert!(root.fiber().get_effects().is_empty());

    let recorded = order.lock().unwrap();
    let expected: Vec<usize> = (0..DEPTH).rev().collect();
    assert_eq!(*recorded, expected);
}

#[test]
fn dispose_sync_nested_tree_preserves_lifo_order_and_deduplicates_handles() {
    let root = Context::new();
    let order = Arc::new(Mutex::new(Vec::new()));

    let make_sync = |name: &'static str| {
        let ord = Arc::clone(&order);
        root.fiber()
            .effect(
                move || {
                    let ord = Arc::clone(&ord);
                    Ok(EffectOutput::sync(move || {
                        ord.lock().unwrap().push(name);
                        Ok(())
                    }))
                },
                Some(name),
            )
            .unwrap()
    };

    let a1 = make_sync("a1");
    let a2 = make_sync("a2");
    let branch_a = root
        .fiber()
        .effect(
            move || Ok(EffectOutput::children(vec![a1, a2])),
            Some("branch-a"),
        )
        .unwrap();

    let b1 = make_sync("b1");
    let b2 = make_sync("b2");
    let b2_dup = b2.clone();
    let branch_b = root
        .fiber()
        .effect(
            move || Ok(EffectOutput::children(vec![b1, b2_dup, b2])),
            Some("branch-b"),
        )
        .unwrap();

    let parent = root
        .fiber()
        .effect(
            move || Ok(EffectOutput::children(vec![branch_a, branch_b])),
            Some("parent"),
        )
        .unwrap();

    parent.dispose_sync().unwrap();
    assert!(root.fiber().get_effects().is_empty());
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

    let o3 = Arc::clone(&order);
    let last_registered = root
        .fiber()
        .effect(
            move || {
                let ord = Arc::clone(&o3);
                Ok(EffectOutput::sync(move || {
                    ord.lock().unwrap().push("last-registered");
                    Ok(())
                }))
            },
            Some("last-registered"),
        )
        .unwrap();

    let nested = root
        .fiber()
        .effect(
            move || Ok(EffectOutput::children(vec![first_registered, middle])),
            Some("nested"),
        )
        .unwrap();

    let parent = root
        .fiber()
        .effect(
            move || Ok(EffectOutput::children(vec![nested, last_registered])),
            Some("parent"),
        )
        .unwrap();

    let err = parent
        .dispose_sync()
        .expect_err("expected first LIFO error to be returned");
    assert!(
        err.to_string().contains("first-error-in-lifo"),
        "expected first LIFO error, got: {err}"
    );
    assert_eq!(
        *order.lock().unwrap(),
        vec!["last-registered", "middle", "first-registered"]
    );
    assert!(root.fiber().get_effects().is_empty());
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

    let branch = root
        .fiber()
        .effect(
            move || Ok(EffectOutput::children(vec![surviving, panicking])),
            Some("branch"),
        )
        .unwrap();

    let parent = root
        .fiber()
        .effect(
            move || Ok(EffectOutput::children(vec![branch])),
            Some("parent"),
        )
        .unwrap();

    let err = parent
        .dispose_sync()
        .expect_err("panic in sync disposer must be captured as CoreError");
    let msg = err.to_string();
    assert!(
        msg.contains("sync disposer") && msg.contains("disposer exploded"),
        "expected panic error message, got: {msg}"
    );
    assert_eq!(*order.lock().unwrap(), vec!["panicking", "surviving"]);
    assert!(root.fiber().get_effects().is_empty());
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

    let o_sync = Arc::clone(&order);
    let sync_sibling = root
        .fiber()
        .effect(
            move || {
                let ord = Arc::clone(&o_sync);
                Ok(EffectOutput::sync(move || {
                    ord.lock().unwrap().push("sync-sibling");
                    Ok(())
                }))
            },
            Some("sync-sibling"),
        )
        .unwrap();

    let mut current = root
        .fiber()
        .effect(
            move || Ok(EffectOutput::children(vec![async_child, sync_sibling])),
            Some("mixed-branch"),
        )
        .unwrap();

    for _ in 0..128 {
        current = root
            .fiber()
            .effect(
                move || Ok(EffectOutput::children(vec![current])),
                Some("wrap"),
            )
            .unwrap();
    }

    // While the async child is still active, dispose_sync rejects without running sync_sibling.
    let err = current
        .dispose_sync()
        .expect_err("deep live async child must reject dispose_sync");
    match err {
        CoreError::Fiber(fe) => assert_eq!(fe.code, FiberErrorCode::AsyncDisposalRequired),
        other => panic!("expected Fiber(AsyncDisposalRequired), got {other:?}"),
    }
    assert!(order.lock().unwrap().is_empty());
    assert_eq!(root.fiber().get_effects().len(), 1);

    // Pre-dispose the deep async child asynchronously.
    async_ref.dispose().await.unwrap();
    assert_eq!(*order.lock().unwrap(), vec!["async-leaf"]);

    // Now dispose_sync skips the pre-disposed async child and disposes the remaining sync subtree.
    current.dispose_sync().unwrap();
    assert_eq!(*order.lock().unwrap(), vec!["async-leaf", "sync-sibling"]);
    assert!(root.fiber().get_effects().is_empty());
}
