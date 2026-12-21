use cordis_core::{Component, Context, CoreError, EffectOutput, FiberState, Service, Spawner};
use futures_util::future::{BoxFuture, join};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct DbService {
    name: &'static str,
}

impl Service for DbService {
    const NAME: &'static str = "db";
    type Metadata = ();
}

#[tokio::test]
async fn shutdown_runs_lifo_hooks_propagates_signal_and_keeps_services_alive_until_teardown() {
    let ctx = Context::new();
    let log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    // Register a child component that provides `db` and registers both shutdown hooks.
    let log_for_comp = Arc::clone(&log);
    let comp = Component::new(move |c| {
        c.provide(Arc::new(DbService { name: "primary" }))?;

        let log1 = Arc::clone(&log_for_comp);
        let c_before = c.clone();
        c.before_shutdown(move |sig| {
            let sig = sig.map(str::to_owned);
            async move {
                let db_alive = c_before.get_service::<DbService>().is_some();
                log1.lock()
                    .unwrap()
                    .push(format!("before:db:{sig:?}:alive={db_alive}"));
                Ok(())
            }
        })?;

        let log2 = Arc::clone(&log_for_comp);
        let c_after = c.clone();
        c.on_shutdown(move |sig| {
            let sig = sig.map(str::to_owned);
            async move {
                let db_alive = c_after.get_service::<DbService>().is_some();
                log2.lock()
                    .unwrap()
                    .push(format!("on:db:{sig:?}:alive={db_alive}"));
                Ok(())
            }
        })?;

        let log_dispose = Arc::clone(&log_for_comp);
        Ok(EffectOutput::sync(move || {
            log_dispose.lock().unwrap().push("dispose:db".to_owned());
            Ok(())
        }))
    })
    .with_name("db-plugin");

    let db_fiber = ctx.use_component(comp).unwrap();
    db_fiber.settle().await;
    assert_eq!(db_fiber.state(), FiberState::Active);

    // Register a second set of hooks after `db-plugin` so LIFO runs them first in each phase.
    let log_b2 = Arc::clone(&log);
    let ctx_b2 = ctx.clone();
    ctx.before_shutdown(move |sig| {
        let sig = sig.map(str::to_owned);
        async move {
            let db_name = ctx_b2
                .get_service::<DbService>()
                .map(|svc| svc.name)
                .unwrap_or("missing");
            log_b2
                .lock()
                .unwrap()
                .push(format!("before:second:{sig:?}:db={db_name}"));
            Ok(())
        }
    })
    .unwrap();

    let log_o2 = Arc::clone(&log);
    let ctx_o2 = ctx.clone();
    ctx.on_shutdown(move |sig| {
        let sig = sig.map(str::to_owned);
        async move {
            let db_alive = ctx_o2.get_service::<DbService>().is_some();
            log_o2
                .lock()
                .unwrap()
                .push(format!("on:second:{sig:?}:alive={db_alive}"));
            Ok(())
        }
    })
    .unwrap();

    ctx.shutdown(Some("SIGTERM")).await.unwrap();
    assert_eq!(db_fiber.state(), FiberState::Disposed);
    assert!(ctx.get_service::<DbService>().is_none());

    let events = log.lock().unwrap().clone();
    assert_eq!(
        events,
        vec![
            "before:second:Some(\"SIGTERM\"):db=primary",
            "before:db:Some(\"SIGTERM\"):alive=true",
            "dispose:db",
            "on:second:Some(\"SIGTERM\"):alive=false",
            "on:db:Some(\"SIGTERM\"):alive=false",
        ]
    );
}

#[tokio::test]
async fn fiber_unload_and_manual_dispose_remove_hooks_in_o1_without_stale_callbacks() {
    let ctx = Context::new();
    let executed: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    // Register and manually dispose a hook (tests O(1) removal and slot reuse).
    let exec_manual = Arc::clone(&executed);
    let manual_disp = ctx
        .before_shutdown(move |_| async move {
            exec_manual.lock().unwrap().push("manual".to_owned());
            Ok(())
        })
        .unwrap();
    manual_disp.dispose_sync().unwrap();
    // Repeated disposal must be an idempotent no-op.
    manual_disp.dispose_sync().unwrap();

    // Register hooks from a hot-reloaded child fiber that unloads before shutdown.
    let exec_ephemeral = Arc::clone(&executed);
    let ephemeral = Component::new(move |c| {
        let e1 = Arc::clone(&exec_ephemeral);
        c.before_shutdown(move |_| async move {
            e1.lock().unwrap().push("ephemeral:before".to_owned());
            Ok(())
        })?;
        let e2 = Arc::clone(&exec_ephemeral);
        c.on_shutdown(move |_| async move {
            e2.lock().unwrap().push("ephemeral:on".to_owned());
            Ok(())
        })?;
        Ok(EffectOutput::None)
    })
    .with_name("ephemeral");
    let ephemeral_fiber = ctx.use_component(ephemeral).unwrap();
    ephemeral_fiber.settle().await;
    assert_eq!(ephemeral_fiber.state(), FiberState::Active);
    ephemeral_fiber.dispose().await.unwrap();
    assert_eq!(ephemeral_fiber.state(), FiberState::Disposed);

    // Register a surviving hook reusing the freed slot to verify ABA safety.
    let exec_surviving = Arc::clone(&executed);
    ctx.before_shutdown(move |sig| {
        let sig = sig.map(str::to_owned);
        async move {
            exec_surviving
                .lock()
                .unwrap()
                .push(format!("surviving:{sig:?}"));
            Ok(())
        }
    })
    .unwrap();

    // Registering on a disposed fiber must fail.
    let disposed_ctx = ephemeral_fiber.ctx();
    assert!(disposed_ctx.before_shutdown(|_| async { Ok(()) }).is_err());
    assert!(disposed_ctx.on_shutdown(|_| async { Ok(()) }).is_err());

    ctx.shutdown(Some("SIGINT")).await.unwrap();
    assert_eq!(
        *executed.lock().unwrap(),
        vec!["surviving:Some(\"SIGINT\")"]
    );
}

#[tokio::test]
async fn shutdown_isolates_errors_and_sync_async_panics_into_aggregate_error() {
    let ctx = Context::new();
    let executed: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));

    let e1 = Arc::clone(&executed);
    ctx.before_shutdown(move |_| async move {
        e1.lock().unwrap().push("before:first");
        Ok(())
    })
    .unwrap();

    let e2 = Arc::clone(&executed);
    ctx.before_shutdown(move |_| async move {
        e2.lock().unwrap().push("before:async_panic");
        panic!("async boom");
    })
    .unwrap();

    let e3 = Arc::clone(&executed);
    ctx.before_shutdown(
        move |_| -> futures_util::future::BoxFuture<'static, Result<(), CoreError>> {
            e3.lock().unwrap().push("before:sync_panic");
            panic!("sync boom");
        },
    )
    .unwrap();

    let e4 = Arc::clone(&executed);
    ctx.before_shutdown(move |_| async move {
        e4.lock().unwrap().push("before:err");
        Err(CoreError::custom("flush failed"))
    })
    .unwrap();

    let e5 = Arc::clone(&executed);
    ctx.on_shutdown(move |_| async move {
        e5.lock().unwrap().push("on:first");
        Ok(())
    })
    .unwrap();

    let e6 = Arc::clone(&executed);
    ctx.on_shutdown(move |_| async move {
        e6.lock().unwrap().push("on:err");
        Err(CoreError::custom("close failed"))
    })
    .unwrap();

    let err = ctx
        .shutdown(None)
        .await
        .expect_err("expected AggregateError");
    match err {
        CoreError::Aggregate(agg) => {
            assert_eq!(agg.event, "shutdown");
            assert_eq!(agg.errors.len(), 4);
            assert!(agg.errors.iter().any(|m| m.contains("flush failed")));
            assert!(agg.errors.iter().any(|m| m.contains("sync boom")));
            assert!(agg.errors.iter().any(|m| m.contains("async boom")));
            assert!(agg.errors.iter().any(|m| m.contains("close failed")));
        }
        other => panic!("expected CoreError::Aggregate, got {other:?}"),
    }

    // All remaining hooks ran despite errors and panics.
    assert_eq!(
        *executed.lock().unwrap(),
        vec![
            "before:err",
            "before:sync_panic",
            "before:async_panic",
            "before:first",
            "on:err",
            "on:first",
        ]
    );
}

#[tokio::test]
async fn shutdown_enforces_bounded_phase_timeout_with_custom_sleep() {
    let ctx = Context::new();
    ctx.set_dispose_timeout(Some(Duration::from_millis(25)));
    let sleep_calls = Arc::new(AtomicUsize::new(0));
    let sleep_calls_for_fn = Arc::clone(&sleep_calls);
    ctx.set_sleep(Some(Arc::new(move |dur| {
        sleep_calls_for_fn.fetch_add(1, Ordering::SeqCst);
        Box::pin(tokio::time::sleep(dur))
    })));

    let on_shutdown_ran = Arc::new(AtomicBool::new(false));
    let on_flag = Arc::clone(&on_shutdown_ran);
    ctx.on_shutdown(move |_| async move {
        on_flag.store(true, Ordering::SeqCst);
        Ok(())
    })
    .unwrap();

    // Hanging `before_shutdown` hook should time out, yet teardown and `on_shutdown` still execute.
    ctx.before_shutdown(|_| async {
        futures_util::future::pending::<()>().await;
        Ok(())
    })
    .unwrap();

    let err = ctx
        .shutdown(Some("SIGTERM"))
        .await
        .expect_err("expected phase timeout");
    match err {
        CoreError::Aggregate(agg) => {
            assert_eq!(agg.event, "shutdown");
            assert!(
                agg.errors
                    .iter()
                    .any(|m| m.contains("before_shutdown") && m.contains("timed out")),
                "unexpected errors: {:?}",
                agg.errors
            );
        }
        other => panic!("expected CoreError::Aggregate, got {other:?}"),
    }
    assert!(sleep_calls.load(Ordering::SeqCst) >= 1);
    assert!(
        on_shutdown_ran.load(Ordering::SeqCst),
        "on_shutdown must still execute after before_shutdown times out"
    );
}

#[tokio::test]
async fn concurrent_and_repeated_shutdown_calls_are_single_flight_and_idempotent() {
    let ctx = Context::new();
    let before_count = Arc::new(AtomicUsize::new(0));
    let on_count = Arc::new(AtomicUsize::new(0));

    let bc = Arc::clone(&before_count);
    ctx.before_shutdown(move |_| async move {
        bc.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(20)).await;
        Ok(())
    })
    .unwrap();

    let oc = Arc::clone(&on_count);
    ctx.on_shutdown(move |_| async move {
        oc.fetch_add(1, Ordering::SeqCst);
        Ok(())
    })
    .unwrap();

    let (r1, r2) = join(ctx.shutdown(Some("SIGTERM")), ctx.shutdown(Some("SIGINT"))).await;
    assert!(r1.is_ok());
    assert!(r2.is_ok());

    // Subsequent call after completion must also be idempotent.
    let r3 = ctx.shutdown(None).await;
    assert!(r3.is_ok());

    assert_eq!(before_count.load(Ordering::SeqCst), 1);
    assert_eq!(on_count.load(Ordering::SeqCst), 1);
}

struct TokioSpawner;

impl Spawner for TokioSpawner {
    fn spawn(&self, fut: BoxFuture<'static, ()>) {
        tokio::spawn(fut);
    }
}

#[tokio::test]
async fn reentrant_shutdown_in_before_shutdown_returns_immediately_and_runs_siblings_lifo() {
    let ctx = Context::new();
    ctx.set_dispose_timeout(None);
    let log: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));

    let log_first = Arc::clone(&log);
    ctx.before_shutdown(move |_| async move {
        log_first.lock().unwrap().push("before:first");
        Ok(())
    })
    .unwrap();

    let log_second = Arc::clone(&log);
    let ctx_nested = ctx.clone();
    ctx.before_shutdown(move |_| async move {
        log_second.lock().unwrap().push("before:second:enter");
        ctx_nested.shutdown(None).await?;
        log_second.lock().unwrap().push("before:second:exit");
        Ok(())
    })
    .unwrap();

    let log_on = Arc::clone(&log);
    ctx.on_shutdown(move |_| async move {
        log_on.lock().unwrap().push("on:hook");
        Ok(())
    })
    .unwrap();

    let res = tokio::time::timeout(Duration::from_secs(2), ctx.shutdown(Some("SIGTERM")))
        .await
        .expect("re-entrant before_shutdown must not deadlock");
    assert!(res.is_ok(), "unexpected error: {res:?}");
    assert_eq!(
        *log.lock().unwrap(),
        vec![
            "before:second:enter",
            "before:second:exit",
            "before:first",
            "on:hook",
        ]
    );
}

#[tokio::test]
async fn reentrant_shutdown_in_phase2_async_effect_disposer_returns_immediately() {
    for use_external_spawner in [false, true] {
        let ctx = if use_external_spawner {
            Context::with_spawner(Arc::new(TokioSpawner))
        } else {
            Context::new()
        };
        ctx.set_dispose_timeout(None);
        let log: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));

        let log_comp = Arc::clone(&log);
        let comp = Component::new(move |c| {
            let c_dispose = c.clone();
            let log_d = Arc::clone(&log_comp);
            Ok(EffectOutput::async_disposer(move || {
                Box::pin(async move {
                    log_d.lock().unwrap().push("dispose:enter");
                    c_dispose.shutdown(None).await?;
                    log_d.lock().unwrap().push("dispose:exit");
                    Ok(())
                })
            }))
        })
        .with_name("reentrant-disposer");

        let fiber = ctx.use_component(comp).unwrap();
        fiber.settle().await;
        assert_eq!(fiber.state(), FiberState::Active);

        let log_on = Arc::clone(&log);
        ctx.on_shutdown(move |_| async move {
            log_on.lock().unwrap().push("on:hook");
            Ok(())
        })
        .unwrap();

        let res = tokio::time::timeout(Duration::from_secs(2), ctx.shutdown(None))
            .await
            .expect("re-entrant Phase 2 async disposer must not deadlock");
        assert!(res.is_ok(), "unexpected error: {res:?}");
        assert_eq!(fiber.state(), FiberState::Disposed);
        assert_eq!(
            *log.lock().unwrap(),
            vec!["dispose:enter", "dispose:exit", "on:hook"]
        );
    }
}

#[tokio::test]
async fn reentrant_shutdown_in_phase2_teardown_closure_returns_immediately() {
    let ctx = Context::new();
    ctx.set_dispose_timeout(None);
    let log: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));

    let log_before = Arc::clone(&log);
    ctx.before_shutdown(move |_| async move {
        log_before.lock().unwrap().push("before:hook");
        Ok(())
    })
    .unwrap();

    let log_on = Arc::clone(&log);
    ctx.on_shutdown(move |_| async move {
        log_on.lock().unwrap().push("on:hook");
        Ok(())
    })
    .unwrap();

    let ctx_teardown = ctx.clone();
    let log_teardown = Arc::clone(&log);
    let root_fiber = ctx.root().fiber().clone();
    let res = tokio::time::timeout(
        Duration::from_secs(2),
        ctx.shutdown_with_teardown(Some("SIGTERM"), move || async move {
            log_teardown.lock().unwrap().push("teardown:enter");
            ctx_teardown.shutdown(None).await?;
            root_fiber.dispose().await?;
            log_teardown.lock().unwrap().push("teardown:exit");
            Ok(())
        }),
    )
    .await
    .expect("re-entrant Phase 2 teardown closure must not deadlock");
    assert!(res.is_ok(), "unexpected error: {res:?}");
    assert_eq!(
        *log.lock().unwrap(),
        vec!["before:hook", "teardown:enter", "teardown:exit", "on:hook"]
    );
}

#[tokio::test]
async fn reentrant_shutdown_in_on_shutdown_returns_immediately_and_runs_siblings_lifo() {
    let ctx = Context::new();
    ctx.set_dispose_timeout(None);
    let log: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));

    let log_first = Arc::clone(&log);
    ctx.on_shutdown(move |_| async move {
        log_first.lock().unwrap().push("on:first");
        Ok(())
    })
    .unwrap();

    let log_second = Arc::clone(&log);
    let ctx_nested = ctx.clone();
    ctx.on_shutdown(move |_| async move {
        log_second.lock().unwrap().push("on:second:enter");
        ctx_nested.shutdown(None).await?;
        log_second.lock().unwrap().push("on:second:exit");
        Ok(())
    })
    .unwrap();

    let res = tokio::time::timeout(Duration::from_secs(2), ctx.shutdown(None))
        .await
        .expect("re-entrant on_shutdown must not deadlock");
    assert!(res.is_ok(), "unexpected error: {res:?}");
    assert_eq!(
        *log.lock().unwrap(),
        vec!["on:second:enter", "on:second:exit", "on:first"]
    );
}

#[tokio::test]
async fn stalled_phase2_teardown_times_out_and_still_runs_on_shutdown_hooks() {
    let ctx = Context::new();
    ctx.set_dispose_timeout(Some(Duration::from_millis(25)));

    let on_shutdown_ran = Arc::new(AtomicBool::new(false));
    let on_flag = Arc::clone(&on_shutdown_ran);
    ctx.on_shutdown(move |_| async move {
        on_flag.store(true, Ordering::SeqCst);
        Ok(())
    })
    .unwrap();

    let err = tokio::time::timeout(
        Duration::from_secs(2),
        ctx.shutdown_with_teardown(Some("SIGTERM"), || async {
            futures_util::future::pending::<()>().await;
            Ok(())
        }),
    )
    .await
    .expect("stalled Phase 2 teardown must time out")
    .expect_err("expected AggregateError with teardown timeout");

    match err {
        CoreError::Aggregate(agg) => {
            assert_eq!(agg.event, "shutdown");
            assert!(
                agg.errors
                    .iter()
                    .any(|m| m.contains("teardown") && m.contains("timed out")),
                "unexpected errors: {:?}",
                agg.errors
            );
        }
        other => panic!("expected CoreError::Aggregate, got {other:?}"),
    }
    assert!(
        on_shutdown_ran.load(Ordering::SeqCst),
        "on_shutdown must still execute after Phase 2 teardown times out"
    );
}

#[tokio::test]
async fn shutdown_independent_second_context_from_hook_runs_all_three_phases() {
    let ctx1 = Context::new();
    let ctx2 = Context::new();
    ctx1.set_dispose_timeout(None);
    ctx2.set_dispose_timeout(None);
    let log: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));

    let log_comp2 = Arc::clone(&log);
    let comp2 = Component::new(move |_| {
        let log_d = Arc::clone(&log_comp2);
        Ok(EffectOutput::sync(move || {
            log_d.lock().unwrap().push("ctx2:dispose");
            Ok(())
        }))
    })
    .with_name("ctx2-comp");
    let fiber2 = ctx2.use_component(comp2).unwrap();
    fiber2.settle().await;
    assert_eq!(fiber2.state(), FiberState::Active);

    let log_b2 = Arc::clone(&log);
    ctx2.before_shutdown(move |_| async move {
        log_b2.lock().unwrap().push("ctx2:before");
        Ok(())
    })
    .unwrap();

    let log_o2 = Arc::clone(&log);
    ctx2.on_shutdown(move |_| async move {
        log_o2.lock().unwrap().push("ctx2:on");
        Ok(())
    })
    .unwrap();

    let log_b1 = Arc::clone(&log);
    let ctx2_for_hook = ctx2.clone();
    ctx1.before_shutdown(move |_| async move {
        log_b1.lock().unwrap().push("ctx1:before:enter");
        ctx2_for_hook.shutdown(Some("SIGTERM")).await?;
        log_b1.lock().unwrap().push("ctx1:before:exit");
        Ok(())
    })
    .unwrap();

    let log_o1 = Arc::clone(&log);
    ctx1.on_shutdown(move |_| async move {
        log_o1.lock().unwrap().push("ctx1:on");
        Ok(())
    })
    .unwrap();

    let res = tokio::time::timeout(Duration::from_secs(2), ctx1.shutdown(Some("SIGINT")))
        .await
        .expect("shutting down independent context must not deadlock");
    assert!(res.is_ok(), "unexpected error: {res:?}");
    assert_eq!(fiber2.state(), FiberState::Disposed);
    assert_eq!(
        *log.lock().unwrap(),
        vec![
            "ctx1:before:enter",
            "ctx2:before",
            "ctx2:dispose",
            "ctx2:on",
            "ctx1:before:exit",
            "ctx1:on",
        ]
    );
}
