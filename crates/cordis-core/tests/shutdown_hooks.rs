use cordis_core::{
    Component, Context, CoreError, CoreErrorKind, EffectOutput, FiberState, Service,
};
use futures_util::future::join;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;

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
    match err.kind() {
        CoreErrorKind::Aggregate(agg) => {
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
async fn concurrent_and_repeated_shutdown_calls_are_single_flight_and_idempotent() {
    let ctx = Context::new();
    let before_count = Arc::new(AtomicUsize::new(0));
    let on_count = Arc::new(AtomicUsize::new(0));
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());

    let bc = Arc::clone(&before_count);
    let entered_cb = Arc::clone(&entered);
    let release_cb = Arc::clone(&release);
    ctx.before_shutdown(move |_| {
        let bc = Arc::clone(&bc);
        let entered = Arc::clone(&entered_cb);
        let release = Arc::clone(&release_cb);
        async move {
            bc.fetch_add(1, Ordering::SeqCst);
            entered.notify_one();
            release.notified().await;
            Ok(())
        }
    })
    .unwrap();

    let oc = Arc::clone(&on_count);
    ctx.on_shutdown(move |_| async move {
        oc.fetch_add(1, Ordering::SeqCst);
        Ok(())
    })
    .unwrap();

    let ((r1, r2), ()) = join(
        join(ctx.shutdown(Some("SIGTERM")), ctx.shutdown(Some("SIGINT"))),
        async {
            entered.notified().await;
            release.notify_one();
        },
    )
    .await;
    assert!(r1.is_ok());
    assert!(r2.is_ok());

    // Subsequent call after completion must also be idempotent.
    let r3 = ctx.shutdown(None).await;
    assert!(r3.is_ok());

    assert_eq!(before_count.load(Ordering::SeqCst), 1);
    assert_eq!(on_count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn reentrant_shutdown_in_before_shutdown_returns_immediately_and_runs_siblings_lifo() {
    let ctx = Context::new();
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
    {
        let ctx = Context::new();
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
async fn shutdown_independent_second_context_from_hook_runs_all_three_phases() {
    let ctx1 = Context::new();
    let ctx2 = Context::new();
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

#[tokio::test]
async fn current_thread_concurrent_shutdown_waiter_waits_for_leader_completion() {
    let ctx = Context::new();
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let hook_finished = Arc::new(std::sync::atomic::AtomicBool::new(false));

    let entered_cb = Arc::clone(&entered);
    let release_cb = Arc::clone(&release);
    let finished_cb = Arc::clone(&hook_finished);
    ctx.before_shutdown(move |_| {
        let entered = Arc::clone(&entered_cb);
        let release = Arc::clone(&release_cb);
        let finished = Arc::clone(&finished_cb);
        async move {
            entered.notify_one();
            release.notified().await;
            finished.store(true, Ordering::SeqCst);
            Ok(())
        }
    })
    .unwrap();

    let leader = tokio::spawn({
        let ctx = ctx.clone();
        async move { ctx.shutdown(Some("SIGTERM")).await }
    });

    entered.notified().await;

    let waiter_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let waiter_done_cb = Arc::clone(&waiter_done);
    let waiter = tokio::spawn({
        let ctx = ctx.clone();
        async move {
            let res = ctx.shutdown(Some("SIGINT")).await;
            waiter_done_cb.store(true, Ordering::SeqCst);
            res
        }
    });

    // Yield several times on current_thread; waiter must remain pending while leader is suspended.
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(
        !waiter_done.load(Ordering::SeqCst),
        "concurrent non-reentrant shutdown caller must wait for leader completion on current_thread"
    );
    assert!(!hook_finished.load(Ordering::SeqCst));

    release.notify_one();
    let (r1, r2) = join(leader, waiter).await;
    r1.unwrap().unwrap();
    r2.unwrap().unwrap();
    assert!(hook_finished.load(Ordering::SeqCst));
    assert!(waiter_done.load(Ordering::SeqCst));
}

#[test]
fn shutdown_reentrant_and_multithreaded_task_migration_preserve_tls() {
    use std::future::Future;
    use std::task::{Context as TaskContext, Poll, Waker};

    let ctx = Context::new();
    let release = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reentrant_ok = Arc::new(std::sync::atomic::AtomicBool::new(false));

    let release_cb = Arc::clone(&release);
    let reentrant_cb = Arc::clone(&reentrant_ok);
    let ctx_nested = ctx.clone();
    ctx.before_shutdown(move |_| {
        let release = Arc::clone(&release_cb);
        let reentrant_ok = Arc::clone(&reentrant_cb);
        let ctx_nested = ctx_nested.clone();
        async move {
            futures_util::future::poll_fn(|_| {
                if release.load(Ordering::SeqCst) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
            // Re-entrant call after task migration onto Thread B must return Ok(()) immediately.
            ctx_nested.shutdown(None).await?;
            reentrant_ok.store(true, Ordering::SeqCst);
            Ok(())
        }
    })
    .unwrap();

    let ctx_leader = ctx.clone();
    let mut leader = Box::pin(async move { ctx_leader.shutdown(Some("SIGTERM")).await });
    let waker = Waker::noop();
    let mut cx = TaskContext::from_waker(waker);

    // Poll leader on current thread until it suspends inside before_shutdown.
    assert!(matches!(leader.as_mut().poll(&mut cx), Poll::Pending));

    // A concurrent non-reentrant caller on the same thread must NOT see a stale TLS marker.
    let mut concurrent = Box::pin(ctx.shutdown(None));
    assert!(
        matches!(concurrent.as_mut().poll(&mut cx), Poll::Pending),
        "concurrent caller must wait when leader is suspended"
    );

    // Migrate the leader future to a different OS thread, release it, and drive to completion.
    release.store(true, Ordering::SeqCst);
    let handle = std::thread::spawn(move || {
        let waker = Waker::noop();
        let mut cx = TaskContext::from_waker(waker);
        for _ in 0..32 {
            if let Poll::Ready(res) = leader.as_mut().poll(&mut cx) {
                return res;
            }
        }
        panic!("migrated shutdown future did not complete");
    });

    handle.join().unwrap().unwrap();
    assert!(reentrant_ok.load(Ordering::SeqCst));

    // Concurrent waiter now completes cleanly on the original thread.
    assert!(matches!(
        concurrent.as_mut().poll(&mut cx),
        Poll::Ready(Ok(()))
    ));
}
