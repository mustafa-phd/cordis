use cordis_core::{
    AccessError, AccessErrorKind, Component, Context, CoreError, CoreErrorKind, EffectOutput,
    FiberState, Service,
};
use futures_util::future::join;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::Duration;

#[derive(Debug)]
struct LazyDb {
    tag: String,
    init_id: usize,
}
impl Service for LazyDb {
    const NAME: &'static str = "lazy_db";
    type Metadata = ();
}

#[derive(Debug)]
struct TransientReq {
    instance_id: usize,
    consumer_fiber_id: u64,
}
impl Service for TransientReq {
    const NAME: &'static str = "transient_req";
    type Metadata = ();
}

#[tokio::test]
async fn on_bootstrap_awaits_async_fibers_and_runs_hooks_in_fifo_order() {
    let ctx = Context::new();
    let log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    let log_r1 = Arc::clone(&log);
    ctx.on_bootstrap(move || async move {
        log_r1.lock().unwrap().push("root:1".to_owned());
        Ok(())
    })
    .unwrap();

    let log_a = Arc::clone(&log);
    let comp_a = Component::with_config_async::<(), _>(move |c, _| {
        let log_a = Arc::clone(&log_a);
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            let log_h = Arc::clone(&log_a);
            c.on_bootstrap(move || async move {
                log_h.lock().unwrap().push("comp:a".to_owned());
                Ok(())
            })?;
            Ok(EffectOutput::None)
        })
    })
    .with_name("AsyncA");

    let log_b = Arc::clone(&log);
    let comp_b = Component::with_config_async::<(), _>(move |c, _| {
        let log_b = Arc::clone(&log_b);
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            let log_h = Arc::clone(&log_b);
            c.on_bootstrap(move || async move {
                log_h.lock().unwrap().push("comp:b".to_owned());
                Ok(())
            })?;
            Ok(EffectOutput::None)
        })
    })
    .with_name("AsyncB");

    let fa = ctx.use_component(comp_a).unwrap();
    let fb = ctx.use_component(comp_b).unwrap();

    let log_r2 = Arc::clone(&log);
    ctx.on_bootstrap(move || async move {
        log_r2.lock().unwrap().push("root:2".to_owned());
        Ok(())
    })
    .unwrap();

    // bootstrap() must await flush() so both async fibers activate before running hooks FIFO.
    ctx.bootstrap().await.unwrap();
    assert_eq!(fa.state(), FiberState::Active);
    assert_eq!(fb.state(), FiberState::Active);
    assert_eq!(
        *log.lock().unwrap(),
        vec!["root:1", "root:2", "comp:a", "comp:b"]
    );
}

#[tokio::test]
async fn bootstrap_is_single_flight_idempotent_and_reentrant_safe() {
    let ctx = Context::new();
    let runs = Arc::new(AtomicUsize::new(0));

    let runs_c = Arc::clone(&runs);
    let ctx_nested = ctx.clone();
    ctx.on_bootstrap(move || async move {
        runs_c.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(20)).await;
        // Re-entrant bootstrap() inside a bootstrap hook must return immediately without deadlock.
        ctx_nested.bootstrap().await?;
        Ok(())
    })
    .unwrap();

    let (r1, r2) = join(ctx.bootstrap(), ctx.bootstrap()).await;
    assert!(r1.is_ok());
    assert!(r2.is_ok());
    assert!(ctx.bootstrap().await.is_ok());
    assert_eq!(runs.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn on_bootstrap_disposal_aba_safety_and_late_registration_rejection() {
    let ctx = Context::new();
    let log: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));

    // Register and manually dispose before bootstrap.
    let l1 = Arc::clone(&log);
    let d1 = ctx
        .on_bootstrap(move || async move {
            l1.lock().unwrap().push("disposed_manual");
            Ok(())
        })
        .unwrap();
    d1.dispose_sync().unwrap();
    d1.dispose_sync().unwrap();

    // Register inside a child fiber that unloads before bootstrap.
    let l2 = Arc::clone(&log);
    let ephemeral = ctx
        .use_component(Component::new(move |c| {
            let l2 = Arc::clone(&l2);
            c.on_bootstrap(move || async move {
                l2.lock().unwrap().push("disposed_fiber");
                Ok(())
            })?;
            Ok(EffectOutput::None)
        }))
        .unwrap();
    ephemeral.await_active().await.unwrap();
    ephemeral.dispose().await.unwrap();

    // Reuse freed slot to verify ABA safety.
    let l3 = Arc::clone(&log);
    ctx.on_bootstrap(move || async move {
        l3.lock().unwrap().push("surviving");
        Ok(())
    })
    .unwrap();

    // Registering on a disposed fiber must fail.
    assert!(ephemeral.ctx().on_bootstrap(|| async { Ok(()) }).is_err());

    ctx.bootstrap().await.unwrap();
    assert_eq!(*log.lock().unwrap(), vec!["surviving"]);

    // Late registration after bootstrap() completed must fail deterministically without hanging.
    let late_err = ctx
        .on_bootstrap(|| async { Ok(()) })
        .expect_err("late on_bootstrap must return an error");
    assert!(
        late_err.to_string().contains("bootstrap"),
        "unexpected error message: {late_err}"
    );
}

#[tokio::test]
async fn bootstrap_aggregates_errors_panics_and_phase_timeout() {
    let ctx = Context::new();
    let ran = Arc::new(AtomicUsize::new(0));

    let r1 = Arc::clone(&ran);
    ctx.on_bootstrap(move || async move {
        r1.fetch_add(1, Ordering::SeqCst);
        Err(CoreError::custom("init failed"))
    })
    .unwrap();

    let r2 = Arc::clone(&ran);
    ctx.on_bootstrap(
        move || -> futures_util::future::BoxFuture<'static, Result<(), CoreError>> {
            r2.fetch_add(1, Ordering::SeqCst);
            panic!("sync bootstrap panic");
        },
    )
    .unwrap();

    let r3 = Arc::clone(&ran);
    ctx.on_bootstrap(move || async move {
        r3.fetch_add(1, Ordering::SeqCst);
        panic!("async bootstrap panic");
    })
    .unwrap();

    let r4 = Arc::clone(&ran);
    ctx.on_bootstrap(move || async move {
        r4.fetch_add(1, Ordering::SeqCst);
        std::future::pending::<()>().await;
        Ok(())
    })
    .unwrap();

    let err = ctx
        .bootstrap_with_timeout(Some(Duration::from_millis(35)))
        .await
        .expect_err("expected AggregateError");

    assert_eq!(ran.load(Ordering::SeqCst), 4);
    match err.kind() {
        CoreErrorKind::Aggregate(agg) => {
            assert_eq!(agg.event, "bootstrap");
            assert_eq!(agg.errors.len(), 4);
            assert!(agg.errors.iter().any(|e| e.contains("init failed")));
            assert!(
                agg.errors
                    .iter()
                    .any(|e| e.contains("sync bootstrap panic"))
            );
            assert!(
                agg.errors
                    .iter()
                    .any(|e| e.contains("async bootstrap panic"))
            );
            assert!(agg.errors.iter().any(|e| e.contains("timed out")));
        }
        other => panic!("expected CoreErrorKind::Aggregate, got {other:?}"),
    }

    // Subsequent call returns the cached AggregateError idempotently.
    let err2 = ctx.bootstrap().await.expect_err("expected cached error");
    assert_eq!(err2, err);
}

#[tokio::test]
async fn lazy_factory_initializes_once_across_threads_and_supports_set_override() {
    let root = Context::new();
    let provider_ctx = root.extend_with("env", "prod".to_owned());
    let init_calls = Arc::new(AtomicUsize::new(0));
    let named_calls = Arc::new(AtomicUsize::new(0));

    let ic = Arc::clone(&init_calls);
    let _d1 = provider_ctx
        .provide_factory::<LazyDb, _>(move |c| {
            let id = ic.fetch_add(1, Ordering::SeqCst) + 1;
            let env = c
                .meta::<String>("env")
                .map(|s| (*s).clone())
                .unwrap_or_else(|| "none".to_owned());
            Arc::new(LazyDb {
                tag: env,
                init_id: id,
            })
        })
        .unwrap();

    let nc = Arc::clone(&named_calls);
    let _d2 = provider_ctx
        .provide_factory_named("lazy_num", move |_| {
            let id = nc.fetch_add(1, Ordering::SeqCst) + 1;
            Arc::new(id * 10)
        })
        .unwrap();

    // Must not initialize before first lookup.
    assert_eq!(init_calls.load(Ordering::SeqCst), 0);
    assert_eq!(named_calls.load(Ordering::SeqCst), 0);

    // Concurrent first lookups across 8 threads must initialize exactly once.
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let r = root.clone();
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            let svc = r.service::<LazyDb>().unwrap();
            assert_eq!(svc.tag, "prod");
            assert_eq!(svc.init_id, 1);
            let named = r.service_named::<usize>("lazy_num").unwrap();
            assert_eq!(*named, 10);
            svc.into_inner()
        }));
    }

    let first = handles.remove(0).join().unwrap();
    for h in handles {
        let other = h.join().unwrap();
        assert!(Arc::ptr_eq(&first, &other));
    }
    assert_eq!(init_calls.load(Ordering::SeqCst), 1);
    assert_eq!(named_calls.load(Ordering::SeqCst), 1);

    // set_service overrides the lazy singleton cleanly.
    provider_ctx
        .set_service(Arc::new(LazyDb {
            tag: "override".to_owned(),
            init_id: 99,
        }))
        .unwrap();
    let updated = root.service::<LazyDb>().unwrap();
    assert_eq!(updated.tag, "override");
    assert_eq!(updated.init_id, 99);
}

#[tokio::test]
async fn transient_provider_creates_per_consumer_instances_and_rejects_set() {
    let root = Context::new();
    let seq = Arc::new(AtomicUsize::new(0));
    let named_seq = Arc::new(AtomicUsize::new(0));

    let s1 = Arc::clone(&seq);
    let _d1 = root
        .provide_transient::<TransientReq, _>(move |consumer| {
            let id = s1.fetch_add(1, Ordering::SeqCst) + 1;
            Arc::new(TransientReq {
                instance_id: id,
                consumer_fiber_id: consumer.fiber().id(),
            })
        })
        .unwrap();

    let s2 = Arc::clone(&named_seq);
    let _d2 = root
        .provide_transient_named("transient_counter", move |consumer| {
            let id = s2.fetch_add(1, Ordering::SeqCst) + 1;
            Arc::new((id, consumer.fiber().id()))
        })
        .unwrap();

    // Root lookups each produce a distinct instance with root fiber id.
    let r_a = root.service::<TransientReq>().unwrap();
    let r_b = root.service::<TransientReq>().unwrap();
    assert!(!Arc::ptr_eq(r_a.inner(), r_b.inner()));
    assert_eq!(r_a.consumer_fiber_id, root.fiber().id());
    assert_eq!(r_b.consumer_fiber_id, root.fiber().id());
    assert_ne!(r_a.instance_id, r_b.instance_id);

    // Child fiber lookups (repeated to exercise O(1) CachedAdmission) must NOT cache instances
    // and must pass the child consumer Context on every lookup.
    let child_a = root
        .use_component(Component::new(|_| Ok(EffectOutput::None)).with_inject([TransientReq::NAME]))
        .unwrap();
    let child_b = root
        .use_component(Component::new(|_| Ok(EffectOutput::None)).with_inject([TransientReq::NAME]))
        .unwrap();
    child_a.await_active().await.unwrap();
    child_b.await_active().await.unwrap();

    let a1 = child_a.ctx().service::<TransientReq>().unwrap();
    let a2 = child_a.ctx().service::<TransientReq>().unwrap();
    let b1 = child_b.ctx().service::<TransientReq>().unwrap();
    assert!(!Arc::ptr_eq(a1.inner(), a2.inner()));
    assert!(!Arc::ptr_eq(a1.inner(), b1.inner()));
    assert_eq!(a1.consumer_fiber_id, child_a.id());
    assert_eq!(a2.consumer_fiber_id, child_a.id());
    assert_eq!(b1.consumer_fiber_id, child_b.id());

    // Named transient also produces fresh instances with consumer context.
    let n1 = root
        .service_named::<(usize, u64)>("transient_counter")
        .unwrap();
    let n2 = root
        .service_named::<(usize, u64)>("transient_counter")
        .unwrap();
    assert_ne!(n1.0, n2.0);
    assert_eq!(n1.1, root.fiber().id());

    // set_service and set_named must reject transient providers with CannotSetTransient.
    let err_typed = root
        .set_service(Arc::new(TransientReq {
            instance_id: 0,
            consumer_fiber_id: 0,
        }))
        .expect_err("set_service on transient must fail");
    assert_eq!(err_typed.kind, AccessErrorKind::CannotSetTransient);
    assert_eq!(err_typed.service, TransientReq::NAME);

    let err_named = root
        .set_named("transient_counter", Arc::new((0usize, 0u64)))
        .expect_err("set_named on transient must fail");
    assert_eq!(err_named.kind, AccessErrorKind::CannotSetTransient);

    // Verify postcard roundtrip for CannotSetTransient.
    let bytes = postcard::to_allocvec(&err_typed).unwrap();
    let decoded: AccessError = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, err_typed);
}

#[tokio::test]
async fn current_thread_concurrent_bootstrap_waiter_waits_for_leader_completion() {
    let ctx = Context::new();
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let hook_finished = Arc::new(std::sync::atomic::AtomicBool::new(false));

    let entered_cb = Arc::clone(&entered);
    let release_cb = Arc::clone(&release);
    let finished_cb = Arc::clone(&hook_finished);
    ctx.on_bootstrap(move || {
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
        async move { ctx.bootstrap().await }
    });

    entered.notified().await;

    let waiter_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let waiter_done_cb = Arc::clone(&waiter_done);
    let waiter = tokio::spawn({
        let ctx = ctx.clone();
        async move {
            let res = ctx.bootstrap().await;
            waiter_done_cb.store(true, Ordering::SeqCst);
            res
        }
    });

    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(
        !waiter_done.load(Ordering::SeqCst),
        "concurrent non-reentrant bootstrap caller must wait for leader completion on current_thread"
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
fn bootstrap_reentrant_and_multithreaded_task_migration_preserve_tls() {
    use std::future::Future;
    use std::task::{Context as TaskContext, Poll, Waker};

    let ctx = Context::new();
    let release = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reentrant_ok = Arc::new(std::sync::atomic::AtomicBool::new(false));

    let release_cb = Arc::clone(&release);
    let reentrant_cb = Arc::clone(&reentrant_ok);
    let ctx_nested = ctx.clone();
    ctx.on_bootstrap(move || {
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
            ctx_nested.bootstrap().await?;
            reentrant_ok.store(true, Ordering::SeqCst);
            Ok(())
        }
    })
    .unwrap();

    let ctx_leader = ctx.clone();
    let mut leader = Box::pin(async move { ctx_leader.bootstrap().await });
    let waker = Waker::noop();
    let mut cx = TaskContext::from_waker(waker);

    assert!(matches!(leader.as_mut().poll(&mut cx), Poll::Pending));

    let mut concurrent = Box::pin(ctx.bootstrap());
    assert!(
        matches!(concurrent.as_mut().poll(&mut cx), Poll::Pending),
        "concurrent caller must wait when bootstrap leader is suspended"
    );

    release.store(true, Ordering::SeqCst);
    let handle = thread::spawn(move || {
        let waker = Waker::noop();
        let mut cx = TaskContext::from_waker(waker);
        for _ in 0..32 {
            if let Poll::Ready(res) = leader.as_mut().poll(&mut cx) {
                return res;
            }
        }
        panic!("migrated bootstrap future did not complete");
    });

    handle.join().unwrap().unwrap();
    assert!(reentrant_ok.load(Ordering::SeqCst));
    assert!(matches!(
        concurrent.as_mut().poll(&mut cx),
        Poll::Ready(Ok(()))
    ));
}
