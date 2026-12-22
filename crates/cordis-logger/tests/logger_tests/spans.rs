use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use cordis_logger::{
    ConsoleExporter, ExporterConfig, LogLevelFilter, LogValue, Logger, LoggerLevel, LoggerService,
    LoggerType, Message, SpanGuard, TraceContext, current_trace_context, scope_trace_context,
    with_sync_trace_context,
};

use crate::harness::SharedWriter;

fn make_deterministic_service(now: Arc<AtomicU64>, clock_calls: Arc<AtomicUsize>) -> LoggerService {
    let now_clone = Arc::clone(&now);
    let calls_clone = Arc::clone(&clock_calls);
    let service = LoggerService::with_clock(Arc::new(move || {
        calls_clone.fetch_add(1, Ordering::SeqCst);
        now_clone.load(Ordering::SeqCst)
    }));
    if let Some(console_id) = service.console_exporter_id() {
        service.remove_exporter(console_id);
    }
    service.refresh_env_log_level_from(|_| None);
    service
}

#[test]
fn span_emits_structured_completion_record_on_drop_and_preserves_wire_formats() {
    let now = Arc::new(AtomicU64::new(1_000));
    let clock_calls = Arc::new(AtomicUsize::new(0));
    let service = make_deterministic_service(Arc::clone(&now), Arc::clone(&clock_calls));
    let logger = service.logger("db");

    {
        let _guard: SpanGuard = logger.span("op");
        now.store(1_042, Ordering::SeqCst);
    }

    let snapshot = service.buffer_snapshot();
    assert_eq!(snapshot.len(), 1);
    let msg = &snapshot[0];
    assert_eq!(msg.name.as_ref(), "db");
    assert_eq!(msg.kind, LoggerType::Info);
    assert_eq!(msg.level, LoggerLevel::Info.as_u8());
    assert_eq!(msg.ts, 1_042);
    assert_eq!(msg.bindings.get("span"), Some(&LogValue::from("op")));
    assert_eq!(msg.bindings.get("duration_ms"), Some(&LogValue::Int(42)));
    assert_eq!(msg.bindings.get("status"), Some(&LogValue::from("ok")));
    assert!(!msg.bindings.contains_key("parent_span_id"));
    assert_eq!(msg.trace_id, None);
    assert_eq!(msg.span_id, None);
    assert_eq!(clock_calls.load(Ordering::SeqCst), 2);

    // Verify wire compatibility: postcard and JSON round-trip unchanged.
    let encoded = msg.to_postcard().expect("postcard encode");
    let decoded = Message::from_postcard(&encoded).expect("postcard decode");
    assert_eq!(&decoded, msg);

    let json = Logger::format_json(&ExporterConfig::new(), msg);
    let parsed: sonic_rs::Value = sonic_rs::from_str(&json).expect("valid json");
    assert_eq!(parsed["bindings"]["span"], "op");
    assert_eq!(parsed["bindings"]["duration_ms"], 42);
    assert_eq!(parsed["bindings"]["status"], "ok");
}

#[test]
fn span_record_elapsed_set_error_and_finish_prevent_double_emission() {
    let now = Arc::new(AtomicU64::new(5_000));
    let clock_calls = Arc::new(AtomicUsize::new(0));
    let service = make_deterministic_service(Arc::clone(&now), Arc::clone(&clock_calls));
    let logger = service
        .logger("http")
        .child([("service", LogValue::from("api"))]);

    let root = TraceContext::new([0x11; 16], [0x22; 8], 0x01);
    with_sync_trace_context(root, || {
        let mut guard =
            logger.span_with_bindings("http.request", [("method", LogValue::from("GET"))]);
        assert_ne!(current_trace_context(), Some(root));

        now.store(5_015, Ordering::SeqCst);
        assert_eq!(guard.elapsed_ms(), 15);

        guard.record("rows", LogValue::Int(42));
        guard.set_error();

        now.store(5_060, Ordering::SeqCst);
        guard.finish();

        // TraceContext must be restored immediately after finish().
        assert_eq!(current_trace_context(), Some(root));
    });

    let snapshot = service.buffer_snapshot();
    assert_eq!(snapshot.len(), 1);
    let msg = &snapshot[0];
    assert_eq!(msg.bindings.get("service"), Some(&LogValue::from("api")));
    assert_eq!(msg.bindings.get("method"), Some(&LogValue::from("GET")));
    assert_eq!(msg.bindings.get("rows"), Some(&LogValue::Int(42)));
    assert_eq!(
        msg.bindings.get("span"),
        Some(&LogValue::from("http.request"))
    );
    assert_eq!(msg.bindings.get("duration_ms"), Some(&LogValue::Int(60)));
    assert_eq!(msg.bindings.get("status"), Some(&LogValue::from("error")));
    assert_eq!(
        msg.bindings.get("parent_span_id"),
        Some(&LogValue::from(root.span_id_hex()))
    );
    assert_eq!(msg.trace_id.as_deref(), Some(root.trace_id_hex().as_str()));
    assert_ne!(msg.span_id.as_deref(), Some(root.span_id_hex().as_str()));
}

#[test]
fn span_with_level_and_recorded_custom_status() {
    let now = Arc::new(AtomicU64::new(100));
    let clock_calls = Arc::new(AtomicUsize::new(0));
    let service = make_deterministic_service(Arc::clone(&now), Arc::clone(&clock_calls));
    service.refresh_env_log_level_from(|k| (k == "CORDIS_LOG_LEVEL").then(|| "debug".into()));
    let logger = service.logger("cache");

    {
        let mut guard = logger.span_with_level("cache.lookup", LoggerLevel::Debug);
        guard.record("status", "error");
        now.store(107, Ordering::SeqCst);
    }

    let snapshot = service.buffer_snapshot();
    assert_eq!(snapshot.len(), 1);
    let msg = &snapshot[0];
    assert_eq!(msg.kind, LoggerType::Debug);
    assert_eq!(msg.level, LoggerLevel::Debug.as_u8());
    assert_eq!(msg.bindings.get("duration_ms"), Some(&LogValue::Int(7)));
    assert_eq!(msg.bindings.get("status"), Some(&LogValue::from("error")));
}

#[test]
fn panic_inside_span_and_timed_emits_panic_status_and_restores_trace_context() {
    let now = Arc::new(AtomicU64::new(2_000));
    let clock_calls = Arc::new(AtomicUsize::new(0));
    let service = make_deterministic_service(Arc::clone(&now), Arc::clone(&clock_calls));
    let logger = service.logger("worker");
    let root = TraceContext::new([0xaa; 16], [0xbb; 8], 0x01);

    with_sync_trace_context(root, || {
        // 1. Panic inside a manual SpanGuard scope.
        let now_ref = Arc::clone(&now);
        let res = catch_unwind(AssertUnwindSafe(|| {
            let _guard = logger.span("manual.job");
            assert_ne!(current_trace_context(), Some(root));
            now_ref.store(2_025, Ordering::SeqCst);
            panic!("boom in span");
        }));
        assert!(res.is_err());
        assert_eq!(current_trace_context(), Some(root));

        // 2. Panic inside logger.timed(...) closure.
        now.store(3_000, Ordering::SeqCst);
        let now_ref2 = Arc::clone(&now);
        let res2 = catch_unwind(AssertUnwindSafe(|| {
            logger.timed("timed.job", || {
                assert_ne!(current_trace_context(), Some(root));
                now_ref2.store(3_050, Ordering::SeqCst);
                panic!("boom in timed");
            })
        }));
        assert!(res2.is_err());
        assert_eq!(current_trace_context(), Some(root));

        // 3. Normal logger.timed(...) return value.
        now.store(4_000, Ordering::SeqCst);
        let value = logger.timed("timed.ok", || {
            now.store(4_012, Ordering::SeqCst);
            99
        });
        assert_eq!(value, 99);
        assert_eq!(current_trace_context(), Some(root));
    });

    let snapshot = service.buffer_snapshot();
    assert_eq!(snapshot.len(), 3);

    assert_eq!(
        snapshot[0].bindings.get("span"),
        Some(&LogValue::from("manual.job"))
    );
    assert_eq!(
        snapshot[0].bindings.get("duration_ms"),
        Some(&LogValue::Int(25))
    );
    assert_eq!(
        snapshot[0].bindings.get("status"),
        Some(&LogValue::from("panic"))
    );

    assert_eq!(
        snapshot[1].bindings.get("span"),
        Some(&LogValue::from("timed.job"))
    );
    assert_eq!(
        snapshot[1].bindings.get("duration_ms"),
        Some(&LogValue::Int(50))
    );
    assert_eq!(
        snapshot[1].bindings.get("status"),
        Some(&LogValue::from("panic"))
    );

    assert_eq!(
        snapshot[2].bindings.get("span"),
        Some(&LogValue::from("timed.ok"))
    );
    assert_eq!(
        snapshot[2].bindings.get("duration_ms"),
        Some(&LogValue::Int(12))
    );
    assert_eq!(
        snapshot[2].bindings.get("status"),
        Some(&LogValue::from("ok"))
    );
}

#[test]
fn nested_spans_preserve_trace_id_assign_distinct_nonzero_span_ids_and_record_parent() {
    let now = Arc::new(AtomicU64::new(10_000));
    let clock_calls = Arc::new(AtomicUsize::new(0));
    let service = make_deterministic_service(Arc::clone(&now), Arc::clone(&clock_calls));
    let logger = service.logger("api");
    let root = TraceContext::new(
        [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10,
        ],
        [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
        0x01,
    );

    let mut outer_ctx = None;
    let mut inner_ctx = None;

    with_sync_trace_context(root, || {
        let _outer = logger.span("outer");
        outer_ctx = current_trace_context();
        now.store(10_010, Ordering::SeqCst);
        {
            let _inner = logger.span("inner");
            inner_ctx = current_trace_context();
            logger.info(vec!["inside inner".into()]);
            now.store(10_035, Ordering::SeqCst);
        }
        assert_eq!(current_trace_context(), outer_ctx);
        now.store(10_050, Ordering::SeqCst);
    });

    assert_eq!(current_trace_context(), None);

    let outer = outer_ctx.expect("outer trace context");
    let inner = inner_ctx.expect("inner trace context");

    assert_eq!(outer.trace_id, root.trace_id);
    assert_eq!(inner.trace_id, root.trace_id);
    assert_eq!(outer.trace_flags, root.trace_flags);
    assert_eq!(inner.trace_flags, root.trace_flags);
    assert_ne!(outer.span_id, [0u8; 8]);
    assert_ne!(inner.span_id, [0u8; 8]);
    assert_ne!(outer.span_id, root.span_id);
    assert_ne!(inner.span_id, root.span_id);
    assert_ne!(inner.span_id, outer.span_id);

    let snapshot = service.buffer_snapshot();
    assert_eq!(snapshot.len(), 3);

    // 0: log inside inner
    assert_eq!(
        snapshot[0].trace_id.as_deref(),
        Some(root.trace_id_hex().as_str())
    );
    assert_eq!(
        snapshot[0].span_id.as_deref(),
        Some(inner.span_id_hex().as_str())
    );

    // 1: inner span completion
    assert_eq!(
        snapshot[1].bindings.get("span"),
        Some(&LogValue::from("inner"))
    );
    assert_eq!(
        snapshot[1].bindings.get("duration_ms"),
        Some(&LogValue::Int(25))
    );
    assert_eq!(
        snapshot[1].bindings.get("parent_span_id"),
        Some(&LogValue::from(outer.span_id_hex()))
    );
    assert_eq!(
        snapshot[1].span_id.as_deref(),
        Some(inner.span_id_hex().as_str())
    );

    // 2: outer span completion
    assert_eq!(
        snapshot[2].bindings.get("span"),
        Some(&LogValue::from("outer"))
    );
    assert_eq!(
        snapshot[2].bindings.get("duration_ms"),
        Some(&LogValue::Int(50))
    );
    assert_eq!(
        snapshot[2].bindings.get("parent_span_id"),
        Some(&LogValue::from(root.span_id_hex()))
    );
    assert_eq!(
        snapshot[2].span_id.as_deref(),
        Some(outer.span_id_hex().as_str())
    );
}

#[test]
fn explicit_logger_trace_context_derives_child_span_and_restores_sync_scope() {
    let now = Arc::new(AtomicU64::new(7_000));
    let clock_calls = Arc::new(AtomicUsize::new(0));
    let service = make_deterministic_service(Arc::clone(&now), Arc::clone(&clock_calls));
    let explicit = TraceContext::new([0x55; 16], [0x66; 8], 0x01);
    let logger = service.logger("rpc").with_trace_context(explicit);
    let downstream = service.logger("sql");

    assert_eq!(current_trace_context(), None);
    {
        let _guard = logger.span("rpc.call");
        let active = current_trace_context().expect("child trace active");
        assert_eq!(active.trace_id, explicit.trace_id);
        assert_ne!(active.span_id, explicit.span_id);
        assert_ne!(active.span_id, [0u8; 8]);
        downstream.info(vec!["query".into()]);
        now.store(7_020, Ordering::SeqCst);
    }
    assert_eq!(current_trace_context(), None);

    let snapshot = service.buffer_snapshot();
    assert_eq!(snapshot.len(), 2);
    assert_eq!(snapshot[0].span_id, snapshot[1].span_id);
    assert_eq!(
        snapshot[1].bindings.get("parent_span_id"),
        Some(&LogValue::from(explicit.span_id_hex()))
    );
}

#[tokio::test]
async fn timed_async_scopes_child_trace_across_await_and_emits_on_completion_drop_or_panic() {
    let now = Arc::new(AtomicU64::new(20_000));
    let clock_calls = Arc::new(AtomicUsize::new(0));
    let service = make_deterministic_service(Arc::clone(&now), Arc::clone(&clock_calls));
    let logger = service.logger("http");
    let root = TraceContext::new([0x33; 16], [0x44; 8], 0x01);

    // 1. Normal completion across .await points.
    let result = scope_trace_context(root, async {
        let out = logger
            .timed_async("http.handler", async {
                let before = current_trace_context().expect("child ctx before await");
                assert_eq!(before.trace_id, root.trace_id);
                assert_ne!(before.span_id, root.span_id);
                assert_ne!(before.span_id, [0u8; 8]);
                logger.info(vec!["before".into()]);

                now.store(20_030, Ordering::SeqCst);
                tokio::task::yield_now().await;

                let after = current_trace_context().expect("child ctx after await");
                assert_eq!(after, before);
                logger.info(vec!["after".into()]);
                now.store(20_080, Ordering::SeqCst);
                "done"
            })
            .await;

        assert_eq!(current_trace_context(), Some(root));
        out
    })
    .await;
    assert_eq!(result, "done");

    let snapshot = service.buffer_snapshot();
    assert_eq!(snapshot.len(), 3);
    assert_eq!(snapshot[0].span_id, snapshot[1].span_id);
    assert_eq!(snapshot[1].span_id, snapshot[2].span_id);
    assert_eq!(
        snapshot[2].bindings.get("span"),
        Some(&LogValue::from("http.handler"))
    );
    assert_eq!(
        snapshot[2].bindings.get("duration_ms"),
        Some(&LogValue::Int(80))
    );
    assert_eq!(
        snapshot[2].bindings.get("status"),
        Some(&LogValue::from("ok"))
    );
    assert_eq!(
        snapshot[2].bindings.get("parent_span_id"),
        Some(&LogValue::from(root.span_id_hex()))
    );

    // 2. Early drop (cancellation) still emits duration_ms.
    now.store(30_000, Ordering::SeqCst);
    {
        let mut fut = Box::pin(logger.timed_async("http.cancelled", async {
            now.store(30_015, Ordering::SeqCst);
            std::future::pending::<()>().await;
        }));
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        now.store(30_045, Ordering::SeqCst);
        // Dropping `fut` here simulates cancellation.
    }

    let snapshot = service.buffer_snapshot();
    assert_eq!(snapshot.len(), 4);
    assert_eq!(
        snapshot[3].bindings.get("span"),
        Some(&LogValue::from("http.cancelled"))
    );
    assert_eq!(
        snapshot[3].bindings.get("duration_ms"),
        Some(&LogValue::Int(45))
    );

    // 3. Panic inside timed_async emits status = "panic" and restores outer task trace context.
    now.store(40_000, Ordering::SeqCst);
    let logger_clone = logger.clone();
    let now_clone = Arc::clone(&now);
    let handle = tokio::spawn(scope_trace_context(root, async move {
        logger_clone
            .timed_async("http.panic", async {
                tokio::task::yield_now().await;
                now_clone.store(40_022, Ordering::SeqCst);
                panic!("async boom");
            })
            .await
    }));
    let join_err = handle.await.unwrap_err();
    assert!(join_err.is_panic());

    let snapshot = service.buffer_snapshot();
    assert_eq!(snapshot.len(), 5);
    assert_eq!(
        snapshot[4].bindings.get("span"),
        Some(&LogValue::from("http.panic"))
    );
    assert_eq!(
        snapshot[4].bindings.get("duration_ms"),
        Some(&LogValue::Int(22))
    );
    assert_eq!(
        snapshot[4].bindings.get("status"),
        Some(&LogValue::from("panic"))
    );
    assert_eq!(
        snapshot[4].bindings.get("parent_span_id"),
        Some(&LogValue::from(root.span_id_hex()))
    );
}

#[test]
fn disabled_level_fast_path_performs_zero_clock_reads_and_zero_binding_allocations() {
    let now = Arc::new(AtomicU64::new(9_000));
    let clock_calls = Arc::new(AtomicUsize::new(0));
    let service = make_deterministic_service(Arc::clone(&now), Arc::clone(&clock_calls));

    // Set global level to Error so Info and Debug spans are filtered on the atomic fast path.
    service.refresh_env_log_level_from(|k| (k == "CORDIS_LOG_LEVEL").then(|| "error".into()));
    let logger = service.logger("quiet");

    // 1. span_with_level(Debug) is disabled.
    {
        let mut guard = logger.span_with_level("disabled.debug", LoggerLevel::Debug);
        guard.record("key", "value");
        guard.set_error();
        assert_eq!(guard.elapsed_ms(), 0);
        guard.finish();
    }

    // 2. span_with_bindings(Info) must not even iterate bindings when disabled.
    let iterated = Arc::new(AtomicUsize::new(0));
    let iterated_clone = Arc::clone(&iterated);
    let lazy_bindings = std::iter::once_with(move || {
        iterated_clone.fetch_add(1, Ordering::SeqCst);
        ("should_not_allocate", LogValue::Int(1))
    });
    {
        let _guard = logger.span_with_bindings("disabled.info", lazy_bindings);
    }
    assert_eq!(iterated.load(Ordering::SeqCst), 0);

    // 3. timed(Info) runs closure without clock calls or emission.
    let out = logger.timed("disabled.timed", || 123);
    assert_eq!(out, 123);

    assert_eq!(clock_calls.load(Ordering::SeqCst), 0);
    assert_eq!(service.sequence_number(), 0);
    assert!(service.buffer_snapshot().is_empty());
}

#[tokio::test]
async fn timed_async_futures_are_send_migrate_across_worker_threads_and_isolate_trace_context() {
    fn assert_send<T: Send>(val: T) -> T {
        val
    }

    let now = Arc::new(AtomicU64::new(50_000));
    let clock_calls = Arc::new(AtomicUsize::new(0));
    let service = make_deterministic_service(Arc::clone(&now), Arc::clone(&clock_calls));
    let logger_a = service.logger("worker.a");
    let logger_b = service.logger("worker.b");

    let root_a = TraceContext::new([0x12; 16], [0x34; 8], 0x01);
    let root_b = TraceContext::new([0xab; 16], [0xcd; 8], 0x01);

    let make_migrating_fut = |logger: Logger, root: TraceContext, span_name: &'static str| {
        Box::pin(assert_send(scope_trace_context(root, async move {
            let out = assert_send(logger.timed_async(span_name, async {
                let before_ctx = current_trace_context().expect("child trace active before await");
                assert_eq!(before_ctx.trace_id, root.trace_id);
                assert_ne!(before_ctx.span_id, root.span_id);
                assert_ne!(before_ctx.span_id, [0u8; 8]);
                let before_thread = std::thread::current().id();
                logger.info(vec![format!("{span_name}:before").into()]);

                tokio::task::yield_now().await;

                let after_ctx = current_trace_context().expect("child trace active after await");
                assert_eq!(after_ctx, before_ctx);
                let after_thread = std::thread::current().id();
                logger.info(vec![format!("{span_name}:after").into()]);

                (before_ctx, before_thread, after_thread)
            }))
            .await;
            assert_eq!(current_trace_context(), Some(root));
            out
        })))
    };

    let fut_a = make_migrating_fut(logger_a, root_a, "worker.task_a");
    let fut_b = make_migrating_fut(logger_b, root_b, "worker.task_b");

    // Worker thread 1 polls both futures up to their .await yield point, then hands them off.
    let (worker_1_id, fut_a, fut_b) = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("worker 1 runtime");
        rt.block_on(async move {
            let mut fut_a = fut_a;
            let mut fut_b = fut_b;
            let waker = std::task::Waker::noop();
            let mut cx = std::task::Context::from_waker(waker);

            assert_eq!(current_trace_context(), None);
            assert!(fut_a.as_mut().poll(&mut cx).is_pending());
            // SYNC_TRACE_CONTEXT must remain untouched while fut_a is suspended.
            assert_eq!(current_trace_context(), None);

            assert!(fut_b.as_mut().poll(&mut cx).is_pending());
            // SYNC_TRACE_CONTEXT must remain untouched while fut_b is suspended.
            assert_eq!(current_trace_context(), None);

            (std::thread::current().id(), fut_a, fut_b)
        })
    })
    .join()
    .expect("worker 1 thread");

    now.store(50_040, Ordering::SeqCst);

    // Worker thread 2 resumes and completes both migrated futures via tokio::spawn.
    let (worker_2_id, (ctx_a, a_before, a_after), (ctx_b, b_before, b_after)) =
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .build()
                .expect("worker 2 runtime");
            rt.block_on(async move {
                assert_eq!(current_trace_context(), None);
                let handle_a = tokio::spawn(fut_a);
                let handle_b = tokio::spawn(fut_b);

                let res_a = handle_a.await.expect("task a join");
                assert_eq!(current_trace_context(), None);
                let res_b = handle_b.await.expect("task b join");
                assert_eq!(current_trace_context(), None);

                (std::thread::current().id(), res_a, res_b)
            })
        })
        .join()
        .expect("worker 2 thread");

    assert_ne!(worker_1_id, worker_2_id);
    assert_eq!(a_before, worker_1_id);
    assert_eq!(a_after, worker_2_id);
    assert_eq!(b_before, worker_1_id);
    assert_eq!(b_after, worker_2_id);
    assert_eq!(ctx_a.trace_id, root_a.trace_id);
    assert_eq!(ctx_b.trace_id, root_b.trace_id);
    assert_ne!(ctx_a.span_id, ctx_b.span_id);
    assert_eq!(current_trace_context(), None);

    let snapshot = service.buffer_snapshot();
    assert_eq!(snapshot.len(), 6);

    let span_a = snapshot
        .iter()
        .find(|m| m.bindings.get("span") == Some(&LogValue::from("worker.task_a")))
        .expect("task_a completion record");
    assert_eq!(
        span_a.trace_id.as_deref(),
        Some(root_a.trace_id_hex().as_str())
    );
    assert_eq!(
        span_a.span_id.as_deref(),
        Some(ctx_a.span_id_hex().as_str())
    );
    assert_eq!(
        span_a.bindings.get("parent_span_id"),
        Some(&LogValue::from(root_a.span_id_hex()))
    );
    assert_eq!(span_a.bindings.get("status"), Some(&LogValue::from("ok")));
    assert_eq!(span_a.bindings.get("duration_ms"), Some(&LogValue::Int(40)));

    let span_b = snapshot
        .iter()
        .find(|m| m.bindings.get("span") == Some(&LogValue::from("worker.task_b")))
        .expect("task_b completion record");
    assert_eq!(
        span_b.trace_id.as_deref(),
        Some(root_b.trace_id_hex().as_str())
    );
    assert_eq!(
        span_b.span_id.as_deref(),
        Some(ctx_b.span_id_hex().as_str())
    );
    assert_eq!(
        span_b.bindings.get("parent_span_id"),
        Some(&LogValue::from(root_b.span_id_hex()))
    );
    assert_eq!(span_b.bindings.get("status"), Some(&LogValue::from("ok")));
    assert_eq!(span_b.bindings.get("duration_ms"), Some(&LogValue::Int(40)));
}

#[tokio::test]
async fn silenced_logger_off_skips_spans_in_o1_unless_exporter_overrides_levels() {
    let now = Arc::new(AtomicU64::new(60_000));
    let clock_calls = Arc::new(AtomicUsize::new(0));
    let service = make_deterministic_service(Arc::clone(&now), Arc::clone(&clock_calls));
    service.set_level_filter(LogLevelFilter::parse("debug"));

    let silenced = service.logger_with_options("muted", Some(LoggerLevel::Off.as_u8()), None);

    // 1. Without exporter overrides, all sync/async span APIs skip clock reads and allocations.
    {
        let mut guard = silenced.span("muted.info");
        guard.record("k", "v");
        guard.set_error();
        assert_eq!(guard.elapsed_ms(), 0);
        guard.finish();
    }
    {
        let _guard = silenced.span_with_level("muted.error", LoggerLevel::Error);
    }
    let iterated = Arc::new(AtomicUsize::new(0));
    let iterated_clone = Arc::clone(&iterated);
    {
        let _guard = silenced.span_with_bindings(
            "muted.bindings",
            std::iter::once_with(move || {
                iterated_clone.fetch_add(1, Ordering::SeqCst);
                ("unused", LogValue::Int(1))
            }),
        );
    }
    assert_eq!(iterated.load(Ordering::SeqCst), 0);
    assert_eq!(silenced.timed("muted.timed", || 7), 7);
    assert_eq!(silenced.timed_async("muted.async", async { 11 }).await, 11);
    assert_eq!(clock_calls.load(Ordering::SeqCst), 0);
    assert_eq!(service.sequence_number(), 0);
    assert!(service.buffer_snapshot().is_empty());

    // 2. Registering an exporter with meta.levels override re-enables spans for that target.
    let writer = SharedWriter::default();
    let override_id = service.register_exporter(Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new().with_level("muted", LoggerLevel::Info.as_u8()),
        writer.clone(),
    )));

    {
        let _guard = silenced.span("override.info");
        now.store(60_025, Ordering::SeqCst);
    }
    service.flush();
    assert_eq!(clock_calls.load(Ordering::SeqCst), 2);
    assert_eq!(service.sequence_number(), 1);
    assert!(service.buffer_snapshot().is_empty());
    let output = writer.take_string();
    assert!(output.contains("override.info"), "got: {output:?}");
    assert!(output.contains("\"duration_ms\":25"), "got: {output:?}");

    // 3. Removing the override exporter restores the zero-clock-read fast path.
    assert!(service.remove_exporter(override_id));
    {
        let _guard = silenced.span("muted.after_remove");
    }
    assert_eq!(clock_calls.load(Ordering::SeqCst), 2);
    assert_eq!(service.sequence_number(), 1);
}
