use std::time::Duration;

use cordis_cli::{NativeRuntime, WorkerConfig};
use cordis_core::FiberState;
use cordis_logger::LoggerService;
use cordis_package_wasm::encode_postcard;

use crate::harness::{BuildMeta, TempWorkspace, build_config_echo_wasm, build_static_wasm};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shared_dir_watcher_refcounting_and_parallel_wasm_reloads() {
    use cordis_package_wasm::encode_postcard;

    #[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq, Eq)]
    struct RevPayload {
        rev: u32,
    }

    let ws = TempWorkspace::new("shared-dir-parallel");
    let plugins_dir = ws.path().join("plugins");
    std::fs::create_dir_all(&plugins_dir).unwrap();

    const PLUGIN_COUNT: usize = 8;
    let mut yml = String::new();
    let mut wasm_paths = Vec::with_capacity(PLUGIN_COUNT);
    for idx in 0..PLUGIN_COUNT {
        let wasm_path = plugins_dir.join(format!("mod_{idx}.wasm"));
        let bytes = build_static_wasm(&encode_postcard(&RevPayload { rev: 1 }).unwrap());
        std::fs::write(&wasm_path, &bytes).unwrap();
        wasm_paths.push(std::fs::canonicalize(&wasm_path).unwrap());
        yml.push_str(&format!(
            "- id: mod_{idx}\n  name: ./plugins/mod_{idx}.wasm\n"
        ));
    }
    let config_path = ws.path().join("cordis.yml");
    std::fs::write(&config_path, &yml).unwrap();

    let logger_svc = LoggerService::new();
    let logger = logger_svc.logger("shared-watch");
    let cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        watch: true,
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };

    let mut runtime = NativeRuntime::boot(&cfg, &logger)
        .await
        .expect("boot 8 plugins in shared directory");
    assert_eq!(runtime.watched_wasm_count(), PLUGIN_COUNT);
    assert_eq!(
        runtime.watched_dir_count(),
        1,
        "all 8 plugins in the same directory must share exactly 1 directory watcher"
    );

    let read_rev = |rt: &NativeRuntime, path: &std::path::Path| -> u32 {
        let obs = rt.latest_wasm_observer(path).expect("tracked observer");
        let payload: RevPayload = obs
            .latest_handle()
            .expect("live handle")
            .decode_init_output()
            .expect("decode rev");
        payload.rev
    };
    for path in &wasm_paths {
        assert_eq!(read_rev(&runtime, path), 1);
    }

    // Update all 8 plugins in one batch to exercise bounded parallel reloads.
    let v2_bytes = build_static_wasm(&encode_postcard(&RevPayload { rev: 2 }).unwrap());
    for path in &wasm_paths {
        std::fs::write(path, &v2_bytes).unwrap();
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < deadline
        && wasm_paths.iter().any(|p| read_rev(&runtime, p) != 2)
    {
        tokio::select! {
            () = runtime.next_watch_event(&logger) => {}
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
    for (idx, path) in wasm_paths.iter().enumerate() {
        assert_eq!(
            read_rev(&runtime, path),
            2,
            "plugin mod_{idx} should hot-reload to rev 2"
        );
    }
    assert!(
        runtime.wasm_reload_count() >= PLUGIN_COUNT as u64,
        "expected at least {PLUGIN_COUNT} reloads, got {}",
        runtime.wasm_reload_count()
    );

    // Rapid same-path writes coalesce cleanly to the latest revision (rev 4).
    let v3_bytes = build_static_wasm(&encode_postcard(&RevPayload { rev: 3 }).unwrap());
    let v4_bytes = build_static_wasm(&encode_postcard(&RevPayload { rev: 4 }).unwrap());
    std::fs::write(&wasm_paths[0], &v3_bytes).unwrap();
    std::fs::write(&wasm_paths[0], &v4_bytes).unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline && read_rev(&runtime, &wasm_paths[0]) != 4 {
        tokio::select! {
            () = runtime.next_watch_event(&logger) => {}
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
    assert_eq!(read_rev(&runtime, &wasm_paths[0]), 4);

    // Removing all plugins from cordis.yml must release the shared directory watcher (refcount -> 0).
    std::fs::write(&config_path, "[]\n").unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline && runtime.watched_wasm_count() > 0 {
        tokio::select! {
            () = runtime.next_watch_event(&logger) => {}
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
    assert_eq!(runtime.watched_wasm_count(), 0);
    assert_eq!(
        runtime.watched_dir_count(),
        0,
        "shared directory watcher must be disposed once the last plugin in that directory is removed"
    );

    runtime.shutdown(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_runtime_shutdown_delivers_sigterm_and_orders_two_phase_hooks() {
    let ws = TempWorkspace::new("shutdown-hooks");
    let echo_path = ws.path().join("echo.wasm");
    let preload_path = ws.path().join("preload.wasm");
    let config_path = ws.path().join("cordis.yml");

    let preload_meta = BuildMeta {
        tag: "preloaded".to_owned(),
        rev: 2,
    };
    std::fs::write(&echo_path, build_config_echo_wasm()).unwrap();
    std::fs::write(
        &preload_path,
        build_static_wasm(&encode_postcard(&preload_meta).unwrap()),
    )
    .unwrap();
    std::fs::write(
        &config_path,
        "- id: echo\n  name: ./echo.wasm\n  config:\n    greeting: shutdown-test\n",
    )
    .unwrap();

    let logger_service = LoggerService::new();
    let logger = logger_service.logger("test");

    let config = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        watch: false,
        wasm_plugins: vec!["./preload.wasm".to_owned()],
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };

    let runtime = NativeRuntime::boot(&config, &logger)
        .await
        .expect("runtime should boot cleanly");

    let canonical_echo = std::fs::canonicalize(&echo_path).unwrap();
    let decl_tracker = runtime
        .include()
        .wasm_plugins()
        .get(&canonical_echo)
        .expect("declarative wasm plugin recorded")
        .observer
        .drop_tracker()
        .clone();
    let preloaded = &runtime.preloaded_plugins()[0];
    let preload_tracker = preloaded.observer.drop_tracker().clone();
    let preloaded_fiber = preloaded.fiber.clone();

    let trace: std::sync::Arc<std::sync::Mutex<Vec<String>>> =
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));

    let trace_before = std::sync::Arc::clone(&trace);
    let decl_before = decl_tracker.clone();
    let preload_before = preload_tracker.clone();
    let fiber_before = preloaded_fiber.clone();
    runtime
        .ctx()
        .before_shutdown(move |sig| {
            let sig_owned = sig.map(str::to_owned);
            async move {
                assert_eq!(sig_owned.as_deref(), Some("SIGTERM"));
                assert_eq!(
                    fiber_before.state(),
                    FiberState::Active,
                    "preloaded fiber must still be Active during before_shutdown"
                );
                assert!(
                    !preload_before.all_dropped(),
                    "preloaded Wasmtime Store must still be alive during before_shutdown"
                );
                assert!(
                    !decl_before.all_dropped(),
                    "declarative Wasmtime Store must still be alive during before_shutdown"
                );
                trace_before
                    .lock()
                    .unwrap()
                    .push(format!("before:{}", sig_owned.unwrap_or_default()));
                Ok(())
            }
        })
        .expect("register before_shutdown");

    let trace_on = std::sync::Arc::clone(&trace);
    let decl_on = decl_tracker.clone();
    let preload_on = preload_tracker.clone();
    let fiber_on = preloaded_fiber.clone();
    runtime
        .ctx()
        .on_shutdown(move |sig| {
            let sig_owned = sig.map(str::to_owned);
            async move {
                assert_eq!(sig_owned.as_deref(), Some("SIGTERM"));
                assert_eq!(
                    fiber_on.state(),
                    FiberState::Disposed,
                    "preloaded fiber must be Disposed before on_shutdown runs"
                );
                assert!(
                    preload_on.all_dropped(),
                    "preloaded Wasmtime Store must be dropped before on_shutdown runs"
                );
                assert!(
                    decl_on.all_dropped(),
                    "declarative Wasmtime Store must be dropped before on_shutdown runs"
                );
                trace_on
                    .lock()
                    .unwrap()
                    .push(format!("on:{}", sig_owned.unwrap_or_default()));
                Ok(())
            }
        })
        .expect("register on_shutdown");

    runtime
        .shutdown(Some(cordis_cli::SignalKind::SigTerm))
        .await;

    assert_eq!(
        *trace.lock().unwrap(),
        vec!["before:SIGTERM".to_owned(), "on:SIGTERM".to_owned()]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unchanged_config_reload_preserves_declarative_wasm_watches() {
    let ws = TempWorkspace::new("unchanged-config-reload");
    let plugins_dir = ws.path().join("plugins");
    std::fs::create_dir_all(&plugins_dir).unwrap();

    let plugin_a = plugins_dir.join("alpha.wasm");
    let plugin_b = plugins_dir.join("beta.wasm");
    std::fs::write(
        &plugin_a,
        build_static_wasm(
            &encode_postcard(&BuildMeta {
                tag: "alpha".to_owned(),
                rev: 1,
            })
            .unwrap(),
        ),
    )
    .unwrap();
    std::fs::write(
        &plugin_b,
        build_static_wasm(
            &encode_postcard(&BuildMeta {
                tag: "beta".to_owned(),
                rev: 1,
            })
            .unwrap(),
        ),
    )
    .unwrap();

    let config_path = ws.path().join("cordis.yml");
    std::fs::write(
        &config_path,
        "- id: alpha\n  name: ./plugins/alpha.wasm\n- id: beta\n  name: ./plugins/beta.wasm\n",
    )
    .unwrap();

    let logger_svc = LoggerService::new();
    let logger = logger_svc.logger("unchanged-reload");
    let cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        watch: true,
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };

    let mut runtime = NativeRuntime::boot(&cfg, &logger)
        .await
        .expect("boot runtime");
    assert_eq!(runtime.watched_wasm_count(), 2);
    assert_eq!(runtime.watched_dir_count(), 1);

    // Reloading an unchanged config must keep all declarative watches intact via O(1) lookup.
    assert!(runtime.reload_config(&logger).await);
    assert_eq!(runtime.watched_wasm_count(), 2);
    assert_eq!(runtime.watched_dir_count(), 1);

    let canon_a = std::fs::canonicalize(&plugin_a).unwrap();
    assert!(runtime.latest_wasm_observer(&canon_a).is_some());

    runtime.shutdown(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn panicked_wasm_reload_task_clears_in_flight_maps_and_dispatches_deferred_reload() {
    let ws = TempWorkspace::new("panic-reload-cleanup");
    let plugins_dir = ws.path().join("plugins");
    std::fs::create_dir_all(&plugins_dir).unwrap();

    let plugin_a = plugins_dir.join("alpha.wasm");
    std::fs::write(
        &plugin_a,
        build_static_wasm(
            &encode_postcard(&BuildMeta {
                tag: "alpha".to_owned(),
                rev: 1,
            })
            .unwrap(),
        ),
    )
    .unwrap();
    let canon_a = std::fs::canonicalize(&plugin_a).unwrap();

    let config_path = ws.path().join("cordis.yml");
    std::fs::write(&config_path, "- id: alpha\n  name: ./plugins/alpha.wasm\n").unwrap();

    let logger_svc = LoggerService::new();
    logger_svc.set_buffer_size(64);
    let logger = logger_svc.logger("panic-reload");
    let cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        watch: true,
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };

    let mut runtime = NativeRuntime::boot(&cfg, &logger)
        .await
        .expect("boot runtime");

    let read_rev = |rt: &NativeRuntime, path: &std::path::Path| -> u32 {
        let obs = rt.latest_wasm_observer(path).expect("tracked observer");
        let meta: BuildMeta = obs
            .latest_handle()
            .expect("live handle")
            .decode_init_output()
            .expect("decode meta");
        meta.rev
    };
    assert_eq!(read_rev(&runtime, &canon_a), 1);

    // Update the wasm file on disk to rev 2 while a panicking reload task is in flight.
    std::fs::write(
        &canon_a,
        build_static_wasm(
            &encode_postcard(&BuildMeta {
                tag: "alpha".to_owned(),
                rev: 2,
            })
            .unwrap(),
        ),
    )
    .unwrap();

    let _panic_handle = runtime.spawn_test_wasm_reload_task(&canon_a, async {
        panic!("simulated wasm reload panic");
    });
    assert_eq!(runtime.in_flight_reload_count(), 1);
    assert_eq!(runtime.in_flight_task_path_count(), 1);
    assert!(runtime.is_wasm_reload_in_flight(&canon_a));
    assert!(runtime.queue_pending_wasm_reload(&canon_a));

    // Joining the panicked task must clear its task-ID/path entries, log with the path,
    // and immediately dispatch the deferred reload for the same path.
    tokio::time::timeout(Duration::from_secs(5), runtime.next_watch_event(&logger))
        .await
        .expect("panicked reload event should resolve");

    assert_eq!(runtime.in_flight_reload_count(), 1);
    assert_eq!(runtime.in_flight_task_path_count(), 1);
    assert!(
        runtime.is_wasm_reload_in_flight(&canon_a),
        "deferred reload for panicked path should be dispatched immediately"
    );

    let expected_path = canon_a.display().to_string();
    assert!(
        logger_svc.buffer_snapshot().iter().any(|msg| {
            let formatted = format!("{:?}", msg.args);
            formatted.contains("wasm hot-reload task panicked for")
                && formatted.contains(&expected_path)
        }),
        "expected panic warning log containing plugin path {expected_path}"
    );

    // Complete the dispatched deferred reload and verify both maps drain to zero.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline
        && (read_rev(&runtime, &canon_a) != 2 || runtime.in_flight_reload_count() > 0)
    {
        tokio::select! {
            () = runtime.next_watch_event(&logger) => {}
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
    assert_eq!(read_rev(&runtime, &canon_a), 2);
    assert!(runtime.wasm_reload_count() >= 1);
    assert_eq!(runtime.in_flight_reload_count(), 0);
    assert_eq!(runtime.in_flight_task_path_count(), 0);
    assert!(!runtime.is_wasm_reload_in_flight(&canon_a));

    runtime.shutdown(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_wasm_reload_task_clears_in_flight_maps_and_dispatches_deferred_reload() {
    let ws = TempWorkspace::new("cancel-reload-cleanup");
    let plugins_dir = ws.path().join("plugins");
    std::fs::create_dir_all(&plugins_dir).unwrap();

    let plugin_b = plugins_dir.join("beta.wasm");
    std::fs::write(
        &plugin_b,
        build_static_wasm(
            &encode_postcard(&BuildMeta {
                tag: "beta".to_owned(),
                rev: 1,
            })
            .unwrap(),
        ),
    )
    .unwrap();
    let canon_b = std::fs::canonicalize(&plugin_b).unwrap();

    let config_path = ws.path().join("cordis.yml");
    std::fs::write(&config_path, "- id: beta\n  name: ./plugins/beta.wasm\n").unwrap();

    let logger_svc = LoggerService::new();
    logger_svc.set_buffer_size(64);
    let logger = logger_svc.logger("cancel-reload");
    let cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        watch: true,
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };

    let mut runtime = NativeRuntime::boot(&cfg, &logger)
        .await
        .expect("boot runtime");

    let read_rev = |rt: &NativeRuntime, path: &std::path::Path| -> u32 {
        let obs = rt.latest_wasm_observer(path).expect("tracked observer");
        let meta: BuildMeta = obs
            .latest_handle()
            .expect("live handle")
            .decode_init_output()
            .expect("decode meta");
        meta.rev
    };
    assert_eq!(read_rev(&runtime, &canon_b), 1);

    std::fs::write(
        &canon_b,
        build_static_wasm(
            &encode_postcard(&BuildMeta {
                tag: "beta".to_owned(),
                rev: 2,
            })
            .unwrap(),
        ),
    )
    .unwrap();

    let cancel_handle = runtime.spawn_test_wasm_reload_task(&canon_b, std::future::pending::<()>());
    assert_eq!(runtime.in_flight_reload_count(), 1);
    assert_eq!(runtime.in_flight_task_path_count(), 1);
    assert!(runtime.is_wasm_reload_in_flight(&canon_b));
    assert!(runtime.queue_pending_wasm_reload(&canon_b));
    cancel_handle.abort();

    // Joining the cancelled task must clear both maps without logging a panic warning,
    // and immediately dispatch the deferred reload.
    tokio::time::timeout(Duration::from_secs(5), runtime.next_watch_event(&logger))
        .await
        .expect("cancelled reload event should resolve");

    assert_eq!(runtime.in_flight_reload_count(), 1);
    assert_eq!(runtime.in_flight_task_path_count(), 1);
    assert!(
        runtime.is_wasm_reload_in_flight(&canon_b),
        "deferred reload for cancelled path should be dispatched immediately"
    );
    assert!(
        !logger_svc
            .buffer_snapshot()
            .iter()
            .any(|msg| format!("{:?}", msg.args).contains("wasm hot-reload task panicked")),
        "cancelled reload task must not log a panic warning"
    );

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline
        && (read_rev(&runtime, &canon_b) != 2 || runtime.in_flight_reload_count() > 0)
    {
        tokio::select! {
            () = runtime.next_watch_event(&logger) => {}
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
    assert_eq!(read_rev(&runtime, &canon_b), 2);
    assert!(runtime.wasm_reload_count() >= 1);
    assert_eq!(runtime.in_flight_reload_count(), 0);
    assert_eq!(runtime.in_flight_task_path_count(), 0);
    assert!(!runtime.is_wasm_reload_in_flight(&canon_b));

    runtime.shutdown(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn panicked_wasm_reload_task_frees_concurrency_slot_for_waiting_plugin() {
    let ws = TempWorkspace::new("panic-frees-slot");
    let plugins_dir = ws.path().join("plugins");
    std::fs::create_dir_all(&plugins_dir).unwrap();

    let plugin_a = plugins_dir.join("alpha.wasm");
    let plugin_b = plugins_dir.join("beta.wasm");
    std::fs::write(
        &plugin_a,
        build_static_wasm(
            &encode_postcard(&BuildMeta {
                tag: "alpha".to_owned(),
                rev: 1,
            })
            .unwrap(),
        ),
    )
    .unwrap();
    std::fs::write(
        &plugin_b,
        build_static_wasm(
            &encode_postcard(&BuildMeta {
                tag: "beta".to_owned(),
                rev: 1,
            })
            .unwrap(),
        ),
    )
    .unwrap();
    let canon_a = std::fs::canonicalize(&plugin_a).unwrap();
    let canon_b = std::fs::canonicalize(&plugin_b).unwrap();

    let config_path = ws.path().join("cordis.yml");
    std::fs::write(
        &config_path,
        "- id: alpha\n  name: ./plugins/alpha.wasm\n- id: beta\n  name: ./plugins/beta.wasm\n",
    )
    .unwrap();

    let logger_svc = LoggerService::new();
    let logger = logger_svc.logger("panic-slot");
    let cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        watch: true,
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };

    let mut runtime = NativeRuntime::boot(&cfg, &logger)
        .await
        .expect("boot runtime");

    let concurrency = NativeRuntime::reload_concurrency_limit();
    let _panic_handle = runtime.spawn_test_wasm_reload_task(&canon_a, async {
        panic!("simulated slot panic");
    });
    for slot in 1..concurrency {
        let filler_path = plugins_dir.join(format!("slot_{slot}.wasm"));
        let _ = runtime.spawn_test_wasm_reload_task(&filler_path, std::future::pending::<()>());
    }

    assert_eq!(runtime.in_flight_reload_count(), concurrency);
    assert_eq!(runtime.in_flight_task_path_count(), concurrency);
    assert!(runtime.queue_pending_wasm_reload(&canon_b));
    assert!(!runtime.is_wasm_reload_in_flight(&canon_b));

    // Joining the panicked task for alpha frees one slot and immediately launches beta.
    tokio::time::timeout(Duration::from_secs(5), runtime.next_watch_event(&logger))
        .await
        .expect("panicked reload event should resolve");

    assert!(!runtime.is_wasm_reload_in_flight(&canon_a));
    assert!(
        runtime.is_wasm_reload_in_flight(&canon_b),
        "waiting plugin beta should be dispatched into the freed concurrency slot"
    );
    assert_eq!(runtime.in_flight_reload_count(), concurrency);
    assert_eq!(runtime.in_flight_task_path_count(), concurrency);

    // Next watch event completes beta's real hot-reload.
    tokio::time::timeout(Duration::from_secs(5), runtime.next_watch_event(&logger))
        .await
        .expect("beta reload should complete");

    assert_eq!(runtime.wasm_reload_count(), 1);
    assert!(!runtime.is_wasm_reload_in_flight(&canon_b));
    assert_eq!(runtime.in_flight_reload_count(), concurrency - 1);
    assert_eq!(runtime.in_flight_task_path_count(), concurrency - 1);

    runtime.shutdown(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn config_reload_completes_under_repeated_select_cancellations() {
    let ws = TempWorkspace::new("config-cancel-safe");
    let plugins_dir = ws.path().join("plugins");
    std::fs::create_dir_all(&plugins_dir).unwrap();

    let plugin_a = plugins_dir.join("alpha.wasm");
    let plugin_b = plugins_dir.join("beta.wasm");
    for (path, tag) in [(&plugin_a, "alpha"), (&plugin_b, "beta")] {
        std::fs::write(
            path,
            build_static_wasm(
                &encode_postcard(&BuildMeta {
                    tag: tag.to_owned(),
                    rev: 1,
                })
                .unwrap(),
            ),
        )
        .unwrap();
    }

    let config_path = ws.path().join("cordis.yml");
    std::fs::write(&config_path, "[]\n").unwrap();

    let logger_svc = LoggerService::new();
    let logger = logger_svc.logger("config-cancel-safe");
    let cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        watch: true,
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };

    let mut runtime = NativeRuntime::boot(&cfg, &logger)
        .await
        .expect("boot runtime");
    assert_eq!(runtime.watched_wasm_count(), 0);
    assert_eq!(runtime.watched_dir_count(), 0);

    // Add two plugins in a shared directory while cancelling next_watch_event every 5ms
    // (well below the 40ms WATCH_DEBOUNCE window).
    std::fs::write(
        &config_path,
        "- id: alpha\n  name: ./plugins/alpha.wasm\n- id: beta\n  name: ./plugins/beta.wasm\n",
    )
    .unwrap();

    let mut add_cancellations = 0usize;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline && runtime.watched_wasm_count() != 2 {
        tokio::select! {
            () = runtime.next_watch_event(&logger) => {}
            () = tokio::time::sleep(Duration::from_millis(5)) => {
                add_cancellations += 1;
            }
        }
    }
    assert!(
        add_cancellations > 0,
        "expected repeated 5ms cancellations during config debounce/reload"
    );
    assert_eq!(runtime.watched_wasm_count(), 2);
    assert_eq!(runtime.watched_dir_count(), 1);

    // Remove all plugins while cancelling next_watch_event every 7ms.
    std::fs::write(&config_path, "[]\n").unwrap();
    let mut remove_cancellations = 0usize;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline && runtime.watched_wasm_count() > 0 {
        tokio::select! {
            () = runtime.next_watch_event(&logger) => {}
            () = tokio::time::sleep(Duration::from_millis(7)) => {
                remove_cancellations += 1;
            }
        }
    }
    assert!(
        remove_cancellations > 0,
        "expected repeated 7ms cancellations during config removal debounce/reload"
    );
    assert_eq!(runtime.watched_wasm_count(), 0);
    assert_eq!(runtime.watched_dir_count(), 0);

    runtime.shutdown(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rapid_config_writes_coalesce_within_debounce_window() {
    let ws = TempWorkspace::new("config-coalesce");
    let plugins_dir = ws.path().join("plugins");
    std::fs::create_dir_all(&plugins_dir).unwrap();

    let plugin_a = plugins_dir.join("alpha.wasm");
    let plugin_b = plugins_dir.join("beta.wasm");
    let plugin_c = plugins_dir.join("gamma.wasm");
    for (path, tag) in [
        (&plugin_a, "alpha"),
        (&plugin_b, "beta"),
        (&plugin_c, "gamma"),
    ] {
        std::fs::write(
            path,
            build_static_wasm(
                &encode_postcard(&BuildMeta {
                    tag: tag.to_owned(),
                    rev: 1,
                })
                .unwrap(),
            ),
        )
        .unwrap();
    }
    let canon_a = std::fs::canonicalize(&plugin_a).unwrap();
    let canon_b = std::fs::canonicalize(&plugin_b).unwrap();
    let canon_c = std::fs::canonicalize(&plugin_c).unwrap();

    let config_path = ws.path().join("cordis.yml");
    std::fs::write(&config_path, "- id: alpha\n  name: ./plugins/alpha.wasm\n").unwrap();

    let logger_svc = LoggerService::new();
    logger_svc.set_buffer_size(64);
    let logger = logger_svc.logger("config-coalesce");
    let cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        watch: true,
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };

    let mut runtime = NativeRuntime::boot(&cfg, &logger)
        .await
        .expect("boot runtime");
    assert_eq!(runtime.watched_wasm_count(), 1);
    assert_eq!(runtime.watched_dir_count(), 1);
    assert!(runtime.latest_wasm_observer(&canon_a).is_some());

    // Issue 5 rapid back-to-back writes well inside the 40ms debounce window.
    let rapid_configs = [
        "- id: alpha\n  name: ./plugins/alpha.wasm\n- id: beta\n  name: ./plugins/beta.wasm\n",
        "- id: beta\n  name: ./plugins/beta.wasm\n",
        "- id: alpha\n  name: ./plugins/alpha.wasm\n- id: gamma\n  name: ./plugins/gamma.wasm\n",
        "- id: alpha\n  name: ./plugins/alpha.wasm\n- id: beta\n  name: ./plugins/beta.wasm\n- id: gamma\n  name: ./plugins/gamma.wasm\n",
        "- id: beta\n  name: ./plugins/beta.wasm\n- id: gamma\n  name: ./plugins/gamma.wasm\n",
    ];
    for contents in rapid_configs {
        std::fs::write(&config_path, contents).unwrap();
        tokio::time::sleep(Duration::from_millis(2)).await;
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline
        && !(runtime.watched_wasm_count() == 2
            && runtime.latest_wasm_observer(&canon_a).is_none()
            && runtime.latest_wasm_observer(&canon_b).is_some()
            && runtime.latest_wasm_observer(&canon_c).is_some())
    {
        tokio::select! {
            () = runtime.next_watch_event(&logger) => {}
            () = tokio::time::sleep(Duration::from_millis(10)) => {}
        }
    }

    assert_eq!(runtime.watched_wasm_count(), 2);
    assert_eq!(runtime.watched_dir_count(), 1);
    assert!(runtime.latest_wasm_observer(&canon_a).is_none());
    assert!(runtime.latest_wasm_observer(&canon_b).is_some());
    assert!(runtime.latest_wasm_observer(&canon_c).is_some());

    let reload_logs = logger_svc
        .buffer_snapshot()
        .iter()
        .filter(|msg| format!("{:?}", msg.args).contains("reloaded config"))
        .count();
    assert!(
        (1..rapid_configs.len()).contains(&reload_logs),
        "expected rapid writes to coalesce into fewer than {} reloads, got {reload_logs}",
        rapid_configs.len()
    );

    runtime.shutdown(None).await;
}
