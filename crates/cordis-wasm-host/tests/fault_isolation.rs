mod common;

use cordis_core::{Context, FiberOptions, FiberSnapshot, FiberState, Inject};
use cordis_wasm_host::{
    encode_postcard, WasmPluginConfig, WasmPluginLoader, WasmPluginObserver, WasmResourceLimits,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

#[tokio::test]
async fn isolates_trapping_and_infinite_loop_plugins_while_sibling_keeps_running() {
    let ctx = Context::new();

    let error_events = Arc::new(AtomicUsize::new(0));
    let error_events_clone = Arc::clone(&error_events);
    let _sub = ctx
        .components()
        .on_error(move |_report| {
            error_events_clone.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .unwrap();

    // Tight fuel budget so infinite-loop plugins trap rapidly.
    let limits = WasmResourceLimits {
        initial_fuel: Some(50_000),
        max_memory_bytes: 512 * 1024, // 512 KiB
        ..WasmResourceLimits::default()
    };
    let loader = WasmPluginLoader::new(limits).unwrap();

    // 1. Healthy sibling plugin.
    let ok_bytes = encode_postcard(&"healthy-sibling").unwrap();
    let sibling_wasm = common::build_static_plugin_wasm(&ok_bytes, &ok_bytes);
    let sibling_observer = WasmPluginObserver::new();
    let sibling_comp = loader.into_component_with_observer(
        loader
            .compile_bytes("healthy-sibling", &sibling_wasm)
            .unwrap(),
        Inject::empty(),
        Some(sibling_observer.clone()),
    );
    let sibling_fiber = ctx
        .components()
        .use_component_with(
            sibling_comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(sibling_fiber.settle().await, FiberSnapshot::Active);
    assert_eq!(sibling_fiber.state(), FiberState::Active);

    // 2. Trapping plugin (`unreachable`).
    let trap_wasm = common::build_trapping_plugin_wasm();
    let trap_comp = loader.into_component(
        loader.compile_bytes("trapping-plugin", &trap_wasm).unwrap(),
        Inject::empty(),
    );
    let trap_fiber = ctx
        .components()
        .use_component_with(
            trap_comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    let trap_snapshot = trap_fiber.settle().await;
    assert_eq!(trap_fiber.state(), FiberState::Failed);
    let trap_err = match trap_snapshot {
        FiberSnapshot::Failed { reason } => reason,
        other => panic!("expected Failed snapshot, got {other:?}"),
    };
    assert!(
        trap_err.contains("wasmtime"),
        "expected wasmtime trap error, got: {trap_err}"
    );

    // 3. Infinite-loop plugin (fuel exhaustion).
    let loop_wasm = common::build_infinite_loop_plugin_wasm();
    let loop_comp = loader.into_component(
        loader
            .compile_bytes("infinite-loop-plugin", &loop_wasm)
            .unwrap(),
        Inject::empty(),
    );
    let loop_fiber = ctx
        .components()
        .use_component_with(
            loop_comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    let loop_snapshot = loop_fiber.settle().await;
    assert_eq!(loop_fiber.state(), FiberState::Failed);
    let loop_err = match loop_snapshot {
        FiberSnapshot::Failed { reason } => reason,
        other => panic!("expected Failed snapshot, got {other:?}"),
    };
    assert!(
        loop_err.contains("fuel") || loop_err.contains("wasmtime"),
        "expected fuel exhaustion error, got: {loop_err}"
    );

    // 4. Memory-bomb plugin (`StoreLimits` violation).
    let mem_wasm = common::build_memory_bomb_plugin_wasm(64); // 64 pages = 4 MiB > 512 KiB limit
    let mem_comp = loader.into_component(
        loader
            .compile_bytes("memory-bomb-plugin", &mem_wasm)
            .unwrap(),
        Inject::empty(),
    );
    let mem_fiber = ctx
        .components()
        .use_component_with(
            mem_comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    let mem_snapshot = mem_fiber.settle().await;
    assert_eq!(mem_fiber.state(), FiberState::Failed);
    let mem_err = match mem_snapshot {
        FiberSnapshot::Failed { reason } => reason,
        other => panic!("expected Failed snapshot, got {other:?}"),
    };
    assert!(
        mem_err.contains("wasmtime"),
        "expected memory limit error, got: {mem_err}"
    );

    // ErrorEvent was emitted for each failing fiber.
    assert!(
        error_events.load(Ordering::SeqCst) >= 3,
        "expected at least 3 ErrorEvents, got {}",
        error_events.load(Ordering::SeqCst)
    );

    // Healthy sibling fiber is completely unaffected and still responds to events.
    assert_eq!(sibling_fiber.state(), FiberState::Active);
    let handle = sibling_observer.latest_handle().unwrap();
    let reply: String = handle
        .call_event_typed("ping", &"still-alive")
        .await
        .unwrap();
    assert_eq!(reply, "healthy-sibling");

    sibling_fiber.dispose().await.unwrap();
    assert!(sibling_observer.drop_tracker().all_dropped());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn isolates_epoch_abort_between_concurrent_plugins_and_runs_dispose() {
    use cordis_wasm_host::{decode_postcard, WasmRpcService};
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;
    use tokio::sync::{Mutex as AsyncMutex, Notify};

    let ctx = Context::new();

    // Synchronization gates so both plugins are deterministically executing concurrently.
    let sibling_entered = Arc::new(Notify::new());
    let sibling_release = Arc::new(Notify::new());
    let spinner_ready = Arc::new(Notify::new());
    let dispose_ran = Arc::new(AtomicBool::new(false));

    let entered_for_gate = Arc::clone(&sibling_entered);
    let release_for_gate = Arc::clone(&sibling_release);
    ctx.provide_named(
        "gate",
        Arc::new(WasmRpcService::new("gate", move |_method, _payload| {
            let entered = Arc::clone(&entered_for_gate);
            let release = Arc::clone(&release_for_gate);
            Box::pin(async move {
                entered.notify_one();
                release.notified().await;
                Ok(Vec::new())
            })
        })),
    )
    .unwrap();

    let ready_for_svc = Arc::clone(&spinner_ready);
    ctx.provide_named(
        "ready",
        Arc::new(WasmRpcService::new_sync(
            "ready",
            move |_method, _payload| {
                ready_for_svc.notify_one();
                Ok(Vec::new())
            },
        )),
    )
    .unwrap();

    let dispose_flag = Arc::clone(&dispose_ran);
    ctx.provide_named(
        "dispose_tracker",
        Arc::new(WasmRpcService::new_sync(
            "dispose_tracker",
            move |_method, _payload| {
                dispose_flag.store(true, Ordering::SeqCst);
                Ok(Vec::new())
            },
        )),
    )
    .unwrap();

    // Default `epoch_deadline: Some(1)` with unlimited fuel so only epoch interruption triggers.
    let limits = WasmResourceLimits {
        initial_fuel: None,
        epoch_deadline: Some(1),
        ..WasmResourceLimits::default()
    };
    let loader = WasmPluginLoader::new(limits).unwrap();

    // Plugin A: enters an infinite loop in `on-event` and reports `dispose()` via host RPC.
    let spin_wasm = common::build_spin_and_dispose_tracker_plugin_wasm("ready", "dispose_tracker");
    let spin_observer = WasmPluginObserver::new();
    let spin_comp = loader.into_component_with_observer(
        loader.compile_bytes("spinner", &spin_wasm).unwrap(),
        Inject::from(["ready", "dispose_tracker"]),
        Some(spin_observer.clone()),
    );
    let spin_fiber = ctx
        .components()
        .use_component_with(
            spin_comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(spin_fiber.settle().await, FiberSnapshot::Active);

    // Plugin B: healthy sibling executing concurrently while Plugin A aborts, and tracking `dispose()`.
    let sibling_reply = encode_postcard(&"sibling-survived").unwrap();
    let sibling_wasm =
        common::build_gated_loop_plugin_wasm("gate", "dispose_tracker", 10_000, &sibling_reply);
    let sibling_observer = WasmPluginObserver::new();
    let sibling_comp = loader.into_component_with_observer(
        loader
            .compile_bytes("healthy-sibling", &sibling_wasm)
            .unwrap(),
        Inject::from(["gate", "dispose_tracker"]),
        Some(sibling_observer.clone()),
    );
    let sibling_fiber = ctx
        .components()
        .use_component_with(
            sibling_comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(sibling_fiber.settle().await, FiberSnapshot::Active);

    let sibling_handle = sibling_observer.latest_handle().unwrap();
    let spin_handle = spin_observer.latest_handle().unwrap();

    // Start Plugin B so its store is actively in `on-event` with `epoch_deadline: Some(1)` armed.
    let sibling_task =
        tokio::spawn(async move { sibling_handle.call_event("work", Vec::new()).await });
    tokio::time::timeout(Duration::from_secs(2), sibling_entered.notified())
        .await
        .expect("sibling did not enter gate");

    // Start Plugin A spinning in `on-event`.
    let spin_result_slot = Arc::new(AsyncMutex::new(None));
    let spin_slot_clone = Arc::clone(&spin_result_slot);
    let spin_task = tokio::spawn(async move {
        let res = spin_handle.call_event("spin", Vec::new()).await;
        *spin_slot_clone.lock().await = Some(res);
    });
    tokio::time::timeout(Duration::from_secs(2), spinner_ready.notified())
        .await
        .expect("spinner did not reach ready gate");

    // Dispose/abort Plugin A: must interrupt Plugin A and drop its store cleanly.
    tokio::time::timeout(Duration::from_secs(3), spin_fiber.dispose())
        .await
        .expect("timed out disposing spinning plugin")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), spin_task)
        .await
        .expect("spin task did not finish after abort")
        .unwrap();

    let spin_res = spin_result_slot
        .lock()
        .await
        .take()
        .expect("spin result recorded");
    assert!(
        spin_res.is_err(),
        "expected spinning plugin call_event to be interrupted on abort, got: {spin_res:?}"
    );
    assert!(spin_observer.drop_tracker().all_dropped());

    // Release Plugin B so it executes its post-gate WASM loop (hitting epoch checks) and completes.
    sibling_release.notify_one();
    let sibling_bytes = tokio::time::timeout(Duration::from_secs(2), sibling_task)
        .await
        .expect("sibling task timed out")
        .unwrap()
        .expect("healthy sibling must not trap when another plugin aborts");
    let decoded: String = decode_postcard(&sibling_bytes).unwrap();
    assert_eq!(decoded, "sibling-survived");
    assert_eq!(sibling_fiber.state(), FiberState::Active);

    // Disposing Plugin B fires its AbortSignal before the async disposer; `lifecycle.dispose()`
    // must still run cleanly with its dedicated dispose budget instead of trapping on the abort flag.
    sibling_fiber.dispose().await.unwrap();
    assert!(
        dispose_ran.load(Ordering::SeqCst),
        "expected lifecycle.dispose() to run with its own budget after fiber abort"
    );
    assert!(sibling_observer.drop_tracker().all_dropped());
}

#[tokio::test]
async fn enforces_epoch_tick_interval_timeout_without_fuel_limit() {
    use std::time::Duration;

    let ctx = Context::new();
    let limits = WasmResourceLimits {
        initial_fuel: None,
        epoch_deadline: Some(3),
        epoch_tick_interval: Some(Duration::from_millis(10)),
        ..WasmResourceLimits::default()
    };
    let loader = WasmPluginLoader::new(limits).unwrap();

    // Healthy plugin completes well within 3 ticks.
    let ok_bytes = encode_postcard(&"fast-ok").unwrap();
    let ok_wasm = common::build_static_plugin_wasm(&ok_bytes, &ok_bytes);
    let ok_observer = WasmPluginObserver::new();
    let ok_comp = loader.into_component_with_observer(
        loader.compile_bytes("fast-plugin", &ok_wasm).unwrap(),
        Inject::empty(),
        Some(ok_observer.clone()),
    );
    let ok_fiber = ctx
        .components()
        .use_component_with(
            ok_comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(ok_fiber.settle().await, FiberSnapshot::Active);

    // Infinite-loop plugin with no fuel limit must be interrupted by `epoch_tick_interval`.
    let loop_wasm = common::build_infinite_loop_plugin_wasm();
    let loop_comp = loader.into_component(
        loader
            .compile_bytes("epoch-timeout-loop", &loop_wasm)
            .unwrap(),
        Inject::empty(),
    );
    let loop_fiber = ctx
        .components()
        .use_component_with(
            loop_comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();

    let snapshot = tokio::time::timeout(Duration::from_secs(5), loop_fiber.settle())
        .await
        .expect("epoch_tick_interval ticker did not interrupt infinite-loop plugin");
    assert_eq!(loop_fiber.state(), FiberState::Failed);
    let reason = match snapshot {
        FiberSnapshot::Failed { reason } => reason,
        other => panic!("expected Failed snapshot, got {other:?}"),
    };
    assert!(
        reason.contains("wasmtime") || reason.contains("interrupt") || reason.contains("epoch"),
        "expected epoch interruption error, got: {reason}"
    );

    ok_fiber.dispose().await.unwrap();
    assert!(ok_observer.drop_tracker().all_dropped());
}
