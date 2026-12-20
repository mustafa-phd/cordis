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
