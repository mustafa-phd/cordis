mod common;

use cordis_core::{Context, FiberOptions, FiberSnapshot, FiberState, Inject};
use cordis_wasm_host::{
    WasmPluginConfig, WasmPluginLoader, WasmPluginObserver, WasmResourceLimits, WasmTrustPolicy,
    encode_postcard,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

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
    let loader = WasmPluginLoader::new(limits)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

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
        trap_err.contains("trapping-plugin")
            && trap_err.contains("init")
            && trap_err.contains("unreachable"),
        "expected plugin name, stage, and unreachable trap class, got: {trap_err}"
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
        loop_err.contains("infinite-loop-plugin")
            && loop_err.contains("init")
            && loop_err.contains("out of fuel")
            && loop_err.contains("50000"),
        "expected plugin name, stage, out of fuel trap class, and fuel budget, got: {loop_err}"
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
        mem_err.contains("memory-bomb-plugin")
            && (mem_err.contains("instantiate") || mem_err.contains("init"))
            && mem_err.contains("memory limit exceeded")
            && mem_err.contains("524288"),
        "expected plugin name, stage, memory limit exceeded class, and byte budget, got: {mem_err}"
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
    use cordis_wasm_host::{WasmRpcService, decode_postcard};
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

    // Manual `epoch_deadline: Some(1)` with background ticking disabled and unlimited fuel
    // so only fiber-abort epoch interruption triggers.
    let limits = WasmResourceLimits {
        initial_fuel: None,
        epoch_deadline: Some(1),
        epoch_tick_interval: None,
        ..WasmResourceLimits::default()
    };
    let loader = WasmPluginLoader::new(limits)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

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
    let loader = WasmPluginLoader::new(limits)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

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
        reason.contains("epoch-timeout-loop")
            && reason.contains("init")
            && reason.contains("epoch interrupted")
            && reason.contains("3 ticks"),
        "expected plugin name, stage, epoch interrupted class, and tick budget, got: {reason}"
    );

    ok_fiber.dispose().await.unwrap();
    assert!(ok_observer.drop_tracker().all_dropped());
}

#[tokio::test]
async fn enforces_stack_overflow_limit_while_sibling_keeps_running() {
    let ctx = Context::new();
    let limits = WasmResourceLimits {
        max_wasm_stack_bytes: 64 * 1024,
        initial_fuel: None,
        ..WasmResourceLimits::default()
    };
    let loader = WasmPluginLoader::new(limits)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    let ok_bytes = encode_postcard(&"stack-sibling").unwrap();
    let sibling_wasm = common::build_static_plugin_wasm(&ok_bytes, &ok_bytes);
    let sibling_observer = WasmPluginObserver::new();
    let sibling_comp = loader.into_component_with_observer(
        loader.compile_bytes("sibling", &sibling_wasm).unwrap(),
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

    let overflow_wasm = common::build_stack_overflow_plugin_wasm();
    let overflow_comp = loader.into_component(
        loader
            .compile_bytes("stack-overflow", &overflow_wasm)
            .unwrap(),
        Inject::empty(),
    );
    let overflow_fiber = ctx
        .components()
        .use_component_with(
            overflow_comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    let snapshot = overflow_fiber.settle().await;
    assert_eq!(overflow_fiber.state(), FiberState::Failed);
    let reason = match snapshot {
        FiberSnapshot::Failed { reason } => reason,
        other => panic!("expected Failed snapshot, got {other:?}"),
    };
    assert!(
        reason.contains("stack") || reason.contains("wasmtime"),
        "expected stack overflow trap error, got: {reason}"
    );

    assert_eq!(sibling_fiber.state(), FiberState::Active);
    sibling_fiber.dispose().await.unwrap();
    assert!(sibling_observer.drop_tracker().all_dropped());
}

#[tokio::test]
async fn enforces_event_hop_limit_and_prevents_infinite_bounce() {
    use cordis_wasm_host::{WasmEvent, WasmEventEnvelope, WasmRpcService};
    use std::time::Duration;

    let ctx = Context::new();
    let bounces = Arc::new(AtomicUsize::new(0));
    let bounces_clone = Arc::clone(&bounces);
    ctx.provide_named(
        "recorder",
        Arc::new(WasmRpcService::new_sync(
            "recorder",
            move |_method, _payload| {
                bounces_clone.fetch_add(1, Ordering::SeqCst);
                Ok(Vec::new())
            },
        )),
    )
    .unwrap();

    let limits = WasmResourceLimits {
        max_event_hops: 3,
        ..WasmResourceLimits::default()
    };
    let loader = WasmPluginLoader::new(limits)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_events(["topic:bounce"]);

    let wasm = common::build_event_bounce_plugin_wasm("topic:bounce", "recorder");
    let observer = WasmPluginObserver::new();
    let comp = loader.into_component_with_observer(
        loader.compile_bytes("bouncer", &wasm).unwrap(),
        Inject::from(["recorder"]),
        Some(observer.clone()),
    );
    let fiber = ctx
        .components()
        .use_component_with(
            comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    // Emit initial event at hop 0:
    // hop 0 -> guest emits hop 1 -> guest emits hop 2 -> guest emits hop 3 -> hop 4 rejected.
    // Total deliveries = 4 (hops 0, 1, 2, 3).
    ctx.events()
        .emit::<WasmEvent>(&WasmEventEnvelope {
            event_name: "topic:bounce".to_owned(),
            payload: vec![1, 2, 3],
            hops: 0,
        })
        .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while bounces.load(Ordering::SeqCst) < 4 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Wait briefly to confirm no additional bounces occur past the cap.
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        bounces.load(Ordering::SeqCst),
        4,
        "expected exactly 4 deliveries (hops 0..=3) before hop limit stops re-emission"
    );

    fiber.dispose().await.unwrap();
    assert!(observer.drop_tracker().all_dropped());
}

#[tokio::test]
async fn enforces_payload_size_limits_across_service_events_and_fs() {
    use cordis_fs::Fs;
    use cordis_fs::memory::MemoryFs;
    use cordis_wasm_host::{WasmFsScope, WasmRpcService};
    use url::Url;

    let ctx = Context::new();
    ctx.provide_named(
        "echo",
        Arc::new(WasmRpcService::new_sync("echo", |_method, payload| {
            Ok(payload)
        })),
    )
    .unwrap();

    let fs = Fs::new();
    let _guard = fs.mount("memory:", Arc::new(MemoryFs::new())).unwrap();
    fs.mkdir(
        Url::parse("memory:///sandbox").unwrap(),
        cordis_fs::MkdirOptions { recursive: true },
    )
    .await
    .unwrap();
    let scope = WasmFsScope::new(fs, Url::parse("memory:///sandbox/").unwrap()).unwrap();

    let limits = WasmResourceLimits {
        max_payload_bytes: 64,
        ..WasmResourceLimits::default()
    };
    let loader = WasmPluginLoader::new(limits)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_fs_scope(scope)
        .with_allowed_events(["topic:payload"]);

    // 1. service::call accepts 64 bytes and rejects 65 bytes.
    let svc_wasm = common::build_service_calling_plugin_wasm("echo", "echo", None);
    let svc_compiled = loader.compile_bytes("svc-payload", &svc_wasm).unwrap();

    let ok_svc = ctx
        .components()
        .use_component_with(
            loader.into_component(svc_compiled.clone(), Inject::from(["echo"])),
            Arc::new(WasmPluginConfig::from_raw(vec![b'a'; 64])),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(ok_svc.settle().await, FiberSnapshot::Active);
    ok_svc.dispose().await.unwrap();

    let bad_svc = ctx
        .components()
        .use_component_with(
            loader.into_component(svc_compiled, Inject::from(["echo"])),
            Arc::new(WasmPluginConfig::from_raw(vec![b'a'; 65])),
            FiberOptions::default(),
        )
        .unwrap();
    match bad_svc.settle().await {
        FiberSnapshot::Failed { reason } => assert!(
            reason.contains("payload size 65 exceeds maximum allowed 64 bytes"),
            "unexpected service::call error: {reason}"
        ),
        other => panic!("expected Failed snapshot for oversized service::call, got {other:?}"),
    }

    // 2. events::emit accepts 64 bytes and rejects 65 bytes.
    let emit_wasm = common::build_event_emit_plugin_wasm("topic:payload");
    let emit_compiled = loader.compile_bytes("emit-payload", &emit_wasm).unwrap();

    let ok_emit = ctx
        .components()
        .use_component_with(
            loader.into_component(emit_compiled.clone(), Inject::empty()),
            Arc::new(WasmPluginConfig::from_raw(vec![b'b'; 64])),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(ok_emit.settle().await, FiberSnapshot::Active);
    ok_emit.dispose().await.unwrap();

    let bad_emit = ctx
        .components()
        .use_component_with(
            loader.into_component(emit_compiled, Inject::empty()),
            Arc::new(WasmPluginConfig::from_raw(vec![b'b'; 65])),
            FiberOptions::default(),
        )
        .unwrap();
    match bad_emit.settle().await {
        FiberSnapshot::Failed { reason } => assert!(
            reason.contains("payload size 65 exceeds maximum allowed 64 bytes"),
            "unexpected events::emit error: {reason}"
        ),
        other => panic!("expected Failed snapshot for oversized events::emit, got {other:?}"),
    }

    // 3. fs::write_file accepts 64 bytes and rejects 65 bytes.
    let ok_fs_wasm = common::build_fs_writer_plugin_wasm("small.bin", &[b'c'; 64]);
    let ok_fs = ctx
        .components()
        .use_component_with(
            loader.into_component(
                loader.compile_bytes("fs-ok", &ok_fs_wasm).unwrap(),
                Inject::empty(),
            ),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(ok_fs.settle().await, FiberSnapshot::Active);
    ok_fs.dispose().await.unwrap();

    let bad_fs_wasm = common::build_fs_writer_plugin_wasm("too_big.bin", &[b'c'; 65]);
    let bad_fs = ctx
        .components()
        .use_component_with(
            loader.into_component(
                loader.compile_bytes("fs-too-big", &bad_fs_wasm).unwrap(),
                Inject::empty(),
            ),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    match bad_fs.settle().await {
        FiberSnapshot::Failed { reason } => assert!(
            reason.contains("payload size 65 exceeds maximum allowed 64 bytes"),
            "unexpected fs::write_file error: {reason}"
        ),
        other => panic!("expected Failed snapshot for oversized fs::write_file, got {other:?}"),
    }
}

#[tokio::test]
async fn enforces_subscription_cap_and_deny_by_default_event_gating() {
    let ctx = Context::new();

    // 1. Default loader denies both events::subscribe and events::emit.
    let default_loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    let sub_wasm = common::build_event_multi_subscribe_plugin_wasm("topic:secret", 1);
    let denied_sub = ctx
        .components()
        .use_component_with(
            default_loader.into_component(
                default_loader
                    .compile_bytes("denied-sub", &sub_wasm)
                    .unwrap(),
                Inject::empty(),
            ),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    match denied_sub.settle().await {
        FiberSnapshot::Failed { reason } => assert!(
            reason.contains("capability denied") && reason.contains("topic:secret"),
            "expected event subscribe capability denial, got: {reason}"
        ),
        other => panic!("expected Failed snapshot for denied subscribe, got {other:?}"),
    }

    let emit_wasm = common::build_event_emit_plugin_wasm("topic:secret");
    let denied_emit = ctx
        .components()
        .use_component_with(
            default_loader.into_component(
                default_loader
                    .compile_bytes("denied-emit", &emit_wasm)
                    .unwrap(),
                Inject::empty(),
            ),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    match denied_emit.settle().await {
        FiberSnapshot::Failed { reason } => assert!(
            reason.contains("capability denied") && reason.contains("topic:secret"),
            "expected event emit capability denial, got: {reason}"
        ),
        other => panic!("expected Failed snapshot for denied emit, got {other:?}"),
    }

    // 2. Subscription cap allows up to `max_subscriptions` and rejects the next one.
    let limits = WasmResourceLimits {
        max_subscriptions: 3,
        ..WasmResourceLimits::default()
    };
    let capped_loader = WasmPluginLoader::new(limits)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_events(["topic:capped"]);

    let ok_sub_wasm = common::build_event_multi_subscribe_plugin_wasm("topic:capped", 3);
    let ok_sub = ctx
        .components()
        .use_component_with(
            capped_loader.into_component(
                capped_loader.compile_bytes("sub-3", &ok_sub_wasm).unwrap(),
                Inject::empty(),
            ),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(ok_sub.settle().await, FiberSnapshot::Active);
    ok_sub.dispose().await.unwrap();

    let over_sub_wasm = common::build_event_multi_subscribe_plugin_wasm("topic:capped", 4);
    let over_sub = ctx
        .components()
        .use_component_with(
            capped_loader.into_component(
                capped_loader
                    .compile_bytes("sub-4", &over_sub_wasm)
                    .unwrap(),
                Inject::empty(),
            ),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    match over_sub.settle().await {
        FiberSnapshot::Failed { reason } => assert!(
            reason.contains("subscription limit exceeded") && reason.contains("max 3"),
            "expected subscription cap error, got: {reason}"
        ),
        other => panic!("expected Failed snapshot for subscription cap, got {other:?}"),
    }
}

#[tokio::test]
async fn preserves_wasmtime_error_source_and_structured_event_trap_context() {
    use cordis_wasm_host::{WasmLifecycleStage, WasmTrapKind};
    use std::error::Error as StdError;

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    // 1. Compilation error carries plugin name, Compile stage, and `Error::source() == Some`.
    let compile_err = loader
        .compile_bytes("bad-compile", b"\0asm\x01\x00\x00\x00invalid")
        .err()
        .expect("expected compilation failure");
    assert_eq!(compile_err.plugin_name(), Some("bad-compile"));
    assert_eq!(compile_err.stage(), Some(WasmLifecycleStage::Compile));
    assert!(compile_err.is_wasmtime());
    let inner = StdError::source(&compile_err).expect("outer Plugin error must expose source");
    assert!(
        inner.source().is_some(),
        "WasmHostError::Wasmtime must return Some from Error::source"
    );

    // 2. Event trap carries plugin name, Event stage, event name, Unreachable trap kind,
    // and preserves the underlying Wasmtime error chain.
    let ctx = Context::new();
    let trap_wasm = common::build_trapping_event_plugin_wasm();
    let observer = WasmPluginObserver::new();
    let comp = loader.into_component_with_observer(
        loader.compile_bytes("event-trapper", &trap_wasm).unwrap(),
        Inject::empty(),
        Some(observer.clone()),
    );
    let fiber = ctx
        .components()
        .use_component_with(
            comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    let handle = observer.latest_handle().unwrap();
    let err = handle
        .call_event("orders:process", Vec::new())
        .await
        .expect_err("expected unreachable trap in on-event");
    assert_eq!(err.plugin_name(), Some("event-trapper"));
    assert_eq!(err.stage(), Some(WasmLifecycleStage::Event));
    assert_eq!(
        err.context().and_then(|c| c.event_name.as_deref()),
        Some("orders:process")
    );
    assert_eq!(err.trap_kind(), Some(&WasmTrapKind::Unreachable));
    assert!(err.is_wasmtime());

    let rendered = err.to_string();
    assert!(
        rendered.contains("event-trapper")
            && rendered.contains("on-event")
            && rendered.contains("orders:process")
            && rendered.contains("unreachable"),
        "unexpected rendered event trap error: {rendered}"
    );
    let inner_wasmtime = StdError::source(&err).expect("Plugin error must expose inner Wasmtime");
    assert!(
        inner_wasmtime.source().is_some(),
        "Wasmtime variant must expose underlying wasmtime::Error via Error::source"
    );

    fiber.dispose().await.unwrap();
    assert!(observer.drop_tracker().all_dropped());
}

#[tokio::test]
async fn tracks_event_queue_overflow_drops_via_observer_counter_and_callback() {
    use cordis_wasm_host::{WasmEvent, WasmEventEnvelope, WasmRpcService};
    use std::sync::Mutex;
    use std::time::Duration;
    use tokio::sync::Notify;

    let ctx = Context::new();
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());

    let entered_clone = Arc::clone(&entered);
    let release_clone = Arc::clone(&release);
    ctx.provide_named(
        "blocker",
        Arc::new(WasmRpcService::new("blocker", move |_method, _payload| {
            let entered = Arc::clone(&entered_clone);
            let release = Arc::clone(&release_clone);
            Box::pin(async move {
                entered.notify_one();
                release.notified().await;
                Ok(Vec::new())
            })
        })),
    )
    .unwrap();

    let limits = WasmResourceLimits {
        event_queue_capacity: 2,
        ..WasmResourceLimits::default()
    };
    let loader = WasmPluginLoader::new(limits)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_events(["topic:burst"]);

    let dropped_topics: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let dropped_topics_clone = Arc::clone(&dropped_topics);
    let observer = WasmPluginObserver::new().with_on_event_dropped(move |topic| {
        dropped_topics_clone.lock().unwrap().push(topic.to_owned());
    });

    let wasm = common::build_event_pubsub_plugin_wasm("topic:burst", "blocker");
    let comp = loader.into_component_with_observer(
        loader.compile_bytes("burst-sub", &wasm).unwrap(),
        Inject::from(["blocker"]),
        Some(observer.clone()),
    );
    let fiber = ctx
        .components()
        .use_component_with(
            comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    // Emit 1st event and wait until delivery_task is blocked inside `blocker`.
    ctx.events()
        .emit::<WasmEvent>(&WasmEventEnvelope {
            event_name: "topic:burst".to_owned(),
            payload: vec![0],
            hops: 0,
        })
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), entered.notified())
        .await
        .expect("delivery task must enter blocker service");

    // Emit 8 more events while capacity is 2 -> at least 6 must be dropped without blocking emitter.
    for i in 1..=8u8 {
        ctx.events()
            .emit::<WasmEvent>(&WasmEventEnvelope {
                event_name: "topic:burst".to_owned(),
                payload: vec![i],
                hops: 0,
            })
            .unwrap();
    }

    assert!(
        observer.dropped_event_count() >= 6,
        "expected at least 6 dropped events, got {}",
        observer.dropped_event_count()
    );
    let recorded = dropped_topics.lock().unwrap().clone();
    assert_eq!(recorded.len() as u64, observer.dropped_event_count());
    assert!(recorded.iter().all(|t| t == "topic:burst"));

    release.notify_waiters();
    fiber.dispose().await.unwrap();
    assert!(observer.drop_tracker().all_dropped());
}

#[tokio::test]
async fn surfaces_async_delivery_traps_and_guest_errors_while_keeping_plugin_responsive() {
    use cordis_wasm_host::{WasmEvent, WasmEventEnvelope, WasmRpcService, WasmTrapKind};
    use std::sync::Mutex;
    use std::time::Duration;

    let ctx = Context::new();
    let ok_deliveries = Arc::new(AtomicUsize::new(0));
    let ok_deliveries_clone = Arc::clone(&ok_deliveries);

    ctx.provide_named(
        "delivery_rec",
        Arc::new(WasmRpcService::new_sync(
            "delivery_rec",
            move |_method, payload| {
                if payload.first() == Some(&3) {
                    return Err("guest-app-error".to_owned());
                }
                ok_deliveries_clone.fetch_add(1, Ordering::SeqCst);
                Ok(payload)
            },
        )),
    )
    .unwrap();

    let host_error_reports: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let host_error_reports_clone = Arc::clone(&host_error_reports);
    let _err_sub = ctx
        .components()
        .on_error(move |report| {
            host_error_reports_clone
                .lock()
                .unwrap()
                .push(report.error.to_string());
            Ok(())
        })
        .unwrap();

    type ObservedErrors = Arc<Mutex<Vec<(String, Option<WasmTrapKind>)>>>;
    let observer_errors: ObservedErrors = Arc::new(Mutex::new(Vec::new()));
    let observer_errors_clone = Arc::clone(&observer_errors);
    let observer = WasmPluginObserver::new().with_on_error(move |err| {
        observer_errors_clone
            .lock()
            .unwrap()
            .push((err.to_string(), err.trap_kind().cloned()));
    });

    let limits = WasmResourceLimits {
        initial_fuel: Some(50_000),
        ..WasmResourceLimits::default()
    };
    let loader = WasmPluginLoader::new(limits)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_events(["topic:test"]);

    let wasm = common::build_subscribed_conditional_trap_plugin_wasm("topic:test", "delivery_rec");
    let comp = loader.into_component_with_observer(
        loader.compile_bytes("faulty-delivery", &wasm).unwrap(),
        Inject::from(["delivery_rec"]),
        Some(observer.clone()),
    );
    let fiber = ctx
        .components()
        .use_component_with(
            comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    // 1. GuestError (`payload[0] == 3`)
    ctx.events()
        .emit::<WasmEvent>(&WasmEventEnvelope {
            event_name: "topic:test".to_owned(),
            payload: vec![3],
            hops: 0,
        })
        .unwrap();
    // 2. Unreachable trap (`payload[0] == 1`)
    ctx.events()
        .emit::<WasmEvent>(&WasmEventEnvelope {
            event_name: "topic:test".to_owned(),
            payload: vec![1],
            hops: 0,
        })
        .unwrap();
    // 3. OutOfFuel trap (`payload[0] == 2`)
    ctx.events()
        .emit::<WasmEvent>(&WasmEventEnvelope {
            event_name: "topic:test".to_owned(),
            payload: vec![2],
            hops: 0,
        })
        .unwrap();
    // 4. Subsequent valid event (`payload[0] == 0`) must still be delivered cleanly!
    ctx.events()
        .emit::<WasmEvent>(&WasmEventEnvelope {
            event_name: "topic:test".to_owned(),
            payload: vec![0],
            hops: 0,
        })
        .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while (observer.error_count() < 3 || ok_deliveries.load(Ordering::SeqCst) < 1)
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert_eq!(observer.error_count(), 3);
    assert_eq!(
        ok_deliveries.load(Ordering::SeqCst),
        1,
        "plugin must remain responsive for valid events after GuestError, Unreachable, and OutOfFuel"
    );

    let obs_errs = observer_errors.lock().unwrap().clone();
    assert!(
        obs_errs
            .iter()
            .any(|(msg, _)| msg.contains("guest-app-error"))
    );
    assert!(
        obs_errs
            .iter()
            .any(|(_, trap)| matches!(trap, Some(WasmTrapKind::Unreachable)))
    );
    assert!(
        obs_errs
            .iter()
            .any(|(_, trap)| matches!(trap, Some(WasmTrapKind::OutOfFuel { .. })))
    );

    let host_errs = host_error_reports.lock().unwrap().clone();
    assert!(
        host_errs.len() >= 3,
        "expected ErrorEvent to receive all 3 delivery failures, got: {host_errs:?}"
    );

    fiber.dispose().await.unwrap();
    assert!(observer.drop_tracker().all_dropped());
}

#[tokio::test]
async fn default_epoch_ticker_interrupts_runaway_plugin_without_manual_configuration() {
    use cordis_wasm_host::{DEFAULT_EPOCH_DEADLINE, DEFAULT_EPOCH_TICK_INTERVAL};
    use std::time::Duration;

    let default_limits = WasmResourceLimits::default();
    assert_eq!(
        default_limits.epoch_tick_interval,
        Some(DEFAULT_EPOCH_TICK_INTERVAL)
    );
    assert_eq!(default_limits.epoch_deadline, Some(DEFAULT_EPOCH_DEADLINE));

    // Keep the default `epoch_tick_interval` (50ms) untouched and disable fuel; use a short
    // deadline so the test completes quickly while exercising the default background ticker.
    let limits = WasmResourceLimits {
        initial_fuel: None,
        epoch_deadline: Some(4),
        ..WasmResourceLimits::default()
    };
    let loader = WasmPluginLoader::new(limits)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    let ctx = Context::new();
    let wasm = common::build_infinite_loop_plugin_wasm();
    let compiled = loader.compile_bytes("default-epoch-loop", &wasm).unwrap();
    let comp = loader.into_component(compiled, Inject::empty());

    let fiber = ctx
        .components()
        .use_component_with(
            comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();

    let snapshot = tokio::time::timeout(Duration::from_secs(3), fiber.settle())
        .await
        .expect("default epoch ticker must interrupt runaway plugin without hanging");
    match snapshot {
        FiberSnapshot::Failed { reason } => {
            assert!(
                reason.contains("epoch"),
                "expected epoch interruption error, got: {reason}"
            );
        }
        other => panic!("expected Failed snapshot due to default epoch ticker, got: {other:?}"),
    }
}

#[tokio::test]
async fn pooled_plugin_subscriptions_survive_single_slot_trap_and_deduplicate_across_slots() {
    use cordis_wasm_host::{WasmEvent, WasmEventEnvelope, WasmRpcService};
    use std::sync::Mutex;
    use std::time::Duration;

    let ctx = Context::new();
    let recorded: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = Arc::clone(&recorded);
    let recorder = Arc::new(WasmRpcService::new("recorder", move |_method, payload| {
        let recorded = Arc::clone(&recorded_clone);
        Box::pin(async move {
            // Brief yield so concurrent calls force pool slot #2 to instantiate.
            tokio::time::sleep(Duration::from_millis(25)).await;
            recorded.lock().unwrap().push(payload);
            Ok(Vec::new())
        })
    }));
    ctx.provide_named("recorder", recorder).unwrap();

    // `max_subscriptions: 1` proves cross-slot re-init deduplicates instead of inflating the cap.
    let limits = WasmResourceLimits {
        max_concurrent_instances: 2,
        max_subscriptions: 1,
        ..WasmResourceLimits::default()
    };
    let loader = WasmPluginLoader::new(limits)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_events(["topic:resilient"]);

    let wasm = common::build_subscribed_conditional_trap_plugin_wasm("topic:resilient", "recorder");
    let observer = WasmPluginObserver::new();
    let comp = loader.into_component_with_observer(
        loader.compile_bytes("resilient-pool", &wasm).unwrap(),
        Inject::from_names(["recorder"]),
        Some(observer.clone()),
    );

    let fiber = ctx
        .components()
        .use_component_with(
            comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    let handle = observer.latest_handle().unwrap();

    // 1. Trigger a single-slot trap via `on-event` (payload[0] == 1 -> unreachable).
    //    The trapped slot drops, but the fiber-scoped subscription MUST survive.
    let trap_err = handle
        .call_event("topic:resilient", vec![1])
        .await
        .unwrap_err();
    assert!(trap_err.is_wasmtime(), "expected trap, got: {trap_err}");

    // 2. Emit on the host bus after the trap: a fresh replacement slot instantiates,
    //    calls `subscribe("topic:resilient")` in `init` (deduped in O(1) without hitting
    //    `max_subscriptions: 1`), and delivers the event cleanly.
    ctx.events()
        .emit::<WasmEvent>(&WasmEventEnvelope {
            event_name: "topic:resilient".to_owned(),
            payload: vec![9, 42],
            hops: 1,
        })
        .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if !recorded.lock().unwrap().is_empty() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "subscription did not survive single-slot trap"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(*recorded.lock().unwrap(), vec![vec![9, 42]]);

    // 3. Force a second pool slot to instantiate concurrently so both slots run `init`
    //    and subscribe to `"topic:resilient"`.
    let (r1, r2) = tokio::join!(
        handle.call_event("topic:resilient", vec![9, 1]),
        handle.call_event("topic:resilient", vec![9, 2]),
    );
    r1.unwrap();
    r2.unwrap();
    recorded.lock().unwrap().clear();

    // 4. Emit once on `"topic:resilient"` with 2 warm pool slots: MUST deliver exactly ONCE.
    ctx.events()
        .emit::<WasmEvent>(&WasmEventEnvelope {
            event_name: "topic:resilient".to_owned(),
            payload: vec![9, 99],
            hops: 1,
        })
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        *recorded.lock().unwrap(),
        vec![vec![9, 99]],
        "multi-slot pool must deduplicate subscriptions and deliver each event once"
    );

    // 5. Dispose fiber and verify all stores and subscriptions are cleanly drained.
    fiber.dispose().await.unwrap();
    assert!(observer.drop_tracker().all_dropped());
    assert_eq!(
        ctx.events()
            .listener_count(<WasmEvent as cordis_core::EventKey>::NAME),
        0
    );
}

#[tokio::test(flavor = "current_thread")]
async fn cooperative_yields_allow_sibling_progress_under_epoch_ticking() {
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    let ctx = Context::new();
    let limits = WasmResourceLimits {
        initial_fuel: None,
        epoch_deadline: Some(25),
        epoch_tick_interval: Some(Duration::from_millis(5)),
        fuel_async_yield_interval: None,
        ..WasmResourceLimits::default()
    };
    let loader = WasmPluginLoader::new(limits)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    let loop_wasm = common::build_infinite_loop_plugin_wasm();
    let loop_comp = loader.into_component(
        loader
            .compile_bytes("epoch-yield-loop", &loop_wasm)
            .unwrap(),
        Inject::empty(),
    );

    let guest_done = Arc::new(AtomicBool::new(false));
    let sibling_ticks = Arc::new(AtomicUsize::new(0));
    let done_for_sibling = Arc::clone(&guest_done);
    let ticks_for_sibling = Arc::clone(&sibling_ticks);

    let sibling = tokio::spawn(async move {
        while !done_for_sibling.load(Ordering::Acquire) {
            ticks_for_sibling.fetch_add(1, Ordering::Relaxed);
            tokio::task::yield_now().await;
        }
    });

    let fiber = ctx
        .components()
        .use_component_with(
            loop_comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    let snapshot = tokio::time::timeout(Duration::from_secs(5), fiber.settle())
        .await
        .expect("epoch-ticking infinite loop must terminate");
    guest_done.store(true, Ordering::Release);
    sibling.await.unwrap();

    assert!(
        matches!(snapshot, FiberSnapshot::Failed { .. }),
        "expected Failed snapshot, got {snapshot:?}"
    );
    let observed = sibling_ticks.load(Ordering::Relaxed);
    assert!(
        observed >= 5,
        "expected sibling task to make cooperative progress on current_thread runtime under epoch ticking, got {observed} ticks"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn cooperative_yields_allow_sibling_progress_in_fuel_only_mode() {
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    for fuel_interval in [None, Some(0)] {
        let ctx = Context::new();
        let limits = WasmResourceLimits {
            initial_fuel: Some(if fuel_interval == Some(0) {
                200
            } else {
                400_000
            }),
            epoch_deadline: None,
            epoch_tick_interval: None,
            fuel_async_yield_interval: fuel_interval,
            ..WasmResourceLimits::default()
        };
        let loader = WasmPluginLoader::new(limits)
            .unwrap()
            .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

        let loop_wasm = common::build_infinite_loop_plugin_wasm();
        let loop_comp = loader.into_component(
            loader.compile_bytes("fuel-yield-loop", &loop_wasm).unwrap(),
            Inject::empty(),
        );

        let guest_done = Arc::new(AtomicBool::new(false));
        let sibling_ticks = Arc::new(AtomicUsize::new(0));
        let done_for_sibling = Arc::clone(&guest_done);
        let ticks_for_sibling = Arc::clone(&sibling_ticks);

        let sibling = tokio::spawn(async move {
            while !done_for_sibling.load(Ordering::Acquire) {
                ticks_for_sibling.fetch_add(1, Ordering::Relaxed);
                tokio::task::yield_now().await;
            }
        });

        let fiber = ctx
            .components()
            .use_component_with(
                loop_comp,
                Arc::new(WasmPluginConfig::empty()),
                FiberOptions::default(),
            )
            .unwrap();
        let snapshot = tokio::time::timeout(Duration::from_secs(5), fiber.settle())
            .await
            .expect("fuel-only infinite loop must terminate");
        guest_done.store(true, Ordering::Release);
        sibling.await.unwrap();

        assert!(
            matches!(snapshot, FiberSnapshot::Failed { .. }),
            "expected Failed snapshot for fuel_interval={fuel_interval:?}, got {snapshot:?}"
        );
        let observed = sibling_ticks.load(Ordering::Relaxed);
        assert!(
            observed >= 5,
            "expected sibling task to make cooperative progress on current_thread runtime in fuel-only mode (fuel_interval={fuel_interval:?}), got {observed} ticks"
        );
    }
}
