use crate::common;
use cordis_core::{Context, FiberOptions, FiberSnapshot, FiberState, Inject};
use cordis_package_wasm::{
  WasmLifecycleStage, WasmLogLevel, WasmLogSink, WasmPluginConfig, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver, WasmResourceLimits, WasmTrapKind, WasmTrustPolicy, WasmWasiPolicy,
  WasmWasiStdioMode, encode_postcard,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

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
    init_fuel: Some(50_000),
    initial_fuel: Some(50_000),
    max_memory_bytes: 512 * 1024, // 512 KiB
    ..WasmResourceLimits::default()
  };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);

  // 1. Healthy sibling plugin.
  let ok_bytes = encode_postcard(&"healthy-sibling").unwrap();
  let sibling_wasm = common::build_static_plugin_wasm(&ok_bytes, &ok_bytes);
  let sibling_observer = WasmPluginObserver::new();
  let sibling_comp = loader
    .into_component(
      loader
        .compile(cordis_package_wasm::WasmSource::Bytes { name: ("healthy-sibling").into(), bytes: (sibling_wasm) }, cordis_package_wasm::CompileOptions::default())
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::empty(), manifest: None, observer: Some(sibling_observer.clone()) },
    )
    .unwrap();
  let sibling_fiber = ctx.components().use_component_with(sibling_comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(sibling_fiber.settle().await, FiberSnapshot::Active);
  assert_eq!(sibling_fiber.state(), FiberState::Active);

  // 2. Trapping plugin (`unreachable`).
  let trap_wasm = common::build_trapping_plugin_wasm();
  let trap_comp = loader
    .into_component(
      loader
        .compile(cordis_package_wasm::WasmSource::Bytes { name: ("trapping-plugin").into(), bytes: (trap_wasm) }, cordis_package_wasm::CompileOptions::default())
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::empty(), ..cordis_package_wasm::ComponentOptions::default() },
    )
    .unwrap();
  let trap_fiber = ctx.components().use_component_with(trap_comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  let trap_snapshot = trap_fiber.settle().await;
  assert_eq!(trap_fiber.state(), FiberState::Failed);
  let trap_err = match trap_snapshot {
    FiberSnapshot::Failed { reason } => reason,
    other => panic!("expected Failed snapshot, got {other:?}"),
  };
  assert!(trap_err.contains("trapping-plugin") && trap_err.contains("apply") && trap_err.contains("unreachable"), "expected plugin name, stage, and unreachable trap class, got: {trap_err}");

  // 3. Infinite-loop plugin (fuel exhaustion).
  let loop_wasm = common::build_infinite_loop_plugin_wasm();
  let loop_comp = loader
    .into_component(
      loader
        .compile(cordis_package_wasm::WasmSource::Bytes { name: ("infinite-loop-plugin").into(), bytes: (loop_wasm) }, cordis_package_wasm::CompileOptions::default())
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::empty(), ..cordis_package_wasm::ComponentOptions::default() },
    )
    .unwrap();
  let loop_fiber = ctx.components().use_component_with(loop_comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  let loop_snapshot = loop_fiber.settle().await;
  assert_eq!(loop_fiber.state(), FiberState::Failed);
  let loop_err = match loop_snapshot {
    FiberSnapshot::Failed { reason } => reason,
    other => panic!("expected Failed snapshot, got {other:?}"),
  };
  assert!(
    loop_err.contains("infinite-loop-plugin") && loop_err.contains("apply") && loop_err.contains("out of fuel") && loop_err.contains("50000"),
    "expected plugin name, stage, out of fuel trap class, and fuel budget, got: {loop_err}"
  );

  // 4. Memory-bomb plugin (`StoreLimits` violation).
  let mem_wasm = common::build_memory_bomb_plugin_wasm(64); // 64 pages = 4 MiB > 512 KiB limit
  let mem_comp = loader
    .into_component(
      loader
        .compile(cordis_package_wasm::WasmSource::Bytes { name: ("memory-bomb-plugin").into(), bytes: (mem_wasm) }, cordis_package_wasm::CompileOptions::default())
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::empty(), ..cordis_package_wasm::ComponentOptions::default() },
    )
    .unwrap();
  let mem_fiber = ctx.components().use_component_with(mem_comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  let mem_snapshot = mem_fiber.settle().await;
  assert_eq!(mem_fiber.state(), FiberState::Failed);
  let mem_err = match mem_snapshot {
    FiberSnapshot::Failed { reason } => reason,
    other => panic!("expected Failed snapshot, got {other:?}"),
  };
  assert!(
    mem_err.contains("memory-bomb-plugin") && (mem_err.contains("instantiate") || mem_err.contains("apply")) && mem_err.contains("memory limit exceeded") && mem_err.contains("524288"),
    "expected plugin name, stage, memory limit exceeded class, and byte budget, got: {mem_err}"
  );

  // ErrorEvent was emitted for each failing fiber.
  assert!(error_events.load(Ordering::SeqCst) >= 3, "expected at least 3 ErrorEvents, got {}", error_events.load(Ordering::SeqCst));

  // Healthy sibling fiber is completely unaffected and still responds to calls.
  assert_eq!(sibling_fiber.state(), FiberState::Active);
  let handle = sibling_observer.latest_handle().unwrap();
  let reply: String = handle.call_service_typed("ping", "ping", &"still-alive").await.unwrap();
  assert_eq!(reply, "healthy-sibling");

  sibling_fiber.dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn isolates_epoch_abort_between_concurrent_plugins_and_runs_dispose() {
  use cordis_package_wasm::{WasmRpcService, decode_postcard};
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
  ctx
    .provide_named(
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
  ctx
    .provide_named(
      "ready",
      Arc::new(WasmRpcService::new_sync("ready", move |_method, _payload| {
        ready_for_svc.notify_one();
        Ok(Vec::new())
      })),
    )
    .unwrap();

  let dispose_flag = Arc::clone(&dispose_ran);
  ctx
    .provide_named(
      "dispose_tracker",
      Arc::new(WasmRpcService::new_sync("dispose_tracker", move |_method, _payload| {
        dispose_flag.store(true, Ordering::SeqCst);
        Ok(Vec::new())
      })),
    )
    .unwrap();

  // Manual `epoch_deadline: Some(1)` with background ticking disabled and unlimited fuel
  // so only fiber-abort epoch interruption triggers.
  let limits = WasmResourceLimits { initial_fuel: None, epoch_deadline: Some(1), epoch_tick_interval: None, ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);

  // Plugin A: enters an infinite loop in `on-event` and reports `dispose()` via host RPC.
  let spin_wasm = common::build_spin_and_dispose_tracker_plugin_wasm("ready", "dispose_tracker");
  let spin_observer = WasmPluginObserver::new();
  let spin_comp = loader
    .into_component(
      loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("spinner").into(), bytes: (spin_wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::from(["ready", "dispose_tracker"]), manifest: None, observer: Some(spin_observer.clone()) },
    )
    .unwrap();
  let spin_fiber = ctx.components().use_component_with(spin_comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(spin_fiber.settle().await, FiberSnapshot::Active);

  // Plugin B: healthy sibling executing concurrently while Plugin A aborts, and tracking `dispose()`.
  let sibling_reply = encode_postcard(&"sibling-survived").unwrap();
  let sibling_wasm = common::build_gated_loop_plugin_wasm("gate", "dispose_tracker", 10_000, &sibling_reply);
  let sibling_observer = WasmPluginObserver::new();
  let sibling_comp = loader
    .into_component(
      loader
        .compile(cordis_package_wasm::WasmSource::Bytes { name: ("healthy-sibling").into(), bytes: (sibling_wasm) }, cordis_package_wasm::CompileOptions::default())
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::from(["gate", "dispose_tracker"]), manifest: None, observer: Some(sibling_observer.clone()) },
    )
    .unwrap();
  let sibling_fiber = ctx.components().use_component_with(sibling_comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(sibling_fiber.settle().await, FiberSnapshot::Active);

  let sibling_handle = sibling_observer.latest_handle().unwrap();
  let spin_handle = spin_observer.latest_handle().unwrap();

  // Start Plugin B so its store is actively in `on-call` with `epoch_deadline: Some(1)` armed.
  let sibling_task = tokio::spawn(async move { sibling_handle.call_service("work", "work", Vec::new()).await });
  tokio::time::timeout(Duration::from_secs(2), sibling_entered.notified()).await.expect("sibling did not enter gate");

  // Start Plugin A spinning in `on-event`.
  let spin_result_slot = Arc::new(AsyncMutex::new(None));
  let spin_slot_clone = Arc::clone(&spin_result_slot);
  let spin_task = tokio::spawn(async move {
    let res = spin_handle.call_event_bytes("spin", &[]).await;
    *spin_slot_clone.lock().await = Some(res);
  });
  tokio::time::timeout(Duration::from_secs(2), spinner_ready.notified()).await.expect("spinner did not reach ready gate");

  // Dispose/abort Plugin A: must interrupt Plugin A and drop its store cleanly.
  tokio::time::timeout(Duration::from_secs(3), spin_fiber.dispose()).await.expect("timed out disposing spinning plugin").unwrap();
  tokio::time::timeout(Duration::from_secs(2), spin_task).await.expect("spin task did not finish after abort").unwrap();

  let spin_res = spin_result_slot.lock().await.take().expect("spin result recorded");
  assert!(spin_res.is_err(), "expected spinning plugin call_event to be interrupted on abort, got: {spin_res:?}");

  // Release Plugin B so it executes its post-gate WASM loop (hitting epoch checks) and completes.
  sibling_release.notify_one();
  let sibling_bytes = tokio::time::timeout(Duration::from_secs(2), sibling_task).await.expect("sibling task timed out").unwrap().expect("healthy sibling must not trap when another plugin aborts");
  let decoded: String = decode_postcard(&sibling_bytes).unwrap();
  assert_eq!(decoded, "sibling-survived");
  assert_eq!(sibling_fiber.state(), FiberState::Active);

  // Disposing Plugin B fires its AbortSignal before the async disposer; `guest.dispose()`
  // must still run cleanly with its dedicated dispose budget instead of trapping on the abort flag.
  sibling_fiber.dispose().await.unwrap();
  assert!(dispose_ran.load(Ordering::SeqCst), "expected guest.dispose() to run with its own budget after fiber abort");
}

#[tokio::test]
async fn enforces_epoch_tick_interval_timeout_without_fuel_limit() {
  use std::time::Duration;

  let ctx = Context::new();
  let limits = WasmResourceLimits { init_fuel: None, initial_fuel: None, epoch_deadline: Some(3), epoch_tick_interval: Some(Duration::from_millis(10)), ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);

  // Healthy plugin completes well within 3 ticks.
  let ok_bytes = encode_postcard(&"fast-ok").unwrap();
  let ok_wasm = common::build_static_plugin_wasm(&ok_bytes, &ok_bytes);
  let ok_observer = WasmPluginObserver::new();
  let ok_comp = loader
    .into_component(
      loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("fast-plugin").into(), bytes: (ok_wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::empty(), manifest: None, observer: Some(ok_observer.clone()) },
    )
    .unwrap();
  let ok_fiber = ctx.components().use_component_with(ok_comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(ok_fiber.settle().await, FiberSnapshot::Active);

  // Infinite-loop plugin with no fuel limit must be interrupted by `epoch_tick_interval`.
  let loop_wasm = common::build_infinite_loop_plugin_wasm();
  let loop_comp = loader
    .into_component(
      loader
        .compile(cordis_package_wasm::WasmSource::Bytes { name: ("epoch-timeout-loop").into(), bytes: (loop_wasm) }, cordis_package_wasm::CompileOptions::default())
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::empty(), ..cordis_package_wasm::ComponentOptions::default() },
    )
    .unwrap();
  let loop_fiber = ctx.components().use_component_with(loop_comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();

  let snapshot = tokio::time::timeout(Duration::from_secs(5), loop_fiber.settle()).await.expect("epoch_tick_interval ticker did not interrupt infinite-loop plugin");
  assert_eq!(loop_fiber.state(), FiberState::Failed);
  let reason = match snapshot {
    FiberSnapshot::Failed { reason } => reason,
    other => panic!("expected Failed snapshot, got {other:?}"),
  };
  assert!(
    reason.contains("epoch-timeout-loop") && reason.contains("apply") && reason.contains("epoch interrupted") && reason.contains("3 ticks"),
    "expected plugin name, stage, epoch interrupted class, and tick budget, got: {reason}"
  );

  ok_fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn enforces_stack_overflow_limit_while_sibling_keeps_running() {
  let ctx = Context::new();
  let limits = WasmResourceLimits { max_wasm_stack_bytes: 64 * 1024, initial_fuel: None, ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);

  let ok_bytes = encode_postcard(&"stack-sibling").unwrap();
  let sibling_wasm = common::build_static_plugin_wasm(&ok_bytes, &ok_bytes);
  let sibling_observer = WasmPluginObserver::new();
  let sibling_comp = loader
    .into_component(
      loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("sibling").into(), bytes: (sibling_wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::empty(), manifest: None, observer: Some(sibling_observer.clone()) },
    )
    .unwrap();
  let sibling_fiber = ctx.components().use_component_with(sibling_comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(sibling_fiber.settle().await, FiberSnapshot::Active);

  let overflow_wasm = common::build_stack_overflow_plugin_wasm();
  let overflow_comp = loader
    .into_component(
      loader
        .compile(cordis_package_wasm::WasmSource::Bytes { name: ("stack-overflow").into(), bytes: (overflow_wasm) }, cordis_package_wasm::CompileOptions::default())
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::empty(), ..cordis_package_wasm::ComponentOptions::default() },
    )
    .unwrap();
  let overflow_fiber = ctx.components().use_component_with(overflow_comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  let snapshot = overflow_fiber.settle().await;
  assert_eq!(overflow_fiber.state(), FiberState::Failed);
  let reason = match snapshot {
    FiberSnapshot::Failed { reason } => reason,
    other => panic!("expected Failed snapshot, got {other:?}"),
  };
  assert!(reason.contains("stack") || reason.contains("wasmtime"), "expected stack overflow trap error, got: {reason}");

  assert_eq!(sibling_fiber.state(), FiberState::Active);
  sibling_fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn default_epoch_ticker_interrupts_runaway_plugin_without_manual_configuration() {
  use cordis_package_wasm::{DEFAULT_EPOCH_DEADLINE, DEFAULT_EPOCH_TICK_INTERVAL};
  use std::time::Duration;

  let default_limits = WasmResourceLimits::default();
  assert_eq!(default_limits.epoch_tick_interval, Some(DEFAULT_EPOCH_TICK_INTERVAL));
  assert_eq!(default_limits.epoch_deadline, Some(DEFAULT_EPOCH_DEADLINE));

  // Keep the default `epoch_tick_interval` (50ms) untouched and disable fuel; use a short
  // deadline so the test completes quickly while exercising the default background ticker.
  let limits = WasmResourceLimits { init_fuel: None, initial_fuel: None, epoch_deadline: Some(4), ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);

  let ctx = Context::new();
  let wasm = common::build_infinite_loop_plugin_wasm();
  let compiled =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("default-epoch-loop").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::empty(), ..cordis_package_wasm::ComponentOptions::default() }).unwrap();

  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();

  let snapshot = tokio::time::timeout(Duration::from_secs(3), fiber.settle()).await.expect("default epoch ticker must interrupt runaway plugin without hanging");
  match snapshot {
    FiberSnapshot::Failed { reason } => {
      assert!(reason.contains("epoch"), "expected epoch interruption error, got: {reason}");
    }
    other => panic!("expected Failed snapshot due to default epoch ticker, got: {other:?}"),
  }
}

/// Yields once via the executor's normal run queue (unlike `tokio::task::yield_now`,
/// which parks on Tokio's deferred queue and is only flushed after `event_interval`
/// polls when another task self-wakes).
async fn yield_to_run_queue() {
  let mut yielded = false;
  std::future::poll_fn(|cx| {
    if yielded {
      std::task::Poll::Ready(())
    } else {
      yielded = true;
      cx.waker().wake_by_ref();
      std::task::Poll::Pending
    }
  })
  .await;
}

#[tokio::test(flavor = "current_thread")]
async fn cooperative_yields_allow_sibling_progress_under_epoch_ticking() {
  use std::sync::atomic::AtomicBool;
  use std::time::Duration;

  let ctx = Context::new();
  let limits = WasmResourceLimits {
    init_fuel: None,
    initial_fuel: None,
    epoch_deadline: Some(25),
    epoch_tick_interval: Some(Duration::from_millis(5)),
    fuel_async_yield_interval: None,
    ..WasmResourceLimits::default()
  };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);

  let loop_wasm = common::build_infinite_loop_plugin_wasm();
  let loop_comp = loader
    .into_component(
      loader
        .compile(cordis_package_wasm::WasmSource::Bytes { name: ("epoch-yield-loop").into(), bytes: (loop_wasm) }, cordis_package_wasm::CompileOptions::default())
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::empty(), ..cordis_package_wasm::ComponentOptions::default() },
    )
    .unwrap();

  let guest_done = Arc::new(AtomicBool::new(false));
  let sibling_ticks = Arc::new(AtomicUsize::new(0));
  let done_for_sibling = Arc::clone(&guest_done);
  let ticks_for_sibling = Arc::clone(&sibling_ticks);

  let sibling = tokio::spawn(async move {
    while !done_for_sibling.load(Ordering::Acquire) {
      ticks_for_sibling.fetch_add(1, Ordering::Relaxed);
      yield_to_run_queue().await;
    }
  });

  let fiber = ctx.components().use_component_with(loop_comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  let snapshot = tokio::time::timeout(Duration::from_secs(5), fiber.settle()).await.expect("epoch-ticking infinite loop must terminate");
  guest_done.store(true, Ordering::Release);
  sibling.await.unwrap();

  assert!(matches!(snapshot, FiberSnapshot::Failed { .. }), "expected Failed snapshot, got {snapshot:?}");
  let observed = sibling_ticks.load(Ordering::Relaxed);
  assert!(observed >= 5, "expected sibling task to make cooperative progress on current_thread runtime under epoch ticking, got {observed} ticks");
}

#[tokio::test(flavor = "current_thread")]
async fn cooperative_yields_allow_sibling_progress_in_fuel_only_mode() {
  use std::sync::atomic::AtomicBool;
  use std::time::Duration;

  for fuel_interval in [None, Some(0)] {
    let ctx = Context::new();
    let fuel = Some(if fuel_interval == Some(0) { 200 } else { 400_000 });
    let limits = WasmResourceLimits { init_fuel: fuel, initial_fuel: fuel, epoch_deadline: None, epoch_tick_interval: None, fuel_async_yield_interval: fuel_interval, ..WasmResourceLimits::default() };
    let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    let loop_wasm = common::build_infinite_loop_plugin_wasm();
    let loop_comp = loader
      .into_component(
        loader
          .compile(cordis_package_wasm::WasmSource::Bytes { name: ("fuel-yield-loop").into(), bytes: (loop_wasm) }, cordis_package_wasm::CompileOptions::default())
          .await
          .map(|o| o.unwrap())
          .unwrap(),
        cordis_package_wasm::ComponentOptions { inject: Inject::empty(), ..cordis_package_wasm::ComponentOptions::default() },
      )
      .unwrap();

    let guest_done = Arc::new(AtomicBool::new(false));
    let sibling_ticks = Arc::new(AtomicUsize::new(0));
    let done_for_sibling = Arc::clone(&guest_done);
    let ticks_for_sibling = Arc::clone(&sibling_ticks);

    let sibling = tokio::spawn(async move {
      while !done_for_sibling.load(Ordering::Acquire) {
        ticks_for_sibling.fetch_add(1, Ordering::Relaxed);
        yield_to_run_queue().await;
      }
    });

    let fiber = ctx.components().use_component_with(loop_comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
    let snapshot = tokio::time::timeout(Duration::from_secs(5), fiber.settle()).await.expect("fuel-only infinite loop must terminate");
    guest_done.store(true, Ordering::Release);
    sibling.await.unwrap();

    assert!(matches!(snapshot, FiberSnapshot::Failed { .. }), "expected Failed snapshot for fuel_interval={fuel_interval:?}, got {snapshot:?}");
    let observed = sibling_ticks.load(Ordering::Relaxed);
    assert!(observed >= 5, "expected sibling task to make cooperative progress on current_thread runtime in fuel-only mode (fuel_interval={fuel_interval:?}), got {observed} ticks");
  }
}

#[tokio::test]
async fn enforces_event_hop_limit_and_prevents_infinite_bounce() {
  use cordis_package_wasm::{WasmEvent, WasmEventEnvelope, WasmRpcService};
  use std::time::Duration;

  let ctx = Context::new();
  let bounces = Arc::new(AtomicUsize::new(0));
  let bounces_clone = Arc::clone(&bounces);
  let bounce_notify = Arc::new(tokio::sync::Notify::new());
  let bounce_notify_clone = Arc::clone(&bounce_notify);
  ctx
    .provide_named(
      "recorder",
      Arc::new(WasmRpcService::new_sync("recorder", move |_method, _payload| {
        if bounces_clone.fetch_add(1, Ordering::SeqCst) + 1 >= 4 {
          bounce_notify_clone.notify_waiters();
        }
        Ok(Vec::new())
      })),
    )
    .unwrap();

  let limits = WasmResourceLimits { max_event_hops: 3, ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_events(["topic:bounce"]);

  let wasm = common::build_event_bounce_plugin_wasm("topic:bounce", "recorder");
  let observer = WasmPluginObserver::new();
  let comp = loader
    .into_component(
      loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("bouncer").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::from(["recorder"]), manifest: None, observer: Some(observer.clone()) },
    )
    .unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  // Emit initial event at hop 0:
  // hop 0 -> guest emits hop 1 -> guest emits hop 2 -> guest emits hop 3 -> hop 4 rejected.
  // Total deliveries = 4 (hops 0, 1, 2, 3).
  ctx.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: "topic:bounce".to_owned(), payload: Arc::from([1u8, 2, 3]), hops: 0 }).unwrap();

  tokio::time::timeout(Duration::from_secs(2), async {
    loop {
      let notified = bounce_notify.notified();
      tokio::pin!(notified);
      notified.as_mut().enable();
      if bounces.load(Ordering::SeqCst) >= 4 {
        break;
      }
      notified.await;
    }
  })
  .await
  .expect("timed out waiting for 4 bounce deliveries");
  // Yield to ensure no additional bounces are scheduled past the cap.
  for _ in 0..8 {
    tokio::task::yield_now().await;
  }
  assert_eq!(bounces.load(Ordering::SeqCst), 4, "expected exactly 4 deliveries (hops 0..=3) before hop limit stops re-emission");

  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn enforces_payload_size_limits_across_service_and_events() {
  use cordis_package_wasm::{WasmLogLevel, WasmLogSink, WasmRpcService};
  use std::sync::Mutex;

  let ctx = Context::new();
  ctx.provide_named("echo", Arc::new(WasmRpcService::new_sync("echo", |_method, payload| Ok(payload)))).unwrap();

  let warnings: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
  let warnings_clone = Arc::clone(&warnings);
  let sink: WasmLogSink = Arc::new(move |_plugin, level, msg| {
    if level == WasmLogLevel::Warn {
      warnings_clone.lock().unwrap().push(msg.to_owned());
    }
  });

  let limits = WasmResourceLimits { max_payload_bytes: 64, ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_events(["topic:payload"]).with_log_sink(sink);

  // 1. host.call accepts 64 bytes and rejects 65 bytes.
  let svc_wasm_ok = common::build_service_calling_plugin_wasm_with_payload("echo", "echo", &[b'a'; 64], None);
  let svc_compiled_ok =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("svc-payload-ok").into(), bytes: (svc_wasm_ok) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();

  let ok_svc = ctx
    .components()
    .use_component_with(
      loader.into_component(svc_compiled_ok, cordis_package_wasm::ComponentOptions { inject: Inject::from(["echo"]), ..cordis_package_wasm::ComponentOptions::default() }).unwrap(),
      Arc::new(WasmPluginConfig::empty()),
      FiberOptions::default(),
    )
    .unwrap();
  assert_eq!(ok_svc.settle().await, FiberSnapshot::Active);
  ok_svc.dispose().await.unwrap();

  let svc_wasm_bad = common::build_service_calling_plugin_wasm_with_payload("echo", "echo", &[b'a'; 65], None);
  let svc_compiled_bad = loader
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("svc-payload-bad").into(), bytes: (svc_wasm_bad) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .unwrap();

  let bad_svc = ctx
    .components()
    .use_component_with(
      loader.into_component(svc_compiled_bad, cordis_package_wasm::ComponentOptions { inject: Inject::from(["echo"]), ..cordis_package_wasm::ComponentOptions::default() }).unwrap(),
      Arc::new(WasmPluginConfig::empty()),
      FiberOptions::default(),
    )
    .unwrap();
  match bad_svc.settle().await {
    FiberSnapshot::Failed { reason } => assert!(reason.contains("payload size 65 exceeds maximum allowed 64 bytes"), "unexpected host.call error: {reason}"),
    other => panic!("expected Failed snapshot for oversized host.call, got {other:?}"),
  }

  // 2. host.emit accepts 64 bytes and drops + warns on 65 bytes.
  let emit_wasm_ok = common::build_event_emit_plugin_wasm_with_payload("topic:payload", &[b'b'; 64]);
  let emit_compiled_ok = loader
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("emit-payload-ok").into(), bytes: (emit_wasm_ok) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .unwrap();

  let ok_emit = ctx
    .components()
    .use_component_with(
      loader.into_component(emit_compiled_ok, cordis_package_wasm::ComponentOptions { inject: Inject::empty(), ..cordis_package_wasm::ComponentOptions::default() }).unwrap(),
      Arc::new(WasmPluginConfig::empty()),
      FiberOptions::default(),
    )
    .unwrap();
  assert_eq!(ok_emit.settle().await, FiberSnapshot::Active);
  assert!(warnings.lock().unwrap().is_empty(), "64-byte emit must not warn");
  ok_emit.dispose().await.unwrap();

  let emit_wasm_bad = common::build_event_emit_plugin_wasm_with_payload("topic:payload", &[b'b'; 65]);
  let emit_compiled_bad = loader
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("emit-payload-bad").into(), bytes: (emit_wasm_bad) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .unwrap();

  let bad_emit = ctx
    .components()
    .use_component_with(
      loader.into_component(emit_compiled_bad, cordis_package_wasm::ComponentOptions { inject: Inject::empty(), ..cordis_package_wasm::ComponentOptions::default() }).unwrap(),
      Arc::new(WasmPluginConfig::empty()),
      FiberOptions::default(),
    )
    .unwrap();
  assert_eq!(bad_emit.settle().await, FiberSnapshot::Active);
  let logged = warnings.lock().unwrap().clone();
  assert!(logged.iter().any(|m| m.contains("payload size 65 exceeds maximum allowed 64 bytes")), "expected oversized emit warning, got: {logged:?}");
  bad_emit.dispose().await.unwrap();
}

#[tokio::test]
async fn enforces_subscription_cap_and_deny_by_default_event_gating() {
  use cordis_package_wasm::{WasmLogLevel, WasmLogSink};
  use std::sync::Mutex;

  let ctx = Context::new();

  // 1. Default loader denies both host.subscribe (Err) and host.emit (0 + warning).
  let warnings: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
  let warnings_clone = Arc::clone(&warnings);
  let sink: WasmLogSink = Arc::new(move |_plugin, level, msg| {
    if level == WasmLogLevel::Warn {
      warnings_clone.lock().unwrap().push(msg.to_owned());
    }
  });
  let default_loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_log_sink(sink);

  let sub_wasm = common::build_event_multi_subscribe_plugin_wasm("topic:secret", 1);
  let denied_sub = ctx
    .components()
    .use_component_with(
      default_loader
        .into_component(
          default_loader
            .compile(cordis_package_wasm::WasmSource::Bytes { name: ("denied-sub").into(), bytes: (sub_wasm) }, cordis_package_wasm::CompileOptions::default())
            .await
            .map(|o| o.unwrap())
            .unwrap(),
          cordis_package_wasm::ComponentOptions { inject: Inject::empty(), ..cordis_package_wasm::ComponentOptions::default() },
        )
        .unwrap(),
      Arc::new(WasmPluginConfig::empty()),
      FiberOptions::default(),
    )
    .unwrap();
  match denied_sub.settle().await {
    FiberSnapshot::Failed { reason } => assert!(reason.contains("capability denied") && reason.contains("topic:secret"), "expected event subscribe capability denial, got: {reason}"),
    other => panic!("expected Failed snapshot for denied subscribe, got {other:?}"),
  }

  let emit_wasm = common::build_event_emit_plugin_wasm("topic:secret");
  let denied_emit = ctx
    .components()
    .use_component_with(
      default_loader
        .into_component(
          default_loader
            .compile(cordis_package_wasm::WasmSource::Bytes { name: ("denied-emit").into(), bytes: (emit_wasm) }, cordis_package_wasm::CompileOptions::default())
            .await
            .map(|o| o.unwrap())
            .unwrap(),
          cordis_package_wasm::ComponentOptions { inject: Inject::empty(), ..cordis_package_wasm::ComponentOptions::default() },
        )
        .unwrap(),
      Arc::new(WasmPluginConfig::empty()),
      FiberOptions::default(),
    )
    .unwrap();
  assert_eq!(denied_emit.settle().await, FiberSnapshot::Active);
  let logged = warnings.lock().unwrap().clone();
  assert!(logged.iter().any(|m| m.contains("capability denied") && m.contains("topic:secret")), "expected event emit capability denial warning, got: {logged:?}");
  denied_emit.dispose().await.unwrap();

  // 2. Subscription cap allows up to `max_subscriptions` and rejects the next one.
  let limits = WasmResourceLimits { max_subscriptions: 3, ..WasmResourceLimits::default() };
  let capped_loader =
    WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_events(["topic:capped:0", "topic:capped:1", "topic:capped:2", "topic:capped:3"]);

  let ok_sub_wasm = common::build_event_multi_subscribe_plugin_wasm("topic:capped", 3);
  let ok_sub = ctx
    .components()
    .use_component_with(
      capped_loader
        .into_component(
          capped_loader
            .compile(cordis_package_wasm::WasmSource::Bytes { name: ("sub-3").into(), bytes: (ok_sub_wasm) }, cordis_package_wasm::CompileOptions::default())
            .await
            .map(|o| o.unwrap())
            .unwrap(),
          cordis_package_wasm::ComponentOptions { inject: Inject::empty(), ..cordis_package_wasm::ComponentOptions::default() },
        )
        .unwrap(),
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
      capped_loader
        .into_component(
          capped_loader
            .compile(cordis_package_wasm::WasmSource::Bytes { name: ("sub-4").into(), bytes: (over_sub_wasm) }, cordis_package_wasm::CompileOptions::default())
            .await
            .map(|o| o.unwrap())
            .unwrap(),
          cordis_package_wasm::ComponentOptions { inject: Inject::empty(), ..cordis_package_wasm::ComponentOptions::default() },
        )
        .unwrap(),
      Arc::new(WasmPluginConfig::empty()),
      FiberOptions::default(),
    )
    .unwrap();
  match over_sub.settle().await {
    FiberSnapshot::Failed { reason } => assert!(reason.contains("subscription limit exceeded") && reason.contains("max 3"), "expected subscription cap error, got: {reason}"),
    other => panic!("expected Failed snapshot for subscription cap, got {other:?}"),
  }
}

#[tokio::test]
async fn preserves_wasmtime_error_source_and_structured_event_trap_context() {
  use cordis_package_wasm::{WasmLifecycleStage, WasmTrapKind};
  use std::error::Error as StdError;

  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);

  // 1. Compilation error carries plugin name, Compile stage, and `Error::source() == Some`.
  let compile_err = loader
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("bad-compile").into(), bytes: (b"\0asm\x0d\x00\x01\x00invalid".to_vec()) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .err()
    .expect("expected compilation failure");
  assert_eq!(compile_err.plugin_name(), Some("bad-compile"));
  assert_eq!(compile_err.stage(), Some(WasmLifecycleStage::Compile));
  assert!(compile_err.is_wasmtime());
  let inner = StdError::source(&compile_err).expect("outer Plugin error must expose source");
  assert!(inner.source().is_some(), "WasmHostError::Wasmtime must return Some from Error::source");

  // 2. Event trap carries plugin name, Event stage, event name, Unreachable trap kind,
  // and preserves the underlying Wasmtime error chain.
  let ctx = Context::new();
  let trap_wasm = common::build_trapping_event_plugin_wasm();
  let observer = WasmPluginObserver::new();
  let comp = loader
    .into_component(
      loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("event-trapper").into(), bytes: (trap_wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::empty(), manifest: None, observer: Some(observer.clone()) },
    )
    .unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  let handle = observer.latest_handle().unwrap();
  let err = handle.call_event_bytes("orders:process", &[]).await.expect_err("expected unreachable trap in on-event");
  assert_eq!(err.plugin_name(), Some("event-trapper"));
  assert_eq!(err.stage(), Some(WasmLifecycleStage::Event));
  assert_eq!(err.context().and_then(|c| c.event_name.as_deref()), Some("orders:process"));
  assert_eq!(err.trap_kind(), Some(&WasmTrapKind::Unreachable));
  assert!(err.is_wasmtime());

  let rendered = err.to_string();
  assert!(
    rendered.contains("event-trapper") && rendered.contains("on-event") && rendered.contains("orders:process") && rendered.contains("unreachable"),
    "unexpected rendered event trap error: {rendered}"
  );
  let inner_wasmtime = StdError::source(&err).expect("Plugin error must expose inner Wasmtime");
  assert!(inner_wasmtime.source().is_some(), "Wasmtime variant must expose underlying wasmtime::Error via Error::source");

  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn tracks_event_queue_overflow_drops_via_observer_counter_and_callback() {
  use cordis_package_wasm::{WasmEvent, WasmEventEnvelope, WasmRpcService};
  use std::sync::Mutex;
  use std::time::Duration;
  use tokio::sync::Notify;

  let ctx = Context::new();
  let entered = Arc::new(Notify::new());
  let release = Arc::new(Notify::new());

  let entered_clone = Arc::clone(&entered);
  let release_clone = Arc::clone(&release);
  ctx
    .provide_named(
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

  let limits = WasmResourceLimits { event_queue_capacity: 2, ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_events(["topic:burst"]);

  let dropped_topics: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
  let dropped_topics_clone = Arc::clone(&dropped_topics);
  let observer = WasmPluginObserver::new().with_on_event_dropped(move |topic| {
    dropped_topics_clone.lock().unwrap().push(topic.to_owned());
  });

  let wasm = common::build_event_pubsub_plugin_wasm("topic:burst", "blocker");
  let comp = loader
    .into_component(
      loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("burst-sub").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::from(["blocker"]), manifest: None, observer: Some(observer.clone()) },
    )
    .unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  // Emit 1st event and wait until delivery_task is blocked inside `blocker`.
  ctx.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: "topic:burst".to_owned(), payload: Arc::from([0u8]), hops: 0 }).unwrap();
  tokio::time::timeout(Duration::from_secs(2), entered.notified()).await.expect("delivery task must enter blocker service");

  // Emit 8 more events while capacity is 2 -> at least 6 must be dropped without blocking emitter.
  for i in 1..=8u8 {
    ctx.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: "topic:burst".to_owned(), payload: Arc::from([i]), hops: 0 }).unwrap();
  }

  assert!(observer.dropped_event_count() >= 6, "expected at least 6 dropped events, got {}", observer.dropped_event_count());
  let recorded = dropped_topics.lock().unwrap().clone();
  assert_eq!(recorded.len() as u64, observer.dropped_event_count());
  assert!(recorded.iter().all(|t| t == "topic:burst"));

  release.notify_waiters();
  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn surfaces_async_delivery_traps_and_guest_errors_while_keeping_plugin_responsive() {
  use cordis_package_wasm::{WasmEvent, WasmEventEnvelope, WasmRpcService, WasmTrapKind};
  use std::sync::Mutex;
  use std::time::Duration;

  let ctx = Context::new();
  let ok_deliveries = Arc::new(AtomicUsize::new(0));
  let ok_deliveries_clone = Arc::clone(&ok_deliveries);

  let delivery_notify = Arc::new(tokio::sync::Notify::new());
  let delivery_notify_rec = Arc::clone(&delivery_notify);
  ctx
    .provide_named(
      "delivery_rec",
      Arc::new(WasmRpcService::new_sync("delivery_rec", move |_method, payload| {
        if payload.first() == Some(&3) {
          return Err("guest-app-error".to_owned());
        }
        ok_deliveries_clone.fetch_add(1, Ordering::SeqCst);
        delivery_notify_rec.notify_waiters();
        Ok(payload)
      })),
    )
    .unwrap();

  let host_error_reports: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
  let host_error_reports_clone = Arc::clone(&host_error_reports);
  let _err_sub = ctx
    .components()
    .on_error(move |report| {
      host_error_reports_clone.lock().unwrap().push(report.error.to_string());
      Ok(())
    })
    .unwrap();

  type ObservedErrors = Arc<Mutex<Vec<(String, Option<WasmTrapKind>)>>>;
  let observer_errors: ObservedErrors = Arc::new(Mutex::new(Vec::new()));
  let observer_errors_clone = Arc::clone(&observer_errors);
  let delivery_notify_obs = Arc::clone(&delivery_notify);
  let observer = WasmPluginObserver::new().with_on_error(move |err| {
    observer_errors_clone.lock().unwrap().push((err.to_string(), err.trap_kind().cloned()));
    delivery_notify_obs.notify_waiters();
  });

  let limits = WasmResourceLimits { initial_fuel: Some(50_000), ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_events(["topic:test"]);

  let wasm = common::build_subscribed_conditional_trap_plugin_wasm("topic:test", "delivery_rec");
  let comp = loader
    .into_component(
      loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("faulty-delivery").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::from(["delivery_rec"]), manifest: None, observer: Some(observer.clone()) },
    )
    .unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  // 1. GuestError (`payload[0] == 3`)
  ctx.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: "topic:test".to_owned(), payload: Arc::from([3u8]), hops: 0 }).unwrap();
  // 2. Unreachable trap (`payload[0] == 1`)
  ctx.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: "topic:test".to_owned(), payload: Arc::from([1u8]), hops: 0 }).unwrap();
  // 3. OutOfFuel trap (`payload[0] == 2`)
  ctx.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: "topic:test".to_owned(), payload: Arc::from([2u8]), hops: 0 }).unwrap();
  // 4. Subsequent valid event (`payload[0] == 0`) must still be delivered cleanly!
  ctx.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: "topic:test".to_owned(), payload: Arc::from([0u8]), hops: 0 }).unwrap();

  common::wait_until(&delivery_notify, Duration::from_secs(3), "timed out waiting for 3 error deliveries and 1 ok delivery", || {
    observer.error_count() >= 3 && ok_deliveries.load(Ordering::SeqCst) >= 1
  })
  .await;

  assert_eq!(observer.error_count(), 3);
  assert_eq!(ok_deliveries.load(Ordering::SeqCst), 1, "plugin must remain responsive for valid events after GuestError, Unreachable, and OutOfFuel");

  let obs_errs = observer_errors.lock().unwrap().clone();
  assert!(obs_errs.iter().any(|(msg, _)| msg.contains("guest-app-error")));
  assert!(obs_errs.iter().any(|(_, trap)| matches!(trap, Some(WasmTrapKind::Unreachable))));
  assert!(obs_errs.iter().any(|(_, trap)| matches!(trap, Some(WasmTrapKind::OutOfFuel { .. }))));

  let host_errs = host_error_reports.lock().unwrap().clone();
  assert!(host_errs.len() >= 3, "expected ErrorEvent to receive all 3 delivery failures, got: {host_errs:?}");

  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn pooled_plugin_subscriptions_survive_single_slot_trap_and_deduplicate_across_slots() {
  use cordis_package_wasm::{WasmEvent, WasmEventEnvelope, WasmRpcService};
  use std::sync::Mutex;
  use std::time::Duration;

  let ctx = Context::new();
  let recorded: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
  let recorded_clone = Arc::clone(&recorded);
  let recorded_notify = Arc::new(tokio::sync::Notify::new());
  let recorded_notify_clone = Arc::clone(&recorded_notify);
  let pool_barrier = Arc::new(tokio::sync::Barrier::new(2));
  let pool_barrier_clone = Arc::clone(&pool_barrier);
  let recorder = Arc::new(WasmRpcService::new("recorder", move |_method, payload| {
    let recorded = Arc::clone(&recorded_clone);
    let recorded_notify = Arc::clone(&recorded_notify_clone);
    let pool_barrier = Arc::clone(&pool_barrier_clone);
    Box::pin(async move {
      // Deterministically synchronize the two concurrent step-3 calls so pool slot #2
      // must instantiate rather than reusing slot #1.
      if payload.as_slice() == [9, 1] || payload.as_slice() == [9, 2] {
        pool_barrier.wait().await;
      }
      recorded.lock().unwrap().push(payload);
      recorded_notify.notify_waiters();
      Ok(Vec::new())
    })
  }));
  ctx.provide_named("recorder", recorder).unwrap();

  // `max_subscriptions: 1` proves cross-slot re-init deduplicates instead of inflating the cap.
  let limits = WasmResourceLimits { max_concurrent_instances: 2, max_subscriptions: 1, ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_events(["topic:resilient"]);

  let wasm = common::build_subscribed_conditional_trap_plugin_wasm("topic:resilient", "recorder");
  let observer = WasmPluginObserver::new();
  let comp = loader
    .into_component(
      loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("resilient-pool").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["recorder"]), manifest: None, observer: Some(observer.clone()) },
    )
    .unwrap();

  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = observer.latest_handle().unwrap();

  // 1. Trigger a single-slot trap via `on-event` (payload[0] == 1 -> unreachable).
  //    The trapped slot drops, but the fiber-scoped subscription MUST survive.
  let trap_err = handle.call_event_bytes("topic:resilient", &[1]).await.unwrap_err();
  assert!(trap_err.is_wasmtime(), "expected trap, got: {trap_err}");

  // 2. Emit on the host bus after the trap: a fresh replacement slot instantiates,
  //    calls `subscribe("topic:resilient")` in `apply` (deduped in O(1) without hitting
  //    `max_subscriptions: 1`), and delivers the event cleanly.
  ctx.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: "topic:resilient".to_owned(), payload: Arc::from([9u8, 42]), hops: 1 }).unwrap();

  common::wait_until(&recorded_notify, Duration::from_secs(2), "subscription did not survive single-slot trap", || !recorded.lock().unwrap().is_empty()).await;
  assert_eq!(*recorded.lock().unwrap(), vec![vec![9, 42]]);

  // 3. Force a second pool slot to instantiate concurrently so both slots run `apply`
  //    and subscribe to `"topic:resilient"`.
  let (r1, r2) = tokio::join!(handle.call_event_bytes("topic:resilient", &[9, 1]), handle.call_event_bytes("topic:resilient", &[9, 2]),);
  r1.unwrap();
  r2.unwrap();
  recorded.lock().unwrap().clear();

  // 4. Emit once on `"topic:resilient"` with 2 warm pool slots: MUST deliver exactly ONCE.
  ctx.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: "topic:resilient".to_owned(), payload: Arc::from([9u8, 99]), hops: 1 }).unwrap();
  common::wait_until(&recorded_notify, Duration::from_secs(2), "timed out waiting for deduplicated event delivery", || !recorded.lock().unwrap().is_empty()).await;
  for _ in 0..8 {
    tokio::task::yield_now().await;
  }
  assert_eq!(*recorded.lock().unwrap(), vec![vec![9, 99]], "multi-slot pool must deduplicate subscriptions and deliver each event once");

  // 5. Dispose fiber and verify all stores and subscriptions are cleanly drained.
  fiber.dispose().await.unwrap();
  assert_eq!(ctx.events().listener_count(<WasmEvent as cordis_core::EventKey>::NAME), 0);
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct LogRecord {
  plugin: String,
  level: WasmLogLevel,
  message: String,
}

#[derive(Clone, Default)]
struct TestLogSink {
  records: Arc<Mutex<Vec<LogRecord>>>,
}

impl TestLogSink {
  fn new() -> Self {
    Self::default()
  }

  fn sink(&self) -> WasmLogSink {
    let records = Arc::clone(&self.records);
    Arc::new(move |plugin, level, message| {
      records.lock().unwrap().push(LogRecord { plugin: plugin.to_owned(), level, message: message.to_owned() });
    })
  }

  fn snapshot(&self) -> Vec<LogRecord> {
    self.records.lock().unwrap().clone()
  }
}

/// Builds a `cordis:plugin@1.0.0` component that writes to WASI stdout/stderr via
/// `wasi:cli/stdout@0.2.0`, `wasi:cli/stderr@0.2.0`, and `wasi:io/streams@0.2.0`,
/// and optionally traps in `apply`, `on-event`, `on-call`, or `dispose`.
#[allow(clippy::too_many_arguments)]
fn build_wasi_stdio_plugin(
  init_stdout: &[u8], init_stderr: &[u8], trap_in_init: bool, event_stdout: &[u8], event_stderr: &[u8], trap_in_event: bool, call_stderr: &[u8], trap_in_call: bool, dispose_stderr: &[u8],
  trap_in_dispose: bool,
) -> Vec<u8> {
  let mut data_segments = String::new();
  let mut offset = 1024usize;
  let mut place = |bytes: &[u8]| -> (usize, usize) {
    let ptr = offset;
    let len = bytes.len();
    if !bytes.is_empty() {
      let escaped = crate::common::escape_wat_bytes(bytes);
      data_segments.push_str(&format!("    (data (i32.const {ptr}) \"{escaped}\")\n"));
      offset += len + 16;
    }
    (ptr, len)
  };

  let (init_out_ptr, init_out_len) = place(init_stdout);
  let (init_err_ptr, init_err_len) = place(init_stderr);
  let (ev_out_ptr, ev_out_len) = place(event_stdout);
  let (ev_err_ptr, ev_err_len) = place(event_stderr);
  let (call_err_ptr, call_err_len) = place(call_stderr);
  let (disp_err_ptr, disp_err_len) = place(dispose_stderr);

  let write_call = |func: &str, ptr: usize, len: usize| -> String { if len == 0 { String::new() } else { format!("      (call ${func} (i32.const {ptr}) (i32.const {len}))\n") } };

  let init_trap = if trap_in_init { "      (unreachable)\n" } else { "" };
  let event_trap = if trap_in_event { "      (unreachable)\n" } else { "" };
  let call_trap = if trap_in_call { "      (unreachable)\n" } else { "" };
  let dispose_trap = if trap_in_dispose { "      (unreachable)\n" } else { "" };

  let init_body = format!("{}{}{}", write_call("write_stdout", init_out_ptr, init_out_len), write_call("write_stderr", init_err_ptr, init_err_len), init_trap);
  let event_body = format!("{}{}{}", write_call("write_stdout", ev_out_ptr, ev_out_len), write_call("write_stderr", ev_err_ptr, ev_err_len), event_trap);
  let call_body = format!("{}{}", write_call("write_stderr", call_err_ptr, call_err_len), call_trap);
  let dispose_body = format!("{}{}", write_call("write_stderr", disp_err_ptr, disp_err_len), dispose_trap);
  let lifts = crate::common::GUEST_LIFTS_AND_EXPORT_WAT;

  let wat = format!(
    r#"
(component
  (import "wasi:io/error@0.2.0" (instance $io_err
    (export "error" (type $error (sub resource)))
  ))
  (alias export $io_err "error" (type $error_t))
  (import "wasi:io/streams@0.2.0" (instance $streams
    (export "error" (type $err_alias (eq $error_t)))
    (type $stream_error (variant (case "last-operation-failed" (own $err_alias)) (case "closed")))
    (export "stream-error" (type $stream_error_t (eq $stream_error)))
    (export "output-stream" (type $output_stream (sub resource)))
    (export "[method]output-stream.blocking-write-and-flush"
      (func (param "self" (borrow $output_stream)) (param "contents" (list u8)) (result (result (error $stream_error_t)))))
  ))
  (alias export $streams "output-stream" (type $out_stream_t))
  (import "wasi:cli/stdout@0.2.0" (instance $cli_stdout
    (export "output-stream" (type $stdout_stream (eq $out_stream_t)))
    (export "get-stdout" (func (result (own $stdout_stream))))
  ))
  (import "wasi:cli/stderr@0.2.0" (instance $cli_stderr
    (export "output-stream" (type $stderr_stream (eq $out_stream_t)))
    (export "get-stderr" (func (result (own $stderr_stream))))
  ))

  (core module $mem_mod
    (memory (export "memory") 4)
    (global $bump (mut i32) (i32.const 65536))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32)
      (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $memory))
  (alias core export $mem_inst "realloc" (core func $realloc))

  (alias export $cli_stdout "get-stdout" (func $get_stdout))
  (alias export $cli_stderr "get-stderr" (func $get_stderr))
  (alias export $streams "[method]output-stream.blocking-write-and-flush" (func $blocking_write))

  (core func $core_get_stdout (canon lower (func $get_stdout)))
  (core func $core_get_stderr (canon lower (func $get_stderr)))
  (core func $core_blocking_write (canon lower (func $blocking_write) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory 4))
    (import "env" "get_stdout" (func $get_stdout (result i32)))
    (import "env" "get_stderr" (func $get_stderr (result i32)))
    (import "env" "blocking_write" (func $blocking_write (param i32 i32 i32 i32)))

{data_segments}
    (func $write_stdout (param $ptr i32) (param $len i32)
      (local $h i32)
      (local.set $h (call $get_stdout))
      (call $blocking_write (local.get $h) (local.get $ptr) (local.get $len) (i32.const 128))
    )

    (func $write_stderr (param $ptr i32) (param $len i32)
      (local $h i32)
      (local.set $h (call $get_stderr))
      (call $blocking_write (local.get $h) (local.get $ptr) (local.get $len) (i32.const 128))
    )

    (func (export "apply") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
{init_body}
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
{event_body}
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-call") (param i32 i32 i32 i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
{call_body}
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (local.get $payload_ptr))
      (i32.store (i32.const 264) (local.get $payload_len))
      (i32.const 256)
    )

    (func (export "dispose")
{dispose_body}
    )
  )

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
      (export "get_stdout" (func $core_get_stdout))
      (export "get_stderr" (func $core_get_stderr))
      (export "blocking_write" (func $core_blocking_write))
    ))
  ))

  {lifts}
)
"#
  );
  wat::parse_str(&wat).expect("valid cordis:plugin@1.0.0 WASI stdio WAT component")
}

#[tokio::test]
async fn forwards_wasi_stdout_and_stderr_to_log_sink_without_reemitting_on_pooled_reuse() {
  let sink = TestLogSink::new();
  let loader = WasmPluginLoader::with_defaults().expect("loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_log_sink(sink.sink());

  let wasm = build_wasi_stdio_plugin(b"init-out-1\ninit-out-2\n", b"init-err-1\n", false, b"event-out\n", b"event-err\n", false, b"", false, b"dispose-err\n", false);
  let compiled =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("stdio-plugin").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).expect("compile");
  let observer = WasmPluginObserver::new();
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::empty(), manifest: None, observer: Some(observer.clone()) }).unwrap();

  let ctx = Context::new();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).expect("mount");
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = observer.latest_handle().expect("handle");

  let after_init = sink.snapshot();
  assert_eq!(after_init.len(), 3, "expected 2 stdout + 1 stderr init lines, got: {after_init:?}");
  assert_eq!(after_init[0].level, WasmLogLevel::Info);
  assert_eq!(after_init[0].message, "init-out-1");
  assert_eq!(after_init[1].message, "init-out-2");
  assert_eq!(after_init[2].level, WasmLogLevel::Error);
  assert_eq!(after_init[2].message, "init-err-1");

  // First event call emits only its own stdout + stderr lines (does not re-emit init lines).
  handle.call_event_bytes("ping", b"1").await.expect("call 1");
  let after_call_1 = sink.snapshot();
  assert_eq!(after_call_1.len(), 5, "expected +2 lines from first event");
  assert_eq!(after_call_1[3].level, WasmLogLevel::Info);
  assert_eq!(after_call_1[3].message, "event-out");
  assert_eq!(after_call_1[4].level, WasmLogLevel::Error);
  assert_eq!(after_call_1[4].message, "event-err");

  // Second event call on the same pooled instance emits +2 lines (never replays call 1).
  handle.call_event_bytes("ping", b"2").await.expect("call 2");
  let after_call_2 = sink.snapshot();
  assert_eq!(after_call_2.len(), 7, "expected +2 lines from second event");

  // Disposal flushes dispose stderr line.
  fiber.dispose().await.expect("dispose");
  let after_dispose = sink.snapshot();
  assert_eq!(after_dispose.len(), 8);
  assert_eq!(after_dispose[7].level, WasmLogLevel::Error);
  assert_eq!(after_dispose[7].message, "dispose-err");
}

#[tokio::test]
async fn attaches_stderr_excerpt_on_traps_across_apply_event_call_and_dispose() {
  let loader = WasmPluginLoader::with_defaults().expect("loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned);

  // 1. Trap in `apply` attaches stderr excerpt to the fiber error message.
  let init_trap_wasm = build_wasi_stdio_plugin(b"", b"panicked at init: boom-init\n", true, b"", b"", false, b"", false, b"", false);
  let ctx = Context::new();
  let comp = loader
    .into_component(
      loader
        .compile(cordis_package_wasm::WasmSource::Bytes { name: ("init-trapper").into(), bytes: (init_trap_wasm) }, cordis_package_wasm::CompileOptions::default())
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::empty(), ..cordis_package_wasm::ComponentOptions::default() },
    )
    .unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  let init_err = match fiber.settle().await {
    FiberSnapshot::Failed { reason } => reason,
    other => panic!("expected Failed snapshot, got {other:?}"),
  };
  assert!(init_err.contains("panicked at init: boom-init"), "expected init stderr excerpt in fiber error, got: {init_err}");

  // 2. Trap in `on-event` attaches stderr excerpt to WasmHostError::stderr_excerpt() and Display.
  let event_trap_wasm = build_wasi_stdio_plugin(b"", b"", false, b"", b"panicked at on-event: boom-event\n", true, b"", false, b"", false);
  let observer = WasmPluginObserver::new();
  let comp = loader
    .into_component(
      loader
        .compile(cordis_package_wasm::WasmSource::Bytes { name: ("event-trapper").into(), bytes: (event_trap_wasm) }, cordis_package_wasm::CompileOptions::default())
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::empty(), manifest: None, observer: Some(observer.clone()) },
    )
    .unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = observer.latest_handle().expect("handle");
  let ev_err = handle.call_event_bytes("boom", &[]).await.expect_err("event must trap");
  assert_eq!(ev_err.stage(), Some(WasmLifecycleStage::Event));
  assert_eq!(ev_err.trap_kind(), Some(&WasmTrapKind::Unreachable));
  assert_eq!(ev_err.stderr_excerpt(), Some("panicked at on-event: boom-event"));
  assert!(ev_err.to_string().contains("panicked at on-event: boom-event"));
  fiber.dispose().await.unwrap();

  // 3. Trap in `on-call` attaches stderr excerpt.
  let call_trap_wasm = build_wasi_stdio_plugin(b"", b"", false, b"", b"", false, b"panicked at on-call: boom-call\n", true, b"", false);
  let call_observer = WasmPluginObserver::new();
  let comp = loader
    .into_component(
      loader
        .compile(cordis_package_wasm::WasmSource::Bytes { name: ("call-trapper").into(), bytes: (call_trap_wasm) }, cordis_package_wasm::CompileOptions::default())
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::empty(), manifest: None, observer: Some(call_observer.clone()) },
    )
    .unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let call_handle = call_observer.latest_handle().expect("call handle");
  let call_err = call_handle.call_service("svc", "boom", Vec::new()).await.expect_err("call must trap");
  assert_eq!(call_err.stderr_excerpt(), Some("panicked at on-call: boom-call"));
  assert!(call_err.to_string().contains("panicked at on-call: boom-call"));
  fiber.dispose().await.unwrap();

  // 4. Trap in `dispose` attaches stderr excerpt to the reported ErrorEvent.
  let reported_errors: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
  let reported_clone = Arc::clone(&reported_errors);
  let _err_unsub = ctx
    .components()
    .events()
    .on::<cordis_core::ErrorEvent, _>(
      move |report| {
        reported_clone.lock().unwrap_or_else(|p| p.into_inner()).push(report.error.to_string());
        Ok(())
      },
      cordis_core::EventOptions::default(),
    )
    .unwrap();

  let dispose_trap_wasm = build_wasi_stdio_plugin(b"", b"", false, b"", b"", false, b"", false, b"panicked at dispose: boom-dispose\n", true);
  let comp = loader
    .into_component(
      loader
        .compile(cordis_package_wasm::WasmSource::Bytes { name: ("dispose-trapper").into(), bytes: (dispose_trap_wasm) }, cordis_package_wasm::CompileOptions::default())
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::empty(), ..cordis_package_wasm::ComponentOptions::default() },
    )
    .unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  fiber.dispose().await.unwrap();
  let dispose_errors = reported_errors.lock().unwrap_or_else(|p| p.into_inner()).clone();
  assert!(dispose_errors.iter().any(|msg| msg.contains("panicked at dispose: boom-dispose")), "expected dispose stderr excerpt in ErrorEvent, got: {dispose_errors:?}");
}

#[tokio::test]
async fn caps_stdio_buffers_and_truncates_utf8_safely_under_log_floods() {
  let limits = WasmResourceLimits { max_stdio_bytes: 32, ..WasmResourceLimits::default() };
  let sink = TestLogSink::new();
  let loader = WasmPluginLoader::new(limits).expect("loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_log_sink(sink.sink());

  let flood = format!("err:{}", "🔥".repeat(25));
  let wasm = build_wasi_stdio_plugin(b"", b"", false, b"", flood.as_bytes(), true, b"", false, b"", false);
  let observer = WasmPluginObserver::new();
  let comp = loader
    .into_component(
      loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("flood-trapper").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::empty(), manifest: None, observer: Some(observer.clone()) },
    )
    .unwrap();
  let ctx = Context::new();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = observer.latest_handle().expect("handle");

  let err = handle.call_event_bytes("flood", &[]).await.expect_err("flood plugin must trap");
  let excerpt = err.stderr_excerpt().expect("stderr excerpt present");
  assert!(excerpt.len() <= 32, "stderr excerpt ({} bytes) must not exceed max_stdio_bytes (32)", excerpt.len());
  assert!(excerpt.starts_with("err:🔥"), "expected UTF-8 prefix preserved, got: {excerpt:?}");
  assert!(!sink.snapshot().is_empty(), "expected capped stderr line forwarded to log sink");
  fiber.dispose().await.unwrap();
}

/// Builds a `cordis:plugin@1.0.0` component whose `on-event` checks the first byte of `topic`:
/// - If `'t'` (`"trap"`): writes `trap_stderr` to WASI stderr, verifies `blocking-write-and-flush`
///   returned `Ok(())`, and executes `unreachable`.
/// - Otherwise: writes `stdout_chunk` to stdout and `stderr_chunk` to stderr, asserting that both
///   `blocking-write-and-flush` calls return `Ok(())` (trapping if `StreamError::Closed` occurs).
fn build_checked_stdio_pooled_plugin(stdout_chunk: &[u8], stderr_chunk: &[u8], trap_stderr: &[u8]) -> Vec<u8> {
  let mut data_segments = String::new();
  let mut offset = 1024usize;
  let mut place = |bytes: &[u8]| -> (usize, usize) {
    let ptr = offset;
    let len = bytes.len();
    if !bytes.is_empty() {
      let escaped = crate::common::escape_wat_bytes(bytes);
      data_segments.push_str(&format!("    (data (i32.const {ptr}) \"{escaped}\")\n"));
      offset += len + 16;
    }
    (ptr, len)
  };

  let (out_ptr, out_len) = place(stdout_chunk);
  let (err_ptr, err_len) = place(stderr_chunk);
  let (trap_ptr, trap_len) = place(trap_stderr);
  let mem_pages = ((offset + 65536) / 65536) + 2;
  let bump_start = offset.div_ceil(4096) * 4096;
  let lifts = crate::common::GUEST_LIFTS_AND_EXPORT_WAT;

  let wat = format!(
    r#"
(component
  (import "wasi:io/error@0.2.0" (instance $io_err
    (export "error" (type $error (sub resource)))
  ))
  (alias export $io_err "error" (type $error_t))
  (import "wasi:io/streams@0.2.0" (instance $streams
    (export "error" (type $err_alias (eq $error_t)))
    (type $stream_error (variant (case "last-operation-failed" (own $err_alias)) (case "closed")))
    (export "stream-error" (type $stream_error_t (eq $stream_error)))
    (export "output-stream" (type $output_stream (sub resource)))
    (export "[method]output-stream.blocking-write-and-flush"
      (func (param "self" (borrow $output_stream)) (param "contents" (list u8)) (result (result (error $stream_error_t)))))
  ))
  (alias export $streams "output-stream" (type $out_stream_t))
  (import "wasi:cli/stdout@0.2.0" (instance $cli_stdout
    (export "output-stream" (type $stdout_stream (eq $out_stream_t)))
    (export "get-stdout" (func (result (own $stdout_stream))))
  ))
  (import "wasi:cli/stderr@0.2.0" (instance $cli_stderr
    (export "output-stream" (type $stderr_stream (eq $out_stream_t)))
    (export "get-stderr" (func (result (own $stderr_stream))))
  ))

  (core module $mem_mod
    (memory (export "memory") {mem_pages})
    (global $bump (mut i32) (i32.const {bump_start}))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32)
      (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $memory))
  (alias core export $mem_inst "realloc" (core func $realloc))

  (alias export $cli_stdout "get-stdout" (func $get_stdout))
  (alias export $cli_stderr "get-stderr" (func $get_stderr))
  (alias export $streams "[method]output-stream.blocking-write-and-flush" (func $blocking_write))

  (core func $core_get_stdout (canon lower (func $get_stdout)))
  (core func $core_get_stderr (canon lower (func $get_stderr)))
  (core func $core_blocking_write (canon lower (func $blocking_write) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory {mem_pages}))
    (import "env" "get_stdout" (func $get_stdout (result i32)))
    (import "env" "get_stderr" (func $get_stderr (result i32)))
    (import "env" "blocking_write" (func $blocking_write (param i32 i32 i32 i32)))

{data_segments}
    (func $write_stdout_checked (param $ptr i32) (param $len i32)
      (local $h i32)
      (local.set $h (call $get_stdout))
      (call $blocking_write (local.get $h) (local.get $ptr) (local.get $len) (i32.const 128))
      (if (i32.load8_u (i32.const 128))
        (then (unreachable))
      )
    )

    (func $write_stderr_checked (param $ptr i32) (param $len i32)
      (local $h i32)
      (local.set $h (call $get_stderr))
      (call $blocking_write (local.get $h) (local.get $ptr) (local.get $len) (i32.const 128))
      (if (i32.load8_u (i32.const 128))
        (then (unreachable))
      )
    )

    (func (export "apply") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (if (i32.and (i32.gt_u (local.get $ev_len) (i32.const 0))
                   (i32.eq (i32.load8_u (local.get $ev_ptr)) (i32.const 116)))
        (then
          (call $write_stderr_checked (i32.const {trap_ptr}) (i32.const {trap_len}))
          (unreachable)
        )
        (else
          (call $write_stdout_checked (i32.const {out_ptr}) (i32.const {out_len}))
          (call $write_stderr_checked (i32.const {err_ptr}) (i32.const {err_len}))
        )
      )
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )

    (func (export "dispose"))
  )

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
      (export "get_stdout" (func $core_get_stdout))
      (export "get_stderr" (func $core_get_stderr))
      (export "blocking_write" (func $core_blocking_write))
    ))
  ))

  {lifts}
)
"#
  );

  wat::parse_str(&wat).expect("valid checked stdio pooled WAT component")
}

#[tokio::test]
async fn pooled_plugin_exceeding_max_stdio_bytes_across_calls_never_closes_and_surfaces_later_trap_stderr() {
  let limits = WasmResourceLimits { max_stdio_bytes: 16 * 1024, max_concurrent_instances: 1, ..WasmResourceLimits::default() };
  let sink = TestLogSink::new();
  let loader = WasmPluginLoader::new(limits).expect("loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_log_sink(sink.sink());

  let stdout_line = format!("{}\n", "A".repeat(4095));
  let stderr_line = format!("{}\n", "E".repeat(127));
  let wasm = build_checked_stdio_pooled_plugin(stdout_line.as_bytes(), stderr_line.as_bytes(), b"panicked after 40KiB cumulative stdio\n");

  let observer = WasmPluginObserver::new();
  let comp = loader
    .into_component(
      loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("pooled-stdio-plugin").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::empty(), manifest: None, observer: Some(observer.clone()) },
    )
    .unwrap();
  let ctx = Context::new();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = observer.latest_handle().expect("handle");

  for call_idx in 1..=10usize {
    handle.call_event_bytes("log", &[call_idx as u8]).await.unwrap_or_else(|err| panic!("call {call_idx} must not fail with broken pipe: {err}"));
    let records = sink.snapshot();
    assert_eq!(records.len(), call_idx * 2, "call {call_idx} must emit exactly 1 stdout + 1 stderr line without re-emitting prior output");
    assert_eq!(records[call_idx * 2 - 2].level, WasmLogLevel::Info);
    assert_eq!(records[call_idx * 2 - 1].level, WasmLogLevel::Error);
  }

  let trap_err = handle.call_event_bytes("trap", &[]).await.expect_err("trap event must trap");
  assert_eq!(trap_err.trap_kind(), Some(&WasmTrapKind::Unreachable));
  assert_eq!(trap_err.stderr_excerpt(), Some("panicked after 40KiB cumulative stdio"));
  let final_records = sink.snapshot();
  assert_eq!(final_records.len(), 21);
  assert_eq!(final_records[20].message, "panicked after 40KiB cumulative stdio");

  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn zero_max_stdio_bytes_discards_writes_without_closing_or_trapping() {
  let limits = WasmResourceLimits { max_stdio_bytes: 0, max_concurrent_instances: 1, ..WasmResourceLimits::default() };
  let sink = TestLogSink::new();
  let loader = WasmPluginLoader::new(limits).expect("loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_log_sink(sink.sink());

  let wasm = build_checked_stdio_pooled_plugin(b"discarded stdout line\n", b"discarded stderr line\n", b"discarded trap stderr\n");
  let observer = WasmPluginObserver::new();
  let comp = loader
    .into_component(
      loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("zero-stdio-plugin").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::empty(), manifest: None, observer: Some(observer.clone()) },
    )
    .unwrap();
  let ctx = Context::new();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = observer.latest_handle().expect("handle");

  for _ in 0..3 {
    handle.call_event_bytes("log", &[]).await.expect("max_stdio_bytes == 0 must discard writes without closing stream");
  }
  assert!(sink.snapshot().is_empty());

  let trap_err = handle.call_event_bytes("trap", &[]).await.expect_err("trap event must trap");
  assert_eq!(trap_err.stderr_excerpt(), None);
  assert!(sink.snapshot().is_empty());

  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn manifest_wasi_policy_enforces_stdio_mode_per_line_truncation_and_partial_trailing_line() {
  let sink = TestLogSink::new();
  let loader = WasmPluginLoader::with_defaults().expect("loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_log_sink(sink.sink());

  let long_line = "A".repeat(120);
  let init_stdout = format!("{long_line}\nsecond-line\ntrailing-partial");
  let wasm = build_wasi_stdio_plugin(init_stdout.as_bytes(), b"stderr-partial-no-newline", false, b"", b"", false, b"", false, b"", false);

  let manifest = WasmPluginManifest::new("line-trunc-plugin").with_wasi(WasmWasiPolicy::bounded_logger().with_max_stdio_line_bytes(16).with_max_stdio_buffer_bytes(128));
  let compiled = loader
    .compile(
      cordis_package_wasm::WasmSource::Bytes { name: manifest.name.clone(), bytes: (wasm.clone()) },
      cordis_package_wasm::CompileOptions { manifest: Some(manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .expect("compile");
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(manifest.clone()), observer: None }).expect("component");

  let ctx = Context::new();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).expect("mount");
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  let records = sink.snapshot();
  assert_eq!(records.len(), 4, "expected 3 stdout lines (including partial trailing) + 1 stderr line");
  assert_eq!(records[0].level, WasmLogLevel::Info);
  assert_eq!(records[0].message, "A".repeat(16));
  assert_eq!(records[0].plugin, "line-trunc-plugin");
  assert_eq!(records[1].message, "second-line");
  assert_eq!(records[2].message, "trailing-partial");
  assert_eq!(records[3].level, WasmLogLevel::Error);
  assert_eq!(records[3].message, "stderr-partial-n");
  fiber.dispose().await.unwrap();

  // 2. StdioMode::Drop suppresses all stdout/stderr records cleanly without blocking.
  let drop_sink = TestLogSink::new();
  let drop_loader = WasmPluginLoader::with_defaults().expect("loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_log_sink(drop_sink.sink());
  let drop_manifest = WasmPluginManifest::new("drop-stdio-plugin").with_wasi(WasmWasiPolicy::new().with_stdio_mode(WasmWasiStdioMode::Drop));
  let compiled_drop = drop_loader
    .compile(
      cordis_package_wasm::WasmSource::Bytes { name: drop_manifest.name.clone(), bytes: (wasm) },
      cordis_package_wasm::CompileOptions { manifest: Some(drop_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .expect("compile");
  let comp_drop =
    drop_loader.into_component(compiled_drop, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(drop_manifest.clone()), observer: None }).expect("component");
  let fiber_drop = ctx.components().use_component_with(comp_drop, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).expect("mount");
  assert_eq!(fiber_drop.settle().await, FiberSnapshot::Active);
  assert!(drop_sink.snapshot().is_empty(), "Drop stdio mode must not forward stdout or stderr to log sink");
  fiber_drop.dispose().await.unwrap();
}

/// Builds a `cordis:plugin@1.0.0` component that queries `wasi:cli/environment@0.2.0`
/// (`get-environment`, `get-arguments`), `wasi:clocks/wall-clock@0.2.0` (`now`), and
/// `wasi:clocks/monotonic-clock@0.2.0` (`now`), returning a 24-byte little-endian struct
/// from `guest.on-call`:
/// - `[0..4]`: env count (`u32`)
/// - `[4..8]`: arg count (`u32`)
/// - `[8..16]`: wall-clock seconds (`u64`)
/// - `[16..24]`: monotonic-clock nanoseconds (`u64`)
fn build_wasi_env_args_clocks_probe_plugin() -> Vec<u8> {
  let lifts = crate::common::GUEST_LIFTS_AND_EXPORT_WAT;
  let wat = format!(
    r#"
(component
  (import "wasi:cli/environment@0.2.0" (instance $cli_env
    (export "get-environment" (func (result (list (tuple string string)))))
    (export "get-arguments" (func (result (list string))))
  ))
  (import "wasi:clocks/wall-clock@0.2.0" (instance $wall_clock
    (type $datetime (record (field "seconds" u64) (field "nanoseconds" u32)))
    (export "datetime" (type $datetime_t (eq $datetime)))
    (export "now" (func (result $datetime_t)))
  ))
  (import "wasi:clocks/monotonic-clock@0.2.0" (instance $mono_clock
    (export "now" (func (result u64)))
  ))

  (core module $mem_mod
    (memory (export "memory") 4)
    (global $bump (mut i32) (i32.const 65536))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32)
      (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $memory))
  (alias core export $mem_inst "realloc" (core func $realloc))

  (alias export $cli_env "get-environment" (func $get_env))
  (alias export $cli_env "get-arguments" (func $get_args))
  (alias export $wall_clock "now" (func $wall_now))
  (alias export $mono_clock "now" (func $mono_now))

  (core func $core_get_env (canon lower (func $get_env) (memory $memory) (realloc $realloc)))
  (core func $core_get_args (canon lower (func $get_args) (memory $memory) (realloc $realloc)))
  (core func $core_wall_now (canon lower (func $wall_now) (memory $memory)))
  (core func $core_mono_now (canon lower (func $mono_now)))

  (core module $impl_mod
    (import "env" "memory" (memory 4))
    (import "env" "get_env" (func $get_env (param i32)))
    (import "env" "get_args" (func $get_args (param i32)))
    (import "env" "wall_now" (func $wall_now (param i32)))
    (import "env" "mono_now" (func $mono_now (result i64)))

    (func (export "apply") (param i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (call $get_env (i32.const 1024))
      (call $get_args (i32.const 1040))
      (call $wall_now (i32.const 1056))

      (i32.store (i32.const 2048) (i32.load (i32.const 1028)))
      (i32.store (i32.const 2052) (i32.load (i32.const 1044)))
      (i64.store (i32.const 2056) (i64.load (i32.const 1056)))
      (i64.store (i32.const 2064) (call $mono_now))

      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 2048))
      (i32.store (i32.const 264) (i32.const 24))
      (i32.const 256)
    )

    (func (export "dispose"))
  )

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
      (export "get_env" (func $core_get_env))
      (export "get_args" (func $core_get_args))
      (export "wall_now" (func $core_wall_now))
      (export "mono_now" (func $core_mono_now))
    ))
  ))

  {lifts}
)
"#
  );
  wat::parse_str(&wat).expect("valid WASI env/args/clocks probe WAT component")
}

fn decode_probe_output(bytes: &[u8]) -> (u32, u32, u64, u64) {
  assert_eq!(bytes.len(), 24, "expected 24-byte probe output");
  let env_count = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
  let arg_count = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
  let wall_secs = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
  let mono_ns = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
  (env_count, arg_count, wall_secs, mono_ns)
}

#[tokio::test]
async fn manifest_wasi_policy_enforces_env_args_isolation_and_clock_policy() {
  let wasm = build_wasi_env_args_clocks_probe_plugin();
  let ctx = Context::new();

  // 1. Default loader (no host env/args inherited, clocks denied by default).
  let default_loader = WasmPluginLoader::with_defaults().expect("loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let default_manifest = WasmPluginManifest::new("isolated-plugin");
  let obs1 = WasmPluginObserver::new();
  let comp1 = default_loader
    .into_component(
      default_loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: default_manifest.name.clone(), bytes: (wasm.clone()) },
          cordis_package_wasm::CompileOptions { manifest: Some(default_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(default_manifest.clone()), observer: Some(obs1.clone()) },
    )
    .unwrap();
  let f1 = ctx.components().use_component_with(comp1, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(f1.settle().await, FiberSnapshot::Active);
  let out1 = obs1.latest_handle().unwrap().call_service("probe", "run", Vec::new()).await.unwrap();
  let (env_count, arg_count, wall_secs, mono_ns) = decode_probe_output(&out1);
  assert_eq!(env_count, 0, "must never inherit host process env");
  assert_eq!(arg_count, 0, "must never inherit host process args");
  assert_eq!(wall_secs, 0, "wall clock must be zeroed when denied");
  assert_eq!(mono_ns, 0, "monotonic clock must be zeroed when denied");
  f1.dispose().await.unwrap();

  // 2. Host ceiling permits clocks + explicit env & args allowlist; manifest supplies matching entries.
  let clock_loader = WasmPluginLoader::with_defaults()
    .expect("loader")
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_wasi_policy(WasmWasiPolicy::bounded_logger().with_env("APP_MODE", "allowed").with_args(["--mode", "fast"]).with_wall_clock(true).with_monotonic_clock(true));
  let explicit_manifest = WasmPluginManifest::new("explicit-wasi-plugin")
    .with_wasi(WasmWasiPolicy::bounded_logger().with_env("APP_MODE", "staging").with_args(["--mode", "fast"]).with_wall_clock(true).with_monotonic_clock(true));
  let obs2 = WasmPluginObserver::new();
  let comp2 = clock_loader
    .into_component(
      clock_loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: explicit_manifest.name.clone(), bytes: (wasm.clone()) },
          cordis_package_wasm::CompileOptions { manifest: Some(explicit_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(explicit_manifest.clone()), observer: Some(obs2.clone()) },
    )
    .unwrap();
  let f2 = ctx.components().use_component_with(comp2, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(f2.settle().await, FiberSnapshot::Active);
  let out2 = obs2.latest_handle().unwrap().call_service("probe", "run", Vec::new()).await.unwrap();
  let (env_count, arg_count, wall_secs, mono_ns) = decode_probe_output(&out2);
  assert_eq!(env_count, 1, "must expose exact manifest env entries only");
  assert_eq!(arg_count, 2, "must expose exact manifest args only");
  assert!(wall_secs > 0, "wall clock must report host time when allowed");
  assert!(mono_ns > 0, "monotonic clock must report host time when allowed");
  f2.dispose().await.unwrap();

  // 3. Manifest requesting clocks on a loader whose ceiling denies clocks still receives 0.
  let obs3 = WasmPluginObserver::new();
  let comp3 = default_loader
    .into_component(
      default_loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: explicit_manifest.name.clone(), bytes: (wasm) },
          cordis_package_wasm::CompileOptions { manifest: Some(explicit_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(explicit_manifest.clone()), observer: Some(obs3.clone()) },
    )
    .unwrap();
  let f3 = ctx.components().use_component_with(comp3, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(f3.settle().await, FiberSnapshot::Active);
  let out3 = obs3.latest_handle().unwrap().call_service("probe", "run", Vec::new()).await.unwrap();
  let (env_count, arg_count, wall_secs, mono_ns) = decode_probe_output(&out3);
  assert_eq!(env_count, 0, "default host ceiling denies undeclared env");
  assert_eq!(arg_count, 0, "default host ceiling denies undeclared args");
  assert_eq!(wall_secs, 0, "manifest cannot enable wall clock above host ceiling");
  assert_eq!(mono_ns, 0, "manifest cannot enable monotonic clock above host ceiling");
  f3.dispose().await.unwrap();
}

#[tokio::test]
async fn selective_wasi_linker_rejects_filesystem_and_sockets_imports() {
  let loader = WasmPluginLoader::with_defaults().expect("loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned);

  let fs_wat = r#"
(component
  (import "wasi:filesystem/types@0.2.0" (instance $fs_types
    (export "descriptor" (type $descriptor (sub resource)))
  ))
  (alias export $fs_types "descriptor" (type $desc_t))
  (import "wasi:filesystem/preopens@0.2.0" (instance $preopens
    (export "descriptor" (type $desc_alias (eq $desc_t)))
    (export "get-directories" (func (result (list (tuple (own $desc_alias) string)))))
  ))
)
"#;
  let fs_wasm = wat::parse_str(fs_wat).expect("valid fs-import component WAT");
  assert!(
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("raw-wasi-fs").into(), bytes: (fs_wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).is_err(),
    "wasi:filesystem/* must not be linked"
  );

  let net_wat = r#"
(component
  (import "wasi:sockets/network@0.2.0" (instance $net_types
    (export "network" (type $network (sub resource)))
  ))
  (alias export $net_types "network" (type $net_t))
  (import "wasi:sockets/instance-network@0.2.0" (instance $inst_net
    (export "network" (type $net_alias (eq $net_t)))
    (export "instance-network" (func (result (own $net_alias))))
  ))
)
"#;
  let net_wasm = wat::parse_str(net_wat).expect("valid sockets-import component WAT");
  assert!(
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("raw-wasi-sockets").into(), bytes: (net_wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).is_err(),
    "wasi:sockets/* must not be linked"
  );
}
