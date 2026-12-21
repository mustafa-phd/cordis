mod common;

use cordis_core::{Context, FiberOptions, FiberSnapshot, FiberState, Inject};
use cordis_wasm_host::{
    WasmPluginConfig, WasmPluginLoader, WasmPluginObserver, WasmTrustPolicy, encode_postcard,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PluginVersion {
    version: String,
    build: u32,
}

#[tokio::test]
async fn hot_reloads_wasm_v1_to_v2_fires_replace_event_and_drops_old_store() {
    let ctx = Context::new();

    let replace_events = Arc::new(AtomicUsize::new(0));
    let replace_events_clone = Arc::clone(&replace_events);
    let _sub = ctx
        .components()
        .on_replace(move |_fiber| {
            replace_events_clone.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    // Start an unrelated sibling plugin that must stay online during hot reload.
    let sibling_payload = encode_postcard(&PluginVersion {
        version: "sibling".to_owned(),
        build: 100,
    })
    .unwrap();
    let sibling_wasm = common::build_static_plugin_wasm(&sibling_payload, &sibling_payload);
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
    assert_eq!(sibling_fiber.state(), FiberState::Active);

    // Load v1 of the hot-reloaded plugin.
    let v1_payload = encode_postcard(&PluginVersion {
        version: "v1".to_owned(),
        build: 1,
    })
    .unwrap();
    let v1_wasm = common::build_static_plugin_wasm(&v1_payload, &v1_payload);
    let v1_observer = WasmPluginObserver::new();
    let v1_comp = loader.into_component_with_observer(
        loader.compile_bytes("hot-plugin", &v1_wasm).unwrap(),
        Inject::empty(),
        Some(v1_observer.clone()),
    );

    let fiber = ctx
        .components()
        .use_component_with(
            v1_comp.clone(),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    assert_eq!(fiber.state(), FiberState::Active);
    assert_eq!(v1_observer.drop_tracker().active_count(), 1);
    assert_eq!(v1_observer.drop_tracker().dropped_count(), 0);
    assert_eq!(
        v1_observer
            .latest_handle()
            .unwrap()
            .decode_init_output::<PluginVersion>()
            .unwrap(),
        PluginVersion {
            version: "v1".to_owned(),
            build: 1,
        }
    );

    // Hot-reload v1 -> v2 via WasmPluginLoader::reload (calling ComponentRegistry::replace).
    let v2_payload = encode_postcard(&PluginVersion {
        version: "v2".to_owned(),
        build: 2,
    })
    .unwrap();
    let v2_wasm = common::build_static_plugin_wasm(&v2_payload, &v2_payload);
    let v2_observer = WasmPluginObserver::new();
    let v2_compiled = loader.compile_bytes("hot-plugin", &v2_wasm).unwrap();

    let (_v2_comp, replaced_fibers) = loader.reload(
        &ctx.components(),
        &v1_comp,
        v2_compiled,
        Inject::empty(),
        Some(v2_observer.clone()),
    );
    assert_eq!(replaced_fibers.len(), 1);
    assert_eq!(replaced_fibers[0].id(), fiber.id());

    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    assert_eq!(fiber.state(), FiberState::Active);

    // Confirm ReplaceEvent fired.
    assert_eq!(replace_events.load(Ordering::SeqCst), 1);

    // Confirm v1's Wasmtime store dropped cleanly.
    assert!(
        v1_observer.drop_tracker().all_dropped(),
        "expected v1 store to be dropped cleanly"
    );
    assert_eq!(v1_observer.drop_tracker().dropped_count(), 1);

    // Confirm v2 is active and returns v2's typed binary output.
    assert_eq!(v2_observer.drop_tracker().active_count(), 1);
    assert_eq!(
        v2_observer
            .latest_handle()
            .unwrap()
            .decode_init_output::<PluginVersion>()
            .unwrap(),
        PluginVersion {
            version: "v2".to_owned(),
            build: 2,
        }
    );

    // Sibling plugin remained active and untouched throughout the swap.
    assert_eq!(sibling_fiber.state(), FiberState::Active);
    assert_eq!(sibling_observer.drop_tracker().active_count(), 1);
    assert_eq!(sibling_observer.drop_tracker().dropped_count(), 0);

    fiber.dispose().await.unwrap();
    sibling_fiber.dispose().await.unwrap();
    assert!(v2_observer.drop_tracker().all_dropped());
    assert!(sibling_observer.drop_tracker().all_dropped());
}

#[tokio::test]
async fn propagates_failing_and_fuel_exhausted_dispose_errors_while_dropping_stores() {
    use cordis_wasm_host::WasmResourceLimits;
    use std::sync::Mutex;

    let ctx = Context::new();
    let reported_errors: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let reported_clone = Arc::clone(&reported_errors);
    let _sub = ctx
        .components()
        .on_error(move |report| {
            reported_clone
                .lock()
                .unwrap()
                .push(report.error.to_string());
            Ok(())
        })
        .unwrap();

    let limits = WasmResourceLimits {
        dispose_fuel: Some(25_000),
        ..WasmResourceLimits::default()
    };
    let loader = WasmPluginLoader::new(limits)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    // 1. Guest returns an error string from `lifecycle.dispose()` during `fiber.dispose().await`.
    let fail_dispose_wasm = common::build_failing_dispose_plugin_wasm("flush-buffer-failed");
    let fail_observer = WasmPluginObserver::new();
    let fail_comp = loader.into_component_with_observer(
        loader
            .compile_bytes("dispose-guest-err", &fail_dispose_wasm)
            .unwrap(),
        Inject::empty(),
        Some(fail_observer.clone()),
    );
    let fail_fiber = ctx
        .components()
        .use_component_with(
            fail_comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fail_fiber.settle().await, FiberSnapshot::Active);

    fail_fiber.dispose().await.unwrap();
    assert!(
        fail_observer.drop_tracker().all_dropped(),
        "Wasmtime store must be dropped even when lifecycle.dispose returns Err"
    );

    // 2. Guest exhausts `dispose_fuel` during hot reload (`WasmPluginLoader::reload`).
    let spin_dispose_wasm = common::build_infinite_dispose_plugin_wasm();
    let v1_observer = WasmPluginObserver::new();
    let v1_comp = loader.into_component_with_observer(
        loader
            .compile_bytes("dispose-fuel-hog", &spin_dispose_wasm)
            .unwrap(),
        Inject::empty(),
        Some(v1_observer.clone()),
    );
    let reload_fiber = ctx
        .components()
        .use_component_with(
            v1_comp.clone(),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(reload_fiber.settle().await, FiberSnapshot::Active);

    let ok_payload = encode_postcard(&"healthy-v2").unwrap();
    let v2_wasm = common::build_static_plugin_wasm(&ok_payload, &ok_payload);
    let v2_observer = WasmPluginObserver::new();
    let v2_compiled = loader.compile_bytes("dispose-fuel-hog", &v2_wasm).unwrap();

    let (_v2_comp, replaced) = loader.reload(
        &ctx.components(),
        &v1_comp,
        v2_compiled,
        Inject::empty(),
        Some(v2_observer.clone()),
    );
    assert_eq!(replaced.len(), 1);
    assert_eq!(reload_fiber.settle().await, FiberSnapshot::Active);
    assert!(
        v1_observer.drop_tracker().all_dropped(),
        "old Wasmtime store must be dropped even when lifecycle.dispose exhausts dispose_fuel"
    );

    reload_fiber.dispose().await.unwrap();
    assert!(v2_observer.drop_tracker().all_dropped());

    let errors = reported_errors.lock().unwrap();
    assert!(
        errors.iter().any(|msg| msg.contains("dispose-guest-err")
            && msg.contains("dispose")
            && msg.contains("flush-buffer-failed")),
        "expected contextualized guest dispose error, got: {errors:?}"
    );
    assert!(
        errors.iter().any(|msg| msg.contains("dispose-fuel-hog")
            && msg.contains("dispose")
            && msg.contains("out of fuel")
            && msg.contains("25000")),
        "expected contextualized dispose_fuel exhaustion error, got: {errors:?}"
    );
}
