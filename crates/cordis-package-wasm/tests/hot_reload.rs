mod common;

use cordis_core::{Context, FiberOptions, FiberSnapshot, FiberState, Inject};
use cordis_package_wasm::{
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
    use cordis_package_wasm::WasmResourceLimits;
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

#[tokio::test]
async fn cycle_safe_reload_rejects_circular_dependencies_and_preserves_live_fibers() {
    use cordis_core::CoreErrorKind;
    use cordis_package_wasm::{WasmHostError, WasmPluginManifest};

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    let payload = encode_postcard(&PluginVersion {
        version: "v1".to_owned(),
        build: 1,
    })
    .unwrap();
    let wasm = common::build_static_plugin_wasm(&payload, &payload);

    // Start plugin A (no dependencies) and plugin B (depending on "svc_a"), then register
    // live service provisions on each fiber's context so the dependency graph tracks A -> svc_a
    // and B -> svc_b.
    let obs_a = WasmPluginObserver::new();
    let comp_a = loader.into_component_with_observer(
        loader.compile_bytes("plugin-a", &wasm).unwrap(),
        Inject::empty(),
        Some(obs_a.clone()),
    );

    let obs_b = WasmPluginObserver::new();
    let comp_b = loader.into_component_with_observer(
        loader.compile_bytes("plugin-b", &wasm).unwrap(),
        Inject::from_names(["svc_a"]),
        Some(obs_b.clone()),
    );

    let fiber_a = ctx
        .components()
        .use_component_with(
            comp_a.clone(),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber_a.settle().await, FiberSnapshot::Active);
    fiber_a
        .ctx()
        .provide_named("svc_a", Arc::new(1u32))
        .unwrap();

    let fiber_b = ctx
        .components()
        .use_component_with(
            comp_b.clone(),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber_b.settle().await, FiberSnapshot::Active);
    fiber_b
        .ctx()
        .provide_named("svc_b", Arc::new(2u32))
        .unwrap();
    let ledger_before = loader.ledger_len();

    let is_cycle_err = |err: &WasmHostError| {
        matches!(
            err,
            WasmHostError::Core(core_err)
                if matches!(
                    core_err.kind(),
                    CoreErrorKind::Fiber(fe)
                        if fe.code == cordis_core::FiberErrorCode::CircularDependency
                )
        )
    };

    // 1. `try_reload`: reloading plugin-a to depend on "svc_b" introduces cycle A <-> B.
    let a_v2 = loader.compile_bytes("plugin-a", &wasm).unwrap();
    let err = loader
        .try_reload(
            &ctx.components(),
            &comp_a,
            a_v2,
            Inject::from_names(["svc_b"]),
            None,
        )
        .err()
        .expect("try_reload must reject circular dependency");
    assert!(
        is_cycle_err(&err),
        "expected CircularDependency, got: {err:?}"
    );
    assert_eq!(fiber_a.state(), FiberState::Active);
    assert_eq!(fiber_b.state(), FiberState::Active);
    assert_eq!(obs_a.drop_tracker().dropped_count(), 0);
    assert_eq!(loader.ledger_len(), ledger_before);

    // 2. `reload_with_manifest`: reloading plugin-a with manifest injecting "svc_b" also rejects cycle.
    let manifest_cycle = WasmPluginManifest::new("plugin-a").with_inject(["svc_b"]);
    let a_v2_m = loader.compile_bytes("plugin-a", &wasm).unwrap();
    let err_m = loader
        .reload_with_manifest(&ctx.components(), &comp_a, a_v2_m, &manifest_cycle, None)
        .err()
        .expect("reload_with_manifest must reject circular dependency");
    assert!(
        is_cycle_err(&err_m),
        "expected CircularDependency, got: {err_m:?}"
    );
    assert_eq!(fiber_a.state(), FiberState::Active);
    assert_eq!(obs_a.drop_tracker().dropped_count(), 0);

    // 3. `reload_batch`: atomically swapping A->svc_b and B->svc_a introduces a cycle and rejects all.
    let batch_err = loader
        .reload_batch(
            &ctx.components(),
            [
                (
                    comp_a.clone(),
                    loader.compile_bytes("plugin-a", &wasm).unwrap(),
                    Inject::from_names(["svc_b"]),
                    None,
                ),
                (
                    comp_b.clone(),
                    loader.compile_bytes("plugin-b", &wasm).unwrap(),
                    Inject::from_names(["svc_a"]),
                    None,
                ),
            ],
        )
        .err()
        .expect("reload_batch must reject mutual cycle");
    assert!(
        is_cycle_err(&batch_err),
        "expected CircularDependency, got: {batch_err:?}"
    );
    assert_eq!(fiber_a.state(), FiberState::Active);
    assert_eq!(fiber_b.state(), FiberState::Active);
    assert_eq!(obs_a.drop_tracker().dropped_count(), 0);
    assert_eq!(obs_b.drop_tracker().dropped_count(), 0);

    // 4. Non-cyclic `reload_batch` succeeds cleanly!
    let obs_a2 = WasmPluginObserver::new();
    let obs_b2 = WasmPluginObserver::new();
    let (new_comps, replaced) = loader
        .reload_batch(
            &ctx.components(),
            [
                (
                    comp_a.clone(),
                    loader.compile_bytes("plugin-a", &wasm).unwrap(),
                    Inject::empty(),
                    Some(obs_a2.clone()),
                ),
                (
                    comp_b.clone(),
                    loader.compile_bytes("plugin-b", &wasm).unwrap(),
                    Inject::empty(),
                    Some(obs_b2.clone()),
                ),
            ],
        )
        .expect("acyclic reload_batch must succeed");
    assert_eq!(new_comps.len(), 2);
    assert_eq!(replaced.len(), 2);
    assert_eq!(fiber_a.settle().await, FiberSnapshot::Active);
    assert_eq!(fiber_b.settle().await, FiberSnapshot::Active);
    assert!(obs_a.drop_tracker().all_dropped());
    assert!(obs_b.drop_tracker().all_dropped());

    fiber_a.dispose().await.unwrap();
    fiber_b.dispose().await.unwrap();
    assert!(obs_a2.drop_tracker().all_dropped());
    assert!(obs_b2.drop_tracker().all_dropped());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compile_file_with_manifest_if_changed_async_reverifies_trust_before_skipping_compile() {
    use cordis_core::integrity::{Blake3Hash, MlDsa65Keypair, blake3_hash};
    use cordis_package_wasm::{
        WasmHostError, WasmPluginManifest, WasmSignatureEnvelope, WasmTrustStore,
        sign_manifest_ml_dsa_65_signature,
    };

    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("cordis-wasm-precheck-{pid}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let wasm_path = dir.join("precheck.wasm");
    let sig_path = WasmSignatureEnvelope::sidecar_path_for(&wasm_path);

    let kp = MlDsa65Keypair::generate().unwrap();
    let mut store = WasmTrustStore::new();
    store.insert(kp.public_key().clone());

    let v1_payload = encode_postcard(&PluginVersion {
        version: "v1".to_owned(),
        build: 1,
    })
    .unwrap();
    let v1_bytes = common::build_static_plugin_wasm(&v1_payload, &v1_payload);
    let v1_digest = blake3_hash(&v1_bytes);
    let v1_env =
        WasmSignatureEnvelope::sign(kp.secret_key(), &v1_bytes, Some("precheck".to_owned()))
            .unwrap();
    std::fs::write(&wasm_path, &v1_bytes).unwrap();
    std::fs::write(&sig_path, v1_env.to_postcard().unwrap()).unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_store(store);
    let unsigned_manifest = WasmPluginManifest::new("precheck");
    let manifest_sig =
        sign_manifest_ml_dsa_65_signature(kp.secret_key(), &v1_bytes, &unsigned_manifest).unwrap();
    let manifest = unsigned_manifest.clone().with_signature(manifest_sig);

    // 1. Blake3Hash::ZERO must NOT skip verification or compilation.
    let initial = loader
        .compile_file_with_manifest_if_changed_async(&wasm_path, &manifest, Some(Blake3Hash::ZERO))
        .await
        .expect("zero digest must verify and compile")
        .expect("zero digest must return Some(CompiledWasmPlugin)");
    assert_eq!(initial.digest(), v1_digest);
    assert_eq!(loader.cached_component_count(), 1);

    // 2. Evict cache while keeping valid manifest signature -> matching non-zero digest verifies trust
    //    and returns Ok(None) WITHOUT invoking Cranelift JIT compilation.
    loader.clear_component_cache();
    assert_eq!(loader.cached_component_count(), 0);
    let ledger_before = loader.ledger_len();

    let skipped = loader
        .compile_file_with_manifest_if_changed_async(&wasm_path, &manifest, Some(v1_digest))
        .await
        .expect("unchanged verified digest must skip Cranelift JIT compilation");
    assert!(skipped.is_none());
    assert_eq!(loader.cached_component_count(), 0);
    assert_eq!(loader.ledger_len(), ledger_before);

    // 3. Revoked signing key with unchanged .wasm digest MUST fail closed
    //    instead of returning Ok(None).
    let revoked_loader = WasmPluginLoader::with_defaults().unwrap();
    let revoked_err = revoked_loader
        .compile_file_with_manifest_if_changed_async(&wasm_path, &manifest, Some(v1_digest))
        .await
        .err()
        .expect("revoked key must fail closed even when digest is unchanged");
    assert!(matches!(
        revoked_err,
        WasmHostError::IntegrityMismatch { .. }
    ));
    assert_eq!(revoked_loader.cached_component_count(), 0);

    // 4. Revoked signing key on unsigned manifest with sidecar MUST fail closed with UntrustedKey
    //    even when digest is unchanged.
    let sidecar_revoked_err = revoked_loader
        .compile_file_with_manifest_if_changed_async(
            &wasm_path,
            &unsigned_manifest,
            Some(v1_digest),
        )
        .await
        .err()
        .expect("revoked sidecar key must fail closed even when digest is unchanged");
    assert!(matches!(
        sidecar_revoked_err,
        WasmHostError::UntrustedKey { .. }
    ));
    assert_eq!(revoked_loader.cached_component_count(), 0);

    // 5. Deleted .wasm.sig with unchanged .wasm digest MUST fail closed with MissingSignature.
    std::fs::remove_file(&sig_path).unwrap();
    let missing_unchanged_err = loader
        .compile_file_with_manifest_if_changed_async(
            &wasm_path,
            &unsigned_manifest,
            Some(v1_digest),
        )
        .await
        .err()
        .expect("missing .wasm.sig must fail closed even when digest is unchanged");
    assert!(matches!(
        missing_unchanged_err,
        WasmHostError::MissingSignature { .. }
    ));
    assert_eq!(loader.cached_component_count(), 0);

    // 6. Forced compile (skip_if_digest = None) also fails closed on missing .wasm.sig.
    let missing_err = loader
        .compile_file_with_manifest_if_changed_async(&wasm_path, &unsigned_manifest, None)
        .await
        .err()
        .expect("forced compile must fail closed when .wasm.sig is missing");
    assert!(matches!(
        missing_err,
        WasmHostError::MissingSignature { .. }
    ));
    assert_eq!(loader.cached_component_count(), 0);

    // Restoring valid .wasm.sig allows forced compile to succeed and populate cache.
    std::fs::write(&sig_path, v1_env.to_postcard().unwrap()).unwrap();
    let forced = loader
        .compile_file_with_manifest_if_changed_async(&wasm_path, &manifest, None)
        .await
        .expect("forced compile with valid signature must succeed")
        .expect("forced compile must return Some(CompiledWasmPlugin)");
    assert_eq!(forced.digest(), v1_digest);
    assert_eq!(loader.cached_component_count(), 1);

    // 7. Changed .wasm fails closed when .wasm.sig is stale/invalid or missing under Strict.
    let v2_payload = encode_postcard(&PluginVersion {
        version: "v2".to_owned(),
        build: 2,
    })
    .unwrap();
    let v2_bytes = common::build_static_plugin_wasm(&v2_payload, &v2_payload);
    let v2_digest = blake3_hash(&v2_bytes);
    std::fs::write(&wasm_path, &v2_bytes).unwrap();

    let stale_err = loader
        .compile_file_with_manifest_if_changed_async(&wasm_path, &manifest, Some(v1_digest))
        .await
        .err()
        .expect("changed .wasm with stale v1 signature must fail closed");
    assert!(matches!(stale_err, WasmHostError::IntegrityMismatch { .. }));

    let stale_sidecar_err = loader
        .compile_file_with_manifest_if_changed_async(
            &wasm_path,
            &unsigned_manifest,
            Some(v1_digest),
        )
        .await
        .err()
        .expect("changed .wasm with stale v1 sidecar must fail closed");
    assert!(matches!(
        stale_sidecar_err,
        WasmHostError::DigestMismatch { .. }
    ));

    std::fs::remove_file(&sig_path).unwrap();
    let missing_v2_err = loader
        .compile_file_with_manifest_if_changed_async(
            &wasm_path,
            &unsigned_manifest,
            Some(v1_digest),
        )
        .await
        .err()
        .expect("changed .wasm with missing sidecar must fail closed");
    assert!(matches!(
        missing_v2_err,
        WasmHostError::MissingSignature { .. }
    ));

    // Signing v2 manifest succeeds and compiles v2.
    let v2_sig =
        sign_manifest_ml_dsa_65_signature(kp.secret_key(), &v2_bytes, &unsigned_manifest).unwrap();
    let v2_manifest = unsigned_manifest.with_signature(v2_sig);
    let compiled_v2 = loader
        .compile_file_with_manifest_if_changed_async(&wasm_path, &v2_manifest, Some(v1_digest))
        .await
        .expect("changed .wasm with valid v2 signature must succeed")
        .expect("changed .wasm must return Some(CompiledWasmPlugin)");
    assert_eq!(compiled_v2.digest(), v2_digest);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn v0_2_0_hot_reload_replaces_component_drops_store_and_preserves_typed_dispatch() {
    use cordis_package_wasm::{
        HttpRequestEnvelope, SERVICE_SERVER, ServerRouteRegistry, WasmConfigEntry, WasmConfigValue,
        WasmPluginAbiVersion, server_rpc_service,
    };

    let Some(v2_path) = common::compiled_e2e_guest_v2_wasm() else {
        return;
    };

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

    let route_registry = ServerRouteRegistry::new();
    ctx.provide_named(
        SERVICE_SERVER,
        Arc::new(server_rpc_service(route_registry.clone())),
    )
    .unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_events(["http:v2_item"]);

    let compiled_v1 = loader.compile_file(&v2_path).expect("compile v2 guest");
    assert_eq!(compiled_v1.abi_version(), WasmPluginAbiVersion::V0_2_0);

    let obs_v1 = WasmPluginObserver::new();
    let comp_v1 = loader.into_component_with_observer(
        compiled_v1,
        Inject::from([SERVICE_SERVER]),
        Some(obs_v1.clone()),
    );
    let cfg = WasmPluginConfig::from_entries(vec![
        WasmConfigEntry::scalar("greeting", WasmConfigValue::String("hot-v2".to_owned())),
        WasmConfigEntry::scalar("mount_route", WasmConfigValue::String("/hot/v2".to_owned())),
    ]);
    let fiber = ctx
        .components()
        .use_component_with(comp_v1.clone(), Arc::new(cfg), FiberOptions::default())
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    assert_eq!(fiber.state(), FiberState::Active);

    let handle_v1 = obs_v1.latest_handle().expect("v1 handle");
    assert_eq!(handle_v1.abi_version(), WasmPluginAbiVersion::V0_2_0);
    assert_eq!(
        String::from_utf8(handle_v1.init_output_bytes().to_vec()).unwrap(),
        "greeting=hot-v2;mount_route=/hot/v2"
    );

    let compiled_v2 = loader.compile_file(&v2_path).expect("compile v2 reload");
    assert_eq!(compiled_v2.abi_version(), WasmPluginAbiVersion::V0_2_0);
    let obs_v2 = WasmPluginObserver::new();
    let (_comp_v2, replaced) = loader.reload(
        &ctx.components(),
        &comp_v1,
        compiled_v2,
        Inject::from([SERVICE_SERVER]),
        Some(obs_v2.clone()),
    );
    assert_eq!(replaced.len(), 1);
    assert_eq!(replaced[0].id(), fiber.id());
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    assert_eq!(replace_events.load(Ordering::SeqCst), 1);

    assert!(
        obs_v1.drop_tracker().all_dropped(),
        "previous 0.2.0 Wasmtime store must drop cleanly on reload"
    );
    assert_eq!(obs_v2.drop_tracker().active_count(), 1);

    let handle_v2 = obs_v2.latest_handle().expect("reloaded v2 handle");
    assert_eq!(handle_v2.abi_version(), WasmPluginAbiVersion::V0_2_0);
    let mut req = HttpRequestEnvelope {
        method: "GET".to_owned(),
        url: "/hot/v2".to_owned(),
        path: "/hot/v2".to_owned(),
        query: Default::default(),
        headers: Vec::new(),
        params: Default::default(),
        body: b"after-reload".to_vec(),
    };
    req.params.insert("id".to_owned(), "7".to_owned());
    let resp = route_registry
        .dispatch(&handle_v2, &req)
        .await
        .expect("typed HTTP dispatch after 0.2.0 reload");
    assert_eq!(resp.status, 200);
    assert_eq!(
        String::from_utf8(resp.body).unwrap(),
        "v2:http:v2_item:GET /hot/v2 id=7 body=after-reload"
    );

    fiber.dispose().await.unwrap();
    assert!(obs_v2.drop_tracker().all_dropped());
}
