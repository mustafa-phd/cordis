use std::sync::Arc;

use cordis_core::{Context, FiberOptions, FiberSnapshot, FiberState, Inject};
use cordis_hmr::{HmrError, ReloadErrorPhase, ReloadEvent, WasmHmr, encode_postcard};
use cordis_package_wasm::{
    WasmManifestLimits, WasmPluginConfig, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver,
    WasmTrustPolicy, sha256_hex,
};

use super::common::{PluginVersion, TempDir, build_static_plugin_wasm};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejects_forbidden_native_addon_extensions() {
    let temp = TempDir::new("security");
    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let hmr = WasmHmr::with_defaults(ctx, loader);

    let dummy_comp = cordis_core::Component::with_config::<(), _>(|_ctx, _cfg| {
        Ok(cordis_core::EffectOutput::None)
    });

    for ext in [".node", ".so", ".dylib", ".dll", ".pyd", ".sl"] {
        let evil_path = temp.path().join(format!("addon{ext}"));
        std::fs::write(&evil_path, b"native-binary-bytes").unwrap();

        let reg_err = hmr.register(
            &evil_path,
            dummy_comp.clone(),
            WasmPluginManifest::new("addon"),
            None,
        );
        assert!(
            matches!(reg_err, Err(HmrError::ForbiddenNativeExtension(_))),
            "expected ForbiddenNativeExtension for {ext}, got: {reg_err:?}"
        );

        let reload_ev = hmr.reload_path(&evil_path).await;
        assert!(
            matches!(reload_ev, ReloadEvent::Skipped { .. }),
            "expected ReloadEvent::Skipped for {ext}, got: {reload_ev:?}"
        );
    }

    assert!(hmr.watched_paths().is_empty());
    assert_eq!(hmr.status().reloaded_count, 0);
    assert_eq!(hmr.status().skipped_count, 6);
}

#[tokio::test]
async fn strict_hmr_verifies_ml_dsa_65_signature_records_blake3_ledger_and_rolls_back_on_bad_sig() {
    use cordis_core::integrity::{Blake3Hash, MlDsa65Keypair, blake3_hash};
    use cordis_package_wasm::{WasmSignatureEnvelope, WasmTrustStore};

    let temp = TempDir::new("strict-sig-ledger");
    let wasm_path = temp.path().join("signed_hmr.wasm");
    let sig_path = WasmSignatureEnvelope::sidecar_path_for(&wasm_path);

    let kp = MlDsa65Keypair::generate().unwrap();
    let mut store = WasmTrustStore::new();
    store.insert(kp.public_key().clone());

    let v1_payload = encode_postcard(&PluginVersion {
        version: "v1-signed".to_owned(),
        build: 1,
    })
    .unwrap();
    let v1_bytes = build_static_plugin_wasm(&v1_payload, &v1_payload);
    let v1_env =
        WasmSignatureEnvelope::sign(kp.secret_key(), &v1_bytes, Some("signed_hmr".to_owned()))
            .unwrap();
    std::fs::write(&wasm_path, &v1_bytes).unwrap();
    std::fs::write(&sig_path, v1_env.to_postcard().unwrap()).unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_store(store);
    let compiled_v1 = loader.compile_file(&wasm_path).unwrap();
    let v1_digest = compiled_v1.digest();
    assert_eq!(v1_digest, blake3_hash(&v1_bytes));

    let ctx = Context::new();
    let obs_v1 = WasmPluginObserver::new();
    let comp_v1 =
        loader.into_component_with_observer(compiled_v1, Inject::empty(), Some(obs_v1.clone()));
    let fiber = ctx
        .components()
        .use_component_with(
            comp_v1.clone(),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    fiber.settle().await;
    assert_eq!(fiber.state(), FiberState::Active);

    let hmr = WasmHmr::with_defaults(ctx.clone(), loader.clone());
    let canonical = hmr
        .register_with_digest(
            &wasm_path,
            comp_v1,
            WasmPluginManifest::new("signed_hmr"),
            Some(obs_v1),
            v1_digest,
        )
        .unwrap();
    assert_eq!(hmr.ledger_head(), Blake3Hash::ZERO);
    assert_eq!(hmr.status().ledger_len, 0);

    // 1. Overwrite .wasm with unsigned/tampered v2 (leaving v1 .wasm.sig) -> reload MUST fail,
    //    keeping v1 active and leaving the HMR ledger untouched.
    let v2_payload = encode_postcard(&PluginVersion {
        version: "v2-signed".to_owned(),
        build: 2,
    })
    .unwrap();
    let v2_bytes = build_static_plugin_wasm(&v2_payload, &v2_payload);
    std::fs::write(&wasm_path, &v2_bytes).unwrap();

    let failed_ev = hmr.reload_path(&canonical).await;
    assert!(
        matches!(failed_ev, ReloadEvent::Failed { .. }),
        "expected Failed reload on tampered/mismatched signature, got: {failed_ev:?}"
    );
    assert_eq!(hmr.status().ledger_len, 0);
    assert_eq!(hmr.ledger_head(), Blake3Hash::ZERO);
    let still_v1: PluginVersion = hmr
        .latest_observer(&canonical)
        .unwrap()
        .latest_handle()
        .unwrap()
        .decode_init_output()
        .unwrap();
    assert_eq!(still_v1.version, "v1-signed");

    // 1b. Write a validly signed v2 envelope with plugin_name = None -> strict HMR MUST reject it,
    //     keeping v1 active and leaving the HMR ledger untouched.
    let v2_unbound_env = WasmSignatureEnvelope::sign(kp.secret_key(), &v2_bytes, None).unwrap();
    std::fs::write(&sig_path, v2_unbound_env.to_postcard().unwrap()).unwrap();
    let unbound_ev = hmr.reload_path(&canonical).await;
    assert!(
        matches!(unbound_ev, ReloadEvent::Failed { .. }),
        "expected Failed reload on unbound plugin_name=None signature under Strict policy, got: {unbound_ev:?}"
    );
    assert_eq!(hmr.status().ledger_len, 0);
    assert_eq!(hmr.ledger_head(), Blake3Hash::ZERO);

    // 2. Write valid ML-DSA-65 signature for v2 -> reload succeeds and appends to BLAKE3 ledger.
    let v2_env =
        WasmSignatureEnvelope::sign(kp.secret_key(), &v2_bytes, Some("signed_hmr".to_owned()))
            .unwrap();
    std::fs::write(&sig_path, v2_env.to_postcard().unwrap()).unwrap();

    let ok_ev = hmr.reload_path(&canonical).await;
    assert!(
        matches!(ok_ev, ReloadEvent::Reloaded { .. }),
        "expected Reloaded with valid ML-DSA-65 signature, got: {ok_ev:?}"
    );
    assert!(hmr.verify_ledger().is_ok());
    let status = hmr.status();
    assert_eq!(status.ledger_len, 1);
    assert_ne!(status.ledger_head, Blake3Hash::ZERO);
    assert_eq!(hmr.ledger_snapshot().entries()[0].kind, "hmr.reload");

    let now_v2: PluginVersion = hmr
        .latest_observer(&canonical)
        .unwrap()
        .latest_handle()
        .unwrap()
        .decode_init_output()
        .unwrap();
    assert_eq!(now_v2.version, "v2-signed");

    hmr.dispose();
    fiber.dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manifest_enforcement_preserves_allowed_events_limits_and_sha256_pins_across_reload() {
    let temp = TempDir::new("manifest-enforce");
    let plugin_path = temp.path().join("sandboxed.wasm");

    let v1_payload = encode_postcard(&PluginVersion {
        version: "v1-pinned".to_owned(),
        build: 1,
    })
    .unwrap();
    let v1_bytes = build_static_plugin_wasm(&v1_payload, &v1_payload);
    std::fs::write(&plugin_path, &v1_bytes).unwrap();

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    // Reject invalid manifest (empty name / escaping fs_root) on register.
    let hmr = WasmHmr::with_defaults(ctx.clone(), loader.clone());
    let dummy_comp = cordis_core::Component::with_config::<(), _>(|_ctx, _cfg| {
        Ok(cordis_core::EffectOutput::None)
    });
    let mut bad_manifest = WasmPluginManifest::new("bad");
    bad_manifest.fs_root = Some("../../etc".to_owned());
    assert!(matches!(
        hmr.register(&plugin_path, dummy_comp, bad_manifest, None),
        Err(HmrError::WasmHost(_))
    ));

    // Build a manifest with deny-by-default allowed_events (only "allowed_ev"), custom limits, and SHA-256 pin.
    let mut manifest = WasmPluginManifest::new("sandboxed");
    manifest.allowed_events.insert("allowed_ev".to_owned());
    manifest.limits = Some(WasmManifestLimits {
        max_memory_bytes: Some(8 * 1024 * 1024),
        max_payload_bytes: Some(1024 * 1024),
        ..WasmManifestLimits::default()
    });
    manifest.expected_sha256 = Some(sha256_hex(&v1_bytes));

    let v1_obs = WasmPluginObserver::new();
    let v1_compiled = loader
        .compile_file_with_manifest_async(&plugin_path, &manifest)
        .await
        .unwrap();
    let v1_comp = loader
        .into_component_with_manifest(v1_compiled, &manifest, Some(v1_obs.clone()))
        .unwrap();
    let fiber = ctx
        .components()
        .use_component_with(
            v1_comp.clone(),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    let canonical = hmr
        .register(&plugin_path, v1_comp, manifest.clone(), Some(v1_obs))
        .unwrap();
    assert_eq!(hmr.watched_plugin_count(), 1);
    assert_eq!(
        hmr.get_manifest(&canonical).unwrap().expected_sha256,
        Some(sha256_hex(&v1_bytes))
    );

    // Write v2 without updating SHA-256 pin -> reload MUST fail and keep v1 active.
    let v2_payload = encode_postcard(&PluginVersion {
        version: "v2-pinned".to_owned(),
        build: 2,
    })
    .unwrap();
    let v2_bytes = build_static_plugin_wasm(&v2_payload, &v2_payload);
    std::fs::write(&plugin_path, &v2_bytes).unwrap();

    let tamper_ev = hmr.reload_path(&canonical).await;
    assert!(
        matches!(
            &tamper_ev,
            ReloadEvent::Failed { error, .. } if error.phase == ReloadErrorPhase::Compile
        ),
        "expected SHA-256 mismatch Compile failure, got: {tamper_ev:?}"
    );
    assert_eq!(hmr.reloaded_count(), 0);

    // Atomically rotate SHA-256 pin via update_manifest -> reload succeeds and preserves allowed_events.
    let mut updated_manifest = manifest;
    updated_manifest.expected_sha256 = Some(sha256_hex(&v2_bytes));
    hmr.update_manifest(&canonical, updated_manifest).unwrap();

    let ok_ev = hmr.reload_path(&canonical).await;
    assert!(
        matches!(
            ok_ev,
            ReloadEvent::Reloaded {
                replaced_fibers: 1,
                ..
            }
        ),
        "expected Reloaded after rotating SHA-256 pin, got: {ok_ev:?}"
    );
    assert_eq!(hmr.reloaded_count(), 1);

    let v2_handle = hmr
        .latest_observer(&canonical)
        .unwrap()
        .latest_handle()
        .unwrap();
    let allowed: PluginVersion = v2_handle
        .call_event_typed("allowed_ev", &())
        .await
        .expect("allowed_ev must remain callable after reload");
    assert_eq!(allowed.version, "v2-pinned");

    let stored_manifest = hmr.get_manifest(&canonical).expect("manifest preserved");
    assert!(stored_manifest.allowed_events.contains("allowed_ev"));
    assert!(!stored_manifest.allowed_events.contains("forbidden_ev"));
    assert_eq!(
        stored_manifest
            .limits
            .as_ref()
            .and_then(|l| l.max_payload_bytes),
        Some(1024 * 1024)
    );

    fiber.dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strict_debounced_reload_skips_unchanged_without_sig_or_compile_and_enforces_forced_and_changed_reloads()
 {
    use std::path::PathBuf;
    use std::time::Duration;

    use cordis_core::integrity::{MlDsa65Keypair, blake3_hash};
    use cordis_fs::PathInput;
    use cordis_hmr::HmrConfig;
    use cordis_package_wasm::{WasmSignatureEnvelope, WasmTrustStore};
    use url::Url;

    use super::common::setup_local_fs;

    let temp = TempDir::new("strict-precheck-debounced");
    let wasm_path = temp.path().join("precheck_debounced.wasm");
    let sig_path = WasmSignatureEnvelope::sidecar_path_for(&wasm_path);

    let kp = MlDsa65Keypair::generate().unwrap();
    let mut store = WasmTrustStore::new();
    store.insert(kp.public_key().clone());

    let v1_payload = encode_postcard(&PluginVersion {
        version: "v1-precheck".to_owned(),
        build: 1,
    })
    .unwrap();
    let v1_bytes = build_static_plugin_wasm(&v1_payload, &v1_payload);
    let v1_digest = blake3_hash(&v1_bytes);
    let v1_env = WasmSignatureEnvelope::sign(
        kp.secret_key(),
        &v1_bytes,
        Some("precheck_debounced".to_owned()),
    )
    .unwrap();
    std::fs::write(&wasm_path, &v1_bytes).unwrap();
    std::fs::write(&sig_path, v1_env.to_postcard().unwrap()).unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_store(store);
    let compiled_v1 = loader.compile_file(&wasm_path).unwrap();
    assert_eq!(compiled_v1.digest(), v1_digest);

    let ctx = Context::new();
    let obs_v1 = WasmPluginObserver::new();
    let comp_v1 =
        loader.into_component_with_observer(compiled_v1, Inject::empty(), Some(obs_v1.clone()));
    let fiber = ctx
        .components()
        .use_component_with(
            comp_v1.clone(),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    let hmr = WasmHmr::new(
        ctx.clone(),
        loader.clone(),
        HmrConfig {
            debounce: Duration::from_millis(50),
            ..HmrConfig::default()
        },
    );
    let canonical = hmr
        .register_with_digest(
            &wasm_path,
            comp_v1,
            WasmPluginManifest::new("precheck_debounced"),
            Some(obs_v1),
            v1_digest,
        )
        .unwrap();

    let mut events = hmr.subscribe();
    let fs = setup_local_fs();
    let _watcher = hmr
        .watch_file(
            &fs,
            PathInput::from(Url::from_file_path(&canonical).unwrap()),
        )
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    // 1. Evict cache while keeping valid `.wasm.sig`, then rewrite identical v1 bytes to trigger
    //    debounced `flush_pending` (`skip_unchanged = true`). Must verify ML-DSA-65 trust and
    //    skip Cranelift JIT compilation (`cached_component_count() == 0`).
    loader.clear_component_cache();
    assert_eq!(loader.cached_component_count(), 0);
    std::fs::write(&wasm_path, &v1_bytes).unwrap();

    let skipped_ev = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .expect("timed out waiting for unchanged debounced reload event")
        .expect("event channel closed")
        .event;
    match skipped_ev {
        ReloadEvent::Skipped { path, reason } => {
            assert_eq!(PathBuf::from(path), canonical);
            assert_eq!(reason, "artifact digest unchanged");
        }
        other => panic!("expected ReloadEvent::Skipped for unchanged artifact, got: {other:?}"),
    }
    assert_eq!(loader.cached_component_count(), 0);
    assert_eq!(hmr.reloaded_count(), 0);

    // 1b. Deleting `.wasm.sig` with unchanged v1 bytes MUST fail closed on debounced reload
    //     rather than skipping trust verification.
    std::fs::remove_file(&sig_path).unwrap();
    std::fs::write(&wasm_path, &v1_bytes).unwrap();

    let missing_sig_ev = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .expect("timed out waiting for missing-sidecar debounced reload failure")
        .expect("event channel closed")
        .event;
    assert!(
        matches!(
            &missing_sig_ev,
            ReloadEvent::Failed { error, .. } if error.phase == ReloadErrorPhase::Compile
        ),
        "expected Compile failure when .wasm.sig is missing on unchanged bytes, got: {missing_sig_ev:?}"
    );
    assert_eq!(loader.cached_component_count(), 0);
    assert_eq!(hmr.reloaded_count(), 0);

    // 2. Forced reload (`reload_path`, `skip_unchanged = false`) must still verify and fail
    //    closed when `.wasm.sig` is missing, then succeed when restored.
    let forced_fail = hmr.reload_path(&canonical).await;
    assert!(matches!(
        forced_fail,
        ReloadEvent::Failed { error, .. } if error.phase == ReloadErrorPhase::Compile
    ));
    assert_eq!(loader.cached_component_count(), 0);

    std::fs::write(&sig_path, v1_env.to_postcard().unwrap()).unwrap();
    let forced_ok = hmr.reload_path(&canonical).await;
    assert!(matches!(
        forced_ok,
        ReloadEvent::Reloaded {
            replaced_fibers: 1,
            ..
        }
    ));
    assert_eq!(loader.cached_component_count(), 1);

    // Drain any buffered events from forced reloads and sidecar write before testing v2.
    tokio::time::sleep(Duration::from_millis(120)).await;
    while events.try_recv().is_ok() {}

    // 3. Overwrite with changed v2 bytes while leaving stale v1 `.wasm.sig` -> debounced reload
    //    must fail closed under WasmTrustPolicy::Strict and keep v1 active.
    let v2_payload = encode_postcard(&PluginVersion {
        version: "v2-precheck".to_owned(),
        build: 2,
    })
    .unwrap();
    let v2_bytes = build_static_plugin_wasm(&v2_payload, &v2_payload);
    std::fs::write(&wasm_path, &v2_bytes).unwrap();

    let bad_sig_ev = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .expect("timed out waiting for strict failure on changed artifact")
        .expect("event channel closed")
        .event;
    assert!(
        matches!(
            &bad_sig_ev,
            ReloadEvent::Failed { error, .. } if error.phase == ReloadErrorPhase::Compile
        ),
        "expected Compile failure on stale signature, got: {bad_sig_ev:?}"
    );
    let still_v1: PluginVersion = hmr
        .latest_observer(&canonical)
        .unwrap()
        .latest_handle()
        .unwrap()
        .decode_init_output()
        .unwrap();
    assert_eq!(still_v1.version, "v1-precheck");

    // 4. Write valid ML-DSA-65 signature for v2 -> debounced reload succeeds and activates v2.
    let v2_env = WasmSignatureEnvelope::sign(
        kp.secret_key(),
        &v2_bytes,
        Some("precheck_debounced".to_owned()),
    )
    .unwrap();
    std::fs::write(&sig_path, v2_env.to_postcard().unwrap()).unwrap();

    let ok_ev = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .expect("timed out waiting for valid v2 debounced reload")
        .expect("event channel closed")
        .event;
    assert!(
        matches!(
            ok_ev,
            ReloadEvent::Reloaded {
                replaced_fibers: 1,
                ..
            }
        ),
        "expected Reloaded for valid v2 signature, got: {ok_ev:?}"
    );
    let now_v2: PluginVersion = hmr
        .latest_observer(&canonical)
        .unwrap()
        .latest_handle()
        .unwrap()
        .decode_init_output()
        .unwrap();
    assert_eq!(now_v2.version, "v2-precheck");

    hmr.dispose();
    fiber.dispose().await.unwrap();
}
