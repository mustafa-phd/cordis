use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use cordis_core::{Context, FiberOptions, FiberSnapshot, FiberState, Inject};
use cordis_fs::PathInput;
use cordis_hmr::{HmrConfig, ReloadErrorPhase, ReloadEvent, WasmHmr, encode_postcard};
use cordis_package_wasm::{
    WasmPluginConfig, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver, WasmTrustPolicy,
};
use url::Url;

use super::common::{
    PluginVersion, TempDir, build_static_plugin_wasm, build_trapping_init_plugin_wasm,
    setup_local_fs,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_hot_reloads_wasm_v1_to_v2_and_drops_v1_store() {
    let temp = TempDir::new("auto-reload");
    let plugin_path = temp.path().join("greeter.wasm");

    let v1_payload = encode_postcard(&PluginVersion {
        version: "v1".to_owned(),
        build: 1,
    })
    .unwrap();
    let v1_wasm = build_static_plugin_wasm(&v1_payload, &v1_payload);
    std::fs::write(&plugin_path, &v1_wasm).unwrap();

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    let v1_observer = WasmPluginObserver::new();
    let v1_compiled = loader.compile_file(&plugin_path).unwrap();
    let v1_comp = loader.into_component_with_observer(
        v1_compiled,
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

    let hmr = WasmHmr::new(
        ctx.clone(),
        loader,
        HmrConfig {
            debounce: Duration::from_millis(60),
            ..HmrConfig::default()
        },
    );
    let mut events = hmr.subscribe();
    let canonical_path = hmr
        .register(
            &plugin_path,
            v1_comp,
            WasmPluginManifest::new("greeter"),
            Some(v1_observer.clone()),
        )
        .unwrap();

    let fs = setup_local_fs();
    let dir_url = Url::from_directory_path(temp.path()).unwrap();
    let _watcher = hmr.watch_dir(&fs, PathInput::from(dir_url)).unwrap();
    // Allow notify watcher to initialize before writing v2.
    tokio::time::sleep(Duration::from_millis(80)).await;

    let v2_payload = encode_postcard(&PluginVersion {
        version: "v2".to_owned(),
        build: 2,
    })
    .unwrap();
    let v2_wasm = build_static_plugin_wasm(&v2_payload, &v2_payload);
    std::fs::write(&plugin_path, &v2_wasm).unwrap();

    let envelope = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .expect("timed out waiting for automatic ReloadEvent")
        .expect("event channel closed");

    match envelope.event {
        ReloadEvent::Reloaded {
            path,
            plugin_name,
            replaced_fibers,
        } => {
            assert_eq!(PathBuf::from(path), canonical_path);
            assert_eq!(plugin_name, "greeter");
            assert_eq!(replaced_fibers, 1);
        }
        other => panic!("expected ReloadEvent::Reloaded, got: {other:?}"),
    }

    // Confirm v1's Wasmtime store dropped completely.
    assert!(
        v1_observer.drop_tracker().all_dropped(),
        "expected v1 store to be completely dropped after automatic swap"
    );

    // Confirm v2 is active and returns v2's postcard output.
    let v2_observer = hmr.latest_observer(&plugin_path).expect("v2 observer");
    let v2_handle = v2_observer.latest_handle().expect("v2 handle");
    assert_eq!(
        v2_handle.decode_init_output::<PluginVersion>().unwrap(),
        PluginVersion {
            version: "v2".to_owned(),
            build: 2,
        }
    );

    hmr.dispose();
    fiber.dispose().await.unwrap();
    assert!(v2_observer.drop_tracker().all_dropped());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corrupted_wasm_keeps_v1_active_and_recovers_on_valid_v2() {
    let temp = TempDir::new("fault-tolerance");
    let plugin_path = temp.path().join("resilient.wasm");

    let v1_payload = encode_postcard(&PluginVersion {
        version: "v1-stable".to_owned(),
        build: 10,
    })
    .unwrap();
    let v1_wasm = build_static_plugin_wasm(&v1_payload, &v1_payload);
    std::fs::write(&plugin_path, &v1_wasm).unwrap();

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let v1_observer = WasmPluginObserver::new();
    let v1_comp = loader.into_component_with_observer(
        loader.compile_file(&plugin_path).unwrap(),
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

    let hmr = WasmHmr::new(
        ctx.clone(),
        loader,
        HmrConfig {
            debounce: Duration::from_millis(60),
            ..HmrConfig::default()
        },
    );
    let mut events = hmr.subscribe();
    let mut manifest = WasmPluginManifest::new("resilient");
    manifest.allowed_events.insert("ping".to_owned());
    hmr.register(&plugin_path, v1_comp, manifest, Some(v1_observer.clone()))
        .unwrap();

    let fs = setup_local_fs();
    let dir_url = Url::from_directory_path(temp.path()).unwrap();
    let _watcher = hmr.watch_dir(&fs, PathInput::from(dir_url)).unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Write corrupted bytes (invalid \0asm magic header).
    std::fs::write(&plugin_path, b"NOT_A_VALID_WASM_BINARY").unwrap();

    let failed_event = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .expect("timed out waiting for ReloadEvent::Failed")
        .expect("event channel closed")
        .event;
    assert!(
        matches!(
            &failed_event,
            ReloadEvent::Failed { error, .. } if error.phase == ReloadErrorPhase::Compile
        ),
        "expected ReloadEvent::Failed (Compile) on corrupted bytes, got: {failed_event:?}"
    );

    // v1 must still be alive and serving valid responses.
    assert_eq!(fiber.state(), FiberState::Active);
    assert_eq!(v1_observer.drop_tracker().active_count(), 1);
    let v1_handle = v1_observer.latest_handle().unwrap();
    let v1_resp: PluginVersion = v1_handle
        .call_event_typed("ping", &())
        .await
        .expect("v1 must remain responsive after failed reload");
    assert_eq!(v1_resp.version, "v1-stable");

    // Now write a valid v2 and confirm automatic recovery.
    let v2_payload = encode_postcard(&PluginVersion {
        version: "v2-recovered".to_owned(),
        build: 20,
    })
    .unwrap();
    let v2_wasm = build_static_plugin_wasm(&v2_payload, &v2_payload);
    std::fs::write(&plugin_path, &v2_wasm).unwrap();

    let recovered_event = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .expect("timed out waiting for recovery ReloadEvent::Reloaded")
        .expect("event channel closed")
        .event;
    assert!(
        matches!(
            recovered_event,
            ReloadEvent::Reloaded {
                replaced_fibers: 1,
                ..
            }
        ),
        "expected ReloadEvent::Reloaded on valid v2, got: {recovered_event:?}"
    );

    assert!(v1_observer.drop_tracker().all_dropped());
    let v2_observer = hmr.latest_observer(&plugin_path).unwrap();
    let v2_resp: PluginVersion = v2_observer
        .latest_handle()
        .unwrap()
        .call_event_typed("ping", &())
        .await
        .unwrap();
    assert_eq!(v2_resp.version, "v2-recovered");

    hmr.dispose();
    fiber.dispose().await.unwrap();
    assert!(v2_observer.drop_tracker().all_dropped());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trapping_wasm_init_rolls_back_to_prior_component_and_emits_failed() {
    let temp = TempDir::new("rollback-trap");
    let plugin_path = temp.path().join("trappy.wasm");

    let v1_payload = encode_postcard(&PluginVersion {
        version: "v1-good".to_owned(),
        build: 1,
    })
    .unwrap();
    std::fs::write(
        &plugin_path,
        build_static_plugin_wasm(&v1_payload, &v1_payload),
    )
    .unwrap();

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let v1_observer = WasmPluginObserver::new();
    let v1_comp = loader.into_component_with_observer(
        loader.compile_file(&plugin_path).unwrap(),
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

    let hmr = WasmHmr::with_defaults(ctx, loader);
    let mut events = hmr.subscribe();
    let canonical = hmr
        .register(
            &plugin_path,
            v1_comp.clone(),
            WasmPluginManifest::new("trappy"),
            Some(v1_observer.clone()),
        )
        .unwrap();

    // Overwrite with a valid WASM binary whose `init` traps at runtime.
    std::fs::write(&plugin_path, build_trapping_init_plugin_wasm()).unwrap();

    let outcome = hmr.reload_path(&plugin_path).await;
    match &outcome {
        ReloadEvent::Failed { path, error } => {
            assert_eq!(PathBuf::from(path), canonical);
            assert_eq!(error.phase, ReloadErrorPhase::SettleRollback);
            assert_eq!(error.plugin_name, "trappy");
            assert!(
                !error.message.is_empty(),
                "expected non-empty error reason on rollback"
            );
            assert!(
                !error.fiber_ids.is_empty(),
                "expected failed fiber IDs on rollback"
            );
        }
        other => panic!("expected ReloadEvent::Failed on trapping init, got: {other:?}"),
    }

    let broadcast_ev = tokio::time::timeout(Duration::from_secs(2), events.recv())
        .await
        .expect("timed out waiting for broadcast ReloadEvent::Failed")
        .expect("event channel closed")
        .event;
    assert_eq!(broadcast_ev, outcome);

    // Counters: reloaded_count must stay 0, failed_count must increment to 1.
    let status = hmr.status();
    assert_eq!(status.reloaded_count, 0);
    assert_eq!(status.failed_count, 1);
    assert!(status.last_error.is_some());
    assert_eq!(
        status.last_error.as_ref().unwrap().phase,
        ReloadErrorPhase::SettleRollback
    );

    // Prior component must be restored, active, and serving v1 responses.
    assert_eq!(fiber.state(), FiberState::Active);
    assert_eq!(
        hmr.get_component(&plugin_path).map(|c| c.id()),
        Some(v1_comp.id()),
        "prior component slot must be preserved on rollback"
    );
    let restored_resp: PluginVersion = v1_observer
        .latest_handle()
        .expect("restored v1 handle")
        .call_event_typed("ping", &())
        .await
        .expect("restored v1 must remain responsive after rollback");
    assert_eq!(restored_resp.version, "v1-good");

    fiber.dispose().await.unwrap();
    assert!(v1_observer.drop_tracker().all_dropped());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reverting_broken_wasm_to_live_digest_emits_skipped_and_clears_active_error() {
    let temp = TempDir::new("revert-clears-error");
    let plugin_path = temp.path().join("revertable.wasm");

    let v1_payload = encode_postcard(&PluginVersion {
        version: "v1-good".to_owned(),
        build: 1,
    })
    .unwrap();
    let v1_wasm = build_static_plugin_wasm(&v1_payload, &v1_payload);
    std::fs::write(&plugin_path, &v1_wasm).unwrap();

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let v1_observer = WasmPluginObserver::new();
    let v1_comp = loader.into_component_with_observer(
        loader.compile_file(&plugin_path).unwrap(),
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

    let hmr = WasmHmr::new(
        ctx.clone(),
        loader,
        HmrConfig {
            debounce: Duration::from_millis(60),
            ..HmrConfig::default()
        },
    );
    let mut manifest = WasmPluginManifest::new("revertable");
    manifest.allowed_events.insert("ping".to_owned());
    let canonical_path = hmr
        .register_with_digest(
            &plugin_path,
            v1_comp,
            manifest,
            Some(v1_observer.clone()),
            cordis_core::integrity::blake3_hash(&v1_wasm),
        )
        .unwrap();

    // 1. Write corrupt bytes and reload with skip_unchanged=true (matching file-watcher path).
    std::fs::write(&plugin_path, b"CORRUPT_WASM_BYTES").unwrap();
    let failed_events = hmr
        .reload_batch_with_skip(vec![plugin_path.clone()], true)
        .await;
    assert_eq!(failed_events.len(), 1);
    assert!(
        matches!(
            &failed_events[0],
            ReloadEvent::Failed { path, error }
                if std::path::Path::new(path) == canonical_path
                    && error.phase == ReloadErrorPhase::Compile
        ),
        "expected Compile failure on corrupt write, got: {:?}",
        failed_events[0]
    );
    assert!(
        hmr.status().last_error.is_some(),
        "expected active error to be recorded after failed reload"
    );

    // 2. Unrelated skip (e.g., unregistered path) must not clear the active error.
    let unrelated = temp.path().join("other.wasm");
    std::fs::write(&unrelated, b"ignored").unwrap();
    let unrelated_events = hmr.reload_batch_with_skip(vec![unrelated], true).await;
    assert!(matches!(
        &unrelated_events[0],
        ReloadEvent::Skipped { reason, .. } if reason == "plugin path is not registered"
    ));
    assert!(
        hmr.status().last_error.is_some(),
        "unrelated skip must leave active error intact"
    );

    // 3. Revert back to the exact valid v1 bytes -> Skipped("artifact digest unchanged") clears error.
    std::fs::write(&plugin_path, &v1_wasm).unwrap();
    let revert_events = hmr
        .reload_batch_with_skip(vec![plugin_path.clone()], true)
        .await;
    assert_eq!(revert_events.len(), 1);
    assert!(
        matches!(
            &revert_events[0],
            ReloadEvent::Skipped { path, reason }
                if std::path::Path::new(path) == canonical_path
                    && reason == "artifact digest unchanged"
        ),
        "expected Skipped(artifact digest unchanged) on revert, got: {:?}",
        revert_events[0]
    );
    assert_eq!(
        hmr.status().last_error,
        None,
        "reverting to live artifact digest must clear last_error"
    );

    // Live v1 fiber must still be active and responsive.
    assert_eq!(fiber.state(), FiberState::Active);
    let v1_resp: PluginVersion = v1_observer
        .latest_handle()
        .unwrap()
        .call_event_typed("ping", &())
        .await
        .expect("v1 must remain responsive after revert");
    assert_eq!(v1_resp.version, "v1-good");

    hmr.dispose();
    fiber.dispose().await.unwrap();
    assert!(v1_observer.drop_tracker().all_dropped());
}
