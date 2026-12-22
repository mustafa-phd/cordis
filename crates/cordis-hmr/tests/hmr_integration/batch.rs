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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn batch_reload_paths_preserves_order_and_isolates_failures_with_rollback() {
    let temp = TempDir::new("batch-reload");
    let names = ["alpha", "beta", "gamma"];
    let paths: Vec<PathBuf> = names
        .iter()
        .map(|n| temp.path().join(format!("{n}.wasm")))
        .collect();

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let hmr = WasmHmr::with_defaults(ctx.clone(), loader.clone());

    let mut fibers = Vec::new();
    let mut observers = Vec::new();
    let mut canonicals = Vec::new();

    for (idx, path) in paths.iter().enumerate() {
        let v1_payload = encode_postcard(&PluginVersion {
            version: format!("v1-{}", names[idx]),
            build: 1,
        })
        .unwrap();
        std::fs::write(path, build_static_plugin_wasm(&v1_payload, &v1_payload)).unwrap();

        let obs = WasmPluginObserver::new();
        let comp = loader.into_component_with_observer(
            loader.compile_file(path).unwrap(),
            Inject::empty(),
            Some(obs.clone()),
        );
        let fiber = ctx
            .components()
            .use_component_with(
                comp.clone(),
                Arc::new(WasmPluginConfig::empty()),
                FiberOptions::default(),
            )
            .unwrap();
        assert_eq!(fiber.settle().await, FiberSnapshot::Active);
        let canonical = hmr
            .register(
                path,
                comp,
                WasmPluginManifest::new(names[idx]),
                Some(obs.clone()),
            )
            .unwrap();
        fibers.push(fiber);
        observers.push(obs);
        canonicals.push(canonical);
    }

    // Update alpha and gamma to valid v2, but overwrite beta with a trapping init binary.
    for (idx, path) in paths.iter().enumerate() {
        if idx == 1 {
            std::fs::write(path, build_trapping_init_plugin_wasm()).unwrap();
        } else {
            let v2_payload = encode_postcard(&PluginVersion {
                version: format!("v2-{}", names[idx]),
                build: 2,
            })
            .unwrap();
            std::fs::write(path, build_static_plugin_wasm(&v2_payload, &v2_payload)).unwrap();
        }
    }

    let mut events_rx = hmr.subscribe();
    let path_strings: Vec<String> = paths
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    let results = hmr.reload_paths(&path_strings).await;
    assert_eq!(results.len(), 3);

    // Verify deterministic input order [alpha, beta, gamma].
    match &results[0] {
        ReloadEvent::Reloaded {
            path,
            plugin_name,
            replaced_fibers,
        } => {
            assert_eq!(PathBuf::from(path), canonicals[0]);
            assert_eq!(plugin_name, "alpha");
            assert_eq!(*replaced_fibers, 1);
        }
        other => panic!("expected Reloaded for alpha, got: {other:?}"),
    }
    match &results[1] {
        ReloadEvent::Failed { path, error } => {
            assert_eq!(PathBuf::from(path), canonicals[1]);
            assert_eq!(error.phase, ReloadErrorPhase::SettleRollback);
            assert!(!error.message.is_empty());
        }
        other => panic!("expected Failed for beta, got: {other:?}"),
    }
    match &results[2] {
        ReloadEvent::Reloaded {
            path,
            plugin_name,
            replaced_fibers,
        } => {
            assert_eq!(PathBuf::from(path), canonicals[2]);
            assert_eq!(plugin_name, "gamma");
            assert_eq!(*replaced_fibers, 1);
        }
        other => panic!("expected Reloaded for gamma, got: {other:?}"),
    }

    // Broadcast events must arrive in the exact same deterministic order.
    for expected in &results {
        let ev = tokio::time::timeout(Duration::from_secs(2), events_rx.recv())
            .await
            .expect("timed out waiting for batch broadcast event")
            .expect("event channel closed")
            .event;
        assert_eq!(&ev, expected);
    }

    // Counters reflect 2 successes and 1 rolled-back failure.
    let status = hmr.status();
    assert_eq!(status.reloaded_count, 2);
    assert_eq!(status.failed_count, 1);

    // Alpha and gamma serve v2; beta rolled back to v1 and remains Active.
    let alpha_meta: PluginVersion = hmr
        .latest_observer(&canonicals[0])
        .unwrap()
        .latest_handle()
        .unwrap()
        .decode_init_output()
        .unwrap();
    assert_eq!(alpha_meta.version, "v2-alpha");

    assert_eq!(fibers[1].state(), FiberState::Active);
    let beta_meta: PluginVersion = observers[1]
        .latest_handle()
        .unwrap()
        .call_event_typed("ping", &())
        .await
        .unwrap();
    assert_eq!(beta_meta.version, "v1-beta");

    let gamma_meta: PluginVersion = hmr
        .latest_observer(&canonicals[2])
        .unwrap()
        .latest_handle()
        .unwrap()
        .decode_init_output()
        .unwrap();
    assert_eq!(gamma_meta.version, "v2-gamma");

    hmr.dispose();
    for fiber in fibers {
        fiber.dispose().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn debounced_flush_pending_reloads_multiple_plugins_in_batch() {
    let temp = TempDir::new("batch-flush");
    let names = ["one", "two", "three"];
    let paths: Vec<PathBuf> = names
        .iter()
        .map(|n| temp.path().join(format!("{n}.wasm")))
        .collect();

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let hmr = WasmHmr::new(
        ctx.clone(),
        loader.clone(),
        HmrConfig {
            debounce: Duration::from_millis(80),
            ..HmrConfig::default()
        },
    );

    let mut fibers = Vec::new();
    let mut v1_observers = Vec::new();
    let mut canonicals = Vec::new();

    for (idx, path) in paths.iter().enumerate() {
        let v1_payload = encode_postcard(&PluginVersion {
            version: format!("v1-{}", names[idx]),
            build: 1,
        })
        .unwrap();
        std::fs::write(path, build_static_plugin_wasm(&v1_payload, &v1_payload)).unwrap();

        let obs = WasmPluginObserver::new();
        let comp = loader.into_component_with_observer(
            loader.compile_file(path).unwrap(),
            Inject::empty(),
            Some(obs.clone()),
        );
        let fiber = ctx
            .components()
            .use_component_with(
                comp.clone(),
                Arc::new(WasmPluginConfig::empty()),
                FiberOptions::default(),
            )
            .unwrap();
        assert_eq!(fiber.settle().await, FiberSnapshot::Active);
        let canonical = hmr
            .register(
                path,
                comp,
                WasmPluginManifest::new(names[idx]),
                Some(obs.clone()),
            )
            .unwrap();
        fibers.push(fiber);
        v1_observers.push(obs);
        canonicals.push(canonical);
    }

    let mut events = hmr.subscribe();
    let fs = setup_local_fs();
    let dir_url = Url::from_directory_path(temp.path()).unwrap();
    let _watcher = hmr.watch_dir(&fs, PathInput::from(dir_url)).unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Write v2 to all 3 plugins back-to-back within a single debounce window.
    for (idx, path) in paths.iter().enumerate() {
        let v2_payload = encode_postcard(&PluginVersion {
            version: format!("v2-{}", names[idx]),
            build: 2,
        })
        .unwrap();
        std::fs::write(path, build_static_plugin_wasm(&v2_payload, &v2_payload)).unwrap();
    }

    let mut reloaded_paths = std::collections::HashSet::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while reloaded_paths.len() < 3 {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let ev = tokio::time::timeout(remaining, events.recv())
            .await
            .expect("timed out waiting for debounced batch reload")
            .expect("event channel closed")
            .event;
        if let ReloadEvent::Reloaded { path, .. } = ev {
            reloaded_paths.insert(PathBuf::from(path));
        }
    }

    for (idx, canonical) in canonicals.iter().enumerate() {
        assert!(reloaded_paths.contains(canonical));
        assert!(v1_observers[idx].drop_tracker().all_dropped());
        let meta: PluginVersion = hmr
            .latest_observer(canonical)
            .unwrap()
            .latest_handle()
            .unwrap()
            .decode_init_output()
            .unwrap();
        assert_eq!(meta.version, format!("v2-{}", names[idx]));
    }

    hmr.dispose();
    for fiber in fibers {
        fiber.dispose().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn atomic_batch_reload_coalesces_duplicate_paths_and_reloads_atomically() {
    let temp = TempDir::new("batch-dedup");
    let path_a = temp.path().join("batch_a.wasm");
    let path_b = temp.path().join("batch_b.wasm");

    let payload_a = encode_postcard(&PluginVersion {
        version: "a-v1".to_owned(),
        build: 1,
    })
    .unwrap();
    let payload_b = encode_postcard(&PluginVersion {
        version: "b-v1".to_owned(),
        build: 1,
    })
    .unwrap();
    std::fs::write(&path_a, build_static_plugin_wasm(&payload_a, &payload_a)).unwrap();
    std::fs::write(&path_b, build_static_plugin_wasm(&payload_b, &payload_b)).unwrap();

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    let obs_a = WasmPluginObserver::new();
    let comp_a = loader
        .into_component_with_manifest(
            loader.compile_file(&path_a).unwrap(),
            &WasmPluginManifest::new("batch_a"),
            Some(obs_a.clone()),
        )
        .unwrap();
    let obs_b = WasmPluginObserver::new();
    let comp_b = loader
        .into_component_with_manifest(
            loader.compile_file(&path_b).unwrap(),
            &WasmPluginManifest::new("batch_b"),
            Some(obs_b.clone()),
        )
        .unwrap();

    let fiber_a = ctx
        .components()
        .use_component_with(
            comp_a.clone(),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    let fiber_b = ctx
        .components()
        .use_component_with(
            comp_b.clone(),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber_a.settle().await, FiberSnapshot::Active);
    assert_eq!(fiber_b.settle().await, FiberSnapshot::Active);

    let hmr = WasmHmr::with_defaults(ctx.clone(), loader.clone());
    let canon_a = hmr
        .register(
            &path_a,
            comp_a.clone(),
            WasmPluginManifest::new("batch_a"),
            Some(obs_a.clone()),
        )
        .unwrap();
    let canon_b = hmr
        .register(
            &path_b,
            comp_b.clone(),
            WasmPluginManifest::new("batch_b"),
            Some(obs_b.clone()),
        )
        .unwrap();

    let dup_results = hmr
        .reload_paths(&[
            canon_a.to_string_lossy().into_owned(),
            canon_a.to_string_lossy().into_owned(),
            canon_b.to_string_lossy().into_owned(),
        ])
        .await;
    assert_eq!(dup_results.len(), 3);
    assert!(matches!(dup_results[0], ReloadEvent::Skipped { .. }));
    assert!(matches!(dup_results[1], ReloadEvent::Reloaded { .. }));
    assert!(matches!(dup_results[2], ReloadEvent::Reloaded { .. }));
    assert_eq!(hmr.reloaded_count(), 2);

    fiber_a.dispose().await.unwrap();
    fiber_b.dispose().await.unwrap();
}
