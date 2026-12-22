use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use cordis_core::integrity::{MlDsa65Keypair, blake3_hash};
use cordis_core::{Context, FiberOptions, FiberSnapshot, Inject};
use cordis_fs::{Fs, FsProvider, PathInput, WatchFilter};
use cordis_hmr::{HmrConfig, ReloadErrorPhase, ReloadEvent, WasmHmr, encode_postcard};
use cordis_package_wasm::{
    WasmPluginConfig, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver,
    WasmSignatureEnvelope, WasmTrustPolicy, WasmTrustStore,
};
use url::Url;

use super::common::{PluginVersion, TempDir, build_static_plugin_wasm, setup_local_fs};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_dir_sets_debounce_ms_to_none() {
    let temp = TempDir::new("watch-dir-opts");
    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let hmr = WasmHmr::with_defaults(ctx, loader);
    let fs = setup_local_fs();
    let dir_url = Url::from_directory_path(temp.path()).unwrap();

    let watcher = hmr.watch_dir(&fs, PathInput::from(dir_url)).unwrap();
    assert_eq!(
        watcher.options().debounce_ms,
        None,
        "watch_dir must leave provider debounce_ms as None to avoid double-debouncing"
    );

    hmr.dispose();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_wasm_hmr_without_dispose_releases_watcher_and_stops_loop() {
    let temp = TempDir::new("drop-lifecycle");
    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let hmr = WasmHmr::with_defaults(ctx, loader);
    let mut events = hmr.subscribe();

    let fs = setup_local_fs();
    let dir_url = Url::from_directory_path(temp.path()).unwrap();
    let watcher = hmr.watch_dir(&fs, PathInput::from(dir_url)).unwrap();
    assert!(!watcher.is_closed());

    // Drop the last external WasmHmr handle WITHOUT calling dispose().
    drop(hmr);

    assert!(
        watcher.is_closed(),
        "dropping WasmHmr must automatically dispose its watcher"
    );
    // The broadcast sender lives in WasmHmrInner; receiving Closed proves there is no Arc cycle.
    let recv_res = tokio::time::timeout(Duration::from_secs(2), events.recv())
        .await
        .expect("event channel should close promptly when WasmHmrInner drops");
    assert!(
        matches!(
            recv_res,
            Err(tokio::sync::broadcast::error::RecvError::Closed)
        ),
        "expected closed event channel proving WasmHmrInner dropped, got: {recv_res:?}"
    );
}

struct MockNonFileWatchFs;

impl FsProvider for MockNonFileWatchFs {
    fn capabilities(&self) -> cordis_fs::Capabilities {
        cordis_fs::Capabilities::default()
    }

    fn supported_ops(&self) -> cordis_fs::SupportedOps {
        cordis_fs::SupportedOps {
            watch: true,
            ..cordis_fs::SupportedOps::default()
        }
    }

    fn watch(
        &self,
        watcher: Arc<cordis_fs::Watcher>,
    ) -> cordis_fs::FsResult<cordis_fs::WatchDisposer> {
        watcher.emit_ready();
        Ok(Box::new(|| {}))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn non_file_watch_event_emits_reload_skipped() {
    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let hmr = WasmHmr::with_defaults(ctx, loader);
    let mut events = hmr.subscribe();

    let fs = Fs::new();
    let guard = fs.mount("mem:", Arc::new(MockNonFileWatchFs) as Arc<dyn FsProvider>);
    std::mem::forget(guard);

    let watcher = hmr
        .watch_file(&fs, PathInput::from("mem:///plugins/demo.wasm"))
        .unwrap();
    watcher.emit_change(Url::parse("mem:///plugins/demo.wasm").unwrap());

    let ev = tokio::time::timeout(Duration::from_secs(2), events.recv())
        .await
        .expect("timed out waiting for ReloadEvent::Skipped")
        .expect("event channel closed")
        .event;
    match ev {
        ReloadEvent::Skipped { path, reason } => {
            assert_eq!(path, "mem:///plugins/demo.wasm");
            assert!(
                reason.contains("non-file://"),
                "expected non-file:// reason, got: {reason}"
            );
        }
        other => panic!("expected ReloadEvent::Skipped for non-file:// URL, got: {other:?}"),
    }
    assert_eq!(hmr.status().skipped_count, 1);

    hmr.dispose();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unregister_disposes_per_file_watcher_in_o1_time() {
    let temp = TempDir::new("unregister-dispose");
    let path_a = temp.path().join("alpha.wasm");
    let path_b = temp.path().join("beta.wasm");

    let v1_payload = encode_postcard(&PluginVersion {
        version: "v1".to_owned(),
        build: 1,
    })
    .unwrap();
    let v1_wasm = build_static_plugin_wasm(&v1_payload, &v1_payload);
    std::fs::write(&path_a, &v1_wasm).unwrap();
    std::fs::write(&path_b, &v1_wasm).unwrap();

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    let obs_a = WasmPluginObserver::new();
    let comp_a = loader.into_component_with_observer(
        loader.compile_file(&path_a).unwrap(),
        Inject::empty(),
        Some(obs_a.clone()),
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

    let obs_b = WasmPluginObserver::new();
    let comp_b = loader.into_component_with_observer(
        loader.compile_file(&path_b).unwrap(),
        Inject::empty(),
        Some(obs_b.clone()),
    );
    let fiber_b = ctx
        .components()
        .use_component_with(
            comp_b.clone(),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber_b.settle().await, FiberSnapshot::Active);

    let hmr = WasmHmr::new(
        ctx.clone(),
        loader,
        HmrConfig {
            debounce: Duration::from_millis(60),
            ..HmrConfig::default()
        },
    );
    let mut events = hmr.subscribe();
    let canonical_a = hmr
        .register(
            &path_a,
            comp_a,
            WasmPluginManifest::new("alpha"),
            Some(obs_a),
        )
        .unwrap();
    let canonical_b = hmr
        .register(
            &path_b,
            comp_b,
            WasmPluginManifest::new("beta"),
            Some(obs_b),
        )
        .unwrap();

    let fs = setup_local_fs();
    let watcher_a = hmr
        .watch_file(
            &fs,
            PathInput::from(Url::from_file_path(&canonical_a).unwrap()),
        )
        .unwrap();
    let watcher_b = hmr
        .watch_file(
            &fs,
            PathInput::from(Url::from_file_path(&canonical_b).unwrap()),
        )
        .unwrap();
    assert_eq!(hmr.watched_file_count(), 2);
    assert!(
        Arc::ptr_eq(&watcher_a, &watcher_b),
        "files in the same parent directory must share one directory Watcher"
    );
    assert!(!watcher_a.is_closed());
    assert!(!watcher_b.is_closed());

    // Unregistering path_a removes it from the shared directory watcher in O(1) time
    // while keeping the shared watcher open for path_b.
    assert!(hmr.unregister(&canonical_a));
    assert_eq!(hmr.watched_file_count(), 1);
    assert!(
        !watcher_b.is_closed(),
        "unregister must keep shared directory watcher open while other files remain watched"
    );

    tokio::time::sleep(Duration::from_millis(80)).await;

    // Writing to the unregistered file must NOT trigger a reload.
    let v2_payload = encode_postcard(&PluginVersion {
        version: "v2".to_owned(),
        build: 2,
    })
    .unwrap();
    let v2_wasm = build_static_plugin_wasm(&v2_payload, &v2_payload);
    std::fs::write(&path_a, &v2_wasm).unwrap();
    let unexpected = tokio::time::timeout(Duration::from_millis(200), events.recv()).await;
    assert!(
        unexpected.is_err(),
        "expected no reload event for unregistered plugin, got: {unexpected:?}"
    );

    // Writing to the still-registered file must still reload normally.
    std::fs::write(&path_b, &v2_wasm).unwrap();
    let ev = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .expect("timed out waiting for path_b reload")
        .expect("event channel closed")
        .event;
    match ev {
        ReloadEvent::Reloaded { path, .. } => assert_eq!(PathBuf::from(path), canonical_b),
        other => panic!("expected ReloadEvent::Reloaded for beta, got: {other:?}"),
    }

    // Unregistering the last file in the directory disposes the shared watcher immediately.
    assert!(hmr.unregister(&canonical_b));
    assert_eq!(hmr.watched_file_count(), 0);
    assert!(
        watcher_b.is_closed(),
        "unregistering the last file in a directory must dispose the shared Watcher"
    );

    hmr.dispose();
    fiber_a.dispose().await.unwrap();
    fiber_b.dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shared_dir_watcher_reloads_only_edited_plugin_or_sidecar() {
    let temp = TempDir::new("shared-dir-sidecar");
    let path_a = temp.path().join("one.wasm");
    let path_b = temp.path().join("two.wasm");
    let path_c = temp.path().join("three.wasm");

    let v1_payload = encode_postcard(&PluginVersion {
        version: "v1".to_owned(),
        build: 1,
    })
    .unwrap();
    let v1_wasm = build_static_plugin_wasm(&v1_payload, &v1_payload);
    std::fs::write(&path_a, &v1_wasm).unwrap();
    std::fs::write(&path_b, &v1_wasm).unwrap();
    std::fs::write(&path_c, &v1_wasm).unwrap();

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    let mut fibers = Vec::new();
    let hmr = WasmHmr::new(
        ctx.clone(),
        loader.clone(),
        HmrConfig {
            debounce: Duration::from_millis(50),
            ..HmrConfig::default()
        },
    );

    let mut canonicals = Vec::new();
    for (name, path) in [("one", &path_a), ("two", &path_b), ("three", &path_c)] {
        let obs = WasmPluginObserver::new();
        let comp = loader
            .into_component_with_manifest(
                loader.compile_file(path).unwrap(),
                &WasmPluginManifest::new(name),
                Some(obs.clone()),
            )
            .unwrap();
        let fiber = ctx
            .components()
            .use_component_with(
                comp.clone(),
                Arc::new(WasmPluginConfig::empty()),
                FiberOptions::default(),
            )
            .unwrap();
        assert_eq!(fiber.settle().await, FiberSnapshot::Active);
        fibers.push(fiber);
        let canonical = hmr
            .register(path, comp, WasmPluginManifest::new(name), Some(obs))
            .unwrap();
        canonicals.push(canonical);
    }

    let mut events = hmr.subscribe();
    let fs = setup_local_fs();
    let w0 = hmr
        .watch_file(
            &fs,
            PathInput::from(Url::from_file_path(&canonicals[0]).unwrap()),
        )
        .unwrap();
    let w1 = hmr
        .watch_file(
            &fs,
            PathInput::from(Url::from_file_path(&canonicals[1]).unwrap()),
        )
        .unwrap();
    let w2 = hmr
        .watch_file(
            &fs,
            PathInput::from(Url::from_file_path(&canonicals[2]).unwrap()),
        )
        .unwrap();
    assert!(Arc::ptr_eq(&w0, &w1));
    assert!(Arc::ptr_eq(&w0, &w2));
    assert_eq!(hmr.watched_file_count(), 3);

    tokio::time::sleep(Duration::from_millis(80)).await;

    // Editing only `two.wasm` must reload only `two.wasm`.
    let v2_payload = encode_postcard(&PluginVersion {
        version: "v2-two".to_owned(),
        build: 2,
    })
    .unwrap();
    let v2_wasm = build_static_plugin_wasm(&v2_payload, &v2_payload);
    std::fs::write(&path_b, &v2_wasm).unwrap();

    let ev = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .expect("timed out waiting for two.wasm reload")
        .expect("channel closed")
        .event;
    match ev {
        ReloadEvent::Reloaded {
            path, plugin_name, ..
        } => {
            assert_eq!(PathBuf::from(path), canonicals[1]);
            assert_eq!(plugin_name, "two");
        }
        other => panic!("expected ReloadEvent::Reloaded for two.wasm, got: {other:?}"),
    }
    let extra = tokio::time::timeout(Duration::from_millis(150), events.recv()).await;
    assert!(
        extra.is_err(),
        "editing one file must not trigger reloads for sibling plugins, got: {extra:?}"
    );

    // Editing `three.wasm.sig` sidecar must route to and reload only `three.wasm`.
    let sig_c = cordis_package_wasm::WasmSignatureEnvelope::sidecar_path_for(&canonicals[2]);
    std::fs::write(&sig_c, b"sidecar-touch").unwrap();
    let sidecar_ev = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .expect("timed out waiting for sidecar reload")
        .expect("channel closed")
        .event;
    match sidecar_ev {
        ReloadEvent::Reloaded {
            path,
            plugin_name,
            replaced_fibers,
        } => {
            assert_eq!(PathBuf::from(path), canonicals[2]);
            assert_eq!(plugin_name, "three");
            assert_eq!(replaced_fibers, 1);
        }
        other => panic!("expected ReloadEvent::Reloaded for three.wasm sidecar, got: {other:?}"),
    }
    let extra_sidecar = tokio::time::timeout(Duration::from_millis(150), events.recv()).await;
    assert!(
        extra_sidecar.is_err(),
        "editing one sidecar must not trigger reloads for sibling plugins, got: {extra_sidecar:?}"
    );

    hmr.dispose();
    for fiber in fibers {
        fiber.dispose().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_file_detects_atomic_rename_on_local_file() {
    let temp = TempDir::new("atomic-rename");
    let plugin_path = temp.path().join("renamed.wasm");
    let staging_path = temp.path().join("renamed.wasm.tmp");

    let v1_payload = encode_postcard(&PluginVersion {
        version: "v1".to_owned(),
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
    let obs = WasmPluginObserver::new();
    let comp = loader
        .into_component_with_manifest(
            loader.compile_file(&plugin_path).unwrap(),
            &WasmPluginManifest::new("renamed"),
            Some(obs.clone()),
        )
        .unwrap();
    let fiber = ctx
        .components()
        .use_component_with(
            comp.clone(),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    let hmr = WasmHmr::new(
        ctx.clone(),
        loader,
        HmrConfig {
            debounce: Duration::from_millis(50),
            ..HmrConfig::default()
        },
    );
    let mut events = hmr.subscribe();
    let canonical = hmr
        .register(
            &plugin_path,
            comp,
            WasmPluginManifest::new("renamed"),
            Some(obs),
        )
        .unwrap();

    let fs = setup_local_fs();
    let _watcher = hmr
        .watch_file(
            &fs,
            PathInput::from(Url::from_file_path(&canonical).unwrap()),
        )
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    let v2_payload = encode_postcard(&PluginVersion {
        version: "v2-atomic".to_owned(),
        build: 2,
    })
    .unwrap();
    std::fs::write(
        &staging_path,
        build_static_plugin_wasm(&v2_payload, &v2_payload),
    )
    .unwrap();
    std::fs::rename(&staging_path, &plugin_path).unwrap();

    let ev = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .expect("timed out waiting for atomic rename reload")
        .expect("channel closed")
        .event;
    assert!(matches!(
        ev,
        ReloadEvent::Reloaded {
            replaced_fibers: 1,
            ..
        }
    ));

    let v2_meta: PluginVersion = hmr
        .latest_observer(&canonical)
        .unwrap()
        .latest_handle()
        .unwrap()
        .decode_init_output()
        .unwrap();
    assert_eq!(v2_meta.version, "v2-atomic");

    hmr.dispose();
    fiber.dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_dir_expands_wasm_watch_patterns_with_sidecars_and_deduplicates() {
    let temp = TempDir::new("watch-dir-expand-patterns");
    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let fs = setup_local_fs();
    let dir_url = Url::from_directory_path(temp.path()).unwrap();

    // Default config must not duplicate `**/*.wasm.sig`.
    let default_hmr = WasmHmr::with_defaults(ctx.clone(), loader.clone());
    let default_watcher = default_hmr
        .watch_dir(&fs, PathInput::from(dir_url.clone()))
        .unwrap();
    match &default_watcher.options().filter {
        Some(WatchFilter::Patterns(patterns)) => {
            assert_eq!(
                patterns,
                &vec![
                    "**/*.wasm".to_owned(),
                    "**/*.wasm.sig".to_owned(),
                    "**/*.css".to_owned(),
                ]
            );
        }
        other => panic!("expected WatchFilter::Patterns, got: {other:?}"),
    }
    default_hmr.dispose();

    // Custom `.wasm` / `.WASM` patterns must automatically expand with `.sig` and deduplicate.
    let custom_hmr = WasmHmr::new(
        ctx,
        loader,
        HmrConfig {
            watch_patterns: vec![
                "plugins/*.wasm".to_owned(),
                "extra/*.WASM".to_owned(),
                "plugins/*.wasm".to_owned(),
                "plugins/*.wasm.sig".to_owned(),
            ],
            ..HmrConfig::default()
        },
    );
    let custom_watcher = custom_hmr.watch_dir(&fs, PathInput::from(dir_url)).unwrap();
    match &custom_watcher.options().filter {
        Some(WatchFilter::Patterns(patterns)) => {
            assert_eq!(
                patterns,
                &vec![
                    "plugins/*.wasm".to_owned(),
                    "plugins/*.wasm.sig".to_owned(),
                    "extra/*.WASM".to_owned(),
                    "extra/*.WASM.sig".to_owned(),
                ]
            );
        }
        other => panic!("expected WatchFilter::Patterns, got: {other:?}"),
    }
    custom_hmr.dispose();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_dir_reloads_on_late_wasm_sig_write_and_signature_rotation() {
    let temp = TempDir::new("watch-dir-late-sig-rotation");
    let wasm_path = temp.path().join("signed_dir.wasm");
    let sig_path = WasmSignatureEnvelope::sidecar_path_for(&wasm_path);

    let kp1 = MlDsa65Keypair::generate().unwrap();
    let kp2 = MlDsa65Keypair::generate().unwrap();
    let mut store = WasmTrustStore::new();
    store.insert(kp1.public_key().clone());
    store.insert(kp2.public_key().clone());

    let v1_payload = encode_postcard(&PluginVersion {
        version: "v1-dir-signed".to_owned(),
        build: 1,
    })
    .unwrap();
    let v1_bytes = build_static_plugin_wasm(&v1_payload, &v1_payload);
    let v1_digest = blake3_hash(&v1_bytes);
    let v1_env =
        WasmSignatureEnvelope::sign(kp1.secret_key(), &v1_bytes, Some("signed_dir".to_owned()))
            .unwrap();
    std::fs::write(&wasm_path, &v1_bytes).unwrap();
    std::fs::write(&sig_path, v1_env.to_postcard().unwrap()).unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_store(store);
    let compiled_v1 = loader.compile_file(&wasm_path).unwrap();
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
        loader,
        HmrConfig {
            debounce: Duration::from_millis(50),
            ..HmrConfig::default()
        },
    );
    let canonical = hmr
        .register_with_digest(
            &wasm_path,
            comp_v1,
            WasmPluginManifest::new("signed_dir"),
            Some(obs_v1),
            v1_digest,
        )
        .unwrap();

    let mut events = hmr.subscribe();
    let fs = setup_local_fs();
    let dir_url = Url::from_directory_path(temp.path()).unwrap();
    let _watcher = hmr.watch_dir(&fs, PathInput::from(dir_url)).unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    // 1. Write v2 `.wasm` first with stale v1 `.wasm.sig` -> must fail closed and keep v1 active.
    let v2_payload = encode_postcard(&PluginVersion {
        version: "v2-dir-signed".to_owned(),
        build: 2,
    })
    .unwrap();
    let v2_bytes = build_static_plugin_wasm(&v2_payload, &v2_payload);
    std::fs::write(&wasm_path, &v2_bytes).unwrap();

    let stale_sig_ev = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .expect("timed out waiting for stale signature failure")
        .expect("channel closed")
        .event;
    assert!(
        matches!(
            &stale_sig_ev,
            ReloadEvent::Failed { error, .. } if error.phase == ReloadErrorPhase::Compile
        ),
        "expected Compile failure on stale signature, got: {stale_sig_ev:?}"
    );
    let still_v1: PluginVersion = hmr
        .latest_observer(&canonical)
        .unwrap()
        .latest_handle()
        .unwrap()
        .decode_init_output()
        .unwrap();
    assert_eq!(still_v1.version, "v1-dir-signed");

    // 2. Late `.wasm.sig` write for v2 -> watch_dir must observe `.wasm.sig` and reload v2.
    let v2_env =
        WasmSignatureEnvelope::sign(kp1.secret_key(), &v2_bytes, Some("signed_dir".to_owned()))
            .unwrap();
    std::fs::write(&sig_path, v2_env.to_postcard().unwrap()).unwrap();

    let late_sig_ev = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .expect("timed out waiting for late .wasm.sig reload")
        .expect("channel closed")
        .event;
    match late_sig_ev {
        ReloadEvent::Reloaded {
            path,
            plugin_name,
            replaced_fibers,
        } => {
            assert_eq!(PathBuf::from(path), canonical);
            assert_eq!(plugin_name, "signed_dir");
            assert_eq!(replaced_fibers, 1);
        }
        other => panic!("expected ReloadEvent::Reloaded on late .wasm.sig write, got: {other:?}"),
    }
    let now_v2: PluginVersion = hmr
        .latest_observer(&canonical)
        .unwrap()
        .latest_handle()
        .unwrap()
        .decode_init_output()
        .unwrap();
    assert_eq!(now_v2.version, "v2-dir-signed");

    // 3. Signature rotation: corrupting `.wasm.sig` alone must be observed and fail closed.
    std::fs::write(&sig_path, b"corrupted-signature-envelope").unwrap();
    let corrupt_ev = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .expect("timed out waiting for corrupted .wasm.sig failure")
        .expect("channel closed")
        .event;
    assert!(
        matches!(
            &corrupt_ev,
            ReloadEvent::Failed { error, .. } if error.phase == ReloadErrorPhase::Compile
        ),
        "expected Compile failure on corrupted signature rotation, got: {corrupt_ev:?}"
    );

    // 4. Rotate `.wasm.sig` to trusted key `kp2` for the same v2 bytes -> must verify `kp2`
    //    and skip recompilation since artifact digest is unchanged.
    let v2_rotated_env =
        WasmSignatureEnvelope::sign(kp2.secret_key(), &v2_bytes, Some("signed_dir".to_owned()))
            .unwrap();
    std::fs::write(&sig_path, v2_rotated_env.to_postcard().unwrap()).unwrap();
    let rotated_ev = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .expect("timed out waiting for rotated .wasm.sig verification")
        .expect("channel closed")
        .event;
    match rotated_ev {
        ReloadEvent::Skipped { path, reason } => {
            assert_eq!(PathBuf::from(path), canonical);
            assert_eq!(reason, "artifact digest unchanged");
        }
        other => {
            panic!(
                "expected ReloadEvent::Skipped after valid kp2 signature rotation, got: {other:?}"
            )
        }
    }

    hmr.dispose();
    fiber.dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_dir_coalesces_paired_wasm_and_sig_writes_and_ignores_non_wasm_sig() {
    let temp = TempDir::new("watch-dir-coalesce-and-ignore");
    let wasm_path = temp.path().join("paired.wasm");
    let sig_path = WasmSignatureEnvelope::sidecar_path_for(&wasm_path);

    let kp = MlDsa65Keypair::generate().unwrap();
    let mut store = WasmTrustStore::new();
    store.insert(kp.public_key().clone());

    let v1_payload = encode_postcard(&PluginVersion {
        version: "v1-paired".to_owned(),
        build: 1,
    })
    .unwrap();
    let v1_bytes = build_static_plugin_wasm(&v1_payload, &v1_payload);
    let v1_digest = blake3_hash(&v1_bytes);
    let v1_env =
        WasmSignatureEnvelope::sign(kp.secret_key(), &v1_bytes, Some("paired".to_owned())).unwrap();
    std::fs::write(&wasm_path, &v1_bytes).unwrap();
    std::fs::write(&sig_path, v1_env.to_postcard().unwrap()).unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_store(store);
    let compiled_v1 = loader.compile_file(&wasm_path).unwrap();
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
        loader,
        HmrConfig {
            debounce: Duration::from_millis(80),
            ..HmrConfig::default()
        },
    );
    let canonical = hmr
        .register_with_digest(
            &wasm_path,
            comp_v1,
            WasmPluginManifest::new("paired"),
            Some(obs_v1),
            v1_digest,
        )
        .unwrap();

    let mut events = hmr.subscribe();
    let fs = setup_local_fs();
    let dir_url = Url::from_directory_path(temp.path()).unwrap();
    let _watcher = hmr.watch_dir(&fs, PathInput::from(dir_url)).unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    // 1. Non-WASM `.sig` file (`notes.txt.sig`) must be ignored completely under default patterns.
    std::fs::write(temp.path().join("notes.txt.sig"), b"not-a-wasm-sig").unwrap();
    let non_wasm_ev = tokio::time::timeout(Duration::from_millis(200), events.recv()).await;
    assert!(
        non_wasm_ev.is_err(),
        "expected notes.txt.sig to be ignored, got: {non_wasm_ev:?}"
    );

    // 2. Orphan `.wasm.sig` without a sibling `.wasm` on disk must skip cleanly without panicking.
    std::fs::write(temp.path().join("orphan.wasm.sig"), b"orphan-sidecar").unwrap();
    let orphan_ev = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .expect("timed out waiting for orphan .wasm.sig event")
        .expect("channel closed")
        .event;
    match orphan_ev {
        ReloadEvent::Skipped { path, reason } => {
            assert!(
                path.ends_with("orphan.wasm"),
                "expected orphan sidecar to normalize to orphan.wasm, got: {path}"
            );
            assert_eq!(reason, "plugin path is not registered");
        }
        other => panic!("expected ReloadEvent::Skipped for orphan .wasm.sig, got: {other:?}"),
    }

    // 3. Paired `.wasm` + `.wasm.sig` writes inside the debounce window must coalesce into a
    //    single Reloaded event.
    let v2_payload = encode_postcard(&PluginVersion {
        version: "v2-paired".to_owned(),
        build: 2,
    })
    .unwrap();
    let v2_bytes = build_static_plugin_wasm(&v2_payload, &v2_payload);
    let v2_env =
        WasmSignatureEnvelope::sign(kp.secret_key(), &v2_bytes, Some("paired".to_owned())).unwrap();
    std::fs::write(&wasm_path, &v2_bytes).unwrap();
    std::fs::write(&sig_path, v2_env.to_postcard().unwrap()).unwrap();

    let paired_ev = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .expect("timed out waiting for coalesced paired reload")
        .expect("channel closed")
        .event;
    match paired_ev {
        ReloadEvent::Reloaded {
            path,
            plugin_name,
            replaced_fibers,
        } => {
            assert_eq!(PathBuf::from(path), canonical);
            assert_eq!(plugin_name, "paired");
            assert_eq!(replaced_fibers, 1);
        }
        other => panic!("expected single ReloadEvent::Reloaded for paired write, got: {other:?}"),
    }
    let duplicate_ev = tokio::time::timeout(Duration::from_millis(200), events.recv()).await;
    assert!(
        duplicate_ev.is_err(),
        "paired .wasm and .wasm.sig writes must coalesce into one reload, got extra: {duplicate_ev:?}"
    );
    assert_eq!(hmr.reloaded_count(), 1);
    assert_eq!(hmr.status().failed_count, 0);

    let now_v2: PluginVersion = hmr
        .latest_observer(&canonical)
        .unwrap()
        .latest_handle()
        .unwrap()
        .decode_init_output()
        .unwrap();
    assert_eq!(now_v2.version, "v2-paired");

    hmr.dispose();
    fiber.dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_dir_normalizes_mixed_case_wasm_sig_and_leaves_non_wasm_sig_untouched() {
    let temp = TempDir::new("watch-dir-mixed-case-sig");
    let mixed_wasm = temp.path().join("MIXED.WASM");
    let mixed_sig = temp.path().join("MIXED.WASM.SIG");
    let notes_sig = temp.path().join("notes.txt.sig");

    let v1_payload = encode_postcard(&PluginVersion {
        version: "v1-mixed".to_owned(),
        build: 1,
    })
    .unwrap();
    let v1_bytes = build_static_plugin_wasm(&v1_payload, &v1_payload);
    std::fs::write(&mixed_wasm, &v1_bytes).unwrap();

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let obs = WasmPluginObserver::new();
    let comp = loader
        .into_component_with_manifest(
            loader.compile_file(&mixed_wasm).unwrap(),
            &WasmPluginManifest::new("mixed"),
            Some(obs.clone()),
        )
        .unwrap();
    let fiber = ctx
        .components()
        .use_component_with(
            comp.clone(),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    // Broad pattern lets both `notes.txt.sig` and `MIXED.WASM.SIG` reach `build_watch_binding`.
    let hmr = WasmHmr::new(
        ctx.clone(),
        loader,
        HmrConfig {
            debounce: Duration::from_millis(50),
            watch_patterns: vec!["**/*".to_owned()],
            ..HmrConfig::default()
        },
    );
    let canonical = hmr
        .register(
            &mixed_wasm,
            comp,
            WasmPluginManifest::new("mixed"),
            Some(obs),
        )
        .unwrap();

    let mut events = hmr.subscribe();
    let fs = setup_local_fs();
    let dir_url = Url::from_directory_path(temp.path()).unwrap();
    let _watcher = hmr.watch_dir(&fs, PathInput::from(dir_url)).unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    // 1. `notes.txt.sig` must NOT have `.sig` stripped and must be skipped as non-.wasm.
    std::fs::write(&notes_sig, b"notes-sig").unwrap();
    let notes_ev = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .expect("timed out waiting for notes.txt.sig skip event")
        .expect("channel closed")
        .event;
    match notes_ev {
        ReloadEvent::Skipped { path, reason } => {
            assert!(
                path.ends_with("notes.txt.sig"),
                "expected notes.txt.sig to remain untouched, got: {path}"
            );
            assert_eq!(reason, "non-.wasm file ignored");
        }
        other => panic!("expected ReloadEvent::Skipped for notes.txt.sig, got: {other:?}"),
    }

    // 2. Mixed-case `MIXED.WASM.SIG` must normalize to `MIXED.WASM` and trigger a reload.
    std::fs::write(&mixed_sig, b"mixed-case-sig").unwrap();
    let mixed_ev = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .expect("timed out waiting for MIXED.WASM.SIG reload event")
        .expect("channel closed")
        .event;
    match mixed_ev {
        ReloadEvent::Reloaded {
            path,
            plugin_name,
            replaced_fibers,
        } => {
            assert_eq!(PathBuf::from(path), canonical);
            assert_eq!(plugin_name, "mixed");
            assert_eq!(replaced_fibers, 1);
        }
        other => panic!("expected ReloadEvent::Reloaded for MIXED.WASM.SIG, got: {other:?}"),
    }

    hmr.dispose();
    fiber.dispose().await.unwrap();
}
