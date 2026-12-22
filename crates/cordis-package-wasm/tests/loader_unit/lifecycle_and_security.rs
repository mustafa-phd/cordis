use super::cache_and_compile::{minimal_component_bytes, subscribing_rpc_component_bytes};
use cordis_core::{Context, Inject, blake3_hash};
use cordis_package_wasm::error::WasmHostError;
use cordis_package_wasm::limits::WasmResourceLimits;
use cordis_package_wasm::loader::*;
use cordis_package_wasm::manifest::WasmPluginManifest;
use cordis_package_wasm::signature::WasmTrustPolicy;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn subscribed_event_delivery_reports_errors_and_disposes_cleanly_while_in_flight() {
    use cordis_core::{FiberOptions, FiberSnapshot};
    use cordis_package_wasm::host::WasmRpcService;
    use std::sync::atomic::AtomicUsize;

    // Part A: Error observation under concurrent delivery.
    let ctx = Context::new();
    ctx.provide_named(
        "fail_svc",
        Arc::new(WasmRpcService::new("fail_svc", |_method, _payload| {
            Box::pin(async move { Err("simulated delivery failure".to_owned()) })
        })),
    )
    .unwrap();

    let err_notify = Arc::new(tokio::sync::Notify::new());
    let err_seen = Arc::new(AtomicUsize::new(0));
    let observer = {
        let err_notify = Arc::clone(&err_notify);
        let err_seen = Arc::clone(&err_seen);
        WasmPluginObserver::new().with_on_error(move |_err| {
            if err_seen.fetch_add(1, Ordering::AcqRel) + 1 == 4 {
                err_notify.notify_one();
            }
        })
    };

    let loader = WasmPluginLoader::new(WasmResourceLimits {
        max_concurrent_instances: 4,
        ..WasmResourceLimits::default()
    })
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_allowed_events(["err.ev"]);
    let bytes = subscribing_rpc_component_bytes("err.ev", "fail_svc");
    let compiled = loader.compile_bytes_async("err-sub", bytes).await.unwrap();
    let component = loader.into_component_with_observer(
        compiled,
        Inject::from_names(["fail_svc"]),
        Some(observer.clone()),
    );

    let fiber = ctx
        .components()
        .use_component_with(component, Arc::new(()), FiberOptions::default())
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    for i in 0u8..4 {
        ctx.events().emit_raw("err.ev", Arc::from(vec![i])).unwrap();
    }

    tokio::time::timeout(Duration::from_secs(5), err_notify.notified())
        .await
        .expect("all 4 delivery errors must be observed");
    assert_eq!(observer.error_count(), 4);
    fiber.dispose().await.unwrap();
    assert!(observer.drop_tracker().all_dropped());

    // Part B: Clean fiber disposal while 4 concurrent events are blocked in-flight.
    let ctx2 = Context::new();
    let in_flight = Arc::new(AtomicUsize::new(0));
    let all_entered = Arc::new(tokio::sync::Notify::new());
    {
        let in_flight = Arc::clone(&in_flight);
        let all_entered = Arc::clone(&all_entered);
        ctx2.provide_named(
            "hang_svc",
            Arc::new(WasmRpcService::new("hang_svc", move |_method, _payload| {
                let in_flight = Arc::clone(&in_flight);
                let all_entered = Arc::clone(&all_entered);
                Box::pin(async move {
                    if in_flight.fetch_add(1, Ordering::AcqRel) + 1 == 4 {
                        all_entered.notify_one();
                    }
                    std::future::pending::<Result<Vec<u8>, String>>().await
                })
            })),
        )
        .unwrap();
    }

    let bytes2 = subscribing_rpc_component_bytes("hang.ev", "hang_svc");
    let loader2 = WasmPluginLoader::new(WasmResourceLimits {
        max_concurrent_instances: 4,
        ..WasmResourceLimits::default()
    })
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_allowed_events(["hang.ev"]);
    let compiled2 = loader2
        .compile_bytes_async("hang-sub", bytes2)
        .await
        .unwrap();
    let observer2 = WasmPluginObserver::new();
    let component2 = loader2.into_component_with_observer(
        compiled2,
        Inject::from_names(["hang_svc"]),
        Some(observer2.clone()),
    );

    let fiber2 = ctx2
        .components()
        .use_component_with(component2, Arc::new(()), FiberOptions::default())
        .unwrap();
    assert_eq!(fiber2.settle().await, FiberSnapshot::Active);

    for i in 0u8..4 {
        ctx2.events()
            .emit_raw("hang.ev", Arc::from(vec![i]))
            .unwrap();
    }

    tokio::time::timeout(Duration::from_secs(5), all_entered.notified())
        .await
        .expect("all 4 events must be in-flight concurrently");

    tokio::time::timeout(Duration::from_secs(5), fiber2.dispose())
        .await
        .expect("disposal must not hang with in-flight deliveries")
        .unwrap();
    assert!(observer2.drop_tracker().all_dropped());
}

#[tokio::test]
async fn loader_module_root_enforces_canonical_containment_in_sync_and_async_compile() {
    let pid = std::process::id();
    let base = std::env::temp_dir().join(format!("cordis-wasm-module-root-{pid}"));
    let _ = std::fs::remove_dir_all(&base);
    let root_dir = base.join("workspace");
    let nested_dir = root_dir.join("plugins");
    let outside_dir = base.join("outside");
    std::fs::create_dir_all(&nested_dir).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();

    let wasm_bytes = minimal_component_bytes(11);
    let valid_path = nested_dir.join("valid.wasm");
    let outside_path = outside_dir.join("escape.wasm");
    std::fs::write(&valid_path, &wasm_bytes).unwrap();
    std::fs::write(&outside_path, &wasm_bytes).unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_module_root(&root_dir);
    assert_eq!(loader.module_root(), Some(root_dir.as_path()));

    let manifest = WasmPluginManifest::new("confined-plugin");

    // Valid paths (both absolute and relative to module_root) succeed in sync & async methods.
    loader
        .compile_file(&valid_path)
        .expect("sync compile_file inside module_root must succeed");
    loader
        .compile_file("plugins/valid.wasm")
        .expect("sync compile_file with relative path inside module_root must succeed");
    loader
        .compile_file_with_manifest(&valid_path, &manifest)
        .expect("sync compile_file_with_manifest inside module_root must succeed");
    loader
        .compile_file_async(&valid_path)
        .await
        .expect("async compile_file_async inside module_root must succeed");
    loader
        .compile_file_with_manifest_async("plugins/valid.wasm", &manifest)
        .await
        .expect("async compile_file_with_manifest_async inside module_root must succeed");

    // Escaping paths (../ traversal and absolute outside path) fail closed with CapabilityDenied.
    let mut escaping_paths = vec![
        std::path::PathBuf::from("../outside/escape.wasm"),
        outside_path.clone(),
    ];

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let escape_link = root_dir.join("escape-link.wasm");
        symlink(&outside_path, &escape_link).unwrap();
        escaping_paths.push(escape_link);

        let broken_link = root_dir.join("broken-link.wasm");
        symlink(outside_dir.join("missing.wasm"), &broken_link).unwrap();
        escaping_paths.push(broken_link);
    }

    for bad_path in &escaping_paths {
        assert!(
            matches!(
                loader.compile_file(bad_path),
                Err(WasmHostError::CapabilityDenied(_))
            ),
            "sync compile_file must reject {} with CapabilityDenied",
            bad_path.display()
        );
        assert!(
            matches!(
                loader.compile_file_with_manifest(bad_path, &manifest),
                Err(WasmHostError::CapabilityDenied(_))
            ),
            "sync compile_file_with_manifest must reject {} with CapabilityDenied",
            bad_path.display()
        );
        assert!(
            matches!(
                loader.compile_file_async(bad_path).await,
                Err(WasmHostError::CapabilityDenied(_))
            ),
            "async compile_file_async must reject {} with CapabilityDenied",
            bad_path.display()
        );
        assert!(
            matches!(
                loader
                    .compile_file_with_manifest_async(bad_path, &manifest)
                    .await,
                Err(WasmHostError::CapabilityDenied(_))
            ),
            "async compile_file_with_manifest_async must reject {} with CapabilityDenied",
            bad_path.display()
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let native_target = root_dir.join("fake.so");
        std::fs::write(&native_target, b"\0asm").unwrap();
        let disguised_link = root_dir.join("disguised.wasm");
        symlink(&native_target, &disguised_link).unwrap();
        assert!(
            matches!(
                loader
                    .compile_file_with_manifest_async(&disguised_link, &manifest)
                    .await,
                Err(WasmHostError::NativeAddonForbidden { .. })
            ),
            "symlink inside module_root pointing to .so must be rejected as NativeAddonForbidden"
        );
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn loader_module_root_confines_sidecar_sig_and_preserves_missing_signature() {
    use cordis_core::integrity::MlDsa65Keypair;
    use cordis_package_wasm::signature::WasmSignatureEnvelope;

    let pid = std::process::id();
    let base = std::env::temp_dir().join(format!("cordis-wasm-sidecar-root-{pid}"));
    let _ = std::fs::remove_dir_all(&base);
    let root_dir = base.join("workspace");
    let outside_dir = base.join("outside");
    std::fs::create_dir_all(&root_dir).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();

    let kp = MlDsa65Keypair::generate().unwrap();
    let wasm_bytes = minimal_component_bytes(19);
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trusted_key(kp.public_key().clone())
        .with_module_root(&root_dir);

    // 1. Missing .wasm.sig inside module_root must still return MissingSignature (sync & async).
    let missing_wasm = root_dir.join("missing.wasm");
    std::fs::write(&missing_wasm, &wasm_bytes).unwrap();
    let missing_manifest = WasmPluginManifest::new("missing");
    assert!(matches!(
        loader.compile_file(&missing_wasm),
        Err(WasmHostError::MissingSignature { .. })
    ));
    assert!(matches!(
        loader.compile_file_async(&missing_wasm).await,
        Err(WasmHostError::MissingSignature { .. })
    ));
    assert!(matches!(
        loader.compile_file_with_manifest(&missing_wasm, &missing_manifest),
        Err(WasmHostError::UnsignedPluginRejected { .. })
    ));
    assert!(matches!(
        loader
            .compile_file_with_manifest_async(&missing_wasm, &missing_manifest)
            .await,
        Err(WasmHostError::UnsignedPluginRejected { .. })
    ));

    // 2. Valid in-root .wasm.sig succeeds (sync & async).
    let valid_wasm = root_dir.join("valid.wasm");
    let valid_sig = WasmSignatureEnvelope::sidecar_path_for(&valid_wasm);
    std::fs::write(&valid_wasm, &wasm_bytes).unwrap();
    let valid_env =
        WasmSignatureEnvelope::sign(kp.secret_key(), &wasm_bytes, Some("valid".to_owned()))
            .unwrap();
    std::fs::write(&valid_sig, valid_env.to_postcard().unwrap()).unwrap();
    loader
        .compile_file(&valid_wasm)
        .expect("in-root signed wasm must succeed sync");
    loader
        .compile_file_async(&valid_wasm)
        .await
        .expect("in-root signed wasm must succeed async");

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        // 3. Symlinked .wasm.sig escaping module_root -> CapabilityDenied (sync & async).
        let escaped_wasm = root_dir.join("escaped.wasm");
        std::fs::write(&escaped_wasm, &wasm_bytes).unwrap();
        let outside_sig = outside_dir.join("escaped.wasm.sig");
        let escaped_env =
            WasmSignatureEnvelope::sign(kp.secret_key(), &wasm_bytes, Some("escaped".to_owned()))
                .unwrap();
        std::fs::write(&outside_sig, escaped_env.to_postcard().unwrap()).unwrap();
        symlink(
            &outside_sig,
            WasmSignatureEnvelope::sidecar_path_for(&escaped_wasm),
        )
        .unwrap();

        let escaped_manifest = WasmPluginManifest::new("escaped");
        assert!(matches!(
            loader.compile_file(&escaped_wasm),
            Err(WasmHostError::CapabilityDenied(_))
        ));
        assert!(matches!(
            loader.compile_file_async(&escaped_wasm).await,
            Err(WasmHostError::CapabilityDenied(_))
        ));
        assert!(matches!(
            loader.compile_file_with_manifest(&escaped_wasm, &escaped_manifest),
            Err(WasmHostError::UnsignedPluginRejected { .. })
        ));
        assert!(matches!(
            loader
                .compile_file_with_manifest_async(&escaped_wasm, &escaped_manifest)
                .await,
            Err(WasmHostError::UnsignedPluginRejected { .. })
        ));

        // 4. Symlinked .wasm.sig inside module_root pointing to non-.wasm.sig target -> CapabilityDenied.
        let bad_suffix_wasm = root_dir.join("bad-suffix.wasm");
        std::fs::write(&bad_suffix_wasm, &wasm_bytes).unwrap();
        let raw_target = root_dir.join("disguised.txt");
        let bad_suffix_env = WasmSignatureEnvelope::sign(
            kp.secret_key(),
            &wasm_bytes,
            Some("bad-suffix".to_owned()),
        )
        .unwrap();
        std::fs::write(&raw_target, bad_suffix_env.to_postcard().unwrap()).unwrap();
        symlink(
            &raw_target,
            WasmSignatureEnvelope::sidecar_path_for(&bad_suffix_wasm),
        )
        .unwrap();
        assert!(matches!(
            loader.compile_file(&bad_suffix_wasm),
            Err(WasmHostError::CapabilityDenied(_))
        ));
        assert!(matches!(
            loader.compile_file_async(&bad_suffix_wasm).await,
            Err(WasmHostError::CapabilityDenied(_))
        ));

        // 5. Symlinked .wasm.sig pointing to module_root itself -> CapabilityDenied.
        let root_link_wasm = root_dir.join("root-link.wasm");
        std::fs::write(&root_link_wasm, &wasm_bytes).unwrap();
        symlink(
            &root_dir,
            WasmSignatureEnvelope::sidecar_path_for(&root_link_wasm),
        )
        .unwrap();
        assert!(matches!(
            loader.compile_file(&root_link_wasm),
            Err(WasmHostError::CapabilityDenied(_))
        ));
        assert!(matches!(
            loader.compile_file_async(&root_link_wasm).await,
            Err(WasmHostError::CapabilityDenied(_))
        ));

        // 6. Broken symlink .wasm.sig -> CapabilityDenied.
        let broken_link_wasm = root_dir.join("broken-link.wasm");
        std::fs::write(&broken_link_wasm, &wasm_bytes).unwrap();
        symlink(
            outside_dir.join("nonexistent.wasm.sig"),
            WasmSignatureEnvelope::sidecar_path_for(&broken_link_wasm),
        )
        .unwrap();
        assert!(matches!(
            loader.compile_file(&broken_link_wasm),
            Err(WasmHostError::CapabilityDenied(_))
        ));
        assert!(matches!(
            loader.compile_file_async(&broken_link_wasm).await,
            Err(WasmHostError::CapabilityDenied(_))
        ));
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn single_pass_manifest_verification_propagates_signer_key_id_and_rejects_tamper_and_untrusted()
 {
    use cordis_core::integrity::MlDsa65Keypair;
    use cordis_package_wasm::signature::sign_manifest_ml_dsa_65_signature;

    let kp = MlDsa65Keypair::generate().unwrap();
    let expected_key_id = kp.public_key().key_id();
    let wasm_bytes = minimal_component_bytes(42);
    let expected_digest = blake3_hash(&wasm_bytes);

    let base_manifest = WasmPluginManifest::new("single-pass-manifest-plugin")
        .with_inject(["logger"])
        .with_allowed_events(["ping"]);
    let sig = sign_manifest_ml_dsa_65_signature(kp.secret_key(), &wasm_bytes, &base_manifest)
        .expect("sign manifest");
    let signed_manifest = base_manifest.with_signature(sig);

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trusted_key(kp.public_key().clone());

    // 1. Sync bytes path propagates digest and signer_key_id without duplicate decode.
    let compiled_sync = loader
        .compile_bytes_with_manifest(&signed_manifest, &wasm_bytes)
        .unwrap();
    assert_eq!(compiled_sync.digest(), expected_digest);
    assert_eq!(compiled_sync.signer_key_id(), Some(expected_key_id));

    // 2. Async bytes path propagates digest and signer_key_id.
    let compiled_async = loader
        .compile_bytes_with_manifest_async(&signed_manifest, wasm_bytes.clone())
        .await
        .unwrap();
    assert_eq!(compiled_async.digest(), expected_digest);
    assert_eq!(compiled_async.signer_key_id(), Some(expected_key_id));

    // 3. Sync & async file paths propagate digest and signer_key_id.
    let dir = std::env::temp_dir().join(format!(
        "cordis-single-pass-manifest-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let wasm_path = dir.join("plugin.wasm");
    std::fs::write(&wasm_path, &wasm_bytes).unwrap();

    let file_loader = loader.clone().with_module_root(&dir);
    let compiled_file_sync = file_loader
        .compile_file_with_manifest(&wasm_path, &signed_manifest)
        .unwrap();
    assert_eq!(compiled_file_sync.digest(), expected_digest);
    assert_eq!(compiled_file_sync.signer_key_id(), Some(expected_key_id));

    let compiled_file_async = file_loader
        .compile_file_with_manifest_if_changed_async(&wasm_path, &signed_manifest, None)
        .await
        .unwrap()
        .expect("must compile when skip_if_digest is None");
    assert_eq!(compiled_file_async.digest(), expected_digest);
    assert_eq!(compiled_file_async.signer_key_id(), Some(expected_key_id));

    // 4. Tampered bytes fail with IntegrityMismatch and record wasm.rejected on ledger.
    let mut tampered_bytes = wasm_bytes.clone();
    tampered_bytes.push(0x00);
    let ledger_before = loader.ledger_len();
    assert!(matches!(
        loader.compile_bytes_with_manifest(&signed_manifest, &tampered_bytes),
        Err(WasmHostError::IntegrityMismatch { .. })
    ));
    assert_eq!(loader.ledger_len(), ledger_before + 1);
    assert!(matches!(
        loader
            .compile_bytes_with_manifest_async(&signed_manifest, tampered_bytes)
            .await,
        Err(WasmHostError::IntegrityMismatch { .. })
    ));
    assert_eq!(loader.ledger_len(), ledger_before + 2);

    // 5. Untrusted key fails with IntegrityMismatch and records wasm.rejected.
    let untrusted_loader = WasmPluginLoader::with_defaults().unwrap();
    assert!(matches!(
        untrusted_loader.compile_bytes_with_manifest(&signed_manifest, &wasm_bytes),
        Err(WasmHostError::IntegrityMismatch { .. })
    ));
    assert_eq!(untrusted_loader.ledger_len(), 1);
    assert!(untrusted_loader.verify_ledger().is_ok());

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn lazy_module_root_cache_shares_across_clones_does_not_cache_missing_root_and_blocks_escapes()
 {
    let base = std::env::temp_dir().join(format!(
        "cordis-lazy-module-root-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let missing_root = base.join("delayed-root");
    let other_root = base.join("other-root");
    let outside_dir = base.join("outside");
    std::fs::create_dir_all(&other_root).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();

    let wasm_bytes = minimal_component_bytes(77);
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_module_root(&missing_root);
    let cloned_loader = loader.clone();

    // 1. Before any load, cache is empty and clones share the same Arc<OnceLock<PathBuf>>.
    assert!(loader.canonical_module_root().get().is_none());
    assert!(Arc::ptr_eq(
        loader.canonical_module_root(),
        cloned_loader.canonical_module_root()
    ));

    // 2. Missing root fails with CapabilityDenied and MUST NOT cache the error.
    let plugin_path = missing_root.join("ok.wasm");
    assert!(matches!(
        loader.compile_file(&plugin_path),
        Err(WasmHostError::CapabilityDenied(_))
    ));
    assert!(loader.canonical_module_root().get().is_none());
    assert!(matches!(
        cloned_loader.compile_file_async(&plugin_path).await,
        Err(WasmHostError::CapabilityDenied(_))
    ));
    assert!(cloned_loader.canonical_module_root().get().is_none());

    // 3. Creating the root directory later allows retry to succeed and populates the shared cache.
    std::fs::create_dir_all(&missing_root).unwrap();
    std::fs::write(&plugin_path, &wasm_bytes).unwrap();
    let expected_canonical = std::fs::canonicalize(&missing_root).unwrap();

    loader.compile_file(&plugin_path).unwrap();
    assert_eq!(
        loader.canonical_module_root().get(),
        Some(&expected_canonical)
    );
    assert_eq!(
        cloned_loader.canonical_module_root().get(),
        Some(&expected_canonical)
    );

    // Async load reuses the cached canonical root cleanly.
    cloned_loader
        .compile_file_async(&plugin_path)
        .await
        .unwrap();

    // 4. Calling with_module_root resets the cache on the new loader without mutating the original.
    let rebound_loader = loader.clone().with_module_root(&other_root);
    assert!(rebound_loader.canonical_module_root().get().is_none());
    assert!(!Arc::ptr_eq(
        loader.canonical_module_root(),
        rebound_loader.canonical_module_root()
    ));
    assert_eq!(
        loader.canonical_module_root().get(),
        Some(&expected_canonical)
    );

    let other_plugin = other_root.join("other.wasm");
    std::fs::write(&other_plugin, &wasm_bytes).unwrap();
    rebound_loader
        .compile_file_async(&other_plugin)
        .await
        .unwrap();
    assert_eq!(
        rebound_loader.canonical_module_root().get(),
        Some(&std::fs::canonicalize(&other_root).unwrap())
    );

    // 5. Symlink escape outside module_root is STILL rejected even after canonical_module_root is cached.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside_wasm = outside_dir.join("escape.wasm");
        std::fs::write(&outside_wasm, &wasm_bytes).unwrap();
        let escape_link = missing_root.join("escape.wasm");
        symlink(&outside_wasm, &escape_link).unwrap();

        assert!(matches!(
            loader.compile_file(&escape_link),
            Err(WasmHostError::CapabilityDenied(_))
        ));
        assert!(matches!(
            cloned_loader.compile_file_async(&escape_link).await,
            Err(WasmHostError::CapabilityDenied(_))
        ));
    }

    let _ = std::fs::remove_dir_all(&base);
}
