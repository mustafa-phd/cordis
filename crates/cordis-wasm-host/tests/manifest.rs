#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

mod common;

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use cordis_core::{Context, FiberOptions, FiberState};
use cordis_fs::local::LocalFs;
use cordis_fs::memory::{MemoryFs, MemoryTree};
use cordis_fs::{Fs, FsProvider};
use cordis_wasm_host::{
    WasmFsScope, WasmHostError, WasmManifestLimits, WasmManifestSignature, WasmPluginConfig,
    WasmPluginLoader, WasmPluginManifest, WasmPluginObserver, WasmResourceLimits, WasmRpcService,
    WasmSignatureVerifier, WasmTrustPolicy, decode_postcard, encode_postcard, sha256_hex,
};
use serde::{Deserialize, Serialize};
use url::Url;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("cordis-wasm-manifest-{prefix}-{pid}-{id}"));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn make_sig_verifier(
    expected_algo: &'static str,
    calls: Arc<AtomicUsize>,
    accept: bool,
) -> WasmSignatureVerifier {
    Arc::new(
        move |_wasm_bytes: &[u8],
              _manifest: &WasmPluginManifest,
              signature: &WasmManifestSignature| {
            calls.fetch_add(1, Ordering::SeqCst);
            if !accept {
                return Err("signature rejected by test verifier".to_owned());
            }
            if signature.algorithm != expected_algo {
                return Err(format!("unexpected algorithm {}", signature.algorithm));
            }
            Ok(())
        },
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RevTag {
    rev: u32,
}

#[test]
fn manifest_limits_tighten_and_clamp_to_host_ceiling_and_reject_zero() {
    let ceiling = WasmResourceLimits {
        max_memory_bytes: 16 * 1024 * 1024,
        max_table_elements: 2_000,
        max_payload_bytes: 4096,
        max_subscriptions: 16,
        max_active_timers: 8,
        min_timer_interval_ms: 50,
        initial_fuel: Some(100_000),
        dispose_fuel: Some(10_000),
        epoch_deadline: Some(5),
        ..WasmResourceLimits::default()
    };

    // Tightening below host ceiling succeeds.
    let tighter = WasmManifestLimits {
        max_memory_bytes: Some(4 * 1024 * 1024),
        max_table_elements: Some(500),
        max_payload_bytes: Some(256),
        max_subscriptions: Some(2),
        max_active_timers: Some(1),
        min_timer_interval_ms: Some(200),
        initial_fuel: Some(10_000),
        dispose_fuel: Some(1_000),
        epoch_deadline: Some(2),
        ..WasmManifestLimits::default()
    };
    let resolved = ceiling.apply_manifest_limits(&tighter).unwrap();
    assert_eq!(resolved.max_memory_bytes, 4 * 1024 * 1024);
    assert_eq!(resolved.max_table_elements, 500);
    assert_eq!(resolved.max_payload_bytes, 256);
    assert_eq!(resolved.max_subscriptions, 2);
    assert_eq!(resolved.max_active_timers, 1);
    assert_eq!(resolved.min_timer_interval_ms, 200);
    assert_eq!(resolved.initial_fuel, Some(10_000));
    assert_eq!(resolved.dispose_fuel, Some(1_000));
    assert_eq!(resolved.epoch_deadline, Some(2));

    // Requesting looser limits than host ceiling clamps to the ceiling (and timer floor upward).
    let looser = WasmManifestLimits {
        max_memory_bytes: Some(128 * 1024 * 1024),
        max_table_elements: Some(99_999),
        max_payload_bytes: Some(1024 * 1024),
        max_subscriptions: Some(1024),
        max_active_timers: Some(1024),
        min_timer_interval_ms: Some(1),
        initial_fuel: Some(999_999_999),
        dispose_fuel: Some(999_999_999),
        epoch_deadline: Some(100),
        ..WasmManifestLimits::default()
    };
    let clamped = ceiling.apply_manifest_limits(&looser).unwrap();
    assert_eq!(clamped, ceiling);

    // Zero limits fail fast with InvalidManifest.
    let zero_mem = WasmManifestLimits {
        max_memory_bytes: Some(0),
        ..WasmManifestLimits::default()
    };
    assert!(matches!(
        ceiling.apply_manifest_limits(&zero_mem),
        Err(WasmHostError::InvalidManifest(_))
    ));

    let zero_payload = WasmManifestLimits {
        max_payload_bytes: Some(0),
        ..WasmManifestLimits::default()
    };
    assert!(matches!(
        ceiling.apply_manifest_limits(&zero_payload),
        Err(WasmHostError::InvalidManifest(_))
    ));
}

#[test]
fn manifest_fs_scope_rejects_traversal_schemes_absolute_missing_scope_and_symlink_escape() {
    let temp = TempDir::new("fs-subscope");
    let workspace = temp.path.join("workspace");
    let outside = temp.path.join("outside");
    std::fs::create_dir_all(workspace.join("plugin-a")).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("secret.txt"), "top-secret").unwrap();

    let fs = Fs::new();
    let _guard = fs.mount("file:///", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>);
    let ws_url = Url::from_directory_path(&workspace).unwrap();
    let ws_scope = WasmFsScope::new(fs, ws_url).unwrap();

    // Valid relative sub-root succeeds.
    assert!(ws_scope.sub_scope("plugin-a").is_ok());

    // Traversal, absolute paths, URL schemes, NUL, and Windows drive letters are rejected.
    for bad in [
        "",
        "../outside",
        "plugin-a/../../outside",
        "/etc/passwd",
        "file:///etc/passwd",
        "memory:///foo",
        "C:\\Windows",
        "plugin\0a",
    ] {
        assert!(
            matches!(
                ws_scope.sub_scope(bad),
                Err(WasmHostError::InvalidManifest(_) | WasmHostError::CapabilityDenied(_))
            ),
            "expected sub_scope({bad:?}) to be rejected"
        );
    }

    // Symlink pointing outside workspace root is rejected.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, workspace.join("escape-link")).unwrap();
        assert!(
            matches!(
                ws_scope.sub_scope("escape-link"),
                Err(WasmHostError::CapabilityDenied(_))
            ),
            "symlink escaping workspace root must be rejected"
        );
    }

    // Loader without a workspace fs_scope rejects manifests requesting fs_root.
    let loader_no_fs = WasmPluginLoader::with_defaults().unwrap();
    let manifest_with_fs = WasmPluginManifest::new("needs-fs").with_fs_root("plugin-a");
    assert!(matches!(
        loader_no_fs.resolve_manifest_fs_scope(&manifest_with_fs),
        Err(WasmHostError::CapabilityDenied(_) | WasmHostError::InvalidManifest(_))
    ));
}

#[tokio::test]
async fn sibling_plugins_have_isolated_manifest_capabilities_fs_roots_and_events() {
    // Set up an in-memory workspace with separate directories for plugin-a and plugin-b.
    let mut tree = BTreeMap::new();
    tree.insert(
        "plugin-a/data.txt".to_owned(),
        MemoryTree::text("hello-from-a"),
    );
    tree.insert(
        "plugin-b/secret.txt".to_owned(),
        MemoryTree::text("secret-from-b"),
    );
    let mem = Arc::new(MemoryFs::new());
    mem.populate("memory:///", &tree).unwrap();
    let fs = Fs::new();
    let _guard = fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>);
    let ws_scope = WasmFsScope::new(fs, Url::parse("memory:///").unwrap()).unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_fs_scope(ws_scope);

    let ctx = Context::new();
    ctx.provide_named(
        "svc_a",
        Arc::new(WasmRpcService::new_sync("svc_a", |_method, payload| {
            let mut out = b"A:".to_vec();
            out.extend_from_slice(&payload);
            Ok(out)
        })),
    )
    .unwrap();
    ctx.provide_named(
        "svc_b",
        Arc::new(WasmRpcService::new_sync("svc_b", |_method, payload| {
            let mut out = b"B:".to_vec();
            out.extend_from_slice(&payload);
            Ok(out)
        })),
    )
    .unwrap();

    // 1. Plugin A: allowed svc_a, event "a:ping", fs_root "plugin-a", payload cap 64 bytes.
    let manifest_a = WasmPluginManifest::new("plugin-a")
        .with_inject(["svc_a"])
        .with_allowed_events(["a:ping"])
        .with_fs_root("plugin-a")
        .with_limits(WasmManifestLimits {
            max_payload_bytes: Some(64),
            ..WasmManifestLimits::default()
        });

    // 2. Plugin B: allowed svc_b, NO allowed events (deny-by-default), fs_root "plugin-b".
    let manifest_b = WasmPluginManifest::new("plugin-b")
        .with_inject(["svc_b"])
        .with_fs_root("plugin-b");

    // Plugin A calling svc_a succeeds; calling svc_b fails capability check.
    let wasm_call_a = common::build_service_calling_plugin_wasm("svc_a", "ping", None);
    let compiled_a = loader
        .compile_bytes_with_manifest(&manifest_a, &wasm_call_a)
        .unwrap();
    let obs_a = WasmPluginObserver::new();
    let comp_a = loader
        .into_component_with_manifest(compiled_a, &manifest_a, Some(obs_a.clone()))
        .unwrap();
    let fiber_a = ctx
        .components()
        .use_component_with(
            comp_a,
            Arc::new(WasmPluginConfig::from_raw(b"hi".to_vec())),
            FiberOptions::default(),
        )
        .unwrap();
    fiber_a.settle().await;
    assert_eq!(fiber_a.state(), FiberState::Active);
    assert_eq!(obs_a.latest_handle().unwrap().init_output_bytes(), b"A:hi");

    // Plugin A trying to call svc_b fails because manifest_a only declares svc_a.
    let wasm_call_b = common::build_service_calling_plugin_wasm("svc_b", "ping", None);
    let compiled_a_bad = loader
        .compile_bytes_with_manifest(&manifest_a, &wasm_call_b)
        .unwrap();
    let comp_a_bad = loader
        .into_component_with_manifest(compiled_a_bad, &manifest_a, None)
        .unwrap();
    let fiber_a_bad = ctx
        .components()
        .use_component_with(
            comp_a_bad,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    fiber_a_bad.settle().await;
    assert_eq!(fiber_a_bad.state(), FiberState::Failed);

    // Plugin A payload > 64 bytes is rejected by its tightened per-plugin manifest limit.
    let compiled_a_big = loader
        .compile_bytes_with_manifest(&manifest_a, &wasm_call_a)
        .unwrap();
    let comp_a_big = loader
        .into_component_with_manifest(compiled_a_big, &manifest_a, None)
        .unwrap();
    let fiber_a_big = ctx
        .components()
        .use_component_with(
            comp_a_big,
            Arc::new(WasmPluginConfig::from_raw(vec![b'x'; 80])),
            FiberOptions::default(),
        )
        .unwrap();
    fiber_a_big.settle().await;
    assert_eq!(fiber_a_big.state(), FiberState::Failed);

    // Plugin B with default payload limit succeeds on 80-byte payload to svc_b.
    let compiled_b_big = loader
        .compile_bytes_with_manifest(&manifest_b, &wasm_call_b)
        .unwrap();
    let comp_b_big = loader
        .into_component_with_manifest(compiled_b_big, &manifest_b, None)
        .unwrap();
    let fiber_b_big = ctx
        .components()
        .use_component_with(
            comp_b_big,
            Arc::new(WasmPluginConfig::from_raw(vec![b'x'; 80])),
            FiberOptions::default(),
        )
        .unwrap();
    fiber_b_big.settle().await;
    assert_eq!(fiber_b_big.state(), FiberState::Active);

    // Event isolation: Plugin A can emit "a:ping", Plugin B (empty allowed_events) is denied "a:ping".
    let wasm_emit_a = common::build_event_emit_plugin_wasm("a:ping");
    let comp_emit_a = loader
        .into_component_with_manifest(
            loader
                .compile_bytes_with_manifest(&manifest_a, &wasm_emit_a)
                .unwrap(),
            &manifest_a,
            None,
        )
        .unwrap();
    let f_emit_a = ctx
        .components()
        .use_component_with(
            comp_emit_a,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    f_emit_a.settle().await;
    assert_eq!(f_emit_a.state(), FiberState::Active);

    let comp_emit_b = loader
        .into_component_with_manifest(
            loader
                .compile_bytes_with_manifest(&manifest_b, &wasm_emit_a)
                .unwrap(),
            &manifest_b,
            None,
        )
        .unwrap();
    let f_emit_b = ctx
        .components()
        .use_component_with(
            comp_emit_b,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    f_emit_b.settle().await;
    assert_eq!(f_emit_b.state(), FiberState::Failed);

    // FS sub-scope isolation: Plugin A reads "data.txt" inside plugin-a/, cannot read "../plugin-b/secret.txt".
    let wasm_read_a = common::build_fs_reader_plugin_wasm("data.txt");
    let obs_fs_a = WasmPluginObserver::new();
    let comp_fs_a = loader
        .into_component_with_manifest(
            loader
                .compile_bytes_with_manifest(&manifest_a, &wasm_read_a)
                .unwrap(),
            &manifest_a,
            Some(obs_fs_a.clone()),
        )
        .unwrap();
    let f_fs_a = ctx
        .components()
        .use_component_with(
            comp_fs_a,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    f_fs_a.settle().await;
    assert_eq!(f_fs_a.state(), FiberState::Active);
    assert_eq!(
        obs_fs_a.latest_handle().unwrap().init_output_bytes(),
        b"hello-from-a"
    );

    let wasm_read_escape = common::build_fs_reader_plugin_wasm("../plugin-b/secret.txt");
    let comp_fs_escape = loader
        .into_component_with_manifest(
            loader
                .compile_bytes_with_manifest(&manifest_a, &wasm_read_escape)
                .unwrap(),
            &manifest_a,
            None,
        )
        .unwrap();
    let f_fs_escape = ctx
        .components()
        .use_component_with(
            comp_fs_escape,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    f_fs_escape.settle().await;
    assert_eq!(f_fs_escape.state(), FiberState::Failed);

    let _ = fiber_a.dispose().await;
    let _ = fiber_b_big.dispose().await;
    let _ = f_emit_a.dispose().await;
    let _ = f_fs_a.dispose().await;
}

#[tokio::test]
async fn manifest_sha256_and_signature_verifier_enforce_integrity_and_preserve_live_plugin_on_reload()
 {
    let wasm_v1 =
        common::build_static_plugin_wasm(&encode_postcard(&RevTag { rev: 1 }).unwrap(), &[]);
    let wasm_v2 =
        common::build_static_plugin_wasm(&encode_postcard(&RevTag { rev: 2 }).unwrap(), &[]);
    let hash_v1 = sha256_hex(&wasm_v1);
    let wrong_hash = "0".repeat(64);

    let calls = Arc::new(AtomicUsize::new(0));
    let accepting_verifier = make_sig_verifier("ml-dsa-65", Arc::clone(&calls), true);
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_signature_verifier(accepting_verifier);

    let sig = WasmManifestSignature {
        algorithm: "ml-dsa-65".to_owned(),
        public_key: vec![1, 2, 3, 4],
        signature: vec![0xde, 0xad, 0xbe, 0xef],
    };

    // Matching SHA-256 (uppercase to verify case-insensitivity) + valid signature succeeds.
    let manifest_v1 = WasmPluginManifest::new("signed-plugin")
        .with_expected_sha256(hash_v1.to_uppercase())
        .with_signature(sig.clone());
    let compiled_v1 = loader
        .compile_bytes_with_manifest(&manifest_v1, &wasm_v1)
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Mismatched SHA-256 fails with IntegrityMismatch.
    let bad_hash_manifest =
        WasmPluginManifest::new("signed-plugin").with_expected_sha256(wrong_hash);
    assert!(matches!(
        loader.compile_bytes_with_manifest(&bad_hash_manifest, &wasm_v1),
        Err(WasmHostError::IntegrityMismatch { .. })
    ));

    // Rejecting signature verifier fails with IntegrityMismatch.
    let rejecting_loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_signature_verifier(make_sig_verifier("ml-dsa-65", Arc::clone(&calls), false));
    assert!(matches!(
        rejecting_loader.compile_bytes_with_manifest(&manifest_v1, &wasm_v1),
        Err(WasmHostError::IntegrityMismatch { .. })
    ));

    // Loader without a signature verifier rejects signed manifests with IntegrityMismatch.
    let plain_loader = WasmPluginLoader::with_defaults().unwrap();
    assert!(matches!(
        plain_loader.compile_bytes_with_manifest(&manifest_v1, &wasm_v1),
        Err(WasmHostError::IntegrityMismatch { .. })
    ));

    // Mount v1 live, then verify reload_with_manifest rejects tampered v2 against v1's sha256 pin
    // while keeping v1 live, and succeeds when manifest has matching pin.
    let ctx = Context::new();
    let obs_v1 = WasmPluginObserver::new();
    let comp_v1 = loader
        .into_component_with_manifest(compiled_v1, &manifest_v1, Some(obs_v1.clone()))
        .unwrap();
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
    assert_eq!(
        obs_v1
            .latest_handle()
            .unwrap()
            .decode_init_output::<RevTag>()
            .unwrap(),
        RevTag { rev: 1 }
    );

    // Attempt compile of v2 against manifest_v1 (pinned to hash_v1) -> rejected, v1 stays active!
    assert!(matches!(
        loader.compile_bytes_with_manifest(&manifest_v1, &wasm_v2),
        Err(WasmHostError::IntegrityMismatch { .. })
    ));
    assert_eq!(
        obs_v1
            .latest_handle()
            .unwrap()
            .decode_init_output::<RevTag>()
            .unwrap(),
        RevTag { rev: 1 }
    );

    // Reload with updated manifest matching v2 succeeds.
    let manifest_v2 = WasmPluginManifest::new("signed-plugin")
        .with_expected_sha256(sha256_hex(&wasm_v2))
        .with_signature(sig);
    let compiled_v2 = loader
        .compile_bytes_with_manifest(&manifest_v2, &wasm_v2)
        .unwrap();
    let obs_v2 = WasmPluginObserver::new();
    let (_comp_v2, replaced) = loader
        .reload_with_manifest(
            &ctx.components(),
            &comp_v1,
            compiled_v2,
            &manifest_v2,
            Some(obs_v2.clone()),
        )
        .unwrap();
    assert_eq!(replaced.len(), 1);
    replaced[0].settle().await;
    assert_eq!(replaced[0].state(), FiberState::Active);
    assert_eq!(
        obs_v2
            .latest_handle()
            .unwrap()
            .decode_init_output::<RevTag>()
            .unwrap(),
        RevTag { rev: 2 }
    );

    let _ = replaced[0].dispose().await;
}

#[test]
fn manifest_postcard_roundtrip_and_default_events_are_empty() {
    let manifest = WasmPluginManifest::new("roundtrip")
        .with_inject(["logger"])
        .with_allowed_events(["app:ready"])
        .with_fs_root("data/roundtrip")
        .with_expected_sha256("a".repeat(64))
        .with_limits(WasmManifestLimits {
            max_memory_bytes: Some(8 * 1024 * 1024),
            ..WasmManifestLimits::default()
        });

    let encoded = encode_postcard(&manifest).expect("postcard encode manifest");
    let decoded: WasmPluginManifest = decode_postcard(&encoded).expect("postcard decode manifest");
    assert_eq!(decoded, manifest);
    assert_eq!(
        decoded.allowed_events,
        HashSet::from(["app:ready".to_owned()])
    );

    // Default manifest denies all events.
    let default_manifest = WasmPluginManifest::default();
    assert!(default_manifest.allowed_events.is_empty());
}

#[tokio::test]
async fn guest_config_schema_roundtrips_and_inspect_guest_schema_works_with_legacy_compat() {
    use cordis_guest::{ConfigFieldType, ConfigSchema};
    use cordis_wasm_host::{WasmConfigFieldType, WasmConfigSchema, WasmResourceLimits};

    // 1. Wire compatibility between cordis_guest::ConfigSchema and WasmConfigSchema.
    let guest_schema = ConfigSchema::new()
        .with_field("api_key", ConfigFieldType::String, true)
        .with_field("timeout_ms", ConfigFieldType::Int, false)
        .with_field("ratio", ConfigFieldType::Float, false)
        .with_field("count", ConfigFieldType::Number, false)
        .with_field("enabled", ConfigFieldType::Bool, false)
        .with_field("hosts", ConfigFieldType::Array, false)
        .with_field("extra", ConfigFieldType::Object, false)
        .with_field("anything", ConfigFieldType::Any, false)
        .with_strict(true);

    let encoded_schema = encode_postcard(&guest_schema).expect("encode guest schema");
    let host_schema: WasmConfigSchema =
        decode_postcard(&encoded_schema).expect("decode guest schema into host WasmConfigSchema");
    host_schema
        .validate()
        .expect("decoded host schema validates");
    assert!(host_schema.strict);
    assert_eq!(host_schema.fields.len(), 8);
    assert_eq!(
        host_schema.fields["api_key"].field_type,
        WasmConfigFieldType::String
    );
    assert!(host_schema.fields["api_key"].required);
    assert_eq!(
        host_schema.fields["hosts"].field_type,
        WasmConfigFieldType::Array
    );
    assert_eq!(
        host_schema.fields["anything"].field_type,
        WasmConfigFieldType::Any
    );

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    // 2. Guest exporting valid config-schema returns Ok(Some(schema)).
    let schema_wasm = common::build_schema_plugin_wasm(&encoded_schema);
    let compiled = loader.compile_bytes("schema-valid", &schema_wasm).unwrap();
    let inspected = loader
        .inspect_guest_schema(&compiled)
        .await
        .expect("inspect valid schema")
        .expect("expected Some(schema)");
    assert_eq!(inspected, host_schema);

    // 3. Guest exporting config-schema with empty bytes returns Ok(None).
    let empty_schema_wasm = common::build_schema_plugin_wasm(&[]);
    let compiled_empty = loader
        .compile_bytes("schema-empty", &empty_schema_wasm)
        .unwrap();
    assert!(
        loader
            .inspect_guest_schema(&compiled_empty)
            .await
            .expect("empty schema should succeed")
            .is_none()
    );

    // 4. Guest exporting invalid postcard bytes fails with Postcard error.
    let bad_schema_wasm = common::build_schema_plugin_wasm(&[0xff, 0xff, 0xff]);
    let compiled_bad = loader
        .compile_bytes("schema-invalid", &bad_schema_wasm)
        .unwrap();
    assert!(matches!(
        loader.inspect_guest_schema(&compiled_bad).await,
        Err(WasmHostError::Postcard(_))
    ));

    // 5. Guest exporting oversized schema bytes (> max_payload_bytes) fails with InvalidManifest.
    let small_loader = WasmPluginLoader::new(WasmResourceLimits {
        max_payload_bytes: 16,
        ..WasmResourceLimits::default()
    })
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let big_schema_wasm = common::build_schema_plugin_wasm(&encoded_schema);
    let compiled_big = small_loader
        .compile_bytes("schema-oversized", &big_schema_wasm)
        .unwrap();
    assert!(matches!(
        small_loader.inspect_guest_schema(&compiled_big).await,
        Err(WasmHostError::InvalidManifest(_))
    ));

    // 6. Legacy plugin omitting config-schema@0.1.0 returns Ok(None).
    let legacy_wasm = common::build_static_plugin_wasm(&[], &[]);
    let compiled_legacy = loader
        .compile_bytes("legacy-no-schema", &legacy_wasm)
        .unwrap();
    assert!(
        loader
            .inspect_guest_schema(&compiled_legacy)
            .await
            .expect("legacy plugin without config-schema must succeed")
            .is_none()
    );
}
