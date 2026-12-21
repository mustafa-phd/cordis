use std::collections::BTreeMap;
use std::sync::Arc;

use cordis_core::{Context, FiberState};
use cordis_fs::memory::{MemoryFs, MemoryTree};
use cordis_fs::{Fs, FsProvider};
use cordis_include::{ComponentMap, Include, IncludeConfig};
use cordis_wasm_host::{WasmPluginLoader, WasmTrustPolicy};

use crate::helpers::{TempDir, build_config_echo_plugin_wasm};

#[tokio::test]
async fn declarative_wasm_manifest_enforces_fields_and_stores_arc_manifest() {
    let temp = TempDir::new("wasm-manifest-ok");
    let wasm_bytes = build_config_echo_plugin_wasm();
    let wasm_hash = cordis_wasm_host::sha256_hex(&wasm_bytes);
    let wasm_path = temp.path.join("manifest-echo.wasm");
    std::fs::write(&wasm_path, &wasm_bytes).unwrap();
    let canonical_path = std::fs::canonicalize(&wasm_path).unwrap();

    let yaml = format!(
        r#"- id: echo-manifest
  name: {wasm}
  events:
    - "demo:ping"
  fs_root: "sub-a"
  sha256: "{hash}"
  limits:
    max_payload_bytes: 1024
    max_subscriptions: 4
  config_schema:
    strict: true
    fields:
      greeting:
        type: string
        required: true
      retries:
        type: int
        required: false
  config:
    greeting: "hello-manifest"
    retries: 2
"#,
        wasm = wasm_path.display(),
        hash = wasm_hash,
    );

    let mut tree = BTreeMap::new();
    tree.insert("cordis.yml".to_owned(), MemoryTree::text(yaml));
    tree.insert("sub-a/readme.txt".to_owned(), MemoryTree::text("ok"));
    let mem = Arc::new(MemoryFs::new());
    mem.populate("memory:///", &tree).unwrap();
    let fs = Fs::new();
    let guard = fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>);
    std::mem::forget(guard);

    let ws_scope =
        cordis_wasm_host::WasmFsScope::new(fs.clone(), url::Url::parse("memory:///").unwrap())
            .unwrap();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_fs_scope(ws_scope);

    let ctx = Context::new();
    let include = Include::start_with_wasm_loader(
        ctx,
        fs,
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            watch: false,
            ..IncludeConfig::default()
        },
        ComponentMap::new(),
        loader,
        None,
    )
    .await
    .unwrap();
    include.settle().await.unwrap();

    let table = include.wasm_plugins();
    let active = table
        .get(&canonical_path)
        .expect("active wasm plugin recorded");
    assert!(active.manifest.allowed_events.contains("demo:ping"));
    assert_eq!(active.manifest.fs_root.as_deref(), Some("sub-a"));
    let limits = active
        .manifest
        .limits
        .as_ref()
        .expect("limits must be recorded");
    assert_eq!(limits.max_payload_bytes, Some(1024));
    assert_eq!(limits.max_subscriptions, Some(4));
    assert_eq!(
        active.manifest.expected_sha256.as_deref(),
        Some(wasm_hash.as_str())
    );

    include.dispose().await.unwrap();
}

#[tokio::test]
async fn declarative_wasm_manifest_fails_fast_before_spawning_first_plugin() {
    let temp = TempDir::new("wasm-manifest-fail-fast");
    let wasm_bytes = build_config_echo_plugin_wasm();
    let good_wasm = temp.path.join("good.wasm");
    let bad_wasm = temp.path.join("bad.wasm");
    std::fs::write(&good_wasm, &wasm_bytes).unwrap();
    std::fs::write(&bad_wasm, &wasm_bytes).unwrap();

    // Case 1: second entry has escaping fs_root -> fails before first plugin spawns.
    let yaml_escape = format!(
        r#"- id: first-good
  name: {good}
- id: second-bad-fs
  name: {bad}
  fs_root: "../escape"
"#,
        good = good_wasm.display(),
        bad = bad_wasm.display(),
    );

    // Case 2: second entry violates config_schema -> fails before first plugin spawns.
    let yaml_bad_cfg = format!(
        r#"- id: first-good
  name: {good}
- id: second-bad-cfg
  name: {bad}
  config_schema:
    allow_unknown: false
    fields:
      port:
        type: int
        required: true
  config:
    port: "not-an-int"
"#,
        good = good_wasm.display(),
        bad = bad_wasm.display(),
    );

    // Case 3: second entry has zero limit -> fails before first plugin spawns.
    let yaml_zero_limit = format!(
        r#"- id: first-good
  name: {good}
- id: second-zero-limit
  name: {bad}
  limits:
    max_payload_bytes: 0
"#,
        good = good_wasm.display(),
        bad = bad_wasm.display(),
    );

    for (label, yaml) in [
        ("escaping fs_root", yaml_escape),
        ("config_schema mismatch", yaml_bad_cfg),
        ("zero limit", yaml_zero_limit),
    ] {
        let mut tree = BTreeMap::new();
        tree.insert("cordis.yml".to_owned(), MemoryTree::text(yaml));
        let mem = Arc::new(MemoryFs::new());
        mem.populate("memory:///", &tree).unwrap();
        let fs = Fs::new();
        let guard = fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>);
        std::mem::forget(guard);

        let ws_scope =
            cordis_wasm_host::WasmFsScope::new(fs.clone(), url::Url::parse("memory:///").unwrap())
                .unwrap();
        let loader = WasmPluginLoader::with_defaults()
            .unwrap()
            .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
            .with_fs_scope(ws_scope);

        let res = Include::start_with_wasm_loader(
            Context::new(),
            fs,
            IncludeConfig {
                path: "memory:///cordis.yml".to_owned(),
                watch: false,
                ..IncludeConfig::default()
            },
            ComponentMap::new(),
            loader,
            None,
        )
        .await;
        assert!(res.is_err(), "expected fail-fast error for case: {label}");
    }
}

#[tokio::test]
async fn declarative_wasm_manifest_rejects_sha256_mismatch() {
    let temp = TempDir::new("wasm-manifest-sha-mismatch");
    let wasm_path = temp.path.join("tampered.wasm");
    std::fs::write(&wasm_path, build_config_echo_plugin_wasm()).unwrap();

    let yaml = format!(
        r#"- id: tampered
  name: {wasm}
  sha256: "{wrong}"
"#,
        wasm = wasm_path.display(),
        wrong = "0".repeat(64),
    );

    let mut tree = BTreeMap::new();
    tree.insert("cordis.yml".to_owned(), MemoryTree::text(yaml));
    let mem = Arc::new(MemoryFs::new());
    mem.populate("memory:///", &tree).unwrap();
    let fs = Fs::new();
    let guard = fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>);
    std::mem::forget(guard);

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let include = Include::start_with_wasm_loader(
        Context::new(),
        fs,
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            watch: false,
            ..IncludeConfig::default()
        },
        ComponentMap::new(),
        loader,
        None,
    )
    .await
    .unwrap();
    let _ = include.settle().await;
    let children = include.children();
    assert_eq!(children.len(), 1);
    assert_eq!(
        children[0].1.state(),
        FiberState::Failed,
        "declarative .wasm plugin with mismatched sha256 must fail to activate"
    );
    assert!(
        include.wasm_plugins().is_empty(),
        "tampered .wasm plugin must not be recorded as active"
    );
    include.dispose().await.unwrap();
}

#[tokio::test]
async fn include_ledger_records_reconcile_write_and_rejects_tampered_journal_postcard() {
    use cordis_core::integrity::blake3_hash;
    use cordis_core::{Component, EffectOutput};
    use cordis_include::IncludeError;
    use cordis_include::{ChangeValue, ParentTarget};
    use cordis_spec::ConfigValue;

    let yaml_v1 = "- id: svc\n  name: noop\n  config:\n    rev: 1\n";
    let mut tree = BTreeMap::new();
    tree.insert("cordis.yml".to_owned(), MemoryTree::text(yaml_v1));
    let mem = Arc::new(MemoryFs::new());
    mem.populate("memory:///", &tree).unwrap();
    let fs = Fs::new();
    let guard = fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>);
    std::mem::forget(guard);

    let components = ComponentMap::new();
    components.register(
        "noop",
        Component::with_config::<ConfigValue, _>(|_ctx, _cfg| Ok(EffectOutput::None))
            .with_name("noop"),
    );

    let include = Include::start(
        Context::new(),
        fs,
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            watch: false,
            ..IncludeConfig::default()
        },
        components,
    )
    .await
    .unwrap();
    include.settle().await.unwrap();

    assert_eq!(
        include.cached_digest(),
        Some(blake3_hash(yaml_v1.as_bytes()))
    );
    assert!(include.verify_ledger().is_ok());
    assert_eq!(include.ledger_snapshot().len(), 1);
    assert_eq!(
        include.ledger_snapshot().entries()[0].kind,
        "include.reconcile"
    );

    // Mutate via journal, export postcard, then verify a tampered copy is rejected cleanly.
    include
        .update(
            "svc",
            vec![(
                "config".to_owned(),
                ChangeValue::Set(ConfigValue::object(vec![(
                    "rev".to_owned(),
                    ConfigValue::Int(2),
                )])),
            )],
            ParentTarget::Unchanged,
            None,
        )
        .unwrap();
    let mut journal_bytes = include.export_journal_postcard().unwrap();
    assert!(!journal_bytes.is_empty());
    // Flip a bit in the serialized journal ledger so verification fails.
    let last = journal_bytes.len() - 1;
    journal_bytes[last] ^= 0xff;
    let err = include.import_journal_postcard(&journal_bytes).unwrap_err();
    assert!(
        matches!(err, IncludeError::Integrity(_)),
        "expected IncludeError::Integrity on tampered journal, got: {err:?}"
    );

    // Flush valid pending mutation and verify include.write is recorded in the ledger.
    include.settle().await.unwrap();
    assert!(include.verify_ledger().is_ok());
    assert!(
        include
            .ledger_snapshot()
            .entries()
            .iter()
            .any(|e| e.kind == "include.write")
    );
    include.dispose().await.unwrap();
}

#[tokio::test]
async fn declarative_wasm_plugin_verifies_ml_dsa_65_signature_and_blake3_pin_and_records_ledger() {
    use cordis_core::integrity::{MlDsa65Keypair, blake3_hash};
    use cordis_wasm_host::{
        WasmHostError, WasmPluginManifest, WasmSignatureEnvelope, WasmTrustStore,
    };

    let temp = TempDir::new("wasm-signed-decl");
    let wasm_bytes = build_config_echo_plugin_wasm();
    let wasm_digest = blake3_hash(&wasm_bytes);
    let wasm_path = temp.path.join("signed_decl.wasm");
    let sig_path = WasmSignatureEnvelope::sidecar_path_for(&wasm_path);
    std::fs::write(&wasm_path, &wasm_bytes).unwrap();

    let kp = MlDsa65Keypair::generate().unwrap();
    let mut trust_store = WasmTrustStore::new();
    let expected_key_id = trust_store.insert(kp.public_key().clone());

    // Strict loader must reject a signature envelope with plugin_name = None.
    let unbound_envelope = WasmSignatureEnvelope::sign(kp.secret_key(), &wasm_bytes, None).unwrap();
    std::fs::write(&sig_path, unbound_envelope.to_postcard().unwrap()).unwrap();
    let strict_loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_store(trust_store);
    let unbound_err = strict_loader
        .compile_file_with_manifest(&wasm_path, &WasmPluginManifest::new("signed-decl"))
        .err()
        .expect("strict loader must reject unbound plugin_name = None envelope");
    assert!(
        matches!(
            unbound_err,
            WasmHostError::PluginNameMismatch {
                ref expected,
                actual: None,
            } if expected == "signed-decl"
        ),
        "expected PluginNameMismatch {{ actual: None }} for unbound envelope, got: {unbound_err:?}"
    );

    let envelope =
        WasmSignatureEnvelope::sign(kp.secret_key(), &wasm_bytes, Some("signed-decl".to_owned()))
            .unwrap();
    std::fs::write(&sig_path, envelope.to_postcard().unwrap()).unwrap();

    let yaml = format!(
        r#"- id: signed-decl
  name: {wasm}
  blake3: "{digest}"
  config:
    ok: true
"#,
        wasm = wasm_path.display(),
        digest = wasm_digest.to_hex(),
    );

    let mut tree = BTreeMap::new();
    tree.insert("cordis.yml".to_owned(), MemoryTree::text(yaml));
    let mem = Arc::new(MemoryFs::new());
    mem.populate("memory:///", &tree).unwrap();
    let fs = Fs::new();
    let guard = fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>);
    std::mem::forget(guard);

    // Strict loader (default policy) with trusted key accepts the signed & BLAKE3-pinned plugin.
    let include = Include::start_with_wasm_loader(
        Context::new(),
        fs,
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            watch: false,
            ..IncludeConfig::default()
        },
        ComponentMap::new(),
        strict_loader,
        None,
    )
    .await
    .unwrap();
    include.settle().await.unwrap();

    let active = include.wasm_plugins().get(&wasm_path).unwrap();
    assert_eq!(active.digest, wasm_digest);
    assert_eq!(active.signer_key_id, Some(expected_key_id));
    assert!(include.wasm_plugins().verify_ledger().is_ok());
    assert!(
        include
            .wasm_plugins()
            .ledger_snapshot()
            .entries()
            .iter()
            .any(|e| e.kind == "include.wasm.load")
    );

    let table = include.wasm_plugins();
    include.dispose().await.unwrap();
    assert!(table.verify_ledger().is_ok());
    assert!(
        table
            .ledger_snapshot()
            .entries()
            .iter()
            .any(|e| e.kind == "include.wasm.unload")
    );
}
