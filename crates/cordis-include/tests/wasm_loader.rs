#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use cordis_config_core::ConfigValue;
use cordis_core::{Context, FiberState};
use cordis_fs::memory::{MemoryFs, MemoryTree};
use cordis_fs::{Fs, FsProvider};
use cordis_include::{ComponentMap, Include, IncludeConfig};
use cordis_wasm_host::{WasmPluginLoader, WasmTrustPolicy};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("cordis-include-{prefix}-{pid}-{id}"));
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

/// Builds a Component Model `.wasm` binary whose `lifecycle.init(config)` echoes the raw
/// `WasmPluginConfig` (`postcard`) bytes directly back to the host.
fn build_config_echo_plugin_wasm() -> Vec<u8> {
    let wat = r#"
(component
  (core module $impl_mod
    (memory (export "memory") 1)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32)
      (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (local.get $cfg_ptr))
      (i32.store (i32.const 264) (local.get $cfg_len))
      (i32.const 256)
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (local.get $payload_ptr))
      (i32.store (i32.const 264) (local.get $payload_len))
      (i32.const 256)
    )

    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
  )

  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))

  (func $lifted_init (param "config" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "init") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "on-event") (memory $memory) (realloc $realloc))
  )
  (func $lifted_dispose (result (result (error string)))
    (canon lift (core func $impl_inst "dispose") (memory $memory) (realloc $realloc))
  )

  (instance $lifecycle_inst
    (export "init" (func $lifted_init))
    (export "on-event" (func $lifted_on_event))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/lifecycle@0.1.0" (instance $lifecycle_inst))
)
"#;
    wat::parse_str(wat).expect("valid config-echo component WAT")
}

#[tokio::test]
async fn include_compiles_declarative_wasm_plugin_passes_postcard_config_and_reaches_active() {
    let temp = TempDir::new("wasm-decl");
    let wasm_path = temp.path.join("echo-config.wasm");
    std::fs::write(&wasm_path, build_config_echo_plugin_wasm()).unwrap();
    let canonical_path = std::fs::canonicalize(&wasm_path).unwrap();

    let yaml = format!(
        "- id: wasm-echo\n  name: {}\n  config:\n    greeting: hello-wasm\n    retries: 3\n",
        wasm_path.display()
    );

    let mut tree = BTreeMap::new();
    tree.insert("cordis.yml".to_owned(), MemoryTree::text(yaml));
    let mem = Arc::new(MemoryFs::new());
    mem.populate("memory:///", &tree).unwrap();
    let fs = Fs::new();
    let guard = fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>);
    std::mem::forget(guard);

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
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

    // Verify child fiber reached FiberState::Active.
    let children = include.children();
    assert_eq!(children.len(), 1);
    assert_eq!(children[0].0, "wasm-echo");
    assert_eq!(children[0].1.state(), FiberState::Active);

    // Verify canonical path was recorded in WasmPluginTable and lifecycle.init received postcard config.
    let table = include.wasm_plugins();
    assert_eq!(table.len(), 1);
    assert_eq!(table.paths(), vec![canonical_path.clone()]);

    let active = table
        .get(&canonical_path)
        .expect("active wasm plugin recorded");
    let handle = active
        .observer
        .latest_handle()
        .expect("plugin initialized with handle");
    let echoed_cfg: ConfigValue = handle
        .decode_init_output()
        .expect("init output must decode as postcard ConfigValue");
    assert_eq!(
        echoed_cfg.get("greeting").and_then(ConfigValue::as_str),
        Some("hello-wasm")
    );
    assert_eq!(echoed_cfg.get("retries"), Some(&ConfigValue::Int(3)));

    include.dispose().await.unwrap();
    assert!(
        active.observer.drop_tracker().all_dropped(),
        "Wasmtime store should drop cleanly on Include::dispose"
    );
}

#[tokio::test]
async fn disabling_or_removing_declarative_wasm_plugin_evicts_table_entry_with_refcount() {
    let temp = TempDir::new("wasm-evict");
    let wasm_path = temp.path.join("evictable.wasm");
    std::fs::write(&wasm_path, build_config_echo_plugin_wasm()).unwrap();
    let canonical_path = std::fs::canonicalize(&wasm_path).unwrap();

    // Two declarations sharing the same `.wasm` binary verify reference-counted O(1) removal.
    let yaml_both = format!(
        "- id: wasm-a\n  name: {p}\n- id: wasm-b\n  name: {p}\n",
        p = wasm_path.display()
    );
    let yaml_a_disabled = format!(
        "- id: wasm-a\n  name: {p}\n  disabled: true\n- id: wasm-b\n  name: {p}\n",
        p = wasm_path.display()
    );
    let yaml_empty = "[]\n";

    let mut tree = BTreeMap::new();
    tree.insert("cordis.yml".to_owned(), MemoryTree::text(yaml_both));
    let mem = Arc::new(MemoryFs::new());
    mem.populate("memory:///", &tree).unwrap();
    let fs = Fs::new();
    let guard = fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>);
    std::mem::forget(guard);

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let include = Include::start_with_wasm_loader(
        ctx,
        fs.clone(),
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
    assert_eq!(table.len(), 1);
    assert!(table.get(&canonical_path).is_some());

    // Disable wasm-a: wasm-b still references the path, so the table entry stays present.
    fs.file(cordis_fs::PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .write(yaml_a_disabled, cordis_fs::WriteOptions::default())
        .await
        .unwrap();
    include.refresh().await.unwrap();
    include.settle().await.unwrap();
    assert_eq!(
        table.len(),
        1,
        "shared .wasm path must stay recorded while another fiber still references it"
    );

    // Remove both declarations: refcount reaches 0 and entry is evicted automatically in O(1).
    fs.file(cordis_fs::PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .write(yaml_empty, cordis_fs::WriteOptions::default())
        .await
        .unwrap();
    include.refresh().await.unwrap();
    include.settle().await.unwrap();
    assert!(
        table.is_empty(),
        "WasmPluginTable must evict entry once all referencing fibers are disposed"
    );
    assert!(table.get(&canonical_path).is_none());

    include.dispose().await.unwrap();
}

#[tokio::test]
async fn declarative_wasm_plugin_receives_declared_inject_capabilities() {
    let temp = TempDir::new("wasm-inject");
    let wasm_path = temp.path.join("injected.wasm");
    std::fs::write(&wasm_path, build_config_echo_plugin_wasm()).unwrap();
    let canonical_path = std::fs::canonicalize(&wasm_path).unwrap();

    let yaml = format!(
        "- id: wasm-needs-db\n  name: {}\n  inject:\n    - database\n",
        wasm_path.display()
    );

    let mut tree = BTreeMap::new();
    tree.insert("cordis.yml".to_owned(), MemoryTree::text(yaml));
    let mem = Arc::new(MemoryFs::new());
    mem.populate("memory:///", &tree).unwrap();
    let fs = Fs::new();
    let guard = fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>);
    std::mem::forget(guard);

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let include = Include::start_with_wasm_loader(
        ctx.clone(),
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

    // Without `database` provided, the declarative .wasm plugin must remain Pending.
    let pending = include.pending_specs();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].id, "wasm-needs-db");
    assert_eq!(pending[0].missing, vec!["database".to_owned()]);
    assert!(include.wasm_plugins().is_empty());

    // Provide `database` and settle: plugin activates with `database` in its Inject set.
    ctx.provide_named("database", Arc::new(42u32)).unwrap();
    include.settle().await.unwrap();

    assert!(include.pending_specs().is_empty());
    let children = include.children();
    assert_eq!(children.len(), 1);
    assert_eq!(children[0].1.state(), FiberState::Active);

    let active = include
        .wasm_plugins()
        .get(&canonical_path)
        .expect("plugin recorded once active");
    assert!(
        active.component.inject_deps().contains("database"),
        "declared inject capability must reach the compiled WASM component"
    );

    include.dispose().await.unwrap();
    assert!(include.wasm_plugins().is_empty());
}

#[tokio::test]
async fn apply_isolate_plan_enforces_context_isolation_realms() {
    use cordis_config_core::{GroupAction, IsolatePlan, NewLocalRealm, SpecHostBoundary as _};
    use cordis_core::{Component, EffectOutput, Inject};
    use cordis_include::{ActiveIsolateMap, NativeSpecHost};
    use std::sync::Mutex;

    let root_ctx = Context::new();
    root_ctx.provide_named("db", Arc::new(1u32)).unwrap();

    let components = ComponentMap::new();
    components.register(
        "db-consumer",
        Component::new(|_ctx| Ok(EffectOutput::None))
            .with_name("db-consumer")
            .with_inject(Inject::from_names(["db"])),
    );

    let isolates: ActiveIsolateMap = Arc::new(Mutex::new(BTreeMap::new()));
    let spawner = cordis_include::build_spec_spawner(components.clone());
    // Use NativeSpecHost with a group whose spawner shares `isolates` via Include's wiring,
    // and also verify direct NativeSpecHost::apply_isolate_plan realm enforcement.
    let group = cordis_group::Group::new(root_ctx.clone(), spawner);
    let mut host = NativeSpecHost::new(group, components.clone()).with_active_isolates(isolates);

    let mut own_entries = BTreeMap::new();
    own_entries.insert("db".to_owned(), 100);
    let plan = IsolatePlan {
        new_local_realms: vec![NewLocalRealm {
            name: "db".to_owned(),
            realm_id: 100,
        }],
        new_global_realms: Vec::new(),
        new_own_entries: own_entries,
        transfers: Vec::new(),
        notifications: Vec::new(),
        warnings: Vec::new(),
    };

    host.apply_isolate_plan(&plan).unwrap();

    let isolated_realm = host
        .isolated_realm("db")
        .expect("isolated realm must be recorded for `db`");
    assert_eq!(host.effective_ctx().realm_of("db"), Some(isolated_realm));
    assert_ne!(
        host.effective_ctx().realm_of("db"),
        root_ctx.realm_of("db"),
        "isolated context must have a distinct RealmId from root_ctx"
    );

    // A fiber spawned in `host.effective_ctx()` cannot see root_ctx's `db` until provided in the isolated realm.
    let fiber = host
        .effective_ctx()
        .use_component(components.get("db-consumer").unwrap())
        .unwrap();
    assert_eq!(fiber.state(), FiberState::Pending);

    host.effective_ctx()
        .provide_named("db", Arc::new(2u32))
        .unwrap();
    assert_eq!(fiber.settle().await, cordis_core::FiberSnapshot::Active);

    // Verify GroupAction still works through NativeSpecHost.
    host.apply_group_actions(&[GroupAction::Remove {
        id: "nonexistent".to_owned(),
    }])
    .unwrap();
    assert_eq!(host.applied_isolates().len(), 1);
}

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
    use cordis_config_core::{ChangeValue, ConfigValue, ParentTarget};
    use cordis_core::integrity::blake3_hash;
    use cordis_core::{Component, EffectOutput};
    use cordis_include::IncludeError;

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
    use cordis_wasm_host::{WasmSignatureEnvelope, WasmTrustStore};

    let temp = TempDir::new("wasm-signed-decl");
    let wasm_bytes = build_config_echo_plugin_wasm();
    let wasm_digest = blake3_hash(&wasm_bytes);
    let wasm_path = temp.path.join("signed_decl.wasm");
    let sig_path = WasmSignatureEnvelope::sidecar_path_for(&wasm_path);
    std::fs::write(&wasm_path, &wasm_bytes).unwrap();

    let kp = MlDsa65Keypair::generate().unwrap();
    let envelope = WasmSignatureEnvelope::sign(kp.secret_key(), &wasm_bytes, None).unwrap();
    std::fs::write(&sig_path, envelope.to_postcard().unwrap()).unwrap();

    let mut trust_store = WasmTrustStore::new();
    let expected_key_id = trust_store.insert(kp.public_key().clone());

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
    let strict_loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_store(trust_store);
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

#[tokio::test]
async fn live_disabled_toggle_spawns_and_evicts_declarative_wasm_plugin() {
    let temp = TempDir::new("wasm-live-disabled");
    let wasm_path = temp.path.join("toggle.wasm");
    std::fs::write(&wasm_path, build_config_echo_plugin_wasm()).unwrap();
    let canonical_path = std::fs::canonicalize(&wasm_path).unwrap();

    let yaml_disabled = format!(
        "- id: wasm-toggle\n  name: {}\n  disabled: true\n",
        wasm_path.display()
    );
    let yaml_enabled = format!(
        "- id: wasm-toggle\n  name: {}\n  disabled: false\n",
        wasm_path.display()
    );

    let mut tree = BTreeMap::new();
    tree.insert(
        "cordis.yml".to_owned(),
        MemoryTree::text(yaml_disabled.clone()),
    );
    let mem = Arc::new(MemoryFs::new());
    mem.populate("memory:///", &tree).unwrap();
    let fs = Fs::new();
    let guard = fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>);
    std::mem::forget(guard);

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let include = Include::start_with_wasm_loader(
        ctx,
        fs.clone(),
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
    assert!(
        table.is_empty(),
        "initially disabled .wasm plugin must not be compiled or recorded"
    );

    // Enable: disabled true -> false
    fs.file(cordis_fs::PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .write(yaml_enabled, cordis_fs::WriteOptions::default())
        .await
        .unwrap();
    include.refresh().await.unwrap();
    include.settle().await.unwrap();
    assert!(
        table.get(&canonical_path).is_some(),
        "enabling disabled .wasm plugin must compile and record it"
    );

    // Disable again: disabled false -> true
    fs.file(cordis_fs::PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .write(yaml_disabled, cordis_fs::WriteOptions::default())
        .await
        .unwrap();
    include.refresh().await.unwrap();
    include.settle().await.unwrap();
    assert!(
        table.is_empty(),
        "disabling active .wasm plugin must dispose and evict it"
    );

    include.dispose().await.unwrap();
}
