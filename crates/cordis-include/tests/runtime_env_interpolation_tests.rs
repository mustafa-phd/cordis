#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use cordis_core::{Component, Context, EffectOutput};
use cordis_fs::memory::{MemoryFs, MemoryTree};
use cordis_fs::{Fs, FsProvider, PathInput};
use cordis_include::{
    ChangeValue, ComponentMap, ConfigEngine, Include, IncludeConfig, IncludeError,
    LoadReconcileError, OverrideMap, ParentTarget, PatchOptions,
};
use cordis_spec::{
    ConfigValue, DiagnosticWarning, GroupAction, HostError, IsolatePlan, ModuleHandle, PathSegment,
    SourceLocation, SpecHostBoundary,
};

#[derive(Default)]
struct RecordingHost {
    applied_batches: Vec<Vec<GroupAction>>,
    warnings: Vec<DiagnosticWarning>,
}

impl SpecHostBoundary for RecordingHost {
    fn apply_group_actions(&mut self, actions: &[GroupAction]) -> Result<(), HostError> {
        self.applied_batches.push(actions.to_vec());
        Ok(())
    }

    fn apply_isolate_plan(&mut self, _plan: &IsolatePlan) -> Result<(), HostError> {
        Ok(())
    }

    fn evaluate_expr(
        &mut self,
        expr: &str,
        _path: &[PathSegment],
        _location: Option<&SourceLocation>,
    ) -> Result<ConfigValue, HostError> {
        Ok(ConfigValue::String(format!("eval({expr})")))
    }

    fn import_module(
        &mut self,
        specifier: &str,
        _base_url: Option<&str>,
    ) -> Result<ModuleHandle, HostError> {
        Ok(ModuleHandle {
            id: specifier.to_owned(),
            resolved_specifier: specifier.to_owned(),
        })
    }

    fn report_warning(&mut self, warning: &DiagnosticWarning) {
        self.warnings.push(warning.clone());
    }
}

fn memory_fs_with_files(files: Vec<(&str, &str)>) -> Fs {
    let tree: BTreeMap<String, MemoryTree> = files
        .into_iter()
        .map(|(k, v)| (k.to_owned(), MemoryTree::text(v)))
        .collect();
    let mem = Arc::new(MemoryFs::new());
    mem.populate("memory:///", &tree).unwrap();
    let fs = Fs::new();
    let guard = fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>);
    std::mem::forget(guard);
    fs
}

#[test]
fn config_engine_interpolates_effective_tree_while_keeping_base_data_and_patches_raw() {
    let env = Arc::new(HashMap::from([
        ("API_TOKEN".to_owned(), "secret-token-xyz".to_owned()),
        ("HOST".to_owned(), "db.prod.local".to_owned()),
        ("PATCH_SECRET".to_owned(), "patch-secret-42".to_owned()),
    ]));

    let mut engine = ConfigEngine::new("cordis.yml").with_env(Arc::clone(&env));
    let mut host = RecordingHost::default();

    let yaml = r#"- id: svc-1
  name: echo
  config:
    token: "${API_TOKEN}"
    dsn: "postgres://${HOST}:${PORT:-5432}/app"
    literal: "$${API_TOKEN}"
    raw_block: !!raw "${UNRESOLVED_RAW}"
    expr_block: !!js "ctx.env.API_TOKEN"
"#;

    let res = engine
        .load_and_reconcile(yaml, &mut host)
        .expect("load_and_reconcile should interpolate cleanly");

    assert_eq!(host.applied_batches.len(), 1);
    let cfg = res.effective_tree[0]
        .get("config")
        .expect("config object present");
    assert_eq!(
        cfg.get("token"),
        Some(&ConfigValue::String("secret-token-xyz".into()))
    );
    assert_eq!(
        cfg.get("dsn"),
        Some(&ConfigValue::String(
            "postgres://db.prod.local:5432/app".into()
        ))
    );
    assert_eq!(
        cfg.get("literal"),
        Some(&ConfigValue::String("${API_TOKEN}".into()))
    );
    assert_eq!(
        cfg.get("raw_block"),
        Some(&ConfigValue::RawValue(Box::new(ConfigValue::String(
            "${UNRESOLVED_RAW}".into()
        ))))
    );
    assert_eq!(
        cfg.get("expr_block"),
        Some(&ConfigValue::JsExpr("ctx.env.API_TOKEN".into()))
    );

    // base_data MUST remain un-interpolated so disk write-back never leaks secrets.
    let base_cfg = engine.base_data()[0].get("config").unwrap();
    assert_eq!(
        base_cfg.get("token"),
        Some(&ConfigValue::String("${API_TOKEN}".into()))
    );

    // Patch containing `${PATCH_SECRET}` must resolve in reapply_patches_and_reconcile
    // while keeping engine.patches() un-interpolated.
    engine.set_patches(vec![PatchOptions {
        id: Some("svc-1".into()),
        overrides: OverrideMap::from(vec![(
            "config".to_owned(),
            ConfigValue::object(vec![
                (
                    "token".to_owned(),
                    ConfigValue::String("${API_TOKEN}".into()),
                ),
                (
                    "extra".to_owned(),
                    ConfigValue::String("${PATCH_SECRET}".into()),
                ),
            ]),
        )]),
        ..PatchOptions::default()
    }]);

    let patch_res = engine
        .reapply_patches_and_reconcile(&mut host)
        .expect("reapply_patches_and_reconcile should interpolate patch values");
    let patched_cfg = patch_res.effective_tree[0].get("config").unwrap();
    assert_eq!(
        patched_cfg.get("extra"),
        Some(&ConfigValue::String("patch-secret-42".into()))
    );
    // Stored patch remains raw.
    let stored_override = engine.patches()[0].overrides.get("config").unwrap();
    assert_eq!(
        stored_override.get("extra"),
        Some(&ConfigValue::String("${PATCH_SECRET}".into()))
    );

    // commit_direct must also interpolate effective_tree while keeping base_data raw.
    let raw_base = engine.base_data().to_vec();
    let commit_res = engine
        .commit_direct(raw_base, None, yaml.to_owned(), &mut host)
        .expect("commit_direct should interpolate cleanly");
    assert_eq!(
        commit_res.effective_tree[0]
            .get("config")
            .unwrap()
            .get("token"),
        Some(&ConfigValue::String("secret-token-xyz".into()))
    );
    assert_eq!(
        engine.base_data()[0].get("config").unwrap().get("token"),
        Some(&ConfigValue::String("${API_TOKEN}".into()))
    );
}

#[test]
fn config_engine_aborts_atomically_on_missing_or_empty_required_env_without_secret_leak() {
    let env = Arc::new(HashMap::from([
        (
            "KNOWN_SECRET".to_owned(),
            "do-not-leak-this-value".to_owned(),
        ),
        ("EMPTY_DB_URL".to_owned(), String::new()),
    ]));

    let mut engine = ConfigEngine::new("cordis.yml").with_env(env);
    let mut host = RecordingHost::default();

    let bad_yaml = r#"- id: svc-1
  name: echo
  config:
    ok: "${KNOWN_SECRET}"
    missing: "${MISSING_API_KEY}"
    required: "${EMPTY_DB_URL:?database url is required}"
"#;

    let err = engine
        .load_and_reconcile(bad_yaml, &mut host)
        .expect_err("missing env var must fail reconciliation");

    match &err {
        LoadReconcileError::EnvInterpolation(issues) => {
            assert_eq!(issues.len(), 2);
            assert_eq!(issues[0].key, "MISSING_API_KEY");
            assert_eq!(issues[1].key, "EMPTY_DB_URL");
            assert!(issues[1].message.contains("database url is required"));
        }
        other => panic!("expected EnvInterpolation, got {other:?}"),
    }

    let rendered = err.to_string();
    assert!(rendered.contains("MISSING_API_KEY"), "display: {rendered}");
    assert!(rendered.contains("EMPTY_DB_URL"), "display: {rendered}");
    assert!(
        rendered.contains("database url is required"),
        "display: {rendered}"
    );
    assert!(
        !rendered.contains("do-not-leak-this-value"),
        "error must never leak resolved secret values: {rendered}"
    );

    // Zero host mutations and zero engine state mutations occurred.
    assert!(host.applied_batches.is_empty());
    assert!(host.warnings.is_empty());
    assert!(engine.base_data().is_empty());
    assert!(engine.effective_tree().is_empty());
}

#[tokio::test]
async fn include_delivers_resolved_values_to_components_and_preserves_placeholders_on_disk() {
    let yaml = r#"- id: svc-1
  name: capture
  config:
    token: "${API_TOKEN}"
    endpoint: "https://${HOST:-localhost}:8443"
    literal: "$${API_TOKEN}"
    retries: 3
"#;
    let fs = memory_fs_with_files(vec![("cordis.yml", yaml)]);

    let captured: Arc<Mutex<Vec<ConfigValue>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_ref = Arc::clone(&captured);
    let components = ComponentMap::new();
    components.register(
        "capture",
        Component::with_config::<ConfigValue, _>(move |_ctx, decl| {
            let cfg = decl.get("config").cloned().unwrap_or(ConfigValue::Null);
            captured_ref.lock().unwrap().push(cfg);
            Ok(EffectOutput::None)
        })
        .with_name("capture"),
    );

    let env = Arc::new(HashMap::from([(
        "API_TOKEN".to_owned(),
        "live-secret-9876".to_owned(),
    )]));

    let include = Include::start(
        Context::new(),
        fs.clone(),
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            watch: false,
            ..IncludeConfig::default()
        }
        .with_env(env),
        components,
    )
    .await
    .expect("Include::start should succeed with resolved env vars");
    include.settle().await.unwrap();

    // Spawned component received resolved secret, default, and unescaped literal.
    let seen = captured.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0].get("token"),
        Some(&ConfigValue::String("live-secret-9876".into()))
    );
    assert_eq!(
        seen[0].get("endpoint"),
        Some(&ConfigValue::String("https://localhost:8443".into()))
    );
    assert_eq!(
        seen[0].get("literal"),
        Some(&ConfigValue::String("${API_TOKEN}".into()))
    );
    assert_eq!(seen[0].get("retries"), Some(&ConfigValue::Int(3)));

    // Mutate a non-secret sibling field and flush pending journal to disk.
    include
        .update(
            "svc-1",
            vec![(
                "label".to_owned(),
                ChangeValue::Set(ConfigValue::String("updated".into())),
            )],
            ParentTarget::Unchanged,
            None,
        )
        .expect("update should succeed");
    include.flush().await.expect("flush should persist journal");

    // Disk file MUST keep `${API_TOKEN}` intact and NEVER contain `live-secret-9876`.
    let saved = fs
        .file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .text(None)
        .await
        .unwrap();
    assert!(
        saved.contains("${API_TOKEN}"),
        "saved config must preserve placeholder: {saved}"
    );
    assert!(
        !saved.contains("live-secret-9876"),
        "saved config must never contain resolved secret: {saved}"
    );
    assert!(saved.contains("label: updated"), "saved config: {saved}");

    // Effective tree still has the resolved secret after commit_direct.
    let eff = include.effective_tree();
    assert_eq!(
        eff[0].get("config").unwrap().get("token"),
        Some(&ConfigValue::String("live-secret-9876".into()))
    );
    assert_eq!(
        eff[0].get("label"),
        Some(&ConfigValue::String("updated".into()))
    );

    // Export & re-import journal postcard to exercise rebuild_in_memory_locked.
    let journal_bytes = include.export_journal_postcard().unwrap();
    include.import_journal_postcard(&journal_bytes).unwrap();
    let eff_after_rebuild = include.effective_tree();
    assert_eq!(
        eff_after_rebuild[0].get("config").unwrap().get("token"),
        Some(&ConfigValue::String("live-secret-9876".into()))
    );

    include.dispose().await.unwrap();
}

#[tokio::test]
async fn include_resolves_overlay_env_placeholders_and_aborts_on_missing_var() {
    let base_yaml = r#"- id: svc-1
  name: capture
  config:
    token: "${BASE_TOKEN}"
    mode: "base"
"#;
    let overlay_yaml = r#"- id: svc-1
  config:
    mode: "${OVERLAY_MODE}"
"#;
    let fs = memory_fs_with_files(vec![
        ("cordis.yml", base_yaml),
        ("cordis.prod.yml", overlay_yaml),
    ]);

    let spawn_count = Arc::new(AtomicUsize::new(0));
    let spawn_count_ref = Arc::clone(&spawn_count);
    let captured: Arc<Mutex<Vec<ConfigValue>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_ref = Arc::clone(&captured);
    let components = ComponentMap::new();
    components.register(
        "capture",
        Component::with_config::<ConfigValue, _>(move |_ctx, decl| {
            spawn_count_ref.fetch_add(1, Ordering::SeqCst);
            let cfg = decl.get("config").cloned().unwrap_or(ConfigValue::Null);
            captured_ref.lock().unwrap().push(cfg);
            Ok(EffectOutput::None)
        })
        .with_name("capture"),
    );

    // 1. Missing OVERLAY_MODE aborts atomically with zero component spawns.
    let missing_env = BTreeMap::from([("BASE_TOKEN".to_owned(), "secret-base-val".to_owned())]);
    let err = match Include::start(
        Context::new(),
        fs.clone(),
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            mode: Some("prod".to_owned()),
            watch: false,
            ..IncludeConfig::default()
        }
        .with_env_btree(&missing_env),
        components.clone(),
    )
    .await
    {
        Ok(_) => panic!("missing overlay env var must fail startup"),
        Err(err) => err,
    };

    assert!(matches!(
        err,
        IncludeError::LoadReconcile(LoadReconcileError::EnvInterpolation(ref issues))
            if issues.len() == 1 && issues[0].key == "OVERLAY_MODE"
    ));
    assert!(!err.to_string().contains("secret-base-val"));
    assert_eq!(spawn_count.load(Ordering::SeqCst), 0);

    // 2. Providing both variables resolves base + overlay identically to `cordis check`.
    let full_env = BTreeMap::from([
        ("BASE_TOKEN".to_owned(), "secret-base-val".to_owned()),
        ("OVERLAY_MODE".to_owned(), "production-resolved".to_owned()),
    ]);
    let include = Include::start(
        Context::new(),
        fs,
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            mode: Some("prod".to_owned()),
            watch: false,
            ..IncludeConfig::default()
        }
        .with_env_btree(&full_env),
        components,
    )
    .await
    .expect("overlay env interpolation should succeed");
    include.settle().await.unwrap();

    assert_eq!(spawn_count.load(Ordering::SeqCst), 1);
    let seen = captured.lock().unwrap().clone();
    assert_eq!(
        seen[0].get("token"),
        Some(&ConfigValue::String("secret-base-val".into()))
    );
    assert_eq!(
        seen[0].get("mode"),
        Some(&ConfigValue::String("production-resolved".into()))
    );

    include.dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn include_prevalidates_wasm_path_resolved_from_env_placeholder() {
    use cordis_fs::LocalFs;
    use cordis_package_wasm::{WasmPluginLoader, WasmTrustPolicy};
    use url::Url;

    let tmp_dir = std::env::temp_dir().join(format!(
        "cordis-include-env-wasm-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();

    // Minimal valid WebAssembly component module matching cordis-plugin-v1 WIT.
    let wasm_bytes = wat::parse_str(
        r#"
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
"#,
    )
    .expect("valid test wasm component");

    let wasm_path = tmp_dir.join("env_echo.wasm");
    std::fs::write(&wasm_path, &wasm_bytes).unwrap();
    let canonical_wasm = std::fs::canonicalize(&wasm_path).unwrap();

    let cfg_path = tmp_dir.join("cordis.yml");
    std::fs::write(
        &cfg_path,
        "- id: wasm-1\n  name: \"${WASM_PLUGIN_PATH}\"\n  config:\n    key: \"${API_KEY}\"\n",
    )
    .unwrap();

    let fs = Fs::new();
    let guard = fs.mount("file:", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>);
    std::mem::forget(guard);

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    let env = Arc::new(HashMap::from([
        ("WASM_PLUGIN_PATH".to_owned(), "./env_echo.wasm".to_owned()),
        ("API_KEY".to_owned(), "wasm-secret-123".to_owned()),
    ]));

    let include = Include::start_with_wasm_loader(
        Context::new(),
        fs,
        IncludeConfig {
            path: Url::from_file_path(&cfg_path).unwrap().to_string(),
            watch: false,
            ..IncludeConfig::default()
        }
        .with_env(env),
        ComponentMap::new(),
        loader,
        None,
    )
    .await
    .expect("WASM path using ${WASM_PLUGIN_PATH} should prevalidate and load cleanly");
    include.settle().await.unwrap();

    assert!(include.wasm_plugins().get(&canonical_wasm).is_some());
    assert_eq!(
        include.effective_tree()[0]
            .get("config")
            .unwrap()
            .get("key"),
        Some(&ConfigValue::String("wasm-secret-123".into()))
    );

    include.dispose().await.unwrap();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
