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
use cordis_include::{
    DiagnosticWarning, GroupAction, HostError, IsolatePlan, ModuleHandle, SourceLocation,
    SpecHostBoundary,
};
use cordis_spec::{ConfigValue, PathSegment};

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

#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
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

#[tokio::test]
async fn include_create_and_update_interpolate_env_and_persist_placeholders_secret_safely() {
    let yaml = r#"- id: svc-1
  name: capture
  config:
    token: "${BASE_TOKEN}"
"#;
    let fs = memory_fs_with_files(vec![("cordis.yml", yaml)]);

    let captured: Arc<Mutex<Vec<(String, ConfigValue)>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_ref = Arc::clone(&captured);
    let components = ComponentMap::new();
    components.register(
        "capture",
        Component::with_config::<ConfigValue, _>(move |_ctx, decl| {
            let id = decl.spec_id().unwrap_or_default().to_owned();
            let cfg = decl.get("config").cloned().unwrap_or(ConfigValue::Null);
            captured_ref.lock().unwrap().push((id, cfg));
            Ok(EffectOutput::None)
        })
        .with_name("capture"),
    );

    let env = Arc::new(HashMap::from([
        ("BASE_TOKEN".to_owned(), "secret-base-1".to_owned()),
        ("CREATE_TOKEN".to_owned(), "secret-create-2".to_owned()),
        ("NESTED_SECRET".to_owned(), "secret-nested-3".to_owned()),
        ("UPDATE_TOKEN".to_owned(), "secret-update-4".to_owned()),
    ]));

    let ctx = Context::new();
    let include = Include::start(
        ctx.clone(),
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
    .expect("Include::start should succeed");
    include.settle().await.unwrap();

    // Incremental create with `${VAR}`, `${VAR:-default}`, `$${LITERAL}`, nested object/array,
    // `!!raw`, and `!!js` must interpolate immediately before flush().
    include
        .create(
            "svc-2",
            vec![
                (
                    "name".to_owned(),
                    ChangeValue::Set(ConfigValue::String("capture".into())),
                ),
                (
                    "config".to_owned(),
                    ChangeValue::Set(ConfigValue::object(vec![
                        (
                            "token".to_owned(),
                            ConfigValue::String("${CREATE_TOKEN}".into()),
                        ),
                        (
                            "endpoint".to_owned(),
                            ConfigValue::String("https://${HOST:-fallback.local}:443".into()),
                        ),
                        (
                            "literal".to_owned(),
                            ConfigValue::String("$${CREATE_TOKEN}".into()),
                        ),
                        (
                            "nested".to_owned(),
                            ConfigValue::object(vec![(
                                "items".to_owned(),
                                ConfigValue::Array(vec![ConfigValue::String(
                                    "bearer ${NESTED_SECRET}".into(),
                                )]),
                            )]),
                        ),
                        (
                            "raw_block".to_owned(),
                            ConfigValue::RawValue(Box::new(ConfigValue::String(
                                "${UNRESOLVED_RAW}".into(),
                            ))),
                        ),
                        (
                            "expr_block".to_owned(),
                            ConfigValue::JsExpr("ctx.env.CREATE_TOKEN".into()),
                        ),
                    ])),
                ),
            ],
            ParentTarget::Root,
            None,
        )
        .expect("Include::create should interpolate env vars");

    // Incremental update on existing entry must also interpolate immediately before flush().
    include
        .update(
            "svc-1",
            vec![(
                "config".to_owned(),
                ChangeValue::Set(ConfigValue::object(vec![
                    (
                        "token".to_owned(),
                        ConfigValue::String("${UPDATE_TOKEN}".into()),
                    ),
                    (
                        "tags".to_owned(),
                        ConfigValue::Array(vec![ConfigValue::String("${NESTED_SECRET}".into())]),
                    ),
                ])),
            )],
            ParentTarget::Unchanged,
            None,
        )
        .expect("Include::update should interpolate env vars");

    // Verify effective_tree() is already interpolated BEFORE flush().
    let eff_before_flush = include.effective_tree();
    let svc1_cfg = eff_before_flush
        .iter()
        .find(|e| e.spec_id() == Some("svc-1"))
        .unwrap()
        .get("config")
        .unwrap();
    assert_eq!(
        svc1_cfg.get("token"),
        Some(&ConfigValue::String("secret-update-4".into()))
    );
    assert_eq!(
        svc1_cfg.get("tags"),
        Some(&ConfigValue::Array(vec![ConfigValue::String(
            "secret-nested-3".into()
        )]))
    );

    let svc2_cfg = eff_before_flush
        .iter()
        .find(|e| e.spec_id() == Some("svc-2"))
        .unwrap()
        .get("config")
        .unwrap();
    assert_eq!(
        svc2_cfg.get("token"),
        Some(&ConfigValue::String("secret-create-2".into()))
    );
    assert_eq!(
        svc2_cfg.get("endpoint"),
        Some(&ConfigValue::String("https://fallback.local:443".into()))
    );
    assert_eq!(
        svc2_cfg.get("literal"),
        Some(&ConfigValue::String("${CREATE_TOKEN}".into()))
    );
    assert_eq!(
        svc2_cfg.get("nested").unwrap().get("items"),
        Some(&ConfigValue::Array(vec![ConfigValue::String(
            "bearer secret-nested-3".into()
        )]))
    );
    assert_eq!(
        svc2_cfg.get("raw_block"),
        Some(&ConfigValue::RawValue(Box::new(ConfigValue::String(
            "${UNRESOLVED_RAW}".into()
        ))))
    );
    assert_eq!(
        svc2_cfg.get("expr_block"),
        Some(&ConfigValue::JsExpr("ctx.env.CREATE_TOKEN".into()))
    );

    // Let live components observe the incremental actions before flush().
    ctx.tick().await;
    let seen_before_flush = captured.lock().unwrap().clone();
    assert!(
        seen_before_flush.iter().any(|(id, cfg)| id == "svc-2"
            && cfg.get("token") == Some(&ConfigValue::String("secret-create-2".into()))),
        "live component must receive resolved secret on incremental create before flush: {seen_before_flush:?}"
    );
    assert!(
        seen_before_flush.iter().any(|(id, cfg)| id == "svc-1"
            && cfg.get("token") == Some(&ConfigValue::String("secret-update-4".into()))),
        "live component must receive resolved secret on incremental update before flush: {seen_before_flush:?}"
    );

    // Flush to disk and confirm raw placeholders are persisted without leaking secrets.
    include
        .flush()
        .await
        .expect("flush should persist raw placeholders");
    let saved = fs
        .file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .text(None)
        .await
        .unwrap();
    assert!(saved.contains("${CREATE_TOKEN}"), "saved: {saved}");
    assert!(saved.contains("${NESTED_SECRET}"), "saved: {saved}");
    assert!(saved.contains("${UPDATE_TOKEN}"), "saved: {saved}");
    assert!(saved.contains("${HOST:-fallback.local}"), "saved: {saved}");
    assert!(saved.contains("$${CREATE_TOKEN}"), "saved: {saved}");
    for secret in [
        "secret-base-1",
        "secret-create-2",
        "secret-nested-3",
        "secret-update-4",
    ] {
        assert!(
            !saved.contains(secret),
            "saved config must never leak resolved secret {secret}: {saved}"
        );
    }

    // Effective tree still holds resolved values after flush().
    let eff_after_flush = include.effective_tree();
    assert_eq!(
        eff_after_flush
            .iter()
            .find(|e| e.spec_id() == Some("svc-2"))
            .unwrap()
            .get("config")
            .unwrap()
            .get("token"),
        Some(&ConfigValue::String("secret-create-2".into()))
    );

    include.dispose().await.unwrap();
}

#[tokio::test]
async fn include_create_and_update_reject_unresolved_env_without_mutating_state_or_leaking_secrets()
{
    let yaml = r#"- id: svc-1
  name: capture
  config:
    token: "${KNOWN_SECRET}"
"#;
    let fs = memory_fs_with_files(vec![("cordis.yml", yaml)]);

    let spawn_count = Arc::new(AtomicUsize::new(0));
    let spawn_count_ref = Arc::clone(&spawn_count);
    let components = ComponentMap::new();
    components.register(
        "capture",
        Component::with_config::<ConfigValue, _>(move |_ctx, _decl| {
            spawn_count_ref.fetch_add(1, Ordering::SeqCst);
            Ok(EffectOutput::None)
        })
        .with_name("capture"),
    );

    let env = Arc::new(HashMap::from([(
        "KNOWN_SECRET".to_owned(),
        "super-secret-do-not-leak".to_owned(),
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
    .expect("Include::start should succeed");
    include.settle().await.unwrap();
    let tree_before = include.effective_tree();
    assert_eq!(spawn_count.load(Ordering::SeqCst), 1);

    // 1. Unresolved placeholder in nested create value must fail immediately.
    let create_err = include
        .create(
            "svc-bad",
            vec![
                (
                    "name".to_owned(),
                    ChangeValue::Set(ConfigValue::String("capture".into())),
                ),
                (
                    "config".to_owned(),
                    ChangeValue::Set(ConfigValue::object(vec![
                        (
                            "ok".to_owned(),
                            ConfigValue::String("${KNOWN_SECRET}".into()),
                        ),
                        (
                            "nested".to_owned(),
                            ConfigValue::object(vec![(
                                "items".to_owned(),
                                ConfigValue::Array(vec![ConfigValue::String(
                                    "${MISSING_CREATE_VAR}".into(),
                                )]),
                            )]),
                        ),
                    ])),
                ),
            ],
            ParentTarget::Root,
            None,
        )
        .expect_err("create with missing env var must fail");

    match &create_err {
        IncludeError::LoadReconcile(LoadReconcileError::EnvInterpolation(issues)) => {
            assert_eq!(issues.len(), 1);
            assert_eq!(issues[0].key, "MISSING_CREATE_VAR");
            assert_eq!(
                issues[0].path,
                vec![
                    PathSegment::Key("config".into()),
                    PathSegment::Key("nested".into()),
                    PathSegment::Key("items".into()),
                    PathSegment::Index(0),
                ]
            );
        }
        other => panic!("expected EnvInterpolation error, got {other:?}"),
    }
    assert!(
        !create_err.to_string().contains("super-secret-do-not-leak"),
        "error must not leak resolved secrets: {create_err}"
    );
    assert_eq!(include.effective_tree(), tree_before);
    assert!(!include.has_pending_write());
    assert!(include.engine_snapshot().2.is_empty());
    assert_eq!(spawn_count.load(Ordering::SeqCst), 1);

    // 2. Unresolved placeholder in update must also fail immediately without mutating state.
    let update_err = include
        .update(
            "svc-1",
            vec![(
                "config".to_owned(),
                ChangeValue::Set(ConfigValue::object(vec![
                    (
                        "ok".to_owned(),
                        ConfigValue::String("${KNOWN_SECRET}".into()),
                    ),
                    (
                        "missing".to_owned(),
                        ConfigValue::String("${MISSING_UPDATE_VAR:?token required}".into()),
                    ),
                ])),
            )],
            ParentTarget::Unchanged,
            None,
        )
        .expect_err("update with missing env var must fail");

    match &update_err {
        IncludeError::LoadReconcile(LoadReconcileError::EnvInterpolation(issues)) => {
            assert_eq!(issues.len(), 1);
            assert_eq!(issues[0].key, "MISSING_UPDATE_VAR");
            assert!(issues[0].message.contains("token required"));
            assert_eq!(
                issues[0].path,
                vec![
                    PathSegment::Key("config".into()),
                    PathSegment::Key("missing".into()),
                ]
            );
        }
        other => panic!("expected EnvInterpolation error, got {other:?}"),
    }
    assert!(!update_err.to_string().contains("super-secret-do-not-leak"));
    assert_eq!(include.effective_tree(), tree_before);
    assert!(!include.has_pending_write());
    assert!(include.engine_snapshot().2.is_empty());

    // Disk file remains untouched.
    let saved = fs
        .file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .text(None)
        .await
        .unwrap();
    assert_eq!(saved, yaml);

    include.dispose().await.unwrap();
}

#[tokio::test]
async fn include_fallback_rebuild_error_resyncs_active_tree_to_live_group() {
    let yaml = r#"- id: svc-1
  name: capture
  config:
    token: "${API_TOKEN}"
- id: g1
  name: "@cordisjs/group"
  config: !!raw
    - id: child-1
      name: capture
      config:
        label: initial
"#;
    let fs = memory_fs_with_files(vec![("cordis.yml", yaml)]);

    let components = ComponentMap::new();
    components.register(
        "capture",
        Component::with_config::<ConfigValue, _>(|_ctx, _decl| Ok(EffectOutput::None))
            .with_name("capture"),
    );

    let env = Arc::new(HashMap::from([(
        "API_TOKEN".to_owned(),
        "live-secret".to_owned(),
    )]));

    let include = Include::start(
        Context::new(),
        fs,
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            watch: false,
            ..IncludeConfig::default()
        }
        .with_env(env),
        components,
    )
    .await
    .expect("Include::start should succeed");
    include.settle().await.unwrap();
    let tree_before = include.effective_tree();

    // Remove API_TOKEN so a full rebuild_in_memory_locked will fail during interpolate_tree.
    include.set_env(Arc::new(HashMap::new()));

    // Updating `g1` with a nested member sharing id `"g1"` mutates `active_tree` in place
    // before `apply_update_existing` hits `IncrementalOutcome::Fallback`.
    let err = include
        .update(
            "g1",
            vec![(
                "config".to_owned(),
                ChangeValue::Set(ConfigValue::RawValue(Box::new(ConfigValue::Array(vec![
                    ConfigValue::object(vec![
                        ("id".to_owned(), ConfigValue::String("g1".into())),
                        ("name".to_owned(), ConfigValue::String("capture".into())),
                        (
                            "config".to_owned(),
                            ConfigValue::object(vec![(
                                "label".to_owned(),
                                ConfigValue::String("corrupted-before-fallback".into()),
                            )]),
                        ),
                    ]),
                ])))),
            )],
            ParentTarget::Unchanged,
            None,
        )
        .expect_err("fallback rebuild must fail when API_TOKEN is missing");

    assert!(matches!(
        err,
        IncludeError::LoadReconcile(LoadReconcileError::EnvInterpolation(ref issues))
            if issues.len() == 1 && issues[0].key == "API_TOKEN"
    ));

    // `active_tree` MUST be resynced to the live group config rather than keeping the partial mutation.
    assert_eq!(include.effective_tree(), tree_before);
    assert!(include.engine_snapshot().2.is_empty());
    assert!(!include.has_pending_write());

    include.dispose().await.unwrap();
}

#[tokio::test]
async fn include_flush_validates_interpolation_before_disk_write_and_restores_journal() {
    let yaml = r#"- id: svc-1
  name: capture
  config:
    token: "${BASE_TOKEN}"
"#;
    let fs = memory_fs_with_files(vec![("cordis.yml", yaml)]);

    let components = ComponentMap::new();
    components.register(
        "capture",
        Component::with_config::<ConfigValue, _>(|_ctx, _decl| Ok(EffectOutput::None))
            .with_name("capture"),
    );

    let full_env = Arc::new(HashMap::from([
        ("BASE_TOKEN".to_owned(), "secret-base".to_owned()),
        ("NEW_TOKEN".to_owned(), "secret-new".to_owned()),
    ]));

    let include = Include::start(
        Context::new(),
        fs.clone(),
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            watch: false,
            ..IncludeConfig::default()
        }
        .with_env(Arc::clone(&full_env)),
        components,
    )
    .await
    .expect("Include::start should succeed");
    include.settle().await.unwrap();

    let digest_before = include.cached_digest();

    // Create succeeds while NEW_TOKEN is present, storing raw `${NEW_TOKEN}` in the journal.
    include
        .create(
            "svc-2",
            vec![
                (
                    "name".to_owned(),
                    ChangeValue::Set(ConfigValue::String("capture".into())),
                ),
                (
                    "config".to_owned(),
                    ChangeValue::Set(ConfigValue::object(vec![(
                        "token".to_owned(),
                        ConfigValue::String("${NEW_TOKEN}".into()),
                    )])),
                ),
            ],
            ParentTarget::Root,
            None,
        )
        .expect("create should succeed with NEW_TOKEN set");
    assert!(include.has_pending_write());

    // Remove NEW_TOKEN before flush() so pre-write interpolation validation must abort.
    include.set_env(Arc::new(HashMap::from([(
        "BASE_TOKEN".to_owned(),
        "secret-base".to_owned(),
    )])));

    let flush_err = include
        .flush()
        .await
        .expect_err("flush must fail before writing to disk when NEW_TOKEN is missing");
    assert!(matches!(
        flush_err,
        IncludeError::LoadReconcile(LoadReconcileError::EnvInterpolation(ref issues))
            if issues.len() == 1 && issues[0].key == "NEW_TOKEN"
    ));

    // Disk file, cached digest, and pending journal batch MUST all be preserved intact.
    let disk_after_failed_flush = fs
        .file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .text(None)
        .await
        .unwrap();
    assert_eq!(disk_after_failed_flush, yaml);
    assert_eq!(include.cached_digest(), digest_before);
    assert!(include.has_pending_write());
    assert!(
        include.engine_snapshot().2.get("svc-2").is_some(),
        "journal batch must be restored after pre-flush validation failure"
    );

    // Restoring NEW_TOKEN allows the preserved journal batch to flush cleanly and secret-safely.
    include.set_env(full_env);
    include
        .flush()
        .await
        .expect("flush should succeed once NEW_TOKEN is restored");

    let disk_after_retry = fs
        .file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .text(None)
        .await
        .unwrap();
    assert!(
        disk_after_retry.contains("id: svc-2"),
        "disk: {disk_after_retry}"
    );
    assert!(
        disk_after_retry.contains("${NEW_TOKEN}"),
        "disk: {disk_after_retry}"
    );
    assert!(
        !disk_after_retry.contains("secret-new"),
        "disk: {disk_after_retry}"
    );
    assert!(
        !disk_after_retry.contains("secret-base"),
        "disk: {disk_after_retry}"
    );
    assert!(!include.has_pending_write());

    include.dispose().await.unwrap();
}

#[tokio::test]
async fn include_refresh_with_env_reinterpolates_unchanged_yaml_and_rolls_back_on_missing_var() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "cordis-include-env-refresh-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let config_path = dir.join("cordis.yml");
    let yaml = r#"- id: svc-1
  name: echo
  config:
    endpoint: "${API_URL}"
    token: "${REQUIRED_TOKEN:?token is required}"
    port: "${PORT:-8080}"
"#;
    std::fs::write(&config_path, yaml).unwrap();

    let local_fs = Arc::new(cordis_fs::local::LocalFs::new());
    let fs = Fs::new();
    let _mount = fs
        .mount("file:///", local_fs as Arc<dyn FsProvider>)
        .unwrap();

    let seen_configs: Arc<Mutex<Vec<ConfigValue>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_configs);
    let components = ComponentMap::new();
    components.register(
        "echo",
        Component::with_config::<ConfigValue, _>(move |_ctx, cfg| {
            seen_clone.lock().unwrap().push((*cfg).clone());
            Ok(EffectOutput::None)
        }),
    );

    let env_v1 = Arc::new(HashMap::from([
        ("API_URL".to_owned(), "https://v1.example.com".to_owned()),
        ("REQUIRED_TOKEN".to_owned(), "secret-token-v1".to_owned()),
    ]));

    let config_url = url::Url::from_file_path(&config_path).unwrap();
    let ctx = Context::new();
    let include = Include::start(
        ctx,
        fs,
        IncludeConfig {
            path: config_url.as_str().to_owned(),
            watch: false,
            env: Some(Arc::clone(&env_v1)),
            ..IncludeConfig::default()
        },
        components,
    )
    .await
    .expect("initial Include::start should succeed");
    include.settle().await.unwrap();

    let digest_before = include.cached_digest();
    assert_eq!(
        include.effective_tree()[0]
            .get("config")
            .unwrap()
            .get("endpoint"),
        Some(&ConfigValue::String("https://v1.example.com".into()))
    );
    assert_eq!(
        include.effective_tree()[0]
            .get("config")
            .unwrap()
            .get("port"),
        Some(&ConfigValue::String("8080".into()))
    );

    // Refresh with v2 env WITHOUT modifying cordis.yml on disk: digest short-circuit must be bypassed.
    let env_v2 = Arc::new(HashMap::from([
        ("API_URL".to_owned(), "https://v2.example.com".to_owned()),
        ("REQUIRED_TOKEN".to_owned(), "secret-token-v2".to_owned()),
        ("PORT".to_owned(), "9090".to_owned()),
    ]));
    include
        .refresh_with_env(Arc::clone(&env_v2))
        .await
        .expect("refresh_with_env should re-interpolate unchanged YAML");
    include.settle().await.unwrap();

    assert_eq!(include.cached_digest(), digest_before);
    let cfg_v2 = include.effective_tree()[0].get("config").unwrap().clone();
    assert_eq!(
        cfg_v2.get("endpoint"),
        Some(&ConfigValue::String("https://v2.example.com".into()))
    );
    assert_eq!(
        cfg_v2.get("token"),
        Some(&ConfigValue::String("secret-token-v2".into()))
    );
    assert_eq!(
        cfg_v2.get("port"),
        Some(&ConfigValue::String("9090".into()))
    );

    // Refresh with a broken env missing REQUIRED_TOKEN: must fail, roll back env to v2,
    // and keep the last valid active configuration tree intact without leaking secret values.
    let env_broken = Arc::new(HashMap::from([(
        "API_URL".to_owned(),
        "https://broken-secret-value.example.com".to_owned(),
    )]));
    let err = include
        .refresh_with_env(env_broken)
        .await
        .expect_err("refresh_with_env must fail when REQUIRED_TOKEN is missing");
    assert!(matches!(
        err,
        IncludeError::LoadReconcile(LoadReconcileError::EnvInterpolation(ref issues))
            if issues.len() == 1 && issues[0].key == "REQUIRED_TOKEN"
    ));
    assert!(
        !err.to_string().contains("broken-secret-value"),
        "error message must not leak secret values: {err}"
    );
    assert_eq!(
        include
            .env_snapshot()
            .get("REQUIRED_TOKEN")
            .map(String::as_str),
        Some("secret-token-v2"),
        "previous env snapshot must be rolled back in memory"
    );
    assert_eq!(
        include.effective_tree()[0]
            .get("config")
            .unwrap()
            .get("endpoint"),
        Some(&ConfigValue::String("https://v2.example.com".into())),
        "active config tree must stay at last valid v2 state"
    );

    // Subsequent valid refresh recovers cleanly.
    let env_v3 = Arc::new(HashMap::from([
        ("API_URL".to_owned(), "https://v3.example.com".to_owned()),
        ("REQUIRED_TOKEN".to_owned(), "secret-token-v3".to_owned()),
    ]));
    include
        .refresh_with_env(env_v3)
        .await
        .expect("refresh_with_env should recover on valid env");
    include.settle().await.unwrap();
    let cfg_v3 = include.effective_tree()[0].get("config").unwrap().clone();
    assert_eq!(
        cfg_v3.get("endpoint"),
        Some(&ConfigValue::String("https://v3.example.com".into()))
    );
    assert_eq!(
        cfg_v3.get("port"),
        Some(&ConfigValue::String("8080".into())),
        "removed PORT key should fall back to default"
    );

    include.dispose().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
