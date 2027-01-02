use crate::common::{TestProject, assert_err_contains, boot_runtime, no_env_opts, ps};
use cordis_cli::{
  CliArgValue, CliExecuteEvent, CliService, ComponentMap, InMemorySqlLimits, Include, IncludeConfig, NativeRuntime, WorkerConfig, parse_yaml, register_cli_service, sql_store_with_limits,
  validate_builtin_service_config,
};
use cordis_core::{Component, Context, EffectOutput, Fiber, FiberSnapshot};
use cordis_fs::{Fs, LocalFs};
use cordis_logger::LoggerService;
use cordis_package_wasm::SqlValue;
use cordis_spec::ConfigValue;
use std::path::Path;
use std::sync::{Arc, Mutex};
use url::Url;

#[cfg(feature = "hmr")]
use crate::common::{PluginVersion, allow_unsigned_wasm_loader, build_static_plugin_wasm};
#[cfg(feature = "hmr")]
use cordis_cli::{HmrConfig, ReloadEvent, WasmHmr};
#[cfg(feature = "hmr")]
use cordis_package_wasm::{CompileOptions, ComponentOptions, WasmManifestDependency, WasmPluginConfig, WasmPluginManifest, WasmSource, encode_postcard};
#[cfg(feature = "hmr")]
use std::time::Duration;

fn local_fs_for(_dir: &Path) -> Fs {
  let fs = Fs::new();
  std::mem::forget(fs.mount("file:", Arc::new(LocalFs::new())).expect("mount local fs"));
  fs
}

fn include_cfg(path: &Path) -> IncludeConfig {
  IncludeConfig { path: Url::from_file_path(path).expect("file url").to_string(), ..IncludeConfig::default() }
}

// ============================================================================
// Item 1 (460be64b): Include & group tree validation, cycle detection,
// and self-disable persistence
// ============================================================================

#[tokio::test]
async fn group_non_array_config_rejected_on_startup_and_reload() {
  let dir = TestProject::new("group-non-array");
  let fs = local_fs_for(dir.path());
  let cfg_path = dir.write_file("cordis.yml", "- name: \"@cordisjs/group\"\n  id: bad_group\n  config:\n    not: an-array\n");
  let ctx = Context::new();
  assert_err_contains(Include::start(ctx.clone(), fs.clone(), include_cfg(&cfg_path), ComponentMap::new()).await, "group config must be an array");

  // Start with a valid group, then reload with a non-array group config.
  dir.write_file("cordis.yml", "- name: \"@cordisjs/group\"\n  id: g1\n  config: []\n");
  let inc2 = Include::start(ctx.clone(), fs, include_cfg(&cfg_path), ComponentMap::new()).await.unwrap();

  dir.write_file("cordis.yml", "- name: \"@cordisjs/group\"\n  id: g1\n  config: \"scalar-not-array\"\n");
  assert_err_contains(inc2.refresh().await, "group config must be an array");

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn duplicate_plugin_and_group_ids_rejected_on_startup_and_reload() {
  let dir = TestProject::new("dup-ids-startup-reload");
  let fs = local_fs_for(dir.path());
  let comps = ComponentMap::new();
  comps.register("test:noop", Component::new(|_ctx| Ok(EffectOutput::None)));

  // Duplicate top-level IDs on startup.
  let dup_top = dir.write_file("dup-top.yml", "- name: test:noop\n  id: same\n- name: test:noop\n  id: same\n");
  let ctx1 = Context::new();
  assert_err_contains(Include::start(ctx1.clone(), fs.clone(), include_cfg(&dup_top), comps.clone()).await, "duplicate id");
  ctx1.fiber().dispose().await.unwrap();

  // Duplicate sibling IDs inside a nested @cordisjs/group on startup.
  let dup_nested = dir.write_file("dup-nested.yml", "- name: \"@cordisjs/group\"\n  id: g1\n  config:\n    - name: test:noop\n      id: dup\n    - name: test:noop\n      id: dup\n");
  let ctx2 = Context::new();
  assert_err_contains(Include::start(ctx2.clone(), fs.clone(), include_cfg(&dup_nested), comps.clone()).await, "duplicate id");
  ctx2.fiber().dispose().await.unwrap();

  // Valid startup, then reload introducing duplicate sibling IDs in a nested group.
  let reload_cfg = dir.write_file("reload.yml", "- name: \"@cordisjs/group\"\n  id: g1\n  config:\n    - name: test:noop\n      id: one\n    - name: test:noop\n      id: two\n");
  let ctx3 = Context::new();
  let inc3 = Include::start(ctx3.clone(), fs, include_cfg(&reload_cfg), comps).await.unwrap();

  dir.write_file("reload.yml", "- name: \"@cordisjs/group\"\n  id: g1\n  config:\n    - name: test:noop\n      id: one\n    - name: test:noop\n      id: one\n");
  assert_err_contains(inc3.refresh().await, "duplicate id");
  ctx3.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn circular_include_graph_detected_and_fails_cleanly() {
  let dir = TestProject::new("circular-include");
  let logger_svc = LoggerService::with_buffer_capacity(64);
  let logger = logger_svc.logger("test");

  // Two-node cycle: a.yml -> b.yml -> a.yml.
  let a_path = dir.write_file("a.yml", "- name: \"@cordisjs/include\"\n  id: inc_b\n  config:\n    path: b.yml\n");
  dir.write_file("b.yml", "- name: \"@cordisjs/include\"\n  id: inc_a\n  config:\n    path: a.yml\n");
  let cfg1 = WorkerConfig { path: ps(&a_path), env: no_env_opts(), ..WorkerConfig::default() };
  let rt1 = NativeRuntime::boot(&cfg1, &logger, Default::default()).await.unwrap();
  rt1.include().settle().await.unwrap();
  let logs1: Vec<String> = logger_svc.history().into_iter().map(|m| format!("{m:?}")).collect();
  assert!(logs1.iter().any(|m| m.contains("circular include detected")), "expected circular include error for a.yml -> b.yml -> a.yml, got: {logs1:?}");
  rt1.shutdown().await;

  // Self-cycle: self.yml -> self.yml fails boot directly during top-level settle.
  let self_path = dir.write_file("self.yml", "- name: \"@cordisjs/include\"\n  id: inc_self\n  config:\n    path: self.yml\n");
  let cfg2 = WorkerConfig { path: ps(&self_path), env: no_env_opts(), ..WorkerConfig::default() };
  assert_err_contains(NativeRuntime::boot(&cfg2, &logger, Default::default()).await, "circular include detected");
}

#[tokio::test]
async fn inner_fiber_self_disposal_persists_disabled_state() {
  let dir = TestProject::new("self-disable-persist");
  let fs = local_fs_for(dir.path());
  let cfg_path = dir.write_file("cordis.yml", "- name: test:self_disposer\n  id: worker_a\n- name: test:stay_alive\n  id: worker_b\n");
  let captured_fiber: Arc<Mutex<Option<Fiber>>> = Arc::new(Mutex::new(None));
  let captured_ref = Arc::clone(&captured_fiber);

  let comps = ComponentMap::new();
  comps.register(
    "test:self_disposer",
    Component::new(move |ctx| {
      *captured_ref.lock().unwrap() = Some(ctx.fiber().clone());
      Ok(EffectOutput::None)
    }),
  );
  comps.register("test:stay_alive", Component::new(|_ctx| Ok(EffectOutput::None)));

  let ctx = Context::new();
  let inc = Include::start(ctx.clone(), fs, include_cfg(&cfg_path), comps).await.unwrap();
  inc.settle().await.unwrap();

  // Subscribe to reload revisions before self-disposing so we deterministically wait for persistence.
  let mut reload_rx = inc.subscribe_reload();

  // Self-dispose worker_a while the controller is still live.
  let inner = captured_fiber.lock().unwrap().take().expect("worker_a fiber must be captured");
  inner.dispose().await.unwrap();
  assert_eq!(inner.snapshot(), FiberSnapshot::Disposed);

  // Deterministically await the persisted disabled=true update (zero sleeps).
  reload_rx.changed().await.unwrap();
  inc.flush().await.unwrap();

  // Declaration disabled state is persisted in effective_tree and on disk.
  let tree = inc.effective_tree();
  let worker_a = tree.iter().find(|d| d.get("id").and_then(ConfigValue::as_str) == Some("worker_a")).expect("worker_a decl");
  let worker_b = tree.iter().find(|d| d.get("id").and_then(ConfigValue::as_str) == Some("worker_b")).expect("worker_b decl");
  assert_eq!(worker_a.get("disabled").and_then(ConfigValue::as_bool), Some(true), "self-disposed inner fiber must persist disabled=true");
  assert_ne!(worker_b.get("disabled").and_then(ConfigValue::as_bool), Some(true), "sibling fiber must remain enabled");

  let disk_yaml = std::fs::read_to_string(&cfg_path).unwrap();
  assert!(disk_yaml.contains("disabled: true"), "expected disabled: true persisted to disk, got:\n{disk_yaml}");

  // Controller-initiated disposal of the root must NOT mark worker_b as disabled.
  ctx.fiber().dispose().await.unwrap();
  let disk_yaml_after = std::fs::read_to_string(&cfg_path).unwrap();
  let parsed = parse_yaml(&disk_yaml_after).value;
  let items = parsed.as_array().expect("root yaml array");
  let b_entry = items.iter().find(|v| v.get("id").and_then(ConfigValue::as_str) == Some("worker_b")).expect("worker_b entry on disk");
  assert_ne!(b_entry.get("disabled").and_then(ConfigValue::as_bool), Some(true), "controller shutdown must not persist disabled=true for worker_b");
}

// ============================================================================
// Item 2 (ae841355): In-memory SQL concurrent schemaless overlay preservation
// and equality index
// ============================================================================

#[tokio::test]
async fn in_memory_sql_concurrent_schemaless_delete_preserves_staged_appended_rows() {
  let store = sql_store_with_limits(InMemorySqlLimits::default());
  let conn = store.open("app").await.unwrap();

  // Create a schemaless table via direct INSERT (no CREATE TABLE).
  store.execute(&conn, "INSERT INTO logs VALUES (1, 'base')", &[]).await.unwrap();

  // Tx1 stages an Appended row on the schemaless table.
  let tx1 = store.begin(&conn).await.unwrap();
  store.tx_execute(&tx1, "INSERT INTO logs VALUES (2, 'staged')", &[]).await.unwrap();

  // Concurrent auto-commit deletes all rows from the base schemaless table.
  let del = store.execute(&conn, "DELETE FROM logs", &[]).await.unwrap();
  assert_eq!(del.rows_affected, 1);

  // `get_view` (tx_query) must still see Tx1's staged Appended row.
  let view = store.tx_query(&tx1, "SELECT * FROM logs", &[]).await.unwrap();
  assert_eq!(view.rows.len(), 1);
  assert_eq!(view.rows[0], vec![SqlValue::S64(2), SqlValue::Text("staged".into())]);

  // `get_table_mut` (tx_execute INSERT) must also preserve the staged Appended row.
  store.tx_execute(&tx1, "INSERT INTO logs VALUES (3, 'staged2')", &[]).await.unwrap();

  let view_after = store.tx_query(&tx1, "SELECT * FROM logs", &[]).await.unwrap();
  assert_eq!(view_after.rows.len(), 2);
  assert_eq!(view_after.rows[0][0], SqlValue::S64(2));
  assert_eq!(view_after.rows[1][0], SqlValue::S64(3));

  store.commit(&tx1).await.unwrap();
  let committed = store.query(&conn, "SELECT * FROM logs", &[]).await.unwrap();
  assert_eq!(committed.rows.len(), 2);
  assert_eq!(committed.rows[0][0], SqlValue::S64(2));
  assert_eq!(committed.rows[1][0], SqlValue::S64(3));
}

#[tokio::test]
async fn in_memory_sql_equality_index_correctness_and_scale() {
  let store = sql_store_with_limits(InMemorySqlLimits::default());
  let conn = store.open("idx_db").await.unwrap();
  store.execute(&conn, "CREATE TABLE items (id INTEGER, grp TEXT, flag BOOLEAN, score REAL)", &[]).await.unwrap();

  // Duplicates, -0.0 / 0.0 float canonicalization, NULL handling, and insertion order preservation.
  store.execute(&conn, "INSERT INTO items VALUES (1, 'a', true, -0.0)", &[]).await.unwrap();
  store.execute(&conn, "INSERT INTO items VALUES (2, 'a', false, 0.0)", &[]).await.unwrap();
  store.execute(&conn, "INSERT INTO items VALUES (3, 'b', true, 1.5)", &[]).await.unwrap();
  store.execute(&conn, "INSERT INTO items VALUES (4, NULL, true, 2.5)", &[]).await.unwrap();

  // Equality lookup on duplicate key preserves insertion order.
  let grp_a = store.query(&conn, "SELECT * FROM items WHERE grp = 'a'", &[]).await.unwrap();
  assert_eq!(grp_a.rows.len(), 2);
  assert_eq!(grp_a.rows[0][0], SqlValue::S64(1));
  assert_eq!(grp_a.rows[1][0], SqlValue::S64(2));

  // -0.0 and 0.0 match each other through the float equality index.
  let zeros = store.query(&conn, "SELECT * FROM items WHERE score = 0.0", &[]).await.unwrap();
  assert_eq!(zeros.rows.len(), 2);
  assert_eq!(zeros.rows[0][0], SqlValue::S64(1));
  assert_eq!(zeros.rows[1][0], SqlValue::S64(2));

  // Multi-predicate AND narrows using equality index + remaining filter.
  let narrow = store.query(&conn, "SELECT * FROM items WHERE grp = 'a' AND flag = false", &[]).await.unwrap();
  assert_eq!(narrow.rows.len(), 1);
  assert_eq!(narrow.rows[0][0], SqlValue::S64(2));

  // Indexed DELETE removes matching rows and updates index cleanly.
  let deleted = store.execute(&conn, "DELETE FROM items WHERE grp = 'a'", &[]).await.unwrap();
  assert_eq!(deleted.rows_affected, 2);
  let grp_a_after = store.query(&conn, "SELECT * FROM items WHERE grp = 'a'", &[]).await.unwrap();
  assert!(grp_a_after.rows.is_empty());

  // Scale test: 3,000 rows + 1,000 indexed lookups + 2,000 indexed deletes (triggering compaction).
  store.execute(&conn, "CREATE TABLE bench (k INTEGER, tag TEXT)", &[]).await.unwrap();
  for i in 0..3_000_i64 {
    store.execute(&conn, "INSERT INTO bench VALUES (?, ?)", &[SqlValue::S64(i), SqlValue::Text(format!("tag-{}", i % 10))]).await.unwrap();
  }
  for i in 0..1_000_i64 {
    let target = i * 3;
    let res = store.query(&conn, "SELECT * FROM bench WHERE k = ?", &[SqlValue::S64(target)]).await.unwrap();
    assert_eq!(res.rows.len(), 1);
    assert_eq!(res.rows[0][0], SqlValue::S64(target));
  }
  for i in 0..2_000_i64 {
    let del = store.execute(&conn, "DELETE FROM bench WHERE k = ?", &[SqlValue::S64(i)]).await.unwrap();
    assert_eq!(del.rows_affected, 1);
  }
  let remaining = store.query(&conn, "SELECT * FROM bench", &[]).await.unwrap();
  assert_eq!(remaining.rows.len(), 1_000);
  // Lookups after compaction still work accurately.
  let check = store.query(&conn, "SELECT * FROM bench WHERE k = ?", &[SqlValue::S64(2_500)]).await.unwrap();
  assert_eq!(check.rows.len(), 1);
  assert_eq!(check.rows[0][0], SqlValue::S64(2_500));
  let gone = store.query(&conn, "SELECT * FROM bench WHERE k = ?", &[SqlValue::S64(500)]).await.unwrap();
  assert!(gone.rows.is_empty());
}

// ============================================================================
// Item 3 (f337ecb7): HMR transitive reverse-dependency traversal and
// declarative @cordisjs/hmr config
// ============================================================================

#[cfg(feature = "hmr")]
#[tokio::test]
async fn hmr_transitive_dependency_traversal_and_explicit_reload_paths() {
  let dir = TestProject::new("hmr-transitive-deps");
  let root_wasm = dir.path().join("root.wasm");
  let mid_wasm = dir.path().join("mid.wasm");
  let leaf_wasm = dir.path().join("leaf.wasm");

  let v1 = build_static_plugin_wasm(&encode_postcard(&PluginVersion { version: "1.0.0".into(), build: 1 }).unwrap(), &[]);
  let v2 = build_static_plugin_wasm(&encode_postcard(&PluginVersion { version: "2.0.0".into(), build: 2 }).unwrap(), &[]);
  let v3 = build_static_plugin_wasm(&encode_postcard(&PluginVersion { version: "3.0.0".into(), build: 3 }).unwrap(), &[]);
  let lib_component = wat::parse_str("(component)").unwrap();
  std::fs::write(&root_wasm, &v1).unwrap();
  std::fs::write(&mid_wasm, &lib_component).unwrap();
  std::fs::write(&leaf_wasm, &lib_component).unwrap();

  let ctx = Context::new();
  let loader = allow_unsigned_wasm_loader();
  let hmr = WasmHmr::new(ctx.clone(), loader.clone(), HmrConfig::default());

  // Transitive dependency graph with a cycle:
  // root.wasm (plugin) depends on mid.wasm (library component);
  // mid.wasm depends on leaf.wasm; plus a cycle leaf.wasm <-> mid.wasm to verify visited-set cycle safety.
  let mut root_manifest = WasmPluginManifest::new("root-plugin");
  root_manifest.dependencies.push(WasmManifestDependency::new("mid", "mid.wasm"));

  let root_compiled = loader.compile(WasmSource::File(root_wasm.clone()), CompileOptions { manifest: Some(root_manifest.clone()), ..Default::default() }).await.unwrap().unwrap();
  let root_comp = loader.into_component(root_compiled, ComponentOptions { manifest: Some(root_manifest.clone()), ..Default::default() }).unwrap();
  let root_fiber = ctx.use_component_with(root_comp.clone(), Arc::new(WasmPluginConfig::empty()), Default::default()).unwrap();
  assert_eq!(root_fiber.settle().await, FiberSnapshot::Active);
  hmr.register(&root_wasm, root_comp, root_manifest, None).unwrap();
  hmr.register_dependency(&leaf_wasm, &mid_wasm);
  hmr.register_dependency(&mid_wasm, &leaf_wasm);

  // Explicit reload_path on leaf_wasm must transitively traverse leaf -> mid -> root (without infinite loop).
  std::fs::write(&root_wasm, &v2).unwrap();
  let ev1 = hmr.reload_path(&leaf_wasm).await;
  assert!(matches!(ev1, ReloadEvent::Reloaded { ref plugin_name, .. } if plugin_name == "root-plugin"), "expected Reloaded event for transitive reload_path, got {ev1:?}");
  assert_eq!(hmr.component_generation(&root_wasm), Some(2), "root.wasm must be transitively reloaded");

  // Explicit reload_paths on [leaf_wasm] must also transitively reload root.wasm.
  std::fs::write(&root_wasm, &v3).unwrap();
  let events = hmr.reload_paths(&[ps(&leaf_wasm)]).await;
  assert_eq!(events.len(), 1, "expected 1 Reloaded event for root.wasm, got {events:?}");
  assert!(matches!(&events[0], ReloadEvent::Reloaded { plugin_name, .. } if plugin_name == "root-plugin"), "expected Reloaded event, got {events:?}");
  assert_eq!(hmr.component_generation(&root_wasm), Some(3));

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "hmr")]
#[tokio::test]
async fn declarative_hmr_config_validation_and_application() {
  // Valid snake_case and camelCase configs pass validation.
  let valid_snake = parse_yaml("debounce_ms: 120\nmax_wait_ms: 900\nmax_pending: 64\nchannel_capacity: 32\n").value;
  validate_builtin_service_config("@cordisjs/hmr", &valid_snake).unwrap();

  let valid_camel = parse_yaml("debounceMs: 75\nmaxWaitMs: 600\nmaxPending: 32\nchannelCapacity: 16\n").value;
  validate_builtin_service_config("@cordisjs/hmr", &valid_camel).unwrap();

  // Invalid configs are rejected with clear diagnostics.
  let zero_debounce = parse_yaml("debounce_ms: 0\n").value;
  assert_err_contains(validate_builtin_service_config("@cordisjs/hmr", &zero_debounce), "debounce_ms");

  let zero_cap = parse_yaml("channel_capacity: 0\n").value;
  assert_err_contains(validate_builtin_service_config("@cordisjs/hmr", &zero_cap), "channel_capacity");

  let unknown_field = parse_yaml("unknown_hmr_key: true\n").value;
  assert_err_contains(validate_builtin_service_config("@cordisjs/hmr", &unknown_field), "unknown_hmr_key");

  // Booting a runtime with declarative @cordisjs/hmr applies the user-supplied config.
  let dir = TestProject::new("declarative-hmr-boot");
  let cfg_path = dir.write_file("cordis.yml", "- name: \"@cordisjs/hmr\"\n  id: hmr\n  config:\n    debounce_ms: 125\n    max_wait_ms: 850\n    max_pending: 48\n    channel_capacity: 24\n");
  let cfg = WorkerConfig { path: ps(&cfg_path), env: no_env_opts(), ..WorkerConfig::default() };
  let rt = boot_runtime(&cfg).await;
  let hmr = rt.ctx().get_named::<WasmHmr>("std:hmr").expect("WasmHmr service must be provided");
  assert_eq!(hmr.config().debounce, Duration::from_millis(125));
  assert_eq!(hmr.config().max_wait, Duration::from_millis(850));
  assert_eq!(hmr.config().max_pending, 48);
  assert_eq!(hmr.config().channel_capacity, 24);
  rt.shutdown().await;
}

// ============================================================================
// Item 4 (3db80f56): Dynamic CliService subcommands, pre-parse CliExecuteEvent,
// built-in --help, and option syntax
// ============================================================================

#[tokio::test]
async fn cli_service_subcommands_root_command_pre_parse_help_and_options() {
  let root = Context::new();
  register_cli_service(&root).unwrap();
  let cli = root.get_service::<CliService>().expect("std:cli must be registered");

  // 1. Dot-separated subcommands and aliases.
  cli.command(&root, "db", "Database commands").unwrap().alias("d").unwrap().action(|_| async { Ok(Some("db-root".into())) });

  cli
    .command(&root, "db.migrate [target:string]", "Run database migrations")
    .unwrap()
    .alias("dm")
    .unwrap()
    .option_with_default("--color", "Enable color output", CliArgValue::Bool(true))
    .unwrap()
    .option_with_default("--env [name:string]", "Target environment", CliArgValue::String("dev".into()))
    .unwrap()
    .option("--dsn <url:string>", "Database URL")
    .unwrap()
    .option("-t, --tag <...tags:string>", "Migration tags")
    .unwrap()
    .option("-v", "Verbose short-only flag")
    .unwrap()
    .option("-f [file:string]", "Short-only file path")
    .unwrap()
    .action(|inv| async move {
      let target = inv.args.first().and_then(CliArgValue::as_str).unwrap_or("all");
      let color = inv.options.get("color").and_then(CliArgValue::as_bool).unwrap_or(false);
      let env = inv.options.get("env").and_then(CliArgValue::as_str).unwrap_or("none");
      let dsn = inv.options.get("dsn").and_then(CliArgValue::as_str).unwrap_or("");
      let tags: Vec<&str> = inv.options.get("tag").and_then(CliArgValue::as_list).map(|l| l.iter().filter_map(CliArgValue::as_str).collect()).unwrap_or_default();
      let verbose = inv.options.get("v").and_then(CliArgValue::as_bool).unwrap_or(false);
      let file = inv.options.get("f").and_then(CliArgValue::as_str).unwrap_or("-");
      Ok(Some(format!("cmd={} target={target} color={color} env={env} dsn={dsn} tags={} v={verbose} f={file}", inv.command, tags.join(","))))
    });

  // Invalid dotted command name rejected.
  assert_err_contains(cli.command(&root, "db..migrate", "Bad"), "empty dot segment");

  // Resolve multi-token subcommand + defaults + required + variadic + short-only options.
  let out = cli.execute("db migrate init --dsn postgres://local -t a --tag b -v -f schema.sql").await.unwrap();
  assert_eq!(out.as_deref(), Some("cmd=db.migrate target=init color=true env=dev dsn=postgres://local tags=a,b v=true f=schema.sql"));

  // Resolve subcommand via parent alias (`d migrate`) and direct alias (`dm`).
  let out_parent_alias = cli.execute("d migrate --dsn pg://1 -t x").await.unwrap();
  assert_eq!(out_parent_alias.as_deref(), Some("cmd=db.migrate target=all color=true env=dev dsn=pg://1 tags=x v=false f=-"));
  let out_direct_alias = cli.execute("dm --dsn pg://2 -t y").await.unwrap();
  assert_eq!(out_direct_alias.as_deref(), Some("cmd=db.migrate target=all color=true env=dev dsn=pg://2 tags=y v=false f=-"));

  // `--no-<opt>` boolean negation overrides default `true` -> `false`, and suppresses non-boolean default `--no-env`.
  let out_neg = cli.execute("db migrate --dsn pg://3 -t z --no-color --no-env").await.unwrap();
  assert_eq!(out_neg.as_deref(), Some("cmd=db.migrate target=all color=false env=none dsn=pg://3 tags=z v=false f=-"));

  // Short-only option `-v` does NOT accept `--v`.
  assert_err_contains(cli.execute("db migrate --dsn pg://3 -t z --v").await, "unknown option `--v`");

  // Missing required option `<...>` fails with clear error.
  assert_err_contains(cli.execute("db migrate -t z").await, "missing required option `--dsn`");
  assert_err_contains(cli.execute("db migrate --dsn pg://3").await, "missing required option `--tag`");

  // Built-in `--help` / `-h` hook fires before argument parsing (even when required options are omitted!).
  let sub_help = cli.execute("db migrate --help").await.unwrap().unwrap();
  assert!(sub_help.contains("Usage: db migrate [target:string] [options]"), "unexpected help:\n{sub_help}");
  assert!(sub_help.contains("--dsn <string>") && sub_help.contains("-t, --tag <...string>") && sub_help.contains("-v  Verbose"), "unexpected help:\n{sub_help}");

  let short_help = cli.execute("dm -h").await.unwrap().unwrap();
  assert_eq!(short_help, sub_help);

  let parent_help = cli.execute("db --help").await.unwrap().unwrap();
  assert!(parent_help.contains("Subcommands:") && parent_help.contains("db.migrate"), "unexpected parent help:\n{parent_help}");

  let cmd_help = cli.execute("help db migrate").await.unwrap().unwrap();
  assert_eq!(cmd_help, sub_help);

  let bare_help = cli.execute("--help").await.unwrap().unwrap();
  assert!(bare_help.contains("Commands:") && bare_help.contains("db.migrate"), "unexpected bare help:\n{bare_help}");

  // `-- --help` passes `--help` through as a positional arg instead of triggering help.
  let passthrough = cli.execute("db migrate --dsn pg://4 -t p -- --help").await.unwrap();
  assert_eq!(passthrough.as_deref(), Some("cmd=db.migrate target=--help color=true env=dev dsn=pg://4 tags=p v=false f=-"));

  // Pre-parse CliExecuteEvent intercepts unparseable flags before parser rejects them.
  let pre_hook = root
    .on_async_default::<CliExecuteEvent, _, _>(|inv| async move {
      if inv.command == "db.migrate" && inv.raw_argv.iter().any(|a| a == "--intercept-raw") {
        return Ok(Some(Ok(Some(format!("pre-parsed:{}", inv.command)))));
      }
      Ok(None)
    })
    .unwrap();
  assert_eq!(cli.execute("db migrate --intercept-raw").await.unwrap().as_deref(), Some("pre-parsed:db.migrate"));
  let _ = pre_hook.dispose().await;

  // Root command (`""`) handles bare/flag invocations and fallback positional args.
  cli.command(&root, "[item:string]", "Default root command").unwrap().option("-q, --quiet", "Quiet mode").unwrap().action(|inv| async move {
    let item = inv.args.first().and_then(CliArgValue::as_str).unwrap_or("none");
    let quiet = inv.options.get("quiet").and_then(CliArgValue::as_bool).unwrap_or(false);
    Ok(Some(format!("root:{item}:{quiet}")))
  });

  assert_eq!(cli.execute("").await.unwrap().as_deref(), Some("root:none:false"));
  assert_eq!(cli.execute("-q").await.unwrap().as_deref(), Some("root:none:true"));
  assert_eq!(cli.execute("hello -q").await.unwrap().as_deref(), Some("root:hello:true"));
  let root_help = cli.execute("--help").await.unwrap().unwrap();
  assert!(root_help.contains("Default root command") && root_help.contains("Subcommands:"), "unexpected root help:\n{root_help}");

  root.fiber().dispose().await.unwrap();
}
