use crate::common::{TestProject, assert_err_contains, boot_runtime, no_env_opts, ps, sv};
use cordis_cli::{
  CliAction, CliArgValue, CliError, CliErrorEvent, CliExecuteEvent, CliSecretValue, CliService, ConfigOutput, InMemorySqlLimits, NativeRuntime, StoreAction, WorkerConfig, parse_args, parse_cli_value,
  parse_yaml, register_cli_service, run_store, sql_store_with_limits, validate_builtin_service_config,
};
use cordis_core::{Component, Context, EffectOutput};
use cordis_logger::LoggerService;
use cordis_package_wasm::SqlValue;

#[test]
fn conflicting_output_format_flags_rejected_consistently() {
  for argv in [
    vec!["info", "--json", "--graph", "dot"],
    vec!["check", "--json", "--graph", "mermaid"],
    vec!["inspect", "demo.wasm", "--json", "--wit"],
    vec!["store", "kv", "get", "k", "--store", "s.postcard", "--json", "--out", "o.bin"],
    vec!["store", "blob", "get", "c", "o", "--store", "blobs", "--json", "--out", "o.bin"],
  ] {
    let err = parse_args(&sv(&argv), WorkerConfig::default()).expect_err("conflicting output flags must fail");
    assert!(matches!(err, CliError::Syntax(_)), "expected CliError::Syntax for {argv:?}, got {err:?}");
    assert!(err.to_string().contains("together"), "unexpected error for {argv:?}: {err}");
  }
}

#[test]
fn secrets_binary_and_bulk_files_and_dev_dep_flag() {
  let dir = TestProject::new("secrets-and-dev-dep");
  let utf8_file = dir.write_file("api.txt", "top-secret-token\n");
  let bin_bytes: Vec<u8> = vec![0x00, 0xff, 0xfe, 0x80, 0x42];
  let bin_file = dir.write_file("raw.bin", &bin_bytes);
  let json_file = dir.write_file("secrets.json", r#"{"JSON_KEY":"json-val","NUM_KEY":42}"#);
  let toml_file = dir.write_file("secrets.toml", "TOML_KEY = \"toml-val\"\n");

  // Debug redaction must never leak secret contents.
  let sv_str = CliSecretValue::string("super-secret-value");
  assert!(!format!("{sv_str:?}").contains("super-secret-value"));
  let sv_bin = CliSecretValue::binary(bin_bytes.clone());
  assert!(format!("{sv_bin:?}").contains("5 bytes"));

  let CliAction::Run(run_opts) = parse_args(
    &sv(&[
      "run",
      "--secret",
      &format!("API=@{}", utf8_file.display()),
      "--secret",
      &format!("RAW=@{}", bin_file.display()),
      "--secret",
      &format!("@{}", json_file.display()),
      "--secret",
      &format!("@{}", toml_file.display()),
    ]),
    WorkerConfig::default(),
  )
  .unwrap() else {
    panic!("expected Run");
  };
  assert_eq!(
    run_opts.config.secrets,
    vec![
      ("API".to_owned(), CliSecretValue::string("top-secret-token")),
      ("RAW".to_owned(), CliSecretValue::binary(bin_bytes)),
      ("JSON_KEY".to_owned(), CliSecretValue::string("json-val")),
      ("NUM_KEY".to_owned(), CliSecretValue::string("42")),
      ("TOML_KEY".to_owned(), CliSecretValue::string("toml-val")),
    ]
  );

  // `cordis dev --dep` populates `config.wasm_deps`.
  let CliAction::Dev(dev_opts) = parse_args(&sv(&["dev", "--dep", "./dep-a.wasm", "--dep", "./dep-b.wasm"]), WorkerConfig::default()).unwrap() else {
    panic!("expected Dev");
  };
  assert_eq!(dev_opts.config.wasm_deps, vec!["./dep-a.wasm".to_owned(), "./dep-b.wasm".to_owned()]);
}

#[tokio::test]
async fn in_memory_sql_append_overlay_delete_and_concurrent_commit_semantics() {
  let store = sql_store_with_limits(InMemorySqlLimits::default());
  let conn = store.open("app").await.unwrap();
  store.execute(&conn, "CREATE TABLE t (id INTEGER, name TEXT)", &[]).await.unwrap();
  store.execute(&conn, "INSERT INTO t VALUES (1, 'a')", &[]).await.unwrap();
  store.execute(&conn, "INSERT INTO t VALUES (2, 'b')", &[]).await.unwrap();

  // Tx1 appends a row, sees it in tx_query, then deletes row 1 (materializing Appended -> Replaced).
  let tx1 = store.begin(&conn).await.unwrap();
  store.tx_execute(&tx1, "INSERT INTO t VALUES (3, 'c')", &[]).await.unwrap();
  let seen = store.tx_query(&tx1, "SELECT * FROM t WHERE id = 3", &[]).await.unwrap();
  assert_eq!(seen.rows.len(), 1);
  let del = store.tx_execute(&tx1, "DELETE FROM t WHERE id = 1", &[]).await.unwrap();
  assert_eq!(del.rows_affected, 1);

  // Concurrent auto-commit insert happens before tx1 commits.
  store.execute(&conn, "INSERT INTO t VALUES (4, 'd')", &[]).await.unwrap();

  // Tx1 commits and replays cleanly without losing row 4.
  store.commit(&tx1).await.unwrap();
  let all = store.query(&conn, "SELECT * FROM t", &[]).await.unwrap();
  let ids: Vec<i64> = all
    .rows
    .iter()
    .map(|r| match r[0] {
      SqlValue::S64(v) => v,
      _ => panic!("expected s64"),
    })
    .collect();
  assert_eq!(ids, vec![2, 4, 3]);

  // Rollback discards appended rows cleanly.
  let tx2 = store.begin(&conn).await.unwrap();
  store.tx_execute(&tx2, "INSERT INTO t VALUES (99, 'rolled-back')", &[]).await.unwrap();
  store.rollback(&tx2).await.unwrap();
  let after_rb = store.query(&conn, "SELECT * FROM t WHERE id = 99", &[]).await.unwrap();
  assert!(after_rb.rows.is_empty());
}

#[test]
fn local_store_cli_kv_and_blob_roundtrip() {
  let dir = TestProject::new("store-cli-roundtrip");
  let kv_path = dir.path().join("state/kv.postcard");
  let blob_dir = dir.path().join("blobs");
  let out_file = dir.path().join("exported.bin");

  // KV set, list, get (text + json + out), delete
  let CliAction::Store(act) = parse_args(&sv(&["store", "kv", "set", "user:1", "alice", "--store", &ps(&kv_path)]), WorkerConfig::default()).unwrap() else {
    panic!("expected Store");
  };
  assert!(matches!(act, StoreAction::KvSet { .. }));
  assert!(matches!(run_store(&act).unwrap(), ConfigOutput::Text(t) if t.contains("OK: set")));

  let CliAction::Store(act) = parse_args(&sv(&["store", "kv", "set", "user:2", "bob", "--store", &ps(&kv_path)]), WorkerConfig::default()).unwrap() else {
    panic!("expected Store");
  };
  run_store(&act).unwrap();

  let CliAction::Store(act) = parse_args(&sv(&["store", "kv", "list", "--store", &ps(&kv_path), "--prefix", "user:"]), WorkerConfig::default()).unwrap() else {
    panic!("expected Store");
  };
  let ConfigOutput::Text(list_txt) = run_store(&act).unwrap() else { panic!("expected text") };
  assert!(list_txt.contains("user:1") && list_txt.contains("user:2"));

  let CliAction::Store(act) = parse_args(&sv(&["store", "kv", "get", "user:1", "--store", &ps(&kv_path)]), WorkerConfig::default()).unwrap() else {
    panic!("expected Store");
  };
  assert_eq!(run_store(&act).unwrap(), ConfigOutput::Text("alice".into()));

  let CliAction::Store(act) = parse_args(&sv(&["store", "kv", "delete", "user:1", "--store", &ps(&kv_path)]), WorkerConfig::default()).unwrap() else {
    panic!("expected Store");
  };
  run_store(&act).unwrap();
  assert_err_contains(run_store(&StoreAction::KvGet { store_path: ps(&kv_path), bucket: "default".into(), key: "user:1".into(), out_path: None, json: false }), "not found");

  // Blob put, list containers/objects, get to --out, delete
  let CliAction::Store(act) = parse_args(&sv(&["store", "blob", "put", "assets", "hello.txt", "hello blob", "--store", &ps(&blob_dir)]), WorkerConfig::default()).unwrap() else {
    panic!("expected Store");
  };
  run_store(&act).unwrap();

  let CliAction::Store(act) = parse_args(&sv(&["store", "blob", "list", "--store", &ps(&blob_dir)]), WorkerConfig::default()).unwrap() else {
    panic!("expected Store");
  };
  assert_eq!(run_store(&act).unwrap(), ConfigOutput::Text("assets".into()));

  let CliAction::Store(act) = parse_args(&sv(&["store", "blob", "list", "assets", "--store", &ps(&blob_dir)]), WorkerConfig::default()).unwrap() else {
    panic!("expected Store");
  };
  assert_eq!(run_store(&act).unwrap(), ConfigOutput::Text("hello.txt".into()));

  let CliAction::Store(act) = parse_args(&sv(&["store", "blob", "get", "assets", "hello.txt", "--store", &ps(&blob_dir), "--out", &ps(&out_file)]), WorkerConfig::default()).unwrap() else {
    panic!("expected Store");
  };
  run_store(&act).unwrap();
  assert_eq!(std::fs::read_to_string(&out_file).unwrap(), "hello blob");

  let CliAction::Store(act) = parse_args(&sv(&["store", "blob", "delete", "assets", "hello.txt", "--store", &ps(&blob_dir)]), WorkerConfig::default()).unwrap() else {
    panic!("expected Store");
  };
  run_store(&act).unwrap();
}

#[tokio::test]
async fn std_cli_service_fiber_scoping_types_and_hooks() {
  // Non-regex built-in types validation.
  assert_eq!(parse_cli_value("posint", "5").unwrap(), CliArgValue::Integer(5));
  assert!(parse_cli_value("posint", "0").is_err());
  assert_eq!(parse_cli_value("natural", "0").unwrap(), CliArgValue::Integer(0));
  assert!(parse_cli_value("natural", "-1").is_err());
  assert_eq!(parse_cli_value("boolean", "yes").unwrap(), CliArgValue::Bool(true));
  assert_eq!(parse_cli_value("date", "2024-02-29").unwrap(), CliArgValue::Date("2024-02-29".into()));
  assert!(parse_cli_value("date", "2025-02-29").is_err());

  let root = Context::new();
  register_cli_service(&root).unwrap();
  let cli = root.get_service::<CliService>().expect("std:cli must be registered");

  // Child fiber registers a command, alias, short/long option, and custom type.
  let cli_child = cli.clone();
  let child_fiber = root
    .use_component(Component::new(move |child| {
      cli_child.define(&child, "upper", |raw| Ok(CliArgValue::String(raw.to_ascii_uppercase())))?;
      cli_child.command(&child, "greet <name:upper> [count:posint]", "Greet a user")?.alias("hi")?.option("-e, --exclaim", "Add exclamation")?.action(|inv| async move {
        let name = inv.args[0].as_str().unwrap().to_owned();
        let count = inv.args.get(1).and_then(CliArgValue::as_i64).unwrap_or(1);
        let bang = if inv.options.get("exclaim").and_then(CliArgValue::as_bool).unwrap_or(false) { "!" } else { "" };
        Ok(Some(format!("{name}x{count}{bang}")))
      });
      Ok(EffectOutput::None)
    }))
    .unwrap();
  child_fiber.settle().await;

  // Execute via alias + short flag + custom type.
  let out = cli.execute("hi alice 3 -e").await.unwrap();
  assert_eq!(out.as_deref(), Some("ALICEx3!"));

  // Built-in help lists and describes commands.
  let help_all = cli.execute("help").await.unwrap().unwrap();
  assert!(help_all.contains("greet") && help_all.contains("help"));
  let help_one = cli.execute("help hi").await.unwrap().unwrap();
  assert!(help_one.contains("Aliases: hi") && help_one.contains("-e, --exclaim"));

  // `cli/execute` bail hook fires before argument parsing and can short-circuit execution.
  let bail_guard = root
    .on_async_default::<CliExecuteEvent, _, _>(|inv| async move {
      if inv.command == "greet" && inv.raw_argv.get(1).map(String::as_str) == Some("blocked") {
        return Ok(Some(Ok(Some("intercepted".to_owned()))));
      }
      Ok(None)
    })
    .unwrap();
  assert_eq!(cli.execute("greet blocked").await.unwrap().as_deref(), Some("intercepted"));
  let _ = bail_guard.dispose().await;

  // `cli/error` cascade hook can transform/recover errors.
  let err_guard = root.on_cascade_async_default::<CliErrorEvent, _>(|payload, _next| Box::pin(async move { Ok(Ok(Some(format!("recovered: {}", payload.error)))) })).unwrap();
  let recovered = cli.execute("nonexistent-cmd").await.unwrap().unwrap();
  assert!(recovered.starts_with("recovered: unknown cli command"));
  let _ = err_guard.dispose().await;

  // Disposing the child fiber unregisters its command, alias, and custom type.
  child_fiber.dispose().await.unwrap();
  assert!(cli.execute("greet alice").await.is_err());
  assert!(cli.execute("hi alice").await.is_err());
  root.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn declarative_logger_validation_and_prelude_boot() {
  // Valid declarative logger config.
  let valid = parse_yaml("level: debug\nformat: pretty\ntimestamps: false\nansi: false\nstream: stderr\n").value;
  validate_builtin_service_config("@cordisjs/logger", &valid).unwrap();

  // Invalid declarative logger configs.
  let bad_stream = parse_yaml("stream: invalid-stream\n").value;
  assert_err_contains(validate_builtin_service_config("@cordisjs/logger", &bad_stream), "invalid logger stream");
  let bad_rotate = parse_yaml("log_rotate: daily\n").value;
  assert_err_contains(validate_builtin_service_config("@cordisjs/logger", &bad_rotate), "require `log_file`");

  // Prelude specs boot before entry config and expose services on runtime context.
  let dir = TestProject::new("prelude-boot");
  let cfg_path = dir.write_file("cordis.yml", "[]\n");
  let prelude_yaml = parse_yaml(
    r#"- id: prelude-cli
  name: "@cordisjs/cli"
- id: prelude-logger
  name: "@cordisjs/logger"
  config:
    level: info
    timestamps: false
"#,
  )
  .value;
  let prelude_items = match prelude_yaml {
    cordis_spec::value::ConfigValue::Array(items) => items,
    _ => panic!("expected array"),
  };
  let cfg = WorkerConfig { path: ps(&cfg_path), env: no_env_opts(), prelude: prelude_items, ..WorkerConfig::default() };
  let runtime = boot_runtime(&cfg).await;
  let cli = runtime.ctx().get_service::<CliService>().expect("prelude @cordisjs/cli must provide std:cli");
  assert!(cli.command_names().contains(&"help".to_owned()));
  runtime.shutdown().await;

  // Failing prelude rolls back boot cleanly.
  let bad_prelude = match parse_yaml("- id: bad\n  name: \"@cordisjs/logger\"\n  config:\n    stream: bogus\n").value {
    cordis_spec::value::ConfigValue::Array(items) => items,
    _ => panic!("expected array"),
  };
  let bad_cfg = WorkerConfig { path: ps(&cfg_path), env: no_env_opts(), prelude: bad_prelude, ..WorkerConfig::default() };
  let logger = LoggerService::new().logger("test");
  let err = NativeRuntime::boot(&bad_cfg, &logger, Default::default()).await.err().expect("invalid prelude must fail boot");
  assert!(err.to_string().contains("prelude"), "unexpected boot error: {err}");
}
