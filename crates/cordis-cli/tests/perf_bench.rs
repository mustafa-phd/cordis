#![forbid(unsafe_code)]
#![cfg(all(feature = "runtime", not(target_arch = "wasm32")))]

#[path = "../../../tests/common_bench.rs"]
mod common_bench;

use std::collections::{BTreeMap, HashMap};
use std::hint::black_box;

use cordis_cli::{
  CMD_SPECS, CheckDiagnostic, CheckReport, CheckStatus, DependencyGraphSnapshot, DoctorCheck, DoctorReport, GraphFormat, Shell, WorkerConfig, apply_patches, bind_prefixed_env, dump_yaml, expand_env,
  extract_global_options, find_closest_match, find_command, format_check_report, format_dependency_graph, format_doctor_report, generate_completions, interpolate_env_with, is_sensitive_key,
  lookup_config_key, overlay_layers_to_patches, parse_args, parse_dotenv_with_diagnostics, parse_yaml, show_command_help, show_command_list,
};
use cordis_spec::value::ConfigValue;

fn bench(name: &str, iters: u32, f: impl FnMut()) {
  let _ = common_bench::bench_pipe_verbose(name, iters, f);
}

fn make_sample_yaml() -> String {
  let mut s = String::from(
    "# Cordis benchmark config\n\
- id: server\n\
\x20\x20name: \"@cordisjs/server\"\n\
\x20\x20config:\n\
\x20\x20\x20\x20host: 127.0.0.1\n\
\x20\x20\x20\x20port: 8080\n\
\x20\x20\x20\x20maxBodySize: 1048576\n\
\x20\x20\x20\x20trustProxy: true\n\
\x20\x20\x20\x20tls:\n\
\x20\x20\x20\x20\x20\x20enabled: false\n\
\x20\x20\x20\x20\x20\x20cert: ./certs/server.pem\n\
\x20\x20\x20\x20headers:\n\
\x20\x20\x20\x20\x20\x20x-frame-options: DENY\n\
\x20\x20\x20\x20\x20\x20x-powered-by: cordis\n\
- id: http\n\
\x20\x20name: \"@cordisjs/http\"\n\
\x20\x20config:\n\
\x20\x20\x20\x20timeout: 30000\n\
\x20\x20\x20\x20retries: 3\n\
\x20\x20\x20\x20baseUrl: https://api.example.com/v1\n",
  );
  for i in 0..18 {
    s.push_str(&format!(
      "- id: plugin_{i:02}\n  name: ./plugins/plugin_{i:02}.wasm\n  disabled: false\n  config:\n    endpoint: https://svc-{i:02}.internal:8443/api\n    workers: {}\n    ratio: 0.75\n    mode: production\n    api_key: \"${{SVC_{i:02}_API_KEY:-default-key-{i:02}}}\"\n    region: \"${{DEPLOY_REGION:-us-east-1}}\"\n    tags:\n      - core\n      - v2\n      - shard-{i:02}\n",
      (i % 8) + 1
    ));
  }
  s
}

fn make_overlay_yaml() -> String {
  let mut s = String::from("- id: server\n  name: \"@cordisjs/server\"\n  config:\n    port: 9090\n    trustProxy: false\n");
  for i in (0..18).step_by(3) {
    s.push_str(&format!("- id: plugin_{i:02}\n  config:\n    workers: 16\n    mode: staging\n"));
  }
  s.push_str("- id: plugin_extra\n  name: ./plugins/extra.wasm\n  config:\n    enabled: true\n");
  s
}

fn make_sample_dotenv() -> String {
  let mut s = String::from(
    "# Application environment\n\
     NODE_ENV=production\n\
     export APP_NAME=\"Cordis Runtime\"\n\
     APP_HOST=127.0.0.1\n\
     APP_PORT=8080\n\
     BASE_URL=http://${APP_HOST}:${APP_PORT}/api\n\
     DEPLOY_REGION=us-west-2\n\
     LOG_LEVEL=info # inline comment\n\
     QUOTED_ESCAPED=\"line1\\nline2\\t\\\"quoted\\\"\"\n\
     SINGLE_QUOTED='literal ${NO_EXPAND} value'\n",
  );
  for i in 0..40 {
    s.push_str(&format!("SVC_{i:02}_HOST=svc-{i:02}.internal\nSVC_{i:02}_URL=https://${{SVC_{i:02}_HOST}}:8443/${{DEPLOY_REGION:-us-east-1}}\n"));
  }
  s
}

#[test]
#[ignore = "manual performance benchmark; run explicitly with --ignored --nocapture"]
fn run_perf_benchmarks() {
  // 1. CLI command lookup (hits + aliases + misses)
  let lookup_names = ["run", "start", "dev", "build", "check", "validate", "config", "doctor", "completions", "completion", "sign-wasm", "verify-wasm", "nonexistent", "xyz"];
  bench("cli_find_command", 500_000, || {
    for &n in &lookup_names {
      black_box(find_command(black_box(n)));
    }
  });

  // 2. Global option extraction
  let global_args: Vec<String> =
    ["-C", "/tmp/workspace", "-q", "--color=never", "run", "./cordis.yml", "-w", "--log-level", "debug", "--config", "server.port=9090", "--wasm", "./a.wasm", "--", "--extra"]
      .into_iter()
      .map(String::from)
      .collect();
  bench("cli_extract_global_options", 50_000, || {
    black_box(extract_global_options(black_box(&global_args))).unwrap();
  });

  // 3. Full parse_args for rich `run` command
  let run_args: Vec<String> = [
    "run", "./cordis.yml", "--daemon", "-w", "--in-process", "--mode", "production", "--log-level", "debug", "--log-format", "json", "--port", "8080", "--host", "0.0.0.0", "--wasm-profile",
    "standard", "--wasm", "./plugins/a.wasm", "--wasm", "./plugins/b.wasm", "--config", "server.trustProxy=true", "--config", "http.retries=5", "--env-file", ".env.prod", "--allow-loopback-http",
  ]
  .into_iter()
  .map(String::from)
  .collect();
  let base_cfg = WorkerConfig::default();
  bench("cli_parse_args_run_rich", 50_000, || {
    black_box(parse_args(black_box(&run_args), black_box(base_cfg.clone()))).unwrap();
  });

  // 4. Full parse_args for rich `dev` command
  let dev_args: Vec<String> = [
    "dev", "./cordis.yml", "--debounce", "200", "--hmr-port", "35729", "--target", "wasm32-wasip2", "--world", "wasi-http", "--release", "-j", "4", "-p", "api", "--mode", "development",
    "--log-level", "info", "--listen", "127.0.0.1:3000", "--config", "server.port=3000",
  ]
  .into_iter()
  .map(String::from)
  .collect();
  bench("cli_parse_args_dev_rich", 50_000, || {
    black_box(parse_args(black_box(&dev_args), black_box(base_cfg.clone()))).unwrap();
  });

  // 5. Help rendering: top-level command list
  bench("cli_show_command_list", 100_000, || {
    black_box(show_command_list());
  });

  // 6. Help rendering: `run` command help
  bench("cli_show_command_help_run", 100_000, || {
    black_box(show_command_help(black_box("run"))).unwrap();
  });

  // 7. Fuzzy closest-match suggestion
  let cmd_names: Vec<&str> = CMD_SPECS[1..].iter().map(|s| s.name).collect();
  let typos = ["buidl", "chekc", "confgi", "doctro", "complteions", "sign-wams"];
  bench("cli_find_closest_match", 50_000, || {
    for &t in &typos {
      black_box(find_closest_match(black_box(t), black_box(&cmd_names)));
    }
  });

  // 8. Shell completion generation (all 4 shells)
  bench("completions_generate_all_shells", 5_000, || {
    black_box(generate_completions(Shell::Bash));
    black_box(generate_completions(Shell::Zsh));
    black_box(generate_completions(Shell::Fish));
    black_box(generate_completions(Shell::PowerShell));
  });

  // 9. Dotenv parsing
  let dotenv_src = make_sample_dotenv();
  bench("env_parse_dotenv_medium", 10_000, || {
    black_box(parse_dotenv_with_diagnostics(black_box(&dotenv_src), Some(".env")));
  });

  // 10. Env expansion (chained variables + defaults)
  let parsed_pairs: Vec<(String, String)> = parse_dotenv_with_diagnostics(&dotenv_src, None).entries.into_iter().map(|e| (e.key, e.value)).collect();
  let proc_env: BTreeMap<String, String> = [("HOME".into(), "/home/user".into()), ("PATH".into(), "/usr/bin".into())].into_iter().collect();
  bench("env_expand_env_chain", 5_000, || {
    black_box(expand_env(black_box(&parsed_pairs), black_box(&proc_env)));
  });

  // 11. Sensitive key classification
  let sample_keys = [
    "host", "port", "timeout", "retries", "baseUrl", "log_level", "workers", "mode", "region", "endpoint", "trustProxy", "maxBodySize", "enabled", "cert", "x-frame-options", "x-powered-by",
    "DB_PASSWORD", "API_KEY", "AUTH_TOKEN", "SECRET_KEY", "PRIVATE_KEY", "SIGNING_KEY", "ENCRYPTION_KEY", "ACCESS_KEY_ID", "USER_CREDENTIAL", "my_passwd_file", "public_name", "service_id",
    "cluster_name", "shard_index", "metrics_port", "health_path",
  ];
  bench("env_is_sensitive_key_batch", 200_000, || {
    let mut hits = 0usize;
    for &k in &sample_keys {
      hits += usize::from(is_sensitive_key(black_box(k)));
    }
    black_box(hits);
  });

  // 12. YAML parse
  let yaml_src = make_sample_yaml();
  bench("yaml_parse_config_medium", 2_000, || {
    let doc = parse_yaml(black_box(&yaml_src));
    assert!(doc.errors.is_empty());
    black_box(doc);
  });

  // 13. YAML dump
  let parsed_yaml = parse_yaml(&yaml_src).value;
  bench("yaml_dump_config_medium", 10_000, || {
    black_box(dump_yaml(black_box(&parsed_yaml)));
  });

  // 14. Overlay + patch application
  let base_items = match &parsed_yaml {
    ConfigValue::Array(items) => items.clone(),
    _ => panic!("expected array"),
  };
  let ConfigValue::Array(overlay_items) = parse_yaml(&make_overlay_yaml()).value else {
    panic!("expected overlay array");
  };
  bench("yaml_overlay_and_patch", 5_000, || {
    let patches = overlay_layers_to_patches(black_box(&base_items), &[black_box(overlay_items.as_slice())]);
    black_box(apply_patches(black_box(&base_items), &patches));
  });

  // 15. Config env interpolation
  let mut interp_env = HashMap::new();
  interp_env.insert("DEPLOY_REGION".to_owned(), "eu-central-1".to_owned());
  for i in (0..18).step_by(2) {
    interp_env.insert(format!("SVC_{i:02}_API_KEY"), format!("secret-val-{i:02}"));
  }
  bench("config_interpolate_env", 5_000, || {
    black_box(interpolate_env_with(black_box(&parsed_yaml), black_box(&interp_env), &[]));
  });

  // 16. Prefixed env binding
  let mut prefixed_env = HashMap::new();
  prefixed_env.insert("CORDIS__SERVER__PORT".to_owned(), "9090".to_owned());
  prefixed_env.insert("CORDIS__SERVER__HOST".to_owned(), "0.0.0.0".to_owned());
  prefixed_env.insert("CORDIS__HTTP__RETRIES".to_owned(), "5".to_owned());
  for i in 0..12 {
    prefixed_env.insert(format!("CORDIS__PLUGIN_{i:02}__WORKERS"), "8".to_owned());
  }
  prefixed_env.insert("UNRELATED_VAR".to_owned(), "ignored".to_owned());
  bench("config_bind_prefixed_env", 5_000, || {
    let mut items = base_items.clone();
    black_box(bind_prefixed_env(&mut items, black_box(&prefixed_env), "CORDIS", "__"));
  });

  // 17. Config key lookup
  let key_paths = [
    "server.port", "server.tls.cert", "server.headers.x-frame-options", "http.retries", "plugin_05.endpoint", "plugin_10.workers", "plugin_15.mode", "plugin_17.tags.1", "0.config.host",
    "missing.key.path",
  ];
  bench("config_lookup_key_batch", 50_000, || {
    for &kp in &key_paths {
      black_box(lookup_config_key(black_box(&parsed_yaml), black_box(kp)));
    }
  });

  // 18. Dependency graph formatting (DOT + Mermaid)
  let nodes: Vec<String> = (0..40).map(|i| if i % 5 == 0 { format!("@cordisjs/svc-{i}") } else { format!("plugin_{i:02}") }).collect();
  let edges: Vec<(String, String)> = (0..39).flat_map(|i| [(nodes[i].clone(), nodes[(i + 1) % 40].clone()), (nodes[i].clone(), nodes[(i + 7) % 40].clone())]).collect();
  let graph = DependencyGraphSnapshot { nodes, edges };
  bench("commands_format_dep_graph", 10_000, || {
    black_box(format_dependency_graph(black_box(&graph), GraphFormat::Dot)).unwrap();
    black_box(format_dependency_graph(black_box(&graph), GraphFormat::Mermaid)).unwrap();
  });

  // 19. Check & Doctor report formatting
  let check_report = CheckReport {
    config_path: "./cordis.yml".into(),
    mode: "production".into(),
    diagnostics: (0..20)
      .map(|i| CheckDiagnostic {
        kind: "invalid_config",
        severity: if i % 3 == 0 { CheckStatus::Warn } else { CheckStatus::Fail },
        path: Some(format!("plugin_{i:02}.config.port")),
        message: "port out of range".into(),
      })
      .collect(),
  };
  let doctor_report = DoctorReport {
    config_path: "./cordis.yml".into(),
    checks: (0..15)
      .map(|i| DoctorCheck {
        name: format!("check_{i:02}"),
        status: if i % 4 == 0 { CheckStatus::Warn } else { CheckStatus::Pass },
        message: format!("diagnostic check {i} completed"),
        fix_hint: (i % 4 == 0).then(|| "run cordis doctor --fix".into()),
        fix_command: (i % 4 == 0).then(|| "cordis build --release".into()),
        fixable: i % 4 == 0,
      })
      .collect(),
    fixes: Vec::new(),
  };
  bench("commands_format_reports", 20_000, || {
    black_box(format_check_report(black_box(&check_report)));
    black_box(format_doctor_report(black_box(&doctor_report)));
  });
}

#[cfg(all(feature = "hmr", feature = "template"))]
#[test]
#[ignore = "manual HMR performance benchmark; run explicitly with --ignored --nocapture"]
fn run_hmr_perf_benchmarks() {
  use std::path::PathBuf;
  use std::sync::Arc;
  use std::time::Instant;

  #[path = "../../../tests/common_temp_dir.rs"]
  mod common_temp_dir;
  #[path = "../../../tests/common_wat.rs"]
  mod common_wat;

  let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("tokio runtime");

  // 1. Template HMR batch reload: 1,000 events across 8 template caches.
  {
    let tmp = common_temp_dir::TempDir::new("cordis-cli-hmr-tpl-bench");
    let mut events = Vec::with_capacity(1_000);
    let registry = cordis_cli::TemplateServiceRegistry::new();
    let mut services = Vec::with_capacity(8);
    let mut dirs = Vec::with_capacity(8);
    for c in 0..8 {
      let dir = tmp.create_dir(format!("cache_{c}"));
      let svc = Arc::new(cordis_template::TemplateService::with_config(cordis_template::TemplateConfig::default()));
      for f in 0..10 {
        let rel = format!("page_{f}.cordis");
        let src = format!("<div class=\"c{c}\"><h1>Page {f}</h1><p>{{{{title}}}}</p></div>");
        let full = dir.join(&rel);
        std::fs::write(&full, &src).expect("write template");
        svc.register_template(&rel, &src).expect("register template");
      }
      registry.register_with_root(Arc::clone(&svc), Some(dir.clone()));
      services.push(svc);
      dirs.push(dir);
    }
    for i in 0..1_000 {
      let c = i % 8;
      let f = (i / 8) % 10;
      events.push((dirs[c].join(format!("page_{f}.cordis")), cordis_fs::WatchEventKind::Modify));
    }

    let ctx = cordis_core::Context::new();
    let loader = cordis_package_wasm::WasmPluginLoader::with_defaults().expect("loader").with_trust_policy(cordis_package_wasm::WasmTrustPolicy::AllowUnsigned);
    let hmr = cordis_cli::WasmHmr::with_defaults(ctx, loader);
    hmr.bind_template_registry(&registry);

    // Warmup
    let (touched, _) = rt.block_on(hmr.reload_template_paths(&events));
    assert!(touched);

    let iters = 5u32;
    let start = Instant::now();
    for _ in 0..iters {
      let (ok, _) = rt.block_on(hmr.reload_template_paths(black_box(&events)));
      assert!(ok);
    }
    let elapsed = start.elapsed();
    let per_batch_ms = elapsed.as_secs_f64() * 1_000.0 / f64::from(iters);
    eprintln!("BENCH hmr_reload_template_paths_1000x8 | iters={iters} | total_ms={:.3} | per_batch_ms={:.3}", elapsed.as_secs_f64() * 1_000.0, per_batch_ms);
    hmr.dispose();
  }

  // 1b. Template HMR single-event dispatch: 1 modified file across 8 caches x 100 templates each.
  {
    let tmp = common_temp_dir::TempDir::new("cordis-cli-hmr-tpl-single-bench");
    let registry = cordis_cli::TemplateServiceRegistry::new();
    let mut services = Vec::with_capacity(8);
    let mut target_path = PathBuf::new();
    for c in 0..8 {
      let dir = tmp.create_dir(format!("cache_{c}"));
      let svc = Arc::new(cordis_template::TemplateService::with_config(cordis_template::TemplateConfig::default()));
      for f in 0..100 {
        let rel = format!("page_{f:03}.cordis");
        let src = format!("<div class=\"c{c}\"><h1>Page {f}</h1><p>{{{{title}}}}</p></div>");
        let full = dir.join(&rel);
        std::fs::write(&full, &src).expect("write template");
        svc.register_template(&rel, &src).expect("register template");
        if c == 0 && f == 0 {
          target_path = full;
        }
      }
      registry.register_with_root(Arc::clone(&svc), Some(dir));
      services.push(svc);
    }
    let single_event = vec![(target_path, cordis_fs::WatchEventKind::Modify)];
    let ctx = cordis_core::Context::new();
    let loader = cordis_package_wasm::WasmPluginLoader::with_defaults().expect("loader").with_trust_policy(cordis_package_wasm::WasmTrustPolicy::AllowUnsigned);
    let hmr = cordis_cli::WasmHmr::with_defaults(ctx, loader);
    hmr.bind_template_registry(&registry);

    // Warmup
    let (touched, _) = rt.block_on(hmr.reload_template_paths(&single_event));
    assert!(touched);

    let iters = 200u32;
    let start = Instant::now();
    for _ in 0..iters {
      let (ok, _) = rt.block_on(hmr.reload_template_paths(black_box(&single_event)));
      assert!(ok);
    }
    let elapsed = start.elapsed();
    let per_event_us = elapsed.as_secs_f64() * 1_000_000.0 / f64::from(iters);
    eprintln!("BENCH hmr_reload_template_single_1x8x100 | iters={iters} | total_ms={:.3} | per_event_us={:.2}", elapsed.as_secs_f64() * 1_000.0, per_event_us);
    hmr.dispose();
  }

  // 2. WASM HMR reload_path (exercises reload_one with sidecar manifest + detached signature).
  {
    let tmp = common_temp_dir::TempDir::new("cordis-cli-hmr-wasm-bench");
    let kp = cordis_integrity::MlDsa65Keypair::generate().expect("keygen");
    let store = cordis_integrity::TrustStore::new().with_key(kp.public_key().clone());
    let wasm_bytes = common_wat::build_apply_calls_wasm(&[], b"ok", false);
    let wasm_path: PathBuf = tmp.write_file("bench_plugin.wasm", &wasm_bytes);
    let manifest = cordis_package_wasm::WasmPluginManifest::new("bench_plugin");
    let manifest_bytes = cordis_package_wasm::encode_postcard(&manifest).expect("encode manifest");
    tmp.write_file("bench_plugin.manifest.postcard", &manifest_bytes);
    let sig_env = cordis_package_wasm::sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("bench_plugin".into()), Some(&manifest)).expect("sign wasm");
    let sig_bytes = cordis_package_wasm::encode_wasm_envelope(&sig_env).expect("encode sig");
    tmp.write_file("bench_plugin.wasm.sig", &sig_bytes);

    let ctx = cordis_core::Context::new();
    let loader = cordis_package_wasm::WasmPluginLoader::with_defaults().expect("loader").with_trust_store(store).with_trust_policy(cordis_package_wasm::WasmTrustPolicy::Strict);
    let comp = rt.block_on(loader.load_file(&wasm_path, cordis_package_wasm::ComponentOptions { manifest: Some(manifest.clone()), ..Default::default() })).expect("load wasm");
    let _fiber = ctx.use_component_with(comp.clone(), Arc::new(cordis_package_wasm::WasmPluginConfig::empty()), cordis_core::FiberOptions::default()).expect("mount wasm");
    let hmr = cordis_cli::WasmHmr::with_defaults(ctx, loader);
    hmr.register(&wasm_path, comp, manifest, None).expect("register hmr");

    // Warmup
    let ev = rt.block_on(hmr.reload_path(&wasm_path));
    assert!(matches!(ev, cordis_cli::ReloadEvent::Reloaded { .. }), "unexpected warmup event: {ev:?}");

    let iters = 30u32;
    let start = Instant::now();
    for _ in 0..iters {
      let ev = rt.block_on(hmr.reload_path(black_box(&wasm_path)));
      assert!(matches!(ev, cordis_cli::ReloadEvent::Reloaded { .. }), "unexpected event: {ev:?}");
    }
    let elapsed = start.elapsed();
    let per_reload_ms = elapsed.as_secs_f64() * 1_000.0 / f64::from(iters);
    eprintln!("BENCH hmr_wasm_reload_one_signed_sidecar | iters={iters} | total_ms={:.3} | per_reload_ms={:.3}", elapsed.as_secs_f64() * 1_000.0, per_reload_ms);
    hmr.dispose();
  }
}

#[cfg(feature = "hmr")]
#[test]
#[ignore = "manual HMR SSE performance benchmark; run explicitly with --ignored --nocapture"]
fn run_hmr_sse_perf_benchmark() {
  use cordis_cli::{HmrEventEnvelope, HmrHttpControl, ReloadError, ReloadErrorPhase, ReloadEvent};

  let events = [
    HmrEventEnvelope { seq: 1, timestamp_ms: 1_700_000_000_001, event: ReloadEvent::Connected { latest_seq: 1 } },
    HmrEventEnvelope { seq: 2, timestamp_ms: 1_700_000_000_002, event: ReloadEvent::FullReload { reason: "lagged 12".into() } },
    HmrEventEnvelope { seq: 3, timestamp_ms: 1_700_000_000_003, event: ReloadEvent::Reloaded { path: "/app/plugins/api_handler.wasm".into(), plugin_name: "api_handler".into(), replaced_fibers: 4 } },
    HmrEventEnvelope {
      seq: 4,
      timestamp_ms: 1_700_000_000_004,
      event: ReloadEvent::Failed {
        path: "/app/plugins/broken.wasm".into(),
        error: ReloadError {
          phase: ReloadErrorPhase::Compile,
          plugin_name: "broken".into(),
          path: "/app/plugins/broken.wasm".into(),
          message: "failed to compile wasm component: invalid export signature".into(),
          fiber_ids: vec![10, 11, 12],
        },
      },
    },
    HmrEventEnvelope { seq: 5, timestamp_ms: 1_700_000_000_005, event: ReloadEvent::Skipped { path: "/app/plugins/unchanged.wasm".into(), reason: "digest unchanged".into() } },
    HmrEventEnvelope { seq: 6, timestamp_ms: 1_700_000_000_006, event: ReloadEvent::Custom { event: "template:update".into(), payload: "/views/home.cordis".into() } },
    HmrEventEnvelope {
      seq: 7,
      timestamp_ms: 1_700_000_000_007,
      event: ReloadEvent::CssUpdated { path: "/public/styles/app.css".into(), href: "/styles/app.css".into(), timestamp_ms: 1_700_000_000_007 },
    },
  ];

  bench("hmr_encode_sse_all_variants", 100_000, || {
    for env in &events {
      black_box(HmrHttpControl::encode_sse(black_box(env)).unwrap());
    }
  });
}

#[test]
#[ignore = "manual InMemorySqlBackend performance benchmark; run explicitly with --ignored --nocapture"]
fn run_in_memory_sql_perf_benchmark() {
  use cordis_cli::{InMemorySqlLimits, sql_store_with_limits};
  use cordis_package_wasm::SqlValue;
  use std::time::Instant;

  let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build().expect("tokio runtime");
  let store = sql_store_with_limits(InMemorySqlLimits { max_rows_per_table: 20_000, max_total_rows: 100_000, ..Default::default() });
  let conn = rt.block_on(store.open("bench")).expect("open");
  rt.block_on(store.execute(&conn, "CREATE TABLE items (id INTEGER, name TEXT, payload TEXT)", &[])).expect("create");
  for i in 0..2_000i64 {
    rt.block_on(store.execute(&conn, "INSERT INTO items VALUES (?, ?, ?)", &[SqlValue::S64(i), SqlValue::Text(format!("item-{i:04}")), SqlValue::Text("x".repeat(128))])).expect("insert");
  }

  // 1. Concurrent SELECT queries across 4 tasks (1000 queries each)
  let start = Instant::now();
  rt.block_on(async {
    let mut handles = Vec::with_capacity(4);
    for t in 0..4i64 {
      let s = store.clone();
      let c = s.open("bench").await.expect("open worker");
      handles.push(tokio::spawn(async move {
        for i in 0..500i64 {
          let target = (t * 500 + i) % 2_000;
          let rows = s.query(&c, "SELECT * FROM items WHERE id = ?", &[SqlValue::S64(target)]).await.expect("query");
          black_box(rows.rows.len());
        }
      }));
    }
    for h in handles {
      h.await.expect("join");
    }
  });
  let read_ms = start.elapsed().as_secs_f64() * 1_000.0;
  eprintln!("BENCH in_memory_sql_concurrent_reads_4x500 | total_ms={read_ms:.3}");

  // 2. Transactional single-row INSERT + COMMIT on a 2,000-row table (500 txns)
  let start = Instant::now();
  rt.block_on(async {
    for i in 0..500i64 {
      let tx = store.begin(&conn).await.expect("begin");
      store.tx_execute(&tx, "INSERT INTO items VALUES (?, ?, ?)", &[SqlValue::S64(10_000 + i), SqlValue::Text(format!("tx-{i}")), SqlValue::Text("y".repeat(128))]).await.expect("tx_execute");
      store.commit(&tx).await.expect("commit");
    }
  });
  let tx_ms = start.elapsed().as_secs_f64() * 1_000.0;
  eprintln!("BENCH in_memory_sql_tx_insert_500_on_2000_rows | total_ms={tx_ms:.3}");
}
