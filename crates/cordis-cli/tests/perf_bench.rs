#![forbid(unsafe_code)]
#![cfg(all(feature = "runtime", not(target_arch = "wasm32")))]

use std::collections::{BTreeMap, HashMap};
use std::hint::black_box;
use std::time::{Duration, Instant};

use cordis_cli::{
  CMD_SPECS, CheckDiagnostic, CheckReport, CheckStatus, DependencyGraphSnapshot, DoctorCheck, DoctorReport, GraphFormat, Shell, WorkerConfig, apply_patches, bind_prefixed_env, dump_yaml, expand_env,
  extract_global_options, find_closest_match, find_command, format_check_report, format_dependency_graph, format_doctor_report, generate_completions, interpolate_env_with, is_sensitive_key,
  lookup_config_key, overlay_layers_to_patches, parse_args, parse_dotenv_with_diagnostics, parse_yaml, show_command_help, show_command_list,
};
use cordis_spec::value::ConfigValue;

fn bench(name: &str, iters: u32, mut f: impl FnMut()) {
  for _ in 0..(iters / 10).max(5) {
    f();
  }
  const SAMPLES: usize = 7;
  let mut times = [Duration::ZERO; SAMPLES];
  for slot in &mut times {
    let start = Instant::now();
    for _ in 0..iters {
      f();
    }
    *slot = start.elapsed();
  }
  times.sort_unstable();
  let median = times[SAMPLES / 2];
  let ns_per_op = median.as_secs_f64() * 1e9 / f64::from(iters);
  println!("BENCH|{name:<36}|{ns_per_op:>10.1} ns/op  (median of {SAMPLES} x {iters})");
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
#[ignore]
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
  let overlay_items = match parse_yaml(&make_overlay_yaml()).value {
    ConfigValue::Array(items) => items,
    _ => panic!("expected overlay array"),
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
