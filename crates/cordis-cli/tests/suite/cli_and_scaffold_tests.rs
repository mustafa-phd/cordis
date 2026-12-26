#![allow(unused_imports)]

use crate::common::{TestProject, assert_err_contains, cfg_val, sv};
#[cfg(feature = "json")]
use cordis_cli::export_config_json_schema;
use cordis_cli::{
  BUILTIN_TEMPLATES, BuildRunOptions, BuiltinTemplate, CANONICAL_CORDIS_PLUGIN_WIT, CANONICAL_WASI_HTTP_PROXY_WIT, CMD_SPECS, CliAction, CliError, ColorChoice, ConfigFormat, ConfigOutput, CreateArgs,
  DeclarativeWasiHttpRoute, DependencyGraphSnapshot, GraphFormat, InfoOptions, ManifestAction, SUPPORTED_TEMPLATE_NAMES, ScaffoldOptions, Shell, TargetState, WatchDebouncer, WorkerConfig,
  bind_cli_overrides, discover_config_path, ensure_safe_overwrite_target, extract_global_options, extract_plugin_builds, find_closest_match, find_command, format_dependency_graph,
  format_error_with_color, format_unknown_template_error, generate_completions, load_cli_env_for_config, next_debounced_batch, parse_args, parse_decl_wasi_http_routes, parse_yaml, prepare_dir,
  run_check, run_manifest, run_scaffold_with_args, run_scaffold_with_args_reader, run_wit_for_world, show_command_help, show_command_list, to_valid_cargo_name, try_collect_info,
  validate_template_rel_path, write_template_files,
};
#[cfg(feature = "builder")]
use cordis_cli::{BuildError, BuildSummary, DevWatchEvent, PluginBuildOutcome, PluginBuildSuccess, diff_plugin_specs, format_build_summary_lines, reload_dev_specs_on_watch_batch, run_dev};
use cordis_logger::OutputFormat;
use cordis_package_wasm::WasmResourceProfile;
use cordis_spec::ConfigValue;
use std::collections::BTreeMap;
use std::io::{Cursor, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::mpsc;

#[cfg(feature = "builder")]
fn run_bin(args: &[&str], envs: &[(&str, &str)]) -> std::process::Output {
  let mut cmd = Command::new(env!("CARGO_BIN_EXE_cordis"));
  cmd.args(args);
  for &(k, v) in envs {
    cmd.env(k, v);
  }
  cmd.output().unwrap()
}

#[test]
fn help_and_completions_cover_commands_aliases_globals_paths_and_enums() {
  for c in ["run", "start", "validate"] {
    assert!(find_command(c).is_some());
  }
  assert_eq!(find_closest_match("chek", &["check", "dev", "run"]), Some("check"));

  let root_help = show_command_list();
  for tok in ["-C, --cwd <dir>", "cordis [-C <dir>]", "-v, -V, --version", "-q, --quiet", "--color <when>", "[possible values: auto, always, never]"] {
    assert!(root_help.contains(tok), "root help missing {tok}:\n{root_help}");
  }
  assert!(show_command_help("check").unwrap().contains("cordis check"));

  let run_help = show_command_help("run").unwrap();
  for tok in ["Global options:", "-C, --cwd <dir>", "-q, --quiet", "--color <when>"] {
    assert!(run_help.contains(tok), "run help missing {tok}:\n{run_help}");
  }
  let build_help = show_command_help("build").unwrap();
  for tok in ["--plugin", "--json", "[possible values: plugin, wasi-http, wasi-cloud]"] {
    assert!(build_help.contains(tok), "build help missing {tok}:\n{build_help}");
  }
  assert!(!build_help.contains("plugin-v2"));
  assert!(show_command_help("config").unwrap().contains("[possible values: yaml, json, postcard]"));
  assert!(show_command_help("manifest").unwrap().contains("Subcommands:\n  compile\n  inspect\n  validate\n"));
  assert!(show_command_help("completions").unwrap().contains("Subcommands:\n  bash\n  zsh\n  fish\n  powershell\n"));
  for cmd in ["init", "new"] {
    let help = show_command_help(cmd).unwrap();
    for flag in ["--force", "--ignore-existing", "--git"] {
      assert!(help.contains(flag), "help {cmd} missing {flag}");
    }
  }

  for (sh, extra) in [
    (
      Shell::Bash,
      &["run|start)", "compile inspect validate", "minimal standard polyglot", "yaml json postcard", "compgen -d", "compgen -f", "--cwd", "--color", "help|h)", "ignore-existing", "git"][..],
    ),
    (
      Shell::Zsh,
      &[
        "'start:", "run|start)", "(-w --watch){-w,--watch}", "(compile inspect validate)", "(minimal standard polyglot)", "_directories", "_files", "--cwd", "--color", "help|h)", "ignore-existing",
        "git",
      ],
    ),
    (
      Shell::Fish,
      &[
        "__fish_seen_subcommand_from run start", "-a 'compile'", "-x -a 'minimal standard polyglot'", "__fish_complete_directories", "-s C -l cwd", "-l color", "__fish_seen_subcommand_from help",
        "ignore-existing", "git",
      ],
    ),
    (Shell::PowerShell, &["$_.Desc", "-C", "--cwd", "'start' =", "'manifest' =", "'compile'", "'validate'", "'minimal', 'standard', 'polyglot'", "'-w'", "PathKind", "--color", "'help'"]),
  ] {
    let out = generate_completions(sh);
    for tok in ["cwd", "quiet", "color", "auto", "always", "never"] {
      assert!(out.contains(tok), "missing {tok} in {sh} completions");
    }
    assert!(out.contains("-C") || out.contains("-s C"));
    assert!(out.contains("-q") || out.contains("-s q"));
    assert!(out.contains("-V") || out.contains("-s V"));
    assert!(!out.contains("plugin-v2"));
    for spec in &CMD_SPECS[1..] {
      assert!(out.contains(spec.name), "missing {} in {sh} completions", spec.name);
    }
    for &tok in extra {
      assert!(out.contains(tok), "missing `{tok}` in {sh} completions");
    }
  }
}

#[test]
fn global_options_extraction_color_and_short_flag_clusters() {
  type Case<'a> = (&'a [&'a str], Option<&'a str>, bool, ColorChoice, &'a [&'a str]);
  let cases: &[Case<'_>] = &[
    (&["-C", "/tmp/a", "check"], Some("/tmp/a"), false, ColorChoice::Auto, &["check"]),
    (&["-C=/tmp/a", "--cwd", "sub", "--cwd=leaf", "run"], Some("/tmp/a/sub/leaf"), false, ColorChoice::Auto, &["run"]),
    (&["-C", "rel", "-C", "/abs", "info"], Some("/abs"), false, ColorChoice::Auto, &["info"]),
    (&["--", "-C", "/nope"], None, false, ColorChoice::Auto, &["--", "-C", "/nope"]),
    (&["run", "-C", "foo"], Some("foo"), false, ColorChoice::Auto, &["run"]),
    (&["run", "--log-file", "-C", "app.yml"], None, false, ColorChoice::Auto, &["run", "--log-file", "-C", "app.yml"]),
    (&["check", "app.yml", "-C", "/tmp/proj", "-q", "--color", "always"], Some("/tmp/proj"), true, ColorChoice::Always, &["check", "app.yml"]),
    (&["--color=never", "--quiet", "run", "a.yml", "--", "-C", "/nope", "-q", "--color", "always"], None, true, ColorChoice::Never, &["run", "a.yml", "--", "-C", "/nope", "-q", "--color", "always"]),
    (&["build", "-p", "-q", "--plugin", "-C", "-m", "--color", "-pquick"], None, false, ColorChoice::Auto, &["build", "-p", "-q", "--plugin", "-C", "-m", "--color", "-pquick"]),
    (&["-qv"], None, true, ColorChoice::Auto, &["-v"]),
    (&["init", "-yq", "-C", "/tmp/init-dir"], Some("/tmp/init-dir"), true, ColorChoice::Auto, &["init", "-y"]),
    (&["-qC/tmp/a", "check"], Some("/tmp/a"), true, ColorChoice::Auto, &["check"]),
    (&["-qC=/tmp/b", "check"], Some("/tmp/b"), true, ColorChoice::Auto, &["check"]),
    (&["-qC", "/tmp/c", "check"], Some("/tmp/c"), true, ColorChoice::Auto, &["check"]),
    (&["run", "-wC", "/tmp/app"], Some("/tmp/app"), false, ColorChoice::Auto, &["run", "-w"]),
    (&["run", "-wC/tmp/app"], Some("/tmp/app"), false, ColorChoice::Auto, &["run", "-w"]),
    (&["run", "-qC", "/tmp/app"], Some("/tmp/app"), true, ColorChoice::Auto, &["run"]),
    (&["-qC/tmp/dir", "run"], Some("/tmp/dir"), true, ColorChoice::Auto, &["run"]),
    (&["run", "-qC/tmp/dir"], Some("/tmp/dir"), true, ColorChoice::Auto, &["run"]),
    (&["-qC", "/tmp/dir", "check"], Some("/tmp/dir"), true, ColorChoice::Auto, &["check"]),
    (&["-qC=/tmp/dir", "check"], Some("/tmp/dir"), true, ColorChoice::Auto, &["check"]),
    (&["-C/tmp/dir-q", "check"], Some("/tmp/dir-q"), false, ColorChoice::Auto, &["check"]),
  ];
  for &(args, cwd, quiet, color, rest) in cases {
    let (g, rem) = extract_global_options(&sv(args)).unwrap_or_else(|e| panic!("failed for {args:?}: {e}"));
    assert_eq!(g.cwd.as_deref(), cwd.map(Path::new), "cwd mismatch for {args:?}");
    assert_eq!(g.quiet, quiet, "quiet mismatch for {args:?}");
    assert_eq!(g.color, color, "color mismatch for {args:?}");
    assert_eq!(rem, sv(rest), "rest mismatch for {args:?}");
  }

  match parse_args(&sv(&["run", "-w"]), WorkerConfig::default()).unwrap() {
    CliAction::Run(o) => assert!(o.config.watch && o.config.path == "./cordis.yml"),
    other => panic!("expected Run, got {other:?}"),
  }

  for bad in [&["-C"][..], &["--cwd="], &["run", "-wC"], &["-qC"], &["run", "-qC"], &["-qC="], &["run", "-wC="]] {
    assert!(matches!(extract_global_options(&sv(bad)), Err(CliError::Syntax(_))), "expected syntax error for {bad:?}");
  }

  let err = extract_global_options(&sv(&["check", "--color", "alwayz"])).unwrap_err().to_string();
  assert!(err.contains("auto, always, never") && err.contains("Did you mean 'always'?"));

  assert!(ColorChoice::Auto.use_color(true, None));
  assert!(ColorChoice::Auto.use_color(true, Some("")));
  assert!(!ColorChoice::Auto.use_color(true, Some("1")));
  assert!(!ColorChoice::Auto.use_color(false, None));
  assert!(ColorChoice::Always.use_color(false, Some("1")));
  assert!(!ColorChoice::Never.use_color(true, None));

  assert!(format_error_with_color("check", "bad flag", true).contains("\x1b[1;31m"));
  assert!(!format_error_with_color("check", "bad flag", false).contains("\x1b["));
}

#[test]
fn parse_args_core_commands_aliases_flags_rotation_and_clustering() {
  match parse_args(&sv(&["check", "app.yml", "--json", "--mode", "production"]), WorkerConfig::default()).unwrap() {
    CliAction::Check(o) => assert!(o.path == "app.yml" && o.json && o.env.mode.as_deref() == Some("production")),
    other => panic!("unexpected: {other:?}"),
  }
  match parse_args(&sv(&["check", "--env-prefix", "MYAPP_", "--no-env", "cordis.yml"]), WorkerConfig::default()).unwrap() {
    CliAction::Check(o) => assert_eq!(o.env.env_prefix.as_deref(), Some("MYAPP_")),
    other => panic!("unexpected: {other:?}"),
  }
  match parse_args(&sv(&["check", "--no-env-prefix", "cordis.yml"]), WorkerConfig::default()).unwrap() {
    CliAction::Check(o) => assert_eq!(o.env.env_prefix, None),
    other => panic!("unexpected: {other:?}"),
  }
  match parse_args(&sv(&["build", "--release", "-j", "4", "--world", "plugin"]), WorkerConfig::default()).unwrap() {
    CliAction::Build(o) => assert!(o.build.release && o.build.jobs == Some(4) && o.build.world.as_deref() == Some("plugin")),
    other => panic!("unexpected: {other:?}"),
  }
  match parse_args(&sv(&["build", "--world", "wasi-http"]), WorkerConfig::default()).unwrap() {
    CliAction::Build(o) => assert_eq!(o.build.world.as_deref(), Some("wasi-http")),
    other => panic!("unexpected: {other:?}"),
  }
  match parse_args(&sv(&["build", "app.yml", "-p", "alpha", "--plugin", "beta", "--plugin=gamma", "--json"]), WorkerConfig::default()).unwrap() {
    CliAction::Build(o) => assert!(o.path == "app.yml" && o.plugins == vec!["alpha", "beta", "gamma"] && o.json),
    other => panic!("unexpected: {other:?}"),
  }
  for bad in [&["build", "--world", "plugin-with-schema"][..], &["build", "-j", "0"], &["run", "--wasm", "bad.node"]] {
    assert!(parse_args(&sv(bad), WorkerConfig::default()).is_err(), "expected error for {bad:?}");
  }

  // Log rotation & max-files validation
  for (subcmd, spec, expected) in [
    ("run", "none", "none"),
    ("run", "DAILY", "daily"),
    ("run", "HOURLY", "hourly"),
    ("run", "minutely", "minutely"),
    ("start", "size:10mb", "size:10mb"),
    ("run", "daily-or-size:64kb", "daily-or-size:64kb"),
    ("run", "hourly-or-size:32kb", "hourly-or-size:32kb"),
  ] {
    match parse_args(&sv(&[subcmd, "--log-file", "app.log", "--log-rotate", spec, "--log-max-files", "4"]), WorkerConfig::default()).unwrap() {
      CliAction::Run(o) => assert!(o.config.log_file.as_deref() == Some("app.log") && o.config.log_rotate.as_deref() == Some(expected) && o.config.log_max_files == Some(4)),
      other => panic!("unexpected: {other:?}"),
    }
  }
  for bad in [&["run", "--log-file", "app.log", "--log-rotate", "weekly"][..], &["run", "--log-file", "app.log", "--log-rotate", "size:0"], &["run", "--log-file", "app.log", "--log-max-files", "0"]] {
    assert!(matches!(parse_args(&sv(bad), WorkerConfig::default()), Err(CliError::Syntax(_))));
  }
  for args in [&["run", "--log-rotate", "daily"][..], &["start", "--log-rotate", "size:1mb"], &["run", "--log-max-files", "5"], &["run", "--log-file", "   ", "--log-rotate", "daily"]] {
    assert!(parse_args(&sv(args), WorkerConfig::default()).unwrap_err().to_string().contains("--log-file"));
  }

  // Option value aliases & case-insensitive templates
  assert!(matches!(parse_args(&sv(&["config", "--format", "yml"]), WorkerConfig::default()).unwrap(), CliAction::Config(o) if o.format == ConfigFormat::Yaml));
  assert!(matches!(parse_args(&sv(&["info", "--graph", "mmd"]), WorkerConfig::default()).unwrap(), CliAction::Info(o) if o.graph == Some(GraphFormat::Mermaid)));
  assert!(matches!(parse_args(&sv(&["check", "--graph", "graphviz"]), WorkerConfig::default()).unwrap(), CliAction::Check(o) if o.graph == Some(GraphFormat::Dot)));
  match parse_args(&sv(&["run", "--log-format", "text", "--wasm-profile", "strict"]), WorkerConfig::default()).unwrap() {
    CliAction::Run(o) => assert!(o.config.log_format == Some(OutputFormat::Pretty) && o.config.wasm_profile == Some(WasmResourceProfile::Minimal)),
    other => panic!("unexpected: {other:?}"),
  }
  assert!(matches!(parse_args(&sv(&["dev", "--wasm-profile", "balanced"]), WorkerConfig::default()).unwrap(), CliAction::Dev(o) if o.config.wasm_profile == Some(WasmResourceProfile::Standard)));
  assert!(matches!(parse_args(&sv(&["run", "--wasm-profile", "permissive"]), WorkerConfig::default()).unwrap(), CliAction::Run(o) if o.config.wasm_profile == Some(WasmResourceProfile::Polyglot)));
  assert_eq!(BuiltinTemplate::from_name("RUST-APP"), Some(BuiltinTemplate::RustApp));
  assert_eq!(BuiltinTemplate::from_name(" Wasm-Plugin "), Some(BuiltinTemplate::WasmPlugin));
  assert!(matches!(parse_args(&sv(&["init", "my-app", "--template", "RUST-APP"]), WorkerConfig::default()).unwrap(), CliAction::Init(o) if o.template.as_deref() == Some("RUST-APP")));

  // Version flags, info/doctor sibling flags
  for flag in ["-v", "-V", "--version", "-qv"] {
    match parse_args(&sv(&[flag]), WorkerConfig::default()).unwrap() {
      CliAction::Output(out) => assert!(out.contains(cordis_cli::CORDIS_VERSION)),
      other => panic!("expected Output for {flag}, got {other:?}"),
    }
  }
  assert!(matches!(parse_args(&sv(&["info", "--env-prefix", "MYAPP_"]), WorkerConfig::default()).unwrap(), CliAction::Info(o) if o.env.env_prefix.as_deref() == Some("MYAPP_")));
  assert!(matches!(parse_args(&sv(&["info", "--no-env-prefix"]), WorkerConfig::default()).unwrap(), CliAction::Info(o) if o.env.env_prefix.is_none()));
  assert!(matches!(parse_args(&sv(&["info", "--env-prefix", "X_", "--no-env-prefix"]), WorkerConfig::default()), Err(CliError::Syntax(_))));
  assert!(matches!(parse_args(&sv(&["doctor", "--target", "wasm32-wasip2"]), WorkerConfig::default()).unwrap(), CliAction::Doctor(o) if o.target.as_deref() == Some("wasm32-wasip2")));

  // Strict positional arity across subcommands
  let extra_cases: &[&[&str]] = &[
    &["help", "run", "extra"],
    &["init", "dir1", "extra"],
    &["new", "app1", "extra"],
    &["run", "a.yml", "extra"],
    &["dev", "a.yml", "extra"],
    &["build", "a.yml", "extra"],
    &["info", "a.yml", "extra"],
    &["check", "a.yml", "extra"],
    &["config", "a.yml", "extra"],
    &["doctor", "a.yml", "extra"],
    &["keygen", "extra"],
    &["sign-wasm", "a.wasm", "extra", "--key", "k.sk"],
    &["sign-ledger", "l.bin", "extra", "--key", "k.sk"],
    &["verify-ledger", "l.bin", "extra"],
    &["verify-wasm", "a.wasm", "extra"],
    &["wit", "export", "extra"],
    &["schema", "extra"],
    &["manifest", "validate", "m.json", "extra"],
    &["completions", "bash", "extra"],
  ];
  for &args in extra_cases {
    let err = parse_args(&sv(args), WorkerConfig::default()).expect_err(&format!("expected syntax error for {args:?}"));
    assert!(matches!(err, CliError::Syntax(_)) && err.to_string().contains("unexpected argument `extra`"), "{args:?}: {err}");
  }

  // OptSpec values validation & typo suggestions
  let suggestion_cases: &[(&[&str], &str, &str)] = &[
    (&["run", "--log-level", "inf"], "trace, debug, info, warn, error, silent", "Did you mean 'info'?"),
    (&["run", "--log-format", "jsn"], "pretty, json", "Did you mean 'json'?"),
    (&["run", "--wasm-profile", "minmal"], "minimal, standard, polyglot", "Did you mean 'minimal'?"),
    (&["config", "--format", "jsn"], "yaml, json, postcard", "Did you mean 'json'?"),
    (&["info", "--graph", "mermid"], "dot, mermaid, postcard", "Did you mean 'mermaid'?"),
    (&["schema", "--service", "servr"], "server, http, env, template, wasm-manifest", "Did you mean 'server'?"),
    (&["new", "demo", "--template", "wasm-plugn"], "rust-app, wasm-plugin", "Did you mean 'wasm-plugin'?"),
    (&["build", "--world", "plugn"], "plugin", "Did you mean 'plugin'?"),
    (&["--color", "nevr"], "auto, always, never", "Did you mean 'never'?"),
    (&["chek"], "check", "Did you mean 'check'?"),
    (&["help", "chek"], "check", "Did you mean 'check'?"),
    (&["wit", "exprt"], "export", "Did you mean 'export'?"),
    (&["manifest", "valdate", "m.json"], "compile, inspect, validate", "Did you mean 'validate'?"),
    (&["completions", "bsh"], "bash, zsh, fish, powershell", "Did you mean 'bash'?"),
    (&["check", "--jso"], "--json", "did you mean `--json`?"),
  ];
  for &(args, expected_choices, expected_hint) in suggestion_cases {
    let msg = parse_args(&sv(args), WorkerConfig::default()).expect_err(&format!("expected error for {args:?}")).to_string();
    assert!(msg.contains(expected_choices) && msg.contains(expected_hint), "for {args:?} got: {msg}");
  }

  // Short-flag clustering positive & boundary cases
  for args in [&["new", "demo", "-yt", "wasm-plugin"][..], &["new", "demo", "-yt=wasm-plugin"]] {
    assert!(matches!(parse_args(&sv(args), WorkerConfig::default()).unwrap(), CliAction::New(o) if o.yes && o.template.as_deref() == Some("wasm-plugin")));
  }
  assert!(matches!(parse_args(&sv(&["new", "demo", "-fytwasm-plugin"]), WorkerConfig::default()).unwrap(), CliAction::New(o) if o.forced && o.yes && o.template.as_deref() == Some("wasm-plugin")));
  assert!(matches!(parse_args(&sv(&["keygen", "-fs", "my.sk"]), WorkerConfig::default()).unwrap(), CliAction::Keygen(o) if o.force && o.out_secret == "my.sk"));
  assert!(matches!(parse_args(&sv(&["keygen", "-fs-p"]), WorkerConfig::default()).unwrap(), CliAction::Keygen(o) if o.force && o.out_secret == "-p"));
  assert!(matches!(parse_args(&sv(&["build", "-p日本語"]), WorkerConfig::default()).unwrap(), CliAction::Build(o) if o.plugins == vec!["日本語".to_string()]));
  assert!(matches!(parse_args(&sv(&["new", "demo", "-yyf"]), WorkerConfig::default()).unwrap(), CliAction::New(o) if o.yes && o.forced));
  assert!(matches!(parse_args(&sv(&["new", "--", "-yt"]), WorkerConfig::default()).unwrap(), CliAction::New(o) if o.project.as_deref() == Some("-yt") && !o.yes && o.template.is_none()));

  let bad_cluster = parse_args(&sv(&["new", "demo", "-yt", "wasm-plugn"]), WorkerConfig::default()).unwrap_err().to_string();
  assert!(bad_cluster.contains("rust-app, wasm-plugin") && bad_cluster.contains("Did you mean 'wasm-plugin'?"));
  assert!(parse_args(&sv(&["new", "demo", "-yt"]), WorkerConfig::default()).is_err());
  for bad in [&["new", "demo", "-yz"][..], &["new", "demo", "-zy"], &["-qz"], &["new", "demo", "-yé"]] {
    assert!(parse_args(&sv(bad), WorkerConfig::default()).unwrap_err().to_string().contains("unknown option"));
  }
  assert!(parse_args(&sv(&["keygen", "-fs"]), WorkerConfig::default()).unwrap_err().to_string().contains("requires a value"));
}

#[cfg(feature = "builder")]
#[test]
fn subprocess_cwd_exit_codes_quiet_color_and_keygen_scaffold_flags() {
  let dir = TestProject::new("cli-globals");
  let d = dir.path().to_str().unwrap();
  dir.write_file("cordis.yml", "plugins: []\n");

  // -C before and after subcommand, nonexistent dir, init --dry-run
  for args in [&["-C", d, "check"][..], &["check", "-C", d]] {
    let out = run_bin(args, &[]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("OK:"));
  }
  assert!(!run_bin(&["--cwd", "/nonexistent-cordis-dir-xyz-999", "check"], &[]).status.success());
  let init_dir = TestProject::new("cwd-init");
  assert!(run_bin(&["--cwd", init_dir.path().to_str().unwrap(), "init", "--yes", "--dry-run"], &[]).status.success());

  // -V succeeds, syntax errors exit 2, runtime errors exit 1
  let v_out = run_bin(&["-V"], &[]);
  assert!(v_out.status.success() && String::from_utf8_lossy(&v_out.stdout).contains(cordis_cli::CORDIS_VERSION));
  for args in [&["--unknown-flag"][..], &["check", "a.yml", "extra"], &["keygen", "extra"]] {
    assert_eq!(run_bin(args, &[]).status.code(), Some(2), "expected exit 2 for {args:?}");
  }
  let missing = dir.path().join("does-not-exist.yml");
  assert_eq!(run_bin(&["check", missing.to_str().unwrap()], &[]).status.code(), Some(1));

  // --quiet / -q suppresses routine output while keeping errors visible
  for args in [&["check", "-q", "-C", d][..], &["build", "--quiet", "--cwd", d]] {
    let out = run_bin(args, &[]);
    assert!(out.status.success() && String::from_utf8_lossy(&out.stdout).trim().is_empty());
  }
  let q_err = run_bin(&["check", "-q", missing.to_str().unwrap()], &[]);
  assert_eq!(q_err.status.code(), Some(1));
  assert!(!String::from_utf8_lossy(&q_err.stderr).trim().is_empty());

  // --color always / never / auto + NO_COLOR
  let c_always = run_bin(&["check", "--color", "always", "-C", d], &[("NO_COLOR", "1")]);
  assert!(c_always.status.success() && String::from_utf8_lossy(&c_always.stdout).contains("\x1b["));
  let c_err = run_bin(&["--color", "always", "--unknown-flag"], &[("NO_COLOR", "1")]);
  assert_eq!(c_err.status.code(), Some(2));
  assert!(String::from_utf8_lossy(&c_err.stderr).contains("\x1b[1;31m"));
  let c_never = run_bin(&["check", "--color", "never", "-C", d], &[]);
  assert!(c_never.status.success() && !String::from_utf8_lossy(&c_never.stdout).contains("\x1b["));
  let c_auto = run_bin(&["check", "--color", "auto", "-C", d], &[("NO_COLOR", "1")]);
  assert!(c_auto.status.success() && !String::from_utf8_lossy(&c_auto.stdout).contains("\x1b["));

  // Build summary quiet/color formatting helper
  let sum = BuildSummary {
    outcomes: vec![
      PluginBuildOutcome::Success(PluginBuildSuccess { id: "alpha".into(), output_path: PathBuf::from("dist/alpha.wasm"), bytes: 128, duration_ms: 12, signed: false }),
      PluginBuildOutcome::Failed { id: "beta".into(), error: BuildError::Message("compile failed".into()) },
    ],
  };
  let (q_out, q_err_lines) = format_build_summary_lines(&sum, true, false, false);
  assert!(q_out.is_empty() && q_err_lines.len() == 1 && q_err_lines[0].contains("Failed to build beta: compile failed"));
  let (c_out_lines, c_err_lines) = format_build_summary_lines(&sum, false, true, true);
  assert!(c_out_lines[0].contains("\x1b[32mBuilt\x1b[0m") && c_err_lines[0].contains("\x1b[1;31mFailed to build beta:\x1b[0m"));

  // Keygen defaults + custom paths + scaffold --git / --ignore-existing / --force mutual exclusion
  let key_dir = TestProject::new("cwd-keygen");
  let kd = key_dir.path().to_str().unwrap();
  assert!(run_bin(&["-C", kd, "keygen"], &[]).status.success());
  assert!(key_dir.path().join("cordis.ml-dsa-65.sk").is_file() && key_dir.path().join("cordis.ml-dsa-65.pk").is_file());
  assert!(run_bin(&["-C", kd, "keygen", "--out-secret", "custom.sk", "--out-public", "custom.pk"], &[]).status.success());
  assert!(key_dir.path().join("custom.sk").is_file() && key_dir.path().join("custom.pk").is_file());

  let scaf_dir = TestProject::new("cwd-scaf");
  let new_out = run_bin(&["-C", scaf_dir.path().to_str().unwrap(), "new", "demo-plug", "--template", "wasm-plugin", "--yes", "--git"], &[]);
  assert!(new_out.status.success());
  let stdout = String::from_utf8_lossy(&new_out.stdout);
  assert!(stdout.contains("./cordis.ml-dsa-65.sk") && stdout.contains("./cordis.ml-dsa-65.pk") && scaf_dir.path().join("demo-plug/.git").is_dir());

  let keep_dir = TestProject::new("cwd-keep");
  let kpd = keep_dir.path().to_str().unwrap();
  std::fs::create_dir_all(keep_dir.path().join("proj")).unwrap();
  std::fs::write(keep_dir.path().join("proj/existing.txt"), "keep-me").unwrap();
  let both = run_bin(&["-C", kpd, "new", "proj", "--yes", "--force", "--ignore-existing"], &[]);
  assert!(!both.status.success());
  let both_err = String::from_utf8_lossy(&both.stderr);
  assert!(both_err.contains("--force") && both_err.contains("--ignore-existing"));
  assert!(run_bin(&["-C", kpd, "new", "proj", "--yes", "--ignore-existing"], &[]).status.success());
  assert_eq!(std::fs::read_to_string(keep_dir.path().join("proj/existing.txt")).unwrap(), "keep-me");
  assert!(keep_dir.path().join("proj/cordis.yml").is_file());
  assert!(run_bin(&["-C", kpd, "new", "proj", "--yes", "--force"], &[]).status.success());
  assert!(!keep_dir.path().join("proj/existing.txt").exists() && keep_dir.path().join("proj/cordis.yml").is_file());
}

#[test]
fn discover_config_path_walks_ancestors_prefers_yml_over_yaml_and_skips_dirs() {
  let root = TestProject::new("discover-cfg");
  let nested = root.path().join("a/b/c");
  std::fs::create_dir_all(&nested).unwrap();

  std::fs::write(root.path().join("cordis.yaml"), "[]\n").unwrap();
  assert_eq!(discover_config_path(&nested), root.path().join("cordis.yaml").to_string_lossy());
  std::fs::create_dir_all(root.path().join("a/cordis.yml")).unwrap();
  assert_eq!(discover_config_path(&nested), root.path().join("cordis.yaml").to_string_lossy());
  std::fs::write(root.path().join("cordis.yml"), "[]\n").unwrap();
  assert_eq!(discover_config_path(&nested), root.path().join("cordis.yml").to_string_lossy());
  std::fs::write(root.path().join("a/b/cordis.yaml"), "[]\n").unwrap();
  assert_eq!(discover_config_path(&nested), root.path().join("a/b/cordis.yaml").to_string_lossy());

  #[cfg(feature = "builder")]
  {
    let out = run_bin(&["-C", nested.to_str().unwrap(), "info", "--json"], &[]);
    assert!(out.status.success(), "info failed: {}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("cordis.yaml"));
  }
}

#[test]
fn cli_docs_match_cmd_specs_and_relative_links_exist() {
  let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
  let repo_root = manifest_dir.parent().and_then(|p| p.parent()).expect("repo root");
  let cli_md = std::fs::read_to_string(repo_root.join("docs/guide/essentials/cli.md")).expect("read cli.md");

  for spec in CMD_SPECS.iter().skip(1) {
    assert!(cli_md.contains(&format!("`{}`", spec.name)), "docs/guide/essentials/cli.md missing command `{}`", spec.name);
    for opt in spec.options.iter().filter(|o| !matches!(o.long, "help" | "port" | "host" | "listen" | "run" | "trust-store" | "fix" | "role" | "out-trust-store" | "manifest" | "dir")) {
      assert!(cli_md.contains(&format!("--{}", opt.long)), "cli.md missing `--{}` (from `{}`)", opt.long, spec.name);
    }
  }

  fn collect_md(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for entry in rd.flatten() {
      let p = entry.path();
      if matches!(entry.file_name().to_str(), Some("node_modules" | "target" | "dist" | "build")) {
        continue;
      }
      if p.is_dir() {
        collect_md(&p, out);
      } else if p.extension().and_then(|e| e.to_str()) == Some("md") {
        out.push(p);
      }
    }
  }
  let mut md_files = vec![manifest_dir.join("README.md")];
  collect_md(&repo_root.join("docs"), &mut md_files);
  collect_md(&repo_root.join("examples"), &mut md_files);

  for md_path in md_files {
    let content = std::fs::read_to_string(&md_path).expect("read markdown");
    let parent = md_path.parent().expect("md parent");
    let mut in_fence = false;
    for line in content.lines() {
      if line.trim_start().starts_with("```") {
        in_fence = !in_fence;
        continue;
      }
      if in_fence {
        continue;
      }
      let bytes = line.as_bytes();
      let mut i = 0;
      while i + 2 < bytes.len() {
        if bytes[i] == b']' && bytes[i + 1] == b'(' {
          let start = i + 2;
          if let Some(rel_end) = line[start..].find(')') {
            let raw_target = line[start..start + rel_end].trim();
            let path_part = raw_target.split_whitespace().next().unwrap_or("").split('#').next().unwrap_or("").split('?').next().unwrap_or("");
            if !path_part.is_empty() && !["http://", "https://", "mailto:", "/"].iter().any(|p| path_part.starts_with(p)) {
              assert!(parent.join(path_part).exists(), "broken relative link `{raw_target}` in {}", md_path.display());
            }
            i = start + rel_end + 1;
            continue;
          }
        }
        i += 1;
      }
    }
  }
}

#[cfg(feature = "builder")]
#[tokio::test]
async fn dev_watch_overflow_and_quiet_log_level_e2e() {
  // 1. Watch channel overflow triggers config reload & spec diffing
  let dir = TestProject::new("dev-overflow-reload");
  dir.create_dir("plug-a");
  dir.create_dir("plug-b");
  let cfg = dir.path().join("cordis.yml");
  let p_a = "  - id: plug-a\n    name: ./dist/plug-a.wasm\n    source: ./plug-a\n    build: [\"sh\", \"-c\", \"true\"]\n";
  let p_a_mod = "  - id: plug-a\n    name: ./dist/plug-a.wasm\n    source: ./plug-a\n    build: [\"sh\", \"-c\", \"echo modified\"]\n";
  let p_b = "  - id: plug-b\n    name: ./dist/plug-b.wasm\n    source: ./plug-b\n    build: [\"sh\", \"-c\", \"true\"]\n";
  std::fs::write(&cfg, format!("plugins:\n{p_a}")).unwrap();

  let (env_opts, env_map, build_opts) = (crate::common::no_env_opts(), BTreeMap::new(), BuildRunOptions::default());
  let cfg_s = cfg.to_str().unwrap();
  let reload_input = cordis_cli::DevSpecReloadInput { config_path: cfg_s, build_opts: &build_opts, env_opts: &env_opts, base_process_env: &env_map, config_overrides: &[], plugins_filter: &[] };
  assert!(reload_dev_specs_on_watch_batch(&[DevWatchEvent::Plugin("plug-a".into())], false, reload_input).await.is_none());

  std::fs::write(&cfg, format!("plugins:\n{p_a}{p_b}")).unwrap();
  let (tx, mut rx) = mpsc::channel::<DevWatchEvent>(1);
  let overflow = Arc::new(AtomicBool::new(false));
  tx.try_send(DevWatchEvent::Plugin("plug-a".into())).unwrap();
  if let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(DevWatchEvent::ConfigReload) {
    overflow.store(true, Ordering::Release);
  }
  assert!(overflow.load(Ordering::Acquire));

  let mut deb = WatchDebouncer::with_limits(Duration::from_millis(10), Duration::from_millis(40), 4);
  let batch = next_debounced_batch(&mut rx, &overflow, &mut deb).await.unwrap();
  assert!(batch.overflowed && !batch.items.contains(&DevWatchEvent::ConfigReload));

  let initial = reload_dev_specs_on_watch_batch(&[DevWatchEvent::ConfigReload], false, reload_input).await.unwrap().unwrap();
  let reloaded = reload_dev_specs_on_watch_batch(&batch.items, batch.overflowed, reload_input).await.unwrap().unwrap();
  assert_eq!(reloaded.iter().map(|s| s.id.as_str()).collect::<Vec<_>>(), vec!["plug-a", "plug-b"]);
  let (unchanged, dirty) = diff_plugin_specs(&initial, &reloaded);
  assert!(!unchanged && dirty.is_empty());

  std::fs::write(&cfg, format!("plugins:\n{p_a_mod}{p_b}")).unwrap();
  let modified = reload_dev_specs_on_watch_batch(&[], true, reload_input).await.unwrap().unwrap();
  let (mod_changed, mod_dirty) = diff_plugin_specs(&reloaded, &modified);
  assert!(mod_changed && mod_dirty.iter().map(|s| s.id.as_str()).collect::<Vec<_>>() == vec!["plug-a"]);

  std::fs::write(&cfg, format!("plugins:\n{p_a_mod}")).unwrap();
  let removed = reload_dev_specs_on_watch_batch(&[], true, reload_input).await.unwrap().unwrap();
  let (rem_changed, rem_dirty) = diff_plugin_specs(&modified, &removed);
  assert!(rem_changed && rem_dirty.is_empty());

  // 2. --quiet wires error log level end-to-end unless overridden
  let qdir = TestProject::new("quiet-log-level-e2e").with_config("[]\n");
  let qcfg = qdir.cfg_path().to_path_buf();
  let run_case = |cli_args: &[&str], log_name: &str| {
    let log_path = qdir.path().join(log_name);
    let mut raw: Vec<String> = cli_args.iter().map(|s| (*s).to_owned()).collect();
    raw.push(qcfg.to_str().unwrap().to_owned());
    async move {
      let (globals, rem) = extract_global_options(&raw).unwrap();
      let CliAction::Dev(mut dev_opts) = parse_args(&rem, WorkerConfig::default()).unwrap() else { panic!("expected Dev") };
      dev_opts.config.log_file = Some(log_path.to_string_lossy().into_owned());
      dev_opts.config.watch = true;
      dev_opts.config.env.env_files = vec!["../escape.env".into()];
      dev_opts.config.env.no_env = false;
      let env = load_cli_env_for_config(&dev_opts.config.path, &crate::common::no_env_opts(), None).unwrap();
      assert_eq!(run_dev(*dev_opts, cordis_cli::DevExec { cli_env: Some(&env), output: globals.output_options(), ..Default::default() }, std::future::ready(())).await.unwrap(), 0);
      std::fs::read_to_string(&log_path).unwrap_or_default()
    }
  };
  assert!(run_case(&["dev", "--no-hmr", "--skip-build"], "normal.log").await.contains("skipping .env watcher candidate"));
  assert!(!run_case(&["--quiet", "dev", "--no-hmr", "--skip-build"], "quiet.log").await.contains("skipping .env watcher candidate"));
  assert!(run_case(&["--quiet", "dev", "--no-hmr", "--skip-build", "--log-level", "warn"], "override.log").await.contains("skipping .env watcher candidate"));
}

#[cfg(feature = "builder")]
#[test]
fn check_info_mermaid_manifest_and_schema_regressions() {
  // 1. Check resolves overlays & env without --config overrides and fails on bad overlay
  let dir = TestProject::new("check-overlay");
  let (cfg, overlay) = (dir.path().join("cordis.yml"), dir.path().join("cordis.development.yml"));
  let env_opts = crate::common::no_env_opts();
  std::fs::write(&cfg, "plugins:\n  - id: srv\n    name: \"@cordisjs/server\"\n    config:\n      port: 3000\n").unwrap();
  std::fs::write(&overlay, "plugins:\n  - id: srv\n    config:\n      host: \"${REQUIRED_HOST:?missing host}\"\n").unwrap();

  let r_missing = run_check(
    &cordis_cli::CheckOptions { path: cfg.to_string_lossy().into_owned(), extra_plugins: [].to_vec(), env: env_opts.clone(), config_overrides: [].to_vec(), json: false, graph: None },
    Some(&BTreeMap::new()),
  );
  assert!(!r_missing.is_ok() && r_missing.diagnostics.iter().any(|d| d.message.contains("missing host") || d.message.contains("REQUIRED_HOST")));

  let env = BTreeMap::from([("REQUIRED_HOST".into(), "127.0.0.1".into())]);
  assert!(
    run_check(
      &cordis_cli::CheckOptions { path: cfg.to_string_lossy().into_owned(), extra_plugins: [].to_vec(), env: env_opts.clone(), config_overrides: [].to_vec(), json: false, graph: None },
      Some(&env)
    )
    .is_ok()
  );

  std::fs::write(&overlay, "plugins: [unterminated\n").unwrap();
  let r_bad = run_check(
    &cordis_cli::CheckOptions { path: cfg.to_string_lossy().into_owned(), extra_plugins: [].to_vec(), env: env_opts.clone(), config_overrides: [].to_vec(), json: false, graph: None },
    Some(&env),
  );
  assert!(!r_bad.is_ok() && r_bad.diagnostics.iter().any(|d| d.kind == "config_error"));

  // 2. try_collect_info & `cordis info --config` apply overrides
  let idir = TestProject::new("info-overrides").with_config("log_level: info\nmode: development\nplugins: []\n");
  let icfg = idir.cfg_path().to_path_buf();
  let info = try_collect_info(&InfoOptions {
    config_path: icfg.to_string_lossy().into_owned(),
    log_level: None,
    env: env_opts,
    config_overrides: vec![("log_level".into(), "debug".into()), ("mode".into(), "staging".into())],
    json: false,
    graph: None,
  })
  .unwrap();
  assert_eq!((info.log_level.as_str(), info.mode.as_str()), ("debug", "staging"));
  let out = run_bin(&["info", "--no-env", "--json", "--config", "log_level=warn", "--config", "mode=production", icfg.to_str().unwrap()], &[]);
  assert!(out.status.success());
  let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
  assert_eq!((&json["log_level"], &json["mode"]), (&serde_json::json!("warn"), &serde_json::json!("production")));

  // 3. Mermaid emits isolated nodes and quotes special IDs
  let snap =
    DependencyGraphSnapshot { nodes: vec!["@cordisjs/server".into(), "./plugins/auth.wasm".into(), "solo\"node".into()], edges: vec![("./plugins/auth.wasm".into(), "@cordisjs/server".into())] };
  let ConfigOutput::Text(mmd) = format_dependency_graph(&snap, GraphFormat::Mermaid).unwrap() else { panic!("expected text") };
  for tok in ["graph TD", "\"@cordisjs/server\"", "\"./plugins/auth.wasm\" --> \"@cordisjs/server\"", "\"solo\\\"node\""] {
    assert!(mmd.contains(tok), "mermaid missing {tok}: {mmd}");
  }

  // 4. Manifest validate --json escapes special chars
  #[cfg(feature = "json")]
  {
    let mdir = TestProject::new("manifest-json");
    let weird = mdir.path().join("quoted\"name\\manifest.json");
    std::fs::write(&weird, r#"{"name":"demo"}"#).unwrap();
    let direct = run_manifest(&ManifestAction::Validate { path: weird.to_string_lossy().into_owned(), json: true }).expect("run_manifest validate --json must succeed");
    let direct_parsed: serde_json::Value = serde_json::from_str(&direct).unwrap();
    assert_eq!(direct_parsed["valid"], serde_json::json!(true));
    let mout = run_bin(&["manifest", "validate", "--json", weird.to_str().unwrap()], &[]);
    assert!(mout.status.success(), "manifest validate --json must succeed: {}", String::from_utf8_lossy(&mout.stderr));
    let parsed: serde_json::Value = serde_json::from_str(String::from_utf8_lossy(&mout.stdout).trim()).unwrap();
    assert_eq!(parsed["valid"], serde_json::json!(true));
    assert_eq!(parsed["path"], serde_json::json!(weird.to_string_lossy().as_ref()));

    // 5. Exported config JSON schema omits stale js, ts, populate
    let schema: serde_json::Value = serde_json::from_str(&export_config_json_schema(None).unwrap()).unwrap();
    let toolchains: Vec<&str> = schema["properties"]["builds"]["items"]["properties"]["toolchain"]["enum"].as_array().unwrap().iter().filter_map(|v| v.as_str()).collect();
    assert_eq!(toolchains, vec!["auto", "rust"]);
    let env_schema: serde_json::Value = serde_json::from_str(&export_config_json_schema(Some("@cordisjs/env")).unwrap()).unwrap();
    assert!(!env_schema["properties"].as_object().unwrap().contains_key("populate"));
  }
}

#[cfg(feature = "builder")]
#[cfg(unix)]
#[test]
fn build_propagates_dotenv_variables_into_spawned_child_processes() {
  let dir = TestProject::new("build-dotenv");
  let plugin_dir = dir.path().join("my-plugin");
  std::fs::create_dir_all(&plugin_dir).unwrap();
  dir.write_file(".env", "BUILD_MARKER_FROM_DOTENV=hello-from-dotenv\n");

  let (script, captured, out_wasm) = (plugin_dir.join("build.sh"), dir.path().join("captured-env.txt"), dir.path().join("dist/my-plugin.wasm"));
  std::fs::write(
    &script,
    format!(
      "#!/bin/sh\nset -e\nprintf '%s' \"$BUILD_MARKER_FROM_DOTENV\" > '{}'\nmkdir -p '{}'\nprintf '\\000asm\\015\\000\\001\\000' > '{}'\n",
      captured.display(),
      out_wasm.parent().unwrap().display(),
      out_wasm.display()
    ),
  )
  .unwrap();
  std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

  let cfg = dir.path().join("cordis.yml");
  std::fs::write(&cfg, "plugins:\n  - id: my-plugin\n    name: ./dist/my-plugin.wasm\n    source: ./my-plugin\n    build:\n      - sh\n      - ./build.sh\n").unwrap();
  let out = std::process::Command::new(env!("CARGO_BIN_EXE_cordis")).current_dir(dir.path()).args(["build", cfg.to_str().unwrap()]).output().unwrap();
  assert!(out.status.success(), "stdout: {}\nstderr: {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
  assert_eq!(std::fs::read_to_string(&captured).unwrap(), "hello-from-dotenv");
}

#[cfg(feature = "builder")]
struct CliRes {
  code: i32,
  stdout: String,
  stderr: String,
  output: String,
  cwd: PathBuf,
  _dir: Option<TestProject>,
}

#[cfg(feature = "builder")]
fn run_in(cwd: &Path, args: &[&str], stdin_data: Option<&str>) -> CliRes {
  let mut child = Command::new(env!("CARGO_BIN_EXE_cordis")).current_dir(cwd).arg("new").args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
  if let (Some(mut stdin), Some(data)) = (child.stdin.take(), stdin_data) {
    let _ = stdin.write_all(data.as_bytes());
  }
  let out = child.wait_with_output().unwrap();
  let (stdout, stderr) = (String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned());
  let output = format!("{stdout}{stderr}");
  CliRes { code: out.status.code().unwrap_or(1), stdout, stderr, output, cwd: cwd.to_path_buf(), _dir: None }
}

#[cfg(feature = "builder")]
fn run_cli(args: &[&str], stdin_data: Option<&str>) -> CliRes {
  let dir = TestProject::new("run");
  let mut res = run_in(&dir, args, stdin_data);
  res._dir = Some(dir);
  res
}

#[cfg(feature = "builder")]
#[test]
fn dry_run_force_symlink_ancestors_and_git_behaviors() {
  // 1. Dry-run (fresh, existing with --force, non-empty without --force)
  let r1 = run_cli(&["demo", "--template", "rust-app", "--dry-run"], None);
  assert_eq!(r1.code, 0, "{}", r1.output);
  for tok in ["Dry run (no files will be modified)", "Template: rust-app (built-in offline)", "demo/Cargo.toml", "demo/src/main.rs", "demo/cordis.yml"] {
    assert!(r1.stdout.contains(tok));
  }
  assert!(!r1.cwd.join("demo").exists());

  let cwd2 = TestProject::new("dry-run-existing");
  std::fs::create_dir_all(cwd2.join("demo/.git")).unwrap();
  std::fs::write(cwd2.join("demo/keep.txt"), "do-not-delete").unwrap();
  let r2 = run_in(&cwd2, &["demo", "--template", "wasm-plugin", "--dry-run", "--force"], None);
  assert_eq!(r2.code, 0, "{}", r2.output);
  assert!(r2.stdout.contains("overwrite non-empty directory \"demo\"") && r2.stdout.contains("demo/src/lib.rs"));
  assert_eq!(std::fs::read_to_string(r2.cwd.join("demo/keep.txt")).unwrap(), "do-not-delete");
  assert!(!r2.cwd.join("demo/Cargo.toml").exists());

  let cwd3 = TestProject::new("dry-run-non-empty-fail");
  std::fs::create_dir_all(cwd3.join("demo")).unwrap();
  std::fs::write(cwd3.join("demo/keep.txt"), "safe").unwrap();
  let r3 = run_in(&cwd3, &["demo", "--template", "rust-app", "--yes", "--dry-run"], None);
  assert!(r3.code == 1 && r3.stderr.contains("is not empty") && std::fs::read_to_string(r3.cwd.join("demo/keep.txt")).unwrap() == "safe");

  // 2. --force / -f clears non-.git entries and preserves .git
  for flag in ["--force", "-f"] {
    let cwd = TestProject::new("force-alias");
    std::fs::create_dir_all(cwd.join("demo/.git")).unwrap();
    std::fs::write(cwd.join("demo/.git/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(cwd.join("demo/stale.txt"), "old").unwrap();
    let r = run_in(&cwd, &["demo", "--template", "rust-app", "--yes", flag], None);
    assert_eq!(r.code, 0, "flag {flag}: {}", r.output);
    assert!(!r.cwd.join("demo/stale.txt").exists() && r.cwd.join("demo/Cargo.toml").exists() && r.cwd.join("demo/src/main.rs").exists());
    assert_eq!(std::fs::read_to_string(r.cwd.join("demo/.git/HEAD")).unwrap(), "ref: refs/heads/main\n");
  }

  // 3. Refuses symlink target & git init via API (unix)
  #[cfg(unix)]
  {
    use std::os::unix::fs::symlink;
    let cwd = TestProject::new("symlink-target");
    std::fs::create_dir_all(cwd.join("real-dir")).unwrap();
    std::fs::write(cwd.join("real-dir/keep.txt"), "untouched").unwrap();
    symlink(cwd.join("real-dir"), cwd.join("linked-app")).unwrap();
    let r = run_in(&cwd, &["linked-app", "--yes", "--force"], None);
    assert!(r.code == 1 && r.stderr.contains("symlink") && std::fs::read_to_string(r.cwd.join("real-dir/keep.txt")).unwrap() == "untouched");

    let gcwd = TestProject::new("git-api");
    assert_eq!(run_scaffold_with_args(ScaffoldOptions::default(), CreateArgs { project: Some("git-app".into()), yes: true, git: true, ..Default::default() }, &gcwd), 0);
    assert!(gcwd.join("git-app/.git").is_dir());
  }

  // 4. Refuses to overwrite non-empty cwd or ancestors in all modes
  let base = TestProject::new("refuse-ancestors");
  let (parent, workdir) = (base.join("workspace"), base.join("workspace/app"));
  std::fs::create_dir_all(&workdir).unwrap();
  std::fs::write(parent.join("parent-keep.txt"), "parent-safe").unwrap();
  std::fs::write(workdir.join("keep.txt"), "cwd-safe").unwrap();
  let ancestor_abs = parent.to_string_lossy().into_owned();
  let targets = [
    ".",
    "..",
    "../app",
    ancestor_abs.as_str(),
    #[cfg(unix)]
    "/",
  ];
  for target in targets {
    for (args, stdin, expect_menu) in [
      (&[target, "--template", "rust-app", "--yes", "--force"][..], None, false),
      (&[target, "--template", "rust-app", "--dry-run", "--force"], None, false),
      (&[target, "--template", "rust-app"], Some("y\n"), true),
    ] {
      let r = run_in(&workdir, args, stdin);
      assert_eq!(r.code, 1, "target {target:?}: {}", r.output);
      assert!(r.stderr.contains("ancestor directory"), "target {target:?}: {}", r.stderr);
      if expect_menu {
        assert!(r.stdout.contains("Select an action"), "target {target:?}: {}", r.stdout);
      }
    }
  }
  assert_eq!(std::fs::read_to_string(workdir.join("keep.txt")).unwrap(), "cwd-safe");
  assert_eq!(std::fs::read_to_string(parent.join("parent-keep.txt")).unwrap(), "parent-safe");
  assert!(!workdir.join("Cargo.toml").exists() && !parent.join("Cargo.toml").exists());

  // 5. Allows scaffolding into empty `.` and non-empty sibling
  let empty_cwd = TestProject::new("empty-dot");
  let r_dot = run_in(&empty_cwd, &[".", "--template", "rust-app", "--yes"], None);
  assert!(r_dot.code == 0 && r_dot.cwd.join("Cargo.toml").exists() && r_dot.cwd.join("cordis.yml").exists() && r_dot.cwd.join("src/main.rs").exists());

  let sbase = TestProject::new("sibling-overwrite");
  let (sibling, swd) = (sbase.join("app"), sbase.join("app2"));
  std::fs::create_dir_all(&sibling).unwrap();
  std::fs::create_dir_all(&swd).unwrap();
  std::fs::write(sibling.join("old.txt"), "stale").unwrap();
  std::fs::write(swd.join("cwd.txt"), "keep-me").unwrap();
  let r_sib = run_in(&swd, &["../app", "--template", "wasm-plugin", "--yes", "--force"], None);
  assert!(r_sib.code == 0 && !sibling.join("old.txt").exists() && sibling.join("Cargo.toml").exists() && sibling.join("cordis.yml").exists() && sibling.join("src/lib.rs").exists());
  assert_eq!(std::fs::read_to_string(swd.join("cwd.txt")).unwrap(), "keep-me");
}

#[cfg(feature = "builder")]
#[test]
fn interactive_eof_template_picker_and_non_empty_dot() {
  // 1. EOF on project name, template picker, non-empty dir, existing file
  let r1 = run_cli(&[], Some(""));
  assert!(r1.code == 1 && r1.stderr.contains("--yes") && std::fs::read_dir(&r1.cwd).unwrap().next().is_none());

  let r2 = run_cli(&["cancelled"], Some(""));
  assert!(r2.code == 1 && r2.stderr.contains("--template") && r2.stderr.contains("--yes") && !r2.cwd.join("cancelled").exists());

  let cwd3 = TestProject::new("eof-overwrite");
  std::fs::create_dir_all(cwd3.join("existing")).unwrap();
  std::fs::write(cwd3.join("existing/keep.txt"), "important").unwrap();
  let r3 = run_in(&cwd3, &["existing", "--template", "rust-app"], Some(""));
  assert!(r3.code == 1 && r3.stderr.contains("--force") && !r3.stderr.contains("--forced") && !r3.stderr.contains("--yes"));
  assert_eq!(std::fs::read_to_string(r3.cwd.join("existing/keep.txt")).unwrap(), "important");
  assert!(!r3.cwd.join("existing/Cargo.toml").exists());

  let cwd4 = TestProject::new("eof-overwrite-file");
  std::fs::write(cwd4.join("existing-file"), "keep me").unwrap();
  let r4 = run_in(&cwd4, &["existing-file", "--template", "rust-app"], Some(""));
  assert!(r4.code == 1 && r4.stderr.contains("--force") && !r4.stderr.contains("--forced") && !r4.stderr.contains("--yes"));
  assert!(r4.cwd.join("existing-file").is_file() && std::fs::read_to_string(r4.cwd.join("existing-file")).unwrap() == "keep me");

  // 2. Interactive template picker: numeric 1 & 2, invalid retry, empty Enter default
  let r_rust = run_cli(&["rust-demo"], Some("1\n"));
  assert!(
    r_rust.code == 0
      && r_rust.stdout.contains("[1-4 or name]")
      && r_rust.stdout.contains("rust-app")
      && r_rust.stdout.contains("wasm-plugin")
      && r_rust.stdout.contains("wasi-http")
      && r_rust.stdout.contains("wasi-cloud")
      && r_rust.cwd.join("rust-demo/src/main.rs").exists()
  );

  let r_wasm = run_cli(&["demo"], Some("2\n"));
  assert!(r_wasm.code == 0 && r_wasm.stdout.contains("Select a template:") && r_wasm.cwd.join("demo/src/lib.rs").exists() && r_wasm.cwd.join("demo/cordis.yml").exists());
  for tok in ["  cordis dev", "  cordis build", "  cordis run"] {
    assert!(r_wasm.stdout.contains(tok));
  }

  let r_retry = run_cli(&["my-app"], Some("unknown\nrust-app\n"));
  assert!(r_retry.code == 0 && r_retry.stderr.contains("Invalid template selection") && r_retry.cwd.join("my-app/src/main.rs").exists() && r_retry.stdout.contains("  cargo run"));

  let r_def = run_cli(&["srv"], Some("\n"));
  assert!(r_def.code == 0 && r_def.cwd.join("srv/src/main.rs").exists() && r_def.stdout.contains("  cargo run"));

  // 3. Interactive non-empty `.`: remove refused, ignore allowed
  let cwd_rm = TestProject::new("interactive-dot-remove-cli");
  std::fs::write(cwd_rm.join("keep.txt"), "safe").unwrap();
  let r_rm = run_in(&cwd_rm, &[".", "--template", "rust-app"], Some("2\n"));
  assert!(r_rm.code == 1 && r_rm.stderr.contains("refusing ancestor directory") && std::fs::read_to_string(cwd_rm.join("keep.txt")).unwrap() == "safe" && !cwd_rm.join("Cargo.toml").exists());

  let cwd_ign = TestProject::new("interactive-dot-ignore-cli");
  std::fs::write(cwd_ign.join("keep.txt"), "safe").unwrap();
  let r_ign = run_in(&cwd_ign, &[".", "--template", "rust-app"], Some("3\n"));
  assert!(r_ign.code == 0 && std::fs::read_to_string(cwd_ign.join("keep.txt")).unwrap() == "safe" && cwd_ign.join("Cargo.toml").is_file());
}

#[cfg(feature = "builder")]
#[test]
fn scaffolds_builtin_templates_api_and_rejects_legacy_templates() {
  // 1. Default rust-app offline
  let r1 = run_cli(&["demo", "--yes"], None);
  assert_eq!(r1.code, 0, "{}", r1.output);
  let cargo1 = std::fs::read_to_string(r1.cwd.join("demo/Cargo.toml")).unwrap();
  let main1 = std::fs::read_to_string(r1.cwd.join("demo/src/main.rs")).unwrap();
  let tc1 = std::fs::read_to_string(r1.cwd.join("demo/rust-toolchain.toml")).unwrap();
  let yml1 = std::fs::read_to_string(r1.cwd.join("demo/cordis.yml")).unwrap();
  for tok in [
    "resolver = \"3\"", "name = \"demo\"", "edition = \"2024\"", "rust-version = \"1.100.1\"", "cordis-core", "cordis-server", "ntex", "tokio", "serde", "futures-util", "postcard",
    "unsafe_code = \"forbid\"", "overflow-checks = true", "panic = \"unwind\"",
  ] {
    assert!(cargo1.contains(tok), "rust-app Cargo.toml missing {tok}");
  }
  assert!(!cargo1.contains("regex"));
  for tok in ["#![forbid(unsafe_code)]", "cordis_core", "cordis_server", "POSTCARD_CONTENT_TYPE", "demo"] {
    assert!(main1.contains(tok));
  }
  assert!(tc1.contains("1.100.1") && yml1.contains("demo") && yml1.contains("[]"));
  assert!(!r1.cwd.join("demo/package.json").exists() && !r1.cwd.join("demo/.yarn").exists());
  for tok in ["  cd demo", "  cargo check", "  cargo test", "  cargo run", "  cordis check", "  cordis doctor", "  cordis run"] {
    assert!(r1.stdout.contains(tok));
  }

  let r_exp = run_cli(&["my-svc", "--template", "rust-app", "--yes"], None);
  assert!(r_exp.code == 0 && r_exp.cwd.join("my-svc/Cargo.toml").exists() && r_exp.cwd.join("my-svc/src/main.rs").exists() && r_exp.cwd.join("my-svc/cordis.yml").exists());

  // 2. Explicit wasm-plugin offline
  let r2 = run_cli(&["my-plugin", "--template", "wasm-plugin", "--yes"], None);
  assert_eq!(r2.code, 0, "{}", r2.output);
  let cargo2 = std::fs::read_to_string(r2.cwd.join("my-plugin/Cargo.toml")).unwrap();
  let lib2 = std::fs::read_to_string(r2.cwd.join("my-plugin/src/lib.rs")).unwrap();
  let tc2 = std::fs::read_to_string(r2.cwd.join("my-plugin/rust-toolchain.toml")).unwrap();
  let yml2 = std::fs::read_to_string(r2.cwd.join("my-plugin/cordis.yml")).unwrap();
  let readme2 = std::fs::read_to_string(r2.cwd.join("my-plugin/README.md")).unwrap();
  for tok in [
    "resolver = \"3\"", "name = \"my-plugin\"", "edition = \"2024\"", "rust-version = \"1.100.1\"", "cdylib", "cordis-package-sdk", "serde", "postcard", "unsafe_code = \"forbid\"",
    "overflow-checks = true",
  ] {
    assert!(cargo2.contains(tok));
  }
  assert!(!cargo2.contains("regex"));
  for tok in ["#![forbid(unsafe_code)]", "CordisPlugin", "export_plugin!", "postcard::from_bytes", "my-plugin"] {
    assert!(lib2.contains(tok));
  }
  assert!(r2.cwd.join("my-plugin/tests/plugin_tests.rs").is_file() && tc2.contains("wasm32-wasip2") && !r2.cwd.join("my-plugin/package.json").exists());
  for tok in [
    "- id: my-plugin", "name: ./target/wasm32-wasip2/release/my_plugin.wasm", "source: .", "toolchain: rust", "profile: standard", "cordis dev", "cordis build", "cordis keygen",
    "cordis build --release --sign-key ./cordis.ml-dsa-65.sk", "cordis run --trust-key ./cordis.ml-dsa-65.pk",
  ] {
    assert!(yml2.contains(tok));
  }
  for tok in [
    "cordis dev", "cordis build", "cordis keygen", "cordis build --release --sign-key ./cordis.ml-dsa-65.sk", "cordis run --trust-key ./cordis.ml-dsa-65.pk", "cordis check", "cordis doctor",
    "cargo test",
  ] {
    assert!(readme2.contains(tok));
  }
  for content in [&yml2, &readme2, &r2.stdout] {
    assert!(!content.contains("./cordis.key") && !content.contains("./cordis.pub"));
  }
  for content in [&cargo2, &lib2, &tc2, &yml2, &readme2] {
    for forbidden in ["wasm-bindgen", "wasm_bindgen", "js-sys", "serde-wasm-bindgen"] {
      assert!(!content.contains(forbidden));
    }
  }
  for tok in [
    "  cd my-plugin", "  cargo test", "  cordis dev", "  cordis build --release --sign-key ./cordis.ml-dsa-65.sk", "  cordis check", "  cordis doctor",
    "  cordis run --trust-key ./cordis.ml-dsa-65.pk", "  cordis run --wasm ./target/wasm32-wasip2/release/my_plugin.wasm --trust-key ./cordis.ml-dsa-65.pk",
  ] {
    assert!(r2.stdout.contains(tok));
  }
  assert!(!r2.stdout.contains("  cargo build --target wasm32-wasip2 --release"));

  // 3. Public helpers, postcard round-trip, legacy template rejections
  assert_eq!(to_valid_cargo_name("My App!"), "my-app");
  assert!(validate_template_rel_path(".GIT/config").unwrap_err().contains("unsafe template path"));
  let opts = ScaffoldOptions::default();
  assert_eq!(opts.template, "rust-app");
  assert_eq!(postcard::from_bytes::<ScaffoldOptions>(&postcard::to_allocvec(&opts).unwrap()).unwrap(), opts);
  let args = CreateArgs { dry_run: true, forced: true, template: Some("wasm-plugin".into()), yes: true, project: Some("demo".into()), ..Default::default() };
  assert_eq!(postcard::from_bytes::<CreateArgs>(&postcard::to_allocvec(&args).unwrap()).unwrap(), args);

  for template in ["wasm-plugin-c", "wasm-plugin-cpp", "wasm-plugin-go", "wasm-plugin-python", "wasm-plugin-js", "wasm-plugin-ts", "wasm-plugin-ruby"] {
    let rej = run_cli(&["legacy-demo", "--template", template, "--yes"], None);
    assert!(rej.code == 2 && rej.stderr.contains("rust-app, wasm-plugin"));
  }

  // 4. run_scaffold_with_args direct API
  let cwd = TestProject::new("with-args");
  assert_eq!(run_scaffold_with_args(ScaffoldOptions::default(), CreateArgs { project: Some("lib-app".into()), template: Some("rust-app".into()), yes: true, ..Default::default() }, &cwd), 0);
  assert!(cwd.join("lib-app/Cargo.toml").is_file() && cwd.join("lib-app/cordis.yml").is_file());

  assert_eq!(
    run_scaffold_with_args(ScaffoldOptions::default(), CreateArgs { project: Some("dry-only".into()), template: Some("wasm-plugin".into()), dry_run: true, yes: true, ..Default::default() }, &cwd),
    0
  );
  assert!(!cwd.join("dry-only").exists());

  let inplace = TestProject::new("with-args-inplace");
  std::fs::create_dir_all(inplace.join(".git")).unwrap();
  std::fs::write(inplace.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
  assert_eq!(run_scaffold_with_args(ScaffoldOptions::default(), CreateArgs { project: Some(".".into()), template: Some("wasm-plugin".into()), yes: true, ..Default::default() }, &inplace), 0);
  assert!(inplace.join("Cargo.toml").is_file() && inplace.join("wit/cordis-plugin.wit").is_file() && inplace.join(".git/HEAD").is_file());

  let sibling = cwd.join("existing-plugin");
  std::fs::create_dir_all(sibling.join(".git")).unwrap();
  std::fs::write(sibling.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
  std::fs::write(sibling.join("old.txt"), "stale").unwrap();
  assert_eq!(
    run_scaffold_with_args(
      ScaffoldOptions::default(),
      CreateArgs { project: Some("existing-plugin".into()), template: Some("wasm-plugin".into()), forced: true, yes: true, ..Default::default() },
      &cwd
    ),
    0
  );
  assert!(sibling.join("Cargo.toml").is_file() && sibling.join(".git/HEAD").is_file() && !sibling.join("old.txt").exists());

  assert_eq!(run_scaffold_with_args(ScaffoldOptions::default(), CreateArgs { project: Some("bad-tpl".into()), template: Some("not-a-template".into()), yes: true, ..Default::default() }, &cwd), 1);
  assert!(!cwd.join("bad-tpl").exists());
}

#[test]
fn template_lookup_sanitization_path_safety_postcard_and_typo_suggestions() {
  assert_eq!(BUILTIN_TEMPLATES.len(), 4);
  assert_eq!(BuiltinTemplate::from_name("rust-app"), Some(BuiltinTemplate::RustApp));
  assert_eq!(BuiltinTemplate::from_name("wasm-plugin"), Some(BuiltinTemplate::WasmPlugin));
  assert_eq!(BuiltinTemplate::from_name("wasi-http"), Some(BuiltinTemplate::WasiHttp));
  assert_eq!(BuiltinTemplate::from_name("wasi-http-plugin"), Some(BuiltinTemplate::WasiHttp));
  assert_eq!(BuiltinTemplate::from_name("wasi-cloud"), Some(BuiltinTemplate::WasiCloud));
  assert_eq!(BuiltinTemplate::from_name("wasi-cloud-plugin"), Some(BuiltinTemplate::WasiCloud));
  for bad in ["wasm-plugin-c", "wasm-plugin-cpp", "wasm-plugin-go", "wasm-plugin-python", "wasm-plugin-js", "wasm-plugin-ts", "@cordisjs/boilerplate", "ts-app", ""] {
    assert_eq!(BuiltinTemplate::from_name(bad), None);
  }
  for &tpl in BUILTIN_TEMPLATES {
    assert_eq!(BuiltinTemplate::from_name(tpl.name()), Some(tpl));
    assert!(SUPPORTED_TEMPLATE_NAMES.contains(tpl.name()) && !tpl.description().is_empty() && !tpl.files().is_empty());
    for f in tpl.files() {
      assert!(validate_template_rel_path(f.path).is_ok());
    }
    assert_eq!(postcard::from_bytes::<BuiltinTemplate>(&postcard::to_allocvec(&tpl).unwrap()).unwrap(), tpl);
  }

  for (inp, exp) in [("demo", "demo"), ("my-app", "my-app"), ("My App!", "my-app"), ("123app", "cordis-123app"), ("___", "cordis-app"), ("", "cordis-app")] {
    assert_eq!(to_valid_cargo_name(inp), exp);
  }
  for bad in [
    "", "../escape.txt", "a/../../escape.txt", "/etc/passwd", "src\\main.rs", "src/main.rs\0", ".git/HEAD", ".git", ".GIT/config", ".Git/hooks/post-checkout", "nested/.git/HEAD", "nested/.GIT/config",
  ] {
    assert!(validate_template_rel_path(bad).unwrap_err().contains("unsafe template path"), "expected unsafe template path error for {bad:?}");
  }
  assert_eq!(validate_template_rel_path("src/main.rs").unwrap(), PathBuf::from("src/main.rs"));

  for (inp, exp) in [("rustapp", "rust-app"), ("rsut-app", "rust-app"), ("wasmplugin", "wasm-plugin"), ("wasm-plguin", "wasm-plugin")] {
    let err = format_unknown_template_error(inp);
    assert!(err.contains(&format!("Did you mean \"{exp}\"?")) && err.contains(SUPPORTED_TEMPLATE_NAMES));
  }
  for unrelated in ["@cordisjs/boilerplate", "python-cli", "foobar"] {
    let err = format_unknown_template_error(unrelated);
    assert!(!err.contains("Did you mean") && err.contains(SUPPORTED_TEMPLATE_NAMES));
  }
}

#[test]
fn embedded_template_contents_and_wit_match_canonical_invariants() {
  let file = |tpl: BuiltinTemplate, p: &str| tpl.files().iter().find(|f| f.path == p).unwrap_or_else(|| panic!("{} missing {p}", tpl.name())).contents;

  for &tpl in BUILTIN_TEMPLATES {
    let _ = file(tpl, "cordis.yml");
    let gi = file(tpl, ".gitignore");
    assert!(gi.lines().any(|l| l.trim() == "*.ml-dsa-65.sk") && gi.lines().any(|l| l.trim() == "*.wasm.sig"));
  }
  for tok in ["cordis-core", "cordis-server", "ntex", "tokio", "serde", "futures-util", "postcard"] {
    assert!(BuiltinTemplate::RustApp.description().contains(tok));
  }
  for tok in ["cordis:plugin@1.0.0", "cordis-package-sdk", "wasm32-wasip2", "postcard"] {
    assert!(BuiltinTemplate::WasmPlugin.description().contains(tok));
  }

  let rcargo = file(BuiltinTemplate::RustApp, "Cargo.toml");
  for tok in ["resolver = \"3\"", "edition = \"2024\"", "rust-version = \"1.100.1\"", "cordis-core", "cordis-server"] {
    assert!(rcargo.contains(tok));
  }
  assert!(!rcargo.contains("regex"));
  let rmain = file(BuiltinTemplate::RustApp, "src/main.rs");
  for tok in ["cordis_core", "cordis_server", "POSTCARD_CONTENT_TYPE"] {
    assert!(rmain.contains(tok));
  }

  let w = BuiltinTemplate::WasmPlugin;
  let wcargo = file(w, "Cargo.toml");
  for tok in ["resolver = \"3\"", "edition = \"2024\"", "rust-version = \"1.100.1\""] {
    assert!(wcargo.contains(tok));
  }
  assert!(!file(w, "src/lib.rs").contains("#[cfg(test)]") && file(w, "tests/plugin_tests.rs").contains("#[test]"));
  assert!(CANONICAL_CORDIS_PLUGIN_WIT.contains("package cordis:plugin@1.0.0;"));
  assert_eq!(file(w, "wit/cordis-plugin.wit"), CANONICAL_CORDIS_PLUGIN_WIT);

  let wyml = file(w, "cordis.yml");
  let wreadme = file(w, "README.md");
  for tok in ["source: .", "toolchain: rust", "profile: standard", "allowed_provides: [{{project_name}}]", "allowed_events: [lifecycle:disposed]"] {
    assert!(wyml.contains(tok));
  }
  for content in [wyml, wreadme] {
    for tok in ["cordis dev", "cordis build", "cordis check", "cordis doctor", "cargo test", "./cordis.ml-dsa-65.sk", "./cordis.ml-dsa-65.pk"] {
      assert!(content.contains(tok));
    }
    assert!(!content.contains("./cordis.key") && !content.contains("./cordis.pub"));
  }
  for f in w.files() {
    for forbidden in ["wasm-bindgen", "wasm_bindgen", "js-sys", "serde-wasm-bindgen", "cordis:plugin@0.1.0", "decode_plugin_config", "decodePluginConfig", "TestHarness", "cordis_package_sdk::testing"]
    {
      assert!(!f.contents.contains(forbidden), "wasm-plugin {} must not reference {forbidden}", f.path);
    }
  }
}

fn run_reader(cwd: &Path, args: CreateArgs, input: &[u8]) -> (i32, u64) {
  let mut cur = Cursor::new(input.to_vec());
  let code = run_scaffold_with_args_reader(ScaffoldOptions::default(), args, cwd, &mut cur);
  (code, cur.position())
}

#[test]
fn eof_ancestry_safety_and_symlink_guards() {
  let cwd = TestProject::new("eof-project-name");
  assert_eq!(run_reader(&cwd, CreateArgs::default(), b"").0, 1);
  assert!(std::fs::read_dir(&cwd).unwrap().next().is_none());

  let cwd2 = TestProject::new("eof-template-picker");
  assert_eq!(run_reader(&cwd2, CreateArgs { project: Some("demo".into()), ..Default::default() }, b"").0, 1);
  assert!(!cwd2.join("demo").exists());

  let base = TestProject::new("overwrite-ancestry");
  let (app, app2, nested, child) = (base.join("app"), base.join("app2"), base.join("app/nested"), base.join("app/nested/child"));
  std::fs::create_dir_all(&child).unwrap();
  std::fs::create_dir_all(&app2).unwrap();
  for (t, label) in [(nested.as_path(), "."), (nested.join("..").as_path(), ".."), (app.as_path(), "app"), (base.path(), "base")] {
    assert_err_contains(ensure_safe_overwrite_target(t, &nested, label), "ancestor directory");
  }
  #[cfg(unix)]
  assert!(ensure_safe_overwrite_target(Path::new("/"), &nested, "/").unwrap_err().contains("ancestor directory"));

  let missing = base.join("does-not-exist");
  assert_err_contains(ensure_safe_overwrite_target(&missing, &nested, "does-not-exist"), "No such file");
  assert_err_contains(ensure_safe_overwrite_target(&child, &missing, "child"), "No such file");
  assert!(ensure_safe_overwrite_target(&child, &nested, "child").is_ok());
  assert!(ensure_safe_overwrite_target(&app, &app2, "app").is_ok());
  assert!(ensure_safe_overwrite_target(&app2, &app, "app2").is_ok());

  std::fs::write(nested.join("keep.txt"), "safe").unwrap();
  assert!(prepare_dir(&nested, &nested, ".", &TargetState::NonEmptyDir, false).unwrap_err().contains("ancestor directory"));
  assert_eq!(std::fs::read_to_string(nested.join("keep.txt")).unwrap(), "safe");

  #[cfg(unix)]
  {
    use std::os::unix::fs::symlink;
    let sbase = TestProject::new("symlink-parent");
    let (outside, target) = (sbase.join("outside"), sbase.join("app"));
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::create_dir_all(&target).unwrap();
    symlink(&outside, target.join("src")).unwrap();
    assert!(write_template_files(&target, "app", BuiltinTemplate::RustApp, false).unwrap_err().contains("symlinked directory"));
    assert!(!outside.join("main.rs").exists() && !target.join("Cargo.toml").exists());

    let abase = TestProject::new("overwrite-symlink-ancestry");
    let (real_parent, real_sub, linked) = (abase.join("real"), abase.join("real/sub"), abase.join("linked"));
    std::fs::create_dir_all(&real_sub).unwrap();
    symlink(&real_parent, &linked).unwrap();
    let scwd = linked.join("sub");
    assert_err_contains(ensure_safe_overwrite_target(&real_sub, &scwd, "sub"), "ancestor directory");
    assert_err_contains(ensure_safe_overwrite_target(&real_parent, &scwd, "real"), "ancestor directory");
  }
}

#[test]
fn ignore_existing_interactive_prompts_conflicts_and_partial_rollback() {
  // 1. ignore_existing into non-empty `.` preserves existing files
  let cwd = TestProject::new("ignore-existing-dot");
  std::fs::create_dir_all(cwd.join(".git")).unwrap();
  std::fs::write(cwd.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
  std::fs::write(cwd.join("keep.txt"), "user-file").unwrap();
  std::fs::write(cwd.join("Cargo.toml"), "# custom cargo manifest\n").unwrap();
  assert_eq!(run_scaffold_with_args(ScaffoldOptions::default(), CreateArgs { project: Some(".".into()), template: Some("rust-app".into()), ignore_existing: true, ..Default::default() }, &cwd), 0);
  assert_eq!(std::fs::read_to_string(cwd.join("Cargo.toml")).unwrap(), "# custom cargo manifest\n");
  assert_eq!(std::fs::read_to_string(cwd.join("keep.txt")).unwrap(), "user-file");
  assert_eq!(std::fs::read_to_string(cwd.join(".git/HEAD")).unwrap(), "ref: refs/heads/main\n");
  for p in ["src/main.rs", "cordis.yml", "rust-toolchain.toml", "README.md"] {
    assert!(cwd.join(p).is_file());
  }

  // 2. Interactive non-empty `.` (1=cancel, 3=ignore, 2=remove refused) + sibling (3=ignore, retry, empty Enter cancel)
  for (name, input, exp_code, expect_written) in [("dot-cancel", b"1\n" as &[u8], 0, false), ("dot-ignore", b"3\n", 0, true), ("dot-remove", b"2\n", 1, false)] {
    let d = TestProject::new(name);
    std::fs::write(d.join("Cargo.toml"), "# keep me\n").unwrap();
    let (code, pos) = run_reader(&d, CreateArgs { project: Some(".".into()), template: Some("rust-app".into()), ..Default::default() }, input);
    assert_eq!(code, exp_code, "{name}");
    assert!(pos > 0);
    assert_eq!(std::fs::read_to_string(d.join("Cargo.toml")).unwrap(), "# keep me\n");
    assert_eq!(d.join("src/main.rs").is_file(), expect_written);
  }

  let scwd = TestProject::new("interactive-ignore-sibling");
  let starget = scwd.join("existing-app");
  std::fs::create_dir_all(&starget).unwrap();
  std::fs::write(starget.join("Cargo.toml"), "# keep me\n").unwrap();
  std::fs::write(starget.join("notes.txt"), "do not delete").unwrap();
  assert_eq!(run_reader(&scwd, CreateArgs { project: Some("existing-app".into()), template: Some("rust-app".into()), ..Default::default() }, b"3\n").0, 0);
  assert_eq!(std::fs::read_to_string(starget.join("Cargo.toml")).unwrap(), "# keep me\n");
  assert_eq!(std::fs::read_to_string(starget.join("notes.txt")).unwrap(), "do not delete");
  assert!(starget.join("src/main.rs").is_file() && starget.join("cordis.yml").is_file());

  let rcwd = TestProject::new("interactive-ignore-retry");
  std::fs::create_dir_all(rcwd.join("demo")).unwrap();
  std::fs::write(rcwd.join("demo/existing.txt"), "safe").unwrap();
  assert_eq!(run_reader(&rcwd, CreateArgs { project: Some("demo".into()), template: Some("rust-app".into()), ..Default::default() }, b"9\nignore\n").0, 0);
  assert!(std::fs::read_to_string(rcwd.join("demo/existing.txt")).unwrap() == "safe" && rcwd.join("demo/Cargo.toml").is_file());

  let ccwd = TestProject::new("interactive-cancel");
  std::fs::create_dir_all(ccwd.join("cancel-app")).unwrap();
  std::fs::write(ccwd.join("cancel-app/keep.txt"), "still-here").unwrap();
  assert_eq!(run_reader(&ccwd, CreateArgs { project: Some("cancel-app".into()), template: Some("rust-app".into()), ..Default::default() }, b"\n").0, 0);
  assert!(std::fs::read_to_string(ccwd.join("cancel-app/keep.txt")).unwrap() == "still-here" && !ccwd.join("cancel-app/Cargo.toml").exists());

  // 3. dry_run + ignore_existing, yes without forced/ignore_existing, forced + ignore_existing conflict, file target
  let dcwd = TestProject::new("dry-run-ignore");
  std::fs::write(dcwd.join("existing.txt"), "keep").unwrap();
  assert_eq!(
    run_scaffold_with_args(ScaffoldOptions::default(), CreateArgs { project: Some(".".into()), template: Some("rust-app".into()), dry_run: true, ignore_existing: true, ..Default::default() }, &dcwd),
    0
  );
  assert!(!dcwd.join("Cargo.toml").exists() && std::fs::read_to_string(dcwd.join("existing.txt")).unwrap() == "keep");
  for dry_run in [true, false] {
    assert_eq!(run_scaffold_with_args(ScaffoldOptions::default(), CreateArgs { project: Some(".".into()), template: Some("rust-app".into()), yes: true, dry_run, ..Default::default() }, &dcwd), 1);
  }

  let fcwd = TestProject::new("conflict-and-file");
  assert_eq!(
    run_scaffold_with_args(
      ScaffoldOptions::default(),
      CreateArgs { project: Some("demo".into()), template: Some("rust-app".into()), forced: true, ignore_existing: true, ..Default::default() },
      &fcwd
    ),
    1
  );
  assert!(!fcwd.join("demo").exists());
  std::fs::write(fcwd.join("regular-file"), "original-bytes").unwrap();
  for dry_run in [false, true] {
    assert_eq!(
      run_scaffold_with_args(
        ScaffoldOptions::default(),
        CreateArgs { project: Some("regular-file".into()), template: Some("rust-app".into()), ignore_existing: true, dry_run, ..Default::default() },
        &fcwd
      ),
      1
    );
    assert!(fcwd.join("regular-file").is_file() && std::fs::read_to_string(fcwd.join("regular-file")).unwrap() == "original-bytes");
  }

  // 4. Partial write rollback preserves preexisting files & dirs
  let pcwd = TestProject::new("partial-cleanup");
  std::fs::create_dir_all(pcwd.join("src")).unwrap();
  std::fs::write(pcwd.join("Cargo.toml"), "# preexisting cargo\n").unwrap();
  std::fs::write(pcwd.join("keep.txt"), "preexisting user file").unwrap();
  std::fs::write(pcwd.join("src/existing.rs"), "// preexisting source\n").unwrap();
  std::fs::create_dir_all(pcwd.join("cordis.yml")).unwrap();
  assert_eq!(run_reader(&pcwd, CreateArgs { project: Some(".".into()), template: Some("rust-app".into()), ignore_existing: true, ..Default::default() }, b"").0, 1);
  assert!(!pcwd.join("rust-toolchain.toml").exists() && !pcwd.join("src/main.rs").exists() && pcwd.join("cordis.yml").is_dir());
  assert_eq!(std::fs::read_to_string(pcwd.join("Cargo.toml")).unwrap(), "# preexisting cargo\n");
  assert_eq!(std::fs::read_to_string(pcwd.join("keep.txt")).unwrap(), "preexisting user file");
  assert_eq!(std::fs::read_to_string(pcwd.join("src/existing.rs")).unwrap(), "// preexisting source\n");

  // 5. Symlink refusal under ignore_existing (unix)
  #[cfg(unix)]
  {
    use std::os::unix::fs::symlink;
    let b1 = TestProject::new("ignore-symlink-file");
    let (out1, c1) = (b1.join("outside.yml"), b1.join("workspace"));
    std::fs::create_dir_all(&c1).unwrap();
    std::fs::write(&out1, "outside-secret").unwrap();
    std::fs::write(c1.join("Cargo.toml"), "# preexisting cargo\n").unwrap();
    symlink(&out1, c1.join("cordis.yml")).unwrap();
    assert_eq!(run_scaffold_with_args(ScaffoldOptions::default(), CreateArgs { project: Some(".".into()), template: Some("rust-app".into()), ignore_existing: true, ..Default::default() }, &c1), 1);
    assert!(std::fs::read_to_string(&out1).unwrap() == "outside-secret" && std::fs::read_to_string(c1.join("Cargo.toml")).unwrap() == "# preexisting cargo\n");
    assert!(!c1.join("rust-toolchain.toml").exists() && !c1.join("src/main.rs").exists() && !c1.join("src").exists());

    let b2 = TestProject::new("ignore-symlink-parent");
    let (out2, c2) = (b2.join("outside_dir"), b2.join("workspace"));
    std::fs::create_dir_all(&out2).unwrap();
    std::fs::create_dir_all(&c2).unwrap();
    std::fs::write(c2.join("Cargo.toml"), "# preexisting cargo\n").unwrap();
    symlink(&out2, c2.join("src")).unwrap();
    assert_eq!(run_scaffold_with_args(ScaffoldOptions::default(), CreateArgs { project: Some(".".into()), template: Some("rust-app".into()), ignore_existing: true, ..Default::default() }, &c2), 1);
    assert!(!out2.join("main.rs").exists() && !c2.join("rust-toolchain.toml").exists() && std::fs::read_to_string(c2.join("Cargo.toml")).unwrap() == "# preexisting cargo\n");
  }

  // 6. wasm-plugin scaffold renders clean tests without TestHarness
  let wcwd = TestProject::new("wasm-plugin-no-harness");
  assert_eq!(run_scaffold_with_args(ScaffoldOptions::default(), CreateArgs { project: Some("my-wasm-plugin".into()), template: Some("wasm-plugin".into()), ..Default::default() }, &wcwd), 0);
  let rendered = std::fs::read_to_string(wcwd.join("my-wasm-plugin/tests/plugin_tests.rs")).unwrap();
  for forbidden in ["TestHarness", "cordis_package_sdk::testing", "{{crate_name}}", "{{project_name}}"] {
    assert!(!rendered.contains(forbidden));
  }
  for required in ["use my_wasm_plugin::{", "\"my-wasm-plugin\"", "PluginConfig", "u32::MAX"] {
    assert!(rendered.contains(required));
  }
}

#[test]
fn cli_bind_flags_on_run_dev_and_build_watch_run_flags() {
  // 1. run --port / --host / --listen coexist with --config dot-path overrides.
  let run_act = parse_args(&sv(&["run", "app.yml", "--config", "app.debug=true", "--host", "0.0.0.0", "--port", "8080"]), WorkerConfig::default()).unwrap();
  match run_act {
    CliAction::Run(r) => {
      assert_eq!(r.config.config_overrides, vec![("app.debug".into(), "true".into()), ("server.host".into(), "0.0.0.0".into()), ("server.port".into(), "8080".into())]);
    }
    other => panic!("expected Run, got {other:?}"),
  }

  // 2. dev --listen supports IPv4 and bracketed IPv6, with --port overriding listen port.
  let dev_v6 = parse_args(&sv(&["dev", "app.yml", "--listen", "[::1]:9000", "--port", "9090"]), WorkerConfig::default()).unwrap();
  match dev_v6 {
    CliAction::Dev(d) => {
      assert_eq!(d.config.config_overrides, vec![("server.host".into(), "::1".into()), ("server.port".into(), "9000".into()), ("server.port".into(), "9090".into())]);
    }
    other => panic!("expected Dev, got {other:?}"),
  }

  // 3. Invalid --port / --host / --listen values fail with syntax errors.
  for bad in [&["run", "--port", "99999"][..], &["run", "--port", "abc"], &["run", "--host", "   "], &["run", "--listen", "127.0.0.1"], &["run", "--listen", "::1:8080"], &["dev", "--listen", ":8080"]]
  {
    assert!(matches!(parse_args(&sv(bad), WorkerConfig::default()), Err(CliError::Syntax(_))), "expected syntax error for {bad:?}");
  }

  // 4. Server bind overrides resolve both `id: server` and custom-id `@cordisjs/server` entries.
  let mut items = vec![ConfigValue::object(vec![
    ("id".into(), cfg_val!("http_main")),
    ("name".into(), cfg_val!("@cordisjs/server")),
    ("config".into(), ConfigValue::object(vec![("host".into(), cfg_val!("127.0.0.1")), ("port".into(), cfg_val!(3000))])),
  ])];
  let applied = bind_cli_overrides(&mut items, &[("server.host".into(), "0.0.0.0".into()), ("server.port".into(), "8080".into())]);
  assert_eq!(applied.len(), 2);
  assert_eq!(items[0].get("config").and_then(|c| c.get("host")).and_then(ConfigValue::as_str), Some("0.0.0.0"));
  assert_eq!(items[0].get("config").and_then(|c| c.get("port")).and_then(ConfigValue::as_i64), Some(8080));

  // 5. build --watch / --run flags parse cleanly (long and short forms).
  assert!(matches!(parse_args(&sv(&["build", "--watch", "--run"]), WorkerConfig::default()).unwrap(), CliAction::Build(o) if o.watch && o.run));
  assert!(matches!(parse_args(&sv(&["build", "-w", "-r"]), WorkerConfig::default()).unwrap(), CliAction::Build(o) if o.watch && o.run));
  assert!(matches!(parse_args(&sv(&["build"]), WorkerConfig::default()).unwrap(), CliAction::Build(o) if !o.watch && !o.run));
}

#[test]
fn help_supports_multi_word_subcommand_queries_and_rejects_invalid_paths() {
  // Valid multi-word queries via `cordis help <cmd> <sub>` and `show_command_help`.
  for (args, query, expected) in [
    (&["help", "manifest", "compile"][..], "manifest compile", "cordis manifest compile <path>"),
    (&["help", "manifest", "inspect"][..], "manifest inspect", "cordis manifest inspect <path>"),
    (&["help", "manifest", "validate"][..], "manifest validate", "cordis manifest validate <path>"),
    (&["help", "wit", "export"][..], "wit export", "cordis wit export"),
    (&["help", "completions", "bash"][..], "completions bash", "cordis completions bash"),
    (&["help", "completion", "zsh"][..], "completion zsh", "cordis completions zsh"),
    (&["help", "completions", "pwsh"][..], "completions pwsh", "cordis completions powershell"),
  ] {
    let direct = show_command_help(query).unwrap_or_else(|| panic!("expected show_command_help({query:?}) to succeed"));
    assert!(direct.contains(expected), "show_command_help({query:?}) missing {expected:?}:\n{direct}");
    match parse_args(&sv(args), WorkerConfig::default()).unwrap_or_else(|e| panic!("parse_args({args:?}) failed: {e}")) {
      CliAction::Output(out) => {
        assert_eq!(out, direct);
        assert!(out.contains("Global options:"), "subcommand help missing global options:\n{out}");
      }
      other => panic!("expected CliAction::Output for {args:?}, got {other:?}"),
    }
  }

  // `<cmd> <sub> --help` also resolves focused subcommand help.
  match parse_args(&sv(&["manifest", "compile", "--help"]), WorkerConfig::default()).unwrap() {
    CliAction::Output(out) => assert!(out.contains("cordis manifest compile <path>"), "unexpected output:\n{out}"),
    other => panic!("expected Output, got {other:?}"),
  }

  // Invalid multi-word help paths are rejected with clear syntax errors.
  for (args, expected_err) in [
    (&["help", "manifest", "bogus"][..], "unknown manifest subcommand"),
    (&["help", "wit", "bogus"][..], "unknown wit subcommand"),
    (&["help", "completions", "csh"][..], "unknown completions subcommand"),
    (&["help", "run", "extra"][..], "has no subcommands"),
    (&["help", "unknowncmd", "sub"][..], "unknown command"),
    (&["help", "manifest", "compile", "extra"][..], "unexpected argument"),
  ] {
    let err = parse_args(&sv(args), WorkerConfig::default()).expect_err(&format!("expected syntax error for {args:?}"));
    assert!(err.to_string().contains(expected_err), "error for {args:?} did not contain {expected_err:?}: {err}");
  }
  assert!(show_command_help("manifest bogus").is_none());
  assert!(show_command_help("run extra").is_none());
  assert!(show_command_help("manifest compile extra").is_none());
}

#[test]
fn wasi_http_scaffold_wit_export_help_and_completions_integration() {
  // 1. Template discovery, alias, help text, and shell completions.
  assert_eq!(BuiltinTemplate::from_name("wasi-http"), Some(BuiltinTemplate::WasiHttp));
  assert_eq!(BuiltinTemplate::from_name("WASI-HTTP-PLUGIN"), Some(BuiltinTemplate::WasiHttp));
  for cmd in ["init", "new"] {
    let help = show_command_help(cmd).unwrap();
    assert!(help.contains("wasi-http"), "{cmd} help missing wasi-http:\n{help}");
  }
  for query in ["wit", "wit export"] {
    let help = show_command_help(query).unwrap();
    assert!(help.contains("--world <world>") && help.contains("wasi-http"), "{query} help missing --world wasi-http:\n{help}");
  }
  let doc_help = show_command_help("doctor").unwrap();
  assert!(doc_help.contains("--fix") && doc_help.contains("--dry-run"), "doctor help missing --fix/--dry-run:\n{doc_help}");
  for sh in [Shell::Bash, Shell::Zsh, Shell::Fish, Shell::PowerShell] {
    let comp = generate_completions(sh);
    for tok in ["wasi-http", "fix", "dry-run"] {
      assert!(comp.contains(tok), "{sh} completions missing `{tok}`");
    }
  }

  // 2. CLI parsing for `init --template wasi-http`, `new --template wasi-http-plugin`, and `wit export --world wasi-http`.
  assert!(matches!(parse_args(&sv(&["init", "my-proxy", "--template", "wasi-http", "-y"]), WorkerConfig::default()).unwrap(), CliAction::Init(a) if a.template.as_deref() == Some("wasi-http")));
  assert!(
    matches!(parse_args(&sv(&["new", "my-proxy", "--template", "wasi-http-plugin", "-y"]), WorkerConfig::default()).unwrap(), CliAction::New(a) if a.template.as_deref() == Some("wasi-http-plugin"))
  );

  let dir = TestProject::new("wasi-http-scaffold-and-wit");
  let wit_out = dir.path().join("exported/proxy.wit");
  let wit_out_str = wit_out.to_string_lossy().into_owned();
  let parsed_export = parse_args(&sv(&["wit", "export", "--world", "wasi-http", "--out", &wit_out_str]), WorkerConfig::default()).unwrap();
  assert_eq!(parsed_export, CliAction::Wit { version: "0.2.0".into(), world: "wasi-http".into(), out_path: Some(wit_out_str.clone()) });
  let summary = run_wit_for_world("0.2.0", "wasi-http", Some(&wit_out_str)).expect("export wasi-http WIT");
  assert!(summary.contains("wasi:http@0.2.0"), "unexpected wit summary: {summary}");
  let exported_wit = std::fs::read_to_string(&wit_out).expect("read exported WIT");
  assert_eq!(exported_wit, CANONICAL_WASI_HTTP_PROXY_WIT);
  assert!(exported_wit.contains("world proxy") && exported_wit.contains("export incoming-handler;"));

  // 3. Real scaffold of a `wasi-http` project and verification of generated files, WIT parity, and declarative HTTP routes.
  let mut reader = Cursor::new(Vec::<u8>::new());
  let code = run_scaffold_with_args_reader(
    ScaffoldOptions::default(),
    CreateArgs { project: Some("edge-proxy".into()), template: Some("wasi-http".into()), yes: true, ..Default::default() },
    dir.path(),
    &mut reader,
  );
  assert_eq!(code, 0, "wasi-http scaffold should succeed");

  let proj = dir.path().join("edge-proxy");
  for rel in ["rust-toolchain.toml", "Cargo.toml", "cordis.yml", "src/lib.rs", "tests/http_tests.rs", "wit/proxy.wit", ".gitignore", "README.md"] {
    assert!(proj.join(rel).is_file(), "missing scaffolded file {rel}");
  }
  let lib_rs = std::fs::read_to_string(proj.join("src/lib.rs")).unwrap();
  assert!(!lib_rs.contains("#[allow(unsafe_code)]"), "wasi-http template src/lib.rs must not contain unused #[allow(unsafe_code)]");
  assert_eq!(std::fs::read_to_string(proj.join("wit/proxy.wit")).unwrap(), CANONICAL_WASI_HTTP_PROXY_WIT);
  let cargo_toml = std::fs::read_to_string(proj.join("Cargo.toml")).unwrap();
  assert!(cargo_toml.contains("name = \"edge-proxy\"") && cargo_toml.contains("cdylib"));

  let cordis_yml = std::fs::read_to_string(proj.join("cordis.yml")).unwrap();
  let doc = parse_yaml(&cordis_yml);
  assert!(doc.errors.is_empty(), "scaffolded cordis.yml has YAML errors: {:?}", doc.errors);
  let builds = extract_plugin_builds(&doc.value).expect("extract plugin builds from wasi-http cordis.yml");
  assert_eq!(builds.len(), 1);
  assert_eq!(builds[0].world.as_deref(), Some("wasi-http"));
  assert!(builds[0].output.ends_with("edge_proxy.wasm"), "unexpected output: {}", builds[0].output);

  let items = doc.value.as_array().expect("cordis.yml top-level list");
  let plugin_decl = items.iter().find(|it| it.get("id").and_then(|v| v.as_str()) == Some("edge-proxy")).expect("plugin entry in cordis.yml");
  let routes = parse_decl_wasi_http_routes(plugin_decl).expect("parse declarative HTTP routes");
  assert_eq!(
    routes,
    vec![DeclarativeWasiHttpRoute { method: "GET".into(), path: "/".into(), max_body_bytes: 0 }, DeclarativeWasiHttpRoute { method: "GET".into(), path: "/health".into(), max_body_bytes: 0 },]
  );
}

#[cfg(feature = "builder")]
#[tokio::test]
async fn reload_dev_specs_on_watch_batch_returns_errors_for_malformed_yaml_and_invalid_dotenv() {
  let dir = TestProject::new("reload-specs-negative");
  dir.create_dir("plug-a");
  let valid_cfg = "plugins:\n  - id: plug-a\n    name: ./dist/plug-a.wasm\n    source: ./plug-a\n    build: [\"sh\", \"-c\", \"true\"]\n";
  let cfg_path = dir.write_config(valid_cfg);
  let cfg_s = cfg_path.to_str().unwrap();
  let (env_opts, env_map, build_opts) = (cordis_cli::EnvLoadOptions::default(), BTreeMap::new(), BuildRunOptions::default());
  let reload_input = cordis_cli::DevSpecReloadInput { config_path: cfg_s, build_opts: &build_opts, env_opts: &env_opts, base_process_env: &env_map, config_overrides: &[], plugins_filter: &[] };

  // 1. Malformed YAML returns Err without panicking.
  dir.write_config("plugins:\n  - [unterminated\n");
  let yaml_err =
    reload_dev_specs_on_watch_batch(&[DevWatchEvent::ConfigReload], false, reload_input).await.expect("ConfigReload batch must attempt reload").expect_err("malformed YAML must return Err");
  assert!(!yaml_err.to_string().is_empty());

  // 2. Invalid UTF-8 .env returns Err without panicking.
  dir.write_config(valid_cfg);
  dir.write_file(".env", [0xff, 0xfe, b'\n']);
  let utf8_err =
    reload_dev_specs_on_watch_batch(&[DevWatchEvent::ConfigReload], false, reload_input).await.expect("ConfigReload batch must attempt reload").expect_err("invalid UTF-8 .env must return Err");
  assert!(utf8_err.to_string().contains(".env") || utf8_err.to_string().contains("UTF-8") || !utf8_err.to_string().is_empty());

  // 3. Unreadable .env (directory in place of .env, plus missing explicit env_file) returns Err without panicking.
  dir.remove_file(".env");
  dir.create_dir(".env");
  let unreadable_err =
    reload_dev_specs_on_watch_batch(&[DevWatchEvent::ConfigReload], false, reload_input).await.expect("ConfigReload batch must attempt reload").expect_err("directory .env must return Err");
  assert!(!unreadable_err.to_string().is_empty());
  std::fs::remove_dir(dir.path().join(".env")).unwrap();

  let missing_explicit = cordis_cli::EnvLoadOptions { env_files: vec!["missing.env".into()], ..cordis_cli::EnvLoadOptions::default() };
  let missing_err = reload_dev_specs_on_watch_batch(&[DevWatchEvent::ConfigReload], false, cordis_cli::DevSpecReloadInput { env_opts: &missing_explicit, ..reload_input })
    .await
    .expect("ConfigReload batch must attempt reload")
    .expect_err("missing explicit env file must return Err");
  assert!(missing_err.to_string().contains("missing.env"), "unexpected error: {missing_err}");

  // 4. Subsequent valid .env and cordis.yml reload cleanly.
  dir.write_file(".env", "OK_KEY=1\n");
  let ok_specs = reload_dev_specs_on_watch_batch(&[DevWatchEvent::ConfigReload], false, reload_input).await.expect("ConfigReload batch must attempt reload").expect("valid files must reload cleanly");
  assert_eq!(ok_specs.len(), 1);
  assert_eq!(ok_specs[0].id, "plug-a");
}

#[test]
fn wit_export_wasi_cloud_writes_world_and_all_deps_matching_canonical_tree() {
  let dir = TestProject::new("wit-export-wasi-cloud");
  let out_dir = dir.path().join("exported-wasi-cloud");
  let out_str = out_dir.to_string_lossy().into_owned();

  let parsed = parse_args(&sv(&["wit", "export", "--world", "wasi-cloud", "--out", &out_str]), WorkerConfig::default()).expect("parse wit export --world wasi-cloud");
  assert_eq!(parsed, CliAction::Wit { version: "0.1.0".into(), world: "wasi-cloud".into(), out_path: Some(out_str.clone()) });

  let canonical_root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../cordis-package-wasm/wit/wasi-cloud");
  let stdout_wit = run_wit_for_world("0.1.0", "wasi-cloud", None).expect("stdout wit export for wasi-cloud");
  let canonical_world = std::fs::read_to_string(canonical_root.join("world.wit")).expect("read canonical world.wit");
  assert_eq!(stdout_wit, canonical_world);

  let summary = run_wit_for_world("0.1.0", "wasi-cloud", Some(&out_str)).expect("export wasi-cloud WIT tree");
  assert!(summary.contains("cordis:wasi-cloud@0.1.0"), "unexpected wit summary: {summary}");

  let expected_files =
    ["world.wit", "deps/config-draft/store.wit", "deps/config-rc1/store.wit", "deps/keyvalue-draft/keyvalue.wit", "deps/keyvalue-draft2/keyvalue.wit", "deps/logging-draft/logging.wit"];
  for rel in expected_files {
    let exported = std::fs::read_to_string(out_dir.join(rel)).unwrap_or_else(|e| panic!("missing exported {rel}: {e}"));
    let canonical = std::fs::read_to_string(canonical_root.join(rel)).unwrap_or_else(|e| panic!("missing canonical {rel}: {e}"));
    assert_eq!(exported, canonical, "exported {rel} drifted from canonical crates/cordis-package-wasm/wit/wasi-cloud/{rel}");
  }

  assert_err_contains(run_wit_for_world("9.9.9", "wasi-cloud", None), "9.9.9");
}

#[test]
fn wit_export_wasi_http_writes_full_tree_for_dir_and_dot_wit_paths_and_wasi_cloud_scaffold_works() {
  let dir = TestProject::new("wit-wasi-http-and-cloud-scaffold");
  let canonical_http = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../cordis-package-wasm/wit/wasi-http");
  let http_files = ["proxy.wit", "deps/clocks/clocks.wit", "deps/io/io.wit"];

  // 1. Directory `--out ./wit` writes all 3 wasi-http files.
  let out_dir = dir.path().join("http-dir");
  let s_dir = run_wit_for_world("0.2.0", "wasi-http", Some(&out_dir.to_string_lossy())).expect("export wasi-http to dir");
  assert!(s_dir.contains("wasi:http@0.2.0") && s_dir.contains("3 files"), "unexpected summary: {s_dir}");
  for rel in http_files {
    assert_eq!(std::fs::read_to_string(out_dir.join(rel)).unwrap(), std::fs::read_to_string(canonical_http.join(rel)).unwrap());
  }

  // 2. Legacy `--out ./wit/proxy.wit` resolves parent dir and writes all 3 files.
  let out_legacy = dir.path().join("http-legacy/proxy.wit");
  let s_leg = run_wit_for_world("0.2.0", "wasi-http", Some(&out_legacy.to_string_lossy())).expect("export wasi-http to .wit");
  assert!(s_leg.contains("wasi:http@0.2.0") && s_leg.contains("3 files"), "unexpected summary: {s_leg}");
  for rel in http_files {
    assert_eq!(std::fs::read_to_string(dir.path().join("http-legacy").join(rel)).unwrap(), std::fs::read_to_string(canonical_http.join(rel)).unwrap());
  }

  // 3. Stdout export (`--out` omitted) still returns proxy.wit.
  assert_eq!(run_wit_for_world("0.2.0", "wasi-http", None).unwrap(), CANONICAL_WASI_HTTP_PROXY_WIT);

  // 4. `wasi-http` scaffold writes all 3 WIT files under wit/.
  let mut rdr = Cursor::new(Vec::<u8>::new());
  assert_eq!(
    run_scaffold_with_args_reader(
      ScaffoldOptions::default(),
      CreateArgs { project: Some("http-demo".into()), template: Some("wasi-http".into()), yes: true, ..Default::default() },
      dir.path(),
      &mut rdr
    ),
    0
  );
  for rel in http_files {
    assert_eq!(std::fs::read_to_string(dir.path().join("http-demo/wit").join(rel)).unwrap(), std::fs::read_to_string(canonical_http.join(rel)).unwrap());
  }

  // 5. `cordis new --template wasi-cloud` and alias `wasi-cloud-plugin` parse and scaffold all 6 WIT files + world: wasi-cloud.
  assert!(matches!(parse_args(&sv(&["new", "cloud-demo", "--template", "wasi-cloud", "-y"]), WorkerConfig::default()).unwrap(), CliAction::New(a) if a.template.as_deref() == Some("wasi-cloud")));
  assert!(
    matches!(parse_args(&sv(&["init", "cloud-demo", "--template", "wasi-cloud-plugin", "-y"]), WorkerConfig::default()).unwrap(), CliAction::Init(a) if a.template.as_deref() == Some("wasi-cloud-plugin"))
  );
  let mut rdr2 = Cursor::new(Vec::<u8>::new());
  assert_eq!(
    run_scaffold_with_args_reader(
      ScaffoldOptions::default(),
      CreateArgs { project: Some("cloud-demo".into()), template: Some("wasi-cloud".into()), yes: true, ..Default::default() },
      dir.path(),
      &mut rdr2
    ),
    0
  );
  let cloud_proj = dir.path().join("cloud-demo");
  for rel in ["rust-toolchain.toml", "Cargo.toml", "cordis.yml", "src/lib.rs", "tests/cloud_tests.rs", ".gitignore", "README.md"] {
    assert!(cloud_proj.join(rel).is_file(), "missing wasi-cloud file {rel}");
  }
  let canonical_cloud = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../cordis-package-wasm/wit/wasi-cloud");
  for (rel, _) in cordis_cli::CANONICAL_WASI_CLOUD_WIT_FILES {
    assert_eq!(std::fs::read_to_string(cloud_proj.join("wit").join(rel)).unwrap(), std::fs::read_to_string(canonical_cloud.join(rel)).unwrap());
  }
  let cloud_yml = std::fs::read_to_string(cloud_proj.join("cordis.yml")).unwrap();
  let cloud_doc = parse_yaml(&cloud_yml);
  assert!(cloud_doc.errors.is_empty(), "wasi-cloud cordis.yml YAML errors: {:?}", cloud_doc.errors);
  let cloud_builds = extract_plugin_builds(&cloud_doc.value).expect("extract wasi-cloud plugin builds");
  assert_eq!(cloud_builds.len(), 1);
  assert_eq!(cloud_builds[0].world.as_deref(), Some("wasi-cloud"));
}

#[cfg(feature = "json")]
#[test]
fn cli_parses_variable_and_kv_store_flags_on_run_and_dev() {
  let dir = TestProject::new("cli-var-kv-flags");
  let secret_file = dir.path().join("secret.txt");
  std::fs::write(&secret_file, "s3cr3t\n").unwrap();
  let json_file = dir.path().join("vars.json");
  std::fs::write(&json_file, r#"{"JSON_A":"hello","JSON_NUM":42,"JSON_BOOL":true}"#).unwrap();
  let kv_path = dir.path().join("state.kv");

  let secret_arg = format!("TOKEN=@{}", secret_file.display());
  let json_arg = format!("@{}", json_file.display());
  let kv_arg = kv_path.to_string_lossy().into_owned();

  let run_action =
    parse_args(&sv(&["run", "--variable", "PLAIN=val", "--variable", &secret_arg, "--variable", &json_arg, "--kv-store", &kv_arg]), WorkerConfig::default()).expect("parse run --variable/--kv-store");
  let CliAction::Run(run_cfg) = run_action else { panic!("expected CliAction::Run") };
  assert_eq!(run_cfg.config.kv_store.as_deref(), Some(kv_arg.as_str()));
  assert!(run_cfg.config.variables.contains(&("PLAIN".into(), "val".into())));
  assert!(run_cfg.config.variables.contains(&("TOKEN".into(), "s3cr3t".into())));
  assert!(run_cfg.config.variables.contains(&("JSON_A".into(), "hello".into())));
  assert!(run_cfg.config.variables.contains(&("JSON_NUM".into(), "42".into())));
  assert!(run_cfg.config.variables.contains(&("JSON_BOOL".into(), "true".into())));

  #[cfg(feature = "builder")]
  {
    let toml_file = dir.path().join("vars.toml");
    std::fs::write(&toml_file, "TOML_STR = \"world\"\nTOML_INT = 7\n").unwrap();
    let toml_arg = format!("@{}", toml_file.display());
    let dev_action = parse_args(&sv(&["dev", "--variable", &toml_arg, "--kv-store", &kv_arg]), WorkerConfig::default()).expect("parse dev --variable @file.toml");
    let CliAction::Dev(dev_opts) = dev_action else { panic!("expected CliAction::Dev") };
    assert_eq!(dev_opts.config.kv_store.as_deref(), Some(kv_arg.as_str()));
    assert!(dev_opts.config.variables.contains(&("TOML_STR".into(), "world".into())));
    assert!(dev_opts.config.variables.contains(&("TOML_INT".into(), "7".into())));
  }

  // Invalid variable specs are rejected cleanly.
  assert_err_contains(parse_args(&sv(&["run", "--variable", "MISSING_EQ"]), WorkerConfig::default()), "KEY=VALUE");
  assert_err_contains(parse_args(&sv(&["run", "--variable", "=empty_key"]), WorkerConfig::default()), "empty");
  assert_err_contains(parse_args(&sv(&["run", "--variable", "@"]), WorkerConfig::default()), "path cannot be empty");
}

#[test]
fn wasi_cloud_and_wasi_http_scaffolds_and_wit_file_export_work() {
  let dir = TestProject::new("wasi-templates-and-wit-file");

  // 1. wasi-cloud scaffold declares cordis-package-sdk (wasi-cloud) and exports CordisPlugin + exercises config/kv/logging.
  let cloud_dir = dir.path().join("my-cloud");
  let mut rdr1 = Cursor::new(Vec::<u8>::new());
  assert_eq!(
    run_scaffold_with_args_reader(
      ScaffoldOptions::default(),
      CreateArgs { project: Some("my-cloud".into()), template: Some("wasi-cloud".into()), yes: true, git: false, ..Default::default() },
      dir.path(),
      &mut rdr1
    ),
    0
  );
  let cloud_toml = std::fs::read_to_string(cloud_dir.join("Cargo.toml")).unwrap();
  assert!(cloud_toml.contains("cordis-package-sdk") && cloud_toml.contains("wasi-cloud"), "wasi-cloud Cargo.toml must depend on cordis-package-sdk with wasi-cloud:\n{cloud_toml}");
  let cloud_lib = std::fs::read_to_string(cloud_dir.join("src/lib.rs")).unwrap();
  assert!(cloud_lib.contains("CordisPlugin") && cloud_lib.contains("export_plugin!"), "wasi-cloud src/lib.rs must export CordisPlugin:\n{cloud_lib}");
  assert!(cloud_lib.contains("greeting") && cloud_lib.contains("\"default\"") && cloud_lib.contains("wasi_cloud"), "wasi-cloud src/lib.rs must exercise config/kv/logging:\n{cloud_lib}");

  // 2. wasi-http scaffold uses cordis-package-sdk (wasi-http) without unlocked external wasi = "0.14" or #[allow(unsafe_code)].
  let http_dir = dir.path().join("my-http");
  let mut rdr2 = Cursor::new(Vec::<u8>::new());
  assert_eq!(
    run_scaffold_with_args_reader(
      ScaffoldOptions::default(),
      CreateArgs { project: Some("my-http".into()), template: Some("wasi-http".into()), yes: true, git: false, ..Default::default() },
      dir.path(),
      &mut rdr2
    ),
    0
  );
  let http_toml = std::fs::read_to_string(http_dir.join("Cargo.toml")).unwrap();
  assert!(http_toml.contains("cordis-package-sdk") && http_toml.contains("wasi-http"), "wasi-http Cargo.toml must use cordis-package-sdk:\n{http_toml}");
  assert!(!http_toml.contains("wasi = \"0.14\""), "wasi-http Cargo.toml must not depend on unlocked wasi 0.14:\n{http_toml}");
  let http_lib = std::fs::read_to_string(http_dir.join("src/lib.rs")).unwrap();
  assert!(http_lib.contains("cordis_package_sdk::wasi_http") && !http_lib.contains("#[allow(unsafe_code)]"), "wasi-http src/lib.rs:\n{http_lib}");

  // 3. Passing a .wit file path (with uncreated parent dirs) or an existing file path writes a regular file, not a directory.
  let nested_wit = dir.path().join("nested/export/my-cloud.wit");
  cordis_cli::run_wit_for_world("0.1.0", "wasi-cloud", Some(nested_wit.to_str().unwrap())).expect("export wasi-cloud to .wit file");
  assert!(nested_wit.is_file(), "expected regular file at {}", nested_wit.display());
  assert!(std::fs::read_to_string(&nested_wit).unwrap().contains("package cordis:wasi-cloud"));
  assert!(nested_wit.parent().unwrap().join("deps").is_dir());

  let existing_file = dir.path().join("existing-world.txt");
  std::fs::write(&existing_file, "old").unwrap();
  cordis_cli::run_wit_for_world("0.1.0", "wasi-cloud", Some(existing_file.to_str().unwrap())).expect("overwrite existing file path");
  assert!(existing_file.is_file());
  assert!(std::fs::read_to_string(&existing_file).unwrap().contains("package cordis:wasi-cloud"));
}

#[cfg(all(feature = "runtime", not(feature = "json")))]
#[test]
fn logger_json_output_format_returns_feature_error_without_json_feature() {
  let msg = cordis_logger::Message {
    sn: 1,
    ts: 0,
    name: std::sync::Arc::from("test"),
    kind: cordis_logger::LoggerType::Info,
    level: 2,
    args: vec![cordis_logger::LogValue::String("hello".into())],
    bindings: Default::default(),
  };
  let err = cordis_logger::encode_record(cordis_logger::FormatOptions { format: cordis_logger::OutputFormat::Json, ..Default::default() }, &msg)
    .expect_err("OutputFormat::Json must fail when json feature is disabled");
  assert!(err.contains("json"), "unexpected error: {err}");
}

#[cfg(all(feature = "builder", not(feature = "json")))]
#[test]
fn cli_json_flags_fail_fast_without_json_feature() {
  let dir = TestProject::new("cli-json-disabled");
  let cfg_path = dir.write_file("cordis.yml", "[]\n");
  let cfg_str = cfg_path.to_str().unwrap();
  let bin = env!("CARGO_BIN_EXE_cordis");

  for (label, args) in [
    ("info", vec!["info", "--json", cfg_str]),
    ("check", vec!["check", "--json", cfg_str]),
    ("check-quiet", vec!["--quiet", "check", "--json", cfg_str]),
    ("doctor", vec!["doctor", "--json", cfg_str]),
    ("doctor-quiet", vec!["--quiet", "doctor", "--json", cfg_str]),
    ("build", vec!["build", "--json", cfg_str]),
  ] {
    let out = std::process::Command::new(bin).args(&args).output().unwrap_or_else(|e| panic!("spawn cordis {label}: {e}"));
    assert!(!out.status.success(), "{label} --json must fail with non-zero exit without json feature");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("requires the `json` feature"), "{label} stderr missing feature diagnostic: {stderr}");
    assert!(out.stdout.is_empty(), "{label} stdout must stay empty on feature error, got: {}", String::from_utf8_lossy(&out.stdout));
  }
}

#[cfg(feature = "builder")]
#[test]
fn cli_quiet_and_color_honored_for_wit_schema_manifest_and_scaffold() {
  let dir = TestProject::new("cli-quiet-color");

  // 1. wit export: --out status is suppressed under --quiet; stdout payload is preserved verbatim.
  let wit_out = dir.path().join("plugin.wit");
  let q_wit_file = run_bin(&["--quiet", "wit", "export", "--out", wit_out.to_str().unwrap()], &[]);
  assert!(q_wit_file.status.success(), "quiet wit export --out failed: {}", String::from_utf8_lossy(&q_wit_file.stderr));
  assert!(q_wit_file.stdout.is_empty(), "quiet wit export --out must suppress status, got: {}", String::from_utf8_lossy(&q_wit_file.stdout));
  assert!(wit_out.is_file());

  let q_wit_stdout = run_bin(&["--quiet", "--color", "always", "wit", "export"], &[]);
  assert!(q_wit_stdout.status.success());
  let wit_text = String::from_utf8_lossy(&q_wit_stdout.stdout);
  assert!(wit_text.contains("package cordis:plugin"), "wit stdout payload must be preserved under --quiet");
  assert!(!wit_text.contains('\x1b'), "wit stdout payload must never contain ANSI escapes");

  // 2. schema: --out status suppressed under --quiet; stdout JSON payload preserved without ANSI codes.
  #[cfg(feature = "json")]
  {
    let schema_out = dir.path().join("schema.json");
    let q_schema_file = run_bin(&["--quiet", "schema", "--out", schema_out.to_str().unwrap()], &[]);
    assert!(q_schema_file.status.success());
    assert!(q_schema_file.stdout.is_empty(), "quiet schema --out must suppress status");
    assert!(schema_out.is_file());

    let q_schema_stdout = run_bin(&["--quiet", "--color", "always", "schema"], &[]);
    assert!(q_schema_stdout.status.success());
    let schema_text = String::from_utf8_lossy(&q_schema_stdout.stdout);
    assert!(!schema_text.contains('\x1b'), "schema stdout JSON must never contain ANSI escapes");
    let _: serde_json::Value = serde_json::from_str(&schema_text).expect("schema stdout must be valid JSON");
  }

  // 3. manifest compile / validate / inspect: status obeys --quiet & --color, payloads stay clean.
  let manifest_json = dir.write_file("demo.manifest.json", r#"{"name":"demo-plug"}"#);
  let compiled_out = dir.path().join("demo.manifest");
  let q_compile = run_bin(&["--quiet", "manifest", "compile", manifest_json.to_str().unwrap(), "--out", compiled_out.to_str().unwrap()], &[]);
  assert!(q_compile.status.success());
  assert!(q_compile.stdout.is_empty(), "quiet manifest compile must suppress status");
  assert!(compiled_out.is_file());

  let q_val = run_bin(&["--quiet", "manifest", "validate", compiled_out.to_str().unwrap()], &[]);
  assert!(q_val.status.success());
  assert!(q_val.stdout.is_empty(), "quiet manifest validate text status must be suppressed");

  let c_val_always = run_bin(&["--color", "always", "manifest", "validate", compiled_out.to_str().unwrap()], &[]);
  assert!(c_val_always.status.success());
  let c_val_always_out = String::from_utf8_lossy(&c_val_always.stdout);
  assert!(c_val_always_out.contains("\x1b[32mOK:\x1b[0m"), "manifest validate --color always must colorize OK:, got: {c_val_always_out}");

  let c_val_never = run_bin(&["--color", "never", "manifest", "validate", compiled_out.to_str().unwrap()], &[]);
  assert!(c_val_never.status.success());
  let c_val_never_out = String::from_utf8_lossy(&c_val_never.stdout);
  assert!(c_val_never_out.contains("OK:") && !c_val_never_out.contains('\x1b'), "manifest validate --color never must omit ANSI: {c_val_never_out}");

  let q_inspect = run_bin(&["--quiet", "manifest", "inspect", compiled_out.to_str().unwrap()], &[]);
  assert!(q_inspect.status.success());
  assert!(String::from_utf8_lossy(&q_inspect.stdout).contains("demo-plug"), "manifest inspect payload must be preserved under --quiet");

  #[cfg(feature = "json")]
  {
    let q_val_json = run_bin(&["--quiet", "--color", "always", "manifest", "validate", "--json", compiled_out.to_str().unwrap()], &[]);
    assert!(q_val_json.status.success());
    let jtxt = String::from_utf8_lossy(&q_val_json.stdout);
    assert!(!jtxt.contains('\x1b'), "manifest validate --json must never emit ANSI codes");
    let parsed: serde_json::Value = serde_json::from_str(jtxt.trim()).expect("valid JSON");
    assert_eq!(parsed["valid"], serde_json::json!(true));
  }

  // 4. scaffold (new): --quiet suppresses banner/progress/next-steps; --color always/never toggles ANSI.
  let q_app = dir.path().join("quiet-app");
  let q_new = run_bin(&["--quiet", "new", q_app.to_str().unwrap(), "--yes"], &[]);
  assert!(q_new.status.success(), "quiet new failed: {}", String::from_utf8_lossy(&q_new.stderr));
  assert!(q_new.stdout.is_empty(), "quiet new must produce empty stdout, got: {}", String::from_utf8_lossy(&q_new.stdout));
  assert!(q_app.join("Cargo.toml").is_file());

  let color_app = dir.path().join("color-app");
  let c_new = run_bin(&["--color", "always", "new", color_app.to_str().unwrap(), "--yes"], &[]);
  assert!(c_new.status.success());
  assert!(String::from_utf8_lossy(&c_new.stdout).contains('\x1b'), "new --color always must emit ANSI codes");

  let plain_app = dir.path().join("plain-app");
  let p_new = run_bin(&["--color", "never", "new", plain_app.to_str().unwrap(), "--yes"], &[]);
  assert!(p_new.status.success());
  let p_out = String::from_utf8_lossy(&p_new.stdout);
  assert!(p_out.contains("Done.") && !p_out.contains('\x1b'), "new --color never must omit ANSI codes");
}

#[cfg(feature = "runtime")]
#[test]
fn cli_dir_flag_parsing_validation_and_help() {
  use cordis_cli::parse_wasi_dir_spec;
  use cordis_package_wasm::{WasmWasiPreopenDir, WasmWasiPreopenMode};

  // Help output documents --dir on both run and dev.
  assert!(show_command_help("run").unwrap().contains("--dir"), "run --help must list --dir");
  assert!(show_command_help("dev").unwrap().contains("--dir"), "dev --help must list --dir");

  // Direct parse_wasi_dir_spec forms.
  assert_eq!(parse_wasi_dir_spec("./assets").unwrap(), WasmWasiPreopenDir::read_only("./assets", "."));
  assert_eq!(parse_wasi_dir_spec("./assets::/assets").unwrap(), WasmWasiPreopenDir::read_only("./assets", "/assets"));
  assert_eq!(parse_wasi_dir_spec("./assets::/assets:ro").unwrap(), WasmWasiPreopenDir::read_only("./assets", "/assets"));
  assert_eq!(parse_wasi_dir_spec("./data::/data:rw").unwrap(), WasmWasiPreopenDir::read_write("./data", "/data"));

  for (bad, needle) in [
    ("", "empty"),
    ("   ", "empty"),
    ("a\0b::/data", "NUL"),
    ("../escape::/data", ".."),
    ("./ok::../escape", ".."),
    ("::/data", "host path"),
    ("./ok::", "guest path"),
    ("./ok::/data:rx", "unknown mode"),
    ("./ok::/a::/b", "extra `::`"),
  ] {
    let err = parse_wasi_dir_spec(bad).expect_err(&format!("expected `{bad}` to fail"));
    assert!(err.contains(needle), "error for `{bad}` must mention `{needle}`, got: {err}");
  }

  // Repeatable --dir on run and dev + duplicate normalized guest rejection.
  let CliAction::Run(run_opts) = parse_args(&sv(&["run", "--dir", "./a::/a:ro", "--dir", "./b::/b:rw"]), WorkerConfig::default()).expect("parse run --dir") else {
    panic!("expected Run");
  };
  assert_eq!(run_opts.config.wasm_preopened_dirs.len(), 2);
  assert_eq!(run_opts.config.wasm_preopened_dirs[0].mode, WasmWasiPreopenMode::ReadOnly);
  assert_eq!(run_opts.config.wasm_preopened_dirs[1].mode, WasmWasiPreopenMode::ReadWrite);

  let CliAction::Dev(dev_opts) = parse_args(&sv(&["dev", "--dir", "./work::/work:rw"]), WorkerConfig::default()).expect("parse dev --dir") else {
    panic!("expected Dev");
  };
  assert_eq!(dev_opts.config.wasm_preopened_dirs, vec![WasmWasiPreopenDir::read_write("./work", "/work")]);

  let dup_err = parse_args(&sv(&["run", "--dir", "./a::/data", "--dir", "./b::data/"]), WorkerConfig::default()).expect_err("duplicate normalized guest path must fail").to_string();
  assert!(dup_err.contains("duplicate `--dir` guest path"), "unexpected duplicate error: {dup_err}");
}

#[test]
fn scaffold_templates_compile_and_pass_tests_offline() {
  let dir = TestProject::new("scaffold-compile-templates");
  let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
  let workspace_root = manifest_dir.parent().and_then(Path::parent).expect("workspace root");
  let sdk_path = workspace_root.join("crates/cordis-package-sdk");
  let workspace_lock = workspace_root.join("Cargo.lock");
  let shared_target_dir = dir.path().join("shared-target");

  let sysroot = Command::new("rustc").args(["--print", "sysroot"]).output().ok().filter(|o| o.status.success()).map(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()));
  let has_wasip2 = sysroot.is_some_and(|sr| sr.join("lib/rustlib/wasm32-wasip2").is_dir());

  // Verify wasi-cloud uses its own template files rather than borrowing from wasi-http.
  let wasi_cloud_tpl = manifest_dir.join("templates/wasi-cloud");
  assert!(wasi_cloud_tpl.join("rust-toolchain.toml").is_file(), "wasi-cloud must have its own rust-toolchain.toml");
  assert!(wasi_cloud_tpl.join("gitignore.tmpl").is_file(), "wasi-cloud must have its own gitignore.tmpl");

  for (tpl, proj_name) in [("wasm-plugin", "demo-wasm-plugin"), ("wasi-http", "demo-wasi-http"), ("wasi-cloud", "demo-wasi-cloud")] {
    let mut rdr = Cursor::new(Vec::<u8>::new());
    let code = run_scaffold_with_args_reader(
      ScaffoldOptions::default(),
      CreateArgs { project: Some(proj_name.into()), template: Some(tpl.into()), yes: true, git: false, ..Default::default() },
      dir.path(),
      &mut rdr,
    );
    assert_eq!(code, 0, "scaffolding template `{tpl}` failed");

    let proj_dir = dir.path().join(proj_name);
    std::fs::copy(&workspace_lock, proj_dir.join("Cargo.lock")).expect("copy workspace Cargo.lock");
    let cargo_toml_path = proj_dir.join("Cargo.toml");
    let mut cargo_toml = std::fs::read_to_string(&cargo_toml_path).expect("read Cargo.toml");
    let sdk_escaped = sdk_path.to_string_lossy().replace('\\', "/");
    cargo_toml.push_str(&format!("\n[patch.crates-io]\ncordis-package-sdk = {{ path = \"{sdk_escaped}\" }}\n"));
    std::fs::write(&cargo_toml_path, cargo_toml).expect("patch Cargo.toml");

    let test_out = Command::new("cargo").args(["test", "--offline"]).current_dir(&proj_dir).env("CARGO_TARGET_DIR", &shared_target_dir).output().expect("run cargo test on scaffolded template");
    assert!(
      test_out.status.success(),
      "scaffolded `{tpl}` failed `cargo test --offline`:\nstdout:\n{}\nstderr:\n{}",
      String::from_utf8_lossy(&test_out.stdout),
      String::from_utf8_lossy(&test_out.stderr),
    );

    if has_wasip2 {
      let wasm_out = Command::new("cargo")
        .args(["check", "--offline", "--target", "wasm32-wasip2"])
        .current_dir(&proj_dir)
        .env("CARGO_TARGET_DIR", &shared_target_dir)
        .output()
        .expect("run cargo check --target wasm32-wasip2 on scaffolded template");
      let wasm_stderr = String::from_utf8_lossy(&wasm_out.stderr);
      if !wasm_out.status.success() && !wasm_stderr.contains("attempting to make an HTTP request, but --offline was specified") {
        panic!("scaffolded `{tpl}` failed `cargo check --offline --target wasm32-wasip2`:\nstdout:\n{}\nstderr:\n{wasm_stderr}", String::from_utf8_lossy(&wasm_out.stdout));
      }
    }
  }
}

#[test]
fn build_watch_run_rejects_json_and_lean_json_fails_fast() {
  // Reject `--json` combined with `--watch` and `--run` in parse_args on all builds.
  let err = parse_args(&sv(&["build", "--watch", "--run", "--json"]), WorkerConfig::default()).expect_err("build --watch --run --json must be rejected").to_string();
  assert!(err.contains("--json") && err.contains("--watch") && err.contains("--run"), "unexpected error: {err}");

  // `--watch --json` and `--run --json` individually remain valid syntax.
  assert!(matches!(parse_args(&sv(&["build", "--watch", "--json"]), WorkerConfig::default()), Ok(CliAction::Build(o)) if o.json && o.watch && !o.run));
  assert!(matches!(parse_args(&sv(&["build", "--run", "--json"]), WorkerConfig::default()), Ok(CliAction::Build(o)) if o.json && !o.watch && o.run));

  #[cfg(feature = "builder")]
  {
    let out = run_bin(&["build", "--watch", "--run", "--json"], &[]);
    assert_eq!(out.status.code(), Some(2), "build --watch --run --json must exit with syntax status 2");
    assert!(String::from_utf8_lossy(&out.stderr).contains("--json"), "stderr: {}", String::from_utf8_lossy(&out.stderr));
  }

  #[cfg(all(feature = "builder", not(feature = "json")))]
  {
    use cordis_integrity::MlDsa65Keypair;

    let dir = TestProject::new("lean-json-fail-fast");
    let kp = MlDsa65Keypair::generate().unwrap();
    let sk_path = dir.path().join("dev.ml-dsa-65.sk");
    let pk_path = dir.path().join("dev.ml-dsa-65.pk");
    std::fs::write(&sk_path, kp.secret_key().try_to_bytes().unwrap()).unwrap();
    std::fs::write(&pk_path, kp.public_key().to_bytes()).unwrap();
    let wasm_path = dir.path().join("plug.wasm");
    std::fs::write(&wasm_path, crate::common::build_static_plugin_wasm(b"ok", b"ev")).unwrap();
    let cfg_path = dir.write_file("cordis.yml", "- id: plug\n  name: ./plug.wasm\n  sign_key: ./dev.ml-dsa-65.sk\n");

    // `doctor --fix --json` must fail fast BEFORE mutating disk (no `.wasm.sig` created).
    let doc_out = run_bin(&["doctor", "--no-env", "--fix", "--json", "--trust-key", pk_path.to_str().unwrap(), cfg_path.to_str().unwrap()], &[]);
    assert!(!doc_out.status.success(), "lean `doctor --fix --json` must fail");
    assert!(String::from_utf8_lossy(&doc_out.stderr).contains("requires the `json` feature"), "stderr: {}", String::from_utf8_lossy(&doc_out.stderr));
    assert!(!dir.path().join("plug.wasm.sig").exists(), "lean `doctor --fix --json` must not mutate files before failing");

    // `info --json --graph`, `check --json --graph`, and `build --json` must also fail fast.
    for args in [
      vec!["info", "--no-env", "--json", "--graph", "dot", cfg_path.to_str().unwrap()],
      vec!["check", "--no-env", "--json", "--graph", "dot", cfg_path.to_str().unwrap()],
      vec!["build", "--no-env", "--json", cfg_path.to_str().unwrap()],
    ] {
      let out = run_bin(&args, &[]);
      assert!(!out.status.success(), "lean `{}` must fail", args.join(" "));
      assert!(String::from_utf8_lossy(&out.stderr).contains("requires the `json` feature"), "stderr for `{}`: {}", args.join(" "), String::from_utf8_lossy(&out.stderr));
    }
  }
}

#[test]
fn log_level_accepts_per_target_directives_and_rejects_malformed_directives() {
  for good in ["info,http=debug", "warn,cordis::http=trace,cordis::fs=off", "http=error"] {
    match parse_args(&sv(&["run", "--log-level", good]), WorkerConfig::default()).unwrap_or_else(|e| panic!("valid directive `{good}` failed: {e}")) {
      CliAction::Run(o) => assert_eq!(o.config.log_level.as_deref(), Some(good)),
      other => panic!("expected Run for `{good}`, got {other:?}"),
    }
    match parse_args(&sv(&["info", "--log-level", good]), WorkerConfig::default()).unwrap_or_else(|e| panic!("valid info directive `{good}` failed: {e}")) {
      CliAction::Info(o) => assert_eq!(o.log_level.as_deref(), Some(good)),
      other => panic!("expected Info for `{good}`, got {other:?}"),
    }
  }
  for bad in ["http=bogus", "info,http=nope", "=debug", "http="] {
    let err = parse_args(&sv(&["run", "--log-level", bad]), WorkerConfig::default()).expect_err("invalid directive must fail").to_string();
    assert!(err.contains("invalid log level"), "for `{bad}` got: {err}");
  }
}

#[test]
fn rust_app_scaffold_disables_postcard_default_features_and_cli_formats_errors_and_check_colors() {
  let dir = TestProject::new("scaffold-postcard-and-cli-ux");
  let mut rdr = Cursor::new(Vec::<u8>::new());
  assert_eq!(
    run_scaffold_with_args_reader(
      ScaffoldOptions::default(),
      CreateArgs { project: Some("app-demo".into()), template: Some("rust-app".into()), yes: true, ..Default::default() },
      dir.path(),
      &mut rdr
    ),
    0
  );
  let cargo_toml = std::fs::read_to_string(dir.path().join("app-demo/Cargo.toml")).expect("read rust-app Cargo.toml");
  assert!(
    cargo_toml.contains(r#"postcard = { version = "1.2.0", default-features = false, features = ["alloc"] }"#),
    "rust-app Cargo.toml must set default-features = false on postcard:\n{cargo_toml}"
  );

  #[cfg(feature = "builder")]
  {
    let bin = env!("CARGO_BIN_EXE_cordis");
    let run_bin = |args: &[&str]| std::process::Command::new(bin).args(args).output().expect("spawn cordis binary");

    // 1. Startup failure must emit a single error prefix (never `cordis error: cordis error:`).
    let missing_cfg = dir.path().join("missing.yml");
    let run_out = run_bin(&["--color", "never", "run", "--in-process", "--no-env", missing_cfg.to_str().unwrap()]);
    assert!(!run_out.status.success(), "missing config must fail");
    let stderr = String::from_utf8_lossy(&run_out.stderr);
    assert!(stderr.contains("cordis error ("), "expected single startup error prefix, got: {stderr}");
    assert!(!stderr.contains("cordis error: cordis error"), "duplicate error prefix detected: {stderr}");

    // 2. `cordis --color always check` must ANSI-color `FAIL` lines.
    let bad_cfg = dir.write_file("bad_check.yml", "- id: bad\n  name: ./bad.wasm\n  profile: bogus\n");
    let check_out = run_bin(&["--color", "always", "check", "--no-env", bad_cfg.to_str().unwrap()]);
    assert!(!check_out.status.success(), "invalid config must fail check");
    let check_err = String::from_utf8_lossy(&check_out.stderr);
    assert!(check_err.contains("\x1b[1;31mFAIL\x1b[0m"), "expected ANSI-colored FAIL in check stderr, got: {check_err:?}");
  }
}
