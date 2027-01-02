#[cfg(any(feature = "builder", not(feature = "json")))]
use crate::common::no_env_opts;
use crate::common::{TestProject, assert_err_contains, cfg_val, has_all, has_none, md, ps, rd, sv, wr};
#[cfg(any(feature = "builder", not(feature = "json")))]
use cordis_cli::ManifestAction;
use cordis_cli::{
  BUILTIN_TEMPLATES, BuiltinTemplate, CANONICAL_CORDIS_PLUGIN_WIT, CANONICAL_WASI_HTTP_PROXY_WIT, CMD_SPECS, CliAction, CliError, ColorChoice, ConfigFormat, CreateArgs, DeclarativeWasiHttpRoute,
  GraphFormat, SUPPORTED_TEMPLATE_NAMES, ScaffoldOptions, Shell, TargetState, WorkerConfig, bind_cli_overrides, discover_config_path, ensure_safe_overwrite_target, extract_global_options,
  extract_plugin_builds, find_closest_match, find_command, format_error_with_color, format_unknown_template_error, generate_completions, parse_args, parse_decl_wasi_http_routes, parse_yaml,
  prepare_dir, run_scaffold_with_args, run_scaffold_with_args_reader, run_wit_for_world, show_command_help, show_command_list, to_valid_cargo_name, validate_template_rel_path, write_template_files,
};
#[cfg(feature = "builder")]
use cordis_cli::{
  BuildError, BuildRunOptions, BuildSummary, ConfigOutput, DependencyGraphSnapshot, DevWatchEvent, InfoOptions, PluginBuildOutcome, PluginBuildSuccess, WatchDebouncer, diff_plugin_specs,
  format_build_summary_lines, format_dependency_graph, load_cli_env_for_config, next_debounced_batch, reload_dev_specs_with_env_on_watch_batch, run_check, run_dev, try_collect_info,
};
#[cfg(all(feature = "builder", feature = "json"))]
use cordis_cli::{export_config_json_schema, run_manifest};
use cordis_logger::OutputFormat;
use cordis_package_wasm::WasmResourceProfile;
use cordis_spec::ConfigValue;
#[cfg(any(feature = "builder", not(feature = "json")))]
use std::collections::BTreeMap;
use std::io::Cursor;
#[cfg(feature = "builder")]
use std::io::Write;
#[cfg(all(unix, feature = "builder"))]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
#[cfg(feature = "builder")]
use std::process::Stdio;
#[cfg(any(feature = "builder", not(feature = "json")))]
use std::sync::Arc;
#[cfg(feature = "builder")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(feature = "builder")]
use std::time::Duration;
#[cfg(feature = "builder")]
use tokio::sync::mpsc;
fn parse(args: &[&str]) -> Result<CliAction, CliError> {
  parse_args(&sv(args), WorkerConfig::default())
}
fn scaf(cwd: &Path, args: CreateArgs) -> i32 {
  run_scaffold_with_args(ScaffoldOptions::default(), args, cwd)
}
fn scaf_rdr(cwd: &Path, args: CreateArgs, input: &[u8]) -> (i32, u64) {
  let mut cur = Cursor::new(input.to_vec());
  (run_scaffold_with_args_reader(&ScaffoldOptions::default(), &args, cwd, &mut cur), cur.position())
}
fn scaf_yes(cwd: &Path, project: &str, tpl: &str) -> i32 {
  scaf_rdr(cwd, CreateArgs { project: Some(project.into()), template: Some(tpl.into()), yes: true, ..Default::default() }, b"").0
}
#[cfg(feature = "builder")]
fn run_bin(args: &[&str], envs: &[(&str, &str)]) -> std::process::Output {
  let mut cmd = Command::new(env!("CARGO_BIN_EXE_cordis"));
  cmd.args(args);
  for &(k, v) in envs {
    cmd.env(k, v);
  }
  cmd.output().unwrap()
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
#[test]
fn help_and_completions_cover_commands_aliases_globals_paths_and_enums() {
  for c in ["run", "start", "validate"] {
    assert!(find_command(c).is_some());
  }
  assert_eq!(find_closest_match("chek", &["check", "dev", "run"]), Some("check"));
  has_all(&show_command_list(), &["-C, --cwd <dir>", "cordis [-C <dir>]", "-v, -V, --version", "-q, --quiet", "--color <when>", "[possible values: auto, always, never]"]);
  assert!(show_command_help("check").unwrap().contains("cordis check"));
  has_all(&show_command_help("run").unwrap(), &["Global options:", "-C, --cwd <dir>", "-q, --quiet", "--color <when>"]);
  let bh = show_command_help("build").unwrap();
  has_all(&bh, &["--plugin", "--json", "[possible values: plugin, wasi-http, wasi-cloud, wasi-messaging-handler]"]);
  assert!(!bh.contains("plugin-v2"));
  assert!(show_command_help("config").unwrap().contains("[possible values: yaml, json, postcard]"));
  assert!(show_command_help("manifest").unwrap().contains("Subcommands:\n  compile\n  inspect\n  validate\n"));
  assert!(show_command_help("completions").unwrap().contains("Subcommands:\n  bash\n  zsh\n  fish\n  powershell\n"));
  for cmd in ["init", "new"] {
    has_all(&show_command_help(cmd).unwrap(), &["--force", "--ignore-existing", "--git"]);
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
    has_all(&out, &["cwd", "quiet", "color", "auto", "always", "never"]);
    assert!((out.contains("-C") || out.contains("-s C")) && (out.contains("-q") || out.contains("-s q")) && (out.contains("-V") || out.contains("-s V")) && !out.contains("plugin-v2"));
    for spec in &CMD_SPECS[1..] {
      assert!(out.contains(spec.name), "missing {} in {sh}", spec.name);
    }
    has_all(&out, extra);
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
    assert_eq!((g.cwd.as_deref(), g.quiet, g.color, rem), (cwd.map(Path::new), quiet, color, sv(rest)), "for {args:?}");
  }
  assert!(matches!(parse(&["run", "-w"]).unwrap(), CliAction::Run(o) if o.config.watch && o.config.path == "./cordis.yml"));
  for bad in [&["-C"][..], &["--cwd="], &["run", "-wC"], &["-qC"], &["run", "-qC"], &["-qC="], &["run", "-wC="]] {
    assert!(matches!(extract_global_options(&sv(bad)), Err(CliError::Syntax(_))), "expected syntax err for {bad:?}");
  }
  let err = extract_global_options(&sv(&["check", "--color", "alwayz"])).unwrap_err().to_string();
  assert!(err.contains("auto, always, never") && err.contains("Did you mean 'always'?"));
  assert!(ColorChoice::Auto.use_color(true, None) && ColorChoice::Auto.use_color(true, Some("")) && !ColorChoice::Auto.use_color(true, Some("1")) && !ColorChoice::Auto.use_color(false, None));
  assert!(ColorChoice::Always.use_color(false, Some("1")) && !ColorChoice::Never.use_color(true, None));
  assert!(format_error_with_color("check", "bad flag", true).contains("\x1b[1;31m") && !format_error_with_color("check", "bad flag", false).contains("\x1b["));
}
#[test]
fn parse_args_core_commands_aliases_flags_rotation_and_clustering() {
  assert!(matches!(parse(&["check", "app.yml", "--json", "--mode", "production"]).unwrap(), CliAction::Check(o) if o.path == "app.yml" && o.json && o.env.mode.as_deref() == Some("production")));
  assert!(matches!(parse(&["check", "--env-prefix", "MYAPP_", "--no-env", "cordis.yml"]).unwrap(), CliAction::Check(o) if o.env.env_prefix.as_deref() == Some("MYAPP_")));
  assert!(matches!(parse(&["check", "--no-env-prefix", "cordis.yml"]).unwrap(), CliAction::Check(o) if o.env.env_prefix.is_none()));
  assert!(
    matches!(parse(&["build", "--release", "-j", "4", "--world", "plugin"]).unwrap(), CliAction::Build(o) if o.build.release && o.build.jobs == Some(4) && o.build.world.as_deref() == Some("plugin"))
  );
  assert!(matches!(parse(&["build", "--world", "wasi-http"]).unwrap(), CliAction::Build(o) if o.build.world.as_deref() == Some("wasi-http")));
  assert!(
    matches!(parse(&["build", "app.yml", "-p", "alpha", "--plugin", "beta", "--plugin=gamma", "--json"]).unwrap(), CliAction::Build(o) if o.path == "app.yml" && o.plugins == vec!["alpha", "beta", "gamma"] && o.json)
  );
  for (bad, needle) in [(&["build", "--world", "plugin-with-schema"][..], "world"), (&["build", "-j", "0"], "jobs"), (&["run", "--wasm", "bad.node"], "WASM")] {
    let err = parse(bad).unwrap_err().to_string();
    assert!(err.to_ascii_lowercase().contains(&needle.to_ascii_lowercase()), "expected {needle:?} for {bad:?}, got: {err}");
  }
  for (sub, spec, exp) in [
    ("run", "none", "none"),
    ("run", "DAILY", "daily"),
    ("run", "HOURLY", "hourly"),
    ("run", "minutely", "minutely"),
    ("start", "size:10mb", "size:10mb"),
    ("run", "daily-or-size:64kb", "daily-or-size:64kb"),
    ("run", "hourly-or-size:32kb", "hourly-or-size:32kb"),
  ] {
    assert!(
      matches!(parse(&[sub, "--log-file", "app.log", "--log-rotate", spec, "--log-max-files", "4"]).unwrap(), CliAction::Run(o) if o.config.log_file.as_deref() == Some("app.log") && o.config.log_rotate.as_deref() == Some(exp) && o.config.log_max_files == Some(4))
    );
  }
  for bad in [&["run", "--log-file", "app.log", "--log-rotate", "weekly"][..], &["run", "--log-file", "app.log", "--log-rotate", "size:0"], &["run", "--log-file", "app.log", "--log-max-files", "0"]] {
    assert!(matches!(parse(bad), Err(CliError::Syntax(_))));
  }
  for args in [&["run", "--log-rotate", "daily"][..], &["start", "--log-rotate", "size:1mb"], &["run", "--log-max-files", "5"], &["run", "--log-file", "   ", "--log-rotate", "daily"]] {
    assert!(parse(args).unwrap_err().to_string().contains("--log-file"));
  }
  assert!(matches!(parse(&["config", "--format", "yml"]).unwrap(), CliAction::Config(o) if o.format == ConfigFormat::Yaml));
  assert!(matches!(parse(&["info", "--graph", "mmd"]).unwrap(), CliAction::Info(o) if o.graph == Some(GraphFormat::Mermaid)));
  assert!(matches!(parse(&["check", "--graph", "graphviz"]).unwrap(), CliAction::Check(o) if o.graph == Some(GraphFormat::Dot)));
  assert!(
    matches!(parse(&["run", "--log-format", "text", "--wasm-profile", "strict"]).unwrap(), CliAction::Run(o) if o.config.log_format == Some(OutputFormat::Pretty) && o.config.wasm_profile == Some(WasmResourceProfile::Minimal))
  );
  assert!(matches!(parse(&["dev", "--wasm-profile", "balanced"]).unwrap(), CliAction::Dev(o) if o.config.wasm_profile == Some(WasmResourceProfile::Standard)));
  assert!(matches!(parse(&["run", "--wasm-profile", "permissive"]).unwrap(), CliAction::Run(o) if o.config.wasm_profile == Some(WasmResourceProfile::Polyglot)));
  assert_eq!((BuiltinTemplate::from_name("RUST-APP"), BuiltinTemplate::from_name(" Wasm-Plugin ")), (Some(BuiltinTemplate::RustApp), Some(BuiltinTemplate::WasmPlugin)));
  assert!(matches!(parse(&["init", "my-app", "--template", "RUST-APP"]).unwrap(), CliAction::Init(o) if o.template.as_deref() == Some("RUST-APP")));
  for flag in ["-v", "-V", "--version", "-qv"] {
    assert!(matches!(parse(&[flag]).unwrap(), CliAction::Output(out) if out.contains(cordis_cli::CORDIS_VERSION)));
  }
  assert!(matches!(parse(&["info", "--env-prefix", "MYAPP_"]).unwrap(), CliAction::Info(o) if o.env.env_prefix.as_deref() == Some("MYAPP_")));
  assert!(matches!(parse(&["info", "--no-env-prefix"]).unwrap(), CliAction::Info(o) if o.env.env_prefix.is_none()));
  assert!(matches!(parse(&["info", "--env-prefix", "X_", "--no-env-prefix"]), Err(CliError::Syntax(_))));
  assert!(matches!(parse(&["doctor", "--target", "wasm32-wasip2"]).unwrap(), CliAction::Doctor(o) if o.target.as_deref() == Some("wasm32-wasip2")));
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
    let err = parse(args).expect_err(&format!("expected syntax err for {args:?}"));
    assert!(matches!(err, CliError::Syntax(_)) && err.to_string().contains("unexpected argument `extra`"), "{args:?}: {err}");
  }
  for &(args, ch, hint) in &[
    (&["run", "--log-level", "inf"][..], "trace, debug, info, warn, error, silent", "Did you mean 'info'?"),
    (&["run", "--log-format", "jsn"], "pretty, json", "Did you mean 'json'?"),
    (&["run", "--wasm-profile", "minmal"], "minimal, standard, polyglot", "Did you mean 'minimal'?"),
    (&["config", "--format", "jsn"], "yaml, json, postcard", "Did you mean 'json'?"),
    (&["info", "--graph", "mermid"], "dot, mermaid, postcard", "Did you mean 'mermaid'?"),
    (&["schema", "--service", "servr"], "server, http, env, template, wasm-manifest", "Did you mean 'server'?"),
    (&["new", "demo", "--template", "wasm-plugn"], "rust-app, wasm-plugin", "Did you mean 'wasm-plugin'?"),
    (&["build", "--world", "plugn"], "plugin", "Did you mean 'plugin'?"),
    (&["--color", "nevr"], "auto, always, never", "Did you mean 'never'?"),
    (&["../evil"], "check", "unknown command"),
    (&["help", "chek"], "check", "Did you mean 'check'?"),
    (&["wit", "exprt"], "export", "Did you mean 'export'?"),
    (&["manifest", "valdate", "m.json"], "compile, inspect, validate", "Did you mean 'validate'?"),
    (&["completions", "bsh"], "bash, zsh, fish, powershell", "Did you mean 'bash'?"),
    (&["check", "--jso"], "--json", "did you mean `--json`?"),
  ] {
    let msg = parse(args).expect_err(&format!("expected err for {args:?}")).to_string();
    assert!(msg.contains(ch) && msg.contains(hint), "for {args:?} got: {msg}");
  }
  for args in [&["new", "demo", "-yt", "wasm-plugin"][..], &["new", "demo", "-yt=wasm-plugin"]] {
    assert!(matches!(parse(args).unwrap(), CliAction::New(o) if o.yes && o.template.as_deref() == Some("wasm-plugin")));
  }
  assert!(matches!(parse(&["new", "demo", "-fytwasm-plugin"]).unwrap(), CliAction::New(o) if o.forced && o.yes && o.template.as_deref() == Some("wasm-plugin")));
  assert!(matches!(parse(&["keygen", "-fs", "my.sk"]).unwrap(), CliAction::Keygen(o) if o.force && o.out_secret == "my.sk"));
  assert!(matches!(parse(&["keygen", "-fs-p"]).unwrap(), CliAction::Keygen(o) if o.force && o.out_secret == "-p"));
  assert!(matches!(parse(&["build", "-p日本語"]).unwrap(), CliAction::Build(o) if o.plugins == vec!["日本語".to_string()]));
  assert!(matches!(parse(&["new", "demo", "-yyf"]).unwrap(), CliAction::New(o) if o.yes && o.forced));
  assert!(matches!(parse(&["new", "--", "-yt"]).unwrap(), CliAction::New(o) if o.project.as_deref() == Some("-yt") && !o.yes && o.template.is_none()));
  let bc = parse(&["new", "demo", "-yt", "wasm-plugn"]).unwrap_err().to_string();
  assert!(bc.contains("rust-app, wasm-plugin") && bc.contains("Did you mean 'wasm-plugin'?"));
  assert!(parse(&["new", "demo", "-yt"]).unwrap_err().to_string().contains("requires a value"));
  for bad in [&["new", "demo", "-yz"][..], &["new", "demo", "-zy"], &["-qz"], &["new", "demo", "-yé"]] {
    assert!(parse(bad).unwrap_err().to_string().contains("unknown option"));
  }
  assert!(parse(&["keygen", "-fs"]).unwrap_err().to_string().contains("requires a value"));
}
#[cfg(feature = "builder")]
#[test]
fn subprocess_cwd_exit_codes_quiet_color_and_keygen_scaffold_flags() {
  let dir = TestProject::new("cli-globals");
  let d = dir.path().to_str().unwrap();
  dir.write_file("cordis.yml", "plugins: []\n");
  for args in [&["-C", d, "check"][..], &["check", "-C", d]] {
    let out = run_bin(args, &[]);
    assert!(out.status.success() && String::from_utf8_lossy(&out.stdout).contains("OK:"));
  }
  assert!(!run_bin(&["--cwd", "/nonexistent-cordis-dir-xyz-999", "check"], &[]).status.success());
  let init_dir = TestProject::new("cwd-init");
  assert!(run_bin(&["--cwd", init_dir.path().to_str().unwrap(), "init", "--yes", "--dry-run"], &[]).status.success());
  let v_out = run_bin(&["-V"], &[]);
  assert!(v_out.status.success() && String::from_utf8_lossy(&v_out.stdout).contains(cordis_cli::CORDIS_VERSION));
  for args in [&["--unknown-flag"][..], &["check", "a.yml", "extra"], &["keygen", "extra"]] {
    assert_eq!(run_bin(args, &[]).status.code(), Some(2), "for {args:?}");
  }
  let missing = dir.path().join("does-not-exist.yml");
  assert_eq!(run_bin(&["check", missing.to_str().unwrap()], &[]).status.code(), Some(1));
  for args in [&["check", "-q", "-C", d][..], &["build", "--quiet", "--cwd", d]] {
    let out = run_bin(args, &[]);
    assert!(out.status.success() && String::from_utf8_lossy(&out.stdout).trim().is_empty());
  }
  let q_err = run_bin(&["check", "-q", missing.to_str().unwrap()], &[]);
  assert!(q_err.status.code() == Some(1) && !String::from_utf8_lossy(&q_err.stderr).trim().is_empty());
  let c_always = run_bin(&["check", "--color", "always", "-C", d], &[("NO_COLOR", "1")]);
  assert!(c_always.status.success() && String::from_utf8_lossy(&c_always.stdout).contains("\x1b["));
  let c_err = run_bin(&["--color", "always", "--unknown-flag"], &[("NO_COLOR", "1")]);
  assert!(c_err.status.code() == Some(2) && String::from_utf8_lossy(&c_err.stderr).contains("\x1b[1;31m"));
  for (args, envs) in [(&["check", "--color", "never", "-C", d][..], &[][..]), (&["check", "--color", "auto", "-C", d], &[("NO_COLOR", "1")])] {
    let o = run_bin(args, envs);
    assert!(o.status.success() && !String::from_utf8_lossy(&o.stdout).contains("\x1b["));
  }
  let sum = BuildSummary {
    outcomes: vec![
      PluginBuildOutcome::Success(PluginBuildSuccess { id: "alpha".into(), output_path: PathBuf::from("dist/alpha.wasm"), bytes: 128, duration_ms: 12, signed: false, provenance_path: None }),
      PluginBuildOutcome::Failed { id: "beta".into(), error: BuildError::Message("compile failed".into()) },
    ],
  };
  let (q_out, q_err_lines) = format_build_summary_lines(&sum, true, false, false);
  assert!(q_out.is_empty() && q_err_lines.len() == 1 && q_err_lines[0].contains("Failed to build beta: compile failed"));
  let (c_out_lines, c_err_lines) = format_build_summary_lines(&sum, false, true, true);
  assert!(c_out_lines[0].contains("\x1b[32mBuilt\x1b[0m") && c_err_lines[0].contains("\x1b[1;31mFailed to build beta:\x1b[0m"));
  let key_dir = TestProject::new("cwd-keygen");
  let kd = key_dir.path().to_str().unwrap();
  assert!(run_bin(&["-C", kd, "keygen"], &[]).status.success() && key_dir.path().join("cordis.ml-dsa-65.sk").is_file() && key_dir.path().join("cordis.ml-dsa-65.pk").is_file());
  assert!(
    run_bin(&["-C", kd, "keygen", "--out-secret", "custom.sk", "--out-public", "custom.pk"], &[]).status.success()
      && key_dir.path().join("custom.sk").is_file()
      && key_dir.path().join("custom.pk").is_file()
  );
  let scaf_dir = TestProject::new("cwd-scaf");
  let new_out = run_bin(&["-C", scaf_dir.path().to_str().unwrap(), "new", "demo-plug", "--template", "wasm-plugin", "--yes", "--git"], &[]);
  assert!(new_out.status.success() && scaf_dir.path().join("demo-plug/.git").is_dir());
  has_all(&String::from_utf8_lossy(&new_out.stdout), &["./cordis.ml-dsa-65.sk", "./cordis.ml-dsa-65.pk"]);
  let keep_dir = TestProject::new("cwd-keep");
  let kpd = keep_dir.path().to_str().unwrap();
  md(keep_dir.path().join("proj"));
  wr(keep_dir.path().join("proj/existing.txt"), "keep-me");
  let both = run_bin(&["-C", kpd, "new", "proj", "--yes", "--force", "--ignore-existing"], &[]);
  assert!(!both.status.success());
  has_all(&String::from_utf8_lossy(&both.stderr), &["--force", "--ignore-existing"]);
  assert!(run_bin(&["-C", kpd, "new", "proj", "--yes", "--ignore-existing"], &[]).status.success());
  assert!(rd(keep_dir.path().join("proj/existing.txt")) == "keep-me" && keep_dir.path().join("proj/cordis.yml").is_file());
  assert!(run_bin(&["-C", kpd, "new", "proj", "--yes", "--force"], &[]).status.success());
  assert!(!keep_dir.path().join("proj/existing.txt").exists() && keep_dir.path().join("proj/cordis.yml").is_file());
}
#[test]
fn discover_config_path_walks_ancestors_prefers_yml_over_yaml_and_skips_dirs() {
  let root = TestProject::new("discover-cfg");
  let nested = root.path().join("a/b/c");
  md(&nested);
  wr(root.path().join("cordis.yaml"), "[]\n");
  assert_eq!(discover_config_path(&nested), root.path().join("cordis.yaml").to_string_lossy());
  md(root.path().join("a/cordis.yml"));
  assert_eq!(discover_config_path(&nested), root.path().join("cordis.yaml").to_string_lossy());
  wr(root.path().join("cordis.yml"), "[]\n");
  assert_eq!(discover_config_path(&nested), root.path().join("cordis.yml").to_string_lossy());
  wr(root.path().join("a/b/cordis.yaml"), "[]\n");
  assert_eq!(discover_config_path(&nested), root.path().join("a/b/cordis.yaml").to_string_lossy());
  #[cfg(feature = "builder")]
  {
    let out = run_bin(&["-C", nested.to_str().unwrap(), "info", "--json"], &[]);
    assert!(out.status.success() && String::from_utf8_lossy(&out.stdout).contains("cordis.yaml"));
  }
}
#[test]
fn cli_docs_match_cmd_specs_and_relative_links_exist() {
  let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
  let repo_root = manifest_dir.parent().and_then(|p| p.parent()).expect("repo root");
  let cli_md = rd(repo_root.join("docs/guide/essentials/cli.md"));
  for spec in CMD_SPECS.iter().skip(1) {
    if matches!(spec.name, "add" | "oci") {
      continue;
    }
    assert!(cli_md.contains(&format!("`{}`", spec.name)), "cli.md missing `{}`", spec.name);
    for opt in spec.options.iter().filter(|o| {
      !matches!(
        o.long,
        "help"
          | "port"
          | "strict-port"
          | "host"
          | "listen"
          | "run"
          | "trust-store"
          | "fix"
          | "role"
          | "out-trust-store"
          | "manifest"
          | "dir"
          | "open"
          | "clear-screen"
          | "no-clear-screen"
          | "lang"
          | "blob-store"
          | "require-provenance"
          | "provenance-builder"
          | "provenance-build-type"
          | "provenance-max-age"
          | "provenance-min-finished-on"
          | "name"
          | "path"
          | "hash-prefix"
          | "terminating"
          | "from-git"
          | "branch"
          | "subdir"
          | "sql-db"
          | "otlp-endpoint"
          | "otlp-traces-endpoint"
          | "otlp-metrics-endpoint"
          | "otlp-logs-endpoint"
          | "otlp-header"
          | "otlp-service-name"
          | "otlp-allow-private-ips"
          | "username"
          | "password-stdin"
          | "token-env"
          | "ca-cert"
          | "cache-dir"
          | "insecure-http"
          | "dep"
          | "secret"
          | "require-tuf"
          | "tuf-state"
          | "tuf-targets-threshold"
          | "tuf-timestamp"
          | "tuf-snapshot"
          | "tuf-targets"
          | "target"
          | "role-name"
          | "key"
          | "version"
      )
    }) {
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
    let (content, parent, mut in_fence) = (rd(&md_path), md_path.parent().expect("md parent"), false);
    for line in content.lines() {
      if line.trim_start().starts_with("```") {
        in_fence = !in_fence;
        continue;
      }
      if in_fence {
        continue;
      }
      let (bytes, mut i) = (line.as_bytes(), 0);
      while i + 2 < bytes.len() {
        if bytes[i] == b']'
          && bytes[i + 1] == b'('
          && let Some(rel_end) = line[i + 2..].find(')')
        {
          let raw = line[i + 2..i + 2 + rel_end].trim();
          let path_part = raw.split_whitespace().next().unwrap_or("").split('#').next().unwrap_or("").split('?').next().unwrap_or("");
          if !path_part.is_empty() && !["http://", "https://", "mailto:", "/"].iter().any(|p| path_part.starts_with(p)) {
            assert!(parent.join(path_part).exists(), "broken relative link `{raw}` in {}", md_path.display());
          }
          i += 3 + rel_end;
          continue;
        }
        i += 1;
      }
    }
  }
}
#[cfg(feature = "builder")]
#[tokio::test]
async fn dev_watch_overflow_and_quiet_log_level_e2e() {
  let dir = TestProject::new("dev-overflow-reload").with_dir("plug-a").with_dir("plug-b");
  let cfg = dir.path().join("cordis.yml");
  let p_a = "  - id: plug-a\n    name: ./dist/plug-a.wasm\n    source: ./plug-a\n    build: [\"sh\", \"-c\", \"true\"]\n";
  let p_a_mod = "  - id: plug-a\n    name: ./dist/plug-a.wasm\n    source: ./plug-a\n    build: [\"sh\", \"-c\", \"echo modified\"]\n";
  let p_b = "  - id: plug-b\n    name: ./dist/plug-b.wasm\n    source: ./plug-b\n    build: [\"sh\", \"-c\", \"true\"]\n";
  wr(&cfg, format!("plugins:\n{p_a}"));
  let (env_opts, env_map, build_opts) = (no_env_opts(), BTreeMap::new(), BuildRunOptions::default());
  let reload_input =
    cordis_cli::DevSpecReloadInput { config_path: cfg.to_str().unwrap(), build_opts: &build_opts, env_opts: &env_opts, base_process_env: &env_map, config_overrides: &[], plugins_filter: &[] };
  assert!(reload_dev_specs_with_env_on_watch_batch(&[DevWatchEvent::Plugin("plug-a".into())], false, reload_input).await.is_none());
  wr(&cfg, format!("plugins:\n{p_a}{p_b}"));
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
  let (initial, _) = reload_dev_specs_with_env_on_watch_batch(&[DevWatchEvent::ConfigReload], false, reload_input).await.unwrap().unwrap();
  let (reloaded, _) = reload_dev_specs_with_env_on_watch_batch(&batch.items, batch.overflowed, reload_input).await.unwrap().unwrap();
  assert_eq!(reloaded.iter().map(|s| s.id.as_str()).collect::<Vec<_>>(), vec!["plug-a", "plug-b"]);
  let (unchanged, dirty) = diff_plugin_specs(&initial, &reloaded);
  assert!(!unchanged && dirty.is_empty());
  wr(&cfg, format!("plugins:\n{p_a_mod}{p_b}"));
  let (modified, _) = reload_dev_specs_with_env_on_watch_batch(&[], true, reload_input).await.unwrap().unwrap();
  let (mod_changed, mod_dirty) = diff_plugin_specs(&reloaded, &modified);
  assert!(mod_changed && mod_dirty.iter().map(|s| s.id.as_str()).collect::<Vec<_>>() == vec!["plug-a"]);
  wr(&cfg, format!("plugins:\n{p_a_mod}"));
  let (removed, _) = reload_dev_specs_with_env_on_watch_batch(&[], true, reload_input).await.unwrap().unwrap();
  let (rem_changed, rem_dirty) = diff_plugin_specs(&modified, &removed);
  assert!(rem_changed && rem_dirty.is_empty());
  let qdir = TestProject::new("quiet-log-level-e2e").with_config("[]\n");
  let qcfg = qdir.cfg_path().to_path_buf();
  let run_case = |cli_args: &[&str], log_name: &str| {
    let log_path = qdir.path().join(log_name);
    let mut raw = sv(cli_args);
    raw.push(qcfg.to_str().unwrap().to_owned());
    async move {
      let (globals, rem) = extract_global_options(&raw).unwrap();
      let CliAction::Dev(mut dev_opts) = parse_args(&rem, WorkerConfig::default()).unwrap() else { panic!("expected Dev") };
      dev_opts.config.log_file = Some(ps(&log_path));
      dev_opts.config.watch = true;
      dev_opts.config.env.env_files = vec!["../escape.env".into()];
      dev_opts.config.env.no_env = false;
      let env = load_cli_env_for_config(&dev_opts.config.path, &no_env_opts(), None).unwrap();
      assert_eq!(run_dev(*dev_opts, cordis_cli::DevExec { cli_env: Some(&env), output: globals.output_options(), ..Default::default() }, std::future::ready(())).await.unwrap(), 0);
      std::fs::read_to_string(&log_path).unwrap_or_default()
    }
  };
  assert!(run_case(&["dev", "--no-hmr", "--skip-build"], "normal.log").await.contains("skipping .env watcher candidate"));
  assert!(!run_case(&["--quiet", "dev", "--no-hmr", "--skip-build"], "quiet.log").await.contains("skipping .env watcher candidate"));
  assert!(run_case(&["--quiet", "dev", "--no-hmr", "--skip-build", "--log-level", "warn"], "override.log").await.contains("skipping .env watcher candidate"));
  assert!(run_case(&["--verbose", "dev", "--no-hmr", "--skip-build"], "verbose.log").await.contains("skipping .env watcher candidate"));
  assert!(!run_case(&["--quiet", "--verbose", "dev", "--no-hmr", "--skip-build"], "quiet-verbose.log").await.contains("skipping .env watcher candidate"));
  assert!(!run_case(&["--verbose", "dev", "--no-hmr", "--skip-build", "--log-level", "error"], "verbose-override.log").await.contains("skipping .env watcher candidate"));
}
#[cfg(feature = "builder")]
#[test]
fn check_info_mermaid_manifest_and_schema_regressions() {
  let dir = TestProject::new("check-overlay");
  let (cfg, overlay) = (dir.path().join("cordis.yml"), dir.path().join("cordis.development.yml"));
  let env_opts = no_env_opts();
  let chk =
    |e: &BTreeMap<String, String>| run_check(&cordis_cli::CheckOptions { path: ps(&cfg), extra_plugins: vec![], env: env_opts.clone(), config_overrides: vec![], json: false, graph: None }, Some(e));
  wr(&cfg, "plugins:\n  - id: srv\n    name: \"@cordisjs/server\"\n    config:\n      port: 3000\n");
  wr(&overlay, "plugins:\n  - id: srv\n    config:\n      host: \"${REQUIRED_HOST:?missing host}\"\n");
  let r_missing = chk(&BTreeMap::new());
  assert!(!r_missing.is_ok() && r_missing.diagnostics.iter().any(|d| d.message.contains("missing host") || d.message.contains("REQUIRED_HOST")));
  let env = BTreeMap::from([("REQUIRED_HOST".into(), "127.0.0.1".into())]);
  assert!(chk(&env).is_ok());
  wr(&overlay, "plugins: [unterminated\n");
  let r_bad = chk(&env);
  assert!(!r_bad.is_ok() && r_bad.diagnostics.iter().any(|d| d.kind == "config_error"));
  let idir = TestProject::new("info-overrides").with_config("log_level: info\nmode: development\nplugins: []\n");
  let icfg = idir.cfg_path().to_path_buf();
  let info = try_collect_info(&InfoOptions {
    config_path: ps(&icfg),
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
  let snap =
    DependencyGraphSnapshot { nodes: vec!["@cordisjs/server".into(), "./plugins/auth.wasm".into(), "solo\"node".into()], edges: vec![("./plugins/auth.wasm".into(), "@cordisjs/server".into())] };
  let ConfigOutput::Text(mmd) = format_dependency_graph(&snap, GraphFormat::Mermaid).unwrap() else { panic!("expected text") };
  has_all(&mmd, &["graph TD", "\"@cordisjs/server\"", "\"./plugins/auth.wasm\" --> \"@cordisjs/server\"", "\"solo\\\"node\""]);
  #[cfg(feature = "json")]
  {
    let mdir = TestProject::new("manifest-json");
    let weird = mdir.path().join("quoted\"name\\manifest.json");
    wr(&weird, r#"{"name":"demo"}"#);
    let direct: serde_json::Value = serde_json::from_str(&run_manifest(&ManifestAction::Validate { path: ps(&weird), json: true }).unwrap()).unwrap();
    assert_eq!(direct["valid"], serde_json::json!(true));
    let mout = run_bin(&["manifest", "validate", "--json", weird.to_str().unwrap()], &[]);
    assert!(mout.status.success());
    let parsed: serde_json::Value = serde_json::from_str(String::from_utf8_lossy(&mout.stdout).trim()).unwrap();
    assert_eq!((&parsed["valid"], &parsed["path"]), (&serde_json::json!(true), &serde_json::json!(weird.to_string_lossy().as_ref())));
    let schema: serde_json::Value = serde_json::from_str(&export_config_json_schema(None).unwrap()).unwrap();
    let toolchains: Vec<&str> = schema["properties"]["builds"]["items"]["properties"]["toolchain"]["enum"].as_array().unwrap().iter().filter_map(|v| v.as_str()).collect();
    assert_eq!(toolchains, vec!["auto", "rust", "c", "cpp", "go", "js", "ts", "python"]);
    let env_schema: serde_json::Value = serde_json::from_str(&export_config_json_schema(Some("@cordisjs/env")).unwrap()).unwrap();
    assert!(!env_schema["properties"].as_object().unwrap().contains_key("populate"));
  }
}
#[cfg(all(feature = "builder", unix))]
#[test]
fn build_propagates_dotenv_variables_into_spawned_child_processes() {
  let dir = TestProject::new("build-dotenv").with_dir("my-plugin").with_file(".env", "BUILD_MARKER_FROM_DOTENV=hello-from-dotenv\n");
  let (script, captured, out_wasm) = (dir.path().join("my-plugin/build.sh"), dir.path().join("captured-env.txt"), dir.path().join("dist/my-plugin.wasm"));
  wr(
    &script,
    format!(
      "#!/bin/sh\nset -e\nprintf '%s' \"$BUILD_MARKER_FROM_DOTENV\" > '{}'\nmkdir -p '{}'\nprintf '\\000asm\\015\\000\\001\\000' > '{}'\n",
      captured.display(),
      out_wasm.parent().unwrap().display(),
      out_wasm.display()
    ),
  );
  std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
  let cfg = dir.write_config("plugins:\n  - id: my-plugin\n    name: ./dist/my-plugin.wasm\n    source: ./my-plugin\n    build:\n      - sh\n      - ./build.sh\n");
  let out = Command::new(env!("CARGO_BIN_EXE_cordis")).current_dir(dir.path()).args(["build", cfg.to_str().unwrap()]).output().unwrap();
  assert!(out.status.success() && rd(&captured) == "hello-from-dotenv");
}
#[cfg(feature = "builder")]
#[test]
fn dry_run_force_symlink_ancestors_and_git_behaviors() {
  let r1 = run_cli(&["demo", "--template", "rust-app", "--dry-run"], None);
  assert_eq!(r1.code, 0, "{}", r1.output);
  has_all(&r1.stdout, &["Dry run (no files will be modified)", "Template: rust-app (built-in offline)", "demo/Cargo.toml", "demo/src/main.rs", "demo/cordis.yml"]);
  assert!(!r1.cwd.join("demo").exists());
  let cwd2 = TestProject::new("dry-run-existing").with_dir("demo/.git").with_file("demo/keep.txt", "do-not-delete");
  let r2 = run_in(&cwd2, &["demo", "--template", "wasm-plugin", "--dry-run", "--force"], None);
  assert!(
    r2.code == 0
      && r2.stdout.contains("overwrite non-empty directory \"demo\"")
      && r2.stdout.contains("demo/src/lib.rs")
      && rd(r2.cwd.join("demo/keep.txt")) == "do-not-delete"
      && !r2.cwd.join("demo/Cargo.toml").exists()
  );
  let cwd3 = TestProject::new("dry-run-non-empty-fail").with_file("demo/keep.txt", "safe");
  let r3 = run_in(&cwd3, &["demo", "--template", "rust-app", "--yes", "--dry-run"], None);
  assert!(r3.code == 1 && r3.stderr.contains("is not empty") && rd(r3.cwd.join("demo/keep.txt")) == "safe");
  for flag in ["--force", "-f"] {
    let cwd = TestProject::new("force-alias").with_file("demo/.git/HEAD", "ref: refs/heads/main\n").with_file("demo/stale.txt", "old");
    let r = run_in(&cwd, &["demo", "--template", "rust-app", "--yes", flag], None);
    assert!(
      r.code == 0
        && !r.cwd.join("demo/stale.txt").exists()
        && r.cwd.join("demo/Cargo.toml").exists()
        && r.cwd.join("demo/src/main.rs").exists()
        && rd(r.cwd.join("demo/.git/HEAD")) == "ref: refs/heads/main\n"
    );
  }
  #[cfg(unix)]
  {
    use std::os::unix::fs::symlink;
    let cwd = TestProject::new("symlink-target").with_file("real-dir/keep.txt", "untouched");
    symlink(cwd.join("real-dir"), cwd.join("linked-app")).unwrap();
    let r = run_in(&cwd, &["linked-app", "--yes", "--force"], None);
    assert!(r.code == 1 && r.stderr.contains("symlink") && rd(r.cwd.join("real-dir/keep.txt")) == "untouched");
    let gcwd = TestProject::new("git-api");
    assert_eq!(scaf(&gcwd, CreateArgs { project: Some("git-app".into()), yes: true, git: true, ..Default::default() }), 0);
    assert!(gcwd.join("git-app/.git").is_dir());
  }
  let base = TestProject::new("refuse-ancestors").with_file("workspace/parent-keep.txt", "parent-safe").with_file("workspace/app/keep.txt", "cwd-safe");
  let (parent, workdir) = (base.join("workspace"), base.join("workspace/app"));
  let ancestor_abs = ps(&parent);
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
      assert!(r.code == 1 && r.stderr.contains("ancestor directory") && (!expect_menu || r.stdout.contains("Select an action")), "target {target:?}: {}", r.output);
    }
  }
  assert!(rd(workdir.join("keep.txt")) == "cwd-safe" && rd(parent.join("parent-keep.txt")) == "parent-safe" && !workdir.join("Cargo.toml").exists() && !parent.join("Cargo.toml").exists());
  let empty_cwd = TestProject::new("empty-dot");
  let r_dot = run_in(&empty_cwd, &[".", "--template", "rust-app", "--yes"], None);
  assert!(r_dot.code == 0 && r_dot.cwd.join("Cargo.toml").exists() && r_dot.cwd.join("cordis.yml").exists() && r_dot.cwd.join("src/main.rs").exists());
  let sbase = TestProject::new("sibling-overwrite").with_file("app/old.txt", "stale").with_file("app2/cwd.txt", "keep-me");
  let (sibling, swd) = (sbase.join("app"), sbase.join("app2"));
  let r_sib = run_in(&swd, &["../app", "--template", "wasm-plugin", "--yes", "--force"], None);
  assert!(
    r_sib.code == 0
      && !sibling.join("old.txt").exists()
      && sibling.join("Cargo.toml").exists()
      && sibling.join("cordis.yml").exists()
      && sibling.join("src/lib.rs").exists()
      && rd(swd.join("cwd.txt")) == "keep-me"
  );
}
#[cfg(feature = "builder")]
#[test]
fn interactive_eof_template_picker_and_non_empty_dot() {
  let r1 = run_cli(&[], Some(""));
  assert!(r1.code == 1 && r1.stderr.contains("--yes") && std::fs::read_dir(&r1.cwd).unwrap().next().is_none());
  let r2 = run_cli(&["cancelled"], Some(""));
  assert!(r2.code == 1 && r2.stderr.contains("--template") && r2.stderr.contains("--yes") && !r2.cwd.join("cancelled").exists());
  let cwd3 = TestProject::new("eof-overwrite").with_file("existing/keep.txt", "important");
  let r3 = run_in(&cwd3, &["existing", "--template", "rust-app"], Some(""));
  assert!(
    r3.code == 1
      && r3.stderr.contains("--force")
      && !r3.stderr.contains("--forced")
      && !r3.stderr.contains("--yes")
      && rd(r3.cwd.join("existing/keep.txt")) == "important"
      && !r3.cwd.join("existing/Cargo.toml").exists()
  );
  let cwd4 = TestProject::new("eof-overwrite-file").with_file("existing-file", "keep me");
  let r4 = run_in(&cwd4, &["existing-file", "--template", "rust-app"], Some(""));
  assert!(
    r4.code == 1
      && r4.stderr.contains("--force")
      && !r4.stderr.contains("--forced")
      && !r4.stderr.contains("--yes")
      && r4.cwd.join("existing-file").is_file()
      && rd(r4.cwd.join("existing-file")) == "keep me"
  );
  let r_rust = run_cli(&["rust-demo"], Some("1\n"));
  assert!(r_rust.code == 0 && r_rust.cwd.join("rust-demo/src/main.rs").exists());
  has_all(&r_rust.stdout, &["[1-5 or name]", "rust-app", "wasm-plugin", "wasi-http", "wasi-cloud", "wasi-messaging-handler"]);
  let r_wasm = run_cli(&["demo"], Some("2\n"));
  assert!(r_wasm.code == 0 && r_wasm.cwd.join("demo/src/lib.rs").exists() && r_wasm.cwd.join("demo/cordis.yml").exists());
  has_all(&r_wasm.stdout, &["Select a template:", "  cordis dev", "  cordis build", "  cordis run"]);
  let r_retry = run_cli(&["my-app"], Some("unknown\nrust-app\n"));
  assert!(r_retry.code == 0 && r_retry.stderr.contains("Invalid template selection") && r_retry.cwd.join("my-app/src/main.rs").exists() && r_retry.stdout.contains("  cargo run"));
  let r_def = run_cli(&["srv"], Some("\n"));
  assert!(r_def.code == 0 && r_def.cwd.join("srv/src/main.rs").exists() && r_def.stdout.contains("  cargo run"));
  let cwd_rm = TestProject::new("interactive-dot-remove-cli").with_file("keep.txt", "safe");
  let r_rm = run_in(&cwd_rm, &[".", "--template", "rust-app"], Some("2\n"));
  assert!(r_rm.code == 1 && r_rm.stderr.contains("refusing ancestor directory") && rd(cwd_rm.join("keep.txt")) == "safe" && !cwd_rm.join("Cargo.toml").exists());
  let cwd_ign = TestProject::new("interactive-dot-ignore-cli").with_file("keep.txt", "safe");
  let r_ign = run_in(&cwd_ign, &[".", "--template", "rust-app"], Some("3\n"));
  assert!(r_ign.code == 0 && rd(cwd_ign.join("keep.txt")) == "safe" && cwd_ign.join("Cargo.toml").is_file());
}
#[cfg(feature = "builder")]
#[test]
fn scaffolds_builtin_templates_api_and_rejects_legacy_templates() {
  let r1 = run_cli(&["demo", "--yes"], None);
  assert_eq!(r1.code, 0, "{}", r1.output);
  let (cargo1, main1, tc1, yml1) = (rd(r1.cwd.join("demo/Cargo.toml")), rd(r1.cwd.join("demo/src/main.rs")), rd(r1.cwd.join("demo/rust-toolchain.toml")), rd(r1.cwd.join("demo/cordis.yml")));
  has_all(
    &cargo1,
    &[
      "resolver = \"3\"", "name = \"demo\"", "edition = \"2024\"", "rust-version = \"1.100.1\"", "cordis-core", "cordis-server", "tokio", "serde", "futures-util", "postcard",
      "unsafe_code = \"forbid\"", "overflow-checks = true", "panic = \"unwind\"",
    ],
  );
  assert!(
    !cargo1.contains("ntex")
      && !cargo1.contains("regex")
      && tc1.contains("1.100.1")
      && yml1.contains("demo")
      && yml1.contains("[]")
      && !r1.cwd.join("demo/package.json").exists()
      && !r1.cwd.join("demo/.yarn").exists()
  );
  has_all(&main1, &["#![forbid(unsafe_code)]", "cordis_core", "cordis_server", "POSTCARD_CONTENT_TYPE", "demo"]);
  has_all(&r1.stdout, &["  cd demo", "  cargo check", "  cargo test", "  cargo run", "  cordis check", "  cordis doctor", "  cordis run"]);
  let r_exp = run_cli(&["my-svc", "--template", "rust-app", "--yes"], None);
  assert!(r_exp.code == 0 && r_exp.cwd.join("my-svc/Cargo.toml").exists() && r_exp.cwd.join("my-svc/src/main.rs").exists() && r_exp.cwd.join("my-svc/cordis.yml").exists());
  let r2 = run_cli(&["my-plugin", "--template", "wasm-plugin", "--yes"], None);
  assert_eq!(r2.code, 0, "{}", r2.output);
  let (cargo2, lib2, tc2, yml2, readme2) = (
    rd(r2.cwd.join("my-plugin/Cargo.toml")),
    rd(r2.cwd.join("my-plugin/src/lib.rs")),
    rd(r2.cwd.join("my-plugin/rust-toolchain.toml")),
    rd(r2.cwd.join("my-plugin/cordis.yml")),
    rd(r2.cwd.join("my-plugin/README.md")),
  );
  has_all(
    &cargo2,
    &[
      "resolver = \"3\"", "name = \"my-plugin\"", "edition = \"2024\"", "rust-version = \"1.100.1\"", "cdylib", "cordis-package-sdk", "serde", "postcard", "unsafe_code = \"forbid\"",
      "overflow-checks = true",
    ],
  );
  assert!(!cargo2.contains("regex") && r2.cwd.join("my-plugin/tests/plugin_tests.rs").is_file() && tc2.contains("wasm32-wasip2") && !r2.cwd.join("my-plugin/package.json").exists());
  has_all(&lib2, &["#![forbid(unsafe_code)]", "CordisPlugin", "export_plugin!", "postcard::from_bytes", "my-plugin"]);
  has_all(
    &yml2,
    &[
      "- id: my-plugin", "name: ./target/wasm32-wasip2/release/my_plugin.wasm", "source: .", "toolchain: rust", "profile: standard", "cordis dev", "cordis build", "cordis keygen",
      "cordis build --release --sign-key ./cordis.ml-dsa-65.sk", "cordis run --trust-key ./cordis.ml-dsa-65.pk",
    ],
  );
  has_all(
    &readme2,
    &[
      "cordis dev", "cordis build", "cordis keygen", "cordis build --release --sign-key ./cordis.ml-dsa-65.sk", "cordis run --trust-key ./cordis.ml-dsa-65.pk", "cordis check", "cordis doctor",
      "cargo test",
    ],
  );
  for c in [&yml2, &readme2, &r2.stdout] {
    has_none(c, &["./cordis.key", "./cordis.pub"]);
  }
  for c in [&cargo2, &lib2, &tc2, &yml2, &readme2] {
    has_none(c, &["wasm-bindgen", "wasm_bindgen", "js-sys", "serde-wasm-bindgen"]);
  }
  has_all(
    &r2.stdout,
    &[
      "  cd my-plugin", "  cargo test", "  cordis dev", "  cordis build --release --sign-key ./cordis.ml-dsa-65.sk", "  cordis check", "  cordis doctor",
      "  cordis run --trust-key ./cordis.ml-dsa-65.pk", "  cordis run --wasm ./target/wasm32-wasip2/release/my_plugin.wasm --trust-key ./cordis.ml-dsa-65.pk",
    ],
  );
  assert!(!r2.stdout.contains("  cargo build --target wasm32-wasip2 --release"));
  assert_eq!(to_valid_cargo_name("My App!"), "my-app");
  assert!(validate_template_rel_path(".GIT/config").unwrap_err().contains("unsafe template path"));
  let opts = ScaffoldOptions::default();
  assert!(opts.template == "rust-app" && postcard::from_bytes::<ScaffoldOptions>(&postcard::to_allocvec(&opts).unwrap()).unwrap() == opts);
  let args = CreateArgs { dry_run: true, forced: true, template: Some("wasm-plugin".into()), yes: true, project: Some("demo".into()), ..Default::default() };
  assert_eq!(postcard::from_bytes::<CreateArgs>(&postcard::to_allocvec(&args).unwrap()).unwrap(), args);
  for tpl in ["wasm-plugin-c", "wasm-plugin-cpp", "wasm-plugin-go", "wasm-plugin-python", "wasm-plugin-js", "wasm-plugin-ts", "wasm-plugin-ruby"] {
    let rej = run_cli(&["legacy-demo", "--template", tpl, "--yes"], None);
    assert!(rej.code == 2 && rej.stderr.contains("rust-app, wasm-plugin"));
  }
  let cwd = TestProject::new("with-args");
  assert_eq!(scaf(&cwd, CreateArgs { project: Some("lib-app".into()), template: Some("rust-app".into()), yes: true, ..Default::default() }), 0);
  assert!(cwd.join("lib-app/Cargo.toml").is_file() && cwd.join("lib-app/cordis.yml").is_file());
  assert_eq!(scaf(&cwd, CreateArgs { project: Some("dry-only".into()), template: Some("wasm-plugin".into()), dry_run: true, yes: true, ..Default::default() }), 0);
  assert!(!cwd.join("dry-only").exists());
  let inplace = TestProject::new("with-args-inplace").with_file(".git/HEAD", "ref: refs/heads/main\n");
  assert_eq!(scaf(&inplace, CreateArgs { project: Some(".".into()), template: Some("wasm-plugin".into()), yes: true, ..Default::default() }), 0);
  assert!(inplace.join("Cargo.toml").is_file() && inplace.join("wit/cordis-plugin.wit").is_file() && inplace.join(".git/HEAD").is_file());
  let sibling = cwd.join("existing-plugin");
  md(sibling.join(".git"));
  wr(sibling.join(".git/HEAD"), "ref: refs/heads/main\n");
  wr(sibling.join("old.txt"), "stale");
  assert_eq!(scaf(&cwd, CreateArgs { project: Some("existing-plugin".into()), template: Some("wasm-plugin".into()), forced: true, yes: true, ..Default::default() }), 0);
  assert!(sibling.join("Cargo.toml").is_file() && sibling.join(".git/HEAD").is_file() && !sibling.join("old.txt").exists());
  assert_eq!(scaf(&cwd, CreateArgs { project: Some("bad-tpl".into()), template: Some("not-a-template".into()), yes: true, ..Default::default() }), 1);
  assert!(!cwd.join("bad-tpl").exists());
}
#[test]
fn template_lookup_sanitization_path_safety_postcard_and_typo_suggestions() {
  assert_eq!(BUILTIN_TEMPLATES.len(), 5);
  for (n, exp) in [
    ("rust-app", BuiltinTemplate::RustApp),
    ("wasm-plugin", BuiltinTemplate::WasmPlugin),
    ("wasi-http", BuiltinTemplate::WasiHttp),
    ("wasi-http-plugin", BuiltinTemplate::WasiHttp),
    ("wasi-cloud", BuiltinTemplate::WasiCloud),
    ("wasi-cloud-plugin", BuiltinTemplate::WasiCloud),
    ("wasi-messaging-handler", BuiltinTemplate::WasiMessagingHandler),
    ("wasi-messaging-handler-plugin", BuiltinTemplate::WasiMessagingHandler),
  ] {
    assert_eq!(BuiltinTemplate::from_name(n), Some(exp));
  }
  for bad in ["wasm-plugin-c", "wasm-plugin-cpp", "wasm-plugin-go", "wasm-plugin-python", "wasm-plugin-js", "wasm-plugin-ts", "@cordisjs/boilerplate", "ts-app", ""] {
    assert_eq!(BuiltinTemplate::from_name(bad), None);
  }
  for &tpl in BUILTIN_TEMPLATES {
    assert!(BuiltinTemplate::from_name(tpl.name()) == Some(tpl) && SUPPORTED_TEMPLATE_NAMES.contains(tpl.name()) && !tpl.description().is_empty() && !tpl.files().is_empty());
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
    assert!(validate_template_rel_path(bad).unwrap_err().contains("unsafe template path"), "for {bad:?}");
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
  has_all(BuiltinTemplate::RustApp.description(), &["cordis-core", "cordis-server", "ntex", "tokio", "serde", "futures-util", "postcard"]);
  has_all(BuiltinTemplate::WasmPlugin.description(), &["cordis:plugin@1.0.0", "cordis-package-sdk", "wasm32-wasip2", "postcard"]);
  let rcargo = file(BuiltinTemplate::RustApp, "Cargo.toml");
  has_all(rcargo, &["resolver = \"3\"", "edition = \"2024\"", "rust-version = \"1.100.1\"", "cordis-core", "cordis-server"]);
  assert!(!rcargo.contains("regex"));
  has_all(file(BuiltinTemplate::RustApp, "src/main.rs"), &["cordis_core", "cordis_server", "POSTCARD_CONTENT_TYPE"]);
  let w = BuiltinTemplate::WasmPlugin;
  has_all(file(w, "Cargo.toml"), &["resolver = \"3\"", "edition = \"2024\"", "rust-version = \"1.100.1\""]);
  assert!(
    !file(w, "src/lib.rs").contains("#[cfg(test)]")
      && file(w, "tests/plugin_tests.rs").contains("#[test]")
      && CANONICAL_CORDIS_PLUGIN_WIT.contains("package cordis:plugin@1.0.0;")
      && file(w, "wit/cordis-plugin.wit") == CANONICAL_CORDIS_PLUGIN_WIT
  );
  let (wyml, wreadme) = (file(w, "cordis.yml"), file(w, "README.md"));
  has_all(wyml, &["source: .", "toolchain: rust", "profile: standard", "allowed_provides: [{{project_name}}]", "allowed_events: [lifecycle:disposed]"]);
  for c in [wyml, wreadme] {
    has_all(c, &["cordis dev", "cordis build", "cordis check", "cordis doctor", "cargo test", "./cordis.ml-dsa-65.sk", "./cordis.ml-dsa-65.pk"]);
    has_none(c, &["./cordis.key", "./cordis.pub"]);
  }
  for f in w.files() {
    has_none(
      f.contents,
      &["wasm-bindgen", "wasm_bindgen", "js-sys", "serde-wasm-bindgen", "cordis:plugin@0.1.0", "decode_plugin_config", "decodePluginConfig", "TestHarness", "cordis_package_sdk::testing"],
    );
  }
}
#[test]
fn eof_ancestry_safety_and_symlink_guards() {
  let cwd = TestProject::new("eof-project-name");
  assert!(scaf_rdr(&cwd, CreateArgs::default(), b"").0 == 1 && std::fs::read_dir(&cwd).unwrap().next().is_none());
  let cwd2 = TestProject::new("eof-template-picker");
  assert!(scaf_rdr(&cwd2, CreateArgs { project: Some("demo".into()), ..Default::default() }, b"").0 == 1 && !cwd2.join("demo").exists());
  let base = TestProject::new("overwrite-ancestry").with_dir("app/nested/child").with_dir("app2");
  let (app, app2, nested, child) = (base.join("app"), base.join("app2"), base.join("app/nested"), base.join("app/nested/child"));
  for (t, label) in [(nested.as_path(), "."), (nested.join("..").as_path(), ".."), (app.as_path(), "app"), (base.path(), "base")] {
    assert_err_contains(ensure_safe_overwrite_target(t, &nested, label), "ancestor directory");
  }
  #[cfg(unix)]
  assert!(ensure_safe_overwrite_target(Path::new("/"), &nested, "/").unwrap_err().contains("ancestor directory"));
  let missing = base.join("does-not-exist");
  assert_err_contains(ensure_safe_overwrite_target(&missing, &nested, "does-not-exist"), "No such file");
  assert_err_contains(ensure_safe_overwrite_target(&child, &missing, "child"), "No such file");
  assert!(ensure_safe_overwrite_target(&child, &nested, "child").is_ok() && ensure_safe_overwrite_target(&app, &app2, "app").is_ok() && ensure_safe_overwrite_target(&app2, &app, "app2").is_ok());
  wr(nested.join("keep.txt"), "safe");
  assert!(prepare_dir(&nested, &nested, ".", &TargetState::NonEmptyDir, false).unwrap_err().contains("ancestor directory") && rd(nested.join("keep.txt")) == "safe");
  #[cfg(unix)]
  {
    use std::os::unix::fs::symlink;
    let sbase = TestProject::new("symlink-parent").with_dir("outside").with_dir("app");
    let (outside, target) = (sbase.join("outside"), sbase.join("app"));
    symlink(&outside, target.join("src")).unwrap();
    assert!(
      write_template_files(&target, "app", BuiltinTemplate::RustApp, false).unwrap_err().contains("symlinked directory") && !outside.join("main.rs").exists() && !target.join("Cargo.toml").exists()
    );
    let abase = TestProject::new("overwrite-symlink-ancestry").with_dir("real/sub");
    let (real_parent, real_sub, linked) = (abase.join("real"), abase.join("real/sub"), abase.join("linked"));
    symlink(&real_parent, &linked).unwrap();
    let scwd = linked.join("sub");
    assert_err_contains(ensure_safe_overwrite_target(&real_sub, &scwd, "sub"), "ancestor directory");
    assert_err_contains(ensure_safe_overwrite_target(&real_parent, &scwd, "real"), "ancestor directory");
  }
}
#[test]
fn ignore_existing_interactive_prompts_conflicts_and_partial_rollback() {
  let cwd = TestProject::new("ignore-existing-dot").with_file(".git/HEAD", "ref: refs/heads/main\n").with_file("keep.txt", "user-file").with_file("Cargo.toml", "# custom cargo manifest\n");
  assert_eq!(scaf(&cwd, CreateArgs { project: Some(".".into()), template: Some("rust-app".into()), ignore_existing: true, ..Default::default() }), 0);
  assert!(rd(cwd.join("Cargo.toml")) == "# custom cargo manifest\n" && rd(cwd.join("keep.txt")) == "user-file" && rd(cwd.join(".git/HEAD")) == "ref: refs/heads/main\n");
  for p in ["src/main.rs", "cordis.yml", "rust-toolchain.toml", "README.md"] {
    assert!(cwd.join(p).is_file());
  }
  for (name, input, exp_code, expect_written) in [("dot-cancel", b"1\n" as &[u8], 0, false), ("dot-ignore", b"3\n", 0, true), ("dot-remove", b"2\n", 1, false)] {
    let d = TestProject::new(name).with_file("Cargo.toml", "# keep me\n");
    let (code, pos) = scaf_rdr(&d, CreateArgs { project: Some(".".into()), template: Some("rust-app".into()), ..Default::default() }, input);
    assert!(code == exp_code && pos > 0 && rd(d.join("Cargo.toml")) == "# keep me\n" && d.join("src/main.rs").is_file() == expect_written, "{name}");
  }
  let scwd = TestProject::new("interactive-ignore-sibling").with_file("existing-app/Cargo.toml", "# keep me\n").with_file("existing-app/notes.txt", "do not delete");
  let starget = scwd.join("existing-app");
  assert_eq!(scaf_rdr(&scwd, CreateArgs { project: Some("existing-app".into()), template: Some("rust-app".into()), ..Default::default() }, b"3\n").0, 0);
  assert!(rd(starget.join("Cargo.toml")) == "# keep me\n" && rd(starget.join("notes.txt")) == "do not delete" && starget.join("src/main.rs").is_file() && starget.join("cordis.yml").is_file());
  let rcwd = TestProject::new("interactive-ignore-retry").with_file("demo/existing.txt", "safe");
  assert_eq!(scaf_rdr(&rcwd, CreateArgs { project: Some("demo".into()), template: Some("rust-app".into()), ..Default::default() }, b"9\nignore\n").0, 0);
  assert!(rd(rcwd.join("demo/existing.txt")) == "safe" && rcwd.join("demo/Cargo.toml").is_file());
  let ccwd = TestProject::new("interactive-cancel").with_file("cancel-app/keep.txt", "still-here");
  assert_eq!(scaf_rdr(&ccwd, CreateArgs { project: Some("cancel-app".into()), template: Some("rust-app".into()), ..Default::default() }, b"\n").0, 0);
  assert!(rd(ccwd.join("cancel-app/keep.txt")) == "still-here" && !ccwd.join("cancel-app/Cargo.toml").exists());
  let dcwd = TestProject::new("dry-run-ignore").with_file("existing.txt", "keep");
  assert_eq!(scaf(&dcwd, CreateArgs { project: Some(".".into()), template: Some("rust-app".into()), dry_run: true, ignore_existing: true, ..Default::default() }), 0);
  assert!(!dcwd.join("Cargo.toml").exists() && rd(dcwd.join("existing.txt")) == "keep");
  for dry_run in [true, false] {
    assert_eq!(scaf(&dcwd, CreateArgs { project: Some(".".into()), template: Some("rust-app".into()), yes: true, dry_run, ..Default::default() }), 1);
  }
  let fcwd = TestProject::new("conflict-and-file").with_file("regular-file", "original-bytes");
  assert_eq!(scaf(&fcwd, CreateArgs { project: Some("demo".into()), template: Some("rust-app".into()), forced: true, ignore_existing: true, ..Default::default() }), 1);
  assert!(!fcwd.join("demo").exists());
  for dry_run in [false, true] {
    assert_eq!(scaf(&fcwd, CreateArgs { project: Some("regular-file".into()), template: Some("rust-app".into()), ignore_existing: true, dry_run, ..Default::default() }), 1);
    assert!(fcwd.join("regular-file").is_file() && rd(fcwd.join("regular-file")) == "original-bytes");
  }
  let pcwd = TestProject::new("partial-cleanup")
    .with_file("Cargo.toml", "# preexisting cargo\n")
    .with_file("keep.txt", "preexisting user file")
    .with_file("src/existing.rs", "// preexisting source\n")
    .with_dir("cordis.yml");
  assert_eq!(scaf_rdr(&pcwd, CreateArgs { project: Some(".".into()), template: Some("rust-app".into()), ignore_existing: true, ..Default::default() }, b"").0, 1);
  assert!(
    !pcwd.join("rust-toolchain.toml").exists()
      && !pcwd.join("src/main.rs").exists()
      && pcwd.join("cordis.yml").is_dir()
      && rd(pcwd.join("Cargo.toml")) == "# preexisting cargo\n"
      && rd(pcwd.join("keep.txt")) == "preexisting user file"
      && rd(pcwd.join("src/existing.rs")) == "// preexisting source\n"
  );
  #[cfg(unix)]
  {
    use std::os::unix::fs::symlink;
    let b1 = TestProject::new("ignore-symlink-file").with_file("outside.yml", "outside-secret").with_file("workspace/Cargo.toml", "# preexisting cargo\n");
    let (out1, c1) = (b1.join("outside.yml"), b1.join("workspace"));
    symlink(&out1, c1.join("cordis.yml")).unwrap();
    assert_eq!(scaf(&c1, CreateArgs { project: Some(".".into()), template: Some("rust-app".into()), ignore_existing: true, ..Default::default() }), 1);
    assert!(
      rd(&out1) == "outside-secret" && rd(c1.join("Cargo.toml")) == "# preexisting cargo\n" && !c1.join("rust-toolchain.toml").exists() && !c1.join("src/main.rs").exists() && !c1.join("src").exists()
    );
    let b2 = TestProject::new("ignore-symlink-parent").with_dir("outside_dir").with_file("workspace/Cargo.toml", "# preexisting cargo\n");
    let (out2, c2) = (b2.join("outside_dir"), b2.join("workspace"));
    symlink(&out2, c2.join("src")).unwrap();
    assert_eq!(scaf(&c2, CreateArgs { project: Some(".".into()), template: Some("rust-app".into()), ignore_existing: true, ..Default::default() }), 1);
    assert!(!out2.join("main.rs").exists() && !c2.join("rust-toolchain.toml").exists() && rd(c2.join("Cargo.toml")) == "# preexisting cargo\n");
  }
  let wcwd = TestProject::new("wasm-plugin-no-harness");
  assert_eq!(scaf(&wcwd, CreateArgs { project: Some("my-wasm-plugin".into()), template: Some("wasm-plugin".into()), ..Default::default() }), 0);
  let rendered = rd(wcwd.join("my-wasm-plugin/tests/plugin_tests.rs"));
  has_none(&rendered, &["TestHarness", "cordis_package_sdk::testing", "{{crate_name}}", "{{project_name}}"]);
  has_all(&rendered, &["use my_wasm_plugin::{", "\"my-wasm-plugin\"", "PluginConfig", "u32::MAX"]);
}
#[test]
fn cli_bind_flags_on_run_dev_and_build_watch_run_flags() {
  assert!(
    matches!(parse(&["run", "app.yml", "--config", "app.debug=true", "--host", "0.0.0.0", "--port", "8080"]).unwrap(), CliAction::Run(r) if r.config.config_overrides == vec![("app.debug".into(), "true".into()), ("server.host".into(), "0.0.0.0".into()), ("server.port".into(), "8080".into())])
  );
  assert!(
    matches!(parse(&["dev", "app.yml", "--listen", "[::1]:9000", "--port", "9090"]).unwrap(), CliAction::Dev(d) if d.config.config_overrides == vec![("server.host".into(), "::1".into()), ("server.port".into(), "9000".into()), ("server.port".into(), "9090".into())])
  );
  for bad in [&["run", "--port", "99999"][..], &["run", "--port", "abc"], &["run", "--host", "   "], &["run", "--listen", "127.0.0.1"], &["run", "--listen", "::1:8080"], &["dev", "--listen", ":8080"]]
  {
    assert!(matches!(parse(bad), Err(CliError::Syntax(_))), "for {bad:?}");
  }
  let mut items = vec![ConfigValue::object(vec![
    ("id".into(), cfg_val!("http_main")),
    ("name".into(), cfg_val!("@cordisjs/server")),
    ("config".into(), ConfigValue::object(vec![("host".into(), cfg_val!("127.0.0.1")), ("port".into(), cfg_val!(3000))])),
  ])];
  assert_eq!(bind_cli_overrides(&mut items, &[("server.host".into(), "0.0.0.0".into()), ("server.port".into(), "8080".into())]).len(), 2);
  assert_eq!(items[0].get("config").and_then(|c| c.get("host")).and_then(ConfigValue::as_str), Some("0.0.0.0"));
  assert_eq!(items[0].get("config").and_then(|c| c.get("port")).and_then(ConfigValue::as_i64), Some(8080));
  assert!(matches!(parse(&["build", "--watch", "--run"]).unwrap(), CliAction::Build(o) if o.watch && o.run));
  assert!(matches!(parse(&["build", "-w", "-r"]).unwrap(), CliAction::Build(o) if o.watch && o.run));
  assert!(matches!(parse(&["build"]).unwrap(), CliAction::Build(o) if !o.watch && !o.run));
}
#[test]
fn help_supports_multi_word_subcommand_queries_and_rejects_invalid_paths() {
  for (args, query, expected) in [
    (&["help", "manifest", "compile"][..], "manifest compile", "cordis manifest compile <path>"),
    (&["help", "manifest", "inspect"], "manifest inspect", "cordis manifest inspect <path>"),
    (&["help", "manifest", "validate"], "manifest validate", "cordis manifest validate <path>"),
    (&["help", "wit", "export"], "wit export", "cordis wit export"),
    (&["help", "completions", "bash"], "completions bash", "cordis completions bash"),
    (&["help", "completion", "zsh"], "completion zsh", "cordis completions zsh"),
    (&["help", "completions", "pwsh"], "completions pwsh", "cordis completions powershell"),
  ] {
    let direct = show_command_help(query).unwrap();
    assert!(direct.contains(expected));
    assert!(matches!(parse(args).unwrap(), CliAction::Output(out) if out == direct && out.contains("Global options:")));
  }
  assert!(matches!(parse(&["manifest", "compile", "--help"]).unwrap(), CliAction::Output(out) if out.contains("cordis manifest compile <path>")));
  for (args, exp) in [
    (&["help", "manifest", "bogus"][..], "unknown manifest subcommand"),
    (&["help", "wit", "bogus"], "unknown wit subcommand"),
    (&["help", "completions", "csh"], "unknown completions subcommand"),
    (&["help", "run", "extra"], "has no subcommands"),
    (&["help", "unknowncmd", "sub"], "unknown command"),
    (&["help", "manifest", "compile", "extra"], "unexpected argument"),
  ] {
    assert_err_contains(parse(args), exp);
  }
  assert!(show_command_help("manifest bogus").is_none() && show_command_help("run extra").is_none() && show_command_help("manifest compile extra").is_none());
}
#[test]
fn wasi_http_scaffold_wit_export_help_and_completions_integration() {
  assert_eq!((BuiltinTemplate::from_name("wasi-http"), BuiltinTemplate::from_name("WASI-HTTP-PLUGIN")), (Some(BuiltinTemplate::WasiHttp), Some(BuiltinTemplate::WasiHttp)));
  for cmd in ["init", "new"] {
    assert!(show_command_help(cmd).unwrap().contains("wasi-http"));
  }
  for q in ["wit", "wit export"] {
    has_all(&show_command_help(q).unwrap(), &["--world <world>", "wasi-http"]);
  }
  has_all(&show_command_help("doctor").unwrap(), &["--fix", "--dry-run"]);
  for sh in [Shell::Bash, Shell::Zsh, Shell::Fish, Shell::PowerShell] {
    has_all(&generate_completions(sh), &["wasi-http", "fix", "dry-run"]);
  }
  assert!(matches!(parse(&["init", "my-proxy", "--template", "wasi-http", "-y"]).unwrap(), CliAction::Init(a) if a.template.as_deref() == Some("wasi-http")));
  assert!(matches!(parse(&["new", "my-proxy", "--template", "wasi-http-plugin", "-y"]).unwrap(), CliAction::New(a) if a.template.as_deref() == Some("wasi-http-plugin")));
  let dir = TestProject::new("wasi-http-scaffold-and-wit");
  let wit_out = dir.path().join("exported/proxy.wit");
  let wit_out_str = ps(&wit_out);
  assert_eq!(
    parse(&["wit", "export", "--world", "wasi-http", "--out", &wit_out_str]).unwrap(),
    CliAction::Wit { version: "0.2.0".into(), world: "wasi-http".into(), out_path: Some(wit_out_str.clone()) }
  );
  assert!(run_wit_for_world("0.2.0", "wasi-http", Some(&wit_out_str)).unwrap().contains("wasi:http@0.2.0"));
  let exported_wit = rd(&wit_out);
  assert!(exported_wit == CANONICAL_WASI_HTTP_PROXY_WIT && exported_wit.contains("world proxy") && exported_wit.contains("export incoming-handler;"));
  assert_eq!(scaf_yes(dir.path(), "edge-proxy", "wasi-http"), 0);
  let proj = dir.path().join("edge-proxy");
  for rel in ["rust-toolchain.toml", "Cargo.toml", "cordis.yml", "src/lib.rs", "tests/http_tests.rs", "wit/proxy.wit", ".gitignore", "README.md"] {
    assert!(proj.join(rel).is_file(), "missing {rel}");
  }
  assert!(!rd(proj.join("src/lib.rs")).contains("#[allow(unsafe_code)]") && rd(proj.join("wit/proxy.wit")) == CANONICAL_WASI_HTTP_PROXY_WIT);
  has_all(&rd(proj.join("Cargo.toml")), &["name = \"edge-proxy\"", "cdylib"]);
  let doc = parse_yaml(&rd(proj.join("cordis.yml")));
  assert!(doc.errors.is_empty());
  let builds = extract_plugin_builds(&doc.value).unwrap();
  assert!(builds.len() == 1 && builds[0].world.as_deref() == Some("wasi-http") && builds[0].output.ends_with("edge_proxy.wasm"));
  let plugin_decl = doc.value.as_array().unwrap().iter().find(|it| it.get("id").and_then(|v| v.as_str()) == Some("edge-proxy")).unwrap();
  assert_eq!(
    parse_decl_wasi_http_routes(plugin_decl).unwrap(),
    vec![DeclarativeWasiHttpRoute { method: "GET".into(), path: "/".into(), max_body_bytes: 0 }, DeclarativeWasiHttpRoute { method: "GET".into(), path: "/health".into(), max_body_bytes: 0 }]
  );
}
#[cfg(feature = "builder")]
#[tokio::test]
async fn reload_dev_specs_on_watch_batch_returns_errors_for_malformed_yaml_and_invalid_dotenv() {
  let dir = TestProject::new("reload-specs-negative").with_dir("plug-a");
  let valid_cfg = "plugins:\n  - id: plug-a\n    name: ./dist/plug-a.wasm\n    source: ./plug-a\n    build: [\"sh\", \"-c\", \"true\"]\n";
  let cfg_path = dir.write_config(valid_cfg);
  let (env_opts, env_map, build_opts) = (cordis_cli::EnvLoadOptions::default(), BTreeMap::new(), BuildRunOptions::default());
  let reload_input =
    cordis_cli::DevSpecReloadInput { config_path: cfg_path.to_str().unwrap(), build_opts: &build_opts, env_opts: &env_opts, base_process_env: &env_map, config_overrides: &[], plugins_filter: &[] };
  dir.write_config("plugins:\n  - [unterminated\n");
  assert!(!reload_dev_specs_with_env_on_watch_batch(&[DevWatchEvent::ConfigReload], false, reload_input).await.unwrap().unwrap_err().to_string().is_empty());
  dir.write_config(valid_cfg);
  dir.write_file(".env", [0xff, 0xfe, b'\n']);
  assert!(!reload_dev_specs_with_env_on_watch_batch(&[DevWatchEvent::ConfigReload], false, reload_input).await.unwrap().unwrap_err().to_string().is_empty());
  dir.remove_file(".env");
  dir.create_dir(".env");
  assert!(!reload_dev_specs_with_env_on_watch_batch(&[DevWatchEvent::ConfigReload], false, reload_input).await.unwrap().unwrap_err().to_string().is_empty());
  std::fs::remove_dir(dir.path().join(".env")).unwrap();
  let missing_explicit = cordis_cli::EnvLoadOptions { env_files: vec!["missing.env".into()], ..Default::default() };
  assert!(
    reload_dev_specs_with_env_on_watch_batch(&[DevWatchEvent::ConfigReload], false, cordis_cli::DevSpecReloadInput { env_opts: &missing_explicit, ..reload_input })
      .await
      .unwrap()
      .unwrap_err()
      .to_string()
      .contains("missing.env")
  );
  dir.write_file(".env", "OK_KEY=1\n");
  let (ok_specs, _) = reload_dev_specs_with_env_on_watch_batch(&[DevWatchEvent::ConfigReload], false, reload_input).await.unwrap().unwrap();
  assert!(ok_specs.len() == 1 && ok_specs[0].id == "plug-a");
}
#[test]
fn wit_export_wasi_cloud_writes_world_and_all_deps_matching_canonical_tree() {
  let dir = TestProject::new("wit-export-wasi-cloud");
  let out_dir = dir.path().join("exported-wasi-cloud");
  let out_str = ps(&out_dir);
  assert_eq!(parse(&["wit", "export", "--world", "wasi-cloud", "--out", &out_str]).unwrap(), CliAction::Wit { version: "0.1.0".into(), world: "wasi-cloud".into(), out_path: Some(out_str.clone()) });
  let canonical_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../cordis-package-wasm/wit/wasi-cloud");
  assert_eq!(run_wit_for_world("0.1.0", "wasi-cloud", None).unwrap(), rd(canonical_root.join("world.wit")));
  assert!(run_wit_for_world("0.1.0", "wasi-cloud", Some(&out_str)).unwrap().contains("cordis:wasi-cloud@0.1.0"));
  for rel in ["world.wit", "deps/config-draft/store.wit", "deps/config-rc1/store.wit", "deps/keyvalue-draft/keyvalue.wit", "deps/keyvalue-draft2/keyvalue.wit", "deps/logging-draft/logging.wit"] {
    assert_eq!(rd(out_dir.join(rel)), rd(canonical_root.join(rel)), "drift in {rel}");
  }
  assert_err_contains(run_wit_for_world("9.9.9", "wasi-cloud", None), "9.9.9");
}
#[test]
fn wit_export_wasi_http_writes_full_tree_for_dir_and_dot_wit_paths_and_wasi_cloud_scaffold_works() {
  let dir = TestProject::new("wit-wasi-http-and-cloud-scaffold");
  let canonical_http = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../cordis-package-wasm/wit/wasi-http");
  let http_files = ["proxy.wit", "deps/clocks/clocks.wit", "deps/io/io.wit"];
  let out_dir = dir.path().join("http-dir");
  let s_dir = run_wit_for_world("0.2.0", "wasi-http", Some(&out_dir.to_string_lossy())).unwrap();
  assert!(s_dir.contains("wasi:http@0.2.0") && s_dir.contains("3 files"));
  for rel in http_files {
    assert_eq!(rd(out_dir.join(rel)), rd(canonical_http.join(rel)));
  }
  let out_legacy = dir.path().join("http-legacy/proxy.wit");
  let s_leg = run_wit_for_world("0.2.0", "wasi-http", Some(&out_legacy.to_string_lossy())).unwrap();
  assert!(s_leg.contains("wasi:http@0.2.0") && s_leg.contains("3 files"));
  for rel in http_files {
    assert_eq!(rd(dir.path().join("http-legacy").join(rel)), rd(canonical_http.join(rel)));
  }
  assert_eq!(run_wit_for_world("0.2.0", "wasi-http", None).unwrap(), CANONICAL_WASI_HTTP_PROXY_WIT);
  assert_eq!(scaf_yes(dir.path(), "http-demo", "wasi-http"), 0);
  for rel in http_files {
    assert_eq!(rd(dir.path().join("http-demo/wit").join(rel)), rd(canonical_http.join(rel)));
  }
  assert!(matches!(parse(&["new", "cloud-demo", "--template", "wasi-cloud", "-y"]).unwrap(), CliAction::New(a) if a.template.as_deref() == Some("wasi-cloud")));
  assert!(matches!(parse(&["init", "cloud-demo", "--template", "wasi-cloud-plugin", "-y"]).unwrap(), CliAction::Init(a) if a.template.as_deref() == Some("wasi-cloud-plugin")));
  assert_eq!(scaf_yes(dir.path(), "cloud-demo", "wasi-cloud"), 0);
  let cloud_proj = dir.path().join("cloud-demo");
  for rel in ["rust-toolchain.toml", "Cargo.toml", "cordis.yml", "src/lib.rs", "tests/cloud_tests.rs", ".gitignore", "README.md"] {
    assert!(cloud_proj.join(rel).is_file(), "missing {rel}");
  }
  let canonical_cloud = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../cordis-package-wasm/wit/wasi-cloud");
  for (rel, _) in cordis_cli::CANONICAL_WASI_CLOUD_WIT_FILES {
    assert_eq!(rd(cloud_proj.join("wit").join(rel)), rd(canonical_cloud.join(rel)));
  }
  let cloud_doc = parse_yaml(&rd(cloud_proj.join("cordis.yml")));
  assert!(cloud_doc.errors.is_empty());
  let cloud_builds = extract_plugin_builds(&cloud_doc.value).unwrap();
  assert!(cloud_builds.len() == 1 && cloud_builds[0].world.as_deref() == Some("wasi-cloud"));
  let cloud_caps = cordis_cli::resolve_worker_wasm_capabilities(&[], &[], cloud_doc.value.as_array().unwrap(), &std::collections::HashMap::new(), &[]).unwrap();
  let ceiling = &cloud_caps.per_plugin_ceilings().unwrap()["cloud-demo"];
  assert!(ceiling.allowed_provides().contains("cloud-demo"), "wasi-cloud template must allow providing its own project name");
  assert!(!ceiling.allowed_provides().contains("unlisted-service"), "unlisted services must remain denied");
  assert!(!ceiling.allowed_provides().contains("std:http"), "reserved services must remain denied");
  assert!(ceiling.allowed_kv_stores().contains("default") && ceiling.allowed_variables().contains("greeting"));
}
#[cfg(feature = "json")]
#[test]
fn cli_parses_variable_and_kv_store_flags_on_run_and_dev() {
  let dir = TestProject::new("cli-var-kv-flags");
  let secret_file = dir.write_file("secret.txt", "s3cr3t\n");
  let json_file = dir.write_file("vars.json", r#"{"JSON_A":"hello","JSON_NUM":42,"JSON_BOOL":true}"#);
  let (secret_arg, json_arg, kv_arg) = (format!("TOKEN=@{}", secret_file.display()), format!("@{}", json_file.display()), ps(dir.path().join("state.kv")));
  let CliAction::Run(run_cfg) = parse(&["run", "--variable", "PLAIN=val", "--variable", &secret_arg, "--variable", &json_arg, "--kv-store", &kv_arg]).unwrap() else { panic!("expected Run") };
  assert_eq!(run_cfg.config.kv_store.as_deref(), Some(kv_arg.as_str()));
  for pair in [("PLAIN", "val"), ("TOKEN", "s3cr3t"), ("JSON_A", "hello"), ("JSON_NUM", "42"), ("JSON_BOOL", "true")] {
    assert!(run_cfg.config.variables.contains(&(pair.0.into(), pair.1.into())));
  }
  #[cfg(feature = "builder")]
  {
    let toml_file = dir.write_file("vars.toml", "TOML_STR = \"world\"\nTOML_INT = 7\n");
    let toml_arg = format!("@{}", toml_file.display());
    let CliAction::Dev(dev_opts) = parse(&["dev", "--variable", &toml_arg, "--kv-store", &kv_arg]).unwrap() else { panic!("expected Dev") };
    assert!(
      dev_opts.config.kv_store.as_deref() == Some(kv_arg.as_str())
        && dev_opts.config.variables.contains(&("TOML_STR".into(), "world".into()))
        && dev_opts.config.variables.contains(&("TOML_INT".into(), "7".into()))
    );
  }
  for (arg, needle) in [("MISSING_EQ", "KEY=VALUE"), ("=empty_key", "empty"), ("@", "path cannot be empty")] {
    assert_err_contains(parse(&["run", "--variable", arg]), needle);
  }
}
#[test]
fn wasi_cloud_and_wasi_http_scaffolds_and_wit_file_export_work() {
  let dir = TestProject::new("wasi-templates-and-wit-file");
  assert_eq!(scaf_yes(dir.path(), "my-cloud", "wasi-cloud"), 0);
  has_all(&rd(dir.path().join("my-cloud/Cargo.toml")), &["cordis-package-sdk", "wasi-cloud"]);
  has_all(&rd(dir.path().join("my-cloud/src/lib.rs")), &["CordisPlugin", "export_plugin!", "greeting", "\"default\"", "wasi_cloud"]);
  assert_eq!(scaf_yes(dir.path(), "my-http", "wasi-http"), 0);
  let http_toml = rd(dir.path().join("my-http/Cargo.toml"));
  has_all(&http_toml, &["cordis-package-sdk", "wasi-http"]);
  assert!(!http_toml.contains("wasi = \"0.14\""));
  let http_lib = rd(dir.path().join("my-http/src/lib.rs"));
  assert!(http_lib.contains("cordis_package_sdk::wasi_http") && !http_lib.contains("#[allow(unsafe_code)]"));
  let nested_wit = dir.path().join("nested/export/my-cloud.wit");
  run_wit_for_world("0.1.0", "wasi-cloud", Some(nested_wit.to_str().unwrap())).unwrap();
  assert!(nested_wit.is_file() && rd(&nested_wit).contains("package cordis:wasi-cloud") && nested_wit.parent().unwrap().join("deps").is_dir());
  let existing_file = dir.write_file("existing-world.txt", "old");
  run_wit_for_world("0.1.0", "wasi-cloud", Some(existing_file.to_str().unwrap())).unwrap();
  assert!(existing_file.is_file() && rd(&existing_file).contains("package cordis:wasi-cloud"));
}
#[cfg(all(feature = "runtime", not(feature = "json")))]
#[test]
fn runtime_without_json_rejects_json_output_and_flags() {
  let msg = cordis_logger::Message {
    sn: 1,
    ts: 0,
    name: Arc::from("test"),
    kind: cordis_logger::LoggerType::Info,
    level: 2,
    args: vec![cordis_logger::LogValue::String("hello".into())],
    bindings: Default::default(),
    trace_id: None,
    span_id: None,
    parent_span_id: None,
    trace_flags: 0,
    tracestate: None,
    span_name: None,
    span_names: Default::default(),
    thread_id: None,
    thread_name: None,
    file: None,
    line: None,
    stacktrace: None,
  };
  assert!(cordis_logger::encode_record(cordis_logger::FormatOptions { format: OutputFormat::Json, ..Default::default() }, &msg).unwrap_err().contains("json"));
  let dir = TestProject::new("runtime-json-disabled");
  let cfg_path = dir.write_file("cordis.yml", "[]\n");
  let yaml_manifest = dir.write_file("demo.yaml", "name: demo\n");
  let json_vars = dir.write_file("vars.json", r#"{"PORT":"8080"}"#);
  assert_err_contains(cordis_cli::run_schema_output(None, None), "requires the `json` feature");
  assert_err_contains(cordis_cli::run_manifest_output(&ManifestAction::Inspect { path: ps(&yaml_manifest), json: true }), "requires the `json` feature");
  assert_err_contains(cordis_cli::run_manifest_output(&ManifestAction::Validate { path: ps(&yaml_manifest), json: true }), "requires the `json` feature");
  let mut cfg_opts = crate::common::base_config_opts(&cfg_path);
  cfg_opts.env = no_env_opts();
  assert_err_contains(cordis_cli::run_config(&cfg_opts, Some(&BTreeMap::new())), "requires the `json` feature");
  assert_err_contains(parse(&["run", "--variable", &format!("@{}", json_vars.display())]), "requires the `json` feature");
}
#[cfg(feature = "builder")]
#[test]
fn cli_json_flags_succeed_with_builder_feature() {
  let dir = TestProject::new("cli-json-enabled-by-builder");
  let cfg_path = dir.write_file("cordis.yml", "[]\n");
  let c = cfg_path.to_str().unwrap();
  for args in [&["info", "--no-env", "--json", c][..], &["check", "--no-env", "--json", c], &["doctor", "--no-env", "--json", c], &["build", "--no-env", "--json", c]] {
    let out = run_bin(args, &[]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success() && !stderr.contains("requires the `json` feature"), "for {args:?}, stderr: {stderr}");
    let _: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("invalid JSON for {args:?}: {e}; stdout={}", String::from_utf8_lossy(&out.stdout)));
  }
}
#[cfg(feature = "builder")]
#[test]
fn cli_quiet_and_color_honored_for_wit_schema_manifest_and_scaffold() {
  let dir = TestProject::new("cli-quiet-color");
  let wit_out = dir.path().join("plugin.wit");
  let q_wit_file = run_bin(&["--quiet", "wit", "export", "--out", wit_out.to_str().unwrap()], &[]);
  assert!(q_wit_file.status.success() && q_wit_file.stdout.is_empty() && wit_out.is_file());
  let q_wit_stdout = run_bin(&["--quiet", "--color", "always", "wit", "export"], &[]);
  let wit_text = String::from_utf8_lossy(&q_wit_stdout.stdout);
  assert!(q_wit_stdout.status.success() && wit_text.contains("package cordis:plugin") && !wit_text.contains('\x1b'));
  #[cfg(feature = "json")]
  {
    let schema_out = dir.path().join("schema.json");
    let q_schema_file = run_bin(&["--quiet", "schema", "--out", schema_out.to_str().unwrap()], &[]);
    assert!(q_schema_file.status.success() && q_schema_file.stdout.is_empty() && schema_out.is_file());
    let q_schema_stdout = run_bin(&["--quiet", "--color", "always", "schema"], &[]);
    let schema_text = String::from_utf8_lossy(&q_schema_stdout.stdout);
    assert!(q_schema_stdout.status.success() && !schema_text.contains('\x1b'));
    let _: serde_json::Value = serde_json::from_str(&schema_text).unwrap();
  }
  let manifest_json = dir.write_file("demo.manifest.json", r#"{"name":"demo-plug"}"#);
  let compiled_out = dir.path().join("demo.manifest");
  let cs = compiled_out.to_str().unwrap();
  let q_compile = run_bin(&["--quiet", "manifest", "compile", manifest_json.to_str().unwrap(), "--out", cs], &[]);
  assert!(q_compile.status.success() && q_compile.stdout.is_empty() && compiled_out.is_file());
  let q_val = run_bin(&["--quiet", "manifest", "validate", cs], &[]);
  assert!(q_val.status.success() && q_val.stdout.is_empty());
  let c_val_always = run_bin(&["--color", "always", "manifest", "validate", cs], &[]);
  assert!(c_val_always.status.success() && String::from_utf8_lossy(&c_val_always.stdout).contains("\x1b[32mOK:\x1b[0m"));
  let c_val_never = run_bin(&["--color", "never", "manifest", "validate", cs], &[]);
  let nv_out = String::from_utf8_lossy(&c_val_never.stdout);
  assert!(c_val_never.status.success() && nv_out.contains("OK:") && !nv_out.contains('\x1b'));
  let q_inspect = run_bin(&["--quiet", "manifest", "inspect", cs], &[]);
  assert!(q_inspect.status.success() && String::from_utf8_lossy(&q_inspect.stdout).contains("demo-plug"));
  #[cfg(feature = "json")]
  {
    let q_val_json = run_bin(&["--quiet", "--color", "always", "manifest", "validate", "--json", cs], &[]);
    let jtxt = String::from_utf8_lossy(&q_val_json.stdout);
    assert!(q_val_json.status.success() && !jtxt.contains('\x1b'));
    assert_eq!(serde_json::from_str::<serde_json::Value>(jtxt.trim()).unwrap()["valid"], serde_json::json!(true));
  }
  let (q_app, color_app, plain_app) = (dir.path().join("quiet-app"), dir.path().join("color-app"), dir.path().join("plain-app"));
  let q_new = run_bin(&["--quiet", "new", q_app.to_str().unwrap(), "--yes"], &[]);
  assert!(q_new.status.success() && q_new.stdout.is_empty() && q_app.join("Cargo.toml").is_file());
  let c_new = run_bin(&["--color", "always", "new", color_app.to_str().unwrap(), "--yes"], &[]);
  assert!(c_new.status.success() && String::from_utf8_lossy(&c_new.stdout).contains('\x1b'));
  let p_new = run_bin(&["--color", "never", "new", plain_app.to_str().unwrap(), "--yes"], &[]);
  let p_out = String::from_utf8_lossy(&p_new.stdout);
  assert!(p_new.status.success() && p_out.contains("Done.") && !p_out.contains('\x1b'));
}
#[cfg(feature = "runtime")]
#[test]
fn cli_dir_flag_parsing_validation_and_help() {
  use cordis_cli::parse_wasi_dir_spec;
  use cordis_package_wasm::{WasmWasiPreopenDir, WasmWasiPreopenMode};
  assert!(show_command_help("run").unwrap().contains("--dir") && show_command_help("dev").unwrap().contains("--dir"));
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
    assert_err_contains(parse_wasi_dir_spec(bad), needle);
  }
  let CliAction::Run(ro) = parse(&["run", "--dir", "./a::/a:ro", "--dir", "./b::/b:rw"]).unwrap() else { panic!("expected Run") };
  assert!(
    ro.config.wasm_preopened_dirs.len() == 2 && ro.config.wasm_preopened_dirs[0].mode == WasmWasiPreopenMode::ReadOnly && ro.config.wasm_preopened_dirs[1].mode == WasmWasiPreopenMode::ReadWrite
  );
  assert!(matches!(parse(&["dev", "--dir", "./work::/work:rw"]).unwrap(), CliAction::Dev(d) if d.config.wasm_preopened_dirs == vec![WasmWasiPreopenDir::read_write("./work", "/work")]));
  assert_err_contains(parse(&["run", "--dir", "./a::/data", "--dir", "./b::data/"]), "duplicate `--dir` guest path");
}
#[test]
fn scaffold_templates_compile_and_pass_tests_offline() {
  let dir = TestProject::new("scaffold-compile-templates");
  let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
  let workspace_root = manifest_dir.parent().and_then(Path::parent).expect("workspace root");
  let (sdk_path, workspace_lock) = (workspace_root.join("crates/cordis-package-sdk"), workspace_root.join("Cargo.lock"));
  let shared_target_dir = std::env::var_os("CARGO_TARGET_DIR").map(PathBuf::from).unwrap_or_else(|| workspace_root.join("target")).join("scaffold-test-target");
  let has_wasip2 = Command::new("rustc")
    .args(["--print", "sysroot"])
    .output()
    .ok()
    .filter(|o| o.status.success())
    .is_some_and(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()).join("lib/rustlib/wasm32-wasip2").is_dir());
  assert!(has_wasip2, "wasm32-wasip2 target must be installed (`rustup target add wasm32-wasip2`) to verify scaffolded wasm templates");
  let shared_tpl = manifest_dir.join("templates/shared");
  assert!(shared_tpl.join("wasm-rust-toolchain.toml").is_file() && shared_tpl.join("gitignore.tmpl").is_file());
  for (tpl, proj_name) in [("wasm-plugin", "demo-wasm-plugin"), ("wasi-http", "demo-wasi-http"), ("wasi-cloud", "demo-wasi-cloud"), ("wasi-messaging-handler", "demo-wasi-messaging-handler")] {
    assert_eq!(scaf_yes(dir.path(), proj_name, tpl), 0, "scaffolding `{tpl}` failed");
    let proj_dir = dir.path().join(proj_name);
    std::fs::copy(&workspace_lock, proj_dir.join("Cargo.lock")).unwrap();
    let mut cargo_toml = rd(proj_dir.join("Cargo.toml"));
    cargo_toml.push_str(&format!("\n[patch.crates-io]\ncordis-package-sdk = {{ path = \"{}\" }}\n", sdk_path.to_string_lossy().replace('\\', "/")));
    wr(proj_dir.join("Cargo.toml"), cargo_toml);
    let mut cmd = Command::new("cargo");
    cmd.args(["test", "--offline"]).current_dir(&proj_dir).env("CARGO_TARGET_DIR", &shared_target_dir);
    let test_out = cmd.output().unwrap();
    assert!(test_out.status.success(), "scaffolded `{tpl}` failed:\n{}\n{}", String::from_utf8_lossy(&test_out.stdout), String::from_utf8_lossy(&test_out.stderr));
    let wasm_out = Command::new("cargo").args(["check", "--offline", "--target", "wasm32-wasip2"]).current_dir(&proj_dir).env("CARGO_TARGET_DIR", &shared_target_dir).output().unwrap();
    assert!(wasm_out.status.success(), "scaffolded `{tpl}` failed wasm check:\n{}\n{}", String::from_utf8_lossy(&wasm_out.stdout), String::from_utf8_lossy(&wasm_out.stderr));
  }
  assert_eq!(scaf_yes(dir.path(), "demo-rust-app", "rust-app"), 0, "scaffolding `rust-app` failed");
  let rust_app_dir = dir.path().join("demo-rust-app");
  std::fs::copy(&workspace_lock, rust_app_dir.join("Cargo.lock")).unwrap();
  let mut rust_app_toml = rd(rust_app_dir.join("Cargo.toml"));
  let core_path = workspace_root.join("crates/cordis-core").to_string_lossy().replace('\\', "/");
  let server_path = workspace_root.join("crates/cordis-server").to_string_lossy().replace('\\', "/");
  rust_app_toml.push_str(&format!("\n[patch.crates-io]\ncordis-core = {{ path = \"{core_path}\" }}\ncordis-server = {{ path = \"{server_path}\" }}\n"));
  wr(rust_app_dir.join("Cargo.toml"), rust_app_toml);
  let rust_app_test = Command::new("cargo").args(["test", "--offline"]).current_dir(&rust_app_dir).env("CARGO_TARGET_DIR", &shared_target_dir).output().unwrap();
  assert!(rust_app_test.status.success(), "scaffolded `rust-app` failed offline test:\n{}\n{}", String::from_utf8_lossy(&rust_app_test.stdout), String::from_utf8_lossy(&rust_app_test.stderr));
}
#[test]
fn build_watch_run_rejects_json_and_lean_json_fails_fast() {
  let err = parse(&["build", "--watch", "--run", "--json"]).unwrap_err().to_string();
  assert!(err.contains("--json") && err.contains("--watch") && err.contains("--run"));
  assert!(matches!(parse(&["build", "--watch", "--json"]), Ok(CliAction::Build(o)) if o.json && o.watch && !o.run));
  let run_err = parse(&["build", "--run", "--json"]).unwrap_err().to_string();
  assert!(run_err.contains("--json") && run_err.contains("--run"), "unexpected `--json --run` error: {run_err}");
  #[cfg(feature = "builder")]
  {
    let out = run_bin(&["build", "--watch", "--run", "--json"], &[]);
    assert!(out.status.code() == Some(2) && String::from_utf8_lossy(&out.stderr).contains("--json"));
    let run_out = run_bin(&["build", "--run", "--json"], &[]);
    assert!(run_out.status.code() == Some(2) && String::from_utf8_lossy(&run_out.stderr).contains("--json") && String::from_utf8_lossy(&run_out.stderr).contains("--run"));
  }
}
#[test]
fn log_level_accepts_per_target_directives_and_rejects_malformed_directives() {
  for good in ["info,http=debug", "warn,cordis::http=trace,cordis::fs=off", "http=error"] {
    assert!(matches!(parse(&["run", "--log-level", good]).unwrap(), CliAction::Run(o) if o.config.log_level.as_deref() == Some(good)));
    assert!(matches!(parse(&["info", "--log-level", good]).unwrap(), CliAction::Info(o) if o.log_level.as_deref() == Some(good)));
  }
  for bad in ["http=bogus", "info,http=nope", "=debug", "http="] {
    assert_err_contains(parse(&["run", "--log-level", bad]), "invalid log level");
  }
}

#[test]
fn rust_app_scaffold_disables_postcard_default_features_and_cli_formats_errors_and_check_colors() {
  let dir = TestProject::new("scaffold-postcard-and-cli-ux");
  let mut rdr = Cursor::new(Vec::<u8>::new());
  assert_eq!(
    run_scaffold_with_args_reader(
      &ScaffoldOptions::default(),
      &CreateArgs { project: Some("app-demo".into()), template: Some("rust-app".into()), yes: true, ..Default::default() },
      dir.path(),
      &mut rdr
    ),
    0
  );
  let cargo_toml = std::fs::read_to_string(dir.path().join("app-demo/Cargo.toml")).expect("read rust-app Cargo.toml");
  for expected in [
    r#"futures-util = { version = "0.3.34", default-features = false, features = ["std", "async-await"] }"#, r#"postcard = { version = "1.2.0", default-features = false, features = ["alloc"] }"#,
    r#"serde = { version = "1.0.230", default-features = false, features = ["alloc", "derive"] }"#,
  ] {
    assert!(cargo_toml.contains(expected), "rust-app Cargo.toml missing `{expected}`:\n{cargo_toml}");
  }
  assert!(!cargo_toml.contains("ntex"), "rust-app Cargo.toml must not depend on unused ntex:\n{cargo_toml}");
  assert_eq!(scaf_yes(dir.path(), "plug-demo", "wasm-plugin"), 0);
  let plug_toml = rd(dir.path().join("plug-demo/Cargo.toml"));
  assert!(
    plug_toml.contains(r#"serde = { version = "1.0.230", default-features = false, features = ["alloc", "derive"] }"#),
    "wasm-plugin Cargo.toml must set default-features = false on serde:\n{plug_toml}"
  );

  #[cfg(feature = "builder")]
  {
    let bin = env!("CARGO_BIN_EXE_cordis");
    let run_bin = |args: &[&str]| Command::new(bin).args(args).output().expect("spawn cordis binary");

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
#[test]
fn color_env_vars_and_global_verbose_flag_help_completions_and_precedence() {
  // 1. Pure ColorChoice::use_color_with_env matrix
  for (choice, tty, nc, cf, fc, cc, term, exp) in [
    // Explicit Always / Never always override all env vars
    (ColorChoice::Always, false, Some("1"), None, None, Some("0"), Some("dumb"), true),
    (ColorChoice::Never, true, None, Some("1"), Some("1"), Some("1"), Some("xterm-256color"), false),
    // Auto: NO_COLOR non-empty disables even with TTY and force vars; empty NO_COLOR is ignored
    (ColorChoice::Auto, true, Some("1"), Some("1"), Some("1"), Some("1"), Some("xterm"), false),
    (ColorChoice::Auto, true, Some(""), None, None, None, Some("xterm"), true),
    // Auto: CLICOLOR_FORCE / FORCE_COLOR force color when non-empty and != "0" (even non-TTY and TERM=dumb)
    (ColorChoice::Auto, false, None, Some("1"), None, Some("0"), Some("dumb"), true),
    (ColorChoice::Auto, false, None, None, Some("1"), Some("0"), Some("dumb"), true),
    (ColorChoice::Auto, false, None, Some("0"), Some("0"), None, None, false),
    (ColorChoice::Auto, false, None, Some(""), Some(""), None, None, false),
    // Auto: CLICOLOR=0 and TERM=dumb disable color when not forced
    (ColorChoice::Auto, true, None, None, None, Some("0"), Some("xterm"), false),
    (ColorChoice::Auto, true, None, None, None, Some("1"), Some("xterm"), true),
    (ColorChoice::Auto, false, None, None, None, Some("1"), Some("xterm"), false),
    (ColorChoice::Auto, true, None, None, None, None, Some("dumb"), false),
    (ColorChoice::Auto, true, None, None, None, None, Some("DUMB"), false),
    (ColorChoice::Auto, true, None, None, None, None, Some("xterm-256color"), true),
    (ColorChoice::Auto, false, None, None, None, None, Some("xterm-256color"), false),
  ] {
    assert_eq!(choice.use_color_with_env(tty, nc, cf, fc, cc, term), exp, "choice={choice:?} tty={tty} nc={nc:?} cf={cf:?} fc={fc:?} cc={cc:?} term={term:?}");
  }
  // Backward-compatible use_color
  assert!(ColorChoice::Auto.use_color(true, None) && !ColorChoice::Auto.use_color(true, Some("1")) && !ColorChoice::Auto.use_color(false, None));

  // 2. Global --verbose extraction before/after subcommands, --verbose=true|false, and -v staying --version
  for args in [&["--verbose", "run", "cordis.yml"][..], &["run", "--verbose", "cordis.yml"], &["run", "cordis.yml", "--verbose=true"], &["--verbose=false", "run", "cordis.yml", "--verbose"]] {
    let (g, rem) = extract_global_options(&sv(args)).unwrap();
    assert!(g.verbose && g.output_options().verbose && !g.quiet, "for {args:?}: {g:?}");
    assert_eq!(rem, sv(&["run", "cordis.yml"]));
  }
  let (g_false, rem_false) = extract_global_options(&sv(&["--verbose", "check", "--verbose=false"])).unwrap();
  assert!(!g_false.verbose && rem_false == sv(&["check"]));
  assert_err_contains(extract_global_options(&sv(&["--verbose=maybe", "check"])), "invalid boolean");
  let (g_both, _) = extract_global_options(&sv(&["--quiet", "--verbose", "run"])).unwrap();
  assert!(g_both.quiet && g_both.verbose);
  // -v remains bound to --version (not --verbose)
  let (g_ver, rem_ver) = extract_global_options(&sv(&["-v"])).unwrap();
  assert!(!g_ver.verbose && rem_ver == sv(&["-v"]));
  assert!(matches!(parse_args(&rem_ver, WorkerConfig::default()).unwrap(), CliAction::Output(s) if s.contains(cordis_cli::CORDIS_VERSION)));

  // 3. Help output and all 4 shell completions include --verbose
  assert!(show_command_list().contains("--verbose"));
  assert!(show_command_help("run").unwrap().contains("--verbose"));
  assert!(show_command_help("dev").unwrap().contains("--verbose"));
  for (sh, needle) in [(Shell::Bash, "--verbose"), (Shell::Zsh, "--verbose"), (Shell::Fish, "-l verbose"), (Shell::PowerShell, "--verbose")] {
    assert!(generate_completions(sh).contains(needle), "completions for {sh:?} missing {needle}");
  }
  // 4. WorkerConfig::apply_output_log_level precedence: explicit --log-level > --quiet > --verbose
  let mut c_verbose = WorkerConfig::default();
  c_verbose.apply_output_log_level(cordis_cli::CliOutputOptions { quiet: false, verbose: true, color: ColorChoice::Auto });
  assert_eq!(c_verbose.log_level.as_deref(), Some("debug"));
  let mut c_both = WorkerConfig::default();
  c_both.apply_output_log_level(cordis_cli::CliOutputOptions { quiet: true, verbose: true, color: ColorChoice::Auto });
  assert_eq!(c_both.log_level.as_deref(), Some("error"));
  let mut c_explicit = WorkerConfig { log_level: Some("warn".into()), ..WorkerConfig::default() };
  c_explicit.apply_output_log_level(cordis_cli::CliOutputOptions { quiet: false, verbose: true, color: ColorChoice::Auto });
  assert_eq!(c_explicit.log_level.as_deref(), Some("warn"));

  // 5. Subprocess color env var checks & --verbose
  #[cfg(feature = "builder")]
  {
    let dir = TestProject::new("color-env-verbose");
    let d = dir.path().to_str().unwrap();
    dir.write_file("cordis.yml", "plugins: []\n");
    for (envs, expect_ansi) in [
      (&[("CLICOLOR_FORCE", "1"), ("NO_COLOR", "")][..], true),
      (&[("FORCE_COLOR", "1"), ("NO_COLOR", "")], true),
      (&[("CLICOLOR_FORCE", "1"), ("NO_COLOR", "1")], false),
      (&[("CLICOLOR_FORCE", "0"), ("FORCE_COLOR", "0"), ("NO_COLOR", "")], false),
      (&[("TERM", "dumb"), ("CLICOLOR_FORCE", ""), ("FORCE_COLOR", "")], false),
    ] {
      let out = run_bin(&["check", "-C", d], envs);
      let stdout = String::from_utf8_lossy(&out.stdout);
      assert!(out.status.success(), "envs={envs:?} stderr={}", String::from_utf8_lossy(&out.stderr));
      assert_eq!(stdout.contains("\x1b["), expect_ansi, "envs={envs:?} stdout={stdout:?}");
    }
    let ok_verbose = run_bin(&["--verbose", "check", "-C", d], &[]);
    assert!(ok_verbose.status.success() && String::from_utf8_lossy(&ok_verbose.stdout).contains("OK:"));
  }
}

#[test]
fn dev_open_and_clear_screen_flags_parse_validate_and_document_cleanly() {
  // Default dev options: open = None, clear_screen = true.
  let CliAction::Dev(def) = parse(&["dev"]).unwrap() else { panic!("expected Dev") };
  assert_eq!(def.open, None);
  assert!(def.clear_screen);

  // Bare --open does NOT consume positional [config] path.
  let CliAction::Dev(bare) = parse(&["dev", "--open", "custom.yml"]).unwrap() else { panic!("expected Dev") };
  assert_eq!(bare.open.as_deref(), Some(""));
  assert_eq!(bare.config.path, "custom.yml");

  // --open=<path> sets the relative path.
  let CliAction::Dev(with_path) = parse(&["dev", "--open=/docs?tab=1#top", "cordis.yml"]).unwrap() else { panic!("expected Dev") };
  assert_eq!(with_path.open.as_deref(), Some("/docs?tab=1#top"));
  assert_eq!(with_path.config.path, "cordis.yml");

  // --open rejects control chars, NUL, and non-relative URLs.
  for bad in ["http://evil.example", "https://evil.example", "//evil.example", "javascript:alert(1)", "/bad\npath", "/bad\0path"] {
    assert_err_contains(parse(&["dev", &format!("--open={bad}")]), "--open");
  }

  // --clear-screen and --no-clear-screen toggle clear_screen and reject conflicting pair.
  let CliAction::Dev(no_clear) = parse(&["dev", "--no-clear-screen"]).unwrap() else { panic!("expected Dev") };
  assert!(!no_clear.clear_screen);
  let CliAction::Dev(yes_clear) = parse(&["dev", "--clear-screen"]).unwrap() else { panic!("expected Dev") };
  assert!(yes_clear.clear_screen);
  assert_err_contains(parse(&["dev", "--clear-screen", "--no-clear-screen"]), "cannot use `--clear-screen` and `--no-clear-screen` together");

  // Help and all 4 shell completions include the new dev flags.
  let dev_help = show_command_help("dev").unwrap();
  assert!(dev_help.contains("--open") && dev_help.contains("--clear-screen") && dev_help.contains("--no-clear-screen"), "dev help: {dev_help}");
  for (sh, needles) in [
    (Shell::Bash, ["--open", "--clear-screen", "--no-clear-screen"]),
    (Shell::Zsh, ["--open", "--clear-screen", "--no-clear-screen"]),
    (Shell::Fish, ["-l open", "-l clear-screen", "-l no-clear-screen"]),
    (Shell::PowerShell, ["--open", "--clear-screen", "--no-clear-screen"]),
  ] {
    let comp = generate_completions(sh);
    for needle in needles {
      assert!(comp.contains(needle), "completions for {sh:?} missing {needle}");
    }
  }
}

#[test]
fn cli_verbose_diagnostics_across_non_runtime_commands_and_quiet_precedence() {
  let dir = TestProject::new("cli-verbose-non-runtime");
  let bin = env!("CARGO_BIN_EXE_cordis");
  let run_bin = |args: &[&str]| Command::new(bin).args(args).output().expect("spawn cordis");

  // 1. completions, wit, schema: stdout must be byte-for-byte identical and stderr must carry [cordis <cmd>].
  for (cmd, args) in [("completions", vec!["completions", "bash"]), ("wit", vec!["wit", "--world", "plugin"]), ("schema", vec!["schema"])] {
    let normal = run_bin(&args);
    assert!(normal.status.success(), "{cmd} failed: {}", String::from_utf8_lossy(&normal.stderr));
    let mut v_args = vec!["--verbose"];
    v_args.extend_from_slice(&args);
    let verbose = run_bin(&v_args);
    assert!(verbose.status.success());
    assert_eq!(normal.stdout, verbose.stdout, "{cmd}: stdout changed with --verbose");
    let v_err = String::from_utf8_lossy(&verbose.stderr);
    assert!(v_err.contains(&format!("[cordis {cmd}]")), "{cmd}: missing verbose diagnostic on stderr: {v_err:?}");

    let mut qv_args = vec!["--quiet", "--verbose"];
    qv_args.extend_from_slice(&args);
    let qv = run_bin(&qv_args);
    assert!(!String::from_utf8_lossy(&qv.stderr).contains(&format!("[cordis {cmd}]")), "{cmd}: --quiet must suppress --verbose");
  }

  // 2. keygen + verify-wasm: verbose diagnostics appear on stderr without leaking secret key material.
  let sk = dir.join("test.sk");
  let pk = dir.join("test.pk");
  let ts = dir.join("test.trust.postcard");
  let kg_out = run_bin(&["--verbose", "keygen", "--role", "wasm-plugin", "--out-secret", sk.to_str().unwrap(), "--out-public", pk.to_str().unwrap(), "--out-trust-store", ts.to_str().unwrap()]);
  assert!(kg_out.status.success(), "keygen failed: {}", String::from_utf8_lossy(&kg_out.stderr));
  let kg_err = String::from_utf8_lossy(&kg_out.stderr);
  assert!(kg_err.contains("[cordis keygen]"), "missing keygen verbose stderr: {kg_err:?}");

  let missing_wasm = dir.join("nope.wasm");
  let vw_out = run_bin(&["--verbose", "verify-wasm", missing_wasm.to_str().unwrap(), "--trust-key", ts.to_str().unwrap()]);
  assert!(!vw_out.status.success());
  let vw_err = String::from_utf8_lossy(&vw_out.stderr);
  assert!(vw_err.contains("[cordis verify-wasm]"), "missing verify-wasm verbose stderr: {vw_err:?}");

  // 3. build (without --run) with empty config emits verbose diagnostics on stderr and preserves stdout.
  #[cfg(feature = "builder")]
  {
    let cfg = dir.write_file("cordis.yml", "[]\n");
    let b_norm = run_bin(&["--color", "never", "build", "--no-env", cfg.to_str().unwrap()]);
    let b_verb = run_bin(&["--color", "never", "--verbose", "build", "--no-env", cfg.to_str().unwrap()]);
    assert!(b_norm.status.success() && b_verb.status.success());
    assert_eq!(b_norm.stdout, b_verb.stdout, "build stdout changed with --verbose");
    assert!(String::from_utf8_lossy(&b_verb.stderr).contains("[cordis build]"));
  }
}

#[test]
fn external_subcommand_validation_parsing_and_global_passthrough() {
  let max_valid = "a".repeat(64);
  let too_long = "a".repeat(65);
  for good in ["deploy", "my-tool_1", "a", "_tool", "2fa", max_valid.as_str()] {
    assert!(cordis_cli::is_valid_external_subcommand_name(good), "expected valid: {good:?}");
  }
  for bad in ["", too_long.as_str(), "-", "-flag", "a/b", "a\\b", "../evil", "foo..bar", "foo\0bar", "foo bar", "café", "bad.name"] {
    assert!(!cordis_cli::is_valid_external_subcommand_name(bad), "expected invalid: {bad:?}");
  }

  let (g, rem) = extract_global_options(&sv(&["-C", "/tmp/work", "deploy", "--env", "prod", "-q", "--quiet", "--verbose", "--color", "always", "-C", "/other", "--cwd=/x"])).unwrap();
  assert_eq!(g.cwd.as_deref(), Some(Path::new("/tmp/work")));
  assert!(!g.quiet && !g.verbose && g.color == ColorChoice::Auto);
  assert_eq!(rem, sv(&["deploy", "--env", "prod", "-q", "--quiet", "--verbose", "--color", "always", "-C", "/other", "--cwd=/x"]));

  assert_eq!(parse(&["--list"]).unwrap(), CliAction::ListCommands);
  assert_eq!(parse(&["chek"]).unwrap(), CliAction::External { name: "chek".into(), args: vec![] });
  assert_eq!(
    parse(&["deploy", "--env", "prod", "-q", "--verbose", "--color=never", "-C", "/other"]).unwrap(),
    CliAction::External { name: "deploy".into(), args: sv(&["--env", "prod", "-q", "--verbose", "--color=never", "-C", "/other"]) }
  );
  for bad in [&["../evil"][..], &["a/b"], &["-"]] {
    assert!(matches!(parse(bad), Err(CliError::Syntax(_))), "expected syntax err for {bad:?}");
  }
  let unknown = cordis_cli::unknown_cmd_err("", "chek").to_string();
  assert!(unknown.contains("check") && unknown.contains("Did you mean 'check'?"), "unexpected unknown_cmd_err: {unknown}");

  assert!(show_command_list().contains("--list"));
  assert!(!show_command_help("run").unwrap().contains("List installed commands"));
}

#[cfg(all(feature = "builder", unix))]
#[test]
fn external_subcommand_path_discovery_execution_and_list_e2e() {
  use std::os::unix::fs::PermissionsExt;

  let dir = TestProject::new("cli-external-subcommands");
  let bin_a = dir.join("bin_a");
  let bin_b = dir.join("bin_b");
  let work_dir = dir.join("work_sub");
  md(&bin_a);
  md(&bin_b);
  md(&work_dir);

  let write_exec = |path: &Path, body: &str| {
    wr(path, body);
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
  };

  write_exec(
    &bin_a.join("cordis-deploy"),
    "#!/bin/sh\nprintf 'CWD=%s\\n' \"$(pwd)\"\nprintf 'CORDIS=%s\\n' \"$CORDIS\"\nfor a in \"$@\"; do printf 'ARG=%s\\n' \"$a\"; done\nexit \"${TEST_EXIT_CODE:-0}\"\n",
  );
  write_exec(&bin_a.join("cordis-zeta"), "#!/bin/sh\necho from-a\n");
  write_exec(&bin_b.join("cordis-zeta"), "#!/bin/sh\necho from-b\n");
  write_exec(&bin_b.join("cordis-alpha"), "#!/bin/sh\necho alpha\n");
  wr(bin_a.join("cordis-notexec"), "#!/bin/sh\necho nope\n");
  std::fs::set_permissions(bin_a.join("cordis-notexec"), std::fs::Permissions::from_mode(0o644)).unwrap();
  md(bin_a.join("cordis-adir"));
  write_exec(&bin_a.join("cordis-bad.name"), "#!/bin/sh\necho bad\n");
  for builtin in ["cordis-info", "cordis-start", "cordis-h"] {
    write_exec(&bin_a.join(builtin), "#!/bin/sh\necho SHADOWED_BUILTIN\nexit 99\n");
  }

  let mut path_entries = vec![PathBuf::new(), bin_a.clone(), bin_b.clone()];
  if let Some(sys_path) = std::env::var_os("PATH") {
    path_entries.extend(std::env::split_paths(&sys_path));
  }
  let test_path = std::env::join_paths(&path_entries).unwrap();
  let cordis_bin = env!("CARGO_BIN_EXE_cordis");

  // 1. Verbatim arg passthrough including global flags after external subcommand name.
  let out = Command::new(cordis_bin).env("PATH", &test_path).args(["deploy", "--env", "prod", "-q", "--quiet", "--verbose", "--color", "always", "-C", "/ignored"]).output().unwrap();
  assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
  let stdout = String::from_utf8_lossy(&out.stdout);
  has_all(&stdout, &["ARG=deploy\n", "ARG=--env\n", "ARG=prod\n", "ARG=-q\n", "ARG=--quiet\n", "ARG=--verbose\n", "ARG=--color\n", "ARG=always\n", "ARG=-C\n", "ARG=/ignored\n"]);

  // 2. -C <dir> before <name> changes working directory and sets CORDIS env var to current exe.
  let out_cwd = Command::new(cordis_bin).env("PATH", &test_path).args(["-C", work_dir.to_str().unwrap(), "deploy", "--flag"]).output().unwrap();
  assert!(out_cwd.status.success(), "stderr: {}", String::from_utf8_lossy(&out_cwd.stderr));
  let stdout_cwd = String::from_utf8_lossy(&out_cwd.stdout);
  let canon_work = std::fs::canonicalize(&work_dir).unwrap();
  let canon_bin = std::fs::canonicalize(cordis_bin).unwrap();
  assert!(stdout_cwd.contains(&format!("CWD={}\n", canon_work.display())), "unexpected cwd output:\n{stdout_cwd}");
  assert!(stdout_cwd.contains(&format!("CORDIS={}\n", canon_bin.display())), "unexpected CORDIS env output:\n{stdout_cwd}");

  // 3. Exact non-zero exit code propagation.
  let out_code = Command::new(cordis_bin).env("PATH", &test_path).env("TEST_EXIT_CODE", "42").args(["deploy"]).output().unwrap();
  assert_eq!(out_code.status.code(), Some(42));

  // 4. Built-in command precedence: cordis-info on PATH must never shadow built-in `info`.
  let out_builtin = Command::new(cordis_bin).env("PATH", &test_path).args(["info", "--help"]).output().unwrap();
  assert!(out_builtin.status.success());
  let builtin_stdout = String::from_utf8_lossy(&out_builtin.stdout);
  assert!(builtin_stdout.contains("cordis info") && !builtin_stdout.contains("SHADOWED_BUILTIN"));

  // 5. `cordis --list` outputs all 19 built-ins + sorted, deduplicated valid external commands, excluding built-ins/aliases/non-exec/dirs/invalid.
  let out_list = Command::new(cordis_bin).env("PATH", &test_path).args(["--list"]).output().unwrap();
  assert!(out_list.status.success(), "stderr: {}", String::from_utf8_lossy(&out_list.stderr));
  let list_stdout = String::from_utf8_lossy(&out_list.stdout);
  for spec in &CMD_SPECS[1..] {
    assert!(list_stdout.contains(&format!("  {}", spec.name)), "missing built-in `{}` in --list:\n{list_stdout}", spec.name);
  }
  let ext_lines: Vec<&str> = list_stdout.lines().skip(1 + CMD_SPECS[1..].len()).collect();
  assert_eq!(ext_lines, vec!["  alpha", "  deploy", "  zeta"], "unexpected external lines in --list:\n{list_stdout}");
  has_none(&list_stdout, &["notexec", "adir", "bad.name", "  start", "  h\n"]);

  // 6. Absent command falls back to unknown_cmd_err with suggestion and exit code 2.
  let out_typo = Command::new(cordis_bin).env("PATH", &test_path).args(["chek"]).output().unwrap();
  assert_eq!(out_typo.status.code(), Some(2));
  let typo_err = String::from_utf8_lossy(&out_typo.stderr);
  assert!(typo_err.contains("unknown command `chek`") && typo_err.contains("Did you mean 'check'?"), "unexpected typo stderr:\n{typo_err}");

  // 7. Invalid subcommand names are rejected with exit code 2.
  for bad in ["../evil", "a/b"] {
    let out_bad = Command::new(cordis_bin).env("PATH", &test_path).args([bad]).output().unwrap();
    assert_eq!(out_bad.status.code(), Some(2), "expected exit 2 for {bad}");
    assert!(String::from_utf8_lossy(&out_bad.stderr).contains("unknown command"), "expected unknown command error for {bad}");
  }
}

#[cfg(all(feature = "builder", unix))]
#[test]
fn dynamic_shell_completions_callback_and_scripts_e2e() {
  use std::os::unix::fs::PermissionsExt;

  // 1. All 4 generated shell scripts invoke the dynamic completion callback hook.
  for sh in [Shell::Bash, Shell::Zsh, Shell::Fish, Shell::PowerShell] {
    let script = generate_completions(sh);
    match sh {
      Shell::PowerShell => {
        assert!(script.contains("'__complete', '--'") && script.contains("& cordis @dynArgs"), "completions for PowerShell missing dynamic callback hook");
      }
      _ => {
        assert!(script.contains("cordis __complete --"), "completions for {sh:?} missing dynamic callback hook");
      }
    }
  }

  // 2. Set up a workspace with cordis.yml (server + builds), mode overlays, .env.<mode>, and PATH external subcommands.
  let ws = TestProject::new("cli-dynamic-completions");
  let bin_dir = ws.create_dir("bin");
  for name in ["cordis-deploy", "cordis-migrate"] {
    let p = bin_dir.join(name);
    wr(&p, "#!/bin/sh\necho ok\n");
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
  }
  ws.write_file(
    "cordis.yml",
    "- id: api\n  name: \"@cordisjs/server\"\n  config:\n    host: \"127.0.0.1\"\n    port: 8080\n- name: \"@cordisjs/group\"\n  config:\n    builds:\n      - id: auth-plugin\n        source: plugins/auth\n        output: dist/auth.wasm\n      - id: billing-plugin\n        source: plugins/billing\n        output: dist/billing.wasm\n",
  );
  ws.write_file("cordis.qa.yml", "[]\n");
  ws.write_file(".env.canary", "FOO=1\n");
  ws.write_file(".env.local", "SECRET=1\n");

  let path_env = std::env::join_paths([&bin_dir]).unwrap();
  let cordis_bin = env!("CARGO_BIN_EXE_cordis");

  // Direct library API assertions.
  let ext_all = cordis_cli::complete_dynamic_in_env(&sv(&[""]), ws.path(), Some(path_env.as_os_str()));
  assert_eq!(ext_all, sv(&["deploy", "migrate"]));
  let ext_help = cordis_cli::complete_dynamic_in_env(&sv(&["help", "mig"]), ws.path(), Some(path_env.as_os_str()));
  assert_eq!(ext_help, sv(&["migrate"]));

  let plugins_all = cordis_cli::complete_dynamic_in_env(&sv(&["build", "--plugin", ""]), ws.path(), Some(path_env.as_os_str()));
  assert_eq!(plugins_all, sv(&["auth-plugin", "billing-plugin"]));
  let plugins_inline = cordis_cli::complete_dynamic_in_env(&sv(&["dev", "--plugin=bi"]), ws.path(), Some(path_env.as_os_str()));
  assert_eq!(plugins_inline, sv(&["billing-plugin"]));
  let plugins_bash_split = cordis_cli::complete_dynamic_in_env(&sv(&["dev", "--plugin", "=", "bi"]), ws.path(), Some(path_env.as_os_str()));
  assert_eq!(plugins_bash_split, sv(&["billing-plugin"]));
  let modes_inline = cordis_cli::complete_dynamic_in_env(&sv(&["build", "--mode=d"]), ws.path(), Some(path_env.as_os_str()));
  assert_eq!(modes_inline, sv(&["development"]));
  let modes_bash_split = cordis_cli::complete_dynamic_in_env(&sv(&["build", "--mode", "=", "d"]), ws.path(), Some(path_env.as_os_str()));
  assert_eq!(modes_bash_split, sv(&["development"]));
  let modes_bash_eq_empty = cordis_cli::complete_dynamic_in_env(&sv(&["build", "--mode", "="]), ws.path(), Some(path_env.as_os_str()));
  assert!(modes_bash_eq_empty.iter().any(|m| m == "development") && modes_bash_eq_empty.iter().any(|m| m == "qa"), "modes_bash_eq_empty: {modes_bash_eq_empty:?}");

  let cfg_keys = cordis_cli::complete_dynamic_in_env(&sv(&["config", "--key", "server."]), ws.path(), Some(path_env.as_os_str()));
  assert!(cfg_keys.contains(&"server.host".to_owned()) && cfg_keys.contains(&"server.port".to_owned()), "keys: {cfg_keys:?}");
  let api_keys = cordis_cli::complete_dynamic_in_env(&sv(&["run", "--config", "api."]), ws.path(), Some(path_env.as_os_str()));
  assert!(api_keys.contains(&"api.port".to_owned()), "api keys: {api_keys:?}");
  assert!(cordis_cli::complete_dynamic_in_env(&sv(&["sign-wasm", "--key", ""]), ws.path(), Some(path_env.as_os_str())).is_empty(), "sign-wasm --key is a file path, not a config key");

  let modes = cordis_cli::complete_dynamic_in_env(&sv(&["run", "--mode", ""]), ws.path(), Some(path_env.as_os_str()));
  for expected in ["development", "production", "staging", "test", "qa", "canary"] {
    assert!(modes.iter().any(|m| m == expected), "missing mode `{expected}` in {modes:?}");
  }
  assert!(!modes.iter().any(|m| m == "local"), "must not suggest `.env.local` as a mode: {modes:?}");

  // 3. Real CLI subprocess invocations via `cordis __complete -- ...`.
  let run_complete = |args: &[&str]| -> Vec<String> {
    let mut full = vec![cordis_cli::COMPLETE_FLAG, "--"];
    full.extend_from_slice(args);
    let out = Command::new(cordis_bin).current_dir(ws.path()).env("PATH", &path_env).args(&full).output().unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).lines().map(str::to_owned).collect()
  };
  assert_eq!(run_complete(&["dep"]), sv(&["deploy"]));
  assert_eq!(run_complete(&["build", "-p", "au"]), sv(&["auth-plugin"]));
  assert_eq!(run_complete(&["config", "--diff", "c"]), sv(&["canary"]));
  assert_eq!(run_complete(&["run", "--config=server.po"]), sv(&["server.port"]));
  assert_eq!(run_complete(&["run", "--config", "=", "server.po"]), sv(&["server.port"]));
  // Respects `-C <dir>` and Bash-split `-C = <dir>` from a different current directory.
  let other = TestProject::new("cli-dynamic-completions-other");
  let out_cwd =
    Command::new(cordis_bin).current_dir(other.path()).env("PATH", &path_env).args([cordis_cli::COMPLETE_FLAG, "--", "-C", ws.path().to_str().unwrap(), "build", "--plugin", ""]).output().unwrap();
  assert!(out_cwd.status.success());
  let cwd_lines: Vec<String> = String::from_utf8_lossy(&out_cwd.stdout).lines().map(str::to_owned).collect();
  assert_eq!(cwd_lines, sv(&["auth-plugin", "billing-plugin"]));
  let split_cwd = cordis_cli::complete_dynamic_in_env(&sv(&["-C", "=", ws.path().to_str().unwrap(), "build", "--plugin", "=", "au"]), other.path(), Some(path_env.as_os_str()));
  assert_eq!(split_cwd, sv(&["auth-plugin"]));

  // 4. Shell script adapter checks (Zsh, PowerShell, Fish).
  let zsh_script = generate_completions(Shell::Zsh);
  assert!(zsh_script.contains("{-m,--mode}=["), "Zsh value option --mode must include '=' marker");
  assert!(zsh_script.contains("{-p,--plugin}=["), "Zsh value option --plugin must include '=' marker");
  assert!(zsh_script.contains("'--config=["), "Zsh value option --config must include '=' marker");
  assert!(zsh_script.contains("'--key=["), "Zsh value option --key must include '=' marker");
  assert!(zsh_script.contains("'--diff=["), "Zsh value option --diff must include '=' marker");
  assert!(!zsh_script.contains("&& _cordis_dynamic"), "Zsh help must not short-circuit _cordis_dynamic with &&");
  assert!(zsh_script.contains("; _cordis_dynamic ;;"), "Zsh help must invoke _cordis_dynamic unconditionally with ';'");

  let ps_script = generate_completions(Shell::PowerShell);
  assert!(ps_script.contains("$pfx = $wordToComplete.Substring(0, $wordToComplete.IndexOf('=') + 1)"), "PowerShell must prepend --flag= prefix when $wordToComplete contains '='");

  let fish_script = generate_completions(Shell::Fish);
  assert!(fish_script.contains("cordis __complete -- $tokens (commandline -ct)"), "Fish script must delegate to __complete");
  // Because __complete returns bare values, Fish receives no duplicated --flag= prefix.
  let fish_eq = run_complete(&["build", "--mode=d"]);
  assert_eq!(fish_eq, sv(&["development"]));
  assert!(fish_eq.iter().all(|c| !c.starts_with("--mode=")), "Fish dynamic completion must not emit --flag= prefix: {fish_eq:?}");
}

#[cfg(all(feature = "builder", unix))]
#[test]
fn bash_dynamic_completions_prevent_command_injection_and_filter_unsafe_candidates() {
  let bash_script = generate_completions(Shell::Bash);
  assert!(bash_script.contains("_cordis_append_dynamic()"), "missing safe Bash helper");
  assert!(bash_script.contains("while IFS= read -r line; do"), "missing line-by-line Bash reader");
  assert!(!bash_script.contains("$dyn"), "Bash script must not interpolate $dyn into compgen -W");
  assert!(!bash_script.contains("$(_cordis_dynamic)"), "Bash script must not interpolate $(_cordis_dynamic) into compgen -W");

  let ws = TestProject::new("cli-bash-completion-injection");
  let canary = ws.path().join("canary_executed");
  let canary_str = canary.to_str().unwrap();
  ws.write_file(
    "cordis.yml",
    format!(
      "\"$(touch {canary_str})\": true\n\"`touch {canary_str}`\": true\n\"bad;key\": true\n\"bad|key\": true\n\"bad&key\": true\n\"bad<key\": true\n\"bad>key\": true\n\"bad(key)\": true\n\"bad{{key}}\": true\n\"bad[key]\": true\n\"bad*key\": true\n\"bad?key\": true\n\"bad~key\": true\n\"bad!key\": true\n\"bad\\\\key\": true\n\"bad'key\": true\n\"bad\\\"key\": true\n\"bad#key\": true\n\"bad key\": true\n\"bad\\tkey\": true\nfoo:\n  bar: 1\nplugins:\n  - id: \"$(touch {canary_str})\"\n    source: plugins/bad\n    output: dist/bad.wasm\n  - id: valid-plugin\n    source: plugins/good\n    output: dist/good.wasm\n"
    ),
  );

  let cordis_bin = env!("CARGO_BIN_EXE_cordis");
  let bin_dir = Path::new(cordis_bin).parent().unwrap();

  // 1. `cordis __complete` drops unsafe config keys and plugin IDs while keeping valid ones.
  let run_complete = |args: &[&str]| -> Vec<String> {
    let mut full = vec![cordis_cli::COMPLETE_FLAG, "--"];
    full.extend_from_slice(args);
    let out = Command::new(cordis_bin).current_dir(ws.path()).args(&full).output().unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).lines().map(str::to_owned).collect()
  };

  let keys = run_complete(&["config", "--key", ""]);
  assert!(keys.contains(&"foo".to_owned()) && keys.contains(&"foo.bar".to_owned()), "missing valid keys in {keys:?}");
  assert!(keys.iter().all(|k| !k.contains("touch") && !k.starts_with("bad")), "unsafe key leaked: {keys:?}");

  let eq_keys = run_complete(&["config", "--key=foo"]);
  assert!(eq_keys.contains(&"foo.bar".to_owned()), "missing bare foo.bar in {eq_keys:?}");
  assert!(eq_keys.iter().all(|k| !k.starts_with("--key=")), "expected bare values from __complete: {eq_keys:?}");

  let plugins = run_complete(&["build", "--plugin", ""]);
  assert_eq!(plugins, sv(&["valid-plugin"]));

  // 2. Sourcing and running `cordis completions bash` in the malicious workspace executes no commands
  //    and still returns valid completions for `--key foo`, `--key=foo`, `--plugin`, and `--mode`.
  let comp_script_path = ws.path().join("cordis.bash");
  let gen_out = Command::new(cordis_bin).args(["completions", "bash"]).output().unwrap();
  assert!(gen_out.status.success());
  std::fs::write(&comp_script_path, &gen_out.stdout).unwrap();

  let bash_check = r#"
set -e
export PATH="$1:$PATH"
cd "$2"
source "$3"
canary="$4"

COMP_WORDS=(cordis config --key ""); COMP_CWORD=3; COMPREPLY=()
_cordis_completions
printf 'KEY_ALL:%s\n' "${COMPREPLY[*]}"

COMP_WORDS=(cordis config --key foo); COMP_CWORD=3; COMPREPLY=()
_cordis_completions
printf 'KEY_FOO:%s\n' "${COMPREPLY[*]}"

COMP_WORDS=(cordis config --key=foo); COMP_CWORD=2; COMPREPLY=()
_cordis_completions
printf 'KEY_EQ:%s\n' "${COMPREPLY[*]}"

COMP_WORDS=(cordis config --key = foo); COMP_CWORD=4; COMPREPLY=()
_cordis_completions
printf 'KEY_SPLIT_EQ:%s\n' "${COMPREPLY[*]}"

COMP_WORDS=(cordis build --plugin = val); COMP_CWORD=4; COMPREPLY=()
_cordis_completions
printf 'PLUGIN_SPLIT_EQ:%s\n' "${COMPREPLY[*]}"

COMP_WORDS=(cordis run --mode = prod); COMP_CWORD=4; COMPREPLY=()
_cordis_completions
printf 'MODE_SPLIT_EQ:%s\n' "${COMPREPLY[*]}"

COMP_WORDS=(cordis run --mode =); COMP_CWORD=3; COMPREPLY=()
_cordis_completions
printf 'MODE_SPLIT_CUR_EQ:%s\n' "${COMPREPLY[*]}"

COMP_WORDS=(cordis build --plugin ""); COMP_CWORD=3; COMPREPLY=()
_cordis_completions
printf 'PLUGIN:%s\n' "${COMPREPLY[*]}"

COMP_WORDS=(cordis run --mode prod); COMP_CWORD=3; COMPREPLY=()
_cordis_completions
printf 'MODE:%s\n' "${COMPREPLY[*]}"

# Defense-in-depth: even if _cordis_dynamic emits raw command-substitution payloads,
# _cordis_append_dynamic must never evaluate them across any of the 4 dynamic sites.
_cordis_dynamic() {
  printf '%s\n' "\$(touch ${canary})" '`touch '"${canary}"'`' '--key=$(touch '"${canary}"')' 'safe-item'
}
COMP_WORDS=(cordis ""); COMP_CWORD=1; COMPREPLY=(); _cordis_completions
COMP_WORDS=(cordis config --key=); COMP_CWORD=2; COMPREPLY=(); _cordis_completions
COMP_WORDS=(cordis config --key ""); COMP_CWORD=3; COMPREPLY=(); _cordis_completions
COMP_WORDS=(cordis help ""); COMP_CWORD=2; COMPREPLY=(); _cordis_completions
"#;
  let bash_out = Command::new("bash")
    .args(["--noprofile", "--norc", "-c", bash_check, "_", bin_dir.to_str().unwrap(), ws.path().to_str().unwrap(), comp_script_path.to_str().unwrap(), canary_str])
    .output()
    .unwrap();
  let stdout = String::from_utf8_lossy(&bash_out.stdout);
  let stderr = String::from_utf8_lossy(&bash_out.stderr);
  assert!(bash_out.status.success(), "bash failed:\nstdout:\n{stdout}\nstderr:\n{stderr}");
  assert!(!canary.exists(), "command injection occurred: canary file was created!");
  assert!(stdout.contains("KEY_FOO:") && stdout.contains("foo.bar"), "stdout:\n{stdout}");
  assert!(stdout.contains("KEY_EQ:") && stdout.contains("--key=foo.bar"), "stdout:\n{stdout}");
  assert!(stdout.contains("KEY_SPLIT_EQ:") && stdout.contains("foo.bar") && !stdout.contains("KEY_SPLIT_EQ:--key="), "stdout:\n{stdout}");
  assert!(stdout.contains("PLUGIN_SPLIT_EQ:valid-plugin"), "stdout:\n{stdout}");
  assert!(stdout.contains("MODE_SPLIT_EQ:production"), "stdout:\n{stdout}");
  assert!(stdout.contains("MODE_SPLIT_CUR_EQ:") && stdout.contains("=production"), "stdout:\n{stdout}");
  assert!(stdout.contains("PLUGIN:valid-plugin"), "stdout:\n{stdout}");
  assert!(stdout.contains("MODE:production"), "stdout:\n{stdout}");
}

#[test]
fn security_boundary_helpers_external_subcommands_wasi_dirs_and_ipc_socket() {
  use cordis_cli::{bind_unix_listener, find_external_subcommand_in_path, is_dangerous_env_key, is_valid_external_subcommand_name, list_external_subcommands_in_path, parse_wasi_dir_spec};
  // 1. External subcommand name validation & PATH discovery boundaries
  for ok in ["deploy", "my-tool", "tool_2"] {
    assert!(is_valid_external_subcommand_name(ok), "{ok}");
  }
  for bad in ["", "../evil", "a/b", "a\\b", ".hidden", "has space", "bad\0nul"] {
    assert!(!is_valid_external_subcommand_name(bad), "should reject {bad:?}");
  }
  let dir = TestProject::new("sec-boundaries");
  let bin_dir = dir.create_dir("bin");
  let non_exec = dir.write_file("bin/cordis-nonexec", "#!/bin/sh\necho no\n");
  let valid_exec = dir.write_file("bin/cordis-custom-tool", "#!/bin/sh\necho ok\n");
  let builtin_shadow = dir.write_file("bin/cordis-run", "#!/bin/sh\necho shadow\n");
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&non_exec, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::set_permissions(&valid_exec, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&builtin_shadow, std::fs::Permissions::from_mode(0o755)).unwrap();
  }
  let path_env = bin_dir.as_os_str();
  assert_eq!(find_external_subcommand_in_path("custom-tool", Some(path_env)), Some(valid_exec.clone()));
  assert_eq!(find_external_subcommand_in_path("../escape", Some(path_env)), None);
  assert_eq!(find_external_subcommand_in_path("run", Some(path_env)), None, "built-in subcommands must not be shadowed");
  #[cfg(unix)]
  assert_eq!(find_external_subcommand_in_path("nonexec", Some(path_env)), None, "non-executable file must be ignored");
  let listed = list_external_subcommands_in_path(Some(path_env));
  assert!(listed.contains(&"custom-tool".to_owned()) && !listed.contains(&"run".to_owned()));
  #[cfg(unix)]
  assert!(!listed.contains(&"nonexec".to_owned()));

  // 2. Template relative path validation boundaries
  assert!(validate_template_rel_path("src/main.rs").is_ok());
  for bad in ["", "../escape.rs", "/etc/passwd", ".git/config", "a\\b.rs", "bad\0name.rs"] {
    assert!(validate_template_rel_path(bad).unwrap_err().contains("unsafe template path"), "bad={bad:?}");
  }

  // 3. Dangerous env key filter boundaries
  for dangerous in ["LD_PRELOAD", "PATH", "DYLD_INSERT_LIBRARIES", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "A=B", "BAD\0KEY", "  "] {
    assert!(is_dangerous_env_key(dangerous), "expected dangerous: {dangerous:?}");
  }
  for safe in ["APP_PORT", "DATABASE_URL", "CORDIS_MODE"] {
    assert!(!is_dangerous_env_key(safe), "expected safe: {safe:?}");
  }

  // 4. WASI preopen dir spec parsing boundaries
  assert_eq!(parse_wasi_dir_spec("./data::/data:ro").unwrap(), cordis_package_wasm::WasmWasiPreopenDir::read_only("./data", "/data"));
  assert_eq!(parse_wasi_dir_spec("./work::/work:rw").unwrap(), cordis_package_wasm::WasmWasiPreopenDir::read_write("./work", "/work"));
  for bad in ["", "::/guest", "./host::", "./host::/guest:badmode", "./host::/a::/b", "./host\0::/guest"] {
    assert!(!parse_wasi_dir_spec(bad).unwrap_err().is_empty(), "expected err for {bad:?}");
  }

  // 5. Unix IPC socket bind safety: refuses existing regular file and active in-use socket, enforces 0o600
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    let regular = dir.write_file("precious.txt", "do-not-delete");
    let err = bind_unix_listener(&regular).unwrap_err().to_string();
    assert!(err.contains("not a socket") || err.contains("not a unix socket"), "unexpected err: {err}");
    assert_eq!(rd(&regular), "do-not-delete", "bind_unix_listener must never unlink a non-socket file");

    let sock_path = dir.path().join("sup.sock");
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
      let listener = bind_unix_listener(&sock_path).unwrap();
      let mode = std::fs::symlink_metadata(&sock_path).unwrap().permissions().mode() & 0o777;
      assert_eq!(mode, 0o600, "IPC socket must be bound with 0o600 permissions");
      let in_use_err = bind_unix_listener(&sock_path).unwrap_err().to_string();
      assert!(in_use_err.contains("already in use") || in_use_err.contains("Address already in use") || in_use_err.contains("active"), "unexpected err: {in_use_err}");
      drop(listener);
      let _ = std::fs::remove_file(&sock_path);
    });
  }
}

#[test]
fn nested_subcommand_scoped_options_help_and_completions() {
  // Options belonging to one subcommand are rejected on sibling subcommands.
  assert_err_contains(parse(&["key", "inspect", "k.sk", "--out", "k.pk"]), "not valid for `cordis key inspect`");
  assert_err_contains(parse(&["key", "inspect", "k.sk", "--new-password-stdin"]), "only valid with `cordis key passwd`");
  assert_err_contains(parse(&["key", "public-key", "k.sk", "--new-password-stdin"]), "only valid with `cordis key passwd`");
  assert_err_contains(parse(&["trust", "inspect", "bundle.ctb", "--key-id", "k1"]), "not valid for `cordis trust inspect`");
  assert_err_contains(parse(&["trust", "inspect", "bundle.ctb", "--terminating"]), "only valid with `cordis trust delegate-add`");
  assert_err_contains(parse(&["trust", "init", "bundle.ctb", "--new-root-key", "new.sk"]), "only valid with `cordis trust rotate`");
  assert_err_contains(parse(&["manifest", "validate", "cordis-plugin.toml", "--out", "out.bin"]), "only valid with `cordis manifest compile`");

  // Subcommand-scoped help lists only relevant options for each nested subcommand.
  let rotate_help = show_command_help("trust rotate").expect("trust rotate help");
  assert!(
    rotate_help.contains("--new-root-key") && rotate_help.contains("--root-key") && !rotate_help.contains("--key-id") && !rotate_help.contains("--update"),
    "unexpected trust rotate help:\n{rotate_help}"
  );
  let inspect_help = show_command_help("key inspect").expect("key inspect help");
  assert!(inspect_help.contains("--password-stdin") && !inspect_help.contains("--new-password-stdin") && !inspect_help.contains("--out"), "unexpected key inspect help:\n{inspect_help}");
  let validate_help = show_command_help("manifest validate").expect("manifest validate help");
  assert!(validate_help.contains("--json") && !validate_help.contains("--out"), "unexpected manifest validate help:\n{validate_help}");

  // `--help` after a nested subcommand renders the subcommand-specific help.
  let CliAction::Output(out) = parse(&["trust", "rotate", "--help"]).unwrap() else { panic!("expected Output") };
  assert_eq!(out, rotate_help);

  // All 4 shell completions include nested subcommand option definitions.
  for (sh, needles) in [
    (Shell::Bash, &["rotate) ", "passwd) ", "compile) ", "--new-password-stdin", "--new-root-key"][..]),
    (Shell::Zsh, &["rotate)", "passwd)", "compile)", "--new-password-stdin", "--new-root-key"][..]),
    (Shell::Fish, &["__fish_seen_subcommand_from trust", "__fish_seen_subcommand_from rotate", "-l new-password-stdin", "-l new-root-key"][..]),
    (Shell::PowerShell, &["'trust rotate'", "'key passwd'", "'manifest compile'", "--new-password-stdin", "--new-root-key"][..]),
  ] {
    let comp = generate_completions(sh);
    for needle in needles {
      assert!(comp.contains(needle), "completions for {sh:?} missing `{needle}`");
    }
  }
}

#[test]
fn stdin_collision_guards_reject_ambiguous_stdin_flags() {
  assert_err_contains(parse(&["key", "passwd", "k.sk", "--password-stdin", "--new-password-stdin"]), "cannot use `--password-stdin` and `--new-password-stdin` together");
  assert_err_contains(parse(&["key", "inspect", "-", "--password-stdin"]), "stdin");
}

fn walk_wit_tree(root: &std::path::Path) -> std::collections::BTreeMap<String, String> {
  fn visit(base: &std::path::Path, dir: &std::path::Path, out: &mut std::collections::BTreeMap<String, String>) {
    for entry in std::fs::read_dir(dir).unwrap() {
      let path = entry.unwrap().path();
      if path.is_dir() {
        visit(base, &path, out);
      } else if path.extension().is_some_and(|e| e == "wit") {
        let rel = path.strip_prefix(base).unwrap().to_string_lossy().replace('\\', "/");
        out.insert(rel, rd(&path));
      }
    }
  }
  let mut out = std::collections::BTreeMap::new();
  visit(root, root, &mut out);
  out
}

#[test]
fn embedded_wit_trees_match_canonical_disk_files_and_export_and_scaffold() {
  let wit_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../cordis-package-wasm/wit");

  let disk_cloud = walk_wit_tree(&wit_root.join("wasi-cloud"));
  assert_eq!(disk_cloud.len(), 20, "expected 20 canonical wasi-cloud .wit files on disk");
  assert_eq!(cordis_cli::CANONICAL_WASI_CLOUD_WIT_FILES[0].0, "world.wit");
  assert!(disk_cloud.contains_key("deps/cordis-plugin/plugin.wit"), "expected deps/cordis-plugin/plugin.wit in canonical wasi-cloud WIT tree");
  assert!(disk_cloud.contains_key("deps/cordis-sql/sql.wit"), "expected deps/cordis-sql/sql.wit in canonical wasi-cloud WIT tree");
  has_all(&disk_cloud["world.wit"], &["world wasi-cloud-plugin", "include wasi-cloud-sdk;", "import cordis:plugin/host@1.0.0;", "export cordis:plugin/guest@1.0.0;"]);
  let embedded_cloud: std::collections::BTreeMap<String, String> = cordis_cli::CANONICAL_WASI_CLOUD_WIT_FILES.iter().map(|&(rel, body)| (rel.to_owned(), body.to_owned())).collect();
  assert_eq!(embedded_cloud, disk_cloud, "CANONICAL_WASI_CLOUD_WIT_FILES drifted from disk");

  let disk_http = walk_wit_tree(&wit_root.join("wasi-http"));
  assert_eq!(disk_http.len(), 3, "expected 3 canonical wasi-http .wit files on disk");
  assert_eq!(cordis_cli::CANONICAL_WASI_HTTP_WIT_FILES[0].0, "proxy.wit");
  let embedded_http: std::collections::BTreeMap<String, String> = cordis_cli::CANONICAL_WASI_HTTP_WIT_FILES.iter().map(|&(rel, body)| (rel.to_owned(), body.to_owned())).collect();
  assert_eq!(embedded_http, disk_http, "CANONICAL_WASI_HTTP_WIT_FILES drifted from disk");

  let dir = TestProject::new("wit-disk-parity");
  let exported_dir = dir.path().join("exported-cloud");
  let msg = run_wit_for_world("0.1.0", "wasi-cloud", Some(&ps(&exported_dir))).unwrap();
  assert!(msg.contains("20 files"), "unexpected export status: {msg}");
  assert_eq!(walk_wit_tree(&exported_dir), disk_cloud);

  assert_eq!(scaf_yes(dir.path(), "cloud-parity", "wasi-cloud"), 0);
  assert_eq!(walk_wit_tree(&dir.path().join("cloud-parity/wit")), disk_cloud);
}

#[test]
fn polyglot_init_lang_scaffolding_and_example_manifests_validate_and_resolve() {
  use cordis_cli::{CheckOptions, PluginLang, format_unknown_lang_error, run_check};
  let check_opts = |path: &std::path::Path| CheckOptions { path: ps(path), extra_plugins: vec![], env: no_env_opts(), config_overrides: vec![], json: false, graph: None };

  // Invalid --lang rejection at CLI parse and programmatic scaffold levels.
  let bad_parse = parse(&["init", "demo", "--template", "wasm-plugin", "--lang", "pythn"]).unwrap_err().to_string();
  has_all(&bad_parse, &["rust", "c", "cpp", "go", "js", "python", "ts", "Did you mean 'python'?"]);
  has_all(&format_unknown_lang_error("pythn"), &["rust", "python", "Did you mean \"python\"?"]);

  let dir = TestProject::new("polyglot-init-lang");
  assert_eq!(scaf(dir.path(), CreateArgs { project: Some("bad-lang".into()), template: Some("wasm-plugin".into()), lang: Some("cobol".into()), yes: true, ..Default::default() }), 1);
  assert_eq!(scaf(dir.path(), CreateArgs { project: Some("bad-tpl-lang".into()), template: Some("rust-app".into()), lang: Some("ts".into()), yes: true, ..Default::default() }), 1);

  for (lang, expected_src) in [("rust", "src/lib.rs"), ("c", "src/plugin.c"), ("cpp", "src/plugin.cpp"), ("go", "main.go"), ("js", "src/plugin.js"), ("python", "app.py"), ("ts", "src/plugin.ts")] {
    assert_eq!(PluginLang::from_name(lang).map(PluginLang::name), Some(lang));
    assert!(matches!(
      parse(&["init", "demo", "--template", "wasm-plugin", "--lang", lang, "-y"]).unwrap(),
      CliAction::Init(a) if a.template.as_deref() == Some("wasm-plugin") && a.lang.as_deref() == Some(lang)
    ));
    let proj_name = format!("demo-{lang}");
    assert_eq!(scaf(dir.path(), CreateArgs { project: Some(proj_name.clone()), template: Some("wasm-plugin".into()), lang: Some(lang.into()), yes: true, ..Default::default() }), 0);
    let proj = dir.path().join(&proj_name);
    for req in ["cordis.yml", "wit/cordis-plugin.wit", ".gitignore", "README.md", expected_src] {
      assert!(proj.join(req).is_file(), "lang `{lang}` missing `{req}`");
    }
    assert_eq!(rd(proj.join("wit/cordis-plugin.wit")), cordis_cli::CANONICAL_CORDIS_PLUGIN_WIT);

    let src_text = rd(proj.join(expected_src));
    match lang {
      "c" => has_all(
        &src_text,
        &[
          "exports_cordis_plugin_guest_apply", "exports_cordis_plugin_guest_on_event", "exports_cordis_plugin_guest_on_call", "exports_cordis_plugin_guest_dispose",
          "cordis_plugin_host_emit(&ev, &payload, &delivered, &err)", "plugin_string_free(&err)",
        ],
      ),
      "cpp" => has_all(
        &src_text,
        &[
          "exports_cordis_plugin_guest_apply", "exports_cordis_plugin_guest_on_event", "exports_cordis_plugin_guest_on_call", "exports_cordis_plugin_guest_dispose",
          "cordis_plugin_host_emit(&ev, &payload, &delivered, &err)", "plugin_string_free(&err)",
        ],
      ),
      "go" => {
        has_all(&src_text, &["guest.Exports.Apply", "guest.Exports.OnEvent", "guest.Exports.OnCall", "guest.Exports.Dispose", "cm.Result[string, cm.List[uint8], string]"]);
        assert!(!src_text.contains("cm.Result[cm.List[uint8], cm.List[uint8], string]"));
      }
      "js" => {
        has_all(&src_text, &["apply()", "onEvent(", "onCall()", "dispose()"]);
        has_all(&rd(proj.join("package.json")), &["npx --no-install jco"]);
      }
      "python" => has_all(&src_text, &["def apply(", "def on_event(", "def on_call(", "def dispose("]),
      "ts" => {
        has_all(&src_text, &["apply(", "onEvent(", "onCall(", "dispose("]);
        assert!(proj.join("src/wit.d.ts").is_file(), "ts scaffold must include src/wit.d.ts");
        has_all(&rd(proj.join("src/wit.d.ts")), &["declare module 'cordis:plugin/host@1.0.0'", "export function emit(", "export function provide("]);
        has_all(&rd(proj.join("package.json")), &["npx --no-install tsc", "npx --no-install jco"]);
      }
      _ => {}
    }

    let cfg_path = proj.join("cordis.yml");
    let check_rep = run_check(&check_opts(&cfg_path), None);
    let non_missing: Vec<_> = check_rep.diagnostics.iter().filter(|d| d.kind != "missing_file").collect();
    assert!(non_missing.is_empty(), "cordis check failed for scaffolded `{lang}`: {non_missing:?}");

    let doc = parse_yaml(&rd(&cfg_path));
    assert!(doc.errors.is_empty(), "YAML errors for `{lang}`: {:?}", doc.errors);
    let builds = extract_plugin_builds(&doc.value).unwrap();
    assert_eq!(builds.len(), 1, "expected 1 plugin build for `{lang}`");
    assert!(builds[0].build.is_empty(), "polyglot `{lang}` scaffold should use declarative preset toolchain");
    assert_eq!(builds[0].toolchain.map(cordis_cli::PluginToolchain::as_str), Some(lang));
    #[cfg(feature = "builder")]
    {
      let resolved = cordis_cli::resolve_plugin_builds(&proj, &builds, &cordis_cli::BuildRunOptions::default()).unwrap();
      assert_eq!(resolved.len(), 1);
      assert!(resolved[0].uses_preset_build);
      assert_eq!(resolved[0].toolchain.as_str(), lang);
    }
  }

  // Validate all 6 polyglot example cordis.yml manifests in examples/wasm-plugin-*.
  let examples_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples").canonicalize().unwrap();
  for lang in ["c", "cpp", "go", "js", "python", "ts"] {
    let ex_dir = examples_root.join(format!("wasm-plugin-{lang}"));
    let cfg_path = ex_dir.join("cordis.yml");
    assert!(cfg_path.is_file(), "missing {}", cfg_path.display());
    let check_rep = run_check(&check_opts(&cfg_path), None);
    let non_missing: Vec<_> = check_rep.diagnostics.iter().filter(|d| d.kind != "missing_file").collect();
    assert!(non_missing.is_empty(), "cordis check failed for example `{lang}`: {non_missing:?}");
    let doc = parse_yaml(&rd(&cfg_path));
    assert!(doc.errors.is_empty(), "YAML errors for example `{lang}`: {:?}", doc.errors);
    let builds = extract_plugin_builds(&doc.value).unwrap();
    assert_eq!(builds.len(), 1);
    assert!(builds[0].build.is_empty(), "example `{lang}` must use built-in toolchain preset instead of manual build command");
    assert_eq!(builds[0].wit_dir.as_deref(), Some("./wit"), "example `{lang}` must declare wit_dir: ./wit");
    if matches!(lang, "js" | "ts") {
      assert!(rd(ex_dir.join("package.json")).contains("npx --no-install"), "example `{lang}` package.json must use npx --no-install");
    }
    #[cfg(feature = "builder")]
    {
      let resolved = cordis_cli::resolve_plugin_builds(&ex_dir, &builds, &cordis_cli::BuildRunOptions::default()).unwrap();
      assert_eq!(resolved.len(), 1);
      assert!(resolved[0].uses_preset_build, "example `{lang}` must use built-in toolchain preset");
      assert!(!resolved[0].uses_default_cargo, "example `{lang}` must not use cargo build");
      assert_eq!(resolved[0].wit_dir_arg, "./wit");
    }
  }
}

#[test]
fn completions_skip_global_flag_values_before_scoped_subcommands() {
  let bash = generate_completions(Shell::Bash);
  let ps = generate_completions(Shell::PowerShell);

  // Bash scoped-subcommand loop must skip value args for -C, --cwd, --color (including `=` token form) and advance by 1 for inline `=` forms.
  assert!(
    bash.contains("local sub=\"\" j=$((i+1)); while [[ $j -lt $COMP_CWORD ]]; do case \"${COMP_WORDS[$j]}\" in -C|--cwd|--color) if [[ $((j+1)) -lt $COMP_CWORD && \"${COMP_WORDS[$((j+1))]}\" == \"=\" ]]; then j=$((j+3)); else j=$((j+2)); fi ;; -C=*|--cwd=*|--color=*|-*) j=$((j+1)) ;; *) sub=\"${COMP_WORDS[$j]}\"; break ;; esac; done;"),
    "Bash scoped-subcommand loop missing global flag value skipping"
  );

  // PowerShell scoped-subcommand $j loop must match top-level $i loop.
  assert!(
    ps.contains("if ($st -eq '-C' -or $st -eq '--cwd' -or $st -eq '--color') { $j += 2; continue }")
      && ps.contains("if ($st -like '-C=*' -or $st -like '--cwd=*' -or $st -like '--color=*' -or $st.StartsWith('-')) { $j += 1; continue }"),
    "PowerShell scoped-subcommand loop missing global flag value skipping"
  );

  // Verify `add` subcommand is exposed in all shell completions.
  for shell in [Shell::Bash, Shell::Zsh, Shell::Fish, Shell::PowerShell] {
    let script = generate_completions(shell);
    assert!(script.contains("add"), "{shell:?} completions missing `add`");
  }

  // On Unix with bash available, actually execute the generated Bash completion function for scoped subcommands!
  #[cfg(unix)]
  if std::process::Command::new("bash").arg("--version").output().is_ok_and(|o| o.status.success()) {
    let run_bash_complete = |words: &[&str], cword: usize| -> Vec<String> {
      let quoted: Vec<String> = words.iter().map(|w| format!("'{w}'")).collect();
      let script = format!("{bash}\nCOMP_WORDS=({})\nCOMP_CWORD={cword}\n_cordis_completions\nprintf '%s\\n' \"${{COMPREPLY[@]}}\"\n", quoted.join(" "));
      let out = std::process::Command::new("bash").arg("-c").arg(script).output().expect("run bash completion");
      assert!(out.status.success(), "bash completion failed: {}", String::from_utf8_lossy(&out.stderr));
      String::from_utf8_lossy(&out.stdout).lines().filter(|l| !l.is_empty()).map(str::to_owned).collect()
    };

    // `cordis trust -C /tmp init --<TAB>` must complete `trust init` flags (e.g. --public-key), not treat `/tmp` as the subcommand.
    let init_flags = run_bash_complete(&["cordis", "trust", "-C", "/tmp", "init", "--"], 5);
    assert!(init_flags.iter().any(|f| f == "--public-key"), "expected --public-key for `trust -C /tmp init --`, got: {init_flags:?}");

    // `cordis trust --color never init --<TAB>` must also complete `trust init` flags.
    let color_flags = run_bash_complete(&["cordis", "trust", "--color", "never", "init", "--"], 5);
    assert!(color_flags.iter().any(|f| f == "--public-key"), "expected --public-key for `trust --color never init --`, got: {color_flags:?}");

    // Inline `--color=never` must advance by only 1 so `init` is not skipped.
    let inline_flags = run_bash_complete(&["cordis", "trust", "--color=never", "init", "--"], 4);
    assert!(inline_flags.iter().any(|f| f == "--public-key"), "expected --public-key for `trust --color=never init --`, got: {inline_flags:?}");

    // `cordis key --cwd /tmp passwd --<TAB>` must complete `key passwd` flags (e.g. --new-password-stdin).
    let key_flags = run_bash_complete(&["cordis", "key", "--cwd", "/tmp", "passwd", "--"], 5);
    assert!(key_flags.iter().any(|f| f == "--new-password-stdin"), "expected --new-password-stdin for `key --cwd /tmp passwd --`, got: {key_flags:?}");
  }
}

#[test]
fn cordis_add_scaffolds_plugins_preserves_comments_and_handles_edge_cases() {
  use cordis_cli::{AddArgs, run_add_with_args_reader};

  // 1. CLI parsing for `cordis add`.
  let parsed = parse_args(&sv(&["add", "greeter", "-t", "wasm-plugin", "-o", "components/greeter", "-f", "custom.yml", "-y", "--force", "--dry-run"]), WorkerConfig::default()).unwrap();
  assert_eq!(
    parsed,
    CliAction::Add(AddArgs {
      name: Some("greeter".into()),
      template: Some("wasm-plugin".into()),
      lang: None,
      output: Some("components/greeter".into()),
      file: Some("custom.yml".into()),
      yes: true,
      force: true,
      dry_run: true,
    })
  );

  // 2. Scaffold a rust-app project, then add wasm-plugin, wasi-http, and wasi-cloud plugins.
  let dir = TestProject::new("cordis-add-e2e");
  assert_eq!(scaf(dir.path(), CreateArgs { project: Some("my-app".into()), template: Some("rust-app".into()), yes: true, ..Default::default() }), 0);
  let app = dir.path().join("my-app");
  let cfg_path = app.join("cordis.yml");
  let initial_cfg = rd(&cfg_path);
  assert!(initial_cfg.contains("# Cordis configuration for my-app") && initial_cfg.contains("[]"));

  let run_add = |cwd: &Path, args: AddArgs| -> i32 { run_add_with_args_reader(&ScaffoldOptions::default(), &args, cwd, &mut std::io::Cursor::new("")) };
  let run_add_cli = |cwd: &Path, args: &[&str]| -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_cordis")).current_dir(cwd).arg("add").args(args).output().expect("spawn cordis add");
    (out.status.code().unwrap_or(1), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
  };

  // Dry-run leaves disk untouched.
  assert_eq!(run_add(&app, AddArgs { name: Some("preview".into()), template: Some("wasm-plugin".into()), yes: true, dry_run: true, ..Default::default() }), 0);
  assert!(!app.join("plugins/preview").exists());
  assert_eq!(rd(&cfg_path), initial_cfg);

  // Add wasm-plugin replaces `[]` while preserving header comments and omitting standalone files.
  assert_eq!(run_add(&app, AddArgs { name: Some("greeter".into()), template: Some("wasm-plugin".into()), yes: true, ..Default::default() }), 0);
  let greeter_dir = app.join("plugins/greeter");
  assert!(greeter_dir.join("Cargo.toml").is_file());
  assert!(greeter_dir.join("src/lib.rs").is_file());
  assert!(greeter_dir.join("wit/cordis-plugin.wit").is_file());
  assert!(!greeter_dir.join("cordis.yml").exists(), "standalone cordis.yml must be omitted");
  assert!(!greeter_dir.join("rust-toolchain.toml").exists(), "standalone rust-toolchain.toml must be omitted");
  assert!(!greeter_dir.join(".gitignore").exists(), "standalone .gitignore must be omitted");

  let cfg1 = rd(&cfg_path);
  assert!(cfg1.contains("# Cordis configuration for my-app"), "header comments must be preserved:\n{cfg1}");
  assert!(!cfg1.contains("\n[]"), "empty [] must be replaced:\n{cfg1}");
  assert!(cfg1.contains("id: greeter") && cfg1.contains("source: plugins/greeter") && cfg1.contains("./plugins/greeter/target/wasm32-wasip2/release/greeter.wasm"));

  // Duplicate plugin ID is rejected with exact stderr reason without touching disk.
  let (dup_code, _, dup_err) = run_add_cli(&app, &["greeter", "--template", "wasm-plugin", "--yes"]);
  assert_eq!(dup_code, 1);
  assert!(dup_err.contains("plugin id \"greeter\" already exists"), "expected duplicate id stderr, got: {dup_err}");
  assert_eq!(rd(&cfg_path), cfg1);

  // Add wasi-http prepends @cordisjs/server when absent.
  assert_eq!(run_add(&app, AddArgs { name: Some("api".into()), template: Some("wasi-http".into()), output: Some("components/api".into()), yes: true, ..Default::default() }), 0);
  assert!(app.join("components/api/Cargo.toml").is_file());
  let cfg2 = rd(&cfg_path);
  assert_eq!(cfg2.matches("@cordisjs/server").count(), 1, "should prepend @cordisjs/server once:\n{cfg2}");
  assert!(cfg2.contains("id: api") && cfg2.contains("source: components/api") && cfg2.contains("world: wasi-http"));

  // Adding a second wasi-http plugin must NOT duplicate @cordisjs/server.
  assert_eq!(run_add(&app, AddArgs { name: Some("api-v2".into()), template: Some("wasi-http".into()), yes: true, ..Default::default() }), 0);
  let cfg3 = rd(&cfg_path);
  assert_eq!(cfg3.matches("@cordisjs/server").count(), 1, "must not duplicate @cordisjs/server:\n{cfg3}");
  assert!(cfg3.contains("id: api-v2") && cfg3.contains("./plugins/api-v2/target/wasm32-wasip2/release/api_v2.wasm"));

  // Add wasi-cloud plugin.
  assert_eq!(run_add(&app, AddArgs { name: Some("worker".into()), template: Some("wasi-cloud".into()), yes: true, ..Default::default() }), 0);
  let cfg4 = rd(&cfg_path);
  assert!(cfg4.contains("id: worker") && cfg4.contains("world: wasi-cloud") && cfg4.contains("allowed_kv_stores:"));

  // `cordis add --force` overwrites non-empty target directory and replaces existing regular file target.
  let forced_dir = app.join("plugins/forced-dir");
  std::fs::create_dir_all(&forced_dir).unwrap();
  wr(forced_dir.join("stale.txt"), "old-content");
  let (ne_code, _, ne_err) = run_add_cli(&app, &["forced-dir", "--template", "wasm-plugin", "--yes"]);
  assert_eq!(ne_code, 1);
  assert!(ne_err.contains("target directory \"plugins/forced-dir\" is not empty; pass --force to overwrite"), "expected non-empty dir stderr, got: {ne_err}");
  assert_eq!(rd(forced_dir.join("stale.txt")), "old-content");
  assert_eq!(rd(&cfg_path), cfg4);

  let (fd_code, _, fd_err) = run_add_cli(&app, &["forced-dir", "--template", "wasm-plugin", "--yes", "--force"]);
  assert_eq!(fd_code, 0, "expected --force dir overwrite to succeed, stderr: {fd_err}");
  assert!(!forced_dir.join("stale.txt").exists(), "stale file should be removed on --force overwrite");
  assert!(forced_dir.join("Cargo.toml").is_file());
  assert!(rd(&cfg_path).contains("id: forced-dir"));

  let forced_file = app.join("plugins/forced-file");
  wr(&forced_file, "i-am-a-file");
  let (file_code, _, file_err) = run_add_cli(&app, &["forced-file", "--template", "wasm-plugin", "--yes"]);
  assert_eq!(file_code, 1);
  assert!(file_err.contains("target \"plugins/forced-file\" is a file; pass --force to replace"), "expected file target stderr, got: {file_err}");
  assert_eq!(rd(&forced_file), "i-am-a-file");

  let (ff_code, _, ff_err) = run_add_cli(&app, &["forced-file", "--template", "wasm-plugin", "--yes", "--force"]);
  assert_eq!(ff_code, 0, "expected --force file replace to succeed, stderr: {ff_err}");
  assert!(forced_file.is_dir());
  assert!(forced_file.join("Cargo.toml").is_file());
  assert!(rd(&cfg_path).contains("id: forced-file"));

  // `cordis check` validates the updated multi-plugin project without errors (ignoring expected missing_file for unbuilt .wasm).
  #[cfg(feature = "builder")]
  {
    let check_rep = run_check(&cordis_cli::CheckOptions { path: ps(&cfg_path), extra_plugins: vec![], env: no_env_opts(), config_overrides: vec![], json: false, graph: None }, None);
    let non_missing: Vec<_> = check_rep.diagnostics.iter().filter(|d| d.kind != "missing_file").collect();
    assert!(non_missing.is_empty(), "cordis check failed after cordis add: {non_missing:?}");
  }

  // 3. Rejects missing cordis.yml, path traversal, non-empty inline flow arrays, and symlinks with exact stderr reasons.
  let empty_ws = TestProject::new("cordis-add-missing-manifest");
  let (mm_code, _, mm_err) = run_add_cli(empty_ws.path(), &["p", "--template", "wasm-plugin", "--yes"]);
  assert_eq!(mm_code, 1);
  assert!(mm_err.contains("manifest not found"), "expected missing manifest stderr, got: {mm_err}");

  // Path traversal rejected.
  let (pt_code, _, pt_err) = run_add_cli(&app, &["evil", "--template", "wasm-plugin", "--output", "../escape", "--yes"]);
  assert_eq!(pt_code, 1);
  assert!(pt_err.contains("unsafe template path \"../escape\""), "expected path traversal stderr, got: {pt_err}");
  assert!(!dir.path().join("escape").exists());

  // Non-empty inline flow array rejected without modifying disk.
  let flow_ws = TestProject::new("cordis-add-flow-array");
  wr(flow_ws.join("cordis.yml"), "[{id: existing, name: ./a.wasm}]\n");
  let (fl_code, _, fl_err) = run_add_cli(flow_ws.path(), &["next", "--template", "wasm-plugin", "--yes"]);
  assert_eq!(fl_code, 1);
  assert!(fl_err.contains("cannot append to a non-empty inline flow array"), "expected inline flow array stderr, got: {fl_err}");
  assert!(!flow_ws.join("plugins/next").exists());
  assert_eq!(rd(flow_ws.join("cordis.yml")), "[{id: existing, name: ./a.wasm}]\n");

  // Symlink target directory rejected.
  #[cfg(unix)]
  {
    let sym_ws = TestProject::new("cordis-add-symlink");
    wr(sym_ws.join("cordis.yml"), "[]\n");
    let outside = sym_ws.create_dir("outside");
    let plugins_dir = sym_ws.create_dir("plugins");
    std::os::unix::fs::symlink(&outside, plugins_dir.join("linked")).unwrap();
    let (sy_code, _, sy_err) = run_add_cli(sym_ws.path(), &["linked", "--template", "wasm-plugin", "--yes"]);
    assert_eq!(sy_code, 1);
    assert!(sy_err.contains("refusing symlink target"), "expected symlink target stderr, got: {sy_err}");
    assert!(!outside.join("Cargo.toml").exists());
  }
}

#[test]
fn cordis_add_wasi_http_server_id_collision_and_yaml_path_quoting_regressions() {
  use cordis_cli::{AddArgs, run_add_with_args_reader};

  let run_add = |cwd: &Path, args: AddArgs| -> i32 { run_add_with_args_reader(&ScaffoldOptions::default(), &args, cwd, &mut std::io::Cursor::new("")) };

  // 1. `cordis add server --template wasi-http` on an empty manifest avoids duplicate `server` ID.
  let ws1 = TestProject::new("cordis-add-server-id-empty");
  wr(ws1.join("cordis.yml"), "[]\n");
  assert_eq!(run_add(ws1.path(), AddArgs { name: Some("server".into()), template: Some("wasi-http".into()), yes: true, ..Default::default() }), 0);
  let doc1 = parse_yaml(&rd(ws1.join("cordis.yml")));
  assert!(doc1.errors.is_empty(), "YAML errors: {:?}", doc1.errors);
  let ConfigValue::Array(items1) = doc1.value else { panic!("expected sequence") };
  let ids1: Vec<Option<&str>> = items1.iter().map(ConfigValue::spec_id).collect();
  assert_eq!(ids1, vec![Some("http-server"), Some("server")]);
  assert_eq!(items1[0].spec_name(), Some("@cordisjs/server"));

  // 2. When `http-server` is already taken, `cordis add server --template wasi-http` picks `http-server-2`.
  let ws2 = TestProject::new("cordis-add-server-id-taken");
  wr(ws2.join("cordis.yml"), "- id: http-server\n  name: ./plugins/existing.wasm\n");
  assert_eq!(run_add(ws2.path(), AddArgs { name: Some("server".into()), template: Some("wasi-http".into()), yes: true, ..Default::default() }), 0);
  let doc2 = parse_yaml(&rd(ws2.join("cordis.yml")));
  assert!(doc2.errors.is_empty(), "YAML errors: {:?}", doc2.errors);
  let ConfigValue::Array(items2) = doc2.value else { panic!("expected sequence") };
  let ids2: Vec<Option<&str>> = items2.iter().map(ConfigValue::spec_id).collect();
  assert_eq!(ids2, vec![Some("http-server"), Some("http-server-2"), Some("server")]);
  assert_eq!(items2[1].spec_name(), Some("@cordisjs/server"));

  // 3. `validate_template_rel_path` rejects control characters (newline, CR, tab, DEL, NUL, C1).
  for bad in ["plugins/a\nb", "plugins/a\rb", "plugins/a\tb", "plugins/a\x7fb", "plugins/a\0b", "plugins/a\u{0085}b"] {
    assert!(validate_template_rel_path(bad).is_err(), "expected control-char path to be rejected: {bad:?}");
  }

  // 4. `cordis add --output` with newline injection is rejected without touching cordis.yml.
  let ws_inj = TestProject::new("cordis-add-yaml-inject");
  wr(ws_inj.join("cordis.yml"), "[]\n");
  assert_ne!(run_add(ws_inj.path(), AddArgs { name: Some("p".into()), template: Some("wasm-plugin".into()), output: Some("plugins/ok\n  evil: true".into()), yes: true, ..Default::default() }), 0);
  assert_eq!(rd(ws_inj.join("cordis.yml")), "[]\n");

  // 5. `cordis add --output` with spaces, `#`, `: `, quotes, and YAML literals parses back identically.
  let ws_paths = TestProject::new("cordis-add-yaml-quoting");
  wr(ws_paths.join("cordis.yml"), "[]\n");
  let cases = [
    ("p-space", "plugins/my plugin", "p_space"),
    ("p-hash", "plugins/my # plugin", "p_hash"),
    ("p-colon", "plugins/a: b", "p_colon"),
    ("p-quote", "plugins/a\"b", "p_quote"),
    ("p-bool", "true", "p_bool"),
    ("p-null", "null", "p_null"),
    ("p-num", "123", "p_num"),
  ];
  for (id, out_path, crate_name) in cases {
    assert_eq!(
      run_add(ws_paths.path(), AddArgs { name: Some(id.into()), template: Some("wasm-plugin".into()), output: Some(out_path.into()), yes: true, ..Default::default() }),
      0,
      "failed for {out_path:?}"
    );
    let doc = parse_yaml(&rd(ws_paths.join("cordis.yml")));
    assert!(doc.errors.is_empty(), "YAML errors after {out_path:?}: {:?}", doc.errors);
    let ConfigValue::Array(items) = doc.value else { panic!("expected sequence") };
    let last = items.last().unwrap();
    assert_eq!(last.spec_id(), Some(id));
    let expected_name = format!("./{out_path}/target/wasm32-wasip2/release/{crate_name}.wasm");
    assert_eq!(last.spec_name(), Some(expected_name.as_str()), "name mismatch for {out_path:?}");
    assert_eq!(last.as_object_ref().and_then(|o| o.get("source")).and_then(ConfigValue::as_str), Some(out_path), "source mismatch for {out_path:?}");
  }
}

#[test]
fn cli_parses_blob_store_flag_on_run_and_dev() {
  let CliAction::Run(run_fs) = parse(&["run", "--blob-store", "./data/blobs"]).unwrap() else { panic!("expected Run") };
  assert_eq!(run_fs.config.blob_store.as_deref(), Some("./data/blobs"));
  let CliAction::Run(run_mem) = parse(&["run", "--blob-store", "memory"]).unwrap() else { panic!("expected Run") };
  assert_eq!(run_mem.config.blob_store.as_deref(), Some("memory"));
  #[cfg(feature = "builder")]
  {
    let CliAction::Dev(dev_fs) = parse(&["dev", "--blob-store", "./dev-blobs"]).unwrap() else { panic!("expected Dev") };
    assert_eq!(dev_fs.config.blob_store.as_deref(), Some("./dev-blobs"));
    let CliAction::Dev(dev_mem) = parse(&["dev", "--blob-store", "memory"]).unwrap() else { panic!("expected Dev") };
    assert_eq!(dev_mem.config.blob_store.as_deref(), Some("memory"));
    assert_err_contains(parse(&["dev", "--blob-store", "   "]), "--blob-store");
  }
  assert_err_contains(parse(&["run", "--blob-store", ""]), "--blob-store");
}

#[test]
fn polyglot_init_and_add_lang_across_all_worlds_and_languages() {
  use cordis_cli::{AddArgs, CheckOptions, run_add_with_args_reader, run_check};
  let check_opts = |path: &Path| CheckOptions { path: ps(path), extra_plugins: vec![], env: no_env_opts(), config_overrides: vec![], json: false, graph: None };

  // CLI parsing for `cordis add --lang`.
  let parsed = parse(&["add", "my-api", "--template", "wasi-http", "--lang", "ts", "-y"]).unwrap();
  assert!(matches!(
    parsed,
    CliAction::Add(AddArgs { name: Some(ref n), template: Some(ref t), lang: Some(ref l), yes: true, .. })
      if n == "my-api" && t == "wasi-http" && l == "ts"
  ));

  let dir = TestProject::new("polyglot-all-worlds");
  let run_add = |cwd: &Path, args: AddArgs| -> i32 { run_add_with_args_reader(&ScaffoldOptions::default(), &args, cwd, &mut std::io::Cursor::new("")) };

  for (lang, expected_src, expected_profile) in [
    ("rust", "src/lib.rs", "standard"),
    ("c", "src/plugin.c", "standard"),
    ("cpp", "src/plugin.cpp", "standard"),
    ("go", "main.go", "standard"),
    ("js", "src/plugin.js", "polyglot"),
    ("python", "app.py", "polyglot"),
    ("ts", "src/plugin.ts", "polyglot"),
  ] {
    for (tpl, expected_wit_count) in [("wasm-plugin", 1usize), ("wasi-http", 3), ("wasi-cloud", 20)] {
      let proj_name = format!("init-{tpl}-{lang}");
      assert_eq!(
        scaf(dir.path(), CreateArgs { project: Some(proj_name.clone()), template: Some(tpl.into()), lang: Some(lang.into()), yes: true, ..Default::default() }),
        0,
        "cordis init failed for template={tpl} lang={lang}"
      );
      let proj = dir.path().join(&proj_name);
      assert!(proj.join(expected_src).is_file(), "missing {expected_src} for {tpl}/{lang}");
      if tpl == "wasi-cloud" && lang != "rust" {
        let src_body = rd(proj.join(expected_src));
        let expected_src_needles: &[&str] = match lang {
          "c" | "cpp" => &[
            "wasi_cloud_plugin.h", "exports_cordis_plugin_guest_apply", "exports_cordis_plugin_guest_on_event", "exports_cordis_plugin_guest_on_call", "exports_cordis_plugin_guest_dispose",
            "cordis_plugin_host_provide", "wasi_logging_logging_log",
          ],
          "go" => &[
            "internal/gen/cordis/plugin/guest", "internal/gen/cordis/plugin/host", "internal/gen/wasi/logging/logging", "guest.Exports.Apply", "guest.Exports.OnEvent", "guest.Exports.OnCall",
            "guest.Exports.Dispose", "host.Provide", "logging.Log",
          ],
          "js" | "ts" => &["cordis:plugin/host@1.0.0", "wasi:logging/logging@0.1.0-draft", "export const guest", "provide(", "log(", "onEvent", "onCall", "dispose"],
          "python" => &[
            "from wasi_cloud_plugin.exports import Guest as BaseGuest", "from wasi_cloud_plugin.imports import host, logging", "def apply(", "def on_event(", "def on_call(", "def dispose(",
            "host.provide(", "logging.log(",
          ],
          _ => unreachable!(),
        };
        has_all(&src_body, expected_src_needles);
      }
      if lang == "ts" {
        let wit_dts = proj.join("src/wit.d.ts");
        assert!(wit_dts.is_file(), "ts scaffold for {tpl} must include src/wit.d.ts");
        let expected_dts_needles: &[&str] = match tpl {
          "wasm-plugin" => &["declare module 'cordis:plugin/host@1.0.0'", "export function emit(", "export function provide("],
          "wasi-http" => &["declare module 'wasi:http/types@0.2.0'", "export class Fields", "export class OutgoingBody", "export class OutgoingResponse", "export class ResponseOutparam"],
          "wasi-cloud" => &["declare module 'cordis:plugin/host@1.0.0'", "export function provide(", "declare module 'wasi:logging/logging@0.1.0-draft'", "export type Level", "export function log("],
          _ => unreachable!(),
        };
        has_all(&rd(&wit_dts), expected_dts_needles);
      }
      let wit_files = walk_wit_tree(&proj.join("wit"));
      assert_eq!(wit_files.len(), expected_wit_count, "unexpected WIT count for {tpl}/{lang}");

      let cfg_path = proj.join("cordis.yml");
      let cfg_raw = rd(&cfg_path);
      assert!(!cfg_raw.contains("sh -c") && !cfg_raw.contains("- sh\n"), "scaffold {tpl}/{lang} must not use sh -c wrapper:\n{cfg_raw}");
      assert!(cfg_raw.contains(&format!("toolchain: {lang}")), "scaffold {tpl}/{lang} must declare toolchain: {lang}:\n{cfg_raw}");

      let check_rep = run_check(&check_opts(&cfg_path), None);
      let non_missing: Vec<_> = check_rep.diagnostics.iter().filter(|d| d.kind != "missing_file").collect();
      assert!(non_missing.is_empty(), "cordis check failed for {tpl}/{lang}: {non_missing:?}");

      let doc = parse_yaml(&cfg_raw);
      assert!(doc.errors.is_empty());
      let builds = extract_plugin_builds(&doc.value).unwrap();
      assert_eq!(builds.len(), 1);
      assert!(builds[0].build.is_empty());
      assert_eq!(builds[0].toolchain.map(cordis_cli::PluginToolchain::as_str), Some(lang));
      #[cfg(feature = "builder")]
      {
        let resolved = cordis_cli::resolve_plugin_builds(&proj, &builds, &cordis_cli::BuildRunOptions::default()).unwrap();
        assert_eq!(resolved.len(), 1);
        assert!(resolved[0].uses_preset_build);
        assert_eq!(resolved[0].toolchain.as_str(), lang);
        if tpl == "wasi-cloud" && lang != "rust" {
          assert!(
            resolved[0].command_steps.iter().any(|cmd| cmd.iter().any(|arg| arg == "wasi-cloud-plugin")),
            "preset build for wasi-cloud/{lang} must target wasi-cloud-plugin, got: {:?}",
            resolved[0].command_steps
          );
        }
      }

      // Test `cordis add --lang` (both dry-run and real run) in a fresh workspace.
      let ws = dir.create_dir(&format!("add-ws-{tpl}-{lang}"));
      wr(ws.join("cordis.yml"), "[]\n");
      let plug_name = format!("plug-{lang}");
      assert_eq!(
        run_add(&ws, AddArgs { name: Some(plug_name.clone()), template: Some(tpl.into()), lang: Some(lang.into()), yes: true, dry_run: true, ..Default::default() }),
        0,
        "cordis add --dry-run failed for {tpl}/{lang}"
      );
      assert!(!ws.join(format!("plugins/{plug_name}")).exists(), "dry-run must not write files");
      assert_eq!(rd(ws.join("cordis.yml")), "[]\n", "dry-run must not modify cordis.yml");

      assert_eq!(
        run_add(&ws, AddArgs { name: Some(plug_name.clone()), template: Some(tpl.into()), lang: Some(lang.into()), yes: true, ..Default::default() }),
        0,
        "cordis add failed for {tpl}/{lang}"
      );
      let added_dir = ws.join(format!("plugins/{plug_name}"));
      assert!(added_dir.join(expected_src).is_file(), "cordis add missing {expected_src} for {tpl}/{lang}");
      if lang == "ts" {
        assert!(added_dir.join("src/wit.d.ts").is_file(), "cordis add missing src/wit.d.ts for {tpl}/{lang}");
      }
      assert_eq!(walk_wit_tree(&added_dir.join("wit")).len(), expected_wit_count);
      let updated_cfg = rd(ws.join("cordis.yml"));
      assert!(updated_cfg.contains(&format!("toolchain: {lang}")), "cordis add missing toolchain: {lang}:\n{updated_cfg}");
      assert!(updated_cfg.contains(&format!("profile: {expected_profile}")), "cordis add missing profile: {expected_profile}:\n{updated_cfg}");
      let expected_wasm_sub = if lang == "rust" { "/target/wasm32-wasip2/release/" } else { "/build/" };
      assert!(updated_cfg.contains(expected_wasm_sub), "cordis add wrong output path for {tpl}/{lang}:\n{updated_cfg}");
      let add_check = run_check(&check_opts(&ws.join("cordis.yml")), None);
      let add_non_missing: Vec<_> = add_check.diagnostics.iter().filter(|d| d.kind != "missing_file").collect();
      assert!(add_non_missing.is_empty(), "cordis check failed after cordis add for {tpl}/{lang}: {add_non_missing:?}");
    }
  }
}

#[test]
fn wasi_messaging_handler_cli_wit_export_scaffold_and_schema_support() {
  // 1. `cordis wit --world wasi-messaging-handler` and `cordis build --world wasi-messaging-handler` parse cleanly.
  assert!(matches!(parse(&["wit", "--world", "wasi-messaging-handler"]), Ok(CliAction::Wit { world, .. }) if world == "wasi-messaging-handler"));
  assert!(matches!(parse(&["build", "--world", "wasi-messaging-handler"]), Ok(CliAction::Build(b)) if b.build.world.as_deref() == Some("wasi-messaging-handler")));

  // 2. `cordis wit export --world wasi-messaging-handler` exports the canonical WASI cloud WIT tree containing `world wasi-messaging-handler`.
  let dir = TestProject::new("wasi-msg-handler-cli");
  let export_dir = dir.join("exported-wit");
  run_wit_for_world(cordis_cli::DEFAULT_WASI_CLOUD_WIT_VERSION, "wasi-messaging-handler", Some(&ps(&export_dir))).unwrap();
  let world_wit = rd(export_dir.join("world.wit"));
  assert!(world_wit.contains("world wasi-messaging-handler"), "exported world.wit missing wasi-messaging-handler:\n{world_wit}");
  assert!(export_dir.join("deps/messaging-draft/incoming-handler.wit").is_file(), "missing incoming-handler.wit in exported WIT tree");

  // 3. `cordis new --template wasi-messaging-handler` scaffolds valid Rust project with messaging_topics + allowed_messaging_topics.
  assert_eq!(scaf_yes(dir.path(), "my-msg-handler", "wasi-messaging-handler"), 0);
  let proj = dir.join("my-msg-handler");
  assert!(proj.join("Cargo.toml").is_file());
  assert!(proj.join("src/lib.rs").is_file());
  assert!(proj.join("tests/messaging_tests.rs").is_file());
  let yml = rd(proj.join("cordis.yml"));
  assert!(yml.contains("world: wasi-messaging-handler"), "missing world in cordis.yml:\n{yml}");
  assert!(yml.contains("allowed_messaging_topics:"), "missing allowed_messaging_topics in cordis.yml:\n{yml}");
  assert!(yml.contains("messaging_topics:"), "missing messaging_topics in cordis.yml:\n{yml}");

  // 4. `cordis add --template wasi-messaging-handler` appends plugin entry with messaging_topics + allowed_messaging_topics.
  let add_ws = dir.create_dir("add-msg-ws");
  wr(add_ws.join("cordis.yml"), "[]\n");
  assert_eq!(
    cordis_cli::run_add_with_args(
      ScaffoldOptions::default(),
      cordis_cli::AddArgs { name: Some("order-consumer".into()), template: Some("wasi-messaging-handler".into()), yes: true, ..Default::default() },
      &add_ws,
    ),
    0
  );
  let added_yml = rd(add_ws.join("cordis.yml"));
  assert!(added_yml.contains("id: order-consumer") && added_yml.contains("world: wasi-messaging-handler") && added_yml.contains("messaging_topics:"), "unexpected cordis.yml:\n{added_yml}");

  // 5. `wasi-cloud` template documents `allowed_messaging_topics` and `allowed_blob_containers: [default]`.
  let cloud_yml = BuiltinTemplate::WasiCloud.files().iter().find(|f| f.path == "cordis.yml").expect("wasi-cloud cordis.yml");
  assert!(cloud_yml.contents.contains("allowed_messaging_topics"), "wasi-cloud template should document allowed_messaging_topics");
  assert!(cloud_yml.contents.contains("allowed_blob_containers:\n    - default"), "wasi-cloud template should grant allowed_blob_containers: [default]");

  // 6. Config JSON schema includes `wasi-messaging-handler` world enum and `wit_dir` field.
  #[cfg(all(feature = "builder", feature = "json"))]
  {
    let schema = export_config_json_schema(None).unwrap();
    assert!(schema.contains("wasi-messaging-handler"), "JSON schema missing wasi-messaging-handler");
    assert!(schema.contains("wit_dir"), "JSON schema missing wit_dir");
  }

  // 7. Go `wasi-messaging-handler` scaffold wires real `incominghandler.Exports.Handle` and passes `cordis check` (except missing compiled .wasm).
  assert_eq!(
    run_scaffold_with_args(
      ScaffoldOptions::default(),
      CreateArgs { project: Some("go-msg-handler".into()), template: Some("wasi-messaging-handler".into()), lang: Some("go".into()), yes: true, ..Default::default() },
      dir.path(),
    ),
    0,
    "scaffolding Go wasi-messaging-handler failed"
  );
  let go_proj = dir.join("go-msg-handler");
  let main_go = rd(go_proj.join("main.go"));
  assert!(main_go.contains("internal/gen/wasi/messaging/incoming-handler"), "Go main.go missing incoming-handler import:\n{main_go}");
  assert!(main_go.contains("internal/gen/wasi/messaging/types"), "Go main.go missing messaging types import:\n{main_go}");
  assert!(main_go.contains("incominghandler.Exports.Handle ="), "Go main.go missing incominghandler.Exports.Handle registration:\n{main_go}");
  assert!(main_go.contains("message.ResourceDrop()"), "Go main.go must drop borrowed/owned message resource:\n{main_go}");
  assert!(!main_go.contains("Scaffold ready"), "Go main.go must not contain placeholder stub:\n{main_go}");

  // Verify preset build steps for Go `wasi-messaging-handler` invoke `wit-bindgen-go` and `tinygo` for world `wasi-messaging-handler`.
  let go_cfg_raw = rd(go_proj.join("cordis.yml"));
  let go_doc = parse_yaml(&go_cfg_raw);
  assert!(go_doc.errors.is_empty());
  let go_builds = extract_plugin_builds(&go_doc.value).unwrap();
  assert_eq!(go_builds.len(), 1);
  assert_eq!(go_builds[0].toolchain.map(cordis_cli::PluginToolchain::as_str), Some("go"));
  #[cfg(feature = "builder")]
  {
    let resolved = cordis_cli::resolve_plugin_builds(&go_proj, &go_builds, &cordis_cli::BuildRunOptions::default()).unwrap();
    assert_eq!(resolved.len(), 1);
    assert!(resolved[0].uses_preset_build);
    let joined_cmds: String = resolved[0].command_steps.iter().map(|s| s.join(" ")).collect::<Vec<_>>().join("\n");
    assert!(joined_cmds.contains("wit-bindgen-go") && joined_cmds.contains("wasi-messaging-handler"), "missing wit-bindgen-go step:\n{joined_cmds}");
    assert!(joined_cmds.contains("tinygo") && joined_cmds.contains("--wit-world wasi-messaging-handler"), "missing tinygo step:\n{joined_cmds}");
  }

  // Verify `cordis check` reports no non-missing diagnostics on both Rust and Go scaffolded `wasi-messaging-handler` projects.
  #[cfg(feature = "builder")]
  for scaffold_proj in [&proj, &go_proj] {
    let check_rep =
      run_check(&cordis_cli::CheckOptions { path: ps(scaffold_proj.join("cordis.yml")), extra_plugins: vec![], env: no_env_opts(), config_overrides: vec![], json: false, graph: None }, None);
    let non_missing: Vec<_> = check_rep.diagnostics.iter().filter(|d| d.kind != "missing_file").collect();
    assert!(non_missing.is_empty(), "cordis check failed for {}: {non_missing:?}", scaffold_proj.display());
  }
}

#[cfg(feature = "builder")]
#[test]
fn polyglot_examples_resolve_wit_and_wasi_http_scaffolds_follow_lifecycle() {
  // 1. All 6 non-Rust polyglot examples resolve WIT cleanly under strict confinement and pass `cordis check`.
  let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
  for ex in ["wasm-plugin-c", "wasm-plugin-cpp", "wasm-plugin-go", "wasm-plugin-js", "wasm-plugin-ts", "wasm-plugin-python"] {
    let ex_dir = repo_root.join("examples").join(ex);
    let cfg_path = ex_dir.join("cordis.yml");
    let raw = rd(&cfg_path);
    let doc = parse_yaml(&raw);
    assert!(doc.errors.is_empty(), "{ex}: YAML parse errors: {:?}", doc.errors);
    let builds = extract_plugin_builds(&doc.value).unwrap_or_else(|e| panic!("{ex}: extract_plugin_builds failed: {e}"));
    assert_eq!(builds.len(), 1, "{ex}: expected 1 plugin build");
    let resolved = cordis_cli::resolve_plugin_builds(&ex_dir, &builds, &cordis_cli::BuildRunOptions::default()).unwrap_or_else(|e| panic!("{ex}: resolve_plugin_builds failed: {e}"));
    assert_eq!(resolved.len(), 1);
    cordis_cli::validate_polyglot_plugin_source(&resolved[0], &resolved[0].command_steps).unwrap_or_else(|e| panic!("{ex}: validate_polyglot_plugin_source failed: {e}"));
    let check_rep = run_check(&cordis_cli::CheckOptions { path: ps(&cfg_path), extra_plugins: vec![], env: no_env_opts(), config_overrides: vec![], json: false, graph: None }, None);
    let non_missing: Vec<_> = check_rep.diagnostics.iter().filter(|d| d.kind != "missing_file").collect();
    assert!(non_missing.is_empty(), "{ex}: cordis check reported diagnostics: {non_missing:?}");
  }

  // 2. All 6 non-Rust `wasi-http` scaffolds write response body bytes and drop/close output-stream BEFORE OutgoingBody.finish.
  let dir = TestProject::new("wasi-http-lifecycle");
  let cases: &[(&str, &str, &str, &str, &str)] = &[
    ("c", "src/plugin.c", "outgoing_response_body", "output_stream_drop_own", "outgoing_body_finish"),
    ("cpp", "src/plugin.cpp", "outgoing_response_body", "output_stream_drop_own", "outgoing_body_finish"),
    ("go", "main.go", "resp.Body()", "stream.ResourceDrop()", "OutgoingBodyFinish"),
    ("js", "src/plugin.js", "ResponseOutparam.set", "stream[Symbol.dispose]()", "OutgoingBody.finish"),
    ("ts", "src/plugin.ts", "ResponseOutparam.set", "stream[Symbol.dispose]()", "OutgoingBody.finish"),
    ("python", "app.py", "ResponseOutparam.set", "with body.write() as stream:", "OutgoingBody.finish"),
  ];
  for &(lang, rel_file, body_token, drop_token, finish_token) in cases {
    let proj_name = format!("http-{lang}");
    assert_eq!(
      run_scaffold_with_args(
        ScaffoldOptions::default(),
        CreateArgs { project: Some(proj_name.clone()), template: Some("wasi-http".into()), lang: Some(lang.into()), yes: true, ..Default::default() },
        dir.path(),
      ),
      0,
      "scaffolding wasi-http for `{lang}` failed"
    );
    let src = rd(dir.join(&proj_name).join(rel_file));
    let body_pos = src.find(body_token).unwrap_or_else(|| panic!("{lang}: missing `{body_token}` in {rel_file}:\n{src}"));
    let drop_pos = src.find(drop_token).unwrap_or_else(|| panic!("{lang}: missing `{drop_token}` in {rel_file}:\n{src}"));
    let finish_pos = src.find(finish_token).unwrap_or_else(|| panic!("{lang}: missing `{finish_token}` in {rel_file}:\n{src}"));
    assert!(body_pos < drop_pos && drop_pos < finish_pos, "{lang}: WASI HTTP 0.2 lifecycle order invalid (body={body_pos}, drop={drop_pos}, finish={finish_pos}):\n{src}");
  }
}

#[test]
fn external_git_template_validation_cli_parsing_and_scaffolding() {
  use cordis_cli::{validate_git_ref, validate_git_template_url};
  use std::process::Command;

  // 1. URL validation accepts safe schemes and rejects dangerous inputs.
  for good in [
    "https://github.com/org/cordis-template.git", "ssh://git@github.com/org/cordis-template.git", "file:///tmp/cordis-template", "http://127.0.0.1:8080/org/tpl.git",
    "http://localhost:3000/org/tpl.git", "git@github.com:org/cordis-template.git",
  ] {
    assert!(validate_git_template_url(good).is_ok(), "expected valid URL: {good}");
  }
  for bad in ["", "-u/tmp/evil", "ext::sh -c id", "fd::1", "http://evil.example/repo.git", "https://github.com/org/repo with space", "file://relative/path", "ftp://example.com/repo.git"] {
    assert!(validate_git_template_url(bad).is_err(), "expected invalid URL: {bad}");
  }

  // 2. Ref validation accepts valid branches/tags and rejects dangerous refs.
  for good in ["main", "v1.2.3", "release/2026-01"] {
    assert!(validate_git_ref(good).is_ok(), "expected valid ref: {good}");
  }
  for bad in ["", "-main", "../evil", "a..b", "a//b", "branch.lock", "bad~1", "bad@{0}", "bad ref"] {
    assert!(validate_git_ref(bad).is_err(), "expected invalid ref: {bad}");
  }

  // 3. CLI parsing & conflict validation.
  let parsed = parse_args(&sv(&["new", "my-ext-app", "--from-git", "https://github.com/org/tpl.git", "--branch", "v1.0", "--subdir", "templates/app", "-y"]), WorkerConfig::default()).unwrap();
  assert!(matches!(
    parsed,
    CliAction::New(ref a)
      if a.project.as_deref() == Some("my-ext-app")
        && a.from_git.as_deref() == Some("https://github.com/org/tpl.git")
        && a.branch.as_deref() == Some("v1.0")
        && a.subdir.as_deref() == Some("templates/app")
        && a.yes
  ));
  assert!(parse_args(&sv(&["new", "a", "--from-git", "https://github.com/org/tpl.git", "--template", "rust-app"]), WorkerConfig::default()).is_err());
  assert!(parse_args(&sv(&["new", "a", "--from-git", "https://github.com/org/tpl.git", "--lang", "rust"]), WorkerConfig::default()).is_err());
  assert!(parse_args(&sv(&["new", "a", "--branch", "main"]), WorkerConfig::default()).is_err());
  assert!(parse_args(&sv(&["new", "a", "--subdir", "sub"]), WorkerConfig::default()).is_err());

  // 4. End-to-end local Git repository template scaffolding with branch, subdir, placeholder rendering, and binary file preservation.
  if !Command::new("git").arg("--version").output().is_ok_and(|o| o.status.success()) {
    return;
  }
  let dir = TestProject::new("ext-git-tpl");
  let repo = dir.join("tpl-repo");
  md(&repo);
  let git = |args: &[&str]| {
    let out = Command::new("git").args(args).current_dir(&repo).output().expect("run git");
    assert!(out.status.success(), "git {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
  };
  git(&["init", "-b", "main"]);
  git(&["config", "user.email", "test@cordis.local"]);
  git(&["config", "user.name", "Cordis Test"]);
  wr(repo.join("README.md"), "# root\n");
  git(&["add", "."]);
  git(&["commit", "-m", "init"]);

  git(&["checkout", "-b", "template-v2"]);
  md(repo.join("templates/starter/src"));
  wr(repo.join("templates/starter/cordis.yml"), "# {{project_name}}\n- id: {{crate_name}}\n");
  wr(repo.join("templates/starter/src/main.txt"), "hello {{project_name}} ({{crate_name}})\n");
  let bin_bytes: &[u8] = &[0x00, 0xff, 0xfe, 0x42];
  wr(repo.join("templates/starter/asset.bin"), bin_bytes);
  git(&["add", "."]);
  git(&["commit", "-m", "add starter template"]);

  let repo_url = format!("file://{}", repo.display());
  let out_cwd = dir.join("workspace");
  md(&out_cwd);
  let code = scaf(
    &out_cwd,
    CreateArgs { project: Some("my-cool-app".into()), from_git: Some(repo_url.clone()), branch: Some("template-v2".into()), subdir: Some("templates/starter".into()), yes: true, ..Default::default() },
  );
  assert_eq!(code, 0, "scaffolding from external Git template must succeed");
  let proj_dir = out_cwd.join("my-cool-app");
  assert!(!proj_dir.join(".git").exists(), ".git directory must not be copied into scaffolded project");
  assert_eq!(rd(proj_dir.join("cordis.yml")), "# my-cool-app\n- id: my_cool_app\n");
  assert_eq!(rd(proj_dir.join("src/main.txt")), "hello my-cool-app (my_cool_app)\n");
  assert_eq!(std::fs::read(proj_dir.join("asset.bin")).unwrap(), bin_bytes);

  // Dry-run must not create target directory.
  let dry_code = scaf(
    &out_cwd,
    CreateArgs {
      project: Some("dry-ext-app".into()),
      from_git: Some(repo_url),
      branch: Some("template-v2".into()),
      subdir: Some("templates/starter".into()),
      dry_run: true,
      yes: true,
      ..Default::default()
    },
  );
  assert_eq!(dry_code, 0);
  assert!(!out_cwd.join("dry-ext-app").exists());
}

#[test]
fn polyglot_scaffolds_drop_wasi_http_request_handles_and_declare_wasi_cloud_sql_and_dts() {
  use cordis_cli::PluginLang;
  // 1. C, C++, and Go WASI HTTP scaffolds must explicitly drop the owned incoming request handle.
  for (lang, file, needle) in [
    (PluginLang::C, "src/plugin.c", "wasi_http_types_incoming_request_drop_own(req);"),
    (PluginLang::Cpp, "src/plugin.cpp", "wasi_http_types_incoming_request_drop_own(req);"),
    (PluginLang::Go, "main.go", "req.ResourceDrop()"),
  ] {
    let files = lang.template_files(BuiltinTemplate::WasiHttp);
    let src = files.iter().find(|f| f.path == file).unwrap_or_else(|| panic!("missing {file} for {lang:?}"));
    assert!(src.contents.contains(needle), "{lang:?} WASI HTTP scaffold must drop incoming request handle ({needle}):\n{}", src.contents);
  }

  // 2. WASI Cloud scaffolds (Rust and polyglot) must declare allowed_sql_databases.
  for lang in [PluginLang::Rust, PluginLang::C, PluginLang::Ts, PluginLang::Python] {
    let files = lang.template_files(BuiltinTemplate::WasiCloud);
    let yml = files.iter().find(|f| f.path == "cordis.yml").expect("cordis.yml");
    assert!(yml.contents.contains("allowed_sql_databases:\n    - default"), "{lang:?} wasi-cloud cordis.yml missing allowed_sql_databases:\n{}", yml.contents);
  }

  // 3. TypeScript WASI Cloud scaffold must declare SQL, KV, blob, config, and messaging host interfaces.
  let ts_files = PluginLang::Ts.template_files(BuiltinTemplate::WasiCloud);
  let dts = ts_files.iter().find(|f| f.path == "src/wit.d.ts").expect("src/wit.d.ts");
  for module in [
    "declare module 'cordis:sql/store@0.1.0'", "declare module 'wasi:keyvalue/store@0.2.0-draft2'", "declare module 'wasi:keyvalue/atomics@0.2.0-draft2'",
    "declare module 'wasi:keyvalue/batch@0.2.0-draft2'", "declare module 'wasi:blobstore/types@0.2.0-draft'", "declare module 'wasi:blobstore/container@0.2.0-draft'",
    "declare module 'wasi:blobstore/blobstore@0.2.0-draft'", "declare module 'wasi:config/store@0.2.0-rc.1'", "declare module 'wasi:messaging/types@0.2.0-draft'",
    "declare module 'wasi:messaging/producer@0.2.0-draft'", "declare module 'wasi:messaging/request-reply@0.2.0-draft'",
  ] {
    assert!(dts.contents.contains(module), "WASI Cloud wit.d.ts missing {module}");
  }
}

#[test]
fn git_template_url_rejects_leading_dash_injection_and_clone_enforces_bounds() {
  use crate::common::TempDir;
  use cordis_cli::{fetch_git_template_files_with_bounds, validate_git_template_url};
  for bad in [
    "ssh://-oProxyCommand=id/org/repo", "ssh://user@-oProxyCommand=id/org/repo", "ssh://-oProxyCommand=id@example.com/org/repo", "https://-badhost.example.com/org/repo",
    "http://-bad@127.0.0.1/org/repo", "git@-oProxyCommand=id:org/repo", "-oProxyCommand=id@github.com:org/repo",
  ] {
    assert!(validate_git_template_url(bad).is_err(), "must reject leading-dash Git URL: {bad}");
  }
  assert!(validate_git_template_url("ssh://git@example.com/org/repo.git").is_ok());
  assert!(validate_git_template_url("git@example.com:org/repo.git").is_ok());

  // Local git repo clone succeeds under hardened git args & exclusive private temp dir.
  let repo = TempDir::new("cordis-git-tpl-bounds");
  wr(repo.path().join("cordis.yml"), "[]\n");
  let run_git = |args: &[&str]| {
    let st = std::process::Command::new("git").current_dir(repo.path()).args(args).status().expect("git");
    assert!(st.success(), "git {args:?} failed");
  };
  run_git(&["init", "-q"]);
  run_git(&["config", "user.email", "test@example.com"]);
  run_git(&["config", "user.name", "Cordis Test"]);
  run_git(&["add", "."]);
  run_git(&["commit", "-q", "-m", "init"]);

  let url = format!("file://{}", repo.path().display());
  let files = fetch_git_template_files_with_bounds(&url, None, None, std::time::Duration::from_secs(30), 64 * 1024).expect("hardened local clone must succeed");
  assert!(files.iter().any(|(p, _, _)| p == "cordis.yml"));

  // Zero-duration timeout must fail with a timeout error rather than hanging.
  let err = fetch_git_template_files_with_bounds(&url, None, None, std::time::Duration::ZERO, 64 * 1024).expect_err("zero timeout must fail");
  assert!(err.contains("timed out") || err.contains("git clone"), "unexpected timeout error: {err}");
}
