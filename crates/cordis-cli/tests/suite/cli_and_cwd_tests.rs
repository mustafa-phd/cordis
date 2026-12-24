use std::path::PathBuf;
#[cfg(feature = "builder")]
use std::process::Command;

use crate::common::{TempDir, sv};

use cordis_cli::cli::{CMD_SPECS, Shell, find_closest_match, find_command, show_command_help, show_command_list};
use cordis_cli::{CliAction, CliError, WorkerConfig, extract_global_options, generate_completions, parse_args};

#[test]
fn command_table_help_and_completions_include_cwd() {
  assert!(find_command("run").is_some());
  assert!(find_command("start").is_some());
  assert!(find_command("validate").is_some());
  assert_eq!(find_closest_match("chek", &["check", "dev", "run"]), Some("check"));

  let root_help = show_command_list();
  assert!(root_help.contains("-C, --cwd <dir>"));
  assert!(root_help.contains("cordis [-C <dir>]"));
  assert!(show_command_help("check").unwrap().contains("cordis check"));

  for sh in [Shell::Bash, Shell::Zsh, Shell::Fish, Shell::PowerShell] {
    let out = generate_completions(sh);
    assert!(out.contains("cwd"), "missing --cwd in {sh} completions");
    assert!(out.contains("-C") || out.contains("-s C"), "missing -C in {sh} completions");
    for spec in &CMD_SPECS[1..] {
      assert!(out.contains(spec.name), "missing {} in {sh} completions", spec.name);
    }
  }
}

#[test]
fn extract_global_options_cwd_handles_forms_chaining_passthrough_and_errors() {
  let (g, rest) = extract_global_options(&sv(&["-C", "/tmp/a", "check"])).unwrap();
  assert_eq!(g.cwd, Some(PathBuf::from("/tmp/a")));
  assert_eq!(rest, sv(&["check"]));

  let (g, rest) = extract_global_options(&sv(&["-C=/tmp/a", "--cwd", "sub", "--cwd=leaf", "run"])).unwrap();
  assert_eq!(g.cwd, Some(PathBuf::from("/tmp/a/sub/leaf")));
  assert_eq!(rest, sv(&["run"]));

  // Absolute later flag replaces earlier relative/absolute path
  let (g, rest) = extract_global_options(&sv(&["-C", "rel", "-C", "/abs", "info"])).unwrap();
  assert_eq!(g.cwd, Some(PathBuf::from("/abs")));
  assert_eq!(rest, sv(&["info"]));

  // `--` stops global extraction
  let (g, rest) = extract_global_options(&sv(&["--", "-C", "/nope"])).unwrap();
  assert_eq!(g.cwd, None);
  assert_eq!(rest, sv(&["--", "-C", "/nope"]));

  // Trailing -C/--cwd after subcommand is extracted, while flag values are untouched
  let (g, rest) = extract_global_options(&sv(&["run", "-C", "foo"])).unwrap();
  assert_eq!(g.cwd, Some(PathBuf::from("foo")));
  assert_eq!(rest, sv(&["run"]));

  let (g, rest) = extract_global_options(&sv(&["run", "--log-file", "-C", "app.yml"])).unwrap();
  assert_eq!(g.cwd, None);
  assert_eq!(rest, sv(&["run", "--log-file", "-C", "app.yml"]));

  // Missing or empty path is a syntax error
  assert!(matches!(extract_global_options(&sv(&["-C"])), Err(CliError::Syntax(_))));
  assert!(matches!(extract_global_options(&sv(&["--cwd="])), Err(CliError::Syntax(_))));
}

#[test]
fn parse_args_parses_core_commands_and_rejects_invalid_flags() {
  match parse_args(&sv(&["check", "app.yml", "--json", "--mode", "production"]), WorkerConfig::default()).unwrap() {
    CliAction::Check(o) => {
      assert_eq!(o.path, "app.yml");
      assert!(o.json);
      assert_eq!(o.env.mode.as_deref(), Some("production"));
    }
    other => panic!("unexpected action: {other:?}"),
  }
  match parse_args(&sv(&["build", "--release", "-j", "4", "--world", "plugin"]), WorkerConfig::default()).unwrap() {
    CliAction::Build(o) => {
      assert!(o.build.release);
      assert_eq!(o.build.jobs, Some(4));
      assert_eq!(o.build.world.as_deref(), Some("plugin"));
    }
    other => panic!("unexpected action: {other:?}"),
  }
  assert!(parse_args(&sv(&["build", "--world", "plugin-with-schema"]), WorkerConfig::default()).is_err());
  assert!(parse_args(&sv(&["build", "-j", "0"]), WorkerConfig::default()).is_err());
  assert!(parse_args(&sv(&["run", "--wasm", "bad.node"]), WorkerConfig::default()).is_err());
}

#[cfg(feature = "builder")]
#[test]
fn subprocess_global_cwd_executes_check_and_init_in_target_dir() {
  let bin = env!("CARGO_BIN_EXE_cordis");
  let dir = TempDir::new("cwd");
  std::fs::write(dir.path().join("cordis.yml"), "plugins: []\n").unwrap();

  let out = Command::new(bin).args(["-C", dir.path().to_str().unwrap(), "check"]).output().unwrap();
  assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
  assert!(String::from_utf8_lossy(&out.stdout).contains("OK:"));

  let bad = Command::new(bin).args(["--cwd", "/nonexistent-cordis-dir-xyz-999", "check"]).output().unwrap();
  assert!(!bad.status.success());

  let init_dir = TempDir::new("cwd");
  let init_out = Command::new(bin).args(["--cwd", init_dir.path().to_str().unwrap(), "init", "--yes", "--dry-run"]).output().unwrap();
  assert!(init_out.status.success(), "stderr: {}", String::from_utf8_lossy(&init_out.stderr));
}

#[cfg(feature = "builder")]
#[test]
fn keygen_defaults_and_scaffold_flags_help_completions_and_mutual_exclusion() {
  let bin = env!("CARGO_BIN_EXE_cordis");

  // 1. Help and completions automatically reflect --force, --ignore-existing, and --git.
  for cmd in ["init", "new"] {
    let help = show_command_help(cmd).unwrap();
    assert!(help.contains("--force"), "help {cmd} missing --force");
    assert!(help.contains("--ignore-existing"), "help {cmd} missing --ignore-existing");
    assert!(help.contains("--git"), "help {cmd} missing --git");
  }
  for sh in [Shell::Bash, Shell::Zsh, Shell::Fish] {
    let comp = generate_completions(sh);
    assert!(comp.contains("ignore-existing"), "{sh} missing --ignore-existing");
    assert!(comp.contains("git"), "{sh} missing --git");
  }

  // 2. `cordis keygen` creates ./cordis.ml-dsa-65.sk and ./cordis.ml-dsa-65.pk by default,
  //    and explicit --out-secret / --out-public overrides still work.
  let key_dir = TempDir::new("cwd");
  let kg = Command::new(bin).args(["-C", key_dir.path().to_str().unwrap(), "keygen"]).output().unwrap();
  assert!(kg.status.success(), "keygen stderr: {}", String::from_utf8_lossy(&kg.stderr));
  assert!(key_dir.path().join("cordis.ml-dsa-65.sk").is_file());
  assert!(key_dir.path().join("cordis.ml-dsa-65.pk").is_file());

  let kg_custom = Command::new(bin).args(["-C", key_dir.path().to_str().unwrap(), "keygen", "--out-secret", "custom.sk", "--out-public", "custom.pk"]).output().unwrap();
  assert!(kg_custom.status.success());
  assert!(key_dir.path().join("custom.sk").is_file());
  assert!(key_dir.path().join("custom.pk").is_file());

  // 3. Scaffold Next steps match default keygen paths.
  let scaf_dir = TempDir::new("cwd");
  let new_out = Command::new(bin).args(["-C", scaf_dir.path().to_str().unwrap(), "new", "demo-plug", "--template", "wasm-plugin", "--yes", "--git"]).output().unwrap();
  assert!(new_out.status.success(), "new stderr: {}", String::from_utf8_lossy(&new_out.stderr));
  let stdout = String::from_utf8_lossy(&new_out.stdout);
  assert!(stdout.contains("./cordis.ml-dsa-65.sk"), "stdout: {stdout}");
  assert!(stdout.contains("./cordis.ml-dsa-65.pk"), "stdout: {stdout}");
  assert!(scaf_dir.path().join("demo-plug/.git").is_dir());

  // 4. --ignore-existing keeps existing files; --force replaces them; both together fails.
  let keep_dir = TempDir::new("cwd");
  std::fs::create_dir_all(keep_dir.path().join("proj")).unwrap();
  std::fs::write(keep_dir.path().join("proj/existing.txt"), "keep-me").unwrap();

  let both = Command::new(bin).args(["-C", keep_dir.path().to_str().unwrap(), "new", "proj", "--yes", "--force", "--ignore-existing"]).output().unwrap();
  assert!(!both.status.success());
  let both_err = String::from_utf8_lossy(&both.stderr);
  assert!(both_err.contains("--force"), "stderr: {both_err}");
  assert!(both_err.contains("--ignore-existing"), "stderr: {both_err}");

  let ign = Command::new(bin).args(["-C", keep_dir.path().to_str().unwrap(), "new", "proj", "--yes", "--ignore-existing"]).output().unwrap();
  assert!(ign.status.success(), "ignore-existing stderr: {}", String::from_utf8_lossy(&ign.stderr));
  assert_eq!(std::fs::read_to_string(keep_dir.path().join("proj/existing.txt")).unwrap(), "keep-me");
  assert!(keep_dir.path().join("proj/cordis.yml").is_file());

  let forced = Command::new(bin).args(["-C", keep_dir.path().to_str().unwrap(), "new", "proj", "--yes", "--force"]).output().unwrap();
  assert!(forced.status.success(), "force stderr: {}", String::from_utf8_lossy(&forced.stderr));
  assert!(!keep_dir.path().join("proj/existing.txt").exists());
  assert!(keep_dir.path().join("proj/cordis.yml").is_file());
}

#[test]
fn parse_args_build_supports_repeatable_plugin_filter_and_json_flag() {
  use cordis_cli::WorkerConfig;
  use cordis_cli::{CliAction, parse_args};

  let cmd = parse_args(&["build".into(), "app.yml".into(), "-p".into(), "alpha".into(), "--plugin".into(), "beta".into(), "--plugin=gamma".into(), "--json".into()], WorkerConfig::default())
    .expect("parse build flags");
  match cmd {
    CliAction::Build(opts) => {
      assert_eq!(opts.path, "app.yml");
      assert_eq!(opts.plugins, vec!["alpha", "beta", "gamma"]);
      assert!(opts.json);
    }
    other => panic!("expected CliAction::Build, got {other:?}"),
  }

  let help = cordis_cli::cli::show_command_help("build").expect("build help");
  assert!(help.contains("--plugin"), "build help must document --plugin:\n{help}");
  assert!(help.contains("--json"), "build help must document --json:\n{help}");
}

#[test]
fn parse_args_validates_log_rotation_and_max_files_flags() {
  for (subcmd, spec, expected) in [("run", "none", "none"), ("run", "DAILY", "daily"), ("start", "size:10mb", "size:10mb"), ("run", "daily-or-size:64kb", "daily-or-size:64kb")] {
    match parse_args(&sv(&[subcmd, "--log-file", "app.log", "--log-rotate", spec, "--log-max-files", "4"]), WorkerConfig::default()).expect("valid log rotation flags") {
      CliAction::Run(o) => {
        assert_eq!(o.config.log_file.as_deref(), Some("app.log"));
        assert_eq!(o.config.log_rotate.as_deref(), Some(expected));
        assert_eq!(o.config.log_max_files, Some(4));
      }
      other => panic!("expected CliAction::Run, got {other:?}"),
    }
  }

  // Invalid rotation spec and zero max-files fail fast.
  assert!(matches!(parse_args(&sv(&["run", "--log-file", "app.log", "--log-rotate", "hourly"]), WorkerConfig::default()), Err(CliError::Syntax(_))));
  assert!(matches!(parse_args(&sv(&["run", "--log-file", "app.log", "--log-rotate", "size:0"]), WorkerConfig::default()), Err(CliError::Syntax(_))));
  assert!(matches!(parse_args(&sv(&["run", "--log-file", "app.log", "--log-max-files", "0"]), WorkerConfig::default()), Err(CliError::Syntax(_))));

  // Setting --log-rotate or --log-max-files without --log-file fails fast.
  for args in [&["run", "--log-rotate", "daily"][..], &["start", "--log-rotate", "size:1mb"][..], &["run", "--log-max-files", "5"][..], &["run", "--log-file", "   ", "--log-rotate", "daily"][..]] {
    let err = parse_args(&sv(args), WorkerConfig::default()).expect_err("rotation flags without --log-file must fail");
    assert!(err.to_string().contains("--log-file"), "error should mention --log-file for {args:?}, got: {err}");
  }
}

#[test]
fn discover_config_path_walks_ancestors_prefers_yml_over_yaml_and_skips_dirs() {
  use cordis_cli::discover_config_path;

  let root = TempDir::new("discover-cfg");
  let nested = root.path().join("a/b/c");
  std::fs::create_dir_all(&nested).unwrap();

  // No config anywhere under temp dir (unless an outer ancestor has one; check fallback with isolated root if none).
  std::fs::write(root.path().join("cordis.yaml"), "[]\n").unwrap();
  assert_eq!(discover_config_path(&nested), root.path().join("cordis.yaml").to_string_lossy());

  // Directory named cordis.yml in intermediate dir must be ignored (regular files only).
  std::fs::create_dir_all(root.path().join("a/cordis.yml")).unwrap();
  assert_eq!(discover_config_path(&nested), root.path().join("cordis.yaml").to_string_lossy());

  // Regular cordis.yml at same directory takes precedence over cordis.yaml.
  std::fs::write(root.path().join("cordis.yml"), "[]\n").unwrap();
  assert_eq!(discover_config_path(&nested), root.path().join("cordis.yml").to_string_lossy());

  // Closer ancestor cordis.yaml beats farther ancestor cordis.yml.
  std::fs::write(root.path().join("a/b/cordis.yaml"), "[]\n").unwrap();
  assert_eq!(discover_config_path(&nested), root.path().join("a/b/cordis.yaml").to_string_lossy());

  // CLI binary honors ancestor discovery after -C/--cwd.
  #[cfg(feature = "builder")]
  {
    let bin = env!("CARGO_BIN_EXE_cordis");
    let out = Command::new(bin).args(["-C", nested.to_str().unwrap(), "info", "--json"]).output().unwrap();
    assert!(out.status.success(), "cordis info from nested subdir failed: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("cordis.yaml"), "expected discovered ancestor cordis.yaml in info output: {stdout}");
  }
}

#[test]
fn multi_shell_completions_cover_aliases_short_flags_subcommands_enums_and_powershell_desc() {
  let bash = generate_completions(Shell::Bash);
  let zsh = generate_completions(Shell::Zsh);
  let fish = generate_completions(Shell::Fish);
  let ps = generate_completions(Shell::PowerShell);

  // Bash: aliases, prev-token enum values, subcommands.
  assert!(bash.contains("run|start)"), "bash missing run|start alias");
  assert!(bash.contains("compile inspect validate"), "bash missing manifest subcommands");
  assert!(bash.contains("minimal standard polyglot"), "bash missing wasm-profile enum values");
  assert!(bash.contains("yaml json postcard"), "bash missing config format enum values");

  // Zsh: aliases, short flags, subcommands, enum values.
  assert!(zsh.contains("'start:"), "zsh missing start alias in commands");
  assert!(zsh.contains("run|start)"), "zsh missing run|start alias in case");
  assert!(zsh.contains("(-w --watch){-w,--watch}"), "zsh missing short flag -w on run");
  assert!(zsh.contains("(compile inspect validate)"), "zsh missing manifest subcommands");
  assert!(zsh.contains("(minimal standard polyglot)"), "zsh missing wasm-profile enum values");

  // Fish: aliases, short flags, subcommands, enum values.
  assert!(fish.contains("__fish_seen_subcommand_from run start"), "fish missing run start alias");
  assert!(fish.contains("-a 'compile'"), "fish missing manifest compile subcommand");
  assert!(fish.contains("-x -a 'minimal standard polyglot'"), "fish missing wasm-profile enum values");

  // PowerShell: $_.Desc tooltip, -C/--cwd token skipping, subcommands, aliases, short flags, enum values.
  assert!(ps.contains("$_.Desc"), "powershell must use $_.Desc for tooltips");
  assert!(ps.contains("-C") && ps.contains("--cwd"), "powershell must skip -C/--cwd tokens");
  assert!(ps.contains("'start' ="), "powershell missing start alias options");
  assert!(ps.contains("'manifest' ="), "powershell missing manifest subcommands/options");
  assert!(ps.contains("'compile'") && ps.contains("'validate'"), "powershell missing manifest subcommand values");
  assert!(ps.contains("'minimal', 'standard', 'polyglot'"), "powershell missing wasm-profile enum values");
  assert!(ps.contains("'-w'"), "powershell missing short flag -w");
}

#[test]
fn strict_positional_arity_version_flag_help_rendering_and_sibling_flags() {
  // 1. -V works alongside -v and --version, and appears in help & completions.
  for flag in ["-v", "-V", "--version"] {
    match parse_args(&sv(&[flag]), WorkerConfig::default()).expect("version flag") {
      CliAction::Output(out) => assert!(out.contains(cordis_cli::CORDIS_VERSION), "flag {flag} output: {out}"),
      other => panic!("expected Output for {flag}, got {other:?}"),
    }
  }
  let root_help = show_command_list();
  assert!(root_help.contains("-v, -V, --version"), "root help missing -V:\n{root_help}");
  for sh in [Shell::Bash, Shell::Zsh, Shell::Fish, Shell::PowerShell] {
    let comp = generate_completions(sh);
    assert!(comp.contains("-V") || comp.contains("-s V"), "missing -V in {sh} completions");
    assert!(!comp.contains("plugin-v2"), "stale plugin-v2 found in {sh} completions");
  }

  // 2. Help renders [possible values: ...] and Subcommands: sections, and omits stale plugin-v2.
  let build_help = show_command_help("build").expect("build help");
  assert!(build_help.contains("[possible values: plugin]"), "build help missing possible values:\n{build_help}");
  assert!(!build_help.contains("plugin-v2"), "build help must not advertise stale plugin-v2:\n{build_help}");
  let config_help = show_command_help("config").expect("config help");
  assert!(config_help.contains("[possible values: yaml, json, postcard]"), "config help:\n{config_help}");
  let manifest_help = show_command_help("manifest").expect("manifest help");
  assert!(manifest_help.contains("Subcommands:\n  compile\n  inspect\n  validate\n"), "manifest help:\n{manifest_help}");
  let comp_help = show_command_help("completions").expect("completions help");
  assert!(comp_help.contains("Subcommands:\n  bash\n  zsh\n  fish\n  powershell\n"), "completions help:\n{comp_help}");

  // 3. Strict positional arity rejects unexpected trailing arguments across subcommands.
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
    assert!(matches!(err, CliError::Syntax(_)), "expected CliError::Syntax for {args:?}, got {err:?}");
    assert!(err.to_string().contains("unexpected argument `extra`"), "unexpected error message for {args:?}: {err}");
  }

  // 4. `cordis info` accepts --env-prefix and --no-env-prefix.
  match parse_args(&sv(&["info", "--env-prefix", "MYAPP_"]), WorkerConfig::default()).expect("info --env-prefix") {
    CliAction::Info(o) => assert_eq!(o.env.env_prefix.as_deref(), Some("MYAPP_")),
    other => panic!("expected Info, got {other:?}"),
  }
  match parse_args(&sv(&["info", "--no-env-prefix"]), WorkerConfig::default()).expect("info --no-env-prefix") {
    CliAction::Info(o) => assert_eq!(o.env.env_prefix, None),
    other => panic!("expected Info, got {other:?}"),
  }
  assert!(matches!(parse_args(&sv(&["info", "--env-prefix", "X_", "--no-env-prefix"]), WorkerConfig::default()), Err(CliError::Syntax(_))));

  // 5. `cordis doctor` accepts --target.
  match parse_args(&sv(&["doctor", "--target", "wasm32-wasip2"]), WorkerConfig::default()).expect("doctor --target") {
    CliAction::Doctor(o) => assert_eq!(o.target.as_deref(), Some("wasm32-wasip2")),
    other => panic!("expected Doctor, got {other:?}"),
  }
}

#[cfg(feature = "builder")]
#[test]
fn subprocess_exits_2_on_syntax_errors_and_1_on_runtime_errors_and_supports_dash_big_v() {
  let bin = env!("CARGO_BIN_EXE_cordis");

  // -V succeeds with version output.
  let v_out = Command::new(bin).arg("-V").output().unwrap();
  assert!(v_out.status.success());
  assert!(String::from_utf8_lossy(&v_out.stdout).contains(cordis_cli::CORDIS_VERSION));

  // Syntax errors exit with code 2.
  for args in [&["--unknown-flag"][..], &["check", "a.yml", "extra"][..], &["keygen", "extra"][..]] {
    let out = Command::new(bin).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(2), "expected exit code 2 for {args:?}, stderr: {}", String::from_utf8_lossy(&out.stderr));
  }

  // Runtime / validation failures still exit with code 1.
  let dir = TempDir::new("exit-code-1");
  let missing_cfg = dir.path().join("does-not-exist.yml");
  let rt_out = Command::new(bin).args(["check", missing_cfg.to_str().unwrap()]).output().unwrap();
  assert_eq!(rt_out.status.code(), Some(1), "expected exit code 1 for missing config");
}

#[test]
fn cli_docs_match_cmd_specs_and_relative_links_exist() {
  let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
  let repo_root = manifest_dir.parent().and_then(|p| p.parent()).expect("repo root");
  let cli_md_path = repo_root.join("docs/guide/essentials/cli.md");
  let cli_md = std::fs::read_to_string(&cli_md_path).expect("read docs/guide/essentials/cli.md");

  for spec in CMD_SPECS.iter().skip(1) {
    let cmd_pat = format!("`{}`", spec.name);
    assert!(cli_md.contains(&cmd_pat), "docs/guide/essentials/cli.md missing command `{}`", spec.name);
    for opt in spec.options {
      if opt.long == "help" {
        continue;
      }
      let opt_pat = format!("--{}", opt.long);
      assert!(cli_md.contains(&opt_pat), "docs/guide/essentials/cli.md missing option `--{}` (from `{}`)", opt.long, spec.name);
    }
  }

  // Verify relative markdown links across docs/, examples/, and crates/cordis-cli/README.md.
  let mut md_files = vec![manifest_dir.join("README.md")];
  fn collect_md(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for entry in rd.flatten() {
      let p = entry.path();
      let name = entry.file_name();
      if name == "node_modules" || name == "target" || name == "dist" || name == "build" {
        continue;
      }
      if p.is_dir() {
        collect_md(&p, out);
      } else if p.extension().and_then(|e| e.to_str()) == Some("md") {
        out.push(p);
      }
    }
  }
  collect_md(&repo_root.join("docs"), &mut md_files);
  collect_md(&repo_root.join("examples"), &mut md_files);

  for md_path in md_files {
    let content = std::fs::read_to_string(&md_path).expect("read markdown file");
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
            let target = raw_target.split_whitespace().next().unwrap_or("");
            let path_part = target.split('#').next().unwrap_or("").split('?').next().unwrap_or("");
            if !path_part.is_empty() && !path_part.starts_with("http://") && !path_part.starts_with("https://") && !path_part.starts_with("mailto:") && !path_part.starts_with('/') {
              let resolved = parent.join(path_part);
              assert!(resolved.exists(), "broken relative link `{raw_target}` in {}", md_path.display());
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

#[test]
fn global_quiet_color_and_trailing_cwd_extraction_help_and_completions() {
  use cordis_cli::{ColorChoice, extract_global_options, format_error_with_color};

  // 1. Help and completions advertise -q/--quiet and --color <auto|always|never>.
  let root_help = show_command_list();
  assert!(root_help.contains("-q, --quiet"), "root help missing -q/--quiet:\n{root_help}");
  assert!(root_help.contains("--color <when>"), "root help missing --color:\n{root_help}");
  assert!(root_help.contains("[possible values: auto, always, never]"), "root help missing color values:\n{root_help}");

  for sh in [Shell::Bash, Shell::Zsh, Shell::Fish, Shell::PowerShell] {
    let comp = generate_completions(sh);
    assert!(comp.contains("quiet"), "missing quiet in {sh} completions");
    assert!(comp.contains("-q") || comp.contains("-s q"), "missing -q in {sh} completions");
    assert!(comp.contains("color"), "missing color in {sh} completions");
    assert!(comp.contains("auto") && comp.contains("always") && comp.contains("never"), "missing color values in {sh} completions");
  }

  // 2. Global flags work before AND after subcommands, stopping at `--`.
  let (g, rest) = extract_global_options(&sv(&["check", "app.yml", "-C", "/tmp/proj", "-q", "--color", "always"])).unwrap();
  assert_eq!(g.cwd, Some(PathBuf::from("/tmp/proj")));
  assert!(g.quiet);
  assert_eq!(g.color, ColorChoice::Always);
  assert_eq!(rest, sv(&["check", "app.yml"]));

  let (g, rest) = extract_global_options(&sv(&["--color=never", "--quiet", "run", "a.yml", "--", "-C", "/nope", "-q", "--color", "always"])).unwrap();
  assert_eq!(g.cwd, None);
  assert!(g.quiet);
  assert_eq!(g.color, ColorChoice::Never);
  assert_eq!(rest, sv(&["run", "a.yml", "--", "-C", "/nope", "-q", "--color", "always"]));

  // 3. Subcommand value-taking flags protect their arguments from being misread as global flags.
  let (g, rest) = extract_global_options(&sv(&["build", "-p", "-q", "--plugin", "-C", "-m", "--color", "-pquick"])).unwrap();
  assert_eq!(g.cwd, None);
  assert!(!g.quiet);
  assert_eq!(g.color, ColorChoice::Auto);
  assert_eq!(rest, sv(&["build", "-p", "-q", "--plugin", "-C", "-m", "--color", "-pquick"]));

  // 4. Short-flag clusters with `q` and `C` extract globals cleanly.
  let (g, rest) = extract_global_options(&sv(&["-qv"])).unwrap();
  assert!(g.quiet);
  assert_eq!(rest, sv(&["-v"]));

  let (g, rest) = extract_global_options(&sv(&["init", "-yq", "-C", "/tmp/init-dir"])).unwrap();
  assert!(g.quiet);
  assert_eq!(g.cwd, Some(PathBuf::from("/tmp/init-dir")));
  assert_eq!(rest, sv(&["init", "-y"]));

  // 5. Invalid --color value reports allowed choices and suggestion.
  let err = extract_global_options(&sv(&["check", "--color", "alwayz"])).unwrap_err().to_string();
  assert!(err.contains("auto, always, never"), "missing allowed choices: {err}");
  assert!(err.contains("Did you mean 'always'?"), "missing suggestion: {err}");

  // 6. ColorChoice + NO_COLOR precedence matrix.
  assert!(ColorChoice::Auto.use_color(true, None));
  assert!(ColorChoice::Auto.use_color(true, Some("")));
  assert!(!ColorChoice::Auto.use_color(true, Some("1")));
  assert!(!ColorChoice::Auto.use_color(false, None));
  assert!(ColorChoice::Always.use_color(false, Some("1")));
  assert!(!ColorChoice::Never.use_color(true, None));

  // 7. Colored vs plain error formatting.
  let colored = format_error_with_color("check", "bad flag", true);
  let plain = format_error_with_color("check", "bad flag", false);
  assert!(colored.contains("\x1b[1;31m"), "expected ANSI escape in colored error: {colored:?}");
  assert!(!plain.contains("\x1b["), "unexpected ANSI escape in plain error: {plain:?}");
}

#[test]
fn optspec_values_validation_typo_suggestions_and_short_flag_clustering() {
  // 1. OptSpec.values validation with allowed choices + Did you mean suggestions.
  let cases: &[(&[&str], &str, &str)] = &[
    (&["run", "--log-level", "inf"], "trace, debug, info, warn, error, silent", "Did you mean 'info'?"),
    (&["run", "--log-format", "jsn"], "pretty, json", "Did you mean 'json'?"),
    (&["run", "--wasm-profile", "minmal"], "minimal, standard, polyglot", "Did you mean 'minimal'?"),
    (&["config", "--format", "jsn"], "yaml, json, postcard", "Did you mean 'json'?"),
    (&["info", "--graph", "mermid"], "dot, mermaid, postcard", "Did you mean 'mermaid'?"),
    (&["schema", "--service", "servr"], "server, http, env, template, wasm-manifest", "Did you mean 'server'?"),
    (&["new", "demo", "--template", "wasm-plugn"], "rust-app, wasm-plugin", "Did you mean 'wasm-plugin'?"),
    (&["build", "--world", "plugn"], "plugin", "Did you mean 'plugin'?"),
    (&["--color", "nevr"], "auto, always, never", "Did you mean 'never'?"),
  ];
  for &(args, expected_choices, expected_hint) in cases {
    let err = parse_args(&sv(args), WorkerConfig::default()).expect_err(&format!("expected error for {args:?}"));
    let msg = err.to_string();
    assert!(msg.contains(expected_choices), "missing choices `{expected_choices}` for {args:?}, got: {msg}");
    assert!(msg.contains(expected_hint), "missing hint `{expected_hint}` for {args:?}, got: {msg}");
  }

  // 2. help, wit, manifest, completions, and unknown command/flag error paths.
  let sub_cases: &[(&[&str], &str, &str)] = &[
    (&["chek"], "check", "Did you mean 'check'?"),
    (&["help", "chek"], "check", "Did you mean 'check'?"),
    (&["wit", "exprt"], "export", "Did you mean 'export'?"),
    (&["manifest", "valdate", "m.json"], "compile, inspect, validate", "Did you mean 'validate'?"),
    (&["completions", "bsh"], "bash, zsh, fish, powershell", "Did you mean 'bash'?"),
    (&["check", "--jso"], "--json", "did you mean `--json`?"),
  ];
  for &(args, expected_choices, expected_hint) in sub_cases {
    let err = parse_args(&sv(args), WorkerConfig::default()).expect_err(&format!("expected error for {args:?}"));
    let msg = err.to_string();
    assert!(msg.contains(expected_choices), "missing choices `{expected_choices}` for {args:?}, got: {msg}");
    assert!(msg.contains(expected_hint), "missing hint `{expected_hint}` for {args:?}, got: {msg}");
  }

  // 3. POSIX Utility Syntax Guideline 5 short-flag clustering.
  match parse_args(&sv(&["-qv"]), WorkerConfig::default()).expect("parse -qv") {
    CliAction::Output(out) => assert!(out.contains(cordis_cli::CORDIS_VERSION), "got: {out}"),
    other => panic!("expected Output for -qv, got {other:?}"),
  }
  match parse_args(&sv(&["new", "demo", "-yt", "wasm-plugin"]), WorkerConfig::default()).expect("parse -yt wasm-plugin") {
    CliAction::New(o) => {
      assert!(o.yes);
      assert_eq!(o.template.as_deref(), Some("wasm-plugin"));
    }
    other => panic!("expected New, got {other:?}"),
  }
  match parse_args(&sv(&["new", "demo", "-yt=wasm-plugin"]), WorkerConfig::default()).expect("parse -yt=wasm-plugin") {
    CliAction::New(o) => {
      assert!(o.yes);
      assert_eq!(o.template.as_deref(), Some("wasm-plugin"));
    }
    other => panic!("expected New, got {other:?}"),
  }
  match parse_args(&sv(&["new", "demo", "-fytwasm-plugin"]), WorkerConfig::default()).expect("parse -fytwasm-plugin") {
    CliAction::New(o) => {
      assert!(o.forced);
      assert!(o.yes);
      assert_eq!(o.template.as_deref(), Some("wasm-plugin"));
    }
    other => panic!("expected New, got {other:?}"),
  }
  match parse_args(&sv(&["keygen", "-fs", "my.sk"]), WorkerConfig::default()).expect("parse -fs my.sk") {
    CliAction::Keygen(o) => {
      assert!(o.force);
      assert_eq!(o.out_secret, "my.sk");
    }
    other => panic!("expected Keygen, got {other:?}"),
  }
  let bad_cluster_val = parse_args(&sv(&["new", "demo", "-yt", "wasm-plugn"]), WorkerConfig::default()).unwrap_err().to_string();
  assert!(bad_cluster_val.contains("rust-app, wasm-plugin"), "got: {bad_cluster_val}");
  assert!(bad_cluster_val.contains("Did you mean 'wasm-plugin'?"), "got: {bad_cluster_val}");
  assert!(parse_args(&sv(&["new", "demo", "-yt"]), WorkerConfig::default()).is_err());
}

#[cfg(feature = "builder")]
#[test]
fn subprocess_quiet_color_no_color_and_trailing_cwd() {
  let bin = env!("CARGO_BIN_EXE_cordis");
  let dir = TempDir::new("cli-globals");
  std::fs::write(dir.path().join("cordis.yml"), "plugins: []\n").unwrap();

  // 1. Trailing -C after subcommand works.
  let trailing = Command::new(bin).args(["check", "-C", dir.path().to_str().unwrap()]).output().unwrap();
  assert!(trailing.status.success(), "stderr: {}", String::from_utf8_lossy(&trailing.stderr));
  assert!(String::from_utf8_lossy(&trailing.stdout).contains("OK:"));

  // 2. --quiet / -q suppresses routine output on check and build, while keeping errors visible.
  let q_check = Command::new(bin).args(["check", "-q", "-C", dir.path().to_str().unwrap()]).output().unwrap();
  assert!(q_check.status.success());
  assert!(String::from_utf8_lossy(&q_check.stdout).trim().is_empty(), "expected empty stdout with -q, got: {}", String::from_utf8_lossy(&q_check.stdout));

  let q_build = Command::new(bin).args(["build", "--quiet", "--cwd", dir.path().to_str().unwrap()]).output().unwrap();
  assert!(q_build.status.success());
  assert!(String::from_utf8_lossy(&q_build.stdout).trim().is_empty(), "expected empty stdout with build --quiet, got: {}", String::from_utf8_lossy(&q_build.stdout));

  let q_err = Command::new(bin).args(["check", "-q", dir.path().join("missing.yml").to_str().unwrap()]).output().unwrap();
  assert_eq!(q_err.status.code(), Some(1));
  assert!(!String::from_utf8_lossy(&q_err.stderr).trim().is_empty(), "errors must remain visible under --quiet");

  // 3. --color always overrides NO_COLOR=1 and piped stdio; --color never and NO_COLOR=1 suppress ANSI.
  let c_always = Command::new(bin).env("NO_COLOR", "1").args(["check", "--color", "always", "-C", dir.path().to_str().unwrap()]).output().unwrap();
  assert!(c_always.status.success());
  assert!(String::from_utf8_lossy(&c_always.stdout).contains("\x1b["), "expected ANSI with --color always: {:?}", String::from_utf8_lossy(&c_always.stdout));

  let c_err_always = Command::new(bin).env("NO_COLOR", "1").args(["--color", "always", "--unknown-flag"]).output().unwrap();
  assert_eq!(c_err_always.status.code(), Some(2));
  assert!(String::from_utf8_lossy(&c_err_always.stderr).contains("\x1b[1;31m"), "expected colored error: {:?}", String::from_utf8_lossy(&c_err_always.stderr));

  let c_never = Command::new(bin).args(["check", "--color", "never", "-C", dir.path().to_str().unwrap()]).output().unwrap();
  assert!(c_never.status.success());
  assert!(!String::from_utf8_lossy(&c_never.stdout).contains("\x1b["), "unexpected ANSI with --color never");

  let c_auto_nocolor = Command::new(bin).env("NO_COLOR", "1").args(["check", "--color", "auto", "-C", dir.path().to_str().unwrap()]).output().unwrap();
  assert!(c_auto_nocolor.status.success());
  assert!(!String::from_utf8_lossy(&c_auto_nocolor.stdout).contains("\x1b["), "unexpected ANSI with NO_COLOR=1");

  // 4. Build summary quiet/color formatting helper preserves failures under quiet.
  use cordis_cli::builder::{BuildError, BuildSummary, PluginBuildOutcome, PluginBuildSuccess, format_build_summary_lines};
  let sum = BuildSummary {
    outcomes: vec![
      PluginBuildOutcome::Success(PluginBuildSuccess { id: "alpha".into(), output_path: PathBuf::from("dist/alpha.wasm"), bytes: 128, duration_ms: 12, signed: false }),
      PluginBuildOutcome::Failed { id: "beta".into(), error: BuildError::Message("compile failed".into()) },
    ],
  };
  let (q_out, q_err_lines) = format_build_summary_lines(&sum, true, false, false);
  assert!(q_out.is_empty(), "quiet must suppress success lines: {q_out:?}");
  assert_eq!(q_err_lines.len(), 1);
  assert!(q_err_lines[0].contains("Failed to build beta: compile failed"));
  let (c_out_lines, c_err_lines) = format_build_summary_lines(&sum, false, true, true);
  assert!(c_out_lines[0].contains("\x1b[32mBuilt\x1b[0m"));
  assert!(c_err_lines[0].contains("\x1b[1;31mFailed to build beta:\x1b[0m"));
}

#[cfg(feature = "builder")]
#[tokio::test]
async fn dev_watch_overflow_triggers_config_reload_and_refreshes_specs() {
  use std::collections::BTreeMap;
  use std::sync::Arc;
  use std::sync::atomic::{AtomicBool, Ordering};
  use std::time::Duration;

  use cordis_cli::EnvLoadOptions;
  use cordis_cli::builder::{BuildRunOptions, DevWatchEvent, diff_plugin_specs, reload_dev_specs_on_watch_batch};
  use cordis_cli::runtime::worker::WatchDebouncer;
  use cordis_cli::runtime::worker::debouncer::next_debounced_batch;
  use tokio::sync::mpsc;

  let dir = TempDir::new("dev-overflow-reload");
  let plug_a = dir.path().join("plug-a");
  let plug_b = dir.path().join("plug-b");
  std::fs::create_dir_all(&plug_a).unwrap();
  std::fs::create_dir_all(&plug_b).unwrap();

  let cfg = dir.path().join("cordis.yml");
  std::fs::write(&cfg, "plugins:\n  - id: plug-a\n    name: ./dist/plug-a.wasm\n    source: ./plug-a\n    build: [\"sh\", \"-c\", \"true\"]\n").unwrap();

  let env_opts = EnvLoadOptions { no_env: true, ..EnvLoadOptions::default() };
  let env_map = BTreeMap::new();
  let build_opts = BuildRunOptions::default();

  // 1. Without overflow or ConfigReload, reload_dev_specs_on_watch_batch is a no-op.
  let no_reload = reload_dev_specs_on_watch_batch(&[DevWatchEvent::Plugin("plug-a".into())], false, cfg.to_str().unwrap(), &build_opts, &env_opts, &env_map, &[], &[]).await;
  assert!(no_reload.is_none(), "plugin-only non-overflow batch should not reload config");

  // 2. Update cordis.yml to add plug-b, then simulate bounded watch channel overflow dropping ConfigReload.
  std::fs::write(
    &cfg,
    "plugins:\n  - id: plug-a\n    name: ./dist/plug-a.wasm\n    source: ./plug-a\n    build: [\"sh\", \"-c\", \"true\"]\n  - id: plug-b\n    name: ./dist/plug-b.wasm\n    source: ./plug-b\n    build: [\"sh\", \"-c\", \"true\"]\n",
  )
  .unwrap();

  let (tx, mut rx) = mpsc::channel::<DevWatchEvent>(1);
  let overflow = Arc::new(AtomicBool::new(false));
  tx.try_send(DevWatchEvent::Plugin("plug-a".into())).unwrap();
  // Channel is full -> ConfigReload is dropped and overflow flag is set (exact watcher callback behavior).
  if let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(DevWatchEvent::ConfigReload) {
    overflow.store(true, Ordering::Release);
  }
  assert!(overflow.load(Ordering::Acquire), "expected overflow flag to be set");

  let mut deb = WatchDebouncer::with_limits(Duration::from_millis(10), Duration::from_millis(40), 4);
  let batch = next_debounced_batch(&mut rx, &overflow, &mut deb).await.expect("debounced batch");
  assert!(batch.overflowed, "batch must record channel overflow");
  assert!(!batch.items.contains(&DevWatchEvent::ConfigReload), "ConfigReload was dropped by full channel");

  // 3. Overflow triggers reload_dev_specs and discovers the newly added plug-b spec.
  let initial_specs =
    reload_dev_specs_on_watch_batch(&[DevWatchEvent::ConfigReload], false, cfg.to_str().unwrap(), &build_opts, &env_opts, &env_map, &[], &[]).await.expect("config reload").expect("initial specs");
  let reloaded = reload_dev_specs_on_watch_batch(&batch.items, batch.overflowed, cfg.to_str().unwrap(), &build_opts, &env_opts, &env_map, &[], &[])
    .await
    .expect("overflowed batch must trigger config reload")
    .expect("reloaded specs");
  let ids: Vec<&str> = reloaded.iter().map(|s| s.id.as_str()).collect();
  assert_eq!(ids, vec!["plug-a", "plug-b"], "overflow reload must refresh plugin build specs");

  // 4. diff_plugin_specs reports unchanged -> (false, []), modify -> (true, [modified]), remove -> (true, []).
  let (unchanged_flag, unchanged_dirty) = diff_plugin_specs(&initial_specs, &reloaded);
  assert!(!unchanged_flag && unchanged_dirty.is_empty(), "identical specs must not be marked changed");

  // Modify plug-a's build command and reload via overflow batch.
  std::fs::write(
    &cfg,
    "plugins:\n  - id: plug-a\n    name: ./dist/plug-a.wasm\n    source: ./plug-a\n    build: [\"sh\", \"-c\", \"echo modified\"]\n  - id: plug-b\n    name: ./dist/plug-b.wasm\n    source: ./plug-b\n    build: [\"sh\", \"-c\", \"true\"]\n",
  )
  .unwrap();
  let modified_specs =
    reload_dev_specs_on_watch_batch(&[], true, cfg.to_str().unwrap(), &build_opts, &env_opts, &env_map, &[], &[]).await.expect("overflow reload after modify").expect("modified specs");
  let (mod_changed, mod_dirty) = diff_plugin_specs(&reloaded, &modified_specs);
  assert!(mod_changed, "modifying a plugin spec must mark specs changed");
  let mod_ids: Vec<&str> = mod_dirty.iter().map(|s| s.id.as_str()).collect();
  assert_eq!(mod_ids, vec!["plug-a"], "only modified plugin should be in dirty rebuild list");

  // Remove plug-b and reload via overflow batch.
  std::fs::write(&cfg, "plugins:\n  - id: plug-a\n    name: ./dist/plug-a.wasm\n    source: ./plug-a\n    build: [\"sh\", \"-c\", \"echo modified\"]\n").unwrap();
  let removed_specs =
    reload_dev_specs_on_watch_batch(&[], true, cfg.to_str().unwrap(), &build_opts, &env_opts, &env_map, &[], &[]).await.expect("overflow reload after remove").expect("removed specs");
  let (rem_changed, rem_dirty) = diff_plugin_specs(&modified_specs, &removed_specs);
  assert!(rem_changed, "removing a plugin spec must mark specs changed so watchers are updated");
  assert!(rem_dirty.is_empty(), "removing a plugin without modifying remaining plugins should not force unnecessary rebuilds");
}

#[cfg(feature = "builder")]
#[tokio::test]
async fn quiet_flag_wires_error_log_level_end_to_end_unless_overridden() {
  use cordis_cli::builder::run_dev_with_shutdown_and_cli_env_and_output;
  use cordis_cli::{EnvLoadOptions, load_cli_env_for_config};

  let dir = TempDir::new("quiet-log-level-e2e");
  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(&cfg_path, "[]\n").unwrap();
  let cfg_str = cfg_path.to_str().unwrap();

  let run_case = |cli_args: &[&str], log_name: &str| {
    let log_path = dir.path().join(log_name);
    let mut raw: Vec<String> = cli_args.iter().map(|s| (*s).to_owned()).collect();
    raw.push(cfg_str.to_owned());
    async move {
      let (globals, rem) = extract_global_options(&raw).expect("extract globals");
      let CliAction::Dev(mut dev_opts) = parse_args(&rem, WorkerConfig::default()).expect("parse dev args") else {
        panic!("expected CliAction::Dev");
      };
      // Trigger a deterministic WARN log during NativeRuntime::boot via an out-of-root env watcher candidate.
      dev_opts.config.log_file = Some(log_path.to_string_lossy().into_owned());
      dev_opts.config.watch = true;
      dev_opts.config.env.env_files = vec!["../escape.env".into()];
      dev_opts.config.env.no_env = false;
      let env = load_cli_env_for_config(&dev_opts.config.path, &EnvLoadOptions { no_env: true, ..Default::default() }).expect("load env");
      let code = run_dev_with_shutdown_and_cli_env_and_output(*dev_opts, &env, globals.output_options(), std::future::ready(())).await.expect("run dev");
      assert_eq!(code, 0);
      std::fs::read_to_string(&log_path).unwrap_or_default()
    }
  };

  // 1. Default (non-quiet) emits WARN to the log file.
  let normal_log = run_case(&["dev", "--no-hmr", "--skip-build"], "normal.log").await;
  assert!(normal_log.contains("skipping .env watcher candidate"), "expected WARN log without --quiet, got: {normal_log:?}");

  // 2. --quiet without explicit --log-level wires log_level=error, suppressing WARN.
  let quiet_log = run_case(&["--quiet", "dev", "--no-hmr", "--skip-build"], "quiet.log").await;
  assert!(!quiet_log.contains("skipping .env watcher candidate"), "expected --quiet to wire error log level and suppress WARN, got: {quiet_log:?}");

  // 3. Explicit --log-level warn overrides --quiet default so WARN is still emitted.
  let override_log = run_case(&["--quiet", "dev", "--no-hmr", "--skip-build", "--log-level", "warn"], "override.log").await;
  assert!(override_log.contains("skipping .env watcher candidate"), "expected explicit --log-level warn to override --quiet, got: {override_log:?}");
}

#[test]
fn clustered_short_cwd_flag_does_not_leak_path_into_subcommand_args() {
  use std::path::Path;

  use cordis_cli::cli::{CliAction, extract_global_options, parse_args};

  // `cordis run -wC /tmp/app`: `-w` stays on subcommand, `-C /tmp/app` is extracted without leaking `/tmp/app`.
  let (g, rem) = extract_global_options(&sv(&["run", "-wC", "/tmp/app"])).expect("extract -wC /tmp/app");
  assert_eq!(g.cwd.as_deref(), Some(Path::new("/tmp/app")));
  assert_eq!(rem, sv(&["run", "-w"]));
  match parse_args(&rem, WorkerConfig::default()).expect("parse run -w") {
    CliAction::Run(o) => {
      assert!(o.config.watch);
      assert_eq!(o.config.path, "./cordis.yml");
    }
    other => panic!("expected Run, got {other:?}"),
  }

  // Inline clustered `-wC/tmp/app` also preserves `-w` and extracts `/tmp/app`.
  let (g2, rem2) = extract_global_options(&sv(&["run", "-wC/tmp/app"])).expect("extract -wC/tmp/app");
  assert_eq!(g2.cwd.as_deref(), Some(Path::new("/tmp/app")));
  assert_eq!(rem2, sv(&["run", "-w"]));

  // Clustered global-only flags `-qC /tmp/app` and `-qC/tmp/dir` before and after subcommand.
  let (g3, rem3) = extract_global_options(&sv(&["run", "-qC", "/tmp/app"])).expect("extract run -qC /tmp/app");
  assert!(g3.quiet);
  assert_eq!(g3.cwd.as_deref(), Some(Path::new("/tmp/app")));
  assert_eq!(rem3, sv(&["run"]));

  let (g4, rem4) = extract_global_options(&sv(&["-qC/tmp/dir", "run"])).expect("extract -qC/tmp/dir run");
  assert!(g4.quiet);
  assert_eq!(g4.cwd.as_deref(), Some(Path::new("/tmp/dir")));
  assert_eq!(rem4, sv(&["run"]));

  let (g5, rem5) = extract_global_options(&sv(&["run", "-qC/tmp/dir"])).expect("extract run -qC/tmp/dir");
  assert!(g5.quiet);
  assert_eq!(g5.cwd.as_deref(), Some(Path::new("/tmp/dir")));
  assert_eq!(rem5, sv(&["run"]));

  let (g6, rem6) = extract_global_options(&sv(&["-qC", "/tmp/dir", "check"])).expect("extract -qC /tmp/dir check");
  assert!(g6.quiet);
  assert_eq!(g6.cwd.as_deref(), Some(Path::new("/tmp/dir")));
  assert_eq!(rem6, sv(&["check"]));

  let (g7, rem7) = extract_global_options(&sv(&["-qC=/tmp/dir", "check"])).expect("extract -qC=/tmp/dir check");
  assert!(g7.quiet);
  assert_eq!(g7.cwd.as_deref(), Some(Path::new("/tmp/dir")));
  assert_eq!(rem7, sv(&["check"]));

  // `-C` consumes the remainder of the short-flag cluster as the path, so `-C/tmp/dir-q` does NOT set quiet.
  let (g8, rem8) = extract_global_options(&sv(&["-C/tmp/dir-q", "check"])).expect("extract -C/tmp/dir-q");
  assert!(!g8.quiet);
  assert_eq!(g8.cwd.as_deref(), Some(Path::new("/tmp/dir-q")));
  assert_eq!(rem8, sv(&["check"]));

  // Missing or empty directory argument after clustered `-C` errors cleanly.
  for bad in [&["run", "-wC"][..], &["-qC"][..], &["run", "-qC"][..], &["-qC="][..], &["run", "-wC="][..]] {
    assert!(matches!(extract_global_options(&sv(bad)), Err(CliError::Syntax(_))), "expected syntax error for {bad:?}");
  }
}

#[test]
fn cli_accepts_option_value_aliases_and_case_insensitive_templates() {
  use cordis_cli::cli::scaffold::BuiltinTemplate;
  use cordis_cli::cli::{CliAction, ConfigFormat, GraphFormat, parse_args};
  use cordis_logger::OutputFormat;
  use cordis_package_wasm::WasmResourceProfile;

  // `config --format yml`
  match parse_args(&sv(&["config", "--format", "yml"]), WorkerConfig::default()).expect("config --format yml") {
    CliAction::Config(o) => assert_eq!(o.format, ConfigFormat::Yaml),
    other => panic!("expected Config, got {other:?}"),
  }

  // `info --graph mmd` and `check --graph graphviz`
  match parse_args(&sv(&["info", "--graph", "mmd"]), WorkerConfig::default()).expect("info --graph mmd") {
    CliAction::Info(o) => assert_eq!(o.graph, Some(GraphFormat::Mermaid)),
    other => panic!("expected Info, got {other:?}"),
  }
  match parse_args(&sv(&["check", "--graph", "graphviz"]), WorkerConfig::default()).expect("check --graph graphviz") {
    CliAction::Check(o) => assert_eq!(o.graph, Some(GraphFormat::Dot)),
    other => panic!("expected Check, got {other:?}"),
  }

  // `run --log-format text` and `--wasm-profile strict|balanced|permissive`
  match parse_args(&sv(&["run", "--log-format", "text", "--wasm-profile", "strict"]), WorkerConfig::default()).expect("run aliases") {
    CliAction::Run(o) => {
      assert_eq!(o.config.log_format, Some(OutputFormat::Pretty));
      assert_eq!(o.config.wasm_profile, Some(WasmResourceProfile::Minimal));
    }
    other => panic!("expected Run, got {other:?}"),
  }
  match parse_args(&sv(&["dev", "--wasm-profile", "balanced"]), WorkerConfig::default()).expect("dev balanced") {
    CliAction::Dev(o) => assert_eq!(o.config.wasm_profile, Some(WasmResourceProfile::Standard)),
    other => panic!("expected Dev, got {other:?}"),
  }
  match parse_args(&sv(&["run", "--wasm-profile", "permissive"]), WorkerConfig::default()).expect("run permissive") {
    CliAction::Run(o) => assert_eq!(o.config.wasm_profile, Some(WasmResourceProfile::Polyglot)),
    other => panic!("expected Run, got {other:?}"),
  }

  // Case-insensitive `--template` in both CLI parser and `BuiltinTemplate::from_name`.
  assert_eq!(BuiltinTemplate::from_name("RUST-APP"), Some(BuiltinTemplate::RustApp));
  assert_eq!(BuiltinTemplate::from_name(" Wasm-Plugin "), Some(BuiltinTemplate::WasmPlugin));
  match parse_args(&sv(&["init", "my-app", "--template", "RUST-APP"]), WorkerConfig::default()).expect("init --template RUST-APP") {
    CliAction::Init(o) => assert_eq!(o.template.as_deref(), Some("RUST-APP")),
    other => panic!("expected Init, got {other:?}"),
  }
}

#[test]
fn subcommand_help_lists_global_options_and_completions_include_globals_paths_and_help_targets() {
  use cordis_cli::cli::{Shell, generate_completions, show_command_help};

  let run_help = show_command_help("run").expect("run help");
  assert!(run_help.contains("Global options:"), "subcommand help must list Global options:\n{run_help}");
  for flag in ["-C, --cwd <dir>", "-q, --quiet", "--color <when>"] {
    assert!(run_help.contains(flag), "subcommand help missing {flag}:\n{run_help}");
  }

  let bash = generate_completions(Shell::Bash);
  assert!(bash.contains("compgen -d"), "bash completions must provide directory hints");
  assert!(bash.contains("compgen -f"), "bash completions must provide file hints");
  assert!(bash.contains("--cwd") && bash.contains("--color"), "bash completions must include global flags");
  assert!(bash.contains("help|h)"), "bash completions must complete help <command> targets");

  let zsh = generate_completions(Shell::Zsh);
  assert!(zsh.contains("_directories"), "zsh completions must provide directory hints");
  assert!(zsh.contains("_files"), "zsh completions must provide file hints");
  assert!(zsh.contains("--cwd") && zsh.contains("--color"), "zsh completions must include global flags");
  assert!(zsh.contains("help|h)"), "zsh completions must complete help <command> targets");

  let fish = generate_completions(Shell::Fish);
  assert!(fish.contains("__fish_complete_directories"), "fish completions must provide directory hints");
  assert!(fish.contains("-s C -l cwd") && fish.contains("-l color"), "fish completions must include global flags");
  assert!(fish.contains("__fish_seen_subcommand_from help"), "fish completions must complete help <command> targets");

  let ps = generate_completions(Shell::PowerShell);
  assert!(ps.contains("PathKind"), "powershell completions must emit path kind hints");
  assert!(ps.contains("--cwd") && ps.contains("--color"), "powershell completions must include global flags");
  assert!(ps.contains("'help'"), "powershell completions must complete help <command> targets");
}

#[cfg(feature = "builder")]
mod bugfix_integration {
  use std::collections::BTreeMap;

  use cordis_cli::cli::{InfoOptions, ManifestAction};
  use cordis_cli::run_manifest;
  use cordis_cli::runtime::diagnostics::{DependencyGraphSnapshot, collect_info, export_config_json_schema, run_check_with_env_and_overrides};
  use cordis_cli::{CliAction, GraphFormat, parse_args};
  use cordis_cli::{ConfigOutput, format_dependency_graph};
  use cordis_cli::{EnvLoadOptions, WorkerConfig};

  use crate::common::TempDir;

  /// Bug 1: `cordis check` must resolve overlays & env interpolation even when `--config`
  /// overrides are omitted, and must report an error instead of falling back to raw YAML.
  #[test]
  fn check_resolves_overlays_and_env_without_config_overrides_and_errors_on_failure() {
    let dir = TempDir::new("check-overlay");
    let cfg = dir.path().join("cordis.yml");
    let overlay = dir.path().join("cordis.development.yml");
    let env_opts = EnvLoadOptions { no_env: true, ..EnvLoadOptions::default() };

    // 1a. Missing required env var in a mode overlay must fail check even with empty overrides.
    std::fs::write(&cfg, "plugins:\n  - id: srv\n    name: \"@cordisjs/server\"\n    config:\n      port: 3000\n").unwrap();
    std::fs::write(&overlay, "plugins:\n  - id: srv\n    config:\n      host: \"${REQUIRED_HOST:?missing host}\"\n").unwrap();

    let report_missing = run_check_with_env_and_overrides(&cfg, &[], &env_opts, &BTreeMap::new(), &[]);
    assert!(!report_missing.is_ok(), "check must fail when required env var in overlay is missing: {report_missing:?}");
    assert!(
      report_missing.diagnostics.iter().any(|d| d.message.contains("missing host") || d.message.contains("REQUIRED_HOST")),
      "expected diagnostic mentioning missing host, got: {:?}",
      report_missing.diagnostics
    );

    // 1b. Providing the env var makes resolution succeed and validates the merged plugins.
    let mut env = BTreeMap::new();
    env.insert("REQUIRED_HOST".into(), "127.0.0.1".into());
    let report_ok = run_check_with_env_and_overrides(&cfg, &[], &env_opts, &env, &[]);
    assert!(report_ok.is_ok(), "check should succeed once overlay env var is set: {:?}", report_ok.diagnostics);

    // 1c. Invalid YAML in an overlay must report a diagnostic error (no raw fallback).
    std::fs::write(&overlay, "plugins: [unterminated\n").unwrap();
    let report_bad_overlay = run_check_with_env_and_overrides(&cfg, &[], &env_opts, &env, &[]);
    assert!(!report_bad_overlay.is_ok(), "check must fail on broken overlay YAML instead of falling back to raw config");
    assert!(report_bad_overlay.diagnostics.iter().any(|d| d.kind == "config_error"), "expected config_error diagnostic, got: {:?}", report_bad_overlay.diagnostics);
  }

  /// Bug 2: `cordis check` CLI spec must accept `--env-prefix` and `--no-env-prefix`.
  #[test]
  fn cli_check_accepts_env_prefix_and_no_env_prefix_flags() {
    let args_prefix: Vec<String> = ["check", "--env-prefix", "MYAPP_", "--no-env", "cordis.yml"].into_iter().map(String::from).collect();
    let parsed_prefix = parse_args(&args_prefix, WorkerConfig::default()).expect("parse check --env-prefix");
    match parsed_prefix {
      CliAction::Check(opts) => {
        assert_eq!(opts.env.env_prefix.as_deref(), Some("MYAPP_"));
      }
      other => panic!("expected CliAction::Check, got {other:?}"),
    }

    let args_no_prefix: Vec<String> = ["check", "--no-env-prefix", "cordis.yml"].into_iter().map(String::from).collect();
    let parsed_no_prefix = parse_args(&args_no_prefix, WorkerConfig::default()).expect("parse check --no-env-prefix");
    match parsed_no_prefix {
      CliAction::Check(opts) => {
        assert_eq!(opts.env.env_prefix, None);
      }
      other => panic!("expected CliAction::Check, got {other:?}"),
    }
  }

  /// Bug 3: `collect_info` (and `cordis info --config ... --json`) must apply `--config` overrides.
  #[test]
  fn collect_info_and_cli_info_apply_config_overrides() {
    let dir = TempDir::new("info-overrides");
    let cfg = dir.path().join("cordis.yml");
    std::fs::write(&cfg, "log_level: info\nmode: development\nplugins: []\n").unwrap();

    let info_opts = InfoOptions {
      config_path: cfg.to_string_lossy().into_owned(),
      log_level: None,
      env: EnvLoadOptions { no_env: true, ..EnvLoadOptions::default() },
      config_overrides: vec![("log_level".into(), "debug".into()), ("mode".into(), "staging".into())],
      json: false,
      graph: None,
    };
    let info = collect_info(&info_opts);
    assert_eq!(info.log_level, "debug");
    assert_eq!(info.mode, "staging");

    // Also verify end-to-end via the compiled `cordis` binary.
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_cordis"))
      .args(["info", "--no-env", "--json", "--config", "log_level=warn", "--config", "mode=production", cfg.to_str().unwrap()])
      .output()
      .expect("spawn cordis info");
    assert!(output.status.success(), "cordis info failed: {}", String::from_utf8_lossy(&output.stderr));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).expect("parse cordis info --json output");
    assert_eq!(json["log_level"], "warn");
    assert_eq!(json["mode"], "production");
  }

  /// Bug 4: `GraphFormat::Mermaid` must emit isolated nodes from `s.nodes` and quote IDs
  /// containing special characters.
  #[test]
  fn mermaid_graph_emits_isolated_nodes_and_quotes_special_character_ids() {
    let snapshot =
      DependencyGraphSnapshot { nodes: vec!["@cordisjs/server".into(), "./plugins/auth.wasm".into(), "solo\"node".into()], edges: vec![("./plugins/auth.wasm".into(), "@cordisjs/server".into())] };

    let mermaid = match format_dependency_graph(&snapshot, GraphFormat::Mermaid).expect("format mermaid graph") {
      ConfigOutput::Text(s) => s,
      ConfigOutput::Binary(_) => panic!("expected text mermaid output"),
    };
    assert!(mermaid.contains("graph TD"), "expected Mermaid header: {mermaid}");
    assert!(mermaid.contains("\"@cordisjs/server\""), "expected quoted scoped ID: {mermaid}");
    assert!(mermaid.contains("\"./plugins/auth.wasm\" --> \"@cordisjs/server\""), "expected quoted edge endpoints: {mermaid}");
    assert!(mermaid.contains("\"solo\\\"node\""), "expected isolated node with escaped quote to be emitted: {mermaid}");
  }

  /// Bug 5: `cordis build` must propagate loaded `.env` variables into spawned build child processes.
  #[cfg(unix)]
  #[test]
  fn build_propagates_dotenv_variables_into_spawned_child_processes() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new("build-dotenv");
    let plugin_dir = dir.path().join("my-plugin");
    std::fs::create_dir_all(&plugin_dir).unwrap();

    // `.env` in workspace root sets a custom variable that the build script asserts & records.
    std::fs::write(dir.path().join(".env"), "BUILD_MARKER_FROM_DOTENV=hello-from-dotenv\n").unwrap();

    let script_path = plugin_dir.join("build.sh");
    let captured_path = dir.path().join("captured-env.txt");
    let out_wasm = dir.path().join("dist/my-plugin.wasm");
    std::fs::write(
      &script_path,
      format!(
        "#!/bin/sh\nset -e\nprintf '%s' \"$BUILD_MARKER_FROM_DOTENV\" > '{}'\nmkdir -p '{}'\nprintf '\\000asm\\015\\000\\001\\000' > '{}'\n",
        captured_path.display(),
        out_wasm.parent().unwrap().display(),
        out_wasm.display()
      ),
    )
    .unwrap();
    std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

    let cfg = dir.path().join("cordis.yml");
    std::fs::write(&cfg, "plugins:\n  - id: my-plugin\n    name: ./dist/my-plugin.wasm\n    source: ./my-plugin\n    build:\n      - sh\n      - ./build.sh\n").unwrap();

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_cordis")).current_dir(dir.path()).args(["build", cfg.to_str().unwrap()]).output().expect("spawn cordis build");

    assert!(output.status.success(), "cordis build failed:\nstdout: {}\nstderr: {}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
    let captured = std::fs::read_to_string(&captured_path).expect("build script should have written captured-env.txt");
    assert_eq!(captured, "hello-from-dotenv");
  }

  /// Bug 7: `ManifestAction::Validate` with `json: true` must emit valid `serde_json`-escaped JSON
  /// even when the path contains quotes/backslashes/special characters.
  #[test]
  fn manifest_validate_json_escapes_special_characters_via_serde_json() {
    let dir = TempDir::new("manifest-json");
    let weird_path = dir.path().join("quoted\"name\\manifest.json");
    std::fs::write(&weird_path, r#"{"name":"demo"}"#).unwrap();

    // Test direct API as well as CLI stdout.
    let _ = run_manifest(&ManifestAction::Validate { path: weird_path.to_string_lossy().into_owned(), json: true });

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_cordis")).args(["manifest", "validate", "--json", weird_path.to_str().unwrap()]).output().expect("spawn cordis manifest validate");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| panic!("manifest validate --json emitted invalid JSON ({e}): {stdout}"));
    assert!(parsed.get("valid").is_some(), "missing valid field: {parsed}");
    assert_eq!(parsed["path"], weird_path.to_string_lossy().as_ref());
  }

  /// Bug 8: Exported config JSON schema must omit stale `js`, `ts`, and `populate` fields.
  #[test]
  fn exported_config_json_schema_omits_js_ts_and_populate() {
    let schema_str = export_config_json_schema(None).expect("export config JSON schema");
    let schema: serde_json::Value = serde_json::from_str(&schema_str).expect("valid config JSON schema");

    let toolchain_enum = schema["properties"]["builds"]["items"]["properties"]["toolchain"]["enum"].as_array().expect("builds.items.properties.toolchain.enum array");
    let toolchains: Vec<&str> = toolchain_enum.iter().filter_map(|v| v.as_str()).collect();
    assert!(!toolchains.contains(&"js"), "schema must omit js: {toolchains:?}");
    assert!(!toolchains.contains(&"ts"), "schema must omit ts: {toolchains:?}");
    assert_eq!(toolchains, vec!["auto", "rust"], "schema must retain only auto and rust toolchains: {toolchains:?}");

    let env_schema_str = export_config_json_schema(Some("@cordisjs/env")).expect("export @cordisjs/env JSON schema");
    let env_schema: serde_json::Value = serde_json::from_str(&env_schema_str).expect("valid @cordisjs/env JSON schema");
    let env_props = env_schema["properties"].as_object().expect("@cordisjs/env properties object");
    assert!(!env_props.contains_key("populate"), "schema must omit stale populate property: {env_props:?}");
  }
}
