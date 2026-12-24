use std::path::PathBuf;
#[cfg(feature = "builder")]
use std::process::Command;

use crate::common::TempDir;

use cordis_cli::cli::{CMD_SPECS, Shell, find_closest_match, find_command, show_command_help, show_command_list};
use cordis_cli::{CliAction, CliError, WorkerConfig, extract_global_cwd, generate_completions, parse_args};

fn sv(xs: &[&str]) -> Vec<String> {
  xs.iter().map(|s| (*s).to_string()).collect()
}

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
fn extract_global_cwd_handles_forms_chaining_passthrough_and_errors() {
  let (d, rest) = extract_global_cwd(&sv(&["-C", "/tmp/a", "check"])).unwrap();
  assert_eq!(d, Some(PathBuf::from("/tmp/a")));
  assert_eq!(rest, sv(&["check"]));

  let (d, rest) = extract_global_cwd(&sv(&["-C=/tmp/a", "--cwd", "sub", "--cwd=leaf", "run"])).unwrap();
  assert_eq!(d, Some(PathBuf::from("/tmp/a/sub/leaf")));
  assert_eq!(rest, sv(&["run"]));

  // Absolute later flag replaces earlier relative/absolute path
  let (d, rest) = extract_global_cwd(&sv(&["-C", "rel", "-C", "/abs", "info"])).unwrap();
  assert_eq!(d, Some(PathBuf::from("/abs")));
  assert_eq!(rest, sv(&["info"]));

  // `--` stops global extraction
  let (d, rest) = extract_global_cwd(&sv(&["--", "-C", "/nope"])).unwrap();
  assert_eq!(d, None);
  assert_eq!(rest, sv(&["--", "-C", "/nope"]));

  // Subcommand-local flags after subcommand are untouched
  let (d, rest) = extract_global_cwd(&sv(&["run", "-C", "foo"])).unwrap();
  assert_eq!(d, None);
  assert_eq!(rest, sv(&["run", "-C", "foo"]));

  // Missing or empty path is a syntax error
  assert!(matches!(extract_global_cwd(&sv(&["-C"])), Err(CliError::Syntax(_))));
  assert!(matches!(extract_global_cwd(&sv(&["--cwd="])), Err(CliError::Syntax(_))));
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
