#[cfg(not(target_arch = "wasm32"))]
mod cli_and_cwd {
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

    // 4. Short-flag clustering boundary and error paths.
    // Unknown short flag inside a cluster (middle, leading, root, or multi-byte UTF-8).
    for bad in [&["new", "demo", "-yz"][..], &["new", "demo", "-zy"], &["-qz"], &["new", "demo", "-yé"]] {
      let err = parse_args(&sv(bad), WorkerConfig::default()).expect_err(&format!("expected unknown short flag error for {bad:?}"));
      assert!(err.to_string().contains("unknown option"), "unexpected error for {bad:?}: {err}");
    }
    // Missing value for value-taking flag at end of cluster.
    let missing_val = parse_args(&sv(&["keygen", "-fs"]), WorkerConfig::default()).unwrap_err().to_string();
    assert!(missing_val.contains("requires a value"), "got: {missing_val}");
    // Value-taking flag in cluster consumes remaining chars (including flag-like or UTF-8 chars) as its value.
    match parse_args(&sv(&["keygen", "-fs-p"]), WorkerConfig::default()).expect("parse -fs-p") {
      CliAction::Keygen(o) => {
        assert!(o.force);
        assert_eq!(o.out_secret, "-p");
      }
      other => panic!("expected Keygen for -fs-p, got {other:?}"),
    }
    match parse_args(&sv(&["build", "-p日本語"]), WorkerConfig::default()).expect("parse -p日本語") {
      CliAction::Build(o) => assert_eq!(o.plugins, vec!["日本語".to_string()]),
      other => panic!("expected Build for -p日本語, got {other:?}"),
    }
    // Duplicate boolean flags in cluster and `--` terminator preventing clustering.
    match parse_args(&sv(&["new", "demo", "-yyf"]), WorkerConfig::default()).expect("parse -yyf") {
      CliAction::New(o) => assert!(o.yes && o.forced),
      other => panic!("expected New for -yyf, got {other:?}"),
    }
    match parse_args(&sv(&["new", "--", "-yt"]), WorkerConfig::default()).expect("parse -- -yt") {
      CliAction::New(o) => {
        assert_eq!(o.project.as_deref(), Some("-yt"));
        assert!(!o.yes && o.template.is_none());
      }
      other => panic!("expected positional -yt after --, got {other:?}"),
    }
    // Global extractor short-flag cluster boundaries: -qC<dir>, -qC=<dir>, -qC <dir>, missing/empty -qC.
    let (g1, r1) = extract_global_options(&sv(&["-qC/tmp/a", "check"])).unwrap();
    assert!(g1.quiet && g1.cwd == Some(PathBuf::from("/tmp/a")) && r1 == sv(&["check"]));
    let (g2, r2) = extract_global_options(&sv(&["-qC=/tmp/b", "check"])).unwrap();
    assert!(g2.quiet && g2.cwd == Some(PathBuf::from("/tmp/b")) && r2 == sv(&["check"]));
    let (g3, r3) = extract_global_options(&sv(&["-qC", "/tmp/c", "check"])).unwrap();
    assert!(g3.quiet && g3.cwd == Some(PathBuf::from("/tmp/c")) && r3 == sv(&["check"]));
    assert!(matches!(extract_global_options(&sv(&["-qC"])), Err(CliError::Syntax(_))));
    assert!(matches!(extract_global_options(&sv(&["-qC="])), Err(CliError::Syntax(_))));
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
}

mod scaffold {
  //! Consolidated CLI scaffold (`cordis new`) integration tests.

  #[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
  mod integration {
    mod harness {
      use std::io::Write;
      use std::path::{Path, PathBuf};
      use std::process::{Command, Stdio};

      pub(crate) use crate::common::TempDir;

      fn bin_path() -> &'static str {
        env!("CARGO_BIN_EXE_cordis")
      }

      pub(crate) struct CliRunResult {
        pub(crate) code: i32,
        pub(crate) stdout: String,
        pub(crate) stderr: String,
        pub(crate) output: String,
        pub(crate) cwd: PathBuf,
        _owned_dir: Option<TempDir>,
      }

      pub(crate) struct CliRunOptions<'a> {
        pub(crate) cwd: &'a Path,
        pub(crate) args: &'a [&'a str],
        pub(crate) stdin_data: Option<&'a str>,
        pub(crate) extra_env: &'a [(&'a str, &'a str)],
      }

      pub(crate) fn run_cli_with(opts: CliRunOptions<'_>) -> CliRunResult {
        let mut cmd = Command::new(bin_path());
        cmd.current_dir(opts.cwd).arg("new").args(opts.args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());

        for (k, v) in opts.extra_env {
          cmd.env(k, v);
        }

        let mut child = cmd.spawn().unwrap();
        if let Some(mut stdin) = child.stdin.take()
          && let Some(data) = opts.stdin_data
        {
          let _ = stdin.write_all(data.as_bytes());
        }
        let out = child.wait_with_output().unwrap();
        let code = out.status.code().unwrap_or(1);
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        let output = format!("{stdout}{stderr}");
        CliRunResult { code, stdout, stderr, output, cwd: opts.cwd.to_path_buf(), _owned_dir: None }
      }

      pub(crate) fn run_cli(args: &[&str], stdin_data: Option<&str>) -> CliRunResult {
        let dir = TempDir::new("run");
        let mut res = run_cli_with(CliRunOptions { cwd: &dir, args, stdin_data, extra_env: &[] });
        res._owned_dir = Some(dir);
        res
      }
    }

    mod filesystem_and_git {
      use cordis_cli::cli::scaffold::CreateArgs;
      use cordis_cli::{ScaffoldOptions, run_scaffold_with_args};

      use super::harness::{CliRunOptions, TempDir, run_cli, run_cli_with};

      #[test]
      fn dry_run_prints_planned_actions_and_leaves_disk_untouched() {
        // 1. Built-in rust-app dry run
        let r1 = run_cli(&["demo", "--template", "rust-app", "--dry-run"], None);
        assert_eq!(r1.code, 0, "output: {}", r1.output);
        assert!(r1.stdout.contains("Dry run (no files will be modified)"));
        assert!(r1.stdout.contains("Template: rust-app (built-in offline)"));
        assert!(r1.stdout.contains("demo/Cargo.toml"));
        assert!(r1.stdout.contains("demo/src/main.rs"));
        assert!(r1.stdout.contains("demo/cordis.yml"));
        assert!(!r1.cwd.join("demo").exists());

        // 2. --dry-run on existing non-empty directory with --force leaves files untouched
        let cwd2 = TempDir::new("dry-run-existing");
        std::fs::create_dir_all(cwd2.join("demo/.git")).unwrap();
        std::fs::write(cwd2.join("demo/keep.txt"), "do-not-delete").unwrap();
        let r2 = run_cli_with(CliRunOptions { cwd: &cwd2, args: &["demo", "--template", "wasm-plugin", "--dry-run", "--force"], stdin_data: None, extra_env: &[] });
        assert_eq!(r2.code, 0, "output: {}", r2.output);
        assert!(r2.stdout.contains("overwrite non-empty directory \"demo\""));
        assert!(r2.stdout.contains("demo/src/lib.rs"));
        assert_eq!(std::fs::read_to_string(r2.cwd.join("demo/keep.txt")).unwrap(), "do-not-delete");
        assert!(!r2.cwd.join("demo/Cargo.toml").exists());

        // 3. Dry run with --yes on non-empty dir without --force fails validation without modifying disk
        let cwd3 = TempDir::new("dry-run-non-empty-fail");
        std::fs::create_dir_all(cwd3.join("demo")).unwrap();
        std::fs::write(cwd3.join("demo/keep.txt"), "safe").unwrap();
        let r3 = run_cli_with(CliRunOptions { cwd: &cwd3, args: &["demo", "--template", "rust-app", "--yes", "--dry-run"], stdin_data: None, extra_env: &[] });
        assert_eq!(r3.code, 1);
        assert!(r3.stderr.contains("is not empty"));
        assert_eq!(std::fs::read_to_string(r3.cwd.join("demo/keep.txt")).unwrap(), "safe");
      }

      #[test]
      fn force_flag_clears_non_git_entries_and_preserves_git() {
        for flag in ["--force", "-f"] {
          let cwd = TempDir::new("force-alias");
          std::fs::create_dir_all(cwd.join("demo/.git")).unwrap();
          std::fs::write(cwd.join("demo/.git/HEAD"), "ref: refs/heads/main\n").unwrap();
          std::fs::write(cwd.join("demo/stale.txt"), "old").unwrap();

          let r = run_cli_with(CliRunOptions { cwd: &cwd, args: &["demo", "--template", "rust-app", "--yes", flag], stdin_data: None, extra_env: &[] });
          assert_eq!(r.code, 0, "flag {flag} failed: {}", r.output);
          assert!(!r.cwd.join("demo/stale.txt").exists());
          assert_eq!(std::fs::read_to_string(r.cwd.join("demo/.git/HEAD")).unwrap(), "ref: refs/heads/main\n");
          assert!(r.cwd.join("demo/Cargo.toml").exists());
          assert!(r.cwd.join("demo/src/main.rs").exists());
        }
      }

      #[cfg(unix)]
      #[test]
      fn refuses_symlink_target_directory() {
        use std::os::unix::fs::symlink;

        let cwd = TempDir::new("symlink-target");
        let real_dir = cwd.join("real-dir");
        std::fs::create_dir_all(&real_dir).unwrap();
        std::fs::write(real_dir.join("keep.txt"), "untouched").unwrap();
        symlink(&real_dir, cwd.join("linked-app")).unwrap();

        let r = run_cli_with(CliRunOptions { cwd: &cwd, args: &["linked-app", "--yes", "--force"], stdin_data: None, extra_env: &[] });
        assert_eq!(r.code, 1, "output: {}", r.output);
        assert!(r.stderr.contains("symlink"), "stderr: {}", r.stderr);
        assert_eq!(std::fs::read_to_string(r.cwd.join("real-dir/keep.txt")).unwrap(), "untouched");
      }

      #[test]
      fn refuses_to_overwrite_non_empty_cwd_or_ancestors_in_all_modes() {
        let base = TempDir::new("refuse-ancestors");
        let parent = base.join("workspace");
        let workdir = parent.join("app");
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
          // 1. --force + --yes must fail with exit code 1
          let r_forced = run_cli_with(CliRunOptions { cwd: &workdir, args: &[target, "--template", "rust-app", "--yes", "--force"], stdin_data: None, extra_env: &[] });
          assert_eq!(r_forced.code, 1, "expected exit 1 for --force target {target:?}, output: {}", r_forced.output);
          assert!(r_forced.stderr.contains("ancestor directory"), "stderr for {target:?}: {}", r_forced.stderr);

          // 2. --dry-run + --force must also fail with exit code 1
          let r_dry = run_cli_with(CliRunOptions { cwd: &workdir, args: &[target, "--template", "rust-app", "--dry-run", "--force"], stdin_data: None, extra_env: &[] });
          assert_eq!(r_dry.code, 1, "expected exit 1 for --dry-run target {target:?}, output: {}", r_dry.output);
          assert!(r_dry.stderr.contains("ancestor directory"), "stderr for --dry-run {target:?}: {}", r_dry.stderr);

          // 3. Interactive confirmation ("y\n") must fail BEFORE deleting
          let r_interactive = run_cli_with(CliRunOptions { cwd: &workdir, args: &[target, "--template", "rust-app"], stdin_data: Some("y\n"), extra_env: &[] });
          assert_eq!(r_interactive.code, 1, "expected exit 1 for interactive target {target:?}, output: {}", r_interactive.output);
          assert!(r_interactive.stderr.contains("ancestor directory"), "stderr for interactive {target:?}: {}", r_interactive.stderr);
          assert!(r_interactive.stdout.contains("Select an action"), "interactive menu must be reachable before rejecting destructive overwrite for {target:?}, stdout: {}", r_interactive.stdout);
        }

        // All existing files in cwd and parent must remain completely untouched.
        assert_eq!(std::fs::read_to_string(workdir.join("keep.txt")).unwrap(), "cwd-safe");
        assert_eq!(std::fs::read_to_string(parent.join("parent-keep.txt")).unwrap(), "parent-safe");
        assert!(!workdir.join("Cargo.toml").exists());
        assert!(!parent.join("Cargo.toml").exists());
      }

      #[test]
      fn allows_scaffolding_into_empty_cwd_and_non_empty_sibling() {
        // 1. Scaffolding into an empty current directory (`.`) still succeeds.
        let empty_cwd = TempDir::new("empty-dot");
        let r_dot = run_cli_with(CliRunOptions { cwd: &empty_cwd, args: &[".", "--template", "rust-app", "--yes"], stdin_data: None, extra_env: &[] });
        assert_eq!(r_dot.code, 0, "output: {}", r_dot.output);
        assert!(r_dot.cwd.join("Cargo.toml").exists());
        assert!(r_dot.cwd.join("cordis.yml").exists());
        assert!(r_dot.cwd.join("src/main.rs").exists());

        // 2. Overwriting a non-empty sibling directory (including shared-prefix `app` from `app2`) succeeds.
        let base = TempDir::new("sibling-overwrite");
        let sibling = base.join("app");
        let workdir = base.join("app2");
        std::fs::create_dir_all(&sibling).unwrap();
        std::fs::create_dir_all(&workdir).unwrap();
        std::fs::write(sibling.join("old.txt"), "stale").unwrap();
        std::fs::write(workdir.join("cwd.txt"), "keep-me").unwrap();

        let r_sib = run_cli_with(CliRunOptions { cwd: &workdir, args: &["../app", "--template", "wasm-plugin", "--yes", "--force"], stdin_data: None, extra_env: &[] });
        assert_eq!(r_sib.code, 0, "output: {}", r_sib.output);
        assert!(!sibling.join("old.txt").exists());
        assert!(sibling.join("Cargo.toml").exists());
        assert!(sibling.join("cordis.yml").exists());
        assert!(sibling.join("src/lib.rs").exists());
        assert_eq!(std::fs::read_to_string(workdir.join("cwd.txt")).unwrap(), "keep-me");
      }

      #[cfg(unix)]
      #[test]
      fn init_git_succeeds_via_scaffold_api() {
        let cwd = TempDir::new("git-api");
        let code = run_scaffold_with_args(ScaffoldOptions::default(), CreateArgs { project: Some("git-app".to_string()), yes: true, git: true, ..Default::default() }, &cwd);
        assert_eq!(code, 0);
        assert!(cwd.join("git-app/.git").is_dir());
      }
    }

    mod interactive_prompts {
      use super::harness::{CliRunOptions, TempDir, run_cli, run_cli_with};

      #[test]
      fn stdin_eof_exits_nonzero_with_guidance_and_leaves_no_partial_files() {
        // 1. EOF on project name prompt
        let r1 = run_cli(&[], Some(""));
        assert_eq!(r1.code, 1, "output: {}", r1.output);
        assert!(r1.stderr.contains("--yes"), "stderr: {}", r1.stderr);
        assert!(std::fs::read_dir(&r1.cwd).unwrap().next().is_none());

        // 2. EOF on template picker prompt
        let r2 = run_cli(&["cancelled"], Some(""));
        assert_eq!(r2.code, 1, "output: {}", r2.output);
        assert!(r2.stderr.contains("--template"), "stderr: {}", r2.stderr);
        assert!(r2.stderr.contains("--yes"), "stderr: {}", r2.stderr);
        assert!(!r2.cwd.join("cancelled").exists());

        // 3. EOF on overwrite confirmation leaves existing directory untouched
        let cwd3 = TempDir::new("eof-overwrite");
        std::fs::create_dir_all(cwd3.join("existing")).unwrap();
        std::fs::write(cwd3.join("existing/keep.txt"), "important").unwrap();
        let r3 = run_cli_with(CliRunOptions { cwd: &cwd3, args: &["existing", "--template", "rust-app"], stdin_data: Some(""), extra_env: &[] });
        assert_eq!(r3.code, 1, "output: {}", r3.output);
        assert!(r3.stderr.contains("--force"), "stderr: {}", r3.stderr);
        assert!(!r3.stderr.contains("--forced"), "stderr: {}", r3.stderr);
        assert!(!r3.stderr.contains("--yes"), "overwrite EOF stderr must not recommend --yes: {}", r3.stderr);
        assert_eq!(std::fs::read_to_string(r3.cwd.join("existing/keep.txt")).unwrap(), "important");
        assert!(!r3.cwd.join("existing/Cargo.toml").exists());

        // 4. EOF on overwrite confirmation for an existing file leaves the file untouched
        let cwd4 = TempDir::new("eof-overwrite-file");
        std::fs::write(cwd4.join("existing-file"), "keep me").unwrap();
        let r4 = run_cli_with(CliRunOptions { cwd: &cwd4, args: &["existing-file", "--template", "rust-app"], stdin_data: Some(""), extra_env: &[] });
        assert_eq!(r4.code, 1, "output: {}", r4.output);
        assert!(r4.stderr.contains("--force"), "stderr: {}", r4.stderr);
        assert!(!r4.stderr.contains("--forced"), "stderr: {}", r4.stderr);
        assert!(!r4.stderr.contains("--yes"), "overwrite EOF stderr must not recommend --yes: {}", r4.stderr);
        assert!(r4.cwd.join("existing-file").is_file());
        assert_eq!(std::fs::read_to_string(r4.cwd.join("existing-file")).unwrap(), "keep me");
      }

      #[test]
      fn interactive_template_picker_selects_templates_and_handles_retry() {
        // 1. Numeric selection (2 -> wasm-plugin)
        let r1 = run_cli(&["demo"], Some("2\n"));
        assert_eq!(r1.code, 0, "output: {}", r1.output);
        assert!(r1.stdout.contains("Select a template:"));
        assert!(r1.stdout.contains("rust-app"));
        assert!(r1.stdout.contains("wasm-plugin"));
        assert!(r1.cwd.join("demo/src/lib.rs").exists());
        assert!(r1.cwd.join("demo/cordis.yml").exists());
        assert!(r1.stdout.contains("  cordis dev"));
        assert!(r1.stdout.contains("  cordis build"));
        assert!(r1.stdout.contains("  cordis run"));

        // 2. Invalid input followed by valid template name (rust-app)
        let r2 = run_cli(&["my-app"], Some("unknown\nrust-app\n"));
        assert_eq!(r2.code, 0, "output: {}", r2.output);
        assert!(r2.stderr.contains("Invalid template selection"));
        assert!(r2.cwd.join("my-app/src/main.rs").exists());
        assert!(r2.stdout.contains("  cargo run"));

        // 3. Empty Enter defaults to rust-app
        let r3 = run_cli(&["srv"], Some("\n"));
        assert_eq!(r3.code, 0, "output: {}", r3.output);
        assert!(r3.cwd.join("srv/src/main.rs").exists());
        assert!(r3.stdout.contains("  cargo run"));
      }

      #[test]
      fn interactive_template_picker_lists_and_selects_builtin_templates() {
        let r_rust = run_cli(&["rust-demo"], Some("1\n"));
        assert_eq!(r_rust.code, 0, "output: {}", r_rust.output);
        assert!(r_rust.stdout.contains("[1-2 or name]"), "interactive picker prompt must show [1-2 or name]:\n{}", r_rust.stdout);
        for expected in ["rust-app", "wasm-plugin"] {
          assert!(r_rust.stdout.contains(expected), "interactive picker must list {expected}:\n{}", r_rust.stdout);
        }
        assert!(r_rust.cwd.join("rust-demo/src/main.rs").exists());

        let r_wasm = run_cli(&["wasm-demo"], Some("2\n"));
        assert_eq!(r_wasm.code, 0, "output: {}", r_wasm.output);
        assert!(r_wasm.cwd.join("wasm-demo/src/lib.rs").exists());
        assert!(r_wasm.cwd.join("wasm-demo/cordis.yml").exists());
      }

      #[test]
      fn interactive_non_empty_dot_refuses_remove_with_ancestor_error_and_allows_ignore() {
        let cwd_remove = TempDir::new("interactive-dot-remove-cli");
        std::fs::write(cwd_remove.join("keep.txt"), "safe").unwrap();
        let r_remove = run_cli_with(CliRunOptions { cwd: &cwd_remove, args: &[".", "--template", "rust-app"], stdin_data: Some("2\n"), extra_env: &[] });
        assert_eq!(r_remove.code, 1, "output: {}", r_remove.output);
        assert!(r_remove.stderr.contains("refusing ancestor directory"), "expected ancestor error, got stderr: {}", r_remove.stderr);
        assert_eq!(std::fs::read_to_string(cwd_remove.join("keep.txt")).unwrap(), "safe");
        assert!(!cwd_remove.join("Cargo.toml").exists());

        let cwd_ignore = TempDir::new("interactive-dot-ignore-cli");
        std::fs::write(cwd_ignore.join("keep.txt"), "safe").unwrap();
        let r_ignore = run_cli_with(CliRunOptions { cwd: &cwd_ignore, args: &[".", "--template", "rust-app"], stdin_data: Some("3\n"), extra_env: &[] });
        assert_eq!(r_ignore.code, 0, "output: {}", r_ignore.output);
        assert_eq!(std::fs::read_to_string(cwd_ignore.join("keep.txt")).unwrap(), "safe");
        assert!(cwd_ignore.join("Cargo.toml").is_file());
      }
    }

    mod templates_and_api {
      use cordis_cli::cli::scaffold::{CreateArgs, to_valid_cargo_name, validate_template_rel_path};
      use cordis_cli::{ScaffoldOptions, run_scaffold_with_args};

      use super::harness::{TempDir, run_cli};

      #[test]
      fn scaffolds_rust_app_default_and_wasm_plugin_offline() {
        // 1. Default template with --yes creates rust-app offline with runnable cordis.yml
        let r1 = run_cli(&["demo", "--yes"], None);
        assert_eq!(r1.code, 0, "output: {}", r1.output);
        let cargo1 = std::fs::read_to_string(r1.cwd.join("demo/Cargo.toml")).unwrap();
        let main1 = std::fs::read_to_string(r1.cwd.join("demo/src/main.rs")).unwrap();
        let tc1 = std::fs::read_to_string(r1.cwd.join("demo/rust-toolchain.toml")).unwrap();
        let yml1 = std::fs::read_to_string(r1.cwd.join("demo/cordis.yml")).unwrap();
        assert!(cargo1.contains("resolver = \"3\""));
        assert!(cargo1.contains("name = \"demo\""));
        assert!(cargo1.contains("edition = \"2024\""));
        assert!(cargo1.contains("rust-version = \"1.100.1\""));
        assert!(cargo1.contains("cordis-core"));
        assert!(cargo1.contains("cordis-server"));
        assert!(cargo1.contains("ntex"));
        assert!(cargo1.contains("tokio"));
        assert!(cargo1.contains("serde"));
        assert!(cargo1.contains("futures-util"));
        assert!(cargo1.contains("postcard"));
        assert!(cargo1.contains("unsafe_code = \"forbid\""));
        assert!(cargo1.contains("overflow-checks = true"));
        assert!(cargo1.contains("panic = \"unwind\""));
        assert!(!cargo1.contains("regex"));
        assert!(main1.contains("#![forbid(unsafe_code)]"));
        assert!(main1.contains("cordis_core"));
        assert!(main1.contains("cordis_server"));
        assert!(main1.contains("POSTCARD_CONTENT_TYPE"));
        assert!(main1.contains("demo"));
        assert!(tc1.contains("1.100.1"));
        assert!(yml1.contains("demo"));
        assert!(yml1.contains("[]"));
        assert!(!r1.cwd.join("demo/package.json").exists());
        assert!(!r1.cwd.join("demo/.yarn").exists());
        assert!(r1.stdout.contains("  cd demo"));
        assert!(r1.stdout.contains("  cargo check"));
        assert!(r1.stdout.contains("  cargo test"));
        assert!(r1.stdout.contains("  cargo run"));
        assert!(r1.stdout.contains("  cordis check"));
        assert!(r1.stdout.contains("  cordis doctor"));
        assert!(r1.stdout.contains("  cordis run"));

        // 2. Explicit --template rust-app
        let r_explicit = run_cli(&["my-svc", "--template", "rust-app", "--yes"], None);
        assert_eq!(r_explicit.code, 0, "output: {}", r_explicit.output);
        assert!(r_explicit.cwd.join("my-svc/Cargo.toml").exists());
        assert!(r_explicit.cwd.join("my-svc/src/main.rs").exists());
        assert!(r_explicit.cwd.join("my-svc/cordis.yml").exists());

        // 3. Explicit --template wasm-plugin (Wasmtime Component Model via cordis-package-sdk)
        let r2 = run_cli(&["my-plugin", "--template", "wasm-plugin", "--yes"], None);
        assert_eq!(r2.code, 0, "output: {}", r2.output);
        let cargo2 = std::fs::read_to_string(r2.cwd.join("my-plugin/Cargo.toml")).unwrap();
        let lib2 = std::fs::read_to_string(r2.cwd.join("my-plugin/src/lib.rs")).unwrap();
        let tc2 = std::fs::read_to_string(r2.cwd.join("my-plugin/rust-toolchain.toml")).unwrap();
        let yml2 = std::fs::read_to_string(r2.cwd.join("my-plugin/cordis.yml")).unwrap();
        let readme2 = std::fs::read_to_string(r2.cwd.join("my-plugin/README.md")).unwrap();
        assert!(cargo2.contains("resolver = \"3\""));
        assert!(cargo2.contains("name = \"my-plugin\""));
        assert!(cargo2.contains("edition = \"2024\""));
        assert!(cargo2.contains("rust-version = \"1.100.1\""));
        assert!(cargo2.contains("cdylib"));
        assert!(cargo2.contains("cordis-package-sdk"));
        assert!(cargo2.contains("serde"));
        assert!(cargo2.contains("postcard"));
        assert!(cargo2.contains("unsafe_code = \"forbid\""));
        assert!(cargo2.contains("overflow-checks = true"));
        assert!(!cargo2.contains("regex"));
        assert!(lib2.contains("#![forbid(unsafe_code)]"));
        assert!(lib2.contains("CordisPlugin"));
        assert!(lib2.contains("export_plugin!"));
        assert!(lib2.contains("postcard::from_bytes"));
        assert!(lib2.contains("my-plugin"));
        assert!(r2.cwd.join("my-plugin/tests/plugin_tests.rs").is_file());
        assert!(tc2.contains("wasm32-wasip2"));
        assert!(yml2.contains("- id: my-plugin"));
        assert!(yml2.contains("name: ./target/wasm32-wasip2/release/my_plugin.wasm"));
        assert!(yml2.contains("source: ."));
        assert!(yml2.contains("toolchain: rust"));
        assert!(yml2.contains("profile: standard"));
        assert!(yml2.contains("cordis dev"));
        assert!(yml2.contains("cordis build"));
        assert!(yml2.contains("cordis keygen"));
        assert!(yml2.contains("cordis build --release --sign-key ./cordis.ml-dsa-65.sk"));
        assert!(yml2.contains("cordis run --trust-key ./cordis.ml-dsa-65.pk"));
        assert!(!yml2.contains("./cordis.key"));
        assert!(!yml2.contains("./cordis.pub"));
        assert!(readme2.contains("cordis dev"));
        assert!(readme2.contains("cordis build"));
        assert!(readme2.contains("cordis keygen"));
        assert!(readme2.contains("cordis build --release --sign-key ./cordis.ml-dsa-65.sk"));
        assert!(readme2.contains("cordis run --trust-key ./cordis.ml-dsa-65.pk"));
        assert!(!readme2.contains("./cordis.key"));
        assert!(!readme2.contains("./cordis.pub"));
        assert!(readme2.contains("cordis check"));
        assert!(readme2.contains("cordis doctor"));
        assert!(readme2.contains("cargo test"));
        for content in [&cargo2, &lib2, &tc2, &yml2, &readme2] {
          for forbidden in ["wasm-bindgen", "wasm_bindgen", "js-sys", "serde-wasm-bindgen"] {
            assert!(!content.contains(forbidden), "wasm-plugin must not contain {forbidden}:\n{content}");
          }
        }
        assert!(!r2.cwd.join("my-plugin/package.json").exists());
        assert!(r2.stdout.contains("  cd my-plugin"));
        assert!(r2.stdout.contains("  cargo test"));
        assert!(r2.stdout.contains("  cordis dev"));
        assert!(r2.stdout.contains("  cordis build --release --sign-key ./cordis.ml-dsa-65.sk"));
        assert!(!r2.stdout.contains("  cargo build --target wasm32-wasip2 --release"));
        assert!(r2.stdout.contains("  cordis check"));
        assert!(r2.stdout.contains("  cordis doctor"));
        assert!(r2.stdout.contains("  cordis run --trust-key ./cordis.ml-dsa-65.pk"));
        assert!(r2.stdout.contains("  cordis run --wasm ./target/wasm32-wasip2/release/my_plugin.wasm --trust-key ./cordis.ml-dsa-65.pk"));
        assert!(!r2.stdout.contains("./cordis.key"));
        assert!(!r2.stdout.contains("./cordis.pub"));
      }

      #[test]
      fn public_helpers_and_postcard_round_trip() {
        assert_eq!(to_valid_cargo_name("My App!"), "my-app");
        assert!(validate_template_rel_path(".GIT/config").is_err());

        let opts = ScaffoldOptions::default();
        assert_eq!(opts.template, "rust-app");
        let bytes = postcard::to_allocvec(&opts).unwrap();
        assert_eq!(postcard::from_bytes::<ScaffoldOptions>(&bytes).unwrap(), opts);

        let args = CreateArgs { dry_run: true, forced: true, template: Some("wasm-plugin".into()), yes: true, project: Some("demo".into()), ..Default::default() };
        let arg_bytes = postcard::to_allocvec(&args).unwrap();
        assert_eq!(postcard::from_bytes::<CreateArgs>(&arg_bytes).unwrap(), args);
      }

      #[test]
      fn rejects_removed_legacy_and_unknown_templates() {
        for template in ["wasm-plugin-c", "wasm-plugin-cpp", "wasm-plugin-go", "wasm-plugin-python", "wasm-plugin-js", "wasm-plugin-ts", "wasm-plugin-ruby"] {
          let rejected = run_cli(&["legacy-demo", "--template", template, "--yes"], None);
          assert_eq!(rejected.code, 2, "unsupported template {template} must fail with syntax exit code 2: {}", rejected.output);
          assert!(rejected.stderr.contains("rust-app, wasm-plugin"), "expected allowed template choices for {template}, got: {}", rejected.stderr);
        }
      }

      #[test]
      fn run_scaffold_with_args_executes_pre_parsed_args_directly() {
        let cwd = TempDir::new("with-args");

        // 1. Named rust-app project
        let code =
          run_scaffold_with_args(ScaffoldOptions::default(), CreateArgs { project: Some("lib-app".to_string()), template: Some("rust-app".to_string()), yes: true, ..Default::default() }, &cwd);
        assert_eq!(code, 0);
        assert!(cwd.join("lib-app/Cargo.toml").is_file());
        assert!(cwd.join("lib-app/cordis.yml").is_file());

        // 2. Dry-run does not create directory on disk
        let code = run_scaffold_with_args(
          ScaffoldOptions::default(),
          CreateArgs { project: Some("dry-only".to_string()), template: Some("wasm-plugin".to_string()), dry_run: true, yes: true, ..Default::default() },
          &cwd,
        );
        assert_eq!(code, 0);
        assert!(!cwd.join("dry-only").exists());

        // 3. In-place `.` with only `.git` succeeds and preserves `.git`
        let inplace = TempDir::new("with-args-inplace");
        std::fs::create_dir_all(inplace.join(".git")).unwrap();
        std::fs::write(inplace.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        let code =
          run_scaffold_with_args(ScaffoldOptions::default(), CreateArgs { project: Some(".".to_string()), template: Some("wasm-plugin".to_string()), yes: true, ..Default::default() }, &inplace);
        assert_eq!(code, 0);
        assert!(inplace.join("Cargo.toml").is_file());
        assert!(inplace.join("wit/cordis-plugin.wit").is_file());
        assert!(inplace.join(".git/HEAD").is_file());

        // 4. Forced overwrite of non-empty sibling clears stale files while preserving `.git`
        let sibling = cwd.join("existing-plugin");
        std::fs::create_dir_all(sibling.join(".git")).unwrap();
        std::fs::write(sibling.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(sibling.join("old.txt"), "stale").unwrap();
        let code = run_scaffold_with_args(
          ScaffoldOptions::default(),
          CreateArgs { project: Some("existing-plugin".to_string()), template: Some("wasm-plugin".to_string()), forced: true, yes: true, ..Default::default() },
          &cwd,
        );
        assert_eq!(code, 0);
        assert!(sibling.join("Cargo.toml").is_file());
        assert!(sibling.join(".git/HEAD").is_file());
        assert!(!sibling.join("old.txt").exists());

        // 5. Invalid template returns non-zero exit code
        let code =
          run_scaffold_with_args(ScaffoldOptions::default(), CreateArgs { project: Some("bad-tpl".to_string()), template: Some("not-a-template".to_string()), yes: true, ..Default::default() }, &cwd);
        assert_eq!(code, 1);
        assert!(!cwd.join("bad-tpl").exists());
      }
    }
  }

  mod templates {
    use std::path::PathBuf;

    use cordis_cli::cli::scaffold::{
      BUILTIN_TEMPLATES, BuiltinTemplate, CANONICAL_CORDIS_PLUGIN_WIT, SUPPORTED_TEMPLATE_NAMES, format_unknown_template_error, to_valid_cargo_name, validate_template_rel_path,
    };

    #[test]
    fn builtin_template_lookup_and_metadata() {
      assert_eq!(BUILTIN_TEMPLATES.len(), 2);
      assert_eq!(BuiltinTemplate::from_name("rust-app"), Some(BuiltinTemplate::RustApp));
      assert_eq!(BuiltinTemplate::from_name("wasm-plugin"), Some(BuiltinTemplate::WasmPlugin));
      for removed in ["wasm-plugin-c", "wasm-plugin-cpp", "wasm-plugin-go", "wasm-plugin-python", "wasm-plugin-js", "wasm-plugin-ts"] {
        assert_eq!(BuiltinTemplate::from_name(removed), None, "legacy template {removed} should be removed");
      }
      assert_eq!(BuiltinTemplate::from_name("@cordisjs/boilerplate"), None);
      assert_eq!(BuiltinTemplate::from_name("ts-app"), None);
      assert_eq!(BuiltinTemplate::from_name(""), None);

      for &tpl in BUILTIN_TEMPLATES {
        assert_eq!(BuiltinTemplate::from_name(tpl.name()), Some(tpl));
        assert!(SUPPORTED_TEMPLATE_NAMES.contains(tpl.name()));
        assert!(!tpl.description().is_empty());
        assert!(!tpl.files().is_empty());
        for file in tpl.files() {
          assert!(validate_template_rel_path(file.path).is_ok(), "embedded path must be safe: {}", file.path);
        }
      }
    }

    #[test]
    fn cargo_name_sanitization() {
      assert_eq!(to_valid_cargo_name("demo"), "demo");
      assert_eq!(to_valid_cargo_name("my-app"), "my-app");
      assert_eq!(to_valid_cargo_name("My App!"), "my-app");
      assert_eq!(to_valid_cargo_name("123app"), "cordis-123app");
      assert_eq!(to_valid_cargo_name("___"), "cordis-app");
      assert_eq!(to_valid_cargo_name(""), "cordis-app");
    }

    #[test]
    fn rejects_unsafe_template_paths_including_case_insensitive_git() {
      for bad in [
        "", "../escape.txt", "a/../../escape.txt", "/etc/passwd", "src\\main.rs", "src/main.rs\0", ".git/HEAD", ".git", ".GIT/config", ".Git/hooks/post-checkout", "nested/.git/HEAD",
        "nested/.GIT/config",
      ] {
        assert!(validate_template_rel_path(bad).is_err(), "expected unsafe path rejection for: {bad:?}");
      }
      assert_eq!(validate_template_rel_path("src/main.rs").unwrap(), PathBuf::from("src/main.rs"));
    }

    #[test]
    fn builtin_template_postcard_round_trip() {
      for &tpl in BUILTIN_TEMPLATES {
        let bytes = postcard::to_allocvec(&tpl).unwrap();
        let decoded: BuiltinTemplate = postcard::from_bytes(&bytes).unwrap();
        assert_eq!(decoded, tpl);
      }
    }

    #[test]
    fn templates_include_cordis_yml_native_rust_app_and_component_model_wasm_plugin() {
      for &tpl in BUILTIN_TEMPLATES {
        assert!(tpl.files().iter().any(|f| f.path == "cordis.yml"), "template {} must include cordis.yml", tpl.name());
        let gitignore = tpl.files().iter().find(|f| f.path == ".gitignore").unwrap_or_else(|| panic!("template {} must include .gitignore", tpl.name())).contents;
        let ignores_secret_key = gitignore.lines().any(|line| matches!(line.trim(), "*.ml-dsa-65.sk" | "*.sk" | "cordis.ml-dsa-65.sk"));
        assert!(ignores_secret_key, "template {} .gitignore must ignore *.ml-dsa-65.sk:\n{gitignore}", tpl.name());
      }

      for tpl in [BuiltinTemplate::RustApp, BuiltinTemplate::WasmPlugin] {
        let gitignore = tpl.files().iter().find(|f| f.path == ".gitignore").unwrap().contents;
        assert!(gitignore.lines().any(|l| l.trim() == "*.ml-dsa-65.sk"), "{} .gitignore must include *.ml-dsa-65.sk", tpl.name());
        assert!(gitignore.lines().any(|l| l.trim() == "*.wasm.sig"), "{} .gitignore must include *.wasm.sig", tpl.name());
      }

      let rust_desc = BuiltinTemplate::RustApp.description();
      for token in ["cordis-core", "cordis-server", "ntex", "tokio", "serde", "futures-util", "postcard"] {
        assert!(rust_desc.contains(token), "rust-app description must mention {token}: {rust_desc}");
      }

      let wasm_desc = BuiltinTemplate::WasmPlugin.description();
      for token in ["cordis:plugin@1.0.0", "cordis-package-sdk", "wasm32-wasip2", "postcard"] {
        assert!(wasm_desc.contains(token), "wasm-plugin description must mention {token}: {wasm_desc}");
      }

      let rust_cargo = BuiltinTemplate::RustApp.files().iter().find(|f| f.path == "Cargo.toml").expect("rust-app Cargo.toml").contents;
      assert!(rust_cargo.contains("resolver = \"3\""));
      assert!(rust_cargo.contains("edition = \"2024\""));
      assert!(rust_cargo.contains("rust-version = \"1.100.1\""));
      assert!(rust_cargo.contains("cordis-core"));
      assert!(rust_cargo.contains("cordis-server"));
      assert!(!rust_cargo.contains("regex"));

      let wasm_cargo = BuiltinTemplate::WasmPlugin.files().iter().find(|f| f.path == "Cargo.toml").expect("wasm-plugin Cargo.toml").contents;
      assert!(wasm_cargo.contains("resolver = \"3\""));
      assert!(wasm_cargo.contains("edition = \"2024\""));
      assert!(wasm_cargo.contains("rust-version = \"1.100.1\""));

      let wasm_lib = BuiltinTemplate::WasmPlugin.files().iter().find(|f| f.path == "src/lib.rs").expect("wasm-plugin src/lib.rs").contents;
      assert!(!wasm_lib.contains("#[cfg(test)]"), "wasm-plugin src/lib.rs must keep tests isolated in tests/");
      let wasm_tests = BuiltinTemplate::WasmPlugin.files().iter().find(|f| f.path == "tests/plugin_tests.rs").expect("wasm-plugin must include tests/plugin_tests.rs").contents;
      assert!(wasm_tests.contains("#[test]"), "wasm-plugin tests/plugin_tests.rs must contain unit tests");

      let wasm_yml = BuiltinTemplate::WasmPlugin.files().iter().find(|f| f.path == "cordis.yml").expect("wasm-plugin cordis.yml").contents;
      assert!(wasm_yml.contains("source: ."));
      assert!(wasm_yml.contains("toolchain: rust"));
      assert!(wasm_yml.contains("profile: standard"));
      assert!(wasm_yml.contains("cordis dev"));
      assert!(wasm_yml.contains("cordis build"));
      assert!(wasm_yml.contains("cordis check"));
      assert!(wasm_yml.contains("cordis doctor"));
      assert!(wasm_yml.contains("cargo test"));
      assert!(wasm_yml.contains("./cordis.ml-dsa-65.sk"));
      assert!(wasm_yml.contains("./cordis.ml-dsa-65.pk"));
      assert!(!wasm_yml.contains("./cordis.key"));
      assert!(!wasm_yml.contains("./cordis.pub"));

      let wasm_readme = BuiltinTemplate::WasmPlugin.files().iter().find(|f| f.path == "README.md").expect("wasm-plugin README.md").contents;
      assert!(wasm_readme.contains("cordis dev"));
      assert!(wasm_readme.contains("cordis build"));
      assert!(wasm_readme.contains("cordis check"));
      assert!(wasm_readme.contains("cordis doctor"));
      assert!(wasm_readme.contains("cargo test"));
      assert!(wasm_readme.contains("./cordis.ml-dsa-65.sk"));
      assert!(wasm_readme.contains("./cordis.ml-dsa-65.pk"));
      assert!(!wasm_readme.contains("./cordis.key"));
      assert!(!wasm_readme.contains("./cordis.pub"));

      let rust_main = BuiltinTemplate::RustApp.files().iter().find(|f| f.path == "src/main.rs").expect("rust-app src/main.rs").contents;
      assert!(rust_main.contains("cordis_core"));
      assert!(rust_main.contains("cordis_server"));
      assert!(rust_main.contains("POSTCARD_CONTENT_TYPE"));

      assert!(CANONICAL_CORDIS_PLUGIN_WIT.contains("package cordis:plugin@1.0.0;"));

      let wasm_templates: &[(BuiltinTemplate, &str, &str)] = &[(BuiltinTemplate::WasmPlugin, "rust", "standard")];

      for &(tpl, expected_toolchain, expected_profile) in wasm_templates {
        assert!(tpl.description().contains("cordis:plugin@1.0.0"), "{} description must mention cordis:plugin@1.0.0: {}", tpl.name(), tpl.description());

        let wit_file = tpl.files().iter().find(|f| f.path == "wit/cordis-plugin.wit").unwrap_or_else(|| panic!("{} must embed wit/cordis-plugin.wit", tpl.name()));
        assert_eq!(wit_file.contents, CANONICAL_CORDIS_PLUGIN_WIT, "{} wit/cordis-plugin.wit must match crates/cordis-package-wasm/wit/plugin.wit", tpl.name());

        let yml = tpl.files().iter().find(|f| f.path == "cordis.yml").unwrap_or_else(|| panic!("{} must include cordis.yml", tpl.name())).contents;
        assert!(yml.contains("source: ."), "{} cordis.yml must set source: .", tpl.name());
        assert!(yml.contains(&format!("toolchain: {expected_toolchain}")), "{} cordis.yml must set toolchain: {expected_toolchain}", tpl.name());
        assert!(yml.contains(&format!("profile: {expected_profile}")), "{} cordis.yml must set profile: {expected_profile}", tpl.name());
        assert!(yml.contains("allowed_provides: [{{project_name}}]"), "{} cordis.yml must declare allowed_provides: [{{{{project_name}}}}]", tpl.name());
        assert!(yml.contains("allowed_events: [lifecycle:disposed]"), "{} cordis.yml must declare allowed_events: [lifecycle:disposed]", tpl.name());

        for file in tpl.files() {
          for forbidden in
            ["wasm-bindgen", "wasm_bindgen", "js-sys", "serde-wasm-bindgen", "cordis:plugin@0.1.0", "decode_plugin_config", "decodePluginConfig", "TestHarness", "cordis_package_sdk::testing"]
          {
            assert!(!file.contents.contains(forbidden), "{} file {} must not reference {forbidden}", tpl.name(), file.path);
          }
        }
      }
    }

    #[test]
    fn suggests_closest_template_on_typo_and_omits_for_unrelated() {
      for (input, expected) in [("rustapp", "rust-app"), ("rsut-app", "rust-app"), ("wasmplugin", "wasm-plugin"), ("wasm-plguin", "wasm-plugin")] {
        let err = format_unknown_template_error(input);
        assert!(err.contains(&format!("Did you mean \"{expected}\"?")), "expected template suggestion {expected:?} for {input:?}, got: {err}");
        assert!(err.contains(SUPPORTED_TEMPLATE_NAMES), "expected supported templates list for {input:?}, got: {err}");
      }

      for unrelated in ["@cordisjs/boilerplate", "python-cli", "foobar"] {
        let err = format_unknown_template_error(unrelated);
        assert!(!err.contains("Did you mean"), "unexpected noisy template suggestion for {unrelated:?}: {err}");
        assert!(err.contains(SUPPORTED_TEMPLATE_NAMES));
      }
    }
  }

  #[cfg(not(target_arch = "wasm32"))]
  mod unit {
    use std::io::Cursor;
    use std::path::Path;

    use cordis_cli::cli::scaffold::{BuiltinTemplate, CreateArgs, TargetState, ensure_safe_overwrite_target, prepare_dir, run_scaffold_with_args_reader, write_template_files};
    use cordis_cli::{ScaffoldOptions, run_scaffold_with_args};

    use crate::common::TempDir;

    #[test]
    fn stdin_eof_exits_nonzero_and_leaves_no_partial_dir() {
      let cwd = TempDir::new("eof-project-name");
      let mut empty = Cursor::new(Vec::<u8>::new());
      let code = run_scaffold_with_args_reader(ScaffoldOptions::default(), CreateArgs::default(), &cwd, &mut empty);
      assert_eq!(code, 1);
      assert!(std::fs::read_dir(&cwd).unwrap().next().is_none());

      let cwd2 = TempDir::new("eof-template-picker");
      let mut empty2 = Cursor::new(Vec::<u8>::new());
      let code2 = run_scaffold_with_args_reader(ScaffoldOptions::default(), CreateArgs { project: Some("demo".to_string()), ..Default::default() }, &cwd2, &mut empty2);
      assert_eq!(code2, 1);
      assert!(!cwd2.join("demo").exists());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_preexisting_symlinked_parent_directory() {
      use std::os::unix::fs::symlink;

      let base = TempDir::new("symlink-parent");
      let outside = base.join("outside");
      let target = base.join("app");
      std::fs::create_dir_all(&outside).unwrap();
      std::fs::create_dir_all(&target).unwrap();
      symlink(&outside, target.join("src")).unwrap();

      let err = write_template_files(&target, "app", BuiltinTemplate::RustApp, false).unwrap_err();
      assert!(err.contains("symlinked directory"), "expected symlink rejection, got: {err}");
      assert!(!outside.join("main.rs").exists());
      assert!(!target.join("Cargo.toml").exists());
    }

    #[test]
    fn ensure_safe_overwrite_target_blocks_cwd_and_ancestors_and_allows_siblings() {
      let base = TempDir::new("overwrite-ancestry");
      let app = base.join("app");
      let app2 = base.join("app2");
      let nested = app.join("nested");
      let child = nested.join("child");
      std::fs::create_dir_all(&child).unwrap();
      std::fs::create_dir_all(&app2).unwrap();

      // Current working directory and ancestors must be rejected.
      assert!(ensure_safe_overwrite_target(&nested, &nested, ".").is_err());
      assert!(ensure_safe_overwrite_target(&nested.join(".."), &nested, "..").is_err());
      assert!(ensure_safe_overwrite_target(&app, &nested, "app").is_err());
      assert!(ensure_safe_overwrite_target(&base, &nested, "base").is_err());

      #[cfg(unix)]
      {
        let err = ensure_safe_overwrite_target(Path::new("/"), &nested, "/").unwrap_err();
        assert!(err.contains("ancestor directory"), "got: {err}");
      }

      // Fail closed when canonicalization returns an I/O error.
      let missing = base.join("does-not-exist");
      assert!(ensure_safe_overwrite_target(&missing, &nested, "does-not-exist").is_err());
      assert!(ensure_safe_overwrite_target(&child, &missing, "child").is_err());

      // Child and sibling directories (including shared-prefix sibling `/tmp/.../app` vs `app2`) are allowed.
      assert!(ensure_safe_overwrite_target(&child, &nested, "child").is_ok());
      assert!(ensure_safe_overwrite_target(&app, &app2, "app").is_ok());
      assert!(ensure_safe_overwrite_target(&app2, &app, "app2").is_ok());

      // Defense in depth: prepare_dir refuses to wipe cwd even if called directly.
      std::fs::write(nested.join("keep.txt"), "safe").unwrap();
      let err = prepare_dir(&nested, &nested, ".", &TargetState::NonEmptyDir, false).unwrap_err();
      assert!(err.contains("ancestor directory"), "got: {err}");
      assert_eq!(std::fs::read_to_string(nested.join("keep.txt")).unwrap(), "safe");
    }

    #[cfg(unix)]
    #[test]
    fn ensure_safe_overwrite_target_resolves_symlinked_cwd_and_parent() {
      use std::os::unix::fs::symlink;

      let base = TempDir::new("overwrite-symlink-ancestry");
      let real_parent = base.join("real");
      let real_sub = real_parent.join("sub");
      let linked_parent = base.join("linked");
      std::fs::create_dir_all(&real_sub).unwrap();
      symlink(&real_parent, &linked_parent).unwrap();

      let symlinked_cwd = linked_parent.join("sub");
      assert!(ensure_safe_overwrite_target(&real_sub, &symlinked_cwd, "sub").is_err());
      assert!(ensure_safe_overwrite_target(&real_parent, &symlinked_cwd, "real").is_err());
    }

    #[test]
    fn ignore_existing_scaffolds_into_non_empty_cwd_preserving_existing_files() {
      let cwd = TempDir::new("ignore-existing-dot");
      std::fs::create_dir_all(cwd.join(".git")).unwrap();
      std::fs::write(cwd.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
      std::fs::write(cwd.join("keep.txt"), "user-file").unwrap();
      std::fs::write(cwd.join("Cargo.toml"), "# custom cargo manifest\n").unwrap();

      let code =
        run_scaffold_with_args(ScaffoldOptions::default(), CreateArgs { project: Some(".".to_string()), template: Some("rust-app".to_string()), ignore_existing: true, ..Default::default() }, &cwd);
      assert_eq!(code, 0);
      assert_eq!(std::fs::read_to_string(cwd.join("Cargo.toml")).unwrap(), "# custom cargo manifest\n");
      assert_eq!(std::fs::read_to_string(cwd.join("keep.txt")).unwrap(), "user-file");
      assert_eq!(std::fs::read_to_string(cwd.join(".git/HEAD")).unwrap(), "ref: refs/heads/main\n");
      assert!(cwd.join("src/main.rs").is_file());
      assert!(cwd.join("cordis.yml").is_file());
      assert!(cwd.join("rust-toolchain.toml").is_file());
      assert!(cwd.join("README.md").is_file());
    }

    #[test]
    fn interactive_non_empty_prompt_supports_ignore_retry_and_cancel() {
      // 0a. Interactive Cancel (`1`) on non-empty `.` (`root == cwd`) exits cleanly without writing files.
      let dot_cancel = TempDir::new("interactive-dot-cancel");
      std::fs::write(dot_cancel.join("Cargo.toml"), "# keep me\n").unwrap();
      let mut dot_cancel_input = Cursor::new(b"1\n".to_vec());
      let dot_cancel_code = run_scaffold_with_args_reader(
        ScaffoldOptions::default(),
        CreateArgs { project: Some(".".to_string()), template: Some("rust-app".to_string()), ..Default::default() },
        &dot_cancel,
        &mut dot_cancel_input,
      );
      assert_eq!(dot_cancel_code, 0);
      assert!(dot_cancel_input.position() > 0, "must read interactive choice");
      assert_eq!(std::fs::read_to_string(dot_cancel.join("Cargo.toml")).unwrap(), "# keep me\n");
      assert!(!dot_cancel.join("src/main.rs").exists());

      // 0b. Interactive Ignore (`3`) on non-empty `.` (`root == cwd`) scaffolds non-destructively.
      let dot_ignore = TempDir::new("interactive-dot-ignore");
      std::fs::write(dot_ignore.join("Cargo.toml"), "# keep me\n").unwrap();
      let mut dot_ignore_input = Cursor::new(b"3\n".to_vec());
      let dot_ignore_code = run_scaffold_with_args_reader(
        ScaffoldOptions::default(),
        CreateArgs { project: Some(".".to_string()), template: Some("rust-app".to_string()), ..Default::default() },
        &dot_ignore,
        &mut dot_ignore_input,
      );
      assert_eq!(dot_ignore_code, 0);
      assert_eq!(std::fs::read_to_string(dot_ignore.join("Cargo.toml")).unwrap(), "# keep me\n");
      assert!(dot_ignore.join("src/main.rs").is_file());
      assert!(dot_ignore.join("cordis.yml").is_file());

      // 0c. Interactive Remove (`2`) on non-empty `.` (`root == cwd`) is refused and preserves existing files.
      let dot_remove = TempDir::new("interactive-dot-remove");
      std::fs::write(dot_remove.join("Cargo.toml"), "# keep me\n").unwrap();
      let mut dot_remove_input = Cursor::new(b"2\n".to_vec());
      let dot_remove_code = run_scaffold_with_args_reader(
        ScaffoldOptions::default(),
        CreateArgs { project: Some(".".to_string()), template: Some("rust-app".to_string()), ..Default::default() },
        &dot_remove,
        &mut dot_remove_input,
      );
      assert_eq!(dot_remove_code, 1);
      assert!(dot_remove_input.position() > 0, "must read interactive choice before refusing removal");
      assert_eq!(std::fs::read_to_string(dot_remove.join("Cargo.toml")).unwrap(), "# keep me\n");
      assert!(!dot_remove.join("src/main.rs").exists());

      // 1. Selecting option 3 ("Ignore files and continue") on a non-empty sibling succeeds non-destructively.
      let cwd = TempDir::new("interactive-ignore-sibling");
      let target = cwd.join("existing-app");
      std::fs::create_dir_all(&target).unwrap();
      std::fs::write(target.join("Cargo.toml"), "# keep me\n").unwrap();
      std::fs::write(target.join("notes.txt"), "do not delete").unwrap();

      let mut input = Cursor::new(b"3\n".to_vec());
      let code = run_scaffold_with_args_reader(
        ScaffoldOptions::default(),
        CreateArgs { project: Some("existing-app".to_string()), template: Some("rust-app".to_string()), ..Default::default() },
        &cwd,
        &mut input,
      );
      assert_eq!(code, 0);
      assert_eq!(std::fs::read_to_string(target.join("Cargo.toml")).unwrap(), "# keep me\n");
      assert_eq!(std::fs::read_to_string(target.join("notes.txt")).unwrap(), "do not delete");
      assert!(target.join("src/main.rs").is_file());
      assert!(target.join("cordis.yml").is_file());

      // 2. Invalid choice retries and keyword "ignore" succeeds.
      let cwd_retry = TempDir::new("interactive-ignore-retry");
      std::fs::create_dir_all(cwd_retry.join("demo")).unwrap();
      std::fs::write(cwd_retry.join("demo/existing.txt"), "safe").unwrap();
      let mut input_retry = Cursor::new(b"9\nignore\n".to_vec());
      let code_retry = run_scaffold_with_args_reader(
        ScaffoldOptions::default(),
        CreateArgs { project: Some("demo".to_string()), template: Some("rust-app".to_string()), ..Default::default() },
        &cwd_retry,
        &mut input_retry,
      );
      assert_eq!(code_retry, 0);
      assert_eq!(std::fs::read_to_string(cwd_retry.join("demo/existing.txt")).unwrap(), "safe");
      assert!(cwd_retry.join("demo/Cargo.toml").is_file());

      // 3. Selecting option 1 (or empty Enter) cancels cleanly without writing files.
      let cwd_cancel = TempDir::new("interactive-cancel");
      let cancel_target = cwd_cancel.join("cancel-app");
      std::fs::create_dir_all(&cancel_target).unwrap();
      std::fs::write(cancel_target.join("keep.txt"), "still-here").unwrap();
      let mut input_cancel = Cursor::new(b"\n".to_vec());
      let code_cancel = run_scaffold_with_args_reader(
        ScaffoldOptions::default(),
        CreateArgs { project: Some("cancel-app".to_string()), template: Some("rust-app".to_string()), ..Default::default() },
        &cwd_cancel,
        &mut input_cancel,
      );
      assert_eq!(code_cancel, 0);
      assert_eq!(std::fs::read_to_string(cancel_target.join("keep.txt")).unwrap(), "still-here");
      assert!(!cancel_target.join("Cargo.toml").exists());
    }

    #[test]
    fn dry_run_and_yes_errors_reflect_ignore_existing_mode() {
      let cwd = TempDir::new("dry-run-ignore-existing");
      std::fs::write(cwd.join("existing.txt"), "keep").unwrap();

      // 1. dry_run + ignore_existing on non-empty `.` succeeds and leaves disk untouched.
      let code = run_scaffold_with_args(
        ScaffoldOptions::default(),
        CreateArgs { project: Some(".".to_string()), template: Some("rust-app".to_string()), dry_run: true, ignore_existing: true, ..Default::default() },
        &cwd,
      );
      assert_eq!(code, 0);
      assert!(!cwd.join("Cargo.toml").exists());
      assert_eq!(std::fs::read_to_string(cwd.join("existing.txt")).unwrap(), "keep");

      // 2. yes without forced or ignore_existing fails (dry-run and real run).
      for dry_run in [true, false] {
        let c =
          run_scaffold_with_args(ScaffoldOptions::default(), CreateArgs { project: Some(".".to_string()), template: Some("rust-app".to_string()), yes: true, dry_run, ..Default::default() }, &cwd);
        assert_eq!(c, 1);
      }
    }

    #[test]
    fn rejects_forced_and_ignore_existing_conflict_and_file_target_with_ignore_existing() {
      let cwd = TempDir::new("conflict-and-file");

      // 1. forced + ignore_existing rejected.
      let api_code = run_scaffold_with_args(
        ScaffoldOptions::default(),
        CreateArgs { project: Some("demo".to_string()), template: Some("rust-app".to_string()), forced: true, ignore_existing: true, ..Default::default() },
        &cwd,
      );
      assert_eq!(api_code, 1);
      assert!(!cwd.join("demo").exists());

      // 2. TargetState::File rejects ignore_existing in both real and dry-run modes.
      std::fs::write(cwd.join("regular-file"), "original-bytes").unwrap();
      for dry_run in [false, true] {
        let c = run_scaffold_with_args(
          ScaffoldOptions::default(),
          CreateArgs { project: Some("regular-file".to_string()), template: Some("rust-app".to_string()), ignore_existing: true, dry_run, ..Default::default() },
          &cwd,
        );
        assert_eq!(c, 1);
        assert!(cwd.join("regular-file").is_file());
        assert_eq!(std::fs::read_to_string(cwd.join("regular-file")).unwrap(), "original-bytes");
      }
    }

    #[test]
    fn ignore_existing_partial_write_cleanup_preserves_preexisting_files_and_dirs() {
      let cwd = TempDir::new("partial-cleanup-preserve");
      std::fs::create_dir_all(cwd.join("src")).unwrap();
      std::fs::write(cwd.join("Cargo.toml"), "# preexisting cargo\n").unwrap();
      std::fs::write(cwd.join("keep.txt"), "preexisting user file").unwrap();
      std::fs::write(cwd.join("src/existing.rs"), "// preexisting source\n").unwrap();
      // Pre-existing directory where template expects regular file `cordis.yml` triggers mid-write failure.
      std::fs::create_dir_all(cwd.join("cordis.yml")).unwrap();

      let mut empty = Cursor::new(Vec::<u8>::new());
      let code = run_scaffold_with_args_reader(
        ScaffoldOptions::default(),
        CreateArgs { project: Some(".".to_string()), template: Some("rust-app".to_string()), ignore_existing: true, ..Default::default() },
        &cwd,
        &mut empty,
      );
      assert_eq!(code, 1);

      // Newly written files before the failure must be rolled back.
      assert!(!cwd.join("rust-toolchain.toml").exists());
      assert!(!cwd.join("src/main.rs").exists());

      // Pre-existing user files and directories must remain completely untouched.
      assert_eq!(std::fs::read_to_string(cwd.join("Cargo.toml")).unwrap(), "# preexisting cargo\n");
      assert_eq!(std::fs::read_to_string(cwd.join("keep.txt")).unwrap(), "preexisting user file");
      assert_eq!(std::fs::read_to_string(cwd.join("src/existing.rs")).unwrap(), "// preexisting source\n");
      assert!(cwd.join("cordis.yml").is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn ignore_existing_refuses_symlink_targets_and_preserves_preexisting_files() {
      use std::os::unix::fs::symlink;

      // 1. Symlinked template file target (`cordis.yml -> outside.yml`) must be refused and rolled back safely.
      let base = TempDir::new("ignore-symlink-file");
      let outside = base.join("outside.yml");
      let cwd = base.join("workspace");
      std::fs::create_dir_all(&cwd).unwrap();
      std::fs::write(&outside, "outside-secret").unwrap();
      std::fs::write(cwd.join("Cargo.toml"), "# preexisting cargo\n").unwrap();
      symlink(&outside, cwd.join("cordis.yml")).unwrap();

      let code =
        run_scaffold_with_args(ScaffoldOptions::default(), CreateArgs { project: Some(".".to_string()), template: Some("rust-app".to_string()), ignore_existing: true, ..Default::default() }, &cwd);
      assert_eq!(code, 1);
      assert_eq!(std::fs::read_to_string(&outside).unwrap(), "outside-secret");
      assert_eq!(std::fs::read_to_string(cwd.join("Cargo.toml")).unwrap(), "# preexisting cargo\n");
      assert!(!cwd.join("rust-toolchain.toml").exists());
      assert!(!cwd.join("src/main.rs").exists());
      assert!(!cwd.join("src").exists());

      // 2. Symlinked parent directory (`src -> outside_dir`) must also be refused under ignore_existing.
      let base2 = TempDir::new("ignore-symlink-parent");
      let outside_dir = base2.join("outside_dir");
      let cwd2 = base2.join("workspace");
      std::fs::create_dir_all(&outside_dir).unwrap();
      std::fs::create_dir_all(&cwd2).unwrap();
      std::fs::write(cwd2.join("Cargo.toml"), "# preexisting cargo\n").unwrap();
      symlink(&outside_dir, cwd2.join("src")).unwrap();

      let code2 =
        run_scaffold_with_args(ScaffoldOptions::default(), CreateArgs { project: Some(".".to_string()), template: Some("rust-app".to_string()), ignore_existing: true, ..Default::default() }, &cwd2);
      assert_eq!(code2, 1);
      assert!(!outside_dir.join("main.rs").exists());
      assert!(!cwd2.join("rust-toolchain.toml").exists());
      assert_eq!(std::fs::read_to_string(cwd2.join("Cargo.toml")).unwrap(), "# preexisting cargo\n");
    }

    #[test]
    fn wasm_plugin_scaffold_renders_clean_tests_without_test_harness() {
      let cwd = TempDir::new("wasm-plugin-no-harness");
      let code = run_scaffold_with_args(ScaffoldOptions::default(), CreateArgs { project: Some("my-wasm-plugin".to_string()), template: Some("wasm-plugin".to_string()), ..Default::default() }, &cwd);
      assert_eq!(code, 0);

      let rendered = std::fs::read_to_string(cwd.join("my-wasm-plugin/tests/plugin_tests.rs")).expect("read rendered tests/plugin_tests.rs");
      assert!(!rendered.contains("TestHarness"), "rendered tests must not reference TestHarness:\n{rendered}");
      assert!(!rendered.contains("cordis_package_sdk::testing"), "rendered tests must not import cordis_package_sdk::testing:\n{rendered}");
      assert!(!rendered.contains("{{crate_name}}"), "crate_name placeholder must be substituted:\n{rendered}");
      assert!(!rendered.contains("{{project_name}}"), "project_name placeholder must be substituted:\n{rendered}");
      assert!(rendered.contains("use my_wasm_plugin::{"), "expected hyphenated crate identifier substitution:\n{rendered}");
      assert!(rendered.contains("\"my-wasm-plugin\""), "expected project_name substitution:\n{rendered}");
      assert!(rendered.contains("PluginConfig"), "expected PluginConfig codec round-trip test:\n{rendered}");
      assert!(rendered.contains("u32::MAX"), "expected u32::MAX saturation assertion:\n{rendered}");
    }
  }
}
