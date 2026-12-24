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
      let code = run_scaffold_with_args(ScaffoldOptions::default(), CreateArgs { project: Some("lib-app".to_string()), template: Some("rust-app".to_string()), yes: true, ..Default::default() }, &cwd);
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
      let c = run_scaffold_with_args(ScaffoldOptions::default(), CreateArgs { project: Some(".".to_string()), template: Some("rust-app".to_string()), yes: true, dry_run, ..Default::default() }, &cwd);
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
