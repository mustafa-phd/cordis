use crate::harness::{CliRunOptions, make_temp_dir, run_cli, run_cli_with};

#[test]
fn dry_run_prints_planned_actions_and_leaves_disk_untouched() {
    // 1. Built-in rust-app dry run
    let r1 = run_cli(
        &["demo", "--template", "rust-app", "--dry-run", "--git"],
        None,
    );
    assert_eq!(r1.code, 0, "output: {}", r1.output);
    assert!(r1.stdout.contains("Dry run (no files will be modified)"));
    assert!(r1.stdout.contains("Template: rust-app (built-in offline)"));
    assert!(r1.stdout.contains("demo/Cargo.toml"));
    assert!(r1.stdout.contains("demo/src/main.rs"));
    assert!(r1.stdout.contains("demo/cordis.yml"));
    assert!(r1.stdout.contains("Planned git: git init"));
    assert!(!r1.cwd.join("demo").exists());

    // 2. Short -d flag on existing non-empty directory with --overwrite leaves files untouched
    let cwd2 = make_temp_dir("dry-run-existing");
    std::fs::create_dir_all(cwd2.join("demo/.git")).unwrap();
    std::fs::write(cwd2.join("demo/keep.txt"), "do-not-delete").unwrap();
    let r2 = run_cli_with(CliRunOptions {
        cwd: cwd2,
        cleanup: true,
        args: &["demo", "--template", "wasm-plugin", "-d", "--overwrite"],
        stdin_data: None,
        extra_env: &[],
    });
    assert_eq!(r2.code, 0, "output: {}", r2.output);
    assert!(r2.stdout.contains("overwrite non-empty directory \"demo\""));
    assert!(r2.stdout.contains("demo/src/lib.rs"));
    assert_eq!(
        std::fs::read_to_string(r2.cwd.join("demo/keep.txt")).unwrap(),
        "do-not-delete"
    );
    assert!(!r2.cwd.join("demo/Cargo.toml").exists());

    // 3. Dry run with --yes on non-empty dir without --forced fails validation without modifying disk
    let cwd3 = make_temp_dir("dry-run-non-empty-fail");
    std::fs::create_dir_all(cwd3.join("demo")).unwrap();
    std::fs::write(cwd3.join("demo/keep.txt"), "safe").unwrap();
    let r3 = run_cli_with(CliRunOptions {
        cwd: cwd3,
        cleanup: true,
        args: &["demo", "--template", "rust-app", "--yes", "--dry-run"],
        stdin_data: None,
        extra_env: &[],
    });
    assert_eq!(r3.code, 1);
    assert!(r3.stderr.contains("is not empty"));
    assert_eq!(
        std::fs::read_to_string(r3.cwd.join("demo/keep.txt")).unwrap(),
        "safe"
    );
}

#[test]
fn force_and_overwrite_aliases_clear_non_git_entries_and_preserve_git() {
    for flag in ["--force", "--overwrite", "--forced"] {
        let cwd = make_temp_dir("force-alias");
        std::fs::create_dir_all(cwd.join("demo/.git")).unwrap();
        std::fs::write(cwd.join("demo/.git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(cwd.join("demo/stale.txt"), "old").unwrap();

        let r = run_cli_with(CliRunOptions {
            cwd,
            cleanup: true,
            args: &["demo", "--template", "rust-app", "--yes", flag],
            stdin_data: None,
            extra_env: &[],
        });
        assert_eq!(r.code, 0, "flag {flag} failed: {}", r.output);
        assert!(!r.cwd.join("demo/stale.txt").exists());
        assert_eq!(
            std::fs::read_to_string(r.cwd.join("demo/.git/HEAD")).unwrap(),
            "ref: refs/heads/main\n"
        );
        assert!(r.cwd.join("demo/Cargo.toml").exists());
        assert!(r.cwd.join("demo/src/main.rs").exists());
    }
}

#[cfg(unix)]
#[test]
fn refuses_symlink_target_directory() {
    use std::os::unix::fs::symlink;

    let cwd = make_temp_dir("symlink-target");
    let real_dir = cwd.join("real-dir");
    std::fs::create_dir_all(&real_dir).unwrap();
    std::fs::write(real_dir.join("keep.txt"), "untouched").unwrap();
    symlink(&real_dir, cwd.join("linked-app")).unwrap();

    let r = run_cli_with(CliRunOptions {
        cwd,
        cleanup: true,
        args: &["linked-app", "--yes", "--forced"],
        stdin_data: None,
        extra_env: &[],
    });
    assert_eq!(r.code, 1, "output: {}", r.output);
    assert!(r.stderr.contains("symlink"), "stderr: {}", r.stderr);
    assert_eq!(
        std::fs::read_to_string(r.cwd.join("real-dir/keep.txt")).unwrap(),
        "untouched"
    );
}

#[test]
fn refuses_to_overwrite_non_empty_cwd_or_ancestors_in_all_modes() {
    let base = make_temp_dir("refuse-ancestors");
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
        // 1. --forced + --yes must fail with exit code 1
        let r_forced = run_cli_with(CliRunOptions {
            cwd: workdir.clone(),
            cleanup: false,
            args: &[target, "--template", "rust-app", "--yes", "--forced"],
            stdin_data: None,
            extra_env: &[],
        });
        assert_eq!(
            r_forced.code, 1,
            "expected exit 1 for --forced target {target:?}, output: {}",
            r_forced.output
        );
        assert!(
            r_forced.stderr.contains("ancestor directory"),
            "stderr for {target:?}: {}",
            r_forced.stderr
        );

        // 2. --dry-run + --forced must also fail with exit code 1
        let r_dry = run_cli_with(CliRunOptions {
            cwd: workdir.clone(),
            cleanup: false,
            args: &[target, "--template", "rust-app", "--dry-run", "--forced"],
            stdin_data: None,
            extra_env: &[],
        });
        assert_eq!(
            r_dry.code, 1,
            "expected exit 1 for --dry-run target {target:?}, output: {}",
            r_dry.output
        );
        assert!(
            r_dry.stderr.contains("ancestor directory"),
            "stderr for --dry-run {target:?}: {}",
            r_dry.stderr
        );

        // 3. Interactive confirmation ("y\n") must fail BEFORE prompting/deleting
        let r_interactive = run_cli_with(CliRunOptions {
            cwd: workdir.clone(),
            cleanup: false,
            args: &[target, "--template", "rust-app"],
            stdin_data: Some("y\n"),
            extra_env: &[],
        });
        assert_eq!(
            r_interactive.code, 1,
            "expected exit 1 for interactive target {target:?}, output: {}",
            r_interactive.output
        );
        assert!(
            r_interactive.stderr.contains("ancestor directory"),
            "stderr for interactive {target:?}: {}",
            r_interactive.stderr
        );
        assert!(
            !r_interactive
                .stdout
                .contains("Remove existing files and continue?"),
            "must reject unsafe target before interactive prompt for {target:?}"
        );
    }

    // All existing files in cwd and parent must remain completely untouched.
    assert_eq!(
        std::fs::read_to_string(workdir.join("keep.txt")).unwrap(),
        "cwd-safe"
    );
    assert_eq!(
        std::fs::read_to_string(parent.join("parent-keep.txt")).unwrap(),
        "parent-safe"
    );
    assert!(!workdir.join("Cargo.toml").exists());
    assert!(!parent.join("Cargo.toml").exists());

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn allows_scaffolding_into_empty_cwd_and_non_empty_sibling() {
    // 1. Scaffolding into an empty current directory (`.`) still succeeds.
    let empty_cwd = make_temp_dir("empty-dot");
    let r_dot = run_cli_with(CliRunOptions {
        cwd: empty_cwd,
        cleanup: true,
        args: &[".", "--template", "rust-app", "--yes"],
        stdin_data: None,
        extra_env: &[],
    });
    assert_eq!(r_dot.code, 0, "output: {}", r_dot.output);
    assert!(r_dot.cwd.join("Cargo.toml").exists());
    assert!(r_dot.cwd.join("cordis.yml").exists());
    assert!(r_dot.cwd.join("src/main.rs").exists());

    // 2. Overwriting a non-empty sibling directory (including shared-prefix `app` from `app2`) succeeds.
    let base = make_temp_dir("sibling-overwrite");
    let sibling = base.join("app");
    let workdir = base.join("app2");
    std::fs::create_dir_all(&sibling).unwrap();
    std::fs::create_dir_all(&workdir).unwrap();
    std::fs::write(sibling.join("old.txt"), "stale").unwrap();
    std::fs::write(workdir.join("cwd.txt"), "keep-me").unwrap();

    let r_sib = run_cli_with(CliRunOptions {
        cwd: workdir.clone(),
        cleanup: false,
        args: &["../app", "--template", "wasm-plugin", "--yes", "--forced"],
        stdin_data: None,
        extra_env: &[],
    });
    assert_eq!(r_sib.code, 0, "output: {}", r_sib.output);
    assert!(!sibling.join("old.txt").exists());
    assert!(sibling.join("Cargo.toml").exists());
    assert!(sibling.join("cordis.yml").exists());
    assert!(sibling.join("src/lib.rs").exists());
    assert_eq!(
        std::fs::read_to_string(workdir.join("cwd.txt")).unwrap(),
        "keep-me"
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn init_git_success_and_failure_reporting() {
    use std::os::unix::fs::PermissionsExt;

    // 1. Real git init succeeds
    let r_ok = run_cli(&["git-app", "--yes", "--git"], None);
    assert_eq!(r_ok.code, 0, "output: {}", r_ok.output);
    assert!(r_ok.stdout.contains("Initializing git repository ..."));
    assert!(r_ok.cwd.join("git-app/.git").is_dir());

    // 2. Simulated git init failure exits 1 and does not print next steps
    let bin_dir = make_temp_dir("fake-git-bin");
    let fake_git = bin_dir.join("git");
    std::fs::write(
        &fake_git,
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'git version 2.0.0'; exit 0; fi\necho 'fatal: simulated git init failure' >&2\nexit 128\n",
    )
    .unwrap();
    std::fs::set_permissions(&fake_git, std::fs::Permissions::from_mode(0o755)).unwrap();

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let new_path = format!("{}:{orig_path}", bin_dir.display());
    let cwd = make_temp_dir("git-fail-cwd");
    let r = run_cli_with(CliRunOptions {
        cwd,
        cleanup: true,
        args: &["my-app", "--yes", "--git"],
        stdin_data: None,
        extra_env: &[("PATH", &new_path)],
    });
    let _ = std::fs::remove_dir_all(&bin_dir);

    assert_eq!(r.code, 1);
    assert!(
        r.stderr.contains("simulated git init failure"),
        "stderr: {}",
        r.stderr
    );
    assert!(!r.stdout.contains("You can build and run it with:"));
}

#[cfg(unix)]
#[test]
fn missing_git_with_git_flag_exits_nonzero_without_partial_files() {
    let empty_path_dir = make_temp_dir("empty-path");
    let empty_path = empty_path_dir.to_string_lossy().into_owned();

    // 1. Passing --git when `git` is absent from PATH fails before writing any files
    let cwd = make_temp_dir("missing-git-cwd");
    let r = run_cli_with(CliRunOptions {
        cwd,
        cleanup: true,
        args: &["no-git-app", "--yes", "--git"],
        stdin_data: None,
        extra_env: &[("PATH", &empty_path)],
    });
    assert_eq!(r.code, 1, "output: {}", r.output);
    assert!(
        r.stderr.contains("git") && r.stderr.contains("--git"),
        "expected actionable missing git error, got stderr: {}",
        r.stderr
    );
    assert!(
        !r.cwd.join("no-git-app").exists(),
        "must not leave partial scaffolded directory when --git fails"
    );

    // 2. --dry-run --git when `git` is absent reports missing git clearly and exits non-zero
    let cwd_dry = make_temp_dir("missing-git-dry-run");
    let r_dry = run_cli_with(CliRunOptions {
        cwd: cwd_dry,
        cleanup: true,
        args: &["no-git-dry", "--yes", "--dry-run", "--git"],
        stdin_data: None,
        extra_env: &[("PATH", &empty_path)],
    });
    assert_eq!(r_dry.code, 1, "output: {}", r_dry.output);
    assert!(
        r_dry.stdout.contains("Planned git: unavailable"),
        "expected missing git in dry-run plan, got stdout: {}",
        r_dry.stdout
    );
    assert!(
        r_dry.stderr.contains("git") && r_dry.stderr.contains("--git"),
        "expected missing git error on stderr, got: {}",
        r_dry.stderr
    );
    assert!(!r_dry.cwd.join("no-git-dry").exists());

    // 3. Omitting --git when `git` is absent from PATH still succeeds cleanly
    let cwd_ok = make_temp_dir("no-git-flag-cwd");
    let r_ok = run_cli_with(CliRunOptions {
        cwd: cwd_ok,
        cleanup: true,
        args: &["plain-app", "--yes"],
        stdin_data: None,
        extra_env: &[("PATH", &empty_path)],
    });
    assert_eq!(r_ok.code, 0, "output: {}", r_ok.output);
    assert!(r_ok.cwd.join("plain-app/Cargo.toml").exists());

    let _ = std::fs::remove_dir_all(&empty_path_dir);
}
