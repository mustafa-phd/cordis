use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        static CTR: AtomicU64 = AtomicU64::new(0);
        let id = CTR.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("cordis-cli-cwd-{}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

use cordis_cli::{
    CMD_SPECS, CliAction, CliError, Shell, WorkerConfig, extract_global_cwd, find_closest_match,
    find_command, generate_completions, parse_args, show_command_help, show_command_list,
};

fn sv(xs: &[&str]) -> Vec<String> {
    xs.iter().map(|s| (*s).to_string()).collect()
}

#[test]
fn command_table_help_and_completions_include_cwd() {
    assert!(find_command("run").is_some());
    assert!(find_command("start").is_some());
    assert!(find_command("validate").is_some());
    assert_eq!(
        find_closest_match("chek", &["check", "dev", "run"]),
        Some("check")
    );

    let root_help = show_command_list();
    assert!(root_help.contains("-C, --cwd <dir>"));
    assert!(root_help.contains("cordis [-C <dir>]"));
    assert!(show_command_help("check").unwrap().contains("cordis check"));

    for sh in [Shell::Bash, Shell::Zsh, Shell::Fish, Shell::PowerShell] {
        let out = generate_completions(sh);
        assert!(out.contains("cwd"), "missing --cwd in {sh} completions");
        assert!(
            out.contains("-C") || out.contains("-s C"),
            "missing -C in {sh} completions"
        );
        for spec in &CMD_SPECS[1..] {
            assert!(
                out.contains(spec.name),
                "missing {} in {sh} completions",
                spec.name
            );
        }
    }
}

#[test]
fn extract_global_cwd_handles_forms_chaining_passthrough_and_errors() {
    let (d, rest) = extract_global_cwd(&sv(&["-C", "/tmp/a", "check"])).unwrap();
    assert_eq!(d, Some(PathBuf::from("/tmp/a")));
    assert_eq!(rest, sv(&["check"]));

    let (d, rest) =
        extract_global_cwd(&sv(&["-C=/tmp/a", "--cwd", "sub", "--cwd=leaf", "run"])).unwrap();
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
    assert!(matches!(
        extract_global_cwd(&sv(&["-C"])),
        Err(CliError::Syntax(_))
    ));
    assert!(matches!(
        extract_global_cwd(&sv(&["--cwd="])),
        Err(CliError::Syntax(_))
    ));
}

#[test]
fn parse_args_parses_core_commands_and_rejects_invalid_flags() {
    match parse_args(
        &sv(&["check", "app.yml", "--json", "--mode", "production"]),
        WorkerConfig::default(),
    )
    .unwrap()
    {
        CliAction::Check(o) => {
            assert_eq!(o.path, "app.yml");
            assert!(o.json);
            assert_eq!(o.env.mode.as_deref(), Some("production"));
        }
        other => panic!("unexpected action: {other:?}"),
    }
    match parse_args(
        &sv(&[
            "build",
            "--release",
            "-j",
            "4",
            "--world",
            "plugin-with-schema",
        ]),
        WorkerConfig::default(),
    )
    .unwrap()
    {
        CliAction::Build(o) => {
            assert!(o.build.release);
            assert_eq!(o.build.jobs, Some(4));
            assert_eq!(o.build.world.as_deref(), Some("plugin-with-schema"));
        }
        other => panic!("unexpected action: {other:?}"),
    }
    assert!(parse_args(&sv(&["build", "-j", "0"]), WorkerConfig::default()).is_err());
    assert!(parse_args(&sv(&["run", "--wasm", "bad.node"]), WorkerConfig::default()).is_err());
}

#[test]
fn subprocess_global_cwd_executes_check_and_init_in_target_dir() {
    let bin = env!("CARGO_BIN_EXE_cordis");
    let dir = TempDir::new();
    std::fs::write(dir.path().join("cordis.yml"), "plugins: []\n").unwrap();

    let out = Command::new(bin)
        .args(["-C", dir.path().to_str().unwrap(), "check"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("OK:"));

    let bad = Command::new(bin)
        .args(["--cwd", "/nonexistent-cordis-dir-xyz-999", "check"])
        .output()
        .unwrap();
    assert!(!bad.status.success());

    let init_dir = TempDir::new();
    let init_out = Command::new(bin)
        .args([
            "--cwd",
            init_dir.path().to_str().unwrap(),
            "init",
            "--yes",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(
        init_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
}

#[test]
fn keygen_defaults_and_scaffold_flags_help_completions_and_mutual_exclusion() {
    let bin = env!("CARGO_BIN_EXE_cordis");

    // 1. Help and completions automatically reflect --force, --ignore-existing, and --git.
    for cmd in ["init", "new"] {
        let help = show_command_help(cmd).unwrap();
        assert!(help.contains("--force"), "help {cmd} missing --force");
        assert!(
            help.contains("--ignore-existing"),
            "help {cmd} missing --ignore-existing"
        );
        assert!(help.contains("--git"), "help {cmd} missing --git");
    }
    for sh in [Shell::Bash, Shell::Zsh, Shell::Fish] {
        let comp = generate_completions(sh);
        assert!(
            comp.contains("ignore-existing"),
            "{sh} missing --ignore-existing"
        );
        assert!(comp.contains("git"), "{sh} missing --git");
    }

    // 2. `cordis keygen` creates ./cordis.ml-dsa-65.sk and ./cordis.ml-dsa-65.pk by default,
    //    and explicit --out-secret / --out-public overrides still work.
    let key_dir = TempDir::new();
    let kg = Command::new(bin)
        .args(["-C", key_dir.path().to_str().unwrap(), "keygen"])
        .output()
        .unwrap();
    assert!(
        kg.status.success(),
        "keygen stderr: {}",
        String::from_utf8_lossy(&kg.stderr)
    );
    assert!(key_dir.path().join("cordis.ml-dsa-65.sk").is_file());
    assert!(key_dir.path().join("cordis.ml-dsa-65.pk").is_file());

    let kg_custom = Command::new(bin)
        .args([
            "-C",
            key_dir.path().to_str().unwrap(),
            "keygen",
            "--out-secret",
            "custom.sk",
            "--out-public",
            "custom.pk",
        ])
        .output()
        .unwrap();
    assert!(kg_custom.status.success());
    assert!(key_dir.path().join("custom.sk").is_file());
    assert!(key_dir.path().join("custom.pk").is_file());

    // 3. Scaffold Next steps match default keygen paths.
    let scaf_dir = TempDir::new();
    let new_out = Command::new(bin)
        .args([
            "-C",
            scaf_dir.path().to_str().unwrap(),
            "new",
            "demo-plug",
            "--template",
            "wasm-plugin",
            "--yes",
            "--git",
        ])
        .output()
        .unwrap();
    assert!(
        new_out.status.success(),
        "new stderr: {}",
        String::from_utf8_lossy(&new_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&new_out.stdout);
    assert!(stdout.contains("./cordis.ml-dsa-65.sk"), "stdout: {stdout}");
    assert!(stdout.contains("./cordis.ml-dsa-65.pk"), "stdout: {stdout}");
    assert!(scaf_dir.path().join("demo-plug/.git").is_dir());

    // 4. --ignore-existing keeps existing files; --force replaces them; both together fails.
    let keep_dir = TempDir::new();
    std::fs::create_dir_all(keep_dir.path().join("proj")).unwrap();
    std::fs::write(keep_dir.path().join("proj/existing.txt"), "keep-me").unwrap();

    let both = Command::new(bin)
        .args([
            "-C",
            keep_dir.path().to_str().unwrap(),
            "new",
            "proj",
            "--yes",
            "--force",
            "--ignore-existing",
        ])
        .output()
        .unwrap();
    assert!(!both.status.success());
    let both_err = String::from_utf8_lossy(&both.stderr);
    assert!(both_err.contains("--force"), "stderr: {both_err}");
    assert!(both_err.contains("--ignore-existing"), "stderr: {both_err}");

    let ign = Command::new(bin)
        .args([
            "-C",
            keep_dir.path().to_str().unwrap(),
            "new",
            "proj",
            "--yes",
            "--ignore-existing",
        ])
        .output()
        .unwrap();
    assert!(
        ign.status.success(),
        "ignore-existing stderr: {}",
        String::from_utf8_lossy(&ign.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(keep_dir.path().join("proj/existing.txt")).unwrap(),
        "keep-me"
    );
    assert!(keep_dir.path().join("proj/cordis.yml").is_file());

    let forced = Command::new(bin)
        .args([
            "-C",
            keep_dir.path().to_str().unwrap(),
            "new",
            "proj",
            "--yes",
            "--force",
        ])
        .output()
        .unwrap();
    assert!(
        forced.status.success(),
        "force stderr: {}",
        String::from_utf8_lossy(&forced.stderr)
    );
    assert!(!keep_dir.path().join("proj/existing.txt").exists());
    assert!(keep_dir.path().join("proj/cordis.yml").is_file());
}
