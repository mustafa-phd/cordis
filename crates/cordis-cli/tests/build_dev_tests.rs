#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};

use cordis_cli::{
    CliAction, CliError, DEFAULT_DEV_DEBOUNCE_MS, DEFAULT_WASM_BUILD_TARGET, PluginBuildConfig,
    Shell, WorkerConfig, check_yaml_content, extract_plugin_builds, parse_args, render_completions,
};
use cordis_config_core::parse_yaml;

fn args(slice: &[&str]) -> Vec<String> {
    slice.iter().map(|s| (*s).to_string()).collect()
}

#[test]
fn cli_parses_build_and_dev_subcommands_and_flags() {
    // Default `cordis build`
    let default_build = parse_args(&args(&["build"]), WorkerConfig::default(), false).unwrap();
    match default_build {
        CliAction::Build(opts) => {
            assert_eq!(opts.path, "./cordis.yml");
            assert!(!opts.release);
            assert_eq!(opts.target, DEFAULT_WASM_BUILD_TARGET);
            assert_eq!(opts.jobs, None);
            assert!(!opts.env.no_env);
        }
        other => panic!("expected Build action, got {other:?}"),
    }

    // Full `cordis build` with flags
    let full_build = parse_args(
        &args(&[
            "build",
            "./app.yml",
            "--release",
            "--target",
            "wasm32-unknown-unknown",
            "-j",
            "4",
            "--mode",
            "production",
            "--no-env",
        ]),
        WorkerConfig::default(),
        false,
    )
    .unwrap();
    match full_build {
        CliAction::Build(opts) => {
            assert_eq!(opts.path, "./app.yml");
            assert!(opts.release);
            assert_eq!(opts.target, "wasm32-unknown-unknown");
            assert_eq!(opts.jobs, Some(4));
            assert_eq!(opts.env.mode.as_deref(), Some("production"));
            assert!(opts.env.no_env);
        }
        other => panic!("expected Build action, got {other:?}"),
    }

    // Default `cordis dev`
    let default_dev = parse_args(&args(&["dev"]), WorkerConfig::default(), false).unwrap();
    match default_dev {
        CliAction::Dev(opts) => {
            assert_eq!(opts.config.path, "./cordis.yml");
            assert!(opts.config.watch);
            assert!(!opts.config.daemon.enabled);
            assert!(!opts.release);
            assert_eq!(opts.target, DEFAULT_WASM_BUILD_TARGET);
            assert_eq!(opts.debounce_ms, DEFAULT_DEV_DEBOUNCE_MS);
            assert_eq!(opts.jobs, None);
        }
        other => panic!("expected Dev action, got {other:?}"),
    }

    // Full `cordis dev` with flags
    let full_dev = parse_args(
        &args(&[
            "dev",
            "./custom.yml",
            "--release",
            "--target",
            "wasm32-wasip2",
            "--debounce",
            "75",
            "--jobs",
            "2",
            "--log-level",
            "debug",
            "--wasm",
            "./extra.wasm",
            "--wasm-inject",
            "logger,env",
            "--env-allow",
            "PUBLIC_KEY",
            "--env-file",
            ".env.local",
        ]),
        WorkerConfig::default(),
        false,
    )
    .unwrap();
    match full_dev {
        CliAction::Dev(opts) => {
            assert_eq!(opts.config.path, "./custom.yml");
            assert!(opts.config.watch);
            assert!(!opts.config.daemon.enabled);
            assert!(opts.release);
            assert_eq!(opts.target, "wasm32-wasip2");
            assert_eq!(opts.debounce_ms, 75);
            assert_eq!(opts.jobs, Some(2));
            assert_eq!(opts.config.log_level.as_deref(), Some("debug"));
            assert_eq!(opts.config.wasm_plugins, vec!["./extra.wasm".to_string()]);
            assert_eq!(
                opts.config.wasm_inject,
                vec!["logger".to_string(), "env".to_string()]
            );
            assert_eq!(opts.config.env_allow, vec!["PUBLIC_KEY".to_string()]);
            assert_eq!(opts.env.env_files, vec![".env.local".to_string()]);
        }
        other => panic!("expected Dev action, got {other:?}"),
    }

    // `cordis dev --wasm` rejects forbidden native extensions immediately at parse time.
    for forbidden in [
        "addon.node",
        "lib.so",
        "lib.dylib",
        "mod.dll",
        "ext.pyd",
        "mod.sl",
    ] {
        let res = parse_args(
            &args(&["dev", "--wasm", forbidden]),
            WorkerConfig::default(),
            false,
        );
        assert!(
            matches!(res, Err(CliError::Runtime(_))),
            "expected `dev --wasm {forbidden}` to be rejected"
        );
    }
}

#[test]
fn shell_completions_include_build_and_dev_subcommands_and_flags() {
    for shell in [Shell::Bash, Shell::Zsh, Shell::Fish] {
        let script = render_completions(shell);
        assert!(
            script.contains("build"),
            "{shell} completions should include `build` subcommand"
        );
        assert!(
            script.contains("dev"),
            "{shell} completions should include `dev` subcommand"
        );
        assert!(
            script.contains("release"),
            "{shell} completions should include `--release` flag"
        );
        assert!(
            script.contains("target"),
            "{shell} completions should include `--target` flag"
        );
        assert!(
            script.contains("debounce"),
            "{shell} completions should include `--debounce` flag"
        );
        assert!(
            script.contains("jobs"),
            "{shell} completions should include `--jobs` flag"
        );
    }
}

#[test]
fn extract_plugin_builds_validates_wasm_only_and_rejects_shell_strings() {
    let valid_yaml = r#"
- id: alpha
  name: ./plugins/alpha.wasm
  source: ./crates/alpha
  watch:
    - src
    - Cargo.toml
  build:
    - cargo
    - build
    - --target
    - wasm32-wasip2
  output: ./plugins/alpha.wasm
- id: beta
  name: ./plugins/beta.wasm
  source: ./crates/beta
"#;
    let doc = parse_yaml(valid_yaml);
    assert!(doc.errors.is_empty());
    let builds = extract_plugin_builds(&doc.value).expect("valid plugin builds");
    assert_eq!(builds.len(), 2);
    assert_eq!(builds[0].id.as_deref(), Some("alpha"));
    assert_eq!(builds[0].source, "./crates/alpha");
    assert_eq!(builds[0].output, "./plugins/alpha.wasm");
    assert_eq!(
        builds[0].watch,
        vec!["src".to_string(), "Cargo.toml".to_string()]
    );
    assert_eq!(
        builds[0].build,
        vec![
            "cargo".to_string(),
            "build".to_string(),
            "--target".to_string(),
            "wasm32-wasip2".to_string()
        ]
    );
    assert_eq!(builds[1].id.as_deref(), Some("beta"));
    assert_eq!(builds[1].output, "./plugins/beta.wasm");
    assert!(builds[1].build.is_empty());

    // Reject all forbidden native dynamic library extensions and non-.wasm outputs.
    for bad_ext in [
        "./plugins/bad.node",
        "./plugins/libbad.so",
        "./plugins/libbad.dylib",
        "./plugins/bad.dll",
        "./plugins/bad.pyd",
        "./plugins/bad.sl",
        "./plugins/bad.js",
        "./plugins/bad.txt",
    ] {
        let yaml = format!("- id: bad\n  source: ./crates/bad\n  output: {bad_ext}\n");
        let parsed = parse_yaml(&yaml);
        assert!(
            extract_plugin_builds(&parsed.value).is_err(),
            "expected output {bad_ext:?} to fail WASM-only validation"
        );

        let check = check_yaml_content("cordis.yml", &yaml, &BTreeMap::new(), &[]);
        assert!(
            !check.is_ok(),
            "expected `cordis check` to reject output {bad_ext:?}"
        );
    }

    // Reject shell command string in `build` (prevents /bin/sh -c command injection).
    let shell_yaml = r#"
- id: unsafe-cmd
  source: ./crates/demo
  output: ./plugins/demo.wasm
  build: "cargo build && touch /tmp/pwn"
"#;
    let parsed_shell = parse_yaml(shell_yaml);
    let err = extract_plugin_builds(&parsed_shell.value)
        .expect_err("shell string build command must be rejected");
    assert!(
        err.to_string().contains("argv"),
        "expected argv guidance in error, got: {err}"
    );

    // WorkerConfig::validate_plugins also validates `plugin_builds`.
    let mut cfg = WorkerConfig::default();
    cfg.plugin_builds.push(PluginBuildConfig {
        id: Some("native".to_string()),
        source: "./src".to_string(),
        watch: Vec::new(),
        watch_ignore: Vec::new(),
        watch_extensions: Vec::new(),
        build: Vec::new(),
        output: "./libnative.so".to_string(),
        artifact: None,
    });
    assert!(cfg.validate_plugins().is_err());
}

#[test]
fn yaml_parses_watch_ignore_and_watch_extensions_in_snake_and_camel_case() {
    let yaml = r#"
- id: snake-case
  source: ./crates/a
  output: ./dist/a.wasm
  watch_ignore:
    - node_modules
    - "**/*.gen.rs"
  watch_extensions:
    - .WIT
    - toml
- id: camel-case
  source: ./crates/b
  output: ./dist/b.wasm
  watchIgnore: "dist/"
  watchExtensions: ".sql"
"#;
    let doc = parse_yaml(yaml);
    assert!(
        doc.errors.is_empty(),
        "unexpected yaml errors: {:?}",
        doc.errors
    );
    let builds = extract_plugin_builds(&doc.value).expect("valid plugin builds");
    assert_eq!(builds.len(), 2);

    assert_eq!(
        builds[0].watch_ignore,
        vec!["node_modules".to_string(), "**/*.gen.rs".to_string()]
    );
    assert_eq!(
        builds[0].watch_extensions,
        vec![".WIT".to_string(), "toml".to_string()]
    );
    assert_eq!(builds[1].watch_ignore, vec!["dist/".to_string()]);
    assert_eq!(builds[1].watch_extensions, vec![".sql".to_string()]);

    // Reject empty or non-string entries in watch_ignore / watch_extensions.
    for bad_yaml in [
        "- id: bad1\n  source: ./a\n  output: ./a.wasm\n  watch_ignore: \"   \"\n",
        "- id: bad2\n  source: ./a\n  output: ./a.wasm\n  watchIgnore:\n    - ok\n    - \"\"\n",
        "- id: bad3\n  source: ./a\n  output: ./a.wasm\n  watch_extensions: 123\n",
        "- id: bad4\n  source: ./a\n  output: ./a.wasm\n  watchExtensions:\n    - 42\n",
    ] {
        let parsed = parse_yaml(bad_yaml);
        assert!(
            extract_plugin_builds(&parsed.value).is_err(),
            "expected invalid watch filter YAML to fail: {bad_yaml}"
        );
    }
}

#[test]
fn cli_parses_repeatable_watch_ignore_and_watch_ext_flags_and_completions() {
    let parsed = parse_args(
        &args(&[
            "dev",
            "--watch-ignore",
            "node_modules,dist",
            "--watch-ignore",
            "**/*.{log,tmp}",
            "--watch-ext",
            ".WIT,toml",
            "--watch-ext",
            "sql",
        ]),
        WorkerConfig::default(),
        false,
    )
    .expect("parse dev watch filter flags");

    match parsed {
        CliAction::Dev(opts) => {
            assert_eq!(
                opts.watch_ignore,
                vec![
                    "node_modules".to_string(),
                    "dist".to_string(),
                    "**/*.{log,tmp}".to_string(),
                ]
            );
            assert_eq!(
                opts.watch_extensions,
                vec![".WIT".to_string(), "toml".to_string(), "sql".to_string()]
            );
        }
        other => panic!("expected Dev action, got {other:?}"),
    }

    for shell in [Shell::Bash, Shell::Zsh, Shell::Fish] {
        let script = render_completions(shell);
        assert!(
            script.contains("watch-ignore"),
            "{shell} completions should include `--watch-ignore`"
        );
        assert!(
            script.contains("watch-ext"),
            "{shell} completions should include `--watch-ext`"
        );
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use cordis_cli::{
        BuildError, BuildRunOptions, DevBuildEvent, DevWatchCoordinator, NativeRuntime,
        PluginBuildConfig, SourceWatchIndex, WorkerConfig, atomic_write_wasm, build_all_plugins,
        matches_source_watch_path, resolve_plugin_builds, source_watch_filter,
    };
    use cordis_core::FiberState;
    use cordis_fs::CompiledWatchFilter;
    use cordis_logger::LoggerService;
    use cordis_wasm_host::encode_postcard;
    use serde::{Deserialize, Serialize};

    use super::*;

    static NEXT_TEST_DIR: AtomicU64 = AtomicU64::new(1);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let id = NEXT_TEST_DIR.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path = std::env::temp_dir().join(format!("cordis-build-dev-{prefix}-{pid}-{id}"));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct RevPayload {
        rev: u32,
    }

    fn escape_wat_bytes(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 3);
        for &b in bytes {
            use std::fmt::Write;
            let _ = write!(out, "\\{b:02x}");
        }
        out
    }

    /// Builds a valid Wasmtime Component Model `.wasm` binary whose `lifecycle.init` returns `init_bytes`.
    fn build_static_component_wasm(init_bytes: &[u8]) -> Vec<u8> {
        let init_hex = escape_wat_bytes(init_bytes);
        let init_len = init_bytes.len();
        let wat = format!(
            r#"
(component
  (core module $impl_mod
    (memory (export "memory") 1)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32)
      (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )

    (data (i32.const 512) "{init_hex}")

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 512))
      (i32.store (i32.const 264) (i32.const {init_len}))
      (i32.const 256)
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (local.get $payload_ptr))
      (i32.store (i32.const 264) (local.get $payload_len))
      (i32.const 256)
    )

    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
  )

  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))

  (func $lifted_init (param "config" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "init") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "on-event") (memory $memory) (realloc $realloc))
  )
  (func $lifted_dispose (result (result (error string)))
    (canon lift (core func $impl_inst "dispose") (memory $memory) (realloc $realloc))
  )

  (instance $lifecycle_inst
    (export "init" (func $lifted_init))
    (export "on-event" (func $lifted_on_event))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/lifecycle@0.1.0" (instance $lifecycle_inst))
)
"#
        );
        wat::parse_str(&wat).expect("valid static component WAT")
    }

    #[cfg(unix)]
    fn write_executable_script(path: &Path, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, body).expect("write helper script");
        let mut perms = std::fs::metadata(path).expect("stat script").permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(path, perms).expect("chmod +x script");
    }

    #[test]
    fn zero_regex_watch_filter_excludes_target_git_wasm_and_matches_sources() {
        let mut extra = HashSet::new();
        extra.insert("wit/plugin.wit".to_string());
        extra.insert("assets".to_string());

        let compiled = CompiledWatchFilter::compile(&source_watch_filter(extra.clone()))
            .expect("compile zero-regex predicate");

        // Excluded directories and descendants
        assert!(!compiled.matches("target", true));
        assert!(!compiled.matches("target/wasm32-wasip2/debug/plugin.rs", false));
        assert!(!compiled.matches("nested/target/build.rs", false));
        assert!(!compiled.matches(".git", true));
        assert!(!compiled.matches(".git/HEAD", false));
        assert!(!compiled.matches("sub/.git/config", false));

        // Excluded .wasm outputs to avoid infinite rebuild loops
        assert!(!compiled.matches("out.wasm", false));
        assert!(!compiled.matches("dist/plugin.WASM", false));

        // Included Rust sources, Cargo manifests, and configured extra watch paths
        assert!(compiled.matches("src", true));
        assert!(compiled.matches("src/lib.rs", false));
        assert!(compiled.matches("src/nested/mod.rs", false));
        assert!(compiled.matches("Cargo.toml", false));
        assert!(compiled.matches("Cargo.lock", false));
        assert!(compiled.matches("wit/plugin.wit", false));
        assert!(compiled.matches("assets/schema.json", false));
        assert!(!compiled.matches("README.md", false));
        assert!(!matches_source_watch_path("notes.txt", false, &extra));
    }

    #[test]
    fn o1_source_watch_index_resolves_nested_paths_without_linear_scans() {
        let tmp = TempDir::new("watch-index");
        let plugin_a = tmp.path().join("plugins/a");
        let plugin_b = tmp.path().join("plugins/b");
        let shared = tmp.path().join("shared/common.rs");
        std::fs::create_dir_all(plugin_a.join("src")).unwrap();
        std::fs::create_dir_all(plugin_b.join("src")).unwrap();
        std::fs::create_dir_all(shared.parent().unwrap()).unwrap();
        std::fs::write(&shared, "// shared").unwrap();

        let configs = vec![
            PluginBuildConfig {
                id: Some("a".to_string()),
                source: "./plugins/a".to_string(),
                watch: vec!["../../shared/common.rs".to_string()],
                watch_ignore: Vec::new(),
                watch_extensions: Vec::new(),
                build: Vec::new(),
                output: "./dist/a.wasm".to_string(),
                artifact: None,
            },
            PluginBuildConfig {
                id: Some("b".to_string()),
                source: "./plugins/b".to_string(),
                watch: vec!["../../shared/common.rs".to_string()],
                watch_ignore: Vec::new(),
                watch_extensions: Vec::new(),
                build: Vec::new(),
                output: "./dist/b.wasm".to_string(),
                artifact: None,
            },
        ];

        let specs = resolve_plugin_builds(&configs, tmp.path(), &BuildRunOptions::default())
            .expect("resolve builds");
        let index = SourceWatchIndex::from_specs(&specs);

        let a_file = std::fs::canonicalize(&plugin_a).unwrap().join("src/lib.rs");
        let b_file = std::fs::canonicalize(&plugin_b).unwrap().join("Cargo.toml");
        let shared_canon = std::fs::canonicalize(&shared).unwrap();
        let unrelated = tmp.path().join("unrelated/foo.rs");

        assert_eq!(index.resolve_plugins(&a_file), vec![0]);
        assert_eq!(index.resolve_plugins(&b_file), vec![1]);
        assert_eq!(index.resolve_plugins(&shared_canon), vec![0, 1]);
        assert!(index.resolve_plugins(&unrelated).is_empty());
    }

    #[tokio::test]
    async fn atomic_write_wasm_validates_policy_and_magic_and_cleans_tmp() {
        let tmp = TempDir::new("atomic-write");
        let valid_wasm =
            build_static_component_wasm(&encode_postcard(&RevPayload { rev: 1 }).unwrap());

        // Reject forbidden native extensions
        for bad in [
            "out.node",
            "lib.so",
            "lib.dylib",
            "mod.dll",
            "ext.pyd",
            "mod.sl",
            "out.txt",
        ] {
            let err = atomic_write_wasm(&tmp.path().join(bad), &valid_wasm)
                .await
                .expect_err("non-.wasm path must fail");
            assert!(matches!(err, BuildError::Policy(_)));
        }

        // Reject invalid magic header
        let bad_magic = atomic_write_wasm(&tmp.path().join("bad.wasm"), b"not-a-wasm-binary")
            .await
            .expect_err("invalid magic header must fail");
        assert!(matches!(bad_magic, BuildError::InvalidArtifact { .. }));

        // Atomic write creates parent dirs, writes file, and leaves no `.cordis-*.tmp` behind
        let dest = tmp.path().join("nested/plugin.wasm");
        atomic_write_wasm(&dest, &valid_wasm)
            .await
            .expect("atomic write should succeed");
        assert_eq!(std::fs::read(&dest).unwrap(), valid_wasm);

        let entries: Vec<String> = std::fs::read_dir(dest.parent().unwrap())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["plugin.wasm".to_string()]);
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn build_all_plugins_compiles_in_parallel_and_reports_diagnostics_on_failure() {
        let tmp = TempDir::new("parallel-build");
        let a_dir = tmp.path().join("a");
        let b_dir = tmp.path().join("b");
        std::fs::create_dir_all(&a_dir).unwrap();
        std::fs::create_dir_all(&b_dir).unwrap();

        let wasm_a =
            build_static_component_wasm(&encode_postcard(&RevPayload { rev: 10 }).unwrap());
        let wasm_b =
            build_static_component_wasm(&encode_postcard(&RevPayload { rev: 20 }).unwrap());
        std::fs::write(a_dir.join("prebuilt.wasm"), &wasm_a).unwrap();
        std::fs::write(b_dir.join("prebuilt.wasm"), &wasm_b).unwrap();

        let configs = vec![
            PluginBuildConfig {
                id: Some("a".to_string()),
                source: "./a".to_string(),
                watch: Vec::new(),
                watch_ignore: Vec::new(),
                watch_extensions: Vec::new(),
                build: vec![
                    "cp".to_string(),
                    "prebuilt.wasm".to_string(),
                    "staged.wasm".to_string(),
                ],
                output: "./dist/a.wasm".to_string(),
                artifact: Some("./staged.wasm".to_string()),
            },
            PluginBuildConfig {
                id: Some("b".to_string()),
                source: "./b".to_string(),
                watch: Vec::new(),
                watch_ignore: Vec::new(),
                watch_extensions: Vec::new(),
                build: vec![
                    "cp".to_string(),
                    "prebuilt.wasm".to_string(),
                    "staged.wasm".to_string(),
                ],
                output: "./dist/b.wasm".to_string(),
                artifact: Some("./staged.wasm".to_string()),
            },
        ];

        let specs = resolve_plugin_builds(&configs, tmp.path(), &BuildRunOptions::default())
            .expect("resolve builds");
        let summary = build_all_plugins(&specs, Some(2)).await;
        assert!(summary.is_ok());
        assert_eq!(summary.succeeded_count(), 2);
        assert_eq!(
            std::fs::read(tmp.path().join("dist/a.wasm")).unwrap(),
            wasm_a
        );
        assert_eq!(
            std::fs::read(tmp.path().join("dist/b.wasm")).unwrap(),
            wasm_b
        );

        // Failing build reports clear stderr diagnostics without overwriting existing output.
        let fail_script = a_dir.join("fail-build.sh");
        write_executable_script(
            &fail_script,
            "#!/bin/sh\necho 'error[E0425]: cannot find value `broken`' >&2\nexit 1\n",
        );
        let fail_cfg = vec![PluginBuildConfig {
            id: Some("a".to_string()),
            source: "./a".to_string(),
            watch: Vec::new(),
            watch_ignore: Vec::new(),
            watch_extensions: Vec::new(),
            build: vec![fail_script.to_string_lossy().into_owned()],
            output: "./dist/a.wasm".to_string(),
            artifact: Some("./staged.wasm".to_string()),
        }];
        let fail_specs =
            resolve_plugin_builds(&fail_cfg, tmp.path(), &BuildRunOptions::default()).unwrap();
        let fail_summary = build_all_plugins(&fail_specs, Some(1)).await;
        assert!(!fail_summary.is_ok());
        assert_eq!(fail_summary.failed_count(), 1);
        let err_msg = fail_summary.results[0].as_ref().unwrap_err().to_string();
        assert!(
            err_msg.contains("E0425"),
            "expected compiler stderr diagnostic, got: {err_msg}"
        );
        // Previous valid `.wasm` artifact remains intact.
        assert_eq!(
            std::fs::read(tmp.path().join("dist/a.wasm")).unwrap(),
            wasm_a
        );
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dev_coordinator_debounces_and_cancels_stale_in_flight_builds() {
        let tmp = TempDir::new("debounce-cancel");
        let src_dir = tmp.path().join("plugin");
        std::fs::create_dir_all(src_dir.join("src")).unwrap();

        let wasm_ok =
            build_static_component_wasm(&encode_postcard(&RevPayload { rev: 1 }).unwrap());
        std::fs::write(src_dir.join("ok.wasm"), &wasm_ok).unwrap();
        std::fs::write(src_dir.join("src/lib.rs"), "SLOW").unwrap();

        // Helper script sleeps when src/lib.rs contains "SLOW", otherwise copies ok.wasm immediately.
        let builder_script = src_dir.join("mock-build.sh");
        write_executable_script(
            &builder_script,
            r#"#!/bin/sh
if grep -q "SLOW" src/lib.rs; then
  sleep 5
fi
cp ok.wasm staged.wasm
"#,
        );

        let configs = vec![PluginBuildConfig {
            id: Some("demo".to_string()),
            source: "./plugin".to_string(),
            watch: Vec::new(),
            watch_ignore: Vec::new(),
            watch_extensions: Vec::new(),
            build: vec![builder_script.to_string_lossy().into_owned()],
            output: "./dist/demo.wasm".to_string(),
            artifact: Some("./staged.wasm".to_string()),
        }];
        let specs =
            resolve_plugin_builds(&configs, tmp.path(), &BuildRunOptions::default()).unwrap();

        let fs = cordis_fs::Fs::with_base_url(url::Url::from_directory_path(tmp.path()).unwrap())
            .unwrap();
        let _mount = fs
            .mount(
                "file:///",
                std::sync::Arc::new(cordis_fs::local::LocalFs::new()),
            )
            .unwrap();
        let logger_service = LoggerService::new();
        let logger = logger_service.logger("test-dev");

        let mut coordinator =
            DevWatchCoordinator::start(&fs, specs, Duration::from_millis(30)).unwrap();

        // Trigger slow build via rapid duplicate notifications (debounced into 1 build).
        let lib_rs = std::fs::canonicalize(src_dir.join("src/lib.rs")).unwrap();
        coordinator.notify_path(lib_rs.clone());
        coordinator.notify_path(lib_rs.clone());

        let first = tokio::time::timeout(Duration::from_secs(2), coordinator.next_event(&logger))
            .await
            .expect("started event");
        assert_eq!(
            first,
            DevBuildEvent::Started {
                plugin_id: "demo".to_string()
            }
        );

        // Now write fast code and trigger another change while slow build is still in-flight.
        std::fs::write(&lib_rs, "FAST").unwrap();
        coordinator.notify_path(lib_rs);

        let mut saw_cancelled = false;
        let mut saw_succeeded = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline && !(saw_cancelled && saw_succeeded) {
            let ev = tokio::time::timeout(Duration::from_secs(2), coordinator.next_event(&logger))
                .await
                .expect("coordinator event");
            match ev {
                DevBuildEvent::Cancelled { plugin_id } if plugin_id == "demo" => {
                    saw_cancelled = true;
                }
                DevBuildEvent::Succeeded(ok) if ok.plugin_id == "demo" => {
                    saw_succeeded = true;
                }
                _ => {}
            }
        }

        assert!(
            saw_cancelled,
            "expected stale in-flight build to be cancelled"
        );
        assert!(saw_succeeded, "expected newer build to succeed promptly");
        coordinator.shutdown().await;
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dev_end_to_end_rebuilds_hot_reloads_and_recovers_from_compile_error() {
        let tmp = TempDir::new("e2e-dev");
        let plugin_dir = tmp.path().join("plugins/counter");
        std::fs::create_dir_all(plugin_dir.join("src")).unwrap();

        let wasm_v1 =
            build_static_component_wasm(&encode_postcard(&RevPayload { rev: 1 }).unwrap());
        let wasm_v2 =
            build_static_component_wasm(&encode_postcard(&RevPayload { rev: 2 }).unwrap());
        let wasm_v3 =
            build_static_component_wasm(&encode_postcard(&RevPayload { rev: 3 }).unwrap());
        std::fs::write(plugin_dir.join("v1.wasm"), &wasm_v1).unwrap();
        std::fs::write(plugin_dir.join("v2.wasm"), &wasm_v2).unwrap();
        std::fs::write(plugin_dir.join("v3.wasm"), &wasm_v3).unwrap();
        std::fs::write(plugin_dir.join("src/lib.rs"), "V1").unwrap();

        let compiler = plugin_dir.join("compile.sh");
        write_executable_script(
            &compiler,
            r#"#!/bin/sh
if grep -q "SYNTAX_ERROR" src/lib.rs; then
  echo 'error: expected `;`, found `}` in src/lib.rs:1:1' >&2
  exit 1
elif grep -q "V3" src/lib.rs; then
  cp v3.wasm staged.wasm
elif grep -q "V2" src/lib.rs; then
  cp v2.wasm staged.wasm
else
  cp v1.wasm staged.wasm
fi
"#,
        );

        let config_path = tmp.path().join("cordis.yml");
        std::fs::write(
            &config_path,
            format!(
                "- id: counter\n  name: ./dist/counter.wasm\n  source: ./plugins/counter\n  artifact: ./staged.wasm\n  output: ./dist/counter.wasm\n  build:\n    - {}\n",
                compiler.to_string_lossy()
            ),
        )
        .unwrap();

        // 1. Initial build
        let specs = cordis_cli::load_plugin_builds_from_file(
            &config_path,
            &BTreeMap::new(),
            &[],
            &BuildRunOptions::default(),
        )
        .expect("load plugin builds");
        assert_eq!(specs.len(), 1);
        let initial = build_all_plugins(&specs, Some(1)).await;
        assert!(initial.is_ok(), "initial build failed: {initial:?}");

        // 2. Boot NativeRuntime in watch mode
        let logger_service = LoggerService::new();
        let logger = logger_service.logger("e2e-dev");
        let worker_cfg = WorkerConfig {
            base_url: Some(tmp.path().to_string_lossy().into_owned()),
            path: "./cordis.yml".to_string(),
            watch: true,
            allow_unsigned_wasm: true,
            ..WorkerConfig::default()
        };
        let mut runtime = NativeRuntime::boot(&worker_cfg, &logger)
            .await
            .expect("boot NativeRuntime");
        let output_canon = std::fs::canonicalize(tmp.path().join("dist/counter.wasm")).unwrap();

        let active_rev = |rt: &NativeRuntime| -> u32 {
            let obs = rt
                .latest_wasm_observer(&output_canon)
                .expect("tracked wasm observer");
            let payload: RevPayload = obs
                .latest_handle()
                .expect("live wasm handle")
                .decode_init_output()
                .expect("decode postcard rev");
            payload.rev
        };
        assert_eq!(active_rev(&runtime), 1);

        // 3. Attach DevWatchCoordinator
        let mut coordinator =
            DevWatchCoordinator::start(runtime.fs(), specs, Duration::from_millis(40))
                .expect("start source watch coordinator");
        assert_eq!(coordinator.watched_count(), 1);

        // Helper to drive both NativeRuntime and DevWatchCoordinator until a condition holds.
        let lib_rs = std::fs::canonicalize(plugin_dir.join("src/lib.rs")).unwrap();

        // 4. Edit source to V2 -> automatic rebuild + Wasmtime hot reload!
        std::fs::write(&lib_rs, "V2").unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline && active_rev(&runtime) != 2 {
            tokio::select! {
                () = runtime.next_watch_event(&logger) => {}
                _ = coordinator.next_event(&logger) => {}
                () = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
        }
        assert_eq!(active_rev(&runtime), 2, "expected hot reload to rev 2");
        assert!(runtime.wasm_reload_count() >= 1);

        // 5. Introduce Rust syntax error -> build fails cleanly, NativeRuntime stays alive with rev 2!
        std::fs::write(&lib_rs, "SYNTAX_ERROR").unwrap();
        let mut saw_compile_error = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline && !saw_compile_error {
            tokio::select! {
                () = runtime.next_watch_event(&logger) => {}
                ev = coordinator.next_event(&logger) => {
                    if let DevBuildEvent::Failed { plugin_id, error } = ev {
                        assert_eq!(plugin_id, "counter");
                        assert!(error.to_string().contains("expected `;`"));
                        saw_compile_error = true;
                    }
                }
                () = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
        }
        assert!(
            saw_compile_error,
            "expected DevBuildEvent::Failed on syntax error"
        );
        assert_eq!(
            active_rev(&runtime),
            2,
            "previous Wasmtime fiber must remain active on compile failure"
        );
        assert_eq!(
            runtime.include().children()[0].1.state(),
            FiberState::Active
        );

        // 6. Fix syntax error (V3) -> clean rebuild + Wasmtime hot reload to rev 3!
        std::fs::write(&lib_rs, "V3").unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline && active_rev(&runtime) != 3 {
            tokio::select! {
                () = runtime.next_watch_event(&logger) => {}
                _ = coordinator.next_event(&logger) => {}
                () = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
        }
        assert_eq!(
            active_rev(&runtime),
            3,
            "expected clean recovery hot reload to rev 3"
        );

        coordinator.shutdown().await;
        runtime.shutdown(None).await;
    }

    #[test]
    fn cli_parses_sign_key_flag_for_build_and_dev() {
        let build_cmd = parse_args(
            &args(&["build", "--release", "--sign-key", "./keys/dev.key"]),
            WorkerConfig::default(),
            false,
        )
        .expect("parse build --sign-key");
        match build_cmd {
            CliAction::Build(opts) => {
                assert!(opts.release);
                assert_eq!(opts.sign_key.as_deref(), Some("./keys/dev.key"));
            }
            other => panic!("expected Build action, got: {other:?}"),
        }

        let dev_cmd = parse_args(
            &args(&["dev", "--sign-key", "./keys/dev.key"]),
            WorkerConfig::default(),
            false,
        )
        .expect("parse dev --sign-key");
        match dev_cmd {
            CliAction::Dev(opts) => {
                assert_eq!(opts.sign_key.as_deref(), Some("./keys/dev.key"));
            }
            other => panic!("expected Dev action, got: {other:?}"),
        }
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dev_ephemeral_ml_dsa_65_signing_boots_and_hot_reloads_without_allow_unsigned_wasm() {
        let tmp = TempDir::new("e2e-ephemeral-signing");
        let plugin_dir = tmp.path().join("plugin");
        std::fs::create_dir_all(plugin_dir.join("src")).unwrap();

        let wasm_v1 =
            build_static_component_wasm(&encode_postcard(&RevPayload { rev: 1 }).unwrap());
        let wasm_v2 =
            build_static_component_wasm(&encode_postcard(&RevPayload { rev: 2 }).unwrap());
        std::fs::write(plugin_dir.join("v1.wasm"), &wasm_v1).unwrap();
        std::fs::write(plugin_dir.join("v2.wasm"), &wasm_v2).unwrap();
        std::fs::write(plugin_dir.join("src/lib.rs"), "V1").unwrap();

        let builder_script = plugin_dir.join("build.sh");
        write_executable_script(
            &builder_script,
            r#"#!/bin/sh
if grep -q "V2" src/lib.rs; then
  cp v2.wasm staged.wasm
else
  cp v1.wasm staged.wasm
fi
"#,
        );

        let config_yml = format!(
            r#"- id: counter
  name: ./dist/counter.wasm
  source: ./plugin
  build:
    - "{}"
  artifact: ./staged.wasm
"#,
            builder_script.display()
        );
        std::fs::write(tmp.path().join("cordis.yml"), &config_yml).unwrap();

        // 1. Resolve ephemeral dev signing session (zero flags: no --allow-unsigned-wasm, no --sign-key, no --trust-key).
        let logger_svc = LoggerService::new();
        let logger = logger_svc.logger("e2e-dev-signed");
        let dev_opts = match parse_args(&args(&["dev"]), WorkerConfig::default(), false).unwrap() {
            CliAction::Dev(opts) => opts,
            other => panic!("expected Dev action, got: {other:?}"),
        };
        let (sign_key, extra_trust_keys) =
            cordis_cli::resolve_dev_signing_session(&dev_opts, &logger)
                .expect("resolve ephemeral dev signing session");
        assert!(sign_key.is_some(), "ephemeral keypair must be generated");
        assert_eq!(extra_trust_keys.len(), 1);

        // 2. Initial signed build writes `.wasm` and `.wasm.sig` sidecar.
        let specs = cordis_cli::load_plugin_builds_from_file(
            &tmp.path().join("cordis.yml"),
            &BTreeMap::new(),
            &[],
            &BuildRunOptions::default(),
        )
        .unwrap();
        let summary =
            cordis_cli::build_all_plugins_with_signing(&specs, Some(1), sign_key.clone()).await;
        assert!(summary.is_ok(), "signed build must succeed");

        let output_wasm = tmp.path().join("dist/counter.wasm");
        let output_sig = cordis_wasm_host::WasmSignatureEnvelope::sidecar_path_for(&output_wasm);
        assert!(output_wasm.exists(), "output .wasm must exist");
        assert!(output_sig.exists(), "detached .wasm.sig sidecar must exist");

        // Verify signature envelope decodes cleanly and matches the ephemeral key_id.
        let sig_bytes = std::fs::read(&output_sig).unwrap();
        let envelope = cordis_wasm_host::WasmSignatureEnvelope::from_postcard(&sig_bytes)
            .expect("valid postcard WasmSignatureEnvelope");
        assert_eq!(
            envelope.key_id,
            extra_trust_keys[0].key_id(),
            "detached signature must reference the ephemeral public key ID"
        );

        // 3. Boot NativeRuntime WITHOUT `--allow-unsigned-wasm`, trusting only the in-memory ephemeral key.
        let worker_cfg = WorkerConfig {
            base_url: Some(tmp.path().to_string_lossy().into_owned()),
            path: "./cordis.yml".to_string(),
            watch: true,
            allow_unsigned_wasm: false,
            ..WorkerConfig::default()
        };
        let mut runtime =
            NativeRuntime::boot_with_options(&worker_cfg, &logger, None, &extra_trust_keys)
                .await
                .expect("signed dev plugin must boot without --allow-unsigned-wasm");
        let output_canon = std::fs::canonicalize(&output_wasm).unwrap();

        let active_rev = |rt: &NativeRuntime| -> u32 {
            let obs = rt
                .latest_wasm_observer(&output_canon)
                .expect("tracked wasm observer");
            let payload: RevPayload = obs
                .latest_handle()
                .expect("live wasm handle")
                .decode_init_output()
                .expect("decode postcard rev");
            payload.rev
        };
        assert_eq!(active_rev(&runtime), 1);

        // 4. Watch rebuild with ephemeral signing atomically updates `.wasm.sig` before `.wasm` -> clean hot reload!
        let mut coordinator = DevWatchCoordinator::start_with_signing(
            runtime.fs(),
            specs,
            Duration::from_millis(40),
            sign_key.clone(),
        )
        .expect("start signed dev watch coordinator");

        let lib_rs = std::fs::canonicalize(plugin_dir.join("src/lib.rs")).unwrap();
        std::fs::write(&lib_rs, "V2").unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline && active_rev(&runtime) != 2 {
            tokio::select! {
                () = runtime.next_watch_event(&logger) => {}
                _ = coordinator.next_event(&logger) => {}
                () = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
        }
        assert_eq!(
            active_rev(&runtime),
            2,
            "signed watch rebuild must hot-reload cleanly under strict ML-DSA-65 verification"
        );

        coordinator.shutdown().await;
        runtime.shutdown(None).await;
    }

    #[test]
    fn glob_matcher_watch_ignore_prunes_directories_and_matches_custom_extensions() {
        let mut exts = HashSet::new();
        exts.insert(cordis_cli::normalize_watch_extension(".WIT").unwrap());
        exts.insert(cordis_cli::normalize_watch_extension("  ..TOML ").unwrap());
        // Even if `.wasm` is explicitly added, `.wasm` outputs must remain excluded.
        exts.insert(cordis_cli::normalize_watch_extension(".WASM").unwrap());

        let ignore_patterns = vec![
            "node_modules".to_string(),
            "dist/".to_string(),
            "src/generated".to_string(),
            "**/*.gen.rs".to_string(),
            "**/*.{log,tmp}".to_string(),
        ];

        let filter = cordis_cli::try_source_watch_filter(HashSet::new(), &ignore_patterns, exts)
            .expect("compile watch filter");
        let compiled = CompiledWatchFilter::compile(&filter).expect("compile predicate");

        // Bare directory ignores prune the directory itself and all descendants (root and nested).
        assert!(!compiled.matches("node_modules", true));
        assert!(!compiled.matches("node_modules/pkg/lib.rs", false));
        assert!(!compiled.matches("packages/sub/node_modules", true));
        assert!(!compiled.matches("packages/sub/node_modules/a.rs", false));
        assert!(!compiled.matches("dist", true));
        assert!(!compiled.matches("dist/bundle.rs", false));
        assert!(!compiled.matches("src/generated", true));
        assert!(!compiled.matches("src/generated/bindings.rs", false));

        // Prefix-similar directory names are not falsely pruned.
        assert!(compiled.matches("node_modules_extra", true));
        assert!(compiled.matches("node_modules_extra/lib.rs", false));

        // Glob ignores reject matching files.
        assert!(!compiled.matches("src/schema.gen.rs", false));
        assert!(!compiled.matches("nested/debug.log", false));
        assert!(!compiled.matches("scratch.tmp", false));

        // Default excludes (target, .git, .wasm) remain active even when wasm is in watch_extensions.
        assert!(!compiled.matches("target", true));
        assert!(!compiled.matches("target/debug/plugin.rs", false));
        assert!(!compiled.matches(".git", true));
        assert!(!compiled.matches(".git/HEAD", false));
        assert!(!compiled.matches("out.wasm", false));
        assert!(!compiled.matches("src/plugin.WASM", false));

        // Default Rust/Cargo watches and O(1) custom extensions (case-insensitive) match.
        assert!(compiled.matches("src/lib.rs", false));
        assert!(compiled.matches("Cargo.toml", false));
        assert!(compiled.matches("Cargo.lock", false));
        assert!(compiled.matches("wit/world.wit", false));
        assert!(compiled.matches("wit/WORLD.WIT", false));
        assert!(compiled.matches("config/settings.toml", false));
        assert!(compiled.matches("config/SETTINGS.TOML", false));
        assert!(!compiled.matches("README.md", false));
    }

    #[test]
    fn resolve_plugin_builds_merges_config_and_cli_watch_filters() {
        let tmp = TempDir::new("merge-watch-filters");
        std::fs::create_dir_all(tmp.path().join("plugin/src")).unwrap();

        let configs = vec![PluginBuildConfig {
            id: Some("merged".to_string()),
            source: "./plugin".to_string(),
            watch: Vec::new(),
            watch_ignore: vec!["node_modules".to_string(), "dist".to_string()],
            watch_extensions: vec![".WIT".to_string()],
            build: Vec::new(),
            output: "./out/merged.wasm".to_string(),
            artifact: None,
        }];
        let run_opts = BuildRunOptions {
            watch_ignore: vec!["dist".to_string(), "**/*.gen.rs".to_string()],
            watch_extensions: vec!["toml".to_string(), "wit".to_string()],
            ..BuildRunOptions::default()
        };

        let specs = resolve_plugin_builds(&configs, tmp.path(), &run_opts).expect("resolve builds");
        assert_eq!(specs.len(), 1);
        assert_eq!(
            specs[0].watch_ignore,
            vec![
                "node_modules".to_string(),
                "dist".to_string(),
                "**/*.gen.rs".to_string(),
            ]
        );
        assert!(specs[0].watch_extensions.contains("wit"));
        assert!(specs[0].watch_extensions.contains("toml"));
        assert_eq!(specs[0].watch_extensions.len(), 2);

        let index = SourceWatchIndex::from_specs(&specs);
        assert_eq!(
            index.watch_ignore_for(&specs[0].source_dir),
            specs[0].watch_ignore.as_slice()
        );
        assert_eq!(
            index.watch_extensions_for(&specs[0].source_dir),
            Some(&specs[0].watch_extensions)
        );
    }

    #[test]
    fn invalid_watch_ignore_glob_reports_config_error_before_starting_watchers() {
        let tmp = TempDir::new("invalid-glob");
        let plugin_dir = tmp.path().join("plugin");
        std::fs::create_dir_all(plugin_dir.join("src")).unwrap();

        // Exceeds MAX_BRACE_DEPTH (16) in cordis_fs::GlobMatcher::try_new.
        let deep_braces = format!("{}a{}", "{".repeat(20), "}".repeat(20));
        let err = cordis_cli::try_source_watch_filter(
            HashSet::new(),
            std::slice::from_ref(&deep_braces),
            HashSet::new(),
        )
        .expect_err("deep brace glob must fail");
        assert!(
            matches!(err, BuildError::Config(ref msg) if msg.contains("watch_ignore")),
            "expected BuildError::Config for invalid glob, got: {err:?}"
        );

        // Exceeds MAX_PATTERN_BYTES (4096) via DevWatchCoordinator::start_with_signing.
        let oversized = "a".repeat(5000);
        let configs = vec![PluginBuildConfig {
            id: Some("bad-glob".to_string()),
            source: "./plugin".to_string(),
            watch: Vec::new(),
            watch_ignore: vec![oversized],
            watch_extensions: Vec::new(),
            build: Vec::new(),
            output: "./dist/bad.wasm".to_string(),
            artifact: None,
        }];
        let specs = resolve_plugin_builds(&configs, tmp.path(), &BuildRunOptions::default())
            .expect("resolve builds");

        let fs = cordis_fs::Fs::with_base_url(url::Url::from_directory_path(tmp.path()).unwrap())
            .unwrap();
        let _mount = fs
            .mount(
                "file:///",
                std::sync::Arc::new(cordis_fs::local::LocalFs::new()),
            )
            .unwrap();

        let err = match DevWatchCoordinator::start_with_signing(
            &fs,
            specs,
            Duration::from_millis(50),
            None,
        ) {
            Ok(_) => panic!("invalid glob must fail before starting watchers"),
            Err(err) => err,
        };
        assert!(
            matches!(err, BuildError::Config(ref msg) if msg.contains("watch_ignore")),
            "expected BuildError::Config from DevWatchCoordinator::start_with_signing, got: {err:?}"
        );
    }
}
