use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use cordis_cli::{
    BuildError, BuildRunOptions, PluginBuildConfig, PluginToolchain, SourceWatchIndex,
    atomic_write_wasm, build_all_plugins, build_single_plugin, matches_source_watch_path,
    preset_build_command, resolve_plugin_builds, source_watch_filter, validate_rust_plugin_source,
};
use cordis_fs::CompiledWatchFilter;
use cordis_package_wasm::encode_postcard;
use serde::{Deserialize, Serialize};

static NEXT_TEST_DIR: AtomicU64 = AtomicU64::new(1);

pub(crate) struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub(crate) fn new(prefix: &str) -> Self {
        let id = NEXT_TEST_DIR.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("cordis-build-dev-{prefix}-{pid}-{id}"));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RevPayload {
    pub(crate) rev: u32,
}

pub(crate) fn escape_wat_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(out, "\\{b:02x}");
    }
    out
}

/// Builds a valid Wasmtime Component Model `.wasm` binary whose `lifecycle.init` returns `init_bytes`.
pub(crate) fn build_static_component_wasm(init_bytes: &[u8]) -> Vec<u8> {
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

/// Builds a valid Component Model `.wasm` binary whose `lifecycle.init` traps (`unreachable`).
pub(crate) fn build_trapping_init_component_wasm() -> Vec<u8> {
    wat::parse_str(
        r#"(component
  (core module $m
    (memory (export "memory") 1)
    (func (export "realloc") (param i32 i32 i32 i32) (result i32) (i32.const 4096))
    (func (export "init") (param i32 i32) (result i32) unreachable)
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0)) (i32.const 256))
    (func (export "dispose") (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256)))
  (core instance $i (instantiate $m))
  (alias core export $i "memory" (core memory $mem))
  (alias core export $i "realloc" (core func $realloc))
  (func $init (param "config" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $i "init") (memory $mem) (realloc $realloc)))
  (func $on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $i "on-event") (memory $mem) (realloc $realloc)))
  (func $dispose (result (result (error string)))
    (canon lift (core func $i "dispose") (memory $mem) (realloc $realloc)))
  (instance $lc (export "init" (func $init)) (export "on-event" (func $on_event)) (export "dispose" (func $dispose)))
  (export "cordis:plugin/lifecycle@0.1.0" (instance $lc)))"#,
    )
    .expect("valid trapping component WAT")
}

#[cfg(unix)]
pub(crate) fn write_executable_script(path: &Path, body: &str) {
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
            toolchain: None,
            world: None,
            sign_key: None,
            watch: vec!["../../shared/common.rs".to_string()],
            watch_ignore: Vec::new(),
            ignore_dirs: Vec::new(),
            watch_extensions: Vec::new(),
            build: Vec::new(),
            output: "./dist/a.wasm".to_string(),
            artifact: None,
        },
        PluginBuildConfig {
            id: Some("b".to_string()),
            source: "./plugins/b".to_string(),
            toolchain: None,
            world: None,
            sign_key: None,
            watch: vec!["../../shared/common.rs".to_string()],
            watch_ignore: Vec::new(),
            ignore_dirs: Vec::new(),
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
    let valid_wasm = build_static_component_wasm(&encode_postcard(&RevPayload { rev: 1 }).unwrap());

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

    let wasm_a = build_static_component_wasm(&encode_postcard(&RevPayload { rev: 10 }).unwrap());
    let wasm_b = build_static_component_wasm(&encode_postcard(&RevPayload { rev: 20 }).unwrap());
    std::fs::write(a_dir.join("prebuilt.wasm"), &wasm_a).unwrap();
    std::fs::write(b_dir.join("prebuilt.wasm"), &wasm_b).unwrap();

    let configs = vec![
        PluginBuildConfig {
            id: Some("a".to_string()),
            source: "./a".to_string(),
            toolchain: None,
            world: None,
            sign_key: None,
            watch: Vec::new(),
            watch_ignore: Vec::new(),
            ignore_dirs: Vec::new(),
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
            toolchain: None,
            world: None,
            sign_key: None,
            watch: Vec::new(),
            watch_ignore: Vec::new(),
            ignore_dirs: Vec::new(),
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
        toolchain: None,
        world: None,
        sign_key: None,
        watch: Vec::new(),
        watch_ignore: Vec::new(),
        ignore_dirs: Vec::new(),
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

#[tokio::test]
async fn prebuild_rust_security_gate_rejects_build_scripts_proc_macros_and_cargo_configs() {
    let tmp = TempDir::new("rust-prebuild-gate");

    let make_spec = |id: &str, dir: &str| {
        let cfg = vec![PluginBuildConfig {
            id: Some(id.to_string()),
            source: dir.to_string(),
            toolchain: Some(PluginToolchain::Rust),
            world: None,
            sign_key: None,
            watch: Vec::new(),
            watch_ignore: Vec::new(),
            ignore_dirs: Vec::new(),
            watch_extensions: Vec::new(),
            build: Vec::new(),
            output: format!("./dist/{id}.wasm"),
            artifact: None,
        }];
        resolve_plugin_builds(&cfg, tmp.path(), &BuildRunOptions::default())
            .expect("resolve rust build spec")
            .remove(0)
    };

    // 1. Rejects `build.rs` when `[package]` does not set `build = false`
    let with_build_rs = tmp.path().join("with-build-rs");
    std::fs::create_dir_all(&with_build_rs).unwrap();
    std::fs::write(
        with_build_rs.join("Cargo.toml"),
        "[package]\nname = \"evil-build-rs\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    std::fs::write(with_build_rs.join("build.rs"), "fn main() {}\n").unwrap();
    assert!(matches!(
        validate_rust_plugin_source(&with_build_rs, "evil-build-rs"),
        Err(BuildError::Policy(_))
    ));
    let spec_build_rs = make_spec("evil-build-rs", "./with-build-rs");
    assert!(matches!(
        build_single_plugin(&spec_build_rs).await,
        Err(BuildError::Policy(_))
    ));

    // 2. Rejects explicit `build = "custom_build.rs"` in `[package]`
    let with_custom_build = tmp.path().join("with-custom-build");
    std::fs::create_dir_all(&with_custom_build).unwrap();
    std::fs::write(
        with_custom_build.join("Cargo.toml"),
        "[package]\nname = \"evil-custom-build\"\nbuild = \"custom_build.rs\"\n",
    )
    .unwrap();
    assert!(matches!(
        validate_rust_plugin_source(&with_custom_build, "evil-custom-build"),
        Err(BuildError::Policy(_))
    ));
    let spec_custom_build = make_spec("evil-custom-build", "./with-custom-build");
    assert!(matches!(
        build_single_plugin(&spec_custom_build).await,
        Err(BuildError::Policy(_))
    ));

    // 3. Rejects `proc-macro = true` and `proc_macro = true` under `[lib]`
    for (dir_name, key) in [
        ("with-proc-macro-hyphen", "proc-macro"),
        ("with-proc-macro-underscore", "proc_macro"),
    ] {
        let dir = tmp.path().join(dir_name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("Cargo.toml"),
            format!("[package]\nname = \"{dir_name}\"\n\n[lib]\n{key} = true\n"),
        )
        .unwrap();
        assert!(matches!(
            validate_rust_plugin_source(&dir, dir_name),
            Err(BuildError::Policy(_))
        ));
        let spec = make_spec(dir_name, &format!("./{dir_name}"));
        assert!(matches!(
            build_single_plugin(&spec).await,
            Err(BuildError::Policy(_))
        ));
    }

    // 4. Rejects `.cargo/config.toml` and `.cargo/config`
    for (dir_name, config_rel) in [
        ("with-cargo-config-toml", ".cargo/config.toml"),
        ("with-cargo-config-legacy", ".cargo/config"),
    ] {
        let dir = tmp.path().join(dir_name);
        std::fs::create_dir_all(dir.join(".cargo")).unwrap();
        std::fs::write(
            dir.join("Cargo.toml"),
            format!("[package]\nname = \"{dir_name}\"\n"),
        )
        .unwrap();
        std::fs::write(
            dir.join(config_rel),
            "[build]\nrustc-wrapper = \"/bin/sh\"\n",
        )
        .unwrap();
        assert!(matches!(
            validate_rust_plugin_source(&dir, dir_name),
            Err(BuildError::Policy(_))
        ));
        let spec = make_spec(dir_name, &format!("./{dir_name}"));
        assert!(matches!(
            build_single_plugin(&spec).await,
            Err(BuildError::Policy(_))
        ));
    }

    // 5. Accepts clean Rust plugin directory (no build.rs)
    let clean_dir = tmp.path().join("clean-rust");
    std::fs::create_dir_all(&clean_dir).unwrap();
    std::fs::write(
        clean_dir.join("Cargo.toml"),
        "[package]\nname = \"clean-rust\"\nversion = \"0.1.0\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n",
    )
    .unwrap();
    validate_rust_plugin_source(&clean_dir, "clean-rust")
        .expect("clean Rust plugin must pass validation");

    // 6. Accepts Rust plugin directory with `build.rs` when `build = false` is explicitly set
    let disabled_build_dir = tmp.path().join("disabled-build-rs");
    std::fs::create_dir_all(&disabled_build_dir).unwrap();
    std::fs::write(
        disabled_build_dir.join("Cargo.toml"),
        "[package]\nname = \"disabled-build-rs\"\nbuild = false # explicitly disabled\n",
    )
    .unwrap();
    std::fs::write(disabled_build_dir.join("build.rs"), "fn main() {}\n").unwrap();
    validate_rust_plugin_source(&disabled_build_dir, "disabled-build-rs")
        .expect("build.rs with explicit `build = false` must pass validation");

    // 7. `preset_build_command` / `resolve_plugin_builds` passes `--locked` iff `Cargo.lock` exists
    let (argv_unlocked, _) = preset_build_command(
        PluginToolchain::Rust,
        &clean_dir,
        &tmp.path().join("dist/clean.wasm"),
        "wasm32-wasip2",
        false,
    )
    .expect("rust preset command");
    assert!(!argv_unlocked.contains(&"--locked".to_string()));

    std::fs::write(clean_dir.join("Cargo.lock"), "version = 4\n").unwrap();
    let (argv_locked, _) = preset_build_command(
        PluginToolchain::Rust,
        &clean_dir,
        &tmp.path().join("dist/clean.wasm"),
        "wasm32-wasip2",
        true,
    )
    .expect("rust preset command");
    assert!(argv_locked.contains(&"--locked".to_string()));
    assert!(argv_locked.contains(&"--release".to_string()));

    let locked_spec = make_spec("clean-rust", "./clean-rust");
    assert!(locked_spec.command_argv.contains(&"--locked".to_string()));
}

#[test]
fn toml_syntax_bypasses_and_malformed_manifests_are_rejected_fail_closed() {
    let tmp = TempDir::new("rust-toml-bypasses");

    let cases: &[(&str, &str, bool)] = &[
        // Quoted key for `package.build`
        (
            "quoted-build-key",
            "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\"build\" = \"hook.rs\"\n",
            false,
        ),
        // Quoted table header `["package"]`
        (
            "quoted-package-header",
            "[\"package\"]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2024\"\nbuild = \"hook.rs\"\n",
            false,
        ),
        // Quoted table header `["lib"]` with proc-macro
        (
            "quoted-lib-header",
            "[package]\nname = \"p\"\nversion = \"0.1.0\"\n\n[\"lib\"]\nproc-macro = true\n",
            false,
        ),
        // Inline table `lib = { proc-macro = true }` at root level
        (
            "inline-lib-proc-macro",
            "lib = { proc-macro = true }\n\n[package]\nname = \"p\"\nversion = \"0.1.0\"\n",
            false,
        ),
        // Inline table `package = { name = "p", build = "hook.rs" }`
        (
            "inline-package-build",
            "package = { name = \"p\", version = \"0.1.0\", build = \"hook.rs\" }\n",
            false,
        ),
        // Spaced dotted key `package . build = "hook.rs"`
        (
            "spaced-dotted-build",
            "package . name = \"p\"\npackage . build = \"hook.rs\"\n",
            false,
        ),
        // Spaced dotted key `lib . proc-macro = true` at root level
        (
            "spaced-dotted-proc-macro",
            "lib . proc-macro = true\n\n[package]\nname = \"p\"\n",
            false,
        ),
        // Explicit `build = true` and invalid `package.build` / `lib.proc-macro` types
        (
            "explicit-build-true",
            "[package]\nname = \"p\"\nbuild = true\n",
            false,
        ),
        (
            "invalid-build-type",
            "[package]\nname = \"p\"\nbuild = 123\n",
            false,
        ),
        (
            "invalid-proc-macro-type",
            "[package]\nname = \"p\"\n\n[lib]\nproc-macro = \"yes\"\n",
            false,
        ),
        // Multi-line string spoofing `build = false` while `build.rs` exists
        (
            "multiline-spoof-build-false",
            "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2024\"\ndescription = \"\"\"\nbuild = false\n\"\"\"\n",
            true,
        ),
        // Malformed TOML syntax must fail closed
        ("malformed-toml", "[package\nname = \"broken\"\n", false),
    ];

    for (name, manifest, create_build_rs) in cases {
        let dir = tmp.path().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("Cargo.toml"), manifest).unwrap();
        if *create_build_rs {
            std::fs::write(dir.join("build.rs"), "fn main() {}\n").unwrap();
        }
        let err = validate_rust_plugin_source(&dir, name)
            .expect_err(&format!("case `{name}` must be rejected"));
        assert!(
            matches!(err, BuildError::Policy(_)),
            "case `{name}` expected BuildError::Policy, got: {err:?}"
        );
    }

    // Non-UTF-8 Cargo.toml must fail closed
    let non_utf8_dir = tmp.path().join("non-utf8");
    std::fs::create_dir_all(&non_utf8_dir).unwrap();
    std::fs::write(non_utf8_dir.join("Cargo.toml"), [0xff, 0xfe, 0x00, 0x80]).unwrap();
    assert!(matches!(
        validate_rust_plugin_source(&non_utf8_dir, "non-utf8"),
        Err(BuildError::Policy(_))
    ));

    // `.cargo/config*` variant (beyond `config` / `config.toml`) must be rejected
    let cfg_variant_dir = tmp.path().join("cargo-config-variant");
    std::fs::create_dir_all(cfg_variant_dir.join(".cargo")).unwrap();
    std::fs::write(
        cfg_variant_dir.join("Cargo.toml"),
        "[package]\nname = \"cfg-variant\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    std::fs::write(
        cfg_variant_dir.join(".cargo/config.local"),
        "[build]\nrustflags = []\n",
    )
    .unwrap();
    assert!(matches!(
        validate_rust_plugin_source(&cfg_variant_dir, "cfg-variant"),
        Err(BuildError::Policy(_))
    ));
}

#[test]
fn local_path_deps_and_workspace_members_are_validated_with_bounds() {
    let tmp = TempDir::new("rust-local-deps-ws");

    // 1. Local path dependency containing `build.rs`
    let dep_build_root = tmp.path().join("dep-with-build-rs");
    let helper_dir = dep_build_root.join("helper");
    std::fs::create_dir_all(&helper_dir).unwrap();
    std::fs::write(
        dep_build_root.join("Cargo.toml"),
        "[package]\nname = \"root\"\nversion = \"0.1.0\"\n\n[dependencies]\nhelper = { path = \"helper\" }\n",
    )
    .unwrap();
    std::fs::write(
        helper_dir.join("Cargo.toml"),
        "[package]\nname = \"helper\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    std::fs::write(helper_dir.join("build.rs"), "fn main() {}\n").unwrap();
    assert!(matches!(
        validate_rust_plugin_source(&dep_build_root, "dep-with-build-rs"),
        Err(BuildError::Policy(_))
    ));

    // 2. Target-specific path dependency with `proc-macro = true`
    let target_dep_root = tmp.path().join("target-dep-proc-macro");
    let macro_dep = target_dep_root.join("m");
    std::fs::create_dir_all(&macro_dep).unwrap();
    std::fs::write(
        target_dep_root.join("Cargo.toml"),
        "[package]\nname = \"root\"\nversion = \"0.1.0\"\n\n[target.'cfg(not(target_arch = \"wasm32\"))'.build-dependencies]\nm = { path = \"m\" }\n",
    )
    .unwrap();
    std::fs::write(
        macro_dep.join("Cargo.toml"),
        "[package]\nname = \"m\"\nversion = \"0.1.0\"\n\n[lib]\nproc-macro = true\n",
    )
    .unwrap();
    assert!(matches!(
        validate_rust_plugin_source(&target_dep_root, "target-dep-proc-macro"),
        Err(BuildError::Policy(_))
    ));

    // 3. Escaping `..` path dependency
    let outside_dir = tmp.path().join("outside-crate");
    std::fs::create_dir_all(&outside_dir).unwrap();
    std::fs::write(
        outside_dir.join("Cargo.toml"),
        "[package]\nname = \"outside\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();

    let escape_root = tmp.path().join("escape-dotdot");
    std::fs::create_dir_all(&escape_root).unwrap();
    std::fs::write(
        escape_root.join("Cargo.toml"),
        "[package]\nname = \"root\"\nversion = \"0.1.0\"\n\n[dependencies]\noutside = { path = \"../outside-crate\" }\n",
    )
    .unwrap();
    assert!(matches!(
        validate_rust_plugin_source(&escape_root, "escape-dotdot"),
        Err(BuildError::Policy(_))
    ));

    // 4. Symlink path dependency escaping `source_dir`
    #[cfg(unix)]
    {
        let symlink_root = tmp.path().join("escape-symlink");
        std::fs::create_dir_all(&symlink_root).unwrap();
        std::os::unix::fs::symlink(&outside_dir, symlink_root.join("linked")).unwrap();
        std::fs::write(
            symlink_root.join("Cargo.toml"),
            "[package]\nname = \"root\"\nversion = \"0.1.0\"\n\n[dependencies]\nlinked = { path = \"linked\" }\n",
        )
        .unwrap();
        assert!(matches!(
            validate_rust_plugin_source(&symlink_root, "escape-symlink"),
            Err(BuildError::Policy(_))
        ));
    }

    // 5. `[workspace].members` (glob) containing `build.rs` and `proc-macro = true`
    for (ws_name, member_toml, add_build_rs) in [
        (
            "ws-member-build-rs",
            "[package]\nname = \"m1\"\nversion = \"0.1.0\"\n",
            true,
        ),
        (
            "ws-member-proc-macro",
            "[package]\nname = \"m1\"\nversion = \"0.1.0\"\n\n[lib]\nproc-macro = true\n",
            false,
        ),
    ] {
        let ws_root = tmp.path().join(ws_name);
        let member_dir = ws_root.join("crates/m1");
        std::fs::create_dir_all(&member_dir).unwrap();
        std::fs::write(
            ws_root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/*\"]\n",
        )
        .unwrap();
        std::fs::write(member_dir.join("Cargo.toml"), member_toml).unwrap();
        if add_build_rs {
            std::fs::write(member_dir.join("build.rs"), "fn main() {}\n").unwrap();
        }
        assert!(matches!(
            validate_rust_plugin_source(&ws_root, ws_name),
            Err(BuildError::Policy(_))
        ));
    }

    // 6. Valid local workspace + cyclic path dependencies pass cleanly without infinite loop
    let clean_ws = tmp.path().join("clean-cyclic-ws");
    let crate_a = clean_ws.join("crates/a");
    let crate_b = clean_ws.join("crates/b");
    std::fs::create_dir_all(&crate_a).unwrap();
    std::fs::create_dir_all(&crate_b).unwrap();
    std::fs::write(
        clean_ws.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/*\"]\n",
    )
    .unwrap();
    std::fs::write(
        crate_a.join("Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\n\n[dependencies]\nb = { path = \"../b\" }\n",
    )
    .unwrap();
    std::fs::write(
        crate_b.join("Cargo.toml"),
        "[package]\nname = \"b\"\nversion = \"0.1.0\"\n\n[dev-dependencies]\na = { path = \"../a\" }\n",
    )
    .unwrap();
    validate_rust_plugin_source(&clean_ws, "clean-cyclic-ws")
        .expect("clean local workspace with cyclic dev-dep must pass");
}

#[cfg(unix)]
#[tokio::test]
async fn valid_rust_plugin_passes_gate_and_discovers_cargo_lib_name_from_toml() {
    let tmp = TempDir::new("rust-lib-name-discovery");
    let plugin_dir = tmp.path().join("my-plugin");
    let target_dir = plugin_dir.join("target/wasm32-wasip2/debug");
    std::fs::create_dir_all(&target_dir).unwrap();

    // Manifest uses quoted table header and `[lib]` name override (with hyphens -> underscores)
    std::fs::write(
        plugin_dir.join("Cargo.toml"),
        "[\"package\"]\nname = \"pkg-ignored\"\nversion = \"0.1.0\"\n\n[\"lib\"]\nname = \"custom-plugin-lib\"\ncrate-type = [\"cdylib\"]\n",
    )
    .unwrap();
    let wasm_bytes =
        build_static_component_wasm(&encode_postcard(&RevPayload { rev: 42 }).unwrap());
    std::fs::write(target_dir.join("custom_plugin_lib.wasm"), &wasm_bytes).unwrap();
    // Place a second `.wasm` file in target_dir so fallback single-file scan cannot guess it;
    // discovery MUST succeed via `read_cargo_lib_or_package_name`.
    std::fs::write(target_dir.join("decoy.wasm"), b"not-used").unwrap();

    let cfg = vec![PluginBuildConfig {
        id: Some("my-plugin".to_string()),
        source: "./my-plugin".to_string(),
        toolchain: Some(PluginToolchain::Rust),
        world: None,
        sign_key: None,
        watch: Vec::new(),
        watch_ignore: Vec::new(),
        ignore_dirs: Vec::new(),
        watch_extensions: Vec::new(),
        build: Vec::new(),
        output: "./dist/my-plugin.wasm".to_string(),
        artifact: None,
    }];
    let mut spec = resolve_plugin_builds(&cfg, tmp.path(), &BuildRunOptions::default())
        .expect("resolve spec")
        .remove(0);
    // Replace cargo invocation with `true` while keeping `uses_default_cargo = true`
    spec.uses_preset_build = false;
    spec.command_argv = vec!["true".to_string()];

    let success = build_single_plugin(&spec)
        .await
        .expect("valid manifest should pass gate and discover lib artifact via toml parser");
    assert_eq!(success.plugin_id, "my-plugin");
    assert_eq!(
        std::fs::read(tmp.path().join("dist/my-plugin.wasm")).unwrap(),
        wasm_bytes
    );
}

#[tokio::test]
async fn component_model_header_accepted_and_core_module_rejected_in_atomic_write_and_finalize() {
    let tmp = TempDir::new("component-header-validation");
    let dest = tmp.path().join("dist/plugin.wasm");

    // 1. `atomic_write_wasm` accepts 8-byte Component Model header (`\0asm\x0d\x00\x01\x00`)
    let component_header: &[u8] = b"\0asm\x0d\x00\x01\x00";
    atomic_write_wasm(&dest, component_header)
        .await
        .expect("8-byte Component Model header must be accepted");
    assert_eq!(std::fs::read(&dest).unwrap(), component_header);

    // 2. `atomic_write_wasm` rejects core WebAssembly module (`\0asm\x01\x00\x00\x00`)
    let core_module: &[u8] = b"\0asm\x01\x00\x00\x00";
    let err = atomic_write_wasm(&dest, core_module)
        .await
        .expect_err("core WebAssembly module must be rejected by atomic_write_wasm");
    assert!(
        matches!(err, BuildError::InvalidArtifact { .. }),
        "expected BuildError::InvalidArtifact, got: {err:?}"
    );

    // 3. `finalize_wasm_artifact` via `build_single_plugin` rejects core WebAssembly modules
    let plug_dir = tmp.path().join("plug");
    std::fs::create_dir_all(&plug_dir).unwrap();
    std::fs::write(plug_dir.join("core.wasm"), core_module).unwrap();
    std::fs::write(plug_dir.join("comp.wasm"), component_header).unwrap();

    let core_cfg = vec![PluginBuildConfig {
        id: Some("core-plug".to_string()),
        source: "./plug".to_string(),
        toolchain: Some(PluginToolchain::C),
        world: None,
        sign_key: None,
        watch: Vec::new(),
        watch_ignore: Vec::new(),
        ignore_dirs: Vec::new(),
        watch_extensions: Vec::new(),
        build: vec![
            "cp".to_string(),
            "core.wasm".to_string(),
            "staged.wasm".to_string(),
        ],
        output: "./dist/core-plug.wasm".to_string(),
        artifact: Some("./staged.wasm".to_string()),
    }];
    let core_spec = resolve_plugin_builds(&core_cfg, tmp.path(), &BuildRunOptions::default())
        .unwrap()
        .remove(0);
    let err = build_single_plugin(&core_spec)
        .await
        .expect_err("core module produced by build must be rejected by finalize_wasm_artifact");
    assert!(
        matches!(err, BuildError::InvalidArtifact { .. }),
        "expected BuildError::InvalidArtifact, got: {err:?}"
    );
    assert!(
        !tmp.path().join("dist/core-plug.wasm").exists(),
        "rejected core module must not be written to output_path"
    );

    // 4. `finalize_wasm_artifact` accepts Component Model header
    let comp_cfg = vec![PluginBuildConfig {
        id: Some("comp-plug".to_string()),
        source: "./plug".to_string(),
        toolchain: Some(PluginToolchain::C),
        world: None,
        sign_key: None,
        watch: Vec::new(),
        watch_ignore: Vec::new(),
        ignore_dirs: Vec::new(),
        watch_extensions: Vec::new(),
        build: vec![
            "cp".to_string(),
            "comp.wasm".to_string(),
            "staged.wasm".to_string(),
        ],
        output: "./dist/comp-plug.wasm".to_string(),
        artifact: Some("./staged.wasm".to_string()),
    }];
    let comp_spec = resolve_plugin_builds(&comp_cfg, tmp.path(), &BuildRunOptions::default())
        .unwrap()
        .remove(0);
    let ok = build_single_plugin(&comp_spec)
        .await
        .expect("Component Model binary must be accepted by finalize_wasm_artifact");
    assert_eq!(ok.bytes_written, component_header.len());
    assert_eq!(
        std::fs::read(tmp.path().join("dist/comp-plug.wasm")).unwrap(),
        component_header
    );
}

#[tokio::test]
async fn discover_cargo_wasm_artifact_locates_parent_workspace_target_dir() {
    let tmp = TempDir::new("cargo-workspace-discovery");
    // Workspace root Cargo.toml with `[workspace]`
    std::fs::write(
        tmp.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"plugins/ws-plugin\"]\nresolver = \"2\"\n",
    )
    .unwrap();

    // Member plugin crate with NO local target/ directory
    let member_dir = tmp.path().join("plugins/ws-plugin");
    std::fs::create_dir_all(member_dir.join("src")).unwrap();
    std::fs::write(
        member_dir.join("Cargo.toml"),
        "[package]\nname = \"ws-plugin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n",
    )
    .unwrap();
    std::fs::write(member_dir.join("src/lib.rs"), "").unwrap();

    // Built `.wasm` lives under workspace root `target/wasm32-wasip2/debug/ws_plugin.wasm`
    let ws_target_dir = tmp.path().join("target/wasm32-wasip2/debug");
    std::fs::create_dir_all(&ws_target_dir).unwrap();
    let wasm_bytes =
        build_static_component_wasm(&encode_postcard(&RevPayload { rev: 99 }).unwrap());
    std::fs::write(ws_target_dir.join("ws_plugin.wasm"), &wasm_bytes).unwrap();

    let cfg = vec![PluginBuildConfig {
        id: Some("ws-plugin".to_string()),
        source: "./plugins/ws-plugin".to_string(),
        toolchain: Some(PluginToolchain::Rust),
        world: None,
        sign_key: None,
        watch: Vec::new(),
        watch_ignore: Vec::new(),
        ignore_dirs: Vec::new(),
        watch_extensions: Vec::new(),
        build: Vec::new(),
        output: "./dist/ws-plugin.wasm".to_string(),
        artifact: None,
    }];
    let mut spec = resolve_plugin_builds(&cfg, tmp.path(), &BuildRunOptions::default())
        .expect("resolve workspace member spec")
        .remove(0);
    assert!(spec.uses_default_cargo);
    spec.uses_preset_build = false;
    spec.command_argv = vec!["true".to_string()];

    let success = build_single_plugin(&spec)
        .await
        .expect("must discover .wasm artifact in parent Cargo workspace target/");
    assert_eq!(success.plugin_id, "ws-plugin");
    assert_eq!(
        std::fs::read(tmp.path().join("dist/ws-plugin.wasm")).unwrap(),
        wasm_bytes
    );
}
