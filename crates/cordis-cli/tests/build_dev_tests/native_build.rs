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
    );
    assert!(!argv_unlocked.contains(&"--locked".to_string()));

    std::fs::write(clean_dir.join("Cargo.lock"), "version = 4\n").unwrap();
    let (argv_locked, _) = preset_build_command(
        PluginToolchain::Rust,
        &clean_dir,
        &tmp.path().join("dist/clean.wasm"),
        "wasm32-wasip2",
        true,
    );
    assert!(argv_locked.contains(&"--locked".to_string()));
    assert!(argv_locked.contains(&"--release".to_string()));

    let locked_spec = make_spec("clean-rust", "./clean-rust");
    assert!(locked_spec.command_argv.contains(&"--locked".to_string()));
}
