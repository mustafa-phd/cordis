use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use cordis_cli::{
    BuildError, BuildOptions, BuildRunOptions, CORDIS_PLUGIN_WIT, DEFAULT_IGNORED_WATCH_DIRS,
    EnvLoadOptions, KeygenOptions, NativeRuntime, PluginBuildConfig, PluginToolchain,
    SourceWatchIndex, VerifyWasmOptions, WorkerConfig, atomic_write_wasm, build_all_plugins,
    build_single_plugin, detect_plugin_toolchain, find_wasm_sidecar_manifest,
    format_manifest_inspect_output, load_wasm_manifest_file, matches_source_watch_path,
    matches_source_watch_path_for_toolchain, resolve_plugin_builds, run_build, run_keygen,
    run_manifest_compile, run_manifest_inspect, run_manifest_validate, run_verify_wasm, run_wit,
    source_watch_filter,
};
use cordis_fs::CompiledWatchFilter;
use cordis_logger::LoggerService;
use cordis_wasm_host::encode_postcard;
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

fn minimal_build_cfg(
    id: &str,
    source: &str,
    output: &str,
    toolchain: Option<PluginToolchain>,
) -> PluginBuildConfig {
    PluginBuildConfig {
        id: Some(id.to_string()),
        source: source.to_string(),
        toolchain,
        sign_key: None,
        watch: Vec::new(),
        watch_ignore: Vec::new(),
        ignore_dirs: Vec::new(),
        watch_extensions: Vec::new(),
        build: Vec::new(),
        output: output.to_string(),
        artifact: None,
    }
}

#[tokio::test]
async fn polyglot_auto_detection_preset_argv_missing_binary_and_o1_watch_sets() {
    type Fixture = (
        &'static str,
        &'static [(&'static str, &'static str)],
        PluginToolchain,
        &'static str,
    );
    let tmp = TempDir::new("polyglot-all");
    let fixtures: &[Fixture] = &[
        (
            "rust-p",
            &[("Cargo.toml", "[package]\nname=\"r\"\n")],
            PluginToolchain::Rust,
            "cargo",
        ),
        (
            "go-p",
            &[("go.mod", "module example.com/p\n")],
            PluginToolchain::Go,
            "tinygo",
        ),
        (
            "py-p",
            &[("pyproject.toml", ""), ("plugin.py", "pass\n")],
            PluginToolchain::Python,
            "componentize-py",
        ),
        (
            "py-r",
            &[("requirements.txt", "componentize-py\n")],
            PluginToolchain::Python,
            "componentize-py",
        ),
        (
            "js-p",
            &[("package.json", "{}"), ("index.js", "export {}")],
            PluginToolchain::Js,
            "jco",
        ),
        (
            "ts-p",
            &[
                ("package.json", "{}"),
                ("tsconfig.json", "{}"),
                ("src/index.ts", "export {}"),
            ],
            PluginToolchain::Ts,
            "jco",
        ),
        (
            "c-p",
            &[("plugin.c", "int main(void){return 0;}\n")],
            PluginToolchain::C,
            "clang",
        ),
        (
            "cpp-p",
            &[
                ("CMakeLists.txt", "project(p)\n"),
                ("plugin.cpp", "int main(){return 0;}\n"),
            ],
            PluginToolchain::Cpp,
            "clang++",
        ),
    ];
    let mut configs = Vec::new();
    for (dir_name, files, expected_tc, _) in fixtures {
        let dir = tmp.path().join(dir_name);
        for (rel, body) in *files {
            let p = dir.join(rel);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(p, body).unwrap();
        }
        assert_eq!(detect_plugin_toolchain(&dir), Some(*expected_tc));
        configs.push(minimal_build_cfg(
            dir_name,
            &format!("./{dir_name}"),
            &format!("./dist/{dir_name}.wasm"),
            None,
        ));
    }

    let specs = resolve_plugin_builds(
        &configs,
        tmp.path(),
        &BuildRunOptions {
            release: true,
            ..BuildRunOptions::default()
        },
    )
    .expect("resolve polyglot specs");
    for (spec, (_, _, expected_tc, expected_bin)) in specs.iter().zip(fixtures.iter()) {
        assert_eq!(spec.toolchain, *expected_tc);
        assert_eq!(spec.command_argv[0], *expected_bin);
        assert!(!matches!(
            spec.command_argv[0].as_str(),
            "sh" | "/bin/sh" | "cmd"
        ));
    }
    assert!(matches!(
        resolve_plugin_builds(
            &[minimal_build_cfg("bad", "./go-p", "./dist/go.so", None)],
            tmp.path(),
            &BuildRunOptions::default(),
        ),
        Err(BuildError::Policy(_))
    ));

    // Actionable error on missing binary
    let mut missing_cfg = minimal_build_cfg(
        "missing-go",
        "./go-p",
        "./dist/m.wasm",
        Some(PluginToolchain::Go),
    );
    missing_cfg.build = vec!["__cordis_missing_tinygo__".into()];
    let missing_spec =
        resolve_plugin_builds(&[missing_cfg], tmp.path(), &BuildRunOptions::default()).unwrap();
    match build_single_plugin(&missing_spec[0]).await.unwrap_err() {
        BuildError::Spawn { message, .. } => {
            assert!(
                message.contains("toolchain `go`") && message.contains("TinyGo"),
                "{message}"
            );
        }
        other => panic!("expected BuildError::Spawn, got {other:?}"),
    }

    // O(1) watch sets: default caches, .wasm/.wasm.sig, custom ignore_dirs, and per-preset extensions + .wit
    let empty = HashSet::new();
    let sig_ext: HashSet<String> = ["sig".into()].into_iter().collect();
    let custom_ignore: HashSet<String> = ["vendor".into()].into_iter().collect();
    for dir in DEFAULT_IGNORED_WATCH_DIRS {
        assert!(!matches_source_watch_path(
            &format!("{dir}/src/lib.rs"),
            false,
            &empty
        ));
        assert!(!matches_source_watch_path_for_toolchain(
            &format!("nested/{dir}/main.go"),
            false,
            PluginToolchain::Go,
            &empty,
            None,
            &empty,
            &empty
        ));
    }
    for out in ["out/p.wasm", "out/p.wasm.sig", "out/p.WASM.SIG"] {
        assert!(!matches_source_watch_path_for_toolchain(
            out,
            false,
            PluginToolchain::Rust,
            &empty,
            None,
            &empty,
            &sig_ext
        ));
    }
    assert!(!matches_source_watch_path_for_toolchain(
        "vendor/mod.go",
        false,
        PluginToolchain::Go,
        &empty,
        None,
        &custom_ignore,
        &empty
    ));

    for (tc, yes, no) in [
        (
            PluginToolchain::Rust,
            &["src/lib.rs", "Cargo.toml", "a.wit"][..],
            &["main.go", "app.py"][..],
        ),
        (
            PluginToolchain::Go,
            &["main.go", "go.mod", "go.sum", "a.wit"],
            &["lib.rs", "app.py"],
        ),
        (
            PluginToolchain::Python,
            &[
                "app.py",
                "a.pyi",
                "pyproject.toml",
                "requirements.txt",
                "a.wit",
            ],
            &["lib.rs", "main.go"],
        ),
        (
            PluginToolchain::Js,
            &["index.js", "a.mjs", "b.cjs", "package.json", "a.wit"],
            &["index.ts", "lib.rs"],
        ),
        (
            PluginToolchain::Ts,
            &[
                "index.ts",
                "a.mts",
                "b.cts",
                "a.js",
                "tsconfig.json",
                "package.json",
                "a.wit",
            ],
            &["lib.rs", "main.go"],
        ),
        (
            PluginToolchain::C,
            &["p.c", "a.h", "CMakeLists.txt", "Makefile", "a.wit"],
            &["p.cpp", "lib.rs"],
        ),
        (
            PluginToolchain::Cpp,
            &["p.cpp", "a.cc", "b.cxx", "a.hpp", "CMakeLists.txt", "a.wit"],
            &["lib.rs", "main.go"],
        ),
    ] {
        for p in yes {
            assert!(
                matches_source_watch_path_for_toolchain(p, false, tc, &empty, None, &empty, &empty),
                "{tc}: {p}"
            );
        }
        for p in no {
            assert!(
                !matches_source_watch_path_for_toolchain(
                    p, false, tc, &empty, None, &empty, &empty
                ),
                "{tc}: {p}"
            );
        }
    }
    let idx = SourceWatchIndex::from_specs(&specs);
    assert!(
        idx.preset_extensions_for(&specs[1].source_dir)
            .unwrap()
            .contains("go")
    );
}

#[tokio::test]
async fn polyglot_signing_strict_boot_wit_and_manifest_roundtrip() {
    let tmp = TempDir::new("polyglot-sign-tool");
    let sk_path = tmp.path().join("dev.sk");
    let pk_path = tmp.path().join("dev.pk");
    run_keygen(&KeygenOptions {
        out_secret: sk_path.to_string_lossy().into_owned(),
        out_public: pk_path.to_string_lossy().into_owned(),
        force: true,
    })
    .unwrap();

    let plug_dir = tmp.path().join("plug");
    std::fs::create_dir_all(&plug_dir).unwrap();
    let wasm_bytes =
        build_static_component_wasm(&encode_postcard(&RevPayload { rev: 42 }).unwrap());
    std::fs::write(plug_dir.join("prebuilt.wasm"), &wasm_bytes).unwrap();

    // 1. Per-plugin sign_key + verify-wasm
    let mut per_cfg = minimal_build_cfg(
        "signed-go",
        "./plug",
        "./dist/per.wasm",
        Some(PluginToolchain::Go),
    );
    per_cfg.sign_key = Some("./dev.sk".into());
    per_cfg.build = vec!["cp".into(), "prebuilt.wasm".into(), "staged.wasm".into()];
    per_cfg.artifact = Some("./staged.wasm".into());
    let specs = resolve_plugin_builds(&[per_cfg], tmp.path(), &BuildRunOptions::default()).unwrap();
    assert!(build_all_plugins(&specs, Some(1)).await.is_ok());
    let verified = run_verify_wasm(&VerifyWasmOptions {
        wasm_path: tmp
            .path()
            .join("dist/per.wasm")
            .to_string_lossy()
            .into_owned(),
        sig_path: None,
        trust_keys: vec![pk_path.to_string_lossy().into_owned()],
        plugin_name: Some("signed-go".into()),
    })
    .expect("signature must verify");
    assert_eq!(verified.plugin_name.as_deref(), Some("signed-go"));

    // 2. CLI `--sign-key` via `run_build` + strict `NativeRuntime::boot`
    let cfg_path = tmp.path().join("cordis.yml");
    std::fs::write(
        &cfg_path,
        "- id: cli-signed\n  source: ./plug\n  build: [cp, prebuilt.wasm, staged.wasm]\n  artifact: ./staged.wasm\n  output: ./dist/cli-signed.wasm\n",
    )
    .unwrap();
    assert_eq!(
        run_build(
            &BuildOptions {
                path: cfg_path.to_string_lossy().into_owned(),
                release: false,
                target: "wasm32-wasip2".into(),
                jobs: Some(1),
                sign_key: Some(sk_path.to_string_lossy().into_owned()),
                env: EnvLoadOptions::default(),
            },
            &BTreeMap::new(),
        )
        .await
        .unwrap(),
        0
    );
    let runtime_cfg = tmp.path().join("runtime.yml");
    std::fs::write(&runtime_cfg, "[]\n").unwrap();
    let logger_svc = LoggerService::new();
    let rt = NativeRuntime::boot_with_options(
        &WorkerConfig {
            path: runtime_cfg.to_string_lossy().into_owned(),
            wasm_plugins: vec![
                tmp.path()
                    .join("dist/cli-signed.wasm")
                    .to_string_lossy()
                    .into_owned(),
            ],
            trust_keys: vec![pk_path.to_string_lossy().into_owned()],
            allow_unsigned_wasm: false,
            ..WorkerConfig::default()
        },
        &logger_svc.logger("strict-boot"),
        Some(&BTreeMap::new()),
        &[],
    )
    .await
    .expect("signed plugin boots under Strict trust policy");
    rt.shutdown(None).await;

    // 3. `cordis wit` exact match
    let expected_wit = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../cordis-wasm-host/wit/cordis-plugin.wit"),
    )
    .unwrap();
    assert_eq!(CORDIS_PLUGIN_WIT, expected_wit);
    let wit_out = tmp.path().join("nested/cordis-plugin.wit");
    let wit_res = run_wit(Some(&wit_out.to_string_lossy())).unwrap();
    assert_eq!(wit_res.bytes_written, expected_wit.len());
    assert_eq!(std::fs::read_to_string(&wit_out).unwrap(), expected_wit);

    // 4. `cordis manifest compile|inspect|validate` + sidecar discovery
    let demo_wasm = tmp.path().join("demo.wasm");
    std::fs::write(&demo_wasm, b"\0asm\x01\x00\x00\x00").unwrap();
    let json_in = tmp.path().join("demo.manifest.json");
    std::fs::write(
        &json_in,
        r#"{"name":"demo-poly","inject":["logger","http"],"allowed_events":["app:ready"],"fs_root":"data"}"#,
    )
    .unwrap();
    let postcard_out = tmp.path().join("demo.wasm.postcard");
    let compiled = run_manifest_compile(
        &json_in.to_string_lossy(),
        Some(&postcard_out.to_string_lossy()),
    )
    .unwrap();
    assert_eq!(compiled.plugin_name, "demo-poly");
    assert_eq!(
        find_wasm_sidecar_manifest(&demo_wasm).as_deref(),
        Some(postcard_out.as_path())
    );
    let loaded = load_wasm_manifest_file(&postcard_out).unwrap();
    assert_eq!(loaded.name, "demo-poly");
    assert_eq!(loaded.fs_root.as_deref(), Some("data"));

    let inspected = run_manifest_inspect(&postcard_out.to_string_lossy()).unwrap();
    assert!(
        format_manifest_inspect_output(&inspected, false)
            .unwrap()
            .contains("http, logger")
    );
    assert!(
        format_manifest_inspect_output(&inspected, true)
            .unwrap()
            .contains("\"demo-poly\"")
    );
    let validated = run_manifest_validate(&postcard_out.to_string_lossy()).unwrap();
    assert!(validated.valid && validated.inject_count == 2);

    let bad_json = tmp.path().join("bad.json");
    std::fs::write(&bad_json, r#"{"name":"bad","inject":[""]}"#).unwrap();
    assert!(run_manifest_compile(&bad_json.to_string_lossy(), None).is_err());
}
