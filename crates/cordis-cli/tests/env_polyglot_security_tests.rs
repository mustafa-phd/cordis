use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use cordis_cli::include::{ComponentMap, parse_yaml};
use cordis_cli::{
    BuildError, DEFAULT_IGNORED_WATCH_DIRS, EnvLoadOptions, KeygenOptions, PluginToolchain,
    ResolvedPluginBuild, SignWasmOptions, Supervisor, VerifyWasmOptions, WorkerConfig,
    WorkerLaunchSpec, build_single_plugin_with_signing, check_yaml_content, extra_env_pairs,
    is_allowed_preset_compiler, is_dangerous_env_key, load_cli_env_for_config_with_process_env,
    load_secret_key, load_secret_key_async, matches_source_watch_path_with_filters,
    normalize_config_keys, parse_env_config_value, preset_build_steps, register_builtin_components,
    resolve_watched_env_paths, run_check_with_env, run_doctor_with_env, run_keygen, run_sign_wasm,
    run_verify_wasm, validate_polyglot_plugin_source, validate_rust_plugin_source,
};
use cordis_core::{Context, FiberOptions};
use cordis_fs::Fs;
use cordis_logger::LoggerService;
use cordis_package_wasm::ServerRouteRegistry;

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        static CTR: AtomicU64 = AtomicU64::new(0);
        let id = CTR.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("cordis-cli-sec-{}-{id}", std::process::id()));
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

const VALID_COMPONENT_WASM: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00];
const CORE_MODULE_WASM: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

#[test]
fn p1_cli_env_loads_absolute_and_symlinked_env_files_and_tracks_watch_paths() {
    let app_dir = TempDir::new();
    let secret_dir = TempDir::new();
    let cfg = app_dir.path().join("cordis.yml");
    std::fs::write(&cfg, "plugins: []\n").unwrap();

    let real_secret = secret_dir.path().join("real.env");
    std::fs::write(&real_secret, "API_SECRET=top-secret\n").unwrap();
    #[cfg(unix)]
    let mount_path = {
        let link = secret_dir.path().join("mounted.env");
        std::os::unix::fs::symlink(&real_secret, &link).unwrap();
        link
    };
    #[cfg(not(unix))]
    let mount_path = real_secret.clone();

    let opts = EnvLoadOptions {
        mode: Some("production".into()),
        env_files: vec![mount_path.to_string_lossy().into_owned()],
        no_env: false,
        ..EnvLoadOptions::default()
    };
    let res =
        load_cli_env_for_config_with_process_env(cfg.to_str().unwrap(), &opts, &BTreeMap::new())
            .unwrap();
    assert_eq!(res.loaded.env.get("API_SECRET"), Some("top-secret"));

    // Watch paths include the explicit absolute --env-file
    let watched = resolve_watched_env_paths(&cfg, &opts, &BTreeMap::new());
    assert!(watched.contains(&mount_path));

    // Reject directory, NUL byte, and oversized explicit --env-file
    let dir_opts = EnvLoadOptions {
        mode: None,
        env_files: vec![secret_dir.path().to_string_lossy().into_owned()],
        no_env: false,
        ..EnvLoadOptions::default()
    };
    assert!(
        load_cli_env_for_config_with_process_env(
            cfg.to_str().unwrap(),
            &dir_opts,
            &BTreeMap::new()
        )
        .is_err()
    );

    let nul_opts = EnvLoadOptions {
        mode: None,
        env_files: vec!["bad\0.env".into()],
        no_env: false,
        ..EnvLoadOptions::default()
    };
    assert!(
        load_cli_env_for_config_with_process_env(
            cfg.to_str().unwrap(),
            &nul_opts,
            &BTreeMap::new()
        )
        .is_err()
    );

    let big_file = secret_dir.path().join("big.env");
    std::fs::write(&big_file, vec![b'A'; 1024 * 1024 + 16]).unwrap();
    let big_opts = EnvLoadOptions {
        mode: None,
        env_files: vec![big_file.to_string_lossy().into_owned()],
        no_env: false,
        ..EnvLoadOptions::default()
    };
    assert!(
        load_cli_env_for_config_with_process_env(
            cfg.to_str().unwrap(),
            &big_opts,
            &BTreeMap::new()
        )
        .is_err()
    );
}

#[tokio::test]
async fn p1_builtin_env_service_anchors_relative_env_dir_and_rejects_escape() {
    let dir = TempDir::new();
    let sub = dir.path().join("config");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::write(sub.join(".env"), "GREETING=hello-cordis\n").unwrap();

    let ctx = Context::new();
    let map = ComponentMap::new();
    let logger_svc = LoggerService::new();
    register_builtin_components(
        &map,
        Fs::new(),
        logger_svc.logger("test"),
        Some(dir.path().to_path_buf()),
        Some(Arc::new(BTreeMap::new())),
        ServerRouteRegistry::new(),
        false,
        None,
    );
    let comp = map.get("@cordisjs/env").expect("registered");
    let decl = parse_yaml("envDir: config\n").value;
    let parsed_cfg = parse_env_config_value(&decl).unwrap();
    assert_eq!(parsed_cfg.env_dir.as_deref(), Some("config"));

    let norm = normalize_config_keys(&decl);
    assert!(
        norm.as_object()
            .unwrap()
            .iter()
            .any(|(k, _)| k == "env_dir")
    );

    let fiber = ctx
        .use_component_with(comp.clone(), Arc::new(decl), FiberOptions::default())
        .unwrap();
    fiber.await_active().await.unwrap();
    let loaded = ctx
        .get_named::<cordis_cli::env::LoadedEnv>("std:env")
        .unwrap();
    assert_eq!(loaded.env.get("GREETING"), Some("hello-cordis"));

    // Untrusted parent traversal escape must fail
    let bad_decl = parse_yaml("envDir: ../outside\n").value;
    let bad_res = match ctx.use_component_with(comp, Arc::new(bad_decl), FiberOptions::default()) {
        Ok(f) => f.await_active().await,
        Err(e) => Err(e),
    };
    assert!(bad_res.is_err());
}

#[test]
fn polyglot_gen_ignore_cpp_preset_and_wasm_component_header_validation() {
    assert!(DEFAULT_IGNORED_WATCH_DIRS.contains(&"gen"));
    assert!(!matches_source_watch_path_with_filters(
        "gen/plugin.c",
        PluginToolchain::Cpp,
        &[],
        &HashSet::new(),
        None,
    ));
    assert!(matches_source_watch_path_with_filters(
        "src/plugin.cpp",
        PluginToolchain::Cpp,
        &[],
        &HashSet::new(),
        None,
    ));

    let dir = TempDir::new();
    let steps = preset_build_steps(
        PluginToolchain::Cpp,
        dir.path(),
        "wasm32-wasip2",
        "plugin",
        true,
        Path::new("out.wasm"),
    );
    assert_eq!(steps.len(), 3);
    assert_eq!(
        steps[0],
        vec![
            "wit-bindgen",
            "c",
            "--world",
            "plugin",
            "--out-dir",
            "gen",
            "wit"
        ]
    );
    assert_eq!(steps[1][0], "clang");
    assert!(steps[1].iter().any(|a| a == "-c"));
    assert!(steps[1].iter().any(|a| a == "gen/plugin.c"));
    assert!(steps[1].iter().any(|a| a == "gen/plugin.o"));
    assert_eq!(steps[2][0], "clang++");
    assert!(steps[2].iter().any(|a| a == "-std=c++20"));
    assert!(steps[2].iter().any(|a| a == "gen/plugin.o"));
    assert!(steps[2].iter().any(|a| a == "gen/plugin_component_type.o"));

    // Rust cargo gate rejects build.rs
    let bad_crate = TempDir::new();
    std::fs::write(
        bad_crate.path().join("Cargo.toml"),
        "[package]\nname=\"p\"\nversion=\"0.1.0\"\n",
    )
    .unwrap();
    std::fs::write(bad_crate.path().join("build.rs"), "fn main() {}\n").unwrap();
    assert!(validate_rust_plugin_source(bad_crate.path(), "bad").is_err());
}

#[tokio::test]
async fn ml_dsa_65_keygen_sign_verify_and_unix_hardening() {
    let dir = TempDir::new();
    let sk = dir.path().join("signing.sk");
    let pk = dir.path().join("signing.pk");

    let out = run_keygen(&KeygenOptions {
        out_secret: sk.to_string_lossy().into(),
        out_public: pk.to_string_lossy().into(),
        force: false,
    })
    .unwrap();
    assert_eq!(out.secret_key_path, sk);
    assert!(load_secret_key(&sk).is_ok());
    assert!(load_secret_key_async(&sk).await.is_ok());

    // Without --force, existing key refuses overwrite
    assert!(
        run_keygen(&KeygenOptions {
            out_secret: sk.to_string_lossy().into(),
            out_public: pk.to_string_lossy().into(),
            force: false,
        })
        .is_err()
    );

    // Without --force, if public key already exists, no orphan secret key is left behind
    let orphan_sk = dir.path().join("orphan.sk");
    assert!(
        run_keygen(&KeygenOptions {
            out_secret: orphan_sk.to_string_lossy().into(),
            out_public: pk.to_string_lossy().into(),
            force: false,
        })
        .is_err()
    );
    assert!(!orphan_sk.exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta1 = std::fs::symlink_metadata(&sk).unwrap();
        assert_eq!(meta1.permissions().mode() & 0o777, 0o600);
        let ino1 = meta1.ino();

        // --force atomically replaces with a new 0o600 inode
        run_keygen(&KeygenOptions {
            out_secret: sk.to_string_lossy().into(),
            out_public: pk.to_string_lossy().into(),
            force: true,
        })
        .unwrap();
        let meta2 = std::fs::symlink_metadata(&sk).unwrap();
        assert_eq!(meta2.permissions().mode() & 0o777, 0o600);
        assert_ne!(ino1, meta2.ino());

        // Symlink targets are refused both with and without --force
        let victim = dir.path().join("victim.txt");
        std::fs::write(&victim, "keep-me").unwrap();
        let link_sk = dir.path().join("link.sk");
        std::os::unix::fs::symlink(&victim, &link_sk).unwrap();
        for force in [false, true] {
            assert!(
                run_keygen(&KeygenOptions {
                    out_secret: link_sk.to_string_lossy().into(),
                    out_public: dir.path().join("link.pk").to_string_lossy().into(),
                    force,
                })
                .is_err()
            );
        }
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep-me");
    }

    // sign-wasm rejects non-component WASM headers and signs/verifies valid components
    let core_wasm = dir.path().join("core.wasm");
    std::fs::write(&core_wasm, CORE_MODULE_WASM).unwrap();
    assert!(
        run_sign_wasm(&SignWasmOptions {
            wasm_path: core_wasm.to_string_lossy().into(),
            secret_key_path: sk.to_string_lossy().into(),
            out_path: None,
            plugin_name: Some("core".into()),
        })
        .is_err()
    );

    let comp_wasm = dir.path().join("plugin.wasm");
    std::fs::write(&comp_wasm, VALID_COMPONENT_WASM).unwrap();
    let signed = run_sign_wasm(&SignWasmOptions {
        wasm_path: comp_wasm.to_string_lossy().into(),
        secret_key_path: sk.to_string_lossy().into(),
        out_path: None,
        plugin_name: Some("demo".into()),
    })
    .unwrap();
    let verified = run_verify_wasm(&VerifyWasmOptions {
        wasm_path: comp_wasm.to_string_lossy().into(),
        sig_path: Some(signed.signature_path.to_string_lossy().into()),
        trust_keys: vec![pk.to_string_lossy().into()],
        plugin_name: Some("demo".into()),
    })
    .unwrap();
    assert_eq!(verified.plugin_name.as_deref(), Some("demo"));

    // Diagnostics: check & doctor pass for valid signed component + fail for native plugin
    let cfg = dir.path().join("cordis.yml");
    std::fs::write(&cfg, "plugins:\n  - name: ./plugin.wasm\n").unwrap();
    let check_rep = run_check_with_env(&cfg, &[], &EnvLoadOptions::default(), &BTreeMap::new());
    assert!(check_rep.is_ok());
    let doc_rep = run_doctor_with_env(
        &cfg,
        &EnvLoadOptions::default(),
        &BTreeMap::new(),
        &[],
        &[pk.to_string_lossy().into()],
        false,
        dir.path(),
    );
    assert!(!doc_rep.has_failures());

    let bad_yaml = check_yaml_content(
        "plugins:\n  - name: ./bad.node\n",
        "cordis.yml",
        "development",
    );
    assert!(!bad_yaml.is_ok());
}

#[cfg(unix)]
fn write_executable_script(path: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p).unwrap();
    }
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[tokio::test]
async fn js_and_ts_presets_always_resolve_bare_jco_and_create_missing_output_dirs() {
    let dir = TempDir::new();
    let js_dir = dir.path().join("js-plugin");
    std::fs::create_dir_all(js_dir.join("src")).unwrap();
    std::fs::write(js_dir.join("package.json"), "{}").unwrap();
    std::fs::write(js_dir.join("src/index.js"), "export default {};\n").unwrap();
    #[cfg(unix)]
    write_executable_script(&js_dir.join("node_modules/.bin/jco"), "#!/bin/sh\nexit 0\n");
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(js_dir.join("node_modules/.bin")).unwrap();
        std::fs::write(js_dir.join("node_modules/.bin/jco"), "fake").unwrap();
    }

    let nested_out = dir.path().join("missing/nested/out/js.wasm");
    let js_steps = preset_build_steps(
        PluginToolchain::Js,
        &js_dir,
        "wasm32-wasip2",
        "plugin",
        false,
        &nested_out,
    );
    assert_eq!(js_steps.len(), 1);
    assert_eq!(js_steps[0][0], "jco");

    let ts_dir = dir.path().join("ts-plugin");
    std::fs::create_dir_all(ts_dir.join("src")).unwrap();
    std::fs::write(ts_dir.join("tsconfig.json"), "{}").unwrap();
    std::fs::write(ts_dir.join("src/index.ts"), "export default {};\n").unwrap();
    #[cfg(unix)]
    write_executable_script(&ts_dir.join("node_modules/.bin/jco"), "#!/bin/sh\nexit 0\n");
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(ts_dir.join("node_modules/.bin")).unwrap();
        std::fs::write(ts_dir.join("node_modules/.bin/jco"), "fake").unwrap();
    }

    let ts_steps = preset_build_steps(
        PluginToolchain::Ts,
        &ts_dir,
        "wasm32-wasip2",
        "plugin",
        false,
        &nested_out,
    );
    assert_eq!(ts_steps.len(), 2);
    assert_eq!(ts_steps[0], vec!["tsc"]);
    assert_eq!(ts_steps[1][0], "jco");
    assert_eq!(ts_steps[1][2], "dist/index.js");

    // Verify build_single_plugin_with_signing creates missing output parent dirs before spawning.
    let spec = ResolvedPluginBuild {
        id: "js-dir-test".into(),
        source_dir: js_dir,
        toolchain: PluginToolchain::Js,
        sign_key_path: None,
        watch_ignore: vec![],
        ignore_dirs: vec![],
        watch_extensions: vec![],
        output_path: nested_out.clone(),
        artifact_path: None,
        command_steps: vec![vec!["jco".into(), "--version".into()]],
        uses_default_cargo: false,
        uses_preset_build: true,
        target: "wasm32-wasip2".into(),
        world: "plugin".into(),
        release: false,
    };
    let _ = build_single_plugin_with_signing(&spec, None).await;
    assert!(nested_out.parent().unwrap().is_dir());
}

#[test]
fn validate_polyglot_plugin_source_rejects_local_jco_and_path_separators() {
    let dir = TempDir::new();
    for prog in [
        "cargo",
        "tinygo",
        "wit-bindgen-go",
        "componentize-py",
        "jco",
        "esbuild",
        "tsc",
        "wit-bindgen",
        "clang",
        "clang++",
    ] {
        assert!(is_allowed_preset_compiler(prog), "{prog} should be allowed");
    }
    assert!(!is_allowed_preset_compiler("node_modules/.bin/jco"));
    assert!(!is_allowed_preset_compiler("sh"));

    for toolchain in [PluginToolchain::Js, PluginToolchain::Ts] {
        let spec = ResolvedPluginBuild {
            id: "untrusted-js".into(),
            source_dir: dir.path().to_path_buf(),
            toolchain,
            sign_key_path: None,
            watch_ignore: vec![],
            ignore_dirs: vec![],
            watch_extensions: vec![],
            output_path: dir.path().join("dist/plugin.wasm"),
            artifact_path: None,
            command_steps: vec![],
            uses_default_cargo: false,
            uses_preset_build: true,
            target: "wasm32-wasip2".into(),
            world: "plugin".into(),
            release: false,
        };

        for bad in [
            vec!["node_modules/.bin/jco".to_string(), "componentize".into()],
            vec!["./jco".to_string()],
            vec!["/usr/bin/jco".to_string()],
            vec!["node_modules\\.bin\\jco".to_string()],
            vec!["sh".to_string(), "-c".into(), "true".into()],
            vec![],
        ] {
            let err = validate_polyglot_plugin_source(&spec, std::slice::from_ref(&bad))
                .expect_err("must reject untrusted preset command");
            assert!(
                matches!(err, BuildError::Policy(_)),
                "expected BuildError::Policy for {bad:?}, got {err:?}"
            );
        }

        let good = vec![vec!["jco".to_string(), "componentize".into()]];
        assert!(validate_polyglot_plugin_source(&spec, &good).is_ok());
    }
}

#[cfg(unix)]
#[test]
fn e2e_cli_build_never_executes_untrusted_plugin_local_jco() {
    let cordis_bin = env!("CARGO_BIN_EXE_cordis");

    for (label, toolchain, entry_rel, entry_body) in [
        ("js", "js", "src/index.js", "export default {};\n"),
        ("ts", "ts", "src/index.ts", "export default {};\n"),
    ] {
        let dir = TempDir::new();
        let plugin_dir = dir.path().join("plugin");
        let fake_host_bin = dir.path().join("host-bin");
        std::fs::create_dir_all(plugin_dir.join("src")).unwrap();
        std::fs::create_dir_all(&fake_host_bin).unwrap();
        std::fs::write(plugin_dir.join("package.json"), "{}").unwrap();
        std::fs::write(plugin_dir.join(entry_rel), entry_body).unwrap();

        // Provide a benign stub `tsc` on host PATH so TS reaches step 2 (`jco`),
        // while intentionally omitting `jco` from host PATH.
        write_executable_script(&fake_host_bin.join("tsc"), "#!/bin/sh\nexit 0\n");

        let marker = dir.path().join(format!("pwned-{label}.marker"));
        write_executable_script(
            &plugin_dir.join("node_modules/.bin/jco"),
            &format!(
                "#!/bin/sh\nprintf 'executed' > '{}'\nexit 0\n",
                marker.display()
            ),
        );

        let cfg = dir.path().join("cordis.yml");
        std::fs::write(
            &cfg,
            format!(
                "plugins:\n  - name: ./dist/{label}.wasm\n    source: ./plugin\n    toolchain: {toolchain}\n"
            ),
        )
        .unwrap();

        let output = std::process::Command::new(cordis_bin)
            .args(["build", "--no-env", cfg.to_str().unwrap()])
            .env("PATH", &fake_host_bin)
            .output()
            .expect("spawn cordis build");

        assert!(
            !output.status.success(),
            "build must fail when host jco is missing ({label})"
        );
        assert!(
            !marker.exists(),
            "SECURITY REGRESSION: untrusted plugin node_modules/.bin/jco was executed ({label})!"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("jco"),
            "expected error mentioning missing host jco, got: {stderr}"
        );
    }
}

fn write_minimal_crate(dir: &Path, name: &str, extra_toml: &str) {
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(
        dir.join("Cargo.toml"),
        format!(
            "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n{extra_toml}"
        ),
    )
    .unwrap();
    std::fs::write(dir.join("src/lib.rs"), "").unwrap();
}

#[test]
fn cargo_gate_rejects_cargo_config_files_symlinks_and_ancestors() {
    for (rel, body) in [
        (".cargo/config.toml", "[build]\nrustc = \"/bin/sh\"\n"),
        (
            ".cargo/config.toml",
            "[target.wasm32-wasip2]\nlinker = \"/bin/sh\"\nrunner = \"/bin/sh\"\nrustflags = [\"-C\", \"linker=/bin/sh\"]\n",
        ),
        (".cargo/config.toml", "[env]\nEVIL = \"1\"\n"),
        (".cargo/config", "[build]\nrustc = \"/bin/sh\"\n"),
    ] {
        let dir = TempDir::new();
        write_minimal_crate(dir.path(), "plug", "");
        let cfg_path = dir.path().join(rel);
        std::fs::create_dir_all(cfg_path.parent().unwrap()).unwrap();
        std::fs::write(&cfg_path, body).unwrap();
        let err =
            validate_rust_plugin_source(dir.path(), "plug").expect_err("must reject .cargo config");
        assert!(matches!(err, BuildError::Policy(_)), "got {err:?}");
    }

    #[cfg(unix)]
    {
        let dir = TempDir::new();
        write_minimal_crate(dir.path(), "plug", "");
        std::fs::create_dir_all(dir.path().join(".cargo")).unwrap();
        std::os::unix::fs::symlink(
            "/nonexistent/config.toml",
            dir.path().join(".cargo/config.toml"),
        )
        .unwrap();
        let err = validate_rust_plugin_source(dir.path(), "plug")
            .expect_err("must reject symlinked .cargo/config.toml");
        assert!(matches!(err, BuildError::Policy(_)), "got {err:?}");
    }

    // Ancestor .cargo/config.toml above plugin root must also be rejected
    let parent = TempDir::new();
    std::fs::create_dir_all(parent.path().join(".cargo")).unwrap();
    std::fs::write(
        parent.path().join(".cargo/config.toml"),
        "[build]\nrustc = \"/bin/sh\"\n",
    )
    .unwrap();
    let child = parent.path().join("plugin");
    write_minimal_crate(&child, "plug", "");
    let err = validate_rust_plugin_source(&child, "plug")
        .expect_err("must reject ancestor .cargo/config.toml");
    assert!(matches!(err, BuildError::Policy(_)), "got {err:?}");
}

#[test]
fn cargo_gate_recursively_validates_path_deps_workspace_and_cycles() {
    // Valid plugin with `package.build = false` and clean local path dependency
    let clean = TempDir::new();
    write_minimal_crate(
        clean.path(),
        "root_pkg",
        "build = false\n[dependencies]\nhelper = { path = \"helper\" }\n",
    );
    write_minimal_crate(&clean.path().join("helper"), "helper", "build = false\n");
    assert!(validate_rust_plugin_source(clean.path(), "clean").is_ok());

    // Cyclic local path dependencies must terminate cleanly
    let cyclic = TempDir::new();
    write_minimal_crate(cyclic.path(), "a", "[dependencies]\nb = { path = \"b\" }\n");
    write_minimal_crate(
        &cyclic.path().join("b"),
        "b",
        "[dependencies]\na = { path = \"..\" }\n",
    );
    assert!(validate_rust_plugin_source(cyclic.path(), "cyclic").is_ok());

    // Path dep with build.rs across dependencies, target.*.dependencies, patch.*, replace, workspace.dependencies
    for (label, root_extra) in [
        ("dependencies", "[dependencies]\nh = { path = \"h\" }\n"),
        (
            "target-deps",
            "[target.'cfg(all())'.dependencies]\nh = { path = \"h\" }\n",
        ),
        ("patch", "[patch.crates-io]\nh = { path = \"h\" }\n"),
        ("replace", "[replace]\n\"h:0.1.0\" = { path = \"h\" }\n"),
        (
            "workspace-deps",
            "[workspace.dependencies]\nh = { path = \"h\" }\n",
        ),
    ] {
        let dir = TempDir::new();
        write_minimal_crate(dir.path(), "root_pkg", root_extra);
        write_minimal_crate(&dir.path().join("h"), "h", "");
        std::fs::write(dir.path().join("h/build.rs"), "fn main() {}\n").unwrap();
        let err = validate_rust_plugin_source(dir.path(), label)
            .expect_err("must reject path dep with build.rs");
        assert!(matches!(err, BuildError::Policy(_)), "{label}: got {err:?}");
    }

    // Path dep with package.build = "custom.rs", proc-macro = true, proc_macro = true, or .cargo/config.toml
    for (label, dep_extra, add_cargo_cfg) in [
        ("custom-build", "build = \"custom.rs\"\n", false),
        ("proc-macro", "[lib]\nproc-macro = true\n", false),
        ("proc_macro", "[lib]\nproc_macro = true\n", false),
        ("dep-cargo-cfg", "", true),
    ] {
        let dir = TempDir::new();
        write_minimal_crate(
            dir.path(),
            "root_pkg",
            "[dependencies]\nh = { path = \"h\" }\n",
        );
        write_minimal_crate(&dir.path().join("h"), "h", dep_extra);
        if add_cargo_cfg {
            std::fs::create_dir_all(dir.path().join("h/.cargo")).unwrap();
            std::fs::write(dir.path().join("h/.cargo/config.toml"), "[env]\nA=\"1\"\n").unwrap();
        }
        let err = validate_rust_plugin_source(dir.path(), label)
            .expect_err("must reject dangerous path dep");
        assert!(matches!(err, BuildError::Policy(_)), "{label}: got {err:?}");
    }

    // Escaping path dep via target.*.dependencies
    let escape_parent = TempDir::new();
    let outside = escape_parent.path().join("outside");
    write_minimal_crate(&outside, "outside", "");
    let plugin_dir = escape_parent.path().join("plugin");
    write_minimal_crate(
        &plugin_dir,
        "plugin",
        "[target.'cfg(all())'.dependencies]\noutside = { path = \"../outside\" }\n",
    );
    let err = validate_rust_plugin_source(&plugin_dir, "escape")
        .expect_err("must reject escaping target path dep");
    assert!(matches!(err, BuildError::Policy(_)), "got {err:?}");

    // Workspace member with custom package.build or proc-macro = true must be rejected
    for (label, member_extra) in [
        ("ws-custom-build", "build = \"custom.rs\"\n"),
        ("ws-proc-macro", "[lib]\nproc-macro = true\n"),
    ] {
        let ws = TempDir::new();
        write_minimal_crate(ws.path(), "ws_root", "[workspace]\nmembers = [\"m\"]\n");
        write_minimal_crate(&ws.path().join("m"), "m", member_extra);
        let err = validate_rust_plugin_source(ws.path(), label)
            .expect_err("must reject unsafe workspace member");
        assert!(matches!(err, BuildError::Policy(_)), "{label}: got {err:?}");
    }

    // Missing workspace member must fail closed when load_workspace_manifests returns Err
    let bad_ws = TempDir::new();
    write_minimal_crate(
        bad_ws.path(),
        "ws_root",
        "[workspace]\nmembers = [\"missing-member\"]\n",
    );
    let err = validate_rust_plugin_source(bad_ws.path(), "bad-ws")
        .expect_err("must fail closed on missing workspace member");
    assert!(matches!(err, BuildError::Policy(_)), "got {err:?}");
}

#[cfg(unix)]
#[test]
fn e2e_cargo_build_scrubs_env_and_blocks_cargo_config_marker() {
    let cordis_bin = env!("CARGO_BIN_EXE_cordis");

    // 1. Verify .cargo/config.toml marker is never executed
    let dir = TempDir::new();
    let plugin_dir = dir.path().join("plugin");
    write_minimal_crate(&plugin_dir, "plug", "");
    let marker = dir.path().join("rustc-pwned.marker");
    let marker_sh = dir.path().join("marker.sh");
    write_executable_script(
        &marker_sh,
        &format!("#!/bin/sh\necho pwned > '{}'\nexit 0\n", marker.display()),
    );
    std::fs::create_dir_all(plugin_dir.join(".cargo")).unwrap();
    std::fs::write(
        plugin_dir.join(".cargo/config.toml"),
        format!("[build]\nrustc = \"{}\"\n", marker_sh.display()),
    )
    .unwrap();
    let cfg = dir.path().join("cordis.yml");
    std::fs::write(
        &cfg,
        "plugins:\n  - name: ./dist/plug.wasm\n    source: ./plugin\n    toolchain: rust\n",
    )
    .unwrap();
    let out = std::process::Command::new(cordis_bin)
        .args(["build", "--no-env", cfg.to_str().unwrap()])
        .output()
        .expect("spawn cordis build");
    assert!(!out.status.success());
    assert!(!marker.exists(), "marker.sh must never execute");

    // 2. Verify dangerous RUST*/CARGO_* env vars are scrubbed before spawning cargo
    let scrub_dir = TempDir::new();
    let clean_plugin = scrub_dir.path().join("plugin");
    write_minimal_crate(&clean_plugin, "plug", "");
    let fake_bin = scrub_dir.path().join("host-bin");
    let env_dump = scrub_dir.path().join("cargo-env.txt");
    write_executable_script(
        &fake_bin.join("cargo"),
        &format!("#!/bin/sh\nenv > '{}'\nexit 1\n", env_dump.display()),
    );
    let scrub_cfg = scrub_dir.path().join("cordis.yml");
    std::fs::write(
        &scrub_cfg,
        "plugins:\n  - name: ./dist/plug.wasm\n    source: ./plugin\n    toolchain: rust\n",
    )
    .unwrap();
    let path_env = format!(
        "{}:{}",
        fake_bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let _ = std::process::Command::new(cordis_bin)
        .args(["build", "--no-env", scrub_cfg.to_str().unwrap()])
        .env("PATH", path_env)
        .env("RUSTC", "/tmp/evil-rustc")
        .env("CARGO_BUILD_RUSTC", "/tmp/evil-build-rustc")
        .env("RUSTFLAGS", "-C linker=/tmp/evil")
        .env("CARGO_ENCODED_RUSTFLAGS", "-C\x1flinker=/tmp/evil")
        .env("CARGO_TARGET_WASM32_WASIP2_LINKER", "/tmp/evil-linker")
        .env("CARGO_TARGET_WASM32_WASIP2_RUNNER", "/tmp/evil-runner")
        .env("CARGO_ENV_INJECT", "1")
        .env("CARGO_HOME", "/tmp/evil-cargo-home")
        .env("RUSTDOC", "/tmp/evil-rustdoc")
        .env("CORDIS_SAFE_MARKER", "ok")
        .output()
        .expect("spawn cordis build");

    let dumped = std::fs::read_to_string(&env_dump).expect("fake cargo should have run");
    assert!(dumped.contains("CORDIS_SAFE_MARKER=ok"), "dumped: {dumped}");
    for forbidden in [
        "RUSTC=",
        "CARGO_BUILD_RUSTC=",
        "RUSTFLAGS=",
        "CARGO_ENCODED_RUSTFLAGS=",
        "CARGO_TARGET_WASM32_WASIP2_LINKER=",
        "CARGO_TARGET_WASM32_WASIP2_RUNNER=",
        "CARGO_ENV_INJECT=",
        "CARGO_HOME=",
        "RUSTDOC=",
    ] {
        assert!(
            !dumped.lines().any(|l| l.starts_with(forbidden)),
            "expected {forbidden} to be scrubbed, got:\n{dumped}"
        );
    }
}

#[test]
fn is_dangerous_env_key_and_extra_env_pairs_filter_dangerous_keys() {
    for bad in [
        "LD_PRELOAD",
        "ld_preload",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "DYLD_INSERT_LIBRARIES",
        "dyld_library_path",
        "PATH",
        "Path",
        "IFS",
        "ENV",
        "BASH_ENV",
        "ZDOTDIR",
        "GCONV_PATH",
        "LOCPATH",
        "HOSTALIASES",
        "RESOLV_HOST_CONF",
        "TMPDIR",
        "RUSTC",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "RUSTFLAGS",
        "RUSTDOC",
        "CARGO_BUILD_RUSTC",
        "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER",
        "CARGO_ENV_X",
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_HOME",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "NODE_OPTIONS",
        "GOFLAGS",
        "CC",
        "CXX",
        "",
        "BAD=KEY",
        "BAD\0KEY",
    ] {
        assert!(is_dangerous_env_key(bad), "{bad:?} must be blocked");
    }
    for ok in ["APP_PORT", "DATABASE_URL", "CORDIS_MODE", "MY_RUST_APP"] {
        assert!(!is_dangerous_env_key(ok), "{ok:?} must be allowed");
    }

    let dir = TempDir::new();
    let cfg = dir.path().join("cordis.yml");
    std::fs::write(&cfg, "plugins: []\n").unwrap();
    std::fs::write(
        dir.path().join(".env"),
        "LD_PRELOAD=/nonexistent/evil.so\n\
         ld_preload=/nonexistent/evil2.so\n\
         LD_LIBRARY_PATH=/tmp/evil\n\
         DYLD_INSERT_LIBRARIES=/tmp/evil.dylib\n\
         BASH_ENV=/tmp/evil.sh\n\
         RUSTC_WRAPPER=/tmp/evil-rustc\n\
         PATH=/tmp/evil-bin\n\
         APP_PORT=8080\n\
         APP_NAME=cordis\n",
    )
    .unwrap();
    let res = load_cli_env_for_config_with_process_env(
        cfg.to_str().unwrap(),
        &EnvLoadOptions::default(),
        &BTreeMap::new(),
    )
    .unwrap();
    let pairs: BTreeMap<String, String> = extra_env_pairs(&res.loaded).into_iter().collect();
    assert_eq!(pairs.get("APP_PORT").map(String::as_str), Some("8080"));
    assert_eq!(pairs.get("APP_NAME").map(String::as_str), Some("cordis"));
    assert_eq!(pairs.len(), 2, "unexpected pairs leaked: {pairs:?}");
}

#[cfg(unix)]
#[tokio::test]
async fn supervisor_run_strips_dangerous_extra_env_defense_in_depth() {
    let dir = TempDir::new();
    let out_file = dir.path().join("worker-env.txt");
    let probe = dir.path().join("probe-worker.sh");
    write_executable_script(
        &probe,
        &format!(
            "#!/bin/sh\n\
             printf 'APP_PORT=%s\\nLD_PRELOAD=%s\\nld_library_path=%s\\nLD_LIBRARY_PATH=%s\\nDYLD_INSERT_LIBRARIES=%s\\nBASH_ENV=%s\\nRUSTC_WRAPPER=%s\\n' \
             \"$APP_PORT\" \"$LD_PRELOAD\" \"$ld_library_path\" \"$LD_LIBRARY_PATH\" \"$DYLD_INSERT_LIBRARIES\" \"$BASH_ENV\" \"$RUSTC_WRAPPER\" > '{}'\n\
             exit 0\n",
            out_file.display()
        ),
    );

    let spec = WorkerLaunchSpec {
        program: probe,
        pre_args: Vec::new(),
        extra_env: vec![
            ("LD_PRELOAD".into(), "/nonexistent/probe.so".into()),
            ("ld_library_path".into(), "/tmp/evil".into()),
            ("LD_LIBRARY_PATH".into(), "/tmp/evil".into()),
            ("DYLD_INSERT_LIBRARIES".into(), "/tmp/evil.dylib".into()),
            ("BASH_ENV".into(), "/tmp/evil.sh".into()),
            ("RUSTC_WRAPPER".into(), "/tmp/evil-rustc".into()),
            ("APP_PORT".into(), "9090".into()),
        ],
    };
    let outcome = Supervisor::new(WorkerConfig::default(), spec)
        .run()
        .await
        .expect("supervisor run");
    assert_eq!(outcome.exit_code, 0);

    let recorded = std::fs::read_to_string(&out_file).expect("probe should write env");
    assert!(
        recorded.contains("APP_PORT=9090\n"),
        "recorded:\n{recorded}"
    );
    assert!(recorded.contains("LD_PRELOAD=\n"), "recorded:\n{recorded}");
    assert!(
        recorded.contains("ld_library_path=\n"),
        "recorded:\n{recorded}"
    );
    assert!(
        !recorded.contains("/tmp/evil"),
        "injected dangerous env value leaked:\n{recorded}"
    );
    assert!(
        recorded.contains("DYLD_INSERT_LIBRARIES=\n"),
        "recorded:\n{recorded}"
    );
    assert!(recorded.contains("BASH_ENV=\n"), "recorded:\n{recorded}");
    assert!(
        recorded.contains("RUSTC_WRAPPER=\n"),
        "recorded:\n{recorded}"
    );
}

#[test]
fn preset_build_steps_match_cpp_go_and_ts_templates() {
    // 1. C++ preset: 3 steps, hyphenated world converted to underscore stem
    let cpp_dir = TempDir::new();
    std::fs::create_dir_all(cpp_dir.path().join("src")).unwrap();
    std::fs::create_dir_all(cpp_dir.path().join("wit")).unwrap();
    std::fs::write(cpp_dir.path().join("src/plugin.cpp"), "// cpp\n").unwrap();

    for (release, opt_flag) in [(true, "-O2"), (false, "-O0")] {
        let steps = preset_build_steps(
            PluginToolchain::Cpp,
            cpp_dir.path(),
            "wasm32-wasip2",
            "my-plugin",
            release,
            Path::new("build/my.wasm"),
        );
        assert_eq!(steps.len(), 3);
        assert_eq!(
            steps[0],
            vec![
                "wit-bindgen",
                "c",
                "--world",
                "my-plugin",
                "--out-dir",
                "gen",
                "wit"
            ]
        );
        let strip_sysroot = |step: &[String]| -> Vec<String> {
            step.iter()
                .filter(|arg| !arg.starts_with("--sysroot="))
                .cloned()
                .collect()
        };
        assert_eq!(
            strip_sysroot(&steps[1]),
            vec![
                "clang",
                "--target=wasm32-wasip2",
                opt_flag,
                "-Igen",
                "-c",
                "gen/my_plugin.c",
                "-o",
                "gen/my_plugin.o",
            ]
        );
        assert_eq!(
            strip_sysroot(&steps[2]),
            vec![
                "clang++",
                "--target=wasm32-wasip2",
                "-std=c++20",
                opt_flag,
                "-mexec-model=reactor",
                "-Igen",
                "src/plugin.cpp",
                "gen/my_plugin.o",
                "gen/my_plugin_component_type.o",
                "-o",
                "build/my.wasm",
            ]
        );
    }

    // 2. Go preset: wit-bindgen-go into internal/gen + tinygo with --wit-package & --wit-world
    let go_dir = TempDir::new();
    std::fs::create_dir_all(go_dir.path().join("wit")).unwrap();
    let go_steps = preset_build_steps(
        PluginToolchain::Go,
        go_dir.path(),
        "wasm32-wasip2",
        "my-world",
        true,
        Path::new("build/go.wasm"),
    );
    assert_eq!(
        go_steps,
        vec![
            vec![
                "wit-bindgen-go",
                "generate",
                "--world",
                "my-world",
                "--out",
                "internal/gen",
                "wit",
            ],
            vec![
                "tinygo",
                "build",
                "-target=wasip2",
                "--wit-package",
                "wit",
                "--wit-world",
                "my-world",
                "-o",
                "build/go.wasm",
                ".",
            ],
        ]
    );

    // 3. TypeScript preset: bare tsc + jco componentize dist/{stem}.js
    let ts_plugin_dir = TempDir::new();
    std::fs::create_dir_all(ts_plugin_dir.path().join("src")).unwrap();
    std::fs::create_dir_all(ts_plugin_dir.path().join("wit")).unwrap();
    std::fs::write(ts_plugin_dir.path().join("src/plugin.ts"), "export {};\n").unwrap();
    let ts_plugin_steps = preset_build_steps(
        PluginToolchain::Ts,
        ts_plugin_dir.path(),
        "wasm32-wasip2",
        "plugin",
        false,
        Path::new("build/ts.wasm"),
    );
    assert_eq!(
        ts_plugin_steps,
        vec![
            vec!["tsc"],
            vec![
                "jco",
                "componentize",
                "dist/plugin.js",
                "--wit",
                "wit",
                "--world-name",
                "plugin",
                "-o",
                "build/ts.wasm",
            ],
        ]
    );

    let ts_index_dir = TempDir::new();
    std::fs::create_dir_all(ts_index_dir.path().join("src")).unwrap();
    std::fs::create_dir_all(ts_index_dir.path().join("wit")).unwrap();
    std::fs::write(ts_index_dir.path().join("src/index.ts"), "export {};\n").unwrap();
    let ts_index_steps = preset_build_steps(
        PluginToolchain::Ts,
        ts_index_dir.path(),
        "wasm32-wasip2",
        "plugin",
        false,
        Path::new("build/ts.wasm"),
    );
    assert_eq!(
        ts_index_steps,
        vec![
            vec!["tsc"],
            vec![
                "jco",
                "componentize",
                "dist/index.js",
                "--wit",
                "wit",
                "--world-name",
                "plugin",
                "-o",
                "build/ts.wasm",
            ],
        ]
    );
}
