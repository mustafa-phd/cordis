use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use cordis_cli::{
    BuildError, DEFAULT_IGNORED_WATCH_DIRS, EnvLoadOptions, KeygenOptions, PluginToolchain,
    ResolvedPluginBuild, SignWasmOptions, VerifyWasmOptions, build_single_plugin_with_signing,
    check_yaml_content, is_allowed_preset_compiler, load_cli_env_for_config_with_process_env,
    load_secret_key, load_secret_key_async, matches_source_watch_path_with_filters,
    normalize_config_keys, parse_env_config_value, preset_build_steps, register_builtin_components,
    resolve_watched_env_paths, run_check_with_env, run_doctor_with_env, run_keygen, run_sign_wasm,
    run_verify_wasm, validate_polyglot_plugin_source, validate_rust_plugin_source,
};
use cordis_core::{Context, FiberOptions};
use cordis_fs::Fs;
use cordis_include::{ComponentMap, parse_yaml};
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
    let loaded = ctx.get_named::<cordis_env::LoadedEnv>("std:env").unwrap();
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
    assert_eq!(steps.len(), 2);
    assert_eq!(steps[0][0], "wit-bindgen");
    assert_eq!(steps[0][1], "c++");
    assert!(steps[1].iter().any(|a| a == "-std=c++20"));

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
    assert_eq!(ts_steps[0][0], "esbuild");
    assert_eq!(ts_steps[1][0], "jco");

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

        // Provide a benign stub `esbuild` on host PATH so TS reaches step 2 (`jco`),
        // while intentionally omitting `jco` from host PATH.
        write_executable_script(&fake_host_bin.join("esbuild"), "#!/bin/sh\nexit 0\n");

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
