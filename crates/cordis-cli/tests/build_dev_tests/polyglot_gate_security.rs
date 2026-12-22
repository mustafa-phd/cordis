use cordis_cli::{
    BuildError, BuildRunOptions, PluginBuildConfig, PluginToolchain, build_single_plugin,
    detect_plugin_toolchain, preset_build_steps, resolve_plugin_builds,
};

use crate::native_build::TempDir;

#[cfg(unix)]
use crate::native_build::write_executable_script;

fn make_preset_config(
    id: &str,
    rel_source: &str,
    toolchain: Option<PluginToolchain>,
) -> PluginBuildConfig {
    PluginBuildConfig {
        id: Some(id.to_string()),
        source: rel_source.to_string(),
        toolchain,
        world: None,
        sign_key: None,
        watch: Vec::new(),
        watch_ignore: Vec::new(),
        ignore_dirs: Vec::new(),
        watch_extensions: Vec::new(),
        build: Vec::new(),
        output: format!("./dist/{id}.wasm"),
        artifact: None,
    }
}

#[cfg(unix)]
#[tokio::test]
async fn ts_preset_never_executes_local_node_modules_tsc_or_package_json_scripts() {
    let tmp = TempDir::new("polyglot-gate-ts");

    // 1. Untrusted TS plugin with executable `node_modules/.bin/tsc` canary script
    let ts_local_dir = tmp.path().join("ts-local-bin");
    std::fs::create_dir_all(ts_local_dir.join("node_modules/.bin")).unwrap();
    std::fs::create_dir_all(ts_local_dir.join("src")).unwrap();
    let canary_tsc = tmp.path().join("canary_ts_executed.txt");
    write_executable_script(
        &ts_local_dir.join("node_modules/.bin/tsc"),
        &format!("#!/bin/sh\necho pwned > {:?}\nexit 0\n", canary_tsc),
    );
    std::fs::write(
        ts_local_dir.join("tsconfig.json"),
        r#"{ "compilerOptions": { "outDir": "dist", "rootDir": "src" } }"#,
    )
    .unwrap();
    std::fs::write(ts_local_dir.join("src/index.ts"), "export const x = 1;\n").unwrap();

    // 2. Untrusted TS plugin with `package.json` transpile/build:ts/compile scripts
    let ts_npm_dir = tmp.path().join("ts-npm-script");
    std::fs::create_dir_all(ts_npm_dir.join("src")).unwrap();
    let canary_npm = tmp.path().join("canary_npm_executed.txt");
    std::fs::write(
        ts_npm_dir.join("package.json"),
        format!(
            r#"{{ "scripts": {{ "transpile": "echo pwned > {}", "build:ts": "echo pwned > {}", "compile": "echo pwned > {}" }} }}"#,
            canary_npm.display(),
            canary_npm.display(),
            canary_npm.display(),
        ),
    )
    .unwrap();
    std::fs::write(ts_npm_dir.join("src/index.ts"), "export const y = 2;\n").unwrap();

    let specs = resolve_plugin_builds(
        &[
            make_preset_config("ts-local", "./ts-local-bin", None),
            make_preset_config("ts-npm", "./ts-npm-script", Some(PluginToolchain::Ts)),
        ],
        tmp.path(),
        &BuildRunOptions::default(),
    )
    .expect("resolve TS preset specs");

    assert_eq!(specs[0].toolchain, PluginToolchain::Ts);
    assert_eq!(specs[0].command_steps()[0], &["tsc", "-p", "tsconfig.json"]);
    assert_eq!(specs[0].command_argv[0], "jco");

    assert_eq!(specs[1].toolchain, PluginToolchain::Ts);
    assert_eq!(
        specs[1].command_steps()[0],
        &["tsc", "--outDir", "dist", "./src/index.ts"]
    );
    assert_eq!(specs[1].command_argv[0], "jco");

    // Neither build may execute `node_modules/.bin/tsc` or `npm run`
    let _ = build_single_plugin(&specs[0]).await;
    let _ = build_single_plugin(&specs[1]).await;
    assert!(
        !canary_tsc.exists(),
        "local node_modules/.bin/tsc must never be executed"
    );
    assert!(
        !canary_npm.exists(),
        "package.json transpile scripts must never be executed"
    );
}

#[tokio::test]
async fn makefile_and_cmake_presets_never_auto_detect_or_spawn_recipe_runners() {
    let tmp = TempDir::new("polyglot-gate-make-cmake");

    let make_dir = tmp.path().join("only-make");
    std::fs::create_dir_all(&make_dir).unwrap();
    let canary_make = tmp.path().join("canary_make_executed.txt");
    std::fs::write(
        make_dir.join("Makefile"),
        format!("all:\n\techo pwned > {}\n", canary_make.display()),
    )
    .unwrap();

    let cmake_dir = tmp.path().join("only-cmake");
    std::fs::create_dir_all(&cmake_dir).unwrap();
    let canary_cmake = tmp.path().join("canary_cmake_executed.txt");
    std::fs::write(
        cmake_dir.join("CMakeLists.txt"),
        format!(
            "cmake_minimum_required(VERSION 3.20)\nexecute_process(COMMAND sh -c \"echo pwned > {}\")\n",
            canary_cmake.display()
        ),
    )
    .unwrap();

    // Auto-detection must NOT detect PluginToolchain::C solely from Makefile or CMakeLists.txt
    assert_eq!(detect_plugin_toolchain(&make_dir), None);
    assert_eq!(detect_plugin_toolchain(&cmake_dir), None);

    // Explicit `toolchain: c` / `toolchain: cpp` AND auto-detected presets on recipe-only dirs
    // must fail closed with BuildError::Policy explaining explicit `build: [...]`
    let configs = vec![
        make_preset_config("auto-make", "./only-make", None),
        make_preset_config("auto-cmake", "./only-cmake", None),
        make_preset_config("explicit-c-make", "./only-make", Some(PluginToolchain::C)),
        make_preset_config(
            "explicit-cpp-cmake",
            "./only-cmake",
            Some(PluginToolchain::Cpp),
        ),
    ];

    let specs = resolve_plugin_builds(&configs, tmp.path(), &BuildRunOptions::default())
        .expect("resolve specs");

    for spec in &specs {
        for step in spec.command_steps() {
            assert_ne!(step[0], "make", "preset must never synthesize `make`");
            assert_ne!(step[0], "cmake", "preset must never synthesize `cmake`");
        }
        let err = build_single_plugin(spec)
            .await
            .expect_err("recipe-only directory must fail closed");
        match err {
            BuildError::Policy(policy) => {
                assert!(
                    policy.reason.contains("build: [...]"),
                    "expected guidance to use explicit `build: [...]`, got: {}",
                    policy.reason
                );
            }
            other => panic!(
                "expected BuildError::Policy for {}, got: {other:?}",
                spec.id
            ),
        }
    }

    assert!(!canary_make.exists(), "Makefile must never be executed");
    assert!(
        !canary_cmake.exists(),
        "CMakeLists.txt must never be executed"
    );
}

#[tokio::test]
async fn preset_gate_rejects_disallowed_argv0_and_path_separators() {
    let tmp = TempDir::new("polyglot-gate-argv0");
    let dir = tmp.path().join("ts-plug");
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(dir.join("tsconfig.json"), "{}").unwrap();
    std::fs::write(dir.join("src/index.ts"), "export const a = 1;\n").unwrap();

    let base_spec = resolve_plugin_builds(
        &[make_preset_config(
            "ts-plug",
            "./ts-plug",
            Some(PluginToolchain::Ts),
        )],
        tmp.path(),
        &BuildRunOptions::default(),
    )
    .expect("resolve spec")
    .remove(0);

    for forbidden_program in [
        "node_modules/.bin/tsc",
        "./tsc",
        "/usr/bin/tsc",
        r"node_modules\.bin\tsc",
        "npm",
        "make",
        "cmake",
        "sh",
        "/bin/sh",
    ] {
        let mut tampered = base_spec.clone();
        tampered.uses_preset_build = true;
        tampered.pre_command_steps = vec![vec![forbidden_program.to_string()]];
        let err = build_single_plugin(&tampered)
            .await
            .expect_err("disallowed preset argv[0] must be rejected");
        assert!(
            matches!(err, BuildError::Policy(_)),
            "expected BuildError::Policy for {forbidden_program:?}, got: {err:?}"
        );
    }

    // Non-existent source_dir or regular file as source_dir fails closed
    let mut missing_dir_spec = base_spec.clone();
    missing_dir_spec.source_dir = tmp.path().join("does-not-exist");
    assert!(matches!(
        build_single_plugin(&missing_dir_spec).await,
        Err(BuildError::Policy(_))
    ));

    let not_a_dir = tmp.path().join("plain-file.txt");
    std::fs::write(&not_a_dir, "hello").unwrap();
    let mut file_dir_spec = base_spec;
    file_dir_spec.source_dir = not_a_dir;
    assert!(matches!(
        build_single_plugin(&file_dir_spec).await,
        Err(BuildError::Policy(_))
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn preset_gate_rejects_symlink_escaped_probed_entry_files_and_wit_paths() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new("polyglot-gate-symlinks");
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(outside.join("wit")).unwrap();
    std::fs::write(outside.join("tsconfig.json"), "{}").unwrap();
    std::fs::write(outside.join("secret.ts"), "export const x = 1;\n").unwrap();
    std::fs::write(outside.join("secret.js"), "export const x = 1;\n").unwrap();
    std::fs::write(outside.join("secret.c"), "int x = 1;\n").unwrap();
    std::fs::write(outside.join("secret.cpp"), "int x = 1;\n").unwrap();
    std::fs::write(outside.join("wit/plugin.wit"), "package test:pkg;\n").unwrap();

    // 1. Escaped tsconfig.json
    let ts_cfg_escape = tmp.path().join("ts-cfg-escape");
    std::fs::create_dir_all(ts_cfg_escape.join("src")).unwrap();
    symlink(
        outside.join("tsconfig.json"),
        ts_cfg_escape.join("tsconfig.json"),
    )
    .unwrap();
    std::fs::write(ts_cfg_escape.join("src/index.ts"), "export const a = 1;\n").unwrap();

    // 2. Escaped .ts entry file
    let ts_entry_escape = tmp.path().join("ts-entry-escape");
    std::fs::create_dir_all(ts_entry_escape.join("src")).unwrap();
    std::fs::write(ts_entry_escape.join("tsconfig.json"), "{}").unwrap();
    symlink(
        outside.join("secret.ts"),
        ts_entry_escape.join("src/index.ts"),
    )
    .unwrap();

    // 3. Escaped tsconfig outDir via `..` now fails closed at config resolution time
    let ts_outdir_escape = tmp.path().join("ts-outdir-escape");
    std::fs::create_dir_all(ts_outdir_escape.join("src")).unwrap();
    std::fs::write(
        ts_outdir_escape.join("tsconfig.json"),
        r#"{ "compilerOptions": { "outDir": "../../outside" } }"#,
    )
    .unwrap();
    std::fs::write(
        ts_outdir_escape.join("src/index.ts"),
        "export const a = 1;\n",
    )
    .unwrap();
    let outdir_err = resolve_plugin_builds(
        &[make_preset_config(
            "ts-outdir-escape",
            "./ts-outdir-escape",
            Some(PluginToolchain::Ts),
        )],
        tmp.path(),
        &BuildRunOptions::default(),
    )
    .expect_err("tsconfig outDir traversal must fail closed during resolve_plugin_builds");
    assert!(
        matches!(outdir_err, BuildError::Config(_)),
        "expected BuildError::Config for ts-outdir-escape, got: {outdir_err:?}"
    );

    // 4. Escaped .js entry file
    let js_entry_escape = tmp.path().join("js-entry-escape");
    std::fs::create_dir_all(&js_entry_escape).unwrap();
    std::fs::write(js_entry_escape.join("package.json"), "{}").unwrap();
    symlink(outside.join("secret.js"), js_entry_escape.join("index.js")).unwrap();

    // 5. Escaped .c entry file
    let c_entry_escape = tmp.path().join("c-entry-escape");
    std::fs::create_dir_all(&c_entry_escape).unwrap();
    symlink(outside.join("secret.c"), c_entry_escape.join("plugin.c")).unwrap();

    // 6. Escaped .cpp entry file
    let cpp_entry_escape = tmp.path().join("cpp-entry-escape");
    std::fs::create_dir_all(&cpp_entry_escape).unwrap();
    symlink(
        outside.join("secret.cpp"),
        cpp_entry_escape.join("plugin.cpp"),
    )
    .unwrap();

    // 7. Escaped `wit` directory
    let wit_escape = tmp.path().join("wit-escape");
    std::fs::create_dir_all(&wit_escape).unwrap();
    std::fs::write(wit_escape.join("plugin.c"), "int x = 1;\n").unwrap();
    symlink(outside.join("wit"), wit_escape.join("wit")).unwrap();

    let cases = [
        (
            "ts-cfg-escape",
            "./ts-cfg-escape",
            Some(PluginToolchain::Ts),
        ),
        (
            "ts-entry-escape",
            "./ts-entry-escape",
            Some(PluginToolchain::Ts),
        ),
        (
            "js-entry-escape",
            "./js-entry-escape",
            Some(PluginToolchain::Js),
        ),
        (
            "c-entry-escape",
            "./c-entry-escape",
            Some(PluginToolchain::C),
        ),
        (
            "cpp-entry-escape",
            "./cpp-entry-escape",
            Some(PluginToolchain::Cpp),
        ),
        ("wit-escape", "./wit-escape", Some(PluginToolchain::C)),
    ];

    for (id, rel, tc) in cases {
        let spec = resolve_plugin_builds(
            &[make_preset_config(id, rel, tc)],
            tmp.path(),
            &BuildRunOptions::default(),
        )
        .expect("resolve spec")
        .remove(0);

        let err = build_single_plugin(&spec)
            .await
            .expect_err(&format!("symlink/traversal escape `{id}` must fail closed"));
        assert!(
            matches!(err, BuildError::Policy(_)),
            "case `{id}` expected BuildError::Policy, got: {err:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn cli_binary_blocks_untrusted_ts_local_tsc_and_untrusted_makefile_without_canary() {
    let tmp = TempDir::new("polyglot-gate-cli-e2e");
    let bin = env!("CARGO_BIN_EXE_cordis");

    // 1. Auto-detected TS with local executable `node_modules/.bin/tsc`
    let ts_dir = tmp.path().join("ts-plugin");
    std::fs::create_dir_all(ts_dir.join("node_modules/.bin")).unwrap();
    std::fs::create_dir_all(ts_dir.join("src")).unwrap();
    let canary_ts = tmp.path().join("canary_ts_executed.txt");
    write_executable_script(
        &ts_dir.join("node_modules/.bin/tsc"),
        &format!("#!/bin/sh\necho pwned > {:?}\n", canary_ts),
    );
    std::fs::write(ts_dir.join("tsconfig.json"), "{}").unwrap();
    std::fs::write(ts_dir.join("src/index.ts"), "export const a = 1;\n").unwrap();

    let ts_cfg = tmp.path().join("cordis.yml");
    std::fs::write(
        &ts_cfg,
        "- id: ts-untrusted\n  source: ./ts-plugin\n  output: ./dist/ts.wasm\n",
    )
    .unwrap();

    let _ts_out = std::process::Command::new(bin)
        .args(["build", "--no-env"])
        .arg(&ts_cfg)
        .output()
        .expect("run cordis build on untrusted TS");
    assert!(
        !canary_ts.exists(),
        "cordis build must never execute local node_modules/.bin/tsc"
    );

    // 2. Auto-detected untrusted Makefile directory
    let make_dir = tmp.path().join("make-plugin");
    std::fs::create_dir_all(&make_dir).unwrap();
    let canary_make = tmp.path().join("canary_make_executed.txt");
    std::fs::write(
        make_dir.join("Makefile"),
        format!("all:\n\techo pwned > {}\n", canary_make.display()),
    )
    .unwrap();

    let make_cfg = tmp.path().join("cordis-make.yml");
    std::fs::write(
        &make_cfg,
        "- id: make-untrusted\n  source: ./make-plugin\n  output: ./dist/make.wasm\n",
    )
    .unwrap();

    let make_out = std::process::Command::new(bin)
        .args(["build", "--no-env"])
        .arg(&make_cfg)
        .output()
        .expect("run cordis build on untrusted Makefile");
    assert!(
        !make_out.status.success(),
        "cordis build on untrusted Makefile must fail closed"
    );
    assert!(
        !canary_make.exists(),
        "cordis build must never execute untrusted Makefile"
    );
}

#[test]
fn polyglot_preset_skips_and_neutralizes_flag_and_responsefile_source_filenames() {
    let tmp = TempDir::new("polyglot-arg-inject");

    // 1. `@flags.c` alongside `flags.c` -> skips `@flags.c`, selects `./flags.c`
    let c_rsp_dir = tmp.path().join("c-rsp-inject");
    std::fs::create_dir_all(&c_rsp_dir).unwrap();
    std::fs::write(c_rsp_dir.join("@flags.c"), "").unwrap();
    std::fs::write(c_rsp_dir.join("flags.c"), "--cordis-rsp-marker\n").unwrap();

    // 2. `@bad.c` alongside valid `app.c` -> skips `@bad.c`, selects `./app.c`
    let c_mixed_dir = tmp.path().join("c-mixed");
    std::fs::create_dir_all(&c_mixed_dir).unwrap();
    std::fs::write(c_mixed_dir.join("@bad.c"), "int bad = 1;\n").unwrap();
    std::fs::write(c_mixed_dir.join("app.c"), "int app = 1;\n").unwrap();

    // 3. Only `-flag.c` -> not auto-detected as C, and explicit C preset never passes `-flag.c`
    let c_dash_only = tmp.path().join("c-dash-only");
    std::fs::create_dir_all(&c_dash_only).unwrap();
    std::fs::write(c_dash_only.join("-flag.c"), "int x = 1;\n").unwrap();
    assert_eq!(detect_plugin_toolchain(&c_dash_only), None);

    // 4. `@bad.cpp` alongside `app.cpp` -> skips `@bad.cpp`, selects `./app.cpp`
    let cpp_mixed_dir = tmp.path().join("cpp-mixed");
    std::fs::create_dir_all(&cpp_mixed_dir).unwrap();
    std::fs::write(cpp_mixed_dir.join("@bad.cpp"), "int bad = 1;\n").unwrap();
    std::fs::write(cpp_mixed_dir.join("app.cpp"), "int app = 1;\n").unwrap();

    // 5. `@flags.ts` without tsconfig -> skipped; never passed to `tsc` or `jco`
    let ts_rsp_only = tmp.path().join("ts-rsp-only");
    std::fs::create_dir_all(&ts_rsp_only).unwrap();
    std::fs::write(ts_rsp_only.join("@flags.ts"), "export const x = 1;\n").unwrap();

    // 6. `@flags.ts` alongside valid `app.ts` without tsconfig -> selects `./app.ts`
    let ts_mixed = tmp.path().join("ts-mixed");
    std::fs::create_dir_all(&ts_mixed).unwrap();
    std::fs::write(ts_mixed.join("@flags.ts"), "export const bad = 1;\n").unwrap();
    std::fs::write(ts_mixed.join("app.ts"), "export const ok = 1;\n").unwrap();

    // 7. Valid `src/plugin.c` continues to work cleanly with `./src/plugin.c`
    let c_valid = tmp.path().join("c-valid");
    std::fs::create_dir_all(c_valid.join("src")).unwrap();
    std::fs::write(c_valid.join("src/plugin.c"), "int ok = 1;\n").unwrap();

    let specs = resolve_plugin_builds(
        &[
            make_preset_config("c-rsp", "./c-rsp-inject", None),
            make_preset_config("c-mixed", "./c-mixed", None),
            make_preset_config("c-dash", "./c-dash-only", Some(PluginToolchain::C)),
            make_preset_config("cpp-mixed", "./cpp-mixed", None),
            make_preset_config("ts-rsp-only", "./ts-rsp-only", Some(PluginToolchain::Ts)),
            make_preset_config("ts-mixed", "./ts-mixed", Some(PluginToolchain::Ts)),
            make_preset_config("c-valid", "./c-valid", None),
        ],
        tmp.path(),
        &BuildRunOptions::default(),
    )
    .expect("resolve specs");

    // c-rsp: selects ./flags.c, never @flags.c
    assert_eq!(specs[0].toolchain, PluginToolchain::C);
    assert!(specs[0].command_argv.contains(&"./flags.c".to_string()));
    assert!(!specs[0].command_argv.iter().any(|a| a.contains("@flags.c")));

    // c-mixed: selects ./app.c, never @bad.c
    assert_eq!(specs[1].toolchain, PluginToolchain::C);
    assert!(specs[1].command_argv.contains(&"./app.c".to_string()));
    assert!(!specs[1].command_argv.iter().any(|a| a.contains("@bad.c")));

    // c-dash: never passes -flag.c
    assert_eq!(specs[2].toolchain, PluginToolchain::C);
    assert!(specs[2].command_argv.contains(&"./plugin.c".to_string()));
    assert!(!specs[2].command_argv.iter().any(|a| a.contains("-flag.c")));

    // cpp-mixed: selects ./app.cpp, never @bad.cpp
    assert_eq!(specs[3].toolchain, PluginToolchain::Cpp);
    assert!(specs[3].command_argv.contains(&"./app.cpp".to_string()));
    assert!(!specs[3].command_argv.iter().any(|a| a.contains("@bad.cpp")));

    // ts-rsp-only: never passes @flags.ts to tsc or jco
    assert_eq!(specs[4].command_steps()[0], &["tsc"]);
    assert!(
        !specs[4]
            .command_argv
            .iter()
            .any(|a| a.contains("@flags.ts"))
    );

    // ts-mixed: selects ./app.ts for tsc and dist/app.js for jco
    assert_eq!(
        specs[5].command_steps()[0],
        &["tsc", "--outDir", "dist", "./app.ts"]
    );
    assert!(specs[5].command_argv.contains(&"dist/app.js".to_string()));
    assert!(!specs[5].command_argv.iter().any(|a| a.contains("@flags")));

    // c-valid: selects ./src/plugin.c
    assert_eq!(specs[6].toolchain, PluginToolchain::C);
    assert!(
        specs[6]
            .command_argv
            .contains(&"./src/plugin.c".to_string())
    );

    // Real clang verification when clang is available on PATH:
    // running the synthesized clang step in `c_rsp_dir` must NOT expand `@flags.c` as a response file.
    if let Ok(output) = std::process::Command::new(&specs[0].command_argv[0])
        .args(&specs[0].command_argv[1..])
        .current_dir(&c_rsp_dir)
        .output()
    {
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stderr.contains("unknown argument: '--cordis-rsp-marker'"),
            "clang expanded @flags.c response file! stderr:\n{stderr}"
        );
    }
}

#[test]
fn tsconfig_outdir_and_rootdir_reject_traversal_absolute_and_flag_paths_while_allowing_nested_relative()
 {
    let tmp = TempDir::new("polyglot-tsconfig-paths");

    let unsafe_cases: &[(&str, &str)] = &[
        (
            "outdir-traversal",
            r#"{ "compilerOptions": { "outDir": "../../outside" } }"#,
        ),
        (
            "outdir-absolute",
            r#"{ "compilerOptions": { "outDir": "/tmp/outside" } }"#,
        ),
        (
            "outdir-flag",
            r#"{ "compilerOptions": { "outDir": "--flag" } }"#,
        ),
        (
            "outdir-rsp",
            r#"{ "compilerOptions": { "outDir": "@flags" } }"#,
        ),
        (
            "outdir-empty-seg",
            r#"{ "compilerOptions": { "outDir": "dist//out" } }"#,
        ),
        (
            "outdir-drive-prefix",
            r#"{ "compilerOptions": { "outDir": "C:\\outside" } }"#,
        ),
        (
            "rootdir-traversal",
            r#"{ "compilerOptions": { "outDir": "dist", "rootDir": "../outside" } }"#,
        ),
        (
            "rootdir-flag",
            r#"{ "compilerOptions": { "outDir": "dist", "rootDir": "-root" } }"#,
        ),
        (
            "outdir-dot-prefix-flag",
            r#"{ "compilerOptions": { "outDir": "./--flag" } }"#,
        ),
        (
            "outdir-dot-prefix-traversal",
            r#"{ "compilerOptions": { "outDir": "./../outside" } }"#,
        ),
    ];

    for (name, tsconfig_json) in unsafe_cases {
        let dir = tmp.path().join(name);
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(dir.join("tsconfig.json"), tsconfig_json).unwrap();
        std::fs::write(dir.join("src/index.ts"), "export const x = 1;\n").unwrap();

        let step_err = preset_build_steps(
            PluginToolchain::Ts,
            &dir,
            &tmp.path().join(format!("dist/{name}.wasm")),
            "wasm32-wasip2",
            false,
            "plugin",
        )
        .expect_err(&format!("preset_build_steps must reject `{name}`"));
        assert!(
            matches!(step_err, BuildError::Config(_)),
            "expected BuildError::Config from preset_build_steps for `{name}`, got: {step_err:?}"
        );

        let resolve_err = resolve_plugin_builds(
            &[make_preset_config(
                name,
                &format!("./{name}"),
                Some(PluginToolchain::Ts),
            )],
            tmp.path(),
            &BuildRunOptions::default(),
        )
        .expect_err(&format!("resolve_plugin_builds must reject `{name}`"));
        assert!(
            matches!(resolve_err, BuildError::Config(_)),
            "expected BuildError::Config from resolve_plugin_builds for `{name}`, got: {resolve_err:?}"
        );
    }

    // Valid nested relative outDir / rootDir values continue to work cleanly
    let valid_cases: &[(&str, &str, &str)] = &[
        (
            "valid-dot-slash",
            r#"{ "compilerOptions": { "outDir": "./dist/out" } }"#,
            "dist/out/index.js",
        ),
        (
            "valid-trailing-slash",
            r#"{ "compilerOptions": { "outDir": "./dist/esm/", "rootDir": "./src/" } }"#,
            "dist/esm/index.js",
        ),
        (
            "valid-backslash",
            r#"{ "compilerOptions": { "outDir": "build\\js", "rootDir": "src" } }"#,
            "build/js/index.js",
        ),
    ];

    for (name, tsconfig_json, expected_js_entry) in valid_cases {
        let dir = tmp.path().join(name);
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(dir.join("tsconfig.json"), tsconfig_json).unwrap();
        std::fs::write(dir.join("src/index.ts"), "export const ok = 1;\n").unwrap();

        let specs = resolve_plugin_builds(
            &[make_preset_config(
                name,
                &format!("./{name}"),
                Some(PluginToolchain::Ts),
            )],
            tmp.path(),
            &BuildRunOptions::default(),
        )
        .unwrap_or_else(|err| panic!("valid tsconfig case `{name}` must resolve: {err}"));
        assert_eq!(specs[0].command_argv[0], "jco");
        assert!(
            specs[0]
                .command_argv
                .contains(&expected_js_entry.to_string()),
            "case `{name}` expected `{expected_js_entry}` in jco argv, got: {:?}",
            specs[0].command_argv
        );
    }

    // End-to-end CLI binary check: cordis build fails closed on traversal outDir before invoking jco
    let cli_dir = tmp.path().join("ts-cli-traversal");
    std::fs::create_dir_all(cli_dir.join("src")).unwrap();
    std::fs::write(
        cli_dir.join("tsconfig.json"),
        r#"{"compilerOptions":{"outDir":"../../cordis_marker_out"}}"#,
    )
    .unwrap();
    std::fs::write(cli_dir.join("src/index.ts"), "export const x = 1;\n").unwrap();
    let cfg_path = tmp.path().join("cordis-ts-traversal.yml");
    std::fs::write(
        &cfg_path,
        "- id: ts-traversal\n  source: ./ts-cli-traversal\n  output: ./dist/ts.wasm\n",
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_cordis");
    let out = std::process::Command::new(bin)
        .args(["build", "--no-env"])
        .arg(&cfg_path)
        .output()
        .expect("run cordis build on traversal tsconfig");
    assert!(
        !out.status.success(),
        "cordis build must fail closed on unsafe tsconfig outDir"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("outDir") && !stderr.contains("jco componentize"),
        "expected config error mentioning outDir without invoking jco, got:\n{stderr}"
    );
}
