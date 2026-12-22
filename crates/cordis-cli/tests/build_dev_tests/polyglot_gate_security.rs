use cordis_cli::{
    BuildError, BuildRunOptions, PluginBuildConfig, PluginToolchain, build_single_plugin,
    detect_plugin_toolchain, resolve_plugin_builds,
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
        &["tsc", "--outDir", "dist", "src/index.ts"]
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

    // 3. Escaped tsconfig outDir via `..`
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
            "ts-outdir-escape",
            "./ts-outdir-escape",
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
