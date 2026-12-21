use std::collections::BTreeMap;

use cordis_cli::{
    CliAction, CliError, DEFAULT_DEV_DEBOUNCE_MS, DEFAULT_DEV_HMR_PORT, DEFAULT_WASM_BUILD_TARGET,
    ManifestAction, PluginBuildConfig, PluginToolchain, Shell, WitOptions, WorkerConfig,
    check_yaml_content, extract_plugin_builds, parse_args, render_completions,
};
use cordis_config_core::parse_yaml;

pub(crate) fn args(slice: &[&str]) -> Vec<String> {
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
            assert_eq!(opts.hmr_port, DEFAULT_DEV_HMR_PORT);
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
            "--hmr-port",
            "24678",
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
            assert_eq!(opts.hmr_port, 24678);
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
        toolchain: None,
        sign_key: None,
        watch: Vec::new(),
        watch_ignore: Vec::new(),
        ignore_dirs: Vec::new(),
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

#[test]
fn polyglot_yaml_wit_manifest_cli_and_help_text() {
    let yaml = r#"
- id: legacy
  source: ./crates/legacy
  output: ./dist/legacy.wasm
- id: go-plug
  source: ./plugins/go
  output: ./dist/go.wasm
  toolchain: go
  sign_key: ./keys/dev.sk
  ignore_dirs: [vendor, .cache]
  watch_extensions: [.tmpl]
- id: ts-camel
  source: ./plugins/ts
  output: ./dist/ts.wasm
  toolchain: ts
  signKey: ./keys/ts.sk
  ignoreDirs: [.turbo]
"#;
    let builds = extract_plugin_builds(&parse_yaml(yaml).value).expect("valid polyglot YAML");
    assert_eq!(builds.len(), 3);
    assert_eq!(builds[0].toolchain, None);
    assert_eq!(builds[1].toolchain, Some(PluginToolchain::Go));
    assert_eq!(builds[1].sign_key.as_deref(), Some("./keys/dev.sk"));
    assert_eq!(builds[1].ignore_dirs, vec!["vendor", ".cache"]);
    assert_eq!(builds[2].toolchain, Some(PluginToolchain::Ts));
    assert_eq!(builds[2].sign_key.as_deref(), Some("./keys/ts.sk"));
    assert_eq!(builds[2].ignore_dirs, vec![".turbo"]);
    assert!(
        extract_plugin_builds(
            &parse_yaml("- source: ./x\n  output: ./x.wasm\n  toolchain: cobol\n").value
        )
        .is_err()
    );

    assert_eq!(
        parse_args(&args(&["wit"]), WorkerConfig::default(), false).unwrap(),
        CliAction::Wit(WitOptions { out_path: None })
    );
    assert_eq!(
        parse_args(
            &args(&["wit", "export", "-o", "./out.wit"]),
            WorkerConfig::default(),
            false
        )
        .unwrap(),
        CliAction::Wit(WitOptions {
            out_path: Some("./out.wit".into())
        })
    );
    assert_eq!(
        parse_args(
            &args(&["manifest", "compile", "./m.json", "-o", "./p.wasm.postcard"]),
            WorkerConfig::default(),
            false,
        )
        .unwrap(),
        CliAction::Manifest(ManifestAction::Compile {
            input_path: "./m.json".into(),
            out_path: Some("./p.wasm.postcard".into()),
        })
    );
    assert_eq!(
        parse_args(
            &args(&["manifest", "build", "./m.json"]),
            WorkerConfig::default(),
            false
        )
        .unwrap(),
        CliAction::Manifest(ManifestAction::Compile {
            input_path: "./m.json".into(),
            out_path: None,
        })
    );
    assert_eq!(
        parse_args(
            &args(&["manifest", "inspect", "./p.wasm.postcard", "--json"]),
            WorkerConfig::default(),
            false,
        )
        .unwrap(),
        CliAction::Manifest(ManifestAction::Inspect {
            path: "./p.wasm.postcard".into(),
            json: true,
        })
    );
    assert_eq!(
        parse_args(
            &args(&["manifest", "validate", "./p.wasm.postcard"]),
            WorkerConfig::default(),
            false,
        )
        .unwrap(),
        CliAction::Manifest(ManifestAction::Validate {
            path: "./p.wasm.postcard".into(),
            json: false,
        })
    );
    assert!(matches!(
        parse_args(&args(&["manifest"]), WorkerConfig::default(), false),
        Err(CliError::Runtime(_))
    ));

    let CliAction::Output(build_help) =
        parse_args(&args(&["help", "build"]), WorkerConfig::default(), false).unwrap()
    else {
        panic!("expected help output");
    };
    assert!(build_help.contains("polyglot") && build_help.contains("presets that accept a target"));
    let CliAction::Output(dev_help) =
        parse_args(&args(&["help", "dev"]), WorkerConfig::default(), false).unwrap()
    else {
        panic!("expected help output");
    };
    assert!(dev_help.contains("polyglot"));
    for shell in [Shell::Bash, Shell::Zsh, Shell::Fish] {
        let script = render_completions(shell);
        assert!(script.contains("wit") && script.contains("manifest"));
    }
}
