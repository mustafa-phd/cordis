#![cfg(feature = "runtime")]

use std::path::PathBuf;

use cordis_cli::scaffold::{
    BUILTIN_TEMPLATES, BuiltinTemplate, CANONICAL_CORDIS_PLUGIN_WIT, SUPPORTED_TEMPLATE_NAMES,
    format_unknown_template_error, to_valid_cargo_name, validate_template_rel_path,
};

#[test]
fn builtin_template_lookup_and_metadata() {
    assert_eq!(BUILTIN_TEMPLATES.len(), 8);
    assert_eq!(
        BuiltinTemplate::from_name("rust-app"),
        Some(BuiltinTemplate::RustApp)
    );
    assert_eq!(
        BuiltinTemplate::from_name("wasm-plugin"),
        Some(BuiltinTemplate::WasmPlugin)
    );
    assert_eq!(
        BuiltinTemplate::from_name("wasm-plugin-c"),
        Some(BuiltinTemplate::WasmPluginC)
    );
    assert_eq!(
        BuiltinTemplate::from_name("wasm-plugin-cpp"),
        Some(BuiltinTemplate::WasmPluginCpp)
    );
    assert_eq!(
        BuiltinTemplate::from_name("wasm-plugin-go"),
        Some(BuiltinTemplate::WasmPluginGo)
    );
    assert_eq!(
        BuiltinTemplate::from_name("wasm-plugin-python"),
        Some(BuiltinTemplate::WasmPluginPython)
    );
    assert_eq!(
        BuiltinTemplate::from_name("wasm-plugin-js"),
        Some(BuiltinTemplate::WasmPluginJs)
    );
    assert_eq!(
        BuiltinTemplate::from_name("wasm-plugin-ts"),
        Some(BuiltinTemplate::WasmPluginTs)
    );
    assert_eq!(BuiltinTemplate::from_name("@cordisjs/boilerplate"), None);
    assert_eq!(BuiltinTemplate::from_name("ts-app"), None);
    assert_eq!(BuiltinTemplate::from_name(""), None);

    for &tpl in BUILTIN_TEMPLATES {
        assert_eq!(BuiltinTemplate::from_name(tpl.name()), Some(tpl));
        assert!(SUPPORTED_TEMPLATE_NAMES.contains(tpl.name()));
        assert!(!tpl.description().is_empty());
        assert!(!tpl.files().is_empty());
        for file in tpl.files() {
            assert!(
                validate_template_rel_path(file.path).is_ok(),
                "embedded path must be safe: {}",
                file.path
            );
        }
    }
}

#[test]
fn cargo_name_sanitization() {
    assert_eq!(to_valid_cargo_name("demo"), "demo");
    assert_eq!(to_valid_cargo_name("my-app"), "my-app");
    assert_eq!(to_valid_cargo_name("My App!"), "my-app");
    assert_eq!(to_valid_cargo_name("123app"), "cordis-123app");
    assert_eq!(to_valid_cargo_name("___"), "cordis-app");
    assert_eq!(to_valid_cargo_name(""), "cordis-app");
}

#[test]
fn rejects_unsafe_template_paths_including_case_insensitive_git() {
    for bad in [
        "",
        "../escape.txt",
        "a/../../escape.txt",
        "/etc/passwd",
        "src\\main.rs",
        "src/main.rs\0",
        ".git/HEAD",
        ".git",
        ".GIT/config",
        ".Git/hooks/post-checkout",
        "nested/.git/HEAD",
        "nested/.GIT/config",
    ] {
        assert!(
            validate_template_rel_path(bad).is_err(),
            "expected unsafe path rejection for: {bad:?}"
        );
    }
    assert_eq!(
        validate_template_rel_path("src/main.rs").unwrap(),
        PathBuf::from("src/main.rs")
    );
}

#[test]
fn builtin_template_postcard_round_trip() {
    for &tpl in BUILTIN_TEMPLATES {
        let bytes = postcard::to_allocvec(&tpl).unwrap();
        let decoded: BuiltinTemplate = postcard::from_bytes(&bytes).unwrap();
        assert_eq!(decoded, tpl);
    }
}

#[test]
fn templates_include_cordis_yml_native_rust_app_and_component_model_wasm_plugin() {
    for &tpl in BUILTIN_TEMPLATES {
        assert!(
            tpl.files().iter().any(|f| f.path == "cordis.yml"),
            "template {} must include cordis.yml",
            tpl.name()
        );
    }

    let rust_desc = BuiltinTemplate::RustApp.description();
    for token in [
        "cordis-core",
        "cordis-server",
        "ntex",
        "tokio",
        "serde",
        "futures-util",
        "postcard",
    ] {
        assert!(
            rust_desc.contains(token),
            "rust-app description must mention {token}: {rust_desc}"
        );
    }

    let wasm_desc = BuiltinTemplate::WasmPlugin.description();
    for token in [
        "cordis:plugin@0.2.0",
        "cordis-package-sdk",
        "wasm32-wasip2",
        "postcard",
    ] {
        assert!(
            wasm_desc.contains(token),
            "wasm-plugin description must mention {token}: {wasm_desc}"
        );
    }

    let js_desc = BuiltinTemplate::WasmPluginJs.description();
    assert!(js_desc.contains("JavaScript"), "js_desc: {js_desc}");
    assert!(
        !js_desc.contains("JS/TS"),
        "js_desc must not say JS/TS: {js_desc}"
    );
    assert!(
        !js_desc.contains("TypeScript"),
        "js_desc must not claim TypeScript: {js_desc}"
    );

    let ts_desc = BuiltinTemplate::WasmPluginTs.description();
    assert!(ts_desc.contains("TypeScript"), "ts_desc: {ts_desc}");
    assert!(
        BuiltinTemplate::WasmPluginTs
            .files()
            .iter()
            .any(|f| f.path == "tsconfig.json"),
        "wasm-plugin-ts must include tsconfig.json"
    );

    let rust_cargo = BuiltinTemplate::RustApp
        .files()
        .iter()
        .find(|f| f.path == "Cargo.toml")
        .expect("rust-app Cargo.toml")
        .contents;
    assert!(rust_cargo.contains("resolver = \"3\""));
    assert!(rust_cargo.contains("edition = \"2024\""));
    assert!(rust_cargo.contains("rust-version = \"1.100.1\""));
    assert!(rust_cargo.contains("cordis-core"));
    assert!(rust_cargo.contains("cordis-server"));
    assert!(!rust_cargo.contains("regex"));

    let wasm_cargo = BuiltinTemplate::WasmPlugin
        .files()
        .iter()
        .find(|f| f.path == "Cargo.toml")
        .expect("wasm-plugin Cargo.toml")
        .contents;
    assert!(wasm_cargo.contains("resolver = \"3\""));
    assert!(wasm_cargo.contains("edition = \"2024\""));
    assert!(wasm_cargo.contains("rust-version = \"1.100.1\""));

    let wasm_lib = BuiltinTemplate::WasmPlugin
        .files()
        .iter()
        .find(|f| f.path == "src/lib.rs")
        .expect("wasm-plugin src/lib.rs")
        .contents;
    assert!(
        !wasm_lib.contains("#[cfg(test)]"),
        "wasm-plugin src/lib.rs must keep tests isolated in tests/"
    );
    let wasm_tests = BuiltinTemplate::WasmPlugin
        .files()
        .iter()
        .find(|f| f.path == "tests/plugin_tests.rs")
        .expect("wasm-plugin must include tests/plugin_tests.rs")
        .contents;
    assert!(
        wasm_tests.contains("#[test]"),
        "wasm-plugin tests/plugin_tests.rs must contain unit tests"
    );

    let wasm_yml = BuiltinTemplate::WasmPlugin
        .files()
        .iter()
        .find(|f| f.path == "cordis.yml")
        .expect("wasm-plugin cordis.yml")
        .contents;
    assert!(wasm_yml.contains("source: ."));
    assert!(wasm_yml.contains("toolchain: rust"));
    assert!(wasm_yml.contains("profile: standard"));
    assert!(wasm_yml.contains("cordis dev"));
    assert!(wasm_yml.contains("cordis build"));
    assert!(wasm_yml.contains("cordis check"));
    assert!(wasm_yml.contains("cordis doctor"));
    assert!(wasm_yml.contains("cargo test"));
    assert!(wasm_yml.contains("./cordis.ml-dsa-65.sk"));
    assert!(wasm_yml.contains("./cordis.ml-dsa-65.pk"));
    assert!(!wasm_yml.contains("./cordis.key"));
    assert!(!wasm_yml.contains("./cordis.pub"));

    let wasm_readme = BuiltinTemplate::WasmPlugin
        .files()
        .iter()
        .find(|f| f.path == "README.md")
        .expect("wasm-plugin README.md")
        .contents;
    assert!(wasm_readme.contains("cordis dev"));
    assert!(wasm_readme.contains("cordis build"));
    assert!(wasm_readme.contains("cordis check"));
    assert!(wasm_readme.contains("cordis doctor"));
    assert!(wasm_readme.contains("cargo test"));
    assert!(wasm_readme.contains("./cordis.ml-dsa-65.sk"));
    assert!(wasm_readme.contains("./cordis.ml-dsa-65.pk"));
    assert!(!wasm_readme.contains("./cordis.key"));
    assert!(!wasm_readme.contains("./cordis.pub"));

    let rust_main = BuiltinTemplate::RustApp
        .files()
        .iter()
        .find(|f| f.path == "src/main.rs")
        .expect("rust-app src/main.rs")
        .contents;
    assert!(rust_main.contains("cordis_core"));
    assert!(rust_main.contains("cordis_server"));
    assert!(rust_main.contains("POSTCARD_CONTENT_TYPE"));

    assert!(CANONICAL_CORDIS_PLUGIN_WIT.contains("package cordis:plugin@0.2.0;"));

    let wasm_templates: &[(BuiltinTemplate, &str, &str)] = &[
        (BuiltinTemplate::WasmPlugin, "rust", "standard"),
        (BuiltinTemplate::WasmPluginC, "c", "standard"),
        (BuiltinTemplate::WasmPluginCpp, "cpp", "standard"),
        (BuiltinTemplate::WasmPluginGo, "go", "standard"),
        (BuiltinTemplate::WasmPluginPython, "python", "polyglot"),
        (BuiltinTemplate::WasmPluginJs, "js", "polyglot"),
        (BuiltinTemplate::WasmPluginTs, "ts", "polyglot"),
    ];

    for &(tpl, expected_toolchain, expected_profile) in wasm_templates {
        assert!(
            tpl.description().contains("cordis:plugin@0.2.0"),
            "{} description must mention cordis:plugin@0.2.0: {}",
            tpl.name(),
            tpl.description()
        );

        let wit_file = tpl
            .files()
            .iter()
            .find(|f| f.path == "wit/cordis-plugin.wit")
            .unwrap_or_else(|| panic!("{} must embed wit/cordis-plugin.wit", tpl.name()));
        assert_eq!(
            wit_file.contents,
            CANONICAL_CORDIS_PLUGIN_WIT,
            "{} wit/cordis-plugin.wit must match crates/cordis-package-wasm/wit/v0_2_0/cordis-plugin.wit",
            tpl.name()
        );

        let yml = tpl
            .files()
            .iter()
            .find(|f| f.path == "cordis.yml")
            .unwrap_or_else(|| panic!("{} must include cordis.yml", tpl.name()))
            .contents;
        assert!(
            yml.contains("source: ."),
            "{} cordis.yml must set source: .",
            tpl.name()
        );
        assert!(
            yml.contains(&format!("toolchain: {expected_toolchain}")),
            "{} cordis.yml must set toolchain: {expected_toolchain}",
            tpl.name()
        );
        assert!(
            yml.contains(&format!("profile: {expected_profile}")),
            "{} cordis.yml must set profile: {expected_profile}",
            tpl.name()
        );

        for file in tpl.files() {
            for forbidden in [
                "wasm-bindgen",
                "wasm_bindgen",
                "js-sys",
                "serde-wasm-bindgen",
                "cordis:plugin@0.1.0",
                "decode_plugin_config",
                "decodePluginConfig",
            ] {
                assert!(
                    !file.contents.contains(forbidden),
                    "{} file {} must not reference {forbidden}",
                    tpl.name(),
                    file.path
                );
            }
        }
    }

    let go_main = BuiltinTemplate::WasmPluginGo
        .files()
        .iter()
        .find(|f| f.path == "main.go")
        .expect("wasm-plugin-go main.go")
        .contents;
    assert!(
        go_main.contains("\"{{project_name}}/internal/gen/cordis/plugin/lifecycle\""),
        "wasm-plugin-go main.go must import generated bindings via {{{{project_name}}}}"
    );
    assert!(
        !go_main.contains("cordis-example-wasm-plugin-go"),
        "wasm-plugin-go main.go must not hardcode cordis-example-wasm-plugin-go"
    );

    for &tpl in &[
        BuiltinTemplate::WasmPluginC,
        BuiltinTemplate::WasmPluginCpp,
        BuiltinTemplate::WasmPluginGo,
        BuiltinTemplate::WasmPluginPython,
        BuiltinTemplate::WasmPluginJs,
        BuiltinTemplate::WasmPluginTs,
    ] {
        let readme = tpl
            .files()
            .iter()
            .find(|f| f.path == "README.md")
            .unwrap_or_else(|| panic!("{} must include README.md", tpl.name()))
            .contents;
        assert!(
            readme.contains("cordis dev"),
            "{} README.md must document cordis dev",
            tpl.name()
        );
        assert!(
            readme.contains("cordis build"),
            "{} README.md must document cordis build",
            tpl.name()
        );
        assert!(
            readme.contains("cordis sign-wasm"),
            "{} README.md must document cordis sign-wasm",
            tpl.name()
        );
        assert!(
            readme.contains("postcard"),
            "{} README.md must document postcard binary framing",
            tpl.name()
        );
    }
}

#[test]
fn suggests_closest_template_on_typo_and_omits_for_unrelated() {
    for (input, expected) in [
        ("rustapp", "rust-app"),
        ("rsut-app", "rust-app"),
        ("wasmplugin", "wasm-plugin"),
        ("wasm-plguin", "wasm-plugin"),
    ] {
        let err = format_unknown_template_error(input);
        assert!(
            err.contains(&format!("Did you mean \"{expected}\"?")),
            "expected template suggestion {expected:?} for {input:?}, got: {err}"
        );
        assert!(
            err.contains(SUPPORTED_TEMPLATE_NAMES),
            "expected supported templates list for {input:?}, got: {err}"
        );
    }

    for unrelated in ["@cordisjs/boilerplate", "python-cli", "foobar"] {
        let err = format_unknown_template_error(unrelated);
        assert!(
            !err.contains("Did you mean"),
            "unexpected noisy template suggestion for {unrelated:?}: {err}"
        );
        assert!(err.contains(SUPPORTED_TEMPLATE_NAMES));
    }
}
