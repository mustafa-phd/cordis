use std::path::PathBuf;

use create_cordis::templates::{
    BUILTIN_TEMPLATES, BuiltinTemplate, CANONICAL_CORDIS_PLUGIN_WIT, SUPPORTED_TEMPLATE_NAMES,
    is_valid_cargo_name, to_valid_cargo_name, validate_template_rel_path,
};

#[test]
fn builtin_template_lookup_and_metadata() {
    assert_eq!(BUILTIN_TEMPLATES.len(), 6);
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
fn cargo_name_validation_and_sanitization() {
    assert!(is_valid_cargo_name("demo"));
    assert!(is_valid_cargo_name("my-app_1"));
    assert!(!is_valid_cargo_name(""));
    assert!(!is_valid_cargo_name("123app"));
    assert!(!is_valid_cargo_name("-bad"));
    assert!(!is_valid_cargo_name("my app"));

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
        "cordis:plugin@0.1.0",
        "cordis-package-sdk",
        "wasm32-wasip2",
        "postcard",
    ] {
        assert!(
            wasm_desc.contains(token),
            "wasm-plugin description must mention {token}: {wasm_desc}"
        );
    }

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

    let wasm_yml = BuiltinTemplate::WasmPlugin
        .files()
        .iter()
        .find(|f| f.path == "cordis.yml")
        .expect("wasm-plugin cordis.yml")
        .contents;
    assert!(wasm_yml.contains("source: ."));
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

    for &tpl in &[
        BuiltinTemplate::WasmPlugin,
        BuiltinTemplate::WasmPluginC,
        BuiltinTemplate::WasmPluginGo,
        BuiltinTemplate::WasmPluginPython,
        BuiltinTemplate::WasmPluginJs,
    ] {
        let wit_file = tpl
            .files()
            .iter()
            .find(|f| f.path == "wit/cordis-plugin.wit")
            .unwrap_or_else(|| panic!("{} must embed wit/cordis-plugin.wit", tpl.name()));
        assert_eq!(
            wit_file.contents,
            CANONICAL_CORDIS_PLUGIN_WIT,
            "{} wit/cordis-plugin.wit must match crates/cordis-package-wasm/wit/cordis-plugin.wit",
            tpl.name()
        );

        for file in tpl.files() {
            for forbidden in [
                "wasm-bindgen",
                "wasm_bindgen",
                "js-sys",
                "serde-wasm-bindgen",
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

    for &tpl in &[
        BuiltinTemplate::WasmPluginC,
        BuiltinTemplate::WasmPluginGo,
        BuiltinTemplate::WasmPluginPython,
        BuiltinTemplate::WasmPluginJs,
    ] {
        let readme = tpl
            .files()
            .iter()
            .find(|f| f.path == "README.md")
            .unwrap_or_else(|| panic!("{} must include README.md", tpl.name()))
            .contents;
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
