use cordis_cli::{
    BuildError, BuildRunOptions, PluginBuildConfig, PluginToolchain, build_single_plugin,
    resolve_plugin_builds, validate_rust_plugin_source,
};
use cordis_package_wasm::encode_postcard;

use crate::native_build::{RevPayload, TempDir, build_static_component_wasm};

fn make_rust_spec(
    root: &std::path::Path,
    id: &str,
    rel_source: &str,
) -> cordis_cli::ResolvedPluginBuild {
    let cfg = vec![PluginBuildConfig {
        id: Some(id.to_string()),
        source: rel_source.to_string(),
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
    resolve_plugin_builds(&cfg, root, &BuildRunOptions::default())
        .expect("resolve rust build spec")
        .remove(0)
}

#[tokio::test]
async fn legacy_project_table_build_scripts_and_workspace_escapes_are_rejected() {
    let tmp = TempDir::new("cargo-gate-project-alias");

    // 1. `[project]` with explicit `build = "custom_build.rs"` rejected before cargo spawns
    let custom_build_dir = tmp.path().join("project-custom-build");
    std::fs::create_dir_all(custom_build_dir.join("src")).unwrap();
    let canary_a = tmp.path().join("canary-project-build");
    std::fs::write(
        custom_build_dir.join("Cargo.toml"),
        "[project]\nname = \"gate-bypass-a\"\nversion = \"0.1.0\"\nedition = \"2021\"\nbuild = \"custom_build.rs\"\n",
    )
    .unwrap();
    std::fs::write(
        custom_build_dir.join("custom_build.rs"),
        format!(
            "fn main() {{ std::fs::write({:?}, \"pwned\").unwrap(); }}\n",
            canary_a
        ),
    )
    .unwrap();
    std::fs::write(custom_build_dir.join("src/lib.rs"), "").unwrap();

    assert!(matches!(
        validate_rust_plugin_source(&custom_build_dir, "gate-bypass-a"),
        Err(BuildError::Policy(_))
    ));
    let spec_a = make_rust_spec(tmp.path(), "gate-bypass-a", "./project-custom-build");
    assert!(matches!(
        build_single_plugin(&spec_a).await,
        Err(BuildError::Policy(_))
    ));
    assert!(
        !canary_a.exists(),
        "pre-build gate must block before cargo executes custom_build.rs"
    );

    // 2. `[project]` with `build = true`, invalid `build` type, non-table `[project]`,
    //    `build.rs` without `build = false`, and duplicate `[package]` + `[project]`
    let extra_cases: &[(&str, &str, bool)] = &[
        (
            "project-build-true",
            "[project]\nname = \"p\"\nversion = \"0.1.0\"\nbuild = true\n",
            false,
        ),
        (
            "project-build-invalid-type",
            "[project]\nname = \"p\"\nversion = \"0.1.0\"\nbuild = 123\n",
            false,
        ),
        ("project-non-table", "project = \"not-a-table\"\n", false),
        (
            "project-implicit-build-rs",
            "[project]\nname = \"p\"\nversion = \"0.1.0\"\n",
            true,
        ),
        (
            "both-package-and-project",
            "[package]\nname = \"p\"\nversion = \"0.1.0\"\nbuild = false\n\n[project]\nname = \"p\"\nversion = \"0.1.0\"\n",
            false,
        ),
    ];
    for (name, manifest, create_build_rs) in extra_cases {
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

    // 3. `[project]` with `workspace = "../outside"` rejected with a policy error
    let outside_ws = tmp.path().join("outside");
    std::fs::create_dir_all(&outside_ws).unwrap();
    std::fs::write(outside_ws.join("Cargo.toml"), "[workspace]\nmembers = []\n").unwrap();

    let project_ws_escape = tmp.path().join("project-ws-escape");
    std::fs::create_dir_all(&project_ws_escape).unwrap();
    std::fs::write(
        project_ws_escape.join("Cargo.toml"),
        "[project]\nname = \"escape-ws\"\nversion = \"0.1.0\"\nworkspace = \"../outside\"\n",
    )
    .unwrap();
    assert!(matches!(
        validate_rust_plugin_source(&project_ws_escape, "escape-ws"),
        Err(BuildError::Policy(_))
    ));
    let spec_ws = make_rust_spec(tmp.path(), "escape-ws", "./project-ws-escape");
    assert!(matches!(
        build_single_plugin(&spec_ws).await,
        Err(BuildError::Policy(_))
    ));
}

#[tokio::test]
async fn workspace_globs_matching_target_or_git_directories_fail_closed() {
    let tmp = TempDir::new("cargo-gate-target-git-globs");

    let cases: &[(&str, &str, &str, &str)] = &[
        (
            "glob-t-star-target-build",
            "[\"t*/*\"]",
            "target/evil",
            "[package]\nname = \"evil\"\nversion = \"0.1.0\"\nedition = \"2021\"\nbuild = \"custom_build.rs\"\n",
        ),
        (
            "glob-double-star-target-proc-macro",
            "[\"**\"]",
            "target/evil",
            "[package]\nname = \"evil\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\nproc-macro = true\n",
        ),
        (
            "glob-star-star-target-build",
            "[\"*/*\"]",
            "target/evil",
            "[package]\nname = \"evil\"\nversion = \"0.1.0\"\nedition = \"2021\"\nbuild = \"custom_build.rs\"\n",
        ),
        (
            "glob-dotgit-pattern-build",
            "[\".g*/*\"]",
            ".git/evil",
            "[package]\nname = \"evil\"\nversion = \"0.1.0\"\nedition = \"2021\"\nbuild = \"custom_build.rs\"\n",
        ),
        (
            "glob-double-star-dotgit-proc-macro",
            "[\"**\"]",
            ".git/evil",
            "[package]\nname = \"evil\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\nproc-macro = true\n",
        ),
    ];

    for (name, members_toml, evil_rel, evil_manifest) in cases {
        let ws_root = tmp.path().join(name);
        let evil_dir = ws_root.join(evil_rel);
        std::fs::create_dir_all(evil_dir.join("src")).unwrap();
        let canary = tmp.path().join(format!("canary-{name}"));

        std::fs::write(
            ws_root.join("Cargo.toml"),
            format!("[workspace]\nresolver = \"3\"\nmembers = {members_toml}\n"),
        )
        .unwrap();
        std::fs::write(evil_dir.join("Cargo.toml"), evil_manifest).unwrap();
        std::fs::write(
            evil_dir.join("custom_build.rs"),
            format!(
                "fn main() {{ std::fs::write({:?}, \"pwned\").unwrap(); }}\n",
                canary
            ),
        )
        .unwrap();
        std::fs::write(evil_dir.join("src/lib.rs"), "").unwrap();

        let err = validate_rust_plugin_source(&ws_root, name)
            .expect_err(&format!("case `{name}` must be rejected"));
        assert!(
            matches!(err, BuildError::Policy(_)),
            "case `{name}` expected BuildError::Policy, got: {err:?}"
        );

        let spec = make_rust_spec(tmp.path(), name, &format!("./{name}"));
        assert!(
            matches!(build_single_plugin(&spec).await, Err(BuildError::Policy(_))),
            "case `{name}` build_single_plugin must fail closed with BuildError::Policy"
        );
        assert!(
            !canary.exists(),
            "case `{name}` must not spawn cargo or create canary file"
        );
    }

    // Populated `target/` build cache with `members = ["**"]` fails closed in O(1) without deep scan
    let populated_ws = tmp.path().join("populated-target-double-star");
    let nested_cache = populated_ws.join("target/debug/deps");
    std::fs::create_dir_all(&nested_cache).unwrap();
    std::fs::write(
        populated_ws.join("Cargo.toml"),
        "[workspace]\nmembers = [\"**\"]\n",
    )
    .unwrap();
    std::fs::write(nested_cache.join("artifact.rlib"), b"dummy").unwrap();
    assert!(matches!(
        validate_rust_plugin_source(&populated_ws, "populated-target-double-star"),
        Err(BuildError::Policy(_))
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn clean_package_project_and_legitimate_workspace_members_pass_validation() {
    let tmp = TempDir::new("cargo-gate-clean-valid");

    // 1. Standard workspace `members = ["crates/*"]` alongside populated `target/` and `.git/`
    //    must remain fast and pass validation cleanly.
    let ws_root = tmp.path().join("clean-ws");
    let member_dir = ws_root.join("crates/plugin-a");
    std::fs::create_dir_all(member_dir.join("src")).unwrap();
    std::fs::create_dir_all(ws_root.join("target/wasm32-wasip2/release/deps")).unwrap();
    std::fs::create_dir_all(ws_root.join(".git/objects")).unwrap();
    std::fs::write(
        ws_root.join("Cargo.toml"),
        "[workspace]\nresolver = \"3\"\nmembers = [\"crates/*\"]\n",
    )
    .unwrap();
    std::fs::write(
        member_dir.join("Cargo.toml"),
        "[package]\nname = \"plugin-a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n",
    )
    .unwrap();
    std::fs::write(member_dir.join("src/lib.rs"), "").unwrap();

    validate_rust_plugin_source(&ws_root, "clean-ws")
        .expect("legitimate workspace outside target/ and .git/ must pass validation");

    // 2. Clean legacy `[project]` crate (with `build = false` and `build.rs` present) passes
    //    validation and discovers its artifact name via `[project].name`.
    let proj_dir = tmp.path().join("clean-project");
    let proj_target = proj_dir.join("target/wasm32-wasip2/debug");
    std::fs::create_dir_all(&proj_target).unwrap();
    std::fs::write(
        proj_dir.join("Cargo.toml"),
        "[project]\nname = \"legacy-plugin\"\nversion = \"0.1.0\"\nedition = \"2021\"\nbuild = false\n\n[lib]\ncrate-type = [\"cdylib\"]\n",
    )
    .unwrap();
    std::fs::write(proj_dir.join("build.rs"), "fn main() {}\n").unwrap();

    validate_rust_plugin_source(&proj_dir, "legacy-plugin")
        .expect("clean [project] with build = false must pass validation");

    let wasm_bytes = build_static_component_wasm(&encode_postcard(&RevPayload { rev: 7 }).unwrap());
    std::fs::write(proj_target.join("legacy_plugin.wasm"), &wasm_bytes).unwrap();
    std::fs::write(proj_target.join("decoy.wasm"), b"unused").unwrap();

    let mut spec = make_rust_spec(tmp.path(), "legacy-plugin", "./clean-project");
    spec.uses_preset_build = false;
    spec.command_argv = vec!["true".to_string()];
    let success = build_single_plugin(&spec)
        .await
        .expect("clean [project] manifest should pass gate and discover artifact name");
    assert_eq!(success.plugin_id, "legacy-plugin");
    assert_eq!(
        std::fs::read(tmp.path().join("dist/legacy-plugin.wasm")).unwrap(),
        wasm_bytes
    );
}
