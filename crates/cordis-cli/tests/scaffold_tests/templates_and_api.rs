use std::path::PathBuf;

use cordis_cli::scaffold::{
    CreateArgs, ScaffoldOptions, run_scaffold_with_args, to_valid_cargo_name,
    validate_template_rel_path,
};

use crate::harness::{make_temp_dir, run_cli};

#[test]
fn scaffolds_rust_app_default_and_wasm_plugin_offline() {
    // 1. Default template with --yes creates rust-app offline with runnable cordis.yml
    let r1 = run_cli(&["demo", "--yes"], None);
    assert_eq!(r1.code, 0, "output: {}", r1.output);
    let cargo1 = std::fs::read_to_string(r1.cwd.join("demo/Cargo.toml")).unwrap();
    let main1 = std::fs::read_to_string(r1.cwd.join("demo/src/main.rs")).unwrap();
    let tc1 = std::fs::read_to_string(r1.cwd.join("demo/rust-toolchain.toml")).unwrap();
    let yml1 = std::fs::read_to_string(r1.cwd.join("demo/cordis.yml")).unwrap();
    assert!(cargo1.contains("resolver = \"3\""));
    assert!(cargo1.contains("name = \"demo\""));
    assert!(cargo1.contains("edition = \"2024\""));
    assert!(cargo1.contains("rust-version = \"1.100.1\""));
    assert!(cargo1.contains("cordis-core"));
    assert!(cargo1.contains("cordis-server"));
    assert!(cargo1.contains("ntex"));
    assert!(cargo1.contains("tokio"));
    assert!(cargo1.contains("serde"));
    assert!(cargo1.contains("futures-util"));
    assert!(cargo1.contains("postcard"));
    assert!(cargo1.contains("unsafe_code = \"forbid\""));
    assert!(cargo1.contains("overflow-checks = true"));
    assert!(cargo1.contains("panic = \"unwind\""));
    assert!(!cargo1.contains("regex"));
    assert!(main1.contains("#![forbid(unsafe_code)]"));
    assert!(main1.contains("cordis_core"));
    assert!(main1.contains("cordis_server"));
    assert!(main1.contains("POSTCARD_CONTENT_TYPE"));
    assert!(main1.contains("demo"));
    assert!(tc1.contains("1.100.1"));
    assert!(yml1.contains("demo"));
    assert!(yml1.contains("[]"));
    assert!(!r1.cwd.join("demo/package.json").exists());
    assert!(!r1.cwd.join("demo/.yarn").exists());
    assert!(r1.stdout.contains("  cd demo"));
    assert!(r1.stdout.contains("  cargo check"));
    assert!(r1.stdout.contains("  cargo test"));
    assert!(r1.stdout.contains("  cargo run"));
    assert!(r1.stdout.contains("  cordis check"));
    assert!(r1.stdout.contains("  cordis doctor"));
    assert!(r1.stdout.contains("  cordis run"));

    // 2. Explicit --template rust-app
    let r_explicit = run_cli(&["my-svc", "--template", "rust-app", "--yes"], None);
    assert_eq!(r_explicit.code, 0, "output: {}", r_explicit.output);
    assert!(r_explicit.cwd.join("my-svc/Cargo.toml").exists());
    assert!(r_explicit.cwd.join("my-svc/src/main.rs").exists());
    assert!(r_explicit.cwd.join("my-svc/cordis.yml").exists());

    // 3. Explicit --template wasm-plugin (Wasmtime Component Model via cordis-package-sdk)
    let r2 = run_cli(&["my-plugin", "--template", "wasm-plugin", "--yes"], None);
    assert_eq!(r2.code, 0, "output: {}", r2.output);
    let cargo2 = std::fs::read_to_string(r2.cwd.join("my-plugin/Cargo.toml")).unwrap();
    let lib2 = std::fs::read_to_string(r2.cwd.join("my-plugin/src/lib.rs")).unwrap();
    let tc2 = std::fs::read_to_string(r2.cwd.join("my-plugin/rust-toolchain.toml")).unwrap();
    let yml2 = std::fs::read_to_string(r2.cwd.join("my-plugin/cordis.yml")).unwrap();
    let readme2 = std::fs::read_to_string(r2.cwd.join("my-plugin/README.md")).unwrap();
    assert!(cargo2.contains("resolver = \"3\""));
    assert!(cargo2.contains("name = \"my-plugin\""));
    assert!(cargo2.contains("edition = \"2024\""));
    assert!(cargo2.contains("rust-version = \"1.100.1\""));
    assert!(cargo2.contains("cdylib"));
    assert!(cargo2.contains("cordis-package-sdk"));
    assert!(cargo2.contains("serde"));
    assert!(cargo2.contains("postcard"));
    assert!(cargo2.contains("unsafe_code = \"forbid\""));
    assert!(cargo2.contains("overflow-checks = true"));
    assert!(!cargo2.contains("regex"));
    assert!(lib2.contains("#![forbid(unsafe_code)]"));
    assert!(lib2.contains("CordisPluginV2"));
    assert!(lib2.contains("export_plugin_v2!"));
    assert!(lib2.contains("postcard::from_bytes"));
    assert!(lib2.contains("my-plugin"));
    assert!(r2.cwd.join("my-plugin/tests/plugin_tests.rs").is_file());
    assert!(tc2.contains("wasm32-wasip2"));
    assert!(yml2.contains("- id: my-plugin"));
    assert!(yml2.contains("name: ./target/wasm32-wasip2/release/my_plugin.wasm"));
    assert!(yml2.contains("source: ."));
    assert!(yml2.contains("toolchain: rust"));
    assert!(yml2.contains("profile: standard"));
    assert!(yml2.contains("cordis dev"));
    assert!(yml2.contains("cordis build"));
    assert!(yml2.contains("cordis keygen"));
    assert!(yml2.contains("cordis build --release --sign-key ./cordis.ml-dsa-65.sk"));
    assert!(yml2.contains("cordis run --trust-key ./cordis.ml-dsa-65.pk"));
    assert!(!yml2.contains("./cordis.key"));
    assert!(!yml2.contains("./cordis.pub"));
    assert!(readme2.contains("cordis dev"));
    assert!(readme2.contains("cordis build"));
    assert!(readme2.contains("cordis keygen"));
    assert!(readme2.contains("cordis build --release --sign-key ./cordis.ml-dsa-65.sk"));
    assert!(readme2.contains("cordis run --trust-key ./cordis.ml-dsa-65.pk"));
    assert!(!readme2.contains("./cordis.key"));
    assert!(!readme2.contains("./cordis.pub"));
    assert!(readme2.contains("cordis check"));
    assert!(readme2.contains("cordis doctor"));
    assert!(readme2.contains("cargo test"));
    for content in [&cargo2, &lib2, &tc2, &yml2, &readme2] {
        for forbidden in [
            "wasm-bindgen",
            "wasm_bindgen",
            "js-sys",
            "serde-wasm-bindgen",
        ] {
            assert!(
                !content.contains(forbidden),
                "wasm-plugin must not contain {forbidden}:\n{content}"
            );
        }
    }
    assert!(!r2.cwd.join("my-plugin/package.json").exists());
    assert!(r2.stdout.contains("  cd my-plugin"));
    assert!(r2.stdout.contains("  cargo test"));
    assert!(r2.stdout.contains("  cordis dev"));
    assert!(
        r2.stdout
            .contains("  cordis build --release --sign-key ./cordis.ml-dsa-65.sk")
    );
    assert!(
        !r2.stdout
            .contains("  cargo build --target wasm32-wasip2 --release")
    );
    assert!(r2.stdout.contains("  cordis check"));
    assert!(r2.stdout.contains("  cordis doctor"));
    assert!(
        r2.stdout
            .contains("  cordis run --trust-key ./cordis.ml-dsa-65.pk")
    );
    assert!(r2.stdout.contains(
        "  cordis run --wasm ./target/wasm32-wasip2/release/my_plugin.wasm --trust-key ./cordis.ml-dsa-65.pk"
    ));
    assert!(!r2.stdout.contains("./cordis.key"));
    assert!(!r2.stdout.contains("./cordis.pub"));
}

#[test]
fn public_helpers_and_postcard_round_trip() {
    assert_eq!(to_valid_cargo_name("My App!"), "my-app");
    assert!(validate_template_rel_path(".GIT/config").is_err());

    let opts = ScaffoldOptions::default();
    assert_eq!(opts.template, "rust-app");
    let bytes = postcard::to_allocvec(&opts).unwrap();
    assert_eq!(
        postcard::from_bytes::<ScaffoldOptions>(&bytes).unwrap(),
        opts
    );

    let args = CreateArgs {
        dry_run: true,
        forced: true,
        template: Some("wasm-plugin".into()),
        yes: true,
        project: Some("demo".into()),
        ..Default::default()
    };
    let arg_bytes = postcard::to_allocvec(&args).unwrap();
    assert_eq!(
        postcard::from_bytes::<CreateArgs>(&arg_bytes).unwrap(),
        args
    );
}

#[test]
fn scaffolds_all_non_rust_wasm_language_templates_with_exact_wit_parity() {
    let canonical_wit = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../cordis-package-wasm/wit/v0_2_0/cordis-plugin.wit"),
    )
    .expect("read canonical v0.2.0 cordis-plugin.wit");

    let cases: &[(&str, &str, &str, &str, &str)] = &[
        (
            "wasm-plugin-c",
            "my-c-plugin",
            "src/plugin.c",
            "c",
            "standard",
        ),
        (
            "wasm-plugin-cpp",
            "my-cpp-plugin",
            "src/plugin.cpp",
            "cpp",
            "standard",
        ),
        (
            "wasm-plugin-go",
            "my-go-plugin",
            "main.go",
            "go",
            "standard",
        ),
        (
            "wasm-plugin-python",
            "my-py-plugin",
            "app.py",
            "python",
            "polyglot",
        ),
    ];

    for &(template, project, guest_file, toolchain, profile) in cases {
        let crate_ident = project.replace('-', "_");

        // 1. --dry-run lists planned files without writing to disk
        let dry = run_cli(&[project, "--template", template, "--dry-run"], None);
        assert_eq!(dry.code, 0, "dry-run {template} failed: {}", dry.output);
        assert!(
            dry.stdout
                .contains(&format!("Template: {template} (built-in offline)"))
        );
        assert!(
            dry.stdout
                .contains(&format!("{project}/wit/cordis-plugin.wit"))
        );
        assert!(dry.stdout.contains(&format!("{project}/{guest_file}")));
        assert!(!dry.cwd.join(project).exists());

        // 2. Real scaffold writes files with rendered placeholders and exact WIT parity
        let res = run_cli(&[project, "--template", template, "--yes"], None);
        assert_eq!(res.code, 0, "scaffold {template} failed: {}", res.output);

        let wit = std::fs::read_to_string(res.cwd.join(project).join("wit/cordis-plugin.wit"))
            .expect("read scaffolded wit/cordis-plugin.wit");
        assert_eq!(
            wit, canonical_wit,
            "template {template} wit/cordis-plugin.wit must match canonical v0.2.0 host WIT"
        );
        assert!(wit.contains("package cordis:plugin@0.2.0;"));

        let guest_src = std::fs::read_to_string(res.cwd.join(project).join(guest_file))
            .expect("read scaffolded guest source");
        assert!(guest_src.contains(project));
        assert!(!guest_src.contains("{{project_name}}"));
        assert!(!guest_src.contains("{{crate_name}}"));
        if template == "wasm-plugin-go" {
            assert!(
                guest_src.contains(&format!(
                    "\"{project}/internal/gen/cordis/plugin/lifecycle\""
                )),
                "Go template must import generated bindings from module path {project}"
            );
        }

        let yml = std::fs::read_to_string(res.cwd.join(project).join("cordis.yml"))
            .expect("read scaffolded cordis.yml");
        assert!(yml.contains(&format!("- id: {project}")));
        assert!(yml.contains(&format!("./build/{crate_ident}.wasm")));
        assert!(yml.contains("source: ."));
        assert!(yml.contains(&format!("toolchain: {toolchain}")));
        assert!(yml.contains(&format!("profile: {profile}")));
        assert!(yml.contains(&format!(
            "cordis sign-wasm ./build/{crate_ident}.wasm --key ./cordis.ml-dsa-65.sk --plugin-name {project}"
        )));
        assert!(yml.contains(&format!(
            "cordis verify-wasm ./build/{crate_ident}.wasm --trust-key ./cordis.ml-dsa-65.pk --plugin-name {project}"
        )));

        let readme = std::fs::read_to_string(res.cwd.join(project).join("README.md"))
            .expect("read scaffolded README.md");
        assert!(readme.contains("cordis dev"));
        assert!(readme.contains("cordis build"));
        assert!(readme.contains(&format!(
            "cordis sign-wasm ./build/{crate_ident}.wasm --key ./cordis.ml-dsa-65.sk --plugin-name {project}"
        )));
        assert!(readme.contains(&format!(
            "cordis verify-wasm ./build/{crate_ident}.wasm --trust-key ./cordis.ml-dsa-65.pk --plugin-name {project}"
        )));
        assert!(readme.contains("postcard"));
        assert!(res.stdout.contains("  cordis dev"));
        assert!(res.stdout.contains("  cordis build"));
        assert!(res.stdout.contains(&format!(
            "cordis sign-wasm ./build/{crate_ident}.wasm --key ./cordis.ml-dsa-65.sk --plugin-name {project}"
        )));
        assert!(res.stdout.contains(&format!(
            "cordis verify-wasm ./build/{crate_ident}.wasm --trust-key ./cordis.ml-dsa-65.pk --plugin-name {project}"
        )));
    }

    // Non-hyphenated project name matches crate filename stem, so next_steps omits --plugin-name.
    let plain = run_cli(&["demo", "--template", "wasm-plugin-c", "--yes"], None);
    assert_eq!(plain.code, 0, "scaffold plain failed: {}", plain.output);
    assert!(
        plain
            .stdout
            .contains("cordis sign-wasm ./build/demo.wasm --key ./cordis.ml-dsa-65.sk\n")
    );
    assert!(
        plain
            .stdout
            .contains("cordis verify-wasm ./build/demo.wasm --trust-key ./cordis.ml-dsa-65.pk\n")
    );
    assert!(!plain.stdout.contains("--plugin-name"));

    // Legacy JS/TS templates must be rejected as unknown templates.
    for removed in ["wasm-plugin-js", "wasm-plugin-ts"] {
        let rejected = run_cli(&["legacy-demo", "--template", removed, "--yes"], None);
        assert_eq!(
            rejected.code, 1,
            "removed template {removed} must fail: {}",
            rejected.output
        );
        assert!(
            rejected.stderr.contains("unknown template"),
            "expected unknown template error for {removed}, got: {}",
            rejected.stderr
        );
    }
}

#[test]
fn run_scaffold_with_args_executes_pre_parsed_args_directly() {
    let cwd = make_temp_dir("with-args");

    // 1. Named rust-app project
    let code = run_scaffold_with_args(
        ScaffoldOptions::default(),
        CreateArgs {
            project: Some("lib-app".to_string()),
            template: Some("rust-app".to_string()),
            yes: true,
            ..Default::default()
        },
        &cwd,
    );
    assert_eq!(code, 0);
    assert!(cwd.join("lib-app/Cargo.toml").is_file());
    assert!(cwd.join("lib-app/cordis.yml").is_file());

    // 2. Dry-run does not create directory on disk
    let code = run_scaffold_with_args(
        ScaffoldOptions::default(),
        CreateArgs {
            project: Some("dry-only".to_string()),
            template: Some("wasm-plugin".to_string()),
            dry_run: true,
            yes: true,
            ..Default::default()
        },
        &cwd,
    );
    assert_eq!(code, 0);
    assert!(!cwd.join("dry-only").exists());

    // 3. In-place `.` with only `.git` succeeds and preserves `.git`
    let inplace = make_temp_dir("with-args-inplace");
    std::fs::create_dir_all(inplace.join(".git")).unwrap();
    std::fs::write(inplace.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    let code = run_scaffold_with_args(
        ScaffoldOptions::default(),
        CreateArgs {
            project: Some(".".to_string()),
            template: Some("wasm-plugin".to_string()),
            yes: true,
            ..Default::default()
        },
        &inplace,
    );
    assert_eq!(code, 0);
    assert!(inplace.join("Cargo.toml").is_file());
    assert!(inplace.join("wit/cordis-plugin.wit").is_file());
    assert!(inplace.join(".git/HEAD").is_file());

    // 4. Forced overwrite of non-empty sibling clears stale files while preserving `.git`
    let sibling = cwd.join("existing-plugin");
    std::fs::create_dir_all(sibling.join(".git")).unwrap();
    std::fs::write(sibling.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(sibling.join("old.txt"), "stale").unwrap();
    let code = run_scaffold_with_args(
        ScaffoldOptions::default(),
        CreateArgs {
            project: Some("existing-plugin".to_string()),
            template: Some("wasm-plugin".to_string()),
            forced: true,
            yes: true,
            ..Default::default()
        },
        &cwd,
    );
    assert_eq!(code, 0);
    assert!(sibling.join("Cargo.toml").is_file());
    assert!(sibling.join(".git/HEAD").is_file());
    assert!(!sibling.join("old.txt").exists());

    // 5. Invalid template returns non-zero exit code
    let code = run_scaffold_with_args(
        ScaffoldOptions::default(),
        CreateArgs {
            project: Some("bad-tpl".to_string()),
            template: Some("not-a-template".to_string()),
            yes: true,
            ..Default::default()
        },
        &cwd,
    );
    assert_eq!(code, 1);
    assert!(!cwd.join("bad-tpl").exists());

    let _ = std::fs::remove_dir_all(&cwd);
    let _ = std::fs::remove_dir_all(&inplace);
}
