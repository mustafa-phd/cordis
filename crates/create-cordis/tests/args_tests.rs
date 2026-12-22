use create_cordis::{
    CreateArgs, SUPPORTED_TEMPLATE_NAMES, ScaffoldOptions, format_help, try_parse_args,
};

#[test]
fn parses_template_and_flags() {
    let args = try_parse_args(["my-app", "--template", "wasm-plugin", "--yes"]).unwrap();
    assert_eq!(args.project.as_deref(), Some("my-app"));
    assert_eq!(args.template.as_deref(), Some("wasm-plugin"));
    assert!(args.yes);

    let args2 = try_parse_args(["--template=rust-app"]).unwrap();
    assert_eq!(args2.template.as_deref(), Some("rust-app"));

    let args3 = try_parse_args(["-t", "wasm-plugin", "demo"]).unwrap();
    assert_eq!(args3.template.as_deref(), Some("wasm-plugin"));
    assert_eq!(args3.project.as_deref(), Some("demo"));
}

#[test]
fn parses_overwrite_aliases_and_dry_run_flags() {
    assert!(try_parse_args(["--force"]).unwrap().forced);
    assert!(try_parse_args(["--overwrite"]).unwrap().forced);
    assert!(try_parse_args(["--forced"]).unwrap().forced);
    assert!(try_parse_args(["-f"]).unwrap().forced);

    assert!(try_parse_args(["-d"]).unwrap().dry_run);
    assert!(try_parse_args(["--dry-run"]).unwrap().dry_run);

    let combined = try_parse_args(["-dfy", "demo"]).unwrap();
    assert!(combined.dry_run);
    assert!(combined.forced);
    assert!(combined.yes);
    assert_eq!(combined.project.as_deref(), Some("demo"));
}

#[test]
fn rejects_missing_flag_values_and_flag_prefixed_values() {
    for bad in [
        vec!["--template"],
        vec!["--template", "--yes"],
        vec!["--template", "-y"],
        vec!["--template="],
        vec!["--template=-y"],
        vec!["-t"],
        vec!["-t", "--yes"],
        vec!["-t="],
        vec!["-ty"],
    ] {
        let err = try_parse_args(bad.clone()).unwrap_err();
        assert!(
            err.to_string().contains("missing value"),
            "expected missing value error for {bad:?}, got: {err}"
        );
    }
}

#[test]
fn rejects_unknown_flags_and_unknown_templates() {
    let err = try_parse_args(["--unknown-flag"]).unwrap_err();
    assert_eq!(err.to_string(), "unknown option --unknown-flag");

    let err = try_parse_args(["-z"]).unwrap_err();
    assert_eq!(err.to_string(), "unknown option -z");

    let err = try_parse_args(["--template", "@cordisjs/boilerplate"]).unwrap_err();
    assert!(err.to_string().contains("unknown template"));
    assert!(err.to_string().contains("rust-app, wasm-plugin"));
    assert!(!err.to_string().contains("Did you mean"));
}

#[test]
fn rejects_unknown_flags_and_preserves_bundled_shorts() {
    for unrelated in ["--unknown-flag", "--foobar", "--xyz", "-z", "-xyz"] {
        let err = try_parse_args([unrelated]).unwrap_err().to_string();
        assert!(
            err.contains("unknown option"),
            "expected unknown option error for {unrelated:?}: {err}"
        );
    }

    let bundled = try_parse_args(["-dfgt", "wasm-plugin", "demo"]).unwrap();
    assert!(bundled.dry_run);
    assert!(bundled.forced);
    assert!(bundled.git);
    assert_eq!(bundled.template.as_deref(), Some("wasm-plugin"));
    assert_eq!(bundled.project.as_deref(), Some("demo"));
}

#[test]
fn suggests_closest_template_on_typo_and_omits_for_unrelated() {
    for (input, expected) in [
        ("rustapp", "rust-app"),
        ("rsut-app", "rust-app"),
        ("wasmplugin", "wasm-plugin"),
        ("wasm-plguin", "wasm-plugin"),
    ] {
        let err = try_parse_args(["--template", input])
            .unwrap_err()
            .to_string();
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
        let err = try_parse_args(["--template", unrelated])
            .unwrap_err()
            .to_string();
        assert!(
            !err.contains("Did you mean"),
            "unexpected noisy template suggestion for {unrelated:?}: {err}"
        );
        assert!(err.contains(SUPPORTED_TEMPLATE_NAMES));
    }
}

#[test]
fn default_options_use_rust_app_and_round_trip_postcard() {
    let opts = ScaffoldOptions::default();
    assert_eq!(opts.template, "rust-app");
    let bytes = postcard::to_allocvec(&opts).unwrap();
    assert_eq!(
        postcard::from_bytes::<ScaffoldOptions>(&bytes).unwrap(),
        opts
    );

    let args = try_parse_args([
        "demo",
        "--yes",
        "--dry-run",
        "--overwrite",
        "--template",
        "wasm-plugin",
    ])
    .unwrap();
    let bytes = postcard::to_allocvec(&args).unwrap();
    let decoded: CreateArgs = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, args);
}

#[test]
fn format_help_uses_ml_dsa_65_key_paths_for_wasm_plugin() {
    let help = format_help(None);
    assert!(help.contains("--sign-key ./cordis.ml-dsa-65.sk"));
    assert!(help.contains("--trust-key ./cordis.ml-dsa-65.pk"));
    assert!(!help.contains("./cordis.key"));
    assert!(!help.contains("./cordis.pub"));
    assert!(help.contains("--ignore-existing"));
}

#[test]
fn parses_ignore_existing_and_rejects_forced_conflict() {
    let parsed = try_parse_args([".", "--ignore-existing", "--template", "rust-app"]).unwrap();
    assert!(parsed.ignore_existing);
    assert!(!parsed.forced);
    assert_eq!(parsed.project.as_deref(), Some("."));
    assert_eq!(parsed.template.as_deref(), Some("rust-app"));

    let bytes = postcard::to_allocvec(&parsed).unwrap();
    let decoded: CreateArgs = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, parsed);

    for conflict in [
        vec!["--forced", "--ignore-existing"],
        vec!["--force", "--ignore-existing"],
        vec!["--overwrite", "--ignore-existing"],
        vec!["-f", "--ignore-existing"],
        vec!["--ignore-existing", "--forced"],
    ] {
        let err = try_parse_args(conflict.clone()).unwrap_err().to_string();
        assert!(
            err.contains("--forced") && err.contains("--ignore-existing"),
            "expected conflict error for {conflict:?}, got: {err}"
        );
    }

    // --help and --version bypass conflict validation consistently with template validation.
    assert!(
        try_parse_args(["--forced", "--ignore-existing", "--help"])
            .unwrap()
            .help
    );
    assert!(
        try_parse_args(["--forced", "--ignore-existing", "--version"])
            .unwrap()
            .version
    );
}
