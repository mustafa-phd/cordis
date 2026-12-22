use cordis_include::overlay::{
    overlay_layers_to_patches, parse_overlay_yaml, resolve_overlay_paths, validate_mode_name,
};
use cordis_include::patch::apply_patches;
use cordis_spec::value::ConfigValue;

#[test]
fn validate_mode_name_accepts_valid_and_rejects_unsafe() {
    assert_eq!(validate_mode_name("production").unwrap(), "production");
    assert_eq!(
        validate_mode_name("staging-us.east").unwrap(),
        "staging-us.east"
    );
    assert_eq!(validate_mode_name(" dev ").unwrap(), "dev");

    for bad in [
        "",
        "   ",
        "../prod",
        "a/b",
        "a\\b",
        "..",
        ".",
        "foo..bar",
        "prod\0local",
        "\0",
    ] {
        assert!(
            validate_mode_name(bad).is_err(),
            "expected mode {bad:?} to be rejected"
        );
    }
}

#[test]
fn resolve_overlay_paths_uses_exact_suffix_splitting() {
    let paths = resolve_overlay_paths("cordis.yml", Some("staging")).unwrap();
    assert_eq!(
        paths,
        [
            Some("cordis.local.yml".to_owned()),
            Some("cordis.staging.yml".to_owned()),
            Some("cordis.staging.local.yml".to_owned()),
        ]
    );

    let nested = resolve_overlay_paths("/etc/my.app/cordis.config.yaml", Some("prod")).unwrap();
    assert_eq!(
        nested,
        [
            Some("/etc/my.app/cordis.config.local.yaml".to_owned()),
            Some("/etc/my.app/cordis.config.prod.yaml".to_owned()),
            Some("/etc/my.app/cordis.config.prod.local.yaml".to_owned()),
        ]
    );

    let no_mode = resolve_overlay_paths("memory:///dir/cordis.json", None).unwrap();
    assert_eq!(
        no_mode,
        [
            Some("memory:///dir/cordis.local.json".to_owned()),
            None,
            None
        ]
    );

    let no_ext = resolve_overlay_paths("/tmp/cordis", Some("dev")).unwrap();
    assert_eq!(
        no_ext,
        [
            Some("/tmp/cordis.local".to_owned()),
            Some("/tmp/cordis.dev".to_owned()),
            Some("/tmp/cordis.dev.local".to_owned()),
        ]
    );

    assert!(resolve_overlay_paths("cordis.yml", Some("../escape")).is_err());
}

#[test]
fn overlay_layers_apply_in_vite_order_and_keep_overlay_keys_non_file_owned() {
    let base = parse_overlay_yaml(
        "cordis.yml",
        "- id: srv\n  name: server\n  config:\n    host: 0.0.0.0\n    port: 3000\n    log: info\n- id: base-only\n  name: demo\n  config:\n    flag: true\n",
    )
    .unwrap();
    let local = parse_overlay_yaml(
        "cordis.local.yml",
        "- id: srv\n  config:\n    port: 3001\n    local_only: true\n",
    )
    .unwrap();
    let staging = parse_overlay_yaml(
        "cordis.staging.yml",
        "- id: srv\n  config:\n    port: 8080\n    env: staging\n- id: metrics\n  name: metrics\n  config:\n    interval: 30\n",
    )
    .unwrap();
    let staging_local = parse_overlay_yaml(
        "cordis.staging.local.yml",
        "- id: srv\n  config:\n    port: 9090\n- id: metrics\n  config:\n    interval: 5\n",
    )
    .unwrap();

    let patches = overlay_layers_to_patches(&base, &[&local, &staging, &staging_local]);
    let res = apply_patches(&base, &patches);
    assert!(res.warnings.is_empty(), "warnings: {:?}", res.warnings);
    assert_eq!(res.data.len(), 3);

    let srv_cfg = res.data[0].get("config").unwrap();
    assert_eq!(
        srv_cfg.get("host"),
        Some(&ConfigValue::String("0.0.0.0".into()))
    );
    assert_eq!(srv_cfg.get("port"), Some(&ConfigValue::Int(9090)));
    assert_eq!(
        srv_cfg.get("log"),
        Some(&ConfigValue::String("info".into()))
    );
    assert_eq!(srv_cfg.get("local_only"), Some(&ConfigValue::Bool(true)));
    assert_eq!(
        srv_cfg.get("env"),
        Some(&ConfigValue::String("staging".into()))
    );

    let metrics_cfg = res.data[2].get("config").unwrap();
    assert_eq!(metrics_cfg.get("interval"), Some(&ConfigValue::Int(5)));

    // Ownership checks: base-only is file-owned, srv.config and metrics are patch-owned.
    assert!(res.index.file_owned("base-only", None));
    assert!(res.index.file_owned("base-only", Some("config")));
    assert!(res.index.file_owned("srv", Some("name")));
    assert!(!res.index.file_owned("srv", Some("config")));
    assert!(!res.index.file_owned("metrics", None));
}

#[test]
fn parse_overlay_yaml_annotates_errors_with_filename() {
    let errs = parse_overlay_yaml("cordis.staging.yml", "not_a_list: true\n").unwrap_err();
    assert_eq!(errs.len(), 1);
    assert_eq!(errs[0].filename.as_deref(), Some("cordis.staging.yml"));

    let syntax_errs = parse_overlay_yaml("cordis.local.yml", "- id: [unclosed\n").unwrap_err();
    assert!(!syntax_errs.is_empty());
    assert_eq!(syntax_errs[0].filename.as_deref(), Some("cordis.local.yml"));
}

#[test]
fn overlay_layers_to_patches_borrows_untouched_base_entries_and_merges_modified_ones() {
    let mut base = Vec::with_capacity(500);
    for i in 0..499 {
        base.push(ConfigValue::object(vec![
            ("id".to_owned(), ConfigValue::String(format!("svc-{i}"))),
            ("name".to_owned(), ConfigValue::String("demo".to_owned())),
            (
                "config".to_owned(),
                ConfigValue::object(vec![
                    ("port".to_owned(), ConfigValue::Int(3000 + i)),
                    ("keep".to_owned(), ConfigValue::Bool(true)),
                ]),
            ),
        ]));
    }
    // Include a nested group entry to verify recursive borrowed indexing.
    base.push(ConfigValue::object(vec![
        ("id".to_owned(), ConfigValue::String("grp".to_owned())),
        (
            "name".to_owned(),
            ConfigValue::String(cordis_spec::value::GROUP_NAME.to_owned()),
        ),
        (
            "config".to_owned(),
            ConfigValue::RawValue(Box::new(ConfigValue::Array(vec![ConfigValue::object(
                vec![
                    (
                        "id".to_owned(),
                        ConfigValue::String("nested-svc".to_owned()),
                    ),
                    ("name".to_owned(), ConfigValue::String("demo".to_owned())),
                    (
                        "config".to_owned(),
                        ConfigValue::object(vec![
                            ("nested_keep".to_owned(), ConfigValue::Bool(true)),
                            ("level".to_owned(), ConfigValue::Int(1)),
                        ]),
                    ),
                ],
            )]))),
        ),
    ]));

    let layer_local = vec![
        // Matching `name` + partial `config` override on svc-10.
        ConfigValue::object(vec![
            ("id".to_owned(), ConfigValue::String("svc-10".to_owned())),
            ("name".to_owned(), ConfigValue::String("demo".to_owned())),
            (
                "config".to_owned(),
                ConfigValue::object(vec![("port".to_owned(), ConfigValue::Int(9010))]),
            ),
        ]),
        // Override on nested group child.
        ConfigValue::object(vec![
            (
                "id".to_owned(),
                ConfigValue::String("nested-svc".to_owned()),
            ),
            (
                "config".to_owned(),
                ConfigValue::object(vec![("level".to_owned(), ConfigValue::Int(2))]),
            ),
        ]),
        // Newly inserted entry in layer 1.
        ConfigValue::object(vec![
            ("id".to_owned(), ConfigValue::String("new-svc".to_owned())),
            ("name".to_owned(), ConfigValue::String("demo".to_owned())),
            (
                "config".to_owned(),
                ConfigValue::object(vec![
                    ("alpha".to_owned(), ConfigValue::Int(1)),
                    ("beta".to_owned(), ConfigValue::Int(2)),
                ]),
            ),
        ]),
    ];
    let layer_mode = vec![
        // Second override on svc-10 (already Cow::Owned) and override on new-svc (borrowed from layer 1).
        ConfigValue::object(vec![
            ("id".to_owned(), ConfigValue::String("svc-10".to_owned())),
            (
                "config".to_owned(),
                ConfigValue::object(vec![("mode_flag".to_owned(), ConfigValue::Bool(true))]),
            ),
        ]),
        ConfigValue::object(vec![
            ("id".to_owned(), ConfigValue::String("new-svc".to_owned())),
            (
                "config".to_owned(),
                ConfigValue::object(vec![("beta".to_owned(), ConfigValue::Int(20))]),
            ),
        ]),
    ];

    let patches = overlay_layers_to_patches(&base, &[&layer_local, &layer_mode]);
    let res = apply_patches(&base, &patches);
    assert!(res.warnings.is_empty(), "warnings: {:?}", res.warnings);
    assert_eq!(res.data.len(), 501);

    // Untouched entry remains identical and file-owned.
    assert_eq!(res.data[0], base[0]);
    assert!(res.index.file_owned("svc-0", Some("config")));

    // svc-10 preserves base `keep`, applies local `port`, and applies mode `mode_flag`.
    let svc10_cfg = res.data[10].get("config").unwrap();
    assert_eq!(svc10_cfg.get("keep"), Some(&ConfigValue::Bool(true)));
    assert_eq!(svc10_cfg.get("port"), Some(&ConfigValue::Int(9010)));
    assert_eq!(svc10_cfg.get("mode_flag"), Some(&ConfigValue::Bool(true)));
    assert!(res.index.file_owned("svc-10", Some("name")));
    assert!(!res.index.file_owned("svc-10", Some("config")));

    // Nested group child preserves `nested_keep` and updates `level`.
    let nested = &res.data[499].group_members().unwrap()[0];
    let nested_cfg = nested.get("config").unwrap();
    assert_eq!(
        nested_cfg.get("nested_keep"),
        Some(&ConfigValue::Bool(true))
    );
    assert_eq!(nested_cfg.get("level"), Some(&ConfigValue::Int(2)));

    // Newly inserted entry merges layer 1 + layer 2 config.
    let new_cfg = res.data[500].get("config").unwrap();
    assert_eq!(new_cfg.get("alpha"), Some(&ConfigValue::Int(1)));
    assert_eq!(new_cfg.get("beta"), Some(&ConfigValue::Int(20)));
    assert!(!res.index.file_owned("new-svc", None));
}
