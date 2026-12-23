#![cfg(feature = "runtime")]

use cordis_cli::include::{
    ConfigValue, PatchOptions, apply_patches, overlay_layers_to_patches, parse_overlay_yaml,
    resolve_overlay_paths, validate_mode_name,
};

fn obj(entries: impl IntoIterator<Item = (&'static str, ConfigValue)>) -> ConfigValue {
    ConfigValue::object(
        entries
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect::<Vec<_>>(),
    )
}

#[test]
fn validates_mode_names_and_resolves_overlay_paths() {
    assert!(validate_mode_name("dev").is_ok());
    assert!(validate_mode_name("prod-us_1").is_ok());
    assert!(validate_mode_name("").is_err());
    assert!(validate_mode_name("../evil").is_err());
    assert!(validate_mode_name("a/b").is_err());
    assert!(validate_mode_name("a\\b").is_err());
    assert!(validate_mode_name(".").is_err());
    assert!(validate_mode_name("a..b").is_err());

    let no_mode = resolve_overlay_paths("/app/cordis.yml", None).expect("valid");
    assert_eq!(no_mode, [Some("/app/cordis.local.yml".into()), None, None]);

    let with_mode = resolve_overlay_paths("/app/cordis.yml", Some("dev")).expect("valid");
    assert_eq!(
        with_mode,
        [
            Some("/app/cordis.local.yml".into()),
            Some("/app/cordis.dev.yml".into()),
            Some("/app/cordis.dev.local.yml".into()),
        ]
    );
}

#[test]
fn applies_overlay_layers_and_patches() {
    let base = vec![
        obj([
            ("id", ConfigValue::String("a".into())),
            ("name", ConfigValue::String("alpha".into())),
            (
                "config",
                obj([
                    ("host", ConfigValue::String("0.0.0.0".into())),
                    ("port", ConfigValue::Int(8080)),
                ]),
            ),
        ]),
        obj([
            ("id", ConfigValue::String("b".into())),
            ("name", ConfigValue::String("beta".into())),
        ]),
    ];

    let overlay = parse_overlay_yaml(
        "cordis.dev.yml",
        r#"
- id: a
  config:
    port: 9090
- id: b
  disabled: true
- id: c
  name: gamma
"#,
    )
    .expect("overlay yaml");

    let patches = overlay_layers_to_patches(&base, &[&overlay]);
    let patched = apply_patches(&base, &patches);
    assert_eq!(patched.data.len(), 3);
    assert_eq!(
        patched.data[0].get("config").and_then(|c| c.get("host")),
        Some(&ConfigValue::String("0.0.0.0".into()))
    );
    assert_eq!(
        patched.data[0].get("config").and_then(|c| c.get("port")),
        Some(&ConfigValue::Int(9090))
    );
    assert_eq!(
        patched.data[1].get("disabled"),
        Some(&ConfigValue::Bool(true))
    );
    assert_eq!(
        patched.data[2].get("id"),
        Some(&ConfigValue::String("c".into()))
    );

    // Programmatic patch overrides "c"
    let updated = apply_patches(
        &patched.data,
        &[PatchOptions {
            id: Some("c".into()),
            insert: None,
            name: None,
            overrides: vec![("disabled".into(), ConfigValue::Bool(true))],
        }],
    );
    assert_eq!(updated.data.len(), 3);
    assert_eq!(
        updated.data[2].get("disabled"),
        Some(&ConfigValue::Bool(true))
    );
}

#[test]
fn insert_patch_validates_target_group_name_and_kind() {
    let base = vec![
        obj([
            ("id", ConfigValue::String("g1".into())),
            ("name", ConfigValue::String("@cordisjs/group".into())),
            (
                "config",
                ConfigValue::RawValue(Box::new(ConfigValue::Array(vec![obj([
                    ("id", ConfigValue::String("m1".into())),
                    ("name", ConfigValue::String("leaf".into())),
                ])]))),
            ),
        ]),
        obj([
            ("id", ConfigValue::String("s1".into())),
            ("name", ConfigValue::String("service".into())),
            ("config", obj([("port", ConfigValue::Int(8080))])),
        ]),
    ];

    let new_member = obj([
        ("id", ConfigValue::String("m2".into())),
        ("name", ConfigValue::String("leaf".into())),
    ]);

    // 1. Mismatched `name` emits mismatch warning and does not mutate group members.
    let mismatch = apply_patches(
        &base,
        &[PatchOptions {
            id: Some("g1".into()),
            name: Some("other-group".into()),
            insert: Some(vec![new_member.clone()]),
            overrides: Vec::new(),
        }],
    );
    assert_eq!(mismatch.warnings.len(), 1);
    assert!(
        mismatch.warnings[0]
            .format
            .contains("patch name mismatch for %C: expected %C"),
        "unexpected warning: {:?}",
        mismatch.warnings[0]
    );
    assert_eq!(
        mismatch.data[0].group_members().map(<[_]>::len),
        Some(1),
        "mismatched insert patch must not mutate group members"
    );

    // 2. Matching `name` inserts cleanly with no warnings.
    let matched = apply_patches(
        &base,
        &[PatchOptions {
            id: Some("g1".into()),
            name: Some("@cordisjs/group".into()),
            insert: Some(vec![new_member.clone()]),
            overrides: Vec::new(),
        }],
    );
    assert!(
        matched.warnings.is_empty(),
        "warnings: {:?}",
        matched.warnings
    );
    assert_eq!(matched.data[0].group_members().map(<[_]>::len), Some(2));

    // 3. `name: None` continues to insert cleanly.
    let unnamed = apply_patches(
        &base,
        &[PatchOptions {
            id: Some("g1".into()),
            name: None,
            insert: Some(vec![new_member.clone()]),
            overrides: Vec::new(),
        }],
    );
    assert!(
        unnamed.warnings.is_empty(),
        "warnings: {:?}",
        unnamed.warnings
    );
    assert_eq!(unnamed.data[0].group_members().map(<[_]>::len), Some(2));

    // 4. Missing target vs. non-group target emit distinct warnings without mutating.
    let missing = apply_patches(
        &base,
        &[PatchOptions {
            id: Some("missing".into()),
            name: Some("@cordisjs/group".into()),
            insert: Some(vec![new_member.clone()]),
            overrides: Vec::new(),
        }],
    );
    assert_eq!(missing.warnings.len(), 1);
    assert!(
        missing.warnings[0].format.contains("not found"),
        "unexpected warning: {:?}",
        missing.warnings[0]
    );

    let non_group = apply_patches(
        &base,
        &[PatchOptions {
            id: Some("s1".into()),
            name: Some("service".into()),
            insert: Some(vec![new_member]),
            overrides: Vec::new(),
        }],
    );
    assert_eq!(non_group.warnings.len(), 1);
    assert!(
        non_group.warnings[0].format.contains("not a group"),
        "unexpected warning: {:?}",
        non_group.warnings[0]
    );
    assert_eq!(non_group.data, base);
}
