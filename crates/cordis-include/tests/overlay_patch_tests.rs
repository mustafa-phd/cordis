use cordis_include::{
    ChangeValue, ConfigValue, Journal, JournalRecord, PatchOptions, apply_journal, apply_patches,
    overlay_layers_to_patches, parse_overlay_yaml, resolve_overlay_paths, validate_mode_name,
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
fn applies_journal_updates_and_removals() {
    let mut items = vec![
        obj([
            ("id", ConfigValue::String("a".into())),
            ("name", ConfigValue::String("alpha".into())),
            ("port", ConfigValue::Int(8080)),
        ]),
        obj([
            ("id", ConfigValue::String("b".into())),
            ("name", ConfigValue::String("beta".into())),
        ]),
    ];

    let mut journal = Journal::default();
    journal.upsert(
        "a",
        JournalRecord::Update(vec![
            ("port".into(), ChangeValue::Set(ConfigValue::Int(9000))),
            ("extra".into(), ChangeValue::Set(ConfigValue::Bool(true))),
        ]),
    );
    journal.upsert("b", JournalRecord::Remove);
    assert!(!journal.is_empty());

    apply_journal(&mut items, &journal);
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].get("port"), Some(&ConfigValue::Int(9000)));
    assert_eq!(items[0].get("extra"), Some(&ConfigValue::Bool(true)));
}
