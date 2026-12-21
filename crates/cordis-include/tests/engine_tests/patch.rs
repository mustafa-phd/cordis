use cordis_include::{
    ChangeValue, EmbeddedKey, EntryOwner, Journal, JournalRecord, OverrideIndex, ParentTarget,
    PatchOptions, apply_patches, merge_journal, route_journal,
};
use cordis_spec::{ConfigValue, DiagnosticWarning, GROUP_NAME};

use crate::common::{component, group, raw};

#[test]
fn apply_patches_and_route_journal_handle_reindexing_and_ownership() {
    // 1. Creating a patch-referenced group enables a waiting patch insert targeting that group
    let data1: Vec<ConfigValue> = vec![];
    let patches1 = vec![PatchOptions {
        id: Some("g".into()),
        insert: Some(vec![component("inserted", 1)]),
        name: None,
        overrides: Default::default(),
    }];
    let mut journal1 = Journal::new();
    merge_journal(
        &mut journal1,
        "g",
        JournalRecord::Upsert {
            created: true,
            parent: ParentTarget::Root,
            position: None,
            changes: vec![
                (
                    "name".into(),
                    ChangeValue::Set(ConfigValue::String(GROUP_NAME.into())),
                ),
                (
                    "config".into(),
                    ChangeValue::Set(raw(ConfigValue::Array(vec![]))),
                ),
            ],
        },
    );
    merge_journal(
        &mut journal1,
        "inserted",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: Some(0),
            changes: vec![(
                "config".into(),
                ChangeValue::Set(ConfigValue::object(vec![
                    ("tag".into(), ConfigValue::String("inserted".into())),
                    ("value".into(), ConfigValue::Int(2)),
                ])),
            )],
        },
    );
    let res1 = route_journal(&journal1, &data1, &patches1);
    assert!(res1.patched);
    assert_eq!(res1.data, vec![group("g", vec![])]);
    assert_eq!(
        res1.patches[0].insert.as_ref().unwrap(),
        &vec![component("inserted", 2)]
    );

    // 2. Transferring an embedded group into the file reindexes its members so subsequent edits hit the file
    let data3 = vec![group("h", vec![])];
    let patches3 = vec![PatchOptions {
        id: None,
        insert: Some(vec![group("g", vec![component("m", 1)])]),
        name: None,
        overrides: Default::default(),
    }];
    let mut journal3 = Journal::new();
    merge_journal(
        &mut journal3,
        "g",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Group("h".into()),
            position: None,
            changes: vec![],
        },
    );
    merge_journal(
        &mut journal3,
        "m",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: Some(0),
            changes: vec![(
                "config".into(),
                ChangeValue::Set(ConfigValue::object(vec![
                    ("tag".into(), ConfigValue::String("m".into())),
                    ("value".into(), ConfigValue::Int(9)),
                ])),
            )],
        },
    );
    let res3 = route_journal(&journal3, &data3, &patches3);
    assert!(res3.patched);
    assert_eq!(
        res3.data,
        vec![group("h", vec![group("g", vec![component("m", 9)])])]
    );
    assert_eq!(res3.patches[0].insert.as_ref().unwrap().len(), 0);

    // 3. apply_patches ownership tracking
    let patched = apply_patches(
        &[component("a", 1)],
        &[PatchOptions {
            id: Some("a".into()),
            insert: None,
            name: None,
            overrides: vec![("disabled".into(), ConfigValue::Bool(true))].into(),
        }],
    );
    assert!(patched.warnings.is_empty());
    assert_eq!(
        patched.index.key("a", "disabled"),
        EntryOwner::Patch { index: 0 }
    );
    assert_eq!(patched.index.key("a", "config"), EntryOwner::File);
}

#[test]
fn apply_patches_name_mismatch_reports_expected_before_actual() {
    let res = apply_patches(
        &[component("a", 1)],
        &[PatchOptions {
            id: Some("a".into()),
            insert: None,
            name: Some("wrong-name".into()),
            overrides: vec![("disabled".into(), ConfigValue::Bool(true))].into(),
        }],
    );
    assert_eq!(res.warnings.len(), 1);
    assert_eq!(
        res.warnings[0],
        DiagnosticWarning::new(
            "patch: name mismatch for %C (expected %C, got %C), skipping",
            vec!["a".into(), "wrong-name".into(), "./config-component".into(),],
        )
    );
    assert_eq!(res.data[0].get("disabled"), None);
}

#[test]
fn override_index_preserves_order_and_updates_shifted_slots() {
    let mut patch = PatchOptions {
        id: Some("a".into()),
        insert: None,
        name: None,
        overrides: vec![
            ("k1".into(), ConfigValue::Int(1)),
            ("k2".into(), ConfigValue::Int(2)),
            ("k3".into(), ConfigValue::Int(3)),
        ]
        .into(),
    };
    let mut idx = OverrideIndex::from_patch(&patch);
    assert!(idx.contains_key("k2"));
    assert_eq!(idx.get(&patch, "k2"), Some(&ConfigValue::Int(2)));

    idx.set(&mut patch, "k2", ConfigValue::Int(20));
    idx.set(&mut patch, "k4", ConfigValue::Int(4));
    assert_eq!(
        patch
            .overrides
            .iter()
            .map(|(k, _)| k.as_str())
            .collect::<Vec<_>>(),
        vec!["k1", "k2", "k3", "k4"]
    );

    assert_eq!(idx.remove(&mut patch, "k2"), Some(ConfigValue::Int(20)));
    assert!(!idx.contains_key("k2"));
    assert_eq!(idx.get(&patch, "k3"), Some(&ConfigValue::Int(3)));
    assert_eq!(idx.get(&patch, "k4"), Some(&ConfigValue::Int(4)));
    if let Some(v) = idx.get_mut(&mut patch, "k4") {
        *v = ConfigValue::Int(40);
    }
    assert_eq!(patch.get_override("k4"), Some(&ConfigValue::Int(40)));
}

#[test]
fn apply_patches_nested_insert_and_config_override_indexing() {
    let data = vec![group(
        "outer",
        vec![group("inner", vec![component("old", 1)])],
    )];
    let patches = vec![
        // Insert into nested group `inner`.
        PatchOptions {
            id: Some("inner".into()),
            insert: Some(vec![component("added", 2)]),
            name: None,
            overrides: Default::default(),
        },
        // Override the just-inserted entry.
        PatchOptions {
            id: Some("added".into()),
            insert: None,
            name: None,
            overrides: vec![("disabled".into(), ConfigValue::Bool(true))].into(),
        },
        // Replace `inner`'s config with a new embedded member list.
        PatchOptions {
            id: Some("inner".into()),
            insert: None,
            name: None,
            overrides: vec![(
                "config".into(),
                raw(ConfigValue::Array(vec![component("fresh", 10)])),
            )]
            .into(),
        },
        // Patch the unmounted `old` entry -> should warn not found.
        PatchOptions {
            id: Some("old".into()),
            insert: None,
            name: None,
            overrides: vec![("disabled".into(), ConfigValue::Bool(true))].into(),
        },
        // Patch the newly mounted `fresh` entry -> should succeed.
        PatchOptions {
            id: Some("fresh".into()),
            insert: None,
            name: None,
            overrides: vec![("disabled".into(), ConfigValue::Bool(false))].into(),
        },
    ];

    let res = apply_patches(&data, &patches);
    assert_eq!(
        res.warnings,
        vec![DiagnosticWarning::new(
            "patch: entry %C not found",
            vec!["old".into()],
        )]
    );
    assert_eq!(
        res.index.entry(Some("fresh")),
        EntryOwner::Embedded {
            index: 2,
            key: EmbeddedKey::Config,
        }
    );
    assert_eq!(
        res.index.key("fresh", "disabled"),
        EntryOwner::Patch { index: 4 }
    );
    assert_eq!(res.index.owners.get("old"), None);
    assert_eq!(res.index.owners.get("added"), None);
}

#[test]
fn route_journal_embedded_edits_and_conditional_reindex_triggers() {
    // 1. Patch-owned `config` raw array replacement triggers reindex so a subsequent edit
    //    to a newly added member routes into the patch's config override.
    let data = vec![
        group("g", vec![component("orig", 1)]),
        component("plain", 5),
    ];
    let patches = vec![
        PatchOptions {
            id: Some("g".into()),
            insert: None,
            name: None,
            overrides: vec![(
                "config".into(),
                raw(ConfigValue::Array(vec![component("emb", 1)])),
            )]
            .into(),
        },
        // Patch guarded by name "./special" on `plain` (initially skipped because plain has "./config-component").
        PatchOptions {
            id: Some("plain".into()),
            insert: None,
            name: Some("./special".into()),
            overrides: vec![("disabled".into(), ConfigValue::Bool(true))].into(),
        },
    ];

    let mut journal = Journal::new();
    // Replace patch-owned `g.config` with a new member `emb2`.
    merge_journal(
        &mut journal,
        "g",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: None,
            changes: vec![(
                "config".into(),
                ChangeValue::Set(raw(ConfigValue::Array(vec![component("emb2", 1)]))),
            )],
        },
    );
    // Edit `emb2`: requires reindex after patch-owned config change.
    merge_journal(
        &mut journal,
        "emb2",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: None,
            changes: vec![("disabled".into(), ChangeValue::Set(ConfigValue::Bool(true)))],
        },
    );
    let res = route_journal(&journal, &data, &patches);
    assert!(res.patched);
    assert!(res.warnings.is_empty());
    let emb_config = match res.patches[0].get_override("config") {
        Some(ConfigValue::RawValue(inner)) => inner.as_array().expect("raw array"),
        other => panic!("expected raw array config, got {other:?}"),
    };
    assert_eq!(emb_config.len(), 1);
    assert_eq!(emb_config[0].spec_id(), Some("emb2"));
    assert_eq!(
        emb_config[0].get("disabled"),
        Some(&ConfigValue::Bool(true))
    );

    // 2. Changing `name` on a patch-referenced entry from a component to a group triggers
    //    reindex so a waiting patch targeting that group applies and its embedded child can be edited.
    let data2 = vec![component("target", 1)];
    let patches2 = vec![PatchOptions {
        id: Some("target".into()),
        insert: Some(vec![component("waiting", 1)]),
        name: None,
        overrides: Default::default(),
    }];
    let mut journal2 = Journal::new();
    merge_journal(
        &mut journal2,
        "target",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: None,
            changes: vec![
                (
                    "name".into(),
                    ChangeValue::Set(ConfigValue::String(GROUP_NAME.into())),
                ),
                (
                    "config".into(),
                    ChangeValue::Set(raw(ConfigValue::Array(vec![]))),
                ),
            ],
        },
    );
    merge_journal(
        &mut journal2,
        "waiting",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: None,
            changes: vec![("disabled".into(), ChangeValue::Set(ConfigValue::Bool(true)))],
        },
    );
    let res2 = route_journal(&journal2, &data2, &patches2);
    assert!(res2.patched);
    assert!(res2.warnings.is_empty());
    assert_eq!(
        res2.patches[0].insert.as_ref().unwrap()[0].get("disabled"),
        Some(&ConfigValue::Bool(true))
    );

    // 3. Non-patch-touching file edits should keep `patched == false` and update `data` cleanly.
    let file_data = vec![
        group("fg1", vec![component("f1", 1)]),
        group("fg2", vec![]),
        component("f2", 2),
    ];
    let unrelated_patches = vec![PatchOptions {
        id: Some("other".into()),
        insert: None,
        name: None,
        overrides: vec![("disabled".into(), ConfigValue::Bool(true))].into(),
    }];
    let mut file_journal = Journal::new();
    merge_journal(
        &mut file_journal,
        "f1",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Group("fg2".into()),
            position: Some(0),
            changes: vec![("disabled".into(), ChangeValue::Set(ConfigValue::Bool(true)))],
        },
    );
    merge_journal(
        &mut file_journal,
        "f3",
        JournalRecord::Upsert {
            created: true,
            parent: ParentTarget::Group("fg1".into()),
            position: None,
            changes: vec![(
                "name".into(),
                ChangeValue::Set(ConfigValue::String("./config-component".into())),
            )],
        },
    );
    merge_journal(&mut file_journal, "f2", JournalRecord::Remove);

    let file_res = route_journal(&file_journal, &file_data, &unrelated_patches);
    assert!(!file_res.patched);
    assert!(file_res.warnings.is_empty());
    assert_eq!(file_res.data.len(), 2);
    assert_eq!(
        file_res.data[0].group_members().unwrap()[0].spec_id(),
        Some("f3")
    );
    assert_eq!(
        file_res.data[1].group_members().unwrap()[0].spec_id(),
        Some("f1")
    );
    assert_eq!(
        file_res.data[1].group_members().unwrap()[0].get("disabled"),
        Some(&ConfigValue::Bool(true))
    );
}
