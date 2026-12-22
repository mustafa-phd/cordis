use cordis_include::journal::{ChangeValue, Journal, JournalRecord, ParentTarget};
use cordis_include::patch::{
    EmbeddedKey, EntryOwner, OverrideMap, PatchOptions, RouteResult, apply_patches,
    is_structural_patch, route_journal,
};
use cordis_spec::value::{ConfigValue, GROUP_NAME};
use serde::{Deserialize, Serialize};

fn make_entry(id: &str, name: &str, extra: Vec<(&str, ConfigValue)>) -> ConfigValue {
    let mut entries = vec![
        ("id".to_string(), ConfigValue::String(id.to_string())),
        ("name".to_string(), ConfigValue::String(name.to_string())),
    ];
    for (k, v) in extra {
        entries.push((k.to_string(), v));
    }
    ConfigValue::object(entries)
}

fn make_group(id: &str, members: Vec<ConfigValue>) -> ConfigValue {
    make_entry(
        id,
        GROUP_NAME,
        vec![(
            "config",
            ConfigValue::RawValue(Box::new(ConfigValue::Array(members))),
        )],
    )
}

fn route_step_by_step(
    journal: &Journal,
    data: &[ConfigValue],
    patches: &[PatchOptions],
) -> RouteResult {
    let mut cur_data = data.to_vec();
    let mut cur_patches = patches.to_vec();
    let mut any_patched = false;
    let mut all_warnings = Vec::new();
    for (id, record) in journal.entries() {
        let mut single = Journal::new();
        single.set(id.clone(), record.clone());
        let res = route_journal(&single, &cur_data, &cur_patches);
        cur_data = res.data;
        cur_patches = res.patches;
        any_patched |= res.patched;
        all_warnings.extend(res.warnings);
    }
    RouteResult {
        data: cur_data,
        patches: cur_patches,
        patched: any_patched,
        warnings: all_warnings,
    }
}

#[test]
fn is_structural_patch_detects_insert_config_and_name_overrides() {
    let patches = vec![
        PatchOptions {
            id: Some("g1".into()),
            insert: Some(vec![make_entry("c1", "plugin-a", vec![])]),
            ..Default::default()
        },
        PatchOptions {
            id: Some("g1".into()),
            overrides: vec![("config".into(), ConfigValue::Array(vec![]))].into(),
            ..Default::default()
        },
        PatchOptions {
            id: Some("g1".into()),
            overrides: vec![("config".into(), ConfigValue::Null)].into(),
            ..Default::default()
        },
        PatchOptions {
            id: Some("g1".into()),
            overrides: vec![("name".into(), ConfigValue::String(GROUP_NAME.into()))].into(),
            ..Default::default()
        },
        PatchOptions {
            id: Some("g1".into()),
            overrides: vec![("name".into(), ConfigValue::String("plugin-a".into()))].into(),
            ..Default::default()
        },
        PatchOptions {
            id: Some("g1".into()),
            overrides: vec![("enabled".into(), ConfigValue::Bool(false))].into(),
            ..Default::default()
        },
    ];

    assert!(is_structural_patch(&patches, 0));
    assert!(is_structural_patch(&patches, 1));
    assert!(is_structural_patch(&patches, 2));
    assert!(is_structural_patch(&patches, 3));
    assert!(is_structural_patch(&patches, 4));
    // Non-structural overrides remain on the fast path.
    assert!(!is_structural_patch(&patches, 5));
}

#[test]
fn new_entry_with_non_raw_config_override_unmounts_children_and_syncs_owners() {
    for override_val in [
        ConfigValue::Null,
        ConfigValue::Array(vec![]),
        ConfigValue::Array(vec![make_entry("ignored", "plugin-x", vec![])]),
    ] {
        // Host group is embedded in patch 0's insert list so new children inserted into it
        // receive EntryOwner::Embedded { index: 0, key: Insert } unless unmounted by patch 1.
        let data = vec![make_group("root_grp", vec![])];
        let patches = vec![
            PatchOptions {
                id: Some("root_grp".into()),
                insert: Some(vec![make_group("emb_host", vec![])]),
                ..Default::default()
            },
            PatchOptions {
                id: Some("new_grp".into()),
                overrides: vec![("config".into(), override_val.clone())].into(),
                ..Default::default()
            },
        ];

        let mut journal = Journal::new();
        // Insert new_grp (with child c1) into emb_host. Patch 1 overrides new_grp.config
        // with a non-raw value, so c1 is NOT mounted in the patched tree.
        journal.set(
            "new_grp",
            JournalRecord::Upsert {
                created: true,
                parent: ParentTarget::Group("emb_host".into()),
                position: None,
                changes: vec![
                    (
                        "name".into(),
                        ChangeValue::Set(ConfigValue::String(GROUP_NAME.into())),
                    ),
                    (
                        "config".into(),
                        ChangeValue::Set(ConfigValue::RawValue(Box::new(ConfigValue::Array(
                            vec![make_entry("c1", "plugin-a", vec![])],
                        )))),
                    ),
                ],
            },
        );
        // Subsequent record upserts c1 at root. Because patch 1 unmounted c1 from
        // PatchIndex.owners, c1 must be treated as File-owned and inserted at root.
        journal.set(
            "c1",
            JournalRecord::Upsert {
                created: true,
                parent: ParentTarget::Root,
                position: None,
                changes: vec![(
                    "name".into(),
                    ChangeValue::Set(ConfigValue::String("plugin-b".into())),
                )],
            },
        );

        let batched = route_journal(&journal, &data, &patches);
        let oracle = route_step_by_step(&journal, &data, &patches);
        assert_eq!(
            batched, oracle,
            "mismatch for config override {override_val:?}"
        );

        let final_patched = apply_patches(&batched.data, &batched.patches);
        assert_eq!(final_patched.index.entry(Some("c1")), EntryOwner::File);
        assert_eq!(
            final_patched.index.entry(Some("new_grp")),
            EntryOwner::Embedded {
                index: 0,
                key: EmbeddedKey::Insert,
            }
        );
        assert!(
            final_patched
                .data
                .iter()
                .any(|e| e.spec_id() == Some("c1") && e.spec_name() == Some("plugin-b"))
        );
    }
}

#[test]
fn new_entry_with_name_override_to_and_from_group_syncs_tree_and_owners() {
    // Case 1: Patch overrides name TO "@cordisjs/group" on a newly inserted non-group entry
    // that already carries a RawValue array config.
    let data = vec![];
    let patches_to_group = vec![PatchOptions {
        id: Some("morph_to_group".into()),
        overrides: vec![("name".into(), ConfigValue::String(GROUP_NAME.into()))].into(),
        ..Default::default()
    }];

    let mut journal_to = Journal::new();
    journal_to.set(
        "morph_to_group",
        JournalRecord::Upsert {
            created: true,
            parent: ParentTarget::Root,
            position: None,
            changes: vec![
                (
                    "name".into(),
                    ChangeValue::Set(ConfigValue::String("plain-plugin".into())),
                ),
                (
                    "config".into(),
                    ChangeValue::Set(ConfigValue::RawValue(Box::new(ConfigValue::Array(vec![
                        make_entry("inner_child", "plugin-a", vec![]),
                    ])))),
                ),
            ],
        },
    );
    // Subsequent record tries to place a child inside morph_to_group; must match oracle.
    journal_to.set(
        "added_child",
        JournalRecord::Upsert {
            created: true,
            parent: ParentTarget::Group("morph_to_group".into()),
            position: None,
            changes: vec![(
                "name".into(),
                ChangeValue::Set(ConfigValue::String("plugin-b".into())),
            )],
        },
    );

    let batched_to = route_journal(&journal_to, &data, &patches_to_group);
    let oracle_to = route_step_by_step(&journal_to, &data, &patches_to_group);
    assert_eq!(batched_to, oracle_to);

    // Case 2: Patch overrides name FROM "@cordisjs/group" to "plain-plugin".
    let patches_from_group = vec![PatchOptions {
        id: Some("morph_from_group".into()),
        overrides: vec![("name".into(), ConfigValue::String("plain-plugin".into()))].into(),
        ..Default::default()
    }];

    let mut journal_from = Journal::new();
    journal_from.set(
        "morph_from_group",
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
                    ChangeValue::Set(ConfigValue::RawValue(Box::new(ConfigValue::Array(vec![
                        make_entry("member1", "plugin-a", vec![]),
                    ])))),
                ),
            ],
        },
    );
    // Subsequent record tries to place a child inside morph_from_group (no longer a group).
    journal_from.set(
        "rejected_child",
        JournalRecord::Upsert {
            created: true,
            parent: ParentTarget::Group("morph_from_group".into()),
            position: None,
            changes: vec![(
                "name".into(),
                ChangeValue::Set(ConfigValue::String("plugin-b".into())),
            )],
        },
    );

    let batched_from = route_journal(&journal_from, &data, &patches_from_group);
    let oracle_from = route_step_by_step(&journal_from, &data, &patches_from_group);
    assert_eq!(batched_from, oracle_from);
    assert_eq!(batched_from.warnings.len(), 1);

    let patched_from = apply_patches(&batched_from.data, &batched_from.patches);
    assert_eq!(
        patched_from.data[0].spec_name(),
        Some("plain-plugin"),
        "patched tree entry should have overridden name"
    );
    assert_eq!(
        patched_from.index.entry(Some("morph_from_group")),
        EntryOwner::File
    );
    assert_eq!(
        patched_from.index.key("morph_from_group", "name"),
        EntryOwner::Patch { index: 0 }
    );
}

#[test]
fn override_map_tombstone_compaction_and_order_preservation() {
    let mut map = OverrideMap::from(vec![
        ("a".into(), ConfigValue::Int(1)),
        ("b".into(), ConfigValue::Int(2)),
        ("c".into(), ConfigValue::Int(3)),
        ("d".into(), ConfigValue::Int(4)),
        ("e".into(), ConfigValue::Int(5)),
    ]);
    assert_eq!(map.len(), 5);
    assert!(!map.is_empty());
    assert_eq!(map.slot_count(), 5);

    // Updating an existing key preserves its original position.
    map.set("c", ConfigValue::Int(30));
    assert_eq!(map.get("c"), Some(&ConfigValue::Int(30)));
    if let Some(v) = map.get_mut("d") {
        *v = ConfigValue::Int(40);
    }

    // Removing 2 of 5 slots leaves tombstones (2 <= 5 / 2), so no auto-compaction yet.
    assert_eq!(map.remove("b"), Some(ConfigValue::Int(2)));
    assert_eq!(map.remove("d"), Some(ConfigValue::Int(40)));
    assert_eq!(map.remove("missing"), None);
    assert_eq!(map.len(), 3);
    assert_eq!(map.slot_count(), 5);
    assert!(!map.contains_key("b"));
    assert!(!map.contains_key("d"));
    assert_eq!(map.iter().len(), 3);
    assert_eq!(
        map.iter()
            .map(|(k, v)| (k.as_str(), v.clone()))
            .collect::<Vec<_>>(),
        vec![
            ("a", ConfigValue::Int(1)),
            ("c", ConfigValue::Int(30)),
            ("e", ConfigValue::Int(5)),
        ]
    );

    // Removing a 3rd key crosses tombstones > entries.len() / 2 (3 > 2), triggering compaction.
    assert_eq!(map.remove("a"), Some(ConfigValue::Int(1)));
    assert_eq!(map.len(), 2);
    assert_eq!(map.slot_count(), 2);
    assert_eq!(map.get("c"), Some(&ConfigValue::Int(30)));
    assert_eq!(map.get("e"), Some(&ConfigValue::Int(5)));

    // Re-inserting a previously removed key appends it at the end.
    map.set("a", ConfigValue::Int(100));
    let owned: Vec<(String, ConfigValue)> = map.clone().into_iter().collect();
    assert_eq!(
        owned,
        vec![
            ("c".into(), ConfigValue::Int(30)),
            ("e".into(), ConfigValue::Int(5)),
            ("a".into(), ConfigValue::Int(100)),
        ]
    );

    // Removing remaining keys compacts down to 0 allocated slots.
    assert_eq!(map.remove("c"), Some(ConfigValue::Int(30)));
    assert_eq!(map.remove("e"), Some(ConfigValue::Int(5)));
    assert_eq!(map.remove("a"), Some(ConfigValue::Int(100)));
    assert!(map.is_empty());
    assert_eq!(map.slot_count(), 0);
}

#[test]
fn override_map_partial_eq_ignores_tombstones_and_checks_order() {
    let mut tombstoned = OverrideMap::from(vec![
        ("k1".into(), ConfigValue::Int(1)),
        ("k2".into(), ConfigValue::Int(2)),
        ("k3".into(), ConfigValue::Int(3)),
        ("k4".into(), ConfigValue::Int(4)),
    ]);
    // Remove 2 of 4 -> 2 tombstones, not yet auto-compacted.
    tombstoned.remove("k2");
    tombstoned.remove("k4");
    assert_eq!(tombstoned.len(), 2);
    assert_eq!(tombstoned.slot_count(), 4);

    let mut compacted = tombstoned.clone();
    compacted.compact();
    assert_eq!(compacted.slot_count(), 2);

    let fresh = OverrideMap::from(vec![
        ("k1".into(), ConfigValue::Int(1)),
        ("k3".into(), ConfigValue::Int(3)),
    ]);
    let reordered = OverrideMap::from(vec![
        ("k3".into(), ConfigValue::Int(3)),
        ("k1".into(), ConfigValue::Int(1)),
    ]);
    let different_val = OverrideMap::from(vec![
        ("k1".into(), ConfigValue::Int(1)),
        ("k3".into(), ConfigValue::Int(99)),
    ]);

    assert_eq!(tombstoned, compacted);
    assert_eq!(tombstoned, fresh);
    assert_ne!(tombstoned, reordered);
    assert_ne!(tombstoned, different_val);
}

#[test]
fn override_map_postcard_wire_compatibility() {
    #[derive(Serialize, Deserialize)]
    struct LegacyPatchOptions {
        id: Option<String>,
        insert: Option<Vec<ConfigValue>>,
        name: Option<String>,
        overrides: Vec<(String, ConfigValue)>,
    }

    let mut tombstoned_patch = PatchOptions {
        id: Some("svc".into()),
        insert: None,
        name: Some("demo".into()),
        overrides: OverrideMap::from(vec![
            ("a".into(), ConfigValue::Int(1)),
            ("drop_me".into(), ConfigValue::Bool(true)),
            ("b".into(), ConfigValue::String("hello".into())),
            ("c".into(), ConfigValue::Null),
        ]),
    };
    // 1 tombstone out of 4 slots -> stays tombstoned during serialization.
    tombstoned_patch.remove_override("drop_me");
    assert_eq!(tombstoned_patch.overrides.len(), 3);
    assert_eq!(tombstoned_patch.overrides.slot_count(), 4);

    let mut compacted_patch = tombstoned_patch.clone();
    compacted_patch.overrides.compact();

    let legacy_patch = LegacyPatchOptions {
        id: Some("svc".into()),
        insert: None,
        name: Some("demo".into()),
        overrides: vec![
            ("a".into(), ConfigValue::Int(1)),
            ("b".into(), ConfigValue::String("hello".into())),
            ("c".into(), ConfigValue::Null),
        ],
    };

    let bytes_tombstoned = cordis_spec::encode_wire(&tombstoned_patch).expect("encode tombstoned");
    let bytes_compacted = cordis_spec::encode_wire(&compacted_patch).expect("encode compacted");
    let bytes_legacy = cordis_spec::encode_wire(&legacy_patch).expect("encode legacy");

    assert_eq!(bytes_tombstoned, bytes_compacted);
    assert_eq!(bytes_tombstoned, bytes_legacy);

    let decoded: PatchOptions =
        cordis_spec::decode_wire(&bytes_legacy).expect("decode PatchOptions");
    assert_eq!(decoded, tombstoned_patch);
    assert_eq!(decoded, compacted_patch);
}

#[test]
fn route_journal_large_batch_override_deletions_preserve_order_and_compact() {
    let total = 2_000usize;
    let delete_count = 1_500usize;
    let data = vec![make_entry("target", "demo", vec![])];
    let overrides: Vec<(String, ConfigValue)> = (0..total)
        .map(|i| (format!("k_{i:04}"), ConfigValue::Int(i as i64)))
        .collect();
    let patches = vec![PatchOptions {
        id: Some("target".into()),
        overrides: OverrideMap::from(overrides),
        ..Default::default()
    }];

    // Delete the first `delete_count` keys in front-to-back order (worst case for Vec::remove).
    let changes: Vec<(String, ChangeValue)> = (0..delete_count)
        .map(|i| (format!("k_{i:04}"), ChangeValue::Delete))
        .collect();
    let mut journal = Journal::new();
    journal.set(
        "target",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: None,
            changes,
        },
    );

    let res = route_journal(&journal, &data, &patches);
    assert!(res.patched);
    assert!(res.warnings.is_empty());

    let remaining = &res.patches[0].overrides;
    assert_eq!(remaining.len(), total - delete_count);
    assert_eq!(
        remaining.slot_count(),
        total - delete_count,
        "route_journal should compact tombstones before returning"
    );
    for (offset, (k, v)) in remaining.iter().enumerate() {
        let expected_idx = delete_count + offset;
        assert_eq!(k, &format!("k_{expected_idx:04}"));
        assert_eq!(v, &ConfigValue::Int(expected_idx as i64));
    }

    // Verify apply_patches on the routed result reflects only the remaining overrides.
    let applied = apply_patches(&res.data, &res.patches);
    assert_eq!(applied.data[0].get("k_0000"), None);
    assert_eq!(
        applied.data[0].get(&format!("k_{delete_count:04}")),
        Some(&ConfigValue::Int(delete_count as i64))
    );
}
