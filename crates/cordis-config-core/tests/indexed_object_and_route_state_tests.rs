use std::collections::BTreeMap;

use cordis_config_core::journal::{
    ChangeValue, Journal, JournalRecord, ParentTarget, apply_journal, diff_options, merge_records,
};
use cordis_config_core::patch::{PatchOptions, RouteResult, route_journal};
use cordis_config_core::schema::{Schema, SchemaType};
use cordis_config_core::value::{ConfigObject, ConfigValue, GROUP_NAME, deep_equal};
use cordis_config_core::{decode_wire, encode_wire};

fn make_plugin(id: &str, name: &str, extra: Vec<(&str, ConfigValue)>) -> ConfigValue {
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
    ConfigValue::object(vec![
        ("id".to_string(), ConfigValue::String(id.to_string())),
        (
            "name".to_string(),
            ConfigValue::String(GROUP_NAME.to_string()),
        ),
        (
            "config".to_string(),
            ConfigValue::RawValue(Box::new(ConfigValue::Array(members))),
        ),
    ])
}

/// Reference oracle: routes one journal entry at a time, forcing a fresh
/// `RouteState::build` for every single entry.
fn route_journal_step_by_step(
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
fn config_object_preserves_insertion_order_and_updates_in_place() {
    let mut obj = ConfigObject::new();
    for i in 0..32 {
        obj.insert(format!("k{i:02}"), ConfigValue::Int(i));
    }

    // Update existing keys across both below-threshold and above-threshold positions.
    obj.insert("k00", ConfigValue::Int(1000));
    obj.insert("k07", ConfigValue::Int(1007));
    obj.insert("k08", ConfigValue::Int(1008));
    obj.insert("k31", ConfigValue::Int(1031));

    assert_eq!(obj.len(), 32);
    let keys: Vec<&str> = obj.iter().map(|(k, _)| k.as_str()).collect();
    let expected_keys: Vec<String> = (0..32).map(|i| format!("k{i:02}")).collect();
    let expected_refs: Vec<&str> = expected_keys.iter().map(String::as_str).collect();
    assert_eq!(keys, expected_refs);

    assert_eq!(obj.get("k00"), Some(&ConfigValue::Int(1000)));
    assert_eq!(obj.get("k07"), Some(&ConfigValue::Int(1007)));
    assert_eq!(obj.get("k08"), Some(&ConfigValue::Int(1008)));
    assert_eq!(obj.get("k31"), Some(&ConfigValue::Int(1031)));
    assert_eq!(obj.get("k15"), Some(&ConfigValue::Int(15)));

    // Mutate via get_mut
    if let Some(v) = obj.get_mut("k15") {
        *v = ConfigValue::String("updated".into());
    }
    assert_eq!(obj.get("k15"), Some(&ConfigValue::String("updated".into())));
}

#[test]
fn config_object_removal_maintains_index_consistency_and_handles_duplicates() {
    let mut obj = ConfigObject::new();
    for i in 0..40 {
        obj.insert(format!("key_{i}"), ConfigValue::Int(i));
    }

    // Remove first, middle, boundary, and last keys.
    for remove_idx in [0, 7, 8, 9, 20, 39] {
        let k = format!("key_{remove_idx}");
        assert_eq!(obj.remove(&k), Some(ConfigValue::Int(remove_idx)));
        assert_eq!(obj.get(&k), None);
        assert!(!obj.contains_key(&k));
    }

    assert_eq!(obj.len(), 34);
    for i in 0..40 {
        let k = format!("key_{i}");
        if [0, 7, 8, 9, 20, 39].contains(&i) {
            assert_eq!(obj.get(&k), None);
        } else {
            assert_eq!(obj.get(&k), Some(&ConfigValue::Int(i)), "mismatch for {k}");
        }
    }

    // Re-inserting a removed key appends at the end.
    obj.insert("key_0", ConfigValue::Int(999));
    assert_eq!(obj.last().map(|(k, _)| k.as_str()), Some("key_0"));
    assert_eq!(obj.get("key_0"), Some(&ConfigValue::Int(999)));

    // Duplicate keys passed to from_entries above threshold resolve first occurrence
    // and reveal the second occurrence after removing the first.
    let mut raw: Vec<(String, ConfigValue)> = (0..12)
        .map(|i| (format!("u{i}"), ConfigValue::Int(i)))
        .collect();
    raw.insert(2, ("dup".into(), ConfigValue::Int(1)));
    raw.push(("dup".into(), ConfigValue::Int(2)));
    let mut with_dup = ConfigObject::from_entries(raw);
    assert_eq!(with_dup.get("dup"), Some(&ConfigValue::Int(1)));
    assert_eq!(with_dup.remove("dup"), Some(ConfigValue::Int(1)));
    assert_eq!(with_dup.get("dup"), Some(&ConfigValue::Int(2)));
    assert_eq!(with_dup.get("u11"), Some(&ConfigValue::Int(11)));
}

#[test]
fn config_object_postcard_wire_format_is_backward_compatible() {
    // Small object (below threshold) and large object (above threshold)
    for count in [0, 4, 8, 9, 32] {
        let raw_entries: Vec<(String, ConfigValue)> = (0..count)
            .map(|i| (format!("field_{i}"), ConfigValue::Int(i as i64)))
            .collect();

        let obj = ConfigObject::from_entries(raw_entries.clone());
        let obj_bytes = encode_wire(&obj).expect("encode ConfigObject");
        let vec_bytes = encode_wire(&raw_entries).expect("encode Vec<(String, ConfigValue)>");
        assert_eq!(
            obj_bytes, vec_bytes,
            "postcard wire bytes must match Vec<(String, ConfigValue)> for count={count}"
        );

        let decoded_obj: ConfigObject = decode_wire(&vec_bytes).expect("decode ConfigObject");
        assert_eq!(decoded_obj.as_slice(), raw_entries.as_slice());
        for (k, v) in &raw_entries {
            assert_eq!(decoded_obj.get(k), Some(v));
        }

        let val = ConfigValue::Object(obj);
        let val_bytes = encode_wire(&val).expect("encode ConfigValue::Object");
        let decoded_val: ConfigValue = decode_wire(&val_bytes).expect("decode ConfigValue::Object");
        assert_eq!(val, decoded_val);
    }
}

#[test]
fn deep_equal_diff_options_and_merge_records_scale_and_preserve_order() {
    let mut a_entries = Vec::new();
    let mut b_entries = Vec::new();
    for i in 0..64 {
        a_entries.push((format!("k{i:02}"), ConfigValue::Int(i)));
    }
    for i in (0..64).rev() {
        b_entries.push((format!("k{i:02}"), ConfigValue::Int(i)));
    }
    let a = ConfigValue::object(a_entries);
    let mut b = ConfigValue::object(b_entries);
    assert!(deep_equal(&a, &b));

    b.set_field("k10", ConfigValue::Int(999));
    b.remove_field("k20");
    b.set_field("added_1", ConfigValue::Bool(true));
    b.set_field("added_2", ConfigValue::String("ok".into()));
    assert!(!deep_equal(&a, &b));

    let diff = diff_options(&a, &b);
    assert_eq!(
        diff,
        vec![
            ("k10".into(), ChangeValue::Set(ConfigValue::Int(999))),
            ("k20".into(), ChangeValue::Delete),
            ("added_1".into(), ChangeValue::Set(ConfigValue::Bool(true))),
            (
                "added_2".into(),
                ChangeValue::Set(ConfigValue::String("ok".into()))
            ),
        ]
    );

    // Multi-key merge_records (> 8 keys to exercise HashMap path)
    let older_changes: Vec<(String, ChangeValue)> = (0..20)
        .map(|i| (format!("c{i:02}"), ChangeValue::Set(ConfigValue::Int(i))))
        .collect();
    let newer_changes = vec![
        ("c05".into(), ChangeValue::Set(ConfigValue::Int(500))),
        ("c19".into(), ChangeValue::Delete),
        ("c20".into(), ChangeValue::Set(ConfigValue::Int(20))),
        ("c21".into(), ChangeValue::Set(ConfigValue::Int(21))),
    ];
    let merged = merge_records(
        Some(JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Root,
            position: Some(0),
            changes: older_changes,
        }),
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: None,
            changes: newer_changes,
        },
    )
    .unwrap();

    let JournalRecord::Upsert { changes, .. } = merged else {
        panic!("expected Upsert");
    };
    assert_eq!(changes.len(), 22);
    assert_eq!(
        changes[5],
        ("c05".into(), ChangeValue::Set(ConfigValue::Int(500)))
    );
    assert_eq!(changes[19], ("c19".into(), ChangeValue::Delete));
    assert_eq!(
        changes[20],
        ("c20".into(), ChangeValue::Set(ConfigValue::Int(20)))
    );
    assert_eq!(
        changes[21],
        ("c21".into(), ChangeValue::Set(ConfigValue::Int(21)))
    );
}

#[test]
fn lazy_schema_path_stack_formats_nested_errors_accurately() {
    let item_schema = SchemaType::object()
        .field("name", String::schema(), true)
        .field("ports", Vec::<u16>::schema(), false)
        .field("meta", BTreeMap::<String, String>::schema(), false)
        .build();
    let root_schema = SchemaType::object()
        .field(
            "services",
            SchemaType::Array {
                items: Box::new(item_schema),
                max_items: None,
            },
            true,
        )
        .field(
            "mode",
            SchemaType::Union {
                variants: vec![
                    SchemaType::Boolean,
                    SchemaType::object()
                        .field("level", u8::schema(), true)
                        .build(),
                ],
            },
            false,
        )
        .build();

    // Valid config exercises zero-error traversal
    let valid = ConfigValue::object(vec![
        (
            "services".into(),
            ConfigValue::Array(vec![ConfigValue::object(vec![
                ("name".into(), ConfigValue::String("web".into())),
                (
                    "ports".into(),
                    ConfigValue::Array(vec![ConfigValue::Int(80)]),
                ),
                (
                    "meta".into(),
                    ConfigValue::object(vec![("env".into(), ConfigValue::String("prod".into()))]),
                ),
            ])]),
        ),
        (
            "mode".into(),
            ConfigValue::object(vec![("level".into(), ConfigValue::Int(3))]),
        ),
    ]);
    assert!(root_schema.validate_all(&valid).is_ok());

    // Invalid config exercises nested array + object + map + union paths with custom root prefix
    let invalid = ConfigValue::object(vec![
        (
            "services".into(),
            ConfigValue::Array(vec![ConfigValue::object(vec![
                ("name".into(), ConfigValue::String("web".into())),
                (
                    "ports".into(),
                    ConfigValue::Array(vec![ConfigValue::Int(80), ConfigValue::Int(-1)]),
                ),
                (
                    "meta".into(),
                    ConfigValue::object(vec![("bad".into(), ConfigValue::Bool(false))]),
                ),
            ])]),
        ),
        (
            "mode".into(),
            ConfigValue::object(vec![("level".into(), ConfigValue::String("high".into()))]),
        ),
    ]);
    let errs = root_schema.validate_all_at(&invalid, "$cfg").unwrap_err();
    assert_eq!(errs.len(), 3);
    assert_eq!(errs[0].path, "$cfg.mode");
    assert!(
        errs[0]
            .message
            .contains("$cfg.mode.level: expected number, got string")
    );
    assert_eq!(errs[1].path, "$cfg.services[0].meta.bad");
    assert_eq!(errs[1].message, "expected string, got boolean");
    assert_eq!(errs[2].path, "$cfg.services[0].ports[1]");
    assert!(errs[2].message.contains("below the minimum"));
}

#[test]
fn incremental_route_journal_matches_step_by_step_rebuild_across_complex_operations() {
    let data = vec![
        make_plugin("f1", "plugin-a", vec![("enabled", ConfigValue::Bool(true))]),
        make_group(
            "g_file",
            vec![make_plugin(
                "f2",
                "plugin-b",
                vec![("count", ConfigValue::Int(1))],
            )],
        ),
        make_group(
            "g_patched_cfg",
            vec![make_plugin("f_replaced", "old", vec![])],
        ),
        make_group(
            "g_insert_target",
            vec![make_plugin("f3", "plugin-c", vec![])],
        ),
    ];

    let patches = vec![
        // Patch 0: overrides config of g_patched_cfg with embedded entries including a nested group
        PatchOptions {
            id: Some("g_patched_cfg".into()),
            insert: None,
            name: None,
            overrides: vec![(
                "config".into(),
                ConfigValue::RawValue(Box::new(ConfigValue::Array(vec![
                    make_plugin("e_cfg_1", "emb-a", vec![("v", ConfigValue::Int(1))]),
                    make_group(
                        "e_nested_grp",
                        vec![make_plugin("e_nested_1", "emb-b", vec![])],
                    ),
                ]))),
            )]
            .into(),
        },
        // Patch 1: inserts into g_insert_target
        PatchOptions {
            id: Some("g_insert_target".into()),
            insert: Some(vec![
                make_plugin("e_ins_1", "ins-a", vec![]),
                make_plugin("e_ins_2", "ins-b", vec![]),
            ]),
            name: None,
            overrides: Default::default(),
        },
        // Patch 2: overrides a field on f1 (with expected name)
        PatchOptions {
            id: Some("f1".into()),
            insert: None,
            name: Some("plugin-a".into()),
            overrides: vec![("enabled".into(), ConfigValue::Bool(false))].into(),
        },
    ];

    let mut journal = Journal::new();

    // 1. Multiple embedded inserts into PatchConfig and EmbeddedGroup
    for i in 0..10 {
        journal.set(
            format!("new_cfg_{i}"),
            JournalRecord::Upsert {
                created: true,
                parent: ParentTarget::Group("g_patched_cfg".into()),
                position: None,
                changes: vec![(
                    "name".into(),
                    ChangeValue::Set(ConfigValue::String("added".into())),
                )],
            },
        );
    }
    journal.set(
        "new_nested",
        JournalRecord::Upsert {
            created: true,
            parent: ParentTarget::Group("e_nested_grp".into()),
            position: Some(0),
            changes: vec![(
                "name".into(),
                ChangeValue::Set(ConfigValue::String("nested".into())),
            )],
        },
    );

    // 2. Insert into file group that also has an insert patch
    journal.set(
        "new_file_in_insert_grp",
        JournalRecord::Upsert {
            created: true,
            parent: ParentTarget::Group("g_insert_target".into()),
            position: None,
            changes: vec![(
                "name".into(),
                ChangeValue::Set(ConfigValue::String("file-item".into())),
            )],
        },
    );

    // 3. Remove embedded entries
    journal.set("e_ins_1", JournalRecord::Remove);
    journal.set("e_cfg_1", JournalRecord::Remove);

    // 4. Transfer embedded -> file, file -> embedded, embedded -> embedded
    journal.set(
        "e_ins_2",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Root,
            position: Some(0),
            changes: vec![("moved".into(), ChangeValue::Set(ConfigValue::Bool(true)))],
        },
    );
    journal.set(
        "f2",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Group("e_nested_grp".into()),
            position: None,
            changes: vec![("count".into(), ChangeValue::Set(ConfigValue::Int(2)))],
        },
    );
    journal.set(
        "e_nested_1",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Group("g_file".into()),
            position: None,
            changes: vec![],
        },
    );

    // 5. Structural edit: rename patch-referenced entry f1 (triggers name mismatch on patch 2)
    journal.set(
        "f1",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: None,
            changes: vec![(
                "name".into(),
                ChangeValue::Set(ConfigValue::String("plugin-a-renamed".into())),
            )],
        },
    );

    // 6. Follow-up edit after structural dirty transition
    journal.set(
        "f1",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Group("g_file".into()),
            position: None,
            changes: vec![("after_rename".into(), ChangeValue::Set(ConfigValue::Int(7)))],
        },
    );

    let incremental = route_journal(&journal, &data, &patches);
    let reference = route_journal_step_by_step(&journal, &data, &patches);

    assert_eq!(incremental.data, reference.data);
    assert_eq!(incremental.patches, reference.patches);
    assert_eq!(incremental.patched, reference.patched);
    assert_eq!(incremental.warnings, reference.warnings);
}

#[test]
fn overlaid_batch_name_change_upserts_match_step_by_step_and_scale() {
    // 1. Correctness oracle across name-guarded and unguarded overlay patches,
    //    including flipping match -> mismatch and mismatch -> match.
    let count = 60usize;
    let mut data = Vec::with_capacity(count);
    let mut patches = Vec::with_capacity(count);
    for i in 0..count {
        let id = format!("e{i}");
        let initial_name = if i % 2 == 0 { "plugin-v1" } else { "plugin-v2" };
        data.push(make_plugin(
            &id,
            initial_name,
            vec![("disabled", ConfigValue::Bool(false))],
        ));
        patches.push(PatchOptions {
            id: Some(id),
            insert: None,
            name: if i % 3 == 0 {
                Some("plugin-v1".into())
            } else {
                None
            },
            overrides: vec![("disabled".into(), ConfigValue::Bool(true))].into(),
        });
    }

    let mut journal = Journal::new();
    for i in 0..count {
        let id = format!("e{i}");
        // Flip names so guarded patches change match status, then verify follow-up key edits.
        let next_name = if i % 2 == 0 { "plugin-v2" } else { "plugin-v1" };
        journal.set(
            id,
            JournalRecord::Upsert {
                created: false,
                parent: ParentTarget::Unchanged,
                position: None,
                changes: vec![
                    (
                        "name".into(),
                        ChangeValue::Set(ConfigValue::String(next_name.into())),
                    ),
                    (
                        "disabled".into(),
                        ChangeValue::Set(ConfigValue::Bool(false)),
                    ),
                ],
            },
        );
    }

    let incremental = route_journal(&journal, &data, &patches);
    let reference = route_journal_step_by_step(&journal, &data, &patches);
    assert_eq!(incremental.data, reference.data);
    assert_eq!(incremental.patches, reference.patches);
    assert_eq!(incremental.patched, reference.patched);
    assert_eq!(incremental.warnings, reference.warnings);

    // 2. Batch of 1,000 overlaid name-change upserts should complete linearly and accurately.
    let large_n = 1_000usize;
    let mut large_data = Vec::with_capacity(large_n);
    let mut large_patches = Vec::with_capacity(large_n);
    let mut large_journal = Journal::new();
    for i in 0..large_n {
        let id = format!("item_{i}");
        large_data.push(make_plugin(
            &id,
            "plugin-old",
            vec![("port", ConfigValue::Int(i as i64))],
        ));
        large_patches.push(PatchOptions {
            id: Some(id.clone()),
            insert: None,
            name: Some("plugin-old".into()),
            overrides: vec![("disabled".into(), ConfigValue::Bool(true))].into(),
        });
        large_journal.set(
            id,
            JournalRecord::Upsert {
                created: false,
                parent: ParentTarget::Unchanged,
                position: None,
                changes: vec![(
                    "name".into(),
                    ChangeValue::Set(ConfigValue::String("plugin-new".into())),
                )],
            },
        );
    }

    let res = route_journal(&large_journal, &large_data, &large_patches);
    assert_eq!(res.data.len(), large_n);
    assert!(res.warnings.is_empty());
    for (i, item) in res.data.iter().enumerate() {
        assert_eq!(item.spec_id(), Some(format!("item_{i}").as_str()));
        assert_eq!(item.spec_name(), Some("plugin-new"));
    }
}

#[test]
fn overlaid_batch_removals_and_patch_target_upserts_match_step_by_step() {
    let mut data = Vec::new();
    let mut patches = Vec::new();
    for i in 0..40 {
        let id = format!("f{i}");
        data.push(make_plugin(&id, "plugin-a", vec![]));
        patches.push(PatchOptions {
            id: Some(id),
            insert: None,
            name: if i % 2 == 0 {
                Some("plugin-a".into())
            } else {
                None
            },
            overrides: vec![("disabled".into(), ConfigValue::Bool(true))].into(),
        });
    }
    // Add an embedded insert patch with 20 entries and a patch targeting a not-yet-created entry.
    let emb_items: Vec<ConfigValue> = (0..20)
        .map(|i| make_plugin(&format!("emb_{i}"), "plugin-emb", vec![]))
        .collect();
    patches.push(PatchOptions {
        id: None,
        insert: Some(emb_items),
        name: None,
        overrides: Default::default(),
    });
    patches.push(PatchOptions {
        id: Some("future_target".into()),
        insert: None,
        name: Some("plugin-future".into()),
        overrides: vec![("disabled".into(), ConfigValue::Bool(true))].into(),
    });

    let mut journal = Journal::new();
    // Front-to-back removals of file-owned overlaid entries and embedded entries.
    for i in 0..30 {
        journal.set(format!("f{i}"), JournalRecord::Remove);
    }
    for i in 0..15 {
        journal.set(format!("emb_{i}"), JournalRecord::Remove);
    }
    // Insert a new entry targeted by a non-structural patch, then mutate its overridden key.
    journal.set(
        "future_target",
        JournalRecord::Upsert {
            created: true,
            parent: ParentTarget::Root,
            position: None,
            changes: vec![(
                "name".into(),
                ChangeValue::Set(ConfigValue::String("plugin-future".into())),
            )],
        },
    );
    journal.set(
        "f35",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: None,
            changes: vec![(
                "disabled".into(),
                ChangeValue::Set(ConfigValue::Bool(false)),
            )],
        },
    );

    let incremental = route_journal(&journal, &data, &patches);
    let reference = route_journal_step_by_step(&journal, &data, &patches);
    assert_eq!(incremental.data, reference.data);
    assert_eq!(incremental.patches, reference.patches);
    assert_eq!(incremental.patched, reference.patched);
    assert_eq!(incremental.warnings, reference.warnings);

    // 1,000 overlaid front-to-back removals scale linearly and preserve remaining order.
    let large_n = 1_000usize;
    let mut large_data = Vec::with_capacity(large_n + 10);
    let mut large_patches = Vec::with_capacity(large_n);
    let mut large_journal = Journal::new();
    for i in 0..(large_n + 10) {
        let id = format!("rm_{i}");
        large_data.push(make_plugin(&id, "plugin-a", vec![]));
        if i < large_n {
            large_patches.push(PatchOptions {
                id: Some(id.clone()),
                insert: None,
                name: None,
                overrides: vec![("disabled".into(), ConfigValue::Bool(true))].into(),
            });
            large_journal.set(id, JournalRecord::Remove);
        }
    }
    let res = route_journal(&large_journal, &large_data, &large_patches);
    assert_eq!(res.data.len(), 10);
    for (offset, item) in res.data.iter().enumerate() {
        assert_eq!(
            item.spec_id(),
            Some(format!("rm_{}", large_n + offset).as_str())
        );
    }
}

#[test]
fn deferred_structural_patch_config_change_matches_step_by_step() {
    let data = vec![
        make_group("g_cfg", vec![make_plugin("file_old", "plugin-old", vec![])]),
        make_plugin("unrelated_1", "plugin-u", vec![("v", ConfigValue::Int(1))]),
        make_plugin("unrelated_2", "plugin-u", vec![("v", ConfigValue::Int(2))]),
    ];
    let patches = vec![PatchOptions {
        id: Some("g_cfg".into()),
        insert: None,
        name: None,
        overrides: vec![(
            "config".into(),
            ConfigValue::RawValue(Box::new(ConfigValue::Array(vec![make_plugin(
                "emb_old",
                "plugin-e",
                vec![],
            )]))),
        )]
        .into(),
    }];

    let mut journal = Journal::new();
    // 1. Structural change: replace RawValue config array on patched group g_cfg.
    journal.set(
        "g_cfg",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: None,
            changes: vec![(
                "config".into(),
                ChangeValue::Set(ConfigValue::RawValue(Box::new(ConfigValue::Array(vec![
                    make_plugin("emb_new", "plugin-e2", vec![]),
                ])))),
            )],
        },
    );
    // 2. Unrelated edits while structural rebuild is deferred.
    journal.set(
        "unrelated_1",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: None,
            changes: vec![("v".into(), ChangeValue::Set(ConfigValue::Int(10)))],
        },
    );
    journal.set("unrelated_2", JournalRecord::Remove);
    // 3. Edit touching the newly-mounted embedded entry (triggers deferred rebuild).
    journal.set(
        "emb_new",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: None,
            changes: vec![("disabled".into(), ChangeValue::Set(ConfigValue::Bool(true)))],
        },
    );

    let incremental = route_journal(&journal, &data, &patches);
    let reference = route_journal_step_by_step(&journal, &data, &patches);
    assert_eq!(incremental.data, reference.data);
    assert_eq!(incremental.patches, reference.patches);
    assert_eq!(incremental.patched, reference.patched);
    assert_eq!(incremental.warnings, reference.warnings);
}

#[test]
fn apply_journal_front_to_back_batch_removals_preserve_order_and_nested_groups() {
    // 4,000 front-to-back removals in root + nested group removals and interleaved ops.
    let total = 4_020usize;
    let remove_count = 4_000usize;
    let mut data: Vec<ConfigValue> = (0..total)
        .map(|i| {
            make_plugin(
                &format!("n_{i}"),
                "plugin-a",
                vec![("v", ConfigValue::Int(i as i64))],
            )
        })
        .collect();
    data.push(make_group(
        "grp",
        (0..200)
            .map(|i| make_plugin(&format!("c_{i}"), "plugin-c", vec![]))
            .collect(),
    ));

    let mut journal = Journal::new();
    for i in 0..remove_count {
        journal.set(format!("n_{i}"), JournalRecord::Remove);
    }
    for i in 0..150 {
        journal.set(format!("c_{i}"), JournalRecord::Remove);
    }
    // Interleaved update, append, and reorder after deferred removals.
    journal.set(
        "n_4005",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: Some(0),
            changes: vec![("v".into(), ChangeValue::Set(ConfigValue::Int(99_999)))],
        },
    );
    journal.set(
        "appended",
        JournalRecord::Upsert {
            created: true,
            parent: ParentTarget::Group("grp".into()),
            position: None,
            changes: vec![(
                "name".into(),
                ChangeValue::Set(ConfigValue::String("p".into())),
            )],
        },
    );

    let warnings = apply_journal(&mut data, &journal, |_, _| true);
    assert!(warnings.is_empty());
    // 20 surviving root plugins + 1 group = 21 root entries.
    assert_eq!(data.len(), 21);
    assert_eq!(data[0].spec_id(), Some("n_4005"));
    assert_eq!(data[0].get("v"), Some(&ConfigValue::Int(99_999)));
    assert_eq!(data[1].spec_id(), Some("n_4000"));
    assert_eq!(data[20].spec_id(), Some("grp"));
    let grp_members = data[20].group_members().expect("group members");
    assert_eq!(grp_members.len(), 51);
    assert_eq!(grp_members[0].spec_id(), Some("c_150"));
    assert_eq!(grp_members[49].spec_id(), Some("c_199"));
    assert_eq!(grp_members[50].spec_id(), Some("appended"));
}
