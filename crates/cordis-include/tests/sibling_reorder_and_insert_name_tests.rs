use cordis_include::DiagnosticWarning;
use cordis_include::{
    ChangeValue, Conflict, EmbeddedKey, EntryOwner, Journal, JournalRecord, ParentTarget,
    PatchOptions, RouteResult, apply_journal, apply_patches, flatten, merge_journal, merge_records,
    reconcile, route_journal,
};
use cordis_spec::{ConfigValue, GROUP_NAME, deep_equal};

fn raw(val: ConfigValue) -> ConfigValue {
    ConfigValue::RawValue(Box::new(val))
}

fn entry(id: &str, name: &str, value: i64) -> ConfigValue {
    ConfigValue::object(vec![
        ("id".into(), ConfigValue::String(id.into())),
        ("name".into(), ConfigValue::String(name.into())),
        (
            "config".into(),
            ConfigValue::object(vec![("value".into(), ConfigValue::Int(value))]),
        ),
    ])
}

fn group(id: &str, children: Vec<ConfigValue>) -> ConfigValue {
    ConfigValue::object(vec![
        ("id".into(), ConfigValue::String(id.into())),
        ("name".into(), ConfigValue::String(GROUP_NAME.into())),
        ("config".into(), raw(ConfigValue::Array(children))),
    ])
}

fn ids_of(list: &[ConfigValue]) -> Vec<&str> {
    list.iter().filter_map(|v| v.spec_id()).collect()
}

fn group_child_ids<'a>(list: &'a [ConfigValue], group_id: &str) -> Vec<&'a str> {
    let grp = list
        .iter()
        .find(|v| v.spec_id() == Some(group_id))
        .expect("group should exist");
    ids_of(grp.group_members().expect("should be a group"))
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
fn merge_records_preserves_same_parent_position_updates() {
    // Same-parent reorder after field edit preserves newer position.
    let merged = merge_records(
        Some(JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: None,
            changes: vec![("disabled".into(), ChangeValue::Set(ConfigValue::Bool(true)))],
        }),
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: Some(2),
            changes: vec![],
        },
    )
    .unwrap();
    assert_eq!(
        merged,
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: Some(2),
            changes: vec![("disabled".into(), ChangeValue::Set(ConfigValue::Bool(true)))],
        }
    );

    // Subsequent field-only edit (position: None) preserves earlier reorder position.
    let merged_again = merge_records(
        Some(merged),
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: None,
            changes: vec![(
                "label".into(),
                ChangeValue::Set(ConfigValue::String("x".into())),
            )],
        },
    )
    .unwrap();
    assert_eq!(
        merged_again,
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: Some(2),
            changes: vec![
                ("disabled".into(), ChangeValue::Set(ConfigValue::Bool(true))),
                (
                    "label".into(),
                    ChangeValue::Set(ConfigValue::String("x".into()))
                ),
            ],
        }
    );

    // Subsequent same-parent move overrides earlier position (including usize::MAX).
    let moved_end = merge_records(
        Some(merged_again),
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: Some(usize::MAX),
            changes: vec![],
        },
    )
    .unwrap();
    assert_eq!(
        moved_end,
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: Some(usize::MAX),
            changes: vec![
                ("disabled".into(), ChangeValue::Set(ConfigValue::Bool(true))),
                (
                    "label".into(),
                    ChangeValue::Set(ConfigValue::String("x".into()))
                ),
            ],
        }
    );

    // Moving to a different parent with position: None resets position to None (append to end).
    let transferred = merge_records(
        Some(moved_end),
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Group("g1".into()),
            position: None,
            changes: vec![],
        },
    )
    .unwrap();
    assert_eq!(
        transferred,
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Group("g1".into()),
            position: None,
            changes: vec![
                ("disabled".into(), ChangeValue::Set(ConfigValue::Bool(true))),
                (
                    "label".into(),
                    ChangeValue::Set(ConfigValue::String("x".into()))
                ),
            ],
        }
    );
}

#[test]
fn apply_journal_reorders_siblings_in_root_and_groups() {
    let base = vec![
        entry("a", "p", 1),
        entry("b", "p", 2),
        entry("c", "p", 3),
        entry("d", "p", 4),
    ];

    // Forward move: a (0 -> 2) => [b, c, a, d]
    let mut data = base.clone();
    let mut j = Journal::new();
    j.set(
        "a",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: Some(2),
            changes: vec![],
        },
    );
    let warnings = apply_journal(&mut data, &j, |_, _| true);
    assert!(warnings.is_empty());
    assert_eq!(ids_of(&data), vec!["b", "c", "a", "d"]);

    // Backward move: d (3 -> 1) => [a, d, b, c]
    let mut data = base.clone();
    let mut j = Journal::new();
    j.set(
        "d",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: Some(1),
            changes: vec![],
        },
    );
    let warnings = apply_journal(&mut data, &j, |_, _| true);
    assert!(warnings.is_empty());
    assert_eq!(ids_of(&data), vec!["a", "d", "b", "c"]);

    // Move to index 0: c (2 -> 0) => [c, a, b, d]
    let mut data = base.clone();
    let mut j = Journal::new();
    j.set(
        "c",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: Some(0),
            changes: vec![],
        },
    );
    let warnings = apply_journal(&mut data, &j, |_, _| true);
    assert!(warnings.is_empty());
    assert_eq!(ids_of(&data), vec!["c", "a", "b", "d"]);

    // Move to end via usize::MAX: a (0 -> end) => [b, c, d, a]
    let mut data = base.clone();
    let mut j = Journal::new();
    j.set(
        "a",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: Some(usize::MAX),
            changes: vec![],
        },
    );
    let warnings = apply_journal(&mut data, &j, |_, _| true);
    assert!(warnings.is_empty());
    assert_eq!(ids_of(&data), vec!["b", "c", "d", "a"]);

    // No-op same index: b (1 -> 1) => [a, b, c, d]
    let mut data = base.clone();
    let mut j = Journal::new();
    j.set(
        "b",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: Some(1),
            changes: vec![],
        },
    );
    let warnings = apply_journal(&mut data, &j, |_, _| true);
    assert!(warnings.is_empty());
    assert_eq!(ids_of(&data), vec!["a", "b", "c", "d"]);

    // Nested group reorder + moving the group itself keeps TreeIndex in sync for child edits.
    let mut nested = vec![
        group(
            "g1",
            vec![entry("x", "p", 1), entry("y", "p", 2), entry("z", "p", 3)],
        ),
        entry("tail", "p", 0),
    ];
    let mut j = Journal::new();
    // Move g1 to end of root (0 -> usize::MAX)
    j.set(
        "g1",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: Some(usize::MAX),
            changes: vec![],
        },
    );
    // Reorder z -> 0 inside g1 after g1 moved
    j.set(
        "z",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: Some(0),
            changes: vec![("disabled".into(), ChangeValue::Set(ConfigValue::Bool(true)))],
        },
    );
    // Reorder x -> end inside g1 using explicit same parent
    j.set(
        "x",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Group("g1".into()),
            position: Some(usize::MAX),
            changes: vec![],
        },
    );
    let warnings = apply_journal(&mut nested, &j, |_, _| true);
    assert!(warnings.is_empty());
    assert_eq!(ids_of(&nested), vec!["tail", "g1"]);
    assert_eq!(group_child_ids(&nested, "g1"), vec!["z", "y", "x"]);
    let g1_members = nested[1].group_members().unwrap();
    assert_eq!(
        g1_members[0].get("disabled"),
        Some(&ConfigValue::Bool(true))
    );
}

#[test]
fn reconcile_handles_conflicting_and_non_conflicting_sibling_reorders() {
    let base_tree = vec![
        entry("a", "p", 1),
        entry("b", "p", 2),
        entry("c", "p", 3),
        group("g1", vec![entry("m", "p", 10), entry("n", "p", 20)]),
        group("g2", vec![]),
    ];
    let base_flat = flatten(&base_tree);

    // Case 1: File did not move `a` or `m`; runtime reorders `a` (0 -> 2) and `m` (0 -> usize::MAX)
    // with empty `changes` -> both preserved with zero conflicts.
    let theirs_no_move = vec![
        entry("a", "p", 1),
        entry("b", "p", 99), // unrelated edit
        entry("c", "p", 3),
        group("g1", vec![entry("m", "p", 10), entry("n", "p", 20)]),
        group("g2", vec![]),
    ];
    let mut journal = Journal::new();
    merge_journal(
        &mut journal,
        "a",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: Some(2),
            changes: vec![],
        },
    );
    merge_journal(
        &mut journal,
        "m",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: Some(usize::MAX),
            changes: vec![],
        },
    );
    // No-op reorder for `c` (already at index 2) -> should be dropped without conflict.
    merge_journal(
        &mut journal,
        "c",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: Some(2),
            changes: vec![],
        },
    );

    let conflicts = reconcile(
        &mut journal,
        &base_flat,
        &flatten(&theirs_no_move),
        |_, _| true,
    );
    assert!(conflicts.is_empty(), "unexpected conflicts: {conflicts:?}");
    assert_eq!(
        journal.get("a"),
        Some(&JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: Some(2),
            changes: vec![],
        })
    );
    assert_eq!(
        journal.get("m"),
        Some(&JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: Some(usize::MAX),
            changes: vec![],
        })
    );
    assert_eq!(journal.get("c"), None);

    // Case 2: Concurrent file vs runtime reorders.
    // File moves `a` to index 2 ([b, c, a]), keeps `b` moved to 0, moves `m` to g2.
    let theirs_reordered = vec![
        entry("b", "p", 2),
        entry("c", "p", 3),
        entry("a", "p", 1),
        group("g1", vec![entry("n", "p", 20)]),
        group("g2", vec![entry("m", "p", 10)]),
    ];
    let mut journal = Journal::new();
    // `a`: file moved 0 -> 2, runtime moved to 1 (position-only) -> conflict, dropped.
    merge_journal(
        &mut journal,
        "a",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: Some(1),
            changes: vec![],
        },
    );
    // `b`: file moved 1 -> 0, runtime moved to 2 AND changed `disabled` -> conflict clears position,
    // keeps `disabled` change.
    merge_journal(
        &mut journal,
        "b",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: Some(2),
            changes: vec![("disabled".into(), ChangeValue::Set(ConfigValue::Bool(true)))],
        },
    );
    // `c`: file moved 2 -> 1, runtime ALSO moved to 1 -> no conflict, dropped as redundant.
    merge_journal(
        &mut journal,
        "c",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: Some(1),
            changes: vec![],
        },
    );
    // `m`: file transferred g1 -> g2, runtime transferred to root with position Some(0) ->
    // single transfer conflict clears both parent and position, dropped.
    merge_journal(
        &mut journal,
        "m",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Root,
            position: Some(0),
            changes: vec![],
        },
    );

    let conflicts = reconcile(
        &mut journal,
        &base_flat,
        &flatten(&theirs_reordered),
        |_, _| true,
    );
    assert_eq!(
        conflicts,
        vec![
            Conflict {
                id: "a".into(),
                reason: "reordered both in file and at runtime".into(),
            },
            Conflict {
                id: "b".into(),
                reason: "reordered both in file and at runtime".into(),
            },
            Conflict {
                id: "m".into(),
                reason: "transferred both in file and at runtime".into(),
            },
        ]
    );
    assert_eq!(journal.get("a"), None);
    assert_eq!(
        journal.get("b"),
        Some(&JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: None,
            changes: vec![("disabled".into(), ChangeValue::Set(ConfigValue::Bool(true)))],
        })
    );
    assert_eq!(journal.get("c"), None);
    assert_eq!(journal.get("m"), None);
}

#[test]
fn route_journal_persists_same_parent_reorders_in_file_and_embedded_lists() {
    let data = vec![
        entry("f1", "p", 1),
        entry("f2", "p", 2),
        entry("f3", "p", 3),
        group(
            "g_file",
            vec![
                entry("gf1", "p", 1),
                entry("gf2", "p", 2),
                entry("gf3", "p", 3),
            ],
        ),
        group("g_patched_cfg", vec![]),
        group("g_insert_target", vec![entry("gi1", "p", 1)]),
    ];

    let patches = vec![
        PatchOptions {
            id: Some("g_patched_cfg".into()),
            insert: None,
            name: None,
            overrides: vec![(
                "config".into(),
                raw(ConfigValue::Array(vec![
                    entry("ec1", "emb", 1),
                    entry("ec2", "emb", 2),
                    group(
                        "eg1",
                        vec![entry("egn1", "emb", 1), entry("egn2", "emb", 2)],
                    ),
                ])),
            )]
            .into(),
        },
        PatchOptions {
            id: Some("g_insert_target".into()),
            insert: Some(vec![entry("ei1", "ins", 1), entry("ei2", "ins", 2)]),
            name: None,
            overrides: Default::default(),
        },
    ];

    // 1. Simple file-only same-parent reorder changes routed data so Include::write_pending_journal
    // detects `!deep_equal(route.data, base_data)` and persists to disk.
    let mut simple_journal = Journal::new();
    simple_journal.set(
        "f1",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: Some(2),
            changes: vec![],
        },
    );
    let simple_res = route_journal(&simple_journal, &data, &[]);
    assert!(simple_res.warnings.is_empty());
    assert!(!simple_res.patched);
    assert!(!deep_equal(
        &ConfigValue::Array(simple_res.data.clone()),
        &ConfigValue::Array(data.clone()),
    ));
    assert_eq!(
        ids_of(&simple_res.data),
        vec![
            "f2",
            "f3",
            "f1",
            "g_file",
            "g_patched_cfg",
            "g_insert_target"
        ]
    );

    // 2. Complex multi-container same-parent reorders (forward, backward, 0, usize::MAX, no-op)
    // match step-by-step rebuild oracle.
    let mut journal = Journal::new();
    // Root forward: f1 (0 -> 2)
    journal.set(
        "f1",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: Some(2),
            changes: vec![],
        },
    );
    // Root backward to 0: f3 -> 0
    journal.set(
        "f3",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: Some(0),
            changes: vec![],
        },
    );
    // Nested file group: gf1 -> end (usize::MAX)
    journal.set(
        "gf1",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: Some(usize::MAX),
            changes: vec![],
        },
    );
    // No-op in file group: gf2 is now at 0 -> 0
    journal.set(
        "gf2",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: Some(0),
            changes: vec![],
        },
    );
    // Embedded PatchConfig: ec1 (0 -> usize::MAX)
    journal.set(
        "ec1",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: Some(usize::MAX),
            changes: vec![],
        },
    );
    // EmbeddedGroup: egn2 (1 -> 0)
    journal.set(
        "egn2",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: Some(0),
            changes: vec![],
        },
    );
    // EmbeddedKey::Insert: ei2 (patched index 2 -> 0) moves before gi1 in g_insert_target
    journal.set(
        "ei2",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: Some(0),
            changes: vec![],
        },
    );

    let routed = route_journal(&journal, &data, &patches);
    let expected = route_step_by_step(&journal, &data, &patches);

    assert!(
        routed.warnings.is_empty(),
        "warnings: {:?}",
        routed.warnings
    );
    assert!(routed.patched);
    assert_eq!(routed, expected);

    // Verify final orders across all containers
    assert_eq!(
        ids_of(&routed.data),
        vec![
            "f3",
            "f2",
            "f1",
            "g_file",
            "g_patched_cfg",
            "g_insert_target"
        ]
    );
    assert_eq!(
        group_child_ids(&routed.data, "g_file"),
        vec!["gf2", "gf3", "gf1"]
    );
    assert_eq!(
        group_child_ids(&routed.data, "g_insert_target"),
        vec!["ei2", "gi1"]
    );

    let patched_cfg = match routed.patches[0].get_override("config") {
        Some(ConfigValue::RawValue(inner)) => inner.as_array().unwrap(),
        other => panic!("unexpected patch config: {other:?}"),
    };
    assert_eq!(ids_of(patched_cfg), vec!["ec2", "eg1", "ec1"]);
    assert_eq!(group_child_ids(patched_cfg, "eg1"), vec!["egn2", "egn1"]);
    assert_eq!(
        ids_of(routed.patches[1].insert.as_deref().unwrap()),
        vec!["ei1"]
    );
}

#[test]
fn apply_patches_insert_validates_patch_name() {
    let data = vec![
        group("g1", vec![entry("existing", "p", 1)]),
        entry("reused_id", "different-plugin", 2),
    ];

    // 1. Mismatched patch.name on a group target skips insert and emits mismatch warning.
    let mismatch_group_patch = PatchOptions {
        id: Some("g1".into()),
        insert: Some(vec![entry("ins_bad", "p", 99)]),
        name: Some("wrong-name".into()),
        overrides: Default::default(),
    };
    let res = apply_patches(&data, &[mismatch_group_patch]);
    assert_eq!(
        res.warnings,
        vec![DiagnosticWarning::new(
            "patch: name mismatch for %C (expected %C, got %C), skipping",
            vec!["g1".into(), "wrong-name".into(), GROUP_NAME.into()],
        )]
    );
    assert_eq!(group_child_ids(&res.data, "g1"), vec!["existing"]);
    assert!(!res.index.owners.contains_key("ins_bad"));

    // 2. Mismatched patch.name on a non-group target (e.g., plugin replaced a group with same id)
    // emits mismatch warning rather than "is not a group" and leaves target unchanged.
    let mismatch_plugin_patch = PatchOptions {
        id: Some("reused_id".into()),
        insert: Some(vec![entry("ins_bad2", "p", 100)]),
        name: Some(GROUP_NAME.into()),
        overrides: Default::default(),
    };
    let res = apply_patches(&data, &[mismatch_plugin_patch]);
    assert_eq!(
        res.warnings,
        vec![DiagnosticWarning::new(
            "patch: name mismatch for %C (expected %C, got %C), skipping",
            vec![
                "reused_id".into(),
                GROUP_NAME.into(),
                "different-plugin".into(),
            ],
        )]
    );
    assert_eq!(res.data, data);
    assert!(!res.index.owners.contains_key("ins_bad2"));

    // 3. Matching patch.name inserts normally with zero warnings.
    let matching_patch = PatchOptions {
        id: Some("g1".into()),
        insert: Some(vec![entry("ins_ok", "p", 10)]),
        name: Some(GROUP_NAME.into()),
        overrides: Default::default(),
    };
    let res = apply_patches(&data, &[matching_patch]);
    assert!(res.warnings.is_empty(), "warnings: {:?}", res.warnings);
    assert_eq!(group_child_ids(&res.data, "g1"), vec!["existing", "ins_ok"]);
    assert_eq!(
        res.index.entry(Some("ins_ok")),
        EntryOwner::Embedded {
            index: 0,
            key: EmbeddedKey::Insert,
        }
    );

    // 4. Omitted patch.name (None) inserts normally with zero warnings.
    let no_name_patch = PatchOptions {
        id: Some("g1".into()),
        insert: Some(vec![entry("ins_none", "p", 11)]),
        name: None,
        overrides: Default::default(),
    };
    let res = apply_patches(&data, &[no_name_patch]);
    assert!(res.warnings.is_empty(), "warnings: {:?}", res.warnings);
    assert_eq!(
        group_child_ids(&res.data, "g1"),
        vec!["existing", "ins_none"]
    );
}
