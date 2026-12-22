use cordis_core::integrity::IntegrityError;
use cordis_include::journal::{
    ChangeValue, Journal, JournalRecord, ParentTarget, TreeIndex, apply_journal, flatten,
    flatten_ref, merge_journal, merge_records, reconcile, reconcile_ref, reconcile_same_base_ref,
};
use cordis_spec::value::ConfigValue;

fn sample_entry(id: &str, port: i64) -> ConfigValue {
    ConfigValue::object(vec![
        ("id".to_string(), ConfigValue::String(id.to_string())),
        ("name".to_string(), ConfigValue::String(format!("./{id}"))),
        (
            "config".to_string(),
            ConfigValue::object(vec![("port".to_string(), ConfigValue::Int(port))]),
        ),
    ])
}

fn sample_upsert(val: i64) -> JournalRecord {
    JournalRecord::Upsert {
        created: false,
        parent: ParentTarget::Unchanged,
        position: None,
        changes: vec![("port".into(), ChangeValue::Set(ConfigValue::Int(val)))],
    }
}

fn sample_group(id: &str, members: Vec<ConfigValue>) -> ConfigValue {
    ConfigValue::object(vec![
        ("id".to_string(), ConfigValue::String(id.to_string())),
        (
            "name".to_string(),
            ConfigValue::String(cordis_spec::value::GROUP_NAME.to_string()),
        ),
        (
            "config".to_string(),
            ConfigValue::RawValue(Box::new(ConfigValue::Array(members))),
        ),
    ])
}

#[test]
fn unindex_subtree_clears_stale_tombstones_on_group_remove_and_same_id_reinsert() {
    let mut data = vec![sample_group(
        "g1",
        vec![sample_entry("c1", 80), sample_entry("c2", 81)],
    )];
    let mut index = TreeIndex::build(&data);

    // Detach child c1 (records tombstone index 0 for group g1), then detach group g1.
    assert!(index.detach_deferred(&mut data, "c1").is_some());
    assert!(index.has_tombstones_in(Some("g1")));
    assert!(index.detach_deferred(&mut data, "g1").is_some());
    assert!(!index.has_tombstones_in(Some("g1")));

    // Reinsert a fresh group with the same ID and live children before compaction.
    let replacement = sample_group(
        "g1",
        vec![sample_entry("live1", 90), sample_entry("live2", 91)],
    );
    index.place(&mut data, replacement, None, None).unwrap();

    // Compacting must not replay the stale slot-0 tombstone against the new group g1.
    index.compact(&mut data);
    assert_eq!(data.len(), 1);
    let members = data[0].group_members().expect("g1 should remain a group");
    let member_ids: Vec<Option<&str>> = members.iter().map(ConfigValue::spec_id).collect();
    assert_eq!(member_ids, vec![Some("live1"), Some("live2")]);
    assert_eq!(index.position_of("live1"), Some(0));
    assert_eq!(index.position_of("live2"), Some(1));
}

#[test]
fn unindex_subtree_clears_descendant_tombstones_on_ancestor_remove_and_same_id_reinsert() {
    let mut data = vec![sample_group(
        "outer",
        vec![sample_group(
            "inner",
            vec![sample_entry("gc1", 80), sample_entry("gc2", 81)],
        )],
    )];

    // In a single journal: remove grandchild gc1 (tombstones slot 0 in "inner"),
    // remove ancestor "outer" (unindexes "outer" and descendant "inner"),
    // then reinsert "inner" at root with new live children.
    let mut journal = Journal::new();
    journal.set("gc1", JournalRecord::Remove);
    journal.set("outer", JournalRecord::Remove);
    journal.set(
        "inner",
        JournalRecord::Upsert {
            created: true,
            parent: ParentTarget::Root,
            position: None,
            changes: vec![
                (
                    "name".to_string(),
                    ChangeValue::Set(ConfigValue::String(
                        cordis_spec::value::GROUP_NAME.to_string(),
                    )),
                ),
                (
                    "config".to_string(),
                    ChangeValue::Set(ConfigValue::RawValue(Box::new(ConfigValue::Array(vec![
                        sample_entry("fresh1", 100),
                        sample_entry("fresh2", 101),
                    ])))),
                ),
            ],
        },
    );

    let warnings = apply_journal(&mut data, &journal, |_, _| true);
    assert!(warnings.is_empty());
    assert_eq!(data.len(), 1);
    assert_eq!(data[0].spec_id(), Some("inner"));
    let members = data[0]
        .group_members()
        .expect("reinserted inner should be a group");
    let member_ids: Vec<Option<&str>> = members.iter().map(ConfigValue::spec_id).collect();
    assert_eq!(member_ids, vec![Some("fresh1"), Some("fresh2")]);
}

#[test]
fn in_place_merge_journal_matches_merge_records_semantics_across_all_transitions() {
    let transitions: Vec<(&str, Vec<JournalRecord>)> = vec![
        // Upsert(created: true) + Remove => deleted
        (
            "created_then_removed",
            vec![
                JournalRecord::Upsert {
                    created: true,
                    parent: ParentTarget::Root,
                    position: Some(0),
                    changes: vec![("k1".into(), ChangeValue::Set(ConfigValue::Int(1)))],
                },
                JournalRecord::Remove,
            ],
        ),
        // Upsert(created: false) + Remove => Remove
        (
            "existing_then_removed",
            vec![
                JournalRecord::Upsert {
                    created: false,
                    parent: ParentTarget::Unchanged,
                    position: None,
                    changes: vec![("k1".into(), ChangeValue::Set(ConfigValue::Int(1)))],
                },
                JournalRecord::Remove,
            ],
        ),
        // Remove + Upsert(created: true) => Upsert(created: false, ...)
        (
            "removed_then_recreated",
            vec![
                JournalRecord::Remove,
                JournalRecord::Upsert {
                    created: true,
                    parent: ParentTarget::Group("g1".into()),
                    position: Some(2),
                    changes: vec![("k1".into(), ChangeValue::Set(ConfigValue::Int(7)))],
                },
            ],
        ),
        // Upsert + Upsert with parent relocation, position override, and key overwrites/deletes
        (
            "upsert_relocate_and_overwrite",
            vec![
                JournalRecord::Upsert {
                    created: true,
                    parent: ParentTarget::Group("g1".into()),
                    position: Some(1),
                    changes: vec![
                        ("a".into(), ChangeValue::Set(ConfigValue::Int(1))),
                        ("b".into(), ChangeValue::Set(ConfigValue::Int(2))),
                    ],
                },
                JournalRecord::Upsert {
                    created: false,
                    parent: ParentTarget::Unchanged,
                    position: Some(4),
                    changes: vec![
                        ("b".into(), ChangeValue::Delete),
                        ("c".into(), ChangeValue::Set(ConfigValue::Int(3))),
                    ],
                },
                JournalRecord::Upsert {
                    created: false,
                    parent: ParentTarget::Root,
                    position: None,
                    changes: vec![("a".into(), ChangeValue::Set(ConfigValue::Int(99)))],
                },
                JournalRecord::Upsert {
                    created: false,
                    parent: ParentTarget::Unchanged,
                    position: None,
                    changes: vec![("d".into(), ChangeValue::Set(ConfigValue::Bool(true)))],
                },
            ],
        ),
    ];

    for (id, ops) in transitions {
        let mut journal = Journal::new();
        let mut expected: Option<JournalRecord> = None;
        for op in ops {
            expected = merge_records(expected, op.clone());
            merge_journal(&mut journal, id, op);
            assert_eq!(journal.get(id), expected.as_ref(), "mismatch for {id}");
        }
        journal.verify_head().unwrap();
        journal.verify_ledger().unwrap();
    }
}

#[test]
fn in_place_merge_journal_promotes_field_index_preserves_order_and_matches_batched_upsert() {
    let mut incremental = Journal::new();
    let mut batched_changes = Vec::new();

    // Insert 256 sequential single-field edits, crossing the >8 field index threshold,
    // then overwrite existing keys to verify O(1) index updates preserve insertion order.
    for i in 0..256i64 {
        let key = format!("field_{i}");
        merge_journal(
            &mut incremental,
            "cfg",
            JournalRecord::Upsert {
                created: i == 0,
                parent: if i == 0 {
                    ParentTarget::Root
                } else {
                    ParentTarget::Unchanged
                },
                position: if i == 0 { Some(0) } else { None },
                changes: vec![(key.clone(), ChangeValue::Set(ConfigValue::Int(i)))],
            },
        );
        batched_changes.push((key, ChangeValue::Set(ConfigValue::Int(i))));
    }

    // Verify per-slot field_index was allocated once changes.len() > 8.
    assert_eq!(incremental.field_index_len("cfg"), Some(256));

    // Overwrite early, middle, and late keys in place.
    for (idx, val) in [(0usize, 1000i64), (127, 2000), (255, 3000)] {
        let key = format!("field_{idx}");
        merge_journal(
            &mut incremental,
            "cfg",
            JournalRecord::Upsert {
                created: false,
                parent: ParentTarget::Unchanged,
                position: None,
                changes: vec![(key, ChangeValue::Set(ConfigValue::Int(val)))],
            },
        );
        batched_changes[idx].1 = ChangeValue::Set(ConfigValue::Int(val));
    }

    let mut batched = Journal::new();
    batched.set(
        "cfg",
        JournalRecord::Upsert {
            created: true,
            parent: ParentTarget::Root,
            position: Some(0),
            changes: batched_changes,
        },
    );

    // Exact record equality (including key order) and identical coalesced ledger head.
    assert_eq!(incremental.get("cfg"), batched.get("cfg"));
    assert_eq!(incremental.ledger().len(), 1);
    assert_eq!(batched.ledger().len(), 1);
    assert_eq!(incremental.ledger_head(), batched.ledger_head());

    incremental.verify_head().unwrap();
    incremental.verify_ledger().unwrap();

    let bytes = incremental.to_postcard().unwrap();
    let restored = Journal::from_postcard(&bytes).unwrap();
    assert_eq!(restored, batched);
    assert_eq!(restored.ledger_head(), batched.ledger_head());
}

#[test]
fn lazy_flush_coalesces_slot_reuse_and_preserves_tamper_detection() {
    let mut journal = Journal::new();

    // Burst 1: set, update, flush explicitly.
    journal.set("a", sample_upsert(1));
    journal.set("b", sample_upsert(2));
    journal.set("a", sample_upsert(10));
    assert_eq!(journal.raw_ledger_len(), 0);
    journal.flush();
    assert_eq!(journal.raw_ledger_len(), 1);
    let h1 = journal.ledger_head();
    journal.verify_head().unwrap();
    journal.verify_ledger().unwrap();

    // Burst 2: delete committed slot "b" and immediately reuse its freed slot with "c"
    // before flushing, plus delete & recreate an uncommitted slot "d".
    assert!(journal.delete("b"));
    journal.set("c", sample_upsert(3));
    journal.set("d", sample_upsert(4));
    assert!(journal.delete("d"));
    journal.set("e", sample_upsert(5));

    // Reading ledger_head() via &self materializes the coalesced block; subsequent
    // mutation adopts it and chains onto h2.
    let h2 = journal.ledger_head();
    assert_ne!(h2, h1);
    assert_eq!(journal.ledger().len(), 2);
    assert_eq!(journal.ledger().get(1).unwrap().prev_hash, h1);
    journal.verify_head().unwrap();
    journal.verify_ledger().unwrap();

    // Mutation after &self read adopts the cached snapshot cleanly.
    merge_journal(&mut journal, "a", sample_upsert(100));
    let h3 = journal.ledger_head();
    assert_ne!(h3, h2);
    assert_eq!(journal.ledger().len(), 3);
    assert_eq!(journal.ledger().get(2).unwrap().prev_hash, h2);

    // Round-trip via to_postcard / from_postcard and verify tamper detection.
    let bytes = journal.to_postcard().unwrap();
    let restored = Journal::from_postcard(&bytes).unwrap();
    assert_eq!(restored, journal);
    assert_eq!(restored.ledger_head(), h3);
    restored.verify_head().unwrap();
    restored.verify_ledger().unwrap();

    // Tampering an entry in memory on a clean journal is caught by verify_ledger().
    let mut tampered = restored.clone();
    tampered.tamper_entry_unhashed("a", sample_upsert(999_999));
    assert!(matches!(
        tampered.verify_ledger(),
        Err(IntegrityError::DigestMismatch { .. })
    ));

    // Tampering serialized bytes is caught by from_postcard().
    let mut tampered_bytes = bytes;
    let last = tampered_bytes.len() - 1;
    tampered_bytes[last] ^= 0xFF;
    assert!(Journal::from_postcard(&tampered_bytes).is_err());
}

#[test]
fn reconcile_ref_and_same_base_match_reconcile_exactly() {
    let group = |id: &str, members: Vec<ConfigValue>| {
        ConfigValue::object(vec![
            ("id".to_string(), ConfigValue::String(id.to_string())),
            (
                "name".to_string(),
                ConfigValue::String(cordis_spec::value::GROUP_NAME.to_string()),
            ),
            ("config".to_string(), ConfigValue::Array(members)),
        ])
    };
    let entry_with_nan = |id: &str, port: i64| {
        ConfigValue::object(vec![
            ("id".to_string(), ConfigValue::String(id.to_string())),
            ("name".to_string(), ConfigValue::String(format!("./{id}"))),
            ("score".to_string(), ConfigValue::Float(f64::NAN)),
            (
                "config".to_string(),
                ConfigValue::object(vec![("port".to_string(), ConfigValue::Int(port))]),
            ),
        ])
    };

    let base_tree = vec![
        entry_with_nan("keep_nan", 1000),
        sample_entry("key_conflict", 2000),
        sample_entry("rm_modified", 3000),
        sample_entry("rm_gone", 4000),
        sample_entry("mod_removed", 5000),
        sample_entry("noop_created", 6000),
        group(
            "g1",
            vec![sample_entry("mover", 7000), sample_entry("reord", 8000)],
        ),
        group("g2", vec![]),
    ];

    let theirs_tree = vec![
        entry_with_nan("keep_nan", 1000),
        sample_entry("key_conflict", 2001),
        sample_entry("rm_modified", 3001),
        sample_entry("rm_added", 9000),
        sample_entry("noop_created", 6000),
        group("g1", vec![sample_entry("reord", 8000)]),
        group("g2", vec![sample_entry("mover", 7000)]),
    ];

    let build_journal = || {
        let mut j = Journal::new();
        j.set("keep_nan", JournalRecord::Remove);
        j.set(
            "key_conflict",
            JournalRecord::Upsert {
                created: false,
                parent: ParentTarget::Unchanged,
                position: None,
                changes: vec![
                    (
                        "config".to_string(),
                        ChangeValue::Set(ConfigValue::object(vec![(
                            "port".to_string(),
                            ConfigValue::Int(2999),
                        )])),
                    ),
                    (
                        "disabled".to_string(),
                        ChangeValue::Set(ConfigValue::Bool(true)),
                    ),
                ],
            },
        );
        j.set("rm_modified", JournalRecord::Remove);
        j.set("rm_gone", JournalRecord::Remove);
        j.set("rm_added", JournalRecord::Remove);
        j.set(
            "mod_removed",
            JournalRecord::Upsert {
                created: false,
                parent: ParentTarget::Unchanged,
                position: None,
                changes: vec![(
                    "disabled".to_string(),
                    ChangeValue::Set(ConfigValue::Bool(true)),
                )],
            },
        );
        j.set(
            "noop_created",
            JournalRecord::Upsert {
                created: true,
                parent: ParentTarget::Unchanged,
                position: None,
                changes: vec![],
            },
        );
        j.set(
            "runtime_only",
            JournalRecord::Upsert {
                created: true,
                parent: ParentTarget::Root,
                position: None,
                changes: vec![(
                    "name".to_string(),
                    ChangeValue::Set(ConfigValue::String("./rt".into())),
                )],
            },
        );
        j.set(
            "mover",
            JournalRecord::Upsert {
                created: false,
                parent: ParentTarget::Root,
                position: Some(0),
                changes: vec![],
            },
        );
        j.set(
            "reord",
            JournalRecord::Upsert {
                created: false,
                parent: ParentTarget::Unchanged,
                position: Some(3),
                changes: vec![],
            },
        );
        j
    };

    // 1. Diverging trees: reconcile vs reconcile_ref
    let mut j_owned = build_journal();
    let mut j_ref = build_journal();

    let base_owned = flatten(&base_tree);
    let theirs_owned = flatten(&theirs_tree);
    let c_owned = reconcile(&mut j_owned, &base_owned, &theirs_owned, |id, key| {
        !(id == "key_conflict" && key == Some("disabled"))
    });

    let base_ref = flatten_ref(&base_tree);
    let theirs_ref = flatten_ref(&theirs_tree);
    let c_ref = reconcile_ref(&mut j_ref, &base_ref, &theirs_ref, |id, key| {
        !(id == "key_conflict" && key == Some("disabled"))
    });

    assert_eq!(c_ref, c_owned);
    assert!(!c_ref.is_empty());
    assert_eq!(j_ref, j_owned);
    assert_eq!(j_ref.ledger_head(), j_owned.ledger_head());
    assert_eq!(j_ref.ledger(), j_owned.ledger());
    j_ref.verify_ledger().unwrap();

    // 2. Identical trees: reconcile(&base, &base_clone) vs reconcile_ref vs reconcile_same_base_ref
    let mut j_same_owned = build_journal();
    let mut j_same_ref = build_journal();
    let mut j_same_fast = build_journal();

    let base_owned_copy = flatten(&base_tree);
    let c_same_owned = reconcile(&mut j_same_owned, &base_owned, &base_owned_copy, |_, _| {
        true
    });
    let c_same_ref = reconcile_ref(&mut j_same_ref, &base_ref, &base_ref, |_, _| true);
    let c_same_fast = reconcile_same_base_ref(&mut j_same_fast, &base_ref, |_, _| true);

    assert!(c_same_owned.is_empty());
    assert_eq!(c_same_ref, c_same_owned);
    assert_eq!(c_same_fast, c_same_owned);
    assert_eq!(j_same_ref, j_same_owned);
    assert_eq!(j_same_fast, j_same_owned);
    assert_eq!(j_same_ref.ledger_head(), j_same_owned.ledger_head());
    assert_eq!(j_same_fast.ledger_head(), j_same_owned.ledger_head());
    assert_eq!(j_same_fast.ledger(), j_same_owned.ledger());
    j_same_fast.verify_ledger().unwrap();
}

#[test]
fn incremental_reconcile_preserves_lthash_across_clean_dirty_deleted_and_modified_slots() {
    let base_tree = vec![
        sample_entry("clean_keep", 80),
        sample_entry("clean_drop", 81),
        sample_entry("dirty_keep", 82),
        sample_entry("dirty_conflict", 83),
        sample_entry("created_now_in_file", 84),
    ];
    let theirs_tree = vec![
        sample_entry("clean_keep", 80),
        // clean_drop removed in file -> conflict drops journal entry
        sample_entry("dirty_keep", 82),
        ConfigValue::object(vec![
            (
                "id".to_string(),
                ConfigValue::String("dirty_conflict".to_string()),
            ),
            (
                "name".to_string(),
                ConfigValue::String("./dirty_conflict".to_string()),
            ),
            (
                "config".to_string(),
                ConfigValue::object(vec![("port".to_string(), ConfigValue::Int(999))]),
            ),
            ("k0".to_string(), ConfigValue::Int(100)),
        ]),
        sample_entry("created_now_in_file", 84),
    ];

    let mut j = Journal::new();
    // Clean committed entries
    j.set("clean_keep", sample_upsert(1000));
    j.set("clean_drop", sample_upsert(1001));
    j.set("deleted_before_reconcile", sample_upsert(1002));
    j.flush();

    // Pending removal + dirty uncommitted entries (including > 8 changes to populate field_index)
    assert!(j.delete("deleted_before_reconcile"));
    j.set("dirty_keep", sample_upsert(2000));
    let many_changes: Vec<(String, ChangeValue)> = (0..10)
        .map(|i| (format!("k{i}"), ChangeValue::Set(ConfigValue::Int(i))))
        .collect();
    j.set(
        "dirty_conflict",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: None,
            changes: many_changes,
        },
    );
    // Trigger field_index population on dirty_conflict via merge
    j.merge(
        "dirty_conflict",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: None,
            changes: vec![("k1".into(), ChangeValue::Set(ConfigValue::Int(11)))],
        },
    );
    j.set(
        "created_now_in_file",
        JournalRecord::Upsert {
            created: true,
            parent: ParentTarget::Unchanged,
            position: None,
            changes: vec![("disabled".into(), ChangeValue::Set(ConfigValue::Bool(true)))],
        },
    );

    let base_ref = flatten_ref(&base_tree);
    let theirs_ref = flatten_ref(&theirs_tree);
    let conflicts = reconcile_ref(&mut j, &base_ref, &theirs_ref, |_, _| true);

    // clean_drop (removed in file) + dirty_conflict (k0 modified in both)
    assert_eq!(conflicts.len(), 2);
    assert!(j.get("clean_drop").is_none());
    assert!(j.get("deleted_before_reconcile").is_none());
    assert!(j.get("clean_keep").is_some());
    assert!(j.get("dirty_keep").is_some());
    assert!(matches!(
        j.get("created_now_in_file"),
        Some(JournalRecord::Upsert { created: false, .. })
    ));

    // Verify both O(1) verify_head and full O(N) verify_ledger
    j.verify_head().unwrap();
    j.verify_ledger().unwrap();

    // Subsequent merge on dirty_conflict (whose changes shrunk from 10 to 9) must work cleanly
    j.merge(
        "dirty_conflict",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: None,
            changes: vec![("k9".into(), ChangeValue::Set(ConfigValue::Int(99)))],
        },
    );
    j.verify_head().unwrap();
    j.verify_ledger().unwrap();

    // Second reconcile with no changes must keep verify_head/verify_ledger intact
    let conflicts2 = reconcile_same_base_ref(&mut j, &theirs_ref, |_, _| true);
    assert!(conflicts2.is_empty());
    j.verify_head().unwrap();
    j.verify_ledger().unwrap();
}
