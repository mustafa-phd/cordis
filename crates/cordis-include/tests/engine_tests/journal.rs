use std::collections::BTreeMap;

use cordis_include::{
    ChangeValue, Conflict, Journal, JournalRecord, ParentTarget, apply_journal, flatten,
    merge_journal, reconcile,
};
use cordis_include::{
    DiagnosticWarning, GroupAction, IsolatePlan, IsolateSnapshot, IsolateTarget, ProviderSnapshot,
    diff_group, plan_isolate,
};
use cordis_spec::{ConfigValue, decode_wire, encode_wire};

use crate::common::{component, group, raw};

#[test]
fn reconcile_three_way_file_wins_all_conflicts() {
    let base_tree = vec![
        component("a", 1),
        component("b", 1),
        component("c", 1),
        group("g1", vec![component("m", 1)]),
        group("g2", vec![]),
        group("g3", vec![]),
    ];
    let theirs_tree = vec![
        // a modified in file
        component("a", 2),
        // b removed in file
        // c modified in file (will conflict with runtime remove)
        component("c", 99),
        // d added in file (will conflict with runtime remove)
        component("d", 1),
        group("g1", vec![]),
        // m transferred to g2 in file
        group("g2", vec![component("m", 1)]),
        group("g3", vec![]),
    ];

    let mut journal = Journal::new();
    // a: key config modified at runtime to value 3 -> conflict
    merge_journal(
        &mut journal,
        "a",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: None,
            changes: vec![(
                "config".into(),
                ChangeValue::Set(ConfigValue::object(vec![
                    ("tag".into(), ConfigValue::String("a".into())),
                    ("value".into(), ConfigValue::Int(3)),
                ])),
            )],
        },
    );
    // b: modified at runtime -> removed in file conflict
    merge_journal(
        &mut journal,
        "b",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: None,
            changes: vec![("disabled".into(), ChangeValue::Set(ConfigValue::Bool(true)))],
        },
    );
    // c: removed at runtime -> modified in file conflict
    merge_journal(&mut journal, "c", JournalRecord::Remove);
    // d: removed at runtime -> added in file conflict
    merge_journal(&mut journal, "d", JournalRecord::Remove);
    // m: transferred to g3 at runtime -> transferred both conflict
    merge_journal(
        &mut journal,
        "m",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Group("g3".into()),
            position: None,
            changes: vec![],
        },
    );
    // runtime-only new entry survives without conflict
    merge_journal(
        &mut journal,
        "new",
        JournalRecord::Upsert {
            created: true,
            parent: ParentTarget::Root,
            position: None,
            changes: vec![(
                "name".into(),
                ChangeValue::Set(ConfigValue::String("./x".into())),
            )],
        },
    );

    let base_flat = flatten(&base_tree);
    let theirs_flat = flatten(&theirs_tree);
    let conflicts = reconcile(&mut journal, &base_flat, &theirs_flat, |_, _| true);

    assert_eq!(
        conflicts,
        vec![
            Conflict {
                id: "a".into(),
                reason: "key \"config\" modified both in file and at runtime".into(),
            },
            Conflict {
                id: "b".into(),
                reason: "removed in file, modified at runtime".into(),
            },
            Conflict {
                id: "c".into(),
                reason: "modified in file, removed at runtime".into(),
            },
            Conflict {
                id: "d".into(),
                reason: "added in file, removed at runtime".into(),
            },
            Conflict {
                id: "m".into(),
                reason: "transferred both in file and at runtime".into(),
            },
        ]
    );
    assert_eq!(journal.len(), 1);
    assert!(journal.get("new").is_some());
}

#[test]
fn apply_journal_reindexes_group_config_replacement() {
    let mut data = vec![group("g", vec![component("old", 1)])];
    let mut journal = Journal::new();
    merge_journal(
        &mut journal,
        "g",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: Some(0),
            changes: vec![(
                "config".into(),
                ChangeValue::Set(raw(ConfigValue::Array(vec![component("fresh", 1)]))),
            )],
        },
    );
    merge_journal(
        &mut journal,
        "fresh",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: Some(0),
            changes: vec![(
                "config".into(),
                ChangeValue::Set(ConfigValue::object(vec![
                    ("tag".into(), ConfigValue::String("fresh".into())),
                    ("value".into(), ConfigValue::Int(42)),
                ])),
            )],
        },
    );
    merge_journal(&mut journal, "old", JournalRecord::Remove);
    let warnings = apply_journal(&mut data, &journal, |_, _| true);
    assert!(warnings.is_empty());
    assert_eq!(data, vec![group("g", vec![component("fresh", 42)])]);
}

#[test]
fn diff_group_and_plan_isolate_and_postcard_roundtrip() {
    let prev = vec![component("a", 1), component("b", 2), component("c", 3)];
    let next = vec![component("a", 1), component("b", 20), component("d", 4)];
    let actions = diff_group(&prev, &next);
    assert_eq!(
        actions,
        vec![
            GroupAction::Update {
                id: "b".into(),
                config: component("b", 20),
            },
            GroupAction::Create {
                id: "d".into(),
                config: component("d", 4),
            },
            GroupAction::Remove { id: "c".into() },
        ]
    );

    // Postcard wire round-trip
    let encoded = encode_wire(&actions).expect("encode_wire should succeed");
    let decoded: Vec<GroupAction> = decode_wire(&encoded).expect("decode_wire should succeed");
    assert_eq!(decoded, actions);

    // Isolate planning: provider inside boundary moves from realm 1 -> new local realm 10
    let mut parent_map = BTreeMap::new();
    parent_map.insert("bar".into(), 1);
    let mut old_map = BTreeMap::new();
    old_map.insert("bar".into(), 1);
    old_map.insert("spec".into(), 2);
    let mut spec_isolate = BTreeMap::new();
    spec_isolate.insert("bar".into(), IsolateTarget::Local);
    let mut providers = BTreeMap::new();
    providers.insert(
        ("bar".into(), 1),
        ProviderSnapshot {
            has_fiber: true,
            inside: true,
        },
    );
    let snapshot = IsolateSnapshot {
        parent_map,
        old_map,
        spec_isolate,
        existing_local_realms: BTreeMap::new(),
        existing_global_realms: BTreeMap::new(),
        spec_realm: 2,
        next_realm_id: 10,
        providers,
    };
    let plan = plan_isolate(&snapshot);
    assert_eq!(plan.new_local_realms.len(), 1);
    assert_eq!(plan.new_local_realms[0].realm_id, 10);
    assert_eq!(plan.transfers.len(), 1);
    assert_eq!(plan.transfers[0].from_realm, 1);
    assert_eq!(plan.transfers[0].to_realm, 10);
    assert_eq!(plan.notifications.len(), 1);
    assert!(plan.notifications[0].inside);

    // Postcard round-trip for IsolatePlan
    let plan_bytes = encode_wire(&plan).expect("encode plan");
    let decoded_plan: IsolatePlan = decode_wire(&plan_bytes).expect("decode plan");
    assert_eq!(decoded_plan, plan);
}

#[test]
fn journal_hash_index_order_reconcile_and_postcard_roundtrip() {
    let mut journal = Journal::new();
    journal.set("first", JournalRecord::Remove);
    journal.set(
        "second",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: None,
            changes: vec![("disabled".into(), ChangeValue::Set(ConfigValue::Bool(true)))],
        },
    );
    journal.set("third", JournalRecord::Remove);

    // Updating an existing entry preserves insertion order.
    journal.set(
        "first",
        JournalRecord::Upsert {
            created: true,
            parent: ParentTarget::Root,
            position: Some(0),
            changes: vec![],
        },
    );
    let keys: Vec<&str> = journal.entries().iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(keys, vec!["first", "second", "third"]);
    assert!(matches!(
        journal.get("first"),
        Some(JournalRecord::Upsert { created: true, .. })
    ));

    // Delete middle entry and verify shifted index stays synchronized.
    assert!(journal.delete("second"));
    assert!(!journal.delete("second"));
    assert!(journal.get("second").is_none());
    assert_eq!(journal.get("third"), Some(&JournalRecord::Remove));
    journal.set(
        "third",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Root,
            position: Some(1),
            changes: vec![],
        },
    );
    assert!(matches!(
        journal.get("third"),
        Some(JournalRecord::Upsert {
            position: Some(1),
            ..
        })
    ));

    // Postcard round-trip preserves entries and rebuilds the internal hash index.
    let bytes = encode_wire(&journal).expect("encode journal");
    let mut decoded: Journal = decode_wire(&bytes).expect("decode journal");
    assert_eq!(decoded, journal);
    assert!(decoded.get("first").is_some());
    assert!(decoded.get("third").is_some());
    assert!(decoded.delete("first"));
    assert!(decoded.get("first").is_none());
    assert!(decoded.get("third").is_some());

    // Reconcile keeps the internal index synchronized.
    let base = flatten(&[component("keep", 1), component("drop", 1)]);
    let theirs = flatten(&[component("keep", 1), component("drop", 2)]);
    let mut rec_journal = Journal::new();
    rec_journal.set("drop", JournalRecord::Remove);
    rec_journal.set("keep", JournalRecord::Remove);
    let conflicts = reconcile(&mut rec_journal, &base, &theirs, |_, _| true);
    assert_eq!(conflicts.len(), 1);
    assert!(rec_journal.get("drop").is_none());
    assert_eq!(rec_journal.get("keep"), Some(&JournalRecord::Remove));
    assert!(rec_journal.delete("keep"));
    assert!(rec_journal.is_empty());
}

#[test]
fn apply_journal_nested_group_transfers_and_rollback() {
    let mut data = vec![
        group(
            "g1",
            vec![group("g2", vec![component("leaf", 1)]), component("sib", 2)],
        ),
        group("g3", vec![component("existing", 3)]),
        component("not-a-group", 4),
    ];

    let mut journal = Journal::new();
    // 1. Transfer nested group `g2` (containing `leaf`) from `g1` to `g3` at position 0.
    merge_journal(
        &mut journal,
        "g2",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Group("g3".into()),
            position: Some(0),
            changes: vec![],
        },
    );
    // 2. Edit `leaf` after its parent group moved (verifies TreeIndex updated ancestor paths).
    merge_journal(
        &mut journal,
        "leaf",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: None,
            changes: vec![("disabled".into(), ChangeValue::Set(ConfigValue::Bool(true)))],
        },
    );
    // 3. Edit shifted sibling `sib` (moved from index 1 -> 0 in `g1`) and `existing` (0 -> 1 in `g3`).
    merge_journal(
        &mut journal,
        "sib",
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
    merge_journal(
        &mut journal,
        "existing",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: None,
            changes: vec![("disabled".into(), ChangeValue::Set(ConfigValue::Bool(true)))],
        },
    );
    // 4. Failed transfer to non-existent group must roll back to original position.
    merge_journal(
        &mut journal,
        "sib",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Group("missing".into()),
            position: Some(0),
            changes: vec![],
        },
    );
    // 5. Failed transfer into a non-group target must roll back.
    merge_journal(
        &mut journal,
        "existing",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Group("not-a-group".into()),
            position: Some(0),
            changes: vec![],
        },
    );
    // 6. Failed transfer of `g3` into its own descendant `g2` must roll back `g3` and keep `leaf` addressable.
    merge_journal(
        &mut journal,
        "g3",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Group("g2".into()),
            position: Some(0),
            changes: vec![],
        },
    );

    let warnings = apply_journal(&mut data, &journal, |_, _| true);
    assert_eq!(
        warnings,
        vec![
            DiagnosticWarning::new(
                "cannot transfer entry %C: group %C not found",
                vec!["sib".into(), "missing".into()],
            ),
            DiagnosticWarning::new(
                "cannot transfer entry %C: group %C not found",
                vec!["existing".into(), "not-a-group".into()],
            ),
            DiagnosticWarning::new(
                "cannot transfer entry %C: group %C not found",
                vec!["g3".into(), "g2".into()],
            ),
        ]
    );

    // Verify final tree structure and rolled-back positions.
    let g1_members = data[0].group_members().expect("g1 should be a group");
    assert_eq!(g1_members.len(), 1);
    assert_eq!(g1_members[0].spec_id(), Some("sib"));
    assert_eq!(
        g1_members[0].get("disabled"),
        Some(&ConfigValue::Bool(false))
    );

    let g3_members = data[1].group_members().expect("g3 should be a group");
    assert_eq!(g3_members.len(), 2);
    assert_eq!(g3_members[0].spec_id(), Some("g2"));
    assert_eq!(g3_members[1].spec_id(), Some("existing"));
    assert_eq!(
        g3_members[1].get("disabled"),
        Some(&ConfigValue::Bool(true))
    );

    let g2_members = g3_members[0].group_members().expect("g2 should be a group");
    assert_eq!(g2_members.len(), 1);
    assert_eq!(g2_members[0].spec_id(), Some("leaf"));
    assert_eq!(
        g2_members[0].get("disabled"),
        Some(&ConfigValue::Bool(true))
    );
}
