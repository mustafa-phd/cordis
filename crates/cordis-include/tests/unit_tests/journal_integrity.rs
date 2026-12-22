use cordis_core::integrity::{Blake3Hash, IntegrityError, IntegrityLedger, LedgerEntry};
use cordis_include::journal::{
    ChangeValue, Journal, JournalRecord, LtHash16, ParentTarget, TreeIndex,
    apply_journal_with_ledger, flatten, hash_journal_entry, reconcile, verify_journal_entries,
};
use cordis_spec::value::ConfigValue;
use serde::Serialize;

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

#[test]
fn journal_records_hash_chained_transitions_and_round_trips() {
    let mut journal = Journal::new();
    assert!(journal.ledger().is_empty());
    assert_eq!(journal.ledger_head(), Blake3Hash::ZERO);

    journal.set(
        "a",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: None,
            changes: vec![("disabled".into(), ChangeValue::Set(ConfigValue::Bool(true)))],
        },
    );
    let h0 = journal.ledger_head();
    assert_ne!(h0, Blake3Hash::ZERO);
    assert_eq!(journal.ledger().len(), 1);
    assert_eq!(journal.ledger().get(0).unwrap().kind, "journal.set");

    journal.set("b", JournalRecord::Remove);
    let h1 = journal.ledger_head();
    assert_ne!(h1, h0);
    assert_eq!(journal.ledger().len(), 2);
    assert_eq!(journal.ledger().get(1).unwrap().prev_hash, h0);

    assert!(journal.delete("b"));
    let h2 = journal.ledger_head();
    assert_eq!(journal.ledger().len(), 3);
    assert_eq!(journal.ledger().get(2).unwrap().kind, "journal.delete");
    assert_eq!(journal.ledger().get(2).unwrap().prev_hash, h1);

    // Deleting a non-existent entry does not append a ledger entry.
    assert!(!journal.delete("missing"));
    assert_eq!(journal.ledger().len(), 3);
    assert_eq!(journal.ledger_head(), h2);

    // apply_journal_with_ledger appends a hash-chained apply transition.
    let mut data = vec![sample_entry("a", 80)];
    let warnings = apply_journal_with_ledger(&mut data, &mut journal, |_, _| true).unwrap();
    assert!(warnings.is_empty());
    assert_eq!(journal.ledger().len(), 4);
    assert_eq!(journal.ledger().get(3).unwrap().kind, "journal.apply");
    assert_eq!(journal.ledger().get(3).unwrap().prev_hash, h2);
    let h3 = journal.ledger_head();

    // reconcile appends a hash-chained reconcile transition.
    let base_flat = flatten(&[sample_entry("a", 80)]);
    let theirs_flat = flatten(&[sample_entry("a", 80)]);
    let conflicts = reconcile(&mut journal, &base_flat, &theirs_flat, |_, _| true);
    assert!(conflicts.is_empty());
    assert_eq!(journal.ledger().len(), 5);
    assert_eq!(journal.ledger().get(4).unwrap().kind, "journal.reconcile");
    assert_eq!(journal.ledger().get(4).unwrap().prev_hash, h3);

    assert!(journal.verify_ledger().is_ok());

    // Postcard round-trip preserves entries and verified ledger.
    let bytes = journal.to_postcard().unwrap();
    let restored = Journal::from_postcard(&bytes).unwrap();
    assert_eq!(restored, journal);
    assert_eq!(restored.ledger(), journal.ledger());
    assert_eq!(restored.ledger_head(), journal.ledger_head());

    // Standard postcard::from_bytes also verifies the chain.
    let restored_std: Journal = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(restored_std.ledger_head(), journal.ledger_head());
}

#[test]
fn journal_deserialization_rejects_tampered_or_broken_chains() {
    #[derive(Serialize)]
    struct RawJournalWire {
        entries: Vec<(String, JournalRecord)>,
        ledger: IntegrityLedger,
    }

    let mut journal = Journal::new();
    journal.set("a", JournalRecord::Remove);
    // Flush between writes to produce a two-block ledger chain for link-break testing.
    journal.flush();
    journal.set("b", JournalRecord::Remove);

    // 1. Tampered entry_hash
    let mut bad_entries = journal.ledger().entries().to_vec();
    bad_entries[0].entry_hash = Blake3Hash::from_bytes([0xFF; 32]);
    let wire = RawJournalWire {
        entries: journal.clone().into_entries(),
        ledger: IntegrityLedger::from_entries_unverified(bad_entries),
    };
    let raw = postcard::to_allocvec(&wire).unwrap();
    assert!(postcard::from_bytes::<Journal>(&raw).is_err());
    assert!(Journal::from_postcard(&raw).is_err());

    // 2. Tampered payload_hash with recomputed entry_hash (breaks link at entry 1)
    let mut broken_link = journal.ledger().entries().to_vec();
    broken_link[0].payload_hash = Blake3Hash::from_bytes([0xAA; 32]);
    broken_link[0].entry_hash = LedgerEntry::compute_entry_hash(
        broken_link[0].seq,
        &broken_link[0].prev_hash,
        &broken_link[0].payload_hash,
        &broken_link[0].kind,
    );
    let wire = RawJournalWire {
        entries: journal.clone().into_entries(),
        ledger: IntegrityLedger::from_entries_unverified(broken_link),
    };
    let raw = postcard::to_allocvec(&wire).unwrap();
    assert!(postcard::from_bytes::<Journal>(&raw).is_err());

    // 3. Stripped ledger on non-empty journal
    let wire = RawJournalWire {
        entries: journal.clone().into_entries(),
        ledger: IntegrityLedger::new(),
    };
    let raw = postcard::to_allocvec(&wire).unwrap();
    assert!(postcard::from_bytes::<Journal>(&raw).is_err());

    // 4. Trailing bytes rejected by from_postcard
    let mut valid_bytes = journal.to_postcard().unwrap();
    valid_bytes.push(0x42);
    assert!(Journal::from_postcard(&valid_bytes).is_err());
}

#[test]
fn journal_rejects_tampered_entries_with_valid_ledger() {
    #[derive(Serialize)]
    struct RawJournalWire {
        entries: Vec<(String, JournalRecord)>,
        ledger: IntegrityLedger,
    }

    let mut legitimate = Journal::new();
    legitimate.set("original-entry", JournalRecord::Remove);
    let valid_ledger = legitimate.ledger().clone();

    let assert_tampered_rejected = |tampered_entries: Vec<(String, JournalRecord)>| {
        let tampered_wire = RawJournalWire {
            entries: tampered_entries.clone(),
            ledger: valid_ledger.clone(),
        };
        let tampered_bytes = postcard::to_allocvec(&tampered_wire).unwrap();

        assert!(postcard::from_bytes::<Journal>(&tampered_bytes).is_err());
        assert!(matches!(
            Journal::from_postcard(&tampered_bytes),
            Err(IntegrityError::DigestMismatch { .. })
        ));

        // Direct verify_ledger check on an in-memory tampered Journal.
        let tampered_journal = Journal::from_parts(tampered_entries, valid_ledger.clone()).unwrap();
        assert!(matches!(
            tampered_journal.verify_ledger(),
            Err(IntegrityError::DigestMismatch { .. })
        ));
    };

    // 1. Replacing an entry while keeping a valid ledger
    assert_tampered_rejected(vec![(
        "tampered-marker-entry".into(),
        JournalRecord::Remove,
    )]);

    // 2. Adding an extra entry while keeping a valid ledger
    assert_tampered_rejected(vec![
        ("original-entry".into(), JournalRecord::Remove),
        ("injected-entry".into(), JournalRecord::Remove),
    ]);

    // 3. Deleting all entries while keeping a valid ledger from a non-empty state
    assert_tampered_rejected(Vec::new());
}

#[test]
fn empty_journal_and_all_deleted_journal_verify_and_round_trip() {
    // Fresh empty journal with empty ledger
    let empty = Journal::new();
    assert!(empty.verify_ledger().is_ok());
    let empty_bytes = empty.to_postcard().unwrap();
    let restored_empty = Journal::from_postcard(&empty_bytes).unwrap();
    assert!(restored_empty.is_empty());
    assert!(restored_empty.ledger().is_empty());

    // Journal where entries were set and then all deleted (empty entries, non-empty ledger).
    // With lazy coalescing, uncommitted mutations before inspection produce 1 coalesced block.
    let mut emptied = Journal::new();
    emptied.set("a", JournalRecord::Remove);
    assert!(emptied.delete("a"));
    assert!(emptied.is_empty());
    assert_eq!(emptied.ledger().len(), 1);
    assert!(emptied.verify_ledger().is_ok());

    let emptied_bytes = emptied.to_postcard().unwrap();
    let restored_emptied = Journal::from_postcard(&emptied_bytes).unwrap();
    assert!(restored_emptied.is_empty());
    assert_eq!(restored_emptied.ledger(), emptied.ledger());
    let restored_std: Journal = postcard::from_bytes(&emptied_bytes).unwrap();
    assert_eq!(restored_std, emptied);
}

#[test]
fn tree_index_helpers_clear_unindexed_groups_root_ancestor_and_root_pos() {
    fn group_entry(id: Option<&str>, members: Vec<ConfigValue>) -> ConfigValue {
        let mut fields = vec![
            (
                "name".to_string(),
                ConfigValue::String(cordis_spec::value::GROUP_NAME.to_string()),
            ),
            (
                "config".to_string(),
                ConfigValue::RawValue(Box::new(ConfigValue::Array(members))),
            ),
        ];
        if let Some(id_str) = id {
            fields.insert(
                0,
                ("id".to_string(), ConfigValue::String(id_str.to_string())),
            );
        }
        ConfigValue::object(fields)
    }

    let tree = vec![
        sample_entry("r0", 80),
        group_entry(
            Some("g1"),
            vec![group_entry(Some("g2"), vec![sample_entry("leaf", 81)])],
        ),
        group_entry(None, vec![sample_entry("unindexed_leaf", 82)]),
    ];

    let mut index = TreeIndex::build(&tree);
    assert!(index.has_unindexed_groups());
    assert!(index.contains("r0"));
    assert!(index.contains("g1"));
    assert!(index.contains("g2"));
    assert!(index.contains("leaf"));
    assert!(!index.contains("unindexed_leaf"));

    // root_ancestor resolves root and deeply nested descendants
    assert_eq!(index.root_ancestor("r0"), Some(("r0".to_string(), 0)));
    assert_eq!(index.root_ancestor("g1"), Some(("g1".to_string(), 1)));
    assert_eq!(index.root_ancestor("g2"), Some(("g1".to_string(), 1)));
    assert_eq!(index.root_ancestor("leaf"), Some(("g1".to_string(), 1)));
    assert_eq!(index.root_ancestor("missing"), None);

    // root_pos returns position only for top-level entries within bounds
    assert_eq!(index.root_pos("r0", tree.len()), Some(0));
    assert_eq!(index.root_pos("g1", tree.len()), Some(1));
    assert_eq!(index.root_pos("g1", 1), None);
    assert_eq!(index.root_pos("g2", tree.len()), None);
    assert_eq!(index.root_pos("leaf", tree.len()), None);
    assert_eq!(index.root_pos("missing", tree.len()), None);

    // clear resets nodes and has_unindexed_groups while retaining HashMap capacity
    let capacity_before = index.node_capacity();
    assert!(capacity_before > 0);
    index.clear();
    assert!(!index.has_unindexed_groups());
    assert!(!index.contains("r0"));
    assert!(!index.contains("leaf"));
    assert_eq!(index.root_ancestor("r0"), None);
    assert_eq!(index.root_pos("r0", tree.len()), None);
    assert_eq!(index.node_capacity(), capacity_before);
}

#[test]
fn lthash_incremental_journal_rejects_tampered_duplicated_injected_and_missing_entries() {
    let mut journal = Journal::new();
    journal.set("a", sample_upsert(1));
    journal.set("b", sample_upsert(2));
    journal.set("c", sample_upsert(3));

    let ledger = journal.ledger();
    let baseline: Vec<(String, JournalRecord)> = journal.clone().into_entries();
    let verify = |items: &[(String, JournalRecord)]| {
        verify_journal_entries(items.iter().map(|(k, v)| (k.as_str(), v)), ledger)
    };
    verify(&baseline).unwrap();

    // Modified entry
    let mut modified = baseline.clone();
    modified[1].1 = sample_upsert(999);
    assert!(matches!(
        verify(&modified),
        Err(IntegrityError::DigestMismatch { .. })
    ));

    // Injected extra entry
    let mut injected = baseline.clone();
    injected.push(("d".to_string(), sample_upsert(4)));
    assert!(matches!(
        verify(&injected),
        Err(IntegrityError::DigestMismatch { .. })
    ));

    // Duplicated entry
    let mut duplicated = baseline.clone();
    duplicated.push(baseline[0].clone());
    assert!(matches!(
        verify(&duplicated),
        Err(IntegrityError::DigestMismatch { .. })
    ));

    // Missing entry
    let mut missing = baseline.clone();
    missing.pop();
    assert!(matches!(
        verify(&missing),
        Err(IntegrityError::DigestMismatch { .. })
    ));
}

#[test]
fn emptied_journal_with_non_empty_ledger_round_trips_and_verifies() {
    let mut journal = Journal::new();
    journal.set("only", sample_upsert(1));
    assert!(journal.delete("only"));
    assert!(journal.is_empty());
    assert!(!journal.ledger().is_empty());

    journal.verify_ledger().unwrap();

    let bytes = cordis_core::encode_postcard(&journal).unwrap();
    let decoded: Journal = cordis_core::decode_postcard(&bytes).unwrap();
    assert!(decoded.is_empty());
    assert_eq!(decoded.ledger().len(), journal.ledger().len());
    decoded.verify_ledger().unwrap();
}

#[test]
fn linked_slots_preserve_insertion_order_across_middle_deletes_and_reuse_free_slots() {
    let mut journal = Journal::new();
    for i in 0..6 {
        let id = format!("k{i}");
        journal.set(&id, sample_upsert(i as i64));
    }

    // Delete middle, head, and tail entries.
    assert!(journal.delete("k2"));
    assert!(journal.delete("k0"));
    assert!(journal.delete("k5"));
    let remaining: Vec<String> = journal.entries().iter().map(|(k, _)| k.clone()).collect();
    assert_eq!(remaining, vec!["k1", "k3", "k4"]);

    let slots_before_reuse = journal.slot_count();
    // Insert 3 new entries -> should reuse the 3 freed slots without growing `slots`.
    journal.set("k6", sample_upsert(6));
    journal.set("k7", sample_upsert(7));
    journal.set("k8", sample_upsert(8));
    assert_eq!(journal.slot_count(), slots_before_reuse);

    // Updating an existing entry in-place preserves its position.
    journal.set("k3", sample_upsert(33));
    let order: Vec<String> = journal.entries().iter().map(|(k, _)| k.clone()).collect();
    assert_eq!(order, vec!["k1", "k3", "k4", "k6", "k7", "k8"]);

    journal.verify_ledger().unwrap();
}

#[test]
fn ten_thousand_journal_mutations_complete_linearly_and_verify() {
    let mut journal = Journal::new();
    for i in 0..5_000u64 {
        let id = format!("item-{i}");
        journal.set(&id, sample_upsert(i as i64));
    }
    // Update 2,500 entries in place and delete 2,500 entries from the middle.
    for i in 0..2_500u64 {
        let id = format!("item-{i}");
        journal.set(&id, sample_upsert((i + 10_000) as i64));
    }
    for i in 2_500..5_000u64 {
        let id = format!("item-{i}");
        assert!(journal.delete(&id));
    }

    assert_eq!(journal.len(), 2_500);
    // All 10,000 mutations coalesce into a single ledger block on read/flush.
    assert_eq!(journal.ledger().len(), 1);
    journal.verify_ledger().unwrap();
}

#[test]
fn single_pass_deserialization_rejects_broken_ledger_duplicates_empty_ledger_and_supports_mutations()
 {
    #[derive(Serialize)]
    struct RawJournalWire {
        entries: Vec<(String, JournalRecord)>,
        ledger: IntegrityLedger,
    }

    // 1. Fail-fast on broken ledger hash chain (even with mismatched entries) for both
    // from_postcard and Deserialize.
    let mut base = Journal::new();
    base.set("a", sample_upsert(1));
    // Flush between writes to produce two chained blocks so index 1 can be broken.
    base.flush();
    base.set("b", sample_upsert(2));
    let mut broken_entries = base.ledger().entries().to_vec();
    broken_entries[1] = LedgerEntry {
        prev_hash: Blake3Hash::ZERO,
        ..broken_entries[1].clone()
    };
    let broken_ledger = IntegrityLedger::from_entries_unverified(broken_entries);
    let broken_wire = RawJournalWire {
        entries: vec![("wrong".to_string(), sample_upsert(999))],
        ledger: broken_ledger,
    };
    let broken_bytes = postcard::to_allocvec(&broken_wire).unwrap();
    assert!(matches!(
        Journal::from_postcard(&broken_bytes),
        Err(IntegrityError::BrokenLink { index: 1, .. })
    ));
    assert!(postcard::from_bytes::<Journal>(&broken_bytes).is_err());

    // 2. Duplicate entry IDs rejected with DigestMismatch even when LtHash16 matches head.payload_hash.
    let dup_entries = vec![
        ("dup".to_string(), sample_upsert(10)),
        ("dup".to_string(), sample_upsert(20)),
    ];
    let mut dup_acc = LtHash16::default();
    for (id, rec) in &dup_entries {
        dup_acc.add(&hash_journal_entry(id, rec).unwrap());
    }
    let mut colliding_ledger = IntegrityLedger::new();
    colliding_ledger.append("journal.set", dup_acc.state_hash());
    let expected_hash = colliding_ledger.head_entry().unwrap().payload_hash;
    let dup_wire = RawJournalWire {
        entries: dup_entries,
        ledger: colliding_ledger,
    };
    let dup_bytes = postcard::to_allocvec(&dup_wire).unwrap();
    match Journal::from_postcard(&dup_bytes) {
        Err(IntegrityError::DigestMismatch {
            label,
            expected,
            actual,
        }) => {
            assert_eq!(label, "journal entries");
            assert_eq!(expected, expected_hash);
            assert_eq!(actual, Blake3Hash::ZERO);
        }
        other => panic!("expected DigestMismatch with ZERO fallback, got {other:?}"),
    }
    assert!(postcard::from_bytes::<Journal>(&dup_bytes).is_err());

    // 3. Non-empty entries with an empty ledger rejected by both deserializers.
    let empty_ledger_wire = RawJournalWire {
        entries: vec![("orphan".to_string(), sample_upsert(1))],
        ledger: IntegrityLedger::new(),
    };
    let empty_ledger_bytes = postcard::to_allocvec(&empty_ledger_wire).unwrap();
    assert!(matches!(
        Journal::from_postcard(&empty_ledger_bytes),
        Err(IntegrityError::Serialization(_))
    ));
    assert!(postcard::from_bytes::<Journal>(&empty_ledger_bytes).is_err());

    // 4. Valid round-trip via both from_postcard and Deserialize followed by set/delete mutations.
    let valid_bytes = base.to_postcard().unwrap();
    for mut restored in [
        Journal::from_postcard(&valid_bytes).unwrap(),
        postcard::from_bytes::<Journal>(&valid_bytes).unwrap(),
    ] {
        assert_eq!(restored, base);
        restored.verify_ledger().unwrap();
        restored.set("a", sample_upsert(100));
        restored.set("c", sample_upsert(3));
        assert!(restored.delete("b"));
        assert_eq!(restored.len(), 2);
        restored.verify_ledger().unwrap();
    }
}

#[test]
fn verify_head_accepts_valid_states_and_rejects_mismatched_accumulator_or_empty_ledger() {
    // 1. Fresh empty journal passes O(1) verify_head.
    let mut journal = Journal::new();
    journal.verify_head().unwrap();

    // 2. Populated, applied, reconciled, and emptied journals pass verify_head.
    journal.set("a", sample_upsert(10));
    journal.set("b", sample_upsert(20));
    journal.verify_head().unwrap();

    let mut data = vec![sample_entry("a", 80), sample_entry("b", 81)];
    apply_journal_with_ledger(&mut data, &mut journal, |_, _| true).unwrap();
    journal.verify_head().unwrap();

    assert!(journal.delete("a"));
    assert!(journal.delete("b"));
    assert!(journal.is_empty());
    assert!(!journal.ledger().is_empty());
    journal.verify_head().unwrap();
    journal.verify_ledger().unwrap();

    // 3. Non-empty journal with empty ledger is rejected with Serialization error.
    let orphan =
        Journal::from_parts(vec![("a".into(), sample_upsert(1))], IntegrityLedger::new()).unwrap();
    assert!(matches!(
        orphan.verify_head(),
        Err(IntegrityError::Serialization(_))
    ));

    // 4. Mismatched accumulator vs head payload_hash is rejected in O(1) by both
    // verify_head and apply_journal_with_ledger without mutating data or ledger.
    let mut valid = Journal::new();
    for i in 0..100u64 {
        valid.set(format!("k{i}"), sample_upsert(i as i64));
    }
    let mut mismatched = Journal::from_parts(
        vec![("tampered".into(), sample_upsert(999))],
        valid.ledger().clone(),
    )
    .unwrap();
    let expected_hash = valid.ledger().head_entry().unwrap().payload_hash;
    match mismatched.verify_head() {
        Err(IntegrityError::DigestMismatch {
            label,
            expected,
            actual,
        }) => {
            assert_eq!(label, "journal entries");
            assert_eq!(expected, expected_hash);
            assert_ne!(actual, expected_hash);
        }
        other => panic!("expected DigestMismatch, got {other:?}"),
    }

    let ledger_len_before = mismatched.ledger().len();
    let mut untouched = vec![sample_entry("tampered", 80)];
    let snapshot = untouched.clone();
    assert!(matches!(
        apply_journal_with_ledger(&mut untouched, &mut mismatched, |_, _| true),
        Err(IntegrityError::DigestMismatch { .. })
    ));
    assert_eq!(untouched, snapshot);
    assert_eq!(mismatched.ledger().len(), ledger_len_before);
}

#[test]
fn sequential_set_and_apply_journal_with_ledger_scales_linearly() {
    let mut journal = Journal::new();
    let mut data = vec![sample_entry("a", 80)];

    for i in 0..1_000i64 {
        journal.set(
            "a",
            JournalRecord::Upsert {
                created: false,
                parent: ParentTarget::Unchanged,
                position: None,
                changes: vec![(
                    "config".to_string(),
                    ChangeValue::Set(ConfigValue::object(vec![(
                        "port".to_string(),
                        ConfigValue::Int(80 + i),
                    )])),
                )],
            },
        );
        let warnings = apply_journal_with_ledger(&mut data, &mut journal, |_, _| true).unwrap();
        assert!(warnings.is_empty());
    }

    assert_eq!(journal.len(), 1);
    assert_eq!(journal.ledger().len(), 2_000);
    journal.verify_head().unwrap();
    journal.verify_ledger().unwrap();
}
