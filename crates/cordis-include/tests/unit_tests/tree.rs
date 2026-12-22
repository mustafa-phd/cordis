use std::sync::Arc;

use cordis_include::journal::{ChangeValue, ParentTarget};
use cordis_include::tree::{ActiveTree, IncrementalOutcome};
use cordis_spec::value::ConfigValue;

fn sample_entry(id: &str, value: i64) -> ConfigValue {
    ConfigValue::object(vec![
        ("id".to_owned(), ConfigValue::String(id.to_owned())),
        ("name".to_owned(), ConfigValue::String("./svc".to_owned())),
        (
            "config".to_owned(),
            ConfigValue::object(vec![("value".to_owned(), ConfigValue::Int(value))]),
        ),
    ])
}

#[test]
fn active_tree_shares_arc_snapshot_and_isolates_on_incremental_mutation() {
    let shared = Arc::new(vec![sample_entry("a", 1), sample_entry("b", 2)]);
    let mut tree = ActiveTree::new();
    tree.rebuild(Arc::clone(&shared));

    assert!(
        Arc::ptr_eq(tree.entries_arc(), &shared),
        "ActiveTree::rebuild must share the Arc snapshot without cloning"
    );

    // Read-only diff_entry_changes must not trigger copy-on-write.
    let diff = tree
        .diff_entry_changes("a", &sample_entry("a", 1))
        .expect("entry a should exist");
    assert!(diff.is_empty());
    assert!(
        Arc::ptr_eq(tree.entries_arc(), &shared),
        "read-only diff_entry_changes must preserve Arc sharing"
    );

    // Incremental mutation triggers CoW, leaving the original shared snapshot untouched.
    let outcome = tree.apply_upsert(
        "a",
        &[(
            "config".to_owned(),
            ChangeValue::Set(ConfigValue::object(vec![(
                "value".to_owned(),
                ConfigValue::Int(99),
            )])),
        )],
        &ParentTarget::Unchanged,
        None,
    );
    assert!(matches!(outcome, IncrementalOutcome::Applied { .. }));
    assert!(
        !Arc::ptr_eq(tree.entries_arc(), &shared),
        "incremental mutation must copy-on-write away from shared snapshot"
    );
    assert_eq!(
        shared[0].get("config").and_then(|c| c.get("value")),
        Some(&ConfigValue::Int(1)),
        "original shared snapshot must remain unchanged after ActiveTree mutation"
    );
    assert_eq!(
        tree.entries()[0].get("config").and_then(|c| c.get("value")),
        Some(&ConfigValue::Int(99))
    );

    // Rebuild with a new shared snapshot and verify apply_remove also isolates via CoW.
    let shared2 = Arc::new(vec![sample_entry("a", 1), sample_entry("b", 2)]);
    tree.rebuild(Arc::clone(&shared2));
    assert!(Arc::ptr_eq(tree.entries_arc(), &shared2));

    let remove_outcome = tree.apply_remove("b");
    assert!(matches!(remove_outcome, IncrementalOutcome::Applied { .. }));
    assert!(!Arc::ptr_eq(tree.entries_arc(), &shared2));
    assert_eq!(shared2.len(), 2);
    assert_eq!(tree.entries().len(), 1);
}
