use std::sync::Arc;

use cordis_include::engine::{ApplySnapshotResult, ConfigEngine};
use cordis_include::journal::{ChangeValue, Conflict, JournalRecord, ParentTarget, merge_journal};
use cordis_include::patch::PatchOptions;
use cordis_include::plan::group::GroupAction;
use cordis_include::plan::host::{HostError, ModuleHandle, SpecHostBoundary};
use cordis_include::plan::isolate::IsolatePlan;
use cordis_include::yaml::parse_yaml_with_offsets;
use cordis_include::{DiagnosticWarning, SourceLocation};
use cordis_spec::value::{ConfigValue, PathSegment};
use serde::{Deserialize, Serialize};

struct RecordingHost {
    fail_on: Option<&'static str>,
    seen_paths: Vec<(String, Vec<PathSegment>, Option<SourceLocation>)>,
}

impl RecordingHost {
    fn new(fail_on: Option<&'static str>) -> Self {
        Self {
            fail_on,
            seen_paths: Vec::new(),
        }
    }
}

impl SpecHostBoundary for RecordingHost {
    fn evaluate_expr(
        &mut self,
        expr: &str,
        path: &[PathSegment],
        location: Option<&SourceLocation>,
    ) -> Result<ConfigValue, HostError> {
        self.seen_paths
            .push((expr.to_string(), path.to_vec(), location.cloned()));
        if self.fail_on == Some(expr) {
            let mut err = HostError::new("EVAL_FAIL", format!("boom on {expr}"));
            if let Some(loc) = location {
                err = err.with_location(loc.clone());
            }
            return Err(err);
        }
        Ok(ConfigValue::String(format!("ok:{expr}")))
    }

    fn import_module(
        &mut self,
        specifier: &str,
        _base_url: Option<&str>,
    ) -> Result<ModuleHandle, HostError> {
        Ok(ModuleHandle {
            id: specifier.to_string(),
            resolved_specifier: specifier.to_string(),
        })
    }

    fn apply_group_actions(&mut self, _actions: &[GroupAction]) -> Result<(), HostError> {
        Ok(())
    }

    fn apply_isolate_plan(&mut self, _plan: &IsolatePlan) -> Result<(), HostError> {
        Ok(())
    }

    fn report_warning(&mut self, _warning: &DiagnosticWarning) {}
}

#[test]
fn interpolate_value_with_path_unwinds_cleanly_on_mid_traversal_error() {
    let yaml = [
        "- id: svc",
        "  name: ./svc",
        "  config:",
        "    items:",
        "      - ok: !!js first",
        "        nested:",
        "          bad: !!js fail_here",
        "          never: !!js unreachable",
        "",
    ]
    .join("\n");

    let mut engine = ConfigEngine::new("cordis.yml");
    let mut host = RecordingHost::new(Some("fail_here"));
    engine
        .load_and_reconcile(&yaml, &mut host)
        .expect("load should succeed");

    assert!(engine.has_offset_index());
    assert!(engine.has_anchor_index());

    let base_path = vec![PathSegment::Index(0), PathSegment::Key("config".into())];
    let mut path_buf = base_path.clone();
    let config_val = engine.effective_tree()[0]
        .get("config")
        .expect("config should exist")
        .clone();

    let err = engine
        .interpolate_value_with_path(&config_val, &mut path_buf, &mut host)
        .expect_err("mid-traversal error should propagate");
    assert_eq!(err.code, "EVAL_FAIL");
    assert_eq!(
        err.location,
        Some(SourceLocation {
            filename: "cordis.yml".into(),
            line: 7,
            column: 21,
        })
    );
    // Caller's path buffer must be restored to its exact initial state.
    assert_eq!(path_buf, base_path);
    assert_eq!(host.seen_paths.len(), 2);
    assert_eq!(
        host.seen_paths[1].1,
        vec![
            PathSegment::Index(0),
            PathSegment::Key("config".into()),
            PathSegment::Key("items".into()),
            PathSegment::Index(0),
            PathSegment::Key("nested".into()),
            PathSegment::Key("bad".into()),
        ]
    );
}

#[test]
fn locate_expr_matches_unindexed_fallback_when_indices_absent() {
    let yaml = [
        "- id: a",
        "  name: ./svc",
        "  config:",
        "    shared: &shared !!js \"'🚀' + 1\"",
        "- id: b",
        "  name: ./svc",
        "  config:",
        "    ref: *shared",
        "",
    ]
    .join("\n");

    let mut engine = ConfigEngine::new("cordis.yml");
    let mut host = RecordingHost::new(None);
    engine
        .load_and_reconcile(&yaml, &mut host)
        .expect("load should succeed");

    let path = vec![
        PathSegment::Index(1),
        PathSegment::Key("config".into()),
        PathSegment::Key("ref".into()),
    ];
    let expr = "'🚀' + 1";
    let offset = expr.encode_utf16().count() - 1;

    let indexed_loc = engine.locate_expr(&path, expr, offset);
    assert!(indexed_loc.is_some());

    // Clear cached indices to exercise fallback path.
    engine.clear_syntax_indices();
    let fallback_loc = engine.locate_expr(&path, expr, offset);
    assert_eq!(indexed_loc, fallback_loc);
}

#[test]
fn commit_direct_clears_syntax_caches_and_lazily_parses_on_locate_expr() {
    let initial_yaml = "- id: a\n  name: ./svc\n  config:\n    expr: !!js \"1 + 1\"\n";
    let mut engine = ConfigEngine::new("cordis.yml");
    let mut host = RecordingHost::new(None);
    engine
        .load_and_reconcile(initial_yaml, &mut host)
        .expect("initial load should succeed");

    assert!(engine.has_document());
    assert!(engine.has_offset_index());
    assert!(engine.has_anchor_index());

    let next_yaml = [
        "- id: a",
        "  name: ./svc",
        "  config:",
        "    extra: 42",
        "    expr: !!js \"2 + 3\"",
        "",
    ]
    .join("\n");
    let next_data = vec![ConfigValue::object(vec![
        ("id".to_owned(), ConfigValue::String("a".to_owned())),
        ("name".to_owned(), ConfigValue::String("./svc".to_owned())),
        (
            "config".to_owned(),
            ConfigValue::object(vec![
                ("extra".to_owned(), ConfigValue::Int(42)),
                ("expr".to_owned(), ConfigValue::JsExpr("2 + 3".to_owned())),
            ]),
        ),
    ])];

    let res = engine
        .commit_direct(next_data.clone(), None, next_yaml, &mut host)
        .expect("commit_direct should succeed");
    assert_eq!(res.effective_tree.as_slice(), next_data.as_slice());
    assert!(!engine.has_document());
    assert!(!engine.has_offset_index());
    assert!(!engine.has_anchor_index());
    assert!(
        !engine.has_lazy_parse(),
        "commit_direct must not eagerly parse YAML"
    );

    let path = vec![
        PathSegment::Index(0),
        PathSegment::Key("config".into()),
        PathSegment::Key("expr".into()),
    ];
    let loc = engine
        .locate_expr(&path, "2 + 3", 0)
        .expect("lazy locate_expr should resolve location after commit_direct");
    assert_eq!(
        loc,
        SourceLocation {
            filename: "cordis.yml".into(),
            line: 5,
            column: 17,
        }
    );
    assert!(
        engine.has_lazy_parse(),
        "lazy_parse cache should be populated after locate_expr"
    );
    // Subsequent lookup reuses cached parse and returns identical location.
    assert_eq!(engine.locate_expr(&path, "2 + 3", 0), Some(loc));
}

#[test]
fn commit_direct_applies_concurrent_journal_entries_and_preserves_journal() {
    let initial_yaml = "- id: a\n  name: ./svc\n  config:\n    value: 1\n";
    let mut engine = ConfigEngine::new("cordis.yml");
    let mut host = RecordingHost::new(None);
    engine
        .load_and_reconcile(initial_yaml, &mut host)
        .expect("initial load should succeed");

    // Simulate a concurrent journal mutation arriving while write_atomic was in flight.
    merge_journal(
        engine.journal_mut(),
        "b",
        JournalRecord::Upsert {
            created: true,
            parent: ParentTarget::Root,
            position: None,
            changes: vec![
                (
                    "name".to_owned(),
                    ChangeValue::Set(ConfigValue::String("./svc".to_owned())),
                ),
                (
                    "config".to_owned(),
                    ChangeValue::Set(ConfigValue::object(vec![(
                        "value".to_owned(),
                        ConfigValue::Int(99),
                    )])),
                ),
            ],
        },
    );

    let routed_data = vec![ConfigValue::object(vec![
        ("id".to_owned(), ConfigValue::String("a".to_owned())),
        ("name".to_owned(), ConfigValue::String("./svc".to_owned())),
        (
            "config".to_owned(),
            ConfigValue::object(vec![("value".to_owned(), ConfigValue::Int(2))]),
        ),
    ])];
    let written_yaml = "- id: a\n  name: ./svc\n  config:\n    value: 2\n".to_owned();

    let res = engine
        .commit_direct(routed_data.clone(), None, written_yaml, &mut host)
        .expect("commit_direct should succeed");
    assert_eq!(engine.base_data(), routed_data.as_slice());
    assert_eq!(
        res.effective_tree.len(),
        2,
        "concurrent journal entry must be applied on top of routed_data"
    );
    assert_eq!(
        res.effective_tree[0]
            .get("config")
            .and_then(|c| c.get("value")),
        Some(&ConfigValue::Int(2))
    );
    assert_eq!(
        res.effective_tree[1]
            .get("config")
            .and_then(|c| c.get("value")),
        Some(&ConfigValue::Int(99))
    );
    assert!(
        !engine.journal().is_empty(),
        "concurrent journal entry must remain queued for the next flush"
    );
}

#[test]
fn load_parsed_and_reconcile_matches_load_and_reconcile_and_handles_errors() {
    let yaml = [
        "- id: a",
        "  name: ./svc",
        "  config:",
        "    expr: !!js \"1 + 2\"",
        "    value: 10",
        "",
    ]
    .join("\n");

    let mut engine_direct = ConfigEngine::new("cordis.yml");
    let mut host_direct = RecordingHost::new(None);
    let expected = engine_direct
        .load_and_reconcile(&yaml, &mut host_direct)
        .expect("load_and_reconcile should succeed");

    let (doc, offsets) = parse_yaml_with_offsets(&yaml);
    let mut engine_parsed = ConfigEngine::new("cordis.yml");
    let mut host_parsed = RecordingHost::new(None);
    let actual = engine_parsed
        .load_parsed_and_reconcile(&yaml, doc, offsets, &mut host_parsed)
        .expect("load_parsed_and_reconcile should succeed");

    assert_eq!(actual, expected);
    assert_eq!(engine_parsed.base_data(), engine_direct.base_data());
    assert_eq!(
        engine_parsed.effective_tree(),
        engine_direct.effective_tree()
    );
    assert!(engine_parsed.has_document());
    assert!(engine_parsed.has_offset_index());
    assert!(engine_parsed.has_anchor_index());

    let path = vec![
        PathSegment::Index(0),
        PathSegment::Key("config".into()),
        PathSegment::Key("expr".into()),
    ];
    assert_eq!(
        engine_parsed.locate_expr(&path, "1 + 2", 0),
        engine_direct.locate_expr(&path, "1 + 2", 0)
    );

    // Non-array root error must populate filename and location identically.
    let bad_yaml = "not_an_array: true\n";
    let (bad_doc, bad_offsets) = parse_yaml_with_offsets(bad_yaml);
    let err_parsed = engine_parsed
        .load_parsed_and_reconcile(bad_yaml, bad_doc, bad_offsets, &mut host_parsed)
        .expect_err("non-array root must fail");
    let err_direct = engine_direct
        .load_and_reconcile(bad_yaml, &mut host_direct)
        .expect_err("non-array root must fail");
    assert_eq!(err_parsed, err_direct);
}

#[test]
fn reapply_patches_and_reconcile_updates_in_memory_without_reparsing() {
    let yaml = [
        "- id: a",
        "  name: ./svc",
        "  config:",
        "    value: 1",
        "    expr: !!js \"2 + 2\"",
        "",
    ]
    .join("\n");

    let mut engine = ConfigEngine::new("cordis.yml");
    let mut host = RecordingHost::new(None);
    engine
        .load_and_reconcile(&yaml, &mut host)
        .expect("initial load should succeed");

    // Re-applying patches against cached base_data must preserve syntax caches
    // and match a full load_and_reconcile with the same patches.
    let patch = PatchOptions {
        id: Some("a".to_owned()),
        insert: None,
        name: None,
        overrides: vec![(
            "config".to_owned(),
            ConfigValue::object(vec![("value".to_owned(), ConfigValue::Int(77))]),
        )]
        .into(),
    };
    engine.set_patches(vec![patch.clone()]);
    let in_memory = engine
        .reapply_patches_and_reconcile(&mut host)
        .expect("reapply_patches_and_reconcile should succeed");

    assert_eq!(
        in_memory.effective_tree[0]
            .get("config")
            .and_then(|c| c.get("value")),
        Some(&ConfigValue::Int(77))
    );
    assert!(engine.has_document());
    assert!(engine.has_offset_index());
    assert!(engine.has_anchor_index());
    assert!(!engine.has_lazy_parse());

    let path = vec![
        PathSegment::Index(0),
        PathSegment::Key("config".into()),
        PathSegment::Key("expr".into()),
    ];
    assert!(engine.locate_expr(&path, "2 + 2", 0).is_some());

    // After commit_direct clears syntax caches, reapply_patches_and_reconcile must
    // perform zero YAML parsing (document and lazy_parse both remain empty).
    let base_data = engine.base_data().to_vec();
    engine
        .commit_direct(base_data, Some(vec![patch]), yaml.clone(), &mut host)
        .expect("commit_direct should succeed");
    assert!(!engine.has_document());
    assert!(!engine.has_lazy_parse());

    let patch2 = PatchOptions {
        id: Some("a".to_owned()),
        insert: None,
        name: None,
        overrides: vec![(
            "config".to_owned(),
            ConfigValue::object(vec![("value".to_owned(), ConfigValue::Int(88))]),
        )]
        .into(),
    };
    engine.set_patches(vec![patch2.clone()]);
    let res2 = engine
        .reapply_patches_and_reconcile(&mut host)
        .expect("reapply after commit_direct should succeed");
    assert_eq!(
        res2.effective_tree[0]
            .get("config")
            .and_then(|c| c.get("value")),
        Some(&ConfigValue::Int(88))
    );
    assert!(
        !engine.has_document(),
        "reapply_patches_and_reconcile must not parse YAML into document"
    );
    assert!(
        !engine.has_lazy_parse(),
        "reapply_patches_and_reconcile must not trigger lazy YAML parse"
    );

    // Compare against a fresh load_and_reconcile with the same patch.
    let mut reference = ConfigEngine::new("cordis.yml");
    reference.set_patches(vec![patch2]);
    let ref_res = reference
        .load_and_reconcile(&yaml, &mut host)
        .expect("reference load should succeed");
    assert_eq!(res2.effective_tree, ref_res.effective_tree);
    assert_eq!(res2.conflicts, ref_res.conflicts);
    assert_eq!(res2.warnings, ref_res.warnings);
}

#[test]
fn effective_tree_arc_is_shared_across_all_engine_transitions() {
    let yaml = "- id: a\n  name: ./svc\n  config:\n    value: 1\n";
    let mut engine = ConfigEngine::new("cordis.yml");
    let mut host = RecordingHost::new(None);

    let (doc, offsets) = parse_yaml_with_offsets(yaml);
    let load_res = engine
        .load_parsed_and_reconcile(yaml, doc, offsets, &mut host)
        .expect("load_parsed_and_reconcile should succeed");
    assert!(
        Arc::ptr_eq(engine.effective_tree_arc(), &load_res.effective_tree),
        "load_parsed_and_reconcile must share Arc effective_tree"
    );

    let patch = PatchOptions {
        id: Some("a".to_owned()),
        insert: None,
        name: None,
        overrides: vec![(
            "config".to_owned(),
            ConfigValue::object(vec![("value".to_owned(), ConfigValue::Int(2))]),
        )]
        .into(),
    };
    engine.set_patches(vec![patch]);
    let reapply_res = engine
        .reapply_patches_and_reconcile(&mut host)
        .expect("reapply_patches_and_reconcile should succeed");
    assert!(
        Arc::ptr_eq(engine.effective_tree_arc(), &reapply_res.effective_tree),
        "reapply_patches_and_reconcile must share Arc effective_tree"
    );

    let base_data = engine.base_data().to_vec();
    let commit_res = engine
        .commit_direct(base_data, None, yaml.to_owned(), &mut host)
        .expect("commit_direct should succeed");
    assert!(
        Arc::ptr_eq(engine.effective_tree_arc(), &commit_res.effective_tree),
        "commit_direct must share Arc effective_tree"
    );
}

#[test]
fn apply_snapshot_result_postcard_round_trip_and_wire_compatibility() {
    #[derive(Serialize, Deserialize)]
    struct LegacyApplySnapshotResult {
        effective_tree: Vec<ConfigValue>,
        group_actions: Vec<GroupAction>,
        conflicts: Vec<Conflict>,
        warnings: Vec<DiagnosticWarning>,
    }

    let yaml = "- id: a\n  name: ./svc\n  config:\n    value: 42\n";
    let mut engine = ConfigEngine::new("cordis.yml");
    let mut host = RecordingHost::new(None);
    let mut res = engine
        .load_and_reconcile(yaml, &mut host)
        .expect("load should succeed");
    res.conflicts.push(Conflict {
        id: "a".to_owned(),
        reason: "modified in file, removed at runtime".to_owned(),
    });
    res.warnings.push(DiagnosticWarning::new(
        "sample warning %C",
        vec!["a".to_owned()],
    ));

    let encoded = cordis_spec::encode_wire(&res).expect("encode_wire should succeed");
    let decoded: ApplySnapshotResult =
        cordis_spec::decode_wire(&encoded).expect("decode_wire should succeed");
    assert_eq!(decoded, res);

    let legacy = LegacyApplySnapshotResult {
        effective_tree: (*res.effective_tree).clone(),
        group_actions: res.group_actions.clone(),
        conflicts: res.conflicts.clone(),
        warnings: res.warnings.clone(),
    };
    let legacy_encoded = cordis_spec::encode_wire(&legacy).expect("legacy encode should succeed");
    assert_eq!(
        encoded, legacy_encoded,
        "ApplySnapshotResult postcard wire bytes must remain identical to Vec<ConfigValue>"
    );
}
