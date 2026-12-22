use cordis_include::{
    ChangeValue, ConfigEngine, EntryOwner, JournalRecord, LoadReconcileError, ParentTarget,
    PatchOptions, diff_options, merge_journal, parse_yaml, seek_expr,
};
use cordis_include::{
    DiagnosticWarning, GroupAction, HostError, IsolatePlan, ModuleHandle, SourceLocation,
    SpecHostBoundary,
};
use cordis_spec::{ConfigValue, PathSegment};

use crate::common::{MockNativeHost, component};

#[test]
fn mock_non_js_host_runs_end_to_end_without_nodejs() {
    let mut host = MockNativeHost::new();
    let mut engine = ConfigEngine::new("cordis.yml");

    let initial_yaml = [
        "- id: srv",
        "  name: ./http",
        "  config:",
        "    port: !!js port",
        "    literal: !!raw",
        "      keep: !!js port",
        "",
    ]
    .join("\n");

    let res = engine
        .load_and_reconcile(&initial_yaml, &mut host)
        .expect("initial load should succeed");
    assert_eq!(res.group_actions.len(), 1);
    assert!(matches!(res.group_actions[0], GroupAction::Create { ref id, .. } if id == "srv"));
    assert_eq!(host.applied_actions.len(), 1);

    // Interpolate entry 0's config via mock host: `port` is evaluated with source location, `literal` stays raw!
    let entry0 = &engine.effective_tree()[0];
    let interpolated = engine
        .interpolate_value(
            entry0.get("config").unwrap(),
            &[PathSegment::Index(0), PathSegment::Key("config".into())],
            &mut host,
        )
        .expect("interpolation should succeed");

    assert_eq!(interpolated.get("port"), Some(&ConfigValue::Int(8080)));
    assert_eq!(
        interpolated.get("literal"),
        Some(&ConfigValue::object(vec![(
            "keep".into(),
            ConfigValue::JsExpr("port".into())
        )]))
    );
    assert_eq!(
        host.evaluated_locations[0],
        Some(SourceLocation {
            filename: "cordis.yml".into(),
            line: 4,
            column: 16,
        })
    );

    // Import module via mock host
    let handle = host
        .import_module("./http", Some("file:///app/"))
        .expect("module should resolve");
    assert_eq!(handle.resolved_specifier, "native::http::Server");

    // Verify diff_options helper
    let diffs = diff_options(&component("srv", 1), &component("srv", 2));
    assert_eq!(diffs.len(), 1);
    assert_eq!(diffs[0].0, "config");
}

#[test]
fn load_and_reconcile_propagates_host_error_without_committing_state_and_allows_retry() {
    let mut host = MockNativeHost::new();
    let mut engine = ConfigEngine::new("cordis.yml");
    engine.set_patches(vec![PatchOptions {
        id: Some("srv".into()),
        insert: None,
        name: Some("./http".into()),
        overrides: vec![("disabled".into(), ConfigValue::Bool(false))].into(),
    }]);

    let initial_yaml = [
        "- id: srv",
        "  name: ./http",
        "  config:",
        "    port: 8080",
        "",
    ]
    .join("\n");

    let initial_res = engine
        .load_and_reconcile(&initial_yaml, &mut host)
        .expect("initial load should succeed");
    assert_eq!(initial_res.group_actions.len(), 1);
    assert_eq!(host.applied_actions.len(), 1);

    // Add a pending journal entry on `srv` that will conflict with a reload updating `config`.
    merge_journal(
        engine.journal_mut(),
        "srv",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: None,
            changes: vec![(
                "config".into(),
                ChangeValue::Set(ConfigValue::object(vec![(
                    "port".into(),
                    ConfigValue::Int(9000),
                )])),
            )],
        },
    );

    // Snapshot baseline engine state before failing reload.
    let prev_effective_tree = engine.effective_tree().to_vec();
    let prev_base_data = engine.base_data().to_vec();
    let prev_patch_index = engine.patch_index().clone();
    let prev_journal = engine.journal().clone();

    // Update YAML: modifies `srv.config` (reconciles/removes pending journal entry) and adds `worker`.
    let updated_yaml = [
        "- id: srv",
        "  name: ./http",
        "  config:",
        "    port: 9090",
        "- id: worker",
        "  name: ./worker",
        "",
    ]
    .join("\n");

    // Simulate host failure during apply_group_actions.
    let expected_err = HostError::new("GROUP_APPLY_FAILED", "failed to start worker");
    host.fail_group_actions = Some(expected_err.clone());

    let err = engine
        .load_and_reconcile(&updated_yaml, &mut host)
        .expect_err("reload should propagate HostError");
    assert_eq!(err, LoadReconcileError::Host(expected_err));

    // Engine baseline state must remain completely unchanged after host failure.
    assert_eq!(engine.effective_tree(), prev_effective_tree.as_slice());
    assert_eq!(engine.base_data(), prev_base_data.as_slice());
    assert_eq!(engine.patch_index(), &prev_patch_index);
    assert_eq!(engine.journal(), &prev_journal);
    assert_eq!(host.applied_actions.len(), 1);

    // Host recovers; retrying the same reload must recompute the full diff and commit state.
    host.fail_group_actions = None;
    let retry_res = engine
        .load_and_reconcile(&updated_yaml, &mut host)
        .expect("retry reload should succeed after host recovery");

    assert_eq!(retry_res.conflicts.len(), 1);
    assert_eq!(retry_res.conflicts[0].id, "srv");
    assert_eq!(retry_res.group_actions.len(), 2);
    assert!(matches!(
        retry_res.group_actions[0],
        GroupAction::Update { ref id, .. } if id == "srv"
    ));
    assert!(matches!(
        retry_res.group_actions[1],
        GroupAction::Create { ref id, .. } if id == "worker"
    ));
    assert_eq!(host.applied_actions.len(), 3);

    // State is now committed: journal conflict was cleared, base_data & effective_tree updated.
    assert!(engine.journal().is_empty());
    assert_eq!(engine.base_data().len(), 2);
    assert_eq!(engine.effective_tree().len(), 2);
    assert_eq!(
        engine.effective_tree()[0]
            .get("config")
            .and_then(|c| c.get("port")),
        Some(&ConfigValue::Int(9090))
    );
    assert_eq!(
        engine.patch_index().key("srv", "disabled"),
        EntryOwner::Patch { index: 0 }
    );
}

#[test]
fn cached_indices_locate_expr_matches_unindexed_across_encodings_anchors_and_reloads() {
    struct PathRecordingHost {
        records: Vec<(String, Vec<PathSegment>, Option<SourceLocation>)>,
    }

    impl SpecHostBoundary for PathRecordingHost {
        fn evaluate_expr(
            &mut self,
            expr: &str,
            path: &[PathSegment],
            location: Option<&SourceLocation>,
        ) -> Result<ConfigValue, HostError> {
            self.records
                .push((expr.to_string(), path.to_vec(), location.cloned()));
            Ok(ConfigValue::String(expr.to_string()))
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

    let expected_location = |source: &str, path: &[PathSegment], expr: &str, offset: usize| {
        let doc = parse_yaml(source);
        assert!(doc.errors.is_empty(), "parse errors: {:?}", doc.errors);
        let pos = seek_expr(source, &doc, path, expr, offset)?;
        let (line, column) = doc.lines.line_pos(pos);
        Some(SourceLocation {
            filename: "cordis.yml".into(),
            line,
            column,
        })
    };

    let yaml_v1 = [
        "- id: first",
        "  name: ./svc",
        "  config:",
        "    ascii: !!js \"1 + 2\"",
        "    utf8_prefix: \"héllo世界\"",
        "    utf8_expr: !!js \"'café' + '東京'\"",
        "    surrogate_prefix: \"🚀🎉\"",
        "    surrogate_expr: &shared_expr !!js \"'🚀' + foo\"",
        "    nested:",
        "      - items:",
        "          - leaf: !!js \"nested_a\"",
        "          - aliased: *shared_expr",
        "- id: second",
        "  name: ./svc",
        "  config:",
        "    cross_entry_alias: *shared_expr",
        "",
    ]
    .join("\n");

    let mut engine = ConfigEngine::new("cordis.yml");
    let mut host = PathRecordingHost {
        records: Vec::new(),
    };
    engine
        .load_and_reconcile(&yaml_v1, &mut host)
        .expect("v1 load should succeed");

    let v1_cases: Vec<(Vec<PathSegment>, &str, usize)> = vec![
        (
            vec![
                PathSegment::Index(0),
                PathSegment::Key("config".into()),
                PathSegment::Key("ascii".into()),
            ],
            "1 + 2",
            4,
        ),
        (
            vec![
                PathSegment::Index(0),
                PathSegment::Key("config".into()),
                PathSegment::Key("utf8_expr".into()),
            ],
            "'café' + '東京'",
            "'café' + '".encode_utf16().count(),
        ),
        (
            vec![
                PathSegment::Index(0),
                PathSegment::Key("config".into()),
                PathSegment::Key("surrogate_expr".into()),
            ],
            "'🚀' + foo",
            "'🚀' + ".encode_utf16().count(),
        ),
        (
            vec![
                PathSegment::Index(0),
                PathSegment::Key("config".into()),
                PathSegment::Key("nested".into()),
                PathSegment::Index(0),
                PathSegment::Key("items".into()),
                PathSegment::Index(0),
                PathSegment::Key("leaf".into()),
            ],
            "nested_a",
            0,
        ),
        (
            vec![
                PathSegment::Index(0),
                PathSegment::Key("config".into()),
                PathSegment::Key("nested".into()),
                PathSegment::Index(0),
                PathSegment::Key("items".into()),
                PathSegment::Index(1),
                PathSegment::Key("aliased".into()),
            ],
            "'🚀' + foo",
            "'🚀' + ".encode_utf16().count(),
        ),
        (
            vec![
                PathSegment::Index(1),
                PathSegment::Key("config".into()),
                PathSegment::Key("cross_entry_alias".into()),
            ],
            "'🚀' + foo",
            "'🚀' + ".encode_utf16().count(),
        ),
    ];

    for (path, expr, offset) in &v1_cases {
        let actual = engine.locate_expr(path, expr, *offset);
        let expected = expected_location(&yaml_v1, path, expr, *offset);
        assert!(actual.is_some(), "expected location for path {path:?}");
        assert_eq!(actual, expected, "mismatch on v1 for path {path:?}");
    }

    // Interpolate entire tree and verify every evaluated expression location matches unindexed seek_expr.
    let tree_v1 = ConfigValue::Array(engine.effective_tree().to_vec());
    engine
        .interpolate_value(&tree_v1, &[], &mut host)
        .expect("v1 interpolation should succeed");
    assert_eq!(host.records.len(), 6);
    for (expr, path, loc) in &host.records {
        assert_eq!(
            *loc,
            expected_location(&yaml_v1, path, expr, 0),
            "v1 interpolate_value location mismatch for {path:?}"
        );
    }

    // Reload with shifted lines, new multi-byte/surrogate prefixes, and updated anchors.
    let yaml_v2 = [
        "# header comment with emoji 🧪 and CJK 日本語",
        "- id: first",
        "  name: ./svc",
        "  config:",
        "    extra: \"✨\"",
        "    surrogate_expr: &shared_expr !!js \"'🎉' + bar\"",
        "    nested:",
        "      - items:",
        "          - aliased: *shared_expr",
        "          - leaf: !!js \"reloaded_leaf\"",
        "- id: second",
        "  name: ./svc",
        "  config:",
        "    cross_entry_alias: *shared_expr",
        "",
    ]
    .join("\n");

    host.records.clear();
    engine
        .load_and_reconcile(&yaml_v2, &mut host)
        .expect("v2 reload should succeed");

    let v2_cases: Vec<(Vec<PathSegment>, &str, usize)> = vec![
        (
            vec![
                PathSegment::Index(0),
                PathSegment::Key("config".into()),
                PathSegment::Key("surrogate_expr".into()),
            ],
            "'🎉' + bar",
            "'🎉' + ".encode_utf16().count(),
        ),
        (
            vec![
                PathSegment::Index(0),
                PathSegment::Key("config".into()),
                PathSegment::Key("nested".into()),
                PathSegment::Index(0),
                PathSegment::Key("items".into()),
                PathSegment::Index(0),
                PathSegment::Key("aliased".into()),
            ],
            "'🎉' + bar",
            "'🎉' + ".encode_utf16().count(),
        ),
        (
            vec![
                PathSegment::Index(0),
                PathSegment::Key("config".into()),
                PathSegment::Key("nested".into()),
                PathSegment::Index(0),
                PathSegment::Key("items".into()),
                PathSegment::Index(1),
                PathSegment::Key("leaf".into()),
            ],
            "reloaded_leaf",
            0,
        ),
        (
            vec![
                PathSegment::Index(1),
                PathSegment::Key("config".into()),
                PathSegment::Key("cross_entry_alias".into()),
            ],
            "'🎉' + bar",
            "'🎉' + ".encode_utf16().count(),
        ),
    ];

    for (path, expr, offset) in &v2_cases {
        let actual = engine.locate_expr(path, expr, *offset);
        let expected = expected_location(&yaml_v2, path, expr, *offset);
        assert!(actual.is_some(), "expected location for v2 path {path:?}");
        assert_eq!(actual, expected, "mismatch on v2 for path {path:?}");
    }

    let tree_v2 = ConfigValue::Array(engine.effective_tree().to_vec());
    engine
        .interpolate_value(&tree_v2, &[], &mut host)
        .expect("v2 interpolation should succeed");
    assert_eq!(host.records.len(), 4);
    for (expr, path, loc) in &host.records {
        assert_eq!(
            *loc,
            expected_location(&yaml_v2, path, expr, 0),
            "v2 interpolate_value location mismatch for {path:?}"
        );
    }
}

#[test]
fn failed_load_and_reconcile_preserves_previous_document_and_cached_indices() {
    let mut host = MockNativeHost::new();
    let mut engine = ConfigEngine::new("cordis.yml");

    let valid_yaml = [
        "- id: srv",
        "  name: ./http",
        "  config:",
        "    shared: &p !!js port",
        "    alias: *p",
        "",
    ]
    .join("\n");

    engine
        .load_and_reconcile(&valid_yaml, &mut host)
        .expect("initial load should succeed");

    let alias_path = vec![
        PathSegment::Index(0),
        PathSegment::Key("config".into()),
        PathSegment::Key("alias".into()),
    ];
    let baseline_loc = engine
        .locate_expr(&alias_path, "port", 0)
        .expect("baseline locate_expr should resolve through anchor");
    let baseline_base = engine.base_data().to_vec();
    let baseline_effective = engine.effective_tree().to_vec();

    // 1. Parse error must leave previously committed document, offset_index, and anchor_index untouched.
    let invalid_yaml = "- id: broken\n  config: [unterminated\n";
    let parse_err = engine
        .load_and_reconcile(invalid_yaml, &mut host)
        .expect_err("parse error should fail");
    assert!(matches!(parse_err, LoadReconcileError::Yaml(_)));
    assert_eq!(
        engine.locate_expr(&alias_path, "port", 0),
        Some(baseline_loc.clone())
    );
    assert_eq!(engine.base_data(), baseline_base.as_slice());
    assert_eq!(engine.effective_tree(), baseline_effective.as_slice());

    // 2. Non-array root error must also leave previously committed state untouched.
    let non_array_yaml = "id: not-a-list\nconfig:\n  port: !!js port\n";
    let root_err = engine
        .load_and_reconcile(non_array_yaml, &mut host)
        .expect_err("non-array root should fail");
    assert!(matches!(root_err, LoadReconcileError::Yaml(_)));
    assert_eq!(
        engine.locate_expr(&alias_path, "port", 0),
        Some(baseline_loc.clone())
    );
    assert_eq!(engine.base_data(), baseline_base.as_slice());
    assert_eq!(engine.effective_tree(), baseline_effective.as_slice());

    // Interpolation still succeeds using the preserved document and indices.
    let config_val = engine.effective_tree()[0].get("config").unwrap().clone();
    let interpolated = engine
        .interpolate_value(
            &config_val,
            &[PathSegment::Index(0), PathSegment::Key("config".into())],
            &mut host,
        )
        .expect("interpolation should still succeed after failed reloads");
    assert_eq!(interpolated.get("shared"), Some(&ConfigValue::Int(8080)));
    assert_eq!(interpolated.get("alias"), Some(&ConfigValue::Int(8080)));
}

#[test]
fn interpolate_value_propagates_mid_traversal_error_with_accurate_location() {
    let mut host = MockNativeHost::new();
    let mut engine = ConfigEngine::new("cordis.yml");

    let yaml = [
        "- id: srv",
        "  name: ./http",
        "  config:",
        "    list:",
        "      - ok: !!js port",
        "      - nested:",
        "          bad: !!js missing_symbol",
        "      - after: !!js port",
        "",
    ]
    .join("\n");

    engine
        .load_and_reconcile(&yaml, &mut host)
        .expect("load should succeed");

    let config_val = engine.effective_tree()[0].get("config").unwrap().clone();
    let base_path = [PathSegment::Index(0), PathSegment::Key("config".into())];
    let err = engine
        .interpolate_value(&config_val, &base_path, &mut host)
        .expect_err("unknown symbol should fail mid-traversal");
    assert_eq!(err.code, "EVAL_ERROR");
    assert_eq!(
        err.location,
        Some(SourceLocation {
            filename: "cordis.yml".into(),
            line: 7,
            column: 21,
        })
    );
    // Only the first valid expression and the failing expression were evaluated.
    assert_eq!(host.evaluated_locations.len(), 2);

    // After registering the symbol, re-running interpolation succeeds with exact locations.
    host.env
        .insert("missing_symbol".into(), ConfigValue::Int(42));
    host.evaluated_locations.clear();
    let resolved = engine
        .interpolate_value(&config_val, &base_path, &mut host)
        .expect("interpolation should succeed once symbol is defined");
    let list = resolved
        .get("list")
        .and_then(ConfigValue::as_array)
        .expect("list should be array");
    assert_eq!(list[0].get("ok"), Some(&ConfigValue::Int(8080)));
    assert_eq!(
        list[1].get("nested").and_then(|n| n.get("bad")),
        Some(&ConfigValue::Int(42))
    );
    assert_eq!(list[2].get("after"), Some(&ConfigValue::Int(8080)));
    assert_eq!(host.evaluated_locations.len(), 3);
}
