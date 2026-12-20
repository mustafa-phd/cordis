use std::collections::{BTreeMap, HashMap};

use cordis_config_core::{
    apply_journal, apply_patches, decode_wire, diff_group, diff_options, dump_yaml, encode_wire,
    flatten, merge_journal, parse_yaml, plan_isolate, reconcile, route_journal, seek, seek_expr,
    ChangeValue, ConfigEngine, ConfigValue, Conflict, DiagnosticWarning, EntryOwner, GroupAction,
    HostError, IsolatePlan, IsolateSnapshot, IsolateTarget, Journal, JournalRecord,
    LoadReconcileError, ModuleHandle, ParentTarget, PatchOptions, PathSegment, ProviderSnapshot,
    SourceLocation, SpecHostBoundary, Utf16Range, YamlError, GROUP_NAME,
};

fn raw(val: ConfigValue) -> ConfigValue {
    ConfigValue::RawValue(Box::new(val))
}

fn component(id: &str, value: i64) -> ConfigValue {
    ConfigValue::Object(vec![
        ("id".into(), ConfigValue::String(id.into())),
        (
            "name".into(),
            ConfigValue::String("./config-component".into()),
        ),
        (
            "config".into(),
            ConfigValue::Object(vec![
                ("tag".into(), ConfigValue::String(id.into())),
                ("value".into(), ConfigValue::Int(value)),
            ]),
        ),
    ])
}

fn group(id: &str, children: Vec<ConfigValue>) -> ConfigValue {
    ConfigValue::Object(vec![
        ("id".into(), ConfigValue::String(id.into())),
        ("name".into(), ConfigValue::String(GROUP_NAME.into())),
        ("config".into(), raw(ConfigValue::Array(children))),
    ])
}

#[test]
fn yaml_core_schema_ignores_yaml_1_1_extensions() {
    let source = [
        "%YAML 1.1",
        "---",
        "- id: a",
        "  name: ./config-component",
        "  config:",
        "    tag: a",
        "    value: [yes, 0777, 0b101]",
        "    <<: { merged: true }",
        "",
    ]
    .join("\n");

    let doc = parse_yaml(&source);
    assert!(doc.errors.is_empty(), "unexpected errors: {:?}", doc.errors);
    let arr = doc.value.as_array().expect("root should be array");
    let cfg = arr[0].get("config").expect("config should exist");
    assert_eq!(
        cfg.get("value"),
        Some(&ConfigValue::Array(vec![
            ConfigValue::String("yes".into()),
            ConfigValue::Int(777),
            ConfigValue::String("0b101".into()),
        ]))
    );
    assert_eq!(
        cfg.get("<<"),
        Some(&ConfigValue::Object(vec![(
            "merged".into(),
            ConfigValue::Bool(true)
        )]))
    );
}

#[test]
fn yaml_js_and_raw_tags_round_trip() {
    let source = [
        "seq: &seq !!raw",
        "  - 1",
        "  - nested: true",
        "seqAlias: *seq",
        "map: &map !!raw",
        "  a: 1",
        "  b: [2, 3]",
        "mapAlias: *map",
        "expr: !!js \"'#' + 2\"",
        "",
    ]
    .join("\n");

    let doc = parse_yaml(&source);
    assert!(doc.errors.is_empty(), "unexpected errors: {:?}", doc.errors);
    assert_eq!(
        doc.value.get("seq"),
        Some(&raw(ConfigValue::Array(vec![
            ConfigValue::Int(1),
            ConfigValue::Object(vec![("nested".into(), ConfigValue::Bool(true))]),
        ])))
    );
    assert_eq!(doc.value.get("seqAlias"), doc.value.get("seq"));
    assert_eq!(
        doc.value.get("map"),
        Some(&raw(ConfigValue::Object(vec![
            ("a".into(), ConfigValue::Int(1)),
            (
                "b".into(),
                ConfigValue::Array(vec![ConfigValue::Int(2), ConfigValue::Int(3)])
            ),
        ])))
    );
    assert_eq!(doc.value.get("mapAlias"), doc.value.get("map"));
    assert_eq!(
        doc.value.get("expr"),
        Some(&ConfigValue::JsExpr("'#' + 2".into()))
    );

    let dumped = dump_yaml(&ConfigValue::Object(vec![
        ("seq".into(), doc.value.get("seq").unwrap().clone()),
        ("map".into(), doc.value.get("map").unwrap().clone()),
        ("empty".into(), raw(ConfigValue::Null)),
        ("expr".into(), ConfigValue::JsExpr("'#' + 2".into())),
    ]));
    assert!(dumped.contains("seq: !!raw\n"), "dumped:\n{dumped}");
    assert!(dumped.contains("map: !!raw\n"), "dumped:\n{dumped}");
    assert!(dumped.contains("empty: !!raw null"), "dumped:\n{dumped}");
    assert!(
        dumped.contains("expr: !!js \"'#' + 2\""),
        "dumped:\n{dumped}"
    );

    let reparsed = parse_yaml(&dumped);
    assert!(
        reparsed.errors.is_empty(),
        "reparsed errors: {:?}\ndumped:\n{dumped}",
        reparsed.errors
    );
    assert_eq!(reparsed.value.get("seq"), doc.value.get("seq"));
    assert_eq!(reparsed.value.get("map"), doc.value.get("map"));
    // !!raw scalar resolves to raw string, matching RawScalarTag
    assert_eq!(
        reparsed.value.get("empty"),
        Some(&raw(ConfigValue::String("null".into())))
    );
    assert_eq!(
        reparsed.value.get("expr"),
        Some(&ConfigValue::JsExpr("'#' + 2".into()))
    );
}

#[test]
fn yaml_unresolved_aliases_are_reported_in_order() {
    let source = [
        "- id: a",
        "  name: ./schema-component",
        "  config: *missing",
        "- id: b",
        "  name: ./schema-component",
        "  config: *later",
        "- id: c",
        "  name: ./schema-component",
        "  config: &later { port: 80 }",
        "",
    ]
    .join("\n");

    let doc = parse_yaml(&source);
    assert_eq!(doc.errors.len(), 2, "errors: {:?}", doc.errors);
    assert_eq!(doc.errors[0].message, "Unresolved alias: *missing");
    assert_eq!(doc.errors[1].message, "Alias *later must follow its anchor");
}

#[test]
fn seek_and_seek_expr_locate_yaml_and_json_offsets() {
    let yaml_source = [
        "- id: a",
        "  name: ./test-component",
        "  intercept: { x: &x !!js \"1 + foo\" }",
        "- id: b",
        "  name: ./test-component",
        "  disabled: *x",
        "",
    ]
    .join("\n");

    let doc = parse_yaml(&yaml_source);
    assert!(doc.errors.is_empty(), "errors: {:?}", doc.errors);

    // Seek path for entry b's disabled resolves through *x to &x
    let path = vec![PathSegment::Index(1), PathSegment::Key("disabled".into())];
    let expr = "1 + foo";
    let offset_of_foo = expr.find("foo").unwrap();
    let pos = seek_expr(&yaml_source, &doc, &path, expr, offset_of_foo)
        .expect("should locate foo inside aliased !!js expression");
    let (line, col) = doc.lines.line_pos(pos);
    let expected_idx = yaml_source.find("foo").unwrap();
    let (exp_line, exp_col) = doc.lines.line_pos(expected_idx);
    assert_eq!((line, col), (exp_line, exp_col));

    // Also test JSON with __jsExpr and double-quoted escape
    let json_source = r#"[{"id":"a","disabled":{"__jsExpr":"\"hi\" + boom"}}]"#;
    let json_doc = parse_yaml(json_source);
    assert!(json_doc.errors.is_empty(), "errors: {:?}", json_doc.errors);
    let jpath = vec![PathSegment::Index(0), PathSegment::Key("disabled".into())];
    let jexpr = "\"hi\" + boom";
    let boom_off = jexpr.find("boom").unwrap();
    let jpos = seek_expr(json_source, &json_doc, &jpath, jexpr, boom_off)
        .expect("should locate boom inside JSON __jsExpr");
    assert_eq!(jpos, json_source.find("boom").unwrap());

    // Seek a scalar value
    let id_range = seek(
        &doc,
        &[PathSegment::Index(0), PathSegment::Key("id".into())],
    )
    .expect("should find id");
    assert_eq!(doc.lines.line_pos(id_range.start), (1, 7));
}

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
                ChangeValue::Set(ConfigValue::Object(vec![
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
fn apply_patches_and_route_journal_handle_reindexing_and_ownership() {
    // 1. Creating a patch-referenced group enables a waiting patch insert targeting that group
    let data1: Vec<ConfigValue> = vec![];
    let patches1 = vec![PatchOptions {
        id: Some("g".into()),
        insert: Some(vec![component("inserted", 1)]),
        name: None,
        overrides: vec![],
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
                ChangeValue::Set(ConfigValue::Object(vec![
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
        overrides: vec![],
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
                ChangeValue::Set(ConfigValue::Object(vec![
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
            overrides: vec![("disabled".into(), ConfigValue::Bool(true))],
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
                ChangeValue::Set(ConfigValue::Object(vec![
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

/// Pure-Rust mock host (no Node.js / V8) verifying `SpecHostBoundary` end-to-end.
struct MockNativeHost {
    env: HashMap<String, ConfigValue>,
    registered_modules: HashMap<String, String>,
    applied_actions: Vec<GroupAction>,
    applied_isolates: Vec<IsolatePlan>,
    warnings: Vec<DiagnosticWarning>,
    evaluated_locations: Vec<Option<SourceLocation>>,
    fail_group_actions: Option<HostError>,
}

impl MockNativeHost {
    fn new() -> Self {
        let mut env = HashMap::new();
        env.insert("port".into(), ConfigValue::Int(8080));
        let mut registered_modules = HashMap::new();
        registered_modules.insert("./http".into(), "native::http::Server".into());
        Self {
            env,
            registered_modules,
            applied_actions: Vec::new(),
            applied_isolates: Vec::new(),
            warnings: Vec::new(),
            evaluated_locations: Vec::new(),
            fail_group_actions: None,
        }
    }
}

impl SpecHostBoundary for MockNativeHost {
    fn evaluate_expr(
        &mut self,
        expr: &str,
        _path: &[PathSegment],
        location: Option<&SourceLocation>,
    ) -> Result<ConfigValue, HostError> {
        self.evaluated_locations.push(location.cloned());
        if let Some(val) = self.env.get(expr.trim()) {
            Ok(val.clone())
        } else {
            let mut err = HostError::new("EVAL_ERROR", format!("unknown symbol `{expr}`"));
            if let Some(loc) = location {
                err = err.with_location(loc.clone());
            }
            Err(err)
        }
    }

    fn import_module(
        &mut self,
        specifier: &str,
        _base_url: Option<&str>,
    ) -> Result<ModuleHandle, HostError> {
        self.registered_modules
            .get(specifier)
            .map(|resolved| ModuleHandle {
                id: specifier.to_string(),
                resolved_specifier: resolved.clone(),
            })
            .ok_or_else(|| HostError::new("MODULE_NOT_FOUND", format!("missing {specifier}")))
    }

    fn apply_group_actions(&mut self, actions: &[GroupAction]) -> Result<(), HostError> {
        if let Some(ref err) = self.fail_group_actions {
            return Err(err.clone());
        }
        self.applied_actions.extend(actions.iter().cloned());
        Ok(())
    }

    fn apply_isolate_plan(&mut self, plan: &IsolatePlan) -> Result<(), HostError> {
        self.applied_isolates.push(plan.clone());
        Ok(())
    }

    fn report_warning(&mut self, warning: &DiagnosticWarning) {
        self.warnings.push(warning.clone());
    }
}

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
        Some(&ConfigValue::Object(vec![(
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
        overrides: vec![("disabled".into(), ConfigValue::Bool(false))],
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
                ChangeValue::Set(ConfigValue::Object(vec![(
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
fn apply_patches_name_mismatch_reports_expected_before_actual() {
    let res = apply_patches(
        &[component("a", 1)],
        &[PatchOptions {
            id: Some("a".into()),
            insert: None,
            name: Some("wrong-name".into()),
            overrides: vec![("disabled".into(), ConfigValue::Bool(true))],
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
fn load_reconcile_error_postcard_roundtrip() {
    let host_err = LoadReconcileError::Host(HostError::new("APPLY_ERR", "boom").with_location(
        SourceLocation {
            filename: "cordis.yml".into(),
            line: 3,
            column: 5,
        },
    ));
    let host_bytes = encode_wire(&host_err).expect("encode host error");
    let decoded_host: LoadReconcileError = decode_wire(&host_bytes).expect("decode host error");
    assert_eq!(decoded_host, host_err);

    let yaml_err = LoadReconcileError::Yaml(vec![YamlError {
        message: "bad yaml".into(),
        range: Utf16Range { start: 0, end: 4 },
    }]);
    let yaml_bytes = encode_wire(&yaml_err).expect("encode yaml error");
    let decoded_yaml: LoadReconcileError = decode_wire(&yaml_bytes).expect("decode yaml error");
    assert_eq!(decoded_yaml, yaml_err);
}
