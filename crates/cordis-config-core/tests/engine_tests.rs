use std::collections::{BTreeMap, HashMap};

use cordis_config_core::{
    ChangeValue, ConfigEngine, ConfigValue, Conflict, DiagnosticWarning, EmbeddedKey, EntryOwner,
    GROUP_NAME, GroupAction, HostError, IsolatePlan, IsolateSnapshot, IsolateTarget, Journal,
    JournalRecord, LineCounter, LoadReconcileError, MAX_EVAL_DEPTH, ModuleHandle, OverrideIndex,
    ParentTarget, ParsedDocument, PatchOptions, PathSegment, ProviderSnapshot, SourceLocation,
    SpecHostBoundary, Utf16Range, YamlError, YamlNode, YamlScalarStyle, apply_journal,
    apply_patches, decode_wire, diff_group, diff_options, dump_yaml, encode_wire, flatten,
    merge_journal, parse_yaml, plan_isolate, reconcile, route_journal, scan_scalar_utf16, seek,
    seek_expr,
};

fn raw(val: ConfigValue) -> ConfigValue {
    ConfigValue::RawValue(Box::new(val))
}

fn component(id: &str, value: i64) -> ConfigValue {
    ConfigValue::object(vec![
        ("id".into(), ConfigValue::String(id.into())),
        (
            "name".into(),
            ConfigValue::String("./config-component".into()),
        ),
        (
            "config".into(),
            ConfigValue::object(vec![
                ("tag".into(), ConfigValue::String(id.into())),
                ("value".into(), ConfigValue::Int(value)),
            ]),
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
        Some(&ConfigValue::object(vec![(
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
            ConfigValue::object(vec![("nested".into(), ConfigValue::Bool(true))]),
        ])))
    );
    assert_eq!(doc.value.get("seqAlias"), doc.value.get("seq"));
    assert_eq!(
        doc.value.get("map"),
        Some(&raw(ConfigValue::object(vec![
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

    let dumped = dump_yaml(&ConfigValue::object(vec![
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
fn yaml_unknown_tags_on_scalar_sequence_and_mapping_report_messages_and_ranges() {
    let source = [
        "emoji: 😀",
        "scalarPlain: !custom hello",
        "scalarQuoted: !!unknown \"hi\"",
        "seq: !badseq [1, 2]",
        "map: !badmap { a: 1 }",
        "",
    ]
    .join("\n");

    let utf16_offset = |needle: &str| {
        let byte_idx = source.find(needle).expect("needle should exist in source");
        source[..byte_idx].encode_utf16().count()
    };

    let doc = parse_yaml(&source);
    assert_eq!(doc.errors.len(), 4, "errors: {:?}", doc.errors);

    // 1. Plain scalar with unknown primary tag
    let plain_start = utf16_offset("hello");
    assert_eq!(doc.errors[0].message, "Unresolved tag: !custom");
    assert_eq!(
        doc.errors[0].range,
        Utf16Range {
            start: plain_start,
            end: plain_start + "hello".encode_utf16().count(),
        }
    );
    assert_eq!(doc.errors[0].filename, None);
    assert_eq!(doc.errors[0].line, Some(2));
    assert_eq!(doc.errors[0].column, Some(22));
    assert_eq!(
        doc.errors[0].code_frame.as_deref(),
        Some(
            "1 | emoji: 😀\n2 | scalarPlain: !custom hello\n  |                      ^\n3 | scalarQuoted: !!unknown \"hi\""
        )
    );

    // 2. Quoted scalar with unknown secondary tag preserves normalized quote range
    let quoted_start = utf16_offset("\"hi\"");
    assert_eq!(
        doc.errors[1].message,
        "Unresolved tag: tag:yaml.org,2002:unknown"
    );
    assert_eq!(
        doc.errors[1].range,
        Utf16Range {
            start: quoted_start,
            end: quoted_start + "\"hi\"".encode_utf16().count(),
        }
    );
    assert_eq!(doc.errors[1].line, Some(3));
    assert_eq!(doc.errors[1].column, Some(25));
    assert!(
        doc.errors[1]
            .code_frame
            .as_deref()
            .is_some_and(|f| f.contains("3 | scalarQuoted: !!unknown \"hi\"") && f.contains('^'))
    );

    // 3. Sequence with unknown tag uses container event UTF-16 range
    let seq_start = utf16_offset("[1, 2]");
    assert_eq!(doc.errors[2].message, "Unresolved tag: !badseq");
    assert_eq!(
        doc.errors[2].range,
        Utf16Range {
            start: seq_start,
            end: seq_start + 1,
        }
    );
    assert_eq!(doc.errors[2].line, Some(4));
    assert_eq!(doc.errors[2].column, Some(14));
    assert!(
        doc.errors[2]
            .code_frame
            .as_deref()
            .is_some_and(|f| f.contains("4 | seq: !badseq [1, 2]") && f.contains('^'))
    );

    // 4. Mapping with unknown tag uses container event UTF-16 range (`{ ` span from saphyr-parser)
    let map_start = utf16_offset("{ a: 1 }");
    assert_eq!(doc.errors[3].message, "Unresolved tag: !badmap");
    assert_eq!(
        doc.errors[3].range,
        Utf16Range {
            start: map_start,
            end: map_start + "{ ".encode_utf16().count(),
        }
    );
    assert_eq!(doc.errors[3].line, Some(5));
    assert_eq!(doc.errors[3].column, Some(14));
    assert!(
        doc.errors[3]
            .code_frame
            .as_deref()
            .is_some_and(|f| f.contains("5 | map: !badmap { a: 1 }") && f.contains('^'))
    );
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
                ChangeValue::Set(ConfigValue::object(vec![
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
                ChangeValue::Set(ConfigValue::object(vec![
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

    let yaml_err = LoadReconcileError::Yaml(vec![
        YamlError {
            message: "bad yaml".into(),
            range: Utf16Range { start: 0, end: 4 },
            filename: Some("cordis.yml".into()),
            line: Some(2),
            column: Some(5),
            code_frame: Some("1 | a: 1\n2 | b: [bad\n  |     ^".into()),
        },
        YamlError::new(
            "plain error without location",
            Utf16Range { start: 0, end: 0 },
        ),
    ]);
    let yaml_bytes = encode_wire(&yaml_err).expect("encode yaml error");
    let decoded_yaml: LoadReconcileError = decode_wire(&yaml_bytes).expect("decode yaml error");
    assert_eq!(decoded_yaml, yaml_err);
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
fn override_index_preserves_order_and_updates_shifted_slots() {
    let mut patch = PatchOptions {
        id: Some("a".into()),
        insert: None,
        name: None,
        overrides: vec![
            ("k1".into(), ConfigValue::Int(1)),
            ("k2".into(), ConfigValue::Int(2)),
            ("k3".into(), ConfigValue::Int(3)),
        ],
    };
    let mut idx = OverrideIndex::from_patch(&patch);
    assert!(idx.contains_key("k2"));
    assert_eq!(idx.get(&patch, "k2"), Some(&ConfigValue::Int(2)));

    idx.set(&mut patch, "k2", ConfigValue::Int(20));
    idx.set(&mut patch, "k4", ConfigValue::Int(4));
    assert_eq!(
        patch
            .overrides
            .iter()
            .map(|(k, _)| k.as_str())
            .collect::<Vec<_>>(),
        vec!["k1", "k2", "k3", "k4"]
    );

    assert_eq!(idx.remove(&mut patch, "k2"), Some(ConfigValue::Int(20)));
    assert!(!idx.contains_key("k2"));
    assert_eq!(idx.get(&patch, "k3"), Some(&ConfigValue::Int(3)));
    assert_eq!(idx.get(&patch, "k4"), Some(&ConfigValue::Int(4)));
    if let Some(v) = idx.get_mut(&mut patch, "k4") {
        *v = ConfigValue::Int(40);
    }
    assert_eq!(patch.get_override("k4"), Some(&ConfigValue::Int(40)));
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

#[test]
fn apply_patches_nested_insert_and_config_override_indexing() {
    let data = vec![group(
        "outer",
        vec![group("inner", vec![component("old", 1)])],
    )];
    let patches = vec![
        // Insert into nested group `inner`.
        PatchOptions {
            id: Some("inner".into()),
            insert: Some(vec![component("added", 2)]),
            name: None,
            overrides: vec![],
        },
        // Override the just-inserted entry.
        PatchOptions {
            id: Some("added".into()),
            insert: None,
            name: None,
            overrides: vec![("disabled".into(), ConfigValue::Bool(true))],
        },
        // Replace `inner`'s config with a new embedded member list.
        PatchOptions {
            id: Some("inner".into()),
            insert: None,
            name: None,
            overrides: vec![(
                "config".into(),
                raw(ConfigValue::Array(vec![component("fresh", 10)])),
            )],
        },
        // Patch the unmounted `old` entry -> should warn not found.
        PatchOptions {
            id: Some("old".into()),
            insert: None,
            name: None,
            overrides: vec![("disabled".into(), ConfigValue::Bool(true))],
        },
        // Patch the newly mounted `fresh` entry -> should succeed.
        PatchOptions {
            id: Some("fresh".into()),
            insert: None,
            name: None,
            overrides: vec![("disabled".into(), ConfigValue::Bool(false))],
        },
    ];

    let res = apply_patches(&data, &patches);
    assert_eq!(
        res.warnings,
        vec![DiagnosticWarning::new(
            "patch: entry %C not found",
            vec!["old".into()],
        )]
    );
    assert_eq!(
        res.index.entry(Some("fresh")),
        EntryOwner::Embedded {
            index: 2,
            key: EmbeddedKey::Config,
        }
    );
    assert_eq!(
        res.index.key("fresh", "disabled"),
        EntryOwner::Patch { index: 4 }
    );
    assert_eq!(res.index.owners.get("old"), None);
    assert_eq!(res.index.owners.get("added"), None);
}

#[test]
fn route_journal_embedded_edits_and_conditional_reindex_triggers() {
    // 1. Patch-owned `config` raw array replacement triggers reindex so a subsequent edit
    //    to a newly added member routes into the patch's config override.
    let data = vec![
        group("g", vec![component("orig", 1)]),
        component("plain", 5),
    ];
    let patches = vec![
        PatchOptions {
            id: Some("g".into()),
            insert: None,
            name: None,
            overrides: vec![(
                "config".into(),
                raw(ConfigValue::Array(vec![component("emb", 1)])),
            )],
        },
        // Patch guarded by name "./special" on `plain` (initially skipped because plain has "./config-component").
        PatchOptions {
            id: Some("plain".into()),
            insert: None,
            name: Some("./special".into()),
            overrides: vec![("disabled".into(), ConfigValue::Bool(true))],
        },
    ];

    let mut journal = Journal::new();
    // Replace patch-owned `g.config` with a new member `emb2`.
    merge_journal(
        &mut journal,
        "g",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: None,
            changes: vec![(
                "config".into(),
                ChangeValue::Set(raw(ConfigValue::Array(vec![component("emb2", 1)]))),
            )],
        },
    );
    // Edit `emb2`: requires reindex after patch-owned config change.
    merge_journal(
        &mut journal,
        "emb2",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: None,
            changes: vec![("disabled".into(), ChangeValue::Set(ConfigValue::Bool(true)))],
        },
    );
    let res = route_journal(&journal, &data, &patches);
    assert!(res.patched);
    assert!(res.warnings.is_empty());
    let emb_config = match res.patches[0].get_override("config") {
        Some(ConfigValue::RawValue(inner)) => inner.as_array().expect("raw array"),
        other => panic!("expected raw array config, got {other:?}"),
    };
    assert_eq!(emb_config.len(), 1);
    assert_eq!(emb_config[0].spec_id(), Some("emb2"));
    assert_eq!(
        emb_config[0].get("disabled"),
        Some(&ConfigValue::Bool(true))
    );

    // 2. Changing `name` on a patch-referenced entry from a component to a group triggers
    //    reindex so a waiting patch targeting that group applies and its embedded child can be edited.
    let data2 = vec![component("target", 1)];
    let patches2 = vec![PatchOptions {
        id: Some("target".into()),
        insert: Some(vec![component("waiting", 1)]),
        name: None,
        overrides: vec![],
    }];
    let mut journal2 = Journal::new();
    merge_journal(
        &mut journal2,
        "target",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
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
        &mut journal2,
        "waiting",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: None,
            changes: vec![("disabled".into(), ChangeValue::Set(ConfigValue::Bool(true)))],
        },
    );
    let res2 = route_journal(&journal2, &data2, &patches2);
    assert!(res2.patched);
    assert!(res2.warnings.is_empty());
    assert_eq!(
        res2.patches[0].insert.as_ref().unwrap()[0].get("disabled"),
        Some(&ConfigValue::Bool(true))
    );

    // 3. Non-patch-touching file edits should keep `patched == false` and update `data` cleanly.
    let file_data = vec![
        group("fg1", vec![component("f1", 1)]),
        group("fg2", vec![]),
        component("f2", 2),
    ];
    let unrelated_patches = vec![PatchOptions {
        id: Some("other".into()),
        insert: None,
        name: None,
        overrides: vec![("disabled".into(), ConfigValue::Bool(true))],
    }];
    let mut file_journal = Journal::new();
    merge_journal(
        &mut file_journal,
        "f1",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Group("fg2".into()),
            position: Some(0),
            changes: vec![("disabled".into(), ChangeValue::Set(ConfigValue::Bool(true)))],
        },
    );
    merge_journal(
        &mut file_journal,
        "f3",
        JournalRecord::Upsert {
            created: true,
            parent: ParentTarget::Group("fg1".into()),
            position: None,
            changes: vec![(
                "name".into(),
                ChangeValue::Set(ConfigValue::String("./config-component".into())),
            )],
        },
    );
    merge_journal(&mut file_journal, "f2", JournalRecord::Remove);

    let file_res = route_journal(&file_journal, &file_data, &unrelated_patches);
    assert!(!file_res.patched);
    assert!(file_res.warnings.is_empty());
    assert_eq!(file_res.data.len(), 2);
    assert_eq!(
        file_res.data[0].group_members().unwrap()[0].spec_id(),
        Some("f3")
    );
    assert_eq!(
        file_res.data[1].group_members().unwrap()[0].spec_id(),
        Some("f1")
    );
    assert_eq!(
        file_res.data[1].group_members().unwrap()[0].get("disabled"),
        Some(&ConfigValue::Bool(true))
    );
}

#[test]
fn yaml_quoted_scalars_with_multibyte_utf8_and_surrogate_pairs() {
    let source = [
        "prefix: \"café 中文 😀🚀\"",
        "dq_expr: !!js \"'😀' + target_dq\"",
        "sq_expr: !!js '''🚀'' + target_sq'",
        "escaped: !!js \"\\\"hi\\\" + \\u0066oo\"",
        "",
    ]
    .join("\n");

    let utf16_of = |needle: &str| {
        let byte_idx = source.find(needle).expect("needle should exist");
        source[..byte_idx].encode_utf16().count()
    };

    let doc = parse_yaml(&source);
    assert!(doc.errors.is_empty(), "errors: {:?}", doc.errors);

    // Double-quoted scalar with multi-byte UTF-8 and surrogate pairs
    let prefix_range = seek(&doc, &[PathSegment::Key("prefix".into())]).expect("prefix range");
    let prefix_token = "\"café 中文 😀🚀\"";
    let expected_prefix_start = utf16_of(prefix_token);
    assert_eq!(
        prefix_range,
        Utf16Range {
            start: expected_prefix_start,
            end: expected_prefix_start + prefix_token.encode_utf16().count(),
        }
    );

    // seek_expr inside double-quoted scalar after a surrogate pair
    let dq_expr = "'😀' + target_dq";
    let dq_offset = dq_expr[..dq_expr.find("target_dq").unwrap()]
        .encode_utf16()
        .count();
    let dq_pos = seek_expr(
        &source,
        &doc,
        &[PathSegment::Key("dq_expr".into())],
        dq_expr,
        dq_offset,
    )
    .expect("should locate target_dq");
    assert_eq!(dq_pos, utf16_of("target_dq"));

    // seek_expr inside single-quoted scalar with doubled quotes and surrogate pair
    let sq_expr = "'🚀' + target_sq";
    let sq_offset = sq_expr[..sq_expr.find("target_sq").unwrap()]
        .encode_utf16()
        .count();
    let sq_pos = seek_expr(
        &source,
        &doc,
        &[PathSegment::Key("sq_expr".into())],
        sq_expr,
        sq_offset,
    )
    .expect("should locate target_sq");
    assert_eq!(sq_pos, utf16_of("target_sq"));

    // seek_expr with double-quoted escapes including \u0066 ('f')
    let esc_expr = "\"hi\" + foo";
    let esc_offset = esc_expr[..esc_expr.find("foo").unwrap()]
        .encode_utf16()
        .count();
    let esc_pos = seek_expr(
        &source,
        &doc,
        &[PathSegment::Key("escaped".into())],
        esc_expr,
        esc_offset,
    )
    .expect("should locate escaped foo");
    assert_eq!(esc_pos, utf16_of("\\u0066oo"));

    // Edge cases for scan_scalar_utf16: clamping out-of-bounds and mid-surrogate ranges
    let emoji_str = "😀abc";
    assert_eq!(
        scan_scalar_utf16(
            emoji_str,
            Utf16Range { start: 1, end: 4 },
            YamlScalarStyle::Plain
        ),
        vec![1, 2, 3]
    );
    assert_eq!(
        scan_scalar_utf16(
            emoji_str,
            Utf16Range { start: 2, end: 99 },
            YamlScalarStyle::Plain
        ),
        vec![2, 3, 4]
    );
    assert!(
        scan_scalar_utf16(
            emoji_str,
            Utf16Range {
                start: 50,
                end: 100
            },
            YamlScalarStyle::Plain
        )
        .is_empty()
    );
    assert!(
        scan_scalar_utf16("", Utf16Range { start: 0, end: 5 }, YamlScalarStyle::Plain).is_empty()
    );
}

#[test]
fn yaml_block_scalars_and_anchors_aliases_seek_and_cycle_guard() {
    let source = [
        "base: &base",
        "  nested:",
        "    - &item !!js |",
        "      const a = 1;",
        "      a + block_lit",
        "folded: !!js >",
        "  1 +",
        "  block_fold",
        "alias_map: *base",
        "alias_item: *item",
        "",
    ]
    .join("\n");

    let utf16_of = |needle: &str| {
        let byte_idx = source.find(needle).expect("needle should exist");
        source[..byte_idx].encode_utf16().count()
    };

    let doc = parse_yaml(&source);
    assert!(doc.errors.is_empty(), "errors: {:?}", doc.errors);

    // Block literal via direct path and via both map and scalar aliases
    let lit_expr = "const a = 1;\na + block_lit\n";
    let lit_off = lit_expr.find("block_lit").unwrap();
    let direct_pos = seek_expr(
        &source,
        &doc,
        &[
            PathSegment::Key("base".into()),
            PathSegment::Key("nested".into()),
            PathSegment::Index(0),
        ],
        lit_expr,
        lit_off,
    )
    .expect("direct block literal");
    assert_eq!(direct_pos, utf16_of("block_lit"));

    let alias_map_pos = seek_expr(
        &source,
        &doc,
        &[
            PathSegment::Key("alias_map".into()),
            PathSegment::Key("nested".into()),
            PathSegment::Index(0),
        ],
        lit_expr,
        lit_off,
    )
    .expect("aliased map block literal");
    assert_eq!(alias_map_pos, direct_pos);

    let alias_item_pos = seek_expr(
        &source,
        &doc,
        &[PathSegment::Key("alias_item".into())],
        lit_expr,
        lit_off,
    )
    .expect("aliased item block literal");
    assert_eq!(alias_item_pos, direct_pos);

    // Block folded scalar
    let fold_expr = "1 + block_fold\n";
    let fold_off = fold_expr.find("block_fold").unwrap();
    let fold_pos = seek_expr(
        &source,
        &doc,
        &[PathSegment::Key("folded".into())],
        fold_expr,
        fold_off,
    )
    .expect("block folded");
    assert_eq!(fold_pos, utf16_of("block_fold"));

    // 64-hop alias cycle guard: a synthetic cyclic alias must terminate cleanly
    let cyclic_doc = ParsedDocument {
        root: Some(YamlNode::Map {
            entries: vec![(
                YamlNode::Scalar {
                    value: ConfigValue::String("loop".into()),
                    raw_text: "loop".into(),
                    style: YamlScalarStyle::Plain,
                    anchor: None,
                    range: Utf16Range { start: 0, end: 4 },
                },
                YamlNode::Seq {
                    items: vec![YamlNode::Alias {
                        name: "self_cycle".into(),
                        range: Utf16Range { start: 6, end: 17 },
                    }],
                    raw: false,
                    anchor: Some("self_cycle".into()),
                    range: Utf16Range { start: 5, end: 18 },
                },
            )],
            key_index: Default::default(),
            raw: false,
            anchor: None,
            range: Utf16Range { start: 0, end: 18 },
        }),
        value: ConfigValue::Null,
        lines: LineCounter::new(""),
        errors: Vec::new(),
    };
    let cyclic_range = seek(
        &cyclic_doc,
        &[
            PathSegment::Key("loop".into()),
            PathSegment::Index(0),
            PathSegment::Index(0),
        ],
    );
    assert!(cyclic_range.is_some());
}

fn build_six_level_alias_bomb() -> String {
    let mut lines = vec!["a: &a [x, x, x, x, x, x, x, x, x, x]".to_string()];
    let names = ['a', 'b', 'c', 'd', 'e', 'f'];
    for i in 1..names.len() {
        let prev = names[i - 1];
        let cur = names[i];
        let refs = std::iter::repeat_n(format!("*{prev}"), 10)
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(format!("{cur}: &{cur} [{refs}]"));
    }
    lines.join("\n") + "\n"
}

#[test]
fn yaml_alias_bomb_aborts_with_node_budget_error() {
    let bomb = build_six_level_alias_bomb();
    assert!(bomb.len() < 300, "bomb payload len = {}", bomb.len());

    let doc = parse_yaml(&bomb);
    assert!(
        !doc.errors.is_empty(),
        "expected node budget error for 6-level alias bomb"
    );
    assert!(
        doc.errors[0].message.contains("node budget"),
        "unexpected error message: {:?}",
        doc.errors[0]
    );
    assert!(
        doc.errors[0].range.start < doc.errors[0].range.end,
        "expected non-empty offending range: {:?}",
        doc.errors[0].range
    );
    assert_eq!(doc.value, ConfigValue::Null);

    // ConfigEngine::load_and_reconcile must also reject the alias bomb via doc.errors.
    let mut host = MockNativeHost::new();
    let mut engine = ConfigEngine::new("bomb.yml");
    let err = engine
        .load_and_reconcile(&bomb, &mut host)
        .expect_err("ConfigEngine should reject alias bomb");
    assert!(
        matches!(err, LoadReconcileError::Yaml(ref errs) if !errs.is_empty()),
        "expected Yaml error, got: {err:?}"
    );
}

#[test]
fn yaml_deep_nesting_exceeding_max_eval_depth_returns_error() {
    // 1. Deeply nested sequence without aliases (> MAX_EVAL_DEPTH)
    let over = MAX_EVAL_DEPTH + 1;
    let deep_seq = format!("{}1{}", "[".repeat(over), "]".repeat(over));
    let seq_doc = parse_yaml(&deep_seq);
    assert!(
        !seq_doc.errors.is_empty(),
        "expected depth error for {over}-level nested sequence"
    );
    assert_eq!(seq_doc.value, ConfigValue::Null);

    // 2. Deeply nested mapping without aliases (> MAX_EVAL_DEPTH)
    let deep_map = format!("{}1{}", "{a: ".repeat(over), "}".repeat(over));
    let map_doc = parse_yaml(&deep_map);
    assert!(
        !map_doc.errors.is_empty(),
        "expected depth error for {over}-level nested mapping"
    );
    assert_eq!(map_doc.value, ConfigValue::Null);

    // 3. Deeply nested sequence with anchor and alias (> MAX_EVAL_DEPTH)
    let deep_alias = format!(
        "base: &base [1, 2]\ndeep: {}*base{}",
        "[".repeat(MAX_EVAL_DEPTH),
        "]".repeat(MAX_EVAL_DEPTH)
    );
    let alias_doc = parse_yaml(&deep_alias);
    assert!(
        !alias_doc.errors.is_empty(),
        "expected depth error for deeply nested container with alias"
    );
    assert_eq!(alias_doc.value, ConfigValue::Null);

    // 4. Nesting right at MAX_EVAL_DEPTH succeeds cleanly
    let ok_seq = format!(
        "{}1{}",
        "[".repeat(MAX_EVAL_DEPTH),
        "]".repeat(MAX_EVAL_DEPTH)
    );
    let ok_doc = parse_yaml(&ok_seq);
    assert!(
        ok_doc.errors.is_empty(),
        "unexpected errors at MAX_EVAL_DEPTH: {:?}",
        ok_doc.errors
    );
    assert_ne!(ok_doc.value, ConfigValue::Null);
}

#[test]
fn yaml_valid_anchors_and_aliases_within_budget_parse_normally() {
    let source = [
        "defaults: &defaults",
        "  host: 127.0.0.1",
        "  ports: &ports [80, 443]",
        "services:",
        "  - name: web",
        "    config: *defaults",
        "  - name: api",
        "    config: *defaults",
        "    extra_ports: *ports",
        "",
    ]
    .join("\n");

    let doc = parse_yaml(&source);
    assert!(doc.errors.is_empty(), "unexpected errors: {:?}", doc.errors);

    let defaults = doc.value.get("defaults").expect("defaults should exist");
    let services = doc
        .value
        .get("services")
        .and_then(ConfigValue::as_array)
        .expect("services should be array");
    assert_eq!(services.len(), 2);
    assert_eq!(services[0].get("config"), Some(defaults));
    assert_eq!(services[1].get("config"), Some(defaults));
    assert_eq!(
        services[1].get("extra_ports"),
        Some(&ConfigValue::Array(vec![
            ConfigValue::Int(80),
            ConfigValue::Int(443),
        ]))
    );
}

#[test]
fn load_and_reconcile_single_syntax_error_includes_location_and_code_frame() {
    let source = ["- id: a", "  name: [unclosed", "  extra: true", ""].join("\n");
    let mut engine = ConfigEngine::new("cordis.yml");
    let mut host = MockNativeHost::new();

    let err = engine
        .load_and_reconcile(&source, &mut host)
        .expect_err("syntax error should fail");
    let rendered = err.to_string();
    assert!(
        rendered.starts_with("cordis.yml:"),
        "expected filename prefix, got:\n{rendered}"
    );
    assert!(
        rendered.contains("2 |   name: [unclosed"),
        "expected offending line in code frame, got:\n{rendered}"
    );
    assert!(
        rendered.contains('^'),
        "expected caret pointer in code frame, got:\n{rendered}"
    );
    assert!(
        !rendered.starts_with("Found "),
        "single error should not print multi-error header, got:\n{rendered}"
    );

    if let LoadReconcileError::Yaml(errs) = err {
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].filename.as_deref(), Some("cordis.yml"));
        assert!(errs[0].line.is_some());
        assert!(errs[0].column.is_some());
        assert!(errs[0].code_frame.is_some());
    } else {
        panic!("expected LoadReconcileError::Yaml");
    }
}

#[test]
fn load_and_reconcile_multiple_errors_renders_summary_header_and_all_frames() {
    let source = [
        "- id: a",
        "  one: !badone foo",
        "  two: !badtwo bar",
        "- id: b",
        "  ref: *missing",
        "",
    ]
    .join("\n");
    let mut engine = ConfigEngine::new("config/cordis.yml");
    let mut host = MockNativeHost::new();

    let err = engine
        .load_and_reconcile(&source, &mut host)
        .expect_err("multiple YAML errors should fail");
    let rendered = err.to_string();
    assert!(
        rendered.starts_with("Found 3 YAML errors:\nconfig/cordis.yml:2:16:"),
        "expected summary header and first error location, got:\n{rendered}"
    );
    assert!(
        rendered.contains("Unresolved tag: !badone"),
        "missing first error:\n{rendered}"
    );
    assert!(
        rendered.contains("Unresolved tag: !badtwo"),
        "missing second error:\n{rendered}"
    );
    assert!(
        rendered.contains("config/cordis.yml:3:16:"),
        "missing second error location:\n{rendered}"
    );
    assert!(
        rendered.contains("config/cordis.yml:5:8: Unresolved alias: *missing"),
        "missing third error (unresolved alias):\n{rendered}"
    );
    assert!(
        rendered.contains("2 |   one: !badone foo"),
        "missing first code frame:\n{rendered}"
    );
    assert!(
        rendered.contains("3 |   two: !badtwo bar"),
        "missing second code frame:\n{rendered}"
    );
    assert!(
        rendered.contains("5 |   ref: *missing"),
        "missing third code frame:\n{rendered}"
    );
}

#[test]
fn load_and_reconcile_non_array_root_includes_location_and_code_frame() {
    let source = ["name: not-an-array", "enabled: true", ""].join("\n");
    let mut engine = ConfigEngine::new("cordis.yml");
    let mut host = MockNativeHost::new();

    let err = engine
        .load_and_reconcile(&source, &mut host)
        .expect_err("non-array root should fail");
    let rendered = err.to_string();
    assert_eq!(
        rendered,
        [
            "cordis.yml:1:1: config file must be a top-level array",
            "1 | name: not-an-array",
            "  | ^",
            "2 | enabled: true",
        ]
        .join("\n")
    );
}

#[test]
fn load_and_reconcile_empty_file_does_not_panic_and_clamps_location() {
    let mut engine = ConfigEngine::new("empty.yml");
    let mut host = MockNativeHost::new();

    let err = engine
        .load_and_reconcile("", &mut host)
        .expect_err("empty file is not an array");
    let rendered = err.to_string();
    assert_eq!(
        rendered,
        [
            "empty.yml:1:1: config file must be a top-level array",
            "1 |",
            "  | ^",
        ]
        .join("\n")
    );
}

#[test]
fn load_and_reconcile_crlf_and_utf16_surrogate_pair_column_alignment() {
    let source = "- id: a\r\n  label: \"🚀\" !badtag val\r\n  next: 1\r\n";
    let mut engine = ConfigEngine::new("emoji.yml");
    let mut host = MockNativeHost::new();

    let err = engine
        .load_and_reconcile(source, &mut host)
        .expect_err("unknown tag should fail");
    let rendered = err.to_string();
    assert!(
        !rendered.contains('\r'),
        "CRLF carriage returns should be stripped from code frame:\n{rendered:?}"
    );
    assert!(
        rendered.contains("2 |   label: \"🚀\" !badtag val"),
        "expected CRLF-stripped source line:\n{rendered}"
    );
    // In `  label: "🚀" !badtag val`:
    //   2 spaces + `label: "` (8) + `🚀` (2 UTF-16) + `" ` (2) = 14 -> 1-based col 15 at `!`
    assert!(
        rendered.starts_with("emoji.yml:2:15:"),
        "expected UTF-16 column 15:\n{rendered}"
    );
    assert!(
        rendered.contains("  |               ^"),
        "expected caret aligned to UTF-16 column 15:\n{rendered}"
    );
}

#[test]
fn load_reconcile_error_display_falls_back_to_plain_message_when_optional_fields_none() {
    let err = LoadReconcileError::Yaml(vec![YamlError::new(
        "plain diagnostic message",
        Utf16Range { start: 0, end: 0 },
    )]);
    assert_eq!(err.to_string(), "plain diagnostic message");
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
