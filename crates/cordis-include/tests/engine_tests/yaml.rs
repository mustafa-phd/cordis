use cordis_include::{
    ConfigEngine, LineCounter, LoadReconcileError, MAX_EVAL_DEPTH, ParsedDocument, Utf16Range,
    YamlNode, YamlScalarStyle, dump_yaml, parse_yaml, scan_scalar_utf16, seek, seek_expr,
};
use cordis_spec::{ConfigValue, PathSegment};

use crate::common::{MockNativeHost, raw};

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
