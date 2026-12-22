use std::collections::HashMap;

use cordis_include::yaml::{
    AnchorIndex, EvalBudget, LineCounter, MAX_EVAL_DEPTH, OffsetIndex, ParsedDocument, Utf16Range,
    YamlNode, YamlScalarStyle, build_anchor_map, dump_yaml, dump_yaml_array, eval_node,
    locate_and_format_code_frame, parse_yaml, parse_yaml_with_offsets, seek, seek_expr,
    seek_expr_indexed, seek_indexed, unresolved_aliases,
};
use cordis_spec::value::{ConfigValue, PathSegment};

fn nested_seq_ast(depth: usize) -> YamlNode {
    let mut node = YamlNode::Scalar {
        value: ConfigValue::Int(1),
        raw_text: "1".into(),
        style: YamlScalarStyle::Plain,
        anchor: None,
        range: Utf16Range { start: 0, end: 1 },
    };
    for level in 0..depth {
        node = YamlNode::Seq {
            items: vec![node],
            raw: false,
            anchor: None,
            range: Utf16Range {
                start: level,
                end: level + 1,
            },
        };
    }
    node
}

#[test]
fn eval_node_enforces_exact_max_eval_depth_boundary() {
    let ok_root = nested_seq_ast(MAX_EVAL_DEPTH);
    let mut anchors = HashMap::new();
    let mut budget = EvalBudget::new();
    let (_, count) = eval_node(&ok_root, Some(&mut anchors), &mut budget)
        .expect("nesting at MAX_EVAL_DEPTH should succeed");
    assert_eq!(count, MAX_EVAL_DEPTH + 1);

    let too_deep = nested_seq_ast(MAX_EVAL_DEPTH + 1);
    let mut anchors = HashMap::new();
    let mut budget = EvalBudget::new();
    let err = eval_node(&too_deep, Some(&mut anchors), &mut budget)
        .expect_err("nesting above MAX_EVAL_DEPTH should fail");
    assert!(
        err.message.contains("nesting depth"),
        "unexpected error: {err:?}"
    );
}

#[test]
fn ast_walks_terminate_cleanly_beyond_max_eval_depth() {
    let deep = nested_seq_ast(MAX_EVAL_DEPTH + 32);
    assert!(unresolved_aliases(&deep).is_empty());

    let doc = ParsedDocument {
        root: Some(deep.clone()),
        value: ConfigValue::Null,
        lines: LineCounter::new(""),
        errors: Vec::new(),
    };
    let _index = AnchorIndex::from_doc(&doc);

    let mut map = HashMap::new();
    build_anchor_map(&deep, &mut map, 0);
    assert!(map.is_empty());
}

#[test]
fn code_frame_clamps_empty_file_and_eof_offsets_without_panicking() {
    // Empty file with offset 0 and out-of-bounds offset.
    let empty = "";
    let empty_lines = LineCounter::new(empty);
    let empty_offsets = OffsetIndex::new(empty);
    assert_eq!(
        locate_and_format_code_frame(empty, &empty_lines, &empty_offsets, 0),
        (1, 1, "1 |\n  | ^".to_string())
    );
    assert_eq!(
        locate_and_format_code_frame(empty, &empty_lines, &empty_offsets, 999),
        (1, 1, "1 |\n  | ^".to_string())
    );

    // Trailing newline EOF offset clamps to final content line without phantom empty line.
    let src = "a: 1\nb: [\n";
    let lines = LineCounter::new(src);
    let offsets = OffsetIndex::new(src);
    let (line, col, frame) = locate_and_format_code_frame(src, &lines, &offsets, 999);
    assert_eq!((line, col), (2, 5));
    assert_eq!(frame, "1 | a: 1\n2 | b: [\n  |     ^");

    // CRLF trailing newline EOF offset strips `\r\n` cleanly.
    let crlf = "a: 1\r\nb: [\r\n";
    let crlf_lines = LineCounter::new(crlf);
    let crlf_offsets = OffsetIndex::new(crlf);
    let (line, col, frame) = locate_and_format_code_frame(crlf, &crlf_lines, &crlf_offsets, 999);
    assert_eq!((line, col), (2, 5));
    assert_eq!(frame, "1 | a: 1\n2 | b: [\n  |     ^");
}

#[test]
fn code_frame_aligns_caret_for_utf16_surrogate_pairs_and_multibyte_chars() {
    // '🚀' is 4 UTF-8 bytes and 2 UTF-16 code units.
    let src = "key: \"🚀\" [unclosed\nnext: 2\n";
    let lines = LineCounter::new(src);
    let offsets = OffsetIndex::new(src);
    let bracket_byte = src.find('[').unwrap();
    let bracket_utf16 = src[..bracket_byte].encode_utf16().count();
    assert_eq!(bracket_utf16, 10);

    let (line, col, frame) = locate_and_format_code_frame(src, &lines, &offsets, bracket_utf16);
    assert_eq!((line, col), (1, 11));
    assert_eq!(
        frame,
        "1 | key: \"🚀\" [unclosed\n  |           ^\n2 | next: 2"
    );
}

#[test]
fn scalar_key_eq_matches_scalar_key_string_for_all_variants() {
    let make_scalar = |value: ConfigValue, raw: &str| YamlNode::Scalar {
        value,
        raw_text: raw.to_string(),
        style: YamlScalarStyle::Plain,
        anchor: None,
        range: Utf16Range { start: 0, end: 1 },
    };
    let nodes = vec![
        make_scalar(ConfigValue::String("alpha".into()), "alpha"),
        make_scalar(ConfigValue::Int(0), "0"),
        make_scalar(ConfigValue::Int(-42), "-42"),
        make_scalar(ConfigValue::Int(i64::MIN), "-9223372036854775808"),
        make_scalar(ConfigValue::Float(3.5), "3.5"),
        make_scalar(ConfigValue::Float(1e308), "1e308"),
        make_scalar(ConfigValue::Bool(true), "true"),
        make_scalar(ConfigValue::Bool(false), "false"),
        make_scalar(ConfigValue::Null, "null"),
        make_scalar(ConfigValue::JsExpr("a + b".into()), "a + b"),
        YamlNode::Seq {
            items: Vec::new(),
            raw: false,
            anchor: None,
            range: Utf16Range { start: 0, end: 2 },
        },
    ];

    for node in &nodes {
        let expected = node.scalar_key_string();
        assert!(
            node.scalar_key_eq(&expected),
            "expected match for {expected:?}"
        );
        assert!(
            !node.scalar_key_eq(&format!("{expected}_mismatch")),
            "unexpected match for {expected:?}"
        );
    }
    // Leading zeros / signs must not falsely match canonical integer formatting.
    let one = make_scalar(ConfigValue::Int(1), "1");
    assert!(one.scalar_key_eq("1"));
    assert!(!one.scalar_key_eq("01"));
    assert!(!one.scalar_key_eq("+1"));
}

#[test]
fn duplicate_map_keys_preserve_first_match_wins_with_and_without_index() {
    // Below threshold (unindexed linear scan)
    let small_src = "dup: first\nother: 1\ndup: second\n";
    let small_doc = parse_yaml(small_src);
    let first_val_start = small_src.find("first").unwrap();
    let small_range = seek(&small_doc, &[PathSegment::Key("dup".into())]).unwrap();
    assert_eq!(small_range.start, first_val_start);

    // Above threshold (indexed HashMap lookup)
    let mut large_src = String::new();
    large_src.push_str("dup: first_value\n");
    for i in 0..16 {
        large_src.push_str(&format!("k{i}: {i}\n"));
    }
    large_src.push_str("dup: second_value\n");
    let large_doc = parse_yaml(&large_src);
    if let Some(YamlNode::Map { key_index, .. }) = &large_doc.root {
        assert!(!key_index.is_empty());
    } else {
        panic!("expected root map");
    }
    let expected_start = large_src.find("first_value").unwrap();
    let large_range = seek(&large_doc, &[PathSegment::Key("dup".into())]).unwrap();
    assert_eq!(large_range.start, expected_start);

    // Deserialized (empty key_index) fallback preserves exact same first-match-wins result.
    let wire = postcard::to_allocvec(&large_doc).unwrap();
    let restored: ParsedDocument = postcard::from_bytes(&wire).unwrap();
    assert_eq!(restored.root, large_doc.root);
    if let Some(YamlNode::Map { key_index, .. }) = &restored.root {
        assert!(key_index.is_empty());
    } else {
        panic!("expected restored root map");
    }
    let restored_range = seek(&restored, &[PathSegment::Key("dup".into())]).unwrap();
    assert_eq!(restored_range, large_range);
}

#[test]
fn large_map_seek_and_seek_expr_work_with_indexed_and_deserialized_ast() {
    let mut src = String::new();
    for i in 0..64 {
        src.push_str(&format!("key_{i}: !!js item_{i} + 1\n"));
    }
    let (doc, offsets) = parse_yaml_with_offsets(&src);
    assert!(matches!(offsets, OffsetIndex::Ascii { .. }));
    let anchors = AnchorIndex::from_doc(&doc);

    let wire = postcard::to_allocvec(&doc).unwrap();
    let deserialized: ParsedDocument = postcard::from_bytes(&wire).unwrap();
    assert_eq!(deserialized, doc);

    for i in [0usize, 7, 31, 63] {
        let key = format!("key_{i}");
        let expr = format!("item_{i} + 1");
        let path = [PathSegment::Key(key)];

        let indexed_range = seek_indexed(&doc, &path, &anchors);
        let fallback_range = seek(&deserialized, &path);
        assert_eq!(indexed_range, fallback_range);
        assert!(indexed_range.is_some());

        let indexed_pos = seek_expr_indexed(&src, &doc, &path, &expr, 0, &anchors, &offsets);
        let fallback_pos = seek_expr(&src, &deserialized, &path, &expr, 0);
        assert_eq!(indexed_pos, fallback_pos);
        assert_eq!(indexed_pos, src.find(&expr));
    }

    assert_eq!(
        seek_indexed(&doc, &[PathSegment::Key("missing".into())], &anchors),
        Some(doc.root.as_ref().unwrap().range())
    );
    assert_eq!(
        seek_expr_indexed(
            &src,
            &doc,
            &[PathSegment::Key("missing".into())],
            "x",
            0,
            &anchors,
            &offsets
        ),
        None
    );
}

#[test]
fn offset_index_ascii_and_utf8_parity_including_clamping_and_surrogates() {
    fn build_utf8_reference(content: &str) -> OffsetIndex {
        let mut char_to_utf16 = Vec::with_capacity(content.len() + 1);
        let mut char_to_byte = Vec::with_capacity(content.len() + 1);
        let mut utf16 = 0usize;
        for (byte_idx, ch) in content.char_indices() {
            char_to_utf16.push(utf16);
            char_to_byte.push(byte_idx);
            utf16 += ch.len_utf16();
        }
        char_to_utf16.push(utf16);
        char_to_byte.push(content.len());
        OffsetIndex::Utf8 {
            char_to_utf16,
            char_to_byte,
        }
    }

    // Empty and pure-ASCII inputs take the zero-allocation Ascii variant
    // and match the Utf8 table variant on every lookup, out-of-bounds index,
    // and inverted range.
    for sample in ["", "a: 1\nb: hello\n"] {
        let ascii = OffsetIndex::new(sample);
        assert!(matches!(ascii, OffsetIndex::Ascii { len } if len == sample.len()));
        let reference = build_utf8_reference(sample);

        assert_eq!(ascii.utf16_len(), reference.utf16_len());
        for idx in 0..=(sample.len() + 4) {
            assert_eq!(ascii.utf16_of_char(idx), reference.utf16_of_char(idx));
            assert_eq!(ascii.byte_of_char(idx), reference.byte_of_char(idx));
            assert_eq!(ascii.utf16_of_byte(idx), reference.utf16_of_byte(idx));
            assert_eq!(ascii.byte_of_utf16(idx), reference.byte_of_utf16(idx));
        }
        let ranges = [
            Utf16Range { start: 0, end: 0 },
            Utf16Range {
                start: 0,
                end: sample.len(),
            },
            Utf16Range { start: 2, end: 5 },
            Utf16Range { start: 5, end: 2 },
            Utf16Range {
                start: 100,
                end: 200,
            },
            Utf16Range {
                start: 200,
                end: 100,
            },
        ];
        for r in ranges {
            assert_eq!(
                ascii.byte_range_of_utf16(r),
                reference.byte_range_of_utf16(r)
            );
        }
    }

    // Non-ASCII input with multibyte chars and UTF-16 surrogate pairs uses Utf8.
    let unicode = "é🚀z";
    let idx = OffsetIndex::new(unicode);
    assert!(matches!(idx, OffsetIndex::Utf8 { .. }));
    // 'é': 2 UTF-8 bytes, 1 UTF-16 unit
    // '🚀': 4 UTF-8 bytes, 2 UTF-16 units
    // 'z': 1 UTF-8 byte, 1 UTF-16 unit
    assert_eq!(idx.utf16_len(), 4);
    assert_eq!(idx.utf16_of_char(0), 0);
    assert_eq!(idx.utf16_of_char(1), 1);
    assert_eq!(idx.utf16_of_char(2), 3);
    assert_eq!(idx.utf16_of_char(3), 4);
    assert_eq!(idx.utf16_of_char(99), 4);
    assert_eq!(idx.byte_of_utf16(0), 0);
    assert_eq!(idx.byte_of_utf16(1), 2);
    // Mid-surrogate clamps back to start of '🚀'
    assert_eq!(idx.byte_of_utf16(2), 2);
    assert_eq!(idx.byte_of_utf16(3), 6);
    assert_eq!(idx.byte_of_utf16(99), 7);
    // Mid-surrogate end expands to include full '🚀'
    assert_eq!(
        idx.byte_range_of_utf16(Utf16Range { start: 1, end: 2 }),
        (2, 6)
    );
    // Inverted range returns empty slice at start
    assert_eq!(
        idx.byte_range_of_utf16(Utf16Range { start: 3, end: 1 }),
        (6, 6)
    );
}

#[test]
fn empty_line_counter_does_not_panic() {
    let empty = LineCounter {
        line_starts: Vec::new(),
    };
    assert_eq!(empty.line_pos(0), (1, 1));
    assert_eq!(empty.line_pos(10), (1, 11));
}

#[test]
fn dump_yaml_bounds_deeply_nested_values() {
    let mut val = ConfigValue::Int(1);
    for _ in 0..(MAX_EVAL_DEPTH + 16) {
        val = ConfigValue::Array(vec![val]);
    }
    let dumped = dump_yaml(&val);
    assert!(dumped.ends_with('\n'));
    assert!(dumped.contains("null"));
}

#[test]
fn dump_yaml_array_is_byte_identical_to_dump_yaml() {
    // Empty slice
    let empty: Vec<ConfigValue> = Vec::new();
    assert_eq!(
        dump_yaml_array(&empty),
        dump_yaml(&ConfigValue::Array(empty))
    );

    // Rich declaration list with nested objects, arrays, JsExpr, RawValue, Opaque, floats, special strings
    let items = vec![
        ConfigValue::object(vec![
            ("id".into(), ConfigValue::String("alpha".into())),
            ("name".into(), ConfigValue::String("demo: plugin".into())),
            (
                "config".into(),
                ConfigValue::object(vec![
                    ("enabled".into(), ConfigValue::Bool(true)),
                    ("count".into(), ConfigValue::Int(42)),
                    ("ratio".into(), ConfigValue::Float(1.5)),
                    ("expr".into(), ConfigValue::JsExpr("a + b".into())),
                    (
                        "raw_obj".into(),
                        ConfigValue::RawValue(Box::new(ConfigValue::object(vec![(
                            "k".into(),
                            ConfigValue::String("null".into()),
                        )]))),
                    ),
                    (
                        "raw_arr".into(),
                        ConfigValue::RawValue(Box::new(ConfigValue::Array(vec![
                            ConfigValue::Int(1),
                            ConfigValue::Int(2),
                        ]))),
                    ),
                    ("opaque".into(), ConfigValue::Opaque(7)),
                    ("empty_arr".into(), ConfigValue::Array(vec![])),
                    ("empty_obj".into(), ConfigValue::object(vec![])),
                ]),
            ),
        ]),
        ConfigValue::Array(vec![
            ConfigValue::String("nested".into()),
            ConfigValue::Null,
            ConfigValue::Float(f64::NAN),
            ConfigValue::Float(f64::INFINITY),
            ConfigValue::Float(f64::NEG_INFINITY),
        ]),
        ConfigValue::String("line1\nline2".into()),
    ];

    assert_eq!(
        dump_yaml_array(&items),
        dump_yaml(&ConfigValue::Array(items.clone()))
    );

    // Deeply nested values hit the exact same MAX_EVAL_DEPTH boundary
    let mut nested = ConfigValue::Int(1);
    for _ in 0..(MAX_EVAL_DEPTH + 4) {
        nested = ConfigValue::Array(vec![nested]);
    }
    let deep_items = vec![nested];
    assert_eq!(
        dump_yaml_array(&deep_items),
        dump_yaml(&ConfigValue::Array(deep_items.clone()))
    );
}
