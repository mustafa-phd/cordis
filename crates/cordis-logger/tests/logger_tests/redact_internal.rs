use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;

use cordis_logger::__internal::{
    ActiveNodes, CompiledRedact, ExactChildren, SMALL_EXACT_THRESHOLD, StepResult,
    format_usize_stack, is_numeric_index, redact_map_compiled, redact_message_compiled,
    redact_value_compiled, step_active,
};
use cordis_logger::{
    DEFAULT_REDACT_CENSOR, DEFAULT_REDACT_MAX_DEPTH, LogError, LogValue, LoggerType, Message,
    RedactConfig, redact_message, redact_message_postcard, redact_value, redact_value_postcard,
};

fn obj<const N: usize>(entries: [(&str, LogValue); N]) -> LogValue {
    let mut map = BTreeMap::new();
    for (k, v) in entries {
        map.insert(k.to_string(), v);
    }
    LogValue::Object(map)
}

fn s(val: &str) -> LogValue {
    LogValue::String(val.to_string())
}

fn pad_paths(base: &[&str], extra_count: usize) -> Vec<String> {
    let mut paths: Vec<String> = base.iter().map(|p| (*p).to_string()).collect();
    for i in 0..extra_count {
        paths.push(format!("unrelated_key_{i:02}"));
    }
    paths
}

#[test]
fn hybrid_exact_children_uses_small_slice_up_to_4_and_hashmap_above_4() {
    assert!(CompiledRedact::from_config(&RedactConfig::default()).is_none());
    assert!(CompiledRedact::from_config(&RedactConfig::new(["", "...", "[]"])).is_none());

    for count in 1..=SMALL_EXACT_THRESHOLD {
        let cfg = RedactConfig::new((0..count).map(|i| format!("k{i}")));
        let compiled = CompiledRedact::from_config(&cfg).unwrap();
        assert!(
            matches!(compiled.root().exact, ExactChildren::Small(_)),
            "expected Small storage for {count} exact edges"
        );
    }

    // Duplicate keys on a 4-key config must not trigger promotion to HashMap.
    let dup_cfg = RedactConfig::new(["k0", "k1", "k2", "k3", "k0.nested", "k1"]);
    let dup_compiled = CompiledRedact::from_config(&dup_cfg).unwrap();
    assert!(matches!(dup_compiled.root().exact, ExactChildren::Small(_)));

    // Adding a 5th distinct exact key promotes to HashMap.
    let five_cfg = RedactConfig::new(["k0", "k1", "k2", "k3", "k4"]);
    let five_compiled = CompiledRedact::from_config(&five_cfg).unwrap();
    assert!(matches!(five_compiled.root().exact, ExactChildren::Map(_)));

    // Verify Debug, Clone, PartialEq, Eq derives on CompiledRedact.
    let cloned = five_compiled.clone();
    assert_eq!(five_compiled, cloned);
    assert!(!format!("{five_compiled:?}").is_empty());
}

#[test]
fn exact_and_bracketed_keys_small_and_large_fanout() {
    for extra in [0usize, 8usize] {
        let paths = pad_paths(
            &[
                "user.password",
                "headers['x-api-key']",
                "headers[\"set.cookie\"]",
                "a['b.c'].d",
            ],
            extra,
        );
        let cfg = RedactConfig::new(paths.clone()).with_censor("***");
        let input = obj([
            ("user", obj([("name", s("alice")), ("password", s("pw"))])),
            (
                "headers",
                obj([
                    ("x-api-key", s("key-1")),
                    ("set.cookie", s("sid=1")),
                    ("host", s("example.com")),
                ]),
            ),
            (
                "a",
                obj([("b.c", obj([("d", s("secret")), ("e", s("ok"))]))]),
            ),
        ]);

        let redacted = redact_value(&input, &cfg);
        let expected = obj([
            ("user", obj([("name", s("alice")), ("password", s("***"))])),
            (
                "headers",
                obj([
                    ("x-api-key", s("***")),
                    ("set.cookie", s("***")),
                    ("host", s("example.com")),
                ]),
            ),
            ("a", obj([("b.c", obj([("d", s("***")), ("e", s("ok"))]))])),
        ]);
        assert_eq!(redacted, expected, "extra={extra}");

        let remove_cfg = RedactConfig::new(paths).with_remove(true);
        let removed = redact_value(&input, &remove_cfg);
        let expected_removed = obj([
            ("user", obj([("name", s("alice"))])),
            ("headers", obj([("host", s("example.com"))])),
            ("a", obj([("b.c", obj([("e", s("ok"))]))])),
        ]);
        assert_eq!(removed, expected_removed, "remove extra={extra}");
    }
}

#[test]
fn wildcards_globstars_and_overlapping_patterns_small_and_large() {
    for extra in [0usize, 10usize] {
        let paths = pad_paths(
            &[
                "*.single_secret",
                "**.deep_secret",
                "a.**.**.target",
                "**.*.after_one",
                "*.a.**.overlap",
                "**.a.*.overlap",
                "wipe.**",
            ],
            extra,
        );
        let cfg = RedactConfig::new(paths);
        let input = obj([
            ("deep_secret", s("top-secret")),
            ("after_one", s("keep-at-root")),
            (
                "svc",
                obj([
                    ("single_secret", s("s1")),
                    ("after_one", s("s2")),
                    ("keep", s("ok")),
                ]),
            ),
            (
                "a",
                obj([
                    ("target", s("t0")),
                    ("x", obj([("y", obj([("target", s("t2"))]))])),
                ]),
            ),
            (
                "root1",
                obj([(
                    "a",
                    obj([("mid", obj([("overlap", s("ov1"))])), ("overlap", s("ov2"))]),
                )]),
            ),
            (
                "wipe",
                obj([("k1", s("v1")), ("k2", obj([("n", s("v2"))]))]),
            ),
        ]);

        let redacted = redact_value(&input, &cfg);
        let expected = obj([
            ("deep_secret", s(DEFAULT_REDACT_CENSOR)),
            ("after_one", s("keep-at-root")),
            (
                "svc",
                obj([
                    ("single_secret", s(DEFAULT_REDACT_CENSOR)),
                    ("after_one", s(DEFAULT_REDACT_CENSOR)),
                    ("keep", s("ok")),
                ]),
            ),
            (
                "a",
                obj([
                    ("target", s(DEFAULT_REDACT_CENSOR)),
                    (
                        "x",
                        obj([("y", obj([("target", s(DEFAULT_REDACT_CENSOR))]))]),
                    ),
                ]),
            ),
            (
                "root1",
                obj([(
                    "a",
                    obj([
                        ("mid", obj([("overlap", s(DEFAULT_REDACT_CENSOR))])),
                        ("overlap", s(DEFAULT_REDACT_CENSOR)),
                    ]),
                )]),
            ),
            (
                "wipe",
                obj([
                    ("k1", s(DEFAULT_REDACT_CENSOR)),
                    ("k2", s(DEFAULT_REDACT_CENSOR)),
                ]),
            ),
        ]);
        assert_eq!(redacted, expected, "extra={extra}");
    }
}

#[test]
fn numeric_array_indices_and_array_fast_path_flags() {
    // Verify format_usize_stack parity with usize::to_string.
    let mut buf = [0u8; 20];
    for n in [0usize, 1, 9, 10, 42, 999_999, usize::MAX] {
        assert_eq!(format_usize_stack(n, &mut buf), n.to_string());
    }
    assert!(is_numeric_index("0"));
    assert!(is_numeric_index("42"));
    assert!(!is_numeric_index(""));
    assert!(!is_numeric_index("01"));
    assert!(!is_numeric_index("-1"));
    assert!(!is_numeric_index("abc"));

    // Non-numeric exact patterns skip arrays completely.
    let exact_compiled =
        CompiledRedact::from_config(&RedactConfig::new(["password", "token"])).unwrap();
    assert!(!exact_compiled.root().has_numeric_children);
    assert!(!exact_compiled.root().can_match_array());
    assert!(!exact_compiled.root().needs_index_key());

    // Globstar without numeric children enters arrays without formatting index strings.
    let gs_compiled = CompiledRedact::from_config(&RedactConfig::new(["**.password"])).unwrap();
    assert!(!gs_compiled.root().has_numeric_children);
    assert!(gs_compiled.root().can_match_array());
    assert!(!gs_compiled.root().needs_index_key());

    // Globstar with numeric child requires index formatting.
    let gs_num_compiled =
        CompiledRedact::from_config(&RedactConfig::new(["**.0.password"])).unwrap();
    assert!(gs_num_compiled.root().can_match_array());
    assert!(gs_num_compiled.root().needs_index_key());

    // Direct numeric child sets has_numeric_children.
    let num_compiled = CompiledRedact::from_config(&RedactConfig::new(["0.password"])).unwrap();
    assert!(num_compiled.root().has_numeric_children);
    assert!(num_compiled.root().can_match_array());
    assert!(num_compiled.root().needs_index_key());

    for extra in [0usize, 8usize] {
        let paths = pad_paths(&["items[0].secret", "items[2]", "nested.**.token"], extra);
        let input = obj([
            (
                "items",
                LogValue::Array(vec![
                    obj([("secret", s("s0")), ("ok", s("k0"))]),
                    obj([("secret", s("keep1"))]),
                    s("redact-me"),
                ]),
            ),
            (
                "nested",
                LogValue::Array(vec![obj([("token", s("tok"))]), LogValue::Int(7)]),
            ),
        ]);

        let redacted = redact_value(&input, &RedactConfig::new(paths.clone()));
        let expected = obj([
            (
                "items",
                LogValue::Array(vec![
                    obj([("secret", s(DEFAULT_REDACT_CENSOR)), ("ok", s("k0"))]),
                    obj([("secret", s("keep1"))]),
                    s(DEFAULT_REDACT_CENSOR),
                ]),
            ),
            (
                "nested",
                LogValue::Array(vec![
                    obj([("token", s(DEFAULT_REDACT_CENSOR))]),
                    LogValue::Int(7),
                ]),
            ),
        ]);
        assert_eq!(redacted, expected, "extra={extra}");

        let removed = redact_value(&input, &RedactConfig::new(paths).with_remove(true));
        let expected_removed = obj([
            (
                "items",
                LogValue::Array(vec![obj([("ok", s("k0"))]), obj([("secret", s("keep1"))])]),
            ),
            ("nested", LogValue::Array(vec![obj([]), LogValue::Int(7)])),
        ]);
        assert_eq!(removed, expected_removed, "remove extra={extra}");
    }
}

#[test]
fn error_chains_circular_detection_and_remove_small_and_large() {
    for extra in [0usize, 8usize] {
        let mut cause_err = LogError::new("inner");
        cause_err.id = Some(2);
        cause_err
            .properties
            .insert("secret".to_string(), s("cause-secret"));
        cause_err
            .properties
            .insert("public".to_string(), s("cause-public"));

        let mut member0 = LogError::new("m0");
        member0
            .properties
            .insert("token".to_string(), s("m0-token"));
        let mut member1 = LogError::new("m1");
        member1.id = Some(1); // circular back to root error id=1

        let mut sup_err = LogError::new("sup");
        sup_err
            .properties
            .insert("secret".to_string(), s("sup-secret"));
        let mut primary_err = LogError::new("prim");
        primary_err
            .properties
            .insert("secret".to_string(), s("prim-secret"));

        let mut root_err = LogError::new("boom");
        root_err.id = Some(1);
        root_err.cause = Some(Box::new(cause_err));
        root_err.errors = Some(vec![member0, member1]);
        root_err.suppressed = Some((Box::new(sup_err), Box::new(primary_err)));
        root_err
            .properties
            .insert("apiKey".to_string(), s("root-key"));

        let paths = pad_paths(
            &[
                "apiKey",
                "cause.secret",
                "errors[0].token",
                "errors[1].token",
                "suppressed.secret",
                "error.secret",
            ],
            extra,
        );

        let redacted = redact_value(
            &LogValue::Error(root_err.clone()),
            &RedactConfig::new(paths.clone()),
        );
        let LogValue::Error(redacted_err) = redacted else {
            panic!("expected LogValue::Error");
        };
        assert_eq!(
            redacted_err.properties.get("apiKey"),
            Some(&s(DEFAULT_REDACT_CENSOR))
        );
        assert_eq!(
            redacted_err
                .cause
                .as_ref()
                .and_then(|c| c.properties.get("secret")),
            Some(&s(DEFAULT_REDACT_CENSOR))
        );
        assert_eq!(
            redacted_err
                .cause
                .as_ref()
                .and_then(|c| c.properties.get("public")),
            Some(&s("cause-public"))
        );
        // Circular member1 triggered fallback_values into properties["errors"].
        assert!(redacted_err.errors.is_none());
        let Some(LogValue::Array(err_vals)) = redacted_err.properties.get("errors") else {
            panic!("expected fallback errors array");
        };
        assert_eq!(err_vals.len(), 2);
        let LogValue::Error(redacted_m0) = &err_vals[0] else {
            panic!("expected redacted member0 error");
        };
        assert_eq!(
            redacted_m0.properties.get("token"),
            Some(&s(DEFAULT_REDACT_CENSOR))
        );
        assert_eq!(err_vals[1], LogValue::Circular);

        let (redacted_sup, redacted_prim) = redacted_err.suppressed.as_ref().unwrap();
        assert_eq!(
            redacted_sup.properties.get("secret"),
            Some(&s(DEFAULT_REDACT_CENSOR))
        );
        assert_eq!(
            redacted_prim.properties.get("secret"),
            Some(&s(DEFAULT_REDACT_CENSOR))
        );

        // Also verify remove: true on cause and suppressed.
        let rm_paths = pad_paths(&["cause", "suppressed"], extra);
        let removed = redact_value(
            &LogValue::Error(root_err),
            &RedactConfig::new(rm_paths).with_remove(true),
        );
        let LogValue::Error(removed_err) = removed else {
            panic!("expected LogValue::Error");
        };
        assert!(removed_err.cause.is_none());
        assert!(!removed_err.properties.contains_key("cause"));
        assert!(removed_err.suppressed.is_none());
        assert!(!removed_err.properties.contains_key("suppressed"));
        assert!(removed_err.properties.contains_key("error"));
    }
}

#[test]
fn max_depth_truncation_for_objects_arrays_and_errors() {
    let mut deep_obj = obj([("secret", s("leaf"))]);
    for _ in 0..=DEFAULT_REDACT_MAX_DEPTH {
        deep_obj = obj([("child", deep_obj)]);
    }

    let mut deep_arr = LogValue::Array(vec![s("leaf")]);
    for _ in 0..=DEFAULT_REDACT_MAX_DEPTH {
        deep_arr = LogValue::Array(vec![deep_arr]);
    }

    for extra in [0usize, 8usize] {
        let cfg = RedactConfig::new(pad_paths(&["**.secret"], extra));

        let redacted_obj = redact_value(&deep_obj, &cfg);
        let mut cur = &redacted_obj;
        for _ in 0..DEFAULT_REDACT_MAX_DEPTH {
            let LogValue::Object(map) = cur else {
                panic!("expected nested object before max depth");
            };
            cur = map.get("child").unwrap();
        }
        assert_eq!(cur, &s("[Object]"), "extra={extra}");

        let redacted_arr = redact_value(&deep_arr, &cfg);
        let mut cur_arr = &redacted_arr;
        for _ in 0..DEFAULT_REDACT_MAX_DEPTH {
            let LogValue::Array(items) = cur_arr else {
                panic!("expected nested array before max depth");
            };
            cur_arr = &items[0];
        }
        assert_eq!(cur_arr, &s("[Array]"), "extra={extra}");
    }
}

#[test]
fn non_matching_objects_globstars_and_arrays_borrow_without_heap_overflow() {
    let mut map = BTreeMap::new();
    for i in 0..50 {
        map.insert(format!("field_{i:02}"), LogValue::Int(i as i64));
    }
    let obj_val = LogValue::Object(map.clone());
    let arr_val = LogValue::Array((0..50).map(|i| LogValue::Int(i as i64)).collect());
    let msg = Message {
        sn: 1,
        ts: 0,
        name: Arc::from("test"),
        kind: LoggerType::Info,
        level: 2,
        args: vec![obj_val.clone(), arr_val.clone()],
        fiber: None,
        bindings: Arc::new(map.clone()),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };

    for p in [1usize, 4, 10, 50] {
        let exact_cfg = RedactConfig::new((0..p).map(|i| format!("secret_{i:02}")));
        let exact_compiled = CompiledRedact::from_config(&exact_cfg).unwrap();
        assert!(matches!(
            redact_value_compiled(&obj_val, &exact_compiled),
            Cow::Borrowed(_)
        ));
        assert!(matches!(
            redact_value_compiled(&arr_val, &exact_compiled),
            Cow::Borrowed(_)
        ));
        assert!(matches!(
            redact_map_compiled(&map, &exact_compiled),
            Cow::Borrowed(_)
        ));
        assert!(matches!(
            redact_message_compiled(&msg, &exact_compiled),
            Cow::Borrowed(_)
        ));

        let gs_cfg = RedactConfig::new((0..p).map(|i| format!("**.secret_{i:02}")));
        let gs_compiled = CompiledRedact::from_config(&gs_cfg).unwrap();
        assert!(matches!(
            redact_value_compiled(&obj_val, &gs_compiled),
            Cow::Borrowed(_)
        ));
        assert!(matches!(
            redact_value_compiled(&arr_val, &gs_compiled),
            Cow::Borrowed(_)
        ));
        assert!(matches!(
            redact_message_compiled(&msg, &gs_compiled),
            Cow::Borrowed(_)
        ));

        // Confirm globstar transition stays stack-only (Single) with zero Vec overflow.
        let root = ActiveNodes::single(gs_compiled.root());
        match step_active(&root, Some("field_00")) {
            StepResult::Continue(next) => {
                assert!(
                    matches!(next, ActiveNodes::Single(_)),
                    "expected Single stack state for globstar descent at P={p}"
                );
            }
            _ => panic!("expected Continue for non-matching globstar key"),
        }
    }
}

#[test]
fn postcard_helpers_preserve_small_and_large_trie_semantics() {
    for extra in [0usize, 8usize] {
        let cfg = RedactConfig::new(pad_paths(&["user.password", "**.token"], extra));
        let val = obj([
            ("user", obj([("password", s("pw")), ("name", s("bob"))])),
            ("nested", obj([("token", s("tok"))])),
        ]);

        let val_bytes = postcard::to_allocvec(&val).unwrap();
        let cfg_bytes = postcard::to_allocvec(&cfg).unwrap();
        let out_bytes = redact_value_postcard(&val_bytes, &cfg_bytes).unwrap();
        let decoded: LogValue = postcard::from_bytes(&out_bytes).unwrap();
        assert_eq!(decoded, redact_value(&val, &cfg), "extra={extra}");

        let msg = Message {
            sn: 7,
            ts: 42,
            name: Arc::from("auth"),
            kind: LoggerType::Info,
            level: 2,
            args: vec![val.clone()],
            fiber: None,
            bindings: Arc::new(BTreeMap::from([("token".to_string(), s("bind-tok"))])),
            trace_id: None,
            span_id: None,
            trace_flags: None,
        };
        let msg_bytes = postcard::to_allocvec(&msg).unwrap();
        let msg_out_bytes = redact_message_postcard(&msg_bytes, &cfg_bytes).unwrap();
        let decoded_msg: Message = postcard::from_bytes(&msg_out_bytes).unwrap();
        assert_eq!(decoded_msg, redact_message(&msg, &cfg), "extra={extra}");
    }
}
