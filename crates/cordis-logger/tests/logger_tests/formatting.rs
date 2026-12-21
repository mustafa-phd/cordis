use std::collections::BTreeMap;
use std::sync::Arc;

use cordis_logger::{
    ConsoleExporter, ExporterConfig, LabelAlign, LabelStyle, LogError, LogValue, Logger,
    LoggerLevel, LoggerType, Message, expand_error, hyphenate,
};

use crate::harness::SharedWriter;

#[test]
fn ansi_code_and_color_match_js_wrapping_math() {
    // Verified against packages/logger/src/index.ts Logger.code / Logger.color
    assert_eq!(Logger::code("app", None), None);
    assert_eq!(Logger::code("app", Some(0)), None);
    assert!(Logger::code("app", Some(1)).is_some());
    assert!(Logger::code("app", Some(2)).is_some());

    let code = Logger::code("root", Some(1)).unwrap();
    assert_eq!(Logger::color(None, code, "root", ";1"), "root");
    assert_eq!(Logger::color(Some(0), code, "root", ";1"), "root");
    assert_eq!(
        Logger::color(Some(1), code, "root", ";1"),
        format!("\u{001b}[3{code}mroot\u{001b}[0m")
    );
    let code256 = Logger::code("root", Some(2)).unwrap();
    assert_eq!(
        Logger::color(Some(2), code256, "root", ";1"),
        format!("\u{001b}[38;5;{code256};1mroot\u{001b}[0m")
    );
}

#[test]
fn format_printf_circular_bigint_truncation_and_custom_formatters() {
    let cfg = ExporterConfig::new().with_colors(Some(0));
    let fmt = |args: Vec<LogValue>| {
        let msg = Message {
            sn: 1,
            ts: 0,
            name: "test".into(),
            kind: LoggerType::Info,
            level: LoggerLevel::Info.as_u8(),
            args,
            fiber: None,
            bindings: Arc::new(BTreeMap::new()),
            trace_id: None,
            span_id: None,
            trace_flags: None,
        };
        Logger::format(&cfg, &msg)
    };

    assert_eq!(
        fmt(vec!["hello %s %d %%".into(), "world".into(), 3.9.into()]),
        "hello world 3 %"
    );

    let mut obj = BTreeMap::new();
    obj.insert("id".into(), LogValue::BigInt("1".into()));
    obj.insert("self".into(), LogValue::Circular);
    assert_eq!(
        fmt(vec!["%o".into(), LogValue::Object(obj)]),
        "{\"id\":\"1n\",\"self\":\"[Circular]\"}"
    );

    // Custom throwing formatter must NOT reveal secret value
    let broken_cfg = ExporterConfig::new()
        .with_formatter('x', Arc::new(|_, _, _| Err("broken".into())))
        .with_formatter('o', Arc::new(|_, _, _| Err("broken".into())));
    let msg1 = Message {
        sn: 1,
        ts: 0,
        name: "test".into(),
        kind: LoggerType::Info,
        level: 2,
        args: vec!["secret=%x".into(), "value".into()],
        fiber: None,
        bindings: Arc::new(BTreeMap::new()),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };
    assert_eq!(Logger::format(&broken_cfg, &msg1), "secret=[unformattable]");

    let mut map = BTreeMap::new();
    map.insert("value".into(), 1i64.into());
    let msg2 = Message {
        sn: 2,
        ts: 0,
        name: "test".into(),
        kind: LoggerType::Info,
        level: 2,
        args: vec!["secret".into(), LogValue::Object(map)],
        fiber: None,
        bindings: Arc::new(BTreeMap::new()),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };
    assert_eq!(Logger::format(&broken_cfg, &msg2), "secret [unformattable]");

    // Per-line truncation
    let short_cfg = ExporterConfig::new().with_max_length(5);
    let msg3 = Message {
        sn: 3,
        ts: 0,
        name: "test".into(),
        kind: LoggerType::Info,
        level: 2,
        args: vec!["1234567\r\nabc".into()],
        fiber: None,
        bindings: Arc::new(BTreeMap::new()),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };
    assert_eq!(Logger::format(&short_cfg, &msg3), "12345...\nabc");
}

#[test]
fn expands_aggregate_suppressed_and_shared_cause_errors() {
    let empty_agg = LogError::aggregate(vec![], "empty");
    assert!(expand_error(&empty_agg).is_empty());

    let inner = LogError::new("inner");
    let agg = LogError::aggregate(vec![inner.clone()], "outer");
    assert_eq!(expand_error(&agg), vec![inner]);

    let e1 = LogError::new("first");
    let e2 = LogError::new("second");
    let e3 = LogError::new("third");
    let sup = LogError::suppressed(
        e3.clone(),
        LogError::suppressed(e2.clone(), e1.clone(), ""),
        "",
    );
    assert_eq!(expand_error(&sup), vec![e1, e2, e3]);

    // Shared cause deduplicated by id
    let cause = LogError::new("cause").with_id(100);
    let x = LogError::new("x").with_id(101).with_cause(cause.clone());
    let y = LogError::new("y").with_id(102).with_cause(cause.clone());
    let expanded = expand_error(&LogError::aggregate(vec![x.clone(), y.clone()], ""));
    let msgs: Vec<&str> = expanded.iter().map(|e| e.message.as_str()).collect();
    assert_eq!(msgs, vec!["cause", "x", "y"]);
}

#[test]
fn hyphenate_and_postcard_round_trip() {
    assert_eq!(hyphenate("fooBar"), "foo-bar");
    assert_eq!(hyphenate("foo_bar"), "foo-bar");
    assert_eq!(hyphenate("foo:driver"), "foo:driver");

    let msg = Message {
        sn: 42,
        ts: 1700000000000,
        name: "cordis".into(),
        kind: LoggerType::Warn,
        level: LoggerLevel::Warn.as_u8(),
        args: vec!["hello".into(), 123i64.into()],
        fiber: Some("root".into()),
        bindings: Arc::new(BTreeMap::new()),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };
    let bytes = msg.to_postcard().unwrap();
    let decoded = Message::from_postcard(&bytes).unwrap();
    assert_eq!(decoded, msg);
}

#[test]
fn ansi_hashing_matches_shared_json_parity_fixture() {
    #[derive(serde::Deserialize)]
    struct FixtureCase {
        name: String,
        c16: u8,
        c256: u8,
        color1: String,
        color2: String,
        color0: String,
    }

    let raw = include_str!("../fixtures/ansi_hashing_parity.json");
    let cases: Vec<FixtureCase> = serde_json::from_str(raw).unwrap();
    for case in cases {
        let c16 = Logger::code(&case.name, Some(1)).unwrap();
        let c256 = Logger::code(&case.name, Some(2)).unwrap();
        assert_eq!(c16, case.c16, "c16 mismatch for {:?}", case.name);
        assert_eq!(c256, case.c256, "c256 mismatch for {:?}", case.name);
        assert_eq!(
            Logger::color(Some(1), c16, &case.name, ";1"),
            case.color1,
            "color1 mismatch for {:?}",
            case.name
        );
        assert_eq!(
            Logger::color(Some(2), c256, &case.name, ";1"),
            case.color2,
            "color2 mismatch for {:?}",
            case.name
        );
        assert_eq!(
            Logger::color(Some(0), c16, &case.name, ";1"),
            case.color0,
            "color0 mismatch for {:?}",
            case.name
        );
    }
}

#[test]
fn single_pass_formatter_preserves_exact_parity_across_edge_cases() {
    let mk = |args: Vec<LogValue>, bindings: BTreeMap<String, LogValue>| Message {
        sn: 1,
        ts: 1_700_000_000_000,
        name: Arc::from("parity"),
        kind: LoggerType::Info,
        level: LoggerLevel::Info.as_u8(),
        args,
        fiber: None,
        bindings: Arc::new(bindings),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };

    // 1. \r\n normalization across chunk boundaries, standalone \r, and \r\r\n.
    let cfg = ExporterConfig::new();
    assert_eq!(
        Logger::format(
            &cfg,
            &mk(
                vec!["%s%s".into(), "abc\r".into(), "\ndef".into()],
                BTreeMap::new()
            )
        ),
        "abc\ndef"
    );
    assert_eq!(
        Logger::format(&cfg, &mk(vec!["a\r\r\nb".into()], BTreeMap::new())),
        "a\r\nb"
    );
    assert_eq!(
        Logger::format(&cfg, &mk(vec!["trail\r".into()], BTreeMap::new())),
        "trail\r"
    );

    // 2. max_length truncation: 0, exact boundary, overflow, multibyte UTF-8, trailing \r.
    let max0 = ExporterConfig::new().with_max_length(0);
    assert_eq!(
        Logger::format(&max0, &mk(vec!["".into()], BTreeMap::new())),
        ""
    );
    assert_eq!(
        Logger::format(&max0, &mk(vec!["a".into()], BTreeMap::new())),
        "..."
    );
    let max3 = ExporterConfig::new().with_max_length(3);
    assert_eq!(
        Logger::format(&max3, &mk(vec!["abc\r\ndef".into()], BTreeMap::new())),
        "abc\ndef"
    );
    assert_eq!(
        Logger::format(&max3, &mk(vec!["abc\r".into()], BTreeMap::new())),
        "abc..."
    );
    let max2 = ExporterConfig::new().with_max_length(2);
    assert_eq!(
        Logger::format(&max2, &mk(vec!["你好世界".into()], BTreeMap::new())),
        "你好..."
    );

    // 3. Empty args -> "%o" with Null -> "null"; nested Unformattable rollback -> "[object Object]".
    assert_eq!(Logger::format(&cfg, &mk(vec![], BTreeMap::new())), "null");
    let nested_unformattable = LogValue::Array(vec![LogValue::Int(1), LogValue::Unformattable]);
    assert_eq!(
        Logger::format(
            &cfg,
            &mk(vec!["val=%o".into(), nested_unformattable], BTreeMap::new())
        ),
        "val=[object Object]"
    );

    // 4. ANSI color depths 0, 1, 2, 3 and %C specifier.
    let c0 = ExporterConfig::new().with_colors(Some(0));
    let c1 = ExporterConfig::new().with_colors(Some(1));
    let c2 = ExporterConfig::new().with_colors(Some(2));
    assert_eq!(
        Logger::format(&c0, &mk(vec!["%C".into(), "hi".into()], BTreeMap::new())),
        "hi"
    );
    let code1 = Logger::code("parity", Some(1)).unwrap();
    assert_eq!(
        Logger::format(&c1, &mk(vec!["%C".into(), "hi".into()], BTreeMap::new())),
        Logger::color(Some(1), code1, "hi", "")
    );
    let code2 = Logger::code("parity", Some(2)).unwrap();
    assert_eq!(
        Logger::format(&c2, &mk(vec!["%C".into(), "hi".into()], BTreeMap::new())),
        Logger::color(Some(2), code2, "hi", "")
    );

    // 5. JSON escaping (quotes, backslashes, control characters) and bindings fallback.
    let tricky = "a\"b\\c\u{0008}\u{000c}\n\r\t\u{0007}✓";
    let mut bindings = BTreeMap::new();
    bindings.insert("k\"1".to_string(), LogValue::from(tricky));
    let json_line = Logger::format_json(&cfg, &mk(vec!["%s".into(), tricky.into()], bindings));
    let parsed: serde_json::Value = serde_json::from_str(&json_line).unwrap();
    assert_eq!(parsed["msg"], tricky);
    assert_eq!(parsed["bindings"]["k\"1"], tricky);

    let mut bad_bindings = BTreeMap::new();
    bad_bindings.insert("bad".to_string(), LogValue::Unformattable);
    let fallback_json = Logger::format_json(&cfg, &mk(vec!["ok".into()], bad_bindings));
    let parsed_fallback: serde_json::Value = serde_json::from_str(&fallback_json).unwrap();
    assert_eq!(parsed_fallback["bindings"], serde_json::json!({}));

    // 6. ConsoleExporter multiline indentation with \r\n + max_length truncation + bindings.
    let exporter = ConsoleExporter::with_writer(
        ExporterConfig::new().with_max_length(5),
        SharedWriter::default(),
    )
    .with_label(
        LabelStyle::new()
            .with_width(6)
            .with_margin(1)
            .with_align(LabelAlign::Right),
    );
    let rendered = exporter.render(&mk(
        vec!["123456\r\n789".into()],
        BTreeMap::from([("env".to_string(), LogValue::from("prod"))]),
    ));
    // indent = 3 ("[I]") + 1 (margin) + 6 (width) + 1 (margin) = 11 spaces
    assert_eq!(
        rendered,
        format!(
            "parity [I] 12345...\n{}789 {{\"env\":\"prod\"}}",
            " ".repeat(11)
        )
    );
}

#[test]
fn ansi_aware_streaming_truncation_colors_osc8_split_writes_and_edge_cases() {
    let mk = |args: Vec<LogValue>| Message {
        sn: 1,
        ts: 1_700_000_000_000,
        name: "ansi".into(),
        kind: LoggerType::Info,
        level: LoggerLevel::Info.as_u8(),
        args,
        fiber: None,
        bindings: Arc::new(BTreeMap::new()),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };

    // 1. %C colored output: exact visible length does not truncate; overflow closes SGR before "...".
    let code = Logger::code("ansi", Some(2)).unwrap();
    let prefix = format!("\u{001b}[38;5;{code}m");
    let c2_max5 = ExporterConfig::new()
        .with_colors(Some(2))
        .with_max_length(5);
    assert_eq!(
        Logger::format(&c2_max5, &mk(vec!["%C".into(), "hello".into()])),
        format!("{prefix}hello\u{001b}[0m")
    );
    assert_eq!(
        Logger::format(&c2_max5, &mk(vec!["%C".into(), "hello world".into()])),
        format!("{prefix}hello\u{001b}[0m...")
    );

    // 2. 256-color index 0 (\x1b[38;5;0m) stays active and closes on truncation, while
    //    explicit \x1b[0m or \x1b[m resets SGR so later truncation does not add a redundant reset.
    let max4 = ExporterConfig::new().with_max_length(4);
    assert_eq!(
        Logger::format(&max4, &mk(vec!["\u{001b}[38;5;0mabcdef\u{001b}[0m".into()])),
        "\u{001b}[38;5;0mabcd\u{001b}[0m..."
    );
    assert_eq!(
        Logger::format(&max4, &mk(vec!["\u{001b}[31mab\u{001b}[mcdef".into()])),
        "\u{001b}[31mab\u{001b}[mcd..."
    );
    assert_eq!(
        Logger::format(&max4, &mk(vec!["\u{001b}[31mab\u{001b}[0mcdef".into()])),
        "\u{001b}[31mab\u{001b}[0mcd..."
    );

    // 3. OSC 8 hyperlinks (ST and BEL terminators, with params, and combined with SGR).
    let max5 = ExporterConfig::new().with_max_length(5);
    assert_eq!(
        Logger::format(
            &max5,
            &mk(vec![
                "\u{001b}]8;;https://example.com\u{001b}\\hello world\u{001b}]8;;\u{001b}\\".into()
            ])
        ),
        "\u{001b}]8;;https://example.com\u{001b}\\hello\u{001b}]8;;\u{001b}\\..."
    );
    assert_eq!(
        Logger::format(
            &max5,
            &mk(vec![
                "\u{001b}]8;id=1;https://example.com\u{0007}hello world\u{001b}]8;;\u{0007}".into()
            ])
        ),
        "\u{001b}]8;id=1;https://example.com\u{0007}hello\u{001b}]8;;\u{001b}\\..."
    );
    assert_eq!(
        Logger::format(
            &max5,
            &mk(vec![
                "\u{001b}]8;;https://example.com\u{001b}\\\u{001b}[31mhello world\u{001b}[0m\u{001b}]8;;\u{001b}\\".into()
            ])
        ),
        "\u{001b}]8;;https://example.com\u{001b}\\\u{001b}[31mhello\u{001b}]8;;\u{001b}\\\u{001b}[0m..."
    );
    // Closed OSC 8 before truncation should not emit a duplicate OSC 8 terminator.
    assert_eq!(
        Logger::format(
            &max5,
            &mk(vec![
                "\u{001b}]8;;https://example.com\u{001b}\\hi\u{001b}]8;;\u{001b}\\ 12345".into()
            ])
        ),
        "\u{001b}]8;;https://example.com\u{001b}\\hi\u{001b}]8;;\u{001b}\\ 12..."
    );

    // 4. Split escape sequences across multiple push_str / %s calls.
    assert_eq!(
        Logger::format(
            &max4,
            &mk(vec![
                "%s%s%s%s".into(),
                "\u{001b}".into(),
                "[32".into(),
                "mabc".into(),
                "def\u{001b}[0m".into(),
            ])
        ),
        "\u{001b}[32mabcd\u{001b}[0m..."
    );
    assert_eq!(
        Logger::format(
            &max4,
            &mk(vec![
                "%s%s%s%s".into(),
                "\u{001b}]8;;https://ex".into(),
                "ample.com\u{001b}".into(),
                "\\abc".into(),
                "def".into(),
            ])
        ),
        "\u{001b}]8;;https://example.com\u{001b}\\abcd\u{001b}]8;;\u{001b}\\..."
    );

    // 5. max_length = 0 with styled text vs escape-only text.
    let max0 = ExporterConfig::new().with_max_length(0);
    assert_eq!(
        Logger::format(&max0, &mk(vec!["\u{001b}[31mabc\u{001b}[0m".into()])),
        "\u{001b}[31m\u{001b}[0m..."
    );
    assert_eq!(
        Logger::format(&max0, &mk(vec!["\u{001b}[31m\u{001b}[0m".into()])),
        "\u{001b}[31m\u{001b}[0m"
    );

    // 6. Multibyte UTF-8 combined with ANSI escapes.
    let max2 = ExporterConfig::new().with_max_length(2);
    assert_eq!(
        Logger::format(&max2, &mk(vec!["\u{001b}[36m你好世界\u{001b}[0m".into()])),
        "\u{001b}[36m你好\u{001b}[0m..."
    );

    // 7. %o checkpoint rollback restores ANSI state cleanly when stringify fails midway.
    let rollback_val = LogValue::Array(vec![
        LogValue::String("\u{001b}[31mred".into()),
        LogValue::Unformattable,
    ]);
    assert_eq!(
        Logger::format(
            &ExporterConfig::new().with_max_length(6),
            &mk(vec!["%o".into(), rollback_val])
        ),
        "[objec..."
    );

    // 8. Unterminated escapes: trailing ESC at EOF, non-CSI/OSC ESC, and newline resets.
    assert_eq!(
        Logger::format(&max5, &mk(vec!["abc\u{001b}".into()])),
        "abc\u{001b}"
    );
    assert_eq!(
        Logger::format(
            &ExporterConfig::new().with_max_length(3),
            &mk(vec!["abc\u{001b}".into()])
        ),
        "abc..."
    );
    assert_eq!(
        Logger::format(&max5, &mk(vec!["a\u{001b}Xbc".into()])),
        "a\u{001b}Xbc"
    );
    assert_eq!(
        Logger::format(&max4, &mk(vec!["\u{001b}[31\nabcdef".into()])),
        "\u{001b}[31\nabcd..."
    );
    assert_eq!(
        Logger::format(&max4, &mk(vec!["\u{001b}]8;;https://a\nabcdef".into()])),
        "\u{001b}]8;;https://a\nabcd..."
    );

    // 9. Multiline \r\n resets truncation; active SGR across non-truncated newline closes on line 2.
    assert_eq!(
        Logger::format(
            &max4,
            &mk(vec!["\u{001b}[31mhi\r\nabcdef\u{001b}[0m".into()])
        ),
        "\u{001b}[31mhi\nabcd\u{001b}[0m..."
    );
    assert_eq!(
        Logger::format(&max4, &mk(vec!["\u{001b}[31mabcdef\r\n12345".into()])),
        "\u{001b}[31mabcd\u{001b}[0m...\n1234..."
    );
}
