use crate::manifest::ManifestValue;

use super::parser::MAX_DEPTH;
use super::{parse_manifest_value, unescape_json_str_inner, write_escaped_string};

#[test]
fn unescapes_all_rfc8259_escapes_and_surrogate_pairs() {
    assert_eq!(
        unescape_json_str_inner("plain text").as_deref(),
        Some("plain text")
    );
    assert_eq!(
        unescape_json_str_inner(r#"\" \\ \/ \b \f \n \r \t"#).as_deref(),
        Some("\" \\ / \x08 \x0c \n \r \t")
    );
    assert_eq!(
        unescape_json_str_inner(r"\u0041\u00e9\u4e2d\u0000").as_deref(),
        Some("Aé中\0")
    );
    // UTF-16 surrogate pair for U+1F600 (😀) and U+1D11E (𝄞)
    assert_eq!(
        unescape_json_str_inner(r"hi \uD83D\uDE00 \ud834\udd1e!").as_deref(),
        Some("hi 😀 𝄞!")
    );
}

#[test]
fn rejects_invalid_json_string_escapes_and_control_bytes() {
    // Unknown escape
    assert_eq!(unescape_json_str_inner(r"bad\x20escape"), None);
    // Trailing backslash
    assert_eq!(unescape_json_str_inner(r"trailing\"), None);
    // Unescaped quote
    assert_eq!(unescape_json_str_inner("un\"escaped"), None);
    // Unescaped control characters < 0x20
    assert_eq!(unescape_json_str_inner("line\nbreak"), None);
    assert_eq!(unescape_json_str_inner("tab\there"), None);
    assert_eq!(unescape_json_str_inner("null\x00byte"), None);
    assert_eq!(unescape_json_str_inner("ctrl\x1fbyte"), None);
    // Truncated or non-hex \u
    assert_eq!(unescape_json_str_inner(r"\u123"), None);
    assert_eq!(unescape_json_str_inner(r"\u123g"), None);
    // Lone high surrogate
    assert_eq!(unescape_json_str_inner(r"\uD83D"), None);
    assert_eq!(unescape_json_str_inner(r"\uD83Dabc"), None);
    assert_eq!(unescape_json_str_inner(r"\uD83D\u0041"), None);
    // Lone low surrogate
    assert_eq!(unescape_json_str_inner(r"\uDE00"), None);
}

#[test]
fn escapes_strings_per_rfc8259() {
    let mut out = String::new();
    write_escaped_string("a\"b\\c\x08\x0c\n\r\t\x00\x1f😀", &mut out);
    assert_eq!(out, r#""a\"b\\c\b\f\n\r\t\u0000\u001f😀""#);
}

#[test]
fn parses_manifest_values_and_rejects_malformed_json() {
    let parsed =
        parse_manifest_value(r#"{"b": 1, "a": [true, false, null, -42, 1.5, "ok\n"], "b": 2}"#)
            .unwrap();
    assert_eq!(
        parsed,
        ManifestValue::Object(vec![
            ("b".into(), ManifestValue::Int(2)),
            (
                "a".into(),
                ManifestValue::Array(vec![
                    ManifestValue::Bool(true),
                    ManifestValue::Bool(false),
                    ManifestValue::Null,
                    ManifestValue::Int(-42),
                    ManifestValue::Float(1.5),
                    ManifestValue::String("ok\n".into()),
                ])
            ),
        ])
    );

    assert!(parse_manifest_value("").is_err());
    assert!(parse_manifest_value("[1,]").is_err());
    assert!(parse_manifest_value(r#"{"a":1,}"#).is_err());
    assert!(parse_manifest_value("01").is_err());
    assert!(parse_manifest_value("1.").is_err());
    assert!(parse_manifest_value("1e").is_err());
    assert!(parse_manifest_value("true false").is_err());
    // Nesting depth limit
    let deep = "[".repeat(MAX_DEPTH + 1) + &"]".repeat(MAX_DEPTH + 1);
    assert!(parse_manifest_value(&deep).is_err());
}
