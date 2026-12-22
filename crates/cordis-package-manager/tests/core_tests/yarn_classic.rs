use std::borrow::Cow;

use cordis_package_manager::yarn_classic::*;

#[test]
fn parses_quoted_and_unquoted_patterns_and_versions() {
    let lock = [
        "# yarn lockfile v1",
        "",
        "\"alpha@https://example.com/alpha,one.tgz\", \"alpha@~1.0.0\":",
        "  version \"1.0.0\"",
        "  resolved \"https://example.com/alpha,one.tgz#sha1-a\"",
        "",
        "beta@^2.0.0:",
        "  version \"2.0.0\"",
        "  resolved \"https://registry.example/beta/-/beta-2.0.0.tgz#sha1-b\"",
        "",
    ]
    .join("\r\n");

    let versions = parse_lock_versions(&lock);
    assert_eq!(
        versions.get("alpha@https://example.com/alpha,one.tgz"),
        Some(&"1.0.0".to_string())
    );
    assert_eq!(versions.get("alpha@~1.0.0"), Some(&"1.0.0".to_string()));
    assert_eq!(versions.get("beta@^2.0.0"), Some(&"2.0.0".to_string()));
    assert_eq!(versions.len(), 3);
}

#[test]
fn handles_unquoted_version_and_invalid_json_quote() {
    let lock = "\"bad\\escape\":\n  version 1.2.3\n";
    let versions = parse_lock_versions(lock);
    assert_eq!(versions.get("\"bad\\escape\""), Some(&"1.2.3".to_string()));
}

#[test]
fn unquotes_rfc8259_escapes_unicode_surrogates_and_rejects_control_chars() {
    assert_eq!(
        unquote_cow(r#""a\"b\\c\/d\b\f\n\r\t""#),
        Cow::<str>::Owned("a\"b\\c/d\x08\x0c\n\r\t".into())
    );
    assert_eq!(
        unquote_cow(r#""\u0041\uD83D\uDE00""#),
        Cow::<str>::Owned("A😀".into())
    );
    // Unescaped control byte < 0x20 falls back to borrowed original
    let with_ctrl = "\"foo\x01bar\"";
    assert_eq!(unquote_cow(with_ctrl), Cow::Borrowed(with_ctrl));
    // Lone high surrogate falls back to borrowed original
    let lone_hi = r#""\uD83D""#;
    assert_eq!(unquote_cow(lone_hi), Cow::Borrowed(lone_hi));
    // Lone low surrogate falls back to borrowed original
    let lone_lo = r#""\uDE00""#;
    assert_eq!(unquote_cow(lone_lo), Cow::Borrowed(lone_lo));
}
