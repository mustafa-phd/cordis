//! Yarn Classic (`yarn.lock` v1) pattern-to-version parser.

use std::borrow::Cow;
use std::collections::BTreeMap;

fn unquote_cow(value: &str) -> Cow<'_, str> {
    let bytes = value.as_bytes();
    if bytes.len() >= 2 && bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"' {
        let inner = &value[1..value.len() - 1];
        if !inner
            .as_bytes()
            .iter()
            .any(|&b| b == b'\\' || b == b'"' || b < 0x20)
        {
            return Cow::Borrowed(inner);
        }
        if let Some(parsed) = crate::json::unescape_json_str_inner(inner) {
            return Cow::Owned(parsed);
        }
    }
    Cow::Borrowed(value)
}

/// Extracts all tokens matching `/"(?:[^"\\]|\\.)*"|[^\s",:[\]\\]+/g`.
fn match_lockfile_strings(line: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            let start = i;
            i += 1;
            let mut closed = false;
            while i < bytes.len() {
                match bytes[i] {
                    b'\\' => {
                        i += 1;
                        if i < bytes.len() {
                            if bytes[i] < 0x80 {
                                i += 1;
                            } else {
                                i += line[i..].chars().next().unwrap().len_utf8();
                            }
                        }
                    }
                    b'"' => {
                        i += 1;
                        closed = true;
                        break;
                    }
                    c if c < 0x80 => {
                        i += 1;
                    }
                    _ => {
                        i += line[i..].chars().next().unwrap().len_utf8();
                    }
                }
            }
            if closed {
                tokens.push(&line[start..i]);
            } else {
                // Unterminated quote: match nothing for the opening `"` and advance past it
                i = start + 1;
            }
        } else if b < 0x80 {
            if b.is_ascii_whitespace() || matches!(b, b',' | b':' | b'[' | b']' | b'\\') {
                i += 1;
            } else {
                let start = i;
                while i < bytes.len() {
                    let c = bytes[i];
                    if c < 0x80 {
                        if c.is_ascii_whitespace()
                            || matches!(c, b'"' | b',' | b':' | b'[' | b']' | b'\\')
                        {
                            break;
                        }
                        i += 1;
                    } else {
                        let ch = line[i..].chars().next().unwrap();
                        if ch.is_whitespace() {
                            break;
                        }
                        i += ch.len_utf8();
                    }
                }
                tokens.push(&line[start..i]);
            }
        } else {
            let ch = line[i..].chars().next().unwrap();
            if ch.is_whitespace() {
                i += ch.len_utf8();
            } else {
                let start = i;
                i += ch.len_utf8();
                while i < bytes.len() {
                    let c = line[i..].chars().next().unwrap();
                    if c.is_whitespace() || matches!(c, '"' | ',' | ':' | '[' | ']' | '\\') {
                        break;
                    }
                    i += c.len_utf8();
                }
                tokens.push(&line[start..i]);
            }
        }
    }

    tokens
}

/// Returns the `(pattern, version)` pairs in a Yarn Classic `yarn.lock` with zero-copy borrowing.
pub fn parse_lock_versions_pairs(text: &str) -> Vec<(Cow<'_, str>, Cow<'_, str>)> {
    let mut versions = Vec::new();
    let mut patterns: Vec<Cow<'_, str>> = Vec::new();

    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        let first_byte = match line.as_bytes().first() {
            Some(&b) => b,
            None => continue,
        };
        if first_byte == b'#' {
            continue;
        }
        let starts_with_ws = if first_byte < 0x80 {
            first_byte.is_ascii_whitespace()
        } else {
            line.chars().next().is_some_and(char::is_whitespace)
        };
        if !starts_with_ws {
            patterns.clear();
            for token in match_lockfile_strings(line) {
                patterns.push(unquote_cow(token));
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("  version ") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                let version = unquote_cow(trimmed);
                for pattern in &patterns {
                    versions.push((pattern.clone(), version.clone()));
                }
            }
        }
    }

    versions
}

/// Returns the version of each pattern in a Yarn Classic `yarn.lock`.
pub fn parse_lock_versions(text: &str) -> BTreeMap<String, String> {
    parse_lock_versions_pairs(text)
        .into_iter()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
