//! Yarn Classic (`yarn.lock` v1) pattern-to-version parser.

use std::borrow::Cow;
use std::collections::BTreeMap;

#[doc(hidden)]
pub fn unquote_cow(value: &str) -> Cow<'_, str> {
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
        #[cfg(not(target_arch = "wasm32"))]
        let parsed = sonic_rs::from_str::<String>(value).ok();
        #[cfg(target_arch = "wasm32")]
        let parsed = serde_json::from_str::<String>(value).ok();
        if let Some(parsed) = parsed {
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
