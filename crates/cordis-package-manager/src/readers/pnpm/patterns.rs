use std::path::Path;

use crate::files::read_text;
use crate::readers::ReaderError;
use crate::yaml::{YamlValue, parse_yaml};

pub(super) const DEPENDENCY_FIELDS: [&str; 3] =
    ["dependencies", "devDependencies", "optionalDependencies"];
pub(super) const SNAPSHOT_FIELDS: [&str; 2] = ["dependencies", "optionalDependencies"];

/// Linear-time wildcard glob matcher where `*` matches any sequence of bytes
/// and all other characters match literally (replaces `new RegExp(...)` without regex).
pub fn wildcard_match(pattern: &str, input: &str) -> bool {
    let p = pattern.as_bytes();
    let s = input.as_bytes();
    let (mut pi, mut si) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_si: usize = 0;

    while si < s.len() {
        if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_si = si;
        } else if pi < p.len() && p[pi] == s[si] {
            pi += 1;
            si += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_si += 1;
            si = star_si;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Match an alias against pnpm hoist patterns (matching `@pnpm/config.matcher` without regex).
pub fn matches_hoist_patterns(patterns: &[String], input: &str) -> bool {
    if patterns.is_empty() {
        return false;
    }

    if !patterns.iter().any(|p| !p.starts_with('!')) {
        return !patterns.iter().any(|p| {
            p.strip_prefix('!')
                .is_some_and(|neg| wildcard_match(neg, input))
        });
    }

    let mut matched = false;
    for pat in patterns {
        if let Some(neg) = pat.strip_prefix('!') {
            if matched && wildcard_match(neg, input) {
                matched = false;
            }
        } else if !matched && wildcard_match(pat, input) {
            matched = true;
        }
    }
    matched
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HoistType {
    Public,
    Private,
}

pub(super) fn hoist_type_for(
    public_patterns: &[String],
    private_patterns: &[String],
    alias: &str,
) -> Option<HoistType> {
    if matches_hoist_patterns(public_patterns, alias) {
        Some(HoistType::Public)
    } else if matches_hoist_patterns(private_patterns, alias) {
        Some(HoistType::Private)
    } else {
        None
    }
}

/// Extract leading `major.minor.patch` from `pnpm@<major>.<minor>.<patch>...` without regex.
pub(super) fn parse_pnpm_package_manager_version(spec: &str) -> Option<&str> {
    let rest = spec.strip_prefix("pnpm@")?;
    let bytes = rest.as_bytes();
    let mut i = 0;
    for seg in 0..3 {
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return None;
        }
        if seg < 2 {
            if bytes.get(i) != Some(&b'.') {
                return None;
            }
            i += 1;
        }
    }
    Some(&rest[..i])
}

pub(super) fn reference_of(value: &YamlValue) -> Option<&str> {
    match value {
        YamlValue::String(s) => Some(s.as_str()),
        YamlValue::Map(_) => value.get("version").and_then(YamlValue::as_str),
        _ => None,
    }
}

pub(super) fn string_vec(value: Option<&YamlValue>) -> Vec<String> {
    value
        .and_then(YamlValue::as_seq)
        .map(|seq| {
            seq.iter()
                .filter_map(YamlValue::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

pub(super) async fn read_records(
    root: &Path,
) -> Result<(Option<YamlValue>, Option<YamlValue>), ReaderError> {
    let modules_path = root.join("node_modules/.modules.yaml");
    let lock_path = root.join("node_modules/.pnpm/lock.yaml");
    let (modules_text, lock_text) =
        tokio::try_join!(read_text(&modules_path), read_text(&lock_path),)?;
    let modules = match modules_text {
        Some(text) => Some(parse_yaml(&text)?),
        None => None,
    };
    let lock = match lock_text {
        Some(text) => Some(parse_yaml(&text)?),
        None => None,
    };
    Ok((modules, lock))
}
