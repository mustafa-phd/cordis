//! pnpm dependency path parsing and virtual store entry filename hashing.

use serde::{Deserialize, Serialize};

use crate::version::compare_versions;

const RESERVED_VERSION_PREFIXES: &[&str] = &[
    "bitbucket",
    "catalog",
    "custom",
    "file",
    "git",
    "github",
    "gitlab",
    "http",
    "https",
    "jsr",
    "link",
    "npm",
    "runtime",
    "ssh",
    "workspace",
];

/// The length of `_<hash>` that pnpm appends to a hashed directory name.
const HASH_SUFFIX_LENGTH: usize = 33;

fn is_word_or_dot_or_dash(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')
}

/// Matches `^v?\d+\.\d+\.\d+(?:-[\w.-]+)?(?:\+[\w.-]+)?$`.
fn is_semver(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    if bytes.first() == Some(&b'v') {
        i = 1;
    }
    for seg in 0..3 {
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return false;
        }
        if seg < 2 {
            if bytes.get(i) != Some(&b'.') {
                return false;
            }
            i += 1;
        }
    }
    if i < bytes.len() && bytes[i] == b'-' {
        i += 1;
        let start = i;
        while i < bytes.len() && is_word_or_dot_or_dash(bytes[i]) {
            i += 1;
        }
        if i == start {
            return false;
        }
    }
    if i < bytes.len() && bytes[i] == b'+' {
        i += 1;
        let start = i;
        while i < bytes.len() && is_word_or_dot_or_dash(bytes[i]) {
            i += 1;
        }
        if i == start {
            return false;
        }
    }
    i == bytes.len()
}

/// Matches `^[A-Z][\w.-]*$` (case-insensitive).
fn is_valid_registry_name(s: &str) -> bool {
    let bytes = s.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    first.is_ascii_alphabetic() && bytes[1..].iter().all(|&b| is_word_or_dot_or_dash(b))
}

/// The version of a registry-qualified version slot `<registry>:<version>`.
fn parse_registry_qualified_version(version: &str) -> Option<&str> {
    let index = version.find(':')?;
    if index < 1 {
        return None;
    }
    let registry = &version[..index];
    if RESERVED_VERSION_PREFIXES.contains(&registry) || !is_valid_registry_name(registry) {
        return None;
    }
    let qualified = &version[index + 1..];
    if is_semver(qualified) {
        Some(qualified)
    } else {
        None
    }
}

/// The dependency path of a reference in a lockfile, as `refToRelative()` of `@pnpm/deps.path`.
pub fn ref_to_relative(reference: &str, alias: &str) -> String {
    if reference.starts_with('@') {
        return reference.to_string();
    }
    let Some(at_index) = reference.find('@') else {
        return format!("{alias}@{reference}");
    };
    let colon_index = reference.find(':');
    let bracket_index = reference.find('(');
    if colon_index.is_none_or(|c| at_index < c) && bracket_index.is_none_or(|b| at_index < b) {
        return reference.to_string();
    }
    format!("{alias}@{reference}")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedDepPath {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub local: bool,
}

pub fn parse_dep_path(dep_path: &str) -> Option<ParsedDepPath> {
    let id = dep_path.strip_prefix('/').unwrap_or(dep_path);
    if id.len() <= 1 {
        return None;
    }
    let index = id[1..].find('@').map(|offset| offset + 1)?;
    let name = id[..index].to_string();
    let raw = &id[index + 1..];
    let version = match raw.find('(') {
        Some(paren) => &raw[..paren],
        None => raw,
    };
    let parsed_version = if is_semver(version) {
        Some(version.to_string())
    } else {
        parse_registry_qualified_version(version).map(str::to_string)
    };
    Some(ParsedDepPath {
        name,
        version: parsed_version,
        local: version.starts_with("file:"),
    })
}

fn unescaped(dep_path: &str) -> String {
    if let Some(rest) = dep_path.strip_prefix("file:") {
        return format!("file+{rest}");
    }
    dep_path.strip_prefix('/').unwrap_or(dep_path).to_string()
}

fn is_ambiguous(dep_path: &str) -> bool {
    let before_paren = dep_path.split('(').next().unwrap_or("");
    let id = before_paren.strip_prefix('/').unwrap_or(before_paren);
    let is_file = id.starts_with("file:");
    let separator = if id.len() > 1 {
        id[1..].find('@').map(|o| o + 1)
    } else {
        None
    };
    if !is_file && separator.is_none() {
        return false;
    }
    let version = if is_file {
        id
    } else {
        &id[separator.unwrap() + 1..]
    };
    let Some(scheme_end) = version.find(':') else {
        return false;
    };
    if parse_registry_qualified_version(version).is_some() {
        return false;
    }
    let rest = &version[scheme_end + 1..];
    let rest = rest.strip_prefix("//").unwrap_or(rest);
    rest.bytes().any(|b| {
        matches!(
            b,
            b'+' | b'\\' | b':' | b'*' | b'?' | b'"' | b'<' | b'>' | b'|' | b'#'
        )
    })
}

fn sha256_hex_32(input: &str) -> String {
    let mut hex = cordis_core::sha256_hex(input.as_bytes());
    hex.truncate(32);
    hex
}

fn slice_utf16(s: &str, max_units: usize) -> String {
    let mut out = String::new();
    let mut units = 0;
    for ch in s.chars() {
        let len = ch.len_utf16();
        if units + len > max_units {
            break;
        }
        out.push(ch);
        units += len;
    }
    out
}

/// Computes `depPathToFilename()` of `@pnpm/deps.path` for a given pnpm version.
pub fn dep_path_to_filename(version: &str, dep_path: &str, max_length: usize) -> String {
    let escapes_trailing = compare_versions(version, "11.28.0") >= 0.0;
    let escapes_ambiguously = compare_versions(version, "11.28.5") >= 0.0;

    let mut filename: String = unescaped(dep_path)
        .chars()
        .map(|c| match c {
            '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '#' => '+',
            other => other,
        })
        .collect();

    if filename.contains('(') {
        if filename.ends_with(')') {
            filename.pop();
        }
        filename = filename.replace(")(", "_").replace(['(', ')'], "_");
    }

    let ambiguous = escapes_ambiguously && is_ambiguous(dep_path);
    let hash_input = if ambiguous {
        dep_path.to_string()
    } else {
        filename.clone()
    };

    let mut trailing = false;
    if escapes_trailing {
        let trimmed_len = filename.trim_end_matches(['.', ' ']).len();
        trailing = trimmed_len < filename.len();
        if trailing {
            let count = filename[trimmed_len..].chars().count();
            filename.truncate(trimmed_len);
            for _ in 0..count {
                filename.push('+');
            }
        }
    }

    let utf16_len: usize = filename.encode_utf16().count();
    let has_upper = filename != filename.to_lowercase() && !filename.starts_with("file+");

    if ambiguous || trailing || utf16_len > max_length || has_upper {
        let hash = sha256_hex_32(&hash_input);
        let prefix_len = max_length.saturating_sub(HASH_SUFFIX_LENGTH);
        let prefix = slice_utf16(&filename, prefix_len);
        return format!("{prefix}_{hash}");
    }

    filename
}

/// Whether a store entry name may belong to a `file:` dependency, judged from the name alone.
pub fn may_be_file_directory(directory: &str, max_length: usize) -> bool {
    if directory.starts_with("file+") || directory.contains("@file+") {
        return true;
    }
    if directory.len() >= HASH_SUFFIX_LENGTH {
        let split = directory.len() - HASH_SUFFIX_LENGTH;
        if directory.is_char_boundary(split) {
            let suffix = &directory[split..];
            if let Some(hex) = suffix.strip_prefix('_')
                && hex.len() == 32
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                let prefix_utf16_len = directory[..split].encode_utf16().count();
                return prefix_utf16_len >= max_length.saturating_sub(HASH_SUFFIX_LENGTH);
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_ref_to_relative() {
        assert_eq!(ref_to_relative("1.0.0", "alpha"), "alpha@1.0.0");
        assert_eq!(
            ref_to_relative("@scope/pkg@1.0.0", "alias"),
            "@scope/pkg@1.0.0"
        );
        assert_eq!(ref_to_relative("real@1.0.0", "alias"), "real@1.0.0");
        assert_eq!(
            ref_to_relative("1.0.0(peer@2.0.0)", "alpha"),
            "alpha@1.0.0(peer@2.0.0)"
        );
        assert_eq!(
            ref_to_relative("https://example.com/a@1.tgz", "alpha"),
            "alpha@https://example.com/a@1.tgz"
        );
    }

    #[test]
    fn parses_dep_paths() {
        assert_eq!(
            parse_dep_path("alpha@1.0.0"),
            Some(ParsedDepPath {
                name: "alpha".into(),
                version: Some("1.0.0".into()),
                local: false,
            })
        );
        assert_eq!(
            parse_dep_path("/@scope/pkg@1.2.3-beta.1(peer@2.0.0)"),
            Some(ParsedDepPath {
                name: "@scope/pkg".into(),
                version: Some("1.2.3-beta.1".into()),
                local: false,
            })
        );
        assert_eq!(
            parse_dep_path("local@file:local"),
            Some(ParsedDepPath {
                name: "local".into(),
                version: None,
                local: true,
            })
        );
        assert_eq!(
            parse_dep_path("pkg@customReg:1.2.3"),
            Some(ParsedDepPath {
                name: "pkg".into(),
                version: Some("1.2.3".into()),
                local: false,
            })
        );
        assert_eq!(
            parse_dep_path("pkg@npm:1.2.3"),
            Some(ParsedDepPath {
                name: "pkg".into(),
                version: None,
                local: false,
            })
        );
        assert_eq!(parse_dep_path("no-at-sign"), None);
    }

    #[test]
    fn matches_pnpm_dep_path_to_filename_rules() {
        for version in ["10.33.0", "11.28.5"] {
            assert_eq!(
                dep_path_to_filename(version, "peer-user@1.0.0(alpha@2.0.0)", 120),
                "peer-user@1.0.0_alpha@2.0.0"
            );
            assert_eq!(
                dep_path_to_filename(version, "Upper@1.0.0", 120),
                "Upper@1.0.0_2f38233065cbb506de7089bd7fce2421"
            );
        }

        // pnpm 11.28.0 escapes trailing dots and spaces and hashes
        let trailing_old = dep_path_to_filename("10.33.0", "foo@1.0.0.", 120);
        let trailing_new = dep_path_to_filename("11.28.0", "foo@1.0.0.", 120);
        assert_eq!(trailing_old, "foo@1.0.0.");
        assert!(trailing_new.starts_with("foo@1.0.0+_"));
        assert_eq!(trailing_new.len(), "foo@1.0.0+".len() + 33);

        // pnpm 11.28.5 disambiguates URLs that escape to the same name
        let a = dep_path_to_filename("11.28.5", "foo@https://example.com/a#b.tgz", 120);
        let b = dep_path_to_filename("11.28.5", "foo@https://example.com/a+b.tgz", 120);
        assert_ne!(a, b);
    }

    #[test]
    fn detects_may_be_file_directory() {
        assert!(may_be_file_directory("file+local", 120));
        assert!(may_be_file_directory("dep@file+local", 120));
        let truncated = dep_path_to_filename(
            "10.33.0",
            "@review/a-long-local-package-name-beyond-the-limit@file:local",
            60,
        );
        assert!(!truncated.contains("file+"));
        assert!(may_be_file_directory(&truncated, 60));
        assert!(!may_be_file_directory("alpha@1.0.0", 60));
        assert!(!may_be_file_directory(
            "Upper@1.0.0_2f38233065cbb506de7089bd7fce2421",
            120
        ));
    }

    #[test]
    fn hashes_empty_and_non_ascii_inputs_with_fips_180_4_prefix() {
        assert_eq!(sha256_hex_32(""), "e3b0c44298fc1c149afbf4c8996fb924");
        assert_eq!(
            sha256_hex_32("Upper@1.0.0"),
            "2f38233065cbb506de7089bd7fce2421"
        );
        assert_eq!(
            sha256_hex_32("café@1.0.0"),
            "2f6c1d0758947c20951bb410888b8026"
        );
        assert_eq!(
            sha256_hex_32("日本語@1.0.0"),
            "43acc5c01eba36ce733316794e39b4f4"
        );
    }
}
