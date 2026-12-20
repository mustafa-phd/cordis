//! Package manifest validation, dependency updates, and format-preserving serialization.

use std::cmp::Ordering;

use serde_json::{Map, Number, Value};

/// The dependency fields that an installation reads. `peerDependencies` is not one of them.
pub const FIELDS: [&str; 3] = ["dependencies", "devDependencies", "optionalDependencies"];

fn is_scope_first(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'*' | b'~')
}

fn is_scope_rest(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'*' | b'.' | b'_' | b'~')
}

fn is_pkg_first(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'~')
}

fn is_pkg_rest(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// Matches `^(?:@[a-z0-9-*~][a-z0-9-*._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$` (case-insensitive).
pub fn is_valid_package_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 214 {
        return false;
    }
    let bytes = name.as_bytes();
    let rest = if bytes[0] == b'@' {
        let Some(slash) = bytes.iter().position(|&b| b == b'/') else {
            return false;
        };
        if slash < 2 {
            return false;
        }
        if !is_scope_first(bytes[1]) || !bytes[2..slash].iter().all(|&b| is_scope_rest(b)) {
            return false;
        }
        &bytes[slash + 1..]
    } else {
        bytes
    };
    if rest.is_empty() {
        return false;
    }
    is_pkg_first(rest[0]) && rest[1..].iter().all(|&b| is_pkg_rest(b))
}

/// Validate and normalize dependency change entries.
pub fn normalize_changes(
    entries: Vec<(String, Option<String>)>,
) -> Result<Vec<(String, Option<String>)>, String> {
    let mut result = Vec::with_capacity(entries.len());
    for (name, spec) in entries {
        if !is_valid_package_name(&name) {
            return Err(format!("invalid package name \"{name}\""));
        }
        if let Some(ref s) = spec {
            if s.trim().is_empty() {
                return Err(format!(
                    "invalid spec for \"{name}\", expected a non-empty string or null"
                ));
            }
        }
        result.push((name, spec));
    }
    Ok(result)
}

/// Primary weight approximating ICU `en` collation for ASCII package-name characters:
/// `_-:.@*/~0123456789aAbBcCdDeEfFgGhHiIjJkKlLmMnNoOpPqQrRsStTuUvVwWxXyYzZ`.
fn en_primary_weight(c: char) -> u32 {
    match c {
        '_' => 1,
        '-' => 2,
        ':' => 3,
        '.' => 4,
        '@' => 5,
        '*' => 6,
        '/' => 7,
        '~' => 8,
        '0'..='9' => 10 + (c as u32 - '0' as u32),
        'a'..='z' => 30 + (c as u32 - 'a' as u32),
        'A'..='Z' => 30 + (c as u32 - 'A' as u32),
        other => 1000 + (other.to_ascii_lowercase() as u32),
    }
}

/// Tertiary weight: lowercase before uppercase (`a` < `A`) matching `localeCompare(b, 'en')`.
fn en_tertiary_weight(c: char) -> u8 {
    if c.is_ascii_uppercase() {
        1
    } else {
        0
    }
}

/// Compare two dependency keys in `en` locale order.
pub fn en_locale_cmp(a: &str, b: &str) -> Ordering {
    let mut ca = a.chars();
    let mut cb = b.chars();
    loop {
        match (ca.next(), cb.next()) {
            (Some(x), Some(y)) => {
                let ord = en_primary_weight(x).cmp(&en_primary_weight(y));
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (None, None) => break,
        }
    }
    for (x, y) in a.chars().zip(b.chars()) {
        let ord = en_tertiary_weight(x).cmp(&en_tertiary_weight(y));
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.cmp(b)
}

fn is_sorted(map: &Map<String, Value>) -> bool {
    let mut prev: Option<&str> = None;
    for key in map.keys() {
        if let Some(p) = prev {
            if en_locale_cmp(p, key) == Ordering::Greater {
                return false;
            }
        }
        prev = Some(key.as_str());
    }
    true
}

/// Apply the changes to a manifest object. A dependency is updated in every
/// field of `FIELDS` that declares it (`peerDependencies` is omitted), and is
/// added to `dependencies` otherwise. A removed dependency is removed from
/// every field of `FIELDS`. A field whose keys were sorted stays sorted.
pub fn apply_changes(manifest: &mut Value, changes: &[(String, Option<String>)]) {
    let Some(root) = manifest.as_object_mut() else {
        return;
    };

    let mut sorted = [false; 3];
    for (i, field) in FIELDS.iter().enumerate() {
        if let Some(obj) = root.get(*field).and_then(Value::as_object) {
            sorted[i] = is_sorted(obj);
        }
    }

    for (name, spec) in changes {
        let Some(spec) = spec else {
            for field in FIELDS {
                if let Some(obj) = root.get_mut(field).and_then(Value::as_object_mut) {
                    obj.shift_remove(name);
                }
            }
            continue;
        };

        let mut target_fields: Vec<&str> = FIELDS
            .iter()
            .copied()
            .filter(|field| {
                root.get(*field)
                    .and_then(Value::as_object)
                    .is_some_and(|obj| obj.contains_key(name))
            })
            .collect();

        if target_fields.is_empty() {
            if !root.get("dependencies").is_some_and(Value::is_object) {
                root.insert("dependencies".to_string(), Value::Object(Map::new()));
            }
            target_fields.push("dependencies");
        }

        for field in target_fields {
            if let Some(obj) = root.get_mut(field).and_then(Value::as_object_mut) {
                obj.insert(name.clone(), Value::String(spec.clone()));
            }
        }
    }

    for (i, field) in FIELDS.iter().enumerate() {
        if !sorted[i] {
            continue;
        }
        if let Some(obj) = root.get_mut(*field).and_then(Value::as_object_mut) {
            let mut entries: Vec<(String, Value)> = std::mem::take(obj).into_iter().collect();
            entries.sort_by(|(a, _), (b, _)| en_locale_cmp(a, b));
            for (k, v) in entries {
                obj.insert(k, v);
            }
        }
    }
}

/// Normalize whole-number f64 values (which `serde-wasm-bindgen` may produce for JS integers)
/// into integer `serde_json::Number` so JSON formatting matches `JSON.stringify`.
pub fn normalize_json_numbers(value: &mut Value) {
    match value {
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                if n.as_i64().is_none()
                    && n.as_u64().is_none()
                    && f.is_finite()
                    && f.fract() == 0.0
                    && f >= -(1i64 << 53) as f64
                    && f <= (1i64 << 53) as f64
                {
                    *n = Number::from(f as i64);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                normalize_json_numbers(item);
            }
        }
        Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                normalize_json_numbers(v);
            }
        }
        _ => {}
    }
}

fn detect_indent(original: &str) -> &str {
    let bytes = original.as_bytes();
    if bytes.is_empty() || (bytes[0] != b'{' && bytes[0] != b'[') {
        return "  ";
    }
    let after_open = if bytes.get(1) == Some(&b'\r') && bytes.get(2) == Some(&b'\n') {
        &original[3..]
    } else if bytes.get(1) == Some(&b'\n') {
        &original[2..]
    } else {
        return "  ";
    };
    let indent_len = after_open
        .bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .count();
    if indent_len > 0 {
        &after_open[..indent_len]
    } else {
        "  "
    }
}

/// Error returned when serializing a package manifest fails.
#[derive(Debug)]
pub enum ManifestError {
    Serialize(serde_json::Error),
    Utf8(std::string::FromUtf8Error),
}

impl std::fmt::Display for ManifestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Serialize(err) => write!(f, "manifest JSON serialization failed: {err}"),
            Self::Utf8(err) => write!(f, "manifest UTF-8 encoding failed: {err}"),
        }
    }
}

impl std::error::Error for ManifestError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Serialize(err) => Some(err),
            Self::Utf8(err) => Some(err),
        }
    }
}

/// Serialize a manifest with the indentation and line endings of its original text.
pub fn stringify_manifest(manifest: &Value, original: &str) -> Result<String, ManifestError> {
    stringify_serializable(manifest, original)
}

fn stringify_serializable<T: serde::Serialize + ?Sized>(
    manifest: &T,
    original: &str,
) -> Result<String, ManifestError> {
    let indent = detect_indent(original);
    let eol = if original.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };

    let mut buf = Vec::new();
    let formatter = serde_json::ser::PrettyFormatter::with_indent(indent.as_bytes());
    let mut ser = serde_json::Serializer::with_formatter(&mut buf, formatter);
    manifest
        .serialize(&mut ser)
        .map_err(ManifestError::Serialize)?;
    let mut text = String::from_utf8(buf).map_err(ManifestError::Utf8)?;

    if eol != "\n" {
        text = text.replace('\n', eol);
    }
    if original.ends_with('\n') {
        text.push_str(eol);
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn updates_dependency_in_declaring_field_or_adds_to_dependencies() {
        let mut manifest = json!({
            "dependencies": { "a": "1" },
            "devDependencies": { "b": "1" }
        });
        apply_changes(
            &mut manifest,
            &[
                ("b".into(), Some("2".into())),
                ("c".into(), Some("1".into())),
            ],
        );
        assert_eq!(
            manifest,
            json!({
                "dependencies": { "a": "1", "c": "1" },
                "devDependencies": { "b": "2" }
            })
        );
    }

    #[test]
    fn removes_dependency_from_every_field_except_peer() {
        let mut manifest = json!({
            "dependencies": { "a": "1" },
            "optionalDependencies": { "a": "1" },
            "peerDependencies": { "a": "1" }
        });
        apply_changes(&mut manifest, &[("a".into(), None)]);
        assert_eq!(
            manifest,
            json!({
                "dependencies": {},
                "optionalDependencies": {},
                "peerDependencies": { "a": "1" }
            })
        );
    }

    #[test]
    fn keeps_sorted_field_sorted_and_unsorted_field_unsorted() {
        let mut manifest = json!({
            "dependencies": { "b": "1", "d": "1" },
            "devDependencies": { "z": "1", "y": "1" }
        });
        apply_changes(
            &mut manifest,
            &[
                ("c".into(), Some("1".into())),
                ("a".into(), Some("1".into())),
            ],
        );
        let dep_keys: Vec<&String> = manifest["dependencies"]
            .as_object()
            .unwrap()
            .keys()
            .collect();
        assert_eq!(dep_keys, vec!["a", "b", "c", "d"]);
        let dev_keys: Vec<&String> = manifest["devDependencies"]
            .as_object()
            .unwrap()
            .keys()
            .collect();
        assert_eq!(dev_keys, vec!["z", "y"]);
    }

    #[test]
    fn preserves_indent_crlf_and_trailing_newline() {
        let original = "{\r\n    \"name\": \"x\"\r\n}\r\n";
        let manifest: Value = serde_json::from_str(original).unwrap();
        assert_eq!(stringify_manifest(&manifest, original).unwrap(), original);

        let tabs = "{\n\t\"name\": \"x\",\n\t\"dependencies\": {}\n}";
        let manifest2: Value = serde_json::from_str(tabs).unwrap();
        assert_eq!(stringify_manifest(&manifest2, tabs).unwrap(), tabs);

        let compact = "{\"name\":\"x\"}";
        let manifest3: Value = serde_json::from_str(compact).unwrap();
        assert_eq!(
            stringify_manifest(&manifest3, compact).unwrap(),
            "{\n  \"name\": \"x\"\n}"
        );
    }

    #[test]
    fn propagates_serialization_errors_without_panicking() {
        struct FailingManifest;

        impl serde::Serialize for FailingManifest {
            fn serialize<S: serde::Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("injected serialization failure"))
            }
        }

        let err = stringify_serializable(&FailingManifest, "{}").unwrap_err();
        assert!(matches!(err, ManifestError::Serialize(_)));
        assert!(err.to_string().contains("injected serialization failure"));
        assert!(std::error::Error::source(&err).is_some());
    }

    #[test]
    fn validates_package_names_and_specs() {
        assert!(normalize_changes(vec![("@scope/pkg".into(), Some("^1.0.0".into()))]).is_ok());
        assert!(normalize_changes(vec![("LegacyUpper".into(), Some("1.0.0".into()))]).is_ok());
        assert!(normalize_changes(vec![("a".into(), None)]).is_ok());

        assert!(normalize_changes(vec![("../a".into(), Some("1".into()))]).is_err());
        assert!(normalize_changes(vec![("a".into(), Some("".into()))]).is_err());
        assert!(normalize_changes(vec![("a".into(), Some("   ".into()))]).is_err());
        let too_long = "a".repeat(215);
        assert!(normalize_changes(vec![(too_long, Some("1".into()))]).is_err());
    }
}
