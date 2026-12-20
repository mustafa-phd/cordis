//! Package manifest validation, dependency updates, and format-preserving serialization.

use std::cmp::Ordering;
use std::fmt;

use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Deserialize, Serialize, Serializer};

/// The dependency fields that an installation reads. `peerDependencies` is not one of them.
pub const FIELDS: [&str; 3] = ["dependencies", "devDependencies", "optionalDependencies"];

/// Typed `serde` representation of a JSON manifest value preserving object key order.
///
/// Used both for binary `postcard` transport across the WASM boundary and direct
/// native manifest editing/formatting without `serde_json::Value` round-trips.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ManifestValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Array(Vec<ManifestValue>),
    Object(Vec<(String, ManifestValue)>),
}

impl ManifestValue {
    /// Parse a JSON string directly into a [`ManifestValue`] preserving object key order,
    /// without allocating an intermediate `serde_json::Value`.
    pub fn parse_json(text: &str) -> Result<Self, ManifestError> {
        let mut de = serde_json::Deserializer::from_str(text);
        let value = deserialize_json_manifest(&mut de).map_err(ManifestError::Serialize)?;
        de.end().map_err(ManifestError::Serialize)?;
        Ok(value)
    }

    /// Returns a reference to the object entries if this value is an object.
    pub fn as_object(&self) -> Option<&[(String, ManifestValue)]> {
        match self {
            Self::Object(entries) => Some(entries),
            _ => None,
        }
    }

    /// Returns a mutable reference to the object entries if this value is an object.
    pub fn as_object_mut(&mut self) -> Option<&mut Vec<(String, ManifestValue)>> {
        match self {
            Self::Object(entries) => Some(entries),
            _ => None,
        }
    }

    /// Returns a string slice if this value is a string.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }

    /// Looks up a field on an object by key (last occurrence wins, matching JSON semantics).
    pub fn get(&self, key: &str) -> Option<&ManifestValue> {
        self.as_object()?
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }

    /// Looks up a mutable field on an object by key (last occurrence wins).
    pub fn get_mut(&mut self, key: &str) -> Option<&mut ManifestValue> {
        self.as_object_mut()?
            .iter_mut()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }
}

fn deserialize_json_manifest<'de, D>(deserializer: D) -> Result<ManifestValue, D::Error>
where
    D: de::Deserializer<'de>,
{
    struct ManifestJsonVisitor;

    impl<'de> Visitor<'de> for ManifestJsonVisitor {
        type Value = ManifestValue;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("any valid JSON value")
        }

        fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
            Ok(ManifestValue::Bool(v))
        }

        fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
            Ok(ManifestValue::Int(v))
        }

        fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
            if let Ok(i) = i64::try_from(v) {
                Ok(ManifestValue::Int(i))
            } else {
                Ok(ManifestValue::Float(v as f64))
            }
        }

        fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E> {
            Ok(ManifestValue::Float(v))
        }

        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
            Ok(ManifestValue::String(v.to_owned()))
        }

        fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
            Ok(ManifestValue::String(v))
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(ManifestValue::Null)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(ManifestValue::Null)
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            let mut items = Vec::with_capacity(seq.size_hint().unwrap_or(0));
            while let Some(elem) = seq.next_element_seed(ManifestJsonSeed)? {
                items.push(elem);
            }
            Ok(ManifestValue::Array(items))
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            let mut entries: Vec<(String, ManifestValue)> =
                Vec::with_capacity(map.size_hint().unwrap_or(0));
            while let Some(key) = map.next_key::<String>()? {
                let value = map.next_value_seed(ManifestJsonSeed)?;
                if let Some((_, existing)) = entries.iter_mut().find(|(k, _)| k == &key) {
                    *existing = value;
                } else {
                    entries.push((key, value));
                }
            }
            Ok(ManifestValue::Object(entries))
        }
    }

    struct ManifestJsonSeed;

    impl<'de> de::DeserializeSeed<'de> for ManifestJsonSeed {
        type Value = ManifestValue;

        fn deserialize<D2>(self, deserializer: D2) -> Result<Self::Value, D2::Error>
        where
            D2: de::Deserializer<'de>,
        {
            deserializer.deserialize_any(ManifestJsonVisitor)
        }
    }

    deserializer.deserialize_any(ManifestJsonVisitor)
}

/// Zero-copy JSON serializer wrapper for [`ManifestValue`] preserving object key order
/// and matching JavaScript `JSON.stringify` number formatting.
struct ManifestJson<'a>(&'a ManifestValue);

impl Serialize for ManifestJson<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            ManifestValue::Null => serializer.serialize_unit(),
            ManifestValue::Bool(b) => serializer.serialize_bool(*b),
            ManifestValue::Int(i) => serializer.serialize_i64(*i),
            ManifestValue::Float(f) => {
                if !f.is_finite() {
                    serializer.serialize_unit()
                } else if f.fract() == 0.0
                    && *f >= -(1i64 << 53) as f64
                    && *f <= (1i64 << 53) as f64
                {
                    serializer.serialize_i64(*f as i64)
                } else {
                    serializer.serialize_f64(*f)
                }
            }
            ManifestValue::String(s) => serializer.serialize_str(s),
            ManifestValue::Array(items) => {
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(&ManifestJson(item))?;
                }
                seq.end()
            }
            ManifestValue::Object(entries) => {
                // Deduplicate keys (last occurrence wins, keeping first position like JS / serde_json::Map)
                let mut deduped: Vec<(&str, &ManifestValue)> = Vec::with_capacity(entries.len());
                for (k, v) in entries {
                    if let Some((_, existing)) = deduped.iter_mut().find(|(ek, _)| *ek == k) {
                        *existing = v;
                    } else {
                        deduped.push((k.as_str(), v));
                    }
                }
                let mut map = serializer.serialize_map(Some(deduped.len()))?;
                for (k, v) in deduped {
                    map.serialize_entry(k, &ManifestJson(v))?;
                }
                map.end()
            }
        }
    }
}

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

fn is_sorted(entries: &[(String, ManifestValue)]) -> bool {
    let mut prev: Option<&str> = None;
    for (key, _) in entries {
        if let Some(p) = prev {
            if en_locale_cmp(p, key) == Ordering::Greater {
                return false;
            }
        }
        prev = Some(key.as_str());
    }
    true
}

fn obj_get<'a>(entries: &'a [(String, ManifestValue)], key: &str) -> Option<&'a ManifestValue> {
    entries.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn obj_get_mut<'a>(
    entries: &'a mut [(String, ManifestValue)],
    key: &str,
) -> Option<&'a mut ManifestValue> {
    entries
        .iter_mut()
        .rev()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v)
}

fn obj_contains_key(entries: &[(String, ManifestValue)], key: &str) -> bool {
    entries.iter().any(|(k, _)| k == key)
}

fn obj_remove(entries: &mut Vec<(String, ManifestValue)>, key: &str) {
    entries.retain(|(k, _)| k != key);
}

fn obj_insert(entries: &mut Vec<(String, ManifestValue)>, key: String, value: ManifestValue) {
    if let Some((_, existing)) = entries.iter_mut().find(|(k, _)| k == &key) {
        *existing = value;
    } else {
        entries.push((key, value));
    }
}

/// Apply the changes directly to a [`ManifestValue`] object. A dependency is updated in every
/// field of `FIELDS` that declares it (`peerDependencies` is omitted), and is added to
/// `dependencies` otherwise. A removed dependency is removed from every field of `FIELDS`.
/// A field whose keys were sorted stays sorted.
pub fn apply_changes(manifest: &mut ManifestValue, changes: &[(String, Option<String>)]) {
    let Some(root) = manifest.as_object_mut() else {
        return;
    };

    let mut sorted = [false; 3];
    for (i, field) in FIELDS.iter().enumerate() {
        if let Some(obj) = obj_get(root, field).and_then(ManifestValue::as_object) {
            sorted[i] = is_sorted(obj);
        }
    }

    for (name, spec) in changes {
        let Some(spec) = spec else {
            for field in FIELDS {
                if let Some(obj) = obj_get_mut(root, field).and_then(ManifestValue::as_object_mut) {
                    obj_remove(obj, name);
                }
            }
            continue;
        };

        let mut target_fields: Vec<&str> = FIELDS
            .iter()
            .copied()
            .filter(|field| {
                obj_get(root, field)
                    .and_then(ManifestValue::as_object)
                    .is_some_and(|obj| obj_contains_key(obj, name))
            })
            .collect();

        if target_fields.is_empty() {
            if !obj_get(root, "dependencies").is_some_and(|v| v.as_object().is_some()) {
                obj_insert(
                    root,
                    "dependencies".to_string(),
                    ManifestValue::Object(Vec::new()),
                );
            }
            target_fields.push("dependencies");
        }

        for field in target_fields {
            if let Some(obj) = obj_get_mut(root, field).and_then(ManifestValue::as_object_mut) {
                obj_insert(obj, name.clone(), ManifestValue::String(spec.clone()));
            }
        }
    }

    for (i, field) in FIELDS.iter().enumerate() {
        if !sorted[i] {
            continue;
        }
        if let Some(obj) = obj_get_mut(root, field).and_then(ManifestValue::as_object_mut) {
            obj.sort_by(|(a, _), (b, _)| en_locale_cmp(a, b));
        }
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

/// Error returned when parsing or serializing a package manifest fails.
#[derive(Debug)]
pub enum ManifestError {
    Serialize(serde_json::Error),
    Utf8(std::string::FromUtf8Error),
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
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

/// Serialize a [`ManifestValue`] directly to JSON with the indentation and line endings of
/// its original text, with zero intermediate `serde_json::Value` allocation.
pub fn stringify_manifest(
    manifest: &ManifestValue,
    original: &str,
) -> Result<String, ManifestError> {
    stringify_serializable(&ManifestJson(manifest), original)
}

fn stringify_serializable<T: Serialize + ?Sized>(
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

    fn obj(entries: Vec<(&str, ManifestValue)>) -> ManifestValue {
        ManifestValue::Object(entries.into_iter().map(|(k, v)| (k.into(), v)).collect())
    }

    fn s(v: &str) -> ManifestValue {
        ManifestValue::String(v.into())
    }

    #[test]
    fn updates_dependency_in_declaring_field_or_adds_to_dependencies() {
        let mut manifest = obj(vec![
            ("dependencies", obj(vec![("a", s("1"))])),
            ("devDependencies", obj(vec![("b", s("1"))])),
        ]);
        apply_changes(
            &mut manifest,
            &[
                ("b".into(), Some("2".into())),
                ("c".into(), Some("1".into())),
            ],
        );
        assert_eq!(
            manifest,
            obj(vec![
                ("dependencies", obj(vec![("a", s("1")), ("c", s("1"))])),
                ("devDependencies", obj(vec![("b", s("2"))])),
            ])
        );
    }

    #[test]
    fn removes_dependency_from_every_field_except_peer() {
        let mut manifest = obj(vec![
            ("dependencies", obj(vec![("a", s("1"))])),
            ("optionalDependencies", obj(vec![("a", s("1"))])),
            ("peerDependencies", obj(vec![("a", s("1"))])),
        ]);
        apply_changes(&mut manifest, &[("a".into(), None)]);
        assert_eq!(
            manifest,
            obj(vec![
                ("dependencies", obj(vec![])),
                ("optionalDependencies", obj(vec![])),
                ("peerDependencies", obj(vec![("a", s("1"))])),
            ])
        );
    }

    #[test]
    fn keeps_sorted_field_sorted_and_unsorted_field_unsorted() {
        let mut manifest = obj(vec![
            ("dependencies", obj(vec![("b", s("1")), ("d", s("1"))])),
            ("devDependencies", obj(vec![("z", s("1")), ("y", s("1"))])),
        ]);
        apply_changes(
            &mut manifest,
            &[
                ("c".into(), Some("1".into())),
                ("a".into(), Some("1".into())),
            ],
        );
        let dep_keys: Vec<&str> = manifest
            .get("dependencies")
            .unwrap()
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, _)| k.as_str())
            .collect();
        assert_eq!(dep_keys, vec!["a", "b", "c", "d"]);
        let dev_keys: Vec<&str> = manifest
            .get("devDependencies")
            .unwrap()
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, _)| k.as_str())
            .collect();
        assert_eq!(dev_keys, vec!["z", "y"]);
    }

    #[test]
    fn preserves_indent_crlf_and_trailing_newline() {
        let original = "{\r\n    \"name\": \"x\"\r\n}\r\n";
        let manifest = ManifestValue::parse_json(original).unwrap();
        assert_eq!(stringify_manifest(&manifest, original).unwrap(), original);

        let tabs = "{\n\t\"name\": \"x\",\n\t\"dependencies\": {}\n}";
        let manifest2 = ManifestValue::parse_json(tabs).unwrap();
        assert_eq!(stringify_manifest(&manifest2, tabs).unwrap(), tabs);

        let compact = "{\"name\":\"x\"}";
        let manifest3 = ManifestValue::parse_json(compact).unwrap();
        assert_eq!(
            stringify_manifest(&manifest3, compact).unwrap(),
            "{\n  \"name\": \"x\"\n}"
        );
    }

    #[test]
    fn normalizes_whole_floats_and_non_finite_floats() {
        let manifest = obj(vec![
            ("intFloat", ManifestValue::Float(42.0)),
            ("realFloat", ManifestValue::Float(1.5)),
            ("nan", ManifestValue::Float(f64::NAN)),
            ("inf", ManifestValue::Float(f64::INFINITY)),
        ]);
        let formatted = stringify_manifest(&manifest, "{}").unwrap();
        assert_eq!(
            formatted,
            "{\n  \"intFloat\": 42,\n  \"realFloat\": 1.5,\n  \"nan\": null,\n  \"inf\": null\n}"
        );
    }

    #[test]
    fn propagates_serialization_errors_without_panicking() {
        struct FailingManifest;

        impl Serialize for FailingManifest {
            fn serialize<S: Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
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
