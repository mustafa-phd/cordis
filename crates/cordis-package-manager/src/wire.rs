//! Typed `serde` models and binary `postcard` wire endpoints for `cordis-package-manager`.

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{Map, Number, Value};

use crate::manifest::{apply_changes, normalize_changes, stringify_manifest, ManifestError};
use crate::pnpm_path::{parse_dep_path, ParsedDepPath};
use crate::state::{diff_state, split_name, PackageState, RawPackageChange, RawStateDiff};
use crate::yarn_classic::parse_lock_versions;

/// Positional wire representation of [`ParsedDepPath`] compatible with binary `postcard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireParsedDepPath {
    pub name: String,
    pub version: Option<String>,
    pub local: bool,
}

impl From<ParsedDepPath> for WireParsedDepPath {
    fn from(value: ParsedDepPath) -> Self {
        Self {
            name: value.name,
            version: value.version,
            local: value.local,
        }
    }
}

/// Positional wire representation of [`PackageState`] compatible with binary `postcard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WirePackageState {
    pub name: String,
    pub version: Option<String>,
    pub resolution: String,
    pub local: bool,
    pub realpath: String,
}

impl From<PackageState> for WirePackageState {
    fn from(value: PackageState) -> Self {
        Self {
            name: value.name,
            version: value.version,
            resolution: value.resolution,
            local: value.local,
            realpath: value.realpath,
        }
    }
}

impl From<WirePackageState> for PackageState {
    fn from(value: WirePackageState) -> Self {
        Self {
            name: value.name,
            version: value.version,
            resolution: value.resolution,
            local: value.local,
            realpath: value.realpath,
        }
    }
}

/// Positional wire representation of [`RawPackageChange`] compatible with binary `postcard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WirePackageChange {
    pub location: String,
    pub name: String,
    pub before: Option<WirePackageState>,
    pub after: Option<WirePackageState>,
}

impl From<RawPackageChange> for WirePackageChange {
    fn from(value: RawPackageChange) -> Self {
        Self {
            location: value.location,
            name: value.name,
            before: value.before.map(Into::into),
            after: value.after.map(Into::into),
        }
    }
}

/// Positional wire representation of [`RawStateDiff`] compatible with binary `postcard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireStateDiff {
    pub added: Vec<WirePackageChange>,
    pub removed: Vec<WirePackageChange>,
    pub updated: Vec<WirePackageChange>,
}

impl From<RawStateDiff> for WireStateDiff {
    fn from(value: RawStateDiff) -> Self {
        Self {
            added: value.added.into_iter().map(Into::into).collect(),
            removed: value.removed.into_iter().map(Into::into).collect(),
            updated: value.updated.into_iter().map(Into::into).collect(),
        }
    }
}

/// Positional wire request payload for `diff_state_bytes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireDiffStateRequest {
    pub before: Vec<(String, WirePackageState)>,
    pub after: Vec<(String, WirePackageState)>,
}

/// Typed `serde` representation of a JSON manifest value preserving object key order.
///
/// Used for binary `postcard` transport across the WASM boundary without `serde_json::Value`.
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
    /// Convert into `serde_json::Value` for on-disk `package.json` formatting.
    pub fn into_json(self) -> Value {
        match self {
            Self::Null => Value::Null,
            Self::Bool(b) => Value::Bool(b),
            Self::Int(i) => Value::Number(Number::from(i)),
            Self::Float(f) => {
                if f.is_finite()
                    && f.fract() == 0.0
                    && f >= -(1i64 << 53) as f64
                    && f <= (1i64 << 53) as f64
                {
                    Value::Number(Number::from(f as i64))
                } else {
                    Number::from_f64(f)
                        .map(Value::Number)
                        .unwrap_or(Value::Null)
                }
            }
            Self::String(s) => Value::String(s),
            Self::Array(items) => Value::Array(items.into_iter().map(Self::into_json).collect()),
            Self::Object(entries) => {
                let mut map = Map::with_capacity(entries.len());
                for (k, v) in entries {
                    map.insert(k, v.into_json());
                }
                Value::Object(map)
            }
        }
    }

    /// Convert from `serde_json::Value` back into the typed wire model.
    pub fn from_json(value: Value) -> Self {
        match value {
            Value::Null => Self::Null,
            Value::Bool(b) => Self::Bool(b),
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Self::Int(i)
                } else if let Some(u) = n.as_u64() {
                    if let Ok(i) = i64::try_from(u) {
                        Self::Int(i)
                    } else {
                        Self::Float(u as f64)
                    }
                } else {
                    Self::Float(n.as_f64().unwrap_or(0.0))
                }
            }
            Value::String(s) => Self::String(s),
            Value::Array(items) => Self::Array(items.into_iter().map(Self::from_json).collect()),
            Value::Object(map) => Self::Object(
                map.into_iter()
                    .map(|(k, v)| (k, Self::from_json(v)))
                    .collect(),
            ),
        }
    }
}

/// Request payload for applying dependency changes to a manifest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApplyChangesRequest {
    pub manifest: ManifestValue,
    pub changes: Vec<(String, Option<String>)>,
}

/// Request payload for format-preserving `package.json` serialization.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StringifyManifestRequest {
    pub manifest: ManifestValue,
    pub original: String,
}

/// Request payload for deterministic install-state diffing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiffStateRequest {
    pub before: Vec<(String, PackageState)>,
    pub after: Vec<(String, PackageState)>,
}

/// Apply dependency changes on a typed [`ManifestValue`].
pub fn apply_changes_typed(
    manifest: ManifestValue,
    changes: &[(String, Option<String>)],
) -> ManifestValue {
    let mut json = manifest.into_json();
    apply_changes(&mut json, changes);
    ManifestValue::from_json(json)
}

/// Format a typed [`ManifestValue`] as on-disk `package.json` preserving formatting of `original`.
pub fn stringify_manifest_typed(
    manifest: ManifestValue,
    original: &str,
) -> Result<String, ManifestError> {
    let json = manifest.into_json();
    stringify_manifest(&json, original)
}

fn decode_exact<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    let (value, trailing) = postcard::take_from_bytes(bytes).map_err(|err| err.to_string())?;
    if !trailing.is_empty() {
        return Err(format!(
            "trailing bytes after postcard payload: {} unconsumed byte(s)",
            trailing.len()
        ));
    }
    Ok(value)
}

/// Binary `postcard` endpoint for `normalize_changes`.
pub fn normalize_changes_bytes(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let entries: Vec<(String, Option<String>)> = decode_exact(bytes)?;
    let normalized = normalize_changes(entries)?;
    postcard::to_allocvec(&normalized).map_err(|err| err.to_string())
}

/// Binary `postcard` endpoint for `apply_changes`.
pub fn apply_changes_bytes(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let req: ApplyChangesRequest = decode_exact(bytes)?;
    let updated = apply_changes_typed(req.manifest, &req.changes);
    postcard::to_allocvec(&updated).map_err(|err| err.to_string())
}

/// Binary `postcard` endpoint for `stringify_manifest`.
pub fn stringify_manifest_bytes(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let req: StringifyManifestRequest = decode_exact(bytes)?;
    let text =
        stringify_manifest_typed(req.manifest, &req.original).map_err(|err| err.to_string())?;
    postcard::to_allocvec(&text).map_err(|err| err.to_string())
}

/// Binary `postcard` endpoint for `parse_dep_path`.
pub fn parse_dep_path_bytes(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let dep_path: String = decode_exact(bytes)?;
    let parsed: Option<WireParsedDepPath> = parse_dep_path(&dep_path).map(Into::into);
    postcard::to_allocvec(&parsed).map_err(|err| err.to_string())
}

/// Binary `postcard` endpoint for `split_name`.
pub fn split_name_bytes(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let spec: String = decode_exact(bytes)?;
    let pair = split_name(&spec);
    postcard::to_allocvec(&pair).map_err(|err| err.to_string())
}

/// Binary `postcard` endpoint for `diff_state`.
pub fn diff_state_bytes(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let req: WireDiffStateRequest = decode_exact(bytes)?;
    let before = req
        .before
        .into_iter()
        .map(|(k, v)| (k, PackageState::from(v)))
        .collect();
    let after = req
        .after
        .into_iter()
        .map(|(k, v)| (k, PackageState::from(v)))
        .collect();
    let diff: WireStateDiff = diff_state(before, after).into();
    postcard::to_allocvec(&diff).map_err(|err| err.to_string())
}

/// Binary `postcard` endpoint for `parse_lock_versions`.
pub fn parse_lock_versions_bytes(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let text: String = decode_exact(bytes)?;
    let versions: Vec<(String, String)> = parse_lock_versions(&text).into_iter().collect();
    postcard::to_allocvec(&versions).map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn postcard_wire_roundtrips_all_endpoints() {
        // normalize_changes_bytes
        let entries = vec![
            ("@scope/pkg".to_owned(), Some("^1.0.0".to_owned())),
            ("old".to_owned(), None),
        ];
        let norm_bytes =
            normalize_changes_bytes(&postcard::to_allocvec(&entries).unwrap()).unwrap();
        let norm_out: Vec<(String, Option<String>)> = postcard::from_bytes(&norm_bytes).unwrap();
        assert_eq!(norm_out, entries);

        let bad = vec![("../bad".to_owned(), Some("1.0.0".to_owned()))];
        assert!(normalize_changes_bytes(&postcard::to_allocvec(&bad).unwrap()).is_err());

        // apply_changes_bytes
        let manifest = ManifestValue::Object(vec![(
            "dependencies".to_owned(),
            ManifestValue::Object(vec![(
                "b".to_owned(),
                ManifestValue::String("1.0.0".to_owned()),
            )]),
        )]);
        let req = ApplyChangesRequest {
            manifest,
            changes: vec![("a".to_owned(), Some("2.0.0".to_owned()))],
        };
        let applied_bytes = apply_changes_bytes(&postcard::to_allocvec(&req).unwrap()).unwrap();
        let applied: ManifestValue = postcard::from_bytes(&applied_bytes).unwrap();
        assert_eq!(
            applied,
            ManifestValue::Object(vec![(
                "dependencies".to_owned(),
                ManifestValue::Object(vec![
                    ("a".to_owned(), ManifestValue::String("2.0.0".to_owned())),
                    ("b".to_owned(), ManifestValue::String("1.0.0".to_owned())),
                ]),
            )])
        );

        // stringify_manifest_bytes
        let original = "{\r\n  \"dependencies\": {\r\n    \"b\": \"1.0.0\"\r\n  }\r\n}\r\n";
        let str_req = StringifyManifestRequest {
            manifest: applied,
            original: original.to_owned(),
        };
        let str_bytes =
            stringify_manifest_bytes(&postcard::to_allocvec(&str_req).unwrap()).unwrap();
        let formatted: String = postcard::from_bytes(&str_bytes).unwrap();
        assert_eq!(
            formatted,
            "{\r\n  \"dependencies\": {\r\n    \"a\": \"2.0.0\",\r\n    \"b\": \"1.0.0\"\r\n  }\r\n}\r\n"
        );

        // parse_dep_path_bytes
        let dep_bytes =
            parse_dep_path_bytes(&postcard::to_allocvec("/@scope/pkg@1.2.3(peer@2.0.0)").unwrap())
                .unwrap();
        let parsed: Option<WireParsedDepPath> = postcard::from_bytes(&dep_bytes).unwrap();
        assert_eq!(
            parsed,
            Some(WireParsedDepPath {
                name: "@scope/pkg".to_owned(),
                version: Some("1.2.3".to_owned()),
                local: false,
            })
        );

        // split_name_bytes
        let split_bytes =
            split_name_bytes(&postcard::to_allocvec("@scope/pkg@1.0.0").unwrap()).unwrap();
        let pair: (String, String) = postcard::from_bytes(&split_bytes).unwrap();
        assert_eq!(pair, ("@scope/pkg".to_owned(), "1.0.0".to_owned()));

        // diff_state_bytes
        let diff_req = WireDiffStateRequest {
            before: Vec::new(),
            after: vec![(
                "node_modules/alpha".to_owned(),
                WirePackageState {
                    name: "alpha".to_owned(),
                    version: Some("1.0.0".to_owned()),
                    resolution: "sha-1".to_owned(),
                    local: false,
                    realpath: "/proj/node_modules/alpha".to_owned(),
                },
            )],
        };
        let diff_bytes = diff_state_bytes(&postcard::to_allocvec(&diff_req).unwrap()).unwrap();
        let diff: WireStateDiff = postcard::from_bytes(&diff_bytes).unwrap();
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.added[0].name, "alpha");

        // parse_lock_versions_bytes
        let lock = "# yarn lockfile v1\n\nalpha@^1.0.0:\n  version \"1.2.3\"\n";
        let lock_bytes = parse_lock_versions_bytes(&postcard::to_allocvec(lock).unwrap()).unwrap();
        let versions: Vec<(String, String)> = postcard::from_bytes(&lock_bytes).unwrap();
        assert_eq!(
            versions,
            vec![("alpha@^1.0.0".to_owned(), "1.2.3".to_owned())]
        );
    }

    #[test]
    fn postcard_wire_endpoints_reject_trailing_bytes() {
        fn with_trailing<T: Serialize + ?Sized>(value: &T) -> Vec<u8> {
            let mut bytes = postcard::to_allocvec(value).unwrap();
            bytes.push(0xFF);
            bytes
        }

        let entries = vec![("pkg".to_owned(), Some("1.0.0".to_owned()))];
        assert!(normalize_changes_bytes(&with_trailing(&entries)).is_err());

        let apply_req = ApplyChangesRequest {
            manifest: ManifestValue::Object(Vec::new()),
            changes: Vec::new(),
        };
        assert!(apply_changes_bytes(&with_trailing(&apply_req)).is_err());

        let str_req = StringifyManifestRequest {
            manifest: ManifestValue::Object(Vec::new()),
            original: "{}\n".to_owned(),
        };
        assert!(stringify_manifest_bytes(&with_trailing(&str_req)).is_err());

        assert!(parse_dep_path_bytes(&with_trailing("/pkg@1.0.0")).is_err());
        assert!(split_name_bytes(&with_trailing("pkg@1.0.0")).is_err());

        let diff_req = WireDiffStateRequest {
            before: Vec::new(),
            after: Vec::new(),
        };
        assert!(diff_state_bytes(&with_trailing(&diff_req)).is_err());

        assert!(parse_lock_versions_bytes(&with_trailing("")).is_err());
    }
}
