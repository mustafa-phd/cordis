use super::{
  IN_TOTO_STATEMENT_V1_TYPE, MAX_DSSE_PAYLOAD_TYPE_BYTES, MAX_IN_TOTO_DESCRIPTOR_ANNOTATION_KEY_BYTES, MAX_IN_TOTO_DESCRIPTOR_ANNOTATIONS, MAX_IN_TOTO_DESCRIPTOR_ANNOTATIONS_BYTES,
  MAX_IN_TOTO_DESCRIPTOR_CONTENT_B64_BYTES, MAX_IN_TOTO_DESCRIPTOR_CONTENT_BYTES, MAX_IN_TOTO_DESCRIPTOR_URI_BYTES, MAX_IN_TOTO_DIGEST_ALG_BYTES, MAX_IN_TOTO_DIGEST_HEX_BYTES,
  MAX_IN_TOTO_DIGESTS_PER_SUBJECT, MAX_IN_TOTO_SUBJECTS, is_valid_lowercase_hex,
};
use crate::codec::decode_hex_array;
use crate::error::{IntegrityError, check_bounded_str, check_digest, check_limit, ser_err};
use crate::fxhash::FxHashSet;
use crate::hash::{Blake3Hash, blake3_hash};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub(super) mod binary_json {
  use serde::{Deserialize, Deserializer, Serialize, Serializer};
  use std::collections::BTreeMap;

  #[derive(Serialize)]
  enum ValueRef<'a> {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(f64),
    String(&'a str),
    Array(ArrayRef<'a>),
    Object(ObjectRef<'a>),
  }

  struct ArrayRef<'a>(&'a [serde_json::Value]);
  impl Serialize for ArrayRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
      serializer.collect_seq(self.0.iter().map(ValueRef::from_value))
    }
  }

  struct ObjectRef<'a>(&'a serde_json::Map<String, serde_json::Value>);
  impl Serialize for ObjectRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
      serializer.collect_map(self.0.iter().map(|(k, v)| (k.as_str(), ValueRef::from_value(v))))
    }
  }

  struct BTreeMapRef<'a>(&'a BTreeMap<String, serde_json::Value>);
  impl Serialize for BTreeMapRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
      serializer.collect_map(self.0.iter().map(|(k, v)| (k.as_str(), ValueRef::from_value(v))))
    }
  }

  impl<'a> ValueRef<'a> {
    fn from_value(v: &'a serde_json::Value) -> Self {
      match v {
        serde_json::Value::Null => Self::Null,
        serde_json::Value::Bool(b) => Self::Bool(*b),
        serde_json::Value::Number(n) => {
          if let Some(u) = n.as_u64() {
            Self::Uint(u)
          } else if let Some(i) = n.as_i64() {
            Self::Int(i)
          } else {
            Self::Float(n.as_f64().unwrap_or(0.0))
          }
        }
        serde_json::Value::String(s) => Self::String(s.as_str()),
        serde_json::Value::Array(arr) => Self::Array(ArrayRef(arr)),
        serde_json::Value::Object(map) => Self::Object(ObjectRef(map)),
      }
    }
  }

  #[derive(Deserialize)]
  enum OwnedValue {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(f64),
    String(String),
    Array(Vec<OwnedValue>),
    Object(BTreeMap<String, OwnedValue>),
  }

  impl OwnedValue {
    fn into_value<E: serde::de::Error>(self) -> Result<serde_json::Value, E> {
      match self {
        Self::Null => Ok(serde_json::Value::Null),
        Self::Bool(b) => Ok(serde_json::Value::Bool(b)),
        Self::Int(i) => Ok(serde_json::Value::from(i)),
        Self::Uint(u) => Ok(serde_json::Value::from(u)),
        Self::Float(f) => serde_json::Number::from_f64(f).map(serde_json::Value::Number).ok_or_else(|| E::custom("non-finite float in binary JSON value")),
        Self::String(s) => Ok(serde_json::Value::String(s)),
        Self::Array(arr) => arr.into_iter().map(Self::into_value).collect::<Result<Vec<_>, _>>().map(serde_json::Value::Array),
        Self::Object(map) => {
          let mut out = serde_json::Map::with_capacity(map.len());
          for (k, v) in map {
            out.insert(k, v.into_value()?);
          }
          Ok(serde_json::Value::Object(out))
        }
      }
    }
  }

  pub(in crate::attestation) mod value {
    use super::*;

    pub(in crate::attestation) fn serialize<S: Serializer>(v: &serde_json::Value, serializer: S) -> Result<S::Ok, S::Error> {
      if serializer.is_human_readable() { v.serialize(serializer) } else { ValueRef::from_value(v).serialize(serializer) }
    }

    pub(in crate::attestation) fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<serde_json::Value, D::Error> {
      if deserializer.is_human_readable() { serde_json::Value::deserialize(deserializer) } else { OwnedValue::deserialize(deserializer)?.into_value() }
    }
  }

  pub(in crate::attestation) mod opt_value {
    use super::*;

    pub(in crate::attestation) fn serialize<S: Serializer>(v: &Option<serde_json::Value>, serializer: S) -> Result<S::Ok, S::Error> {
      if serializer.is_human_readable() { v.serialize(serializer) } else { v.as_ref().map(ValueRef::from_value).serialize(serializer) }
    }

    pub(in crate::attestation) fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<serde_json::Value>, D::Error> {
      if deserializer.is_human_readable() { Option::<serde_json::Value>::deserialize(deserializer) } else { Option::<OwnedValue>::deserialize(deserializer)?.map(OwnedValue::into_value).transpose() }
    }
  }

  pub(in crate::attestation) mod opt_map {
    use super::*;

    pub(in crate::attestation) fn serialize<S: Serializer>(v: &Option<BTreeMap<String, serde_json::Value>>, serializer: S) -> Result<S::Ok, S::Error> {
      if serializer.is_human_readable() { v.serialize(serializer) } else { v.as_ref().map(BTreeMapRef).serialize(serializer) }
    }

    pub(in crate::attestation) fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<BTreeMap<String, serde_json::Value>>, D::Error> {
      if deserializer.is_human_readable() {
        Option::<BTreeMap<String, serde_json::Value>>::deserialize(deserializer)
      } else {
        let Some(map) = Option::<BTreeMap<String, OwnedValue>>::deserialize(deserializer)? else { return Ok(None) };
        let mut out = BTreeMap::new();
        for (k, val) in map {
          out.insert(k, val.into_value()?);
        }
        Ok(Some(out))
      }
    }
  }
}

/// in-toto Attestation Framework v1 ResourceDescriptor.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResourceDescriptor {
  pub name: Option<String>,
  pub uri: Option<String>,
  pub digest: BTreeMap<String, String>,
  pub download_location: Option<String>,
  pub media_type: Option<String>,
  pub content: Option<String>,
  pub annotations: Option<BTreeMap<String, serde_json::Value>>,
}

impl Serialize for ResourceDescriptor {
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    if serializer.is_human_readable() {
      #[derive(Serialize)]
      #[serde(rename_all = "camelCase")]
      struct Human<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        name: &'a Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        uri: &'a Option<String>,
        #[serde(skip_serializing_if = "BTreeMap::is_empty")]
        digest: &'a BTreeMap<String, String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        download_location: &'a Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        media_type: &'a Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        content: &'a Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        annotations: &'a Option<BTreeMap<String, serde_json::Value>>,
      }
      Human { name: &self.name, uri: &self.uri, digest: &self.digest, download_location: &self.download_location, media_type: &self.media_type, content: &self.content, annotations: &self.annotations }
        .serialize(serializer)
    } else {
      #[derive(Serialize)]
      struct Binary<'a> {
        name: &'a Option<String>,
        uri: &'a Option<String>,
        digest: &'a BTreeMap<String, String>,
        download_location: &'a Option<String>,
        media_type: &'a Option<String>,
        content: &'a Option<String>,
        #[serde(with = "binary_json::opt_map")]
        annotations: &'a Option<BTreeMap<String, serde_json::Value>>,
      }
      Binary {
        name: &self.name,
        uri: &self.uri,
        digest: &self.digest,
        download_location: &self.download_location,
        media_type: &self.media_type,
        content: &self.content,
        annotations: &self.annotations,
      }
      .serialize(serializer)
    }
  }
}

impl<'de> Deserialize<'de> for ResourceDescriptor {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    if deserializer.is_human_readable() {
      #[derive(Deserialize)]
      #[serde(rename_all = "camelCase")]
      struct Human {
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        uri: Option<String>,
        #[serde(default)]
        digest: BTreeMap<String, String>,
        #[serde(default)]
        download_location: Option<String>,
        #[serde(default)]
        media_type: Option<String>,
        #[serde(default)]
        content: Option<String>,
        #[serde(default)]
        annotations: Option<BTreeMap<String, serde_json::Value>>,
      }
      let h = Human::deserialize(deserializer)?;
      Ok(Self { name: h.name, uri: h.uri, digest: h.digest, download_location: h.download_location, media_type: h.media_type, content: h.content, annotations: h.annotations })
    } else {
      #[derive(Deserialize)]
      struct Binary {
        name: Option<String>,
        uri: Option<String>,
        digest: BTreeMap<String, String>,
        download_location: Option<String>,
        media_type: Option<String>,
        content: Option<String>,
        #[serde(with = "binary_json::opt_map")]
        annotations: Option<BTreeMap<String, serde_json::Value>>,
      }
      let b = Binary::deserialize(deserializer)?;
      Ok(Self { name: b.name, uri: b.uri, digest: b.digest, download_location: b.download_location, media_type: b.media_type, content: b.content, annotations: b.annotations })
    }
  }
}

impl ResourceDescriptor {
  pub fn with_blake3(name: impl Into<String>, digest: Blake3Hash) -> Self {
    let mut map = BTreeMap::new();
    map.insert("blake3".to_owned(), digest.to_hex());
    Self { name: Some(name.into()), digest: map, ..Self::default() }
  }

  fn validate_present_digests(&self) -> Result<(), IntegrityError> {
    check_limit(self.digest.len(), MAX_IN_TOTO_DIGESTS_PER_SUBJECT, "in-toto subject digests")?;
    for (alg, hex) in &self.digest {
      check_bounded_str(alg.len(), MAX_IN_TOTO_DIGEST_ALG_BYTES, "in-toto digest algorithm bytes", Some("in-toto digest algorithm cannot be empty"))?;
      if !matches!(alg.as_bytes(), [first, rest @ ..] if first.is_ascii_lowercase() && rest.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))) {
        return Err(ser_err(format!("invalid in-toto digest algorithm {alg:?}")));
      }
      if hex.is_empty() {
        return Err(IntegrityError::InvalidHex(format!("empty {alg} subject digest hex")));
      }
      check_limit(hex.len(), MAX_IN_TOTO_DIGEST_HEX_BYTES, "in-toto digest hex bytes")?;
      if !is_valid_lowercase_hex(hex) {
        return Err(IntegrityError::InvalidHex(format!("invalid {alg} subject digest hex: must be even-length lowercase hex")));
      }
      let expected = match alg.as_str() {
        "blake3" | "sha256" if hex.len() != 64 => Some("64"),
        "sha384" if hex.len() != 96 => Some("96"),
        "sha512" if hex.len() != 128 => Some("128"),
        "gitCommit" | "gitTree" | "gitBlob" | "gitTag" if !matches!(hex.len(), 40 | 64) => Some("40 or 64"),
        _ => None,
      };
      if let Some(exp) = expected {
        return Err(IntegrityError::InvalidHex(format!("invalid {alg} subject digest hex: expected {exp} hex chars, got {}", hex.len())));
      }
    }
    Ok(())
  }

  fn validate_optional_fields(&self) -> Result<bool, IntegrityError> {
    if let Some(name) = self.name.as_deref() {
      check_limit(name.len(), MAX_IN_TOTO_DESCRIPTOR_URI_BYTES, "in-toto descriptor name bytes")?;
    }
    if let Some(uri) = self.uri.as_deref() {
      check_limit(uri.len(), MAX_IN_TOTO_DESCRIPTOR_URI_BYTES, "in-toto descriptor uri bytes")?;
    }
    if let Some(dl) = self.download_location.as_deref() {
      check_bounded_str(dl.len(), MAX_IN_TOTO_DESCRIPTOR_URI_BYTES, "in-toto descriptor downloadLocation bytes", Some("in-toto descriptor downloadLocation cannot be empty"))?;
    }
    if let Some(mt) = self.media_type.as_deref() {
      check_limit(mt.len(), MAX_DSSE_PAYLOAD_TYPE_BYTES, "in-toto descriptor mediaType bytes")?;
    }
    let has_content = if let Some(b64) = self.content.as_deref() {
      check_limit(b64.len(), MAX_IN_TOTO_DESCRIPTOR_CONTENT_B64_BYTES, "in-toto descriptor content bytes")?;
      let decoded = BASE64_STANDARD.decode(b64).map_err(|e| ser_err(format!("invalid in-toto descriptor content base64: {e}")))?;
      check_limit(decoded.len(), MAX_IN_TOTO_DESCRIPTOR_CONTENT_BYTES, "in-toto descriptor content bytes")?;
      !decoded.is_empty()
    } else {
      false
    };
    if let Some(annotations) = &self.annotations {
      check_limit(annotations.len(), MAX_IN_TOTO_DESCRIPTOR_ANNOTATIONS, "in-toto descriptor annotations")?;
      for key in annotations.keys() {
        check_bounded_str(key.len(), MAX_IN_TOTO_DESCRIPTOR_ANNOTATION_KEY_BYTES, "in-toto descriptor annotation key bytes", Some("in-toto descriptor annotation key cannot be empty"))?;
      }
      let encoded = serde_json::to_vec(annotations).map_err(ser_err)?;
      check_limit(encoded.len(), MAX_IN_TOTO_DESCRIPTOR_ANNOTATIONS_BYTES, "in-toto descriptor annotations bytes")?;
    }
    Ok(has_content)
  }

  /// Validates non-empty digest map, count bounds, algorithm keys (lowercase ASCII start with
  /// ASCII alphanumeric, `-`, or `_` for in-toto v1 camelCase names), lowercase hex values, and
  /// exact lengths for known algorithms (`blake3`, `sha256`, `sha384`, `sha512`, `gitCommit`,
  /// `gitTree`, `gitBlob`, `gitTag`).
  pub fn validate_digests(&self) -> Result<(), IntegrityError> {
    if self.digest.is_empty() {
      return Err(ser_err("in-toto resource descriptor must contain at least one digest"));
    }
    self.validate_present_digests()
  }

  /// Validates a general in-toto v1 `ResourceDescriptor`, requiring at least one of non-empty
  /// `uri`, non-empty `digest`, or valid non-empty base64 `content`, while validating all present
  /// digests, optional fields, and size/count bounds.
  pub fn validate_descriptor(&self) -> Result<(), IntegrityError> {
    self.validate_present_digests()?;
    let has_content = self.validate_optional_fields()?;
    let has_uri = self.uri.as_deref().is_some_and(|u| !u.is_empty());
    if !(has_uri || !self.digest.is_empty() || has_content) {
      return Err(ser_err("in-toto resource descriptor must contain at least one of uri, digest, or content"));
    }
    Ok(())
  }

  fn verify_blake3_validated(&self, artifact_bytes: &[u8]) -> Result<(), IntegrityError> {
    let hex = self.digest.get("blake3").ok_or_else(|| ser_err("in-toto subject missing blake3 digest"))?;
    let expected = Blake3Hash::from_bytes(decode_hex_array::<32>(hex).map_err(|e| IntegrityError::InvalidHex(format!("invalid blake3 subject digest hex: {e}")))?);
    let actual = blake3_hash(artifact_bytes);
    check_digest(self.name.as_deref().unwrap_or("in-toto subject"), expected, actual)
  }

  /// Validates all digests on this descriptor and verifies its `blake3` digest against `artifact_bytes`.
  pub fn verify_blake3(&self, artifact_bytes: &[u8]) -> Result<(), IntegrityError> {
    self.validate_digests()?;
    self.verify_blake3_validated(artifact_bytes)
  }
}

/// Typed in-toto statement predicate contract.
pub trait InTotoPredicate {
  const PREDICATE_TYPE: &'static str;
  fn validate(&self) -> Result<(), IntegrityError>;
}

/// in-toto Attestation Statement v1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InTotoStatement<P> {
  #[serde(rename = "_type")]
  pub statement_type: String,
  pub subject: Vec<ResourceDescriptor>,
  pub predicate_type: String,
  pub predicate: P,
}

impl<P> InTotoStatement<P> {
  pub fn new(subject: Vec<ResourceDescriptor>, predicate_type: impl Into<String>, predicate: P) -> Self {
    Self { statement_type: IN_TOTO_STATEMENT_V1_TYPE.to_owned(), subject, predicate_type: predicate_type.into(), predicate }
  }

  pub fn validate(&self) -> Result<(), IntegrityError> {
    if self.statement_type != IN_TOTO_STATEMENT_V1_TYPE {
      return Err(ser_err(format!("unsupported in-toto statement _type {:?} (expected {IN_TOTO_STATEMENT_V1_TYPE:?})", self.statement_type)));
    }
    if self.subject.is_empty() {
      return Err(ser_err("in-toto statement must contain at least one subject"));
    }
    check_limit(self.subject.len(), MAX_IN_TOTO_SUBJECTS, "in-toto statement subjects")?;
    check_bounded_str(self.predicate_type.len(), MAX_DSSE_PAYLOAD_TYPE_BYTES, "in-toto predicateType bytes", Some("in-toto predicateType cannot be empty"))?;
    let mut seen_names = FxHashSet::default();
    for s in &self.subject {
      if let Some(name) = s.name.as_deref() {
        if name.is_empty() {
          return Err(ser_err("in-toto subject name cannot be empty"));
        }
        if !seen_names.insert(name) {
          return Err(ser_err(format!("duplicate in-toto subject name {name:?}")));
        }
      }
      s.validate_digests()?;
      let _ = s.validate_optional_fields()?;
    }
    Ok(())
  }

  pub(super) fn verify_subject_blake3_validated(&self, subject_name: Option<&str>, artifact_bytes: &[u8]) -> Result<(), IntegrityError> {
    let target = match subject_name {
      Some(name) => self.subject.iter().find(|s| s.name.as_deref() == Some(name)).ok_or_else(|| ser_err(format!("in-toto subject {name:?} not found")))?,
      None => {
        if self.subject.len() != 1 {
          return Err(ser_err(format!("in-toto statement has {} subjects; explicit subject_name is required", self.subject.len())));
        }
        &self.subject[0]
      }
    };
    target.verify_blake3_validated(artifact_bytes)
  }

  /// Validates the statement and verifies that the matching subject's `blake3` digest equals `blake3_hash(artifact_bytes)`.
  pub fn verify_subject_blake3(&self, subject_name: Option<&str>, artifact_bytes: &[u8]) -> Result<(), IntegrityError> {
    self.validate()?;
    self.verify_subject_blake3_validated(subject_name, artifact_bytes)
  }
}
