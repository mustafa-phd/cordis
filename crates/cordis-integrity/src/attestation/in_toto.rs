use super::value::{AttestationValue, MAX_ATTESTATION_VALUE_DEPTH, MapLimits, validate_attestation_map};
use super::{
  IN_TOTO_STATEMENT_V1_TYPE, MAX_DSSE_PAYLOAD_TYPE_BYTES, MAX_IN_TOTO_DESCRIPTOR_ANNOTATION_KEY_BYTES, MAX_IN_TOTO_DESCRIPTOR_ANNOTATIONS, MAX_IN_TOTO_DESCRIPTOR_ANNOTATIONS_BYTES,
  MAX_IN_TOTO_DESCRIPTOR_CONTENT_B64_BYTES, MAX_IN_TOTO_DESCRIPTOR_CONTENT_BYTES, MAX_IN_TOTO_DESCRIPTOR_URI_BYTES, MAX_IN_TOTO_DIGEST_ALG_BYTES, MAX_IN_TOTO_DIGEST_HEX_BYTES,
  MAX_IN_TOTO_DIGESTS_PER_SUBJECT, MAX_IN_TOTO_SUBJECTS, is_valid_lowercase_hex, validate_standard_base64,
};
use crate::codec::decode_hex_array;
use crate::error::{IntegrityError, check_bounded_str, check_digest, check_limit, ser_err};
use crate::fxhash::FxHashSet;
use crate::hash::{Blake3Hash, blake3_hash};
use serde::ser::SerializeStruct as _;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const ANNOTATION_MAP_LIMITS: MapLimits = MapLimits {
  max_entries: MAX_IN_TOTO_DESCRIPTOR_ANNOTATIONS,
  max_key_bytes: MAX_IN_TOTO_DESCRIPTOR_ANNOTATION_KEY_BYTES,
  max_total_bytes: MAX_IN_TOTO_DESCRIPTOR_ANNOTATIONS_BYTES,
  max_depth: MAX_ATTESTATION_VALUE_DEPTH,
  entries_kind: "in-toto descriptor annotations",
  key_kind: "in-toto descriptor annotation key bytes",
  empty_key_err: "in-toto descriptor annotation key cannot be empty",
  bytes_kind: "in-toto descriptor annotations bytes",
};

/// in-toto Attestation Framework v1 ResourceDescriptor.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ResourceDescriptor {
  pub name: Option<String>,
  pub uri: Option<String>,
  pub digest: BTreeMap<String, String>,
  pub download_location: Option<String>,
  pub media_type: Option<String>,
  pub content: Option<String>,
  pub annotations: Option<BTreeMap<String, AttestationValue>>,
}

impl Serialize for ResourceDescriptor {
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    let hr = serializer.is_human_readable();
    let mut st = serializer.serialize_struct("ResourceDescriptor", 7)?;
    if !hr || self.name.is_some() {
      st.serialize_field("name", &self.name)?;
    }
    if !hr || self.uri.is_some() {
      st.serialize_field("uri", &self.uri)?;
    }
    if !hr || !self.digest.is_empty() {
      st.serialize_field("digest", &self.digest)?;
    }
    if !hr || self.download_location.is_some() {
      st.serialize_field("downloadLocation", &self.download_location)?;
    }
    if !hr || self.media_type.is_some() {
      st.serialize_field("mediaType", &self.media_type)?;
    }
    if !hr || self.content.is_some() {
      st.serialize_field("content", &self.content)?;
    }
    if !hr || self.annotations.is_some() {
      st.serialize_field("annotations", &self.annotations)?;
    }
    st.end()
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
      validate_standard_base64(b64, MAX_IN_TOTO_DESCRIPTOR_CONTENT_BYTES, "in-toto descriptor content bytes", "in-toto descriptor content")? > 0
    } else {
      false
    };
    if let Some(annotations) = &self.annotations {
      validate_attestation_map(annotations, &ANNOTATION_MAP_LIMITS)?;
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
