use super::value::{AttestationValue, MAX_ATTESTATION_VALUE_DEPTH, MapLimits, validate_attestation_map};
use super::{
  IN_TOTO_STATEMENT_V1_TYPE, MAX_DSSE_PAYLOAD_TYPE_BYTES, MAX_IN_TOTO_DESCRIPTOR_ANNOTATION_KEY_BYTES, MAX_IN_TOTO_DESCRIPTOR_ANNOTATIONS, MAX_IN_TOTO_DESCRIPTOR_ANNOTATIONS_BYTES,
  MAX_IN_TOTO_DESCRIPTOR_CONTENT_B64_BYTES, MAX_IN_TOTO_DESCRIPTOR_CONTENT_BYTES, MAX_IN_TOTO_DESCRIPTOR_URI_BYTES, MAX_IN_TOTO_DIGEST_ALG_BYTES, MAX_IN_TOTO_DIGEST_HEX_BYTES,
  MAX_IN_TOTO_DIGESTS_PER_SUBJECT, MAX_IN_TOTO_SUBJECTS, StrMapLimits, is_valid_lowercase_hex, validate_standard_base64,
};
use crate::codec::{decode_hex_array, encode_hex_lower};
use crate::error::{IntegrityError, check_bounded_str, check_digest, check_limit, ser_err};
use crate::fxhash::FxHashSet;
use crate::hash::{Blake3Hash, SHA256_HASH_LEN, SHA384_HASH_LEN, SHA512_HASH_LEN, blake3_hash, constant_time_eq_bytes, sha256_bytes, sha384_bytes, sha512_bytes};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const ANNOTATION_MAP_LIMITS: MapLimits = MapLimits {
  max_entries: MAX_IN_TOTO_DESCRIPTOR_ANNOTATIONS,
  max_key_bytes: MAX_IN_TOTO_DESCRIPTOR_ANNOTATION_KEY_BYTES,
  max_total_bytes: MAX_IN_TOTO_DESCRIPTOR_ANNOTATIONS_BYTES,
  max_depth: MAX_ATTESTATION_VALUE_DEPTH,
  entries_kind: "in-toto descriptor annotations",
  key_kind: "in-toto descriptor annotation key bytes",
  empty_key_err: Some("in-toto descriptor annotation key cannot be empty"),
  bytes_kind: "in-toto descriptor annotations bytes",
};

const DIGEST_MAP_LIMITS: StrMapLimits = StrMapLimits {
  max_entries: MAX_IN_TOTO_DIGESTS_PER_SUBJECT,
  entries_kind: "in-toto subject digests",
  max_key: MAX_IN_TOTO_DIGEST_ALG_BYTES,
  key_kind: "in-toto digest algorithm bytes",
  empty_key_err: Some("in-toto digest algorithm cannot be empty"),
  max_val: MAX_IN_TOTO_DIGEST_HEX_BYTES,
  val_kind: "in-toto digest hex bytes",
  empty_val_err: Some("in-toto subject digest hex cannot be empty"),
};

de_bounded_fns! {
  de_desc_name: opt_str(MAX_IN_TOTO_DESCRIPTOR_URI_BYTES, "in-toto descriptor name bytes", None);
  de_desc_uri: opt_str(MAX_IN_TOTO_DESCRIPTOR_URI_BYTES, "in-toto descriptor uri bytes", None);
  de_desc_digest: str_map(DIGEST_MAP_LIMITS);
  de_desc_download_location: opt_str(MAX_IN_TOTO_DESCRIPTOR_URI_BYTES, "in-toto descriptor downloadLocation bytes", Some("in-toto descriptor downloadLocation cannot be empty"));
  de_desc_media_type: opt_str(MAX_DSSE_PAYLOAD_TYPE_BYTES, "in-toto descriptor mediaType bytes", None);
  de_desc_content: opt_str(MAX_IN_TOTO_DESCRIPTOR_CONTENT_B64_BYTES, "in-toto descriptor content bytes", None);
  de_desc_annotations: opt_att_map(ANNOTATION_MAP_LIMITS);
}

/// in-toto Attestation Framework v1 ResourceDescriptor.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ResourceDescriptor {
  #[serde(deserialize_with = "de_desc_name")]
  pub name: Option<String>,
  #[serde(deserialize_with = "de_desc_uri")]
  pub uri: Option<String>,
  #[serde(deserialize_with = "de_desc_digest")]
  pub digest: BTreeMap<String, String>,
  #[serde(deserialize_with = "de_desc_download_location")]
  pub download_location: Option<String>,
  #[serde(deserialize_with = "de_desc_media_type")]
  pub media_type: Option<String>,
  #[serde(deserialize_with = "de_desc_content")]
  pub content: Option<String>,
  #[serde(deserialize_with = "de_desc_annotations")]
  pub annotations: Option<BTreeMap<String, AttestationValue>>,
}

impl_dual_format_serialize!(ResourceDescriptor, 7, {
  name => "name" if is_some,
  uri => "uri" if is_some,
  digest => "digest" if not_empty,
  download_location => "downloadLocation" if is_some,
  media_type => "mediaType" if is_some,
  content => "content" if is_some,
  annotations => "annotations" if is_some,
});

impl ResourceDescriptor {
  fn with_digest(name: impl Into<String>, alg: &str, hex: String) -> Self {
    let mut map = BTreeMap::new();
    map.insert(alg.to_owned(), hex);
    Self { name: Some(name.into()), digest: map, ..Self::default() }
  }

  pub fn with_blake3(name: impl Into<String>, digest: Blake3Hash) -> Self {
    Self::with_digest(name, "blake3", digest.to_hex())
  }

  pub fn with_sha256(name: impl Into<String>, digest: [u8; SHA256_HASH_LEN]) -> Self {
    Self::with_digest(name, "sha256", encode_hex_lower(&digest))
  }

  pub fn with_sha384(name: impl Into<String>, digest: [u8; SHA384_HASH_LEN]) -> Self {
    Self::with_digest(name, "sha384", encode_hex_lower(&digest))
  }

  pub fn with_sha512(name: impl Into<String>, digest: [u8; SHA512_HASH_LEN]) -> Self {
    Self::with_digest(name, "sha512", encode_hex_lower(&digest))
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

  fn verify_sha_digest<const N: usize>(&self, alg: &'static str, actual: [u8; N], mismatch: fn(String, String, String) -> IntegrityError) -> Result<(), IntegrityError> {
    let hex = self.digest.get(alg).ok_or_else(|| ser_err(format!("in-toto subject missing {alg} digest")))?;
    let expected = decode_hex_array::<N>(hex).map_err(|e| IntegrityError::InvalidHex(format!("invalid {alg} subject digest hex: {e}")))?;
    if constant_time_eq_bytes(&expected, &actual) { Ok(()) } else { Err(mismatch(self.name.as_deref().unwrap_or("in-toto subject").into(), hex.clone(), encode_hex_lower(&actual))) }
  }

  fn verify_sha256_validated(&self, artifact_bytes: &[u8]) -> Result<(), IntegrityError> {
    self.verify_sha_digest("sha256", sha256_bytes(artifact_bytes), |label, expected, actual| IntegrityError::Sha256DigestMismatch { label, expected, actual })
  }

  fn verify_sha384_validated(&self, artifact_bytes: &[u8]) -> Result<(), IntegrityError> {
    self.verify_sha_digest("sha384", sha384_bytes(artifact_bytes), |label, expected, actual| IntegrityError::Sha384DigestMismatch { label, expected, actual })
  }

  fn verify_sha512_validated(&self, artifact_bytes: &[u8]) -> Result<(), IntegrityError> {
    self.verify_sha_digest("sha512", sha512_bytes(artifact_bytes), |label, expected, actual| IntegrityError::Sha512DigestMismatch { label, expected, actual })
  }

  fn verify_digest_validated(&self, artifact_bytes: &[u8]) -> Result<(), IntegrityError> {
    let mut verified_any = false;
    if self.digest.contains_key("blake3") {
      self.verify_blake3_validated(artifact_bytes)?;
      verified_any = true;
    }
    if self.digest.contains_key("sha256") {
      self.verify_sha256_validated(artifact_bytes)?;
      verified_any = true;
    }
    if self.digest.contains_key("sha384") {
      self.verify_sha384_validated(artifact_bytes)?;
      verified_any = true;
    }
    if self.digest.contains_key("sha512") {
      self.verify_sha512_validated(artifact_bytes)?;
      verified_any = true;
    }
    if !verified_any {
      return Err(ser_err("in-toto subject missing supported digest (blake3, sha256, sha384, or sha512)"));
    }
    Ok(())
  }

  /// Validates all digests on this descriptor and verifies its `blake3` digest against `artifact_bytes`.
  pub fn verify_blake3(&self, artifact_bytes: &[u8]) -> Result<(), IntegrityError> {
    self.validate_digests()?;
    self.verify_blake3_validated(artifact_bytes)
  }

  /// Validates all digests on this descriptor and verifies its `sha256` digest against `artifact_bytes`.
  pub fn verify_sha256(&self, artifact_bytes: &[u8]) -> Result<(), IntegrityError> {
    self.validate_digests()?;
    self.verify_sha256_validated(artifact_bytes)
  }

  /// Validates all digests on this descriptor and verifies its `sha384` digest against `artifact_bytes`.
  pub fn verify_sha384(&self, artifact_bytes: &[u8]) -> Result<(), IntegrityError> {
    self.validate_digests()?;
    self.verify_sha384_validated(artifact_bytes)
  }

  /// Validates all digests on this descriptor and verifies its `sha512` digest against `artifact_bytes`.
  pub fn verify_sha512(&self, artifact_bytes: &[u8]) -> Result<(), IntegrityError> {
    self.validate_digests()?;
    self.verify_sha512_validated(artifact_bytes)
  }

  /// Validates all digests on this descriptor and verifies all present supported digests
  /// (`blake3`, `sha256`, `sha384`, and/or `sha512`) against `artifact_bytes`.
  pub fn verify_digest(&self, artifact_bytes: &[u8]) -> Result<(), IntegrityError> {
    self.validate_digests()?;
    self.verify_digest_validated(artifact_bytes)
  }
}

/// Typed in-toto statement predicate contract.
pub trait InTotoPredicate {
  const PREDICATE_TYPE: &'static str;
  fn validate(&self) -> Result<(), IntegrityError>;
}

de_bounded_fns! {
  de_statement_type: str(MAX_DSSE_PAYLOAD_TYPE_BYTES, "in-toto statement _type bytes", Some("in-toto statement _type cannot be empty"));
  de_statement_subjects: seq(ResourceDescriptor, MAX_IN_TOTO_SUBJECTS, "in-toto statement subjects");
  de_predicate_type: str(MAX_DSSE_PAYLOAD_TYPE_BYTES, "in-toto predicateType bytes", Some("in-toto predicateType cannot be empty"));
}

/// in-toto Attestation Statement v1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InTotoStatement<P> {
  #[serde(rename = "_type", deserialize_with = "de_statement_type")]
  pub statement_type: String,
  #[serde(deserialize_with = "de_statement_subjects")]
  pub subject: Vec<ResourceDescriptor>,
  #[serde(deserialize_with = "de_predicate_type")]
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

  pub(super) fn find_subject(&self, subject_name: Option<&str>) -> Result<&ResourceDescriptor, IntegrityError> {
    if let Some(name) = subject_name {
      self.subject.iter().find(|s| s.name.as_deref() == Some(name)).ok_or_else(|| ser_err(format!("in-toto subject {name:?} not found")))
    } else if self.subject.len() != 1 {
      Err(ser_err(format!("in-toto statement has {} subjects; explicit subject_name is required", self.subject.len())))
    } else {
      Ok(&self.subject[0])
    }
  }

  pub(super) fn verify_subject_digest_validated(&self, subject_name: Option<&str>, artifact_bytes: &[u8]) -> Result<(), IntegrityError> {
    self.find_subject(subject_name)?.verify_digest_validated(artifact_bytes)
  }

  /// Validates the statement and verifies that the matching subject's `blake3` digest equals `blake3_hash(artifact_bytes)`.
  pub fn verify_subject_blake3(&self, subject_name: Option<&str>, artifact_bytes: &[u8]) -> Result<(), IntegrityError> {
    self.validate()?;
    self.find_subject(subject_name)?.verify_blake3_validated(artifact_bytes)
  }

  /// Validates the statement and verifies that the matching subject's `sha256` digest equals `sha256_bytes(artifact_bytes)`.
  pub fn verify_subject_sha256(&self, subject_name: Option<&str>, artifact_bytes: &[u8]) -> Result<(), IntegrityError> {
    self.validate()?;
    self.find_subject(subject_name)?.verify_sha256_validated(artifact_bytes)
  }

  /// Validates the statement and verifies that the matching subject's `sha384` digest equals `sha384_bytes(artifact_bytes)`.
  pub fn verify_subject_sha384(&self, subject_name: Option<&str>, artifact_bytes: &[u8]) -> Result<(), IntegrityError> {
    self.validate()?;
    self.find_subject(subject_name)?.verify_sha384_validated(artifact_bytes)
  }

  /// Validates the statement and verifies that the matching subject's `sha512` digest equals `sha512_bytes(artifact_bytes)`.
  pub fn verify_subject_sha512(&self, subject_name: Option<&str>, artifact_bytes: &[u8]) -> Result<(), IntegrityError> {
    self.validate()?;
    self.find_subject(subject_name)?.verify_sha512_validated(artifact_bytes)
  }

  /// Validates the statement and verifies that all present supported digests (`blake3`, `sha256`,
  /// `sha384`, and/or `sha512`) on the matching subject match `artifact_bytes`.
  pub fn verify_subject_digest(&self, subject_name: Option<&str>, artifact_bytes: &[u8]) -> Result<(), IntegrityError> {
    self.validate()?;
    self.verify_subject_digest_validated(subject_name, artifact_bytes)
  }
}
