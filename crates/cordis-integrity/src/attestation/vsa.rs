use super::slsa::{index_descriptors_by_uri, parse_rfc3339_unix_secs, validate_rfc3339_timestamp, validate_version_map, verify_pinned_digests, verify_required_versions};
use super::{
  BoundedUniqueMapSeed, InTotoPredicate, InTotoStatement, MAX_DSSE_PAYLOAD_TYPE_BYTES, MAX_IN_TOTO_DESCRIPTOR_URI_BYTES, MAX_IN_TOTO_SUBJECTS, MAX_SLSA_BUILDER_VERSION_KEY_BYTES,
  MAX_SLSA_BUILDER_VERSION_VALUE_BYTES, MAX_SLSA_BUILDER_VERSIONS, MAX_SLSA_TIMESTAMP_BYTES, MAX_SLSA_VSA_DEPENDENCY_LEVELS, MAX_SLSA_VSA_LEVEL_BYTES, MAX_SLSA_VSA_VERIFIED_LEVELS,
  MAX_SLSA_VSA_VERSION_BYTES, ResourceDescriptor, SLSA_VSA_V1_PREDICATE_TYPE, StrMapLimits, de_bounded_seq, de_bounded_str, de_bounded_str_map, de_opt_bounded_str, is_valid_lowercase_hex,
};
use crate::error::{IntegrityError, bounded_seq_seed, bounded_str_seed, check_bounded_str, check_limit};
use crate::fxhash::FxHashSet;
use crate::hash::constant_time_eq_bytes;
use serde::de::DeserializeSeed as _;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::marker::PhantomData;

fn de_vsa_verifier_id<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
  de_bounded_str(d, MAX_DSSE_PAYLOAD_TYPE_BYTES, "SLSA VSA verifier.id bytes", Some("SLSA VSA verifier.id cannot be empty"))
}
const VSA_VERIFIER_VERSION_LIMITS: StrMapLimits = StrMapLimits {
  max_entries: MAX_SLSA_BUILDER_VERSIONS,
  entries_kind: "SLSA VSA verifier.version entries",
  max_key: MAX_SLSA_BUILDER_VERSION_KEY_BYTES,
  key_kind: "SLSA VSA verifier.version key bytes",
  empty_key_err: Some("SLSA version key cannot be empty"),
  max_val: MAX_SLSA_BUILDER_VERSION_VALUE_BYTES,
  val_kind: "SLSA VSA verifier.version value bytes",
  empty_val_err: Some("SLSA version value cannot be empty"),
};

fn de_vsa_verifier_version<'de, D: serde::Deserializer<'de>>(d: D) -> Result<BTreeMap<String, String>, D::Error> {
  de_bounded_str_map(d, &VSA_VERIFIER_VERSION_LIMITS)
}
fn de_vsa_time_verified<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
  de_opt_bounded_str(d, MAX_SLSA_TIMESTAMP_BYTES, "SLSA VSA timeVerified", Some("SLSA metadata timestamp cannot be empty"))
}
fn de_vsa_resource_uri<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
  de_opt_bounded_str(d, MAX_IN_TOTO_DESCRIPTOR_URI_BYTES, "SLSA VSA resourceUri bytes", Some("SLSA VSA resourceUri cannot be empty"))
}
fn de_vsa_input_attestations<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<ResourceDescriptor>, D::Error> {
  de_bounded_seq(d, MAX_IN_TOTO_SUBJECTS, "SLSA VSA inputAttestations")
}
fn de_vsa_verified_levels<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
  bounded_seq_seed(
    MAX_SLSA_VSA_VERIFIED_LEVELS,
    "SLSA VSA verifiedLevels",
    None,
    bounded_str_seed(MAX_SLSA_VSA_LEVEL_BYTES, "SLSA VSA verifiedLevel bytes", Some("SLSA VSA verifiedLevel cannot be empty"), None),
  )
  .deserialize(d)
}
fn de_vsa_dependency_levels<'de, D: serde::Deserializer<'de>>(d: D) -> Result<BTreeMap<String, u64>, D::Error> {
  BoundedUniqueMapSeed {
    max_entries: MAX_SLSA_VSA_DEPENDENCY_LEVELS,
    entries_kind: "SLSA VSA dependencyLevels",
    key_seed: bounded_str_seed(MAX_SLSA_VSA_LEVEL_BYTES, "SLSA VSA dependencyLevel bytes", Some("SLSA VSA dependencyLevel cannot be empty"), None),
    val_seed: PhantomData::<u64>,
  }
  .deserialize(d)
}
fn de_vsa_slsa_version<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
  de_opt_bounded_str(d, MAX_SLSA_VSA_VERSION_BYTES, "SLSA VSA slsaVersion bytes", Some("SLSA VSA slsaVersion cannot be empty"))
}

/// SLSA VSA v1.0 `verifier` identity and component versions.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlsaVsaVerifier {
  #[serde(deserialize_with = "de_vsa_verifier_id")]
  pub id: String,
  #[serde(default, deserialize_with = "de_vsa_verifier_version")]
  pub version: BTreeMap<String, String>,
}

impl_dual_format_serialize!(SlsaVsaVerifier, 2, {
  id => "id",
  version => "version" if not_empty,
});

/// SLSA VSA v1.0 `verificationResult` outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SlsaVerificationResult {
  #[serde(rename = "PASSED")]
  Passed,
  #[serde(rename = "FAILED")]
  Failed,
}

impl SlsaVerificationResult {
  pub const fn is_passed(self) -> bool {
    matches!(self, Self::Passed)
  }
}

/// SLSA Verification Summary Attestation (VSA) v1.0 predicate (`https://slsa.dev/verification_summary/v1`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlsaVerificationSummaryV1 {
  pub verifier: SlsaVsaVerifier,
  #[serde(default, deserialize_with = "de_vsa_time_verified")]
  pub time_verified: Option<String>,
  #[serde(default, deserialize_with = "de_vsa_resource_uri")]
  pub resource_uri: Option<String>,
  #[serde(default)]
  pub policy: Option<ResourceDescriptor>,
  #[serde(default, deserialize_with = "de_vsa_input_attestations")]
  pub input_attestations: Vec<ResourceDescriptor>,
  pub verification_result: SlsaVerificationResult,
  #[serde(default, deserialize_with = "de_vsa_verified_levels")]
  pub verified_levels: Vec<String>,
  #[serde(default, deserialize_with = "de_vsa_dependency_levels")]
  pub dependency_levels: BTreeMap<String, u64>,
  #[serde(default, deserialize_with = "de_vsa_slsa_version")]
  pub slsa_version: Option<String>,
}

impl_dual_format_serialize!(SlsaVerificationSummaryV1, 9, {
  verifier => "verifier",
  time_verified => "timeVerified" if is_some,
  resource_uri => "resourceUri" if is_some,
  policy => "policy" if is_some,
  input_attestations => "inputAttestations" if not_empty,
  verification_result => "verificationResult",
  verified_levels => "verifiedLevels",
  dependency_levels => "dependencyLevels" if not_empty,
  slsa_version => "slsaVersion" if is_some,
});

impl InTotoPredicate for SlsaVerificationSummaryV1 {
  const PREDICATE_TYPE: &'static str = SLSA_VSA_V1_PREDICATE_TYPE;

  fn validate(&self) -> Result<(), IntegrityError> {
    check_bounded_str(self.verifier.id.len(), MAX_DSSE_PAYLOAD_TYPE_BYTES, "SLSA VSA verifier.id bytes", Some("SLSA VSA verifier.id cannot be empty"))?;
    validate_version_map(&self.verifier.version, "SLSA VSA verifier.version")?;
    if let Some(ts) = self.time_verified.as_deref() {
      validate_rfc3339_timestamp(ts, "SLSA VSA timeVerified")?;
    }
    if let Some(uri) = self.resource_uri.as_deref() {
      check_bounded_str(uri.len(), MAX_IN_TOTO_DESCRIPTOR_URI_BYTES, "SLSA VSA resourceUri bytes", Some("SLSA VSA resourceUri cannot be empty"))?;
    }
    if let Some(policy) = &self.policy {
      policy.validate_descriptor()?;
    }
    check_limit(self.input_attestations.len(), MAX_IN_TOTO_SUBJECTS, "SLSA VSA inputAttestations")?;
    self.input_attestations.iter().try_for_each(ResourceDescriptor::validate_descriptor)?;
    check_limit(self.verified_levels.len(), MAX_SLSA_VSA_VERIFIED_LEVELS, "SLSA VSA verifiedLevels")?;
    for level in &self.verified_levels {
      check_bounded_str(level.len(), MAX_SLSA_VSA_LEVEL_BYTES, "SLSA VSA verifiedLevel bytes", Some("SLSA VSA verifiedLevel cannot be empty"))?;
    }
    check_limit(self.dependency_levels.len(), MAX_SLSA_VSA_DEPENDENCY_LEVELS, "SLSA VSA dependencyLevels")?;
    for level in self.dependency_levels.keys() {
      check_bounded_str(level.len(), MAX_SLSA_VSA_LEVEL_BYTES, "SLSA VSA dependencyLevel bytes", Some("SLSA VSA dependencyLevel cannot be empty"))?;
    }
    if let Some(ver) = self.slsa_version.as_deref() {
      check_bounded_str(ver.len(), MAX_SLSA_VSA_VERSION_BYTES, "SLSA VSA slsaVersion bytes", Some("SLSA VSA slsaVersion cannot be empty"))?;
    }
    Ok(())
  }
}

impl InTotoStatement<SlsaVerificationSummaryV1> {
  pub fn slsa_vsa_v1(subject: Vec<ResourceDescriptor>, vsa: SlsaVerificationSummaryV1) -> Self {
    Self::new(subject, SLSA_VSA_V1_PREDICATE_TYPE, vsa)
  }
}

/// Fail-closed exact-match policy for verifying SLSA Verification Summary Attestation (VSA) v1.0 predicates.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SlsaVsaPolicy {
  pub allowed_verifiers: FxHashSet<String>,
  pub allow_any_verifier: bool,
  pub required_verified_levels: FxHashSet<String>,
  pub allow_any_verified_level: bool,
  pub required_resource_uri: Option<String>,
  pub required_policy_uri: Option<String>,
  pub required_policy_digests: BTreeMap<String, String>,
  pub required_verifier_versions: BTreeMap<String, String>,
  pub required_input_attestations: BTreeMap<String, BTreeMap<String, String>>,
  pub min_time_verified_unix_secs: Option<u64>,
  pub max_age_secs: Option<u64>,
  pub required_slsa_version: Option<String>,
}

impl SlsaVsaPolicy {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn allow_verifier(mut self, id: impl Into<String>) -> Self {
    (self.allowed_verifiers.insert(id.into()), self).1
  }
  pub fn allow_any_verifier(mut self) -> Self {
    self.allow_any_verifier = true;
    self
  }
  pub fn require_verified_level(mut self, level: impl Into<String>) -> Self {
    (self.required_verified_levels.insert(level.into()), self).1
  }
  pub fn allow_any_verified_level(mut self) -> Self {
    self.allow_any_verified_level = true;
    self
  }
  pub fn require_resource_uri(mut self, uri: impl Into<String>) -> Self {
    self.required_resource_uri = Some(uri.into());
    self
  }
  pub fn require_policy_uri(mut self, uri: impl Into<String>) -> Self {
    self.required_policy_uri = Some(uri.into());
    self
  }
  pub fn require_policy_digest(mut self, algorithm: impl Into<String>, hex_digest: impl Into<String>) -> Self {
    (self.required_policy_digests.insert(algorithm.into(), hex_digest.into()), self).1
  }
  pub fn require_verifier_version(mut self, component: impl Into<String>, version: impl Into<String>) -> Self {
    (self.required_verifier_versions.insert(component.into(), version.into()), self).1
  }
  pub fn require_input_attestation_digest(mut self, uri: impl Into<String>, algorithm: impl Into<String>, hex_digest: impl Into<String>) -> Self {
    (self.required_input_attestations.entry(uri.into()).or_default().insert(algorithm.into(), hex_digest.into()), self).1
  }
  pub fn require_min_time_verified(mut self, unix_secs: u64) -> Self {
    self.min_time_verified_unix_secs = Some(unix_secs);
    self
  }
  pub fn with_max_age_secs(mut self, max_age_secs: u64) -> Self {
    self.max_age_secs = Some(max_age_secs);
    self
  }
  pub fn require_slsa_version(mut self, version: impl Into<String>) -> Self {
    self.required_slsa_version = Some(version.into());
    self
  }

  pub(super) fn verify_validated(&self, vsa: &SlsaVerificationSummaryV1, now_unix_secs: Option<u64>) -> Result<(), IntegrityError> {
    if !vsa.verification_result.is_passed() {
      return Err(IntegrityError::PolicyViolation("SLSA VSA verificationResult is FAILED".into()));
    }
    if !self.allow_any_verifier {
      if self.allowed_verifiers.is_empty() {
        return Err(IntegrityError::PolicyViolation("SLSA VSA policy requires at least one allowed verifier or explicit allow_any_verifier".into()));
      }
      if !self.allowed_verifiers.contains(&vsa.verifier.id) {
        return Err(IntegrityError::PolicyViolation(format!("SLSA VSA verifier.id {:?} is not allowed", vsa.verifier.id)));
      }
    }
    if !self.allow_any_verified_level {
      if self.required_verified_levels.is_empty() {
        return Err(IntegrityError::PolicyViolation("SLSA VSA policy requires at least one required verifiedLevel or explicit allow_any_verified_level".into()));
      }
      let actual_levels: FxHashSet<&str> = vsa.verified_levels.iter().map(String::as_str).collect();
      for level in &self.required_verified_levels {
        if !actual_levels.contains(level.as_str()) {
          return Err(IntegrityError::PolicyViolation(format!("SLSA VSA verifiedLevels missing required level {level:?}")));
        }
      }
    }
    verify_required_versions(&vsa.verifier.version, &self.required_verifier_versions, "SLSA VSA verifier.version")?;
    if let Some(expected_uri) = self.required_resource_uri.as_deref()
      && vsa.resource_uri.as_deref() != Some(expected_uri)
    {
      return Err(IntegrityError::PolicyViolation(format!("SLSA VSA resourceUri mismatch: expected {expected_uri:?}, got {:?}", vsa.resource_uri)));
    }
    if let Some(expected_uri) = self.required_policy_uri.as_deref()
      && vsa.policy.as_ref().and_then(|p| p.uri.as_deref()) != Some(expected_uri)
    {
      return Err(IntegrityError::PolicyViolation(format!("SLSA VSA policy.uri mismatch: expected {expected_uri:?}")));
    }
    if !self.required_policy_digests.is_empty() {
      for (alg, expected_hex) in &self.required_policy_digests {
        if !is_valid_lowercase_hex(expected_hex) {
          return Err(IntegrityError::PolicyViolation(format!("SLSA VSA policy digest ({alg}) must be non-empty even-length lowercase hex")));
        }
      }
      let Some(policy_desc) = &vsa.policy else {
        return Err(IntegrityError::PolicyViolation("SLSA VSA missing required policy descriptor".into()));
      };
      for (alg, expected_hex) in &self.required_policy_digests {
        if !policy_desc.digest.get(alg).is_some_and(|actual_hex| constant_time_eq_bytes(actual_hex.as_bytes(), expected_hex.as_bytes())) {
          return Err(IntegrityError::PolicyViolation(format!("SLSA VSA policy digest mismatch for algorithm {alg:?}")));
        }
      }
    }
    if !self.required_input_attestations.is_empty() {
      let by_uri = index_descriptors_by_uri(&vsa.input_attestations);
      verify_pinned_digests(&by_uri, &self.required_input_attestations, "inputAttestations")?;
    }
    if let Some(expected_ver) = self.required_slsa_version.as_deref()
      && vsa.slsa_version.as_deref() != Some(expected_ver)
    {
      return Err(IntegrityError::PolicyViolation(format!("SLSA VSA slsaVersion mismatch: expected {expected_ver:?}, got {:?}", vsa.slsa_version)));
    }
    if self.min_time_verified_unix_secs.is_some() || self.max_age_secs.is_some() {
      let Some(ts) = vsa.time_verified.as_deref() else {
        return Err(IntegrityError::PolicyViolation("SLSA VSA missing required timeVerified timestamp".into()));
      };
      let Some(verified_secs) = parse_rfc3339_unix_secs(ts) else {
        return Err(IntegrityError::PolicyViolation(format!("SLSA VSA invalid timeVerified timestamp: {ts:?}")));
      };
      let verified = i128::from(verified_secs);
      if let Some(min_secs) = self.min_time_verified_unix_secs
        && verified < i128::from(min_secs)
      {
        return Err(IntegrityError::PolicyViolation(format!("SLSA VSA timeVerified {ts:?} precedes policy minimum {min_secs}")));
      }
      if let Some(max_age) = self.max_age_secs {
        let Some(now) = now_unix_secs else {
          return Err(IntegrityError::PolicyViolation("SLSA VSA policy with max_age_secs requires verify_at with an explicit timestamp".into()));
        };
        if verified > i128::from(now) {
          return Err(IntegrityError::PolicyViolation(format!("SLSA VSA timeVerified {ts:?} is in the future relative to {now}")));
        }
        let oldest_allowed = i128::from(now.saturating_sub(max_age));
        if verified < oldest_allowed {
          return Err(IntegrityError::PolicyViolation(format!("SLSA VSA timeVerified {ts:?} exceeds max_age_secs {max_age} at {now}")));
        }
      }
    }
    Ok(())
  }

  pub fn verify(&self, vsa: &SlsaVerificationSummaryV1) -> Result<(), IntegrityError> {
    vsa.validate()?;
    self.verify_validated(vsa, None)
  }

  pub fn verify_at(&self, vsa: &SlsaVerificationSummaryV1, now_unix_secs: u64) -> Result<(), IntegrityError> {
    vsa.validate()?;
    self.verify_validated(vsa, Some(now_unix_secs))
  }
}
