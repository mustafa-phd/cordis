use super::value::{
  AttestationValue, MAX_ATTESTATION_VALUE_DEPTH, MAX_SLSA_PARAMETER_ENTRIES, MAX_SLSA_PARAMETER_KEY_BYTES, MAX_SLSA_PARAMETERS_BYTES, MapLimits, de_attestation_map, de_opt_attestation_map,
  validate_attestation_map,
};
use super::{
  InTotoPredicate, InTotoStatement, MAX_DSSE_PAYLOAD_TYPE_BYTES, MAX_IN_TOTO_SUBJECTS, MAX_SLSA_BUILDER_VERSION_KEY_BYTES, MAX_SLSA_BUILDER_VERSION_VALUE_BYTES, MAX_SLSA_BUILDER_VERSIONS,
  MAX_SLSA_INVOCATION_ID_BYTES, MAX_SLSA_TIMESTAMP_BYTES, ResourceDescriptor, SLSA_PROVENANCE_V1_PREDICATE_TYPE, StrMapLimits, de_bounded_seq, de_bounded_str, de_bounded_str_map, de_opt_bounded_str,
  is_valid_lowercase_hex,
};
use crate::error::{IntegrityError, check_bounded_str, check_limit, ser_err};
use crate::fxhash::{FxHashMap, FxHashSet};
use crate::hash::constant_time_eq_bytes;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

macro_rules! slsa_param_limits {
  ($field:literal) => {
    MapLimits {
      max_entries: MAX_SLSA_PARAMETER_ENTRIES,
      max_key_bytes: MAX_SLSA_PARAMETER_KEY_BYTES,
      max_total_bytes: MAX_SLSA_PARAMETERS_BYTES,
      max_depth: MAX_ATTESTATION_VALUE_DEPTH,
      entries_kind: concat!("SLSA ", $field, " entries"),
      key_kind: concat!("SLSA ", $field, " key bytes"),
      empty_key_err: Some(concat!("SLSA ", $field, " key cannot be empty")),
      bytes_kind: concat!("SLSA ", $field, " bytes"),
    }
  };
}

const EXTERNAL_PARAM_LIMITS: MapLimits = slsa_param_limits!("externalParameters");
const INTERNAL_PARAM_LIMITS: MapLimits = slsa_param_limits!("internalParameters");

fn parse_ascii_digits_u32(bytes: &[u8]) -> Option<u32> {
  if bytes.is_empty() {
    return None;
  }
  let mut val = 0u32;
  for &b in bytes {
    if !b.is_ascii_digit() {
      return None;
    }
    val = val.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
  }
  Some(val)
}

const fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
  let y = year - if month <= 2 { 1 } else { 0 };
  let era = if y >= 0 { y } else { y - 399 } / 400;
  let yoe = (y - era * 400) as u64;
  let m = month as u64;
  let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + day as u64 - 1;
  let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  era * 146_097 + doe as i64 - 719_468
}

pub(super) fn parse_rfc3339_unix_secs(ts: &str) -> Option<i64> {
  let b = ts.as_bytes();
  if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't') || b[13] != b':' || b[16] != b':' {
    return None;
  }
  let (year, month, day, hour, minute, second) = (
    parse_ascii_digits_u32(&b[0..4])?,
    parse_ascii_digits_u32(&b[5..7])?,
    parse_ascii_digits_u32(&b[8..10])?,
    parse_ascii_digits_u32(&b[11..13])?,
    parse_ascii_digits_u32(&b[14..16])?,
    parse_ascii_digits_u32(&b[17..19])?,
  );
  if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 60 {
    return None;
  }
  let is_leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
  let max_day = match month {
    1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
    4 | 6 | 9 | 11 => 30,
    2 if is_leap => 29,
    2 => 28,
    _ => return None,
  };
  if day == 0 || day > max_day {
    return None;
  }
  let mut idx = 19;
  if b.get(idx) == Some(&b'.') {
    idx += 1;
    let frac_start = idx;
    while b.get(idx).is_some_and(u8::is_ascii_digit) {
      idx += 1;
    }
    if idx == frac_start {
      return None;
    }
  }
  let offset_secs: i64 = match &b[idx..] {
    [b'Z' | b'z'] => 0,
    [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] => {
      let (h, m) = (parse_ascii_digits_u32(&[*h1, *h2])?, parse_ascii_digits_u32(&[*m1, *m2])?);
      if h > 23 || m > 59 {
        return None;
      }
      let mag = i64::from(h) * 3_600 + i64::from(m) * 60;
      if *sign == b'+' { mag } else { -mag }
    }
    _ => return None,
  };
  let local_secs = days_from_civil(i64::from(year), month, day) * 86_400 + i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second);
  Some(local_secs - offset_secs)
}

pub(super) fn validate_rfc3339_timestamp(ts: &str, field: &'static str) -> Result<(), IntegrityError> {
  check_bounded_str(ts.len(), MAX_SLSA_TIMESTAMP_BYTES, field, Some("SLSA metadata timestamp cannot be empty"))?;
  if parse_rfc3339_unix_secs(ts).is_none() {
    return Err(ser_err(format!("invalid RFC 3339 timestamp in {field}: {ts:?}")));
  }
  Ok(())
}

pub(super) fn validate_version_map(version: &BTreeMap<String, String>, label: &'static str) -> Result<(), IntegrityError> {
  check_limit(version.len(), MAX_SLSA_BUILDER_VERSIONS, if label == "SLSA builder.version" { "SLSA builder.version entries" } else { "SLSA VSA verifier.version entries" })?;
  for (component, ver) in version {
    check_bounded_str(
      component.len(),
      MAX_SLSA_BUILDER_VERSION_KEY_BYTES,
      if label == "SLSA builder.version" { "SLSA builder.version key bytes" } else { "SLSA VSA verifier.version key bytes" },
      Some("SLSA version key cannot be empty"),
    )?;
    check_bounded_str(
      ver.len(),
      MAX_SLSA_BUILDER_VERSION_VALUE_BYTES,
      if label == "SLSA builder.version" { "SLSA builder.version value bytes" } else { "SLSA VSA verifier.version value bytes" },
      Some("SLSA version value cannot be empty"),
    )?;
  }
  Ok(())
}

pub(super) fn verify_required_versions(actual_map: &BTreeMap<String, String>, required: &BTreeMap<String, String>, label: &str) -> Result<(), IntegrityError> {
  for (component, expected_version) in required {
    match actual_map.get(component) {
      Some(actual) if actual == expected_version => {}
      Some(actual) => {
        return Err(IntegrityError::PolicyViolation(format!("{label}[{component:?}] mismatch: expected {expected_version:?}, got {actual:?}")));
      }
      None => {
        return Err(IntegrityError::PolicyViolation(format!("{label} missing required component {component:?}")));
      }
    }
  }
  Ok(())
}

fn de_build_type<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
  de_bounded_str(d, MAX_DSSE_PAYLOAD_TYPE_BYTES, "SLSA buildType bytes", Some("SLSA buildType cannot be empty"))
}
fn de_external_parameters<'de, D: serde::Deserializer<'de>>(d: D) -> Result<BTreeMap<String, AttestationValue>, D::Error> {
  de_attestation_map(d, &EXTERNAL_PARAM_LIMITS)
}
fn de_internal_parameters<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<BTreeMap<String, AttestationValue>>, D::Error> {
  de_opt_attestation_map(d, &INTERNAL_PARAM_LIMITS)
}
fn de_resolved_dependencies<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<ResourceDescriptor>, D::Error> {
  de_bounded_seq(d, MAX_IN_TOTO_SUBJECTS, "SLSA resolvedDependencies")
}
fn de_builder_id<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
  de_bounded_str(d, MAX_DSSE_PAYLOAD_TYPE_BYTES, "SLSA builder.id bytes", Some("SLSA builder.id cannot be empty"))
}
const BUILDER_VERSION_LIMITS: StrMapLimits = StrMapLimits {
  max_entries: MAX_SLSA_BUILDER_VERSIONS,
  entries_kind: "SLSA builder.version entries",
  max_key: MAX_SLSA_BUILDER_VERSION_KEY_BYTES,
  key_kind: "SLSA builder.version key bytes",
  empty_key_err: Some("SLSA version key cannot be empty"),
  max_val: MAX_SLSA_BUILDER_VERSION_VALUE_BYTES,
  val_kind: "SLSA builder.version value bytes",
  empty_val_err: Some("SLSA version value cannot be empty"),
};

fn de_builder_version<'de, D: serde::Deserializer<'de>>(d: D) -> Result<BTreeMap<String, String>, D::Error> {
  de_bounded_str_map(d, &BUILDER_VERSION_LIMITS)
}
fn de_builder_dependencies<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<ResourceDescriptor>, D::Error> {
  de_bounded_seq(d, MAX_IN_TOTO_SUBJECTS, "SLSA builderDependencies")
}
fn de_invocation_id<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
  de_opt_bounded_str(d, MAX_SLSA_INVOCATION_ID_BYTES, "SLSA metadata.invocationId bytes", Some("SLSA metadata.invocationId cannot be empty"))
}
fn de_started_on<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
  de_opt_bounded_str(d, MAX_SLSA_TIMESTAMP_BYTES, "SLSA metadata.startedOn", Some("SLSA metadata timestamp cannot be empty"))
}
fn de_finished_on<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
  de_opt_bounded_str(d, MAX_SLSA_TIMESTAMP_BYTES, "SLSA metadata.finishedOn", Some("SLSA metadata timestamp cannot be empty"))
}
fn de_byproducts<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<ResourceDescriptor>, D::Error> {
  de_bounded_seq(d, MAX_IN_TOTO_SUBJECTS, "SLSA byproducts")
}

/// SLSA Provenance v1.0 `buildDefinition`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlsaBuildDefinition {
  #[serde(deserialize_with = "de_build_type")]
  pub build_type: String,
  #[serde(default, deserialize_with = "de_external_parameters")]
  pub external_parameters: BTreeMap<String, AttestationValue>,
  #[serde(default, deserialize_with = "de_internal_parameters")]
  pub internal_parameters: Option<BTreeMap<String, AttestationValue>>,
  #[serde(default, deserialize_with = "de_resolved_dependencies")]
  pub resolved_dependencies: Vec<ResourceDescriptor>,
}

impl_dual_format_serialize!(SlsaBuildDefinition, 4, {
  build_type => "buildType",
  external_parameters => "externalParameters",
  internal_parameters => "internalParameters" if is_some,
  resolved_dependencies => "resolvedDependencies" if not_empty,
});

/// SLSA Provenance v1.0 `runDetails.builder`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlsaBuilder {
  #[serde(deserialize_with = "de_builder_id")]
  pub id: String,
  #[serde(default, deserialize_with = "de_builder_version")]
  pub version: BTreeMap<String, String>,
  #[serde(default, deserialize_with = "de_builder_dependencies")]
  pub builder_dependencies: Vec<ResourceDescriptor>,
}

impl_dual_format_serialize!(SlsaBuilder, 3, {
  id => "id",
  version => "version" if not_empty,
  builder_dependencies => "builderDependencies" if not_empty,
});

/// SLSA Provenance v1.0 `runDetails.metadata`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SlsaBuildMetadata {
  #[serde(deserialize_with = "de_invocation_id")]
  pub invocation_id: Option<String>,
  #[serde(deserialize_with = "de_started_on")]
  pub started_on: Option<String>,
  #[serde(deserialize_with = "de_finished_on")]
  pub finished_on: Option<String>,
}

impl_dual_format_serialize!(SlsaBuildMetadata, 3, {
  invocation_id => "invocationId" if is_some,
  started_on => "startedOn" if is_some,
  finished_on => "finishedOn" if is_some,
});

/// SLSA Provenance v1.0 `runDetails`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlsaRunDetails {
  pub builder: SlsaBuilder,
  #[serde(default)]
  pub metadata: Option<SlsaBuildMetadata>,
  #[serde(default, deserialize_with = "de_byproducts")]
  pub byproducts: Vec<ResourceDescriptor>,
}

impl_dual_format_serialize!(SlsaRunDetails, 3, {
  builder => "builder",
  metadata => "metadata" if is_some,
  byproducts => "byproducts" if not_empty,
});

/// SLSA Provenance v1.0 predicate (`https://slsa.dev/provenance/v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlsaProvenanceV1 {
  pub build_definition: SlsaBuildDefinition,
  pub run_details: SlsaRunDetails,
}

impl InTotoPredicate for SlsaProvenanceV1 {
  const PREDICATE_TYPE: &'static str = SLSA_PROVENANCE_V1_PREDICATE_TYPE;

  fn validate(&self) -> Result<(), IntegrityError> {
    check_bounded_str(self.build_definition.build_type.len(), MAX_DSSE_PAYLOAD_TYPE_BYTES, "SLSA buildType bytes", Some("SLSA buildType cannot be empty"))?;
    validate_attestation_map(&self.build_definition.external_parameters, &EXTERNAL_PARAM_LIMITS)?;
    if let Some(internal) = &self.build_definition.internal_parameters {
      validate_attestation_map(internal, &INTERNAL_PARAM_LIMITS)?;
    }
    check_bounded_str(self.run_details.builder.id.len(), MAX_DSSE_PAYLOAD_TYPE_BYTES, "SLSA builder.id bytes", Some("SLSA builder.id cannot be empty"))?;
    validate_version_map(&self.run_details.builder.version, "SLSA builder.version")?;
    if let Some(meta) = &self.run_details.metadata {
      if let Some(inv_id) = meta.invocation_id.as_deref() {
        check_bounded_str(inv_id.len(), MAX_SLSA_INVOCATION_ID_BYTES, "SLSA metadata.invocationId bytes", Some("SLSA metadata.invocationId cannot be empty"))?;
      }
      if let Some(started_on) = meta.started_on.as_deref() {
        validate_rfc3339_timestamp(started_on, "SLSA metadata.startedOn")?;
      }
      if let Some(finished_on) = meta.finished_on.as_deref() {
        validate_rfc3339_timestamp(finished_on, "SLSA metadata.finishedOn")?;
      }
    }
    for (list, label) in [
      (&self.build_definition.resolved_dependencies, "SLSA resolvedDependencies"),
      (&self.run_details.builder.builder_dependencies, "SLSA builderDependencies"),
      (&self.run_details.byproducts, "SLSA byproducts"),
    ] {
      check_limit(list.len(), MAX_IN_TOTO_SUBJECTS, label)?;
      list.iter().try_for_each(ResourceDescriptor::validate_descriptor)?;
    }
    Ok(())
  }
}

impl InTotoStatement<SlsaProvenanceV1> {
  pub fn slsa_v1(subject: Vec<ResourceDescriptor>, provenance: SlsaProvenanceV1) -> Self {
    Self::new(subject, SLSA_PROVENANCE_V1_PREDICATE_TYPE, provenance)
  }
}

pub(super) fn index_descriptors_by_uri(descriptors: &[ResourceDescriptor]) -> FxHashMap<&str, Vec<&ResourceDescriptor>> {
  let mut by_uri: FxHashMap<&str, Vec<&ResourceDescriptor>> = FxHashMap::default();
  for desc in descriptors {
    if let Some(uri) = desc.uri.as_deref() {
      by_uri.entry(uri).or_default().push(desc);
    }
  }
  by_uri
}

pub(super) fn verify_pinned_digests(by_uri: &FxHashMap<&str, Vec<&ResourceDescriptor>>, required: &BTreeMap<String, BTreeMap<String, String>>, field_name: &str) -> Result<(), IntegrityError> {
  for (uri, expected_digests) in required {
    if expected_digests.is_empty() {
      return Err(IntegrityError::PolicyViolation(format!("SLSA policy dependency {uri:?} requires at least one pinned digest")));
    }
    for (alg, expected_hex) in expected_digests {
      if !is_valid_lowercase_hex(expected_hex) {
        return Err(IntegrityError::PolicyViolation(format!("SLSA policy digest for {uri:?} ({alg}) must be non-empty even-length lowercase hex")));
      }
    }
    let Some(descriptors) = by_uri.get(uri.as_str()) else {
      return Err(IntegrityError::PolicyViolation(format!("SLSA {field_name} missing required dependency URI {uri:?}")));
    };
    let matched = !descriptors.is_empty()
      && descriptors
        .iter()
        .all(|desc| expected_digests.iter().all(|(alg, expected_hex)| desc.digest.get(alg).is_some_and(|actual_hex| constant_time_eq_bytes(actual_hex.as_bytes(), expected_hex.as_bytes()))));
    if !matched {
      return Err(IntegrityError::PolicyViolation(format!("SLSA {field_name} digest mismatch for URI {uri:?}")));
    }
  }
  Ok(())
}

/// Exact-match policy for verifying SLSA Provenance v1.0 attestations.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SlsaProvenancePolicy {
  pub allowed_builders: FxHashSet<String>,
  pub allowed_build_types: FxHashSet<String>,
  pub allow_any_builder: bool,
  pub allow_any_build_type: bool,
  pub required_source_uris: FxHashSet<String>,
  pub required_external_parameters: BTreeMap<String, AttestationValue>,
  pub required_dependency_digests: BTreeMap<String, BTreeMap<String, String>>,
  pub required_builder_versions: BTreeMap<String, String>,
  pub required_builder_dependencies: BTreeMap<String, BTreeMap<String, String>>,
}

impl SlsaProvenancePolicy {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn allow_builder(mut self, id: impl Into<String>) -> Self {
    (self.allowed_builders.insert(id.into()), self).1
  }
  pub fn allow_build_type(mut self, build_type: impl Into<String>) -> Self {
    (self.allowed_build_types.insert(build_type.into()), self).1
  }
  pub fn allow_any_builder(mut self) -> Self {
    self.allow_any_builder = true;
    self
  }
  pub fn allow_any_build_type(mut self) -> Self {
    self.allow_any_build_type = true;
    self
  }
  pub fn require_source_uri(mut self, uri: impl Into<String>) -> Self {
    (self.required_source_uris.insert(uri.into()), self).1
  }
  pub fn require_external_parameter(mut self, key: impl Into<String>, value: impl Into<AttestationValue>) -> Self {
    (self.required_external_parameters.insert(key.into(), value.into()), self).1
  }
  pub fn require_dependency_digest(mut self, uri: impl Into<String>, algorithm: impl Into<String>, hex_digest: impl Into<String>) -> Self {
    (self.required_dependency_digests.entry(uri.into()).or_default().insert(algorithm.into(), hex_digest.into()), self).1
  }
  pub fn require_builder_version(mut self, component: impl Into<String>, version: impl Into<String>) -> Self {
    (self.required_builder_versions.insert(component.into(), version.into()), self).1
  }
  pub fn require_builder_dependency_digest(mut self, uri: impl Into<String>, algorithm: impl Into<String>, hex_digest: impl Into<String>) -> Self {
    (self.required_builder_dependencies.entry(uri.into()).or_default().insert(algorithm.into(), hex_digest.into()), self).1
  }

  pub(super) fn verify_validated(&self, provenance: &SlsaProvenanceV1) -> Result<(), IntegrityError> {
    if !self.allow_any_builder {
      if self.allowed_builders.is_empty() {
        return Err(IntegrityError::PolicyViolation("SLSA policy requires at least one allowed builder or explicit allow_any_builder".into()));
      }
      if !self.allowed_builders.contains(&provenance.run_details.builder.id) {
        return Err(IntegrityError::PolicyViolation(format!("SLSA builder.id {:?} is not allowed", provenance.run_details.builder.id)));
      }
    }
    if !self.allow_any_build_type {
      if self.allowed_build_types.is_empty() {
        return Err(IntegrityError::PolicyViolation("SLSA policy requires at least one allowed buildType or explicit allow_any_build_type".into()));
      }
      if !self.allowed_build_types.contains(&provenance.build_definition.build_type) {
        return Err(IntegrityError::PolicyViolation(format!("SLSA buildType {:?} is not allowed", provenance.build_definition.build_type)));
      }
    }
    verify_required_versions(&provenance.run_details.builder.version, &self.required_builder_versions, "SLSA builder.version")?;
    if !self.required_source_uris.is_empty() || !self.required_dependency_digests.is_empty() {
      let deps_by_uri = index_descriptors_by_uri(&provenance.build_definition.resolved_dependencies);
      for uri in &self.required_source_uris {
        if !deps_by_uri.contains_key(uri.as_str()) {
          return Err(IntegrityError::PolicyViolation(format!("SLSA resolvedDependencies missing required source URI {uri:?}")));
        }
      }
      verify_pinned_digests(&deps_by_uri, &self.required_dependency_digests, "resolvedDependencies")?;
    }
    if !self.required_builder_dependencies.is_empty() {
      let builder_deps_by_uri = index_descriptors_by_uri(&provenance.run_details.builder.builder_dependencies);
      verify_pinned_digests(&builder_deps_by_uri, &self.required_builder_dependencies, "builderDependencies")?;
    }
    for (key, expected) in &self.required_external_parameters {
      if provenance.build_definition.external_parameters.get(key) != Some(expected) {
        return Err(IntegrityError::PolicyViolation(format!("SLSA externalParameters[{key:?}] does not match policy")));
      }
    }
    Ok(())
  }

  pub fn verify(&self, provenance: &SlsaProvenanceV1) -> Result<(), IntegrityError> {
    provenance.validate()?;
    self.verify_validated(provenance)
  }
}
