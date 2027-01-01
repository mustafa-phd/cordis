use super::value::{AttestationValue, MAX_ATTESTATION_VALUE_DEPTH, MAX_SLSA_PARAMETER_ENTRIES, MAX_SLSA_PARAMETER_KEY_BYTES, MAX_SLSA_PARAMETERS_BYTES, MapLimits, validate_attestation_map};
use super::{
  InTotoPredicate, InTotoStatement, MAX_DSSE_PAYLOAD_TYPE_BYTES, MAX_IN_TOTO_SUBJECTS, MAX_SLSA_BUILDER_VERSION_KEY_BYTES, MAX_SLSA_BUILDER_VERSION_VALUE_BYTES, MAX_SLSA_BUILDER_VERSIONS,
  MAX_SLSA_INVOCATION_ID_BYTES, MAX_SLSA_TIMESTAMP_BYTES, ResourceDescriptor, SLSA_PROVENANCE_V1_PREDICATE_TYPE, StrMapLimits, is_valid_lowercase_hex, validate_str_map,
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
  u32::try_from(crate::ascii::parse_ascii_u64(bytes)?).ok()
}

pub(super) fn parse_rfc3339_unix_secs(ts: &str) -> Option<(i64, bool, &[u8])> {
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
  let mut frac: &[u8] = &[];
  if b.get(idx) == Some(&b'.') {
    idx += 1;
    let frac_start = idx;
    while b.get(idx).is_some_and(u8::is_ascii_digit) {
      idx += 1;
    }
    if idx == frac_start {
      return None;
    }
    let mut frac_end = idx;
    while frac_end > frac_start && b[frac_end - 1] == b'0' {
      frac_end -= 1;
    }
    frac = &b[frac_start..frac_end];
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
  let utc_minute_secs = crate::days_from_civil(i64::from(year), month, day) * 86_400 + i64::from(hour) * 3_600 + i64::from(minute) * 60 - offset_secs;
  if second == 60 && utc_minute_secs.rem_euclid(86_400) != 86_340 {
    return None;
  }
  Some((utc_minute_secs + i64::from(second.min(59)), second == 60, frac))
}

pub(super) fn validate_rfc3339_timestamp<'a>(ts: &'a str, field: &'static str) -> Result<(i64, bool, &'a [u8]), IntegrityError> {
  check_bounded_str(ts.len(), MAX_SLSA_TIMESTAMP_BYTES, field, Some("SLSA metadata timestamp cannot be empty"))?;
  parse_rfc3339_unix_secs(ts).ok_or_else(|| ser_err(format!("invalid RFC 3339 timestamp in {field}: {ts:?}")))
}

fn verify_unix_secs_freshness_i128(
  ts_i128: Option<i128>, raw_label: Option<&str>, min_unix_secs: Option<u64>, max_age_secs: Option<u64>, now_unix_secs: Option<u64>, policy_label: &str, field_name: &str,
) -> Result<(), IntegrityError> {
  if min_unix_secs.is_none() && max_age_secs.is_none() {
    return Ok(());
  }
  let Some(ts_i128) = ts_i128 else {
    return Err(IntegrityError::PolicyViolation(format!("{policy_label} missing required {field_name} timestamp")));
  };
  let fmt_ts = || raw_label.map_or_else(|| ts_i128.to_string(), |s| format!("{s:?}"));
  if let Some(min_secs) = min_unix_secs
    && ts_i128 < i128::from(min_secs)
  {
    return Err(IntegrityError::PolicyViolation(format!("{policy_label} {field_name} {} precedes policy minimum {min_secs}", fmt_ts())));
  }
  if let Some(max_age) = max_age_secs {
    let Some(now) = now_unix_secs else {
      return Err(IntegrityError::PolicyViolation(format!("{policy_label} policy with max_age_secs requires verify_at with an explicit timestamp")));
    };
    if ts_i128 > i128::from(now) {
      return Err(IntegrityError::PolicyViolation(format!("{policy_label} {field_name} {} is in the future relative to {now}", fmt_ts())));
    }
    let oldest_allowed = i128::from(now.saturating_sub(max_age));
    if ts_i128 < oldest_allowed {
      return Err(IntegrityError::PolicyViolation(format!("{policy_label} {field_name} {} exceeds max_age_secs {max_age} at {now}", fmt_ts())));
    }
  }
  Ok(())
}

/// Verifies a pre-parsed Unix-second timestamp against `min_unix_secs`, `max_age_secs`, and
/// `now_unix_secs` with identical semantics to RFC 3339 timestamp freshness checks.
pub fn verify_unix_timestamp_freshness(
  timestamp_unix_secs: Option<u64>, min_unix_secs: Option<u64>, max_age_secs: Option<u64>, now_unix_secs: Option<u64>, policy_label: &str, field_name: &str,
) -> Result<(), IntegrityError> {
  verify_unix_secs_freshness_i128(timestamp_unix_secs.map(i128::from), None, min_unix_secs, max_age_secs, now_unix_secs, policy_label, field_name)
}

pub(super) fn verify_timestamp_freshness(
  timestamp: Option<&str>, min_unix_secs: Option<u64>, max_age_secs: Option<u64>, now_unix_secs: Option<u64>, policy_label: &str, field_name: &str,
) -> Result<(), IntegrityError> {
  if min_unix_secs.is_none() && max_age_secs.is_none() {
    return Ok(());
  }
  let Some(ts) = timestamp else {
    return Err(IntegrityError::PolicyViolation(format!("{policy_label} missing required {field_name} timestamp")));
  };
  let Some((ts_secs, _, _)) = parse_rfc3339_unix_secs(ts) else {
    return Err(IntegrityError::PolicyViolation(format!("{policy_label} invalid {field_name} timestamp: {ts:?}")));
  };
  verify_unix_secs_freshness_i128(Some(i128::from(ts_secs)), Some(ts), min_unix_secs, max_age_secs, now_unix_secs, policy_label, field_name)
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

de_bounded_fns! {
  de_build_type: str(MAX_DSSE_PAYLOAD_TYPE_BYTES, "SLSA buildType bytes", Some("SLSA buildType cannot be empty"));
  de_external_parameters: att_map(EXTERNAL_PARAM_LIMITS);
  de_internal_parameters: opt_att_map(INTERNAL_PARAM_LIMITS);
  de_resolved_dependencies: seq(ResourceDescriptor, MAX_IN_TOTO_SUBJECTS, "SLSA resolvedDependencies");
  de_builder_id: str(MAX_DSSE_PAYLOAD_TYPE_BYTES, "SLSA builder.id bytes", Some("SLSA builder.id cannot be empty"));
  de_builder_version: str_map(BUILDER_VERSION_LIMITS);
  de_builder_dependencies: seq(ResourceDescriptor, MAX_IN_TOTO_SUBJECTS, "SLSA builderDependencies");
  de_invocation_id: opt_str(MAX_SLSA_INVOCATION_ID_BYTES, "SLSA metadata.invocationId bytes", Some("SLSA metadata.invocationId cannot be empty"));
  de_started_on: opt_str(MAX_SLSA_TIMESTAMP_BYTES, "SLSA metadata.startedOn", Some("SLSA metadata timestamp cannot be empty"));
  de_finished_on: opt_str(MAX_SLSA_TIMESTAMP_BYTES, "SLSA metadata.finishedOn", Some("SLSA metadata timestamp cannot be empty"));
  de_byproducts: seq(ResourceDescriptor, MAX_IN_TOTO_SUBJECTS, "SLSA byproducts");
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
    validate_str_map(&self.run_details.builder.version, &BUILDER_VERSION_LIMITS)?;
    if let Some(meta) = &self.run_details.metadata {
      if let Some(inv_id) = meta.invocation_id.as_deref() {
        check_bounded_str(inv_id.len(), MAX_SLSA_INVOCATION_ID_BYTES, "SLSA metadata.invocationId bytes", Some("SLSA metadata.invocationId cannot be empty"))?;
      }
      let started = meta.started_on.as_deref().map(|ts| validate_rfc3339_timestamp(ts, "SLSA metadata.startedOn").map(|v| (ts, v))).transpose()?;
      let finished = meta.finished_on.as_deref().map(|ts| validate_rfc3339_timestamp(ts, "SLSA metadata.finishedOn").map(|v| (ts, v))).transpose()?;
      if let (Some((started_raw, started_ts)), Some((finished_raw, finished_ts))) = (started, finished)
        && finished_ts < started_ts
      {
        return Err(ser_err(format!("SLSA metadata.finishedOn precedes startedOn: finished={finished_raw:?}, started={started_raw:?}")));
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
  pub required_byproducts: BTreeMap<String, BTreeMap<String, String>>,
  pub min_finished_on_unix_secs: Option<u64>,
  pub max_age_secs: Option<u64>,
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
  pub fn require_byproduct_digest(mut self, uri: impl Into<String>, algorithm: impl Into<String>, hex_digest: impl Into<String>) -> Self {
    (self.required_byproducts.entry(uri.into()).or_default().insert(algorithm.into(), hex_digest.into()), self).1
  }
  pub fn require_min_finished_on(mut self, unix_secs: u64) -> Self {
    self.min_finished_on_unix_secs = Some(unix_secs);
    self
  }
  pub fn with_max_age_secs(mut self, max_age_secs: u64) -> Self {
    self.max_age_secs = Some(max_age_secs);
    self
  }

  pub(super) fn verify_validated(&self, provenance: &SlsaProvenanceV1, now_unix_secs: Option<u64>) -> Result<(), IntegrityError> {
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
    if !self.required_byproducts.is_empty() {
      let byproducts_by_uri = index_descriptors_by_uri(&provenance.run_details.byproducts);
      verify_pinned_digests(&byproducts_by_uri, &self.required_byproducts, "byproducts")?;
    }
    for (key, expected) in &self.required_external_parameters {
      if provenance.build_definition.external_parameters.get(key) != Some(expected) {
        return Err(IntegrityError::PolicyViolation(format!("SLSA externalParameters[{key:?}] does not match policy")));
      }
    }
    verify_timestamp_freshness(
      provenance.run_details.metadata.as_ref().and_then(|m| m.finished_on.as_deref()),
      self.min_finished_on_unix_secs,
      self.max_age_secs,
      now_unix_secs,
      "SLSA",
      "metadata.finishedOn",
    )?;
    Ok(())
  }

  pub fn verify(&self, provenance: &SlsaProvenanceV1) -> Result<(), IntegrityError> {
    provenance.validate()?;
    self.verify_validated(provenance, None)
  }

  pub fn verify_at(&self, provenance: &SlsaProvenanceV1, now_unix_secs: u64) -> Result<(), IntegrityError> {
    provenance.validate()?;
    self.verify_validated(provenance, Some(now_unix_secs))
  }

  /// Revalidates a cached `metadata.finishedOn` Unix-second timestamp against this policy's
  /// `min_finished_on_unix_secs` and `max_age_secs` bounds at `now_unix_secs`.
  pub fn verify_finished_on_freshness(&self, finished_on_unix_secs: Option<u64>, now_unix_secs: Option<u64>) -> Result<(), IntegrityError> {
    verify_unix_timestamp_freshness(finished_on_unix_secs, self.min_finished_on_unix_secs, self.max_age_secs, now_unix_secs, "SLSA", "metadata.finishedOn")
  }
}

impl SlsaProvenanceV1 {
  /// Returns `runDetails.metadata.finishedOn` parsed as non-negative Unix seconds, if present and valid.
  pub fn finished_on_unix_secs(&self) -> Option<u64> {
    let ts = self.run_details.metadata.as_ref()?.finished_on.as_deref()?;
    let (secs, _, _) = parse_rfc3339_unix_secs(ts)?;
    u64::try_from(secs).ok()
  }
}
