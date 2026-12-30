use super::in_toto::binary_json;
use super::{
  InTotoPredicate, InTotoStatement, MAX_DSSE_PAYLOAD_TYPE_BYTES, MAX_IN_TOTO_SUBJECTS, MAX_SLSA_BUILDER_VERSION_KEY_BYTES, MAX_SLSA_BUILDER_VERSION_VALUE_BYTES, MAX_SLSA_BUILDER_VERSIONS,
  MAX_SLSA_INVOCATION_ID_BYTES, MAX_SLSA_TIMESTAMP_BYTES, ResourceDescriptor, SLSA_PROVENANCE_V1_PREDICATE_TYPE, is_valid_lowercase_hex,
};
use crate::error::{IntegrityError, check_bounded_str, check_limit, ser_err};
use crate::fxhash::{FxHashMap, FxHashSet};
use crate::hash::constant_time_eq_bytes;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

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

fn is_valid_rfc3339_timestamp(ts: &str) -> bool {
  let b = ts.as_bytes();
  if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't') || b[13] != b':' || b[16] != b':' {
    return false;
  }
  let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
    parse_ascii_digits_u32(&b[0..4]),
    parse_ascii_digits_u32(&b[5..7]),
    parse_ascii_digits_u32(&b[8..10]),
    parse_ascii_digits_u32(&b[11..13]),
    parse_ascii_digits_u32(&b[14..16]),
    parse_ascii_digits_u32(&b[17..19]),
  ) else {
    return false;
  };
  if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 60 {
    return false;
  }
  let is_leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
  let max_day = match month {
    1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
    4 | 6 | 9 | 11 => 30,
    2 if is_leap => 29,
    2 => 28,
    _ => return false,
  };
  if day == 0 || day > max_day {
    return false;
  }
  let mut idx = 19;
  if b.get(idx) == Some(&b'.') {
    idx += 1;
    let frac_start = idx;
    while b.get(idx).is_some_and(u8::is_ascii_digit) {
      idx += 1;
    }
    if idx == frac_start {
      return false;
    }
  }
  match &b[idx..] {
    [b'Z' | b'z'] => true,
    [b'+' | b'-', h1, h2, b':', m1, m2] => matches!((parse_ascii_digits_u32(&[*h1, *h2]), parse_ascii_digits_u32(&[*m1, *m2])), (Some(h), Some(m)) if h <= 23 && m <= 59),
    _ => false,
  }
}

fn validate_rfc3339_timestamp(ts: &str, field: &'static str) -> Result<(), IntegrityError> {
  check_bounded_str(ts.len(), MAX_SLSA_TIMESTAMP_BYTES, field, Some("SLSA metadata timestamp cannot be empty"))?;
  if !is_valid_rfc3339_timestamp(ts) {
    return Err(ser_err(format!("invalid RFC 3339 timestamp in {field}: {ts:?}")));
  }
  Ok(())
}

/// SLSA Provenance v1.0 `buildDefinition`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlsaBuildDefinition {
  pub build_type: String,
  pub external_parameters: serde_json::Value,
  pub internal_parameters: Option<serde_json::Value>,
  pub resolved_dependencies: Vec<ResourceDescriptor>,
}

impl Serialize for SlsaBuildDefinition {
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    if serializer.is_human_readable() {
      #[derive(Serialize)]
      #[serde(rename_all = "camelCase")]
      struct Human<'a> {
        build_type: &'a str,
        external_parameters: &'a serde_json::Value,
        #[serde(skip_serializing_if = "Option::is_none")]
        internal_parameters: &'a Option<serde_json::Value>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        resolved_dependencies: &'a Vec<ResourceDescriptor>,
      }
      Human { build_type: &self.build_type, external_parameters: &self.external_parameters, internal_parameters: &self.internal_parameters, resolved_dependencies: &self.resolved_dependencies }
        .serialize(serializer)
    } else {
      #[derive(Serialize)]
      struct Binary<'a> {
        build_type: &'a str,
        #[serde(with = "binary_json::value")]
        external_parameters: &'a serde_json::Value,
        #[serde(with = "binary_json::opt_value")]
        internal_parameters: &'a Option<serde_json::Value>,
        resolved_dependencies: &'a Vec<ResourceDescriptor>,
      }
      Binary { build_type: &self.build_type, external_parameters: &self.external_parameters, internal_parameters: &self.internal_parameters, resolved_dependencies: &self.resolved_dependencies }
        .serialize(serializer)
    }
  }
}

impl<'de> Deserialize<'de> for SlsaBuildDefinition {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    if deserializer.is_human_readable() {
      #[derive(Deserialize)]
      #[serde(rename_all = "camelCase")]
      struct Human {
        build_type: String,
        #[serde(default)]
        external_parameters: serde_json::Value,
        #[serde(default)]
        internal_parameters: Option<serde_json::Value>,
        #[serde(default)]
        resolved_dependencies: Vec<ResourceDescriptor>,
      }
      let h = Human::deserialize(deserializer)?;
      Ok(Self { build_type: h.build_type, external_parameters: h.external_parameters, internal_parameters: h.internal_parameters, resolved_dependencies: h.resolved_dependencies })
    } else {
      #[derive(Deserialize)]
      struct Binary {
        build_type: String,
        #[serde(with = "binary_json::value")]
        external_parameters: serde_json::Value,
        #[serde(with = "binary_json::opt_value")]
        internal_parameters: Option<serde_json::Value>,
        resolved_dependencies: Vec<ResourceDescriptor>,
      }
      let b = Binary::deserialize(deserializer)?;
      Ok(Self { build_type: b.build_type, external_parameters: b.external_parameters, internal_parameters: b.internal_parameters, resolved_dependencies: b.resolved_dependencies })
    }
  }
}

/// SLSA Provenance v1.0 `runDetails.builder`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlsaBuilder {
  pub id: String,
  pub version: BTreeMap<String, String>,
  pub builder_dependencies: Vec<ResourceDescriptor>,
}

impl Serialize for SlsaBuilder {
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    if serializer.is_human_readable() {
      #[derive(Serialize)]
      #[serde(rename_all = "camelCase")]
      struct Human<'a> {
        id: &'a str,
        #[serde(skip_serializing_if = "BTreeMap::is_empty")]
        version: &'a BTreeMap<String, String>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        builder_dependencies: &'a Vec<ResourceDescriptor>,
      }
      Human { id: &self.id, version: &self.version, builder_dependencies: &self.builder_dependencies }.serialize(serializer)
    } else {
      (&self.id, &self.version, &self.builder_dependencies).serialize(serializer)
    }
  }
}

impl<'de> Deserialize<'de> for SlsaBuilder {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    if deserializer.is_human_readable() {
      #[derive(Deserialize)]
      #[serde(rename_all = "camelCase")]
      struct Human {
        id: String,
        #[serde(default)]
        version: BTreeMap<String, String>,
        #[serde(default)]
        builder_dependencies: Vec<ResourceDescriptor>,
      }
      let h = Human::deserialize(deserializer)?;
      Ok(Self { id: h.id, version: h.version, builder_dependencies: h.builder_dependencies })
    } else {
      let (id, version, builder_dependencies) = <(String, BTreeMap<String, String>, Vec<ResourceDescriptor>)>::deserialize(deserializer)?;
      Ok(Self { id, version, builder_dependencies })
    }
  }
}

/// SLSA Provenance v1.0 `runDetails.metadata`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlsaBuildMetadata {
  pub invocation_id: Option<String>,
  pub started_on: Option<String>,
  pub finished_on: Option<String>,
}

impl Serialize for SlsaBuildMetadata {
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    if serializer.is_human_readable() {
      #[derive(Serialize)]
      #[serde(rename_all = "camelCase")]
      struct Human<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        invocation_id: &'a Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        started_on: &'a Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        finished_on: &'a Option<String>,
      }
      Human { invocation_id: &self.invocation_id, started_on: &self.started_on, finished_on: &self.finished_on }.serialize(serializer)
    } else {
      (&self.invocation_id, &self.started_on, &self.finished_on).serialize(serializer)
    }
  }
}

impl<'de> Deserialize<'de> for SlsaBuildMetadata {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    if deserializer.is_human_readable() {
      #[derive(Deserialize)]
      #[serde(rename_all = "camelCase")]
      struct Human {
        #[serde(default)]
        invocation_id: Option<String>,
        #[serde(default)]
        started_on: Option<String>,
        #[serde(default)]
        finished_on: Option<String>,
      }
      let h = Human::deserialize(deserializer)?;
      Ok(Self { invocation_id: h.invocation_id, started_on: h.started_on, finished_on: h.finished_on })
    } else {
      let (invocation_id, started_on, finished_on) = <(Option<String>, Option<String>, Option<String>)>::deserialize(deserializer)?;
      Ok(Self { invocation_id, started_on, finished_on })
    }
  }
}

/// SLSA Provenance v1.0 `runDetails`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlsaRunDetails {
  pub builder: SlsaBuilder,
  pub metadata: Option<SlsaBuildMetadata>,
  pub byproducts: Vec<ResourceDescriptor>,
}

impl Serialize for SlsaRunDetails {
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    if serializer.is_human_readable() {
      #[derive(Serialize)]
      #[serde(rename_all = "camelCase")]
      struct Human<'a> {
        builder: &'a SlsaBuilder,
        #[serde(skip_serializing_if = "Option::is_none")]
        metadata: &'a Option<SlsaBuildMetadata>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        byproducts: &'a Vec<ResourceDescriptor>,
      }
      Human { builder: &self.builder, metadata: &self.metadata, byproducts: &self.byproducts }.serialize(serializer)
    } else {
      (&self.builder, &self.metadata, &self.byproducts).serialize(serializer)
    }
  }
}

impl<'de> Deserialize<'de> for SlsaRunDetails {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    if deserializer.is_human_readable() {
      #[derive(Deserialize)]
      #[serde(rename_all = "camelCase")]
      struct Human {
        builder: SlsaBuilder,
        #[serde(default)]
        metadata: Option<SlsaBuildMetadata>,
        #[serde(default)]
        byproducts: Vec<ResourceDescriptor>,
      }
      let h = Human::deserialize(deserializer)?;
      Ok(Self { builder: h.builder, metadata: h.metadata, byproducts: h.byproducts })
    } else {
      let (builder, metadata, byproducts) = <(SlsaBuilder, Option<SlsaBuildMetadata>, Vec<ResourceDescriptor>)>::deserialize(deserializer)?;
      Ok(Self { builder, metadata, byproducts })
    }
  }
}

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
    check_bounded_str(self.run_details.builder.id.len(), MAX_DSSE_PAYLOAD_TYPE_BYTES, "SLSA builder.id bytes", Some("SLSA builder.id cannot be empty"))?;
    check_limit(self.run_details.builder.version.len(), MAX_SLSA_BUILDER_VERSIONS, "SLSA builder.version entries")?;
    for (component, version) in &self.run_details.builder.version {
      check_bounded_str(component.len(), MAX_SLSA_BUILDER_VERSION_KEY_BYTES, "SLSA builder.version key bytes", Some("SLSA builder.version key cannot be empty"))?;
      check_bounded_str(version.len(), MAX_SLSA_BUILDER_VERSION_VALUE_BYTES, "SLSA builder.version value bytes", Some("SLSA builder.version value cannot be empty"))?;
    }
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

fn index_descriptors_by_uri(descriptors: &[ResourceDescriptor]) -> FxHashMap<&str, Vec<&ResourceDescriptor>> {
  let mut by_uri: FxHashMap<&str, Vec<&ResourceDescriptor>> = FxHashMap::default();
  for desc in descriptors {
    if let Some(uri) = desc.uri.as_deref() {
      by_uri.entry(uri).or_default().push(desc);
    }
  }
  by_uri
}

fn verify_pinned_digests(by_uri: &FxHashMap<&str, Vec<&ResourceDescriptor>>, required: &BTreeMap<String, BTreeMap<String, String>>, field_name: &str) -> Result<(), IntegrityError> {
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
  pub required_external_parameters: BTreeMap<String, serde_json::Value>,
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
  pub fn require_external_parameter(mut self, key: impl Into<String>, value: serde_json::Value) -> Self {
    (self.required_external_parameters.insert(key.into(), value), self).1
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
    for (component, expected_version) in &self.required_builder_versions {
      match provenance.run_details.builder.version.get(component) {
        Some(actual) if actual == expected_version => {}
        Some(actual) => {
          return Err(IntegrityError::PolicyViolation(format!("SLSA builder.version[{component:?}] mismatch: expected {expected_version:?}, got {actual:?}")));
        }
        None => {
          return Err(IntegrityError::PolicyViolation(format!("SLSA builder.version missing required component {component:?}")));
        }
      }
    }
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
    if !self.required_external_parameters.is_empty() {
      let Some(ext_map) = provenance.build_definition.external_parameters.as_object() else {
        return Err(IntegrityError::PolicyViolation("SLSA externalParameters must be a JSON object".into()));
      };
      for (key, expected) in &self.required_external_parameters {
        if ext_map.get(key) != Some(expected) {
          return Err(IntegrityError::PolicyViolation(format!("SLSA externalParameters[{key:?}] does not match policy")));
        }
      }
    }
    Ok(())
  }

  pub fn verify(&self, provenance: &SlsaProvenanceV1) -> Result<(), IntegrityError> {
    provenance.validate()?;
    self.verify_validated(provenance)
  }
}
