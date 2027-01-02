//! DSSE (Dead Simple Signing Envelope), in-toto Attestation Statement v1,
//! SLSA Provenance v1.0, and SLSA Verification Summary Attestation (VSA) v1.0
//! supply-chain attestation primitives backed by ML-DSA-65 and [`TrustStore`].

macro_rules! impl_dual_format_serialize {
  (@field $self:ident, $hr:ident, $st:ident, $field:ident => $wire:literal) => {
    $st.serialize_field($wire, &$self.$field)?;
  };
  (@field $self:ident, $hr:ident, $st:ident, $field:ident => $wire:literal if is_some) => {
    if !$hr || $self.$field.is_some() {
      $st.serialize_field($wire, &$self.$field)?;
    }
  };
  (@field $self:ident, $hr:ident, $st:ident, $field:ident => $wire:literal if not_empty) => {
    if !$hr || !$self.$field.is_empty() {
      $st.serialize_field($wire, &$self.$field)?;
    }
  };
  ($ty:ident, $count:expr, { $($field:ident => $wire:literal $(if $cond:ident)?),+ $(,)? }) => {
    impl serde::Serialize for $ty {
      fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct as _;
        let hr = serializer.is_human_readable();
        let mut st = serializer.serialize_struct(stringify!($ty), $count)?;
        $(impl_dual_format_serialize!(@field self, hr, st, $field => $wire $(if $cond)?);)+
        st.end()
      }
    }
  };
}

macro_rules! de_bounded_fns {
  (@one $name:ident : str($max:expr, $kind:literal, $empty:expr)) => {
    fn $name<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
      crate::error::de_bounded_str(d, $max, $kind, $empty)
    }
  };
  (@one $name:ident : opt_str($max:expr, $kind:literal, $empty:expr)) => {
    fn $name<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
      super::de_opt_bounded_str(d, $max, $kind, $empty)
    }
  };
  (@one $name:ident : seq($ty:ty, $max:expr, $kind:literal)) => {
    fn $name<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<$ty>, D::Error> {
      crate::error::de_bounded_seq(d, $max, $kind)
    }
  };
  (@one $name:ident : str_map($limits:expr)) => {
    fn $name<'de, D: serde::Deserializer<'de>>(d: D) -> Result<std::collections::BTreeMap<String, String>, D::Error> {
      super::de_bounded_str_map(d, &$limits)
    }
  };
  (@one $name:ident : att_map($limits:expr)) => {
    fn $name<'de, D: serde::Deserializer<'de>>(d: D) -> Result<std::collections::BTreeMap<String, super::AttestationValue>, D::Error> {
      super::value::de_attestation_map(d, &$limits)
    }
  };
  (@one $name:ident : opt_att_map($limits:expr)) => {
    fn $name<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<std::collections::BTreeMap<String, super::AttestationValue>>, D::Error> {
      super::value::de_opt_attestation_map(d, &$limits)
    }
  };
  ($($name:ident : $kind:ident ($($args:tt)*);)*) => {
    $(de_bounded_fns!(@one $name : $kind ($($args)*));)*
  };
}

macro_rules! policy_builders {
  (@one $name:ident : set($field:ident)) => {
    pub fn $name(mut self, value: impl Into<String>) -> Self {
      self.$field.insert(value.into());
      self
    }
  };
  (@one $name:ident : flag($field:ident)) => {
    pub fn $name(mut self) -> Self {
      self.$field = true;
      self
    }
  };
  (@one $name:ident : opt_str($field:ident)) => {
    pub fn $name(mut self, value: impl Into<String>) -> Self {
      self.$field = Some(value.into());
      self
    }
  };
  (@one $name:ident : opt($field:ident, $ty:ty)) => {
    pub fn $name(mut self, value: $ty) -> Self {
      self.$field = Some(value);
      self
    }
  };
  (@one $name:ident : map($field:ident, $val_ty:ty)) => {
    pub fn $name(mut self, key: impl Into<String>, value: impl Into<$val_ty>) -> Self {
      self.$field.insert(key.into(), value.into());
      self
    }
  };
  (@one $name:ident : nested_map($field:ident)) => {
    pub fn $name(mut self, uri: impl Into<String>, algorithm: impl Into<String>, hex_digest: impl Into<String>) -> Self {
      self.$field.entry(uri.into()).or_default().insert(algorithm.into(), hex_digest.into());
      self
    }
  };
  ($($name:ident : $kind:ident ($($args:tt)*);)*) => {
    $(policy_builders!(@one $name : $kind ($($args)*));)*
  };
}

mod dsse;
mod in_toto;
mod json;
mod slsa;
mod value;
mod vsa;

pub use dsse::{DsseEnvelope, DsseSignature, dsse_pae};
pub use in_toto::{InTotoPredicate, InTotoStatement, ResourceDescriptor};
pub use slsa::{DEFAULT_SLSA_MAX_FUTURE_SKEW_SECS, SlsaBuildDefinition, SlsaBuildMetadata, SlsaBuilder, SlsaProvenancePolicy, SlsaProvenanceV1, SlsaRunDetails, verify_unix_timestamp_freshness};
pub use value::{AttestationValue, MAX_ATTESTATION_VALUE_DEPTH, MAX_SLSA_PARAMETER_ENTRIES, MAX_SLSA_PARAMETER_KEY_BYTES, MAX_SLSA_PARAMETERS_BYTES};
pub use vsa::{SlsaVerificationResult, SlsaVerificationSummaryV1, SlsaVsaPolicy, SlsaVsaVerifier};

use crate::codec::is_lowercase_hex;
use crate::error::{IntegrityError, OptionSeed, bounded_str_seed, check_bounded_str, check_limit};
use crate::hash::Blake3Hash;
use crate::pqc::{ML_DSA_65_SIGNATURE_LEN, current_unix_secs};
use crate::trust_store::{KeyRoles, TrustStore};
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, Visitor};
use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::fmt;

#[inline]
fn de_opt_bounded_str<'de, D: Deserializer<'de>>(d: D, max: usize, kind: &'static str, empty_err: Option<&'static str>) -> Result<Option<String>, D::Error> {
  OptionSeed(bounded_str_seed(max, kind, empty_err, None)).deserialize(d)
}

#[cold]
#[inline(never)]
fn dup_key_err<E: de::Error>(key: &str, kind: &'static str) -> E {
  E::custom(format!("duplicate key {key:?} in {kind}"))
}

#[cold]
#[inline(never)]
fn limit_err<E: de::Error>(kind: &'static str, limit: usize, actual: usize) -> E {
  E::custom(IntegrityError::LimitExceeded { kind, limit, actual })
}

fn verify_allowlist(allow_any: bool, allowed: &crate::fxhash::FxHashSet<String>, actual: &str, empty_err: &'static str, field_label: &str) -> Result<(), IntegrityError> {
  if !allow_any {
    if allowed.is_empty() {
      return Err(IntegrityError::PolicyViolation(empty_err.into()));
    }
    if !allowed.contains(actual) {
      return Err(IntegrityError::PolicyViolation(format!("{field_label} {actual:?} is not allowed")));
    }
  }
  Ok(())
}

#[derive(Clone, Copy)]
struct BoundedUniqueMapSeed<K, V> {
  pub max_entries: usize,
  pub entries_kind: &'static str,
  pub key_seed: K,
  pub val_seed: V,
}

impl<'de, K, V> Visitor<'de> for BoundedUniqueMapSeed<K, V>
where
  K: Copy + DeserializeSeed<'de, Value = String>,
  V: Copy + DeserializeSeed<'de>,
{
  type Value = BTreeMap<String, V::Value>;

  fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "a map of at most {} {}", self.max_entries, self.entries_kind)
  }

  #[inline]
  fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
    if let Some(h) = map.size_hint()
      && h > self.max_entries
    {
      return Err(limit_err(self.entries_kind, self.max_entries, h));
    }
    let mut out = BTreeMap::new();
    while let Some(k) = map.next_key_seed(self.key_seed)? {
      if out.len() >= self.max_entries {
        let actual = out.len().saturating_add(1).saturating_add(map.size_hint().unwrap_or(0));
        return Err(limit_err(self.entries_kind, self.max_entries, actual));
      }
      match out.entry(k) {
        Entry::Occupied(occ) => return Err(dup_key_err(occ.key(), self.entries_kind)),
        Entry::Vacant(vac) => {
          vac.insert(map.next_value_seed(self.val_seed)?);
        }
      }
    }
    Ok(out)
  }
}

impl<'de, K, V> DeserializeSeed<'de> for BoundedUniqueMapSeed<K, V>
where
  K: Copy + DeserializeSeed<'de, Value = String>,
  V: Copy + DeserializeSeed<'de>,
{
  type Value = BTreeMap<String, V::Value>;

  #[inline]
  fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
    d.deserialize_map(self)
  }
}

struct StrMapLimits {
  pub max_entries: usize,
  pub entries_kind: &'static str,
  pub max_key: usize,
  pub key_kind: &'static str,
  pub empty_key_err: Option<&'static str>,
  pub max_val: usize,
  pub val_kind: &'static str,
  pub empty_val_err: Option<&'static str>,
}

#[inline]
fn de_bounded_str_map<'de, D: Deserializer<'de>>(d: D, limits: &StrMapLimits) -> Result<BTreeMap<String, String>, D::Error> {
  BoundedUniqueMapSeed {
    max_entries: limits.max_entries,
    entries_kind: limits.entries_kind,
    key_seed: bounded_str_seed(limits.max_key, limits.key_kind, limits.empty_key_err, None),
    val_seed: bounded_str_seed(limits.max_val, limits.val_kind, limits.empty_val_err, None),
  }
  .deserialize(d)
}

fn validate_str_map(map: &BTreeMap<String, String>, limits: &StrMapLimits) -> Result<(), IntegrityError> {
  check_limit(map.len(), limits.max_entries, limits.entries_kind)?;
  for (k, v) in map {
    check_bounded_str(k.len(), limits.max_key, limits.key_kind, limits.empty_key_err)?;
    check_bounded_str(v.len(), limits.max_val, limits.val_kind, limits.empty_val_err)?;
  }
  Ok(())
}

pub const DSSE_PAE_PREFIX: &str = "DSSEv1";
pub const IN_TOTO_STATEMENT_V1_TYPE: &str = "https://in-toto.io/Statement/v1";
pub const IN_TOTO_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
pub const SLSA_PROVENANCE_V1_PREDICATE_TYPE: &str = "https://slsa.dev/provenance/v1";
pub const SLSA_VSA_V1_PREDICATE_TYPE: &str = "https://slsa.dev/verification_summary/v1";
pub const DSSE_ATTESTATION_LEDGER_KIND: &str = "dsse_attestation";
pub const MAX_DSSE_ENVELOPE_BYTES: usize = 512 * 1024;
pub const MAX_DSSE_PAYLOAD_TYPE_BYTES: usize = 256;
pub const MAX_DSSE_PAYLOAD_BYTES: usize = 256 * 1024;
pub const MAX_DSSE_SIGNATURES: usize = 16;
pub const MAX_DSSE_KEYID_BYTES: usize = 64;
pub const MAX_IN_TOTO_SUBJECTS: usize = 64;
pub const MAX_IN_TOTO_DIGESTS_PER_SUBJECT: usize = 8;
pub const MAX_IN_TOTO_DESCRIPTOR_URI_BYTES: usize = 2048;
pub const MAX_IN_TOTO_DESCRIPTOR_CONTENT_BYTES: usize = 64 * 1024;
pub const MAX_IN_TOTO_DESCRIPTOR_ANNOTATIONS: usize = 32;
pub const MAX_IN_TOTO_DESCRIPTOR_ANNOTATION_KEY_BYTES: usize = 128;
pub const MAX_IN_TOTO_DESCRIPTOR_ANNOTATIONS_BYTES: usize = 16 * 1024;
pub const MAX_SLSA_BUILDER_VERSIONS: usize = 32;
pub const MAX_SLSA_BUILDER_VERSION_KEY_BYTES: usize = 128;
pub const MAX_SLSA_BUILDER_VERSION_VALUE_BYTES: usize = 256;
pub const MAX_SLSA_INVOCATION_ID_BYTES: usize = 256;
pub const MAX_SLSA_TIMESTAMP_BYTES: usize = 64;
pub const MAX_SLSA_VSA_VERIFIED_LEVELS: usize = 32;
pub const MAX_SLSA_VSA_LEVEL_BYTES: usize = 128;
pub const MAX_SLSA_VSA_DEPENDENCY_LEVELS: usize = 32;
pub const MAX_SLSA_VSA_VERSION_BYTES: usize = 64;

const MAX_DSSE_SIG_B64_BYTES: usize = ML_DSA_65_SIGNATURE_LEN.div_ceil(3) * 4;
const MAX_DSSE_PAYLOAD_B64_BYTES: usize = MAX_DSSE_PAYLOAD_BYTES.div_ceil(3) * 4;
const MAX_IN_TOTO_DESCRIPTOR_CONTENT_B64_BYTES: usize = MAX_IN_TOTO_DESCRIPTOR_CONTENT_BYTES.div_ceil(3) * 4;
const MAX_IN_TOTO_DIGEST_ALG_BYTES: usize = 32;
const MAX_IN_TOTO_DIGEST_HEX_BYTES: usize = 128;
const DSSE_ML_DSA_65_CONTEXT: &[u8] = b"cordis:integrity:dsse:v1";
const DSSE_ENVELOPE_DIGEST_DOMAIN: &[u8] = b"cordis:integrity:dsse-envelope:v1\0";

fn is_valid_lowercase_hex(hex: &str) -> bool {
  !hex.is_empty() && hex.len().is_multiple_of(2) && is_lowercase_hex(hex)
}

const B64_LUT: [u8; 256] = {
  let mut t = [0xFFu8; 256];
  let mut i = 0u8;
  while i < 26 {
    t[(b'A' + i) as usize] = i;
    t[(b'a' + i) as usize] = i + 26;
    i += 1;
  }
  let mut d = 0u8;
  while d < 10 {
    t[(b'0' + d) as usize] = d + 52;
    d += 1;
  }
  t[b'+' as usize] = 62;
  t[b'/' as usize] = 63;
  t
};

/// Validates RFC 4648 standard base64 (canonical padding & zero trailing bits) and its decoded
/// byte length in a single pass without allocating a decoded buffer.
fn validate_standard_base64(input: &str, max_decoded: usize, limit_kind: &'static str, err_label: &'static str) -> Result<usize, IntegrityError> {
  use crate::error::{check_limit, ser_err};

  let bytes = input.as_bytes();
  if bytes.is_empty() {
    return Ok(0);
  }
  if !bytes.len().is_multiple_of(4) {
    return Err(ser_err(format!("invalid {err_label} base64: length {} is not a multiple of 4", bytes.len())));
  }
  let chunks = bytes.as_chunks::<4>().0;
  let (last, prefix) = chunks.split_last().ok_or_else(|| ser_err(format!("invalid {err_label} base64")))?;
  for &[a, b, c, d] in prefix {
    if (B64_LUT[a as usize] | B64_LUT[b as usize] | B64_LUT[c as usize] | B64_LUT[d as usize]) >= 64 {
      return Err(ser_err(format!("invalid {err_label} base64: unexpected character")));
    }
  }
  let [a, b, c, d] = *last;
  let (va, vb) = (B64_LUT[a as usize], B64_LUT[b as usize]);
  if (va | vb) >= 64 {
    return Err(ser_err(format!("invalid {err_label} base64: unexpected character")));
  }
  let decoded_len = match (c, d) {
    (b'=', b'=') => {
      if (vb & 0x0F) != 0 {
        return Err(ser_err(format!("invalid {err_label} base64: non-zero trailing bits")));
      }
      prefix.len() * 3 + 1
    }
    (_, b'=') => {
      let vc = B64_LUT[c as usize];
      if vc >= 64 {
        return Err(ser_err(format!("invalid {err_label} base64: unexpected character")));
      }
      if (vc & 0x03) != 0 {
        return Err(ser_err(format!("invalid {err_label} base64: non-zero trailing bits")));
      }
      prefix.len() * 3 + 2
    }
    (b'=', _) => return Err(ser_err(format!("invalid {err_label} base64: misplaced padding"))),
    _ => {
      if (B64_LUT[c as usize] | B64_LUT[d as usize]) >= 64 {
        return Err(ser_err(format!("invalid {err_label} base64: unexpected character")));
      }
      chunks.len() * 3
    }
  };
  check_limit(decoded_len, max_decoded, limit_kind)?;
  Ok(decoded_len)
}

fn verify_typed_attestation_with_payload<P: InTotoPredicate + de::DeserializeOwned>(
  envelope: &DsseEnvelope, store: &TrustStore, required_role: KeyRoles, now_unix_secs: u64, subject_name: Option<&str>, artifact_bytes: &[u8],
  verify_policy: impl FnOnce(&P) -> Result<(), IntegrityError>,
) -> Result<(Blake3Hash, Vec<u8>, InTotoStatement<P>), IntegrityError> {
  let (signer_id, payload, stmt) = if let Some(name) = subject_name {
    let (signer_id, payload) = envelope.verify_with_trust_store_for_role_and_path_at(store, required_role, Some(name), now_unix_secs)?;
    let stmt = DsseEnvelope::decode_typed_statement_bytes::<P>(&envelope.payload_type, &payload)?;
    (signer_id, payload, stmt)
  } else {
    let dsse::IndexedVerification { index: first_idx, signer: first_signer, payload, pae } = envelope.verify_with_trust_store_for_role_without_path_at(store, required_role, now_unix_secs)?;
    let stmt = DsseEnvelope::decode_typed_statement_bytes::<P>(&envelope.payload_type, &payload)?;
    let derived_path = stmt.find_subject(None)?.name.as_deref();
    let signer_id = match store.resolve_key_for_role_opt_path_at(&first_signer, required_role, derived_path, now_unix_secs) {
      Ok(_) => first_signer,
      Err(first_path_err) => {
        if first_idx + 1 < envelope.signatures.len() {
          envelope.verify_remaining_signatures_for_role_and_path_at(first_idx + 1, &pae, store, required_role, derived_path, now_unix_secs).map_err(|_| first_path_err)?
        } else {
          return Err(first_path_err);
        }
      }
    };
    (signer_id, payload, stmt)
  };
  stmt.verify_subject_digest_validated(subject_name, artifact_bytes)?;
  verify_policy(&stmt.predicate)?;
  Ok((signer_id, payload, stmt))
}

/// Verifies a DSSE-wrapped SLSA Provenance v1.0 attestation against `store`, `artifact_bytes`, and `policy` at `now_unix_secs`.
pub fn verify_slsa_provenance_v1_at(
  envelope: &DsseEnvelope, store: &TrustStore, required_role: KeyRoles, now_unix_secs: u64, subject_name: Option<&str>, artifact_bytes: &[u8], policy: &SlsaProvenancePolicy,
) -> Result<(Blake3Hash, InTotoStatement<SlsaProvenanceV1>), IntegrityError> {
  let (signer_id, _, stmt) = verify_typed_attestation_with_payload(envelope, store, required_role, now_unix_secs, subject_name, artifact_bytes, |p| policy.verify_validated(p, Some(now_unix_secs)))?;
  Ok((signer_id, stmt))
}

/// Verifies a DSSE-wrapped SLSA Provenance v1.0 attestation at the current system wall clock.
pub fn verify_slsa_provenance_v1(
  envelope: &DsseEnvelope, store: &TrustStore, required_role: KeyRoles, subject_name: Option<&str>, artifact_bytes: &[u8], policy: &SlsaProvenancePolicy,
) -> Result<(Blake3Hash, InTotoStatement<SlsaProvenanceV1>), IntegrityError> {
  verify_slsa_provenance_v1_at(envelope, store, required_role, current_unix_secs("verify_slsa_provenance_v1_at")?, subject_name, artifact_bytes, policy)
}

/// Verifies a DSSE-wrapped SLSA Verification Summary Attestation (VSA) v1.0 against `store`, `artifact_bytes`, and `policy` at `now_unix_secs`.
pub fn verify_slsa_vsa_v1_at(
  envelope: &DsseEnvelope, store: &TrustStore, required_role: KeyRoles, now_unix_secs: u64, subject_name: Option<&str>, artifact_bytes: &[u8], policy: &SlsaVsaPolicy,
) -> Result<(Blake3Hash, InTotoStatement<SlsaVerificationSummaryV1>), IntegrityError> {
  let (signer_id, _, stmt) = verify_typed_attestation_with_payload(envelope, store, required_role, now_unix_secs, subject_name, artifact_bytes, |v| policy.verify_validated(v, Some(now_unix_secs)))?;
  Ok((signer_id, stmt))
}

/// Verifies a DSSE-wrapped SLSA Verification Summary Attestation (VSA) v1.0 at the current system wall clock.
pub fn verify_slsa_vsa_v1(
  envelope: &DsseEnvelope, store: &TrustStore, required_role: KeyRoles, subject_name: Option<&str>, artifact_bytes: &[u8], policy: &SlsaVsaPolicy,
) -> Result<(Blake3Hash, InTotoStatement<SlsaVerificationSummaryV1>), IntegrityError> {
  verify_slsa_vsa_v1_at(envelope, store, required_role, current_unix_secs("verify_slsa_vsa_v1_at")?, subject_name, artifact_bytes, policy)
}

#[cfg(feature = "ledger")]
fn append_dsse_digest<'a>(ledger: &'a mut crate::ledger::IntegrityLedger, envelope: &DsseEnvelope, payload: &[u8]) -> Result<&'a crate::ledger::LedgerEntry, IntegrityError> {
  let digest = DsseEnvelope::digest_parts(&envelope.payload_type, payload);
  ledger.append(DSSE_ATTESTATION_LEDGER_KIND, digest)
}

/// Verifies a [`DsseEnvelope`] against `store` for `required_role` at `now_unix_secs`
/// and anchors its canonical BLAKE3 digest into `ledger` under [`DSSE_ATTESTATION_LEDGER_KIND`].
#[cfg(feature = "ledger")]
pub fn anchor_verified_dsse_envelope<'a>(
  ledger: &'a mut crate::ledger::IntegrityLedger, envelope: &DsseEnvelope, store: &TrustStore, required_role: KeyRoles, now_unix_secs: u64,
) -> Result<(Blake3Hash, &'a crate::ledger::LedgerEntry), IntegrityError> {
  let (signer_id, payload) = envelope.verify_with_trust_store_for_role_at(store, required_role, now_unix_secs)?;
  Ok((signer_id, append_dsse_digest(ledger, envelope, &payload)?))
}

/// Verifies a DSSE-wrapped SLSA Provenance v1.0 attestation against `store`, `artifact_bytes`, and `policy`,
/// and anchors its canonical envelope digest into `ledger` under [`DSSE_ATTESTATION_LEDGER_KIND`].
#[cfg(feature = "ledger")]
#[allow(clippy::too_many_arguments)]
pub fn anchor_verified_slsa_provenance<'a>(
  ledger: &'a mut crate::ledger::IntegrityLedger, envelope: &DsseEnvelope, store: &TrustStore, required_role: KeyRoles, now_unix_secs: u64, subject_name: Option<&str>, artifact_bytes: &[u8],
  policy: &SlsaProvenancePolicy,
) -> Result<(Blake3Hash, InTotoStatement<SlsaProvenanceV1>, &'a crate::ledger::LedgerEntry), IntegrityError> {
  let (signer_id, payload, stmt) =
    verify_typed_attestation_with_payload(envelope, store, required_role, now_unix_secs, subject_name, artifact_bytes, |p| policy.verify_validated(p, Some(now_unix_secs)))?;
  Ok((signer_id, stmt, append_dsse_digest(ledger, envelope, &payload)?))
}

/// Verifies a DSSE-wrapped SLSA Verification Summary Attestation (VSA) v1.0 against `store`, `artifact_bytes`, and `policy`,
/// and anchors its canonical envelope digest into `ledger` under [`DSSE_ATTESTATION_LEDGER_KIND`].
#[cfg(feature = "ledger")]
#[allow(clippy::too_many_arguments)]
pub fn anchor_verified_slsa_vsa<'a>(
  ledger: &'a mut crate::ledger::IntegrityLedger, envelope: &DsseEnvelope, store: &TrustStore, required_role: KeyRoles, now_unix_secs: u64, subject_name: Option<&str>, artifact_bytes: &[u8],
  policy: &SlsaVsaPolicy,
) -> Result<(Blake3Hash, InTotoStatement<SlsaVerificationSummaryV1>, &'a crate::ledger::LedgerEntry), IntegrityError> {
  let (signer_id, payload, stmt) =
    verify_typed_attestation_with_payload(envelope, store, required_role, now_unix_secs, subject_name, artifact_bytes, |v| policy.verify_validated(v, Some(now_unix_secs)))?;
  Ok((signer_id, stmt, append_dsse_digest(ledger, envelope, &payload)?))
}

/// Offline transparency-log inclusion evidence proving that a DSSE attestation was
/// anchored into a witness-cosigned [`LedgerCheckpoint`](crate::ledger::LedgerCheckpoint).
#[cfg(feature = "ledger")]
#[derive(Debug, Clone, Copy)]
pub struct AttestationLogInclusion<'a> {
  pub entry: &'a crate::ledger::LedgerEntry,
  pub inclusion_proof: &'a crate::merkle::MerkleInclusionProof,
  pub checkpoint: &'a crate::ledger::LedgerCheckpoint,
  pub checkpoint_policy: &'a crate::ledger::VerifyPolicy<'a>,
}

#[cfg(feature = "ledger")]
fn median_sorted_u64(sorted: &[u64]) -> u64 {
  let mid = sorted.len() / 2;
  if sorted.len() % 2 == 1 {
    sorted[mid]
  } else {
    let lo = sorted[mid - 1];
    let hi = sorted[mid];
    lo + (hi - lo) / 2
  }
}

#[cfg(feature = "ledger")]
fn verify_log_inclusion_timestamp(inclusion: &AttestationLogInclusion<'_>) -> Result<u64, IntegrityError> {
  if inclusion.checkpoint_policy.min_witnesses == 0 {
    return Err(IntegrityError::PolicyViolation("log inclusion verification requires min_witnesses >= 1".to_owned()));
  }
  let mut timestamps = inclusion.checkpoint.verify_with_witness_timestamps(inclusion.checkpoint_policy)?;
  if timestamps.is_empty() {
    return Err(IntegrityError::PolicyViolation("log inclusion verification requires at least one verified witness timestamp".to_owned()));
  }
  if inclusion.entry.kind != DSSE_ATTESTATION_LEDGER_KIND || inclusion.inclusion_proof.leaf_index != inclusion.entry.seq || inclusion.inclusion_proof.tree_size != inclusion.checkpoint.entry_count {
    return Err(IntegrityError::VerificationFailed);
  }
  inclusion.entry.verify_hash()?;
  inclusion.inclusion_proof.verify_inclusion(&inclusion.entry.entry_hash, &inclusion.checkpoint.merkle_root)?;
  timestamps.sort_unstable();
  Ok(median_sorted_u64(&timestamps))
}

#[cfg(feature = "ledger")]
fn verify_inclusion_digest(inclusion: &AttestationLogInclusion<'_>, envelope: &DsseEnvelope, payload: &[u8]) -> Result<(), IntegrityError> {
  if inclusion.entry.payload_hash != DsseEnvelope::digest_parts(&envelope.payload_type, payload) {
    return Err(IntegrityError::VerificationFailed);
  }
  Ok(())
}

/// Verifies a [`DsseEnvelope`] offline against `store` for `required_role` using the authenticated
/// median witness timestamp from `inclusion` rather than the current wall clock, allowing rotated
/// or expired short-lived keys to verify offline while still rejecting revoked keys.
///
/// Returns `(signer_key_id, decoded_payload, verified_log_timestamp_unix_secs)`.
#[cfg(feature = "ledger")]
pub fn verify_dsse_envelope_with_log_inclusion(
  envelope: &DsseEnvelope, store: &TrustStore, required_role: KeyRoles, inclusion: &AttestationLogInclusion<'_>,
) -> Result<(Blake3Hash, Vec<u8>, u64), IntegrityError> {
  let log_timestamp = verify_log_inclusion_timestamp(inclusion)?;
  let (signer_id, payload) = envelope.verify_with_trust_store_for_role_at(store, required_role, log_timestamp)?;
  verify_inclusion_digest(inclusion, envelope, &payload)?;
  Ok((signer_id, payload, log_timestamp))
}

/// Verifies a DSSE-wrapped SLSA Provenance v1.0 attestation offline against `store`, `artifact_bytes`,
/// and `policy` using the authenticated witness timestamp from `inclusion`.
///
/// Returns `(signer_key_id, verified_statement, verified_log_timestamp_unix_secs)`.
#[cfg(feature = "ledger")]
pub fn verify_slsa_provenance_v1_with_log_inclusion(
  envelope: &DsseEnvelope, store: &TrustStore, required_role: KeyRoles, subject_name: Option<&str>, artifact_bytes: &[u8], policy: &SlsaProvenancePolicy, inclusion: &AttestationLogInclusion<'_>,
) -> Result<(Blake3Hash, InTotoStatement<SlsaProvenanceV1>, u64), IntegrityError> {
  let log_timestamp = verify_log_inclusion_timestamp(inclusion)?;
  let (signer_id, payload, stmt) =
    verify_typed_attestation_with_payload(envelope, store, required_role, log_timestamp, subject_name, artifact_bytes, |p| policy.verify_validated(p, Some(log_timestamp)))?;
  verify_inclusion_digest(inclusion, envelope, &payload)?;
  Ok((signer_id, stmt, log_timestamp))
}

/// Verifies a DSSE-wrapped SLSA Verification Summary Attestation (VSA) v1.0 offline against `store`,
/// `artifact_bytes`, and `policy` using the authenticated witness timestamp from `inclusion`.
///
/// Returns `(signer_key_id, verified_statement, verified_log_timestamp_unix_secs)`.
#[cfg(feature = "ledger")]
pub fn verify_slsa_vsa_v1_with_log_inclusion(
  envelope: &DsseEnvelope, store: &TrustStore, required_role: KeyRoles, subject_name: Option<&str>, artifact_bytes: &[u8], policy: &SlsaVsaPolicy, inclusion: &AttestationLogInclusion<'_>,
) -> Result<(Blake3Hash, InTotoStatement<SlsaVerificationSummaryV1>, u64), IntegrityError> {
  let log_timestamp = verify_log_inclusion_timestamp(inclusion)?;
  let (signer_id, payload, stmt) =
    verify_typed_attestation_with_payload(envelope, store, required_role, log_timestamp, subject_name, artifact_bytes, |v| policy.verify_validated(v, Some(log_timestamp)))?;
  verify_inclusion_digest(inclusion, envelope, &payload)?;
  Ok((signer_id, stmt, log_timestamp))
}
