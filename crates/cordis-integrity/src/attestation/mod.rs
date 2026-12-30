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

mod dsse;
mod in_toto;
mod slsa;
mod value;
mod vsa;

pub use dsse::{DsseEnvelope, DsseSignature, dsse_pae};
pub use in_toto::{InTotoPredicate, InTotoStatement, ResourceDescriptor};
pub use slsa::{SlsaBuildDefinition, SlsaBuildMetadata, SlsaBuilder, SlsaProvenancePolicy, SlsaProvenanceV1, SlsaRunDetails};
pub use value::{AttestationValue, MAX_ATTESTATION_VALUE_DEPTH, MAX_SLSA_PARAMETER_ENTRIES, MAX_SLSA_PARAMETER_KEY_BYTES, MAX_SLSA_PARAMETERS_BYTES};
pub use vsa::{SlsaVerificationResult, SlsaVerificationSummaryV1, SlsaVsaPolicy, SlsaVsaVerifier};

use crate::codec::is_lowercase_hex;
use crate::error::IntegrityError;
use crate::hash::Blake3Hash;
use crate::pqc::{ML_DSA_65_SIGNATURE_LEN, current_unix_secs};
use crate::trust_store::{KeyRoles, TrustStore};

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
pub(super) fn validate_standard_base64(input: &str, max_decoded: usize, limit_kind: &'static str, err_label: &'static str) -> Result<usize, IntegrityError> {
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

#[allow(clippy::too_many_arguments)]
fn verify_typed_attestation_with_payload<P: InTotoPredicate + serde::de::DeserializeOwned>(
  envelope: &DsseEnvelope, store: &TrustStore, required_role: KeyRoles, now_unix_secs: u64, subject_name: Option<&str>, artifact_bytes: &[u8],
  verify_policy: impl FnOnce(&P) -> Result<(), IntegrityError>,
) -> Result<(Blake3Hash, Vec<u8>, InTotoStatement<P>), IntegrityError> {
  let (signer_id, payload) = envelope.verify_with_trust_store_for_role_at(store, required_role, now_unix_secs)?;
  let stmt = DsseEnvelope::decode_typed_statement_bytes::<P>(&envelope.payload_type, &payload)?;
  stmt.verify_subject_blake3_validated(subject_name, artifact_bytes)?;
  verify_policy(&stmt.predicate)?;
  Ok((signer_id, payload, stmt))
}

/// Verifies a DSSE-wrapped SLSA Provenance v1.0 attestation against `store`, `artifact_bytes`, and `policy` at `now_unix_secs`.
pub fn verify_slsa_provenance_v1_at(
  envelope: &DsseEnvelope, store: &TrustStore, required_role: KeyRoles, now_unix_secs: u64, subject_name: Option<&str>, artifact_bytes: &[u8], policy: &SlsaProvenancePolicy,
) -> Result<(Blake3Hash, InTotoStatement<SlsaProvenanceV1>), IntegrityError> {
  let (signer_id, _, stmt) = verify_typed_attestation_with_payload(envelope, store, required_role, now_unix_secs, subject_name, artifact_bytes, |p| policy.verify_validated(p))?;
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

/// Verifies a [`DsseEnvelope`] against `store` for `required_role` at `now_unix_secs`
/// and anchors its canonical BLAKE3 digest into `ledger` under [`DSSE_ATTESTATION_LEDGER_KIND`].
#[cfg(feature = "ledger")]
pub fn anchor_verified_dsse_envelope<'a>(
  ledger: &'a mut crate::ledger::IntegrityLedger, envelope: &DsseEnvelope, store: &TrustStore, required_role: KeyRoles, now_unix_secs: u64,
) -> Result<(Blake3Hash, &'a crate::ledger::LedgerEntry), IntegrityError> {
  let (signer_id, payload) = envelope.verify_with_trust_store_for_role_at(store, required_role, now_unix_secs)?;
  let digest = DsseEnvelope::digest_parts(&envelope.payload_type, &payload);
  let entry = ledger.append(DSSE_ATTESTATION_LEDGER_KIND, digest)?;
  Ok((signer_id, entry))
}

/// Verifies a DSSE-wrapped SLSA Provenance v1.0 attestation against `store`, `artifact_bytes`, and `policy`,
/// and anchors its canonical envelope digest into `ledger` under [`DSSE_ATTESTATION_LEDGER_KIND`].
#[cfg(feature = "ledger")]
#[allow(clippy::too_many_arguments)]
pub fn anchor_verified_slsa_provenance<'a>(
  ledger: &'a mut crate::ledger::IntegrityLedger, envelope: &DsseEnvelope, store: &TrustStore, required_role: KeyRoles, now_unix_secs: u64, subject_name: Option<&str>, artifact_bytes: &[u8],
  policy: &SlsaProvenancePolicy,
) -> Result<(Blake3Hash, InTotoStatement<SlsaProvenanceV1>, &'a crate::ledger::LedgerEntry), IntegrityError> {
  let (signer_id, payload, stmt) = verify_typed_attestation_with_payload(envelope, store, required_role, now_unix_secs, subject_name, artifact_bytes, |p| policy.verify_validated(p))?;
  let digest = DsseEnvelope::digest_parts(&envelope.payload_type, &payload);
  let entry = ledger.append(DSSE_ATTESTATION_LEDGER_KIND, digest)?;
  Ok((signer_id, stmt, entry))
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
  let digest = DsseEnvelope::digest_parts(&envelope.payload_type, &payload);
  let entry = ledger.append(DSSE_ATTESTATION_LEDGER_KIND, digest)?;
  Ok((signer_id, stmt, entry))
}
