//! DSSE (Dead Simple Signing Envelope), in-toto Attestation Statement v1, and
//! SLSA Provenance v1.0 supply-chain attestation primitives backed by ML-DSA-65
//! and [`TrustStore`].

use crate::codec::decode_hex_array;
use crate::error::{IntegrityError, check_bounded_str, check_digest, check_limit, ser_err};
use crate::hash::{Blake3Hash, StackBlake3Hasher, blake3_hash};
use crate::pqc::{ML_DSA_65_SIGNATURE_LEN, MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature, current_unix_secs, sign_bytes};
use crate::trust_store::{KeyRoles, TrustStore};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write as _;

pub const DSSE_PAE_PREFIX: &str = "DSSEv1";
pub const IN_TOTO_STATEMENT_V1_TYPE: &str = "https://in-toto.io/Statement/v1";
pub const IN_TOTO_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
pub const SLSA_PROVENANCE_V1_PREDICATE_TYPE: &str = "https://slsa.dev/provenance/v1";
pub const DSSE_ATTESTATION_LEDGER_KIND: &str = "dsse_attestation";
pub const MAX_DSSE_ENVELOPE_BYTES: usize = 512 * 1024;
pub const MAX_DSSE_PAYLOAD_TYPE_BYTES: usize = 256;
pub const MAX_DSSE_PAYLOAD_BYTES: usize = 256 * 1024;
pub const MAX_DSSE_SIGNATURES: usize = 16;
pub const MAX_IN_TOTO_SUBJECTS: usize = 64;
pub const MAX_IN_TOTO_DIGESTS_PER_SUBJECT: usize = 8;

const DSSE_ML_DSA_65_CONTEXT: &[u8] = b"cordis:integrity:dsse:v1";
const DSSE_ENVELOPE_DIGEST_DOMAIN: &[u8] = b"cordis:integrity:dsse-envelope:v1\0";

/// Computes canonical DSSE Pre-Authentication Encoding:
/// `DSSEv1 <typeLen> <type> <payloadLen> <payload>` using exact ASCII byte lengths.
pub fn dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
  let type_bytes = payload_type.as_bytes();
  let mut header = String::with_capacity(DSSE_PAE_PREFIX.len() + type_bytes.len() + 48);
  let _ = write!(header, "{DSSE_PAE_PREFIX} {} {payload_type} {} ", type_bytes.len(), payload.len());
  let mut out = Vec::with_capacity(header.len() + payload.len());
  out.extend_from_slice(header.as_bytes());
  out.extend_from_slice(payload);
  out
}

/// Single DSSE signature entry binding a hex `Blake3Hash` key ID and base64 ML-DSA-65 signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsseSignature {
  pub keyid: String,
  pub sig: String,
}

/// Dead Simple Signing Envelope (DSSE) with `payloadType`, base64 `payload`, and ML-DSA-65 `signatures`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DsseEnvelope {
  pub payload_type: String,
  pub payload: String,
  pub signatures: Vec<DsseSignature>,
}

impl DsseEnvelope {
  fn sign_with(sk: &MlDsa65SecretKey, payload_type: String, payload: &[u8], deterministic: bool) -> Result<Self, IntegrityError> {
    check_bounded_str(payload_type.len(), MAX_DSSE_PAYLOAD_TYPE_BYTES, "DSSE payloadType bytes", Some("DSSE payloadType cannot be empty"))?;
    check_limit(payload.len(), MAX_DSSE_PAYLOAD_BYTES, "DSSE payload bytes")?;
    let pae = dsse_pae(&payload_type, payload);
    let sig = sign_bytes(sk, &pae, DSSE_ML_DSA_65_CONTEXT, deterministic)?;
    let entry = DsseSignature { keyid: sk.key_id().to_hex(), sig: BASE64_STANDARD.encode(sig.as_slice()) };
    Ok(Self { payload_type, payload: BASE64_STANDARD.encode(payload), signatures: vec![entry] })
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn sign(sk: &MlDsa65SecretKey, payload_type: impl Into<String>, payload: &[u8]) -> Result<Self, IntegrityError> {
    Self::sign_with(sk, payload_type.into(), payload, false)
  }

  pub fn sign_deterministic(sk: &MlDsa65SecretKey, payload_type: impl Into<String>, payload: &[u8]) -> Result<Self, IntegrityError> {
    Self::sign_with(sk, payload_type.into(), payload, true)
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn sign_statement<P: Serialize>(sk: &MlDsa65SecretKey, statement: &InTotoStatement<P>) -> Result<Self, IntegrityError> {
    statement.validate()?;
    let payload = serde_json::to_vec(statement).map_err(ser_err)?;
    Self::sign(sk, IN_TOTO_PAYLOAD_TYPE, &payload)
  }

  pub fn sign_statement_deterministic<P: Serialize>(sk: &MlDsa65SecretKey, statement: &InTotoStatement<P>) -> Result<Self, IntegrityError> {
    statement.validate()?;
    let payload = serde_json::to_vec(statement).map_err(ser_err)?;
    Self::sign_deterministic(sk, IN_TOTO_PAYLOAD_TYPE, &payload)
  }

  fn validate_bounds(&self) -> Result<(), IntegrityError> {
    check_bounded_str(self.payload_type.len(), MAX_DSSE_PAYLOAD_TYPE_BYTES, "DSSE payloadType bytes", Some("DSSE payloadType cannot be empty"))?;
    check_limit(self.signatures.len(), MAX_DSSE_SIGNATURES, "DSSE signatures")?;
    let max_b64_payload = MAX_DSSE_PAYLOAD_BYTES.div_ceil(3).saturating_mul(4);
    check_limit(self.payload.len(), max_b64_payload, "DSSE payload bytes")?;
    Ok(())
  }

  pub fn to_json(&self) -> Result<String, IntegrityError> {
    self.validate_bounds()?;
    let json = serde_json::to_string(self).map_err(ser_err)?;
    check_limit(json.len(), MAX_DSSE_ENVELOPE_BYTES, "DSSE envelope bytes")?;
    Ok(json)
  }

  pub fn from_json(json: &str) -> Result<Self, IntegrityError> {
    check_limit(json.len(), MAX_DSSE_ENVELOPE_BYTES, "DSSE envelope bytes")?;
    let env: Self = serde_json::from_str(json).map_err(ser_err)?;
    env.validate_bounds()?;
    let _ = env.decode_payload()?;
    Ok(env)
  }

  pub fn decode_payload(&self) -> Result<Vec<u8>, IntegrityError> {
    let max_b64_payload = MAX_DSSE_PAYLOAD_BYTES.div_ceil(3).saturating_mul(4);
    check_limit(self.payload.len(), max_b64_payload, "DSSE payload bytes")?;
    let decoded = BASE64_STANDARD.decode(&self.payload).map_err(|e| ser_err(format!("invalid DSSE payload base64: {e}")))?;
    check_limit(decoded.len(), MAX_DSSE_PAYLOAD_BYTES, "DSSE payload bytes")?;
    Ok(decoded)
  }

  pub fn decode_statement<P: DeserializeOwned>(&self) -> Result<InTotoStatement<P>, IntegrityError> {
    if self.payload_type != IN_TOTO_PAYLOAD_TYPE {
      return Err(ser_err(format!("unexpected DSSE payloadType {:?} (expected {IN_TOTO_PAYLOAD_TYPE:?})", self.payload_type)));
    }
    let bytes = self.decode_payload()?;
    let stmt: InTotoStatement<P> = serde_json::from_slice(&bytes).map_err(ser_err)?;
    stmt.validate()?;
    Ok(stmt)
  }

  /// Computes a canonical domain-separated BLAKE3 digest of this DSSE envelope.
  pub fn digest(&self) -> Result<Blake3Hash, IntegrityError> {
    self.validate_bounds()?;
    let payload = self.decode_payload()?;
    let mut h = StackBlake3Hasher::<512>::new();
    h.update(DSSE_ENVELOPE_DIGEST_DOMAIN);
    h.update_len_prefixed(self.payload_type.as_bytes());
    h.update_len_prefixed(&payload);
    h.update(&(self.signatures.len() as u64).to_le_bytes());
    for s in &self.signatures {
      h.update_len_prefixed(s.keyid.as_bytes());
      h.update_len_prefixed(s.sig.as_bytes());
    }
    Ok(h.finalize())
  }

  fn decode_signature(sig_b64: &str) -> Result<MlDsa65Signature, IntegrityError> {
    let max_sig_b64 = ML_DSA_65_SIGNATURE_LEN.div_ceil(3).saturating_mul(4);
    check_limit(sig_b64.len(), max_sig_b64, "DSSE signature bytes")?;
    let raw = BASE64_STANDARD.decode(sig_b64).map_err(|e| ser_err(format!("invalid DSSE signature base64: {e}")))?;
    MlDsa65Signature::try_from_slice(&raw)
  }

  pub fn verify_with_key(&self, pk: &MlDsa65PublicKey) -> Result<Vec<u8>, IntegrityError> {
    self.validate_bounds()?;
    if self.signatures.is_empty() {
      return Err(IntegrityError::VerificationFailed);
    }
    let payload = self.decode_payload()?;
    let pae = dsse_pae(&self.payload_type, &payload);
    let target_id = pk.key_id();
    for s in &self.signatures {
      let Ok(kid) = Blake3Hash::from_hex(&s.keyid) else { continue };
      if kid != target_id {
        continue;
      }
      if let Ok(sig) = Self::decode_signature(&s.sig)
        && pk.verify_strict(&pae, &sig, DSSE_ML_DSA_65_CONTEXT).is_ok()
      {
        return Ok(payload);
      }
    }
    Err(IntegrityError::VerificationFailed)
  }

  pub fn verify_with_trust_store_for_role(&self, store: &TrustStore, required_role: KeyRoles) -> Result<(Blake3Hash, Vec<u8>), IntegrityError> {
    self.verify_with_trust_store_for_role_at(store, required_role, current_unix_secs("verify_with_trust_store_for_role_at")?)
  }

  pub fn verify_with_trust_store_for_role_at(&self, store: &TrustStore, required_role: KeyRoles, now_unix_secs: u64) -> Result<(Blake3Hash, Vec<u8>), IntegrityError> {
    self.validate_bounds()?;
    if self.signatures.is_empty() {
      return Err(IntegrityError::VerificationFailed);
    }
    let payload = self.decode_payload()?;
    let pae = dsse_pae(&self.payload_type, &payload);
    let mut first_err: Option<IntegrityError> = None;
    for s in &self.signatures {
      let kid = match Blake3Hash::from_hex(&s.keyid) {
        Ok(id) => id,
        Err(e) => {
          let _ = first_err.get_or_insert(e);
          continue;
        }
      };
      let pk = match store.resolve_key_for_role_at(&kid, required_role, now_unix_secs) {
        Ok(pk) => pk,
        Err(e) => {
          let _ = first_err.get_or_insert(e);
          continue;
        }
      };
      let sig = match Self::decode_signature(&s.sig) {
        Ok(sig) => sig,
        Err(e) => {
          let _ = first_err.get_or_insert(e);
          continue;
        }
      };
      if pk.verify_strict(&pae, &sig, DSSE_ML_DSA_65_CONTEXT).is_ok() {
        return Ok((kid, payload));
      }
      let _ = first_err.get_or_insert(IntegrityError::VerificationFailed);
    }
    Err(first_err.unwrap_or(IntegrityError::VerificationFailed))
  }
}

/// in-toto Attestation Framework v1 ResourceDescriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceDescriptor {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub name: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub uri: Option<String>,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub digest: BTreeMap<String, String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub media_type: Option<String>,
}

impl ResourceDescriptor {
  pub fn with_blake3(name: impl Into<String>, digest: Blake3Hash) -> Self {
    let mut map = BTreeMap::new();
    map.insert("blake3".to_owned(), digest.to_hex());
    Self { name: Some(name.into()), uri: None, digest: map, media_type: None }
  }

  /// Validates digest count bounds and hex format for `blake3` and `sha256` entries.
  pub fn validate_digests(&self) -> Result<(), IntegrityError> {
    check_limit(self.digest.len(), MAX_IN_TOTO_DIGESTS_PER_SUBJECT, "in-toto subject digests")?;
    for (alg, hex) in &self.digest {
      if matches!(alg.as_str(), "blake3" | "sha256") {
        decode_hex_array::<32>(hex).map_err(|e| IntegrityError::InvalidHex(format!("invalid {alg} subject digest hex: {e}")))?;
      }
    }
    Ok(())
  }

  /// Validates all digests on this descriptor and verifies its `blake3` digest against `artifact_bytes`.
  pub fn verify_blake3(&self, artifact_bytes: &[u8]) -> Result<(), IntegrityError> {
    self.validate_digests()?;
    let hex = self.digest.get("blake3").ok_or_else(|| ser_err("in-toto subject missing blake3 digest"))?;
    let expected = Blake3Hash::from_bytes(decode_hex_array::<32>(hex).map_err(|e| IntegrityError::InvalidHex(format!("invalid blake3 subject digest hex: {e}")))?);
    let actual = blake3_hash(artifact_bytes);
    check_digest(self.name.as_deref().unwrap_or("in-toto subject"), expected, actual)
  }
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
    self.subject.iter().try_for_each(ResourceDescriptor::validate_digests)
  }

  /// Validates the statement and verifies that the matching subject's `blake3` digest equals `blake3_hash(artifact_bytes)`.
  pub fn verify_subject_blake3(&self, subject_name: Option<&str>, artifact_bytes: &[u8]) -> Result<(), IntegrityError> {
    self.validate()?;
    let target = match subject_name {
      Some(name) => self.subject.iter().find(|s| s.name.as_deref() == Some(name)).ok_or_else(|| ser_err(format!("in-toto subject {name:?} not found")))?,
      None => self.subject.first().ok_or_else(|| ser_err("in-toto statement has no subjects"))?,
    };
    target.verify_blake3(artifact_bytes)
  }
}

/// SLSA Provenance v1.0 `buildDefinition`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlsaBuildDefinition {
  pub build_type: String,
  #[serde(default)]
  pub external_parameters: serde_json::Value,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub internal_parameters: Option<serde_json::Value>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub resolved_dependencies: Vec<ResourceDescriptor>,
}

/// SLSA Provenance v1.0 `runDetails.builder`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlsaBuilder {
  pub id: String,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub version: BTreeMap<String, String>,
}

/// SLSA Provenance v1.0 `runDetails.metadata`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlsaBuildMetadata {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub invocation_id: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub started_on: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub finished_on: Option<String>,
}

/// SLSA Provenance v1.0 `runDetails`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlsaRunDetails {
  pub builder: SlsaBuilder,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub metadata: Option<SlsaBuildMetadata>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub byproducts: Vec<ResourceDescriptor>,
}

/// SLSA Provenance v1.0 predicate (`https://slsa.dev/provenance/v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlsaProvenanceV1 {
  pub build_definition: SlsaBuildDefinition,
  pub run_details: SlsaRunDetails,
}

impl InTotoStatement<SlsaProvenanceV1> {
  pub fn slsa_v1(subject: Vec<ResourceDescriptor>, provenance: SlsaProvenanceV1) -> Self {
    Self::new(subject, SLSA_PROVENANCE_V1_PREDICATE_TYPE, provenance)
  }
}

/// Verifies a [`DsseEnvelope`] against `store` for `required_role` at `now_unix_secs`
/// and anchors its canonical BLAKE3 digest into `ledger` under [`DSSE_ATTESTATION_LEDGER_KIND`].
#[cfg(feature = "ledger")]
pub fn anchor_verified_dsse_envelope<'a>(
  ledger: &'a mut crate::ledger::IntegrityLedger, envelope: &DsseEnvelope, store: &TrustStore, required_role: KeyRoles, now_unix_secs: u64,
) -> Result<(Blake3Hash, &'a crate::ledger::LedgerEntry), IntegrityError> {
  let (signer_id, _) = envelope.verify_with_trust_store_for_role_at(store, required_role, now_unix_secs)?;
  let digest = envelope.digest()?;
  let entry = ledger.append(DSSE_ATTESTATION_LEDGER_KIND, digest)?;
  Ok((signer_id, entry))
}
