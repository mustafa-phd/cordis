use super::{
  DSSE_ENVELOPE_DIGEST_DOMAIN, DSSE_ML_DSA_65_CONTEXT, DSSE_PAE_PREFIX, IN_TOTO_PAYLOAD_TYPE, InTotoPredicate, InTotoStatement, MAX_DSSE_ENVELOPE_BYTES, MAX_DSSE_KEYID_BYTES,
  MAX_DSSE_PAYLOAD_B64_BYTES, MAX_DSSE_PAYLOAD_BYTES, MAX_DSSE_PAYLOAD_TYPE_BYTES, MAX_DSSE_SIG_B64_BYTES, MAX_DSSE_SIGNATURES, validate_standard_base64,
};
use crate::error::{IntegrityError, check_bounded_str, check_limit, ser_err};
use crate::fxhash::{FxHashMap, FxHashSet};
use crate::hash::{Blake3Hash, StackBlake3Hasher};
use crate::pqc::{MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature, current_unix_secs, sign_bytes};
use crate::trust_store::{KeyRoles, TrustStore};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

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

de_bounded_fns! {
  de_dsse_keyid: str(MAX_DSSE_KEYID_BYTES, "DSSE keyid bytes", None);
  de_dsse_sig: str(MAX_DSSE_SIG_B64_BYTES, "DSSE signature bytes", None);
  de_dsse_payload_type: str(MAX_DSSE_PAYLOAD_TYPE_BYTES, "DSSE payloadType bytes", Some("DSSE payloadType cannot be empty"));
  de_dsse_payload: str(MAX_DSSE_PAYLOAD_B64_BYTES, "DSSE payload bytes", None);
  de_dsse_signatures: seq(DsseSignature, MAX_DSSE_SIGNATURES, "DSSE signatures");
}

/// Single DSSE signature entry binding a hex `Blake3Hash` key ID and base64 ML-DSA-65 signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsseSignature {
  #[serde(deserialize_with = "de_dsse_keyid")]
  pub keyid: String,
  #[serde(deserialize_with = "de_dsse_sig")]
  pub sig: String,
}

/// Dead Simple Signing Envelope (DSSE) with `payloadType`, base64 `payload`, and ML-DSA-65 `signatures`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DsseEnvelope {
  #[serde(deserialize_with = "de_dsse_payload_type")]
  pub payload_type: String,
  #[serde(deserialize_with = "de_dsse_payload")]
  pub payload: String,
  #[serde(deserialize_with = "de_dsse_signatures")]
  pub signatures: Vec<DsseSignature>,
}

pub(super) struct IndexedVerification {
  pub(super) index: usize,
  pub(super) signer: Blake3Hash,
  pub(super) payload: Vec<u8>,
  pub(super) pae: Vec<u8>,
}

impl DsseEnvelope {
  fn sign_multi_with(signers: &[&MlDsa65SecretKey], payload_type: String, payload: &[u8], deterministic: bool) -> Result<Self, IntegrityError> {
    if signers.is_empty() {
      return Err(IntegrityError::PolicyViolation("DSSE signing requires at least one secret key".into()));
    }
    check_limit(signers.len(), MAX_DSSE_SIGNATURES, "DSSE signatures")?;
    check_bounded_str(payload_type.len(), MAX_DSSE_PAYLOAD_TYPE_BYTES, "DSSE payloadType bytes", Some("DSSE payloadType cannot be empty"))?;
    check_limit(payload.len(), MAX_DSSE_PAYLOAD_BYTES, "DSSE payload bytes")?;
    let pae = dsse_pae(&payload_type, payload);
    let mut seen = FxHashSet::with_capacity_and_hasher(signers.len(), Default::default());
    let mut signatures = Vec::with_capacity(signers.len());
    for sk in signers {
      let key_id = sk.key_id();
      if !seen.insert(key_id) {
        return Err(IntegrityError::PolicyViolation(format!("duplicate DSSE signature for ML-DSA-65 key {key_id}")));
      }
      let sig = sign_bytes(sk, &pae, DSSE_ML_DSA_65_CONTEXT, deterministic)?;
      signatures.push(DsseSignature { keyid: key_id.to_hex(), sig: BASE64_STANDARD.encode(sig.as_slice()) });
    }
    Ok(Self { payload_type, payload: BASE64_STANDARD.encode(payload), signatures })
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn sign(sk: &MlDsa65SecretKey, payload_type: impl Into<String>, payload: &[u8]) -> Result<Self, IntegrityError> {
    Self::sign_multi_with(&[sk], payload_type.into(), payload, false)
  }

  pub fn sign_deterministic(sk: &MlDsa65SecretKey, payload_type: impl Into<String>, payload: &[u8]) -> Result<Self, IntegrityError> {
    Self::sign_multi_with(&[sk], payload_type.into(), payload, true)
  }

  /// Signs `payload` with multiple distinct ML-DSA-65 keys into a single multi-signature [`DsseEnvelope`].
  #[cfg(not(target_arch = "wasm32"))]
  pub fn sign_multi(signers: &[&MlDsa65SecretKey], payload_type: impl Into<String>, payload: &[u8]) -> Result<Self, IntegrityError> {
    Self::sign_multi_with(signers, payload_type.into(), payload, false)
  }

  /// Deterministically signs `payload` with multiple distinct ML-DSA-65 keys into a single [`DsseEnvelope`].
  pub fn sign_multi_deterministic(signers: &[&MlDsa65SecretKey], payload_type: impl Into<String>, payload: &[u8]) -> Result<Self, IntegrityError> {
    Self::sign_multi_with(signers, payload_type.into(), payload, true)
  }

  fn sign_statement_multi_with<P: Serialize>(signers: &[&MlDsa65SecretKey], statement: &InTotoStatement<P>, deterministic: bool) -> Result<Self, IntegrityError> {
    statement.validate()?;
    let payload = super::json::to_vec(statement)?;
    Self::sign_multi_with(signers, IN_TOTO_PAYLOAD_TYPE.to_owned(), &payload, deterministic)
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn sign_statement<P: Serialize>(sk: &MlDsa65SecretKey, statement: &InTotoStatement<P>) -> Result<Self, IntegrityError> {
    Self::sign_statement_multi_with(&[sk], statement, false)
  }

  pub fn sign_statement_deterministic<P: Serialize>(sk: &MlDsa65SecretKey, statement: &InTotoStatement<P>) -> Result<Self, IntegrityError> {
    Self::sign_statement_multi_with(&[sk], statement, true)
  }

  /// Signs an in-toto statement with multiple distinct ML-DSA-65 keys into a single [`DsseEnvelope`].
  #[cfg(not(target_arch = "wasm32"))]
  pub fn sign_statement_multi<P: Serialize>(signers: &[&MlDsa65SecretKey], statement: &InTotoStatement<P>) -> Result<Self, IntegrityError> {
    Self::sign_statement_multi_with(signers, statement, false)
  }

  /// Deterministically signs an in-toto statement with multiple distinct ML-DSA-65 keys into a single [`DsseEnvelope`].
  pub fn sign_statement_multi_deterministic<P: Serialize>(signers: &[&MlDsa65SecretKey], statement: &InTotoStatement<P>) -> Result<Self, IntegrityError> {
    Self::sign_statement_multi_with(signers, statement, true)
  }

  fn add_signature_with(&mut self, sk: &MlDsa65SecretKey, deterministic: bool) -> Result<(), IntegrityError> {
    self.validate_bounds()?;
    check_limit(self.signatures.len().saturating_add(1), MAX_DSSE_SIGNATURES, "DSSE signatures")?;
    let key_id = sk.key_id();
    if self.signatures.iter().any(|s| Blake3Hash::from_hex(&s.keyid).is_ok_and(|existing| existing == key_id)) {
      return Err(IntegrityError::PolicyViolation(format!("duplicate DSSE signature for ML-DSA-65 key {key_id}")));
    }
    let payload = self.decode_payload()?;
    let pae = dsse_pae(&self.payload_type, &payload);
    let sig = sign_bytes(sk, &pae, DSSE_ML_DSA_65_CONTEXT, deterministic)?;
    self.signatures.push(DsseSignature { keyid: key_id.to_hex(), sig: BASE64_STANDARD.encode(sig.as_slice()) });
    Ok(())
  }

  /// Co-signs this [`DsseEnvelope`] with an additional distinct ML-DSA-65 secret key.
  #[cfg(not(target_arch = "wasm32"))]
  pub fn add_signature(&mut self, sk: &MlDsa65SecretKey) -> Result<(), IntegrityError> {
    self.add_signature_with(sk, false)
  }

  /// Deterministically co-signs this [`DsseEnvelope`] with an additional distinct ML-DSA-65 secret key.
  pub fn add_signature_deterministic(&mut self, sk: &MlDsa65SecretKey) -> Result<(), IntegrityError> {
    self.add_signature_with(sk, true)
  }

  fn validate_bounds(&self) -> Result<(), IntegrityError> {
    check_bounded_str(self.payload_type.len(), MAX_DSSE_PAYLOAD_TYPE_BYTES, "DSSE payloadType bytes", Some("DSSE payloadType cannot be empty"))?;
    check_limit(self.signatures.len(), MAX_DSSE_SIGNATURES, "DSSE signatures")?;
    check_limit(self.payload.len(), MAX_DSSE_PAYLOAD_B64_BYTES, "DSSE payload bytes")?;
    for s in &self.signatures {
      check_limit(s.keyid.len(), MAX_DSSE_KEYID_BYTES, "DSSE keyid bytes")?;
      if !s.keyid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(IntegrityError::InvalidHex("DSSE signature keyid must be ASCII hex".into()));
      }
      check_limit(s.sig.len(), MAX_DSSE_SIG_B64_BYTES, "DSSE signature bytes")?;
    }
    Ok(())
  }

  pub fn to_json(&self) -> Result<String, IntegrityError> {
    self.validate_bounds()?;
    super::json::to_string_bounded(self, MAX_DSSE_ENVELOPE_BYTES, "DSSE envelope bytes")
  }

  pub fn from_json(json: &str) -> Result<Self, IntegrityError> {
    let env: Self = super::json::from_str_bounded(json, MAX_DSSE_ENVELOPE_BYTES, "DSSE envelope bytes")?;
    env.validate_bounds()?;
    let _ = validate_standard_base64(&env.payload, MAX_DSSE_PAYLOAD_BYTES, "DSSE payload bytes", "DSSE payload")?;
    Ok(env)
  }

  pub fn decode_payload(&self) -> Result<Vec<u8>, IntegrityError> {
    check_limit(self.payload.len(), MAX_DSSE_PAYLOAD_B64_BYTES, "DSSE payload bytes")?;
    let decoded = BASE64_STANDARD.decode(&self.payload).map_err(|e| ser_err(format!("invalid DSSE payload base64: {e}")))?;
    check_limit(decoded.len(), MAX_DSSE_PAYLOAD_BYTES, "DSSE payload bytes")?;
    Ok(decoded)
  }

  fn check_in_toto_payload_type(payload_type: &str) -> Result<(), IntegrityError> {
    if payload_type != IN_TOTO_PAYLOAD_TYPE {
      return Err(ser_err(format!("unexpected DSSE payloadType {payload_type:?} (expected {IN_TOTO_PAYLOAD_TYPE:?})")));
    }
    Ok(())
  }

  fn decode_statement_bytes<P: DeserializeOwned>(payload_type: &str, payload: &[u8]) -> Result<InTotoStatement<P>, IntegrityError> {
    Self::check_in_toto_payload_type(payload_type)?;
    let stmt: InTotoStatement<P> = super::json::from_slice_bounded(payload, MAX_DSSE_PAYLOAD_BYTES, "DSSE payload bytes")?;
    stmt.validate()?;
    Ok(stmt)
  }

  pub(super) fn decode_typed_statement_bytes<P: InTotoPredicate + DeserializeOwned>(payload_type: &str, payload: &[u8]) -> Result<InTotoStatement<P>, IntegrityError> {
    let stmt: InTotoStatement<P> = Self::decode_statement_bytes(payload_type, payload)?;
    if stmt.predicate_type != P::PREDICATE_TYPE {
      return Err(ser_err(format!("unexpected in-toto predicateType {:?} (expected {:?})", stmt.predicate_type, P::PREDICATE_TYPE)));
    }
    stmt.predicate.validate()?;
    Ok(stmt)
  }

  pub fn decode_statement<P: DeserializeOwned>(&self) -> Result<InTotoStatement<P>, IntegrityError> {
    Self::check_in_toto_payload_type(&self.payload_type)?;
    Self::decode_statement_bytes(&self.payload_type, &self.decode_payload()?)
  }

  pub fn decode_typed_statement<P: InTotoPredicate + DeserializeOwned>(&self) -> Result<InTotoStatement<P>, IntegrityError> {
    Self::check_in_toto_payload_type(&self.payload_type)?;
    Self::decode_typed_statement_bytes(&self.payload_type, &self.decode_payload()?)
  }

  pub(super) fn digest_parts(payload_type: &str, payload: &[u8]) -> Blake3Hash {
    let mut h = StackBlake3Hasher::<512>::new();
    h.update(DSSE_ENVELOPE_DIGEST_DOMAIN);
    h.update_len_prefixed(payload_type.as_bytes());
    h.update_len_prefixed(payload);
    h.finalize()
  }

  /// Computes a canonical domain-separated BLAKE3 digest over `payloadType` and decoded `payload` bytes.
  /// Unverified `signatures` are excluded so signature list mutations cannot cause digest malleability.
  pub fn digest(&self) -> Result<Blake3Hash, IntegrityError> {
    self.validate_bounds()?;
    Ok(Self::digest_parts(&self.payload_type, &self.decode_payload()?))
  }

  fn decode_signature(sig_b64: &str) -> Result<MlDsa65Signature, IntegrityError> {
    check_limit(sig_b64.len(), MAX_DSSE_SIG_B64_BYTES, "DSSE signature bytes")?;
    let raw = BASE64_STANDARD.decode(sig_b64).map_err(|e| ser_err(format!("invalid DSSE signature base64: {e}")))?;
    MlDsa65Signature::try_from_slice(&raw)
  }

  fn scan_signatures<'a>(
    sigs: &[DsseSignature], pae: &[u8], mut resolve: impl FnMut(&Blake3Hash) -> Result<&'a MlDsa65PublicKey, IntegrityError>, collapse_err: bool,
  ) -> Result<(usize, Blake3Hash), IntegrityError> {
    let mut first_err: Option<IntegrityError> = None;
    for (idx, s) in sigs.iter().enumerate() {
      let mut step = || -> Result<Blake3Hash, IntegrityError> {
        let kid = Blake3Hash::from_hex(&s.keyid)?;
        let pk = resolve(&kid)?;
        let sig = Self::decode_signature(&s.sig)?;
        pk.verify_strict(pae, &sig, DSSE_ML_DSA_65_CONTEXT)?;
        Ok(kid)
      };
      match step() {
        Ok(kid) => return Ok((idx, kid)),
        Err(e) => {
          let _ = first_err.get_or_insert(e);
        }
      }
    }
    Err(if collapse_err { IntegrityError::VerificationFailed } else { first_err.unwrap_or(IntegrityError::VerificationFailed) })
  }

  fn verify_signatures_indexed<'a>(&self, resolve: impl FnMut(&Blake3Hash) -> Result<&'a MlDsa65PublicKey, IntegrityError>, collapse_err: bool) -> Result<IndexedVerification, IntegrityError> {
    self.validate_bounds()?;
    if self.signatures.is_empty() {
      return Err(IntegrityError::VerificationFailed);
    }
    let payload = self.decode_payload()?;
    let pae = dsse_pae(&self.payload_type, &payload);
    let (index, signer) = Self::scan_signatures(&self.signatures, &pae, resolve, collapse_err)?;
    Ok(IndexedVerification { index, signer, payload, pae })
  }

  fn verify_signatures<'a>(&self, resolve: impl FnMut(&Blake3Hash) -> Result<&'a MlDsa65PublicKey, IntegrityError>, collapse_err: bool) -> Result<(Blake3Hash, Vec<u8>), IntegrityError> {
    self.verify_signatures_indexed(resolve, collapse_err).map(|v| (v.signer, v.payload))
  }

  pub fn verify_with_key(&self, pk: &MlDsa65PublicKey) -> Result<Vec<u8>, IntegrityError> {
    let target_id = pk.key_id();
    self.verify_signatures(|kid| (*kid == target_id).then_some(pk).ok_or(IntegrityError::VerificationFailed), true).map(|(_, payload)| payload)
  }

  pub fn verify_with_trust_store_for_role(&self, store: &TrustStore, required_role: KeyRoles) -> Result<(Blake3Hash, Vec<u8>), IntegrityError> {
    self.verify_with_trust_store_for_role_at(store, required_role, current_unix_secs("verify_with_trust_store_for_role_at")?)
  }

  pub fn verify_with_trust_store_for_role_at(&self, store: &TrustStore, required_role: KeyRoles, now_unix_secs: u64) -> Result<(Blake3Hash, Vec<u8>), IntegrityError> {
    self.verify_with_trust_store_for_role_and_path_at(store, required_role, None, now_unix_secs)
  }

  pub(super) fn verify_with_trust_store_for_role_without_path_at(&self, store: &TrustStore, required_role: KeyRoles, now_unix_secs: u64) -> Result<IndexedVerification, IntegrityError> {
    self.verify_signatures_indexed(|kid| store.resolve_key_for_role_unchecked_path_at(kid, required_role, now_unix_secs), false)
  }

  pub(super) fn verify_remaining_signatures_for_role_and_path_at(
    &self, start_idx: usize, pae: &[u8], store: &TrustStore, required_role: KeyRoles, target_path: Option<&str>, now_unix_secs: u64,
  ) -> Result<Blake3Hash, IntegrityError> {
    let remaining = self.signatures.get(start_idx..).unwrap_or(&[]);
    Self::scan_signatures(remaining, pae, |kid| store.resolve_key_for_role_opt_path_at(kid, required_role, target_path, now_unix_secs), false).map(|(_, kid)| kid)
  }

  pub fn verify_with_trust_store_for_role_and_path_at(
    &self, store: &TrustStore, required_role: KeyRoles, target_path: Option<&str>, now_unix_secs: u64,
  ) -> Result<(Blake3Hash, Vec<u8>), IntegrityError> {
    self.verify_signatures(|kid| store.resolve_key_for_role_opt_path_at(kid, required_role, target_path, now_unix_secs), false)
  }

  fn verify_signatures_threshold<'a>(
    &self, threshold: usize, mut resolve: impl FnMut(&Blake3Hash) -> Result<&'a MlDsa65PublicKey, IntegrityError>, preserve_single_err: bool,
  ) -> Result<(Vec<Blake3Hash>, Vec<u8>), IntegrityError> {
    if threshold == 0 || threshold > MAX_DSSE_SIGNATURES {
      return Err(IntegrityError::PolicyViolation(format!("DSSE signature threshold {threshold} must be within 1..={MAX_DSSE_SIGNATURES}")));
    }
    self.validate_bounds()?;
    let payload = self.decode_payload()?;
    if self.signatures.len() < threshold {
      return Err(IntegrityError::DsseThresholdNotMet { threshold, valid_signatures: 0 });
    }
    let pae = dsse_pae(&self.payload_type, &payload);
    let mut seen_valid = FxHashSet::with_capacity_and_hasher(threshold, Default::default());
    let mut verified_signers = Vec::with_capacity(threshold);
    let mut first_err: Option<IntegrityError> = None;

    for s in &self.signatures {
      let mut step = || -> Result<Option<Blake3Hash>, IntegrityError> {
        let kid = Blake3Hash::from_hex(&s.keyid)?;
        if seen_valid.contains(&kid) {
          return Ok(None);
        }
        let pk = resolve(&kid)?;
        let sig = Self::decode_signature(&s.sig)?;
        pk.verify_strict(&pae, &sig, DSSE_ML_DSA_65_CONTEXT)?;
        Ok(Some(kid))
      };
      match step() {
        Ok(Some(kid)) => {
          seen_valid.insert(kid);
          verified_signers.push(kid);
          if verified_signers.len() >= threshold {
            return Ok((verified_signers, payload));
          }
        }
        Ok(None) => {}
        Err(e) => {
          let _ = first_err.get_or_insert(e);
        }
      }
    }

    if preserve_single_err
      && threshold == 1
      && self.signatures.len() == 1
      && let Some(err) = first_err
    {
      return Err(err);
    }
    Err(IntegrityError::DsseThresholdNotMet { threshold, valid_signatures: verified_signers.len() })
  }

  /// Verifies that at least `threshold` distinct keys from `keys` produced valid ML-DSA-65
  /// signatures over this envelope's canonical DSSE PAE. Duplicate signatures from the same key
  /// are counted at most once. Verification stops once `threshold` distinct valid signers confirm.
  pub fn verify_with_keys_threshold(&self, keys: &[&MlDsa65PublicKey], threshold: usize) -> Result<(Vec<Blake3Hash>, Vec<u8>), IntegrityError> {
    let mut key_map = FxHashMap::with_capacity_and_hasher(keys.len(), Default::default());
    for &pk in keys {
      key_map.entry(pk.key_id()).or_insert(pk);
    }
    self.verify_signatures_threshold(threshold, |kid| key_map.get(kid).copied().ok_or(IntegrityError::UntrustedKey(*kid)), false)
  }

  /// Verifies that at least `threshold` distinct active keys authorized for `required_role` in
  /// `store` (at the current system wall clock) produced valid ML-DSA-65 signatures.
  pub fn verify_with_trust_store_threshold(&self, store: &TrustStore, required_role: KeyRoles, threshold: usize) -> Result<(Vec<Blake3Hash>, Vec<u8>), IntegrityError> {
    self.verify_with_trust_store_threshold_at(store, required_role, threshold, current_unix_secs("verify_with_trust_store_threshold_at")?)
  }

  /// Verifies that at least `threshold` distinct active keys authorized for `required_role` in
  /// `store` at `now_unix_secs` produced valid ML-DSA-65 signatures.
  pub fn verify_with_trust_store_threshold_at(&self, store: &TrustStore, required_role: KeyRoles, threshold: usize, now_unix_secs: u64) -> Result<(Vec<Blake3Hash>, Vec<u8>), IntegrityError> {
    self.verify_with_trust_store_for_role_and_path_threshold_at(store, required_role, None, threshold, now_unix_secs)
  }

  /// Verifies that at least `threshold` distinct active keys authorized for `required_role` (and
  /// optional delegated `target_path`) in `store` at `now_unix_secs` produced valid ML-DSA-65
  /// signatures. Duplicate signatures from the same key are counted at most once.
  pub fn verify_with_trust_store_for_role_and_path_threshold_at(
    &self, store: &TrustStore, required_role: KeyRoles, target_path: Option<&str>, threshold: usize, now_unix_secs: u64,
  ) -> Result<(Vec<Blake3Hash>, Vec<u8>), IntegrityError> {
    self.verify_signatures_threshold(threshold, |kid| store.resolve_key_for_role_opt_path_at(kid, required_role, target_path, now_unix_secs), true)
  }
}
