use super::ledger::IntegrityLedger;
use crate::codec::{
  DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, decode_postcard_canonical_seed_prefix, decode_postcard_canonical_seed_with_limits, encode_hex_lower_stack, encode_postcard_into_bounded,
};
use crate::error::{
  ErrorSlot, IntegrityError, bounded_seq_seed, bounded_str_seed, check_bounded_str, check_digest, check_limit, check_version, de_bounded_seq, de_bounded_str, map_decode_err, ser_err, slot_check,
};
use crate::fxhash::FxHashSet;
use crate::hash::{Blake3Hash, StackBlake3Hasher};
use crate::merkle::{MerkleConsistencyProof, MerkleInclusionProof};
#[cfg(feature = "c2sp")]
use crate::pqc::ML_DSA_65_SIGNATURE_LEN;
use crate::pqc::{MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature, SignedEnvelope, current_unix_secs, sign_bytes};
use crate::trust_store::{KeyRoles, MAX_C2SP_SIGNER_NAME_BYTES, TrustStore, validate_c2sp_signer_name};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use serde::{Deserialize, Serialize, de};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

pub const LEDGER_CHECKPOINT_VERSION: u16 = 1;
pub const DEFAULT_LEDGER_ORIGIN: &str = "cordis:integrity:ledger";
pub const MAX_LEDGER_ORIGIN_BYTES: usize = 256;
pub const MAX_C2SP_WITNESS_COSIGNATURES: usize = 64;
const LEDGER_CHECKPOINT_CONTEXT: &[u8] = b"cordis:integrity:ledger-checkpoint:v1";
const LEDGER_CHECKPOINT_DOMAIN: &[u8] = b"cordis:integrity:ledger-checkpoint:v1\0";
const WITNESS_COSIGNATURE_CONTEXT: &[u8] = b"cordis:integrity:tlog-cosignature:v1";
const LEDGER_CHECKPOINT_LABEL: &str = "ledger checkpoint";
const C2SP_EXT_PREFIX: &str = "cordis ";
const C2SP_KEY_HASH_LEN: usize = 4;
#[cfg(feature = "c2sp")]
mod c2sp_wire {
  use super::*;
  use crate::pqc::ML_DSA_65_SIGNATURE_LEN;
  pub(super) const C2SP_SIG_PREFIX: &str = "\u{2014} ";
  pub(super) const WITNESS_TIMESTAMP_LEN: usize = 8;
  pub(super) const C2SP_COSIG_PAYLOAD_LEN: usize = C2SP_KEY_HASH_LEN + WITNESS_TIMESTAMP_LEN + ML_DSA_65_SIGNATURE_LEN;
  pub(super) const MAX_C2SP_CANDIDATE_SIGNATURES: usize = 16;
  pub(super) const MAX_C2SP_SIGNATURE_LINES: usize = MAX_C2SP_WITNESS_COSIGNATURES + 1;
  pub(super) fn decode_b64_into<'a>(s: &str, stack: &'a mut [u8], heap: &'a mut Vec<u8>, err_label: &str) -> Result<&'a [u8], IntegrityError> {
    let err = |e| ser_err(format!("invalid {err_label} base64: {e}"));
    match BASE64_STANDARD.decode_slice(s, stack) {
      Ok(n) => Ok(&stack[..n]),
      Err(base64::DecodeSliceError::OutputSliceTooSmall) => (heap.clear(), BASE64_STANDARD.decode_vec(s, heap).map(|()| heap.as_slice()).map_err(err)).1,
      Err(base64::DecodeSliceError::DecodeError(e)) => Err(err(e)),
    }
  }
  pub(super) fn write_c2sp_sig_line(out: &mut String, signer_name: &str, payload: &[u8]) -> Result<(), IntegrityError> {
    validate_c2sp_signer_name(signer_name)?;
    let _ = write!(out, "{C2SP_SIG_PREFIX}{signer_name} ");
    BASE64_STANDARD.encode_string(payload, out);
    out.push('\n');
    Ok(())
  }
  pub(super) fn parse_c2sp_ext_line(rest: &str) -> Result<(u16, Blake3Hash, Blake3Hash), IntegrityError> {
    let lower_hash = |hex: &str, field: &str| {
      crate::codec::is_lowercase_hex(hex).then_some(()).ok_or_else(|| IntegrityError::InvalidHex(format!("C2SP cordis extension {field} must be canonical lowercase hex")))?;
      Blake3Hash::from_hex(hex)
    };
    let mut parts = rest.split(' ');
    let mut field = |pfx| parts.next().and_then(|s| s.strip_prefix(pfx)).ok_or_else(|| ser_err(format!("invalid C2SP cordis extension: missing {pfx}")));
    let (ver_str, head_hex, key_hex) = (field("v=")?, field("head=")?, field("key=")?);
    parts.next().is_none().then_some(()).ok_or_else(|| ser_err("invalid C2SP cordis extension: unexpected trailing field"))?;
    let ver_u64 = parse_canonical_u64(ver_str, "version")?;
    let version = u16::try_from(ver_u64).map_err(|_| ser_err(format!("unsupported {LEDGER_CHECKPOINT_LABEL} version {ver_u64} (expected {LEDGER_CHECKPOINT_VERSION})")))?;
    check_version(version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL)?;
    Ok((version, lower_hash(head_hex, "head")?, lower_hash(key_hex, "key")?))
  }
}
#[cfg(feature = "c2sp")]
use c2sp_wire::{C2SP_COSIG_PAYLOAD_LEN, C2SP_SIG_PREFIX, MAX_C2SP_CANDIDATE_SIGNATURES, MAX_C2SP_SIGNATURE_LINES, WITNESS_TIMESTAMP_LEN, decode_b64_into, parse_c2sp_ext_line, write_c2sp_sig_line};
#[cfg(feature = "c2sp")]
pub(in crate::transparency) fn decode_b64_hash(s: &str, err_label: &str) -> Result<Blake3Hash, IntegrityError> {
  let (mut buf, mut heap) = ([0u8; crate::hash::BLAKE3_HASH_LEN + 3], Vec::new());
  Blake3Hash::try_from_slice(decode_b64_into(s, &mut buf, &mut heap, err_label)?)
}
#[cfg(feature = "c2sp")]
pub(in crate::transparency) fn parse_canonical_u64(s: &str, label: &str) -> Result<u64, IntegrityError> {
  (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s.len() == 1 || !s.starts_with('0'))).then_some(()).ok_or_else(|| ser_err(format!("invalid C2SP {label}: {s:?}")))?;
  s.parse::<u64>().map_err(|e| ser_err(format!("invalid C2SP {label}: {e}")))
}
fn de_bounded_signer_name<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
  let s = de_bounded_str(d, MAX_C2SP_SIGNER_NAME_BYTES, "C2SP signer name bytes", Some("C2SP signer name cannot be empty"))?;
  validate_c2sp_signer_name(&s).map_err(de::Error::custom)?;
  Ok(s)
}
fn de_bounded_cosignatures<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<WitnessCosignature>, D::Error> {
  de_bounded_seq(d, MAX_C2SP_WITNESS_COSIGNATURES, "C2SP witness cosignatures")
}
/// C2SP `tlog-cosignature` v1 witness cosignature attached to a [`LedgerCheckpoint`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct WitnessCosignature {
  #[serde(deserialize_with = "de_bounded_signer_name")]
  pub signer_name: String,
  pub key_hash: [u8; C2SP_KEY_HASH_LEN],
  pub timestamp: u64,
  pub signature: MlDsa65Signature,
}
impl Serialize for WitnessCosignature {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Wire<'a> {
      signer_name: &'a str,
      key_hash: &'a [u8; C2SP_KEY_HASH_LEN],
      timestamp: u64,
      signature: &'a MlDsa65Signature,
    }
    validate_c2sp_signer_name(&self.signer_name).map_err(serde::ser::Error::custom)?;
    Wire { signer_name: &self.signer_name, key_hash: &self.key_hash, timestamp: self.timestamp, signature: &self.signature }.serialize(s)
  }
}
impl WitnessCosignature {
  pub fn signing_message(timestamp: u64, checkpoint_body: &str) -> String {
    format!("cosignature/v1\ntime {timestamp}\n{checkpoint_body}")
  }
  pub(in crate::transparency) fn sign_body_with(sk: &MlDsa65SecretKey, signer_name: impl Into<String>, timestamp: u64, checkpoint_body: &str, deterministic: bool) -> Result<Self, IntegrityError> {
    let signer_name = signer_name.into();
    validate_c2sp_signer_name(&signer_name)?;
    let msg = Self::signing_message(timestamp, checkpoint_body);
    let (signature, id) = (sign_bytes(sk, msg.as_bytes(), WITNESS_COSIGNATURE_CONTEXT, deterministic)?, sk.key_id());
    let [b0, b1, b2, b3, ..] = *id.as_bytes();
    Ok(Self { signer_name, key_hash: [b0, b1, b2, b3], timestamp, signature })
  }
  fn sign_with(sk: &MlDsa65SecretKey, signer_name: impl Into<String>, timestamp: u64, checkpoint: &LedgerCheckpoint, deterministic: bool) -> Result<Self, IntegrityError> {
    Self::sign_body_with(sk, signer_name, timestamp, &checkpoint.to_c2sp_body()?, deterministic)
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn sign(sk: &MlDsa65SecretKey, signer_name: impl Into<String>, timestamp: u64, checkpoint: &LedgerCheckpoint) -> Result<Self, IntegrityError> {
    Self::sign_with(sk, signer_name, timestamp, checkpoint, false)
  }
  pub fn sign_deterministic(sk: &MlDsa65SecretKey, signer_name: impl Into<String>, timestamp: u64, checkpoint: &LedgerCheckpoint) -> Result<Self, IntegrityError> {
    Self::sign_with(sk, signer_name, timestamp, checkpoint, true)
  }
  fn verify_body(&self, pk: &MlDsa65PublicKey, checkpoint_body: &str) -> Result<(), IntegrityError> {
    (pk.key_id().as_bytes()[..C2SP_KEY_HASH_LEN] == self.key_hash).then_some(()).ok_or(IntegrityError::VerificationFailed)?;
    pk.verify_strict(Self::signing_message(self.timestamp, checkpoint_body).as_bytes(), &self.signature, WITNESS_COSIGNATURE_CONTEXT)
  }
  pub fn verify(&self, pk: &MlDsa65PublicKey, checkpoint: &LedgerCheckpoint) -> Result<(), IntegrityError> {
    self.verify_body(pk, &checkpoint.to_c2sp_body()?)
  }
  #[cfg(feature = "c2sp")]
  fn write_c2sp_signature_line(&self, out: &mut String) -> Result<(), IntegrityError> {
    let mut raw = [0u8; C2SP_COSIG_PAYLOAD_LEN];
    raw[..C2SP_KEY_HASH_LEN].copy_from_slice(&self.key_hash);
    raw[C2SP_KEY_HASH_LEN..C2SP_KEY_HASH_LEN + WITNESS_TIMESTAMP_LEN].copy_from_slice(&self.timestamp.to_be_bytes());
    raw[C2SP_KEY_HASH_LEN + WITNESS_TIMESTAMP_LEN..].copy_from_slice(self.signature.as_slice());
    write_c2sp_sig_line(out, &self.signer_name, &raw)
  }
  #[cfg(feature = "c2sp")]
  pub fn to_c2sp_signature_line(&self) -> Result<String, IntegrityError> {
    let mut out = String::with_capacity(C2SP_SIG_PREFIX.len() + self.signer_name.len() + 2 + C2SP_COSIG_PAYLOAD_LEN.div_ceil(3) * 4);
    self.write_c2sp_signature_line(&mut out)?;
    Ok(out)
  }
}
#[derive(Debug, Clone, Copy)]
pub enum VerifyKey<'a> {
  PublicKey(&'a MlDsa65PublicKey),
  TrustStore(&'a TrustStore),
}
#[derive(Debug, Clone, Copy)]
pub struct VerifyPolicy<'a> {
  pub origin: &'a str,
  pub signer_name: Option<&'a str>,
  pub key: VerifyKey<'a>,
  pub now_unix_secs: Option<u64>,
  pub min_witnesses: usize,
  pub witness_store: Option<&'a TrustStore>,
  pub max_witness_past_skew_secs: Option<u64>,
  pub max_witness_future_skew_secs: Option<u64>,
}
impl<'a> VerifyPolicy<'a> {
  const fn new(key: VerifyKey<'a>) -> Self {
    Self { origin: DEFAULT_LEDGER_ORIGIN, signer_name: None, key, now_unix_secs: None, min_witnesses: 0, witness_store: None, max_witness_past_skew_secs: None, max_witness_future_skew_secs: None }
  }
  pub const fn with_public_key(pk: &'a MlDsa65PublicKey) -> Self {
    Self::new(VerifyKey::PublicKey(pk))
  }
  pub const fn with_trust_store(store: &'a TrustStore) -> Self {
    Self::new(VerifyKey::TrustStore(store))
  }
  pub const fn with_origin(self, origin: &'a str) -> Self {
    Self { origin, ..self }
  }
  pub const fn with_signer_name(self, signer_name: &'a str) -> Self {
    Self { signer_name: Some(signer_name), ..self }
  }
  pub const fn at(self, now_unix_secs: u64) -> Self {
    Self { now_unix_secs: Some(now_unix_secs), ..self }
  }
  pub const fn with_min_witnesses(self, min_witnesses: usize) -> Self {
    Self { min_witnesses, ..self }
  }
  pub const fn with_witness_store(self, store: &'a TrustStore) -> Self {
    Self { witness_store: Some(store), ..self }
  }
  pub const fn with_max_witness_past_skew_secs(self, secs: u64) -> Self {
    Self { max_witness_past_skew_secs: Some(secs), ..self }
  }
  pub const fn with_max_witness_future_skew_secs(self, secs: u64) -> Self {
    Self { max_witness_future_skew_secs: Some(secs), ..self }
  }
  pub const fn with_max_witness_skew_secs(self, secs: u64) -> Self {
    Self { max_witness_past_skew_secs: Some(secs), max_witness_future_skew_secs: Some(secs), ..self }
  }
  const fn expected_signer_name(&self) -> &'a str {
    match self.signer_name {
      Some(name) => name,
      None => self.origin,
    }
  }
  fn resolve_now(&self) -> Result<u64, IntegrityError> {
    self.now_unix_secs.map_or_else(|| current_unix_secs("VerifyPolicy::at"), Ok)
  }
  fn resolve_key(&self, key_id: &Blake3Hash) -> Result<&'a MlDsa65PublicKey, IntegrityError> {
    match self.key {
      VerifyKey::PublicKey(pk) => (*key_id == pk.key_id()).then_some(pk).ok_or(IntegrityError::VerificationFailed),
      VerifyKey::TrustStore(store) => {
        let pk = store.resolve_key_for_role_at(key_id, KeyRoles::CHECKPOINT, self.resolve_now()?)?;
        store.signer_name(key_id).is_none_or(|bound| bound == self.expected_signer_name()).then_some(pk).ok_or(IntegrityError::VerificationFailed)
      }
    }
  }
}
fn validate_origin_len(len: usize) -> Result<(), IntegrityError> {
  check_bounded_str(len, MAX_LEDGER_ORIGIN_BYTES, "ledger checkpoint origin bytes", Some("ledger checkpoint origin cannot be empty"))
}
pub(in crate::transparency) fn validate_c2sp_origin(origin: &str) -> Result<(), IntegrityError> {
  validate_origin_len(origin.len())?;
  (!origin.chars().any(|c| c == '\0' || c.is_control() || matches!(c, '\u{0085}' | '\u{2028}' | '\u{2029}')))
    .then_some(())
    .ok_or_else(|| ser_err("C2SP checkpoint origin must not contain NUL, control characters, or line/paragraph separators"))
}
fn encode_b64_32_arr(bytes: &[u8; 32]) -> [u8; 44] {
  let mut out = [0u8; 44];
  let _ = BASE64_STANDARD.encode_slice(bytes, &mut out);
  out
}
#[derive(Serialize, Deserialize)]
struct CheckpointBody<S = String> {
  origin: S,
  entry_count: u64,
  head_hash: Blake3Hash,
  merkle_root: Blake3Hash,
}
#[derive(Deserialize)]
struct LedgerCheckpointWire {
  version: u16,
  key_id: Blake3Hash,
  body: CheckpointBody,
  signature: MlDsa65Signature,
  #[serde(deserialize_with = "de_bounded_cosignatures")]
  cosignatures: Vec<WitnessCosignature>,
}
struct CheckpointBodySeed<'a>(&'a ErrorSlot);
impl_seq_seed!(
  CheckpointBodySeed<'_> => CheckpointBody,
  expecting: "checkpoint body",
  de: |s, d| d.deserialize_struct("CheckpointBody", &["origin", "entry_count", "head_hash", "merkle_root"], s),
  visit_seq: |s, seq| {
    let origin = seq
      .next_element_seed(bounded_str_seed(MAX_LEDGER_ORIGIN_BYTES, "ledger checkpoint origin bytes", Some("ledger checkpoint origin cannot be empty"), Some(s.0)))?
      .ok_or_else(|| de::Error::invalid_length(0, &s))?;
    let entry_count: u64 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(1, &s))?;
    let head_hash: Blake3Hash = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(2, &s))?;
    let merkle_root: Blake3Hash = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(3, &s))?;
    Ok(CheckpointBody { origin, entry_count, head_hash, merkle_root })
  }
);
#[derive(Clone, Copy)]
struct WitnessCosignatureSeed<'a>(&'a ErrorSlot);
impl_seq_seed!(
  WitnessCosignatureSeed<'_> => WitnessCosignature,
  expecting: "witness cosignature",
  de: |s, d| d.deserialize_struct("WitnessCosignature", &["signer_name", "key_hash", "timestamp", "signature"], s),
  visit_seq: |s, seq| {
    let signer_name = seq
      .next_element_seed(bounded_str_seed(MAX_C2SP_SIGNER_NAME_BYTES, "C2SP signer name bytes", Some("C2SP signer name cannot be empty"), Some(s.0)))?
      .ok_or_else(|| de::Error::invalid_length(0, &s))?;
    slot_check(Some(s.0), validate_c2sp_signer_name(&signer_name))?;
    let key_hash: [u8; C2SP_KEY_HASH_LEN] = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(1, &s))?;
    let timestamp: u64 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(2, &s))?;
    let signature = seq.next_element_seed(MlDsa65Signature::de_seed(Some(s.0)))?.ok_or_else(|| de::Error::invalid_length(3, &s))?;
    Ok(WitnessCosignature { signer_name, key_hash, timestamp, signature })
  }
);
#[derive(Debug, Clone)]
pub struct LedgerCheckpoint {
  pub version: u16,
  pub origin: String,
  pub entry_count: u64,
  pub head_hash: Blake3Hash,
  pub merkle_root: Blake3Hash,
  pub key_id: Blake3Hash,
  pub signature: MlDsa65Signature,
  primary_signer_name: Option<String>,
  candidate_signatures: Vec<(String, MlDsa65Signature)>,
  cosignatures: Vec<WitnessCosignature>,
  has_unverified_cosignatures: bool,
}
impl PartialEq for LedgerCheckpoint {
  fn eq(&self, o: &Self) -> bool {
    (self.version, &self.origin, self.entry_count, self.head_hash, self.merkle_root, self.key_id, &self.signature, &self.cosignatures)
      == (o.version, &o.origin, o.entry_count, o.head_hash, o.merkle_root, o.key_id, &o.signature, &o.cosignatures)
  }
}
impl Eq for LedgerCheckpoint {}
impl Serialize for LedgerCheckpoint {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Wire<'a> {
      version: u16,
      key_id: &'a Blake3Hash,
      body: CheckpointBody<&'a str>,
      signature: &'a MlDsa65Signature,
      cosignatures: &'a [WitnessCosignature],
    }
    self.ensure_normalized().map_err(serde::ser::Error::custom)?;
    check_limit(self.cosignatures.len(), MAX_C2SP_WITNESS_COSIGNATURES, "C2SP witness cosignatures").map_err(serde::ser::Error::custom)?;
    Wire {
      version: self.version,
      key_id: &self.key_id,
      body: CheckpointBody { origin: self.origin.as_str(), entry_count: self.entry_count, head_hash: self.head_hash, merkle_root: self.merkle_root },
      signature: &self.signature,
      cosignatures: &self.cosignatures,
    }
    .serialize(s)
  }
}
impl<'de> Deserialize<'de> for LedgerCheckpoint {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    let w = LedgerCheckpointWire::deserialize(d)?;
    validate_origin_len(w.body.origin.len()).map_err(de::Error::custom)?;
    Ok(Self::from_env(SignedEnvelope { version: w.version, key_id: w.key_id, body: w.body, signature: w.signature }, w.cosignatures))
  }
}
impl LedgerCheckpoint {
  pub fn signing_payload_with_merkle_root(v: u16, origin: &str, n: u64, head: &Blake3Hash, merkle_root: &Blake3Hash, key_id: &Blake3Hash) -> Blake3Hash {
    let mut h = StackBlake3Hasher::<448>::new();
    [LEDGER_CHECKPOINT_DOMAIN, &v.to_le_bytes(), &n.to_le_bytes(), head.as_bytes(), merkle_root.as_bytes(), key_id.as_bytes()].into_iter().for_each(|p| h.update(p));
    h.update_len_prefixed(origin.as_bytes());
    h.finalize()
  }
  fn from_env(
    SignedEnvelope { version, key_id, body: CheckpointBody { origin, entry_count, head_hash, merkle_root }, signature }: SignedEnvelope<CheckpointBody>, cosignatures: Vec<WitnessCosignature>,
  ) -> Self {
    Self { version, origin, entry_count, head_hash, merkle_root, key_id, signature, primary_signer_name: None, candidate_signatures: Vec::new(), cosignatures, has_unverified_cosignatures: false }
  }
  fn ensure_normalized(&self) -> Result<(), IntegrityError> {
    let err = |what| ser_err(format!("cannot serialize unnormalized ledger checkpoint with {what}; call verify_and_normalize first"));
    self.candidate_signatures.is_empty().then_some(()).ok_or_else(|| err("unresolved candidate signatures"))?;
    (!self.has_unverified_cosignatures).then_some(()).ok_or_else(|| err("unverified witness cosignatures"))
  }
  pub fn cosignatures(&self) -> &[WitnessCosignature] {
    &self.cosignatures
  }
  pub fn clear_cosignatures(&mut self) {
    self.cosignatures.clear();
    self.has_unverified_cosignatures = false;
  }
  pub fn add_cosignature(&mut self, cosig: WitnessCosignature) -> Result<(), IntegrityError> {
    validate_c2sp_signer_name(&cosig.signer_name)?;
    check_limit(self.cosignatures.len() + 1, MAX_C2SP_WITNESS_COSIGNATURES, "C2SP witness cosignatures")?;
    self.cosignatures.push(cosig);
    Ok(())
  }
  fn cosign_with(&mut self, sk: &MlDsa65SecretKey, signer_name: impl Into<String>, timestamp: u64, deterministic: bool) -> Result<&WitnessCosignature, IntegrityError> {
    let cosig = WitnessCosignature::sign_with(sk, signer_name, timestamp, self, deterministic)?;
    self.add_cosignature(cosig)?;
    Ok(&self.cosignatures[self.cosignatures.len() - 1])
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn cosign(&mut self, sk: &MlDsa65SecretKey, signer_name: impl Into<String>, timestamp: u64) -> Result<&WitnessCosignature, IntegrityError> {
    self.cosign_with(sk, signer_name, timestamp, false)
  }
  pub fn cosign_deterministic(&mut self, sk: &MlDsa65SecretKey, signer_name: impl Into<String>, timestamp: u64) -> Result<&WitnessCosignature, IntegrityError> {
    self.cosign_with(sk, signer_name, timestamp, true)
  }
  fn check_origin(&self, expected_origin: &str) -> Result<(), IntegrityError> {
    validate_origin_len(expected_origin.len())?;
    (self.origin == expected_origin).then_some(()).ok_or_else(|| IntegrityError::OriginMismatch { expected: expected_origin.to_owned(), actual: self.origin.clone() })
  }
  pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
    self.ensure_normalized()?;
    validate_origin_len(self.origin.len())?;
    let mut buf = Vec::with_capacity((3500 + self.cosignatures.len().saturating_mul(3400)).min(DEFAULT_MAX_POSTCARD_BYTES));
    encode_postcard_into_bounded(self, &mut buf, DEFAULT_MAX_POSTCARD_BYTES).map_err(|e| map_decode_err(e, "postcard bytes", LEDGER_CHECKPOINT_LABEL))?;
    Ok(buf)
  }
  pub fn sidecar_path_for(p: &Path) -> PathBuf {
    crate::sidecar_path_for(p, "sig")
  }
  pub fn from_postcard(bytes: &[u8]) -> Result<Self, IntegrityError> {
    check_limit(bytes.len(), DEFAULT_MAX_POSTCARD_BYTES, "postcard bytes")?;
    let err = ErrorSlot::default();
    let env_seed = SignedEnvelope::de_seed(LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL, &err, CheckpointBodySeed(&err));
    let (env, rem) = decode_postcard_canonical_seed_prefix(env_seed, bytes, DEFAULT_MAX_POSTCARD_DEPTH, "postcard bytes", LEDGER_CHECKPOINT_LABEL, &err)?;
    let cosigs = if rem.is_empty() {
      Vec::new()
    } else {
      let cosigs_seed = bounded_seq_seed(MAX_C2SP_WITNESS_COSIGNATURES, "C2SP witness cosignatures", Some(&err), WitnessCosignatureSeed(&err));
      decode_postcard_canonical_seed_with_limits(cosigs_seed, rem, rem.len(), DEFAULT_MAX_POSTCARD_DEPTH, "postcard bytes", LEDGER_CHECKPOINT_LABEL, &err)?
    };
    Ok(Self::from_env(env, cosigs))
  }
  fn write_c2sp_body(&self, out: &mut String) -> Result<(), IntegrityError> {
    validate_c2sp_origin(&self.origin)?;
    check_version(self.version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL)?;
    let (r, h, k) = (encode_b64_32_arr(self.merkle_root.as_bytes()), encode_hex_lower_stack::<32, 64>(self.head_hash.as_bytes()), encode_hex_lower_stack::<32, 64>(self.key_id.as_bytes()));
    let (rs, hs, ks) = (core::str::from_utf8(&r).unwrap_or(""), core::str::from_utf8(&h).unwrap_or(""), core::str::from_utf8(&k).unwrap_or(""));
    let _ = write!(out, "{}\n{}\n{}\n{C2SP_EXT_PREFIX}v={} head={} key={}\n", self.origin, self.entry_count, rs, self.version, hs, ks);
    Ok(())
  }
  pub fn to_c2sp_body(&self) -> Result<String, IntegrityError> {
    let mut out = String::with_capacity(self.origin.len() + 216);
    self.write_c2sp_body(&mut out)?;
    Ok(out)
  }
  #[cfg(feature = "c2sp")]
  fn write_primary_c2sp_sig_line(&self, out: &mut String, signer_name: &str) -> Result<(), IntegrityError> {
    let mut raw_sig = [0u8; C2SP_KEY_HASH_LEN + ML_DSA_65_SIGNATURE_LEN];
    raw_sig[..C2SP_KEY_HASH_LEN].copy_from_slice(&self.key_id.as_bytes()[..C2SP_KEY_HASH_LEN]);
    raw_sig[C2SP_KEY_HASH_LEN..].copy_from_slice(self.signature.as_slice());
    write_c2sp_sig_line(out, signer_name, &raw_sig)
  }
  #[cfg(feature = "c2sp")]
  pub(in crate::transparency) fn to_c2sp_note_with_body_and_cosig_line(&self, body: &str, signer_name: &str, cosig_line: &str) -> Result<String, IntegrityError> {
    self.ensure_normalized()?;
    validate_c2sp_signer_name(signer_name)?;
    let mut note = String::with_capacity((body.len() + 1 + signer_name.len() + 4500 + cosig_line.len()).min(DEFAULT_MAX_POSTCARD_BYTES));
    note.push_str(body);
    note.push('\n');
    self.write_primary_c2sp_sig_line(&mut note, signer_name)?;
    note.push_str(cosig_line);
    check_limit(note.len(), DEFAULT_MAX_POSTCARD_BYTES, "C2SP signed note bytes")?;
    Ok(note)
  }
  #[cfg(feature = "c2sp")]
  pub fn to_c2sp_note(&self, signer_name: &str) -> Result<String, IntegrityError> {
    self.ensure_normalized()?;
    validate_c2sp_signer_name(signer_name)?;
    let mut note = String::with_capacity((self.origin.len() + signer_name.len() + 4700 + self.cosignatures.len().saturating_mul(4500)).min(DEFAULT_MAX_POSTCARD_BYTES));
    self.write_c2sp_body(&mut note)?;
    note.push('\n');
    self.write_primary_c2sp_sig_line(&mut note, signer_name)?;
    self.cosignatures.iter().try_for_each(|c| c.write_c2sp_signature_line(&mut note))?;
    check_limit(note.len(), DEFAULT_MAX_POSTCARD_BYTES, "C2SP signed note bytes")?;
    Ok(note)
  }
  #[cfg(feature = "c2sp")]
  pub fn from_c2sp_note(text: &str) -> Result<Self, IntegrityError> {
    check_limit(text.len(), DEFAULT_MAX_POSTCARD_BYTES, "C2SP signed note bytes")?;
    (!text.as_bytes().contains(&b'\r')).then_some(()).ok_or_else(|| ser_err("C2SP signed note must use LF line endings"))?;
    let (body, sig_block) = text.split_once("\n\n").ok_or_else(|| ser_err("C2SP signed note missing blank-line separator"))?;
    let mut lines = body.split('\n');
    let mut next_line = |what| lines.next().ok_or_else(|| ser_err(format!("C2SP checkpoint missing {what} line")));
    let origin = next_line("origin")?;
    validate_c2sp_origin(origin)?;
    let (entry_count, merkle_root) = (parse_canonical_u64(next_line("tree size")?, "tree size")?, decode_b64_hash(next_line("root hash")?, "C2SP root hash")?);
    let mut ext: Option<(u16, Blake3Hash, Blake3Hash)> = None;
    for line in lines {
      (!line.is_empty()).then_some(()).ok_or_else(|| ser_err("C2SP checkpoint body must not contain empty lines"))?;
      let rest = line.strip_prefix(C2SP_EXT_PREFIX).ok_or_else(|| ser_err("unexpected unauthenticated C2SP checkpoint extension line"))?;
      ext.replace(parse_c2sp_ext_line(rest)?).is_none().then_some(()).ok_or_else(|| ser_err("duplicate C2SP cordis extension line"))?;
    }
    let (version, head_hash, key_id) = ext.ok_or_else(|| ser_err("C2SP checkpoint missing cordis extension line"))?;
    let sig_block = sig_block.strip_suffix('\n').ok_or_else(|| ser_err("C2SP signed note signature block must end with newline"))?;
    (!sig_block.is_empty()).then_some(()).ok_or_else(|| ser_err("C2SP signed note has empty signature block"))?;
    let (expected_kh, mut cands, mut cosigs, mut first_err) =
      (&key_id.as_bytes()[..C2SP_KEY_HASH_LEN], Vec::<(String, MlDsa65Signature)>::new(), Vec::<WitnessCosignature>::new(), None::<IntegrityError>);
    let (mut stack_buf, mut heap_buf) = ([0u8; C2SP_COSIG_PAYLOAD_LEN + 3], Vec::new());
    for (idx, sig_line) in sig_block.split('\n').enumerate() {
      check_limit(idx + 1, MAX_C2SP_SIGNATURE_LINES, "C2SP signature lines")?;
      let rest = sig_line.strip_prefix(C2SP_SIG_PREFIX).ok_or_else(|| ser_err("C2SP signature line missing em-dash prefix"))?;
      let (signer_name, sig_b64) = rest.split_once(' ').ok_or_else(|| ser_err("C2SP signature line missing space after signer name"))?;
      validate_c2sp_signer_name(signer_name)?;
      (!sig_b64.is_empty()).then_some(()).ok_or_else(|| ser_err("C2SP signature line missing base64 payload"))?;
      let dec = decode_b64_into(sig_b64, &mut stack_buf, &mut heap_buf, "C2SP signature")?;
      (dec.len() >= C2SP_KEY_HASH_LEN).then_some(()).ok_or_else(|| ser_err("C2SP signature payload truncated before 4-byte key hash"))?;
      if dec.len() == C2SP_COSIG_PAYLOAD_LEN {
        check_limit(cosigs.len() + 1, MAX_C2SP_WITNESS_COSIGNATURES, "C2SP witness cosignatures")?;
        let timestamp = u64::from_be_bytes([dec[4], dec[5], dec[6], dec[7], dec[8], dec[9], dec[10], dec[11]]);
        let signature = MlDsa65Signature::try_from_slice(&dec[C2SP_KEY_HASH_LEN + WITNESS_TIMESTAMP_LEN..])?;
        cosigs.push(WitnessCosignature { signer_name: signer_name.to_owned(), key_hash: [dec[0], dec[1], dec[2], dec[3]], timestamp, signature });
      } else if &dec[..C2SP_KEY_HASH_LEN] == expected_kh {
        match MlDsa65Signature::try_from_slice(&dec[C2SP_KEY_HASH_LEN..]) {
          Ok(sig) if !cands.iter().any(|(n, ex)| n == signer_name && ex == &sig) => {
            (check_limit(cands.len() + 1, MAX_C2SP_CANDIDATE_SIGNATURES, "C2SP candidate signatures")?, cands.push((signer_name.to_owned(), sig))).0
          }
          Ok(_) => {}
          Err(err) => _ = first_err.get_or_insert(err),
        }
      }
    }
    let mut iter = cands.into_iter();
    let (signer_name, signature) = iter.next().ok_or_else(|| first_err.unwrap_or_else(|| ser_err("C2SP signed note missing signature matching checkpoint key_id")))?;
    let mut cp = Self::from_env(SignedEnvelope { version, key_id, body: CheckpointBody { origin: origin.to_owned(), entry_count, head_hash, merkle_root }, signature }, cosigs);
    (cp.primary_signer_name, cp.candidate_signatures, cp.has_unverified_cosignatures) = (Some(signer_name), iter.collect(), !cp.cosignatures.is_empty());
    Ok(cp)
  }
  pub fn verify_and_normalize(&mut self, policy: &VerifyPolicy<'_>) -> Result<(), IntegrityError> {
    let pk = self.resolve_verified_key(policy)?;
    let (matched_idx, verified_cosigs) = (self.find_verified_signature_index(pk, policy)?, self.collect_verified_witness_indices(policy)?);
    matched_idx.into_iter().for_each(|i| self.signature = self.candidate_signatures.swap_remove(i).1);
    (self.primary_signer_name, self.has_unverified_cosignatures) = (None, false);
    self.candidate_signatures.clear();
    let (mut keep, mut idx) = (verified_cosigs.into_iter().peekable(), 0usize);
    self.cosignatures.retain(|_| (keep.next_if_eq(&idx).is_some(), idx += 1).0);
    Ok(())
  }
  #[cfg(feature = "c2sp")]
  pub fn from_c2sp_note_verified(text: &str, policy: &VerifyPolicy<'_>) -> Result<Self, IntegrityError> {
    let mut cp = Self::from_c2sp_note(text)?;
    cp.verify_and_normalize(policy)?;
    Ok(cp)
  }
  fn resolve_verified_key<'a>(&self, policy: &VerifyPolicy<'a>) -> Result<&'a MlDsa65PublicKey, IntegrityError> {
    check_version(self.version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL)?;
    self.check_origin(policy.origin)?;
    policy.resolve_key(&self.key_id)
  }
  fn find_verified_signature_index(&self, pk: &MlDsa65PublicKey, policy: &VerifyPolicy<'_>) -> Result<Option<usize>, IntegrityError> {
    validate_origin_len(self.origin.len())?;
    let expected = policy.expected_signer_name();
    let digest = Self::signing_payload_with_merkle_root(self.version, &self.origin, self.entry_count, &self.head_hash, &self.merkle_root, &self.key_id);
    let false = (self.primary_signer_name.as_deref().is_none_or(|n| n == expected) && pk.verify_strict(digest.as_bytes(), &self.signature, LEDGER_CHECKPOINT_CONTEXT).is_ok()) else {
      return Ok(None);
    };
    self.candidate_signatures.iter().position(|(n, s)| n == expected && pk.verify_strict(digest.as_bytes(), s, LEDGER_CHECKPOINT_CONTEXT).is_ok()).map(Some).ok_or(IntegrityError::VerificationFailed)
  }
  fn collect_verified_witness_indices(&self, policy: &VerifyPolicy<'_>) -> Result<Vec<usize>, IntegrityError> {
    let ws = policy.witness_store.or(if let VerifyKey::TrustStore(s) = policy.key { Some(s) } else { None });
    let Some(store) = ws.filter(|_| !self.cosignatures.is_empty()) else { return if policy.min_witnesses == 0 { Ok(Vec::new()) } else { Err(IntegrityError::VerificationFailed) } };
    let (now, body, mut seen, mut retained, mut first_err) = (policy.resolve_now()?, self.to_c2sp_body()?, FxHashSet::<Blake3Hash>::default(), Vec::new(), None::<IntegrityError>);
    for (idx, c) in self.cosignatures.iter().enumerate().filter(|(_, c)| validate_c2sp_signer_name(&c.signer_name).is_ok()) {
      let skew_ok = policy.max_witness_past_skew_secs.is_none_or(|m| c.timestamp >= now.saturating_sub(m)) && policy.max_witness_future_skew_secs.is_none_or(|m| c.timestamp <= now.saturating_add(m));
      for kid in store.key_ids_by_prefix(c.key_hash) {
        let Ok(pk) = store.resolve_key_for_role_at(kid, KeyRoles::WITNESS, now).map_err(|e| _ = first_err.get_or_insert(e)) else { continue };
        if skew_ok && store.signer_name(kid).is_none_or(|e| c.signer_name == e) && c.verify_body(pk, &body).is_ok() {
          seen.insert(*kid).then(|| retained.push(idx));
          break;
        }
      }
    }
    if retained.len() >= policy.min_witnesses { Ok(retained) } else { Err(first_err.unwrap_or(IntegrityError::VerificationFailed)) }
  }
  fn verify_sigs(&self, pk: &MlDsa65PublicKey, policy: &VerifyPolicy<'_>) -> Result<(), IntegrityError> {
    self.find_verified_signature_index(pk, policy)?;
    if policy.min_witnesses == 0 { Ok(()) } else { self.collect_verified_witness_indices(policy).map(|_| ()) }
  }
  pub fn verify(&self, policy: &VerifyPolicy<'_>) -> Result<(), IntegrityError> {
    self.verify_sigs(self.resolve_verified_key(policy)?, policy)
  }
  fn verify_sigs_with_witness_timestamps(&self, pk: &MlDsa65PublicKey, policy: &VerifyPolicy<'_>) -> Result<Vec<u64>, IntegrityError> {
    self.find_verified_signature_index(pk, policy)?;
    let indices = self.collect_verified_witness_indices(policy)?;
    let mut timestamps: Vec<u64> = indices.into_iter().map(|i| self.cosignatures[i].timestamp).collect();
    timestamps.sort_unstable();
    Ok(timestamps)
  }
  /// Verifies the checkpoint signature and witness cosignatures under `policy`, returning
  /// the sorted Unix timestamps of all verified witness cosignatures.
  pub fn verify_with_witness_timestamps(&self, policy: &VerifyPolicy<'_>) -> Result<Vec<u64>, IntegrityError> {
    self.verify_sigs_with_witness_timestamps(self.resolve_verified_key(policy)?, policy)
  }
  pub fn verify_inclusion(&self, proof: &MerkleInclusionProof, entry_hash: &Blake3Hash) -> Result<(), IntegrityError> {
    (proof.tree_size == self.entry_count).then_some(()).ok_or(IntegrityError::SequenceMismatch { index: 0, expected: self.entry_count, actual: proof.tree_size })?;
    proof.verify_inclusion(entry_hash, &self.merkle_root)
  }
  pub fn verify_consistency_from(&self, earlier: &Self, proof: &MerkleConsistencyProof) -> Result<(), IntegrityError> {
    (self.origin == earlier.origin).then_some(()).ok_or_else(|| IntegrityError::OriginMismatch { expected: earlier.origin.clone(), actual: self.origin.clone() })?;
    (proof.old_size == earlier.entry_count).then_some(()).ok_or(IntegrityError::SequenceMismatch { index: 0, expected: earlier.entry_count, actual: proof.old_size })?;
    (proof.new_size == self.entry_count).then_some(()).ok_or(IntegrityError::SequenceMismatch { index: 0, expected: self.entry_count, actual: proof.new_size })?;
    proof.verify_consistency(&earlier.merkle_root, &self.merkle_root)
  }
}
impl IntegrityLedger {
  fn build_cp(&self, sk: &MlDsa65SecretKey, origin: &str, deterministic: bool) -> Result<LedgerCheckpoint, IntegrityError> {
    validate_origin_len(origin.len())?;
    self.ensure_verified()?;
    let body = CheckpointBody { origin: origin.to_owned(), entry_count: self.total_count(), head_hash: self.head(), merkle_root: self.merkle_root() };
    let digest = |v, k: &Blake3Hash, b: &CheckpointBody| LedgerCheckpoint::signing_payload_with_merkle_root(v, &b.origin, b.entry_count, &b.head_hash, &b.merkle_root, k);
    SignedEnvelope::sign_with(sk, LEDGER_CHECKPOINT_VERSION, body, digest, LEDGER_CHECKPOINT_CONTEXT, deterministic).map(|env| LedgerCheckpoint::from_env(env, Vec::new()))
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn sign_checkpoint(&self, sk: &MlDsa65SecretKey) -> Result<LedgerCheckpoint, IntegrityError> {
    self.build_cp(sk, DEFAULT_LEDGER_ORIGIN, false)
  }
  pub fn sign_checkpoint_deterministic(&self, sk: &MlDsa65SecretKey) -> Result<LedgerCheckpoint, IntegrityError> {
    self.build_cp(sk, DEFAULT_LEDGER_ORIGIN, true)
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn sign_checkpoint_for_origin(&self, sk: &MlDsa65SecretKey, origin: &str) -> Result<LedgerCheckpoint, IntegrityError> {
    self.build_cp(sk, origin, false)
  }
  pub fn sign_checkpoint_for_origin_deterministic(&self, sk: &MlDsa65SecretKey, origin: &str) -> Result<LedgerCheckpoint, IntegrityError> {
    self.build_cp(sk, origin, true)
  }
  fn verify_checkpoint_binding<'a>(&self, cp: &LedgerCheckpoint, policy: &VerifyPolicy<'a>) -> Result<&'a MlDsa65PublicKey, IntegrityError> {
    check_version(cp.version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL)?;
    cp.check_origin(policy.origin)?;
    (cp.entry_count == self.total_count()).then_some(()).ok_or(IntegrityError::SequenceMismatch { index: self.len(), expected: cp.entry_count, actual: self.total_count() })?;
    check_digest("ledger checkpoint head", cp.head_hash, self.head())?;
    check_digest("ledger checkpoint merkle root", cp.merkle_root, self.merkle_root())?;
    let pk = policy.resolve_key(&cp.key_id)?;
    self.ensure_verified()?;
    Ok(pk)
  }
  pub fn verify_checkpoint(&self, cp: &LedgerCheckpoint, policy: &VerifyPolicy<'_>) -> Result<(), IntegrityError> {
    let pk = self.verify_checkpoint_binding(cp, policy)?;
    cp.verify_sigs(pk, policy)
  }
  /// Verifies ledger binding, primary checkpoint signature, and witness cosignatures in a single
  /// pass under `policy`, returning the sorted Unix timestamps of all verified witness cosignatures.
  pub fn verify_checkpoint_with_witness_timestamps(&self, cp: &LedgerCheckpoint, policy: &VerifyPolicy<'_>) -> Result<Vec<u64>, IntegrityError> {
    let pk = self.verify_checkpoint_binding(cp, policy)?;
    cp.verify_sigs_with_witness_timestamps(pk, policy)
  }
  fn verify_prefix_with_root(&self, cp: &LedgerCheckpoint) -> Result<(), IntegrityError> {
    self.verify_prefix(cp.entry_count, &cp.head_hash)?;
    let actual_root = self.try_merkle_root_at(cp.entry_count)?.ok_or(IntegrityError::SequenceMismatch { index: 0, expected: cp.entry_count, actual: self.evicted_count() })?;
    check_digest("ledger checkpoint merkle root", cp.merkle_root, actual_root)
  }
  pub fn verify_extends_checkpoint(&self, earlier: &LedgerCheckpoint, policy: &VerifyPolicy<'_>) -> Result<(), IntegrityError> {
    let pk = earlier.resolve_verified_key(policy)?;
    self.verify_prefix_with_root(earlier)?;
    earlier.verify_sigs(pk, policy)
  }
  pub fn verify_checkpoint_continuity(&self, earlier: &LedgerCheckpoint, newer: &LedgerCheckpoint, policy: &VerifyPolicy<'_>) -> Result<(), IntegrityError> {
    let (earlier_pk, newer_pk) = (earlier.resolve_verified_key(policy)?, newer.resolve_verified_key(policy)?);
    (newer.entry_count >= earlier.entry_count).then_some(()).ok_or(IntegrityError::SequenceMismatch { index: self.len(), expected: earlier.entry_count, actual: newer.entry_count })?;
    let same = newer.entry_count != earlier.entry_count || (newer.head_hash == earlier.head_hash && newer.merkle_root == earlier.merkle_root);
    same.then_some(()).ok_or_else(|| IntegrityError::DigestMismatch { label: "ledger checkpoint continuity".into(), expected: earlier.head_hash, actual: newer.head_hash })?;
    self.verify_prefix_with_root(earlier)?;
    self.verify_prefix_with_root(newer)?;
    earlier.verify_sigs(earlier_pk, policy)?;
    newer.verify_sigs(newer_pk, policy)
  }
}
