use crate::ascii::fmt_u64;
use crate::codec::{DEFAULT_MAX_POSTCARD_BYTES, encode_hex_lower_32, encode_postcard_into_bounded};
use crate::envelope::{SignedEnvelope, decode_signed_envelope_wire_prefix};
use crate::error::{IntegrityError, check_bounded_str, check_digest, check_limit, check_version, de_bounded_seq, de_bounded_str, map_decode_err, ser_err};
use crate::fxhash::FxHashSet;
#[cfg(feature = "c2sp")]
use crate::hash::BLAKE3_HASH_LEN;
use crate::hash::{Blake3Hash, StackBlake3Hasher};
use crate::ledger::IntegrityLedger;
use crate::merkle::{MerkleConsistencyProof, MerkleInclusionProof};
use crate::pqc::{ML_DSA_65_SIGNATURE_LEN, MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature, current_unix_secs, sign_bytes};
#[cfg(feature = "c2sp")]
pub(crate) use crate::trust_store::validate_c2sp_signer_name;
#[cfg(not(feature = "c2sp"))]
use crate::trust_store::validate_c2sp_signer_name;
use crate::trust_store::{KeyRoles, MAX_C2SP_SIGNER_NAME_BYTES, TrustStore};
#[cfg(feature = "c2sp")]
use base64::Engine as _;
#[cfg(feature = "c2sp")]
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::ser::SerializeStruct;
use serde::{Deserialize, Serialize};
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
const C2SP_SIG_PREFIX: &str = "\u{2014} ";
#[cfg(feature = "c2sp")]
const WITNESS_TIMESTAMP_LEN: usize = 8;
#[cfg(feature = "c2sp")]
const C2SP_COSIG_PAYLOAD_LEN: usize = C2SP_KEY_HASH_LEN + WITNESS_TIMESTAMP_LEN + ML_DSA_65_SIGNATURE_LEN;
#[cfg(feature = "c2sp")]
const MAX_C2SP_CANDIDATE_SIGNATURES: usize = 16;
#[cfg(feature = "c2sp")]
const MAX_C2SP_SIGNATURE_LINES: usize = 64;
fn encode_b64_32_arr(bytes: &[u8; 32]) -> [u8; 44] {
  const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  let (mut out, (chunks, rem)) = ([0u8; 44], bytes.as_chunks::<3>());
  for (dst, &[a, b, c]) in out.as_chunks_mut::<4>().0.iter_mut().zip(chunks) {
    let n = (u32::from(a) << 16) | (u32::from(b) << 8) | u32::from(c);
    *dst = [ALPHABET[((n >> 18) & 63) as usize], ALPHABET[((n >> 12) & 63) as usize], ALPHABET[((n >> 6) & 63) as usize], ALPHABET[(n & 63) as usize]];
  }
  let (a, b) = (rem[0], rem[1]);
  (out[40], out[41], out[42], out[43]) = (ALPHABET[(a >> 2) as usize], ALPHABET[(((a & 3) << 4) | (b >> 4)) as usize], ALPHABET[((b & 15) << 2) as usize], b'=');
  out
}
#[cfg(feature = "c2sp")]
pub(crate) fn decode_b64_hash(s: &str, err_label: &str) -> Result<Blake3Hash, IntegrityError> {
  let mut buf = [0u8; BLAKE3_HASH_LEN + 3];
  match BASE64_STANDARD.decode_slice(s, &mut buf) {
    Ok(n) => Blake3Hash::try_from_slice(&buf[..n]),
    Err(base64::DecodeSliceError::DecodeError(e)) => Err(ser_err(format!("invalid {err_label} base64: {e}"))),
    Err(base64::DecodeSliceError::OutputSliceTooSmall) => Blake3Hash::try_from_slice(&BASE64_STANDARD.decode(s).map_err(|e| ser_err(format!("invalid {err_label} base64: {e}")))?),
  }
}
fn push_ascii(out: &mut String, bytes: &[u8]) {
  if let Ok(s) = core::str::from_utf8(bytes) {
    out.push_str(s);
  }
}
fn de_bounded_signer_name<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
  let s = de_bounded_str(d, MAX_C2SP_SIGNER_NAME_BYTES, "C2SP signer name bytes", Some("C2SP signer name cannot be empty"))?;
  validate_c2sp_signer_name(&s).map_err(serde::de::Error::custom)?;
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
    validate_c2sp_signer_name(&self.signer_name).map_err(serde::ser::Error::custom)?;
    let mut st = s.serialize_struct("WitnessCosignature", 4)?;
    st.serialize_field("signer_name", &self.signer_name)?;
    st.serialize_field("key_hash", &self.key_hash)?;
    st.serialize_field("timestamp", &self.timestamp)?;
    st.serialize_field("signature", &self.signature)?;
    st.end()
  }
}
impl WitnessCosignature {
  pub fn signing_message(timestamp: u64, checkpoint_body: &str) -> String {
    let mut num = [0u8; 20];
    let ts = fmt_u64(timestamp, &mut num);
    let mut out = String::with_capacity(21 + ts.len() + checkpoint_body.len());
    [b"cosignature/v1\ntime ".as_slice(), ts, b"\n", checkpoint_body.as_bytes()].into_iter().for_each(|p| push_ascii(&mut out, p));
    out
  }
  pub(crate) fn sign_with(sk: &MlDsa65SecretKey, signer_name: impl Into<String>, timestamp: u64, checkpoint: &LedgerCheckpoint, deterministic: bool) -> Result<Self, IntegrityError> {
    let signer_name = signer_name.into();
    validate_c2sp_signer_name(&signer_name)?;
    let msg = Self::signing_message(timestamp, &checkpoint.to_c2sp_body()?);
    let (signature, id) = (sign_bytes(sk, msg.as_bytes(), WITNESS_COSIGNATURE_CONTEXT, deterministic)?, sk.key_id());
    let [b0, b1, b2, b3, ..] = *id.as_bytes();
    Ok(Self { signer_name, key_hash: [b0, b1, b2, b3], timestamp, signature })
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
  fn write_c2sp_signature_line(&self, out: &mut String, raw_cosig: &mut [u8; C2SP_COSIG_PAYLOAD_LEN]) -> Result<(), IntegrityError> {
    validate_c2sp_signer_name(&self.signer_name)?;
    raw_cosig[..C2SP_KEY_HASH_LEN].copy_from_slice(&self.key_hash);
    raw_cosig[C2SP_KEY_HASH_LEN..C2SP_KEY_HASH_LEN + WITNESS_TIMESTAMP_LEN].copy_from_slice(&self.timestamp.to_be_bytes());
    raw_cosig[C2SP_KEY_HASH_LEN + WITNESS_TIMESTAMP_LEN..].copy_from_slice(self.signature.as_slice());
    [C2SP_SIG_PREFIX, &self.signer_name, " "].into_iter().for_each(|s| out.push_str(s));
    BASE64_STANDARD.encode_string(&raw_cosig[..], out);
    out.push('\n');
    Ok(())
  }
  #[cfg(feature = "c2sp")]
  pub fn to_c2sp_signature_line(&self) -> Result<String, IntegrityError> {
    let mut raw_cosig = [0u8; C2SP_COSIG_PAYLOAD_LEN];
    let mut out = String::with_capacity(C2SP_SIG_PREFIX.len() + self.signer_name.len() + 2 + C2SP_COSIG_PAYLOAD_LEN.div_ceil(3) * 4);
    self.write_c2sp_signature_line(&mut out, &mut raw_cosig)?;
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
  fn resolve_now(&self) -> Result<u64, IntegrityError> {
    self.now_unix_secs.map_or_else(|| current_unix_secs("VerifyPolicy::at"), Ok)
  }
  fn resolve_key(&self, key_id: &Blake3Hash) -> Result<&'a MlDsa65PublicKey, IntegrityError> {
    match self.key {
      VerifyKey::PublicKey(pk) => (*key_id == pk.key_id()).then_some(pk).ok_or(IntegrityError::VerificationFailed),
      VerifyKey::TrustStore(store) => store.resolve_key_for_role_at(key_id, KeyRoles::CHECKPOINT, self.resolve_now()?),
    }
  }
  fn expected_signer_name(&self) -> &'a str {
    self.signer_name.unwrap_or(self.origin)
  }
  fn resolved_witness_store(&self) -> Option<&'a TrustStore> {
    self.witness_store.or(if let VerifyKey::TrustStore(s) = self.key { Some(s) } else { None })
  }
}
fn validate_origin_len(len: usize) -> Result<(), IntegrityError> {
  check_bounded_str(len, MAX_LEDGER_ORIGIN_BYTES, "ledger checkpoint origin bytes", Some("ledger checkpoint origin cannot be empty"))
}
pub(crate) fn validate_c2sp_origin(origin: &str) -> Result<(), IntegrityError> {
  validate_origin_len(origin.len())?;
  (!origin.chars().any(|c| c == '\0' || c.is_control() || matches!(c, '\u{0085}' | '\u{2028}' | '\u{2029}')))
    .then_some(())
    .ok_or_else(|| ser_err("C2SP checkpoint origin must not contain NUL, control characters, or line/paragraph separators"))
}
#[cfg(feature = "c2sp")]
pub(crate) fn parse_canonical_u64(s: &str, label: &str) -> Result<u64, IntegrityError> {
  (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s.len() == 1 || !s.starts_with('0'))).then_some(()).ok_or_else(|| ser_err(format!("invalid C2SP {label}: {s:?}")))?;
  s.parse::<u64>().map_err(|e| ser_err(format!("invalid C2SP {label}: {e}")))
}
#[cfg(feature = "c2sp")]
fn parse_c2sp_lower_hash(hex: &str, field: &str) -> Result<Blake3Hash, IntegrityError> {
  hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')).then_some(()).ok_or_else(|| IntegrityError::InvalidHex(format!("C2SP cordis extension {field} must be canonical lowercase hex")))?;
  Blake3Hash::from_hex(hex)
}
#[cfg(feature = "c2sp")]
fn parse_c2sp_ext_line(rest: &str) -> Result<(u16, Blake3Hash, Blake3Hash), IntegrityError> {
  let mut parts = rest.split(' ');
  let ver_str = parts.next().and_then(|s| s.strip_prefix("v=")).ok_or_else(|| ser_err("invalid C2SP cordis extension: missing v="))?;
  let head_hex = parts.next().and_then(|s| s.strip_prefix("head=")).ok_or_else(|| ser_err("invalid C2SP cordis extension: missing head="))?;
  let key_hex = parts.next().and_then(|s| s.strip_prefix("key=")).ok_or_else(|| ser_err("invalid C2SP cordis extension: missing key="))?;
  parts.next().is_none().then_some(()).ok_or_else(|| ser_err("invalid C2SP cordis extension: unexpected trailing field"))?;
  let ver_u64 = parse_canonical_u64(ver_str, "version")?;
  let version = u16::try_from(ver_u64).map_err(|_| ser_err(format!("unsupported {LEDGER_CHECKPOINT_LABEL} version {ver_u64} (expected {LEDGER_CHECKPOINT_VERSION})")))?;
  check_version(version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL)?;
  Ok((version, parse_c2sp_lower_hash(head_hex, "head")?, parse_c2sp_lower_hash(key_hex, "key")?))
}
fn de_bounded_origin<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
  de_bounded_str(d, MAX_LEDGER_ORIGIN_BYTES, "ledger checkpoint origin bytes", Some("ledger checkpoint origin cannot be empty"))
}
#[derive(Serialize, Deserialize)]
struct CheckpointBody {
  #[serde(deserialize_with = "de_bounded_origin")]
  origin: String,
  entry_count: u64,
  head_hash: Blake3Hash,
  merkle_root: Blake3Hash,
}
#[derive(Serialize)]
struct CheckpointBodyRef<'a> {
  origin: &'a str,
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
  #[serde(default, deserialize_with = "de_bounded_cosignatures")]
  cosignatures: Vec<WitnessCosignature>,
}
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
    self.ensure_normalized().map_err(serde::ser::Error::custom)?;
    check_limit(self.cosignatures.len(), MAX_C2SP_WITNESS_COSIGNATURES, "C2SP witness cosignatures").map_err(serde::ser::Error::custom)?;
    let mut st = s.serialize_struct("LedgerCheckpointWire", 5)?;
    st.serialize_field("version", &self.version)?;
    st.serialize_field("key_id", &self.key_id)?;
    st.serialize_field("body", &CheckpointBodyRef { origin: &self.origin, entry_count: self.entry_count, head_hash: self.head_hash, merkle_root: self.merkle_root })?;
    st.serialize_field("signature", &self.signature)?;
    st.serialize_field("cosignatures", &self.cosignatures)?;
    st.end()
  }
}
impl<'de> Deserialize<'de> for LedgerCheckpoint {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    let w = LedgerCheckpointWire::deserialize(d)?;
    Ok(Self::from_envelope_with_cosignatures(SignedEnvelope { version: w.version, key_id: w.key_id, body: w.body, signature: w.signature }, w.cosignatures))
  }
}
impl LedgerCheckpoint {
  pub fn signing_payload_with_merkle_root(v: u16, origin: &str, n: u64, head: &Blake3Hash, merkle_root: &Blake3Hash, key_id: &Blake3Hash) -> Blake3Hash {
    let mut h = StackBlake3Hasher::<448>::new();
    h.update(LEDGER_CHECKPOINT_DOMAIN);
    h.update(&v.to_le_bytes());
    h.update(&n.to_le_bytes());
    h.update(head.as_bytes());
    h.update(merkle_root.as_bytes());
    h.update(key_id.as_bytes());
    h.update_len_prefixed(origin.as_bytes());
    h.finalize()
  }
  fn from_envelope_with_cosignatures(e: SignedEnvelope<CheckpointBody>, cosignatures: Vec<WitnessCosignature>) -> Self {
    let (b, primary_signer_name, candidate_signatures, has_unverified_cosignatures) = (e.body, None, Vec::new(), false);
    Self {
      version: e.version,
      origin: b.origin,
      entry_count: b.entry_count,
      head_hash: b.head_hash,
      merkle_root: b.merkle_root,
      key_id: e.key_id,
      signature: e.signature,
      primary_signer_name,
      candidate_signatures,
      cosignatures,
      has_unverified_cosignatures,
    }
  }
  fn ensure_normalized(&self) -> Result<(), IntegrityError> {
    self
      .candidate_signatures
      .is_empty()
      .then_some(())
      .ok_or_else(|| ser_err("cannot serialize unnormalized ledger checkpoint with unresolved candidate signatures; call verify_and_normalize first"))?;
    (!self.has_unverified_cosignatures).then_some(()).ok_or_else(|| ser_err("cannot serialize unnormalized ledger checkpoint with unverified witness cosignatures; call verify_and_normalize first"))
  }
  pub fn cosignatures(&self) -> &[WitnessCosignature] {
    &self.cosignatures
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
    let (env, mut r) = decode_signed_envelope_wire_prefix(bytes, DEFAULT_MAX_POSTCARD_BYTES, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL, |r| {
      let origin = r.read_bounded_str(MAX_LEDGER_ORIGIN_BYTES, "ledger checkpoint origin bytes", Some("ledger checkpoint origin cannot be empty"))?.to_owned();
      Ok(CheckpointBody { origin, entry_count: r.read_varint_u64()?, head_hash: r.read_hash()?, merkle_root: r.read_hash()? })
    })?;
    if r.remaining().is_empty() {
      return Ok(Self::from_envelope_with_cosignatures(env, Vec::new()));
    }
    let count = r.read_bounded_len(MAX_C2SP_WITNESS_COSIGNATURES, "C2SP witness cosignatures")?;
    let mut cosignatures = Vec::with_capacity(count.min(r.remaining().len() / ML_DSA_65_SIGNATURE_LEN));
    for _ in 0..count {
      let signer_name = r.read_bounded_str(MAX_C2SP_SIGNER_NAME_BYTES, "C2SP signer name bytes", Some("C2SP signer name cannot be empty"))?.to_owned();
      validate_c2sp_signer_name(&signer_name)?;
      let kh = r.read_bytes(C2SP_KEY_HASH_LEN)?;
      let (key_hash, timestamp, signature) = ([kh[0], kh[1], kh[2], kh[3]], r.read_varint_u64()?, MlDsa65Signature::try_from_slice(r.read_fixed_prefixed(ML_DSA_65_SIGNATURE_LEN)?)?);
      cosignatures.push(WitnessCosignature { signer_name, key_hash, timestamp, signature });
    }
    r.finish()?;
    Ok(Self::from_envelope_with_cosignatures(env, cosignatures))
  }
  fn write_c2sp_body(&self, out: &mut String) -> Result<(), IntegrityError> {
    validate_c2sp_origin(&self.origin)?;
    check_version(self.version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL)?;
    let (mut n1, mut n2) = ([0u8; 20], [0u8; 20]);
    let (root_b64, head_hex, key_hex) = (encode_b64_32_arr(self.merkle_root.as_bytes()), encode_hex_lower_32(self.head_hash.as_bytes()), encode_hex_lower_32(self.key_id.as_bytes()));
    let parts: [&[u8]; 14] = [
      self.origin.as_bytes(),
      b"\n",
      fmt_u64(self.entry_count, &mut n1),
      b"\n",
      &root_b64,
      b"\n",
      C2SP_EXT_PREFIX.as_bytes(),
      b"v=",
      fmt_u64(u64::from(self.version), &mut n2),
      b" head=",
      &head_hex,
      b" key=",
      &key_hex,
      b"\n",
    ];
    parts.into_iter().for_each(|p| push_ascii(out, p));
    Ok(())
  }
  pub fn to_c2sp_body(&self) -> Result<String, IntegrityError> {
    let mut out = String::with_capacity(self.origin.len() + 216);
    self.write_c2sp_body(&mut out)?;
    Ok(out)
  }
  #[cfg(feature = "c2sp")]
  pub fn to_c2sp_note(&self, signer_name: &str) -> Result<String, IntegrityError> {
    self.ensure_normalized()?;
    validate_c2sp_signer_name(signer_name)?;
    let mut note = String::with_capacity((self.origin.len() + signer_name.len() + 4700 + self.cosignatures.len().saturating_mul(4500)).min(DEFAULT_MAX_POSTCARD_BYTES));
    self.write_c2sp_body(&mut note)?;
    let mut raw_sig = [0u8; C2SP_KEY_HASH_LEN + ML_DSA_65_SIGNATURE_LEN];
    raw_sig[..C2SP_KEY_HASH_LEN].copy_from_slice(&self.key_id.as_bytes()[..C2SP_KEY_HASH_LEN]);
    raw_sig[C2SP_KEY_HASH_LEN..].copy_from_slice(self.signature.as_slice());
    ["\n", C2SP_SIG_PREFIX, signer_name, " "].into_iter().for_each(|s| note.push_str(s));
    BASE64_STANDARD.encode_string(raw_sig, &mut note);
    note.push('\n');
    if !self.cosignatures.is_empty() {
      let mut raw_cosig = [0u8; C2SP_COSIG_PAYLOAD_LEN];
      self.cosignatures.iter().try_for_each(|c| c.write_c2sp_signature_line(&mut note, &mut raw_cosig))?;
    }
    check_limit(note.len(), DEFAULT_MAX_POSTCARD_BYTES, "C2SP signed note bytes")?;
    Ok(note)
  }
  #[cfg(feature = "c2sp")]
  pub fn from_c2sp_note(text: &str) -> Result<Self, IntegrityError> {
    check_limit(text.len(), DEFAULT_MAX_POSTCARD_BYTES, "C2SP signed note bytes")?;
    (!text.as_bytes().contains(&b'\r')).then_some(()).ok_or_else(|| ser_err("C2SP signed note must use LF line endings"))?;
    let (body, sig_block) = text.split_once("\n\n").ok_or_else(|| ser_err("C2SP signed note missing blank-line separator"))?;
    let mut lines = body.split('\n');
    let origin = lines.next().ok_or_else(|| ser_err("C2SP checkpoint missing origin line"))?;
    validate_c2sp_origin(origin)?;
    let entry_count = parse_canonical_u64(lines.next().ok_or_else(|| ser_err("C2SP checkpoint missing tree size line"))?, "tree size")?;
    let merkle_root = decode_b64_hash(lines.next().ok_or_else(|| ser_err("C2SP checkpoint missing root hash line"))?, "C2SP root hash")?;
    let mut ext: Option<(u16, Blake3Hash, Blake3Hash)> = None;
    for line in lines {
      let rest = (!line.is_empty())
        .then(|| line.strip_prefix(C2SP_EXT_PREFIX))
        .ok_or_else(|| ser_err("C2SP checkpoint body must not contain empty lines"))?
        .ok_or_else(|| ser_err("unexpected unauthenticated C2SP checkpoint extension line"))?;
      ext.is_none().then_some(()).ok_or_else(|| ser_err("duplicate C2SP cordis extension line"))?;
      ext = Some(parse_c2sp_ext_line(rest)?);
    }
    let (version, head_hash, key_id) = ext.ok_or_else(|| ser_err("C2SP checkpoint missing cordis extension line"))?;
    let sig_block = sig_block.strip_suffix('\n').ok_or_else(|| ser_err("C2SP signed note signature block must end with newline"))?;
    (!sig_block.is_empty()).then_some(()).ok_or_else(|| ser_err("C2SP signed note has empty signature block"))?;
    let expected_key_hash = &key_id.as_bytes()[..C2SP_KEY_HASH_LEN];
    let (mut candidates, mut cosignatures, mut first_len_err, mut line_count) = (Vec::<(String, MlDsa65Signature)>::new(), Vec::<WitnessCosignature>::new(), None::<IntegrityError>, 0usize);
    let (mut stack_buf, mut heap_buf) = ([0u8; C2SP_COSIG_PAYLOAD_LEN + 3], Vec::new());
    for sig_line in sig_block.split('\n') {
      line_count += 1;
      check_limit(line_count, MAX_C2SP_SIGNATURE_LINES, "C2SP signature lines")?;
      let rest = sig_line.strip_prefix(C2SP_SIG_PREFIX).ok_or_else(|| ser_err("C2SP signature line missing em-dash prefix"))?;
      let (signer_name, sig_b64) = rest.split_once(' ').ok_or_else(|| ser_err("C2SP signature line missing space after signer name"))?;
      validate_c2sp_signer_name(signer_name)?;
      (!sig_b64.is_empty()).then_some(()).ok_or_else(|| ser_err("C2SP signature line missing base64 payload"))?;
      let decoded: &[u8] = match BASE64_STANDARD.decode_slice(sig_b64, &mut stack_buf) {
        Ok(n) => &stack_buf[..n],
        Err(base64::DecodeSliceError::DecodeError(e)) => return Err(ser_err(format!("invalid C2SP signature base64: {e}"))),
        Err(base64::DecodeSliceError::OutputSliceTooSmall) => {
          heap_buf.clear();
          BASE64_STANDARD.decode_vec(sig_b64, &mut heap_buf).map_err(|e| ser_err(format!("invalid C2SP signature base64: {e}")))?;
          &heap_buf
        }
      };
      (decoded.len() >= C2SP_KEY_HASH_LEN).then_some(()).ok_or_else(|| ser_err("C2SP signature payload truncated before 4-byte key hash"))?;
      if decoded.len() == C2SP_COSIG_PAYLOAD_LEN {
        check_limit(cosignatures.len() + 1, MAX_C2SP_WITNESS_COSIGNATURES, "C2SP witness cosignatures")?;
        let key_hash = [decoded[0], decoded[1], decoded[2], decoded[3]];
        let timestamp = u64::from_be_bytes([decoded[4], decoded[5], decoded[6], decoded[7], decoded[8], decoded[9], decoded[10], decoded[11]]);
        cosignatures.push(WitnessCosignature {
          signer_name: signer_name.to_owned(),
          key_hash,
          timestamp,
          signature: MlDsa65Signature::try_from_slice(&decoded[C2SP_KEY_HASH_LEN + WITNESS_TIMESTAMP_LEN..])?,
        });
      } else if &decoded[..C2SP_KEY_HASH_LEN] == expected_key_hash {
        match MlDsa65Signature::try_from_slice(&decoded[C2SP_KEY_HASH_LEN..]) {
          Ok(sig) if !candidates.iter().any(|(name, existing)| name == signer_name && existing == &sig) => {
            check_limit(candidates.len() + 1, MAX_C2SP_CANDIDATE_SIGNATURES, "C2SP candidate signatures")?;
            candidates.push((signer_name.to_owned(), sig));
          }
          Ok(_) => {}
          Err(err) => _ = first_len_err.get_or_insert(err),
        }
      }
    }
    let mut iter = candidates.into_iter();
    let (signer_name, signature) = iter.next().ok_or_else(|| first_len_err.unwrap_or_else(|| ser_err("C2SP signed note missing signature matching checkpoint key_id")))?;
    let has_unverified_cosignatures = !cosignatures.is_empty();
    let (origin, primary_signer_name, candidate_signatures) = (origin.to_owned(), Some(signer_name), iter.collect());
    Ok(Self { version, origin, entry_count, head_hash, merkle_root, key_id, signature, primary_signer_name, candidate_signatures, cosignatures, has_unverified_cosignatures })
  }
  pub fn verify_and_normalize(&mut self, policy: &VerifyPolicy<'_>) -> Result<(), IntegrityError> {
    let pk = self.resolve_verified_key(policy)?;
    let (matched_idx, verified_cosigs) = (self.find_verified_signature_index(pk, policy)?, self.collect_verified_witness_indices(policy)?);
    matched_idx.into_iter().for_each(|i| self.signature = self.candidate_signatures.swap_remove(i).1);
    (self.primary_signer_name, self.has_unverified_cosignatures) = (None, false);
    self.candidate_signatures.clear();
    if verified_cosigs.len() != self.cosignatures.len() {
      let (mut keep, mut idx) = (verified_cosigs.into_iter().peekable(), 0usize);
      self.cosignatures.retain(|_| {
        let m = keep.next_if_eq(&idx).is_some();
        idx += 1;
        m
      });
    }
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
    let expected_signer = policy.expected_signer_name();
    let digest = Self::signing_payload_with_merkle_root(self.version, &self.origin, self.entry_count, &self.head_hash, &self.merkle_root, &self.key_id);
    if self.primary_signer_name.as_deref().is_none_or(|name| name == expected_signer) && pk.verify_strict(digest.as_bytes(), &self.signature, LEDGER_CHECKPOINT_CONTEXT).is_ok() {
      return Ok(None);
    }
    let cands = &self.candidate_signatures;
    cands.iter().position(|(n, s)| n == expected_signer && pk.verify_strict(digest.as_bytes(), s, LEDGER_CHECKPOINT_CONTEXT).is_ok()).map(Some).ok_or(IntegrityError::VerificationFailed)
  }
  fn collect_verified_witness_indices(&self, policy: &VerifyPolicy<'_>) -> Result<Vec<usize>, IntegrityError> {
    let Some(store) = policy.resolved_witness_store().filter(|_| !self.cosignatures.is_empty()) else {
      return if policy.min_witnesses == 0 { Ok(Vec::new()) } else { Err(IntegrityError::VerificationFailed) };
    };
    let (now, body) = (policy.resolve_now()?, self.to_c2sp_body()?);
    let (mut seen, mut retained, mut first_err) = (FxHashSet::<Blake3Hash>::default(), Vec::new(), None::<IntegrityError>);
    for (idx, cosig) in self.cosignatures.iter().enumerate() {
      if validate_c2sp_signer_name(&cosig.signer_name).is_err() {
        continue;
      }
      for key_id in store.key_ids_by_prefix(cosig.key_hash) {
        let pk = match store.resolve_key_for_role_at(key_id, KeyRoles::WITNESS, now) {
          Ok(pk) => pk,
          Err(err) => {
            first_err.get_or_insert(err);
            continue;
          }
        };
        let ok = policy.max_witness_past_skew_secs.is_none_or(|m| cosig.timestamp >= now.saturating_sub(m))
          && policy.max_witness_future_skew_secs.is_none_or(|m| cosig.timestamp <= now.saturating_add(m))
          && store.signer_name(key_id).is_none_or(|e| cosig.signer_name == e);
        if ok && cosig.verify_body(pk, &body).is_ok() {
          if seen.insert(*key_id) {
            retained.push(idx);
          }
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
    SignedEnvelope::sign_with(sk, LEDGER_CHECKPOINT_VERSION, body, digest, LEDGER_CHECKPOINT_CONTEXT, deterministic).map(|env| LedgerCheckpoint::from_envelope_with_cosignatures(env, Vec::new()))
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
  pub fn verify_checkpoint(&self, cp: &LedgerCheckpoint, policy: &VerifyPolicy<'_>) -> Result<(), IntegrityError> {
    check_version(cp.version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL)?;
    cp.check_origin(policy.origin)?;
    let actual_count = self.total_count();
    (cp.entry_count == actual_count).then_some(()).ok_or(IntegrityError::SequenceMismatch { index: self.len(), expected: cp.entry_count, actual: actual_count })?;
    check_digest("ledger checkpoint head", cp.head_hash, self.head())?;
    check_digest("ledger checkpoint merkle root", cp.merkle_root, self.merkle_root())?;
    let pk = policy.resolve_key(&cp.key_id)?;
    self.ensure_verified()?;
    cp.verify_sigs(pk, policy)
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
