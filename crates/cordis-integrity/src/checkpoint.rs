#[cfg(feature = "c2sp")]
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

#[cfg(feature = "c2sp")]
use base64::Engine as _;
#[cfg(feature = "c2sp")]
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::{Deserialize, Serialize};

use crate::codec::{DEFAULT_MAX_POSTCARD_BYTES, encode_postcard_bounded};
use crate::envelope::{SignedEnvelope, decode_signed_envelope_wire_prefix};
use crate::error::{IntegrityError, check_bounded_str, check_digest, check_version, de_bounded_seq, de_bounded_str, map_decode_err, ser_err};
use crate::fxhash::FxHashSet;
use crate::hash::{Blake3Hash, StackBlake3Hasher};
use crate::ledger::IntegrityLedger;
use crate::merkle::{MerkleConsistencyProof, MerkleInclusionProof};
use crate::pqc::{ML_DSA_65_SIGNATURE_LEN, MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature, current_unix_secs};
#[cfg(feature = "c2sp")]
pub(crate) use crate::trust_store::validate_c2sp_signer_name;
#[cfg(not(feature = "c2sp"))]
use crate::trust_store::validate_c2sp_signer_name;
use crate::trust_store::{KeyRoles, MAX_C2SP_SIGNER_NAME_BYTES, TrustStore};

pub const LEDGER_CHECKPOINT_VERSION: u16 = 1;
pub const DEFAULT_LEDGER_ORIGIN: &str = "cordis:integrity:ledger";
pub const MAX_LEDGER_ORIGIN_BYTES: usize = 256;
pub const MAX_C2SP_WITNESS_COSIGNATURES: usize = 64;
const LEDGER_CHECKPOINT_CONTEXT: &[u8] = b"cordis:integrity:ledger-checkpoint:v1";
const LEDGER_CHECKPOINT_DOMAIN: &[u8] = b"cordis:integrity:ledger-checkpoint:v1\0";
const WITNESS_COSIGNATURE_CONTEXT: &[u8] = b"cordis:integrity:tlog-cosignature:v1";
const LEDGER_CHECKPOINT_LABEL: &str = "ledger checkpoint";
#[cfg(feature = "c2sp")]
const C2SP_SIG_PREFIX: &str = "\u{2014} ";
const C2SP_EXT_PREFIX: &str = "cordis ";
const C2SP_KEY_HASH_LEN: usize = 4;
#[cfg(feature = "c2sp")]
const WITNESS_TIMESTAMP_LEN: usize = 8;
#[cfg(feature = "c2sp")]
const C2SP_COSIG_PAYLOAD_LEN: usize = C2SP_KEY_HASH_LEN + WITNESS_TIMESTAMP_LEN + ML_DSA_65_SIGNATURE_LEN;
#[cfg(feature = "c2sp")]
const MAX_C2SP_CANDIDATE_SIGNATURES: usize = 16;
#[cfg(feature = "c2sp")]
const MAX_C2SP_SIGNATURE_LINES: usize = 64;

fn encode_b64_32(bytes: &[u8; 32]) -> String {
  const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  let mut out = [0u8; 44];
  let (chunks, rem) = bytes.as_chunks::<3>();
  let mut pos = 0;
  for &[a, b, c] in chunks {
    let n = (u32::from(a) << 16) | (u32::from(b) << 8) | u32::from(c);
    out[pos] = ALPHABET[((n >> 18) & 63) as usize];
    out[pos + 1] = ALPHABET[((n >> 12) & 63) as usize];
    out[pos + 2] = ALPHABET[((n >> 6) & 63) as usize];
    out[pos + 3] = ALPHABET[(n & 63) as usize];
    pos += 4;
  }
  let (a, b) = (rem[0], rem[1]);
  out[40] = ALPHABET[(a >> 2) as usize];
  out[41] = ALPHABET[(((a & 3) << 4) | (b >> 4)) as usize];
  out[42] = ALPHABET[((b & 15) << 2) as usize];
  out[43] = b'=';
  String::from_utf8(out.to_vec()).unwrap_or_default()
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
    #[derive(Serialize)]
    struct WitnessCosignatureRef<'a> {
      signer_name: &'a str,
      key_hash: &'a [u8; C2SP_KEY_HASH_LEN],
      timestamp: u64,
      signature: &'a MlDsa65Signature,
    }
    WitnessCosignatureRef { signer_name: &self.signer_name, key_hash: &self.key_hash, timestamp: self.timestamp, signature: &self.signature }.serialize(s)
  }
}

impl WitnessCosignature {
  /// Formats the canonical C2SP `tlog-cosignature` v1 message:
  /// `cosignature/v1\ntime <timestamp>\n<checkpoint_body>`.
  pub fn signing_message(timestamp: u64, checkpoint_body: &str) -> String {
    format!("cosignature/v1\ntime {timestamp}\n{checkpoint_body}")
  }

  fn sign_with(sk: &MlDsa65SecretKey, signer_name: impl Into<String>, timestamp: u64, checkpoint: &LedgerCheckpoint, deterministic: bool) -> Result<Self, IntegrityError> {
    let signer_name = signer_name.into();
    validate_c2sp_signer_name(&signer_name)?;
    let body = checkpoint.to_c2sp_body()?;
    let msg = Self::signing_message(timestamp, &body);
    let signature = if deterministic {
      sk.sign_deterministic(msg.as_bytes(), WITNESS_COSIGNATURE_CONTEXT)?
    } else {
      #[cfg(not(target_arch = "wasm32"))]
      {
        sk.sign(msg.as_bytes(), WITNESS_COSIGNATURE_CONTEXT)?
      }
      #[cfg(target_arch = "wasm32")]
      {
        sk.sign_deterministic(msg.as_bytes(), WITNESS_COSIGNATURE_CONTEXT)?
      }
    };
    let key_id = sk.key_id();
    let b = key_id.as_bytes();
    Ok(Self { signer_name, key_hash: [b[0], b[1], b[2], b[3]], timestamp, signature })
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn sign(sk: &MlDsa65SecretKey, signer_name: impl Into<String>, timestamp: u64, checkpoint: &LedgerCheckpoint) -> Result<Self, IntegrityError> {
    Self::sign_with(sk, signer_name, timestamp, checkpoint, false)
  }

  pub fn sign_deterministic(sk: &MlDsa65SecretKey, signer_name: impl Into<String>, timestamp: u64, checkpoint: &LedgerCheckpoint) -> Result<Self, IntegrityError> {
    Self::sign_with(sk, signer_name, timestamp, checkpoint, true)
  }

  fn verify_body(&self, pk: &MlDsa65PublicKey, checkpoint_body: &str) -> Result<(), IntegrityError> {
    if pk.key_id().as_bytes()[..C2SP_KEY_HASH_LEN] != self.key_hash {
      return Err(IntegrityError::VerificationFailed);
    }
    let msg = Self::signing_message(self.timestamp, checkpoint_body);
    pk.verify_strict(msg.as_bytes(), &self.signature, WITNESS_COSIGNATURE_CONTEXT)
  }

  pub fn verify(&self, pk: &MlDsa65PublicKey, checkpoint: &LedgerCheckpoint) -> Result<(), IntegrityError> {
    let body = checkpoint.to_c2sp_body()?;
    self.verify_body(pk, &body)
  }

  #[cfg(feature = "c2sp")]
  fn write_c2sp_signature_line(&self, out: &mut String, raw_cosig: &mut [u8; C2SP_COSIG_PAYLOAD_LEN]) -> Result<(), IntegrityError> {
    validate_c2sp_signer_name(&self.signer_name)?;
    raw_cosig[..C2SP_KEY_HASH_LEN].copy_from_slice(&self.key_hash);
    raw_cosig[C2SP_KEY_HASH_LEN..C2SP_KEY_HASH_LEN + WITNESS_TIMESTAMP_LEN].copy_from_slice(&self.timestamp.to_be_bytes());
    raw_cosig[C2SP_KEY_HASH_LEN + WITNESS_TIMESTAMP_LEN..].copy_from_slice(self.signature.as_slice());
    let cosig_b64 = BASE64_STANDARD.encode(&raw_cosig[..]);
    let _ = writeln!(out, "{C2SP_SIG_PREFIX}{} {cosig_b64}", self.signer_name);
    Ok(())
  }

  /// Formats this cosignature as a single C2SP `tlog-cosignature` v1 signature line ending in LF.
  #[cfg(feature = "c2sp")]
  pub fn to_c2sp_signature_line(&self) -> Result<String, IntegrityError> {
    let mut raw_cosig = [0u8; C2SP_COSIG_PAYLOAD_LEN];
    let mut out = String::with_capacity(C2SP_SIG_PREFIX.len() + self.signer_name.len() + 2 + C2SP_COSIG_PAYLOAD_LEN.div_ceil(3) * 4);
    self.write_c2sp_signature_line(&mut out, &mut raw_cosig)?;
    Ok(out)
  }
}

/// Verification key source for [`VerifyPolicy`].
#[derive(Debug, Clone, Copy)]
pub enum VerifyKey<'a> {
  PublicKey(&'a MlDsa65PublicKey),
  TrustStore(&'a TrustStore),
}

/// Consolidated verification policy for [`LedgerCheckpoint`] and [`IntegrityLedger`] checks.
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
  pub const fn with_public_key(pk: &'a MlDsa65PublicKey) -> Self {
    Self {
      origin: DEFAULT_LEDGER_ORIGIN,
      signer_name: None,
      key: VerifyKey::PublicKey(pk),
      now_unix_secs: None,
      min_witnesses: 0,
      witness_store: None,
      max_witness_past_skew_secs: None,
      max_witness_future_skew_secs: None,
    }
  }
  pub const fn with_trust_store(store: &'a TrustStore) -> Self {
    Self {
      origin: DEFAULT_LEDGER_ORIGIN,
      signer_name: None,
      key: VerifyKey::TrustStore(store),
      now_unix_secs: None,
      min_witnesses: 0,
      witness_store: None,
      max_witness_past_skew_secs: None,
      max_witness_future_skew_secs: None,
    }
  }
  pub const fn with_origin(mut self, origin: &'a str) -> Self {
    self.origin = origin;
    self
  }
  pub const fn with_signer_name(mut self, signer_name: &'a str) -> Self {
    self.signer_name = Some(signer_name);
    self
  }
  pub const fn at(mut self, now_unix_secs: u64) -> Self {
    self.now_unix_secs = Some(now_unix_secs);
    self
  }
  pub const fn with_min_witnesses(mut self, min_witnesses: usize) -> Self {
    self.min_witnesses = min_witnesses;
    self
  }
  pub const fn with_witness_store(mut self, store: &'a TrustStore) -> Self {
    self.witness_store = Some(store);
    self
  }
  pub const fn with_max_witness_past_skew_secs(mut self, secs: u64) -> Self {
    self.max_witness_past_skew_secs = Some(secs);
    self
  }
  pub const fn with_max_witness_future_skew_secs(mut self, secs: u64) -> Self {
    self.max_witness_future_skew_secs = Some(secs);
    self
  }
  pub const fn with_max_witness_skew_secs(mut self, secs: u64) -> Self {
    self.max_witness_past_skew_secs = Some(secs);
    self.max_witness_future_skew_secs = Some(secs);
    self
  }
  fn resolve_now(&self) -> Result<u64, IntegrityError> {
    match self.now_unix_secs {
      Some(ts) => Ok(ts),
      None => current_unix_secs("VerifyPolicy::at"),
    }
  }
  fn resolve_key(&self, key_id: &Blake3Hash) -> Result<&'a MlDsa65PublicKey, IntegrityError> {
    match self.key {
      VerifyKey::PublicKey(pk) => (*key_id == pk.key_id()).then_some(pk).ok_or(IntegrityError::VerificationFailed),
      VerifyKey::TrustStore(store) => store.resolve_key_for_role_at(key_id, KeyRoles::CHECKPOINT, self.resolve_now()?),
    }
  }
  #[inline]
  fn expected_signer_name(&self) -> &'a str {
    self.signer_name.unwrap_or(self.origin)
  }
  fn resolved_witness_store(&self) -> Option<&'a TrustStore> {
    self.witness_store.or(match self.key {
      VerifyKey::TrustStore(store) => Some(store),
      VerifyKey::PublicKey(_) => None,
    })
  }
}

fn validate_origin_len(len: usize) -> Result<(), IntegrityError> {
  check_bounded_str(len, MAX_LEDGER_ORIGIN_BYTES, "ledger checkpoint origin bytes", Some("ledger checkpoint origin cannot be empty"))
}

pub(crate) fn validate_c2sp_origin(origin: &str) -> Result<(), IntegrityError> {
  validate_origin_len(origin.len())?;
  if origin.chars().any(|c| c == '\0' || c.is_control() || matches!(c, '\u{0085}' | '\u{2028}' | '\u{2029}')) {
    return Err(ser_err("C2SP checkpoint origin must not contain NUL, control characters, or line/paragraph separators"));
  }
  Ok(())
}

#[cfg(feature = "c2sp")]
pub(crate) fn parse_canonical_u64(s: &str, label: &str) -> Result<u64, IntegrityError> {
  if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0')) {
    return Err(ser_err(format!("invalid C2SP {label}: {s:?}")));
  }
  s.parse::<u64>().map_err(|e| ser_err(format!("invalid C2SP {label}: {e}")))
}

#[cfg(feature = "c2sp")]
fn parse_c2sp_lower_hash(hex: &str, field: &str) -> Result<Blake3Hash, IntegrityError> {
  if hex.bytes().any(|b| !matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
    return Err(IntegrityError::InvalidHex(format!("C2SP cordis extension {field} must be canonical lowercase hex")));
  }
  Blake3Hash::from_hex(hex)
}

#[cfg(feature = "c2sp")]
fn parse_c2sp_ext_line(rest: &str) -> Result<(u16, Blake3Hash, Blake3Hash), IntegrityError> {
  let mut parts = rest.split(' ');
  let ver_str = parts.next().and_then(|s| s.strip_prefix("v=")).ok_or_else(|| ser_err("invalid C2SP cordis extension: missing v="))?;
  let head_hex = parts.next().and_then(|s| s.strip_prefix("head=")).ok_or_else(|| ser_err("invalid C2SP cordis extension: missing head="))?;
  let key_hex = parts.next().and_then(|s| s.strip_prefix("key=")).ok_or_else(|| ser_err("invalid C2SP cordis extension: missing key="))?;
  if parts.next().is_some() {
    return Err(ser_err("invalid C2SP cordis extension: unexpected trailing field"));
  }
  let ver_u64 = parse_canonical_u64(ver_str, "version")?;
  let version = u16::try_from(ver_u64).map_err(|_| ser_err(format!("unsupported {LEDGER_CHECKPOINT_LABEL} version {ver_u64} (expected {LEDGER_CHECKPOINT_VERSION})")))?;
  check_version(version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL)?;
  let head_hash = parse_c2sp_lower_hash(head_hex, "head")?;
  let key_id = parse_c2sp_lower_hash(key_hex, "key")?;
  Ok((version, head_hash, key_id))
}

fn de_bounded_origin<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
  de_bounded_str(d, MAX_LEDGER_ORIGIN_BYTES, "ledger checkpoint origin bytes", Some("ledger checkpoint origin cannot be empty"))
}

#[derive(Serialize)]
struct CheckpointBodyWire<'a> {
  origin: &'a str,
  entry_count: u64,
  head_hash: &'a Blake3Hash,
  merkle_root: &'a Blake3Hash,
}
#[derive(Deserialize)]
struct CheckpointBody {
  #[serde(deserialize_with = "de_bounded_origin")]
  origin: String,
  entry_count: u64,
  head_hash: Blake3Hash,
  merkle_root: Blake3Hash,
}

#[derive(Serialize)]
struct LedgerCheckpointWireRef<'a> {
  version: u16,
  key_id: &'a Blake3Hash,
  body: CheckpointBodyWire<'a>,
  signature: &'a MlDsa65Signature,
  cosignatures: &'a [WitnessCosignature],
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
  fn eq(&self, other: &Self) -> bool {
    self.version == other.version
      && self.origin == other.origin
      && self.entry_count == other.entry_count
      && self.head_hash == other.head_hash
      && self.merkle_root == other.merkle_root
      && self.key_id == other.key_id
      && self.signature == other.signature
      && self.cosignatures == other.cosignatures
  }
}
impl Eq for LedgerCheckpoint {}
impl Serialize for LedgerCheckpoint {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    self.ensure_normalized().map_err(serde::ser::Error::custom)?;
    if self.cosignatures.len() > MAX_C2SP_WITNESS_COSIGNATURES {
      return Err(serde::ser::Error::custom(IntegrityError::LimitExceeded { kind: "C2SP witness cosignatures", limit: MAX_C2SP_WITNESS_COSIGNATURES, actual: self.cosignatures.len() }));
    }
    LedgerCheckpointWireRef {
      version: self.version,
      key_id: &self.key_id,
      body: CheckpointBodyWire { origin: &self.origin, entry_count: self.entry_count, head_hash: &self.head_hash, merkle_root: &self.merkle_root },
      signature: &self.signature,
      cosignatures: &self.cosignatures,
    }
    .serialize(s)
  }
}
impl<'de> Deserialize<'de> for LedgerCheckpoint {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    let wire = LedgerCheckpointWire::deserialize(d)?;
    Ok(Self::from_envelope_with_cosignatures(SignedEnvelope { version: wire.version, key_id: wire.key_id, body: wire.body, signature: wire.signature }, wire.cosignatures))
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
  fn from_envelope(env: SignedEnvelope<CheckpointBody>) -> Self {
    Self::from_envelope_with_cosignatures(env, Vec::new())
  }
  fn from_envelope_with_cosignatures(env: SignedEnvelope<CheckpointBody>, cosignatures: Vec<WitnessCosignature>) -> Self {
    Self {
      version: env.version,
      origin: env.body.origin,
      entry_count: env.body.entry_count,
      head_hash: env.body.head_hash,
      merkle_root: env.body.merkle_root,
      key_id: env.key_id,
      signature: env.signature,
      primary_signer_name: None,
      candidate_signatures: Vec::new(),
      cosignatures,
      has_unverified_cosignatures: false,
    }
  }
  fn ensure_normalized(&self) -> Result<(), IntegrityError> {
    if !self.candidate_signatures.is_empty() {
      return Err(ser_err("cannot serialize unnormalized ledger checkpoint with unresolved candidate signatures; call verify_and_normalize first"));
    }
    if self.has_unverified_cosignatures {
      return Err(ser_err("cannot serialize unnormalized ledger checkpoint with unverified witness cosignatures; call verify_and_normalize first"));
    }
    Ok(())
  }
  pub fn cosignatures(&self) -> &[WitnessCosignature] {
    &self.cosignatures
  }
  pub fn add_cosignature(&mut self, cosig: WitnessCosignature) -> Result<(), IntegrityError> {
    validate_c2sp_signer_name(&cosig.signer_name)?;
    if self.cosignatures.len() >= MAX_C2SP_WITNESS_COSIGNATURES {
      return Err(IntegrityError::LimitExceeded { kind: "C2SP witness cosignatures", limit: MAX_C2SP_WITNESS_COSIGNATURES, actual: self.cosignatures.len() + 1 });
    }
    self.cosignatures.push(cosig);
    Ok(())
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn cosign(&mut self, sk: &MlDsa65SecretKey, signer_name: impl Into<String>, timestamp: u64) -> Result<&WitnessCosignature, IntegrityError> {
    let cosig = WitnessCosignature::sign(sk, signer_name, timestamp, self)?;
    self.add_cosignature(cosig)?;
    Ok(&self.cosignatures[self.cosignatures.len() - 1])
  }
  pub fn cosign_deterministic(&mut self, sk: &MlDsa65SecretKey, signer_name: impl Into<String>, timestamp: u64) -> Result<&WitnessCosignature, IntegrityError> {
    let cosig = WitnessCosignature::sign_deterministic(sk, signer_name, timestamp, self)?;
    self.add_cosignature(cosig)?;
    Ok(&self.cosignatures[self.cosignatures.len() - 1])
  }
  fn check_origin(&self, expected_origin: &str) -> Result<(), IntegrityError> {
    validate_origin_len(expected_origin.len())?;
    if self.origin != expected_origin {
      return Err(IntegrityError::OriginMismatch { expected: expected_origin.to_owned(), actual: self.origin.clone() });
    }
    Ok(())
  }
  pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
    self.ensure_normalized()?;
    validate_origin_len(self.origin.len())?;
    encode_postcard_bounded(self, DEFAULT_MAX_POSTCARD_BYTES).map_err(|e| map_decode_err(e, "postcard bytes", LEDGER_CHECKPOINT_LABEL))
  }
  pub fn sidecar_path_for(p: &Path) -> PathBuf {
    crate::sidecar_path_for(p, "sig")
  }
  pub fn from_postcard(bytes: &[u8]) -> Result<Self, IntegrityError> {
    let (env, mut r) = decode_signed_envelope_wire_prefix(bytes, DEFAULT_MAX_POSTCARD_BYTES, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL, |r| {
      let origin_len = r.read_usize()?;
      validate_origin_len(origin_len)?;
      let origin = core::str::from_utf8(r.read_bytes(origin_len)?).map_err(|e| ser_err(format!("failed to decode {LEDGER_CHECKPOINT_LABEL}: {e}")))?.to_owned();
      Ok(CheckpointBody { origin, entry_count: r.read_varint_u64()?, head_hash: r.read_hash()?, merkle_root: r.read_hash()? })
    })?;
    if r.remaining().is_empty() {
      return Ok(Self::from_envelope(env));
    }
    let count = r.read_bounded_len(MAX_C2SP_WITNESS_COSIGNATURES, "C2SP witness cosignatures")?;
    let mut cosignatures = Vec::with_capacity(count.min(r.remaining().len() / ML_DSA_65_SIGNATURE_LEN));
    for _ in 0..count {
      let name_len = r.read_usize()?;
      check_bounded_str(name_len, MAX_C2SP_SIGNER_NAME_BYTES, "C2SP signer name bytes", Some("C2SP signer name cannot be empty"))?;
      let signer_name = core::str::from_utf8(r.read_bytes(name_len)?).map_err(|e| ser_err(format!("failed to decode {LEDGER_CHECKPOINT_LABEL}: {e}")))?.to_owned();
      validate_c2sp_signer_name(&signer_name)?;
      let kh = r.read_bytes(C2SP_KEY_HASH_LEN)?;
      let key_hash = [kh[0], kh[1], kh[2], kh[3]];
      let timestamp = r.read_varint_u64()?;
      let signature = MlDsa65Signature::try_from_slice(r.read_fixed_prefixed(ML_DSA_65_SIGNATURE_LEN)?)?;
      cosignatures.push(WitnessCosignature { signer_name, key_hash, timestamp, signature });
    }
    r.finish()?;
    Ok(Self::from_envelope_with_cosignatures(env, cosignatures))
  }
  pub fn to_c2sp_body(&self) -> Result<String, IntegrityError> {
    validate_c2sp_origin(&self.origin)?;
    check_version(self.version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL)?;
    let root_b64 = encode_b64_32(self.merkle_root.as_bytes());
    Ok(format!("{}\n{}\n{}\n{}v={} head={} key={}\n", self.origin, self.entry_count, root_b64, C2SP_EXT_PREFIX, self.version, self.head_hash.to_hex(), self.key_id.to_hex()))
  }
  #[cfg(feature = "c2sp")]
  pub fn to_c2sp_note(&self, signer_name: &str) -> Result<String, IntegrityError> {
    self.ensure_normalized()?;
    validate_c2sp_signer_name(signer_name)?;
    let body = self.to_c2sp_body()?;
    let mut raw_sig = [0u8; C2SP_KEY_HASH_LEN + ML_DSA_65_SIGNATURE_LEN];
    raw_sig[..C2SP_KEY_HASH_LEN].copy_from_slice(&self.key_id.as_bytes()[..C2SP_KEY_HASH_LEN]);
    raw_sig[C2SP_KEY_HASH_LEN..].copy_from_slice(self.signature.as_slice());
    let sig_b64 = BASE64_STANDARD.encode(raw_sig);
    let mut note = format!("{body}\n{C2SP_SIG_PREFIX}{signer_name} {sig_b64}\n");
    if !self.cosignatures.is_empty() {
      let mut raw_cosig = [0u8; C2SP_COSIG_PAYLOAD_LEN];
      for cosig in &self.cosignatures {
        cosig.write_c2sp_signature_line(&mut note, &mut raw_cosig)?;
      }
    }
    if note.len() > DEFAULT_MAX_POSTCARD_BYTES {
      return Err(IntegrityError::LimitExceeded { kind: "C2SP signed note bytes", limit: DEFAULT_MAX_POSTCARD_BYTES, actual: note.len() });
    }
    Ok(note)
  }
  #[cfg(feature = "c2sp")]
  pub fn from_c2sp_note(text: &str) -> Result<Self, IntegrityError> {
    if text.len() > DEFAULT_MAX_POSTCARD_BYTES {
      return Err(IntegrityError::LimitExceeded { kind: "C2SP signed note bytes", limit: DEFAULT_MAX_POSTCARD_BYTES, actual: text.len() });
    }
    if text.as_bytes().contains(&b'\r') {
      return Err(ser_err("C2SP signed note must use LF line endings"));
    }
    let (body, sig_block) = text.split_once("\n\n").ok_or_else(|| ser_err("C2SP signed note missing blank-line separator"))?;
    let mut lines = body.split('\n');
    let origin = lines.next().ok_or_else(|| ser_err("C2SP checkpoint missing origin line"))?;
    validate_c2sp_origin(origin)?;
    let count_str = lines.next().ok_or_else(|| ser_err("C2SP checkpoint missing tree size line"))?;
    let entry_count = parse_canonical_u64(count_str, "tree size")?;
    let root_b64 = lines.next().ok_or_else(|| ser_err("C2SP checkpoint missing root hash line"))?;
    let root_bytes = BASE64_STANDARD.decode(root_b64).map_err(|e| ser_err(format!("invalid C2SP root hash base64: {e}")))?;
    let merkle_root = Blake3Hash::try_from_slice(&root_bytes)?;

    let mut ext: Option<(u16, Blake3Hash, Blake3Hash)> = None;
    for line in lines {
      if line.is_empty() {
        return Err(ser_err("C2SP checkpoint body must not contain empty lines"));
      }
      if let Some(rest) = line.strip_prefix(C2SP_EXT_PREFIX) {
        if ext.is_some() {
          return Err(ser_err("duplicate C2SP cordis extension line"));
        }
        ext = Some(parse_c2sp_ext_line(rest)?);
      } else {
        return Err(ser_err("unexpected unauthenticated C2SP checkpoint extension line"));
      }
    }
    let (version, head_hash, key_id) = ext.ok_or_else(|| ser_err("C2SP checkpoint missing cordis extension line"))?;

    let sig_block = sig_block.strip_suffix('\n').ok_or_else(|| ser_err("C2SP signed note signature block must end with newline"))?;
    if sig_block.is_empty() {
      return Err(ser_err("C2SP signed note has empty signature block"));
    }
    let expected_key_hash = &key_id.as_bytes()[..C2SP_KEY_HASH_LEN];
    let mut candidates: Vec<(String, MlDsa65Signature)> = Vec::new();
    let mut cosignatures: Vec<WitnessCosignature> = Vec::new();
    let mut first_len_err: Option<IntegrityError> = None;
    let mut line_count = 0usize;
    for sig_line in sig_block.split('\n') {
      line_count += 1;
      if line_count > MAX_C2SP_SIGNATURE_LINES {
        return Err(IntegrityError::LimitExceeded { kind: "C2SP signature lines", limit: MAX_C2SP_SIGNATURE_LINES, actual: line_count });
      }
      let rest = sig_line.strip_prefix(C2SP_SIG_PREFIX).ok_or_else(|| ser_err("C2SP signature line missing em-dash prefix"))?;
      let (signer_name, sig_b64) = rest.split_once(' ').ok_or_else(|| ser_err("C2SP signature line missing space after signer name"))?;
      validate_c2sp_signer_name(signer_name)?;
      if sig_b64.is_empty() {
        return Err(ser_err("C2SP signature line missing base64 payload"));
      }
      let decoded = BASE64_STANDARD.decode(sig_b64).map_err(|e| ser_err(format!("invalid C2SP signature base64: {e}")))?;
      if decoded.len() < C2SP_KEY_HASH_LEN {
        return Err(ser_err("C2SP signature payload truncated before 4-byte key hash"));
      }
      if decoded.len() == C2SP_COSIG_PAYLOAD_LEN {
        if cosignatures.len() >= MAX_C2SP_WITNESS_COSIGNATURES {
          return Err(IntegrityError::LimitExceeded { kind: "C2SP witness cosignatures", limit: MAX_C2SP_WITNESS_COSIGNATURES, actual: cosignatures.len() + 1 });
        }
        let key_hash = [decoded[0], decoded[1], decoded[2], decoded[3]];
        let timestamp = u64::from_be_bytes([decoded[4], decoded[5], decoded[6], decoded[7], decoded[8], decoded[9], decoded[10], decoded[11]]);
        let signature = MlDsa65Signature::try_from_slice(&decoded[C2SP_KEY_HASH_LEN + WITNESS_TIMESTAMP_LEN..])?;
        cosignatures.push(WitnessCosignature { signer_name: signer_name.to_owned(), key_hash, timestamp, signature });
      } else if &decoded[..C2SP_KEY_HASH_LEN] == expected_key_hash {
        match MlDsa65Signature::try_from_slice(&decoded[C2SP_KEY_HASH_LEN..]) {
          Ok(sig) => {
            if !candidates.iter().any(|(name, existing)| name == signer_name && existing == &sig) {
              if candidates.len() >= MAX_C2SP_CANDIDATE_SIGNATURES {
                return Err(IntegrityError::LimitExceeded { kind: "C2SP candidate signatures", limit: MAX_C2SP_CANDIDATE_SIGNATURES, actual: candidates.len() + 1 });
              }
              candidates.push((signer_name.to_owned(), sig));
            }
          }
          Err(err) => {
            first_len_err.get_or_insert(err);
          }
        }
      }
    }
    let mut iter = candidates.into_iter();
    let (primary_signer_name, signature) = match iter.next() {
      Some((signer_name, sig)) => (Some(signer_name), sig),
      None => return Err(first_len_err.unwrap_or_else(|| ser_err("C2SP signed note missing signature matching checkpoint key_id"))),
    };
    let candidate_signatures = iter.collect();
    let has_unverified_cosignatures = !cosignatures.is_empty();
    Ok(Self { version, origin: origin.to_owned(), entry_count, head_hash, merkle_root, key_id, signature, primary_signer_name, candidate_signatures, cosignatures, has_unverified_cosignatures })
  }
  pub fn verify_and_normalize(&mut self, policy: &VerifyPolicy<'_>) -> Result<(), IntegrityError> {
    let pk = self.resolve_verified_key(policy)?;
    let matched_candidate_idx = self.find_verified_signature_index(pk, policy)?;
    let verified_cosig_indices = self.collect_verified_witness_indices(policy)?;
    if let Some(idx) = matched_candidate_idx {
      self.signature = self.candidate_signatures.swap_remove(idx).1;
    }
    self.primary_signer_name = None;
    self.candidate_signatures.clear();
    if verified_cosig_indices.is_empty() {
      self.cosignatures.clear();
    } else if verified_cosig_indices.len() != self.cosignatures.len() {
      let mut keep = verified_cosig_indices.into_iter().peekable();
      let mut idx = 0usize;
      self.cosignatures.retain(|_| {
        let matched = keep.peek().copied() == Some(idx);
        if matched {
          keep.next();
        }
        idx += 1;
        matched
      });
    }
    self.has_unverified_cosignatures = false;
    Ok(())
  }
  #[cfg(feature = "c2sp")]
  pub fn from_c2sp_note_verified(text: &str, policy: &VerifyPolicy<'_>) -> Result<Self, IntegrityError> {
    let mut cp = Self::from_c2sp_note(text)?;
    cp.verify_and_normalize(policy)?;
    Ok(cp)
  }
  #[inline]
  fn resolve_verified_key<'a>(&self, policy: &VerifyPolicy<'a>) -> Result<&'a MlDsa65PublicKey, IntegrityError> {
    check_version(self.version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL)?;
    self.check_origin(policy.origin)?;
    policy.resolve_key(&self.key_id)
  }
  fn find_verified_signature_index(&self, pk: &MlDsa65PublicKey, policy: &VerifyPolicy<'_>) -> Result<Option<usize>, IntegrityError> {
    validate_origin_len(self.origin.len())?;
    let expected_signer = policy.expected_signer_name();
    let digest = Self::signing_payload_with_merkle_root(self.version, &self.origin, self.entry_count, &self.head_hash, &self.merkle_root, &self.key_id);
    let primary_signer_ok = self.primary_signer_name.as_deref().is_none_or(|name| name == expected_signer);
    if primary_signer_ok && pk.verify_strict(digest.as_bytes(), &self.signature, LEDGER_CHECKPOINT_CONTEXT).is_ok() {
      return Ok(None);
    }
    self
      .candidate_signatures
      .iter()
      .position(|(signer_name, sig)| signer_name == expected_signer && pk.verify_strict(digest.as_bytes(), sig, LEDGER_CHECKPOINT_CONTEXT).is_ok())
      .map(Some)
      .ok_or(IntegrityError::VerificationFailed)
  }
  fn collect_verified_witness_indices(&self, policy: &VerifyPolicy<'_>) -> Result<Vec<usize>, IntegrityError> {
    let Some(store) = policy.resolved_witness_store() else {
      return if policy.min_witnesses == 0 { Ok(Vec::new()) } else { Err(IntegrityError::VerificationFailed) };
    };
    if self.cosignatures.is_empty() {
      return if policy.min_witnesses == 0 { Ok(Vec::new()) } else { Err(IntegrityError::VerificationFailed) };
    }
    let now = policy.resolve_now()?;
    let body = self.to_c2sp_body()?;
    let mut seen: FxHashSet<Blake3Hash> = FxHashSet::default();
    let mut retained: Vec<usize> = Vec::new();
    let mut first_err: Option<IntegrityError> = None;
    for (idx, cosig) in self.cosignatures.iter().enumerate() {
      if validate_c2sp_signer_name(&cosig.signer_name).is_err() {
        continue;
      }
      let candidates = store.key_ids_by_prefix(cosig.key_hash);
      for key_id in candidates {
        match store.resolve_key_for_role_at(key_id, KeyRoles::WITNESS, now) {
          Ok(pk) => {
            if let Some(max_past) = policy.max_witness_past_skew_secs
              && cosig.timestamp < now.saturating_sub(max_past)
            {
              continue;
            }
            if let Some(max_future) = policy.max_witness_future_skew_secs
              && cosig.timestamp > now.saturating_add(max_future)
            {
              continue;
            }
            if let Some(expected_name) = store.signer_name(key_id)
              && cosig.signer_name != expected_name
            {
              continue;
            }
            if cosig.verify_body(pk, &body).is_ok() {
              if seen.insert(*key_id) {
                retained.push(idx);
              }
              break;
            }
          }
          Err(err) => {
            first_err.get_or_insert(err);
          }
        }
      }
    }
    if retained.len() >= policy.min_witnesses { Ok(retained) } else { Err(first_err.unwrap_or(IntegrityError::VerificationFailed)) }
  }
  fn verify_witnesses(&self, policy: &VerifyPolicy<'_>) -> Result<(), IntegrityError> {
    if policy.min_witnesses == 0 {
      return Ok(());
    }
    self.collect_verified_witness_indices(policy).map(|_| ())
  }
  pub fn verify(&self, policy: &VerifyPolicy<'_>) -> Result<(), IntegrityError> {
    let pk = self.resolve_verified_key(policy)?;
    self.find_verified_signature_index(pk, policy)?;
    self.verify_witnesses(policy)
  }
  pub fn verify_inclusion(&self, proof: &MerkleInclusionProof, entry_hash: &Blake3Hash) -> Result<(), IntegrityError> {
    if proof.tree_size != self.entry_count {
      return Err(IntegrityError::SequenceMismatch { index: 0, expected: self.entry_count, actual: proof.tree_size });
    }
    proof.verify_inclusion(entry_hash, &self.merkle_root)
  }
  pub fn verify_consistency_from(&self, earlier: &Self, proof: &MerkleConsistencyProof) -> Result<(), IntegrityError> {
    if self.origin != earlier.origin {
      return Err(IntegrityError::OriginMismatch { expected: earlier.origin.clone(), actual: self.origin.clone() });
    }
    if proof.old_size != earlier.entry_count {
      return Err(IntegrityError::SequenceMismatch { index: 0, expected: earlier.entry_count, actual: proof.old_size });
    }
    if proof.new_size != self.entry_count {
      return Err(IntegrityError::SequenceMismatch { index: 0, expected: self.entry_count, actual: proof.new_size });
    }
    proof.verify_consistency(&earlier.merkle_root, &self.merkle_root)
  }
}

impl IntegrityLedger {
  fn build_cp(&self, sk: &MlDsa65SecretKey, origin: &str, deterministic: bool) -> Result<LedgerCheckpoint, IntegrityError> {
    validate_origin_len(origin.len())?;
    self.ensure_verified()?;
    SignedEnvelope::sign_with(
      sk,
      LEDGER_CHECKPOINT_VERSION,
      CheckpointBody { origin: origin.to_owned(), entry_count: self.total_count(), head_hash: self.head(), merkle_root: self.merkle_root() },
      |v, k, body| LedgerCheckpoint::signing_payload_with_merkle_root(v, &body.origin, body.entry_count, &body.head_hash, &body.merkle_root, k),
      LEDGER_CHECKPOINT_CONTEXT,
      deterministic,
    )
    .map(LedgerCheckpoint::from_envelope)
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
    if cp.entry_count != actual_count {
      return Err(IntegrityError::SequenceMismatch { index: self.len(), expected: cp.entry_count, actual: actual_count });
    }
    check_digest("ledger checkpoint head", cp.head_hash, self.head())?;
    check_digest("ledger checkpoint merkle root", cp.merkle_root, self.merkle_root())?;
    let pk = policy.resolve_key(&cp.key_id)?;
    self.ensure_verified()?;
    cp.find_verified_signature_index(pk, policy)?;
    cp.verify_witnesses(policy)
  }
  fn verify_prefix_with_root(&self, cp: &LedgerCheckpoint) -> Result<(), IntegrityError> {
    self.verify_prefix(cp.entry_count, &cp.head_hash)?;
    let actual_root = self.try_merkle_root_at(cp.entry_count)?.ok_or(IntegrityError::SequenceMismatch { index: 0, expected: cp.entry_count, actual: self.evicted_count() })?;
    check_digest("ledger checkpoint merkle root", cp.merkle_root, actual_root)
  }
  pub fn verify_extends_checkpoint(&self, earlier: &LedgerCheckpoint, policy: &VerifyPolicy<'_>) -> Result<(), IntegrityError> {
    let pk = earlier.resolve_verified_key(policy)?;
    self.verify_prefix_with_root(earlier)?;
    earlier.find_verified_signature_index(pk, policy)?;
    earlier.verify_witnesses(policy)
  }
  pub fn verify_checkpoint_continuity(&self, earlier: &LedgerCheckpoint, newer: &LedgerCheckpoint, policy: &VerifyPolicy<'_>) -> Result<(), IntegrityError> {
    let (earlier_pk, newer_pk) = (earlier.resolve_verified_key(policy)?, newer.resolve_verified_key(policy)?);
    if newer.entry_count < earlier.entry_count {
      return Err(IntegrityError::SequenceMismatch { index: self.len(), expected: earlier.entry_count, actual: newer.entry_count });
    }
    if newer.entry_count == earlier.entry_count && (newer.head_hash != earlier.head_hash || newer.merkle_root != earlier.merkle_root) {
      return Err(IntegrityError::DigestMismatch { label: "ledger checkpoint continuity".into(), expected: earlier.head_hash, actual: newer.head_hash });
    }
    self.verify_prefix_with_root(earlier)?;
    self.verify_prefix_with_root(newer)?;
    earlier.find_verified_signature_index(earlier_pk, policy)?;
    earlier.verify_witnesses(policy)?;
    newer.find_verified_signature_index(newer_pk, policy)?;
    newer.verify_witnesses(policy)
  }
}
