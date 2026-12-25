use std::fmt;
use std::path::{Path, PathBuf};

use serde::de::{self, Visitor};
use serde::{Deserialize, Serialize};

use crate::codec::{DEFAULT_MAX_POSTCARD_BYTES, WireReader, encode_postcard_bounded};
use crate::envelope::{SignedEnvelope, SignedEnvelopeRef};
use crate::error::{IntegrityError, check_version, map_decode_err, ser_err, version_err};
use crate::hash::{Blake3Hash, Blake3Hasher, blake3_hash};
use crate::ledger::IntegrityLedger;
use crate::merkle::{MerkleConsistencyProof, MerkleInclusionProof};
use crate::pqc::{ML_DSA_65_SIGNATURE_LEN, MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature, current_unix_secs};
use crate::trust_store::{KeyRoles, TrustStore};

pub const LEDGER_CHECKPOINT_VERSION: u16 = 1;
pub const DEFAULT_LEDGER_ORIGIN: &str = "cordis:integrity:ledger";
pub const MAX_LEDGER_ORIGIN_BYTES: usize = 256;
const LEDGER_CHECKPOINT_CONTEXT: &[u8] = b"cordis:integrity:ledger-checkpoint:v1";
const LEDGER_CHECKPOINT_DOMAIN: &[u8] = b"cordis:integrity:ledger-checkpoint:v1\0";
const LEDGER_CHECKPOINT_LABEL: &str = "ledger checkpoint";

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
  pub key: VerifyKey<'a>,
  pub now_unix_secs: Option<u64>,
}

impl<'a> VerifyPolicy<'a> {
  pub const fn with_public_key(pk: &'a MlDsa65PublicKey) -> Self {
    Self { origin: DEFAULT_LEDGER_ORIGIN, key: VerifyKey::PublicKey(pk), now_unix_secs: None }
  }
  pub const fn with_trust_store(store: &'a TrustStore) -> Self {
    Self { origin: DEFAULT_LEDGER_ORIGIN, key: VerifyKey::TrustStore(store), now_unix_secs: None }
  }
  pub const fn with_origin(mut self, origin: &'a str) -> Self {
    self.origin = origin;
    self
  }
  pub const fn at(mut self, now_unix_secs: u64) -> Self {
    self.now_unix_secs = Some(now_unix_secs);
    self
  }
  fn resolve_key(&self, key_id: &Blake3Hash) -> Result<&'a MlDsa65PublicKey, IntegrityError> {
    match self.key {
      VerifyKey::PublicKey(pk) => {
        if *key_id != pk.key_id() {
          return Err(IntegrityError::VerificationFailed);
        }
        Ok(pk)
      }
      VerifyKey::TrustStore(store) => {
        let now = match self.now_unix_secs {
          Some(ts) => ts,
          None => current_unix_secs("VerifyPolicy::at")?,
        };
        store.resolve_key_for_role_at(key_id, KeyRoles::CHECKPOINT, now)
      }
    }
  }
}

fn validate_origin(origin: &str) -> Result<(), IntegrityError> {
  if origin.is_empty() {
    return Err(IntegrityError::Serialization("ledger checkpoint origin cannot be empty".into()));
  }
  if origin.len() > MAX_LEDGER_ORIGIN_BYTES {
    return Err(IntegrityError::LimitExceeded { kind: "ledger checkpoint origin bytes", limit: MAX_LEDGER_ORIGIN_BYTES, actual: origin.len() });
  }
  Ok(())
}

fn de_bounded_origin<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
  struct OriginVisitor;
  impl Visitor<'_> for OriginVisitor {
    type Value = String;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      write!(f, "non-empty ledger checkpoint origin (max {MAX_LEDGER_ORIGIN_BYTES} bytes)")
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<String, E> {
      validate_origin(v).map_err(de::Error::custom)?;
      Ok(v.to_owned())
    }
  }
  d.deserialize_str(OriginVisitor)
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerCheckpoint {
  pub version: u16,
  pub origin: String,
  pub entry_count: u64,
  pub head_hash: Blake3Hash,
  pub merkle_root: Blake3Hash,
  pub key_id: Blake3Hash,
  pub signature: MlDsa65Signature,
}

impl Serialize for LedgerCheckpoint {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    self.as_wire().serialize(s)
  }
}
impl<'de> Deserialize<'de> for LedgerCheckpoint {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    SignedEnvelope::<CheckpointBody>::deserialize(d).map(Self::from_envelope)
  }
}

impl LedgerCheckpoint {
  pub fn signing_payload(v: u16, n: u64, head: &Blake3Hash, key_id: &Blake3Hash) -> Blake3Hash {
    Self::signing_payload_for_origin(v, DEFAULT_LEDGER_ORIGIN, n, head, key_id)
  }
  pub fn signing_payload_for_origin(v: u16, origin: &str, n: u64, head: &Blake3Hash, key_id: &Blake3Hash) -> Blake3Hash {
    const TINY_MAX: usize = 64;
    const D_LEN: usize = LEDGER_CHECKPOINT_DOMAIN.len();
    const OFF_V: usize = D_LEN;
    const OFF_N: usize = OFF_V + 2;
    const OFF_HEAD: usize = OFF_N + 8;
    const OFF_KID: usize = OFF_HEAD + 32;
    const OFF_OLEN: usize = OFF_KID + 32;
    const PREFIX: usize = OFF_OLEN + 8;

    #[inline]
    fn hash_with_buf<const N: usize>(v: u16, n: u64, head: &Blake3Hash, key_id: &Blake3Hash, ob: &[u8]) -> Blake3Hash {
      let mut buf = [0u8; N];
      buf[..D_LEN].copy_from_slice(LEDGER_CHECKPOINT_DOMAIN);
      buf[OFF_V..OFF_N].copy_from_slice(&v.to_le_bytes());
      buf[OFF_N..OFF_HEAD].copy_from_slice(&n.to_le_bytes());
      buf[OFF_HEAD..OFF_KID].copy_from_slice(head.as_bytes());
      buf[OFF_KID..OFF_OLEN].copy_from_slice(key_id.as_bytes());
      buf[OFF_OLEN..PREFIX].copy_from_slice(&(ob.len() as u64).to_le_bytes());
      buf[PREFIX..PREFIX + ob.len()].copy_from_slice(ob);
      blake3_hash(&buf[..PREFIX + ob.len()])
    }

    let ob = origin.as_bytes();
    if ob.len() <= TINY_MAX {
      return hash_with_buf::<{ PREFIX + TINY_MAX }>(v, n, head, key_id, ob);
    }
    if ob.len() <= MAX_LEDGER_ORIGIN_BYTES {
      return hash_with_buf::<{ PREFIX + MAX_LEDGER_ORIGIN_BYTES }>(v, n, head, key_id, ob);
    }
    let mut h = Blake3Hasher::new();
    h.update(LEDGER_CHECKPOINT_DOMAIN).update(&v.to_le_bytes()).update(&n.to_le_bytes()).update(head.as_bytes()).update(key_id.as_bytes()).update_len_prefixed(ob);
    h.finalize()
  }
  pub fn signing_payload_with_merkle_root(v: u16, origin: &str, n: u64, head: &Blake3Hash, merkle_root: &Blake3Hash, key_id: &Blake3Hash) -> Blake3Hash {
    const TINY_MAX: usize = 64;
    const D_LEN: usize = LEDGER_CHECKPOINT_DOMAIN.len();
    const OFF_V: usize = D_LEN;
    const OFF_N: usize = OFF_V + 2;
    const OFF_HEAD: usize = OFF_N + 8;
    const OFF_ROOT: usize = OFF_HEAD + 32;
    const OFF_KID: usize = OFF_ROOT + 32;
    const OFF_OLEN: usize = OFF_KID + 32;
    const PREFIX: usize = OFF_OLEN + 8;

    #[inline]
    fn hash_with_buf<const N: usize>(v: u16, n: u64, head: &Blake3Hash, merkle_root: &Blake3Hash, key_id: &Blake3Hash, ob: &[u8]) -> Blake3Hash {
      let mut buf = [0u8; N];
      buf[..D_LEN].copy_from_slice(LEDGER_CHECKPOINT_DOMAIN);
      buf[OFF_V..OFF_N].copy_from_slice(&v.to_le_bytes());
      buf[OFF_N..OFF_HEAD].copy_from_slice(&n.to_le_bytes());
      buf[OFF_HEAD..OFF_ROOT].copy_from_slice(head.as_bytes());
      buf[OFF_ROOT..OFF_KID].copy_from_slice(merkle_root.as_bytes());
      buf[OFF_KID..OFF_OLEN].copy_from_slice(key_id.as_bytes());
      buf[OFF_OLEN..PREFIX].copy_from_slice(&(ob.len() as u64).to_le_bytes());
      buf[PREFIX..PREFIX + ob.len()].copy_from_slice(ob);
      blake3_hash(&buf[..PREFIX + ob.len()])
    }

    let ob = origin.as_bytes();
    if ob.len() <= TINY_MAX {
      return hash_with_buf::<{ PREFIX + TINY_MAX }>(v, n, head, merkle_root, key_id, ob);
    }
    if ob.len() <= MAX_LEDGER_ORIGIN_BYTES {
      return hash_with_buf::<{ PREFIX + MAX_LEDGER_ORIGIN_BYTES }>(v, n, head, merkle_root, key_id, ob);
    }
    let mut h = Blake3Hasher::new();
    h.update(LEDGER_CHECKPOINT_DOMAIN).update(&v.to_le_bytes()).update(&n.to_le_bytes()).update(head.as_bytes()).update(merkle_root.as_bytes()).update(key_id.as_bytes()).update_len_prefixed(ob);
    h.finalize()
  }
  fn as_wire(&self) -> SignedEnvelopeRef<'_, CheckpointBodyWire<'_>> {
    SignedEnvelopeRef {
      version: self.version,
      key_id: &self.key_id,
      body: CheckpointBodyWire { origin: &self.origin, entry_count: self.entry_count, head_hash: &self.head_hash, merkle_root: &self.merkle_root },
      signature: &self.signature,
    }
  }
  fn from_envelope(env: SignedEnvelope<CheckpointBody>) -> Self {
    Self {
      version: env.version,
      origin: env.body.origin,
      entry_count: env.body.entry_count,
      head_hash: env.body.head_hash,
      merkle_root: env.body.merkle_root,
      key_id: env.key_id,
      signature: env.signature,
    }
  }
  fn check_origin(&self, expected_origin: &str) -> Result<(), IntegrityError> {
    validate_origin(expected_origin)?;
    if self.origin != expected_origin {
      return Err(IntegrityError::OriginMismatch { expected: expected_origin.to_owned(), actual: self.origin.clone() });
    }
    Ok(())
  }
  pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
    validate_origin(&self.origin)?;
    encode_postcard_bounded(self, DEFAULT_MAX_POSTCARD_BYTES).map_err(|e| map_decode_err(e, "postcard bytes", LEDGER_CHECKPOINT_LABEL))
  }
  pub fn sidecar_path_for(p: &Path) -> PathBuf {
    crate::sidecar_path_for(p, "sig")
  }
  pub fn from_postcard(bytes: &[u8]) -> Result<Self, IntegrityError> {
    if bytes.len() > DEFAULT_MAX_POSTCARD_BYTES {
      return Err(IntegrityError::LimitExceeded { kind: "postcard bytes", limit: DEFAULT_MAX_POSTCARD_BYTES, actual: bytes.len() });
    }
    let mut r = WireReader::new(bytes, LEDGER_CHECKPOINT_LABEL);
    let version = r.read_u16()?;
    if version != LEDGER_CHECKPOINT_VERSION {
      return Err(version_err(version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL));
    }
    let key_id = r.read_hash()?;
    let origin_len = r.read_usize()?;
    if origin_len == 0 {
      return Err(IntegrityError::Serialization("ledger checkpoint origin cannot be empty".into()));
    }
    if origin_len > MAX_LEDGER_ORIGIN_BYTES {
      return Err(IntegrityError::LimitExceeded { kind: "ledger checkpoint origin bytes", limit: MAX_LEDGER_ORIGIN_BYTES, actual: origin_len });
    }
    let origin_bytes = r.read_bytes(origin_len)?;
    let origin = core::str::from_utf8(origin_bytes).map_err(|e| ser_err(format!("failed to decode {LEDGER_CHECKPOINT_LABEL}: {e}")))?.to_owned();
    let entry_count = r.read_varint_u64()?;
    let head_hash = r.read_hash()?;
    let merkle_root = r.read_hash()?;
    let sig_bytes = r.read_fixed_prefixed(ML_DSA_65_SIGNATURE_LEN)?;
    r.finish()?;
    Ok(Self { version, origin, entry_count, head_hash, merkle_root, key_id, signature: MlDsa65Signature::try_from_slice(sig_bytes)? })
  }
  fn verify_with_resolved(&self, pk: &MlDsa65PublicKey) -> Result<(), IntegrityError> {
    validate_origin(&self.origin)?;
    pk.verify_strict(
      Self::signing_payload_with_merkle_root(self.version, &self.origin, self.entry_count, &self.head_hash, &self.merkle_root, &self.key_id).as_bytes(),
      &self.signature,
      LEDGER_CHECKPOINT_CONTEXT,
    )
  }
  /// Verifies this checkpoint's version, origin binding, and ML-DSA-65 signature under `policy`.
  pub fn verify(&self, policy: &VerifyPolicy<'_>) -> Result<(), IntegrityError> {
    check_version(self.version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL)?;
    self.check_origin(policy.origin)?;
    self.verify_with_resolved(policy.resolve_key(&self.key_id)?)
  }
  /// Verifies an O(log N) Merkle inclusion proof for `entry_hash` against this checkpoint's `merkle_root`.
  pub fn verify_inclusion(&self, proof: &MerkleInclusionProof, entry_hash: &Blake3Hash) -> Result<(), IntegrityError> {
    if proof.tree_size != self.entry_count {
      return Err(IntegrityError::SequenceMismatch { index: 0, expected: self.entry_count, actual: proof.tree_size });
    }
    proof.verify_inclusion(entry_hash, &self.merkle_root)
  }
  /// Verifies an O(log N) Merkle consistency proof from `earlier` to `self` without requiring the full ledger.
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
    validate_origin(origin)?;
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
  /// Verifies that `cp` matches this ledger's current count and head hash under `policy`.
  pub fn verify_checkpoint(&self, cp: &LedgerCheckpoint, policy: &VerifyPolicy<'_>) -> Result<(), IntegrityError> {
    check_version(cp.version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL)?;
    cp.check_origin(policy.origin)?;
    let actual_count = self.total_count();
    if cp.entry_count != actual_count {
      return Err(IntegrityError::SequenceMismatch { index: self.len(), expected: cp.entry_count, actual: actual_count });
    }
    let actual_head = self.head();
    if cp.head_hash != actual_head {
      return Err(IntegrityError::DigestMismatch { label: "ledger checkpoint head".into(), expected: cp.head_hash, actual: actual_head });
    }
    let actual_root = self.merkle_root();
    if cp.merkle_root != actual_root {
      return Err(IntegrityError::DigestMismatch { label: "ledger checkpoint merkle root".into(), expected: cp.merkle_root, actual: actual_root });
    }
    let pk = policy.resolve_key(&cp.key_id)?;
    self.ensure_verified()?;
    cp.verify_with_resolved(pk)
  }
  /// Verifies that this ledger is an append-only extension of `earlier` under `policy`.
  pub fn verify_extends_checkpoint(&self, earlier: &LedgerCheckpoint, policy: &VerifyPolicy<'_>) -> Result<(), IntegrityError> {
    check_version(earlier.version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL)?;
    earlier.check_origin(policy.origin)?;
    let pk = policy.resolve_key(&earlier.key_id)?;
    self.verify_prefix(earlier.entry_count, &earlier.head_hash)?;
    earlier.verify_with_resolved(pk)
  }
  /// Verifies monotonic continuity from `earlier` to `newer` against this ledger under `policy`.
  pub fn verify_checkpoint_continuity(&self, earlier: &LedgerCheckpoint, newer: &LedgerCheckpoint, policy: &VerifyPolicy<'_>) -> Result<(), IntegrityError> {
    check_version(earlier.version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL)?;
    check_version(newer.version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL)?;
    earlier.check_origin(policy.origin)?;
    newer.check_origin(policy.origin)?;
    let earlier_pk = policy.resolve_key(&earlier.key_id)?;
    let newer_pk = policy.resolve_key(&newer.key_id)?;
    if newer.entry_count < earlier.entry_count {
      return Err(IntegrityError::SequenceMismatch { index: self.len(), expected: earlier.entry_count, actual: newer.entry_count });
    }
    if newer.entry_count == earlier.entry_count && (newer.head_hash != earlier.head_hash || newer.merkle_root != earlier.merkle_root) {
      return Err(IntegrityError::DigestMismatch { label: "ledger checkpoint continuity".into(), expected: earlier.head_hash, actual: newer.head_hash });
    }
    self.verify_prefix(earlier.entry_count, &earlier.head_hash)?;
    self.verify_prefix(newer.entry_count, &newer.head_hash)?;
    earlier.verify_with_resolved(earlier_pk)?;
    newer.verify_with_resolved(newer_pk)
  }
}
