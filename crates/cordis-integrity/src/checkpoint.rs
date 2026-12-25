use std::fmt;
use std::path::{Path, PathBuf};

use serde::de::{self, Visitor};
use serde::{Deserialize, Serialize};

use crate::codec::{DEFAULT_MAX_POSTCARD_BYTES, read_exact_32, read_varint_u64, varint_len_u64, write_varint_u64};
use crate::envelope::{SignedEnvelope, SignedEnvelopeRef};
use crate::error::{IntegrityError, check_version, record_decode_err, ser_err, version_err};
use crate::hash::{Blake3Hash, Blake3Hasher, blake3_hash};
use crate::ledger::IntegrityLedger;
use crate::pqc::{ML_DSA_65_SIGNATURE_LEN, MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature, current_unix_secs};
use crate::trust_store::{KeyRoles, TrustStore};

pub const LEDGER_CHECKPOINT_VERSION: u16 = 1;
pub const DEFAULT_LEDGER_ORIGIN: &str = "cordis:integrity:ledger";
pub const MAX_LEDGER_ORIGIN_BYTES: usize = 256;
const LEDGER_CHECKPOINT_CONTEXT: &[u8] = b"cordis:integrity:ledger-checkpoint:v1";
const LEDGER_CHECKPOINT_DOMAIN: &[u8] = b"cordis:integrity:ledger-checkpoint:v1\0";
const LEDGER_CHECKPOINT_LABEL: &str = "ledger checkpoint";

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
      validate_origin(v).map_err(record_decode_err)?;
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
}

#[derive(Deserialize)]
struct CheckpointBody {
  #[serde(deserialize_with = "de_bounded_origin")]
  origin: String,
  entry_count: u64,
  head_hash: Blake3Hash,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerCheckpoint {
  pub version: u16,
  pub origin: String,
  pub entry_count: u64,
  pub head_hash: Blake3Hash,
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

macro_rules! fwd_trust_variants {
  ($base:ident, $orig_fn:ident, $ts:ident, $ts_at:ident, $orig_ts_at:ident, ($($p:ident: $pt:ty),*), ($($cp:ident),*), $call:expr) => {
    pub fn $base(&self, $($p: $pt,)* pk: &MlDsa65PublicKey) -> Result<(), IntegrityError> {
      self.$orig_fn($($p,)* DEFAULT_LEDGER_ORIGIN, pk)
    }
    pub fn $ts(&self, $($p: $pt,)* store: &TrustStore) -> Result<(), IntegrityError> {
      self.$orig_ts_at($($p,)* DEFAULT_LEDGER_ORIGIN, store, current_unix_secs(stringify!($ts_at))?)
    }
    pub fn $ts_at(&self, $($p: $pt,)* store: &TrustStore, now: u64) -> Result<(), IntegrityError> {
      self.$orig_ts_at($($p,)* DEFAULT_LEDGER_ORIGIN, store, now)
    }
    pub fn $orig_ts_at(&self, $($p: $pt,)* origin: &str, store: &TrustStore, now: u64) -> Result<(), IntegrityError> {
      $($cp.check_origin(origin)?;)*
      $call(self, $($p,)* origin, store, now)
    }
  };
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
  fn as_wire(&self) -> SignedEnvelopeRef<'_, CheckpointBodyWire<'_>> {
    SignedEnvelopeRef {
      version: self.version,
      key_id: &self.key_id,
      body: CheckpointBodyWire { origin: &self.origin, entry_count: self.entry_count, head_hash: &self.head_hash },
      signature: &self.signature,
    }
  }
  fn from_envelope(env: SignedEnvelope<CheckpointBody>) -> Self {
    Self { version: env.version, origin: env.body.origin, entry_count: env.body.entry_count, head_hash: env.body.head_hash, key_id: env.key_id, signature: env.signature }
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
    let exact = varint_len_u64(self.version as u64)
      + 32
      + varint_len_u64(self.origin.len() as u64)
      + self.origin.len()
      + varint_len_u64(self.entry_count)
      + 32
      + varint_len_u64(ML_DSA_65_SIGNATURE_LEN as u64)
      + ML_DSA_65_SIGNATURE_LEN;
    let mut buf = Vec::with_capacity(exact);
    write_varint_u64(&mut buf, self.version as u64);
    buf.extend_from_slice(self.key_id.as_bytes());
    write_varint_u64(&mut buf, self.origin.len() as u64);
    buf.extend_from_slice(self.origin.as_bytes());
    write_varint_u64(&mut buf, self.entry_count);
    buf.extend_from_slice(self.head_hash.as_bytes());
    write_varint_u64(&mut buf, ML_DSA_65_SIGNATURE_LEN as u64);
    buf.extend_from_slice(self.signature.as_slice());
    Ok(buf)
  }
  pub fn sidecar_path_for(p: &Path) -> PathBuf {
    crate::sidecar_path_for(p, "sig")
  }
  pub fn from_postcard(bytes: &[u8]) -> Result<Self, IntegrityError> {
    if bytes.len() > DEFAULT_MAX_POSTCARD_BYTES {
      return Err(IntegrityError::LimitExceeded { kind: "postcard bytes", limit: DEFAULT_MAX_POSTCARD_BYTES, actual: bytes.len() });
    }
    let bad = || IntegrityError::Serialization(format!("failed to decode {LEDGER_CHECKPOINT_LABEL}: invalid encoding"));
    let (v_u64, rem) = read_varint_u64(bytes, false).map_err(|_| bad())?;
    let version = u16::try_from(v_u64).map_err(|_| bad())?;
    if version != LEDGER_CHECKPOINT_VERSION {
      return Err(version_err(version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL));
    }
    let (key_id_bytes, rem) = read_exact_32(rem).ok_or_else(bad)?;
    let (origin_len_u64, rem) = read_varint_u64(rem, false).map_err(|_| bad())?;
    let origin_len = usize::try_from(origin_len_u64).unwrap_or(usize::MAX);
    if origin_len == 0 {
      return Err(IntegrityError::Serialization("ledger checkpoint origin cannot be empty".into()));
    }
    if origin_len > MAX_LEDGER_ORIGIN_BYTES {
      return Err(IntegrityError::LimitExceeded { kind: "ledger checkpoint origin bytes", limit: MAX_LEDGER_ORIGIN_BYTES, actual: origin_len });
    }
    let (origin_bytes, rem) = rem.split_at_checked(origin_len).ok_or_else(bad)?;
    let origin = core::str::from_utf8(origin_bytes).map_err(|e| ser_err(format!("failed to decode {LEDGER_CHECKPOINT_LABEL}: {e}")))?.to_owned();
    let (entry_count, rem) = read_varint_u64(rem, false).map_err(|_| bad())?;
    let (head_bytes, rem) = read_exact_32(rem).ok_or_else(bad)?;
    let (sig_len_u64, rem) = read_varint_u64(rem, false).map_err(|_| bad())?;
    let sig_len = usize::try_from(sig_len_u64).map_err(|_| bad())?;
    if sig_len != ML_DSA_65_SIGNATURE_LEN {
      return Err(bad());
    }
    let (sig_bytes, rem) = rem.split_at_checked(ML_DSA_65_SIGNATURE_LEN).ok_or_else(bad)?;
    if !rem.is_empty() {
      return Err(IntegrityError::Serialization(format!("failed to decode {LEDGER_CHECKPOINT_LABEL} (unexpected {} trailing byte(s))", rem.len())));
    }
    Ok(Self { version, origin, entry_count, head_hash: Blake3Hash::from_bytes(head_bytes), key_id: Blake3Hash::from_bytes(key_id_bytes), signature: MlDsa65Signature::try_from_slice(sig_bytes)? })
  }
  fn verify_with_resolved(&self, pk: &MlDsa65PublicKey) -> Result<(), IntegrityError> {
    validate_origin(&self.origin)?;
    pk.verify_strict(Self::signing_payload_for_origin(self.version, &self.origin, self.entry_count, &self.head_hash, &self.key_id).as_bytes(), &self.signature, LEDGER_CHECKPOINT_CONTEXT)
  }
  pub fn verify_signature(&self, pk: &MlDsa65PublicKey) -> Result<(), IntegrityError> {
    check_version(self.version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL)?;
    if self.key_id != pk.key_id() {
      return Err(IntegrityError::VerificationFailed);
    }
    self.verify_with_resolved(pk)
  }
  pub fn verify_signature_with_trust_store_at(&self, store: &TrustStore, now_unix_secs: u64) -> Result<(), IntegrityError> {
    check_version(self.version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL)?;
    self.verify_with_resolved(store.resolve_key_for_role_at(&self.key_id, KeyRoles::CHECKPOINT, now_unix_secs)?)
  }
  pub fn verify_signature_for_origin(&self, expected_origin: &str, pk: &MlDsa65PublicKey) -> Result<(), IntegrityError> {
    self.check_origin(expected_origin)?;
    self.verify_signature(pk)
  }
  pub fn verify_signature_with_trust_store(&self, store: &TrustStore) -> Result<(), IntegrityError> {
    self.verify_signature_with_trust_store_at(store, current_unix_secs("verify_signature_with_trust_store_at")?)
  }
  pub fn verify_signature_for_origin_with_trust_store_at(&self, expected_origin: &str, store: &TrustStore, now_unix_secs: u64) -> Result<(), IntegrityError> {
    self.check_origin(expected_origin)?;
    self.verify_signature_with_trust_store_at(store, now_unix_secs)
  }
}

impl IntegrityLedger {
  fn build_cp(&self, sk: &MlDsa65SecretKey, origin: &str, deterministic: bool) -> Result<LedgerCheckpoint, IntegrityError> {
    validate_origin(origin)?;
    self.ensure_verified()?;
    SignedEnvelope::sign_with(
      sk,
      LEDGER_CHECKPOINT_VERSION,
      CheckpointBody { origin: origin.to_owned(), entry_count: self.total_count(), head_hash: self.head() },
      |v, k, body| LedgerCheckpoint::signing_payload_for_origin(v, &body.origin, body.entry_count, &body.head_hash, k),
      LEDGER_CHECKPOINT_CONTEXT,
      deterministic,
    )
    .map(LedgerCheckpoint::from_envelope)
  }
  pub fn verify_checkpoint_for_origin(&self, cp: &LedgerCheckpoint, expected_origin: &str, pk: &MlDsa65PublicKey) -> Result<(), IntegrityError> {
    check_version(cp.version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL)?;
    cp.check_origin(expected_origin)?;
    let actual_count = self.total_count();
    if cp.entry_count != actual_count {
      return Err(IntegrityError::SequenceMismatch { index: self.len(), expected: cp.entry_count, actual: actual_count });
    }
    let actual_head = self.head();
    if cp.head_hash != actual_head {
      return Err(IntegrityError::DigestMismatch { label: "ledger checkpoint head".into(), expected: cp.head_hash, actual: actual_head });
    }
    if cp.key_id != pk.key_id() {
      return Err(IntegrityError::VerificationFailed);
    }
    self.ensure_verified()?;
    cp.verify_with_resolved(pk)
  }
  pub fn verify_extends_checkpoint_for_origin(&self, earlier: &LedgerCheckpoint, expected_origin: &str, pk: &MlDsa65PublicKey) -> Result<(), IntegrityError> {
    check_version(earlier.version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL)?;
    earlier.check_origin(expected_origin)?;
    self.verify_prefix(earlier.entry_count, &earlier.head_hash)?;
    earlier.verify_signature(pk)
  }
  fn verify_continuity_with_keys(
    &self, earlier: &LedgerCheckpoint, earlier_pk: &MlDsa65PublicKey, newer: &LedgerCheckpoint, newer_pk: &MlDsa65PublicKey, expected_origin: &str,
  ) -> Result<(), IntegrityError> {
    check_version(earlier.version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL)?;
    check_version(newer.version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL)?;
    earlier.check_origin(expected_origin)?;
    newer.check_origin(expected_origin)?;
    if newer.entry_count < earlier.entry_count {
      return Err(IntegrityError::SequenceMismatch { index: self.len(), expected: earlier.entry_count, actual: newer.entry_count });
    }
    if newer.entry_count == earlier.entry_count && newer.head_hash != earlier.head_hash {
      return Err(IntegrityError::DigestMismatch { label: "ledger checkpoint continuity".into(), expected: earlier.head_hash, actual: newer.head_hash });
    }
    self.verify_prefix(earlier.entry_count, &earlier.head_hash)?;
    self.verify_prefix(newer.entry_count, &newer.head_hash)?;
    earlier.verify_signature(earlier_pk)?;
    newer.verify_signature(newer_pk)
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
  pub fn verify_checkpoint_continuity_for_origin(&self, earlier: &LedgerCheckpoint, newer: &LedgerCheckpoint, expected_origin: &str, pk: &MlDsa65PublicKey) -> Result<(), IntegrityError> {
    self.verify_continuity_with_keys(earlier, pk, newer, pk, expected_origin)
  }
  fwd_trust_variants!(
    verify_checkpoint, verify_checkpoint_for_origin, verify_checkpoint_with_trust_store, verify_checkpoint_with_trust_store_at,
    verify_checkpoint_for_origin_with_trust_store_at,
    (cp: &LedgerCheckpoint), (cp), |s: &Self, cp: &LedgerCheckpoint, o, st: &TrustStore, now| s.verify_checkpoint_for_origin(cp, o, st.resolve_key_for_role_at(&cp.key_id, KeyRoles::CHECKPOINT, now)?)
  );
  fwd_trust_variants!(
    verify_extends_checkpoint, verify_extends_checkpoint_for_origin, verify_extends_checkpoint_with_trust_store, verify_extends_checkpoint_with_trust_store_at,
    verify_extends_checkpoint_for_origin_with_trust_store_at,
    (cp: &LedgerCheckpoint), (cp), |s: &Self, cp: &LedgerCheckpoint, o, st: &TrustStore, now| s.verify_extends_checkpoint_for_origin(cp, o, st.resolve_key_for_role_at(&cp.key_id, KeyRoles::CHECKPOINT, now)?)
  );
  fwd_trust_variants!(
    verify_checkpoint_continuity, verify_checkpoint_continuity_for_origin, verify_checkpoint_continuity_with_trust_store, verify_checkpoint_continuity_with_trust_store_at,
    verify_checkpoint_continuity_for_origin_with_trust_store_at,
    (a: &LedgerCheckpoint, b: &LedgerCheckpoint), (a, b),
    |s: &Self, a: &LedgerCheckpoint, b: &LedgerCheckpoint, o, st: &TrustStore, now| s.verify_continuity_with_keys(
      a,
      st.resolve_key_for_role_at(&a.key_id, KeyRoles::CHECKPOINT, now)?,
      b,
      st.resolve_key_for_role_at(&b.key_id, KeyRoles::CHECKPOINT, now)?,
      o,
    )
  );
}
