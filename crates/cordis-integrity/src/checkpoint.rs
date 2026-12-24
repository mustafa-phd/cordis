use std::fmt;
use std::path::{Path, PathBuf};

use serde::de::{self, Visitor};
use serde::{Deserialize, Serialize};

use crate::codec::encode_postcard;
use crate::envelope::SignedEnvelope;
use crate::error::{IntegrityError, check_version, record_decode_err, ser_err};
use crate::hash::{Blake3Hash, Blake3Hasher};
use crate::ledger::IntegrityLedger;
use crate::pqc::{MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature, current_unix_secs};
use crate::trust_store::TrustStore;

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

#[derive(Serialize)]
#[serde(rename = "SignedEnvelope")]
struct CheckpointWire<'a> {
  version: u16,
  key_id: &'a Blake3Hash,
  body: CheckpointBodyWire<'a>,
  signature: &'a MlDsa65Signature,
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
impl LedgerCheckpoint {
  pub fn signing_payload(v: u16, n: u64, head: &Blake3Hash, key_id: &Blake3Hash) -> Blake3Hash {
    Self::signing_payload_for_origin(v, DEFAULT_LEDGER_ORIGIN, n, head, key_id)
  }
  pub fn signing_payload_for_origin(v: u16, origin: &str, n: u64, head: &Blake3Hash, key_id: &Blake3Hash) -> Blake3Hash {
    let mut h = Blake3Hasher::new();
    h.update(LEDGER_CHECKPOINT_DOMAIN).update(&v.to_le_bytes()).update(&n.to_le_bytes()).update(head.as_bytes()).update(key_id.as_bytes()).update_len_prefixed(origin.as_bytes());
    h.finalize()
  }
  fn as_wire(&self) -> CheckpointWire<'_> {
    CheckpointWire {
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
    encode_postcard(&self.as_wire()).map_err(ser_err)
  }
  pub fn sidecar_path_for(p: &Path) -> PathBuf {
    crate::sidecar_path_for(p, "sig")
  }
  pub fn from_postcard(bytes: &[u8]) -> Result<Self, IntegrityError> {
    SignedEnvelope::<CheckpointBody>::from_postcard(bytes, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL).map(Self::from_envelope)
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
  /// Verifies the checkpoint signature and enforces that `self.origin == expected_origin`.
  pub fn verify_signature_for_origin(&self, expected_origin: &str, pk: &MlDsa65PublicKey) -> Result<(), IntegrityError> {
    self.check_origin(expected_origin)?;
    self.verify_signature(pk)
  }
  /// Verifies the checkpoint signature against `store` at current UNIX time.
  ///
  /// Fails closed with [`IntegrityError::ClockUnavailable`] on `wasm32` or if the system clock
  /// precedes `UNIX_EPOCH`; callers in those environments must use
  /// [`Self::verify_signature_with_trust_store_at`].
  pub fn verify_signature_with_trust_store(&self, store: &TrustStore) -> Result<(), IntegrityError> {
    self.verify_signature_with_trust_store_at(store, current_unix_secs("verify_signature_with_trust_store_at")?)
  }
  /// Verifies the checkpoint signature against `store`, enforcing key validity windows at `now_unix_secs`.
  pub fn verify_signature_with_trust_store_at(&self, store: &TrustStore, now_unix_secs: u64) -> Result<(), IntegrityError> {
    check_version(self.version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL)?;
    self.verify_with_resolved(store.resolve_key_at(&self.key_id, now_unix_secs)?)
  }
  /// Verifies the checkpoint signature and expected origin against `store` at current UNIX time.
  pub fn verify_signature_for_origin_with_trust_store(&self, expected_origin: &str, store: &TrustStore) -> Result<(), IntegrityError> {
    self.verify_signature_for_origin_with_trust_store_at(expected_origin, store, current_unix_secs("verify_signature_for_origin_with_trust_store_at")?)
  }
  /// Verifies the checkpoint signature and expected origin against `store` at `now_unix_secs`.
  pub fn verify_signature_for_origin_with_trust_store_at(&self, expected_origin: &str, store: &TrustStore, now_unix_secs: u64) -> Result<(), IntegrityError> {
    self.check_origin(expected_origin)?;
    self.verify_signature_with_trust_store_at(store, now_unix_secs)
  }
}

impl IntegrityLedger {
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
  /// Verifies `checkpoint` against this ledger and `store` at current UNIX time.
  ///
  /// Fails closed with [`IntegrityError::ClockUnavailable`] on `wasm32` or if the system clock
  /// precedes `UNIX_EPOCH`; callers in those environments must use
  /// [`Self::verify_checkpoint_with_trust_store_at`].
  pub fn verify_checkpoint_with_trust_store(&self, checkpoint: &LedgerCheckpoint, store: &TrustStore) -> Result<(), IntegrityError> {
    self.verify_checkpoint_for_origin_with_trust_store_at(checkpoint, DEFAULT_LEDGER_ORIGIN, store, current_unix_secs("verify_checkpoint_with_trust_store_at")?)
  }
  /// Verifies `checkpoint` against this ledger and `store`, enforcing key validity windows at `now_unix_secs`.
  pub fn verify_checkpoint_with_trust_store_at(&self, checkpoint: &LedgerCheckpoint, store: &TrustStore, now_unix_secs: u64) -> Result<(), IntegrityError> {
    self.verify_checkpoint_for_origin_with_trust_store_at(checkpoint, DEFAULT_LEDGER_ORIGIN, store, now_unix_secs)
  }
  pub fn verify_checkpoint_for_origin_with_trust_store(&self, checkpoint: &LedgerCheckpoint, expected_origin: &str, store: &TrustStore) -> Result<(), IntegrityError> {
    self.verify_checkpoint_for_origin_with_trust_store_at(checkpoint, expected_origin, store, current_unix_secs("verify_checkpoint_for_origin_with_trust_store_at")?)
  }
  pub fn verify_checkpoint_for_origin_with_trust_store_at(&self, checkpoint: &LedgerCheckpoint, expected_origin: &str, store: &TrustStore, now_unix_secs: u64) -> Result<(), IntegrityError> {
    checkpoint.check_origin(expected_origin)?;
    self.verify_checkpoint_for_origin(checkpoint, expected_origin, store.resolve_key_at(&checkpoint.key_id, now_unix_secs)?)
  }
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

  pub fn verify_checkpoint(&self, cp: &LedgerCheckpoint, pk: &MlDsa65PublicKey) -> Result<(), IntegrityError> {
    self.verify_checkpoint_for_origin(cp, DEFAULT_LEDGER_ORIGIN, pk)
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

  /// Verifies that this ledger's current state is a valid append-only extension of an
  /// earlier pinned `checkpoint` signed by `pk`.
  pub fn verify_extends_checkpoint(&self, earlier: &LedgerCheckpoint, pk: &MlDsa65PublicKey) -> Result<(), IntegrityError> {
    self.verify_extends_checkpoint_for_origin(earlier, DEFAULT_LEDGER_ORIGIN, pk)
  }

  /// Verifies that this ledger's current state is a valid append-only extension of an
  /// earlier pinned `checkpoint` bound to `expected_origin` and signed by `pk`.
  pub fn verify_extends_checkpoint_for_origin(&self, earlier: &LedgerCheckpoint, expected_origin: &str, pk: &MlDsa65PublicKey) -> Result<(), IntegrityError> {
    check_version(earlier.version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL)?;
    earlier.check_origin(expected_origin)?;
    self.verify_prefix(earlier.entry_count, &earlier.head_hash)?;
    earlier.verify_signature(pk)
  }

  /// Verifies that this ledger's current state is a valid append-only extension of `earlier`
  /// using `store` at current UNIX time, failing closed on `wasm32` or pre-epoch clocks.
  pub fn verify_extends_checkpoint_with_trust_store(&self, earlier: &LedgerCheckpoint, store: &TrustStore) -> Result<(), IntegrityError> {
    self.verify_extends_checkpoint_for_origin_with_trust_store_at(earlier, DEFAULT_LEDGER_ORIGIN, store, current_unix_secs("verify_extends_checkpoint_with_trust_store_at")?)
  }

  /// Verifies that this ledger's current state is a valid append-only extension of `earlier`
  /// using `store`, enforcing key validity windows at `now_unix_secs`.
  pub fn verify_extends_checkpoint_with_trust_store_at(&self, earlier: &LedgerCheckpoint, store: &TrustStore, now_unix_secs: u64) -> Result<(), IntegrityError> {
    self.verify_extends_checkpoint_for_origin_with_trust_store_at(earlier, DEFAULT_LEDGER_ORIGIN, store, now_unix_secs)
  }

  pub fn verify_extends_checkpoint_for_origin_with_trust_store(&self, earlier: &LedgerCheckpoint, expected_origin: &str, store: &TrustStore) -> Result<(), IntegrityError> {
    self.verify_extends_checkpoint_for_origin_with_trust_store_at(earlier, expected_origin, store, current_unix_secs("verify_extends_checkpoint_for_origin_with_trust_store_at")?)
  }

  pub fn verify_extends_checkpoint_for_origin_with_trust_store_at(&self, earlier: &LedgerCheckpoint, expected_origin: &str, store: &TrustStore, now_unix_secs: u64) -> Result<(), IntegrityError> {
    earlier.check_origin(expected_origin)?;
    self.verify_extends_checkpoint_for_origin(earlier, expected_origin, store.resolve_key_at(&earlier.key_id, now_unix_secs)?)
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

  /// Verifies append-only continuity from `earlier` to `newer` against this ledger,
  /// detecting rollback, truncation, and forks.
  pub fn verify_checkpoint_continuity(&self, earlier: &LedgerCheckpoint, newer: &LedgerCheckpoint, pk: &MlDsa65PublicKey) -> Result<(), IntegrityError> {
    self.verify_continuity_with_keys(earlier, pk, newer, pk, DEFAULT_LEDGER_ORIGIN)
  }

  /// Verifies append-only continuity from `earlier` to `newer` bound to `expected_origin`.
  pub fn verify_checkpoint_continuity_for_origin(&self, earlier: &LedgerCheckpoint, newer: &LedgerCheckpoint, expected_origin: &str, pk: &MlDsa65PublicKey) -> Result<(), IntegrityError> {
    self.verify_continuity_with_keys(earlier, pk, newer, pk, expected_origin)
  }

  /// Verifies append-only continuity from `earlier` to `newer` against this ledger and
  /// `store` at current UNIX time, failing closed on `wasm32` or pre-epoch clocks.
  pub fn verify_checkpoint_continuity_with_trust_store(&self, earlier: &LedgerCheckpoint, newer: &LedgerCheckpoint, store: &TrustStore) -> Result<(), IntegrityError> {
    self.verify_checkpoint_continuity_for_origin_with_trust_store_at(earlier, newer, DEFAULT_LEDGER_ORIGIN, store, current_unix_secs("verify_checkpoint_continuity_with_trust_store_at")?)
  }

  /// Verifies append-only continuity from `earlier` to `newer` against this ledger and
  /// `store`, enforcing key validity windows at `now_unix_secs`.
  pub fn verify_checkpoint_continuity_with_trust_store_at(&self, earlier: &LedgerCheckpoint, newer: &LedgerCheckpoint, store: &TrustStore, now_unix_secs: u64) -> Result<(), IntegrityError> {
    self.verify_checkpoint_continuity_for_origin_with_trust_store_at(earlier, newer, DEFAULT_LEDGER_ORIGIN, store, now_unix_secs)
  }

  pub fn verify_checkpoint_continuity_for_origin_with_trust_store(
    &self, earlier: &LedgerCheckpoint, newer: &LedgerCheckpoint, expected_origin: &str, store: &TrustStore,
  ) -> Result<(), IntegrityError> {
    self.verify_checkpoint_continuity_for_origin_with_trust_store_at(earlier, newer, expected_origin, store, current_unix_secs("verify_checkpoint_continuity_for_origin_with_trust_store_at")?)
  }

  pub fn verify_checkpoint_continuity_for_origin_with_trust_store_at(
    &self, earlier: &LedgerCheckpoint, newer: &LedgerCheckpoint, expected_origin: &str, store: &TrustStore, now_unix_secs: u64,
  ) -> Result<(), IntegrityError> {
    earlier.check_origin(expected_origin)?;
    newer.check_origin(expected_origin)?;
    self.verify_continuity_with_keys(earlier, store.resolve_key_at(&earlier.key_id, now_unix_secs)?, newer, store.resolve_key_at(&newer.key_id, now_unix_secs)?, expected_origin)
  }
}
