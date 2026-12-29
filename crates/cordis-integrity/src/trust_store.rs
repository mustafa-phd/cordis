use crate::codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, decode_postcard_canonical_seed_with_limits, encode_postcard_into_bounded};
use crate::error::{ErrorSlot, IntegrityError, bounded_seq_seed, bounded_str_seed, check_bounded_str, check_limit, check_version, map_encode_bounded_err, ser_err, slot_check};
use crate::hash::{Blake3Hash, StackBlake3Hasher};
use crate::pqc::{ML_DSA_65_PUBLIC_KEY_LEN, MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature, SignedEnvelope, current_unix_secs, sign_digest};
use serde::de;
use serde::ser::SerializeSeq;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::fmt;
use std::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};

pub(crate) const MAX_C2SP_SIGNER_NAME_BYTES: usize = 256;
pub const TRUST_STORE_UPDATE_VERSION: u16 = 1;
const TRUST_STORE_UPDATE_CONTEXT: &[u8] = b"cordis:integrity:trust-store-update:v1";
const TRUST_STORE_UPDATE_DOMAIN: &[u8] = b"cordis:integrity:trust-store-update:v1\0";
const TRUST_STORE_ROTATION_CONTEXT: &[u8] = b"cordis:integrity:trust-store-root-rotation:v1";
const TRUST_STORE_ROTATION_DOMAIN: &[u8] = b"cordis:integrity:trust-store-root-rotation:v1\0";
const TRUST_STORE_UPDATE_LABEL: &str = "trust store update";
const FLAG_HAS_NOT_BEFORE: u8 = 1 << 6;
const FLAG_HAS_EXPIRES_AT: u8 = 1 << 7;
type Blake3Map<V> = BTreeMap<Blake3Hash, V>;
type ValidityWindow = (Option<u64>, Option<u64>);
pub(crate) fn validate_c2sp_signer_name(signer_name: &str) -> Result<(), IntegrityError> {
  check_bounded_str(signer_name.len(), MAX_C2SP_SIGNER_NAME_BYTES, "C2SP signer name bytes", Some("C2SP signer name cannot be empty"))?;
  (!signer_name.chars().any(|c| c.is_whitespace() || c.is_control() || c == '+')).then_some(()).ok_or_else(|| ser_err("C2SP signer name must not contain whitespace, control characters, or '+'"))
}
/// Compact O(1) bitmask of roles authorized for a [`TrustStore`] public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyRoles(u8);
impl KeyRoles {
  pub const NONE: Self = Self(0);
  pub const ROOT: Self = Self(1 << 0);
  pub const CHECKPOINT: Self = Self(1 << 1);
  pub const WASM_PLUGIN: Self = Self(1 << 2);
  pub const WITNESS: Self = Self(1 << 3);
  pub const OPERATIONAL: Self = Self(Self::CHECKPOINT.0 | Self::WASM_PLUGIN.0);
  pub const ALL: Self = Self(Self::ROOT.0 | Self::CHECKPOINT.0 | Self::WASM_PLUGIN.0 | Self::WITNESS.0);
  pub const fn bits(self) -> u8 {
    self.0
  }
  pub const fn from_bits(bits: u8) -> Option<Self> {
    if (bits & !Self::ALL.0) == 0 { Some(Self(bits)) } else { None }
  }
  pub const fn is_empty(self) -> bool {
    self.0 == 0
  }
  pub const fn contains(self, required: Self) -> bool {
    (self.0 & required.0) == required.0
  }
  pub const fn union(self, other: Self) -> Self {
    Self(self.0 | other.0)
  }
  pub const fn intersection(self, other: Self) -> Self {
    Self(self.0 & other.0)
  }
}
macro_rules! impl_roles_bitops {
  ($($tr:ident, $fn:ident, $atr:ident, $afn:ident, $op:tt);+ $(;)?) => {$(
    impl $tr for KeyRoles { type Output = Self; #[inline] fn $fn(self, rhs: Self) -> Self { Self(self.0 $op rhs.0) } }
    impl $atr for KeyRoles { #[inline] fn $afn(&mut self, rhs: Self) { self.0 = self.0 $op rhs.0; } }
  )+};
}
impl_roles_bitops!(BitOr, bitor, BitOrAssign, bitor_assign, |; BitAnd, bitand, BitAndAssign, bitand_assign, &);
impl fmt::Display for KeyRoles {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let mut sep = "";
    for (flag, name) in [(Self::ROOT, "ROOT"), (Self::CHECKPOINT, "CHECKPOINT"), (Self::WASM_PLUGIN, "WASM_PLUGIN"), (Self::WITNESS, "WITNESS")] {
      self.contains(flag).then(|| (write!(f, "{sep}{name}"), sep = "|").0).transpose()?;
    }
    if sep.is_empty() { f.write_str("NONE") } else { Ok(()) }
  }
}
#[derive(Debug, Clone, PartialEq, Eq)]
struct TrustStoreEntry {
  key: MlDsa65PublicKey,
  not_before: u64,
  expires_at: u64,
  meta: u8,
}
impl TrustStoreEntry {
  fn new(key: MlDsa65PublicKey, nb: Option<u64>, exp: Option<u64>, roles: KeyRoles) -> Self {
    let mut e = Self { key, not_before: 0, expires_at: u64::MAX, meta: 0 };
    e.set_window_and_roles((nb, exp), roles);
    e
  }
  #[inline(always)]
  const fn roles(&self) -> KeyRoles {
    KeyRoles(self.meta & KeyRoles::ALL.bits())
  }
  fn window(&self) -> ValidityWindow {
    ((self.meta & FLAG_HAS_NOT_BEFORE != 0).then_some(self.not_before), (self.meta & FLAG_HAS_EXPIRES_AT != 0).then_some(self.expires_at))
  }
  fn set_window_and_roles(&mut self, (nb, exp): ValidityWindow, roles: KeyRoles) {
    (self.not_before, self.expires_at, self.meta) =
      (nb.unwrap_or(0), exp.unwrap_or(u64::MAX), roles.bits() | if nb.is_some() { FLAG_HAS_NOT_BEFORE } else { 0 } | if exp.is_some() { FLAG_HAS_EXPIRES_AT } else { 0 });
  }
}
fn validate_window(id: &Blake3Hash, nb: Option<u64>, exp: Option<u64>) -> Result<(), IntegrityError> {
  nb.zip(exp).filter(|(n, e)| n > e).map_or(Ok(()), |(n, e)| Err(IntegrityError::InvalidKey(format!("inverted validity window for ML-DSA-65 key {id}: not_before {n} > expires_at {e}"))))
}
fn intersect_windows(id: &Blake3Hash, a: ValidityWindow, b: ValidityWindow) -> Result<ValidityWindow, IntegrityError> {
  let (nb, exp) = (a.0.zip(b.0).map(|(x, y)| x.max(y)).or(a.0).or(b.0), a.1.zip(b.1).map(|(x, y)| x.min(y)).or(a.1).or(b.1));
  validate_window(id, nb, exp)?;
  Ok((nb, exp))
}
fn validate_roles(id: &Blake3Hash, roles: KeyRoles) -> Result<(), IntegrityError> {
  (!roles.is_empty()).then_some(()).ok_or_else(|| IntegrityError::InvalidKey(format!("ML-DSA-65 key {id} must have at least one non-empty KeyRoles bit")))
}
fn intersect_roles(id: &Blake3Hash, a: KeyRoles, b: KeyRoles) -> Result<KeyRoles, IntegrityError> {
  let next = a & b;
  (!next.is_empty()).then_some(next).ok_or_else(|| IntegrityError::InvalidKey(format!("disjoint roles for ML-DSA-65 key {id}: {a} & {b} yields NONE")))
}
/// Canonical sorted ML-DSA-65 trust store with permanent revocation tracking, optional key validity windows,
/// optional canonical witness signer-name bindings, and zero-allocation canonical serde.
#[derive(Debug, Clone, Default)]
pub struct TrustStore {
  entries: Blake3Map<Option<TrustStoreEntry>>,
  signer_names: Blake3Map<String>,
  active_len: usize,
  revoked_len: usize,
  version: u64,
}
impl PartialEq for TrustStore {
  fn eq(&self, o: &Self) -> bool {
    (self.version, self.active_len, self.revoked_len) == (o.version, o.active_len, o.revoked_len) && self.entries == o.entries && self.signer_names == o.signer_names
  }
}
impl Eq for TrustStore {}
/// Proof-of-possession counter-signature from an incoming `KeyRoles::ROOT` key during root rotation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootCounterSignature {
  pub key_id: Blake3Hash,
  pub signature: MlDsa65Signature,
}
/// Postcard-native payload for a signed monotonic [`TrustStore`] update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustStoreUpdate {
  pub version: u64,
  pub expires_at: u64,
  pub store: TrustStore,
  pub counter_signature: Option<RootCounterSignature>,
}
pub type SignedTrustStoreUpdate = SignedEnvelope<TrustStoreUpdate>;
impl TrustStoreUpdate {
  pub fn signing_payload(envelope_version: u16, key_id: &Blake3Hash, body: &Self) -> Blake3Hash {
    let mut h = StackBlake3Hasher::<128>::new();
    let d = body.store.digest(TRUST_STORE_UPDATE_DOMAIN);
    [TRUST_STORE_UPDATE_DOMAIN, &envelope_version.to_le_bytes(), key_id.as_bytes(), &body.version.to_le_bytes(), &body.expires_at.to_le_bytes(), d.as_bytes()].into_iter().for_each(|p| h.update(p));
    h.finalize()
  }
  pub fn counter_signing_payload(envelope_version: u16, old_key_id: &Blake3Hash, new_key_id: &Blake3Hash, body: &Self) -> Blake3Hash {
    let mut h = StackBlake3Hasher::<192>::new();
    let d = body.store.digest(TRUST_STORE_ROTATION_DOMAIN);
    [TRUST_STORE_ROTATION_DOMAIN, &envelope_version.to_le_bytes(), old_key_id.as_bytes(), new_key_id.as_bytes(), &body.version.to_le_bytes(), &body.expires_at.to_le_bytes(), d.as_bytes()]
      .into_iter()
      .for_each(|p| h.update(p));
    h.finalize()
  }
  fn counter_sign_with(update: &mut SignedTrustStoreUpdate, new_sk: &MlDsa65SecretKey, deterministic: bool) -> Result<(), IntegrityError> {
    check_version(update.version, TRUST_STORE_UPDATE_VERSION, TRUST_STORE_UPDATE_LABEL)?;
    let new_key_id = new_sk.key_id();
    let digest = Self::counter_signing_payload(update.version, &update.key_id, &new_key_id, &update.body);
    let signature = sign_digest(new_sk, &digest, TRUST_STORE_ROTATION_CONTEXT, deterministic)?;
    update.body.counter_signature = Some(RootCounterSignature { key_id: new_key_id, signature });
    Ok(())
  }
  fn sign_rotation_with(old_sk: &MlDsa65SecretKey, new_sk: &MlDsa65SecretKey, version: u64, expires_at: u64, store: TrustStore, deterministic: bool) -> Result<SignedTrustStoreUpdate, IntegrityError> {
    let mut update =
      SignedEnvelope::sign_with(old_sk, TRUST_STORE_UPDATE_VERSION, Self { version, expires_at, store, counter_signature: None }, Self::signing_payload, TRUST_STORE_UPDATE_CONTEXT, deterministic)?;
    Self::counter_sign_with(&mut update, new_sk, deterministic)?;
    Ok(update)
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn sign(sk: &MlDsa65SecretKey, version: u64, expires_at: u64, store: TrustStore) -> Result<SignedTrustStoreUpdate, IntegrityError> {
    SignedEnvelope::sign_with(sk, TRUST_STORE_UPDATE_VERSION, Self { version, expires_at, store, counter_signature: None }, Self::signing_payload, TRUST_STORE_UPDATE_CONTEXT, false)
  }
  pub fn sign_deterministic(sk: &MlDsa65SecretKey, version: u64, expires_at: u64, store: TrustStore) -> Result<SignedTrustStoreUpdate, IntegrityError> {
    SignedEnvelope::sign_with(sk, TRUST_STORE_UPDATE_VERSION, Self { version, expires_at, store, counter_signature: None }, Self::signing_payload, TRUST_STORE_UPDATE_CONTEXT, true)
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn sign_rotation(old_sk: &MlDsa65SecretKey, new_sk: &MlDsa65SecretKey, version: u64, expires_at: u64, store: TrustStore) -> Result<SignedTrustStoreUpdate, IntegrityError> {
    Self::sign_rotation_with(old_sk, new_sk, version, expires_at, store, false)
  }
  pub fn sign_rotation_deterministic(old_sk: &MlDsa65SecretKey, new_sk: &MlDsa65SecretKey, version: u64, expires_at: u64, store: TrustStore) -> Result<SignedTrustStoreUpdate, IntegrityError> {
    Self::sign_rotation_with(old_sk, new_sk, version, expires_at, store, true)
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn counter_sign(update: &mut SignedTrustStoreUpdate, new_sk: &MlDsa65SecretKey) -> Result<(), IntegrityError> {
    Self::counter_sign_with(update, new_sk, false)
  }
  pub fn counter_sign_deterministic(update: &mut SignedTrustStoreUpdate, new_sk: &MlDsa65SecretKey) -> Result<(), IntegrityError> {
    Self::counter_sign_with(update, new_sk, true)
  }
  pub fn from_postcard(bytes: &[u8]) -> Result<SignedTrustStoreUpdate, IntegrityError> {
    Self::from_postcard_with_max_bytes(bytes, DEFAULT_MAX_POSTCARD_BYTES)
  }
  pub fn from_postcard_with_max_bytes(bytes: &[u8], max_bytes: usize) -> Result<SignedTrustStoreUpdate, IntegrityError> {
    let err = ErrorSlot::default();
    let seed = SignedEnvelope::de_seed(TRUST_STORE_UPDATE_VERSION, TRUST_STORE_UPDATE_LABEL, &err, TrustStoreUpdateSeed(&err));
    decode_postcard_canonical_seed_with_limits(seed, bytes, max_bytes, DEFAULT_MAX_POSTCARD_DEPTH, "postcard bytes", TRUST_STORE_UPDATE_LABEL, &err)
  }
}
impl TrustStore {
  pub const DEFAULT_MAX_TRUST_STORE_FILE_BYTES: usize = DEFAULT_MAX_POSTCARD_BYTES;
  pub const DEFAULT_MAX_TRUST_STORE_DIR_FILES: usize = 256;
  pub const DEFAULT_MAX_TRUST_STORE_KEYS: usize = 1024;
  pub const DEFAULT_MAX_TRUST_STORE_REVOKED: usize = 4096;
  pub fn new() -> Self {
    Self::default()
  }
  pub fn with_key(mut self, pk: MlDsa65PublicKey) -> Self {
    let _ = self.insert(pk);
    self
  }
  #[cfg(feature = "ledger")]
  pub fn key_ids_by_prefix(&self, prefix: [u8; 4]) -> impl Iterator<Item = &Blake3Hash> {
    let mut lo = [0u8; 32];
    let mut hi = [0xFFu8; 32];
    lo[..4].copy_from_slice(&prefix);
    hi[..4].copy_from_slice(&prefix);
    self.entries.range(Blake3Hash::from_bytes(lo)..=Blake3Hash::from_bytes(hi)).map(|(id, _)| id)
  }
  fn upsert_active(&mut self, id: Blake3Hash, incoming: TrustStoreEntry, max_keys: Option<usize>) -> Result<(), IntegrityError> {
    let roles = incoming.roles();
    validate_roles(&id, roles)?;
    match self.entries.entry(id) {
      Entry::Occupied(mut occ) => {
        let Some(ex) = occ.get_mut() else { return Err(IntegrityError::InvalidKey(format!("cannot insert revoked ML-DSA-65 key {id}"))) };
        let (w, r) = (intersect_windows(&id, ex.window(), incoming.window())?, intersect_roles(&id, ex.roles(), roles)?);
        ex.set_window_and_roles(w, r);
      }
      Entry::Vacant(vac) => {
        if let Some(limit) = max_keys {
          check_limit(self.active_len.saturating_add(1), limit, "trust store keys")?;
        }
        vac.insert(Some(incoming));
        self.active_len += 1;
      }
    }
    Ok(())
  }
  pub fn signer_name(&self, id: &Blake3Hash) -> Option<&str> {
    self.signer_names.get(id).map(String::as_str)
  }
  pub fn set_signer_name(&mut self, id: &Blake3Hash, signer_name: impl Into<String>) -> Result<(), IntegrityError> {
    self.resolve_key(id)?;
    let signer_name = signer_name.into();
    validate_c2sp_signer_name(&signer_name)?;
    self.signer_names.insert(*id, signer_name);
    Ok(())
  }
  pub fn remove(&mut self, id: &Blake3Hash) -> Option<MlDsa65PublicKey> {
    let Entry::Occupied(occ) = self.entries.entry(*id) else { return None };
    let e = occ.get().is_some().then(|| occ.remove()).flatten()?;
    self.active_len -= 1;
    self.signer_names.remove(id);
    Some(e.key)
  }
  pub fn revoke(&mut self, id: Blake3Hash) -> bool {
    self.signer_names.remove(&id);
    let prev = self.entries.insert(id, None);
    let false = matches!(prev, Some(None)) else { return false };
    self.active_len -= usize::from(prev.is_some());
    self.revoked_len += 1;
    true
  }
  #[inline(always)]
  fn active_entry(&self, id: &Blake3Hash) -> Option<&TrustStoreEntry> {
    self.entries.get(id)?.as_ref()
  }
  #[inline]
  pub fn get(&self, id: &Blake3Hash) -> Option<&MlDsa65PublicKey> {
    self.active_entry(id).map(|e| &e.key)
  }
  #[inline]
  pub fn validity_window(&self, id: &Blake3Hash) -> Option<ValidityWindow> {
    self.active_entry(id).map(TrustStoreEntry::window)
  }
  #[inline]
  pub fn roles(&self, id: &Blake3Hash) -> Option<KeyRoles> {
    self.active_entry(id).map(TrustStoreEntry::roles)
  }
  #[cold]
  #[inline(never)]
  fn slot_err(id: &Blake3Hash, slot: Option<&Option<TrustStoreEntry>>, required: Option<KeyRoles>, now: u64) -> IntegrityError {
    match slot {
      Some(Some(e)) if now < e.not_before => IntegrityError::NotYetValid { key_id: *id, not_before: e.not_before, now },
      Some(Some(e)) if now > e.expires_at => IntegrityError::Expired { key_id: *id, expires_at: e.expires_at, now },
      Some(Some(e)) => IntegrityError::UnauthorizedRole { key_id: *id, required: required.unwrap_or(KeyRoles::NONE), actual: e.roles() },
      Some(None) => IntegrityError::RevokedKey(*id),
      None => IntegrityError::UntrustedKey(*id),
    }
  }
  #[inline(always)]
  fn resolve_slot(&self, id: &Blake3Hash, now: Option<u64>, required: Option<KeyRoles>) -> Result<&MlDsa65PublicKey, IntegrityError> {
    let slot = self.entries.get(id);
    if let Some(Some(e)) = slot
      && now.is_none_or(|t| t >= e.not_before && t <= e.expires_at)
      && required.is_none_or(|r| !r.is_empty() && (e.meta & r.bits()) == r.bits())
    {
      return Ok(&e.key);
    }
    Err(Self::slot_err(id, slot, required, now.unwrap_or(0)))
  }
  #[inline]
  pub fn resolve_key(&self, id: &Blake3Hash) -> Result<&MlDsa65PublicKey, IntegrityError> {
    self.resolve_slot(id, None, None)
  }
  #[inline]
  pub fn resolve_key_at(&self, id: &Blake3Hash, now_unix_secs: u64) -> Result<&MlDsa65PublicKey, IntegrityError> {
    self.resolve_slot(id, Some(now_unix_secs), None)
  }
  #[inline]
  pub fn resolve_key_for_role_at(&self, id: &Blake3Hash, required: KeyRoles, now_unix_secs: u64) -> Result<&MlDsa65PublicKey, IntegrityError> {
    self.resolve_slot(id, Some(now_unix_secs), Some(required))
  }
  #[inline]
  pub fn contains(&self, id: &Blake3Hash) -> bool {
    self.active_entry(id).is_some()
  }
  #[inline]
  pub fn is_revoked(&self, id: &Blake3Hash) -> bool {
    matches!(self.entries.get(id), Some(None))
  }
  pub fn len(&self) -> usize {
    self.active_len
  }
  pub fn is_empty(&self) -> bool {
    self.active_len == 0
  }
  pub fn revoked_len(&self) -> usize {
    self.revoked_len
  }
  pub fn version(&self) -> u64 {
    self.version
  }
  fn resolve_effective_root_at<'a>(&self, inc: &'a TrustStore, id: &Blake3Hash, now: u64) -> Result<&'a MlDsa65PublicKey, IntegrityError> {
    if self.is_revoked(id) {
      return Err(IntegrityError::RevokedKey(*id));
    }
    inc.resolve_slot(id, Some(now), Some(KeyRoles::ROOT))
  }
  pub fn verify_signed_update(&self, update: &SignedTrustStoreUpdate) -> Result<Blake3Hash, IntegrityError> {
    self.verify_signed_update_at(update, current_unix_secs("verify_signed_update_at")?)
  }
  pub fn verify_signed_update_at(&self, update: &SignedTrustStoreUpdate, now: u64) -> Result<Blake3Hash, IntegrityError> {
    check_version(update.version, TRUST_STORE_UPDATE_VERSION, TRUST_STORE_UPDATE_LABEL)?;
    let expected_version = self.version.checked_add(1).ok_or(IntegrityError::TrustStoreVersionOverflow { current_version: self.version })?;
    if update.body.version <= self.version {
      return Err(IntegrityError::TrustStoreRollback { current_version: self.version, update_version: update.body.version });
    }
    if update.body.version != expected_version {
      return Err(IntegrityError::TrustStoreVersionSkip { current_version: self.version, expected_version, update_version: update.body.version });
    }
    (now <= update.body.expires_at).then_some(()).ok_or(IntegrityError::TrustStoreExpired { version: update.body.version, expires_at: update.body.expires_at, now })?;
    let signer =
      update.verify_with_trust_store_for_role_at(TRUST_STORE_UPDATE_VERSION, self, KeyRoles::ROOT, now, TrustStoreUpdate::signing_payload, TRUST_STORE_UPDATE_CONTEXT, TRUST_STORE_UPDATE_LABEL)?;
    let inc = &update.body.store;
    let has_active_root = inc.entries.iter().any(|(id, slot)| !self.is_revoked(id) && slot.as_ref().is_some_and(|e| e.roles().contains(KeyRoles::ROOT) && now >= e.not_before && now <= e.expires_at));
    if !has_active_root {
      return Err(IntegrityError::TrustStoreRootLockout { version: update.body.version });
    }
    let old_root_remains_active = self.resolve_effective_root_at(inc, &signer, now).is_ok();
    let cosig = match update.body.counter_signature.as_ref() {
      Some(c) => Some(c),
      None if !old_root_remains_active => return Err(IntegrityError::TrustStoreMissingRootCounterSignature { version: update.body.version, old_key_id: signer }),
      None => None,
    };
    if let Some(c) = cosig {
      let new_pk = self.resolve_effective_root_at(inc, &c.key_id, now)?;
      let digest = TrustStoreUpdate::counter_signing_payload(update.version, &signer, &c.key_id, &update.body);
      new_pk.verify_strict(digest.as_bytes(), &c.signature, TRUST_STORE_ROTATION_CONTEXT)?;
    }
    Ok(signer)
  }
  pub fn apply_signed_update(&mut self, update: &SignedTrustStoreUpdate) -> Result<Blake3Hash, IntegrityError> {
    self.apply_signed_update_at(update, current_unix_secs("apply_signed_update_at")?)
  }
  pub fn apply_signed_update_at(&mut self, update: &SignedTrustStoreUpdate, now_unix_secs: u64) -> Result<Blake3Hash, IntegrityError> {
    let (signer, inc) = (self.verify_signed_update_at(update, now_unix_secs)?, &update.body.store);
    let (mut new_rev, mut next_active) = (0usize, 0usize);
    inc.entries.iter().filter(|(id, _)| !self.is_revoked(id)).try_for_each(|(id, slot)| match slot {
      Some(e) => validate_roles(id, e.roles()).map(|()| next_active += 1),
      None => (new_rev += 1, Ok(())).1,
    })?;
    check_limit(self.revoked_len.saturating_add(new_rev), Self::DEFAULT_MAX_TRUST_STORE_REVOKED, "trust store revocations")?;
    check_limit(next_active, Self::DEFAULT_MAX_TRUST_STORE_KEYS, "trust store keys")?;
    self.entries.retain(|_, slot| slot.is_none());
    (self.active_len, self.version) = (0, update.body.version);
    self.signer_names.clear();
    for (&id, slot) in &inc.entries {
      match slot {
        None => {
          if self.entries.insert(id, None).is_none() {
            self.revoked_len += 1;
          }
        }
        Some(e) => {
          if let Entry::Vacant(vac) = self.entries.entry(id) {
            vac.insert(Some(e.clone()));
            self.active_len += 1;
          }
        }
      }
    }
    for (&id, name) in &inc.signer_names {
      if self.contains(&id) {
        self.signer_names.insert(id, name.clone());
      }
    }
    Ok(signer)
  }
  pub fn keys(&self) -> impl Iterator<Item = (&Blake3Hash, &MlDsa65PublicKey)> {
    self.entries().map(|(id, pk, _)| (id, pk))
  }
  pub fn entries(&self) -> impl Iterator<Item = (&Blake3Hash, &MlDsa65PublicKey, ValidityWindow)> {
    self.entries.iter().filter_map(|(id, s)| s.as_ref().map(|e| (id, &e.key, e.window())))
  }
  pub fn revoked(&self) -> impl Iterator<Item = &Blake3Hash> {
    self.entries.iter().filter_map(|(id, s)| s.is_none().then_some(id))
  }
  pub fn insert(&mut self, pk: MlDsa65PublicKey) -> Result<Blake3Hash, IntegrityError> {
    self.insert_with_window_and_roles(pk, None, None, KeyRoles::OPERATIONAL)
  }
  pub fn insert_with_window(&mut self, pk: MlDsa65PublicKey, not_before: Option<u64>, expires_at: Option<u64>) -> Result<Blake3Hash, IntegrityError> {
    self.insert_with_window_and_roles(pk, not_before, expires_at, KeyRoles::OPERATIONAL)
  }
  pub fn insert_with_roles(&mut self, pk: MlDsa65PublicKey, roles: KeyRoles) -> Result<Blake3Hash, IntegrityError> {
    self.insert_with_window_and_roles(pk, None, None, roles)
  }
  pub fn insert_with_window_and_roles(&mut self, pk: MlDsa65PublicKey, not_before: Option<u64>, expires_at: Option<u64>, roles: KeyRoles) -> Result<Blake3Hash, IntegrityError> {
    let id = pk.key_id();
    (!self.is_revoked(&id)).then_some(()).ok_or_else(|| IntegrityError::InvalidKey(format!("cannot insert revoked ML-DSA-65 key {id}")))?;
    validate_window(&id, not_before, expires_at)?;
    self.upsert_active(id, TrustStoreEntry::new(pk, not_before, expires_at, roles), Some(Self::DEFAULT_MAX_TRUST_STORE_KEYS))?;
    Ok(id)
  }
  pub fn insert_with_window_roles_and_signer_name(
    &mut self, pk: MlDsa65PublicKey, not_before: Option<u64>, expires_at: Option<u64>, roles: KeyRoles, signer_name: impl Into<String>,
  ) -> Result<Blake3Hash, IntegrityError> {
    let signer_name = signer_name.into();
    validate_c2sp_signer_name(&signer_name)?;
    let id = self.insert_with_window_and_roles(pk, not_before, expires_at, roles)?;
    self.signer_names.insert(id, signer_name);
    Ok(id)
  }
  pub fn insert_witness(&mut self, pk: MlDsa65PublicKey, signer_name: impl Into<String>) -> Result<Blake3Hash, IntegrityError> {
    self.insert_with_window_roles_and_signer_name(pk, None, None, KeyRoles::WITNESS, signer_name)
  }
  pub fn try_extend_from(&mut self, other: Self) -> Result<(), IntegrityError> {
    let (mut new_revoked, mut removed_keys, mut new_keys) = (0usize, 0usize, 0usize);
    for (id, slot) in &other.entries {
      match (slot, self.entries.get(id)) {
        (None, Some(None)) => {}
        (None, Some(Some(_))) => {
          new_revoked += 1;
          removed_keys += 1;
          check_limit(self.revoked_len.saturating_add(new_revoked), Self::DEFAULT_MAX_TRUST_STORE_REVOKED, "trust store revocations")?;
        }
        (None, None) => {
          new_revoked += 1;
          check_limit(self.revoked_len.saturating_add(new_revoked), Self::DEFAULT_MAX_TRUST_STORE_REVOKED, "trust store revocations")?;
        }
        (Some(_), Some(None)) => {}
        (Some(entry), Some(Some(ex))) => {
          intersect_windows(id, ex.window(), entry.window())?;
          intersect_roles(id, ex.roles(), entry.roles())?;
          if let (Some(a), Some(b)) = (self.signer_names.get(id), other.signer_names.get(id))
            && a != b
          {
            return Err(IntegrityError::InvalidKey(format!("conflicting signer names for ML-DSA-65 key {id}: {a:?} vs {b:?}")));
          }
        }
        (Some(entry), None) => {
          validate_roles(id, entry.roles())?;
          new_keys += 1;
        }
      }
    }
    check_limit((self.active_len - removed_keys).saturating_add(new_keys), Self::DEFAULT_MAX_TRUST_STORE_KEYS, "trust store keys")?;
    for (id, slot) in other.entries {
      match slot {
        None => {
          self.revoke(id);
        }
        Some(e) if !self.is_revoked(&id) => {
          self.upsert_active(id, e, None)?;
        }
        Some(_) => {}
      }
    }
    for (id, name) in other.signer_names {
      if self.contains(&id) {
        self.signer_names.entry(id).or_insert(name);
      }
    }
    self.version = self.version.max(other.version);
    Ok(())
  }
  pub fn extend_from(&mut self, other: Self) -> Result<(), IntegrityError> {
    self.try_extend_from(other)
  }
  fn from_wire(
    wire_keys: Vec<MlDsa65PublicKey>, revoked: Vec<Blake3Hash>, windows: Vec<ValidityWindow>, version: u64, roles: Vec<u8>, wire_signer_names: Vec<(Blake3Hash, String)>,
  ) -> Result<Self, IntegrityError> {
    let klen = wire_keys.len();
    (windows.len() == klen).then_some(()).ok_or_else(|| ser_err(format!("trust store validity windows count ({}) does not match key count ({klen})", windows.len())))?;
    (roles.len() == klen).then_some(()).ok_or_else(|| ser_err(format!("trust store key roles count ({}) does not match key count ({klen})", roles.len())))?;
    check_limit(wire_signer_names.len(), Self::DEFAULT_MAX_TRUST_STORE_KEYS, "trust store signer names")?;
    let mut store = Self { version, ..Self::default() };
    revoked.into_iter().for_each(|id| _ = store.revoke(id));
    for ((key, (nb, exp)), rb) in wire_keys.into_iter().zip(windows).zip(roles) {
      let kr = KeyRoles::from_bits(rb).filter(|r| !r.is_empty()).ok_or_else(|| ser_err(format!("{} trust store key roles bitmask 0x{rb:02x}", if rb == 0 { "empty" } else { "invalid" })))?;
      let id = key.key_id();
      validate_window(&id, nb, exp)?;
      (!store.is_revoked(&id)).then(|| store.upsert_active(id, TrustStoreEntry::new(key, nb, exp, kr), None)).transpose()?;
    }
    let mut prev_id: Option<Blake3Hash> = None;
    for (id, name) in wire_signer_names {
      if let Some(p) = prev_id.replace(id).filter(|&p| id <= p) {
        return Err(ser_err(format!("{} trust store signer name entry for ML-DSA-65 key {id}", if id == p { "duplicate" } else { "out-of-order" })));
      }
      validate_c2sp_signer_name(&name)?;
      match store.entries.get(&id) {
        Some(Some(_)) => _ = store.signer_names.insert(id, name),
        slot => return Err(ser_err(format!("trust store signer name bound to {} ML-DSA-65 key {id}", if slot.is_some() { "revoked" } else { "unknown" }))),
      }
    }
    Ok(store)
  }
  fn check_limits(&self) -> Result<(), IntegrityError> {
    check_limit(self.active_len, Self::DEFAULT_MAX_TRUST_STORE_KEYS, "trust store keys")?;
    check_limit(self.revoked_len, Self::DEFAULT_MAX_TRUST_STORE_REVOKED, "trust store revocations")?;
    check_limit(self.signer_names.len(), Self::DEFAULT_MAX_TRUST_STORE_KEYS, "trust store signer names")
  }
  pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
    self.check_limits()?;
    let mut buf = Vec::with_capacity((self.active_len * (ML_DSA_65_PUBLIC_KEY_LEN + 8) + self.revoked_len * 32 + self.signer_names.len() * 48 + 32).min(DEFAULT_MAX_POSTCARD_BYTES));
    encode_postcard_into_bounded(self, &mut buf, DEFAULT_MAX_POSTCARD_BYTES).map_err(|err| map_encode_bounded_err(self, err, "trust store bytes"))?;
    Ok(buf)
  }
  pub fn from_postcard(bytes: &[u8]) -> Result<Self, IntegrityError> {
    check_limit(bytes.len(), DEFAULT_MAX_POSTCARD_BYTES, "trust store bytes")?;
    if let Some(pk) = (bytes.len() == ML_DSA_65_PUBLIC_KEY_LEN).then(|| MlDsa65PublicKey::try_from_slice(bytes).ok()).flatten() {
      return Ok(Self::new().with_key(pk));
    }
    let err = ErrorSlot::default();
    match decode_postcard_canonical_seed_with_limits(TrustStoreSeed(Some(&err)), bytes, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, "trust store bytes", "trust store", &err) {
      Ok(store) => Ok(store),
      Err(primary_err) => {
        let pk_err = ErrorSlot::default();
        decode_postcard_canonical_seed_with_limits(
          MlDsa65PublicKey::de_seed(Some(&pk_err)),
          bytes,
          DEFAULT_MAX_POSTCARD_BYTES,
          DEFAULT_MAX_POSTCARD_DEPTH,
          "trust store bytes",
          "ML-DSA-65 public key",
          &pk_err,
        )
        .map(|pk| Self::new().with_key(pk))
        .map_err(|_| primary_err)
      }
    }
  }
  pub fn digest(&self, domain: &[u8]) -> Blake3Hash {
    let mut h = StackBlake3Hasher::<8192>::new();
    h.update_len_prefixed(domain);
    h.update(&self.version.to_le_bytes());
    h.update(&(self.active_len as u64).to_le_bytes());
    for (id, slot) in &self.entries {
      let Some(e) = slot else { continue };
      h.update(id.as_bytes());
      let (nb, exp) = e.window();
      for bound in [nb, exp] {
        h.update(&[u8::from(bound.is_some())]);
        if let Some(ts) = bound {
          h.update(&ts.to_le_bytes());
        }
      }
      h.update(&[e.roles().bits()]);
    }
    h.update(&(self.revoked_len as u64).to_le_bytes());
    for (id, slot) in &self.entries {
      if slot.is_none() {
        h.update(id.as_bytes());
      }
    }
    h.update(&(self.signer_names.len() as u64).to_le_bytes());
    for (id, name) in &self.signer_names {
      h.update(id.as_bytes());
      h.update_len_prefixed(name.as_bytes());
    }
    h.finalize()
  }
}
#[derive(Clone, Copy)]
struct SignerNameEntrySeed<'a>(Option<&'a ErrorSlot>);
impl_seq_seed!(
  SignerNameEntrySeed<'_> => (Blake3Hash, String),
  expecting: "trust store signer name entry",
  de: |s, d| d.deserialize_tuple(2, s),
  visit_seq: |s, seq| {
    let id: Blake3Hash = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(0, &s))?;
    let name = seq
      .next_element_seed(bounded_str_seed(MAX_C2SP_SIGNER_NAME_BYTES, "C2SP signer name bytes", Some("C2SP signer name cannot be empty"), s.0))?
      .ok_or_else(|| de::Error::invalid_length(1, &s))?;
    slot_check(s.0, validate_c2sp_signer_name(&name))?;
    Ok((id, name))
  }
);
#[derive(Clone, Copy)]
struct TrustStoreSeed<'a>(Option<&'a ErrorSlot>);
impl_seq_seed!(
  TrustStoreSeed<'_> => TrustStore,
  expecting: "trust store",
  de: |s, d| d.deserialize_tuple(6, s),
  visit_seq: |s, seq| {
    let keys = seq
      .next_element_seed(bounded_seq_seed(TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, "trust store keys", s.0, MlDsa65PublicKey::de_seed(s.0)))?
      .ok_or_else(|| de::Error::invalid_length(0, &s))?;
    let revoked = seq
      .next_element_seed(bounded_seq_seed(TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED, "trust store revocations", s.0, core::marker::PhantomData::<Blake3Hash>))?
      .ok_or_else(|| de::Error::invalid_length(1, &s))?;
    let windows = seq
      .next_element_seed(bounded_seq_seed(TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, "trust store keys", s.0, core::marker::PhantomData::<ValidityWindow>))?
      .ok_or_else(|| de::Error::invalid_length(2, &s))?;
    let version: u64 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(3, &s))?;
    let roles = seq
      .next_element_seed(bounded_seq_seed(TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, "trust store key roles", s.0, core::marker::PhantomData::<u8>))?
      .ok_or_else(|| de::Error::invalid_length(4, &s))?;
    let signer_names = seq
      .next_element_seed(bounded_seq_seed(TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, "trust store signer names", s.0, SignerNameEntrySeed(s.0)))?
      .ok_or_else(|| de::Error::invalid_length(5, &s))?;
    slot_check(s.0, TrustStore::from_wire(keys, revoked, windows, version, roles, signer_names))
  }
);
#[derive(Clone, Copy)]
struct RootCounterSignatureSeed<'a>(&'a ErrorSlot);
impl_seq_seed!(
  RootCounterSignatureSeed<'_> => RootCounterSignature,
  expecting: "root counter-signature",
  de: |s, d| d.deserialize_struct("RootCounterSignature", &["key_id", "signature"], s),
  visit_seq: |s, seq| {
    let key_id: Blake3Hash = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(0, &s))?;
    let signature = seq.next_element_seed(MlDsa65Signature::de_seed(Some(s.0)))?.ok_or_else(|| de::Error::invalid_length(1, &s))?;
    Ok(RootCounterSignature { key_id, signature })
  }
);
#[derive(Clone, Copy)]
struct OptionRootCounterSignatureSeed<'a>(&'a ErrorSlot);
impl<'de> de::Visitor<'de> for OptionRootCounterSignatureSeed<'_> {
  type Value = Option<RootCounterSignature>;
  fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("optional root counter-signature")
  }
  fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
    Ok(None)
  }
  fn visit_some<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
    de::DeserializeSeed::deserialize(RootCounterSignatureSeed(self.0), d).map(Some)
  }
}
impl<'de> de::DeserializeSeed<'de> for OptionRootCounterSignatureSeed<'_> {
  type Value = Option<RootCounterSignature>;
  fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
    d.deserialize_option(self)
  }
}
struct TrustStoreUpdateSeed<'a>(&'a ErrorSlot);
impl_seq_seed!(
  TrustStoreUpdateSeed<'_> => TrustStoreUpdate,
  expecting: "trust store update",
  de: |s, d| d.deserialize_struct("TrustStoreUpdate", &["version", "expires_at", "store", "counter_signature"], s),
  visit_seq: |s, seq| {
    let version: u64 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(0, &s))?;
    let expires_at: u64 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(1, &s))?;
    let store = seq.next_element_seed(TrustStoreSeed(Some(s.0)))?.ok_or_else(|| de::Error::invalid_length(2, &s))?;
    let counter_signature = seq.next_element_seed(OptionRootCounterSignatureSeed(s.0))?.ok_or_else(|| de::Error::invalid_length(3, &s))?;
    Ok(TrustStoreUpdate { version, expires_at, store, counter_signature })
  }
);
struct IterSeq<F>(usize, F);
impl<F, I> Serialize for IterSeq<F>
where
  F: Fn() -> I,
  I: Iterator,
  I::Item: Serialize,
{
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    let mut seq = s.serialize_seq(Some(self.0))?;
    for item in (self.1)() {
      seq.serialize_element(&item)?;
    }
    seq.end()
  }
}
impl Serialize for TrustStore {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    self.check_limits().map_err(serde::ser::Error::custom)?;
    (
      IterSeq(self.active_len, || self.entries.values().flatten().map(|e| &e.key)),
      IterSeq(self.revoked_len, || self.entries.iter().filter_map(|(id, slot)| slot.is_none().then_some(id))),
      IterSeq(self.active_len, || self.entries.values().flatten().map(TrustStoreEntry::window)),
      self.version,
      IterSeq(self.active_len, || self.entries.values().flatten().map(|e| e.roles().bits())),
      IterSeq(self.signer_names.len(), || self.signer_names.iter().map(|(id, name)| (id, name.as_str()))),
    )
      .serialize(s)
  }
}
impl<'de> Deserialize<'de> for TrustStore {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    de::DeserializeSeed::deserialize(TrustStoreSeed(None), d)
  }
}
