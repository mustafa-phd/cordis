use crate::codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, decode_postcard_canonical_seed_with_limits, encode_postcard_into_bounded};
use crate::error::{BoundedSeqSeed, BoundedStrSeed, ErrorSlot, IntegrityError, check_bounded_str, check_limit, check_version, map_encode_bounded_err, ser_err, slot_check};
use crate::fxhash::FxHashMap;
use crate::hash::{Blake3Hash, StackBlake3Hasher};
use crate::pqc::{ML_DSA_65_PUBLIC_KEY_LEN, MlDsa65PublicKey, MlDsa65PublicKeySeed, MlDsa65SecretKey, SignedEnvelope, SignedEnvelopeSeed, current_unix_secs};
use serde::de;
use serde::ser::SerializeSeq;
use serde::{Deserialize, Serialize};
use std::collections::hash_map::Entry;
use std::fmt;
use std::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};

pub(crate) const MAX_C2SP_SIGNER_NAME_BYTES: usize = 256;
pub const TRUST_STORE_UPDATE_VERSION: u16 = 1;
const TRUST_STORE_UPDATE_CONTEXT: &[u8] = b"cordis:integrity:trust-store-update:v1";
const TRUST_STORE_UPDATE_DOMAIN: &[u8] = b"cordis:integrity:trust-store-update:v1\0";
const TRUST_STORE_UPDATE_LABEL: &str = "trust store update";
const FLAG_HAS_NOT_BEFORE: u8 = 1 << 6;
const FLAG_HAS_EXPIRES_AT: u8 = 1 << 7;
type Blake3Map<V> = FxHashMap<Blake3Hash, V>;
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
#[cfg(feature = "ledger")]
fn key_prefix(id: &Blake3Hash) -> [u8; 4] {
  let [b0, b1, b2, b3, ..] = *id.as_bytes();
  [b0, b1, b2, b3]
}
#[cfg(feature = "ledger")]
fn unindex_prefix_map(prefix_index: &mut FxHashMap<[u8; 4], Vec<Blake3Hash>>, id: &Blake3Hash) {
  let Entry::Occupied(mut occ) = prefix_index.entry(key_prefix(id)) else { return };
  occ.get_mut().retain(|x| x != id);
  occ.get().is_empty().then(|| occ.remove());
}
/// O(1) ML-DSA-65 trust store with permanent revocation tracking, optional key validity windows,
/// optional canonical witness signer-name bindings, and canonical sorted serde.
#[derive(Debug, Clone, Default)]
pub struct TrustStore {
  entries: Blake3Map<Option<TrustStoreEntry>>,
  #[cfg(feature = "ledger")]
  prefix_index: FxHashMap<[u8; 4], Vec<Blake3Hash>>,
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
/// Postcard-native payload for a signed monotonic [`TrustStore`] update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustStoreUpdate {
  pub version: u64,
  pub expires_at: u64,
  pub store: TrustStore,
}
pub type SignedTrustStoreUpdate = SignedEnvelope<TrustStoreUpdate>;
impl TrustStoreUpdate {
  pub fn signing_payload(envelope_version: u16, key_id: &Blake3Hash, body: &Self) -> Blake3Hash {
    let mut h = StackBlake3Hasher::<128>::new();
    let d = body.store.digest(TRUST_STORE_UPDATE_DOMAIN);
    [TRUST_STORE_UPDATE_DOMAIN, &envelope_version.to_le_bytes(), key_id.as_bytes(), &body.version.to_le_bytes(), &body.expires_at.to_le_bytes(), d.as_bytes()].into_iter().for_each(|p| h.update(p));
    h.finalize()
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn sign(sk: &MlDsa65SecretKey, version: u64, expires_at: u64, store: TrustStore) -> Result<SignedTrustStoreUpdate, IntegrityError> {
    SignedEnvelope::sign_with(sk, TRUST_STORE_UPDATE_VERSION, Self { version, expires_at, store }, Self::signing_payload, TRUST_STORE_UPDATE_CONTEXT, false)
  }
  pub fn sign_deterministic(sk: &MlDsa65SecretKey, version: u64, expires_at: u64, store: TrustStore) -> Result<SignedTrustStoreUpdate, IntegrityError> {
    SignedEnvelope::sign_with(sk, TRUST_STORE_UPDATE_VERSION, Self { version, expires_at, store }, Self::signing_payload, TRUST_STORE_UPDATE_CONTEXT, true)
  }
  pub fn from_postcard(bytes: &[u8]) -> Result<SignedTrustStoreUpdate, IntegrityError> {
    Self::from_postcard_with_max_bytes(bytes, DEFAULT_MAX_POSTCARD_BYTES)
  }
  pub fn from_postcard_with_max_bytes(bytes: &[u8], max_bytes: usize) -> Result<SignedTrustStoreUpdate, IntegrityError> {
    let err = ErrorSlot::new();
    let seed = SignedEnvelopeSeed { expected_version: TRUST_STORE_UPDATE_VERSION, label: TRUST_STORE_UPDATE_LABEL, err: &err, body_seed: TrustStoreUpdateSeed(&err) };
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
  fn index_prefix(&mut self, id: Blake3Hash) {
    let ids = self.prefix_index.entry(key_prefix(&id)).or_default();
    (!ids.contains(&id)).then(|| ids.push(id));
  }
  #[cfg(not(feature = "ledger"))]
  fn index_prefix(&mut self, _: Blake3Hash) {}
  #[cfg(feature = "ledger")]
  pub(crate) fn key_ids_by_prefix(&self, prefix: [u8; 4]) -> &[Blake3Hash] {
    self.prefix_index.get(&prefix).map_or(&[], Vec::as_slice)
  }
  fn insert_active_unchecked(&mut self, id: Blake3Hash, entry: TrustStoreEntry) {
    self.entries.insert(id, Some(entry));
    self.active_len += 1;
    self.index_prefix(id);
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
      Entry::Vacant(_) => {
        max_keys.map_or(Ok(()), |limit| check_limit(self.active_len.saturating_add(1), limit, "trust store keys"))?;
        self.insert_active_unchecked(id, incoming);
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
    #[cfg(feature = "ledger")]
    unindex_prefix_map(&mut self.prefix_index, id);
    Some(e.key)
  }
  pub fn revoke(&mut self, id: Blake3Hash) -> bool {
    self.signer_names.remove(&id);
    let prev = self.entries.insert(id, None);
    let false = matches!(prev, Some(None)) else { return false };
    self.active_len -= usize::from(prev.is_some());
    self.index_prefix(id);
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
  pub fn verify_signed_update(&self, update: &SignedTrustStoreUpdate) -> Result<Blake3Hash, IntegrityError> {
    self.verify_signed_update_at(update, current_unix_secs("verify_signed_update_at")?)
  }
  pub fn verify_signed_update_at(&self, update: &SignedTrustStoreUpdate, now: u64) -> Result<Blake3Hash, IntegrityError> {
    check_version(update.version, TRUST_STORE_UPDATE_VERSION, TRUST_STORE_UPDATE_LABEL)?;
    (update.body.version > self.version).then_some(()).ok_or(IntegrityError::TrustStoreRollback { current_version: self.version, update_version: update.body.version })?;
    (now <= update.body.expires_at).then_some(()).ok_or(IntegrityError::TrustStoreExpired { version: update.body.version, expires_at: update.body.expires_at, now })?;
    update.verify_with_trust_store_for_role_at(TRUST_STORE_UPDATE_VERSION, self, KeyRoles::ROOT, now, TrustStoreUpdate::signing_payload, TRUST_STORE_UPDATE_CONTEXT, TRUST_STORE_UPDATE_LABEL)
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
    #[cfg(feature = "ledger")]
    let pi = &mut self.prefix_index;
    self.entries.retain(|_id, slot| {
      #[cfg(feature = "ledger")]
      slot.is_some().then(|| unindex_prefix_map(pi, _id));
      slot.is_none()
    });
    (self.active_len, self.version) = (0, update.body.version);
    self.signer_names.clear();
    self.entries.reserve(new_rev + next_active);
    inc.entries.iter().for_each(|(&id, slot)| match slot {
      None => _ = self.revoke(id),
      Some(e) if !self.is_revoked(&id) => self.insert_active_unchecked(id, e.clone()),
      Some(_) => {}
    });
    inc.signer_names.iter().filter(|(id, _)| matches!(self.entries.get(id), Some(Some(_)))).for_each(|(&id, n)| _ = self.signer_names.insert(id, n.clone()));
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
    check_limit(self.revoked_len.saturating_add(other.revoked().filter(|id| !self.is_revoked(id)).count()), Self::DEFAULT_MAX_TRUST_STORE_REVOKED, "trust store revocations")?;
    let (removed_keys, mut new_keys) = (other.revoked().filter(|id| self.contains(id)).count(), 0usize);
    for (id, entry) in other.entries.iter().filter_map(|(id, s)| s.as_ref().map(|e| (id, e))) {
      match self.entries.get(id) {
        Some(None) => {}
        Some(Some(ex)) => {
          intersect_windows(id, ex.window(), entry.window())?;
          intersect_roles(id, ex.roles(), entry.roles())?;
          let (a, b) = (self.signer_names.get(id), other.signer_names.get(id));
          a.zip(b).filter(|(a, b)| a != b).map_or(Ok(()), |(a, b)| Err(IntegrityError::InvalidKey(format!("conflicting signer names for ML-DSA-65 key {id}: {a:?} vs {b:?}"))))?;
        }
        None => (validate_roles(id, entry.roles())?, new_keys += 1).0,
      }
    }
    check_limit((self.active_len - removed_keys).saturating_add(new_keys), Self::DEFAULT_MAX_TRUST_STORE_KEYS, "trust store keys")?;
    let mut other_names = other.signer_names;
    other.entries.into_iter().try_for_each(|(id, slot)| match slot {
      None => (self.revoke(id), Ok(())).1,
      Some(e) if !self.is_revoked(&id) => self.upsert_active(id, e, None).map(|()| other_names.remove(&id).into_iter().for_each(|n| _ = self.signer_names.insert(id, n))),
      Some(_) => Ok(()),
    })?;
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
    store.entries.reserve(klen + revoked.len());
    store.signer_names.reserve(wire_signer_names.len());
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
  fn sorted_parts(&self) -> (Vec<(&Blake3Hash, &TrustStoreEntry)>, Vec<&Blake3Hash>) {
    let (mut active, mut revoked) = (Vec::with_capacity(self.active_len), Vec::with_capacity(self.revoked_len));
    self.entries.iter().for_each(|(id, s)| if let Some(e) = s { active.push((id, e)) } else { revoked.push(id) });
    active.sort_unstable_by(|a, b| a.0.cmp(b.0));
    revoked.sort_unstable();
    (active, revoked)
  }
  fn sorted_signer_names(&self) -> Vec<(&Blake3Hash, &str)> {
    let mut names: Vec<(&Blake3Hash, &str)> = self.signer_names.iter().map(|(id, name)| (id, name.as_str())).collect();
    names.sort_unstable_by(|a, b| a.0.cmp(b.0));
    names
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
    let err = ErrorSlot::new();
    match decode_postcard_canonical_seed_with_limits(TrustStoreSeed(Some(&err)), bytes, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, "trust store bytes", "trust store", &err) {
      Ok(store) => Ok(store),
      Err(primary_err) => {
        let pk_err = ErrorSlot::new();
        decode_postcard_canonical_seed_with_limits(
          MlDsa65PublicKeySeed(Some(&pk_err)),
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
    let ((active, revoked), signer_names) = (self.sorted_parts(), self.sorted_signer_names());
    let mut h = StackBlake3Hasher::<8192>::new();
    h.update_len_prefixed(domain);
    [self.version, active.len() as u64].into_iter().for_each(|n| h.update(&n.to_le_bytes()));
    for &(id, e) in &active {
      h.update(id.as_bytes());
      let (nb, exp) = e.window();
      [nb, exp].into_iter().for_each(|b| (h.update(&[u8::from(b.is_some())]), b.into_iter().for_each(|ts| h.update(&ts.to_le_bytes()))).0);
      h.update(&[e.roles().bits()]);
    }
    h.update(&(revoked.len() as u64).to_le_bytes());
    revoked.iter().for_each(|id| h.update(id.as_bytes()));
    h.update(&(signer_names.len() as u64).to_le_bytes());
    signer_names.into_iter().for_each(|(id, name)| (h.update(id.as_bytes()), h.update_len_prefixed(name.as_bytes())).0);
    h.finalize()
  }
}
#[derive(Clone, Copy)]
struct SignerNameEntrySeed<'a>(Option<&'a ErrorSlot>);
impl<'de> de::Visitor<'de> for SignerNameEntrySeed<'_> {
  type Value = (Blake3Hash, String);
  fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("trust store signer name entry")
  }
  fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
    let id: Blake3Hash = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(0, &self))?;
    let name = seq
      .next_element_seed(BoundedStrSeed { max: MAX_C2SP_SIGNER_NAME_BYTES, kind: "C2SP signer name bytes", empty_err: Some("C2SP signer name cannot be empty"), err: self.0 })?
      .ok_or_else(|| de::Error::invalid_length(1, &self))?;
    slot_check(self.0, validate_c2sp_signer_name(&name))?;
    Ok((id, name))
  }
}
impl<'de> de::DeserializeSeed<'de> for SignerNameEntrySeed<'_> {
  type Value = (Blake3Hash, String);
  fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
    d.deserialize_tuple(2, self)
  }
}
#[derive(Clone, Copy)]
struct TrustStoreSeed<'a>(Option<&'a ErrorSlot>);
impl<'de> de::Visitor<'de> for TrustStoreSeed<'_> {
  type Value = TrustStore;
  fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("trust store")
  }
  fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<TrustStore, A::Error> {
    let keys = seq
      .next_element_seed(BoundedSeqSeed { max: TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, kind: "trust store keys", err: self.0, elem: MlDsa65PublicKeySeed(self.0) })?
      .ok_or_else(|| de::Error::invalid_length(0, &self))?;
    let revoked = seq
      .next_element_seed(BoundedSeqSeed { max: TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED, kind: "trust store revocations", err: self.0, elem: core::marker::PhantomData::<Blake3Hash> })?
      .ok_or_else(|| de::Error::invalid_length(1, &self))?;
    let windows = seq
      .next_element_seed(BoundedSeqSeed { max: TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, kind: "trust store keys", err: self.0, elem: core::marker::PhantomData::<ValidityWindow> })?
      .ok_or_else(|| de::Error::invalid_length(2, &self))?;
    let version: u64 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(3, &self))?;
    let roles = seq
      .next_element_seed(BoundedSeqSeed { max: TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, kind: "trust store key roles", err: self.0, elem: core::marker::PhantomData::<u8> })?
      .ok_or_else(|| de::Error::invalid_length(4, &self))?;
    let signer_names = seq
      .next_element_seed(BoundedSeqSeed { max: TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, kind: "trust store signer names", err: self.0, elem: SignerNameEntrySeed(self.0) })?
      .ok_or_else(|| de::Error::invalid_length(5, &self))?;
    slot_check(self.0, TrustStore::from_wire(keys, revoked, windows, version, roles, signer_names))
  }
}
impl<'de> de::DeserializeSeed<'de> for TrustStoreSeed<'_> {
  type Value = TrustStore;
  fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<TrustStore, D::Error> {
    d.deserialize_tuple(6, self)
  }
}
struct TrustStoreUpdateSeed<'a>(&'a ErrorSlot);
impl<'de> de::Visitor<'de> for TrustStoreUpdateSeed<'_> {
  type Value = TrustStoreUpdate;
  fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("trust store update")
  }
  fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<TrustStoreUpdate, A::Error> {
    let version: u64 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(0, &self))?;
    let expires_at: u64 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(1, &self))?;
    let store = seq.next_element_seed(TrustStoreSeed(Some(self.0)))?.ok_or_else(|| de::Error::invalid_length(2, &self))?;
    Ok(TrustStoreUpdate { version, expires_at, store })
  }
}
impl<'de> de::DeserializeSeed<'de> for TrustStoreUpdateSeed<'_> {
  type Value = TrustStoreUpdate;
  fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<TrustStoreUpdate, D::Error> {
    d.deserialize_struct("TrustStoreUpdate", &["version", "expires_at", "store"], self)
  }
}
struct MappedSeq<'a, T>(&'a [(&'a Blake3Hash, &'a TrustStoreEntry)], fn(&'a TrustStoreEntry) -> T);
impl<'a, T: Serialize> Serialize for MappedSeq<'a, T> {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    let mut seq = s.serialize_seq(Some(self.0.len()))?;
    self.0.iter().try_for_each(|&(_, e)| seq.serialize_element(&(self.1)(e)))?;
    seq.end()
  }
}
impl Serialize for TrustStore {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    self.check_limits().map_err(serde::ser::Error::custom)?;
    let ((entries, revoked), signer_names) = (self.sorted_parts(), self.sorted_signer_names());
    (MappedSeq(&entries, |e| &e.key), &revoked, MappedSeq(&entries, TrustStoreEntry::window), self.version, MappedSeq(&entries, |e| e.roles().bits()), &signer_names).serialize(s)
  }
}
impl<'de> Deserialize<'de> for TrustStore {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    de::DeserializeSeed::deserialize(TrustStoreSeed(None), d)
  }
}
