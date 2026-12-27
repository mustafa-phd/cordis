use std::collections::HashMap;
use std::collections::hash_map::{Entry, RandomState};
use std::fmt;
use std::hash::{BuildHasher, Hasher};
use std::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};

use serde::de;
use serde::ser::SerializeSeq;
use serde::{Deserialize, Serialize};

use crate::codec::{DEFAULT_MAX_POSTCARD_BYTES, WireReader, encode_postcard_bounded};
use crate::envelope::{SignedEnvelope, decode_signed_envelope_wire};
use crate::error::{IntegrityError, check_version, de_bounded_seq, de_bounded_str, map_encode_bounded_err, ser_err};
#[cfg(feature = "ledger")]
use crate::fxhash::FxHashMap;
use crate::hash::{Blake3Hash, StackBlake3Hasher};
use crate::pqc::{ML_DSA_65_PUBLIC_KEY_LEN, MlDsa65PublicKey, MlDsa65SecretKey, current_unix_secs};

pub(crate) const MAX_C2SP_SIGNER_NAME_BYTES: usize = 256;

pub(crate) fn validate_c2sp_signer_name(signer_name: &str) -> Result<(), IntegrityError> {
  if signer_name.is_empty() {
    return Err(ser_err("C2SP signer name cannot be empty"));
  }
  if signer_name.len() > MAX_C2SP_SIGNER_NAME_BYTES {
    return Err(IntegrityError::LimitExceeded { kind: "C2SP signer name bytes", limit: MAX_C2SP_SIGNER_NAME_BYTES, actual: signer_name.len() });
  }
  if signer_name.chars().any(|c| c.is_whitespace() || c.is_control() || c == '+') {
    return Err(ser_err("C2SP signer name must not contain whitespace, control characters, or '+'"));
  }
  Ok(())
}

#[inline(always)]
fn folded_mul(a: u64, b: u64) -> u64 {
  let p = u128::from(a).wrapping_mul(u128::from(b));
  (p as u64) ^ ((p >> 64) as u64)
}

#[derive(Clone, Debug)]
struct FoldBlake3BuildHasher([u64; 4]);
impl Default for FoldBlake3BuildHasher {
  fn default() -> Self {
    let rs = RandomState::new();
    Self(core::array::from_fn(|i| rs.hash_one(i as u64) | 1))
  }
}
struct FoldBlake3Hasher([u64; 4], u64);
impl BuildHasher for FoldBlake3BuildHasher {
  type Hasher = FoldBlake3Hasher;
  #[inline(always)]
  fn build_hasher(&self) -> Self::Hasher {
    FoldBlake3Hasher(self.0, 0)
  }
}
impl Hasher for FoldBlake3Hasher {
  #[inline(always)]
  fn finish(&self) -> u64 {
    self.1
  }
  #[inline(always)]
  fn write(&mut self, bytes: &[u8]) {
    if let Some((c, _)) = bytes.as_chunks::<8>().0.split_first_chunk::<4>() {
      let h0 = folded_mul(u64::from_ne_bytes(c[0]) ^ self.0[0], u64::from_ne_bytes(c[1]) ^ self.0[1]);
      let h1 = folded_mul(u64::from_ne_bytes(c[2]) ^ self.0[2], u64::from_ne_bytes(c[3]) ^ self.0[3]);
      self.1 = h0 ^ h1.rotate_left(31);
      return;
    }
    for &b in bytes {
      self.1 = folded_mul(self.1 ^ u64::from(b), self.0[0]);
    }
  }
}

type Blake3Map<V> = HashMap<Blake3Hash, V, FoldBlake3BuildHasher>;

pub const TRUST_STORE_UPDATE_VERSION: u16 = 1;
const TRUST_STORE_UPDATE_CONTEXT: &[u8] = b"cordis:integrity:trust-store-update:v1";
const TRUST_STORE_UPDATE_DOMAIN: &[u8] = b"cordis:integrity:trust-store-update:v1\0";
const TRUST_STORE_UPDATE_LABEL: &str = "trust store update";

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

  #[inline]
  pub const fn bits(self) -> u8 {
    self.0
  }
  #[inline]
  pub const fn from_bits(bits: u8) -> Option<Self> {
    if (bits & !Self::ALL.0) == 0 { Some(Self(bits)) } else { None }
  }
  #[inline]
  pub const fn is_empty(self) -> bool {
    self.0 == 0
  }
  #[inline]
  pub const fn contains(self, required: Self) -> bool {
    (self.0 & required.0) == required.0
  }
  #[inline]
  pub const fn union(self, other: Self) -> Self {
    Self(self.0 | other.0)
  }
  #[inline]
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
    if self.is_empty() {
      return f.write_str("NONE");
    }
    let mut sep = "";
    for (flag, name) in [(Self::ROOT, "ROOT"), (Self::CHECKPOINT, "CHECKPOINT"), (Self::WASM_PLUGIN, "WASM_PLUGIN"), (Self::WITNESS, "WITNESS")] {
      if self.contains(flag) {
        write!(f, "{sep}{name}")?;
        sep = "|";
      }
    }
    Ok(())
  }
}

type ValidityWindow = (Option<u64>, Option<u64>);

const FLAG_HAS_NOT_BEFORE: u8 = 1 << 6;
const FLAG_HAS_EXPIRES_AT: u8 = 1 << 7;

#[inline]
const fn pack_meta(nb: Option<u64>, exp: Option<u64>, roles: KeyRoles) -> u8 {
  roles.bits() | if nb.is_some() { FLAG_HAS_NOT_BEFORE } else { 0 } | if exp.is_some() { FLAG_HAS_EXPIRES_AT } else { 0 }
}

/// Compact 32-byte active key entry (exploits `Arc` non-null niche in `TrustStoreSlot`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct TrustStoreEntry {
  key: MlDsa65PublicKey,
  not_before: u64,
  expires_at: u64,
  meta: u8,
}

impl TrustStoreEntry {
  #[inline]
  const fn new(key: MlDsa65PublicKey, nb: Option<u64>, exp: Option<u64>, roles: KeyRoles) -> Self {
    Self {
      key,
      not_before: match nb {
        Some(v) => v,
        None => 0,
      },
      expires_at: match exp {
        Some(v) => v,
        None => u64::MAX,
      },
      meta: pack_meta(nb, exp, roles),
    }
  }
  #[inline(always)]
  const fn roles(&self) -> KeyRoles {
    KeyRoles(self.meta & KeyRoles::ALL.bits())
  }
  #[inline]
  fn window(&self) -> ValidityWindow {
    ((self.meta & FLAG_HAS_NOT_BEFORE != 0).then_some(self.not_before), (self.meta & FLAG_HAS_EXPIRES_AT != 0).then_some(self.expires_at))
  }
  #[inline]
  fn set_window_and_roles(&mut self, (nb, exp): ValidityWindow, roles: KeyRoles) {
    (self.not_before, self.expires_at, self.meta) = (nb.unwrap_or(0), exp.unwrap_or(u64::MAX), pack_meta(nb, exp, roles));
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TrustStoreSlot {
  Active(TrustStoreEntry),
  Revoked,
}

fn validate_window(id: &Blake3Hash, nb: Option<u64>, exp: Option<u64>) -> Result<(), IntegrityError> {
  match (nb, exp) {
    (Some(n), Some(e)) if n > e => Err(IntegrityError::InvalidKey(format!("inverted validity window for ML-DSA-65 key {id}: not_before {n} > expires_at {e}"))),
    _ => Ok(()),
  }
}

fn intersect_windows(id: &Blake3Hash, a: ValidityWindow, b: ValidityWindow) -> Result<ValidityWindow, IntegrityError> {
  let nb = a.0.zip(b.0).map(|(x, y)| x.max(y)).or(a.0).or(b.0);
  let exp = a.1.zip(b.1).map(|(x, y)| x.min(y)).or(a.1).or(b.1);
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

fn upsert_active(entries: &mut Blake3Map<TrustStoreSlot>, active_len: &mut usize, id: Blake3Hash, incoming: TrustStoreEntry, max_keys: Option<usize>) -> Result<(), IntegrityError> {
  let roles = incoming.roles();
  validate_roles(&id, roles)?;
  match entries.entry(id) {
    Entry::Occupied(mut occ) => match occ.get_mut() {
      TrustStoreSlot::Active(existing) => {
        let next_window = intersect_windows(&id, existing.window(), incoming.window())?;
        let next_roles = intersect_roles(&id, existing.roles(), roles)?;
        existing.set_window_and_roles(next_window, next_roles);
      }
      TrustStoreSlot::Revoked => return Err(IntegrityError::InvalidKey(format!("cannot insert revoked ML-DSA-65 key {id}"))),
    },
    Entry::Vacant(vac) => {
      if let Some(limit) = max_keys
        && *active_len >= limit
      {
        return Err(IntegrityError::LimitExceeded { kind: "trust store keys", limit, actual: active_len.saturating_add(1) });
      }
      vac.insert(TrustStoreSlot::Active(incoming));
      *active_len += 1;
    }
  }
  Ok(())
}

#[cfg(feature = "ledger")]
#[derive(Debug, Clone)]
enum PrefixSlot {
  One(Blake3Hash),
  Many(Vec<Blake3Hash>),
}
#[cfg(feature = "ledger")]
impl PrefixSlot {
  #[inline]
  fn as_slice(&self) -> &[Blake3Hash] {
    match self {
      Self::One(id) => core::slice::from_ref(id),
      Self::Many(ids) => ids.as_slice(),
    }
  }
  fn insert(&mut self, id: Blake3Hash) {
    match self {
      Self::One(existing) => {
        if *existing != id {
          let prev = *existing;
          *self = Self::Many(vec![prev, id]);
        }
      }
      Self::Many(ids) => {
        if !ids.contains(&id) {
          ids.push(id);
        }
      }
    }
  }
  fn remove(&mut self, id: &Blake3Hash) -> bool {
    match self {
      Self::One(existing) => existing == id,
      Self::Many(ids) => {
        if let Some(pos) = ids.iter().position(|x| x == id) {
          ids.swap_remove(pos);
        }
        if ids.len() == 1 {
          *self = Self::One(ids[0]);
          false
        } else {
          ids.is_empty()
        }
      }
    }
  }
}

/// O(1) ML-DSA-65 trust store with permanent revocation tracking, optional key validity windows,
/// optional canonical witness signer-name bindings, and canonical sorted serde.
#[derive(Debug, Clone, Default)]
pub struct TrustStore {
  entries: Blake3Map<TrustStoreSlot>,
  #[cfg(feature = "ledger")]
  prefix_index: FxHashMap<[u8; 4], PrefixSlot>,
  signer_names: Blake3Map<String>,
  active_len: usize,
  revoked_len: usize,
  version: u64,
}
impl PartialEq for TrustStore {
  fn eq(&self, other: &Self) -> bool {
    self.version == other.version && self.active_len == other.active_len && self.revoked_len == other.revoked_len && self.entries == other.entries && self.signer_names == other.signer_names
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

/// ML-DSA-65 signed monotonic [`TrustStore`] update defending against rollback and freeze attacks.
pub type SignedTrustStoreUpdate = SignedEnvelope<TrustStoreUpdate>;

impl TrustStoreUpdate {
  pub fn signing_payload(envelope_version: u16, key_id: &Blake3Hash, body: &Self) -> Blake3Hash {
    let mut h = StackBlake3Hasher::<128>::new();
    h.update(TRUST_STORE_UPDATE_DOMAIN);
    h.update(&envelope_version.to_le_bytes());
    h.update(key_id.as_bytes());
    h.update(&body.version.to_le_bytes());
    h.update(&body.expires_at.to_le_bytes());
    h.update(body.store.digest(TRUST_STORE_UPDATE_DOMAIN).as_bytes());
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
    decode_signed_envelope_wire(bytes, max_bytes, TRUST_STORE_UPDATE_VERSION, TRUST_STORE_UPDATE_LABEL, |r| {
      let version = r.read_varint_u64()?;
      let expires_at = r.read_varint_u64()?;
      let (store, rem) = TrustStore::decode_canonical_wire_prefix(r.remaining())?;
      r.set_remaining(rem);
      Ok(Self { version, expires_at, store })
    })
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
  #[inline]
  fn key_prefix(id: &Blake3Hash) -> [u8; 4] {
    let b = id.as_bytes();
    [b[0], b[1], b[2], b[3]]
  }
  #[cfg(feature = "ledger")]
  fn index_prefix(index: &mut FxHashMap<[u8; 4], PrefixSlot>, id: Blake3Hash) {
    match index.entry(Self::key_prefix(&id)) {
      Entry::Occupied(mut occ) => occ.get_mut().insert(id),
      Entry::Vacant(vac) => {
        vac.insert(PrefixSlot::One(id));
      }
    }
  }
  #[cfg(feature = "ledger")]
  fn unindex_prefix(index: &mut FxHashMap<[u8; 4], PrefixSlot>, id: &Blake3Hash) {
    if let Entry::Occupied(mut occ) = index.entry(Self::key_prefix(id))
      && occ.get_mut().remove(id)
    {
      occ.remove();
    }
  }
  #[cfg(feature = "ledger")]
  #[inline]
  pub(crate) fn key_ids_by_prefix(&self, prefix: [u8; 4]) -> &[Blake3Hash] {
    self.prefix_index.get(&prefix).map_or(&[], PrefixSlot::as_slice)
  }
  /// Returns the optional canonical C2SP signer name bound to an active key in O(1) time.
  #[inline]
  pub fn signer_name(&self, id: &Blake3Hash) -> Option<&str> {
    self.signer_names.get(id).map(String::as_str)
  }
  /// Binds a canonical C2SP signer name to an existing active key in this store.
  pub fn set_signer_name(&mut self, id: &Blake3Hash, signer_name: impl Into<String>) -> Result<(), IntegrityError> {
    let _ = self.resolve_key(id)?;
    let signer_name = signer_name.into();
    validate_c2sp_signer_name(&signer_name)?;
    self.signer_names.insert(*id, signer_name);
    Ok(())
  }
  pub fn remove(&mut self, id: &Blake3Hash) -> Option<MlDsa65PublicKey> {
    let Entry::Occupied(occ) = self.entries.entry(*id) else { return None };
    if !matches!(occ.get(), TrustStoreSlot::Active(_)) {
      return None;
    }
    self.active_len -= 1;
    #[cfg(feature = "ledger")]
    Self::unindex_prefix(&mut self.prefix_index, id);
    self.signer_names.remove(id);
    match occ.remove() {
      TrustStoreSlot::Active(e) => Some(e.key),
      TrustStoreSlot::Revoked => None,
    }
  }
  pub fn revoke(&mut self, id: Blake3Hash) -> bool {
    self.signer_names.remove(&id);
    match self.entries.insert(id, TrustStoreSlot::Revoked) {
      Some(TrustStoreSlot::Revoked) => false,
      prev => {
        if prev.is_some() {
          self.active_len -= 1;
        }
        #[cfg(feature = "ledger")]
        Self::index_prefix(&mut self.prefix_index, id);
        self.revoked_len += 1;
        true
      }
    }
  }
  #[inline(always)]
  fn active_entry(&self, id: &Blake3Hash) -> Option<&TrustStoreEntry> {
    match self.entries.get(id) {
      Some(TrustStoreSlot::Active(e)) => Some(e),
      _ => None,
    }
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
  fn slot_err(id: &Blake3Hash, slot: Option<&TrustStoreSlot>, required: Option<KeyRoles>, now: u64) -> IntegrityError {
    match slot {
      Some(TrustStoreSlot::Active(e)) if now < e.not_before => IntegrityError::NotYetValid { key_id: *id, not_before: e.not_before, now },
      Some(TrustStoreSlot::Active(e)) if now > e.expires_at => IntegrityError::Expired { key_id: *id, expires_at: e.expires_at, now },
      Some(TrustStoreSlot::Active(e)) => IntegrityError::UnauthorizedRole { key_id: *id, required: required.unwrap_or(KeyRoles::NONE), actual: e.roles() },
      Some(TrustStoreSlot::Revoked) => IntegrityError::RevokedKey(*id),
      None => IntegrityError::UntrustedKey(*id),
    }
  }
  #[inline]
  pub fn resolve_key(&self, id: &Blake3Hash) -> Result<&MlDsa65PublicKey, IntegrityError> {
    let slot = self.entries.get(id);
    if let Some(TrustStoreSlot::Active(e)) = slot {
      return Ok(&e.key);
    }
    Err(Self::slot_err(id, slot, None, 0))
  }
  #[inline]
  pub fn resolve_key_at(&self, id: &Blake3Hash, now_unix_secs: u64) -> Result<&MlDsa65PublicKey, IntegrityError> {
    let slot = self.entries.get(id);
    if let Some(TrustStoreSlot::Active(e)) = slot
      && now_unix_secs >= e.not_before
      && now_unix_secs <= e.expires_at
    {
      return Ok(&e.key);
    }
    Err(Self::slot_err(id, slot, None, now_unix_secs))
  }
  #[inline]
  pub fn resolve_key_for_role_at(&self, id: &Blake3Hash, required: KeyRoles, now_unix_secs: u64) -> Result<&MlDsa65PublicKey, IntegrityError> {
    let slot = self.entries.get(id);
    if let Some(TrustStoreSlot::Active(e)) = slot
      && now_unix_secs >= e.not_before
      && now_unix_secs <= e.expires_at
      && !required.is_empty()
      && (e.meta & required.bits()) == required.bits()
    {
      return Ok(&e.key);
    }
    Err(Self::slot_err(id, slot, Some(required), now_unix_secs))
  }
  #[inline]
  pub fn contains(&self, id: &Blake3Hash) -> bool {
    self.active_entry(id).is_some()
  }
  #[inline]
  pub fn is_revoked(&self, id: &Blake3Hash) -> bool {
    matches!(self.entries.get(id), Some(TrustStoreSlot::Revoked))
  }
  #[inline]
  pub fn len(&self) -> usize {
    self.active_len
  }
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.active_len == 0
  }
  #[inline]
  pub fn revoked_len(&self) -> usize {
    self.revoked_len
  }
  #[inline]
  pub fn version(&self) -> u64 {
    self.version
  }
  pub fn verify_signed_update(&self, update: &SignedTrustStoreUpdate) -> Result<Blake3Hash, IntegrityError> {
    self.verify_signed_update_at(update, current_unix_secs("verify_signed_update_at")?)
  }
  pub fn verify_signed_update_at(&self, update: &SignedTrustStoreUpdate, now: u64) -> Result<Blake3Hash, IntegrityError> {
    check_version(update.version, TRUST_STORE_UPDATE_VERSION, TRUST_STORE_UPDATE_LABEL)?;
    if update.body.version <= self.version {
      return Err(IntegrityError::TrustStoreRollback { current_version: self.version, update_version: update.body.version });
    }
    if now > update.body.expires_at {
      return Err(IntegrityError::TrustStoreExpired { version: update.body.version, expires_at: update.body.expires_at, now });
    }
    update.verify_with_trust_store_for_role_at(TRUST_STORE_UPDATE_VERSION, self, KeyRoles::ROOT, now, TrustStoreUpdate::signing_payload, TRUST_STORE_UPDATE_CONTEXT, TRUST_STORE_UPDATE_LABEL)
  }
  pub fn apply_signed_update(&mut self, update: &SignedTrustStoreUpdate) -> Result<Blake3Hash, IntegrityError> {
    self.apply_signed_update_at(update, current_unix_secs("apply_signed_update_at")?)
  }
  pub fn apply_signed_update_at(&mut self, update: &SignedTrustStoreUpdate, now_unix_secs: u64) -> Result<Blake3Hash, IntegrityError> {
    let signer = self.verify_signed_update_at(update, now_unix_secs)?;
    let extra_rev = update.body.store.revoked().filter(|id| !self.is_revoked(id)).count();
    let total_rev = self.revoked_len.saturating_add(extra_rev);
    if total_rev > Self::DEFAULT_MAX_TRUST_STORE_REVOKED {
      return Err(IntegrityError::LimitExceeded { kind: "trust store revocations", limit: Self::DEFAULT_MAX_TRUST_STORE_REVOKED, actual: total_rev });
    }
    let mut next: Blake3Map<TrustStoreSlot> = HashMap::with_capacity_and_hasher(total_rev + update.body.store.active_len, FoldBlake3BuildHasher::default());
    #[cfg(feature = "ledger")]
    let mut next_prefix: FxHashMap<[u8; 4], PrefixSlot> = FxHashMap::with_capacity_and_hasher(total_rev + update.body.store.active_len, Default::default());
    let mut next_names: Blake3Map<String> = HashMap::with_capacity_and_hasher(update.body.store.signer_names.len(), FoldBlake3BuildHasher::default());
    for &id in self.revoked().chain(update.body.store.revoked()) {
      next.insert(id, TrustStoreSlot::Revoked);
      #[cfg(feature = "ledger")]
      Self::index_prefix(&mut next_prefix, id);
    }
    let mut next_active = 0usize;
    for (&id, slot) in &update.body.store.entries {
      if let TrustStoreSlot::Active(e) = slot
        && !next.contains_key(&id)
      {
        next.insert(id, TrustStoreSlot::Active(e.clone()));
        #[cfg(feature = "ledger")]
        Self::index_prefix(&mut next_prefix, id);
        if let Some(name) = update.body.store.signer_names.get(&id) {
          next_names.insert(id, name.clone());
        }
        next_active += 1;
      }
    }
    if next_active > Self::DEFAULT_MAX_TRUST_STORE_KEYS {
      return Err(IntegrityError::LimitExceeded { kind: "trust store keys", limit: Self::DEFAULT_MAX_TRUST_STORE_KEYS, actual: next_active });
    }
    #[cfg(feature = "ledger")]
    {
      self.prefix_index = next_prefix;
    }
    (self.entries, self.signer_names, self.active_len, self.revoked_len, self.version) = (next, next_names, next_active, total_rev, update.body.version);
    Ok(signer)
  }
  pub fn keys(&self) -> impl Iterator<Item = (&Blake3Hash, &MlDsa65PublicKey)> {
    self.entries().map(|(id, pk, _)| (id, pk))
  }
  pub fn entries(&self) -> impl Iterator<Item = (&Blake3Hash, &MlDsa65PublicKey, ValidityWindow)> {
    self.entries.iter().filter_map(|(id, s)| match s {
      TrustStoreSlot::Active(e) => Some((id, &e.key, e.window())),
      TrustStoreSlot::Revoked => None,
    })
  }
  pub fn revoked(&self) -> impl Iterator<Item = &Blake3Hash> {
    self.entries.iter().filter_map(|(id, s)| matches!(s, TrustStoreSlot::Revoked).then_some(id))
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
    if self.is_revoked(&id) {
      return Err(IntegrityError::InvalidKey(format!("cannot insert revoked ML-DSA-65 key {id}")));
    }
    validate_roles(&id, roles)?;
    validate_window(&id, not_before, expires_at)?;
    upsert_active(&mut self.entries, &mut self.active_len, id, TrustStoreEntry::new(pk, not_before, expires_at, roles), Some(Self::DEFAULT_MAX_TRUST_STORE_KEYS))?;
    #[cfg(feature = "ledger")]
    Self::index_prefix(&mut self.prefix_index, id);
    Ok(id)
  }

  /// Inserts a key with explicit validity window, roles, and a bound canonical C2SP signer name.
  pub fn insert_with_window_roles_and_signer_name(
    &mut self, pk: MlDsa65PublicKey, not_before: Option<u64>, expires_at: Option<u64>, roles: KeyRoles, signer_name: impl Into<String>,
  ) -> Result<Blake3Hash, IntegrityError> {
    let signer_name = signer_name.into();
    validate_c2sp_signer_name(&signer_name)?;
    let id = self.insert_with_window_and_roles(pk, not_before, expires_at, roles)?;
    self.signer_names.insert(id, signer_name);
    Ok(id)
  }

  /// Inserts a [`KeyRoles::WITNESS`] key bound to a canonical C2SP witness signer name.
  pub fn insert_witness(&mut self, pk: MlDsa65PublicKey, signer_name: impl Into<String>) -> Result<Blake3Hash, IntegrityError> {
    self.insert_with_window_roles_and_signer_name(pk, None, None, KeyRoles::WITNESS, signer_name)
  }

  pub fn try_extend_from(&mut self, other: Self) -> Result<(), IntegrityError> {
    let extra_rev = other.revoked().filter(|id| !self.is_revoked(id)).count();
    let total_rev = self.revoked_len.saturating_add(extra_rev);
    if total_rev > Self::DEFAULT_MAX_TRUST_STORE_REVOKED {
      return Err(IntegrityError::LimitExceeded { kind: "trust store revocations", limit: Self::DEFAULT_MAX_TRUST_STORE_REVOKED, actual: total_rev });
    }
    let removed_keys = other.revoked().filter(|id| self.contains(id)).count();
    let mut new_keys = 0usize;
    for (id, slot) in &other.entries {
      let TrustStoreSlot::Active(entry) = slot else { continue };
      match self.entries.get(id) {
        Some(TrustStoreSlot::Revoked) => {}
        Some(TrustStoreSlot::Active(existing)) => {
          intersect_windows(id, existing.window(), entry.window())?;
          intersect_roles(id, existing.roles(), entry.roles())?;
          if let (Some(a), Some(b)) = (self.signer_names.get(id), other.signer_names.get(id))
            && a != b
          {
            return Err(IntegrityError::InvalidKey(format!("conflicting signer names for ML-DSA-65 key {id}: {a:?} vs {b:?}")));
          }
        }
        None => {
          validate_roles(id, entry.roles())?;
          new_keys += 1;
        }
      }
    }
    let total_keys = (self.active_len - removed_keys).saturating_add(new_keys);
    if total_keys > Self::DEFAULT_MAX_TRUST_STORE_KEYS {
      return Err(IntegrityError::LimitExceeded { kind: "trust store keys", limit: Self::DEFAULT_MAX_TRUST_STORE_KEYS, actual: total_keys });
    }
    let mut other_names = other.signer_names;
    for (id, slot) in other.entries {
      match slot {
        TrustStoreSlot::Revoked => {
          self.revoke(id);
        }
        TrustStoreSlot::Active(entry) if !self.is_revoked(&id) => {
          upsert_active(&mut self.entries, &mut self.active_len, id, entry, None)?;
          #[cfg(feature = "ledger")]
          Self::index_prefix(&mut self.prefix_index, id);
          if let Some(name) = other_names.remove(&id) {
            self.signer_names.insert(id, name);
          }
        }
        TrustStoreSlot::Active(_) => {}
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
    if windows.len() != wire_keys.len() {
      return Err(IntegrityError::Serialization(format!("trust store validity windows count ({}) does not match key count ({})", windows.len(), wire_keys.len())));
    }
    if roles.len() != wire_keys.len() {
      return Err(IntegrityError::Serialization(format!("trust store key roles count ({}) does not match key count ({})", roles.len(), wire_keys.len())));
    }
    if wire_signer_names.len() > Self::DEFAULT_MAX_TRUST_STORE_KEYS {
      return Err(IntegrityError::LimitExceeded { kind: "trust store signer names", limit: Self::DEFAULT_MAX_TRUST_STORE_KEYS, actual: wire_signer_names.len() });
    }
    let mut entries: Blake3Map<TrustStoreSlot> = HashMap::with_capacity_and_hasher(wire_keys.len() + revoked.len(), FoldBlake3BuildHasher::default());
    #[cfg(feature = "ledger")]
    let mut prefix_index: FxHashMap<[u8; 4], PrefixSlot> = FxHashMap::with_capacity_and_hasher(wire_keys.len() + revoked.len(), Default::default());
    let mut revoked_len = 0usize;
    for id in revoked {
      if entries.insert(id, TrustStoreSlot::Revoked).is_none() {
        #[cfg(feature = "ledger")]
        Self::index_prefix(&mut prefix_index, id);
        revoked_len += 1;
      }
    }
    let mut active_len = 0usize;
    for ((key, (not_before, expires_at)), role_bits) in wire_keys.into_iter().zip(windows).zip(roles) {
      let key_roles = KeyRoles::from_bits(role_bits).ok_or_else(|| IntegrityError::Serialization(format!("invalid trust store key roles bitmask 0x{role_bits:02x}")))?;
      if key_roles.is_empty() {
        return Err(IntegrityError::Serialization(format!("empty trust store key roles bitmask 0x{role_bits:02x}")));
      }
      let id = key.key_id();
      validate_window(&id, not_before, expires_at)?;
      if !matches!(entries.get(&id), Some(TrustStoreSlot::Revoked)) {
        upsert_active(&mut entries, &mut active_len, id, TrustStoreEntry::new(key, not_before, expires_at, key_roles), None)?;
        #[cfg(feature = "ledger")]
        Self::index_prefix(&mut prefix_index, id);
      }
    }
    let mut signer_names: Blake3Map<String> = HashMap::with_capacity_and_hasher(wire_signer_names.len(), FoldBlake3BuildHasher::default());
    let mut prev_id: Option<Blake3Hash> = None;
    for (id, name) in wire_signer_names {
      if let Some(prev) = prev_id {
        if id == prev {
          return Err(IntegrityError::Serialization(format!("duplicate trust store signer name entry for ML-DSA-65 key {id}")));
        }
        if id < prev {
          return Err(IntegrityError::Serialization(format!("out-of-order trust store signer name entry for ML-DSA-65 key {id}")));
        }
      }
      prev_id = Some(id);
      validate_c2sp_signer_name(&name)?;
      match entries.get(&id) {
        Some(TrustStoreSlot::Active(_)) => {
          signer_names.insert(id, name);
        }
        Some(TrustStoreSlot::Revoked) => {
          return Err(IntegrityError::Serialization(format!("trust store signer name bound to revoked ML-DSA-65 key {id}")));
        }
        None => {
          return Err(IntegrityError::Serialization(format!("trust store signer name bound to unknown ML-DSA-65 key {id}")));
        }
      }
    }
    Ok(Self {
      entries,
      #[cfg(feature = "ledger")]
      prefix_index,
      signer_names,
      active_len,
      revoked_len,
      version,
    })
  }

  fn check_limits(&self) -> Result<(), IntegrityError> {
    if self.active_len > Self::DEFAULT_MAX_TRUST_STORE_KEYS {
      return Err(IntegrityError::LimitExceeded { kind: "trust store keys", limit: Self::DEFAULT_MAX_TRUST_STORE_KEYS, actual: self.active_len });
    }
    if self.revoked_len > Self::DEFAULT_MAX_TRUST_STORE_REVOKED {
      return Err(IntegrityError::LimitExceeded { kind: "trust store revocations", limit: Self::DEFAULT_MAX_TRUST_STORE_REVOKED, actual: self.revoked_len });
    }
    if self.signer_names.len() > Self::DEFAULT_MAX_TRUST_STORE_KEYS {
      return Err(IntegrityError::LimitExceeded { kind: "trust store signer names", limit: Self::DEFAULT_MAX_TRUST_STORE_KEYS, actual: self.signer_names.len() });
    }
    Ok(())
  }

  fn sorted_parts(&self) -> (Vec<&TrustStoreEntry>, Vec<Blake3Hash>) {
    let (mut active, mut revoked) = (Vec::with_capacity(self.active_len), Vec::with_capacity(self.revoked_len));
    for (&id, slot) in &self.entries {
      match slot {
        TrustStoreSlot::Active(e) => active.push(e),
        TrustStoreSlot::Revoked => revoked.push(id),
      }
    }
    if active.len() > 1 {
      active.sort_unstable_by_key(|e| e.key.key_id());
    }
    if revoked.len() > 1 {
      revoked.sort_unstable();
    }
    (active, revoked)
  }

  fn sorted_signer_names(&self) -> Vec<(Blake3Hash, &str)> {
    let mut names: Vec<(Blake3Hash, &str)> = self.signer_names.iter().map(|(&id, name)| (id, name.as_str())).collect();
    if names.len() > 1 {
      names.sort_unstable_by_key(|(id, _)| *id);
    }
    names
  }

  pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
    self.check_limits()?;
    encode_postcard_bounded(self, DEFAULT_MAX_POSTCARD_BYTES).map_err(|err| map_encode_bounded_err(self, err, "trust store bytes"))
  }

  fn decode_canonical_wire_prefix(bytes: &[u8]) -> Result<(Self, &[u8]), IntegrityError> {
    let mut r = WireReader::new(bytes, "trust store");
    let k_len = r.read_bounded_len(Self::DEFAULT_MAX_TRUST_STORE_KEYS, "trust store keys")?;
    let mut keys = Vec::with_capacity(k_len.min(r.remaining().len() / ML_DSA_65_PUBLIC_KEY_LEN));
    for _ in 0..k_len {
      keys.push(MlDsa65PublicKey::try_from_slice(r.read_fixed_prefixed(ML_DSA_65_PUBLIC_KEY_LEN)?)?);
    }
    let r_len = r.read_bounded_len(Self::DEFAULT_MAX_TRUST_STORE_REVOKED, "trust store revocations")?;
    if r_len.checked_mul(32).is_none_or(|n| r.remaining().len() < n) {
      return Err(IntegrityError::Serialization("failed to decode trust store: unexpected end of input".into()));
    }
    let mut revoked = Vec::with_capacity(r_len);
    for _ in 0..r_len {
      revoked.push(r.read_hash()?);
    }
    let w_len = r.read_bounded_len(Self::DEFAULT_MAX_TRUST_STORE_KEYS, "trust store keys")?;
    let mut windows = Vec::with_capacity(w_len.min(r.remaining().len() / 2));
    for _ in 0..w_len {
      windows.push((r.decode_opt_u64("trust store validity window")?, r.decode_opt_u64("trust store validity window")?));
    }
    let version = r.read_varint_u64()?;
    let roles_len = r.read_bounded_len(Self::DEFAULT_MAX_TRUST_STORE_KEYS, "trust store key roles")?;
    let roles = r.read_bytes(roles_len)?.to_vec();
    let sn_len = r.read_bounded_len(Self::DEFAULT_MAX_TRUST_STORE_KEYS, "trust store signer names")?;
    if sn_len.checked_mul(33).is_none_or(|n| r.remaining().len() < n) {
      return Err(IntegrityError::Serialization("failed to decode trust store: unexpected end of input".into()));
    }
    let mut signer_names = Vec::with_capacity(sn_len);
    for _ in 0..sn_len {
      let id = r.read_hash()?;
      let name_len = r.read_bounded_len(MAX_C2SP_SIGNER_NAME_BYTES, "C2SP signer name bytes")?;
      if name_len == 0 {
        return Err(ser_err("C2SP signer name cannot be empty"));
      }
      let name = core::str::from_utf8(r.read_bytes(name_len)?).map_err(|e| ser_err(format!("failed to decode trust store signer name: {e}")))?.to_owned();
      validate_c2sp_signer_name(&name)?;
      signer_names.push((id, name));
    }
    Ok((Self::from_wire(keys, revoked, windows, version, roles, signer_names)?, r.remaining()))
  }

  /// Decodes a canonical 6-tuple `TrustStore` bundle, a single postcard-encoded `MlDsa65PublicKey`,
  /// or raw `ML_DSA_65_PUBLIC_KEY_LEN` bytes.
  pub fn from_postcard(bytes: &[u8]) -> Result<Self, IntegrityError> {
    if bytes.len() > DEFAULT_MAX_POSTCARD_BYTES {
      return Err(IntegrityError::LimitExceeded { kind: "trust store bytes", limit: DEFAULT_MAX_POSTCARD_BYTES, actual: bytes.len() });
    }
    if bytes.len() == ML_DSA_65_PUBLIC_KEY_LEN
      && let Ok(pk) = MlDsa65PublicKey::try_from_slice(bytes)
    {
      return Ok(Self::new().with_key(pk));
    }
    match Self::decode_canonical_wire_prefix(bytes) {
      Ok((store, [])) => Ok(store),
      Ok((_, rem)) => Err(IntegrityError::Serialization(format!("failed to decode trust store (unexpected {} trailing byte(s))", rem.len()))),
      Err(err) => {
        let mut r = WireReader::new(bytes, "ML-DSA-65 public key");
        if let Ok(pk_bytes) = r.read_fixed_prefixed(ML_DSA_65_PUBLIC_KEY_LEN)
          && r.finish().is_ok()
          && let Ok(pk) = MlDsa65PublicKey::try_from_slice(pk_bytes)
        {
          return Ok(Self::new().with_key(pk));
        }
        Err(err)
      }
    }
  }

  pub fn digest(&self, domain: &[u8]) -> Blake3Hash {
    let (active, revoked) = self.sorted_parts();
    let mut h = StackBlake3Hasher::<8192>::new();
    h.update(&(domain.len() as u64).to_le_bytes());
    h.update(domain);
    h.update(&self.version.to_le_bytes());
    h.update(&(active.len() as u64).to_le_bytes());
    let mut buf = [0u8; 56];
    for e in &active {
      buf[..32].copy_from_slice(e.key.key_id().as_bytes());
      let (nb, exp) = e.window();
      let mut off = 32;
      for b in [nb, exp] {
        buf[off] = u8::from(b.is_some());
        off += 1;
        if let Some(ts) = b {
          buf[off..off + 8].copy_from_slice(&ts.to_le_bytes());
          off += 8;
        }
      }
      buf[off] = e.roles().bits();
      h.update(&buf[..off + 1]);
    }
    h.update(&(revoked.len() as u64).to_le_bytes());
    revoked.iter().for_each(|id| h.update(id.as_bytes()));
    let signer_names = self.sorted_signer_names();
    h.update(&(signer_names.len() as u64).to_le_bytes());
    for (id, name) in signer_names {
      h.update(id.as_bytes());
      h.update_len_prefixed(name.as_bytes());
    }
    h.finalize()
  }
}

fn de_trust_keys<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<MlDsa65PublicKey>, D::Error> {
  de_bounded_seq(d, TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, "trust store keys")
}
fn de_trust_revoked<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Blake3Hash>, D::Error> {
  de_bounded_seq(d, TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED, "trust store revocations")
}
fn de_trust_windows<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<ValidityWindow>, D::Error> {
  de_bounded_seq(d, TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, "trust store keys")
}
fn de_trust_roles<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
  de_bounded_seq(d, TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, "trust store key roles")
}
struct BoundedSignerName(String);
impl<'de> Deserialize<'de> for BoundedSignerName {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    let s = de_bounded_str(d, MAX_C2SP_SIGNER_NAME_BYTES, "C2SP signer name bytes", Some("C2SP signer name cannot be empty"))?;
    validate_c2sp_signer_name(&s).map_err(de::Error::custom)?;
    Ok(Self(s))
  }
}
fn de_trust_signer_names<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<(Blake3Hash, String)>, D::Error> {
  let raw: Vec<(Blake3Hash, BoundedSignerName)> = de_bounded_seq(d, TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, "trust store signer names")?;
  Ok(raw.into_iter().map(|(id, BoundedSignerName(name))| (id, name)).collect())
}

#[derive(Deserialize)]
struct TrustStoreWire(
  #[serde(deserialize_with = "de_trust_keys")] Vec<MlDsa65PublicKey>,
  #[serde(deserialize_with = "de_trust_revoked")] Vec<Blake3Hash>,
  #[serde(deserialize_with = "de_trust_windows")] Vec<ValidityWindow>,
  u64,
  #[serde(deserialize_with = "de_trust_roles")] Vec<u8>,
  #[serde(deserialize_with = "de_trust_signer_names")] Vec<(Blake3Hash, String)>,
);

struct MappedSeq<'a, T>(&'a [&'a TrustStoreEntry], fn(&'a TrustStoreEntry) -> T);
impl<'a, T: Serialize> Serialize for MappedSeq<'a, T> {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    let mut seq = s.serialize_seq(Some(self.0.len()))?;
    for &e in self.0 {
      seq.serialize_element(&(self.1)(e))?;
    }
    seq.end()
  }
}

impl Serialize for TrustStore {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    self.check_limits().map_err(serde::ser::Error::custom)?;
    let (entries, revoked) = self.sorted_parts();
    let signer_names = self.sorted_signer_names();
    (MappedSeq(&entries, |e| &e.key), &revoked, MappedSeq(&entries, TrustStoreEntry::window), self.version, MappedSeq(&entries, |e| e.roles().bits()), &signer_names).serialize(s)
  }
}
impl<'de> Deserialize<'de> for TrustStore {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    let TrustStoreWire(keys, revoked, windows, version, roles, signer_names) = TrustStoreWire::deserialize(d)?;
    Self::from_wire(keys, revoked, windows, version, roles, signer_names).map_err(de::Error::custom)
  }
}
