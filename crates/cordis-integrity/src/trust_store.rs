use std::collections::hash_map::{Entry, RandomState};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::hash::{BuildHasher, Hasher};
use std::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};

use serde::de;
use serde::ser::SerializeSeq;
use serde::{Deserialize, Serialize};

use crate::codec::{DEFAULT_MAX_POSTCARD_BYTES, decode_postcard, read_exact_32, read_varint_u64, varint_len_u64, write_varint_u64};

#[inline]
fn folded_mul(a: u64, b: u64) -> u64 {
  let p = (a as u128).wrapping_mul(b as u128);
  (p as u64) ^ ((p >> 64) as u64)
}

#[derive(Clone, Debug)]
struct FoldBlake3BuildHasher {
  k: [u64; 6],
}

impl Default for FoldBlake3BuildHasher {
  fn default() -> Self {
    let rs = RandomState::new();
    Self { k: [rs.hash_one(0u64) | 1, rs.hash_one(1u64) | 1, rs.hash_one(2u64) | 1, rs.hash_one(3u64) | 1, rs.hash_one(4u64) | 1, rs.hash_one(5u64) | 1] }
  }
}

struct FoldBlake3Hasher {
  k: [u64; 6],
  acc: u64,
}

impl BuildHasher for FoldBlake3BuildHasher {
  type Hasher = FoldBlake3Hasher;
  #[inline]
  fn build_hasher(&self) -> Self::Hasher {
    FoldBlake3Hasher { k: self.k, acc: 0 }
  }
}

impl Hasher for FoldBlake3Hasher {
  #[inline]
  fn finish(&self) -> u64 {
    self.acc
  }
  #[inline]
  fn write(&mut self, bytes: &[u8]) {
    if let Some((chunks, _)) = bytes.as_chunks::<8>().0.split_first_chunk::<4>() {
      let w0 = u64::from_le_bytes(chunks[0]);
      let w1 = u64::from_le_bytes(chunks[1]);
      let w2 = u64::from_le_bytes(chunks[2]);
      let w3 = u64::from_le_bytes(chunks[3]);
      let h0 = folded_mul(w0 ^ self.k[0], w1 ^ self.k[1]);
      let h1 = folded_mul(w2 ^ self.k[2], w3 ^ self.k[3]);
      self.acc = folded_mul(h0 ^ self.k[4], h1 ^ self.k[5]);
      return;
    }
    for &b in bytes {
      self.acc = folded_mul(self.acc ^ (b as u64), self.k[0]);
    }
  }
}

type Blake3Map<V> = HashMap<Blake3Hash, V, FoldBlake3BuildHasher>;
type Blake3Set = HashSet<Blake3Hash, FoldBlake3BuildHasher>;
use crate::envelope::SignedEnvelope;
use crate::error::{IntegrityError, check_version, de_bounded_seq};
use crate::hash::{Blake3Hash, blake3_hash};
use crate::pqc::{ML_DSA_65_PUBLIC_KEY_LEN, MlDsa65PublicKey, MlDsa65SecretKey, current_unix_secs};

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
  pub const OPERATIONAL: Self = Self(Self::CHECKPOINT.0 | Self::WASM_PLUGIN.0);
  pub const ALL: Self = Self(Self::ROOT.0 | Self::CHECKPOINT.0 | Self::WASM_PLUGIN.0);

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

impl BitOr for KeyRoles {
  type Output = Self;
  #[inline]
  fn bitor(self, rhs: Self) -> Self {
    self.union(rhs)
  }
}
impl BitOrAssign for KeyRoles {
  #[inline]
  fn bitor_assign(&mut self, rhs: Self) {
    self.0 |= rhs.0;
  }
}
impl BitAnd for KeyRoles {
  type Output = Self;
  #[inline]
  fn bitand(self, rhs: Self) -> Self {
    self.intersection(rhs)
  }
}
impl BitAndAssign for KeyRoles {
  #[inline]
  fn bitand_assign(&mut self, rhs: Self) {
    self.0 &= rhs.0;
  }
}
impl fmt::Display for KeyRoles {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    if self.is_empty() {
      return f.write_str("NONE");
    }
    let mut first = true;
    for (flag, name) in [(Self::ROOT, "ROOT"), (Self::CHECKPOINT, "CHECKPOINT"), (Self::WASM_PLUGIN, "WASM_PLUGIN")] {
      if self.contains(flag) {
        if !first {
          f.write_str("|")?;
        }
        f.write_str(name)?;
        first = false;
      }
    }
    Ok(())
  }
}

fn validate_window(id: &Blake3Hash, not_before: Option<u64>, expires_at: Option<u64>) -> Result<(), IntegrityError> {
  if let (Some(nb), Some(exp)) = (not_before, expires_at)
    && nb > exp
  {
    return Err(IntegrityError::InvalidKey(format!("inverted validity window for ML-DSA-65 key {id}: not_before {nb} > expires_at {exp}")));
  }
  Ok(())
}

fn intersect_windows(id: &Blake3Hash, a: (Option<u64>, Option<u64>), b: (Option<u64>, Option<u64>)) -> Result<(Option<u64>, Option<u64>), IntegrityError> {
  let not_before = match (a.0, b.0) {
    (Some(x), Some(y)) => Some(x.max(y)),
    (x, y) => x.or(y),
  };
  let expires_at = match (a.1, b.1) {
    (Some(x), Some(y)) => Some(x.min(y)),
    (x, y) => x.or(y),
  };
  validate_window(id, not_before, expires_at)?;
  Ok((not_before, expires_at))
}

fn validate_roles(id: &Blake3Hash, roles: KeyRoles) -> Result<(), IntegrityError> {
  if roles.is_empty() {
    return Err(IntegrityError::InvalidKey(format!("ML-DSA-65 key {id} must have at least one non-empty KeyRoles bit")));
  }
  Ok(())
}

fn upsert_entry(keys: &mut Blake3Map<TrustStoreEntry>, id: Blake3Hash, entry: TrustStoreEntry, max_keys: Option<usize>) -> Result<(), IntegrityError> {
  validate_roles(&id, entry.roles)?;
  let cur_len = keys.len();
  match keys.entry(id) {
    Entry::Occupied(mut occ) => {
      let existing = occ.get_mut();
      let next_window = intersect_windows(&id, (existing.not_before, existing.expires_at), (entry.not_before, entry.expires_at))?;
      let next_roles = existing.roles & entry.roles;
      if next_roles.is_empty() {
        return Err(IntegrityError::InvalidKey(format!("disjoint roles for ML-DSA-65 key {id}: {} & {} yields NONE", existing.roles, entry.roles)));
      }
      (existing.not_before, existing.expires_at) = next_window;
      existing.roles = next_roles;
    }
    Entry::Vacant(vac) => {
      if let Some(limit) = max_keys
        && cur_len >= limit
      {
        return Err(IntegrityError::LimitExceeded { kind: "trust store keys", limit, actual: cur_len.saturating_add(1) });
      }
      vac.insert(entry);
    }
  }
  Ok(())
}

fn check_revoked_cap(existing: &Blake3Set, incoming: &Blake3Set) -> Result<(), IntegrityError> {
  let new_revoked = incoming.iter().filter(|id| !existing.contains(*id)).count();
  let total = existing.len().saturating_add(new_revoked);
  if total > TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED {
    return Err(IntegrityError::LimitExceeded { kind: "trust store revocations", limit: TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED, actual: total });
  }
  Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
fn has_ext_ci(name: &str, exts: &[&str]) -> bool {
  exts.iter().any(|ext| name.len() >= ext.len() && name.as_bytes()[name.len() - ext.len()..].eq_ignore_ascii_case(ext.as_bytes()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TrustStoreEntry {
  key: MlDsa65PublicKey,
  not_before: Option<u64>,
  expires_at: Option<u64>,
  roles: KeyRoles,
}

/// O(1) ML-DSA-65 trust store with permanent revocation tracking, optional key validity windows,
/// and canonical sorted serde.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustStore {
  keys: Blake3Map<TrustStoreEntry>,
  revoked: Blake3Set,
  version: u64,
}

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
    const D_LEN: usize = TRUST_STORE_UPDATE_DOMAIN.len();
    const TOTAL: usize = D_LEN + 2 + 32 + 8 + 8 + 32;
    let store_digest = body.store.digest(TRUST_STORE_UPDATE_DOMAIN);
    let mut buf = [0u8; TOTAL];
    buf[..D_LEN].copy_from_slice(TRUST_STORE_UPDATE_DOMAIN);
    buf[D_LEN..D_LEN + 2].copy_from_slice(&envelope_version.to_le_bytes());
    buf[D_LEN + 2..D_LEN + 34].copy_from_slice(key_id.as_bytes());
    buf[D_LEN + 34..D_LEN + 42].copy_from_slice(&body.version.to_le_bytes());
    buf[D_LEN + 42..D_LEN + 50].copy_from_slice(&body.expires_at.to_le_bytes());
    buf[D_LEN + 50..TOTAL].copy_from_slice(store_digest.as_bytes());
    blake3_hash(&buf)
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn sign(sk: &MlDsa65SecretKey, version: u64, expires_at: u64, store: TrustStore) -> Result<SignedTrustStoreUpdate, IntegrityError> {
    SignedEnvelope::sign_with(sk, TRUST_STORE_UPDATE_VERSION, Self { version, expires_at, store }, Self::signing_payload, TRUST_STORE_UPDATE_CONTEXT, false)
  }
  pub fn sign_deterministic(sk: &MlDsa65SecretKey, version: u64, expires_at: u64, store: TrustStore) -> Result<SignedTrustStoreUpdate, IntegrityError> {
    SignedEnvelope::sign_with(sk, TRUST_STORE_UPDATE_VERSION, Self { version, expires_at, store }, Self::signing_payload, TRUST_STORE_UPDATE_CONTEXT, true)
  }
  pub fn from_postcard(bytes: &[u8]) -> Result<SignedTrustStoreUpdate, IntegrityError> {
    SignedEnvelope::<Self>::from_postcard(bytes, TRUST_STORE_UPDATE_VERSION, TRUST_STORE_UPDATE_LABEL)
  }
  pub fn from_postcard_with_max_bytes(bytes: &[u8], max_bytes: usize) -> Result<SignedTrustStoreUpdate, IntegrityError> {
    SignedEnvelope::<Self>::from_postcard_with_max_bytes(bytes, max_bytes, TRUST_STORE_UPDATE_VERSION, TRUST_STORE_UPDATE_LABEL)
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
  pub fn remove(&mut self, id: &Blake3Hash) -> Option<MlDsa65PublicKey> {
    self.keys.remove(id).map(|entry| entry.key)
  }
  pub fn revoke(&mut self, id: Blake3Hash) -> bool {
    self.keys.remove(&id);
    self.revoked.insert(id)
  }
  #[inline]
  pub fn get(&self, id: &Blake3Hash) -> Option<&MlDsa65PublicKey> {
    self.keys.get(id).map(|entry| &entry.key)
  }
  #[inline]
  pub fn validity_window(&self, id: &Blake3Hash) -> Option<(Option<u64>, Option<u64>)> {
    self.keys.get(id).map(|entry| (entry.not_before, entry.expires_at))
  }
  #[inline]
  pub fn roles(&self, id: &Blake3Hash) -> Option<KeyRoles> {
    self.keys.get(id).map(|entry| entry.roles)
  }
  #[inline]
  fn resolve_entry(&self, id: &Blake3Hash) -> Result<&TrustStoreEntry, IntegrityError> {
    self.keys.get(id).ok_or_else(|| if self.revoked.contains(id) { IntegrityError::RevokedKey(*id) } else { IntegrityError::UntrustedKey(*id) })
  }
  #[inline]
  fn resolve_entry_at(&self, id: &Blake3Hash, now_unix_secs: u64) -> Result<&TrustStoreEntry, IntegrityError> {
    let entry = self.resolve_entry(id)?;
    if let Some(not_before) = entry.not_before
      && now_unix_secs < not_before
    {
      return Err(IntegrityError::NotYetValid { key_id: *id, not_before, now: now_unix_secs });
    }
    if let Some(expires_at) = entry.expires_at
      && now_unix_secs > expires_at
    {
      return Err(IntegrityError::Expired { key_id: *id, expires_at, now: now_unix_secs });
    }
    Ok(entry)
  }
  #[inline]
  pub fn resolve_key(&self, id: &Blake3Hash) -> Result<&MlDsa65PublicKey, IntegrityError> {
    self.resolve_entry(id).map(|entry| &entry.key)
  }
  #[inline]
  pub fn resolve_key_at(&self, id: &Blake3Hash, now_unix_secs: u64) -> Result<&MlDsa65PublicKey, IntegrityError> {
    self.resolve_entry_at(id, now_unix_secs).map(|entry| &entry.key)
  }
  #[inline]
  pub fn resolve_key_for_role_at(&self, id: &Blake3Hash, required: KeyRoles, now_unix_secs: u64) -> Result<&MlDsa65PublicKey, IntegrityError> {
    let entry = self.resolve_entry_at(id, now_unix_secs)?;
    if required.is_empty() || !entry.roles.contains(required) {
      return Err(IntegrityError::UnauthorizedRole { key_id: *id, required, actual: entry.roles });
    }
    Ok(&entry.key)
  }
  #[inline]
  pub fn contains(&self, id: &Blake3Hash) -> bool {
    self.keys.contains_key(id)
  }
  #[inline]
  pub fn is_revoked(&self, id: &Blake3Hash) -> bool {
    self.revoked.contains(id)
  }
  #[inline]
  pub fn len(&self) -> usize {
    self.keys.len()
  }
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.keys.is_empty()
  }
  #[inline]
  pub fn revoked_len(&self) -> usize {
    self.revoked.len()
  }
  #[inline]
  pub fn version(&self) -> u64 {
    self.version
  }
  pub fn verify_signed_update(&self, update: &SignedTrustStoreUpdate) -> Result<Blake3Hash, IntegrityError> {
    self.verify_signed_update_at(update, current_unix_secs("verify_signed_update_at")?)
  }
  pub fn verify_signed_update_at(&self, update: &SignedTrustStoreUpdate, now_unix_secs: u64) -> Result<Blake3Hash, IntegrityError> {
    check_version(update.version, TRUST_STORE_UPDATE_VERSION, TRUST_STORE_UPDATE_LABEL)?;
    if update.body.version <= self.version {
      return Err(IntegrityError::TrustStoreRollback { current_version: self.version, update_version: update.body.version });
    }
    if now_unix_secs > update.body.expires_at {
      return Err(IntegrityError::TrustStoreExpired { version: update.body.version, expires_at: update.body.expires_at, now: now_unix_secs });
    }
    update.verify_with_trust_store_for_role_at(TRUST_STORE_UPDATE_VERSION, self, KeyRoles::ROOT, now_unix_secs, TrustStoreUpdate::signing_payload, TRUST_STORE_UPDATE_CONTEXT, TRUST_STORE_UPDATE_LABEL)
  }
  pub fn apply_signed_update(&mut self, update: &SignedTrustStoreUpdate) -> Result<Blake3Hash, IntegrityError> {
    self.apply_signed_update_at(update, current_unix_secs("apply_signed_update_at")?)
  }
  pub fn apply_signed_update_at(&mut self, update: &SignedTrustStoreUpdate, now_unix_secs: u64) -> Result<Blake3Hash, IntegrityError> {
    let signer = self.verify_signed_update_at(update, now_unix_secs)?;
    check_revoked_cap(&self.revoked, &update.body.store.revoked)?;
    let mut merged_revoked = self.revoked.clone();
    merged_revoked.extend(update.body.store.revoked.iter().copied());
    let next_keys: Blake3Map<TrustStoreEntry> = update.body.store.keys.iter().filter(|(id, _)| !merged_revoked.contains(*id)).map(|(id, e)| (*id, e.clone())).collect();
    if next_keys.len() > Self::DEFAULT_MAX_TRUST_STORE_KEYS {
      return Err(IntegrityError::LimitExceeded { kind: "trust store keys", limit: Self::DEFAULT_MAX_TRUST_STORE_KEYS, actual: next_keys.len() });
    }
    self.keys = next_keys;
    self.revoked = merged_revoked;
    self.version = update.body.version;
    Ok(signer)
  }
  pub fn keys(&self) -> impl Iterator<Item = (&Blake3Hash, &MlDsa65PublicKey)> {
    self.keys.iter().map(|(id, entry)| (id, &entry.key))
  }
  pub fn entries(&self) -> impl Iterator<Item = (&Blake3Hash, &MlDsa65PublicKey, (Option<u64>, Option<u64>))> {
    self.keys.iter().map(|(id, entry)| (id, &entry.key, (entry.not_before, entry.expires_at)))
  }
  pub fn revoked(&self) -> impl Iterator<Item = &Blake3Hash> {
    self.revoked.iter()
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
    if self.revoked.contains(&id) {
      return Err(IntegrityError::InvalidKey(format!("cannot insert revoked ML-DSA-65 key {id}")));
    }
    validate_roles(&id, roles)?;
    validate_window(&id, not_before, expires_at)?;
    upsert_entry(&mut self.keys, id, TrustStoreEntry { key: pk, not_before, expires_at, roles }, Some(Self::DEFAULT_MAX_TRUST_STORE_KEYS))?;
    Ok(id)
  }

  pub fn try_extend_from(&mut self, other: Self) -> Result<(), IntegrityError> {
    check_revoked_cap(&self.revoked, &other.revoked)?;
    let removed_keys = if other.revoked.is_empty() {
      0
    } else if other.revoked.len() < self.keys.len() {
      other.revoked.iter().filter(|id| self.keys.contains_key(*id)).count()
    } else {
      self.keys.keys().filter(|id| other.revoked.contains(*id)).count()
    };
    let mut new_keys = 0usize;
    for (id, entry) in &other.keys {
      if self.revoked.contains(id) {
        continue;
      }
      if let Some(existing) = self.keys.get(id) {
        intersect_windows(id, (existing.not_before, existing.expires_at), (entry.not_before, entry.expires_at))?;
        if (existing.roles & entry.roles).is_empty() {
          return Err(IntegrityError::InvalidKey(format!("disjoint roles for ML-DSA-65 key {id}: {} & {} yields NONE", existing.roles, entry.roles)));
        }
      } else {
        validate_roles(id, entry.roles)?;
        new_keys += 1;
      }
    }
    let total_keys = (self.keys.len() - removed_keys).saturating_add(new_keys);
    if total_keys > Self::DEFAULT_MAX_TRUST_STORE_KEYS {
      return Err(IntegrityError::LimitExceeded { kind: "trust store keys", limit: Self::DEFAULT_MAX_TRUST_STORE_KEYS, actual: total_keys });
    }
    for id in other.revoked {
      self.revoke(id);
    }
    for (id, entry) in other.keys {
      if !self.revoked.contains(&id) {
        upsert_entry(&mut self.keys, id, entry, None)?;
      }
    }
    self.version = self.version.max(other.version);
    Ok(())
  }

  pub fn extend_from(&mut self, other: Self) -> Result<(), IntegrityError> {
    self.try_extend_from(other)
  }

  fn from_wire(wire_keys: Vec<MlDsa65PublicKey>, revoked: Blake3Set, wire_windows: Option<Vec<(Option<u64>, Option<u64>)>>, version: u64, wire_roles: Option<Vec<u8>>) -> Result<Self, IntegrityError> {
    let windows = match wire_windows {
      Some(w) if w.len() == wire_keys.len() => Some(w),
      Some(w) => {
        return Err(IntegrityError::Serialization(format!("trust store validity windows count ({}) does not match key count ({})", w.len(), wire_keys.len())));
      }
      None => None,
    };
    let roles = match wire_roles {
      Some(r) if r.len() == wire_keys.len() => Some(r),
      Some(r) => {
        return Err(IntegrityError::Serialization(format!("trust store key roles count ({}) does not match key count ({})", r.len(), wire_keys.len())));
      }
      None => None,
    };
    let mut keys: Blake3Map<TrustStoreEntry> = HashMap::with_capacity_and_hasher(wire_keys.len(), FoldBlake3BuildHasher::default());
    for (idx, key) in wire_keys.into_iter().enumerate() {
      let (not_before, expires_at) = windows.as_ref().map_or((None, None), |w| w[idx]);
      let key_roles = match roles.as_ref() {
        Some(r) => {
          let parsed = KeyRoles::from_bits(r[idx]).ok_or_else(|| IntegrityError::Serialization(format!("invalid trust store key roles bitmask 0x{:02x}", r[idx])))?;
          if parsed.is_empty() {
            return Err(IntegrityError::Serialization(format!("empty trust store key roles bitmask 0x{:02x}", r[idx])));
          }
          parsed
        }
        None => KeyRoles::OPERATIONAL,
      };
      let id = key.key_id();
      validate_window(&id, not_before, expires_at)?;
      if !revoked.contains(&id) {
        upsert_entry(&mut keys, id, TrustStoreEntry { key, not_before, expires_at, roles: key_roles }, None)?;
      }
    }
    Ok(Self { keys, revoked, version })
  }

  pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
    if self.keys.len() > Self::DEFAULT_MAX_TRUST_STORE_KEYS {
      return Err(IntegrityError::LimitExceeded { kind: "trust store keys", limit: Self::DEFAULT_MAX_TRUST_STORE_KEYS, actual: self.keys.len() });
    }
    if self.revoked.len() > Self::DEFAULT_MAX_TRUST_STORE_REVOKED {
      return Err(IntegrityError::LimitExceeded { kind: "trust store revocations", limit: Self::DEFAULT_MAX_TRUST_STORE_REVOKED, actual: self.revoked.len() });
    }
    let mut entries: Vec<&TrustStoreEntry> = self.keys.values().collect();
    entries.sort_unstable_by_key(|e| e.key.key_id());
    let mut revoked: Vec<Blake3Hash> = if self.revoked.is_empty() { Vec::new() } else { self.revoked.iter().copied().collect() };
    if revoked.len() > 1 {
      revoked.sort_unstable();
    }
    let pk_prefix_len = varint_len_u64(ML_DSA_65_PUBLIC_KEY_LEN as u64);
    let keys_len_v = varint_len_u64(entries.len() as u64);
    let mut exact = keys_len_v
      .saturating_add(entries.len().saturating_mul(pk_prefix_len + ML_DSA_65_PUBLIC_KEY_LEN))
      .saturating_add(varint_len_u64(revoked.len() as u64))
      .saturating_add(revoked.len().saturating_mul(32))
      .saturating_add(keys_len_v)
      .saturating_add(varint_len_u64(self.version))
      .saturating_add(keys_len_v)
      .saturating_add(entries.len());
    for e in &entries {
      exact = exact.saturating_add(e.not_before.map_or(1, |v| 1 + varint_len_u64(v))).saturating_add(e.expires_at.map_or(1, |v| 1 + varint_len_u64(v)));
    }
    if exact > DEFAULT_MAX_POSTCARD_BYTES {
      return Err(IntegrityError::LimitExceeded { kind: "trust store bytes", limit: DEFAULT_MAX_POSTCARD_BYTES, actual: exact });
    }
    let mut bytes = Vec::with_capacity(exact);
    write_varint_u64(&mut bytes, entries.len() as u64);
    for e in &entries {
      write_varint_u64(&mut bytes, ML_DSA_65_PUBLIC_KEY_LEN as u64);
      bytes.extend_from_slice(e.key.as_bytes());
    }
    write_varint_u64(&mut bytes, revoked.len() as u64);
    for id in &revoked {
      bytes.extend_from_slice(id.as_bytes());
    }
    write_varint_u64(&mut bytes, entries.len() as u64);
    for e in &entries {
      for bound in [e.not_before, e.expires_at] {
        if let Some(ts) = bound {
          bytes.push(1);
          write_varint_u64(&mut bytes, ts);
        } else {
          bytes.push(0);
        }
      }
    }
    write_varint_u64(&mut bytes, self.version);
    write_varint_u64(&mut bytes, entries.len() as u64);
    for e in &entries {
      bytes.push(e.roles.bits());
    }
    Ok(bytes)
  }

  fn try_raw_key(bytes: &[u8]) -> Option<Self> {
    (bytes.len() == ML_DSA_65_PUBLIC_KEY_LEN).then(|| MlDsa65PublicKey::try_from_slice(bytes).ok()).flatten().map(|pk| Self::new().with_key(pk))
  }

  fn decode_single_key_or_err(bytes: &[u8], seed_err: Option<IntegrityError>) -> Result<Self, IntegrityError> {
    if let Ok(pk) = decode_postcard::<MlDsa65PublicKey>(bytes) {
      return Ok(Self::new().with_key(pk));
    }
    Err(seed_err.unwrap_or_else(|| IntegrityError::Serialization("failed to decode ML-DSA-65 public key or trust bundle".into())))
  }

  /// Decodes a full `TrustStore` bundle (5-tuple, or legacy 4-tuple, 3-tuple, or 2-tuple), a single
  /// postcard-encoded `MlDsa65PublicKey`, or raw `ML_DSA_65_PUBLIC_KEY_LEN` bytes in a single pass.
  pub fn from_postcard(bytes: &[u8]) -> Result<Self, IntegrityError> {
    if bytes.len() > DEFAULT_MAX_POSTCARD_BYTES {
      return Err(IntegrityError::LimitExceeded { kind: "trust store bytes", limit: DEFAULT_MAX_POSTCARD_BYTES, actual: bytes.len() });
    }
    if let Some(store) = Self::try_raw_key(bytes) {
      return Ok(store);
    }
    let (keys, revoked, mut rem) = match decode_keys_and_revoked_wire(bytes) {
      Ok(v) => v,
      Err(err) => return Self::decode_single_key_or_err(bytes, err),
    };
    let windows = if rem.is_empty() {
      None
    } else {
      let (w, tail) = decode_windows_wire(rem)?;
      rem = tail;
      Some(w)
    };
    let version = if rem.is_empty() {
      0
    } else {
      let (v, tail) = read_varint_u64(rem, false).map_err(|_| IntegrityError::Serialization("failed to decode trust store version".into()))?;
      rem = tail;
      v
    };
    let roles = if rem.is_empty() {
      None
    } else {
      let (r, tail) = decode_roles_wire(rem)?;
      rem = tail;
      Some(r)
    };
    if !rem.is_empty() {
      return Err(IntegrityError::Serialization(format!("failed to decode trust store (unexpected {} trailing byte(s))", rem.len())));
    }
    Self::from_wire(keys, revoked, windows, version, roles)
  }

  pub fn digest(&self, domain: &[u8]) -> Blake3Hash {
    let mut active: Vec<(&Blake3Hash, &TrustStoreEntry)> = self.keys.iter().collect();
    if active.len() > 1 {
      active.sort_unstable_by_key(|(id, _)| *id);
    }
    let mut revoked: Vec<Blake3Hash> = if self.revoked.is_empty() { Vec::new() } else { self.revoked.iter().copied().collect() };
    if revoked.len() > 1 {
      revoked.sort_unstable();
    }
    let mut buf = [0u8; 8192];
    let mut off = 0usize;
    let mut hasher: Option<blake3::Hasher> = None;

    let push = |buf: &mut [u8; 8192], off: &mut usize, hasher: &mut Option<blake3::Hasher>, data: &[u8]| {
      if *off + data.len() <= buf.len() {
        buf[*off..*off + data.len()].copy_from_slice(data);
        *off += data.len();
        return;
      }
      let h = hasher.get_or_insert_with(blake3::Hasher::new);
      if *off > 0 {
        h.update(&buf[..*off]);
        *off = 0;
      }
      if data.len() < buf.len() {
        buf[..data.len()].copy_from_slice(data);
        *off = data.len();
      } else {
        h.update(data);
      }
    };

    push(&mut buf, &mut off, &mut hasher, domain);
    push(&mut buf, &mut off, &mut hasher, &(active.len() as u64).to_le_bytes());
    let mut entry_buf = [0u8; 56];
    for (id, e) in &active {
      entry_buf[..32].copy_from_slice(id.as_bytes());
      let mut eoff = 32;
      for bound in [e.not_before, e.expires_at] {
        if let Some(ts) = bound {
          entry_buf[eoff] = 1;
          entry_buf[eoff + 1..eoff + 9].copy_from_slice(&ts.to_le_bytes());
          eoff += 9;
        } else {
          entry_buf[eoff] = 0;
          eoff += 1;
        }
      }
      entry_buf[eoff] = e.roles.bits();
      eoff += 1;
      push(&mut buf, &mut off, &mut hasher, &entry_buf[..eoff]);
    }
    push(&mut buf, &mut off, &mut hasher, &(revoked.len() as u64).to_le_bytes());
    for id in &revoked {
      push(&mut buf, &mut off, &mut hasher, id.as_bytes());
    }
    match hasher {
      Some(mut h) => {
        if off > 0 {
          h.update(&buf[..off]);
        }
        Blake3Hash::from_bytes(*h.finalize().as_bytes())
      }
      None => blake3_hash(&buf[..off]),
    }
  }

  /// Loads a [`TrustStore`] from a single regular file or a directory of `.pk` / `.pub` /
  /// `.trust.postcard` files with strict symlink/non-regular-file rejection and size/count bounds.
  #[cfg(not(target_arch = "wasm32"))]
  pub fn load_from_path(path: &std::path::Path) -> Result<Self, IntegrityError> {
    use crate::safe_open::{PathTarget, open_path_nofollow, open_regular_file_in_dir};

    let mut scratch = Vec::new();
    match open_path_nofollow(path).map_err(|e| if e.kind() == std::io::ErrorKind::InvalidData { IntegrityError::Serialization(e.to_string()) } else { path_io_err(path, e) })? {
      PathTarget::File(file) => {
        read_bounded_file_into(file, || path.to_path_buf(), Self::DEFAULT_MAX_TRUST_STORE_FILE_BYTES, &mut scratch)?;
        if path.file_name().and_then(|n| n.to_str()).is_some_and(|n| has_ext_ci(n, &[".pk", ".pub"])) && scratch.len() == ML_DSA_65_PUBLIC_KEY_LEN {
          return Ok(Self::new().with_key(MlDsa65PublicKey::try_from_slice(&scratch)?));
        }
        Self::from_postcard(&scratch)
      }
      PathTarget::Dir(dir) => {
        let mut names = Vec::new();
        for (seen, entry) in dir.entries().map_err(|e| path_io_err(path, e))?.enumerate() {
          if seen >= Self::DEFAULT_MAX_TRUST_STORE_DIR_FILES {
            return Err(IntegrityError::LimitExceeded { kind: "trust key directory entries", limit: Self::DEFAULT_MAX_TRUST_STORE_DIR_FILES, actual: seen + 1 });
          }
          let entry = entry.map_err(|e| path_io_err(path, e))?;
          let name = entry.file_name();
          if !name.to_str().is_some_and(|n| has_ext_ci(n, &[".pk", ".pub", ".trust.postcard"])) {
            continue;
          }
          let ft = entry.file_type().map_err(|e| path_io_err(&path.join(&name), e))?;
          if ft.is_symlink() {
            let p = path.join(&name);
            return Err(path_io_err(&p, format!("trust key path {} must be a regular file, not a symlink", p.display())));
          } else if ft.is_file() {
            names.push(name);
          } else if !ft.is_dir() {
            let p = path.join(&name);
            return Err(path_io_err(&p, format!("path {} is not a regular file", p.display())));
          }
        }
        names.sort_unstable();
        let mut store = Self::new();
        for name in names {
          let file = open_regular_file_in_dir(&dir, &name, false).map_err(|e| path_io_err(&path.join(&name), e))?;
          read_bounded_file_into(file, || path.join(&name), Self::DEFAULT_MAX_TRUST_STORE_FILE_BYTES, &mut scratch)?;
          if name.to_str().is_some_and(|n| has_ext_ci(n, &[".pk", ".pub"])) && scratch.len() == ML_DSA_65_PUBLIC_KEY_LEN {
            let pk = MlDsa65PublicKey::try_from_slice(&scratch)?;
            let id = pk.key_id();
            if !store.revoked.contains(&id) {
              upsert_entry(&mut store.keys, id, TrustStoreEntry { key: pk, not_before: None, expires_at: None, roles: KeyRoles::OPERATIONAL }, Some(Self::DEFAULT_MAX_TRUST_STORE_KEYS))?;
            }
          } else {
            store.try_extend_from(Self::from_postcard(&scratch)?)?;
          }
        }
        Ok(store)
      }
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
fn path_io_err(path: &std::path::Path, msg: impl fmt::Display) -> IntegrityError {
  IntegrityError::Io { path: path.display().to_string(), message: msg.to_string() }
}

#[cfg(not(target_arch = "wasm32"))]
fn read_bounded_file_into(file: std::fs::File, err_path: impl Fn() -> std::path::PathBuf, max: usize, buf: &mut Vec<u8>) -> Result<(), IntegrityError> {
  crate::safe_open::read_bounded_file_into(file, max, buf).map_err(|e| match e {
    crate::safe_open::BoundedReadError::Io(io) => path_io_err(&err_path(), io),
    crate::safe_open::BoundedReadError::TooLarge(actual) => IntegrityError::LimitExceeded { kind: "trust store file bytes", limit: max, actual },
  })
}

type ValidityWindow = (Option<u64>, Option<u64>);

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

type DecodedKeysAndRevoked<'a> = (Vec<MlDsa65PublicKey>, Blake3Set, &'a [u8]);

fn decode_keys_and_revoked_wire(bytes: &[u8]) -> Result<DecodedKeysAndRevoked<'_>, Option<IntegrityError>> {
  let (k_len_u64, mut rem) = read_varint_u64(bytes, false).map_err(|_| None)?;
  let k_len = usize::try_from(k_len_u64).unwrap_or(usize::MAX);
  if k_len > TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS {
    return Err(Some(IntegrityError::LimitExceeded { kind: "trust store keys", limit: TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, actual: k_len }));
  }
  let mut keys = Vec::with_capacity(k_len.min(rem.len() / ML_DSA_65_PUBLIC_KEY_LEN));
  for _ in 0..k_len {
    let (pk_len_u64, r) = read_varint_u64(rem, false).map_err(|_| None)?;
    if pk_len_u64 != ML_DSA_65_PUBLIC_KEY_LEN as u64 {
      return Err(None);
    }
    let (pk_bytes, r) = r.split_at_checked(ML_DSA_65_PUBLIC_KEY_LEN).ok_or(None)?;
    keys.push(MlDsa65PublicKey::try_from_slice(pk_bytes).map_err(|_| None)?);
    rem = r;
  }
  let (r_len_u64, mut rem) = read_varint_u64(rem, false).map_err(|_| None)?;
  let r_len = usize::try_from(r_len_u64).unwrap_or(usize::MAX);
  if r_len > TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED {
    return Err(Some(IntegrityError::LimitExceeded { kind: "trust store revocations", limit: TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED, actual: r_len }));
  }
  let revoked_bytes_len = r_len.checked_mul(32).ok_or(None)?;
  if rem.len() < revoked_bytes_len {
    return Err(None);
  }
  let mut revoked = HashSet::with_capacity_and_hasher(r_len, FoldBlake3BuildHasher::default());
  for _ in 0..r_len {
    let (h_bytes, r) = read_exact_32(rem).ok_or(None)?;
    revoked.insert(Blake3Hash::from_bytes(h_bytes));
    rem = r;
  }
  Ok((keys, revoked, rem))
}

fn decode_opt_u64(rem: &[u8]) -> Result<(Option<u64>, &[u8]), IntegrityError> {
  let (&tag, tail) = rem.split_first().ok_or_else(|| IntegrityError::Serialization("failed to decode trust store validity window".into()))?;
  match tag {
    0 => Ok((None, tail)),
    1 => {
      let (v, tail) = read_varint_u64(tail, false).map_err(|_| IntegrityError::Serialization("failed to decode trust store validity window".into()))?;
      Ok((Some(v), tail))
    }
    _ => Err(IntegrityError::Serialization("failed to decode trust store validity window".into())),
  }
}

fn decode_windows_wire(bytes: &[u8]) -> Result<(Vec<ValidityWindow>, &[u8]), IntegrityError> {
  let (len_u64, mut rem) = read_varint_u64(bytes, false).map_err(|_| IntegrityError::Serialization("failed to decode trust store validity windows".into()))?;
  let len = usize::try_from(len_u64).unwrap_or(usize::MAX);
  if len > TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS {
    return Err(IntegrityError::LimitExceeded { kind: "trust store keys", limit: TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, actual: len });
  }
  let mut out = Vec::with_capacity(len.min(rem.len() / 2));
  for _ in 0..len {
    let (nb, r) = decode_opt_u64(rem)?;
    let (exp, r) = decode_opt_u64(r)?;
    out.push((nb, exp));
    rem = r;
  }
  Ok((out, rem))
}

fn decode_roles_wire(bytes: &[u8]) -> Result<(Vec<u8>, &[u8]), IntegrityError> {
  let (len_u64, rem) = read_varint_u64(bytes, false).map_err(|_| IntegrityError::Serialization("failed to decode trust store key roles".into()))?;
  let len = usize::try_from(len_u64).unwrap_or(usize::MAX);
  if len > TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS {
    return Err(IntegrityError::LimitExceeded { kind: "trust store key roles", limit: TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, actual: len });
  }
  let (head, tail) = rem.split_at_checked(len).ok_or_else(|| IntegrityError::Serialization("failed to decode trust store key roles".into()))?;
  Ok((head.to_vec(), tail))
}

#[derive(Deserialize)]
struct TrustStoreWire(
  #[serde(deserialize_with = "de_trust_keys")] Vec<MlDsa65PublicKey>,
  #[serde(deserialize_with = "de_trust_revoked")] Vec<Blake3Hash>,
  #[serde(deserialize_with = "de_trust_windows")] Vec<ValidityWindow>,
  u64,
  #[serde(deserialize_with = "de_trust_roles")] Vec<u8>,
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
    let mut entries: Vec<&TrustStoreEntry> = self.keys.values().collect();
    entries.sort_unstable_by_key(|e| e.key.key_id());
    let mut revoked: Vec<Blake3Hash> = self.revoked.iter().copied().collect();
    revoked.sort_unstable();
    (MappedSeq(&entries, |e| &e.key), &revoked, MappedSeq(&entries, |e| (e.not_before, e.expires_at)), self.version, MappedSeq(&entries, |e| e.roles.bits())).serialize(s)
  }
}
impl<'de> Deserialize<'de> for TrustStore {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    let TrustStoreWire(keys, revoked, windows, version, roles) = TrustStoreWire::deserialize(d)?;
    Self::from_wire(keys, revoked.into_iter().collect(), Some(windows), version, Some(roles)).map_err(de::Error::custom)
  }
}
