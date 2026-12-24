use std::collections::{HashMap, HashSet, hash_map::Entry};
#[cfg(not(target_arch = "wasm32"))]
use std::fmt;

use serde::de;
use serde::{Deserialize, Serialize};

use crate::codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, PostcardDecodeError, decode_postcard, decode_postcard_with_limits, encode_postcard};
use crate::envelope::SignedEnvelope;
use crate::error::{DecodeGuard, IntegrityError, check_version, de_bounded_seq, map_decode_err, ser_err};
use crate::hash::{Blake3Hash, Blake3Hasher};
#[cfg(not(target_arch = "wasm32"))]
use crate::pqc::ML_DSA_65_PUBLIC_KEY_LEN;
use crate::pqc::{MlDsa65PublicKey, MlDsa65SecretKey, current_unix_secs};

pub const TRUST_STORE_UPDATE_VERSION: u16 = 1;
const TRUST_STORE_UPDATE_CONTEXT: &[u8] = b"cordis:integrity:trust-store-update:v1";
const TRUST_STORE_UPDATE_DOMAIN: &[u8] = b"cordis:integrity:trust-store-update:v1\0";
const TRUST_STORE_UPDATE_LABEL: &str = "trust store update";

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

fn upsert_entry(keys: &mut HashMap<Blake3Hash, TrustStoreEntry>, id: Blake3Hash, entry: TrustStoreEntry, max_keys: Option<usize>) -> Result<(), IntegrityError> {
  let cur_len = keys.len();
  match keys.entry(id) {
    Entry::Occupied(mut occ) => {
      let existing = occ.get_mut();
      (existing.not_before, existing.expires_at) = intersect_windows(&id, (existing.not_before, existing.expires_at), (entry.not_before, entry.expires_at))?;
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

fn check_revoked_cap(existing: &HashSet<Blake3Hash>, incoming: &HashSet<Blake3Hash>) -> Result<(), IntegrityError> {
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
}

/// O(1) ML-DSA-65 trust store with permanent revocation tracking, optional key validity windows,
/// and canonical sorted serde.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustStore {
  keys: HashMap<Blake3Hash, TrustStoreEntry>,
  revoked: HashSet<Blake3Hash>,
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
    let store_digest = body.store.digest(TRUST_STORE_UPDATE_DOMAIN);
    let mut h = Blake3Hasher::new();
    h.update(TRUST_STORE_UPDATE_DOMAIN)
      .update(&envelope_version.to_le_bytes())
      .update(key_id.as_bytes())
      .update(&body.version.to_le_bytes())
      .update(&body.expires_at.to_le_bytes())
      .update(store_digest.as_bytes());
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
  /// Returns the `(not_before, expires_at)` validity window in O(1) for an active trusted key,
  /// or `None` if the key is revoked or unknown.
  #[inline]
  pub fn validity_window(&self, id: &Blake3Hash) -> Option<(Option<u64>, Option<u64>)> {
    self.keys.get(id).map(|entry| (entry.not_before, entry.expires_at))
  }
  #[inline]
  fn resolve_entry(&self, id: &Blake3Hash) -> Result<&TrustStoreEntry, IntegrityError> {
    self.keys.get(id).ok_or_else(|| if self.revoked.contains(id) { IntegrityError::RevokedKey(*id) } else { IntegrityError::UntrustedKey(*id) })
  }
  /// Resolves a trusted key by ID using O(1) revocation and membership checks only.
  ///
  /// This method does **not** evaluate key validity windows (`not_before` / `expires_at`).
  /// Use [`Self::resolve_key_at`] when time-bounded validity enforcement is required.
  #[inline]
  pub fn resolve_key(&self, id: &Blake3Hash) -> Result<&MlDsa65PublicKey, IntegrityError> {
    self.resolve_entry(id).map(|entry| &entry.key)
  }
  /// Resolves a trusted key by ID in O(1), enforcing revocation status and inclusive
  /// `[not_before, expires_at]` UNIX-second validity bounds at `now_unix_secs`.
  #[inline]
  pub fn resolve_key_at(&self, id: &Blake3Hash, now_unix_secs: u64) -> Result<&MlDsa65PublicKey, IntegrityError> {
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
  /// Verifies a signed monotonic update against this store at current UNIX time without mutating it.
  pub fn verify_signed_update(&self, update: &SignedTrustStoreUpdate) -> Result<Blake3Hash, IntegrityError> {
    self.verify_signed_update_at(update, current_unix_secs("verify_signed_update_at")?)
  }
  /// Verifies a signed monotonic update against this store at `now_unix_secs`, rejecting
  /// version rollbacks/replays, expired metadata (freeze attacks), and invalid/untrusted signers.
  pub fn verify_signed_update_at(&self, update: &SignedTrustStoreUpdate, now_unix_secs: u64) -> Result<Blake3Hash, IntegrityError> {
    check_version(update.version, TRUST_STORE_UPDATE_VERSION, TRUST_STORE_UPDATE_LABEL)?;
    if update.body.version <= self.version {
      return Err(IntegrityError::TrustStoreRollback { current_version: self.version, update_version: update.body.version });
    }
    if now_unix_secs > update.body.expires_at {
      return Err(IntegrityError::TrustStoreExpired { version: update.body.version, expires_at: update.body.expires_at, now: now_unix_secs });
    }
    update.verify_with_trust_store_at(TRUST_STORE_UPDATE_VERSION, self, now_unix_secs, TrustStoreUpdate::signing_payload, TRUST_STORE_UPDATE_CONTEXT, TRUST_STORE_UPDATE_LABEL)
  }
  /// Verifies and atomically applies a signed monotonic update at current UNIX time.
  pub fn apply_signed_update(&mut self, update: &SignedTrustStoreUpdate) -> Result<Blake3Hash, IntegrityError> {
    self.apply_signed_update_at(update, current_unix_secs("apply_signed_update_at")?)
  }
  /// Verifies and atomically applies a signed monotonic update at `now_unix_secs`, preserving
  /// permanent revocations and advancing `self.version()`.
  pub fn apply_signed_update_at(&mut self, update: &SignedTrustStoreUpdate, now_unix_secs: u64) -> Result<Blake3Hash, IntegrityError> {
    let signer = self.verify_signed_update_at(update, now_unix_secs)?;
    check_revoked_cap(&self.revoked, &update.body.store.revoked)?;
    let mut merged_revoked = self.revoked.clone();
    merged_revoked.extend(update.body.store.revoked.iter().copied());
    let mut next_keys = HashMap::with_capacity(update.body.store.keys.len());
    for (id, entry) in &update.body.store.keys {
      if !merged_revoked.contains(id) {
        next_keys.insert(*id, entry.clone());
      }
    }
    if next_keys.len() > Self::DEFAULT_MAX_TRUST_STORE_KEYS {
      return Err(IntegrityError::LimitExceeded { kind: "trust store keys", limit: Self::DEFAULT_MAX_TRUST_STORE_KEYS, actual: next_keys.len() });
    }
    self.keys = next_keys;
    self.revoked = merged_revoked;
    self.version = update.body.version;
    Ok(signer)
  }
  /// Iterates over all active (non-revoked) `(key_id, public_key)` pairs in arbitrary order.
  pub fn keys(&self) -> impl Iterator<Item = (&Blake3Hash, &MlDsa65PublicKey)> {
    self.keys.iter().map(|(id, entry)| (id, &entry.key))
  }
  /// Iterates over all active (non-revoked) `(key_id, public_key, (not_before, expires_at))`
  /// entries in arbitrary order.
  pub fn entries(&self) -> impl Iterator<Item = (&Blake3Hash, &MlDsa65PublicKey, (Option<u64>, Option<u64>))> {
    self.keys.iter().map(|(id, entry)| (id, &entry.key, (entry.not_before, entry.expires_at)))
  }
  /// Iterates over all revoked key IDs in arbitrary order.
  pub fn revoked(&self) -> impl Iterator<Item = &Blake3Hash> {
    self.revoked.iter()
  }

  pub fn insert(&mut self, pk: MlDsa65PublicKey) -> Result<Blake3Hash, IntegrityError> {
    self.insert_with_window(pk, None, None)
  }

  pub fn insert_with_window(&mut self, pk: MlDsa65PublicKey, not_before: Option<u64>, expires_at: Option<u64>) -> Result<Blake3Hash, IntegrityError> {
    let id = pk.key_id();
    if self.revoked.contains(&id) {
      return Err(IntegrityError::InvalidKey(format!("cannot insert revoked ML-DSA-65 key {id}")));
    }
    validate_window(&id, not_before, expires_at)?;
    upsert_entry(&mut self.keys, id, TrustStoreEntry { key: pk, not_before, expires_at }, Some(Self::DEFAULT_MAX_TRUST_STORE_KEYS))?;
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
      } else {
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

  fn from_wire(wire_keys: Vec<MlDsa65PublicKey>, wire_revoked: Vec<Blake3Hash>, wire_windows: Option<Vec<(Option<u64>, Option<u64>)>>, version: u64) -> Result<Self, IntegrityError> {
    let windows = match wire_windows {
      Some(w) if w.len() == wire_keys.len() => Some(w),
      Some(w) => {
        return Err(IntegrityError::Serialization(format!("trust store validity windows count ({}) does not match key count ({})", w.len(), wire_keys.len())));
      }
      None => None,
    };
    let revoked: HashSet<_> = wire_revoked.into_iter().collect();
    let mut keys: HashMap<Blake3Hash, TrustStoreEntry> = HashMap::with_capacity(wire_keys.len());
    for (idx, key) in wire_keys.into_iter().enumerate() {
      let (not_before, expires_at) = windows.as_ref().map_or((None, None), |w| w[idx]);
      let id = key.key_id();
      validate_window(&id, not_before, expires_at)?;
      if !revoked.contains(&id) {
        upsert_entry(&mut keys, id, TrustStoreEntry { key, not_before, expires_at }, None)?;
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
    let bytes = encode_postcard(self).map_err(ser_err)?;
    if bytes.len() > DEFAULT_MAX_POSTCARD_BYTES {
      return Err(IntegrityError::LimitExceeded { kind: "trust store bytes", limit: DEFAULT_MAX_POSTCARD_BYTES, actual: bytes.len() });
    }
    Ok(bytes)
  }

  /// Decodes a full `TrustStore` bundle (versioned 4-tuple `(keys, revoked, windows, version)`,
  /// windowed 3-tuple `(keys, revoked, windows)`, or legacy 2-tuple `(keys, revoked)`), a single
  /// postcard-encoded `MlDsa65PublicKey`, or raw `ML_DSA_65_PUBLIC_KEY_LEN` bytes.
  pub fn from_postcard(bytes: &[u8]) -> Result<Self, IntegrityError> {
    let guard = DecodeGuard::enter_with(|_| {});
    match decode_postcard_with_limits::<TrustStoreWire>(bytes, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH) {
      Ok(TrustStoreWire(keys, revoked, windows, version)) => Self::from_wire(keys, revoked, Some(windows), version),
      Err(decode_err) => {
        if matches!(decode_err, PostcardDecodeError::PayloadTooLarge { .. } | PostcardDecodeError::DepthExceeded { .. }) {
          return Err(map_decode_err(decode_err, "trust store bytes", "trust store"));
        }
        let seed_err = guard.take_err();
        if seed_err.is_none() && matches!(decode_err, PostcardDecodeError::Postcard(postcard::Error::DeserializeUnexpectedEnd)) {
          let v3_guard = DecodeGuard::enter_with(|_| {});
          match decode_postcard_with_limits::<TrustStoreWindowedLegacyWire>(bytes, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH) {
            Ok(TrustStoreWindowedLegacyWire(keys, revoked, windows)) => return Self::from_wire(keys, revoked, Some(windows), 0),
            Err(v3_err) => {
              if matches!(v3_err, PostcardDecodeError::PayloadTooLarge { .. } | PostcardDecodeError::DepthExceeded { .. }) {
                return Err(map_decode_err(v3_err, "trust store bytes", "trust store"));
              }
              if let Some(err) = v3_guard.take_err() {
                return Err(err);
              }
              if matches!(v3_err, PostcardDecodeError::Postcard(postcard::Error::DeserializeUnexpectedEnd)) {
                let legacy_guard = DecodeGuard::enter_with(|_| {});
                match decode_postcard_with_limits::<TrustStoreLegacyWire>(bytes, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH) {
                  Ok(TrustStoreLegacyWire(keys, revoked)) => return Self::from_wire(keys, revoked, None, 0),
                  Err(legacy_err) => {
                    if matches!(legacy_err, PostcardDecodeError::PayloadTooLarge { .. } | PostcardDecodeError::DepthExceeded { .. }) {
                      return Err(map_decode_err(legacy_err, "trust store bytes", "trust store"));
                    }
                    if let Some(err) = legacy_guard.take_err() {
                      return Err(err);
                    }
                  }
                }
              }
            }
          }
        }
        if let Ok(pk) = decode_postcard::<MlDsa65PublicKey>(bytes) {
          return Ok(Self::new().with_key(pk));
        }
        if let Some(seed_err) = seed_err {
          return Err(seed_err);
        }
        if let Ok(pk) = MlDsa65PublicKey::try_from_slice(bytes) {
          return Ok(Self::new().with_key(pk));
        }
        Err(IntegrityError::Serialization("failed to decode ML-DSA-65 public key or trust bundle".into()))
      }
    }
  }

  pub fn digest(&self, domain: &[u8]) -> Blake3Hash {
    let mut active: Vec<(Blake3Hash, Option<u64>, Option<u64>)> = self.keys.iter().map(|(&id, entry)| (id, entry.not_before, entry.expires_at)).collect();
    active.sort_unstable_by_key(|(id, _, _)| *id);
    let mut revoked: Vec<Blake3Hash> = self.revoked.iter().copied().collect();
    revoked.sort_unstable();
    let mut h = Blake3Hasher::new();
    h.update(domain).update(&(active.len() as u64).to_le_bytes());
    for (id, not_before, expires_at) in &active {
      h.update(id.as_bytes());
      for bound in [not_before, expires_at] {
        match bound {
          Some(ts) => {
            h.update(&[1]).update(&ts.to_le_bytes());
          }
          None => {
            h.update(&[0]);
          }
        }
      }
    }
    h.update(&(revoked.len() as u64).to_le_bytes());
    for id in &revoked {
      h.update(id.as_bytes());
    }
    h.finalize()
  }

  /// Loads a [`TrustStore`] from a single regular file or a directory of `.pk` / `.pub` /
  /// `.trust.postcard` files with strict symlink/non-regular-file rejection and size/count bounds.
  #[cfg(not(target_arch = "wasm32"))]
  pub fn load_from_path(path: &std::path::Path) -> Result<Self, IntegrityError> {
    use crate::safe_open::{PathTarget, open_path_nofollow, open_regular_file_in_dir};

    let decode_loaded = |p: &std::path::Path, bytes: &[u8]| -> Result<Self, IntegrityError> {
      if p.file_name().and_then(|n| n.to_str()).is_some_and(|n| has_ext_ci(n, &[".pk", ".pub"])) && bytes.len() == ML_DSA_65_PUBLIC_KEY_LEN {
        return Ok(Self::new().with_key(MlDsa65PublicKey::try_from_slice(bytes)?));
      }
      Self::from_postcard(bytes)
    };
    match open_path_nofollow(path).map_err(|e| if e.kind() == std::io::ErrorKind::InvalidData { IntegrityError::Serialization(e.to_string()) } else { path_io_err(path, e) })? {
      PathTarget::File(file) => decode_loaded(path, &read_bounded_file(file, path, Self::DEFAULT_MAX_TRUST_STORE_FILE_BYTES)?),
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
          let p = path.join(&name);
          let ft = entry.file_type().map_err(|e| path_io_err(&p, e))?;
          if ft.is_symlink() {
            return Err(path_io_err(&p, format!("trust key path {} must be a regular file, not a symlink", p.display())));
          } else if ft.is_file() {
            names.push(name);
          } else if !ft.is_dir() {
            return Err(path_io_err(&p, format!("path {} is not a regular file", p.display())));
          }
        }
        names.sort_unstable();
        let mut store = Self::new();
        for name in names {
          let p = path.join(&name);
          let file = open_regular_file_in_dir(&dir, &name, false).map_err(|e| path_io_err(&p, e))?;
          let bytes = read_bounded_file(file, &p, Self::DEFAULT_MAX_TRUST_STORE_FILE_BYTES)?;
          store.try_extend_from(decode_loaded(&p, &bytes)?)?;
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
fn read_bounded_file(file: std::fs::File, path: &std::path::Path, max: usize) -> Result<Vec<u8>, IntegrityError> {
  use std::io::Read as _;

  let len = file.metadata().map_err(|e| path_io_err(path, e))?.len();
  if len > max as u64 {
    return Err(IntegrityError::LimitExceeded { kind: "trust store file bytes", limit: max, actual: usize::try_from(len).unwrap_or(usize::MAX) });
  }
  let mut buf = Vec::with_capacity(usize::try_from(len).unwrap_or(max).min(max));
  file.take((max as u64).saturating_add(1)).read_to_end(&mut buf).map_err(|e| path_io_err(path, e))?;
  if buf.len() > max {
    return Err(IntegrityError::LimitExceeded { kind: "trust store file bytes", limit: max, actual: buf.len() });
  }
  Ok(buf)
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

#[derive(Deserialize)]
struct TrustStoreWire(
  #[serde(deserialize_with = "de_trust_keys")] Vec<MlDsa65PublicKey>,
  #[serde(deserialize_with = "de_trust_revoked")] Vec<Blake3Hash>,
  #[serde(deserialize_with = "de_trust_windows")] Vec<ValidityWindow>,
  u64,
);

#[derive(Deserialize)]
struct TrustStoreWindowedLegacyWire(
  #[serde(deserialize_with = "de_trust_keys")] Vec<MlDsa65PublicKey>,
  #[serde(deserialize_with = "de_trust_revoked")] Vec<Blake3Hash>,
  #[serde(deserialize_with = "de_trust_windows")] Vec<ValidityWindow>,
);

#[derive(Deserialize)]
struct TrustStoreLegacyWire(#[serde(deserialize_with = "de_trust_keys")] Vec<MlDsa65PublicKey>, #[serde(deserialize_with = "de_trust_revoked")] Vec<Blake3Hash>);

struct SerEntries<'a>(&'a [&'a TrustStoreEntry], bool);
impl Serialize for SerEntries<'_> {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeSeq as _;
    let mut seq = s.serialize_seq(Some(self.0.len()))?;
    for e in self.0 {
      if self.1 {
        seq.serialize_element(&(e.not_before, e.expires_at))?;
      } else {
        seq.serialize_element(&e.key)?;
      }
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
    (SerEntries(&entries, false), &revoked, SerEntries(&entries, true), self.version).serialize(s)
  }
}
impl<'de> Deserialize<'de> for TrustStore {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    let TrustStoreWire(keys, revoked, windows, version) = TrustStoreWire::deserialize(d)?;
    Self::from_wire(keys, revoked, Some(windows), version).map_err(de::Error::custom)
  }
}
