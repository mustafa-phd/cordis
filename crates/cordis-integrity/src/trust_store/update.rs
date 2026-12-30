use super::*;
use crate::codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, decode_postcard_canonical_seed_with_limits};
use crate::error::{ErrorSlot, check_limit, check_version};
use crate::hash::StackBlake3Hasher;
use crate::pqc::{MlDsa65SecretKey, MlDsa65Signature, SignedEnvelope, current_unix_secs, sign_digest};
use serde::{Deserialize, Serialize};

pub const TRUST_STORE_UPDATE_VERSION: u16 = 1;
const TRUST_STORE_UPDATE_CONTEXT: &[u8] = b"cordis:integrity:trust-store-update:v1";
const TRUST_STORE_UPDATE_DOMAIN: &[u8] = b"cordis:integrity:trust-store-update:v1\0";
const TRUST_STORE_ROTATION_CONTEXT: &[u8] = b"cordis:integrity:trust-store-root-rotation:v1";
const TRUST_STORE_ROTATION_DOMAIN: &[u8] = b"cordis:integrity:trust-store-root-rotation:v1\0";
const TRUST_STORE_UPDATE_LABEL: &str = "trust store update";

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
    let has_active_root = inc.metas.iter().any(|m| !self.is_revoked(&m.id) && m.roles().contains(KeyRoles::ROOT) && now >= m.not_before && now <= m.expires_at);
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
    let mut new_rev = 0usize;
    for id in &inc.revoked {
      if !self.is_revoked(id) {
        new_rev += 1;
      }
    }
    let mut next_active = 0usize;
    for m in &inc.metas {
      if !self.is_revoked(&m.id) {
        validate_roles(&m.id, m.roles())?;
        next_active += 1;
      }
    }
    check_limit(self.revoked.len().saturating_add(new_rev), Self::DEFAULT_MAX_TRUST_STORE_REVOKED, "trust store revocations")?;
    check_limit(next_active, Self::DEFAULT_MAX_TRUST_STORE_KEYS, "trust store keys")?;
    let mut added_revoked = Vec::with_capacity(new_rev);
    for &id in &inc.revoked {
      if !self.is_revoked(&id) {
        added_revoked.push(id);
      }
    }
    let mut next_metas = Vec::with_capacity(next_active);
    let mut next_keys = Vec::with_capacity(next_active);
    for (m, k) in inc.metas.iter().zip(&inc.keys) {
      if !self.is_revoked(&m.id) {
        next_metas.push(m.clone());
        next_keys.push(k.clone());
      }
    }
    self.revoked.extend(added_revoked);
    self.metas = next_metas;
    self.keys = next_keys;
    self.version = update.body.version;
    self.rebuild_index();
    self.signer_names.clear();
    for (&id, name) in &inc.signer_names {
      if self.contains(&id) {
        self.signer_names.insert(id, name.clone());
      }
    }
    Ok(signer)
  }
  pub fn digest(&self, domain: &[u8]) -> Blake3Hash {
    let mut h = StackBlake3Hasher::<8192>::new();
    h.update_len_prefixed(domain);
    h.update(&self.version.to_le_bytes());
    let active_order = self.sorted_active_indices();
    h.update(&(active_order.len() as u64).to_le_bytes());
    for i in active_order {
      let m = &self.metas[i];
      h.update(m.id.as_bytes());
      let (nb, exp) = m.window();
      for bound in [nb, exp] {
        h.update(&[u8::from(bound.is_some())]);
        if let Some(ts) = bound {
          h.update(&ts.to_le_bytes());
        }
      }
      h.update(&[m.roles().bits()]);
    }
    let revoked_order = self.sorted_revoked_indices();
    h.update(&(revoked_order.len() as u64).to_le_bytes());
    for i in revoked_order {
      h.update(self.revoked[i].as_bytes());
    }
    h.update(&(self.signer_names.len() as u64).to_le_bytes());
    for (id, name) in &self.signer_names {
      h.update(id.as_bytes());
      h.update_len_prefixed(name.as_bytes());
    }
    h.finalize()
  }
}
