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
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct TrustStoreUpdate {
  pub version: u64,
  pub expires_at: u64,
  pub store: TrustStore,
  pub counter_signature: Option<RootCounterSignature>,
  #[serde(default)]
  pub additional_signatures: Vec<RootCounterSignature>,
}

pub type SignedTrustStoreUpdate = SignedEnvelope<TrustStoreUpdate>;

impl TrustStoreUpdate {
  fn signing_payload_with_digest(envelope_version: u16, key_id: &Blake3Hash, body: &Self, store_digest: &Blake3Hash) -> Blake3Hash {
    let mut h = StackBlake3Hasher::<128>::new();
    [TRUST_STORE_UPDATE_DOMAIN, &envelope_version.to_le_bytes(), key_id.as_bytes(), &body.version.to_le_bytes(), &body.expires_at.to_le_bytes(), store_digest.as_bytes()]
      .into_iter()
      .for_each(|p| h.update(p));
    h.finalize()
  }
  fn counter_signing_payload_with_digest(envelope_version: u16, old_key_id: &Blake3Hash, new_key_id: &Blake3Hash, body: &Self, store_digest: &Blake3Hash) -> Blake3Hash {
    let mut h = StackBlake3Hasher::<192>::new();
    [TRUST_STORE_ROTATION_DOMAIN, &envelope_version.to_le_bytes(), old_key_id.as_bytes(), new_key_id.as_bytes(), &body.version.to_le_bytes(), &body.expires_at.to_le_bytes(), store_digest.as_bytes()]
      .into_iter()
      .for_each(|p| h.update(p));
    h.finalize()
  }
  pub fn signing_payload(envelope_version: u16, key_id: &Blake3Hash, body: &Self) -> Blake3Hash {
    Self::signing_payload_with_digest(envelope_version, key_id, body, &body.store.digest(TRUST_STORE_UPDATE_DOMAIN))
  }
  pub fn counter_signing_payload(envelope_version: u16, old_key_id: &Blake3Hash, new_key_id: &Blake3Hash, body: &Self) -> Blake3Hash {
    Self::counter_signing_payload_with_digest(envelope_version, old_key_id, new_key_id, body, &body.store.digest(TRUST_STORE_UPDATE_DOMAIN))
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
    let store_digest = store.digest(TRUST_STORE_UPDATE_DOMAIN);
    let mut update = SignedEnvelope::sign_with(
      old_sk,
      TRUST_STORE_UPDATE_VERSION,
      Self { version, expires_at, store, counter_signature: None, additional_signatures: Vec::new() },
      |v, k, b| Self::signing_payload_with_digest(v, k, b, &store_digest),
      TRUST_STORE_UPDATE_CONTEXT,
      deterministic,
    )?;
    let new_key_id = new_sk.key_id();
    let cosig_digest = Self::counter_signing_payload_with_digest(update.version, &update.key_id, &new_key_id, &update.body, &store_digest);
    let signature = sign_digest(new_sk, &cosig_digest, TRUST_STORE_ROTATION_CONTEXT, deterministic)?;
    update.body.counter_signature = Some(RootCounterSignature { key_id: new_key_id, signature });
    Ok(update)
  }
  fn add_signature_with(update: &mut SignedTrustStoreUpdate, sk: &MlDsa65SecretKey, deterministic: bool) -> Result<(), IntegrityError> {
    check_version(update.version, TRUST_STORE_UPDATE_VERSION, TRUST_STORE_UPDATE_LABEL)?;
    let key_id = sk.key_id();
    if key_id == update.key_id {
      return Err(IntegrityError::PolicyViolation(format!("duplicate trust store root signature for ML-DSA-65 key {key_id}")));
    }
    let pos = match update.body.additional_signatures.binary_search_by_key(&key_id, |s| s.key_id) {
      Ok(_) => return Err(IntegrityError::PolicyViolation(format!("duplicate trust store root signature for ML-DSA-65 key {key_id}"))),
      Err(pos) => pos,
    };
    check_limit(update.body.additional_signatures.len().saturating_add(2), TrustStore::DEFAULT_MAX_ROOT_SIGNATURES, "trust store root signatures")?;
    let digest = Self::signing_payload(update.version, &key_id, &update.body);
    let signature = sign_digest(sk, &digest, TRUST_STORE_UPDATE_CONTEXT, deterministic)?;
    update.body.additional_signatures.insert(pos, RootCounterSignature { key_id, signature });
    Ok(())
  }
  fn sign_multi_with(signers: &[&MlDsa65SecretKey], version: u64, expires_at: u64, store: TrustStore, deterministic: bool) -> Result<SignedTrustStoreUpdate, IntegrityError> {
    let Some((&first, rest)) = signers.split_first() else {
      return Err(IntegrityError::PolicyViolation("trust store update signing requires at least one secret key".into()));
    };
    check_limit(signers.len(), TrustStore::DEFAULT_MAX_ROOT_SIGNATURES, "trust store root signatures")?;
    let store_digest = store.digest(TRUST_STORE_UPDATE_DOMAIN);
    let mut update = SignedEnvelope::sign_with(
      first,
      TRUST_STORE_UPDATE_VERSION,
      Self { version, expires_at, store, counter_signature: None, additional_signatures: Vec::with_capacity(rest.len()) },
      |v, k, b| Self::signing_payload_with_digest(v, k, b, &store_digest),
      TRUST_STORE_UPDATE_CONTEXT,
      deterministic,
    )?;
    for &sk in rest {
      let key_id = sk.key_id();
      if key_id == update.key_id {
        return Err(IntegrityError::PolicyViolation(format!("duplicate trust store root signature for ML-DSA-65 key {key_id}")));
      }
      let pos = match update.body.additional_signatures.binary_search_by_key(&key_id, |s| s.key_id) {
        Ok(_) => return Err(IntegrityError::PolicyViolation(format!("duplicate trust store root signature for ML-DSA-65 key {key_id}"))),
        Err(pos) => pos,
      };
      let digest = Self::signing_payload_with_digest(update.version, &key_id, &update.body, &store_digest);
      let signature = sign_digest(sk, &digest, TRUST_STORE_UPDATE_CONTEXT, deterministic)?;
      update.body.additional_signatures.insert(pos, RootCounterSignature { key_id, signature });
    }
    Ok(update)
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn sign(sk: &MlDsa65SecretKey, version: u64, expires_at: u64, store: TrustStore) -> Result<SignedTrustStoreUpdate, IntegrityError> {
    Self::sign_multi_with(&[sk], version, expires_at, store, false)
  }
  pub fn sign_deterministic(sk: &MlDsa65SecretKey, version: u64, expires_at: u64, store: TrustStore) -> Result<SignedTrustStoreUpdate, IntegrityError> {
    Self::sign_multi_with(&[sk], version, expires_at, store, true)
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn sign_multi(signers: &[&MlDsa65SecretKey], version: u64, expires_at: u64, store: TrustStore) -> Result<SignedTrustStoreUpdate, IntegrityError> {
    Self::sign_multi_with(signers, version, expires_at, store, false)
  }
  pub fn sign_multi_deterministic(signers: &[&MlDsa65SecretKey], version: u64, expires_at: u64, store: TrustStore) -> Result<SignedTrustStoreUpdate, IntegrityError> {
    Self::sign_multi_with(signers, version, expires_at, store, true)
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn add_signature(update: &mut SignedTrustStoreUpdate, sk: &MlDsa65SecretKey) -> Result<(), IntegrityError> {
    Self::add_signature_with(update, sk, false)
  }
  pub fn add_signature_deterministic(update: &mut SignedTrustStoreUpdate, sk: &MlDsa65SecretKey) -> Result<(), IntegrityError> {
    Self::add_signature_with(update, sk, true)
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
    let mut first_err: Option<IntegrityError> = None;
    for (store_has_threshold, has_additional_sigs) in [(false, false), (true, false), (false, true), (true, true)] {
      let err = ErrorSlot::default();
      let seed = SignedEnvelope::de_seed(TRUST_STORE_UPDATE_VERSION, TRUST_STORE_UPDATE_LABEL, &err, TrustStoreUpdateSeed(&err, store_has_threshold, has_additional_sigs));
      match decode_postcard_canonical_seed_with_limits(seed, bytes, max_bytes, DEFAULT_MAX_POSTCARD_DEPTH, "postcard bytes", TRUST_STORE_UPDATE_LABEL, &err) {
        Ok(signed) => {
          if signed.body.additional_signatures.binary_search_by_key(&signed.key_id, |s| s.key_id).is_ok() {
            return Err(ser_err(format!("duplicate trust store root signature for ML-DSA-65 key {}", signed.key_id)));
          }
          return Ok(signed);
        }
        Err(e) => {
          if matches!(&e, IntegrityError::LimitExceeded { kind: "postcard bytes", .. }) || matches!(&e, IntegrityError::Serialization(m) if m.contains("non-canonical varint")) {
            return Err(e);
          }
          if first_err.is_none() {
            first_err = Some(e);
          }
        }
      }
    }
    Err(first_err.unwrap_or_else(|| ser_err("failed to decode trust store update")))
  }
}

impl TrustStore {
  pub const DEFAULT_MAX_ROOT_ROTATIONS: usize = 64;

  fn resolve_effective_root<'a>(&self, inc: &'a TrustStore, id: &Blake3Hash, now: u64) -> Result<&'a MlDsa65PublicKey, IntegrityError> {
    if self.is_revoked(id) {
      return Err(IntegrityError::RevokedKey(*id));
    }
    inc.resolve_slot(id, Some(now), Some(KeyRoles::ROOT))
  }
  fn effective_root_count(&self, inc: &TrustStore, now: u64) -> usize {
    inc.metas.iter().filter(|m| m.roles().contains(KeyRoles::ROOT) && m.is_valid_at(Some(now)) && !self.is_revoked(&m.id)).count()
  }
  fn verify_signed_update_step(&self, update: &SignedTrustStoreUpdate, now: u64, enforce_update_expiry: bool) -> Result<Blake3Hash, IntegrityError> {
    check_version(update.version, TRUST_STORE_UPDATE_VERSION, TRUST_STORE_UPDATE_LABEL)?;
    Self::validate_root_threshold(self.root_threshold)?;
    let inc = &update.body.store;
    Self::validate_root_threshold(inc.root_threshold)?;
    let expected_version = self.version.checked_add(1).ok_or(IntegrityError::TrustStoreVersionOverflow { current_version: self.version })?;
    if update.body.version <= self.version {
      return Err(IntegrityError::TrustStoreRollback { current_version: self.version, update_version: update.body.version });
    }
    if update.body.version != expected_version {
      return Err(IntegrityError::TrustStoreVersionSkip { current_version: self.version, expected_version, update_version: update.body.version });
    }
    if enforce_update_expiry {
      (now <= update.body.expires_at).then_some(()).ok_or(IntegrityError::TrustStoreExpired { version: update.body.version, expires_at: update.body.expires_at, now })?;
    }
    let store_digest = inc.digest(TRUST_STORE_UPDATE_DOMAIN);
    let sig_count = 1 + update.body.additional_signatures.len();
    let mut seen_keys = FxHashSet::with_capacity_and_hasher(sig_count, Default::default());
    let mut valid_old_roots = FxHashSet::with_capacity_and_hasher(sig_count, Default::default());
    let mut valid_new_roots = FxHashSet::with_capacity_and_hasher(sig_count + 1, Default::default());
    let mut primary_err: Option<IntegrityError> = None;

    for (idx, (&key_id, signature)) in core::iter::once((&update.key_id, &update.signature)).chain(update.body.additional_signatures.iter().map(|s| (&s.key_id, &s.signature))).enumerate() {
      if !seen_keys.insert(key_id) {
        continue;
      }
      let old_res = self.resolve_slot(&key_id, Some(now), Some(KeyRoles::ROOT));
      let new_res = self.resolve_effective_root(inc, &key_id, now);
      let Some(&pk) = old_res.as_ref().ok().or(new_res.as_ref().ok()) else {
        if idx == 0 {
          primary_err = old_res.err();
        }
        continue;
      };
      let digest = TrustStoreUpdate::signing_payload_with_digest(update.version, &key_id, &update.body, &store_digest);
      match pk.verify_strict(digest.as_bytes(), signature, TRUST_STORE_UPDATE_CONTEXT) {
        Ok(()) => {
          if old_res.is_ok() {
            valid_old_roots.insert(key_id);
          }
          if new_res.is_ok() {
            valid_new_roots.insert(key_id);
          }
        }
        Err(err) => {
          if idx == 0 {
            primary_err = Some(err);
          }
        }
      }
    }

    if valid_old_roots.len() < self.root_threshold {
      if self.root_threshold == 1
        && update.body.additional_signatures.is_empty()
        && let Some(err) = primary_err
      {
        return Err(err);
      }
      return Err(IntegrityError::TrustStoreRootThresholdNotMet { version: update.body.version, threshold: self.root_threshold, valid_signatures: valid_old_roots.len() });
    }

    let signer = update.key_id;
    let effective_new_roots = self.effective_root_count(inc, now);
    if let Some(c) = update.body.counter_signature.as_ref() {
      let new_pk = match self.resolve_effective_root(inc, &c.key_id, now) {
        Ok(pk) => pk,
        Err(err) => {
          if effective_new_roots < inc.root_threshold {
            return Err(IntegrityError::TrustStoreRootLockout { version: update.body.version });
          }
          return Err(err);
        }
      };
      let digest = TrustStoreUpdate::counter_signing_payload_with_digest(update.version, &signer, &c.key_id, &update.body, &store_digest);
      new_pk.verify_strict(digest.as_bytes(), &c.signature, TRUST_STORE_ROTATION_CONTEXT)?;
      valid_new_roots.insert(c.key_id);
    }

    if effective_new_roots < inc.root_threshold {
      return Err(IntegrityError::TrustStoreRootLockout { version: update.body.version });
    }
    if valid_new_roots.len() < inc.root_threshold {
      if self.root_threshold == 1 && inc.root_threshold == 1 && update.body.counter_signature.is_none() && update.body.additional_signatures.is_empty() {
        return Err(IntegrityError::TrustStoreMissingRootCounterSignature { version: update.body.version, old_key_id: signer });
      }
      return Err(IntegrityError::TrustStoreRootThresholdNotMet { version: update.body.version, threshold: inc.root_threshold, valid_signatures: valid_new_roots.len() });
    }
    Ok(signer)
  }
  fn apply_verified_update(&mut self, update: &SignedTrustStoreUpdate) -> Result<(), IntegrityError> {
    let inc = &update.body.store;
    let next_revoked = Self::merge_sorted_revoked(&self.revoked, &inc.revoked, Self::DEFAULT_MAX_TRUST_STORE_REVOKED)?;
    let cap = inc.metas.len().min(Self::DEFAULT_MAX_TRUST_STORE_KEYS);
    let (mut next_metas, mut next_keys) = (Vec::with_capacity(cap), Vec::with_capacity(cap));
    let mut ri = 0usize;
    for (m, k) in inc.metas.iter().zip(&inc.keys) {
      while ri < self.revoked.len() && self.revoked[ri] < m.id {
        ri += 1;
      }
      if ri < self.revoked.len() && self.revoked[ri] == m.id {
        continue;
      }
      validate_roles(&m.id, m.roles())?;
      check_limit(next_metas.len().saturating_add(1), Self::DEFAULT_MAX_TRUST_STORE_KEYS, "trust store keys")?;
      next_metas.push(m.clone());
      next_keys.push(k.clone());
    }
    check_limit(inc.delegations.len(), Self::DEFAULT_MAX_TRUST_STORE_DELEGATIONS, "trust store delegations")?;
    let mut next_delegations = Vec::with_capacity(inc.delegations.len());
    for d in &inc.delegations {
      let mut cloned = d.clone();
      cloned.prune_revoked_keys(&next_revoked);
      next_delegations.push(cloned);
    }
    self.revoked = next_revoked;
    self.metas = next_metas;
    self.keys = next_keys;
    self.version = update.body.version;
    self.root_threshold = inc.root_threshold;
    self.rebuild_index();
    self.signer_names.clear();
    for (&id, name) in &inc.signer_names {
      if self.contains(&id) {
        self.signer_names.insert(id, name.clone());
      }
    }
    self.delegations = next_delegations;
    self.rebuild_delegation_index();
    Ok(())
  }
  fn stage_signed_update_chain_at(&self, updates: &[SignedTrustStoreUpdate], now: u64) -> Result<(Self, Blake3Hash), IntegrityError> {
    let Some(final_update) = updates.last() else {
      return Err(IntegrityError::PolicyViolation("trust store update chain must not be empty".into()));
    };
    check_limit(updates.len(), Self::DEFAULT_MAX_ROOT_ROTATIONS, "trust store root rotations")?;
    let mut staged = self.clone();
    let mut last_signer = final_update.key_id;
    for update in updates {
      last_signer = staged.verify_signed_update_step(update, now, false)?;
      staged.apply_verified_update(update)?;
    }
    (now <= final_update.body.expires_at).then_some(()).ok_or(IntegrityError::TrustStoreExpired { version: final_update.body.version, expires_at: final_update.body.expires_at, now })?;
    let active_roots = staged.metas.iter().filter(|m| m.roles().contains(KeyRoles::ROOT) && m.is_valid_at(Some(now))).count();
    if active_roots < staged.root_threshold {
      return Err(IntegrityError::TrustStoreRootLockout { version: final_update.body.version });
    }
    Ok((staged, last_signer))
  }
  pub fn verify_signed_update(&self, update: &SignedTrustStoreUpdate) -> Result<Blake3Hash, IntegrityError> {
    self.verify_signed_update_at(update, current_unix_secs("verify_signed_update_at")?)
  }
  pub fn verify_signed_update_at(&self, update: &SignedTrustStoreUpdate, now: u64) -> Result<Blake3Hash, IntegrityError> {
    self.verify_signed_update_step(update, now, true)
  }
  pub fn apply_signed_update(&mut self, update: &SignedTrustStoreUpdate) -> Result<Blake3Hash, IntegrityError> {
    self.apply_signed_update_at(update, current_unix_secs("apply_signed_update_at")?)
  }
  pub fn apply_signed_update_at(&mut self, update: &SignedTrustStoreUpdate, now_unix_secs: u64) -> Result<Blake3Hash, IntegrityError> {
    let signer = self.verify_signed_update_step(update, now_unix_secs, true)?;
    self.apply_verified_update(update)?;
    Ok(signer)
  }
  pub fn verify_signed_update_chain(&self, updates: &[SignedTrustStoreUpdate]) -> Result<Blake3Hash, IntegrityError> {
    self.verify_signed_update_chain_at(updates, current_unix_secs("verify_signed_update_chain_at")?)
  }
  pub fn verify_signed_update_chain_at(&self, updates: &[SignedTrustStoreUpdate], now: u64) -> Result<Blake3Hash, IntegrityError> {
    self.stage_signed_update_chain_at(updates, now).map(|(_, signer)| signer)
  }
  pub fn apply_signed_update_chain(&mut self, updates: &[SignedTrustStoreUpdate]) -> Result<Blake3Hash, IntegrityError> {
    self.apply_signed_update_chain_at(updates, current_unix_secs("apply_signed_update_chain_at")?)
  }
  pub fn apply_signed_update_chain_at(&mut self, updates: &[SignedTrustStoreUpdate], now_unix_secs: u64) -> Result<Blake3Hash, IntegrityError> {
    let (staged, signer) = self.stage_signed_update_chain_at(updates, now_unix_secs)?;
    *self = staged;
    Ok(signer)
  }
  pub fn digest(&self, domain: &[u8]) -> Blake3Hash {
    let mut h = StackBlake3Hasher::<8192>::new();
    h.update_len_prefixed(domain);
    h.update(&self.version.to_le_bytes());
    h.update(&(self.metas.len() as u64).to_le_bytes());
    let mut entry = [0u8; 51];
    for m in &self.metas {
      entry[..32].copy_from_slice(m.id.as_bytes());
      let mut len = 32;
      let (nb, exp) = m.window();
      for bound in [nb, exp] {
        entry[len] = u8::from(bound.is_some());
        len += 1;
        if let Some(ts) = bound {
          entry[len..len + 8].copy_from_slice(&ts.to_le_bytes());
          len += 8;
        }
      }
      entry[len] = m.roles().bits();
      h.update(&entry[..len + 1]);
    }
    h.update(&(self.revoked.len() as u64).to_le_bytes());
    for id in &self.revoked {
      h.update(id.as_bytes());
    }
    h.update(&(self.signer_names.len() as u64).to_le_bytes());
    for (id, name) in &self.signer_names {
      h.update(id.as_bytes());
      h.update_len_prefixed(name.as_bytes());
    }
    h.update(&(self.delegations.len() as u64).to_le_bytes());
    for d in &self.delegations {
      h.update_len_prefixed(d.name.as_bytes());
      h.update(&[d.roles.bits(), u8::from(d.terminating)]);
      h.update(&(d.key_ids.len() as u64).to_le_bytes());
      for id in &d.key_ids {
        h.update(id.as_bytes());
      }
      h.update(&(d.path_patterns.len() as u64).to_le_bytes());
      for pattern in &d.path_patterns {
        h.update_len_prefixed(pattern.as_bytes());
      }
      h.update(&(d.path_hash_prefixes.len() as u64).to_le_bytes());
      for prefix in &d.path_hash_prefixes {
        h.update_len_prefixed(prefix.as_bytes());
      }
    }
    if self.root_threshold > 1 {
      h.update(b"root-threshold");
      h.update(&(self.root_threshold as u64).to_le_bytes());
    }
    h.finalize()
  }
}
