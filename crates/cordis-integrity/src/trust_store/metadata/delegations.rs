use super::snapshot::VerifiedSnapshot;
use super::targets::{SignedTargetsMeta, TargetEntry, TargetsMeta, VerifiedTargets};
use super::{TUF_TARGETS_CONTEXT, TUF_TARGETS_ROLE};
use crate::error::{IntegrityError, check_limit, check_strictly_sorted, ser_err};
use crate::fxhash::{FxHashMap, FxHashSet};
use crate::hash::{Blake3Hash, StackBlake3Hasher};
use crate::pqc::MlDsa65PublicKey;
use crate::trust_store::TrustStore;
use crate::trust_store::delegation::{
  DelegationIndex, DelegationRule, PathDelegation, for_each_rule_bit, normalize_paths_and_prefixes, validate_canonical_paths_and_prefixes, validate_delegation_name,
};
use core::ops::ControlFlow;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

pub const DEFAULT_MAX_DELEGATION_DEPTH: usize = 16;
pub const MAX_DELEGATION_DEPTH: usize = 32;
pub const DEFAULT_MAX_DELEGATIONS_VISITED: usize = 64;

const RESERVED_DELEGATED_ROLES: [&str; 4] = ["root", "timestamp", "snapshot", TUF_TARGETS_ROLE];

pub(super) fn validate_delegated_role_name(name: &str) -> Result<(), IntegrityError> {
  validate_delegation_name(name)?;
  if RESERVED_DELEGATED_ROLES.contains(&name) {
    return Err(IntegrityError::PolicyViolation(format!("TUF delegated role name {name:?} is reserved")));
  }
  Ok(())
}

/// Single TUF 1.0 §4.3.2 delegated targets role entry inside [`TargetsDelegations`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegatedRole {
  pub name: String,
  pub key_ids: Vec<Blake3Hash>,
  pub threshold: u32,
  pub paths: Vec<String>,
  pub path_hash_prefixes: Vec<String>,
  pub terminating: bool,
}

impl DelegatedRole {
  /// Creates and canonicalizes a path-pattern [`DelegatedRole`].
  pub fn new(name: impl Into<String>, key_ids: Vec<Blake3Hash>, threshold: usize, paths: Vec<String>, terminating: bool) -> Result<Self, IntegrityError> {
    let threshold_u32 = u32::try_from(threshold).map_err(|_| IntegrityError::PolicyViolation(format!("TUF delegated role threshold {threshold} exceeds u32")))?;
    let mut role = Self { name: name.into(), key_ids, threshold: threshold_u32, paths, path_hash_prefixes: Vec::new(), terminating };
    role.normalize_and_validate()?;
    Ok(role)
  }

  /// Creates and canonicalizes a hash-prefix [`DelegatedRole`] (TUF 1.0 §4.3.2 hash bins).
  pub fn new_hash_prefixes(name: impl Into<String>, key_ids: Vec<Blake3Hash>, threshold: usize, path_hash_prefixes: Vec<String>, terminating: bool) -> Result<Self, IntegrityError> {
    let threshold_u32 = u32::try_from(threshold).map_err(|_| IntegrityError::PolicyViolation(format!("TUF delegated role threshold {threshold} exceeds u32")))?;
    let mut role = Self { name: name.into(), key_ids, threshold: threshold_u32, paths: Vec::new(), path_hash_prefixes, terminating };
    role.normalize_and_validate()?;
    Ok(role)
  }

  fn validate_common(&self) -> Result<(), IntegrityError> {
    validate_delegated_role_name(&self.name)?;
    if self.key_ids.is_empty() {
      return Err(IntegrityError::PolicyViolation(format!("TUF delegated role {:?} must specify at least one key_id", self.name)));
    }
    check_limit(self.key_ids.len(), PathDelegation::MAX_KEYS, "TUF delegated role keys")?;
    let threshold = self.threshold as usize;
    if threshold == 0 || threshold > SignedTargetsMeta::MAX_SIGNATURES || threshold > self.key_ids.len() {
      return Err(IntegrityError::PolicyViolation(format!(
        "TUF delegated role {:?} threshold {} must be within 1..={}",
        self.name,
        threshold,
        self.key_ids.len().min(SignedTargetsMeta::MAX_SIGNATURES)
      )));
    }
    let has_paths = !self.paths.is_empty();
    let has_prefixes = !self.path_hash_prefixes.is_empty();
    if has_paths == has_prefixes {
      let msg = if has_paths {
        format!("TUF delegated role {:?} cannot specify both paths and path_hash_prefixes", self.name)
      } else {
        format!("TUF delegated role {:?} must specify at least one path pattern or path_hash_prefix", self.name)
      };
      return Err(IntegrityError::PolicyViolation(msg));
    }
    check_limit(self.paths.len(), PathDelegation::MAX_PATTERNS, "TUF delegated role paths")?;
    check_limit(self.path_hash_prefixes.len(), PathDelegation::MAX_HASH_PREFIXES, "TUF delegated role hash prefixes")
  }

  pub(super) fn normalize_and_validate(&mut self) -> Result<(), IntegrityError> {
    self.key_ids.sort_unstable();
    self.key_ids.dedup();
    self.validate_common()?;
    normalize_paths_and_prefixes(&mut self.paths, &mut self.path_hash_prefixes)
  }

  pub(super) fn validate_canonical(&self) -> Result<(), IntegrityError> {
    self.validate_common()?;
    if !self.key_ids.windows(2).all(|w| w[0] < w[1]) {
      return Err(ser_err(format!("TUF delegated role {:?} key_ids must be strictly sorted and unique", self.name)));
    }
    validate_canonical_paths_and_prefixes(&self.name, &self.paths, &self.path_hash_prefixes, "TUF delegated role")
  }

  /// Stable fingerprint of this role's authorization policy (`name`, `threshold`, `key_ids`) used to
  /// scope cached verifications so distinct parent delegations cannot confuse authorization.
  ///
  /// Each `key_id` is already the cached BLAKE3 digest of the corresponding 1,952-byte ML-DSA-65
  /// public key, so hashing the digests cryptographically commits to every authorized key without
  /// rehashing raw public key bytes on lookup.
  pub(super) fn auth_fingerprint(&self) -> Blake3Hash {
    let mut h = StackBlake3Hasher::<256>::new();
    h.update(b"cordis:integrity:tuf-delegation-auth:v1\0");
    h.update_len_prefixed(self.name.as_bytes());
    h.update(&self.threshold.to_le_bytes());
    h.update(&(self.key_ids.len() as u64).to_le_bytes());
    for id in &self.key_ids {
      h.update(id.as_bytes());
    }
    h.finalize()
  }
}

impl DelegationRule for DelegatedRole {
  #[inline]
  fn roles_bits(&self) -> u8 {
    u8::MAX
  }
  #[inline]
  fn path_patterns(&self) -> &[String] {
    &self.paths
  }
  #[inline]
  fn path_hash_prefixes(&self) -> &[String] {
    &self.path_hash_prefixes
  }
}

/// Precompiled per-role delegation index and cached authorization fingerprints built once when a
/// [`VerifiedTargets`] handle is constructed.
#[derive(Debug, Clone)]
pub(super) struct DelegatedRoleIndex {
  matcher: DelegationIndex,
  auth_fingerprints: Vec<Blake3Hash>,
}

impl DelegatedRoleIndex {
  pub(super) fn build(delegations: &TargetsDelegations) -> Self {
    let matcher = DelegationIndex::from_rules(&delegations.roles);
    let auth_fingerprints = delegations.roles.iter().map(DelegatedRole::auth_fingerprint).collect();
    Self { matcher, auth_fingerprints }
  }
}

/// TUF 1.0 §4.3.2 Targets-to-Targets delegations section embedded in [`TargetsMeta`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetsDelegations {
  pub keys: Vec<MlDsa65PublicKey>,
  pub roles: Vec<DelegatedRole>,
}

impl TargetsDelegations {
  pub const MAX_KEYS: usize = 256;
  pub const MAX_ROLES: usize = 256;

  /// Builds a canonical [`TargetsDelegations`], sorting `keys` by `key_id` and validating all
  /// delegated roles and key references.
  pub fn new(mut keys: Vec<MlDsa65PublicKey>, mut roles: Vec<DelegatedRole>) -> Result<Self, IntegrityError> {
    check_limit(keys.len(), Self::MAX_KEYS, "TUF targets delegation keys")?;
    check_limit(roles.len(), Self::MAX_ROLES, "TUF targets delegation roles")?;
    keys.sort_by_key(MlDsa65PublicKey::key_id);
    keys.dedup_by_key(|k| k.key_id());
    for role in &mut roles {
      role.normalize_and_validate()?;
    }
    let delegations = Self { keys, roles };
    delegations.validate_canonical()?;
    Ok(delegations)
  }

  /// Validates canonical key ordering, unique role names, and that every referenced `key_id` exists
  /// in `self.keys`.
  pub fn validate_canonical(&self) -> Result<(), IntegrityError> {
    check_limit(self.keys.len(), Self::MAX_KEYS, "TUF targets delegation keys")?;
    check_limit(self.roles.len(), Self::MAX_ROLES, "TUF targets delegation roles")?;
    let mut prev_key: Option<Blake3Hash> = None;
    for key in &self.keys {
      check_strictly_sorted(&mut prev_key, key.key_id(), |kind, cur| format!("{kind} TUF targets delegation key {cur}"))?;
    }
    let mut seen_roles = FxHashSet::with_capacity_and_hasher(self.roles.len(), Default::default());
    for role in &self.roles {
      role.validate_canonical()?;
      if !seen_roles.insert(role.name.as_str()) {
        return Err(ser_err(format!("duplicate TUF delegated role {:?}", role.name)));
      }
      for key_id in &role.key_ids {
        if self.keys.binary_search_by_key(key_id, MlDsa65PublicKey::key_id).is_err() {
          return Err(IntegrityError::PolicyViolation(format!("TUF delegated role {:?} references unknown key {key_id}", role.name)));
        }
      }
    }
    Ok(())
  }

  pub(super) fn hash_into(&self, h: &mut StackBlake3Hasher<512>) {
    h.update(&(self.keys.len() as u64).to_le_bytes());
    for key in &self.keys {
      h.update(key.key_id().as_bytes());
    }
    h.update(&(self.roles.len() as u64).to_le_bytes());
    for role in &self.roles {
      h.update_len_prefixed(role.name.as_bytes());
      h.update(&role.threshold.to_le_bytes());
      h.update(&[u8::from(role.terminating)]);
      h.update(&(role.key_ids.len() as u64).to_le_bytes());
      for id in &role.key_ids {
        h.update(id.as_bytes());
      }
      h.update(&(role.paths.len() as u64).to_le_bytes());
      for pat in &role.paths {
        h.update_len_prefixed(pat.as_bytes());
      }
      h.update(&(role.path_hash_prefixes.len() as u64).to_le_bytes());
      for pfx in &role.path_hash_prefixes {
        h.update_len_prefixed(pfx.as_bytes());
      }
    }
  }
}

/// Verifies a delegated TUF Targets role against `snapshot` and the parent's [`TargetsDelegations`]
/// keys + threshold (without requiring Root rotations), while still honoring `store` revocations.
pub(super) fn verify_delegated_role_at(
  store: &TrustStore, snapshot: &VerifiedSnapshot, parent: &TargetsDelegations, role_spec: &DelegatedRole, targets_bytes: &[u8], now_unix_secs: u64,
) -> Result<VerifiedTargets, IntegrityError> {
  let threshold = role_spec.threshold as usize;
  let (signed, targets_blake3) = snapshot.decode_and_check_targets(&role_spec.name, targets_bytes, now_unix_secs)?;
  if signed.signatures.len() < threshold {
    return Err(IntegrityError::TargetsThresholdNotMet { target_role: role_spec.name.clone(), threshold, valid_signatures: 0 });
  }

  let payload = TargetsMeta::signing_payload(signed.version, &signed.body);
  let mut seen = FxHashSet::with_capacity_and_hasher(signed.signatures.len(), Default::default());
  let mut signer_key_ids = Vec::with_capacity(signed.signatures.len().min(threshold));
  let mut single_err: Option<IntegrityError> = None;

  for sig in &signed.signatures {
    if !seen.insert(sig.key_id) {
      continue;
    }
    if store.is_revoked(&sig.key_id) {
      if single_err.is_none() {
        single_err = Some(IntegrityError::RevokedKey(sig.key_id));
      }
      continue;
    }
    if role_spec.key_ids.binary_search(&sig.key_id).is_err() {
      if single_err.is_none() {
        single_err = Some(IntegrityError::UntrustedKey(sig.key_id));
      }
      continue;
    }
    let Ok(idx) = parent.keys.binary_search_by_key(&sig.key_id, MlDsa65PublicKey::key_id) else {
      if single_err.is_none() {
        single_err = Some(IntegrityError::UntrustedKey(sig.key_id));
      }
      continue;
    };
    match parent.keys[idx].verify_strict(payload.as_bytes(), &sig.signature, TUF_TARGETS_CONTEXT) {
      Ok(()) => signer_key_ids.push(sig.key_id),
      Err(err) => {
        if single_err.is_none() {
          single_err = Some(err);
        }
      }
    }
  }

  if signer_key_ids.len() < threshold {
    if threshold == 1
      && signed.signatures.len() == 1
      && let Some(err) = single_err
    {
      return Err(err);
    }
    return Err(IntegrityError::TargetsThresholdNotMet { target_role: role_spec.name.clone(), threshold, valid_signatures: signer_key_ids.len() });
  }

  Ok(VerifiedTargets::from_verified(signed.body, signer_key_ids, targets_blake3))
}

pub(super) enum SearchOutcome {
  Found(TargetEntry),
  NotFound,
  Terminated,
}

pub(super) struct DelegationSearchCtx<'a, 'b, F> {
  pub(super) store: &'a TrustStore,
  pub(super) snapshot: &'a VerifiedSnapshot,
  pub(super) now_unix_secs: u64,
  pub(super) max_depth: usize,
  pub(super) max_roles_visited: usize,
  pub(super) cache: &'b mut FxHashMap<Blake3Hash, Arc<VerifiedTargets>>,
  pub(super) ancestors: FxHashSet<String>,
  pub(super) visited: FxHashSet<Blake3Hash>,
  pub(super) roles_visited: usize,
  pub(super) first_verify_err: Option<IntegrityError>,
  pub(super) target_digest: Option<Blake3Hash>,
  pub(super) fetch_role: F,
}

pub(super) fn resolve_target_dfs<B, F>(ctx: &mut DelegationSearchCtx<'_, '_, F>, current: &VerifiedTargets, normalized_path: &str, depth: usize) -> Result<SearchOutcome, IntegrityError>
where
  B: AsRef<[u8]>,
  F: FnMut(&str) -> Result<Option<B>, IntegrityError>,
{
  if let Some(entry) = current.targets().get(normalized_path) {
    return Ok(SearchOutcome::Found(entry.clone()));
  }
  let (Some(delegations), Some(role_index)) = (current.delegations(), current.delegation_index()) else {
    return Ok(SearchOutcome::NotFound);
  };

  let matched = role_index.matcher.match_rules_with_digest(&delegations.roles, normalized_path, u8::MAX, &mut ctx.target_digest);
  match for_each_rule_bit(&matched, |role_idx| {
    let role_spec = &delegations.roles[role_idx];
    let auth_fp = role_index.auth_fingerprints[role_idx];
    if ctx.ancestors.contains(role_spec.name.as_str()) || ctx.visited.contains(&auth_fp) {
      return if role_spec.terminating { ControlFlow::Break(Ok(SearchOutcome::Terminated)) } else { ControlFlow::Continue(()) };
    }
    if depth >= ctx.max_depth {
      return ControlFlow::Break(Err(IntegrityError::LimitExceeded { kind: "TUF delegation depth", limit: ctx.max_depth, actual: depth.saturating_add(1) }));
    }
    if ctx.roles_visited >= ctx.max_roles_visited {
      return ControlFlow::Break(Err(IntegrityError::LimitExceeded { kind: "TUF delegated roles visited", limit: ctx.max_roles_visited, actual: ctx.roles_visited.saturating_add(1) }));
    }
    ctx.roles_visited = ctx.roles_visited.saturating_add(1);

    let verified_child = if let Some(cached) = ctx.cache.get(&auth_fp) {
      Arc::clone(cached)
    } else {
      let raw_opt = match (ctx.fetch_role)(&role_spec.name) {
        Ok(opt) => opt,
        Err(err) => return ControlFlow::Break(Err(err)),
      };
      let Some(raw_bytes) = raw_opt else {
        ctx.visited.insert(auth_fp);
        return if role_spec.terminating { ControlFlow::Break(Ok(SearchOutcome::Terminated)) } else { ControlFlow::Continue(()) };
      };
      match verify_delegated_role_at(ctx.store, ctx.snapshot, delegations, role_spec, raw_bytes.as_ref(), ctx.now_unix_secs) {
        Ok(verified) => {
          let arc = Arc::new(verified);
          ctx.cache.insert(auth_fp, Arc::clone(&arc));
          arc
        }
        Err(err) => {
          if role_spec.terminating {
            return ControlFlow::Break(Err(err));
          }
          if ctx.first_verify_err.is_none() {
            ctx.first_verify_err = Some(err);
          }
          return ControlFlow::Continue(());
        }
      }
    };

    ctx.visited.insert(auth_fp);
    ctx.ancestors.insert(role_spec.name.clone());
    let outcome = resolve_target_dfs(ctx, &verified_child, normalized_path, depth + 1);
    ctx.ancestors.remove(role_spec.name.as_str());

    match outcome {
      Ok(SearchOutcome::Found(entry)) => ControlFlow::Break(Ok(SearchOutcome::Found(entry))),
      Ok(SearchOutcome::Terminated) => ControlFlow::Break(Ok(SearchOutcome::Terminated)),
      Ok(SearchOutcome::NotFound) => {
        if role_spec.terminating {
          ControlFlow::Break(Ok(SearchOutcome::Terminated))
        } else {
          ControlFlow::Continue(())
        }
      }
      Err(err) => ControlFlow::Break(Err(err)),
    }
  }) {
    ControlFlow::Break(res) => res,
    ControlFlow::Continue(()) => Ok(SearchOutcome::NotFound),
  }
}
