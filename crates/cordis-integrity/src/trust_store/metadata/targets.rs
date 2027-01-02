use super::delegations::{
  DEFAULT_MAX_DELEGATION_DEPTH, DEFAULT_MAX_DELEGATIONS_VISITED, DelegatedRoleIndex, DelegationSearchCtx, MAX_DELEGATION_DEPTH, SearchOutcome, TargetsDelegations, resolve_target_dfs,
};
use super::seeds::SignedTargetsMetaSeed;
use super::snapshot::VerifiedSnapshot;
use super::{TUF_TARGETS_CONTEXT, TUF_TARGETS_DOMAIN, TUF_TARGETS_LABEL, TUF_TARGETS_ROLE, TUF_TARGETS_VERSION, check_u64_len, hash_opt_bytes, validate_positive_version, validate_target_role};
use crate::codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, decode_postcard_canonical_seed_with_limits, encode_hex_lower_stack, encode_postcard_bounded};
use crate::error::{ErrorSlot, IntegrityError, check_limit, check_strictly_sorted, check_version, map_decode_err, ser_err};
use crate::fxhash::{FxHashMap, FxHashSet};
use crate::hash::{Blake3Hash, StackBlake3Hasher, blake3_hash, constant_time_eq_32, sha256_bytes};
use crate::pqc::{MlDsa65SecretKey, MlDsa65Signature, sign_digest};
use crate::trust_store::TrustStore;
use crate::trust_store::delegation::normalize_target_path;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Single artifact target entry recorded inside TUF [`TargetsMeta`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetEntry {
  pub path: String,
  pub length: u64,
  pub blake3: Blake3Hash,
  pub sha256: Option<[u8; 32]>,
}

impl TargetEntry {
  /// Constructs a canonical [`TargetEntry`] after normalizing `path`.
  pub fn new(path: impl Into<String>, length: u64, blake3: Blake3Hash) -> Result<Self, IntegrityError> {
    let raw = path.into();
    let path = normalize_target_path(&raw)?.into_owned();
    Ok(Self { path, length, blake3, sha256: None })
  }

  /// Attaches an expected SHA-256 digest alongside the mandatory BLAKE3 digest.
  #[must_use]
  pub const fn with_sha256(mut self, sha256: [u8; 32]) -> Self {
    self.sha256 = Some(sha256);
    self
  }

  /// Constructs a [`TargetEntry`] pinning the exact length, BLAKE3 digest, and SHA-256 digest
  /// of `artifact_bytes`.
  pub fn for_bytes(path: impl Into<String>, artifact_bytes: &[u8]) -> Result<Self, IntegrityError> {
    Ok(Self::new(path, artifact_bytes.len() as u64, blake3_hash(artifact_bytes))?.with_sha256(sha256_bytes(artifact_bytes)))
  }

  /// Verifies `artifact_bytes` against this entry's exact length, BLAKE3 digest, and optional
  /// SHA-256 digest in constant time.
  pub fn verify_bytes(&self, artifact_bytes: &[u8]) -> Result<(), IntegrityError> {
    check_u64_len(self.length, artifact_bytes.len(), "TUF target artifact", "TUF target", &self.path)?;
    let actual_blake3 = blake3_hash(artifact_bytes);
    if !constant_time_eq_32(actual_blake3.as_bytes(), self.blake3.as_bytes()) {
      return Err(IntegrityError::DigestMismatch { label: format!("TUF target {:?}", self.path), expected: self.blake3, actual: actual_blake3 });
    }
    if let Some(expected_sha256) = self.sha256 {
      let actual_sha256 = sha256_bytes(artifact_bytes);
      if !constant_time_eq_32(&actual_sha256, &expected_sha256) {
        let exp_hex = encode_hex_lower_stack::<32, 64>(&expected_sha256);
        let act_hex = encode_hex_lower_stack::<32, 64>(&actual_sha256);
        return Err(IntegrityError::Sha256DigestMismatch {
          label: format!("TUF target {:?}", self.path),
          expected: core::str::from_utf8(&exp_hex).unwrap_or("").to_owned(),
          actual: core::str::from_utf8(&act_hex).unwrap_or("").to_owned(),
        });
      }
    }
    Ok(())
  }
}

/// Single ML-DSA-65 signature entry on a [`SignedTargetsMeta`] envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetsSignature {
  pub key_id: Blake3Hash,
  pub signature: MlDsa65Signature,
}

/// TUF Targets metadata pinning artifact target lengths, cryptographic digests, and optional
/// TUF 1.0 Targets-to-Targets [`TargetsDelegations`] for a role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetsMeta {
  pub role: String,
  pub version: u64,
  pub expires_at: u64,
  pub targets: Vec<TargetEntry>,
  pub delegations: Option<TargetsDelegations>,
}

/// Multi-signature versioned ML-DSA-65 signed envelope for TUF [`TargetsMeta`], supporting M-of-N
/// threshold verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedTargetsMeta {
  pub version: u16,
  pub body: TargetsMeta,
  pub signatures: Vec<TargetsSignature>,
}

impl SignedTargetsMeta {
  pub const MAX_SIGNATURES: usize = 64;

  fn add_signature_with(&mut self, sk: &MlDsa65SecretKey, deterministic: bool) -> Result<(), IntegrityError> {
    check_version(self.version, TUF_TARGETS_VERSION, TUF_TARGETS_LABEL)?;
    self.body.validate_canonical()?;
    let key_id = sk.key_id();
    let Err(pos) = self.signatures.binary_search_by_key(&key_id, |s| s.key_id) else {
      return Err(IntegrityError::PolicyViolation(format!("duplicate TUF targets signature for ML-DSA-65 key {key_id}")));
    };
    check_limit(self.signatures.len().saturating_add(1), Self::MAX_SIGNATURES, "TUF targets signatures")?;
    let digest = TargetsMeta::signing_payload(self.version, &self.body);
    let signature = sign_digest(sk, &digest, TUF_TARGETS_CONTEXT, deterministic)?;
    self.signatures.insert(pos, TargetsSignature { key_id, signature });
    Ok(())
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn add_signature(&mut self, sk: &MlDsa65SecretKey) -> Result<(), IntegrityError> {
    self.add_signature_with(sk, false)
  }

  pub fn add_signature_deterministic(&mut self, sk: &MlDsa65SecretKey) -> Result<(), IntegrityError> {
    self.add_signature_with(sk, true)
  }

  pub fn validate_canonical(&self) -> Result<(), IntegrityError> {
    check_version(self.version, TUF_TARGETS_VERSION, TUF_TARGETS_LABEL)?;
    self.body.validate_canonical()?;
    if self.signatures.is_empty() {
      return Err(ser_err("TUF targets metadata must contain at least one signature"));
    }
    check_limit(self.signatures.len(), Self::MAX_SIGNATURES, "TUF targets signatures")?;
    let mut prev: Option<Blake3Hash> = None;
    for sig in &self.signatures {
      check_strictly_sorted(&mut prev, sig.key_id, |kind, cur| format!("{kind} TUF targets signature for ML-DSA-65 key {cur}"))?;
    }
    Ok(())
  }

  pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
    self.to_postcard_with_max_bytes(DEFAULT_MAX_POSTCARD_BYTES)
  }

  pub fn to_postcard_with_max_bytes(&self, max_bytes: usize) -> Result<Vec<u8>, IntegrityError> {
    self.validate_canonical()?;
    encode_postcard_bounded(self, max_bytes).map_err(|e| map_decode_err(e, "postcard bytes", TUF_TARGETS_LABEL))
  }
}

impl TargetsMeta {
  pub const MAX_TARGETS: usize = 4096;

  /// Builds a canonical top-level `"targets"` [`TargetsMeta`] by normalizing and sorting `targets`
  /// by `path`, rejecting duplicate target paths.
  pub fn new(version: u64, expires_at: u64, targets: Vec<TargetEntry>) -> Result<Self, IntegrityError> {
    Self::new_for_role(TUF_TARGETS_ROLE, version, expires_at, targets)
  }

  /// Builds a canonical [`TargetsMeta`] for `role`, normalizing and sorting `targets` by `path`,
  /// rejecting duplicate target paths.
  pub fn new_for_role(role: impl Into<String>, version: u64, expires_at: u64, mut targets: Vec<TargetEntry>) -> Result<Self, IntegrityError> {
    let role = role.into();
    validate_target_role(&role)?;
    validate_positive_version(version, TUF_TARGETS_LABEL)?;
    check_limit(targets.len(), Self::MAX_TARGETS, "TUF targets entries")?;
    for target in &mut targets {
      if let std::borrow::Cow::Owned(norm) = normalize_target_path(&target.path)? {
        target.path = norm;
      }
    }
    targets.sort_by(|a, b| a.path.cmp(&b.path));
    let meta = Self { role, version, expires_at, targets, delegations: None };
    meta.validate_canonical()?;
    Ok(meta)
  }

  /// Attaches validated TUF 1.0 Targets-to-Targets [`TargetsDelegations`] to this [`TargetsMeta`].
  pub fn with_delegations(mut self, delegations: TargetsDelegations) -> Result<Self, IntegrityError> {
    delegations.validate_canonical()?;
    self.delegations = Some(delegations);
    Ok(self)
  }

  /// Validates that `role`, `version`, `targets`, and optional `delegations` are within bounds,
  /// canonical, strictly sorted, and unique.
  pub fn validate_canonical(&self) -> Result<(), IntegrityError> {
    validate_target_role(&self.role)?;
    validate_positive_version(self.version, TUF_TARGETS_LABEL)?;
    check_limit(self.targets.len(), Self::MAX_TARGETS, "TUF targets entries")?;
    let mut prev: Option<&str> = None;
    for target in &self.targets {
      let norm = normalize_target_path(&target.path)?;
      if norm.as_ref() != target.path.as_str() {
        return Err(ser_err(format!("non-canonical TUF target path {:?}", target.path)));
      }
      check_strictly_sorted(&mut prev, target.path.as_str(), |kind, cur| format!("{kind} TUF target entry for path {cur:?}"))?;
    }
    if let Some(delegations) = &self.delegations {
      delegations.validate_canonical()?;
    }
    Ok(())
  }

  /// Computes the domain-separated BLAKE3 signing digest for a [`SignedTargetsMeta`].
  #[must_use]
  pub fn signing_payload(envelope_version: u16, body: &Self) -> Blake3Hash {
    let mut h = StackBlake3Hasher::<512>::new();
    h.update(TUF_TARGETS_DOMAIN);
    h.update(&envelope_version.to_le_bytes());
    h.update_len_prefixed(body.role.as_bytes());
    h.update(&body.version.to_le_bytes());
    h.update(&body.expires_at.to_le_bytes());
    h.update(&(body.targets.len() as u64).to_le_bytes());
    for target in &body.targets {
      h.update_len_prefixed(target.path.as_bytes());
      h.update(&target.length.to_le_bytes());
      h.update(target.blake3.as_bytes());
      hash_opt_bytes(&mut h, target.sha256.as_ref().map(|d| d.as_slice()));
    }
    match &body.delegations {
      Some(delegations) => {
        h.update(&[1]);
        delegations.hash_into(&mut h);
      }
      None => h.update(&[0]),
    }
    h.finalize()
  }

  fn sign_multi_with(signers: &[&MlDsa65SecretKey], meta: Self, deterministic: bool) -> Result<SignedTargetsMeta, IntegrityError> {
    if signers.is_empty() {
      return Err(IntegrityError::PolicyViolation("TUF targets signing requires at least one secret key".into()));
    }
    check_limit(signers.len(), SignedTargetsMeta::MAX_SIGNATURES, "TUF targets signatures")?;
    meta.validate_canonical()?;
    let digest = Self::signing_payload(TUF_TARGETS_VERSION, &meta);
    let mut signatures = Vec::with_capacity(signers.len());
    for sk in signers {
      let key_id = sk.key_id();
      let signature = sign_digest(sk, &digest, TUF_TARGETS_CONTEXT, deterministic)?;
      signatures.push(TargetsSignature { key_id, signature });
    }
    signatures.sort_by_key(|s| s.key_id);
    if !signatures.windows(2).all(|w| w[0].key_id < w[1].key_id) {
      return Err(IntegrityError::PolicyViolation("duplicate signer key_id in TUF targets multi-signature".into()));
    }
    Ok(SignedTargetsMeta { version: TUF_TARGETS_VERSION, body: meta, signatures })
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn sign(sk: &MlDsa65SecretKey, meta: Self) -> Result<SignedTargetsMeta, IntegrityError> {
    Self::sign_multi_with(&[sk], meta, false)
  }

  pub fn sign_deterministic(sk: &MlDsa65SecretKey, meta: Self) -> Result<SignedTargetsMeta, IntegrityError> {
    Self::sign_multi_with(&[sk], meta, true)
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn sign_multi(signers: &[&MlDsa65SecretKey], meta: Self) -> Result<SignedTargetsMeta, IntegrityError> {
    Self::sign_multi_with(signers, meta, false)
  }

  pub fn sign_multi_deterministic(signers: &[&MlDsa65SecretKey], meta: Self) -> Result<SignedTargetsMeta, IntegrityError> {
    Self::sign_multi_with(signers, meta, true)
  }

  pub fn from_postcard(bytes: &[u8]) -> Result<SignedTargetsMeta, IntegrityError> {
    Self::from_postcard_with_max_bytes(bytes, DEFAULT_MAX_POSTCARD_BYTES)
  }

  pub fn from_postcard_with_max_bytes(bytes: &[u8], max_bytes: usize) -> Result<SignedTargetsMeta, IntegrityError> {
    let err = ErrorSlot::default();
    decode_postcard_canonical_seed_with_limits(SignedTargetsMetaSeed(&err), bytes, max_bytes, DEFAULT_MAX_POSTCARD_DEPTH, "postcard bytes", TUF_TARGETS_LABEL, &err)
  }
}

/// Verified TUF Targets handle with an O(1) target path lookup index.
#[derive(Debug, Clone)]
pub struct VerifiedTargets {
  role: String,
  version: u64,
  expires_at: u64,
  signer_key_ids: Vec<Blake3Hash>,
  targets_blake3: Blake3Hash,
  targets: FxHashMap<String, TargetEntry>,
  delegations: Option<TargetsDelegations>,
  delegation_index: Option<DelegatedRoleIndex>,
}

impl PartialEq for VerifiedTargets {
  fn eq(&self, other: &Self) -> bool {
    self.role == other.role
      && self.version == other.version
      && self.expires_at == other.expires_at
      && self.signer_key_ids == other.signer_key_ids
      && self.targets_blake3 == other.targets_blake3
      && self.targets == other.targets
      && self.delegations == other.delegations
  }
}
impl Eq for VerifiedTargets {}

impl VerifiedTargets {
  pub(super) fn from_verified(body: TargetsMeta, signer_key_ids: Vec<Blake3Hash>, targets_blake3: Blake3Hash) -> Self {
    let mut targets = FxHashMap::with_capacity_and_hasher(body.targets.len(), Default::default());
    for target in body.targets {
      targets.insert(target.path.clone(), target);
    }
    let delegation_index = body.delegations.as_ref().map(DelegatedRoleIndex::build);
    Self { role: body.role, version: body.version, expires_at: body.expires_at, signer_key_ids, targets_blake3, targets, delegations: body.delegations, delegation_index }
  }

  #[must_use]
  pub fn role(&self) -> &str {
    &self.role
  }

  #[must_use]
  pub const fn version(&self) -> u64 {
    self.version
  }

  #[must_use]
  pub const fn expires_at(&self) -> u64 {
    self.expires_at
  }

  #[must_use]
  pub fn signer_key_ids(&self) -> &[Blake3Hash] {
    &self.signer_key_ids
  }

  #[must_use]
  pub const fn targets_blake3(&self) -> Blake3Hash {
    self.targets_blake3
  }

  #[must_use]
  pub fn len(&self) -> usize {
    self.targets.len()
  }

  #[must_use]
  pub fn is_empty(&self) -> bool {
    self.targets.is_empty()
  }

  #[must_use]
  pub fn targets(&self) -> &FxHashMap<String, TargetEntry> {
    &self.targets
  }

  #[must_use]
  pub fn delegations(&self) -> Option<&TargetsDelegations> {
    self.delegations.as_ref()
  }

  #[inline]
  pub(super) fn delegation_index(&self) -> Option<&DelegatedRoleIndex> {
    self.delegation_index.as_ref()
  }

  /// O(1) lookup of a target artifact's [`TargetEntry`] after canonical path normalization.
  pub fn get(&self, target_path: &str) -> Result<Option<&TargetEntry>, IntegrityError> {
    let normalized = normalize_target_path(target_path)?;
    Ok(self.targets.get(normalized.as_ref()))
  }

  /// Looks up `target_path` in O(1) time and verifies `artifact_bytes` against its pinned length,
  /// BLAKE3 digest, and optional SHA-256 digest in constant time.
  pub fn verify_target_bytes(&self, target_path: &str, artifact_bytes: &[u8]) -> Result<&TargetEntry, IntegrityError> {
    let normalized = normalize_target_path(target_path)?;
    let entry =
      self.targets.get(normalized.as_ref()).ok_or_else(|| IntegrityError::PolicyViolation(format!("target path {:?} is not listed in verified TUF targets role {:?}", normalized, self.role)))?;
    entry.verify_bytes(artifact_bytes)?;
    Ok(entry)
  }
}

/// Caching verifier for TUF Targets roles scoped to an immutable [`TrustStore`],
/// [`VerifiedSnapshot`], and verification timestamp, providing O(1) cached role lookups and
/// TUF 1.0 Targets-to-Targets delegated target resolution.
#[derive(Debug)]
pub struct TufTargetsVerifier<'a> {
  store: &'a TrustStore,
  snapshot: &'a VerifiedSnapshot,
  now_unix_secs: u64,
  verified_roles: FxHashMap<String, Arc<VerifiedTargets>>,
  verified_delegations: FxHashMap<Blake3Hash, Arc<VerifiedTargets>>,
}

impl<'a> TufTargetsVerifier<'a> {
  #[must_use]
  pub fn new(store: &'a TrustStore, snapshot: &'a VerifiedSnapshot, now_unix_secs: u64) -> Self {
    Self { store, snapshot, now_unix_secs, verified_roles: FxHashMap::default(), verified_delegations: FxHashMap::default() }
  }

  /// Verifies (or returns the cached verified handle for) top-level `"targets"` metadata.
  pub fn verify_targets(&mut self, targets_bytes: &[u8], threshold: usize) -> Result<&VerifiedTargets, IntegrityError> {
    self.verify_role(TUF_TARGETS_ROLE, targets_bytes, threshold)
  }

  /// Verifies (or returns the cached verified handle for) `target_role` metadata in O(1) on cache hit.
  pub fn verify_role(&mut self, target_role: &str, targets_bytes: &[u8], threshold: usize) -> Result<&VerifiedTargets, IntegrityError> {
    if threshold == 0 || threshold > SignedTargetsMeta::MAX_SIGNATURES {
      return Err(IntegrityError::PolicyViolation(format!("TUF targets threshold {threshold} must be within 1..={}", SignedTargetsMeta::MAX_SIGNATURES)));
    }
    let cache_hit = self.verified_roles.get(target_role).is_some_and(|cached| {
      let digest = blake3_hash(targets_bytes);
      constant_time_eq_32(digest.as_bytes(), cached.targets_blake3.as_bytes()) && cached.signer_key_ids.len() >= threshold
    });
    if !cache_hit {
      let verified = self.snapshot.verify_targets_for_role_at(self.store, target_role, targets_bytes, threshold, self.now_unix_secs)?;
      self.verified_roles.insert(target_role.to_owned(), Arc::new(verified));
    }
    self.verified_roles.get(target_role).map(Arc::as_ref).ok_or_else(|| IntegrityError::PolicyViolation(format!("TUF targets role {target_role:?} missing from verifier cache")))
  }

  /// O(1) lookup of an already-verified role in this verifier's cache.
  #[inline]
  #[must_use]
  pub fn get_role(&self, target_role: &str) -> Option<&VerifiedTargets> {
    self.verified_roles.get(target_role).map(Arc::as_ref)
  }

  #[must_use]
  pub fn cached_roles_len(&self) -> usize {
    self.verified_roles.len()
  }

  /// O(1) lookup and constant-time verification of `artifact_bytes` against a cached verified role.
  pub fn verify_target_bytes(&self, target_role: &str, target_path: &str, artifact_bytes: &[u8]) -> Result<&TargetEntry, IntegrityError> {
    let role = self.verified_roles.get(target_role).ok_or_else(|| IntegrityError::PolicyViolation(format!("TUF targets role {target_role:?} has not been verified")))?;
    role.verify_target_bytes(target_path, artifact_bytes)
  }

  /// Resolves `target_path` via TUF 1.0 §5.6.7 pre-order DFS starting from the verified top-level
  /// `"targets"` role, lazily fetching and verifying delegated targets metadata using `fetch_role`.
  pub fn resolve_target<B: AsRef<[u8]>>(&mut self, target_path: &str, fetch_role: impl FnMut(&str) -> Result<Option<B>, IntegrityError>) -> Result<Option<TargetEntry>, IntegrityError> {
    self.resolve_target_with_limits(target_path, DEFAULT_MAX_DELEGATION_DEPTH, DEFAULT_MAX_DELEGATIONS_VISITED, fetch_role)
  }

  /// Resolves `target_path` via TUF 1.0 §5.6.7 pre-order DFS with explicit recursion-depth and
  /// visited-role bounds.
  pub fn resolve_target_with_limits<B: AsRef<[u8]>>(
    &mut self, target_path: &str, max_depth: usize, max_roles_visited: usize, fetch_role: impl FnMut(&str) -> Result<Option<B>, IntegrityError>,
  ) -> Result<Option<TargetEntry>, IntegrityError> {
    check_limit(max_depth, MAX_DELEGATION_DEPTH, "TUF delegation depth")?;
    let normalized = normalize_target_path(target_path)?;
    let root_targets = Arc::clone(
      self.verified_roles.get(TUF_TARGETS_ROLE).ok_or_else(|| IntegrityError::PolicyViolation(format!("TUF targets role {TUF_TARGETS_ROLE:?} must be verified before resolving delegations")))?,
    );

    let mut ancestors = FxHashSet::default();
    ancestors.insert(TUF_TARGETS_ROLE.to_owned());
    let mut ctx = DelegationSearchCtx {
      store: self.store,
      snapshot: self.snapshot,
      now_unix_secs: self.now_unix_secs,
      max_depth,
      max_roles_visited,
      cache: &mut self.verified_delegations,
      ancestors,
      visited: FxHashSet::default(),
      roles_visited: 1,
      first_verify_err: None,
      target_digest: None,
      fetch_role,
    };
    match resolve_target_dfs(&mut ctx, &root_targets, normalized.as_ref(), 0)? {
      SearchOutcome::Found(entry) => Ok(Some(entry)),
      SearchOutcome::Terminated | SearchOutcome::NotFound => match ctx.first_verify_err {
        Some(err) => Err(err),
        None => Ok(None),
      },
    }
  }

  /// Resolves `target_path` through TUF 1.0 Targets-to-Targets delegations and verifies
  /// `artifact_bytes` against the resolved [`TargetEntry`].
  pub fn verify_delegated_target_bytes<B: AsRef<[u8]>>(
    &mut self, target_path: &str, artifact_bytes: &[u8], fetch_role: impl FnMut(&str) -> Result<Option<B>, IntegrityError>,
  ) -> Result<TargetEntry, IntegrityError> {
    let entry =
      self.resolve_target(target_path, fetch_role)?.ok_or_else(|| IntegrityError::PolicyViolation(format!("target path {target_path:?} is not authorized by verified TUF targets or delegations")))?;
    entry.verify_bytes(artifact_bytes)?;
    Ok(entry)
  }
}
