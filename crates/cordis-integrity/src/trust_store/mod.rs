mod delegation;
mod metadata;
mod serde_wire;
mod update;

use crate::codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, decode_postcard_canonical_seed_with_limits, encode_postcard_into_bounded};
use crate::error::{ErrorSlot, IntegrityError, bounded_seq_seed, bounded_str_seed, check_bounded_str, check_limit, check_strictly_sorted, map_encode_bounded_err, ser_err, slot_check};
use crate::fxhash::{FxHashMap, FxHashSet};
use crate::hash::Blake3Hash;
use crate::pqc::{C2spKeyType, ML_DSA_65_PUBLIC_KEY_LEN, MlDsa65PublicKey};
use delegation::{DelegationIndex, normalize_hash_prefix, normalize_path_pattern, normalize_target_path, validate_delegation_name};
use serde_wire::{TrustStoreSeed, TrustStoreUpdateSeed};
use std::collections::BTreeMap;
use std::fmt;
use std::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};

pub use delegation::PathDelegation;
pub use metadata::{
  DEFAULT_MAX_DELEGATION_DEPTH, DEFAULT_MAX_DELEGATIONS_VISITED, DelegatedRole, MAX_DELEGATION_DEPTH, SignedSnapshotMeta, SignedTargetsMeta, SignedTimestampMeta, SnapshotEntry, SnapshotMeta,
  TUF_SNAPSHOT_VERSION, TUF_TARGETS_ROLE, TUF_TARGETS_VERSION, TUF_TIMESTAMP_VERSION, TargetEntry, TargetsDelegations, TargetsMeta, TargetsSignature, TimestampMeta, TufMetadataState,
  TufTargetsVerifier, VerifiedSnapshot, VerifiedTargets,
};
pub use update::{RootCounterSignature, SignedTrustStoreUpdate, TRUST_STORE_UPDATE_VERSION, TrustStoreUpdate};

pub(crate) const MAX_C2SP_SIGNER_NAME_BYTES: usize = 256;
const FLAG_HAS_NOT_BEFORE: u8 = 1 << 0;
const FLAG_HAS_EXPIRES_AT: u8 = 1 << 1;
const REVOKED_BIT: u32 = 1 << 31;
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
  pub const TIMESTAMP: Self = Self(1 << 4);
  pub const SNAPSHOT: Self = Self(1 << 5);
  pub const TARGETS: Self = Self(1 << 6);
  pub const OPERATIONAL: Self = Self(Self::CHECKPOINT.0 | Self::WASM_PLUGIN.0);
  pub const ALL: Self = Self(Self::ROOT.0 | Self::CHECKPOINT.0 | Self::WASM_PLUGIN.0 | Self::WITNESS.0 | Self::TIMESTAMP.0 | Self::SNAPSHOT.0 | Self::TARGETS.0);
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
    for (flag, name) in [
      (Self::ROOT, "ROOT"),
      (Self::CHECKPOINT, "CHECKPOINT"),
      (Self::WASM_PLUGIN, "WASM_PLUGIN"),
      (Self::WITNESS, "WITNESS"),
      (Self::TIMESTAMP, "TIMESTAMP"),
      (Self::SNAPSHOT, "SNAPSHOT"),
      (Self::TARGETS, "TARGETS"),
    ] {
      self.contains(flag).then(|| (write!(f, "{sep}{name}"), sep = "|").0).transpose()?;
    }
    if sep.is_empty() { f.write_str("NONE") } else { Ok(()) }
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct KeyMeta {
  id: Blake3Hash,
  not_before: u64,
  expires_at: u64,
  roles: KeyRoles,
  flags: u8,
}
impl KeyMeta {
  fn new(id: Blake3Hash, nb: Option<u64>, exp: Option<u64>, roles: KeyRoles) -> Self {
    let mut m = Self { id, not_before: 0, expires_at: u64::MAX, roles: KeyRoles::NONE, flags: 0 };
    m.set_window_and_roles((nb, exp), roles);
    m
  }
  #[inline(always)]
  const fn roles(&self) -> KeyRoles {
    self.roles
  }
  #[inline(always)]
  fn is_valid_at(&self, now: Option<u64>) -> bool {
    now.is_none_or(|ts| ts >= self.not_before && ts <= self.expires_at)
  }
  fn window(&self) -> ValidityWindow {
    ((self.flags & FLAG_HAS_NOT_BEFORE != 0).then_some(self.not_before), (self.flags & FLAG_HAS_EXPIRES_AT != 0).then_some(self.expires_at))
  }
  fn set_window_and_roles(&mut self, (nb, exp): ValidityWindow, roles: KeyRoles) {
    (self.not_before, self.expires_at, self.roles, self.flags) =
      (nb.unwrap_or(0), exp.unwrap_or(u64::MAX), roles, if nb.is_some() { FLAG_HAS_NOT_BEFORE } else { 0 } | if exp.is_some() { FLAG_HAS_EXPIRES_AT } else { 0 });
  }
}

#[inline(always)]
fn hash_id(id: &Blake3Hash) -> usize {
  let b = id.as_bytes();
  u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]) as usize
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
fn parse_non_empty_roles(bits: u8, kind: &str) -> Result<KeyRoles, IntegrityError> {
  KeyRoles::from_bits(bits).filter(|r| !r.is_empty()).ok_or_else(|| ser_err(format!("{} {kind} roles bitmask 0x{bits:02x}", if bits == 0 { "empty" } else { "invalid" })))
}
#[inline(always)]
fn index_insert_slot(index: &mut [u32], id: &Blake3Hash, tag: u32) {
  let mask = index.len() - 1;
  let mut slot = hash_id(id) & mask;
  while index[slot] != 0 {
    slot = (slot + 1) & mask;
  }
  index[slot] = tag;
}

/// Cache-friendly O(1) ML-DSA-65 trust store with permanent revocation tracking, optional key
/// validity windows, optional canonical witness signer-name bindings, and canonical serde.
#[derive(Debug, Clone)]
pub struct TrustStore {
  index: Vec<u32>,
  metas: Vec<KeyMeta>,
  keys: Vec<MlDsa65PublicKey>,
  revoked: Vec<Blake3Hash>,
  signer_names: BTreeMap<Blake3Hash, String>,
  version: u64,
  root_threshold: usize,
  delegations: Vec<PathDelegation>,
  delegation_index: FxHashMap<String, usize>,
  delegation_matcher: DelegationIndex,
  delegated_roles_mask: u8,
}

impl Default for TrustStore {
  fn default() -> Self {
    Self {
      index: Vec::new(),
      metas: Vec::new(),
      keys: Vec::new(),
      revoked: Vec::new(),
      signer_names: BTreeMap::new(),
      version: 0,
      root_threshold: 1,
      delegations: Vec::new(),
      delegation_index: FxHashMap::default(),
      delegation_matcher: DelegationIndex::default(),
      delegated_roles_mask: 0,
    }
  }
}

impl PartialEq for TrustStore {
  fn eq(&self, other: &Self) -> bool {
    self.version == other.version
      && self.root_threshold == other.root_threshold
      && self.metas == other.metas
      && self.keys == other.keys
      && self.revoked == other.revoked
      && self.signer_names == other.signer_names
      && self.delegations == other.delegations
  }
}
impl Eq for TrustStore {}

#[cfg(feature = "ledger")]
#[inline(always)]
fn prefix_u32(id: &Blake3Hash) -> u32 {
  let b = id.as_bytes();
  u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}
#[cfg(feature = "ledger")]
struct PrefixMergeIter<'a> {
  prefix: u32,
  active: &'a [KeyMeta],
  revoked: &'a [Blake3Hash],
}
#[cfg(feature = "ledger")]
impl<'a> Iterator for PrefixMergeIter<'a> {
  type Item = &'a Blake3Hash;
  #[inline]
  fn next(&mut self) -> Option<Self::Item> {
    let a = self.active.first().filter(|m| prefix_u32(&m.id) == self.prefix);
    let r = self.revoked.first().filter(|id| prefix_u32(id) == self.prefix);
    match (a, r) {
      (Some(m), Some(rv)) if m.id <= *rv => {
        self.active = &self.active[1..];
        Some(&m.id)
      }
      (_, Some(rv)) => {
        self.revoked = &self.revoked[1..];
        Some(rv)
      }
      (Some(m), None) => {
        self.active = &self.active[1..];
        Some(&m.id)
      }
      (None, None) => None,
    }
  }
}

impl TrustStore {
  pub const DEFAULT_MAX_TRUST_STORE_FILE_BYTES: usize = DEFAULT_MAX_POSTCARD_BYTES;
  pub const DEFAULT_MAX_TRUST_STORE_DIR_FILES: usize = 256;
  pub const DEFAULT_MAX_TRUST_STORE_KEYS: usize = 1024;
  pub const DEFAULT_MAX_TRUST_STORE_REVOKED: usize = 4096;
  pub const DEFAULT_MAX_TRUST_STORE_DELEGATIONS: usize = 256;
  pub const DEFAULT_MAX_ROOT_SIGNATURES: usize = 64;

  fn validate_root_threshold(threshold: usize) -> Result<(), IntegrityError> {
    if threshold == 0 || threshold > Self::DEFAULT_MAX_ROOT_SIGNATURES {
      return Err(IntegrityError::PolicyViolation(format!("trust store root_threshold {threshold} must be within 1..={}", Self::DEFAULT_MAX_ROOT_SIGNATURES)));
    }
    Ok(())
  }
  #[must_use]
  pub const fn root_threshold(&self) -> usize {
    self.root_threshold
  }
  pub fn set_root_threshold(&mut self, threshold: usize) -> Result<(), IntegrityError> {
    Self::validate_root_threshold(threshold)?;
    self.root_threshold = threshold;
    Ok(())
  }
  pub fn with_root_threshold(mut self, threshold: usize) -> Result<Self, IntegrityError> {
    self.set_root_threshold(threshold)?;
    Ok(self)
  }

  pub fn new() -> Self {
    Self::default()
  }
  pub fn with_key(mut self, pk: MlDsa65PublicKey) -> Self {
    let _ = self.insert(pk);
    self
  }
  #[inline(always)]
  fn tag_id(&self, tag: u32) -> &Blake3Hash {
    if (tag & REVOKED_BIT) == 0 { &self.metas[(tag - 1) as usize].id } else { &self.revoked[(tag & !REVOKED_BIT) as usize] }
  }
  #[inline(always)]
  fn probe_slot(&self, id: &Blake3Hash) -> Option<(usize, u32)> {
    let len = self.index.len();
    if len == 0 {
      return None;
    }
    let mask = len - 1;
    let mut slot = hash_id(id) & mask;
    loop {
      let tag = self.index[slot];
      if tag == 0 {
        return None;
      }
      if self.tag_id(tag) == id {
        return Some((slot, tag));
      }
      slot = (slot + 1) & mask;
    }
  }
  #[inline(always)]
  fn probe_tag(&self, id: &Blake3Hash) -> Option<u32> {
    self.probe_slot(id).map(|(_, t)| t)
  }
  fn ensure_index_capacity(&mut self, additional: usize) {
    let needed = self.metas.len() + self.revoked.len() + additional;
    if needed * 2 <= self.index.len() {
      return;
    }
    let new_cap = (needed * 2).next_power_of_two().max(16);
    self.rebuild_index_with_cap(new_cap);
  }
  fn rebuild_index(&mut self) {
    let total = self.metas.len() + self.revoked.len();
    if total == 0 {
      self.index.clear();
      return;
    }
    let cap = (total * 2).next_power_of_two().max(16);
    self.rebuild_index_with_cap(cap);
  }
  fn rebuild_index_with_cap(&mut self, cap: usize) {
    self.index.clear();
    self.index.resize(cap, 0);
    for (i, m) in self.metas.iter().enumerate() {
      index_insert_slot(&mut self.index, &m.id, (i as u32) + 1);
    }
    for (i, id) in self.revoked.iter().enumerate() {
      index_insert_slot(&mut self.index, id, REVOKED_BIT | (i as u32));
    }
  }
  fn index_insert_unchecked(&mut self, id: &Blake3Hash, tag: u32) {
    index_insert_slot(&mut self.index, id, tag);
  }
  fn shift_active_tags(&mut self, from_idx: usize, inc: bool) {
    let thresh = (from_idx as u32) + 1;
    for t in &mut self.index {
      if (*t & REVOKED_BIT) == 0 && if inc { *t >= thresh } else { *t > thresh } {
        *t = if inc { *t + 1 } else { *t - 1 };
      }
    }
  }
  fn shift_revoked_tags_up(&mut self, from_idx: usize) {
    let thresh = REVOKED_BIT | (from_idx as u32);
    for t in &mut self.index {
      if (*t & REVOKED_BIT) != 0 && *t >= thresh {
        *t += 1;
      }
    }
  }
  fn index_remove_slot(&mut self, mut hole: usize) {
    let mask = self.index.len() - 1;
    let mut cur = (hole + 1) & mask;
    loop {
      let tag = self.index[cur];
      if tag == 0 {
        self.index[hole] = 0;
        return;
      }
      let home = hash_id(self.tag_id(tag)) & mask;
      if (hole.wrapping_sub(home) & mask) < (cur.wrapping_sub(home) & mask) {
        self.index[hole] = tag;
        hole = cur;
      }
      cur = (cur + 1) & mask;
    }
  }
  fn merge_sorted_revoked(a: &[Blake3Hash], b: &[Blake3Hash], limit: usize) -> Result<Vec<Blake3Hash>, IntegrityError> {
    let mut out = Vec::with_capacity((a.len() + b.len()).min(limit));
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
      let next = match (a.get(i), b.get(j)) {
        (Some(&x), Some(&y)) => match x.cmp(&y) {
          core::cmp::Ordering::Less => {
            i += 1;
            x
          }
          core::cmp::Ordering::Greater => {
            j += 1;
            y
          }
          core::cmp::Ordering::Equal => {
            i += 1;
            j += 1;
            x
          }
        },
        (Some(&x), None) => {
          i += 1;
          x
        }
        (None, Some(&y)) => {
          j += 1;
          y
        }
        (None, None) => break,
      };
      check_limit(out.len().saturating_add(1), limit, "trust store revocations")?;
      out.push(next);
    }
    Ok(out)
  }
  #[cfg(feature = "ledger")]
  pub fn key_ids_by_prefix(&self, prefix: [u8; 4]) -> impl Iterator<Item = &Blake3Hash> {
    let target = u32::from_be_bytes(prefix);
    let a_lo = self.metas.partition_point(|m| prefix_u32(&m.id) < target);
    let r_lo = self.revoked.partition_point(|id| prefix_u32(id) < target);
    PrefixMergeIter { prefix: target, active: &self.metas[a_lo..], revoked: &self.revoked[r_lo..] }
  }
  fn upsert_active(&mut self, id: Blake3Hash, pk: MlDsa65PublicKey, meta: KeyMeta, max_keys: Option<usize>) -> Result<(), IntegrityError> {
    let roles = meta.roles();
    validate_roles(&id, roles)?;
    if let Some((_, tag)) = self.probe_slot(&id) {
      if (tag & REVOKED_BIT) != 0 {
        return Err(IntegrityError::InvalidKey(format!("cannot insert revoked ML-DSA-65 key {id}")));
      }
      let ex = &mut self.metas[(tag - 1) as usize];
      let (w, r) = (intersect_windows(&id, ex.window(), meta.window())?, intersect_roles(&id, ex.roles(), roles)?);
      ex.set_window_and_roles(w, r);
      return Ok(());
    }
    if let Some(limit) = max_keys {
      check_limit(self.metas.len().saturating_add(1), limit, "trust store keys")?;
    }
    self.ensure_index_capacity(1);
    let pos = self.metas.partition_point(|m| m.id < id);
    let old_len = self.metas.len();
    self.metas.insert(pos, meta);
    self.keys.insert(pos, pk);
    if pos < old_len {
      self.shift_active_tags(pos, true);
    }
    self.index_insert_unchecked(&id, (pos as u32) + 1);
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
  fn scrub_key_metadata(&mut self, id: &Blake3Hash) {
    self.signer_names.remove(id);
    for delegation in &mut self.delegations {
      delegation.key_ids.retain(|k| k != id);
    }
    self.recompute_delegated_roles_mask();
  }
  pub fn remove(&mut self, id: &Blake3Hash) -> Option<MlDsa65PublicKey> {
    let (slot, tag) = self.probe_slot(id)?;
    if (tag & REVOKED_BIT) != 0 {
      return None;
    }
    let idx = (tag - 1) as usize;
    self.index_remove_slot(slot);
    let key = self.keys.remove(idx);
    self.metas.remove(idx);
    if idx < self.metas.len() {
      self.shift_active_tags(idx, false);
    }
    self.scrub_key_metadata(id);
    Some(key)
  }
  pub fn revoke(&mut self, id: Blake3Hash) -> bool {
    self.scrub_key_metadata(&id);
    if let Some((slot, tag)) = self.probe_slot(&id) {
      if (tag & REVOKED_BIT) != 0 {
        return false;
      }
      let idx = (tag - 1) as usize;
      let rev_pos = self.revoked.partition_point(|r| *r < id);
      self.keys.remove(idx);
      self.metas.remove(idx);
      self.revoked.insert(rev_pos, id);
      let (active_thresh, rev_thresh) = ((idx as u32) + 1, REVOKED_BIT | (rev_pos as u32));
      for t in &mut self.index {
        if (*t & REVOKED_BIT) != 0 {
          if *t >= rev_thresh {
            *t += 1;
          }
        } else if *t > active_thresh {
          *t -= 1;
        }
      }
      self.index[slot] = rev_thresh;
      return true;
    }
    self.ensure_index_capacity(1);
    let rev_pos = self.revoked.partition_point(|r| *r < id);
    let old_len = self.revoked.len();
    self.revoked.insert(rev_pos, id);
    if rev_pos < old_len {
      self.shift_revoked_tags_up(rev_pos);
    }
    self.index_insert_unchecked(&id, REVOKED_BIT | (rev_pos as u32));
    true
  }
  #[inline(always)]
  fn active_idx(&self, id: &Blake3Hash) -> Option<usize> {
    let tag = self.probe_tag(id)?;
    if (tag & REVOKED_BIT) == 0 { Some((tag - 1) as usize) } else { None }
  }
  #[inline]
  pub fn get(&self, id: &Blake3Hash) -> Option<&MlDsa65PublicKey> {
    self.active_idx(id).map(|i| &self.keys[i])
  }
  #[inline]
  pub fn validity_window(&self, id: &Blake3Hash) -> Option<ValidityWindow> {
    self.active_idx(id).map(|i| self.metas[i].window())
  }
  #[inline]
  pub fn roles(&self, id: &Blake3Hash) -> Option<KeyRoles> {
    self.active_idx(id).map(|i| self.metas[i].roles())
  }
  #[cold]
  #[inline(never)]
  fn slot_err(&self, id: &Blake3Hash, tag: Option<u32>, required: Option<KeyRoles>, now: Option<u64>) -> IntegrityError {
    match tag {
      Some(t) if (t & REVOKED_BIT) == 0 => {
        let m = &self.metas[(t - 1) as usize];
        if let Some(ts) = now {
          if ts < m.not_before {
            return IntegrityError::NotYetValid { key_id: *id, not_before: m.not_before, now: ts };
          } else if ts > m.expires_at {
            return IntegrityError::Expired { key_id: *id, expires_at: m.expires_at, now: ts };
          }
        }
        IntegrityError::UnauthorizedRole { key_id: *id, required: required.unwrap_or(KeyRoles::NONE), actual: m.roles() }
      }
      Some(_) => IntegrityError::RevokedKey(*id),
      None => IntegrityError::UntrustedKey(*id),
    }
  }
  #[inline(always)]
  fn resolve_slot(&self, id: &Blake3Hash, now: Option<u64>, required: Option<KeyRoles>) -> Result<&MlDsa65PublicKey, IntegrityError> {
    let tag = self.probe_tag(id);
    if let Some(t) = tag
      && (t & REVOKED_BIT) == 0
    {
      let i = (t - 1) as usize;
      let m = &self.metas[i];
      if m.is_valid_at(now) && required.is_none_or(|r| !r.is_empty() && m.roles.contains(r)) {
        return Ok(&self.keys[i]);
      }
    }
    Err(self.slot_err(id, tag, required, now))
  }
  #[inline]
  pub fn resolve_key(&self, id: &Blake3Hash) -> Result<&MlDsa65PublicKey, IntegrityError> {
    self.resolve_slot(id, None, None)
  }
  #[inline]
  pub fn resolve_key_at(&self, id: &Blake3Hash, now_unix_secs: u64) -> Result<&MlDsa65PublicKey, IntegrityError> {
    self.resolve_slot(id, Some(now_unix_secs), None)
  }
  fn recompute_delegated_roles_mask(&mut self) {
    self.delegated_roles_mask = self.delegations.iter().fold(0u8, |mask, d| mask | d.roles.bits());
  }
  fn rebuild_delegation_index(&mut self) {
    self.delegation_index.clear();
    self.delegation_index.reserve(self.delegations.len());
    for (idx, d) in self.delegations.iter().enumerate() {
      self.delegation_index.insert(d.name.clone(), idx);
    }
    self.delegation_matcher.rebuild(&self.delegations);
    self.recompute_delegated_roles_mask();
  }
  #[inline]
  pub(super) fn match_delegations_for_role(&self, normalized_path: &str, role_mask: u8) -> [u64; 4] {
    self.delegation_matcher.match_rules(&self.delegations, normalized_path, role_mask)
  }
  #[cfg(feature = "attestation")]
  #[inline]
  pub(crate) fn resolve_key_for_role_unchecked_path_at(&self, id: &Blake3Hash, required: KeyRoles, now_unix_secs: u64) -> Result<&MlDsa65PublicKey, IntegrityError> {
    self.resolve_slot(id, Some(now_unix_secs), Some(required))
  }
  #[inline]
  pub fn resolve_key_for_role_at(&self, id: &Blake3Hash, required: KeyRoles, now_unix_secs: u64) -> Result<&MlDsa65PublicKey, IntegrityError> {
    self.resolve_key_for_role_opt_path_at(id, required, None, now_unix_secs)
  }
  #[inline]
  pub fn resolve_key_for_role_and_path_at(&self, id: &Blake3Hash, required: KeyRoles, target_path: &str, now_unix_secs: u64) -> Result<&MlDsa65PublicKey, IntegrityError> {
    self.resolve_key_for_role_opt_path_at(id, required, Some(target_path), now_unix_secs)
  }
  #[inline]
  pub fn resolve_key_for_role_opt_path_at(&self, id: &Blake3Hash, required: KeyRoles, target_path: Option<&str>, now_unix_secs: u64) -> Result<&MlDsa65PublicKey, IntegrityError> {
    let pk = self.resolve_slot(id, Some(now_unix_secs), Some(required))?;
    if (self.delegated_roles_mask & required.bits()) == 0 {
      if let Some(path) = target_path {
        let _ = normalize_target_path(path)?;
      }
      return Ok(pk);
    }
    self.resolve_delegated_path(pk, id, required, target_path)
  }
  #[inline(never)]
  fn resolve_delegated_path<'a>(&self, pk: &'a MlDsa65PublicKey, id: &Blake3Hash, required: KeyRoles, target_path: Option<&str>) -> Result<&'a MlDsa65PublicKey, IntegrityError> {
    let Some(path) = target_path.filter(|p| !p.is_empty()) else {
      return Err(IntegrityError::UnauthorizedTargetPath { key_id: *id, role: required, target_path: String::new() });
    };
    let normalized = normalize_target_path(path)?;
    let req = required.bits();
    let has_delegation = self.delegated_roles_mask & req;
    let mut authorized: u8 = 0;
    let matched = self.delegation_matcher.match_rules(&self.delegations, &normalized, req);
    if let core::ops::ControlFlow::Break(res) = delegation::for_each_rule_bit(&matched, |rule_idx| {
      let rule = &self.delegations[rule_idx];
      let undecided = (rule.roles.bits() & req) & !authorized;
      if undecided == 0 {
        return core::ops::ControlFlow::Continue(());
      }
      if rule.authorizes_key(id) {
        authorized |= undecided;
        if authorized == has_delegation {
          return core::ops::ControlFlow::Break(Ok(pk));
        }
      } else if rule.terminating {
        return core::ops::ControlFlow::Break(Err(IntegrityError::UnauthorizedTargetPath { key_id: *id, role: required, target_path: normalized.as_ref().to_owned() }));
      }
      core::ops::ControlFlow::Continue(())
    }) {
      return res;
    }
    if (has_delegation & !authorized) != 0 {
      return Err(IntegrityError::UnauthorizedTargetPath { key_id: *id, role: required, target_path: normalized.into_owned() });
    }
    Ok(pk)
  }
  pub fn delegations(&self) -> &[PathDelegation] {
    &self.delegations
  }
  pub fn delegations_len(&self) -> usize {
    self.delegations.len()
  }
  #[inline]
  pub fn delegation(&self, name: &str) -> Option<&PathDelegation> {
    self.delegation_index.get(name).map(|&idx| &self.delegations[idx])
  }
  pub fn add_delegation(&mut self, mut delegation: PathDelegation) -> Result<(), IntegrityError> {
    delegation.normalize_and_validate()?;
    for id in &delegation.key_ids {
      if self.is_revoked(id) {
        return Err(IntegrityError::RevokedKey(*id));
      }
    }
    if let Some(&idx) = self.delegation_index.get(&delegation.name) {
      self.delegations[idx] = delegation;
      self.delegation_matcher.rebuild(&self.delegations);
      self.recompute_delegated_roles_mask();
      return Ok(());
    }
    check_limit(self.delegations.len().saturating_add(1), Self::DEFAULT_MAX_TRUST_STORE_DELEGATIONS, "trust store delegations")?;
    let idx = self.delegations.len();
    self.delegated_roles_mask |= delegation.roles.bits();
    self.delegation_index.insert(delegation.name.clone(), idx);
    self.delegations.push(delegation);
    self.delegation_matcher.rebuild(&self.delegations);
    Ok(())
  }
  pub fn remove_delegation(&mut self, name: &str) -> Option<PathDelegation> {
    let pos = self.delegation_index.remove(name)?;
    let removed = self.delegations.remove(pos);
    self.rebuild_delegation_index();
    Some(removed)
  }
  pub fn clear_delegations(&mut self) {
    self.delegations.clear();
    self.delegation_index.clear();
    self.delegation_matcher = DelegationIndex::default();
    self.delegated_roles_mask = 0;
  }
  #[inline]
  pub fn contains(&self, id: &Blake3Hash) -> bool {
    self.active_idx(id).is_some()
  }
  #[inline]
  pub fn is_revoked(&self, id: &Blake3Hash) -> bool {
    self.probe_tag(id).is_some_and(|t| (t & REVOKED_BIT) != 0)
  }
  pub fn len(&self) -> usize {
    self.metas.len()
  }
  pub fn is_empty(&self) -> bool {
    self.metas.is_empty()
  }
  pub fn revoked_len(&self) -> usize {
    self.revoked.len()
  }
  pub fn version(&self) -> u64 {
    self.version
  }
  pub fn keys(&self) -> impl Iterator<Item = (&Blake3Hash, &MlDsa65PublicKey)> {
    self.metas.iter().zip(&self.keys).map(|(m, k)| (&m.id, k))
  }
  pub fn entries(&self) -> impl Iterator<Item = (&Blake3Hash, &MlDsa65PublicKey, ValidityWindow)> {
    self.metas.iter().zip(&self.keys).map(|(m, k)| (&m.id, k, m.window()))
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
    (!self.is_revoked(&id)).then_some(()).ok_or_else(|| IntegrityError::InvalidKey(format!("cannot insert revoked ML-DSA-65 key {id}")))?;
    validate_window(&id, not_before, expires_at)?;
    self.upsert_active(id, pk, KeyMeta::new(id, not_before, expires_at, roles), Some(Self::DEFAULT_MAX_TRUST_STORE_KEYS))?;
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
  pub fn insert_c2sp_vkey(&mut self, vkey: &str) -> Result<Blake3Hash, IntegrityError> {
    self.insert_c2sp_vkey_with_window(vkey, None, None)
  }
  pub fn insert_c2sp_vkey_with_window(&mut self, vkey: &str, not_before: Option<u64>, expires_at: Option<u64>) -> Result<Blake3Hash, IntegrityError> {
    let (signer_name, key_type, pk) = MlDsa65PublicKey::from_c2sp_vkey(vkey)?;
    self.insert_with_window_roles_and_signer_name(pk, not_before, expires_at, key_type.role(), signer_name)
  }
  pub fn export_c2sp_vkey(&self, id: &Blake3Hash, key_type: C2spKeyType) -> Result<String, IntegrityError> {
    let pk = self.resolve_key(id)?;
    let required = key_type.role();
    let actual = self.roles(id).unwrap_or(KeyRoles::NONE);
    actual.contains(required).then_some(()).ok_or_else(|| IntegrityError::InvalidKey(format!("ML-DSA-65 key {id} lacks required role {required} for C2SP vkey export (has {actual})")))?;
    let signer_name = self.signer_name(id).ok_or_else(|| IntegrityError::InvalidKey(format!("ML-DSA-65 key {id} has no bound C2SP signer name")))?;
    pk.to_c2sp_vkey(signer_name, key_type)
  }
  pub fn try_extend_from(&mut self, other: Self) -> Result<(), IntegrityError> {
    let next_revoked = Self::merge_sorted_revoked(&self.revoked, &other.revoked, Self::DEFAULT_MAX_TRUST_STORE_REVOKED)?;
    let cap = (self.metas.len() + other.metas.len()).min(Self::DEFAULT_MAX_TRUST_STORE_KEYS);
    let (mut next_metas, mut next_keys) = (Vec::with_capacity(cap), Vec::with_capacity(cap));
    let (mut si, mut oi, mut ri) = (0, 0, 0);
    let mut is_rev = |id: &Blake3Hash| {
      while ri < next_revoked.len() && next_revoked[ri] < *id {
        ri += 1;
      }
      ri < next_revoked.len() && next_revoked[ri] == *id
    };
    while si < self.metas.len() || oi < other.metas.len() {
      let ord = match (self.metas.get(si), other.metas.get(oi)) {
        (Some(a), Some(b)) => a.id.cmp(&b.id),
        (Some(_), None) => core::cmp::Ordering::Less,
        (None, Some(_)) => core::cmp::Ordering::Greater,
        (None, None) => break,
      };
      let (meta, key) = match ord {
        core::cmp::Ordering::Less => {
          let idx = si;
          si += 1;
          let a = &self.metas[idx];
          if is_rev(&a.id) {
            continue;
          }
          (a.clone(), self.keys[idx].clone())
        }
        core::cmp::Ordering::Greater => {
          let idx = oi;
          oi += 1;
          let b = &other.metas[idx];
          if is_rev(&b.id) {
            continue;
          }
          validate_roles(&b.id, b.roles())?;
          (b.clone(), other.keys[idx].clone())
        }
        core::cmp::Ordering::Equal => {
          let (s_idx, o_idx) = (si, oi);
          si += 1;
          oi += 1;
          let (a, b) = (&self.metas[s_idx], &other.metas[o_idx]);
          if is_rev(&a.id) {
            continue;
          }
          let (w, r) = (intersect_windows(&a.id, a.window(), b.window())?, intersect_roles(&a.id, a.roles(), b.roles())?);
          if let (Some(sn_a), Some(sn_b)) = (self.signer_names.get(&a.id), other.signer_names.get(&a.id))
            && sn_a != sn_b
          {
            return Err(IntegrityError::InvalidKey(format!("conflicting signer names for ML-DSA-65 key {}: {sn_a:?} vs {sn_b:?}", a.id)));
          }
          let mut merged = a.clone();
          merged.set_window_and_roles(w, r);
          (merged, self.keys[s_idx].clone())
        }
      };
      check_limit(next_metas.len().saturating_add(1), Self::DEFAULT_MAX_TRUST_STORE_KEYS, "trust store keys")?;
      next_metas.push(meta);
      next_keys.push(key);
    }
    let mut next_delegations = self.delegations.clone();
    for d in &mut next_delegations {
      d.prune_revoked_keys(&next_revoked);
    }
    for mut d in other.delegations {
      d.normalize_and_validate()?;
      d.prune_revoked_keys(&next_revoked);
      if let Some(existing) = next_delegations.iter().find(|ex| ex.name == d.name) {
        if *existing != d {
          return Err(IntegrityError::PolicyViolation(format!("conflicting path delegation {:?}", d.name)));
        }
      } else {
        check_limit(next_delegations.len().saturating_add(1), Self::DEFAULT_MAX_TRUST_STORE_DELEGATIONS, "trust store delegations")?;
        next_delegations.push(d);
      }
    }
    self.revoked = next_revoked;
    self.metas = next_metas;
    self.keys = next_keys;
    self.rebuild_index();
    self.signer_names.retain(|id, _| self.revoked.binary_search(id).is_err());
    for (id, name) in other.signer_names {
      if self.contains(&id) {
        self.signer_names.entry(id).or_insert(name);
      }
    }
    self.delegations = next_delegations;
    self.rebuild_delegation_index();
    self.version = self.version.max(other.version);
    self.root_threshold = self.root_threshold.max(other.root_threshold);
    Ok(())
  }
  fn from_wire(
    wire_keys: Vec<MlDsa65PublicKey>, mut revoked: Vec<Blake3Hash>, windows: Vec<ValidityWindow>, (version, root_threshold): (u64, usize), roles: Vec<u8>,
    wire_signer_names: Vec<(Blake3Hash, String)>, wire_delegations: Vec<PathDelegation>,
  ) -> Result<Self, IntegrityError> {
    Self::validate_root_threshold(root_threshold)?;
    let klen = wire_keys.len();
    (windows.len() == klen).then_some(()).ok_or_else(|| ser_err(format!("trust store validity windows count ({}) does not match key count ({klen})", windows.len())))?;
    (roles.len() == klen).then_some(()).ok_or_else(|| ser_err(format!("trust store key roles count ({}) does not match key count ({klen})", roles.len())))?;
    check_limit(wire_signer_names.len(), Self::DEFAULT_MAX_TRUST_STORE_KEYS, "trust store signer names")?;
    check_limit(wire_delegations.len(), Self::DEFAULT_MAX_TRUST_STORE_DELEGATIONS, "trust store delegations")?;
    if !revoked.windows(2).all(|w| w[0] < w[1]) {
      revoked.sort_unstable();
      revoked.dedup();
    }
    let mut store = Self { metas: Vec::with_capacity(klen), keys: Vec::with_capacity(klen), revoked, version, root_threshold, ..Self::default() };
    for ((key, (nb, exp)), rb) in wire_keys.into_iter().zip(windows).zip(roles) {
      let kr = parse_non_empty_roles(rb, "trust store key")?;
      let id = key.key_id();
      validate_window(&id, nb, exp)?;
      if store.revoked.binary_search(&id).is_ok() {
        continue;
      }
      let meta = KeyMeta::new(id, nb, exp, kr);
      if store.metas.last().is_none_or(|last| last.id < id) {
        store.metas.push(meta);
        store.keys.push(key);
      } else {
        match store.metas.binary_search_by_key(&id, |m| m.id) {
          Ok(idx) => {
            let ex = &mut store.metas[idx];
            let (w, r) = (intersect_windows(&id, ex.window(), meta.window())?, intersect_roles(&id, ex.roles(), kr)?);
            ex.set_window_and_roles(w, r);
          }
          Err(pos) => {
            store.metas.insert(pos, meta);
            store.keys.insert(pos, key);
          }
        }
      }
    }
    store.rebuild_index();
    let mut prev_id: Option<Blake3Hash> = None;
    for (id, name) in wire_signer_names {
      check_strictly_sorted(&mut prev_id, id, |kind, cur| format!("{kind} trust store signer name entry for ML-DSA-65 key {cur}"))?;
      validate_c2sp_signer_name(&name)?;
      match store.probe_tag(&id) {
        Some(t) if (t & REVOKED_BIT) == 0 => _ = store.signer_names.insert(id, name),
        slot => return Err(ser_err(format!("trust store signer name bound to {} ML-DSA-65 key {id}", if slot.is_some() { "revoked" } else { "unknown" }))),
      }
    }
    let mut seen_delegations = FxHashSet::default();
    for delegation in &wire_delegations {
      delegation.validate_canonical()?;
      if !seen_delegations.insert(delegation.name.as_str()) {
        return Err(ser_err(format!("duplicate trust store path delegation {:?}", delegation.name)));
      }
      for id in &delegation.key_ids {
        if store.revoked.binary_search(id).is_ok() {
          return Err(ser_err(format!("trust store path delegation {:?} references revoked ML-DSA-65 key {id}", delegation.name)));
        }
      }
    }
    store.delegations = wire_delegations;
    store.rebuild_delegation_index();
    Ok(store)
  }
  fn check_limits(&self) -> Result<(), IntegrityError> {
    Self::validate_root_threshold(self.root_threshold)?;
    check_limit(self.metas.len(), Self::DEFAULT_MAX_TRUST_STORE_KEYS, "trust store keys")?;
    check_limit(self.revoked.len(), Self::DEFAULT_MAX_TRUST_STORE_REVOKED, "trust store revocations")?;
    check_limit(self.signer_names.len(), Self::DEFAULT_MAX_TRUST_STORE_KEYS, "trust store signer names")?;
    check_limit(self.delegations.len(), Self::DEFAULT_MAX_TRUST_STORE_DELEGATIONS, "trust store delegations")?;
    for delegation in &self.delegations {
      delegation.validate_canonical()?;
    }
    Ok(())
  }
  pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
    self.check_limits()?;
    let mut buf = Vec::with_capacity(
      (self.metas.len() * (ML_DSA_65_PUBLIC_KEY_LEN + 8) + self.revoked.len() * 32 + self.signer_names.len() * 48 + self.delegations.len() * 96 + 32).min(DEFAULT_MAX_POSTCARD_BYTES),
    );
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
}
