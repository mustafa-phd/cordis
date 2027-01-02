mod delegations;
mod seeds;
mod snapshot;
mod state;
mod targets;
mod timestamp;

use crate::error::{IntegrityError, check_bounded_str, ser_err};
use crate::hash::StackBlake3Hasher;

pub use delegations::{DEFAULT_MAX_DELEGATION_DEPTH, DEFAULT_MAX_DELEGATIONS_VISITED, DelegatedRole, MAX_DELEGATION_DEPTH, TargetsDelegations};
pub use snapshot::{SignedSnapshotMeta, SnapshotEntry, SnapshotMeta, VerifiedSnapshot};
pub use state::TufMetadataState;
pub use targets::{SignedTargetsMeta, TargetEntry, TargetsMeta, TargetsSignature, TufTargetsVerifier, VerifiedTargets};
pub use timestamp::{SignedTimestampMeta, TimestampMeta};

pub const TUF_TIMESTAMP_VERSION: u16 = 1;
pub const TUF_SNAPSHOT_VERSION: u16 = 1;
pub const TUF_TARGETS_VERSION: u16 = 1;
pub const TUF_TARGETS_ROLE: &str = "targets";

pub(super) const TUF_TIMESTAMP_CONTEXT: &[u8] = b"cordis:integrity:tuf-timestamp:v1";
pub(super) const TUF_TIMESTAMP_DOMAIN: &[u8] = b"cordis:integrity:tuf-timestamp:v1\0";
pub(super) const TUF_SNAPSHOT_CONTEXT: &[u8] = b"cordis:integrity:tuf-snapshot:v1";
pub(super) const TUF_SNAPSHOT_DOMAIN: &[u8] = b"cordis:integrity:tuf-snapshot:v1\0";
pub(super) const TUF_TARGETS_CONTEXT: &[u8] = b"cordis:integrity:tuf-targets:v1";
pub(super) const TUF_TARGETS_DOMAIN: &[u8] = b"cordis:integrity:tuf-targets:v1\0";
pub(super) const TUF_TIMESTAMP_LABEL: &str = "TUF timestamp metadata";
pub(super) const TUF_SNAPSHOT_LABEL: &str = "TUF snapshot metadata";
pub(super) const TUF_TARGETS_LABEL: &str = "TUF targets metadata";
pub(super) const TUF_STATE_LABEL: &str = "TUF metadata state";

pub(super) fn validate_target_role(role: &str) -> Result<(), IntegrityError> {
  check_bounded_str(role.len(), SnapshotEntry::MAX_TARGET_ROLE_BYTES, "TUF snapshot target role bytes", Some("TUF snapshot target role cannot be empty"))?;
  (!role.chars().any(char::is_control)).then_some(()).ok_or_else(|| ser_err(format!("TUF snapshot target role must not contain control characters: {role:?}")))
}

pub(super) fn validate_positive_version(version: u64, label: &str) -> Result<(), IntegrityError> {
  (version >= 1).then_some(()).ok_or_else(|| ser_err(format!("{label} version must be >= 1")))
}

pub(super) fn check_u64_len(expected: u64, actual: usize, kind: &'static str, label_prefix: &str, name: &str) -> Result<(), IntegrityError> {
  let actual_u64 = actual as u64;
  if actual_u64 != expected {
    return Err(match usize::try_from(expected) {
      Ok(exp) => IntegrityError::InvalidLength { kind, expected: exp, actual },
      Err(_) => IntegrityError::PolicyViolation(format!("{label_prefix} {name:?} length mismatch: expected {expected} bytes, got {actual_u64}")),
    });
  }
  Ok(())
}

#[inline]
pub(super) fn hash_opt_bytes<const N: usize>(h: &mut StackBlake3Hasher<N>, bytes: Option<&[u8]>) {
  match bytes {
    Some(b) => {
      h.update(&[1]);
      h.update(b);
    }
    None => h.update(&[0]),
  }
}
