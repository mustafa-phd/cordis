//! Transport-agnostic stateful C2SP `tlog-witness` engine and pluggable state stores.

use crate::checkpoint::{LedgerCheckpoint, VerifyPolicy, WitnessCosignature, decode_b64_hash, parse_canonical_u64, validate_c2sp_origin, validate_c2sp_signer_name};
use crate::codec::DEFAULT_MAX_POSTCARD_BYTES;
use crate::error::{IntegrityError, check_limit, ser_err};
use crate::fxhash::FxHashMap;
use crate::hash::Blake3Hash;
use crate::merkle::{MAX_MERKLE_PROOF_LEN, MerkleConsistencyProof, merkle_empty_root, verify_consistency};
#[cfg(not(target_arch = "wasm32"))]
use crate::pqc::current_unix_secs;
use crate::pqc::{MlDsa65PublicKey, MlDsa65SecretKey};
use crate::trust_store::TrustStore;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::sync::{Arc, PoisonError, RwLock};

pub const TLOG_SIZE_CONTENT_TYPE: &str = "text/x.tlog.size";
pub const TEXT_PLAIN_CONTENT_TYPE: &str = "text/plain; charset=utf-8";
const ADD_CHECKPOINT_OLD_PREFIX: &str = "old ";
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddCheckpointRequest {
  pub old_size: u64,
  pub proof_hashes: Vec<Blake3Hash>,
  pub checkpoint: LedgerCheckpoint,
}
impl AddCheckpointRequest {
  pub fn new(old_size: u64, proof_hashes: Vec<Blake3Hash>, checkpoint: LedgerCheckpoint) -> Result<Self, IntegrityError> {
    check_limit(proof_hashes.len(), MAX_MERKLE_PROOF_LEN, "merkle consistency proof hashes")?;
    Ok(Self { old_size, proof_hashes, checkpoint })
  }
  pub fn parse(text: &str) -> Result<Self, IntegrityError> {
    check_limit(text.len(), DEFAULT_MAX_POSTCARD_BYTES, "C2SP add-checkpoint request bytes")?;
    (!text.as_bytes().contains(&b'\r')).then_some(()).ok_or_else(|| ser_err("C2SP add-checkpoint request must use LF line endings"))?;
    let (header, note) = text.split_once("\n\n").ok_or_else(|| ser_err("C2SP add-checkpoint request missing blank-line separator"))?;
    let mut lines = header.split('\n');
    let old_str = lines
      .next()
      .ok_or_else(|| ser_err("C2SP add-checkpoint request missing old size line"))?
      .strip_prefix(ADD_CHECKPOINT_OLD_PREFIX)
      .ok_or_else(|| ser_err("C2SP add-checkpoint request must start with 'old <size>'"))?;
    let (old_size, mut proof_hashes) = (parse_canonical_u64(old_str, "old tree size")?, Vec::new());
    for line in lines {
      (!line.is_empty()).then_some(()).ok_or_else(|| ser_err("C2SP add-checkpoint request must not contain empty lines in proof block"))?;
      check_limit(proof_hashes.len() + 1, MAX_MERKLE_PROOF_LEN, "merkle consistency proof hashes")?;
      proof_hashes.push(decode_b64_hash(line, "C2SP consistency proof hash")?);
    }
    Ok(Self { old_size, proof_hashes, checkpoint: LedgerCheckpoint::from_c2sp_note(note)? })
  }
  pub fn format(&self, signer_name: &str) -> Result<String, IntegrityError> {
    check_limit(self.proof_hashes.len(), MAX_MERKLE_PROOF_LEN, "merkle consistency proof hashes")?;
    let note = self.checkpoint.to_c2sp_note(signer_name)?;
    let mut out = String::with_capacity(28 + self.proof_hashes.len() * 45 + note.len());
    let _ = writeln!(out, "{ADD_CHECKPOINT_OLD_PREFIX}{}", self.old_size);
    self.proof_hashes.iter().for_each(|h| {
      BASE64_STANDARD.encode_string(h.as_bytes(), &mut out);
      out.push('\n');
    });
    out.push('\n');
    out.push_str(&note);
    check_limit(out.len(), DEFAULT_MAX_POSTCARD_BYTES, "C2SP add-checkpoint request bytes")?;
    Ok(out)
  }
  pub fn consistency_proof(&self) -> MerkleConsistencyProof {
    MerkleConsistencyProof { old_size: self.old_size, new_size: self.checkpoint.entry_count, hashes: self.proof_hashes.clone() }
  }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessOriginState {
  pub tree_size: u64,
  pub merkle_root: Blake3Hash,
}
impl Default for WitnessOriginState {
  fn default() -> Self {
    Self::empty()
  }
}
impl WitnessOriginState {
  pub const fn empty() -> Self {
    Self { tree_size: 0, merkle_root: merkle_empty_root() }
  }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessAdvanceOutcome {
  Advanced,
  Conflict { current: WitnessOriginState },
}
pub trait WitnessStateStore: Send + Sync {
  fn load_origin(&self, origin: &str) -> Result<Option<WitnessOriginState>, IntegrityError>;
  fn advance_origin(&self, origin: &str, expected: WitnessOriginState, next: WitnessOriginState) -> Result<WitnessAdvanceOutcome, IntegrityError>;
}
impl<S: WitnessStateStore + ?Sized> WitnessStateStore for Arc<S> {
  fn load_origin(&self, origin: &str) -> Result<Option<WitnessOriginState>, IntegrityError> {
    (**self).load_origin(origin)
  }
  fn advance_origin(&self, origin: &str, expected: WitnessOriginState, next: WitnessOriginState) -> Result<WitnessAdvanceOutcome, IntegrityError> {
    (**self).advance_origin(origin, expected, next)
  }
}
fn check_monotonic_advance(expected: WitnessOriginState, next: WitnessOriginState) -> Result<(), IntegrityError> {
  (next.tree_size >= expected.tree_size).then_some(()).ok_or(IntegrityError::SequenceMismatch { index: 0, expected: expected.tree_size, actual: next.tree_size })
}
#[derive(Debug, Default)]
pub struct MemoryWitnessStore {
  inner: RwLock<FxHashMap<String, WitnessOriginState>>,
}
impl Clone for MemoryWitnessStore {
  fn clone(&self) -> Self {
    Self { inner: RwLock::new(self.inner.read().unwrap_or_else(PoisonError::into_inner).clone()) }
  }
}
impl MemoryWitnessStore {
  pub fn new() -> Self {
    Self::default()
  }
}
impl WitnessStateStore for MemoryWitnessStore {
  fn load_origin(&self, origin: &str) -> Result<Option<WitnessOriginState>, IntegrityError> {
    Ok(self.inner.read().unwrap_or_else(PoisonError::into_inner).get(origin).copied())
  }
  fn advance_origin(&self, origin: &str, expected: WitnessOriginState, next: WitnessOriginState) -> Result<WitnessAdvanceOutcome, IntegrityError> {
    check_monotonic_advance(expected, next)?;
    let mut map = self.inner.write().unwrap_or_else(PoisonError::into_inner);
    let current = map.get(origin).copied().unwrap_or_else(WitnessOriginState::empty);
    if current != expected {
      return Ok(WitnessAdvanceOutcome::Conflict { current });
    }
    map.insert(origin.to_owned(), next);
    Ok(WitnessAdvanceOutcome::Advanced)
  }
}
#[cfg(not(target_arch = "wasm32"))]
mod posix {
  use super::{WitnessAdvanceOutcome, WitnessOriginState, WitnessStateStore, check_monotonic_advance};
  use crate::codec::{decode_postcard_bounded, encode_postcard_bounded};
  use crate::error::{IntegrityError, map_decode_err, map_encode_bounded_err};
  use crate::fxhash::fx_hash_str;
  use crate::hash::blake3_hash;
  use crate::posix as store_posix;
  use cap_std::fs::Dir as CapDir;
  use std::path::{Path, PathBuf};
  use std::sync::PoisonError;

  const MAX_WITNESS_STATE_BYTES: usize = 256;
  const STORE_KIND: &str = "witness";
  fn origin_file(origin: &str, ext: &str) -> PathBuf {
    PathBuf::from(format!("{}.{ext}", blake3_hash(origin.as_bytes()).to_hex()))
  }
  #[derive(Debug)]
  pub struct PosixWitnessStore {
    root: PathBuf,
    root_dir: CapDir,
    stripes: store_posix::WriteLockStripes,
  }
  impl PosixWitnessStore {
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, IntegrityError> {
      let root = root.into();
      Ok(Self { root_dir: store_posix::open_root_dir(&root)?, root, stripes: store_posix::new_write_lock_stripes() })
    }
    pub fn root(&self) -> &Path {
      &self.root
    }
    pub fn origin_path(&self, origin: &str) -> PathBuf {
      self.root.join(origin_file(origin, "state"))
    }
    fn read_state_file(&self, rel: &Path) -> Result<Option<WitnessOriginState>, IntegrityError> {
      let Some(bytes) = store_posix::read_file_nofollow_bounded(&self.root, &self.root_dir, rel, MAX_WITNESS_STATE_BYTES, "witness origin state bytes", STORE_KIND)? else { return Ok(None) };
      Ok(Some(decode_postcard_bounded(&bytes).map_err(|e| map_decode_err(e, "witness origin state bytes", "witness origin state"))?))
    }
  }
  impl WitnessStateStore for PosixWitnessStore {
    fn load_origin(&self, origin: &str) -> Result<Option<WitnessOriginState>, IntegrityError> {
      self.read_state_file(&origin_file(origin, "state"))
    }
    fn advance_origin(&self, origin: &str, expected: WitnessOriginState, next: WitnessOriginState) -> Result<WitnessAdvanceOutcome, IntegrityError> {
      check_monotonic_advance(expected, next)?;
      let hex = blake3_hash(origin.as_bytes()).to_hex();
      let (rel, lock_rel) = (PathBuf::from(format!("{hex}.state")), PathBuf::from(format!("{hex}.lock")));
      let _guard = self.stripes[store_posix::stripe_index(fx_hash_str(origin))].lock().unwrap_or_else(PoisonError::into_inner);
      let _file_lock = store_posix::lock_exclusive_nofollow(&self.root, &self.root_dir, &lock_rel, STORE_KIND)?;
      let existing = self.read_state_file(&rel)?;
      let current = existing.unwrap_or_else(WitnessOriginState::empty);
      if current != expected {
        return Ok(WitnessAdvanceOutcome::Conflict { current });
      }
      if existing != Some(next) {
        let bytes = encode_postcard_bounded(&next, MAX_WITNESS_STATE_BYTES).map_err(|e| map_encode_bounded_err(&next, e, "witness origin state bytes"))?;
        store_posix::write_file_atomic_synced(&self.root, &self.root_dir, &rel, &bytes, STORE_KIND)?;
      }
      Ok(WitnessAdvanceOutcome::Advanced)
    }
  }
}
#[cfg(not(target_arch = "wasm32"))]
pub use posix::PosixWitnessStore;

#[derive(Debug, Clone)]
pub enum WitnessLogKey {
  PublicKey(MlDsa65PublicKey),
  TrustStore(Arc<TrustStore>),
}
#[derive(Debug, Clone)]
pub struct WitnessLogConfig {
  pub origin: String,
  pub signer_name: Option<String>,
  pub key: WitnessLogKey,
}
impl WitnessLogConfig {
  fn new(origin: impl Into<String>, key: WitnessLogKey) -> Result<Self, IntegrityError> {
    let origin = origin.into();
    validate_c2sp_origin(&origin)?;
    Ok(Self { origin, signer_name: None, key })
  }
  pub fn with_public_key(origin: impl Into<String>, pk: MlDsa65PublicKey) -> Result<Self, IntegrityError> {
    Self::new(origin, WitnessLogKey::PublicKey(pk))
  }
  pub fn with_trust_store(origin: impl Into<String>, store: Arc<TrustStore>) -> Result<Self, IntegrityError> {
    Self::new(origin, WitnessLogKey::TrustStore(store))
  }
  pub fn with_signer_name(mut self, signer_name: impl Into<String>) -> Result<Self, IntegrityError> {
    let signer_name = signer_name.into();
    validate_c2sp_signer_name(&signer_name)?;
    self.signer_name = Some(signer_name);
    Ok(self)
  }
  pub fn verify_policy(&self, now_unix_secs: u64) -> VerifyPolicy<'_> {
    let p = match &self.key {
      WitnessLogKey::PublicKey(pk) => VerifyPolicy::with_public_key(pk),
      WitnessLogKey::TrustStore(s) => VerifyPolicy::with_trust_store(s.as_ref()),
    }
    .with_origin(&self.origin)
    .at(now_unix_secs);
    self.signer_name.as_deref().map_or(p, |n| p.with_signer_name(n))
  }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddCheckpointResponse {
  Cosigned { cosignature: WitnessCosignature, signature_line: String },
  BadRequest { message: String },
  Forbidden { message: String },
  UnknownLog { origin: String },
  Conflict { known_size: u64 },
  Unprocessable { message: String },
}
impl AddCheckpointResponse {
  pub const fn status_code(&self) -> u16 {
    match self {
      Self::Cosigned { .. } => 200,
      Self::BadRequest { .. } => 400,
      Self::Forbidden { .. } => 403,
      Self::UnknownLog { .. } => 404,
      Self::Conflict { .. } => 409,
      Self::Unprocessable { .. } => 422,
    }
  }
  pub const fn content_type(&self) -> &'static str {
    if matches!(self, Self::Conflict { .. }) { TLOG_SIZE_CONTENT_TYPE } else { TEXT_PLAIN_CONTENT_TYPE }
  }
  pub fn body(&self) -> String {
    match self {
      Self::Cosigned { signature_line, .. } => signature_line.clone(),
      Self::Conflict { known_size } => format!("{known_size}\n"),
      Self::BadRequest { message } | Self::Forbidden { message } | Self::Unprocessable { message } => format!("{message}\n"),
      Self::UnknownLog { origin } => format!("unknown log origin: {origin}\n"),
    }
  }
  pub fn body_bytes(&self) -> Vec<u8> {
    self.body().into_bytes()
  }
}
pub struct TlogWitness<S: WitnessStateStore> {
  secret_key: MlDsa65SecretKey,
  signer_name: String,
  logs: FxHashMap<String, WitnessLogConfig>,
  store: S,
  deterministic: bool,
}
impl<S: WitnessStateStore> TlogWitness<S> {
  pub fn new(secret_key: MlDsa65SecretKey, signer_name: impl Into<String>, logs: FxHashMap<String, WitnessLogConfig>, store: S) -> Result<Self, IntegrityError> {
    let signer_name = signer_name.into();
    validate_c2sp_signer_name(&signer_name)?;
    for (origin, cfg) in &logs {
      validate_c2sp_origin(origin)?;
      (cfg.origin == *origin).then_some(()).ok_or_else(|| IntegrityError::OriginMismatch { expected: origin.clone(), actual: cfg.origin.clone() })?;
      cfg.signer_name.as_deref().map_or(Ok(()), validate_c2sp_signer_name)?;
    }
    Ok(Self { secret_key, signer_name, logs, store, deterministic: false })
  }
  pub fn from_logs(secret_key: MlDsa65SecretKey, signer_name: impl Into<String>, logs: impl IntoIterator<Item = WitnessLogConfig>, store: S) -> Result<Self, IntegrityError> {
    let mut map = FxHashMap::default();
    for cfg in logs {
      validate_c2sp_origin(&cfg.origin)?;
      (!map.contains_key(&cfg.origin)).then_some(()).ok_or_else(|| ser_err(format!("duplicate witness log origin: {:?}", cfg.origin)))?;
      map.insert(cfg.origin.clone(), cfg);
    }
    Self::new(secret_key, signer_name, map, store)
  }
  pub const fn with_deterministic_signing(mut self, deterministic: bool) -> Self {
    self.deterministic = deterministic;
    self
  }
  pub fn signer_name(&self) -> &str {
    &self.signer_name
  }
  pub fn store(&self) -> &S {
    &self.store
  }
  pub fn logs(&self) -> &FxHashMap<String, WitnessLogConfig> {
    &self.logs
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn handle_add_checkpoint(&self, body: &str) -> Result<AddCheckpointResponse, IntegrityError> {
    self.handle_add_checkpoint_at(body, current_unix_secs("TlogWitness::handle_add_checkpoint_at")?)
  }
  pub fn handle_add_checkpoint_at(&self, body: &str, now_unix_secs: u64) -> Result<AddCheckpointResponse, IntegrityError> {
    let mut req = match AddCheckpointRequest::parse(body) {
      Ok(req) => req,
      Err(err) => return Ok(AddCheckpointResponse::BadRequest { message: err.to_string() }),
    };
    let Some(log_cfg) = self.logs.get(&req.checkpoint.origin) else { return Ok(AddCheckpointResponse::UnknownLog { origin: req.checkpoint.origin }) };
    if let Err(err) = req.checkpoint.verify_and_normalize(&log_cfg.verify_policy(now_unix_secs)) {
      return Ok(AddCheckpointResponse::Forbidden { message: err.to_string() });
    }
    let stored = self.store.load_origin(&req.checkpoint.origin)?.unwrap_or_else(WitnessOriginState::empty);
    if req.old_size != stored.tree_size {
      return Ok(AddCheckpointResponse::Conflict { known_size: stored.tree_size });
    }
    if req.checkpoint.entry_count < stored.tree_size {
      return Ok(AddCheckpointResponse::Unprocessable { message: format!("checkpoint tree size {} is smaller than stored tree size {}", req.checkpoint.entry_count, stored.tree_size) });
    }
    if let Err(err) = verify_consistency(&req.consistency_proof(), &stored.merkle_root, &req.checkpoint.merkle_root) {
      return Ok(AddCheckpointResponse::Unprocessable { message: err.to_string() });
    }
    let next = WitnessOriginState { tree_size: req.checkpoint.entry_count, merkle_root: req.checkpoint.merkle_root };
    if let WitnessAdvanceOutcome::Conflict { current } = self.store.advance_origin(&req.checkpoint.origin, stored, next)? {
      return Ok(AddCheckpointResponse::Conflict { known_size: current.tree_size });
    }
    let cosignature = WitnessCosignature::sign_with(&self.secret_key, &self.signer_name, now_unix_secs, &req.checkpoint, self.deterministic)?;
    Ok(AddCheckpointResponse::Cosigned { signature_line: cosignature.to_c2sp_signature_line()?, cosignature })
  }
}
