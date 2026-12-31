//! Transport-agnostic stateful C2SP `tlog-witness` engine and pluggable state stores.

use crate::checkpoint::{LedgerCheckpoint, VerifyPolicy, WitnessCosignature, decode_b64_hash, parse_canonical_u64, validate_c2sp_origin};
use crate::codec::{DEFAULT_MAX_POSTCARD_BYTES, is_lowercase_hex};
use crate::error::{IntegrityError, check_digest, check_limit, ser_err};
use crate::fxhash::FxHashMap;
use crate::hash::{BLAKE3_HASH_LEN, Blake3Hash, blake3_hash};
use crate::merkle::{MAX_MERKLE_PROOF_LEN, MerkleConsistencyProof, merkle_empty_root, verify_consistency};
#[cfg(not(target_arch = "wasm32"))]
use crate::pqc::current_unix_secs;
use crate::pqc::{C2spKeyType, MlDsa65PublicKey, MlDsa65SecretKey};
use crate::trust_store::{TrustStore, validate_c2sp_signer_name};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::sync::{Arc, PoisonError, RwLock};

pub const TLOG_SIZE_CONTENT_TYPE: &str = "text/x.tlog.size";
pub const TEXT_PLAIN_CONTENT_TYPE: &str = "text/plain; charset=utf-8";
pub const WITNESS_NO_CACHE_CONTROL: &str = "no-cache";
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
    let old_str = lines.next().and_then(|l| l.strip_prefix(ADD_CHECKPOINT_OLD_PREFIX)).ok_or_else(|| ser_err("C2SP add-checkpoint request must start with 'old <size>'"))?;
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
    self.proof_hashes.iter().for_each(|h| (BASE64_STANDARD.encode_string(h.as_bytes(), &mut out), out.push('\n')).0);
    let _ = write!(out, "\n{note}");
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
  pub head_hash: Blake3Hash,
}
impl Default for WitnessOriginState {
  fn default() -> Self {
    Self::empty()
  }
}
impl WitnessOriginState {
  pub const fn empty() -> Self {
    Self { tree_size: 0, merkle_root: merkle_empty_root(), head_hash: Blake3Hash::ZERO }
  }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessAdvanceOutcome {
  Advanced,
  Conflict { current: WitnessOriginState },
}
#[derive(Debug, Clone, PartialEq, Eq)]
struct WitnessRecord {
  state: WitnessOriginState,
  checkpoint_note: Option<String>,
}
pub trait WitnessStateStore: Send + Sync {
  fn load_origin(&self, origin: &str) -> Result<Option<WitnessOriginState>, IntegrityError>;
  fn advance_origin(&self, origin: &str, expected: WitnessOriginState, next: WitnessOriginState) -> Result<WitnessAdvanceOutcome, IntegrityError>;
  fn load_checkpoint(&self, _origin: &str) -> Result<Option<String>, IntegrityError> {
    Ok(None)
  }
  fn advance_origin_with_checkpoint(&self, origin: &str, expected: WitnessOriginState, next: WitnessOriginState, _checkpoint_note: &str) -> Result<WitnessAdvanceOutcome, IntegrityError> {
    self.advance_origin(origin, expected, next)
  }
}
impl<S: WitnessStateStore + ?Sized> WitnessStateStore for Arc<S> {
  fn load_origin(&self, origin: &str) -> Result<Option<WitnessOriginState>, IntegrityError> {
    (**self).load_origin(origin)
  }
  fn advance_origin(&self, origin: &str, expected: WitnessOriginState, next: WitnessOriginState) -> Result<WitnessAdvanceOutcome, IntegrityError> {
    (**self).advance_origin(origin, expected, next)
  }
  fn load_checkpoint(&self, origin: &str) -> Result<Option<String>, IntegrityError> {
    (**self).load_checkpoint(origin)
  }
  fn advance_origin_with_checkpoint(&self, origin: &str, expected: WitnessOriginState, next: WitnessOriginState, checkpoint_note: &str) -> Result<WitnessAdvanceOutcome, IntegrityError> {
    (**self).advance_origin_with_checkpoint(origin, expected, next, checkpoint_note)
  }
}
fn check_monotonic_advance(expected: WitnessOriginState, next: WitnessOriginState) -> Result<(), IntegrityError> {
  (next.tree_size >= expected.tree_size).then_some(()).ok_or(IntegrityError::SequenceMismatch { index: 0, expected: expected.tree_size, actual: next.tree_size })?;
  if next.tree_size == 0 {
    check_digest("witness origin empty merkle root", merkle_empty_root(), next.merkle_root)?;
    check_digest("witness origin empty head hash", Blake3Hash::ZERO, next.head_hash)?;
  }
  if next.tree_size == expected.tree_size {
    check_digest("witness origin merkle root", expected.merkle_root, next.merkle_root)?;
    check_digest("witness origin head hash", expected.head_hash, next.head_hash)?;
  }
  Ok(())
}
#[derive(Debug, Default)]
pub struct MemoryWitnessStore {
  inner: RwLock<FxHashMap<String, WitnessRecord>>,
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
  fn advance_inner(&self, origin: &str, expected: WitnessOriginState, next: WitnessOriginState, checkpoint_note: Option<&str>) -> Result<WitnessAdvanceOutcome, IntegrityError> {
    check_monotonic_advance(expected, next)?;
    if let Some(note) = checkpoint_note {
      check_limit(note.len(), DEFAULT_MAX_POSTCARD_BYTES, "witness checkpoint note bytes")?;
    }
    let mut map = self.inner.write().unwrap_or_else(PoisonError::into_inner);
    let existing_state = map.get(origin).map(|r| r.state);
    let current = existing_state.unwrap_or_else(WitnessOriginState::empty);
    if current != expected {
      return Ok(WitnessAdvanceOutcome::Conflict { current });
    }
    match checkpoint_note {
      Some(note) => {
        map.insert(origin.to_owned(), WitnessRecord { state: next, checkpoint_note: Some(note.to_owned()) });
      }
      None => {
        if existing_state != Some(next) {
          map.insert(origin.to_owned(), WitnessRecord { state: next, checkpoint_note: None });
        }
      }
    }
    Ok(WitnessAdvanceOutcome::Advanced)
  }
}
impl WitnessStateStore for MemoryWitnessStore {
  fn load_origin(&self, origin: &str) -> Result<Option<WitnessOriginState>, IntegrityError> {
    Ok(self.inner.read().unwrap_or_else(PoisonError::into_inner).get(origin).map(|r| r.state))
  }
  fn advance_origin(&self, origin: &str, expected: WitnessOriginState, next: WitnessOriginState) -> Result<WitnessAdvanceOutcome, IntegrityError> {
    self.advance_inner(origin, expected, next, None)
  }
  fn load_checkpoint(&self, origin: &str) -> Result<Option<String>, IntegrityError> {
    Ok(self.inner.read().unwrap_or_else(PoisonError::into_inner).get(origin).and_then(|r| r.checkpoint_note.clone()))
  }
  fn advance_origin_with_checkpoint(&self, origin: &str, expected: WitnessOriginState, next: WitnessOriginState, checkpoint_note: &str) -> Result<WitnessAdvanceOutcome, IntegrityError> {
    self.advance_inner(origin, expected, next, Some(checkpoint_note))
  }
}
#[cfg(not(target_arch = "wasm32"))]
mod posix {
  use super::{WitnessAdvanceOutcome, WitnessOriginState, WitnessRecord, WitnessStateStore, check_monotonic_advance};
  use crate::codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, decode_postcard_prefix_with_limits, decode_postcard_with_limits, encode_postcard_into_bounded};
  use crate::error::{IntegrityError, map_decode_err, map_encode_bounded_err};
  use crate::fxhash::fx_hash_str;
  use crate::hash::blake3_hash;
  use crate::posix::PosixRoot;
  use serde::Serialize;
  use std::path::{Path, PathBuf};

  const ORIGIN_STATE_PREFIX_MAX_BYTES: usize = 128;

  #[derive(Serialize)]
  struct WitnessRecordRef<'a> {
    state: WitnessOriginState,
    checkpoint_note: Option<&'a str>,
  }

  fn origin_file(origin: &str, ext: &str) -> PathBuf {
    PathBuf::from(format!("{}.{ext}", blake3_hash(origin.as_bytes()).to_hex()))
  }
  #[derive(Debug)]
  pub struct PosixWitnessStore {
    root: PosixRoot,
  }
  impl PosixWitnessStore {
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, IntegrityError> {
      Ok(Self { root: PosixRoot::open(root.into(), "witness")? })
    }
    pub fn root(&self) -> &Path {
      self.root.path()
    }
    pub fn origin_path(&self, origin: &str) -> PathBuf {
      self.root().join(origin_file(origin, "state"))
    }
    fn read_origin_state_file(&self, rel: &Path) -> Result<Option<WitnessOriginState>, IntegrityError> {
      let Some((buf, len)) = self.root.read_prefix::<ORIGIN_STATE_PREFIX_MAX_BYTES>(rel)? else { return Ok(None) };
      let (state, _) =
        decode_postcard_prefix_with_limits::<WitnessOriginState>(&buf[..len], DEFAULT_MAX_POSTCARD_DEPTH).map_err(|e| map_decode_err(e, "witness origin state bytes", "witness origin state"))?;
      Ok(Some(state))
    }
    fn read_record_file(&self, rel: &Path) -> Result<Option<WitnessRecord>, IntegrityError> {
      let Some(bytes) = self.root.read_file(rel, DEFAULT_MAX_POSTCARD_BYTES, "witness origin state bytes")? else { return Ok(None) };
      let (state, rem) =
        decode_postcard_prefix_with_limits::<WitnessOriginState>(&bytes, DEFAULT_MAX_POSTCARD_DEPTH).map_err(|e| map_decode_err(e, "witness origin state bytes", "witness origin state"))?;
      let checkpoint_note = if rem.is_empty() {
        None
      } else {
        decode_postcard_with_limits::<Option<String>>(rem, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH)
          .map_err(|e| map_decode_err(e, "witness origin state bytes", "witness origin record"))?
      };
      Ok(Some(WitnessRecord { state, checkpoint_note }))
    }
    fn write_record_file(&self, rel: &Path, state: WitnessOriginState, checkpoint_note: Option<&str>) -> Result<(), IntegrityError> {
      let record = WitnessRecordRef { state, checkpoint_note };
      let mut encoded = Vec::with_capacity((ORIGIN_STATE_PREFIX_MAX_BYTES + checkpoint_note.map_or(0, str::len)).min(DEFAULT_MAX_POSTCARD_BYTES));
      encode_postcard_into_bounded(&record, &mut encoded, DEFAULT_MAX_POSTCARD_BYTES).map_err(|e| map_encode_bounded_err(&record, e, "witness origin state bytes"))?;
      self.root.write_atomic_synced(rel, &encoded)
    }
    fn advance_inner(&self, origin: &str, expected: WitnessOriginState, next: WitnessOriginState, checkpoint_note: Option<&str>) -> Result<WitnessAdvanceOutcome, IntegrityError> {
      check_monotonic_advance(expected, next)?;
      let hex = blake3_hash(origin.as_bytes()).to_hex();
      let (rel, lock_rel) = (PathBuf::from(format!("{hex}.state")), PathBuf::from(format!("{hex}.lock")));
      let (_guard, _file_lock) = (self.root.lock_stripe(fx_hash_str(origin)), self.root.lock_exclusive(&lock_rel)?);
      let existing_state = self.read_origin_state_file(&rel)?;
      let current = existing_state.unwrap_or_else(WitnessOriginState::empty);
      let true = current == expected else { return Ok(WitnessAdvanceOutcome::Conflict { current }) };
      if checkpoint_note.is_some() || existing_state != Some(next) {
        self.write_record_file(&rel, next, checkpoint_note)?;
      }
      Ok(WitnessAdvanceOutcome::Advanced)
    }
  }
  impl WitnessStateStore for PosixWitnessStore {
    fn load_origin(&self, origin: &str) -> Result<Option<WitnessOriginState>, IntegrityError> {
      self.read_origin_state_file(&origin_file(origin, "state"))
    }
    fn advance_origin(&self, origin: &str, expected: WitnessOriginState, next: WitnessOriginState) -> Result<WitnessAdvanceOutcome, IntegrityError> {
      self.advance_inner(origin, expected, next, None)
    }
    fn load_checkpoint(&self, origin: &str) -> Result<Option<String>, IntegrityError> {
      Ok(self.read_record_file(&origin_file(origin, "state"))?.and_then(|r| r.checkpoint_note))
    }
    fn advance_origin_with_checkpoint(&self, origin: &str, expected: WitnessOriginState, next: WitnessOriginState, checkpoint_note: &str) -> Result<WitnessAdvanceOutcome, IntegrityError> {
      self.advance_inner(origin, expected, next, Some(checkpoint_note))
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
  pub fn from_c2sp_vkey(vkey: &str) -> Result<Self, IntegrityError> {
    let (signer_name, key_type, pk) = MlDsa65PublicKey::from_c2sp_vkey(vkey)?;
    if key_type != C2spKeyType::Checkpoint {
      return Err(IntegrityError::InvalidKey(format!("C2SP witness verifier key cannot configure a log origin (expected type 0x{:02x}, got 0x{:02x})", C2spKeyType::Checkpoint as u8, key_type as u8)));
    }
    Self::with_public_key(signer_name.clone(), pk)?.with_signer_name(signer_name)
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
    };
    let p = p.with_origin(&self.origin).at(now_unix_secs);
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GetCheckpointResponse {
  Checkpoint { body: String },
  BadRequest { message: String },
  NotFound { message: String },
}
impl GetCheckpointResponse {
  pub const fn status_code(&self) -> u16 {
    match self {
      Self::Checkpoint { .. } => 200,
      Self::BadRequest { .. } => 400,
      Self::NotFound { .. } => 404,
    }
  }
  pub const fn content_type(&self) -> &'static str {
    TEXT_PLAIN_CONTENT_TYPE
  }
  pub const fn cache_control(&self) -> &'static str {
    WITNESS_NO_CACHE_CONTROL
  }
  pub fn body(&self) -> String {
    match self {
      Self::Checkpoint { body } => body.clone(),
      Self::BadRequest { message } | Self::NotFound { message } => format!("{message}\n"),
    }
  }
  pub fn body_bytes(&self) -> Vec<u8> {
    self.body().into_bytes()
  }
  pub fn into_body_bytes(self) -> Vec<u8> {
    match self {
      Self::Checkpoint { body } => body.into_bytes(),
      Self::BadRequest { message } | Self::NotFound { message } => format!("{message}\n").into_bytes(),
    }
  }
}
fn validate_monitor_prefix(prefix: &str) -> Result<&str, IntegrityError> {
  let trimmed = prefix.trim_matches('/');
  let invalid =
    prefix.contains("//") || (!trimmed.is_empty() && (trimmed.bytes().any(|b| matches!(b, b'\\' | b':' | 0 | b'?' | b'#')) || trimmed.split('/').any(|s| s.is_empty() || s == "." || s == "..")));
  (!invalid).then_some(trimmed).ok_or_else(|| ser_err(format!("invalid C2SP tlog-witness monitor prefix: {prefix:?}")))
}
fn parse_get_checkpoint_path(prefix: &str, path: &str) -> Result<Blake3Hash, IntegrityError> {
  let trimmed_prefix = validate_monitor_prefix(prefix)?;
  let rel = path.strip_prefix('/').unwrap_or(path);
  let rest = if trimmed_prefix.is_empty() {
    rel
  } else {
    rel.strip_prefix(trimmed_prefix).and_then(|s| s.strip_prefix('/')).ok_or_else(|| ser_err(format!("checkpoint request path missing configured prefix: {path:?}")))?
  };
  let (hash_hex, tail) = rest.split_once('/').ok_or_else(|| ser_err(format!("invalid C2SP tlog-witness monitor path: {path:?}")))?;
  (tail == "checkpoint").then_some(()).ok_or_else(|| ser_err(format!("invalid C2SP tlog-witness monitor path: {path:?}")))?;
  (hash_hex.len() == BLAKE3_HASH_LEN * 2 && is_lowercase_hex(hash_hex)).then_some(()).ok_or_else(|| ser_err(format!("invalid C2SP tlog-witness origin hash: {hash_hex:?}")))?;
  Blake3Hash::from_hex(hash_hex)
}
pub struct TlogWitness<S: WitnessStateStore> {
  secret_key: MlDsa65SecretKey,
  signer_name: String,
  logs: FxHashMap<String, WitnessLogConfig>,
  origins_by_hash: FxHashMap<Blake3Hash, String>,
  store: S,
  deterministic: bool,
}
impl<S: WitnessStateStore> TlogWitness<S> {
  pub fn new(secret_key: MlDsa65SecretKey, signer_name: impl Into<String>, logs: FxHashMap<String, WitnessLogConfig>, store: S) -> Result<Self, IntegrityError> {
    let signer_name = signer_name.into();
    validate_c2sp_signer_name(&signer_name)?;
    let mut origins_by_hash = FxHashMap::with_capacity_and_hasher(logs.len(), Default::default());
    for (origin, cfg) in &logs {
      validate_c2sp_origin(origin)?;
      (cfg.origin == *origin).then_some(()).ok_or_else(|| IntegrityError::OriginMismatch { expected: origin.clone(), actual: cfg.origin.clone() })?;
      cfg.signer_name.as_deref().map_or(Ok(()), validate_c2sp_signer_name)?;
      origins_by_hash.insert(blake3_hash(origin.as_bytes()), origin.clone());
    }
    Ok(Self { secret_key, signer_name, logs, origins_by_hash, store, deterministic: false })
  }
  pub fn from_logs(secret_key: MlDsa65SecretKey, signer_name: impl Into<String>, logs: impl IntoIterator<Item = WitnessLogConfig>, store: S) -> Result<Self, IntegrityError> {
    let map = logs.into_iter().try_fold(FxHashMap::default(), |mut map, cfg| {
      (!map.contains_key(&cfg.origin)).then_some(()).ok_or_else(|| ser_err(format!("duplicate witness log origin: {:?}", cfg.origin)))?;
      map.insert(cfg.origin.clone(), cfg);
      Ok(map)
    })?;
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
  pub fn get_checkpoint(&self, origin: &str) -> Result<Option<String>, IntegrityError> {
    if !self.logs.contains_key(origin) {
      return Ok(None);
    }
    self.store.load_checkpoint(origin)
  }
  pub fn handle_get_checkpoint(&self, path: &str) -> Result<GetCheckpointResponse, IntegrityError> {
    self.handle_get_checkpoint_with_prefix("", path)
  }
  pub fn handle_get_checkpoint_with_prefix(&self, prefix: &str, path: &str) -> Result<GetCheckpointResponse, IntegrityError> {
    let origin_hash = match parse_get_checkpoint_path(prefix, path) {
      Ok(hash) => hash,
      Err(e) => return Ok(GetCheckpointResponse::BadRequest { message: e.to_string() }),
    };
    let Some(origin) = self.origins_by_hash.get(&origin_hash) else {
      return Ok(GetCheckpointResponse::NotFound { message: format!("unknown log origin hash: {origin_hash}") });
    };
    let Some(body) = self.store.load_checkpoint(origin)? else {
      return Ok(GetCheckpointResponse::NotFound { message: format!("no cosigned checkpoint for origin: {origin}") });
    };
    Ok(GetCheckpointResponse::Checkpoint { body })
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn handle_add_checkpoint(&self, body: &str) -> Result<AddCheckpointResponse, IntegrityError> {
    self.handle_add_checkpoint_at(body, current_unix_secs("TlogWitness::handle_add_checkpoint_at")?)
  }
  pub fn handle_add_checkpoint_at(&self, body: &str, now_unix_secs: u64) -> Result<AddCheckpointResponse, IntegrityError> {
    use AddCheckpointResponse as R;
    let mut req = match AddCheckpointRequest::parse(body) {
      Ok(r) => r,
      Err(e) => return Ok(R::BadRequest { message: e.to_string() }),
    };
    let Some(log_cfg) = self.logs.get(&req.checkpoint.origin) else { return Ok(R::UnknownLog { origin: req.checkpoint.origin }) };
    req.checkpoint.clear_cosignatures();
    if let Err(e) = req.checkpoint.verify_and_normalize(&log_cfg.verify_policy(now_unix_secs)) {
      return Ok(R::Forbidden { message: e.to_string() });
    }
    let stored = self.store.load_origin(&req.checkpoint.origin)?.unwrap_or_else(WitnessOriginState::empty);
    let true = req.old_size == stored.tree_size else { return Ok(R::Conflict { known_size: stored.tree_size }) };
    let true = req.checkpoint.entry_count >= stored.tree_size else {
      return Ok(R::Unprocessable { message: format!("checkpoint tree size {} is smaller than stored tree size {}", req.checkpoint.entry_count, stored.tree_size) });
    };
    if let Err(e) = verify_consistency(&req.consistency_proof(), &stored.merkle_root, &req.checkpoint.merkle_root) {
      return Ok(R::Unprocessable { message: e.to_string() });
    }
    if req.checkpoint.entry_count == stored.tree_size && req.checkpoint.head_hash != stored.head_hash {
      return Ok(R::Unprocessable { message: format!("checkpoint head hash {} does not match stored head hash {} at tree size {}", req.checkpoint.head_hash, stored.head_hash, stored.tree_size) });
    }
    let checkpoint_body = req.checkpoint.to_c2sp_body()?;
    let cosignature = WitnessCosignature::sign_body_with(&self.secret_key, &self.signer_name, now_unix_secs, &checkpoint_body, self.deterministic)?;
    let signature_line = cosignature.to_c2sp_signature_line()?;
    let log_signer_name = log_cfg.signer_name.as_deref().unwrap_or(&log_cfg.origin);
    let checkpoint_note = req.checkpoint.to_c2sp_note_with_body_and_cosig_line(&checkpoint_body, log_signer_name, &signature_line)?;
    let next = WitnessOriginState { tree_size: req.checkpoint.entry_count, merkle_root: req.checkpoint.merkle_root, head_hash: req.checkpoint.head_hash };
    if let WitnessAdvanceOutcome::Conflict { current } = self.store.advance_origin_with_checkpoint(&req.checkpoint.origin, stored, next, &checkpoint_note)? {
      return Ok(R::Conflict { known_size: current.tree_size });
    }
    Ok(R::Cosigned { signature_line, cosignature })
  }
}
