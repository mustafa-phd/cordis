//! Transport-agnostic stateful C2SP `tlog-witness` engine and pluggable state stores.

use std::fmt::Write as _;
use std::sync::{Arc, PoisonError, RwLock};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::{Deserialize, Serialize};

use crate::checkpoint::{LedgerCheckpoint, VerifyPolicy, WitnessCosignature, parse_canonical_u64, validate_c2sp_origin, validate_c2sp_signer_name};
use crate::codec::DEFAULT_MAX_POSTCARD_BYTES;
use crate::error::{IntegrityError, ser_err};
use crate::fxhash::FxHashMap;
use crate::hash::Blake3Hash;
use crate::merkle::{MAX_MERKLE_PROOF_LEN, MerkleConsistencyProof, merkle_empty_root, verify_consistency};
#[cfg(not(target_arch = "wasm32"))]
use crate::pqc::current_unix_secs;
use crate::pqc::{MlDsa65PublicKey, MlDsa65SecretKey};
use crate::trust_store::TrustStore;

pub const TLOG_SIZE_CONTENT_TYPE: &str = "text/x.tlog.size";
pub const TEXT_PLAIN_CONTENT_TYPE: &str = "text/plain; charset=utf-8";
const ADD_CHECKPOINT_OLD_PREFIX: &str = "old ";

/// Parsed C2SP `tlog-witness` `add-checkpoint` request payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddCheckpointRequest {
  pub old_size: u64,
  pub proof_hashes: Vec<Blake3Hash>,
  pub checkpoint: LedgerCheckpoint,
}

impl AddCheckpointRequest {
  pub fn new(old_size: u64, proof_hashes: Vec<Blake3Hash>, checkpoint: LedgerCheckpoint) -> Result<Self, IntegrityError> {
    if proof_hashes.len() > MAX_MERKLE_PROOF_LEN {
      return Err(IntegrityError::LimitExceeded { kind: "merkle consistency proof hashes", limit: MAX_MERKLE_PROOF_LEN, actual: proof_hashes.len() });
    }
    Ok(Self { old_size, proof_hashes, checkpoint })
  }

  /// Parses a C2SP `tlog-witness` `add-checkpoint` request body without regex.
  pub fn parse(text: &str) -> Result<Self, IntegrityError> {
    if text.len() > DEFAULT_MAX_POSTCARD_BYTES {
      return Err(IntegrityError::LimitExceeded { kind: "C2SP add-checkpoint request bytes", limit: DEFAULT_MAX_POSTCARD_BYTES, actual: text.len() });
    }
    if text.as_bytes().contains(&b'\r') {
      return Err(ser_err("C2SP add-checkpoint request must use LF line endings"));
    }
    let (header, note) = text.split_once("\n\n").ok_or_else(|| ser_err("C2SP add-checkpoint request missing blank-line separator"))?;
    let mut lines = header.split('\n');
    let old_line = lines.next().ok_or_else(|| ser_err("C2SP add-checkpoint request missing old size line"))?;
    let old_str = old_line.strip_prefix(ADD_CHECKPOINT_OLD_PREFIX).ok_or_else(|| ser_err("C2SP add-checkpoint request must start with 'old <size>'"))?;
    let old_size = parse_canonical_u64(old_str, "old tree size")?;

    let mut proof_hashes = Vec::new();
    for line in lines {
      if line.is_empty() {
        return Err(ser_err("C2SP add-checkpoint request must not contain empty lines in proof block"));
      }
      if proof_hashes.len() >= MAX_MERKLE_PROOF_LEN {
        return Err(IntegrityError::LimitExceeded { kind: "merkle consistency proof hashes", limit: MAX_MERKLE_PROOF_LEN, actual: proof_hashes.len() + 1 });
      }
      let decoded = BASE64_STANDARD.decode(line).map_err(|e| ser_err(format!("invalid C2SP consistency proof hash base64: {e}")))?;
      proof_hashes.push(Blake3Hash::try_from_slice(&decoded)?);
    }

    let checkpoint = LedgerCheckpoint::from_c2sp_note(note)?;
    Ok(Self { old_size, proof_hashes, checkpoint })
  }

  /// Formats this request into the canonical C2SP `tlog-witness` `add-checkpoint` wire payload.
  pub fn format(&self, signer_name: &str) -> Result<String, IntegrityError> {
    if self.proof_hashes.len() > MAX_MERKLE_PROOF_LEN {
      return Err(IntegrityError::LimitExceeded { kind: "merkle consistency proof hashes", limit: MAX_MERKLE_PROOF_LEN, actual: self.proof_hashes.len() });
    }
    let note = self.checkpoint.to_c2sp_note(signer_name)?;
    let mut out = String::with_capacity(28 + self.proof_hashes.len() * 45 + note.len());
    let _ = writeln!(out, "{ADD_CHECKPOINT_OLD_PREFIX}{}", self.old_size);
    for hash in &self.proof_hashes {
      let _ = writeln!(out, "{}", BASE64_STANDARD.encode(hash.as_bytes()));
    }
    out.push('\n');
    out.push_str(&note);
    if out.len() > DEFAULT_MAX_POSTCARD_BYTES {
      return Err(IntegrityError::LimitExceeded { kind: "C2SP add-checkpoint request bytes", limit: DEFAULT_MAX_POSTCARD_BYTES, actual: out.len() });
    }
    Ok(out)
  }

  /// Builds the RFC 9162 consistency proof structure implied by this request.
  pub fn consistency_proof(&self) -> MerkleConsistencyProof {
    MerkleConsistencyProof { old_size: self.old_size, new_size: self.checkpoint.entry_count, hashes: self.proof_hashes.clone() }
  }
}

/// Persisted per-origin tree head tracked by a stateful C2SP `tlog-witness`.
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
  #[inline]
  pub const fn empty() -> Self {
    Self { tree_size: 0, merkle_root: merkle_empty_root() }
  }
}

/// Result of an atomic compare-and-swap update in [`WitnessStateStore::advance_origin`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessAdvanceOutcome {
  Advanced,
  Conflict { current: WitnessOriginState },
}

/// Pluggable per-origin state store for stateful C2SP `tlog-witness` deployments.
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

#[inline]
fn check_monotonic_advance(expected: WitnessOriginState, next: WitnessOriginState) -> Result<(), IntegrityError> {
  if next.tree_size < expected.tree_size {
    return Err(IntegrityError::SequenceMismatch { index: 0, expected: expected.tree_size, actual: next.tree_size });
  }
  Ok(())
}

/// In-memory O(1) [`WitnessStateStore`] backed by `RwLock<FxHashMap<String, WitnessOriginState>>`.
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
  use std::fs;
  use std::io::{ErrorKind, Read as _, Write as _};
  use std::path::{Path, PathBuf};
  use std::sync::atomic::{AtomicU64, Ordering};
  use std::sync::{Mutex, PoisonError};

  use cap_std::ambient_authority;
  #[cfg(any(unix, windows))]
  use cap_std::fs::OpenOptionsExt as _;
  use cap_std::fs::{Dir as CapDir, OpenOptions as CapOpenOptions};

  use super::{WitnessAdvanceOutcome, WitnessOriginState, WitnessStateStore, check_monotonic_advance};
  use crate::codec::{decode_postcard_bounded, encode_postcard_bounded};
  use crate::error::{IntegrityError, map_decode_err, map_encode_bounded_err};
  use crate::fxhash::fx_hash_str;
  use crate::hash::blake3_hash;

  const WRITE_LOCK_STRIPES: usize = 64;
  const MAX_WITNESS_STATE_BYTES: usize = 256;
  const WITNESS_STATE_LABEL: &str = "witness origin state";
  static POSIX_WITNESS_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

  #[cfg(all(any(target_os = "linux", target_os = "android"), any(target_arch = "aarch64", target_arch = "arm")))]
  const O_NOFOLLOW_FLAG: i32 = 0x10000;
  #[cfg(all(any(target_os = "linux", target_os = "android"), not(any(target_arch = "aarch64", target_arch = "arm"))))]
  const O_NOFOLLOW_FLAG: i32 = 0x20000;
  #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "dragonfly", target_os = "openbsd", target_os = "netbsd"))]
  const O_NOFOLLOW_FLAG: i32 = 0x0100;
  #[cfg(windows)]
  const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

  #[inline]
  fn stripe_for(origin: &str) -> usize {
    (fx_hash_str(origin) as usize) & (WRITE_LOCK_STRIPES - 1)
  }

  fn io_err(path: &Path, err: std::io::Error) -> IntegrityError {
    IntegrityError::Io { path: path.display().to_string(), message: err.to_string() }
  }

  fn apply_nofollow(opts: &mut CapOpenOptions) {
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "dragonfly", target_os = "openbsd", target_os = "netbsd"))]
    {
      opts.custom_flags(O_NOFOLLOW_FLAG);
    }
    #[cfg(windows)]
    {
      opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
  }

  fn read_nofollow_opts() -> CapOpenOptions {
    let mut opts = CapOpenOptions::new();
    opts.read(true);
    apply_nofollow(&mut opts);
    opts
  }

  fn create_new_nofollow_opts() -> CapOpenOptions {
    let mut opts = CapOpenOptions::new();
    opts.write(true).create_new(true);
    apply_nofollow(&mut opts);
    opts
  }

  fn origin_rel_name(origin: &str) -> PathBuf {
    let hex = blake3_hash(origin.as_bytes()).to_hex();
    PathBuf::from(format!("{hex}.state"))
  }

  /// Durable POSIX filesystem [`WitnessStateStore`] using `cap-std` confinement,
  /// striped per-origin mutexes, `O_NOFOLLOW`, `sync_all`, and atomic temp-file renames.
  #[derive(Debug)]
  pub struct PosixWitnessStore {
    root: PathBuf,
    root_dir: CapDir,
    stripes: Box<[Mutex<()>; WRITE_LOCK_STRIPES]>,
  }

  impl PosixWitnessStore {
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, IntegrityError> {
      let root = root.into();
      fs::create_dir_all(&root).map_err(|e| io_err(&root, e))?;
      let root_dir = CapDir::open_ambient_dir(&root, ambient_authority()).map_err(|e| io_err(&root, e))?;
      let stripes = Box::new(std::array::from_fn(|_| Mutex::new(())));
      Ok(Self { root, root_dir, stripes })
    }

    pub fn root(&self) -> &Path {
      &self.root
    }

    pub fn origin_path(&self, origin: &str) -> PathBuf {
      self.root.join(origin_rel_name(origin))
    }

    fn rel_io_err(&self, rel: &Path, err: std::io::Error) -> IntegrityError {
      io_err(&self.root.join(rel), err)
    }

    fn reject_symlink_target(&self, rel: &Path) -> Result<(), IntegrityError> {
      match self.root_dir.symlink_metadata(rel) {
        Ok(meta) if meta.file_type().is_symlink() => Err(IntegrityError::Io { path: self.root.join(rel).display().to_string(), message: "refusing to traverse symlink inside witness store".into() }),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(self.rel_io_err(rel, e)),
      }
    }

    fn read_state_file(&self, rel: &Path) -> Result<Option<WitnessOriginState>, IntegrityError> {
      self.reject_symlink_target(rel)?;
      let file = match self.root_dir.open_with(rel, &read_nofollow_opts()) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(self.rel_io_err(rel, e)),
      };
      let mut bytes = Vec::new();
      file.take((MAX_WITNESS_STATE_BYTES + 1) as u64).read_to_end(&mut bytes).map_err(|e| self.rel_io_err(rel, e))?;
      if bytes.len() > MAX_WITNESS_STATE_BYTES {
        return Err(IntegrityError::LimitExceeded { kind: "witness origin state bytes", limit: MAX_WITNESS_STATE_BYTES, actual: bytes.len() });
      }
      let state = decode_postcard_bounded(&bytes).map_err(|e| map_decode_err(e, "witness origin state bytes", WITNESS_STATE_LABEL))?;
      Ok(Some(state))
    }

    fn stage_temp_file(&self, target_rel: &Path, bytes: &[u8]) -> Result<PathBuf, IntegrityError> {
      const MAX_TEMP_RETRIES: usize = 64;
      let pid = std::process::id();
      let opts = create_new_nofollow_opts();
      for attempt in 0..MAX_TEMP_RETRIES {
        let tmp = PathBuf::from(format!(".tmp.{pid}.{}", POSIX_WITNESS_TEMP_SEQ.fetch_add(1, Ordering::Relaxed)));
        let mut file = match self.root_dir.open_with(&tmp, &opts) {
          Ok(f) => f,
          Err(err) if err.kind() == ErrorKind::AlreadyExists && attempt + 1 < MAX_TEMP_RETRIES => continue,
          Err(err) => return Err(self.rel_io_err(&tmp, err)),
        };
        if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
          drop(file);
          let _ = self.root_dir.remove_file(&tmp);
          return Err(self.rel_io_err(&tmp, err));
        }
        return Ok(tmp);
      }
      Err(IntegrityError::Io { path: self.root.join(target_rel).display().to_string(), message: "failed to allocate unique temporary witness state file".into() })
    }

    fn sync_dir(&self) -> Result<(), IntegrityError> {
      #[cfg(unix)]
      {
        self.root_dir.open_with(Path::new("."), &read_nofollow_opts()).and_then(|f| f.sync_all()).map_err(|e| io_err(&self.root, e))?;
      }
      Ok(())
    }
  }

  impl WitnessStateStore for PosixWitnessStore {
    fn load_origin(&self, origin: &str) -> Result<Option<WitnessOriginState>, IntegrityError> {
      self.read_state_file(&origin_rel_name(origin))
    }

    fn advance_origin(&self, origin: &str, expected: WitnessOriginState, next: WitnessOriginState) -> Result<WitnessAdvanceOutcome, IntegrityError> {
      check_monotonic_advance(expected, next)?;
      let rel = origin_rel_name(origin);
      let _guard = self.stripes[stripe_for(origin)].lock().unwrap_or_else(PoisonError::into_inner);
      let existing = self.read_state_file(&rel)?;
      let current = existing.unwrap_or_else(WitnessOriginState::empty);
      if current != expected {
        return Ok(WitnessAdvanceOutcome::Conflict { current });
      }
      if existing == Some(next) {
        return Ok(WitnessAdvanceOutcome::Advanced);
      }
      let bytes = encode_postcard_bounded(&next, MAX_WITNESS_STATE_BYTES).map_err(|e| map_encode_bounded_err(&next, e, "witness origin state bytes"))?;
      let tmp = self.stage_temp_file(&rel, &bytes)?;
      if let Err(err) = self.reject_symlink_target(&rel) {
        let _ = self.root_dir.remove_file(&tmp);
        return Err(err);
      }
      if let Err(err) = self.root_dir.rename(&tmp, &self.root_dir, &rel) {
        let _ = self.root_dir.remove_file(&tmp);
        return Err(self.rel_io_err(&rel, err));
      }
      self.sync_dir()?;
      Ok(WitnessAdvanceOutcome::Advanced)
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub use posix::PosixWitnessStore;

/// Verification key source for a log trusted by [`TlogWitness`].
#[derive(Debug, Clone)]
pub enum WitnessLogKey {
  PublicKey(MlDsa65PublicKey),
  TrustStore(Arc<TrustStore>),
}

/// Trusted log configuration registered with [`TlogWitness`].
#[derive(Debug, Clone)]
pub struct WitnessLogConfig {
  pub origin: String,
  pub signer_name: Option<String>,
  pub key: WitnessLogKey,
}

impl WitnessLogConfig {
  pub fn with_public_key(origin: impl Into<String>, pk: MlDsa65PublicKey) -> Result<Self, IntegrityError> {
    let origin = origin.into();
    validate_c2sp_origin(&origin)?;
    Ok(Self { origin, signer_name: None, key: WitnessLogKey::PublicKey(pk) })
  }

  pub fn with_trust_store(origin: impl Into<String>, store: Arc<TrustStore>) -> Result<Self, IntegrityError> {
    let origin = origin.into();
    validate_c2sp_origin(&origin)?;
    Ok(Self { origin, signer_name: None, key: WitnessLogKey::TrustStore(store) })
  }

  pub fn with_signer_name(mut self, signer_name: impl Into<String>) -> Result<Self, IntegrityError> {
    let signer_name = signer_name.into();
    validate_c2sp_signer_name(&signer_name)?;
    self.signer_name = Some(signer_name);
    Ok(self)
  }

  pub fn verify_policy(&self, now_unix_secs: u64) -> VerifyPolicy<'_> {
    let policy = match &self.key {
      WitnessLogKey::PublicKey(pk) => VerifyPolicy::with_public_key(pk),
      WitnessLogKey::TrustStore(store) => VerifyPolicy::with_trust_store(store.as_ref()),
    }
    .with_origin(&self.origin)
    .at(now_unix_secs);
    match self.signer_name.as_deref() {
      Some(name) => policy.with_signer_name(name),
      None => policy,
    }
  }
}

/// Structured protocol outcome of [`TlogWitness::handle_add_checkpoint`].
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
  #[inline]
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

  #[inline]
  pub const fn content_type(&self) -> &'static str {
    match self {
      Self::Conflict { .. } => TLOG_SIZE_CONTENT_TYPE,
      Self::Cosigned { .. } | Self::BadRequest { .. } | Self::Forbidden { .. } | Self::UnknownLog { .. } | Self::Unprocessable { .. } => TEXT_PLAIN_CONTENT_TYPE,
    }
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

/// Stateful, transport-agnostic C2SP `tlog-witness` engine.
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
      if cfg.origin != *origin {
        return Err(IntegrityError::OriginMismatch { expected: origin.clone(), actual: cfg.origin.clone() });
      }
      if let Some(ref name) = cfg.signer_name {
        validate_c2sp_signer_name(name)?;
      }
    }
    Ok(Self { secret_key, signer_name, logs, store, deterministic: false })
  }

  pub fn from_logs(secret_key: MlDsa65SecretKey, signer_name: impl Into<String>, logs: impl IntoIterator<Item = WitnessLogConfig>, store: S) -> Result<Self, IntegrityError> {
    let mut map = FxHashMap::default();
    for cfg in logs {
      validate_c2sp_origin(&cfg.origin)?;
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
    let now = current_unix_secs("TlogWitness::handle_add_checkpoint_at")?;
    self.handle_add_checkpoint_at(body, now)
  }

  /// Processes a C2SP `tlog-witness` `add-checkpoint` request using an explicit UNIX timestamp.
  pub fn handle_add_checkpoint_at(&self, body: &str, now_unix_secs: u64) -> Result<AddCheckpointResponse, IntegrityError> {
    // 1. Parse request framing and signed C2SP note -> 400 Bad Request on error.
    let mut req = match AddCheckpointRequest::parse(body) {
      Ok(req) => req,
      Err(err) => return Ok(AddCheckpointResponse::BadRequest { message: err.to_string() }),
    };

    // 2. Lookup trusted log origin -> 404 Not Found if unregistered.
    let Some(log_cfg) = self.logs.get(&req.checkpoint.origin) else {
      return Ok(AddCheckpointResponse::UnknownLog { origin: req.checkpoint.origin });
    };

    // 3. Verify checkpoint signature -> 403 Forbidden on failure.
    let policy = log_cfg.verify_policy(now_unix_secs);
    if let Err(err) = req.checkpoint.verify_and_normalize(&policy) {
      return Ok(AddCheckpointResponse::Forbidden { message: err.to_string() });
    }

    // 4. Load stored origin state (defaulting to empty tree) -> 409 Conflict if old_size mismatches.
    let stored = self.store.load_origin(&req.checkpoint.origin)?.unwrap_or_else(WitnessOriginState::empty);
    if req.old_size != stored.tree_size {
      return Ok(AddCheckpointResponse::Conflict { known_size: stored.tree_size });
    }

    // 5. Verify append-only consistency -> 422 Unprocessable Entity without mutating state.
    if req.checkpoint.entry_count < stored.tree_size {
      return Ok(AddCheckpointResponse::Unprocessable { message: format!("checkpoint tree size {} is smaller than stored tree size {}", req.checkpoint.entry_count, stored.tree_size) });
    }
    let proof = req.consistency_proof();
    if let Err(err) = verify_consistency(&proof, &stored.merkle_root, &req.checkpoint.merkle_root) {
      return Ok(AddCheckpointResponse::Unprocessable { message: err.to_string() });
    }

    // 6. Atomically persist new tree head BEFORE signing -> 409 Conflict on concurrent CAS race.
    let next = WitnessOriginState { tree_size: req.checkpoint.entry_count, merkle_root: req.checkpoint.merkle_root };
    match self.store.advance_origin(&req.checkpoint.origin, stored, next)? {
      WitnessAdvanceOutcome::Advanced => {}
      WitnessAdvanceOutcome::Conflict { current } => {
        return Ok(AddCheckpointResponse::Conflict { known_size: current.tree_size });
      }
    }

    // 7. Sign and format C2SP cosignature/v1 line only after persistence succeeds -> 200 OK.
    let cosignature = if self.deterministic {
      WitnessCosignature::sign_deterministic(&self.secret_key, &self.signer_name, now_unix_secs, &req.checkpoint)?
    } else {
      #[cfg(not(target_arch = "wasm32"))]
      {
        WitnessCosignature::sign(&self.secret_key, &self.signer_name, now_unix_secs, &req.checkpoint)?
      }
      #[cfg(target_arch = "wasm32")]
      {
        WitnessCosignature::sign_deterministic(&self.secret_key, &self.signer_name, now_unix_secs, &req.checkpoint)?
      }
    };
    let signature_line = cosignature.to_c2sp_signature_line()?;
    Ok(AddCheckpointResponse::Cosigned { cosignature, signature_line })
  }
}
