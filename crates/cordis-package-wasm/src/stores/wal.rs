use super::{KvBackend, KvBatchMutation, KvLoadedEntry, KvLoadedState, KvMutation};
use crate::safe_open::{CapDir, SafeOpenOptions, create_dir_all_leaf_nofollow, has_trailing_separator, open_file_nofollow_in_dir};
use cordis_core::lock::lock;
use cordis_integrity::fxhash::FxHashMap;
use std::{
  path::{Component, Path, PathBuf},
  sync::{
    Mutex,
    atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
  },
  time::Instant,
};
const KV_WAL_MAGIC: &[u8; 8] = b"CKVWAL01";
const KV_WAL_FRAME_MUTATION: u8 = 1;
const KV_WAL_FRAME_SNAPSHOT: u8 = 2;
const KV_WAL_FRAME_SNAPSHOT_CHUNK: u8 = 3;
const KV_WAL_FRAME_HDR_LEN: usize = 1 + 4 + 32;
const KV_WAL_SNAPSHOT_CHUNK_META_LEN: usize = 8;
const DEFAULT_WAL_COMPACT_THRESHOLD_BYTES: u64 = 4 * 1024 * 1024;
const DEFAULT_WAL_COMPACT_THRESHOLD_OPS: u64 = 4_096;
pub const MAX_WAL_FRAME_BYTES: usize = 64 * 1024 * 1024;
const WAL_SNAPSHOT_CHUNK_TARGET_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_MAX_WAL_BYTES: u64 = 128 * 1024 * 1024;
pub const DEFAULT_MAX_COMPACTION_DELTA_BYTES: usize = 32 * 1024 * 1024;
const COMPACT_BACKOFF_BASE_MS: u64 = 500;
const COMPACT_BACKOFF_MAX_MS: u64 = 60_000;
struct WalFileState {
  file: Option<std::fs::File>,
  file_bytes: u64,
  bytes_since_compact: u64,
  ops_since_compact: u64,
  compact_seq: u64,
  compaction_deltas: Option<Vec<Vec<u8>>>,
  compaction_delta_bytes: usize,
  compaction_aborted: bool,
  compaction_committing: bool,
}
struct DeltaResetGuard<'a>(&'a Mutex<WalFileState>);
impl Drop for DeltaResetGuard<'_> {
  fn drop(&mut self) {
    let mut s = lock(self.0);
    s.compaction_deltas = None;
    s.compaction_delta_bytes = 0;
    s.compaction_aborted = false;
    s.compaction_committing = false;
  }
}
pub struct PostcardWalBackend {
  path: PathBuf,
  parent_dir: CapDir,
  file_name: PathBuf,
  inner: Mutex<WalFileState>,
  compact_mu: Mutex<()>,
  created_at: Instant,
  compact_threshold_bytes: AtomicU64,
  compact_threshold_ops: AtomicU64,
  max_wal_bytes: AtomicU64,
  max_compaction_delta_bytes: AtomicUsize,
  sync_on_write: AtomicBool,
  needs_compact: AtomicBool,
  compacting: AtomicBool,
  consecutive_compact_failures: AtomicU32,
  compact_backoff_until_ms: AtomicU64,
  fault_partial_write_bytes: AtomicUsize,
}
impl PostcardWalBackend {
  fn validate_wal_leaf(path: &Path) -> Result<PathBuf, String> {
    let raw = path.as_os_str().as_encoded_bytes();
    let bad_tail = raw.is_empty()
      || raw == b"."
      || raw == b".."
      || has_trailing_separator(path)
      || raw.ends_with(b"/.")
      || raw.ends_with(b"/..")
      || (cfg!(windows) && (raw.ends_with(b"\\.") || raw.ends_with(b"\\..")));
    if bad_tail {
      return Err(format!("invalid KV WAL path {}: must end with a regular file name", path.display()));
    }
    match path.components().next_back() {
      Some(Component::Normal(name)) => Ok(PathBuf::from(name)),
      _ => Err(format!("invalid KV WAL path {}: must end with a regular file name", path.display())),
    }
  }
  fn open_in_parent(parent_dir: &CapDir, file_name: &Path, opts: SafeOpenOptions) -> std::io::Result<std::fs::File> {
    let file = open_file_nofollow_in_dir(parent_dir, file_name, opts)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
      return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("path {} is not a regular file", file_name.display())));
    }
    Ok(file)
  }
  fn open_wal_append_file(&self) -> std::io::Result<std::fs::File> {
    Self::open_in_parent(&self.parent_dir, &self.file_name, SafeOpenOptions { read: true, ..SafeOpenOptions::append_create() })
  }
  fn open_wal_write_file(&self) -> std::io::Result<std::fs::File> {
    Self::open_in_parent(&self.parent_dir, &self.file_name, SafeOpenOptions { write: true, ..SafeOpenOptions::default() })
  }
  #[cfg(unix)]
  fn sync_parent_dir_best_effort(dir: &CapDir) {
    if let Ok(dir_file) = dir.open_with(Path::new("."), &SafeOpenOptions::read_only().to_cap_options(true)) {
      let _ = dir_file.sync_all();
    }
  }
  pub fn open(path: impl Into<PathBuf>) -> Result<Self, String> {
    use std::io::Write;
    let path = path.into();
    let file_name = Self::validate_wal_leaf(&path)?;
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let parent_dir = create_dir_all_leaf_nofollow(parent, None).map_err(|e| format!("failed to create WAL directory {}: {e}", parent.display()))?;
    let mut file =
      Self::open_in_parent(&parent_dir, &file_name, SafeOpenOptions { read: true, ..SafeOpenOptions::append_create() }).map_err(|e| format!("failed to open KV WAL {}: {e}", path.display()))?;
    let meta = file.metadata().map_err(|e| format!("failed to stat KV WAL {}: {e}", path.display()))?;
    if !meta.is_file() {
      return Err(format!("failed to open KV WAL {}: path is not a regular file", path.display()));
    }
    let mut file_bytes = meta.len();
    if file_bytes == 0 {
      file.write_all(KV_WAL_MAGIC).map_err(|e| format!("failed to write KV WAL header {}: {e}", path.display()))?;
      file.flush().map_err(|e| format!("failed to flush KV WAL header {}: {e}", path.display()))?;
      file_bytes = KV_WAL_MAGIC.len() as u64;
    }
    Ok(Self {
      path,
      parent_dir,
      file_name,
      inner: Mutex::new(WalFileState {
        file: Some(file),
        file_bytes,
        bytes_since_compact: 0,
        ops_since_compact: 0,
        compact_seq: 0,
        compaction_deltas: None,
        compaction_delta_bytes: 0,
        compaction_aborted: false,
        compaction_committing: false,
      }),
      compact_mu: Mutex::new(()),
      created_at: Instant::now(),
      compact_threshold_bytes: AtomicU64::new(DEFAULT_WAL_COMPACT_THRESHOLD_BYTES),
      compact_threshold_ops: AtomicU64::new(DEFAULT_WAL_COMPACT_THRESHOLD_OPS),
      max_wal_bytes: AtomicU64::new(DEFAULT_MAX_WAL_BYTES),
      max_compaction_delta_bytes: AtomicUsize::new(DEFAULT_MAX_COMPACTION_DELTA_BYTES),
      sync_on_write: AtomicBool::new(false),
      needs_compact: AtomicBool::new(false),
      compacting: AtomicBool::new(false),
      consecutive_compact_failures: AtomicU32::new(0),
      compact_backoff_until_ms: AtomicU64::new(0),
      fault_partial_write_bytes: AtomicUsize::new(0),
    })
  }
  pub fn path(&self) -> &std::path::Path {
    &self.path
  }
  pub fn with_compact_threshold_bytes(self, bytes: u64) -> Self {
    self.compact_threshold_bytes.store(bytes.max(1), Ordering::Release);
    self
  }
  pub fn with_compact_threshold_ops(self, ops: u64) -> Self {
    self.compact_threshold_ops.store(ops.max(1), Ordering::Release);
    self
  }
  pub fn with_max_wal_bytes(self, max_bytes: u64) -> Self {
    self.max_wal_bytes.store(max_bytes.max(KV_WAL_MAGIC.len() as u64), Ordering::Release);
    self
  }
  pub fn with_max_compaction_delta_bytes(self, max_bytes: usize) -> Self {
    self.max_compaction_delta_bytes.store(max_bytes.max(1), Ordering::Release);
    self
  }
  pub fn with_sync_on_write(self, sync: bool) -> Self {
    self.sync_on_write.store(sync, Ordering::Release);
    self
  }
  fn elapsed_ms(&self) -> u64 {
    u64::try_from(self.created_at.elapsed().as_millis()).unwrap_or(u64::MAX)
  }
  fn record_compact_success(&self) {
    self.consecutive_compact_failures.store(0, Ordering::Release);
    self.compact_backoff_until_ms.store(0, Ordering::Release);
  }
  fn record_compact_failure(&self) {
    let failures = self.consecutive_compact_failures.fetch_add(1, Ordering::AcqRel).saturating_add(1);
    let shift = failures.saturating_sub(1).min(10);
    let delay_ms = COMPACT_BACKOFF_BASE_MS.saturating_mul(1u64 << shift).min(COMPACT_BACKOFF_MAX_MS);
    let until = self.elapsed_ms().saturating_add(delay_ms).max(1);
    self.compact_backoff_until_ms.store(until, Ordering::Release);
  }
  #[doc(hidden)]
  pub fn inject_partial_write_failure(&self, partial_bytes: usize) {
    self.fault_partial_write_bytes.store(partial_bytes, Ordering::Release);
  }
  fn frame_checksum(frame_type: u8, len_le: [u8; 4], payload: &[u8]) -> [u8; 32] {
    let mut hasher = cordis_integrity::Blake3Hasher::new();
    hasher.update(&[frame_type]);
    hasher.update(&len_le);
    hasher.update(payload);
    *hasher.finalize().as_bytes()
  }
  fn encode_frame(frame_type: u8, payload: &[u8]) -> Result<Vec<u8>, String> {
    if payload.len() > MAX_WAL_FRAME_BYTES {
      return Err(format!("KV WAL frame payload ({} bytes) exceeds maximum allowed ({MAX_WAL_FRAME_BYTES} bytes)", payload.len()));
    }
    let len = u32::try_from(payload.len()).map_err(|_| "KV WAL frame exceeds u32 maximum".to_owned())?;
    let len_le = len.to_le_bytes();
    let checksum = Self::frame_checksum(frame_type, len_le, payload);
    let mut out = Vec::with_capacity(KV_WAL_FRAME_HDR_LEN.saturating_add(payload.len()));
    out.push(frame_type);
    out.extend_from_slice(&len_le);
    out.extend_from_slice(&checksum);
    out.extend_from_slice(payload);
    Ok(out)
  }
  fn encode_snapshot_frames(loaded_state: &KvLoadedState) -> Result<Vec<Vec<u8>>, String> {
    #[derive(serde::Serialize)]
    struct KvLoadedStateRef<'a> {
      entries: &'a [KvLoadedEntry],
      store_versions: &'a [(String, u64)],
    }
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    let mut idx = 0usize;
    let total = loaded_state.entries.len();
    loop {
      let start = idx;
      let mut est_bytes = if ranges.is_empty() { loaded_state.store_versions.iter().map(|(s, _)| s.len().saturating_add(16)).sum::<usize>() } else { 0 };
      while idx < total {
        let entry = &loaded_state.entries[idx];
        let entry_est = entry.store.len().saturating_add(entry.key.len()).saturating_add(entry.value.len()).saturating_add(32);
        if idx > start && est_bytes.saturating_add(entry_est) > WAL_SNAPSHOT_CHUNK_TARGET_BYTES {
          break;
        }
        est_bytes = est_bytes.saturating_add(entry_est);
        idx += 1;
      }
      ranges.push((start, idx));
      if idx >= total {
        break;
      }
    }
    if ranges.len() == 1 {
      let (start, end) = ranges[0];
      let chunk_state = KvLoadedStateRef { entries: &loaded_state.entries[start..end], store_versions: &loaded_state.store_versions };
      let payload = crate::wire::codec::encode_bounded(&chunk_state, MAX_WAL_FRAME_BYTES).map_err(|e| format!("failed to encode KV WAL snapshot: {e}"))?;
      return Ok(vec![Self::encode_frame(KV_WAL_FRAME_SNAPSHOT, &payload)?]);
    }
    let total_chunks = u32::try_from(ranges.len()).map_err(|_| "KV WAL snapshot chunk count exceeds u32 maximum".to_owned())?;
    let max_chunk_body = MAX_WAL_FRAME_BYTES.saturating_sub(KV_WAL_SNAPSHOT_CHUNK_META_LEN);
    let mut frames = Vec::with_capacity(ranges.len());
    for (chunk_idx, (start, end)) in ranges.into_iter().enumerate() {
      let chunk_idx_u32 = u32::try_from(chunk_idx).map_err(|_| "KV WAL snapshot chunk index exceeds u32 maximum".to_owned())?;
      let chunk_state = KvLoadedStateRef { entries: &loaded_state.entries[start..end], store_versions: if chunk_idx == 0 { &loaded_state.store_versions } else { &[] } };
      let body = crate::wire::codec::encode_bounded(&chunk_state, max_chunk_body).map_err(|e| format!("failed to encode KV WAL snapshot chunk {chunk_idx}: {e}"))?;
      let mut payload = Vec::with_capacity(KV_WAL_SNAPSHOT_CHUNK_META_LEN.saturating_add(body.len()));
      payload.extend_from_slice(&chunk_idx_u32.to_le_bytes());
      payload.extend_from_slice(&total_chunks.to_le_bytes());
      payload.extend_from_slice(&body);
      frames.push(Self::encode_frame(KV_WAL_FRAME_SNAPSHOT_CHUNK, &payload)?);
    }
    Ok(frames)
  }
  fn decode_snapshot_payload(payload: &[u8]) -> Result<KvLoadedState, String> {
    if let Ok((state, rest)) = postcard::take_from_bytes::<KvLoadedState>(payload)
      && rest.is_empty()
    {
      return Ok(state);
    }
    if let Ok(((_legacy_snap, state), rest)) = postcard::take_from_bytes::<(Vec<u8>, KvLoadedState)>(payload)
      && rest.is_empty()
    {
      return Ok(state);
    }
    Err("invalid KV WAL snapshot payload".to_owned())
  }
  fn write_compacted_file(&self, loaded_state: &KvLoadedState) -> Result<(), String> {
    use std::io::Write;
    const MAX_DRAIN_ROUNDS: usize = 8;
    let frames = Self::encode_snapshot_frames(loaded_state)?;
    let tmp_name = {
      let mut state = lock(&self.inner);
      state.compact_seq = state.compact_seq.wrapping_add(1);
      let file_name = self.file_name.to_string_lossy();
      PathBuf::from(format!(".{file_name}.tmp.{}.{}", std::process::id(), state.compact_seq))
    };
    let mut tmp = Self::open_in_parent(&self.parent_dir, &tmp_name, SafeOpenOptions { read: true, append: true, ..SafeOpenOptions::write_create_new() })
      .map_err(|e| format!("failed to create KV WAL temp file {}: {e}", self.path.with_file_name(&tmp_name).display()))?;
    let mut written_bytes = KV_WAL_MAGIC.len() as u64;
    let write_res: Result<(), String> = (|| {
      tmp.write_all(KV_WAL_MAGIC).map_err(|e| format!("failed to write KV WAL temp header: {e}"))?;
      for frame in &frames {
        tmp.write_all(frame).map_err(|e| format!("failed to write KV WAL temp snapshot: {e}"))?;
        written_bytes = written_bytes.saturating_add(frame.len() as u64);
      }
      Ok(())
    })();
    if let Err(err) = write_res {
      drop(tmp);
      let _ = self.parent_dir.remove_file(&tmp_name);
      return Err(err);
    }
    let mut delta_ops = 0u64;
    let mut delta_bytes = 0u64;
    for _ in 0..MAX_DRAIN_ROUNDS {
      let batch = {
        let mut state = lock(&self.inner);
        if state.compaction_aborted {
          state.compaction_aborted = false;
          state.compaction_deltas = None;
          state.compaction_delta_bytes = 0;
          drop(state);
          drop(tmp);
          let _ = self.parent_dir.remove_file(&tmp_name);
          return Err("KV WAL compaction aborted: buffered compaction deltas exceeded byte cap".to_owned());
        }
        state.compaction_deltas.as_mut().map(std::mem::take).unwrap_or_default()
      };
      if batch.is_empty() {
        break;
      }
      let drain_res: Result<(), String> = (|| {
        for frame in &batch {
          tmp.write_all(frame).map_err(|e| format!("failed to write KV WAL temp delta: {e}"))?;
          let frame_len = frame.len() as u64;
          written_bytes = written_bytes.saturating_add(frame_len);
          delta_bytes = delta_bytes.saturating_add(frame_len);
        }
        delta_ops = delta_ops.saturating_add(batch.len() as u64);
        Ok(())
      })();
      if let Err(err) = drain_res {
        drop(tmp);
        let _ = self.parent_dir.remove_file(&tmp_name);
        return Err(err);
      }
    }
    let sync_on_write = self.sync_on_write.load(Ordering::Acquire);
    let pre_sync_res: Result<(), String> = (|| {
      tmp.flush().map_err(|e| format!("failed to flush KV WAL temp file: {e}"))?;
      if sync_on_write {
        tmp.sync_data().map_err(|e| format!("failed to sync KV WAL temp file: {e}"))?;
      }
      Ok(())
    })();
    if let Err(err) = pre_sync_res {
      drop(tmp);
      let _ = self.parent_dir.remove_file(&tmp_name);
      return Err(err);
    }
    #[cfg(unix)]
    {
      {
        let mut state = lock(&self.inner);
        if state.compaction_aborted {
          state.compaction_aborted = false;
          state.compaction_deltas = None;
          state.compaction_delta_bytes = 0;
          drop(state);
          drop(tmp);
          let _ = self.parent_dir.remove_file(&tmp_name);
          return Err("KV WAL compaction aborted: buffered compaction deltas exceeded byte cap".to_owned());
        }
        state.compaction_committing = true;
      }
      if let Err(e) = self.parent_dir.rename(&tmp_name, &self.parent_dir, &self.file_name) {
        drop(tmp);
        let _ = self.parent_dir.remove_file(&tmp_name);
        return Err(format!("failed to commit compacted KV WAL {}: {e}", self.path.display()));
      }
      let (sync_tail_fd, commit_err) = {
        let mut state = lock(&self.inner);
        let tail_deltas = state.compaction_deltas.take().unwrap_or_default();
        state.compaction_delta_bytes = 0;
        state.compaction_aborted = false;
        state.compaction_committing = false;
        let tail_res: Result<(), String> = (|| {
          if !tail_deltas.is_empty() {
            for frame in &tail_deltas {
              tmp.write_all(frame).map_err(|e| format!("failed to write KV WAL tail delta: {e}"))?;
              let frame_len = frame.len() as u64;
              written_bytes = written_bytes.saturating_add(frame_len);
              delta_bytes = delta_bytes.saturating_add(frame_len);
            }
            delta_ops = delta_ops.saturating_add(tail_deltas.len() as u64);
            tmp.flush().map_err(|e| format!("failed to flush KV WAL tail delta: {e}"))?;
          }
          Ok(())
        })();
        let sync_fd = if tail_res.is_ok() && sync_on_write && !tail_deltas.is_empty() { tmp.try_clone().ok() } else { None };
        state.file = Some(tmp);
        state.file_bytes = written_bytes;
        state.bytes_since_compact = delta_bytes;
        state.ops_since_compact = delta_ops;
        let needs_compact = delta_ops >= self.compact_threshold_ops.load(Ordering::Acquire) || delta_bytes >= self.compact_threshold_bytes.load(Ordering::Acquire);
        self.needs_compact.store(needs_compact, Ordering::Release);
        (sync_fd, tail_res.err())
      };
      if let Some(err) = commit_err {
        return Err(err);
      }
      if let Some(fd) = sync_tail_fd {
        fd.sync_data().map_err(|e| format!("failed to sync KV WAL tail delta: {e}"))?;
      }
      if sync_on_write {
        Self::sync_parent_dir_best_effort(&self.parent_dir);
      }
    }
    #[cfg(not(unix))]
    {
      let mut state = lock(&self.inner);
      if state.compaction_aborted {
        state.compaction_aborted = false;
        state.compaction_deltas = None;
        state.compaction_delta_bytes = 0;
        drop(state);
        drop(tmp);
        let _ = self.parent_dir.remove_file(&tmp_name);
        return Err("KV WAL compaction aborted: buffered compaction deltas exceeded byte cap".to_owned());
      }
      let tail_deltas = state.compaction_deltas.take().unwrap_or_default();
      state.compaction_delta_bytes = 0;
      let tail_res: Result<(), String> = (|| {
        if !tail_deltas.is_empty() {
          for frame in &tail_deltas {
            tmp.write_all(frame).map_err(|e| format!("failed to write KV WAL tail delta: {e}"))?;
            let frame_len = frame.len() as u64;
            written_bytes = written_bytes.saturating_add(frame_len);
            delta_bytes = delta_bytes.saturating_add(frame_len);
          }
          delta_ops = delta_ops.saturating_add(tail_deltas.len() as u64);
          tmp.flush().map_err(|e| format!("failed to flush KV WAL temp file: {e}"))?;
          if sync_on_write {
            tmp.sync_data().map_err(|e| format!("failed to sync KV WAL temp file: {e}"))?;
          }
        }
        Ok(())
      })();
      if let Err(err) = tail_res {
        drop(tmp);
        let _ = self.parent_dir.remove_file(&tmp_name);
        return Err(err);
      }
      drop(tmp);
      state.file = None;
      if let Err(e) = self.parent_dir.rename(&tmp_name, &self.parent_dir, &self.file_name) {
        let _ = self.parent_dir.remove_file(&tmp_name);
        state.file = self.open_wal_append_file().ok();
        return Err(format!("failed to commit compacted KV WAL {}: {e}", self.path.display()));
      }
      let reopened = self.open_wal_append_file().map_err(|e| format!("failed to reopen compacted KV WAL {}: {e}", self.path.display()))?;
      state.file = Some(reopened);
      state.file_bytes = written_bytes;
      state.bytes_since_compact = delta_bytes;
      state.ops_since_compact = delta_ops;
      let needs_compact = delta_ops >= self.compact_threshold_ops.load(Ordering::Acquire) || delta_bytes >= self.compact_threshold_bytes.load(Ordering::Acquire);
      self.needs_compact.store(needs_compact, Ordering::Release);
    }
    self.record_compact_success();
    Ok(())
  }
  fn bump_store_version(store_versions: &mut FxHashMap<String, u64>, store: String, version: u64) {
    let slot = store_versions.entry(store).or_insert(0);
    if version > *slot {
      *slot = version;
    }
  }
  fn merge_loaded_state(entries: &mut FxHashMap<(String, String), KvLoadedEntry>, store_versions: &mut FxHashMap<String, u64>, state: KvLoadedState, reset: bool) {
    if reset {
      entries.clear();
      store_versions.clear();
    }
    for (s, v) in state.store_versions {
      Self::bump_store_version(store_versions, s, v);
    }
    for e in state.entries {
      entries.insert((e.store.clone(), e.key.clone()), e);
    }
  }
  fn apply_mutation_to_replay(entries: &mut FxHashMap<(String, String), KvLoadedEntry>, store_versions: &mut FxHashMap<String, u64>, mutation: KvMutation) {
    match mutation {
      KvMutation::Put { store, key, value, expires_at_unix_ms, version } => {
        Self::bump_store_version(store_versions, store.clone(), version);
        entries.insert((store.clone(), key.clone()), KvLoadedEntry { store, key, value, expires_at_unix_ms, version });
      }
      KvMutation::Delete { store, key, next_version } => {
        if let Some(v) = next_version {
          Self::bump_store_version(store_versions, store.clone(), v);
        }
        entries.remove(&(store, key));
      }
      KvMutation::Batch { store, ops } => {
        let ver_slot = store_versions.entry(store.clone()).or_insert(0);
        for op in ops {
          match op {
            KvBatchMutation::Put { key, value, expires_at_unix_ms, version } => {
              *ver_slot = (*ver_slot).max(version);
              entries.insert((store.clone(), key.clone()), KvLoadedEntry { store: store.clone(), key, value, expires_at_unix_ms, version });
            }
            KvBatchMutation::Delete { key } => {
              entries.remove(&(store.clone(), key));
            }
          }
        }
      }
    }
  }
}
impl KvBackend for PostcardWalBackend {
  fn load(&self) -> Result<KvLoadedState, String> {
    use std::io::{Read, Seek, SeekFrom, Write};
    let mut state = lock(&self.inner);
    let max_wal_bytes = self.max_wal_bytes.load(Ordering::Acquire);
    let mut raw = Vec::new();
    {
      let file = state.file.as_mut().ok_or_else(|| format!("KV WAL {} handle is detached", self.path.display()))?;
      let meta_len = file.metadata().map_err(|e| format!("failed to stat KV WAL {}: {e}", self.path.display()))?.len();
      if meta_len > max_wal_bytes {
        return Err(format!("KV WAL {} ({meta_len} bytes) exceeds maximum allowed ({max_wal_bytes} bytes)", self.path.display()));
      }
      file.seek(SeekFrom::Start(0)).map_err(|e| format!("failed to seek KV WAL {}: {e}", self.path.display()))?;
      (&*file).take(max_wal_bytes.saturating_add(1)).read_to_end(&mut raw).map_err(|e| format!("failed to read KV WAL {}: {e}", self.path.display()))?;
      if raw.len() as u64 > max_wal_bytes {
        return Err(format!("KV WAL {} exceeds maximum allowed ({max_wal_bytes} bytes)", self.path.display()));
      }
      if raw.is_empty() {
        file.write_all(KV_WAL_MAGIC).map_err(|e| format!("failed to write KV WAL header {}: {e}", self.path.display()))?;
        file.flush().map_err(|e| format!("failed to flush KV WAL header {}: {e}", self.path.display()))?;
        if self.sync_on_write.load(Ordering::Acquire) {
          file.sync_data().map_err(|e| format!("failed to sync KV WAL header {}: {e}", self.path.display()))?;
        }
        state.file_bytes = KV_WAL_MAGIC.len() as u64;
        state.bytes_since_compact = 0;
        state.ops_since_compact = 0;
        self.needs_compact.store(false, Ordering::Release);
        return Ok(KvLoadedState::default());
      }
    }
    if raw.len() < KV_WAL_MAGIC.len() || &raw[..KV_WAL_MAGIC.len()] != KV_WAL_MAGIC {
      return Err(format!("corrupt KV WAL header in {}: invalid magic bytes", self.path.display()));
    }
    struct StagedSnapshot {
      next_chunk_idx: u32,
      total_chunks: u32,
      entries: FxHashMap<(String, String), KvLoadedEntry>,
      store_versions: FxHashMap<String, u64>,
    }
    let mut offset = KV_WAL_MAGIC.len();
    let mut bytes_since_compact = 0u64;
    let mut ops_since_compact = 0u64;
    let mut entries: FxHashMap<(String, String), KvLoadedEntry> = FxHashMap::default();
    let mut store_versions: FxHashMap<String, u64> = FxHashMap::default();
    let mut staged_snapshot: Option<StagedSnapshot> = None;
    let mut truncated = false;
    while offset < raw.len() {
      if raw.len().saturating_sub(offset) < KV_WAL_FRAME_HDR_LEN {
        if staged_snapshot.is_some() || matches!(raw[offset], KV_WAL_FRAME_SNAPSHOT | KV_WAL_FRAME_SNAPSHOT_CHUNK) {
          return Err(format!("corrupt KV WAL {}: truncated snapshot frame header at offset {offset}", self.path.display()));
        }
        truncated = true;
        break;
      }
      let frame_type = raw[offset];
      let is_snapshot_frame = matches!(frame_type, KV_WAL_FRAME_SNAPSHOT | KV_WAL_FRAME_SNAPSHOT_CHUNK);
      let len_le = [raw[offset + 1], raw[offset + 2], raw[offset + 3], raw[offset + 4]];
      let payload_len = u32::from_le_bytes(len_le) as usize;
      if payload_len > MAX_WAL_FRAME_BYTES || raw.len().saturating_sub(offset + KV_WAL_FRAME_HDR_LEN) < payload_len {
        if staged_snapshot.is_some() || is_snapshot_frame {
          return Err(format!("corrupt KV WAL {}: truncated or oversized snapshot frame at offset {offset}", self.path.display()));
        }
        truncated = true;
        break;
      }
      let expected_hash = &raw[offset + 5..offset + KV_WAL_FRAME_HDR_LEN];
      let payload = &raw[offset + KV_WAL_FRAME_HDR_LEN..offset + KV_WAL_FRAME_HDR_LEN + payload_len];
      let actual_hash = Self::frame_checksum(frame_type, len_le, payload);
      if !cordis_integrity::constant_time_eq_32(&actual_hash, expected_hash.try_into().unwrap_or(&[0u8; 32])) {
        if staged_snapshot.is_some() || is_snapshot_frame {
          return Err(format!("corrupt KV WAL {}: snapshot frame checksum mismatch at offset {offset}", self.path.display()));
        }
        truncated = true;
        break;
      }
      let frame_bytes = (KV_WAL_FRAME_HDR_LEN + payload_len) as u64;
      match frame_type {
        KV_WAL_FRAME_MUTATION => {
          if staged_snapshot.is_some() {
            return Err(format!("corrupt KV WAL {}: incomplete multi-chunk snapshot interrupted at offset {offset}", self.path.display()));
          }
          match postcard::from_bytes::<KvMutation>(payload) {
            Ok(mutation) => {
              Self::apply_mutation_to_replay(&mut entries, &mut store_versions, mutation);
              bytes_since_compact = bytes_since_compact.saturating_add(frame_bytes);
              ops_since_compact = ops_since_compact.saturating_add(1);
            }
            Err(_) => {
              truncated = true;
              break;
            }
          }
        }
        KV_WAL_FRAME_SNAPSHOT => {
          if staged_snapshot.is_some() {
            return Err(format!("corrupt KV WAL {}: incomplete multi-chunk snapshot interrupted at offset {offset}", self.path.display()));
          }
          let snap = Self::decode_snapshot_payload(payload).map_err(|e| format!("corrupt KV WAL {} snapshot at offset {offset}: {e}", self.path.display()))?;
          bytes_since_compact = 0;
          ops_since_compact = 0;
          Self::merge_loaded_state(&mut entries, &mut store_versions, snap, true);
        }
        KV_WAL_FRAME_SNAPSHOT_CHUNK => {
          if payload.len() < KV_WAL_SNAPSHOT_CHUNK_META_LEN {
            return Err(format!("corrupt KV WAL {}: snapshot chunk missing metadata at offset {offset}", self.path.display()));
          }
          let chunk_idx = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
          let total_chunks = u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]);
          if total_chunks < 2 || chunk_idx >= total_chunks {
            return Err(format!("corrupt KV WAL {}: invalid snapshot chunk metadata ({chunk_idx}/{total_chunks}) at offset {offset}", self.path.display()));
          }
          let snap = Self::decode_snapshot_payload(&payload[KV_WAL_SNAPSHOT_CHUNK_META_LEN..])
            .map_err(|e| format!("corrupt KV WAL {} snapshot chunk {chunk_idx} at offset {offset}: {e}", self.path.display()))?;
          match staged_snapshot.as_mut() {
            None => {
              if chunk_idx != 0 {
                return Err(format!("corrupt KV WAL {}: unexpected snapshot chunk {chunk_idx}/{total_chunks} at offset {offset}", self.path.display()));
              }
              let mut staged = StagedSnapshot { next_chunk_idx: 1, total_chunks, entries: FxHashMap::default(), store_versions: FxHashMap::default() };
              Self::merge_loaded_state(&mut staged.entries, &mut staged.store_versions, snap, false);
              staged_snapshot = Some(staged);
            }
            Some(staged) => {
              if staged.total_chunks != total_chunks || staged.next_chunk_idx != chunk_idx {
                return Err(format!(
                  "corrupt KV WAL {}: out-of-order snapshot chunk {chunk_idx}/{total_chunks} (expected {}/{}) at offset {offset}",
                  self.path.display(),
                  staged.next_chunk_idx,
                  staged.total_chunks
                ));
              }
              Self::merge_loaded_state(&mut staged.entries, &mut staged.store_versions, snap, false);
              staged.next_chunk_idx += 1;
              if staged.next_chunk_idx == staged.total_chunks
                && let Some(completed) = staged_snapshot.take()
              {
                entries = completed.entries;
                store_versions = completed.store_versions;
                bytes_since_compact = 0;
                ops_since_compact = 0;
              }
            }
          }
        }
        _ => {
          if staged_snapshot.is_some() {
            return Err(format!("corrupt KV WAL {}: incomplete multi-chunk snapshot interrupted by unknown frame at offset {offset}", self.path.display()));
          }
          truncated = true;
          break;
        }
      }
      offset += KV_WAL_FRAME_HDR_LEN + payload_len;
    }
    if staged_snapshot.is_some() {
      return Err(format!("corrupt KV WAL {}: incomplete multi-chunk snapshot at EOF", self.path.display()));
    }
    if truncated {
      if let Ok(trunc_file) = self.open_wal_write_file() {
        let _ = trunc_file.set_len(offset as u64);
      }
      state.file = None;
      let reopened = self.open_wal_append_file().map_err(|e| format!("failed to reopen KV WAL {}: {e}", self.path.display()))?;
      state.file = Some(reopened);
    }
    state.file_bytes = offset as u64;
    state.bytes_since_compact = bytes_since_compact;
    state.ops_since_compact = ops_since_compact;
    let needs_compact = ops_since_compact >= self.compact_threshold_ops.load(Ordering::Acquire) || bytes_since_compact >= self.compact_threshold_bytes.load(Ordering::Acquire);
    self.needs_compact.store(needs_compact, Ordering::Release);
    Ok(KvLoadedState { entries: entries.into_values().collect(), store_versions: store_versions.into_iter().collect() })
  }
  fn apply(&self, mutation: &KvMutation) -> Result<(), String> {
    use std::io::{Seek, SeekFrom, Write};
    let payload = crate::wire::codec::encode_bounded(mutation, MAX_WAL_FRAME_BYTES).map_err(|e| format!("failed to encode KV WAL mutation: {e}"))?;
    let frame = Self::encode_frame(KV_WAL_FRAME_MUTATION, &payload)?;
    let mut state = lock(&self.inner);
    let prev_len = state.file_bytes;
    let partial_fault = self.fault_partial_write_bytes.swap(0, Ordering::AcqRel);
    let write_res: Result<(), String> = {
      let file = state.file.as_mut().ok_or_else(|| format!("KV WAL {} handle is detached", self.path.display()))?;
      let res: Result<(), String> = (|| {
        if partial_fault > 0 {
          let n = partial_fault.min(frame.len());
          let _ = file.write_all(&frame[..n]);
          let _ = file.flush();
          return Err(format!("injected partial write failure on KV WAL {}", self.path.display()));
        }
        file.write_all(&frame).map_err(|e| format!("failed to append KV WAL {}: {e}", self.path.display()))?;
        file.flush().map_err(|e| format!("failed to flush KV WAL {}: {e}", self.path.display()))?;
        if self.sync_on_write.load(Ordering::Acquire) {
          file.sync_data().map_err(|e| format!("failed to sync KV WAL {}: {e}", self.path.display()))?;
        }
        Ok(())
      })();
      if let Err(err) = res {
        let rollback_res = file.set_len(prev_len).and_then(|()| file.seek(SeekFrom::End(0)).map(|_| ()));
        Err(match rollback_res {
          Ok(()) => err,
          Err(rb_err) => format!("{err}; WAL rollback to {prev_len} bytes also failed: {rb_err}"),
        })
      } else {
        Ok(())
      }
    };
    if let Err(err) = write_res {
      state.file_bytes = prev_len;
      return Err(err);
    }
    let frame_len = frame.len() as u64;
    state.file_bytes = state.file_bytes.saturating_add(frame_len);
    state.bytes_since_compact = state.bytes_since_compact.saturating_add(frame_len);
    state.ops_since_compact = state.ops_since_compact.saturating_add(1);
    if state.compaction_deltas.is_some() {
      let next_bytes = state.compaction_delta_bytes.saturating_add(frame.len());
      if !state.compaction_committing && next_bytes > self.max_compaction_delta_bytes.load(Ordering::Acquire) {
        state.compaction_deltas = None;
        state.compaction_delta_bytes = 0;
        state.compaction_aborted = true;
      } else {
        state.compaction_delta_bytes = next_bytes;
        if let Some(deltas) = state.compaction_deltas.as_mut() {
          deltas.push(frame);
        }
      }
    }
    if state.ops_since_compact >= self.compact_threshold_ops.load(Ordering::Acquire) || state.bytes_since_compact >= self.compact_threshold_bytes.load(Ordering::Acquire) {
      self.needs_compact.store(true, Ordering::Release);
    }
    Ok(())
  }
  fn needs_compaction(&self) -> bool {
    if !self.needs_compact.load(Ordering::Acquire) || self.compacting.load(Ordering::Acquire) {
      return false;
    }
    let until = self.compact_backoff_until_ms.load(Ordering::Acquire);
    until == 0 || self.elapsed_ms() >= until
  }
  fn try_begin_auto_compact(&self) -> bool {
    self.compacting.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_ok()
  }
  fn finish_auto_compact(&self) {
    self.compacting.store(false, Ordering::Release);
  }
  fn compact(&self, loaded_state: &KvLoadedState) -> Result<(), String> {
    let _compact_guard = lock(&self.compact_mu);
    let _reset_guard = self.begin_compaction_deltas();
    self.write_compacted_file(loaded_state).inspect_err(|_| self.record_compact_failure())
  }
  fn compact_live(&self, collect: &mut dyn FnMut() -> KvLoadedState) -> Result<(), String> {
    let _compact_guard = lock(&self.compact_mu);
    self.run_compact_live_locked(collect)
  }
  fn compact_live_if_needed(&self, collect: &mut dyn FnMut() -> KvLoadedState) -> Result<(), String> {
    let _compact_guard = lock(&self.compact_mu);
    if !self.needs_compact.load(Ordering::Acquire) {
      return Ok(());
    }
    self.run_compact_live_locked(collect)
  }
}
impl PostcardWalBackend {
  fn begin_compaction_deltas(&self) -> DeltaResetGuard<'_> {
    {
      let mut s = lock(&self.inner);
      s.compaction_deltas = Some(Vec::new());
      s.compaction_delta_bytes = 0;
      s.compaction_aborted = false;
      s.compaction_committing = false;
    }
    DeltaResetGuard(&self.inner)
  }
  fn run_compact_live_locked(&self, collect: &mut dyn FnMut() -> KvLoadedState) -> Result<(), String> {
    let _reset_guard = self.begin_compaction_deltas();
    let loaded_state = collect();
    self.write_compacted_file(&loaded_state).inspect_err(|_| self.record_compact_failure())
  }
}
