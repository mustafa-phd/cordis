mod codec;

use super::{KvBackend, KvLoadedState, KvMutation, KvMutationRef};
use crate::safe_open::{CapDir, SafeOpenOptions, create_dir_all_leaf_nofollow, has_trailing_separator, open_file_nofollow_in_dir};
use codec::{
  FrameBatch, KV_WAL_FRAME_HDR_LEN, KV_WAL_FRAME_MUTATION, KV_WAL_FRAME_SNAPSHOT, KV_WAL_FRAME_SNAPSHOT_CHUNK, KV_WAL_MAGIC, KV_WAL_SNAPSHOT_CHUNK_META_LEN, MAX_WAL_FRAME_BYTES, ReplayState,
  decode_snapshot_payload, encode_frame_buf, encode_snapshot_frames, frame_checksum, write_all_frames,
};
use cordis_core::lock::lock;
use std::{
  path::{Component, Path, PathBuf},
  sync::{
    Condvar, Mutex,
    atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
  },
  time::Instant,
};

const DEFAULT_WAL_COMPACT_THRESHOLD_BYTES: u64 = 4 * 1024 * 1024;
const DEFAULT_WAL_COMPACT_THRESHOLD_OPS: u64 = 4_096;
const DEFAULT_MAX_WAL_BYTES: u64 = 128 * 1024 * 1024;
const DEFAULT_MAX_COMPACTION_DELTA_BYTES: usize = 32 * 1024 * 1024;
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
}

struct GroupCommitQueue {
  pending: Vec<Vec<u8>>,
  pending_batch_id: u64,
  flushing: bool,
  completed: Vec<(u64, usize, Result<(), String>)>,
}

impl GroupCommitQueue {
  fn new() -> Self {
    Self { pending: Vec::new(), pending_batch_id: 1, flushing: false, completed: Vec::new() }
  }
  fn take_completed(&mut self, batch_id: u64) -> Option<Result<(), String>> {
    let idx = self.completed.iter().position(|(id, _, _)| *id == batch_id)?;
    let rem = &mut self.completed[idx].1;
    *rem = rem.saturating_sub(1);
    if *rem == 0 { Some(self.completed.swap_remove(idx).2) } else { Some(self.completed[idx].2.clone()) }
  }
  fn finish_batch(&mut self, batch_id: u64, follower_count: usize, res: &Result<(), String>) {
    self.flushing = false;
    if follower_count > 0 {
      self.completed.push((batch_id, follower_count, res.clone()));
    }
  }
}

struct LeaderGuard<'a> {
  queue: &'a Mutex<GroupCommitQueue>,
  cv: &'a Condvar,
  batch_id: u64,
  follower_count: usize,
  completed: bool,
}

impl Drop for LeaderGuard<'_> {
  fn drop(&mut self) {
    if !self.completed {
      let mut q = lock(self.queue);
      q.finish_batch(self.batch_id, self.follower_count, &Err("KV WAL group-commit leader panicked".to_owned()));
      self.cv.notify_all();
    }
  }
}

struct DeltaResetGuard<'a>(&'a Mutex<WalFileState>);
impl Drop for DeltaResetGuard<'_> {
  fn drop(&mut self) {
    let mut s = lock(self.0);
    s.compaction_deltas = None;
    s.compaction_delta_bytes = 0;
    s.compaction_aborted = false;
  }
}

pub struct PostcardWalBackend {
  path: PathBuf,
  parent_dir: CapDir,
  file_name: PathBuf,
  inner: Mutex<WalFileState>,
  group_commit: Mutex<GroupCommitQueue>,
  group_commit_cv: Condvar,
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
}

struct TempWalFile<'a> {
  dir: &'a CapDir,
  name: PathBuf,
  file: Option<std::fs::File>,
  committed: bool,
}

impl TempWalFile<'_> {
  fn file_mut(&mut self) -> Result<&mut std::fs::File, String> {
    self.file.as_mut().ok_or_else(|| "KV WAL temp file handle missing".to_owned())
  }
  #[cfg(unix)]
  fn commit_and_take(mut self) -> Option<std::fs::File> {
    self.committed = true;
    self.file.take()
  }
  #[cfg(not(unix))]
  fn disarm(mut self) {
    self.committed = true;
  }
}

impl Drop for TempWalFile<'_> {
  fn drop(&mut self) {
    self.file = None;
    if !self.committed {
      let _ = self.dir.remove_file(&self.name);
    }
  }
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
    let tmp_prefix = format!(".{}.tmp.", file_name.to_string_lossy());
    cordis_fs::local::safe_open::sweep_temp_files(&parent_dir, &tmp_prefix).map_err(|e| format!("failed to sweep orphaned KV WAL temp files in {}: {e}", parent.display()))?;
    let mut file =
      Self::open_in_parent(&parent_dir, &file_name, SafeOpenOptions { read: true, ..SafeOpenOptions::append_create() }).map_err(|e| format!("failed to open KV WAL {}: {e}", path.display()))?;
    let mut file_bytes = file.metadata().map_err(|e| format!("failed to stat KV WAL {}: {e}", path.display()))?.len();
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
      }),
      group_commit: Mutex::new(GroupCommitQueue::new()),
      group_commit_cv: Condvar::new(),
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
    })
  }
  pub fn path(&self) -> &Path {
    &self.path
  }
  opt_builders! {
    with_compact_threshold_bytes(bytes: u64) => compact_threshold_bytes = AtomicU64::new(bytes.max(1));
    with_compact_threshold_ops(ops: u64) => compact_threshold_ops = AtomicU64::new(ops.max(1));
    with_max_wal_bytes(max_bytes: u64) => max_wal_bytes = AtomicU64::new(max_bytes.max(KV_WAL_MAGIC.len() as u64));
    with_max_compaction_delta_bytes(max_bytes: usize) => max_compaction_delta_bytes = AtomicUsize::new(max_bytes.max(1));
    with_sync_on_write(sync: bool) => sync_on_write = AtomicBool::new(sync);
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
  fn check_compaction_not_aborted(state: &mut WalFileState) -> Result<(), String> {
    if state.compaction_aborted {
      state.compaction_aborted = false;
      state.compaction_deltas = None;
      state.compaction_delta_bytes = 0;
      return Err("KV WAL compaction aborted: buffered compaction deltas exceeded byte cap".to_owned());
    }
    Ok(())
  }
  fn write_delta_batch(tmp: &mut TempWalFile<'_>, batch: &[Vec<u8>], written_bytes: &mut u64, delta_bytes: &mut u64, delta_ops: &mut u64, label: &str) -> Result<(), String> {
    write_all_frames(tmp.file_mut()?, batch).map_err(|e| format!("failed to write KV WAL {label}: {e}"))?;
    let batch_bytes: u64 = batch.iter().map(|f| f.len() as u64).sum();
    *written_bytes = written_bytes.saturating_add(batch_bytes);
    *delta_bytes = delta_bytes.saturating_add(batch_bytes);
    *delta_ops = delta_ops.saturating_add(batch.len() as u64);
    Ok(())
  }
  fn flush_tail_deltas(state: &mut WalFileState, tmp: &mut TempWalFile<'_>, written_bytes: &mut u64, delta_bytes: &mut u64, delta_ops: &mut u64, sync_on_write: bool) -> Result<(), String> {
    use std::io::Write;
    Self::check_compaction_not_aborted(state)?;
    let tail_deltas = state.compaction_deltas.take().unwrap_or_default();
    state.compaction_delta_bytes = 0;
    if !tail_deltas.is_empty() {
      Self::write_delta_batch(tmp, &tail_deltas, written_bytes, delta_bytes, delta_ops, "tail delta")?;
      tmp.file_mut()?.flush().map_err(|e| format!("failed to flush KV WAL tail delta: {e}"))?;
      if sync_on_write {
        tmp.file_mut()?.sync_data().map_err(|e| format!("failed to sync KV WAL tail delta: {e}"))?;
      }
    }
    Ok(())
  }
  fn write_compacted_file(&self, loaded_state: &KvLoadedState) -> Result<(), String> {
    use std::io::Write;
    const MAX_DRAIN_ROUNDS: usize = 8;
    let frames = encode_snapshot_frames(loaded_state)?;
    let tmp_name = {
      let mut state = lock(&self.inner);
      state.compact_seq = state.compact_seq.wrapping_add(1);
      let file_name = self.file_name.to_string_lossy();
      PathBuf::from(format!(".{file_name}.tmp.{}.{}", std::process::id(), state.compact_seq))
    };
    let tmp_file = Self::open_in_parent(&self.parent_dir, &tmp_name, SafeOpenOptions { read: true, append: true, ..SafeOpenOptions::write_create_new() })
      .map_err(|e| format!("failed to create KV WAL temp file {}: {e}", self.path.with_file_name(&tmp_name).display()))?;
    let mut tmp = TempWalFile { dir: &self.parent_dir, name: tmp_name, file: Some(tmp_file), committed: false };
    let mut written_bytes = KV_WAL_MAGIC.len() as u64;
    tmp.file_mut()?.write_all(KV_WAL_MAGIC).map_err(|e| format!("failed to write KV WAL temp header: {e}"))?;
    if !frames.is_empty() {
      write_all_frames(tmp.file_mut()?, &frames).map_err(|e| format!("failed to write KV WAL temp snapshot: {e}"))?;
      written_bytes = written_bytes.saturating_add(frames.iter().map(|f| f.len() as u64).sum::<u64>());
    }
    let (mut delta_ops, mut delta_bytes) = (0u64, 0u64);
    for _ in 0..MAX_DRAIN_ROUNDS {
      let batch = {
        let mut state = lock(&self.inner);
        Self::check_compaction_not_aborted(&mut state)?;
        state.compaction_deltas.as_mut().map_or_default(std::mem::take)
      };
      if batch.is_empty() {
        break;
      }
      Self::write_delta_batch(&mut tmp, &batch, &mut written_bytes, &mut delta_bytes, &mut delta_ops, "temp delta")?;
    }
    let sync_on_write = self.sync_on_write.load(Ordering::Acquire);
    tmp.file_mut()?.flush().map_err(|e| format!("failed to flush KV WAL temp file: {e}"))?;
    if sync_on_write {
      tmp.file_mut()?.sync_data().map_err(|e| format!("failed to sync KV WAL temp file: {e}"))?;
    }
    {
      let mut state = lock(&self.inner);
      Self::flush_tail_deltas(&mut state, &mut tmp, &mut written_bytes, &mut delta_bytes, &mut delta_ops, sync_on_write)?;
      #[cfg(unix)]
      {
        self.parent_dir.rename(&tmp.name, &self.parent_dir, &self.file_name).map_err(|e| format!("failed to commit compacted KV WAL {}: {e}", self.path.display()))?;
        let committed_file = tmp.commit_and_take().ok_or_else(|| "KV WAL temp file handle missing".to_owned())?;
        state.file = Some(committed_file);
      }
      #[cfg(not(unix))]
      {
        tmp.file = None;
        state.file = None;
        if let Err(e) = self.parent_dir.rename(&tmp.name, &self.parent_dir, &self.file_name) {
          state.file = self.open_wal_append_file().ok();
          return Err(format!("failed to commit compacted KV WAL {}: {e}", self.path.display()));
        }
        tmp.disarm();
        let reopened = self.open_wal_append_file().map_err(|e| format!("failed to reopen compacted KV WAL {}: {e}", self.path.display()))?;
        state.file = Some(reopened);
      }
      state.file_bytes = written_bytes;
      state.bytes_since_compact = delta_bytes;
      state.ops_since_compact = delta_ops;
      let needs_compact = delta_ops >= self.compact_threshold_ops.load(Ordering::Acquire) || delta_bytes >= self.compact_threshold_bytes.load(Ordering::Acquire);
      self.needs_compact.store(needs_compact, Ordering::Release);
    }
    #[cfg(unix)]
    if sync_on_write {
      Self::sync_parent_dir_best_effort(&self.parent_dir);
    }
    self.record_compact_success();
    Ok(())
  }
}

macro_rules! est_mutation_bytes {
  ($ty:ident, $m:expr) => {
    match $m {
      $ty::Put { store, key, value, .. } => store.len().saturating_add(key.len()).saturating_add(value.len()).saturating_add(32),
      $ty::Delete { store, key, .. } => store.len().saturating_add(key.len()).saturating_add(24),
      $ty::Batch { store, ops } => store.len().saturating_add(ops.len().saturating_mul(64)).saturating_add(32),
    }
  };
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
      raw.reserve(usize::try_from(meta_len).unwrap_or(0));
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
      replay: ReplayState,
    }
    let mut offset = KV_WAL_MAGIC.len();
    let mut bytes_since_compact = 0u64;
    let mut ops_since_compact = 0u64;
    let mut replay = ReplayState::default();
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
      let actual_hash = frame_checksum(frame_type, len_le, payload);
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
          if let Ok(mutation) = cordis_integrity::decode_postcard_with_limits::<KvMutation>(payload, MAX_WAL_FRAME_BYTES, cordis_integrity::codec::DEFAULT_MAX_POSTCARD_DEPTH) {
            replay.apply_mutation(mutation);
            bytes_since_compact = bytes_since_compact.saturating_add(frame_bytes);
            ops_since_compact = ops_since_compact.saturating_add(1);
          } else {
            truncated = true;
            break;
          }
        }
        KV_WAL_FRAME_SNAPSHOT => {
          if staged_snapshot.is_some() {
            return Err(format!("corrupt KV WAL {}: incomplete multi-chunk snapshot interrupted at offset {offset}", self.path.display()));
          }
          let snap = decode_snapshot_payload(payload).map_err(|e| format!("corrupt KV WAL {} snapshot at offset {offset}: {e}", self.path.display()))?;
          bytes_since_compact = 0;
          ops_since_compact = 0;
          replay.merge_loaded_state(snap, true);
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
          let snap =
            decode_snapshot_payload(&payload[KV_WAL_SNAPSHOT_CHUNK_META_LEN..]).map_err(|e| format!("corrupt KV WAL {} snapshot chunk {chunk_idx} at offset {offset}: {e}", self.path.display()))?;
          match staged_snapshot.as_mut() {
            None => {
              if chunk_idx != 0 {
                return Err(format!("corrupt KV WAL {}: unexpected snapshot chunk {chunk_idx}/{total_chunks} at offset {offset}", self.path.display()));
              }
              let mut staged = StagedSnapshot { next_chunk_idx: 1, total_chunks, replay: ReplayState::default() };
              staged.replay.merge_loaded_state(snap, false);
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
              staged.replay.merge_loaded_state(snap, false);
              staged.next_chunk_idx += 1;
              if staged.next_chunk_idx == staged.total_chunks
                && let Some(completed) = staged_snapshot.take()
              {
                replay = completed.replay;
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
      let trunc_file = self.open_wal_write_file().map_err(|e| format!("failed to open KV WAL {} for truncation: {e}", self.path.display()))?;
      trunc_file.set_len(offset as u64).map_err(|e| format!("failed to truncate corrupt KV WAL {}: {e}", self.path.display()))?;
      if self.sync_on_write.load(Ordering::Acquire) {
        trunc_file.sync_data().map_err(|e| format!("failed to sync truncated KV WAL {}: {e}", self.path.display()))?;
      }
      drop(trunc_file);
      state.file = None;
      let reopened = self.open_wal_append_file().map_err(|e| format!("failed to reopen KV WAL {}: {e}", self.path.display()))?;
      state.file = Some(reopened);
    }
    state.file_bytes = offset as u64;
    state.bytes_since_compact = bytes_since_compact;
    state.ops_since_compact = ops_since_compact;
    let needs_compact = ops_since_compact >= self.compact_threshold_ops.load(Ordering::Acquire) || bytes_since_compact >= self.compact_threshold_bytes.load(Ordering::Acquire);
    self.needs_compact.store(needs_compact, Ordering::Release);
    Ok(replay.into_loaded_state())
  }
  fn apply(&self, mutation: &KvMutation) -> Result<(), String> {
    self.apply_serializable(mutation, est_mutation_bytes!(KvMutation, mutation))
  }
  fn apply_ref(&self, mutation: KvMutationRef<'_>) -> Result<(), String> {
    self.apply_serializable(&mutation, est_mutation_bytes!(KvMutationRef, mutation))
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
  fn apply_serializable<T: serde::Serialize + ?Sized>(&self, mutation: &T, est_payload: usize) -> Result<(), String> {
    let frame = encode_frame_buf(KV_WAL_FRAME_MUTATION, mutation, &[], est_payload)?;
    if self.sync_on_write.load(Ordering::Acquire) { self.apply_group_commit(frame) } else { self.write_frames_locked(FrameBatch::One(frame), false) }
  }
  fn apply_group_commit(&self, frame: Vec<u8>) -> Result<(), String> {
    let (batch_id, frames) = {
      let mut q = lock(&self.group_commit);
      let my_batch = q.pending_batch_id;
      q.pending.push(frame);
      loop {
        if let Some(res) = q.take_completed(my_batch) {
          return res;
        }
        if !q.flushing {
          let batch_id = q.pending_batch_id;
          q.pending_batch_id = q.pending_batch_id.wrapping_add(1);
          q.flushing = true;
          let frames = std::mem::take(&mut q.pending);
          break (batch_id, frames);
        }
        q = self.group_commit_cv.wait(q).unwrap_or_else(std::sync::PoisonError::into_inner);
      }
    };
    let follower_count = frames.len().saturating_sub(1);
    let mut leader_guard = LeaderGuard { queue: &self.group_commit, cv: &self.group_commit_cv, batch_id, follower_count, completed: false };
    let res = self.write_frames_locked(FrameBatch::Many(frames), true);
    {
      let mut q = lock(&self.group_commit);
      q.finish_batch(batch_id, follower_count, &res);
      leader_guard.completed = true;
      self.group_commit_cv.notify_all();
    }
    res
  }
  fn write_frames_locked(&self, batch: FrameBatch, sync: bool) -> Result<(), String> {
    use std::io::{Seek, SeekFrom, Write};
    let frames = batch.as_slice();
    let mut state = lock(&self.inner);
    let prev_len = state.file_bytes;
    let write_res: Result<(), String> = {
      let file = state.file.as_mut().ok_or_else(|| format!("KV WAL {} handle is detached", self.path.display()))?;
      let res: Result<(), String> = (|| {
        write_all_frames(file, frames).map_err(|e| format!("failed to append KV WAL {}: {e}", self.path.display()))?;
        file.flush().map_err(|e| format!("failed to flush KV WAL {}: {e}", self.path.display()))?;
        if sync {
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
    let total_bytes: usize = frames.iter().map(Vec::len).sum();
    let total_bytes_u64 = total_bytes as u64;
    let frame_count = frames.len() as u64;
    state.file_bytes = state.file_bytes.saturating_add(total_bytes_u64);
    state.bytes_since_compact = state.bytes_since_compact.saturating_add(total_bytes_u64);
    state.ops_since_compact = state.ops_since_compact.saturating_add(frame_count);
    if state.compaction_deltas.is_some() {
      let next_bytes = state.compaction_delta_bytes.saturating_add(total_bytes);
      if next_bytes > self.max_compaction_delta_bytes.load(Ordering::Acquire) {
        state.compaction_deltas = None;
        state.compaction_delta_bytes = 0;
        state.compaction_aborted = true;
      } else {
        state.compaction_delta_bytes = next_bytes;
        if let Some(deltas) = state.compaction_deltas.as_mut() {
          batch.push_into(deltas);
        }
      }
    }
    if state.ops_since_compact >= self.compact_threshold_ops.load(Ordering::Acquire) || state.bytes_since_compact >= self.compact_threshold_bytes.load(Ordering::Acquire) {
      self.needs_compact.store(true, Ordering::Release);
    }
    Ok(())
  }
  fn begin_compaction_deltas(&self) -> DeltaResetGuard<'_> {
    {
      let mut s = lock(&self.inner);
      s.compaction_deltas = Some(Vec::new());
      s.compaction_delta_bytes = 0;
      s.compaction_aborted = false;
    }
    DeltaResetGuard(&self.inner)
  }
  fn run_compact_live_locked(&self, collect: &mut dyn FnMut() -> KvLoadedState) -> Result<(), String> {
    let _reset_guard = self.begin_compaction_deltas();
    let loaded_state = collect();
    self.write_compacted_file(&loaded_state).inspect_err(|_| self.record_compact_failure())
  }
}
