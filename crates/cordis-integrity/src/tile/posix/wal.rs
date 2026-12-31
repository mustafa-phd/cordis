use super::super::*;
use crate::codec::{encode_postcard_append_bounded, varint_u64_len, write_varint_u64};
use crate::fxhash::FxHashSet;
use crate::hash::blake3_hash;
use crate::posix::PosixRoot;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::borrow::Cow;
use std::fs::File;
use std::hash::Hash;
use std::ops::{Deref, DerefMut, Range};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub(super) const WAL_FILE_NAME: &str = "wal";
const WAL_HEADER_LEN: usize = 8;
const WAL_WIDTH_PREFIX_MAX_BYTES: usize = 2;
const MAX_HASH_WAL_BYTES: usize = FULL_TILE_BYTES * 2;
const MAX_DATA_WAL_RECORD_BYTES: usize = MAX_DATA_TILE_BYTES + WAL_WIDTH_PREFIX_MAX_BYTES;
const MAX_DATA_WAL_BYTES: usize = MAX_DATA_TILE_BYTES + 64 * 1024;

#[derive(Deserialize)]
struct WalRecord<T> {
  start_width: u16,
  items: Vec<T>,
}
#[derive(Serialize)]
struct WalRecordRef<'a, T> {
  start_width: u16,
  items: &'a [T],
}

fn finish_wal_frame_at(buf: &mut [u8], start: usize) -> Range<usize> {
  let frame = &mut buf[start..];
  let payload = &frame[WAL_HEADER_LEN..];
  let len_bytes = (payload.len() as u32).to_le_bytes();
  let cksum = blake3_hash(payload);
  frame[..4].copy_from_slice(&len_bytes);
  frame[4..WAL_HEADER_LEN].copy_from_slice(&cksum.as_bytes()[..4]);
  start..buf.len()
}

pub(super) fn encode_wal_frame_into<T: Serialize>(start_width: u16, items: &[T], max_payload: usize, kind: &'static str, buf: &mut Vec<u8>) -> Result<Range<usize>, IntegrityError> {
  let rec = WalRecordRef { start_width, items };
  let start = buf.len();
  buf.extend_from_slice(&[0u8; WAL_HEADER_LEN]);
  if let Err(err) = encode_postcard_append_bounded(&rec, buf, max_payload) {
    buf.truncate(start);
    return Err(map_encode_bounded_err(&rec, err, kind));
  }
  Ok(finish_wal_frame_at(buf, start))
}

pub(super) fn encode_single_wal_frame_into(start_width: u16, encoded_entry: &[u8], max_payload: usize, kind: &'static str, buf: &mut Vec<u8>) -> Result<Range<usize>, IntegrityError> {
  let payload_len = varint_u64_len(u64::from(start_width)) + 1 + encoded_entry.len();
  check_limit(payload_len, max_payload, kind)?;
  let start = buf.len();
  buf.reserve(WAL_HEADER_LEN + payload_len);
  buf.extend_from_slice(&[0u8; WAL_HEADER_LEN]);
  write_varint_u64(buf, u64::from(start_width));
  buf.push(1);
  buf.extend_from_slice(encoded_entry);
  Ok(finish_wal_frame_at(buf, start))
}

pub(super) fn replay_wal<T: DeserializeOwned>(bytes: &[u8], max_rec_bytes: usize, mut validate: impl FnMut(&[T]) -> bool) -> (Vec<T>, usize) {
  let (mut out, mut off) = (Vec::new(), 0usize);
  while bytes.len().saturating_sub(off) >= WAL_HEADER_LEN {
    let rec_len = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]) as usize;
    let cksum = &bytes[off + 4..off + 8];
    let Some(end) = off.checked_add(WAL_HEADER_LEN).and_then(|s| s.checked_add(rec_len)) else { break };
    if rec_len == 0 || rec_len > max_rec_bytes || end > bytes.len() {
      break;
    }
    let payload = &bytes[off + WAL_HEADER_LEN..end];
    if &blake3_hash(payload).as_bytes()[..4] != cksum {
      break;
    }
    let Ok(rec) = decode_postcard_with_limits::<WalRecord<T>>(payload, max_rec_bytes, DEFAULT_MAX_POSTCARD_DEPTH) else { break };
    if usize::from(rec.start_width) != out.len() || rec.items.is_empty() || out.len() + rec.items.len() >= TILE_WIDTH || !validate(&rec.items) {
      break;
    }
    out.extend(rec.items);
    off = end;
  }
  (out, off)
}

fn validate_data_wal_items(items: &[LedgerEntry]) -> bool {
  items.iter().all(|e| e.kind.len() <= DEFAULT_LEDGER_MAX_KIND_BYTES)
}

pub(super) fn read_lock_gen(lock_file: &File) -> u64 {
  read_lock_gen_opt(lock_file).unwrap_or(0)
}

pub(super) fn read_lock_gen_opt(lock_file: &File) -> Option<u64> {
  let mut buf = [0u8; 8];
  #[cfg(unix)]
  {
    use std::os::unix::fs::FileExt;
    lock_file.read_exact_at(&mut buf, 0).ok().map(|()| u64::from_le_bytes(buf))
  }
  #[cfg(not(unix))]
  {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let mut f = lock_file;
    (f.seek(SeekFrom::Start(0)).is_ok() && f.read_exact(&mut buf).is_ok()).then(|| u64::from_le_bytes(buf))
  }
}

pub(super) fn write_all_at_offset(file: &File, offset: u64, bytes: &[u8]) -> std::io::Result<()> {
  #[cfg(unix)]
  {
    use std::os::unix::fs::FileExt;
    file.write_all_at(bytes, offset)
  }
  #[cfg(not(unix))]
  {
    use std::io::{Seek as _, SeekFrom, Write as _};
    let mut f = file;
    f.seek(SeekFrom::Start(offset))?;
    f.write_all(bytes)
  }
}

pub(super) fn lock_file_is_linked(f: &File) -> bool {
  let Ok(meta) = f.metadata() else { return false };
  #[cfg(unix)]
  {
    use std::os::unix::fs::MetadataExt;
    meta.is_file() && meta.nlink() > 0
  }
  #[cfg(not(unix))]
  {
    meta.is_file()
  }
}

pub(super) fn wal_file_matches_len(f: &File, expected_len: u64) -> bool {
  let Ok(meta) = f.metadata() else { return false };
  #[cfg(unix)]
  {
    use std::os::unix::fs::MetadataExt;
    meta.is_file() && meta.nlink() > 0 && meta.len() == expected_len
  }
  #[cfg(not(unix))]
  {
    meta.is_file() && meta.len() == expected_len
  }
}

pub(super) fn write_lock_gen(root: &PosixRoot, lock_rel: &Path, lock_file: &File, generation: u64) -> Result<(), IntegrityError> {
  write_all_at_offset(lock_file, 0, &generation.to_le_bytes()).map_err(|e| root.rel_err(lock_rel, &e))
}

pub(super) struct DiskGenRead {
  pub(super) disk_gen: Option<u64>,
  pub(super) new_reader: Option<Arc<File>>,
  pub(super) unlinked: bool,
}

pub(super) struct ActiveTile<V> {
  pub(super) items: Vec<V>,
  pub(super) wal_file: Option<Arc<File>>,
  pub(super) wal_len: u64,
  pub(super) prefix_digest: Blake3Hash,
}

#[derive(Default)]
pub(super) struct CommitScratch {
  pub(super) frame_buf: Vec<u8>,
  pub(super) staged_full: Vec<(crate::fs_confinement::TempFileGuard, PathBuf)>,
  pub(super) prunes: Vec<(PathBuf, usize)>,
  pub(super) wal_rollbacks: Vec<WalRollback>,
  pub(super) published_full: Vec<PathBuf>,
  pub(super) synced_dirs: FxHashSet<PathBuf>,
  pub(super) data_promoted: Vec<u64>,
  pub(super) hash_promoted: Vec<(u8, u64)>,
}

impl CommitScratch {
  pub(super) fn clear(&mut self) {
    self.frame_buf.clear();
    self.staged_full.clear();
    self.prunes.clear();
    self.wal_rollbacks.clear();
    self.published_full.clear();
    self.synced_dirs.clear();
    self.data_promoted.clear();
    self.hash_promoted.clear();
  }
}

pub(super) struct CommitScratchGuard<'a> {
  scratch: &'a mut CommitScratch,
}

impl<'a> CommitScratchGuard<'a> {
  pub(super) fn new(scratch: &'a mut CommitScratch) -> Self {
    scratch.clear();
    Self { scratch }
  }
}

impl Deref for CommitScratchGuard<'_> {
  type Target = CommitScratch;
  fn deref(&self) -> &Self::Target {
    self.scratch
  }
}

impl DerefMut for CommitScratchGuard<'_> {
  fn deref_mut(&mut self) -> &mut Self::Target {
    self.scratch
  }
}

impl Drop for CommitScratchGuard<'_> {
  fn drop(&mut self) {
    self.scratch.clear();
  }
}

#[derive(Default)]
pub(super) struct ActiveIndex {
  pub(super) local_gen: u64,
  pub(super) lock_reader: Option<Arc<File>>,
  pub(super) hash_tiles: FxHashMap<(u8, u64), ActiveTile<Blake3Hash>>,
  pub(super) data_tiles: FxHashMap<u64, ActiveTile<LedgerEntry>>,
  pub(super) scratch: CommitScratch,
}

pub(super) trait TileKey: Eq + Hash + Copy {
  fn full_rel(self, store: &PosixTileStore) -> Result<PathBuf, IntegrityError>;
  fn pdir(self, store: &PosixTileStore) -> Result<PathBuf, IntegrityError> {
    Ok(partial_rel_dir_for(self.full_rel(store)?))
  }
  fn wal_rel(self, store: &PosixTileStore) -> Result<PathBuf, IntegrityError> {
    Ok(wal_rel_for_pdir(&self.pdir(store)?))
  }
  fn wal_rel_best_effort(self, store: &PosixTileStore) -> PathBuf {
    self.wal_rel(store).unwrap_or_else(|_| PathBuf::from(WAL_FILE_NAME))
  }
  fn rollback_key(self) -> WalRollbackKey;
}

impl TileKey for (u8, u64) {
  fn full_rel(self, store: &PosixTileStore) -> Result<PathBuf, IntegrityError> {
    store.tile_rel_path(self.0, self.1, TILE_WIDTH)
  }
  fn rollback_key(self) -> WalRollbackKey {
    WalRollbackKey::Hash(self)
  }
}

impl TileKey for u64 {
  fn full_rel(self, store: &PosixTileStore) -> Result<PathBuf, IntegrityError> {
    store.data_tile_rel_path(self, TILE_WIDTH)
  }
  fn rollback_key(self) -> WalRollbackKey {
    WalRollbackKey::Data(self)
  }
}

pub(super) struct IncomingTile<'a, K, V> {
  pub(super) key: K,
  pub(super) items: &'a [V],
  pub(super) pre_encoded_full: Option<Cow<'a, [u8]>>,
  pub(super) pre_encoded_entry: Option<&'a [u8]>,
  pub(super) prior_width: Option<usize>,
  pub(super) prefix_digest: Option<Blake3Hash>,
}

pub(super) enum TileAction<'a, K, V> {
  NoOp { prune_pdir: Option<(PathBuf, usize)> },
  PromoteFull { key: K, full_rel: PathBuf, pdir: PathBuf, bytes: Cow<'a, [u8]> },
  AppendWal { pending: PendingWal<'a, K, V>, prune_legacy_below: Option<usize> },
}

pub(super) struct PendingWal<'a, K, V> {
  pub(super) key: K,
  pub(super) pdir: Option<PathBuf>,
  pub(super) prev_len: u64,
  pub(super) created_new: bool,
  pub(super) had_legacy_partials: bool,
  pub(super) frame_range: Range<usize>,
  pub(super) base_items: Option<Vec<V>>,
  pub(super) delta_items: &'a [V],
}

pub(super) struct DoneWal<'a, K, V> {
  pub(super) key: K,
  pub(super) base_items: Option<Vec<V>>,
  pub(super) delta_items: &'a [V],
  pub(super) wal_file: Option<Arc<File>>,
  pub(super) wal_len: u64,
}

#[derive(Clone, Copy)]
pub(super) enum WalRollbackKey {
  Hash((u8, u64)),
  Data(u64),
}

impl WalRollbackKey {
  pub(super) fn pdir_and_wal_rel(self, store: &PosixTileStore) -> Result<(PathBuf, PathBuf), IntegrityError> {
    let pdir = match self {
      Self::Hash(key) => key.pdir(store)?,
      Self::Data(idx) => idx.pdir(store)?,
    };
    let wal_rel = wal_rel_for_pdir(&pdir);
    Ok((pdir, wal_rel))
  }
}

#[derive(Clone, Copy)]
pub(super) struct WalRollback {
  pub(super) key: WalRollbackKey,
  pub(super) prev_len: u64,
  pub(super) created_new: bool,
  pub(super) had_legacy_partials: bool,
}

type TileDecodeFn<V> = fn(&[u8], usize, usize) -> Result<Vec<V>, IntegrityError>;

pub(super) struct TileCodec<V> {
  pub(super) is_data: bool,
  pub(super) limit_kind: &'static str,
  pub(super) max_wal_bytes: usize,
  pub(super) max_rec_bytes: usize,
  pub(super) validate_wal: fn(&[V]) -> bool,
  pub(super) max_tile_bytes: fn(usize) -> usize,
  pub(super) decode_tile: TileDecodeFn<V>,
  pub(super) encode_full: fn(&[V]) -> Result<Vec<u8>, IntegrityError>,
  pub(super) fold_prefix_digest: fn(Blake3Hash, &[V]) -> Blake3Hash,
}

fn decode_hash_tile(bytes: &[u8], expected_hashes: usize, truncate_to: usize) -> Result<Vec<Blake3Hash>, IntegrityError> {
  let expected = expected_hashes * TILE_HASH_LEN;
  (bytes.len() == expected).then_some(()).ok_or(IntegrityError::InvalidLength { kind: "merkle tile bytes", expected, actual: bytes.len() })?;
  Ok(bytes.as_chunks::<TILE_HASH_LEN>().0[..truncate_to.min(expected_hashes)].iter().map(|&c| Blake3Hash::from_bytes(c)).collect())
}
fn decode_data_tile_truncated(bytes: &[u8], expected_entries: usize, truncate_to: usize) -> Result<Vec<LedgerEntry>, IntegrityError> {
  let mut entries = decode_data_tile(bytes, expected_entries)?;
  entries.truncate(truncate_to.min(expected_entries));
  Ok(entries)
}

pub(super) const HASH_CODEC: TileCodec<Blake3Hash> = TileCodec {
  is_data: false,
  limit_kind: "merkle tile bytes",
  max_wal_bytes: MAX_HASH_WAL_BYTES,
  max_rec_bytes: FULL_TILE_BYTES,
  validate_wal: |_| true,
  max_tile_bytes: |w| (w * TILE_HASH_LEN).min(FULL_TILE_BYTES),
  decode_tile: decode_hash_tile,
  encode_full: |h| Ok(encode_hash_tile(h)),
  fold_prefix_digest: fold_hash_prefix_digest,
};
pub(super) const DATA_CODEC: TileCodec<LedgerEntry> = TileCodec {
  is_data: true,
  limit_kind: "data tile bytes",
  max_wal_bytes: MAX_DATA_WAL_BYTES,
  max_rec_bytes: MAX_DATA_WAL_RECORD_BYTES,
  validate_wal: validate_data_wal_items,
  max_tile_bytes: |_| MAX_DATA_TILE_BYTES,
  decode_tile: decode_data_tile_truncated,
  encode_full: encode_data_tile,
  fold_prefix_digest: fold_data_prefix_digest,
};

pub(super) fn partial_rel_dir_for(full_rel: PathBuf) -> PathBuf {
  let mut os = full_rel.into_os_string();
  os.push(".p");
  PathBuf::from(os)
}
pub(super) fn wal_rel_for_pdir(pdir: &Path) -> PathBuf {
  pdir.join(WAL_FILE_NAME)
}

fn apply_done_wal<K: Eq + Hash, V: Clone>(map: &mut FxHashMap<K, ActiveTile<V>>, done: DoneWal<'_, K, V>, codec: &TileCodec<V>) {
  if let Some(active) = map.get_mut(&done.key) {
    active.prefix_digest = (codec.fold_prefix_digest)(active.prefix_digest, done.delta_items);
    active.items.extend_from_slice(done.delta_items);
    active.wal_file = done.wal_file;
    active.wal_len = done.wal_len;
  } else {
    let mut items = match done.base_items {
      Some(mut base) => {
        base.reserve(TILE_WIDTH.saturating_sub(base.len()));
        base
      }
      None => Vec::with_capacity(TILE_WIDTH),
    };
    items.extend_from_slice(done.delta_items);
    let prefix_digest = (codec.fold_prefix_digest)(Blake3Hash::ZERO, &items);
    map.insert(done.key, ActiveTile { items, wal_file: done.wal_file, wal_len: done.wal_len, prefix_digest });
  }
}

enum SmallList<T, const N: usize> {
  Inline { items: [Option<T>; N], len: usize },
  Heap(Vec<T>),
}

impl<T, const N: usize> Default for SmallList<T, N> {
  fn default() -> Self {
    Self::Inline { items: [const { None }; N], len: 0 }
  }
}

impl<T, const N: usize> SmallList<T, N> {
  fn push(&mut self, value: T) {
    match self {
      Self::Inline { items, len } if *len < N => {
        items[*len] = Some(value);
        *len += 1;
      }
      Self::Inline { items, len } => {
        let mut vec = Vec::with_capacity(N.saturating_mul(2).max(2));
        vec.extend(items[..*len].iter_mut().filter_map(Option::take));
        vec.push(value);
        *self = Self::Heap(vec);
      }
      Self::Heap(vec) => vec.push(value),
    }
  }
  fn try_for_each_ref<E>(&self, mut f: impl FnMut(&T) -> Result<(), E>) -> Result<(), E> {
    match self {
      Self::Inline { items, len } => items[..*len].iter().flatten().try_for_each(&mut f),
      Self::Heap(vec) => vec.iter().try_for_each(&mut f),
    }
  }
  fn try_drain<E>(&mut self, mut f: impl FnMut(T) -> Result<(), E>) -> Result<(), E> {
    match self {
      Self::Inline { items, len } => {
        let count = core::mem::replace(len, 0);
        for slot in &mut items[..count] {
          if let Some(v) = slot.take() {
            f(v)?;
          }
        }
        Ok(())
      }
      Self::Heap(vec) => {
        for v in vec.drain(..) {
          f(v)?;
        }
        Ok(())
      }
    }
  }
  fn into_for_each(self, mut f: impl FnMut(T)) {
    match self {
      Self::Inline { items, len } => {
        for v in items.into_iter().take(len).flatten() {
          f(v);
        }
      }
      Self::Heap(vec) => vec.into_iter().for_each(f),
    }
  }
}

pub(super) struct DomainBatch<'a, K, V, const N: usize> {
  pending: SmallList<PendingWal<'a, K, V>, N>,
  done: SmallList<DoneWal<'a, K, V>, N>,
}
impl<K, V, const N: usize> Default for DomainBatch<'_, K, V, N> {
  fn default() -> Self {
    Self { pending: SmallList::default(), done: SmallList::default() }
  }
}
impl<'a, K: TileKey, V: Clone, const N: usize> DomainBatch<'a, K, V, N> {
  pub(super) fn stage(
    &mut self, store: &PosixTileStore, action: TileAction<'a, K, V>, staged: &mut Vec<(crate::fs_confinement::TempFileGuard, PathBuf)>, prunes: &mut Vec<(PathBuf, usize)>, promoted: &mut Vec<K>,
  ) -> Result<(), IntegrityError> {
    store.stage_tile_action(action, staged, prunes, |k| promoted.push(k), |p| self.pending.push(p))
  }
  pub(super) fn append(
    &mut self, store: &PosixTileStore, map: &mut FxHashMap<K, ActiveTile<V>>, frame_buf: &[u8], wal_rollbacks: &mut Vec<WalRollback>, synced_dirs: &mut FxHashSet<PathBuf>,
  ) -> Result<(), IntegrityError> {
    self.pending.try_drain(|p| {
      let done = store.append_pending_wal(p, map, frame_buf, wal_rollbacks, synced_dirs)?;
      self.done.push(done);
      Ok(())
    })
  }
  pub(super) fn sync_wals(&self, store: &PosixTileStore) -> Result<(), IntegrityError> {
    self.done.try_for_each_ref(|d| {
      if let Some(ref f) = d.wal_file {
        f.sync_data().map_err(|e| store.root.rel_err(&d.key.wal_rel_best_effort(store), &e))?;
      }
      Ok(())
    })
  }
  pub(super) fn finish(self, map: &mut FxHashMap<K, ActiveTile<V>>, promoted: &mut Vec<K>, codec: &TileCodec<V>) {
    self.done.into_for_each(|d| apply_done_wal(map, d, codec));
    promoted.drain(..).for_each(|k| _ = map.remove(&k));
  }
}
