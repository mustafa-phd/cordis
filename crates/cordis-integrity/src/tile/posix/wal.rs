use super::super::*;
use crate::codec::{encode_postcard_append_bounded, varint_u64_len, write_varint_u64};
use crate::hash::blake3_hash;
use crate::posix::PosixRoot;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::borrow::Cow;
use std::collections::HashSet;
use std::fs::File;
use std::hash::Hash;
use std::io::{Seek as _, SeekFrom, Write as _};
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

fn finish_wal_frame(mut frame: Vec<u8>) -> Vec<u8> {
  let payload = &frame[WAL_HEADER_LEN..];
  let len_bytes = (payload.len() as u32).to_le_bytes();
  let cksum = blake3_hash(payload);
  frame[..4].copy_from_slice(&len_bytes);
  frame[4..WAL_HEADER_LEN].copy_from_slice(&cksum.as_bytes()[..4]);
  frame
}

pub(super) fn encode_wal_frame<T: Serialize>(start_width: u16, items: &[T], max_payload: usize, kind: &'static str) -> Result<Vec<u8>, IntegrityError> {
  let rec = WalRecordRef { start_width, items };
  let mut frame = Vec::with_capacity(WAL_HEADER_LEN + 256usize.min(max_payload));
  frame.extend_from_slice(&[0u8; WAL_HEADER_LEN]);
  encode_postcard_append_bounded(&rec, &mut frame, max_payload).map_err(|err| map_encode_bounded_err(&rec, err, kind))?;
  Ok(finish_wal_frame(frame))
}

pub(super) fn encode_single_wal_frame(start_width: u16, encoded_entry: &[u8], max_payload: usize, kind: &'static str) -> Result<Vec<u8>, IntegrityError> {
  let payload_len = varint_u64_len(u64::from(start_width)) + 1 + encoded_entry.len();
  check_limit(payload_len, max_payload, kind)?;
  let mut frame = Vec::with_capacity(WAL_HEADER_LEN + payload_len);
  frame.extend_from_slice(&[0u8; WAL_HEADER_LEN]);
  write_varint_u64(&mut frame, u64::from(start_width));
  frame.push(1);
  frame.extend_from_slice(encoded_entry);
  Ok(finish_wal_frame(frame))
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
    use std::io::Read as _;
    let mut f = lock_file;
    (f.seek(SeekFrom::Start(0)).is_ok() && f.read_exact(&mut buf).is_ok()).then(|| u64::from_le_bytes(buf))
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

pub(super) fn write_lock_gen(root: &PosixRoot, lock_rel: &Path, lock_file: &mut File, generation: u64) -> Result<(), IntegrityError> {
  lock_file.seek(SeekFrom::Start(0)).and_then(|_| lock_file.write_all(&generation.to_le_bytes())).map_err(|e| root.rel_err(lock_rel, &e))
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
pub(super) struct ActiveIndex {
  pub(super) local_gen: u64,
  pub(super) lock_reader: Option<Arc<File>>,
  pub(super) hash_tiles: FxHashMap<(u8, u64), ActiveTile<Blake3Hash>>,
  pub(super) data_tiles: FxHashMap<u64, ActiveTile<LedgerEntry>>,
}

pub(super) struct IncomingTile<'a, K, V> {
  pub(super) key: K,
  pub(super) items: &'a [V],
  pub(super) full_rel: PathBuf,
  pub(super) pdir: PathBuf,
  pub(super) wal_rel: PathBuf,
  pub(super) pre_encoded_full: Option<Cow<'a, [u8]>>,
  pub(super) pre_encoded_entry: Option<&'a [u8]>,
  pub(super) prior_width: Option<usize>,
  pub(super) prefix_digest: Option<Blake3Hash>,
}

pub(super) enum TileAction<'a, K, V> {
  NoOp { prune_pdir: Option<(PathBuf, usize)> },
  PromoteFull { key: K, full_rel: PathBuf, pdir: PathBuf, bytes: Cow<'a, [u8]> },
  AppendWal { pending: PendingWal<K, V>, prune_legacy_below: Option<usize> },
}

pub(super) struct PendingWal<K, V> {
  pub(super) key: K,
  pub(super) pdir: PathBuf,
  pub(super) wal_rel: PathBuf,
  pub(super) prev_len: u64,
  pub(super) created_new: bool,
  pub(super) had_legacy_partials: bool,
  pub(super) frame: Vec<u8>,
  pub(super) base_items: Option<Vec<V>>,
  pub(super) delta_items: Vec<V>,
}

pub(super) struct DoneWal<K, V> {
  pub(super) key: K,
  pub(super) wal_rel: PathBuf,
  pub(super) base_items: Option<Vec<V>>,
  pub(super) delta_items: Vec<V>,
  pub(super) wal_file: Option<Arc<File>>,
  pub(super) wal_len: u64,
}

pub(super) enum WalRollbackKey {
  Hash((u8, u64)),
  Data(u64),
}

pub(super) struct WalRollback {
  pub(super) key: WalRollbackKey,
  pub(super) pdir: PathBuf,
  pub(super) wal_rel: PathBuf,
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

fn apply_done_wal<K: Eq + Hash, V>(map: &mut FxHashMap<K, ActiveTile<V>>, done: DoneWal<K, V>, codec: &TileCodec<V>) {
  if let Some(active) = map.get_mut(&done.key) {
    active.prefix_digest = (codec.fold_prefix_digest)(active.prefix_digest, &done.delta_items);
    active.items.extend(done.delta_items);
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
    items.extend(done.delta_items);
    let prefix_digest = (codec.fold_prefix_digest)(Blake3Hash::ZERO, &items);
    map.insert(done.key, ActiveTile { items, wal_file: done.wal_file, wal_len: done.wal_len, prefix_digest });
  }
}

pub(super) struct DomainBatch<K, V> {
  pub(super) promoted: Vec<K>,
  pub(super) pending: Vec<PendingWal<K, V>>,
  pub(super) done: Vec<DoneWal<K, V>>,
}
impl<K, V> Default for DomainBatch<K, V> {
  fn default() -> Self {
    Self { promoted: Vec::new(), pending: Vec::new(), done: Vec::new() }
  }
}
impl<K: Eq + Hash + Copy, V: Clone> DomainBatch<K, V> {
  pub(super) fn stage(
    &mut self, store: &PosixTileStore, action: TileAction<'_, K, V>, staged: &mut Vec<(crate::fs_confinement::TempFileGuard, PathBuf)>, prunes: &mut Vec<(PathBuf, usize)>,
  ) -> Result<(), IntegrityError> {
    store.stage_tile_action(action, staged, prunes, |k| self.promoted.push(k), |p| self.pending.push(p))
  }
  pub(super) fn append(
    &mut self, store: &PosixTileStore, map: &mut FxHashMap<K, ActiveTile<V>>, mk_rb: impl Fn(K) -> WalRollbackKey, wal_rollbacks: &mut Vec<WalRollback>, synced_dirs: &mut HashSet<PathBuf>,
  ) -> Result<(), IntegrityError> {
    self.done.reserve(self.pending.len());
    for p in self.pending.drain(..) {
      let rb_key = mk_rb(p.key);
      self.done.push(store.append_pending_wal(p, map, rb_key, wal_rollbacks, synced_dirs)?);
    }
    Ok(())
  }
  pub(super) fn sync_wals(&self, store: &PosixTileStore) -> Result<(), IntegrityError> {
    for d in &self.done {
      if let Some(ref f) = d.wal_file {
        f.sync_data().map_err(|e| store.root.rel_err(&d.wal_rel, &e))?;
      }
    }
    Ok(())
  }
  pub(super) fn finish(self, map: &mut FxHashMap<K, ActiveTile<V>>, codec: &TileCodec<V>) {
    self.done.into_iter().for_each(|d| apply_done_wal(map, d, codec));
    self.promoted.into_iter().for_each(|k| _ = map.remove(&k));
  }
}
