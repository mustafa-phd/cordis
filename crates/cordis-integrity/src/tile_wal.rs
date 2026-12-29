use super::*;
use crate::fs_confinement::open_dir_step;
use crate::fxhash::fx_hash_str;
use crate::hash::blake3_hash;
use crate::posix::PosixRoot;
use cap_std::fs::Dir as CapDir;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::borrow::Cow;
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs::File;
use std::hash::Hash;
use std::io::{ErrorKind, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const WAL_FILE_NAME: &str = "wal";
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

fn encode_wal_frame<T: Serialize>(start_width: u16, items: &[T], max_payload: usize, kind: &'static str) -> Result<Vec<u8>, IntegrityError> {
  let rec = WalRecordRef { start_width, items };
  let payload = encode_postcard_bounded(&rec, max_payload).map_err(|err| map_encode_bounded_err(&rec, err, kind))?;
  let cksum = blake3_hash(&payload);
  let mut frame = Vec::with_capacity(WAL_HEADER_LEN + payload.len());
  frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
  frame.extend_from_slice(&cksum.as_bytes()[..4]);
  frame.extend_from_slice(&payload);
  Ok(frame)
}

fn replay_wal<T: DeserializeOwned>(bytes: &[u8], max_rec_bytes: usize, mut validate: impl FnMut(&[T]) -> bool) -> (Vec<T>, usize) {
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

fn read_lock_gen(lock_file: &mut File) -> u64 {
  read_lock_gen_opt(lock_file).unwrap_or(0)
}

fn read_lock_gen_opt(lock_file: &mut File) -> Option<u64> {
  let mut buf = [0u8; 8];
  #[cfg(unix)]
  {
    use std::os::unix::fs::FileExt;
    lock_file.read_exact_at(&mut buf, 0).ok().map(|()| u64::from_le_bytes(buf))
  }
  #[cfg(not(unix))]
  {
    use std::io::Read as _;
    (lock_file.seek(SeekFrom::Start(0)).is_ok() && lock_file.read_exact(&mut buf).is_ok()).then(|| u64::from_le_bytes(buf))
  }
}

fn wal_file_matches_len(f: &File, expected_len: u64) -> bool {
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

fn write_lock_gen(lock_file: &mut File, generation: u64) {
  if lock_file.seek(SeekFrom::Start(0)).is_ok() {
    let _ = lock_file.write_all(&generation.to_le_bytes());
  }
}

struct ActiveTile<V> {
  items: Vec<V>,
  wal_file: Option<File>,
  wal_len: u64,
  prefix_digest: Blake3Hash,
}
#[derive(Default)]
struct ActiveIndex {
  local_gen: u64,
  lock_reader: Option<File>,
  hash_tiles: FxHashMap<(u8, u64), ActiveTile<Blake3Hash>>,
  data_tiles: FxHashMap<u64, ActiveTile<LedgerEntry>>,
}

struct IncomingTile<'a, K, V> {
  key: K,
  items: &'a [V],
  full_rel: PathBuf,
  pdir: PathBuf,
  wal_rel: PathBuf,
  pre_encoded_full: Option<Cow<'a, [u8]>>,
  prior_width: Option<usize>,
  prefix_digest: Option<Blake3Hash>,
}

enum TileAction<'a, K, V> {
  NoOp { prune_pdir: Option<(PathBuf, usize)> },
  PromoteFull { key: K, full_rel: PathBuf, pdir: PathBuf, bytes: Cow<'a, [u8]> },
  AppendWal { pending: PendingWal<K, V>, prune_legacy_below: Option<usize> },
}

struct PendingWal<K, V> {
  key: K,
  pdir: PathBuf,
  wal_rel: PathBuf,
  prev_len: u64,
  created_new: bool,
  had_legacy_partials: bool,
  frame: Vec<u8>,
  base_items: Option<Vec<V>>,
  delta_items: Vec<V>,
}

struct DoneWal<K, V> {
  key: K,
  wal_rel: PathBuf,
  base_items: Option<Vec<V>>,
  delta_items: Vec<V>,
  wal_file: Option<File>,
  wal_len: u64,
}

enum WalRollbackKey {
  Hash((u8, u64)),
  Data(u64),
}

struct WalRollback {
  key: WalRollbackKey,
  pdir: PathBuf,
  wal_rel: PathBuf,
  prev_len: u64,
  created_new: bool,
  had_legacy_partials: bool,
}

type TileDecodeFn<V> = fn(&[u8], usize, usize) -> Result<Vec<V>, IntegrityError>;

struct TileCodec<V> {
  is_data: bool,
  limit_kind: &'static str,
  max_wal_bytes: usize,
  max_rec_bytes: usize,
  validate_wal: fn(&[V]) -> bool,
  max_tile_bytes: fn(usize) -> usize,
  decode_tile: TileDecodeFn<V>,
  encode_full: fn(&[V]) -> Result<Vec<u8>, IntegrityError>,
  fold_prefix_digest: fn(Blake3Hash, &[V]) -> Blake3Hash,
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

const HASH_CODEC: TileCodec<Blake3Hash> = TileCodec {
  is_data: false,
  limit_kind: "merkle tile bytes",
  max_wal_bytes: MAX_HASH_WAL_BYTES,
  max_rec_bytes: FULL_TILE_BYTES,
  validate_wal: |_| true,
  max_tile_bytes: |w| (w * TILE_HASH_LEN).min(FULL_TILE_BYTES),
  decode_tile: decode_hash_tile,
  encode_full: |h| Ok(encode_hash_tile_bytes(h)),
  fold_prefix_digest: fold_hash_prefix_digest,
};
const DATA_CODEC: TileCodec<LedgerEntry> = TileCodec {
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

fn encode_hash_tile_bytes(hashes: &[Blake3Hash]) -> Vec<u8> {
  let mut bytes = Vec::with_capacity(hashes.len() * TILE_HASH_LEN);
  hashes.iter().for_each(|h| bytes.extend_from_slice(h.as_bytes()));
  bytes
}
fn parse_partial_width(name: &OsStr) -> Option<usize> {
  name.to_str().filter(|s| !s.is_empty() && !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit()))?.parse::<usize>().ok().filter(|&w| w < TILE_WIDTH)
}
fn parse_3digit(s: &str) -> Option<u64> {
  (s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse::<u64>().ok()).flatten()
}
fn partial_rel_dir_for(full_rel: PathBuf) -> PathBuf {
  let mut os = full_rel.into_os_string();
  os.push(".p");
  PathBuf::from(os)
}
fn wal_rel_for_pdir(pdir: &Path) -> PathBuf {
  pdir.join(WAL_FILE_NAME)
}

fn apply_done_wal<K: Eq + Hash, V>(map: &mut FxHashMap<K, ActiveTile<V>>, done: DoneWal<K, V>, codec: &TileCodec<V>) {
  if let Some(active) = map.get_mut(&done.key) {
    active.prefix_digest = (codec.fold_prefix_digest)(active.prefix_digest, &done.delta_items);
    active.items.extend(done.delta_items);
    active.wal_file = done.wal_file;
    active.wal_len = done.wal_len;
  } else {
    let mut items = done.base_items.unwrap_or_default();
    items.extend(done.delta_items);
    let prefix_digest = (codec.fold_prefix_digest)(Blake3Hash::ZERO, &items);
    map.insert(done.key, ActiveTile { items, wal_file: done.wal_file, wal_len: done.wal_len, prefix_digest });
  }
}

struct DomainBatch<K, V> {
  promoted: Vec<K>,
  pending: Vec<PendingWal<K, V>>,
  done: Vec<DoneWal<K, V>>,
}
impl<K, V> Default for DomainBatch<K, V> {
  fn default() -> Self {
    Self { promoted: Vec::new(), pending: Vec::new(), done: Vec::new() }
  }
}
impl<K: Eq + Hash + Copy, V> DomainBatch<K, V> {
  fn stage(
    &mut self, store: &PosixTileStore, action: TileAction<'_, K, V>, staged: &mut Vec<(crate::fs_confinement::TempFileGuard, PathBuf)>, prunes: &mut Vec<(PathBuf, usize)>,
  ) -> Result<(), IntegrityError> {
    store.stage_tile_action(action, staged, prunes, |k| self.promoted.push(k), |p| self.pending.push(p))
  }
  fn append(
    &mut self, store: &PosixTileStore, map: &mut FxHashMap<K, ActiveTile<V>>, mk_rb: impl Fn(K) -> WalRollbackKey, wal_rollbacks: &mut Vec<WalRollback>, synced_dirs: &mut HashSet<PathBuf>,
  ) -> Result<(), IntegrityError> {
    self.done.reserve(self.pending.len());
    for p in self.pending.drain(..) {
      let rb_key = mk_rb(p.key);
      self.done.push(store.append_pending_wal(p, map, rb_key, wal_rollbacks, synced_dirs)?);
    }
    Ok(())
  }
  fn sync_wals(&self, store: &PosixTileStore) -> Result<(), IntegrityError> {
    for d in &self.done {
      if let Some(ref f) = d.wal_file {
        f.sync_data().map_err(|e| store.root.rel_err(&d.wal_rel, e))?;
      }
    }
    Ok(())
  }
  fn finish(self, map: &mut FxHashMap<K, ActiveTile<V>>, codec: &TileCodec<V>) {
    self.done.into_iter().for_each(|d| apply_done_wal(map, d, codec));
    self.promoted.into_iter().for_each(|k| _ = map.remove(&k));
  }
}

/// Durable POSIX filesystem C2SP `tlog-tiles` store with `cap-std` confinement,
/// lock-free reads, striped writer locks, append-only `postcard` WAL for active
/// partial tiles, immutable 8,192-byte full hash tiles and bounded `postcard`
/// full data tiles, and automatic pruning of superseded partial tiles and WALs.
pub struct PosixTileStore {
  root: PosixRoot,
  prefix: String,
  write_lock_rel: PathBuf,
  active: Mutex<ActiveIndex>,
}
impl std::fmt::Debug for PosixTileStore {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("PosixTileStore").field("root", &self.root).field("prefix", &self.prefix).finish()
  }
}
impl PosixTileStore {
  pub fn new(root: impl Into<PathBuf>) -> Result<Self, IntegrityError> {
    Self::with_prefix(root, "")
  }
  pub fn with_prefix(root: impl Into<PathBuf>, prefix: impl Into<String>) -> Result<Self, IntegrityError> {
    let prefix = prefix.into();
    format_tile_path(&prefix, 0, 0, TILE_WIDTH)?;
    let prefix = prefix.trim_end_matches('/').to_owned();
    let write_lock_rel = if prefix.is_empty() { PathBuf::from(".write.lock") } else { PathBuf::from(format!("{prefix}/.write.lock")) };
    let store = Self { root: PosixRoot::open(root.into(), "tile")?, prefix, write_lock_rel, active: Mutex::new(ActiveIndex::default()) };
    store.recover_wals()?;
    Ok(store)
  }
  pub fn root(&self) -> &Path {
    self.root.path()
  }
  pub fn prefix(&self) -> &str {
    &self.prefix
  }
  fn tile_rel_path(&self, level: u8, index: u64, width: usize) -> Result<PathBuf, IntegrityError> {
    Ok(PathBuf::from(format_tile_path(&self.prefix, level, index, width)?))
  }
  pub fn tile_path(&self, level: u8, index: u64, width: usize) -> Result<PathBuf, IntegrityError> {
    Ok(self.root().join(self.tile_rel_path(level, index, width)?))
  }
  /// Returns the filesystem path of the append-only partial WAL file for hash tile `(level, index)`.
  pub fn tile_wal_path(&self, level: u8, index: u64) -> Result<PathBuf, IntegrityError> {
    let full_rel = self.tile_rel_path(level, index, TILE_WIDTH)?;
    Ok(self.root().join(wal_rel_for_pdir(&partial_rel_dir_for(full_rel))))
  }
  fn data_tile_rel_path(&self, index: u64, width: usize) -> Result<PathBuf, IntegrityError> {
    Ok(PathBuf::from(format_data_tile_path(&self.prefix, index, width)?))
  }
  pub fn data_tile_path(&self, index: u64, width: usize) -> Result<PathBuf, IntegrityError> {
    Ok(self.root().join(self.data_tile_rel_path(index, width)?))
  }
  /// Returns the filesystem path of the append-only partial WAL file for data tile `index`.
  pub fn data_tile_wal_path(&self, index: u64) -> Result<PathBuf, IntegrityError> {
    let full_rel = self.data_tile_rel_path(index, TILE_WIDTH)?;
    Ok(self.root().join(wal_rel_for_pdir(&partial_rel_dir_for(full_rel))))
  }
  fn tile_base_rel(&self) -> PathBuf {
    if self.prefix.is_empty() { PathBuf::from("tile") } else { PathBuf::from(format!("{}/tile", self.prefix)) }
  }
  fn recover_wal_list<K: Eq + Hash, V: DeserializeOwned>(&self, found: Vec<(K, PathBuf, PathBuf)>, codec: &TileCodec<V>, map: &mut FxHashMap<K, ActiveTile<V>>) -> Result<(), IntegrityError> {
    for (key, pdir, wal_rel) in found {
      let Some(raw) = self.root.read_file(&wal_rel, codec.max_wal_bytes, codec.limit_kind)? else { continue };
      let (items, valid_len) = replay_wal::<V>(&raw, codec.max_rec_bytes, codec.validate_wal);
      if valid_len < raw.len() {
        if valid_len == 0 {
          let _ = self.root.remove_file(&wal_rel);
          self.root.remove_empty_dir(&pdir);
          continue;
        }
        if let Some(f) = self.root.open_wal_file(&wal_rel, false)? {
          f.set_len(valid_len as u64).and_then(|()| f.sync_data()).map_err(|e| self.root.rel_err(&wal_rel, e))?;
        }
      }
      if !items.is_empty() {
        let prefix_digest = (codec.fold_prefix_digest)(Blake3Hash::ZERO, &items);
        map.insert(key, ActiveTile { items, wal_file: None, wal_len: valid_len as u64, prefix_digest });
      }
    }
    Ok(())
  }
  fn recover_wals(&self) -> Result<(), IntegrityError> {
    let base = self.tile_base_rel();
    if self.root.with_dir(&base, false, |_| Ok(()))?.is_none() {
      return Ok(());
    }
    let (_guard, mut lock_file) = (self.root.lock_stripe(fx_hash_str(&self.prefix)), self.root.lock_exclusive(&self.write_lock_rel)?);
    let mut found_hash: Vec<((u8, u64), PathBuf, PathBuf)> = Vec::new();
    let mut found_data: Vec<(u64, PathBuf, PathBuf)> = Vec::new();
    let mut superseded_pdirs: Vec<PathBuf> = Vec::new();
    let _ = self.root.with_dir(&base, false, |tile_dir| {
      let mut scan = |seg: &str, on_active: &mut dyn FnMut(u64, PathBuf, PathBuf)| {
        if let Ok(sub) = open_dir_step(tile_dir, OsStr::new(seg), false) {
          Self::scan_wal_tree(&sub, &base.join(seg), 0, &mut |idx, full_exists, pdir, wal_rel| {
            if full_exists { superseded_pdirs.push(pdir) } else { on_active(idx, pdir, wal_rel) }
          });
        }
      };
      for level in 0..=MAX_TILE_LEVEL {
        scan(&level.to_string(), &mut |idx, pdir, wal_rel| found_hash.push(((level, idx), pdir, wal_rel)));
      }
      scan("data", &mut |idx, pdir, wal_rel| found_data.push((idx, pdir, wal_rel)));
      Ok(())
    });
    let mut index = self.active.lock().unwrap_or_else(PoisonError::into_inner);
    index.local_gen = read_lock_gen(&mut lock_file);
    for pdir in superseded_pdirs {
      self.prune_superseded_partials_in(&pdir, TILE_WIDTH);
    }
    self.recover_wal_list(found_hash, &HASH_CODEC, &mut index.hash_tiles)?;
    self.recover_wal_list(found_data, &DATA_CODEC, &mut index.data_tiles)?;
    Ok(())
  }
  fn scan_wal_tree(dir: &CapDir, rel_dir: &Path, acc: u64, on_wal: &mut impl FnMut(u64, bool, PathBuf, PathBuf)) {
    let Ok(entries) = dir.entries() else { return };
    for entry in entries.flatten() {
      let Ok(ft) = entry.file_type() else { continue };
      if !ft.is_dir() {
        continue;
      }
      let name = entry.file_name();
      let Some(s) = name.to_str() else { continue };
      if let Some(rest) = s.strip_prefix('x')
        && let Some(chunk) = parse_3digit(rest)
        && let Some(next_acc) = acc.checked_mul(1000).and_then(|v| v.checked_add(chunk))
        && let Ok(child) = open_dir_step(dir, &name, false)
      {
        Self::scan_wal_tree(&child, &rel_dir.join(&name), next_acc, on_wal);
      } else if let Some(stem) = s.strip_suffix(".p")
        && let Some(chunk) = parse_3digit(stem)
        && let Some(idx) = acc.checked_mul(1000).and_then(|v| v.checked_add(chunk))
        && let Ok(pdir_cap) = open_dir_step(dir, &name, false)
        && pdir_cap.symlink_metadata(Path::new(WAL_FILE_NAME)).is_ok_and(|m| m.is_file())
      {
        let full_exists = dir.symlink_metadata(Path::new(stem)).is_ok_and(|m| m.is_file());
        let pdir_rel = rel_dir.join(&name);
        let wal_rel = wal_rel_for_pdir(&pdir_rel);
        on_wal(idx, full_exists, pdir_rel, wal_rel);
      }
    }
  }
  fn read_disk_gen_cached(&self, lock_reader: &mut Option<File>) -> Result<Option<u64>, IntegrityError> {
    if lock_reader.is_none() {
      *lock_reader = self.root.open_read_only(&self.write_lock_rel)?;
    }
    let Some(f) = lock_reader.as_mut() else { return Ok(None) };
    Ok(read_lock_gen_opt(f))
  }
  fn read_active_tile<K: Eq + Hash, V: Clone>(
    &self, width: usize, select: impl Fn(&ActiveIndex) -> &FxHashMap<K, ActiveTile<V>>, key: &K, pdir_fn: impl FnOnce() -> Result<PathBuf, IntegrityError>,
  ) -> Result<Option<Vec<V>>, IntegrityError> {
    if width >= TILE_WIDTH {
      return Ok(None);
    }
    let (local_gen, expected_wal_len) = {
      let mut index = self.active.lock().unwrap_or_else(PoisonError::into_inner);
      let Some(wal_len) = select(&index).get(key).filter(|t| t.items.len() >= width).map(|t| t.wal_len) else { return Ok(None) };
      let local_gen = index.local_gen;
      let disk_gen = self.read_disk_gen_cached(&mut index.lock_reader)?;
      if disk_gen != Some(local_gen) {
        index.hash_tiles.clear();
        index.data_tiles.clear();
        index.local_gen = disk_gen.unwrap_or(0);
        return Ok(None);
      }
      if let Some(t) = select(&index).get(key)
        && let Some(ref f) = t.wal_file
      {
        return Ok(wal_file_matches_len(f, wal_len).then(|| t.items[..width].to_vec()));
      }
      (local_gen, wal_len)
    };
    let pdir = pdir_fn()?;
    let disk_wal_len = self.root.with_dir(&pdir, false, |d| Ok(d.symlink_metadata(Path::new(WAL_FILE_NAME)).ok().filter(|m| m.is_file()).map(|m| m.len())))?.flatten();
    if disk_wal_len != Some(expected_wal_len) {
      return Ok(None);
    }
    let index = self.active.lock().unwrap_or_else(PoisonError::into_inner);
    if index.local_gen != local_gen {
      return Ok(None);
    }
    Ok(select(&index).get(key).filter(|t| t.wal_len == expected_wal_len && t.items.len() >= width).map(|t| t.items[..width].to_vec()))
  }
  fn read_tile_file_with<V>(&self, rel: &Path, expected: usize, truncate_to: usize, codec: &TileCodec<V>) -> Result<Option<Vec<V>>, IntegrityError> {
    let Some(bytes) = self.root.read_file(rel, (codec.max_tile_bytes)(expected), codec.limit_kind)? else { return Ok(None) };
    (codec.decode_tile)(&bytes, expected, truncate_to).map(Some)
  }
  fn read_tile_leaf_with<V>(&self, pdir_cap: &CapDir, rel: &Path, leaf: &OsStr, expected: usize, truncate_to: usize, codec: &TileCodec<V>) -> Result<Option<Vec<V>>, IntegrityError> {
    let Some(raw) = self.root.read_leaf(pdir_cap, rel, leaf, (codec.max_tile_bytes)(expected), codec.limit_kind)? else { return Ok(None) };
    (codec.decode_tile)(&raw, expected, truncate_to).map(Some)
  }
  fn for_each_partial_entry(&self, pdir: &Path, mut f: impl FnMut(usize, &CapDir, &OsStr, PathBuf) -> Result<(), IntegrityError>) -> Result<(), IntegrityError> {
    self.root.with_dir(pdir, false, |pdir_cap| {
      let entries = match pdir_cap.entries() {
        Ok(it) => it,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(self.root.rel_err(pdir, e)),
      };
      for entry in entries {
        let name = match entry {
          Ok(e) => e.file_name(),
          Err(e) if e.kind() == ErrorKind::NotFound => continue,
          Err(e) => return Err(self.root.rel_err(pdir, e)),
        };
        parse_partial_width(&name).map(|w| f(w, pdir_cap, &name, pdir.join(&name))).transpose()?;
      }
      Ok(())
    })?;
    Ok(())
  }
  fn read_tile_with<V: DeserializeOwned>(&self, full_rel: &Path, pdir: &Path, width: usize, codec: &TileCodec<V>) -> Result<Option<Vec<V>>, IntegrityError> {
    enum PartialProbe<T> {
      Found(T),
      Retry,
      Empty,
    }
    let true = width < TILE_WIDTH else { return self.read_tile_file_with(full_rel, TILE_WIDTH, width, codec) };
    let mut retried_empty = false;
    for _ in 0..8 {
      if let Some(v) = self.read_tile_file_with(full_rel, TILE_WIDTH, width, codec)? {
        return Ok(Some(v));
      }
      let probe = self
        .root
        .with_dir(pdir, false, |pdir_cap| {
          let wal_rel = wal_rel_for_pdir(pdir);
          if let Some(bytes) = self.root.read_leaf(pdir_cap, &wal_rel, OsStr::new(WAL_FILE_NAME), codec.max_wal_bytes, codec.limit_kind)? {
            let (mut items, _) = replay_wal::<V>(&bytes, codec.max_rec_bytes, codec.validate_wal);
            if items.len() >= width {
              items.truncate(width);
              return Ok(PartialProbe::Found(items));
            }
          }
          let exact_name = width.to_string();
          let exact_leaf = OsStr::new(&exact_name);
          if let Some(v) = self.read_tile_leaf_with(pdir_cap, &pdir.join(exact_leaf), exact_leaf, width, width, codec)? {
            return Ok(PartialProbe::Found(v));
          }
          let entries = match pdir_cap.entries() {
            Ok(it) => it,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(PartialProbe::Empty),
            Err(e) => return Err(self.root.rel_err(pdir, e)),
          };
          let mut widest: Option<(usize, std::ffi::OsString)> = None;
          for entry in entries {
            let name = match entry {
              Ok(e) => e.file_name(),
              Err(e) if e.kind() == ErrorKind::NotFound => continue,
              Err(e) => return Err(self.root.rel_err(pdir, e)),
            };
            if let Some(w) = parse_partial_width(&name)
              && w > width
              && widest.as_ref().is_none_or(|(b, _)| w > *b)
            {
              widest = Some((w, name));
            }
          }
          let Some((w, wider_leaf)) = widest else { return Ok(PartialProbe::Empty) };
          Ok(match self.read_tile_leaf_with(pdir_cap, &pdir.join(&wider_leaf), &wider_leaf, w, width, codec)? {
            Some(v) => PartialProbe::Found(v),
            None => PartialProbe::Retry,
          })
        })?
        .unwrap_or(PartialProbe::Empty);
      match probe {
        PartialProbe::Found(v) => return Ok(Some(v)),
        PartialProbe::Retry => continue,
        PartialProbe::Empty => {
          let false = core::mem::replace(&mut retried_empty, true) else { return Ok(None) };
        }
      }
    }
    self.read_tile_file_with(full_rel, TILE_WIDTH, width, codec)
  }
  fn check_full_prefix<V: PartialEq>(&self, full_rel: &Path, incoming: &[V], codec: &TileCodec<V>) -> Result<bool, IntegrityError> {
    let cmp = incoming.len().min(TILE_WIDTH);
    let Some(existing) = self.read_tile_file_with(full_rel, TILE_WIDTH, cmp, codec)? else { return Ok(false) };
    (existing[..cmp] == incoming[..cmp]).then_some(true).ok_or_else(|| tile_prefix_mismatch_err(self.root().join(full_rel).display().to_string(), true, codec.is_data))
  }
  fn prune_superseded_partials_in(&self, pdir: &Path, width: usize) {
    let _ = self.root.with_dir(pdir, false, |c| {
      let is_stale = |n: &OsStr| parse_partial_width(n).is_some_and(|w| w < width) || (width == TILE_WIDTH && (n == OsStr::new(WAL_FILE_NAME) || n.to_str().is_some_and(|s| s.starts_with(".tmp."))));
      c.entries().into_iter().flatten().flatten().map(|e| e.file_name()).filter(|n| is_stale(n)).for_each(|n| _ = c.remove_file(Path::new(&n)));
      Ok(())
    });
    if width == TILE_WIDTH {
      self.root.remove_empty_dir(pdir);
    }
  }
  fn plan_tile<'a, K: Eq + Hash, V: PartialEq + Clone + Serialize + DeserializeOwned>(
    &self, active_map: &FxHashMap<K, ActiveTile<V>>, tile: IncomingTile<'a, K, V>, codec: &TileCodec<V>,
  ) -> Result<TileAction<'a, K, V>, IntegrityError> {
    let (start_w, wal_off, created_new, had_legacy, base_items) = if let Some(active) = active_map.get(&tile.key) {
      let fast_match = tile.prior_width == Some(active.items.len()) && tile.prefix_digest == Some(active.prefix_digest) && tile.items.len() >= active.items.len();
      if !fast_match {
        let cmp = active.items.len().min(tile.items.len());
        if active.items[..cmp] != tile.items[..cmp] {
          return Err(tile_prefix_mismatch_err(self.root().join(&tile.full_rel).display().to_string(), false, codec.is_data));
        }
      }
      if tile.items.len() <= active.items.len() {
        return Ok(TileAction::NoOp { prune_pdir: None });
      }
      (active.items.len(), active.wal_len, false, false, None)
    } else {
      if self.check_full_prefix(&tile.full_rel, tile.items, codec)? {
        return Ok(TileAction::NoOp { prune_pdir: Some((tile.pdir, TILE_WIDTH)) });
      }
      let (mut existing, prev_len, had_wal) = match self.root.read_file(&tile.wal_rel, codec.max_wal_bytes, codec.limit_kind)? {
        Some(raw) => {
          let (items, valid_len) = replay_wal::<V>(&raw, codec.max_rec_bytes, codec.validate_wal);
          (items, valid_len as u64, valid_len > 0)
        }
        None => (Vec::new(), 0, false),
      };
      let mut widest_legacy = 0usize;
      if !had_wal {
        self.for_each_partial_entry(&tile.pdir, |w, pdir_cap, leaf, rel| {
          let Some(legacy) = self.read_tile_leaf_with(pdir_cap, &rel, leaf, w, w, codec)? else { return Ok(()) };
          let cmp = legacy.len().min(tile.items.len());
          if legacy[..cmp] != tile.items[..cmp] {
            return Err(tile_prefix_mismatch_err(self.root().join(&rel).display().to_string(), false, codec.is_data));
          }
          if w > widest_legacy {
            widest_legacy = w;
            existing = legacy;
          }
          Ok(())
        })?;
      } else {
        let cmp = existing.len().min(tile.items.len());
        if existing[..cmp] != tile.items[..cmp] {
          return Err(tile_prefix_mismatch_err(self.root().join(&tile.wal_rel).display().to_string(), false, codec.is_data));
        }
      }
      if existing.len() >= tile.items.len() {
        return Ok(TileAction::NoOp { prune_pdir: (widest_legacy > 0).then_some((tile.pdir, existing.len())) });
      }
      if had_wal { (existing.len(), prev_len, false, false, Some(existing)) } else { (0, 0, true, widest_legacy > 0, None) }
    };
    if tile.items.len() == TILE_WIDTH {
      let bytes = tile.pre_encoded_full.map_or_else(|| (codec.encode_full)(tile.items).map(Cow::Owned), Ok)?;
      return Ok(TileAction::PromoteFull { key: tile.key, full_rel: tile.full_rel, pdir: tile.pdir, bytes });
    }
    let delta_slice = &tile.items[start_w..];
    let frame = encode_wal_frame(start_w as u16, delta_slice, codec.max_rec_bytes, codec.limit_kind)?;
    Ok(TileAction::AppendWal {
      pending: PendingWal {
        key: tile.key,
        pdir: tile.pdir,
        wal_rel: tile.wal_rel,
        prev_len: wal_off,
        created_new,
        had_legacy_partials: had_legacy,
        frame,
        base_items,
        delta_items: delta_slice.to_vec(),
      },
      prune_legacy_below: had_legacy.then_some(tile.items.len()),
    })
  }
  fn write_wal_append(&self, file_opt: &mut Option<File>, wal_rel: &Path, prev_len: u64, frame: &[u8]) -> Result<u64, IntegrityError> {
    let reused = file_opt.is_some();
    if !reused {
      *file_opt = self.root.open_wal_file(wal_rel, true)?;
    }
    let f = file_opt.as_mut().ok_or_else(|| self.root.rel_err(wal_rel, std::io::Error::new(ErrorKind::NotFound, "failed to open WAL file")))?;
    if !reused {
      let cur_len = f.metadata().map_err(|e| self.root.rel_err(wal_rel, e))?.len();
      if cur_len != prev_len {
        f.set_len(prev_len).map_err(|e| self.root.rel_err(wal_rel, e))?;
      }
    }
    f.seek(SeekFrom::Start(prev_len)).and_then(|_| f.write_all(frame)).map_err(|e| self.root.rel_err(wal_rel, e))?;
    Ok(prev_len + frame.len() as u64)
  }
  fn append_pending_wal<K: Eq + Hash + Copy, V>(
    &self, p: PendingWal<K, V>, map: &mut FxHashMap<K, ActiveTile<V>>, rb_key: WalRollbackKey, wal_rollbacks: &mut Vec<WalRollback>, synced_dirs: &mut HashSet<PathBuf>,
  ) -> Result<DoneWal<K, V>, IntegrityError> {
    let mut file_opt = map.get_mut(&p.key).and_then(|e| e.wal_file.take());
    wal_rollbacks.push(WalRollback { key: rb_key, pdir: p.pdir.clone(), wal_rel: p.wal_rel.clone(), prev_len: p.prev_len, created_new: p.created_new, had_legacy_partials: p.had_legacy_partials });
    let new_len = self.write_wal_append(&mut file_opt, &p.wal_rel, p.prev_len, &p.frame)?;
    if p.created_new {
      synced_dirs.insert(p.pdir);
    }
    Ok(DoneWal { key: p.key, wal_rel: p.wal_rel, base_items: p.base_items, delta_items: p.delta_items, wal_file: file_opt, wal_len: new_len })
  }
  fn commit_tiles(&self, incoming_data: Vec<IncomingTile<'_, u64, LedgerEntry>>, incoming_hashes: Vec<IncomingTile<'_, (u8, u64), Blake3Hash>>) -> Result<(), IntegrityError> {
    let (_guard, mut lock_file) = (self.root.lock_stripe(fx_hash_str(&self.prefix)), self.root.lock_exclusive(&self.write_lock_rel)?);
    let mut index = self.active.lock().unwrap_or_else(PoisonError::into_inner);
    let disk_gen = read_lock_gen(&mut lock_file);
    if disk_gen != index.local_gen {
      index.hash_tiles.clear();
      index.data_tiles.clear();
      index.local_gen = disk_gen;
    }

    let (mut staged_full, mut prunes, mut data_batch, mut hash_batch) = (Vec::new(), Vec::new(), DomainBatch::default(), DomainBatch::default());
    for d in incoming_data {
      let a = self.plan_tile(&index.data_tiles, d, &DATA_CODEC)?;
      data_batch.stage(self, a, &mut staged_full, &mut prunes)?;
    }
    for tile in incoming_hashes {
      let a = self.plan_tile(&index.hash_tiles, tile, &HASH_CODEC)?;
      hash_batch.stage(self, a, &mut staged_full, &mut prunes)?;
    }

    let mut wal_rollbacks: Vec<WalRollback> = Vec::with_capacity(hash_batch.pending.len() + data_batch.pending.len());
    let mut published_full: Vec<PathBuf> = Vec::with_capacity(staged_full.len());
    let mut synced_dirs: HashSet<PathBuf> = HashSet::with_capacity(staged_full.len());

    let commit_res: Result<(), IntegrityError> = (|| {
      data_batch.append(self, &mut index.data_tiles, WalRollbackKey::Data, &mut wal_rollbacks, &mut synced_dirs)?;
      hash_batch.append(self, &mut index.hash_tiles, WalRollbackKey::Hash, &mut wal_rollbacks, &mut synced_dirs)?;
      data_batch.sync_wals(self)?;
      hash_batch.sync_wals(self)?;
      for (staged, target) in staged_full {
        let parent_rel = self.root.publish_temp(staged, &target)?;
        synced_dirs.insert(parent_rel.to_path_buf());
        published_full.push(target);
      }
      synced_dirs.iter().try_for_each(|dir| self.root.sync_dir(dir))
    })();

    if let Err(err) = commit_res {
      drop((data_batch, hash_batch));
      published_full.iter().rev().for_each(|t| _ = self.root.remove_file(t));
      for rb in wal_rollbacks.into_iter().rev() {
        match rb.key {
          WalRollbackKey::Hash(key) => _ = index.hash_tiles.remove(&key),
          WalRollbackKey::Data(idx) => _ = index.data_tiles.remove(&idx),
        }
        if rb.created_new {
          let _ = self.root.remove_file(&rb.wal_rel);
          if !rb.had_legacy_partials {
            self.root.remove_empty_dir(&rb.pdir);
          }
        } else if let Ok(Some(f)) = self.root.open_wal_file(&rb.wal_rel, false) {
          let _ = f.set_len(rb.prev_len).and_then(|()| f.sync_data());
        }
      }
      return Err(err);
    }

    data_batch.finish(&mut index.data_tiles, &DATA_CODEC);
    hash_batch.finish(&mut index.hash_tiles, &HASH_CODEC);
    prunes.into_iter().for_each(|(pdir, w)| self.prune_superseded_partials_in(&pdir, w));
    index.local_gen = index.local_gen.wrapping_add(1);
    write_lock_gen(&mut lock_file, index.local_gen);
    Ok(())
  }
  fn stage_tile_action<K, V>(
    &self, action: TileAction<'_, K, V>, staged_full: &mut Vec<(crate::fs_confinement::TempFileGuard, PathBuf)>, prunes: &mut Vec<(PathBuf, usize)>, on_promote: impl FnOnce(K),
    on_pending: impl FnOnce(PendingWal<K, V>),
  ) -> Result<(), IntegrityError> {
    match action {
      TileAction::NoOp { prune_pdir } => {
        if let Some(p) = prune_pdir {
          prunes.push(p);
        }
      }
      TileAction::PromoteFull { key, full_rel, pdir, bytes } => {
        staged_full.push((self.root.stage_temp(&full_rel, &bytes)?, full_rel));
        prunes.push((pdir, TILE_WIDTH));
        on_promote(key);
      }
      TileAction::AppendWal { pending, prune_legacy_below } => {
        if let Some(w) = prune_legacy_below {
          prunes.push((pending.pdir.clone(), w));
        }
        on_pending(pending);
      }
    }
    Ok(())
  }
  fn prepare_data_tile<'a>(
    &self, index: u64, entries: &'a [LedgerEntry], pre_encoded_full: Option<Cow<'a, [u8]>>, prior_width: Option<usize>, prefix_digest: Option<Blake3Hash>,
  ) -> Result<IncomingTile<'a, u64, LedgerEntry>, IntegrityError> {
    let full_rel = self.data_tile_rel_path(index, TILE_WIDTH)?;
    let pdir = partial_rel_dir_for(full_rel.clone());
    let wal_rel = wal_rel_for_pdir(&pdir);
    Ok(IncomingTile { key: index, items: entries, full_rel, pdir, wal_rel, pre_encoded_full, prior_width, prefix_digest })
  }
  fn read_tile_or_active<K: Eq + Hash, V: Clone + DeserializeOwned>(
    &self, width: usize, select: impl Fn(&ActiveIndex) -> &FxHashMap<K, ActiveTile<V>>, key: &K, full_rel_fn: impl Fn() -> Result<PathBuf, IntegrityError>, codec: &TileCodec<V>,
  ) -> Result<Option<Vec<V>>, IntegrityError> {
    if let Some(cached) = self.read_active_tile(width, select, key, || full_rel_fn().map(partial_rel_dir_for))? {
      return Ok(Some(cached));
    }
    let full_rel = full_rel_fn()?;
    let pdir = partial_rel_dir_for(full_rel.clone());
    self.read_tile_with(&full_rel, &pdir, width, codec)
  }
}
impl MerkleTileStore for PosixTileStore {
  fn read_tile(&self, level: u8, index: u64, width: usize) -> Result<Option<Vec<Blake3Hash>>, IntegrityError> {
    validate_tile_coords(level, width)?;
    if width == TILE_WIDTH {
      let full_rel = self.tile_rel_path(level, index, TILE_WIDTH)?;
      return self.read_tile_file_with(&full_rel, TILE_WIDTH, TILE_WIDTH, &HASH_CODEC);
    }
    self.read_tile_or_active(width, |idx| &idx.hash_tiles, &(level, index), || self.tile_rel_path(level, index, TILE_WIDTH), &HASH_CODEC)
  }
  fn read_data_tile(&self, index: u64, width: usize) -> Result<Option<Vec<LedgerEntry>>, IntegrityError> {
    validate_tile_width(width)?;
    if width == TILE_WIDTH {
      let full_rel = self.data_tile_rel_path(index, TILE_WIDTH)?;
      return self.read_tile_file_with(&full_rel, TILE_WIDTH, TILE_WIDTH, &DATA_CODEC);
    }
    self.read_tile_or_active(width, |idx| &idx.data_tiles, &index, || self.data_tile_rel_path(index, TILE_WIDTH), &DATA_CODEC)
  }
  fn write_tile(&self, level: u8, index: u64, hashes: &[Blake3Hash]) -> Result<(), IntegrityError> {
    self.write_tiles(&[TileWrite { level, index, hashes }])
  }
  fn write_tiles(&self, batch: &[TileWrite<'_>]) -> Result<(), IntegrityError> {
    self.write_tiles_with_data(batch, None)
  }
  fn write_data_tile(&self, index: u64, entries: &[LedgerEntry]) -> Result<(), IntegrityError> {
    self.write_tiles_with_data(&[], Some((index, entries)))
  }
  fn write_tiles_with_data(&self, batch: &[TileWrite<'_>], data_tile: Option<(u64, &[LedgerEntry])>) -> Result<(), IntegrityError> {
    self.write_tiles_with_data_batch(batch, data_tile.as_slice())
  }
  fn write_tiles_with_data_batch(&self, batch: &[TileWrite<'_>], data_tiles: &[(u64, &[LedgerEntry])]) -> Result<(), IntegrityError> {
    let incoming_hashes = self.prepare_hash_tiles(batch)?;
    let coalesced_data = coalesce_data_batch(data_tiles)?;
    let false = (incoming_hashes.is_empty() && coalesced_data.is_empty()) else { return Ok(()) };
    let incoming_data = coalesced_data
      .into_iter()
      .map(|(index, entries, _)| {
        let pre_encoded_full = (entries.len() == TILE_WIDTH).then(|| encode_data_tile(entries).map(Cow::Owned)).transpose()?;
        self.prepare_data_tile(index, entries, pre_encoded_full, None, None)
      })
      .collect::<Result<Vec<_>, _>>()?;
    self.commit_tiles(incoming_data, incoming_hashes)
  }
  fn append_tiles_with_data(&self, batch: &[TileAppend<'_>], data_tile: Option<DataTileAppend<'_>>) -> Result<(), IntegrityError> {
    validate_append_inputs(batch, data_tile)?;
    let false = (batch.is_empty() && data_tile.is_none()) else { return Ok(()) };
    let incoming_data = data_tile
      .map(|d| {
        let pre_encoded_full = if let Some(pre) = d.encoded_tile {
          check_bounded_str(d.entry.kind.len(), DEFAULT_LEDGER_MAX_KIND_BYTES, "ledger entry kind bytes", None)?;
          check_limit(pre.len(), MAX_DATA_TILE_BYTES, "data tile bytes")?;
          (d.entries.len() == TILE_WIDTH).then_some(Cow::Borrowed(pre))
        } else {
          check_data_tile_limits(d.entries)?;
          (d.entries.len() == TILE_WIDTH).then(|| encode_data_tile(d.entries).map(Cow::Owned)).transpose()?
        };
        self.prepare_data_tile(d.index, d.entries, pre_encoded_full, Some(d.prior_width), d.prefix_digest)
      })
      .transpose()?
      .into_iter()
      .collect();
    let incoming_hashes = self.prepare_hash_appends(batch)?;
    self.commit_tiles(incoming_data, incoming_hashes)
  }
}
type PreparedHashTile<'a> = IncomingTile<'a, (u8, u64), Blake3Hash>;

type CoalescedHashAppend<'a> = (u8, u64, &'a [Blake3Hash], Option<usize>, Option<Blake3Hash>);

impl PosixTileStore {
  fn prepare_hash_tiles<'a>(&self, batch: &[TileWrite<'a>]) -> Result<Vec<PreparedHashTile<'a>>, IntegrityError> {
    let mut coalesced = coalesce_tile_batch(batch)?;
    coalesced.sort_by(|a, b| b.level.cmp(&a.level).then_with(|| (a.hashes.len() == TILE_WIDTH).cmp(&(b.hashes.len() == TILE_WIDTH))));
    coalesced
      .into_iter()
      .map(|tile| {
        let full_rel = self.tile_rel_path(tile.level, tile.index, TILE_WIDTH)?;
        let pdir = partial_rel_dir_for(full_rel.clone());
        let wal_rel = wal_rel_for_pdir(&pdir);
        Ok(IncomingTile { key: (tile.level, tile.index), items: tile.hashes, full_rel, pdir, wal_rel, pre_encoded_full: None, prior_width: None, prefix_digest: None })
      })
      .collect()
  }
  fn prepare_hash_appends<'a>(&self, batch: &[TileAppend<'a>]) -> Result<Vec<PreparedHashTile<'a>>, IntegrityError> {
    let mut out: Vec<CoalescedHashAppend<'a>> = Vec::with_capacity(batch.len());
    let mut seen = InlineMap::<(u8, u64), usize, 16>::new();
    for &t in batch {
      if let Some(&pos) = seen.get(&(t.level, t.index)) {
        check_tile_prefix_compatible(t.level, t.index, out[pos].2, t.hashes)?;
        if t.hashes.len() > out[pos].2.len() {
          out[pos].2 = t.hashes;
        }
        out[pos].3 = None;
        out[pos].4 = None;
      } else {
        seen.insert((t.level, t.index), out.len());
        out.push((t.level, t.index, t.hashes, Some(t.prior_width), t.prefix_digest));
      }
    }
    out.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| (a.2.len() == TILE_WIDTH).cmp(&(b.2.len() == TILE_WIDTH))));
    out
      .into_iter()
      .map(|(level, index, items, prior_width, prefix_digest)| {
        let full_rel = self.tile_rel_path(level, index, TILE_WIDTH)?;
        let pdir = partial_rel_dir_for(full_rel.clone());
        let wal_rel = wal_rel_for_pdir(&pdir);
        Ok(IncomingTile { key: (level, index), items, full_rel, pdir, wal_rel, pre_encoded_full: None, prior_width, prefix_digest })
      })
      .collect()
  }
}
