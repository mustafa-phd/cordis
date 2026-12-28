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
use std::io::{ErrorKind, Read as _, Seek as _, SeekFrom, Write as _};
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
  let mut buf = [0u8; 8];
  if lock_file.seek(SeekFrom::Start(0)).is_ok() && lock_file.read_exact(&mut buf).is_ok() { u64::from_le_bytes(buf) } else { 0 }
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
}
#[derive(Default)]
struct ActiveIndex {
  local_gen: u64,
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

struct TileCodec<V> {
  is_data: bool,
  limit_kind: &'static str,
  max_wal_bytes: usize,
  max_rec_bytes: usize,
  validate_wal: fn(&[V]) -> bool,
}

const HASH_CODEC: TileCodec<Blake3Hash> = TileCodec { is_data: false, limit_kind: "merkle tile bytes", max_wal_bytes: MAX_HASH_WAL_BYTES, max_rec_bytes: FULL_TILE_BYTES, validate_wal: |_| true };
const DATA_CODEC: TileCodec<LedgerEntry> =
  TileCodec { is_data: true, limit_kind: "data tile bytes", max_wal_bytes: MAX_DATA_WAL_BYTES, max_rec_bytes: MAX_DATA_WAL_RECORD_BYTES, validate_wal: validate_data_wal_items };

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

fn apply_done_wal<K: Eq + Hash, V>(map: &mut FxHashMap<K, ActiveTile<V>>, done: DoneWal<K, V>) {
  if let Some(active) = map.get_mut(&done.key) {
    active.items.extend(done.delta_items);
    active.wal_file = done.wal_file;
    active.wal_len = done.wal_len;
  } else {
    let mut items = done.base_items.unwrap_or_default();
    items.extend(done.delta_items);
    map.insert(done.key, ActiveTile { items, wal_file: done.wal_file, wal_len: done.wal_len });
  }
}

/// Durable POSIX filesystem C2SP `tlog-tiles` store with `cap-std` confinement,
/// lock-free reads, striped writer locks, append-only `postcard` WAL for active
/// partial tiles, immutable 8,192-byte full hash tiles and bounded `postcard`
/// full data tiles, and automatic pruning of superseded partial tiles and WALs.
pub struct PosixTileStore {
  root: PosixRoot,
  prefix: String,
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
    let store = Self { root: PosixRoot::open(root.into(), "tile")?, prefix: prefix.trim_end_matches('/').to_owned(), active: Mutex::new(ActiveIndex::default()) };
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
  fn write_lock_rel_path(&self) -> PathBuf {
    if self.prefix.is_empty() { PathBuf::from(".write.lock") } else { PathBuf::from(format!("{}/.write.lock", self.prefix)) }
  }
  fn tile_base_rel(&self) -> PathBuf {
    if self.prefix.is_empty() { PathBuf::from("tile") } else { PathBuf::from(format!("{}/tile", self.prefix)) }
  }
  fn remove_pdir_if_empty(&self, pdir: &Path) {
    let _ = self.root.split_parent_leaf(pdir).and_then(|(gp, leaf)| self.root.with_dir(gp, false, |c| c.remove_dir(Path::new(leaf)).map_err(|e| self.root.rel_err(gp, e))));
  }
  fn recover_wal_list<K: Eq + Hash, V: DeserializeOwned>(&self, found: Vec<(K, PathBuf, PathBuf)>, codec: &TileCodec<V>, map: &mut FxHashMap<K, ActiveTile<V>>) -> Result<(), IntegrityError> {
    for (key, pdir, wal_rel) in found {
      let Some(raw) = self.root.read_file(&wal_rel, codec.max_wal_bytes, codec.limit_kind)? else { continue };
      let (items, valid_len) = replay_wal::<V>(&raw, codec.max_rec_bytes, codec.validate_wal);
      if valid_len < raw.len() {
        if valid_len == 0 {
          let _ = self.root.remove_file(&wal_rel);
          self.remove_pdir_if_empty(&pdir);
          continue;
        }
        if let Some(f) = self.root.open_wal_file(&wal_rel, false)? {
          f.set_len(valid_len as u64).and_then(|()| f.sync_data()).map_err(|e| self.root.rel_err(&wal_rel, e))?;
        }
      }
      if !items.is_empty() {
        map.insert(key, ActiveTile { items, wal_file: None, wal_len: valid_len as u64 });
      }
    }
    Ok(())
  }
  fn recover_wals(&self) -> Result<(), IntegrityError> {
    let base = self.tile_base_rel();
    if self.root.with_dir(&base, false, |_| Ok(()))?.is_none() {
      return Ok(());
    }
    let (_guard, mut lock_file) = (self.root.lock_stripe(fx_hash_str(&self.prefix)), self.root.lock_exclusive(&self.write_lock_rel_path())?);
    let mut found_hash: Vec<((u8, u64), PathBuf, PathBuf)> = Vec::new();
    let mut found_data: Vec<(u64, PathBuf, PathBuf)> = Vec::new();
    let mut superseded_pdirs: Vec<PathBuf> = Vec::new();
    let _ = self.root.with_dir(&base, false, |tile_dir| {
      for level in 0..=MAX_TILE_LEVEL {
        let seg = level.to_string();
        if let Ok(lvl_dir) = open_dir_step(tile_dir, OsStr::new(&seg), false) {
          let rel = base.join(&seg);
          Self::scan_wal_tree(&lvl_dir, &rel, 0, &mut |idx, full_exists, pdir, wal_rel| {
            if full_exists {
              superseded_pdirs.push(pdir);
            } else {
              found_hash.push(((level, idx), pdir, wal_rel));
            }
          });
        }
      }
      if let Ok(data_dir) = open_dir_step(tile_dir, OsStr::new("data"), false) {
        let rel = base.join("data");
        Self::scan_wal_tree(&data_dir, &rel, 0, &mut |idx, full_exists, pdir, wal_rel| {
          if full_exists {
            superseded_pdirs.push(pdir);
          } else {
            found_data.push((idx, pdir, wal_rel));
          }
        });
      }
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
  fn read_disk_gen(&self) -> Result<Option<u64>, IntegrityError> {
    let Some(bytes) = self.root.read_file(&self.write_lock_rel_path(), 8, "write lock")? else { return Ok(None) };
    Ok(bytes.try_into().ok().map(u64::from_le_bytes))
  }
  fn read_active_tile<K: Eq + Hash, V: Clone>(&self, pdir: &Path, width: usize, select: impl FnOnce(&ActiveIndex) -> &FxHashMap<K, ActiveTile<V>>, key: &K) -> Result<Option<Vec<V>>, IntegrityError> {
    if width >= TILE_WIDTH {
      return Ok(None);
    }
    let Some(disk_gen) = self.read_disk_gen()? else { return Ok(None) };
    let (wal_len, cached) = {
      let index = self.active.lock().unwrap_or_else(PoisonError::into_inner);
      if index.local_gen != disk_gen {
        return Ok(None);
      }
      let Some(t) = select(&index).get(key).filter(|t| t.items.len() >= width) else { return Ok(None) };
      (t.wal_len, t.items[..width].to_vec())
    };
    let disk_wal_len = self.root.with_dir(pdir, false, |d| Ok(d.symlink_metadata(Path::new(WAL_FILE_NAME)).ok().filter(|m| m.is_file()).map(|m| m.len())))?.flatten();
    if disk_wal_len == Some(wal_len) { Ok(Some(cached)) } else { Ok(None) }
  }
  fn read_tile_file(&self, rel: &Path, expected_hashes: usize, truncate_to: usize) -> Result<Option<Vec<Blake3Hash>>, IntegrityError> {
    let expected = expected_hashes * TILE_HASH_LEN;
    let Some(bytes) = self.root.read_file(rel, expected.min(FULL_TILE_BYTES), "merkle tile bytes")? else { return Ok(None) };
    (bytes.len() == expected).then_some(()).ok_or(IntegrityError::InvalidLength { kind: "merkle tile bytes", expected, actual: bytes.len() })?;
    Ok(Some(bytes.as_chunks::<TILE_HASH_LEN>().0[..truncate_to.min(expected_hashes)].iter().map(|&c| Blake3Hash::from_bytes(c)).collect()))
  }
  fn read_data_tile_file(&self, rel: &Path, expected_entries: usize, truncate_to: usize) -> Result<Option<Vec<LedgerEntry>>, IntegrityError> {
    let Some(bytes) = self.root.read_file(rel, MAX_DATA_TILE_BYTES, "data tile bytes")? else { return Ok(None) };
    let mut entries = decode_data_tile(&bytes, expected_entries)?;
    entries.truncate(truncate_to.min(expected_entries));
    Ok(Some(entries))
  }
  fn read_wal_prefix<V: DeserializeOwned>(&self, wal_rel: &Path, width: usize, codec: &TileCodec<V>) -> Result<Option<Vec<V>>, IntegrityError> {
    let Some(bytes) = self.root.read_file(wal_rel, codec.max_wal_bytes, codec.limit_kind)? else { return Ok(None) };
    let (mut items, _) = replay_wal::<V>(&bytes, codec.max_rec_bytes, codec.validate_wal);
    if items.len() >= width {
      items.truncate(width);
      Ok(Some(items))
    } else {
      Ok(None)
    }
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
  fn read_tile_with<T>(
    &self, full_rel: &Path, exact_rel: &Path, pdir: &Path, width: usize, mut read_file: impl FnMut(&Path, usize, usize) -> Result<Option<T>, IntegrityError>,
    mut read_wal: impl FnMut(&Path, usize) -> Result<Option<T>, IntegrityError>,
  ) -> Result<Option<T>, IntegrityError> {
    let true = width < TILE_WIDTH else { return read_file(full_rel, TILE_WIDTH, width) };
    let wal_rel = wal_rel_for_pdir(pdir);
    let mut retried_empty = false;
    for _ in 0..8 {
      if let Some(v) = read_file(full_rel, TILE_WIDTH, width)? {
        return Ok(Some(v));
      }
      if let Some(v) = read_wal(&wal_rel, width)? {
        return Ok(Some(v));
      }
      if let Some(v) = read_file(exact_rel, width, width)? {
        return Ok(Some(v));
      }
      let mut widest: Option<(usize, PathBuf)> = None;
      self.for_each_partial_entry(pdir, |w, _, _, p| ((w > width && widest.as_ref().is_none_or(|(b, _)| w > *b)).then(|| widest = Some((w, p))), Ok(())).1)?;
      let Some((w, wider_rel)) = widest else {
        let false = core::mem::replace(&mut retried_empty, true) else { return Ok(None) };
        continue;
      };
      if let Some(v) = read_file(&wider_rel, w, width)? {
        return Ok(Some(v));
      }
    }
    read_file(full_rel, TILE_WIDTH, width)
  }
  fn check_full_hash_prefix(&self, full_rel: &Path, incoming: &[Blake3Hash]) -> Result<bool, IntegrityError> {
    let (parent, leaf) = self.root.split_parent_leaf(full_rel)?;
    let Some(found) = self.root.with_dir(parent, false, |d| {
      let Some(existing) = self.root.read_leaf(d, full_rel, leaf, FULL_TILE_BYTES, "merkle tile bytes")? else { return Ok(false) };
      (existing.len() == FULL_TILE_BYTES).then_some(()).ok_or(IntegrityError::InvalidLength { kind: "merkle tile bytes", expected: FULL_TILE_BYTES, actual: existing.len() })?;
      let cmp_hashes = incoming.len().min(TILE_WIDTH);
      for (chunk, h) in existing.as_chunks::<TILE_HASH_LEN>().0[..cmp_hashes].iter().zip(incoming) {
        if chunk != h.as_bytes() {
          return Err(tile_prefix_mismatch_err(self.root().join(full_rel).display().to_string(), true, false));
        }
      }
      Ok(true)
    })?
    else {
      return Ok(false);
    };
    Ok(found)
  }
  fn check_full_data_prefix(&self, full_rel: &Path, incoming: &[LedgerEntry]) -> Result<bool, IntegrityError> {
    let (parent, leaf) = self.root.split_parent_leaf(full_rel)?;
    let Some(found) = self.root.with_dir(parent, false, |d| {
      let Some(raw) = self.root.read_leaf(d, full_rel, leaf, MAX_DATA_TILE_BYTES, "data tile bytes")? else { return Ok(false) };
      let existing = decode_data_tile(&raw, TILE_WIDTH)?;
      let cmp = existing.len().min(incoming.len());
      (existing[..cmp] == incoming[..cmp]).then_some(true).ok_or_else(|| tile_prefix_mismatch_err(self.root().join(full_rel).display().to_string(), true, true))
    })?
    else {
      return Ok(false);
    };
    Ok(found)
  }
  fn prune_superseded_partials_in(&self, pdir: &Path, width: usize) {
    let _ = self.root.with_dir(pdir, false, |c| {
      let is_stale = |n: &OsStr| parse_partial_width(n).is_some_and(|w| w < width) || (width == TILE_WIDTH && (n == OsStr::new(WAL_FILE_NAME) || n.to_str().is_some_and(|s| s.starts_with(".tmp."))));
      c.entries().into_iter().flatten().flatten().map(|e| e.file_name()).filter(|n| is_stale(n)).for_each(|n| _ = c.remove_file(Path::new(&n)));
      Ok(())
    });
    if width == TILE_WIDTH {
      self.remove_pdir_if_empty(pdir);
    }
  }
  fn plan_tile<'a, K: Eq + Hash, V: PartialEq + Clone + Serialize + DeserializeOwned>(
    &self, active_map: &FxHashMap<K, ActiveTile<V>>, tile: IncomingTile<'a, K, V>, codec: &TileCodec<V>, check_full: impl FnOnce(&Path, &[V]) -> Result<bool, IntegrityError>,
    mut read_legacy: impl FnMut(&CapDir, &Path, &OsStr, usize) -> Result<Option<Vec<V>>, IntegrityError>,
    encode_full: impl FnOnce(Option<Cow<'a, [u8]>>, &[V]) -> Result<Cow<'a, [u8]>, IntegrityError>,
  ) -> Result<TileAction<'a, K, V>, IntegrityError> {
    if let Some(active) = active_map.get(&tile.key) {
      let cmp = active.items.len().min(tile.items.len());
      if active.items[..cmp] != tile.items[..cmp] {
        return Err(tile_prefix_mismatch_err(self.root().join(&tile.full_rel).display().to_string(), false, codec.is_data));
      }
      if tile.items.len() <= active.items.len() {
        return Ok(TileAction::NoOp { prune_pdir: None });
      }
      if tile.items.len() == TILE_WIDTH {
        let bytes = encode_full(tile.pre_encoded_full, tile.items)?;
        return Ok(TileAction::PromoteFull { key: tile.key, full_rel: tile.full_rel, pdir: tile.pdir, bytes });
      }
      let delta_slice = &tile.items[active.items.len()..];
      let frame = encode_wal_frame(active.items.len() as u16, delta_slice, codec.max_rec_bytes, codec.limit_kind)?;
      return Ok(TileAction::AppendWal {
        pending: PendingWal {
          key: tile.key,
          pdir: tile.pdir,
          wal_rel: tile.wal_rel,
          prev_len: active.wal_len,
          created_new: false,
          had_legacy_partials: false,
          frame,
          base_items: None,
          delta_items: delta_slice.to_vec(),
        },
        prune_legacy_below: None,
      });
    }
    if check_full(&tile.full_rel, tile.items)? {
      return Ok(TileAction::NoOp { prune_pdir: Some((tile.pdir, TILE_WIDTH)) });
    }
    let wal_bytes = self.root.read_file(&tile.wal_rel, codec.max_wal_bytes, codec.limit_kind)?;
    let (mut existing, prev_len, had_wal) = match wal_bytes {
      Some(raw) => {
        let (items, valid_len) = replay_wal::<V>(&raw, codec.max_rec_bytes, codec.validate_wal);
        (items, valid_len as u64, valid_len > 0)
      }
      None => (Vec::new(), 0, false),
    };
    let mut widest_legacy = 0usize;
    if !had_wal {
      self.for_each_partial_entry(&tile.pdir, |w, pdir_cap, leaf, rel| {
        let Some(legacy) = read_legacy(pdir_cap, &rel, leaf, w)? else { return Ok(()) };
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
    if tile.items.len() == TILE_WIDTH {
      let bytes = encode_full(tile.pre_encoded_full, tile.items)?;
      return Ok(TileAction::PromoteFull { key: tile.key, full_rel: tile.full_rel, pdir: tile.pdir, bytes });
    }
    let (start_w, delta_slice, wal_off, created_new, base_items) = if had_wal {
      let w = existing.len();
      (w as u16, &tile.items[w..], prev_len, false, Some(existing))
    } else {
      (0u16, tile.items, 0u64, true, None)
    };
    let frame = encode_wal_frame(start_w, delta_slice, codec.max_rec_bytes, codec.limit_kind)?;
    Ok(TileAction::AppendWal {
      pending: PendingWal {
        key: tile.key,
        pdir: tile.pdir,
        wal_rel: tile.wal_rel,
        prev_len: wal_off,
        created_new,
        had_legacy_partials: widest_legacy > 0,
        frame,
        base_items,
        delta_items: delta_slice.to_vec(),
      },
      prune_legacy_below: (widest_legacy > 0).then_some(tile.items.len()),
    })
  }
  fn read_legacy_hash(&self, pdir_cap: &CapDir, rel: &Path, leaf: &OsStr, w: usize) -> Result<Option<Vec<Blake3Hash>>, IntegrityError> {
    let expected = w * TILE_HASH_LEN;
    let Some(raw) = self.root.read_leaf(pdir_cap, rel, leaf, expected.min(FULL_TILE_BYTES), "merkle tile bytes")? else { return Ok(None) };
    (raw.len() == expected).then_some(()).ok_or(IntegrityError::InvalidLength { kind: "merkle tile bytes", expected, actual: raw.len() })?;
    Ok(Some(raw.as_chunks::<TILE_HASH_LEN>().0.iter().map(|&c| Blake3Hash::from_bytes(c)).collect()))
  }
  fn read_legacy_data(&self, pdir_cap: &CapDir, rel: &Path, leaf: &OsStr, w: usize) -> Result<Option<Vec<LedgerEntry>>, IntegrityError> {
    let Some(raw) = self.root.read_leaf(pdir_cap, rel, leaf, MAX_DATA_TILE_BYTES, "data tile bytes")? else { return Ok(None) };
    Ok(Some(decode_data_tile(&raw, w)?))
  }
  fn write_wal_append(&self, file_opt: &mut Option<File>, wal_rel: &Path, prev_len: u64, frame: &[u8]) -> Result<u64, IntegrityError> {
    if file_opt.is_none() {
      *file_opt = self.root.open_wal_file(wal_rel, true)?;
    }
    let f = file_opt.as_mut().ok_or_else(|| self.root.rel_err(wal_rel, std::io::Error::new(ErrorKind::NotFound, "failed to open WAL file")))?;
    let cur_len = f.metadata().map_err(|e| self.root.rel_err(wal_rel, e))?.len();
    if cur_len != prev_len {
      f.set_len(prev_len).map_err(|e| self.root.rel_err(wal_rel, e))?;
    }
    f.seek(SeekFrom::Start(prev_len)).and_then(|_| f.write_all(frame)).and_then(|()| f.sync_data()).map_err(|e| self.root.rel_err(wal_rel, e))?;
    Ok(prev_len + frame.len() as u64)
  }
  fn append_pending_wal<K: Eq + Hash + Copy, V>(
    &self, p: PendingWal<K, V>, map: &mut FxHashMap<K, ActiveTile<V>>, rb_key: WalRollbackKey, wal_rollbacks: &mut Vec<WalRollback>, synced_dirs: &mut HashSet<PathBuf>,
  ) -> Result<DoneWal<K, V>, IntegrityError> {
    let pdir_existed = if p.created_new { self.root.with_dir(&p.pdir, false, |_| Ok(()))?.is_some() } else { true };
    let mut file_opt = map.get_mut(&p.key).and_then(|e| e.wal_file.take());
    wal_rollbacks.push(WalRollback { key: rb_key, pdir: p.pdir.clone(), wal_rel: p.wal_rel.clone(), prev_len: p.prev_len, created_new: p.created_new, had_legacy_partials: p.had_legacy_partials });
    let new_len = self.write_wal_append(&mut file_opt, &p.wal_rel, p.prev_len, &p.frame)?;
    if p.created_new {
      synced_dirs.insert(p.pdir.clone());
      if !pdir_existed && let Some(parent) = p.pdir.parent() {
        synced_dirs.insert(parent.to_path_buf());
      }
    }
    Ok(DoneWal { key: p.key, base_items: p.base_items, delta_items: p.delta_items, wal_file: file_opt, wal_len: new_len })
  }
  fn commit_tiles(&self, incoming_data: Option<IncomingTile<'_, u64, LedgerEntry>>, incoming_hashes: Vec<IncomingTile<'_, (u8, u64), Blake3Hash>>) -> Result<(), IntegrityError> {
    let (_guard, mut lock_file) = (self.root.lock_stripe(fx_hash_str(&self.prefix)), self.root.lock_exclusive(&self.write_lock_rel_path())?);
    let mut index = self.active.lock().unwrap_or_else(PoisonError::into_inner);
    let disk_gen = read_lock_gen(&mut lock_file);
    if disk_gen != index.local_gen {
      index.hash_tiles.clear();
      index.data_tiles.clear();
      index.local_gen = disk_gen;
    }

    let data_action = incoming_data
      .map(|d| {
        self.plan_tile(
          &index.data_tiles,
          d,
          &DATA_CODEC,
          |full_rel, items| self.check_full_data_prefix(full_rel, items),
          |pdir_cap, rel, leaf, w| self.read_legacy_data(pdir_cap, rel, leaf, w),
          |pre, entries| match pre {
            Some(b) => Ok(b),
            None => Ok(Cow::Owned(encode_data_tile(entries)?)),
          },
        )
      })
      .transpose()?;
    let mut hash_actions = Vec::with_capacity(incoming_hashes.len());
    for tile in incoming_hashes {
      hash_actions.push(self.plan_tile(
        &index.hash_tiles,
        tile,
        &HASH_CODEC,
        |full_rel, items| self.check_full_hash_prefix(full_rel, items),
        |pdir_cap, rel, leaf, w| self.read_legacy_hash(pdir_cap, rel, leaf, w),
        |_, hashes| Ok(Cow::Owned(encode_hash_tile_bytes(hashes))),
      )?);
    }

    let mut staged_full = Vec::new();
    let mut prunes: Vec<(PathBuf, usize)> = Vec::new();
    let mut promoted_data_idx: Option<u64> = None;
    let mut promoted_hash_keys: Vec<(u8, u64)> = Vec::new();
    let mut pending_data_wal: Option<PendingWal<u64, LedgerEntry>> = None;
    let mut pending_hash_wals: Vec<PendingWal<(u8, u64), Blake3Hash>> = Vec::new();

    if let Some(action) = data_action {
      match action {
        TileAction::NoOp { prune_pdir } => {
          if let Some(p) = prune_pdir {
            prunes.push(p);
          }
        }
        TileAction::PromoteFull { key: idx, full_rel, pdir, bytes } => {
          staged_full.push((self.root.stage_temp(&full_rel, &bytes)?, full_rel));
          prunes.push((pdir, TILE_WIDTH));
          promoted_data_idx = Some(idx);
        }
        TileAction::AppendWal { pending, prune_legacy_below } => {
          if let Some(w) = prune_legacy_below {
            prunes.push((pending.pdir.clone(), w));
          }
          pending_data_wal = Some(pending);
        }
      }
    }
    for action in hash_actions {
      match action {
        TileAction::NoOp { prune_pdir } => {
          if let Some(p) = prune_pdir {
            prunes.push(p);
          }
        }
        TileAction::PromoteFull { key, full_rel, pdir, bytes } => {
          staged_full.push((self.root.stage_temp(&full_rel, &bytes)?, full_rel));
          prunes.push((pdir, TILE_WIDTH));
          promoted_hash_keys.push(key);
        }
        TileAction::AppendWal { pending, prune_legacy_below } => {
          if let Some(w) = prune_legacy_below {
            prunes.push((pending.pdir.clone(), w));
          }
          pending_hash_wals.push(pending);
        }
      }
    }

    let mut wal_rollbacks: Vec<WalRollback> = Vec::with_capacity(pending_hash_wals.len() + usize::from(pending_data_wal.is_some()));
    let mut data_wal_done: Option<DoneWal<u64, LedgerEntry>> = None;
    let mut hash_wals_done: Vec<DoneWal<(u8, u64), Blake3Hash>> = Vec::with_capacity(pending_hash_wals.len());
    let mut published_full: Vec<PathBuf> = Vec::with_capacity(staged_full.len());
    let mut synced_dirs: HashSet<PathBuf> = HashSet::with_capacity(staged_full.len());

    let commit_res: Result<(), IntegrityError> = (|| {
      if let Some(p) = pending_data_wal {
        let rb_key = WalRollbackKey::Data(p.key);
        data_wal_done = Some(self.append_pending_wal(p, &mut index.data_tiles, rb_key, &mut wal_rollbacks, &mut synced_dirs)?);
      }
      for p in pending_hash_wals {
        let rb_key = WalRollbackKey::Hash(p.key);
        hash_wals_done.push(self.append_pending_wal(p, &mut index.hash_tiles, rb_key, &mut wal_rollbacks, &mut synced_dirs)?);
      }
      for (staged, target) in staged_full {
        let (parent_rel, target_leaf) = self.root.split_parent_leaf(&target)?;
        self.root.with_ensured_dir(parent_rel, |d| self.root.publish_temp(staged, d, &target, target_leaf))?;
        synced_dirs.insert(parent_rel.to_path_buf());
        published_full.push(target);
      }
      synced_dirs.iter().try_for_each(|dir| self.root.sync_dir(dir))
    })();

    if let Err(err) = commit_res {
      drop(data_wal_done);
      drop(hash_wals_done);
      published_full.iter().rev().for_each(|t| _ = self.root.remove_file(t));
      for rb in wal_rollbacks.into_iter().rev() {
        match rb.key {
          WalRollbackKey::Hash(key) => {
            index.hash_tiles.remove(&key);
          }
          WalRollbackKey::Data(idx) => {
            index.data_tiles.remove(&idx);
          }
        }
        if rb.created_new {
          let _ = self.root.remove_file(&rb.wal_rel);
          if !rb.had_legacy_partials {
            self.remove_pdir_if_empty(&rb.pdir);
          }
        } else if let Ok(Some(f)) = self.root.open_wal_file(&rb.wal_rel, false) {
          let _ = f.set_len(rb.prev_len).and_then(|()| f.sync_data());
        }
      }
      return Err(err);
    }

    if let Some(d) = data_wal_done {
      apply_done_wal(&mut index.data_tiles, d);
    }
    for d in hash_wals_done {
      apply_done_wal(&mut index.hash_tiles, d);
    }
    if let Some(idx) = promoted_data_idx {
      index.data_tiles.remove(&idx);
    }
    for key in promoted_hash_keys {
      index.hash_tiles.remove(&key);
    }

    prunes.into_iter().for_each(|(pdir, w)| self.prune_superseded_partials_in(&pdir, w));
    index.local_gen = index.local_gen.wrapping_add(1);
    write_lock_gen(&mut lock_file, index.local_gen);
    Ok(())
  }
}
impl MerkleTileStore for PosixTileStore {
  fn read_tile(&self, level: u8, index: u64, width: usize) -> Result<Option<Vec<Blake3Hash>>, IntegrityError> {
    validate_tile_coords(level, width)?;
    let full_rel = self.tile_rel_path(level, index, TILE_WIDTH)?;
    let exact_rel = self.tile_rel_path(level, index, width)?;
    let pdir = partial_rel_dir_for(full_rel.clone());
    if let Some(cached) = self.read_active_tile(&pdir, width, |idx| &idx.hash_tiles, &(level, index))? {
      return Ok(Some(cached));
    }
    self.read_tile_with(&full_rel, &exact_rel, &pdir, width, |rel, exp, trunc| self.read_tile_file(rel, exp, trunc), |wrel, w| self.read_wal_prefix(wrel, w, &HASH_CODEC))
  }
  fn read_data_tile(&self, index: u64, width: usize) -> Result<Option<Vec<LedgerEntry>>, IntegrityError> {
    validate_tile_width(width)?;
    let full_rel = self.data_tile_rel_path(index, TILE_WIDTH)?;
    let exact_rel = self.data_tile_rel_path(index, width)?;
    let pdir = partial_rel_dir_for(full_rel.clone());
    if let Some(cached) = self.read_active_tile(&pdir, width, |idx| &idx.data_tiles, &index)? {
      return Ok(Some(cached));
    }
    self.read_tile_with(&full_rel, &exact_rel, &pdir, width, |rel, exp, trunc| self.read_data_tile_file(rel, exp, trunc), |wrel, w| self.read_wal_prefix(wrel, w, &DATA_CODEC))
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
    let incoming_hashes = self.prepare_hash_tiles(batch)?;
    let false = (incoming_hashes.is_empty() && data_tile.is_none()) else { return Ok(()) };
    let incoming_data = if let Some((index, entries)) = data_tile {
      check_data_tile_limits(entries)?;
      let full_rel = self.data_tile_rel_path(index, TILE_WIDTH)?;
      let pdir = partial_rel_dir_for(full_rel.clone());
      let wal_rel = wal_rel_for_pdir(&pdir);
      let pre_encoded_full = (entries.len() == TILE_WIDTH).then(|| encode_data_tile(entries).map(Cow::Owned)).transpose()?;
      Some(IncomingTile { key: index, items: entries, full_rel, pdir, wal_rel, pre_encoded_full })
    } else {
      None
    };
    self.commit_tiles(incoming_data, incoming_hashes)
  }
  fn append_tiles_with_data(&self, batch: &[TileAppend<'_>], data_tile: Option<DataTileAppend<'_>>) -> Result<(), IntegrityError> {
    validate_append_inputs(batch, data_tile)?;
    let false = (batch.is_empty() && data_tile.is_none()) else { return Ok(()) };
    let incoming_data = if let Some(d) = data_tile {
      let pre_encoded_full = if let Some(pre) = d.encoded_tile {
        check_bounded_str(d.entry.kind.len(), DEFAULT_LEDGER_MAX_KIND_BYTES, "ledger entry kind bytes", None)?;
        check_limit(pre.len(), MAX_DATA_TILE_BYTES, "data tile bytes")?;
        (d.entries.len() == TILE_WIDTH).then_some(Cow::Borrowed(pre))
      } else {
        check_data_tile_limits(d.entries)?;
        (d.entries.len() == TILE_WIDTH).then(|| encode_data_tile(d.entries).map(Cow::Owned)).transpose()?
      };
      let full_rel = self.data_tile_rel_path(d.index, TILE_WIDTH)?;
      let pdir = partial_rel_dir_for(full_rel.clone());
      let wal_rel = wal_rel_for_pdir(&pdir);
      Some(IncomingTile { key: d.index, items: d.entries, full_rel, pdir, wal_rel, pre_encoded_full })
    } else {
      None
    };
    let writes: Vec<_> = batch.iter().map(|t| TileWrite { level: t.level, index: t.index, hashes: t.hashes }).collect();
    let incoming_hashes = self.prepare_hash_tiles(&writes)?;
    self.commit_tiles(incoming_data, incoming_hashes)
  }
}
type PreparedHashTile<'a> = IncomingTile<'a, (u8, u64), Blake3Hash>;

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
        Ok(IncomingTile { key: (tile.level, tile.index), items: tile.hashes, full_rel, pdir, wal_rel, pre_encoded_full: None })
      })
      .collect()
  }
}
