mod commit;
mod recover;
mod wal;

use super::*;
use crate::fxhash::fx_hash_str;
use crate::transparency::posix::PosixRoot;
use cap_std::fs::Dir as CapDir;
use serde::de::DeserializeOwned;
use std::borrow::Cow;
use std::ffi::OsStr;
use std::fs::File;
use std::hash::Hash;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use wal::*;

/// Durable POSIX filesystem C2SP `tlog-tiles` store with `cap-std` confinement,
/// lock-free reads, striped writer locks, append-only `postcard` WAL for active
/// partial tiles, immutable 8,192-byte full hash tiles and bounded `postcard`
/// full data tiles, and automatic pruning of superseded partial tiles and WALs.
pub struct PosixTileStore {
  root: PosixRoot,
  prefix: String,
  write_lock_rel: PathBuf,
  active: RwLock<ActiveIndex>,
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
    let store = Self { root: PosixRoot::open(root.into(), "tile")?, prefix, write_lock_rel, active: RwLock::new(ActiveIndex::default()) };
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
  fn check_wal_len<V>(&self, t: &ActiveTile<V>, pdir_fn: impl FnOnce() -> Result<PathBuf, IntegrityError>) -> Result<bool, IntegrityError> {
    if let Some(ref f) = t.wal_file {
      return Ok(wal_file_matches_len(f, t.wal_len));
    }
    let pdir = pdir_fn()?;
    let disk_wal_len = self.root.with_dir(&pdir, false, |d| Ok(d.symlink_metadata(Path::new(WAL_FILE_NAME)).ok().filter(cap_std::fs::Metadata::is_file).map(|m| m.len())))?.flatten();
    Ok(disk_wal_len == Some(t.wal_len))
  }
  fn visit_active_tile<K: Eq + Hash, V, R>(
    &self, width: usize, select: impl Fn(&ActiveIndex) -> &FxHashMap<K, ActiveTile<V>>, key: &K, pdir_fn: impl FnOnce() -> Result<PathBuf, IntegrityError>,
    visit: impl FnOnce(&[V]) -> Result<R, IntegrityError>,
  ) -> Result<Option<R>, IntegrityError> {
    self.visit_active_tile_with_session(width, select, key, pdir_fn, None, visit)
  }
  fn visit_active_tile_with_session<K: Eq + Hash, V, R>(
    &self, width: usize, select: impl Fn(&ActiveIndex) -> &FxHashMap<K, ActiveTile<V>>, key: &K, pdir_fn: impl FnOnce() -> Result<PathBuf, IntegrityError>,
    mut session: Option<ActiveSessionState<'_>>, visit: impl FnOnce(&[V]) -> Result<R, IntegrityError>,
  ) -> Result<Option<R>, IntegrityError> {
    enum LockCheck {
      Valid(u64),
      Stale { local_gen: u64, disk_gen: Option<u64>, lock_reader: Option<Arc<File>>, unlinked: bool },
      Cold { local_gen: u64 },
    }
    if width >= TILE_WIDTH {
      return Ok(None);
    }
    let index = self.active.read().unwrap_or_else(PoisonError::into_inner);
    let Some(t) = select(&index).get(key).filter(|t| t.items.len() >= width) else { return Ok(None) };
    let local_gen = index.local_gen;
    let check = if session.as_ref().is_some_and(|s| *s.gen_slot == Some(local_gen)) {
      LockCheck::Valid(local_gen)
    } else {
      match index.lock_reader.as_deref() {
        Some(f) if lock_file_is_linked(f) => {
          let disk_gen = read_lock_gen_opt(f);
          if disk_gen == Some(local_gen) { LockCheck::Valid(local_gen) } else { LockCheck::Stale { local_gen, disk_gen, lock_reader: None, unlinked: false } }
        }
        Some(_) => LockCheck::Stale { local_gen, disk_gen: None, lock_reader: index.lock_reader.clone(), unlinked: true },
        None => LockCheck::Cold { local_gen },
      }
    };
    match check {
      LockCheck::Valid(gen_val) => {
        if let Some(s) = session.as_mut()
          && *s.gen_slot != Some(gen_val)
        {
          *s.gen_slot = Some(gen_val);
          *s.wal_slot = None;
        }
        let already_checked = session.as_ref().is_some_and(|s| s.wal_slot.is_some_and(|(_, len)| len == t.wal_len));
        if !already_checked {
          if !self.check_wal_len(t, pdir_fn)? {
            return Ok(None);
          }
          if let Some(s) = session {
            *s.wal_slot = Some((gen_val, t.wal_len));
          }
        }
        visit(&t.items[..width]).map(Some)
      }
      LockCheck::Stale { local_gen, mut disk_gen, lock_reader, unlinked } => {
        drop(index);
        let new_reader = if unlinked {
          let reopened = self.root.open_read_only(&self.write_lock_rel)?.map(Arc::new);
          disk_gen = reopened.as_deref().and_then(read_lock_gen_opt);
          reopened
        } else {
          None
        };
        let mut index = self.active.write().unwrap_or_else(PoisonError::into_inner);
        if unlinked && lock_reader.as_ref().is_some_and(|old| index.lock_reader.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, old))) {
          index.lock_reader = new_reader;
        }
        if index.local_gen == local_gen {
          index.hash_tiles.clear();
          index.data_tiles.clear();
          index.local_gen = disk_gen.unwrap_or(0);
        }
        if let Some(s) = session {
          *s.gen_slot = None;
          *s.wal_slot = None;
        }
        Ok(None)
      }
      LockCheck::Cold { local_gen } => {
        drop(index);
        let opened = self.root.open_read_only(&self.write_lock_rel)?.map(Arc::new);
        let disk_gen = opened.as_deref().and_then(read_lock_gen_opt);
        {
          let mut index = self.active.write().unwrap_or_else(PoisonError::into_inner);
          if index.lock_reader.is_none() && opened.is_some() {
            index.lock_reader = opened;
          }
          if disk_gen != Some(local_gen) {
            if index.local_gen == local_gen {
              index.hash_tiles.clear();
              index.data_tiles.clear();
              index.local_gen = disk_gen.unwrap_or(0);
            }
            if let Some(s) = session {
              *s.gen_slot = None;
              *s.wal_slot = None;
            }
            return Ok(None);
          }
        }
        let index = self.active.read().unwrap_or_else(PoisonError::into_inner);
        if index.local_gen != local_gen {
          return Ok(None);
        }
        let Some(t) = select(&index).get(key).filter(|t| t.items.len() >= width) else { return Ok(None) };
        if !self.check_wal_len(t, pdir_fn)? {
          return Ok(None);
        }
        if let Some(s) = session {
          *s.gen_slot = Some(local_gen);
          *s.wal_slot = Some((local_gen, t.wal_len));
        }
        visit(&t.items[..width]).map(Some)
      }
    }
  }
  fn read_tile_file_with<V>(&self, rel: &Path, expected: usize, truncate_to: usize, codec: &TileCodec<V>) -> Result<Option<Vec<V>>, IntegrityError> {
    let Some(bytes) = self.root.read_file(rel, (codec.max_tile_bytes)(expected), codec.limit_kind)? else { return Ok(None) };
    (codec.decode_tile)(&bytes, expected, truncate_to).map(Some)
  }
  fn read_tile_leaf_with<V>(&self, pdir_cap: &CapDir, rel: &Path, leaf: &OsStr, expected: usize, truncate_to: usize, codec: &TileCodec<V>) -> Result<Option<Vec<V>>, IntegrityError> {
    let Some(raw) = self.root.read_leaf(pdir_cap, rel, leaf, (codec.max_tile_bytes)(expected), codec.limit_kind)? else { return Ok(None) };
    (codec.decode_tile)(&raw, expected, truncate_to).map(Some)
  }
  fn visit_tile_or_active<K: Eq + Hash, V: DeserializeOwned, R>(
    &self, width: usize, select: impl Fn(&ActiveIndex) -> &FxHashMap<K, ActiveTile<V>>, key: &K, full_rel_fn: impl Fn() -> Result<PathBuf, IntegrityError>, codec: &TileCodec<V>,
    mut visit: impl FnMut(&[V]) -> Result<R, IntegrityError>,
  ) -> Result<Option<R>, IntegrityError> {
    if let Some(res) = self.visit_active_tile(width, select, key, || full_rel_fn().map(partial_rel_dir_for), &mut visit)? {
      return Ok(Some(res));
    }
    let full_rel = full_rel_fn()?;
    let pdir = partial_rel_dir_for(full_rel.clone());
    self.read_tile_with(&full_rel, &pdir, width, codec)?.map(|items| visit(&items)).transpose()
  }
  fn read_tile_or_active<K: Eq + Hash, V: Clone + DeserializeOwned>(
    &self, width: usize, select: impl Fn(&ActiveIndex) -> &FxHashMap<K, ActiveTile<V>>, key: &K, full_rel_fn: impl Fn() -> Result<PathBuf, IntegrityError>, codec: &TileCodec<V>,
  ) -> Result<Option<Vec<V>>, IntegrityError> {
    if let Some(items) = self.visit_active_tile(width, select, key, || full_rel_fn().map(partial_rel_dir_for), |s| Ok(s.to_vec()))? {
      return Ok(Some(items));
    }
    let full_rel = full_rel_fn()?;
    let pdir = partial_rel_dir_for(full_rel.clone());
    self.read_tile_with(&full_rel, &pdir, width, codec)
  }
}

struct ActiveSessionState<'a> {
  gen_slot: &'a mut Option<u64>,
  wal_slot: &'a mut Option<(u64, u64)>,
}

struct PosixReadSession<'a> {
  store: &'a PosixTileStore,
  validated_gen: Option<u64>,
  validated_tiles: [Option<(u64, u64)>; TILE_LEVEL_COUNT],
  cache: ProofTileCache,
}
impl<'a> PosixReadSession<'a> {
  fn new(store: &'a PosixTileStore) -> Self {
    Self { store, validated_gen: None, validated_tiles: [None; TILE_LEVEL_COUNT], cache: Default::default() }
  }
}
impl TileReadSession for PosixReadSession<'_> {
  fn read_complete_subtree_hash(&mut self, level: u8, index: u64, width: usize, offset: usize, rem_h: u32) -> Result<Option<Blake3Hash>, IntegrityError> {
    validate_tile_coords(level, width)?;
    let Some(count) = valid_subtree_span(width, offset, rem_h) else { return Ok(None) };
    let lvl = usize::from(level);
    if width < TILE_WIDTH {
      let prev_gen = self.validated_gen;
      let mut tile_state = self.validated_tiles[lvl].filter(|&(idx, _)| idx == index);
      let hit = self.store.visit_active_tile_with_session(
        width,
        |idx| &idx.hash_tiles,
        &(level, index),
        || self.store.tile_rel_path(level, index, TILE_WIDTH).map(partial_rel_dir_for),
        Some(ActiveSessionState { gen_slot: &mut self.validated_gen, wal_slot: &mut tile_state }),
        |hashes| Ok(merkle_complete_root(&hashes[offset..offset + count])),
      )?;
      if self.validated_gen != prev_gen {
        self.validated_tiles = [None; TILE_LEVEL_COUNT];
      }
      if let Some((_, wal_len)) = tile_state {
        self.validated_tiles[lvl] = Some((index, wal_len));
      }
      if hit.is_some() {
        return Ok(hit);
      }
    }
    let slot = &mut self.cache[lvl];
    if let Some(cached) = slot.as_mut().filter(|c| c.index == index && c.hashes.len() >= offset + count) {
      return Ok(cached.complete_subtree_hash(offset, rem_h, count));
    }
    let full_rel = self.store.tile_rel_path(level, index, TILE_WIDTH)?;
    let hashes = if width == TILE_WIDTH {
      self.store.read_tile_file_with(&full_rel, TILE_WIDTH, TILE_WIDTH, &HASH_CODEC)?
    } else {
      let pdir = partial_rel_dir_for(full_rel.clone());
      self.store.read_tile_with(&full_rel, &pdir, width, &HASH_CODEC)?
    };
    let Some(hashes) = hashes else { return Ok(None) };
    let mut cached = ledger_store::CachedTile::new(index, hashes);
    let root = cached.complete_subtree_hash(offset, rem_h, count);
    if root.is_some() {
      *slot = Some(cached);
    }
    Ok(root)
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
  fn read_encoded_tile(&self, level: u8, index: u64, width: usize) -> Result<Option<Vec<u8>>, IntegrityError> {
    validate_tile_coords(level, width)?;
    if width == TILE_WIDTH {
      let full_rel = self.tile_rel_path(level, index, TILE_WIDTH)?;
      let Some(bytes) = self.root.read_file(&full_rel, FULL_TILE_BYTES, HASH_CODEC.limit_kind)? else { return Ok(None) };
      let actual = bytes.len();
      return (actual == FULL_TILE_BYTES).then_some(Some(bytes)).ok_or(IntegrityError::InvalidLength { kind: HASH_CODEC.limit_kind, expected: FULL_TILE_BYTES, actual });
    }
    self.visit_tile_or_active(width, |idx| &idx.hash_tiles, &(level, index), || self.tile_rel_path(level, index, TILE_WIDTH), &HASH_CODEC, |s| Ok(encode_hash_tile(s)))
  }
  fn read_tile_hash(&self, level: u8, index: u64, width: usize, offset: usize) -> Result<Option<Blake3Hash>, IntegrityError> {
    validate_tile_coords(level, width)?;
    if offset >= width {
      return Ok(None);
    }
    if width == TILE_WIDTH {
      let full_rel = self.tile_rel_path(level, index, TILE_WIDTH)?;
      let Some(bytes) = self.root.read_file(&full_rel, FULL_TILE_BYTES, HASH_CODEC.limit_kind)? else { return Ok(None) };
      (bytes.len() == FULL_TILE_BYTES).then_some(()).ok_or(IntegrityError::InvalidLength { kind: HASH_CODEC.limit_kind, expected: FULL_TILE_BYTES, actual: bytes.len() })?;
      let chunk = bytes.as_chunks::<TILE_HASH_LEN>().0[offset];
      return Ok(Some(Blake3Hash::from_bytes(chunk)));
    }
    self.visit_tile_or_active(width, |idx| &idx.hash_tiles, &(level, index), || self.tile_rel_path(level, index, TILE_WIDTH), &HASH_CODEC, |s| Ok(s[offset]))
  }
  fn read_data_tile(&self, index: u64, width: usize) -> Result<Option<Vec<LedgerEntry>>, IntegrityError> {
    validate_tile_width(width)?;
    if width == TILE_WIDTH {
      let full_rel = self.data_tile_rel_path(index, TILE_WIDTH)?;
      return self.read_tile_file_with(&full_rel, TILE_WIDTH, TILE_WIDTH, &DATA_CODEC);
    }
    self.read_tile_or_active(width, |idx| &idx.data_tiles, &index, || self.data_tile_rel_path(index, TILE_WIDTH), &DATA_CODEC)
  }
  fn read_encoded_data_tile(&self, index: u64, width: usize) -> Result<Option<Vec<u8>>, IntegrityError> {
    validate_tile_width(width)?;
    if width == TILE_WIDTH {
      let full_rel = self.data_tile_rel_path(index, TILE_WIDTH)?;
      return self.read_tile_file_with(&full_rel, TILE_WIDTH, TILE_WIDTH, &DATA_CODEC)?.map(|e| encode_data_tile(&e)).transpose();
    }
    self.visit_tile_or_active(width, |idx| &idx.data_tiles, &index, || self.data_tile_rel_path(index, TILE_WIDTH), &DATA_CODEC, encode_data_tile)
  }
  fn read_data_tile_entry(&self, index: u64, width: usize, offset: usize) -> Result<Option<LedgerEntry>, IntegrityError> {
    validate_tile_width(width)?;
    if offset >= width {
      return Ok(None);
    }
    if width == TILE_WIDTH {
      let full_rel = self.data_tile_rel_path(index, TILE_WIDTH)?;
      return Ok(self.read_tile_file_with(&full_rel, TILE_WIDTH, TILE_WIDTH, &DATA_CODEC)?.and_then(|mut v| (offset < v.len()).then(|| v.swap_remove(offset))));
    }
    self.visit_tile_or_active(width, |idx| &idx.data_tiles, &index, || self.data_tile_rel_path(index, TILE_WIDTH), &DATA_CODEC, |s| Ok(s[offset].clone()))
  }
  fn with_tile_read_session(&self, f: &mut dyn FnMut(&mut dyn TileReadSession) -> Result<(), IntegrityError>) -> Result<(), IntegrityError> {
    let mut session = PosixReadSession::new(self);
    f(&mut session)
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
    let incoming_hashes = Self::prepare_hash_tiles(batch)?;
    let coalesced_data = coalesce_data_batch(data_tiles)?;
    let false = (incoming_hashes.is_empty() && coalesced_data.is_empty()) else { return Ok(()) };
    let incoming_data = coalesced_data
      .into_iter()
      .map(|(index, entries, _)| {
        let pre_encoded_full = (entries.len() == TILE_WIDTH).then(|| encode_data_tile(entries).map(Cow::Owned)).transpose()?;
        Ok(Self::prepare_data_tile(index, entries, pre_encoded_full, None, None, None))
      })
      .collect::<Result<Vec<_>, IntegrityError>>()?;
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
        Ok::<_, IntegrityError>(Self::prepare_data_tile(d.index, d.entries, pre_encoded_full, d.encoded_tile.and(d.encoded_entry), Some(d.prior_width), d.prefix_digest))
      })
      .transpose()?;
    let incoming_hashes = Self::prepare_hash_appends(batch)?;
    self.commit_tiles(incoming_data, incoming_hashes)
  }
}
