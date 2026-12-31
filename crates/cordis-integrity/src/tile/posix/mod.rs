mod commit;
mod recover;
mod wal;

use super::*;
use crate::fxhash::fx_hash_str;
use crate::posix::PosixRoot;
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
  fn read_disk_gen_cached(&self, lock_reader: Option<&File>) -> Result<DiskGenRead, IntegrityError> {
    if let Some(f) = lock_reader {
      if lock_file_is_linked(f) {
        return Ok(DiskGenRead { disk_gen: read_lock_gen_opt(f), new_reader: None, unlinked: false });
      }
      let reopened = self.root.open_read_only(&self.write_lock_rel)?.map(Arc::new);
      let disk_gen = reopened.as_deref().and_then(read_lock_gen_opt);
      return Ok(DiskGenRead { disk_gen, new_reader: reopened, unlinked: true });
    }
    let opened = self.root.open_read_only(&self.write_lock_rel)?.map(Arc::new);
    let disk_gen = opened.as_deref().and_then(read_lock_gen_opt);
    Ok(DiskGenRead { disk_gen, new_reader: opened, unlinked: false })
  }
  fn read_active_tile<K: Eq + Hash, V: Clone>(
    &self, width: usize, select: impl Fn(&ActiveIndex) -> &FxHashMap<K, ActiveTile<V>>, key: &K, pdir_fn: impl FnOnce() -> Result<PathBuf, IntegrityError>,
  ) -> Result<Option<Vec<V>>, IntegrityError> {
    if width >= TILE_WIDTH {
      return Ok(None);
    }
    let (wal_file, wal_len, local_gen, lock_reader) = {
      let index = self.active.read().unwrap_or_else(PoisonError::into_inner);
      let Some(t) = select(&index).get(key).filter(|t| t.items.len() >= width) else { return Ok(None) };
      (t.wal_file.clone(), t.wal_len, index.local_gen, index.lock_reader.clone())
    };
    let DiskGenRead { disk_gen, new_reader, unlinked } = self.read_disk_gen_cached(lock_reader.as_deref())?;
    if unlinked || disk_gen != Some(local_gen) {
      let mut index = self.active.write().unwrap_or_else(PoisonError::into_inner);
      if unlinked {
        if lock_reader.as_ref().is_some_and(|old| index.lock_reader.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, old))) {
          index.lock_reader = new_reader;
        }
      } else if index.lock_reader.is_none() && new_reader.is_some() {
        index.lock_reader = new_reader;
      }
      if index.local_gen == local_gen {
        index.hash_tiles.clear();
        index.data_tiles.clear();
        index.local_gen = disk_gen.unwrap_or(0);
      }
      return Ok(None);
    }
    if new_reader.is_some() {
      let mut index = self.active.write().unwrap_or_else(PoisonError::into_inner);
      if index.lock_reader.is_none() {
        index.lock_reader = new_reader;
      }
    }
    if let Some(ref f) = wal_file {
      if !wal_file_matches_len(f, wal_len) {
        return Ok(None);
      }
    } else {
      let pdir = pdir_fn()?;
      let disk_wal_len = self.root.with_dir(&pdir, false, |d| Ok(d.symlink_metadata(Path::new(WAL_FILE_NAME)).ok().filter(cap_std::fs::Metadata::is_file).map(|m| m.len())))?.flatten();
      if disk_wal_len != Some(wal_len) {
        return Ok(None);
      }
    }
    let index = self.active.read().unwrap_or_else(PoisonError::into_inner);
    if index.local_gen != local_gen {
      return Ok(None);
    }
    Ok(select(&index).get(key).filter(|t| t.wal_len == wal_len && t.items.len() >= width).map(|t| t.items[..width].to_vec()))
  }
  fn read_tile_file_with<V>(&self, rel: &Path, expected: usize, truncate_to: usize, codec: &TileCodec<V>) -> Result<Option<Vec<V>>, IntegrityError> {
    let Some(bytes) = self.root.read_file(rel, (codec.max_tile_bytes)(expected), codec.limit_kind)? else { return Ok(None) };
    (codec.decode_tile)(&bytes, expected, truncate_to).map(Some)
  }
  fn read_tile_leaf_with<V>(&self, pdir_cap: &CapDir, rel: &Path, leaf: &OsStr, expected: usize, truncate_to: usize, codec: &TileCodec<V>) -> Result<Option<Vec<V>>, IntegrityError> {
    let Some(raw) = self.root.read_leaf(pdir_cap, rel, leaf, (codec.max_tile_bytes)(expected), codec.limit_kind)? else { return Ok(None) };
    (codec.decode_tile)(&raw, expected, truncate_to).map(Some)
  }
  fn read_tile_or_active<K: Eq + Hash, V: Clone + DeserializeOwned>(
    &self, width: usize, select: impl Fn(&ActiveIndex) -> &FxHashMap<K, ActiveTile<V>>, key: &K, full_rel_fn: impl Fn() -> Result<PathBuf, IntegrityError>, codec: &TileCodec<V>,
  ) -> Result<Option<Vec<V>>, IntegrityError> {
    if let Some(items) = self.read_active_tile(width, select, key, || full_rel_fn().map(partial_rel_dir_for))? {
      return Ok(Some(items));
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
