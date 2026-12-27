//! C2SP `tlog-tiles` height-8 Merkle tile storage (`MemoryTileStore` and `PosixTileStore`).

#[cfg(not(target_arch = "wasm32"))]
use std::collections::HashSet;
#[cfg(not(target_arch = "wasm32"))]
use std::ffi::OsStr;
use std::fmt::Write as _;
#[cfg(not(target_arch = "wasm32"))]
use std::io::ErrorKind;
#[cfg(not(target_arch = "wasm32"))]
use std::path::{Component, Path, PathBuf};
use std::sync::{PoisonError, RwLock};

use crate::error::IntegrityError;
use crate::fxhash::FxHashMap;
use crate::hash::{BLAKE3_HASH_LEN, Blake3Hash};
use crate::inline_map::InlineMap;
use crate::merkle::{MerkleConsistencyProof, MerkleInclusionProof, largest_power_of_two_less_than, merkle_empty_root, merkle_node_hash};

pub const TILE_HEIGHT: u8 = 8;
pub const TILE_WIDTH: usize = 1 << TILE_HEIGHT;
pub const TILE_HASH_LEN: usize = BLAKE3_HASH_LEN;
pub const FULL_TILE_BYTES: usize = TILE_WIDTH * TILE_HASH_LEN;
pub const MAX_TILE_LEVEL: u8 = 7;
const TILE_LEVEL_COUNT: usize = (MAX_TILE_LEVEL as usize) + 1;

#[inline]
fn validate_tile_coords(level: u8, width: usize) -> Result<(), IntegrityError> {
  if level > MAX_TILE_LEVEL {
    return Err(IntegrityError::LimitExceeded { kind: "merkle tile level", limit: MAX_TILE_LEVEL as usize, actual: level as usize });
  }
  if width == 0 || width > TILE_WIDTH {
    return Err(IntegrityError::InvalidLength { kind: "merkle tile width", expected: TILE_WIDTH, actual: width });
  }
  Ok(())
}

/// Formats a C2SP `tlog-tiles` tile index using base-1000 `xNNN` path chunking without regex.
pub fn format_tile_index(mut rem: u64) -> String {
  let (mut groups, mut count) = ([0u16; 7], 0usize);
  loop {
    groups[count] = (rem % 1000) as u16;
    count += 1;
    rem /= 1000;
    if rem == 0 {
      break;
    }
  }
  let mut out = String::with_capacity(count * 5);
  for i in (0..count).rev() {
    let _ = if i > 0 { write!(out, "x{:03}/", groups[i]) } else { write!(out, "{:03}", groups[i]) };
  }
  out
}

/// Formats a C2SP `tlog-tiles` path `<prefix>/tile/<L>/<N>[.p/<W>]` using base-1000 `xNNN` chunking.
pub fn format_tile_path(prefix: &str, level: u8, index: u64, width: usize) -> Result<String, IntegrityError> {
  validate_tile_coords(level, width)?;
  let trimmed = prefix.trim_end_matches('/');
  if prefix.starts_with('/') || (!trimmed.is_empty() && (trimmed.bytes().any(|b| matches!(b, b'\\' | b':' | 0)) || trimmed.split('/').any(|s| s.is_empty() || s == "." || s == ".."))) {
    return Err(IntegrityError::Serialization(format!("invalid tile path prefix: {prefix:?}")));
  }
  let idx = format_tile_index(index);
  let mut out = String::with_capacity(trimmed.len() + idx.len() + 18);
  if !trimmed.is_empty() {
    out.push_str(trimmed);
    out.push('/');
  }
  let _ = write!(out, "tile/{level}/{idx}");
  if width < TILE_WIDTH {
    let _ = write!(out, ".p/{width}");
  }
  Ok(out)
}

/// Computes the RFC 9162 Merkle root of a non-empty power-of-two slice (`1..=256` hashes).
#[inline]
pub(crate) fn merkle_complete_root(hashes: &[Blake3Hash]) -> Blake3Hash {
  if hashes.len() == 1 {
    return hashes[0];
  }
  if hashes.len() == 2 {
    return merkle_node_hash(&hashes[0], &hashes[1]);
  }
  let (mut buf, mut n) = ([Blake3Hash::ZERO; TILE_WIDTH / 2], hashes.len() / 2);
  for (dst, pair) in buf[..n].iter_mut().zip(hashes.as_chunks::<2>().0) {
    *dst = merkle_node_hash(&pair[0], &pair[1]);
  }
  while n > 1 {
    n /= 2;
    for i in 0..n {
      buf[i] = merkle_node_hash(&buf[2 * i], &buf[2 * i + 1]);
    }
  }
  buf[0]
}

/// A single tile write operation in a batch passed to [`MerkleTileStore::write_tiles`].
#[derive(Debug, Clone, Copy)]
pub struct TileWrite<'a> {
  pub level: u8,
  pub index: u64,
  pub hashes: &'a [Blake3Hash],
}

/// Pluggable storage backend for height-8 C2SP `tlog-tiles` Merkle tiles.
pub trait MerkleTileStore: Send + Sync {
  fn read_tile(&self, level: u8, index: u64, width: usize) -> Result<Option<Vec<Blake3Hash>>, IntegrityError>;
  fn write_tile(&self, level: u8, index: u64, hashes: &[Blake3Hash]) -> Result<(), IntegrityError>;
  fn write_tiles(&self, batch: &[TileWrite<'_>]) -> Result<(), IntegrityError> {
    for tile in batch {
      self.write_tile(tile.level, tile.index, tile.hashes)?;
    }
    Ok(())
  }
}

fn tile_prefix_mismatch_err(path: String, is_full: bool) -> IntegrityError {
  let message = if is_full { "cannot overwrite immutable full Merkle tile with differing content" } else { "cannot overwrite existing Merkle tile prefix with differing content" };
  IntegrityError::Io { path, message: message.into() }
}

fn check_tile_prefix_compatible(level: u8, index: u64, existing: &[Blake3Hash], incoming: &[Blake3Hash]) -> Result<(), IntegrityError> {
  let cmp = existing.len().min(incoming.len());
  if existing[..cmp] != incoming[..cmp] {
    return Err(tile_prefix_mismatch_err(format_tile_path("", level, index, incoming.len()).unwrap_or_default(), existing.len() == TILE_WIDTH));
  }
  Ok(())
}

fn coalesce_tile_batch<'a>(batch: &[TileWrite<'a>]) -> Result<Vec<TileWrite<'a>>, IntegrityError> {
  if batch.len() <= 1 {
    if let Some(t) = batch.first() {
      validate_tile_coords(t.level, t.hashes.len())?;
    }
    return Ok(batch.to_vec());
  }
  let mut coalesced: Vec<TileWrite<'a>> = Vec::with_capacity(batch.len());
  let mut seen: InlineMap<(u8, u64), usize, 16> = InlineMap::new();
  for &tile in batch {
    validate_tile_coords(tile.level, tile.hashes.len())?;
    if let Some(&pos) = seen.get(&(tile.level, tile.index)) {
      let existing = &mut coalesced[pos];
      check_tile_prefix_compatible(tile.level, tile.index, existing.hashes, tile.hashes)?;
      if tile.hashes.len() > existing.hashes.len() {
        *existing = tile;
      }
    } else {
      seen.insert((tile.level, tile.index), coalesced.len());
      coalesced.push(tile);
    }
  }
  Ok(coalesced)
}

fn build_complete_tile_tree(leaves: &[Blake3Hash]) -> Vec<Blake3Hash> {
  let mut tree = vec![Blake3Hash::ZERO; TILE_WIDTH];
  for (dst, pair) in tree[TILE_WIDTH / 2..].iter_mut().zip(leaves.as_chunks::<2>().0) {
    *dst = merkle_node_hash(&pair[0], &pair[1]);
  }
  for i in (1..TILE_WIDTH / 2).rev() {
    tree[i] = merkle_node_hash(&tree[2 * i], &tree[2 * i + 1]);
  }
  tree
}

#[derive(Debug, Clone)]
struct MemoryTile {
  hashes: Vec<Blake3Hash>,
  internal: Vec<Blake3Hash>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct MemoryLevels {
  levels: [FxHashMap<u64, MemoryTile>; TILE_LEVEL_COUNT],
  seq_counts: [u64; TILE_LEVEL_COUNT],
}

impl MemoryLevels {
  #[inline]
  pub(crate) fn push_leaf_hash(&mut self, mut cur: Blake3Hash) {
    for level in 0..TILE_LEVEL_COUNT {
      let pos = self.seq_counts[level];
      let tile = self.levels[level].entry(pos >> 8).or_insert_with(|| MemoryTile { hashes: Vec::with_capacity(TILE_WIDTH), internal: Vec::new() });
      tile.hashes.push(cur);
      self.seq_counts[level] = pos + 1;
      if tile.hashes.len() == TILE_WIDTH {
        tile.internal = build_complete_tile_tree(&tile.hashes);
        cur = tile.internal[1];
      } else {
        break;
      }
    }
  }
  #[inline]
  pub(crate) fn read_slice(&self, level: u8, index: u64, width: usize) -> Option<&[Blake3Hash]> {
    self.levels.get(usize::from(level))?.get(&index)?.hashes.get(..width)
  }
  #[inline]
  pub(crate) fn complete_subtree_hash(&self, level: u8, tile_idx: u64, off: usize, rem_h: u32, width: usize) -> Option<Blake3Hash> {
    let tile = self.levels.get(usize::from(level))?.get(&tile_idx)?;
    if tile.hashes.len() < width {
      return None;
    }
    if rem_h == 0 {
      return tile.hashes.get(off).copied();
    }
    if !tile.internal.is_empty() {
      return tile.internal.get((TILE_WIDTH >> rem_h) + (off >> rem_h)).copied();
    }
    tile.hashes.get(off..off + (1usize << rem_h)).map(merkle_complete_root)
  }
  fn write_tiles(&mut self, batch: &[TileWrite<'_>]) -> Result<(), IntegrityError> {
    let coalesced = coalesce_tile_batch(batch)?;
    for tile in &coalesced {
      if let Some(existing) = self.levels[usize::from(tile.level)].get(&tile.index) {
        check_tile_prefix_compatible(tile.level, tile.index, &existing.hashes, tile.hashes)?;
      }
    }
    for tile in coalesced {
      let map = &mut self.levels[usize::from(tile.level)];
      match map.get_mut(&tile.index) {
        Some(existing) if tile.hashes.len() <= existing.hashes.len() => {}
        Some(existing) => existing.hashes.extend_from_slice(&tile.hashes[existing.hashes.len()..]),
        None => {
          map.insert(tile.index, MemoryTile { hashes: tile.hashes.to_vec(), internal: Vec::new() });
        }
      }
    }
    Ok(())
  }
}

/// In-memory C2SP `tlog-tiles` store backed by sparse level-indexed maps for O(1) indexed access.
#[derive(Debug, Default)]
pub struct MemoryTileStore {
  inner: RwLock<MemoryLevels>,
}
impl Clone for MemoryTileStore {
  fn clone(&self) -> Self {
    Self { inner: RwLock::new(self.inner.read().unwrap_or_else(PoisonError::into_inner).clone()) }
  }
}
impl MemoryTileStore {
  pub fn new() -> Self {
    Self::default()
  }
}
impl MerkleTileStore for MemoryTileStore {
  fn read_tile(&self, level: u8, index: u64, width: usize) -> Result<Option<Vec<Blake3Hash>>, IntegrityError> {
    validate_tile_coords(level, width)?;
    Ok(self.inner.read().unwrap_or_else(PoisonError::into_inner).read_slice(level, index, width).map(<[Blake3Hash]>::to_vec))
  }
  fn write_tile(&self, level: u8, index: u64, hashes: &[Blake3Hash]) -> Result<(), IntegrityError> {
    self.write_tiles(&[TileWrite { level, index, hashes }])
  }
  fn write_tiles(&self, batch: &[TileWrite<'_>]) -> Result<(), IntegrityError> {
    self.inner.write().unwrap_or_else(PoisonError::into_inner).write_tiles(batch)
  }
}

#[cfg(not(target_arch = "wasm32"))]
mod posix {
  use cap_std::fs::Dir as CapDir;

  use super::*;
  use crate::fxhash::fx_mix;
  use crate::posix as store_posix;

  const STORE_KIND: &str = "tile";

  fn decode_tile_bytes(bytes: &[u8], expected_hashes: usize) -> Result<Vec<Blake3Hash>, IntegrityError> {
    let expected_bytes = expected_hashes * TILE_HASH_LEN;
    if bytes.len() != expected_bytes {
      return Err(IntegrityError::InvalidLength { kind: "merkle tile bytes", expected: expected_bytes, actual: bytes.len() });
    }
    Ok(bytes.as_chunks::<TILE_HASH_LEN>().0.iter().map(|&c| Blake3Hash::from_bytes(c)).collect())
  }

  fn parse_partial_width(name: &OsStr) -> Option<usize> {
    let s = name.to_str()?;
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes[0] == b'0' || !bytes.iter().all(u8::is_ascii_digit) {
      return None;
    }
    let w = s.parse::<usize>().ok()?;
    (w < TILE_WIDTH).then_some(w)
  }

  enum PosixWriteAction {
    NoOp { prune_width: usize },
    Write { target: PathBuf },
  }

  /// Durable POSIX filesystem C2SP `tlog-tiles` store with `cap-std` confinement,
  /// lock-free reads, striped writer locks, atomic partial updates, immutable 8,192-byte
  /// full tiles, and automatic non-recursive pruning of superseded partial tiles.
  #[derive(Debug)]
  pub struct PosixTileStore {
    root: PathBuf,
    root_dir: CapDir,
    prefix: String,
    stripes: store_posix::WriteLockStripes,
  }

  impl PosixTileStore {
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, IntegrityError> {
      Self::with_prefix(root, "")
    }
    pub fn with_prefix(root: impl Into<PathBuf>, prefix: impl Into<String>) -> Result<Self, IntegrityError> {
      let (root, prefix) = (root.into(), prefix.into());
      let rel = format_tile_path(&prefix, 0, 0, TILE_WIDTH)?;
      if !Path::new(&rel).components().all(|c| matches!(c, Component::Normal(_))) {
        return Err(IntegrityError::Serialization(format!("invalid tile path prefix: {prefix:?}")));
      }
      let root_dir = store_posix::open_root_dir(&root)?;
      Ok(Self { root, root_dir, prefix: prefix.trim_end_matches('/').to_owned(), stripes: store_posix::new_write_lock_stripes() })
    }
    pub fn root(&self) -> &Path {
      &self.root
    }
    pub fn prefix(&self) -> &str {
      &self.prefix
    }
    fn tile_rel_path(&self, level: u8, index: u64, width: usize) -> Result<PathBuf, IntegrityError> {
      let rel = format_tile_path(&self.prefix, level, index, width)?;
      let rel_path = Path::new(&rel);
      if !rel_path.components().all(|c| matches!(c, Component::Normal(_))) {
        return Err(IntegrityError::Serialization(format!("invalid tile path: {rel:?}")));
      }
      Ok(rel_path.to_path_buf())
    }
    pub fn tile_path(&self, level: u8, index: u64, width: usize) -> Result<PathBuf, IntegrityError> {
      Ok(self.root.join(self.tile_rel_path(level, index, width)?))
    }
    fn partial_rel_dir(&self, level: u8, index: u64) -> Result<PathBuf, IntegrityError> {
      let mut os = self.tile_rel_path(level, index, TILE_WIDTH)?.into_os_string();
      os.push(".p");
      Ok(PathBuf::from(os))
    }
    fn rel_io_err(&self, rel: &Path, err: std::io::Error) -> IntegrityError {
      store_posix::rel_io_err(&self.root, rel, err)
    }
    fn read_file_nofollow(&self, rel: &Path, max_bytes: usize) -> Result<Option<Vec<u8>>, IntegrityError> {
      store_posix::read_file_nofollow_bounded(&self.root, &self.root_dir, rel, max_bytes, "merkle tile bytes", STORE_KIND)
    }
    fn read_tile_file(&self, rel: &Path, expected_hashes: usize, truncate_to: usize) -> Result<Option<Vec<Blake3Hash>>, IntegrityError> {
      let max_bytes = expected_hashes.saturating_mul(TILE_HASH_LEN).min(FULL_TILE_BYTES);
      let Some(bytes) = self.read_file_nofollow(rel, max_bytes)? else { return Ok(None) };
      let mut hashes = decode_tile_bytes(&bytes, expected_hashes)?;
      if truncate_to < expected_hashes {
        hashes.truncate(truncate_to);
      }
      Ok(Some(hashes))
    }
    fn for_each_partial_entry(&self, pdir: &Path, mut f: impl FnMut(usize, &CapDir, &OsStr, PathBuf) -> Result<(), IntegrityError>) -> Result<(), IntegrityError> {
      let Some(pdir_cap) = store_posix::open_dir_nofollow(&self.root, &self.root_dir, pdir, STORE_KIND)? else {
        return Ok(());
      };
      let entries = match pdir_cap.entries() {
        Ok(it) => it,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(self.rel_io_err(pdir, e)),
      };
      for entry in entries {
        let entry = match entry {
          Ok(e) => e,
          Err(e) if e.kind() == ErrorKind::NotFound => continue,
          Err(e) => return Err(self.rel_io_err(pdir, e)),
        };
        let name = entry.file_name();
        if let Some(w) = parse_partial_width(&name) {
          let full_rel = pdir.join(&name);
          f(w, &pdir_cap, &name, full_rel)?;
        }
      }
      Ok(())
    }
    fn rollback_published(&self, published: &[PathBuf]) {
      for target in published.iter().rev() {
        let _ = store_posix::remove_file_nofollow(&self.root, &self.root_dir, target, STORE_KIND);
      }
    }
    fn stage_temp_file(&self, target_rel: &Path, bytes: &[u8]) -> Result<store_posix::StagedTemp, IntegrityError> {
      store_posix::stage_temp_file(&self.root, &self.root_dir, target_rel, bytes, STORE_KIND)
    }
    fn check_leaf_prefix(&self, parent_dir: &CapDir, full_rel: &Path, leaf: &OsStr, expected_w: usize, bytes: &[u8], is_full: bool) -> Result<bool, IntegrityError> {
      let max_bytes = expected_w.saturating_mul(TILE_HASH_LEN).min(FULL_TILE_BYTES);
      let Some(existing) = store_posix::read_leaf_nofollow_bounded(&self.root, parent_dir, full_rel, leaf, max_bytes, "merkle tile bytes")? else {
        return Ok(false);
      };
      if existing.len() != expected_w * TILE_HASH_LEN {
        return Err(IntegrityError::InvalidLength { kind: "merkle tile bytes", expected: expected_w * TILE_HASH_LEN, actual: existing.len() });
      }
      let cmp = existing.len().min(bytes.len());
      if existing[..cmp] != bytes[..cmp] {
        return Err(tile_prefix_mismatch_err(self.root.join(full_rel).display().to_string(), is_full));
      }
      Ok(true)
    }
    fn check_file_prefix(&self, rel: &Path, expected_w: usize, bytes: &[u8], is_full: bool) -> Result<bool, IntegrityError> {
      let (parent, leaf) = store_posix::split_parent_leaf(rel, STORE_KIND)?;
      let Some(parent_dir) = store_posix::open_dir_nofollow(&self.root, &self.root_dir, parent, STORE_KIND)? else {
        return Ok(false);
      };
      self.check_leaf_prefix(&parent_dir, rel, leaf, expected_w, bytes, is_full)
    }
    fn validate_write(&self, level: u8, index: u64, width: usize, bytes: &[u8]) -> Result<PosixWriteAction, IntegrityError> {
      if self.check_file_prefix(&self.tile_rel_path(level, index, TILE_WIDTH)?, TILE_WIDTH, bytes, true)? {
        return Ok(PosixWriteAction::NoOp { prune_width: TILE_WIDTH });
      }
      let mut widest_matching = 0usize;
      self.for_each_partial_entry(&self.partial_rel_dir(level, index)?, |w, pdir_cap, leaf, full_rel| {
        if self.check_leaf_prefix(pdir_cap, &full_rel, leaf, w, bytes, false)? && w >= width {
          widest_matching = widest_matching.max(w);
        }
        Ok(())
      })?;
      if widest_matching >= width {
        return Ok(PosixWriteAction::NoOp { prune_width: widest_matching });
      }
      Ok(PosixWriteAction::Write { target: self.tile_rel_path(level, index, width)? })
    }
    fn prune_superseded_partials(&self, level: u8, index: u64, width: usize) {
      let Ok(pdir) = self.partial_rel_dir(level, index) else { return };
      let Ok(Some(pdir_cap)) = store_posix::open_dir_nofollow(&self.root, &self.root_dir, &pdir, STORE_KIND) else {
        return;
      };
      if width == TILE_WIDTH {
        if let Ok(entries) = pdir_cap.entries() {
          for entry in entries.flatten() {
            let name = entry.file_name();
            if parse_partial_width(&name).is_some() || name.to_str().is_some_and(|s| s.starts_with(".tmp.")) {
              let _ = pdir_cap.remove_file(Path::new(&name));
            }
          }
        }
        drop(pdir_cap);
        if let Ok((gp, pdir_leaf)) = store_posix::split_parent_leaf(&pdir, STORE_KIND)
          && let Ok(Some(gp_cap)) = store_posix::open_dir_nofollow(&self.root, &self.root_dir, gp, STORE_KIND)
        {
          let _ = gp_cap.remove_dir(Path::new(pdir_leaf));
        }
        return;
      }
      if let Ok(entries) = pdir_cap.entries() {
        for entry in entries.flatten() {
          let name = entry.file_name();
          if let Some(w) = parse_partial_width(&name)
            && w < width
          {
            let _ = pdir_cap.remove_file(Path::new(&name));
          }
        }
      }
    }
  }

  impl MerkleTileStore for PosixTileStore {
    fn read_tile(&self, level: u8, index: u64, width: usize) -> Result<Option<Vec<Blake3Hash>>, IntegrityError> {
      validate_tile_coords(level, width)?;
      let full_rel = self.tile_rel_path(level, index, TILE_WIDTH)?;
      if width == TILE_WIDTH {
        return self.read_tile_file(&full_rel, TILE_WIDTH, width);
      }
      let (exact_rel, pdir) = (self.tile_rel_path(level, index, width)?, self.partial_rel_dir(level, index)?);
      let mut retried_empty = false;
      for _ in 0..8 {
        if let Some(full) = self.read_tile_file(&full_rel, TILE_WIDTH, width)? {
          return Ok(Some(full));
        }
        if let Some(exact) = self.read_tile_file(&exact_rel, width, width)? {
          return Ok(Some(exact));
        }
        let mut widest: Option<(usize, PathBuf)> = None;
        self.for_each_partial_entry(&pdir, |w, _, _, p| {
          if w > width && widest.as_ref().is_none_or(|(best, _)| w > *best) {
            widest = Some((w, p));
          }
          Ok(())
        })?;
        if let Some((w, wider_rel)) = widest {
          if let Some(hashes) = self.read_tile_file(&wider_rel, w, width)? {
            return Ok(Some(hashes));
          }
          continue;
        }
        if !core::mem::replace(&mut retried_empty, true) {
          continue;
        }
        return Ok(None);
      }
      self.read_tile_file(&full_rel, TILE_WIDTH, width)
    }

    fn write_tile(&self, level: u8, index: u64, hashes: &[Blake3Hash]) -> Result<(), IntegrityError> {
      self.write_tiles(&[TileWrite { level, index, hashes }])
    }

    fn write_tiles(&self, batch: &[TileWrite<'_>]) -> Result<(), IntegrityError> {
      let mut coalesced = coalesce_tile_batch(batch)?;
      if coalesced.is_empty() {
        return Ok(());
      }
      coalesced.sort_by(|a, b| b.level.cmp(&a.level).then_with(|| (a.hashes.len() == TILE_WIDTH).cmp(&(b.hashes.len() == TILE_WIDTH))));

      // Stage and fsync temp files outside the stripe locks; each StagedTemp cleans itself up on drop.
      struct PreparedTile {
        level: u8,
        index: u64,
        width: usize,
        bytes: Vec<u8>,
        staged: Option<store_posix::StagedTemp>,
      }
      let mut prepared = Vec::with_capacity(coalesced.len());
      for tile in coalesced {
        let width = tile.hashes.len();
        let mut bytes = Vec::with_capacity(width * TILE_HASH_LEN);
        tile.hashes.iter().for_each(|h| bytes.extend_from_slice(h.as_bytes()));
        let staged = match self.validate_write(tile.level, tile.index, width, &bytes)? {
          PosixWriteAction::NoOp { .. } => None,
          PosixWriteAction::Write { target } => Some(self.stage_temp_file(&target, &bytes)?),
        };
        prepared.push(PreparedTile { level: tile.level, index: tile.index, width, bytes, staged });
      }

      // Acquire stripe locks in strictly ascending order to prevent deadlocks.
      let mut stripe_ids: Vec<usize> = prepared.iter().map(|t| store_posix::stripe_index(fx_mix(u64::from(t.level), t.index))).collect();
      stripe_ids.sort_unstable();
      stripe_ids.dedup();
      let _guards: Vec<_> = stripe_ids.iter().map(|&s| self.stripes[s].lock().unwrap_or_else(PoisonError::into_inner)).collect();

      let mut to_publish: Vec<(store_posix::StagedTemp, PathBuf)> = Vec::with_capacity(prepared.len());
      let mut prunes: Vec<(u8, u64, usize)> = Vec::with_capacity(prepared.len());
      for tile in prepared {
        match self.validate_write(tile.level, tile.index, tile.width, &tile.bytes)? {
          PosixWriteAction::NoOp { prune_width } => {
            // `tile.staged` drops here and unlinks its temp file automatically.
            prunes.push((tile.level, tile.index, prune_width));
          }
          PosixWriteAction::Write { target } => {
            let staged = match tile.staged {
              Some(s) => s,
              None => self.stage_temp_file(&target, &tile.bytes)?,
            };
            to_publish.push((staged, target));
            prunes.push((tile.level, tile.index, tile.width));
          }
        }
      }

      let mut published: Vec<PathBuf> = Vec::with_capacity(to_publish.len());
      let mut synced_dirs: HashSet<PathBuf> = HashSet::with_capacity(to_publish.len());
      for (staged, target) in to_publish {
        let publish_res = (|| -> Result<(), IntegrityError> {
          let (parent_rel, target_leaf) = store_posix::split_parent_leaf(&target, STORE_KIND)?;
          let target_parent = store_posix::ensure_dir_nofollow(&self.root, &self.root_dir, parent_rel, STORE_KIND)?;
          staged.publish_to(&self.root, &target_parent, &target, target_leaf, STORE_KIND)
        })();
        if let Err(err) = publish_res {
          self.rollback_published(&published);
          return Err(err);
        }
        synced_dirs.insert(target.parent().unwrap_or_else(|| Path::new("")).to_path_buf());
        published.push(target);
      }
      for dir in &synced_dirs {
        if let Err(err) = store_posix::sync_dir(&self.root, &self.root_dir, dir, STORE_KIND) {
          self.rollback_published(&published);
          return Err(err);
        }
      }
      prunes.into_iter().for_each(|(l, i, w)| self.prune_superseded_partials(l, i, w));
      Ok(())
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub use posix::PosixTileStore;

pub(crate) struct ProofTileCache {
  levels: [Option<(u64, Vec<Blake3Hash>)>; TILE_LEVEL_COUNT],
}
impl ProofTileCache {
  #[inline]
  pub(crate) const fn new() -> Self {
    Self { levels: [const { None }; TILE_LEVEL_COUNT] }
  }
}

#[inline]
pub(crate) fn tile_coords(tree_size: u64, lo: u64, height: u32) -> Option<(u8, u64, usize, usize, usize)> {
  let level = (height / 8) as u8;
  if level > MAX_TILE_LEVEL {
    return None;
  }
  let (count, shift) = (1usize << (height % 8), 8 * u32::from(level));
  let global_idx = lo >> shift;
  let (tile_idx, off, level_total) = (global_idx >> 8, (global_idx & 0xFF) as usize, tree_size >> shift);
  let tile_start = tile_idx << 8;
  if tile_start >= level_total {
    return None;
  }
  let width = (level_total - tile_start).min(TILE_WIDTH as u64) as usize;
  (off + count <= width).then_some((level, tile_idx, off, count, width))
}

#[inline]
pub(crate) fn tile_complete_subtree_hash<S: MerkleTileStore + ?Sized>(store: &S, tree_size: u64, lo: u64, height: u32, cache: &mut ProofTileCache) -> Result<Option<Blake3Hash>, IntegrityError> {
  let Some((level, tile_idx, off, count, width)) = tile_coords(tree_size, lo, height) else {
    return Ok(None);
  };
  let slot = &mut cache.levels[usize::from(level)];
  if let Some((cidx, ref chashes)) = *slot
    && cidx == tile_idx
    && chashes.len() >= off + count
  {
    return Ok(Some(merkle_complete_root(&chashes[off..off + count])));
  }
  let Some(hashes) = store.read_tile(level, tile_idx, width)? else {
    return Ok(None);
  };
  let Some(slice) = hashes.get(off..off + count) else {
    return Ok(None);
  };
  let root = merkle_complete_root(slice);
  *slot = Some((tile_idx, hashes));
  Ok(Some(root))
}

pub(crate) fn tile_subtree_hash_with<F>(mut pos: u64, hi: u64, mut complete: F) -> Result<Option<Blake3Hash>, IntegrityError>
where
  F: FnMut(u64, u32) -> Result<Option<Blake3Hash>, IntegrityError>,
{
  let (mut peaks, mut count) = ([Blake3Hash::ZERO; 64], 0usize);
  while pos < hi {
    let h = 63 - (hi - pos).leading_zeros();
    let span = 1u64 << h;
    if (pos & (span - 1)) != 0 {
      return Ok(None);
    }
    let Some(peak) = complete(pos, h)? else { return Ok(None) };
    peaks[count] = peak;
    count += 1;
    pos += span;
  }
  if count == 0 {
    return Ok(None);
  }
  let mut acc = peaks[count - 1];
  for i in (0..count - 1).rev() {
    acc = merkle_node_hash(&peaks[i], &acc);
  }
  Ok(Some(acc))
}

pub(crate) fn build_inclusion_path_with<F>(target: u64, lo: u64, hi: u64, out: &mut Vec<Blake3Hash>, subtree: &mut F) -> Result<Option<()>, IntegrityError>
where
  F: FnMut(u64, u64) -> Result<Option<Blake3Hash>, IntegrityError>,
{
  if hi - lo <= 1 {
    return Ok(Some(()));
  }
  let mid = lo + largest_power_of_two_less_than(hi - lo);
  let ((sub_lo, sub_hi), (sib_lo, sib_hi)) = if target < mid { ((lo, mid), (mid, hi)) } else { ((mid, hi), (lo, mid)) };
  if build_inclusion_path_with(target, sub_lo, sub_hi, out, subtree)?.is_none() {
    return Ok(None);
  }
  let Some(h) = subtree(sib_lo, sib_hi)? else { return Ok(None) };
  out.push(h);
  Ok(Some(()))
}

pub(crate) fn build_consistency_subproof_with<F>(m: u64, lo: u64, hi: u64, complete: bool, out: &mut Vec<Blake3Hash>, subtree: &mut F) -> Result<Option<()>, IntegrityError>
where
  F: FnMut(u64, u64) -> Result<Option<Blake3Hash>, IntegrityError>,
{
  let n = hi - lo;
  if m == n {
    if !complete {
      let Some(h) = subtree(lo, hi)? else { return Ok(None) };
      out.push(h);
    }
    return Ok(Some(()));
  }
  let k = largest_power_of_two_less_than(n);
  let mid = lo + k;
  let (next_m, (sub_lo, sub_hi), next_complete, (sib_lo, sib_hi)) = if m <= k { (m, (lo, mid), complete, (mid, hi)) } else { (m - k, (mid, hi), false, (lo, mid)) };
  if build_consistency_subproof_with(next_m, sub_lo, sub_hi, next_complete, out, subtree)?.is_none() {
    return Ok(None);
  }
  let Some(h) = subtree(sib_lo, sib_hi)? else { return Ok(None) };
  out.push(h);
  Ok(Some(()))
}

pub fn tile_merkle_root<S: MerkleTileStore + ?Sized>(store: &S, tree_size: u64) -> Result<Blake3Hash, IntegrityError> {
  if tree_size == 0 {
    return Ok(merkle_empty_root());
  }
  let mut cache = ProofTileCache::new();
  tile_subtree_hash_with(0, tree_size, |lo, h| tile_complete_subtree_hash(store, tree_size, lo, h, &mut cache))?.ok_or(IntegrityError::SequenceMismatch { index: 0, expected: tree_size, actual: 0 })
}

pub fn tile_inclusion_proof<S: MerkleTileStore + ?Sized>(store: &S, tree_size: u64, leaf_index: u64) -> Result<MerkleInclusionProof, IntegrityError> {
  if tree_size == 0 || leaf_index >= tree_size {
    return Err(IntegrityError::SequenceMismatch { index: 0, expected: tree_size, actual: leaf_index });
  }
  let (mut cache, mut hashes) = (ProofTileCache::new(), Vec::new());
  if tile_complete_subtree_hash(store, tree_size, leaf_index, 0, &mut cache)?.is_none() {
    return Err(IntegrityError::SequenceMismatch { index: 0, expected: leaf_index, actual: 0 });
  }
  let mut subtree = |lo: u64, hi: u64| tile_subtree_hash_with(lo, hi, |p, h| tile_complete_subtree_hash(store, tree_size, p, h, &mut cache));
  build_inclusion_path_with(leaf_index, 0, tree_size, &mut hashes, &mut subtree)?.ok_or(IntegrityError::SequenceMismatch { index: 0, expected: leaf_index, actual: 0 })?;
  Ok(MerkleInclusionProof { leaf_index, tree_size, hashes })
}

pub fn tile_consistency_proof<S: MerkleTileStore + ?Sized>(store: &S, old_size: u64, new_size: u64) -> Result<MerkleConsistencyProof, IntegrityError> {
  if old_size > new_size {
    return Err(IntegrityError::SequenceMismatch { index: 0, expected: old_size, actual: new_size });
  }
  if old_size == 0 || old_size == new_size {
    return Ok(MerkleConsistencyProof { old_size, new_size, hashes: Vec::new() });
  }
  let (mut cache, mut hashes) = (ProofTileCache::new(), Vec::new());
  let mut subtree = |lo: u64, hi: u64| tile_subtree_hash_with(lo, hi, |p, h| tile_complete_subtree_hash(store, new_size, p, h, &mut cache));
  build_consistency_subproof_with(old_size, 0, new_size, true, &mut hashes, &mut subtree)?.ok_or(IntegrityError::SequenceMismatch { index: 0, expected: old_size, actual: 0 })?;
  Ok(MerkleConsistencyProof { old_size, new_size, hashes })
}
