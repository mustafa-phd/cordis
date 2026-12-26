//! C2SP `tlog-tiles` height-8 Merkle tile storage (`MemoryTileStore` and `PosixTileStore`).

use std::collections::HashMap;
use std::fmt::Write as _;
#[cfg(not(target_arch = "wasm32"))]
use std::fs;
#[cfg(not(target_arch = "wasm32"))]
use std::io::{ErrorKind, Write as _};
#[cfg(not(target_arch = "wasm32"))]
use std::path::{Component, Path, PathBuf};
use std::sync::RwLock;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::IntegrityError;
use crate::hash::{BLAKE3_HASH_LEN, Blake3Hash};
use crate::merkle::merkle_node_hash;

/// Height of each C2SP `tlog-tiles` Merkle tile (256 hashes per full tile).
pub const TILE_HEIGHT: u8 = 8;
/// Number of hashes in a full height-8 C2SP `tlog-tiles` tile (`2^8 = 256`).
pub const TILE_WIDTH: usize = 1 << TILE_HEIGHT;
/// Byte size of a single BLAKE3 hash entry in a tile (`32` bytes).
pub const TILE_HASH_LEN: usize = BLAKE3_HASH_LEN;
/// Byte size of a full height-8 C2SP `tlog-tiles` tile (`256 * 32 = 8,192` bytes).
pub const FULL_TILE_BYTES: usize = TILE_WIDTH * TILE_HASH_LEN;
/// Maximum tile level required to address a 64-bit leaf space (`256^8 = 2^64`).
pub const MAX_TILE_LEVEL: u8 = 7;

#[inline]
pub(crate) fn validate_tile_coords(level: u8, width: usize) -> Result<(), IntegrityError> {
  if level > MAX_TILE_LEVEL {
    return Err(IntegrityError::LimitExceeded { kind: "merkle tile level", limit: MAX_TILE_LEVEL as usize, actual: level as usize });
  }
  if width == 0 || width > TILE_WIDTH {
    return Err(IntegrityError::InvalidLength { kind: "merkle tile width", expected: TILE_WIDTH, actual: width });
  }
  Ok(())
}

/// Formats a C2SP `tlog-tiles` tile index using base-1000 `xNNN` path chunking without regex.
///
/// Examples: `0` -> `"000"`, `42` -> `"042"`, `1000` -> `"x001/000"`, `1_234_567` -> `"x001/x234/567"`.
pub fn format_tile_index(index: u64) -> String {
  let mut groups = [0u16; 7];
  let mut count = 0usize;
  let mut rem = index;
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
    if i > 0 {
      let _ = write!(out, "x{:03}/", groups[i]);
    } else {
      let _ = write!(out, "{:03}", groups[i]);
    }
  }
  out
}

/// Formats a C2SP `tlog-tiles` path `<prefix>/tile/<L>/<N>[.p/<W>]` (or `tile/<L>/<N>[.p/<W>]`
/// when `prefix` is empty) using base-1000 `xNNN` path chunking without regex.
pub fn format_tile_path(prefix: &str, level: u8, index: u64, width: usize) -> Result<String, IntegrityError> {
  validate_tile_coords(level, width)?;
  let trimmed = prefix.trim_end_matches('/');
  if prefix.starts_with('/') || (!trimmed.is_empty() && (trimmed.bytes().any(|b| matches!(b, b'\\' | b':' | 0)) || trimmed.split('/').any(|seg| seg.is_empty() || seg == "." || seg == ".."))) {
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
  let mut buf = [Blake3Hash::ZERO; TILE_WIDTH / 2];
  let mut n = hashes.len() / 2;
  for (dst, pair) in buf[..n].iter_mut().zip(hashes.as_chunks::<2>().0) {
    *dst = merkle_node_hash(&pair[0], &pair[1]);
  }
  while n > 1 {
    let half = n / 2;
    for i in 0..half {
      buf[i] = merkle_node_hash(&buf[2 * i], &buf[2 * i + 1]);
    }
    n = half;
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
  /// Reads the tile at `(level, index)` expecting `width` hashes (`1..=TILE_WIDTH`),
  /// returning `Ok(None)` if the tile is not present.
  fn read_tile(&self, level: u8, index: u64, width: usize) -> Result<Option<Vec<Blake3Hash>>, IntegrityError>;

  /// Writes the tile at `(level, index)` containing `hashes` (`1..=TILE_WIDTH`).
  fn write_tile(&self, level: u8, index: u64, hashes: &[Blake3Hash]) -> Result<(), IntegrityError>;

  /// Writes a batch of tiles. Implementations should validate all tiles upfront and commit
  /// parent tiles before full child tiles so higher-level failures do not strand full child tiles.
  fn write_tiles(&self, batch: &[TileWrite<'_>]) -> Result<(), IntegrityError> {
    for tile in batch {
      self.write_tile(tile.level, tile.index, tile.hashes)?;
    }
    Ok(())
  }
}

const TILE_LEVEL_COUNT: usize = (MAX_TILE_LEVEL as usize) + 1;

fn immutability_err(level: u8, index: u64, width: usize, existing_is_full: bool) -> IntegrityError {
  let message = if existing_is_full { "cannot overwrite immutable full Merkle tile with differing content" } else { "cannot overwrite existing Merkle tile prefix with differing content" };
  IntegrityError::Io { path: format_tile_path("", level, index, width).unwrap_or_default(), message: message.into() }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct MemoryLevels {
  levels: [HashMap<u64, Vec<Blake3Hash>>; TILE_LEVEL_COUNT],
  seq_counts: [u64; TILE_LEVEL_COUNT],
}

impl MemoryLevels {
  #[inline]
  pub(crate) fn push_leaf_hash(&mut self, mut cur: Blake3Hash) {
    for level in 0..TILE_LEVEL_COUNT {
      let pos = self.seq_counts[level];
      let tile_idx = pos >> 8;
      let tile = self.levels[level].entry(tile_idx).or_insert_with(|| Vec::with_capacity(TILE_WIDTH));
      tile.push(cur);
      self.seq_counts[level] = pos + 1;
      if tile.len() == TILE_WIDTH {
        cur = merkle_complete_root(tile);
      } else {
        break;
      }
    }
  }

  #[inline]
  pub(crate) fn read_slice(&self, level: u8, index: u64, width: usize) -> Option<&[Blake3Hash]> {
    let tile = self.levels.get(usize::from(level))?.get(&index)?;
    tile.get(..width)
  }

  pub(crate) fn read_tile(&self, level: u8, index: u64, width: usize) -> Result<Option<Vec<Blake3Hash>>, IntegrityError> {
    validate_tile_coords(level, width)?;
    Ok(self.read_slice(level, index, width).map(<[Blake3Hash]>::to_vec))
  }

  fn validate_write(&self, level: u8, index: u64, hashes: &[Blake3Hash]) -> Result<(), IntegrityError> {
    validate_tile_coords(level, hashes.len())?;
    let Some(existing) = self.levels[usize::from(level)].get(&index) else {
      return Ok(());
    };
    let cmp = existing.len().min(hashes.len());
    if existing[..cmp] != hashes[..cmp] {
      return Err(immutability_err(level, index, hashes.len(), existing.len() == TILE_WIDTH));
    }
    Ok(())
  }

  pub(crate) fn write_tiles(&mut self, batch: &[TileWrite<'_>]) -> Result<(), IntegrityError> {
    for (i, tile) in batch.iter().enumerate() {
      self.validate_write(tile.level, tile.index, tile.hashes)?;
      for prev in &batch[..i] {
        if prev.level == tile.level && prev.index == tile.index {
          let cmp = prev.hashes.len().min(tile.hashes.len());
          if prev.hashes[..cmp] != tile.hashes[..cmp] {
            return Err(immutability_err(tile.level, tile.index, tile.hashes.len(), prev.hashes.len() == TILE_WIDTH));
          }
        }
      }
    }
    for tile in batch {
      let map = &mut self.levels[usize::from(tile.level)];
      match map.get_mut(&tile.index) {
        Some(existing) if tile.hashes.len() <= existing.len() => {}
        Some(existing) => {
          existing.extend_from_slice(&tile.hashes[existing.len()..]);
        }
        None => {
          map.insert(tile.index, tile.hashes.to_vec());
        }
      }
    }
    Ok(())
  }

  pub(crate) fn write_tile(&mut self, level: u8, index: u64, hashes: &[Blake3Hash]) -> Result<(), IntegrityError> {
    self.write_tiles(&[TileWrite { level, index, hashes }])
  }
}

/// In-memory C2SP `tlog-tiles` store backed by sparse level-indexed maps for O(1) indexed access.
#[derive(Debug, Default)]
pub struct MemoryTileStore {
  inner: RwLock<MemoryLevels>,
}

impl Clone for MemoryTileStore {
  fn clone(&self) -> Self {
    let guard = self.inner.read().unwrap_or_else(std::sync::PoisonError::into_inner);
    Self { inner: RwLock::new(guard.clone()) }
  }
}

impl MemoryTileStore {
  pub fn new() -> Self {
    Self::default()
  }
}

impl MerkleTileStore for MemoryTileStore {
  fn read_tile(&self, level: u8, index: u64, width: usize) -> Result<Option<Vec<Blake3Hash>>, IntegrityError> {
    let guard = self.inner.read().unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.read_tile(level, index, width)
  }

  fn write_tile(&self, level: u8, index: u64, hashes: &[Blake3Hash]) -> Result<(), IntegrityError> {
    let mut guard = self.inner.write().unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.write_tile(level, index, hashes)
  }

  fn write_tiles(&self, batch: &[TileWrite<'_>]) -> Result<(), IntegrityError> {
    let mut guard = self.inner.write().unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.write_tiles(batch)
  }
}

#[cfg(not(target_arch = "wasm32"))]
fn io_err(path: &Path, err: std::io::Error) -> IntegrityError {
  IntegrityError::Io { path: path.display().to_string(), message: err.to_string() }
}

#[cfg(not(target_arch = "wasm32"))]
fn decode_tile_bytes(bytes: &[u8], expected_hashes: usize) -> Result<Vec<Blake3Hash>, IntegrityError> {
  let expected_bytes = expected_hashes * TILE_HASH_LEN;
  if bytes.len() != expected_bytes {
    return Err(IntegrityError::InvalidLength { kind: "merkle tile bytes", expected: expected_bytes, actual: bytes.len() });
  }
  let mut out = Vec::with_capacity(expected_hashes);
  for &chunk in bytes.as_chunks::<TILE_HASH_LEN>().0 {
    out.push(Blake3Hash::from_bytes(chunk));
  }
  Ok(out)
}

#[cfg(not(target_arch = "wasm32"))]
fn encode_tile_bytes(hashes: &[Blake3Hash]) -> Vec<u8> {
  let mut out = Vec::with_capacity(hashes.len() * TILE_HASH_LEN);
  for h in hashes {
    out.extend_from_slice(h.as_bytes());
  }
  out
}

/// Durable POSIX filesystem C2SP `tlog-tiles` store with atomic partial updates,
/// immutable 8,192-byte full tiles, and automatic pruning of superseded partial tiles.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug)]
pub struct PosixTileStore {
  root: PathBuf,
  prefix: String,
  temp_seq: AtomicU64,
  lock: RwLock<()>,
}

#[cfg(not(target_arch = "wasm32"))]
impl PosixTileStore {
  /// Opens or creates a [`PosixTileStore`] rooted at `root` with an empty path prefix.
  pub fn new(root: impl Into<PathBuf>) -> Result<Self, IntegrityError> {
    Self::with_prefix(root, "")
  }

  /// Opens or creates a [`PosixTileStore`] rooted at `root` under C2SP path `prefix`.
  pub fn with_prefix(root: impl Into<PathBuf>, prefix: impl Into<String>) -> Result<Self, IntegrityError> {
    let root = root.into();
    let prefix = prefix.into();
    let rel = format_tile_path(&prefix, 0, 0, TILE_WIDTH)?;
    if !Path::new(&rel).components().all(|c| matches!(c, Component::Normal(_))) {
      return Err(IntegrityError::Serialization(format!("invalid tile path prefix: {prefix:?}")));
    }
    fs::create_dir_all(&root).map_err(|e| io_err(&root, e))?;
    Ok(Self { root, prefix: prefix.trim_end_matches('/').to_owned(), temp_seq: AtomicU64::new(0), lock: RwLock::new(()) })
  }

  pub fn root(&self) -> &Path {
    &self.root
  }

  pub fn prefix(&self) -> &str {
    &self.prefix
  }

  /// Resolves the filesystem path for tile `(level, index)` with `width` (`1..=256`).
  pub fn tile_path(&self, level: u8, index: u64, width: usize) -> Result<PathBuf, IntegrityError> {
    let rel = format_tile_path(&self.prefix, level, index, width)?;
    let rel_path = Path::new(&rel);
    if !rel_path.components().all(|c| matches!(c, Component::Normal(_))) {
      return Err(IntegrityError::Serialization(format!("invalid tile path: {rel:?}")));
    }
    Ok(self.root.join(rel_path))
  }

  fn partial_dir(&self, level: u8, index: u64) -> Result<PathBuf, IntegrityError> {
    let full = self.tile_path(level, index, TILE_WIDTH)?;
    let mut os = full.into_os_string();
    os.push(".p");
    Ok(PathBuf::from(os))
  }

  fn stage_temp_file(&self, target: &Path, bytes: &[u8]) -> Result<PathBuf, IntegrityError> {
    let parent = target.parent().unwrap_or(&self.root);
    fs::create_dir_all(parent).map_err(|e| io_err(parent, e))?;
    let seq = self.temp_seq.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".tmp.{}.{seq}", std::process::id()));
    let write_res = (|| -> std::io::Result<()> {
      let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
      file.write_all(bytes)?;
      file.sync_all()?;
      Ok(())
    })();
    if let Err(err) = write_res {
      let _ = fs::remove_file(&tmp);
      return Err(io_err(&tmp, err));
    }
    Ok(tmp)
  }

  fn validate_write_locked(&self, level: u8, index: u64, width: usize, bytes: &[u8]) -> Result<PosixWriteAction, IntegrityError> {
    let full_path = self.tile_path(level, index, TILE_WIDTH)?;
    match fs::read(&full_path) {
      Ok(existing) => {
        if existing.len() != FULL_TILE_BYTES {
          return Err(IntegrityError::InvalidLength { kind: "merkle tile bytes", expected: FULL_TILE_BYTES, actual: existing.len() });
        }
        if existing[..bytes.len()] != *bytes {
          return Err(IntegrityError::Io { path: full_path.display().to_string(), message: "cannot overwrite immutable full Merkle tile with differing content".into() });
        }
        return Ok(PosixWriteAction::NoOp { prune_width: TILE_WIDTH });
      }
      Err(e) if e.kind() == ErrorKind::NotFound => {}
      Err(e) => return Err(io_err(&full_path, e)),
    }

    let pdir = self.partial_dir(level, index)?;
    let mut widest_matching = 0usize;
    match fs::read_dir(&pdir) {
      Ok(entries) => {
        for entry in entries {
          let entry = entry.map_err(|e| io_err(&pdir, e))?;
          let name = entry.file_name();
          let Some(s) = name.to_str() else { continue };
          let Ok(w) = s.parse::<usize>() else { continue };
          if w == 0 || w >= TILE_WIDTH {
            continue;
          }
          let p = entry.path();
          let existing = match fs::read(&p) {
            Ok(b) => b,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(io_err(&p, e)),
          };
          let expected_len = w * TILE_HASH_LEN;
          if existing.len() != expected_len {
            return Err(IntegrityError::InvalidLength { kind: "merkle tile bytes", expected: expected_len, actual: existing.len() });
          }
          let cmp = existing.len().min(bytes.len());
          if existing[..cmp] != bytes[..cmp] {
            return Err(IntegrityError::Io { path: p.display().to_string(), message: "cannot overwrite existing Merkle tile prefix with differing content".into() });
          }
          if w >= width {
            widest_matching = widest_matching.max(w);
          }
        }
      }
      Err(e) if e.kind() == ErrorKind::NotFound => {}
      Err(e) => return Err(io_err(&pdir, e)),
    }

    if widest_matching >= width {
      return Ok(PosixWriteAction::NoOp { prune_width: widest_matching });
    }
    Ok(PosixWriteAction::Write { target: self.tile_path(level, index, width)? })
  }

  fn prune_superseded_partials(&self, level: u8, index: u64, width: usize) -> Result<(), IntegrityError> {
    let pdir = self.partial_dir(level, index)?;
    if width == TILE_WIDTH {
      match fs::remove_dir_all(&pdir) {
        Ok(()) => return Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(io_err(&pdir, e)),
      }
    }
    let entries = match fs::read_dir(&pdir) {
      Ok(it) => it,
      Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
      Err(e) => return Err(io_err(&pdir, e)),
    };
    for entry in entries {
      let entry = entry.map_err(|e| io_err(&pdir, e))?;
      let name = entry.file_name();
      if let Some(s) = name.to_str()
        && let Ok(w) = s.parse::<usize>()
        && w < width
      {
        let p = entry.path();
        if let Err(e) = fs::remove_file(&p)
          && e.kind() != ErrorKind::NotFound
        {
          return Err(io_err(&p, e));
        }
      }
    }
    Ok(())
  }
}

#[cfg(not(target_arch = "wasm32"))]
enum PosixWriteAction {
  NoOp { prune_width: usize },
  Write { target: PathBuf },
}

#[cfg(not(target_arch = "wasm32"))]
impl MerkleTileStore for PosixTileStore {
  fn read_tile(&self, level: u8, index: u64, width: usize) -> Result<Option<Vec<Blake3Hash>>, IntegrityError> {
    validate_tile_coords(level, width)?;
    let _guard = self.lock.read().unwrap_or_else(std::sync::PoisonError::into_inner);
    let full_path = self.tile_path(level, index, TILE_WIDTH)?;
    let exact_path = if width < TILE_WIDTH { Some(self.tile_path(level, index, width)?) } else { None };
    let pdir = if width < TILE_WIDTH { Some(self.partial_dir(level, index)?) } else { None };

    for attempt in 0..2 {
      match fs::read(&full_path) {
        Ok(bytes) => {
          let mut full = decode_tile_bytes(&bytes, TILE_WIDTH)?;
          if width < TILE_WIDTH {
            full.truncate(width);
          }
          return Ok(Some(full));
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(io_err(&full_path, e)),
      }
      if width == TILE_WIDTH {
        return Ok(None);
      }
      if let Some(ref path) = exact_path {
        match fs::read(path) {
          Ok(bytes) => return decode_tile_bytes(&bytes, width).map(Some),
          Err(e) if e.kind() == ErrorKind::NotFound => {}
          Err(e) => return Err(io_err(path, e)),
        }
      }
      let Some(ref pdir) = pdir else {
        return Ok(None);
      };
      let entries = match fs::read_dir(pdir) {
        Ok(it) => it,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_err(pdir, e)),
      };
      let mut widest: Option<(usize, PathBuf)> = None;
      for entry in entries {
        let entry = match entry {
          Ok(e) => e,
          Err(e) if e.kind() == ErrorKind::NotFound => continue,
          Err(e) => return Err(io_err(pdir, e)),
        };
        let name = entry.file_name();
        if let Some(s) = name.to_str()
          && let Ok(w) = s.parse::<usize>()
          && w > width
          && w < TILE_WIDTH
          && widest.as_ref().is_none_or(|(best, _)| w > *best)
        {
          widest = Some((w, entry.path()));
        }
      }
      if let Some((w, wider_path)) = widest {
        match fs::read(&wider_path) {
          Ok(bytes) => {
            let mut hashes = decode_tile_bytes(&bytes, w)?;
            hashes.truncate(width);
            return Ok(Some(hashes));
          }
          Err(e) if e.kind() == ErrorKind::NotFound => {
            if attempt == 0 {
              continue;
            }
          }
          Err(e) => return Err(io_err(&wider_path, e)),
        }
      }
      return Ok(None);
    }
    Ok(None)
  }

  fn write_tile(&self, level: u8, index: u64, hashes: &[Blake3Hash]) -> Result<(), IntegrityError> {
    self.write_tiles(&[TileWrite { level, index, hashes }])
  }

  fn write_tiles(&self, batch: &[TileWrite<'_>]) -> Result<(), IntegrityError> {
    if batch.is_empty() {
      return Ok(());
    }
    let mut coalesced: Vec<TileWrite<'_>> = Vec::with_capacity(batch.len());
    for &tile in batch {
      validate_tile_coords(tile.level, tile.hashes.len())?;
      if let Some(existing) = coalesced.iter_mut().find(|t| t.level == tile.level && t.index == tile.index) {
        let cmp = existing.hashes.len().min(tile.hashes.len());
        if existing.hashes[..cmp] != tile.hashes[..cmp] {
          return Err(immutability_err(tile.level, tile.index, tile.hashes.len(), existing.hashes.len() == TILE_WIDTH));
        }
        if tile.hashes.len() > existing.hashes.len() {
          *existing = tile;
        }
      } else {
        coalesced.push(tile);
      }
    }
    // Commit parent tiles (higher level) before full child tiles.
    coalesced.sort_by(|a, b| b.level.cmp(&a.level).then_with(|| (a.hashes.len() == TILE_WIDTH).cmp(&(b.hashes.len() == TILE_WIDTH))));

    let _guard = self.lock.write().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut planned: Vec<(u8, u64, usize, PathBuf, Vec<u8>)> = Vec::with_capacity(coalesced.len());
    let mut prunes: Vec<(u8, u64, usize)> = Vec::with_capacity(coalesced.len());
    for tile in coalesced {
      let width = tile.hashes.len();
      let bytes = encode_tile_bytes(tile.hashes);
      match self.validate_write_locked(tile.level, tile.index, width, &bytes)? {
        PosixWriteAction::NoOp { prune_width } => prunes.push((tile.level, tile.index, prune_width)),
        PosixWriteAction::Write { target } => {
          planned.push((tile.level, tile.index, width, target, bytes));
          prunes.push((tile.level, tile.index, width));
        }
      }
    }

    let mut staged: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(planned.len());
    for (_, _, _, target, bytes) in &planned {
      match self.stage_temp_file(target, bytes) {
        Ok(tmp) => staged.push((tmp, target.clone())),
        Err(err) => {
          for (tmp, _) in &staged {
            let _ = fs::remove_file(tmp);
          }
          return Err(err);
        }
      }
    }

    for (idx, (tmp, target)) in staged.iter().enumerate() {
      if let Err(err) = fs::rename(tmp, target) {
        for (rem_tmp, _) in &staged[idx..] {
          let _ = fs::remove_file(rem_tmp);
        }
        return Err(io_err(target, err));
      }
    }

    for (level, index, prune_width) in prunes {
      self.prune_superseded_partials(level, index, prune_width)?;
    }
    Ok(())
  }
}
