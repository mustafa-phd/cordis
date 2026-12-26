//! C2SP `tlog-tiles` height-8 Merkle tile storage (`MemoryTileStore` and `PosixTileStore`).

#[cfg(not(target_arch = "wasm32"))]
use std::collections::HashSet;
#[cfg(not(target_arch = "wasm32"))]
use std::ffi::OsStr;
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
use crate::fxhash::FxHashMap;
use crate::hash::{BLAKE3_HASH_LEN, Blake3Hash};
use crate::merkle::{MerkleConsistencyProof, MerkleInclusionProof, largest_power_of_two_less_than, merkle_empty_root, merkle_node_hash};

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
  if hashes.len() == 2 {
    return merkle_node_hash(&hashes[0], &hashes[1]);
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

fn check_tile_prefix_compatible(level: u8, index: u64, existing: &[Blake3Hash], incoming: &[Blake3Hash]) -> Result<(), IntegrityError> {
  let cmp = existing.len().min(incoming.len());
  if existing[..cmp] != incoming[..cmp] {
    return Err(immutability_err(level, index, incoming.len(), existing.len() == TILE_WIDTH));
  }
  Ok(())
}

fn coalesce_tile_batch<'a>(batch: &[TileWrite<'a>]) -> Result<Vec<TileWrite<'a>>, IntegrityError> {
  if batch.is_empty() {
    return Ok(Vec::new());
  }
  if batch.len() == 1 {
    validate_tile_coords(batch[0].level, batch[0].hashes.len())?;
    return Ok(vec![batch[0]]);
  }
  let mut coalesced: Vec<TileWrite<'a>> = Vec::with_capacity(batch.len());
  if batch.len() <= 16 {
    for &tile in batch {
      validate_tile_coords(tile.level, tile.hashes.len())?;
      if let Some(existing) = coalesced.iter_mut().find(|e| e.level == tile.level && e.index == tile.index) {
        check_tile_prefix_compatible(tile.level, tile.index, existing.hashes, tile.hashes)?;
        if tile.hashes.len() > existing.hashes.len() {
          *existing = tile;
        }
      } else {
        coalesced.push(tile);
      }
    }
    return Ok(coalesced);
  }
  let mut seen: FxHashMap<(u8, u64), usize> = FxHashMap::with_capacity_and_hasher(batch.len(), Default::default());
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

/// Builds the 1-indexed complete binary tree of interior nodes for a full 256-hash tile.
/// `tree[1]` is the tile root, and `tree[(TILE_WIDTH >> h) + (off >> h)]` is the root of
/// `leaves[off..off + (1 << h)]` for `h in 1..=TILE_HEIGHT`.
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

impl MemoryTile {
  fn with_capacity(cap: usize) -> Self {
    Self { hashes: Vec::with_capacity(cap), internal: Vec::new() }
  }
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
      let tile_idx = pos >> 8;
      let tile = self.levels[level].entry(tile_idx).or_insert_with(|| MemoryTile::with_capacity(TILE_WIDTH));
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
    let tile = self.levels.get(usize::from(level))?.get(&index)?;
    tile.hashes.get(..width)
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
    let count = 1usize << rem_h;
    tile.hashes.get(off..off + count).map(merkle_complete_root)
  }

  fn read_tile(&self, level: u8, index: u64, width: usize) -> Result<Option<Vec<Blake3Hash>>, IntegrityError> {
    validate_tile_coords(level, width)?;
    Ok(self.read_slice(level, index, width).map(<[Blake3Hash]>::to_vec))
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
        Some(existing) => {
          existing.hashes.extend_from_slice(&tile.hashes[existing.hashes.len()..]);
        }
        None => {
          map.insert(tile.index, MemoryTile { hashes: tile.hashes.to_vec(), internal: Vec::new() });
        }
      }
    }
    Ok(())
  }

  fn write_tile(&mut self, level: u8, index: u64, hashes: &[Blake3Hash]) -> Result<(), IntegrityError> {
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

#[cfg(not(target_arch = "wasm32"))]
static POSIX_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(not(target_arch = "wasm32"))]
fn parse_partial_width(name: &OsStr) -> Option<usize> {
  let w = name.to_str()?.parse::<usize>().ok()?;
  (w > 0 && w < TILE_WIDTH).then_some(w)
}

#[cfg(not(target_arch = "wasm32"))]
fn for_each_partial_entry(pdir: &Path, mut f: impl FnMut(usize, PathBuf) -> Result<(), IntegrityError>) -> Result<(), IntegrityError> {
  let entries = match fs::read_dir(pdir) {
    Ok(it) => it,
    Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
    Err(e) => return Err(io_err(pdir, e)),
  };
  for entry in entries {
    let entry = match entry {
      Ok(e) => e,
      Err(e) if e.kind() == ErrorKind::NotFound => continue,
      Err(e) => return Err(io_err(pdir, e)),
    };
    if let Some(w) = parse_partial_width(&entry.file_name()) {
      f(w, entry.path())?;
    }
  }
  Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
fn sync_dir(dir: &Path) -> Result<(), IntegrityError> {
  #[cfg(unix)]
  {
    let f = fs::File::open(dir).map_err(|e| io_err(dir, e))?;
    f.sync_all().map_err(|e| io_err(dir, e))?;
  }
  #[cfg(not(unix))]
  {
    let _ = dir;
  }
  Ok(())
}

/// Durable POSIX filesystem C2SP `tlog-tiles` store with atomic partial updates,
/// immutable 8,192-byte full tiles, and automatic pruning of superseded partial tiles.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug)]
pub struct PosixTileStore {
  root: PathBuf,
  prefix: String,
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
    Ok(Self { root, prefix: prefix.trim_end_matches('/').to_owned(), lock: RwLock::new(()) })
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
    const MAX_TEMP_RETRIES: usize = 64;
    let parent = target.parent().unwrap_or(&self.root);
    fs::create_dir_all(parent).map_err(|e| io_err(parent, e))?;
    let pid = std::process::id();
    let mut attempt = 0usize;
    loop {
      let seq = POSIX_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
      let tmp = parent.join(format!(".tmp.{pid}.{seq}"));
      let mut file = match fs::OpenOptions::new().write(true).create_new(true).open(&tmp) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::AlreadyExists && attempt + 1 < MAX_TEMP_RETRIES => {
          attempt += 1;
          continue;
        }
        Err(err) => return Err(io_err(&tmp, err)),
      };
      if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(io_err(&tmp, err));
      }
      return Ok(tmp);
    }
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
    for_each_partial_entry(&pdir, |w, p| {
      let existing = match fs::read(&p) {
        Ok(b) => b,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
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
      Ok(())
    })?;

    if widest_matching >= width {
      return Ok(PosixWriteAction::NoOp { prune_width: widest_matching });
    }
    Ok(PosixWriteAction::Write { target: self.tile_path(level, index, width)? })
  }

  /// Best-effort pruning of superseded partial tiles after the new tile has been durably committed.
  /// Errors are intentionally non-fatal so transient cleanup failures never wedge ledger appends.
  fn prune_superseded_partials(&self, level: u8, index: u64, width: usize) {
    let Ok(pdir) = self.partial_dir(level, index) else {
      return;
    };
    if width == TILE_WIDTH {
      let _ = fs::remove_dir_all(&pdir);
      return;
    }
    let _ = for_each_partial_entry(&pdir, |w, p| {
      if w < width {
        let _ = fs::remove_file(&p);
      }
      Ok(())
    });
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

    const MAX_READ_ATTEMPTS: usize = 8;
    let mut retried_empty = false;
    for _ in 0..MAX_READ_ATTEMPTS {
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
      let mut widest: Option<(usize, PathBuf)> = None;
      for_each_partial_entry(pdir, |w, p| {
        if w > width && widest.as_ref().is_none_or(|(best, _)| w > *best) {
          widest = Some((w, p));
        }
        Ok(())
      })?;
      if let Some((w, wider_path)) = widest {
        match fs::read(&wider_path) {
          Ok(bytes) => {
            let mut hashes = decode_tile_bytes(&bytes, w)?;
            hashes.truncate(width);
            return Ok(Some(hashes));
          }
          Err(e) if e.kind() == ErrorKind::NotFound => continue,
          Err(e) => return Err(io_err(&wider_path, e)),
        }
      }
      if !retried_empty {
        retried_empty = true;
        continue;
      }
      return Ok(None);
    }
    match fs::read(&full_path) {
      Ok(bytes) => {
        let mut full = decode_tile_bytes(&bytes, TILE_WIDTH)?;
        if width < TILE_WIDTH {
          full.truncate(width);
        }
        Ok(Some(full))
      }
      Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
      Err(e) => Err(io_err(&full_path, e)),
    }
  }

  fn write_tile(&self, level: u8, index: u64, hashes: &[Blake3Hash]) -> Result<(), IntegrityError> {
    self.write_tiles(&[TileWrite { level, index, hashes }])
  }

  fn write_tiles(&self, batch: &[TileWrite<'_>]) -> Result<(), IntegrityError> {
    let mut coalesced = coalesce_tile_batch(batch)?;
    if coalesced.is_empty() {
      return Ok(());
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

    let mut synced_dirs: HashSet<&Path> = HashSet::with_capacity(staged.len());
    for (idx, (tmp, target)) in staged.iter().enumerate() {
      if let Err(err) = fs::rename(tmp, target) {
        for (rem_tmp, _) in &staged[idx..] {
          let _ = fs::remove_file(rem_tmp);
        }
        return Err(io_err(target, err));
      }
      if let Some(parent) = target.parent() {
        synced_dirs.insert(parent);
      }
    }
    for dir in synced_dirs {
      sync_dir(dir)?;
    }

    for (level, index, prune_width) in prunes {
      self.prune_superseded_partials(level, index, prune_width);
    }
    Ok(())
  }
}

pub(crate) struct ProofTileCache {
  levels: [Option<(u64, Vec<Blake3Hash>)>; TILE_LEVEL_COUNT],
}

impl ProofTileCache {
  #[inline]
  pub(crate) const fn new() -> Self {
    Self { levels: [const { None }; TILE_LEVEL_COUNT] }
  }
}

/// Resolves `(level, tile_idx, off, count, width)` for a complete power-of-two subtree at `(lo, height)`.
#[inline]
pub(crate) fn tile_coords(tree_size: u64, lo: u64, height: u32) -> Option<(u8, u64, usize, usize, usize)> {
  let level = (height / 8) as u8;
  if level > MAX_TILE_LEVEL {
    return None;
  }
  let count = 1usize << (height % 8);
  let shift = 8 * u32::from(level);
  let global_idx = lo >> shift;
  let tile_idx = global_idx >> 8;
  let off = (global_idx & 0xFF) as usize;
  let level_total = tree_size >> shift;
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
  let mut peaks = [Blake3Hash::ZERO; 64];
  let mut count = 0usize;
  while pos < hi {
    let rem = hi - pos;
    let h = 63 - rem.leading_zeros();
    let span = 1u64 << h;
    if (pos & (span - 1)) != 0 {
      return Ok(None);
    }
    let Some(peak) = complete(pos, h)? else {
      return Ok(None);
    };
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
  let len = hi - lo;
  if len <= 1 {
    return Ok(Some(()));
  }
  let mid = lo + largest_power_of_two_less_than(len);
  if target < mid {
    if build_inclusion_path_with(target, lo, mid, out, subtree)?.is_none() {
      return Ok(None);
    }
    let Some(h) = subtree(mid, hi)? else {
      return Ok(None);
    };
    out.push(h);
  } else {
    if build_inclusion_path_with(target, mid, hi, out, subtree)?.is_none() {
      return Ok(None);
    }
    let Some(h) = subtree(lo, mid)? else {
      return Ok(None);
    };
    out.push(h);
  }
  Ok(Some(()))
}

pub(crate) fn build_consistency_subproof_with<F>(m: u64, lo: u64, hi: u64, complete: bool, out: &mut Vec<Blake3Hash>, subtree: &mut F) -> Result<Option<()>, IntegrityError>
where
  F: FnMut(u64, u64) -> Result<Option<Blake3Hash>, IntegrityError>,
{
  let n = hi - lo;
  if m == n {
    if !complete {
      let Some(h) = subtree(lo, hi)? else {
        return Ok(None);
      };
      out.push(h);
    }
    return Ok(Some(()));
  }
  let k = largest_power_of_two_less_than(n);
  let mid = lo + k;
  if m <= k {
    if build_consistency_subproof_with(m, lo, mid, complete, out, subtree)?.is_none() {
      return Ok(None);
    }
    let Some(h) = subtree(mid, hi)? else {
      return Ok(None);
    };
    out.push(h);
  } else {
    if build_consistency_subproof_with(m - k, mid, hi, false, out, subtree)?.is_none() {
      return Ok(None);
    }
    let Some(h) = subtree(lo, mid)? else {
      return Ok(None);
    };
    out.push(h);
  }
  Ok(Some(()))
}

/// Computes the RFC 9162 BLAKE3 Merkle tree root at `tree_size` directly from a [`MerkleTileStore`]
/// in O(log N) tile reads without loading an [`IntegrityLedger`](crate::IntegrityLedger).
///
/// Propagates underlying tile store I/O errors directly; returns [`IntegrityError::SequenceMismatch`]
/// if required tiles for `tree_size` are not present.
pub fn tile_merkle_root<S: MerkleTileStore + ?Sized>(store: &S, tree_size: u64) -> Result<Blake3Hash, IntegrityError> {
  if tree_size == 0 {
    return Ok(merkle_empty_root());
  }
  let mut cache = ProofTileCache::new();
  tile_subtree_hash_with(0, tree_size, |lo, h| tile_complete_subtree_hash(store, tree_size, lo, h, &mut cache))?.ok_or(IntegrityError::SequenceMismatch { index: 0, expected: tree_size, actual: 0 })
}

/// Generates an O(log N) RFC 9162 Merkle inclusion proof for `leaf_index` in a tree of `tree_size`
/// directly from a [`MerkleTileStore`] without loading an [`IntegrityLedger`](crate::IntegrityLedger).
///
/// Propagates underlying tile store I/O errors directly; returns [`IntegrityError::SequenceMismatch`]
/// if `leaf_index >= tree_size` or required tiles are not present.
pub fn tile_inclusion_proof<S: MerkleTileStore + ?Sized>(store: &S, tree_size: u64, leaf_index: u64) -> Result<MerkleInclusionProof, IntegrityError> {
  if tree_size == 0 || leaf_index >= tree_size {
    return Err(IntegrityError::SequenceMismatch { index: 0, expected: tree_size, actual: leaf_index });
  }
  let mut cache = ProofTileCache::new();
  if tile_complete_subtree_hash(store, tree_size, leaf_index, 0, &mut cache)?.is_none() {
    return Err(IntegrityError::SequenceMismatch { index: 0, expected: leaf_index, actual: 0 });
  }
  let mut hashes = Vec::new();
  let mut subtree = |lo: u64, hi: u64| tile_subtree_hash_with(lo, hi, |p, h| tile_complete_subtree_hash(store, tree_size, p, h, &mut cache));
  if build_inclusion_path_with(leaf_index, 0, tree_size, &mut hashes, &mut subtree)?.is_none() {
    return Err(IntegrityError::SequenceMismatch { index: 0, expected: leaf_index, actual: 0 });
  }
  Ok(MerkleInclusionProof { leaf_index, tree_size, hashes })
}

/// Generates an O(log N) RFC 9162 Merkle consistency proof from `old_size` to `new_size` directly
/// from a [`MerkleTileStore`] without loading an [`IntegrityLedger`](crate::IntegrityLedger).
///
/// Propagates underlying tile store I/O errors directly; returns [`IntegrityError::SequenceMismatch`]
/// if `old_size > new_size` or required tiles are not present.
pub fn tile_consistency_proof<S: MerkleTileStore + ?Sized>(store: &S, old_size: u64, new_size: u64) -> Result<MerkleConsistencyProof, IntegrityError> {
  if old_size > new_size {
    return Err(IntegrityError::SequenceMismatch { index: 0, expected: old_size, actual: new_size });
  }
  if old_size == 0 || old_size == new_size {
    return Ok(MerkleConsistencyProof { old_size, new_size, hashes: Vec::new() });
  }
  let mut cache = ProofTileCache::new();
  let mut hashes = Vec::new();
  let mut subtree = |lo: u64, hi: u64| tile_subtree_hash_with(lo, hi, |p, h| tile_complete_subtree_hash(store, new_size, p, h, &mut cache));
  if build_consistency_subproof_with(old_size, 0, new_size, true, &mut hashes, &mut subtree)?.is_none() {
    return Err(IntegrityError::SequenceMismatch { index: 0, expected: old_size, actual: 0 });
  }
  Ok(MerkleConsistencyProof { old_size, new_size, hashes })
}
