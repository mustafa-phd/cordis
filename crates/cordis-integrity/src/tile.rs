//! C2SP `tlog-tiles` height-8 Merkle tile storage (`MemoryTileStore` and `PosixTileStore`).

use std::fmt::Write as _;
#[cfg(not(target_arch = "wasm32"))]
use std::fs;
#[cfg(not(target_arch = "wasm32"))]
use std::io::{ErrorKind, Write as _};
#[cfg(not(target_arch = "wasm32"))]
use std::path::{Path, PathBuf};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::Mutex;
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
  if trimmed.starts_with('/') || trimmed.split('/').any(|seg| seg == "..") {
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

/// Pluggable storage backend for height-8 C2SP `tlog-tiles` Merkle tiles.
pub trait MerkleTileStore: Send + Sync {
  /// Reads the tile at `(level, index)` expecting `width` hashes (`1..=TILE_WIDTH`),
  /// returning `Ok(None)` if the tile is not present.
  fn read_tile(&self, level: u8, index: u64, width: usize) -> Result<Option<Vec<Blake3Hash>>, IntegrityError>;

  /// Writes the tile at `(level, index)` containing `hashes` (`1..=TILE_WIDTH`).
  fn write_tile(&self, level: u8, index: u64, hashes: &[Blake3Hash]) -> Result<(), IntegrityError>;
}

#[derive(Debug, Clone, Default)]
struct LevelTiles {
  hashes: Vec<Blake3Hash>,
  widths: Vec<u16>,
}

impl LevelTiles {
  #[inline]
  fn push_sequential(&mut self, hash: Blake3Hash) -> Option<Blake3Hash> {
    let pos = self.hashes.len();
    let idx = pos / TILE_WIDTH;
    self.hashes.push(hash);
    if self.widths.len() <= idx {
      self.widths.resize(idx + 1, 0);
    }
    let next_w = self.widths[idx] + 1;
    self.widths[idx] = next_w;
    if usize::from(next_w) == TILE_WIDTH {
      let start = idx * TILE_WIDTH;
      Some(merkle_complete_root(&self.hashes[start..start + TILE_WIDTH]))
    } else {
      None
    }
  }

  #[inline]
  fn read_slice(&self, index: u64, width: usize) -> Option<&[Blake3Hash]> {
    let idx = usize::try_from(index).ok()?;
    let stored = usize::from(*self.widths.get(idx)?);
    if stored < width {
      return None;
    }
    let start = idx.checked_mul(TILE_WIDTH)?;
    self.hashes.get(start..start + width)
  }

  fn write(&mut self, index: u64, hashes: &[Blake3Hash]) -> Result<(), IntegrityError> {
    let idx = usize::try_from(index).map_err(|_| IntegrityError::LimitExceeded { kind: "merkle tile index", limit: usize::MAX, actual: usize::MAX })?;
    let start = idx.checked_mul(TILE_WIDTH).ok_or(IntegrityError::LimitExceeded { kind: "merkle tile index", limit: usize::MAX, actual: usize::MAX })?;
    let end = start.checked_add(hashes.len()).ok_or(IntegrityError::LimitExceeded { kind: "merkle tile index", limit: usize::MAX, actual: usize::MAX })?;
    if self.hashes.len() < end {
      self.hashes.resize(end, Blake3Hash::ZERO);
    }
    self.hashes[start..end].copy_from_slice(hashes);
    if self.widths.len() <= idx {
      self.widths.resize(idx + 1, 0);
    }
    self.widths[idx] = hashes.len() as u16;
    Ok(())
  }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct MemoryLevels {
  levels: Vec<LevelTiles>,
}

impl MemoryLevels {
  #[inline]
  pub(crate) fn push_leaf_hash(&mut self, mut cur: Blake3Hash) {
    let mut level = 0usize;
    while level <= usize::from(MAX_TILE_LEVEL) {
      if self.levels.len() <= level {
        self.levels.resize_with(level + 1, LevelTiles::default);
      }
      match self.levels[level].push_sequential(cur) {
        Some(parent) => {
          cur = parent;
          level += 1;
        }
        None => break,
      }
    }
  }

  #[inline]
  pub(crate) fn read_slice(&self, level: u8, index: u64, width: usize) -> Option<&[Blake3Hash]> {
    self.levels.get(usize::from(level))?.read_slice(index, width)
  }

  pub(crate) fn read_tile(&self, level: u8, index: u64, width: usize) -> Result<Option<Vec<Blake3Hash>>, IntegrityError> {
    validate_tile_coords(level, width)?;
    Ok(self.read_slice(level, index, width).map(<[Blake3Hash]>::to_vec))
  }

  pub(crate) fn write_tile(&mut self, level: u8, index: u64, hashes: &[Blake3Hash]) -> Result<(), IntegrityError> {
    validate_tile_coords(level, hashes.len())?;
    let lvl = usize::from(level);
    if self.levels.len() <= lvl {
      self.levels.resize_with(lvl + 1, LevelTiles::default);
    }
    self.levels[lvl].write(index, hashes)
  }
}

/// In-memory C2SP `tlog-tiles` store backed by level-indexed flat vectors for O(1) indexed access.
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
  write_lock: Mutex<()>,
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
    let _ = format_tile_path(&prefix, 0, 0, TILE_WIDTH)?;
    fs::create_dir_all(&root).map_err(|e| io_err(&root, e))?;
    Ok(Self { root, prefix: prefix.trim_end_matches('/').to_owned(), temp_seq: AtomicU64::new(0), write_lock: Mutex::new(()) })
  }

  pub fn root(&self) -> &Path {
    &self.root
  }

  pub fn prefix(&self) -> &str {
    &self.prefix
  }

  /// Resolves the filesystem path for tile `(level, index)` with `width` (`1..=256`).
  pub fn tile_path(&self, level: u8, index: u64, width: usize) -> Result<PathBuf, IntegrityError> {
    Ok(self.root.join(format_tile_path(&self.prefix, level, index, width)?))
  }

  fn partial_dir(&self, level: u8, index: u64) -> Result<PathBuf, IntegrityError> {
    let full = self.tile_path(level, index, TILE_WIDTH)?;
    let mut os = full.into_os_string();
    os.push(".p");
    Ok(PathBuf::from(os))
  }

  fn write_atomic(&self, target: &Path, bytes: &[u8]) -> Result<(), IntegrityError> {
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
    if let Err(err) = fs::rename(&tmp, target) {
      let _ = fs::remove_file(&tmp);
      return Err(io_err(target, err));
    }
    Ok(())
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
impl MerkleTileStore for PosixTileStore {
  fn read_tile(&self, level: u8, index: u64, width: usize) -> Result<Option<Vec<Blake3Hash>>, IntegrityError> {
    validate_tile_coords(level, width)?;
    let path = self.tile_path(level, index, width)?;
    match fs::read(&path) {
      Ok(bytes) => return decode_tile_bytes(&bytes, width).map(Some),
      Err(e) if e.kind() == ErrorKind::NotFound => {}
      Err(e) => return Err(io_err(&path, e)),
    }
    if width < TILE_WIDTH {
      let full_path = self.tile_path(level, index, TILE_WIDTH)?;
      match fs::read(&full_path) {
        Ok(bytes) => {
          let mut full = decode_tile_bytes(&bytes, TILE_WIDTH)?;
          full.truncate(width);
          return Ok(Some(full));
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(io_err(&full_path, e)),
      }
    }
    Ok(None)
  }

  fn write_tile(&self, level: u8, index: u64, hashes: &[Blake3Hash]) -> Result<(), IntegrityError> {
    let width = hashes.len();
    validate_tile_coords(level, width)?;
    let bytes = encode_tile_bytes(hashes);
    let _guard = self.write_lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let target = self.tile_path(level, index, width)?;
    if width == TILE_WIDTH {
      match fs::read(&target) {
        Ok(existing) => {
          if existing != bytes {
            return Err(IntegrityError::Io { path: target.display().to_string(), message: "cannot overwrite immutable full Merkle tile with differing content".into() });
          }
          self.prune_superseded_partials(level, index, width)?;
          return Ok(());
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(io_err(&target, e)),
      }
    }
    self.write_atomic(&target, &bytes)?;
    self.prune_superseded_partials(level, index, width)
  }
}
