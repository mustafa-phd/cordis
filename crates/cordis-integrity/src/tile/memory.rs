use super::*;

#[derive(Debug, Clone)]
struct MemoryTile {
  hashes: Vec<Blake3Hash>,
  internal: Vec<Blake3Hash>,
  prefix_digest: Blake3Hash,
}
impl MemoryTile {
  pub(super) fn with_capacity(cap: usize) -> Self {
    Self { hashes: Vec::with_capacity(cap), internal: Vec::new(), prefix_digest: Blake3Hash::ZERO }
  }
  fn populate_internal_tree(&mut self) -> Blake3Hash {
    let mut tree = vec![Blake3Hash::ZERO; TILE_WIDTH];
    tree[TILE_WIDTH / 2..].iter_mut().zip(self.hashes.as_chunks::<2>().0).for_each(|(dst, pair)| *dst = merkle_node_hash(&pair[0], &pair[1]));
    (1..TILE_WIDTH / 2).rev().for_each(|i| tree[i] = merkle_node_hash(&tree[2 * i], &tree[2 * i + 1]));
    let root = tree[1];
    self.internal = tree;
    root
  }
}
#[derive(Debug, Clone, Default)]
struct MemoryDataTile {
  entries: Vec<LedgerEntry>,
  body_bytes: usize,
  prefix_digest: Blake3Hash,
}
#[derive(Debug, Clone, Default)]
pub(super) struct MemoryLevels {
  levels: [FxHashMap<u64, MemoryTile>; TILE_LEVEL_COUNT],
  seq_counts: [u64; TILE_LEVEL_COUNT],
  data_tiles: FxHashMap<u64, MemoryDataTile>,
}
impl MemoryLevels {
  pub(super) fn push_leaf_entry(&mut self, entry: LedgerEntry, cur: Blake3Hash) {
    let tile = self.data_tiles.entry(entry.seq >> 8).or_insert_with(|| MemoryDataTile { entries: Vec::with_capacity(TILE_WIDTH), body_bytes: 0, prefix_digest: Blake3Hash::ZERO });
    tile.entries.push(entry);
    self.push_leaf_hash(cur);
  }
  pub(super) fn push_leaf_hash(&mut self, mut cur: Blake3Hash) {
    for level in 0..TILE_LEVEL_COUNT {
      let pos = self.seq_counts[level];
      let tile = self.levels[level].entry(pos >> 8).or_insert_with(|| MemoryTile::with_capacity(TILE_WIDTH));
      tile.hashes.push(cur);
      self.seq_counts[level] = pos + 1;
      let true = tile.hashes.len() == TILE_WIDTH else { break };
      cur = tile.populate_internal_tree();
    }
  }
  pub(super) fn read_slice(&self, level: u8, index: u64, width: usize) -> Option<&[Blake3Hash]> {
    self.levels.get(usize::from(level))?.get(&index)?.hashes.get(..width)
  }
  pub(super) fn read_data_slice(&self, index: u64, width: usize) -> Option<&[LedgerEntry]> {
    self.data_tiles.get(&index)?.entries.get(..width)
  }
  pub(super) fn complete_subtree_hash(&self, level: u8, tile_idx: u64, off: usize, rem_h: u32, width: usize) -> Option<Blake3Hash> {
    if width > TILE_WIDTH || rem_h > u32::from(TILE_HEIGHT) {
      return None;
    }
    let span = 1usize << rem_h;
    if (off & (span - 1)) != 0 || !off.checked_add(span).is_some_and(|end| end <= width) {
      return None;
    }
    let tile = self.levels.get(usize::from(level))?.get(&tile_idx).filter(|t| t.hashes.len() >= width)?;
    match (rem_h, tile.internal.is_empty()) {
      (0, _) => tile.hashes.get(off).copied(),
      (_, false) => tile.internal.get((TILE_WIDTH >> rem_h) + (off >> rem_h)).copied(),
      (_, true) => tile.hashes.get(off..off + span).map(merkle_complete_root),
    }
  }
  fn is_tile_cached(&self, level: u8, index: u64) -> bool {
    self.levels.get(usize::from(level)).and_then(|m| m.get(&index)).is_some_and(|t| !t.internal.is_empty())
  }
  fn write_tiles_with_data(&mut self, batch: &[TileWrite<'_>], data_tile: Option<(u64, &[LedgerEntry])>) -> Result<(), IntegrityError> {
    self.write_tiles_with_data_batch(batch, data_tile.as_slice())
  }
  fn write_tiles_with_data_batch(&mut self, batch: &[TileWrite<'_>], data_tiles: &[(u64, &[LedgerEntry])]) -> Result<(), IntegrityError> {
    let coalesced_data = coalesce_data_batch(data_tiles)?;
    coalesced_data.iter().try_for_each(|&(index, entries, _)| self.data_tiles.get(&index).map_or(Ok(()), |ex| check_data_prefix_compatible(index, &ex.entries, entries)))?;
    let coalesced = coalesce_tile_batch(batch)?;
    coalesced.iter().try_for_each(|t| self.levels[usize::from(t.level)].get(&t.index).map_or(Ok(()), |ex| check_tile_prefix_compatible(t.level, t.index, &ex.hashes, t.hashes)))?;
    for (index, entries, body_bytes) in coalesced_data {
      let ex = self.data_tiles.entry(index).or_default();
      if entries.len() > ex.entries.len() {
        let added = &entries[ex.entries.len()..];
        ex.prefix_digest = fold_data_prefix_digest(ex.prefix_digest, added);
        ex.entries.extend_from_slice(added);
        ex.body_bytes = body_bytes;
      }
    }
    for t in coalesced {
      let ex = self.levels[usize::from(t.level)].entry(t.index).or_insert_with(|| MemoryTile::with_capacity(0));
      if t.hashes.len() > ex.hashes.len() {
        let added = &t.hashes[ex.hashes.len()..];
        ex.prefix_digest = fold_hash_prefix_digest(ex.prefix_digest, added);
        ex.hashes.extend_from_slice(added);
        if ex.hashes.len() == TILE_WIDTH && ex.internal.is_empty() {
          ex.populate_internal_tree();
        }
      }
    }
    Ok(())
  }
  fn append_tiles_with_data(&mut self, batch: &[TileAppend<'_>], data_tile: Option<DataTileAppend<'_>>) -> Result<(), IntegrityError> {
    validate_append_inputs(batch, data_tile)?;
    let false = (batch.is_empty() && data_tile.is_none()) else { return Ok(()) };
    let (mut seen_levels, mut fast_path) = (0u8, true);
    for t in batch {
      let bit = 1u8 << t.level;
      let existing = self.levels[usize::from(t.level)].get(&t.index);
      if (seen_levels & bit) != 0 || existing.map_or(0, |ex| ex.hashes.len()) != t.prior_width {
        fast_path = false;
        break;
      }
      if let Some(ex) = existing
        && t.prefix_digest != Some(ex.prefix_digest)
      {
        check_tile_prefix_compatible(t.level, t.index, &ex.hashes, t.hashes)?;
      }
      seen_levels |= bit;
    }
    let next_data_body = if fast_path && let Some(d) = data_tile {
      let existing = self.data_tiles.get(&d.index);
      if existing.map_or(0, |ex| ex.entries.len()) != d.prior_width {
        fast_path = false;
        None
      } else {
        check_bounded_str(d.entry.kind.len(), DEFAULT_LEDGER_MAX_KIND_BYTES, "ledger entry kind bytes", None)?;
        let entry_len = match d.encoded_tile.and(d.encoded_entry) {
          Some(bytes) => bytes.len(),
          None => postcard::serialize_with_flavor(d.entry, postcard::ser_flavors::Size::default()).map_err(ser_err)?,
        };
        let body_bytes = existing.map_or(0, |ex| ex.body_bytes).saturating_add(entry_len);
        check_limit(postcard_varint_len(d.entries.len()).saturating_add(body_bytes), MAX_DATA_TILE_BYTES, "data tile bytes")?;
        if let Some(ex) = existing
          && d.prefix_digest != Some(ex.prefix_digest)
        {
          check_data_prefix_compatible(d.index, &ex.entries, d.entries)?;
        }
        Some((d.index, d.entry, body_bytes))
      }
    } else {
      None
    };
    if !fast_path {
      let writes: Vec<_> = batch.iter().map(|t| TileWrite { level: t.level, index: t.index, hashes: t.hashes }).collect();
      return self.write_tiles_with_data(&writes, data_tile.map(|d| (d.index, d.entries)));
    }
    if let Some((index, entry, body_bytes)) = next_data_body {
      let ex = self.data_tiles.entry(index).or_insert_with(|| MemoryDataTile { entries: Vec::with_capacity(TILE_WIDTH), body_bytes: 0, prefix_digest: Blake3Hash::ZERO });
      ex.prefix_digest = advance_data_prefix_digest(ex.prefix_digest, entry);
      ex.entries.push(entry.clone());
      ex.body_bytes = body_bytes;
    }
    for t in batch {
      let ex = self.levels[usize::from(t.level)].entry(t.index).or_insert_with(|| MemoryTile::with_capacity(TILE_WIDTH));
      ex.prefix_digest = advance_hash_prefix_digest(ex.prefix_digest, &t.hash);
      ex.hashes.push(t.hash);
      if ex.hashes.len() == TILE_WIDTH && ex.internal.is_empty() {
        ex.populate_internal_tree();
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
  /// Returns whether the internal Merkle tree cache is populated for the given full tile.
  pub fn is_tile_cached(&self, level: u8, index: u64) -> bool {
    self.inner.read().unwrap_or_else(PoisonError::into_inner).is_tile_cached(level, index)
  }
  /// Returns the cached or computed complete subtree hash within a tile for O(1) proof queries.
  pub fn complete_subtree_hash(&self, level: u8, tile_idx: u64, off: usize, rem_h: u32, width: usize) -> Option<Blake3Hash> {
    self.inner.read().unwrap_or_else(PoisonError::into_inner).complete_subtree_hash(level, tile_idx, off, rem_h, width)
  }
}
struct MemoryReadSession<'a>(RwLockReadGuard<'a, MemoryLevels>);
impl TileReadSession for MemoryReadSession<'_> {
  fn read_complete_subtree_hash(&mut self, level: u8, index: u64, width: usize, offset: usize, rem_h: u32) -> Result<Option<Blake3Hash>, IntegrityError> {
    validate_tile_coords(level, width)?;
    Ok(self.0.complete_subtree_hash(level, index, offset, rem_h, width))
  }
}
impl MerkleTileStore for MemoryTileStore {
  fn read_tile(&self, level: u8, index: u64, width: usize) -> Result<Option<Vec<Blake3Hash>>, IntegrityError> {
    validate_tile_coords(level, width)?;
    Ok(self.inner.read().unwrap_or_else(PoisonError::into_inner).read_slice(level, index, width).map(<[Blake3Hash]>::to_vec))
  }
  fn read_encoded_tile(&self, level: u8, index: u64, width: usize) -> Result<Option<Vec<u8>>, IntegrityError> {
    validate_tile_coords(level, width)?;
    Ok(self.inner.read().unwrap_or_else(PoisonError::into_inner).read_slice(level, index, width).map(encode_hash_tile))
  }
  fn read_tile_hash(&self, level: u8, index: u64, width: usize, offset: usize) -> Result<Option<Blake3Hash>, IntegrityError> {
    validate_tile_coords(level, width)?;
    Ok((offset < width).then(|| self.inner.read().unwrap_or_else(PoisonError::into_inner).read_slice(level, index, width).and_then(|s| s.get(offset).copied())).flatten())
  }
  fn write_tile(&self, level: u8, index: u64, hashes: &[Blake3Hash]) -> Result<(), IntegrityError> {
    self.write_tiles(&[TileWrite { level, index, hashes }])
  }
  fn write_tiles(&self, batch: &[TileWrite<'_>]) -> Result<(), IntegrityError> {
    self.write_tiles_with_data(batch, None)
  }
  fn read_data_tile(&self, index: u64, width: usize) -> Result<Option<Vec<LedgerEntry>>, IntegrityError> {
    validate_tile_width(width)?;
    Ok(self.inner.read().unwrap_or_else(PoisonError::into_inner).read_data_slice(index, width).map(<[LedgerEntry]>::to_vec))
  }
  fn read_encoded_data_tile(&self, index: u64, width: usize) -> Result<Option<Vec<u8>>, IntegrityError> {
    validate_tile_width(width)?;
    self.inner.read().unwrap_or_else(PoisonError::into_inner).read_data_slice(index, width).map(encode_data_tile).transpose()
  }
  fn read_data_tile_entry(&self, index: u64, width: usize, offset: usize) -> Result<Option<LedgerEntry>, IntegrityError> {
    validate_tile_width(width)?;
    Ok((offset < width).then(|| self.inner.read().unwrap_or_else(PoisonError::into_inner).read_data_slice(index, width).and_then(|s| s.get(offset).cloned())).flatten())
  }
  fn with_tile_read_session(&self, f: &mut dyn FnMut(&mut dyn TileReadSession) -> Result<(), IntegrityError>) -> Result<(), IntegrityError> {
    let mut session = MemoryReadSession(self.inner.read().unwrap_or_else(PoisonError::into_inner));
    f(&mut session)
  }
  fn write_data_tile(&self, index: u64, entries: &[LedgerEntry]) -> Result<(), IntegrityError> {
    self.write_tiles_with_data(&[], Some((index, entries)))
  }
  fn write_tiles_with_data(&self, batch: &[TileWrite<'_>], data_tile: Option<(u64, &[LedgerEntry])>) -> Result<(), IntegrityError> {
    self.inner.write().unwrap_or_else(PoisonError::into_inner).write_tiles_with_data(batch, data_tile)
  }
  fn write_tiles_with_data_batch(&self, batch: &[TileWrite<'_>], data_tiles: &[(u64, &[LedgerEntry])]) -> Result<(), IntegrityError> {
    self.inner.write().unwrap_or_else(PoisonError::into_inner).write_tiles_with_data_batch(batch, data_tiles)
  }
  fn append_tiles_with_data(&self, batch: &[TileAppend<'_>], data_tile: Option<DataTileAppend<'_>>) -> Result<(), IntegrityError> {
    self.inner.write().unwrap_or_else(PoisonError::into_inner).append_tiles_with_data(batch, data_tile)
  }
}
