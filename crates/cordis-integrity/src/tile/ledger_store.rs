use super::*;

fn tile_complete_hash(hashes: &[Blake3Hash], internal: &[Blake3Hash], off: usize, rem_h: u32, count: usize) -> Option<Blake3Hash> {
  if off + count > hashes.len() {
    return None;
  }
  if rem_h == 0 { hashes.get(off).copied() } else { internal.get((TILE_WIDTH >> rem_h) + (off >> rem_h)).copied() }
}

pub(in crate::transparency) struct CachedTile {
  pub(super) index: u64,
  pub(super) hashes: Vec<Blake3Hash>,
  internal: Vec<Blake3Hash>,
}
impl CachedTile {
  pub(super) fn new(index: u64, hashes: Vec<Blake3Hash>) -> Self {
    Self { index, hashes, internal: Vec::new() }
  }
  pub(super) fn complete_subtree_hash(&mut self, off: usize, rem_h: u32, count: usize) -> Option<Blake3Hash> {
    if off + count > self.hashes.len() {
      return None;
    }
    if rem_h != 0 && self.internal.is_empty() {
      self.internal = build_internal_tree(&self.hashes);
    }
    tile_complete_hash(&self.hashes, &self.internal, off, rem_h, count)
  }
}
pub(in crate::transparency) type ProofTileCache = [Option<CachedTile>; TILE_LEVEL_COUNT];
#[derive(Clone, Copy)]
pub(super) struct TileCoords {
  pub(super) level: u8,
  pub(super) tile_idx: u64,
  pub(super) offset: usize,
  pub(super) count: usize,
  pub(super) width: usize,
}
fn tile_coords(tree_size: u64, lo: u64, height: u32) -> Option<TileCoords> {
  let (level, count, shift) = ((height / 8) as u8, 1usize << (height % 8), 8 * (height / 8));
  let (global_idx, level_total) = (lo >> shift, tree_size >> shift);
  let (tile_idx, offset, tile_start) = (global_idx >> 8, (global_idx & 0xFF) as usize, global_idx & !0xFF);
  let width = (level <= MAX_TILE_LEVEL && tile_start < level_total).then(|| (level_total - tile_start).min(TILE_WIDTH as u64) as usize)?;
  (offset + count <= width).then_some(TileCoords { level, tile_idx, offset, count, width })
}
pub(super) fn read_cached_complete_subtree<S: MerkleTileStore + ?Sized>(store: &S, cache: &mut ProofTileCache, coords: TileCoords, rem_h: u32) -> Result<Option<Blake3Hash>, IntegrityError> {
  let TileCoords { level, tile_idx, offset: off, count, width } = coords;
  let slot = &mut cache[usize::from(level)];
  if let Some(cached) = slot.as_mut().filter(|c| c.index == tile_idx && c.hashes.len() >= off + count) {
    return Ok(cached.complete_subtree_hash(off, rem_h, count));
  }
  let Some(hashes) = store.read_tile(level, tile_idx, width)? else { return Ok(None) };
  let mut cached = CachedTile::new(tile_idx, hashes);
  let root = cached.complete_subtree_hash(off, rem_h, count);
  if root.is_some() {
    *slot = Some(cached);
  }
  Ok(root)
}
fn tile_complete_subtree_hash<S: MerkleTileStore + ?Sized>(store: &S, tree_size: u64, lo: u64, height: u32, cache: &mut ProofTileCache) -> Result<Option<Blake3Hash>, IntegrityError> {
  let Some(coords) = tile_coords(tree_size, lo, height) else { return Ok(None) };
  read_cached_complete_subtree(store, cache, coords, height % 8)
}
fn tile_subtree_hash_with<F: FnMut(u64, u32) -> Result<Option<Blake3Hash>, IntegrityError>>(mut pos: u64, hi: u64, mut complete: F) -> Result<Option<Blake3Hash>, IntegrityError> {
  let (mut peaks, mut count) = ([Blake3Hash::ZERO; 64], 0usize);
  while pos < hi {
    let h = (hi - pos).ilog2();
    let span = 1u64 << h;
    let Some(peak) = ((pos & (span - 1)) == 0).then(|| complete(pos, h)).transpose()?.flatten() else { return Ok(None) };
    (peaks[count], count, pos) = (peak, count + 1, pos + span);
  }
  Ok((count > 0).then(|| peaks[..count - 1].iter().rev().fold(peaks[count - 1], |acc, p| merkle_node_hash(p, &acc))))
}
#[derive(Clone)]
struct HashTile {
  start_off: usize,
  hashes: Vec<Blake3Hash>,
  internal: Vec<Blake3Hash>,
}
impl HashTile {
  fn new(start_off: usize) -> Self {
    let mut hashes = Vec::with_capacity(TILE_WIDTH);
    hashes.resize(start_off, Blake3Hash::ZERO);
    Self { start_off, hashes, internal: Vec::new() }
  }
  fn push(&mut self, hash: Blake3Hash) {
    self.hashes.push(hash);
    update_internal_tree_on_push(&self.hashes, &mut self.internal);
  }
  fn complete_subtree_hash(&self, off: usize, rem_h: u32, span: usize) -> Option<Blake3Hash> {
    (off >= self.start_off).then(|| tile_complete_hash(&self.hashes, &self.internal, off, rem_h, span)).flatten()
  }
}
#[derive(Clone, Default)]
struct HashTileIndex {
  levels: [FxHashMap<u64, HashTile>; TILE_LEVEL_COUNT],
  min_tile: [u64; TILE_LEVEL_COUNT],
  evicted_count: u64,
}
impl HashTileIndex {
  fn with_evicted_count(evicted_count: u64) -> Self {
    let mut min_tile = [0u64; TILE_LEVEL_COUNT];
    for (level, slot) in min_tile.iter_mut().enumerate() {
      let shift = 8 * (level as u32 + 1);
      *slot = if shift < 64 { evicted_count >> shift } else { 0 };
    }
    Self { levels: Default::default(), min_tile, evicted_count }
  }
  fn push_leaf_hash(&mut self, seq: u64, mut cur: Blake3Hash) {
    for (level, level_map) in self.levels.iter_mut().enumerate() {
      let global_idx = seq >> (8 * level as u32);
      let (tile_idx, off) = (global_idx >> 8, (global_idx & 0xFF) as usize);
      let tile = level_map.entry(tile_idx).or_insert_with(|| HashTile::new(off));
      if tile.hashes.len() != off {
        return;
      }
      tile.push(cur);
      if tile.hashes.len() != TILE_WIDTH || tile.start_off != 0 {
        return;
      }
      cur = tile.internal[1];
    }
  }
  fn prune_before(&mut self, evicted_count: u64) {
    self.evicted_count = evicted_count;
    for level in 0..TILE_LEVEL_COUNT {
      let shift = 8 * (level as u32 + 1);
      let min_t = if shift < 64 { evicted_count >> shift } else { 0 };
      if self.levels[level].is_empty() {
        self.min_tile[level] = min_t;
      } else {
        while self.min_tile[level] < min_t {
          self.levels[level].remove(&self.min_tile[level]);
          self.min_tile[level] += 1;
        }
      }
    }
  }
  fn complete_subtree_hash(&self, level: u8, tile_idx: u64, off: usize, rem_h: u32, width: usize) -> Option<Blake3Hash> {
    let lo = ((tile_idx << 8) + off as u64) << (8 * u32::from(level));
    if lo < self.evicted_count || width > TILE_WIDTH || rem_h > u32::from(TILE_HEIGHT) {
      return None;
    }
    let span = 1usize << rem_h;
    if (off & (span - 1)) != 0 || !off.checked_add(span).is_some_and(|end| end <= width) {
      return None;
    }
    self.levels.get(usize::from(level))?.get(&tile_idx)?.complete_subtree_hash(off, rem_h, span)
  }
}
#[derive(Clone)]
struct ActiveHashTile {
  index: u64,
  hashes: Vec<Blake3Hash>,
  internal: Vec<Blake3Hash>,
  prefix_digest: Blake3Hash,
}
impl ActiveHashTile {
  fn new(index: u64) -> Self {
    Self { index, hashes: Vec::with_capacity(TILE_WIDTH), internal: Vec::new(), prefix_digest: Blake3Hash::ZERO }
  }
  fn from_existing(index: u64, mut hashes: Vec<Blake3Hash>) -> Self {
    let prefix_digest = fold_hash_prefix_digest(Blake3Hash::ZERO, &hashes);
    let internal = if hashes.len() >= 2 { build_internal_tree(&hashes) } else { Vec::new() };
    hashes.reserve(TILE_WIDTH.saturating_sub(hashes.len()));
    Self { index, hashes, internal, prefix_digest }
  }
  fn push(&mut self, hash: Blake3Hash) -> Blake3Hash {
    let prior_digest = self.prefix_digest;
    self.hashes.push(hash);
    update_internal_tree_on_push(&self.hashes, &mut self.internal);
    self.prefix_digest = advance_hash_prefix_digest(prior_digest, &hash);
    prior_digest
  }
  fn root(&self) -> Blake3Hash {
    self.internal[1]
  }
  fn complete_subtree_hash(&self, off: usize, rem_h: u32, count: usize) -> Option<Blake3Hash> {
    tile_complete_hash(&self.hashes, &self.internal, off, rem_h, count)
  }
  #[inline]
  fn matches(&self, idx: u64, off: usize) -> bool {
    self.index == idx && self.hashes.len() == off
  }
  fn resolve(store: &dyn MerkleTileStore, cached: Option<Self>, level: u8, tile_idx: u64, off: usize) -> Result<Self, IntegrityError> {
    match cached {
      Some(t) => Ok(t),
      None if off == 0 => Ok(Self::new(tile_idx)),
      None => Ok(Self::from_existing(
        tile_idx,
        store
          .read_tile(level, tile_idx, off)?
          .ok_or_else(|| IntegrityError::Io { path: format_tile_path("", level, tile_idx, off).unwrap_or_default(), message: "missing partial tile in attached tile store".into() })?,
      )),
    }
  }
}
#[derive(Clone)]
struct ActiveDataTile {
  index: u64,
  entries: Vec<LedgerEntry>,
  payload: Vec<u8>,
  hdr_off: usize,
  prefix_digest: Blake3Hash,
}
impl ActiveDataTile {
  fn new(index: u64) -> Self {
    let mut payload = Vec::with_capacity(256);
    payload.extend_from_slice(&[0, 0]);
    Self { index, entries: Vec::with_capacity(TILE_WIDTH), payload, hdr_off: 1, prefix_digest: Blake3Hash::ZERO }
  }
  fn from_existing(index: u64, entries: Vec<LedgerEntry>) -> Result<Self, IntegrityError> {
    let mut active = Self::new(index);
    for (i, entry) in entries.iter().enumerate() {
      encode_data_tile_entry_into(entry, &mut active.payload, i + 1)?;
      active.prefix_digest = advance_data_prefix_digest(active.prefix_digest, entry);
    }
    active.hdr_off = write_data_tile_header(&mut active.payload, entries.len());
    active.entries = entries;
    active.entries.reserve(TILE_WIDTH.saturating_sub(active.entries.len()));
    Ok(active)
  }
  fn push_entry(&mut self, entry: &LedgerEntry) -> Result<(usize, Blake3Hash), IntegrityError> {
    let (prev_end, prior_digest) = (self.payload.len() - 2, self.prefix_digest);
    let next_width = self.entries.len() + 1;
    encode_data_tile_entry_into(entry, &mut self.payload, next_width)?;
    self.entries.push(entry.clone());
    self.hdr_off = write_data_tile_header(&mut self.payload, next_width);
    self.prefix_digest = advance_data_prefix_digest(prior_digest, entry);
    Ok((prev_end, prior_digest))
  }
  fn encoded_tile(&self) -> &[u8] {
    &self.payload[self.hdr_off..]
  }
  fn encoded_entry(&self, prev_end: usize) -> &[u8] {
    &self.payload[2 + prev_end..]
  }
  #[inline]
  fn matches(&self, idx: u64, off: usize) -> bool {
    self.index == idx && self.entries.len() == off
  }
  fn resolve(store: &dyn MerkleTileStore, cached: Option<Self>, data_idx: u64, data_off: usize) -> Result<Option<Self>, IntegrityError> {
    match cached {
      Some(d) => Ok(Some(d)),
      None if data_off == 0 => Ok(Some(Self::new(data_idx))),
      None => store.read_data_tile(data_idx, data_off)?.map(|entries| Self::from_existing(data_idx, entries)).transpose(),
    }
  }
}
#[inline]
fn tile_level_coords(seq: u64, level: u8) -> (u64, usize) {
  let global_idx = seq >> (8 * u32::from(level));
  (global_idx >> 8, (global_idx & 0xFF) as usize)
}
#[inline]
fn set_active_hash_slot(active: &mut Vec<Option<ActiveHashTile>>, lvl: usize, tile: Option<ActiveHashTile>) {
  if active.len() <= lvl {
    active.resize_with(lvl + 1, || None);
  }
  active[lvl] = tile;
}
#[inline]
fn clear_active_hash_slot(active: &mut [Option<ActiveHashTile>], lvl: usize) {
  if let Some(slot) = active.get_mut(lvl) {
    *slot = None;
  }
}
#[derive(Clone)]
enum LedgerTileStoreInner {
  HashIndex(Box<HashTileIndex>),
  Memory(Box<MemoryLevels>),
  External { store: Arc<dyn MerkleTileStore>, active: Vec<Option<ActiveHashTile>>, active_data: Option<ActiveDataTile> },
}
impl Default for LedgerTileStoreInner {
  fn default() -> Self {
    Self::HashIndex(Box::default())
  }
}
#[derive(Clone, Default)]
pub(in crate::transparency) struct LedgerTileStore(LedgerTileStoreInner);
impl LedgerTileStore {
  pub(in crate::transparency) fn hash_index(evicted_count: u64) -> Self {
    Self(LedgerTileStoreInner::HashIndex(Box::new(HashTileIndex::with_evicted_count(evicted_count))))
  }
  pub(in crate::transparency) fn push_hash_only(&mut self, seq: u64, cur: Blake3Hash) {
    if let LedgerTileStoreInner::HashIndex(index) = &mut self.0 {
      index.push_leaf_hash(seq, cur);
    }
  }
  pub(in crate::transparency) fn memory() -> Self {
    Self(LedgerTileStoreInner::Memory(Box::default()))
  }
  pub(in crate::transparency) fn external(store: Arc<dyn MerkleTileStore>) -> Self {
    Self(LedgerTileStoreInner::External { store, active: Vec::new(), active_data: None })
  }
  pub(in crate::transparency) fn prune_before(&mut self, evicted_count: u64) {
    if let LedgerTileStoreInner::HashIndex(index) = &mut self.0 {
      index.prune_before(evicted_count);
    }
  }
  pub(in crate::transparency) fn append_leaf(&mut self, entry: &LedgerEntry, mut cur: Blake3Hash) -> Result<(), IntegrityError> {
    match &mut self.0 {
      LedgerTileStoreInner::HashIndex(index) => {
        index.push_leaf_hash(entry.seq, cur);
        Ok(())
      }
      LedgerTileStoreInner::Memory(levels) => (levels.push_leaf_entry(entry.clone(), cur), Ok(())).1,
      LedgerTileStoreInner::External { store, active, active_data } => {
        let (seq, (tile_idx, off)) = (entry.seq, tile_level_coords(entry.seq, 0));
        if off + 1 < TILE_WIDTH
          && let Some(data) = active_data.as_mut().filter(|d| d.matches(tile_idx, off))
          && let Some(Some(hash_tile)) = active.first_mut()
          && hash_tile.matches(tile_idx, off)
        {
          let res = (|| -> Result<(), IntegrityError> {
            let (prev_end, data_prior_digest) = data.push_entry(entry)?;
            let hash_prior_digest = hash_tile.push(cur);
            let tile_append = TileAppend::new(0, tile_idx, off, cur, &hash_tile.hashes).with_prefix_digest(hash_prior_digest);
            let data_append = DataTileAppend::new(tile_idx, off, entry, &data.entries, Some(data.encoded_entry(prev_end))).with_encoded_tile(data.encoded_tile()).with_prefix_digest(data_prior_digest);
            store.append_tiles_with_data(&[tile_append], Some(data_append))
          })();
          if res.is_err() {
            *active_data = None;
            clear_active_hash_slot(active, 0);
          }
          return res;
        }
        struct PreparedHashTile {
          level: u8,
          prior_width: usize,
          appended_hash: Blake3Hash,
          prior_digest: Blake3Hash,
          tile: ActiveHashTile,
        }
        let (mut prepared, mut prepared_len, mut prepared_data) = ([const { None::<PreparedHashTile> }; 8], 0usize, None::<(ActiveDataTile, usize, Blake3Hash)>);
        let res = (|| -> Result<(), IntegrityError> {
          let (data_idx, data_off) = tile_level_coords(seq, 0);
          let cached_data = active_data.take_if(|d| d.matches(data_idx, data_off));
          if let Some(mut data) = ActiveDataTile::resolve(store.as_ref(), cached_data, data_idx, data_off)? {
            let (prev_end, prior_digest) = data.push_entry(entry)?;
            prepared_data = Some((data, prev_end, prior_digest));
          }
          for level in 0..=MAX_TILE_LEVEL {
            let (lvl, (tile_idx, off)) = (usize::from(level), tile_level_coords(seq, level));
            let cached_hash = active.get_mut(lvl).and_then(|s| s.take_if(|t| t.matches(tile_idx, off)));
            let mut tile = ActiveHashTile::resolve(store.as_ref(), cached_hash, level, tile_idx, off)?;
            let appended_hash = cur;
            let prior_digest = tile.push(appended_hash);
            let done = tile.hashes.len() == TILE_WIDTH;
            done.then(|| cur = tile.root());
            prepared[prepared_len] = Some(PreparedHashTile { level, prior_width: off, appended_hash, prior_digest, tile });
            prepared_len += 1;
            let true = done else { break };
          }
          let mut appends = [TileAppend::new(0, 0, 0, Blake3Hash::ZERO, &[]); 8];
          for (dst, slot) in appends[..prepared_len].iter_mut().zip(prepared[..prepared_len].iter().rev()) {
            if let Some(PreparedHashTile { level, prior_width, appended_hash, prior_digest, tile }) = slot.as_ref() {
              *dst = TileAppend::new(*level, tile.index, *prior_width, *appended_hash, &tile.hashes).with_prefix_digest(*prior_digest);
            }
          }
          let data_append = prepared_data.as_ref().map(|(d, prev_end, prior_digest)| {
            DataTileAppend::new(d.index, d.entries.len() - 1, entry, &d.entries, Some(d.encoded_entry(*prev_end))).with_encoded_tile(d.encoded_tile()).with_prefix_digest(*prior_digest)
          });
          store.append_tiles_with_data(&appends[..prepared_len], data_append)
        })();
        *active_data = res.is_ok().then(|| prepared_data.map(|(d, _, _)| d).filter(|d| d.entries.len() != TILE_WIDTH)).flatten();
        for PreparedHashTile { level: lvl_u8, tile: t, .. } in prepared.into_iter().take(prepared_len).flatten() {
          let lvl = usize::from(lvl_u8);
          if res.is_ok() {
            set_active_hash_slot(active, lvl, (t.hashes.len() != TILE_WIDTH).then_some(t));
          } else {
            clear_active_hash_slot(active, lvl);
          }
        }
        res
      }
    }
  }
  pub(in crate::transparency) fn append_leaves(&mut self, batch: &[(LedgerEntry, Blake3Hash)]) -> Result<(), IntegrityError> {
    let [(entry, leaf_hash)] = batch else {
      if batch.is_empty() {
        return Ok(());
      }
      return match &mut self.0 {
        LedgerTileStoreInner::HashIndex(index) => {
          batch.iter().for_each(|(e, h)| index.push_leaf_hash(e.seq, *h));
          Ok(())
        }
        LedgerTileStoreInner::Memory(levels) => {
          batch.iter().for_each(|(e, h)| levels.push_leaf_entry(e.clone(), *h));
          Ok(())
        }
        LedgerTileStoreInner::External { store, active, active_data } => {
          let (mut cur_data, mut full_data): (Option<ActiveDataTile>, Vec<ActiveDataTile>) = (None, Vec::new());
          let (mut cur_hashes, mut full_hashes, mut touched_levels): ([Option<ActiveHashTile>; TILE_LEVEL_COUNT], Vec<(u8, ActiveHashTile)>, u8) = ([const { None }; TILE_LEVEL_COUNT], Vec::new(), 0);
          let res = (|| -> Result<(), IntegrityError> {
            for (entry, leaf_hash) in batch {
              let (seq, mut cur) = (entry.seq, *leaf_hash);
              let (data_idx, data_off) = tile_level_coords(seq, 0);
              let cached_data = cur_data.take_if(|d| d.matches(data_idx, data_off)).or_else(|| active_data.take_if(|d| d.matches(data_idx, data_off)));
              if let Some(mut data) = ActiveDataTile::resolve(store.as_ref(), cached_data, data_idx, data_off)? {
                data.push_entry(entry)?;
                if data.entries.len() == TILE_WIDTH {
                  full_data.push(data);
                } else {
                  cur_data = Some(data);
                }
              }
              for level in 0..=MAX_TILE_LEVEL {
                let (lvl, (tile_idx, off)) = (usize::from(level), tile_level_coords(seq, level));
                let cached_hash = cur_hashes[lvl].take_if(|t| t.matches(tile_idx, off)).or_else(|| active.get_mut(lvl).and_then(|s| s.take_if(|t| t.matches(tile_idx, off))));
                let mut tile = ActiveHashTile::resolve(store.as_ref(), cached_hash, level, tile_idx, off)?;
                touched_levels |= 1u8 << level;
                tile.push(cur);
                let done = tile.hashes.len() == TILE_WIDTH;
                if done {
                  cur = tile.root();
                  full_hashes.push((level, tile));
                } else {
                  cur_hashes[lvl] = Some(tile);
                  break;
                }
              }
            }
            let mut data_writes: Vec<(u64, &[LedgerEntry])> = Vec::with_capacity(full_data.len() + usize::from(cur_data.is_some()));
            full_data.iter().for_each(|d| data_writes.push((d.index, &d.entries)));
            if let Some(d) = cur_data.as_ref() {
              data_writes.push((d.index, &d.entries));
            }
            let mut hash_writes: Vec<TileWrite<'_>> = Vec::with_capacity(full_hashes.len() + usize::from(touched_levels.count_ones() as u8));
            for level in (0..=MAX_TILE_LEVEL).rev() {
              if let Some(t) = cur_hashes[usize::from(level)].as_ref() {
                hash_writes.push(TileWrite { level, index: t.index, hashes: &t.hashes });
              }
              for (l, t) in &full_hashes {
                if *l == level {
                  hash_writes.push(TileWrite { level, index: t.index, hashes: &t.hashes });
                }
              }
            }
            store.write_tiles_with_data_batch(&hash_writes, &data_writes)
          })();
          if res.is_ok() {
            *active_data = cur_data;
            for (lvl, slot) in cur_hashes.into_iter().enumerate() {
              if (touched_levels & (1u8 << lvl)) != 0 {
                set_active_hash_slot(active, lvl, slot);
              }
            }
          } else {
            *active_data = None;
            for lvl in 0..TILE_LEVEL_COUNT {
              if (touched_levels & (1u8 << lvl)) != 0 {
                clear_active_hash_slot(active, lvl);
              }
            }
          }
          res
        }
      };
    };
    self.append_leaf(entry, *leaf_hash)
  }
  pub(in crate::transparency) fn read_verified_entry(&self, tree_size: u64, seq: u64) -> Result<Option<LedgerEntry>, IntegrityError> {
    let Some(TileCoords { tile_idx, offset: off, width, .. }) = tile_coords(tree_size, seq, 0) else { return Ok(None) };
    let (entry, expected_leaf) = match &self.0 {
      LedgerTileStoreInner::HashIndex(_) => return Ok(None),
      LedgerTileStoreInner::Memory(levels) => {
        let Some(entry) = levels.read_data_slice(tile_idx, width).and_then(|s| s.get(off)).cloned() else { return Ok(None) };
        let Some(leaf) = levels.read_slice(0, tile_idx, width).and_then(|s| s.get(off)).copied() else { return Ok(None) };
        (entry, leaf)
      }
      LedgerTileStoreInner::External { store, active, active_data } => {
        let entry = if let Some(e) = active_data.as_ref().filter(|d| d.index == tile_idx && d.entries.len() > off).map(|d| d.entries[off].clone()) {
          e
        } else if let Some(e) = store.read_data_tile_entry(tile_idx, width, off)? {
          e
        } else {
          return Ok(None);
        };
        let leaf = if let Some(h) = active.first().and_then(Option::as_ref).filter(|t| t.index == tile_idx && t.hashes.len() > off).map(|t| t.hashes[off]) {
          h
        } else if let Some(h) = store.read_tile_hash(0, tile_idx, width, off)? {
          h
        } else {
          return Ok(None);
        };
        (entry, leaf)
      }
    };
    (entry.seq == seq).then_some(()).ok_or(IntegrityError::SequenceMismatch { index: off, expected: seq, actual: entry.seq })?;
    let computed = LedgerEntry::compute_entry_hash(entry.seq, &entry.prev_hash, &entry.payload_hash, &entry.kind);
    (entry.entry_hash == computed).then_some(()).ok_or(IntegrityError::EntryHashMismatch { index: off, expected: computed, actual: entry.entry_hash })?;
    check_digest("data tile leaf hash", expected_leaf, merkle_leaf_hash(&entry.entry_hash))?;
    Ok(Some(entry))
  }
  pub(in crate::transparency) fn has_leaf(&self, tree_size: u64, seq: u64, cache: &mut ProofTileCache) -> Result<bool, IntegrityError> {
    let Some(TileCoords { tile_idx, width, .. }) = tile_coords(tree_size, seq, 0) else { return Ok(false) };
    match &self.0 {
      LedgerTileStoreInner::HashIndex(_) => Ok(false),
      LedgerTileStoreInner::Memory(levels) => Ok(levels.read_slice(0, tile_idx, width).is_some()),
      LedgerTileStoreInner::External { .. } => Ok(self.complete_subtree_hash(tree_size, seq, 0, cache)?.is_some()),
    }
  }
  fn complete_subtree_hash(&self, tree_size: u64, lo: u64, height: u32, cache: &mut ProofTileCache) -> Result<Option<Blake3Hash>, IntegrityError> {
    let Some(TileCoords { level, tile_idx, offset: off, count, width }) = tile_coords(tree_size, lo, height) else { return Ok(None) };
    match &self.0 {
      LedgerTileStoreInner::HashIndex(index) => Ok(index.complete_subtree_hash(level, tile_idx, off, height % 8, width)),
      LedgerTileStoreInner::Memory(levels) => Ok(levels.complete_subtree_hash(level, tile_idx, off, height % 8, width)),
      LedgerTileStoreInner::External { store, active, .. } => match active.get(usize::from(level)).and_then(Option::as_ref).filter(|t| t.index == tile_idx && t.hashes.len() >= off + count) {
        Some(t) => Ok(t.complete_subtree_hash(off, height % 8, count)),
        None => tile_complete_subtree_hash(store.as_ref(), tree_size, lo, height, cache),
      },
    }
  }
  pub(in crate::transparency) fn subtree_hash(&self, tree_size: u64, pos: u64, hi: u64, cache: &mut ProofTileCache, only_if_fast: bool) -> Result<Option<Blake3Hash>, IntegrityError> {
    if !only_if_fast && matches!(self.0, LedgerTileStoreInner::HashIndex(_)) {
      return Ok(None);
    }
    if only_if_fast && !matches!(self.0, LedgerTileStoreInner::Memory(_) | LedgerTileStoreInner::HashIndex(_)) && hi - pos < TILE_WIDTH as u64 {
      return Ok(None);
    }
    tile_subtree_hash_with(pos, hi, |lo, h| self.complete_subtree_hash(tree_size, lo, h, cache))
  }
}
pub(in crate::transparency) fn build_inclusion_path_with<F: FnMut(u64, u64) -> Result<Option<Blake3Hash>, IntegrityError>>(
  target: u64, lo: u64, hi: u64, out: &mut Vec<Blake3Hash>, subtree: &mut F,
) -> Result<Option<()>, IntegrityError> {
  let true = hi - lo > 1 else { return Ok(Some(())) };
  let mid = lo + largest_power_of_two_less_than(hi - lo);
  let ((sub_lo, sub_hi), (sib_lo, sib_hi)) = if target < mid { ((lo, mid), (mid, hi)) } else { ((mid, hi), (lo, mid)) };
  let Some(()) = build_inclusion_path_with(target, sub_lo, sub_hi, out, subtree)? else { return Ok(None) };
  let Some(h) = subtree(sib_lo, sib_hi)? else { return Ok(None) };
  (out.push(h), Ok(Some(()))).1
}
pub(in crate::transparency) fn build_consistency_subproof_with<F: FnMut(u64, u64) -> Result<Option<Blake3Hash>, IntegrityError>>(
  m: u64, lo: u64, hi: u64, complete: bool, out: &mut Vec<Blake3Hash>, subtree: &mut F,
) -> Result<Option<()>, IntegrityError> {
  let n = hi - lo;
  let false = m == n else { return if complete { Ok(Some(())) } else { Ok(subtree(lo, hi)?.map(|h| out.push(h))) } };
  let (k, mid) = (largest_power_of_two_less_than(n), lo + largest_power_of_two_less_than(n));
  let (next_m, (sub_lo, sub_hi), next_complete, (sib_lo, sib_hi)) = if m <= k { (m, (lo, mid), complete, (mid, hi)) } else { (m - k, (mid, hi), false, (lo, mid)) };
  let Some(()) = build_consistency_subproof_with(next_m, sub_lo, sub_hi, next_complete, out, subtree)? else { return Ok(None) };
  let Some(h) = subtree(sib_lo, sib_hi)? else { return Ok(None) };
  (out.push(h), Ok(Some(()))).1
}
fn session_complete_subtree_hash(session: &mut dyn TileReadSession, tree_size: u64, lo: u64, height: u32) -> Result<Option<Blake3Hash>, IntegrityError> {
  let Some(TileCoords { level, tile_idx, offset, width, .. }) = tile_coords(tree_size, lo, height) else { return Ok(None) };
  session.read_complete_subtree_hash(level, tile_idx, width, offset, height % 8)
}
pub fn tile_merkle_root<S: MerkleTileStore + ?Sized>(store: &S, tree_size: u64) -> Result<Blake3Hash, IntegrityError> {
  let true = tree_size > 0 else { return Ok(merkle_empty_root()) };
  let mut root = None;
  store.with_tile_read_session(&mut |session| {
    root = tile_subtree_hash_with(0, tree_size, |lo, h| session_complete_subtree_hash(session, tree_size, lo, h))?;
    Ok(())
  })?;
  root.ok_or(IntegrityError::SequenceMismatch { index: 0, expected: tree_size, actual: 0 })
}
pub fn tile_inclusion_proof<S: MerkleTileStore + ?Sized>(store: &S, tree_size: u64, leaf_index: u64) -> Result<MerkleInclusionProof, IntegrityError> {
  (tree_size > 0 && leaf_index < tree_size).then_some(()).ok_or(IntegrityError::SequenceMismatch { index: 0, expected: tree_size, actual: leaf_index })?;
  let (mut hashes, mut ok, miss) = (Vec::new(), false, || IntegrityError::SequenceMismatch { index: 0, expected: leaf_index, actual: 0 });
  store.with_tile_read_session(&mut |session| {
    if session_complete_subtree_hash(session, tree_size, leaf_index, 0)?.is_none() {
      return Ok(());
    }
    let mut subtree = |lo: u64, hi: u64| tile_subtree_hash_with(lo, hi, |p, h| session_complete_subtree_hash(session, tree_size, p, h));
    ok = build_inclusion_path_with(leaf_index, 0, tree_size, &mut hashes, &mut subtree)?.is_some();
    Ok(())
  })?;
  ok.then_some(MerkleInclusionProof { leaf_index, tree_size, hashes }).ok_or_else(miss)
}
pub fn tile_consistency_proof<S: MerkleTileStore + ?Sized>(store: &S, old_size: u64, new_size: u64) -> Result<MerkleConsistencyProof, IntegrityError> {
  (old_size <= new_size).then_some(()).ok_or(IntegrityError::SequenceMismatch { index: 0, expected: old_size, actual: new_size })?;
  let true = (old_size > 0 && old_size < new_size) else { return Ok(MerkleConsistencyProof { old_size, new_size, hashes: Vec::new() }) };
  let (mut hashes, mut ok) = (Vec::new(), false);
  store.with_tile_read_session(&mut |session| {
    let mut subtree = |lo: u64, hi: u64| tile_subtree_hash_with(lo, hi, |p, h| session_complete_subtree_hash(session, new_size, p, h));
    ok = build_consistency_subproof_with(old_size, 0, new_size, true, &mut hashes, &mut subtree)?.is_some();
    Ok(())
  })?;
  ok.then_some(MerkleConsistencyProof { old_size, new_size, hashes }).ok_or(IntegrityError::SequenceMismatch { index: 0, expected: old_size, actual: 0 })
}
