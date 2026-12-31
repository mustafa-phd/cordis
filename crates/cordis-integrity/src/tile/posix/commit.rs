use super::*;
use crate::fxhash::FxHashSet;
use serde::Serialize;
use std::io::ErrorKind;

pub(super) type PreparedHashTile<'a> = IncomingTile<'a, (u8, u64), Blake3Hash>;

pub(super) enum HashIncoming<'a> {
  Empty,
  One(PreparedHashTile<'a>),
  Many(Vec<PreparedHashTile<'a>>),
}

pub(super) enum HashIncomingIter<'a> {
  One(Option<PreparedHashTile<'a>>),
  Many(std::vec::IntoIter<PreparedHashTile<'a>>),
}

impl<'a> Iterator for HashIncomingIter<'a> {
  type Item = PreparedHashTile<'a>;
  fn next(&mut self) -> Option<Self::Item> {
    match self {
      Self::One(item) => item.take(),
      Self::Many(iter) => iter.next(),
    }
  }
}

impl<'a> IntoIterator for HashIncoming<'a> {
  type Item = PreparedHashTile<'a>;
  type IntoIter = HashIncomingIter<'a>;
  fn into_iter(self) -> Self::IntoIter {
    match self {
      Self::Empty => HashIncomingIter::One(None),
      Self::One(tile) => HashIncomingIter::One(Some(tile)),
      Self::Many(tiles) => HashIncomingIter::Many(tiles.into_iter()),
    }
  }
}

impl PosixTileStore {
  fn check_full_prefix<V: PartialEq>(&self, full_rel: &Path, incoming: &[V], codec: &TileCodec<V>) -> Result<bool, IntegrityError> {
    let cmp = incoming.len().min(TILE_WIDTH);
    let Some(existing) = self.read_tile_file_with(full_rel, TILE_WIDTH, cmp, codec)? else { return Ok(false) };
    (existing[..cmp] == incoming[..cmp]).then_some(true).ok_or_else(|| tile_prefix_mismatch_err(self.root().join(full_rel).display().to_string(), true, codec.is_data))
  }
  pub(super) fn prune_superseded_partials_in(&self, pdir: &Path, width: usize) {
    let _ = self.root.with_dir(pdir, false, |c| {
      let is_stale = |n: &OsStr| {
        n.to_str().and_then(|s| parse_partial_width_bytes(s.as_bytes())).is_some_and(|w| w < width)
          || (width == TILE_WIDTH && (n == OsStr::new(WAL_FILE_NAME) || n.to_str().is_some_and(|s| s.starts_with(".tmp."))))
      };
      c.entries().into_iter().flatten().flatten().map(|e| e.file_name()).filter(|n| is_stale(n)).for_each(|n| _ = c.remove_file(Path::new(&n)));
      Ok(())
    });
    if width == TILE_WIDTH {
      self.root.remove_empty_dir(pdir);
    }
  }
  fn plan_tile<'a, K: TileKey, V: PartialEq + Clone + Serialize + DeserializeOwned>(
    &self, active_map: &FxHashMap<K, ActiveTile<V>>, tile: IncomingTile<'a, K, V>, codec: &TileCodec<V>, frame_buf: &mut Vec<u8>,
  ) -> Result<TileAction<'a, K, V>, IntegrityError> {
    let (start_w, wal_off, created_new, had_legacy, base_items, cached_paths) = if let Some(active) = active_map.get(&tile.key) {
      let fast_match = tile.prior_width == Some(active.items.len()) && tile.prefix_digest == Some(active.prefix_digest) && tile.items.len() >= active.items.len();
      if !fast_match {
        let cmp = active.items.len().min(tile.items.len());
        if active.items[..cmp] != tile.items[..cmp] {
          let full_rel = tile.key.full_rel(self)?;
          return Err(tile_prefix_mismatch_err(self.root().join(&full_rel).display().to_string(), false, codec.is_data));
        }
      }
      if tile.items.len() <= active.items.len() {
        return Ok(TileAction::NoOp { prune_pdir: None });
      }
      (active.items.len(), active.wal_len, false, false, None, None)
    } else {
      let full_rel = tile.key.full_rel(self)?;
      let pdir = partial_rel_dir_for(full_rel.clone());
      if self.check_full_prefix(&full_rel, tile.items, codec)? {
        return Ok(TileAction::NoOp { prune_pdir: Some((pdir, TILE_WIDTH)) });
      }
      let wal_rel = wal_rel_for_pdir(&pdir);
      let (mut existing, prev_len, had_wal) = match self.root.read_file(&wal_rel, codec.max_wal_bytes, codec.limit_kind)? {
        Some(raw) => {
          let (items, valid_len) = replay_wal::<V>(&raw, codec.max_rec_bytes, codec.validate_wal);
          (items, valid_len as u64, valid_len > 0)
        }
        None => (Vec::new(), 0, false),
      };
      let mut widest_legacy = 0usize;
      if !had_wal {
        self.for_each_partial_entry(&pdir, |w, pdir_cap, leaf, rel| {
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
          return Err(tile_prefix_mismatch_err(self.root().join(&wal_rel).display().to_string(), false, codec.is_data));
        }
      }
      if existing.len() >= tile.items.len() {
        return Ok(TileAction::NoOp { prune_pdir: (widest_legacy > 0).then_some((pdir, existing.len())) });
      }
      if had_wal { (existing.len(), prev_len, false, false, Some(existing), Some((full_rel, pdir))) } else { (0, 0, true, widest_legacy > 0, None, Some((full_rel, pdir))) }
    };
    if tile.items.len() == TILE_WIDTH {
      let (full_rel, pdir) = match cached_paths {
        Some(paths) => paths,
        None => {
          let full_rel = tile.key.full_rel(self)?;
          let pdir = partial_rel_dir_for(full_rel.clone());
          (full_rel, pdir)
        }
      };
      let bytes = tile.pre_encoded_full.map_or_else(|| (codec.encode_full)(tile.items).map(Cow::Owned), Ok)?;
      return Ok(TileAction::PromoteFull { key: tile.key, full_rel, pdir, bytes });
    }
    let delta_slice = &tile.items[start_w..];
    let frame_range = if delta_slice.len() == 1
      && let Some(encoded_entry) = tile.pre_encoded_entry
    {
      encode_single_wal_frame_into(start_w as u16, encoded_entry, codec.max_rec_bytes, codec.limit_kind, frame_buf)?
    } else {
      encode_wal_frame_into(start_w as u16, delta_slice, codec.max_rec_bytes, codec.limit_kind, frame_buf)?
    };
    Ok(TileAction::AppendWal {
      pending: PendingWal {
        key: tile.key,
        pdir: cached_paths.map(|(_, pdir)| pdir),
        prev_len: wal_off,
        created_new,
        had_legacy_partials: had_legacy,
        frame_range,
        base_items,
        delta_items: delta_slice,
      },
      prune_legacy_below: had_legacy.then_some(tile.items.len()),
    })
  }
  fn write_wal_append<K: TileKey>(&self, key: K, pdir: Option<&Path>, file_opt: &mut Option<Arc<File>>, prev_len: u64, frame: &[u8]) -> Result<u64, IntegrityError> {
    let reused = file_opt.is_some();
    let wal_rel_cache = if !reused {
      let wal_rel = match pdir {
        Some(dir) => wal_rel_for_pdir(dir),
        None => key.wal_rel(self)?,
      };
      *file_opt = self.root.open_wal_file(&wal_rel, true)?.map(Arc::new);
      Some(wal_rel)
    } else {
      None
    };
    let wal_rel_err = |io_err: std::io::Error| -> IntegrityError {
      let computed;
      let rel = match wal_rel_cache.as_deref() {
        Some(r) => r,
        None => {
          computed = pdir.map(wal_rel_for_pdir).unwrap_or_else(|| key.wal_rel_best_effort(self));
          &computed
        }
      };
      self.root.rel_err(rel, &io_err)
    };
    let f = file_opt.as_ref().ok_or_else(|| wal_rel_err(std::io::Error::new(ErrorKind::NotFound, "failed to open WAL file")))?;
    if !reused {
      let cur_len = f.metadata().map_err(wal_rel_err)?.len();
      if cur_len != prev_len {
        f.set_len(prev_len).map_err(wal_rel_err)?;
      }
    }
    write_all_at_offset(f, prev_len, frame).map_err(wal_rel_err)?;
    Ok(prev_len + frame.len() as u64)
  }
  pub(super) fn append_pending_wal<'a, K: TileKey, V>(
    &self, p: PendingWal<'a, K, V>, map: &mut FxHashMap<K, ActiveTile<V>>, frame_buf: &[u8], wal_rollbacks: &mut Vec<WalRollback>, synced_dirs: &mut FxHashSet<PathBuf>,
  ) -> Result<DoneWal<'a, K, V>, IntegrityError> {
    let mut file_opt = map.get_mut(&p.key).and_then(|e| e.wal_file.take());
    wal_rollbacks.push(WalRollback { key: p.key.rollback_key(), prev_len: p.prev_len, created_new: p.created_new, had_legacy_partials: p.had_legacy_partials });
    let new_len = self.write_wal_append(p.key, p.pdir.as_deref(), &mut file_opt, p.prev_len, &frame_buf[p.frame_range])?;
    if p.created_new {
      let pdir = match p.pdir {
        Some(dir) => dir,
        None => p.key.pdir(self)?,
      };
      synced_dirs.insert(pdir);
    }
    Ok(DoneWal { key: p.key, base_items: p.base_items, delta_items: p.delta_items, wal_file: file_opt, wal_len: new_len })
  }
  pub(super) fn commit_tiles<'a>(
    &self, incoming_data: impl IntoIterator<Item = IncomingTile<'a, u64, LedgerEntry>>, incoming_hashes: impl IntoIterator<Item = PreparedHashTile<'a>>,
  ) -> Result<(), IntegrityError> {
    let (_guard, lock_file) = (self.root.lock_stripe(fx_hash_str(&self.prefix)), self.root.lock_exclusive(&self.write_lock_rel)?);
    let mut index_guard = self.active.write().unwrap_or_else(PoisonError::into_inner);
    let index = &mut *index_guard;
    let disk_gen = read_lock_gen(&lock_file);
    if disk_gen != index.local_gen {
      index.hash_tiles.clear();
      index.data_tiles.clear();
      index.local_gen = disk_gen;
    }
    let mut scratch_guard = CommitScratchGuard::new(&mut index.scratch);
    let scratch = &mut *scratch_guard;
    let (mut data_batch, mut hash_batch) = (DomainBatch::<u64, LedgerEntry, 1>::default(), DomainBatch::<(u8, u64), Blake3Hash, 8>::default());
    for d in incoming_data {
      let a = self.plan_tile(&index.data_tiles, d, &DATA_CODEC, &mut scratch.frame_buf)?;
      data_batch.stage(self, a, &mut scratch.staged_full, &mut scratch.prunes, &mut scratch.data_promoted)?;
    }
    for tile in incoming_hashes {
      let a = self.plan_tile(&index.hash_tiles, tile, &HASH_CODEC, &mut scratch.frame_buf)?;
      hash_batch.stage(self, a, &mut scratch.staged_full, &mut scratch.prunes, &mut scratch.hash_promoted)?;
    }
    let commit_res: Result<(), IntegrityError> = (|| {
      data_batch.append(self, &mut index.data_tiles, &scratch.frame_buf, &mut scratch.wal_rollbacks, &mut scratch.synced_dirs)?;
      hash_batch.append(self, &mut index.hash_tiles, &scratch.frame_buf, &mut scratch.wal_rollbacks, &mut scratch.synced_dirs)?;
      data_batch.sync_wals(self)?;
      hash_batch.sync_wals(self)?;
      for (staged, target) in scratch.staged_full.drain(..) {
        let parent_rel = self.root.publish_temp(&staged, &target)?;
        scratch.synced_dirs.insert(parent_rel.to_path_buf());
        scratch.published_full.push(target);
      }
      scratch.synced_dirs.iter().try_for_each(|dir| self.root.sync_dir(dir))
    })();
    if let Err(err) = commit_res {
      drop((data_batch, hash_batch));
      scratch.published_full.iter().rev().for_each(|t| _ = self.root.remove_file(t));
      for rb in scratch.wal_rollbacks.drain(..).rev() {
        match rb.key {
          WalRollbackKey::Hash(key) => _ = index.hash_tiles.remove(&key),
          WalRollbackKey::Data(idx) => _ = index.data_tiles.remove(&idx),
        }
        if let Ok((pdir, wal_rel)) = rb.key.pdir_and_wal_rel(self) {
          if rb.created_new {
            let _ = self.root.remove_file(&wal_rel);
            if !rb.had_legacy_partials {
              self.root.remove_empty_dir(&pdir);
            }
          } else if let Ok(Some(f)) = self.root.open_wal_file(&wal_rel, false) {
            let _ = f.set_len(rb.prev_len).and_then(|()| f.sync_data());
          }
        }
      }
      return Err(err);
    }
    data_batch.finish(&mut index.data_tiles, &mut scratch.data_promoted, &DATA_CODEC);
    hash_batch.finish(&mut index.hash_tiles, &mut scratch.hash_promoted, &HASH_CODEC);
    scratch.prunes.drain(..).for_each(|(pdir, w)| self.prune_superseded_partials_in(&pdir, w));
    let next_gen = index.local_gen.wrapping_add(1);
    if let Err(err) = write_lock_gen(&self.root, &self.write_lock_rel, &lock_file, next_gen) {
      index.hash_tiles.clear();
      index.data_tiles.clear();
      return Err(err);
    }
    index.local_gen = next_gen;
    Ok(())
  }
  pub(super) fn stage_tile_action<'a, K: TileKey, V>(
    &self, action: TileAction<'a, K, V>, staged_full: &mut Vec<(crate::fs_confinement::TempFileGuard, PathBuf)>, prunes: &mut Vec<(PathBuf, usize)>, on_promote: impl FnOnce(K),
    on_pending: impl FnOnce(PendingWal<'a, K, V>),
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
          let pdir = match &pending.pdir {
            Some(dir) => dir.clone(),
            None => pending.key.pdir(self)?,
          };
          prunes.push((pdir, w));
        }
        on_pending(pending);
      }
    }
    Ok(())
  }
  pub(super) fn prepare_data_tile<'a>(
    index: u64, entries: &'a [LedgerEntry], pre_encoded_full: Option<Cow<'a, [u8]>>, pre_encoded_entry: Option<&'a [u8]>, prior_width: Option<usize>, prefix_digest: Option<Blake3Hash>,
  ) -> IncomingTile<'a, u64, LedgerEntry> {
    IncomingTile { key: index, items: entries, pre_encoded_full, pre_encoded_entry, prior_width, prefix_digest }
  }
  pub(super) fn prepare_hash_tiles<'a>(batch: &[TileWrite<'a>]) -> Result<Vec<PreparedHashTile<'a>>, IntegrityError> {
    let mut coalesced = coalesce_tile_batch(batch)?;
    coalesced.sort_by(|a, b| b.level.cmp(&a.level).then_with(|| (a.hashes.len() == TILE_WIDTH).cmp(&(b.hashes.len() == TILE_WIDTH))));
    Ok(
      coalesced
        .into_iter()
        .map(|tile| IncomingTile { key: (tile.level, tile.index), items: tile.hashes, pre_encoded_full: None, pre_encoded_entry: None, prior_width: None, prefix_digest: None })
        .collect(),
    )
  }
  pub(super) fn prepare_hash_appends<'a>(batch: &[TileAppend<'a>]) -> Result<HashIncoming<'a>, IntegrityError> {
    match batch {
      [] => Ok(HashIncoming::Empty),
      [t] => Ok(HashIncoming::One(IncomingTile {
        key: (t.level, t.index),
        items: t.hashes,
        pre_encoded_full: None,
        pre_encoded_entry: None,
        prior_width: Some(t.prior_width),
        prefix_digest: t.prefix_digest,
      })),
      _ => {
        let mut out: Vec<PreparedHashTile<'a>> = Vec::with_capacity(batch.len());
        let mut seen = InlineMap::<(u8, u64), usize, 16>::new();
        for &t in batch {
          if let Some(&pos) = seen.get(&(t.level, t.index)) {
            check_tile_prefix_compatible(t.level, t.index, out[pos].items, t.hashes)?;
            if t.hashes.len() > out[pos].items.len() {
              out[pos].items = t.hashes;
            }
            out[pos].prior_width = None;
            out[pos].prefix_digest = None;
          } else {
            seen.insert((t.level, t.index), out.len());
            out.push(IncomingTile { key: (t.level, t.index), items: t.hashes, pre_encoded_full: None, pre_encoded_entry: None, prior_width: Some(t.prior_width), prefix_digest: t.prefix_digest });
          }
        }
        out.sort_by(|a, b| b.key.0.cmp(&a.key.0).then_with(|| (a.items.len() == TILE_WIDTH).cmp(&(b.items.len() == TILE_WIDTH))));
        Ok(HashIncoming::Many(out))
      }
    }
  }
}
