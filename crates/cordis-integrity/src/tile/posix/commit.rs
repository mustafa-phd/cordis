use super::*;
use serde::Serialize;
use std::collections::HashSet;
use std::io::{ErrorKind, Seek as _, SeekFrom, Write as _};

type PreparedHashTile<'a> = IncomingTile<'a, (u8, u64), Blake3Hash>;
struct CoalescedHashAppend<'a> {
  level: u8,
  index: u64,
  hashes: &'a [Blake3Hash],
  prior_width: Option<usize>,
  prefix_digest: Option<Blake3Hash>,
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
  fn plan_tile<'a, K: Eq + Hash, V: PartialEq + Clone + Serialize + DeserializeOwned>(
    &self, active_map: &FxHashMap<K, ActiveTile<V>>, tile: IncomingTile<'a, K, V>, codec: &TileCodec<V>,
  ) -> Result<TileAction<'a, K, V>, IntegrityError> {
    let (start_w, wal_off, created_new, had_legacy, base_items) = if let Some(active) = active_map.get(&tile.key) {
      let fast_match = tile.prior_width == Some(active.items.len()) && tile.prefix_digest == Some(active.prefix_digest) && tile.items.len() >= active.items.len();
      if !fast_match {
        let cmp = active.items.len().min(tile.items.len());
        if active.items[..cmp] != tile.items[..cmp] {
          return Err(tile_prefix_mismatch_err(self.root().join(&tile.full_rel).display().to_string(), false, codec.is_data));
        }
      }
      if tile.items.len() <= active.items.len() {
        return Ok(TileAction::NoOp { prune_pdir: None });
      }
      (active.items.len(), active.wal_len, false, false, None)
    } else {
      if self.check_full_prefix(&tile.full_rel, tile.items, codec)? {
        return Ok(TileAction::NoOp { prune_pdir: Some((tile.pdir, TILE_WIDTH)) });
      }
      let (mut existing, prev_len, had_wal) = match self.root.read_file(&tile.wal_rel, codec.max_wal_bytes, codec.limit_kind)? {
        Some(raw) => {
          let (items, valid_len) = replay_wal::<V>(&raw, codec.max_rec_bytes, codec.validate_wal);
          (items, valid_len as u64, valid_len > 0)
        }
        None => (Vec::new(), 0, false),
      };
      let mut widest_legacy = 0usize;
      if !had_wal {
        self.for_each_partial_entry(&tile.pdir, |w, pdir_cap, leaf, rel| {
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
          return Err(tile_prefix_mismatch_err(self.root().join(&tile.wal_rel).display().to_string(), false, codec.is_data));
        }
      }
      if existing.len() >= tile.items.len() {
        return Ok(TileAction::NoOp { prune_pdir: (widest_legacy > 0).then_some((tile.pdir, existing.len())) });
      }
      if had_wal { (existing.len(), prev_len, false, false, Some(existing)) } else { (0, 0, true, widest_legacy > 0, None) }
    };
    if tile.items.len() == TILE_WIDTH {
      let bytes = tile.pre_encoded_full.map_or_else(|| (codec.encode_full)(tile.items).map(Cow::Owned), Ok)?;
      return Ok(TileAction::PromoteFull { key: tile.key, full_rel: tile.full_rel, pdir: tile.pdir, bytes });
    }
    let delta_slice = &tile.items[start_w..];
    let frame = if delta_slice.len() == 1
      && let Some(encoded_entry) = tile.pre_encoded_entry
    {
      encode_single_wal_frame(start_w as u16, encoded_entry, codec.max_rec_bytes, codec.limit_kind)?
    } else {
      encode_wal_frame(start_w as u16, delta_slice, codec.max_rec_bytes, codec.limit_kind)?
    };
    Ok(TileAction::AppendWal {
      pending: PendingWal {
        key: tile.key,
        pdir: tile.pdir,
        wal_rel: tile.wal_rel,
        prev_len: wal_off,
        created_new,
        had_legacy_partials: had_legacy,
        frame,
        base_items,
        delta_items: delta_slice.to_vec(),
      },
      prune_legacy_below: had_legacy.then_some(tile.items.len()),
    })
  }
  fn write_wal_append(&self, file_opt: &mut Option<Arc<File>>, wal_rel: &Path, prev_len: u64, frame: &[u8]) -> Result<u64, IntegrityError> {
    let reused = file_opt.is_some();
    if !reused {
      *file_opt = self.root.open_wal_file(wal_rel, true)?.map(Arc::new);
    }
    let f = file_opt.as_ref().ok_or_else(|| self.root.rel_err(wal_rel, &std::io::Error::new(ErrorKind::NotFound, "failed to open WAL file")))?;
    let mut writer: &File = f.as_ref();
    if !reused {
      let cur_len = writer.metadata().map_err(|e| self.root.rel_err(wal_rel, &e))?.len();
      if cur_len != prev_len {
        writer.set_len(prev_len).map_err(|e| self.root.rel_err(wal_rel, &e))?;
      }
    }
    writer.seek(SeekFrom::Start(prev_len)).and_then(|_| writer.write_all(frame)).map_err(|e| self.root.rel_err(wal_rel, &e))?;
    Ok(prev_len + frame.len() as u64)
  }
  pub(super) fn append_pending_wal<K: Eq + Hash + Copy, V>(
    &self, p: PendingWal<K, V>, map: &mut FxHashMap<K, ActiveTile<V>>, rb_key: WalRollbackKey, wal_rollbacks: &mut Vec<WalRollback>, synced_dirs: &mut HashSet<PathBuf>,
  ) -> Result<DoneWal<K, V>, IntegrityError> {
    let mut file_opt = map.get_mut(&p.key).and_then(|e| e.wal_file.take());
    wal_rollbacks.push(WalRollback { key: rb_key, pdir: p.pdir.clone(), wal_rel: p.wal_rel.clone(), prev_len: p.prev_len, created_new: p.created_new, had_legacy_partials: p.had_legacy_partials });
    let new_len = self.write_wal_append(&mut file_opt, &p.wal_rel, p.prev_len, &p.frame)?;
    if p.created_new {
      synced_dirs.insert(p.pdir);
    }
    Ok(DoneWal { key: p.key, wal_rel: p.wal_rel, base_items: p.base_items, delta_items: p.delta_items, wal_file: file_opt, wal_len: new_len })
  }
  pub(super) fn commit_tiles(&self, incoming_data: Vec<IncomingTile<'_, u64, LedgerEntry>>, incoming_hashes: Vec<IncomingTile<'_, (u8, u64), Blake3Hash>>) -> Result<(), IntegrityError> {
    let (_guard, mut lock_file) = (self.root.lock_stripe(fx_hash_str(&self.prefix)), self.root.lock_exclusive(&self.write_lock_rel)?);
    let mut index = self.active.write().unwrap_or_else(PoisonError::into_inner);
    let disk_gen = read_lock_gen(&lock_file);
    if disk_gen != index.local_gen {
      index.hash_tiles.clear();
      index.data_tiles.clear();
      index.local_gen = disk_gen;
    }
    let (mut staged_full, mut prunes, mut data_batch, mut hash_batch) = (Vec::new(), Vec::new(), DomainBatch::default(), DomainBatch::default());
    for d in incoming_data {
      let a = self.plan_tile(&index.data_tiles, d, &DATA_CODEC)?;
      data_batch.stage(self, a, &mut staged_full, &mut prunes)?;
    }
    for tile in incoming_hashes {
      let a = self.plan_tile(&index.hash_tiles, tile, &HASH_CODEC)?;
      hash_batch.stage(self, a, &mut staged_full, &mut prunes)?;
    }
    let mut wal_rollbacks: Vec<WalRollback> = Vec::with_capacity(hash_batch.pending.len() + data_batch.pending.len());
    let mut published_full: Vec<PathBuf> = Vec::with_capacity(staged_full.len());
    let mut synced_dirs: HashSet<PathBuf> = HashSet::with_capacity(staged_full.len());
    let commit_res: Result<(), IntegrityError> = (|| {
      data_batch.append(self, &mut index.data_tiles, WalRollbackKey::Data, &mut wal_rollbacks, &mut synced_dirs)?;
      hash_batch.append(self, &mut index.hash_tiles, WalRollbackKey::Hash, &mut wal_rollbacks, &mut synced_dirs)?;
      data_batch.sync_wals(self)?;
      hash_batch.sync_wals(self)?;
      for (staged, target) in staged_full {
        let parent_rel = self.root.publish_temp(&staged, &target)?;
        synced_dirs.insert(parent_rel.to_path_buf());
        published_full.push(target);
      }
      synced_dirs.iter().try_for_each(|dir| self.root.sync_dir(dir))
    })();
    if let Err(err) = commit_res {
      drop((data_batch, hash_batch));
      published_full.iter().rev().for_each(|t| _ = self.root.remove_file(t));
      for rb in wal_rollbacks.into_iter().rev() {
        match rb.key {
          WalRollbackKey::Hash(key) => _ = index.hash_tiles.remove(&key),
          WalRollbackKey::Data(idx) => _ = index.data_tiles.remove(&idx),
        }
        if rb.created_new {
          let _ = self.root.remove_file(&rb.wal_rel);
          if !rb.had_legacy_partials {
            self.root.remove_empty_dir(&rb.pdir);
          }
        } else if let Ok(Some(f)) = self.root.open_wal_file(&rb.wal_rel, false) {
          let _ = f.set_len(rb.prev_len).and_then(|()| f.sync_data());
        }
      }
      return Err(err);
    }
    data_batch.finish(&mut index.data_tiles, &DATA_CODEC);
    hash_batch.finish(&mut index.hash_tiles, &HASH_CODEC);
    prunes.into_iter().for_each(|(pdir, w)| self.prune_superseded_partials_in(&pdir, w));
    let next_gen = index.local_gen.wrapping_add(1);
    if let Err(err) = write_lock_gen(&self.root, &self.write_lock_rel, &mut lock_file, next_gen) {
      index.hash_tiles.clear();
      index.data_tiles.clear();
      return Err(err);
    }
    index.local_gen = next_gen;
    Ok(())
  }
  pub(super) fn stage_tile_action<K, V>(
    &self, action: TileAction<'_, K, V>, staged_full: &mut Vec<(crate::fs_confinement::TempFileGuard, PathBuf)>, prunes: &mut Vec<(PathBuf, usize)>, on_promote: impl FnOnce(K),
    on_pending: impl FnOnce(PendingWal<K, V>),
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
          prunes.push((pending.pdir.clone(), w));
        }
        on_pending(pending);
      }
    }
    Ok(())
  }
  pub(super) fn prepare_data_tile<'a>(
    &self, index: u64, entries: &'a [LedgerEntry], pre_encoded_full: Option<Cow<'a, [u8]>>, pre_encoded_entry: Option<&'a [u8]>, prior_width: Option<usize>, prefix_digest: Option<Blake3Hash>,
  ) -> Result<IncomingTile<'a, u64, LedgerEntry>, IntegrityError> {
    let full_rel = self.data_tile_rel_path(index, TILE_WIDTH)?;
    let pdir = partial_rel_dir_for(full_rel.clone());
    let wal_rel = wal_rel_for_pdir(&pdir);
    Ok(IncomingTile { key: index, items: entries, full_rel, pdir, wal_rel, pre_encoded_full, pre_encoded_entry, prior_width, prefix_digest })
  }
  pub(super) fn prepare_hash_tiles<'a>(&self, batch: &[TileWrite<'a>]) -> Result<Vec<PreparedHashTile<'a>>, IntegrityError> {
    let mut coalesced = coalesce_tile_batch(batch)?;
    coalesced.sort_by(|a, b| b.level.cmp(&a.level).then_with(|| (a.hashes.len() == TILE_WIDTH).cmp(&(b.hashes.len() == TILE_WIDTH))));
    coalesced
      .into_iter()
      .map(|tile| {
        let full_rel = self.tile_rel_path(tile.level, tile.index, TILE_WIDTH)?;
        let pdir = partial_rel_dir_for(full_rel.clone());
        let wal_rel = wal_rel_for_pdir(&pdir);
        Ok(IncomingTile { key: (tile.level, tile.index), items: tile.hashes, full_rel, pdir, wal_rel, pre_encoded_full: None, pre_encoded_entry: None, prior_width: None, prefix_digest: None })
      })
      .collect()
  }
  pub(super) fn prepare_hash_appends<'a>(&self, batch: &[TileAppend<'a>]) -> Result<Vec<PreparedHashTile<'a>>, IntegrityError> {
    let mut out: Vec<CoalescedHashAppend<'a>> = Vec::with_capacity(batch.len());
    let mut seen = InlineMap::<(u8, u64), usize, 16>::new();
    for &t in batch {
      if let Some(&pos) = seen.get(&(t.level, t.index)) {
        check_tile_prefix_compatible(t.level, t.index, out[pos].hashes, t.hashes)?;
        if t.hashes.len() > out[pos].hashes.len() {
          out[pos].hashes = t.hashes;
        }
        out[pos].prior_width = None;
        out[pos].prefix_digest = None;
      } else {
        seen.insert((t.level, t.index), out.len());
        out.push(CoalescedHashAppend { level: t.level, index: t.index, hashes: t.hashes, prior_width: Some(t.prior_width), prefix_digest: t.prefix_digest });
      }
    }
    out.sort_by(|a, b| b.level.cmp(&a.level).then_with(|| (a.hashes.len() == TILE_WIDTH).cmp(&(b.hashes.len() == TILE_WIDTH))));
    out
      .into_iter()
      .map(|CoalescedHashAppend { level, index, hashes: items, prior_width, prefix_digest }| {
        let full_rel = self.tile_rel_path(level, index, TILE_WIDTH)?;
        let pdir = partial_rel_dir_for(full_rel.clone());
        let wal_rel = wal_rel_for_pdir(&pdir);
        Ok(IncomingTile { key: (level, index), items, full_rel, pdir, wal_rel, pre_encoded_full: None, pre_encoded_entry: None, prior_width, prefix_digest })
      })
      .collect()
  }
}
