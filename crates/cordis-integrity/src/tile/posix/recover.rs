use super::*;
use crate::fs_confinement::{open_dir_step, sweep_temp_files};
use std::io::ErrorKind;

impl PosixTileStore {
  fn recover_wal_list<K: Eq + Hash, V: DeserializeOwned>(&self, found: Vec<(K, PathBuf, PathBuf)>, codec: &TileCodec<V>, map: &mut FxHashMap<K, ActiveTile<V>>) -> Result<(), IntegrityError> {
    for (key, pdir, wal_rel) in found {
      let Some(raw) = self.root.read_file(&wal_rel, codec.max_wal_bytes, codec.limit_kind)? else { continue };
      let (mut items, valid_len) = replay_wal::<V>(&raw, codec.max_rec_bytes, codec.validate_wal);
      let mut wal_file = None;
      if valid_len < raw.len() {
        if valid_len == 0 {
          let _ = self.root.remove_file(&wal_rel);
          self.root.remove_empty_dir(&pdir);
          continue;
        }
        if let Some(f) = self.root.open_wal_file(&wal_rel, false)? {
          f.set_len(valid_len as u64).and_then(|()| f.sync_data()).map_err(|e| self.root.rel_err(&wal_rel, &e))?;
          wal_file = Some(Arc::new(f));
        }
      }
      if !items.is_empty() {
        if wal_file.is_none() {
          wal_file = self.root.open_wal_file(&wal_rel, false)?.map(Arc::new);
        }
        items.reserve(TILE_WIDTH.saturating_sub(items.len()));
        let prefix_digest = (codec.fold_prefix_digest)(Blake3Hash::ZERO, &items);
        map.insert(key, ActiveTile { items, wal_file, wal_len: valid_len as u64, prefix_digest });
      }
    }
    Ok(())
  }
  pub(super) fn recover_wals(&self) -> Result<(), IntegrityError> {
    let base = self.tile_base_rel();
    if self.root.with_dir(&base, false, |_| Ok(()))?.is_none() {
      return Ok(());
    }
    let (_guard, lock_file) = (self.root.lock_stripe(fx_hash_str(&self.prefix)), self.root.lock_exclusive(&self.write_lock_rel)?);
    let mut found_hash: Vec<((u8, u64), PathBuf, PathBuf)> = Vec::new();
    let mut found_data: Vec<(u64, PathBuf, PathBuf)> = Vec::new();
    let mut superseded_pdirs: Vec<PathBuf> = Vec::new();
    let _ = self.root.with_dir(&base, false, |tile_dir| {
      let _ = sweep_temp_files(tile_dir, ".tmp.");
      let mut scan = |seg: &str, on_active: &mut dyn FnMut(u64, PathBuf, PathBuf)| {
        if let Ok(sub) = open_dir_step(tile_dir, OsStr::new(seg), false) {
          Self::scan_wal_tree(&sub, &base.join(seg), 0, &mut |idx, full_exists, pdir, wal_rel| {
            if full_exists { superseded_pdirs.push(pdir) } else { on_active(idx, pdir, wal_rel) }
          });
        }
      };
      for level in 0..=MAX_TILE_LEVEL {
        scan(&level.to_string(), &mut |idx, pdir, wal_rel| found_hash.push(((level, idx), pdir, wal_rel)));
      }
      scan("data", &mut |idx, pdir, wal_rel| found_data.push((idx, pdir, wal_rel)));
      Ok(())
    });
    let mut index = self.active.write().unwrap_or_else(PoisonError::into_inner);
    index.local_gen = read_lock_gen(&lock_file);
    for pdir in superseded_pdirs {
      self.prune_superseded_partials_in(&pdir, TILE_WIDTH);
    }
    self.recover_wal_list(found_hash, &HASH_CODEC, &mut index.hash_tiles)?;
    self.recover_wal_list(found_data, &DATA_CODEC, &mut index.data_tiles)?;
    Ok(())
  }
  fn scan_wal_tree(dir: &CapDir, rel_dir: &Path, acc: u64, on_wal: &mut impl FnMut(u64, bool, PathBuf, PathBuf)) {
    let _ = sweep_temp_files(dir, ".tmp.");
    let Ok(entries) = dir.entries() else { return };
    for entry in entries.flatten() {
      let Ok(ft) = entry.file_type() else { continue };
      if !ft.is_dir() {
        continue;
      }
      let name = entry.file_name();
      let Some(s) = name.to_str() else { continue };
      if let Some(rest) = s.strip_prefix('x')
        && let Some(chunk) = parse_3_digits(rest.as_bytes())
        && let Some(next_acc) = acc.checked_mul(1000).and_then(|v| v.checked_add(chunk))
        && let Ok(child) = open_dir_step(dir, &name, false)
      {
        Self::scan_wal_tree(&child, &rel_dir.join(&name), next_acc, on_wal);
      } else if let Some(stem) = s.strip_suffix(".p")
        && let Some(chunk) = parse_3_digits(stem.as_bytes())
        && let Some(idx) = acc.checked_mul(1000).and_then(|v| v.checked_add(chunk))
        && let Ok(pdir_cap) = open_dir_step(dir, &name, false)
      {
        let _ = sweep_temp_files(&pdir_cap, ".tmp.");
        if pdir_cap.symlink_metadata(Path::new(WAL_FILE_NAME)).is_ok_and(|m| m.is_file()) {
          let full_exists = dir.symlink_metadata(Path::new(stem)).is_ok_and(|m| m.is_file());
          let pdir_rel = rel_dir.join(&name);
          let wal_rel = wal_rel_for_pdir(&pdir_rel);
          on_wal(idx, full_exists, pdir_rel, wal_rel);
        }
      }
    }
  }
  fn for_each_partial_in_dir(&self, pdir_cap: &CapDir, pdir: &Path, mut f: impl FnMut(usize, std::ffi::OsString) -> Result<(), IntegrityError>) -> Result<(), IntegrityError> {
    let entries = match pdir_cap.entries() {
      Ok(it) => it,
      Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
      Err(e) => return Err(self.root.rel_err(pdir, &e)),
    };
    for entry in entries {
      let name = match entry {
        Ok(e) => e.file_name(),
        Err(e) if e.kind() == ErrorKind::NotFound => continue,
        Err(e) => return Err(self.root.rel_err(pdir, &e)),
      };
      if let Some(w) = name.to_str().and_then(|s| parse_partial_width_bytes(s.as_bytes())) {
        f(w, name)?;
      }
    }
    Ok(())
  }
  pub(super) fn for_each_partial_entry(&self, pdir: &Path, mut f: impl FnMut(usize, &CapDir, &OsStr, PathBuf) -> Result<(), IntegrityError>) -> Result<(), IntegrityError> {
    self.root.with_dir(pdir, false, |pdir_cap| self.for_each_partial_in_dir(pdir_cap, pdir, |w, name| f(w, pdir_cap, &name, pdir.join(&name))))?;
    Ok(())
  }
  pub(super) fn read_tile_with<V: DeserializeOwned>(&self, full_rel: &Path, pdir: &Path, width: usize, codec: &TileCodec<V>) -> Result<Option<Vec<V>>, IntegrityError> {
    enum PartialProbe<T> {
      Found(T),
      Retry,
      Empty,
    }
    let true = width < TILE_WIDTH else { return self.read_tile_file_with(full_rel, TILE_WIDTH, width, codec) };
    let mut retried_empty = false;
    for _ in 0..8 {
      if let Some(v) = self.read_tile_file_with(full_rel, TILE_WIDTH, width, codec)? {
        return Ok(Some(v));
      }
      let probe = self
        .root
        .with_dir(pdir, false, |pdir_cap| {
          let wal_rel = wal_rel_for_pdir(pdir);
          if let Some(bytes) = self.root.read_leaf(pdir_cap, &wal_rel, OsStr::new(WAL_FILE_NAME), codec.max_wal_bytes, codec.limit_kind)? {
            let (mut items, _) = replay_wal::<V>(&bytes, codec.max_rec_bytes, codec.validate_wal);
            if items.len() >= width {
              items.truncate(width);
              return Ok(PartialProbe::Found(items));
            }
          }
          let exact_name = width.to_string();
          let exact_leaf = OsStr::new(&exact_name);
          if let Some(v) = self.read_tile_leaf_with(pdir_cap, &pdir.join(exact_leaf), exact_leaf, width, width, codec)? {
            return Ok(PartialProbe::Found(v));
          }
          let mut widest: Option<(usize, std::ffi::OsString)> = None;
          self.for_each_partial_in_dir(pdir_cap, pdir, |w, name| {
            if w > width && widest.as_ref().is_none_or(|(b, _)| w > *b) {
              widest = Some((w, name));
            }
            Ok(())
          })?;
          let Some((w, wider_leaf)) = widest else { return Ok(PartialProbe::Empty) };
          Ok(match self.read_tile_leaf_with(pdir_cap, &pdir.join(&wider_leaf), &wider_leaf, w, width, codec)? {
            Some(v) => PartialProbe::Found(v),
            None => PartialProbe::Retry,
          })
        })?
        .unwrap_or(PartialProbe::Empty);
      match probe {
        PartialProbe::Found(v) => return Ok(Some(v)),
        PartialProbe::Retry => continue,
        PartialProbe::Empty => {
          let false = core::mem::replace(&mut retried_empty, true) else { return Ok(None) };
        }
      }
    }
    self.read_tile_file_with(full_rel, TILE_WIDTH, width, codec)
  }
}
