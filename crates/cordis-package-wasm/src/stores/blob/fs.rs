use super::{
  BlobBackend, BlobContainerMetadata, BlobObjectId, BlobObjectMetadata, BlobQuotaConfig, BlobReadStream, BlobWriteStream, QuotaTotals, check_in_flight_quotas, check_move_dest_quotas,
  check_object_size, check_put_quotas, resolve_inclusive_range,
};
use crate::safe_open::{CapDir, SafeOpenOptions, create_dir_all_nofollow, is_symlink_io_error, open_file_nofollow_in_dir};
use cordis_core::lock::lock;
use cordis_http::Bytes;
use cordis_integrity::fxhash::{FxHashMap, FxHashSet};
use std::{
  io::{ErrorKind, Read, Seek, SeekFrom, Write},
  path::Path,
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
  },
  time::UNIX_EPOCH,
};

const TEMP_PREFIX: &str = ".cordis-blob-tmp-";
const TOMBSTONE_PREFIX: &str = ".cordis-blob-tmp-del-";
const WRITE_QUOTA_QUANTUM_BYTES: u64 = 1024 * 1024;
const CLEAR_BATCH_SIZE: usize = 64;

type ContainerIoGenDir = (Arc<Mutex<()>>, u64, Arc<CapDir>);

struct FsContainerStats {
  generation: u64,
  dir: Arc<CapDir>,
  alive: Arc<AtomicBool>,
  io_lock: Arc<Mutex<()>>,
  bytes: u64,
  in_flight_bytes: u64,
  objects: FxHashMap<String, u64>,
}

impl FsContainerStats {
  fn new(generation: u64, dir: Arc<CapDir>) -> Self {
    Self { generation, dir, alive: Arc::new(AtomicBool::new(true)), io_lock: Arc::new(Mutex::new(())), bytes: 0, in_flight_bytes: 0, objects: FxHashMap::default() }
  }
  fn totals(&self) -> QuotaTotals {
    QuotaTotals { bytes: self.bytes, in_flight_bytes: self.in_flight_bytes, objects: self.objects.len() }
  }
}

#[derive(Default)]
struct FsQuotaState {
  containers: FxHashMap<String, FsContainerStats>,
  creating_containers: FxHashSet<String>,
  next_generation: u64,
  total_bytes: u64,
  total_in_flight_bytes: u64,
  total_objects: usize,
  in_flight_streams: usize,
}

impl FsQuotaState {
  fn alloc_generation(&mut self) -> u64 {
    let generation = self.next_generation.max(1);
    self.next_generation = generation.saturating_add(1);
    generation
  }
  fn totals(&self) -> QuotaTotals {
    QuotaTotals { bytes: self.total_bytes, in_flight_bytes: self.total_in_flight_bytes, objects: self.total_objects }
  }
  fn container(&self, name: &str) -> Result<&FsContainerStats, String> {
    self.containers.get(name).ok_or_else(|| format!("blob container \"{name}\" does not exist"))
  }
  fn container_with_gen(&self, name: &str, generation: u64) -> Result<&FsContainerStats, String> {
    match self.containers.get(name) {
      Some(stats) if stats.generation == generation => Ok(stats),
      _ => Err(format!("blob container \"{name}\" does not exist")),
    }
  }
  fn check_put(&self, quotas: &BlobQuotaConfig, container: (&str, u64), object: &str, existing_len: Option<u64>, new_len: u64) -> Result<(), String> {
    check_put_quotas(quotas, container.0, object, self.container_with_gen(container.0, container.1)?.totals(), self.totals(), existing_len, new_len)
  }
  fn check_put_excluding_reserved(&self, quotas: &BlobQuotaConfig, container: (&str, u64), object: &str, existing_len: Option<u64>, reserved: u64, new_len: u64) -> Result<(), String> {
    let mut c = self.container_with_gen(container.0, container.1)?.totals();
    let mut total = self.totals();
    c.in_flight_bytes = c.in_flight_bytes.saturating_sub(reserved);
    total.in_flight_bytes = total.in_flight_bytes.saturating_sub(reserved);
    check_put_quotas(quotas, container.0, object, c, total, existing_len, new_len)
  }
  fn reserve_in_flight(&mut self, quotas: &BlobQuotaConfig, container: (&str, u64), object: &str, existing_len: Option<u64>, next_written: u64, delta: u64) -> Result<(), String> {
    let container_totals = self.container_with_gen(container.0, container.1)?.totals();
    check_in_flight_quotas(quotas, container.0, object, container_totals, self.totals(), existing_len, next_written, delta)?;
    if let Some(stats) = self.containers.get_mut(container.0)
      && stats.generation == container.1
    {
      stats.in_flight_bytes = stats.in_flight_bytes.saturating_add(delta);
    }
    self.total_in_flight_bytes = self.total_in_flight_bytes.saturating_add(delta);
    Ok(())
  }
  fn release_in_flight_bytes(&mut self, container: &str, generation: u64, bytes: u64) {
    if let Some(stats) = self.containers.get_mut(container)
      && stats.generation == generation
    {
      stats.in_flight_bytes = stats.in_flight_bytes.saturating_sub(bytes);
    }
    self.total_in_flight_bytes = self.total_in_flight_bytes.saturating_sub(bytes);
  }
  fn release_in_flight_stream(&mut self, container: &str, generation: u64, bytes: u64) {
    self.release_in_flight_bytes(container, generation, bytes);
    self.in_flight_streams = self.in_flight_streams.saturating_sub(1);
  }
  fn remove_container(&mut self, name: &str) {
    if let Some(removed) = self.containers.remove(name) {
      removed.alive.store(false, Ordering::Release);
      self.total_bytes = self.total_bytes.saturating_sub(removed.bytes);
      self.total_objects = self.total_objects.saturating_sub(removed.objects.len());
    }
  }
  fn remove_container_if_gen(&mut self, name: &str, generation: u64) {
    if self.container_with_gen(name, generation).is_ok() {
      self.remove_container(name);
    }
  }
  fn check_move(&self, quotas: &BlobQuotaConfig, src_container: &str, dest: (&str, u64), dest_object: &str, dest_existing: Option<u64>, src_len: u64) -> Result<(), String> {
    check_object_size(quotas, dest_object, src_len)?;
    if src_container == dest.0 {
      return Ok(());
    }
    check_move_dest_quotas(quotas, dest.0, self.container_with_gen(dest.0, dest.1)?.totals(), dest_existing, src_len)
  }
  fn record_put(&mut self, container: &str, generation: u64, object: &str, new_len: u64) {
    let Some(stats) = self.containers.get_mut(container) else {
      return;
    };
    if stats.generation != generation {
      return;
    }
    let old_len = match stats.objects.insert(object.to_owned(), new_len) {
      Some(len) => len,
      None => {
        self.total_objects = self.total_objects.saturating_add(1);
        0
      }
    };
    stats.bytes = stats.bytes.saturating_sub(old_len).saturating_add(new_len);
    self.total_bytes = self.total_bytes.saturating_sub(old_len).saturating_add(new_len);
  }
  fn record_delete(&mut self, container: &str, generation: u64, object: &str) {
    if let Some(stats) = self.containers.get_mut(container)
      && stats.generation == generation
      && let Some(removed_len) = stats.objects.remove(object)
    {
      stats.bytes = stats.bytes.saturating_sub(removed_len);
      self.total_bytes = self.total_bytes.saturating_sub(removed_len);
      self.total_objects = self.total_objects.saturating_sub(1);
    }
  }
}

struct ScopeGuard<F: FnOnce()>(Option<F>);

impl<F: FnOnce()> ScopeGuard<F> {
  fn new(f: F) -> Self {
    Self(Some(f))
  }
  fn disarm(&mut self) {
    self.0 = None;
  }
}

impl<F: FnOnce()> Drop for ScopeGuard<F> {
  fn drop(&mut self) {
    if let Some(f) = self.0.take() {
      f();
    }
  }
}

fn reject_temp_name(object: &str) -> Result<(), String> {
  if object.starts_with(TEMP_PREFIX) {
    return Err(format!("invalid blob object name {object:?}: reserved temporary prefix"));
  }
  Ok(())
}

fn std_timestamp_secs(meta: &std::fs::Metadata) -> u64 {
  meta.created().or_else(|_| meta.modified()).ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs())
}

fn stat_container_dir_opt(root: &CapDir, container: &str) -> Result<Option<u64>, String> {
  let meta = match root.symlink_metadata(container) {
    Ok(m) => m,
    Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
    Err(e) => return Err(format!("failed to stat blob container \"{container}\": {e}")),
  };
  if meta.file_type().is_symlink() {
    return Err(format!("blob container \"{container}\" rejected: symlink confinement violation"));
  }
  if !meta.is_dir() {
    return Err(format!("blob container \"{container}\" is not a directory"));
  }
  let created_at = meta.created().or_else(|_| meta.modified()).ok().and_then(|t| t.into_std().duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs());
  Ok(Some(created_at))
}

fn open_regular_object_in_dir(cdir: &CapDir, container: &str, object: &str) -> Result<(std::fs::File, std::fs::Metadata), String> {
  let file = open_file_nofollow_in_dir(cdir, Path::new(object), SafeOpenOptions::read_only()).map_err(|e| {
    if is_symlink_io_error(&e, cdir, Path::new(object)) {
      format!("blob object \"{container}/{object}\" rejected: symlink confinement violation")
    } else if e.kind() == ErrorKind::NotFound {
      format!("blob object \"{container}/{object}\" does not exist")
    } else {
      format!("failed to open blob object \"{container}/{object}\": {e}")
    }
  })?;
  let meta = file.metadata().map_err(|e| format!("failed to stat blob object \"{container}/{object}\": {e}"))?;
  if !meta.is_file() {
    return Err(format!("blob object \"{container}/{object}\" is not a regular file"));
  }
  Ok((file, meta))
}

fn stat_regular_object_opt(dir: &CapDir, container: &str, object: &str) -> Result<Option<u64>, String> {
  match dir.symlink_metadata(object) {
    Ok(m) if m.file_type().is_symlink() => Err(format!("blob object \"{container}/{object}\" rejected: symlink confinement violation")),
    Ok(m) if !m.is_file() => Err(format!("blob object \"{container}/{object}\" is not a regular file")),
    Ok(m) => Ok(Some(m.len())),
    Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
    Err(e) => Err(format!("failed to stat blob object \"{container}/{object}\": {e}")),
  }
}

/// Symlink-safe, streaming filesystem [`BlobBackend`] built on `cordis-fs` (`CapDir` + `safe_open`).
pub struct FsBlobBackend {
  root: Arc<CapDir>,
  quotas: BlobQuotaConfig,
  quota_state: Arc<Mutex<FsQuotaState>>,
  temp_seq: Arc<AtomicU64>,
}

impl FsBlobBackend {
  pub fn open(root: impl AsRef<Path>) -> Result<Self, String> {
    Self::open_with_quotas(root, BlobQuotaConfig::default())
  }
  /// Opens or creates the blob store root and rebuilds exact quota totals.
  ///
  /// Assumes exclusive single-process ownership of `root` during startup so orphaned
  /// `.cordis-blob-tmp-*` staging files and `.cordis-blob-tmp-del-*` tombstone directories
  /// left behind by a previous hard crash can be safely reclaimed without following symlinks.
  pub fn open_with_quotas(root: impl AsRef<Path>, quotas: BlobQuotaConfig) -> Result<Self, String> {
    let root_path = root.as_ref();
    let dir = create_dir_all_nofollow(root_path, None).map_err(|e| format!("failed to open blob root {}: {e}", root_path.display()))?;
    let mut state = FsQuotaState::default();
    if let Ok(entries) = dir.entries() {
      for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
          continue;
        };
        let Ok(meta) = dir.symlink_metadata(&name) else {
          continue;
        };
        if meta.file_type().is_symlink() {
          continue;
        }
        if name.starts_with(TEMP_PREFIX) {
          if meta.is_file() {
            let _ = dir.remove_file(&name);
          } else if meta.is_dir() && name.starts_with(TOMBSTONE_PREFIX) {
            sweep_tombstone_dir(&dir, &name);
          }
          continue;
        }
        if !meta.is_dir() {
          continue;
        }
        let Ok(cdir) = dir.open_dir(&name) else {
          continue;
        };
        let cdir = Arc::new(cdir);
        let mut cstats = FsContainerStats::new(state.alloc_generation(), Arc::clone(&cdir));
        if let Ok(objs) = cdir.entries() {
          for obj in objs.flatten() {
            let Ok(oname) = obj.file_name().into_string() else {
              continue;
            };
            let Ok(ometa) = cdir.symlink_metadata(&oname) else {
              continue;
            };
            if ometa.file_type().is_symlink() {
              continue;
            }
            if oname.starts_with(TEMP_PREFIX) {
              if ometa.is_file() {
                let _ = cdir.remove_file(&oname);
              }
              continue;
            }
            if ometa.is_file() {
              let len = ometa.len();
              cstats.bytes = cstats.bytes.saturating_add(len);
              cstats.objects.insert(oname, len);
            }
          }
        }
        state.total_bytes = state.total_bytes.saturating_add(cstats.bytes);
        state.total_objects = state.total_objects.saturating_add(cstats.objects.len());
        state.containers.insert(name, cstats);
      }
    }
    Ok(Self { root: Arc::new(dir), quotas, quota_state: Arc::new(Mutex::new(state)), temp_seq: Arc::new(AtomicU64::new(1)) })
  }
  fn next_temp_name(&self, prefix: &str) -> String {
    let seq = self.temp_seq.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}{}-{seq}", std::process::id())
  }
  fn cached_container_dir(&self, container: &str) -> Result<Arc<CapDir>, String> {
    if let Some(dir) = lock(&self.quota_state).containers.get(container).map(|s| Arc::clone(&s.dir)) {
      return Ok(dir);
    }
    let _ = stat_container_dir_opt(&self.root, container)?;
    Err(format!("blob container \"{container}\" does not exist"))
  }
  fn container_io_gen_dir(&self, container: &str) -> Result<ContainerIoGenDir, String> {
    if let Some(entry) = lock(&self.quota_state).containers.get(container).map(|s| (Arc::clone(&s.io_lock), s.generation, Arc::clone(&s.dir))) {
      return Ok(entry);
    }
    let _ = stat_container_dir_opt(&self.root, container)?;
    Err(format!("blob container \"{container}\" does not exist"))
  }
  fn open_regular_object(&self, container: &str, object: &str) -> Result<(std::fs::File, std::fs::Metadata), String> {
    reject_temp_name(container)?;
    reject_temp_name(object)?;
    let cdir = self.cached_container_dir(container)?;
    open_regular_object_in_dir(&cdir, container, object)
  }
  pub fn total_bytes(&self) -> u64 {
    lock(&self.quota_state).total_bytes
  }
  pub fn total_objects(&self) -> usize {
    lock(&self.quota_state).total_objects
  }
}

struct FsBlobReadStream {
  file: std::fs::File,
  remaining: u64,
}

impl FsBlobReadStream {
  fn read_next_vec(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>, String> {
    if self.remaining == 0 {
      return Ok(None);
    }
    if max_bytes == 0 {
      return Ok(Some(Vec::new()));
    }
    let want = usize::try_from(self.remaining.min(max_bytes as u64)).unwrap_or(max_bytes);
    let mut buf = Vec::with_capacity(want);
    let n = (&mut self.file).take(want as u64).read_to_end(&mut buf).map_err(|e| format!("failed to read blob chunk: {e}"))?;
    if n == 0 {
      self.remaining = 0;
      return Ok(None);
    }
    self.remaining = self.remaining.saturating_sub(n as u64);
    Ok(Some(buf))
  }
}

impl BlobReadStream for FsBlobReadStream {
  fn size(&self) -> u64 {
    self.remaining
  }
  fn read_chunk(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>, String> {
    self.read_next_vec(max_bytes)
  }
  fn read_chunk_bytes(&mut self, max_bytes: usize) -> Result<Option<Bytes>, String> {
    Ok(self.read_next_vec(max_bytes)?.map(Bytes::from))
  }
}

struct FsBlobWriteStream {
  container_dir: Arc<CapDir>,
  container_alive: Arc<AtomicBool>,
  io_lock: Arc<Mutex<()>>,
  container: String,
  container_generation: u64,
  object: String,
  temp_name: String,
  file: Option<std::fs::File>,
  written: u64,
  reserved_bytes: u64,
  quotas: BlobQuotaConfig,
  quota_state: Arc<Mutex<FsQuotaState>>,
  active: bool,
  committed: bool,
}

fn release_active_stream(active: &mut bool, reserved_bytes: &mut u64, container: &str, generation: u64, qs: &mut FsQuotaState) {
  if *active {
    *active = false;
    let reserved = std::mem::take(reserved_bytes);
    qs.release_in_flight_stream(container, generation, reserved);
  }
}

impl Drop for FsBlobWriteStream {
  fn drop(&mut self) {
    self.file = None;
    if self.active {
      let mut qs = lock(&self.quota_state);
      release_active_stream(&mut self.active, &mut self.reserved_bytes, &self.container, self.container_generation, &mut qs);
    }
    if !self.committed {
      let _ = self.container_dir.remove_file(&self.temp_name);
    }
  }
}

impl BlobWriteStream for FsBlobWriteStream {
  fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), String> {
    if !self.container_alive.load(Ordering::Acquire) {
      return Err(format!("blob container \"{}\" does not exist", self.container));
    }
    if chunk.is_empty() {
      return Ok(());
    }
    let delta = chunk.len() as u64;
    let next_written = self.written.checked_add(delta).ok_or_else(|| "blob object size overflow".to_owned())?;
    if next_written > self.reserved_bytes {
      let needed = next_written - self.reserved_bytes;
      let mut qs = lock(&self.quota_state);
      let stats = qs.container_with_gen(&self.container, self.container_generation)?;
      let current_existing = stats.objects.get(&self.object).copied();
      let old_len = current_existing.unwrap_or(0);
      let obj_headroom = self.quotas.max_object_bytes.saturating_sub(self.reserved_bytes);
      let c_used = stats.bytes.saturating_sub(old_len).saturating_add(stats.in_flight_bytes);
      let c_headroom = self.quotas.max_container_bytes.saturating_sub(c_used);
      let t_used = qs.total_bytes.saturating_sub(old_len).saturating_add(qs.total_in_flight_bytes);
      let t_headroom = self.quotas.max_total_bytes.saturating_sub(t_used);
      let share = qs.in_flight_streams.max(1) as u64;
      let target = needed.max(self.written.min(WRITE_QUOTA_QUANTUM_BYTES));
      let quantum = target.min(obj_headroom).min(c_headroom / share).min(t_headroom / share).max(needed);
      let next_reserved = self.reserved_bytes.checked_add(quantum).ok_or_else(|| "blob object size overflow".to_owned())?;
      qs.reserve_in_flight(&self.quotas, (&self.container, self.container_generation), &self.object, current_existing, next_reserved, quantum)?;
      self.reserved_bytes = next_reserved;
    }
    let Some(file) = self.file.as_mut() else {
      return Err("blob write stream closed".to_owned());
    };
    file.write_all(chunk).map_err(|e| format!("failed to write blob chunk: {e}"))?;
    self.written = next_written;
    Ok(())
  }
  fn finish(mut self: Box<Self>) -> Result<(), String> {
    let mut file = self.file.take().ok_or_else(|| "blob write stream closed".to_owned())?;
    file.flush().map_err(|e| format!("failed to flush blob temp file: {e}"))?;
    file.sync_data().map_err(|e| format!("failed to sync blob temp file: {e}"))?;
    drop(file);
    let _io = lock(&self.io_lock);
    {
      let mut qs = lock(&self.quota_state);
      if qs.container_with_gen(&self.container, self.container_generation).is_err() {
        release_active_stream(&mut self.active, &mut self.reserved_bytes, &self.container, self.container_generation, &mut qs);
        drop(qs);
        let _ = self.container_dir.remove_file(&self.temp_name);
        self.committed = true;
        return Err(format!("blob container \"{}\" does not exist", self.container));
      }
      let excess = self.reserved_bytes.saturating_sub(self.written);
      if excess > 0 {
        qs.release_in_flight_bytes(&self.container, self.container_generation, excess);
        self.reserved_bytes -= excess;
      }
    }
    let current_existing = stat_regular_object_opt(&self.container_dir, &self.container, &self.object)?;
    {
      let qs = lock(&self.quota_state);
      qs.check_put_excluding_reserved(&self.quotas, (&self.container, self.container_generation), &self.object, current_existing, self.reserved_bytes, self.written)?;
    }
    self.container_dir.rename(&self.temp_name, &self.container_dir, &self.object).map_err(|e| format!("failed to commit blob object \"{}/{}\": {e}", self.container, self.object))?;
    self.committed = true;
    {
      let mut qs = lock(&self.quota_state);
      release_active_stream(&mut self.active, &mut self.reserved_bytes, &self.container, self.container_generation, &mut qs);
      qs.record_put(&self.container, self.container_generation, &self.object, self.written);
    }
    cordis_fs::local::safe_open::sync_dir(&self.container_dir).map_err(|e| format!("failed to sync blob container \"{}\": {e}", self.container))?;
    Ok(())
  }
}

impl BlobBackend for FsBlobBackend {
  fn create_container(&self, name: &str) -> Result<(), String> {
    reject_temp_name(name)?;
    {
      let mut qs = lock(&self.quota_state);
      if qs.containers.contains_key(name) || qs.creating_containers.contains(name) {
        return Err(format!("blob container \"{name}\" already exists"));
      }
      if qs.containers.len().saturating_add(qs.creating_containers.len()) >= self.quotas.max_containers {
        return Err(format!("blob container limit ({}) exceeded", self.quotas.max_containers));
      }
      qs.creating_containers.insert(name.to_owned());
    }
    let mut guard = ScopeGuard::new(|| {
      lock(&self.quota_state).creating_containers.remove(name);
    });
    match self.root.symlink_metadata(name) {
      Ok(m) if m.file_type().is_symlink() => return Err(format!("blob container \"{name}\" rejected: symlink confinement violation")),
      Ok(_) => return Err(format!("blob container \"{name}\" already exists")),
      Err(e) if e.kind() == ErrorKind::NotFound => {}
      Err(e) => return Err(format!("failed to stat blob container \"{name}\": {e}")),
    }
    self.root.create_dir(name).map_err(|e| format!("failed to create blob container \"{name}\": {e}"))?;
    let cdir = Arc::new(self.root.open_dir(name).map_err(|e| format!("failed to open blob container \"{name}\": {e}"))?);
    let mut qs = lock(&self.quota_state);
    qs.creating_containers.remove(name);
    guard.disarm();
    let generation = qs.alloc_generation();
    qs.containers.insert(name.to_owned(), FsContainerStats::new(generation, cdir));
    Ok(())
  }
  fn get_container_info(&self, name: &str) -> Result<BlobContainerMetadata, String> {
    reject_temp_name(name)?;
    let created_at = stat_container_dir_opt(&self.root, name)?.ok_or_else(|| format!("blob container \"{name}\" does not exist"))?;
    Ok(BlobContainerMetadata { name: name.to_owned(), created_at })
  }
  fn delete_container(&self, name: &str) -> Result<(), String> {
    reject_temp_name(name)?;
    let tombstone = self.next_temp_name(TOMBSTONE_PREFIX);
    let tracked = {
      let qs = lock(&self.quota_state);
      qs.containers.get(name).map(|stats| (Arc::clone(&stats.io_lock), stats.generation))
    };
    let Some((io_lock, generation)) = tracked else {
      let _ = stat_container_dir_opt(&self.root, name)?;
      return Ok(());
    };
    {
      let _io = lock(&io_lock);
      if lock(&self.quota_state).container_with_gen(name, generation).is_err() {
        return Ok(());
      }
      if stat_container_dir_opt(&self.root, name)?.is_none() {
        lock(&self.quota_state).remove_container_if_gen(name, generation);
        return Ok(());
      }
      match self.root.rename(name, &self.root, &tombstone) {
        Ok(()) => lock(&self.quota_state).remove_container_if_gen(name, generation),
        Err(e) if e.kind() == ErrorKind::NotFound => {
          lock(&self.quota_state).remove_container_if_gen(name, generation);
          return Ok(());
        }
        Err(e) => return Err(format!("failed to remove blob container \"{name}\": {e}")),
      }
    }
    let cdir = self.root.open_dir(&tombstone).map_err(|e| format!("failed to open blob container \"{name}\": {e}"))?;
    remove_regular_files_in_dir(&cdir, name, "deletion", false, None)?;
    drop(cdir);
    self.root.remove_dir(&tombstone).map_err(|e| format!("failed to remove blob container \"{name}\": {e}"))?;
    Ok(())
  }
  fn container_exists(&self, name: &str) -> Result<bool, String> {
    reject_temp_name(name)?;
    match self.root.symlink_metadata(name) {
      Ok(m) if m.file_type().is_symlink() => Err(format!("blob container \"{name}\" rejected: symlink confinement violation")),
      Ok(m) => Ok(m.is_dir()),
      Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
      Err(e) => Err(format!("failed to stat blob container \"{name}\": {e}")),
    }
  }
  fn list_objects(&self, container: &str) -> Result<Vec<String>, String> {
    reject_temp_name(container)?;
    let cdir = self.cached_container_dir(container)?;
    let entries = cdir.entries().map_err(|e| format!("failed to list blob container \"{container}\": {e}"))?;
    let mut names = Vec::new();
    for entry in entries {
      let entry = entry.map_err(|e| format!("failed to read entry in \"{container}\": {e}"))?;
      let Ok(name) = entry.file_name().into_string() else {
        continue;
      };
      if name.starts_with(TEMP_PREFIX) {
        continue;
      }
      if let Ok(meta) = cdir.symlink_metadata(&name)
        && !meta.file_type().is_symlink()
        && meta.is_file()
      {
        names.push(name);
      }
    }
    names.sort_unstable();
    Ok(names)
  }
  fn has_object(&self, container: &str, object: &str) -> Result<bool, String> {
    reject_temp_name(container)?;
    reject_temp_name(object)?;
    let cdir = self.cached_container_dir(container)?;
    Ok(stat_regular_object_opt(&cdir, container, object)?.is_some())
  }
  fn object_info(&self, container: &str, object: &str) -> Result<BlobObjectMetadata, String> {
    let (_file, meta) = self.open_regular_object(container, object)?;
    Ok(BlobObjectMetadata { name: object.to_owned(), container: container.to_owned(), created_at: std_timestamp_secs(&meta), size: meta.len() })
  }
  fn open_read(&self, container: &str, object: &str, start: u64, end: u64) -> Result<Box<dyn BlobReadStream>, String> {
    let (mut file, meta) = self.open_regular_object(container, object)?;
    let (off, len) = resolve_inclusive_range(meta.len(), start, end)?;
    if off > 0 {
      file.seek(SeekFrom::Start(off)).map_err(|e| format!("failed to seek blob object \"{container}/{object}\": {e}"))?;
    }
    Ok(Box::new(FsBlobReadStream { file, remaining: len }))
  }
  fn begin_write(&self, container: &str, object: &str) -> Result<Box<dyn BlobWriteStream>, String> {
    reject_temp_name(container)?;
    reject_temp_name(object)?;
    let (container_alive, io_lock, container_generation, cdir) = {
      let mut qs = lock(&self.quota_state);
      if qs.in_flight_streams >= self.quotas.max_in_flight_streams {
        return Err(format!("blob store in-flight write stream limit ({}) exceeded", self.quotas.max_in_flight_streams));
      }
      let stats = match qs.containers.get(container) {
        Some(s) => s,
        None => {
          drop(qs);
          let _ = stat_container_dir_opt(&self.root, container)?;
          return Err(format!("blob container \"{container}\" does not exist"));
        }
      };
      let (alive, io_lock, generation, dir, existing) = (Arc::clone(&stats.alive), Arc::clone(&stats.io_lock), stats.generation, Arc::clone(&stats.dir), stats.objects.get(object).copied());
      qs.check_put(&self.quotas, (container, generation), object, existing, 0)?;
      qs.in_flight_streams = qs.in_flight_streams.saturating_add(1);
      (alive, io_lock, generation, dir)
    };
    let mut guard = ScopeGuard::new(|| {
      lock(&self.quota_state).release_in_flight_stream(container, container_generation, 0);
    });
    let temp_name = self.next_temp_name(TEMP_PREFIX);
    let file = {
      let _io = lock(&io_lock);
      lock(&self.quota_state).container_with_gen(container, container_generation)?;
      let existing = stat_regular_object_opt(&cdir, container, object)?;
      lock(&self.quota_state).check_put(&self.quotas, (container, container_generation), object, existing, 0)?;
      open_file_nofollow_in_dir(&cdir, Path::new(&temp_name), SafeOpenOptions::write_create_new()).map_err(|e| format!("failed to create blob temp file in \"{container}\": {e}"))?
    };
    guard.disarm();
    Ok(Box::new(FsBlobWriteStream {
      container_dir: cdir,
      container_alive,
      io_lock,
      container: container.to_owned(),
      container_generation,
      object: object.to_owned(),
      temp_name,
      file: Some(file),
      written: 0,
      reserved_bytes: 0,
      quotas: self.quotas,
      quota_state: Arc::clone(&self.quota_state),
      active: true,
      committed: false,
    }))
  }
  fn delete_object(&self, container: &str, object: &str) -> Result<(), String> {
    reject_temp_name(container)?;
    reject_temp_name(object)?;
    let (io_lock, container_generation, cdir) = self.container_io_gen_dir(container)?;
    let _io = lock(&io_lock);
    lock(&self.quota_state).container_with_gen(container, container_generation)?;
    let Some(_) = stat_regular_object_opt(&cdir, container, object)? else {
      return Ok(());
    };
    cdir.remove_file(object).map_err(|e| format!("failed to delete blob object \"{container}/{object}\": {e}"))?;
    lock(&self.quota_state).record_delete(container, container_generation, object);
    Ok(())
  }
  fn delete_objects(&self, container: &str, objects: &[String]) -> Result<(), String> {
    reject_temp_name(container)?;
    for obj in objects {
      reject_temp_name(obj)?;
    }
    if objects.is_empty() {
      return Ok(());
    }
    let (io_lock, container_generation, cdir) = self.container_io_gen_dir(container)?;
    let _io = lock(&io_lock);
    lock(&self.quota_state).container_with_gen(container, container_generation)?;
    let mut deleted: Vec<&str> = Vec::with_capacity(objects.len());
    let mut first_err: Option<String> = None;
    for obj in objects {
      match stat_regular_object_opt(&cdir, container, obj) {
        Ok(None) => continue,
        Ok(Some(_)) => match cdir.remove_file(obj) {
          Ok(()) => deleted.push(obj.as_str()),
          Err(e) if e.kind() == ErrorKind::NotFound => continue,
          Err(e) => {
            first_err = Some(format!("failed to delete blob object \"{container}/{obj}\": {e}"));
            break;
          }
        },
        Err(err) => {
          first_err = Some(err);
          break;
        }
      }
    }
    if !deleted.is_empty() {
      let mut qs = lock(&self.quota_state);
      for name in deleted {
        qs.record_delete(container, container_generation, name);
      }
    }
    first_err.map_or(Ok(()), Err)
  }
  fn clear(&self, container: &str) -> Result<(), String> {
    reject_temp_name(container)?;
    let (io_lock, container_generation, cdir) = self.container_io_gen_dir(container)?;
    let entries = cdir.entries().map_err(|e| format!("failed to read blob container \"{container}\": {e}"))?;
    let mut fnames = Vec::new();
    for entry in entries {
      let entry = entry.map_err(|e| format!("failed to read entry in \"{container}\": {e}"))?;
      let fname = entry.file_name();
      if fname.to_str().is_some_and(|s| s.starts_with(TEMP_PREFIX)) {
        continue;
      }
      fnames.push(fname);
    }
    let mut deleted = Vec::new();
    for batch in fnames.chunks(CLEAR_BATCH_SIZE) {
      let _io = lock(&io_lock);
      lock(&self.quota_state).container_with_gen(container, container_generation)?;
      deleted.clear();
      let mut batch_err = None;
      for fname in batch {
        let meta = match cdir.symlink_metadata(fname) {
          Ok(m) => m,
          Err(e) if e.kind() == ErrorKind::NotFound => continue,
          Err(e) => {
            batch_err = Some(format!("failed to stat entry in \"{container}\": {e}"));
            break;
          }
        };
        if meta.file_type().is_symlink() {
          batch_err = Some(format!("blob container \"{container}\" contains symlink entry; refusing clear"));
          break;
        }
        if meta.is_file() {
          match cdir.remove_file(fname) {
            Ok(()) => {
              if let Some(name) = fname.to_str() {
                deleted.push(name);
              }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => {
              batch_err = Some(format!("failed to delete blob object during clear: {e}"));
              break;
            }
          }
        }
      }
      if !deleted.is_empty() {
        let mut qs = lock(&self.quota_state);
        for name in &deleted {
          qs.record_delete(container, container_generation, name);
        }
      }
      if let Some(err) = batch_err {
        return Err(err);
      }
    }
    Ok(())
  }
  fn copy_object(&self, src: &BlobObjectId, dest: &BlobObjectId) -> Result<(), String> {
    reject_temp_name(&src.container)?;
    reject_temp_name(&src.object)?;
    reject_temp_name(&dest.container)?;
    reject_temp_name(&dest.object)?;
    let (src_file, src_meta) = self.open_regular_object(&src.container, &src.object)?;
    if src == dest {
      return Ok(());
    }
    let src_len = src_meta.len();
    let (dest_alive, io_lock, dest_gen, dest_dir) = {
      let qs = lock(&self.quota_state);
      let dest_stats = qs.container(&dest.container)?;
      (Arc::clone(&dest_stats.alive), Arc::clone(&dest_stats.io_lock), dest_stats.generation, Arc::clone(&dest_stats.dir))
    };
    let temp_name = self.next_temp_name(TEMP_PREFIX);
    let (mut stream, mut tmp_file) = {
      let _io = lock(&io_lock);
      lock(&self.quota_state).container_with_gen(&dest.container, dest_gen)?;
      let dest_existing = stat_regular_object_opt(&dest_dir, &dest.container, &dest.object)?;
      {
        let mut qs = lock(&self.quota_state);
        if qs.in_flight_streams >= self.quotas.max_in_flight_streams {
          return Err(format!("blob store in-flight write stream limit ({}) exceeded", self.quotas.max_in_flight_streams));
        }
        qs.check_put(&self.quotas, (&dest.container, dest_gen), &dest.object, dest_existing, src_len)?;
        qs.reserve_in_flight(&self.quotas, (&dest.container, dest_gen), &dest.object, dest_existing, src_len, src_len)?;
        qs.in_flight_streams = qs.in_flight_streams.saturating_add(1);
      }
      let mut guard = ScopeGuard::new(|| {
        lock(&self.quota_state).release_in_flight_stream(&dest.container, dest_gen, src_len);
      });
      let tmp_file =
        open_file_nofollow_in_dir(&dest_dir, Path::new(&temp_name), SafeOpenOptions::write_create_new()).map_err(|e| format!("failed to create blob temp file in \"{}\": {e}", dest.container))?;
      guard.disarm();
      (
        FsBlobWriteStream {
          container_dir: dest_dir,
          container_alive: dest_alive,
          io_lock: Arc::clone(&io_lock),
          container: dest.container.clone(),
          container_generation: dest_gen,
          object: dest.object.clone(),
          temp_name,
          file: None,
          written: 0,
          reserved_bytes: src_len,
          quotas: self.quotas,
          quota_state: Arc::clone(&self.quota_state),
          active: true,
          committed: false,
        },
        tmp_file,
      )
    };
    let copied = std::io::copy(&mut src_file.take(src_len), &mut tmp_file)
      .map_err(|e| format!("failed to copy blob object \"{}/{}\" to \"{}/{}\": {e}", src.container, src.object, dest.container, dest.object))?;
    stream.written = copied;
    stream.file = Some(tmp_file);
    Box::new(stream).finish()
  }
  fn move_object(&self, src: &BlobObjectId, dest: &BlobObjectId) -> Result<(), String> {
    reject_temp_name(&src.container)?;
    reject_temp_name(&src.object)?;
    reject_temp_name(&dest.container)?;
    reject_temp_name(&dest.object)?;
    if src == dest {
      let src_dir = self.cached_container_dir(&src.container)?;
      let _ = stat_regular_object_opt(&src_dir, &src.container, &src.object)?.ok_or_else(|| format!("blob object \"{}/{}\" does not exist", src.container, src.object))?;
      return Ok(());
    }
    let finish_move = |src_dir: &CapDir, dest_dir: &CapDir, src_gen: u64, dest_gen: u64| -> Result<(), String> {
      let Some(src_len) = stat_regular_object_opt(src_dir, &src.container, &src.object)? else {
        return Err(format!("blob object \"{}/{}\" does not exist", src.container, src.object));
      };
      let dest_existing = stat_regular_object_opt(dest_dir, &dest.container, &dest.object)?;
      if src.container == dest.container {
        check_object_size(&self.quotas, &dest.object, src_len)?;
      } else {
        lock(&self.quota_state).check_move(&self.quotas, &src.container, (&dest.container, dest_gen), &dest.object, dest_existing, src_len)?;
      }
      src_dir.rename(&src.object, dest_dir, &dest.object).map_err(|e| format!("failed to move blob object \"{}/{}\" to \"{}/{}\": {e}", src.container, src.object, dest.container, dest.object))?;
      let mut qs = lock(&self.quota_state);
      qs.record_delete(&src.container, src_gen, &src.object);
      qs.record_put(&dest.container, dest_gen, &dest.object, src_len);
      Ok(())
    };
    if src.container == dest.container {
      let (io_lock, gen_id, dir) = self.container_io_gen_dir(&src.container)?;
      let _io = lock(&io_lock);
      lock(&self.quota_state).container_with_gen(&src.container, gen_id)?;
      return finish_move(&dir, &dir, gen_id, gen_id);
    }
    let ((src_io, src_gen, src_dir), (dest_io, dest_gen, dest_dir)) = (self.container_io_gen_dir(&src.container)?, self.container_io_gen_dir(&dest.container)?);
    let (_first, _second) = if src.container < dest.container { (lock(&src_io), lock(&dest_io)) } else { (lock(&dest_io), lock(&src_io)) };
    {
      let qs = lock(&self.quota_state);
      qs.container_with_gen(&src.container, src_gen)?;
      qs.container_with_gen(&dest.container, dest_gen)?;
    }
    finish_move(&src_dir, &dest_dir, src_gen, dest_gen)
  }
}

fn remove_regular_files_in_dir(cdir: &CapDir, container: &str, op: &str, skip_temp: bool, mut deleted: Option<&mut Vec<String>>) -> Result<(), String> {
  let entries = cdir.entries().map_err(|e| format!("failed to read blob container \"{container}\": {e}"))?;
  for entry in entries {
    let entry = entry.map_err(|e| format!("failed to read entry in \"{container}\": {e}"))?;
    let fname = entry.file_name();
    if skip_temp && fname.to_str().is_some_and(|s| s.starts_with(TEMP_PREFIX)) {
      continue;
    }
    let meta = match cdir.symlink_metadata(&fname) {
      Ok(m) => m,
      Err(e) if e.kind() == ErrorKind::NotFound => continue,
      Err(e) => return Err(format!("failed to stat entry in \"{container}\": {e}")),
    };
    if meta.file_type().is_symlink() {
      return Err(format!("blob container \"{container}\" contains symlink entry; refusing {op}"));
    }
    if meta.is_file() {
      match cdir.remove_file(&fname) {
        Ok(()) => {
          if let Some(out) = deleted.as_deref_mut()
            && let Some(name) = fname.to_str()
          {
            out.push(name.to_owned());
          }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => continue,
        Err(e) => return Err(format!("failed to delete blob object during {op}: {e}")),
      }
    }
  }
  Ok(())
}

fn sweep_tombstone_dir(root: &CapDir, name: &str) {
  let Ok(tdir) = root.open_dir(name) else {
    return;
  };
  let Ok(entries) = tdir.entries() else {
    return;
  };
  let mut has_non_regular = false;
  for entry in entries.flatten() {
    let fname = entry.file_name();
    let Ok(emeta) = tdir.symlink_metadata(&fname) else {
      has_non_regular = true;
      continue;
    };
    if emeta.file_type().is_symlink() || !emeta.is_file() {
      has_non_regular = true;
      continue;
    }
    if tdir.remove_file(&fname).is_err() {
      has_non_regular = true;
    }
  }
  drop(tdir);
  if !has_non_regular {
    let _ = root.remove_dir(name);
  }
}
