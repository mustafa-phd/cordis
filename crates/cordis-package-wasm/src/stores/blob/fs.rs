use super::{BlobBackend, BlobContainerMetadata, BlobObjectId, BlobObjectMetadata, BlobQuotaConfig, BlobReadStream, BlobWriteStream, resolve_inclusive_range};
use crate::safe_open::{CapDir, SafeOpenOptions, create_dir_all_nofollow, is_symlink_io_error, open_file_nofollow_in_dir};
use cordis_core::lock::lock;
use cordis_integrity::fxhash::FxHashMap;
use std::{
  io::{ErrorKind, Read, Seek, SeekFrom, Write},
  path::Path,
  sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
  },
  time::UNIX_EPOCH,
};

const TEMP_PREFIX: &str = ".cordis-blob-tmp-";

#[derive(Default)]
struct FsContainerStats {
  bytes: u64,
  in_flight_bytes: u64,
  objects: usize,
}

#[derive(Default)]
struct FsQuotaState {
  containers: FxHashMap<String, FsContainerStats>,
  total_bytes: u64,
  total_in_flight_bytes: u64,
  total_objects: usize,
  in_flight_streams: usize,
}

impl FsQuotaState {
  fn check_put(&self, quotas: &BlobQuotaConfig, container: &str, object: &str, existing_len: Option<u64>, new_len: u64) -> Result<(), String> {
    if new_len > quotas.max_object_bytes {
      return Err(format!("blob object \"{object}\" ({new_len} bytes) exceeds max_object_bytes ({})", quotas.max_object_bytes));
    }
    let stats = self.containers.get(container).ok_or_else(|| format!("blob container \"{container}\" does not exist"))?;
    let (old_len, is_new) = match existing_len {
      Some(len) => (len, false),
      None => (0, true),
    };
    if is_new {
      if stats.objects >= quotas.max_objects_per_container {
        return Err(format!("blob container \"{container}\" object quota ({}) exceeded", quotas.max_objects_per_container));
      }
      if self.total_objects >= quotas.max_total_objects {
        return Err(format!("blob store total object quota ({}) exceeded", quotas.max_total_objects));
      }
    }
    let next_c_bytes = stats.bytes.saturating_sub(old_len).checked_add(stats.in_flight_bytes).and_then(|v| v.checked_add(new_len)).ok_or_else(|| "blob container byte quota overflow".to_owned())?;
    if next_c_bytes > quotas.max_container_bytes {
      return Err(format!("blob container \"{container}\" byte quota ({} bytes) exceeded", quotas.max_container_bytes));
    }
    let next_total_bytes =
      self.total_bytes.saturating_sub(old_len).checked_add(self.total_in_flight_bytes).and_then(|v| v.checked_add(new_len)).ok_or_else(|| "blob store total byte quota overflow".to_owned())?;
    if next_total_bytes > quotas.max_total_bytes {
      return Err(format!("blob store total byte quota ({} bytes) exceeded", quotas.max_total_bytes));
    }
    Ok(())
  }
  fn reserve_in_flight(&mut self, quotas: &BlobQuotaConfig, container: &str, object: &str, existing_len: Option<u64>, next_written: u64, delta: u64) -> Result<(), String> {
    if next_written > quotas.max_object_bytes {
      return Err(format!("blob object \"{object}\" ({next_written} bytes) exceeds max_object_bytes ({})", quotas.max_object_bytes));
    }
    let stats = self.containers.get(container).ok_or_else(|| format!("blob container \"{container}\" does not exist"))?;
    let old_len = existing_len.unwrap_or(0);
    let next_c_bytes = stats.bytes.saturating_sub(old_len).checked_add(stats.in_flight_bytes).and_then(|v| v.checked_add(delta)).ok_or_else(|| "blob container byte quota overflow".to_owned())?;
    if next_c_bytes > quotas.max_container_bytes {
      return Err(format!("blob container \"{container}\" byte quota ({} bytes) exceeded", quotas.max_container_bytes));
    }
    let next_total_bytes =
      self.total_bytes.saturating_sub(old_len).checked_add(self.total_in_flight_bytes).and_then(|v| v.checked_add(delta)).ok_or_else(|| "blob store total byte quota overflow".to_owned())?;
    if next_total_bytes > quotas.max_total_bytes {
      return Err(format!("blob store total byte quota ({} bytes) exceeded", quotas.max_total_bytes));
    }
    if let Some(stats) = self.containers.get_mut(container) {
      stats.in_flight_bytes = stats.in_flight_bytes.saturating_add(delta);
    }
    self.total_in_flight_bytes = self.total_in_flight_bytes.saturating_add(delta);
    Ok(())
  }
  fn release_in_flight_bytes(&mut self, container: &str, bytes: u64) {
    if let Some(stats) = self.containers.get_mut(container) {
      stats.in_flight_bytes = stats.in_flight_bytes.saturating_sub(bytes);
    }
    self.total_in_flight_bytes = self.total_in_flight_bytes.saturating_sub(bytes);
  }
  fn release_in_flight_stream(&mut self, container: &str, bytes: u64) {
    self.release_in_flight_bytes(container, bytes);
    self.in_flight_streams = self.in_flight_streams.saturating_sub(1);
  }
  fn check_move(&self, quotas: &BlobQuotaConfig, src_container: &str, dest_container: &str, dest_object: &str, dest_existing: Option<u64>, src_len: u64) -> Result<(), String> {
    if src_len > quotas.max_object_bytes {
      return Err(format!("blob object \"{dest_object}\" ({src_len} bytes) exceeds max_object_bytes ({})", quotas.max_object_bytes));
    }
    if src_container == dest_container {
      return Ok(());
    }
    let stats = self.containers.get(dest_container).ok_or_else(|| format!("blob container \"{dest_container}\" does not exist"))?;
    let (old_len, is_new) = match dest_existing {
      Some(len) => (len, false),
      None => (0, true),
    };
    if is_new && stats.objects >= quotas.max_objects_per_container {
      return Err(format!("blob container \"{dest_container}\" object quota ({}) exceeded", quotas.max_objects_per_container));
    }
    let next_c_bytes = stats.bytes.saturating_sub(old_len).checked_add(stats.in_flight_bytes).and_then(|v| v.checked_add(src_len)).ok_or_else(|| "blob container byte quota overflow".to_owned())?;
    if next_c_bytes > quotas.max_container_bytes {
      return Err(format!("blob container \"{dest_container}\" byte quota ({} bytes) exceeded", quotas.max_container_bytes));
    }
    Ok(())
  }
  fn record_put(&mut self, container: &str, existing_len: Option<u64>, new_len: u64) {
    let stats = self.containers.entry(container.to_owned()).or_default();
    let old_len = match existing_len {
      Some(len) => len,
      None => {
        stats.objects = stats.objects.saturating_add(1);
        self.total_objects = self.total_objects.saturating_add(1);
        0
      }
    };
    stats.bytes = stats.bytes.saturating_sub(old_len).saturating_add(new_len);
    self.total_bytes = self.total_bytes.saturating_sub(old_len).saturating_add(new_len);
  }
  fn record_delete(&mut self, container: &str, removed_len: u64) {
    if let Some(stats) = self.containers.get_mut(container) {
      stats.bytes = stats.bytes.saturating_sub(removed_len);
      stats.objects = stats.objects.saturating_sub(1);
    }
    self.total_bytes = self.total_bytes.saturating_sub(removed_len);
    self.total_objects = self.total_objects.saturating_sub(1);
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

fn open_container_dir(root: &CapDir, container: &str) -> Result<CapDir, String> {
  let meta = match root.symlink_metadata(container) {
    Ok(m) => m,
    Err(e) if e.kind() == ErrorKind::NotFound => return Err(format!("blob container \"{container}\" does not exist")),
    Err(e) => return Err(format!("failed to stat blob container \"{container}\": {e}")),
  };
  if meta.file_type().is_symlink() {
    return Err(format!("blob container \"{container}\" rejected: symlink confinement violation"));
  }
  if !meta.is_dir() {
    return Err(format!("blob container \"{container}\" is not a directory"));
  }
  root.open_dir(container).map_err(|e| format!("failed to open blob container \"{container}\": {e}"))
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
  pub fn open_with_quotas(root: impl AsRef<Path>, quotas: BlobQuotaConfig) -> Result<Self, String> {
    let root_path = root.as_ref();
    let dir = create_dir_all_nofollow(root_path, None).map_err(|e| format!("failed to open blob root {}: {e}", root_path.display()))?;
    let mut state = FsQuotaState::default();
    if let Ok(entries) = dir.entries() {
      for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
          continue;
        };
        if name.starts_with(TEMP_PREFIX) {
          continue;
        }
        let Ok(meta) = dir.symlink_metadata(&name) else {
          continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
          continue;
        }
        let mut cstats = FsContainerStats::default();
        if let Ok(cdir) = dir.open_dir(&name)
          && let Ok(objs) = cdir.entries()
        {
          for obj in objs.flatten() {
            let Ok(oname) = obj.file_name().into_string() else {
              continue;
            };
            if oname.starts_with(TEMP_PREFIX) {
              continue;
            }
            if let Ok(ometa) = cdir.symlink_metadata(&oname)
              && !ometa.file_type().is_symlink()
              && ometa.is_file()
            {
              cstats.bytes = cstats.bytes.saturating_add(ometa.len());
              cstats.objects = cstats.objects.saturating_add(1);
            }
          }
        }
        state.total_bytes = state.total_bytes.saturating_add(cstats.bytes);
        state.total_objects = state.total_objects.saturating_add(cstats.objects);
        state.containers.insert(name, cstats);
      }
    }
    Ok(Self { root: Arc::new(dir), quotas, quota_state: Arc::new(Mutex::new(state)), temp_seq: Arc::new(AtomicU64::new(1)) })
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
  scratch: Vec<u8>,
}

impl BlobReadStream for FsBlobReadStream {
  fn size(&self) -> u64 {
    self.remaining
  }
  fn read_chunk(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>, String> {
    if self.remaining == 0 {
      return Ok(None);
    }
    if max_bytes == 0 {
      return Ok(Some(Vec::new()));
    }
    let want = usize::try_from(self.remaining.min(max_bytes as u64)).unwrap_or(max_bytes);
    if self.scratch.len() < want {
      self.scratch.resize(want, 0);
    }
    let n = self.file.read(&mut self.scratch[..want]).map_err(|e| format!("failed to read blob chunk: {e}"))?;
    if n == 0 {
      self.remaining = 0;
      return Ok(None);
    }
    self.remaining = self.remaining.saturating_sub(n as u64);
    Ok(Some(self.scratch[..n].to_vec()))
  }
}

struct FsBlobWriteStream {
  container_dir: CapDir,
  container: String,
  object: String,
  temp_name: String,
  file: Option<std::fs::File>,
  written: u64,
  reserved_bytes: u64,
  existing_len: Option<u64>,
  quotas: BlobQuotaConfig,
  quota_state: Arc<Mutex<FsQuotaState>>,
  active: bool,
  committed: bool,
}

impl Drop for FsBlobWriteStream {
  fn drop(&mut self) {
    self.file = None;
    if self.active {
      self.active = false;
      let reserved = std::mem::take(&mut self.reserved_bytes);
      lock(&self.quota_state).release_in_flight_stream(&self.container, reserved);
    }
    if !self.committed {
      let _ = self.container_dir.remove_file(&self.temp_name);
    }
  }
}

impl BlobWriteStream for FsBlobWriteStream {
  fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), String> {
    if chunk.is_empty() {
      return Ok(());
    }
    let delta = chunk.len() as u64;
    let next_written = self.written.checked_add(delta).ok_or_else(|| "blob object size overflow".to_owned())?;
    {
      let mut qs = lock(&self.quota_state);
      qs.reserve_in_flight(&self.quotas, &self.container, &self.object, self.existing_len, next_written, delta)?;
      self.reserved_bytes = self.reserved_bytes.saturating_add(delta);
    }
    let file = match self.file.as_mut() {
      Some(f) => f,
      None => {
        lock(&self.quota_state).release_in_flight_bytes(&self.container, delta);
        self.reserved_bytes = self.reserved_bytes.saturating_sub(delta);
        return Err("blob write stream closed".to_owned());
      }
    };
    if let Err(e) = file.write_all(chunk) {
      lock(&self.quota_state).release_in_flight_bytes(&self.container, delta);
      self.reserved_bytes = self.reserved_bytes.saturating_sub(delta);
      return Err(format!("failed to write blob chunk: {e}"));
    }
    self.written = next_written;
    Ok(())
  }
  fn finish(mut self: Box<Self>) -> Result<(), String> {
    let mut file = self.file.take().ok_or_else(|| "blob write stream closed".to_owned())?;
    file.flush().map_err(|e| format!("failed to flush blob temp file: {e}"))?;
    drop(file);
    let mut qs = lock(&self.quota_state);
    if self.active {
      self.active = false;
      let reserved = std::mem::take(&mut self.reserved_bytes);
      qs.release_in_flight_stream(&self.container, reserved);
    }
    let current_existing = stat_regular_object_opt(&self.container_dir, &self.container, &self.object)?;
    qs.check_put(&self.quotas, &self.container, &self.object, current_existing, self.written)?;
    self.container_dir.rename(&self.temp_name, &self.container_dir, &self.object).map_err(|e| format!("failed to commit blob object \"{}/{}\": {e}", self.container, self.object))?;
    self.committed = true;
    qs.record_put(&self.container, current_existing, self.written);
    Ok(())
  }
}

impl BlobBackend for FsBlobBackend {
  fn create_container(&self, name: &str) -> Result<(), String> {
    reject_temp_name(name)?;
    let mut qs = lock(&self.quota_state);
    match self.root.symlink_metadata(name) {
      Ok(m) if m.file_type().is_symlink() => return Err(format!("blob container \"{name}\" rejected: symlink confinement violation")),
      Ok(_) => return Err(format!("blob container \"{name}\" already exists")),
      Err(e) if e.kind() == ErrorKind::NotFound => {}
      Err(e) => return Err(format!("failed to stat blob container \"{name}\": {e}")),
    }
    if qs.containers.len() >= self.quotas.max_containers {
      return Err(format!("blob container limit ({}) exceeded", self.quotas.max_containers));
    }
    self.root.create_dir(name).map_err(|e| format!("failed to create blob container \"{name}\": {e}"))?;
    qs.containers.insert(name.to_owned(), FsContainerStats::default());
    Ok(())
  }
  fn get_container_info(&self, name: &str) -> Result<BlobContainerMetadata, String> {
    reject_temp_name(name)?;
    let meta = match self.root.symlink_metadata(name) {
      Ok(m) => m,
      Err(e) if e.kind() == ErrorKind::NotFound => return Err(format!("blob container \"{name}\" does not exist")),
      Err(e) => return Err(format!("failed to stat blob container \"{name}\": {e}")),
    };
    if meta.file_type().is_symlink() {
      return Err(format!("blob container \"{name}\" rejected: symlink confinement violation"));
    }
    if !meta.is_dir() {
      return Err(format!("blob container \"{name}\" is not a directory"));
    }
    let created_at = meta.created().or_else(|_| meta.modified()).ok().and_then(|t| t.into_std().duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs());
    Ok(BlobContainerMetadata { name: name.to_owned(), created_at })
  }
  fn delete_container(&self, name: &str) -> Result<(), String> {
    reject_temp_name(name)?;
    let meta = match self.root.symlink_metadata(name) {
      Ok(m) => m,
      Err(e) if e.kind() == ErrorKind::NotFound => {
        let mut qs = lock(&self.quota_state);
        if let Some(removed) = qs.containers.remove(name) {
          qs.total_bytes = qs.total_bytes.saturating_sub(removed.bytes);
          qs.total_objects = qs.total_objects.saturating_sub(removed.objects);
        }
        return Ok(());
      }
      Err(e) => return Err(format!("failed to stat blob container \"{name}\": {e}")),
    };
    if meta.file_type().is_symlink() {
      return Err(format!("blob container \"{name}\" rejected: symlink confinement violation"));
    }
    if !meta.is_dir() {
      return Err(format!("blob container \"{name}\" is not a directory"));
    }
    let seq = self.temp_seq.fetch_add(1, Ordering::Relaxed);
    let tombstone = format!("{TEMP_PREFIX}del-{}-{seq}", std::process::id());
    {
      let mut qs = lock(&self.quota_state);
      match self.root.rename(name, &self.root, &tombstone) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {
          if let Some(removed) = qs.containers.remove(name) {
            qs.total_bytes = qs.total_bytes.saturating_sub(removed.bytes);
            qs.total_objects = qs.total_objects.saturating_sub(removed.objects);
          }
          return Ok(());
        }
        Err(e) => return Err(format!("failed to remove blob container \"{name}\": {e}")),
      }
      if let Some(removed) = qs.containers.remove(name) {
        qs.total_bytes = qs.total_bytes.saturating_sub(removed.bytes);
        qs.total_objects = qs.total_objects.saturating_sub(removed.objects);
      }
    }
    let cdir = self.root.open_dir(&tombstone).map_err(|e| format!("failed to open blob container \"{name}\": {e}"))?;
    let entries = cdir.entries().map_err(|e| format!("failed to read blob container \"{name}\": {e}"))?;
    for entry in entries {
      let entry = entry.map_err(|e| format!("failed to read blob container \"{name}\": {e}"))?;
      let fname = entry.file_name();
      let emeta = match cdir.symlink_metadata(&fname) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => continue,
        Err(e) => return Err(format!("failed to stat entry in \"{name}\": {e}")),
      };
      if emeta.file_type().is_symlink() {
        return Err(format!("blob container \"{name}\" contains symlink entry; refusing deletion"));
      }
      if emeta.is_file() {
        match cdir.remove_file(&fname) {
          Ok(()) => {}
          Err(e) if e.kind() == ErrorKind::NotFound => continue,
          Err(e) => return Err(format!("failed to remove blob object: {e}")),
        }
      }
    }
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
    let cdir = open_container_dir(&self.root, container)?;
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
    let cdir = open_container_dir(&self.root, container)?;
    Ok(stat_regular_object_opt(&cdir, container, object)?.is_some())
  }
  fn object_info(&self, container: &str, object: &str) -> Result<BlobObjectMetadata, String> {
    reject_temp_name(container)?;
    reject_temp_name(object)?;
    let cdir = open_container_dir(&self.root, container)?;
    let file = open_file_nofollow_in_dir(&cdir, Path::new(object), SafeOpenOptions::read_only()).map_err(|e| {
      if is_symlink_io_error(&e, &cdir, Path::new(object)) {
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
    Ok(BlobObjectMetadata { name: object.to_owned(), container: container.to_owned(), created_at: std_timestamp_secs(&meta), size: meta.len() })
  }
  fn open_read(&self, container: &str, object: &str, start: u64, end: u64) -> Result<Box<dyn BlobReadStream>, String> {
    reject_temp_name(container)?;
    reject_temp_name(object)?;
    let cdir = open_container_dir(&self.root, container)?;
    let mut file = open_file_nofollow_in_dir(&cdir, Path::new(object), SafeOpenOptions::read_only()).map_err(|e| {
      if is_symlink_io_error(&e, &cdir, Path::new(object)) {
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
    let (off, len) = resolve_inclusive_range(meta.len(), start, end)?;
    if off > 0 {
      file.seek(SeekFrom::Start(off)).map_err(|e| format!("failed to seek blob object \"{container}/{object}\": {e}"))?;
    }
    Ok(Box::new(FsBlobReadStream { file, remaining: len, scratch: Vec::new() }))
  }
  fn begin_write(&self, container: &str, object: &str) -> Result<Box<dyn BlobWriteStream>, String> {
    reject_temp_name(container)?;
    reject_temp_name(object)?;
    let cdir = open_container_dir(&self.root, container)?;
    let existing_len = stat_regular_object_opt(&cdir, container, object)?;
    {
      let mut qs = lock(&self.quota_state);
      if qs.in_flight_streams >= self.quotas.max_in_flight_streams {
        return Err(format!("blob store in-flight write stream limit ({}) exceeded", self.quotas.max_in_flight_streams));
      }
      qs.containers.entry(container.to_owned()).or_default();
      qs.check_put(&self.quotas, container, object, existing_len, 0)?;
      qs.in_flight_streams = qs.in_flight_streams.saturating_add(1);
    }
    let seq = self.temp_seq.fetch_add(1, Ordering::Relaxed);
    let temp_name = format!("{TEMP_PREFIX}{}-{seq}", std::process::id());
    let file = match open_file_nofollow_in_dir(&cdir, Path::new(&temp_name), SafeOpenOptions::write_create_new()) {
      Ok(f) => f,
      Err(e) => {
        let mut qs = lock(&self.quota_state);
        qs.in_flight_streams = qs.in_flight_streams.saturating_sub(1);
        return Err(format!("failed to create blob temp file in \"{container}\": {e}"));
      }
    };
    Ok(Box::new(FsBlobWriteStream {
      container_dir: cdir,
      container: container.to_owned(),
      object: object.to_owned(),
      temp_name,
      file: Some(file),
      written: 0,
      reserved_bytes: 0,
      existing_len,
      quotas: self.quotas,
      quota_state: Arc::clone(&self.quota_state),
      active: true,
      committed: false,
    }))
  }
  fn delete_object(&self, container: &str, object: &str) -> Result<(), String> {
    reject_temp_name(container)?;
    reject_temp_name(object)?;
    let cdir = open_container_dir(&self.root, container)?;
    let mut qs = lock(&self.quota_state);
    let Some(len) = stat_regular_object_opt(&cdir, container, object)? else {
      return Ok(());
    };
    cdir.remove_file(object).map_err(|e| format!("failed to delete blob object \"{container}/{object}\": {e}"))?;
    qs.record_delete(container, len);
    Ok(())
  }
  fn clear(&self, container: &str) -> Result<(), String> {
    reject_temp_name(container)?;
    let cdir = open_container_dir(&self.root, container)?;
    let entries = cdir.entries().map_err(|e| format!("failed to read blob container \"{container}\": {e}"))?;
    for entry in entries {
      let entry = entry.map_err(|e| format!("failed to read entry in \"{container}\": {e}"))?;
      let fname = entry.file_name();
      if fname.to_str().is_some_and(|s| s.starts_with(TEMP_PREFIX)) {
        continue;
      }
      let meta = match cdir.symlink_metadata(&fname) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => continue,
        Err(e) => return Err(format!("failed to stat entry in \"{container}\": {e}")),
      };
      if meta.file_type().is_symlink() {
        return Err(format!("blob container \"{container}\" contains symlink entry; refusing clear"));
      }
      if meta.is_file() {
        let len = meta.len();
        let tracked = fname.to_str().is_some();
        match cdir.remove_file(&fname) {
          Ok(()) => {
            if tracked {
              lock(&self.quota_state).record_delete(container, len);
            }
          }
          Err(e) if e.kind() == ErrorKind::NotFound => continue,
          Err(e) => return Err(format!("failed to delete blob object during clear: {e}")),
        }
      }
    }
    Ok(())
  }
  fn move_object(&self, src: &BlobObjectId, dest: &BlobObjectId) -> Result<(), String> {
    reject_temp_name(&src.container)?;
    reject_temp_name(&src.object)?;
    reject_temp_name(&dest.container)?;
    reject_temp_name(&dest.object)?;
    let src_dir = open_container_dir(&self.root, &src.container)?;
    if src == dest {
      let _ = stat_regular_object_opt(&src_dir, &src.container, &src.object)?.ok_or_else(|| format!("blob object \"{}/{}\" does not exist", src.container, src.object))?;
      return Ok(());
    }
    let dest_dir_opt = if src.container == dest.container { None } else { Some(open_container_dir(&self.root, &dest.container)?) };
    let dest_dir = dest_dir_opt.as_ref().unwrap_or(&src_dir);
    let mut qs = lock(&self.quota_state);
    let Some(src_len) = stat_regular_object_opt(&src_dir, &src.container, &src.object)? else {
      return Err(format!("blob object \"{}/{}\" does not exist", src.container, src.object));
    };
    let dest_existing = stat_regular_object_opt(dest_dir, &dest.container, &dest.object)?;
    qs.containers.entry(src.container.clone()).or_default();
    qs.containers.entry(dest.container.clone()).or_default();
    qs.check_move(&self.quotas, &src.container, &dest.container, &dest.object, dest_existing, src_len)?;
    src_dir.rename(&src.object, dest_dir, &dest.object).map_err(|e| format!("failed to move blob object \"{}/{}\" to \"{}/{}\": {e}", src.container, src.object, dest.container, dest.object))?;
    qs.record_delete(&src.container, src_len);
    qs.record_put(&dest.container, dest_existing, src_len);
    Ok(())
  }
}
