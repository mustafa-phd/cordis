use super::{BlobBackend, BlobContainerMetadata, BlobObjectMetadata, BlobQuotaConfig, BlobReadStream, BlobWriteStream, resolve_inclusive_range};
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
  objects: usize,
}

#[derive(Default)]
struct FsQuotaState {
  containers: FxHashMap<String, FsContainerStats>,
  total_bytes: u64,
  total_objects: usize,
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
    let next_c_bytes = stats.bytes.saturating_sub(old_len).checked_add(new_len).ok_or_else(|| "blob container byte quota overflow".to_owned())?;
    if next_c_bytes > quotas.max_container_bytes {
      return Err(format!("blob container \"{container}\" byte quota ({} bytes) exceeded", quotas.max_container_bytes));
    }
    let next_total_bytes = self.total_bytes.saturating_sub(old_len).checked_add(new_len).ok_or_else(|| "blob store total byte quota overflow".to_owned())?;
    if next_total_bytes > quotas.max_total_bytes {
      return Err(format!("blob store total byte quota ({} bytes) exceeded", quotas.max_total_bytes));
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
}

impl BlobReadStream for FsBlobReadStream {
  fn size(&self) -> u64 {
    self.remaining
  }
  fn read_chunk(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>, String> {
    if self.remaining == 0 {
      return Ok(None);
    }
    let want = usize::try_from(self.remaining.min(max_bytes.max(1) as u64)).unwrap_or(max_bytes.max(1));
    let mut buf = vec![0u8; want];
    let n = self.file.read(&mut buf).map_err(|e| format!("failed to read blob chunk: {e}"))?;
    if n == 0 {
      self.remaining = 0;
      return Ok(None);
    }
    buf.truncate(n);
    self.remaining = self.remaining.saturating_sub(n as u64);
    Ok(Some(buf))
  }
}

struct FsBlobWriteStream {
  container_dir: CapDir,
  container: String,
  object: String,
  temp_name: String,
  file: Option<std::fs::File>,
  written: u64,
  existing_len: Option<u64>,
  quotas: BlobQuotaConfig,
  quota_state: Arc<Mutex<FsQuotaState>>,
  committed: bool,
}

impl Drop for FsBlobWriteStream {
  fn drop(&mut self) {
    self.file = None;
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
    let next_written = self.written.checked_add(chunk.len() as u64).ok_or_else(|| "blob object size overflow".to_owned())?;
    lock(&self.quota_state).check_put(&self.quotas, &self.container, &self.object, self.existing_len, next_written)?;
    let file = self.file.as_mut().ok_or_else(|| "blob write stream closed".to_owned())?;
    file.write_all(chunk).map_err(|e| format!("failed to write blob chunk: {e}"))?;
    self.written = next_written;
    Ok(())
  }
  fn finish(mut self: Box<Self>) -> Result<(), String> {
    let mut file = self.file.take().ok_or_else(|| "blob write stream closed".to_owned())?;
    file.flush().map_err(|e| format!("failed to flush blob temp file: {e}"))?;
    drop(file);
    let mut qs = lock(&self.quota_state);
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
    let mut qs = lock(&self.quota_state);
    let meta = match self.root.symlink_metadata(name) {
      Ok(m) => m,
      Err(e) if e.kind() == ErrorKind::NotFound => {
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
    let cdir = self.root.open_dir(name).map_err(|e| format!("failed to open blob container \"{name}\": {e}"))?;
    let entries = cdir.entries().map_err(|e| format!("failed to read blob container \"{name}\": {e}"))?;
    for entry in entries {
      let entry = entry.map_err(|e| format!("failed to read blob container \"{name}\": {e}"))?;
      let fname = entry.file_name();
      let emeta = cdir.symlink_metadata(&fname).map_err(|e| format!("failed to stat entry in \"{name}\": {e}"))?;
      if emeta.file_type().is_symlink() {
        return Err(format!("blob container \"{name}\" contains symlink entry; refusing deletion"));
      }
      if emeta.is_file() {
        cdir.remove_file(&fname).map_err(|e| format!("failed to remove blob object: {e}"))?;
      }
    }
    drop(cdir);
    self.root.remove_dir(name).map_err(|e| format!("failed to remove blob container \"{name}\": {e}"))?;
    if let Some(removed) = qs.containers.remove(name) {
      qs.total_bytes = qs.total_bytes.saturating_sub(removed.bytes);
      qs.total_objects = qs.total_objects.saturating_sub(removed.objects);
    }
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
    Ok(Box::new(FsBlobReadStream { file, remaining: len }))
  }
  fn begin_write(&self, container: &str, object: &str) -> Result<Box<dyn BlobWriteStream>, String> {
    reject_temp_name(container)?;
    reject_temp_name(object)?;
    let cdir = open_container_dir(&self.root, container)?;
    let existing_len = stat_regular_object_opt(&cdir, container, object)?;
    {
      let mut qs = lock(&self.quota_state);
      qs.containers.entry(container.to_owned()).or_default();
      qs.check_put(&self.quotas, container, object, existing_len, 0)?;
    }
    let seq = self.temp_seq.fetch_add(1, Ordering::Relaxed);
    let temp_name = format!("{TEMP_PREFIX}{}-{seq}", std::process::id());
    let file = open_file_nofollow_in_dir(&cdir, Path::new(&temp_name), SafeOpenOptions::write_create_new()).map_err(|e| format!("failed to create blob temp file in \"{container}\": {e}"))?;
    Ok(Box::new(FsBlobWriteStream {
      container_dir: cdir,
      container: container.to_owned(),
      object: object.to_owned(),
      temp_name,
      file: Some(file),
      written: 0,
      existing_len,
      quotas: self.quotas,
      quota_state: Arc::clone(&self.quota_state),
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
    let mut qs = lock(&self.quota_state);
    let entries = cdir.entries().map_err(|e| format!("failed to read blob container \"{container}\": {e}"))?;
    for entry in entries {
      let entry = entry.map_err(|e| format!("failed to read entry in \"{container}\": {e}"))?;
      let fname = entry.file_name();
      if fname.to_str().is_some_and(|s| s.starts_with(TEMP_PREFIX)) {
        continue;
      }
      let meta = cdir.symlink_metadata(&fname).map_err(|e| format!("failed to stat entry in \"{container}\": {e}"))?;
      if meta.file_type().is_symlink() {
        return Err(format!("blob container \"{container}\" contains symlink entry; refusing clear"));
      }
      if meta.is_file() {
        let len = meta.len();
        cdir.remove_file(&fname).map_err(|e| format!("failed to delete blob object during clear: {e}"))?;
        qs.record_delete(container, len);
      }
    }
    Ok(())
  }
}
