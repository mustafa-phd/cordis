use super::{BlobBackend, BlobContainerMetadata, BlobObjectId, BlobObjectMetadata, BlobQuotaConfig, BlobReadStream, BlobWriteStream, now_unix_secs, resolve_inclusive_range};
use cordis_core::lock::{read, write};
use cordis_integrity::fxhash::FxHashMap;
use std::sync::{Arc, RwLock};

struct MemoryObject {
  data: Arc<[u8]>,
  created_at: u64,
}

struct MemoryContainer {
  created_at: u64,
  bytes: u64,
  in_flight_bytes: u64,
  objects: FxHashMap<String, MemoryObject>,
}

#[derive(Default)]
struct MemoryState {
  containers: FxHashMap<String, MemoryContainer>,
  total_bytes: u64,
  total_in_flight_bytes: u64,
  total_objects: usize,
  in_flight_streams: usize,
}

impl MemoryState {
  fn container(&self, name: &str) -> Result<&MemoryContainer, String> {
    self.containers.get(name).ok_or_else(|| format!("blob container \"{name}\" does not exist"))
  }
  fn container_mut(&mut self, name: &str) -> Result<&mut MemoryContainer, String> {
    self.containers.get_mut(name).ok_or_else(|| format!("blob container \"{name}\" does not exist"))
  }
  fn check_put_quotas(&self, quotas: &BlobQuotaConfig, container: &str, object: &str, new_len: u64) -> Result<(), String> {
    if new_len > quotas.max_object_bytes {
      return Err(format!("blob object \"{object}\" ({new_len} bytes) exceeds max_object_bytes ({})", quotas.max_object_bytes));
    }
    let c = self.container(container)?;
    let (old_len, is_new) = match c.objects.get(object) {
      Some(existing) => (existing.data.len() as u64, false),
      None => (0, true),
    };
    if is_new {
      if c.objects.len() >= quotas.max_objects_per_container {
        return Err(format!("blob container \"{container}\" object quota ({}) exceeded", quotas.max_objects_per_container));
      }
      if self.total_objects >= quotas.max_total_objects {
        return Err(format!("blob store total object quota ({}) exceeded", quotas.max_total_objects));
      }
    }
    let next_c_bytes = c.bytes.saturating_sub(old_len).checked_add(c.in_flight_bytes).and_then(|v| v.checked_add(new_len)).ok_or_else(|| "blob container byte quota overflow".to_owned())?;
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
  fn reserve_in_flight(&mut self, quotas: &BlobQuotaConfig, container: &str, object: &str, next_len: u64, delta: u64) -> Result<(), String> {
    if next_len > quotas.max_object_bytes {
      return Err(format!("blob object \"{object}\" ({next_len} bytes) exceeds max_object_bytes ({})", quotas.max_object_bytes));
    }
    let c = self.container(container)?;
    let old_len = c.objects.get(object).map_or(0, |existing| existing.data.len() as u64);
    let next_c_bytes = c.bytes.saturating_sub(old_len).checked_add(c.in_flight_bytes).and_then(|v| v.checked_add(delta)).ok_or_else(|| "blob container byte quota overflow".to_owned())?;
    if next_c_bytes > quotas.max_container_bytes {
      return Err(format!("blob container \"{container}\" byte quota ({} bytes) exceeded", quotas.max_container_bytes));
    }
    let next_total_bytes =
      self.total_bytes.saturating_sub(old_len).checked_add(self.total_in_flight_bytes).and_then(|v| v.checked_add(delta)).ok_or_else(|| "blob store total byte quota overflow".to_owned())?;
    if next_total_bytes > quotas.max_total_bytes {
      return Err(format!("blob store total byte quota ({} bytes) exceeded", quotas.max_total_bytes));
    }
    if let Some(c) = self.containers.get_mut(container) {
      c.in_flight_bytes = c.in_flight_bytes.saturating_add(delta);
    }
    self.total_in_flight_bytes = self.total_in_flight_bytes.saturating_add(delta);
    Ok(())
  }
  fn release_in_flight_stream(&mut self, container: &str, bytes: u64) {
    if let Some(c) = self.containers.get_mut(container) {
      c.in_flight_bytes = c.in_flight_bytes.saturating_sub(bytes);
    }
    self.total_in_flight_bytes = self.total_in_flight_bytes.saturating_sub(bytes);
    self.in_flight_streams = self.in_flight_streams.saturating_sub(1);
  }
  fn commit_put(&mut self, quotas: &BlobQuotaConfig, container: &str, object: String, data: Arc<[u8]>) -> Result<(), String> {
    let new_len = data.len() as u64;
    self.check_put_quotas(quotas, container, &object, new_len)?;
    let (old_len, is_new) = {
      let c = self.container_mut(container)?;
      let (old_len, is_new) = match c.objects.insert(object, MemoryObject { data, created_at: now_unix_secs() }) {
        Some(prev) => (prev.data.len() as u64, false),
        None => (0, true),
      };
      c.bytes = c.bytes.saturating_sub(old_len).saturating_add(new_len);
      (old_len, is_new)
    };
    if is_new {
      self.total_objects = self.total_objects.saturating_add(1);
    }
    self.total_bytes = self.total_bytes.saturating_sub(old_len).saturating_add(new_len);
    Ok(())
  }
}

/// In-memory [`BlobBackend`] with O(1) `FxHashMap` lookups, zero-copy range slicing, and atomic quotas.
#[derive(Clone)]
pub struct MemoryBlobBackend {
  state: Arc<RwLock<MemoryState>>,
  quotas: BlobQuotaConfig,
}

impl Default for MemoryBlobBackend {
  fn default() -> Self {
    Self::new()
  }
}

impl MemoryBlobBackend {
  pub fn new() -> Self {
    Self::with_quotas(BlobQuotaConfig::default())
  }
  pub fn with_quotas(quotas: BlobQuotaConfig) -> Self {
    Self { state: Arc::new(RwLock::new(MemoryState::default())), quotas }
  }
  pub fn total_bytes(&self) -> u64 {
    read(&self.state).total_bytes
  }
  pub fn total_objects(&self) -> usize {
    read(&self.state).total_objects
  }
}

struct MemoryBlobReadStream {
  data: Arc<[u8]>,
  offset: usize,
  end_exclusive: usize,
}

impl BlobReadStream for MemoryBlobReadStream {
  fn size(&self) -> u64 {
    (self.end_exclusive.saturating_sub(self.offset)) as u64
  }
  fn read_chunk(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>, String> {
    if self.offset >= self.end_exclusive {
      return Ok(None);
    }
    if max_bytes == 0 {
      return Ok(Some(Vec::new()));
    }
    let take = (self.end_exclusive - self.offset).min(max_bytes);
    let out = self.data[self.offset..self.offset + take].to_vec();
    self.offset += take;
    Ok(Some(out))
  }
}

struct MemoryBlobWriteStream {
  state: Arc<RwLock<MemoryState>>,
  quotas: BlobQuotaConfig,
  container: String,
  object: String,
  buf: Vec<u8>,
  reserved_bytes: u64,
  active: bool,
}

impl Drop for MemoryBlobWriteStream {
  fn drop(&mut self) {
    if self.active {
      self.active = false;
      let reserved = std::mem::take(&mut self.reserved_bytes);
      write(&self.state).release_in_flight_stream(&self.container, reserved);
    }
  }
}

impl BlobWriteStream for MemoryBlobWriteStream {
  fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), String> {
    if chunk.is_empty() {
      return Ok(());
    }
    let delta = chunk.len() as u64;
    let next_len = self.reserved_bytes.checked_add(delta).ok_or_else(|| "blob object size overflow".to_owned())?;
    {
      let mut s = write(&self.state);
      s.reserve_in_flight(&self.quotas, &self.container, &self.object, next_len, delta)?;
      self.reserved_bytes = next_len;
    }
    self.buf.extend_from_slice(chunk);
    Ok(())
  }
  fn finish(mut self: Box<Self>) -> Result<(), String> {
    let mut s = write(&self.state);
    if self.active {
      self.active = false;
      let reserved = std::mem::take(&mut self.reserved_bytes);
      s.release_in_flight_stream(&self.container, reserved);
    }
    let object = std::mem::take(&mut self.object);
    let data = Arc::from(std::mem::take(&mut self.buf));
    s.commit_put(&self.quotas, &self.container, object, data)
  }
}

impl BlobBackend for MemoryBlobBackend {
  fn is_blocking(&self) -> bool {
    false
  }
  fn buffers_in_memory(&self) -> bool {
    true
  }
  fn create_container(&self, name: &str) -> Result<(), String> {
    let mut s = write(&self.state);
    if s.containers.contains_key(name) {
      return Err(format!("blob container \"{name}\" already exists"));
    }
    if s.containers.len() >= self.quotas.max_containers {
      return Err(format!("blob container limit ({}) exceeded", self.quotas.max_containers));
    }
    s.containers.insert(name.to_owned(), MemoryContainer { created_at: now_unix_secs(), bytes: 0, in_flight_bytes: 0, objects: FxHashMap::default() });
    Ok(())
  }
  fn get_container_info(&self, name: &str) -> Result<BlobContainerMetadata, String> {
    let s = read(&self.state);
    let c = s.container(name)?;
    Ok(BlobContainerMetadata { name: name.to_owned(), created_at: c.created_at })
  }
  fn delete_container(&self, name: &str) -> Result<(), String> {
    let mut s = write(&self.state);
    if let Some(removed) = s.containers.remove(name) {
      s.total_bytes = s.total_bytes.saturating_sub(removed.bytes);
      s.total_objects = s.total_objects.saturating_sub(removed.objects.len());
    }
    Ok(())
  }
  fn container_exists(&self, name: &str) -> Result<bool, String> {
    Ok(read(&self.state).containers.contains_key(name))
  }
  fn list_objects(&self, container: &str) -> Result<Vec<String>, String> {
    let s = read(&self.state);
    let c = s.container(container)?;
    let mut names: Vec<String> = c.objects.keys().cloned().collect();
    names.sort_unstable();
    Ok(names)
  }
  fn has_object(&self, container: &str, object: &str) -> Result<bool, String> {
    let s = read(&self.state);
    Ok(s.container(container)?.objects.contains_key(object))
  }
  fn object_info(&self, container: &str, object: &str) -> Result<BlobObjectMetadata, String> {
    let s = read(&self.state);
    let obj = s.container(container)?.objects.get(object).ok_or_else(|| format!("blob object \"{container}/{object}\" does not exist"))?;
    Ok(BlobObjectMetadata { name: object.to_owned(), container: container.to_owned(), created_at: obj.created_at, size: obj.data.len() as u64 })
  }
  fn open_read(&self, container: &str, object: &str, start: u64, end: u64) -> Result<Box<dyn BlobReadStream>, String> {
    let s = read(&self.state);
    let obj = s.container(container)?.objects.get(object).ok_or_else(|| format!("blob object \"{container}/{object}\" does not exist"))?;
    let (off, len) = resolve_inclusive_range(obj.data.len() as u64, start, end)?;
    let start_idx = usize::try_from(off).map_err(|_| "byte range start out of bounds".to_owned())?;
    let end_idx = usize::try_from(off.saturating_add(len)).map_err(|_| "byte range end out of bounds".to_owned())?;
    Ok(Box::new(MemoryBlobReadStream { data: Arc::clone(&obj.data), offset: start_idx, end_exclusive: end_idx }))
  }
  fn begin_write(&self, container: &str, object: &str) -> Result<Box<dyn BlobWriteStream>, String> {
    let mut s = write(&self.state);
    if s.in_flight_streams >= self.quotas.max_in_flight_streams {
      return Err(format!("blob store in-flight write stream limit ({}) exceeded", self.quotas.max_in_flight_streams));
    }
    s.check_put_quotas(&self.quotas, container, object, 0)?;
    s.in_flight_streams = s.in_flight_streams.saturating_add(1);
    Ok(Box::new(MemoryBlobWriteStream {
      state: Arc::clone(&self.state),
      quotas: self.quotas,
      container: container.to_owned(),
      object: object.to_owned(),
      buf: Vec::new(),
      reserved_bytes: 0,
      active: true,
    }))
  }
  fn delete_object(&self, container: &str, object: &str) -> Result<(), String> {
    let mut s = write(&self.state);
    let removed_len = {
      let c = s.container_mut(container)?;
      let Some(obj) = c.objects.remove(object) else {
        return Ok(());
      };
      let len = obj.data.len() as u64;
      c.bytes = c.bytes.saturating_sub(len);
      len
    };
    s.total_bytes = s.total_bytes.saturating_sub(removed_len);
    s.total_objects = s.total_objects.saturating_sub(1);
    Ok(())
  }
  fn clear(&self, container: &str) -> Result<(), String> {
    let mut s = write(&self.state);
    let (freed_bytes, freed_objs) = {
      let c = s.container_mut(container)?;
      let out = (c.bytes, c.objects.len());
      c.objects.clear();
      c.bytes = 0;
      out
    };
    s.total_bytes = s.total_bytes.saturating_sub(freed_bytes);
    s.total_objects = s.total_objects.saturating_sub(freed_objs);
    Ok(())
  }
  fn copy_object(&self, src: &BlobObjectId, dest: &BlobObjectId) -> Result<(), String> {
    let mut s = write(&self.state);
    let data = {
      let c = s.container(&src.container)?;
      Arc::clone(&c.objects.get(&src.object).ok_or_else(|| format!("blob object \"{}/{}\" does not exist", src.container, src.object))?.data)
    };
    s.commit_put(&self.quotas, &dest.container, dest.object.clone(), data)
  }
  fn move_object(&self, src: &BlobObjectId, dest: &BlobObjectId) -> Result<(), String> {
    if src == dest {
      let s = read(&self.state);
      let _ = s.container(&src.container)?.objects.get(&src.object).ok_or_else(|| format!("blob object \"{}/{}\" does not exist", src.container, src.object))?;
      return Ok(());
    }
    let mut s = write(&self.state);
    let src_len = {
      let c = s.container(&src.container)?;
      c.objects.get(&src.object).ok_or_else(|| format!("blob object \"{}/{}\" does not exist", src.container, src.object))?.data.len() as u64
    };
    if src_len > self.quotas.max_object_bytes {
      return Err(format!("blob object \"{}\" ({src_len} bytes) exceeds max_object_bytes ({})", dest.object, self.quotas.max_object_bytes));
    }
    let same_container = src.container == dest.container;
    if !same_container {
      let dest_c = s.container(&dest.container)?;
      let (dest_old_len, dest_is_new) = match dest_c.objects.get(&dest.object) {
        Some(existing) => (existing.data.len() as u64, false),
        None => (0, true),
      };
      if dest_is_new && dest_c.objects.len() >= self.quotas.max_objects_per_container {
        return Err(format!("blob container \"{}\" object quota ({}) exceeded", dest.container, self.quotas.max_objects_per_container));
      }
      let next_dest_bytes =
        dest_c.bytes.saturating_sub(dest_old_len).checked_add(dest_c.in_flight_bytes).and_then(|v| v.checked_add(src_len)).ok_or_else(|| "blob container byte quota overflow".to_owned())?;
      if next_dest_bytes > self.quotas.max_container_bytes {
        return Err(format!("blob container \"{}\" byte quota ({} bytes) exceeded", dest.container, self.quotas.max_container_bytes));
      }
    }
    let Some(obj) = s.container_mut(&src.container)?.objects.remove(&src.object) else {
      return Err(format!("blob object \"{}/{}\" does not exist", src.container, src.object));
    };
    if !same_container {
      let src_c = s.container_mut(&src.container)?;
      src_c.bytes = src_c.bytes.saturating_sub(src_len);
    }
    let (overwritten_len, overwrote) = {
      let dest_c = s.container_mut(&dest.container)?;
      let (overwritten_len, overwrote) = match dest_c.objects.insert(dest.object.clone(), obj) {
        Some(prev) => (prev.data.len() as u64, true),
        None => (0, false),
      };
      if same_container {
        dest_c.bytes = dest_c.bytes.saturating_sub(overwritten_len);
      } else {
        dest_c.bytes = dest_c.bytes.saturating_sub(overwritten_len).saturating_add(src_len);
      }
      (overwritten_len, overwrote)
    };
    if overwrote {
      s.total_bytes = s.total_bytes.saturating_sub(overwritten_len);
      s.total_objects = s.total_objects.saturating_sub(1);
    }
    Ok(())
  }
}
