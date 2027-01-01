mod fs;
mod memory;

pub use fs::FsBlobBackend;
pub use memory::MemoryBlobBackend;

use cordis_http::Bytes;
use std::{
  path::Path,
  sync::Arc,
  time::{SystemTime, UNIX_EPOCH},
};
use tokio::sync::Semaphore;

pub const DEFAULT_MAX_BLOB_OBJECT_BYTES: u64 = 16 * 1024 * 1024;
pub const DEFAULT_MAX_BLOB_CONTAINER_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_MAX_BLOB_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
pub const DEFAULT_MAX_BLOB_OBJECTS_PER_CONTAINER: usize = 10_000;
pub const DEFAULT_MAX_BLOB_TOTAL_OBJECTS: usize = 100_000;
pub const DEFAULT_MAX_BLOB_CONTAINERS: usize = 1_024;
pub const DEFAULT_MAX_BLOB_IN_FLIGHT_STREAMS: usize = 64;
pub const DEFAULT_MAX_BLOB_NAME_BYTES: usize = 256;
pub(crate) const BLOB_STREAM_CHUNK_BYTES: usize = 64 * 1024;
const DEFAULT_MAX_CONCURRENT_BLOCKING_OPS: usize = 32;

/// Quota limits enforced by built-in `BlobBackend` implementations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlobQuotaConfig {
  pub max_object_bytes: u64,
  pub max_container_bytes: u64,
  pub max_total_bytes: u64,
  pub max_objects_per_container: usize,
  pub max_total_objects: usize,
  pub max_containers: usize,
  pub max_in_flight_streams: usize,
}

impl Default for BlobQuotaConfig {
  fn default() -> Self {
    Self {
      max_object_bytes: DEFAULT_MAX_BLOB_OBJECT_BYTES,
      max_container_bytes: DEFAULT_MAX_BLOB_CONTAINER_BYTES,
      max_total_bytes: DEFAULT_MAX_BLOB_TOTAL_BYTES,
      max_objects_per_container: DEFAULT_MAX_BLOB_OBJECTS_PER_CONTAINER,
      max_total_objects: DEFAULT_MAX_BLOB_TOTAL_OBJECTS,
      max_containers: DEFAULT_MAX_BLOB_CONTAINERS,
      max_in_flight_streams: DEFAULT_MAX_BLOB_IN_FLIGHT_STREAMS,
    }
  }
}

macro_rules! blob_quota_builders {
  ($($fn:ident($field:ident: $ty:ty);)*) => {
    $(pub const fn $fn(mut self, max: $ty) -> Self { self.$field = max; self })*
  };
}

impl BlobQuotaConfig {
  blob_quota_builders! {
    with_max_object_bytes(max_object_bytes: u64);
    with_max_container_bytes(max_container_bytes: u64);
    with_max_total_bytes(max_total_bytes: u64);
    with_max_objects_per_container(max_objects_per_container: usize);
    with_max_total_objects(max_total_objects: usize);
    with_max_containers(max_containers: usize);
    with_max_in_flight_streams(max_in_flight_streams: usize);
  }
}

pub use crate::wire::cloud::{BlobContainerMetadata, BlobObjectId, BlobObjectMetadata};

/// Streaming read handle returned by [`BlobBackend::open_read`].
pub trait BlobReadStream: Send {
  /// Exact byte length of the opened `[start, end]` range.
  fn size(&self) -> u64;
  /// Reads up to `max_bytes` from the stream. Returns `Ok(None)` at EOF.
  ///
  /// # Contract
  /// - `ensures`: `Ok(Some(chunk)) => chunk.len() <= max_bytes`
  /// - `ensures`: when `max_bytes == 0` and not at EOF, returns `Ok(Some(Vec::new()))` without advancing the stream cursor.
  fn read_chunk(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>, String>;
  /// Reads up to `max_bytes` as zero-copy [`Bytes`]. Returns `Ok(None)` at EOF.
  ///
  /// # Contract
  /// - `ensures`: `Ok(Some(chunk)) => chunk.len() <= max_bytes`
  /// - `ensures`: when `max_bytes == 0` and not at EOF, returns `Ok(Some(Bytes::new()))` without advancing the stream cursor.
  fn read_chunk_bytes(&mut self, max_bytes: usize) -> Result<Option<Bytes>, String> {
    self.read_chunk(max_bytes).map(|opt| opt.map(Bytes::from))
  }
}

/// Streaming write handle returned by [`BlobBackend::begin_write`].
/// Dropping without calling [`BlobWriteStream::finish`] must abort cleanly and leave no partial object.
pub trait BlobWriteStream: Send {
  fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), String>;
  fn finish(self: Box<Self>) -> Result<(), String>;
}

/// Pluggable object storage backend for [`BlobStore`] and `wasi:blobstore@0.2.0-draft`.
pub trait BlobBackend: Send + Sync + 'static {
  /// Returns `true` if backend operations may block on filesystem or network I/O.
  fn is_blocking(&self) -> bool {
    true
  }
  /// Returns `true` if uncommitted write streams buffer object bytes in host RAM.
  fn buffers_in_memory(&self) -> bool {
    false
  }
  fn create_container(&self, name: &str) -> Result<(), String>;
  fn get_container_info(&self, name: &str) -> Result<BlobContainerMetadata, String>;
  fn delete_container(&self, name: &str) -> Result<(), String>;
  fn container_exists(&self, name: &str) -> Result<bool, String>;
  fn list_objects(&self, container: &str) -> Result<Vec<String>, String>;
  fn has_object(&self, container: &str, object: &str) -> Result<bool, String>;
  fn object_info(&self, container: &str, object: &str) -> Result<BlobObjectMetadata, String>;
  fn open_read(&self, container: &str, object: &str, start: u64, end: u64) -> Result<Box<dyn BlobReadStream>, String>;
  fn begin_write(&self, container: &str, object: &str) -> Result<Box<dyn BlobWriteStream>, String>;
  fn delete_object(&self, container: &str, object: &str) -> Result<(), String>;
  fn delete_objects(&self, container: &str, objects: &[String]) -> Result<(), String> {
    for obj in objects {
      self.delete_object(container, obj)?;
    }
    Ok(())
  }
  fn clear(&self, container: &str) -> Result<(), String>;
  fn copy_object(&self, src: &BlobObjectId, dest: &BlobObjectId) -> Result<(), String> {
    let meta = self.object_info(&src.container, &src.object)?;
    let mut reader = self.open_read(&src.container, &src.object, 0, meta.size.saturating_sub(1))?;
    let mut writer = self.begin_write(&dest.container, &dest.object)?;
    while let Some(chunk) = reader.read_chunk(BLOB_STREAM_CHUNK_BYTES)? {
      writer.write_chunk(&chunk)?;
    }
    writer.finish()
  }
  /// Moves an object from `src` to `dest`.
  ///
  /// The default implementation performs a crash-safe copy-then-delete for third-party backends.
  /// Quota-enforcing backends should override this method with net-delta quota validation and an O(1) atomic rename.
  fn move_object(&self, src: &BlobObjectId, dest: &BlobObjectId) -> Result<(), String> {
    if src == dest {
      let _ = self.object_info(&src.container, &src.object)?;
      return Ok(());
    }
    self.copy_object(src, dest)?;
    self.delete_object(&src.container, &src.object)
  }
}

/// Strictly validates a container or object name before calling any backend.
/// Rejects empty names, names exceeding `DEFAULT_MAX_BLOB_NAME_BYTES`, NUL bytes,
/// path separators (`/` and `\`), and `.` or `..` traversal segments.
pub fn validate_blob_name(kind: &str, name: &str) -> Result<(), String> {
  if name.is_empty() {
    return Err(format!("invalid blob {kind} name: cannot be empty"));
  }
  if name.len() > DEFAULT_MAX_BLOB_NAME_BYTES {
    return Err(format!("invalid blob {kind} name: length {} exceeds maximum ({DEFAULT_MAX_BLOB_NAME_BYTES} bytes)", name.len()));
  }
  if name == "." || name == ".." || name.contains("..") {
    return Err(format!("invalid blob {kind} name {name:?}: path traversal segment is forbidden"));
  }
  if name.bytes().any(|b| b == 0 || b == b'/' || b == b'\\') {
    return Err(format!("invalid blob {kind} name {name:?}: contains forbidden path separator or NUL byte"));
  }
  Ok(())
}

/// Resolves an inclusive `[start, end]` byte range against an object of `size` bytes.
/// Returns `(start, len)` for the slice.
fn resolve_inclusive_range(size: u64, start: u64, end: u64) -> Result<(u64, u64), String> {
  if start > end {
    return Err(format!("invalid byte range: start ({start}) > end ({end})"));
  }
  if size == 0 {
    if start == 0 {
      return Ok((0, 0));
    }
    return Err(format!("byte range start ({start}) exceeds empty object size"));
  }
  if start >= size {
    return Err(format!("byte range start ({start}) exceeds object size ({size})"));
  }
  let eff_end = end.min(size - 1);
  Ok((start, eff_end - start + 1))
}

#[derive(Clone, Copy)]
pub(super) struct QuotaTotals {
  pub(super) bytes: u64,
  pub(super) in_flight_bytes: u64,
  pub(super) objects: usize,
}

#[derive(Default)]
pub(super) struct QuotaLedger {
  next_generation: u64,
  pub(super) total_bytes: u64,
  pub(super) total_in_flight_bytes: u64,
  pub(super) total_objects: usize,
  pub(super) in_flight_streams: usize,
}

impl QuotaLedger {
  pub(super) fn alloc_generation(&mut self) -> u64 {
    let generation = self.next_generation.max(1);
    self.next_generation = generation.saturating_add(1);
    generation
  }
  pub(super) fn totals(&self) -> QuotaTotals {
    QuotaTotals { bytes: self.total_bytes, in_flight_bytes: self.total_in_flight_bytes, objects: self.total_objects }
  }
  pub(super) fn check_stream_limit(&self, quotas: &BlobQuotaConfig) -> Result<(), String> {
    if self.in_flight_streams >= quotas.max_in_flight_streams {
      return Err(format!("blob store in-flight write stream limit ({}) exceeded", quotas.max_in_flight_streams));
    }
    Ok(())
  }
  pub(super) fn add_in_flight_bytes(&mut self, delta: u64) {
    self.total_in_flight_bytes = self.total_in_flight_bytes.saturating_add(delta);
  }
  pub(super) fn sub_in_flight_bytes(&mut self, bytes: u64) {
    self.total_in_flight_bytes = self.total_in_flight_bytes.saturating_sub(bytes);
  }
  pub(super) fn release_stream(&mut self, bytes: u64) {
    self.sub_in_flight_bytes(bytes);
    self.in_flight_streams = self.in_flight_streams.saturating_sub(1);
  }
  pub(super) fn record_put(&mut self, old_len: u64, new_len: u64, is_new: bool) {
    if is_new {
      self.total_objects = self.total_objects.saturating_add(1);
    }
    self.total_bytes = self.total_bytes.saturating_sub(old_len).saturating_add(new_len);
  }
  pub(super) fn record_delete(&mut self, removed_bytes: u64, removed_objects: usize) {
    self.total_bytes = self.total_bytes.saturating_sub(removed_bytes);
    self.total_objects = self.total_objects.saturating_sub(removed_objects);
  }
}

pub(super) fn check_object_size(quotas: &BlobQuotaConfig, object: &str, len: u64) -> Result<(), String> {
  if len > quotas.max_object_bytes {
    return Err(format!("blob object \"{object}\" ({len} bytes) exceeds max_object_bytes ({})", quotas.max_object_bytes));
  }
  Ok(())
}

fn check_byte_limit(bytes: u64, in_flight: u64, old_len: u64, add: u64, max: u64, overflow_msg: &str, exceeded_msg: impl FnOnce() -> String) -> Result<(), String> {
  let next = bytes.saturating_sub(old_len).checked_add(in_flight).and_then(|v| v.checked_add(add)).ok_or_else(|| overflow_msg.to_owned())?;
  if next > max { Err(exceeded_msg()) } else { Ok(()) }
}

fn check_container_and_total_bytes(quotas: &BlobQuotaConfig, container: &str, c: QuotaTotals, total: QuotaTotals, old_len: u64, add: u64) -> Result<(), String> {
  check_byte_limit(c.bytes, c.in_flight_bytes, old_len, add, quotas.max_container_bytes, "blob container byte quota overflow", || {
    format!("blob container \"{container}\" byte quota ({} bytes) exceeded", quotas.max_container_bytes)
  })?;
  check_byte_limit(total.bytes, total.in_flight_bytes, old_len, add, quotas.max_total_bytes, "blob store total byte quota overflow", || {
    format!("blob store total byte quota ({} bytes) exceeded", quotas.max_total_bytes)
  })
}

pub(super) fn check_put_quotas(quotas: &BlobQuotaConfig, container: &str, object: &str, c: QuotaTotals, total: QuotaTotals, existing_len: Option<u64>, new_len: u64) -> Result<(), String> {
  check_object_size(quotas, object, new_len)?;
  let old_len = match existing_len {
    Some(len) => len,
    None => {
      if c.objects >= quotas.max_objects_per_container {
        return Err(format!("blob container \"{container}\" object quota ({}) exceeded", quotas.max_objects_per_container));
      }
      if total.objects >= quotas.max_total_objects {
        return Err(format!("blob store total object quota ({}) exceeded", quotas.max_total_objects));
      }
      0
    }
  };
  check_container_and_total_bytes(quotas, container, c, total, old_len, new_len)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn check_in_flight_quotas(
  quotas: &BlobQuotaConfig, container: &str, object: &str, c: QuotaTotals, total: QuotaTotals, existing_len: Option<u64>, next_len: u64, delta: u64,
) -> Result<(), String> {
  check_object_size(quotas, object, next_len)?;
  check_container_and_total_bytes(quotas, container, c, total, existing_len.unwrap_or(0), delta)
}

pub(super) fn check_move_dest_quotas(quotas: &BlobQuotaConfig, dest_container: &str, dest: QuotaTotals, dest_existing: Option<u64>, src_len: u64) -> Result<(), String> {
  let old_len = match dest_existing {
    Some(len) => len,
    None => {
      if dest.objects >= quotas.max_objects_per_container {
        return Err(format!("blob container \"{dest_container}\" object quota ({}) exceeded", quotas.max_objects_per_container));
      }
      0
    }
  };
  check_byte_limit(dest.bytes, dest.in_flight_bytes, old_len, src_len, quotas.max_container_bytes, "blob container byte quota overflow", || {
    format!("blob container \"{dest_container}\" byte quota ({} bytes) exceeded", quotas.max_container_bytes)
  })
}

fn validate_object_pair(container: &str, object: &str) -> Result<(), String> {
  validate_blob_name("container", container)?;
  validate_blob_name("object", object)
}

#[inline]
pub(crate) fn now_unix_secs() -> u64 {
  SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Pluggable host blob store shared across WASM plugin instances.
#[derive(Clone)]
pub struct BlobStore {
  backend: Arc<dyn BlobBackend>,
  blocking_sem: Arc<Semaphore>,
}

impl Default for BlobStore {
  fn default() -> Self {
    Self::new()
  }
}

impl BlobStore {
  /// Creates an in-memory `BlobStore` with default quotas.
  pub fn new() -> Self {
    Self::with_backend(MemoryBlobBackend::new())
  }
  /// Creates an in-memory `BlobStore` with custom quotas.
  pub fn with_memory_quotas(quotas: BlobQuotaConfig) -> Self {
    Self::with_backend(MemoryBlobBackend::with_quotas(quotas))
  }
  /// Creates a `cordis-fs`-confined filesystem `BlobStore` rooted at `root`.
  pub fn with_fs(root: impl AsRef<Path>) -> Result<Self, String> {
    Ok(Self::with_backend(FsBlobBackend::open(root)?))
  }
  /// Creates a `cordis-fs`-confined filesystem `BlobStore` rooted at `root` with custom quotas.
  pub fn with_fs_quotas(root: impl AsRef<Path>, quotas: BlobQuotaConfig) -> Result<Self, String> {
    Ok(Self::with_backend(FsBlobBackend::open_with_quotas(root, quotas)?))
  }
  /// Wraps a custom [`BlobBackend`] implementation.
  pub fn with_backend(backend: impl BlobBackend) -> Self {
    Self { backend: Arc::new(backend), blocking_sem: Arc::new(Semaphore::new(DEFAULT_MAX_CONCURRENT_BLOCKING_OPS)) }
  }
  #[inline]
  pub(crate) fn is_blocking(&self) -> bool {
    self.backend.is_blocking()
  }
  #[inline]
  pub(crate) fn buffers_in_memory(&self) -> bool {
    self.backend.buffers_in_memory()
  }
  #[inline]
  pub(crate) fn blocking_sem(&self) -> Arc<Semaphore> {
    Arc::clone(&self.blocking_sem)
  }
  /// Runs a backend operation inline for non-blocking backends, or on Tokio's blocking pool with bounded concurrency.
  pub(crate) async fn run_blocking<T: Send + 'static>(&self, op: impl FnOnce(Self) -> Result<T, String> + Send + 'static) -> Result<T, String> {
    if !self.backend.is_blocking() {
      return op(self.clone());
    }
    let _permit = self.blocking_sem.acquire().await.map_err(|_| "blobstore blocking executor closed".to_owned())?;
    let this = self.clone();
    tokio::task::spawn_blocking(move || op(this)).await.map_err(|e| format!("blobstore task failed: {e}"))?
  }
  /// Offloads dropping a blocking resource (such as an uncommitted write stream) to Tokio's blocking pool.
  pub(crate) fn spawn_blocking_drop<T: Send + 'static>(&self, value: T) {
    if !self.backend.is_blocking() {
      drop(value);
      return;
    }
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
      handle.spawn_blocking(move || drop(value));
    } else {
      drop(value);
    }
  }
  fn validate_and_forward_container<T>(&self, name: &str, f: impl FnOnce(&dyn BlobBackend, &str) -> Result<T, String>) -> Result<T, String> {
    validate_blob_name("container", name)?;
    f(&*self.backend, name)
  }
  fn validate_and_forward_object<T>(&self, container: &str, object: &str, f: impl FnOnce(&dyn BlobBackend, &str, &str) -> Result<T, String>) -> Result<T, String> {
    validate_object_pair(container, object)?;
    f(&*self.backend, container, object)
  }
  fn validate_and_forward_transfer(&self, src: &BlobObjectId, dest: &BlobObjectId, f: impl FnOnce(&dyn BlobBackend, &BlobObjectId, &BlobObjectId) -> Result<(), String>) -> Result<(), String> {
    validate_object_pair(&src.container, &src.object)?;
    validate_object_pair(&dest.container, &dest.object)?;
    f(&*self.backend, src, dest)
  }
  pub fn open_read(&self, container: &str, object: &str, start: u64, end: u64) -> Result<Box<dyn BlobReadStream>, String> {
    validate_object_pair(container, object)?;
    if start > end {
      return Err(format!("invalid byte range: start ({start}) > end ({end})"));
    }
    self.backend.open_read(container, object, start, end)
  }
  pub fn delete_objects(&self, container: &str, objects: &[String]) -> Result<(), String> {
    validate_blob_name("container", container)?;
    for obj in objects {
      validate_blob_name("object", obj)?;
    }
    self.backend.delete_objects(container, objects)
  }
}

macro_rules! blob_store_forward {
  (container $($c_fn:ident -> $c_ret:ty),+ $(,)?; object $($o_fn:ident -> $o_ret:ty),+ $(,)?; transfer $($t_fn:ident),+ $(,)?) => {
    impl BlobStore {
      $(pub fn $c_fn(&self, name: &str) -> Result<$c_ret, String> { self.validate_and_forward_container(name, BlobBackend::$c_fn) })+
      $(pub fn $o_fn(&self, container: &str, object: &str) -> Result<$o_ret, String> { self.validate_and_forward_object(container, object, BlobBackend::$o_fn) })+
      $(pub fn $t_fn(&self, src: &BlobObjectId, dest: &BlobObjectId) -> Result<(), String> { self.validate_and_forward_transfer(src, dest, BlobBackend::$t_fn) })+
    }
  };
}

blob_store_forward!(
  container create_container -> (), get_container_info -> BlobContainerMetadata, delete_container -> (), container_exists -> bool, list_objects -> Vec<String>, clear -> ();
  object has_object -> bool, object_info -> BlobObjectMetadata, begin_write -> Box<dyn BlobWriteStream>, delete_object -> ();
  transfer copy_object, move_object
);
