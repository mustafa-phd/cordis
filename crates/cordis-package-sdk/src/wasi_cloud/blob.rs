//! WASI blobstore (`wasi:blobstore/{types,container,blobstore}@0.2.0-draft`) wrapper.
#[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
use super::wit::wasi::{
  blobstore::{blobstore as wit_bs, container as wit_cont, types as wit_ty},
  io::streams as wit_streams,
};
use alloc::{string::String, string::ToString, vec::Vec};
pub use cordis_package_wasm::wire::cloud::{BlobContainerMetadata as ContainerMetadata, BlobObjectId as ObjectId, BlobObjectMetadata as ObjectMetadata};
use core::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlobError {
  Store(String),
  Stream(String),
  Utf8(String),
}

impl_err!(BlobError, |s, f| match s {
  Self::Store(msg) => f.write_str(msg),
  Self::Stream(msg) => write!(f, "blobstore stream error: {msg}"),
  Self::Utf8(msg) => write!(f, "blobstore UTF-8 error: {msg}"),
});

#[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
fn unsup() -> BlobError {
  BlobError::Store(String::from("wasi:blobstore requires wasm32 with the `wasi-cloud` feature"))
}

pub struct Container {
  name: String,
  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  handle: wit_cont::Container,
}

pub struct ObjectNameStream {
  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  handle: wit_cont::StreamObjectNames,
}

pub struct IncomingValue {
  size: u64,
  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  handle: wit_ty::IncomingValue,
}

pub struct IncomingValueStream {
  size: u64,
  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  stream: Option<wit_streams::InputStream>,
  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
  data: Vec<u8>,
  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
  offset: usize,
}

pub struct OutgoingValue {
  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  handle: wit_ty::OutgoingValue,
}

pub struct OutgoingValueWriter {
  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  stream: Option<wit_streams::OutputStream>,
  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  value: Option<wit_ty::OutgoingValue>,
  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
  sink: Option<alloc::rc::Rc<core::cell::RefCell<Vec<u8>>>>,
  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
  closed: bool,
}

impl_named_debug! {
  Container => "Container", name;
  IncomingValue => "IncomingValue", size;
  IncomingValueStream => "IncomingValueStream", size;
  ObjectNameStream => "ObjectNameStream";
  OutgoingValue => "OutgoingValue";
  OutgoingValueWriter => "OutgoingValueWriter";
}

#[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
fn map_stream_err(err: wit_streams::StreamError) -> BlobError {
  match err {
    wit_streams::StreamError::Closed => BlobError::Stream(String::from("stream closed")),
    wit_streams::StreamError::LastOperationFailed(e) => BlobError::Stream(e.to_debug_string()),
  }
}

impl_wasi_methods! { Container;
  create(name: impl Into<String>) -> Result<Self, BlobError> { { let name = name.into(); wit_bs::create_container(&name).map(|handle| Self { name, handle }).map_err(BlobError::Store) } }
  get(name: impl Into<String>) -> Result<Self, BlobError> { { let name = name.into(); wit_bs::get_container(&name).map(|handle| Self { name, handle }).map_err(BlobError::Store) } }
  name(&self) -> Result<String, BlobError> { self.handle.name().map_err(BlobError::Store) }
  info(&self) -> Result<ContainerMetadata, BlobError> { self.handle.info().map(|m| ContainerMetadata { name: m.name, created_at: m.created_at }).map_err(BlobError::Store) }
  get_data(&self, name: &str, start: u64, end: u64) -> Result<IncomingValue, BlobError> {
    self.handle.get_data(name, start, end).map(|handle| IncomingValue { size: handle.size(), handle }).map_err(BlobError::Store)
  }
  write_data(&self, name: &str, data: &OutgoingValue) -> Result<(), BlobError> { self.handle.write_data(name, &data.handle).map_err(BlobError::Store) }
  list_objects(&self) -> Result<ObjectNameStream, BlobError> { self.handle.list_objects().map(|handle| ObjectNameStream { handle }).map_err(BlobError::Store) }
  delete_object(&self, name: &str) -> Result<(), BlobError> { self.handle.delete_object(name).map_err(BlobError::Store) }
  delete_objects(&self, names: &[impl AsRef<str>]) -> Result<(), BlobError> {
    {
      let refs: Vec<&str> = names.iter().map(AsRef::as_ref).collect();
      self.handle.delete_objects(&refs).map_err(BlobError::Store)
    }
  }
  has_object(&self, name: &str) -> Result<bool, BlobError> { self.handle.has_object(name).map_err(BlobError::Store) }
  object_info(&self, name: &str) -> Result<ObjectMetadata, BlobError> {
    self.handle.object_info(name).map(|m| ObjectMetadata { name: m.name, container: m.container, created_at: m.created_at, size: m.size }).map_err(BlobError::Store)
  }
  clear(&self) -> Result<(), BlobError> { self.handle.clear().map_err(BlobError::Store) }
}

impl Container {
  pub fn container_name(&self) -> &str {
    &self.name
  }
  pub fn get_bytes(&self, name: &str) -> Result<Vec<u8>, BlobError> {
    self.get_data(name, 0, u64::MAX)?.read_all()
  }
  pub fn get_string(&self, name: &str) -> Result<String, BlobError> {
    String::from_utf8(self.get_bytes(name)?).map_err(|e| BlobError::Utf8(e.to_string()))
  }
  pub fn put_bytes(&self, name: &str, data: &[u8]) -> Result<(), BlobError> {
    let out = OutgoingValue::new()?;
    self.write_data(name, &out)?;
    out.write_all_and_finish(data)
  }
  pub fn write_stream(&self, name: &str) -> Result<OutgoingValueWriter, BlobError> {
    let out = OutgoingValue::new()?;
    self.write_data(name, &out)?;
    out.into_writer()
  }
  pub fn list_all_objects(&self) -> Result<Vec<String>, BlobError> {
    let stream = self.list_objects()?;
    let mut all = Vec::new();
    loop {
      let (batch, end) = stream.read(1024)?;
      all.extend(batch);
      if end {
        return Ok(all);
      }
    }
  }
}

impl_wasi_methods! { ObjectNameStream;
  read(&self, len: u64) -> Result<(Vec<String>, bool), BlobError> { self.handle.read_stream_object_names(len).map_err(BlobError::Store) }
  skip(&self, num: u64) -> Result<(u64, bool), BlobError> { self.handle.skip_stream_object_names(num).map_err(BlobError::Store) }
}

impl_wasi_methods! { IncomingValue;
  consume_sync(self) -> Result<Vec<u8>, BlobError> { wit_ty::IncomingValue::incoming_value_consume_sync(self.handle).map_err(BlobError::Store) }
  into_stream(self) -> Result<IncomingValueStream, BlobError> {
    wit_ty::IncomingValue::incoming_value_consume_async(self.handle)
      .map(|stream| IncomingValueStream { size: self.size, stream: Some(stream) })
      .map_err(BlobError::Store)
  }
}

impl IncomingValue {
  pub fn size(&self) -> u64 {
    self.size
  }
  pub fn read_all(self) -> Result<Vec<u8>, BlobError> {
    let expected = self.size;
    let mut stream = self.into_stream()?;
    let mut out = Vec::new();
    if expected > 65_536
      && let Ok(cap) = usize::try_from(expected)
    {
      let _ = out.try_reserve_exact(cap);
    }
    while let Some(chunk) = stream.next_chunk(65_536)? {
      if out.is_empty() && out.capacity() == 0 {
        out = chunk;
      } else {
        out.extend_from_slice(&chunk);
      }
    }
    Ok(out)
  }
}

impl IncomingValueStream {
  pub fn size(&self) -> u64 {
    self.size
  }
  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
  pub fn from_bytes(data: impl Into<Vec<u8>>) -> Self {
    let data = data.into();
    let size = data.len() as u64;
    Self { size, data, offset: 0 }
  }
  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  pub fn next_chunk(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>, BlobError> {
    let Some(stream) = self.stream.as_ref() else {
      return Ok(None);
    };
    let max = max_bytes.clamp(1, 65_536) as u64;
    loop {
      match stream.blocking_read(max) {
        Ok(chunk) if chunk.is_empty() => continue,
        Ok(chunk) => return Ok(Some(chunk)),
        Err(wit_streams::StreamError::Closed) => {
          self.stream = None;
          return Ok(None);
        }
        Err(err) => {
          self.stream = None;
          return Err(map_stream_err(err));
        }
      }
    }
  }
  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
  pub fn next_chunk(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>, BlobError> {
    if self.offset >= self.data.len() {
      return Ok(None);
    }
    let n = (self.data.len() - self.offset).min(max_bytes.clamp(1, 65_536));
    if self.offset == 0 && n == self.data.len() {
      return Ok(Some(core::mem::take(&mut self.data)));
    }
    let end = self.offset + n;
    let chunk = self.data[self.offset..end].to_vec();
    self.offset = end;
    Ok(Some(chunk))
  }
}

#[cfg(feature = "std")]
impl std::io::Read for IncomingValueStream {
  fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
    crate::read_chunked_into(buf, |n| self.next_chunk(n))
  }
}

impl_wasi_methods! { OutgoingValue;
  new() -> Result<Self, BlobError> { Ok(Self { handle: wit_ty::OutgoingValue::new_outgoing_value() }) }
  finish(self) -> Result<(), BlobError> { wit_ty::OutgoingValue::finish(self.handle).map_err(BlobError::Store) }
  into_writer(self) -> Result<OutgoingValueWriter, BlobError> {
    self
      .handle
      .outgoing_value_write_body()
      .map(|stream| OutgoingValueWriter { stream: Some(stream), value: Some(self.handle) })
      .map_err(|()| BlobError::Stream(String::from("failed to open outgoing-value body stream")))
  }
}

impl OutgoingValue {
  pub fn write_all_and_finish(self, data: &[u8]) -> Result<(), BlobError> {
    let mut writer = self.into_writer()?;
    writer.write_chunk(data)?;
    writer.finish()
  }
}

const OUTGOING_STREAM_CLOSED_ERR: &str = "outgoing blobstore stream already finished or closed";
const WASI_BLOB_CHUNK_BYTES: usize = 65_536;

impl OutgoingValueWriter {
  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
  pub fn in_memory() -> (Self, alloc::rc::Rc<core::cell::RefCell<Vec<u8>>>) {
    let sink = alloc::rc::Rc::new(core::cell::RefCell::new(Vec::new()));
    (Self { sink: Some(alloc::rc::Rc::clone(&sink)), closed: false }, sink)
  }
  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
  pub fn closed() -> Self {
    Self { sink: None, closed: true }
  }
  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  fn handle_stream_err(&mut self, err: wit_streams::StreamError) -> BlobError {
    if matches!(err, wit_streams::StreamError::Closed) {
      self.stream = None;
    }
    map_stream_err(err)
  }
  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  fn write_single_chunk(&mut self, buf: &[u8]) -> Result<usize, BlobError> {
    if self.stream.is_none() {
      return Err(BlobError::Stream(String::from(OUTGOING_STREAM_CLOSED_ERR)));
    }
    if buf.is_empty() {
      return Ok(0);
    }
    loop {
      let Some(stream) = self.stream.as_ref() else {
        return Err(BlobError::Stream(String::from(OUTGOING_STREAM_CLOSED_ERR)));
      };
      let avail = match stream.check_write() {
        Ok(n) => usize::try_from(n).unwrap_or(usize::MAX),
        Err(err) => return Err(self.handle_stream_err(err)),
      };
      if avail == 0 {
        stream.subscribe().block();
        continue;
      }
      let n = avail.min(WASI_BLOB_CHUNK_BYTES).min(buf.len());
      if let Err(err) = stream.write(&buf[..n]) {
        return Err(self.handle_stream_err(err));
      }
      return Ok(n);
    }
  }
  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
  fn write_single_chunk(&mut self, buf: &[u8]) -> Result<usize, BlobError> {
    let Some(sink) = self.sink.as_ref().filter(|_| !self.closed) else {
      return Err(BlobError::Stream(String::from(OUTGOING_STREAM_CLOSED_ERR)));
    };
    if buf.is_empty() {
      return Ok(0);
    }
    let n = buf.len().min(WASI_BLOB_CHUNK_BYTES);
    sink.borrow_mut().extend_from_slice(&buf[..n]);
    Ok(n)
  }
  pub fn write_chunk(&mut self, rem: &[u8]) -> Result<(), BlobError> {
    if rem.is_empty() {
      return self.write_single_chunk(rem).map(|_| ());
    }
    crate::write_chunked_and_flush(self, rem, Self::write_single_chunk, Self::flush)
  }
}

impl_wasi_methods! { OutgoingValueWriter;
  flush(&mut self) -> Result<(), BlobError> {
    {
      let Some(stream) = self.stream.as_ref() else {
        return Err(BlobError::Stream(String::from(OUTGOING_STREAM_CLOSED_ERR)));
      };
      if let Err(err) = stream.blocking_flush() {
        return Err(self.handle_stream_err(err));
      }
      Ok(())
    }; native: if self.closed || self.sink.is_none() { Err(BlobError::Stream(String::from(OUTGOING_STREAM_CLOSED_ERR))) } else { Ok(()) }
  }
  finish(mut self) -> Result<(), BlobError> {
    {
      drop(self.stream.take());
      match self.value.take() {
        Some(handle) => wit_ty::OutgoingValue::finish(handle).map_err(BlobError::Store),
        None => Err(BlobError::Stream(String::from(OUTGOING_STREAM_CLOSED_ERR))),
      }
    }; native: {
      if self.closed || self.sink.is_none() {
        return Err(BlobError::Stream(String::from(OUTGOING_STREAM_CLOSED_ERR)));
      }
      self.closed = true;
      self.sink = None;
      Ok(())
    }
  }
}

#[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
impl Drop for OutgoingValueWriter {
  fn drop(&mut self) {
    drop(self.stream.take());
    drop(self.value.take());
  }
}

impl fmt::Write for OutgoingValueWriter {
  fn write_str(&mut self, s: &str) -> fmt::Result {
    self.write_chunk(s.as_bytes()).map_err(|_| fmt::Error)
  }
}

#[cfg(feature = "std")]
impl std::io::Write for OutgoingValueWriter {
  fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
    if buf.is_empty() {
      return Ok(0);
    }
    self.write_single_chunk(buf).map_err(|e| std::io::Error::other(e.to_string()))
  }
  fn flush(&mut self) -> std::io::Result<()> {
    OutgoingValueWriter::flush(self).map_err(|e| std::io::Error::other(e.to_string()))
  }
}

#[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
fn to_wit_id(id: &ObjectId) -> wit_ty::ObjectId<'_> {
  wit_ty::ObjectId { container: &id.container, object: &id.object }
}

impl_wasi_fns! {
  create_container(name: &str) -> Result<Container, BlobError> { Container::create(name) }
  get_container(name: &str) -> Result<Container, BlobError> { Container::get(name) }
  delete_container(name: &str) -> Result<(), BlobError> { wit_bs::delete_container(name).map_err(BlobError::Store) }
  container_exists(name: &str) -> Result<bool, BlobError> { wit_bs::container_exists(name).map_err(BlobError::Store) }
  copy_object(src: &ObjectId, dest: &ObjectId) -> Result<(), BlobError> { wit_bs::copy_object(to_wit_id(src), to_wit_id(dest)).map_err(BlobError::Store) }
  move_object(src: &ObjectId, dest: &ObjectId) -> Result<(), BlobError> { wit_bs::move_object(to_wit_id(src), to_wit_id(dest)).map_err(BlobError::Store) }
}
