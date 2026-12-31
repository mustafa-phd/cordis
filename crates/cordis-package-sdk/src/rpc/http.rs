//! Outbound HTTP RPC client (`service = "http"`).
use super::*;
use crate::services::{SERVICE_HTTP, http::*, server::POSTCARD_CONTENT_TYPE};
use alloc::format;
rpc_fns! { SERVICE_HTTP;
  request(req: &HttpRequest) => "request", req => HttpResponse;
  stream_open(req: &HttpStreamOpenRequest) => "stream_open", req => HttpStreamOpenResponse;
  stream_read_outcome(stream_id: u64, max_bytes: Option<u32>) => "stream_read", &HttpStreamReadRequest { stream_id, max_bytes } => HttpStreamReadOutcome;
  stream_close(stream_id: u64) => "stream_close", &HttpStreamCloseRequest { stream_id } => HttpStreamCloseResponse : closed -> bool;
  stream_request_open(req: &HttpStreamRequestOpenRequest) => "stream_request_open", req => HttpStreamRequestOpenResponse : stream_id -> u64;
  stream_write(stream_id: u64, chunk: impl AsRef<[u8]>) => "stream_write", &(stream_id, BorrowedBytes(chunk.as_ref())) => HttpStreamWriteResponse : written -> u32;
  stream_finish(stream_id: u64) => "stream_finish", &HttpStreamFinishRequest { stream_id } => HttpStreamOpenResponse;
}
pub fn stream_read(stream_id: u64, max_bytes: Option<u32>) -> Result<HttpStreamReadResponse, String> {
  match stream_read_outcome(stream_id, max_bytes)? {
    HttpStreamReadOutcome::Chunk(resp) => Ok(resp),
    HttpStreamReadOutcome::Closed { message } => Err(message),
  }
}
fn send_request(method: &str, url: &str, headers: &[(&str, &str)], body: &[u8]) -> Result<HttpResponse, String> {
  rpc(SERVICE_HTTP, "request", &(method, url, headers, BorrowedBytes(body), None::<u64>))
}
pub fn get(url: impl AsRef<str>) -> Result<HttpResponse, String> {
  send_request("GET", url.as_ref(), &[], &[])
}
pub fn get_text(url: impl AsRef<str>) -> Result<String, String> {
  String::from_utf8(get(url)?.body).map_err(|e| e.to_string())
}
pub fn get_postcard<T: DeserializeOwned>(url: impl AsRef<str>) -> Result<T, String> {
  decode_str(&get(url)?.body)
}
pub fn delete(url: impl AsRef<str>) -> Result<HttpResponse, String> {
  send_request("DELETE", url.as_ref(), &[], &[])
}
pub fn post_bytes(url: impl AsRef<str>, body: impl AsRef<[u8]>) -> Result<HttpResponse, String> {
  send_request("POST", url.as_ref(), &[], body.as_ref())
}
pub fn post_postcard<T: Serialize + ?Sized>(url: impl AsRef<str>, value: &T) -> Result<HttpResponse, String> {
  with_encoded_str(value, |body| send_request("POST", url.as_ref(), &[("content-type", POSTCARD_CONTENT_TYPE)], body))
}
#[derive(Debug)]
struct StreamHandle {
  stream_id: u64,
  closed: bool,
}
impl StreamHandle {
  const fn new(stream_id: u64) -> Self {
    Self { stream_id, closed: false }
  }
  fn ensure_open(&self, kind: &str) -> Result<u64, String> {
    if self.closed { Err(format!("http {kind} stream is already closed")) } else { Ok(self.stream_id) }
  }
  fn close(&mut self) -> Result<bool, String> {
    if core::mem::replace(&mut self.closed, true) { Ok(false) } else { stream_close(self.stream_id) }
  }
}
impl Drop for StreamHandle {
  fn drop(&mut self) {
    let _ = self.close();
  }
}
macro_rules! delegate_stream_handle {
  () => {
    pub const fn stream_id(&self) -> u64 {
      self.handle.stream_id
    }
    pub const fn is_closed(&self) -> bool {
      self.handle.closed
    }
    pub fn close(&mut self) -> Result<bool, String> {
      self.handle.close()
    }
  };
}
#[derive(Debug)]
pub struct HttpResponseStream {
  handle: StreamHandle,
  status: u16,
  headers: HttpHeaders,
}
impl HttpResponseStream {
  delegate_stream_handle!();
  impl_status_predicates!(status);
  pub const fn status(&self) -> u16 {
    self.status
  }
  pub const fn from_stream_id(stream_id: u64) -> Self {
    Self { handle: StreamHandle::new(stream_id), status: 0, headers: HttpHeaders::new() }
  }
  pub fn open(req: &HttpStreamOpenRequest) -> Result<Self, String> {
    stream_open(req).map(Self::from_open_response)
  }
  pub fn from_open_response(resp: HttpStreamOpenResponse) -> Self {
    Self { handle: StreamHandle::new(resp.stream_id), status: resp.status, headers: resp.headers }
  }
  pub fn headers(&self) -> &HttpHeaders {
    &self.headers
  }
  pub fn header(&self, name: &str) -> Option<&str> {
    self.headers.get(name)
  }
  pub fn header_values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
    self.headers.values(name)
  }
  pub fn read(&mut self, max_bytes: Option<u32>) -> Result<HttpStreamReadResponse, String> {
    match stream_read_outcome(self.handle.ensure_open("response")?, max_bytes)? {
      HttpStreamReadOutcome::Chunk(resp) => {
        self.handle.closed |= resp.eof;
        Ok(resp)
      }
      HttpStreamReadOutcome::Closed { message } => {
        self.handle.closed = true;
        Err(message)
      }
    }
  }
  pub fn read_all(&mut self, max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
      let remaining = max_bytes.saturating_sub(out.len());
      let resp = self.read(Some(u32::try_from(remaining.saturating_add(1)).unwrap_or(u32::MAX))).inspect_err(|_| _ = self.close())?;
      if resp.chunk.len() > remaining {
        let _ = self.close();
        return Err(format!("http response stream exceeded max_bytes limit ({} > {max_bytes})", out.len().saturating_add(resp.chunk.len())));
      }
      if out.is_empty() {
        out = resp.chunk
      } else {
        out.extend_from_slice(&resp.chunk)
      }
      if resp.eof {
        return Ok(out);
      }
    }
  }
}
impl From<HttpStreamOpenResponse> for HttpResponseStream {
  fn from(resp: HttpStreamOpenResponse) -> Self {
    Self::from_open_response(resp)
  }
}
#[cfg(feature = "std")]
impl std::io::Read for HttpResponseStream {
  fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
    if buf.is_empty() || self.handle.closed {
      return Ok(0);
    }
    let cap = u32::try_from(buf.len()).unwrap_or(u32::MAX);
    loop {
      let resp = HttpResponseStream::read(self, Some(cap)).map_err(std::io::Error::other)?;
      if !resp.chunk.is_empty() {
        let n = resp.chunk.len().min(buf.len());
        buf[..n].copy_from_slice(&resp.chunk[..n]);
        return Ok(n);
      }
      if resp.eof {
        return Ok(0);
      }
    }
  }
}
#[derive(Debug)]
pub struct HttpRequestStream {
  handle: StreamHandle,
}
impl HttpRequestStream {
  delegate_stream_handle!();
  pub const fn from_stream_id(stream_id: u64) -> Self {
    Self { handle: StreamHandle::new(stream_id) }
  }
  pub fn open(req: &HttpStreamRequestOpenRequest) -> Result<Self, String> {
    stream_request_open(req).map(Self::from_stream_id)
  }
  pub fn write(&mut self, chunk: impl AsRef<[u8]>) -> Result<u32, String> {
    stream_write(self.handle.ensure_open("request")?, chunk)
  }
  pub fn finish(mut self) -> Result<HttpResponseStream, String> {
    let id = self.handle.ensure_open("request")?;
    self.handle.closed = true;
    stream_finish(id).map(HttpResponseStream::from_open_response)
  }
}
impl core::fmt::Write for HttpRequestStream {
  fn write_str(&mut self, s: &str) -> core::fmt::Result {
    let mut rest = s.as_bytes();
    while !rest.is_empty() {
      let n = self.write(rest).map_err(|_| core::fmt::Error)? as usize;
      if n == 0 || n > rest.len() {
        return Err(core::fmt::Error);
      }
      rest = &rest[n..];
    }
    Ok(())
  }
}
#[cfg(feature = "std")]
impl std::io::Write for HttpRequestStream {
  fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
    if buf.is_empty() {
      return Ok(0);
    }
    HttpRequestStream::write(self, buf).map(|n| n as usize).map_err(std::io::Error::other)
  }
  fn flush(&mut self) -> std::io::Result<()> {
    Ok(())
  }
}
