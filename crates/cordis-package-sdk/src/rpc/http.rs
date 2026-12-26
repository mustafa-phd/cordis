//! Outbound HTTP RPC client (`service = "http"`).
use super::*;
use crate::services::SERVICE_HTTP;
use crate::services::http::{
  HttpRequest, HttpResponse, HttpStreamCloseRequest, HttpStreamCloseResponse, HttpStreamFinishRequest, HttpStreamOpenRequest, HttpStreamOpenResponse, HttpStreamReadRequest, HttpStreamReadResponse,
  HttpStreamRequestOpenRequest, HttpStreamRequestOpenResponse, HttpStreamWriteResponse,
};
use crate::services::server::POSTCARD_CONTENT_TYPE;
use alloc::format;

rpc_fns! { SERVICE_HTTP;
  request(req: &HttpRequest) => "request", req => HttpResponse;
  stream_open(req: &HttpStreamOpenRequest) => "stream_open", req => HttpStreamOpenResponse;
  stream_read(stream_id: u64, max_bytes: Option<u32>) => "stream_read", &HttpStreamReadRequest { stream_id, max_bytes } => HttpStreamReadResponse;
  stream_close(stream_id: u64) => "stream_close", &HttpStreamCloseRequest { stream_id } => HttpStreamCloseResponse : closed -> bool;
  stream_request_open(req: &HttpStreamRequestOpenRequest) => "stream_request_open", req => HttpStreamRequestOpenResponse : stream_id -> u64;
  stream_write(stream_id: u64, chunk: impl AsRef<[u8]>) => "stream_write", &(stream_id, BorrowedBytes(chunk.as_ref())) => HttpStreamWriteResponse : written -> u32;
  stream_finish(stream_id: u64) => "stream_finish", &HttpStreamFinishRequest { stream_id } => HttpStreamOpenResponse;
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

fn is_host_closed_stream_error(err: &str) -> bool {
  const NEEDLES: &[&[u8]] = &[b"closed", b"timed out", b"not found", b"not in readable download state"];
  let bytes = err.as_bytes();
  (0..bytes.len()).any(|i| NEEDLES.iter().any(|n| bytes[i..].get(..n.len()).is_some_and(|w| w.eq_ignore_ascii_case(n))))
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

  fn take_open(&mut self, kind: &str) -> Result<u64, String> {
    let id = self.ensure_open(kind)?;
    self.closed = true;
    Ok(id)
  }

  fn close(&mut self) -> Result<bool, String> {
    if self.closed {
      return Ok(false);
    }
    self.closed = true;
    stream_close(self.stream_id)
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
  headers: Vec<(String, String)>,
}
impl HttpResponseStream {
  delegate_stream_handle!();

  pub const fn from_stream_id(stream_id: u64) -> Self {
    Self { handle: StreamHandle::new(stream_id), status: 0, headers: Vec::new() }
  }

  pub const fn status(&self) -> u16 {
    self.status
  }

  pub const fn is_success(&self) -> bool {
    self.status >= 200 && self.status < 300
  }

  pub const fn is_client_error(&self) -> bool {
    self.status >= 400 && self.status < 500
  }

  pub const fn is_server_error(&self) -> bool {
    self.status >= 500 && self.status < 600
  }

  pub fn open(req: &HttpStreamOpenRequest) -> Result<Self, String> {
    stream_open(req).map(Self::from_open_response)
  }

  pub fn from_open_response(resp: HttpStreamOpenResponse) -> Self {
    Self { handle: StreamHandle::new(resp.stream_id), status: resp.status, headers: resp.headers }
  }

  pub fn headers(&self) -> &[(String, String)] {
    &self.headers
  }

  pub fn header(&self, name: &str) -> Option<&str> {
    cordis_package_wasm::wire::services::http::find_http_header(&self.headers, name)
  }

  pub fn header_values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
    cordis_package_wasm::wire::services::http::http_header_values(&self.headers, name)
  }

  pub fn read(&mut self, max_bytes: Option<u32>) -> Result<HttpStreamReadResponse, String> {
    stream_read(self.handle.ensure_open("response")?, max_bytes).inspect(|r| self.handle.closed |= r.eof).inspect_err(|e| self.handle.closed |= is_host_closed_stream_error(e))
  }
  pub fn read_all(&mut self, max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
      let remaining = max_bytes.saturating_sub(out.len());
      let limit = u32::try_from(remaining.saturating_add(1)).unwrap_or(u32::MAX);
      let resp = self.read(Some(limit)).inspect_err(|_| _ = self.close())?;
      if resp.chunk.len() > remaining {
        let total = out.len().saturating_add(resp.chunk.len());
        let _ = self.close();
        return Err(format!("http response stream exceeded max_bytes limit ({total} > {max_bytes})"));
      }
      if out.is_empty() {
        out = resp.chunk;
      } else {
        out.extend_from_slice(&resp.chunk);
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
    stream_finish(self.handle.take_open("request")?).map(HttpResponseStream::from_open_response)
  }
}
