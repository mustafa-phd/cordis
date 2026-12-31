use super::super::{decode_validated, encode_validated, map_decode_err, map_encode_err};
use super::http::{HttpHeaderValues, HttpHeaders};
use crate::wire::codec::GuestError;
use alloc::{collections::BTreeMap, string::String, vec::Vec};
pub use cordis_integrity::{HttpRequestEnvelope, HttpResponseEnvelope, POSTCARD_CONTENT_TYPE};
use serde::{Deserialize, Serialize};
wire_dto! {
  RegisterRouteRequest { method: String, path: String, event_name: String };
  HttpStreamingRequestEnvelope { method: String, url: String, path: String, query: Vec<(String, String)>, headers: HttpHeaders, params: BTreeMap<String, String>, body_stream_id: u64 };
  HttpStreamRouteResponse { status: u16, status_text: String, headers: HttpHeaders, stream_id: u64, initial_chunk: Vec<u8>, eof: bool };
}
wire_dto! {
  copy RegisterRouteResponse { route_id: u64 };
  copy UnregisterRouteResponse { removed: bool };
}
pub type UnregisterRouteRequest = RegisterRouteResponse;
impl HttpStreamingRequestEnvelope {
  pub fn header(&self, name: &str) -> Option<&str> {
    self.headers.get(name)
  }
  pub fn header_values<'a>(&'a self, name: &'a str) -> HttpHeaderValues<'a> {
    self.headers.values(name)
  }
  pub fn query_param(&self, name: &str) -> Option<&str> {
    self.query.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
  }
  pub fn query_params<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
    self.query.iter().filter(move |(k, _)| k == name).map(|(_, v)| v.as_str())
  }
  pub fn param(&self, name: &str) -> Option<&str> {
    self.params.get(name).map(String::as_str)
  }
  #[inline]
  pub fn validate_headers(&self) -> Result<(), &'static str> {
    self.headers.validate()
  }
  pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
    self.to_postcard_bounded().map_err(map_encode_err)
  }
  pub fn to_postcard_bounded(&self) -> Result<Vec<u8>, GuestError> {
    encode_validated(self, self.validate_headers())
  }
  pub fn from_postcard_bounded(bytes: &[u8]) -> Result<Self, GuestError> {
    decode_validated(bytes, Self::validate_headers)
  }
  pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
    Self::from_postcard_bounded(bytes).map_err(map_decode_err)
  }
}
impl HttpStreamRouteResponse {
  pub fn new(status: u16, stream_id: u64) -> Self {
    Self { status, status_text: String::new(), headers: HttpHeaders::new(), stream_id, initial_chunk: Vec::new(), eof: false }
  }
  pub fn ok(stream_id: u64) -> Self {
    Self::new(200, stream_id)
  }
  pub fn sse(stream_id: u64) -> Self {
    Self::ok(stream_id).header("content-type", "text/event-stream; charset=utf-8").header("cache-control", "no-cache")
  }
  pub fn status(mut self, status: u16) -> Self {
    self.status = status;
    self
  }
  pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
    self.headers.append(name, value);
    self
  }
  pub fn set_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
    self.headers.set(name, value);
    self
  }
  pub fn remove_header(mut self, name: &str) -> Self {
    self.headers.remove(name);
    self
  }
  #[inline]
  pub fn validate_headers(&self) -> Result<(), &'static str> {
    if !super::http::is_valid_http_header_value(&self.status_text) {
      return Err("invalid HTTP status text");
    }
    self.headers.validate()
  }
  pub fn to_postcard_bounded(&self) -> Result<Vec<u8>, GuestError> {
    encode_validated(self, self.validate_headers())
  }
  pub fn from_postcard_bounded(bytes: &[u8]) -> Result<Self, GuestError> {
    decode_validated(bytes, Self::validate_headers)
  }
  pub fn initial_chunk(mut self, chunk: impl Into<Vec<u8>>) -> Self {
    self.initial_chunk = chunk.into();
    self
  }
  pub fn eof(mut self, eof: bool) -> Self {
    self.eof = eof;
    self
  }
}
pub type HttpStreamChunkRequest = super::http::HttpStreamReadRequest;
pub type HttpStreamChunkResponse = super::http::HttpStreamReadResponse;
pub type HttpStreamRouteCloseRequest = super::http::HttpStreamCloseRequest;
pub type HttpStreamRouteCloseResponse = super::http::HttpStreamCloseResponse;
pub type HttpRequestBodyReadRequest = super::http::HttpStreamReadRequest;
pub type HttpRequestBodyReadResponse = super::http::HttpStreamReadResponse;
pub type HttpRequestBodyCloseRequest = super::http::HttpStreamCloseRequest;
pub type HttpRequestBodyCloseResponse = super::http::HttpStreamCloseResponse;
