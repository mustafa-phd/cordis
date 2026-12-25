//! `#![no_std]` + `alloc` canonical HTTP and filesystem wire DTOs shared across host and WASM crates.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::str::Utf8Error;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::codec::{DEFAULT_MAX_POSTCARD_DEPTH, PostcardDecodeError, decode_postcard_with_limits, encode_postcard_bounded};
use crate::http::{is_valid_http_header_value, validate_http_headers};

pub const POSTCARD_CONTENT_TYPE: &str = "application/x-postcard";
pub const DEFAULT_MAX_ENVELOPE_BYTES: usize = 1024 * 1024;

#[inline]
fn map_encode_err(err: PostcardDecodeError) -> postcard::Error {
  match err {
    PostcardDecodeError::Postcard(e) => e,
    PostcardDecodeError::PayloadTooLarge { .. } => postcard::Error::SerializeBufferFull,
    _ => postcard::Error::SerdeSerCustom,
  }
}

#[inline]
fn map_decode_err(err: PostcardDecodeError) -> postcard::Error {
  match err {
    PostcardDecodeError::Postcard(e) => e,
    _ => postcard::Error::DeserializeBadEncoding,
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRequestEnvelope {
  pub method: String,
  pub url: String,
  pub path: String,
  pub query: Vec<(String, String)>,
  pub headers: Vec<(String, String)>,
  pub params: BTreeMap<String, String>,
  pub body: Vec<u8>,
}

impl HttpRequestEnvelope {
  pub fn header(&self, name: &str) -> Option<&str> {
    self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
  }
  pub fn header_values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
    self.headers.iter().filter(move |(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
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
  pub fn text(&self) -> Result<&str, Utf8Error> {
    core::str::from_utf8(&self.body)
  }
  pub fn postcard<T: DeserializeOwned>(&self) -> Result<T, PostcardDecodeError> {
    decode_postcard_with_limits(&self.body, DEFAULT_MAX_ENVELOPE_BYTES, DEFAULT_MAX_POSTCARD_DEPTH)
  }
  #[inline]
  pub fn validate_headers(&self) -> Result<(), &'static str> {
    validate_http_headers(&self.headers)
  }
  pub fn to_postcard_bounded(&self) -> Result<Vec<u8>, PostcardDecodeError> {
    self.validate_headers().map_err(|_| PostcardDecodeError::Postcard(postcard::Error::SerdeSerCustom))?;
    encode_postcard_bounded(self, DEFAULT_MAX_ENVELOPE_BYTES)
  }
  pub fn from_postcard_bounded(bytes: &[u8]) -> Result<Self, PostcardDecodeError> {
    let value: Self = decode_postcard_with_limits(bytes, DEFAULT_MAX_ENVELOPE_BYTES, DEFAULT_MAX_POSTCARD_DEPTH)?;
    value.validate_headers().map_err(|_| PostcardDecodeError::Postcard(postcard::Error::DeserializeBadEncoding))?;
    Ok(value)
  }
  pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
    self.to_postcard_bounded().map_err(map_encode_err)
  }
  pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
    Self::from_postcard_bounded(bytes).map_err(map_decode_err)
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpResponseEnvelope {
  pub status: u16,
  pub status_text: String,
  pub headers: Vec<(String, String)>,
  pub body: Vec<u8>,
}

impl HttpResponseEnvelope {
  pub fn new(status: u16, body: Vec<u8>) -> Self {
    Self { status, status_text: String::new(), headers: vec![("content-type".to_string(), POSTCARD_CONTENT_TYPE.to_string())], body }
  }
  pub fn ok(body: impl Into<Vec<u8>>) -> Self {
    Self::new(200, body.into())
  }
  pub fn created(body: impl Into<Vec<u8>>) -> Self {
    Self::new(201, body.into())
  }
  pub fn no_content() -> Self {
    Self { status: 204, status_text: String::new(), headers: Vec::new(), body: Vec::new() }
  }
  pub fn bad_request(message: impl Into<String>) -> Self {
    Self::text(message).status(400)
  }
  pub fn not_found(message: impl Into<String>) -> Self {
    Self::text(message).status(404)
  }
  pub fn internal_error(message: impl Into<String>) -> Self {
    Self::text(message).status(500)
  }
  pub fn status(mut self, status: u16) -> Self {
    self.status = status;
    self
  }
  pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
    self.headers.push((name.into(), value.into()));
    self
  }
  pub fn set_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
    let name = name.into();
    self.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(&name));
    self.headers.push((name, value.into()));
    self
  }
  pub fn remove_header(mut self, name: &str) -> Self {
    self.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
    self
  }
  pub fn ok_postcard<T: Serialize + ?Sized>(value: &T) -> Result<Self, postcard::Error> {
    Self::postcard(200, value)
  }
  pub fn postcard<T: Serialize + ?Sized>(status: u16, value: &T) -> Result<Self, postcard::Error> {
    Ok(Self::new(status, encode_postcard_bounded(value, DEFAULT_MAX_ENVELOPE_BYTES).map_err(map_encode_err)?))
  }
  pub fn text(body: impl Into<String>) -> Self {
    Self { status: 200, status_text: String::new(), headers: vec![("content-type".to_string(), "text/plain;charset=UTF-8".to_string())], body: body.into().into_bytes() }
  }
  pub fn html(body: impl Into<String>) -> Self {
    Self { status: 200, status_text: String::new(), headers: vec![("content-type".to_string(), "text/html;charset=UTF-8".to_string())], body: body.into().into_bytes() }
  }
  pub fn redirect(status: u16, location: impl Into<String>) -> Self {
    Self { status, status_text: String::new(), headers: vec![("location".to_string(), location.into())], body: Vec::new() }
  }
  #[inline]
  pub fn validate_headers(&self) -> Result<(), &'static str> {
    if !is_valid_http_header_value(&self.status_text) {
      return Err("invalid HTTP status text");
    }
    validate_http_headers(&self.headers)
  }
  pub fn to_postcard_bounded(&self) -> Result<Vec<u8>, PostcardDecodeError> {
    self.validate_headers().map_err(|_| PostcardDecodeError::Postcard(postcard::Error::SerdeSerCustom))?;
    encode_postcard_bounded(self, DEFAULT_MAX_ENVELOPE_BYTES)
  }
  pub fn from_postcard_bounded(bytes: &[u8]) -> Result<Self, PostcardDecodeError> {
    let value: Self = decode_postcard_with_limits(bytes, DEFAULT_MAX_ENVELOPE_BYTES, DEFAULT_MAX_POSTCARD_DEPTH)?;
    value.validate_headers().map_err(|_| PostcardDecodeError::Postcard(postcard::Error::DeserializeBadEncoding))?;
    Ok(value)
  }
  pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
    self.to_postcard_bounded().map_err(map_encode_err)
  }
  pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
    Self::from_postcard_bounded(bytes).map_err(map_decode_err)
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntryType {
  File,
  Directory,
  Symlink,
  Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stats {
  pub entry_type: EntryType,
  pub size: u64,
  pub mtime_ms: i64,
  pub atime_ms: Option<i64>,
  pub birthtime_ms: Option<i64>,
  pub mode: Option<u32>,
  pub ino: Option<u64>,
  pub dev: Option<u64>,
  pub version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirEntry {
  pub name: String,
  pub entry_type: EntryType,
}
