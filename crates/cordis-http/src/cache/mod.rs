pub(crate) mod policy;
mod store;

pub use self::policy::{CacheControl, FreshnessDecision, parse_cache_control};
pub use self::store::{CacheFuture, CacheKey, CachedResponse, HttpCacheStore, MemoryCacheStore, SharedCacheStore};

use crate::body::{HttpRequestMeta, HttpResponse, ResponseBody};
use crate::error::{ConfigValidationError, HttpError};
use bytes::{Bytes, BytesMut};
use futures_util::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;

pub const DEFAULT_CACHE_MAX_ENTRIES: usize = 1024;
pub const DEFAULT_CACHE_MAX_BYTES: usize = 32 * 1024 * 1024;
pub const DEFAULT_CACHE_MAX_ENTRY_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_CACHE_MAX_VARIANTS: usize = 8;

fn default_cache_enabled() -> bool {
  true
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheMode {
  #[default]
  Default,
  NoStore,
  Reload,
  OnlyIfCached,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheConfig {
  #[serde(default = "default_cache_enabled")]
  pub enabled: bool,
  #[serde(default)]
  pub max_entries: Option<usize>,
  #[serde(default)]
  pub max_bytes: Option<usize>,
  #[serde(default)]
  pub max_entry_bytes: Option<usize>,
  #[serde(default)]
  pub max_variants_per_key: Option<usize>,
  #[serde(default)]
  pub default_ttl_secs: Option<u64>,
  #[serde(default)]
  pub shared: Option<bool>,
}

impl Default for CacheConfig {
  fn default() -> Self {
    Self { enabled: true, max_entries: None, max_bytes: None, max_entry_bytes: None, max_variants_per_key: None, default_ttl_secs: None, shared: None }
  }
}

impl CacheConfig {
  default_new!();
  value_setters!(enabled: bool);
  option_setters!(
    max_entries: usize,
    max_bytes: usize,
    max_entry_bytes: usize,
    max_variants_per_key: usize,
    default_ttl_secs: u64,
    shared: bool,
  );

  pub fn effective_max_entries(&self) -> usize {
    self.max_entries.unwrap_or(DEFAULT_CACHE_MAX_ENTRIES)
  }

  pub fn effective_max_bytes(&self) -> usize {
    self.max_bytes.unwrap_or(DEFAULT_CACHE_MAX_BYTES)
  }

  pub fn effective_max_entry_bytes(&self) -> usize {
    self.max_entry_bytes.unwrap_or(DEFAULT_CACHE_MAX_ENTRY_BYTES)
  }

  pub fn effective_max_variants_per_key(&self) -> usize {
    self.max_variants_per_key.unwrap_or(DEFAULT_CACHE_MAX_VARIANTS)
  }

  pub fn effective_default_ttl_secs(&self) -> u64 {
    self.default_ttl_secs.unwrap_or(0)
  }

  pub fn effective_shared(&self) -> bool {
    self.shared.unwrap_or(false)
  }

  pub fn merge(&self, ov: &Self) -> Self {
    Self {
      enabled: ov.enabled,
      max_entries: ov.max_entries.or(self.max_entries),
      max_bytes: ov.max_bytes.or(self.max_bytes),
      max_entry_bytes: ov.max_entry_bytes.or(self.max_entry_bytes),
      max_variants_per_key: ov.max_variants_per_key.or(self.max_variants_per_key),
      default_ttl_secs: ov.default_ttl_secs.or(self.default_ttl_secs),
      shared: ov.shared.or(self.shared),
    }
  }
}

pub(crate) fn validate_cache_config(cfg: &CacheConfig) -> Result<(), ConfigValidationError> {
  if cfg.max_variants_per_key == Some(0) {
    return Err(ConfigValidationError { path: "cache.max_variants_per_key".into(), message: "max_variants_per_key must be greater than zero".into() });
  }
  if let (Some(entry_max), Some(total_max)) = (cfg.max_entry_bytes, cfg.max_bytes)
    && entry_max > total_max
  {
    return Err(ConfigValidationError { path: "cache.max_entry_bytes".into(), message: "max_entry_bytes must not exceed max_bytes".into() });
  }
  Ok(())
}

pub(crate) fn build_cached_http_response(entry: &CachedResponse, method: Cow<'static, str>, age_secs: u64) -> HttpResponse {
  let mut headers = entry.headers.clone();
  headers.set_str("age", &age_secs.to_string());
  let body = if method.eq_ignore_ascii_case("HEAD") { ResponseBody::empty() } else { ResponseBody::from_bytes(entry.body.clone()) };
  let mut resp = HttpResponse::empty(entry.status, entry.status_text.clone()).with_headers(headers).with_url(entry.url.clone()).with_meta(HttpRequestMeta { method, url: entry.url.clone() });
  resp.body = body;
  resp
}

/// Captures a response body into `Bytes` if and only if its total length does not exceed `limit`.
/// If the body exceeds `limit`, returns `Ok(None)` and reconstructs `resp.body` as a stream
/// yielding the already-buffered prefix followed by the remaining chunks without losing data.
pub(crate) async fn capture_body_up_to(resp: &mut HttpResponse, limit: usize) -> Result<Option<Bytes>, HttpError> {
  if resp.content_length().is_some_and(|cl| cl > limit as u64) {
    return Ok(None);
  }
  let max_body = resp.body.max_body_bytes();
  let trailers = resp.body.take_trailers_receiver();
  let mut stream = resp.body.into_stream();
  let mut buf = BytesMut::new();
  while let Some(next) = stream.next().await {
    let chunk = next?;
    if buf.len().saturating_add(chunk.len()) > limit {
      let prefix = buf.freeze();
      let combined = stream::iter([Ok(prefix), Ok(chunk)]).chain(stream);
      let mut rebuilt = ResponseBody::from_stream(combined);
      rebuilt.set_max_body_bytes(max_body);
      if let Some(t) = trailers {
        rebuilt.set_trailers(t);
      }
      resp.body = rebuilt;
      return Ok(None);
    }
    buf.extend_from_slice(&chunk);
  }
  let frozen = buf.freeze();
  let mut rebuilt = ResponseBody::from_bytes(frozen.clone());
  rebuilt.set_max_body_bytes(max_body);
  if let Some(t) = trailers {
    rebuilt.set_trailers(t);
  }
  resp.body = rebuilt;
  Ok(Some(frozen))
}
