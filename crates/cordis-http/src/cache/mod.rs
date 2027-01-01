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

  pub(crate) fn effective_val<T: Copy>(opt: Option<T>, default: T) -> T {
    opt.unwrap_or(default)
  }
}

macro_rules! effective_getters {
  ($($fn:ident => $field:ident: $ty:ty = $def:expr),* $(,)?) => {
    impl CacheConfig {
      $(pub fn $fn(&self) -> $ty { Self::effective_val(self.$field, $def) })*
    }
  };
}
effective_getters!(
  effective_max_entries => max_entries: usize = DEFAULT_CACHE_MAX_ENTRIES,
  effective_max_bytes => max_bytes: usize = DEFAULT_CACHE_MAX_BYTES,
  effective_max_entry_bytes => max_entry_bytes: usize = DEFAULT_CACHE_MAX_ENTRY_BYTES,
  effective_max_variants_per_key => max_variants_per_key: usize = DEFAULT_CACHE_MAX_VARIANTS,
  effective_default_ttl_secs => default_ttl_secs: u64 = 0,
  effective_shared => shared: bool = false,
);

impl CacheConfig {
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

#[inline]
fn format_u64_stack(mut v: u64, buf: &mut [u8; 20]) -> &str {
  if v == 0 {
    buf[19] = b'0';
    return "0";
  }
  let mut i = 20;
  while v > 0 {
    i -= 1;
    buf[i] = b'0' + (v % 10) as u8;
    v /= 10;
  }
  std::str::from_utf8(&buf[i..]).unwrap_or("0")
}

pub(crate) fn build_cached_http_response(entry: std::sync::Arc<CachedResponse>, method: Cow<'static, str>, age_secs: u64) -> HttpResponse {
  let (status, status_text, mut headers, body_bytes, url) = match std::sync::Arc::try_unwrap(entry) {
    Ok(e) => (e.status, e.status_text, e.headers, e.body, e.url),
    Err(e) => (e.status, e.status_text.clone(), e.headers.clone(), e.body.clone(), e.url.clone()),
  };
  let mut age_buf = [0u8; 20];
  headers.set_str("age", format_u64_stack(age_secs, &mut age_buf));
  let body = if method.eq_ignore_ascii_case("HEAD") { ResponseBody::empty() } else { ResponseBody::from_bytes(body_bytes) };
  let mut resp = HttpResponse::empty(status, status_text).with_headers(headers).with_url(url).with_meta(HttpRequestMeta { method, url: String::new() });
  resp.body = body;
  resp
}

fn rebuild_response_body(mut rebuilt: ResponseBody, max_body: Option<usize>, trailers: Option<crate::body::TrailersFuture>) -> ResponseBody {
  rebuilt.set_max_body_bytes(max_body);
  if let Some(t) = trailers {
    rebuilt.set_trailers(t);
  }
  rebuilt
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
      resp.body = rebuild_response_body(ResponseBody::from_stream(combined), max_body, trailers);
      return Ok(None);
    }
    buf.extend_from_slice(&chunk);
  }
  let frozen = buf.freeze();
  resp.body = rebuild_response_body(ResponseBody::from_bytes(frozen.clone()), max_body, trailers);
  Ok(Some(frozen))
}
