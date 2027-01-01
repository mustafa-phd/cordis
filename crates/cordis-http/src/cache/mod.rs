mod policy;
mod store;

pub use self::policy::{CacheControl, FreshnessDecision, parse_cache_control};
pub use self::store::{CacheFuture, CacheKey, CachedResponse, HttpCacheStore, MemoryCacheStore, SharedCacheStore};

use crate::body::{CacheCaptureResult, HttpRequestMeta, HttpResponse, ResponseBody};
use crate::error::{ConfigValidationError, HttpError};
use crate::headers::{HeaderReplay, HttpHeaders};
use crate::url::sanitize_parsed_url;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::sync::{Arc, Mutex};
use url::Url;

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
}

macro_rules! effective_getters {
  ($($fn:ident => $field:ident: $ty:ty = $def:expr),* $(,)?) => {
    impl CacheConfig {
      $(pub fn $fn(&self) -> $ty { self.$field.unwrap_or($def) })*
    }
  };
}
effective_getters!(
  effective_max_entries => max_entries: usize = DEFAULT_CACHE_MAX_ENTRIES,
  effective_max_bytes => max_bytes: usize = DEFAULT_CACHE_MAX_BYTES,
  effective_max_entry_bytes => max_entry_bytes: usize = DEFAULT_CACHE_MAX_ENTRY_BYTES,
  effective_max_variants_per_key => max_variants_per_key: usize = DEFAULT_CACHE_MAX_VARIANTS,
  effective_default_ttl_secs => default_ttl_secs: u64 = 0,
  effective_shared => shared: bool = true,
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

fn build_cached_http_response(entry: Arc<CachedResponse>, method: Cow<'static, str>, age_secs: u64) -> HttpResponse {
  let (status, status_text, mut headers, body_bytes, url) = match Arc::try_unwrap(entry) {
    Ok(e) => (e.status, e.status_text, e.headers, e.body, e.url),
    Err(e) => (e.status, e.status_text.clone(), e.headers.clone(), e.body.clone(), e.url.clone()),
  };
  let mut age_buf = [0u8; 20];
  let age_str = std::str::from_utf8(cordis_integrity::ascii::fmt_u64(age_secs, &mut age_buf)).unwrap_or("0");
  headers.set_str("age", age_str);
  let body = if method.eq_ignore_ascii_case("HEAD") { ResponseBody::empty() } else { ResponseBody::from_bytes(body_bytes) };
  let mut resp = HttpResponse::empty(status, status_text).with_headers(headers).with_url(url).with_meta(HttpRequestMeta { method, url: String::new() });
  resp.body = body;
  resp
}

#[inline]
fn only_if_cached_504(method: &str, target: &Url) -> HttpError {
  HttpError::status_error(method, &sanitize_parsed_url(target), 504, "Gateway Timeout", None)
}

#[inline]
fn has_cache_bypass_headers(headers: &HttpHeaders) -> bool {
  const BYPASS: &[&str] = &["range", "if-none-match", "if-modified-since", "if-match", "if-unmodified-since", "if-range"];
  BYPASS.iter().any(|h| headers.contains(h))
}

#[inline]
fn etag_matches_for_304(stored: &HttpHeaders, resp_304: &HttpHeaders) -> bool {
  fn norm(s: &str) -> &str {
    let t = s.trim_ascii();
    t.strip_prefix("W/").or_else(|| t.strip_prefix("w/")).unwrap_or(t)
  }
  let Some(resp_etag) = resp_304.get("etag") else { return true };
  let Some(stored_etag) = stored.get("etag") else { return false };
  norm(stored_etag) == norm(resp_etag)
}

pub(crate) struct RedirectedCacheTarget {
  url: String,
  sanitized_url: String,
  method: Cow<'static, str>,
  headers: HttpHeaders,
}

impl RedirectedCacheTarget {
  pub(crate) fn from_url(url: &Url, method: Cow<'static, str>, headers: HttpHeaders) -> Self {
    Self { url: store::normalize_cache_url(url.as_str()).into_owned(), sanitized_url: sanitize_parsed_url(url), method, headers }
  }

  pub(crate) fn from_final_url(saved_url: Option<&Url>, resp_url: &str, method: Cow<'static, str>, headers: HttpHeaders) -> Self {
    match saved_url {
      Some(u) => Self::from_url(u, method, headers),
      None => Self { url: store::normalize_cache_url(resp_url).into_owned(), sanitized_url: resp_url.to_owned(), method, headers },
    }
  }
}

#[inline]
pub(crate) fn is_active(store: Option<&SharedCacheStore>, mode: CacheMode, method: &str) -> bool {
  store.is_some() && (mode != CacheMode::NoStore || policy::is_unsafe_method(method))
}

pub(crate) enum CacheLookup {
  Hit(HttpResponse),
  Miss(CacheTx),
}

pub(crate) struct CacheTx {
  store: SharedCacheStore,
  max_entry_bytes: usize,
  default_ttl_secs: u64,
  shared: bool,
  cache_active: bool,
  needs_invalidation: bool,
  method: Cow<'static, str>,
  key_url: String,
  sanitized_url: String,
  req_cc: CacheControl,
  req_headers: Option<HttpHeaders>,
  stale_entry: Option<Arc<CachedResponse>>,
  request_time: u64,
  redirect_target: Arc<Mutex<Option<RedirectedCacheTarget>>>,
}

pub(crate) async fn begin_request(
  store: &SharedCacheStore, cfg: &CacheConfig, mode: CacheMode, method: Cow<'static, str>, target: &Url, base_headers: &mut HttpHeaders, header_replay: &mut Option<HeaderReplay>,
) -> Result<CacheLookup, HttpError> {
  let key_url = store::normalize_cache_url(target.as_str()).into_owned();
  let cache_active = mode != CacheMode::NoStore;
  let needs_invalidation = policy::is_unsafe_method(&method);
  let req_cc = if cache_active { parse_cache_control(base_headers) } else { CacheControl::default() };
  let mut stale_entry = None;
  if cache_active && policy::is_cacheable_method(&method) {
    let only_if_cached = mode == CacheMode::OnlyIfCached || req_cc.only_if_cached;
    let caller_bypass = has_cache_bypass_headers(base_headers);
    if !caller_bypass
      && mode != CacheMode::Reload
      && !req_cc.no_store
      && let Some(hit) = store.get_entry(&method, &key_url, base_headers).await
    {
      let now = policy::now_epoch_secs();
      let (decision, age) = policy::evaluate_freshness(&req_cc, &hit.resp_cc, hit.entry.initial_age, hit.entry.response_time, hit.entry.freshness_lifetime, now);
      if decision == FreshnessDecision::Fresh {
        return Ok(CacheLookup::Hit(build_cached_http_response(hit.entry, method, age)));
      }
      if only_if_cached {
        return Err(only_if_cached_504(method.as_ref(), target));
      }
      let mut injected = false;
      if let Some(etag) = hit.entry.headers.get("etag") {
        base_headers.set_str("if-none-match", etag);
        *header_replay = None;
        injected = true;
      }
      if let Some(lm) = hit.entry.headers.get("last-modified") {
        base_headers.set_str("if-modified-since", lm);
        *header_replay = None;
        injected = true;
      }
      if injected {
        stale_entry = Some(hit.entry);
      }
    } else if only_if_cached {
      return Err(only_if_cached_504(method.as_ref(), target));
    }
  }
  let req_headers = (cache_active && policy::is_cacheable_method(&method)).then(|| base_headers.clone());
  let request_time = if cache_active { policy::now_epoch_secs() } else { 0 };
  Ok(CacheLookup::Miss(CacheTx {
    store: store.clone(),
    max_entry_bytes: cfg.effective_max_entry_bytes(),
    default_ttl_secs: cfg.effective_default_ttl_secs(),
    shared: cfg.effective_shared(),
    cache_active,
    needs_invalidation,
    method,
    key_url,
    sanitized_url: sanitize_parsed_url(target),
    req_cc,
    req_headers,
    stale_entry,
    request_time,
    redirect_target: Arc::new(Mutex::new(None)),
  }))
}

struct PendingCacheEntry {
  store: SharedCacheStore,
  method: String,
  key_url: String,
  status: u16,
  status_text: String,
  headers: HttpHeaders,
  url: String,
  vary: Vec<(String, String)>,
  credential_fingerprint: Option<[u8; 32]>,
  request_time: u64,
  response_time: u64,
  initial_age: u64,
  freshness_lifetime: u64,
  resp_cc: CacheControl,
}

impl PendingCacheEntry {
  async fn commit(self, body: Bytes) {
    let entry = CachedResponse {
      status: self.status,
      status_text: self.status_text,
      headers: self.headers,
      body,
      url: self.url,
      vary: self.vary,
      credential_fingerprint: self.credential_fingerprint,
      request_time: self.request_time,
      response_time: self.response_time,
      initial_age: self.initial_age,
      freshness_lifetime: self.freshness_lifetime,
    };
    self.store.put_entry(&self.method, &self.key_url, entry, self.resp_cc).await;
  }
}

impl CacheTx {
  pub(crate) fn redirect_slot(&self) -> Arc<Mutex<Option<RedirectedCacheTarget>>> {
    Arc::clone(&self.redirect_target)
  }

  pub(crate) fn injected_validators(&self) -> bool {
    self.stale_entry.is_some()
  }

  async fn invalidate_location_headers(&self, base_url: &str, headers: &HttpHeaders, redirected_url: Option<&str>) {
    if !headers.contains("location") && !headers.contains("content-location") {
      return;
    }
    let Ok(base) = Url::parse(base_url) else { return };
    let mut targets = Vec::new();
    for hdr in ["location", "content-location"] {
      for raw in headers.get_all_iter(hdr) {
        let trimmed = raw.trim_ascii();
        if trimmed.is_empty() {
          continue;
        }
        let Ok(resolved) = base.join(trimmed) else { continue };
        let same_origin = matches!(resolved.scheme(), "http" | "https")
          && base.scheme().eq_ignore_ascii_case(resolved.scheme())
          && base.port_or_known_default() == resolved.port_or_known_default()
          && base.host_str().zip(resolved.host_str()).is_some_and(|(a, b)| a.eq_ignore_ascii_case(b));
        if !same_origin {
          continue;
        }
        let norm = store::normalize_cache_url(resolved.as_str());
        if norm.as_ref() != self.key_url.as_str() && redirected_url != Some(norm.as_ref()) && !targets.iter().any(|t: &String| t == norm.as_ref()) {
          targets.push(norm.into_owned());
        }
      }
    }
    for url in targets {
      self.store.delete_url_fast(&url).await;
    }
  }

  pub(crate) async fn finish(self, resp: HttpResponse) -> Result<(HttpResponse, bool), HttpError> {
    let redirected = self.redirect_target.lock().ok().and_then(|mut g| g.take());
    if self.needs_invalidation && resp.status < 400 {
      self.store.delete_url_fast(&self.key_url).await;
      if let Some(ref rt) = redirected
        && policy::is_unsafe_method(&rt.method)
      {
        self.store.delete_url_fast(&rt.url).await;
      }
      if redirected.as_ref().is_none_or(|rt| policy::is_unsafe_method(&rt.method)) {
        let base_url = redirected.as_ref().map_or(self.key_url.as_str(), |rt| rt.url.as_str());
        self.invalidate_location_headers(base_url, &resp.headers, redirected.as_ref().map(|rt| rt.url.as_str())).await;
      }
    }
    if !self.cache_active {
      return Ok((resp, false));
    }
    let response_time = policy::now_epoch_secs();
    if resp.status == 304
      && let Some(ref stale_arc) = self.stale_entry
    {
      if redirected.is_none() && policy::is_cacheable_method(&self.method) && etag_matches_for_304(&stale_arc.headers, &resp.headers) {
        let mut stale = (**stale_arc).clone();
        let merged_headers = policy::merge_304_headers(&stale.headers, &resp.headers);
        let merged_cc = parse_cache_control(&merged_headers);
        let initial_age = policy::compute_initial_age(&merged_headers, self.request_time, response_time);
        let freshness_lifetime = policy::compute_freshness_lifetime(&merged_headers, &merged_cc, response_time, self.shared, self.default_ttl_secs);
        stale.headers = merged_headers;
        stale.request_time = self.request_time;
        stale.response_time = response_time;
        stale.initial_age = initial_age;
        stale.freshness_lifetime = freshness_lifetime;
        resp.cancel();
        if let Some(rh) = self.req_headers.as_ref()
          && let Some(vary_names) = policy::can_store_response(rh, &self.req_cc, stale.status, &stale.headers, &merged_cc, self.shared)
        {
          stale.vary = policy::extract_vary_values(rh, &vary_names);
          stale.credential_fingerprint = self.store.credential_fingerprint(rh);
          self.store.put_entry(&self.method, &self.key_url, stale.clone(), merged_cc).await;
        } else {
          self.store.delete_url_fast(&self.key_url).await;
        }
        return Ok((build_cached_http_response(Arc::new(stale), self.method, initial_age), true));
      }
      let err_url = if resp.url.is_empty() { self.sanitized_url.clone() } else { resp.url.clone() };
      resp.cancel();
      self.store.delete_url_fast(&self.key_url).await;
      return Err(HttpError::with_code(crate::error::HttpErrorCode::ProtocolError, self.method.as_ref(), &err_url, "unexpected 304 Not Modified response during cache revalidation", None));
    }
    if let Some(rt) = redirected {
      if policy::is_cacheable_method(&rt.method) {
        let mut hop_rcc = parse_cache_control(&rt.headers);
        hop_rcc.no_store |= self.req_cc.no_store;
        self.store_response(&rt.method, &rt.url, &rt.sanitized_url, &rt.headers, &hop_rcc, &resp, response_time).await;
      }
    } else if policy::is_cacheable_method(&self.method)
      && resp.status != 304
      && let Some(rh) = self.req_headers.as_ref()
    {
      self.store_response(&self.method, &self.key_url, &self.sanitized_url, rh, &self.req_cc, &resp, response_time).await;
    }
    Ok((resp, false))
  }

  #[allow(clippy::too_many_arguments)]
  async fn store_response(&self, method: &str, key_url: &str, fallback_url: &str, req_headers: &HttpHeaders, req_cc: &CacheControl, resp: &HttpResponse, response_time: u64) {
    let resp_cc = parse_cache_control(&resp.headers);
    let Some(vary_names) = policy::can_store_response(req_headers, req_cc, resp.status, &resp.headers, &resp_cc, self.shared) else {
      if resp_cc.no_store || policy::has_vary_star(&resp.headers) {
        self.store.delete_url_fast(key_url).await;
      }
      return;
    };
    let credential_fingerprint = self.store.credential_fingerprint(req_headers);
    let build_pending = || PendingCacheEntry {
      store: self.store.clone(),
      method: method.to_owned(),
      key_url: key_url.to_owned(),
      status: resp.status,
      status_text: resp.status_text.as_ref().to_owned(),
      headers: resp.headers.clone(),
      url: if resp.url.is_empty() { fallback_url.to_owned() } else { resp.url.clone() },
      vary: policy::extract_vary_values(req_headers, &vary_names),
      credential_fingerprint,
      request_time: self.request_time,
      response_time,
      initial_age: policy::compute_initial_age(&resp.headers, self.request_time, response_time),
      freshness_lifetime: policy::compute_freshness_lifetime(&resp.headers, &resp_cc, response_time, self.shared, self.default_ttl_secs),
      resp_cc: resp_cc.clone(),
    };
    if method.eq_ignore_ascii_case("HEAD") {
      build_pending().commit(Bytes::new()).await;
      return;
    }
    if let CacheCaptureResult::Immediate(body_bytes) = resp.body.capture_for_cache(self.max_entry_bytes, || {
      let pending = build_pending();
      move |bytes| pending.commit(bytes)
    }) {
      build_pending().commit(body_bytes).await;
    }
  }
}
