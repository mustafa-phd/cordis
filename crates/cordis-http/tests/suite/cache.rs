use std::sync::{
  Arc, Mutex,
  atomic::{AtomicUsize, Ordering},
};

use bytes::Bytes;
use cordis_core::Context;
use cordis_http::{
  CacheConfig, CacheFuture, CacheKey, CacheMode, CachedResponse, DEFAULT_MAX_BODY_BYTES, FetchFuture, FetchInit, Http, HttpCacheStore, HttpConfig, HttpError, HttpErrorCode, HttpHeaders, HttpResponse,
  HttpTransport, MemoryCacheStore, RequestConfig, ResponseBody, from_postcard_bytes, parse_cache_control, to_postcard_bytes, validate_http_config,
};
use futures_util::stream;
use url::Url;

type HandlerFn = Arc<dyn Fn(Url, FetchInit, usize) -> Result<HttpResponse, HttpError> + Send + Sync>;

struct MockTransport {
  calls: Arc<AtomicUsize>,
  seen_headers: Arc<Mutex<Vec<HttpHeaders>>>,
  handler: HandlerFn,
}

impl MockTransport {
  fn new(handler: impl Fn(Url, FetchInit, usize) -> Result<HttpResponse, HttpError> + Send + Sync + 'static) -> (Self, Arc<AtomicUsize>, Arc<Mutex<Vec<HttpHeaders>>>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(Mutex::new(Vec::new()));
    (Self { calls: Arc::clone(&calls), seen_headers: Arc::clone(&seen), handler: Arc::new(handler) }, calls, seen)
  }
}

impl HttpTransport for MockTransport {
  fn fetch(&self, url: Url, init: FetchInit) -> FetchFuture {
    let n = self.calls.fetch_add(1, Ordering::SeqCst);
    self.seen_headers.lock().unwrap().push(init.headers.clone());
    let res = (self.handler)(url, init, n);
    Box::pin(std::future::ready(res))
  }
}

fn mock_http(cfg: HttpConfig, handler: impl Fn(Url, FetchInit, usize) -> Result<HttpResponse, HttpError> + Send + Sync + 'static) -> (Context, Http, Arc<AtomicUsize>, Arc<Mutex<Vec<HttpHeaders>>>) {
  let (transport, calls, seen) = MockTransport::new(handler);
  let ctx = Context::new();
  let http = Http::register_with_transport(&ctx, cfg, Arc::new(transport)).unwrap();
  (ctx, http, calls, seen)
}

#[test]
fn cache_config_merge_validation_and_schema() {
  let base = CacheConfig::new().max_entries(64).max_bytes(8192).max_entry_bytes(1024).default_ttl_secs(10);
  let ov = CacheConfig::new().enabled(false).max_entries(128).shared(true);
  let merged = base.merge(&ov);
  assert!(!merged.enabled);
  assert_eq!(merged.max_entries, Some(128));
  assert_eq!(merged.max_bytes, Some(8192));
  assert_eq!(merged.max_entry_bytes, Some(1024));
  assert_eq!(merged.default_ttl_secs, Some(10));
  assert_eq!(merged.shared, Some(true));

  let hc = HttpConfig::new().cache(base.clone()).merge(&HttpConfig::new().cache(ov));
  assert_eq!(hc.cache.as_ref(), Some(&merged));

  // Validation rejects max_entry_bytes > max_bytes and max_variants_per_key == 0.
  let bad_size = HttpConfig::new().cache(CacheConfig::new().max_bytes(512).max_entry_bytes(1024));
  assert_eq!(validate_http_config(&bad_size).unwrap_err().path, "cache.max_entry_bytes");
  let bad_vary = HttpConfig::new().cache(CacheConfig::new().max_variants_per_key(0));
  assert_eq!(validate_http_config(&bad_vary).unwrap_err().path, "cache.max_variants_per_key");

  // Cache-Control directive parser covers quoted values, case-insensitivity, and multiple headers.
  let mut h = HttpHeaders::new();
  h.append_str("Cache-Control", r#"PUBLIC, max-age=120, s-maxage="60", min-fresh=5"#);
  h.append_str("cache-control", "must-revalidate, max-stale=30");
  let cc = parse_cache_control(&h);
  assert!(cc.public && cc.must_revalidate && !cc.no_store && !cc.no_cache);
  assert_eq!(cc.max_age, Some(120));
  assert_eq!(cc.s_maxage, Some(60));
  assert_eq!(cc.min_fresh, Some(5));
  assert_eq!(cc.max_stale, Some(Some(30)));

  // Schema validates populated cache config.
  #[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
  {
    let jv = serde_json::to_value(HttpConfig::new().cache(base)).unwrap();
    let cv = crate::common::json_to_cv(&jv);
    assert!(cordis_http::config_schema().validate(&cv).is_ok());
  }

  // RequestConfig::try_clone preserves cache_mode.
  let rc = RequestConfig::new().cache_mode(CacheMode::OnlyIfCached);
  assert_eq!(rc.try_clone().unwrap().cache_mode, Some(CacheMode::OnlyIfCached));
}

#[test]
fn cached_response_postcard_roundtrip() {
  let entry = CachedResponse {
    status: 200,
    status_text: "OK".into(),
    headers: HttpHeaders::new().with("etag", "\"v1\"").with("cache-control", "max-age=60"),
    body: Bytes::from_static(b"hello-postcard-cache"),
    url: "http://example.test/item".into(),
    vary: vec![("accept".into(), "application/json".into())],
    credential_fingerprint: Some([0xab; 32]),
    request_time: 1_700_000_000,
    response_time: 1_700_000_001,
    initial_age: 1,
    freshness_lifetime: 60,
  };
  let encoded = to_postcard_bytes(&entry).unwrap();
  let decoded: CachedResponse = from_postcard_bytes(&encoded).unwrap();
  assert_eq!(decoded, entry);
}

#[tokio::test]
async fn fresh_get_and_head_hits_skip_transport() {
  let (ctx, http, calls, _) = mock_http(HttpConfig::new().cache(CacheConfig::new()), |_url, init, n| {
    let body = if init.method == "HEAD" { Bytes::new() } else { Bytes::from(format!("payload-{n}")) };
    Ok(HttpResponse::new(200, "OK", body).with_header("cache-control", "max-age=300").with_header("x-origin-call", n.to_string()))
  });

  // First GET hits transport; second GET returns cached response without touching transport.
  let r1 = http.get("http://cache.test/resource").send().await.unwrap();
  assert_eq!(r1.text().await.unwrap(), "payload-0");
  assert_eq!(calls.load(Ordering::SeqCst), 1);

  let r2 = http.get("http://cache.test/resource").send().await.unwrap();
  assert_eq!(r2.status, 200);
  assert_eq!(r2.headers.get("x-origin-call"), Some("0"));
  assert_eq!(r2.text().await.unwrap(), "payload-0");
  assert_eq!(calls.load(Ordering::SeqCst), 1, "fresh GET must not invoke transport");

  // HEAD has its own cache key; first HEAD hits transport, second HEAD is served from cache with empty body.
  let h1 = http.head("http://cache.test/resource").send().await.unwrap();
  assert_eq!(h1.status, 200);
  assert!(h1.bytes().await.unwrap().is_empty());
  assert_eq!(calls.load(Ordering::SeqCst), 2);

  let h2 = http.head("http://cache.test/resource").send().await.unwrap();
  assert_eq!(h2.status, 200);
  assert_eq!(h2.headers.get("x-origin-call"), Some("1"));
  assert!(h2.bytes().await.unwrap().is_empty());
  assert_eq!(calls.load(Ordering::SeqCst), 2, "fresh HEAD must not invoke transport");

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn stale_etag_and_last_modified_revalidate_304_to_200() {
  let (ctx, http, calls, seen) = mock_http(HttpConfig::new().cache(CacheConfig::new()), |_url, init, n| match n {
    0 => Ok(
      HttpResponse::new(200, "OK", "cached-body-v1")
        .with_header("cache-control", "max-age=0")
        .with_header("etag", "\"etag-1\"")
        .with_header("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT")
        .with_header("x-version", "v1"),
    ),
    1 => {
      assert_eq!(init.headers.get("if-none-match"), Some("\"etag-1\""));
      assert_eq!(init.headers.get("if-modified-since"), Some("Wed, 21 Oct 2015 07:28:00 GMT"));
      Ok(HttpResponse::empty(304, "Not Modified").with_header("cache-control", "max-age=300").with_header("x-version", "v2").with_header("x-revalidated", "true"))
    }
    _ => panic!("unexpected third transport call"),
  });

  // First call stores stale (max-age=0) entry with ETag + Last-Modified.
  let r1 = http.get("http://reval.test/doc").send().await.unwrap();
  assert_eq!(r1.text().await.unwrap(), "cached-body-v1");
  assert_eq!(calls.load(Ordering::SeqCst), 1);

  // Second call sends If-None-Match + If-Modified-Since, receives 304, upgrades to 200 with merged headers and cached body.
  let r2 = http.get("http://reval.test/doc").send().await.unwrap();
  assert_eq!(r2.status, 200);
  assert_eq!(r2.headers.get("x-version"), Some("v2"));
  assert_eq!(r2.headers.get("x-revalidated"), Some("true"));
  assert_eq!(r2.headers.get("etag"), Some("\"etag-1\""));
  assert_eq!(r2.text().await.unwrap(), "cached-body-v1");
  assert_eq!(calls.load(Ordering::SeqCst), 2);

  // Third call is now fresh (304 updated max-age=300) and does NOT hit transport.
  let r3 = http.get("http://reval.test/doc").send().await.unwrap();
  assert_eq!(r3.status, 200);
  assert_eq!(r3.headers.get("x-revalidated"), Some("true"));
  assert_eq!(r3.text().await.unwrap(), "cached-body-v1");
  assert_eq!(calls.load(Ordering::SeqCst), 2);
  assert_eq!(seen.lock().unwrap().len(), 2);

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn vary_isolates_variants_and_rejects_wildcard() {
  let (ctx, http, calls, _) = mock_http(HttpConfig::new().cache(CacheConfig::new()), |url, init, n| {
    if url.path() == "/wildcard" {
      return Ok(HttpResponse::new(200, "OK", format!("wild-{n}")).with_header("cache-control", "max-age=300").with_header("vary", "*"));
    }
    let accept = init.headers.get("accept").unwrap_or("none").to_owned();
    Ok(HttpResponse::new(200, "OK", format!("{accept}:{n}")).with_header("cache-control", "max-age=300").with_header("vary", "Accept"))
  });

  let j1 = http.get("http://vary.test/data").header("accept", "application/json").send().await.unwrap().text().await.unwrap();
  let t1 = http.get("http://vary.test/data").header("accept", "text/plain").send().await.unwrap().text().await.unwrap();
  assert_eq!((j1.as_str(), t1.as_str()), ("application/json:0", "text/plain:1"));
  assert_eq!(calls.load(Ordering::SeqCst), 2);

  // Both variants hit cache independently.
  let j2 = http.get("http://vary.test/data").header("accept", "application/json").send().await.unwrap().text().await.unwrap();
  let t2 = http.get("http://vary.test/data").header("accept", "text/plain").send().await.unwrap().text().await.unwrap();
  assert_eq!((j2.as_str(), t2.as_str()), ("application/json:0", "text/plain:1"));
  assert_eq!(calls.load(Ordering::SeqCst), 2);

  // Vary: * is never stored.
  let w1 = http.get("http://vary.test/wildcard").send().await.unwrap().text().await.unwrap();
  let w2 = http.get("http://vary.test/wildcard").send().await.unwrap().text().await.unwrap();
  assert_eq!((w1.as_str(), w2.as_str()), ("wild-2", "wild-3"));
  assert_eq!(calls.load(Ordering::SeqCst), 4);

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn rfc9111_storability_directives_auth_set_cookie_and_expires() {
  let (ctx, http, calls, _) = mock_http(HttpConfig::new().cache(CacheConfig::new()), |url, _init, n| match url.path() {
    "/no-store" => Ok(HttpResponse::new(200, "OK", format!("ns-{n}")).with_header("cache-control", "no-store, max-age=300")),
    "/set-cookie" => Ok(HttpResponse::new(200, "OK", format!("sc-{n}")).with_header("cache-control", "max-age=300").with_header("set-cookie", "sid=abc")),
    "/auth-default" => Ok(HttpResponse::new(200, "OK", format!("ad-{n}")).with_header("cache-control", "max-age=300")),
    "/auth-private" => Ok(HttpResponse::new(200, "OK", format!("ap-{n}")).with_header("cache-control", "private, max-age=300")),
    "/expires-future" => Ok(HttpResponse::new(200, "OK", format!("ef-{n}")).with_header("expires", "Wed, 21 Oct 2099 07:28:00 GMT")),
    "/expires-past" => Ok(HttpResponse::new(200, "OK", format!("ep-{n}")).with_header("expires", "Thu, 01 Jan 1970 00:00:00 GMT")),
    "/age-expired" => Ok(HttpResponse::new(200, "OK", format!("ae-{n}")).with_header("cache-control", "max-age=60").with_header("age", "120")),
    "/sse" => Ok(HttpResponse::new(200, "OK", format!("data: {n}\n\n")).with_header("content-type", "text/event-stream").with_header("cache-control", "max-age=300")),
    _ => Ok(HttpResponse::new(200, "OK", format!("ok-{n}")).with_header("cache-control", "max-age=300")),
  });

  // no-store never caches
  assert_eq!(http.get("http://policy.test/no-store").send().await.unwrap().text().await.unwrap(), "ns-0");
  assert_eq!(http.get("http://policy.test/no-store").send().await.unwrap().text().await.unwrap(), "ns-1");

  // Set-Cookie never caches
  assert_eq!(http.get("http://policy.test/set-cookie").send().await.unwrap().text().await.unwrap(), "sc-2");
  assert_eq!(http.get("http://policy.test/set-cookie").send().await.unwrap().text().await.unwrap(), "sc-3");

  // Authorization without explicit Cache-Control permission does not cache
  assert_eq!(http.get("http://policy.test/auth-default").bearer_auth("tok").send().await.unwrap().text().await.unwrap(), "ad-4");
  assert_eq!(http.get("http://policy.test/auth-default").bearer_auth("tok").send().await.unwrap().text().await.unwrap(), "ad-5");

  // Authorization with explicit private, max-age does NOT cache in default shared cache
  assert_eq!(http.get("http://policy.test/auth-private").bearer_auth("tok").send().await.unwrap().text().await.unwrap(), "ap-6");
  assert_eq!(http.get("http://policy.test/auth-private").bearer_auth("tok").send().await.unwrap().text().await.unwrap(), "ap-7");

  // Expires in future caches; Expires in past is stale
  assert_eq!(http.get("http://policy.test/expires-future").send().await.unwrap().text().await.unwrap(), "ef-8");
  assert_eq!(http.get("http://policy.test/expires-future").send().await.unwrap().text().await.unwrap(), "ef-8");
  assert_eq!(http.get("http://policy.test/expires-past").send().await.unwrap().text().await.unwrap(), "ep-9");
  assert_eq!(http.get("http://policy.test/expires-past").send().await.unwrap().text().await.unwrap(), "ep-10");

  // Age >= max-age is immediately stale
  assert_eq!(http.get("http://policy.test/age-expired").send().await.unwrap().text().await.unwrap(), "ae-11");
  assert_eq!(http.get("http://policy.test/age-expired").send().await.unwrap().text().await.unwrap(), "ae-12");

  // text/event-stream is never cached
  assert_eq!(http.get("http://policy.test/sse").send().await.unwrap().text().await.unwrap(), "data: 13\n\n");
  assert_eq!(http.get("http://policy.test/sse").send().await.unwrap().text().await.unwrap(), "data: 14\n\n");

  // Request Cache-Control: no-cache bypasses fresh entry
  assert_eq!(http.get("http://policy.test/fresh").send().await.unwrap().text().await.unwrap(), "ok-15");
  assert_eq!(http.get("http://policy.test/fresh").header("cache-control", "no-cache").send().await.unwrap().text().await.unwrap(), "ok-16");
  assert_eq!(calls.load(Ordering::SeqCst), 17);

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn unsafe_methods_invalidate_cached_url_and_cache_modes_work() {
  let (ctx, http, calls, _) = mock_http(HttpConfig::new().cache(CacheConfig::new()), |_url, init, n| {
    if init.method == "POST" && init.headers.get("x-fail") == Some("1") {
      return Ok(HttpResponse::new(500, "Internal Server Error", "err"));
    }
    Ok(HttpResponse::new(200, "OK", format!("{}:{n}", init.method)).with_header("cache-control", "max-age=300"))
  });

  // OnlyIfCached on miss returns 504 status error without invoking transport.
  let miss_err = http.get("http://inv.test/item").cache_mode(CacheMode::OnlyIfCached).send().await.unwrap_err();
  assert_eq!(miss_err.code(), Some(HttpErrorCode::StatusError));
  assert_eq!(miss_err.status(), Some(504));
  assert_eq!(calls.load(Ordering::SeqCst), 0);

  // Populate GET cache.
  assert_eq!(http.get("http://inv.test/item").send().await.unwrap().text().await.unwrap(), "GET:0");
  assert_eq!(http.get("http://inv.test/item").cache_mode(CacheMode::OnlyIfCached).send().await.unwrap().text().await.unwrap(), "GET:0");
  assert_eq!(calls.load(Ordering::SeqCst), 1);

  // NoStore bypasses cache and does not overwrite stored entry.
  assert_eq!(http.get("http://inv.test/item").cache_mode(CacheMode::NoStore).send().await.unwrap().text().await.unwrap(), "GET:1");
  assert_eq!(http.get("http://inv.test/item").send().await.unwrap().text().await.unwrap(), "GET:0");
  assert_eq!(calls.load(Ordering::SeqCst), 2);

  // Reload fetches fresh and updates stored entry.
  assert_eq!(http.get("http://inv.test/item").cache_mode(CacheMode::Reload).send().await.unwrap().text().await.unwrap(), "GET:2");
  assert_eq!(http.get("http://inv.test/item").send().await.unwrap().text().await.unwrap(), "GET:2");
  assert_eq!(calls.load(Ordering::SeqCst), 3);

  // Error response on POST (500) does NOT invalidate cache.
  let _ = http.post("http://inv.test/item").header("x-fail", "1").send().await.unwrap();
  assert_eq!(http.get("http://inv.test/item").send().await.unwrap().text().await.unwrap(), "GET:2");
  assert_eq!(calls.load(Ordering::SeqCst), 4);

  // Non-error POST/PUT/DELETE/PATCH each invalidate the cached GET entry.
  for method in ["POST", "PUT", "DELETE", "PATCH"] {
    let _ = http.request_builder(method, "http://inv.test/item").send().await.unwrap();
    let expected = format!("GET:{}", calls.load(Ordering::SeqCst));
    assert_eq!(http.get("http://inv.test/item").send().await.unwrap().text().await.unwrap(), expected);
  }

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn streaming_response_exceeding_max_entry_bytes_is_skipped_without_data_loss() {
  let store = MemoryCacheStore::with_limits(16, 4096, 16);
  let (ctx, http, calls, _) = mock_http(HttpConfig::new().cache(CacheConfig::new().max_entry_bytes(16)).cache_store(Arc::new(store.clone())), |_url, _init, n| {
    let s = stream::iter([Ok(Bytes::from_static(b"0123456789")), Ok(Bytes::from(format!("abcdefghij-{n}")))]);
    Ok(HttpResponse::streaming(200, "OK", s).with_header("cache-control", "max-age=300"))
  });

  let b1 = http.get("http://stream.test/big").send().await.unwrap().text().await.unwrap();
  let b2 = http.get("http://stream.test/big").send().await.unwrap().text().await.unwrap();
  assert_eq!(b1, "0123456789abcdefghij-0");
  assert_eq!(b2, "0123456789abcdefghij-1");
  assert_eq!(calls.load(Ordering::SeqCst), 2, "oversized streaming response must not be cached");
  assert!(store.is_empty());

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn memory_cache_store_o1_lru_eviction_by_entries_bytes_and_variants() {
  let make_entry = |body: &'static [u8], vary: Vec<(String, String)>| CachedResponse {
    status: 200,
    status_text: "OK".into(),
    headers: HttpHeaders::new(),
    body: Bytes::from_static(body),
    url: "http://lru.test/".into(),
    vary,
    credential_fingerprint: None,
    request_time: 100,
    response_time: 100,
    initial_age: 0,
    freshness_lifetime: 300,
  };

  // 1. Entry count cap LRU eviction.
  let store = MemoryCacheStore::with_limits(2, 1024 * 1024, 1024 * 1024);
  let empty = HttpHeaders::new();
  store.put("GET", "http://lru.test/a", make_entry(b"a", vec![])).await;
  store.put("GET", "http://lru.test/b", make_entry(b"b", vec![])).await;
  // Promote /a so /b becomes LRU.
  assert_eq!(store.get("GET", "http://lru.test/a", &empty).await.unwrap().body, Bytes::from_static(b"a"));
  store.put("GET", "http://lru.test/c", make_entry(b"c", vec![])).await;
  assert_eq!(store.len(), 2);
  assert!(store.get("GET", "http://lru.test/b", &empty).await.is_none(), "LRU entry /b must be evicted");
  assert!(store.get("GET", "http://lru.test/a", &empty).await.is_some());
  assert!(store.get("GET", "http://lru.test/c", &empty).await.is_some());

  // 2. Byte cap eviction keeps total_bytes <= max_bytes.
  let e1 = make_entry(&[b'x'; 200], vec![]);
  let e_sz = e1.estimated_bytes();
  let byte_store = MemoryCacheStore::with_limits(100, e_sz * 2 + 10, e_sz + 10);
  for i in 0..10 {
    byte_store.put("GET", &format!("http://bytes.test/{i}"), e1.clone()).await;
    assert!(byte_store.total_bytes() <= byte_store.max_bytes());
    assert!(byte_store.len() <= 2);
  }

  // 3. Variant cap per (method, url) key.
  let var_store = MemoryCacheStore::with_limits(100, 1024 * 1024, 1024 * 1024).with_max_variants_per_key(2);
  for v in ["v1", "v2", "v3"] {
    var_store.put("GET", "http://var.test/x", make_entry(b"ok", vec![("accept".into(), v.into())])).await;
  }
  assert_eq!(var_store.len(), 2);
  assert!(var_store.get("GET", "http://var.test/x", &HttpHeaders::new().with("accept", "v1")).await.is_none());
  assert!(var_store.get("GET", "http://var.test/x", &HttpHeaders::new().with("accept", "v2")).await.is_some());
  assert!(var_store.get("GET", "http://var.test/x", &HttpHeaders::new().with("accept", "v3")).await.is_some());

  // 4. delete_url removes both GET and HEAD entries for a URL.
  store.put("HEAD", "http://lru.test/a", make_entry(b"", vec![])).await;
  store.delete_url("http://lru.test/a").await;
  assert!(store.get("GET", "http://lru.test/a", &empty).await.is_none());
  assert!(store.get("HEAD", "http://lru.test/a", &empty).await.is_none());
}

#[tokio::test]
async fn custom_cache_store_trait_integration() {
  struct CountingStore {
    inner: MemoryCacheStore,
    gets: AtomicUsize,
    puts: AtomicUsize,
    deletes: AtomicUsize,
  }
  impl HttpCacheStore for CountingStore {
    fn get(&self, method: &str, url: &str, req_headers: &HttpHeaders) -> CacheFuture<Option<CachedResponse>> {
      self.gets.fetch_add(1, Ordering::SeqCst);
      self.inner.get(method, url, req_headers)
    }
    fn put(&self, method: &str, url: &str, entry: CachedResponse) -> CacheFuture<()> {
      self.puts.fetch_add(1, Ordering::SeqCst);
      self.inner.put(method, url, entry)
    }
    fn delete_url(&self, url: &str) -> CacheFuture<()> {
      self.deletes.fetch_add(1, Ordering::SeqCst);
      self.inner.delete_url(url)
    }
    fn clear(&self) -> CacheFuture<()> {
      self.inner.clear()
    }
  }

  let custom = Arc::new(CountingStore { inner: MemoryCacheStore::new(), gets: AtomicUsize::new(0), puts: AtomicUsize::new(0), deletes: AtomicUsize::new(0) });
  let (ctx, http, calls, _) =
    mock_http(HttpConfig::new().cache_store(custom.clone()), |_url, _init, n| Ok(HttpResponse::new(200, "OK", format!("custom-{n}")).with_header("cache-control", "max-age=60")));

  assert_eq!(http.get("http://custom.test/a").send().await.unwrap().text().await.unwrap(), "custom-0");
  assert_eq!(http.get("http://custom.test/a").send().await.unwrap().text().await.unwrap(), "custom-0");
  let _ = http.delete("http://custom.test/a").send().await.unwrap();
  assert_eq!(calls.load(Ordering::SeqCst), 2);
  assert_eq!((custom.gets.load(Ordering::SeqCst), custom.puts.load(Ordering::SeqCst), custom.deletes.load(Ordering::SeqCst)), (2, 1, 1));

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn cache_hardening_slow_path_store_redaction_and_no_store_invalidation() {
  // 1. Base client default cache store is preserved across slow-path per-request overrides.
  let (ctx, http, calls, _) = mock_http(HttpConfig::new().cache(CacheConfig::new()), |_url, _init, n| Ok(HttpResponse::new(200, "OK", format!("slow-{n}")).with_header("cache-control", "max-age=60")));
  let r1 = http.get("http://slowpath.test/item").timeout(5_000).send().await.unwrap();
  assert_eq!(r1.text().await.unwrap(), "slow-0");
  let r2 = http.get("http://slowpath.test/item").timeout(5_000).send().await.unwrap();
  assert_eq!(r2.text().await.unwrap(), "slow-0");
  assert_eq!(calls.load(Ordering::SeqCst), 1, "slow-path override must reuse base client's cache store");

  // 2. OnlyIfCached 504 error redacts URL credentials and sensitive query parameters.
  let secret_url = "http://alice:SuperSecretPass@slowpath.test/miss?api_key=TopSecretKey&page=1";
  let err = http.get(secret_url).cache_mode(CacheMode::OnlyIfCached).send().await.unwrap_err();
  assert_eq!(err.status(), Some(504));
  let msg = err.to_string();
  assert!(!msg.contains("SuperSecretPass"), "504 error leaked password: {msg}");
  assert!(!msg.contains("TopSecretKey"), "504 error leaked api_key: {msg}");
  assert!(msg.contains("page=1"), "504 error should preserve non-sensitive query params: {msg}");

  // 3. Unsafe method with CacheMode::NoStore still invalidates the cached GET entry.
  let _ = http.post("http://slowpath.test/item").cache_mode(CacheMode::NoStore).send().await.unwrap();
  let r3 = http.get("http://slowpath.test/item").send().await.unwrap();
  assert_eq!(r3.text().await.unwrap(), "slow-2", "POST with CacheMode::NoStore must invalidate cached GET");
  assert_eq!(calls.load(Ordering::SeqCst), 3);

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn cache_hardening_range_206_304_poisoning_fragment_and_redirect_keys() {
  // 1. 206 Partial Content and Content-Range responses are never cached; Range requests bypass cache.
  let (ctx, http, calls, _) = mock_http(HttpConfig::new().cache(CacheConfig::new()), |url, init, n| {
    let path = url.path();
    if path.contains("/partial") {
      return Ok(HttpResponse::new(206, "Partial Content", format!("part-{n}")).with_header("cache-control", "max-age=60").with_header("content-range", "bytes 0-5/100"));
    }
    if path.contains("/content-range-200") {
      return Ok(HttpResponse::new(200, "OK", format!("cr-{n}")).with_header("cache-control", "max-age=60").with_header("content-range", "bytes 0-3/10"));
    }
    if path.contains("/standalone-304") {
      return Ok(HttpResponse::new(304, "Not Modified", "").with_header("cache-control", "max-age=60"));
    }
    if init.headers.contains("range") {
      return Ok(HttpResponse::new(200, "OK", format!("ranged-{n}")).with_header("cache-control", "max-age=60"));
    }
    Ok(HttpResponse::new(200, "OK", format!("full-{n}")).with_header("cache-control", "max-age=60"))
  });

  // 206 must not be cached.
  assert_eq!(http.get("http://poison.test/partial").send().await.unwrap().text().await.unwrap(), "part-0");
  assert_eq!(http.get("http://poison.test/partial").send().await.unwrap().text().await.unwrap(), "part-1");

  // 200 with Content-Range must not be cached.
  assert_eq!(http.get("http://poison.test/content-range-200").send().await.unwrap().text().await.unwrap(), "cr-2");
  assert_eq!(http.get("http://poison.test/content-range-200").send().await.unwrap().text().await.unwrap(), "cr-3");

  // Caller Range request bypasses cache and does not poison it.
  assert_eq!(http.get("http://poison.test/resource").header("range", "bytes=0-3").send().await.unwrap().text().await.unwrap(), "ranged-4");
  assert_eq!(http.get("http://poison.test/resource").send().await.unwrap().text().await.unwrap(), "full-5");
  assert_eq!(http.get("http://poison.test/resource").send().await.unwrap().text().await.unwrap(), "full-5");
  // Range request on already-cached URL must still bypass cache.
  assert_eq!(http.get("http://poison.test/resource").header("range", "bytes=0-3").send().await.unwrap().text().await.unwrap(), "ranged-6");

  // Standalone 304 from caller conditional request must not be cached.
  let r304 = http.get("http://poison.test/standalone-304").header("if-none-match", "\"x\"").send().await.unwrap();
  assert_eq!(r304.status, 304);
  let r304_2 = http.get("http://poison.test/standalone-304").header("if-none-match", "\"x\"").send().await.unwrap();
  assert_eq!(r304_2.status, 304);

  // Fragment stripping: #frag1 and #frag2 hit the exact same cache entry.
  let before = calls.load(Ordering::SeqCst);
  assert_eq!(http.get("http://poison.test/frag#one").send().await.unwrap().text().await.unwrap(), format!("full-{before}"));
  assert_eq!(http.get("http://poison.test/frag#two").send().await.unwrap().text().await.unwrap(), format!("full-{before}"));
  assert_eq!(calls.load(Ordering::SeqCst), before + 1, "#fragment must be stripped from cache keys");

  ctx.fiber().dispose().await.unwrap();

  // 2. Mismatched ETag on 304 revalidation must NOT merge into the stale entry and must return ProtocolError.
  let (ctx2, http2, _, _) = mock_http(HttpConfig::new().cache(CacheConfig::new()), |_url, _init, n| {
    if n == 0 {
      Ok(HttpResponse::new(200, "OK", "v1-body").with_header("cache-control", "max-age=0").with_header("etag", "\"v1\""))
    } else if n == 1 {
      Ok(HttpResponse::new(304, "Not Modified", "").with_header("etag", "\"v2\"").with_header("cache-control", "max-age=60"))
    } else {
      Ok(HttpResponse::new(200, "OK", "v2-fresh").with_header("cache-control", "max-age=60").with_header("etag", "\"v2\""))
    }
  });
  assert_eq!(http2.get("http://etag.test/item").send().await.unwrap().text().await.unwrap(), "v1-body");
  let reval_err = http2.get("http://etag.test/item").send().await.unwrap_err();
  assert_eq!(reval_err.code(), Some(HttpErrorCode::ProtocolError), "mismatched 304 ETag must return ProtocolError instead of raw empty 304");
  assert_eq!(http2.get("http://etag.test/item").send().await.unwrap().text().await.unwrap(), "v2-fresh", "stale entry must be evicted after unexpected 304");
  ctx2.fiber().dispose().await.unwrap();

  // 3. Followed redirect caches under final target URL, NOT under initial redirect URL.
  let (ctx3, http3, redir_calls, _) = mock_http(HttpConfig::new().cache(CacheConfig::new()), |url, _init, n| {
    if url.path().ends_with("/old") {
      Ok(HttpResponse::new(302, "Found", "").with_header("location", "http://redir.test/new"))
    } else {
      Ok(HttpResponse::new(200, "OK", format!("target-{n}")).with_header("cache-control", "max-age=60"))
    }
  });
  assert_eq!(http3.get("http://redir.test/old").send().await.unwrap().text().await.unwrap(), "target-1");
  assert_eq!(redir_calls.load(Ordering::SeqCst), 2);
  // Requesting /new directly should hit the cache stored under /new.
  assert_eq!(http3.get("http://redir.test/new").send().await.unwrap().text().await.unwrap(), "target-1");
  assert_eq!(redir_calls.load(Ordering::SeqCst), 2, "redirect target body should be cached under final URL /new");
  // Requesting /old with OnlyIfCached must miss (body was NOT cached under /old).
  let miss = http3.get("http://redir.test/old").cache_mode(CacheMode::OnlyIfCached).send().await.unwrap_err();
  assert_eq!(miss.status(), Some(504), "redirect target body must not be cached under initial redirect URL /old");
  ctx3.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn cache_sharded_memory_store_concurrent_and_tiny_caps() {
  let now = 1_700_000_000u64;
  let mk = move |url: &str, b: Vec<u8>| CachedResponse {
    url: url.to_owned(),
    status: 200,
    status_text: "OK".into(),
    headers: HttpHeaders::new().with("cache-control", "max-age=60"),
    body: Bytes::from(b),
    vary: Vec::new(),
    credential_fingerprint: None,
    request_time: now,
    response_time: now,
    initial_age: 0,
    freshness_lifetime: 60,
  };

  // Tiny max_entries=1 falls back to 1 shard and enforces exact cap.
  let tiny = MemoryCacheStore::from_config(&CacheConfig::new().max_entries(1));
  tiny.put("GET", "http://tiny.test/a", mk("http://tiny.test/a", b"a".to_vec())).await;
  tiny.put("GET", "http://tiny.test/b", mk("http://tiny.test/b", b"b".to_vec())).await;
  assert_eq!(tiny.len(), 1);
  assert!(tiny.get("GET", "http://tiny.test/a", &HttpHeaders::new()).await.is_none());
  assert!(tiny.get("GET", "http://tiny.test/b", &HttpHeaders::new()).await.is_some());

  // Concurrent 8-task stress across 32 URLs.
  let store = Arc::new(MemoryCacheStore::from_config(&CacheConfig::new().max_entries(256)));
  let mut handles = Vec::new();
  for t in 0..8usize {
    let s = Arc::clone(&store);
    handles.push(tokio::spawn(async move {
      let empty = HttpHeaders::new();
      for i in 0..32usize {
        let url = format!("http://conc.test/{}", (t * 7 + i) % 32);
        s.put("GET", &url, mk(&url, vec![t as u8; 16])).await;
        let _ = s.get("GET", &url, &empty).await;
        if i % 8 == 0 {
          s.delete_url(&url).await;
        }
      }
    }));
  }
  for h in handles {
    h.await.unwrap();
  }
  assert!(store.len() <= 32);
}

#[tokio::test]
async fn revalidate_304_no_store_evicts_cached_entry() {
  let store = MemoryCacheStore::new();
  let (ctx, http, calls, _) = mock_http(HttpConfig::new().cache(CacheConfig::new()).cache_store(Arc::new(store.clone())), |url, init, n| match (url.path(), n) {
    ("/stale", 0) => Ok(HttpResponse::new(200, "OK", "revoked-stale-body").with_header("cache-control", "max-age=0").with_header("etag", "\"s1\"")),
    ("/stale", 1) => {
      assert_eq!(init.headers.get("if-none-match"), Some("\"s1\""));
      Ok(HttpResponse::empty(304, "Not Modified").with_header("cache-control", "no-store"))
    }
    ("/stale", _) => {
      assert!(init.headers.get("if-none-match").is_none(), "evicted entry must not send stale ETag");
      Ok(HttpResponse::new(200, "OK", "fresh-after-evict-stale").with_header("cache-control", "no-store"))
    }
    ("/fresh", 3) => Ok(HttpResponse::new(200, "OK", "revoked-fresh-body").with_header("cache-control", "max-age=300").with_header("etag", "\"f1\"")),
    ("/fresh", 4) => {
      assert_eq!(init.headers.get("if-none-match"), Some("\"f1\""));
      Ok(HttpResponse::empty(304, "Not Modified").with_header("cache-control", "no-store"))
    }
    ("/fresh", _) => Ok(HttpResponse::new(200, "OK", "fresh-after-evict-fresh").with_header("cache-control", "no-store")),
    _ => panic!("unexpected call {n} for {}", url.path()),
  });

  // Case 1: Stale entry (max-age=0) revalidates with 304 Cache-Control: no-store.
  assert_eq!(http.get("http://evict304.test/stale").send().await.unwrap().text().await.unwrap(), "revoked-stale-body");
  assert_eq!(store.len(), 1);

  let reval = http.get("http://evict304.test/stale").send().await.unwrap();
  assert_eq!(reval.status, 200);
  assert_eq!(reval.headers.get("cache-control"), Some("no-store"));
  assert_eq!(reval.text().await.unwrap(), "revoked-stale-body");
  assert!(store.is_empty(), "304 with Cache-Control: no-store must evict cached entry");

  // Subsequent only-if-cached (even with max-stale) must return 504 without hitting transport.
  let err = http.get("http://evict304.test/stale").header("cache-control", "max-stale").cache_mode(CacheMode::OnlyIfCached).send().await.unwrap_err();
  assert_eq!(err.status(), Some(504));
  assert_eq!(calls.load(Ordering::SeqCst), 2);

  // Subsequent max-stale request must not serve the revoked body; it must fetch from origin.
  let after = http.get("http://evict304.test/stale").header("cache-control", "max-stale").send().await.unwrap();
  assert_eq!(after.text().await.unwrap(), "fresh-after-evict-stale");
  assert_eq!(calls.load(Ordering::SeqCst), 3);

  // Case 2: Fresh entry (max-age=300) revalidated via no-cache receives 304 Cache-Control: no-store.
  assert_eq!(http.get("http://evict304.test/fresh").send().await.unwrap().text().await.unwrap(), "revoked-fresh-body");
  assert_eq!(store.len(), 1);

  let reval_fresh = http.get("http://evict304.test/fresh").header("cache-control", "no-cache").send().await.unwrap();
  assert_eq!(reval_fresh.status, 200);
  assert_eq!(reval_fresh.text().await.unwrap(), "revoked-fresh-body");
  assert!(store.is_empty(), "304 no-store on fresh entry must evict cached entry");

  let err_fresh = http.get("http://evict304.test/fresh").cache_mode(CacheMode::OnlyIfCached).send().await.unwrap_err();
  assert_eq!(err_fresh.status(), Some(504));
  assert_eq!(calls.load(Ordering::SeqCst), 5);

  let after_fresh = http.get("http://evict304.test/fresh").header("cache-control", "max-stale").send().await.unwrap();
  assert_eq!(after_fresh.text().await.unwrap(), "fresh-after-evict-fresh");
  assert_eq!(calls.load(Ordering::SeqCst), 6);

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn revalidate_304_private_on_shared_cache_evicts_entry() {
  let store = MemoryCacheStore::new();
  let (ctx, http, calls, _) = mock_http(HttpConfig::new().cache(CacheConfig::new().shared(true)).cache_store(Arc::new(store.clone())), |_url, init, n| match n {
    0 => Ok(HttpResponse::new(200, "OK", "public-v1").with_header("cache-control", "public, max-age=0").with_header("etag", "\"pub1\"")),
    1 => {
      assert_eq!(init.headers.get("if-none-match"), Some("\"pub1\""));
      Ok(HttpResponse::empty(304, "Not Modified").with_header("cache-control", "private, max-age=300"))
    }
    _ => Ok(HttpResponse::new(200, "OK", "origin-after-private").with_header("cache-control", "private")),
  });

  assert_eq!(http.get("http://shared304.test/doc").send().await.unwrap().text().await.unwrap(), "public-v1");
  assert_eq!(store.len(), 1);

  let reval = http.get("http://shared304.test/doc").send().await.unwrap();
  assert_eq!(reval.status, 200);
  assert_eq!(reval.headers.get("cache-control"), Some("private, max-age=300"));
  assert_eq!(reval.text().await.unwrap(), "public-v1");
  assert!(store.is_empty(), "304 with Cache-Control: private on shared cache must evict entry");

  let err = http.get("http://shared304.test/doc").header("cache-control", "max-stale").cache_mode(CacheMode::OnlyIfCached).send().await.unwrap_err();
  assert_eq!(err.status(), Some(504));
  assert_eq!(calls.load(Ordering::SeqCst), 2);

  let after = http.get("http://shared304.test/doc").header("cache-control", "max-stale").send().await.unwrap();
  assert_eq!(after.text().await.unwrap(), "origin-after-private");
  assert_eq!(calls.load(Ordering::SeqCst), 3);

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn revalidate_304_vary_wildcard_evicts_entry() {
  let store = MemoryCacheStore::new();
  let (ctx, http, calls, _) = mock_http(HttpConfig::new().cache(CacheConfig::new()).cache_store(Arc::new(store.clone())), |_url, init, n| match n {
    0 => Ok(HttpResponse::new(200, "OK", "vary-v1").with_header("cache-control", "max-age=0").with_header("etag", "\"v1\"")),
    1 => {
      assert_eq!(init.headers.get("if-none-match"), Some("\"v1\""));
      Ok(HttpResponse::empty(304, "Not Modified").with_header("cache-control", "max-age=300").with_header("vary", "*"))
    }
    _ => Ok(HttpResponse::new(200, "OK", "origin-after-vary-star").with_header("vary", "*")),
  });

  assert_eq!(http.get("http://vary304.test/doc").send().await.unwrap().text().await.unwrap(), "vary-v1");
  assert_eq!(store.len(), 1);

  let reval = http.get("http://vary304.test/doc").send().await.unwrap();
  assert_eq!(reval.status, 200);
  assert_eq!(reval.headers.get("vary"), Some("*"));
  assert_eq!(reval.text().await.unwrap(), "vary-v1");
  assert!(store.is_empty(), "304 with Vary: * must evict cached entry");

  let err = http.get("http://vary304.test/doc").header("cache-control", "max-stale").cache_mode(CacheMode::OnlyIfCached).send().await.unwrap_err();
  assert_eq!(err.status(), Some(504));
  assert_eq!(calls.load(Ordering::SeqCst), 2);

  let after = http.get("http://vary304.test/doc").header("cache-control", "max-stale").send().await.unwrap();
  assert_eq!(after.text().await.unwrap(), "origin-after-vary-star");
  assert_eq!(calls.load(Ordering::SeqCst), 3);

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn caller_supplied_conditional_validators_return_304_untouched_with_stale_entry() {
  let store = MemoryCacheStore::new();
  let (ctx, http, calls, _) = mock_http(HttpConfig::new().cache(CacheConfig::new()).cache_store(Arc::new(store.clone())), |_url, init, n| match n {
    0 => Ok(
      HttpResponse::new(200, "OK", "stale-cached-body").with_header("cache-control", "max-age=0").with_header("etag", "\"stale-etag\"").with_header("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT"),
    ),
    1 => {
      assert_eq!(init.headers.get("if-none-match"), Some("\"caller-etag\""));
      Ok(HttpResponse::empty(304, "Not Modified").with_header("cache-control", "max-age=300").with_header("etag", "\"caller-etag\""))
    }
    2 => {
      assert_eq!(init.headers.get("if-modified-since"), Some("Thu, 22 Oct 2015 07:28:00 GMT"));
      Ok(HttpResponse::empty(304, "Not Modified").with_header("cache-control", "max-age=300"))
    }
    3 => {
      assert_eq!(init.headers.get("if-none-match"), Some("\"stale-etag\""));
      Ok(HttpResponse::empty(304, "Not Modified").with_header("cache-control", "max-age=300").with_header("x-reval", "ok"))
    }
    _ => panic!("unexpected call {n}"),
  });

  // Populate stale entry in cache.
  assert_eq!(http.get("http://cond304.test/item").send().await.unwrap().text().await.unwrap(), "stale-cached-body");
  assert_eq!(store.len(), 1);

  // Caller-supplied If-None-Match receives 304 directly and does NOT merge or overwrite cache.
  let r_inm = http.get("http://cond304.test/item").header("if-none-match", "\"caller-etag\"").send().await.unwrap();
  assert_eq!(r_inm.status, 304);
  assert!(r_inm.bytes().await.unwrap().is_empty());

  // Caller-supplied If-Modified-Since receives 304 directly and does NOT merge or overwrite cache.
  let r_ims = http.get("http://cond304.test/item").header("if-modified-since", "Thu, 22 Oct 2015 07:28:00 GMT").send().await.unwrap();
  assert_eq!(r_ims.status, 304);
  assert!(r_ims.bytes().await.unwrap().is_empty());

  // Original stale entry is still intact and revalidates normally on an unconditional request.
  let r_reval = http.get("http://cond304.test/item").send().await.unwrap();
  assert_eq!(r_reval.status, 200);
  assert_eq!(r_reval.headers.get("x-reval"), Some("ok"));
  assert_eq!(r_reval.text().await.unwrap(), "stale-cached-body");
  assert_eq!(calls.load(Ordering::SeqCst), 4);

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn cross_origin_redirect_caches_under_final_url_with_post_redirect_headers() {
  let (ctx, http, calls, _) = mock_http(HttpConfig::new().cache(CacheConfig::new()), |url, init, n| {
    if url.host_str() == Some("origin-a.test") {
      assert_eq!(init.headers.get("authorization"), Some("Bearer secret-token"));
      assert_eq!(init.headers.get("cookie"), Some("sid=secret"));
      return Ok(HttpResponse::empty(302, "Found").with_header("location", "http://origin-b.test/final#frag"));
    }
    // Cross-origin hop must have stripped Authorization and Cookie.
    assert!(init.headers.get("authorization").is_none(), "Authorization must be stripped on cross-origin redirect");
    assert!(init.headers.get("cookie").is_none(), "Cookie must be stripped on cross-origin redirect");
    let accept = init.headers.get("accept").unwrap_or("none");
    // No `public`/`private` directive: only storable if can_store_response sees stripped Authorization!
    Ok(HttpResponse::new(200, "OK", format!("b:{accept}:{n}")).with_header("cache-control", "max-age=300").with_header("vary", "Authorization, Cookie, Accept"))
  });

  let r1 = http.get("http://origin-a.test/start").bearer_auth("secret-token").header("cookie", "sid=secret").header("accept", "application/json").send().await.unwrap();
  assert_eq!(r1.text().await.unwrap(), "b:application/json:1");
  assert_eq!(calls.load(Ordering::SeqCst), 2);

  // Direct request to final URL without credentials hits cache (Vary evaluated on post-redirect headers).
  let r2 = http.get("http://origin-b.test/final").header("accept", "application/json").send().await.unwrap();
  assert_eq!(r2.url, "http://origin-b.test/final#frag");
  assert_eq!(r2.text().await.unwrap(), "b:application/json:1");
  assert_eq!(calls.load(Ordering::SeqCst), 2, "cross-origin redirect target must hit cache under final URL");

  // Different Accept header misses cache due to Vary: Accept.
  let r3 = http.get("http://origin-b.test/final").header("accept", "text/plain").send().await.unwrap();
  assert_eq!(r3.text().await.unwrap(), "b:text/plain:2");
  assert_eq!(calls.load(Ordering::SeqCst), 3);

  // Pre-redirect URL must NOT be poisoned.
  let miss = http.get("http://origin-a.test/start").cache_mode(CacheMode::OnlyIfCached).send().await.unwrap_err();
  assert_eq!(miss.status(), Some(504));

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn cache_key_normalizes_method_case_fragment_and_userinfo() {
  // 1. CacheKey::new normalizes method to ASCII-uppercase and strips fragment & userinfo.
  let k1 = CacheKey::new("get", "http://alice:SuperSecret@norm.test:8080/res?k=1#frag1");
  let k2 = CacheKey::new("GET", "http://norm.test:8080/res?k=1#frag2");
  assert_eq!(k1, k2);
  assert_eq!(k1.method, "GET");
  assert_eq!(k1.url, "http://norm.test:8080/res?k=1");
  assert!(!k1.url.contains("SuperSecret"));

  // Preserves '@' in path and query while stripping userinfo and fragment.
  let k3 = CacheKey::new("head", "http://user@norm.test/user@domain/profile?email=a@b.com#top");
  assert_eq!(k3.method, "HEAD");
  assert_eq!(k3.url, "http://norm.test/user@domain/profile?email=a@b.com");

  // 2. MemoryCacheStore normalizes method and URL across put/get/delete_url.
  let store = MemoryCacheStore::new();
  let entry = CachedResponse {
    status: 200,
    status_text: "OK".into(),
    headers: HttpHeaders::new().with("cache-control", "max-age=60"),
    body: Bytes::from_static(b"norm-body"),
    url: "http://norm.test/item".into(),
    vary: vec![],
    credential_fingerprint: None,
    request_time: 100,
    response_time: 100,
    initial_age: 0,
    freshness_lifetime: 60,
  };
  let empty = HttpHeaders::new();
  store.put("get", "http://alice:pw@norm.test/item#one", entry).await;
  assert_eq!(store.get("GET", "http://norm.test/item#two", &empty).await.unwrap().body, Bytes::from_static(b"norm-body"));
  store.delete_url("http://bob:other@norm.test/item#three").await;
  assert!(store.get("GET", "http://norm.test/item", &empty).await.is_none());

  // 3. End-to-end Http client shares normalized key without leaking credentials.
  let (ctx, http, calls, _) = mock_http(HttpConfig::new().cache(CacheConfig::new()), |_url, _init, n| Ok(HttpResponse::new(200, "OK", format!("doc-{n}")).with_header("cache-control", "max-age=300")));
  let r1 = http.request_builder("get", "http://alice:TopSecret@norm.test/doc#a").send().await.unwrap();
  assert_eq!(r1.text().await.unwrap(), "doc-0");
  let r2 = http.get("http://norm.test/doc#b").send().await.unwrap();
  assert_eq!(r2.text().await.unwrap(), "doc-0");
  assert!(!r2.url.contains("TopSecret"), "cached response URL must not leak userinfo");
  assert_eq!(calls.load(Ordering::SeqCst), 1);

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn streaming_response_yields_first_chunk_before_eof_commits_at_eof_and_preserves_metadata() {
  let store = MemoryCacheStore::new();
  let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Result<Bytes, HttpError>>();
  let rx_slot = Arc::new(Mutex::new(Some(rx)));

  let (ctx, http, calls, _) = mock_http(HttpConfig::new().cache(CacheConfig::new().max_entry_bytes(1024)).cache_store(Arc::new(store.clone())), move |url, _init, n| {
    if url.path() == "/live" && n == 0 {
      let rx = rx_slot.lock().unwrap().take().expect("single stream receiver");
      let s = stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|item| (item, rx)) });
      let mut body = ResponseBody::from_stream(s);
      body.set_declared_content_length(Some(11));
      let mut resp = HttpResponse::empty(200, "OK").with_header("cache-control", "max-age=300");
      resp.body = body;
      return Ok(resp);
    }
    if url.path() == "/err-stream" {
      let s = stream::iter([Ok(Bytes::from_static(b"partial")), Err(HttpError::network("GET", "http://tee.test/err-stream", "stream reset", None))]);
      return Ok(HttpResponse::streaming(200, "OK", s).with_header("cache-control", "max-age=300"));
    }
    if url.path() == "/sse-meta" {
      let s = stream::iter([Ok(Bytes::from_static(b"data: hello\n\n"))]);
      let mut body = ResponseBody::from_stream(s);
      body.set_declared_content_length(Some(13));
      let mut resp = HttpResponse::empty(200, "OK").with_header("cache-control", "max-age=300").with_header("content-type", "text/plain");
      resp.body = body;
      return Ok(resp);
    }
    Ok(HttpResponse::new(200, "OK", format!("fallback-{n}")).with_header("cache-control", "max-age=300"))
  });

  // Pre-send only the first chunk; keep `tx` open so EOF has NOT occurred yet.
  tx.send(Ok(Bytes::from_static(b"hello-"))).unwrap();

  // `send()` must return immediately without blocking for EOF!
  let mut r1 = http.get("http://tee.test/live").send().await.unwrap();
  assert_eq!(r1.content_length(), Some(11), "declared_len must be preserved on streaming ResponseBody");
  assert_eq!(r1.body.max_body_bytes(), Some(DEFAULT_MAX_BODY_BYTES));

  // First chunk must yield immediately before chunk 2 / EOF is sent.
  let c1 = r1.chunk().await.unwrap();
  assert_eq!(c1, Some(Bytes::from_static(b"hello-")));
  assert!(store.is_empty(), "cache must not commit before EOF");

  // Send second chunk and close channel (EOF).
  tx.send(Ok(Bytes::from_static(b"world"))).unwrap();
  drop(tx);
  assert_eq!(r1.chunk().await.unwrap(), Some(Bytes::from_static(b"world")));
  assert_eq!(r1.chunk().await.unwrap(), None);

  // Completed stream within limit is now committed to the cache.
  assert_eq!(store.len(), 1);
  let r2 = http.get("http://tee.test/live").send().await.unwrap();
  assert_eq!(r2.text().await.unwrap(), "hello-world");
  assert_eq!(calls.load(Ordering::SeqCst), 1, "completed streaming response must serve from cache on next request");

  // Errored stream must not commit partial data to the cache.
  let err = http.get("http://tee.test/err-stream").send().await.unwrap().bytes().await.unwrap_err();
  assert_eq!(err.code(), Some(HttpErrorCode::NetworkError));
  assert_eq!(store.len(), 1, "errored stream must not be cached");

  // Streaming response preserves declared_len and default max_body_bytes metadata (usable with .sse()).
  let sse_resp = http.get("http://tee.test/sse-meta").send().await.unwrap();
  assert_eq!(sse_resp.content_length(), Some(13));
  assert_eq!(sse_resp.body.max_body_bytes(), Some(DEFAULT_MAX_BODY_BYTES));
  let mut sse = sse_resp.sse();
  let ev = sse.next_event().await.expect("sse event").unwrap();
  assert_eq!(ev.data, "hello");
  assert!(sse.next_event().await.is_none());
  assert_eq!(store.len(), 2, "completed SSE-consumed stream should commit at EOF");

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn cache_redirect_strips_injected_validators_and_rejects_unexpected_304() {
  // 1. Same-origin and cross-origin redirect hops strip cache-injected If-None-Match / If-Modified-Since.
  let seen_target_headers = Arc::new(Mutex::new(Vec::<(String, Option<String>, Option<String>)>::new()));
  let seen_ref = Arc::clone(&seen_target_headers);
  let (ctx, http, _, _) = mock_http(HttpConfig::new().cache(CacheConfig::new()), move |url, init, n| {
    let key = format!("{}{}", url.host_str().unwrap_or(""), url.path());
    match (key.as_str(), n) {
      ("origin.test/doc", 0) => {
        Ok(HttpResponse::new(200, "OK", "v1").with_header("cache-control", "max-age=0").with_header("etag", "\"v1\"").with_header("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT"))
      }
      ("origin.test/doc", 1) => {
        assert_eq!(init.headers.get("if-none-match"), Some("\"v1\""));
        assert!(init.headers.get("if-modified-since").is_some());
        Ok(HttpResponse::empty(302, "Found").with_header("location", "http://origin.test/same-origin-target"))
      }
      ("origin.test/same-origin-target", _) => {
        seen_ref.lock().unwrap().push((key, init.headers.get("if-none-match").map(str::to_owned), init.headers.get("if-modified-since").map(str::to_owned)));
        Ok(HttpResponse::new(200, "OK", "same-origin-body").with_header("cache-control", "no-store"))
      }
      ("origin.test/cross", 3) => {
        Ok(HttpResponse::new(200, "OK", "c1").with_header("cache-control", "max-age=0").with_header("etag", "\"c1\"").with_header("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT"))
      }
      ("origin.test/cross", 4) => Ok(HttpResponse::empty(302, "Found").with_header("location", "http://other.test/cross-target")),
      ("other.test/cross-target", _) => {
        seen_ref.lock().unwrap().push((key, init.headers.get("if-none-match").map(str::to_owned), init.headers.get("if-modified-since").map(str::to_owned)));
        Ok(HttpResponse::new(200, "OK", "cross-origin-body").with_header("cache-control", "no-store"))
      }
      ("origin.test/user-cond", _) => Ok(HttpResponse::empty(302, "Found").with_header("location", "http://origin.test/user-target")),
      ("origin.test/user-target", _) => {
        seen_ref.lock().unwrap().push((key, init.headers.get("if-none-match").map(str::to_owned), init.headers.get("if-modified-since").map(str::to_owned)));
        Ok(HttpResponse::new(200, "OK", "user-cond-body").with_header("cache-control", "no-store"))
      }
      _ => Ok(HttpResponse::new(200, "OK", "unexpected")),
    }
  });

  // Prime stale entry then trigger same-origin redirect on revalidation.
  assert_eq!(http.get("http://origin.test/doc").send().await.unwrap().text().await.unwrap(), "v1");
  assert_eq!(http.get("http://origin.test/doc").send().await.unwrap().text().await.unwrap(), "same-origin-body");

  // Prime stale entry then trigger cross-origin redirect on revalidation.
  assert_eq!(http.get("http://origin.test/cross").send().await.unwrap().text().await.unwrap(), "c1");
  assert_eq!(http.get("http://origin.test/cross").send().await.unwrap().text().await.unwrap(), "cross-origin-body");

  // Caller-supplied conditional header is preserved on same-origin redirect.
  assert_eq!(http.get("http://origin.test/user-cond").header("if-none-match", "\"caller-etag\"").send().await.unwrap().text().await.unwrap(), "user-cond-body");

  let observed = seen_target_headers.lock().unwrap().clone();
  assert_eq!(observed[0], ("origin.test/same-origin-target".into(), None, None), "cache-injected validators must be stripped on same-origin redirect");
  assert_eq!(observed[1], ("other.test/cross-target".into(), None, None), "cache-injected validators must be stripped on cross-origin redirect");
  assert_eq!(observed[2], ("origin.test/user-target".into(), Some("\"caller-etag\"".into()), None), "caller-supplied If-None-Match must be preserved on same-origin redirect");
  ctx.fiber().dispose().await.unwrap();

  // 2. Unexpected 304 returned by a redirect target during stale revalidation yields ProtocolError and evicts stale entry.
  let store2 = MemoryCacheStore::new();
  let (ctx2, http2, _, _) = mock_http(HttpConfig::new().cache(CacheConfig::new()).cache_store(Arc::new(store2.clone())), |url, _init, n| match (url.path(), n) {
    ("/start", 0) => Ok(HttpResponse::new(200, "OK", "initial").with_header("cache-control", "max-age=0").with_header("etag", "\"s1\"")),
    ("/start", 1) => Ok(HttpResponse::empty(302, "Found").with_header("location", "http://r304.test/bogus-304")),
    ("/bogus-304", _) => Ok(HttpResponse::empty(304, "Not Modified")),
    _ => Ok(HttpResponse::new(200, "OK", "ok")),
  });
  assert_eq!(http2.get("http://r304.test/start").send().await.unwrap().text().await.unwrap(), "initial");
  let err = http2.get("http://r304.test/start").send().await.unwrap_err();
  assert_eq!(err.code(), Some(HttpErrorCode::ProtocolError), "unexpected 304 after redirect must return ProtocolError");
  assert!(store2.is_empty(), "stale entry must be evicted after unexpected redirected 304");
  ctx2.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn cache_malformed_max_stale_is_ignored() {
  // Policy-level check per RFC 9111 §5.2.1.2.
  assert_eq!(parse_cache_control(&HttpHeaders::new().with("cache-control", "max-stale=abc")).max_stale, None);
  assert_eq!(parse_cache_control(&HttpHeaders::new().with("cache-control", "max-stale=-5")).max_stale, None);
  assert_eq!(parse_cache_control(&HttpHeaders::new().with("cache-control", "max-stale=")).max_stale, None);
  assert_eq!(parse_cache_control(&HttpHeaders::new().with("cache-control", "max-stale")).max_stale, Some(None));
  assert_eq!(parse_cache_control(&HttpHeaders::new().with("cache-control", "max-stale=60")).max_stale, Some(Some(60)));

  // End-to-end check: malformed max-stale must NOT serve a stale entry.
  let (ctx, http, calls, _) =
    mock_http(HttpConfig::new().cache(CacheConfig::new()), |_url, _init, n| Ok(HttpResponse::new(200, "OK", format!("body-{n}")).with_header("cache-control", "max-age=0").with_header("age", "10")));
  assert_eq!(http.get("http://stale.test/item").send().await.unwrap().text().await.unwrap(), "body-0");
  assert_eq!(calls.load(Ordering::SeqCst), 1);

  // Malformed max-stale=abc must be ignored -> stale entry cannot be served -> hits origin.
  assert_eq!(http.get("http://stale.test/item").header("cache-control", "max-stale=abc").send().await.unwrap().text().await.unwrap(), "body-1");
  assert_eq!(calls.load(Ordering::SeqCst), 2, "malformed max-stale=abc must not grant unbounded staleness");

  // Bare max-stale (no value) still grants unbounded staleness -> serves cached body-1 without hitting origin.
  assert_eq!(http.get("http://stale.test/item").header("cache-control", "max-stale").send().await.unwrap().text().await.unwrap(), "body-1");
  assert_eq!(calls.load(Ordering::SeqCst), 2, "bare max-stale must serve stale entry");

  // Valid numeric max-stale=60 serves stale entry (age 10 <= 60).
  assert_eq!(http.get("http://stale.test/item").header("cache-control", "max-stale=60").send().await.unwrap().text().await.unwrap(), "body-1");
  assert_eq!(calls.load(Ordering::SeqCst), 2, "valid max-stale=60 must serve stale entry");

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn cache_max_stale_never_overrides_request_max_age_or_min_fresh() {
  // Stored response: freshness_lifetime=100, initial_age=50 (50s fresh remaining).
  let (ctx, http, calls, _) =
    mock_http(HttpConfig::new().cache(CacheConfig::new()), |_url, _init, n| Ok(HttpResponse::new(200, "OK", format!("v-{n}")).with_header("cache-control", "max-age=100").with_header("age", "50")));
  assert_eq!(http.get("http://freshness.test/doc").send().await.unwrap().text().await.unwrap(), "v-0");
  assert_eq!(calls.load(Ordering::SeqCst), 1);

  // Baseline fresh hit without restrictive request directives.
  assert_eq!(http.get("http://freshness.test/doc").send().await.unwrap().text().await.unwrap(), "v-0");
  assert_eq!(calls.load(Ordering::SeqCst), 1);

  // Request max-age=10 is violated (age=50 >= 10): bare max-stale and numeric max-stale MUST NOT override it.
  assert_eq!(http.get("http://freshness.test/doc").header("cache-control", "max-age=10, max-stale").send().await.unwrap().text().await.unwrap(), "v-1");
  assert_eq!(calls.load(Ordering::SeqCst), 2, "max-stale must not override request max-age");

  assert_eq!(http.get("http://freshness.test/doc").header("cache-control", "max-age=10, max-stale=300").send().await.unwrap().text().await.unwrap(), "v-2");
  assert_eq!(calls.load(Ordering::SeqCst), 3, "numeric max-stale must not override request max-age");

  assert_eq!(http.get("http://freshness.test/doc").header("cache-control", "max-age=0, max-stale").send().await.unwrap().text().await.unwrap(), "v-3");
  assert_eq!(calls.load(Ordering::SeqCst), 4, "max-stale must not override request max-age=0");

  // Request min-fresh=60 fails (remaining freshness = 100 - 50 = 50 < 60): max-stale MUST NOT override it.
  assert_eq!(http.get("http://freshness.test/doc").header("cache-control", "min-fresh=60, max-stale").send().await.unwrap().text().await.unwrap(), "v-4");
  assert_eq!(calls.load(Ordering::SeqCst), 5, "bare max-stale must not override request min-fresh");

  assert_eq!(http.get("http://freshness.test/doc").header("cache-control", "min-fresh=60, max-stale=300").send().await.unwrap().text().await.unwrap(), "v-5");
  assert_eq!(calls.load(Ordering::SeqCst), 6, "numeric max-stale must not override request min-fresh");

  // Request min-fresh=40 succeeds (remaining freshness = 50 > 40) -> cache hit.
  assert_eq!(http.get("http://freshness.test/doc").header("cache-control", "min-fresh=40").send().await.unwrap().text().await.unwrap(), "v-5");
  assert_eq!(calls.load(Ordering::SeqCst), 6);

  ctx.fiber().dispose().await.unwrap();

  // Stored stale response: freshness_lifetime=10, initial_age=20 (stale by 10s).
  let (ctx2, http2, calls2, _) =
    mock_http(HttpConfig::new().cache(CacheConfig::new()), |_url, _init, n| Ok(HttpResponse::new(200, "OK", format!("s-{n}")).with_header("cache-control", "max-age=10").with_header("age", "20")));
  assert_eq!(http2.get("http://stale-combo.test/doc").send().await.unwrap().text().await.unwrap(), "s-0");
  assert_eq!(calls2.load(Ordering::SeqCst), 1);

  // max-age=60 (age 20 < 60) + max-stale=15 (staleness 10 <= 15) -> cache hit.
  assert_eq!(http2.get("http://stale-combo.test/doc").header("cache-control", "max-age=60, max-stale=15").send().await.unwrap().text().await.unwrap(), "s-0");
  assert_eq!(calls2.load(Ordering::SeqCst), 1, "stale entry within both max-age and max-stale must hit cache");

  // max-age=15 (age 20 >= 15) + max-stale=100 -> violates max-age, must hit origin.
  assert_eq!(http2.get("http://stale-combo.test/doc").header("cache-control", "max-age=15, max-stale=100").send().await.unwrap().text().await.unwrap(), "s-1");
  assert_eq!(calls2.load(Ordering::SeqCst), 2, "stale entry violating request max-age must not hit cache even with large max-stale");

  // Already-stale entry with min-fresh=0 + max-stale -> fails min-fresh, must hit origin.
  assert_eq!(http2.get("http://stale-combo.test/doc").header("cache-control", "min-fresh=0, max-stale").send().await.unwrap().text().await.unwrap(), "s-2");
  assert_eq!(calls2.load(Ordering::SeqCst), 3, "stale entry must not satisfy min-fresh=0 even with max-stale");

  ctx2.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn cache_hits_and_304_revalidations_enforce_caller_max_body_bytes() {
  let payload = "0123456789abcdefghijklmnopqrstuvwxyz"; // 36 bytes
  let (ctx, http, calls, _) = mock_http(HttpConfig::new().cache(CacheConfig::new()), move |_url, _init, n| match n {
    0 => Ok(HttpResponse::new(200, "OK", payload).with_header("cache-control", "max-age=300")),
    1 => Ok(HttpResponse::new(200, "OK", payload).with_header("cache-control", "max-age=0").with_header("etag", "\"v1\"")),
    2 => Ok(HttpResponse::empty(304, "Not Modified").with_header("cache-control", "max-age=300")),
    _ => panic!("unexpected call {n}"),
  });

  // Populate fresh cache entry with large limit.
  assert_eq!(http.get("http://limit.test/fresh").max_body_bytes(1024).send().await.unwrap().text().await.unwrap(), payload);
  assert_eq!(calls.load(Ordering::SeqCst), 1);

  // Cache hit with smaller max_body_bytes MUST reject with ResponseBodyTooLarge.
  let hit_err = http.get("http://limit.test/fresh").max_body_bytes(10).send().await.unwrap().bytes().await.unwrap_err();
  assert_eq!(hit_err.code(), Some(HttpErrorCode::ResponseBodyTooLarge));
  assert_eq!(calls.load(Ordering::SeqCst), 1);

  // Cache hit with sufficient max_body_bytes succeeds.
  assert_eq!(http.get("http://limit.test/fresh").max_body_bytes(64).send().await.unwrap().text().await.unwrap(), payload);
  assert_eq!(calls.load(Ordering::SeqCst), 1);

  // Populate stale entry, then revalidate via 304 with smaller max_body_bytes -> MUST reject.
  assert_eq!(http.get("http://limit.test/stale").max_body_bytes(1024).send().await.unwrap().text().await.unwrap(), payload);
  assert_eq!(calls.load(Ordering::SeqCst), 2);

  let reval_err = http.get("http://limit.test/stale").max_body_bytes(10).send().await.unwrap().bytes().await.unwrap_err();
  assert_eq!(reval_err.code(), Some(HttpErrorCode::ResponseBodyTooLarge));
  assert_eq!(calls.load(Ordering::SeqCst), 3);

  // Subsequent hit with larger max_body_bytes still succeeds from the refreshed cache entry.
  assert_eq!(http.get("http://limit.test/stale").max_body_bytes(64).send().await.unwrap().text().await.unwrap(), payload);
  assert_eq!(calls.load(Ordering::SeqCst), 3);

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
#[tokio::test]
async fn cache_hits_and_304_revalidations_enforce_auto_decompress_and_decompressed_max_body() {
  use cordis_http::{CompressionEncoding, codec};

  let plain = b"hello-cordis-shared-cache-compression-payload-0123456789";
  let gz = Bytes::from(codec::compress_bytes(CompressionEncoding::Gzip, plain).unwrap());
  let gz_fresh = gz.clone();
  let gz_stale = gz.clone();

  let (ctx, http, calls, _) = mock_http(HttpConfig::new().cache(CacheConfig::new()), move |url, init, n| match (url.path(), n) {
    ("/fresh", 0) => Ok(HttpResponse::new(200, "OK", gz_fresh.clone()).with_header("content-encoding", "gzip").with_header("cache-control", "max-age=300")),
    ("/stale", 1) => Ok(HttpResponse::new(200, "OK", gz_stale.clone()).with_header("content-encoding", "gzip").with_header("cache-control", "max-age=0").with_header("etag", "\"gz-1\"")),
    ("/stale", 2) => {
      assert_eq!(init.headers.get("if-none-match"), Some("\"gz-1\""));
      Ok(HttpResponse::empty(304, "Not Modified").with_header("cache-control", "max-age=300"))
    }
    ("/head", 3) => Ok(HttpResponse::empty(200, "OK").with_header("content-encoding", "gzip").with_header("content-length", gz_fresh.len().to_string()).with_header("cache-control", "max-age=300")),
    (p, k) => panic!("unexpected call {k} for {p}"),
  });

  // 1. Caller with auto_decompress=false stores compressed bytes + Content-Encoding: gzip.
  let raw_miss = http.get("http://comp.test/fresh").auto_decompress(false).send().await.unwrap();
  assert_eq!(raw_miss.headers.get("content-encoding"), Some("gzip"));
  assert_eq!(raw_miss.bytes().await.unwrap(), gz);
  assert_eq!(calls.load(Ordering::SeqCst), 1);

  // 2. Caller with auto_decompress=true hits cache -> MUST receive decompressed payload and stripped Content-Encoding.
  let dec_hit = http.get("http://comp.test/fresh").auto_decompress(true).send().await.unwrap();
  assert!(dec_hit.headers.get("content-encoding").is_none());
  assert_eq!(dec_hit.bytes().await.unwrap().as_ref(), plain);
  assert_eq!(calls.load(Ordering::SeqCst), 1);

  // 3. Caller with auto_decompress=false still receives untouched compressed bytes from cache.
  let raw_hit = http.get("http://comp.test/fresh").auto_decompress(false).send().await.unwrap();
  assert_eq!(raw_hit.headers.get("content-encoding"), Some("gzip"));
  assert_eq!(raw_hit.bytes().await.unwrap(), gz);
  assert_eq!(calls.load(Ordering::SeqCst), 1);

  // 4. Caller with auto_decompress=true + tight max_body_bytes rejects decompressed overflow on cache hit.
  let over_hit = http.get("http://comp.test/fresh").auto_decompress(true).max_body_bytes(16).send().await.unwrap().bytes().await.unwrap_err();
  assert_eq!(over_hit.code(), Some(HttpErrorCode::ResponseBodyTooLarge));
  assert_eq!(calls.load(Ordering::SeqCst), 1);

  // 5. Stale compressed entry stored by auto_decompress=false, then revalidated (304) by auto_decompress=true.
  let stale_raw = http.get("http://comp.test/stale").auto_decompress(false).send().await.unwrap();
  assert_eq!(stale_raw.bytes().await.unwrap(), gz);
  assert_eq!(calls.load(Ordering::SeqCst), 2);

  let reval_dec = http.get("http://comp.test/stale").auto_decompress(true).send().await.unwrap();
  assert!(reval_dec.headers.get("content-encoding").is_none());
  assert_eq!(reval_dec.bytes().await.unwrap().as_ref(), plain);
  assert_eq!(calls.load(Ordering::SeqCst), 3);

  // Subsequent auto_decompress=false hit after 304 still gets the compressed stored entry.
  let after_reval_raw = http.get("http://comp.test/stale").auto_decompress(false).send().await.unwrap();
  assert_eq!(after_reval_raw.headers.get("content-encoding"), Some("gzip"));
  assert_eq!(after_reval_raw.bytes().await.unwrap(), gz);
  assert_eq!(calls.load(Ordering::SeqCst), 3);

  // 6. HEAD cache hit with Content-Encoding: gzip must not fail decompression and preserves header.
  let head1 = http.head("http://comp.test/head").send().await.unwrap();
  assert_eq!(head1.headers.get("content-encoding"), Some("gzip"));
  assert!(head1.bytes().await.unwrap().is_empty());
  let head2 = http.head("http://comp.test/head").send().await.unwrap();
  assert_eq!(head2.headers.get("content-encoding"), Some("gzip"));
  assert!(head2.bytes().await.unwrap().is_empty());
  assert_eq!(calls.load(Ordering::SeqCst), 4);

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn vary_evolution_304_and_200_evicts_superseded_schema_and_selects_newest() {
  // 1. 304 Not Modified adding Vary: Accept-Language must evict the old unvaried slot so
  //    subsequent matching requests hit cache (0 origin calls) and non-matching requests miss.
  let (ctx, http, calls, _) = mock_http(HttpConfig::new().cache(CacheConfig::new()), |_url, init, n| match n {
    0 => Ok(HttpResponse::new(200, "OK", "body-en").with_header("cache-control", "max-age=0").with_header("etag", "\"v1\"")),
    1 => {
      assert_eq!(init.headers.get("if-none-match"), Some("\"v1\""));
      Ok(HttpResponse::empty(304, "Not Modified").with_header("cache-control", "max-age=3600").with_header("vary", "Accept-Language"))
    }
    2 => {
      assert_eq!(init.headers.get("accept-language"), Some("fr"));
      Ok(HttpResponse::new(200, "OK", "body-fr").with_header("cache-control", "max-age=3600").with_header("vary", "Accept-Language"))
    }
    _ => panic!("unexpected origin call {n}"),
  });

  let r1 = http.get("http://vary-evo.test/page").header("accept-language", "en").send().await.unwrap();
  assert_eq!(r1.text().await.unwrap(), "body-en");
  assert_eq!(calls.load(Ordering::SeqCst), 1);

  let r2 = http.get("http://vary-evo.test/page").header("accept-language", "en").send().await.unwrap();
  assert_eq!(r2.status, 200);
  assert_eq!(r2.headers.get("vary"), Some("Accept-Language"));
  assert_eq!(r2.text().await.unwrap(), "body-en");
  assert_eq!(calls.load(Ordering::SeqCst), 2);

  // Matching Accept-Language: en must hit the fresh revalidated variant (0 origin calls).
  let r3 = http.get("http://vary-evo.test/page").header("accept-language", "en").send().await.unwrap();
  assert_eq!(r3.headers.get("vary"), Some("Accept-Language"));
  assert_eq!(r3.text().await.unwrap(), "body-en");
  assert_eq!(calls.load(Ordering::SeqCst), 2, "matching variant must hit cache without origin call");

  // Different Accept-Language: fr must NOT serve the old unvaried slot.
  let r4 = http.get("http://vary-evo.test/page").header("accept-language", "fr").send().await.unwrap();
  assert_eq!(r4.text().await.unwrap(), "body-fr");
  assert_eq!(calls.load(Ordering::SeqCst), 3);

  // Both en and fr variants share the same Vary header names and must coexist in cache.
  assert_eq!(http.get("http://vary-evo.test/page").header("accept-language", "en").send().await.unwrap().text().await.unwrap(), "body-en");
  assert_eq!(http.get("http://vary-evo.test/page").header("accept-language", "fr").send().await.unwrap().text().await.unwrap(), "body-fr");
  assert_eq!(calls.load(Ordering::SeqCst), 3);
  ctx.fiber().dispose().await.unwrap();

  // 2. 200 OK tightening Vary (unvaried -> Vary: Accept-Language -> Vary: Accept-Language, Accept)
  //    must evict superseded schemas while keeping same-schema variants isolated.
  let (ctx2, http2, calls2, _) = mock_http(HttpConfig::new().cache(CacheConfig::new()), |_url, init, n| match n {
    0 => Ok(HttpResponse::new(200, "OK", "unvaried-0").with_header("cache-control", "max-age=0")),
    1 => Ok(HttpResponse::new(200, "OK", "lang-en-1").with_header("cache-control", "max-age=3600").with_header("vary", "Accept-Language")),
    2 => Ok(HttpResponse::new(200, "OK", "lang-fr-2").with_header("cache-control", "max-age=3600").with_header("vary", "Accept-Language")),
    3 => Ok(
      HttpResponse::new(200, "OK", format!("tight:{}:{}", init.headers.get("accept-language").unwrap_or(""), init.headers.get("accept").unwrap_or("")))
        .with_header("cache-control", "max-age=3600")
        .with_header("vary", "Accept-Language, Accept"),
    ),
    4 => Ok(HttpResponse::new(200, "OK", "tight-fr-text").with_header("cache-control", "max-age=3600").with_header("vary", "Accept-Language, Accept")),
    _ => panic!("unexpected origin call {n}"),
  });

  assert_eq!(http2.get("http://vary-tight.test/doc").header("accept-language", "en").send().await.unwrap().text().await.unwrap(), "unvaried-0");
  assert_eq!(http2.get("http://vary-tight.test/doc").header("accept-language", "en").send().await.unwrap().text().await.unwrap(), "lang-en-1");
  assert_eq!(http2.get("http://vary-tight.test/doc").header("accept-language", "en").send().await.unwrap().text().await.unwrap(), "lang-en-1");
  assert_eq!(calls2.load(Ordering::SeqCst), 2);
  // Different Accept-Language must miss (old unvaried slot was evicted).
  assert_eq!(http2.get("http://vary-tight.test/doc").header("accept-language", "fr").send().await.unwrap().text().await.unwrap(), "lang-fr-2");
  assert_eq!(calls2.load(Ordering::SeqCst), 3);
  // Reload tightens Vary to Accept-Language, Accept -> evicts prior Accept-Language-only slots.
  assert_eq!(
    http2.get("http://vary-tight.test/doc").header("accept-language", "en").header("accept", "application/json").cache_mode(CacheMode::Reload).send().await.unwrap().text().await.unwrap(),
    "tight:en:application/json"
  );
  assert_eq!(calls2.load(Ordering::SeqCst), 4);
  assert_eq!(http2.get("http://vary-tight.test/doc").header("accept-language", "en").header("accept", "application/json").send().await.unwrap().text().await.unwrap(), "tight:en:application/json");
  assert_eq!(calls2.load(Ordering::SeqCst), 4);
  // Previously cached Accept-Language: fr slot was evicted by the stricter Vary schema.
  assert_eq!(http2.get("http://vary-tight.test/doc").header("accept-language", "fr").header("accept", "text/plain").send().await.unwrap().text().await.unwrap(), "tight-fr-text");
  assert_eq!(calls2.load(Ordering::SeqCst), 5);
  ctx2.fiber().dispose().await.unwrap();

  // 3. Direct MemoryCacheStore invariants: byte/len accounting on schema eviction,
  //    in-place update recency, method isolation, and Vary: * cleanup.
  let store = MemoryCacheStore::new();
  let mk = |body: &'static [u8], vary: Vec<(String, String)>| CachedResponse {
    status: 200,
    status_text: "OK".into(),
    headers: HttpHeaders::new().with("cache-control", "max-age=300"),
    body: Bytes::from_static(body),
    url: "http://store-vary.test/r".into(),
    vary,
    credential_fingerprint: None,
    request_time: 100,
    response_time: 100,
    initial_age: 0,
    freshness_lifetime: 300,
  };
  let e_unvaried = mk(b"old-unvaried", vec![]);
  let e_head = mk(b"", vec![]);
  let e_en = mk(b"v-en", vec![("accept-language".into(), "en".into())]);
  let e_fr = mk(b"v-fr", vec![("accept-language".into(), "fr".into())]);
  let e_en_v2 = mk(b"v-en-2", vec![("accept-language".into(), "en".into())]);

  store.put("GET", "http://store-vary.test/r", e_unvaried).await;
  store.put("HEAD", "http://store-vary.test/r", e_head.clone()).await;
  assert_eq!(store.len(), 2);

  // Inserting GET with Vary: Accept-Language evicts GET unvaried but keeps HEAD intact.
  store.put("GET", "http://store-vary.test/r", e_en).await;
  assert_eq!(store.len(), 2);
  assert_eq!(store.total_bytes(), e_head.estimated_bytes() + mk(b"v-en", vec![("accept-language".into(), "en".into())]).estimated_bytes());
  assert!(store.get("GET", "http://store-vary.test/r", &HttpHeaders::new().with("accept-language", "de")).await.is_none());
  assert!(store.get("HEAD", "http://store-vary.test/r", &HttpHeaders::new()).await.is_some());

  // Coexistence of en & fr, plus in-place update of en.
  store.put("GET", "http://store-vary.test/r", e_fr.clone()).await;
  store.put("GET", "http://store-vary.test/r", e_en_v2.clone()).await;
  assert_eq!(store.len(), 3);
  assert_eq!(store.get("GET", "http://store-vary.test/r", &HttpHeaders::new().with("accept-language", "en")).await.unwrap().body.as_ref(), b"v-en-2");
  assert_eq!(store.get("GET", "http://store-vary.test/r", &HttpHeaders::new().with("accept-language", "fr")).await.unwrap().body.as_ref(), b"v-fr");

  // Vary: * evicts all GET variants and leaves HEAD intact; Vary: * on HEAD cleans up url_index completely.
  store.put("GET", "http://store-vary.test/r", mk(b"wild", vec![("*".into(), String::new())])).await;
  assert_eq!(store.len(), 1);
  assert_eq!(store.total_bytes(), e_head.estimated_bytes());
  store.put("HEAD", "http://store-vary.test/r", mk(b"", vec![("*".into(), String::new())])).await;
  assert_eq!(store.len(), 0);
  assert_eq!(store.total_bytes(), 0);
}

#[tokio::test]
async fn cache_304_adding_vary_does_not_shadow_with_old_unvaried_slot() {
  let store = MemoryCacheStore::new();
  let (ctx, http, calls, _) = mock_http(HttpConfig::new().cache(CacheConfig::new()).cache_store(Arc::new(store.clone())), |_url, init, n| match n {
    0 => Ok(HttpResponse::new(200, "OK", "hello-en").with_header("cache-control", "max-age=0").with_header("etag", "\"v1\"")),
    1 => {
      assert_eq!(init.headers.get("if-none-match"), Some("\"v1\""));
      Ok(HttpResponse::empty(304, "Not Modified").with_header("cache-control", "max-age=3600").with_header("vary", "Accept-Language"))
    }
    2 => {
      let lang = init.headers.get("accept-language").unwrap_or("none");
      Ok(HttpResponse::new(200, "OK", format!("hello-{lang}")).with_header("cache-control", "max-age=3600").with_header("vary", "Accept-Language"))
    }
    _ => panic!("unexpected origin call {n}"),
  });

  // 1. Initial unvaried stale response stored with vary=[].
  let r1 = http.get("http://vary-evolve.test/page").header("accept-language", "en").send().await.unwrap();
  assert_eq!(r1.text().await.unwrap(), "hello-en");
  assert_eq!(calls.load(Ordering::SeqCst), 1);

  // 2. Revalidation returns 304 adding Vary: Accept-Language and max-age=3600.
  let r2 = http.get("http://vary-evolve.test/page").header("accept-language", "en").send().await.unwrap();
  assert_eq!(r2.status, 200);
  assert_eq!(r2.text().await.unwrap(), "hello-en");
  assert_eq!(calls.load(Ordering::SeqCst), 2);
  assert_eq!(store.len(), 1, "old unvaried slot must be evicted when Vary schema changes");

  // 3. Next matching request (Accept-Language: en) must hit the fresh revalidated entry (0 origin calls).
  let r3 = http.get("http://vary-evolve.test/page").header("accept-language", "en").send().await.unwrap();
  assert_eq!(r3.status, 200);
  assert_eq!(r3.text().await.unwrap(), "hello-en");
  assert_eq!(calls.load(Ordering::SeqCst), 2, "matching Accept-Language: en must hit fresh entry without origin call");

  // 4. Different Accept-Language must NOT serve the old unvaried slot; it must miss and fetch fr variant.
  let r4 = http.get("http://vary-evolve.test/page").header("accept-language", "fr").send().await.unwrap();
  assert_eq!(r4.status, 200);
  assert_eq!(r4.text().await.unwrap(), "hello-fr");
  assert_eq!(calls.load(Ordering::SeqCst), 3, "different Accept-Language must miss cache");
  assert_eq!(store.len(), 2, "distinct variants sharing the same Vary header names must coexist");

  // 5. Both en and fr variants now hit cache independently with 0 additional origin calls.
  assert_eq!(http.get("http://vary-evolve.test/page").header("accept-language", "en").send().await.unwrap().text().await.unwrap(), "hello-en");
  assert_eq!(http.get("http://vary-evolve.test/page").header("accept-language", "fr").send().await.unwrap().text().await.unwrap(), "hello-fr");
  assert_eq!(calls.load(Ordering::SeqCst), 3);

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn cache_200_tightening_vary_evicts_superseded_slots_and_preserves_other_methods() {
  let store = MemoryCacheStore::new();
  let (ctx, http, calls, _) = mock_http(HttpConfig::new().cache(CacheConfig::new()).cache_store(Arc::new(store.clone())), |_url, init, n| {
    if init.method == "HEAD" {
      return Ok(HttpResponse::empty(200, "OK").with_header("cache-control", "max-age=3600").with_header("x-head", "1"));
    }
    let lang = init.headers.get("accept-language").unwrap_or("none");
    let enc = init.headers.get("x-format").unwrap_or("none");
    match n {
      0 => Ok(HttpResponse::new(200, "OK", "unvaried-v0").with_header("cache-control", "max-age=0")),
      2 => Ok(HttpResponse::new(200, "OK", format!("lang-{lang}-v1")).with_header("cache-control", "max-age=0").with_header("vary", "Accept-Language")),
      3 => Ok(HttpResponse::new(200, "OK", format!("lang-{lang}-fmt-{enc}-v2")).with_header("cache-control", "max-age=3600").with_header("vary", "Accept-Language, X-Format")),
      4 => Ok(HttpResponse::new(200, "OK", format!("lang-{lang}-fmt-{enc}-v3")).with_header("cache-control", "max-age=3600").with_header("vary", "Accept-Language, X-Format")),
      _ => panic!("unexpected origin call {n}"),
    }
  });

  // Store initial unvaried GET (stale) and unvaried HEAD (fresh).
  assert_eq!(http.get("http://tighten.test/item").header("accept-language", "en").send().await.unwrap().text().await.unwrap(), "unvaried-v0");
  assert_eq!(http.head("http://tighten.test/item").send().await.unwrap().headers.get("x-head"), Some("1"));
  assert_eq!(calls.load(Ordering::SeqCst), 2);
  assert_eq!(store.len(), 2);

  // 200 OK tightens GET from vary=[] to Vary: Accept-Language -> evicts old GET slot, keeps HEAD slot.
  assert_eq!(http.get("http://tighten.test/item").header("accept-language", "en").send().await.unwrap().text().await.unwrap(), "lang-en-v1");
  assert_eq!(calls.load(Ordering::SeqCst), 3);
  assert_eq!(store.len(), 2);

  // 200 OK tightens GET further to Vary: Accept-Language, X-Format -> evicts Vary: Accept-Language slot.
  assert_eq!(http.get("http://tighten.test/item").header("accept-language", "en").header("x-format", "json").send().await.unwrap().text().await.unwrap(), "lang-en-fmt-json-v2");
  assert_eq!(calls.load(Ordering::SeqCst), 4);
  assert_eq!(store.len(), 2, "only newest GET schema slot and HEAD slot should remain");

  // Matching GET hits cache (0 origin calls).
  assert_eq!(http.get("http://tighten.test/item").header("accept-language", "en").header("x-format", "json").send().await.unwrap().text().await.unwrap(), "lang-en-fmt-json-v2");
  assert_eq!(calls.load(Ordering::SeqCst), 4);

  // Mismatched X-Format must miss cache (old Accept-Language-only slot was evicted).
  assert_eq!(http.get("http://tighten.test/item").header("accept-language", "en").header("x-format", "xml").send().await.unwrap().text().await.unwrap(), "lang-en-fmt-xml-v3");
  assert_eq!(calls.load(Ordering::SeqCst), 5);
  assert_eq!(store.len(), 3, "both GET variants under new Vary schema plus HEAD slot");

  // HEAD entry is still cached and unaffected by GET Vary updates.
  assert_eq!(http.head("http://tighten.test/item").send().await.unwrap().headers.get("x-head"), Some("1"));
  assert_eq!(calls.load(Ordering::SeqCst), 5);

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn cache_304_adding_vary_wildcard_evicts_prior_entry() {
  let store = MemoryCacheStore::new();
  let (ctx, http, calls, _) = mock_http(HttpConfig::new().cache(CacheConfig::new()).cache_store(Arc::new(store.clone())), |_url, _init, n| match n {
    0 => Ok(HttpResponse::new(200, "OK", "v1").with_header("cache-control", "max-age=0").with_header("etag", "\"w1\"")),
    1 => Ok(HttpResponse::empty(304, "Not Modified").with_header("cache-control", "max-age=3600").with_header("vary", "*")),
    2 => Ok(HttpResponse::new(200, "OK", "v2").with_header("cache-control", "max-age=3600")),
    _ => panic!("unexpected origin call {n}"),
  });

  assert_eq!(http.get("http://wild304.test/doc").send().await.unwrap().text().await.unwrap(), "v1");
  assert_eq!(store.len(), 1);

  assert_eq!(http.get("http://wild304.test/doc").send().await.unwrap().text().await.unwrap(), "v1");
  assert!(store.is_empty(), "304 adding Vary: * must evict prior cached entry");

  assert_eq!(http.get("http://wild304.test/doc").send().await.unwrap().text().await.unwrap(), "v2");
  assert_eq!(calls.load(Ordering::SeqCst), 3);

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn shared_cache_default_and_credential_fingerprint_isolation() {
  assert!(CacheConfig::default().effective_shared(), "CacheConfig must default to shared=true");

  // 1. Default shared cache rejects private responses, rejects Cookie without public/s-maxage,
  //    and isolates explicitly cacheable Authorization & Cookie entries without Vary.
  let store = MemoryCacheStore::new();
  let (ctx, http, calls, _) = mock_http(HttpConfig::new().cache(CacheConfig::new()).cache_store(Arc::new(store.clone())), |url, init, n| {
    let auth = init.headers.get("authorization").unwrap_or("none");
    let cookie = init.headers.get("cookie").unwrap_or("none");
    match url.path() {
      "/private" => Ok(HttpResponse::new(200, "OK", format!("priv:{auth}:{n}")).with_header("cache-control", "private, max-age=300")),
      "/cookie-plain" => Ok(HttpResponse::new(200, "OK", format!("cp:{cookie}:{n}")).with_header("cache-control", "max-age=300")),
      "/cookie-public" => Ok(HttpResponse::new(200, "OK", format!("cpub:{cookie}:{n}")).with_header("cache-control", "public, max-age=300")),
      "/auth-public" => Ok(HttpResponse::new(200, "OK", format!("apub:{auth}:{n}")).with_header("cache-control", "public, max-age=300")),
      "/auth-stale" => {
        let inm = init.headers.get("if-none-match").unwrap_or("none");
        Ok(HttpResponse::new(200, "OK", format!("stale:{auth}:{inm}:{n}")).with_header("cache-control", "public, max-age=0").with_header("etag", format!("\"{auth}\"")))
      }
      _ => panic!("unexpected path {}", url.path()),
    }
  });

  // Cache-Control: private is never stored under default shared cache.
  assert_eq!(http.get("http://cred.test/private").bearer_auth("secret-a").send().await.unwrap().text().await.unwrap(), "priv:Bearer secret-a:0");
  assert_eq!(http.get("http://cred.test/private").bearer_auth("secret-a").send().await.unwrap().text().await.unwrap(), "priv:Bearer secret-a:1");
  assert_eq!(http.get("http://cred.test/private").send().await.unwrap().text().await.unwrap(), "priv:none:2");

  // Cookie request without explicit public or s-maxage is not stored in shared mode.
  assert_eq!(http.get("http://cred.test/cookie-plain").header("cookie", "sid=a").send().await.unwrap().text().await.unwrap(), "cp:sid=a:3");
  assert_eq!(http.get("http://cred.test/cookie-plain").header("cookie", "sid=a").send().await.unwrap().text().await.unwrap(), "cp:sid=a:4");

  // Cookie request WITH public is cached and isolated across different cookies and unauthenticated callers.
  assert_eq!(http.get("http://cred.test/cookie-public").header("cookie", "sid=a").send().await.unwrap().text().await.unwrap(), "cpub:sid=a:5");
  assert_eq!(http.get("http://cred.test/cookie-public").header("cookie", "sid=b").send().await.unwrap().text().await.unwrap(), "cpub:sid=b:6");
  assert_eq!(http.get("http://cred.test/cookie-public").send().await.unwrap().text().await.unwrap(), "cpub:none:7");
  let before_hits = calls.load(Ordering::SeqCst);
  assert_eq!(http.get("http://cred.test/cookie-public").header("cookie", "sid=a").send().await.unwrap().text().await.unwrap(), "cpub:sid=a:5");
  assert_eq!(http.get("http://cred.test/cookie-public").header("cookie", "sid=b").send().await.unwrap().text().await.unwrap(), "cpub:sid=b:6");
  assert_eq!(http.get("http://cred.test/cookie-public").send().await.unwrap().text().await.unwrap(), "cpub:none:7");
  assert_eq!(calls.load(Ordering::SeqCst), before_hits, "each credential bucket must hit independently");

  // Authorization request WITH public is isolated across tokens and unauthenticated callers even without Vary.
  let c0 = calls.load(Ordering::SeqCst);
  assert_eq!(http.get("http://cred.test/auth-public").bearer_auth("tok-a").send().await.unwrap().text().await.unwrap(), format!("apub:Bearer tok-a:{c0}"));
  assert_eq!(http.get("http://cred.test/auth-public").bearer_auth("tok-b").send().await.unwrap().text().await.unwrap(), format!("apub:Bearer tok-b:{}", c0 + 1));
  assert_eq!(http.get("http://cred.test/auth-public").send().await.unwrap().text().await.unwrap(), format!("apub:none:{}", c0 + 2));
  assert_eq!(http.get("http://cred.test/auth-public").bearer_auth("tok-a").send().await.unwrap().text().await.unwrap(), format!("apub:Bearer tok-a:{c0}"));
  assert_eq!(calls.load(Ordering::SeqCst), c0 + 3);

  // Stale revalidation must NOT attach another caller's ETag across different credentials.
  let s0 = calls.load(Ordering::SeqCst);
  assert_eq!(http.get("http://cred.test/auth-stale").bearer_auth("tok-a").send().await.unwrap().text().await.unwrap(), format!("stale:Bearer tok-a:none:{s0}"));
  assert_eq!(http.get("http://cred.test/auth-stale").bearer_auth("tok-b").send().await.unwrap().text().await.unwrap(), format!("stale:Bearer tok-b:none:{}", s0 + 1));
  assert_eq!(http.get("http://cred.test/auth-stale").bearer_auth("tok-a").send().await.unwrap().text().await.unwrap(), format!("stale:Bearer tok-a:\"Bearer tok-a\":{}", s0 + 2));
  ctx.fiber().dispose().await.unwrap();

  // 2. Private opt-in (shared=false) caches private responses while still isolating credentials
  //    and storing ONLY the 32-byte fingerprint (never plaintext secrets).
  let priv_store = MemoryCacheStore::new();
  let (ctx2, http2, calls2, _) = mock_http(HttpConfig::new().cache(CacheConfig::new().shared(false)).cache_store(Arc::new(priv_store.clone())), |_url, init, n| {
    let auth = init.headers.get("authorization").unwrap_or("none");
    Ok(HttpResponse::new(200, "OK", format!("p:{auth}:{n}")).with_header("cache-control", "private, max-age=300"))
  });
  let secret = "SuperSecretTokenValue999";
  assert_eq!(http2.get("http://priv.test/me").bearer_auth(secret).send().await.unwrap().text().await.unwrap(), format!("p:Bearer {secret}:0"));
  assert_eq!(http2.get("http://priv.test/me").bearer_auth(secret).send().await.unwrap().text().await.unwrap(), format!("p:Bearer {secret}:0"));
  assert_eq!(calls2.load(Ordering::SeqCst), 1);

  // Unauthenticated and other-token callers must miss.
  assert_eq!(http2.get("http://priv.test/me").send().await.unwrap().text().await.unwrap(), "p:none:1");
  assert_eq!(http2.get("http://priv.test/me").bearer_auth("other-tok").send().await.unwrap().text().await.unwrap(), "p:Bearer other-tok:2");
  assert_eq!(calls2.load(Ordering::SeqCst), 3);

  // Stored entry contains only fingerprint, never plaintext credential in metadata/vary.
  let entry = priv_store.get("GET", "http://priv.test/me", &HttpHeaders::new().with("authorization", format!("Bearer {secret}"))).await.expect("authenticated entry stored");
  assert!(entry.credential_fingerprint.is_some());
  assert!(entry.vary.is_empty());
  let headers_debug = format!("{:?}", entry.headers);
  assert!(!headers_debug.contains(secret));
  ctx2.fiber().dispose().await.unwrap();
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
#[tokio::test]
async fn wire_cached_gzip_served_raw_to_no_decompress_and_enforces_ratio_and_wire_size() {
  use cordis_http::{CompressionEncoding, codec};

  let plain = vec![b'A'; 128 * 1024];
  let gz = Bytes::from(codec::compress_bytes(CompressionEncoding::Gzip, &plain).unwrap());
  assert!(gz.len() < 512, "compressed wire payload must be much smaller than expanded body");
  let gz_len_str = gz.len().to_string();

  // max_entry_bytes=512 is larger than compressed wire size (<512) but much smaller than expanded 128 KiB.
  let store = MemoryCacheStore::with_limits(16, 4096, 512);
  let gz_buf = gz.clone();
  let gz_stream = gz.clone();
  let gz_len_clone = gz_len_str.clone();
  let (ctx, http, calls, _) = mock_http(HttpConfig::new().cache(CacheConfig::new().max_entry_bytes(512)).cache_store(Arc::new(store.clone())), move |url, _init, _n| {
    if url.path() == "/stream" {
      let mid = gz_stream.len() / 2;
      let s = stream::iter([Ok(gz_stream.slice(..mid)), Ok(gz_stream.slice(mid..))]);
      return Ok(HttpResponse::streaming(200, "OK", s).with_header("content-encoding", "gzip").with_header("content-length", gz_len_clone.clone()).with_header("cache-control", "max-age=300"));
    }
    Ok(HttpResponse::new(200, "OK", gz_buf.clone()).with_header("content-encoding", "gzip").with_header("content-length", gz_len_clone.clone()).with_header("cache-control", "max-age=300"))
  });

  // 1. First caller with auto_decompress=true gets decompressed body; cache stores wire gzip bytes (<512B).
  let r1 = http.get("http://wire.test/doc").auto_decompress(true).max_decompression_ratio(0).send().await.unwrap();
  assert!(r1.headers.get("content-encoding").is_none());
  assert_eq!(r1.bytes().await.unwrap().as_ref(), plain.as_slice());
  assert_eq!(calls.load(Ordering::SeqCst), 1);
  assert_eq!(store.len(), 1, "compressed wire entry (<512B) must be cached even though expanded body is 128 KiB");

  // 2. Second caller with auto_decompress=false hits cache and receives raw gzip wire bytes + intact headers.
  let r2 = http.get("http://wire.test/doc").auto_decompress(false).send().await.unwrap();
  assert_eq!(r2.headers.get("content-encoding"), Some("gzip"));
  assert_eq!(r2.headers.get("content-length"), Some(gz_len_str.as_str()));
  assert_eq!(r2.bytes().await.unwrap(), gz);
  assert_eq!(calls.load(Ordering::SeqCst), 1);

  // 3. Third caller with stricter max_decompression_ratio hits cache and is rejected with DecodeError.
  let ratio_err = http.get("http://wire.test/doc").auto_decompress(true).max_decompression_ratio(5).send().await.unwrap().bytes().await.unwrap_err();
  assert_eq!(ratio_err.code(), Some(HttpErrorCode::DecodeError));
  assert_eq!(calls.load(Ordering::SeqCst), 1);

  // 4. Streaming compressed response cached by auto_decompress=true caller also stores wire bytes for auto_decompress=false caller.
  let rs1 = http.get("http://wire.test/stream").auto_decompress(true).max_decompression_ratio(0).send().await.unwrap();
  assert!(rs1.headers.get("content-encoding").is_none());
  assert_eq!(rs1.bytes().await.unwrap().as_ref(), plain.as_slice());
  assert_eq!(calls.load(Ordering::SeqCst), 2);

  let rs2 = http.get("http://wire.test/stream").auto_decompress(false).send().await.unwrap();
  assert_eq!(rs2.headers.get("content-encoding"), Some("gzip"));
  assert_eq!(rs2.headers.get("content-length"), Some(gz_len_str.as_str()));
  assert_eq!(rs2.bytes().await.unwrap(), gz);
  assert_eq!(calls.load(Ordering::SeqCst), 2);

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn unsafe_responses_invalidate_same_origin_location_and_content_location() {
  let (ctx, http, calls, _) = mock_http(HttpConfig::new().cache(CacheConfig::new()), |url, init, n| match (init.method.as_ref(), url.path()) {
    ("POST", "/items") => {
      let mut h = HttpHeaders::new();
      h.append_str("location", "/items/1");
      h.append_str("content-location", "http://invloc.test/items/2#frag");
      h.append_str("location", "http://other.test/items/1");
      h.append_str("location", "http://invloc.test:8080/items/1");
      h.append_str("location", "javascript:alert(1)");
      h.append_str("content-location", ":::malformed");
      Ok(HttpResponse::new(201, "Created", "created").with_headers(h))
    }
    ("PUT", "/items/put") => Ok(HttpResponse::new(200, "OK", "updated").with_header("location", "/items/3").with_header("content-location", "/items/3")),
    ("DELETE", "/items/del") => Ok(HttpResponse::new(204, "No Content", "").with_header("content-location", "http://INVLOC.TEST:80/items/4")),
    ("PATCH", "/items/patch") => Ok(HttpResponse::new(200, "OK", "patched").with_header("location", "/items/5")),
    ("POST", "/items/fail") => Ok(HttpResponse::new(500, "Internal Server Error", "err").with_header("location", "/items/keep")),
    ("POST", "/submit-303") => Ok(HttpResponse::empty(303, "See Other").with_header("location", "http://invloc.test/after-303")),
    ("GET", "/after-303") => Ok(HttpResponse::new(200, "OK", "after-303").with_header("content-location", "/items/keep").with_header("cache-control", "no-store")),
    _ => Ok(HttpResponse::new(200, "OK", format!("{}:{n}", url.as_str())).with_header("cache-control", "max-age=300")),
  });

  // Prime cache entries across same-origin, cross-origin, and different-port targets.
  for u in [
    "http://invloc.test/items", "http://invloc.test/items/1", "http://invloc.test/items/2", "http://invloc.test/items/3", "http://invloc.test/items/4", "http://invloc.test/items/5",
    "http://invloc.test/items/keep", "http://invloc.test/submit-303", "http://other.test/items/1", "http://invloc.test:8080/items/1",
  ] {
    let _ = http.get(u).send().await.unwrap().text().await.unwrap();
  }
  assert_eq!(calls.load(Ordering::SeqCst), 10);

  // POST 201 invalidates /items, /items/1 (relative Location), and /items/2 (absolute same-origin Content-Location),
  // while leaving cross-origin, different-port, and unrelated entries cached.
  assert_eq!(http.post("http://invloc.test/items").send().await.unwrap().status, 201);
  for evicted in ["http://invloc.test/items", "http://invloc.test/items/1", "http://invloc.test/items/2"] {
    let err = http.get(evicted).cache_mode(CacheMode::OnlyIfCached).send().await.unwrap_err();
    assert_eq!(err.status(), Some(504), "{evicted} must be invalidated by POST");
  }
  for kept in ["http://other.test/items/1", "http://invloc.test:8080/items/1", "http://invloc.test/items/keep"] {
    assert_eq!(http.get(kept).cache_mode(CacheMode::OnlyIfCached).send().await.unwrap().status, 200, "{kept} must not be invalidated");
  }

  // PUT, DELETE, and PATCH invalidate their same-origin Location/Content-Location targets.
  assert_eq!(http.put("http://invloc.test/items/put").send().await.unwrap().status, 200);
  assert_eq!(http.get("http://invloc.test/items/3").cache_mode(CacheMode::OnlyIfCached).send().await.unwrap_err().status(), Some(504));

  assert_eq!(http.delete("http://invloc.test/items/del").send().await.unwrap().status, 204);
  assert_eq!(http.get("http://invloc.test/items/4").cache_mode(CacheMode::OnlyIfCached).send().await.unwrap_err().status(), Some(504));

  assert_eq!(http.patch("http://invloc.test/items/patch").send().await.unwrap().status, 200);
  assert_eq!(http.get("http://invloc.test/items/5").cache_mode(CacheMode::OnlyIfCached).send().await.unwrap_err().status(), Some(504));

  // 500 error response skips invalidation.
  assert_eq!(http.post("http://invloc.test/items/fail").send().await.unwrap().status, 500);
  assert_eq!(http.get("http://invloc.test/items/keep").cache_mode(CacheMode::OnlyIfCached).send().await.unwrap().status, 200);

  // 303 redirect from POST to GET invalidates /submit-303 but does NOT treat final GET's Content-Location as unsafe.
  assert_eq!(http.post("http://invloc.test/submit-303").send().await.unwrap().text().await.unwrap(), "after-303");
  assert_eq!(http.get("http://invloc.test/submit-303").cache_mode(CacheMode::OnlyIfCached).send().await.unwrap_err().status(), Some(504));
  assert_eq!(http.get("http://invloc.test/items/keep").cache_mode(CacheMode::OnlyIfCached).send().await.unwrap().status, 200, "final GET after 303 must not invalidate Content-Location");

  ctx.fiber().dispose().await.unwrap();
}
