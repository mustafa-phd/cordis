use crate::common::{TempDirGuard, TestRequest, decompress_all, send, start_server};

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use cordis_core::Context;
use cordis_server::compression::{BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD, compress_bytes_async};
use cordis_server::{CompressionConfig, CompressionEncoding, HttpResponseData, RouteOptions, Server, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct RawHttpResponse {
  status: u16,
  headers: HashMap<String, String>,
  body: Vec<u8>,
}

async fn raw_http_request(port: u16, method: &str, path: &str, extra_headers: &[(&str, &str)]) -> RawHttpResponse {
  let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
  let mut req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
  for (k, v) in extra_headers {
    req.push_str(&format!("{k}: {v}\r\n"));
  }
  req.push_str("\r\n");
  stream.write_all(req.as_bytes()).await.unwrap();

  let mut raw = Vec::new();
  stream.read_to_end(&mut raw).await.unwrap();

  let split = raw.windows(4).position(|w| w == b"\r\n\r\n").expect("HTTP response missing header separator");
  let head = std::str::from_utf8(&raw[..split]).unwrap();
  let body = raw[split + 4..].to_vec();

  let mut lines = head.lines();
  let status_line = lines.next().expect("missing status line");
  let status = status_line.split_whitespace().nth(1).expect("missing status code").parse::<u16>().unwrap();

  let mut headers = HashMap::new();
  for line in lines {
    if let Some((k, v)) = line.split_once(':') {
      let key = k.trim().to_ascii_lowercase();
      let val = v.trim().to_owned();
      headers
        .entry(key)
        .and_modify(|existing: &mut String| {
          existing.push_str(", ");
          existing.push_str(&val);
        })
        .or_insert(val);
    }
  }

  RawHttpResponse { status, headers, body }
}

#[tokio::test]
async fn buffered_compression_large_and_small_headers_and_roundtrip() {
  assert_eq!(BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD, 16 * 1024);

  let ctx = Context::new();
  let server = Server::start(&ctx, ServerConfig { port: 0, workers: Some(1), compression: CompressionConfig::default(), ..ServerConfig::default() }).await.unwrap();
  let port = server.port();

  // Small payload: between default threshold (1024) and offload threshold (16 KiB)
  let small_payload = "cordis-small-inline-compression-payload\n".repeat(64);
  assert!(small_payload.len() >= 1024);
  assert!(small_payload.len() < BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD);

  // Large payload: well above 16 KiB offload threshold
  let large_payload = format!("{{\"items\":[{}]}}", (0..1024).map(|i| format!("{{\"id\":{i},\"name\":\"cordis-item-{i:04}\"}}")).collect::<Vec<_>>().join(","));
  assert!(large_payload.len() >= BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD);

  let small_bytes = Bytes::from(small_payload.clone());
  server
    .get(
      &ctx,
      "/small",
      Arc::new(move |_, _, _| {
        let body = small_bytes.clone();
        Box::pin(async move {
          let mut resp = HttpResponseData::new(200, body);
          resp.headers.set("content-type", "text/plain; charset=utf-8");
          resp.headers.set("etag", "\"small-v1\"");
          Ok(Some(resp))
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let large_bytes = Bytes::from(large_payload.clone());
  server
    .get(
      &ctx,
      "/large",
      Arc::new(move |_, _, _| {
        let body = large_bytes.clone();
        Box::pin(async move {
          let mut resp = HttpResponseData::new(200, body);
          resp.headers.set("content-type", "application/json");
          resp.headers.set("etag", "\"large-v1\"");
          Ok(Some(resp))
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  for (path, expected, expected_etag) in [("/small", small_payload.as_bytes(), "W/\"small-v1\""), ("/large", large_payload.as_bytes(), "W/\"large-v1\"")] {
    for enc in [CompressionEncoding::Br, CompressionEncoding::Gzip, CompressionEncoding::Deflate] {
      let resp = raw_http_request(port, "GET", path, &[("Accept-Encoding", enc.as_str())]).await;
      assert_eq!(resp.status, 200, "{path} {enc:?}");
      assert_eq!(resp.headers.get("content-encoding").map(String::as_str), Some(enc.as_str()), "{path} {enc:?}");
      assert!(resp.headers.get("vary").is_some_and(|v| v.to_ascii_lowercase().contains("accept-encoding")), "{path} {enc:?} missing Vary: Accept-Encoding");
      assert_eq!(resp.headers.get("etag").map(String::as_str), Some(expected_etag), "{path} {enc:?} weak ETag");
      let cl: usize = resp.headers.get("content-length").expect("wire response should carry Content-Length").parse().unwrap();
      assert_eq!(cl, resp.body.len(), "{path} {enc:?} Content-Length mismatch");
      assert!(resp.body.len() < expected.len(), "{path} {enc:?} should shrink compressible payload");
      assert_eq!(decompress_all(enc, &resp.body), expected);
    }
  }

  // HEAD responses must remain uncompressed with original Content-Length
  let head = raw_http_request(port, "HEAD", "/large", &[("Accept-Encoding", "br")]).await;
  assert_eq!(head.status, 200);
  assert!(!head.headers.contains_key("content-encoding"));
  assert_eq!(head.headers.get("content-length").map(String::as_str), Some(large_payload.len().to_string().as_str()));
  assert!(head.body.is_empty());

  // Calling compress_bytes_async outside a Tokio runtime falls back cleanly to inline compression
  let fallback_input = Bytes::from(large_payload.clone());
  let fallback_out = std::thread::spawn(move || {
    let mut fut = std::pin::pin!(compress_bytes_async(CompressionEncoding::Gzip, fallback_input,));
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    match std::future::Future::poll(fut.as_mut(), &mut cx) {
      std::task::Poll::Ready(res) => res,
      std::task::Poll::Pending => panic!("inline fallback should resolve immediately"),
    }
  })
  .join()
  .unwrap()
  .unwrap();
  assert_eq!(decompress_all(CompressionEncoding::Gzip, &fallback_out), large_payload.as_bytes());

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn single_worker_ping_responsive_during_concurrent_large_buffered_compression() {
  let ctx = Context::new();
  let server = Server::start(&ctx, ServerConfig { port: 0, workers: Some(1), compression: CompressionConfig::default(), ..ServerConfig::default() }).await.unwrap();
  let port = server.port();

  server.get(&ctx, "/ping", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "pong"))) })), RouteOptions::new()).unwrap();

  // ~256 KiB compressible JSON payload
  let large_json = format!("{{\"records\":[{}]}}", (0..4096).map(|i| format!("{{\"index\":{i},\"label\":\"cordis-buffered-compression-record-{i:05}\"}}")).collect::<Vec<_>>().join(","));
  assert!(large_json.len() >= 256 * 1024);
  let large_bytes = Bytes::from(large_json.clone());
  server
    .get(
      &ctx,
      "/large-json",
      Arc::new(move |_, _, _| {
        let body = large_bytes.clone();
        Box::pin(async move {
          let mut resp = HttpResponseData::new(200, body);
          resp.headers.set("content-type", "application/json");
          Ok(Some(resp))
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let mut large_tasks = Vec::new();
  for i in 0..6 {
    let enc = if i % 2 == 0 { CompressionEncoding::Br } else { CompressionEncoding::Gzip };
    let expected = large_json.clone();
    large_tasks.push(tokio::spawn(async move {
      let resp = raw_http_request(port, "GET", "/large-json", &[("Accept-Encoding", enc.as_str())]).await;
      assert_eq!(resp.status, 200);
      assert_eq!(resp.headers.get("content-encoding").map(String::as_str), Some(enc.as_str()));
      assert_eq!(decompress_all(enc, &resp.body), expected.as_bytes());
    }));
  }

  let ping_task = tokio::spawn(async move {
    let mut max_ping = Duration::ZERO;
    for _ in 0..8 {
      let t0 = Instant::now();
      let resp = raw_http_request(port, "GET", "/ping", &[]).await;
      let elapsed = t0.elapsed();
      assert_eq!(resp.status, 200);
      assert_eq!(resp.body, b"pong");
      if elapsed > max_ping {
        max_ping = elapsed;
      }
    }
    max_ping
  });

  let max_ping = ping_task.await.unwrap();
  for task in large_tasks {
    task.await.unwrap();
  }
  assert!(max_ping < Duration::from_secs(2), "single-worker /ping latency unexpectedly high: {max_ping:?}");

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_files_cached_root_policy_precompressed_redirects_spa_and_symlinks() {
  use cordis_fs::{Capabilities, FsError, FsErrorCode, FsProvider, FsResult, ReadOptions, ReadResult, RealpathResult, ResolveAndStatResult, Stats, SupportedOps};
  use cordis_server::static_files::{self, StaticConfig};
  use futures_util::future::BoxFuture;
  use std::sync::atomic::AtomicBool;
  use url::Url;

  struct CountingLocalFs {
    inner: cordis_fs::LocalFs,
    root_url: String,
    root_realpath_calls: Arc<AtomicUsize>,
    fail_first_root_realpath: Arc<AtomicBool>,
  }

  impl FsProvider for CountingLocalFs {
    fn capabilities(&self) -> Capabilities {
      self.inner.capabilities()
    }
    fn supported_ops(&self) -> SupportedOps {
      self.inner.supported_ops()
    }
    fn read(&self, url: Url, o: ReadOptions) -> BoxFuture<'_, FsResult<ReadResult>> {
      self.inner.read(url, o)
    }
    fn stat(&self, url: Url, f: bool) -> BoxFuture<'_, FsResult<Stats>> {
      self.inner.stat(url, f)
    }
    fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<RealpathResult>> {
      if url.as_str().trim_end_matches('/') == self.root_url {
        self.root_realpath_calls.fetch_add(1, Ordering::Relaxed);
        if self.fail_first_root_realpath.swap(false, Ordering::SeqCst) {
          return Box::pin(async move { Err(FsError::new(FsErrorCode::NotFound, Some(url), "transient root realpath failure")) });
        }
      }
      self.inner.realpath(url)
    }
    fn resolve_and_stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<ResolveAndStatResult>> {
      self.inner.resolve_and_stat(url, follow)
    }
  }

  let tmp = TempDirGuard::new("cordis-static-cache");
  let base = tmp.path();
  let root = base.join("root");
  let docs = root.join("docs");
  let outside_dir = base.join("outside-dir");
  let outside_file = base.join("outside.txt");
  std::fs::create_dir_all(&docs).unwrap();
  std::fs::create_dir_all(&outside_dir).unwrap();
  std::fs::write(&outside_file, b"OUTSIDE_SECRET").unwrap();
  std::fs::write(outside_dir.join("index.html"), b"OUTSIDE_DIR_INDEX").unwrap();
  std::fs::write(root.join("index.html"), b"<h1>spa-root</h1>").unwrap();
  std::fs::write(root.join("index.html.br"), b"BR_INDEX").unwrap();
  std::fs::write(root.join("app.js"), b"console.log('raw');").unwrap();
  std::fs::write(root.join("app.js.br"), b"BR_APP_JS").unwrap();
  std::fs::write(root.join("app.js.gz"), b"GZ_APP_JS").unwrap();
  std::fs::write(root.join("hello.txt"), b"HELLO_IN_ROOT").unwrap();
  std::fs::write(docs.join("index.html"), b"<h1>docs-raw</h1>").unwrap();
  std::fs::write(docs.join("index.html.br"), b"BR_DOCS_INDEX").unwrap();

  #[cfg(unix)]
  {
    std::os::unix::fs::symlink(root.join("hello.txt"), root.join("in_root_link.txt")).unwrap();
    std::os::unix::fs::symlink(&outside_file, root.join("escape_file.txt")).unwrap();
    std::os::unix::fs::symlink(&outside_dir, root.join("escape_dir")).unwrap();
  }

  let root_url = Url::from_directory_path(&root).unwrap().as_str().trim_end_matches('/').to_owned();
  let root_realpath_calls = Arc::new(AtomicUsize::new(0));
  let fail_first_root_realpath = Arc::new(AtomicBool::new(true));

  let ctx = Context::new();
  let fs = cordis_fs::Fs::new();
  let _mount = fs.mount("file:///", Arc::new(CountingLocalFs { inner: cordis_fs::LocalFs::new(), root_url, root_realpath_calls: Arc::clone(&root_realpath_calls), fail_first_root_realpath })).unwrap();
  ctx.provide(Arc::new(fs)).unwrap();

  let server = start_server(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await;
  static_files::register(
    &ctx,
    StaticConfig { root: root.to_string_lossy().into_owned(), precompressed: true, redirect: true, spa_fallback: Some("index.html".into()), fallthrough: false, ..StaticConfig::default() },
  )
  .unwrap();

  // Transient root realpath failure returns 500 and must NOT poison OnceCell
  let init_fail = send(&server, TestRequest::get("/app.js")).await;
  assert_eq!(init_fail.status, 500);
  assert_eq!(root_realpath_calls.load(Ordering::Relaxed), 1);

  // First successful request initializes CachedRoot once
  let r_raw = send(&server, TestRequest::get("/app.js").header("accept-encoding", "identity")).await;
  assert_eq!(r_raw.status, 200);
  assert_eq!(r_raw.body(), b"console.log('raw');");
  assert!(r_raw.headers().get("content-encoding").is_none());
  let js_ct = r_raw.headers().get("content-type").unwrap();
  assert!(js_ct.contains("javascript"), "expected JS content-type, got {js_ct}");
  assert_eq!(root_realpath_calls.load(Ordering::Relaxed), 2);

  // Precompressed .br preferred over .gz while keeping logical JS content-type
  let r_br = send(&server, TestRequest::get("/app.js").header("accept-encoding", "gzip, br")).await;
  assert_eq!(r_br.status, 200);
  assert_eq!(r_br.body(), b"BR_APP_JS");
  assert_eq!(r_br.headers().get("content-encoding").as_deref(), Some("br"));
  assert_eq!(r_br.headers().get("content-type").as_deref(), Some(js_ct.as_str()));
  assert!(r_br.headers().get("vary").is_some_and(|v| v.to_ascii_lowercase().contains("accept-encoding")));

  // Precompressed .gz when only gzip is accepted
  let r_gz = send(&server, TestRequest::get("/app.js").header("accept-encoding", "gzip")).await;
  assert_eq!(r_gz.status, 200);
  assert_eq!(r_gz.body(), b"GZ_APP_JS");
  assert_eq!(r_gz.headers().get("content-encoding").as_deref(), Some("gzip"));
  assert_eq!(r_gz.headers().get("content-type").as_deref(), Some(js_ct.as_str()));

  // Directory redirect (301 with query preserved) and index precompressed serving
  let r_dir = send(&server, TestRequest::get("/docs?tab=api")).await;
  assert_eq!(r_dir.status, 301);
  assert_eq!(r_dir.headers().get("location").as_deref(), Some("/docs/?tab=api"));

  let r_docs = send(&server, TestRequest::get("/docs/").header("accept-encoding", "br")).await;
  assert_eq!(r_docs.status, 200);
  assert_eq!(r_docs.body(), b"BR_DOCS_INDEX");
  assert_eq!(r_docs.headers().get("content-encoding").as_deref(), Some("br"));
  assert!(r_docs.headers().get("content-type").is_some_and(|ct| ct.contains("text/html")));

  // SPA fallback serves index.html (and precompressed .br when requested)
  let r_spa = send(&server, TestRequest::get("/dashboard/settings").header("accept-encoding", "br")).await;
  assert_eq!(r_spa.status, 200);
  assert_eq!(r_spa.body(), b"BR_INDEX");
  assert_eq!(r_spa.headers().get("content-encoding").as_deref(), Some("br"));
  assert!(r_spa.headers().get("content-type").is_some_and(|ct| ct.contains("text/html")));

  // In-root symlink allowed; out-of-root file and directory symlinks rejected with 403
  // (must NOT fall back to SPA index.html or issue 301 redirect)
  #[cfg(unix)]
  {
    let r_in = send(&server, TestRequest::get("/in_root_link.txt")).await;
    assert_eq!(r_in.status, 200);
    assert_eq!(r_in.body(), b"HELLO_IN_ROOT");

    let r_esc_file = send(&server, TestRequest::get("/escape_file.txt")).await;
    assert_eq!(r_esc_file.status, 403);
    assert!(!r_esc_file.text().contains("OUTSIDE_SECRET"));

    let r_esc_dir = send(&server, TestRequest::get("/escape_dir")).await;
    assert_eq!(r_esc_dir.status, 403);
    assert!(r_esc_dir.headers().get("location").is_none());
  }

  // Confirm root realpath was NEVER called again after initial caching
  assert_eq!(root_realpath_calls.load(Ordering::Relaxed), 2, "root realpath should only run once on failed init and once on cached init");

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn static_files_uses_single_resolve_and_stat_batch_per_request() {
  use cordis_fs::{BoxFuture, Capabilities, FsProvider, FsResult, ReadOptions, ReadResult, RealpathResult, ResolveAndStatResult, StatOptions, Stats, SupportedOps};
  use cordis_server::middleware::static_files::{self, StaticConfig};
  use std::sync::atomic::{AtomicUsize, Ordering};
  use url::Url;

  struct BatchCountingLocalFs {
    inner: cordis_fs::LocalFs,
    batch_calls: Arc<AtomicUsize>,
    single_calls: Arc<AtomicUsize>,
  }

  impl FsProvider for BatchCountingLocalFs {
    fn capabilities(&self) -> Capabilities {
      self.inner.capabilities()
    }
    fn supported_ops(&self) -> SupportedOps {
      self.inner.supported_ops()
    }
    fn read(&self, url: Url, opts: ReadOptions) -> BoxFuture<'_, FsResult<ReadResult>> {
      self.inner.read(url, opts)
    }
    fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
      self.inner.stat(url, follow)
    }
    fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<RealpathResult>> {
      self.inner.realpath(url)
    }
    fn resolve_and_stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<ResolveAndStatResult>> {
      self.single_calls.fetch_add(1, Ordering::Relaxed);
      self.inner.resolve_and_stat(url, follow)
    }
    fn resolve_and_stat_batch(&self, urls: &[Url], opts: StatOptions) -> BoxFuture<'_, Vec<FsResult<ResolveAndStatResult>>> {
      self.batch_calls.fetch_add(1, Ordering::Relaxed);
      self.inner.resolve_and_stat_batch(urls, opts)
    }
  }

  let tmp = TempDirGuard::new("cordis-static-batch-count");
  let base = tmp.path();
  let root = base.join("root");
  let docs = root.join("docs");
  let outside_file = base.join("outside.txt");
  std::fs::create_dir_all(&docs).unwrap();
  std::fs::write(&outside_file, b"OUTSIDE").unwrap();
  std::fs::write(root.join("index.html"), b"<h1>spa</h1>").unwrap();
  std::fs::write(root.join("index.html.br"), b"BR_SPA").unwrap();
  std::fs::write(root.join("app.js"), b"console.log('raw');").unwrap();
  std::fs::write(root.join("app.js.br"), b"BR_JS").unwrap();
  std::fs::write(root.join("about.html"), b"<h1>about</h1>").unwrap();
  std::fs::write(docs.join("index.html"), b"<h1>docs</h1>").unwrap();
  std::fs::write(docs.join("index.html.br"), b"BR_DOCS").unwrap();

  #[cfg(unix)]
  std::os::unix::fs::symlink(&outside_file, root.join("escape.txt")).unwrap();

  let batch_calls = Arc::new(AtomicUsize::new(0));
  let single_calls = Arc::new(AtomicUsize::new(0));

  let ctx = Context::new();
  let fs = cordis_fs::Fs::new();
  let _mount = fs.mount("file:///", Arc::new(BatchCountingLocalFs { inner: cordis_fs::LocalFs::new(), batch_calls: Arc::clone(&batch_calls), single_calls: Arc::clone(&single_calls) })).unwrap();
  ctx.provide(Arc::new(fs)).unwrap();

  let server = start_server(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await;
  static_files::register(
    &ctx,
    StaticConfig {
      root: root.to_string_lossy().into_owned(),
      precompressed: true,
      redirect: true,
      extensions: vec!["html".into()],
      spa_fallback: Some("index.html".into()),
      fallthrough: false,
      ..StaticConfig::default()
    },
  )
  .unwrap();

  let cases: &[(&str, &str, u16, &[u8])] = &[
    ("/app.js", "identity", 200, b"console.log('raw');"),
    ("/app.js", "br, gzip", 200, b"BR_JS"),
    ("/docs", "br", 301, b""),
    ("/docs/", "br", 200, b"BR_DOCS"),
    ("/about", "identity", 200, b"<h1>about</h1>"),
    ("/dashboard/deep/route", "br", 200, b"BR_SPA"),
  ];

  for (path, ae, expected_status, expected_body) in cases {
    batch_calls.store(0, Ordering::Relaxed);
    let resp = send(&server, TestRequest::get(*path).header("accept-encoding", *ae)).await;
    assert_eq!(resp.status, *expected_status, "path {path}");
    if *expected_status == 200 {
      assert_eq!(resp.body(), *expected_body, "path {path}");
    }
    assert_eq!(batch_calls.load(Ordering::Relaxed), 1, "path {path} must dispatch exactly one resolve_and_stat_batch call");
    assert_eq!(single_calls.load(Ordering::Relaxed), 0, "path {path} must not fall back to sequential resolve_and_stat");
  }

  #[cfg(unix)]
  {
    batch_calls.store(0, Ordering::Relaxed);
    let resp = send(&server, TestRequest::get("/escape.txt").header("accept-encoding", "br")).await;
    assert_eq!(resp.status, 403);
    assert_eq!(batch_calls.load(Ordering::Relaxed), 1, "security rejection must use one batch call");
    assert_eq!(single_calls.load(Ordering::Relaxed), 0);
  }

  ctx.fiber().dispose().await.unwrap();
}
