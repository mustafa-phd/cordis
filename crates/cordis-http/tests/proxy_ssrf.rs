#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use cordis_core::Context;
use cordis_fs::{Fs, FsProvider, LocalFs};
use cordis_http::{FetchInit, Http, HttpConfig, HttpErrorCode, RedirectMode, RequestConfig, SSRF_BLOCKED_PREFIX, handle_data_url, handle_file_url};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

static TEMP_DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

struct TempDirGuard(std::path::PathBuf);

impl Drop for TempDirGuard {
  fn drop(&mut self) {
    let _ = std::fs::remove_dir_all(&self.0);
  }
}

fn write_canary_file(name: &str) -> (TempDirGuard, std::path::PathBuf, String) {
  let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
  let dir = std::env::temp_dir().join(format!("cordis-http-ssrf-{}-{seq}", std::process::id()));
  std::fs::create_dir_all(&dir).unwrap();
  let path = dir.join(name);
  let secret = "cordis-ssrf-canary-do-not-leak-9f8e7d6c";
  std::fs::write(&path, secret).unwrap();
  (TempDirGuard(dir), path, secret.to_owned())
}

async fn spawn_redirect_server(location: String) -> (String, tokio::task::JoinHandle<()>) {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let handle = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = listener.accept().await else {
        break;
      };
      let loc = location.clone();
      tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let _ = sock.read(&mut buf).await;
        let resp = format!("HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let _ = sock.write_all(resp.as_bytes()).await;
      });
    }
  });
  (format!("http://127.0.0.1:{}", addr.port()), handle)
}

#[tokio::test]
async fn block_private_ips_rejects_file_data_and_non_http_schemes() {
  let (_tmp_dir, canary_path, canary_secret) = write_canary_file("canary.txt");
  let file_url = format!("file://{}", canary_path.display());
  let upper_file_url = format!("FILE://{}", canary_path.display());

  let (ctx, fs) = (Context::new(), Fs::new());
  let _mount = fs.mount("file://", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>).unwrap();
  ctx.provide(Arc::new(fs.clone())).unwrap();

  // 1. Per-request block_private_ips(true) rejects file://, uppercase FILE://, data:, and ftp://.
  let http_default = Http::register(&ctx, HttpConfig::default()).unwrap();
  for url in [file_url.as_str(), upper_file_url.as_str(), "data:text/plain,hello", "ftp://example.com/resource.txt"] {
    let err = http_default.get(url).block_private_ips(true).send().await.expect_err(&format!("expected SSRF rejection for {url}"));
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    assert!(err.message().starts_with(SSRF_BLOCKED_PREFIX), "unexpected error for {url}: {}", err.message());
  }

  // 2. Client-level HttpConfig { block_private_ips: Some(true), .. } rejects even when
  //    RequestConfig::block_private_ips is left at its default false.
  let http_strict = http_default.extend(HttpConfig { block_private_ips: Some(true), ..HttpConfig::default() });
  for url in [file_url.as_str(), "data:text/plain;base64,SGVsbG8="] {
    let err = http_strict.request(url, RequestConfig::new()).await.expect_err(&format!("expected config-level SSRF rejection for {url}"));
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    assert!(err.message().starts_with(SSRF_BLOCKED_PREFIX));
  }

  // 3. Defense-in-depth: direct handle_file_url and handle_data_url fail closed.
  let blocked_init = FetchInit { method: "GET".to_owned(), block_private_ips: true, ..FetchInit::default() };
  let direct_file_err = handle_file_url(&Url::parse(&file_url).unwrap(), &blocked_init, &fs).await.expect_err("direct handle_file_url must reject when block_private_ips=true");
  assert_eq!(direct_file_err.code(), Some(HttpErrorCode::ConfigError));
  assert!(direct_file_err.message().starts_with(SSRF_BLOCKED_PREFIX));

  let direct_data_err = handle_data_url(&Url::parse("data:text/plain,secret").unwrap(), &blocked_init).expect_err("direct handle_data_url must reject when block_private_ips=true");
  assert_eq!(direct_data_err.code(), Some(HttpErrorCode::ConfigError));
  assert!(direct_data_err.message().starts_with(SSRF_BLOCKED_PREFIX));

  // 4. When block_private_ips is false (default), file:// and data: continue to work.
  let file_body = http_default.get(&file_url).send().await.expect("file:// must succeed when block_private_ips=false").text().await.unwrap();
  assert_eq!(file_body, canary_secret);

  let data_body = http_default.get("data:text/plain,allowed").send().await.expect("data: must succeed when block_private_ips=false").text().await.unwrap();
  assert_eq!(data_body, "allowed");
}

#[tokio::test]
async fn block_private_ips_rejects_redirects_to_file_and_data_schemes() {
  let (_tmp_dir, canary_path, _) = write_canary_file("redirect-canary.txt");
  let file_url = format!("file://{}", canary_path.display());

  let (ctx, fs) = (Context::new(), Fs::new());
  let _mount = fs.mount("file://", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>).unwrap();
  ctx.provide(Arc::new(fs)).unwrap();
  let http = Http::register(&ctx, HttpConfig { block_private_ips: Some(true), allow_loopback: Some(true), ..HttpConfig::default() }).unwrap();

  for target in [file_url.as_str(), "data:text/plain,redirected"] {
    let (base_url, srv) = spawn_redirect_server(target.to_owned()).await;
    let err = http.get(format!("{base_url}/jump")).redirect(RedirectMode::Follow).send().await.expect_err(&format!("redirect to {target} must fail closed"));
    assert_eq!(err.code(), Some(HttpErrorCode::RedirectError));
    srv.abort();
  }
}
