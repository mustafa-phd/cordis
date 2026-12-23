use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use cordis_core::Context;
use cordis_fs::Fs;
use cordis_http::{FetchInit, Http, HttpConfig, HttpError, HttpErrorCode, HttpResponse, HttpTransport, NtexHttpTransport, NtexTransportConfig};
use futures_util::FutureExt;
use futures_util::future::BoxFuture;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use url::Url;

struct AsyncYieldTransport {
  close_started: Arc<Notify>,
  allow_finish: Arc<Notify>,
  close_async_calls: Arc<AtomicUsize>,
  sync_close_calls: Arc<AtomicUsize>,
}

impl HttpTransport for AsyncYieldTransport {
  fn fetch(&self, url: Url, init: FetchInit) -> BoxFuture<'static, Result<HttpResponse, HttpError>> {
    Box::pin(async move { Err(HttpError::network(init.method, url.as_str(), "test", None)) })
  }

  fn close(&self) {
    self.sync_close_calls.fetch_add(1, Ordering::SeqCst);
  }

  fn close_async(&self) -> BoxFuture<'static, ()> {
    self.close_async_calls.fetch_add(1, Ordering::SeqCst);
    let close_started = Arc::clone(&self.close_started);
    let allow_finish = Arc::clone(&self.allow_finish);
    Box::pin(async move {
      close_started.notify_one();
      allow_finish.notified().await;
    })
  }
}

#[tokio::test(flavor = "current_thread")]
async fn http_fiber_disposal_uses_async_disposer_without_stalling_current_thread_runtime() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let ctx = Context::new();
  let fs = Arc::new(Fs::new());
  let close_started = Arc::new(Notify::new());
  let allow_finish = Arc::new(Notify::new());
  let close_async_calls = Arc::new(AtomicUsize::new(0));
  let sync_close_calls = Arc::new(AtomicUsize::new(0));

  let transport = Arc::new(AsyncYieldTransport {
    close_started: Arc::clone(&close_started),
    allow_finish: Arc::clone(&allow_finish),
    close_async_calls: Arc::clone(&close_async_calls),
    sync_close_calls: Arc::clone(&sync_close_calls),
  });

  let _http = Http::register_with(&ctx, HttpConfig::default(), fs, transport).unwrap();

  // Concurrent tasks on the same single-threaded `current_thread` runtime wait until
  // `close_async` begins, complete a deterministic oneshot roundtrip, and then unblock it.
  // If disposal ran synchronously on the worker thread, these tasks could never run and
  // disposal would deadlock.
  let task_progressed = Arc::new(AtomicBool::new(false));
  let task_progressed_inner = Arc::clone(&task_progressed);
  let (ping_tx, ping_rx) = tokio::sync::oneshot::channel::<()>();
  let (pong_tx, pong_rx) = tokio::sync::oneshot::channel::<()>();
  let peer = tokio::spawn(async move {
    ping_rx.await.unwrap();
    let _ = pong_tx.send(());
  });
  let helper = tokio::spawn(async move {
    close_started.notified().await;
    let _ = ping_tx.send(());
    pong_rx.await.unwrap();
    task_progressed_inner.store(true, Ordering::SeqCst);
    allow_finish.notify_one();
  });

  tokio::time::timeout(Duration::from_secs(5), ctx.fiber().dispose()).await.expect("fiber disposal should not stall current_thread runtime").unwrap();
  helper.await.unwrap();
  peer.await.unwrap();

  assert!(task_progressed.load(Ordering::SeqCst));
  assert_eq!(close_async_calls.load(Ordering::SeqCst), 1);
  assert_eq!(sync_close_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn http_fiber_disposal_with_ntex_transport_completes_alongside_concurrent_timer() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let accepted = Arc::new(AtomicUsize::new(0));
  let accepted_srv = Arc::clone(&accepted);
  let server = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = listener.accept().await else {
        break;
      };
      accepted_srv.fetch_add(1, Ordering::SeqCst);
      tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        let _ = sock.read(&mut buf).await;
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
        let _ = sock.flush().await;
      });
    }
  });

  let ctx = Context::new();
  let http = Http::register(&ctx, HttpConfig::default()).unwrap();
  let url = format!("http://{addr}/ping");

  // Verify the transport serves a real request before fiber disposal.
  let resp = http.get(&url).send().await.unwrap();
  assert_eq!(resp.status, 200);
  assert_eq!(resp.text().await.unwrap(), "ok");
  assert_eq!(accepted.load(Ordering::SeqCst), 1);

  let ticks = Arc::new(AtomicUsize::new(0));
  let ticks_task = Arc::clone(&ticks);
  let stop = Arc::new(AtomicBool::new(false));
  let stop_task = Arc::clone(&stop);

  let ticker = tokio::spawn(async move {
    while !stop_task.load(Ordering::SeqCst) {
      ticks_task.fetch_add(1, Ordering::SeqCst);
      tokio::task::yield_now().await;
    }
  });

  tokio::time::timeout(Duration::from_secs(5), ctx.fiber().dispose()).await.expect("Http fiber disposal with NtexHttpTransport timed out").unwrap();
  let ticks_during = ticks.load(Ordering::SeqCst);

  stop.store(true, Ordering::SeqCst);
  ticker.await.unwrap();
  assert!(ticks_during > 0, "expected concurrent task to make progress during fiber disposal");

  // After fiber disposal closes the transport, subsequent requests must fail cleanly
  // without opening a new connection to the still-running server.
  let post_close_err = http.get(&url).send().await.unwrap_err();
  assert_eq!(post_close_err.code(), Some(HttpErrorCode::NetworkError));
  assert!(post_close_err.message().contains("transport closed"), "expected transport closed error, got: {}", post_close_err.message());
  assert_eq!(accepted.load(Ordering::SeqCst), 1);

  server.abort();
}

#[tokio::test(flavor = "current_thread")]
async fn dropping_unclosed_ntex_transport_on_current_thread_runtime_does_not_block() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(4)).unwrap();

  let started = Arc::new(Notify::new());
  let started_inner = Arc::clone(&started);
  let proceed = Arc::new(Notify::new());
  let proceed_inner = Arc::clone(&proceed);
  let task_completed = Arc::new(AtomicBool::new(false));
  let task_completed_inner = Arc::clone(&task_completed);
  let concurrent = tokio::spawn(async move {
    started_inner.notify_one();
    proceed_inner.notified().await;
    task_completed_inner.store(true, Ordering::SeqCst);
  });

  // Dropping an unclosed transport on a `current_thread` Tokio worker thread must
  // offload OS thread joins via `Handle::try_current().spawn_blocking(...)` rather
  // than blocking or deadlocking the runtime thread.
  drop(transport);

  tokio::time::timeout(Duration::from_secs(5), started.notified()).await.expect("concurrent task failed to start after dropping NtexHttpTransport");
  proceed.notify_one();

  tokio::time::timeout(Duration::from_secs(5), concurrent).await.expect("concurrent task stalled after dropping NtexHttpTransport").unwrap();
  assert!(task_completed.load(Ordering::SeqCst));
}

#[test]
fn sync_close_and_sync_drop_work_outside_tokio_runtime() {
  let _tls_guard = crate::common::tls_cache_read_guard_blocking();
  let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(2)).unwrap();
  assert!(!transport.is_closed());
  transport.close();
  assert!(transport.is_closed());
  // Idempotent second synchronous close followed by Drop.
  transport.close();
  assert!(transport.is_closed());

  // Subsequent fetch on a closed transport must fail immediately with NetworkError.
  let err = transport.fetch(Url::parse("http://127.0.0.1:9/after-close").unwrap(), FetchInit::default()).now_or_never().expect("closed transport fetch should resolve immediately").unwrap_err();
  assert_eq!(err.code(), Some(HttpErrorCode::NetworkError));
  assert!(err.message().contains("transport closed"), "expected transport closed error, got: {}", err.message());
  drop(transport);

  // Dropping an unclosed transport outside any Tokio runtime joins inline cleanly.
  let unclosed = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(2)).unwrap();
  assert!(!unclosed.is_closed());
  drop(unclosed);
}
