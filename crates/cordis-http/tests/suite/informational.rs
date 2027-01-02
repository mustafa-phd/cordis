use std::sync::{Arc, Mutex};

use cordis_core::Context;
use cordis_http::{FetchFuture, FetchInit, Http, HttpConfig, HttpHeaders, HttpResponse, HttpTransport, HttpVersion, InformationalHook, InformationalResponse, RequestConfig};
use url::Url;

#[cfg(not(target_arch = "wasm32"))]
use crate::common::{read_h1_request_full, request_path, single_worker_http};
#[cfg(not(target_arch = "wasm32"))]
use cordis_http::RetryConfig;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(not(target_arch = "wasm32"))]
use tokio::io::AsyncWriteExt;
#[cfg(not(target_arch = "wasm32"))]
use tokio::net::TcpListener;
#[cfg(not(target_arch = "wasm32"))]
use tokio::sync::Notify;

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn on_informational_delivers_100_102_103_before_final_response() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
  let port = listener.local_addr().unwrap().port();
  let seen_103 = Arc::new(Notify::new());
  let seen_103_srv = Arc::clone(&seen_103);

  let server = tokio::spawn(async move {
    let (mut sock, _) = listener.accept().await.expect("accept");
    let _ = read_h1_request_full(&mut sock).await;
    let interim = concat!(
      "HTTP/1.1 100 Continue\r\n\r\n", "HTTP/1.1 102 Processing\r\nX-Progress: 50%\r\n\r\n",
      "HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\nLink: </b.js>; rel=preload\r\nX-Hint: yes\r\n\r\n",
    );
    sock.write_all(interim.as_bytes()).await.expect("write interim");
    sock.flush().await.expect("flush interim");
    // Prove the callback fires before the final response is even written.
    seen_103_srv.notified().await;
    sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello").await.expect("write final");
  });

  let (_ctx, http) = single_worker_http(HttpConfig::default());
  let frames: Arc<Mutex<Vec<InformationalResponse>>> = Arc::new(Mutex::new(Vec::new()));
  let frames_cb = Arc::clone(&frames);
  let seen_103_cb = Arc::clone(&seen_103);
  let hook: InformationalHook = Arc::new(move |info: &InformationalResponse| {
    frames_cb.lock().unwrap().push(info.clone());
    if info.status == 103 {
      seen_103_cb.notify_one();
    }
  });

  let resp = http.get(format!("http://127.0.0.1:{port}/hints")).on_informational(hook).send().await.expect("request ok");
  assert_eq!(resp.status, 200);
  assert_eq!(resp.text().await.expect("body"), "hello");
  server.await.expect("server");

  let got = frames.lock().unwrap().clone();
  assert_eq!(got.len(), 3);
  assert_eq!(got[0].status, 100);
  assert_eq!(got[0].status_text.as_ref(), "Continue");
  assert_eq!(got[0].version, HttpVersion::Http11);
  assert!(got[0].headers.is_empty());

  assert_eq!(got[1].status, 102);
  assert_eq!(got[1].status_text.as_ref(), "Processing");
  assert_eq!(got[1].version, HttpVersion::Http11);
  assert_eq!(got[1].headers.get("x-progress"), Some("50%"));

  assert_eq!(got[2].status, 103);
  assert_eq!(got[2].status_text.as_ref(), "Early Hints");
  assert_eq!(got[2].version, HttpVersion::Http11);
  assert_eq!(got[2].headers.get_all("link"), vec!["</a.css>; rel=preload", "</b.js>; rel=preload"]);
  assert_eq!(got[2].headers.get("x-hint"), Some("yes"));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn on_informational_excludes_101_switching_protocols() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
  let port = listener.local_addr().unwrap().port();
  let server = tokio::spawn(async move {
    let (mut sock, _) = listener.accept().await.expect("accept");
    let _ = read_h1_request_full(&mut sock).await;
    sock.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n").await.expect("write 101");
  });

  let (_ctx, http) = single_worker_http(HttpConfig::default());
  let calls = Arc::new(AtomicUsize::new(0));
  let calls_cb = Arc::clone(&calls);
  let hook: InformationalHook = Arc::new(move |_| {
    calls_cb.fetch_add(1, Ordering::SeqCst);
  });

  let resp = http.get(format!("http://127.0.0.1:{port}/ws")).on_informational(hook).send().await.expect("101 response");
  assert_eq!(resp.status, 101);
  assert!(resp.is_informational());
  assert_eq!(resp.headers.get("upgrade"), Some("websocket"));
  assert_eq!(calls.load(Ordering::SeqCst), 0, "101 Switching Protocols must not invoke on_informational");
  resp.cancel();
  server.await.expect("server");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn on_informational_preserves_chunked_trailers_and_works_without_trailer_capture() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
  let port = listener.local_addr().unwrap().port();
  let server = tokio::spawn(async move {
    for _ in 0..2 {
      let (mut sock, _) = listener.accept().await.expect("accept");
      let _ = read_h1_request_full(&mut sock).await;
      let wire = concat!(
        "HTTP/1.1 103 Early Hints\r\nLink: </app.js>; rel=preload\r\n\r\n", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        "5\r\nhello\r\n0\r\nX-Checksum: abc123\r\n\r\n",
      );
      sock.write_all(wire.as_bytes()).await.expect("write");
    }
  });

  let (_ctx, http) = single_worker_http(HttpConfig::default());

  // 1. Default capture_trailers=true: both 103 hook and chunked trailers work.
  let seen = Arc::new(Mutex::new(Vec::<InformationalResponse>::new()));
  let seen_cb = Arc::clone(&seen);
  let resp = http.get(format!("http://127.0.0.1:{port}/chunked")).on_informational(Arc::new(move |info| seen_cb.lock().unwrap().push(info.clone()))).send().await.expect("chunked resp");
  assert_eq!(resp.status, 200);
  assert!(resp.headers.get("x-cordis-internal-trailer-id").is_none());
  let tr_fut = resp.take_trailers_receiver().expect("trailers receiver");
  assert_eq!(resp.text().await.expect("body"), "hello");
  let tr = tr_fut.await.expect("trailers ok").expect("some trailers");
  assert_eq!(tr.get("x-checksum"), Some("abc123"));
  {
    let got = seen.lock().unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].status, 103);
    assert_eq!(got[0].headers.get("link"), Some("</app.js>; rel=preload"));
  }

  // 2. capture_trailers(false): 103 hook still fires.
  let seen2 = Arc::new(Mutex::new(Vec::<u16>::new()));
  let seen2_cb = Arc::clone(&seen2);
  let resp2 = http
    .get(format!("http://127.0.0.1:{port}/no-trailers"))
    .capture_trailers(false)
    .on_informational(Arc::new(move |info| seen2_cb.lock().unwrap().push(info.status)))
    .send()
    .await
    .expect("no-trailers resp");
  assert_eq!(resp2.status, 200);
  assert_eq!(resp2.text().await.expect("body2"), "hello");
  assert_eq!(*seen2.lock().unwrap(), vec![103]);

  server.await.expect("server");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn on_informational_redirects_retries_and_isolation() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
  let port = listener.local_addr().unwrap().port();
  let retry_hits = Arc::new(AtomicUsize::new(0));
  let retry_hits_srv = Arc::clone(&retry_hits);

  let server = tokio::spawn(async move {
    // Expect 9 requests total:
    // 2 for redirect (/start -> /final), 2 for retry (/retry), 2 for default/override, 3 for concurrent isolation.
    for _ in 0..9 {
      let (mut sock, _) = listener.accept().await.expect("accept");
      let retry_hits_conn = Arc::clone(&retry_hits_srv);
      tokio::spawn(async move {
        let (head, _, _) = read_h1_request_full(&mut sock).await.expect("req");
        let path = request_path(&head);
        let wire = match path {
          "/start" => "HTTP/1.1 103 Early Hints\r\nX-Hop: 1\r\n\r\nHTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned(),
          "/final" => "HTTP/1.1 103 Early Hints\r\nX-Hop: 2\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndone".to_owned(),
          "/retry" => {
            let n = retry_hits_conn.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 1 {
              "HTTP/1.1 103 Early Hints\r\nX-Attempt: 1\r\n\r\nHTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
            } else {
              "HTTP/1.1 103 Early Hints\r\nX-Attempt: 2\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_owned()
            }
          }
          p => format!("HTTP/1.1 103 Early Hints\r\nX-Path: {p}\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{p}", p.len()),
        };
        sock.write_all(wire.as_bytes()).await.expect("write");
      });
    }
  });

  // 1. Redirects invoke on_informational per hop.
  let (_ctx, http) = single_worker_http(HttpConfig::default());
  let hops = Arc::new(Mutex::new(Vec::<String>::new()));
  let hops_cb = Arc::clone(&hops);
  let resp = http
    .get(format!("http://127.0.0.1:{port}/start"))
    .on_informational(Arc::new(move |info| {
      if let Some(v) = info.headers.get("x-hop") {
        hops_cb.lock().unwrap().push(v.to_owned());
      }
    }))
    .send()
    .await
    .expect("redirect ok");
  assert_eq!(resp.text().await.expect("redirect body"), "done");
  assert_eq!(*hops.lock().unwrap(), vec!["1", "2"]);

  // 2. Retries invoke on_informational per attempt.
  let attempts = Arc::new(Mutex::new(Vec::<String>::new()));
  let attempts_cb = Arc::clone(&attempts);
  let retry_cfg = RetryConfig::new().max_retries(1).delay(0).max_delay(0).jitter(false);
  let resp = http
    .get(format!("http://127.0.0.1:{port}/retry"))
    .retry(retry_cfg)
    .on_informational(Arc::new(move |info| {
      if let Some(v) = info.headers.get("x-attempt") {
        attempts_cb.lock().unwrap().push(v.to_owned());
      }
    }))
    .send()
    .await
    .expect("retry ok");
  assert_eq!(resp.text().await.expect("retry body"), "ok");
  assert_eq!(*attempts.lock().unwrap(), vec!["1", "2"]);

  // 3. Client default HttpConfig::on_informational and per-request override.
  let def_paths = Arc::new(Mutex::new(Vec::<String>::new()));
  let def_cb = Arc::clone(&def_paths);
  let (_ctx2, http_def) = single_worker_http(HttpConfig::new().on_informational(Arc::new(move |info| {
    if let Some(p) = info.headers.get("x-path") {
      def_cb.lock().unwrap().push(p.to_owned());
    }
  })));
  let r_def = http_def.get(format!("http://127.0.0.1:{port}/default")).send().await.expect("def ok");
  assert_eq!(r_def.text().await.expect("def body"), "/default");
  assert_eq!(*def_paths.lock().unwrap(), vec!["/default"]);

  let ov_paths = Arc::new(Mutex::new(Vec::<String>::new()));
  let ov_cb = Arc::clone(&ov_paths);
  let r_ov = http_def
    .get(format!("http://127.0.0.1:{port}/override"))
    .on_informational(Arc::new(move |info| {
      if let Some(p) = info.headers.get("x-path") {
        ov_cb.lock().unwrap().push(p.to_owned());
      }
    }))
    .send()
    .await
    .expect("ov ok");
  assert_eq!(r_ov.text().await.expect("ov body"), "/override");
  assert_eq!(*def_paths.lock().unwrap(), vec!["/default"], "per-request hook must override client default");
  assert_eq!(*ov_paths.lock().unwrap(), vec!["/override"]);

  // 4. Concurrent isolation: hooks do not leak across concurrent requests or pooled requests.
  let seen_a = Arc::new(Mutex::new(Vec::<String>::new()));
  let seen_b = Arc::new(Mutex::new(Vec::<String>::new()));
  let (a_cb, b_cb) = (Arc::clone(&seen_a), Arc::clone(&seen_b));
  let fut_a = http
    .get(format!("http://127.0.0.1:{port}/conc-a"))
    .on_informational(Arc::new(move |info| {
      if let Some(p) = info.headers.get("x-path") {
        a_cb.lock().unwrap().push(p.to_owned());
      }
    }))
    .send();
  let fut_b = http
    .get(format!("http://127.0.0.1:{port}/conc-b"))
    .on_informational(Arc::new(move |info| {
      if let Some(p) = info.headers.get("x-path") {
        b_cb.lock().unwrap().push(p.to_owned());
      }
    }))
    .send();
  let fut_c = http.get(format!("http://127.0.0.1:{port}/conc-c")).send();
  let (ra, rb, rc) = tokio::join!(fut_a, fut_b, fut_c);
  assert_eq!(ra.expect("a").text().await.expect("a body"), "/conc-a");
  assert_eq!(rb.expect("b").text().await.expect("b body"), "/conc-b");
  assert_eq!(rc.expect("c").text().await.expect("c body"), "/conc-c");
  assert_eq!(*seen_a.lock().unwrap(), vec!["/conc-a"]);
  assert_eq!(*seen_b.lock().unwrap(), vec!["/conc-b"]);

  server.await.expect("server");
}

#[tokio::test]
async fn on_informational_config_merge_clone_and_custom_transport() {
  struct MockInfoTransport;
  impl HttpTransport for MockInfoTransport {
    fn fetch(&self, _url: Url, init: FetchInit) -> FetchFuture {
      Box::pin(async move {
        if let Some(hook) = init.on_informational {
          let mut headers = HttpHeaders::new();
          headers.append("link", "</mock.css>; rel=preload");
          hook(&InformationalResponse { status: 103, status_text: "Early Hints".into(), version: HttpVersion::Http11, headers });
        }
        Ok(HttpResponse::new(200, "OK", "mock-ok"))
      })
    }
  }

  let seen = Arc::new(Mutex::new(Vec::<InformationalResponse>::new()));
  let seen_cb = Arc::clone(&seen);
  let hook: InformationalHook = Arc::new(move |info| seen_cb.lock().unwrap().push(info.clone()));

  // HttpConfig PartialEq, merge, and try_clone.
  let cfg1 = HttpConfig::new().on_informational(Arc::clone(&hook));
  let cfg2 = HttpConfig::new().on_informational(Arc::clone(&hook));
  assert_eq!(cfg1, cfg2);
  assert!(!cfg1.is_empty());
  let merged = HttpConfig::new().merge(&cfg1);
  assert_eq!(merged, cfg1);

  let rc = RequestConfig::new().on_informational(Arc::clone(&hook));
  let rc_cloned = rc.try_clone().expect("replayable clone");
  assert!(rc_cloned.on_informational.is_some());

  // Custom HttpTransport receives FetchInit::on_informational.
  let ctx = Context::new();
  let http = Http::register_with_transport(&ctx, HttpConfig::default(), Arc::new(MockInfoTransport)).expect("register");
  let resp = http.get("http://mock.test/early").on_informational(hook).send().await.expect("mock ok");
  assert_eq!(resp.status, 200);
  assert_eq!(resp.text().await.expect("mock body"), "mock-ok");
  let got = seen.lock().unwrap();
  assert_eq!(got.len(), 1);
  assert_eq!(got[0].status, 103);
  assert_eq!(got[0].headers.get("link"), Some("</mock.css>; rel=preload"));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn no_ka_requests_do_not_silently_retry_on_disconnect() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
  let port = listener.local_addr().unwrap().port();
  let put_hits = Arc::new(AtomicUsize::new(0));
  let del_hits = Arc::new(AtomicUsize::new(0));
  let get_hits = Arc::new(AtomicUsize::new(0));
  let (put_srv, del_srv, get_srv) = (Arc::clone(&put_hits), Arc::clone(&del_hits), Arc::clone(&get_hits));

  let server = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = listener.accept().await else { break };
      let (put_c, del_c, get_c) = (Arc::clone(&put_srv), Arc::clone(&del_srv), Arc::clone(&get_srv));
      tokio::spawn(async move {
        let Some((head, _, _)) = read_h1_request_full(&mut sock).await else { return };
        match request_path(&head) {
          "/put-info" => {
            put_c.fetch_add(1, Ordering::SeqCst);
            let _ = sock.write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n").await;
            let _ = sock.flush().await;
          }
          "/del-no-idle" => {
            del_c.fetch_add(1, Ordering::SeqCst);
          }
          "/get-zero-idle-timeout" => {
            get_c.fetch_add(1, Ordering::SeqCst);
          }
          _ => {}
        }
        // Close socket without a final response to simulate disconnect.
        drop(sock);
      });
    }
  });

  let (_ctx, http) = single_worker_http(HttpConfig::default());

  // 1. PUT with on_informational and retry=None: at most 1 attempt & 1 callback.
  let info_calls = Arc::new(AtomicUsize::new(0));
  let info_cb = Arc::clone(&info_calls);
  let err_put = http
    .put(format!("http://127.0.0.1:{port}/put-info"))
    .body("payload")
    .on_informational(Arc::new(move |_| {
      info_cb.fetch_add(1, Ordering::SeqCst);
    }))
    .send()
    .await
    .unwrap_err();
  assert!(!err_put.message().is_empty());
  assert_eq!(put_hits.load(Ordering::SeqCst), 1, "PUT with on_informational must not silently retry");
  assert_eq!(info_calls.load(Ordering::SeqCst), 1, "on_informational must fire at most once");

  // 2. DELETE with pool_max_idle_per_host(0) and retry=None: at most 1 attempt.
  let err_del = http.delete(format!("http://127.0.0.1:{port}/del-no-idle")).pool_max_idle_per_host(0).send().await.unwrap_err();
  assert!(!err_del.message().is_empty());
  assert_eq!(del_hits.load(Ordering::SeqCst), 1, "DELETE with pool_max_idle_per_host(0) must not silently retry");

  // 3. GET with pool_idle_timeout(0) and retry=None: at most 1 attempt.
  let err_get = http.get(format!("http://127.0.0.1:{port}/get-zero-idle-timeout")).pool_idle_timeout(0).send().await.unwrap_err();
  assert!(!err_get.message().is_empty());
  assert_eq!(get_hits.load(Ordering::SeqCst), 1, "GET with pool_idle_timeout(0) must not silently retry");

  server.abort();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn pooled_keep_alive_get_still_retries_once_on_stale_idle_connection() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
  let port = listener.local_addr().unwrap().port();
  let conns = Arc::new(AtomicUsize::new(0));
  let reqs = Arc::new(AtomicUsize::new(0));
  let (conns_srv, reqs_srv) = (Arc::clone(&conns), Arc::clone(&reqs));

  let server = tokio::spawn(async move {
    // First connection: serve 1 warm keep-alive response, then close on the 2nd request to simulate a stale idle socket.
    let (mut sock1, _) = listener.accept().await.expect("accept 1");
    conns_srv.fetch_add(1, Ordering::SeqCst);
    let _ = read_h1_request_full(&mut sock1).await.expect("req 1");
    reqs_srv.fetch_add(1, Ordering::SeqCst);
    sock1.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\nwarm").await.expect("write 1");
    sock1.flush().await.expect("flush 1");
    let _ = read_h1_request_full(&mut sock1).await;
    reqs_srv.fetch_add(1, Ordering::SeqCst);
    drop(sock1);

    // Second connection: opened by the single silent stale-connection retry.
    let (mut sock2, _) = listener.accept().await.expect("accept 2");
    conns_srv.fetch_add(1, Ordering::SeqCst);
    let _ = read_h1_request_full(&mut sock2).await.expect("req 3");
    reqs_srv.fetch_add(1, Ordering::SeqCst);
    sock2.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nrecovered").await.expect("write 2");
  });

  let (_ctx, http) = single_worker_http(HttpConfig::default());
  let url = format!("http://127.0.0.1:{port}/pooled");
  let r1 = http.get(&url).send().await.expect("warm ok");
  assert_eq!(r1.text().await.expect("warm body"), "warm");

  let r2 = http.get(&url).send().await.expect("stale retry ok");
  assert_eq!(r2.text().await.expect("recovered body"), "recovered");

  server.await.expect("server");
  assert_eq!(conns.load(Ordering::SeqCst), 2, "expected stale retry to open a second connection");
  assert_eq!(reqs.load(Ordering::SeqCst), 3, "expected 1 warm + 1 stale drop + 1 retry");
}

#[cfg(not(target_arch = "wasm32"))]
mod h2_info_wire {
  use std::sync::{Arc, Mutex};

  use cordis_http::{HttpConfig, HttpVersion, HttpVersionPolicy, InformationalHook, InformationalResponse};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::{TcpListener, TcpStream};
  use tokio::sync::Notify;

  use crate::common::{single_worker_http, timed};

  const FRAME_DATA: u8 = 0x00;
  const FRAME_HEADERS: u8 = 0x01;
  const FRAME_SETTINGS: u8 = 0x04;
  const FRAME_PING: u8 = 0x06;
  const FRAME_CONTINUATION: u8 = 0x09;

  const FLAG_END_STREAM: u8 = 0x01;
  const FLAG_ACK: u8 = 0x01;
  const FLAG_END_HEADERS: u8 = 0x04;
  const FLAG_PADDED: u8 = 0x08;
  const FLAG_PRIORITY: u8 = 0x20;

  fn build_h2_frame(ftype: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut out = Vec::with_capacity(9 + len);
    out.push(((len >> 16) & 0xFF) as u8);
    out.push(((len >> 8) & 0xFF) as u8);
    out.push((len & 0xFF) as u8);
    out.push(ftype);
    out.push(flags);
    out.extend_from_slice(&(stream_id & 0x7FFF_FFFF).to_be_bytes());
    out.extend_from_slice(payload);
    out
  }

  // RFC 7541 Appendix B Huffman codes for ASCII bytes used in test strings.
  fn huffman_code(b: u8) -> (u8, u32) {
    match b {
      b' ' => (6, 0x14),
      b'-' => (6, 0x16),
      b'.' => (6, 0x17),
      b'/' => (6, 0x18),
      b'0' => (5, 0x00),
      b'1' => (5, 0x01),
      b'2' => (5, 0x02),
      b'3' => (6, 0x19),
      b'4' => (6, 0x1a),
      b'5' => (6, 0x1b),
      b'6' => (6, 0x1c),
      b'7' => (6, 0x1d),
      b'8' => (6, 0x1e),
      b'9' => (6, 0x1f),
      b':' => (7, 0x5c),
      b';' => (8, 0xfb),
      b'<' => (15, 0x7ffc),
      b'=' => (6, 0x20),
      b'>' => (12, 0xffb),
      b'a' => (5, 0x03),
      b'b' => (6, 0x23),
      b'c' => (5, 0x04),
      b'd' => (6, 0x24),
      b'e' => (5, 0x05),
      b'f' => (6, 0x25),
      b'g' => (6, 0x26),
      b'h' => (6, 0x27),
      b'i' => (5, 0x06),
      b'j' => (7, 0x74),
      b'k' => (7, 0x75),
      b'l' => (6, 0x28),
      b'm' => (6, 0x29),
      b'n' => (6, 0x2a),
      b'o' => (5, 0x07),
      b'p' => (6, 0x2b),
      b'q' => (7, 0x76),
      b'r' => (6, 0x2c),
      b's' => (5, 0x08),
      b't' => (5, 0x09),
      b'u' => (6, 0x2d),
      b'v' => (7, 0x77),
      b'w' => (7, 0x78),
      b'x' => (7, 0x79),
      b'y' => (7, 0x7a),
      b'z' => (7, 0x7b),
      other => panic!("unexpected byte in test Huffman encoder: {other:#x}"),
    }
  }

  fn encode_huffman(src: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut acc = 0u64;
    let mut bits = 0u8;
    for &b in src {
      let (nbits, code) = huffman_code(b);
      acc = (acc << nbits) | u64::from(code);
      bits += nbits;
      while bits >= 8 {
        bits -= 8;
        out.push(((acc >> bits) & 0xFF) as u8);
      }
    }
    if bits > 0 {
      let pad = 8 - bits;
      out.push((((acc << pad) | ((1u64 << pad) - 1)) & 0xFF) as u8);
    }
    out
  }

  fn encode_hpack_int(dst: &mut Vec<u8>, prefix_mask: u8, prefix_bits: u8, mut val: usize) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if val < max_prefix {
      dst.push(prefix_mask | (val as u8));
    } else {
      dst.push(prefix_mask | (max_prefix as u8));
      val -= max_prefix;
      while val >= 128 {
        dst.push(((val & 0x7F) as u8) | 0x80);
        val >>= 7;
      }
      dst.push(val as u8);
    }
  }

  fn encode_hpack_str(dst: &mut Vec<u8>, bytes: &[u8], huffman: bool) {
    if huffman {
      let enc = encode_huffman(bytes);
      encode_hpack_int(dst, 0x80, 7, enc.len());
      dst.extend_from_slice(&enc);
    } else {
      encode_hpack_int(dst, 0x00, 7, bytes.len());
      dst.extend_from_slice(bytes);
    }
  }

  fn encode_literal_indexed_name(dst: &mut Vec<u8>, name_idx: usize, value: &[u8], incremental: bool, huffman: bool) {
    if incremental {
      encode_hpack_int(dst, 0x40, 6, name_idx);
    } else {
      encode_hpack_int(dst, 0x00, 4, name_idx);
    }
    encode_hpack_str(dst, value, huffman);
  }

  fn encode_literal_new_name(dst: &mut Vec<u8>, name: &[u8], value: &[u8], incremental: bool, huffman: bool) {
    dst.push(if incremental { 0x40 } else { 0x00 });
    encode_hpack_str(dst, name, huffman);
    encode_hpack_str(dst, value, huffman);
  }

  fn encode_indexed(dst: &mut Vec<u8>, idx: usize) {
    encode_hpack_int(dst, 0x80, 7, idx);
  }

  fn encode_table_size_update(dst: &mut Vec<u8>, new_size: usize) {
    encode_hpack_int(dst, 0x20, 5, new_size);
  }

  async fn accept_h2c_stream(sock: &mut TcpStream) -> u32 {
    let mut preface = [0u8; 24];
    sock.read_exact(&mut preface).await.expect("read h2 preface");
    assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");

    let srv_settings = build_h2_frame(FRAME_SETTINGS, 0x00, 0, &[]);
    sock.write_all(&srv_settings).await.expect("write server settings");
    sock.flush().await.expect("flush server settings");

    loop {
      let mut hdr = [0u8; 9];
      sock.read_exact(&mut hdr).await.expect("read client frame hdr");
      let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
      let ftype = hdr[3];
      let flags = hdr[4];
      let sid = u32::from_be_bytes([hdr[5] & 0x7F, hdr[6], hdr[7], hdr[8]]);
      let mut payload = vec![0u8; len];
      if len > 0 {
        sock.read_exact(&mut payload).await.expect("read client frame payload");
      }
      if ftype == FRAME_SETTINGS && (flags & FLAG_ACK) == 0 {
        let ack = build_h2_frame(FRAME_SETTINGS, FLAG_ACK, 0, &[]);
        sock.write_all(&ack).await.expect("write settings ack");
        sock.flush().await.expect("flush settings ack");
      } else if ftype == FRAME_HEADERS && sid != 0 {
        return sid;
      }
    }
  }

  #[tokio::test]
  async fn h2_info_reader_huffman_padded_priority_continuation_and_byte_split_reads() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().unwrap().port();
    let seen_103 = Arc::new(Notify::new());
    let seen_103_srv = Arc::clone(&seen_103);

    let server = tokio::spawn(async move {
      let (mut sock, _) = listener.accept().await.expect("accept");
      sock.set_nodelay(true).unwrap();
      let sid = accept_h2c_stream(&mut sock).await;

      // Build Huffman-encoded 103 Early Hints header block.
      let mut hblock = Vec::new();
      encode_literal_indexed_name(&mut hblock, 8, b"103", false, true);
      encode_literal_indexed_name(&mut hblock, 45, b"</assets/app.css>; rel=preload; as=style", true, true);
      encode_literal_new_name(&mut hblock, b"x-huff-hint", b"split-cont-ok", true, true);

      // Split header block across HEADERS (with PADDED + PRIORITY, no END_HEADERS) + 2 CONTINUATION frames.
      let split1 = hblock.len() / 3;
      let split2 = (hblock.len() * 2) / 3;
      let pad_len = 7usize;
      let mut first_payload = Vec::with_capacity(1 + 5 + split1 + pad_len);
      first_payload.push(pad_len as u8);
      // 5-byte PRIORITY: stream dependency = 0, weight = 16.
      first_payload.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x10]);
      first_payload.extend_from_slice(&hblock[..split1]);
      first_payload.extend(std::iter::repeat_n(0u8, pad_len));

      let mut wire = Vec::new();
      wire.extend_from_slice(&build_h2_frame(FRAME_HEADERS, FLAG_PADDED | FLAG_PRIORITY, sid, &first_payload));
      wire.extend_from_slice(&build_h2_frame(FRAME_CONTINUATION, 0x00, sid, &hblock[split1..split2]));
      wire.extend_from_slice(&build_h2_frame(FRAME_CONTINUATION, FLAG_END_HEADERS, sid, &hblock[split2..]));

      // Drip the entire 103 HEADERS + CONTINUATION sequence byte-by-byte to exercise split TCP reads.
      for &b in &wire {
        sock.write_all(&[b]).await.expect("write split byte");
        sock.flush().await.expect("flush split byte");
        tokio::task::yield_now().await;
      }

      // Prove on_informational fires before the final 200 OK is sent.
      seen_103_srv.notified().await;

      let mut f200 = build_h2_frame(FRAME_HEADERS, FLAG_END_HEADERS, sid, &[0x88]);
      f200.extend_from_slice(&build_h2_frame(FRAME_DATA, FLAG_END_STREAM, sid, b"huff-cont-ok"));
      sock.write_all(&f200).await.expect("write 200");
      sock.flush().await.expect("flush 200");
    });

    let (_ctx, http) = single_worker_http(HttpConfig { http_version: Some(HttpVersionPolicy::Http2PriorKnowledge), ..HttpConfig::default() });
    let frames: Arc<Mutex<Vec<InformationalResponse>>> = Arc::new(Mutex::new(Vec::new()));
    let frames_cb = Arc::clone(&frames);
    let seen_103_cb = Arc::clone(&seen_103);
    let hook: InformationalHook = Arc::new(move |info: &InformationalResponse| {
      frames_cb.lock().unwrap().push(info.clone());
      if info.status == 103 {
        seen_103_cb.notify_one();
      }
    });

    let resp = timed(http.get(format!("http://127.0.0.1:{port}/h2-huff")).on_informational(hook).send(), "h2 huffman+cont").await.expect("request ok");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text().await.expect("body"), "huff-cont-ok");
    server.await.expect("server");

    let got = frames.lock().unwrap().clone();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].status, 103);
    assert_eq!(got[0].version, HttpVersion::Http2);
    assert_eq!(got[0].headers.get("link"), Some("</assets/app.css>; rel=preload; as=style"));
    assert_eq!(got[0].headers.get("x-huff-hint"), Some("split-cont-ok"));
  }

  #[tokio::test]
  async fn h2_info_reader_dynamic_table_updates_reuse_eviction_and_multiple_103() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().unwrap().port();
    let seen_all = Arc::new(Notify::new());
    let seen_all_srv = Arc::clone(&seen_all);

    let server = tokio::spawn(async move {
      let (mut sock, _) = listener.accept().await.expect("accept");
      let sid = accept_h2c_stream(&mut sock).await;

      // 1st 103: insert `link: </first.css>` (size 4+12+32=48) then `x-dyn-a: alpha` (size 7+5+32=44).
      // After insertion: dyn[0] (idx 62) = x-dyn-a: alpha, dyn[1] (idx 63) = link: </first.css>.
      let mut h1 = Vec::new();
      encode_literal_indexed_name(&mut h1, 8, b"103", false, false);
      encode_literal_indexed_name(&mut h1, 45, b"</first.css>", true, false);
      encode_literal_new_name(&mut h1, b"x-dyn-a", b"alpha", true, true);
      sock.write_all(&build_h2_frame(FRAME_HEADERS, FLAG_END_HEADERS, sid, &h1)).await.unwrap();

      // Interleave a non-HEADERS frame (PING) between 103 responses.
      sock.write_all(&build_h2_frame(FRAME_PING, 0x00, 0, b"12345678")).await.unwrap();

      // 2nd 103: reuse both dynamic table entries by index (62 & 63).
      let mut h2 = Vec::new();
      encode_literal_indexed_name(&mut h2, 8, b"103", false, false);
      encode_indexed(&mut h2, 62); // x-dyn-a: alpha
      encode_indexed(&mut h2, 63); // link: </first.css>
      sock.write_all(&build_h2_frame(FRAME_HEADERS, FLAG_END_HEADERS, sid, &h2)).await.unwrap();

      // 3rd 103: RFC 7541 §4.2 table size update MUST appear at the start of the header block.
      // Shrinking max size to 48 evicts idx 63 (`link: </first.css>`) while keeping idx 62 (`x-dyn-a: alpha`).
      // Then inserting `x-dyn-b: beta` (43 bytes) evicts `x-dyn-a: alpha` (44+43=87 > 48) and becomes idx 62.
      let mut h3 = Vec::new();
      encode_table_size_update(&mut h3, 48);
      encode_literal_indexed_name(&mut h3, 8, b"103", false, false);
      encode_indexed(&mut h3, 62); // x-dyn-a: alpha (still present before x-dyn-b is inserted)
      encode_literal_new_name(&mut h3, b"x-dyn-b", b"beta", true, false);
      sock.write_all(&build_h2_frame(FRAME_HEADERS, FLAG_END_HEADERS, sid, &h3)).await.unwrap();

      // 4th 103: reuse idx 62 (which must now be `x-dyn-b: beta` after eviction).
      let mut h4 = Vec::new();
      encode_literal_indexed_name(&mut h4, 8, b"103", false, true);
      encode_indexed(&mut h4, 62);
      sock.write_all(&build_h2_frame(FRAME_HEADERS, FLAG_END_HEADERS, sid, &h4)).await.unwrap();
      sock.flush().await.unwrap();

      seen_all_srv.notified().await;

      let mut f200 = build_h2_frame(FRAME_HEADERS, FLAG_END_HEADERS, sid, &[0x88]);
      f200.extend_from_slice(&build_h2_frame(FRAME_DATA, FLAG_END_STREAM, sid, b"multi-103-ok"));
      sock.write_all(&f200).await.unwrap();
      sock.flush().await.unwrap();
      let mut drain = [0u8; 64];
      while let Ok(n) = sock.read(&mut drain).await {
        if n == 0 {
          break;
        }
      }
    });

    let (_ctx, http) = single_worker_http(HttpConfig { http_version: Some(HttpVersionPolicy::Http2PriorKnowledge), ..HttpConfig::default() });
    let frames: Arc<Mutex<Vec<InformationalResponse>>> = Arc::new(Mutex::new(Vec::new()));
    let frames_cb = Arc::clone(&frames);
    let seen_all_cb = Arc::clone(&seen_all);
    let hook: InformationalHook = Arc::new(move |info: &InformationalResponse| {
      let mut g = frames_cb.lock().unwrap();
      g.push(info.clone());
      if g.len() == 4 {
        seen_all_cb.notify_one();
      }
    });

    let resp = timed(http.get(format!("http://127.0.0.1:{port}/h2-dyn")).on_informational(hook).send(), "h2 dynamic table").await.expect("request ok");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text().await.expect("body"), "multi-103-ok");
    server.await.expect("server");

    let got = frames.lock().unwrap().clone();
    assert_eq!(got.len(), 4);
    assert_eq!(got[0].headers.get("link"), Some("</first.css>"));
    assert_eq!(got[0].headers.get("x-dyn-a"), Some("alpha"));
    assert_eq!(got[1].headers.get("x-dyn-a"), Some("alpha"));
    assert_eq!(got[1].headers.get("link"), Some("</first.css>"));
    assert_eq!(got[2].headers.get("x-dyn-a"), Some("alpha"));
    assert_eq!(got[2].headers.get("x-dyn-b"), Some("beta"));
    assert_eq!(got[3].headers.get("x-dyn-b"), Some("beta"));
    assert!(got[3].headers.get("x-dyn-a").is_none(), "evicted entry must not appear");
  }

  #[tokio::test]
  async fn h2_info_reader_rejects_invalid_huffman_padding_and_eos() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;

    // 1. Non-1 trailing padding bits: '0' is 5 bits (00000), followed by 000 instead of 111 -> 0x00.
    // 2. Overlong >7-bit padding: '0' (00000) + '111' -> 0x07, followed by 0xFF (8 trailing 1-bits).
    // 3. Literal EOS symbol (30 ones): [0xFF, 0xFF, 0xFF, 0xFF].
    let bad_cases: &[(&str, &[u8])] = &[("non-1 huffman padding", &[0x00]), ("overlong 8-bit huffman padding", &[0x07, 0xFF]), ("literal EOS symbol", &[0xFF, 0xFF, 0xFF, 0xFF])];

    for &(label, bad_huff_val) in bad_cases {
      let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
      let port = listener.local_addr().unwrap().port();
      let bad_bytes = bad_huff_val.to_vec();

      let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("accept");
        let sid = accept_h2c_stream(&mut sock).await;
        let mut hblock = Vec::new();
        encode_literal_indexed_name(&mut hblock, 8, b"103", false, false);
        // Literal header without indexing, new name "x-bad", Huffman-flagged malformed value.
        hblock.push(0x00);
        encode_hpack_str(&mut hblock, b"x-bad", false);
        encode_hpack_int(&mut hblock, 0x80, 7, bad_bytes.len());
        hblock.extend_from_slice(&bad_bytes);
        let _ = sock.write_all(&build_h2_frame(FRAME_HEADERS, FLAG_END_HEADERS, sid, &hblock)).await;
        let _ = sock.flush().await;
        let mut drain = [0u8; 64];
        while let Ok(n) = sock.read(&mut drain).await {
          if n == 0 {
            break;
          }
        }
      });

      let (_ctx, http) = single_worker_http(HttpConfig { http_version: Some(HttpVersionPolicy::Http2PriorKnowledge), ..HttpConfig::default() });
      let calls = Arc::new(Mutex::new(Vec::<u16>::new()));
      let calls_cb = Arc::clone(&calls);
      let hook: InformationalHook = Arc::new(move |info: &InformationalResponse| {
        calls_cb.lock().unwrap().push(info.status);
      });

      let err = timed(http.get(format!("http://127.0.0.1:{port}/bad-huff")).on_informational(hook).send(), label).await.expect_err(&format!("{label} must fail"));
      assert!(!err.message().is_empty());
      assert!(calls.lock().unwrap().is_empty(), "{label}: malformed Huffman 103 must not fire on_informational");
      server.await.expect("server");
    }
  }

  #[tokio::test]
  async fn h2_info_reader_concurrent_multiplexed_streams() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().unwrap().port();

    let server = tokio::spawn(async move {
      let mut tasks = Vec::new();
      for idx in 0..4usize {
        let (mut sock, _) = listener.accept().await.expect("accept");
        tasks.push(tokio::spawn(async move {
          let sid = accept_h2c_stream(&mut sock).await;
          let hint_val = format!("stream-hint-{idx}");
          let body_val = format!("stream-body-{idx}");

          let mut h103 = Vec::new();
          encode_literal_indexed_name(&mut h103, 8, b"103", false, true);
          encode_literal_new_name(&mut h103, b"x-stream-tag", hint_val.as_bytes(), true, true);
          let split = h103.len() / 2;
          let mut pad_payload = Vec::with_capacity(1 + split + 3);
          pad_payload.push(3);
          pad_payload.extend_from_slice(&h103[..split]);
          pad_payload.extend_from_slice(&[0, 0, 0]);

          sock.write_all(&build_h2_frame(FRAME_HEADERS, FLAG_PADDED, sid, &pad_payload)).await.unwrap();
          sock.write_all(&build_h2_frame(FRAME_CONTINUATION, FLAG_END_HEADERS, sid, &h103[split..])).await.unwrap();
          sock.write_all(&build_h2_frame(FRAME_PING, 0x00, 0, b"abcdefgh")).await.unwrap();

          let mut f200 = build_h2_frame(FRAME_HEADERS, FLAG_END_HEADERS, sid, &[0x88]);
          f200.extend_from_slice(&build_h2_frame(FRAME_DATA, FLAG_END_STREAM, sid, body_val.as_bytes()));
          sock.write_all(&f200).await.unwrap();
          sock.flush().await.unwrap();
          let mut drain = [0u8; 64];
          while let Ok(n) = sock.read(&mut drain).await {
            if n == 0 {
              break;
            }
          }
        }));
      }
      for t in tasks {
        t.await.expect("stream task");
      }
    });

    let (_ctx, http) = single_worker_http(HttpConfig { http_version: Some(HttpVersionPolicy::Http2PriorKnowledge), ..HttpConfig::default() });
    let run_one = |i: usize| {
      let http = http.clone();
      async move {
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_cb = Arc::clone(&seen);
        let resp = http
          .get(format!("http://127.0.0.1:{port}/mux-{i}"))
          .on_informational(Arc::new(move |info: &InformationalResponse| {
            if let Some(tag) = info.headers.get("x-stream-tag") {
              seen_cb.lock().unwrap().push(tag.to_owned());
            }
          }))
          .send()
          .await
          .expect("mux request ok");
        let body = resp.text().await.expect("mux body");
        let tags = seen.lock().unwrap().clone();
        (body, tags)
      }
    };

    let (r0, r1, r2, r3) = timed(async { tokio::join!(run_one(0), run_one(1), run_one(2), run_one(3)) }, "concurrent h2 streams").await;
    server.await.expect("server");

    for (body, tags) in [r0, r1, r2, r3] {
      let suffix = body.strip_prefix("stream-body-").expect("valid stream body");
      assert_eq!(tags, vec![format!("stream-hint-{suffix}")], "each concurrent stream must receive only its own 103 hint");
    }
  }

  #[tokio::test]
  async fn h2_info_reader_obs_text_and_settings_dynamic_table() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().unwrap().port();

    let server = tokio::spawn(async move {
      let (mut sock, _) = listener.accept().await.expect("accept");
      let sid = accept_h2c_stream(&mut sock).await;

      // 1. Send SETTINGS with SETTINGS_HEADER_TABLE_SIZE (0x01) = 256.
      let settings_payload: [u8; 6] = [0x00, 0x01, 0x00, 0x00, 0x01, 0x00];
      sock.write_all(&build_h2_frame(FRAME_SETTINGS, 0x00, 0, &settings_payload)).await.unwrap();

      // 2. Send first 103 Early Hints updating dynamic table size to 256, inserting x-dyn: synced (index 62), and carrying obs-text (0x80..=0xFF).
      let mut h103_a = Vec::new();
      encode_table_size_update(&mut h103_a, 256);
      encode_literal_indexed_name(&mut h103_a, 8, b"103", false, false);
      encode_literal_new_name(&mut h103_a, b"x-dyn", b"synced", true, false);
      encode_literal_new_name(&mut h103_a, b"x-latin1", b"caf\xe9", false, false);
      sock.write_all(&build_h2_frame(FRAME_HEADERS, FLAG_END_HEADERS, sid, &h103_a)).await.unwrap();

      // 3. Send second 103 Early Hints referencing dynamic table index 62.
      let mut h103_b = Vec::new();
      encode_literal_indexed_name(&mut h103_b, 8, b"103", false, false);
      encode_indexed(&mut h103_b, 62);
      sock.write_all(&build_h2_frame(FRAME_HEADERS, FLAG_END_HEADERS, sid, &h103_b)).await.unwrap();

      // 4. Send final 200 OK.
      let mut f200 = build_h2_frame(FRAME_HEADERS, FLAG_END_HEADERS, sid, &[0x88]);
      f200.extend_from_slice(&build_h2_frame(FRAME_DATA, FLAG_END_STREAM, sid, b"h2-dyn-ok"));
      sock.write_all(&f200).await.unwrap();
      sock.flush().await.unwrap();
      let mut drain = [0u8; 64];
      while let Ok(n) = sock.read(&mut drain).await {
        if n == 0 {
          break;
        }
      }
    });

    let (_ctx, http) = single_worker_http(HttpConfig { http_version: Some(HttpVersionPolicy::Http2PriorKnowledge), ..HttpConfig::default() });
    let captured = Arc::new(Mutex::new(Vec::<InformationalResponse>::new()));
    let cap_cb = Arc::clone(&captured);
    let resp = timed(
      http
        .get(format!("http://127.0.0.1:{port}/h2-dyn"))
        .on_informational(Arc::new(move |info| {
          cap_cb.lock().unwrap().push(info.clone());
        }))
        .send(),
      "h2 dyn+obs-text",
    )
    .await
    .expect("h2 request ok");
    assert_eq!(resp.text().await.unwrap(), "h2-dyn-ok");
    drop(http);
    server.await.expect("server");

    let infos = captured.lock().unwrap();
    assert_eq!(infos.len(), 2);
    assert_eq!(infos[0].status, 103);
    assert_eq!(infos[0].headers.get("x-dyn"), Some("synced"));
    assert_eq!(infos[0].headers.get_bytes("x-latin1"), Some(&b"caf\xe9"[..]), "H2 1xx must preserve RFC 9110 obs-text bytes");
    assert_eq!(infos[1].status, 103);
    assert_eq!(infos[1].headers.get("x-dyn"), Some("synced"), "second 103 must decode dynamic table entry after SETTINGS resize");
  }

  #[tokio::test]
  async fn on_informational_shared_hook_multiplexes_on_single_h2_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().unwrap().port();
    let conns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let conns_srv = Arc::clone(&conns);

    let server = tokio::spawn(async move {
      let (mut sock, _) = listener.accept().await.expect("accept");
      conns_srv.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
      let mut preface = [0u8; 24];
      sock.read_exact(&mut preface).await.unwrap();
      sock.write_all(&build_h2_frame(FRAME_SETTINGS, 0x00, 0, &[])).await.unwrap();
      sock.flush().await.unwrap();

      let mut handled = 0usize;
      while handled < 2 {
        let mut hdr = [0u8; 9];
        sock.read_exact(&mut hdr).await.unwrap();
        let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
        let ftype = hdr[3];
        let flags = hdr[4];
        let sid = u32::from_be_bytes([hdr[5] & 0x7F, hdr[6], hdr[7], hdr[8]]);
        let mut payload = vec![0u8; len];
        if len > 0 {
          sock.read_exact(&mut payload).await.unwrap();
        }
        if ftype == FRAME_SETTINGS && (flags & 0x01) == 0 {
          sock.write_all(&build_h2_frame(FRAME_SETTINGS, 0x01, 0, &[])).await.unwrap();
          sock.flush().await.unwrap();
        } else if ftype == FRAME_HEADERS && sid != 0 {
          handled += 1;
          let mut h103 = Vec::new();
          encode_literal_indexed_name(&mut h103, 8, b"103", false, false);
          encode_literal_new_name(&mut h103, b"x-hint", format!("h-{handled}").as_bytes(), false, false);
          sock.write_all(&build_h2_frame(FRAME_HEADERS, FLAG_END_HEADERS, sid, &h103)).await.unwrap();
          let mut f200 = build_h2_frame(FRAME_HEADERS, FLAG_END_HEADERS, sid, &[0x88]);
          f200.extend_from_slice(&build_h2_frame(FRAME_DATA, FLAG_END_STREAM, sid, format!("ok-{handled}").as_bytes()));
          sock.write_all(&f200).await.unwrap();
          sock.flush().await.unwrap();
        }
      }
      let mut drain = [0u8; 64];
      while let Ok(n) = sock.read(&mut drain).await {
        if n == 0 {
          break;
        }
      }
    });

    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_cb = Arc::clone(&seen);
    let shared_hook: InformationalHook = Arc::new(move |info| {
      if let Some(h) = info.headers.get("x-hint") {
        seen_cb.lock().unwrap().push(h.to_owned());
      }
    });
    let (_ctx, http) = single_worker_http(HttpConfig::default().http_version(HttpVersionPolicy::Http2PriorKnowledge).on_informational(shared_hook));
    let (r1, r2) = timed(async { tokio::join!(http.get(format!("http://127.0.0.1:{port}/m1")).send(), http.get(format!("http://127.0.0.1:{port}/m2")).send()) }, "shared hook h2 mux").await;
    let b1 = r1.unwrap().text().await.unwrap();
    let b2 = r2.unwrap().text().await.unwrap();
    assert!(matches!((b1.as_str(), b2.as_str()), ("ok-1", "ok-2") | ("ok-2", "ok-1")));
    drop(http);
    server.await.expect("server");
    assert_eq!(conns.load(std::sync::atomic::Ordering::Relaxed), 1, "shared on_informational hook must multiplex on a single H2 connection");
    let mut hints = seen.lock().unwrap().clone();
    hints.sort();
    assert_eq!(hints, vec!["h-1", "h-2"]);
  }
}

#[tokio::test]
async fn http1_on_informational_preserves_keepalive_and_obs_text_headers() {
  use tokio::io::AsyncReadExt;
  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
  let port = listener.local_addr().unwrap().port();
  let conns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
  let conns_srv = Arc::clone(&conns);

  let server = tokio::spawn(async move {
    let (mut sock, _) = listener.accept().await.expect("accept");
    conns_srv.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    for idx in 1..=2usize {
      let mut buf = Vec::new();
      let mut byte = [0u8; 1];
      while !buf.ends_with(b"\r\n\r\n") {
        let n = sock.read(&mut byte).await.unwrap();
        if n == 0 {
          return;
        }
        buf.push(byte[0]);
      }
      let mut h103 = Vec::from(&b"HTTP/1.1 103 Early Hints\r\nX-Latin1: caf\xe9\r\nX-Seq: "[..]);
      h103.extend_from_slice(idx.to_string().as_bytes());
      h103.extend_from_slice(b"\r\n\r\n");
      sock.write_all(&h103).await.unwrap();
      let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: keep-alive\r\n\r\nok{idx}");
      sock.write_all(resp.as_bytes()).await.unwrap();
      sock.flush().await.unwrap();
    }
  });

  let (_ctx, http) = single_worker_http(HttpConfig::default());
  for idx in 1..=2usize {
    let seen = Arc::new(Mutex::new(Vec::<InformationalResponse>::new()));
    let seen_cb = Arc::clone(&seen);
    let r = http.get(format!("http://127.0.0.1:{port}/ka-{idx}")).on_informational(Arc::new(move |info| seen_cb.lock().unwrap().push(info.clone()))).send().await.unwrap();
    assert_eq!(r.text().await.unwrap(), format!("ok{idx}"));
    let infos = seen.lock().unwrap();
    assert_eq!(infos.len(), 1);
    assert_eq!(infos[0].status, 103);
    assert_eq!(infos[0].headers.get("x-seq"), Some(idx.to_string().as_str()));
    assert_eq!(infos[0].headers.get_bytes("x-latin1"), Some(&b"caf\xe9"[..]), "H1 1xx must preserve RFC 9110 obs-text bytes");
  }
  drop(http);
  server.await.expect("server");
  assert_eq!(conns.load(std::sync::atomic::Ordering::Relaxed), 1, "sequential H1 requests with on_informational must reuse keep-alive connection");
}

#[tokio::test]
async fn expect_100_continue_proceed_reject_timeout_and_config_schema() {
  use tokio::io::AsyncReadExt;
  // 0. Config / RequestConfig / schema surface.
  let cfg = HttpConfig::new().expect_continue(true).expect_continue_timeout(250);
  assert_eq!(cfg.expect_continue, Some(true));
  assert_eq!(cfg.expect_continue_timeout, Some(250));
  let schema = cordis_http::config_schema();
  let schema_str = format!("{schema:?}");
  assert!(schema_str.contains("expect_continue"), "config_schema must include expect_continue");
  assert!(schema_str.contains("expect_continue_timeout"), "config_schema must include expect_continue_timeout");

  // 1. Server sends 100 Continue -> client releases body and receives 200 OK.
  let listener1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port1 = listener1.local_addr().unwrap().port();
  let srv1 = tokio::spawn(async move {
    let (mut sock, _) = listener1.accept().await.unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
      sock.read_exact(&mut b).await.unwrap();
      head.push(b[0]);
    }
    let head_str = String::from_utf8_lossy(&head).to_ascii_lowercase();
    assert!(head_str.contains("expect: 100-continue"), "missing Expect: 100-continue in {head_str}");
    assert!(head_str.contains("content-length: 11"), "missing Content-Length: 11 in {head_str}");
    sock.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.unwrap();
    sock.flush().await.unwrap();
    let mut body = [0u8; 11];
    sock.read_exact(&mut body).await.unwrap();
    assert_eq!(&body, b"hello-world");
    sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await.unwrap();
    sock.flush().await.unwrap();
  });

  let (_ctx, http) = single_worker_http(HttpConfig::default());
  let info_codes = Arc::new(Mutex::new(Vec::<u16>::new()));
  let info_cb = Arc::clone(&info_codes);
  let r1 = http
    .post(format!("http://127.0.0.1:{port1}/upload"))
    .expect_continue(true)
    .expect_continue_timeout(5_000)
    .on_informational(Arc::new(move |info| info_cb.lock().unwrap().push(info.status)))
    .body("hello-world")
    .send()
    .await
    .unwrap();
  assert_eq!(r1.status, 200);
  assert_eq!(r1.text().await.unwrap(), "ok");
  assert_eq!(*info_codes.lock().unwrap(), vec![100]);
  srv1.await.unwrap();

  // 2. Server immediately rejects with 417 Expectation Failed -> client skips body completely (0 body bytes sent).
  let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port2 = listener2.local_addr().unwrap().port();
  let body_bytes_received = Arc::new(std::sync::atomic::AtomicUsize::new(0));
  let recv_srv = Arc::clone(&body_bytes_received);
  let srv2 = tokio::spawn(async move {
    let (mut sock, _) = listener2.accept().await.unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
      sock.read_exact(&mut b).await.unwrap();
      head.push(b[0]);
    }
    sock.write_all(b"HTTP/1.1 417 Expectation Failed\r\nContent-Length: 8\r\nConnection: close\r\n\r\nrejected").await.unwrap();
    sock.flush().await.unwrap();
    let mut rest = Vec::new();
    let _ = sock.read_to_end(&mut rest).await;
    recv_srv.store(rest.len(), std::sync::atomic::Ordering::Relaxed);
  });

  let large_body = vec![b'X'; 32 * 1024];
  let r2 = http.post(format!("http://127.0.0.1:{port2}/reject")).expect_continue(true).expect_continue_timeout(5_000).body(large_body).send().await.unwrap();
  assert_eq!(r2.status, 417);
  assert_eq!(r2.text().await.unwrap(), "rejected");
  srv2.await.unwrap();
  assert_eq!(body_bytes_received.load(std::sync::atomic::Ordering::Relaxed), 0, "early 417 rejection must skip sending request body bytes");

  // 3. Server never sends 100 Continue -> expect_continue_timeout expires and client falls back to sending body.
  let listener3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port3 = listener3.local_addr().unwrap().port();
  let srv3 = tokio::spawn(async move {
    let (mut sock, _) = listener3.accept().await.unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
      sock.read_exact(&mut b).await.unwrap();
      head.push(b[0]);
    }
    let mut body = [0u8; 13];
    sock.read_exact(&mut body).await.unwrap();
    assert_eq!(&body, b"fallback-body");
    sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndone").await.unwrap();
    sock.flush().await.unwrap();
  });

  let r3 = http.post(format!("http://127.0.0.1:{port3}/fallback")).expect_continue(true).expect_continue_timeout(1).body("fallback-body").send().await.unwrap();
  assert_eq!(r3.status, 200);
  assert_eq!(r3.text().await.unwrap(), "done");
  srv3.await.unwrap();
}
