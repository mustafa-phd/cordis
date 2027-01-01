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
