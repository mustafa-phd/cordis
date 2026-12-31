use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use cordis_core::Context;
use cordis_server::{Request, RouteOptions, Server, ServerConfig, ServerError};
use tokio::sync::Notify;

#[tokio::test]
async fn context_attached_state_named_routes_decompression_and_clone() {
  let ctx = Context::new();
  let cfg = ServerConfig {
    request_id_header: Some("x-request-id".into()),
    #[cfg(feature = "compression")]
    request_decompression: cordis_server::RequestDecompressionConfig { enabled: true, ..cordis_server::RequestDecompressionConfig::default() },
    ..ServerConfig::default()
  };
  let srv = Server::new_in_memory(&ctx, cfg).unwrap();
  srv.with_state(12345u64);
  srv
    .on_with_options(&ctx, "POST", "/items/:id", RouteOptions { name: Some("item_show".into()), ..RouteOptions::new() }, |req, res| async move {
      assert!(req.has_state::<u64>());
      assert_eq!(*req.state::<u64>().unwrap(), 12345);
      assert_eq!(req.url_for("item_show", [("id", "99")]).unwrap(), "/items/99");
      req.insert_ext("ext-ok".to_owned());

      // Trigger RequestInner::clone via Arc::make_mut (with_header) and verify all context is preserved.
      let cloned = req.clone().with_header("x-cloned", "1");
      assert!(cloned.has_state::<u64>());
      assert_eq!(*cloned.state::<u64>().unwrap(), 12345);
      assert_eq!(cloned.url_for("item_show", [("id", "77")]).unwrap(), "/items/77");
      assert_eq!(cloned.ext::<String>().as_deref().map(String::as_str), Some("ext-ok"));

      let body = cloned.text().await?;
      res.text(format!("{body}:{}", cloned.url_for("item_show", [("id", "42")])?));
      Ok(())
    })
    .unwrap();

  let plain = srv.inject(Request::post("/items/1").with_text("hello")).await;
  assert_eq!(plain.status, 200);
  assert_eq!(plain.body.as_bytes(), Some(&b"hello:/items/42"[..]));
  assert!(plain.headers.get("x-request-id").is_some());

  #[cfg(feature = "compression")]
  {
    let gz = cordis_http::codec::compress_bytes(cordis_server::CompressionEncoding::Gzip, b"compressed-payload").unwrap();
    let resp = srv.inject(Request::post("/items/2").with_header("content-encoding", "gzip").with_body(gz)).await;
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body.as_bytes(), Some(&b"compressed-payload:/items/42"[..]));
  }
}

#[tokio::test]
async fn server_close_drains_concurrent_in_flight_requests() {
  let ctx = Context::new();
  let cfg = ServerConfig { request_id_header: Some("x-request-id".into()), close_timeout_ms: Some(5_000), return_503_on_closing: true, ..ServerConfig::default() };
  let srv = Server::new_in_memory(&ctx, cfg).unwrap();

  const N: usize = 8;
  let entered = Arc::new(AtomicUsize::new(0));
  let all_entered = Arc::new(Notify::new());
  let release = Arc::new(Notify::new());

  let entered_c = Arc::clone(&entered);
  let all_entered_c = Arc::clone(&all_entered);
  let release_c = Arc::clone(&release);
  srv
    .get_async(&ctx, "/slow", move |_req, res| {
      let entered = Arc::clone(&entered_c);
      let all_entered = Arc::clone(&all_entered_c);
      let release = Arc::clone(&release_c);
      async move {
        let notified = release.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if entered.fetch_add(1, Ordering::AcqRel) + 1 == N {
          all_entered.notify_one();
        }
        notified.await;
        res.text("done");
        Ok(())
      }
    })
    .unwrap();

  let mut tasks = Vec::with_capacity(N);
  for _ in 0..N {
    let s = srv.clone();
    tasks.push(tokio::spawn(async move { s.inject(Request::get("/slow")).await }));
  }
  all_entered.notified().await;

  let srv_close = srv.clone();
  let close_task = tokio::spawn(async move { srv_close.close().await });
  tokio::task::yield_now().await;
  assert!(!close_task.is_finished(), "close must wait for in-flight requests to drain");

  release.notify_waiters();
  let mut ids = std::collections::HashSet::new();
  for t in tasks {
    let r = t.await.unwrap();
    assert_eq!(r.status, 200);
    ids.insert(r.headers.get("x-request-id").unwrap().to_owned());
  }
  assert_eq!(ids.len(), N, "concurrent requests must receive unique request IDs");
  close_task.await.unwrap();

  let after = srv.inject(Request::get("/slow")).await;
  assert_eq!(after.status, 503);
}

#[tokio::test]
async fn dynamic_routes_1_to_12_params_inline_and_heap_spill() {
  let ctx = Context::new();
  let srv = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();

  for n in 1..=12usize {
    let mut pattern = format!("/p{n}");
    for i in 0..n {
      pattern.push_str(&format!("/:k{i}"));
    }
    srv
      .get_async(&ctx, pattern, move |req, res| async move {
        let joined = (0..n).map(|i| req.param(&format!("k{i}")).unwrap_or("MISSING")).collect::<Vec<_>>().join(",");
        res.text(joined);
        Ok(())
      })
      .unwrap();
  }

  for n in 1..=12usize {
    let vals: Vec<String> = (0..n).map(|i| format!("segment-val-{i:02}")).collect();
    let path = format!("/p{n}/{}", vals.join("/"));
    let resp = srv.inject(Request::get(path)).await;
    assert_eq!(resp.status, 200);
    assert_eq!(std::str::from_utf8(resp.body.as_bytes().unwrap()).unwrap(), vals.join(","));
  }
}

#[tokio::test]
async fn inline_multi_separator_swar_and_backtracking() {
  let ctx = Context::new();
  let srv = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();

  srv
    .get_async(&ctx, "/coords/:lat-:lng@:alt", |req, res| async move {
      let body = format!("{}:{}:{}", req.param("lat").unwrap_or(""), req.param("lng").unwrap_or(""), req.param("alt").unwrap_or(""));
      res.text(body);
      Ok(())
    })
    .unwrap();
  srv
    .get_async(&ctx, "/coords/:raw", |req, res| async move {
      res.text(format!("fallback:{}", req.param("raw").unwrap_or("")));
      Ok(())
    })
    .unwrap();
  srv
    .post_async(&ctx, "/only-post/pre-:a-:b-suf", |_req, res| async move {
      res.text("posted");
      Ok(())
    })
    .unwrap();

  // Long segments (>8 bytes) exercising SWAR scanning in InlineMatcher::match_seg
  let ok = srv.inject(Request::get("/coords/37.77492950--122.41941550@1000.25")).await;
  assert_eq!(ok.status, 200);
  assert_eq!(ok.body.as_bytes(), Some(&b"37.77492950:-122.41941550:1000.25"[..]));

  // Partial inline match (has '-' but missing '@') must truncate captures and fall back cleanly to :raw
  let fb = srv.inject(Request::get("/coords/long-prefix-without-at-sign")).await;
  assert_eq!(fb.status, 200);
  assert_eq!(fb.body.as_bytes(), Some(&b"fallback:long-prefix-without-at-sign"[..]));

  // Wrong method on inline matcher exercises matches_no_cap SWAR path -> 405
  let mna = srv.inject(Request::get("/only-post/pre-longsegmentA-longsegmentB-suf")).await;
  assert_eq!(mna.status, 405);
  assert!(mna.headers.get("allow").unwrap().contains("POST"));
}

#[tokio::test]
async fn nested_prefix_fallbacks_and_scoped_error_hooks_order() {
  let ctx = Context::new();
  let srv = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();

  let fb_trace = Arc::new(Mutex::new(Vec::<&'static str>::new()));
  for (prefix, tag, finalize) in [("/", "root-1", false), ("/", "root-2", false), ("/api", "api-1", true), ("/api", "api-2", false), ("/api/v1", "v1-1", false), ("/api/v1", "v1-2", false)] {
    let trace = Arc::clone(&fb_trace);
    srv
      .group(&ctx, prefix)
      .fallback_async(move |_req, res| {
        let trace = Arc::clone(&trace);
        async move {
          trace.lock().unwrap().push(tag);
          if finalize {
            res.status(200).text(tag);
          }
          Ok(())
        }
      })
      .unwrap();
  }

  // Normal path: longest-first, descending registration ID within same prefix, stops once api-1 finalizes
  let r1 = srv.inject(Request::get("/api/v1/missing")).await;
  assert_eq!(r1.status, 200);
  assert_eq!(r1.body.as_bytes(), Some(&b"api-1"[..]));
  assert_eq!(*fb_trace.lock().unwrap(), vec!["v1-2", "v1-1", "api-2", "api-1"]);

  // Double-slash path exercises Cow::Owned normalization in PrefixMatchIter
  fb_trace.lock().unwrap().clear();
  let r2 = srv.inject(Request::get("/api//v1///missing/")).await;
  assert_eq!(r2.status, 200);
  assert_eq!(r2.body.as_bytes(), Some(&b"api-1"[..]));
  assert_eq!(*fb_trace.lock().unwrap(), vec!["v1-2", "v1-1", "api-2", "api-1"]);

  // Scoped error hooks: longest-first, descending ID, stops on finalize
  let err_trace = Arc::new(Mutex::new(Vec::<&'static str>::new()));
  for (prefix, tag, finalize) in [("/", "err-root", false), ("/api", "err-api-1", true), ("/api", "err-api-2", false), ("/api/v1", "err-v1", false)] {
    let trace = Arc::clone(&err_trace);
    srv
      .group(&ctx, prefix)
      .on_error(move |_err, _req, res| {
        let trace = Arc::clone(&trace);
        async move {
          trace.lock().unwrap().push(tag);
          if finalize {
            res.status(502).text(tag);
          }
          Ok(())
        }
      })
      .unwrap();
  }
  srv.get_async(&ctx, "/api/v1/boom", |_req, _res| async move { Err(ServerError::bad_request("boom")) }).unwrap();

  let er = srv.inject(Request::get("/api/v1/boom")).await;
  assert_eq!(er.status, 502);
  assert_eq!(er.body.as_bytes(), Some(&b"err-api-1"[..]));
  assert_eq!(*err_trace.lock().unwrap(), vec!["err-v1", "err-api-2", "err-api-1"]);
}

#[tokio::test]
async fn url_for_0_to_12_params_and_duplicate_keys() {
  let ctx = Context::new();
  let srv = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();

  for n in [0usize, 1, 4, 8, 9, 12] {
    let mut pattern = format!("/u{n}");
    for i in 0..n {
      pattern.push_str(&format!("/:p{i}"));
    }
    srv
      .on_with_options(&ctx, "GET", pattern, RouteOptions { name: Some(format!("route_{n}")), ..RouteOptions::new() }, |_req, res| async move {
        res.text("ok");
        Ok(())
      })
      .unwrap();
  }

  for n in [0usize, 1, 4, 8, 9, 12] {
    let pairs: Vec<(String, String)> = (0..n).map(|i| (format!("p{i}"), format!("v{i}"))).collect();
    let expected = if n == 0 { "/u0".to_owned() } else { format!("/u{n}/{}", (0..n).map(|i| format!("v{i}")).collect::<Vec<_>>().join("/")) };
    assert_eq!(srv.url_for(&format!("route_{n}"), pairs).unwrap(), expected);
  }

  // Duplicate keys (last-wins) in both inline (<=8) and heap-spill (>8) paths
  let dup_inline = srv.url_for("route_4", [("p0", "old"), ("p1", "1"), ("p2", "2"), ("p3", "3"), ("p0", "new")]).unwrap();
  assert_eq!(dup_inline, "/u4/new/1/2/3");

  let mut dup_spill: Vec<(String, String)> = (0..12).map(|i| (format!("p{i}"), format!("v{i}"))).collect();
  dup_spill.push(("p0".into(), "override0".into()));
  dup_spill.push(("p11".into(), "override11".into()));
  assert_eq!(srv.url_for("route_12", dup_spill).unwrap(), "/u12/override0/v1/v2/v3/v4/v5/v6/v7/v8/v9/v10/override11");
}
