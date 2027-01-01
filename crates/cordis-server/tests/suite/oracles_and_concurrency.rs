use crate::common::*;
use cordis_core::Context;
use cordis_server::ServerConfig;
#[cfg(feature = "acl")]
use cordis_server::acl::{self, AclConfig, AllowedHosts};
#[cfg(feature = "rate-limit")]
use cordis_server::rate_limit::{RateLimitConfig, RateLimitResult, RateLimitStore};
#[cfg(feature = "static-files")]
use cordis_server::static_files::{self, StaticConfig};
#[cfg(feature = "rate-limit")]
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
#[cfg(feature = "rate-limit")]
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(any(feature = "acl", feature = "static-files"))]
use tokio::sync::Barrier;
use tokio::sync::Notify;

struct SplitMix64(u64);
impl SplitMix64 {
  const fn new(seed: u64) -> Self {
    Self(seed)
  }
  fn next_u64(&mut self) -> u64 {
    self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = self.0;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
  }
  fn range(&mut self, lo: usize, hi: usize) -> usize {
    lo + (self.next_u64() as usize % (hi - lo))
  }
}

#[derive(Clone)]
struct LinearRoute {
  id: usize,
  method: &'static str,
  pattern: String,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SegRank {
  Wildcard,
  Param,
  Static,
}

type ParamList = Vec<(String, String)>;

// Linear-scan reference matcher encoding static > :param > *wildcard precedence.
fn linear_match(pattern: &str, path: &str) -> Option<(Vec<SegRank>, ParamList)> {
  let p_segs: Vec<&str> = pattern.trim_start_matches('/').split('/').filter(|s| !s.is_empty()).collect();
  let t_segs: Vec<&str> = path.trim_start_matches('/').split('/').filter(|s| !s.is_empty()).collect();
  let mut ranks = Vec::with_capacity(p_segs.len());
  let mut params = Vec::new();
  for (i, &p) in p_segs.iter().enumerate() {
    if let Some(name) = p.strip_prefix('*') {
      ranks.push(SegRank::Wildcard);
      let rest = if i < t_segs.len() { t_segs[i..].join("/") } else { String::new() };
      params.push((name.to_owned(), rest));
      return Some((ranks, params));
    }
    let &t = t_segs.get(i)?;
    if let Some(name) = p.strip_prefix(':') {
      ranks.push(SegRank::Param);
      params.push((name.to_owned(), t.to_owned()));
    } else if p == t {
      ranks.push(SegRank::Static);
    } else {
      return None;
    }
  }
  (p_segs.len() == t_segs.len()).then_some((ranks, params))
}

fn linear_resolve(routes: &[LinearRoute], method: &str, path: &str) -> (u16, String) {
  let mut best: Option<(Vec<SegRank>, usize, ParamList)> = None;
  let mut other_method_matched = false;
  for r in routes {
    let Some((ranks, params)) = linear_match(&r.pattern, path) else { continue };
    if r.method == method {
      let better = match &best {
        None => true,
        Some((br, bid, _)) => (&ranks, std::cmp::Reverse(r.id)) > (br, std::cmp::Reverse(*bid)),
      };
      if better {
        best = Some((ranks, r.id, params));
      }
    } else {
      other_method_matched = true;
    }
  }
  if let Some((_, id, params)) = best {
    let kv: Vec<String> = params.into_iter().map(|(k, v)| format!("{k}={v}")).collect();
    (200, format!("{id}:{}", kv.join(",")))
  } else if other_method_matched {
    (405, String::new())
  } else {
    (404, String::new())
  }
}

#[tokio::test]
async fn seeded_radix_router_differential_oracle_matches_linear_scan() {
  let (ctx, server) = in_mem(no_comp_cfg());
  let routes = vec![
    LinearRoute { id: 0, method: "GET", pattern: "/".into() },
    LinearRoute { id: 1, method: "GET", pattern: "/api/v1/health".into() },
    LinearRoute { id: 2, method: "POST", pattern: "/api/v1/health".into() },
    LinearRoute { id: 3, method: "GET", pattern: "/users/me".into() },
    LinearRoute { id: 4, method: "GET", pattern: "/users/:id".into() },
    LinearRoute { id: 5, method: "DELETE", pattern: "/users/:id".into() },
    LinearRoute { id: 6, method: "GET", pattern: "/users/:id/posts/latest".into() },
    LinearRoute { id: 7, method: "GET", pattern: "/users/:id/posts/:pid".into() },
    LinearRoute { id: 8, method: "PUT", pattern: "/users/:id/posts/:pid".into() },
    LinearRoute { id: 9, method: "GET", pattern: "/orgs/:org/repos/:repo/issues".into() },
    LinearRoute { id: 10, method: "GET", pattern: "/files/*path".into() },
    LinearRoute { id: 11, method: "GET", pattern: "/static/assets/*rest".into() },
  ];

  for r in &routes {
    let id = r.id;
    let param_names: Vec<String> = r.pattern.split('/').filter_map(|s| s.strip_prefix(':').or_else(|| s.strip_prefix('*')).map(str::to_owned)).collect();
    on_sync(&server, &ctx, r.method, r.pattern.clone(), move |req, res| {
      let kv: Vec<String> = param_names.iter().map(|n| format!("{n}={}", req.param(n).unwrap_or(""))).collect();
      res.text(format!("{id}:{}", kv.join(",")));
      Ok(())
    });
  }

  let methods = ["GET", "POST", "PUT", "DELETE"];
  let segs = ["api", "v1", "health", "users", "me", "42", "alice", "posts", "latest", "99", "orgs", "cordis", "repos", "core", "issues", "files", "static", "assets", "a", "b", "missing"];
  let mut rng = SplitMix64::new(0xA4D1_0001_2026_0001);

  for i in 0..320 {
    let method = methods[rng.range(0, methods.len())];
    let path = match i % 8 {
      0 => "/".to_owned(),
      1 => format!("/users/{}", segs[rng.range(0, segs.len())]),
      2 => format!("/users/{}/posts/{}", segs[rng.range(0, segs.len())], segs[rng.range(0, segs.len())]),
      3 => format!("/orgs/{}/repos/{}/issues", segs[rng.range(0, segs.len())], segs[rng.range(0, segs.len())]),
      4 => format!("/files/{}/{}", segs[rng.range(0, segs.len())], segs[rng.range(0, segs.len())]),
      5 => format!("/static/assets/{}/{}", segs[rng.range(0, segs.len())], segs[rng.range(0, segs.len())]),
      6 => "/api/v1/health".to_owned(),
      _ => {
        let depth = rng.range(1, 5);
        let mut p = String::new();
        for _ in 0..depth {
          p.push('/');
          p.push_str(segs[rng.range(0, segs.len())]);
        }
        p
      }
    };

    let resp = server.inject(cordis_server::Request::new(method, path.clone(), cordis_server::Headers::new(), None, cordis_server::BodyLimit::default())).await;
    let (exp_status, exp_body) = linear_resolve(&routes, method, &path);
    assert_eq!(resp.status, exp_status, "probe {i}: {method} {path}");
    if exp_status == 200 {
      assert_eq!(resp.into_text().await.unwrap(), exp_body, "probe {i}: {method} {path}");
    }
  }
  dispose(&ctx).await;
}

#[cfg(feature = "rate-limit")]
#[test]
fn seeded_rate_limit_store_differential_oracle_matches_hashmap_model() {
  let mut rng = SplitMix64::new(0xA4D1_0002_2026_0002);
  let base = Instant::now();

  for case in 0..6 {
    let max = (rng.range(1, 8)) as u64;
    let window_ms = (rng.range(500, 3_000)) as u64;
    let win = Duration::from_millis(window_ms);
    let store: RateLimitStore<Arc<str>> = RateLimitStore::new(&RateLimitConfig { max, window_ms, max_keys: 4096, ..Default::default() });
    let mut model: HashMap<String, (u64, Instant)> = HashMap::new();
    let mut now = base;

    for step in 0..400 {
      now += Duration::from_millis(rng.range(0, 600) as u64);
      let key = format!("client-{}", rng.range(0, 32));
      let got = store.check_at(key.as_str(), now);

      let exp = match model.get_mut(&key) {
        Some((count, exp_at)) if now < *exp_at => {
          let allowed = *count < max;
          if allowed {
            *count += 1;
          }
          RateLimitResult { allowed, limit: max, remaining: max.saturating_sub(*count), reset_secs: (*exp_at - now).as_secs().max(1) }
        }
        _ => {
          let exp_at = now + win;
          model.insert(key.clone(), (1, exp_at));
          RateLimitResult { allowed: true, limit: max, remaining: max.saturating_sub(1), reset_secs: (exp_at - now).as_secs().max(1) }
        }
      };
      assert_eq!(got, exp, "case {case} step {step} key={key:?} max={max} window_ms={window_ms}");
    }
  }

  // Also verify max == 0 always denies and tight max_keys never panics or exceeds limit.
  let zero: RateLimitStore<Arc<str>> = RateLimitStore::new(&RateLimitConfig { max: 0, window_ms: 2_000, max_keys: 16, ..Default::default() });
  let z = zero.check_at("any", base);
  assert!(!z.allowed && z.limit == 0 && z.remaining == 0 && z.reset_secs >= 1);

  let tight: RateLimitStore<Arc<str>> = RateLimitStore::new(&RateLimitConfig { max: 2, window_ms: 1_000, max_keys: 16, ..Default::default() });
  for i in 0..200 {
    let k = format!("k-{i}");
    let r = tight.check_at(k.as_str(), base + Duration::from_millis(i as u64 * 10));
    assert_eq!(r.limit, 2);
    assert!(r.remaining <= 2);
  }
}

#[tokio::test]
async fn live_tcp_http1_mid_body_graceful_server_close_drains_cleanly() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig { host: "127.0.0.1".into(), port: 0, close_timeout_ms: Some(5_000), ..no_comp_cfg() }).await;
  let port = server.port();

  let entered = Arc::new(Notify::new());
  let entered_h = Arc::clone(&entered);
  server
    .post_async(&ctx, "/echo", move |req, res| {
      let entered_h = Arc::clone(&entered_h);
      async move {
        entered_h.notify_one();
        let body = req.text().await?;
        res.text(body);
        Ok(())
      }
    })
    .unwrap();

  let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
  stream.write_all(b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhello").await.unwrap();
  stream.flush().await.unwrap();

  tokio::time::timeout(Duration::from_secs(5), entered.notified()).await.expect("handler entered");

  let close_srv = server.clone();
  let close_task = tokio::spawn(async move { close_srv.close().await });
  tokio::task::yield_now().await;

  stream.write_all(b"world").await.unwrap();
  stream.flush().await.unwrap();

  let mut raw = Vec::new();
  tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut raw)).await.expect("read http1 response").unwrap();
  let resp_text = String::from_utf8(raw).unwrap();
  assert!(resp_text.starts_with("HTTP/1.1 200 OK\r\n"), "unexpected HTTP/1.1 response: {resp_text:?}");
  assert!(resp_text.ends_with("\r\n\r\nhelloworld"), "expected drained body, got: {resp_text:?}");

  tokio::time::timeout(Duration::from_secs(5), close_task).await.expect("close joined").unwrap();
  dispose(&ctx).await;
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn live_tcp_http2_mid_body_graceful_server_close_drains_cleanly() {
  let (ctx, server, cert_pem) = start_h2_server(|cfg| {
    cfg.close_timeout_ms = Some(5_000);
    cfg.compression.enabled = false;
  })
  .await;
  let port = server.port();

  let entered = Arc::new(Notify::new());
  let entered_h = Arc::clone(&entered);
  server
    .post_async(&ctx, "/echo-h2", move |req, res| {
      let entered_h = Arc::clone(&entered_h);
      async move {
        entered_h.notify_one();
        let body = req.text().await?;
        res.text(body);
        Ok(())
      }
    })
    .unwrap();

  let send_second_half = Arc::new(Notify::new());
  let send_second_half_c = Arc::clone(&send_second_half);
  let (tx, rx) = tokio::sync::oneshot::channel();
  std::thread::spawn(move || {
    ntex::rt::System::new("h2-close-drain-test", ntex::rt::DefaultRuntime).block_on(async move {
      let rcfg = cordis_http::build_rustls_client_config(&cordis_http::HttpTlsConfig::new().with_custom_ca_pem(cert_pem), vec![b"h2".to_vec()]).unwrap();
      let connector = ntex::service::Pipeline::new(ntex::SharedCfg::new("h2-drain").build(), ntex::tls::rustls::TlsConnector::from(rcfg));
      let io = connector.call(ntex::connect::Connect::new(format!("localhost:{port}"))).await.expect("tls connect");

      let mut hpack = Vec::new();
      let push_hdr = |buf: &mut Vec<u8>, name: &[u8], val: &[u8]| {
        buf.push(0x00);
        buf.push(name.len() as u8);
        buf.extend_from_slice(name);
        buf.push(val.len() as u8);
        buf.extend_from_slice(val);
      };
      push_hdr(&mut hpack, b":method", b"POST");
      push_hdr(&mut hpack, b":scheme", b"https");
      push_hdr(&mut hpack, b":path", b"/echo-h2");
      push_hdr(&mut hpack, b":authority", format!("localhost:{port}").as_bytes());
      push_hdr(&mut hpack, b"content-length", b"10");

      let mut wire = Vec::new();
      wire.extend_from_slice(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
      wire.extend_from_slice(&[0, 0, 0, 0x04, 0x00, 0, 0, 0, 0]); // empty SETTINGS
      let hlen = hpack.len() as u32;
      // HEADERS: flags = 0x04 (END_HEADERS only, no END_STREAM), stream 1
      wire.extend_from_slice(&[(hlen >> 16) as u8, (hlen >> 8) as u8, hlen as u8, 0x01, 0x04, 0, 0, 0, 1]);
      wire.extend_from_slice(&hpack);
      // First DATA frame: "hello" (5 bytes), flags = 0x00 (no END_STREAM), stream 1
      wire.extend_from_slice(&[0, 0, 5, 0x00, 0x00, 0, 0, 0, 1]);
      wire.extend_from_slice(b"hello");
      io.send(ntex::util::Bytes::from(wire), &ntex::codec::BytesCodec).await.expect("send h2 part 1");

      send_second_half_c.notified().await;

      // Final DATA frame: "world" (5 bytes), flags = 0x01 (END_STREAM), stream 1
      let mut tail = Vec::with_capacity(14);
      tail.extend_from_slice(&[0, 0, 5, 0x00, 0x01, 0, 0, 0, 1]);
      tail.extend_from_slice(b"world");
      io.send(ntex::util::Bytes::from(tail), &ntex::codec::BytesCodec).await.expect("send h2 part 2");

      let mut buf = Vec::new();
      let mut status_ok = false;
      let mut body = Vec::new();
      while let Ok(Some(chunk)) = io.recv(&ntex::codec::BytesCodec).await {
        buf.extend_from_slice(&chunk);
        let mut pos = 0usize;
        let mut done = false;
        while pos + 9 <= buf.len() {
          let flen = ((buf[pos] as usize) << 16) | ((buf[pos + 1] as usize) << 8) | (buf[pos + 2] as usize);
          if pos + 9 + flen > buf.len() {
            break;
          }
          let ftype = buf[pos + 3];
          let flags = buf[pos + 4];
          let sid = u32::from_be_bytes([buf[pos + 5] & 0x7f, buf[pos + 6], buf[pos + 7], buf[pos + 8]]);
          let payload = &buf[pos + 9..pos + 9 + flen];
          if sid == 1 && ftype == 0x01 && payload.first() == Some(&0x88) {
            status_ok = true;
          } else if sid == 1 && ftype == 0x00 {
            body.extend_from_slice(payload);
            if (flags & 0x01) != 0 {
              done = true;
            }
          }
          pos += 9 + flen;
        }
        buf.drain(..pos);
        if done {
          break;
        }
      }
      let _ = tx.send((status_ok, String::from_utf8(body).unwrap()));
    });
  });

  tokio::time::timeout(Duration::from_secs(5), entered.notified()).await.expect("h2 handler entered");

  let close_srv = server.clone();
  let close_task = tokio::spawn(async move { close_srv.close().await });
  tokio::task::yield_now().await;

  send_second_half.notify_one();

  let (status_ok, body) = tokio::time::timeout(Duration::from_secs(5), rx).await.expect("h2 response").unwrap();
  assert!(status_ok, "expected HTTP/2 200 status");
  assert_eq!(body, "helloworld");

  tokio::time::timeout(Duration::from_secs(5), close_task).await.expect("h2 close joined").unwrap();
  dispose(&ctx).await;
}

#[cfg(feature = "acl")]
#[tokio::test]
async fn concurrent_acl_register_and_disposal_under_load() {
  let (ctx, server) = start_no_comp().await;
  text_route(&server, &ctx, "GET", "/ping", "pong");

  let barrier = Arc::new(Barrier::new(5));
  let mut tasks = Vec::new();

  // 2 churn tasks repeatedly registering & disposing ACL guards
  for _ in 0..2 {
    let b = Arc::clone(&barrier);
    let c = ctx.clone();
    tasks.push(tokio::spawn(async move {
      b.wait().await;
      for i in 0..25 {
        let cfg = AclConfig { allowed_hosts: Some(AllowedHosts::List(vec![if i % 2 == 0 { "allowed.test".into() } else { "*.allowed.test".into() }])), deny_hosts: vec!["blocked.test".into()] };
        let disp = acl::register(&c, cfg).unwrap();
        tokio::task::yield_now().await;
        disp.dispose().await.unwrap();
      }
    }));
  }

  // 3 request worker tasks hammering allowed & blocked hosts concurrently
  for w in 0..3 {
    let b = Arc::clone(&barrier);
    let s = server.clone();
    tasks.push(tokio::spawn(async move {
      b.wait().await;
      for i in 0..40 {
        let host = if (i + w) % 2 == 0 { "allowed.test" } else { "blocked.test" };
        let resp = send_get_hdr(&s, "/ping", "host", host).await;
        assert!(matches!(resp.status, 200 | 404), "unexpected status {} for host={host}", resp.status);
      }
    }));
  }

  for t in tasks {
    t.await.unwrap();
  }

  // After all ACL registrations are disposed, any host reaches /ping cleanly.
  let after = send_get_hdr(&server, "/ping", "host", "blocked.test").await;
  assert_eq!((after.status, after.text().as_str()), (200, "pong"));
  dispose(&ctx).await;
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn concurrent_static_files_register_and_disposal_under_load() {
  let tmp = TempDir::new("concurrent-static-dispose");
  std::fs::write(tmp.path().join("asset.txt"), b"static-payload").unwrap();
  let root = tmp.path().to_string_lossy().into_owned();

  let (ctx, server) = start_no_comp().await;
  let fs = cordis_fs::Fs::new();
  let _mount = fs.mount("file:///", Arc::new(cordis_fs::LocalFs::new())).unwrap();
  ctx.provide(Arc::new(fs)).unwrap();
  text_route(&server, &ctx, "GET", "/fallback", "route-ok");

  let barrier = Arc::new(Barrier::new(5));
  let mut tasks = Vec::new();

  for _ in 0..2 {
    let b = Arc::clone(&barrier);
    let c = ctx.clone();
    let r = root.clone();
    tasks.push(tokio::spawn(async move {
      b.wait().await;
      for _ in 0..20 {
        let disp = static_files::register(&c, StaticConfig::new(r.clone())).unwrap();
        tokio::task::yield_now().await;
        disp.dispose();
      }
    }));
  }

  for w in 0..3 {
    let b = Arc::clone(&barrier);
    let s = server.clone();
    tasks.push(tokio::spawn(async move {
      b.wait().await;
      for i in 0..30 {
        let path = if (i + w) % 2 == 0 { "/asset.txt" } else { "/fallback" };
        let resp = send_get(&s, path).await;
        if path == "/fallback" {
          assert_eq!((resp.status, resp.text().as_str()), (200, "route-ok"));
        } else {
          assert!(matches!(resp.status, 200 | 404), "unexpected status {} for {path}", resp.status);
        }
      }
    }));
  }

  for t in tasks {
    t.await.unwrap();
  }

  // After all static_files registrations are disposed, /asset.txt is 404 and /fallback still works.
  assert_eq!(send_get(&server, "/asset.txt").await.status, 404);
  let fb = send_get(&server, "/fallback").await;
  assert_eq!((fb.status, fb.text().as_str()), (200, "route-ok"));
  dispose(&ctx).await;
}
