#[cfg(feature = "tls")]
use crate::common::start_h2_server;
use crate::common::{connect_loopback, dispose, start_with, timed};
use cordis_core::Context;
use cordis_server::{Request, Server, ServerConfig};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;

async fn read_until_double_crlf(stream: &mut tokio::net::TcpStream, buf: &mut Vec<u8>) -> String {
  loop {
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
      let head = String::from_utf8(buf[..pos + 4].to_vec()).expect("utf8 http head");
      buf.drain(..pos + 4);
      return head;
    }
    let mut tmp = [0u8; 1024];
    let n = timed(stream.read(&mut tmp), "read http head").await.expect("tcp read");
    assert!(n > 0, "unexpected EOF before header terminator; buffered={:?}", String::from_utf8_lossy(buf));
    buf.extend_from_slice(&tmp[..n]);
  }
}

async fn read_exact_from_buf(stream: &mut tokio::net::TcpStream, buf: &mut Vec<u8>, len: usize) -> Vec<u8> {
  while buf.len() < len {
    let mut tmp = [0u8; 1024];
    let n = timed(stream.read(&mut tmp), "read http body").await.expect("tcp read");
    assert!(n > 0, "unexpected EOF reading body");
    buf.extend_from_slice(&tmp[..n]);
  }
  buf.drain(..len).collect()
}

fn parse_content_length(head: &str) -> usize {
  head
    .lines()
    .find_map(|l| {
      let (k, v) = l.split_once(':')?;
      k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok()).flatten()
    })
    .expect("content-length header")
}

#[tokio::test]
async fn inject_records_early_hints_and_rejects_invalid_forbidden_capped_and_finalized() {
  let ctx = Context::new();
  let srv = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
  srv
    .get_async(&ctx, "/hints", |_, res| async move {
      res.write_early_hints_links(["</app.css>; rel=preload; as=style", "</app.js>; rel=modulepreload"])?;
      res.write_early_hints([("link", "</font.woff2>; rel=preload; as=font; crossorigin"), ("x-hint", "v1")])?;
      // Empty hint block is a no-op.
      res.write_early_hints(std::iter::empty::<(&str, &str)>())?;

      // Forbidden headers fail safely without recording.
      for bad in
        ["content-length", "Content-Length", "transfer-encoding", "set-cookie", "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection", "te", "trailer", "upgrade"]
      {
        assert!(res.write_early_hints([(bad, "1")]).is_err(), "expected forbidden header {bad} to fail");
      }

      // Invalid header names and CRLF values fail safely.
      assert!(res.write_early_hints([("", "x")]).is_err());
      assert!(res.write_early_hints([(":status", "200")]).is_err());
      assert!(res.write_early_hints([("bad name", "x")]).is_err());
      assert!(res.write_early_hints([("link", "</ok>; rel=preload\r\nX-Injected: 1")]).is_err());

      res.text("ok");
      // Post-finalization writes fail safely.
      assert!(res.write_early_hints_links(["</late.css>; rel=preload; as=style"]).is_err());
      Ok(())
    })
    .unwrap();

  srv
    .get_async(&ctx, "/caps", |_, res| async move {
      for i in 0..8 {
        res.write_early_hints_links([format!("</a{i}.css>; rel=preload; as=style")])?;
      }
      assert!(res.write_early_hints_links(["</overflow.css>; rel=preload; as=style"]).is_err());
      res.text("capped");
      Ok(())
    })
    .unwrap();

  srv
    .get_async(&ctx, "/byte-cap", |_, res| async move {
      let huge = format!("</{}>; rel=preload; as=style", "a".repeat(17 * 1024));
      assert!(res.write_early_hints_links([huge]).is_err());
      res.text("byte-capped");
      Ok(())
    })
    .unwrap();

  let r = srv.inject(Request::get("/hints")).await;
  assert_eq!((r.status, r.body_bytes()), (200, Some(&b"ok"[..])));
  assert_eq!(r.early_hints().len(), 2);
  let first_links: Vec<&str> = r.early_hints()[0].get_all_iter("link").collect();
  assert_eq!(first_links, vec!["</app.css>; rel=preload; as=style", "</app.js>; rel=modulepreload"]);
  assert_eq!(r.early_hints()[1].get("link"), Some("</font.woff2>; rel=preload; as=font; crossorigin"));
  assert_eq!(r.early_hints()[1].get("x-hint"), Some("v1"));

  let capped = srv.inject(Request::get("/caps")).await;
  assert_eq!((capped.status, capped.early_hints().len()), (200, 8));

  let byte_capped = srv.inject(Request::get("/byte-cap")).await;
  assert_eq!((byte_capped.status, byte_capped.early_hints().len()), (200, 0));

  dispose(&ctx).await;
}

#[tokio::test]
async fn http11_raw_socket_flushes_103_before_200_and_preserves_keep_alive() {
  let (ctx, server) = start_with(|_| {}).await;
  let release = Arc::new(Notify::new());
  let rel = Arc::clone(&release);
  server
    .get_async(&ctx, "/slow-hints", move |_, res| {
      let release = Arc::clone(&rel);
      async move {
        let notified = release.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        res.write_early_hints_links(["</style.css>; rel=preload; as=style", "</app.js>; rel=modulepreload"])?;
        timed(notified, "h1 early hints release").await;
        res.text("final-h1-body");
        Ok(())
      }
    })
    .unwrap();
  server
    .get_async(&ctx, "/second", |_, res| async move {
      res.text("second-keep-alive-ok");
      Ok(())
    })
    .unwrap();

  let port = server.port();
  let mut tcp = connect_loopback(port).await;
  let mut buf = Vec::new();

  tcp.write_all(format!("GET /slow-hints HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: keep-alive\r\n\r\n").as_bytes()).await.unwrap();

  // Client must receive the complete 103 Early Hints block BEFORE releasing the delayed 200 response.
  let hint_head = read_until_double_crlf(&mut tcp, &mut buf).await;
  assert!(hint_head.starts_with("HTTP/1.1 103 Early Hints\r\n"), "unexpected 103 head: {hint_head:?}");
  let hint_lower = hint_head.to_ascii_lowercase();
  assert!(hint_lower.contains("link: </style.css>; rel=preload; as=style\r\n"), "missing style link: {hint_head:?}");
  assert!(hint_lower.contains("link: </app.js>; rel=modulepreload\r\n"), "missing module link: {hint_head:?}");

  release.notify_one();

  let final_head = read_until_double_crlf(&mut tcp, &mut buf).await;
  assert!(final_head.starts_with("HTTP/1.1 200 OK\r\n"), "unexpected final head: {final_head:?}");
  let cl = parse_content_length(&final_head);
  let body = read_exact_from_buf(&mut tcp, &mut buf, cl).await;
  assert_eq!(body, b"final-h1-body");

  // Reuse the same keep-alive connection for a second request.
  tcp.write_all(format!("GET /second HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
  let second_head = read_until_double_crlf(&mut tcp, &mut buf).await;
  assert!(second_head.starts_with("HTTP/1.1 200 OK\r\n"), "unexpected second head: {second_head:?}");
  let cl2 = parse_content_length(&second_head);
  let body2 = read_exact_from_buf(&mut tcp, &mut buf, cl2).await;
  assert_eq!(body2, b"second-keep-alive-ok");

  dispose(&ctx).await;
}

#[tokio::test]
async fn http10_suppresses_wire_103_early_hints() {
  let (ctx, server) = start_with(|_| {}).await;
  server
    .get_async(&ctx, "/h10", |_, res| async move {
      res.write_early_hints_links(["</style.css>; rel=preload; as=style"])?;
      res.text("http10-ok");
      Ok(())
    })
    .unwrap();

  let port = server.port();
  let mut tcp = connect_loopback(port).await;
  tcp.write_all(format!("GET /h10 HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes()).await.unwrap();
  let mut raw = Vec::new();
  timed(tcp.read_to_end(&mut raw), "read http1.0 response").await.unwrap();
  let text = String::from_utf8(raw).expect("utf8 http1.0 response");
  assert!(!text.contains("103 Early Hints"), "HTTP/1.0 must not emit 103 Early Hints on wire: {text:?}");
  assert!(text.starts_with("HTTP/1.0 200 OK\r\n") || text.starts_with("HTTP/1.1 200 OK\r\n"), "unexpected status line: {text:?}");
  assert!(text.ends_with("\r\n\r\nhttp10-ok"), "unexpected body: {text:?}");

  dispose(&ctx).await;
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn http2_flushes_103_headers_frame_before_delayed_200_response() {
  let (ctx, server, cert_pem) = start_h2_server(|_| {}).await;
  let release = Arc::new(Notify::new());
  let rel = Arc::clone(&release);
  server
    .get_async(&ctx, "/h2-hints", move |_, res| {
      let release = Arc::clone(&rel);
      async move {
        let notified = release.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        res.write_early_hints_links(["</h2.css>; rel=preload; as=style"])?;
        timed(notified, "h2 early hints release").await;
        res.text("final-h2-body");
        Ok(())
      }
    })
    .unwrap();

  let port = server.port();
  let (tx, rx) = tokio::sync::oneshot::channel();
  let rel_client = Arc::clone(&release);
  std::thread::spawn(move || {
    ntex::rt::System::new("h2-early-hints-test", ntex::rt::DefaultRuntime).block_on(async move {
      let rcfg = cordis_http::build_rustls_client_config(&cordis_http::HttpTlsConfig::new().with_custom_ca_pem(cert_pem), vec![b"h2".to_vec()]).unwrap();
      let connector = ntex::service::Pipeline::new(ntex::SharedCfg::new("h2-eh").build(), ntex::tls::rustls::TlsConnector::from(rcfg));
      let io = connector.call(ntex::connect::Connect::new(format!("localhost:{port}"))).await.expect("tls connect");

      let mut hpack = Vec::new();
      let push_hdr = |buf: &mut Vec<u8>, name: &[u8], val: &[u8]| {
        buf.push(0x00);
        buf.push(name.len() as u8);
        buf.extend_from_slice(name);
        buf.push(val.len() as u8);
        buf.extend_from_slice(val);
      };
      let auth = format!("localhost:{port}");
      push_hdr(&mut hpack, b":method", b"GET");
      push_hdr(&mut hpack, b":scheme", b"https");
      push_hdr(&mut hpack, b":path", b"/h2-hints");
      push_hdr(&mut hpack, b":authority", auth.as_bytes());

      let mut wire = Vec::with_capacity(24 + 9 + 9 + hpack.len());
      wire.extend_from_slice(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
      wire.extend_from_slice(&[0, 0, 0, 0x04, 0x00, 0, 0, 0, 0]);
      let len = hpack.len() as u32;
      wire.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8, 0x01, 0x05, 0, 0, 0, 1]);
      wire.extend_from_slice(&hpack);
      io.send(ntex::util::Bytes::from(wire), &ntex::codec::BytesCodec).await.expect("send h2 request");

      let mut buf = Vec::new();
      let mut got_103 = false;
      let mut got_200 = false;
      let mut h2_body = Vec::new();
      let mut stream_ended = false;
      while !stream_ended {
        let Some(chunk) = io.recv(&ntex::codec::BytesCodec).await.expect("recv h2 frame") else { break };
        buf.extend_from_slice(&chunk);
        let mut pos = 0usize;
        while pos + 9 <= buf.len() {
          let flen = ((buf[pos] as usize) << 16) | ((buf[pos + 1] as usize) << 8) | (buf[pos + 2] as usize);
          if pos + 9 + flen > buf.len() {
            break;
          }
          let ftype = buf[pos + 3];
          let flags = buf[pos + 4];
          let sid = u32::from_be_bytes([buf[pos + 5] & 0x7f, buf[pos + 6], buf[pos + 7], buf[pos + 8]]);
          let payload = &buf[pos + 9..pos + 9 + flen];
          if ftype == 0x04 && (flags & 0x01) == 0 && sid == 0 {
            // ACK server SETTINGS.
            let _ = io.send(ntex::util::Bytes::from_static(&[0, 0, 0, 0x04, 0x01, 0, 0, 0, 0]), &ntex::codec::BytesCodec).await;
          } else if ftype == 0x01 && sid == 1 {
            if !got_103 {
              assert_eq!(flags & 0x01, 0, "103 HEADERS frame must not set END_STREAM");
              assert_ne!(flags & 0x04, 0, "103 HEADERS frame must set END_HEADERS");
              assert!(!payload.is_empty(), "103 HEADERS payload must not be empty");
              assert_ne!(payload[0], 0x88, "first HEADERS frame must be 103, not 200");
              got_103 = true;
              // Release the delayed final 200 response ONLY after receiving the 103 frame.
              rel_client.notify_one();
            } else {
              assert_eq!(payload[0], 0x88, "second HEADERS frame must be :status 200");
              got_200 = true;
              if (flags & 0x01) != 0 {
                stream_ended = true;
              }
            }
          } else if ftype == 0x00 && sid == 1 {
            h2_body.extend_from_slice(payload);
            if (flags & 0x01) != 0 {
              stream_ended = true;
            }
          }
          pos += 9 + flen;
        }
        buf.drain(..pos);
      }
      let _ = tx.send((got_103, got_200, h2_body));
    });
  });

  let (got_103, got_200, h2_body) = timed(rx, "h2 early hints result").await.expect("h2 task result");
  assert!(got_103, "expected 103 HEADERS frame before final 200");
  assert!(got_200, "expected final 200 HEADERS frame");
  assert_eq!(h2_body, b"final-h2-body");

  dispose(&ctx).await;
}

#[cfg(feature = "ssr")]
#[tokio::test]
async fn ssr_early_hints_flushes_preloads_before_blocking_render_without_duplicating_links() {
  use cordis_ssr::{BootstrapScript, NoncePolicy, RenderOptions, blocking, document, h};

  let (ctx, server) = start_with(|_| {}).await;
  let gate = Arc::new(Notify::new());
  let g = Arc::clone(&gate);
  server
    .get_async(&ctx, "/ssr-early", move |_, res| {
      let gate = Arc::clone(&g);
      async move {
        let page = document(
          "en",
          h("head").child(h("title").text("EarlySSR")).child(h("link").attr("rel", "stylesheet").attr("href", "/static/page.css")),
          h("body").child(blocking(async move {
            timed(gate.notified(), "ssr blocking gate").await;
            h("main").text("ssr-rendered-body")
          })),
        );
        let opts = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_bootstrap_modules([BootstrapScript::new("/static/app.js")]);
        let extra = vec!["</static/page.css>; rel=preload; as=style".to_owned()];
        res.set_html_stream_prepared_with_early_hints(page, opts, &extra).await?;
        Ok(())
      }
    })
    .unwrap();

  let port = server.port();
  let mut tcp = connect_loopback(port).await;
  let mut buf = Vec::new();
  tcp.write_all(format!("GET /ssr-early HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();

  // Client receives 103 Early Hints with both bootstrap modulepreload and extra stylesheet preload BEFORE gate is released.
  let hint_head = read_until_double_crlf(&mut tcp, &mut buf).await;
  assert!(hint_head.starts_with("HTTP/1.1 103 Early Hints\r\n"), "unexpected 103 head: {hint_head:?}");
  assert!(hint_head.contains("</static/app.js>; rel=modulepreload"), "missing bootstrap modulepreload in 103: {hint_head:?}");
  assert!(hint_head.contains("</static/page.css>; rel=preload; as=style"), "missing stylesheet preload in 103: {hint_head:?}");

  gate.notify_one();

  let final_head = read_until_double_crlf(&mut tcp, &mut buf).await;
  assert!(final_head.starts_with("HTTP/1.1 200 OK\r\n"), "unexpected final head: {final_head:?}");
  // Already-flushed Link headers must not be duplicated on the final 200 response.
  assert!(!final_head.contains("</static/app.js>; rel=modulepreload"), "duplicate bootstrap Link in final 200: {final_head:?}");
  assert!(!final_head.contains("</static/page.css>; rel=preload; as=style"), "duplicate stylesheet Link in final 200: {final_head:?}");

  let mut rest = buf;
  timed(tcp.read_to_end(&mut rest), "read ssr body").await.unwrap();
  let body = String::from_utf8(rest).expect("utf8 ssr body");
  assert!(body.contains("ssr-rendered-body"), "missing rendered SSR content: {body:?}");

  dispose(&ctx).await;
}

#[cfg(feature = "ssr")]
#[tokio::test]
async fn http10_ssr_prepared_stream_attaches_standard_and_extra_link_headers_without_103() {
  use cordis_ssr::{BootstrapScript, NoncePolicy, RenderOptions, blocking, document, fragment, h, head};

  let (ctx, server) = start_with(|_| {}).await;
  let gate = Arc::new(Notify::new());
  let g = Arc::clone(&gate);
  server
    .get_async(&ctx, "/ssr-h10", move |_, res| {
      let gate = Arc::clone(&g);
      async move {
        let page = document(
          "en",
          h("head").child(h("title").text("Http10SSR")).child(h("link").attr("rel", "stylesheet").attr("href", "/static/page.css")),
          h("body").child(blocking(async move {
            timed(gate.notified(), "ssr h10 blocking gate").await;
            fragment([head([h("link").attr("rel", "stylesheet").attr("href", "/static/dynamic.css")]), h("main").text("ssr-h10-body")])
          })),
        );
        let opts = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_bootstrap_modules([BootstrapScript::new("/static/app.js")]);
        let extra = vec!["</static/page.css>; rel=preload; as=style".to_owned(), "</static/hero.webp>; rel=preload; as=image".to_owned(), "</static/extra.js>; rel=modulepreload".to_owned()];
        res.set_html_stream_prepared_with_early_hints(page, opts, &extra).await?;
        Ok(())
      }
    })
    .unwrap();

  let port = server.port();
  let mut tcp = connect_loopback(port).await;
  tcp.write_all(format!("GET /ssr-h10 HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes()).await.unwrap();
  // Release the blocking gate immediately; HTTP/1.0 must not wait for or emit 103 Early Hints.
  gate.notify_one();

  let mut raw = Vec::new();
  timed(tcp.read_to_end(&mut raw), "read http1.0 ssr response").await.unwrap();
  let text = String::from_utf8(raw).expect("utf8 http1.0 ssr response");
  assert!(!text.contains("103 Early Hints"), "HTTP/1.0 must not emit 103 Early Hints: {text:?}");
  let (head_part, body_part) = text.split_once("\r\n\r\n").expect("HTTP/1.0 header/body separator");
  assert!(head_part.starts_with("HTTP/1.0 200 OK\r\n") || head_part.starts_with("HTTP/1.1 200 OK\r\n"), "unexpected status line: {head_part:?}");

  let link_values: Vec<&str> = head_part
    .lines()
    .filter_map(|l| {
      let (k, v) = l.split_once(':')?;
      k.trim().eq_ignore_ascii_case("link").then(|| v.trim())
    })
    .collect();
  for expected in [
    "</static/app.js>; rel=modulepreload", "</static/page.css>; rel=preload; as=style", "</static/dynamic.css>; rel=preload; as=style", "</static/hero.webp>; rel=preload; as=image",
    "</static/extra.js>; rel=modulepreload",
  ] {
    let count = link_values.iter().filter(|&&v| v == expected).count();
    assert_eq!(count, 1, "expected Link header {expected:?} exactly once on HTTP/1.0 200 response; got {link_values:?}");
  }
  assert!(body_part.contains("ssr-h10-body"), "missing rendered HTTP/1.0 SSR content: {body_part:?}");

  dispose(&ctx).await;
}

#[cfg(feature = "ssr")]
#[tokio::test]
async fn http11_ssr_prepared_stream_deduplicates_extra_links_and_keeps_dynamic_links() {
  use cordis_ssr::{BootstrapScript, NoncePolicy, RenderOptions, blocking, document, fragment, h, head};

  let (ctx, server) = start_with(|_| {}).await;
  let gate = Arc::new(Notify::new());
  let g = Arc::clone(&gate);
  server
    .get_async(&ctx, "/ssr-h11-dedup", move |_, res| {
      let gate = Arc::clone(&g);
      async move {
        let page = document(
          "en",
          h("head").child(h("title").text("Http11SSR")).child(h("link").attr("rel", "stylesheet").attr("href", "/static/page.css")),
          h("body").child(blocking(async move {
            timed(gate.notified(), "ssr h11 blocking gate").await;
            fragment([head([h("link").attr("rel", "stylesheet").attr("href", "/static/dynamic.css")]), h("main").text("ssr-h11-body")])
          })),
        );
        let opts = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_bootstrap_modules([BootstrapScript::new("/static/app.js")]);
        let extra = vec!["</static/page.css>; rel=preload; as=style".to_owned(), "</static/hero.webp>; rel=preload; as=image".to_owned(), "</static/extra.js>; rel=modulepreload".to_owned()];
        res.set_html_stream_prepared_with_early_hints(page, opts, &extra).await?;
        Ok(())
      }
    })
    .unwrap();

  let port = server.port();
  let mut tcp = connect_loopback(port).await;
  let mut buf = Vec::new();
  tcp.write_all(format!("GET /ssr-h11-dedup HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();

  let hint_head = read_until_double_crlf(&mut tcp, &mut buf).await;
  assert!(hint_head.starts_with("HTTP/1.1 103 Early Hints\r\n"), "unexpected 103 head: {hint_head:?}");
  for early in ["</static/app.js>; rel=modulepreload", "</static/page.css>; rel=preload; as=style", "</static/hero.webp>; rel=preload; as=image", "</static/extra.js>; rel=modulepreload"] {
    assert!(hint_head.contains(early), "missing {early:?} in 103 Early Hints: {hint_head:?}");
  }

  gate.notify_one();

  let final_head = read_until_double_crlf(&mut tcp, &mut buf).await;
  assert!(final_head.starts_with("HTTP/1.1 200 OK\r\n"), "unexpected final head: {final_head:?}");
  for early in ["</static/app.js>; rel=modulepreload", "</static/page.css>; rel=preload; as=style", "</static/hero.webp>; rel=preload; as=image", "</static/extra.js>; rel=modulepreload"] {
    assert!(!final_head.contains(early), "duplicate {early:?} on HTTP/1.1 final 200: {final_head:?}");
  }
  assert!(final_head.contains("</static/dynamic.css>; rel=preload; as=style"), "missing dynamic Link on HTTP/1.1 final 200: {final_head:?}");

  let mut rest = buf;
  timed(tcp.read_to_end(&mut rest), "read h11 ssr body").await.unwrap();
  let body = String::from_utf8(rest).expect("utf8 h11 ssr body");
  assert!(body.contains("ssr-h11-body"), "missing rendered HTTP/1.1 SSR content: {body:?}");

  dispose(&ctx).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn async_early_hints_concurrent_cross_thread_rollback_backpressure_and_slab_reclaim() {
  use std::sync::Mutex as StdMutex;
  use tokio::sync::oneshot;

  let (ctx, server) = start_with(|c| {
    c.workers = Some(1);
    c.max_connections = 512;
    c.compression.enabled = false;
  })
  .await;
  let off_rt = tokio::runtime::Handle::current();

  // 1. Concurrent cross-thread async flushes + off-owner sync fail-closed + rollback budget preservation.
  let rt_conc = off_rt.clone();
  server
    .get_async(&ctx, "/concurrent-async", move |_, res| {
      let rt = rt_conc.clone();
      async move {
        let worker_tid = std::thread::current().id();
        // Sync write_early_hints off-owner from an active async runtime worker must fail closed and roll back budget.
        let res_sync = res.clone();
        let sync_err = rt
          .spawn(async move {
            assert_ne!(std::thread::current().id(), worker_tid);
            res_sync.write_early_hints_links(["</sync-fail.css>; rel=preload; as=style"]).map(|_| ())
          })
          .await
          .expect("join sync fail task");
        assert!(sync_err.is_err(), "sync off-owner write_early_hints on async worker must fail closed");

        // All 8 flush slots must still be available after rollback; run them concurrently off-owner.
        let mut handles = Vec::with_capacity(8);
        for i in 0..8 {
          let r = res.clone();
          handles.push(rt.spawn(async move {
            assert_ne!(std::thread::current().id(), worker_tid);
            r.write_early_hints_links_async([format!("</c{i}.css>; rel=preload; as=style")]).await.map(|_| ())
          }));
        }
        for h in handles {
          h.await.expect("join async flush")?;
        }
        // 9th flush must hit MAX_EARLY_HINTS_FLUSHES (8).
        assert!(res.write_early_hints_links_async(["</overflow.css>; rel=preload; as=style"]).await.is_err());
        res.text("concurrent-ok");
        Ok(())
      }
    })
    .unwrap();

  // 2. Unsupported transport (HTTP/1.0) rolls back flush count and byte budget on every call.
  server
    .get_async(&ctx, "/h10-rollback", |_, res| async move {
      for i in 0..12 {
        res.write_early_hints_links_async([format!("</h10-{i}.css>; rel=preload; as=style")]).await?;
      }
      res.text("h10-rollback-ok");
      Ok(())
    })
    .unwrap();

  // 3. Burst capture route (> SLAB_SHRINK_THRESHOLD = 256) + worker park route for backpressure & slab reclaim.
  let captured = Arc::new(StdMutex::new(Vec::<(cordis_server::Response, oneshot::Sender<()>)>::new()));
  let captured_notify = Arc::new(Notify::new());
  let cap_ref = Arc::clone(&captured);
  let cap_ntf = Arc::clone(&captured_notify);
  server
    .get_async(&ctx, "/capture-eh", move |_, res| {
      let cap_ref = Arc::clone(&cap_ref);
      let cap_ntf = Arc::clone(&cap_ntf);
      async move {
        let (tx, rx) = oneshot::channel::<()>();
        cap_ref.lock().unwrap().push((res.clone(), tx));
        cap_ntf.notify_one();
        let _ = rx.await;
        res.text("released");
        Ok(())
      }
    })
    .unwrap();

  let worker_parked = Arc::new(Notify::new());
  let unpark_rx = Arc::new(StdMutex::new(None::<std::sync::mpsc::Receiver<()>>));
  let wp_ref = Arc::clone(&worker_parked);
  let rx_ref = Arc::clone(&unpark_rx);
  server
    .get_async(&ctx, "/park-eh-worker", move |_, res| {
      let wp = Arc::clone(&wp_ref);
      let rx_slot = Arc::clone(&rx_ref);
      async move {
        let rx = rx_slot.lock().unwrap().take().expect("unpark rx");
        wp.notify_one();
        let _ = rx.recv();
        res.text("unparked");
        Ok(())
      }
    })
    .unwrap();

  server
    .get_async(&ctx, "/after-reclaim", |_, res| async move {
      res.write_early_hints_links_async(["</reclaimed.css>; rel=preload; as=style"]).await?;
      res.text("reclaim-ok");
      Ok(())
    })
    .unwrap();

  let port = server.port();

  // Verify Part 1: 8 concurrent off-owner 103 Early Hints arrive before 200 OK.
  {
    let mut tcp = connect_loopback(port).await;
    let mut buf = Vec::new();
    tcp.write_all(format!("GET /concurrent-async HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    let mut seen_103 = 0usize;
    for _ in 0..8 {
      let head = read_until_double_crlf(&mut tcp, &mut buf).await;
      assert!(head.starts_with("HTTP/1.1 103 Early Hints\r\n"), "expected 103 head #{seen_103}, got: {head:?}");
      seen_103 += 1;
    }
    assert_eq!(seen_103, 8);
    let final_head = read_until_double_crlf(&mut tcp, &mut buf).await;
    assert!(final_head.starts_with("HTTP/1.1 200 OK\r\n"), "unexpected final head: {final_head:?}");
    let cl = parse_content_length(&final_head);
    let body = read_exact_from_buf(&mut tcp, &mut buf, cl).await;
    assert_eq!(body, b"concurrent-ok");
  }

  // Verify Part 2: HTTP/1.0 rollback allows > 8 calls without hitting flush cap.
  {
    let mut tcp = connect_loopback(port).await;
    tcp.write_all(format!("GET /h10-rollback HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    timed(tcp.read_to_end(&mut raw), "read h10 rollback").await.unwrap();
    let text = String::from_utf8(raw).expect("utf8 h10 rollback");
    assert!(!text.contains("103 Early Hints"));
    assert!(text.ends_with("\r\n\r\nh10-rollback-ok"), "unexpected h10 rollback response: {text:?}");
  }

  // Verify Part 3: Bounded bridge backpressure (capacity 256) + EarlyHintsSlab burst (> 256) & reclaim.
  const BURST: usize = 300;
  let mut conns = Vec::with_capacity(BURST);
  let req_bytes = format!("GET /capture-eh HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
  for _ in 0..BURST {
    let mut s = connect_loopback(port).await;
    s.write_all(req_bytes.as_bytes()).await.unwrap();
    conns.push(s);
  }
  loop {
    let notified = captured_notify.notified();
    if captured.lock().unwrap().len() >= BURST {
      break;
    }
    timed(notified, "wait for burst capture").await;
  }
  let captured_items: Vec<_> = captured.lock().unwrap().drain(..).collect();

  // Park the single worker thread so the EarlyHintsBridge queue fills up.
  let (unpark_tx, rx) = std::sync::mpsc::channel::<()>();
  *unpark_rx.lock().unwrap() = Some(rx);
  let parked_fut = worker_parked.notified();
  let park_task = tokio::spawn(async move {
    let mut s = connect_loopback(port).await;
    s.write_all(format!("GET /park-eh-worker HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out).await;
  });
  timed(parked_fut, "wait for worker park").await;

  // Fill all 256 slots of the bounded queue deterministically while the worker is parked.
  let mut queued_futs: Vec<_> = captured_items
    .iter()
    .take(260)
    .map(|(res, _)| {
      let r = res.clone();
      Box::pin(async move { r.write_early_hints_links_async(["</queued.css>; rel=preload; as=style"]).await.map(|_| ()) })
    })
    .collect();
  let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
  for fut in &mut queued_futs {
    assert!(std::future::Future::poll(fut.as_mut(), &mut cx).is_pending(), "queued flush should wait while worker is parked");
  }
  // Channel is now guaranteed 256/256 full: dedicated non-Tokio thread hits immediate bounded backpressure and rolls back.
  let probe_res = captured_items[260].0.clone();
  let (backpressure_tx, backpressure_rx) = oneshot::channel::<String>();
  std::thread::spawn(move || {
    let err = probe_res.write_early_hints_links(["</bp.css>; rel=preload; as=style"]).map(|_| ()).expect_err("expected bounded queue full error");
    let _ = backpressure_tx.send(err.to_string());
  });
  let bp_err = timed(backpressure_rx, "wait for bounded bridge backpressure").await.expect("bp rx");
  assert!(bp_err.contains("early hints bridge queue full"), "expected bounded queue full error, got: {bp_err:?}");

  // Unpark worker: all 260 queued async flushes drain cleanly and probe_res still has full budget after rollback.
  let _ = unpark_tx.send(());
  timed(park_task, "wait for park task").await.expect("join park task");
  for fut in queued_futs {
    timed(fut, "drain queued async early hints").await.expect("queued async flush ok");
  }
  captured_items[260].0.write_early_hints_links_async(["</after-bp-rollback.css>; rel=preload; as=style"]).await.expect("probe_res budget rolled back cleanly");

  // Release all 300 responses so EarlyHintsGuard drops compact and shrink EarlyHintsSlab.
  for (_, tx) in captured_items {
    let _ = tx.send(());
  }
  for mut s in conns {
    let mut out = Vec::new();
    let _ = timed(s.read_to_end(&mut out), "drain burst response").await;
  }

  // Server remains healthy and serves fresh 103 Early Hints after slab reclamation.
  let mut tcp = connect_loopback(port).await;
  let mut buf = Vec::new();
  tcp.write_all(format!("GET /after-reclaim HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
  let hint_head = read_until_double_crlf(&mut tcp, &mut buf).await;
  assert!(hint_head.starts_with("HTTP/1.1 103 Early Hints\r\n"), "unexpected 103 after reclaim: {hint_head:?}");
  assert!(hint_head.to_ascii_lowercase().contains("link: </reclaimed.css>; rel=preload; as=style\r\n"));
  let final_head = read_until_double_crlf(&mut tcp, &mut buf).await;
  assert!(final_head.starts_with("HTTP/1.1 200 OK\r\n"));
  let cl = parse_content_length(&final_head);
  let body = read_exact_from_buf(&mut tcp, &mut buf, cl).await;
  assert_eq!(body, b"reclaim-ok");

  dispose(&ctx).await;
}
