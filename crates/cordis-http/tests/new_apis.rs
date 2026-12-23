#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use cordis_core::Context;
use cordis_http::{FetchInit, Http, HttpConfig, HttpError, HttpErrorCode, IpClass, RedirectAction, RedirectMode, ResolvedProxy, classify_ip, decode_percent_strict, handle_data_url};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

#[test]
fn classify_ip_covers_public_loopback_and_private_ranges() {
  assert_eq!(classify_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))), IpClass::Public);
  assert_eq!(classify_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), IpClass::Loopback);
  assert_eq!(classify_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))), IpClass::Private);
  assert_eq!(classify_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))), IpClass::LinkLocal);
  assert_eq!(classify_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))), IpClass::CarrierGradeNat);
  assert_eq!(classify_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)), IpClass::Loopback);
  assert_eq!(classify_ip(IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1))), IpClass::Private);
  assert_eq!(classify_ip(IpAddr::V6(Ipv6Addr::new(0x2606, 0x2800, 0x220, 1, 0, 0, 0, 1))), IpClass::Public);
  // IPv4-mapped IPv6 loopback -> Loopback, private -> Private
  assert_eq!(classify_ip(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped())), IpClass::Loopback);
  assert_eq!(classify_ip(IpAddr::V6(Ipv4Addr::new(192, 168, 1, 1).to_ipv6_mapped())), IpClass::Private);
}

#[test]
fn zero_dep_percent_decoder_handles_valid_and_invalid_inputs() {
  assert_eq!(decode_percent_strict("hello%20world%21").unwrap(), "hello world!");
  assert_eq!(decode_percent_strict("caf%C3%A9").unwrap(), "café");
  assert_eq!(decode_percent_strict("plain+text").unwrap(), "plain+text");
  assert_eq!(decode_percent_strict("bad%2"), Err("malformed percent-encoding"));
  assert_eq!(decode_percent_strict("bad%ZZ"), Err("malformed percent-encoding"));
  assert_eq!(decode_percent_strict("%FF%FE"), Err("invalid UTF-8"));
  assert_eq!(decode_percent_strict("%FF%2"), Err("malformed percent-encoding"));
}

#[tokio::test]
async fn data_url_rejects_malformed_percent_escapes_and_invalid_utf8() {
  let ctx = Context::new();
  let http = Http::register(&ctx, HttpConfig::default()).unwrap();
  let get_init = FetchInit { method: "GET".into(), ..FetchInit::default() };

  for (raw, expected_msg) in [
    ("data:text/plain,bad%2", "invalid percent-encoding: malformed percent-encoding"),
    ("data:text/plain,bad%ZZ", "invalid percent-encoding: malformed percent-encoding"),
    ("data:text/plain,%FF", "invalid percent-encoding: invalid UTF-8"),
  ] {
    let direct_err = handle_data_url(&Url::parse(raw).unwrap(), &get_init).expect_err(raw);
    assert_eq!(direct_err.code(), Some(HttpErrorCode::DecodeError), "direct error code for {raw}");
    assert_eq!(direct_err.message(), expected_msg, "direct error message for {raw}");

    let http_err = http.get(raw).send().await.expect_err(raw);
    assert_eq!(http_err.code(), Some(HttpErrorCode::DecodeError), "http error code for {raw}");
    assert_eq!(http_err.message(), expected_msg, "http error message for {raw}");
  }

  let ok_text = http.get("data:text/plain,caf%C3%A9%21").send().await.unwrap().text().await.unwrap();
  assert_eq!(ok_text, "café!");

  for (raw, expected_msg) in [
    ("http://user%2:pass@127.0.0.1:8080", "invalid proxy username encoding: malformed percent-encoding"),
    ("http://user:pass%ZZ@127.0.0.1:8080", "invalid proxy password encoding: malformed percent-encoding"),
    ("http://user%FF:pass@127.0.0.1:8080", "invalid proxy username encoding: invalid UTF-8"),
    ("http://user:pass%FF@127.0.0.1:8080", "invalid proxy password encoding: invalid UTF-8"),
  ] {
    let err = ResolvedProxy::from_url(raw).expect_err(raw);
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError), "proxy error code for {raw}");
    assert_eq!(err.message(), expected_msg, "proxy error message for {raw}");
  }

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn on_redirect_hook_observes_hops_and_can_block_or_pin() {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let server = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = listener.accept().await else {
        break;
      };
      tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let Ok(n) = sock.read(&mut buf).await else {
          return;
        };
        let req = String::from_utf8_lossy(&buf[..n]);
        let path = req.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("/");
        let resp = match path {
          "/step1" => "HTTP/1.1 302 Found\r\nLocation: /step2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
          "/step2" => "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nreached",
          "/blocked" => "HTTP/1.1 302 Found\r\nLocation: /forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
          _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        };
        let _ = sock.write_all(resp.as_bytes()).await;
      });
    }
  });

  let ctx = Context::new();
  let http = Http::register(&ctx, HttpConfig { base_url: Some(format!("http://127.0.0.1:{}", addr.port())), ..Default::default() }).unwrap();

  let seen_hops = Arc::new(AtomicUsize::new(0));
  let seen_clone = Arc::clone(&seen_hops);
  let resp = http
    .get("/step1")
    .redirect(RedirectMode::Follow)
    .on_redirect(Arc::new(move |hop| {
      let seen = Arc::clone(&seen_clone);
      Box::pin(async move {
        seen.fetch_add(1, Ordering::SeqCst);
        assert_eq!(hop.status, 302);
        assert_eq!(hop.to.path(), "/step2");
        Ok(RedirectAction { pinned_addrs: Some(vec![addr]) })
      })
    }))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status, 200);
  assert_eq!(resp.text().await.unwrap(), "reached");
  assert_eq!(seen_hops.load(Ordering::SeqCst), 1);

  let err = http
    .get("/blocked")
    .redirect(RedirectMode::Follow)
    .on_redirect(Arc::new(|hop| {
      Box::pin(async move { if hop.to.path() == "/forbidden" { Err(HttpError::config_error("redirect blocked by hook")) } else { Ok(RedirectAction { pinned_addrs: None }) } })
    }))
    .send()
    .await
    .unwrap_err();
  assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
  assert!(err.message().contains("redirect blocked by hook"));

  server.abort();
}
