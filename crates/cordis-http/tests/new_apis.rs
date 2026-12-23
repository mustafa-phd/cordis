#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use cordis_core::Context;
use cordis_http::{Http, HttpConfig, HttpError, HttpErrorCode, IpClass, RedirectAction, RedirectMode, classify_ip, decode_percent_strict};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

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
  assert!(decode_percent_strict("bad%2").is_err());
  assert!(decode_percent_strict("bad%ZZ").is_err());
  assert!(decode_percent_strict("%FF%FE").is_err());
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
