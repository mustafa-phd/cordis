use crate::common::*;
use cordis_core::Context;
use cordis_http::{Http, HttpConfig};
use cordis_server::{Server, ServerConfig, ServerTlsConfig, config_schema};
use cordis_spec::ConfigValue;

#[cfg(unix)]
#[tokio::test]
async fn unix_socket_serves_http_via_cordis_http_and_unlinks_on_close() {
  let dir = TempDir::new("uds");
  let sock = dir.join("srv.sock");
  let sock_str = sock.to_str().unwrap().to_owned();

  let ctx = Context::new();
  let server = Server::start(&ctx, ServerConfig::default().with_unix_socket(&sock_str)).await.expect("start unix socket server");
  assert_eq!(server.unix_socket(), Some(sock_str.as_str()));
  assert_eq!(server.port(), 0);
  assert_eq!(server.public_url(), format!("unix://{sock_str}"));
  assert!(sock.exists());

  get_sync(&server, &ctx, "/ping", |_, res| {
    res.text("pong-uds");
    Ok(())
  });
  server
    .on(&ctx, "POST", "/echo", |req, res| async move {
      let body = req.bytes().await?;
      res.bytes(body);
      Ok(())
    })
    .unwrap();

  let client_ctx = Context::new();
  let http = Http::register(&client_ctx, HttpConfig::new().unix_socket(&sock_str).keep_alive(false)).unwrap();
  let r_get = http.get("http://localhost/ping").send().await.unwrap();
  assert_eq!(r_get.status, 200);
  assert_eq!(r_get.text().await.unwrap(), "pong-uds");

  let r_post = http.post("http://localhost/echo").body("hello-unix-socket").send().await.unwrap();
  assert_eq!(r_post.status, 200);
  assert_eq!(r_post.text().await.unwrap(), "hello-unix-socket");

  dispose(&client_ctx).await;
  server.close().await;
  assert!(!sock.exists(), "managed unix socket must be unlinked on Server::close");
  dispose(&ctx).await;

  // Explicit public_url still takes precedence over unix:// fallback.
  let sock2 = dir.join("pub.sock");
  let sock2_str = sock2.to_str().unwrap().to_owned();
  let ctx2 = Context::new();
  let mut cfg2 = ServerConfig::default().with_unix_socket(&sock2_str);
  cfg2.public_url = Some("https://proxy.example.com/".into());
  let server2 = Server::start(&ctx2, cfg2).await.expect("start unix server with public_url");
  assert_eq!(server2.public_url(), "https://proxy.example.com");
  assert_eq!(server2.port(), 0);
  assert_eq!(server2.unix_socket(), Some(sock2_str.as_str()));
  dispose(&ctx2).await;
  assert!(!sock2.exists(), "fiber dispose should close server and unlink unix socket");
}

#[cfg(unix)]
#[tokio::test]
async fn unix_socket_mode_sets_requested_permissions() {
  use std::os::unix::fs::PermissionsExt;

  let dir = TempDir::new("uds-mode");
  for (name, expected_mode) in [("m600.sock", 0o600), ("m660.sock", 0o660)] {
    let sock = dir.join(name);
    let sock_str = sock.to_str().unwrap().to_owned();
    let ctx = Context::new();
    let cfg = ServerConfig::default().with_unix_socket(&sock_str).with_unix_socket_mode(expected_mode);
    let server = Server::start(&ctx, cfg).await.expect("start unix server with mode");
    let actual_mode = std::fs::metadata(&sock).expect("stat socket").permissions().mode() & 0o777;
    assert_eq!(actual_mode, expected_mode, "socket mode mismatch for {name}: got {actual_mode:o}");
    server.close().await;
    assert!(!sock.exists());
    dispose(&ctx).await;
  }
}

#[cfg(unix)]
#[tokio::test]
async fn unix_socket_stale_recovery_active_rejection_and_non_socket_protection() {
  let dir = TempDir::new("uds-life");

  // 1. Stale socket file from a previously crashed listener is cleaned up and rebound.
  let stale_sock = dir.join("stale.sock");
  let stale_str = stale_sock.to_str().unwrap().to_owned();
  let stale_listener = std::os::unix::net::UnixListener::bind(&stale_sock).expect("bind stale listener");
  drop(stale_listener);
  assert!(stale_sock.exists(), "dropped UnixListener leaves stale socket file on disk");

  let ctx = Context::new();
  let server = Server::start(&ctx, ServerConfig::default().with_unix_socket(&stale_str)).await.expect("recover stale unix socket");
  ok_route(&server, &ctx, "/ok");
  let cctx = Context::new();
  let http = Http::register(&cctx, HttpConfig::new().unix_socket(&stale_str).keep_alive(false)).unwrap();
  assert_eq!(http.get("http://localhost/ok").send().await.unwrap().text().await.unwrap(), "ok");

  // 2. Active listening socket is rejected without corrupting or unlinking the running server.
  let ctx_dup = Context::new();
  let err = Server::start(&ctx_dup, ServerConfig::default().with_unix_socket(&stale_str)).await;
  assert_internal_err(err, "already in use");
  assert!(stale_sock.exists(), "active socket must remain on disk after rejected bind");
  assert_eq!(http.get("http://localhost/ok").send().await.unwrap().text().await.unwrap(), "ok");

  dispose(&cctx).await;
  server.close().await;
  assert!(!stale_sock.exists());
  dispose(&ctx).await;

  // 3. Existing regular file at target path is rejected and left untouched.
  let regular = dir.join("not-a-socket.txt");
  std::fs::write(&regular, b"keep-me").unwrap();
  let ctx_file = Context::new();
  let err = Server::start(&ctx_file, ServerConfig::default().with_unix_socket(regular.to_str().unwrap())).await;
  assert_internal_err(err, "not a socket");
  assert_eq!(std::fs::read(&regular).unwrap(), b"keep-me");
}

#[tokio::test]
async fn unix_socket_validation_and_schema() {
  let ctx = Context::new();
  assert_internal_err(Server::start(&ctx, ServerConfig::default().with_unix_socket("")).await, "must not be empty");
  assert_internal_err(Server::start(&ctx, ServerConfig::default().with_unix_socket("/tmp/bad\0.sock")).await, "NUL");
  assert_internal_err(Server::start(&ctx, ServerConfig::default().with_unix_socket("/tmp/cordis-tls-reject.sock").with_tls(ServerTlsConfig::default())).await, "TLS");
  #[cfg(unix)]
  assert_internal_err(Server::start(&ctx, ServerConfig::default().with_unix_socket("/tmp/cordis-bad-mode.sock").with_unix_socket_mode(0o10000)).await, "0o7777");

  // TCP server reports unix_socket() == None.
  let (tcp_ctx, tcp_srv) = start_default().await;
  assert_eq!(tcp_srv.unix_socket(), None);
  assert_ne!(tcp_srv.port(), 0);
  dispose(&tcp_ctx).await;

  // Schema validation for unix_socket and unix_socket_mode.
  let schema = config_schema();
  let valid = ConfigValue::object(vec![("unix_socket".into(), ConfigValue::String("/tmp/app.sock".into())), ("unix_socket_mode".into(), ConfigValue::Int(0o660))]);
  assert!(schema.validate(&valid).is_ok());

  let bad_mode = ConfigValue::object(vec![("unix_socket_mode".into(), ConfigValue::Int(0o10000))]);
  assert!(schema.validate(&bad_mode).is_err());

  let cfg = ServerConfig::default().with_unix_socket("/tmp/app.sock").with_unix_socket_mode(0o660);
  assert_eq!(cordis_http::from_postcard_bytes::<ServerConfig>(&cordis_http::to_postcard_bytes(&cfg).unwrap()).unwrap(), cfg);
}
