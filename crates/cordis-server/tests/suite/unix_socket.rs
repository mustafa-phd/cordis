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
  for (name, expected_mode) in [("m000.sock", 0o000), ("m600.sock", 0o600), ("m660.sock", 0o660), ("m777.sock", 0o777)] {
    let sock = dir.join(name);
    let sock_str = sock.to_str().unwrap().to_owned();
    let ctx = Context::new();
    let cfg = ServerConfig::default().with_unix_socket(&sock_str).with_unix_socket_mode(expected_mode);
    let server = Server::start(&ctx, cfg).await.expect("start unix server with mode");
    let actual_mode = std::fs::metadata(&sock).expect("stat socket").permissions().mode() & 0o7777;
    assert_eq!(actual_mode, expected_mode, "socket mode mismatch for {name}: got {actual_mode:o}");
    assert_no_staging_dirs(dir.path());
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

  // 3. Existing regular file and symlink at target path are rejected and left untouched.
  let regular = dir.join("not-a-socket.txt");
  std::fs::write(&regular, b"keep-me").unwrap();
  let ctx_file = Context::new();
  let err = Server::start(&ctx_file, ServerConfig::default().with_unix_socket(regular.to_str().unwrap())).await;
  assert_internal_err(err, "not a socket");
  assert_eq!(std::fs::read(&regular).unwrap(), b"keep-me");

  let sym = dir.join("sym.sock");
  std::os::unix::fs::symlink(&regular, &sym).unwrap();
  let ctx_sym = Context::new();
  let err = Server::start(&ctx_sym, ServerConfig::default().with_unix_socket(sym.to_str().unwrap())).await;
  assert_internal_err(err, "not a socket");
  assert!(std::fs::symlink_metadata(&sym).unwrap().file_type().is_symlink());
  assert_eq!(std::fs::read(&regular).unwrap(), b"keep-me");

  // 4. Missing parent directory fails cleanly without creating directories.
  let missing = dir.join("no-such-parent").join("srv.sock");
  let ctx_missing = Context::new();
  let err = Server::start(&ctx_missing, ServerConfig::default().with_unix_socket(missing.to_str().unwrap()).with_unix_socket_mode(0o600)).await;
  assert_internal_err(err, "parent directory");
  assert!(!missing.parent().unwrap().exists());
}

#[tokio::test]
async fn unix_socket_validation_and_schema() {
  let ctx = Context::new();
  assert_internal_err(Server::start(&ctx, ServerConfig::default().with_unix_socket("")).await, "must not be empty");
  assert_internal_err(Server::start(&ctx, ServerConfig::default().with_unix_socket("/tmp/bad\0.sock")).await, "NUL");
  assert_internal_err(Server::start(&ctx, ServerConfig::default().with_unix_socket("/tmp/cordis-tls-reject.sock").with_tls(ServerTlsConfig::default())).await, "TLS");
  assert_internal_err(Server::start(&ctx, ServerConfig::default().with_unix_socket("/tmp/cordis-bad-mode-suid.sock").with_unix_socket_mode(0o4600)).await, "0o777");
  assert_internal_err(Server::start(&ctx, ServerConfig::default().with_unix_socket("/tmp/cordis-bad-mode.sock").with_unix_socket_mode(0o10000)).await, "0o777");
  assert_internal_err(Server::start(&ctx, ServerConfig::default().with_unix_socket_mode(0o600)).await, "requires unix_socket");

  // TCP server reports unix_socket() == None.
  let (tcp_ctx, tcp_srv) = start_default().await;
  assert_eq!(tcp_srv.unix_socket(), None);
  assert_ne!(tcp_srv.port(), 0);
  dispose(&tcp_ctx).await;

  // Schema validation for unix_socket and unix_socket_mode.
  let schema = config_schema();
  for ok_mode in [0o000, 0o600, 0o660, 0o777] {
    let valid = ConfigValue::object(vec![("unix_socket".into(), ConfigValue::String("/tmp/app.sock".into())), ("unix_socket_mode".into(), ConfigValue::Int(ok_mode))]);
    assert!(schema.validate(&valid).is_ok(), "mode {ok_mode:o} should pass schema validation");
  }
  for bad_mode in [-1, 0o1000, 0o4600, 0o10000] {
    let bad = ConfigValue::object(vec![("unix_socket_mode".into(), ConfigValue::Int(bad_mode))]);
    let err = schema.validate(&bad).expect_err(&format!("mode {bad_mode:o} should fail schema validation"));
    assert_eq!(err.path, "$.unix_socket_mode", "mode {bad_mode:o} unexpected error path: {err}");
    let bound = if bad_mode < 0 { "below the minimum" } else { "above the maximum" };
    assert!(err.message.contains(bound), "mode {bad_mode:o} unexpected error message: {err}");
  }

  let cfg = ServerConfig::default().with_unix_socket("/tmp/app.sock").with_unix_socket_mode(0o660);
  assert_eq!(cordis_http::from_postcard_bytes::<ServerConfig>(&cordis_http::to_postcard_bytes(&cfg).unwrap()).unwrap(), cfg);
}

#[cfg(unix)]
fn assert_no_staging_dirs(dir: &std::path::Path) {
  let leftovers: Vec<String> = std::fs::read_dir(dir).expect("read parent dir").filter_map(Result::ok).filter_map(|e| e.file_name().into_string().ok()).filter(|name| name.starts_with(".c")).collect();
  assert!(leftovers.is_empty(), "unexpected leftover staging directories in {}: {leftovers:?}", dir.display());
}

#[cfg(unix)]
#[tokio::test]
async fn unix_socket_staging_cleans_up_on_success_stale_takeover_and_failures() {
  use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

  let dir = TempDir::new("uds-stage");

  // 1. Stale socket takeover atomically replaces the inode, applies mode 0o600, and leaves no staging dir.
  let sock = dir.join("takeover.sock");
  let sock_str = sock.to_str().unwrap().to_owned();
  let stale = std::os::unix::net::UnixListener::bind(&sock).expect("bind stale socket");
  let stale_meta = std::fs::symlink_metadata(&sock).expect("stat stale socket");
  let stale_id = (stale_meta.dev(), stale_meta.ino());
  drop(stale);

  let ctx = Context::new();
  let server = Server::start(&ctx, ServerConfig::default().with_unix_socket(&sock_str).with_unix_socket_mode(0o600)).await.expect("start server over stale socket");
  assert_no_staging_dirs(dir.path());
  let bound_meta = std::fs::symlink_metadata(&sock).expect("stat bound socket");
  assert_ne!((bound_meta.dev(), bound_meta.ino()), stale_id, "stale socket must be replaced with a new inode");
  assert_eq!(bound_meta.permissions().mode() & 0o777, 0o600);

  ok_route(&server, &ctx, "/ok");
  let cctx = Context::new();
  let http = Http::register(&cctx, HttpConfig::new().unix_socket(&sock_str).keep_alive(false)).unwrap();
  assert_eq!(http.get("http://localhost/ok").send().await.unwrap().text().await.unwrap(), "ok");
  dispose(&cctx).await;

  // 2. Live listener rejection leaves existing socket inode intact and no staging dir behind.
  let ctx_live = Context::new();
  let err = Server::start(&ctx_live, ServerConfig::default().with_unix_socket(&sock_str)).await;
  assert_internal_err(err, "already in use");
  assert_no_staging_dirs(dir.path());
  let after_meta = std::fs::symlink_metadata(&sock).expect("stat active socket after rejected bind");
  assert_eq!((after_meta.dev(), after_meta.ino()), (bound_meta.dev(), bound_meta.ino()));

  server.close().await;
  assert!(!sock.exists());
  assert_no_staging_dirs(dir.path());
  dispose(&ctx).await;

  // 3. Symlink and directory targets are rejected without modification or staging dir leaks.
  let link_target = dir.join("target.txt");
  std::fs::write(&link_target, b"preserve").unwrap();
  let link_path = dir.join("link.sock");
  symlink(&link_target, &link_path).expect("create symlink");
  let ctx_sym = Context::new();
  let err = Server::start(&ctx_sym, ServerConfig::default().with_unix_socket(link_path.to_str().unwrap())).await;
  assert_internal_err(err, "not a socket");
  assert!(std::fs::symlink_metadata(&link_path).unwrap().file_type().is_symlink());
  assert_eq!(std::fs::read(&link_target).unwrap(), b"preserve");
  assert_no_staging_dirs(dir.path());

  let sub_dir = dir.join("dir.sock");
  std::fs::create_dir(&sub_dir).unwrap();
  let ctx_dir = Context::new();
  let err = Server::start(&ctx_dir, ServerConfig::default().with_unix_socket(sub_dir.to_str().unwrap())).await;
  assert_internal_err(err, "not a socket");
  assert!(sub_dir.is_dir());
  assert_no_staging_dirs(dir.path());

  // 4. Socket path exceeding the 108-byte ambient sun_path limit:
  // Linux/Android bind/probe via /proc/self/fd/<fd> so long paths succeed; other Unix targets reject with sun_path.
  let deep = dir.join("a".repeat(40)).join("b".repeat(40)).join("c".repeat(40));
  std::fs::create_dir_all(&deep).unwrap();
  let long_sock = deep.join("s.sock");
  let long_sock_str = long_sock.to_str().unwrap();
  let ctx_long = Context::new();
  #[cfg(any(target_os = "linux", target_os = "android"))]
  {
    let server = Server::start(&ctx_long, ServerConfig::default().with_unix_socket(long_sock_str)).await.expect("start server on long unix socket path via /proc/self/fd");
    assert!(long_sock.exists());
    assert_no_staging_dirs(&deep);

    let ctx_dup = Context::new();
    let err = Server::start(&ctx_dup, ServerConfig::default().with_unix_socket(long_sock_str)).await;
    assert_internal_err(err, "already in use");
    assert_no_staging_dirs(&deep);

    server.close().await;
    assert!(!long_sock.exists());
    assert_no_staging_dirs(&deep);
    dispose(&ctx_long).await;
  }
  #[cfg(not(any(target_os = "linux", target_os = "android")))]
  {
    let err = Server::start(&ctx_long, ServerConfig::default().with_unix_socket(long_sock_str)).await;
    assert_internal_err(err, "sun_path");
    assert!(!long_sock.exists());
    assert_no_staging_dirs(&deep);
  }
}

#[cfg(unix)]
#[tokio::test]
async fn unix_socket_close_only_unlinks_matching_inode() {
  use std::os::unix::fs::MetadataExt;

  let dir = TempDir::new("uds-ino");

  // Case 1: Socket replaced by a regular file before Server::close.
  let sock1 = dir.join("replaced-file.sock");
  let sock1_str = sock1.to_str().unwrap().to_owned();
  let ctx1 = Context::new();
  let server1 = Server::start(&ctx1, ServerConfig::default().with_unix_socket(&sock1_str)).await.expect("start server1");

  std::fs::remove_file(&sock1).expect("remove original socket");
  std::fs::write(&sock1, b"replacement-owner").expect("write replacement file");
  let rep_meta = std::fs::symlink_metadata(&sock1).expect("stat replacement file");
  let rep_id = (rep_meta.dev(), rep_meta.ino());

  server1.close().await;
  let after_meta = std::fs::symlink_metadata(&sock1).expect("replacement file must not be unlinked by old server");
  assert_eq!((after_meta.dev(), after_meta.ino()), rep_id);
  assert_eq!(std::fs::read(&sock1).unwrap(), b"replacement-owner");
  dispose(&ctx1).await;

  // Case 2: Socket replaced by another live UnixListener before Server::close.
  let sock2 = dir.join("replaced-sock.sock");
  let sock2_str = sock2.to_str().unwrap().to_owned();
  let ctx2 = Context::new();
  let server2 = Server::start(&ctx2, ServerConfig::default().with_unix_socket(&sock2_str)).await.expect("start server2");

  std::fs::remove_file(&sock2).expect("remove original socket2");
  let other_listener = std::os::unix::net::UnixListener::bind(&sock2).expect("bind replacement listener");
  let other_meta = std::fs::symlink_metadata(&sock2).expect("stat replacement listener");
  let other_id = (other_meta.dev(), other_meta.ino());

  server2.close().await;
  let after_sock = std::fs::symlink_metadata(&sock2).expect("replacement socket must not be unlinked by old server");
  assert_eq!((after_sock.dev(), after_sock.ino()), other_id);
  assert!(std::os::unix::net::UnixStream::connect(&sock2).is_ok(), "replacement listener must remain connectable");
  drop(other_listener);
  dispose(&ctx2).await;
}

#[cfg(unix)]
#[test]
fn unix_socket_cleanup_drop_offloads_and_removes_socket_on_startup_failure() {
  use futures_util::future::FutureExt;

  let dir = TempDir::new("uds-drop");
  let sock_disposed = dir.join("disposed.sock");
  let sock_disposed_str = sock_disposed.to_str().unwrap().to_owned();
  let sock_cancelled = dir.join("cancelled.sock");
  let sock_cancelled_str = sock_cancelled.to_str().unwrap().to_owned();

  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("build current_thread runtime");
  rt.block_on(async {
    // 1. Startup fails after bind on a disposed child scope, dropping UnixSocketCleanup on the async worker.
    let root = Context::new();
    let child = root.with_child_scope();
    dispose(&child).await;
    let res = Server::start(&child, ServerConfig::default().with_unix_socket(&sock_disposed_str).with_unix_socket_mode(0o600)).await;
    match res {
      Err(cordis_server::ServerError::Core(err)) => {
        assert!(err.to_string().contains("disposed"), "unexpected error for disposed child Context: {err}");
      }
      Ok(_) => panic!("Server::start on a disposed child Context must fail after bind"),
      Err(other) => panic!("expected ServerError::Core for disposed child Context, got {other:?}"),
    }

    // 2. Startup future is cancelled immediately after spawning the blocking bind task.
    let cancel_ctx = Context::new();
    let mut fut = Box::pin(Server::start(&cancel_ctx, ServerConfig::default().with_unix_socket(&sock_cancelled_str).with_unix_socket_mode(0o600)));
    let first_poll = fut.as_mut().now_or_never();
    assert!(first_poll.is_none(), "Server::start must yield while bind runs on blocking pool");
    drop(fut);
    dispose(&cancel_ctx).await;
  });
  // Dropping the Tokio runtime waits deterministically for spawned blocking cleanup tasks.
  drop(rt);

  assert!(!sock_disposed.exists(), "UnixSocketCleanup::drop must remove bound socket after startup failure");
  assert!(!sock_cancelled.exists(), "UnixSocketCleanup::drop must remove bound socket after cancelled startup");
  assert_no_staging_dirs(dir.path());
}

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn unix_socket_start_and_close_do_not_stall_async_worker() {
  use std::sync::Arc;
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

  let dir = TempDir::new("uds-async");
  let sock = dir.join("nonblock.sock");
  let sock_str = sock.to_str().unwrap().to_owned();

  let stop = Arc::new(AtomicBool::new(false));
  let ticks = Arc::new(AtomicUsize::new(0));
  let stop_bg = Arc::clone(&stop);
  let ticks_bg = Arc::clone(&ticks);
  let bg = tokio::spawn(async move {
    while !stop_bg.load(Ordering::Relaxed) {
      ticks_bg.fetch_add(1, Ordering::Relaxed);
      tokio::task::yield_now().await;
    }
  });

  let ctx = Context::new();
  let ticks_before_start = ticks.load(Ordering::Relaxed);
  let server = Server::start(&ctx, ServerConfig::default().with_unix_socket(&sock_str).with_unix_socket_mode(0o600)).await.expect("start unix server");
  let ticks_after_start = ticks.load(Ordering::Relaxed);
  assert!(ticks_after_start > ticks_before_start, "concurrent async task should make progress while Server::start offloads bind");

  server.close().await;
  let ticks_after_close = ticks.load(Ordering::Relaxed);
  assert!(ticks_after_close > ticks_after_start, "concurrent async task should make progress while Server::close offloads unlink");
  assert!(!sock.exists());
  assert_no_staging_dirs(dir.path());

  stop.store(true, Ordering::Relaxed);
  bg.await.unwrap();
  dispose(&ctx).await;
}

#[cfg(unix)]
#[tokio::test]
async fn unix_socket_dirfd_cleanup_survives_parent_rename_and_preserves_decoy() {
  use std::os::unix::fs::MetadataExt;
  use std::os::unix::net::{UnixListener, UnixStream};

  let root = TempDir::new("uds-dirfd-rename");

  // 1. Server::close unlinks the original socket in the renamed parent directory via the pinned
  //    dirfd and never touches a decoy socket placed at the original path.
  let orig_dir = root.join("orig-close");
  let moved_dir = root.join("moved-close");
  std::fs::create_dir(&orig_dir).expect("create orig dir");
  let orig_sock = orig_dir.join("srv.sock");
  let moved_sock = moved_dir.join("srv.sock");
  let orig_sock_str = orig_sock.to_str().unwrap().to_owned();

  let ctx = Context::new();
  let server = Server::start(&ctx, ServerConfig::default().with_unix_socket(&orig_sock_str).with_unix_socket_mode(0o600)).await.expect("start unix server");
  assert!(orig_sock.exists());

  std::fs::rename(&orig_dir, &moved_dir).expect("rename parent dir before close");
  assert!(moved_sock.exists(), "original socket must exist at moved path");

  std::fs::create_dir(&orig_dir).expect("recreate original dir for decoy");
  let decoy_listener = UnixListener::bind(&orig_sock).expect("bind decoy socket at old path");
  let decoy_meta = std::fs::symlink_metadata(&orig_sock).expect("stat decoy socket");
  let decoy_id = (decoy_meta.dev(), decoy_meta.ino());

  server.close().await;
  assert!(!moved_sock.exists(), "Server::close must unlink original socket via pinned dirfd after parent rename");
  let after_decoy = std::fs::symlink_metadata(&orig_sock).expect("decoy socket at old path must not be unlinked");
  assert_eq!((after_decoy.dev(), after_decoy.ino()), decoy_id);
  assert!(UnixStream::connect(&orig_sock).is_ok(), "decoy listener at old path must remain connectable");

  drop(decoy_listener);
  dispose(&ctx).await;

  // 2. Startup-failure drop of the pinned UnixSocketCleanup guard returned by bind_unix_listener
  //    also unlinks the original socket in the renamed directory and leaves a decoy untouched.
  let orig_dir2 = root.join("orig-drop");
  let moved_dir2 = root.join("moved-drop");
  std::fs::create_dir(&orig_dir2).expect("create orig2 dir");
  let orig_sock2 = orig_dir2.join("startup.sock");
  let moved_sock2 = moved_dir2.join("startup.sock");
  let orig_sock2_str = orig_sock2.to_str().unwrap().to_owned();

  let (listener, cleanup) = cordis_server::server::unix_socket::bind_unix_listener(&orig_sock2_str, Some(0o600)).expect("bind unix listener");
  assert!(orig_sock2.exists());

  std::fs::rename(&orig_dir2, &moved_dir2).expect("rename parent dir before startup-failure drop");
  assert!(moved_sock2.exists());

  std::fs::create_dir(&orig_dir2).expect("recreate orig2 dir for decoy");
  let decoy_listener2 = UnixListener::bind(&orig_sock2).expect("bind decoy2 socket at old path");
  let decoy_meta2 = std::fs::symlink_metadata(&orig_sock2).expect("stat decoy2 socket");
  let decoy_id2 = (decoy_meta2.dev(), decoy_meta2.ino());

  drop(listener);
  tokio::task::spawn_blocking(move || drop(cleanup)).await.expect("offload startup-failure cleanup drop");

  assert!(!moved_sock2.exists(), "startup-failure cleanup drop must unlink original socket via pinned dirfd after parent rename");
  let after_decoy2 = std::fs::symlink_metadata(&orig_sock2).expect("decoy2 socket at old path must not be unlinked");
  assert_eq!((after_decoy2.dev(), after_decoy2.ino()), decoy_id2);
  assert!(UnixStream::connect(&orig_sock2).is_ok(), "decoy2 listener at old path must remain connectable");

  drop(decoy_listener2);
}
