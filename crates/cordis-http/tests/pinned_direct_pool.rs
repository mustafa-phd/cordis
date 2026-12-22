#![cfg(not(target_arch = "wasm32"))]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use cordis_http::{
    FetchInit, HttpErrorCode, HttpHeaders, HttpTransport, NtexHttpTransport, RedirectMode,
    RequestBody,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use url::Url;

fn pinned_fetch_init(
    pinned_addrs: Vec<SocketAddr>,
    block_private_ips: bool,
    keep_alive: Option<bool>,
) -> FetchInit {
    FetchInit {
        method: "GET".to_owned(),
        headers: HttpHeaders::new(),
        body: RequestBody::Empty,
        keep_alive,
        redirect: RedirectMode::Manual,
        max_redirects: None,
        connect_timeout: Some(2_000),
        headers_timeout: Some(2_000),
        body_timeout: None,
        signal: None,
        proxy: None,
        pinned_addrs: Some(pinned_addrs),
        block_private_ips,
        allow_loopback: false,
        tls: None,
    }
}

struct KeepAliveServer {
    addr: SocketAddr,
    accepted_conns: Arc<AtomicUsize>,
    total_reqs: Arc<AtomicUsize>,
    close_headers_seen: Arc<AtomicUsize>,
    eof_notify: Arc<Notify>,
    handle: tokio::task::JoinHandle<()>,
}

async fn spawn_keep_alive_server(tag: &'static str) -> KeepAliveServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted_conns = Arc::new(AtomicUsize::new(0));
    let total_reqs = Arc::new(AtomicUsize::new(0));
    let close_headers_seen = Arc::new(AtomicUsize::new(0));
    let eof_notify = Arc::new(Notify::new());

    let conns_srv = Arc::clone(&accepted_conns);
    let reqs_srv = Arc::clone(&total_reqs);
    let close_srv = Arc::clone(&close_headers_seen);
    let eof_srv = Arc::clone(&eof_notify);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            conns_srv.fetch_add(1, Ordering::SeqCst);
            let reqs_c = Arc::clone(&reqs_srv);
            let close_c = Arc::clone(&close_srv);
            let eof_c = Arc::clone(&eof_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    let n = match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => {
                            eof_c.notify_waiters();
                            break;
                        }
                        Ok(n) => n,
                    };
                    reqs_c.fetch_add(1, Ordering::SeqCst);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let wants_close = req.lines().any(|line| {
                        line.split_once(':').is_some_and(|(k, v)| {
                            k.eq_ignore_ascii_case("connection")
                                && v.trim().eq_ignore_ascii_case("close")
                        })
                    });
                    if wants_close {
                        close_c.fetch_add(1, Ordering::SeqCst);
                    }
                    let conn_hdr = if wants_close { "close" } else { "keep-alive" };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\n\r\n{tag}",
                        tag.len()
                    );
                    if sock.write_all(resp.as_bytes()).await.is_err() {
                        break;
                    }
                    if wants_close {
                        let _ = sock.shutdown().await;
                        break;
                    }
                }
            });
        }
    });

    KeepAliveServer {
        addr,
        accepted_conns,
        total_reqs,
        close_headers_seen,
        eof_notify,
        handle,
    }
}

#[tokio::test]
async fn pinned_direct_requests_reuse_keep_alive_connection() {
    let srv = spawn_keep_alive_server("pooled-ok").await;
    let transport = NtexHttpTransport::with_workers(1);

    for i in 0..20 {
        let host = if i % 2 == 0 {
            "Pinned.Cordis.Invalid"
        } else {
            "pinned.cordis.invalid"
        };
        let url = Url::parse(&format!("http://{host}:{}/req/{i}", srv.addr.port())).unwrap();
        let addrs = if i % 3 == 0 {
            vec![srv.addr, srv.addr]
        } else {
            vec![srv.addr]
        };
        let resp = transport
            .fetch(url, pinned_fetch_init(addrs, false, None), None)
            .await
            .expect("pinned direct request must succeed");
        assert_eq!(resp.text().await.unwrap(), "pooled-ok");
    }

    assert_eq!(srv.total_reqs.load(Ordering::SeqCst), 20);
    assert_eq!(
        srv.accepted_conns.load(Ordering::SeqCst),
        1,
        "repeated pinned direct requests to the same host/port/IP set must reuse 1 keep-alive connection"
    );
    assert_eq!(
        srv.close_headers_seen.load(Ordering::SeqCst),
        0,
        "pooled pinned direct requests must not inject Connection: close by default"
    );

    transport.close();
    srv.handle.abort();
}

#[tokio::test]
async fn pinned_direct_respects_explicit_keep_alive_false() {
    let srv = spawn_keep_alive_server("close-ok").await;
    let transport = NtexHttpTransport::with_workers(1);
    let url = Url::parse(&format!(
        "http://close-test.cordis.invalid:{}/probe",
        srv.addr.port()
    ))
    .unwrap();

    for _ in 0..3 {
        let resp = transport
            .fetch(
                url.clone(),
                pinned_fetch_init(vec![srv.addr], false, Some(false)),
                None,
            )
            .await
            .expect("pinned direct request with keep_alive=false must succeed");
        assert_eq!(resp.text().await.unwrap(), "close-ok");
    }

    assert_eq!(srv.total_reqs.load(Ordering::SeqCst), 3);
    assert_eq!(srv.close_headers_seen.load(Ordering::SeqCst), 3);
    assert_eq!(srv.accepted_conns.load(Ordering::SeqCst), 3);

    transport.close();
    srv.handle.abort();
}

#[tokio::test]
async fn pinned_direct_isolates_same_hostname_across_ip_sets_and_fails_closed() {
    let srv_a = spawn_keep_alive_server("server-a").await;
    let srv_b = spawn_keep_alive_server("server-b").await;
    let transport = NtexHttpTransport::with_workers(1);
    let url = Url::parse(&format!(
        "http://same-host.cordis.invalid:{}/probe",
        srv_a.addr.port()
    ))
    .unwrap();

    // Repeated requests pinned to server A reuse A's connection.
    for _ in 0..3 {
        let resp = transport
            .fetch(
                url.clone(),
                pinned_fetch_init(vec![srv_a.addr], false, None),
                None,
            )
            .await
            .unwrap();
        assert_eq!(resp.text().await.unwrap(), "server-a");
    }

    // Same hostname pinned to server B must NOT reuse A's socket, and reuses B's own socket.
    for _ in 0..3 {
        let resp = transport
            .fetch(
                url.clone(),
                pinned_fetch_init(vec![srv_b.addr], false, None),
                None,
            )
            .await
            .unwrap();
        assert_eq!(resp.text().await.unwrap(), "server-b");
    }

    // Returning to server A still hits A on its pooled socket.
    let resp = transport
        .fetch(
            url.clone(),
            pinned_fetch_init(vec![srv_a.addr], false, None),
            None,
        )
        .await
        .unwrap();
    assert_eq!(resp.text().await.unwrap(), "server-a");

    assert_eq!(srv_a.accepted_conns.load(Ordering::SeqCst), 1);
    assert_eq!(srv_a.total_reqs.load(Ordering::SeqCst), 4);
    assert_eq!(srv_b.accepted_conns.load(Ordering::SeqCst), 1);
    assert_eq!(srv_b.total_reqs.load(Ordering::SeqCst), 3);

    // Empty pinned_addrs fails closed before consulting or inserting into the pool.
    let empty_err = transport
        .fetch(
            url.clone(),
            pinned_fetch_init(Vec::new(), false, None),
            None,
        )
        .await
        .expect_err("empty pinned_addrs must fail closed");
    assert_eq!(empty_err.code(), Some(HttpErrorCode::NetworkError));

    // Private IP with block_private_ips=true fails closed before consulting or inserting into the pool.
    let ssrf_err = transport
        .fetch(
            url.clone(),
            pinned_fetch_init(vec![srv_a.addr], true, None),
            None,
        )
        .await
        .expect_err("private pinned_addrs with block_private_ips=true must fail closed");
    assert_eq!(ssrf_err.code(), Some(HttpErrorCode::ConfigError));
    assert!(
        ssrf_err.message().contains("SSRF blocked:"),
        "expected SSRF blocked message, got: {}",
        ssrf_err.message()
    );
    assert_eq!(
        srv_a.total_reqs.load(Ordering::SeqCst),
        4,
        "blocked request must not dial or reuse server A's socket"
    );

    transport.close();
    srv_a.handle.abort();
    srv_b.handle.abort();
}

#[tokio::test]
async fn pinned_direct_lru_eviction_closes_idle_socket_deterministically() {
    let srv_a = spawn_keep_alive_server("srv-a").await;
    let srv_b = spawn_keep_alive_server("srv-b").await;
    let srv_c = spawn_keep_alive_server("srv-c").await;

    let transport = NtexHttpTransport::with_workers_and_proxy_cache_limit(1, 2);

    let url_a = Url::parse(&format!("http://a.cordis.invalid:{}/", srv_a.addr.port())).unwrap();
    let url_b = Url::parse(&format!("http://b.cordis.invalid:{}/", srv_b.addr.port())).unwrap();
    let url_c = Url::parse(&format!("http://c.cordis.invalid:{}/", srv_c.addr.port())).unwrap();

    // Populate capacity=2 pool with A (LRU) and B (MRU).
    let r_a = transport
        .fetch(
            url_a.clone(),
            pinned_fetch_init(vec![srv_a.addr], false, None),
            None,
        )
        .await
        .unwrap();
    assert_eq!(r_a.text().await.unwrap(), "srv-a");

    let r_b = transport
        .fetch(
            url_b.clone(),
            pinned_fetch_init(vec![srv_b.addr], false, None),
            None,
        )
        .await
        .unwrap();
    assert_eq!(r_b.text().await.unwrap(), "srv-b");

    // Register EOF waiter on server A before triggering eviction.
    let eof_a = srv_a.eof_notify.notified();

    // Inserting C exceeds capacity=2 -> evicts and drops A's pinned client.
    let r_c = transport
        .fetch(
            url_c.clone(),
            pinned_fetch_init(vec![srv_c.addr], false, None),
            None,
        )
        .await
        .unwrap();
    assert_eq!(r_c.text().await.unwrap(), "srv-c");

    tokio::time::timeout(Duration::from_secs(2), eof_a)
        .await
        .expect("evicting pinned client A must close its idle keep-alive socket");

    // B is still cached and reuses its existing connection.
    let r_b2 = transport
        .fetch(
            url_b.clone(),
            pinned_fetch_init(vec![srv_b.addr], false, None),
            None,
        )
        .await
        .unwrap();
    assert_eq!(r_b2.text().await.unwrap(), "srv-b");
    assert_eq!(srv_b.accepted_conns.load(Ordering::SeqCst), 1);

    // Re-requesting A must establish a fresh connection since A was evicted.
    let r_a2 = transport
        .fetch(
            url_a,
            pinned_fetch_init(vec![srv_a.addr], false, None),
            None,
        )
        .await
        .unwrap();
    assert_eq!(r_a2.text().await.unwrap(), "srv-a");
    assert_eq!(srv_a.accepted_conns.load(Ordering::SeqCst), 2);

    transport.close();
    srv_a.handle.abort();
    srv_b.handle.abort();
    srv_c.handle.abort();
}
