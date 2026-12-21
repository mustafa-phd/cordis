#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use cordis_core::Context;
use cordis_http::{
    AbortController, HeaderPatch, Http, HttpConfig, HttpProxyScope, HttpTransport, LruProxyPool,
    NtexHttpTransport, PROXY_DISPATCHER_CACHE_LIMIT, ProxyConnector, ProxyDescriptor, RequestBody,
    RequestConfig, SocksDnsMode, SocksProxyDescriptor, SocksVersion, bypass_proxy,
    negotiate_http_connect, negotiate_socks4, open_http_connect_stream, open_socks_stream,
    proxy_cache_key,
};
use futures_util::stream::StreamExt;
use percent_encoding::percent_decode_str;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Barrier, oneshot};
use url::Url;

#[test]
fn no_proxy_matching_host_subdomain_port_wildcard_and_ipv6() {
    let rules = vec![
        "example.com".into(),
        ".corp.local".into(),
        "port-only.test:8080".into(),
        "[::1]".into(),
        "[2001:db8::1]:9443".into(),
    ];

    // Exact and subdomain matches
    assert!(bypass_proxy(
        &Url::parse("http://example.com/a").unwrap(),
        Some(&rules)
    ));
    assert!(bypass_proxy(
        &Url::parse("https://sub.example.com/a").unwrap(),
        Some(&rules)
    ));
    assert!(!bypass_proxy(
        &Url::parse("https://notexample.com/a").unwrap(),
        Some(&rules)
    ));
    assert!(bypass_proxy(
        &Url::parse("http://a.corp.local/").unwrap(),
        Some(&rules)
    ));
    assert!(bypass_proxy(
        &Url::parse("http://corp.local/").unwrap(),
        Some(&rules)
    ));

    // Explicit port matching
    assert!(bypass_proxy(
        &Url::parse("http://port-only.test:8080/").unwrap(),
        Some(&rules)
    ));
    assert!(!bypass_proxy(
        &Url::parse("http://port-only.test:9090/").unwrap(),
        Some(&rules)
    ));
    assert!(!bypass_proxy(
        &Url::parse("http://port-only.test/").unwrap(),
        Some(&rules)
    ));

    // IPv6 bracketed hosts with and without port
    assert!(bypass_proxy(
        &Url::parse("http://[::1]:3000/").unwrap(),
        Some(&rules)
    ));
    assert!(bypass_proxy(
        &Url::parse("http://[::1]/").unwrap(),
        Some(&rules)
    ));
    assert!(bypass_proxy(
        &Url::parse("https://[2001:db8::1]:9443/").unwrap(),
        Some(&rules)
    ));
    assert!(!bypass_proxy(
        &Url::parse("https://[2001:db8::1]:443/").unwrap(),
        Some(&rules)
    ));

    // Wildcard
    assert!(bypass_proxy(
        &Url::parse("https://anything.invalid/").unwrap(),
        Some(&["*".into()])
    ));
    assert!(!bypass_proxy(
        &Url::parse("https://anything.invalid/").unwrap(),
        None
    ));
}

#[test]
fn lru_proxy_pool_capacity_64_reuse_and_scope_eviction() {
    assert_eq!(PROXY_DISPATCHER_CACHE_LIMIT, 64);

    let mut pool: LruProxyPool<usize> = LruProxyPool::new();
    let evicted = Arc::new(AtomicUsize::new(0));
    let scope_a = HttpProxyScope {
        registration_id: 1,
        scheme: "http".into(),
    };
    let scope_b = HttpProxyScope {
        registration_id: 2,
        scheme: "socks5".into(),
    };

    // Insert 64 entries under scope_a
    for i in 0..64 {
        let desc = ProxyDescriptor::Http {
            url: format!("http://127.0.0.1:{}", 10_000 + i),
        };
        let evicted_cb = Arc::clone(&evicted);
        let v = pool
            .get_or_insert_with(
                &desc,
                Some(&scope_a),
                || Ok::<usize, ()>(i),
                move |_| {
                    evicted_cb.fetch_add(1, Ordering::SeqCst);
                },
            )
            .unwrap();
        assert_eq!(*v, i);
    }
    assert_eq!(pool.len(), 64);
    assert_eq!(evicted.load(Ordering::SeqCst), 0);

    // Touch entry 0 so entry 1 becomes LRU
    let d0 = ProxyDescriptor::Http {
        url: "http://127.0.0.1:10000".into(),
    };
    let v0 = pool
        .get_or_insert_with(&d0, Some(&scope_a), || Ok::<usize, ()>(999), |_| {})
        .unwrap();
    assert_eq!(*v0, 0);

    // Insert 65th entry under scope_b -> evicts entry 1
    let d64 = ProxyDescriptor::Http {
        url: "http://127.0.0.1:20000".into(),
    };
    let evicted_cb = Arc::clone(&evicted);
    let _ = pool
        .get_or_insert_with(
            &d64,
            Some(&scope_b),
            || Ok::<usize, ()>(64),
            move |val| {
                assert_eq!(val, 1);
                evicted_cb.fetch_add(1, Ordering::SeqCst);
            },
        )
        .unwrap();
    assert_eq!(pool.len(), 64);
    assert_eq!(evicted.load(Ordering::SeqCst), 1);

    // Evict scope_a -> leaves only scope_b's 1 entry
    let removed = pool.evict_scope(1, Some("http"));
    assert_eq!(removed.len(), 63);
    assert_eq!(pool.len(), 1);

    // Key normalization check
    let k1 = proxy_cache_key(&d0, Some(&scope_a));
    let k2 = proxy_cache_key(&d0, Some(&scope_b));
    assert_ne!(k1, k2);
}

#[tokio::test]
async fn http_forward_proxy_sends_absolute_form_and_proxy_auth_and_respects_no_proxy() {
    let seen_requests = Arc::new(std::sync::Mutex::new(Vec::<(String, Option<String>)>::new()));
    let seen_srv = Arc::clone(&seen_requests);

    // Spawn mock HTTP forward proxy
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let proxy_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = proxy_listener.accept().await else {
                break;
            };
            let seen_srv = Arc::clone(&seen_srv);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos;
                            }
                        }
                    }
                };
                let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let mut lines = head.split("\r\n");
                let req_line = lines.next().unwrap_or("").to_string();
                let mut proxy_auth = None;
                for line in lines {
                    if let Some((k, v)) = line.split_once(':')
                        && k.eq_ignore_ascii_case("proxy-authorization")
                    {
                        proxy_auth = Some(v.trim().to_string());
                    }
                }
                seen_srv
                    .lock()
                    .unwrap()
                    .push((req_line.clone(), proxy_auth));
                let body = format!("proxied:{req_line}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    // Spawn direct origin server for no_proxy bypass check
    let direct_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let direct_port = direct_listener.local_addr().unwrap().port();
    let direct_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = direct_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 6\r\nConnection: close\r\n\r\ndirect";
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            proxy_agent: Some(format!("http://bob:pw@127.0.0.1:{proxy_port}")),
            no_proxy: Some(vec![format!("127.0.0.1:{direct_port}")]),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    // Proxied plain HTTP request must send absolute-form target and Basic Proxy-Authorization
    let proxied = http
        .get("http://example.invalid/hello?x=1", RequestConfig::default())
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert!(proxied.contains("GET http://example.invalid/hello?x=1 HTTP/1.1"));

    {
        let log = seen_requests.lock().unwrap();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].0, "GET http://example.invalid/hello?x=1 HTTP/1.1");
        // base64("bob:pw") == "Ym9iOnB3"
        assert_eq!(log[0].1.as_deref(), Some("Basic Ym9iOnB3"));
    }

    // no_proxy target bypasses proxy and hits direct server
    let direct_url = format!("http://127.0.0.1:{direct_port}/bypass");
    let direct = http
        .get(&direct_url, RequestConfig::default())
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(direct, "direct");
    assert_eq!(seen_requests.lock().unwrap().len(), 1);

    proxy_task.abort();
    direct_task.abort();
}

#[tokio::test]
async fn http_connect_tunnel_handshake_and_bidirectional_relay() {
    // Target echo TCP server behind the CONNECT proxy
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target_listener.local_addr().unwrap().port();
    let target_task = tokio::spawn(async move {
        let (mut sock, _) = target_listener.accept().await.unwrap();
        let mut buf = [0u8; 64];
        let n = sock.read(&mut buf).await.unwrap();
        sock.write_all(b"pong:").await.unwrap();
        sock.write_all(&buf[..n]).await.unwrap();
    });

    // Mock HTTP CONNECT proxy server
    let connect_seen = Arc::new(std::sync::Mutex::new(None::<(String, Option<String>)>));
    let connect_seen_srv = Arc::clone(&connect_seen);
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let proxy_task = tokio::spawn(async move {
        let (mut client, _) = proxy_listener.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        let header_end = loop {
            let n = client.read(&mut tmp).await.unwrap();
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };
        let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
        let mut lines = head.split("\r\n");
        let req_line = lines.next().unwrap_or("").to_string();
        let mut auth = None;
        for l in lines {
            if let Some((k, v)) = l.split_once(':')
                && k.eq_ignore_ascii_case("proxy-authorization")
            {
                auth = Some(v.trim().to_string());
            }
        }
        *connect_seen_srv.lock().unwrap() = Some((req_line.clone(), auth));
        let dest = req_line.split_whitespace().nth(1).unwrap().to_string();
        let mut upstream = TcpStream::connect(&dest).await.unwrap();
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    });

    let mut stream = open_http_connect_stream(
        "127.0.0.1",
        proxy_port,
        Some("Basic dXNlcjpwYXNz"),
        "127.0.0.1",
        target_port,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    stream.write_all(b"ping").await.unwrap();
    let mut reply = [0u8; 32];
    let n = stream.read(&mut reply).await.unwrap();
    assert_eq!(&reply[..n], b"pong:ping");

    let seen = connect_seen.lock().unwrap().clone().unwrap();
    assert_eq!(seen.0, format!("CONNECT 127.0.0.1:{target_port} HTTP/1.1"));
    assert_eq!(seen.1.as_deref(), Some("Basic dXNlcjpwYXNz"));

    // Also test negotiate_http_connect error on 407 Proxy Auth Required
    let reject_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reject_port = reject_listener.local_addr().unwrap().port();
    let reject_task = tokio::spawn(async move {
        let (mut sock, _) = reject_listener.accept().await.unwrap();
        let mut buf = [0u8; 512];
        let _ = sock.read(&mut buf).await;
        let _ = sock
            .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            .await;
    });
    let s = TcpStream::connect(("127.0.0.1", reject_port))
        .await
        .unwrap();
    let err = negotiate_http_connect(s, None, "example.com", 443)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("407"));

    proxy_task.abort();
    target_task.abort();
    reject_task.abort();
}

#[tokio::test]
async fn custom_proxy_registration_override_and_disposal() {
    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    // Unregistered scheme fails
    let cfg = RequestConfig::default().proxy_agent("custom://127.0.0.1:9999");
    let err = http
        .get("http://example.invalid/", cfg.clone())
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("Unsupported proxy protocol")
            || err.to_string().to_ascii_lowercase().contains("proxy")
    );

    // Register custom scheme
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_cb = Arc::clone(&calls);
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let proxy_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = proxy_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let guard = http
        .proxy(&["custom"], move |_url| {
            calls_cb.fetch_add(1, Ordering::SeqCst);
            ProxyDescriptor::Http {
                url: format!("http://127.0.0.1:{proxy_port}"),
            }
        })
        .unwrap();

    // First and second requests hit cache (resolver called once)
    let r1 = http
        .get("http://example.invalid/1", cfg.clone())
        .await
        .unwrap()
        .into_text()
        .unwrap();
    let r2 = http
        .get("http://example.invalid/2", cfg.clone())
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(r1, "ok");
    assert_eq!(r2, "ok");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Disposing removes registration and evicts cache
    guard.dispose().await.unwrap();
    let err_after = http.get("http://example.invalid/3", cfg).await.unwrap_err();
    assert!(err_after.to_string().to_ascii_lowercase().contains("proxy"));

    proxy_task.abort();
}

#[tokio::test]
async fn http_forward_proxy_rejects_crlf_nul_in_headers_and_method_without_tainting_pool() {
    let seen_wire = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen_srv = Arc::clone(&seen_wire);

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let proxy_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = proxy_listener.accept().await else {
                break;
            };
            let seen_srv = Arc::clone(&seen_srv);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let header_end = loop {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos;
                        }
                        match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    buf.drain(..header_end + 4);
                    seen_srv.lock().unwrap().push(head);

                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
                    if sock.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });

    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            proxy_agent: Some(format!("http://127.0.0.1:{proxy_port}")),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    // Prime the pooled keep-alive forward-proxy connection with a valid request.
    let first = http
        .get("http://example.invalid/first", RequestConfig::default())
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(first, "ok");

    // 1. CRLF request-smuggling payload in header value must be rejected before writing.
    let mut smuggle_cfg = RequestConfig::default();
    smuggle_cfg.config.headers = HeaderPatch::new().set(
        "x-test",
        "ok\r\nX-Injected: marker\r\n\r\nGET http://example.invalid/smuggled HTTP/1.1\r\nHost: example.invalid",
    );
    assert!(
        http.request("http://example.invalid/ping", smuggle_cfg)
            .await
            .is_err()
    );

    // 2. NUL and control bytes in header value must be rejected.
    let nul_val_cfg = RequestConfig::default().header("x-nul", "bad\0value");
    assert!(
        http.request("http://example.invalid/ping", nul_val_cfg)
            .await
            .is_err()
    );

    // 3. CRLF, NUL, and invalid token characters in header name must be rejected.
    for bad_name in ["X-Bad\r\nInjected", "X-Bad\0Name", "X-Bad Name", ""] {
        let bad_name_cfg = RequestConfig::default().header(bad_name, "value");
        assert!(
            http.request("http://example.invalid/ping", bad_name_cfg)
                .await
                .is_err(),
            "expected invalid header name {bad_name:?} to fail"
        );
    }

    // 4. CRLF, NUL, and whitespace in HTTP method must be rejected.
    for bad_method in [
        "GET http://example.invalid/smuggled HTTP/1.1\r\nX-Injected: 1",
        "GET\r\nX-Injected: 1",
        "GET\0",
        "BAD METHOD",
        "",
    ] {
        let bad_method_cfg = RequestConfig::default().method(bad_method);
        assert!(
            http.request("http://example.invalid/ping", bad_method_cfg)
                .await
                .is_err(),
            "expected invalid method {bad_method:?} to fail"
        );
    }

    // 5. Invalid custom Host header value must be rejected.
    let bad_host_cfg = RequestConfig::default().header("Host", "example.invalid/path");
    assert!(
        http.request("http://example.invalid/ping", bad_host_cfg)
            .await
            .is_err()
    );

    // Subsequent valid request still succeeds cleanly over the untainted pool.
    let second = http
        .get("http://example.invalid/second", RequestConfig::default())
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(second, "ok");

    let wire = seen_wire.lock().unwrap();
    assert_eq!(
        wire.len(),
        2,
        "only the two valid requests should reach proxy"
    );
    for req in wire.iter() {
        assert!(!req.contains("X-Injected"));
        assert!(!req.contains("/smuggled"));
    }

    proxy_task.abort();
}

#[tokio::test]
async fn http_forward_proxy_strips_url_userinfo_from_request_line() {
    let seen_wire = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen_srv = Arc::clone(&seen_wire);

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let proxy_task = tokio::spawn(async move {
        let (mut sock, _) = proxy_listener.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            let n = sock.read(&mut tmp).await.unwrap();
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };
        let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
        seen_srv.lock().unwrap().push(head);
        let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        let _ = sock.write_all(resp.as_bytes()).await;
    });

    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            proxy_agent: Some(format!("http://127.0.0.1:{proxy_port}")),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    let text = http
        .get(
            "http://secret_user:secret_pass@example.invalid/private?k=v",
            RequestConfig::default(),
        )
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(text, "ok");

    let wire = seen_wire.lock().unwrap();
    assert_eq!(wire.len(), 1);
    let req_line = wire[0].split("\r\n").next().unwrap_or("");
    assert_eq!(req_line, "GET http://example.invalid/private?k=v HTTP/1.1");
    assert!(!wire[0].contains("secret_user"));
    assert!(!wire[0].contains("secret_pass"));

    proxy_task.abort();
}

#[tokio::test]
async fn http_connect_rejects_invalid_dest_host_and_proxy_auth_before_writing() {
    let bytes_received = Arc::new(AtomicUsize::new(0));
    let bytes_srv = Arc::clone(&bytes_received);

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let proxy_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = proxy_listener.accept().await else {
                break;
            };
            let bytes_srv = Arc::clone(&bytes_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                if let Ok(n) = sock.read(&mut buf).await {
                    bytes_srv.fetch_add(n, Ordering::SeqCst);
                }
            });
        }
    });

    // Reject CRLF/NUL/control bytes in proxy_auth via negotiate_http_connect.
    for bad_auth in [
        "Basic dGVzdA==\r\nX-Connect-Injected: marker",
        "Basic dGVzdA==\nX-Connect-Injected: marker",
        "Basic dGVzdA==\0nul",
        "Basic dGVzdA==\x7f",
    ] {
        let stream = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
        let err = negotiate_http_connect(stream, Some(bad_auth), "example.invalid", 443)
            .await
            .unwrap_err();
        assert_eq!(
            err.kind(),
            io::ErrorKind::InvalidInput,
            "expected InvalidInput for proxy_auth {bad_auth:?}"
        );
    }

    // Reject CRLF/NUL/whitespace/delimiters/empty in dest_host via negotiate_http_connect.
    for bad_host in [
        "",
        "[]",
        "example.invalid\r\nX-Injected: marker",
        "example.invalid\nX-Injected: marker",
        "example.invalid\0",
        "example.invalid extra",
        "example.invalid/path",
        "example.invalid?q=1",
        "example.invalid#frag",
        "user@example.invalid",
    ] {
        let stream = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
        let err = negotiate_http_connect(stream, None, bad_host, 443)
            .await
            .unwrap_err();
        assert_eq!(
            err.kind(),
            io::ErrorKind::InvalidInput,
            "expected InvalidInput for dest_host {bad_host:?}"
        );
    }

    // Also verify open_http_connect_stream fails fast with InvalidInput before connecting.
    let err = open_http_connect_stream(
        "127.0.0.1",
        proxy_port,
        Some("Basic dGVzdA==\r\nX-Connect-Injected: marker"),
        "example.invalid",
        443,
        Duration::from_secs(5),
    )
    .await
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    let err = open_http_connect_stream(
        "127.0.0.1",
        proxy_port,
        None,
        "example.invalid\r\nX-Injected: 1",
        443,
        Duration::from_secs(5),
    )
    .await
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    // Yield briefly so mock proxy read tasks observe EOF on all closed sockets.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        bytes_received.load(Ordering::SeqCst),
        0,
        "mock CONNECT proxy must receive zero bytes for invalid inputs"
    );

    proxy_task.abort();
}

async fn spawn_raw_response_proxy(raw_response: Vec<u8>) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let payload = raw_response.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let _ = sock.write_all(&payload).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    (port, task)
}

#[tokio::test]
async fn http_forward_proxy_rejects_oversized_content_length_and_chunked_sizes_without_aborting() {
    let cases: &[(&str, Vec<u8>)] = &[
        (
            "oversized Content-Length (1 TiB)",
            b"HTTP/1.1 200 OK\r\nContent-Length: 1099511627776\r\n\r\n".to_vec(),
        ),
        (
            "oversized chunked size (0x10000000000)",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10000000000\r\n".to_vec(),
        ),
        (
            "cumulative chunked body exceeding 16 MiB",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\n0123456789abcdef\r\n1000000\r\n"
                .to_vec(),
        ),
    ];

    for (label, raw) in cases {
        let (port, task) = spawn_raw_response_proxy(raw.clone()).await;
        let ctx = Context::new();
        let http = Http::register(
            &ctx,
            HttpConfig {
                proxy_agent: Some(format!("http://127.0.0.1:{port}")),
                ..HttpConfig::default()
            },
        )
        .unwrap();

        let res = async {
            let resp = http
                .request("http://example.invalid/test", RequestConfig::default())
                .await?;
            resp.bytes().await
        }
        .await;
        assert!(res.is_err(), "expected {label} to return Err(HttpError)");
        task.abort();
    }
}

#[tokio::test]
async fn http_forward_proxy_rejects_oversized_close_delimited_body() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let Ok((mut sock, _)) = listener.accept().await else {
            return;
        };
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            match sock.read(&mut tmp).await {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
            }
        }
        if sock
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n")
            .await
            .is_err()
        {
            return;
        }
        let chunk = vec![b'a'; 64 * 1024];
        // Write 16 MiB + 64 KiB without Content-Length or Transfer-Encoding.
        for _ in 0..257 {
            if sock.write_all(&chunk).await.is_err() {
                break;
            }
        }
    });

    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            proxy_agent: Some(format!("http://127.0.0.1:{port}")),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    let res = async {
        let resp = http
            .request("http://example.invalid/stream", RequestConfig::default())
            .await?;
        resp.bytes().await
    }
    .await;
    assert!(
        res.is_err(),
        "expected oversized close-delimited body to fail"
    );
    task.abort();
}

#[tokio::test]
async fn http_forward_proxy_rejects_conflicting_content_length_oversized_headers_and_truncation() {
    let oversized_header_line = format!(
        "HTTP/1.1 200 OK\r\nX-Big: {}\r\nContent-Length: 2\r\n\r\nok",
        "x".repeat(9 * 1024)
    )
    .into_bytes();

    let oversized_status_line = format!(
        "HTTP/1.1 200 {}\r\nContent-Length: 2\r\n\r\nok",
        "O".repeat(9 * 1024)
    )
    .into_bytes();

    let mut too_many_headers = String::from("HTTP/1.1 200 OK\r\n");
    for i in 0..129 {
        too_many_headers.push_str(&format!("X-H-{i}: v\r\n"));
    }
    too_many_headers.push_str("\r\n");

    let mut oversized_header_block = String::from("HTTP/1.1 200 OK\r\n");
    let val_5k = "v".repeat(5 * 1024);
    for i in 0..16 {
        oversized_header_block.push_str(&format!("X-Block-{i}: {val_5k}\r\n"));
    }
    oversized_header_block.push_str("\r\n");

    let cases: &[(&str, Vec<u8>)] = &[
        (
            "conflicting duplicate Content-Length headers",
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 5\r\n\r\nhello".to_vec(),
        ),
        (
            "conflicting comma-separated Content-Length header",
            b"HTTP/1.1 200 OK\r\nContent-Length: 2, 5\r\n\r\nhello".to_vec(),
        ),
        ("oversized header line", oversized_header_line),
        ("oversized status line", oversized_status_line),
        (
            "oversized header count (>128)",
            too_many_headers.into_bytes(),
        ),
        (
            "oversized total header block (>64 KiB)",
            oversized_header_block.into_bytes(),
        ),
        (
            "truncated Content-Length body",
            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort".to_vec(),
        ),
        (
            "truncated chunked body",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\nshort".to_vec(),
        ),
    ];

    for (label, raw) in cases {
        let (port, task) = spawn_raw_response_proxy(raw.clone()).await;
        let ctx = Context::new();
        let http = Http::register(
            &ctx,
            HttpConfig {
                proxy_agent: Some(format!("http://127.0.0.1:{port}")),
                ..HttpConfig::default()
            },
        )
        .unwrap();

        let res = async {
            let resp = http
                .request("http://example.invalid/check", RequestConfig::default())
                .await?;
            resp.bytes().await
        }
        .await;
        assert!(res.is_err(), "expected {label} to return Err(HttpError)");
        task.abort();
    }
}

#[tokio::test]
async fn http_forward_proxy_valid_chunked_and_pool_recovery_after_rejected_response() {
    let conn_count = Arc::new(AtomicUsize::new(0));
    let conn_srv = Arc::clone(&conn_count);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let idx = conn_srv.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut req_on_conn = 0usize;
                loop {
                    let header_end = loop {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos;
                        }
                        match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        }
                    };
                    buf.drain(..header_end + 4);
                    req_on_conn += 1;

                    let resp: &[u8] = if idx == 0 && req_on_conn == 1 {
                        // First request: valid keep-alive chunked response with extension & trailer.
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: done\r\n\r\n"
                    } else if idx == 0 && req_on_conn == 2 {
                        // Second request reuses connection 0 and receives a malicious oversized response.
                        b"HTTP/1.1 200 OK\r\nContent-Length: 1099511627776\r\nConnection: keep-alive\r\n\r\ngarbage"
                    } else {
                        // Third request must arrive on a fresh connection (idx >= 1).
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nrecovered"
                    };
                    if sock.write_all(resp).await.is_err() {
                        return;
                    }
                }
            });
        }
    });

    let ctx = Context::new();
    let http = Http::register_with(
        &ctx,
        HttpConfig {
            proxy_agent: Some(format!("http://127.0.0.1:{port}")),
            ..HttpConfig::default()
        },
        Arc::new(cordis_fs::Fs::new()),
        Arc::new(cordis_http::NtexHttpTransport::with_workers(1)),
    )
    .unwrap();

    let first = http
        .get("http://example.invalid/chunked", RequestConfig::default())
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(first, "hello world");

    let second = http
        .get("http://example.invalid/bad", RequestConfig::default())
        .await;
    assert!(second.is_err());

    let third = http
        .get("http://example.invalid/good", RequestConfig::default())
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(third, "recovered");
    assert_eq!(
        conn_count.load(Ordering::SeqCst),
        2,
        "rejected response must not return the desynchronized socket to fwd.idle"
    );

    task.abort();
}

#[tokio::test]
async fn http_forward_proxy_honors_abort_signal_without_pooling_aborted_stream() {
    let conn_count = Arc::new(AtomicUsize::new(0));
    let conn_srv = Arc::clone(&conn_count);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let idx = conn_srv.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                if idx == 0 {
                    // Hang first connection until client aborts.
                    tokio::time::sleep(Duration::from_secs(30)).await;
                } else {
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                }
            });
        }
    });

    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            proxy_agent: Some(format!("http://127.0.0.1:{port}")),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    let controller = AbortController::new();
    let controller_clone = controller.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(30)).await;
        controller_clone.abort("user cancelled");
    });

    let err = http
        .get(
            "http://example.invalid/slow",
            RequestConfig::default().signal(controller.signal()),
        )
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("user cancelled"),
        "expected abort reason in error, got: {err}"
    );

    let ok = http
        .get("http://example.invalid/fast", RequestConfig::default())
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(ok, "ok");
    assert_eq!(conn_count.load(Ordering::SeqCst), 2);

    task.abort();
}

#[tokio::test]
async fn socks4_and_socks4a_reject_embedded_nul_bytes_before_writing() {
    let bytes_received = Arc::new(AtomicUsize::new(0));
    let bytes_srv = Arc::clone(&bytes_received);

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let proxy_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = proxy_listener.accept().await else {
                break;
            };
            let bytes_srv = Arc::clone(&bytes_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                if let Ok(n) = sock.read(&mut buf).await {
                    bytes_srv.fetch_add(n, Ordering::SeqCst);
                }
            });
        }
    });

    let descriptor_from_url = |raw_url: &str| {
        let parsed = Url::parse(raw_url).unwrap();
        let dns = match parsed.scheme() {
            "socks4" => SocksDnsMode::Local,
            "socks4a" => SocksDnsMode::Remote,
            other => panic!("unexpected scheme: {other}"),
        };
        let username = if parsed.username().is_empty() {
            None
        } else {
            Some(
                percent_decode_str(parsed.username())
                    .decode_utf8_lossy()
                    .into_owned(),
            )
        };
        SocksProxyDescriptor {
            version: SocksVersion::V4,
            host: parsed.host_str().unwrap().to_owned(),
            port: parsed.port().unwrap(),
            dns,
            username,
            password: None,
            timeout: None,
        }
    };

    // 1. SOCKS4a username with %00 NUL injection must fail with InvalidInput before writing.
    let socks4a_nul_user = descriptor_from_url(&format!(
        "socks4a://user%00injected.invalid@127.0.0.1:{proxy_port}"
    ));
    let err = open_socks_stream(
        &socks4a_nul_user,
        "intended.invalid",
        80,
        Duration::from_secs(3),
    )
    .await
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    let err = negotiate_socks4(&mut stream, &socks4a_nul_user, "intended.invalid", 80)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    // 2. SOCKS4 (local DNS) username with %00 trailing bytes must fail with InvalidInput before writing.
    let socks4_nul_user =
        descriptor_from_url(&format!("socks4://user%00trailing@127.0.0.1:{proxy_port}"));
    let err = open_socks_stream(&socks4_nul_user, "127.0.0.1", 80, Duration::from_secs(3))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    let err = negotiate_socks4(&mut stream, &socks4_nul_user, "127.0.0.1", 80)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    // 3. NUL-containing dest_host must fail with InvalidInput for both SOCKS4 and SOCKS4a.
    for dns in [SocksDnsMode::Local, SocksDnsMode::Remote] {
        let clean_proxy = SocksProxyDescriptor {
            version: SocksVersion::V4,
            host: "127.0.0.1".into(),
            port: proxy_port,
            dns,
            username: Some("valid".into()),
            password: None,
            timeout: None,
        };
        for bad_host in ["intended.invalid\0injected", "127.0.0.1\0", "\0"] {
            let err = open_socks_stream(&clean_proxy, bad_host, 80, Duration::from_secs(3))
                .await
                .unwrap_err();
            assert_eq!(
                err.kind(),
                io::ErrorKind::InvalidInput,
                "expected InvalidInput for dest_host {bad_host:?} ({dns:?})"
            );

            let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
            let err = negotiate_socks4(&mut stream, &clean_proxy, bad_host, 80)
                .await
                .unwrap_err();
            assert_eq!(
                err.kind(),
                io::ErrorKind::InvalidInput,
                "expected InvalidInput in negotiate_socks4 for dest_host {bad_host:?} ({dns:?})"
            );
        }
    }

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        bytes_received.load(Ordering::SeqCst),
        0,
        "mock SOCKS4/4a proxy must receive zero bytes for NUL-containing inputs"
    );

    proxy_task.abort();
}

#[tokio::test]
async fn http_forward_proxy_streams_upload_chunks_incrementally_before_stream_ends() {
    let (first_chunk_seen_tx, first_chunk_seen_rx) = oneshot::channel::<()>();
    let first_chunk_seen_tx = Arc::new(std::sync::Mutex::new(Some(first_chunk_seen_tx)));
    let received_headers = Arc::new(std::sync::Mutex::new(String::new()));
    let received_body = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let hdr_srv = Arc::clone(&received_headers);
    let body_srv = Arc::clone(&received_body);
    let gate_srv = Arc::clone(&first_chunk_seen_tx);

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let proxy_task = tokio::spawn(async move {
        let (mut sock, _) = proxy_listener.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            let n = sock.read(&mut tmp).await.unwrap();
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };
        let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
        *hdr_srv.lock().unwrap() = head;
        buf.drain(..header_end + 4);

        // Incrementally decode HTTP/1.1 chunked upload and signal after receiving the first chunk.
        let mut decoded = Vec::new();
        loop {
            while !buf.windows(2).any(|w| w == b"\r\n") {
                let n = sock.read(&mut tmp).await.unwrap();
                assert!(n > 0, "unexpected EOF before chunk size");
                buf.extend_from_slice(&tmp[..n]);
            }
            let line_end = buf.windows(2).position(|w| w == b"\r\n").unwrap();
            let size_hex = String::from_utf8_lossy(&buf[..line_end]).trim().to_string();
            buf.drain(..line_end + 2);
            let chunk_len = usize::from_str_radix(&size_hex, 16).unwrap();
            if chunk_len == 0 {
                while !buf.windows(2).any(|w| w == b"\r\n") {
                    let n = sock.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                break;
            }
            while buf.len() < chunk_len + 2 {
                let n = sock.read(&mut tmp).await.unwrap();
                assert!(n > 0, "unexpected EOF in chunk data");
                buf.extend_from_slice(&tmp[..n]);
            }
            decoded.extend_from_slice(&buf[..chunk_len]);
            assert_eq!(&buf[chunk_len..chunk_len + 2], b"\r\n");
            buf.drain(..chunk_len + 2);

            if let Some(tx) = gate_srv.lock().unwrap().take() {
                let _ = tx.send(());
            }
        }

        *body_srv.lock().unwrap() = decoded.clone();
        let resp_body = format!("uploaded:{}", decoded.len());
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            resp_body.len(),
            resp_body
        );
        let _ = sock.write_all(resp.as_bytes()).await;
    });

    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            proxy_agent: Some(format!("http://127.0.0.1:{proxy_port}")),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    // Producer yields chunk 1 immediately, then waits until the proxy confirms receipt of chunk 1
    // before yielding chunk 2. If the client buffered the stream, this would deadlock/time out.
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, cordis_http::HttpError>>(4);
    tokio::spawn(async move {
        tx.send(Ok(Bytes::from_static(b"chunk-one-")))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(3), first_chunk_seen_rx)
            .await
            .expect("proxy must receive first chunk before stream finishes")
            .unwrap();
        tx.send(Ok(Bytes::from_static(b"chunk-two"))).await.unwrap();
    });
    let body_stream =
        futures_util::stream::unfold(
            rx,
            |mut r| async move { r.recv().await.map(|item| (item, r)) },
        );

    let text = http
        .post(
            "http://example.invalid/upload",
            RequestBody::stream(body_stream),
            RequestConfig::default(),
        )
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(text, "uploaded:19");
    assert_eq!(*received_body.lock().unwrap(), b"chunk-one-chunk-two");
    let hdr = received_headers.lock().unwrap();
    assert!(
        hdr.to_ascii_lowercase()
            .contains("transfer-encoding: chunked"),
        "expected chunked transfer encoding, got:\n{hdr}"
    );

    proxy_task.abort();
}

#[tokio::test]
async fn http_forward_proxy_pools_16_concurrent_keep_alive_sockets_across_waves() {
    const WAVE_SIZE: usize = 16;
    let conn_count = Arc::new(AtomicUsize::new(0));
    let conn_srv = Arc::clone(&conn_count);
    let wave1_barrier = Arc::new(Barrier::new(WAVE_SIZE));
    let barrier_srv = Arc::clone(&wave1_barrier);
    let req_counter = Arc::new(AtomicUsize::new(0));
    let req_srv = Arc::clone(&req_counter);

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let proxy_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = proxy_listener.accept().await else {
                break;
            };
            conn_srv.fetch_add(1, Ordering::SeqCst);
            let barrier_srv = Arc::clone(&barrier_srv);
            let req_srv = Arc::clone(&req_srv);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let header_end = loop {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos;
                        }
                        match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        }
                    };
                    buf.drain(..header_end + 4);
                    let req_idx = req_srv.fetch_add(1, Ordering::SeqCst);
                    if req_idx < WAVE_SIZE {
                        // Hold all 16 wave-1 requests open simultaneously so 16 sockets are created.
                        barrier_srv.wait().await;
                    }
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
                    if sock.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });

    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            proxy_agent: Some(format!("http://127.0.0.1:{proxy_port}")),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    // Wave 1: 16 concurrent requests open 16 keep-alive connections and return them to the pool.
    let mut wave1 = Vec::with_capacity(WAVE_SIZE);
    for i in 0..WAVE_SIZE {
        let h = http.clone();
        wave1.push(tokio::spawn(async move {
            h.get(
                &format!("http://example.invalid/w1/{i}"),
                RequestConfig::default(),
            )
            .await
            .unwrap()
            .into_text()
            .unwrap()
        }));
    }
    for task in wave1 {
        assert_eq!(task.await.unwrap(), "ok");
    }
    let conns_after_wave1 = conn_count.load(Ordering::SeqCst);
    assert_eq!(conns_after_wave1, WAVE_SIZE);

    // Wave 2: 16 concurrent requests must reuse all 16 pooled keep-alive sockets (0 new TCP connects).
    let mut wave2 = Vec::with_capacity(WAVE_SIZE);
    for i in 0..WAVE_SIZE {
        let h = http.clone();
        wave2.push(tokio::spawn(async move {
            h.get(
                &format!("http://example.invalid/w2/{i}"),
                RequestConfig::default(),
            )
            .await
            .unwrap()
            .into_text()
            .unwrap()
        }));
    }
    for task in wave2 {
        assert_eq!(task.await.unwrap(), "ok");
    }
    assert_eq!(
        conn_count.load(Ordering::SeqCst),
        conns_after_wave1,
        "wave 2 of 16 concurrent requests must open zero new TCP connections"
    );

    proxy_task.abort();
}

#[tokio::test]
async fn http_forward_proxy_streams_sse_incrementally_before_server_closes() {
    let (release_second_tx, release_second_rx) = oneshot::channel::<()>();
    let release_second_rx = Arc::new(tokio::sync::Mutex::new(Some(release_second_rx)));

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let proxy_task = tokio::spawn(async move {
        let (mut sock, _) = proxy_listener.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            let n = sock.read(&mut tmp).await.unwrap();
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }

        // Send response headers + first SSE chunk, then wait until the client confirms receipt.
        let head_and_chunk1 = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Type: text/event-stream\r\n",
            "Transfer-Encoding: chunked\r\n",
            "Connection: keep-alive\r\n\r\n",
            "d\r\ndata: first\n\n\r\n"
        );
        sock.write_all(head_and_chunk1.as_bytes()).await.unwrap();
        sock.flush().await.unwrap();

        if let Some(rx) = release_second_rx.lock().await.take() {
            let _ = rx.await;
        }

        let chunk2_and_end = "e\r\ndata: second\n\n\r\n0\r\n\r\n";
        let _ = sock.write_all(chunk2_and_end.as_bytes()).await;
        let _ = sock.flush().await;
    });

    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            proxy_agent: Some(format!("http://127.0.0.1:{proxy_port}")),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    // Headers must resolve immediately before the server sends the second chunk or closes.
    let resp = tokio::time::timeout(
        Duration::from_secs(3),
        http.request("http://example.invalid/events", RequestConfig::default()),
    )
    .await
    .expect("proxied SSE headers must resolve before body completes")
    .unwrap();
    assert_eq!(resp.status, 200);

    let mut events = resp.event_stream();
    let first = tokio::time::timeout(Duration::from_secs(3), events.next())
        .await
        .expect("first SSE event must arrive before server sends second chunk")
        .unwrap()
        .unwrap();
    assert_eq!(first.data, "first");

    // Now let the server emit the second SSE chunk and terminate the stream.
    let _ = release_second_tx.send(());

    let second = tokio::time::timeout(Duration::from_secs(3), events.next())
        .await
        .expect("second SSE event must arrive")
        .unwrap()
        .unwrap();
    assert_eq!(second.data, "second");
    assert!(events.next().await.is_none());

    proxy_task.abort();
}

#[tokio::test]
async fn http_forward_proxy_abort_and_early_drop_close_dirty_socket_without_pooling() {
    let conn_count = Arc::new(AtomicUsize::new(0));
    let conn_srv = Arc::clone(&conn_count);
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let proxy_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = proxy_listener.accept().await else {
                break;
            };
            let idx = conn_srv.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let n = match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                if idx < 2 {
                    // Send headers + 1 chunk, then stall indefinitely (mid-stream).
                    let partial = concat!(
                        "HTTP/1.1 200 OK\r\n",
                        "Content-Type: text/plain\r\n",
                        "Transfer-Encoding: chunked\r\n",
                        "Connection: keep-alive\r\n\r\n",
                        "5\r\nhello\r\n"
                    );
                    let _ = sock.write_all(partial.as_bytes()).await;
                    let _ = sock.flush().await;
                    tokio::time::sleep(Duration::from_secs(30)).await;
                } else {
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nConnection: close\r\n\r\nclean";
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            });
        }
    });

    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            proxy_agent: Some(format!("http://127.0.0.1:{proxy_port}")),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    // Case 1: Abort mid-stream with no timeout configured (timeout_ms = None).
    let ctrl = AbortController::new();
    let resp1 = http
        .request(
            "http://example.invalid/stall-abort",
            RequestConfig::default().signal(ctrl.signal()),
        )
        .await
        .unwrap();
    let mut stream1 = resp1.stream();
    let c1 = stream1.next().await.unwrap().unwrap();
    assert_eq!(&c1[..], b"hello");

    let ctrl_bg = ctrl.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(25)).await;
        ctrl_bg.abort("stream aborted");
    });
    let err1 = tokio::time::timeout(Duration::from_secs(2), stream1.next())
        .await
        .expect("abort must unblock stalled proxied body read promptly")
        .unwrap()
        .unwrap_err();
    assert!(err1.to_string().contains("stream aborted"));

    // Case 2: Drop consumer stream mid-response -> socket must be closed, not pooled.
    let resp2 = http
        .request(
            "http://example.invalid/early-drop",
            RequestConfig::default().timeout(10_000),
        )
        .await
        .unwrap();
    {
        let mut stream2 = resp2.stream();
        let c2 = stream2.next().await.unwrap().unwrap();
        assert_eq!(&c2[..], b"hello");
        // Drop `stream2` before reading the rest of the chunked response.
    }

    // Subsequent request must open a fresh connection (idx == 2), not reuse dirty sockets.
    let ok = http
        .get("http://example.invalid/clean", RequestConfig::default())
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(ok, "clean");
    assert_eq!(conn_count.load(Ordering::SeqCst), 3);

    proxy_task.abort();
}

#[tokio::test]
async fn redirect_re_evaluates_no_proxy_on_every_hop() {
    let proxy_seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let proxy_seen_srv = Arc::clone(&proxy_seen);
    let direct_seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let direct_seen_srv = Arc::clone(&direct_seen);

    // Direct origin server (listed in `no_proxy`).
    let direct_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let direct_port = direct_listener.local_addr().unwrap().port();
    let direct_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = direct_listener.accept().await else {
                break;
            };
            let direct_seen_srv = Arc::clone(&direct_seen_srv);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos;
                            }
                        }
                    }
                };
                let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let req_line = head.split("\r\n").next().unwrap_or("").to_string();
                direct_seen_srv.lock().unwrap().push(req_line.clone());

                let resp = if req_line.contains("/to-external") {
                    "HTTP/1.1 302 Found\r\nLocation: http://external.invalid/final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 13\r\nConnection: close\r\n\r\ndirect-target"
                        .to_string()
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    // Forward proxy server (handles non-bypassed hosts).
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let proxy_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = proxy_listener.accept().await else {
                break;
            };
            let proxy_seen_srv = Arc::clone(&proxy_seen_srv);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos;
                            }
                        }
                    }
                };
                let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let req_line = head.split("\r\n").next().unwrap_or("").to_string();
                proxy_seen_srv.lock().unwrap().push(req_line.clone());

                let resp = if req_line.contains("/to-internal") {
                    format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{direct_port}/internal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 14\r\nConnection: close\r\n\r\nproxied-target"
                        .to_string()
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            proxy_agent: Some(format!("http://127.0.0.1:{proxy_port}")),
            no_proxy: Some(vec![format!("127.0.0.1:{direct_port}")]),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    // 1. Proxied request redirecting to a `no_proxy` host must bypass the proxy on hop 2.
    let res1 = http
        .get(
            "http://external.invalid/to-internal",
            RequestConfig::default(),
        )
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(res1, "direct-target");

    // 2. Direct (`no_proxy`) request redirecting to a non-bypassed host must use the proxy on hop 2.
    let res2 = http
        .get(
            &format!("http://127.0.0.1:{direct_port}/to-external"),
            RequestConfig::default(),
        )
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(res2, "proxied-target");

    let p_log = proxy_seen.lock().unwrap();
    assert_eq!(p_log.len(), 2);
    assert!(p_log[0].contains("http://external.invalid/to-internal"));
    assert!(p_log[1].contains("http://external.invalid/final"));

    let d_log = direct_seen.lock().unwrap();
    assert_eq!(d_log.len(), 2);
    assert!(d_log[0].contains("/internal"));
    assert!(d_log[1].contains("/to-external"));

    proxy_task.abort();
    direct_task.abort();
}

#[tokio::test]
async fn http_connect_enforces_line_and_header_bounds_and_rejects_premature_eof() {
    // 1. Normal 200 responses with CRLF and LF line endings still succeed.
    for (label, raw) in [
        (
            "normal CRLF response",
            b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: test\r\n\r\n".to_vec(),
        ),
        (
            "normal LF response",
            b"HTTP/1.1 200 Connection Established\nProxy-Agent: test\n\n".to_vec(),
        ),
    ] {
        let (port, task) = spawn_raw_response_proxy(raw).await;
        let connector = ProxyConnector::http_connect(&format!("http://127.0.0.1:{port}")).unwrap();
        let stream = connector.connect_tcp("example.invalid", 443).await;
        assert!(
            stream.is_ok(),
            "expected {label} to succeed via ProxyConnector, got {stream:?}"
        );

        let raw_stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let negotiated = negotiate_http_connect(raw_stream, None, "example.invalid", 443).await;
        assert!(
            negotiated.is_ok(),
            "expected {label} to succeed via negotiate_http_connect, got {negotiated:?}"
        );
        task.abort();
    }

    // 2. Oversized status line (> 8 KiB) -> InvalidData.
    let mut oversized_status = b"HTTP/1.1 200 ".to_vec();
    oversized_status.extend(std::iter::repeat_n(b'A', 9 * 1024));
    oversized_status.extend_from_slice(b"\r\n\r\n");

    // 3. Oversized single header line (> 8 KiB) -> InvalidData.
    let mut oversized_header = b"HTTP/1.1 200 Connection Established\r\nX-Pad: ".to_vec();
    oversized_header.extend(std::iter::repeat_n(b'B', 9 * 1024));
    oversized_header.extend_from_slice(b"\r\n\r\n");

    // 4. Excessive header count (> 128 headers, well below 64 KiB total) -> InvalidData.
    let mut too_many_headers = b"HTTP/1.1 200 Connection Established\r\n".to_vec();
    for i in 0..129 {
        too_many_headers.extend_from_slice(format!("X-H-{i}: 1\r\n").as_bytes());
    }
    too_many_headers.extend_from_slice(b"\r\n");

    // 5. Excessive total header bytes (> 64 KiB across <= 128 headers, each <= 8 KiB) -> InvalidData.
    let mut oversized_header_block = b"HTTP/1.1 200 Connection Established\r\n".to_vec();
    let pad_4k = "C".repeat(4 * 1024);
    for i in 0..17 {
        oversized_header_block.extend_from_slice(format!("X-Block-{i}: {pad_4k}\r\n").as_bytes());
    }
    oversized_header_block.extend_from_slice(b"\r\n");

    for (label, raw) in [
        ("oversized status line", oversized_status),
        ("oversized header line", oversized_header),
        ("excessive header count", too_many_headers),
        ("excessive total header bytes", oversized_header_block),
    ] {
        let (port, task) = spawn_raw_response_proxy(raw).await;
        let connector = ProxyConnector::http_connect(&format!("http://127.0.0.1:{port}")).unwrap();
        let err = connector
            .connect_tcp("example.invalid", 443)
            .await
            .unwrap_err();
        assert_eq!(
            err.kind(),
            io::ErrorKind::InvalidData,
            "expected InvalidData for {label} via ProxyConnector, got {err:?}"
        );

        let raw_stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let err = negotiate_http_connect(raw_stream, None, "example.invalid", 443)
            .await
            .unwrap_err();
        assert_eq!(
            err.kind(),
            io::ErrorKind::InvalidData,
            "expected InvalidData for {label} via negotiate_http_connect, got {err:?}"
        );
        task.abort();
    }

    // 6. Premature EOF before the blank terminator line -> UnexpectedEof.
    for (label, raw) in [
        (
            "EOF immediately after status line",
            b"HTTP/1.1 200 Connection Established\r\n".to_vec(),
        ),
        (
            "EOF mid-headers without blank line",
            b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: test\r\n".to_vec(),
        ),
    ] {
        let (port, task) = spawn_raw_response_proxy(raw).await;
        let connector = ProxyConnector::http_connect(&format!("http://127.0.0.1:{port}")).unwrap();
        let err = connector
            .connect_tcp("example.invalid", 443)
            .await
            .unwrap_err();
        assert_eq!(
            err.kind(),
            io::ErrorKind::UnexpectedEof,
            "expected UnexpectedEof for {label} via ProxyConnector, got {err:?}"
        );

        let raw_stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let err = negotiate_http_connect(raw_stream, None, "example.invalid", 443)
            .await
            .unwrap_err();
        assert_eq!(
            err.kind(),
            io::ErrorKind::UnexpectedEof,
            "expected UnexpectedEof for {label} via negotiate_http_connect, got {err:?}"
        );
        task.abort();
    }
}

#[tokio::test]
async fn proxy_connect_headers_and_body_timeouts_enforce_without_rebuilding_pool() {
    use cordis_http::HttpErrorCode;

    // 1. Stalled SOCKS5 proxy handshake triggers connect_timeout (HttpErrorCode::Timeout)
    let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_port = socks_listener.local_addr().unwrap().port();
    let socks_task = tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = socks_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                // Accept TCP and stall forever during SOCKS5 handshake
                let _keep_open = sock;
                tokio::time::sleep(Duration::from_secs(5)).await;
            });
        }
    });

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();
    let _socks_reg = http
        .proxy(&["socks5"], |url| {
            ProxyDescriptor::Socks(SocksProxyDescriptor {
                version: SocksVersion::V5,
                host: url.host_str().unwrap_or("127.0.0.1").to_owned(),
                port: url.port().unwrap_or(1080),
                dns: SocksDnsMode::Remote,
                username: None,
                password: None,
                timeout: Some(5000),
            })
        })
        .unwrap();

    let start = std::time::Instant::now();
    let err = http
        .request(
            "http://example.invalid/test",
            RequestConfig::new()
                .proxy_agent(format!("socks5://127.0.0.1:{socks_port}"))
                .connect_timeout(80),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::Timeout));
    assert_eq!(err.timeout_ms(), Some(80));
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "SOCKS connect_timeout took too long: {:?}",
        start.elapsed()
    );

    // 2. HTTP/1.1 forward-proxy enforces headers_timeout and body_timeout independently
    let fwd_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fwd_port = fwd_listener.local_addr().unwrap().port();
    let fwd_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = fwd_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = match sock.read(&mut buf).await {
                    Ok(n) if n > 0 => n,
                    _ => return,
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.contains("/stall-headers") {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                } else if req.contains("/stall-body") {
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\nConnection: keep-alive\r\n\r\nhello",
                        )
                        .await;
                    let _ = sock.flush().await;
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
            });
        }
    });

    let proxy_url = format!("http://127.0.0.1:{fwd_port}");

    // Forward proxy headers_timeout
    let start = std::time::Instant::now();
    let err = http
        .request(
            "http://upstream.invalid/stall-headers",
            RequestConfig::new()
                .proxy_agent(proxy_url.clone())
                .headers_timeout(80),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::Timeout));
    assert_eq!(err.timeout_ms(), Some(80));
    assert!(start.elapsed() < Duration::from_secs(1));

    // Forward proxy body_timeout
    let start = std::time::Instant::now();
    let resp = http
        .request(
            "http://upstream.invalid/stall-body",
            RequestConfig::new().proxy_agent(proxy_url).body_timeout(80),
        )
        .await
        .unwrap();
    assert_eq!(resp.status, 200);
    let err = resp.text().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::Timeout));
    assert_eq!(err.timeout_ms(), Some(80));
    assert!(start.elapsed() < Duration::from_secs(1));

    socks_task.abort();
    fwd_task.abort();
}

#[tokio::test]
async fn multi_worker_transport_dispatches_round_robin_evicts_all_workers_and_joins_on_close() {
    let conn_count = Arc::new(AtomicUsize::new(0));
    let conn_srv = Arc::clone(&conn_count);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            conn_srv.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 2048];
                loop {
                    let header_end = loop {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos;
                        }
                        match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        }
                    };
                    buf.drain(..header_end + 4);
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
                    if sock.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });

    let transport = Arc::new(NtexHttpTransport::with_workers(4));
    assert_eq!(transport.worker_count(), 4);

    let ctx = Context::new();
    let http = Http::register_with(
        &ctx,
        HttpConfig {
            proxy_agent: Some(format!("http://127.0.0.1:{port}")),
            ..HttpConfig::default()
        },
        Arc::new(cordis_fs::Fs::new()),
        transport.clone(),
    )
    .unwrap();

    // 4 sequential requests round-robin across all 4 workers -> 4 distinct cached proxy connections.
    for i in 0..4 {
        let body = http
            .get(
                &format!("http://example.invalid/w-{i}"),
                RequestConfig::default(),
            )
            .await
            .unwrap()
            .into_text()
            .unwrap();
        assert_eq!(body, "ok");
    }
    assert_eq!(
        conn_count.load(Ordering::SeqCst),
        4,
        "4 requests on 4-worker pool should populate all 4 workers via round-robin"
    );

    // 4 more sequential requests reuse the 4 per-worker cached keep-alive connections.
    for i in 0..4 {
        let body = http
            .get(
                &format!("http://example.invalid/reuse-{i}"),
                RequestConfig::default(),
            )
            .await
            .unwrap()
            .into_text()
            .unwrap();
        assert_eq!(body, "ok");
    }
    assert_eq!(
        conn_count.load(Ordering::SeqCst),
        4,
        "reused requests should not open new connections before eviction"
    );

    // Evict proxy across all 4 workers by registering and disposing a custom proxy override.
    let reg = http
        .proxy(&["http"], move |url| ProxyDescriptor::Http {
            url: url.as_str().to_owned(),
        })
        .unwrap();
    // Populate the new registration scope across all 4 workers.
    for i in 0..4 {
        let body = http
            .get(
                &format!("http://example.invalid/scoped-{i}"),
                RequestConfig::default(),
            )
            .await
            .unwrap()
            .into_text()
            .unwrap();
        assert_eq!(body, "ok");
    }
    let before_evict = conn_count.load(Ordering::SeqCst);
    assert_eq!(before_evict, 8);

    // Disposing `reg` broadcasts EvictProxy to every worker.
    reg.dispose_sync().unwrap();
    // Re-register and issue 4 requests -> must open 4 fresh connections (evicted from all workers).
    let _reg2 = http
        .proxy(&["http"], move |url| ProxyDescriptor::Http {
            url: url.as_str().to_owned(),
        })
        .unwrap();
    for i in 0..4 {
        let body = http
            .get(
                &format!("http://example.invalid/after-evict-{i}"),
                RequestConfig::default(),
            )
            .await
            .unwrap()
            .into_text()
            .unwrap();
        assert_eq!(body, "ok");
    }
    assert_eq!(conn_count.load(Ordering::SeqCst), before_evict + 4);

    // Cleanly close and join all 4 worker threads.
    transport.close();
    task.abort();
}

#[tokio::test]
async fn proxy_handshake_honors_caller_http_config_timeout_below_10s() {
    use cordis_http::HttpErrorCode;

    let stalled_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stalled_port = stalled_listener.local_addr().unwrap().port();
    let stalled_task = tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = stalled_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let _keep_open = sock;
                tokio::time::sleep(Duration::from_secs(5)).await;
            });
        }
    });

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();
    let _socks_reg = http
        .proxy(&["socks5"], |url| {
            ProxyDescriptor::Socks(SocksProxyDescriptor {
                version: SocksVersion::V5,
                host: url.host_str().unwrap_or("127.0.0.1").to_owned(),
                port: url.port().unwrap_or(1080),
                dns: SocksDnsMode::Remote,
                username: None,
                password: None,
                timeout: None,
            })
        })
        .unwrap();

    // 1. Stalled SOCKS5 proxy with descriptor timeout=None honors caller HttpConfig.timeout (120ms).
    let start = std::time::Instant::now();
    let err = http
        .request(
            "http://example.invalid/socks-timeout",
            RequestConfig::new()
                .proxy_agent(format!("socks5://127.0.0.1:{stalled_port}"))
                .timeout(120),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::Timeout));
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "SOCKS handshake did not honor caller timeout: {:?}",
        start.elapsed()
    );

    // 2. Stalled HTTP CONNECT proxy (ws:// target through HTTP proxy) honors caller HttpConfig.timeout (120ms).
    let start = std::time::Instant::now();
    let ws = http
        .ws(
            "ws://example.invalid/connect-timeout",
            Some(HttpConfig {
                proxy_agent: Some(format!("http://127.0.0.1:{stalled_port}")),
                timeout: Some(120),
                ..HttpConfig::default()
            }),
        )
        .unwrap();
    let err = ws
        .recv()
        .await
        .expect("expected timeout error")
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::Timeout));
    assert_eq!(err.timeout_ms(), Some(120));
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "HTTP CONNECT handshake did not honor caller timeout: {:?}",
        start.elapsed()
    );

    stalled_task.abort();
}

#[tokio::test]
async fn tunneled_socks_fetch_rejects_invalid_headers_and_honors_keep_alive_false() {
    use cordis_http::HttpErrorCode;

    // Minimal SOCKS5 server that tunnels to a local HTTP echo server.
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    let origin_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = origin_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 2048];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&buf).into_owned();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    head.len(),
                    head
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_port = socks_listener.local_addr().unwrap().port();
    let socks_task = tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = socks_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut greet = [0u8; 3];
                if client.read_exact(&mut greet).await.is_err() {
                    return;
                }
                let _ = client.write_all(&[0x05, 0x00]).await;
                let mut hdr = [0u8; 4];
                if client.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                match hdr[3] {
                    0x01 => {
                        let mut skip = [0u8; 6];
                        let _ = client.read_exact(&mut skip).await;
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        let _ = client.read_exact(&mut len).await;
                        let mut skip = vec![0u8; usize::from(len[0]) + 2];
                        let _ = client.read_exact(&mut skip).await;
                    }
                    _ => return,
                }
                let _ = client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await;
                if let Ok(mut upstream) = TcpStream::connect(("127.0.0.1", origin_port)).await {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                }
            });
        }
    });

    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            keep_alive: Some(false),
            ..HttpConfig::default()
        },
    )
    .unwrap();
    let _socks_reg = http
        .proxy(&["socks5"], |url| {
            ProxyDescriptor::Socks(SocksProxyDescriptor {
                version: SocksVersion::V5,
                host: url.host_str().unwrap_or("127.0.0.1").to_owned(),
                port: url.port().unwrap_or(1080),
                dns: SocksDnsMode::Remote,
                username: None,
                password: None,
                timeout: None,
            })
        })
        .unwrap();

    // 1. Invalid header rejected with ConfigError over SOCKS tunnel.
    let bad_err = http
        .request(
            "http://example.invalid/bad-hdr",
            RequestConfig::new()
                .proxy_agent(format!("socks5://127.0.0.1:{socks_port}"))
                .header("X-Bad", "line1\r\nline2"),
        )
        .await
        .unwrap_err();
    assert_eq!(bad_err.code(), Some(HttpErrorCode::ConfigError));

    // 2. keep_alive: Some(false) emits Connection: close over SOCKS tunnel.
    let echoed = http
        .get(
            "http://example.invalid/keep-alive-false",
            RequestConfig::new().proxy_agent(format!("socks5://127.0.0.1:{socks_port}")),
        )
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert!(
        echoed.to_ascii_lowercase().contains("connection: close"),
        "expected Connection: close over SOCKS tunnel, got:\n{echoed}"
    );

    socks_task.abort();
    origin_task.abort();
}
