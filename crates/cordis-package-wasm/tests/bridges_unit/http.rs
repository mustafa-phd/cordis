#[cfg(feature = "http-bridge")]
use cordis_package_wasm::abi::{HttpRpcRequest, HttpRpcResponse, decode_postcard, encode_postcard};
use cordis_package_wasm::bridges::*;
#[cfg(feature = "http-bridge")]
use cordis_package_wasm::bridges::{
    http_client_rpc_service_with_policy, response_initial_capacity,
};
use cordis_package_wasm::host::{OutboundHostMatcher, WasmRpcCallerContext};
use cordis_package_wasm::limits::WasmResourceLimits;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
#[cfg(feature = "http-bridge")]
use std::sync::Mutex;
use std::time::{Duration, Instant};
#[cfg(feature = "http-bridge")]
use url::Url;

#[tokio::test]
async fn wasm_http_policy_blocks_ssrf_ips_schemes_and_enforces_manifest_allowlist() {
    let policy = WasmHttpPolicy::default();
    let host_caller = WasmRpcCallerContext::host();

    // Blocked schemes
    for bad in [
        "file:///etc/passwd",
        "ftp://example.com/file",
        "gopher://127.0.0.1:70/",
        "javascript:alert(1)",
    ] {
        let err = policy.validate_url(bad, &host_caller).await.unwrap_err();
        assert!(err.contains("forbidden scheme"), "{bad} -> {err}");
    }

    // Blocked IP literals (loopback, private, link-local metadata, CGNAT, multicast, unspecified, IPv4-mapped IPv6)
    for bad_ip in [
        "http://127.0.0.1/admin",
        "http://[::1]/admin",
        "http://localhost/admin",
        "http://sub.localhost/admin",
        "http://10.0.0.1/internal",
        "http://172.16.0.1/internal",
        "http://192.168.1.1/router",
        "http://169.254.169.254/latest/meta-data/",
        "http://100.64.0.1/cgnat",
        "http://224.0.0.1/mcast",
        "http://0.0.0.0/",
        "http://[::ffff:127.0.0.1]/mapped-loopback",
        "http://[::ffff:169.254.169.254]/mapped-meta",
        "http://[fc00::1]/ula",
        "http://[fe80::1]/link-local",
    ] {
        let err = policy.validate_url(bad_ip, &host_caller).await.unwrap_err();
        assert!(err.contains("ssrf protection denied"), "{bad_ip} -> {err}");
    }

    // Public IP literal allowed for host caller
    assert!(
        policy
            .validate_url("https://93.184.216.34/hello", &host_caller)
            .await
            .is_ok()
    );

    // Plugin manifest `allowed_outbound_hosts` enforcement
    let matcher = Arc::new(OutboundHostMatcher::compile(["93.184.216.34"]).unwrap());
    let plugin_caller = WasmRpcCallerContext::for_plugin(
        7,
        Arc::new(HashSet::new()),
        &WasmResourceLimits::default(),
    )
    .with_plugin_name("fetcher-plugin")
    .with_allowed_outbound_hosts(matcher);

    assert!(
        policy
            .validate_url("https://93.184.216.34/ok", &plugin_caller)
            .await
            .is_ok()
    );
    let denied = policy
        .validate_url("https://1.1.1.1/denied", &plugin_caller)
        .await
        .unwrap_err();
    assert!(denied.contains("capability denied"), "{denied}");
    assert!(denied.contains("fetcher-plugin"), "{denied}");
    assert!(denied.contains("allowed_outbound_hosts"), "{denied}");
}

#[cfg(feature = "http-bridge")]
#[tokio::test]
async fn http_client_rpc_service_revalidates_redirects_and_enforces_max_redirects() {
    use cordis_core::Context;
    use cordis_http::{
        ClientWebSocket, FetchInit, Http, HttpConfig, HttpError, HttpProxyScope, HttpResponse,
        HttpTransport, WebSocketInit,
    };
    use futures_util::future::BoxFuture;

    struct RedirectTestTransport;

    impl HttpTransport for RedirectTestTransport {
        fn fetch(
            &self,
            url: Url,
            _init: FetchInit,
            _proxy_scope: Option<HttpProxyScope>,
        ) -> BoxFuture<'static, Result<HttpResponse, HttpError>> {
            Box::pin(async move {
                let mut resp = HttpResponse::empty(302, "Found");
                resp.url = url.to_string();
                if url.path().ends_with("/to-meta") {
                    resp.headers
                        .set("location", "http://169.254.169.254/latest/meta-data/");
                } else if url.path().ends_with("/loop") {
                    resp.headers.set("location", "http://93.184.216.34/loop");
                } else {
                    resp = HttpResponse::new(200, "OK", "ok");
                    resp.url = url.to_string();
                }
                Ok(resp)
            })
        }

        fn websocket(
            &self,
            _url: Url,
            _init: WebSocketInit,
            _proxy_scope: Option<HttpProxyScope>,
        ) -> Result<ClientWebSocket, HttpError> {
            Err(HttpError::config_error("websocket unused in test"))
        }
    }

    let ctx = Context::new();
    let fs = Arc::new(cordis_fs::Fs::new());
    let http = Http::register_with(
        &ctx,
        HttpConfig::default(),
        fs,
        Arc::new(RedirectTestTransport),
    )
    .unwrap();

    let svc = http_client_rpc_service_with_policy(
        Arc::new(http),
        WasmHttpPolicy::default().with_max_redirects(2),
    );

    // Redirect to private/link-local IP must be blocked on hop 1.
    let meta_req = encode_postcard(&HttpRpcRequest {
        method: "GET".to_owned(),
        url: "http://93.184.216.34/to-meta".to_owned(),
        headers: Vec::new(),
        body: Vec::new(),
        timeout_ms: None,
    })
    .unwrap();
    let err = svc.call("request", meta_req).await.unwrap_err();
    assert!(err.contains("ssrf protection denied"), "{err}");

    // Infinite redirect loop must terminate at max_redirects (2).
    let loop_req = encode_postcard(&HttpRpcRequest {
        method: "GET".to_owned(),
        url: "http://93.184.216.34/loop".to_owned(),
        headers: Vec::new(),
        body: Vec::new(),
        timeout_ms: None,
    })
    .unwrap();
    let err = svc.call("request", loop_req).await.unwrap_err();
    assert!(err.contains("redirect limit exceeded"), "{err}");
}

#[tokio::test]
async fn wasm_http_policy_blocks_ipv6_transition_and_special_ranges() {
    let default_policy = WasmHttpPolicy::default();
    let host_caller = WasmRpcCallerContext::host();

    for bad_v6 in [
        "http://[64:ff9b::127.0.0.1]/",
        "http://[64:ff9b::93.184.216.34]/",
        "http://[64:ff9b:1::1]/",
        "http://[2002:7f00:0001::]/",
        "http://[2002:5db8:d822::]/",
        "http://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/",
        "http://[fec0::1]/",
        "http://[100::1]/",
    ] {
        let err = default_policy
            .validate_url(bad_v6, &host_caller)
            .await
            .unwrap_err();
        assert!(
            err.contains("ssrf protection denied"),
            "{bad_v6} should be denied, got: {err}"
        );
    }

    // Embedded loopback in NAT64 / 6to4 must remain blocked even when private IPs are allowed.
    let allow_private = WasmHttpPolicy::default().with_allow_private_ips(true);
    for embedded_loopback in ["http://[64:ff9b::127.0.0.1]/", "http://[2002:7f00:0001::]/"] {
        let err = allow_private
            .validate_url(embedded_loopback, &host_caller)
            .await
            .unwrap_err();
        assert!(err.contains("loopback"), "{embedded_loopback} -> {err}");
    }

    // Discard-only 100::/64 is always blocked even when private & loopback are allowed.
    let permissive = WasmHttpPolicy::default()
        .with_allow_private_ips(true)
        .with_allow_loopback(true);
    let err = permissive
        .validate_url("http://[100::1]/", &host_caller)
        .await
        .unwrap_err();
    assert!(err.contains("discard"), "100::1 -> {err}");
}

#[tokio::test]
async fn dns_cache_hit_expiry_eviction_cap_and_forbidden_ip_not_cached() {
    let cache = DnsCache::new();
    let ttl = Duration::from_millis(50);
    let max_entries = 2;
    let base = Instant::now();
    let a1: SocketAddr = "93.184.216.34:443".parse().unwrap();
    let a2: SocketAddr = "1.1.1.1:443".parse().unwrap();
    let a3: SocketAddr = "8.8.8.8:443".parse().unwrap();

    // Insert & hit before expiry.
    cache.insert("one.example".to_owned(), 443, &[a1], base, ttl, max_entries);
    assert_eq!(cache.len(), 1);
    assert_eq!(
        cache
            .get(
                "one.example",
                443,
                base + Duration::from_millis(10),
                ttl,
                max_entries
            )
            .as_deref(),
        Some([a1].as_slice())
    );

    // Eviction cap: inserting 2 more distinct keys evicts oldest ("one.example").
    cache.insert(
        "two.example".to_owned(),
        443,
        &[a2],
        base + Duration::from_millis(15),
        ttl,
        max_entries,
    );
    cache.insert(
        "three.example".to_owned(),
        443,
        &[a3],
        base + Duration::from_millis(20),
        ttl,
        max_entries,
    );
    assert_eq!(cache.len(), 2);
    assert_eq!(
        cache.get(
            "one.example",
            443,
            base + Duration::from_millis(25),
            ttl,
            max_entries
        ),
        None
    );
    assert_eq!(
        cache
            .get(
                "two.example",
                443,
                base + Duration::from_millis(25),
                ttl,
                max_entries
            )
            .as_deref(),
        Some([a2].as_slice())
    );
    assert_eq!(
        cache
            .get(
                "three.example",
                443,
                base + Duration::from_millis(25),
                ttl,
                max_entries
            )
            .as_deref(),
        Some([a3].as_slice())
    );

    // Expiry removes stale entries and clears slab storage when empty.
    assert_eq!(
        cache.get(
            "two.example",
            443,
            base + Duration::from_millis(100),
            ttl,
            max_entries
        ),
        None
    );
    assert_eq!(
        cache.get(
            "three.example",
            443,
            base + Duration::from_millis(100),
            ttl,
            max_entries
        ),
        None
    );
    assert_eq!(cache.len(), 0);
    assert_eq!(cache.node_slots_len(), 0);
    assert_eq!(cache.free_slots_len(), 0);

    // Disabled cache (zero TTL or zero cap) stores nothing.
    let zero_ttl = DnsCache::new();
    zero_ttl.insert(
        "disabled.example".to_owned(),
        80,
        &[a1],
        base,
        Duration::ZERO,
        16,
    );
    assert_eq!(zero_ttl.len(), 0);

    let zero_cap = DnsCache::new();
    zero_cap.insert(
        "disabled.example".to_owned(),
        80,
        &[a1],
        base,
        Duration::from_secs(30),
        0,
    );
    assert_eq!(zero_cap.len(), 0);

    // Forbidden loopback domain must be rejected and never cached.
    let strict_policy = WasmHttpPolicy::default();
    let host_caller = WasmRpcCallerContext::host();
    assert!(
        strict_policy
            .validate_and_resolve_url("http://localhost:80/", &host_caller)
            .await
            .is_err()
    );
    assert_eq!(strict_policy.dns_cache().len(), 0);

    // Allowed loopback domain resolves, returns pinned SocketAddrs, and populates cache.
    let loopback_policy = WasmHttpPolicy::default()
        .with_allow_loopback(true)
        .with_dns_cache_ttl(Duration::from_secs(10))
        .with_dns_cache_max_entries(8);
    let (url, addrs) = loopback_policy
        .validate_and_resolve_url("http://localhost:8080/ping", &host_caller)
        .await
        .expect("localhost should resolve when allow_loopback is true");
    assert_eq!(url.as_str(), "http://localhost:8080/ping");
    assert!(!addrs.is_empty());
    assert!(addrs.iter().all(|a| a.port() == 8080));
    assert_eq!(loopback_policy.dns_cache().len(), 1);
}

#[cfg(feature = "http-bridge")]
#[tokio::test]
async fn http_client_rpc_service_strips_proxy_authorization_pins_hops_and_shares_body() {
    use cordis_core::Context;
    use cordis_http::{
        ClientWebSocket, FetchInit, Http, HttpConfig, HttpError, HttpHeaders, HttpProxyScope,
        HttpResponse, HttpTransport, WebSocketInit,
    };
    use futures_util::future::BoxFuture;

    #[derive(Debug, Clone)]
    struct RecordedHop {
        url: String,
        method: String,
        headers: Vec<(String, String)>,
        pinned_addrs: Option<Vec<SocketAddr>>,
        body_len: usize,
    }

    struct RecordingTransport {
        hops: Arc<Mutex<Vec<RecordedHop>>>,
    }

    impl HttpTransport for RecordingTransport {
        fn fetch(
            &self,
            url: Url,
            init: FetchInit,
            _proxy_scope: Option<HttpProxyScope>,
        ) -> BoxFuture<'static, Result<HttpResponse, HttpError>> {
            let hops = Arc::clone(&self.hops);
            Box::pin(async move {
                let body_len = match &init.body {
                    cordis_http::RequestBody::Bytes { data, .. } => data.len(),
                    cordis_http::RequestBody::Empty => 0,
                    _ => 0,
                };
                let headers: Vec<(String, String)> = init
                    .headers
                    .iter()
                    .map(|(k, v)| (k.to_ascii_lowercase(), v.to_owned()))
                    .collect();
                hops.lock().unwrap().push(RecordedHop {
                    url: url.to_string(),
                    method: init.method.clone(),
                    headers,
                    pinned_addrs: init.pinned_addrs.clone(),
                    body_len,
                });

                if url.path() == "/cross-origin-307" {
                    let mut resp = HttpResponse::empty(307, "Temporary Redirect");
                    resp.headers
                        .set("location", "http://1.1.1.1:8080/final-target");
                    return Ok(resp);
                }
                if url.path() == "/same-origin-302" {
                    let mut resp = HttpResponse::empty(302, "Found");
                    resp.headers.set("location", "/same-origin-final");
                    return Ok(resp);
                }

                let mut resp = HttpResponse::new(200, "OK", "done");
                resp.headers.set("content-length", "4");
                Ok(resp)
            })
        }

        fn websocket(
            &self,
            _url: Url,
            _init: WebSocketInit,
            _proxy_scope: Option<HttpProxyScope>,
        ) -> Result<ClientWebSocket, HttpError> {
            Err(HttpError::config_error("websocket unused in test"))
        }
    }

    let hops = Arc::new(Mutex::new(Vec::new()));
    let ctx = Context::new();
    let fs = Arc::new(cordis_fs::Fs::new());
    let http = Http::register_with(
        &ctx,
        HttpConfig::default(),
        fs,
        Arc::new(RecordingTransport {
            hops: Arc::clone(&hops),
        }),
    )
    .unwrap();

    let svc = http_client_rpc_service_with_policy(
        Arc::new(http),
        WasmHttpPolicy::default().with_max_redirects(3),
    );

    // 1) Cross-origin 307 redirect: must pin both hops, preserve body via Bytes, and strip
    //    authorization, cookie, AND proxy-authorization on hop 1.
    let payload = vec![b'A'; 1024];
    let cross_req = encode_postcard(&HttpRpcRequest {
        method: "POST".to_owned(),
        url: "http://93.184.216.34/cross-origin-307".to_owned(),
        headers: vec![
            ("Authorization".to_owned(), "Bearer secret".to_owned()),
            ("Cookie".to_owned(), "sid=abc".to_owned()),
            (
                "Proxy-Authorization".to_owned(),
                "Basic cHJveHk6c2VjcmV0".to_owned(),
            ),
            ("X-Custom".to_owned(), "keep-me".to_owned()),
        ],
        body: payload,
        timeout_ms: None,
    })
    .unwrap();
    let resp_bytes = svc.call("request", cross_req).await.unwrap();
    let resp: HttpRpcResponse = decode_postcard(&resp_bytes).unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"done");

    let recorded = hops.lock().unwrap().clone();
    assert_eq!(recorded.len(), 2);
    assert_eq!(recorded[0].url, "http://93.184.216.34/cross-origin-307");
    assert_eq!(recorded[1].url, "http://1.1.1.1:8080/final-target");
    assert_eq!(
        recorded[0].pinned_addrs,
        Some(vec!["93.184.216.34:80".parse().unwrap()])
    );
    assert_eq!(
        recorded[1].pinned_addrs,
        Some(vec!["1.1.1.1:8080".parse().unwrap()])
    );
    assert_eq!(recorded[0].body_len, 1024);
    assert_eq!(recorded[1].body_len, 1024);
    assert_eq!(recorded[1].method, "POST");
    assert!(
        !recorded[1]
            .headers
            .iter()
            .any(|(k, _)| k == "authorization" || k == "cookie" || k == "proxy-authorization"),
        "cross-origin redirect must strip authorization, cookie, and proxy-authorization: {:?}",
        recorded[1].headers
    );
    assert!(
        recorded[1]
            .headers
            .iter()
            .any(|(k, v)| k == "x-custom" && v == "keep-me")
    );

    // 2) Same-origin 302 POST->GET redirect: preserves credentials and clears body.
    hops.lock().unwrap().clear();
    let same_req = encode_postcard(&HttpRpcRequest {
        method: "POST".to_owned(),
        url: "http://93.184.216.34/same-origin-302".to_owned(),
        headers: vec![
            ("Authorization".to_owned(), "Bearer same".to_owned()),
            ("Proxy-Authorization".to_owned(), "Basic same".to_owned()),
        ],
        body: b"post-body".to_vec(),
        timeout_ms: None,
    })
    .unwrap();
    svc.call("request", same_req).await.unwrap();
    let same_hops = hops.lock().unwrap().clone();
    assert_eq!(same_hops.len(), 2);
    assert_eq!(same_hops[1].method, "GET");
    assert_eq!(same_hops[1].body_len, 0);
    assert!(
        same_hops[1]
            .headers
            .iter()
            .any(|(k, _)| k == "authorization")
    );

    // 3) Response capacity preallocation helper checks.
    let mut h = HttpHeaders::new();
    assert_eq!(response_initial_capacity(&h, 65_536), 0);
    h.set("content-length", "4096");
    assert_eq!(response_initial_capacity(&h, 65_536), 4096);
    h.set("content-length", "999999999");
    assert_eq!(response_initial_capacity(&h, 65_536), 65_536);
    h.set("content-length", "4096");
    h.set("content-encoding", "gzip");
    assert_eq!(response_initial_capacity(&h, 65_536), 0);
}

#[cfg(feature = "http-bridge")]
#[tokio::test]
async fn http_client_rpc_service_blocks_loopback_and_private_even_with_configured_proxy() {
    use cordis_core::Context;
    use cordis_http::{Http, HttpConfig, HttpTransport, NtexHttpTransport};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_hits = Arc::new(AtomicUsize::new(0));
    let target_hits_srv = Arc::clone(&target_hits);
    let target_handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = target_listener.accept().await else {
                break;
            };
            target_hits_srv.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nsecret",
                )
                .await;
        }
    });

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let proxy_hits_srv = Arc::clone(&proxy_hits);
    let proxy_handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = proxy_listener.accept().await else {
                break;
            };
            proxy_hits_srv.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nproxied",
                )
                .await;
        }
    });

    let ctx = Context::new();
    let fs = Arc::new(cordis_fs::Fs::new());
    let http_cfg = HttpConfig {
        proxy_agent: Some(format!("http://127.0.0.1:{}", proxy_addr.port())),
        ..HttpConfig::default()
    };
    let transport = Arc::new(NtexHttpTransport::with_workers(1));
    let transport_dyn: Arc<dyn cordis_http::HttpTransport> = transport.clone();
    let http = Arc::new(Http::register_with(&ctx, http_cfg, fs, transport_dyn).unwrap());

    // 1. Default strict policy blocks loopback & private targets even with proxy_agent configured.
    let strict_svc =
        http_client_rpc_service_with_policy(Arc::clone(&http), WasmHttpPolicy::default());
    for blocked in [
        format!("http://127.0.0.1:{}/secret", target_addr.port()),
        format!("http://localhost:{}/secret", target_addr.port()),
        format!("http://[::127.0.0.1]:{}/secret", target_addr.port()),
        format!("http://[fec0::1]:{}/secret", target_addr.port()),
        "http://169.254.169.254/latest/meta-data/".to_owned(),
    ] {
        let req = encode_postcard(&HttpRpcRequest {
            method: "GET".to_owned(),
            url: blocked.clone(),
            headers: Vec::new(),
            body: Vec::new(),
            timeout_ms: Some(2_000),
        })
        .unwrap();
        let err = strict_svc
            .call("request", req)
            .await
            .expect_err("WASM HTTP RPC must block private/loopback target through proxy");
        assert!(
            err.contains("ssrf protection denied") || err.contains("SSRF blocked:"),
            "{blocked} -> {err}"
        );
    }

    // 2. Defense-in-depth: with `allow_loopback(true)` and `allow_private_ips == false`,
    //    private and metadata targets must still be blocked before dialing the proxy,
    //    while explicit loopback `127.0.0.1` is permitted.
    let loopback_svc = http_client_rpc_service_with_policy(
        http,
        WasmHttpPolicy::default().with_allow_loopback(true),
    );
    for blocked in [
        "http://169.254.169.254/latest/meta-data/".to_owned(),
        "http://10.0.0.1/secret".to_owned(),
        format!("http://[fec0::1]:{}/secret", target_addr.port()),
    ] {
        let req = encode_postcard(&HttpRpcRequest {
            method: "GET".to_owned(),
            url: blocked.clone(),
            headers: Vec::new(),
            body: Vec::new(),
            timeout_ms: Some(2_000),
        })
        .unwrap();
        let err = loopback_svc
            .call("request", req)
            .await
            .expect_err("allow_loopback policy must still block private/metadata targets");
        assert!(
            err.contains("ssrf protection denied") || err.contains("SSRF blocked:"),
            "{blocked} -> {err}"
        );
    }

    assert_eq!(
        proxy_hits.load(Ordering::SeqCst),
        0,
        "proxy must never be dialed for blocked WASM requests"
    );
    assert_eq!(
        target_hits.load(Ordering::SeqCst),
        0,
        "loopback target must never be reached for blocked WASM requests"
    );

    let loopback_req = encode_postcard(&HttpRpcRequest {
        method: "GET".to_owned(),
        url: format!("http://127.0.0.1:{}/secret", target_addr.port()),
        headers: Vec::new(),
        body: Vec::new(),
        timeout_ms: Some(2_000),
    })
    .unwrap();
    let raw_resp = loopback_svc
        .call("request", loopback_req)
        .await
        .expect("explicit loopback 127.0.0.1 must succeed when allow_loopback=true");
    let resp: HttpRpcResponse = decode_postcard(&raw_resp).unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"proxied");
    assert_eq!(
        proxy_hits.load(Ordering::SeqCst),
        1,
        "explicit loopback request should reach configured proxy once"
    );

    transport.close();
    proxy_handle.abort();
    target_handle.abort();
}

#[cfg(feature = "http-bridge")]
#[tokio::test]
async fn http_client_rpc_service_strips_forbidden_framing_hop_by_hop_and_host_headers() {
    use cordis_core::Context;
    use cordis_http::{
        ClientWebSocket, FetchInit, Http, HttpConfig, HttpError, HttpProxyScope, HttpResponse,
        HttpTransport, WebSocketInit,
    };
    use futures_util::future::BoxFuture;

    struct HeaderCaptureTransport {
        captured: Arc<Mutex<Vec<(String, String)>>>,
    }

    impl HttpTransport for HeaderCaptureTransport {
        fn fetch(
            &self,
            _url: Url,
            init: FetchInit,
            _proxy_scope: Option<HttpProxyScope>,
        ) -> BoxFuture<'static, Result<HttpResponse, HttpError>> {
            let captured = Arc::clone(&self.captured);
            Box::pin(async move {
                let mut guard = captured.lock().unwrap();
                for (k, v) in init.headers.iter() {
                    guard.push((k.to_owned(), v.to_owned()));
                }
                Ok(HttpResponse::new(200, "OK", "ok"))
            })
        }

        fn websocket(
            &self,
            _url: Url,
            _init: WebSocketInit,
            _proxy_scope: Option<HttpProxyScope>,
        ) -> Result<ClientWebSocket, HttpError> {
            Err(HttpError::config_error("websocket unused in test"))
        }
    }

    let captured = Arc::new(Mutex::new(Vec::new()));
    let ctx = Context::new();
    let fs = Arc::new(cordis_fs::Fs::new());
    let http = Http::register_with(
        &ctx,
        HttpConfig::default(),
        fs,
        Arc::new(HeaderCaptureTransport {
            captured: Arc::clone(&captured),
        }),
    )
    .unwrap();

    let svc = http_client_rpc_service_with_policy(Arc::new(http), WasmHttpPolicy::default());
    let req = encode_postcard(&HttpRpcRequest {
        method: "POST".to_owned(),
        url: "http://93.184.216.34/submit".to_owned(),
        headers: vec![
            ("Content-Length".to_owned(), "0".to_owned()),
            ("content-length".to_owned(), "99".to_owned()),
            ("Transfer-Encoding".to_owned(), "chunked".to_owned()),
            ("CONNECTION".to_owned(), "keep-alive".to_owned()),
            ("Proxy-Connection".to_owned(), "keep-alive".to_owned()),
            ("Keep-Alive".to_owned(), "timeout=5".to_owned()),
            ("Upgrade".to_owned(), "h2c".to_owned()),
            ("Host".to_owned(), "evil.internal".to_owned()),
            ("X-Custom".to_owned(), "allowed".to_owned()),
            ("Accept".to_owned(), "application/json".to_owned()),
        ],
        body: b"payload".to_vec(),
        timeout_ms: None,
    })
    .unwrap();

    let resp_bytes = svc.call("request", req).await.unwrap();
    let resp: HttpRpcResponse = decode_postcard(&resp_bytes).unwrap();
    assert_eq!(resp.status, 200);

    let seen = captured.lock().unwrap();
    for forbidden in [
        "content-length",
        "transfer-encoding",
        "connection",
        "proxy-connection",
        "keep-alive",
        "upgrade",
        "host",
    ] {
        assert!(
            !seen.iter().any(|(k, _)| k.eq_ignore_ascii_case(forbidden)),
            "forbidden header {forbidden} should have been stripped, got: {:?}",
            *seen
        );
    }
    assert!(
        seen.iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("x-custom") && v == "allowed")
    );
    assert!(
        seen.iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("accept") && v == "application/json")
    );
}
