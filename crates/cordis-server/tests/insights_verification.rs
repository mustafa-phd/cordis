#![forbid(unsafe_code)]

use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use cordis_core::Context;
use cordis_server::compression::compress_stream;
use cordis_server::{
    BodyLimit, CompressionConfig, CompressionEncoding, HttpRequestEnvelope, HttpResponseData,
    HttpResponseEnvelope, InjectRequest, RouteOptions, Server, ServerConfig, ServerError,
    WsAcceptOptions, WsMessage,
};
use futures_util::{StreamExt, stream};

#[cfg(feature = "rate-limit")]
#[tokio::test]
async fn rate_limit_store_saturation_eviction_and_expiry_reset() {
    use cordis_server::rate_limit::{RateLimitConfig, RateLimitStore};

    // Saturate past max_keys with O(1) sharded FIFO ring eviction.
    let store = RateLimitStore::new(&RateLimitConfig {
        max: 2,
        window_ms: 60_000,
        max_keys: 32,
        ..RateLimitConfig::default()
    });

    // Enforce quota on a hot key.
    let r1 = store.check("hot-client");
    assert!(r1.allowed);
    assert_eq!(r1.limit, 2);
    assert_eq!(r1.remaining, 1);
    assert!(r1.reset_secs >= 1);

    let r2 = store.check("hot-client");
    assert!(r2.allowed);
    assert_eq!(r2.remaining, 0);

    let r3 = store.check("hot-client");
    assert!(!r3.allowed);
    assert_eq!(r3.remaining, 0);

    // Flood 512 unseen keys (16x max_keys) to force eviction across every shard.
    for i in 0..512 {
        let key = format!("flood-client-{i}");
        let first = store.check(&key);
        assert!(first.allowed);
        assert_eq!(first.remaining, 1);
        let second = store.check(&key);
        assert!(second.allowed);
        assert_eq!(second.remaining, 0);
        let third = store.check(&key);
        assert!(!third.allowed);
    }

    // Earlier keys were evicted by FIFO ring rotation and should be re-admitted cleanly.
    let readmitted = store.check("hot-client");
    assert!(readmitted.allowed);
    assert_eq!(readmitted.remaining, 1);

    // Verify window expiration resets count/expiry and moves slot to tail in O(1).
    let short_store = RateLimitStore::new(&RateLimitConfig {
        max: 1,
        window_ms: 25,
        max_keys: 16,
        ..RateLimitConfig::default()
    });
    assert!(short_store.check("ephemeral").allowed);
    assert!(!short_store.check("ephemeral").allowed);
    tokio::time::sleep(Duration::from_millis(40)).await;
    let reset = short_store.check("ephemeral");
    assert!(reset.allowed);
    assert_eq!(reset.remaining, 0);
}

#[cfg(feature = "acl")]
#[tokio::test]
async fn acl_allows_host_ipv6_ports_wildcards_and_malformed() {
    use cordis_server::acl::{self, AclConfig, AllowedHosts};

    let cfg = AclConfig {
        allowed_hosts: Some(AllowedHosts::List(vec![
            "[::1]:9000".into(),
            "2001:0db8::1".into(),
            "*.example.com".into(),
            "127.0.0.1:8080".into(),
        ])),
        deny_hosts: vec![
            "[2001:db8::bad]:443".into(),
            "blocked.example.com:8443".into(),
        ],
    };

    // IPv6 bracketed, bare, and canonical forms
    assert!(cfg.allows_host("[::1]:8080"));
    assert!(cfg.allows_host("[::1]"));
    assert!(cfg.allows_host("::1"));
    assert!(cfg.allows_host("[0:0:0:0:0:0:0:1]:8080"));
    assert!(cfg.allows_host("[2001:db8::1]:443"));
    assert!(cfg.allows_host("[2001:0DB8::1]:443"));
    assert!(cfg.allows_host("2001:db8::1"));
    assert!(!cfg.allows_host("[2001:db8::2]:443"));

    // Wildcard domains & IPv4 with optional ports
    assert!(cfg.allows_host("api.example.com:8080"));
    assert!(cfg.allows_host("a.b.example.com"));
    assert!(!cfg.allows_host("example.com"));
    assert!(!cfg.allows_host("evil-example.com"));
    assert!(!cfg.allows_host("blocked.example.com"));
    assert!(!cfg.allows_host("blocked.example.com:443"));
    assert!(cfg.allows_host("127.0.0.1"));
    assert!(cfg.allows_host("127.0.0.1:3000"));

    // Malformed bracketed / port hosts must be denied
    assert!(!cfg.allows_host("[::1"));
    assert!(!cfg.allows_host("[::1]evil"));
    assert!(!cfg.allows_host("[not-an-ip]:8080"));
    assert!(!cfg.allows_host("api.example.com:notaport"));

    // Deny rule with IPv6 overrides AllowedHosts::Any
    let deny_v6 = AclConfig {
        allowed_hosts: Some(AllowedHosts::Any),
        deny_hosts: vec!["[::1]".into(), "[2001:db8::1]:443".into()],
    };
    assert!(!deny_v6.allows_host("[::1]:8080"));
    assert!(!deny_v6.allows_host("::1"));
    assert!(!deny_v6.allows_host("[2001:db8::1]:443"));
    assert!(!deny_v6.allows_host("2001:db8::1"));
    assert!(deny_v6.allows_host("[2001:db8::2]:443"));
    assert!(!deny_v6.allows_host("[::1"));

    // End-to-end HTTP middleware check with IPv6 Host headers
    let ctx = Context::new();
    let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
    acl::register(
        &ctx,
        AclConfig {
            allowed_hosts: Some(AllowedHosts::List(vec!["[::1]".into()])),
            deny_hosts: vec![],
        },
    )
    .unwrap();
    server
        .get(
            &ctx,
            "/v6",
            Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })),
            RouteOptions::new(),
        )
        .unwrap();

    let ok = server
        .inject(InjectRequest::new("GET", "/v6").header("host", "[::1]:8080"))
        .await;
    assert_eq!(ok.status, 200);

    let denied = server
        .inject(InjectRequest::new("GET", "/v6").header("host", "[2001:db8::1]:443"))
        .await;
    assert_eq!(denied.status, 404);

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn radix_colliding_params_wildcards_middleware_wasm_ws_and_pruning() {
    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();

    // 1. Colliding parameter names on sibling subtrees
    server
        .get(
            &ctx,
            "/users/:id/posts",
            Arc::new(|req, res, _| {
                Box::pin(async move {
                    let p = req.params();
                    assert!(!p.named.contains_key("userId"));
                    res.text(format!(
                        "posts:id={}",
                        p.named.get("id").cloned().unwrap_or_default()
                    ));
                    Ok(None)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();
    server
        .get(
            &ctx,
            "/users/:userId/profile",
            Arc::new(|req, res, _| {
                Box::pin(async move {
                    let p = req.params();
                    assert!(!p.named.contains_key("id"));
                    res.text(format!(
                        "profile:userId={}",
                        p.named.get("userId").cloned().unwrap_or_default()
                    ));
                    Ok(None)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let r_posts = server
        .inject(InjectRequest::new("GET", "/users/alice/posts"))
        .await;
    assert_eq!(r_posts.status, 200);
    assert_eq!(r_posts.text(), "posts:id=alice");

    let r_profile = server
        .inject(InjectRequest::new("GET", "/users/bob/profile"))
        .await;
    assert_eq!(r_profile.status, 200);
    assert_eq!(r_profile.text(), "profile:userId=bob");

    // 2. Chained middleware with different parameter names (deterministic ascending route ID order)
    server
        .get(
            &ctx,
            "/chain/:first/:second",
            Arc::new(|req, res, next| {
                Box::pin(async move {
                    let a = req.param("first").unwrap_or_default();
                    let b = req.param("second").unwrap_or_default();
                    res.set_header("x-mw-params", format!("{a}:{b}"));
                    next().await
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();
    server
        .get(
            &ctx,
            "/chain/:alpha/:beta",
            Arc::new(|req, res, _| {
                Box::pin(async move {
                    assert!(req.param("first").is_none());
                    let a = req.param("alpha").unwrap_or_default();
                    let b = req.param("beta").unwrap_or_default();
                    res.text(format!("{a}/{b}"));
                    Ok(None)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let r_chain = server
        .inject(InjectRequest::new("GET", "/chain/one/two"))
        .await;
    assert_eq!(r_chain.status, 200);
    assert_eq!(
        r_chain.headers().get("x-mw-params").as_deref(),
        Some("one:two")
    );
    assert_eq!(r_chain.text(), "one/two");

    // 3. Colliding named and unnamed wildcards
    server
        .get(
            &ctx,
            "/files/*path",
            Arc::new(|req, res, next| {
                Box::pin(async move {
                    res.set_header("x-wc-path", req.param("path").unwrap_or_default());
                    next().await
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();
    server
        .get(
            &ctx,
            "/files/*rest",
            Arc::new(|req, res, next| {
                Box::pin(async move {
                    assert!(req.param("path").is_none());
                    res.set_header("x-wc-rest", req.param("rest").unwrap_or_default());
                    next().await
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();
    server
        .get(
            &ctx,
            "/files/*",
            Arc::new(|req, res, _| {
                Box::pin(async move {
                    let p = req.params();
                    assert!(p.named.is_empty());
                    res.text(p.wildcard.unwrap_or_default());
                    Ok(None)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let r_wc = server
        .inject(InjectRequest::new("GET", "/files/docs/sub/a%20b.txt"))
        .await;
    assert_eq!(r_wc.status, 200);
    assert_eq!(
        r_wc.headers().get("x-wc-path").as_deref(),
        Some("docs/sub/a b.txt")
    );
    assert_eq!(
        r_wc.headers().get("x-wc-rest").as_deref(),
        Some("docs/sub/a b.txt")
    );
    assert_eq!(r_wc.text(), "docs/sub/a b.txt");

    // 4. Typed WASM routes at colliding parameter segments
    server
        .register_typed_wasm_route(
            &ctx,
            "GET",
            "/wasm/:id/a",
            Arc::new(|env: HttpRequestEnvelope| {
                Box::pin(async move {
                    Ok(HttpResponseEnvelope {
                        status: 200,
                        status_text: "OK".into(),
                        headers: vec![],
                        body: format!("a:{}", env.params.get("id").cloned().unwrap_or_default())
                            .into_bytes(),
                    })
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();
    server
        .register_typed_wasm_route(
            &ctx,
            "GET",
            "/wasm/:userId/b",
            Arc::new(|env: HttpRequestEnvelope| {
                Box::pin(async move {
                    assert!(!env.params.contains_key("id"));
                    Ok(HttpResponseEnvelope {
                        status: 200,
                        status_text: "OK".into(),
                        headers: vec![],
                        body: format!(
                            "b:{}",
                            env.params.get("userId").cloned().unwrap_or_default()
                        )
                        .into_bytes(),
                    })
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let r_wa = server.inject(InjectRequest::new("GET", "/wasm/42/a")).await;
    assert_eq!(r_wa.status, 200);
    assert_eq!(r_wa.text(), "a:42");
    let r_wb = server.inject(InjectRequest::new("GET", "/wasm/99/b")).await;
    assert_eq!(r_wb.status, 200);
    assert_eq!(r_wb.text(), "b:99");

    // 5. WebSocket routes at colliding parameter segments
    server
        .ws_with_options(
            &ctx,
            "/ws/:room/chat",
            Some(Arc::new(|req, accept| {
                Box::pin(async move {
                    let room = req.param("room").unwrap_or_default();
                    let ws = accept(WsAcceptOptions::default()).await?;
                    tokio::spawn(async move {
                        let _ = ws.send_async(WsMessage::Text(format!("room:{room}"))).await;
                    });
                    Ok(None)
                })
            })),
            RouteOptions::new(),
        )
        .unwrap();
    server
        .ws_with_options(
            &ctx,
            "/ws/:channel/events",
            Some(Arc::new(|req, accept| {
                Box::pin(async move {
                    assert!(req.param("room").is_none());
                    let channel = req.param("channel").unwrap_or_default();
                    let ws = accept(WsAcceptOptions::default()).await?;
                    tokio::spawn(async move {
                        let _ = ws
                            .send_async(WsMessage::Text(format!("channel:{channel}")))
                            .await;
                    });
                    Ok(None)
                })
            })),
            RouteOptions::new(),
        )
        .unwrap();

    let http = cordis_http::Http::register(&ctx, Default::default()).unwrap();
    let base_ws = server.public_url().replace("http://", "ws://");
    let ws1 = http.ws(&format!("{base_ws}/ws/lobby/chat"), None).unwrap();
    ws1.ready().await.unwrap();
    assert_eq!(
        ws1.recv().await.unwrap().unwrap(),
        cordis_http::WsMessage::Text("room:lobby".into())
    );
    ws1.close(1000, "done");

    let ws2 = http
        .ws(&format!("{base_ws}/ws/alerts/events"), None)
        .unwrap();
    ws2.ready().await.unwrap();
    assert_eq!(
        ws2.recv().await.unwrap().unwrap(),
        cordis_http::WsMessage::Text("channel:alerts".into())
    );
    ws2.close(1000, "done");

    // 6. Post-disposal bottom-up pruning and clean reuse
    let old_param = server
        .get(
            &ctx,
            "/reuse/:oldParam/leaf",
            Arc::new(|req, res, _| {
                Box::pin(async move {
                    res.text(req.param("oldParam").unwrap_or_default());
                    Ok(None)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();
    let old_wc = server
        .get(
            &ctx,
            "/reuse-wc/*oldWc",
            Arc::new(|req, res, _| {
                Box::pin(async move {
                    res.text(req.param("oldWc").unwrap_or_default());
                    Ok(None)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    assert_eq!(
        server
            .inject(InjectRequest::new("GET", "/reuse/v1/leaf"))
            .await
            .text(),
        "v1"
    );
    old_param.dispose();
    old_wc.dispose();

    assert_eq!(
        server
            .inject(InjectRequest::new("GET", "/reuse/v1/leaf"))
            .await
            .status,
        404
    );
    assert_eq!(
        server
            .inject(InjectRequest::new("GET", "/reuse-wc/a/b"))
            .await
            .status,
        404
    );

    server
        .get(
            &ctx,
            "/reuse/:newParam/leaf",
            Arc::new(|req, res, _| {
                Box::pin(async move {
                    assert!(req.param("oldParam").is_none());
                    res.text(req.param("newParam").unwrap_or_default());
                    Ok(None)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();
    server
        .get(
            &ctx,
            "/reuse-wc/*newWc",
            Arc::new(|req, res, _| {
                Box::pin(async move {
                    assert!(req.param("oldWc").is_none());
                    res.text(req.param("newWc").unwrap_or_default());
                    Ok(None)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let reused_p = server
        .inject(InjectRequest::new("GET", "/reuse/v2/leaf"))
        .await;
    assert_eq!(reused_p.status, 200);
    assert_eq!(reused_p.text(), "v2");

    let reused_wc = server
        .inject(InjectRequest::new("GET", "/reuse-wc/x/y"))
        .await;
    assert_eq!(reused_wc.status, 200);
    assert_eq!(reused_wc.text(), "x/y");

    ctx.fiber().dispose().await.unwrap();
}

fn decompress_all(enc: CompressionEncoding, compressed: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    match enc {
        CompressionEncoding::Gzip => {
            flate2::read::GzDecoder::new(compressed)
                .read_to_end(&mut out)
                .unwrap();
        }
        CompressionEncoding::Deflate => {
            flate2::read::ZlibDecoder::new(compressed)
                .read_to_end(&mut out)
                .unwrap();
        }
        CompressionEncoding::Br => {
            brotli::Decompressor::new(compressed, 4096)
                .read_to_end(&mut out)
                .unwrap();
        }
    }
    out
}

#[tokio::test]
async fn streaming_compression_multichunk_roundtrip_and_cancellation() {
    // Build a >128 KiB payload split into 32 x 4 KiB batches (crosses 32 KiB offload threshold).
    let chunks: Vec<Bytes> = (0..32)
        .map(|i| {
            let line = format!("batch-{i:02}: cordis streaming compression payload\n");
            let mut buf = Vec::with_capacity(4096);
            while buf.len() < 4096 {
                buf.extend_from_slice(line.as_bytes());
            }
            buf.truncate(4096);
            Bytes::from(buf)
        })
        .collect();
    let expected: Vec<u8> = chunks.iter().flat_map(|c| c.iter().copied()).collect();
    assert!(expected.len() > 64 * 1024);

    // Verify all three encodings via both direct compress_stream and end-to-end HTTP server inject.
    let ctx = Context::new();
    let server = Server::new_in_memory(
        &ctx,
        ServerConfig {
            compression: CompressionConfig {
                enabled: true,
                threshold: 64,
                encodings: vec![
                    CompressionEncoding::Br,
                    CompressionEncoding::Gzip,
                    CompressionEncoding::Deflate,
                ],
                mime_types: None,
            },
            ..ServerConfig::default()
        },
    )
    .unwrap();

    let chunks_arc = Arc::new(chunks.clone());
    server
        .get(
            &ctx,
            "/stream-large",
            Arc::new(move |_, res, _| {
                let chunks = Arc::clone(&chunks_arc);
                Box::pin(async move {
                    let s = stream::iter((*chunks).clone().into_iter().map(Ok::<_, ServerError>));
                    res.set_header("content-type", "text/plain; charset=utf-8")
                        .stream(Box::pin(s));
                    Ok(None)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    for enc in [
        CompressionEncoding::Gzip,
        CompressionEncoding::Deflate,
        CompressionEncoding::Br,
    ] {
        // Direct multi-chunk streaming compression
        let input = Box::pin(stream::iter(
            chunks.clone().into_iter().map(Ok::<_, ServerError>),
        ));
        let mut compressed_stream = compress_stream(enc, input);
        let mut compressed = Vec::new();
        while let Some(item) = compressed_stream.next().await {
            compressed.extend_from_slice(&item.unwrap());
        }
        assert!(
            compressed.len() < expected.len(),
            "{enc:?} should compress repetitive payload"
        );
        assert_eq!(decompress_all(enc, &compressed), expected);

        // End-to-end HTTP pipeline streaming compression
        let resp = server
            .inject(
                InjectRequest::new("GET", "/stream-large").header("accept-encoding", enc.as_str()),
            )
            .await;
        assert_eq!(resp.status, 200);
        assert_eq!(
            resp.headers().get("content-encoding").as_deref(),
            Some(enc.as_str())
        );
        assert_eq!(decompress_all(enc, resp.body()), expected);

        // Small below-threshold stream stays lightweight inline and roundtrips cleanly
        let small = Bytes::from_static(b"small inline streaming payload");
        let mut small_stream = compress_stream(
            enc,
            Box::pin(stream::iter([Ok::<_, ServerError>(small.clone())])),
        );
        let mut small_out = Vec::new();
        while let Some(item) = small_stream.next().await {
            small_out.extend_from_slice(&item.unwrap());
        }
        assert_eq!(decompress_all(enc, &small_out), small.as_ref());
    }

    // Error propagation after worker promotion
    let err_chunks: Vec<Result<Bytes, ServerError>> = (0..12)
        .map(|i| {
            if i == 11 {
                Err(ServerError::internal("upstream stream failed"))
            } else {
                Ok(Bytes::from(vec![b'a'; 4096]))
            }
        })
        .collect();
    let mut err_stream = compress_stream(
        CompressionEncoding::Gzip,
        Box::pin(stream::iter(err_chunks)),
    );
    let mut saw_err = false;
    while let Some(item) = err_stream.next().await {
        if let Err(e) = item {
            assert!(e.to_string().contains("upstream stream failed"));
            saw_err = true;
            break;
        }
    }
    assert!(saw_err);

    // Early receiver drop cancels persistent worker cleanly without hanging
    let huge = stream::iter((0..1000).map(|_| Ok::<_, ServerError>(Bytes::from(vec![b'x'; 8192]))));
    let mut cancel_stream = compress_stream(CompressionEncoding::Gzip, Box::pin(huge));
    let first = cancel_stream.next().await;
    assert!(matches!(first, Some(Ok(_))));
    drop(cancel_stream);

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn route_group_register_typed_wasm_route_applies_prefix_hooks_options_and_params() {
    let ctx = Context::new();
    let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();

    let api = server
        .group(&ctx, "/api/v1")
        .with_options(RouteOptions::new().with_body_limit(BodyLimit::Bytes(32)))
        .pre_handler(|req, res| {
            Box::pin(async move {
                if req.header("x-auth").as_deref() != Some("secret") {
                    return Ok(Some(HttpResponseData::text(401, "unauthorized")));
                }
                res.set_header("x-group-pre", "ok");
                Ok(None)
            })
        })
        .on_send(|_req, res| {
            Box::pin(async move {
                res.set_header("x-group-on-send", "done");
                Ok(())
            })
        });

    let users = api.group("/users");
    assert_eq!(users.prefix(), "/api/v1/users");

    users
        .register_typed_wasm_route(
            "POST",
            "/:userId/items/:itemId",
            Arc::new(|env: HttpRequestEnvelope| {
                Box::pin(async move {
                    let uid = env.params.get("userId").cloned().unwrap_or_default();
                    let iid = env.params.get("itemId").cloned().unwrap_or_default();
                    let body = String::from_utf8_lossy(&env.body);
                    Ok(HttpResponseEnvelope {
                        status: 201,
                        status_text: "Created".into(),
                        headers: vec![("x-wasm-handler".into(), "grouped".into())],
                        body: format!("{uid}:{iid}:{body}").into_bytes(),
                    })
                })
            }),
            RouteOptions::new().with_meta("scope", "users"),
        )
        .unwrap();

    // Pre-handler short-circuits unauthorized request
    let unauth = server
        .inject(InjectRequest::new("POST", "/api/v1/users/u1/items/i2").body(b"hello".to_vec()))
        .await;
    assert_eq!(unauth.status, 401);
    assert_eq!(unauth.text(), "unauthorized");
    assert_eq!(
        unauth.headers().get("x-group-on-send").as_deref(),
        Some("done")
    );

    // Authorized request receives group prefix, hooks, and extracted route parameters
    let ok = server
        .inject(
            InjectRequest::new("POST", "/api/v1/users/u1/items/i2")
                .header("x-auth", "secret")
                .body(b"hello".to_vec()),
        )
        .await;
    assert_eq!(ok.status, 201);
    assert_eq!(ok.headers().get("x-group-pre").as_deref(), Some("ok"));
    assert_eq!(
        ok.headers().get("x-wasm-handler").as_deref(),
        Some("grouped")
    );
    assert_eq!(ok.headers().get("x-group-on-send").as_deref(), Some("done"));
    assert_eq!(ok.text(), "u1:i2:hello");

    // Group body_limit option is enforced on grouped typed WASM route
    let too_large = server
        .inject(
            InjectRequest::new("POST", "/api/v1/users/u1/items/i2")
                .header("x-auth", "secret")
                .body(vec![b'z'; 64]),
        )
        .await;
    assert_eq!(too_large.status, 413);

    ctx.fiber().dispose().await.unwrap();
}
