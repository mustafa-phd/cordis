use std::collections::HashMap;

use cordis_core::{EventKey, EventOptions};

use crate::body::HttpResponseData;
use crate::events::{ServerRouteCheckEvent, ServerRouteRequestEvent};
use crate::protocol::{RouteDescriptor, RouteKind, RouteOptions};
use crate::route::{CompiledRoute, RoutePath};
use crate::websocket::ServerWebSocket;

use super::state::CheckedCandidates;
use super::*;

#[test]
fn checked_candidates_handles_inline_bitmask_and_overflow_over_64() {
    let checked = CheckedCandidates::new();
    for idx in 0..80 {
        assert_eq!(checked.get(idx), None);
    }
    for idx in 0..80 {
        checked.record(idx, idx % 2 == 0);
    }
    for idx in 0..80 {
        assert_eq!(checked.get(idx), Some(idx % 2 == 0), "mismatch at {idx}");
    }
    // Verify updating an existing overflow entry works cleanly.
    checked.record(70, false);
    assert_eq!(checked.get(70), Some(false));
}

#[test]
fn ws_route_sharded_clients_add_remove_and_close_all() {
    let compiled = CompiledRoute::compile(&RoutePath::from("/ws"), "").unwrap();
    let descriptor = Arc::new(RouteDescriptor {
        id: 1,
        kind: RouteKind::Ws,
        pattern: compiled.pattern().clone(),
        options: RouteOptions::new(),
    });
    let route = Arc::new(WsRoute {
        descriptor,
        compiled,
        handler: None,
        clients: std::array::from_fn(|_| RwLock::new(HashMap::new())),
        client_count: AtomicUsize::new(0),
        disposable: Mutex::new(None),
    });

    let mut sockets = Vec::new();
    for _ in 0..200 {
        let ws = ServerWebSocket::new_for_test();
        route.add_client(ws.clone());
        sockets.push(ws);
    }
    assert_eq!(route.client_count(), 200);

    // Remove half the clients across shards and confirm O(1) removal + accurate count.
    for ws in sockets.iter().step_by(2) {
        route.remove_client(ws.id());
    }
    assert_eq!(route.client_count(), 100);
    // Removing an already-removed client is a no-op.
    route.remove_client(sockets[0].id());
    assert_eq!(route.client_count(), 100);

    // Close remaining clients outside locks.
    route.close_all_clients();
    assert_eq!(route.client_count(), 0);
}

#[tokio::test]
async fn hookless_dispatch_moves_params_and_handles_head_405_options_fallbacks() {
    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();

    server
        .get(
            &ctx,
            "/items/:category/:id",
            Arc::new(|req, _res, _next| {
                Box::pin(async move {
                    let cat = req.params().get("category").unwrap_or("").to_owned();
                    let id = req.params().get("id").unwrap_or("").to_owned();
                    Ok(Some(HttpResponseData::text(200, format!("{cat}:{id}"))))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    assert!(!ctx.events().has_hooks(ServerRouteCheckEvent::NAME));
    assert!(!ctx.events().has_hooks(ServerRouteRequestEvent::NAME));

    // Direct hookless GET dispatch with path parameters.
    let get_resp = server.inject(InjectRequest::get("/items/books/42")).await;
    assert_eq!(get_resp.status(), 200);
    assert_eq!(get_resp.text(), "books:42");

    // HEAD falls back to GET and still receives moved RouteParams.
    let head_resp = server.inject(InjectRequest::head("/items/books/42")).await;
    assert_eq!(head_resp.status(), 200);
    assert!(head_resp.body().is_empty());

    // POST on GET-only route returns 405 with Allow: GET, HEAD.
    let post_resp = server.inject(InjectRequest::post("/items/books/42")).await;
    assert_eq!(post_resp.status(), 405);
    let allow = post_resp.header("allow").unwrap_or_default();
    assert!(allow.contains("GET"), "expected GET in Allow: {allow}");
    assert!(allow.contains("HEAD"), "expected HEAD in Allow: {allow}");

    // OPTIONS returns 204 with Allow header.
    let opt_resp = server
        .inject(InjectRequest::options("/items/books/42"))
        .await;
    assert_eq!(opt_resp.status(), 204);
    let opt_allow = opt_resp.header("allow").unwrap_or_default();
    assert!(
        opt_allow.contains("GET"),
        "expected GET in OPTIONS Allow: {opt_allow}"
    );

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn route_check_and_route_request_hooks_toggle_fast_path_on_register_and_dispose() {
    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();

    server
        .get(
            &ctx,
            "/secret/:name",
            Arc::new(|req, _res, _next| {
                Box::pin(async move {
                    let name = req.params().get("name").unwrap_or("").to_owned();
                    Ok(Some(HttpResponseData::text(200, format!("hello:{name}"))))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    // 1. Hookless fast path works initially.
    let resp = server.inject(InjectRequest::get("/secret/alice")).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text(), "hello:alice");

    // 2. Registering `server/route-check` immediately engages rejection; disposing restores fast path.
    let check_disposable = ctx
        .events()
        .on::<ServerRouteCheckEvent, _>(
            |payload| {
                let blocked = payload.req.params().get("name") == Some("blocked");
                Ok(if blocked { Some(true) } else { None })
            },
            EventOptions::default(),
        )
        .unwrap();
    assert!(ctx.events().has_hooks(ServerRouteCheckEvent::NAME));

    let blocked_resp = server.inject(InjectRequest::get("/secret/blocked")).await;
    assert_eq!(blocked_resp.status(), 404);
    let allowed_resp = server.inject(InjectRequest::get("/secret/bob")).await;
    assert_eq!(allowed_resp.status(), 200);
    assert_eq!(allowed_resp.text(), "hello:bob");

    check_disposable.dispose_sync().unwrap();
    assert!(!ctx.events().has_hooks(ServerRouteCheckEvent::NAME));
    let restored_resp = server.inject(InjectRequest::get("/secret/blocked")).await;
    assert_eq!(restored_resp.status(), 200);
    assert_eq!(restored_resp.text(), "hello:blocked");

    // 3. Registering `server/route-request` engages cascade interception; disposing restores fast path.
    let rr_disposable = ctx
        .events()
        .on_cascade_async::<ServerRouteRequestEvent, _>(
            |payload, next| {
                Box::pin(async move {
                    if payload.req.params().get("name") == Some("intercept") {
                        return Ok(Ok(Some(HttpResponseData::text(403, "intercepted"))));
                    }
                    let mut out = next().await?;
                    if let Ok(Some(ref mut data)) = out {
                        data.headers.set("x-route-hook", "active");
                    }
                    Ok(out)
                })
            },
            EventOptions::default(),
        )
        .unwrap();
    assert!(ctx.events().has_hooks(ServerRouteRequestEvent::NAME));

    let intercepted = server.inject(InjectRequest::get("/secret/intercept")).await;
    assert_eq!(intercepted.status(), 403);
    assert_eq!(intercepted.text(), "intercepted");

    let decorated = server.inject(InjectRequest::get("/secret/carol")).await;
    assert_eq!(decorated.status(), 200);
    assert_eq!(decorated.text(), "hello:carol");
    assert_eq!(decorated.header("x-route-hook").as_deref(), Some("active"));

    rr_disposable.dispose_sync().unwrap();
    assert!(!ctx.events().has_hooks(ServerRouteRequestEvent::NAME));

    let after_dispose = server.inject(InjectRequest::get("/secret/intercept")).await;
    assert_eq!(after_dispose.status(), 200);
    assert_eq!(after_dispose.text(), "hello:intercept");
    assert_eq!(after_dispose.header("x-route-hook"), None);

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn resolve_request_id_borrows_precomputed_header_and_sanitizes_clean_vs_dirty() {
    let ctx = Context::new();
    let mut cfg = ServerConfig::new(0);
    cfg.request_id_header = Some("  X-Custom-Req-Id  ".to_owned());
    let server = Server::new_in_memory(&ctx, cfg).unwrap();

    assert_eq!(
        server.state.request_id_header.as_deref(),
        Some("x-custom-req-id")
    );

    // Clean header value (no CR/LF) trims and borrows precomputed header name.
    let mut clean_headers = crate::body::Headers::new();
    clean_headers.set("x-custom-req-id", "  req-clean-123  ");
    let (clean_id, header_name) = server.state.resolve_request_id(&clean_headers);
    assert_eq!(clean_id, "req-clean-123");
    assert_eq!(header_name, Some("x-custom-req-id"));
    assert!(std::ptr::eq(
        header_name.unwrap(),
        server.state.request_id_header.as_deref().unwrap()
    ));

    // Dirty header value with CR/LF strips \r and \n and trims identically.
    let mut dirty_headers = crate::body::Headers::new();
    dirty_headers.set("x-custom-req-id", " \rreq-\r\ndirty-456\n ");
    let (dirty_id, dirty_header) = server.state.resolve_request_id(&dirty_headers);
    assert_eq!(dirty_id, "req-dirty-456");
    assert_eq!(dirty_header, Some("x-custom-req-id"));

    // CR/LF-only or whitespace-only header falls back to a generated non-empty ID.
    let mut empty_dirty_headers = crate::body::Headers::new();
    empty_dirty_headers.set("x-custom-req-id", " \r\n\t ");
    let (fallback_id, _) = server.state.resolve_request_id(&empty_dirty_headers);
    assert!(!fallback_id.is_empty());
    assert!(!fallback_id.contains('\r') && !fallback_id.contains('\n'));

    // Whitespace-only configured request_id_header disables header propagation.
    let ctx2 = Context::new();
    let mut disabled_cfg = ServerConfig::new(0);
    disabled_cfg.request_id_header = Some("   ".to_owned());
    let server2 = Server::new_in_memory(&ctx2, disabled_cfg).unwrap();
    assert_eq!(server2.state.request_id_header, None);
    let (gen_id, disabled_header) = server2.state.resolve_request_id(&clean_headers);
    assert!(!gen_id.is_empty());
    assert_eq!(disabled_header, None);

    ctx.fiber().dispose().await.unwrap();
    ctx2.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn server_logger_has_request_logger_and_log_request_lazy_gating() {
    let error_only = ServerLogger::new(|_| {});
    assert!(!error_only.has_request_logger());

    let with_req = ServerLogger::new(|_| {}).with_request_logger(|_| {});
    assert!(with_req.has_request_logger());

    // 1. No logger registered: closure must NOT be invoked.
    let ctx = Context::new();
    let server = Server::new_in_memory(&ctx, ServerConfig::new(0)).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = Arc::clone(&calls);
    server.state.log_request_lazy(|| {
        calls_ref.fetch_add(1, Ordering::SeqCst);
        RequestLogEntry {
            req_id: "r1".to_owned(),
            method: "GET".to_owned(),
            path: "/ping".to_owned(),
            status: 200,
            latency: Duration::ZERO,
        }
    });
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // 2. Logger registered WITHOUT request callback: closure must NOT be invoked.
    let ctx2 = Context::new();
    ctx2.provide_named("std:logger", Arc::new(ServerLogger::new(|_| {})))
        .unwrap();
    let server2 = Server::new_in_memory(&ctx2, ServerConfig::new(0)).unwrap();
    let calls2 = Arc::new(AtomicUsize::new(0));
    let calls2_ref = Arc::clone(&calls2);
    server2.state.log_request_lazy(|| {
        calls2_ref.fetch_add(1, Ordering::SeqCst);
        RequestLogEntry {
            req_id: "r2".to_owned(),
            method: "GET".to_owned(),
            path: "/ping".to_owned(),
            status: 200,
            latency: Duration::ZERO,
        }
    });
    assert_eq!(calls2.load(Ordering::SeqCst), 0);

    // 3. Logger registered WITH request callback: closure invoked once with exact entry.
    let ctx3 = Context::new();
    let captured = Arc::new(Mutex::new(Vec::<RequestLogEntry>::new()));
    let captured_ref = Arc::clone(&captured);
    ctx3.provide_named(
        "std:logger",
        Arc::new(ServerLogger::new(|_| {}).with_request_logger(move |entry| {
            lock(&captured_ref).push(entry.clone());
        })),
    )
    .unwrap();
    let server3 = Server::new_in_memory(&ctx3, ServerConfig::new(0)).unwrap();
    let calls3 = Arc::new(AtomicUsize::new(0));
    let calls3_ref = Arc::clone(&calls3);
    server3.state.log_request_lazy(|| {
        calls3_ref.fetch_add(1, Ordering::SeqCst);
        RequestLogEntry {
            req_id: "r3".to_owned(),
            method: "POST".to_owned(),
            path: "/submit".to_owned(),
            status: 201,
            latency: Duration::from_millis(5),
        }
    });
    assert_eq!(calls3.load(Ordering::SeqCst), 1);
    {
        let entries = lock(&captured);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].req_id, "r3");
        assert_eq!(entries[0].method, "POST");
        assert_eq!(entries[0].path, "/submit");
        assert_eq!(entries[0].status, 201);
    }

    ctx.fiber().dispose().await.unwrap();
    ctx2.fiber().dispose().await.unwrap();
    ctx3.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn inject_lazy_logging_and_on_response_hooks_preserve_fields_and_early_returns() {
    let ctx = Context::new();
    let logged = Arc::new(Mutex::new(Vec::<RequestLogEntry>::new()));
    let logged_ref = Arc::clone(&logged);
    ctx.provide_named(
        "std:logger",
        Arc::new(ServerLogger::new(|_| {}).with_request_logger(move |entry| {
            lock(&logged_ref).push(entry.clone());
        })),
    )
    .unwrap();

    let mut cfg = ServerConfig::new(0);
    cfg.max_header_bytes = 64;
    let server = Server::new_in_memory(&ctx, cfg).unwrap();

    let hook_infos = Arc::new(Mutex::new(Vec::<ResponseHookInfo>::new()));
    let hook_infos_ref = Arc::clone(&hook_infos);
    let hooks = RouteHooks::new().on_response(move |info| {
        let ref_clone = Arc::clone(&hook_infos_ref);
        Box::pin(async move {
            lock(&ref_clone).push(info);
        })
    });
    server
        .register_http_with_hooks(
            &ctx,
            "GET",
            "/ping",
            Arc::new(|_req, _res, _next| {
                Box::pin(async move { Ok(Some(HttpResponseData::text(200, "pong"))) })
            }),
            RouteOptions::new(),
            hooks,
        )
        .unwrap();

    // Normal request with query string and clean x-request-id.
    let resp = server
        .inject(InjectRequest::get("/ping?foo=bar").header("x-request-id", "req-99"))
        .await;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.header("x-request-id").as_deref(), Some("req-99"));

    // 431 early return preserves request logging with sanitized ID and stripped query path.
    let resp_431 = server
        .inject(
            InjectRequest::get("/ping?too=big")
                .header("x-request-id", "req-431")
                .header("x-large", "a".repeat(128)),
        )
        .await;
    assert_eq!(resp_431.status(), 431);
    assert_eq!(resp_431.header("x-request-id").as_deref(), Some("req-431"));

    // 503 closing early return preserves request logging with stripped query path.
    server.state.closing.store(true, Ordering::SeqCst);
    let resp_503 = server
        .inject(InjectRequest::get("/ping?draining=1").header("x-request-id", "req-503"))
        .await;
    assert_eq!(resp_503.status(), 503);
    assert_eq!(resp_503.header("x-request-id").as_deref(), Some("req-503"));

    {
        let logs = lock(&logged);
        assert_eq!(logs.len(), 3);
        assert_eq!(logs[0].req_id, "req-99");
        assert_eq!(logs[0].method, "GET");
        assert_eq!(logs[0].path, "/ping");
        assert_eq!(logs[0].status, 200);

        assert_eq!(logs[1].req_id, "req-431");
        assert_eq!(logs[1].method, "GET");
        assert_eq!(logs[1].path, "/ping");
        assert_eq!(logs[1].status, 431);

        assert_eq!(logs[2].req_id, "req-503");
        assert_eq!(logs[2].method, "GET");
        assert_eq!(logs[2].path, "/ping");
        assert_eq!(logs[2].status, 503);
    }

    {
        let hooks_seen = lock(&hook_infos);
        assert_eq!(hooks_seen.len(), 1);
        assert_eq!(hooks_seen[0].req_id, "req-99");
        assert_eq!(hooks_seen[0].method, "GET");
        assert_eq!(hooks_seen[0].path, "/ping");
        assert_eq!(hooks_seen[0].status, 200);
    }

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn dispatch_multi_hop_middleware_and_iterative_head_fallback() {
    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();

    // Register 16 middleware hops + 1 terminal GET handler on /chain.
    for hop in 0..16u8 {
        let header_name = format!("x-hop-{hop}");
        server
            .all(
                &ctx,
                "/chain",
                Arc::new(move |_req, res, next| {
                    let header_name = header_name.clone();
                    Box::pin(async move {
                        res.set_header(header_name, "1");
                        next().await
                    })
                }),
                RouteOptions::new(),
            )
            .unwrap();
    }
    server
        .get(
            &ctx,
            "/chain",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.set_header("x-terminal", "yes");
                    Ok(Some(HttpResponseData::text(200, "chain-ok")))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    // Terminal route that calls next() when no downstream route candidate exists.
    server
        .get(
            &ctx,
            "/terminal-next",
            Arc::new(|_req, res, next| {
                Box::pin(async move {
                    let downstream = next().await?;
                    assert!(downstream.is_none());
                    res.text("after-terminal-next");
                    Ok(None)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    // GET through 16 middleware hops -> terminal handler.
    let get_resp = server.inject(InjectRequest::get("/chain")).await;
    assert_eq!(get_resp.status(), 200);
    assert_eq!(get_resp.text(), "chain-ok");
    assert_eq!(get_resp.header("x-terminal").as_deref(), Some("yes"));
    for hop in 0..16u8 {
        assert_eq!(
            get_resp.header(&format!("x-hop-{hop}")).as_deref(),
            Some("1"),
            "missing middleware hop {hop}"
        );
    }

    // HEAD through 16 ALL middleware hops -> iterative fallback to GET handler.
    let head_resp = server.inject(InjectRequest::head("/chain")).await;
    assert_eq!(head_resp.status(), 200);
    assert!(head_resp.body().is_empty());
    assert_eq!(head_resp.header("x-terminal").as_deref(), Some("yes"));
    assert_eq!(head_resp.header("content-length").as_deref(), Some("8"));
    for hop in 0..16u8 {
        assert_eq!(
            head_resp.header(&format!("x-hop-{hop}")).as_deref(),
            Some("1"),
            "missing middleware hop {hop} on HEAD"
        );
    }

    // Terminal route invoking next() succeeds cleanly via terminal_next.
    let term_resp = server.inject(InjectRequest::get("/terminal-next")).await;
    assert_eq!(term_resp.status(), 200);
    assert_eq!(term_resp.text(), "after-terminal-next");

    ctx.fiber().dispose().await.unwrap();
}
