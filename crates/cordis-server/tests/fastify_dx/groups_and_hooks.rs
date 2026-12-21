use super::harness::*;

#[tokio::test]
async fn route_group_nested_lifecycle_order_short_circuit_and_disposal() {
    let ctx = Context::new();
    let mut cfg = ServerConfig::new(0);
    cfg.compression = CompressionConfig {
        enabled: true,
        threshold: 32,
        ..CompressionConfig::default()
    };
    let server = Server::start(&ctx, cfg).await.expect("start server");
    let port = server.port();

    let trace: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    // Global server/request, server/route-check, server/route-request listeners to verify order
    let t_req = Arc::clone(&trace);
    ctx.events()
        .on_cascade_async::<ServerRequestEvent, _>(
            move |_payload, next| {
                let t = Arc::clone(&t_req);
                Box::pin(async move {
                    t.lock().unwrap().push("server/request".to_owned());
                    next().await
                })
            },
            EventOptions::prepend(),
        )
        .unwrap();

    let t_chk = Arc::clone(&trace);
    ctx.events()
        .on::<ServerRouteCheckEvent, _>(
            move |_payload| {
                t_chk.lock().unwrap().push("server/route-check".to_owned());
                Ok(None)
            },
            EventOptions::default(),
        )
        .unwrap();

    let t_rr = Arc::clone(&trace);
    ctx.events()
        .on_cascade_async::<ServerRouteRequestEvent, _>(
            move |_payload, next| {
                let t = Arc::clone(&t_rr);
                Box::pin(async move {
                    t.lock().unwrap().push("server/route-request".to_owned());
                    next().await
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    let response_seen = Arc::new(Mutex::new(None::<(u16, String)>));
    let route_slot = Arc::new(Mutex::new(None::<Arc<cordis_server::HttpRoute>>));

    let srv_for_plugin = server.clone();
    let trace_for_plugin = Arc::clone(&trace);
    let resp_seen_plugin = Arc::clone(&response_seen);
    let route_slot_plugin = Arc::clone(&route_slot);

    let child_fiber = ctx
        .use_component(Component::new(move |sub_ctx| {
            let child_ctx = sub_ctx.intercept::<Server>(ServerIntercept::with_path("/scoped"));
            let t1 = Arc::clone(&trace_for_plugin);
            let t2 = Arc::clone(&trace_for_plugin);
            let t3 = Arc::clone(&trace_for_plugin);
            let t4 = Arc::clone(&trace_for_plugin);
            let t_handler = Arc::clone(&trace_for_plugin);
            let seen_hook = Arc::clone(&resp_seen_plugin);

            let api = srv_for_plugin
                .group(&child_ctx, "/api")
                .with_options(RouteOptions::new().with_meta("group", "api"))
                .pre_handler(move |req, _res| {
                    let t = Arc::clone(&t1);
                    Box::pin(async move {
                        t.lock().unwrap().push("pre_handler:outer".to_owned());
                        if req.header("x-block").as_deref() == Some("1") {
                            return Ok(Some(HttpResponseData::text(401, "blocked by outer")));
                        }
                        Ok(None)
                    })
                })
                .on_send(move |_req, res| {
                    let t = Arc::clone(&t2);
                    Box::pin(async move {
                        t.lock().unwrap().push("on_send:outer".to_owned());
                        res.set_header("x-on-send", "ran");
                        Ok(())
                    })
                })
                .on_response(move |info| {
                    let t = Arc::clone(&t3);
                    let seen = Arc::clone(&seen_hook);
                    Box::pin(async move {
                        t.lock().unwrap().push("on_response:outer".to_owned());
                        *seen.lock().unwrap() = Some((info.status, info.path));
                    })
                });

            let v1 = api
                .group("/v1")
                .with_options(RouteOptions::new().with_meta("version", "v1"))
                .pre_handler(move |_req, _res| {
                    let t = Arc::clone(&t4);
                    Box::pin(async move {
                        t.lock().unwrap().push("pre_handler:inner".to_owned());
                        Ok(None)
                    })
                });

            let route = v1
                .get(
                    "/hello",
                    Arc::new(move |_req, res, _next| {
                        let t = Arc::clone(&t_handler);
                        Box::pin(async move {
                            t.lock().unwrap().push("handler".to_owned());
                            // Long body so compression runs AFTER on_send
                            res.text("hello from nested group ".repeat(8));
                            Ok(None)
                        })
                    }),
                    RouteOptions::new().with_meta("leaf", true),
                )
                .map_err(|e| CoreError::custom(e.to_string()))?;
            *route_slot_plugin.lock().unwrap() = Some(route);

            // WASM route forwarding inside group
            let wasm_handler = wrap_wasm_handler(|req| {
                Ok(HttpResponseEnvelope {
                    status: 200,
                    status_text: String::new(),
                    headers: vec![("content-type".to_owned(), "text/plain".to_owned())],
                    body: format!("wasm:{}", req.path).into_bytes(),
                })
            });
            v1.register_wasm_route("get", "/wasm", wasm_handler, RouteOptions::new())
                .map_err(|e| CoreError::custom(e.to_string()))?;

            Ok(EffectOutput::None)
        }))
        .unwrap();
    ctx.flush().await;

    let route = route_slot.lock().unwrap().clone().expect("route created");

    // Verify RouteDescriptor remains postcard-serializable and merged options/intercept
    let desc_bytes = route.descriptor().to_postcard().expect("postcard encode");
    assert_eq!(
        cordis_server::RouteDescriptor::from_postcard(&desc_bytes).unwrap(),
        *route.descriptor()
    );
    assert_eq!(
        route.options().metadata.get("group"),
        Some(&cordis_server::RouteOptionValue::String("api".to_owned()))
    );
    assert_eq!(
        route.options().metadata.get("version"),
        Some(&cordis_server::RouteOptionValue::String("v1".to_owned()))
    );
    assert_eq!(
        route.options().metadata.get("leaf"),
        Some(&cordis_server::RouteOptionValue::Bool(true))
    );

    // Normal request: verify exact lifecycle order + compression after on_send
    let r = http_request(
        port,
        "GET",
        "/scoped/api/v1/hello",
        &[("Accept-Encoding", "gzip")],
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.header("x-on-send").as_deref(), Some("ran"));
    assert_eq!(r.header("content-encoding").as_deref(), Some("gzip"));
    assert_eq!(
        *trace.lock().unwrap(),
        vec![
            "server/request",
            "server/route-check",
            "pre_handler:outer",
            "pre_handler:inner",
            "server/route-request",
            "handler",
            "on_send:outer",
            "on_response:outer",
        ]
    );
    assert_eq!(
        *response_seen.lock().unwrap(),
        Some((200, "/scoped/api/v1/hello".to_owned()))
    );

    // Short-circuit in outer pre_handler skips inner pre_handler & handler
    trace.lock().unwrap().clear();
    let r_block = http_request(
        port,
        "GET",
        "/scoped/api/v1/hello",
        &[("X-Block", "1")],
        None,
    )
    .await;
    assert_eq!(r_block.status, 401);
    assert_eq!(r_block.text(), "blocked by outer");
    assert_eq!(r_block.header("x-on-send").as_deref(), Some("ran"));
    assert_eq!(
        *trace.lock().unwrap(),
        vec![
            "server/request",
            "server/route-check",
            "pre_handler:outer",
            "on_send:outer",
            "on_response:outer",
        ]
    );

    let r_wasm = http_request(port, "GET", "/scoped/api/v1/wasm", &[], None).await;
    assert_eq!(r_wasm.status, 200);
    assert_eq!(r_wasm.text(), "wasm:/scoped/api/v1/wasm");

    // Disposing child fiber automatically disposes all group routes without closing server!
    child_fiber.dispose().await.unwrap();
    let r_after = http_request(port, "GET", "/scoped/api/v1/hello", &[], None).await;
    assert_eq!(r_after.status, 404);
    let r_wasm_after = http_request(port, "GET", "/scoped/api/v1/wasm", &[], None).await;
    assert_eq!(r_wasm_after.status, 404);

    server.close().await;
}

#[tokio::test]
async fn scoped_on_error_hook_and_fallback_to_server_error_event() {
    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0))
        .await
        .expect("start server");
    let port = server.port();

    let global_err_seen = Arc::new(AtomicBool::new(false));
    let global_flag = Arc::clone(&global_err_seen);
    ctx.events()
        .on_cascade_async::<ServerErrorEvent, _>(
            move |_payload, next| {
                let flag = Arc::clone(&global_flag);
                Box::pin(async move {
                    flag.store(true, Ordering::SeqCst);
                    next().await
                })
            },
            EventOptions::prepend(),
        )
        .unwrap();

    let grp = server.group(&ctx, "/err").on_error(|err, _req, res| {
        Box::pin(async move {
            if let ServerError::Http(ref http_err) = err
                && http_err.status == 409
            {
                res.set_status(409).text("handled by group on_error");
                return Ok(());
            }
            // Unclaimed -> falls back to ServerErrorEvent
            Ok(())
        })
    });

    grp.get(
        "/conflict",
        Arc::new(|_req, _res, _next| {
            Box::pin(async { Err(HttpError::new(409, Some("conflict")).into()) })
        }),
        RouteOptions::new(),
    )
    .unwrap();
    grp.get(
        "/boom",
        Arc::new(|_req, _res, _next| Box::pin(async { Err(ServerError::internal("boom")) })),
        RouteOptions::new(),
    )
    .unwrap();

    // Handled by scoped on_error -> ServerErrorEvent NOT called
    let r1 = http_request(port, "GET", "/err/conflict", &[], None).await;
    assert_eq!(r1.status, 409);
    assert_eq!(r1.text(), "handled by group on_error");
    assert!(!global_err_seen.load(Ordering::SeqCst));

    // Unclaimed by scoped on_error -> falls back to ServerErrorEvent + default 500
    let r2 = http_request(port, "GET", "/err/boom", &[], None).await;
    assert_eq!(r2.status, 500);
    assert!(global_err_seen.load(Ordering::SeqCst));

    // Per-route hooks via register_http_with_hooks
    let hook_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hook_hits);
    server
        .register_http_with_hooks(
            &ctx,
            "get",
            "/per-route",
            ok_text("per-route-ok"),
            RouteOptions::new(),
            RouteHooks::new().on_send(move |_req, res| {
                let hits = Arc::clone(&hits_clone);
                Box::pin(async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    res.set_header("x-per-route", "yes");
                    Ok(())
                })
            }),
        )
        .unwrap();

    let r3 = http_request(port, "GET", "/per-route", &[], None).await;
    assert_eq!(r3.status, 200);
    assert_eq!(r3.header("x-per-route").as_deref(), Some("yes"));
    assert_eq!(hook_hits.load(Ordering::SeqCst), 1);

    server.close().await;
}

// ============================================================================
// 3. Route Schema Validation/Coercion, Body Caching & OpenAPI 3.1 Generation
// ============================================================================
