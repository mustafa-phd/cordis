#![cfg(not(target_arch = "wasm32"))]

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use cordis_core::Context;
use cordis_server::wasm::{WasmHttpHandler, build_request_envelope, response_from_envelope};
use cordis_server::{
    HttpError, HttpRequestEnvelope, HttpResponseEnvelope, InjectRequest, RouteOptions, Server,
    ServerConfig,
};

#[tokio::test]
async fn typed_wasm_route_round_trips_envelope_params_query_headers_and_body() {
    let ctx = Context::new();
    let server = Server::new_in_memory(&ctx, ServerConfig::default()).expect("in-memory server");

    let handler: WasmHttpHandler = Arc::new(|envelope: HttpRequestEnvelope| {
        Box::pin(async move {
            let id = envelope
                .params
                .get("id")
                .map(String::as_str)
                .unwrap_or("missing");
            let tag = envelope
                .query
                .iter()
                .find(|(k, _)| k == "tag")
                .map(|(_, v)| v.as_str())
                .unwrap_or("none");
            let trace = envelope
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("x-trace"))
                .map(|(_, v)| v.as_str())
                .unwrap_or("absent");

            let body = format!(
                "{} {} id={id} tag={tag} trace={trace} body={}",
                envelope.method,
                envelope.path,
                String::from_utf8_lossy(&envelope.body),
            );
            Ok(HttpResponseEnvelope {
                status: 201,
                status_text: "Created".to_owned(),
                headers: vec![
                    ("x-typed-route".to_owned(), "direct".to_owned()),
                    (
                        "content-type".to_owned(),
                        "text/plain; charset=utf-8".to_owned(),
                    ),
                ],
                body: body.into_bytes(),
            })
        })
    });

    let _guard = server
        .register_typed_wasm_route(&ctx, "POST", "/items/:id", handler, RouteOptions::new())
        .expect("register typed wasm route");

    let response = server
        .inject(
            InjectRequest::post("/items/42?tag=fast")
                .header("x-trace", "req-99")
                .body(b"typed-payload".to_vec()),
        )
        .await;

    assert_eq!(response.status(), 201);
    assert_eq!(
        response.headers().get("x-typed-route").as_deref(),
        Some("direct")
    );
    assert_eq!(
        std::str::from_utf8(response.body()).unwrap(),
        "POST /items/42 id=42 tag=fast trace=req-99 body=typed-payload"
    );
}

#[tokio::test]
async fn typed_wasm_route_propagates_errors_and_respects_guard_disposal() {
    let ctx = Context::new();
    let server = Server::new_in_memory(&ctx, ServerConfig::default()).expect("in-memory server");

    let err_handler: WasmHttpHandler = Arc::new(|_envelope: HttpRequestEnvelope| {
        Box::pin(
            async move { Err(HttpError::new(502, Some("typed plugin failed".to_owned())).into()) },
        )
    });

    let _err_guard = server
        .register_typed_wasm_route(&ctx, "GET", "/fail", err_handler, RouteOptions::new())
        .expect("register failing typed route");

    let err_resp = server.inject(InjectRequest::get("/fail")).await;
    assert_eq!(err_resp.status(), 502);

    let ok_handler: WasmHttpHandler = Arc::new(|_envelope: HttpRequestEnvelope| {
        Box::pin(async move {
            Ok(HttpResponseEnvelope {
                status: 200,
                status_text: "OK".to_owned(),
                headers: Vec::new(),
                body: b"alive".to_vec(),
            })
        })
    });

    let guard = server
        .register_typed_wasm_route(&ctx, "GET", "/ephemeral", ok_handler, RouteOptions::new())
        .expect("register ephemeral typed route");

    let live_resp = server.inject(InjectRequest::get("/ephemeral")).await;
    assert_eq!(live_resp.status(), 200);
    assert_eq!(live_resp.body(), b"alive");

    guard.dispose();

    let gone_resp = server.inject(InjectRequest::get("/ephemeral")).await;
    assert_eq!(gone_resp.status(), 404);
}

#[tokio::test]
async fn typed_wasm_route_coexists_with_legacy_postcard_wasm_route() {
    let ctx = Context::new();
    let server = Server::new_in_memory(&ctx, ServerConfig::default()).expect("in-memory server");

    let legacy_calls = Arc::new(AtomicUsize::new(0));
    let typed_calls = Arc::new(AtomicUsize::new(0));

    let legacy_calls_ref = Arc::clone(&legacy_calls);
    let _legacy_guard = server
        .register_wasm_route(
            &ctx,
            "GET",
            "/legacy/:name",
            Arc::new(move |payload: Vec<u8>| {
                let calls = Arc::clone(&legacy_calls_ref);
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    let req: HttpRequestEnvelope = cordis_core::decode_postcard(&payload)
                        .map_err(|e| HttpError::new(400, Some(e.to_string())))?;
                    let name = req
                        .params
                        .get("name")
                        .map(String::as_str)
                        .unwrap_or("unknown");
                    let resp = HttpResponseEnvelope {
                        status: 200,
                        status_text: "OK".to_owned(),
                        headers: vec![("x-mode".to_owned(), "legacy".to_owned())],
                        body: format!("hello:{name}").into_bytes(),
                    };
                    cordis_core::encode_postcard(&resp)
                        .map_err(|e| HttpError::new(500, Some(e.to_string())).into())
                })
            }),
            RouteOptions::new(),
        )
        .expect("register legacy wasm route");

    let typed_calls_ref = Arc::clone(&typed_calls);
    let _typed_guard = server
        .register_typed_wasm_route(
            &ctx,
            "GET",
            "/typed/:name",
            Arc::new(move |req: HttpRequestEnvelope| {
                let calls = Arc::clone(&typed_calls_ref);
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    let name = req
                        .params
                        .get("name")
                        .map(String::as_str)
                        .unwrap_or("unknown");
                    Ok(HttpResponseEnvelope {
                        status: 200,
                        status_text: "OK".to_owned(),
                        headers: vec![("x-mode".to_owned(), "typed".to_owned())],
                        body: format!("hello:{name}").into_bytes(),
                    })
                })
            }),
            RouteOptions::new(),
        )
        .expect("register typed wasm route");

    let legacy_resp = server.inject(InjectRequest::get("/legacy/cordis")).await;
    assert_eq!(legacy_resp.status(), 200);
    assert_eq!(
        legacy_resp.headers().get("x-mode").as_deref(),
        Some("legacy")
    );
    assert_eq!(legacy_resp.body(), b"hello:cordis");
    assert_eq!(legacy_calls.load(Ordering::SeqCst), 1);

    let typed_resp = server.inject(InjectRequest::get("/typed/cordis")).await;
    assert_eq!(typed_resp.status(), 200);
    assert_eq!(typed_resp.headers().get("x-mode").as_deref(), Some("typed"));
    assert_eq!(typed_resp.body(), b"hello:cordis");
    assert_eq!(typed_calls.load(Ordering::SeqCst), 1);

    let _helper_guard = server
        .post(
            &ctx,
            "/helper-check/:key",
            Arc::new(|req, _res, _next| {
                Box::pin(async move {
                    let env = build_request_envelope(&req).await?;
                    let key = env.params.get("key").cloned().unwrap_or_default();
                    let resp_env = HttpResponseEnvelope {
                        status: 202,
                        status_text: "Accepted".to_owned(),
                        headers: vec![("x-helper".to_owned(), key)],
                        body: env.body,
                    };
                    Ok(Some(response_from_envelope(resp_env)))
                })
            }),
            RouteOptions::new(),
        )
        .expect("register helper-check route");

    let helper_resp = server
        .inject(InjectRequest::post("/helper-check/ok").body(b"queued".to_vec()))
        .await;
    assert_eq!(helper_resp.status(), 202);
    assert_eq!(helper_resp.headers().get("x-helper").as_deref(), Some("ok"));
    assert_eq!(helper_resp.body(), b"queued");
}
