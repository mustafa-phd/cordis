#![cfg(not(target_arch = "wasm32"))]

use std::io::Read;
use std::sync::{Arc, Mutex};

use cordis_core::{Context, EventOptions};
use cordis_server::{
    BodyLimit, CompressionConfig, CompressionEncoding, DEFAULT_BODY_LIMIT, HttpError,
    HttpResponseData, InjectRequest, POSTCARD_CONTENT_TYPE, RouteHooks, RouteOptions, Server,
    ServerConfig, ServerErrorEvent, ServerLogger,
};
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SamplePayload {
    id: u64,
    name: String,
}

#[tokio::test]
async fn inject_routes_params_middleware_hooks_and_postcard() {
    let ctx = Context::new();
    let logged_requests: Arc<Mutex<Vec<(String, String, u16)>>> = Arc::new(Mutex::new(Vec::new()));
    let logged_errors: Arc<Mutex<Vec<(u16, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let on_response_seen: Arc<Mutex<Vec<u16>>> = Arc::new(Mutex::new(Vec::new()));

    let req_log_ref = Arc::clone(&logged_requests);
    let err_log_ref = Arc::clone(&logged_errors);
    let logger = ServerLogger::new(|_| {})
        .with_request_logger(move |entry| {
            req_log_ref.lock().unwrap().push((
                entry.method.clone(),
                entry.path.clone(),
                entry.status,
            ));
        })
        .with_error_logger(move |entry| {
            err_log_ref
                .lock()
                .unwrap()
                .push((entry.status, entry.message.clone()));
        });
    ctx.provide_named("std:logger", Arc::new(logger)).unwrap();

    let server = Server::new_in_memory(&ctx, ServerConfig::default()).expect("in-memory server");

    // Top-level middleware adding a header on every response.
    server
        .use_middleware(&ctx, |_req, res, next| {
            Box::pin(async move {
                res.set_header("x-middleware", "yes");
                next().await?
            })
        })
        .unwrap();

    // Route with params + scoped lifecycle hooks.
    let hook_ref = Arc::clone(&on_response_seen);
    let hooks = RouteHooks::new()
        .on_send(|_req, res| {
            Box::pin(async move {
                res.set_header("x-on-send", "applied");
                Ok(())
            })
        })
        .on_response(move |info| {
            let ref_seen = Arc::clone(&hook_ref);
            Box::pin(async move {
                ref_seen.lock().unwrap().push(info.status);
            })
        });
    server
        .register_http_with_hooks(
            &ctx,
            "get",
            "/users/:id",
            Arc::new(|req, _res, _next| {
                Box::pin(async move {
                    let id = req.params().get("id").unwrap_or("missing");
                    let q = req
                        .query()
                        .iter()
                        .find(|(k, _)| k == "role")
                        .map(|(_, v)| v.as_str())
                        .unwrap_or("guest");
                    Ok(Some(HttpResponseData::text(200, format!("{id}:{q}"))))
                })
            }),
            RouteOptions::new(),
            hooks,
        )
        .unwrap();

    // Postcard round-trip route.
    server
        .post(
            &ctx,
            "/postcard",
            Arc::new(|req, _res, _next| {
                Box::pin(async move {
                    let raw = req.bytes().await?;
                    let mut payload: SamplePayload = cordis_core::decode_postcard(&raw)
                        .map_err(|e| HttpError::new(400, Some(e.to_string())))?;
                    payload.id += 1;
                    let encoded = cordis_core::encode_postcard(&payload).unwrap();
                    let mut resp = HttpResponseData::new(201, encoded);
                    resp.headers.set("content-type", POSTCARD_CONTENT_TYPE);
                    Ok(Some(resp))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    // Route that triggers a 500 error for ServerLogger + server/error verification.
    server
        .get(
            &ctx,
            "/boom",
            Arc::new(|_req, _res, _next| {
                Box::pin(async { Err(cordis_server::ServerError::internal("kaboom")) })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    // 1. GET with param + query + hooks + middleware
    let resp = server
        .inject(InjectRequest::get("/users/42?role=admin").header("x-request-id", "req-inject-1"))
        .await;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text(), "42:admin");
    assert_eq!(resp.header("x-middleware").as_deref(), Some("yes"));
    assert_eq!(resp.header("x-on-send").as_deref(), Some("applied"));
    assert_eq!(resp.header("x-request-id").as_deref(), Some("req-inject-1"));
    assert_eq!(*on_response_seen.lock().unwrap(), vec![200]);

    // 2. HEAD suppresses body while preserving Content-Length
    let head_resp = server.inject(InjectRequest::head("/users/42")).await;
    assert_eq!(head_resp.status(), 200);
    assert!(head_resp.body().is_empty());
    assert_eq!(
        head_resp.header("content-length").as_deref(),
        Some("8"), // "42:guest"
    );

    // 3. 405 Method Not Allowed with Allow header & OPTIONS 204
    let mna = server.inject(InjectRequest::delete("/users/42")).await;
    assert_eq!(mna.status(), 405);
    let allow = mna.header("allow").expect("Allow header on 405");
    assert!(
        allow.contains("GET") && allow.contains("HEAD"),
        "allow={allow}"
    );

    let opt = server.inject(InjectRequest::options("/users/42")).await;
    assert_eq!(opt.status(), 204);
    assert!(opt.header("allow").unwrap().contains("GET"));

    // 4. 404 Not Found
    let nf = server.inject(InjectRequest::get("/does-not-exist")).await;
    assert_eq!(nf.status(), 404);

    // 5. Postcard request + response
    let input = SamplePayload {
        id: 7,
        name: "cordis".to_owned(),
    };
    let pc_resp = server
        .inject(InjectRequest::post("/postcard").postcard(&input).unwrap())
        .await;
    assert_eq!(pc_resp.status(), 201);
    assert_eq!(
        pc_resp.header("content-type").as_deref(),
        Some(POSTCARD_CONTENT_TYPE)
    );
    let decoded: SamplePayload = pc_resp.postcard().expect("decode postcard response");
    assert_eq!(
        decoded,
        SamplePayload {
            id: 8,
            name: "cordis".to_owned()
        }
    );

    // 6. Error path triggers ServerLogger error callback
    let err_resp = server.inject(InjectRequest::get("/boom")).await;
    assert_eq!(err_resp.status(), 500);
    assert!(
        logged_errors
            .lock()
            .unwrap()
            .iter()
            .any(|(status, msg)| *status == 500 && msg.contains("kaboom"))
    );
    assert!(logged_requests.lock().unwrap().len() >= 6);

    // 7. Health probes work in-memory
    let healthz = server.inject(InjectRequest::get("/healthz")).await;
    assert_eq!(healthz.status(), 200);
    let readyz = server.inject(InjectRequest::get("/readyz")).await;
    assert_eq!(readyz.status(), 200);

    // 8. Closing state returns 503 + Connection: close for normal routes and /readyz
    server.close().await;
    let closing_resp = server.inject(InjectRequest::get("/users/42")).await;
    assert_eq!(closing_resp.status(), 503);
    assert_eq!(closing_resp.header("connection").as_deref(), Some("close"));
    let closing_readyz = server.inject(InjectRequest::get("/readyz")).await;
    assert_eq!(closing_readyz.status(), 503);

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn inject_applies_dynamic_gzip_compression_and_error_handler() {
    let ctx = Context::new();
    let cfg = ServerConfig {
        compression: CompressionConfig {
            enabled: true,
            threshold: 32,
            encodings: vec![CompressionEncoding::Gzip],
            mime_types: None,
        },
        ..ServerConfig::default()
    };
    let server = Server::new_in_memory(&ctx, cfg).expect("in-memory server");

    let large_text = "cordis-inject-compression-payload ".repeat(20);
    let expected = large_text.clone();
    server
        .get(
            &ctx,
            "/compress",
            Arc::new(move |_req, _res, _next| {
                let body = large_text.clone();
                Box::pin(async move { Ok(Some(HttpResponseData::text(200, body))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    server
        .set_error_handler(&ctx, |err, _req, res| {
            Box::pin(async move {
                res.apply(HttpResponseData::text(418, format!("handled:{err}")));
                Ok(())
            })
        })
        .unwrap();

    server
        .get(
            &ctx,
            "/fail",
            Arc::new(|_req, _res, _next| {
                Box::pin(async { Err(HttpError::new(400, Some("bad input")).into()) })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let comp_resp = server
        .inject(InjectRequest::get("/compress").header("accept-encoding", "gzip"))
        .await;
    assert_eq!(comp_resp.status(), 200);
    assert_eq!(
        comp_resp.header("content-encoding").as_deref(),
        Some("gzip")
    );
    let mut decoder = GzDecoder::new(comp_resp.body());
    let mut decompressed = String::new();
    decoder.read_to_string(&mut decompressed).unwrap();
    assert_eq!(decompressed, expected);

    let handled_resp = server.inject(InjectRequest::get("/fail")).await;
    assert_eq!(handled_resp.status(), 418);
    assert!(handled_resp.text().contains("bad input"));

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn inject_typed_route_params_extractors_and_invalid_params_response() {
    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "lowercase")]
    enum Format {
        Json,
        Text,
    }

    #[derive(Debug, Deserialize)]
    struct ReportParams {
        id: u64,
        format: Format,
        tag: String,
        verbose: Option<bool>,
    }

    let ctx = Context::new();
    let server = Server::new_in_memory(&ctx, ServerConfig::default()).expect("in-memory server");

    server
        .get(
            &ctx,
            "/reports/:id/:format/:tag{/:verbose}",
            Arc::new(|req, _res, _next| {
                Box::pin(async move {
                    let id = req.param_as::<u64>("id")?;
                    let parsed: ReportParams = req.params_as()?;
                    assert_eq!(id, parsed.id);
                    let body = format!(
                        "id={} fmt={:?} tag={} verbose={:?}",
                        parsed.id, parsed.format, parsed.tag, parsed.verbose
                    );
                    Ok(Some(HttpResponseData::text(200, body)))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    // Valid route with literal '+' and '%25' (decoded to '%') and omitted optional capture.
    let ok_resp = server
        .inject(InjectRequest::get("/reports/42/json/c++%2520100%25"))
        .await;
    assert_eq!(ok_resp.status(), 200);
    assert_eq!(ok_resp.text(), "id=42 fmt=Json tag=c++%20100% verbose=None");

    // Valid route with optional boolean capture present.
    let opt_resp = server
        .inject(InjectRequest::get("/reports/7/text/a+b/true"))
        .await;
    assert_eq!(opt_resp.status(), 200);
    assert_eq!(opt_resp.text(), "id=7 fmt=Text tag=a+b verbose=Some(true)");

    // Invalid numeric param returns 400 INVALID_PARAMS JSON error envelope.
    let bad_id = server
        .inject(InjectRequest::get("/reports/notanumber/json/tag"))
        .await;
    assert_eq!(bad_id.status(), 400);
    let bad_id_json: sonic_rs::Value = sonic_rs::from_slice(bad_id.body()).unwrap();
    assert_eq!(bad_id_json["status"], 400);
    assert_eq!(bad_id_json["message"], "Invalid route parameters");
    assert_eq!(bad_id_json["code"], "INVALID_PARAMS");

    // Invalid enum variant returns 400 INVALID_PARAMS.
    let bad_enum = server
        .inject(InjectRequest::get("/reports/42/xml/tag"))
        .await;
    assert_eq!(bad_enum.status(), 400);
    let bad_enum_json: sonic_rs::Value = sonic_rs::from_slice(bad_enum.body()).unwrap();
    assert_eq!(bad_enum_json["code"], "INVALID_PARAMS");

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn inject_request_extensions_propagate_across_middleware_hooks_handler_and_error() {
    // Non-Clone auth struct to verify Arc-backed storage without requiring Clone.
    struct AuthUser {
        user_id: String,
    }

    #[derive(Debug, PartialEq, Eq)]
    struct TraceTag(String);

    let ctx = Context::new();
    let server = Server::new_in_memory(&ctx, ServerConfig::default()).expect("in-memory server");

    // 1. HttpMiddleware inserts AuthUser before route matching.
    server
        .use_middleware(&ctx, |req, _res, next| {
            Box::pin(async move {
                let user = req
                    .header("x-user")
                    .unwrap_or_else(|| "anonymous".to_owned());
                req.insert_extension(AuthUser { user_id: user });
                next().await?
            })
        })
        .unwrap();

    let on_error_seen = Arc::new(Mutex::new(
        None::<(String, String, Option<String>, BodyLimit)>,
    ));
    let on_error_ref = Arc::clone(&on_error_seen);
    let route_limit = BodyLimit::Bytes(4096);

    // 2. Scoped PreHandlerHook reads AuthUser and inserts TraceTag;
    //    OnSendHook reads both via with_extension as well as req.param/params/body_limit;
    //    OnErrorHook reads both and matched route metadata when the handler fails.
    let hooks = RouteHooks::new()
        .pre_handler(|req, _res| {
            Box::pin(async move {
                let uid = req
                    .with_extension::<AuthUser, _, _>(|u| u.user_id.clone())
                    .unwrap_or_else(|| "missing".to_owned());
                req.insert_extension(TraceTag(format!("trace:{uid}")));
                Ok(None)
            })
        })
        .on_send(|req, res| {
            Box::pin(async move {
                if let Some(tag) = req.with_extension::<TraceTag, _, _>(|t| t.0.clone()) {
                    res.set_header("x-trace-tag", tag);
                }
                if let Some(auth) = req.extension::<AuthUser>() {
                    res.set_header("x-auth-user", auth.user_id.clone());
                }
                if let Some(mode) = req.param("mode") {
                    res.set_header("x-on-send-mode", mode);
                }
                res.set_header(
                    "x-on-send-params-mode",
                    req.params().get("mode").unwrap_or("missing"),
                );
                res.set_header("x-on-send-body-limit", format!("{:?}", req.body_limit()));
                Ok(())
            })
        })
        .on_error(move |_err, req, res| {
            let slot = Arc::clone(&on_error_ref);
            Box::pin(async move {
                let uid = req
                    .extension::<AuthUser>()
                    .map(|u| u.user_id.clone())
                    .unwrap_or_else(|| "missing".to_owned());
                let tag = req
                    .with_extension::<TraceTag, _, _>(|t| t.0.clone())
                    .unwrap_or_else(|| "missing".to_owned());
                let mode = req.param("mode").map(str::to_owned);
                assert_eq!(req.params().get("mode"), mode.as_deref());
                let limit = req.body_limit();
                *slot.lock().unwrap() = Some((uid.clone(), tag.clone(), mode.clone(), limit));
                res.apply(HttpResponseData::text(
                    403,
                    format!(
                        "error-hook:{uid}:{tag}:{}:{limit:?}",
                        mode.as_deref().unwrap_or("missing")
                    ),
                ));
                Ok(())
            })
        });

    server
        .register_http_with_hooks(
            &ctx,
            "get",
            "/secure/:mode",
            Arc::new(|req, _res, _next| {
                Box::pin(async move {
                    let mode = req.param("mode").unwrap_or("ok");
                    let auth = req.extension::<AuthUser>().expect("auth extension");
                    let trace = req
                        .with_extension::<TraceTag, _, _>(|t| t.0.clone())
                        .expect("trace extension");
                    if mode == "fail" {
                        return Err(HttpError::new(403, Some("denied")).into());
                    }
                    Ok(Some(HttpResponseData::text(
                        200,
                        format!("ok:{}:{trace}", auth.user_id),
                    )))
                })
            }),
            RouteOptions::new().with_body_limit(route_limit),
            hooks,
        )
        .unwrap();

    // Success path: HttpMiddleware -> PreHandlerHook -> Handler -> OnSendHook.
    let ok_resp = server
        .inject(InjectRequest::get("/secure/ok").header("x-user", "alice"))
        .await;
    assert_eq!(ok_resp.status(), 200);
    assert_eq!(ok_resp.text(), "ok:alice:trace:alice");
    assert_eq!(ok_resp.header("x-auth-user").as_deref(), Some("alice"));
    assert_eq!(
        ok_resp.header("x-trace-tag").as_deref(),
        Some("trace:alice")
    );
    assert_eq!(ok_resp.header("x-on-send-mode").as_deref(), Some("ok"));
    assert_eq!(
        ok_resp.header("x-on-send-params-mode").as_deref(),
        Some("ok")
    );
    assert_eq!(
        ok_resp.header("x-on-send-body-limit").as_deref(),
        Some("Bytes(4096)")
    );

    // Error path: HttpMiddleware -> PreHandlerHook -> Handler(Err) -> OnErrorHook.
    let err_resp = server
        .inject(InjectRequest::get("/secure/fail").header("x-user", "bob"))
        .await;
    assert_eq!(err_resp.status(), 403);
    assert_eq!(err_resp.text(), "error-hook:bob:trace:bob:fail:Bytes(4096)");
    assert_eq!(
        *on_error_seen.lock().unwrap(),
        Some((
            "bob".to_owned(),
            "trace:bob".to_owned(),
            Some("fail".to_owned()),
            route_limit,
        ))
    );

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn inject_matched_request_propagates_to_error_event_panic_fallback_timeout_and_404() {
    type Observed = (Option<String>, Option<String>, BodyLimit);

    let ctx = Context::new();
    let cfg = ServerConfig {
        request_timeout_ms: 80,
        ..ServerConfig::default()
    };
    let server = Server::new_in_memory(&ctx, cfg).expect("in-memory server");

    let error_event_seen: Arc<Mutex<Vec<Observed>>> = Arc::new(Mutex::new(Vec::new()));
    let error_event_ref = Arc::clone(&error_event_seen);
    ctx.events()
        .on_cascade_async::<ServerErrorEvent, _>(
            move |payload, next| {
                let slot = Arc::clone(&error_event_ref);
                Box::pin(async move {
                    let param = payload.req.param("id").map(str::to_owned);
                    let params_get = payload.req.params().get("id").map(str::to_owned);
                    let limit = payload.req.body_limit();
                    slot.lock().unwrap().push((param, params_get, limit));
                    next().await
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    type NotFoundObserved = (bool, Option<String>, BodyLimit);
    let not_found_seen: Arc<Mutex<Option<NotFoundObserved>>> = Arc::new(Mutex::new(None));
    let not_found_ref = Arc::clone(&not_found_seen);
    server
        .set_not_found_handler(&ctx, move |req, _res| {
            let slot = Arc::clone(&not_found_ref);
            Box::pin(async move {
                *slot.lock().unwrap() = Some((
                    req.params().named.is_empty(),
                    req.param("id").map(str::to_owned),
                    req.body_limit(),
                ));
                Ok(Some(HttpResponseData::text(404, "not-found")))
            })
        })
        .unwrap();

    // 1. Route whose handler returns Err and has no on_error hook -> ServerErrorEvent.
    let err_limit = BodyLimit::Bytes(2048);
    server
        .get(
            &ctx,
            "/items/:id/fail",
            Arc::new(|_req, _res, _next| {
                Box::pin(async { Err(HttpError::new(502, Some("upstream failed")).into()) })
            }),
            RouteOptions::new().with_body_limit(err_limit),
        )
        .unwrap();

    // 2. Route whose on_error hook panics -> state.handle_error fallback with matched request.
    let panic_limit = BodyLimit::Bytes(8192);
    let panic_on_error_seen: Arc<Mutex<Option<Observed>>> = Arc::new(Mutex::new(None));
    let panic_on_error_ref = Arc::clone(&panic_on_error_seen);
    let panic_hooks = RouteHooks::new().on_error(move |_err, req, _res| {
        let slot = Arc::clone(&panic_on_error_ref);
        Box::pin(async move {
            *slot.lock().unwrap() = Some((
                req.param("id").map(str::to_owned),
                req.params().get("id").map(str::to_owned),
                req.body_limit(),
            ));
            panic!("on_error boom");
        })
    });
    server
        .register_http_with_hooks(
            &ctx,
            "get",
            "/items/:id/panic-hook",
            Arc::new(|_req, _res, _next| {
                Box::pin(async { Err(HttpError::new(400, Some("trigger hook")).into()) })
            }),
            RouteOptions::new().with_body_limit(panic_limit),
            panic_hooks,
        )
        .unwrap();

    // 3. Route that times out -> pipeline.rs calls res.reset() + handle_request_error -> ServerErrorEvent.
    let timeout_limit = BodyLimit::Bytes(16384);
    server
        .get(
            &ctx,
            "/items/:id/slow",
            Arc::new(|_req, _res, _next| {
                Box::pin(async {
                    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                    Ok(Some(HttpResponseData::text(200, "too-late")))
                })
            }),
            RouteOptions::new().with_body_limit(timeout_limit),
        )
        .unwrap();

    // Verify ServerErrorEvent receives matched param, params, and per-route body_limit.
    let fail_resp = server.inject(InjectRequest::get("/items/42/fail")).await;
    assert_eq!(fail_resp.status(), 502);
    assert_eq!(
        *error_event_seen.lock().unwrap(),
        vec![(Some("42".to_owned()), Some("42".to_owned()), err_limit)]
    );

    // Verify on_error panic fallback returns 500 and observed matched request before panicking.
    let panic_resp = server
        .inject(InjectRequest::get("/items/77/panic-hook"))
        .await;
    assert_eq!(panic_resp.status(), 500);
    assert_eq!(
        *panic_on_error_seen.lock().unwrap(),
        Some((Some("77".to_owned()), Some("77".to_owned()), panic_limit))
    );

    // Verify request timeout preserves matched request across res.reset() into ServerErrorEvent.
    let timeout_resp = server.inject(InjectRequest::get("/items/99/slow")).await;
    assert_eq!(timeout_resp.status(), 504);
    assert_eq!(
        *error_event_seen.lock().unwrap(),
        vec![
            (Some("42".to_owned()), Some("42".to_owned()), err_limit),
            (Some("99".to_owned()), Some("99".to_owned()), timeout_limit),
        ]
    );

    // Verify unmatched 404 request falls back to original request with empty params and default body_limit.
    let nf_resp = server
        .inject(InjectRequest::get("/no-such-route/123"))
        .await;
    assert_eq!(nf_resp.status(), 404);
    assert_eq!(nf_resp.text(), "not-found");
    assert_eq!(
        *not_found_seen.lock().unwrap(),
        Some((true, None, BodyLimit::Bytes(DEFAULT_BODY_LIMIT)))
    );

    ctx.fiber().dispose().await.unwrap();
}
