#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use cordis_core::Context;
use cordis_server::cookie::{CookieOptions, CookieSigner, SameSite, format_set_cookie};
use cordis_server::http::{format_http_date, is_fresh};
use cordis_server::sse::SseEvent;
use cordis_server::{
    BodyLimit, CompressionConfig, ErrorFormat, Headers, HttpError, HttpRequestEnvelope,
    HttpResponseData, HttpResponseEnvelope, InjectRequest, MultipartLimits, OpenApiInfo,
    POSTCARD_CONTENT_TYPE, RouteOptions, RoutePatternDescriptor, RouteSchema, SchemaType, Server,
    ServerConfig, ServerError, ServerErrorEvent, ServerIntercept, ServerRequestEvent,
};
use futures_util::stream;

#[tokio::test]
async fn routing_params_wildcards_chaining_and_disposal() {
    let ctx = Context::new();
    let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();

    // Middleware chaining via next()
    server
        .get(
            &ctx,
            "/users/:id",
            Arc::new(|_req, res, next| {
                Box::pin(async move {
                    res.set_header("x-mw", "passed");
                    next().await
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let route = server
        .get(
            &ctx,
            "/users/:id",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    let id = req.params().get("id").unwrap_or_default().to_owned();
                    assert!(req.params().get("missing").is_none());
                    let q = req
                        .query()
                        .iter()
                        .find(|(k, _)| k == "tab")
                        .map(|(_, v)| v.as_str())
                        .unwrap_or("none");
                    res.text(format!("user={id};tab={q}"));
                    Ok(None)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/files/*rest",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    let rest = req.params().get("rest").unwrap_or_default().to_owned();
                    assert!(req.params().get("other").is_none());
                    res.text(rest);
                    Ok(None)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let r = server
        .inject(InjectRequest::new("GET", "/users/a%20b?tab=profile"))
        .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.headers().get("x-mw").as_deref(), Some("passed"));
    assert_eq!(String::from_utf8_lossy(&r.body), "user=a b;tab=profile");

    // HEAD falls back to GET and strips body
    let head = server.inject(InjectRequest::new("HEAD", "/users/42")).await;
    assert_eq!(head.status, 200);
    assert!(head.body.is_empty());

    // Wildcard match
    let wc = server
        .inject(InjectRequest::new("GET", "/files/docs/a/b.txt"))
        .await;
    assert_eq!(wc.status, 200);
    assert_eq!(String::from_utf8_lossy(&wc.body), "docs/a/b.txt");

    // 404 on unknown route
    let nf = server.inject(InjectRequest::new("GET", "/missing")).await;
    assert_eq!(nf.status, 404);

    // Explicit disposal removes handler
    route.dispose();
    let after = server.inject(InjectRequest::new("GET", "/users/1")).await;
    assert_eq!(after.status, 404);

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn extractors_json_form_multipart_cookies_and_body_limits() {
    let ctx = Context::new();
    let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();

    server
        .post(
            &ctx,
            "/json",
            Arc::new(|req, res, _| {
                Box::pin(async move {
                    let v: serde_json::Value = req.json().await?;
                    res.json(&serde_json::json!({ "echo": v }))?;
                    Ok(None)
                })
            }),
            RouteOptions::new().with_body_limit(BodyLimit::Bytes(64)),
        )
        .unwrap();

    server
        .post(
            &ctx,
            "/form",
            Arc::new(|req, res, _| {
                Box::pin(async move {
                    let pairs = req.form().await?;
                    res.json(&pairs)?;
                    Ok(None)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    server
        .post(
            &ctx,
            "/upload",
            Arc::new(|req, res, _| {
                Box::pin(async move {
                    let form = req.multipart(MultipartLimits::default()).await?;
                    res.json(&serde_json::json!({
                        "fields": form.fields,
                        "files": form.files.iter().map(|(k, f)| (k, &f.filename, f.bytes.len())).collect::<Vec<_>>()
                    }))?;
                    Ok(None)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    // Valid JSON
    let ok = server
        .inject(
            InjectRequest::new("POST", "/json")
                .header("content-type", "application/json")
                .body(br#"{"a":1}"#.to_vec()),
        )
        .await;
    assert_eq!(ok.status, 200);
    assert!(String::from_utf8_lossy(&ok.body).contains(r#""a":1"#));

    // Invalid JSON -> 400
    let bad = server
        .inject(InjectRequest::new("POST", "/json").body(b"{bad".to_vec()))
        .await;
    assert_eq!(bad.status, 400);

    // Per-route body limit -> 413
    let big = server
        .inject(InjectRequest::new("POST", "/json").body(vec![b'x'; 128]))
        .await;
    assert_eq!(big.status, 413);

    // URL-encoded form
    let form = server
        .inject(
            InjectRequest::new("POST", "/form")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(b"name=alice&role=admin".to_vec()),
        )
        .await;
    assert_eq!(form.status, 200);
    assert!(String::from_utf8_lossy(&form.body).contains("alice"));

    // Wrong content-type -> 415
    let wrong_ct = server
        .inject(
            InjectRequest::new("POST", "/form")
                .header("content-type", "text/plain")
                .body(b"a=1".to_vec()),
        )
        .await;
    assert_eq!(wrong_ct.status, 415);

    // Multipart upload
    let mp_body = concat!(
        "--BOUND\r\n",
        "Content-Disposition: form-data; name=\"title\"\r\n\r\n",
        "hello\r\n",
        "--BOUND\r\n",
        "Content-Disposition: form-data; name=\"doc\"; filename=\"a.txt\"\r\n",
        "Content-Type: text/plain\r\n\r\n",
        "file-bytes\r\n",
        "--BOUND--\r\n"
    );
    let mp = server
        .inject(
            InjectRequest::new("POST", "/upload")
                .header("content-type", "multipart/form-data; boundary=BOUND")
                .body(mp_body.as_bytes().to_vec()),
        )
        .await;
    assert_eq!(mp.status, 200);
    let mp_text = String::from_utf8_lossy(&mp.body);
    assert!(mp_text.contains("hello") && mp_text.contains("a.txt") && mp_text.contains("10"));

    // Signed cookies & Set-Cookie validation
    let signer = CookieSigner::new(&[b"super-secret-key"]).unwrap();
    let signed = signer.sign("sid-123");
    assert_eq!(signer.unsign(&signed), Some("sid-123"));
    assert_eq!(signer.unsign(&format!("{signed}x")), None);

    let set_hdr = format_set_cookie("sid", &signed, &CookieOptions::new()).unwrap();
    assert!(set_hdr.contains("HttpOnly") && set_hdr.contains("SameSite=Lax"));
    assert!(
        format_set_cookie(
            "sid",
            "val",
            &CookieOptions {
                same_site: Some(SameSite::None),
                secure: false,
                ..CookieOptions::default()
            }
        )
        .is_err()
    );

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn compression_sse_etag_security_headers_and_error_formats() {
    let ctx = Context::new();
    let cfg = ServerConfig {
        error_format: ErrorFormat::ProblemDetails,
        compression: CompressionConfig {
            enabled: true,
            threshold: 32,
            ..CompressionConfig::default()
        },
        ..ServerConfig::default()
    };
    let server = Server::new_in_memory(&ctx, cfg).unwrap();

    server
        .get(
            &ctx,
            "/compress",
            Arc::new(|_, res, _| {
                Box::pin(async move {
                    res.set_header("etag", "\"abc\"")
                        .text("compressible-payload-".repeat(20));
                    Ok(None)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/events",
            Arc::new(|_, res, _| {
                Box::pin(async move {
                    let ev1 = SseEvent::new().event("ping")?.id("1")?.data("line1\nline2");
                    res.sse(stream::iter(vec![Ok::<_, ServerError>(ev1)]));
                    Ok(None)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/panic",
            Arc::new(|_, _, _| {
                Box::pin(async move {
                    panic!("boom");
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    // Dynamic gzip compression + ETag weakening + Vary + security headers + request id
    let gz = server
        .inject(InjectRequest::new("GET", "/compress").header("accept-encoding", "gzip"))
        .await;
    assert_eq!(gz.status, 200);
    assert_eq!(
        gz.headers().get("content-encoding").as_deref(),
        Some("gzip")
    );
    assert_eq!(gz.headers().get("etag").as_deref(), Some("W/\"abc\""));
    assert!(
        gz.headers()
            .get("vary")
            .unwrap_or_default()
            .contains("Accept-Encoding")
    );
    assert_eq!(
        gz.headers().get("x-content-type-options").as_deref(),
        Some("nosniff")
    );
    assert!(gz.headers().has("x-request-id"));

    // SSE stream (must not be compressed)
    let sse = server
        .inject(InjectRequest::new("GET", "/events").header("accept-encoding", "gzip"))
        .await;
    assert_eq!(sse.status, 200);
    assert!(sse.headers().get("content-encoding").is_none());
    assert_eq!(
        String::from_utf8_lossy(&sse.body),
        "event: ping\nid: 1\ndata: line1\ndata: line2\n\n"
    );
    assert!(SseEvent::new().event("bad\nname").is_err());

    // Panic isolation + RFC 9457 ProblemDetails
    let pan = server.inject(InjectRequest::new("GET", "/panic")).await;
    assert_eq!(pan.status, 500);
    assert_eq!(
        pan.headers().get("content-type").as_deref(),
        Some("application/problem+json")
    );
    let pan_body = String::from_utf8_lossy(&pan.body);
    assert!(pan_body.contains("panicked") && pan_body.contains("boom"));

    // Conditional freshness helper
    let mut hdrs = Headers::new();
    hdrs.set("if-none-match", "W/\"abc\"");
    assert!(is_fresh(&hdrs, Some("\"abc\""), None));
    assert!(format_http_date(0).as_deref() == Some("Thu, 01 Jan 1970 00:00:00 GMT"));

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn openapi_schema_validation_health_and_wasm_routes() {
    let ctx = Context::new();
    let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();

    let mut props = BTreeMap::new();
    props.insert(
        "name".to_owned(),
        SchemaType::String {
            min_length: Some(2),
            max_length: Some(20),
            enum_values: None,
        },
    );
    let schema = RouteSchema {
        summary: Some("Create item".into()),
        tags: vec!["items".into()],
        body: Some(SchemaType::Object {
            properties: props,
            required: vec!["name".into()],
            additional_properties: false,
        }),
        ..RouteSchema::default()
    };

    server
        .post(
            &ctx,
            "/items/:id",
            Arc::new(|req, res, _| {
                Box::pin(async move {
                    let parsed: serde_json::Value = req.json().await?;
                    res.status(201)
                        .text(format!("created:{}", parsed["name"].as_str().unwrap_or("")));
                    Ok(None)
                })
            }),
            RouteOptions {
                schema: Some(schema),
                ..RouteOptions::new()
            },
        )
        .unwrap();

    // Schema validation passes and handler can read the validated body via req.json()
    let ok = server
        .inject(InjectRequest::new("POST", "/items/1").body(br#"{"name":"widget"}"#.to_vec()))
        .await;
    assert_eq!(ok.status, 201);
    assert_eq!(ok.text(), "created:widget");

    // Schema validation rejects missing/short/extra fields
    let bad = server
        .inject(InjectRequest::new("POST", "/items/1").body(br#"{"name":"a","extra":1}"#.to_vec()))
        .await;
    assert_eq!(bad.status, 400);
    assert!(String::from_utf8_lossy(&bad.body).contains("VALIDATION_ERROR"));

    // OpenAPI 3.1 document generation
    let doc_bytes = server
        .openapi_document_bytes(&OpenApiInfo {
            title: "Test API".into(),
            version: "1.0.0".into(),
        })
        .unwrap();
    let doc: serde_json::Value = serde_json::from_slice(&doc_bytes).unwrap();
    assert_eq!(doc["openapi"], "3.1.0");
    assert_eq!(
        doc["paths"]["/items/{id}"]["post"]["summary"],
        "Create item"
    );

    // Health probes (JSON & postcard negotiation)
    let live = server.inject(InjectRequest::new("GET", "/healthz")).await;
    assert_eq!(live.status, 200);
    let ind_id = server
        .register_health_indicator(
            &ctx,
            "db",
            Arc::new(|| Box::pin(async { Err("down".into()) })),
        )
        .unwrap();
    assert!(ind_id > 0);
    let ready = server
        .inject(InjectRequest::new("GET", "/readyz").header("accept", POSTCARD_CONTENT_TYPE))
        .await;
    assert_eq!(ready.status, 503);
    assert_eq!(
        ready.headers().get("content-type").as_deref(),
        Some(POSTCARD_CONTENT_TYPE)
    );

    // Typed & binary postcard WASM routes
    server
        .register_typed_wasm_route(
            &ctx,
            "GET",
            "/wasm-typed/:id",
            Arc::new(|env: HttpRequestEnvelope| {
                Box::pin(async move {
                    Ok(HttpResponseEnvelope {
                        status: 200,
                        status_text: "OK".into(),
                        headers: vec![("x-wasm".into(), "typed".into())],
                        body: env
                            .params
                            .get("id")
                            .cloned()
                            .unwrap_or_default()
                            .into_bytes(),
                    })
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    server
        .register_wasm_route(
            &ctx,
            "POST",
            "/wasm-bin",
            Arc::new(|raw| {
                Box::pin(async move {
                    let req = HttpRequestEnvelope::from_postcard(&raw)?;
                    let resp = HttpResponseEnvelope {
                        status: 200,
                        status_text: "OK".into(),
                        headers: vec![],
                        body: req.body,
                    };
                    resp.to_postcard().map_err(ServerError::from)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let wt = server
        .inject(InjectRequest::new("GET", "/wasm-typed/hello"))
        .await;
    assert_eq!(wt.status, 200);
    assert_eq!(wt.headers().get("x-wasm").as_deref(), Some("typed"));
    assert_eq!(wt.body, b"hello");

    let wb = server
        .inject(InjectRequest::new("POST", "/wasm-bin").body(b"binary-echo".to_vec()))
        .await;
    assert_eq!(wb.status, 200);
    assert_eq!(wb.body, b"binary-echo");

    // Closing server returns 503
    server.close().await;
    let closed = server
        .inject(InjectRequest::new("GET", "/wasm-typed/x"))
        .await;
    assert_eq!(closed.status, 503);

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn real_tcp_server_roundtrip_and_custom_error() {
    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();
    server
        .get(
            &ctx,
            "/ping",
            Arc::new(|_, _, _| {
                Box::pin(async move { Ok(Some(HttpResponseData::text(200, "pong"))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();
    server
        .get(
            &ctx,
            "/err",
            Arc::new(|_, _, _| {
                Box::pin(async move { Err(HttpError::new(409, Some("conflict")).into()) })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let http = cordis_http::Http::register(&ctx, Default::default()).unwrap();
    let r = http
        .get(format!("{}/ping", server.public_url()))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(r.text().await.unwrap(), "pong");

    let e = http
        .get(format!("{}/err", server.public_url()))
        .send()
        .await
        .unwrap();
    assert_eq!(e.status, 409);

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn method_not_allowed_405_with_allow_header_and_acl_hiding() {
    let ctx = Context::new();
    let server = Server::new_in_memory(
        &ctx,
        ServerConfig {
            error_format: ErrorFormat::ProblemDetails,
            ..ServerConfig::default()
        },
    )
    .unwrap();

    server
        .get(
            &ctx,
            "/items",
            Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "list"))) })),
            RouteOptions::new(),
        )
        .unwrap();
    server
        .get(
            &ctx,
            "/multi",
            Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "get"))) })),
            RouteOptions::new(),
        )
        .unwrap();
    server
        .post(
            &ctx,
            "/multi",
            Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(201, "post"))) })),
            RouteOptions::new(),
        )
        .unwrap();
    server
        .all(
            &ctx,
            "/any",
            Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "any"))) })),
            RouteOptions::new(),
        )
        .unwrap();

    // GET-only path rejects POST/PUT/DELETE with 405 and Allow: GET, HEAD
    for method in ["POST", "PUT", "DELETE"] {
        let r = server.inject(InjectRequest::new(method, "/items")).await;
        assert_eq!(r.status, 405);
        assert_eq!(r.headers().get("allow").as_deref(), Some("GET, HEAD"));
        assert_eq!(
            r.headers().get("content-type").as_deref(),
            Some("application/problem+json")
        );
    }

    // Multiple registered methods yield sorted deduplicated Allow header
    let multi = server.inject(InjectRequest::new("DELETE", "/multi")).await;
    assert_eq!(multi.status, 405);
    assert_eq!(
        multi.headers().get("allow").as_deref(),
        Some("GET, HEAD, POST")
    );

    // Catch-all ALL route is not rejected with 405
    let any = server.inject(InjectRequest::new("PATCH", "/any")).await;
    assert_eq!(any.status, 200);

    // Unregistered path returns 404 with no Allow header
    let nf = server.inject(InjectRequest::new("POST", "/unknown")).await;
    assert_eq!(nf.status, 404);
    assert!(nf.headers().get("allow").is_none());

    // ACL-disallowed host receives 404 with no Allow header (no route existence leak)
    #[cfg(feature = "acl")]
    {
        use cordis_server::acl::{self, AclConfig, AllowedHosts};
        let acl_ctx = Context::new();
        let acl_server = Server::new_in_memory(&acl_ctx, ServerConfig::default()).unwrap();
        acl::register(
            &acl_ctx,
            AclConfig {
                allowed_hosts: Some(AllowedHosts::List(vec!["allowed.example".into()])),
                deny_hosts: vec![],
            },
        )
        .unwrap();
        acl_server
            .get(
                &acl_ctx,
                "/private",
                Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })),
                RouteOptions::new(),
            )
            .unwrap();

        let blocked = acl_server
            .inject(InjectRequest::new("POST", "/private").header("host", "evil.example"))
            .await;
        assert_eq!(blocked.status, 404);
        assert!(blocked.headers().get("allow").is_none());

        let allowed = acl_server
            .inject(InjectRequest::new("POST", "/private").header("host", "allowed.example"))
            .await;
        assert_eq!(allowed.status, 405);
        assert_eq!(allowed.headers().get("allow").as_deref(), Some("GET, HEAD"));

        acl_ctx.fiber().dispose().await.unwrap();
    }

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn per_route_timeout_ms_overrides_server_default_and_middleware() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    assert_eq!(RouteOptions::default().timeout_ms, None);
    assert_eq!(
        RouteOptions::new().with_timeout_ms(250).timeout_ms,
        Some(250)
    );

    let ctx = Context::new();
    let saw_error_event = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&saw_error_event);
    ctx.events()
        .on_cascade_async::<ServerErrorEvent, _>(
            move |p, next| {
                let flag = Arc::clone(&flag);
                Box::pin(async move {
                    if matches!(p.error, ServerError::Http(ref e) if e.status == 408) {
                        flag.store(true, Ordering::SeqCst);
                    }
                    next().await
                })
            },
            Default::default(),
        )
        .unwrap();

    // Pre-route middleware that sleeps when x-slow-mw header is set
    ctx.events()
        .on_cascade_async::<ServerRequestEvent, _>(
            |p, next| {
                Box::pin(async move {
                    if p.req.header("x-slow-mw").is_some() {
                        tokio::time::sleep(Duration::from_millis(80)).await;
                    }
                    next().await
                })
            },
            Default::default(),
        )
        .unwrap();

    let server = Server::start(
        &ctx,
        ServerConfig {
            port: 0,
            request_timeout_ms: 40,
            error_format: ErrorFormat::ProblemDetails,
            ..ServerConfig::default()
        },
    )
    .await
    .unwrap();

    // Default inherits server 40ms -> times out on 80ms sleep
    server
        .get(
            &ctx,
            "/default-slow",
            Arc::new(|_, _, _| {
                Box::pin(async {
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    Ok(Some(HttpResponseData::text(200, "late")))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    // Tightened 15ms timeout -> times out on 35ms sleep (below 40ms global)
    server
        .get(
            &ctx,
            "/tight",
            Arc::new(|_, _, _| {
                Box::pin(async {
                    tokio::time::sleep(Duration::from_millis(35)).await;
                    Ok(Some(HttpResponseData::text(200, "late")))
                })
            }),
            RouteOptions::new().with_timeout_ms(15),
        )
        .unwrap();

    // Relaxed 250ms timeout -> succeeds on 80ms sleep (above 40ms global)
    server
        .get(
            &ctx,
            "/relaxed",
            Arc::new(|_, _, _| {
                Box::pin(async {
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    Ok(Some(HttpResponseData::text(200, "relaxed-ok")))
                })
            }),
            RouteOptions::new().with_timeout_ms(250),
        )
        .unwrap();

    // Disabled timeout (0) -> succeeds on 80ms sleep (above 40ms global)
    server
        .get(
            &ctx,
            "/unlimited",
            Arc::new(|_, _, _| {
                Box::pin(async {
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    Ok(Some(HttpResponseData::text(200, "unlimited-ok")))
                })
            }),
            RouteOptions::new().with_timeout_ms(0),
        )
        .unwrap();

    let r_def = server.inject(InjectRequest::get("/default-slow")).await;
    assert_eq!(r_def.status, 408);
    assert_eq!(
        r_def.headers().get("content-type").as_deref(),
        Some("application/problem+json")
    );
    assert!(saw_error_event.load(Ordering::SeqCst));

    let r_tight = server.inject(InjectRequest::get("/tight")).await;
    assert_eq!(r_tight.status, 408);

    let r_relaxed = server.inject(InjectRequest::get("/relaxed")).await;
    assert_eq!(r_relaxed.status, 200);
    assert_eq!(r_relaxed.text(), "relaxed-ok");

    let r_unlim = server.inject(InjectRequest::get("/unlimited")).await;
    assert_eq!(r_unlim.status, 200);
    assert_eq!(r_unlim.text(), "unlimited-ok");

    // Pre-route ServerRequestEvent middleware still bounded by global timeout
    let r_mw = server
        .inject(InjectRequest::get("/unlimited").header("x-slow-mw", "1"))
        .await;
    assert_eq!(r_mw.status, 408);

    // Verify live ntex HTTP server uses the exact same per-route timeout pipeline
    let http = cordis_http::Http::register(&ctx, Default::default()).unwrap();
    let live_ok = http
        .get(format!("{}/unlimited", server.public_url()))
        .send()
        .await
        .unwrap();
    assert_eq!(live_ok.status, 200);
    assert_eq!(live_ok.text().await.unwrap(), "unlimited-ok");

    let live_408 = http
        .get(format!("{}/default-slow", server.public_url()))
        .send()
        .await
        .unwrap();
    assert_eq!(live_408.status, 408);

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn prefix_scoped_fallbacks_cascading_hooks_disposal_and_wasm() {
    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();

    // Normal route that falls through without finalizing
    server
        .get(
            &ctx,
            "/fallthrough",
            Arc::new(|_, _, next| Box::pin(async move { next().await })),
            RouteOptions::new(),
        )
        .unwrap();

    // GET-only route to verify 405 takes precedence over fallbacks
    server
        .get(
            &ctx,
            "/api/only-get",
            Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })),
            RouteOptions::new(),
        )
        .unwrap();

    // Root fallback (default 404 when status not explicitly changed)
    let _root_fb = server
        .fallback(
            &ctx,
            Arc::new(|req, res, _| {
                Box::pin(async move {
                    if req.path() == "/custom-ok" {
                        res.status(200).text("custom-200");
                    } else {
                        res.text(format!("root-fb:{}", req.path()));
                    }
                    Ok(None)
                })
            }),
        )
        .unwrap();

    // /api group fallback with pre_handler and on_send hooks
    let api = server
        .group(&ctx, "/api")
        .pre_handler(|_req, res| {
            Box::pin(async move {
                res.set_header("x-api-pre", "yes");
                Ok(None)
            })
        })
        .on_send(|_req, res| {
            Box::pin(async move {
                res.set_header("x-api-send", "yes");
                Ok(())
            })
        });
    let _api_fb = api
        .fallback(Arc::new(|req, res, _| {
            Box::pin(async move {
                res.text(format!("api-fb:{}", req.path()));
                Ok(None)
            })
        }))
        .unwrap();

    // Nested /api/v1 fallback that cascades on /api/v1/pass
    let v1 = api.group("/v1");
    let v1_fb = v1
        .fallback(Arc::new(|req, res, _| {
            Box::pin(async move {
                if req.path() == "/api/v1/pass" {
                    return Ok(None);
                }
                res.text(format!("v1-fb:{}", req.path()));
                Ok(None)
            })
        }))
        .unwrap();

    // WASM typed fallback under /wasm-scope
    let wasm_group = server.group(&ctx, "/wasm-scope");
    let _wasm_fb = wasm_group
        .fallback_typed_wasm(Arc::new(|env: HttpRequestEnvelope| {
            Box::pin(async move {
                Ok(HttpResponseEnvelope {
                    status: 404,
                    status_text: "Not Found".into(),
                    headers: vec![("x-wasm-fb".into(), "1".into())],
                    body: format!("wasm-fb:{}", env.path).into_bytes(),
                })
            })
        }))
        .unwrap();

    // Longest prefix wins (/api/v1) and executes group hooks
    let r_v1 = server.inject(InjectRequest::get("/api/v1/missing")).await;
    assert_eq!(r_v1.status, 404);
    assert_eq!(r_v1.text(), "v1-fb:/api/v1/missing");
    assert_eq!(r_v1.headers().get("x-api-pre").as_deref(), Some("yes"));
    assert_eq!(r_v1.headers().get("x-api-send").as_deref(), Some("yes"));

    // Unfinalized nested fallback cascades to parent /api fallback
    let r_pass = server.inject(InjectRequest::get("/api/v1/pass")).await;
    assert_eq!(r_pass.status, 404);
    assert_eq!(r_pass.text(), "api-fb:/api/v1/pass");

    // Segment boundary safety: /api-other does NOT match /api
    let r_seg = server.inject(InjectRequest::get("/api-other")).await;
    assert_eq!(r_seg.status, 404);
    assert_eq!(r_seg.text(), "root-fb:/api-other");
    assert!(r_seg.headers().has("x-request-id"));
    assert_eq!(
        r_seg.headers().get("x-content-type-options").as_deref(),
        Some("nosniff")
    );

    // Custom status from fallback
    let r_200 = server.inject(InjectRequest::get("/custom-ok")).await;
    assert_eq!(r_200.status, 200);
    assert_eq!(r_200.text(), "custom-200");

    // Matched route that falls through without finalizing invokes fallback
    let r_ft = server.inject(InjectRequest::get("/fallthrough")).await;
    assert_eq!(r_ft.status, 404);
    assert_eq!(r_ft.text(), "root-fb:/fallthrough");

    // 405 takes precedence over prefix fallback
    let r_405 = server.inject(InjectRequest::post("/api/only-get")).await;
    assert_eq!(r_405.status, 405);
    assert_eq!(r_405.headers().get("allow").as_deref(), Some("GET, HEAD"));

    // WASM fallback works
    let r_wasm = server
        .inject(InjectRequest::get("/wasm-scope/anything"))
        .await;
    assert_eq!(r_wasm.status, 404);
    assert_eq!(r_wasm.headers().get("x-wasm-fb").as_deref(), Some("1"));
    assert_eq!(r_wasm.text(), "wasm-fb:/wasm-scope/anything");

    // Disposing v1 fallback restores /api fallback for /api/v1/*
    v1_fb.dispose();
    let r_after_dispose = server.inject(InjectRequest::get("/api/v1/missing")).await;
    assert_eq!(r_after_dispose.status, 404);
    assert_eq!(r_after_dispose.text(), "api-fb:/api/v1/missing");

    // Routes and OpenAPI exclude all fallback handlers
    assert_eq!(server.routes().len(), 2);
    assert_eq!(server.http_routes().len(), 2);
    let doc_bytes = server
        .openapi_document_bytes(&OpenApiInfo {
            title: "FB Test".into(),
            version: "1.0.0".into(),
        })
        .unwrap();
    let doc: serde_json::Value = serde_json::from_slice(&doc_bytes).unwrap();
    assert_eq!(doc["paths"].as_object().unwrap().len(), 2);

    // Live ntex TCP roundtrip hits prefix fallback
    let http = cordis_http::Http::register(&ctx, Default::default()).unwrap();
    let live = http
        .get(format!("{}/api/live-miss", server.public_url()))
        .send()
        .await
        .unwrap();
    assert_eq!(live.status, 404);
    assert_eq!(live.text().await.unwrap(), "api-fb:/api/live-miss");

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn server_intercept_concatenates_nested_prefixes_and_populates_descriptor() {
    let ctx = Context::new();
    let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();

    let api_ctx = ctx.intercept::<Server>(ServerIntercept {
        path: Some("/api".into()),
    });
    let v1_ctx = api_ctx.intercept::<Server>(ServerIntercept {
        path: Some("/v1/".into()),
    });

    server
        .get(
            &v1_ctx,
            "/items/:id",
            Arc::new(|req, res, _| {
                Box::pin(async move {
                    let id = req.params().get("id").unwrap_or_default().to_owned();
                    res.text(format!("item:{id}"));
                    Ok(None)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let routes = server.routes();
    assert_eq!(routes.len(), 1);
    let RoutePatternDescriptor::Pattern {
        ref prefix,
        ref pattern,
        ref full_pattern,
    } = routes[0].pattern;
    assert_eq!(prefix, "/api/v1");
    assert_eq!(pattern, "/items/:id");
    assert_eq!(full_pattern, "/api/v1/items/:id");

    let ok = server.inject(InjectRequest::get("/api/v1/items/42")).await;
    assert_eq!(ok.status, 200);
    assert_eq!(ok.text(), "item:42");

    let unprefixed = server.inject(InjectRequest::get("/items/42")).await;
    assert_eq!(unprefixed.status, 404);

    ctx.fiber().dispose().await.unwrap();
}
