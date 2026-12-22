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
    POSTCARD_CONTENT_TYPE, RouteOptions, RouteSchema, SchemaType, Server, ServerConfig,
    ServerError,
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
                    let id = req.param("id").unwrap_or_default();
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
                    res.text(req.param("rest").unwrap_or_default());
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
            Arc::new(|_, res, _| {
                Box::pin(async move {
                    res.status(201).text("created");
                    Ok(None)
                })
            }),
            RouteOptions {
                schema: Some(schema),
                ..RouteOptions::new()
            },
        )
        .unwrap();

    // Schema validation passes
    let ok = server
        .inject(InjectRequest::new("POST", "/items/1").body(br#"{"name":"widget"}"#.to_vec()))
        .await;
    assert_eq!(ok.status, 201);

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
