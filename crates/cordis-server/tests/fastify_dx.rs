#![forbid(unsafe_code)]

//! Integration tests for Batch 3 (Fastify DX Parity) in `crates/cordis-server`:
//! 1. Custom fallback (`not_found` / `method_not_allowed`), `set_error_handler`, & RFC 9457 Problem Details
//! 2. Scoped `RouteGroup`, nested sub-groups, inherited options, lifecycle hooks, & fiber disposal
//! 3. Declarative zero-regex `RouteSchema` validation/coercion, body byte caching, & OpenAPI 3.1 generation/invalidation

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use cordis_core::{
    Component, Context, CoreError, EffectOutput, EventOptions, ValidationError, ValidationIssue,
};
use cordis_server::{
    wrap_wasm_handler, BodyLimit, CompressionConfig, ErrorFormat, HttpError, HttpMiddleware,
    HttpResponseData, HttpResponseEnvelope, OpenApiInfo, ProblemDetails, ResponseSchema,
    RouteHooks, RouteOptions, RouteSchema, SchemaType, Server, ServerConfig, ServerError,
    ServerErrorEvent, ServerIntercept, ServerRequestEvent, ServerRouteCheckEvent,
    ServerRouteRequestEvent,
};

#[derive(Debug, Clone)]
struct RawHttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl RawHttpResponse {
    fn header(&self, name: &str) -> Option<String> {
        let lower = name.to_ascii_lowercase();
        let vals: Vec<&str> = self
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(&lower))
            .map(|(_, v)| v.as_str())
            .collect();
        if vals.is_empty() {
            None
        } else {
            Some(vals.join(", "))
        }
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|e| panic!("invalid JSON body {:?}: {e}", self.text()))
    }
}

async fn http_request(
    port: u16,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> RawHttpResponse {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect tcp");
    let mut req =
        format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
    let mut has_cl = false;
    for (k, v) in extra_headers {
        if k.eq_ignore_ascii_case("content-length") {
            has_cl = true;
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        if !has_cl {
            req.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.expect("write head");
    if let Some(b) = body {
        stream.write_all(b).await.expect("write body");
    }
    stream.flush().await.expect("flush");

    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw).await;
    parse_http_response(&raw)
}

fn parse_http_response(raw: &[u8]) -> RawHttpResponse {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| {
            panic!(
                "missing HTTP header terminator in {:?}",
                String::from_utf8_lossy(raw)
            )
        });
    let head = std::str::from_utf8(&raw[..split]).expect("utf8 headers");
    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric status");
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_owned(), v.trim().to_owned()));
        }
    }
    let body_raw = &raw[split + 4..];
    let is_chunked = headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("transfer-encoding") && v.contains("chunked"));
    let body = if is_chunked {
        decode_chunked(body_raw)
    } else {
        body_raw.to_vec()
    };
    RawHttpResponse {
        status,
        headers,
        body,
    }
}

fn decode_chunked(mut input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = input.windows(2).position(|w| w == b"\r\n") {
        let len_str = std::str::from_utf8(&input[..pos]).unwrap().trim();
        let len_hex = len_str.split(';').next().unwrap().trim();
        let len = usize::from_str_radix(len_hex, 16).unwrap_or(0);
        input = &input[pos + 2..];
        if len == 0 {
            break;
        }
        out.extend_from_slice(&input[..len.min(input.len())]);
        input = &input[(len + 2).min(input.len())..];
    }
    out
}

fn ok_text(msg: &'static str) -> HttpMiddleware {
    Arc::new(move |_req, res, _next| {
        Box::pin(async move {
            res.text(msg);
            Ok(None)
        })
    })
}

// ============================================================================
// 1. Custom Fallback (404 / 405), Error Handlers & RFC 9457 Problem Details
// ============================================================================

#[test]
fn problem_details_postcard_and_json_round_trip() {
    let problem = ProblemDetails::new(422, "Unprocessable Entity")
        .with_type("https://example.com/probs/validation")
        .with_detail("One or more fields failed validation")
        .with_instance("/api/users")
        .with_code("VALIDATION_ERROR")
        .with_issues(vec![ValidationIssue::with_path(
            "invalid email",
            vec!["body".to_owned(), "email".to_owned()],
        )]);

    let pc = problem.to_postcard().expect("postcard encode");
    assert_eq!(ProblemDetails::from_postcard(&pc).unwrap(), problem);

    let json_bytes = problem.to_json_bytes().expect("json encode");
    let val: serde_json::Value = serde_json::from_slice(&json_bytes).expect("valid json");
    assert_eq!(val["type"], "https://example.com/probs/validation");
    assert_eq!(val["title"], "Unprocessable Entity");
    assert_eq!(val["status"], 422);
    assert_eq!(val["detail"], "One or more fields failed validation");
    assert_eq!(val["instance"], "/api/users");
    assert_eq!(val["code"], "VALIDATION_ERROR");
    assert_eq!(val["issues"][0]["message"], "invalid email");

    // Minimal ProblemDetails omits None optional fields in JSON while round-tripping in postcard.
    let minimal = ProblemDetails::new(500, "Internal Server Error");
    let min_pc = minimal.to_postcard().expect("minimal postcard");
    assert_eq!(ProblemDetails::from_postcard(&min_pc).unwrap(), minimal);

    let resp = HttpResponseData::problem_json(&minimal).expect("problem_json");
    assert_eq!(resp.status, 500);
    assert_eq!(
        resp.headers.get("content-type").as_deref(),
        Some("application/problem+json")
    );
    let min_val: serde_json::Value = serde_json::from_slice(&resp.body).expect("valid json");
    assert_eq!(min_val["type"], "about:blank");
    assert!(min_val.get("detail").is_none());
    assert!(min_val.get("instance").is_none());
    assert!(min_val.get("code").is_none());
    assert!(min_val.get("issues").is_none());
}

#[tokio::test]
async fn rfc9457_problem_details_mode_and_no_500_leak() {
    let ctx = Context::new();
    let cfg = ServerConfig::new(0).with_error_format(ErrorFormat::ProblemDetails);
    let server = Server::start(&ctx, cfg).await.expect("start server");
    let port = server.port();

    server
        .get(&ctx, "/only-get", ok_text("ok"), RouteOptions::new())
        .unwrap();
    server
        .get(
            &ctx,
            "/bad-request",
            Arc::new(|_req, _res, _next| {
                Box::pin(async {
                    Err(HttpError::new(400, Some("Missing token"))
                        .with_code("MISSING_TOKEN")
                        .into())
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();
    server
        .get(
            &ctx,
            "/validation-err",
            Arc::new(|_req, _res, _next| {
                Box::pin(async {
                    Err(ServerError::Validation(ValidationError::new(vec![
                        ValidationIssue::with_path("must be positive", vec!["count".to_owned()]),
                    ])))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();
    server
        .get(
            &ctx,
            "/internal-err",
            Arc::new(|_req, _res, _next| {
                Box::pin(async {
                    Err(ServerError::internal(
                        "postgres://admin:supersecret@db/prod",
                    ))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();
    server
        .get(
            &ctx,
            "/http-500",
            Arc::new(|_req, _res, _next| {
                Box::pin(async { Err(HttpError::new(500, Some("sensitive stack trace")).into()) })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    // 404 ProblemDetails
    let r404 = http_request(port, "GET", "/missing", &[], None).await;
    assert_eq!(r404.status, 404);
    assert_eq!(
        r404.header("content-type").as_deref(),
        Some("application/problem+json")
    );
    let j404 = r404.json();
    assert_eq!(j404["type"], "about:blank");
    assert_eq!(j404["title"], "Not Found");
    assert_eq!(j404["status"], 404);
    assert_eq!(j404["instance"], "/missing");

    // 405 ProblemDetails preserves Allow header
    let r405 = http_request(port, "POST", "/only-get", &[], None).await;
    assert_eq!(r405.status, 405);
    assert_eq!(r405.header("allow").as_deref(), Some("GET, HEAD"));
    assert_eq!(
        r405.header("content-type").as_deref(),
        Some("application/problem+json")
    );
    assert_eq!(r405.json()["status"], 405);

    // OPTIONS still returns 204 + Allow with empty body
    let ropt = http_request(port, "OPTIONS", "/only-get", &[], None).await;
    assert_eq!(ropt.status, 204);
    assert_eq!(ropt.header("allow").as_deref(), Some("GET, HEAD"));
    assert!(ropt.body.is_empty());

    // 400 HttpError -> ProblemDetails with detail & code
    let r400 = http_request(port, "GET", "/bad-request", &[], None).await;
    assert_eq!(r400.status, 400);
    assert_eq!(
        r400.header("content-type").as_deref(),
        Some("application/problem+json")
    );
    let j400 = r400.json();
    assert_eq!(j400["title"], "Bad Request");
    assert_eq!(j400["detail"], "Missing token");
    assert_eq!(j400["code"], "MISSING_TOKEN");
    assert_eq!(j400["instance"], "/bad-request");

    // 422 ValidationError -> ProblemDetails with issues
    let r422 = http_request(port, "GET", "/validation-err", &[], None).await;
    assert_eq!(r422.status, 422);
    assert_eq!(
        r422.header("content-type").as_deref(),
        Some("application/problem+json")
    );
    let j422 = r422.json();
    assert_eq!(j422["code"], "VALIDATION_ERROR");
    assert_eq!(j422["issues"][0]["message"], "must be positive");

    // 500 Internal error -> never leaks internal details
    let r500 = http_request(port, "GET", "/internal-err", &[], None).await;
    assert_eq!(r500.status, 500);
    assert_eq!(
        r500.header("content-type").as_deref(),
        Some("application/problem+json")
    );
    let j500 = r500.json();
    assert_eq!(j500["title"], "Internal Server Error");
    assert!(j500.get("detail").is_none());
    assert!(!r500.text().contains("supersecret"));

    // 500 HttpError -> never leaks internal details
    let r500_http = http_request(port, "GET", "/http-500", &[], None).await;
    assert_eq!(r500_http.status, 500);
    assert!(r500_http.json().get("detail").is_none());
    assert!(!r500_http.text().contains("sensitive"));

    server.close().await;
}

#[tokio::test]
async fn custom_fallback_and_error_handlers_with_disposal_and_forwarding() {
    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0))
        .await
        .expect("start server");
    let port = server.port();

    server
        .get(&ctx, "/exists", ok_text("exists"), RouteOptions::new())
        .unwrap();

    // Custom error handler wrapping ServerErrorEvent (prepended)
    let err_disposable = server
        .set_error_handler(&ctx, |err, req, res| {
            Box::pin(async move {
                if let ServerError::Http(ref http_err) = err {
                    if http_err.status == 418 {
                        let problem = ProblemDetails::new(418, "Custom Teapot")
                            .with_detail(http_err.message.clone())
                            .with_instance(req.path());
                        res.problem_json(&problem)?;
                        return Ok(());
                    }
                }
                // Leave unclaimed to delegate to default error mapper
                Ok(())
            })
        })
        .unwrap();

    // Custom 404 handler: handles /custom-404, throws on /throw-404, leaves /unclaimed-404 unclaimed
    let nf_disposable = server
        .set_not_found_handler(&ctx, |req, res| {
            Box::pin(async move {
                match req.path() {
                    "/custom-404" => {
                        res.set_status(404).text("custom missing");
                        Ok(None)
                    }
                    "/throw-404" => Err(HttpError::new(418, Some("from 404 handler")).into()),
                    _ => Ok(None), // unclaimed -> falls back to default 404
                }
            })
        })
        .unwrap();

    // Custom 405 handler: handles DELETE, throws on PATCH, leaves PUT unclaimed
    let mna_disposable = server
        .set_method_not_allowed_handler(&ctx, |req, res, allowed| {
            Box::pin(async move {
                match req.method() {
                    "DELETE" => {
                        res.set_status(405)
                            .text(format!("allowed: {}", allowed.join("|")));
                        Ok(None)
                    }
                    "PATCH" => Err(HttpError::new(418, Some("from 405 handler")).into()),
                    _ => Ok(None), // unclaimed -> falls back to default 405 + Allow
                }
            })
        })
        .unwrap();

    let r1 = http_request(port, "GET", "/custom-404", &[], None).await;
    assert_eq!(r1.status, 404);
    assert_eq!(r1.text(), "custom missing");

    let r2 = http_request(port, "GET", "/unclaimed-404", &[], None).await;
    assert_eq!(r2.status, 404);
    assert!(r2.body.is_empty());

    // Error from custom 404 handler forwarded to ServerErrorEvent -> caught by set_error_handler
    let r3 = http_request(port, "GET", "/throw-404", &[], None).await;
    assert_eq!(r3.status, 418);
    assert_eq!(
        r3.header("content-type").as_deref(),
        Some("application/problem+json")
    );
    assert_eq!(r3.json()["detail"], "from 404 handler");

    // Custom 405 handler preserves Allow header
    let r4 = http_request(port, "DELETE", "/exists", &[], None).await;
    assert_eq!(r4.status, 405);
    assert_eq!(r4.header("allow").as_deref(), Some("GET, HEAD"));
    assert_eq!(r4.text(), "allowed: GET|HEAD");

    // Unclaimed 405 falls back to default 405 + Allow
    let r5 = http_request(port, "PUT", "/exists", &[], None).await;
    assert_eq!(r5.status, 405);
    assert_eq!(r5.header("allow").as_deref(), Some("GET, HEAD"));

    // Error from custom 405 handler forwarded to ServerErrorEvent
    let r6 = http_request(port, "PATCH", "/exists", &[], None).await;
    assert_eq!(r6.status, 418);
    assert_eq!(r6.json()["detail"], "from 405 handler");

    // OPTIONS still returns 204 + Allow
    let ropt = http_request(port, "OPTIONS", "/exists", &[], None).await;
    assert_eq!(ropt.status, 204);
    assert_eq!(ropt.header("allow").as_deref(), Some("GET, HEAD"));

    // Disposing custom handlers restores default behavior
    nf_disposable.dispose_sync().unwrap();
    mna_disposable.dispose_sync().unwrap();
    err_disposable.dispose_sync().unwrap();

    let r7 = http_request(port, "GET", "/custom-404", &[], None).await;
    assert_eq!(r7.status, 404);
    assert!(r7.body.is_empty());

    let r8 = http_request(port, "DELETE", "/exists", &[], None).await;
    assert_eq!(r8.status, 405);
    assert_eq!(r8.header("allow").as_deref(), Some("GET, HEAD"));
    assert!(r8.body.is_empty());

    server.close().await;
}

// ============================================================================
// 2. Scoped Route Groups, Nested Groups, Lifecycle Hooks & Fiber Disposal
// ============================================================================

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
            if let ServerError::Http(ref http_err) = err {
                if http_err.status == 409 {
                    res.set_status(409).text("handled by group on_error");
                    return Ok(());
                }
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

#[tokio::test]
async fn route_schema_validation_coercion_body_caching_and_limits() {
    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0))
        .await
        .expect("start server");
    let port = server.port();

    let schema = RouteSchema::new()
        .with_params(
            SchemaType::object().required_property("id", SchemaType::integer().with_min_int(1)),
        )
        .with_query(
            SchemaType::object()
                .required_property("verbose", SchemaType::boolean())
                .property(
                    "limit",
                    SchemaType::integer().with_min_int(1).with_max_int(50),
                ),
        )
        .with_headers(
            SchemaType::object()
                .required_property("x-api-key", SchemaType::string().with_min_length(4)),
        )
        .with_body(
            SchemaType::object()
                .required_property("name", SchemaType::string().with_min_length(2))
                .property("count", SchemaType::integer().with_min_int(0))
                .with_additional_properties(false),
        );

    #[derive(serde::Deserialize, serde::Serialize)]
    struct ItemBody {
        name: String,
        #[serde(default)]
        count: i64,
    }

    server
        .post(
            &ctx,
            "/items/:id",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    // Handler can still call req.json() even though schema validation already read the body!
                    let parsed: ItemBody = req.json().await?;
                    res.json(&serde_json::json!({
                        "id": req.params().get("id"),
                        "name": parsed.name,
                        "count": parsed.count,
                    }))?;
                    Ok(None)
                })
            }),
            RouteOptions::new()
                .with_body_limit(BodyLimit::Bytes(64))
                .with_schema(schema),
        )
        .unwrap();

    // 1. Valid request succeeds and handler reads cached body via req.json()
    let valid_body = br#"{"name":"widget","count":5}"#;
    let r_ok = http_request(
        port,
        "POST",
        "/items/42?verbose=true&limit=10",
        &[("X-Api-Key", "abcd"), ("Content-Type", "application/json")],
        Some(valid_body),
    )
    .await;
    assert_eq!(r_ok.status, 200);
    let j_ok = r_ok.json();
    assert_eq!(j_ok["id"], "42");
    assert_eq!(j_ok["name"], "widget");
    assert_eq!(j_ok["count"], 5);

    // 2. 413 Payload Too Large enforced BEFORE JSON parse
    let huge_not_json = b"not-even-json-".repeat(10);
    let r_413 = http_request(
        port,
        "POST",
        "/items/42?verbose=true",
        &[("X-Api-Key", "abcd"), ("Content-Type", "application/json")],
        Some(&huge_not_json),
    )
    .await;
    assert_eq!(r_413.status, 413);
    assert_eq!(r_413.json()["code"], "PAYLOAD_TOO_LARGE");

    // 3. 400 INVALID_JSON on malformed JSON body
    let r_400 = http_request(
        port,
        "POST",
        "/items/42?verbose=true",
        &[("X-Api-Key", "abcd"), ("Content-Type", "application/json")],
        Some(b"{bad json"),
    )
    .await;
    assert_eq!(r_400.status, 400);
    assert_eq!(r_400.json()["code"], "INVALID_JSON");

    // 4. 422 ValidationError with { "issues": [...] } on schema mismatch
    let r_422 = http_request(
        port,
        "POST",
        "/items/not-int?verbose=nope&limit=999",
        &[("Content-Type", "application/json")], // missing x-api-key
        Some(br#"{"name":"a","extra":1}"#),
    )
    .await;
    assert_eq!(r_422.status, 422);
    let issues = r_422.json()["issues"].as_array().cloned().unwrap();
    assert!(
        issues.len() >= 5,
        "expected multiple issues, got {issues:?}"
    );

    server.close().await;
}

#[tokio::test]
async fn openapi_31_generation_mounting_and_cache_invalidation() {
    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0))
        .await
        .expect("start server");
    let port = server.port();

    let info = OpenApiInfo::new("Cordis Demo API", "1.2.3").with_description("Batch 3 DX API");
    server
        .mount_openapi(&ctx, "/openapi.json", info.clone())
        .unwrap();

    let api = server.group(&ctx, "/api/v1");
    let user_route = api
        .get(
            "/users/:user_id",
            ok_text("user"),
            RouteOptions::new().with_schema(
                RouteSchema::new()
                    .with_summary("Get user by ID")
                    .with_operation_id("getUser")
                    .with_tag("users")
                    .with_params(
                        SchemaType::object().required_property("user_id", SchemaType::integer()),
                    )
                    .with_response(
                        200,
                        ResponseSchema::json(
                            "User record",
                            SchemaType::object()
                                .required_property("id", SchemaType::integer())
                                .property("bio", SchemaType::nullable(SchemaType::string())),
                        ),
                    ),
            ),
        )
        .unwrap();

    api.get(
        "/secret",
        ok_text("secret"),
        RouteOptions::new().with_schema(RouteSchema::new().hidden(true)),
    )
    .unwrap();

    // Fetch mounted OpenAPI 3.1 endpoint
    let r1 = http_request(port, "GET", "/openapi.json", &[], None).await;
    assert_eq!(r1.status, 200);
    assert_eq!(
        r1.header("content-type").as_deref(),
        Some("application/json")
    );
    let doc1 = r1.json();
    assert_eq!(doc1["openapi"], "3.1.0");
    assert_eq!(doc1["info"]["title"], "Cordis Demo API");
    assert_eq!(doc1["info"]["version"], "1.2.3");
    // Hidden routes (including /openapi.json itself) are excluded
    assert!(doc1["paths"].get("/openapi.json").is_none());
    assert!(doc1["paths"].get("/api/v1/secret").is_none());
    assert_eq!(
        doc1["paths"]["/api/v1/users/{user_id}"]["get"]["operationId"],
        "getUser"
    );

    // Direct cached call returns identical bytes
    let direct_bytes = server.openapi_document(&info).unwrap();
    assert_eq!(direct_bytes, r1.body);

    // Adding a new route invalidates the cache automatically
    api.post("/users", ok_text("created"), RouteOptions::new())
        .unwrap();
    let r2 = http_request(port, "GET", "/openapi.json", &[], None).await;
    let doc2 = r2.json();
    assert!(doc2["paths"]["/api/v1/users"].get("post").is_some());

    // Disposing a route invalidates the cache automatically
    user_route.dispose();
    let r3 = http_request(port, "GET", "/openapi.json", &[], None).await;
    let doc3 = r3.json();
    assert!(doc3["paths"].get("/api/v1/users/{user_id}").is_none());
    assert!(doc3["paths"]["/api/v1/users"].get("post").is_some());

    server.close().await;
}
