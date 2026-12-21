#![cfg(not(target_arch = "wasm32"))]

use std::io::Read;
use std::sync::{Arc, Mutex};

use cordis_core::Context;
use cordis_server::{
    CompressionConfig, CompressionEncoding, HttpError, HttpResponseData, InjectRequest,
    POSTCARD_CONTENT_TYPE, RouteHooks, RouteOptions, Server, ServerConfig, ServerLogger,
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
