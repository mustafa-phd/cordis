use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::FutureExt;
use futures_util::stream::StreamExt;
use ntex::SharedCfg;
use ntex::http::header::{HeaderName, HeaderValue};
use ntex::http::{ConnectionType, HttpServiceConfig, KeepAlive, Method, StatusCode};
use ntex::time::Seconds;
use ntex::tls::server::TlsServerConfig;
use ntex::web::types::Payload;
use ntex::web::{self, App, HttpRequest, HttpResponse};
use tokio::sync::{mpsc, oneshot};

use crate::body::{
    BodyChunk, BoxByteStream, BoxChunkStream, Headers, NativeFinalizedBody, Request, Response,
    ResponseBody,
};
use crate::compression::{
    apply_compression_headers, compress_bytes_async, compress_stream, select_compression,
};
use crate::error::{HttpError, ServerError};
use crate::health::encode_health_report;
use crate::protocol::{HealthReport, HealthStatus};

use super::dispatch::{dispatch_http_request, handle_request_error, panic_payload_message};
use super::hooks::ResponseHookInfo;
use super::logging::{ErrorLogEntry, RequestLogEntry};
use super::state::{ActiveRequestGuard, NtexRuntime, ServerState, apply_security_headers};
use super::upgrade::handle_upgrade;

pub(super) async fn spawn_ntex_server(
    state: Arc<ServerState>,
    listener: std::net::TcpListener,
    bound_port: u16,
    worker_count: usize,
    ntex_tls_cfg: Option<TlsServerConfig>,
) -> Result<NtexRuntime, ServerError> {
    // Launch ntex::web::HttpServer on a dedicated ntex System thread.
    let (ready_tx, ready_rx) =
        oneshot::channel::<Result<(ntex::server::Server, ntex::rt::System), String>>();
    let ntex_state = Arc::clone(&state);
    let thread = std::thread::Builder::new()
        .name(format!("cordis-server-{bound_port}"))
        .spawn(move || {
            let runner = ntex::rt::System::new("cordis-server", ntex::rt::DefaultRuntime);
            runner.block_on(async move {
                let sys = ntex::rt::System::current();
                let keep_alive = if ntex_state.config.keep_alive_ms == 0 {
                    KeepAlive::Disabled
                } else {
                    KeepAlive::Timeout(ms_to_ntex_seconds(ntex_state.config.keep_alive_ms))
                };
                let client_timeout =
                    ms_to_ntex_seconds(ntex_state.config.client_request_timeout_ms);
                let mut http_cfg = HttpServiceConfig::new()
                    .set_request_target_validation(false)
                    .set_request_target_normalization(false)
                    .set_keepalive(keep_alive)
                    .set_client_timeout(client_timeout);
                if ntex_state.config.max_header_bytes > 65_535 {
                    http_cfg = http_cfg
                        .set_max_buf_size(ntex_state.config.max_header_bytes.saturating_add(4096));
                }
                let shared_cfg = SharedCfg::new("cordis-server").add(http_cfg);
                let max_connections = ntex_state.config.max_connections;

                let state_for_factory = Arc::clone(&ntex_state);
                let mut server_builder = web::HttpServer::new(async move |_| {
                    let state = Arc::clone(&state_for_factory);
                    let cfg_state = Arc::clone(&state);
                    App::new()
                        .configure(move |cfg| {
                            if cfg_state.config.health.enabled {
                                let liveness_path =
                                    cfg_state.config.health.liveness_path.trim().to_owned();
                                let readiness_path =
                                    cfg_state.config.health.readiness_path.trim().to_owned();
                                if !liveness_path.is_empty() {
                                    let liveness_state = Arc::clone(&cfg_state);
                                    cfg.service(web::resource(liveness_path.clone()).to(
                                        move |req: HttpRequest| {
                                            let state = Arc::clone(&liveness_state);
                                            async move { handle_liveness_probe(state, req).await }
                                        },
                                    ));
                                }
                                if !readiness_path.is_empty() && readiness_path != liveness_path {
                                    let readiness_state = Arc::clone(&cfg_state);
                                    cfg.service(web::resource(readiness_path).to(
                                        move |req: HttpRequest| {
                                            let state = Arc::clone(&readiness_state);
                                            async move { handle_readiness_probe(state, req).await }
                                        },
                                    ));
                                }
                            }
                        })
                        .default_service(web::to(move |req: HttpRequest, payload: Payload| {
                            let state = Arc::clone(&state);
                            async move { handle_ntex_request(state, req, payload).await }
                        }))
                })
                .workers(worker_count)
                .disable_signals();
                if max_connections > 0 {
                    server_builder = server_builder.max_connections(max_connections);
                }
                let listen_result = match ntex_tls_cfg.as_ref() {
                    Some(tls_cfg) => {
                        server_builder.listen_tls(listener, tls_cfg, ntex::tls::Rustls, shared_cfg)
                    }
                    None => server_builder.listen(listener, shared_cfg),
                };
                let srv = match listen_result {
                    Ok(builder) => builder.run(),
                    Err(err) => {
                        let _ = ready_tx.send(Err(err.to_string()));
                        return;
                    }
                };

                let _ = ready_tx.send(Ok((srv.clone(), sys)));
                let _ = srv.await;
            });
        })
        .map_err(|err| ServerError::internal(format!("failed to spawn server thread: {err}")))?;

    let (ntex_server, ntex_sys) = ready_rx
        .await
        .map_err(|_| ServerError::internal("server thread terminated during startup"))?
        .map_err(ServerError::internal)?;

    Ok(NtexRuntime {
        server: ntex_server,
        system: ntex_sys,
        thread: Some(thread),
    })
}

pub(super) fn ntex_headers_to_headers(req: &HttpRequest) -> Headers {
    let raw_headers = req.headers();
    let mut headers = Headers::with_capacity(raw_headers.len());
    for (name, value) in raw_headers {
        if let Ok(val_str) = value.to_str() {
            headers.append_lowercase(name.as_str(), val_str);
        }
    }
    headers
}

fn spawn_payload_pump(mut payload: Payload, tx: mpsc::Sender<Result<BodyChunk, ServerError>>) {
    ntex::rt::spawn(async move {
        while let Some(chunk_res) = payload.next().await {
            let item = match chunk_res {
                Ok(bytes) => Ok(BodyChunk::Ntex(bytes)),
                Err(err) => Err(ServerError::internal(format!("payload read error: {err}"))),
            };
            if tx.send(item).await.is_err() {
                // Consumer dropped the stream (e.g. bodyLimit exceeded); abort remaining reads.
                break;
            }
        }
    });
}

async fn drive_with_lazy_payload<F, T>(
    payload: Payload,
    demand_rx: oneshot::Receiver<mpsc::Sender<Result<BodyChunk, ServerError>>>,
    fut: F,
) -> T
where
    F: Future<Output = T>,
{
    let mut fut = std::pin::pin!(fut);
    let mut demand_rx = Some(demand_rx);
    let mut payload = Some(payload);

    std::future::poll_fn(|cx| {
        if let Some(rx) = demand_rx.as_mut()
            && let std::task::Poll::Ready(res) = std::pin::Pin::new(rx).poll(cx)
        {
            demand_rx = None;
            if let (Ok(tx), Some(p)) = (res, payload.take()) {
                spawn_payload_pump(p, tx);
            }
        }
        let poll = fut.as_mut().poll(cx);
        if poll.is_ready() {
            return poll;
        }
        if let Some(rx) = demand_rx.as_mut()
            && let std::task::Poll::Ready(res) = std::pin::Pin::new(rx).poll(cx)
        {
            demand_rx = None;
            if let (Ok(tx), Some(p)) = (res, payload.take()) {
                spawn_payload_pump(p, tx);
            }
        }
        std::task::Poll::Pending
    })
    .await
}

fn is_bodyless_request(payload: &Payload, headers: &Headers) -> bool {
    if matches!(payload.0, ntex::http::Payload::None) {
        return true;
    }
    if headers.has("transfer-encoding") {
        return false;
    }
    match headers.get("content-length") {
        None => true,
        Some(v) => v.trim() == "0",
    }
}

#[inline]
fn ms_to_ntex_seconds(ms: u64) -> Seconds {
    if ms == 0 {
        Seconds::ZERO
    } else {
        let secs = ms.div_ceil(1000).min(u16::MAX as u64) as u16;
        Seconds(secs)
    }
}

#[inline]
pub(super) fn request_header_bytes(req: &HttpRequest) -> usize {
    req.headers().iter().fold(0usize, |acc, (name, value)| {
        // Account for "name: value\r\n" wire framing (+4 bytes per header).
        acc.saturating_add(name.as_str().len())
            .saturating_add(value.as_bytes().len())
            .saturating_add(4)
    })
}

fn build_probe_response(
    state: &ServerState,
    ntex_req: &HttpRequest,
    status: StatusCode,
    report: &HealthReport,
    force_close: bool,
) -> HttpResponse {
    let accept = ntex_req
        .headers()
        .get("accept")
        .and_then(|v| v.to_str().ok());
    let (content_type, body) = encode_health_report(report, accept);

    let mut headers = Headers::new();
    headers.set("content-type", content_type);
    headers.set("cache-control", "no-store");
    if force_close {
        headers.set("connection", "close");
    }
    apply_security_headers(&state.config.security_headers, &mut headers);

    let mut builder = HttpResponse::builder(status);
    let mut wants_close = force_close;
    apply_headers_to_builder(&headers, &mut builder, &mut wants_close);

    let mut resp = if ntex_req.method() == Method::HEAD {
        builder.body(ntex::http::body::Body::from_message(
            ntex::http::body::SizedStream::new(
                body.len() as u64,
                futures_util::stream::empty::<
                    Result<ntex::util::Bytes, std::rc::Rc<dyn std::error::Error>>,
                >(),
            ),
        ))
    } else {
        builder.body(ntex::util::Bytes::from(body))
    };
    if wants_close {
        resp.head_mut().set_connection_type(ConnectionType::Close);
    }
    resp
}

fn build_probe_method_not_allowed(state: &ServerState) -> HttpResponse {
    let mut headers = Headers::new();
    headers.set("allow", "GET, HEAD");
    apply_security_headers(&state.config.security_headers, &mut headers);
    let mut builder = HttpResponse::builder(StatusCode::METHOD_NOT_ALLOWED);
    let mut wants_close = false;
    apply_headers_to_builder(&headers, &mut builder, &mut wants_close);
    builder.build()
}

async fn handle_liveness_probe(state: Arc<ServerState>, ntex_req: HttpRequest) -> HttpResponse {
    if ntex_req.method() != Method::GET && ntex_req.method() != Method::HEAD {
        return build_probe_method_not_allowed(&state);
    }
    let report = HealthReport {
        status: HealthStatus::Ok,
        indicators: Vec::new(),
    };
    build_probe_response(&state, &ntex_req, StatusCode::OK, &report, false)
}

async fn handle_readiness_probe(state: Arc<ServerState>, ntex_req: HttpRequest) -> HttpResponse {
    if ntex_req.method() != Method::GET && ntex_req.method() != Method::HEAD {
        return build_probe_method_not_allowed(&state);
    }
    if state.closing.load(Ordering::SeqCst) {
        let report = HealthReport {
            status: HealthStatus::Draining,
            indicators: Vec::new(),
        };
        return build_probe_response(
            &state,
            &ntex_req,
            StatusCode::SERVICE_UNAVAILABLE,
            &report,
            true,
        );
    }
    let report = state
        .health_registry
        .evaluate_all(state.config.health.indicator_timeout_ms)
        .await;
    if report.status == HealthStatus::Ok {
        build_probe_response(&state, &ntex_req, StatusCode::OK, &report, false)
    } else {
        build_probe_response(
            &state,
            &ntex_req,
            StatusCode::SERVICE_UNAVAILABLE,
            &report,
            true,
        )
    }
}

async fn handle_ntex_request(
    state: Arc<ServerState>,
    ntex_req: HttpRequest,
    payload: Payload,
) -> HttpResponse {
    let _guard = ActiveRequestGuard::new(Arc::clone(&state));
    let started = Instant::now();

    if ntex_req.head().upgrade() {
        handle_upgrade(state, ntex_req).await;
        return HttpResponse::Ok().build();
    }

    let url = ntex_req.uri().path_and_query().as_str().to_owned();
    let method = ntex_req.method().as_str().to_owned();
    let is_head = method == "HEAD";
    let header_bytes = request_header_bytes(&ntex_req);
    let headers = ntex_headers_to_headers(&ntex_req);
    let accept_encoding = headers.get("accept-encoding");
    let (req_id, req_id_header) = state.resolve_request_id(&headers);
    let body_limit = state.config.body_limit;
    let res = Response::new();

    if state.config.max_header_bytes > 0 && header_bytes > state.config.max_header_bytes {
        let err = ServerError::from(
            HttpError::new(431, Some("Request Header Fields Too Large"))
                .with_code("REQUEST_HEADER_FIELDS_TOO_LARGE"),
        );
        let req = Request::new(method, url, headers, None, body_limit).with_id(req_id);
        state.handle_error(&req, &err, &res);
        let resp = build_ntex_response(
            &state,
            &res,
            true,
            is_head,
            accept_encoding.as_deref(),
            req_id_header.map(|h| (h, req.id())),
        )
        .await;
        let status = resp.status().as_u16();
        let latency = started.elapsed();
        state.log_request_lazy(|| RequestLogEntry {
            req_id: req.id().to_owned(),
            method: req.method().to_owned(),
            path: req.path().to_owned(),
            status,
            latency,
        });
        return resp;
    }

    if state.closing.load(Ordering::SeqCst) && state.config.return_503_on_closing {
        res.set_status(503);
        res.set_status_text("Service Unavailable");
        res.set_header("connection", "close");
        let resp = build_ntex_response(
            &state,
            &res,
            true,
            is_head,
            accept_encoding.as_deref(),
            req_id_header.map(|h| (h, req_id.as_str())),
        )
        .await;
        let status = resp.status().as_u16();
        let latency = started.elapsed();
        state.log_request_lazy(|| RequestLogEntry {
            req_id,
            method,
            path: url
                .split_once('?')
                .map_or(url.as_str(), |(p, _)| p)
                .to_owned(),
            status,
            latency,
        });
        return resp;
    }

    let peer_ip = ntex_req.peer_addr().map(|addr| addr.ip().to_string());
    let request_timeout_ms = state.config.request_timeout_ms;
    let req = if is_bodyless_request(&payload, &headers) {
        let mut req = Request::new(method, url, headers, None, body_limit).with_id(req_id);
        if let Some(ip) = peer_ip {
            req = req.with_remote_addr(ip);
        }
        if request_timeout_ms > 0 {
            if tokio::time::timeout(
                Duration::from_millis(request_timeout_ms),
                dispatch_http_request(&state, &req, &res),
            )
            .await
            .is_err()
            {
                res.reset();
                let err = ServerError::from(
                    HttpError::new(504, Some("Gateway Timeout")).with_code("GATEWAY_TIMEOUT"),
                );
                handle_request_error(&state, &req, &res, err).await;
            }
        } else {
            dispatch_http_request(&state, &req, &res).await;
        }
        req
    } else {
        let (demand_tx, demand_rx) =
            oneshot::channel::<mpsc::Sender<Result<BodyChunk, ServerError>>>();
        let mut req = Request::from_lazy_chunk_stream(
            method,
            url,
            headers,
            move || {
                let (tx, mut rx) = mpsc::channel::<Result<BodyChunk, ServerError>>(4);
                let _ = demand_tx.send(tx);
                Box::pin(futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx)))
            },
            body_limit,
        )
        .with_id(req_id);
        if let Some(ip) = peer_ip {
            req = req.with_remote_addr(ip);
        }
        let dispatch_fut = drive_with_lazy_payload(
            payload,
            demand_rx,
            dispatch_http_request(&state, &req, &res),
        );
        if request_timeout_ms > 0 {
            if tokio::time::timeout(Duration::from_millis(request_timeout_ms), dispatch_fut)
                .await
                .is_err()
            {
                res.reset();
                let err = ServerError::from(
                    HttpError::new(504, Some("Gateway Timeout")).with_code("GATEWAY_TIMEOUT"),
                );
                handle_request_error(&state, &req, &res, err).await;
            }
        } else {
            dispatch_fut.await;
        }
        req
    };

    let resp = build_ntex_response(
        &state,
        &res,
        false,
        is_head,
        accept_encoding.as_deref(),
        req_id_header.map(|h| (h, req.id())),
    )
    .await;
    let status = resp.status().as_u16();
    let latency = started.elapsed();
    state.log_request_lazy(|| RequestLogEntry {
        req_id: req.id().to_owned(),
        method: req.method().to_owned(),
        path: req.path().to_owned(),
        status,
        latency,
    });
    if let Some(hooks) = res.matched_hooks()
        && !hooks.on_response.is_empty()
    {
        let info = ResponseHookInfo {
            req_id: req.id().to_owned(),
            method: req.method().to_owned(),
            path: req.path().to_owned(),
            status,
            latency,
            route: res.matched_route(),
        };
        for hook in &hooks.on_response {
            if let Err(panic_payload) = AssertUnwindSafe(async { hook(info.clone()).await })
                .catch_unwind()
                .await
            {
                state.log_structured_error(&ErrorLogEntry {
                    req_id: info.req_id.clone(),
                    method: info.method.clone(),
                    path: info.path.clone(),
                    status,
                    message: format!(
                        "on_response hook panicked: {}",
                        panic_payload_message(panic_payload)
                    ),
                });
            }
        }
    }
    resp
}

fn box_stream_to_ntex(
    stream: BoxChunkStream,
) -> impl futures_util::Stream<Item = Result<ntex::util::Bytes, std::io::Error>> {
    stream.map(|item| match item {
        Ok(chunk) => Ok(chunk.into_ntex()),
        Err(err) => Err(std::io::Error::other(err.to_string())),
    })
}

async fn build_ntex_response(
    state: &ServerState,
    res: &Response,
    force_close: bool,
    is_head: bool,
    accept_encoding: Option<&str>,
    request_id_header: Option<(&str, &str)>,
) -> HttpResponse {
    let (status, _status_text, mut headers, raw_body, compression_override) = res.take_raw_parts();
    if let Some((header_name, req_id)) = request_id_header
        && !headers.has(header_name)
    {
        headers.set(header_name, req_id);
    }
    apply_security_headers(&state.config.security_headers, &mut headers);
    let status_code = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);

    // RFC-compliant HEAD handling: inspect before reading/draining any body stream.
    if is_head {
        let explicit_len = headers
            .get("content-length")
            .and_then(|v| v.trim().parse::<u64>().ok());
        let head_len = explicit_len.or(match &raw_body {
            ResponseBody::Bytes(b)
                if !b.is_empty() && status >= 200 && !matches!(status, 204 | 304) =>
            {
                Some(b.len() as u64)
            }
            _ => None,
        });
        // Drop any unread body or stream immediately without polling.
        drop(raw_body);

        let mut builder = HttpResponse::builder(status_code);
        let mut wants_close = force_close;
        apply_headers_to_builder(&headers, &mut builder, &mut wants_close);

        let mut resp = if let Some(len) = head_len {
            builder.body(ntex::http::body::Body::from_message(
                ntex::http::body::SizedStream::new(
                    len,
                    futures_util::stream::empty::<
                        Result<ntex::util::Bytes, std::rc::Rc<dyn std::error::Error>>,
                    >(),
                ),
            ))
        } else {
            builder.body(ntex::http::body::Body::None)
        };
        if wants_close {
            resp.head_mut().set_connection_type(ConnectionType::Close);
        }
        return resp;
    }

    let body = match raw_body {
        ResponseBody::Empty => NativeFinalizedBody::Empty,
        ResponseBody::Bytes(b) if b.is_empty() => NativeFinalizedBody::Empty,
        ResponseBody::Bytes(b) => NativeFinalizedBody::Bytes(b),
        ResponseBody::Stream(tee) => tee.into_native_body().await,
    };

    let chosen_encoding = if matches!(body, NativeFinalizedBody::Empty) {
        None
    } else {
        let known_len = match &body {
            NativeFinalizedBody::Empty => Some(0),
            NativeFinalizedBody::Bytes(b) => Some(b.len() as u64),
            NativeFinalizedBody::Stream(_) => headers
                .get("content-length")
                .and_then(|v| v.trim().parse::<u64>().ok()),
        };
        let comp_cfg = state
            .config
            .compression
            .resolve_cow(compression_override.as_ref());
        select_compression(
            comp_cfg.as_ref(),
            false,
            status,
            accept_encoding,
            &headers,
            known_len,
        )
    };

    let (final_body, is_compressed) = match (body, chosen_encoding) {
        (NativeFinalizedBody::Bytes(raw), Some(encoding)) => {
            let raw_bytes = Bytes::from(raw);
            match compress_bytes_async(encoding, raw_bytes.clone()).await {
                Ok(compressed) => {
                    apply_compression_headers(&mut headers, encoding);
                    (NativeFinalizedBody::Bytes(compressed), true)
                }
                Err(_) => (NativeFinalizedBody::Bytes(Vec::from(raw_bytes)), false),
            }
        }
        (NativeFinalizedBody::Stream(stream), Some(encoding)) => {
            apply_compression_headers(&mut headers, encoding);
            let byte_stream: BoxByteStream =
                Box::pin(stream.map(|item| item.map(BodyChunk::into_bytes)));
            let compressed: BoxChunkStream = Box::pin(
                compress_stream(encoding, byte_stream).map(|item| item.map(BodyChunk::Bytes)),
            );
            (NativeFinalizedBody::Stream(compressed), true)
        }
        (other, _) => (other, false),
    };

    let mut builder = HttpResponse::builder(status_code);
    let mut wants_close = force_close;
    apply_headers_to_builder(&headers, &mut builder, &mut wants_close);

    let mut resp = match final_body {
        NativeFinalizedBody::Empty => builder.build(),
        NativeFinalizedBody::Bytes(bytes) => builder.body(ntex::util::Bytes::from(bytes)),
        NativeFinalizedBody::Stream(mut stream) => {
            if !is_compressed
                && let Some(len) = headers
                    .get("content-length")
                    .and_then(|v| v.trim().parse::<u64>().ok())
            {
                if len == 0 {
                    // Poll once so lazy 0-byte streams (e.g. cordis-fs) open and close cleanly.
                    if let Some(Err(_)) = stream.next().await {
                        let mut resp =
                            HttpResponse::InternalServerError().body("Internal Server Error");
                        if wants_close {
                            resp.head_mut().set_connection_type(ConnectionType::Close);
                        }
                        return resp;
                    }
                    let mut resp = builder.build();
                    if wants_close {
                        resp.head_mut().set_connection_type(ConnectionType::Close);
                    }
                    return resp;
                }
                let ntex_stream = box_stream_to_ntex(stream);
                let sized_stream = ntex_stream.map(|item| {
                    item.map_err(|e| std::rc::Rc::new(e) as std::rc::Rc<dyn std::error::Error>)
                });
                let mut resp = builder.body(ntex::http::body::Body::from_message(
                    ntex::http::body::SizedStream::new(len, sized_stream),
                ));
                if wants_close {
                    resp.head_mut().set_connection_type(ConnectionType::Close);
                }
                return resp;
            }
            builder.streaming(box_stream_to_ntex(stream))
        }
    };
    if wants_close {
        resp.head_mut().set_connection_type(ConnectionType::Close);
    }
    resp
}

fn apply_headers_to_builder(
    headers: &Headers,
    builder: &mut ntex::http::ResponseBuilder,
    wants_close: &mut bool,
) {
    for (k, v) in headers.iter() {
        if k.eq_ignore_ascii_case("connection") && v.eq_ignore_ascii_case("close") {
            *wants_close = true;
        }
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            builder.header(name, val);
        }
    }
}
