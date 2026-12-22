use std::future::Future;
use std::sync::Arc;

use futures_util::stream::StreamExt;
use ntex::SharedCfg;
use ntex::http::header::{HeaderName, HeaderValue};
use ntex::http::{ConnectionType, HttpServiceConfig, KeepAlive, StatusCode};
use ntex::time::Seconds;
use ntex::tls::server::TlsServerConfig;
use ntex::web::types::Payload;
use ntex::web::{self, App, HttpRequest, HttpResponse};
use tokio::sync::{mpsc, oneshot};

use crate::body::{BodyChunk, BoxChunkStream, Headers, Request};
use crate::error::ServerError;

use super::dispatch::dispatch_http_request;
use super::pipeline::{
    PipelineBody, PipelineRequestMeta, PipelineResponse, evaluate_health_probe,
    execute_http_pipeline,
};
use super::state::{ActiveRequestGuard, NtexRuntime, ServerState};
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

async fn handle_liveness_probe(state: Arc<ServerState>, ntex_req: HttpRequest) -> HttpResponse {
    let accept = ntex_req
        .headers()
        .get("accept")
        .and_then(|v| v.to_str().ok());
    let path = state.config.health.liveness_path.trim();
    match evaluate_health_probe(&state, path, ntex_req.method().as_str(), accept).await {
        Some(resp) => encode_ntex_response(resp),
        None => HttpResponse::NotFound().build(),
    }
}

async fn handle_readiness_probe(state: Arc<ServerState>, ntex_req: HttpRequest) -> HttpResponse {
    let accept = ntex_req
        .headers()
        .get("accept")
        .and_then(|v| v.to_str().ok());
    let path = state.config.health.readiness_path.trim();
    match evaluate_health_probe(&state, path, ntex_req.method().as_str(), accept).await {
        Some(resp) => encode_ntex_response(resp),
        None => HttpResponse::NotFound().build(),
    }
}

async fn handle_ntex_request(
    state: Arc<ServerState>,
    ntex_req: HttpRequest,
    payload: Payload,
) -> HttpResponse {
    if ntex_req.head().upgrade() {
        let _guard = ActiveRequestGuard::new(Arc::clone(&state));
        handle_upgrade(state, ntex_req).await;
        return HttpResponse::Ok().build();
    }

    let url = ntex_req.uri().path_and_query().as_str().to_owned();
    let method = ntex_req.method().as_str().to_owned();
    let header_bytes = request_header_bytes(&ntex_req);
    let headers = ntex_headers_to_headers(&ntex_req);
    let peer_ip = ntex_req.peer_addr().map(|addr| addr.ip().to_string());

    let resp = execute_http_pipeline(
        state,
        PipelineRequestMeta {
            method,
            url,
            headers,
            header_bytes,
        },
        move |method, url, headers, body_limit, req_id| {
            if is_bodyless_request(&payload, &headers) {
                let mut req = Request::new(method, url, headers, None, body_limit).with_id(req_id);
                if let Some(ip) = peer_ip {
                    req = req.with_remote_addr(ip);
                }
                (req, None)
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
                (req, Some((payload, demand_rx)))
            }
        },
        |state, req, res, lazy_payload| async move {
            match lazy_payload {
                None => dispatch_http_request(&state, &req, &res).await,
                Some((payload, demand_rx)) => {
                    drive_with_lazy_payload(
                        payload,
                        demand_rx,
                        dispatch_http_request(&state, &req, &res),
                    )
                    .await
                }
            }
        },
    )
    .await;

    encode_ntex_response(resp)
}

fn box_stream_to_ntex(
    stream: BoxChunkStream,
) -> impl futures_util::Stream<Item = Result<ntex::util::Bytes, std::io::Error>> {
    stream.map(|item| match item {
        Ok(chunk) => Ok(chunk.into_ntex()),
        Err(err) => Err(std::io::Error::other(err.to_string())),
    })
}

fn encode_ntex_response(resp: PipelineResponse) -> HttpResponse {
    let status_code =
        StatusCode::from_u16(resp.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut builder = HttpResponse::builder(status_code);
    let mut wants_close = resp.force_close;
    apply_headers_to_builder(&resp.headers, &mut builder, &mut wants_close);

    let mut http_resp = match resp.body {
        PipelineBody::Empty => builder.build(),
        PipelineBody::Head { content_length } => {
            if let Some(len) = content_length {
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
            }
        }
        PipelineBody::Bytes(bytes) => builder.body(ntex::util::Bytes::from(bytes)),
        PipelineBody::Stream {
            stream,
            content_length,
        } => {
            if let Some(len) = content_length {
                let ntex_stream = box_stream_to_ntex(stream);
                let sized_stream = ntex_stream.map(|item| {
                    item.map_err(|e| std::rc::Rc::new(e) as std::rc::Rc<dyn std::error::Error>)
                });
                builder.body(ntex::http::body::Body::from_message(
                    ntex::http::body::SizedStream::new(len, sized_stream),
                ))
            } else {
                builder.streaming(box_stream_to_ntex(stream))
            }
        }
    };
    if wants_close {
        http_resp
            .head_mut()
            .set_connection_type(ConnectionType::Close);
    }
    http_resp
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
