use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::FutureExt;
use futures_util::stream::StreamExt;

use crate::body::{
    BodyChunk, BoxByteStream, BoxChunkStream, Headers, NativeFinalizedBody, Request, Response,
    ResponseBody,
};
use crate::compression::{
    apply_compression_headers, compress_bytes_async, compress_stream, select_compression,
};
use crate::error::{HttpError, ServerError, default_status_message};
use crate::health::encode_health_report;
use crate::protocol::{BodyLimit, HealthReport, HealthStatus};

use super::dispatch::{handle_request_error, panic_payload_message};
use super::hooks::ResponseHookInfo;
use super::logging::{ErrorLogEntry, RequestLogEntry};
use super::state::{ActiveRequestGuard, ServerState, apply_security_headers};

pub(super) struct PipelineRequestMeta {
    pub(super) method: String,
    pub(super) url: String,
    pub(super) headers: Headers,
    pub(super) header_bytes: usize,
}

pub(super) enum PipelineBody {
    Empty,
    Head {
        content_length: Option<u64>,
    },
    Bytes(Vec<u8>),
    Stream {
        stream: BoxChunkStream,
        content_length: Option<u64>,
    },
}

pub(super) struct PipelineResponse {
    pub(super) status: u16,
    pub(super) status_text: String,
    pub(super) headers: Headers,
    pub(super) body: PipelineBody,
    pub(super) force_close: bool,
}

fn build_probe_method_not_allowed(state: &ServerState) -> PipelineResponse {
    let mut headers = Headers::new();
    headers.set("allow", "GET, HEAD");
    apply_security_headers(&state.config.security_headers, &mut headers);
    PipelineResponse {
        status: 405,
        status_text: default_status_message(405).to_owned(),
        headers,
        body: PipelineBody::Empty,
        force_close: false,
    }
}

fn build_probe_response(
    state: &ServerState,
    method: &str,
    accept: Option<&str>,
    status: u16,
    report: &HealthReport,
    force_close: bool,
) -> PipelineResponse {
    let (content_type, body) = encode_health_report(report, accept);
    let mut headers = Headers::new();
    headers.set("content-type", content_type);
    headers.set("cache-control", "no-store");
    if force_close {
        headers.set("connection", "close");
    }
    apply_security_headers(&state.config.security_headers, &mut headers);
    let pipeline_body = if method == "HEAD" {
        PipelineBody::Head {
            content_length: Some(body.len() as u64),
        }
    } else {
        PipelineBody::Bytes(body)
    };
    PipelineResponse {
        status,
        status_text: default_status_message(status).to_owned(),
        headers,
        body: pipeline_body,
        force_close,
    }
}

pub(super) async fn evaluate_health_probe(
    state: &ServerState,
    path: &str,
    method: &str,
    accept: Option<&str>,
) -> Option<PipelineResponse> {
    if !state.config.health.enabled {
        return None;
    }
    let liveness_path = state.config.health.liveness_path.trim();
    let readiness_path = state.config.health.readiness_path.trim();

    if !liveness_path.is_empty() && path == liveness_path {
        if method != "GET" && method != "HEAD" {
            return Some(build_probe_method_not_allowed(state));
        }
        let report = HealthReport {
            status: HealthStatus::Ok,
            indicators: Vec::new(),
        };
        return Some(build_probe_response(
            state, method, accept, 200, &report, false,
        ));
    }

    if !readiness_path.is_empty() && readiness_path != liveness_path && path == readiness_path {
        if method != "GET" && method != "HEAD" {
            return Some(build_probe_method_not_allowed(state));
        }
        if state.closing.load(Ordering::SeqCst) {
            let report = HealthReport {
                status: HealthStatus::Draining,
                indicators: Vec::new(),
            };
            return Some(build_probe_response(
                state, method, accept, 503, &report, true,
            ));
        }
        let report = state
            .health_registry
            .evaluate_all(state.config.health.indicator_timeout_ms)
            .await;
        let (status, force_close) = if report.status == HealthStatus::Ok {
            (200, false)
        } else {
            (503, true)
        };
        return Some(build_probe_response(
            state,
            method,
            accept,
            status,
            &report,
            force_close,
        ));
    }

    None
}

pub(super) async fn execute_http_pipeline<Ctx, B, D, Fut>(
    state: Arc<ServerState>,
    meta: PipelineRequestMeta,
    build_request: B,
    dispatch: D,
) -> PipelineResponse
where
    B: FnOnce(String, String, Headers, BodyLimit, String) -> (Request, Ctx),
    D: FnOnce(Arc<ServerState>, Request, Response, Ctx) -> Fut,
    Fut: Future<Output = ()>,
{
    let _guard = ActiveRequestGuard::new(Arc::clone(&state));
    let started = Instant::now();

    let is_head = meta.method == "HEAD";
    let accept_encoding = meta.headers.get("accept-encoding");
    let (req_id, req_id_header) = state.resolve_request_id(&meta.headers);
    let body_limit = state.config.body_limit;
    let res = Response::new();

    if state.config.max_header_bytes > 0 && meta.header_bytes > state.config.max_header_bytes {
        let err = ServerError::from(
            HttpError::new(431, Some("Request Header Fields Too Large"))
                .with_code("REQUEST_HEADER_FIELDS_TOO_LARGE"),
        );
        let req =
            Request::new(meta.method, meta.url, meta.headers, None, body_limit).with_id(req_id);
        state.handle_error(&req, &err, &res);
        res.set_header("connection", "close");
        let resp = finalize_response(
            &state,
            &res,
            true,
            is_head,
            accept_encoding.as_deref(),
            req_id_header.map(|h| (h, req.id())),
        )
        .await;
        let latency = started.elapsed();
        log_request(
            &state,
            req.id(),
            req.method(),
            req.path(),
            resp.status,
            latency,
        );
        return resp;
    }

    if state.closing.load(Ordering::SeqCst) && state.config.return_503_on_closing {
        res.set_status(503);
        res.set_status_text("Service Unavailable");
        res.set_header("connection", "close");
        let resp = finalize_response(
            &state,
            &res,
            true,
            is_head,
            accept_encoding.as_deref(),
            req_id_header.map(|h| (h, req_id.as_str())),
        )
        .await;
        let latency = started.elapsed();
        let path = meta
            .url
            .split_once('?')
            .map_or(meta.url.as_str(), |(p, _)| p);
        log_request(&state, &req_id, &meta.method, path, resp.status, latency);
        return resp;
    }

    let (req, dispatch_ctx) =
        build_request(meta.method, meta.url, meta.headers, body_limit, req_id);
    let dispatch_fut = dispatch(Arc::clone(&state), req.clone(), res.clone(), dispatch_ctx);
    let request_timeout_ms = state.config.request_timeout_ms;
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

    let resp = finalize_response(
        &state,
        &res,
        false,
        is_head,
        accept_encoding.as_deref(),
        req_id_header.map(|h| (h, req.id())),
    )
    .await;

    run_post_response(&state, &req, &res, resp.status, started).await;
    resp
}

async fn finalize_response(
    state: &ServerState,
    res: &Response,
    force_close: bool,
    is_head: bool,
    accept_encoding: Option<&str>,
    request_id_header: Option<(&str, &str)>,
) -> PipelineResponse {
    let (status, status_text, mut headers, raw_body, compression_override) = res.take_raw_parts();
    if let Some((header_name, req_id)) = request_id_header
        && !headers.has(header_name)
    {
        headers.set(header_name, req_id);
    }
    apply_security_headers(&state.config.security_headers, &mut headers);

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
        drop(raw_body);
        return PipelineResponse {
            status,
            status_text,
            headers,
            body: PipelineBody::Head {
                content_length: head_len,
            },
            force_close,
        };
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

    let pipeline_body = match final_body {
        NativeFinalizedBody::Empty => PipelineBody::Empty,
        NativeFinalizedBody::Bytes(bytes) => PipelineBody::Bytes(bytes),
        NativeFinalizedBody::Stream(mut stream) => {
            let content_length = if !is_compressed {
                headers
                    .get("content-length")
                    .and_then(|v| v.trim().parse::<u64>().ok())
            } else {
                None
            };
            if content_length == Some(0) {
                // Poll once so lazy 0-byte streams (e.g. cordis-fs) open and close cleanly.
                if let Some(Err(_)) = stream.next().await {
                    let wants_close = force_close
                        || headers
                            .get_cow("connection")
                            .is_some_and(|v| v.eq_ignore_ascii_case("close"));
                    let mut err_headers = Headers::new();
                    if wants_close {
                        err_headers.set("connection", "close");
                    }
                    return PipelineResponse {
                        status: 500,
                        status_text: default_status_message(500).to_owned(),
                        headers: err_headers,
                        body: PipelineBody::Bytes(b"Internal Server Error".to_vec()),
                        force_close: wants_close,
                    };
                }
                PipelineBody::Empty
            } else {
                PipelineBody::Stream {
                    stream,
                    content_length,
                }
            }
        }
    };

    PipelineResponse {
        status,
        status_text,
        headers,
        body: pipeline_body,
        force_close,
    }
}

fn log_request(
    state: &ServerState,
    req_id: &str,
    method: &str,
    path: &str,
    status: u16,
    latency: Duration,
) {
    state.log_request_lazy(|| RequestLogEntry {
        req_id: req_id.to_owned(),
        method: method.to_owned(),
        path: path.to_owned(),
        status,
        latency,
    });
}

async fn run_post_response(
    state: &ServerState,
    req: &Request,
    res: &Response,
    status: u16,
    started: Instant,
) {
    let latency = started.elapsed();
    log_request(state, req.id(), req.method(), req.path(), status, latency);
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
}
