use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::FutureExt;
use futures_util::stream::StreamExt;

use crate::body::{FinalizedBody, Headers, Request, Response, ResponseBody};
use crate::compression::{
    apply_compression_headers, compress_bytes_async, compress_stream, select_compression,
};
use crate::error::{HttpError, ServerError, default_status_message};
use crate::health::encode_health_report;
use crate::inject::{InjectRequest, InjectResponse};
use crate::protocol::{HealthReport, HealthStatus};

use super::dispatch::{dispatch_http_request, handle_request_error, panic_payload_message};
use super::hooks::ResponseHookInfo;
use super::logging::{ErrorLogEntry, RequestLogEntry};
use super::state::{ActiveRequestGuard, ServerState, apply_security_headers};

fn headers_byte_len(headers: &Headers) -> usize {
    let mut total = 0usize;
    for (k, v) in headers.iter() {
        total = total.saturating_add(k.len() + v.len() + 4);
    }
    total
}

fn build_inject_probe_response(
    state: &ServerState,
    method: &str,
    accept: Option<&str>,
    status: u16,
    report: &HealthReport,
    force_close: bool,
) -> InjectResponse {
    let (content_type, body) = encode_health_report(report, accept);
    let mut headers = Headers::new();
    headers.set("content-type", content_type);
    headers.set("cache-control", "no-store");
    if force_close {
        headers.set("connection", "close");
    }
    apply_security_headers(&state.config.security_headers, &mut headers);
    let final_body = if method == "HEAD" {
        headers.set("content-length", body.len().to_string());
        Vec::new()
    } else {
        body
    };
    InjectResponse::new(
        status,
        default_status_message(status).to_owned(),
        headers,
        final_body,
    )
}

pub(super) async fn handle_inject_request(
    state: Arc<ServerState>,
    inject_req: InjectRequest,
) -> InjectResponse {
    let _guard = ActiveRequestGuard::new(Arc::clone(&state));
    let started = Instant::now();

    let (method, url, headers, body) = inject_req.into_parts();
    let is_head = method == "HEAD";
    let header_bytes = headers_byte_len(&headers);
    let accept_encoding = headers.get("accept-encoding");
    let (req_id, req_id_header) = state.resolve_request_id(&headers);
    let body_limit = state.config.body_limit;

    if state.config.health.enabled {
        let path = url.split_once('?').map_or(url.as_str(), |(p, _)| p);
        let liveness_path = state.config.health.liveness_path.trim();
        let readiness_path = state.config.health.readiness_path.trim();
        if !liveness_path.is_empty() && path == liveness_path {
            let resp = if method != "GET" && method != "HEAD" {
                let mut h = Headers::new();
                h.set("allow", "GET, HEAD");
                apply_security_headers(&state.config.security_headers, &mut h);
                InjectResponse::new(405, default_status_message(405).to_owned(), h, Vec::new())
            } else {
                let report = HealthReport {
                    status: HealthStatus::Ok,
                    indicators: Vec::new(),
                };
                build_inject_probe_response(
                    &state,
                    &method,
                    headers.get_cow("accept").as_deref(),
                    200,
                    &report,
                    false,
                )
            };
            return resp;
        }
        if !readiness_path.is_empty() && readiness_path != liveness_path && path == readiness_path {
            let resp = if method != "GET" && method != "HEAD" {
                let mut h = Headers::new();
                h.set("allow", "GET, HEAD");
                apply_security_headers(&state.config.security_headers, &mut h);
                InjectResponse::new(405, default_status_message(405).to_owned(), h, Vec::new())
            } else if state.closing.load(Ordering::SeqCst) {
                let report = HealthReport {
                    status: HealthStatus::Draining,
                    indicators: Vec::new(),
                };
                build_inject_probe_response(
                    &state,
                    &method,
                    headers.get_cow("accept").as_deref(),
                    503,
                    &report,
                    true,
                )
            } else {
                let report = state
                    .health_registry
                    .evaluate_all(state.config.health.indicator_timeout_ms)
                    .await;
                let (status, force_close) = if report.status == HealthStatus::Ok {
                    (200, false)
                } else {
                    (503, true)
                };
                build_inject_probe_response(
                    &state,
                    &method,
                    headers.get_cow("accept").as_deref(),
                    status,
                    &report,
                    force_close,
                )
            };
            return resp;
        }
    }

    let res = Response::new();

    if state.config.max_header_bytes > 0 && header_bytes > state.config.max_header_bytes {
        let err = ServerError::from(
            HttpError::new(431, Some("Request Header Fields Too Large"))
                .with_code("REQUEST_HEADER_FIELDS_TOO_LARGE"),
        );
        let req = Request::new(method, url, headers, None, body_limit).with_id(req_id);
        state.handle_error(&req, &err, &res);
        let resp = build_inject_response(
            &state,
            &res,
            is_head,
            accept_encoding.as_deref(),
            req_id_header.map(|h| (h, req.id())),
        )
        .await;
        let status = resp.status();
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
        let resp = build_inject_response(
            &state,
            &res,
            is_head,
            accept_encoding.as_deref(),
            req_id_header.map(|h| (h, req_id.as_str())),
        )
        .await;
        let status = resp.status();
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

    let req = Request::new(method, url, headers, body, body_limit).with_id(req_id);
    let request_timeout_ms = state.config.request_timeout_ms;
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

    let resp = build_inject_response(
        &state,
        &res,
        is_head,
        accept_encoding.as_deref(),
        req_id_header.map(|h| (h, req.id())),
    )
    .await;
    let status = resp.status();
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

async fn build_inject_response(
    state: &ServerState,
    res: &Response,
    is_head: bool,
    accept_encoding: Option<&str>,
    request_id_header: Option<(&str, &str)>,
) -> InjectResponse {
    let (status, status_text, mut headers, raw_body, compression_override) = res.take_raw_parts();
    if let Some((header_name, req_id)) = request_id_header
        && !headers.has(header_name)
    {
        headers.set(header_name, req_id);
    }
    apply_security_headers(&state.config.security_headers, &mut headers);

    if is_head {
        let explicit_len = headers
            .get("content-length")
            .and_then(|v| v.trim().parse::<u64>().ok());
        if explicit_len.is_none()
            && let ResponseBody::Bytes(ref b) = raw_body
            && !b.is_empty()
            && status >= 200
            && !matches!(status, 204 | 304)
        {
            headers.set("content-length", b.len().to_string());
        }
        drop(raw_body);
        return InjectResponse::new(status, status_text, headers, Vec::new());
    }

    let body = match raw_body {
        ResponseBody::Empty => FinalizedBody::Empty,
        ResponseBody::Bytes(b) if b.is_empty() => FinalizedBody::Empty,
        ResponseBody::Bytes(b) => FinalizedBody::Bytes(b),
        ResponseBody::Stream(tee) => tee.into_body().await,
    };

    let chosen_encoding = if matches!(body, FinalizedBody::Empty) {
        None
    } else {
        let known_len = match &body {
            FinalizedBody::Empty => Some(0),
            FinalizedBody::Bytes(b) => Some(b.len() as u64),
            FinalizedBody::Stream(_) => headers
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

    let final_body = match (body, chosen_encoding) {
        (FinalizedBody::Bytes(raw), Some(encoding)) => {
            let raw_bytes = Bytes::from(raw);
            match compress_bytes_async(encoding, raw_bytes.clone()).await {
                Ok(compressed) => {
                    apply_compression_headers(&mut headers, encoding);
                    FinalizedBody::Bytes(compressed)
                }
                Err(_) => FinalizedBody::Bytes(Vec::from(raw_bytes)),
            }
        }
        (FinalizedBody::Stream(stream), Some(encoding)) => {
            apply_compression_headers(&mut headers, encoding);
            FinalizedBody::Stream(compress_stream(encoding, stream))
        }
        (other, _) => other,
    };

    let bytes = match final_body {
        FinalizedBody::Empty => Vec::new(),
        FinalizedBody::Bytes(b) => b,
        FinalizedBody::Stream(mut stream) => {
            let mut out = Vec::new();
            while let Some(item) = stream.next().await {
                match item {
                    Ok(chunk) => out.extend_from_slice(&chunk),
                    Err(_) => break,
                }
            }
            out
        }
    };

    InjectResponse::new(status, status_text, headers, bytes)
}
