use std::sync::Arc;

use futures_util::stream::StreamExt;

use crate::body::{Headers, Request};
use crate::inject::{InjectRequest, InjectResponse};

use super::dispatch::dispatch_http_request;
use super::pipeline::{
    PipelineBody, PipelineRequestMeta, PipelineResponse, evaluate_health_probe,
    execute_http_pipeline,
};
use super::state::ServerState;

fn headers_byte_len(headers: &Headers) -> usize {
    let mut total = 0usize;
    for (k, v) in headers.iter() {
        total = total.saturating_add(k.len() + v.len() + 4);
    }
    total
}

pub(super) async fn handle_inject_request(
    state: Arc<ServerState>,
    inject_req: InjectRequest,
) -> InjectResponse {
    let (method, url, headers, body) = inject_req.into_parts();

    // Evaluate health probes before acquiring `ActiveRequestGuard`, matching `ntex_adapter.rs`.
    let path = url.split_once('?').map_or(url.as_str(), |(p, _)| p);
    if let Some(probe_resp) =
        evaluate_health_probe(&state, path, &method, headers.get_cow("accept").as_deref()).await
    {
        return encode_inject_response(probe_resp).await;
    }

    let header_bytes = headers_byte_len(&headers);
    let resp = execute_http_pipeline(
        state,
        PipelineRequestMeta {
            method,
            url,
            headers,
            header_bytes,
        },
        move |method, url, headers, body_limit, req_id| {
            let req = Request::new(method, url, headers, body, body_limit).with_id(req_id);
            (req, ())
        },
        |state, req, res, ()| async move {
            dispatch_http_request(&state, &req, &res).await;
        },
    )
    .await;

    encode_inject_response(resp).await
}

async fn encode_inject_response(mut resp: PipelineResponse) -> InjectResponse {
    let bytes = match resp.body {
        PipelineBody::Empty => Vec::new(),
        PipelineBody::Head { content_length } => {
            if let Some(len) = content_length
                && !resp.headers.has("content-length")
            {
                resp.headers.set("content-length", len.to_string());
            }
            Vec::new()
        }
        PipelineBody::Bytes(bytes) => bytes,
        PipelineBody::Stream { mut stream, .. } => {
            let mut out = Vec::new();
            while let Some(item) = stream.next().await {
                match item {
                    Ok(chunk) => out.extend_from_slice(chunk.as_slice()),
                    Err(_) => break,
                }
            }
            out
        }
    };

    InjectResponse::new(resp.status, resp.status_text, resp.headers, bytes)
}
