use super::dispatch::{check_early_reject_native, execute_http_pipeline_native};
use super::{DispatchSnapshot, Res, ServerState};
use crate::request::{IncomingBody, NativeChunkAcc, Request};
use crate::response::{FinalizedBody, HttpResponseData, NativeBody};
use crate::{Headers, NativeBytes, ServerError};
use cordis_core::lock::into_inner;
use futures_util::{Stream, StreamExt};
use ntex::http::{ConnectionType, HttpServiceConfig, KeepAlive};
use ntex::web::{self, HttpResponse};
use ntex::{SharedCfg, time::Seconds};
use std::sync::{Arc, LazyLock, atomic::Ordering};
use tokio::sync::{mpsc, oneshot};

fn bytes_into_native(data: bytes::Bytes) -> NativeBytes {
  if data.is_empty() { NativeBytes::new() } else { NativeBytes::from(Vec::from(data)) }
}

fn extend_ntex_headers(dst: &mut ntex::http::HeaderMap, src: ntex::http::HeaderMap) {
  if dst.is_empty() {
    *dst = src;
    return;
  }
  for (k, v) in src.iter() {
    dst.append(k.clone(), v.clone());
  }
}

pub(super) fn run_ntex(
  st: Arc<ServerState>, listener: std::net::TcpListener, #[cfg(feature = "tls")] tls: Option<ntex::tls::server::TlsServerConfig>, workers: usize,
  rtx: oneshot::Sender<Result<(ntex::server::Server, ntex::rt::System), String>>,
) {
  ntex::rt::System::new("cordis-server", ntex::rt::DefaultRuntime).block_on(async move {
    let secs = |ms: u64| Seconds(ms.div_ceil(1000).min(u16::MAX as u64) as u16);
    let ka = if st.config.keep_alive_ms == 0 { KeepAlive::Disabled } else { KeepAlive::Timeout(secs(st.config.keep_alive_ms)) };
    let mut hcfg = HttpServiceConfig::new().set_request_target_validation(true).set_request_target_normalization(false).set_keepalive(ka).set_client_timeout(secs(st.config.client_request_timeout_ms));
    if st.config.max_header_bytes > 65_535 {
      hcfg = hcfg.set_max_buf_size(st.config.max_header_bytes.saturating_add(4096));
    }
    let (scfg, sf) = (SharedCfg::new("cordis-server").add(hcfg), Arc::clone(&st));
    let mut b = web::HttpServer::new(async move |_| {
      let s = Arc::clone(&sf);
      let cache = std::rc::Rc::new(std::cell::RefCell::new((0u64, s.load_dispatch())));
      ntex::service::fn_service(move |r: ntex::http::Request| {
        let (s, ver) = (Arc::clone(&s), s.dispatch_ver.load(Ordering::Acquire));
        let snap = {
          let mut c = cache.borrow_mut();
          if c.0 != ver {
            (c.0, c.1) = (ver, s.load_dispatch());
          }
          Arc::clone(&c.1)
        };
        async move { Ok::<_, ntex::http::error::HttpError>(handle_ntex_request(s, snap, r).await) }
      })
    })
    .workers(workers)
    .disable_signals();
    if st.config.max_connections > 0 {
      b = b.max_connections(st.config.max_connections);
    }
    #[cfg(feature = "tls")]
    let res = match tls.as_ref() {
      Some(t) => b.listen_tls(listener, t, ntex::tls::Rustls, scfg),
      None => b.listen(listener, scfg),
    };
    #[cfg(not(feature = "tls"))]
    let res = b.listen(listener, scfg);
    match res {
      Ok(b) => {
        let srv = b.run();
        let _ = rtx.send(Ok((srv.clone(), ntex::rt::System::current())));
        let _ = srv.await;
      }
      Err(e) => {
        let _ = rtx.send(Err(e.to_string()));
      }
    }
  });
}

fn poll_ntex_body_eager(mut payload: ntex::http::Payload) -> Result<IncomingBody, (Option<NativeBytes>, ntex::http::Payload)> {
  const EAGER_BODY_CAP: usize = 64 * 1024;
  if matches!(payload, ntex::http::Payload::None) {
    return Ok(IncomingBody::Empty);
  }
  let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
  let mut acc = NativeChunkAcc::default();
  loop {
    match std::pin::Pin::new(&mut payload).poll_next(&mut cx) {
      std::task::Poll::Ready(None) => return Ok(acc.finish().map_or(IncomingBody::Empty, IncomingBody::Buffered)),
      std::task::Poll::Ready(Some(Err(e))) => {
        let err = ServerError::internal(format!("payload read: {e}"));
        return Ok(match acc.finish() {
          Some(c) => IncomingBody::NativeStream(Box::pin(futures_util::stream::iter([Ok(c), Err(err)]))),
          None => IncomingBody::NativeStream(Box::pin(futures_util::stream::once(async move { Err(err) }))),
        });
      }
      std::task::Poll::Ready(Some(Ok(chunk))) => {
        acc.push(chunk);
        if acc.total >= EAGER_BODY_CAP {
          return Err((acc.finish(), payload));
        }
      }
      std::task::Poll::Pending => return Err((acc.finish(), payload)),
    }
  }
}

fn spawn_ntex_body_stream(pre: Option<NativeBytes>, mut payload: ntex::http::Payload) -> IncomingBody {
  let (tx, mut rx) = mpsc::channel::<Res<ntex::util::Bytes>>(4);
  ntex::rt::spawn(async move {
    if let Some(c) = pre
      && tx.send(Ok(c)).await.is_err()
    {
      return;
    }
    while let Ok(permit) = tx.reserve().await {
      let next = payload.next();
      let closed = tx.closed();
      futures_util::pin_mut!(next, closed);
      let Some(c) = (match futures_util::future::select(next, closed).await {
        futures_util::future::Either::Left((item, _)) => item,
        futures_util::future::Either::Right(_) => break,
      }) else {
        break;
      };
      permit.send(c.map_err(|e| ServerError::internal(format!("payload read: {e}"))));
    }
  });
  IncomingBody::NativeStream(Box::pin(futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx))))
}

async fn handle_ntex_request(state: Arc<ServerState>, snap: Arc<DispatchSnapshot>, mut nreq: ntex::http::Request) -> HttpResponse {
  let hbytes = if state.config.max_header_bytes > 0 { nreq.headers().iter().fold(0usize, |acc, (k, v)| acc.saturating_add(k.as_str().len() + v.as_bytes().len() + 4)) } else { 0 };
  if let Some((early, native)) = check_early_reject_native(&state, hbytes) {
    return encode_ntex_response(early, native);
  }
  let peer_ip = nreq.peer_addr().map(|a| a.ip());
  let inc = match poll_ntex_body_eager(nreq.take_payload()) {
    Ok(ready) => ready,
    Err((pre, payload)) => spawn_ntex_body_stream(pre, payload),
  };
  let uri = nreq.uri().path_and_query().as_str().to_owned();
  let headers = Headers::from_ntex_owned(std::mem::take(nreq.headers_mut()));
  let req = Request::from_ntex(nreq.method().as_str(), uri, headers, inc, state.config.body_limit, peer_ip);
  let (resp, native) = execute_http_pipeline_native(&state, &snap, req, hbytes).await;
  encode_ntex_response(resp, native)
}

fn static_reason_phrase(text: &str) -> Option<&'static str> {
  static REASONS: LazyLock<std::collections::HashSet<&'static str>> =
    LazyLock::new(|| (100..=599).filter_map(|code| ntex::http::StatusCode::from_u16(code).ok().and_then(|s| s.canonical_reason())).collect());
  REASONS.get(text).copied()
}

type NtexBoxErr = std::rc::Rc<dyn std::error::Error>;

fn encode_ntex_stream<S>(mut b: ntex::http::ResponseBuilder, stream: S, content_length: Option<u64>) -> HttpResponse
where
  S: Stream<Item = Res<NativeBytes>> + Unpin + 'static,
{
  use ntex::http::body::{Body, SizedStream};
  match content_length {
    Some(0) => b.body(NativeBytes::new()),
    Some(len) => {
      let guarded = futures_util::stream::unfold((Some(stream), len), |(strm, mut rem)| async move {
        let mut s = strm?;
        loop {
          match s.next().await {
            Some(Ok(c)) if c.is_empty() => continue,
            Some(Ok(c)) if c.len() as u64 > rem => {
              return Some((Err(std::rc::Rc::new(std::io::Error::other("response stream exceeded content-length")) as NtexBoxErr), (None, 0)));
            }
            Some(Ok(c)) => {
              rem -= c.len() as u64;
              return Some((Ok(c), (Some(s), rem)));
            }
            Some(Err(e)) => return Some((Err(std::rc::Rc::new(e) as NtexBoxErr), (None, 0))),
            None if rem > 0 => {
              return Some((Err(std::rc::Rc::new(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "response stream truncated")) as NtexBoxErr), (None, 0)));
            }
            None => return None,
          }
        }
      });
      b.body(Body::from_message(SizedStream::new(len, Box::pin(guarded))))
    }
    None => b.streaming(stream.map(|x| x.map_err(|e| std::io::Error::other(e.to_string())))),
  }
}

fn encode_ntex_response(resp: HttpResponseData, native: Option<NativeBody>) -> HttpResponse {
  use ntex::{
    http::body::{Body, SizedStream},
    util::Bytes as NB,
  };
  let status_code = resp.status_code();
  let mut b = HttpResponse::builder(status_code);
  if let Some(text) = resp.status_text.as_deref()
    && status_code.canonical_reason() != Some(text)
    && let Some(reason) = static_reason_phrase(text)
  {
    b.reason(reason);
  }
  let mut hdrs = resp.headers.into_ntex();
  let close = resp.force_close || hdrs.get_all(ntex::http::header::CONNECTION).any(|v| v.as_bytes().eq_ignore_ascii_case(b"close"));
  let (native_stream_cl, keep_zero_cl) = {
    let mut vals = hdrs.get_all(ntex::http::header::CONTENT_LENGTH);
    let single = vals.next().filter(|_| vals.next().is_none()).map(|v| v.as_bytes());
    let stream_cl = matches!(native, Some(NativeBody::Stream(_))).then(|| single.and_then(|b| std::str::from_utf8(b).ok()?.parse::<u64>().ok())).flatten();
    let keep_zero = native.is_none() && matches!(resp.body, FinalizedBody::Empty) && single == Some(b"0");
    (stream_cl, keep_zero)
  };
  if !keep_zero_cl {
    hdrs.remove(ntex::http::header::CONTENT_LENGTH);
  }
  let mut r = match native {
    Some(NativeBody::Bytes(nb)) => b.body(nb),
    Some(NativeBody::Stream(ns)) => encode_ntex_stream(b, ns, native_stream_cl),
    None => match resp.body {
      FinalizedBody::Empty => b.build(),
      FinalizedBody::Head { content_length: Some(len) } => b.body(Body::from_message(SizedStream::new(len, futures_util::stream::empty::<Result<NB, NtexBoxErr>>()))),
      FinalizedBody::Head { content_length: None } => b.body(Body::None),
      FinalizedBody::Bytes(d) => b.body(bytes_into_native(d)),
      FinalizedBody::Stream { stream, content_length } => encode_ntex_stream(b, into_inner(stream).map(|x| x.map(bytes_into_native)), content_length),
    },
  };
  extend_ntex_headers(r.headers_mut(), hdrs);
  if close {
    r.head_mut().set_connection_type(ConnectionType::Close);
  }
  r
}
