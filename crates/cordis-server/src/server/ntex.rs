use super::dispatch::{check_early_reject_native, early_response_native, execute_http_pipeline_native, single_content_length};
use super::{DispatchSnapshot, Res, ServerState};
use crate::request::{IncomingBody, Request};
use crate::response::{FinalizedBody, HttpResponseData, NativeBody, ResponseTrailers, is_valid_trailer_field};
use crate::{Headers, NativeBytes, ServerError};
use cordis_core::lock::into_inner;
use cordis_http::bytes_to_native;
use futures_util::{Stream, StreamExt};
use ntex::http::{
  ConnectionType, HttpServiceConfig, KeepAlive, StatusCode, Version,
  body::{Body, SizedStream},
  header,
};
use ntex::web::{self, HttpResponse};
use ntex::{SharedCfg, time::Seconds};
use std::rc::Rc;
use std::sync::{Arc, LazyLock};
use tokio::sync::{mpsc, oneshot};

type NtexBoxErr = Rc<dyn std::error::Error>;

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
    let scfg = SharedCfg::new("cordis-server").add(hcfg);
    let sf = Arc::clone(&st);
    let mut b = web::HttpServer::new(async move |_| {
      let s = Arc::clone(&sf);
      ntex::service::fn_service(move |r: ntex::http::Request| {
        let s = Arc::clone(&s);
        let snap = s.load_dispatch();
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
  let mut acc = cordis_http::ChunkBatch::<NativeBytes>::default();
  loop {
    match std::pin::Pin::new(&mut payload).poll_next(&mut cx) {
      std::task::Poll::Ready(None) => return Ok(acc.into_option().map_or(IncomingBody::Empty, IncomingBody::Buffered)),
      std::task::Poll::Ready(Some(Err(e))) => {
        let err = ServerError::internal(format!("payload read: {e}"));
        return Ok(match acc.into_option() {
          Some(c) => IncomingBody::native_stream(Box::pin(futures_util::stream::iter([Ok(c), Err(err)]))),
          None => IncomingBody::native_stream(Box::pin(futures_util::stream::once(async move { Err(err) }))),
        });
      }
      std::task::Poll::Ready(Some(Ok(chunk))) => {
        acc.push(chunk);
        if acc.len() >= EAGER_BODY_CAP {
          return Err((acc.into_option(), payload));
        }
      }
      std::task::Poll::Pending => return Err((acc.into_option(), payload)),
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
  IncomingBody::native_stream(Box::pin(futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx))))
}

async fn handle_ntex_request(state: Arc<ServerState>, snap: Arc<DispatchSnapshot>, mut nreq: ntex::http::Request) -> HttpResponse {
  let version = nreq.version();
  let hbytes = if state.config.max_header_bytes > 0 { nreq.headers().iter().fold(0usize, |acc, (k, v)| acc.saturating_add(k.as_str().len() + v.as_bytes().len() + 4)) } else { 0 };
  if let Some((early, native)) = check_early_reject_native(&state, hbytes) {
    return encode_ntex_response(early, native, version);
  }
  let head_auth = nreq.head().authority();
  let uri_auth = nreq.uri().authority().map(|a| a.as_str());
  let close_hdr = version != Version::HTTP_2;
  let authority = match (head_auth, uri_auth) {
    (Some(a), Some(b)) if !a.eq_ignore_ascii_case(b) => {
      let (e, n) = early_response_native(400, b"Bad Request", close_hdr);
      return encode_ntex_response(e, n, version);
    }
    (a, b) => a.or(b),
  };
  let insert_host = match cordis_integrity::validate_authority_and_host(authority, nreq.headers().get_all(&header::HOST).map(|v| v.as_bytes())) {
    Ok(Some(auth)) if !nreq.headers().contains_key(&header::HOST) => header::HeaderValue::from_str(auth).ok(),
    Ok(_) => None,
    Err(_) => {
      let (e, n) = early_response_native(400, b"Bad Request", close_hdr);
      return encode_ntex_response(e, n, version);
    }
  };
  let (peer_ip, inc, uri) =
    (nreq.peer_addr().map(|a| a.ip()), poll_ntex_body_eager(nreq.take_payload()).unwrap_or_else(|(pre, p)| spawn_ntex_body_stream(pre, p)), nreq.uri().path_and_query().as_str().to_owned());
  let mut raw_headers = std::mem::take(nreq.headers_mut());
  if let Some(hv) = insert_host {
    raw_headers.insert(header::HOST, hv);
  }
  let req = Request::from_ntex(nreq.method().as_str(), uri, Headers::from_ntex_owned(raw_headers), inc, state.config.body_limit, peer_ip);
  let (resp, native) = execute_http_pipeline_native(&state, &snap, req, hbytes).await;
  encode_ntex_response(resp, native, version)
}

fn static_reason_phrase(text: &str) -> Option<&'static str> {
  static REASONS: LazyLock<std::collections::HashSet<&'static str>> = LazyLock::new(|| (100..=599).filter_map(|c| StatusCode::from_u16(c).ok().and_then(|s| s.canonical_reason())).collect());
  REASONS.get(text).copied()
}

#[inline]
fn is_bodyless_status(status: StatusCode) -> bool {
  status == StatusCode::NO_CONTENT || status == StatusCode::NOT_MODIFIED || (status.is_informational() && status != StatusCode::SWITCHING_PROTOCOLS)
}

#[inline]
fn format_chunk_header(mut n: usize, buf: &mut [u8; 18]) -> &[u8] {
  const HEX: &[u8; 16] = b"0123456789abcdef";
  let digits = if n == 0 { 1 } else { (n.ilog2() as usize / 4) + 1 };
  for pos in (0..digits).rev() {
    buf[pos] = HEX[n & 0xf];
    n >>= 4;
  }
  buf[digits] = b'\r';
  buf[digits + 1] = b'\n';
  &buf[..digits + 2]
}

fn encode_final_chunk_with_trailers(trailers: &ResponseTrailers) -> NativeBytes {
  let Some(hdrs) = trailers.get() else {
    return NativeBytes::from_static(b"0\r\n\r\n");
  };
  let mut cap = 5usize;
  for (k, v) in hdrs.iter() {
    if is_valid_trailer_field(k, v) {
      cap = cap.saturating_add(k.len() + v.len() + 4);
    }
  }
  if cap == 5 {
    return NativeBytes::from_static(b"0\r\n\r\n");
  }
  let mut buf = ntex::util::BytesMut::with_capacity(cap);
  buf.extend_from_slice(b"0\r\n");
  for (k, v) in hdrs.iter() {
    if is_valid_trailer_field(k, v) {
      buf.extend_from_slice(k.as_bytes());
      buf.extend_from_slice(b": ");
      buf.extend_from_slice(v.as_bytes());
      buf.extend_from_slice(b"\r\n");
    }
  }
  buf.extend_from_slice(b"\r\n");
  buf.freeze()
}

enum ChunkTrailerEmit {
  Poll,
  Data(NativeBytes),
  Crlf,
  Done,
}

struct ChunkedTrailerStream<S> {
  stream: S,
  trailers: ResponseTrailers,
  state: ChunkTrailerEmit,
}

impl<S: Stream<Item = Res<NativeBytes>> + Unpin> Stream for ChunkedTrailerStream<S> {
  type Item = Result<NativeBytes, std::io::Error>;

  fn poll_next(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Option<Self::Item>> {
    const SMALL_CHUNK_LIMIT: usize = 4096;
    let this = self.get_mut();
    match std::mem::replace(&mut this.state, ChunkTrailerEmit::Poll) {
      ChunkTrailerEmit::Done => {
        this.state = ChunkTrailerEmit::Done;
        std::task::Poll::Ready(None)
      }
      ChunkTrailerEmit::Data(chunk) => {
        this.state = ChunkTrailerEmit::Crlf;
        std::task::Poll::Ready(Some(Ok(chunk)))
      }
      ChunkTrailerEmit::Crlf => std::task::Poll::Ready(Some(Ok(NativeBytes::from_static(b"\r\n")))),
      ChunkTrailerEmit::Poll => loop {
        match std::pin::Pin::new(&mut this.stream).poll_next(cx) {
          std::task::Poll::Pending => return std::task::Poll::Pending,
          std::task::Poll::Ready(Some(Ok(chunk))) if chunk.is_empty() => continue,
          std::task::Poll::Ready(Some(Ok(chunk))) => {
            let mut hdr_buf = [0u8; 18];
            let hdr = format_chunk_header(chunk.len(), &mut hdr_buf);
            if chunk.len() <= SMALL_CHUNK_LIMIT {
              let mut framed = ntex::util::BytesMut::with_capacity(hdr.len() + chunk.len() + 2);
              framed.extend_from_slice(hdr);
              framed.extend_from_slice(&chunk);
              framed.extend_from_slice(b"\r\n");
              return std::task::Poll::Ready(Some(Ok(framed.freeze())));
            }
            this.state = ChunkTrailerEmit::Data(chunk);
            return std::task::Poll::Ready(Some(Ok(NativeBytes::copy_from_slice(hdr))));
          }
          std::task::Poll::Ready(Some(Err(e))) => {
            this.state = ChunkTrailerEmit::Done;
            return std::task::Poll::Ready(Some(Err(std::io::Error::other(e.to_string()))));
          }
          std::task::Poll::Ready(None) => {
            this.state = ChunkTrailerEmit::Done;
            return std::task::Poll::Ready(Some(Ok(encode_final_chunk_with_trailers(&this.trailers))));
          }
        }
      },
    }
  }
}

fn encode_chunked_with_trailers_stream<S: Stream<Item = Res<NativeBytes>> + Unpin + 'static>(stream: S, trailers: ResponseTrailers) -> ChunkedTrailerStream<S> {
  ChunkedTrailerStream { stream, trailers, state: ChunkTrailerEmit::Poll }
}

fn encode_ntex_stream<S: Stream<Item = Res<NativeBytes>> + Unpin + 'static>(mut b: ntex::http::ResponseBuilder, stream: S, content_length: Option<u64>) -> HttpResponse {
  match content_length {
    Some(0) => b.body(NativeBytes::new()),
    Some(len) => b.body(Body::from_message(SizedStream::new(
      len,
      Box::pin(futures_util::stream::unfold((Some(stream), len), |(strm, mut rem)| async move {
        let mut s = strm?;
        loop {
          match s.next().await {
            Some(Ok(c)) if c.is_empty() => continue,
            Some(Ok(c)) if c.len() as u64 > rem => return Some((Err(Rc::new(std::io::Error::other("response stream exceeded content-length")) as NtexBoxErr), (None, 0))),
            Some(Ok(c)) => {
              rem -= c.len() as u64;
              return Some((Ok(c), (Some(s), rem)));
            }
            Some(Err(e)) => return Some((Err(Rc::new(e) as NtexBoxErr), (None, 0))),
            None if rem > 0 => return Some((Err(Rc::new(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "response stream truncated")) as NtexBoxErr), (None, 0))),
            None => return None,
          }
        }
      })),
    ))),
    None => b.streaming(stream.map(|x| x.map_err(|e| std::io::Error::other(e.to_string())))),
  }
}

fn encode_ntex_response(mut resp: HttpResponseData, native: Option<NativeBody>, version: Version) -> HttpResponse {
  let status_code = resp.status_code();
  let bodyless = is_bodyless_status(status_code);
  let trailers = if bodyless || matches!(resp.body, FinalizedBody::Head { .. }) {
    resp.trailers = None;
    None
  } else {
    resp.trailers.take()
  };
  if trailers.is_some() && version != Version::HTTP_11 {
    let mut b = HttpResponse::builder(StatusCode::NOT_IMPLEMENTED);
    b.header(header::CONTENT_TYPE, "text/plain; charset=utf-8");
    return b.body(NativeBytes::from_static(b"streaming response trailers require HTTP/1.1"));
  }
  let mut b = HttpResponse::builder(status_code);
  if let Some(text) = resp.status_text.as_deref()
    && status_code.canonical_reason() != Some(text)
    && let Some(reason) = static_reason_phrase(text)
  {
    b.reason(reason);
  }
  let close = resp.force_close || (resp.headers.contains_ntex(&header::CONNECTION) && resp.headers.get_all_iter("connection").any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close"))));
  if let Some(trailers) = trailers {
    resp.headers.remove_ntex(&header::CONTENT_LENGTH);
    resp.headers.set_ntex_header(header::TRANSFER_ENCODING, header::HeaderValue::from_static("chunked"));
    let mut r = match native {
      Some(NativeBody::Stream(ns)) => b.streaming(encode_chunked_with_trailers_stream(ns, trailers)),
      Some(NativeBody::Bytes(nb)) => b.streaming(encode_chunked_with_trailers_stream(futures_util::stream::iter([Ok(nb)]), trailers)),
      None => match resp.body {
        FinalizedBody::Stream { stream, .. } => b.streaming(encode_chunked_with_trailers_stream(into_inner(stream).map(|x| x.map(bytes_to_native)), trailers)),
        FinalizedBody::Bytes(d) => b.streaming(encode_chunked_with_trailers_stream(futures_util::stream::iter([Ok(bytes_to_native(d))]), trailers)),
        FinalizedBody::Empty | FinalizedBody::Head { .. } => b.streaming(encode_chunked_with_trailers_stream(futures_util::stream::empty::<Res<NativeBytes>>(), trailers)),
      },
    };
    r.head_mut().no_chunking(true);
    if r.headers().is_empty() {
      *r.headers_mut() = resp.headers.into_ntex();
    } else {
      resp.headers.write_to_ntex(r.headers_mut());
    }
    if close {
      r.head_mut().set_connection_type(ConnectionType::Close);
    }
    return r;
  }
  let (native_stream_cl, keep_zero_cl) = if resp.headers.contains_ntex(&header::CONTENT_LENGTH) {
    let single = single_content_length(&resp.headers);
    (matches!(native, Some(NativeBody::Stream(_))).then_some(single).flatten(), native.is_none() && matches!(resp.body, FinalizedBody::Empty) && single == Some(0))
  } else {
    (None, false)
  };
  if !keep_zero_cl {
    resp.headers.remove_ntex(&header::CONTENT_LENGTH);
  }
  let mut r = if bodyless {
    b.body(Body::None)
  } else {
    match native {
      Some(NativeBody::Bytes(nb)) => b.body(nb),
      Some(NativeBody::Stream(ns)) => encode_ntex_stream(b, ns, native_stream_cl),
      None => match resp.body {
        FinalizedBody::Empty => b.build(),
        FinalizedBody::Head { content_length: Some(len) } => b.body(Body::from_message(SizedStream::new(len, futures_util::stream::empty::<Result<NativeBytes, NtexBoxErr>>()))),
        FinalizedBody::Head { content_length: None } => b.body(Body::None),
        FinalizedBody::Bytes(d) => b.body(bytes_to_native(d)),
        FinalizedBody::Stream { stream, content_length } => encode_ntex_stream(b, into_inner(stream).map(|x| x.map(bytes_to_native)), content_length),
      },
    }
  };
  if r.headers().is_empty() {
    *r.headers_mut() = resp.headers.into_ntex();
  } else {
    resp.headers.write_to_ntex(r.headers_mut());
  }
  if close {
    r.head_mut().set_connection_type(ConnectionType::Close);
  }
  r
}
