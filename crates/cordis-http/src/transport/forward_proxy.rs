use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::Future;
use std::io::{self, IoSlice, Write as _};
use std::rc::Rc;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::{StreamExt, stream};
use ntex::http::Method;
use ntex::http::header::HeaderValue;
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use url::Url;

use crate::body::HttpResponse;
use crate::config::{HttpHeaders, sanitize_parsed_url};
use crate::error::HttpError;
use crate::events::{AbortSignal, FetchInit};
use crate::ssrf::{SSRF_BLOCKED_PREFIX, SsrfDnsCache, is_blocked_ip};
use crate::wire::{
    is_valid_http_field_value, is_valid_http_host, is_valid_http_token, is_valid_request_target,
};

use super::connector::{
    DEFAULT_CONNECT_TIMEOUT_MS, DEFAULT_HEADERS_TIMEOUT_MS, INLINE_BUFFER_MAX_BYTES,
    is_event_stream_headers, validate_request_headers,
};
use super::http1::{
    Http1BodyFraming, Http1BodyReadErr, read_http1_io_with_abort, read_http1_response_head,
    stream_http1_body,
};

/// Maximum number of idle keep-alive sockets pooled per HTTP forward proxy.
const MAX_FORWARD_PROXY_IDLE_CONNS: usize = 32;
/// Maximum age of an idle keep-alive forward-proxy socket before eviction.
const FORWARD_PROXY_IDLE_TTL: Duration = Duration::from_secs(60);

/// Pooled HTTP/1.1 forward-proxy connection for plain `http://` requests through an HTTP proxy.
pub(super) struct HttpForwardProxyConn {
    proxy_host: String,
    proxy_port: u16,
    proxy_auth: Option<String>,
    /// Bounded LIFO queue of kept-alive TCP streams for reuse across concurrent requests.
    idle: Rc<RefCell<VecDeque<(TcpStream, Instant)>>>,
}

impl HttpForwardProxyConn {
    pub(super) fn new(proxy_url: &str) -> Result<Self, io::Error> {
        let parsed = crate::socks::parse_http_proxy_url(proxy_url)?;
        Ok(Self {
            proxy_host: parsed.host,
            proxy_port: parsed.port,
            proxy_auth: parsed.auth,
            idle: Rc::new(RefCell::new(VecDeque::new())),
        })
    }

    fn evict_stale(queue: &mut VecDeque<(TcpStream, Instant)>, now: Instant) {
        while let Some((_, ts)) = queue.front() {
            if now.duration_since(*ts) >= FORWARD_PROXY_IDLE_TTL {
                queue.pop_front();
            } else {
                break;
            }
        }
    }

    fn take_idle(&self) -> Option<TcpStream> {
        let now = Instant::now();
        let mut queue = self.idle.borrow_mut();
        Self::evict_stale(&mut queue, now);
        while let Some((stream, _)) = queue.pop_back() {
            let mut probe = [0u8; 1];
            match stream.try_read(&mut probe) {
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => return Some(stream),
                _ => drop(stream),
            }
        }
        None
    }

    fn put_idle(&self, stream: TcpStream) {
        let now = Instant::now();
        let mut queue = self.idle.borrow_mut();
        Self::evict_stale(&mut queue, now);
        while queue.len() >= MAX_FORWARD_PROXY_IDLE_CONNS {
            queue.pop_front();
        }
        queue.push_back((stream, now));
    }

    pub(super) fn close(&self) {
        self.idle.borrow_mut().clear();
    }
}

async fn race_abort<T, F>(signal: Option<&AbortSignal>, fut: F) -> Result<T, HttpError>
where
    F: Future<Output = Result<T, HttpError>>,
{
    if let Some(sig) = signal {
        tokio::select! {
            res = fut => res,
            reason = sig.cancelled() => Err(HttpError::aborted(reason)),
        }
    } else {
        fut.await
    }
}

/// Formats an HTTP/1.1 lowercase hex chunk-size header (`"<hex>\r\n"`) into a
/// fixed stack buffer with zero heap allocations.
fn format_chunk_header(len: usize, buf: &mut [u8; 18]) -> &[u8] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut tmp = [0u8; 16];
    let mut n = len;
    let mut digits = 0usize;
    loop {
        tmp[digits] = HEX[n & 0x0f];
        digits += 1;
        n >>= 4;
        if n == 0 {
            break;
        }
    }
    for i in 0..digits {
        buf[i] = tmp[digits - 1 - i];
    }
    buf[digits] = b'\r';
    buf[digits + 1] = b'\n';
    &buf[..digits + 2]
}

/// Writes all slices in `parts` using vectored I/O (`write_vectored`), cleanly
/// advancing across partial writes and slice boundaries without heap allocation.
async fn write_all_vectored<W: AsyncWrite + Unpin, const N: usize>(
    writer: &mut W,
    mut parts: [&[u8]; N],
) -> io::Result<()> {
    let mut start = 0usize;
    while start < N {
        while start < N && parts[start].is_empty() {
            start += 1;
        }
        if start == N {
            break;
        }
        let mut iov = [IoSlice::new(&[]); N];
        let count = N - start;
        for i in 0..count {
            iov[i] = IoSlice::new(parts[start + i]);
        }
        let written = writer.write_vectored(&iov[..count]).await?;
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "failed to write whole vectored buffer",
            ));
        }
        let mut remaining = written;
        while remaining > 0 && start < N {
            let len = parts[start].len();
            if remaining >= len {
                remaining -= len;
                start += 1;
            } else {
                parts[start] = &parts[start][remaining..];
                remaining = 0;
            }
        }
    }
    Ok(())
}

/// Serializes the HTTP/1.1 forward-proxy request line and headers into a single
/// pre-sized buffer without per-header temporary `String` allocations.
///
/// `buffered_body_len` is `None` for streaming chunked uploads and `Some(len)` for
/// buffered request bodies.
fn serialize_forward_proxy_request_head(
    method: &str,
    wire_request_target: &str,
    host_header: &str,
    proxy_auth: Option<&str>,
    headers: &HttpHeaders,
    req_conn_close: bool,
    buffered_body_len: Option<usize>,
) -> Vec<u8> {
    let is_stream = buffered_body_len.is_none();
    let body_len = buffered_body_len.unwrap_or(0);
    let include_host = !headers.contains("host");
    let include_proxy_auth = proxy_auth.is_some() && !headers.contains("proxy-authorization");
    let include_conn = !headers.contains("connection");
    let include_te = is_stream && !headers.contains("transfer-encoding");
    let include_cl = !is_stream && body_len > 0 && !headers.contains("content-length");

    let mut cap = method.len() + 1 + wire_request_target.len() + " HTTP/1.1\r\n".len() + 2;
    if include_host {
        cap += "Host: ".len() + host_header.len() + 2;
    }
    if include_proxy_auth && let Some(auth) = proxy_auth {
        cap += "Proxy-Authorization: ".len() + auth.len() + 2;
    }
    if include_conn {
        cap += if req_conn_close {
            "Connection: close\r\n".len()
        } else {
            "Connection: keep-alive\r\n".len()
        };
    }
    for (k, v) in headers.iter() {
        if is_stream && k.eq_ignore_ascii_case("content-length") {
            continue;
        }
        cap += k.len() + 2 + v.len() + 2;
    }
    if include_te {
        cap += "Transfer-Encoding: chunked\r\n".len();
    } else if include_cl {
        cap += "Content-Length: ".len() + 20 + 2;
    }

    let mut raw_req = Vec::with_capacity(cap);
    raw_req.extend_from_slice(method.as_bytes());
    raw_req.push(b' ');
    raw_req.extend_from_slice(wire_request_target.as_bytes());
    raw_req.extend_from_slice(b" HTTP/1.1\r\n");

    if include_host {
        raw_req.extend_from_slice(b"Host: ");
        raw_req.extend_from_slice(host_header.as_bytes());
        raw_req.extend_from_slice(b"\r\n");
    }
    if include_proxy_auth && let Some(auth) = proxy_auth {
        raw_req.extend_from_slice(b"Proxy-Authorization: ");
        raw_req.extend_from_slice(auth.as_bytes());
        raw_req.extend_from_slice(b"\r\n");
    }
    if include_conn {
        if req_conn_close {
            raw_req.extend_from_slice(b"Connection: close\r\n");
        } else {
            raw_req.extend_from_slice(b"Connection: keep-alive\r\n");
        }
    }
    for (k, v) in headers.iter() {
        if is_stream && k.eq_ignore_ascii_case("content-length") {
            continue;
        }
        raw_req.extend_from_slice(k.as_bytes());
        raw_req.extend_from_slice(b": ");
        raw_req.extend_from_slice(v.as_bytes());
        raw_req.extend_from_slice(b"\r\n");
    }
    if include_te {
        raw_req.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
    } else if include_cl {
        raw_req.extend_from_slice(b"Content-Length: ");
        let _ = write!(&mut raw_req, "{body_len}");
        raw_req.extend_from_slice(b"\r\n");
    }
    raw_req.extend_from_slice(b"\r\n");
    raw_req
}

fn rewrite_request_target_to_ip(
    url: &Url,
    target: std::net::SocketAddr,
) -> Result<String, HttpError> {
    let mut rewritten = url.clone();
    let _ = rewritten.set_username("");
    let _ = rewritten.set_password(None);
    rewritten.set_fragment(None);
    rewritten
        .set_ip_host(target.ip())
        .map_err(|_| HttpError::config_error("invalid validated IP host"))?;
    let port_opt = match (rewritten.scheme(), target.port()) {
        ("http", 80) | ("https", 443) => None,
        (_, p) => Some(p),
    };
    rewritten
        .set_port(port_opt)
        .map_err(|_| HttpError::config_error("invalid validated port"))?;
    Ok(sanitize_parsed_url(&rewritten))
}

pub(super) async fn execute_http_forward_proxy(
    fwd: &Rc<HttpForwardProxyConn>,
    dns_cache: &SsrfDnsCache,
    url: &Url,
    init: &FetchInit,
    use_idle_pool: bool,
) -> Result<HttpResponse, HttpError> {
    if !is_valid_http_token(&init.method) || Method::from_str(&init.method).is_err() {
        return Err(HttpError::config_error("invalid HTTP method"));
    }

    let host_header = match (url.host_str(), url.port()) {
        (Some(h), Some(p)) => format!("{h}:{p}"),
        (Some(h), None) => h.to_owned(),
        (None, _) => String::new(),
    };
    if !is_valid_http_host(&host_header) || HeaderValue::from_str(&host_header).is_err() {
        return Err(HttpError::config_error("invalid HTTP Host header"));
    }

    let display_url = sanitize_parsed_url(url);
    if !is_valid_request_target(&display_url) {
        return Err(HttpError::config_error("invalid HTTP request-target"));
    }

    let wire_request_target = match &init.pinned_addrs {
        Some(addrs) => {
            if addrs.is_empty() {
                return Err(HttpError::config_error(if init.block_private_ips {
                    format!("{SSRF_BLOCKED_PREFIX} pinned address list is empty")
                } else {
                    "pinned address list is empty".to_owned()
                }));
            }
            if init.block_private_ips
                && addrs
                    .iter()
                    .any(|addr| is_blocked_ip(addr.ip(), init.allow_loopback))
            {
                return Err(HttpError::config_error(format!(
                    "{SSRF_BLOCKED_PREFIX} blocked IP address"
                )));
            }
            let rewritten = rewrite_request_target_to_ip(url, addrs[0])?;
            if !is_valid_request_target(&rewritten) {
                return Err(HttpError::config_error("invalid HTTP request-target"));
            }
            rewritten
        }
        None if init.block_private_ips => {
            let validated = dns_cache
                .resolve_url_with_loopback(url, init.allow_loopback)
                .await
                .map_err(|err| {
                    HttpError::config_error(format!(
                        "{SSRF_BLOCKED_PREFIX} {}",
                        err.sanitized_reason()
                    ))
                })?;
            let rewritten = rewrite_request_target_to_ip(url, validated[0])?;
            if !is_valid_request_target(&rewritten) {
                return Err(HttpError::config_error("invalid HTTP request-target"));
            }
            rewritten
        }
        None => display_url.clone(),
    };

    if let Some(ref auth) = fwd.proxy_auth
        && (!is_valid_http_field_value(auth) || HeaderValue::from_str(auth).is_err())
    {
        return Err(HttpError::config_error(
            "invalid Proxy-Authorization header value",
        ));
    }

    let _ = validate_request_headers(&init.headers)?;

    let is_stream = init.body.is_stream();
    let (mut body_stream, body_bytes) = if is_stream {
        (
            Some(
                init.body
                    .take_stream()
                    .unwrap_or_else(|| Box::pin(stream::empty())),
            ),
            Bytes::new(),
        )
    } else {
        let (_, bytes) = init.body.encode_buffered()?;
        (None, bytes)
    };

    let req_conn_close = init.keep_alive == Some(false)
        || (!use_idle_pool && init.keep_alive != Some(true))
        || init.headers.get_all("connection").iter().any(|v| {
            v.split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("close"))
        });

    let raw_req = serialize_forward_proxy_request_head(
        &init.method,
        &wire_request_target,
        &host_header,
        fwd.proxy_auth.as_deref(),
        &init.headers,
        req_conn_close,
        if is_stream {
            None
        } else {
            Some(body_bytes.len())
        },
    );

    let connect_timeout_ms = init.connect_timeout.unwrap_or(DEFAULT_CONNECT_TIMEOUT_MS);
    let headers_timeout_ms = init.headers_timeout.unwrap_or(DEFAULT_HEADERS_TIMEOUT_MS);
    let body_timeout_ms = init.body_timeout.filter(|&ms| ms > 0);

    // Try reusing an idle pooled connection once; reconnect if stale (unless a single-use
    // streaming upload has already begun consuming/writing bytes).
    let io_fut = async {
        let mut reused = if use_idle_pool { fwd.take_idle() } else { None };
        let mut attempt_fresh = reused.is_none();
        let mut stream_started = false;
        loop {
            let mut tcp = match reused.take() {
                Some(s) => s,
                None => {
                    let addr = format!("{}:{}", fwd.proxy_host, fwd.proxy_port);
                    let s = if connect_timeout_ms == 0 {
                        TcpStream::connect(&addr).await.map_err(|e| {
                            HttpError::network(&init.method, url.as_str(), Some(Arc::new(e)))
                        })?
                    } else {
                        tokio::time::timeout(
                            Duration::from_millis(connect_timeout_ms),
                            TcpStream::connect(&addr),
                        )
                        .await
                        .map_err(|_| {
                            HttpError::timeout(&init.method, url.as_str(), connect_timeout_ms)
                        })?
                        .map_err(|e| {
                            HttpError::network(&init.method, url.as_str(), Some(Arc::new(e)))
                        })?
                    };
                    let _ = s.set_nodelay(true);
                    s
                }
            };

            let head_write_res = async {
                if !is_stream && !body_bytes.is_empty() {
                    write_all_vectored(&mut tcp, [raw_req.as_slice(), body_bytes.as_ref()]).await?;
                    tcp.flush().await
                } else {
                    tcp.write_all(&raw_req).await?;
                    if !is_stream {
                        tcp.flush().await
                    } else {
                        Ok(())
                    }
                }
            }
            .await;

            if let Err(err) = head_write_res {
                if !attempt_fresh && !stream_started {
                    attempt_fresh = true;
                    continue;
                }
                return Err(HttpError::network(
                    &init.method,
                    url.as_str(),
                    Some(Arc::new(err)),
                ));
            }

            if is_stream {
                stream_started = true;
                let mut chunk_hdr_buf = [0u8; 18];
                if let Some(mut stream_in) = body_stream.take() {
                    while let Some(item) = stream_in.next().await {
                        let chunk = item?;
                        if chunk.is_empty() {
                            continue;
                        }
                        let size_hdr = format_chunk_header(chunk.len(), &mut chunk_hdr_buf);
                        let write_chunk_res =
                            write_all_vectored(&mut tcp, [size_hdr, chunk.as_ref(), b"\r\n"]).await;
                        if let Err(err) = write_chunk_res {
                            return Err(HttpError::network(
                                &init.method,
                                url.as_str(),
                                Some(Arc::new(err)),
                            ));
                        }
                    }
                }
                let term_res = async {
                    tcp.write_all(b"0\r\n\r\n").await?;
                    tcp.flush().await
                }
                .await;
                if let Err(err) = term_res {
                    return Err(HttpError::network(
                        &init.method,
                        url.as_str(),
                        Some(Arc::new(err)),
                    ));
                }
            }

            let read_head_res = if headers_timeout_ms == 0 {
                read_http1_response_head(tcp, &init.method, req_conn_close)
                    .await
                    .map_err(Ok)
            } else {
                match tokio::time::timeout(
                    Duration::from_millis(headers_timeout_ms),
                    read_http1_response_head(tcp, &init.method, req_conn_close),
                )
                .await
                {
                    Ok(Ok(head)) => Ok(head),
                    Ok(Err(err)) => Err(Ok(err)),
                    Err(_) => Err(Err(HttpError::timeout(
                        &init.method,
                        url.as_str(),
                        headers_timeout_ms,
                    ))),
                }
            };

            match read_head_res {
                Ok(head) => return Ok(head),
                Err(Err(timeout_err)) => return Err(timeout_err),
                Err(Ok(err))
                    if !attempt_fresh
                        && !stream_started
                        && err.kind() != io::ErrorKind::InvalidData =>
                {
                    attempt_fresh = true;
                    continue;
                }
                Err(Ok(err)) => {
                    return Err(HttpError::network(
                        &init.method,
                        url.as_str(),
                        Some(Arc::new(err)),
                    ));
                }
            }
        }
    };

    let head = race_abort(init.signal.as_ref(), io_fut).await?;

    if matches!(head.framing, Http1BodyFraming::Empty) {
        if use_idle_pool && head.keep_alive && head.reader.buffer().is_empty() {
            fwd.put_idle(head.reader.into_inner());
        }
        return Ok(HttpResponse::empty(head.status, head.status_text)
            .with_url(display_url)
            .with_headers(head.headers));
    }

    if let Http1BodyFraming::ContentLength(len) = head.framing
        && len <= INLINE_BUFFER_MAX_BYTES
        && !is_event_stream_headers(&head.headers)
    {
        let mut reader = head.reader;
        let mut buf = vec![0u8; len];
        let mut offset = 0usize;
        let mut read_err: Option<HttpError> = None;

        while offset < len {
            match read_http1_io_with_abort(
                init.signal.as_ref(),
                body_timeout_ms,
                reader.read(&mut buf[offset..]),
            )
            .await
            {
                Ok(0) => {
                    read_err = Some(HttpError::network(
                        &init.method,
                        &display_url,
                        Some(Arc::new(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "unexpected EOF while reading HTTP/1.1 response body",
                        ))),
                    ));
                    break;
                }
                Ok(n) => offset += n,
                Err(err) => {
                    read_err = Some(match err {
                        Http1BodyReadErr::Aborted(reason) => HttpError::aborted(reason),
                        Http1BodyReadErr::TimedOut(ms) => {
                            HttpError::timeout(&init.method, &display_url, ms)
                        }
                        Http1BodyReadErr::Io(io_err) => {
                            HttpError::network(&init.method, &display_url, Some(Arc::new(io_err)))
                        }
                    });
                    break;
                }
            }
        }

        if let Some(err) = read_err {
            // Drop dirty socket without returning to idle pool.
            return Ok(HttpResponse::streaming(
                head.status,
                head.status_text,
                head.headers,
                stream::once(async move { Err(err) }),
            )
            .with_url(display_url));
        }

        if use_idle_pool && head.keep_alive && reader.buffer().is_empty() {
            fwd.put_idle(reader.into_inner());
        }
        return Ok(HttpResponse::new(head.status, head.status_text, buf)
            .with_headers(head.headers)
            .with_url(display_url));
    }

    let (chunk_tx, chunk_rx) = mpsc::channel::<Result<Bytes, HttpError>>(16);
    let fwd_pool = Rc::clone(fwd);
    let signal_for_body = init.signal.clone();
    let method_for_body = init.method.clone();
    let url_for_body = display_url;
    let response_url = url_for_body.clone();

    ntex::rt::spawn(async move {
        let mut reader = head.reader;
        let completed = tokio::select! {
            _ = chunk_tx.closed() => false,
            done = stream_http1_body(
                &mut reader,
                head.framing,
                signal_for_body.as_ref(),
                body_timeout_ms,
                &method_for_body,
                &url_for_body,
                &chunk_tx,
            ) => done,
        };

        // Return the socket to the idle pool ONLY after a clean keep-alive body completion
        // and BEFORE dropping `chunk_tx` so sequential callers immediately observe it.
        if use_idle_pool && completed && head.keep_alive && reader.buffer().is_empty() {
            fwd_pool.put_idle(reader.into_inner());
        }
    });

    let body_stream = stream::unfold(chunk_rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });

    Ok(
        HttpResponse::streaming(head.status, head.status_text, head.headers, body_stream)
            .with_url(response_url),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    struct MockVectoredWriter {
        written: Vec<u8>,
        max_per_call: usize,
        vectored_calls: usize,
        flush_calls: usize,
        return_zero: bool,
    }

    impl MockVectoredWriter {
        fn new(max_per_call: usize) -> Self {
            Self {
                written: Vec::new(),
                max_per_call,
                vectored_calls: 0,
                flush_calls: 0,
                return_zero: false,
            }
        }
    }

    impl AsyncWrite for MockVectoredWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.return_zero {
                return Poll::Ready(Ok(0));
            }
            let n = buf.len().min(self.max_per_call);
            self.written.extend_from_slice(&buf[..n]);
            Poll::Ready(Ok(n))
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            self.vectored_calls += 1;
            if self.return_zero {
                return Poll::Ready(Ok(0));
            }
            let mut remaining = self.max_per_call;
            let mut total = 0usize;
            for slice in bufs {
                if remaining == 0 {
                    break;
                }
                let take = slice.len().min(remaining);
                self.written.extend_from_slice(&slice[..take]);
                remaining -= take;
                total += take;
            }
            Poll::Ready(Ok(total))
        }

        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.flush_calls += 1;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn format_chunk_header_encodes_lowercase_hex_on_stack() {
        let mut buf = [0u8; 18];
        assert_eq!(format_chunk_header(1, &mut buf), b"1\r\n");
        assert_eq!(format_chunk_header(15, &mut buf), b"f\r\n");
        assert_eq!(format_chunk_header(16, &mut buf), b"10\r\n");
        assert_eq!(format_chunk_header(4096, &mut buf), b"1000\r\n");
        assert_eq!(format_chunk_header(0xdead_beef, &mut buf), b"deadbeef\r\n");
    }

    #[test]
    fn serialize_forward_proxy_request_head_matches_wire_format() {
        let mut headers = HttpHeaders::new();
        headers.set("X-Custom", "value");
        headers.set("Content-Length", "999");

        // Streaming request strips user Content-Length and adds Transfer-Encoding: chunked.
        let streamed = serialize_forward_proxy_request_head(
            "POST",
            "http://example.com/upload",
            "example.com",
            Some("Basic dXNlcjpwYXNz"),
            &headers,
            false,
            None,
        );
        let streamed_str = String::from_utf8(streamed).unwrap();
        assert_eq!(
            streamed_str,
            "POST http://example.com/upload HTTP/1.1\r\n\
             Host: example.com\r\n\
             Proxy-Authorization: Basic dXNlcjpwYXNz\r\n\
             Connection: keep-alive\r\n\
             X-Custom: value\r\n\
             Transfer-Encoding: chunked\r\n\r\n"
        );

        // Buffered request adds Content-Length when absent.
        let mut buffered_headers = HttpHeaders::new();
        buffered_headers.set("X-Trace", "123");
        let buffered = serialize_forward_proxy_request_head(
            "PUT",
            "http://example.com/item",
            "example.com",
            None,
            &buffered_headers,
            true,
            Some(42),
        );
        let buffered_str = String::from_utf8(buffered).unwrap();
        assert_eq!(
            buffered_str,
            "PUT http://example.com/item HTTP/1.1\r\n\
             Host: example.com\r\n\
             Connection: close\r\n\
             X-Trace: 123\r\n\
             Content-Length: 42\r\n\r\n"
        );
    }

    #[tokio::test]
    async fn write_all_vectored_issues_one_call_per_chunk_and_handles_partial_writes() {
        // Full write in one vectored call per chunk, flushed once after terminator.
        let mut writer = MockVectoredWriter::new(usize::MAX);
        let mut hdr_buf = [0u8; 18];
        let payload = vec![b'a'; 4096];
        for _ in 0..8 {
            let hdr = format_chunk_header(payload.len(), &mut hdr_buf);
            write_all_vectored(&mut writer, [hdr, payload.as_slice(), b"\r\n"])
                .await
                .unwrap();
        }
        writer.write_all(b"0\r\n\r\n").await.unwrap();
        writer.flush().await.unwrap();

        assert_eq!(writer.vectored_calls, 8);
        assert_eq!(writer.flush_calls, 1);
        assert!(writer.written.ends_with(b"0\r\n\r\n"));

        // Partial writes across slice boundaries (3 bytes at a time).
        let mut partial = MockVectoredWriter::new(3);
        let hdr = format_chunk_header(5, &mut hdr_buf);
        write_all_vectored(&mut partial, [hdr, b"hello", b"\r\n"])
            .await
            .unwrap();
        assert_eq!(partial.written, b"5\r\nhello\r\n");

        // WriteZero surfaces io::ErrorKind::WriteZero.
        let mut zero_writer = MockVectoredWriter::new(16);
        zero_writer.return_zero = true;
        let err = write_all_vectored(&mut zero_writer, [b"5\r\n", b"hello", b"\r\n"])
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WriteZero);
    }

    #[test]
    fn forward_proxy_pool_isolates_framing_errors_close_delimited_and_skips_1xx() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        let sys = ntex::rt::System::new("test-fwd-proxy-rfc9112", ntex::rt::DefaultRuntime);
        sys.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy_addr = listener.local_addr().unwrap();
            let accepts = Arc::new(AtomicUsize::new(0));
            let accepts_srv = Arc::clone(&accepts);

            let server = ntex::rt::spawn(async move {
                // Conn 1: 100 Continue + 103 Early Hints + 200 OK (keep-alive),
                // then reused for a second 200 OK, then receives a third request and
                // replies with invalid TE+CL (must drop socket, not pool).
                let (mut s1, _) = listener.accept().await.unwrap();
                accepts_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];

                let _ = s1.read(&mut buf).await.unwrap();
                s1.write_all(
                    b"HTTP/1.1 100 Continue\r\n\r\n\
                      HTTP/1.1 103 Early Hints\r\nLink: </app.js>; rel=preload\r\n\r\n\
                      HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst",
                )
                .await
                .unwrap();

                // Second request must reuse Conn 1.
                let _ = s1.read(&mut buf).await.unwrap();
                s1.write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nsecond\r\n0\r\n\r\n",
                )
                .await
                .unwrap();

                // Third request reuses Conn 1, receives TE + CL smuggling ambiguity.
                let _ = s1.read(&mut buf).await.unwrap();
                s1.write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
                )
                .await
                .unwrap();
                drop(s1);

                // Conn 2: fresh socket after framing error; sends whitespace before colon.
                let (mut s2, _) = listener.accept().await.unwrap();
                accepts_srv.fetch_add(1, Ordering::SeqCst);
                let _ = s2.read(&mut buf).await.unwrap();
                s2.write_all(b"HTTP/1.1 200 OK\r\nContent-Length : 2\r\n\r\nok")
                    .await
                    .unwrap();
                drop(s2);

                // Conn 3: fresh socket; sends Transfer-Encoding: xchunked (CloseDelimited).
                let (mut s3, _) = listener.accept().await.unwrap();
                accepts_srv.fetch_add(1, Ordering::SeqCst);
                let _ = s3.read(&mut buf).await.unwrap();
                s3.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: xchunked\r\n\r\nclose-body")
                    .await
                    .unwrap();
                let _ = s3.shutdown().await;
                drop(s3);

                // Conn 4: fresh socket; sends Content-Length: 2 with smuggled leftover bytes.
                let (mut s4, _) = listener.accept().await.unwrap();
                accepts_srv.fetch_add(1, Ordering::SeqCst);
                let _ = s4.read(&mut buf).await.unwrap();
                s4.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokSMUGGLED")
                    .await
                    .unwrap();
                // Keep socket open briefly so leftover bytes remain buffered.
                tokio::time::sleep(Duration::from_millis(50)).await;
                drop(s4);

                // Conn 5: fresh socket after leftover-bytes drop; clean response.
                let (mut s5, _) = listener.accept().await.unwrap();
                accepts_srv.fetch_add(1, Ordering::SeqCst);
                let _ = s5.read(&mut buf).await.unwrap();
                s5.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nclean")
                    .await
                    .unwrap();
                let _ = s5.shutdown().await;
            });

            let fwd = Rc::new(HttpForwardProxyConn::new(&format!("http://{proxy_addr}")).unwrap());
            let dns = SsrfDnsCache::default();
            let target = Url::parse("http://example.invalid/test").unwrap();
            let make_init = || FetchInit {
                method: "GET".to_owned(),
                headers: HttpHeaders::new(),
                body: crate::body::RequestBody::Empty,
                keep_alive: None,
                redirect: crate::config::RedirectMode::Follow,
                max_redirects: None,
                connect_timeout: None,
                headers_timeout: None,
                body_timeout: None,
                signal: None,
                proxy: None,
                pinned_addrs: None,
                block_private_ips: false,
                allow_loopback: false,
            };

            // 1. 100 + 103 + 200 OK -> succeeds and returns socket to idle pool.
            let resp1 = execute_http_forward_proxy(&fwd, &dns, &target, &make_init(), true)
                .await
                .unwrap();
            assert_eq!(resp1.status, 200);
            assert_eq!(resp1.text().await.unwrap(), "first");
            assert_eq!(fwd.idle.borrow().len(), 1);
            assert_eq!(accepts.load(Ordering::SeqCst), 1);

            // 2. Chunked 200 OK reuses Conn 1 and returns it to idle pool.
            let resp2 = execute_http_forward_proxy(&fwd, &dns, &target, &make_init(), true)
                .await
                .unwrap();
            assert_eq!(resp2.status, 200);
            assert_eq!(resp2.text().await.unwrap(), "second");
            assert_eq!(fwd.idle.borrow().len(), 1);
            assert_eq!(accepts.load(Ordering::SeqCst), 1);

            // 3. Conflicting TE + CL fails closed and leaves idle pool empty.
            let err3 = execute_http_forward_proxy(&fwd, &dns, &target, &make_init(), true)
                .await
                .unwrap_err();
            assert_eq!(err3.code(), Some(crate::error::HttpErrorCode::NetworkError));
            assert_eq!(fwd.idle.borrow().len(), 0);

            // 4. Whitespace before colon fails closed on a fresh socket and leaves pool empty.
            let err4 = execute_http_forward_proxy(&fwd, &dns, &target, &make_init(), true)
                .await
                .unwrap_err();
            assert_eq!(err4.code(), Some(crate::error::HttpErrorCode::NetworkError));
            assert_eq!(fwd.idle.borrow().len(), 0);
            assert_eq!(accepts.load(Ordering::SeqCst), 2);

            // 5. Transfer-Encoding: xchunked reads CloseDelimited body and does NOT pool socket.
            let resp5 = execute_http_forward_proxy(&fwd, &dns, &target, &make_init(), true)
                .await
                .unwrap();
            assert_eq!(resp5.status, 200);
            assert_eq!(resp5.text().await.unwrap(), "close-body");
            assert_eq!(fwd.idle.borrow().len(), 0);
            assert_eq!(accepts.load(Ordering::SeqCst), 3);

            // 6. Leftover buffered bytes prevent socket from re-entering idle pool.
            let resp6 = execute_http_forward_proxy(&fwd, &dns, &target, &make_init(), true)
                .await
                .unwrap();
            assert_eq!(resp6.status, 200);
            assert_eq!(resp6.text().await.unwrap(), "ok");
            assert_eq!(fwd.idle.borrow().len(), 0);
            assert_eq!(accepts.load(Ordering::SeqCst), 4);

            // 7. Subsequent request opens a fresh connection (Conn 5) cleanly.
            let resp7 = execute_http_forward_proxy(&fwd, &dns, &target, &make_init(), true)
                .await
                .unwrap();
            assert_eq!(resp7.status, 200);
            assert_eq!(resp7.text().await.unwrap(), "clean");
            assert_eq!(accepts.load(Ordering::SeqCst), 5);

            let _ = server.await;
        });
    }
}
