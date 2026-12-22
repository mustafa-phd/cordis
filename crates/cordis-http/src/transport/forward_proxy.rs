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

use super::http1::{
    Http1BodyFraming, read_http1_io_with_abort, read_http1_response_head, stream_http1_body,
    unexpected_eof,
};
use super::pool::{
    DEFAULT_CONNECT_TIMEOUT_MS, DEFAULT_HEADERS_TIMEOUT_MS, INLINE_BUFFER_MAX_BYTES,
    is_event_stream_headers, validate_request_headers,
};

const MAX_FORWARD_PROXY_IDLE_CONNS: usize = 32;
const FORWARD_PROXY_IDLE_TTL: Duration = Duration::from_secs(60);

pub struct HttpForwardProxyConn {
    proxy_host: String,
    proxy_port: u16,
    proxy_auth: Option<String>,
    idle: Rc<RefCell<VecDeque<(TcpStream, Instant)>>>,
}

impl HttpForwardProxyConn {
    pub fn new(proxy_url: &str) -> Result<Self, io::Error> {
        let parsed = crate::socks::parse_http_proxy_url(proxy_url)?;
        Ok(Self {
            proxy_host: parsed.host,
            proxy_port: parsed.port,
            proxy_auth: parsed.auth,
            idle: Rc::new(RefCell::new(VecDeque::new())),
        })
    }

    fn evict_stale(queue: &mut VecDeque<(TcpStream, Instant)>, now: Instant) {
        while queue
            .front()
            .is_some_and(|(_, ts)| now.duration_since(*ts) >= FORWARD_PROXY_IDLE_TTL)
        {
            queue.pop_front();
        }
    }

    fn take_idle(&self) -> Option<TcpStream> {
        let mut queue = self.idle.borrow_mut();
        Self::evict_stale(&mut queue, Instant::now());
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

    #[doc(hidden)]
    pub fn idle_len(&self) -> usize {
        self.idle.borrow().len()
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

pub fn format_chunk_header(len: usize, buf: &mut [u8; 18]) -> &[u8] {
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

pub async fn write_all_vectored<W: AsyncWrite + Unpin, const N: usize>(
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

#[inline]
fn should_strip_forward_proxy_header(name: &str, req_conn_close: bool) -> bool {
    name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || (req_conn_close && name.eq_ignore_ascii_case("connection"))
}

pub fn serialize_forward_proxy_request_head(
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
    let include_conn = req_conn_close || !headers.contains("connection");
    let include_cl = !is_stream
        && (body_len > 0
            || method.eq_ignore_ascii_case("POST")
            || method.eq_ignore_ascii_case("PUT")
            || method.eq_ignore_ascii_case("PATCH"));

    let mut raw_req =
        Vec::with_capacity(method.len() + wire_request_target.len() + host_header.len() + 128);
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
        raw_req.extend_from_slice(if req_conn_close {
            b"Connection: close\r\n"
        } else {
            b"Connection: keep-alive\r\n"
        });
    }
    for (k, v) in headers.iter() {
        if should_strip_forward_proxy_header(k, req_conn_close) {
            continue;
        }
        raw_req.extend_from_slice(k.as_bytes());
        raw_req.extend_from_slice(b": ");
        raw_req.extend_from_slice(v.as_bytes());
        raw_req.extend_from_slice(b"\r\n");
    }
    if is_stream {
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
    let out = sanitize_parsed_url(&rewritten);
    if !is_valid_request_target(&out) {
        return Err(HttpError::config_error("invalid HTTP request-target"));
    }
    Ok(out)
}

pub async fn execute_http_forward_proxy(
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
                    .any(|a| is_blocked_ip(a.ip(), init.allow_loopback))
            {
                return Err(HttpError::config_error(format!(
                    "{SSRF_BLOCKED_PREFIX} blocked IP address"
                )));
            }
            rewrite_request_target_to_ip(url, addrs[0])?
        }
        None if init.block_private_ips => {
            let validated = dns_cache
                .resolve_url_with_loopback(url, init.allow_loopback)
                .await
                .map_err(|e| {
                    HttpError::config_error(format!(
                        "{SSRF_BLOCKED_PREFIX} {}",
                        e.sanitized_reason()
                    ))
                })?;
            rewrite_request_target_to_ip(url, validated[0])?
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
        (None, init.body.encode_buffered()?.1)
    };

    let req_conn_close = init.keep_alive == Some(false)
        || (!use_idle_pool && init.keep_alive != Some(true))
        || init
            .headers
            .get_all("connection")
            .iter()
            .any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close")));

    let raw_req = serialize_forward_proxy_request_head(
        &init.method,
        &wire_request_target,
        &host_header,
        fwd.proxy_auth.as_deref(),
        &init.headers,
        req_conn_close,
        (!is_stream).then_some(body_bytes.len()),
    );

    let connect_timeout_ms = init.connect_timeout.unwrap_or(DEFAULT_CONNECT_TIMEOUT_MS);
    let headers_timeout_ms = init.headers_timeout.unwrap_or(DEFAULT_HEADERS_TIMEOUT_MS);
    let body_timeout_ms = init.body_timeout.filter(|&ms| ms > 0);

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
                        TcpStream::connect(&addr).await
                    } else {
                        tokio::time::timeout(
                            Duration::from_millis(connect_timeout_ms),
                            TcpStream::connect(&addr),
                        )
                        .await
                        .map_err(|_| {
                            HttpError::timeout(&init.method, url.as_str(), connect_timeout_ms)
                        })?
                    }
                    .map_err(|e| {
                        HttpError::network(&init.method, url.as_str(), Some(Arc::new(e)))
                    })?;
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
                        write_all_vectored(&mut tcp, [size_hdr, chunk.as_ref(), b"\r\n"])
                            .await
                            .map_err(|e| {
                                HttpError::network(&init.method, url.as_str(), Some(Arc::new(e)))
                            })?;
                    }
                }
                async {
                    tcp.write_all(b"0\r\n\r\n").await?;
                    tcp.flush().await
                }
                .await
                .map_err(|e| HttpError::network(&init.method, url.as_str(), Some(Arc::new(e))))?;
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
        while offset < len {
            match read_http1_io_with_abort(
                init.signal.as_ref(),
                body_timeout_ms,
                reader.read(&mut buf[offset..]),
            )
            .await
            {
                Ok(0) => {
                    let err = HttpError::network(
                        &init.method,
                        &display_url,
                        Some(Arc::new(unexpected_eof(
                            "unexpected EOF while reading HTTP/1.1 response body",
                        ))),
                    );
                    return Ok(HttpResponse::streaming(
                        head.status,
                        head.status_text,
                        head.headers,
                        stream::once(async move { Err(err) }),
                    )
                    .with_url(display_url));
                }
                Ok(n) => offset += n,
                Err(err) => {
                    let http_err = err.into_http_error(&init.method, &display_url);
                    return Ok(HttpResponse::streaming(
                        head.status,
                        head.status_text,
                        head.headers,
                        stream::once(async move { Err(http_err) }),
                    )
                    .with_url(display_url));
                }
            }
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
    let response_url = display_url.clone();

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
                &display_url,
                &chunk_tx,
            ) => done,
        };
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
