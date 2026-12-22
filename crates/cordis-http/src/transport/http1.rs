use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use crate::config::HttpHeaders;
use crate::error::HttpError;
use crate::events::AbortSignal;
use crate::wire::{
    MAX_HTTP1_HEADER_BYTES, MAX_HTTP1_HEADERS, MAX_HTTP1_LINE_BYTES, is_valid_http_field_value,
    is_valid_http_token, read_line_bounded,
};

#[inline]
fn strip_http1_line_ending(line: &str) -> &str {
    line.strip_suffix("\r\n")
        .or_else(|| line.strip_suffix('\n'))
        .unwrap_or(line)
}

/// Maximum number of hex digits allowed in an HTTP/1.1 chunk-size line.
const MAX_HTTP1_CHUNK_HEX_DIGITS: usize = 16;
/// Maximum number of `1xx` interim response heads skipped before the final response.
pub const MAX_HTTP1_INTERIM_RESPONSES: usize = 8;
/// Maximum bytes read per streaming HTTP/1.1 body chunk (16 KiB).
pub const HTTP1_READ_CHUNK_BYTES: usize = 16 * 1024;
/// Reusable `BytesMut` slab capacity (64 KiB) for zero-copy `split().freeze()` body reads.
const HTTP1_READ_BUF_CAPACITY: usize = 64 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum Http1BodyFraming {
    Empty,
    Chunked,
    ContentLength(usize),
    CloseDelimited,
}

pub struct Http1ResponseHead {
    pub(super) reader: BufReader<TcpStream>,
    pub status: u16,
    pub status_text: String,
    pub headers: HttpHeaders,
    pub framing: Http1BodyFraming,
    pub keep_alive: bool,
}

pub(super) enum Http1BodyReadErr {
    Aborted(String),
    TimedOut(u64),
    Io(io::Error),
}

pub async fn read_http1_response_head(
    tcp: TcpStream,
    method: &str,
    req_conn_close: bool,
) -> Result<Http1ResponseHead, io::Error> {
    let mut reader = BufReader::new(tcp);
    let mut header_count = 0usize;
    let mut total_header_bytes = 0usize;
    let mut interim_count = 0usize;

    let (is_http11, status, status_text) = loop {
        let Some(status_line) = read_line_bounded(&mut reader, MAX_HTTP1_LINE_BYTES).await? else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "proxy closed connection before response",
            ));
        };

        let trimmed = status_line.trim_end_matches(&['\r', '\n'][..]);
        let mut parts = trimmed.splitn(3, ' ');
        let version = parts.next().unwrap_or("");
        if version != "HTTP/1.1" && version != "HTTP/1.0" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid HTTP version in status line",
            ));
        }
        let status_str = parts.next().unwrap_or("");
        if status_str.len() != 3 || !status_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid HTTP status code",
            ));
        }
        let status: u16 = status_str
            .parse()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP status code"))?;
        if !(100..=599).contains(&status) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid HTTP status code",
            ));
        }

        if status == 101 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected 101 Switching Protocols response",
            ));
        }

        if (100..=199).contains(&status) {
            interim_count += 1;
            if interim_count > MAX_HTTP1_INTERIM_RESPONSES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP/1.1 response exceeds maximum interim response count",
                ));
            }
            loop {
                let Some(line) = read_line_bounded(&mut reader, MAX_HTTP1_LINE_BYTES).await? else {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "proxy closed connection before end of interim headers",
                    ));
                };
                total_header_bytes = total_header_bytes.saturating_add(line.len());
                if total_header_bytes > MAX_HTTP1_HEADER_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "HTTP/1.1 response headers exceed maximum size",
                    ));
                }
                if line == "\r\n" || line == "\n" {
                    break;
                }
                header_count += 1;
                if header_count > MAX_HTTP1_HEADERS {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "HTTP/1.1 response exceeds maximum header count",
                    ));
                }
                let trimmed_line = strip_http1_line_ending(&line);
                let Some((k, raw_v)) = trimmed_line.split_once(':') else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "malformed HTTP/1.1 response header",
                    ));
                };
                if !is_valid_http_token(k) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid HTTP/1.1 response header name",
                    ));
                }
                if !is_valid_http_field_value(raw_v) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid HTTP/1.1 response header value",
                    ));
                }
            }
            continue;
        }

        let is_http11 = version == "HTTP/1.1";
        let status_text = parts.next().unwrap_or("").to_owned();
        break (is_http11, status, status_text);
    };

    let mut headers = HttpHeaders::new();
    let mut content_length: Option<usize> = None;
    let mut has_transfer_encoding = false;
    let mut saw_chunked = false;
    let mut last_te_is_chunked = false;

    loop {
        let Some(line) = read_line_bounded(&mut reader, MAX_HTTP1_LINE_BYTES).await? else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "proxy closed connection before end of headers",
            ));
        };
        total_header_bytes = total_header_bytes.saturating_add(line.len());
        if total_header_bytes > MAX_HTTP1_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP/1.1 response headers exceed maximum size",
            ));
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        header_count += 1;
        if header_count > MAX_HTTP1_HEADERS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP/1.1 response exceeds maximum header count",
            ));
        }
        let trimmed_line = strip_http1_line_ending(&line);
        let Some((k, raw_v)) = trimmed_line.split_once(':') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed HTTP/1.1 response header",
            ));
        };
        if !is_valid_http_token(k) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid HTTP/1.1 response header name",
            ));
        }
        if !is_valid_http_field_value(raw_v) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid HTTP/1.1 response header value",
            ));
        }
        let v = raw_v.trim_matches([' ', '\t']);
        if k.eq_ignore_ascii_case("content-length") {
            for part in v.split(',') {
                let digits = part.trim_matches([' ', '\t']);
                if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid Content-Length header",
                    ));
                }
                let parsed = digits.parse::<usize>().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Content-Length header exceeds supported range",
                    )
                })?;
                if let Some(prev) = content_length {
                    if prev != parsed {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "conflicting Content-Length headers",
                        ));
                    }
                } else {
                    content_length = Some(parsed);
                }
            }
        } else if k.eq_ignore_ascii_case("transfer-encoding") {
            has_transfer_encoding = true;
            for part in v.split(',') {
                let coding = part.trim_matches([' ', '\t']);
                if !is_valid_http_token(coding) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid Transfer-Encoding header",
                    ));
                }
                let is_chunked = coding.eq_ignore_ascii_case("chunked");
                if is_chunked {
                    if saw_chunked {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "duplicate chunked Transfer-Encoding",
                        ));
                    }
                    saw_chunked = true;
                }
                last_te_is_chunked = is_chunked;
            }
        }
        headers.append(k, v);
    }

    if has_transfer_encoding && content_length.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "conflicting Transfer-Encoding and Content-Length headers",
        ));
    }

    let resp_conn_close = headers.get_all("connection").iter().any(|v| {
        v.split(',').any(|token| {
            token
                .trim_matches([' ', '\t'])
                .eq_ignore_ascii_case("close")
        })
    });

    let framing = if method.eq_ignore_ascii_case("HEAD") || status == 204 || status == 304 {
        Http1BodyFraming::Empty
    } else if has_transfer_encoding {
        if last_te_is_chunked {
            Http1BodyFraming::Chunked
        } else {
            Http1BodyFraming::CloseDelimited
        }
    } else if let Some(len) = content_length {
        if len == 0 {
            Http1BodyFraming::Empty
        } else {
            Http1BodyFraming::ContentLength(len)
        }
    } else {
        Http1BodyFraming::CloseDelimited
    };

    let keep_alive = !req_conn_close
        && !resp_conn_close
        && is_http11
        && !matches!(framing, Http1BodyFraming::CloseDelimited);

    Ok(Http1ResponseHead {
        reader,
        status,
        status_text,
        headers,
        framing,
        keep_alive,
    })
}

pub(super) async fn read_http1_io_with_abort<T, F>(
    signal: Option<&AbortSignal>,
    body_timeout_ms: Option<u64>,
    fut: F,
) -> Result<T, Http1BodyReadErr>
where
    F: Future<Output = io::Result<T>>,
{
    match (signal, body_timeout_ms) {
        (Some(sig), Some(ms)) => {
            tokio::select! {
                res = fut => res.map_err(Http1BodyReadErr::Io),
                _ = tokio::time::sleep(Duration::from_millis(ms)) => {
                    Err(Http1BodyReadErr::TimedOut(ms))
                }
                reason = sig.cancelled() => Err(Http1BodyReadErr::Aborted(reason)),
            }
        }
        (Some(sig), None) => {
            tokio::select! {
                res = fut => res.map_err(Http1BodyReadErr::Io),
                reason = sig.cancelled() => Err(Http1BodyReadErr::Aborted(reason)),
            }
        }
        (None, Some(ms)) => {
            tokio::select! {
                res = fut => res.map_err(Http1BodyReadErr::Io),
                _ = tokio::time::sleep(Duration::from_millis(ms)) => {
                    Err(Http1BodyReadErr::TimedOut(ms))
                }
            }
        }
        (None, None) => fut.await.map_err(Http1BodyReadErr::Io),
    }
}

/// Reads up to `max_bytes` from `reader` directly into reusable `BytesMut` storage
/// and emits a zero-copy `Bytes` slice via `split().freeze()`.
///
/// Returns `Ok(None)` on clean EOF.
async fn read_http1_chunk_zero_copy<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    buf: &mut BytesMut,
    max_bytes: usize,
    signal: Option<&AbortSignal>,
    body_timeout_ms: Option<u64>,
) -> Result<Option<Bytes>, Http1BodyReadErr> {
    if buf.capacity() < max_bytes {
        buf.reserve(HTTP1_READ_BUF_CAPACITY.max(max_bytes));
    }
    let mut limited = (&mut *buf).limit(max_bytes);
    let n =
        read_http1_io_with_abort(signal, body_timeout_ms, reader.read_buf(&mut limited)).await?;
    if n == 0 {
        return Ok(None);
    }
    Ok(Some(buf.split().freeze()))
}

/// Streams an HTTP/1.1 response body into `chunk_tx`.
/// Returns `true` ONLY when the framed body finished cleanly and the socket is reusable.
pub async fn stream_http1_body<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    framing: Http1BodyFraming,
    signal: Option<&AbortSignal>,
    body_timeout_ms: Option<u64>,
    method: &str,
    url: &str,
    chunk_tx: &mpsc::Sender<Result<Bytes, HttpError>>,
) -> bool {
    let send_err = |err: Http1BodyReadErr| async move {
        let http_err = match err {
            Http1BodyReadErr::Aborted(reason) => HttpError::aborted(reason),
            Http1BodyReadErr::TimedOut(ms) => HttpError::timeout(method, url, ms),
            Http1BodyReadErr::Io(io_err) => HttpError::network(method, url, Some(Arc::new(io_err))),
        };
        let _ = chunk_tx.send(Err(http_err)).await;
    };

    let mut read_buf = BytesMut::with_capacity(HTTP1_READ_BUF_CAPACITY);

    match framing {
        Http1BodyFraming::Empty => true,
        Http1BodyFraming::Chunked => loop {
            let size_line = match read_http1_io_with_abort(
                signal,
                body_timeout_ms,
                read_line_bounded(reader, MAX_HTTP1_LINE_BYTES),
            )
            .await
            {
                Ok(Some(line)) => line,
                Ok(None) => {
                    send_err(Http1BodyReadErr::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF while reading chunk size",
                    )))
                    .await;
                    return false;
                }
                Err(e) => {
                    send_err(e).await;
                    return false;
                }
            };

            let hex = size_line.trim().split(';').next().unwrap_or("").trim();
            if hex.is_empty()
                || hex.len() > MAX_HTTP1_CHUNK_HEX_DIGITS
                || !hex.bytes().all(|b| b.is_ascii_hexdigit())
            {
                send_err(Http1BodyReadErr::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid chunk size",
                )))
                .await;
                return false;
            }
            let size = match usize::from_str_radix(hex, 16) {
                Ok(s) => s,
                Err(_) => {
                    send_err(Http1BodyReadErr::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid chunk size",
                    )))
                    .await;
                    return false;
                }
            };

            if size == 0 {
                // Consume optional trailer headers and terminating CRLF.
                let mut trailer_count = 0usize;
                let mut trailer_bytes = 0usize;
                loop {
                    let trailer_line = match read_http1_io_with_abort(
                        signal,
                        body_timeout_ms,
                        read_line_bounded(reader, MAX_HTTP1_LINE_BYTES),
                    )
                    .await
                    {
                        Ok(Some(line)) => line,
                        Ok(None) => {
                            send_err(Http1BodyReadErr::Io(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "unexpected EOF in chunked trailer",
                            )))
                            .await;
                            return false;
                        }
                        Err(e) => {
                            send_err(e).await;
                            return false;
                        }
                    };
                    trailer_bytes = trailer_bytes.saturating_add(trailer_line.len());
                    if trailer_bytes > MAX_HTTP1_HEADER_BYTES {
                        send_err(Http1BodyReadErr::Io(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "chunked trailers exceed maximum size",
                        )))
                        .await;
                        return false;
                    }
                    if trailer_line == "\r\n" || trailer_line == "\n" {
                        return true;
                    }
                    trailer_count += 1;
                    if trailer_count > MAX_HTTP1_HEADERS {
                        send_err(Http1BodyReadErr::Io(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "chunked trailers exceed maximum count",
                        )))
                        .await;
                        return false;
                    }
                }
            }

            let mut remaining = size;
            while remaining > 0 {
                let to_read = remaining.min(HTTP1_READ_CHUNK_BYTES);
                let chunk = match read_http1_chunk_zero_copy(
                    reader,
                    &mut read_buf,
                    to_read,
                    signal,
                    body_timeout_ms,
                )
                .await
                {
                    Ok(Some(chunk)) => chunk,
                    Ok(None) => {
                        send_err(Http1BodyReadErr::Io(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "unexpected EOF while reading chunked response body",
                        )))
                        .await;
                        return false;
                    }
                    Err(e) => {
                        send_err(e).await;
                        return false;
                    }
                };
                remaining -= chunk.len();
                if chunk_tx.send(Ok(chunk)).await.is_err() {
                    return false;
                }
            }

            let mut crlf = [0u8; 2];
            match read_http1_io_with_abort(signal, body_timeout_ms, reader.read_exact(&mut crlf))
                .await
            {
                Ok(_) if crlf == *b"\r\n" => {}
                Ok(_) => {
                    send_err(Http1BodyReadErr::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "missing CRLF after chunk data",
                    )))
                    .await;
                    return false;
                }
                Err(e) => {
                    send_err(e).await;
                    return false;
                }
            }
        },
        Http1BodyFraming::ContentLength(mut remaining) => {
            while remaining > 0 {
                let to_read = remaining.min(HTTP1_READ_CHUNK_BYTES);
                let chunk = match read_http1_chunk_zero_copy(
                    reader,
                    &mut read_buf,
                    to_read,
                    signal,
                    body_timeout_ms,
                )
                .await
                {
                    Ok(Some(chunk)) => chunk,
                    Ok(None) => {
                        send_err(Http1BodyReadErr::Io(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "unexpected EOF while reading HTTP/1.1 response body",
                        )))
                        .await;
                        return false;
                    }
                    Err(e) => {
                        send_err(e).await;
                        return false;
                    }
                };
                remaining -= chunk.len();
                if chunk_tx.send(Ok(chunk)).await.is_err() {
                    return false;
                }
            }
            true
        }
        Http1BodyFraming::CloseDelimited => loop {
            let chunk = match read_http1_chunk_zero_copy(
                reader,
                &mut read_buf,
                HTTP1_READ_CHUNK_BYTES,
                signal,
                body_timeout_ms,
            )
            .await
            {
                Ok(Some(chunk)) => chunk,
                Ok(None) => return false,
                Err(e) => {
                    send_err(e).await;
                    return false;
                }
            };
            if chunk_tx.send(Ok(chunk)).await.is_err() {
                return false;
            }
        },
    }
}
