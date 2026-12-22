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

const MAX_HTTP1_CHUNK_HEX_DIGITS: usize = 16;
pub const MAX_HTTP1_INTERIM_RESPONSES: usize = 8;
pub const HTTP1_READ_CHUNK_BYTES: usize = 16 * 1024;
const HTTP1_READ_BUF_CAPACITY: usize = 64 * 1024;

#[inline]
fn invalid_data(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

#[inline]
pub(super) fn unexpected_eof(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, msg)
}

#[inline]
fn strip_http1_line_ending(line: &str) -> &str {
    line.strip_suffix("\r\n")
        .or_else(|| line.strip_suffix('\n'))
        .unwrap_or(line)
}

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

impl Http1BodyReadErr {
    pub(super) fn into_http_error(self, method: &str, url: &str) -> HttpError {
        match self {
            Self::Aborted(reason) => HttpError::aborted(reason),
            Self::TimedOut(ms) => HttpError::timeout(method, url, ms),
            Self::Io(io_err) => HttpError::network(method, url, Some(Arc::new(io_err))),
        }
    }
}

fn validate_header_line<'a>(
    line: &'a str,
    header_count: &mut usize,
    total_header_bytes: &mut usize,
) -> Result<Option<(&'a str, &'a str)>, io::Error> {
    *total_header_bytes = total_header_bytes.saturating_add(line.len());
    if *total_header_bytes > MAX_HTTP1_HEADER_BYTES {
        return Err(invalid_data(
            "HTTP/1.1 response headers exceed maximum size",
        ));
    }
    if line == "\r\n" || line == "\n" {
        return Ok(None);
    }
    *header_count += 1;
    if *header_count > MAX_HTTP1_HEADERS {
        return Err(invalid_data(
            "HTTP/1.1 response exceeds maximum header count",
        ));
    }
    let trimmed = strip_http1_line_ending(line);
    let (k, raw_v) = trimmed
        .split_once(':')
        .ok_or_else(|| invalid_data("malformed HTTP/1.1 response header"))?;
    if !is_valid_http_token(k) {
        return Err(invalid_data("invalid HTTP/1.1 response header name"));
    }
    if !is_valid_http_field_value(raw_v) {
        return Err(invalid_data("invalid HTTP/1.1 response header value"));
    }
    Ok(Some((k, raw_v.trim_matches([' ', '\t']))))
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
        let status_line = read_line_bounded(&mut reader, MAX_HTTP1_LINE_BYTES)
            .await?
            .ok_or_else(|| unexpected_eof("proxy closed connection before response"))?;
        let trimmed = status_line.trim_end_matches(['\r', '\n']);
        let mut parts = trimmed.splitn(3, ' ');
        let version = parts.next().unwrap_or("");
        if version != "HTTP/1.1" && version != "HTTP/1.0" {
            return Err(invalid_data("invalid HTTP version in status line"));
        }
        let status_str = parts.next().unwrap_or("");
        if status_str.len() != 3 || !status_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid_data("invalid HTTP status code"));
        }
        let status: u16 = status_str
            .parse()
            .map_err(|_| invalid_data("invalid HTTP status code"))?;
        if !(100..=599).contains(&status) {
            return Err(invalid_data("invalid HTTP status code"));
        }
        if status == 101 {
            return Err(invalid_data("unexpected 101 Switching Protocols response"));
        }
        if (100..=199).contains(&status) {
            interim_count += 1;
            if interim_count > MAX_HTTP1_INTERIM_RESPONSES {
                return Err(invalid_data(
                    "HTTP/1.1 response exceeds maximum interim response count",
                ));
            }
            loop {
                let line = read_line_bounded(&mut reader, MAX_HTTP1_LINE_BYTES)
                    .await?
                    .ok_or_else(|| {
                        unexpected_eof("proxy closed connection before end of interim headers")
                    })?;
                if validate_header_line(&line, &mut header_count, &mut total_header_bytes)?
                    .is_none()
                {
                    break;
                }
            }
            continue;
        }
        break (
            version == "HTTP/1.1",
            status,
            parts.next().unwrap_or("").to_owned(),
        );
    };

    let mut headers = HttpHeaders::new();
    let mut content_length: Option<usize> = None;
    let mut has_transfer_encoding = false;
    let mut saw_chunked = false;
    let mut last_te_is_chunked = false;

    loop {
        let line = read_line_bounded(&mut reader, MAX_HTTP1_LINE_BYTES)
            .await?
            .ok_or_else(|| unexpected_eof("proxy closed connection before end of headers"))?;
        let Some((k, v)) = validate_header_line(&line, &mut header_count, &mut total_header_bytes)?
        else {
            break;
        };
        if k.eq_ignore_ascii_case("content-length") {
            for part in v.split(',') {
                let digits = part.trim_matches([' ', '\t']);
                if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(invalid_data("invalid Content-Length header"));
                }
                let parsed = digits
                    .parse::<usize>()
                    .map_err(|_| invalid_data("Content-Length header exceeds supported range"))?;
                if let Some(prev) = content_length {
                    if prev != parsed {
                        return Err(invalid_data("conflicting Content-Length headers"));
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
                    return Err(invalid_data("invalid Transfer-Encoding header"));
                }
                let is_chunked = coding.eq_ignore_ascii_case("chunked");
                if is_chunked {
                    if saw_chunked {
                        return Err(invalid_data("duplicate chunked Transfer-Encoding"));
                    }
                    saw_chunked = true;
                }
                last_te_is_chunked = is_chunked;
            }
        }
        headers.append(k, v);
    }

    if has_transfer_encoding && content_length.is_some() {
        return Err(invalid_data(
            "conflicting Transfer-Encoding and Content-Length headers",
        ));
    }

    let resp_conn_close = headers.get_all("connection").iter().any(|v| {
        v.split(',')
            .any(|t| t.trim_matches([' ', '\t']).eq_ignore_ascii_case("close"))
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
        (Some(sig), Some(ms)) => tokio::select! {
            res = fut => res.map_err(Http1BodyReadErr::Io),
            _ = tokio::time::sleep(Duration::from_millis(ms)) => Err(Http1BodyReadErr::TimedOut(ms)),
            reason = sig.cancelled() => Err(Http1BodyReadErr::Aborted(reason)),
        },
        (Some(sig), None) => tokio::select! {
            res = fut => res.map_err(Http1BodyReadErr::Io),
            reason = sig.cancelled() => Err(Http1BodyReadErr::Aborted(reason)),
        },
        (None, Some(ms)) => tokio::select! {
            res = fut => res.map_err(Http1BodyReadErr::Io),
            _ = tokio::time::sleep(Duration::from_millis(ms)) => Err(Http1BodyReadErr::TimedOut(ms)),
        },
        (None, None) => fut.await.map_err(Http1BodyReadErr::Io),
    }
}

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
    Ok((n > 0).then(|| buf.split().freeze()))
}

async fn stream_http1_body_inner<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    framing: Http1BodyFraming,
    signal: Option<&AbortSignal>,
    body_timeout_ms: Option<u64>,
    chunk_tx: &mpsc::Sender<Result<Bytes, HttpError>>,
) -> Result<bool, Http1BodyReadErr> {
    let mut read_buf = BytesMut::with_capacity(HTTP1_READ_BUF_CAPACITY);
    match framing {
        Http1BodyFraming::Empty => Ok(true),
        Http1BodyFraming::Chunked => loop {
            let size_line = read_http1_io_with_abort(
                signal,
                body_timeout_ms,
                read_line_bounded(reader, MAX_HTTP1_LINE_BYTES),
            )
            .await?
            .ok_or_else(|| {
                Http1BodyReadErr::Io(unexpected_eof("unexpected EOF while reading chunk size"))
            })?;

            let hex = size_line.trim().split(';').next().unwrap_or("").trim();
            if hex.is_empty()
                || hex.len() > MAX_HTTP1_CHUNK_HEX_DIGITS
                || !hex.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(Http1BodyReadErr::Io(invalid_data("invalid chunk size")));
            }
            let size = usize::from_str_radix(hex, 16)
                .map_err(|_| Http1BodyReadErr::Io(invalid_data("invalid chunk size")))?;

            if size == 0 {
                let mut trailer_count = 0usize;
                let mut trailer_bytes = 0usize;
                loop {
                    let line = read_http1_io_with_abort(
                        signal,
                        body_timeout_ms,
                        read_line_bounded(reader, MAX_HTTP1_LINE_BYTES),
                    )
                    .await?
                    .ok_or_else(|| {
                        Http1BodyReadErr::Io(unexpected_eof("unexpected EOF in chunked trailer"))
                    })?;
                    trailer_bytes = trailer_bytes.saturating_add(line.len());
                    if trailer_bytes > MAX_HTTP1_HEADER_BYTES {
                        return Err(Http1BodyReadErr::Io(invalid_data(
                            "chunked trailers exceed maximum size",
                        )));
                    }
                    if line == "\r\n" || line == "\n" {
                        return Ok(true);
                    }
                    trailer_count += 1;
                    if trailer_count > MAX_HTTP1_HEADERS {
                        return Err(Http1BodyReadErr::Io(invalid_data(
                            "chunked trailers exceed maximum count",
                        )));
                    }
                }
            }

            let mut remaining = size;
            while remaining > 0 {
                let to_read = remaining.min(HTTP1_READ_CHUNK_BYTES);
                let chunk = read_http1_chunk_zero_copy(
                    reader,
                    &mut read_buf,
                    to_read,
                    signal,
                    body_timeout_ms,
                )
                .await?
                .ok_or_else(|| {
                    Http1BodyReadErr::Io(unexpected_eof(
                        "unexpected EOF while reading chunked response body",
                    ))
                })?;
                remaining -= chunk.len();
                if chunk_tx.send(Ok(chunk)).await.is_err() {
                    return Ok(false);
                }
            }

            let mut crlf = [0u8; 2];
            read_http1_io_with_abort(signal, body_timeout_ms, reader.read_exact(&mut crlf)).await?;
            if crlf != *b"\r\n" {
                return Err(Http1BodyReadErr::Io(invalid_data(
                    "missing CRLF after chunk data",
                )));
            }
        },
        Http1BodyFraming::ContentLength(mut remaining) => {
            while remaining > 0 {
                let to_read = remaining.min(HTTP1_READ_CHUNK_BYTES);
                let chunk = read_http1_chunk_zero_copy(
                    reader,
                    &mut read_buf,
                    to_read,
                    signal,
                    body_timeout_ms,
                )
                .await?
                .ok_or_else(|| {
                    Http1BodyReadErr::Io(unexpected_eof(
                        "unexpected EOF while reading HTTP/1.1 response body",
                    ))
                })?;
                remaining -= chunk.len();
                if chunk_tx.send(Ok(chunk)).await.is_err() {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        Http1BodyFraming::CloseDelimited => loop {
            let Some(chunk) = read_http1_chunk_zero_copy(
                reader,
                &mut read_buf,
                HTTP1_READ_CHUNK_BYTES,
                signal,
                body_timeout_ms,
            )
            .await?
            else {
                return Ok(false);
            };
            if chunk_tx.send(Ok(chunk)).await.is_err() {
                return Ok(false);
            }
        },
    }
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
    match stream_http1_body_inner(reader, framing, signal, body_timeout_ms, chunk_tx).await {
        Ok(completed) => completed,
        Err(err) => {
            let _ = chunk_tx.send(Err(err.into_http_error(method, url))).await;
            false
        }
    }
}
