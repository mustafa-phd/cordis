use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use crate::config::HttpHeaders;
use crate::error::HttpError;
use crate::events::AbortSignal;
use crate::wire::{
    MAX_HTTP1_HEADER_BYTES, MAX_HTTP1_HEADERS, MAX_HTTP1_LINE_BYTES, read_line_bounded,
};

/// Maximum number of hex digits allowed in an HTTP/1.1 chunk-size line.
const MAX_HTTP1_CHUNK_HEX_DIGITS: usize = 16;
/// Fixed scratch slice size used for incremental body reads (16 KiB).
const HTTP1_READ_SCRATCH_BYTES: usize = 16 * 1024;

pub(super) enum Http1BodyFraming {
    Empty,
    Chunked,
    ContentLength(usize),
    CloseDelimited,
}

pub(super) struct Http1ResponseHead {
    pub(super) reader: BufReader<TcpStream>,
    pub(super) status: u16,
    pub(super) status_text: String,
    pub(super) headers: HttpHeaders,
    pub(super) framing: Http1BodyFraming,
    pub(super) keep_alive: bool,
}

pub(super) enum Http1BodyReadErr {
    Aborted(String),
    TimedOut(u64),
    Io(io::Error),
}

pub(super) async fn read_http1_response_head(
    tcp: TcpStream,
    method: &str,
    req_conn_close: bool,
) -> Result<Http1ResponseHead, io::Error> {
    let mut reader = BufReader::new(tcp);
    let Some(status_line) = read_line_bounded(&mut reader, MAX_HTTP1_LINE_BYTES).await? else {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "proxy closed connection before response",
        ));
    };

    let trimmed = status_line.trim_end_matches(&['\r', '\n'][..]);
    let mut parts = trimmed.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid HTTP status line",
        ));
    }
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP status line"))?;
    let status_text = parts.next().unwrap_or("").to_owned();

    let mut headers = HttpHeaders::new();
    let mut header_count = 0usize;
    let mut total_header_bytes = 0usize;
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut has_transfer_encoding = false;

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
        let trimmed_line = line.trim_end_matches(&['\r', '\n'][..]);
        let Some((raw_k, raw_v)) = trimmed_line.split_once(':') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed HTTP/1.1 response header",
            ));
        };
        let k = raw_k.trim();
        let v = raw_v.trim();
        if k.eq_ignore_ascii_case("content-length") {
            for part in v.split(',') {
                let digits = part.trim();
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
            if v.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
        }
        headers.append(k, v);
    }

    let resp_conn_close = headers.get_all("connection").iter().any(|v| {
        v.split(',')
            .any(|token| token.trim().eq_ignore_ascii_case("close"))
    });

    let framing = if method.eq_ignore_ascii_case("HEAD") || status == 204 || status == 304 {
        Http1BodyFraming::Empty
    } else if is_chunked {
        Http1BodyFraming::Chunked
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
        && version != "HTTP/1.0"
        && !(has_transfer_encoding && content_length.is_some())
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

/// Streams an HTTP/1.1 response body into `chunk_tx`.
/// Returns `true` ONLY when the framed body finished cleanly and the socket is reusable.
pub(super) async fn stream_http1_body(
    reader: &mut BufReader<TcpStream>,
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

    let mut scratch = [0u8; HTTP1_READ_SCRATCH_BYTES];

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
                let to_read = remaining.min(scratch.len());
                let n = match read_http1_io_with_abort(
                    signal,
                    body_timeout_ms,
                    reader.read(&mut scratch[..to_read]),
                )
                .await
                {
                    Ok(0) => {
                        send_err(Http1BodyReadErr::Io(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "unexpected EOF while reading chunked response body",
                        )))
                        .await;
                        return false;
                    }
                    Ok(n) => n,
                    Err(e) => {
                        send_err(e).await;
                        return false;
                    }
                };
                remaining -= n;
                if chunk_tx
                    .send(Ok(Bytes::copy_from_slice(&scratch[..n])))
                    .await
                    .is_err()
                {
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
                let to_read = remaining.min(scratch.len());
                let n = match read_http1_io_with_abort(
                    signal,
                    body_timeout_ms,
                    reader.read(&mut scratch[..to_read]),
                )
                .await
                {
                    Ok(0) => {
                        send_err(Http1BodyReadErr::Io(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "unexpected EOF while reading HTTP/1.1 response body",
                        )))
                        .await;
                        return false;
                    }
                    Ok(n) => n,
                    Err(e) => {
                        send_err(e).await;
                        return false;
                    }
                };
                remaining -= n;
                if chunk_tx
                    .send(Ok(Bytes::copy_from_slice(&scratch[..n])))
                    .await
                    .is_err()
                {
                    return false;
                }
            }
            true
        }
        Http1BodyFraming::CloseDelimited => loop {
            let n =
                match read_http1_io_with_abort(signal, body_timeout_ms, reader.read(&mut scratch))
                    .await
                {
                    Ok(0) => return false,
                    Ok(n) => n,
                    Err(e) => {
                        send_err(e).await;
                        return false;
                    }
                };
            if chunk_tx
                .send(Ok(Bytes::copy_from_slice(&scratch[..n])))
                .await
                .is_err()
            {
                return false;
            }
        },
    }
}
