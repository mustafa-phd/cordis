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
    MAX_HTTP1_HEADER_BYTES, MAX_HTTP1_HEADERS, MAX_HTTP1_LINE_BYTES, read_line_bounded,
};

/// Maximum number of hex digits allowed in an HTTP/1.1 chunk-size line.
const MAX_HTTP1_CHUNK_HEX_DIGITS: usize = 16;
/// Maximum bytes read per streaming HTTP/1.1 body chunk (16 KiB).
const HTTP1_READ_CHUNK_BYTES: usize = 16 * 1024;
/// Reusable `BytesMut` slab capacity (64 KiB) for zero-copy `split().freeze()` body reads.
const HTTP1_READ_BUF_CAPACITY: usize = 64 * 1024;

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
pub(super) async fn stream_http1_body<R: AsyncRead + Unpin>(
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[tokio::test]
    async fn stream_http1_body_zero_copy_reads_chunked_content_length_and_close_delimited() {
        // 1. Chunked with multi-chunk payload, chunk extension, and trailer.
        let part1 = vec![b'x'; HTTP1_READ_CHUNK_BYTES + 123];
        let part2 = b"tail-bytes".to_vec();
        let mut wire = Vec::new();
        wire.extend_from_slice(format!("{:x};ext=1\r\n", part1.len()).as_bytes());
        wire.extend_from_slice(&part1);
        wire.extend_from_slice(b"\r\n");
        wire.extend_from_slice(format!("{:x}\r\n", part2.len()).as_bytes());
        wire.extend_from_slice(&part2);
        wire.extend_from_slice(b"\r\n0\r\nX-Trailer: ok\r\n\r\n");

        let mut reader = BufReader::new(Cursor::new(wire));
        let (tx, mut rx) = mpsc::channel(16);
        let done = stream_http1_body(
            &mut reader,
            Http1BodyFraming::Chunked,
            None,
            None,
            "GET",
            "http://example.com/chunked",
            &tx,
        )
        .await;
        drop(tx);
        assert!(done);
        let mut out = Vec::new();
        while let Some(item) = rx.recv().await {
            out.extend_from_slice(&item.unwrap());
        }
        let mut expected = part1;
        expected.extend_from_slice(&part2);
        assert_eq!(out, expected);

        // 2. Content-Length across multiple 16 KiB reads without over-reading trailing bytes.
        let body = vec![b'y'; HTTP1_READ_CHUNK_BYTES * 2 + 77];
        let mut cl_wire = body.clone();
        cl_wire.extend_from_slice(b"NEXT_RESPONSE");
        let mut reader = BufReader::new(Cursor::new(cl_wire));
        let (tx, mut rx) = mpsc::channel(16);
        let done = stream_http1_body(
            &mut reader,
            Http1BodyFraming::ContentLength(body.len()),
            None,
            None,
            "GET",
            "http://example.com/cl",
            &tx,
        )
        .await;
        drop(tx);
        assert!(done);
        let mut out = Vec::new();
        while let Some(item) = rx.recv().await {
            out.extend_from_slice(&item.unwrap());
        }
        assert_eq!(out, body);
        let mut trailing = Vec::new();
        reader.read_to_end(&mut trailing).await.unwrap();
        assert_eq!(trailing, b"NEXT_RESPONSE");

        // 3. Close-delimited reads until EOF and marks socket non-reusable.
        let close_body = vec![b'z'; HTTP1_READ_CHUNK_BYTES + 55];
        let mut reader = BufReader::new(Cursor::new(close_body.clone()));
        let (tx, mut rx) = mpsc::channel(16);
        let done = stream_http1_body(
            &mut reader,
            Http1BodyFraming::CloseDelimited,
            None,
            None,
            "GET",
            "http://example.com/close",
            &tx,
        )
        .await;
        drop(tx);
        assert!(!done);
        let mut out = Vec::new();
        while let Some(item) = rx.recv().await {
            out.extend_from_slice(&item.unwrap());
        }
        assert_eq!(out, close_body);
    }
}
