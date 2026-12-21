use std::io;
use std::net::Ipv6Addr;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use percent_encoding::percent_decode_str;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use url::Url;

use crate::wire::{
    MAX_HTTP1_HEADER_BYTES, MAX_HTTP1_HEADERS, MAX_HTTP1_LINE_BYTES, is_valid_http_field_value,
    is_valid_http_host,
};

/// Parsed components of an HTTP proxy URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedHttpProxy {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) auth: Option<String>,
}

/// Parses an HTTP proxy URL into host, port (falling back to scheme default or `8080`),
/// and an optional `Basic` `Proxy-Authorization` header value with percent-decoded credentials.
pub(crate) fn parse_http_proxy_url(proxy_url: &str) -> Result<ParsedHttpProxy, io::Error> {
    let parsed = Url::parse(proxy_url).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid proxy URL: {e}"),
        )
    })?;
    let host = parsed
        .host_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "proxy URL missing host"))?
        .to_owned();
    let port = parsed.port_or_known_default().unwrap_or(8080);
    let auth = if !parsed.username().is_empty() || parsed.password().is_some() {
        let user = percent_decode_str(parsed.username())
            .decode_utf8_lossy()
            .into_owned();
        let pass = parsed
            .password()
            .map(|p| percent_decode_str(p).decode_utf8_lossy().into_owned())
            .unwrap_or_default();
        let token = BASE64_STANDARD.encode(format!("{user}:{pass}"));
        Some(format!("Basic {token}"))
    } else {
        None
    };
    Ok(ParsedHttpProxy { host, port, auth })
}

/// Opens a TCP connection to an HTTP proxy and negotiates `CONNECT dest_host:dest_port HTTP/1.1`.
pub async fn open_http_connect_stream(
    proxy_host: &str,
    proxy_port: u16,
    proxy_auth: Option<&str>,
    dest_host: &str,
    dest_port: u16,
    timeout: Duration,
) -> Result<TcpStream, io::Error> {
    validate_connect_inputs(dest_host, proxy_auth)?;
    let fut = async {
        let addr = format_host_port(proxy_host, proxy_port);
        let stream = TcpStream::connect(&addr).await?;
        negotiate_http_connect(stream, proxy_auth, dest_host, dest_port).await
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP CONNECT proxy timeout"))?
}

pub(super) fn validate_connect_inputs(
    dest_host: &str,
    proxy_auth: Option<&str>,
) -> Result<(), io::Error> {
    if !is_valid_http_host(dest_host) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid HTTP CONNECT destination host",
        ));
    }
    if let Some(auth) = proxy_auth
        && !is_valid_http_field_value(auth)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid HTTP CONNECT Proxy-Authorization value",
        ));
    }
    Ok(())
}

/// Reads a single `\n`-terminated UTF-8 line directly from `stream` without exceeding
/// `max_bytes` and without consuming any bytes past `\n` (preserving pipelined bytes
/// queued immediately after the HTTP CONNECT header terminator).
async fn read_line_bounded_exact(
    stream: &mut TcpStream,
    max_bytes: usize,
) -> Result<Option<String>, io::Error> {
    let mut line = Vec::new();
    let mut peek_buf = [0u8; 1024];
    loop {
        let n = stream.peek(&mut peek_buf).await?;
        if n == 0 {
            if line.is_empty() {
                return Ok(None);
            }
            break;
        }
        let chunk = &peek_buf[..n];
        if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
            let take_len = pos + 1;
            if line.len().saturating_add(take_len) > max_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP/1.1 response line exceeds maximum length",
                ));
            }
            let start = line.len();
            line.resize(start + take_len, 0);
            stream.read_exact(&mut line[start..]).await?;
            break;
        }
        if line.len().saturating_add(n) > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP/1.1 response line exceeds maximum length",
            ));
        }
        let start = line.len();
        line.resize(start + n, 0);
        stream.read_exact(&mut line[start..]).await?;
    }
    String::from_utf8(line)
        .map(Some)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in HTTP/1.1 line"))
}

/// Negotiates an HTTP `CONNECT` tunnel on an already-connected proxy TCP stream.
pub async fn negotiate_http_connect(
    mut stream: TcpStream,
    proxy_auth: Option<&str>,
    dest_host: &str,
    dest_port: u16,
) -> Result<TcpStream, io::Error> {
    validate_connect_inputs(dest_host, proxy_auth)?;
    let authority = format_host_port(dest_host, dest_port);
    let mut req = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: keep-alive\r\n"
    );
    if let Some(auth) = proxy_auth {
        req.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let Some(status_line) = read_line_bounded_exact(&mut stream, MAX_HTTP1_LINE_BYTES).await?
    else {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "HTTP CONNECT proxy closed connection unexpectedly",
        ));
    };

    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid HTTP CONNECT response: {}", status_line.trim()),
            )
        })?;

    // Drain remaining response headers until blank line with strict bounds and zero over-read.
    let mut header_count = 0usize;
    let mut total_header_bytes = 0usize;
    loop {
        let Some(line) = read_line_bounded_exact(&mut stream, MAX_HTTP1_LINE_BYTES).await? else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "HTTP CONNECT proxy closed connection before end of headers",
            ));
        };
        total_header_bytes = total_header_bytes.saturating_add(line.len());
        if total_header_bytes > MAX_HTTP1_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP CONNECT response headers exceed maximum size",
            ));
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        header_count += 1;
        if header_count > MAX_HTTP1_HEADERS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP CONNECT response exceeds maximum header count",
            ));
        }
    }

    if !(200..300).contains(&status_code) {
        return Err(io::Error::other(format!(
            "HTTP CONNECT proxy rejected tunnel with status {status_code}"
        )));
    }

    Ok(stream)
}

pub(super) fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

pub(super) fn format_host_port(host: &str, port: u16) -> String {
    let clean = strip_ipv6_brackets(host);
    if clean.parse::<Ipv6Addr>().is_ok() {
        format!("[{clean}]:{port}")
    } else {
        format!("{clean}:{port}")
    }
}
