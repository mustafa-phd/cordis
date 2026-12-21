use std::collections::HashSet;

use ntex::io::IoBoxed;
use tokio::io::AsyncWriteExt;

use crate::body::HttpResponseData;
use crate::error::default_status_message;
use crate::http_util::{HOP_BY_HOP_HEADERS, collect_connection_tokens, is_valid_http_token};

const RESERVED_WS_HANDSHAKE_HEADERS: &[&str] = &[
    "content-length",
    "sec-websocket-accept",
    "sec-websocket-extensions",
    "sec-websocket-key",
    "sec-websocket-protocol",
    "sec-websocket-version",
];

/// Sanitizes custom `WsAcceptOptions` handshake headers:
/// - strips `\r` and `\n` characters from names and values
/// - drops empty or syntactically invalid header names
/// - blocks hop-by-hop headers (including tokens named in any `Connection` header)
/// - blocks reserved WebSocket handshake headers (`Sec-WebSocket-*`, `Upgrade`, `Connection`, `Content-Length`)
pub fn sanitize_ws_accept_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    let mut blocked: HashSet<String> = HOP_BY_HOP_HEADERS
        .iter()
        .chain(RESERVED_WS_HANDSHAKE_HEADERS.iter())
        .map(|s| (*s).to_owned())
        .collect();

    for (raw_name, raw_value) in headers {
        let clean_name: String = raw_name
            .chars()
            .filter(|&c| c != '\r' && c != '\n')
            .collect::<String>()
            .trim()
            .to_ascii_lowercase();
        if clean_name == "connection" {
            collect_connection_tokens(raw_value, &mut blocked);
        }
    }

    let mut sanitized = Vec::with_capacity(headers.len());
    for (raw_name, raw_value) in headers {
        let name: String = raw_name
            .chars()
            .filter(|&c| c != '\r' && c != '\n')
            .collect::<String>()
            .trim()
            .to_owned();
        if !is_valid_http_token(&name) || blocked.contains(&name.to_ascii_lowercase()) {
            continue;
        }
        let value: String = raw_value
            .chars()
            .filter(|&c| c != '\r' && c != '\n')
            .collect();
        sanitized.push((name, value));
    }
    sanitized
}

/// Formats a pre-accept WebSocket upgrade HTTP rejection response while stripping
/// all hop-by-hop headers (including header names listed in `Connection`),
/// setting `content-length` and `connection: close`.
pub fn format_upgrade_rejection(response: &HttpResponseData) -> Vec<u8> {
    let status = response.status;
    let raw_status_text = if response.status_text.is_empty() {
        default_status_message(status)
    } else {
        response.status_text.as_str()
    };
    let status_text: String = raw_status_text
        .chars()
        .filter(|&c| c != '\r' && c != '\n')
        .collect();

    let mut lines = Vec::new();
    if status_text.is_empty() {
        lines.push(format!("HTTP/1.1 {status}"));
    } else {
        lines.push(format!("HTTP/1.1 {status} {status_text}"));
    }

    let mut blocked: HashSet<String> = HOP_BY_HOP_HEADERS.iter().map(|s| (*s).to_owned()).collect();
    blocked.insert("content-length".to_owned());

    if let Some(conn) = response.headers.get("connection") {
        collect_connection_tokens(&conn, &mut blocked);
    }

    for (raw_name, raw_value) in response.headers.iter() {
        let name: String = raw_name
            .chars()
            .filter(|&c| c != '\r' && c != '\n')
            .collect::<String>()
            .trim()
            .to_owned();
        if name.is_empty() || blocked.contains(&name.to_ascii_lowercase()) {
            continue;
        }
        let value: String = raw_value
            .chars()
            .filter(|&c| c != '\r' && c != '\n')
            .collect();
        lines.push(format!("{name}: {value}"));
    }

    lines.push(format!("content-length: {}", response.body.len()));
    lines.push("connection: close".to_owned());

    let mut out = (lines.join("\r\n") + "\r\n\r\n").into_bytes();
    out.extend_from_slice(&response.body);
    out
}

/// Writes a pre-accept HTTP rejection response directly to an upgraded `ntex` `IoBoxed`
/// and closes the underlying TCP stream.
pub async fn write_upgrade_rejection(mut io: IoBoxed, response: &HttpResponseData) {
    let raw = format_upgrade_rejection(response);
    let _ = io.write_all(&raw).await;
    let _ = io.flush().await;
    let _ = io.shutdown().await;
}
