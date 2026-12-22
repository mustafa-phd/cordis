#![cfg(not(target_arch = "wasm32"))]

use std::sync::{Arc, Mutex};

use bytes::Bytes;
use cordis_http::{
    FetchInit, HttpHeaders, HttpTransport, NtexHttpTransport, ProxyDescriptor, RedirectMode,
    RequestBody,
};
use futures_util::stream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

#[derive(Debug, Clone)]
struct ParsedProxyRequest {
    request_line: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

/// Spawns a local RFC 9112 HTTP/1.1 forward proxy that parses pipelined/keep-alive
/// requests on each TCP connection using standard TE/CL framing and records every
/// parsed request.
async fn spawn_rfc9112_forward_proxy() -> (
    u16,
    Arc<Mutex<Vec<ParsedProxyRequest>>>,
    tokio::task::JoinHandle<()>,
) {
    let recorded = Arc::new(Mutex::new(Vec::<ParsedProxyRequest>::new()));
    let recorded_srv = Arc::clone(&recorded);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let recorded_conn = Arc::clone(&recorded_srv);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];

                loop {
                    // Read until end of HTTP/1.1 header block.
                    let header_end = loop {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos;
                        }
                        match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        }
                    };

                    let head_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                    buf.drain(..header_end + 4);

                    let mut lines = head_str.split("\r\n");
                    let request_line = lines.next().unwrap_or_default().to_owned();
                    let mut headers = Vec::new();
                    let mut is_chunked = false;
                    let mut content_length: Option<usize> = None;
                    let mut close_conn = false;

                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            let name = k.trim().to_owned();
                            let val = v.trim().to_owned();
                            if name.eq_ignore_ascii_case("transfer-encoding")
                                && val.to_ascii_lowercase().contains("chunked")
                            {
                                is_chunked = true;
                            } else if name.eq_ignore_ascii_case("content-length")
                                && content_length.is_none()
                            {
                                content_length = val.parse::<usize>().ok();
                            } else if name.eq_ignore_ascii_case("connection")
                                && val
                                    .split(',')
                                    .any(|t| t.trim().eq_ignore_ascii_case("close"))
                            {
                                close_conn = true;
                            }
                            headers.push((name, val));
                        }
                    }

                    // Parse body per RFC 9112 (Transfer-Encoding takes precedence over Content-Length).
                    let body = if is_chunked {
                        let mut decoded = Vec::new();
                        loop {
                            let size_end = loop {
                                if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                                    break pos;
                                }
                                match sock.read(&mut tmp).await {
                                    Ok(0) | Err(_) => return,
                                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                                }
                            };
                            let size_line = String::from_utf8_lossy(&buf[..size_end]).into_owned();
                            buf.drain(..size_end + 2);
                            let hex = size_line.split(';').next().unwrap_or("").trim();
                            let chunk_len = usize::from_str_radix(hex, 16).unwrap_or(0);
                            if chunk_len == 0 {
                                // Drain trailing CRLF.
                                while buf.len() < 2 {
                                    match sock.read(&mut tmp).await {
                                        Ok(0) | Err(_) => return,
                                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                                    }
                                }
                                buf.drain(..2);
                                break;
                            }
                            while buf.len() < chunk_len + 2 {
                                match sock.read(&mut tmp).await {
                                    Ok(0) | Err(_) => return,
                                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                                }
                            }
                            decoded.extend_from_slice(&buf[..chunk_len]);
                            buf.drain(..chunk_len + 2);
                        }
                        decoded
                    } else if let Some(len) = content_length {
                        while buf.len() < len {
                            match sock.read(&mut tmp).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                            }
                        }
                        let b = buf[..len].to_vec();
                        buf.drain(..len);
                        b
                    } else {
                        Vec::new()
                    };

                    recorded_conn.lock().unwrap().push(ParsedProxyRequest {
                        request_line,
                        headers,
                        body,
                    });

                    let resp = if close_conn {
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    } else {
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"
                    };
                    if sock.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                    if close_conn {
                        return;
                    }
                }
            });
        }
    });

    (port, recorded, handle)
}

fn base_fetch_init(
    method: &str,
    proxy_url: String,
    headers: HttpHeaders,
    body: RequestBody,
) -> FetchInit {
    FetchInit {
        method: method.to_owned(),
        headers,
        body,
        keep_alive: None,
        redirect: RedirectMode::Manual,
        max_redirects: None,
        connect_timeout: Some(2_000),
        headers_timeout: Some(2_000),
        body_timeout: Some(2_000),
        signal: None,
        proxy: Some(ProxyDescriptor::Http { url: proxy_url }),
        pinned_addrs: None,
        block_private_ips: false,
        allow_loopback: true,
        tls: None,
    }
}

#[tokio::test]
async fn forward_proxy_reconciles_buffered_cl_and_te_smuggling_attempts() {
    let (port, recorded, proxy_task) = spawn_rfc9112_forward_proxy().await;
    let transport = NtexHttpTransport::with_workers(1);
    let proxy_url = format!("http://user:pass@127.0.0.1:{port}");
    let url = Url::parse("http://allowed.example/first").unwrap();

    // 1. Buffered POST with spoofed Content-Length: 0 and smuggled HTTP/1.1 request in body.
    let smuggled_cl_body =
        b"GET http://blocked.internal/canary-cl HTTP/1.1\r\nHost: blocked.internal\r\n\r\n";
    let mut cl_headers = HttpHeaders::new();
    cl_headers.append("Content-Length", "0");
    cl_headers.append("content-length", "1");
    cl_headers.set("X-Custom", "cl-case");

    let resp = transport
        .fetch(
            url.clone(),
            base_fetch_init(
                "POST",
                proxy_url.clone(),
                cl_headers,
                RequestBody::bytes(Bytes::from_static(smuggled_cl_body)),
            ),
            None,
        )
        .await
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text().await.unwrap(), "ok");

    {
        let mut reqs = recorded.lock().unwrap();
        assert_eq!(
            reqs.len(),
            1,
            "proxy must parse exactly 1 request for spoofed Content-Length: 0"
        );
        let req = reqs.remove(0);
        assert_eq!(
            req.request_line,
            "POST http://allowed.example/first HTTP/1.1"
        );
        assert_eq!(req.body, smuggled_cl_body);

        let cl_vals: Vec<&str> = req
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(cl_vals, vec![smuggled_cl_body.len().to_string().as_str()]);
        assert!(
            !req.headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"))
        );
        assert!(
            req.headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("x-custom") && v == "cl-case")
        );
        assert!(req.headers.iter().any(
            |(k, v)| k.eq_ignore_ascii_case("proxy-authorization") && v == "Basic dXNlcjpwYXNz"
        ));
    }

    // 2. Buffered POST with spoofed Transfer-Encoding: chunked and 0\r\n\r\nGET ... smuggled body.
    let smuggled_te_body =
        b"0\r\n\r\nGET http://blocked.internal/canary-te HTTP/1.1\r\nHost: blocked.internal\r\n\r\n";
    let mut te_headers = HttpHeaders::new();
    te_headers.append("Transfer-Encoding", "chunked");
    te_headers.append("transfer-encoding", "gzip");
    te_headers.append("Content-Length", "5");
    te_headers.set("X-Custom", "te-case");

    let resp = transport
        .fetch(
            url,
            base_fetch_init(
                "POST",
                proxy_url,
                te_headers,
                RequestBody::bytes(Bytes::from_static(smuggled_te_body)),
            ),
            None,
        )
        .await
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text().await.unwrap(), "ok");

    {
        let reqs = recorded.lock().unwrap();
        assert_eq!(
            reqs.len(),
            1,
            "proxy must parse exactly 1 request for spoofed Transfer-Encoding: chunked"
        );
        let req = &reqs[0];
        assert_eq!(
            req.request_line,
            "POST http://allowed.example/first HTTP/1.1"
        );
        assert_eq!(req.body, smuggled_te_body);

        let cl_vals: Vec<&str> = req
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(cl_vals, vec![smuggled_te_body.len().to_string().as_str()]);
        assert!(
            !req.headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"))
        );
        assert!(
            req.headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("x-custom") && v == "te-case")
        );
        assert!(req.headers.iter().any(
            |(k, v)| k.eq_ignore_ascii_case("proxy-authorization") && v == "Basic dXNlcjpwYXNz"
        ));
    }

    transport.close();
    proxy_task.abort();
}

#[tokio::test]
async fn forward_proxy_reconciles_streaming_te_and_enforces_connection_close() {
    let (port, recorded, proxy_task) = spawn_rfc9112_forward_proxy().await;
    let transport = NtexHttpTransport::with_workers(1);
    let proxy_url = format!("http://127.0.0.1:{port}");

    // 1. Streaming request with spoofed Transfer-Encoding: identity and Content-Length: 999.
    let mut stream_headers = HttpHeaders::new();
    stream_headers.append("Transfer-Encoding", "identity");
    stream_headers.append("Content-Length", "999");
    stream_headers.set("X-Stream-Custom", "ok");

    let chunks = stream::iter(vec![
        Ok(Bytes::from_static(b"hello ")),
        Ok(Bytes::from_static(b"stream")),
    ]);
    let resp = transport
        .fetch(
            Url::parse("http://allowed.example/stream").unwrap(),
            base_fetch_init(
                "POST",
                proxy_url.clone(),
                stream_headers,
                RequestBody::stream(chunks, None),
            ),
            None,
        )
        .await
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text().await.unwrap(), "ok");

    {
        let mut reqs = recorded.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        let req = reqs.remove(0);
        assert_eq!(req.body, b"hello stream");

        let te_vals: Vec<&str> = req
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"))
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(te_vals, vec!["chunked"]);
        assert!(
            !req.headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        );
        assert!(
            req.headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("x-stream-custom") && v == "ok")
        );
    }

    // 2. keep_alive == Some(false) must strip caller Connection: keep-alive and send Connection: close.
    let mut close_headers = HttpHeaders::new();
    close_headers.append("Connection", "keep-alive");
    close_headers.set("X-Close-Test", "1");
    let mut close_init = base_fetch_init("GET", proxy_url, close_headers, RequestBody::Empty);
    close_init.keep_alive = Some(false);

    let resp = transport
        .fetch(
            Url::parse("http://allowed.example/close-check").unwrap(),
            close_init,
            None,
        )
        .await
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text().await.unwrap(), "ok");

    {
        let reqs = recorded.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        let conn_vals: Vec<&str> = reqs[0]
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("connection"))
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(conn_vals, vec!["close"]);
        assert!(
            reqs[0]
                .headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("x-close-test") && v == "1")
        );
    }

    transport.close();
    proxy_task.abort();
}
