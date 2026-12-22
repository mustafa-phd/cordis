use std::sync::{Arc, Mutex};

use cordis_http::{
    FetchInit, HttpHeaders, HttpTransport, NtexHttpTransport, RedirectMode, RequestBody,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

#[derive(Debug, Clone)]
struct CapturedRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl CapturedRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn has_header(&self, name: &str) -> bool {
        self.headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case(name))
    }
}

fn fetch_init(method: &str, headers: HttpHeaders, body: RequestBody) -> FetchInit {
    FetchInit {
        method: method.to_owned(),
        headers,
        body,
        keep_alive: Some(false),
        redirect: RedirectMode::Follow,
        max_redirects: Some(5),
        connect_timeout: None,
        headers_timeout: None,
        body_timeout: None,
        signal: None,
        proxy: None,
        pinned_addrs: None,
        block_private_ips: false,
        allow_loopback: true,
        tls: None,
    }
}

async fn read_http_request(sock: &mut tokio::net::TcpStream) -> Option<CapturedRequest> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        match sock.read(&mut tmp).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
    };

    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let path = parts.next()?.to_owned();

    let mut headers = Vec::new();
    let mut content_length: usize = 0;
    let mut has_transfer_encoding = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if key == "content-length" {
                content_length = val.parse().unwrap_or(0);
            } else if key == "transfer-encoding" {
                has_transfer_encoding = true;
            }
            headers.push((key, val));
        }
    }

    let body_start = header_end + 4;
    if !has_transfer_encoding && content_length > 0 {
        while buf.len() < body_start + content_length {
            match sock.read(&mut tmp).await {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
        }
    }
    let body = if !has_transfer_encoding && content_length > 0 {
        let end = (body_start + content_length).min(buf.len());
        buf[body_start..end].to_vec()
    } else {
        buf[body_start..].to_vec()
    };

    Some(CapturedRequest {
        method,
        path,
        headers,
        body,
    })
}

async fn spawn_redirect_server(
    other_port: Option<u16>,
) -> (
    u16,
    Arc<Mutex<Vec<CapturedRequest>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured = Arc::new(Mutex::new(Vec::<CapturedRequest>::new()));
    let captured_srv = Arc::clone(&captured);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let captured_srv = Arc::clone(&captured_srv);
            tokio::spawn(async move {
                let Some(req) = read_http_request(&mut sock).await else {
                    return;
                };
                let path = req.path.clone();
                let method = req.method.clone();
                captured_srv.lock().unwrap().push(req);

                let resp = match path.as_str() {
                    "/post-301" => {
                        "HTTP/1.1 301 Moved Permanently\r\nLocation: /final-301\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_owned()
                    }
                    "/post-302" => {
                        "HTTP/1.1 302 Found\r\nLocation: /final-302\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_owned()
                    }
                    "/post-303" => {
                        "HTTP/1.1 303 See Other\r\nLocation: /final-303\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_owned()
                    }
                    "/head-303" => {
                        "HTTP/1.1 303 See Other\r\nLocation: /final-head-303\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_owned()
                    }
                    "/same-host" => {
                        "HTTP/1.1 302 Found\r\nLocation: /same-host-final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_owned()
                    }
                    "/cross-host" => {
                        let target_port = other_port.expect("cross-origin server port");
                        format!(
                            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{target_port}/cross-host-final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                    }
                    "/post-307" => {
                        "HTTP/1.1 307 Temporary Redirect\r\nLocation: /final-307\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_owned()
                    }
                    "/post-308" => {
                        "HTTP/1.1 308 Permanent Redirect\r\nLocation: /final-308\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_owned()
                    }
                    _ if method == "HEAD" => {
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n"
                            .to_owned()
                    }
                    _ => {
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                            .to_owned()
                    }
                };
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    (port, captured, handle)
}

#[tokio::test]
async fn execute_fetch_strips_stale_redirect_headers_preserves_head_and_handles_host() {
    let (port_b, captured_b, task_b) = spawn_redirect_server(None).await;
    let (port_a, captured_a, task_a) = spawn_redirect_server(Some(port_b)).await;
    let transport = NtexHttpTransport::with_workers(1);

    // 1. 301, 302, and 303 POST redirects downgrade to bodyless GET and strip
    //    content-length, content-type, and transfer-encoding (including mixed-case).
    for (path, expected_final) in [
        ("/post-301", "/final-301"),
        ("/post-302", "/final-302"),
        ("/post-303", "/final-303"),
    ] {
        captured_a.lock().unwrap().clear();
        let headers = HttpHeaders::new()
            .with("cOnTeNt-TyPe", "application/json")
            .with("CoNtEnT-LeNgTh", "7")
            .with("TrAnSfEr-EnCoDiNg", "chunked")
            .with("X-Keep", "yes");
        let url = Url::parse(&format!("http://127.0.0.1:{port_a}{path}")).unwrap();
        let resp = transport
            .fetch(
                url,
                fetch_init("POST", headers, RequestBody::bytes(b"payload".to_vec())),
                None,
            )
            .await
            .unwrap();
        assert_eq!(resp.status, 200, "{path}");

        let seen = captured_a.lock().unwrap().clone();
        assert_eq!(seen.len(), 2, "{path}");
        assert_eq!(seen[0].method, "POST", "{path}");
        assert_eq!(seen[1].method, "GET", "{path}");
        assert_eq!(seen[1].path, expected_final, "{path}");
        assert!(seen[1].body.is_empty(), "{path} hop 1 body must be empty");
        for stripped in ["content-length", "content-type", "transfer-encoding"] {
            assert!(
                !seen[1].has_header(stripped),
                "{path} hop 1 must strip {stripped}, got headers: {:?}",
                seen[1].headers
            );
        }
        assert_eq!(seen[1].header("x-keep"), Some("yes"), "{path}");
    }

    // 2. 303 after HEAD preserves HEAD per RFC 9110 §15.4.4 with empty body and strips body headers.
    captured_a.lock().unwrap().clear();
    let headers = HttpHeaders::new()
        .with("Content-Type", "text/plain")
        .with("Content-Length", "0")
        .with("Transfer-Encoding", "chunked")
        .with("X-Trace", "head");
    let url = Url::parse(&format!("http://127.0.0.1:{port_a}/head-303")).unwrap();
    let resp = transport
        .fetch(url, fetch_init("HEAD", headers, RequestBody::Empty), None)
        .await
        .unwrap();
    assert_eq!(resp.status, 200);

    let head_seen = captured_a.lock().unwrap().clone();
    assert_eq!(head_seen.len(), 2);
    assert_eq!(head_seen[0].method, "HEAD");
    assert_eq!(head_seen[1].method, "HEAD");
    assert_eq!(head_seen[1].path, "/final-head-303");
    assert!(head_seen[1].body.is_empty());
    for stripped in ["content-length", "content-type", "transfer-encoding"] {
        assert!(
            !head_seen[1].has_header(stripped),
            "HEAD 303 hop 1 must strip {stripped}, got headers: {:?}",
            head_seen[1].headers
        );
    }
    assert_eq!(head_seen[1].header("x-trace"), Some("head"));

    // 3. Same-origin redirect preserves caller-supplied Host header.
    captured_a.lock().unwrap().clear();
    let headers = HttpHeaders::new().with("hOsT", "custom.example:8080");
    let url = Url::parse(&format!("http://127.0.0.1:{port_a}/same-host")).unwrap();
    let resp = transport
        .fetch(url, fetch_init("GET", headers, RequestBody::Empty), None)
        .await
        .unwrap();
    assert_eq!(resp.status, 200);

    let same_seen = captured_a.lock().unwrap().clone();
    assert_eq!(same_seen.len(), 2);
    assert_eq!(same_seen[0].header("host"), Some("custom.example:8080"));
    assert_eq!(same_seen[1].path, "/same-host-final");
    assert_eq!(same_seen[1].header("host"), Some("custom.example:8080"));

    // 4. Cross-origin redirect drops caller-supplied Host header so hop 1 targets origin B.
    captured_a.lock().unwrap().clear();
    captured_b.lock().unwrap().clear();
    let headers = HttpHeaders::new()
        .with("hOsT", "custom.example:8080")
        .with("Authorization", "Bearer secret");
    let url = Url::parse(&format!("http://127.0.0.1:{port_a}/cross-host")).unwrap();
    let resp = transport
        .fetch(url, fetch_init("GET", headers, RequestBody::Empty), None)
        .await
        .unwrap();
    assert_eq!(resp.status, 200);

    let cross_hop0 = captured_a.lock().unwrap().clone();
    let cross_hop1 = captured_b.lock().unwrap().clone();
    assert_eq!(cross_hop0.len(), 1);
    assert_eq!(cross_hop0[0].header("host"), Some("custom.example:8080"));
    assert_eq!(cross_hop1.len(), 1);
    assert_eq!(cross_hop1[0].path, "/cross-host-final");
    assert_eq!(
        cross_hop1[0].header("host"),
        Some(format!("127.0.0.1:{port_b}").as_str()),
        "cross-origin redirect must drop caller Host header, got: {:?}",
        cross_hop1[0].headers
    );
    assert!(!cross_hop1[0].has_header("authorization"));

    // 5. 307 and 308 POST redirects preserve method, body, and body headers.
    for (path, expected_final) in [("/post-307", "/final-307"), ("/post-308", "/final-308")] {
        captured_a.lock().unwrap().clear();
        let payload = br#"{"keep":true}"#;
        let headers = HttpHeaders::new().with("Content-Type", "application/json");
        let url = Url::parse(&format!("http://127.0.0.1:{port_a}{path}")).unwrap();
        let resp = transport
            .fetch(
                url,
                fetch_init("POST", headers, RequestBody::bytes(payload.to_vec())),
                None,
            )
            .await
            .unwrap();
        assert_eq!(resp.status, 200, "{path}");

        let seen = captured_a.lock().unwrap().clone();
        assert_eq!(seen.len(), 2, "{path}");
        assert_eq!(seen[1].method, "POST", "{path}");
        assert_eq!(seen[1].path, expected_final, "{path}");
        assert_eq!(seen[1].body, payload, "{path}");
        assert_eq!(
            seen[1].header("content-type"),
            Some("application/json"),
            "{path}"
        );
    }

    transport.close();
    task_a.abort();
    task_b.abort();
}
