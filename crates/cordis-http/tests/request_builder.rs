#![cfg(not(target_arch = "wasm32"))]

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use cordis_core::Context;
use cordis_http::{
    AbortController, DecodedValue, HeaderPatch, Http, HttpConfig, HttpErrorCode, MemoryCookieJar,
    MultipartForm, MultipartPart, RedirectMode, RequestBody, ResponseType, RetryConfig,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn spawn_test_server<F, Fut>(handler: F) -> (String, SocketAddr, tokio::task::JoinHandle<()>)
where
    F: Fn(String, String, HashMap<String, Vec<String>>, Vec<u8>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = (u16, Vec<(String, String)>, Vec<u8>)> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos;
                            }
                        }
                    }
                };
                let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let mut lines = head.split("\r\n");
                let req_line = lines.next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("GET").to_string();
                let path = parts.next().unwrap_or("/").to_string();
                let mut headers: HashMap<String, Vec<String>> = HashMap::new();
                let mut content_length = 0usize;
                let mut is_chunked = false;
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        let key = k.trim().to_ascii_lowercase();
                        let val = v.trim().to_string();
                        if key == "content-length" {
                            content_length = val.parse().unwrap_or(0);
                        }
                        if key == "transfer-encoding"
                            && val.to_ascii_lowercase().contains("chunked")
                        {
                            is_chunked = true;
                        }
                        headers.entry(key).or_default().push(val);
                    }
                }
                let mut rest = buf[header_end + 4..].to_vec();
                let body = if is_chunked {
                    let mut decoded = Vec::new();
                    loop {
                        while !rest.windows(2).any(|w| w == b"\r\n") {
                            match sock.read(&mut tmp).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => rest.extend_from_slice(&tmp[..n]),
                            }
                        }
                        let Some(line_end) = rest.windows(2).position(|w| w == b"\r\n") else {
                            break;
                        };
                        let size_str = String::from_utf8_lossy(&rest[..line_end])
                            .trim()
                            .to_string();
                        rest.drain(..line_end + 2);
                        let chunk_len = usize::from_str_radix(&size_str, 16).unwrap_or(0);
                        if chunk_len == 0 {
                            break;
                        }
                        while rest.len() < chunk_len + 2 {
                            match sock.read(&mut tmp).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => rest.extend_from_slice(&tmp[..n]),
                            }
                        }
                        decoded.extend_from_slice(&rest[..chunk_len.min(rest.len())]);
                        let drain_len = (chunk_len + 2).min(rest.len());
                        rest.drain(..drain_len);
                    }
                    decoded
                } else {
                    while rest.len() < content_length {
                        match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => rest.extend_from_slice(&tmp[..n]),
                        }
                    }
                    rest.truncate(content_length);
                    rest
                };

                let (status, resp_headers, resp_body) =
                    h(method.clone(), path, headers, body).await;
                let reason = match status {
                    200 => "OK",
                    201 => "Created",
                    204 => "No Content",
                    302 => "Found",
                    404 => "Not Found",
                    418 => "I'm a teapot",
                    500 => "Internal Server Error",
                    503 => "Service Unavailable",
                    _ => "Status",
                };
                let mut resp = format!("HTTP/1.1 {status} {reason}\r\n");
                for (k, v) in resp_headers {
                    resp.push_str(&format!("{k}: {v}\r\n"));
                }
                if method != "HEAD" {
                    resp.push_str(&format!("Content-Length: {}\r\n", resp_body.len()));
                }
                resp.push_str("Connection: close\r\n\r\n");
                let _ = sock.write_all(resp.as_bytes()).await;
                if method != "HEAD" && !resp_body.is_empty() {
                    let _ = sock.write_all(&resp_body).await;
                }
            });
        }
    });
    (format!("http://127.0.0.1:{}", addr.port()), addr, task)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ItemPayload {
    name: String,
    count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct QueryFilter {
    page: u32,
    tag: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct EchoResponse {
    method: String,
    path: String,
    auth: Option<String>,
    omitted_present: bool,
    multi: Vec<String>,
    content_type: Option<String>,
    body: String,
}

struct FailingSerialize;

impl Serialize for FailingSerialize {
    fn serialize<S>(&self, _serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        Err(serde::ser::Error::custom("intentional serialize failure"))
    }
}

#[tokio::test]
async fn fluent_chaining_verbs_headers_auth_query_and_json_roundtrip() {
    let (base, _addr, server) = spawn_test_server(|method, path, headers, body| async move {
        if method == "HEAD" {
            return (200, vec![("X-Head-Ok".into(), "yes".into())], Vec::new());
        }
        let reply = EchoResponse {
            method,
            path,
            auth: headers
                .get("authorization")
                .and_then(|v| v.first())
                .cloned(),
            omitted_present: headers.contains_key("x-default-drop"),
            multi: headers.get("x-multi").cloned().unwrap_or_default(),
            content_type: headers.get("content-type").and_then(|v| v.first()).cloned(),
            body: String::from_utf8_lossy(&body).into_owned(),
        };
        (
            200,
            vec![("Content-Type".into(), "application/json".into())],
            serde_json::to_vec(&reply).unwrap(),
        )
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            base_url: Some(base),
            headers: HeaderPatch::new().set("X-Default-Drop", "should-omit"),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    // POST with bearer_auth, headers, append_header, omit_header, param, params, query, and serde_json JSON
    let payload = ItemPayload {
        name: "widget".into(),
        count: 7,
    };
    let filter = QueryFilter {
        page: 2,
        tag: "rust".into(),
    };
    let echoed: EchoResponse = http
        .post("/items")
        .bearer_auth("tok_live_123")
        .omit_header("x-default-drop")
        .header("X-Single", "one")
        .append_header("X-Multi", "a")
        .append_header("X-Multi", "b")
        .param("k", "v")
        .params([("p1", "1"), ("p2", "2")])
        .query(&filter)
        .json(&payload)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(echoed.method, "POST");
    assert_eq!(echoed.path, "/items?k=v&p1=1&p2=2&page=2&tag=rust");
    assert_eq!(echoed.auth.as_deref(), Some("Bearer tok_live_123"));
    assert!(!echoed.omitted_present);
    assert_eq!(echoed.multi, vec!["a".to_string(), "b".to_string()]);
    assert_eq!(echoed.content_type.as_deref(), Some("application/json"));
    let parsed_body: ItemPayload = serde_json::from_str(&echoed.body).unwrap();
    assert_eq!(parsed_body, payload);

    // basic_auth with password & without password, plus headers(HeaderPatch)
    let basic_resp: EchoResponse = http
        .get("/auth")
        .headers(HeaderPatch::new().set("X-Custom", "patch"))
        .basic_auth("alice", Some("s3cr3t"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(basic_resp.method, "GET");
    // base64("alice:s3cr3t") == "YWxpY2U6czNjcjN0"
    assert_eq!(basic_resp.auth.as_deref(), Some("Basic YWxpY2U6czNjcjN0"));

    let basic_no_pw: EchoResponse = http
        .get("/auth-nopw")
        .basic_auth("bob", None::<&str>)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    // base64("bob:") == "Ym9iOg=="
    assert_eq!(basic_no_pw.auth.as_deref(), Some("Basic Ym9iOg=="));

    // PUT, PATCH, DELETE, HEAD, and custom verb via request_builder
    let put_resp: EchoResponse = http
        .put("/res")
        .body("put-data")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(put_resp.method, "PUT");
    assert_eq!(put_resp.body, "put-data");

    let patch_resp: EchoResponse = http
        .patch("/res")
        .body(Bytes::from_static(b"patch-bytes"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(patch_resp.method, "PATCH");
    assert_eq!(patch_resp.body, "patch-bytes");

    let del_resp: EchoResponse = http
        .delete("/res")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(del_resp.method, "DELETE");

    let head_resp = http.head("/res").send().await.unwrap();
    assert_eq!(head_resp.status, 200);
    assert_eq!(head_resp.headers.get("x-head-ok"), Some("yes"));

    let custom_resp: EchoResponse = http
        .request_builder("OPTIONS", "/res")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(custom_resp.method, "OPTIONS");

    server.abort();
}

#[tokio::test]
async fn postcard_request_and_response_roundtrip_and_decode_errors() {
    let (base, _addr, server) = spawn_test_server(|_method, path, headers, body| async move {
        if path == "/rpc" {
            let ct = headers
                .get("content-type")
                .and_then(|v| v.first())
                .cloned()
                .unwrap_or_default();
            assert_eq!(ct, "application/x-postcard");
            let req: ItemPayload = cordis_core::decode_postcard(&body).unwrap();
            let reply = ItemPayload {
                name: format!("ack:{}", req.name),
                count: req.count + 1,
            };
            let encoded = cordis_core::encode_postcard(&reply).unwrap();
            return (
                200,
                vec![("Content-Type".into(), "application/x-postcard".into())],
                encoded,
            );
        }
        if path == "/trailing" {
            let mut encoded = cordis_core::encode_postcard(&ItemPayload {
                name: "ok".into(),
                count: 1,
            })
            .unwrap();
            encoded.push(0xFF);
            return (
                200,
                vec![("Content-Type".into(), "application/x-postcard".into())],
                encoded,
            );
        }
        (
            200,
            vec![("Content-Type".into(), "application/x-postcard".into())],
            vec![0xFF, 0xFF],
        )
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            base_url: Some(base),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    // Direct RequestBody::postcard sets application/x-postcard
    let req_payload = ItemPayload {
        name: "sensor".into(),
        count: 41,
    };
    let rb = RequestBody::postcard(&req_payload).unwrap();
    assert_eq!(rb.default_content_type(), Some("application/x-postcard"));

    // End-to-end binary postcard round-trip via RequestBuilder::postcard + HttpResponse::postcard
    let reply: ItemPayload = http
        .post("/rpc")
        .postcard(&req_payload)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .postcard()
        .await
        .unwrap();
    assert_eq!(
        reply,
        ItemPayload {
            name: "ack:sensor".into(),
            count: 42,
        }
    );

    // Trailing unconsumed bytes are rejected with DecodeError
    let trailing_err = http
        .get("/trailing")
        .send()
        .await
        .unwrap()
        .postcard::<ItemPayload>()
        .await
        .unwrap_err();
    assert_eq!(trailing_err.code(), Some(HttpErrorCode::DecodeError));

    // Corrupt postcard bytes are rejected with DecodeError
    let corrupt_err = http
        .get("/corrupt")
        .send()
        .await
        .unwrap()
        .postcard::<ItemPayload>()
        .await
        .unwrap_err();
    assert_eq!(corrupt_err.code(), Some(HttpErrorCode::DecodeError));

    server.abort();
}

#[tokio::test]
async fn forms_form_pairs_multipart_and_response_extraction() {
    let (base, _addr, server) = spawn_test_server(|method, path, headers, body| async move {
        if path == "/err" {
            return (
                404,
                vec![("Content-Type".into(), "text/plain".into())],
                b"not here".to_vec(),
            );
        }
        let ct = headers
            .get("content-type")
            .and_then(|v| v.first())
            .cloned()
            .unwrap_or_default();
        let text = format!("{method}|{ct}|{}", String::from_utf8_lossy(&body));
        (
            200,
            vec![("Content-Type".into(), "text/plain".into())],
            text.into_bytes(),
        )
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            base_url: Some(base),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    // .form(&struct)
    let form_out = http
        .post("/form")
        .form(&QueryFilter {
            page: 3,
            tag: "hello world".into(),
        })
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(
        form_out,
        "POST|application/x-www-form-urlencoded|page=3&tag=hello+world"
    );

    // .form_pairs(...)
    let pairs_out = http
        .post("/pairs")
        .form_pairs([("a", "1"), ("b", "two words")])
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(
        pairs_out,
        "POST|application/x-www-form-urlencoded|a=1&b=two+words"
    );

    // .multipart(...)
    let mp = MultipartForm::new()
        .text("field1", "val1")
        .part(MultipartPart::bytes("file", Bytes::from_static(b"abc")).with_filename("a.bin"));
    let mp_bytes = http
        .post("/upload")
        .multipart(mp)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let mp_str = String::from_utf8_lossy(&mp_bytes);
    assert!(mp_str.starts_with("POST|multipart/form-data; boundary="));
    assert!(mp_str.contains("name=\"field1\""));
    assert!(mp_str.contains("val1"));
    assert!(mp_str.contains("filename=\"a.bin\""));
    assert!(mp_str.contains("abc"));

    // error_for_status() on 404
    let status_err = http
        .get("/err")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap_err();
    assert_eq!(status_err.code(), Some(HttpErrorCode::StatusError));
    assert_eq!(status_err.status(), Some(404));

    server.abort();
}

#[tokio::test]
async fn deferred_builder_errors_surface_without_sending_network_request() {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let (base, _addr, server) = spawn_test_server(move |_, _, _, _| {
        let hits = Arc::clone(&hits_srv);
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            (200, vec![], b"ok".to_vec())
        }
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            base_url: Some(base),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    // 1. bearer_auth error
    let err = http
        .get("/never")
        .bearer_auth("bad\r\ntoken")
        .send()
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));

    // 2. basic_auth error
    let err = http
        .get("/never")
        .basic_auth("user:colon", Some("pw"))
        .send()
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));

    // 3. query error
    let err = http
        .get("/never")
        .query(&"bare-string")
        .send()
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));

    // 4. json error
    let err = http
        .post("/never")
        .json(&FailingSerialize)
        .send()
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));

    // 5. postcard error
    let err = http
        .post("/never")
        .postcard(&FailingSerialize)
        .send()
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));

    // 6. form error
    let err = http
        .post("/never")
        .form(&"bare-string")
        .send_decoded()
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));

    // 7. First error wins when multiple fallible builder steps fail
    let first_err = http
        .post("/never")
        .bearer_auth("bad\r\ntoken")
        .json(&FailingSerialize)
        .postcard(&FailingSerialize)
        .send()
        .await
        .unwrap_err();
    assert_eq!(first_err.code(), Some(HttpErrorCode::ConfigError));
    assert!(
        first_err
            .to_string()
            .to_ascii_lowercase()
            .contains("bearer"),
        "expected first error (bearer_auth) to win, got: {first_err}"
    );

    // Zero network requests should have reached the server
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    server.abort();
}

#[tokio::test]
async fn send_decoded_custom_decoder_head_and_validate_status() {
    let (base, _addr, server) = spawn_test_server(|method, path, _, _| async move {
        if method == "HEAD" {
            return (200, vec![("X-Head-Val".into(), "42".into())], Vec::new());
        }
        if path == "/teapot" {
            return (
                418,
                vec![("Content-Type".into(), "text/plain".into())],
                b"short and stout".to_vec(),
            );
        }
        (
            200,
            vec![("Content-Type".into(), "text/plain".into())],
            b"cordis".to_vec(),
        )
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            base_url: Some(base),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    let _guard = http
        .decoder("reverse", |resp| {
            Box::pin(async move {
                let text = resp.text().await?;
                Ok(DecodedValue::Text(text.chars().rev().collect()))
            })
        })
        .unwrap();

    let reversed = http
        .get("/word")
        .response_type(ResponseType::Custom("reverse".into()))
        .send_decoded()
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(reversed, "sidroc");

    // HEAD defaults to ResponseType::Headers in send_decoded
    let head_headers = http
        .head("/head")
        .send_decoded()
        .await
        .unwrap()
        .into_headers()
        .unwrap();
    assert_eq!(head_headers.get("x-head-val"), Some("42"));

    // Default status validator rejects 418; custom validate_status accepts it
    let err = http.get("/teapot").send_decoded().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::StatusError));
    assert_eq!(err.status(), Some(418));

    let teapot = http
        .get("/teapot")
        .validate_status(|s| s == 418)
        .send_decoded()
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(teapot, "short and stout");

    server.abort();
}

#[tokio::test]
async fn builder_options_cookies_redirects_limits_retry_abort_and_ssrf() {
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_srv = Arc::clone(&attempts);
    let (base, addr, server) = spawn_test_server(move |_method, path, headers, _| {
        let attempts = Arc::clone(&attempts_srv);
        async move {
            match path.as_str() {
                "/set-cookie" => (
                    200,
                    vec![
                        ("Set-Cookie".into(), "sid=abc; Path=/".into()),
                        ("Content-Type".into(), "text/plain".into()),
                    ],
                    b"cookie-set".to_vec(),
                ),
                "/check-cookie" => {
                    let cookie = headers
                        .get("cookie")
                        .and_then(|v| v.first())
                        .cloned()
                        .unwrap_or_default();
                    (
                        200,
                        vec![("Content-Type".into(), "text/plain".into())],
                        cookie.into_bytes(),
                    )
                }
                "/redir" => (302, vec![("Location".into(), "/final".into())], Vec::new()),
                "/final" => (
                    200,
                    vec![("Content-Type".into(), "text/plain".into())],
                    b"final-ok".to_vec(),
                ),
                "/flaky" => {
                    let n = attempts.fetch_add(1, Ordering::SeqCst) + 1;
                    if n == 1 {
                        (
                            503,
                            vec![("Retry-After".into(), "0".into())],
                            b"retry".to_vec(),
                        )
                    } else {
                        (
                            200,
                            vec![("Content-Type".into(), "text/plain".into())],
                            format!("ok:{n}").into_bytes(),
                        )
                    }
                }
                "/big" => (
                    200,
                    vec![("Content-Type".into(), "text/plain".into())],
                    vec![b'x'; 256],
                ),
                _ => (200, vec![], b"ok".to_vec()),
            }
        }
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            base_url: Some(base),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    // CookieStore + timeouts + decompression/SSE limits + proxy/no_proxy + pinned_addrs + block_private_ips + allow_loopback
    let jar = Arc::new(MemoryCookieJar::new());
    let r1 = http
        .get("/set-cookie")
        .cookie_store(Arc::clone(&jar) as Arc<dyn cordis_http::CookieStore>)
        .timeout(5_000)
        .connect_timeout(2_000)
        .headers_timeout(2_000)
        .body_timeout(2_000)
        .auto_decompress(true)
        .max_decompression_ratio(20)
        .max_sse_event_bytes(1024)
        .proxy_agent("http://127.0.0.1:1")
        .no_proxy(vec!["127.0.0.1".into()])
        .pinned_addrs(vec![addr])
        .block_private_ips(true)
        .allow_loopback(true)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(r1, "cookie-set");

    let r2 = http
        .get("/check-cookie")
        .cookie_store(jar)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(r2, "sid=abc");

    // redirect + max_redirects
    let redir_manual = http
        .get("/redir")
        .redirect(RedirectMode::Manual)
        .send()
        .await
        .unwrap();
    assert_eq!(redir_manual.status, 302);

    let redir_zero = http
        .get("/redir")
        .redirect(RedirectMode::Follow)
        .max_redirects(0)
        .send()
        .await
        .unwrap_err();
    assert_eq!(redir_zero.code(), Some(HttpErrorCode::RedirectError));

    // max_body_bytes
    let body_limit_err = http
        .get("/big")
        .max_body_bytes(32)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap_err();
    assert_eq!(body_limit_err.code(), Some(HttpErrorCode::DecodeError));

    // retry
    let retry_text = http
        .get("/flaky")
        .retry(RetryConfig {
            max_retries: Some(2),
            delay: Some(5),
            backoff_factor: Some(1.0),
            max_delay: Some(20),
            jitter: Some(false),
            status_codes: None,
            methods: None,
        })
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(retry_text, "ok:2");

    // signal (pre-aborted)
    let ctrl = AbortController::new();
    ctrl.abort("builder-abort");
    let abort_err = http
        .get("/final")
        .signal(ctrl.signal())
        .timeout(Duration::from_secs(2).as_millis() as u64)
        .send()
        .await
        .unwrap_err();
    assert_eq!(abort_err.code(), Some(HttpErrorCode::Aborted));

    server.abort();
}
