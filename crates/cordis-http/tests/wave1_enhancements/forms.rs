use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use cordis_core::Context;
use cordis_http::{
    Http, HttpConfig, MultipartForm, MultipartPart, RequestBody, RequestConfig, RetryConfig,
};
use futures_util::stream;
use serde::Serialize;
use sonic_rs::JsonValueTrait;

use crate::harness::spawn_http_server;

// ============================================================================
// 2. Streaming MultipartForm & URL-Encoded RequestBody::form Builders
// ============================================================================

#[derive(Serialize)]
struct LoginForm {
    username: String,
    count: u32,
    remember: bool,
    optional_none: Option<String>,
    optional_some: Option<String>,
}

#[test]
fn request_body_form_encodes_structs_maps_and_pairs() {
    let body = RequestBody::form(&LoginForm {
        username: "alice smith".into(),
        count: 42,
        remember: true,
        optional_none: None,
        optional_some: Some("a&b=c".into()),
    })
    .unwrap();
    assert_eq!(
        body.default_content_type(),
        Some("application/x-www-form-urlencoded")
    );
    let extract_form = |b: RequestBody| match b {
        RequestBody::Bytes { data, .. } => String::from_utf8(data.to_vec()).unwrap(),
        other => panic!("expected RequestBody::Bytes, got {other:?}"),
    };

    assert_eq!(
        extract_form(body),
        "username=alice+smith&count=42&remember=true&optional_some=a%26b%3Dc"
    );

    let mut map = BTreeMap::new();
    map.insert("alpha", "1");
    map.insert("beta", "two words");
    let map_body = RequestBody::form(&map).unwrap();
    assert_eq!(extract_form(map_body), "alpha=1&beta=two+words");

    let pairs_body = RequestBody::form(&[("k", "v1"), ("k", "v2")]).unwrap();
    assert_eq!(extract_form(pairs_body), "k=v1&k=v2");

    let pairs_helper = RequestBody::form_pairs([("x", "hello world"), ("y", "1+2")]);
    assert_eq!(extract_form(pairs_helper), "x=hello+world&y=1%2B2");
}

#[tokio::test]
async fn multipart_file_streaming_form_headers_and_non_retryable() {
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_srv = Arc::clone(&attempts);

    let (base, server) = spawn_http_server(move |_method, path, headers, body| {
        let attempts_srv = Arc::clone(&attempts_srv);
        async move {
            attempts_srv.fetch_add(1, Ordering::SeqCst);
            if path == "/fail-503" {
                return (503, vec![], b"unavailable".to_vec());
            }
            let ct = headers.get("content-type").cloned().unwrap_or_default();
            let resp = sonic_rs::json!({
                "content_type": ct,
                "body_len": body.len(),
                "body_text": String::from_utf8_lossy(&body),
            });
            (
                200,
                vec![("Content-Type".into(), "application/json".into())],
                sonic_rs::to_vec(&resp).unwrap(),
            )
        }
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            base_url: Some(base),
            retry: Some(RetryConfig {
                max_retries: Some(2),
                delay: Some(1),
                ..Default::default()
            }),
            ..Default::default()
        },
    )
    .unwrap();

    // 1. Create a 2 MiB temp file and stream it via MultipartForm::file
    let tmp_path = std::env::temp_dir().join(format!(
        "cordis_http_wave1_upload_{}.bin",
        std::process::id()
    ));
    let file_size = 2 * 1024 * 1024;
    tokio::fs::write(&tmp_path, vec![b'F'; file_size])
        .await
        .unwrap();

    let file_bytes = tokio::fs::read(&tmp_path).await.unwrap();
    let form = MultipartForm::new()
        .text("note", "line1\nline2")
        .part(
            MultipartPart::bytes("badct", Bytes::from_static(b"raw"))
                .with_filename("a\"b\r\nc.bin")
                .with_content_type("text/plain\r\nX-Injected: yes"),
        )
        .part(
            MultipartPart::stream("upload", stream::iter(vec![Ok(Bytes::from(file_bytes))]))
                .with_filename(tmp_path.file_name().unwrap().to_string_lossy())
                .with_content_type("application/octet-stream"),
        );
    let boundary = form.boundary().to_string();

    let body = form.into_body();
    assert!(matches!(body, RequestBody::Stream { .. }));
    assert_eq!(
        body.default_content_type(),
        Some(format!("multipart/form-data; boundary={boundary}").as_str())
    );

    let resp: sonic_rs::Value = http
        .request("/upload", RequestConfig::new().method("POST").body(body))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let _ = tokio::fs::remove_file(&tmp_path).await;

    assert_eq!(
        resp["content_type"].as_str().unwrap(),
        format!("multipart/form-data; boundary={boundary}")
    );
    let body_text = resp["body_text"].as_str().unwrap();
    assert!(body_text.len() > file_size);
    // Linefeeds normalized in text part
    assert!(body_text.contains("line1\r\nline2"));
    // Filename RFC 7578 escaped
    assert!(body_text.contains("filename=\"a%22b%0D%0Ac.bin\""));
    // Sanitized Content-Type falls back to application/octet-stream (no CRLF injection)
    assert!(body_text.contains("Content-Type: application/octet-stream\r\n"));
    assert!(!body_text.contains("X-Injected"));

    // 2. Explicit Content-Type header is NOT overridden by RequestBody::form
    let resp: sonic_rs::Value = http
        .request(
            "/form",
            RequestConfig::new()
                .method("POST")
                .header("Content-Type", "application/x-custom-form")
                .form(&[("a", "1")])
                .unwrap(),
        )
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        resp["content_type"].as_str().unwrap(),
        "application/x-custom-form"
    );
    assert_eq!(resp["body_text"].as_str().unwrap(), "a=1");

    // 3. Streaming multipart body is NOT retried on 503
    let before = attempts.load(Ordering::SeqCst);
    let stream_form = MultipartForm::new().part(MultipartPart::stream(
        "s",
        stream::iter(vec![Ok(Bytes::from_static(b"hello"))]),
    ));
    let resp = http
        .request(
            "/fail-503",
            RequestConfig::new().method("POST").multipart(stream_form),
        )
        .await
        .unwrap();
    assert_eq!(resp.status, 503);
    assert_eq!(attempts.load(Ordering::SeqCst), before + 1);

    server.abort();
}
