use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use cordis_core::{Context, Service};
use cordis_http::{
    AbortController, HeaderPatch, Http, HttpConfig, HttpErrorCode, RedirectMode, RequestBody,
    RequestConfig, RetryConfig, compute_backoff_delay, merge_headers, parse_retry_after,
    parse_retry_after_at, resolve_retry_policy, resolve_url, sanitize_url,
};

use crate::harness::spawn_http_server;

#[tokio::test]
async fn basic_get_post_put_patch_delete_head_and_auto_json() {
    let (base, server) = spawn_http_server(|method, path, headers, body| async move {
        let payload = serde_json::json!({
            "method": method,
            "path": path,
            "contentType": headers.get("content-type"),
            "customHeader": headers.get("x-test"),
            "body": String::from_utf8_lossy(&body),
        });
        if method == "HEAD" {
            return (
                200,
                vec![
                    ("Content-Type".into(), "application/json".into()),
                    ("X-Head-Marker".into(), "present".into()),
                ],
                Vec::new(),
            );
        }
        if path == "/text" {
            return (
                200,
                vec![("Content-Type".into(), "text/plain; charset=utf-8".into())],
                b"hello world".to_vec(),
            );
        }
        if path == "/vnd-json" {
            return (
                200,
                vec![("Content-Type".into(), "application/vnd.api+json".into())],
                br#"{"ok":true}"#.to_vec(),
            );
        }
        (
            200,
            vec![(
                "Content-Type".into(),
                "application/json; charset=utf-8".into(),
            )],
            serde_json::to_vec(&payload).unwrap(),
        )
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            base_url: Some(base.clone()),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    // GET text
    let text = http
        .get("/text", RequestConfig::default())
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(text, "hello world");

    // GET auto JSON with charset
    let json: serde_json::Value = http
        .get("/echo", RequestConfig::default().header("X-Test", "abc"))
        .await
        .unwrap()
        .into_json()
        .unwrap();
    assert_eq!(json["method"], "GET");
    assert_eq!(json["path"], "/echo");
    assert_eq!(json["customHeader"], "abc");

    // GET +json suffix
    let vnd: serde_json::Value = http
        .get("/vnd-json", RequestConfig::default())
        .await
        .unwrap()
        .into_json()
        .unwrap();
    assert_eq!(vnd["ok"], true);

    // POST JSON
    let posted: serde_json::Value = http
        .post(
            "/items",
            RequestBody::json(&serde_json::json!({"a": 1})).unwrap(),
            RequestConfig::default(),
        )
        .await
        .unwrap()
        .into_json()
        .unwrap();
    assert_eq!(posted["method"], "POST");
    assert_eq!(posted["contentType"], "application/json");
    assert_eq!(posted["body"], r#"{"a":1}"#);

    // POST form-urlencoded
    let form: serde_json::Value = http
        .post(
            "/form",
            RequestBody::Bytes {
                data: Bytes::from_static(b"foo=bar+baz&n=42"),
                content_type: Some("application/x-www-form-urlencoded".into()),
            },
            RequestConfig::default(),
        )
        .await
        .unwrap()
        .into_json()
        .unwrap();
    assert_eq!(form["contentType"], "application/x-www-form-urlencoded");
    assert_eq!(form["body"], "foo=bar+baz&n=42");

    // PUT / PATCH / DELETE
    let put: serde_json::Value = http
        .put("/r", RequestBody::text("up"), RequestConfig::default())
        .await
        .unwrap()
        .into_json()
        .unwrap();
    assert_eq!(put["method"], "PUT");
    assert_eq!(put["body"], "up");

    let patch: serde_json::Value = http
        .patch(
            "/r",
            RequestBody::bytes(b"bin".as_slice()),
            RequestConfig::default(),
        )
        .await
        .unwrap()
        .into_json()
        .unwrap();
    assert_eq!(patch["method"], "PATCH");
    assert_eq!(patch["body"], "bin");

    let del: serde_json::Value = http
        .delete("/r", RequestConfig::default())
        .await
        .unwrap()
        .into_json()
        .unwrap();
    assert_eq!(del["method"], "DELETE");

    // HEAD returns headers
    let head_headers = http
        .head("/h", RequestConfig::default())
        .await
        .unwrap()
        .into_headers()
        .unwrap();
    assert_eq!(head_headers.get("x-head-marker"), Some("present"));

    server.abort();
}

#[tokio::test]
async fn config_merging_headers_omission_extend_and_intercept() {
    // Case-insensitive header merging with nullable removal
    let base_headers = HeaderPatch::new()
        .set("Authorization", "Bearer a")
        .set("X-Keep", "1");

    let override_headers = HeaderPatch::new()
        .omit("authorization")
        .set("x-keep", "2")
        .set("X-New", "3");

    let merged = merge_headers([&base_headers, &override_headers]);
    assert_eq!(merged.get("authorization"), None);
    assert_eq!(merged.get("x-keep"), Some("2"));
    assert_eq!(merged.get("x-new"), Some("3"));

    // URL resolution with base_url and params
    let params = vec![
        ("b".to_string(), Some("2".to_string())),
        ("c".to_string(), Some("hello world".to_string())),
    ];
    let resolved = resolve_url(
        "/api/v1/items?a=1",
        Some("https://example.com/root/"),
        &params,
        false,
    )
    .unwrap();
    assert_eq!(
        resolved.as_str(),
        "https://example.com/api/v1/items?a=1&b=2&c=hello+world"
    );

    // Absolute URL overrides base_url
    let abs = resolve_url(
        "https://other.test/path",
        Some("https://example.com/root/"),
        &[],
        false,
    )
    .unwrap();
    assert_eq!(abs.as_str(), "https://other.test/path");

    // Service extend + intercept merging
    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            base_url: Some("https://base.example".into()),
            timeout: Some(5000),
            headers: base_headers.clone(),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    let child = http.extend(HttpConfig {
        timeout: Some(2500),
        headers: override_headers.clone(),
        ..HttpConfig::default()
    });
    let effective = child.resolve_config(None);
    assert_eq!(effective.base_url.as_deref(), Some("https://base.example"));
    assert_eq!(effective.timeout, Some(2500));

    let intercepted = http.merge_intercept(&[
        HttpConfig {
            timeout: Some(1500),
            ..HttpConfig::default()
        },
        HttpConfig {
            base_url: Some("https://override.example".into()),
            ..HttpConfig::default()
        },
    ]);
    assert_eq!(
        intercepted.base_url.as_deref(),
        Some("https://override.example")
    );
    assert_eq!(intercepted.timeout, Some(1500));
}

#[tokio::test]
async fn status_error_validate_status_and_sanitize_url() {
    let (base, server) = spawn_http_server(|_, path, _, _| async move {
        if path == "/404" {
            return (
                404,
                vec![("Content-Type".into(), "text/plain".into())],
                b"not found".to_vec(),
            );
        }
        (500, vec![], b"boom".to_vec())
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    // Non-2xx returns HttpError::StatusError with sanitized URL (credentials stripped)
    let url_with_creds = base.replace("http://", "http://alice:supersecret@") + "/500";
    let err = http
        .get(&url_with_creds, RequestConfig::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::StatusError));
    assert_eq!(err.status(), Some(500));
    let meta = err.meta();
    let meta_url = meta.url.as_deref().unwrap_or("");
    assert!(!meta_url.contains("alice"));
    assert!(!meta_url.contains("supersecret"));
    assert!(!err.to_string().contains("supersecret"));

    // Custom validate_status allows 404
    let url_404 = format!("{base}/404");
    let resp = http
        .get(
            &url_404,
            RequestConfig::default().validate_status(|s| s == 404),
        )
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(resp, "not found");

    // sanitize_url standalone
    assert_eq!(
        sanitize_url("https://user:pass@example.com:8443/a?b=1"),
        "https://example.com:8443/a?b=1"
    );

    server.abort();
}

#[tokio::test]
async fn timeout_and_abort_signal() {
    let (base, server) = spawn_http_server(|_, _, _, _| async move {
        tokio::time::sleep(Duration::from_millis(600)).await;
        (200, vec![], b"late".to_vec())
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    // Timeout
    let url_with_creds = base.replace("http://", "http://u:p@") + "/slow";
    let err = http
        .get(&url_with_creds, RequestConfig::default().timeout(100))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::Timeout));
    assert!(!err.meta().url.as_deref().unwrap_or("").contains("u:p"));

    // Pre-aborted signal
    let controller = AbortController::new();
    controller.abort("cancelled early");
    let slow_url = format!("{base}/slow");
    let err = http
        .get(
            &slow_url,
            RequestConfig::default().signal(controller.signal()),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::Aborted));

    // Mid-flight abort
    let controller2 = AbortController::new();
    let signal2 = controller2.signal();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        controller2.abort("mid-flight");
    });
    let err2 = http
        .get(&slow_url, RequestConfig::default().signal(signal2))
        .await
        .unwrap_err();
    assert_eq!(err2.code(), Some(HttpErrorCode::Aborted));

    server.abort();
}

#[tokio::test]
async fn redirect_follow_manual_and_error() {
    let (base, server) = spawn_http_server(|_, path, _, _| async move {
        if path == "/start" {
            return (302, vec![("Location".into(), "/dest".into())], Vec::new());
        }
        (
            200,
            vec![("Content-Type".into(), "text/plain".into())],
            b"arrived".to_vec(),
        )
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();
    let start_url = format!("{base}/start");

    // Follow (default)
    let text = http
        .get(&start_url, RequestConfig::default())
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(text, "arrived");

    // Manual
    let mut manual_cfg = RequestConfig::default().validate_status(|s| s == 302);
    manual_cfg.redirect = RedirectMode::Manual;
    let resp = http.request(&start_url, manual_cfg).await.unwrap();
    assert_eq!(resp.status, 302);
    assert_eq!(resp.headers.get("location"), Some("/dest"));

    // Error
    let err_cfg = RequestConfig {
        redirect: RedirectMode::Error,
        ..RequestConfig::default()
    };
    let err = http.get(&start_url, err_cfg).await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::RedirectError));

    server.abort();
}

#[tokio::test]
async fn retry_policy_backoff_retry_after_and_live_retries() {
    // Unit checks on retry helpers
    let policy = resolve_retry_policy(
        Some(&RetryConfig {
            max_retries: Some(3),
            delay: Some(100),
            backoff_factor: Some(2.0),
            max_delay: Some(500),
            jitter: Some(false),
            status_codes: None,
            methods: None,
        }),
        "GET",
        false,
    );
    assert_eq!(policy.max_retries, 3);
    assert_eq!(compute_backoff_delay(0, &policy, None), 100);
    assert_eq!(compute_backoff_delay(1, &policy, None), 200);
    assert_eq!(compute_backoff_delay(2, &policy, None), 400);
    assert_eq!(compute_backoff_delay(3, &policy, None), 500);

    // parse_retry_after delta-seconds and HTTP-date
    assert_eq!(parse_retry_after(Some("12")), Some(12_000));
    assert_eq!(parse_retry_after(Some("0")), Some(0));
    assert_eq!(parse_retry_after(Some("-5")), None);
    let now_ms = 1_700_000_000_000u64; // Tue, 14 Nov 2023 22:13:20 GMT
    let target = "Tue, 14 Nov 2023 22:13:25 GMT";
    assert_eq!(parse_retry_after_at(Some(target), now_ms), Some(5_000));

    // Live server: fails twice with 503 + Retry-After: 0, succeeds on 3rd attempt
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_srv = Arc::clone(&attempts);
    let (base, server) = spawn_http_server(move |method, path, _, _| {
        let attempts_srv = Arc::clone(&attempts_srv);
        async move {
            let n = attempts_srv.fetch_add(1, Ordering::SeqCst) + 1;
            if path == "/flaky" && n < 3 {
                return (
                    503,
                    vec![("Retry-After".into(), "0".into())],
                    format!("fail {n}").into_bytes(),
                );
            }
            if path == "/post-fail" {
                return (503, vec![], b"unavailable".to_vec());
            }
            (
                200,
                vec![("Content-Type".into(), "text/plain".into())],
                format!("ok:{method}:{n}").into_bytes(),
            )
        }
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            retry: Some(RetryConfig {
                max_retries: Some(3),
                delay: Some(10),
                backoff_factor: Some(1.0),
                max_delay: Some(50),
                jitter: None,
                status_codes: None,
                methods: None,
            }),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    // GET retries and succeeds on 3rd try
    let flaky_url = format!("{base}/flaky");
    let body = http
        .get(&flaky_url, RequestConfig::default())
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(body, "ok:GET:3");
    assert_eq!(attempts.load(Ordering::SeqCst), 3);

    // POST does not retry by default
    attempts.store(0, Ordering::SeqCst);
    let post_url = format!("{base}/post-fail");
    let post_err = http
        .post(&post_url, RequestBody::text("x"), RequestConfig::default())
        .await
        .unwrap_err();
    assert_eq!(post_err.status(), Some(503));
    assert_eq!(attempts.load(Ordering::SeqCst), 1);

    server.abort();
}
