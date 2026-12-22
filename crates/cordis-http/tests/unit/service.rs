use cordis_core::Context;
use cordis_fs::Fs;
use std::sync::Arc;

use url::Url;

use cordis_http::config::{HttpConfig, HttpProxyScope, ProxyDescriptor};
use cordis_http::service::{
    Http, PROXY_RESOLUTION_CACHE_LIMIT, ProxyResolutionCache, ResolvedProxyCacheEntry,
    default_transport,
};

fn make_entry(reg_id: u64, scheme: &str, url: &str) -> ResolvedProxyCacheEntry {
    ResolvedProxyCacheEntry {
        registration_id: reg_id,
        scheme: scheme.to_owned(),
        proxy: ProxyDescriptor::Http {
            url: url.to_owned(),
        },
        scope: HttpProxyScope {
            registration_id: reg_id,
            scheme: scheme.to_owned(),
        },
    }
}

#[test]
fn proxy_resolution_cache_enforces_128_cap_and_evicts_by_scope() {
    let mut cache = ProxyResolutionCache::new(PROXY_RESOLUTION_CACHE_LIMIT);
    for i in 0..PROXY_RESOLUTION_CACHE_LIMIT {
        let key = format!("http://127.0.0.1:{}", 10_000 + i);
        let scheme = if i % 2 == 0 { "http" } else { "https" };
        let reg_id = if i < 64 { 1 } else { 2 };
        cache.insert(key.clone(), make_entry(reg_id, scheme, &key));
    }
    assert_eq!(cache.len(), 128);
    assert!(cache.get("http://127.0.0.1:10000").is_some());

    // Updating an existing key does not evict anything.
    cache.insert(
        "http://127.0.0.1:10000".to_owned(),
        make_entry(1, "http", "http://127.0.0.1:10000/"),
    );
    assert_eq!(cache.len(), 128);
    assert_eq!(
        cache.get("http://127.0.0.1:10000").unwrap().proxy,
        ProxyDescriptor::Http {
            url: "http://127.0.0.1:10000/".to_owned()
        }
    );

    // Inserting a 129th distinct key evicts the oldest entry (10000).
    cache.insert(
        "http://127.0.0.1:20000".to_owned(),
        make_entry(3, "http", "http://127.0.0.1:20000/"),
    );
    assert_eq!(cache.len(), 128);
    assert!(cache.get("http://127.0.0.1:10000").is_none());
    assert!(cache.get("http://127.0.0.1:10001").is_some());
    assert!(cache.get("http://127.0.0.1:20000").is_some());

    // Evict only (reg_id = 1, scheme = "https"): 32 entries removed.
    cache.evict(1, Some("https"));
    assert_eq!(cache.len(), 96);
    assert!(cache.get("http://127.0.0.1:10001").is_none());
    assert!(cache.get("http://127.0.0.1:10002").is_some());

    // Evict all schemes for reg_id = 2: 64 entries removed.
    cache.evict(2, None);
    assert_eq!(cache.len(), 32);
    assert!(cache.get("http://127.0.0.1:10064").is_none());
    assert!(cache.get("http://127.0.0.1:20000").is_some());

    // Re-keying an existing entry to a different (registration_id, scheme) updates scope index.
    cache.insert(
        "http://127.0.0.1:20000".to_owned(),
        make_entry(99, "socks5", "http://127.0.0.1:20000/v2"),
    );
    cache.evict(3, Some("http"));
    assert!(cache.get("http://127.0.0.1:20000").is_some());
    cache.evict(99, Some("socks5"));
    assert!(cache.get("http://127.0.0.1:20000").is_none());

    // Clear resets all internal structures cleanly and allows subsequent reuse.
    cache.clear();
    assert_eq!(cache.len(), 0);
    cache.insert(
        "http://127.0.0.1:30000".to_owned(),
        make_entry(10, "http", "http://127.0.0.1:30000/"),
    );
    assert_eq!(cache.len(), 1);
}

#[test]
fn resolve_proxy_normalizes_http_descriptor_and_respects_precompiled_and_mutated_no_proxy() {
    let ctx = Context::new();
    let initial_cfg = HttpConfig {
        proxy_agent: Some("myproxy://PROXY.INTERNAL:8080".to_owned()),
        no_proxy: Some(vec!["bypass.local".to_owned()]),
        ..HttpConfig::default()
    };
    let http =
        Http::register_with(&ctx, initial_cfg, Arc::new(Fs::new()), default_transport()).unwrap();
    assert!(http.config().compiled_no_proxy().is_some());

    let child = http.extend(HttpConfig {
        no_proxy: Some(vec!["child.local".to_owned()]),
        ..HttpConfig::default()
    });
    assert!(child.config().compiled_no_proxy().is_some());

    let _disp = http
        .proxy(&["myproxy"], |url| ProxyDescriptor::Http {
            url: format!("HTTP://{}:{}", url.host_str().unwrap(), url.port().unwrap()),
        })
        .unwrap();

    let target = Url::parse("https://api.example.com/v1").unwrap();
    let (proxy, _scope) = http
        .resolve_proxy_for_config(&target, http.config())
        .unwrap()
        .expect("should resolve proxy");
    assert_eq!(
        proxy,
        ProxyDescriptor::Http {
            url: "http://proxy.internal:8080/".to_owned()
        }
    );

    let bypassed = Url::parse("https://svc.bypass.local/").unwrap();
    assert!(
        http.resolve_proxy_for_config(&bypassed, http.config())
            .unwrap()
            .is_none()
    );

    // Direct mutation of no_proxy on a cloned config takes effect immediately.
    let mut mutated = http.config().clone();
    mutated
        .no_proxy
        .as_mut()
        .unwrap()
        .push("api.example.com".to_owned());
    assert!(
        http.resolve_proxy_for_config(&target, &mutated)
            .unwrap()
            .is_none()
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn http_request_error_for_status_retains_method_and_sanitized_url() {
    use bytes::Bytes;
    use futures_util::future::BoxFuture;

    use cordis_http::body::HttpResponse;
    use cordis_http::config::RequestConfig;
    use cordis_http::error::{HttpError, HttpErrorCode};
    use cordis_http::events::{ClientWebSocket, FetchInit, WebSocketInit};
    use cordis_http::transport::HttpTransport;

    struct FixedStatusTransport(u16, &'static str);

    impl HttpTransport for FixedStatusTransport {
        fn fetch(
            &self,
            url: Url,
            _init: FetchInit,
            _proxy_scope: Option<HttpProxyScope>,
        ) -> BoxFuture<'static, Result<HttpResponse, HttpError>> {
            let status = self.0;
            let text = self.1;
            Box::pin(async move {
                Ok(
                    HttpResponse::new(status, text, Bytes::from_static(b"error-payload"))
                        .with_url(url.as_str()),
                )
            })
        }

        fn websocket(
            &self,
            url: Url,
            _init: WebSocketInit,
            _proxy_scope: Option<HttpProxyScope>,
        ) -> Result<ClientWebSocket, HttpError> {
            Err(HttpError::network("GET", url.as_str(), None))
        }
    }

    let ctx = Context::new();
    let http = Http::register_with(
        &ctx,
        HttpConfig::default(),
        Arc::new(Fs::new()),
        Arc::new(FixedStatusTransport(403, "Forbidden")),
    )
    .unwrap();

    let resp = http
        .request(
            "https://alice:s3cr3t@api.example.com/v1/secrets",
            RequestConfig::new().method("DELETE"),
        )
        .await
        .unwrap();
    assert!(!resp.is_success());

    let ref_err = resp.error_for_status_ref().unwrap_err();
    assert_eq!(ref_err.code(), Some(HttpErrorCode::StatusError));
    assert_eq!(ref_err.status(), Some(403));
    assert_eq!(ref_err.method(), Some("DELETE"));
    assert_eq!(ref_err.url(), Some("https://api.example.com/v1/secrets"));
    assert_eq!(
        ref_err.message(),
        "DELETE https://api.example.com/v1/secrets failed with status 403 Forbidden"
    );
    assert!(!ref_err.to_string().contains("alice"));
    assert!(!ref_err.to_string().contains("s3cr3t"));
    assert!(ref_err.response().is_none());

    let owned_err = resp.error_for_status().unwrap_err();
    assert_eq!(owned_err.code(), Some(HttpErrorCode::StatusError));
    assert_eq!(owned_err.status(), Some(403));
    assert_eq!(owned_err.method(), Some("DELETE"));
    assert_eq!(owned_err.url(), Some("https://api.example.com/v1/secrets"));
    assert_eq!(owned_err.message(), ref_err.message());
    assert_eq!(
        owned_err.response().unwrap().text().await.unwrap(),
        "error-payload"
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn shorthand_methods_preserve_config_without_cloning() {
    use cordis_core::EventOptions;
    use cordis_http::body::{HttpResponse, RequestBody};
    use cordis_http::config::{RequestConfig, ResponseType};
    use cordis_http::error::HttpErrorCode;
    use cordis_http::events::HttpFetchEvent;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();
    ctx.events()
        .on_cascade_async::<HttpFetchEvent, _>(
            |payload, _next| {
                Box::pin(async move {
                    let init = payload.init();
                    let method = init.method.clone();
                    let url = payload.url.to_string();
                    let custom_hdr = init.headers.get("x-test").unwrap_or("").to_owned();
                    if url.contains("/status/404") {
                        return Ok(Ok(HttpResponse::new(404, "Not Found", "missing")
                            .with_header("content-type", "text/plain")));
                    }
                    let body_text = match init.body {
                        RequestBody::Empty => String::new(),
                        RequestBody::Text(text) => text,
                        RequestBody::Bytes { data, .. } => {
                            String::from_utf8_lossy(&data).into_owned()
                        }
                        _ => "<other>".to_owned(),
                    };
                    let resp_body = format!("{method}|{url}|{custom_hdr}|{body_text}");
                    Ok(Ok(HttpResponse::new(200, "OK", resp_body)
                        .with_header("content-type", "text/plain")
                        .with_header("x-method", method)))
                })
            },
            EventOptions::prepend(),
        )
        .unwrap();

    let get_res = http
        .get(
            "https://example.test/get",
            RequestConfig::new()
                .param("a", "1")
                .header("x-test", "hdr-get"),
        )
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(get_res, "GET|https://example.test/get?a=1|hdr-get|");

    let del_res = http
        .delete(
            "https://example.test/del",
            RequestConfig::new().header("x-test", "hdr-del"),
        )
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(del_res, "DELETE|https://example.test/del|hdr-del|");

    let post_res = http
        .post(
            "https://example.test/post",
            "post-body",
            RequestConfig::new().header("x-test", "hdr-post"),
        )
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(
        post_res,
        "POST|https://example.test/post|hdr-post|post-body"
    );

    let put_res = http
        .put(
            "https://example.test/put",
            "put-body",
            RequestConfig::new().header("x-test", "hdr-put"),
        )
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(put_res, "PUT|https://example.test/put|hdr-put|put-body");

    let patch_res = http
        .patch(
            "https://example.test/patch",
            "patch-body",
            RequestConfig::new().header("x-test", "hdr-patch"),
        )
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(
        patch_res,
        "PATCH|https://example.test/patch|hdr-patch|patch-body"
    );

    // HEAD defaults to ResponseType::Headers
    let head_headers = http
        .head("https://example.test/head", RequestConfig::new())
        .await
        .unwrap()
        .into_headers()
        .unwrap();
    assert_eq!(head_headers.get("x-method"), Some("HEAD"));

    // Default status validator rejects 404
    let err = http
        .get("https://example.test/status/404", RequestConfig::new())
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::StatusError));

    // Custom status validator accepts 404 and custom response_type overrides decoding
    let bytes = http
        .get(
            "https://example.test/status/404",
            RequestConfig::new()
                .validate_status(|status| status == 404)
                .response_type(ResponseType::Bytes),
        )
        .await
        .unwrap()
        .into_bytes()
        .unwrap();
    assert_eq!(bytes.as_ref(), b"missing");
}
