use cordis_core::Context;
use cordis_http::{
    ClientWebSocket, FetchInit, Http, HttpConfig, HttpError, HttpProxyScope, HttpResponse,
    HttpTransport, WebSocketInit,
};
use cordis_package_wasm::abi::{HttpRpcRequest, HttpRpcResponse, decode_postcard, encode_postcard};
use cordis_package_wasm::bridges::{WasmHttpPolicy, http_client_rpc_service_with_policy};
use futures_util::future::BoxFuture;
use std::sync::{Arc, Mutex};
use url::Url;

#[derive(Debug, Clone)]
struct RecordedHop {
    url: String,
    method: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

struct RedirectHeaderTransport {
    hops: Arc<Mutex<Vec<RecordedHop>>>,
}

impl HttpTransport for RedirectHeaderTransport {
    fn fetch(
        &self,
        url: Url,
        init: FetchInit,
        _proxy_scope: Option<HttpProxyScope>,
    ) -> BoxFuture<'static, Result<HttpResponse, HttpError>> {
        let hops = Arc::clone(&self.hops);
        Box::pin(async move {
            let body = match &init.body {
                cordis_http::RequestBody::Bytes { data, .. } => data.to_vec(),
                cordis_http::RequestBody::Empty => Vec::new(),
                _ => Vec::new(),
            };
            let headers: Vec<(String, String)> = init
                .headers
                .iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), v.to_owned()))
                .collect();
            hops.lock().unwrap().push(RecordedHop {
                url: url.to_string(),
                method: init.method.clone(),
                headers,
                body,
            });

            match url.path() {
                "/post-301" => {
                    let mut resp = HttpResponse::empty(301, "Moved Permanently");
                    resp.headers.set("location", "/final-301");
                    Ok(resp)
                }
                "/post-302" => {
                    let mut resp = HttpResponse::empty(302, "Found");
                    resp.headers.set("location", "/final-302");
                    Ok(resp)
                }
                "/post-303" => {
                    let mut resp = HttpResponse::empty(303, "See Other");
                    resp.headers.set("location", "/final-303");
                    Ok(resp)
                }
                "/head-303" => {
                    let mut resp = HttpResponse::empty(303, "See Other");
                    resp.headers.set("location", "/final-head-303");
                    Ok(resp)
                }
                "/cross-host" => {
                    let mut resp = HttpResponse::empty(302, "Found");
                    resp.headers.set("location", "http://1.1.1.1/cross-final");
                    Ok(resp)
                }
                "/post-307" => {
                    let mut resp = HttpResponse::empty(307, "Temporary Redirect");
                    resp.headers.set("location", "/final-307");
                    Ok(resp)
                }
                "/post-308" => {
                    let mut resp = HttpResponse::empty(308, "Permanent Redirect");
                    resp.headers.set("location", "/final-308");
                    Ok(resp)
                }
                _ => {
                    let mut resp = HttpResponse::new(200, "OK", "ok");
                    resp.headers.set("content-length", "2");
                    Ok(resp)
                }
            }
        })
    }

    fn websocket(
        &self,
        _url: Url,
        _init: WebSocketInit,
        _proxy_scope: Option<HttpProxyScope>,
    ) -> Result<ClientWebSocket, HttpError> {
        Err(HttpError::config_error("websocket unused in test"))
    }
}

#[tokio::test]
async fn http_client_rpc_service_strips_stale_body_headers_preserves_head_and_keeps_307_308() {
    let hops = Arc::new(Mutex::new(Vec::new()));
    let ctx = Context::new();
    let fs = Arc::new(cordis_fs::Fs::new());
    let http = Http::register_with(
        &ctx,
        HttpConfig::default(),
        fs,
        Arc::new(RedirectHeaderTransport {
            hops: Arc::clone(&hops),
        }),
    )
    .unwrap();
    let svc = http_client_rpc_service_with_policy(
        Arc::new(http),
        WasmHttpPolicy::default().with_max_redirects(3),
    );

    // 1. 301, 302, and 303 POST redirects downgrade to bodyless GET and strip
    //    content-length, content-type, and transfer-encoding (mixed-case).
    for path in ["/post-301", "/post-302", "/post-303"] {
        hops.lock().unwrap().clear();
        let req = encode_postcard(&HttpRpcRequest {
            method: "POST".to_owned(),
            url: format!("http://93.184.216.34{path}"),
            headers: vec![
                ("cOnTeNt-TyPe".to_owned(), "application/json".to_owned()),
                ("CoNtEnT-LeNgTh".to_owned(), "7".to_owned()),
                ("TrAnSfEr-EnCoDiNg".to_owned(), "chunked".to_owned()),
                ("X-Keep".to_owned(), "yes".to_owned()),
            ],
            body: b"payload".to_vec(),
            timeout_ms: None,
        })
        .unwrap();
        let raw = svc.call("request", req).await.unwrap();
        let resp: HttpRpcResponse = decode_postcard(&raw).unwrap();
        assert_eq!(resp.status, 200);

        let recorded = hops.lock().unwrap().clone();
        assert_eq!(recorded.len(), 2, "{path}");
        assert_eq!(recorded[0].method, "POST", "{path}");
        assert!(
            recorded[0]
                .headers
                .iter()
                .any(|(k, v)| k == "content-type" && v == "application/json"),
            "{path} hop 0 should include content-type"
        );
        assert_eq!(recorded[1].method, "GET", "{path}");
        assert!(
            recorded[1].body.is_empty(),
            "{path} hop 1 body must be empty"
        );
        for stripped in ["content-length", "content-type", "transfer-encoding"] {
            assert!(
                !recorded[1].headers.iter().any(|(k, _)| k == stripped),
                "{path} hop 1 must strip {stripped}, got: {:?}",
                recorded[1].headers
            );
        }
        assert!(
            recorded[1]
                .headers
                .iter()
                .any(|(k, v)| k == "x-keep" && v == "yes"),
            "{path} hop 1 should preserve unrelated headers"
        );
    }

    // 2. 303 after HEAD preserves HEAD per RFC 9110 §15.4.4, keeps body empty, and strips body headers.
    hops.lock().unwrap().clear();
    let head_req = encode_postcard(&HttpRpcRequest {
        method: "HEAD".to_owned(),
        url: "http://93.184.216.34/head-303".to_owned(),
        headers: vec![
            ("Content-Type".to_owned(), "text/plain".to_owned()),
            ("Content-Length".to_owned(), "5".to_owned()),
            ("Transfer-Encoding".to_owned(), "chunked".to_owned()),
            ("X-Trace".to_owned(), "head".to_owned()),
        ],
        body: b"stray".to_vec(),
        timeout_ms: None,
    })
    .unwrap();
    let raw = svc.call("request", head_req).await.unwrap();
    let resp: HttpRpcResponse = decode_postcard(&raw).unwrap();
    assert_eq!(resp.status, 200);

    let head_hops = hops.lock().unwrap().clone();
    assert_eq!(head_hops.len(), 2);
    assert_eq!(head_hops[0].method, "HEAD");
    assert_eq!(head_hops[1].method, "HEAD");
    assert!(head_hops[1].body.is_empty());
    for stripped in ["content-length", "content-type", "transfer-encoding"] {
        assert!(
            !head_hops[1].headers.iter().any(|(k, _)| k == stripped),
            "HEAD 303 hop 1 must strip {stripped}, got: {:?}",
            head_hops[1].headers
        );
    }
    assert!(
        head_hops[1]
            .headers
            .iter()
            .any(|(k, v)| k == "x-trace" && v == "head")
    );

    // 3. Cross-origin redirect drops Host (and credentials).
    hops.lock().unwrap().clear();
    let cross_req = encode_postcard(&HttpRpcRequest {
        method: "GET".to_owned(),
        url: "http://93.184.216.34/cross-host".to_owned(),
        headers: vec![
            ("hOsT".to_owned(), "override.example".to_owned()),
            ("Authorization".to_owned(), "Bearer tok".to_owned()),
            ("X-Keep".to_owned(), "cross".to_owned()),
        ],
        body: Vec::new(),
        timeout_ms: None,
    })
    .unwrap();
    let raw = svc.call("request", cross_req).await.unwrap();
    let resp: HttpRpcResponse = decode_postcard(&raw).unwrap();
    assert_eq!(resp.status, 200);

    let cross_hops = hops.lock().unwrap().clone();
    assert_eq!(cross_hops.len(), 2);
    assert_eq!(cross_hops[1].url, "http://1.1.1.1/cross-final");
    assert!(
        !cross_hops[1]
            .headers
            .iter()
            .any(|(k, _)| k == "host" || k == "authorization"),
        "cross-origin hop 1 must not retain host or authorization: {:?}",
        cross_hops[1].headers
    );
    assert!(
        cross_hops[1]
            .headers
            .iter()
            .any(|(k, v)| k == "x-keep" && v == "cross")
    );

    // 4. 307 and 308 POST redirects preserve method, body, and Content-Type.
    for path in ["/post-307", "/post-308"] {
        hops.lock().unwrap().clear();
        let req = encode_postcard(&HttpRpcRequest {
            method: "POST".to_owned(),
            url: format!("http://93.184.216.34{path}"),
            headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
            body: br#"{"keep":true}"#.to_vec(),
            timeout_ms: None,
        })
        .unwrap();
        let raw = svc.call("request", req).await.unwrap();
        let resp: HttpRpcResponse = decode_postcard(&raw).unwrap();
        assert_eq!(resp.status, 200);

        let recorded = hops.lock().unwrap().clone();
        assert_eq!(recorded.len(), 2, "{path}");
        assert_eq!(recorded[1].method, "POST", "{path}");
        assert_eq!(recorded[1].body, br#"{"keep":true}"#, "{path}");
        assert!(
            recorded[1]
                .headers
                .iter()
                .any(|(k, v)| k == "content-type" && v == "application/json"),
            "{path} hop 1 must preserve content-type, got: {:?}",
            recorded[1].headers
        );
    }
}
