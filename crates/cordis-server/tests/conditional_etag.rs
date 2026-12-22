#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

use std::sync::Arc;

use cordis_core::Context;
use cordis_http::{Http, HttpConfig, RequestBody, RequestConfig};
use cordis_server::http_util;
use cordis_server::{
    BodyLimit, Headers, Request, Response, RouteOptions, Server, ServerConfig, compute_etag_bytes,
    is_fresh,
};

const SAMPLE_MTIME_MS: i64 = 1_700_000_000_000; // Tue, 14 Nov 2023 22:13:20 GMT
const SAMPLE_MTIME_HTTP: &str = "Tue, 14 Nov 2023 22:13:20 GMT";
const OLDER_MTIME_HTTP: &str = "Tue, 14 Nov 2023 22:13:19 GMT";
const NEWER_MTIME_HTTP: &str = "Tue, 14 Nov 2023 22:13:21 GMT";

#[test]
fn compute_etag_bytes_generates_strong_and_weak_blake3_etags() {
    let payload = b"hello conditional world";
    let expected_hex = blake3::hash(payload).to_hex();

    let strong = compute_etag_bytes(payload, true);
    let weak = compute_etag_bytes(payload, false);

    assert_eq!(strong, format!("\"{expected_hex}\""));
    assert_eq!(weak, format!("W/\"{expected_hex}\""));
    assert_eq!(strong, http_util::compute_etag_bytes(payload, true));
    assert_eq!(weak, http_util::compute_etag_bytes(payload, false));

    #[cfg(feature = "static-files")]
    {
        assert_eq!(
            strong,
            cordis_server::static_files::http::compute_etag_bytes(payload, true)
        );
        assert_eq!(
            weak,
            cordis_server::static_files::http::compute_etag_bytes(payload, false)
        );
    }

    let other = compute_etag_bytes(b"different payload", true);
    assert_ne!(strong, other);
}

#[test]
fn is_fresh_handles_weak_comparison_lists_wildcards_precedence_and_ims() {
    let strong = compute_etag_bytes(b"v1", true);
    let weak = compute_etag_bytes(b"v1", false);
    let other = compute_etag_bytes(b"v2", true);

    // Weak comparison ignores W/ prefix in both directions.
    let mut h = Headers::new();
    h.set("if-none-match", weak.clone());
    assert!(is_fresh(&h, Some(&strong), None));
    assert!(is_fresh(&h, Some(&weak), None));
    assert!(!is_fresh(&h, Some(&other), None));

    let mut h_strong = Headers::new();
    h_strong.set("if-none-match", strong.clone());
    assert!(is_fresh(&h_strong, Some(&strong), None));
    assert!(is_fresh(&h_strong, Some(&weak), None));

    // Comma-separated ETag lists.
    let mut h_list = Headers::new();
    h_list.set("if-none-match", format!("{other}, W/{strong}, \"third\""));
    assert!(is_fresh(&h_list, Some(&strong), None));
    assert!(is_fresh(&h_list, Some(&weak), None));
    assert!(!is_fresh(&h_list, Some("\"fourth\""), None));

    // Wildcard '*' matches any representation.
    let mut h_star = Headers::new();
    h_star.set("if-none-match", " * ");
    assert!(is_fresh(&h_star, Some(&strong), None));
    assert!(is_fresh(&h_star, None, Some(SAMPLE_MTIME_MS)));

    // If-None-Match takes precedence over If-Modified-Since (RFC 9110 Section 13.1.2).
    let mut h_mismatch_inm_fresh_ims = Headers::new();
    h_mismatch_inm_fresh_ims.set("if-none-match", other.clone());
    h_mismatch_inm_fresh_ims.set("if-modified-since", NEWER_MTIME_HTTP);
    assert!(!is_fresh(
        &h_mismatch_inm_fresh_ims,
        Some(&strong),
        Some(SAMPLE_MTIME_MS)
    ));
    assert!(!is_fresh(
        &h_mismatch_inm_fresh_ims,
        None,
        Some(SAMPLE_MTIME_MS)
    ));

    let mut h_match_inm_stale_ims = Headers::new();
    h_match_inm_stale_ims.set("if-none-match", strong.clone());
    h_match_inm_stale_ims.set("if-modified-since", OLDER_MTIME_HTTP);
    assert!(is_fresh(
        &h_match_inm_stale_ims,
        Some(&strong),
        Some(SAMPLE_MTIME_MS)
    ));

    // If-Modified-Since fallback when If-None-Match is absent.
    let mut h_ims_exact = Headers::new();
    h_ims_exact.set("if-modified-since", SAMPLE_MTIME_HTTP);
    assert!(is_fresh(&h_ims_exact, None, Some(SAMPLE_MTIME_MS)));
    assert!(is_fresh(&h_ims_exact, Some(&strong), Some(SAMPLE_MTIME_MS)));
    assert!(!is_fresh(&h_ims_exact, None, Some(-1)));

    let mut h_ims_older = Headers::new();
    h_ims_older.set("if-modified-since", OLDER_MTIME_HTTP);
    assert!(!is_fresh(&h_ims_older, None, Some(SAMPLE_MTIME_MS)));

    let mut h_ims_invalid = Headers::new();
    h_ims_invalid.set("if-modified-since", "not-a-date");
    assert!(!is_fresh(&h_ims_invalid, None, Some(SAMPLE_MTIME_MS)));
}

#[test]
fn request_is_fresh_only_applies_to_get_and_head() {
    let etag = compute_etag_bytes(b"resource", true);
    let mut headers = Headers::new();
    headers.set("if-none-match", etag.clone());
    headers.set("if-modified-since", NEWER_MTIME_HTTP);

    let get_req = Request::new("GET", "/item", headers.clone(), None, BodyLimit::default());
    let head_req = Request::new("HEAD", "/item", headers.clone(), None, BodyLimit::default());
    let post_req = Request::new("POST", "/item", headers.clone(), None, BodyLimit::default());
    let put_req = Request::new("PUT", "/item", headers.clone(), None, BodyLimit::default());
    let delete_req = Request::new("DELETE", "/item", headers, None, BodyLimit::default());

    assert!(get_req.is_fresh(Some(&etag), Some(SAMPLE_MTIME_MS)));
    assert!(head_req.is_fresh(Some(&etag), Some(SAMPLE_MTIME_MS)));
    assert!(!post_req.is_fresh(Some(&etag), Some(SAMPLE_MTIME_MS)));
    assert!(!put_req.is_fresh(Some(&etag), Some(SAMPLE_MTIME_MS)));
    assert!(!delete_req.is_fresh(Some(&etag), Some(SAMPLE_MTIME_MS)));
}

#[tokio::test]
async fn response_helpers_preserve_headers_clear_body_and_remove_content_length_on_304() {
    let payload = b"{\"ok\":true}";
    let weak_tag = compute_etag_bytes(payload, false);

    let res = Response::new();
    res.set_header("cache-control", "public, max-age=60")
        .set_header("vary", "Accept-Encoding")
        .set_header("content-length", payload.len().to_string())
        .etag_from_bytes(payload, false)
        .last_modified(SAMPLE_MTIME_MS)
        .bytes(payload.to_vec());

    // Emitted header preserves W/ prefix.
    assert_eq!(
        res.headers().get("etag").as_deref(),
        Some(weak_tag.as_str())
    );
    assert_eq!(
        res.headers().get("last-modified").as_deref(),
        Some(SAMPLE_MTIME_HTTP)
    );

    // Switching to 304 clears buffered body and removes Content-Length while preserving cache headers.
    res.not_modified();
    let (status, status_text, headers, body) = res.into_parts().await.unwrap();
    assert_eq!(status, 304);
    assert_eq!(status_text, "Not Modified");
    assert!(body.is_empty());
    assert_eq!(headers.get("content-length"), None);
    assert_eq!(headers.get("etag").as_deref(), Some(weak_tag.as_str()));
    assert_eq!(
        headers.get("last-modified").as_deref(),
        Some(SAMPLE_MTIME_HTTP)
    );
    assert_eq!(
        headers.get("cache-control").as_deref(),
        Some("public, max-age=60")
    );
    assert_eq!(headers.get("vary").as_deref(), Some("Accept-Encoding"));

    // Negative last_modified is ignored.
    let res_neg = Response::new();
    res_neg.last_modified(-500);
    assert_eq!(res_neg.headers().get("last-modified"), None);
}

#[tokio::test]
async fn response_check_fresh_handles_hit_miss_and_post() {
    let payload = b"dynamic payload";
    let tag = compute_etag_bytes(payload, true);

    // Cache hit on GET: sets validators, switches to 304, clears pre-buffered body & Content-Length.
    let mut hit_headers = Headers::new();
    hit_headers.set("if-none-match", tag.clone());
    let hit_req = Request::new("GET", "/dyn", hit_headers, None, BodyLimit::default());
    let hit_res = Response::new();
    hit_res
        .set_header("cache-control", "private, max-age=30")
        .set_header("vary", "Accept")
        .set_header("content-length", payload.len().to_string())
        .bytes(payload.to_vec());
    assert!(hit_res.check_fresh(&hit_req, Some(&tag), Some(SAMPLE_MTIME_MS)));
    let (status, _, headers, body) = hit_res.into_parts().await.unwrap();
    assert_eq!(status, 304);
    assert!(body.is_empty());
    assert_eq!(headers.get("content-length"), None);
    assert_eq!(headers.get("etag").as_deref(), Some(tag.as_str()));
    assert_eq!(
        headers.get("last-modified").as_deref(),
        Some(SAMPLE_MTIME_HTTP)
    );
    assert_eq!(
        headers.get("cache-control").as_deref(),
        Some("private, max-age=30")
    );
    assert_eq!(headers.get("vary").as_deref(), Some("Accept"));

    // Cache miss on GET: sets validators and leaves status 200 so handler writes body.
    let miss_req = Request::new("GET", "/dyn", Headers::new(), None, BodyLimit::default());
    let miss_res = Response::new();
    assert!(!miss_res.check_fresh(&miss_req, Some(&tag), Some(SAMPLE_MTIME_MS)));
    miss_res.bytes(payload.to_vec());
    let (status, _, headers, body) = miss_res.into_parts().await.unwrap();
    assert_eq!(status, 200);
    assert_eq!(body, payload);
    assert_eq!(headers.get("etag").as_deref(), Some(tag.as_str()));
    assert_eq!(
        headers.get("last-modified").as_deref(),
        Some(SAMPLE_MTIME_HTTP)
    );

    // POST with matching If-None-Match never returns 304.
    let mut post_headers = Headers::new();
    post_headers.set("if-none-match", tag.clone());
    let post_req = Request::new("POST", "/dyn", post_headers, None, BodyLimit::default());
    let post_res = Response::new();
    assert!(!post_res.check_fresh(&post_req, Some(&tag), Some(SAMPLE_MTIME_MS)));
    post_res.text("created");
    let (status, _, _, body) = post_res.into_parts().await.unwrap();
    assert_eq!(status, 200);
    assert_eq!(body, b"created");
}

#[tokio::test]
async fn real_http_round_trip_conditional_requests() {
    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    let strong_body = b"{\"message\":\"hello strong\"}".to_vec();
    let strong_etag = compute_etag_bytes(&strong_body, true);

    let weak_body = b"{\"message\":\"hello weak\"}".to_vec();
    let weak_etag = compute_etag_bytes(&weak_body, false);

    // Dynamic GET/HEAD/POST route using strong ETag + Last-Modified + check_fresh.
    let body_for_get = strong_body.clone();
    let etag_for_get = strong_etag.clone();
    server
        .get(
            &ctx,
            "/items/strong",
            Arc::new(move |req, res, _next| {
                let body = body_for_get.clone();
                let etag = etag_for_get.clone();
                Box::pin(async move {
                    res.set_header("cache-control", "public, max-age=120")
                        .set_header("vary", "Accept-Encoding")
                        .set_header("content-type", "application/json")
                        .set_header("content-length", body.len().to_string())
                        .bytes(body);
                    let _ = res.check_fresh(&req, Some(&etag), Some(SAMPLE_MTIME_MS));
                    Ok(None)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let body_for_head = strong_body.clone();
    let etag_for_head = strong_etag.clone();
    server
        .head(
            &ctx,
            "/items/strong",
            Arc::new(move |req, res, _next| {
                let body = body_for_head.clone();
                let etag = etag_for_head.clone();
                Box::pin(async move {
                    res.set_header("cache-control", "public, max-age=120")
                        .set_header("vary", "Accept-Encoding")
                        .set_header("content-length", body.len().to_string());
                    if !res.check_fresh(&req, Some(&etag), Some(SAMPLE_MTIME_MS)) {
                        res.set_status(200);
                    }
                    Ok(None)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let etag_for_post = strong_etag.clone();
    server
        .post(
            &ctx,
            "/items/strong",
            Arc::new(move |req, res, _next| {
                let etag = etag_for_post.clone();
                Box::pin(async move {
                    let incoming = req.text().await?;
                    if !res.check_fresh(&req, Some(&etag), Some(SAMPLE_MTIME_MS)) {
                        res.text(format!("posted:{incoming}"));
                    }
                    Ok(None)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    // Dynamic GET route emitting a weak ETag (preserving W/ on headers).
    let body_for_weak = weak_body.clone();
    let etag_for_weak = weak_etag.clone();
    server
        .get(
            &ctx,
            "/items/weak",
            Arc::new(move |req, res, _next| {
                let body = body_for_weak.clone();
                let etag = etag_for_weak.clone();
                Box::pin(async move {
                    res.set_header("cache-control", "no-cache");
                    if !res.check_fresh(&req, Some(&etag), None) {
                        res.set_header("content-type", "application/json")
                            .bytes(body);
                    }
                    Ok(None)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let strong_url = format!("{}/items/strong", server.public_url());
    let weak_url = format!("{}/items/weak", server.public_url());

    // 1. Unconditional GET returns 200 OK with ETag, Last-Modified, Cache-Control, Vary, and body.
    let r1 = http
        .request(&strong_url, RequestConfig::new())
        .await
        .unwrap();
    assert_eq!(r1.status, 200);
    assert_eq!(r1.headers.get("etag"), Some(strong_etag.as_str()));
    assert_eq!(r1.headers.get("last-modified"), Some(SAMPLE_MTIME_HTTP));
    assert_eq!(r1.headers.get("cache-control"), Some("public, max-age=120"));
    assert_eq!(r1.headers.get("vary"), Some("Accept-Encoding"));
    assert_eq!(r1.bytes().await.unwrap(), strong_body);

    // 2. Conditional GET with matching If-None-Match returns 304 Not Modified with empty body,
    //    preserved cache headers, and no Content-Length.
    let mut cfg = RequestConfig::new();
    cfg.config.headers = cfg.config.headers.set("if-none-match", &strong_etag);
    let r2 = http.request(&strong_url, cfg).await.unwrap();
    assert_eq!(r2.status, 304);
    assert_eq!(r2.headers.get("etag"), Some(strong_etag.as_str()));
    assert_eq!(r2.headers.get("last-modified"), Some(SAMPLE_MTIME_HTTP));
    assert_eq!(r2.headers.get("cache-control"), Some("public, max-age=120"));
    assert_eq!(r2.headers.get("vary"), Some("Accept-Encoding"));
    assert_eq!(r2.headers.get("content-length"), None);
    assert!(r2.bytes().await.unwrap().is_empty());

    // 3. Conditional HEAD with matching If-None-Match returns 304 Not Modified with empty body.
    let mut cfg = RequestConfig::new();
    cfg.method = Some("HEAD".to_owned());
    cfg.config.headers = cfg.config.headers.set("if-none-match", &strong_etag);
    let r3 = http.request(&strong_url, cfg).await.unwrap();
    assert_eq!(r3.status, 304);
    assert_eq!(r3.headers.get("etag"), Some(strong_etag.as_str()));
    assert_eq!(r3.headers.get("content-length"), None);
    assert!(r3.bytes().await.unwrap().is_empty());

    // 4. Conditional GET with comma-separated If-None-Match list returns 304.
    let mut cfg = RequestConfig::new();
    cfg.config.headers = cfg
        .config
        .headers
        .set("if-none-match", format!("\"other\", W/{strong_etag}"));
    let r4 = http.request(&strong_url, cfg).await.unwrap();
    assert_eq!(r4.status, 304);
    assert!(r4.bytes().await.unwrap().is_empty());

    // 5. Conditional GET with wildcard '*' returns 304.
    let mut cfg = RequestConfig::new();
    cfg.config.headers = cfg.config.headers.set("if-none-match", "*");
    let r5 = http.request(&strong_url, cfg).await.unwrap();
    assert_eq!(r5.status, 304);
    assert!(r5.bytes().await.unwrap().is_empty());

    // 6. If-None-Match takes precedence over If-Modified-Since (mismatching INM + fresh IMS -> 200).
    let mut cfg = RequestConfig::new();
    cfg.config.headers = cfg
        .config
        .headers
        .set("if-none-match", "\"stale-etag\"")
        .set("if-modified-since", NEWER_MTIME_HTTP);
    let r6 = http.request(&strong_url, cfg).await.unwrap();
    assert_eq!(r6.status, 200);
    assert_eq!(r6.bytes().await.unwrap(), strong_body);

    // 7. If-Modified-Since fallback without If-None-Match -> 304 when fresh, 200 when stale.
    let mut cfg = RequestConfig::new();
    cfg.config.headers = cfg
        .config
        .headers
        .set("if-modified-since", SAMPLE_MTIME_HTTP);
    let r7_fresh = http.request(&strong_url, cfg).await.unwrap();
    assert_eq!(r7_fresh.status, 304);
    assert!(r7_fresh.bytes().await.unwrap().is_empty());

    let mut cfg = RequestConfig::new();
    cfg.config.headers = cfg
        .config
        .headers
        .set("if-modified-since", OLDER_MTIME_HTTP);
    let r7_stale = http.request(&strong_url, cfg).await.unwrap();
    assert_eq!(r7_stale.status, 200);
    assert_eq!(r7_stale.bytes().await.unwrap(), strong_body);

    // 8. Weak ETag route preserves W/ prefix on emitted header and matches strong If-None-Match.
    let r8_200 = http.request(&weak_url, RequestConfig::new()).await.unwrap();
    assert_eq!(r8_200.status, 200);
    assert_eq!(r8_200.headers.get("etag"), Some(weak_etag.as_str()));
    assert_eq!(r8_200.bytes().await.unwrap(), weak_body);

    let strong_equivalent = weak_etag.strip_prefix("W/").unwrap();
    let mut cfg = RequestConfig::new();
    cfg.config.headers = cfg.config.headers.set("if-none-match", strong_equivalent);
    let r8_304 = http.request(&weak_url, cfg).await.unwrap();
    assert_eq!(r8_304.status, 304);
    assert_eq!(r8_304.headers.get("etag"), Some(weak_etag.as_str()));
    assert!(r8_304.bytes().await.unwrap().is_empty());

    // 9. POST with matching If-None-Match and If-Modified-Since never returns 304.
    let mut cfg = RequestConfig::new();
    cfg.method = Some("POST".to_owned());
    cfg.body = RequestBody::text("payload");
    cfg.config.headers = cfg
        .config
        .headers
        .set("if-none-match", &strong_etag)
        .set("if-modified-since", NEWER_MTIME_HTTP);
    let r9 = http.request(&strong_url, cfg).await.unwrap();
    assert_eq!(r9.status, 200);
    assert_eq!(r9.text().await.unwrap(), "posted:payload");

    ctx.fiber().dispose().await.unwrap();
}
