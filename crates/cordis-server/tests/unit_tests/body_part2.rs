use bytes::Bytes;
use cordis_server::body::*;
use cordis_server::error::ServerError;
use cordis_server::protocol::BodyLimit;

#[tokio::test]
async fn request_form_pairs_and_form_map_preserve_semantics_and_decoding() {
    let mut hdrs = Headers::new();
    hdrs.set(
        "Content-Type",
        "  application/x-www-form-urlencoded ; charset=utf-8",
    );
    let body = b"&tag=a+1&tag=b%202&flag&empty=&sig=x%3Dy=z&&k+1=v%2B2&".to_vec();

    let req_pairs = Request::new(
        "POST",
        "/webhook",
        hdrs.clone(),
        Some(body.clone()),
        BodyLimit::default(),
    );
    let pairs = req_pairs.form_pairs().await.expect("form_pairs succeeds");
    assert_eq!(
        pairs,
        vec![
            ("tag".to_owned(), "a 1".to_owned()),
            ("tag".to_owned(), "b 2".to_owned()),
            ("flag".to_owned(), String::new()),
            ("empty".to_owned(), String::new()),
            ("sig".to_owned(), "x=y=z".to_owned()),
            ("k 1".to_owned(), "v+2".to_owned()),
        ]
    );

    let req_map = Request::new("POST", "/webhook", hdrs, Some(body), BodyLimit::default());
    let map = req_map.form_map().await.expect("form_map succeeds");
    assert_eq!(map.get("tag").map(String::as_str), Some("b 2"));
    assert_eq!(map.get("flag").map(String::as_str), Some(""));
    assert_eq!(map.get("empty").map(String::as_str), Some(""));
    assert_eq!(map.get("sig").map(String::as_str), Some("x=y=z"));
    assert_eq!(map.get("k 1").map(String::as_str), Some("v+2"));
}

#[tokio::test]
async fn request_form_rejects_missing_or_wrong_content_type_without_consuming_body() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    // 1. Missing Content-Type -> 415 UNSUPPORTED_MEDIA_TYPE, buffered body still readable.
    let req_missing = Request::new(
        "POST",
        "/form",
        Headers::new(),
        Some(b"a=1".to_vec()),
        BodyLimit::default(),
    );
    match req_missing.form_pairs().await.unwrap_err() {
        ServerError::Http(err) => {
            assert_eq!(err.status, 415);
            assert_eq!(err.code.as_deref(), Some("UNSUPPORTED_MEDIA_TYPE"));
        }
        other => panic!("expected 415 UNSUPPORTED_MEDIA_TYPE, got {other:?}"),
    }
    // Body must remain unconsumed.
    assert_eq!(req_missing.text().await.expect("body unconsumed"), "a=1");

    // 2. Wrong Content-Type -> 415 UNSUPPORTED_MEDIA_TYPE, lazy stream never initialized.
    let initialized = Arc::new(AtomicBool::new(false));
    let init_flag = Arc::clone(&initialized);
    let mut wrong_hdrs = Headers::new();
    wrong_hdrs.set("content-type", "application/json; charset=utf-8");
    let req_lazy = Request::from_lazy_stream(
        "POST",
        "/form",
        wrong_hdrs,
        move || {
            init_flag.store(true, Ordering::SeqCst);
            Box::pin(futures_util::stream::once(async {
                Ok(Bytes::from_static(b"a=1"))
            }))
        },
        BodyLimit::default(),
    );

    match req_lazy
        .form::<std::collections::HashMap<String, String>>()
        .await
        .unwrap_err()
    {
        ServerError::Http(err) => {
            assert_eq!(err.status, 415);
            assert_eq!(err.code.as_deref(), Some("UNSUPPORTED_MEDIA_TYPE"));
        }
        other => panic!("expected 415 UNSUPPORTED_MEDIA_TYPE, got {other:?}"),
    }
    assert!(
        !initialized.load(Ordering::SeqCst),
        "lazy body stream must not be consumed on 415"
    );

    match req_lazy.form_map().await.unwrap_err() {
        ServerError::Http(err) => {
            assert_eq!(err.status, 415);
            assert_eq!(err.code.as_deref(), Some("UNSUPPORTED_MEDIA_TYPE"));
        }
        other => panic!("expected 415 UNSUPPORTED_MEDIA_TYPE, got {other:?}"),
    }
    assert!(
        !initialized.load(Ordering::SeqCst),
        "lazy body stream must still not be consumed on 415"
    );
}

#[tokio::test]
async fn request_form_rejects_malformed_utf8_and_type_mismatches_with_400_invalid_form() {
    #[derive(Debug, serde::Deserialize)]
    #[allow(dead_code)]
    struct Typed {
        count: u32,
        flag: bool,
    }

    let mut hdrs = Headers::new();
    hdrs.set("content-type", "application/x-www-form-urlencoded");

    // Malformed UTF-8 bytes -> 400 INVALID_FORM for form, form_pairs, and form_map.
    let bad_bytes = vec![b'k', b'=', 0xff, 0xfe];
    for case in 0..3 {
        let req = Request::new(
            "POST",
            "/bad-utf8",
            hdrs.clone(),
            Some(bad_bytes.clone()),
            BodyLimit::default(),
        );
        let err = match case {
            0 => req.form::<Typed>().await.unwrap_err(),
            1 => req.form_pairs().await.unwrap_err(),
            _ => req.form_map().await.unwrap_err(),
        };
        match err {
            ServerError::Http(http_err) => {
                assert_eq!(http_err.status, 400);
                assert_eq!(http_err.code.as_deref(), Some("INVALID_FORM"));
            }
            other => panic!("expected 400 INVALID_FORM, got {other:?}"),
        }
    }

    // Type mismatch -> 400 INVALID_FORM.
    for raw in [
        "count=not_a_number&flag=true",
        "count=10&flag=not_a_bool",
        "count=10", // missing required field `flag`
    ] {
        let req = Request::new(
            "POST",
            "/mismatch",
            hdrs.clone(),
            Some(raw.as_bytes().to_vec()),
            BodyLimit::default(),
        );
        match req.form::<Typed>().await.unwrap_err() {
            ServerError::Http(http_err) => {
                assert_eq!(http_err.status, 400);
                assert_eq!(http_err.code.as_deref(), Some("INVALID_FORM"));
            }
            other => panic!("expected 400 INVALID_FORM for {raw:?}, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn request_form_enforces_body_limit_via_content_length_and_streaming() {
    // 1. Content-Length pre-check -> 413 PAYLOAD_TOO_LARGE.
    let mut hdrs = Headers::new();
    hdrs.set("content-type", "application/x-www-form-urlencoded");
    hdrs.set("content-length", "100");
    let req_cl = Request::new(
        "POST",
        "/limited",
        hdrs.clone(),
        Some(b"a=1".to_vec()),
        BodyLimit::Bytes(10),
    );
    match req_cl.form_pairs().await.unwrap_err() {
        ServerError::Http(err) => {
            assert_eq!(err.status, 413);
            assert_eq!(err.code.as_deref(), Some("PAYLOAD_TOO_LARGE"));
        }
        other => panic!("expected 413 PAYLOAD_TOO_LARGE, got {other:?}"),
    }

    // 2. Streaming byte limit -> 413 PAYLOAD_TOO_LARGE.
    let mut stream_hdrs = Headers::new();
    stream_hdrs.set("content-type", "application/x-www-form-urlencoded");
    let chunks = vec![
        Ok(Bytes::from_static(b"key=12345")),
        Ok(Bytes::from_static(b"67890")),
    ];
    let stream: BoxByteStream = Box::pin(futures_util::stream::iter(chunks));
    let req_stream = Request::from_stream(
        "POST",
        "/stream-limited",
        stream_hdrs,
        stream,
        BodyLimit::Bytes(10),
    );
    match req_stream.form_map().await.unwrap_err() {
        ServerError::Http(err) => {
            assert_eq!(err.status, 413);
            assert_eq!(err.code.as_deref(), Some("PAYLOAD_TOO_LARGE"));
        }
        other => panic!("expected 413 PAYLOAD_TOO_LARGE, got {other:?}"),
    }
}

#[test]
fn http_response_data_redirect_helpers_validate_and_set_headers() {
    let cases = [
        (
            HttpResponseData::redirect(301, "/moved").expect("301 redirect"),
            301,
            "/moved",
        ),
        (
            HttpResponseData::redirect_found("/found").expect("302 redirect"),
            302,
            "/found",
        ),
        (
            HttpResponseData::redirect_see_other("/after-post").expect("303 redirect"),
            303,
            "/after-post",
        ),
        (
            HttpResponseData::redirect_temporary("/temp?a=1&b=2").expect("307 redirect"),
            307,
            "/temp?a=1&b=2",
        ),
        (
            HttpResponseData::redirect_permanent("https://example.com/new").expect("308 redirect"),
            308,
            "https://example.com/new",
        ),
    ];

    for (data, expected_status, expected_location) in cases {
        assert_eq!(data.status, expected_status);
        assert!(data.body.is_empty());
        assert_eq!(
            data.headers.get("location").as_deref(),
            Some(expected_location)
        );
    }

    // Reject non-3xx statuses.
    for bad_status in [200, 299, 400, 404, 500] {
        assert!(
            matches!(
                HttpResponseData::redirect(bad_status, "/ok"),
                Err(ServerError::Internal(_))
            ),
            "expected error for status {bad_status}"
        );
    }

    // Reject empty location and forbidden control bytes (CR, LF, NUL, DEL, C0).
    for bad_location in [
        "",
        "/bad\r\nSet-Cookie: evil=1",
        "/bad\rcr",
        "/bad\nlf",
        "/bad\0nul",
        "/bad\x7fdel",
        "/bad\x01soh",
    ] {
        assert!(
            matches!(
                HttpResponseData::redirect_found(bad_location),
                Err(ServerError::Internal(_))
            ),
            "expected error for location {bad_location:?}"
        );
    }
}

#[test]
fn response_redirect_helpers_preserve_headers_replace_location_and_clear_body() {
    use futures_util::FutureExt;

    type RedirectOp = for<'a> fn(&'a Response, &str) -> Result<&'a Response, ServerError>;

    let cases: &[(u16, RedirectOp)] = &[
        (301, |r, loc| r.redirect(301, loc)),
        (302, |r, loc| r.redirect_found(loc)),
        (303, |r, loc| r.redirect_see_other(loc)),
        (307, |r, loc| r.redirect_temporary(loc)),
        (308, |r, loc| r.redirect_permanent(loc)),
    ];

    for &(expected_status, op) in cases {
        let res = Response::new();
        assert!(!res.claimed());
        assert!(!res.redirected());

        res.append_header("set-cookie", "session=abc; Path=/; HttpOnly")
            .set_header("x-trace", "trace-1")
            .set_header("location", "/old")
            .text("stale body");

        op(&res, "/next").expect("valid redirect");
        assert_eq!(res.status(), expected_status);
        assert!(res.claimed());
        assert!(res.redirected());
        assert_eq!(res.headers().get("location").as_deref(), Some("/next"));
        assert_eq!(
            res.headers().get_set_cookie(),
            vec!["session=abc; Path=/; HttpOnly".to_owned()]
        );
        assert_eq!(res.headers().get("x-trace").as_deref(), Some("trace-1"));

        let body = res
            .read_bytes()
            .now_or_never()
            .expect("empty body resolves immediately")
            .expect("read ok");
        assert!(body.is_empty());
    }
}

#[test]
fn response_redirect_rejects_invalid_inputs_without_mutating_state() {
    use futures_util::FutureExt;

    // 1. Fresh unclaimed Response stays completely untouched on invalid calls.
    let fresh = Response::new();
    for bad_status in [200, 299, 400, 500] {
        assert!(matches!(
            fresh.redirect(bad_status, "/target"),
            Err(ServerError::Internal(_))
        ));
    }
    for bad_location in [
        "", "/a\r\nb", "/a\rb", "/a\nb", "/a\0b", "/a\x7fb", "/a\x01b",
    ] {
        assert!(matches!(
            fresh.redirect_see_other(bad_location),
            Err(ServerError::Internal(_))
        ));
    }
    assert_eq!(fresh.status(), 200);
    assert!(!fresh.claimed());
    assert!(!fresh.redirected());
    assert!(!fresh.headers().has("location"));

    // 2. Pre-populated Response preserves status, headers, and body on invalid redirect.
    let existing = Response::new();
    existing
        .set_status(201)
        .set_header("location", "/original")
        .set_header("x-keep", "yes")
        .text("keep me");

    assert!(matches!(
        existing.redirect(400, "/bad-status"),
        Err(ServerError::Internal(_))
    ));
    assert!(matches!(
        existing.redirect_temporary("/bad\r\nlocation"),
        Err(ServerError::Internal(_))
    ));
    assert_eq!(existing.status(), 201);
    assert!(existing.claimed());
    assert!(!existing.redirected());
    assert_eq!(
        existing.headers().get("location").as_deref(),
        Some("/original")
    );
    assert_eq!(existing.headers().get("x-keep").as_deref(), Some("yes"));
    let body = existing
        .read_text()
        .now_or_never()
        .expect("buffered body resolves immediately")
        .expect("read ok");
    assert_eq!(body, "keep me");
}

#[test]
fn request_query_as_and_query_all_handle_typed_empty_encoded_and_repeated_params() {
    use std::collections::HashMap;

    #[derive(Debug, PartialEq, serde::Deserialize)]
    struct ListParams {
        #[serde(default)]
        page: u32,
        limit: Option<u32>,
        #[serde(default)]
        active: bool,
        q: Option<String>,
    }

    #[derive(Debug, PartialEq, serde::Deserialize)]
    struct StrictParams {
        id: i64,
        ratio: f64,
        flag: bool,
        grade: char,
    }

    // 1. Empty / absent query strings.
    for url in ["", "/items", "/items?", "?"] {
        let req = Request::new("GET", url, Headers::new(), None, BodyLimit::default());
        assert_eq!(req.raw_query(), "");
        assert!(req.query().is_empty());
        assert_eq!(req.query_get("page"), None);
        assert!(req.query_all("page").is_empty());

        let parsed: ListParams = req.query_as().expect("empty query deserializes defaults");
        assert_eq!(
            parsed,
            ListParams {
                page: 0,
                limit: None,
                active: false,
                q: None,
            }
        );
        let map: HashMap<String, String> = req.query_as().expect("empty query map");
        assert!(map.is_empty());
        let opt: Option<ListParams> = req.query_as().expect("empty query option");
        assert_eq!(opt, None);
    }

    // 2. Typed struct, primitives, Option<T>, percent-encoding, and maps.
    let req = Request::new(
        "GET",
        "/items?page=2&limit=25&active=true&q=hello+world%20caf%C3%A9%26more",
        Headers::new(),
        None,
        BodyLimit::default(),
    );
    assert_eq!(
        req.raw_query(),
        "page=2&limit=25&active=true&q=hello+world%20caf%C3%A9%26more"
    );
    let parsed: ListParams = req.query_as().expect("typed query struct");
    assert_eq!(
        parsed,
        ListParams {
            page: 2,
            limit: Some(25),
            active: true,
            q: Some("hello world café&more".to_owned()),
        }
    );
    let map: HashMap<String, String> = req.query_as().expect("query as map");
    assert_eq!(map.get("page").map(String::as_str), Some("2"));
    assert_eq!(
        map.get("q").map(String::as_str),
        Some("hello world café&more")
    );

    let strict_req = Request::new(
        "GET",
        "/strict?id=-42&ratio=3.5&flag=false&grade=A",
        Headers::new(),
        None,
        BodyLimit::default(),
    );
    let strict: StrictParams = strict_req.query_as().expect("strict primitives");
    assert_eq!(
        strict,
        StrictParams {
            id: -42,
            ratio: 3.5,
            flag: false,
            grade: 'A',
        }
    );

    // 3. Repeated keys preserve order in query_all(), keep first match in query_get(),
    //    and preserve backward compatibility with query().
    let multi = Request::new(
        "GET",
        "/search?tag=rust&page=2&tag=wasm&tag=cordis%20server&hello+world=one&hello%20world=two&page=9",
        Headers::new(),
        None,
        BodyLimit::default(),
    );
    assert_eq!(multi.query_get("tag"), Some("rust"));
    assert_eq!(
        multi.query_all("tag"),
        vec!["rust", "wasm", "cordis server"]
    );
    assert_eq!(multi.query_get("page"), Some("2"));
    assert_eq!(multi.query_all("page"), vec!["2", "9"]);
    assert_eq!(multi.query_all("hello world"), vec!["one", "two"]);
    assert!(multi.query_all("missing").is_empty());
    assert_eq!(multi.query().len(), 7);

    // 4. Invalid types and missing required fields -> 400 INVALID_QUERY.
    for bad_url in [
        "/strict?id=not_a_num&ratio=1.5&flag=true&grade=A",
        "/strict?id=1&ratio=1.5&flag=maybe&grade=A",
        "/strict?id=1&ratio=1.5&flag=true&grade=AB",
        "/strict?id=1&ratio=1.5",
        "/strict",
    ] {
        let bad_req = Request::new("GET", bad_url, Headers::new(), None, BodyLimit::default());
        match bad_req.query_as::<StrictParams>().unwrap_err() {
            ServerError::Http(http_err) => {
                assert_eq!(http_err.status, 400);
                assert_eq!(http_err.message, "Invalid query parameters");
                assert_eq!(http_err.code.as_deref(), Some("INVALID_QUERY"));
            }
            other => panic!("expected 400 INVALID_QUERY for {bad_url:?}, got {other:?}"),
        }
    }
}

#[test]
fn headers_with_capacity_from_pairs_and_append_lowercase_preserve_semantics() {
    let mut h = Headers::with_capacity(8);
    h.append_lowercase("content-type", "application/json");
    h.append_lowercase("x-custom", "one");
    h.append_lowercase("x-custom", "two");
    h.append_lowercase("set-cookie", "a=1");
    h.append_lowercase("set-cookie", "b=2");

    assert_eq!(h.get("CONTENT-TYPE").as_deref(), Some("application/json"));
    assert_eq!(h.get("X-Custom").as_deref(), Some("one, two"));
    assert_eq!(h.get_set_cookie(), vec!["a=1".to_owned(), "b=2".to_owned()]);

    let from_pairs = Headers::from_pairs([
        ("Host", "example.com"),
        ("X-Tag", "alpha"),
        ("x-tag", "beta"),
    ]);
    assert_eq!(from_pairs.get("host").as_deref(), Some("example.com"));
    assert_eq!(from_pairs.get("X-TAG").as_deref(), Some("alpha, beta"));
}

#[test]
fn request_path_and_raw_query_slice_zero_copy() {
    let cases = [
        ("/api/v1/users", "/api/v1/users", ""),
        (
            "/api/v1/users?page=2&sort=asc",
            "/api/v1/users",
            "page=2&sort=asc",
        ),
        ("/trailing?", "/trailing", ""),
        ("?only=query", "", "only=query"),
        ("", "", ""),
    ];
    for (url, expected_path, expected_query) in cases {
        let req = Request::new("GET", url, Headers::new(), None, BodyLimit::default());
        assert_eq!(req.url(), url);
        assert_eq!(req.path(), expected_path);
        assert_eq!(req.raw_query(), expected_query);
    }
}

#[tokio::test]
async fn request_bytes_and_text_single_chunk_multi_chunk_and_spoofed_content_length() {
    // 1. Single-chunk stream (with surrounding empty chunks) hits zero-copy fast path.
    let single_payload = b"hello single chunk utf8 \xe2\x9c\x93".to_vec();
    let single_stream: BoxByteStream = Box::pin(futures_util::stream::iter(vec![
        Ok(Bytes::new()),
        Ok(Bytes::from(single_payload.clone())),
        Ok(Bytes::new()),
    ]));
    let single_req = Request::from_stream(
        "POST",
        "/single",
        Headers::new(),
        single_stream,
        BodyLimit::default(),
    );
    assert_eq!(
        single_req.bytes().await.expect("single chunk bytes"),
        single_payload
    );

    // 2. Multi-chunk stream with spoofed huge Content-Length and unlimited BodyLimit
    //    must cap pre-allocation safely without panicking/OOM.
    let mut spoofed_headers = Headers::new();
    spoofed_headers.set("content-length", "999999999999999");
    let multi_stream: BoxByteStream = Box::pin(futures_util::stream::iter(vec![
        Ok(Bytes::from_static(b"part-1-")),
        Ok(Bytes::new()),
        Ok(Bytes::from_static(b"part-2-")),
        Ok(Bytes::from_static(b"part-3")),
    ]));
    let multi_req = Request::from_stream(
        "POST",
        "/multi",
        spoofed_headers,
        multi_stream,
        BodyLimit::Unlimited,
    );
    assert_eq!(
        multi_req.text().await.expect("multi chunk text"),
        "part-1-part-2-part-3"
    );

    // 3. Multi-chunk stream exceeding BodyLimit still returns 413 Payload Too Large.
    let over_stream: BoxByteStream = Box::pin(futures_util::stream::iter(vec![
        Ok(Bytes::from_static(b"12345")),
        Ok(Bytes::from_static(b"67890")),
    ]));
    let over_req = Request::from_stream(
        "POST",
        "/over",
        Headers::new(),
        over_stream,
        BodyLimit::Bytes(8),
    );
    match over_req.bytes().await.unwrap_err() {
        ServerError::Http(err) => assert_eq!(err.status, 413),
        other => panic!("expected 413, got {other:?}"),
    }

    // 4. Native lazy chunk stream single-chunk and multi-chunk paths on non-wasm32.
    #[cfg(not(target_arch = "wasm32"))]
    {
        let native_single = Request::from_lazy_chunk_stream(
            "POST",
            "/native-single",
            Headers::new(),
            || {
                Box::pin(futures_util::stream::iter(vec![Ok(BodyChunk::Ntex(
                    ntex::util::Bytes::from_static(b"native-fast"),
                ))]))
            },
            BodyLimit::default(),
        );
        let cached = native_single
            .read_and_cache_bytes()
            .await
            .expect("native single read");
        assert_eq!(cached.as_ref(), b"native-fast");
        assert_eq!(
            native_single.text().await.expect("cached text"),
            "native-fast"
        );

        let mut cl_headers = Headers::new();
        cl_headers.set("content-length", "12");
        let native_multi = Request::from_lazy_chunk_stream(
            "POST",
            "/native-multi",
            cl_headers,
            || {
                Box::pin(futures_util::stream::iter(vec![
                    Ok(BodyChunk::Ntex(ntex::util::Bytes::from_static(b"hello "))),
                    Ok(BodyChunk::Bytes(Bytes::from_static(b"native"))),
                ]))
            },
            BodyLimit::default(),
        );
        assert_eq!(
            native_multi.text().await.expect("native multi text"),
            "hello native"
        );
    }
}

#[tokio::test]
async fn request_text_and_response_read_text_handle_valid_and_invalid_utf8() {
    let valid = "hello world — 世界 🚀";
    let invalid: Vec<u8> = vec![b'a', b'b', 0xff, 0xfe, b'c'];
    let expected_lossy = String::from_utf8_lossy(&invalid).into_owned();

    // Request::text valid + invalid UTF-8
    let req_valid = Request::new(
        "POST",
        "/utf8",
        Headers::new(),
        Some(valid.as_bytes().to_vec()),
        BodyLimit::default(),
    );
    assert_eq!(req_valid.text().await.expect("valid request text"), valid);

    let req_invalid = Request::new(
        "POST",
        "/utf8-bad",
        Headers::new(),
        Some(invalid.clone()),
        BodyLimit::default(),
    );
    assert_eq!(
        req_invalid.text().await.expect("lossy request text"),
        expected_lossy
    );

    // Response::read_text valid + invalid UTF-8
    let res_valid = Response::new();
    res_valid.bytes(valid.as_bytes().to_vec());
    assert_eq!(
        res_valid.read_text().await.expect("valid response text"),
        valid
    );

    let res_invalid = Response::new();
    res_invalid.bytes(invalid);
    assert_eq!(
        res_invalid.read_text().await.expect("lossy response text"),
        expected_lossy
    );
}
