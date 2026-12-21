use bytes::Bytes;
use futures_util::stream::StreamExt;

use crate::error::ServerError;
use crate::protocol::BodyLimit;
use crate::sse::SseEvent;

use super::*;
use std::borrow::Cow;

#[test]
fn headers_o1_case_insensitive_multi_value_and_long_names() {
    let mut h = Headers::new();
    h.set("Content-Type", "application/json");
    assert!(h.has("content-type"));
    assert!(h.has("CONTENT-TYPE"));
    assert_eq!(
        h.get_cow("Content-Type"),
        Some(Cow::Borrowed("application/json"))
    );
    assert_eq!(h.get("content-type").as_deref(), Some("application/json"));

    // Multi-value preservation and comma joining
    h.append("X-Multi", "first");
    h.append("x-multi", "second");
    h.append("X-MULTI", "third");
    assert_eq!(
        h.get_cow("x-multi"),
        Some(Cow::Owned("first, second, third".to_owned()))
    );
    assert_eq!(h.get("X-Multi").as_deref(), Some("first, second, third"));

    // set replaces all previous values
    h.set("X-Multi", "replaced");
    assert_eq!(h.get_cow("x-multi"), Some(Cow::Borrowed("replaced")));

    // set-cookie preserves exact insertion order
    h.append("Set-Cookie", "a=1; Path=/");
    h.append("set-cookie", "b=2; HttpOnly");
    h.append("SET-COOKIE", "c=3; Secure");
    assert_eq!(
        h.get_set_cookie(),
        vec![
            "a=1; Path=/".to_owned(),
            "b=2; HttpOnly".to_owned(),
            "c=3; Secure".to_owned(),
        ]
    );

    // Long header names (> 64 bytes) fall back to heap lowercasing cleanly
    let long_upper = format!("X-{}", "A".repeat(80));
    let long_lower = long_upper.to_ascii_lowercase();
    h.set(long_upper.clone(), "long-val");
    assert!(h.has(&long_upper));
    assert!(h.has(&long_lower));
    assert_eq!(h.get_cow(&long_upper), Some(Cow::Borrowed("long-val")));
    assert_eq!(h.get_cow(&long_lower), Some(Cow::Borrowed("long-val")));
    h.delete(&long_upper);
    assert!(!h.has(&long_lower));

    // Non-ASCII bytes in header names do not panic
    h.set("X-Café-Header", "espresso");
    assert!(h.has("x-café-header"));
    assert_eq!(h.get("X-CAFé-HEADER").as_deref(), Some("espresso"));
}

#[test]
fn request_and_response_with_headers_borrow_without_cloning() {
    let mut hdrs = Headers::new();
    hdrs.set("X-Trace", "abc-123");
    let req = Request::new("GET", "/test", hdrs, None, BodyLimit::default());
    let trace = req.with_headers(|h| h.get_cow("x-trace").map(|v| v.into_owned()));
    assert_eq!(trace.as_deref(), Some("abc-123"));

    let res = Response::new();
    res.set_header("X-Resp", "ok");
    let resp_val = res.with_headers(|h| h.get_cow("x-resp").map(|v| v.into_owned()));
    assert_eq!(resp_val.as_deref(), Some("ok"));
}

#[test]
fn response_set_html_sets_default_content_type_preserves_override_and_marks_claimed() {
    use futures_util::FutureExt;

    let res = Response::new();
    assert!(!res.claimed());
    res.set_html("<!doctype html><h1>Hello, Cordis — 世界</h1>");
    assert!(res.claimed());
    assert_eq!(
        res.headers().get("content-type").as_deref(),
        Some("text/html; charset=utf-8")
    );
    let body = res
        .read_text()
        .now_or_never()
        .expect("buffered html resolves immediately")
        .expect("buffered html read ok");
    assert_eq!(body, "<!doctype html><h1>Hello, Cordis — 世界</h1>");

    // Preserves explicitly configured content-type header.
    let custom = Response::new();
    custom.set_header("content-type", "application/xhtml+xml; charset=utf-8");
    custom.set_html("<html xmlns=\"http://www.w3.org/1999/xhtml\"/>");
    assert!(custom.claimed());
    assert_eq!(
        custom.headers().get("content-type").as_deref(),
        Some("application/xhtml+xml; charset=utf-8")
    );
    let custom_body = custom
        .read_text()
        .now_or_never()
        .expect("custom buffered html resolves immediately")
        .expect("custom buffered html read ok");
    assert_eq!(
        custom_body,
        "<html xmlns=\"http://www.w3.org/1999/xhtml\"/>"
    );

    // Empty HTML still claims the response and sets default content-type.
    let empty = Response::new();
    empty.set_html("");
    assert!(empty.claimed());
    assert_eq!(
        empty.headers().get("content-type").as_deref(),
        Some("text/html; charset=utf-8")
    );
}

#[test]
fn response_set_html_stream_sets_content_type_and_preserves_override() {
    use futures_util::FutureExt;

    let res = Response::new();
    res.set_html_stream(cordis_ssr::h("p").text("hello <world>"));
    assert!(res.claimed());
    assert_eq!(
        res.headers().get("content-type").as_deref(),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(
        res.headers().get("x-content-type-options").as_deref(),
        Some("nosniff")
    );
    assert_eq!(
        res.headers().get("cache-control").as_deref(),
        Some("no-store")
    );
    let rendered = res
        .read_text()
        .now_or_never()
        .expect("static html stream resolves immediately")
        .expect("html stream read ok");
    assert_eq!(rendered, "<p>hello &lt;world&gt;</p>");

    // Preserves explicitly configured content-type, x-content-type-options, and cache-control headers.
    let custom = Response::new();
    custom.set_header("content-type", "application/xhtml+xml; charset=utf-8");
    custom.set_header("x-content-type-options", "custom");
    custom.set_header("cache-control", "public, max-age=60");
    custom.set_html_stream_with_options(
        cordis_ssr::h("div").text("xhtml"),
        cordis_ssr::RenderOptions::new(),
    );
    assert_eq!(
        custom.headers().get("content-type").as_deref(),
        Some("application/xhtml+xml; charset=utf-8")
    );
    assert_eq!(
        custom.headers().get("x-content-type-options").as_deref(),
        Some("custom")
    );
    assert_eq!(
        custom.headers().get("cache-control").as_deref(),
        Some("public, max-age=60")
    );
}

#[tokio::test]
async fn request_json_decodes_valid_and_rejects_invalid_utf8_bytes() {
    #[derive(Debug, PartialEq, Eq, serde::Deserialize)]
    struct Payload {
        name: String,
        count: u32,
    }

    let req = Request::new(
        "POST",
        "/json",
        Headers::new(),
        Some(br#"{"name":"cordis","count":7}"#.to_vec()),
        BodyLimit::default(),
    );
    let decoded: Payload = req.json().await.expect("valid typed json");
    assert_eq!(
        decoded,
        Payload {
            name: "cordis".to_owned(),
            count: 7,
        }
    );

    let req_val = Request::new(
        "POST",
        "/json-val",
        Headers::new(),
        Some(br#"{"ok":true,"items":[1,2,3]}"#.to_vec()),
        BodyLimit::default(),
    );
    let value = req_val.json_value().await.expect("valid json value");
    let encoded = crate::http_util::to_json_vec(&value).expect("re-encode json value");
    let parsed: serde_json::Value = serde_json::from_slice(&encoded).expect("valid json");
    assert_eq!(parsed["ok"], serde_json::json!(true));
    assert_eq!(parsed["items"][2], serde_json::json!(3));

    // Invalid UTF-8 bytes must fail strictly with 400 INVALID_JSON.
    let bad_utf8 = Request::new(
        "POST",
        "/bad-utf8",
        Headers::new(),
        Some(vec![b'"', 0xff, 0xfe, b'"']),
        BodyLimit::default(),
    );
    let err = bad_utf8.json::<String>().await.unwrap_err();
    match err {
        ServerError::Http(http_err) => {
            assert_eq!(http_err.status, 400);
            assert_eq!(http_err.code.as_deref(), Some("INVALID_JSON"));
        }
        other => panic!("expected 400 INVALID_JSON, got {other:?}"),
    }
}

#[tokio::test]
async fn request_body_stream_enforces_incremental_body_limit() {
    let chunks = vec![
        Ok(Bytes::from_static(b"1234")),
        Ok(Bytes::from_static(b"5678")),
        Ok(Bytes::from_static(b"9")),
    ];
    let stream: BoxByteStream = Box::pin(futures_util::stream::iter(chunks));
    let req = Request::from_stream(
        "POST",
        "/upload",
        Headers::new(),
        stream,
        BodyLimit::Bytes(6),
    );
    let mut limited = req.body_stream().await.expect("initial stream ok");
    let first = limited.next().await.expect("first chunk").expect("ok");
    assert_eq!(first, Bytes::from_static(b"1234"));
    let second = limited.next().await.expect("second chunk");
    match second {
        Err(ServerError::Http(http_err)) => assert_eq!(http_err.status, 413),
        other => panic!("expected 413 Payload Too Large, got {other:?}"),
    }
    // Subsequent polls terminate cleanly after dropping inner stream.
    assert!(limited.next().await.is_none());
}

#[test]
fn response_apply_replaces_non_set_cookie_and_appends_set_cookie() {
    let res = Response::new();
    res.set_header("Content-Type", "text/plain");
    res.set_header("X-Override", "from-middleware");
    res.set_header("X-Untouched", "keep-me");
    res.append_header("Set-Cookie", "mw=1; Path=/");

    let mut data = HttpResponseData::text(201, "created");
    data.headers.set("Content-Type", "application/json");
    data.headers.append("X-Override", "first-from-handler");
    data.headers.append("X-Override", "second-from-handler");
    data.headers.append("Set-Cookie", "h1=a; HttpOnly");
    data.headers.append("Set-Cookie", "h2=b; Secure");

    res.apply(data);

    assert_eq!(res.status(), 201);
    let headers = res.headers();
    assert_eq!(
        headers.get("content-type").as_deref(),
        Some("application/json")
    );
    assert_eq!(
        headers.get("x-override").as_deref(),
        Some("first-from-handler, second-from-handler")
    );
    assert_eq!(headers.get("x-untouched").as_deref(), Some("keep-me"));
    assert_eq!(
        headers.get_set_cookie(),
        vec![
            "mw=1; Path=/".to_owned(),
            "h1=a; HttpOnly".to_owned(),
            "h2=b; Secure".to_owned(),
        ]
    );
}

#[test]
fn request_json_validated_schema_and_shared_bytes_caching() {
    use futures_util::FutureExt;

    #[derive(Debug, PartialEq, serde::Deserialize)]
    struct Payload {
        name: String,
        count: i64,
    }

    let schema = crate::schema::RouteSchema::new()
        .with_body(
            crate::schema::SchemaType::object()
                .required_property(
                    "name",
                    crate::schema::SchemaType::string().with_min_length(2),
                )
                .required_property(
                    "count",
                    crate::schema::SchemaType::integer().with_min_int(1),
                ),
        )
        .compile();

    // Shared Bytes caching returns O(1) clone pointing to the same allocation.
    let req = Request::new(
        "POST",
        "/items",
        Headers::new(),
        Some(br#"{"name":"widget","count":3}"#.to_vec()),
        BodyLimit::default(),
    );
    let first = req
        .read_and_cache_bytes()
        .now_or_never()
        .unwrap()
        .expect("first read");
    let second = req
        .read_and_cache_bytes()
        .now_or_never()
        .unwrap()
        .expect("second read");
    assert_eq!(first.as_ptr(), second.as_ptr());

    let decoded: Payload = req
        .json_validated_schema(&schema)
        .now_or_never()
        .unwrap()
        .expect("valid schema payload");
    assert_eq!(
        decoded,
        Payload {
            name: "widget".to_owned(),
            count: 3,
        }
    );

    // Schema violation -> 422 Validation error.
    let bad_schema_req = Request::new(
        "POST",
        "/items",
        Headers::new(),
        Some(br#"{"name":"x","count":0}"#.to_vec()),
        BodyLimit::default(),
    );
    let err = bad_schema_req
        .json_validated_schema::<Payload>(&schema)
        .now_or_never()
        .unwrap()
        .unwrap_err();
    assert!(matches!(err, ServerError::Validation(ref v) if v.issues.len() == 2));

    // Syntax error -> 400 INVALID_JSON.
    let bad_json_req = Request::new(
        "POST",
        "/items",
        Headers::new(),
        Some(b"{broken".to_vec()),
        BodyLimit::default(),
    );
    let err = bad_json_req
        .json_validated_schema::<Payload>(&schema)
        .now_or_never()
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(err, ServerError::Http(ref h) if h.status == 400 && h.code.as_deref() == Some("INVALID_JSON"))
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn server_body_chunk_passthrough_and_foreign_bytes_fallback() {
    let native_buf = ntex::util::Bytes::copy_from_slice(&vec![b'n'; 256]);
    let native_ptr = native_buf.as_ptr();
    let foreign = Bytes::from(vec![b'f', b'o', b'r', b'e', b'i', b'g', b'n']);
    let foreign_ptr = foreign.as_ptr();

    assert_eq!(
        BodyChunk::Ntex(native_buf.clone()).into_ntex().as_ptr(),
        native_ptr
    );
    let converted = BodyChunk::Bytes(foreign.clone()).into_ntex();
    assert_eq!(converted.as_ref(), b"foreign");
    assert_ne!(converted.as_ptr(), foreign_ptr);

    // TeeBodyStream::new_chunks preserves native ntex::util::Bytes through into_native_body.
    let tee = TeeBodyStream::new_chunks(Box::pin(futures_util::stream::iter(vec![
        Ok(BodyChunk::Ntex(native_buf.clone())),
        Ok(BodyChunk::Bytes(foreign.clone())),
    ])));
    match tee.into_native_body().await {
        NativeFinalizedBody::Stream(mut stream) => {
            let first = stream.next().await.unwrap().unwrap().into_ntex();
            assert_eq!(first.as_ptr(), native_ptr);
            let second = stream.next().await.unwrap().unwrap().into_ntex();
            assert_eq!(second.as_ref(), b"foreign");
            assert_ne!(second.as_ptr(), foreign_ptr);
            assert!(stream.next().await.is_none());
        }
        _ => panic!("expected NativeFinalizedBody::Stream"),
    }
}

#[test]
fn request_last_event_id_reads_case_insensitively_in_o1() {
    let mut hdrs = Headers::new();
    hdrs.set("Last-Event-ID", "evt-99");
    let req = Request::new("GET", "/events", hdrs, None, BodyLimit::default());
    assert_eq!(req.last_event_id().as_deref(), Some("evt-99"));

    let empty_req = Request::new("GET", "/events", Headers::new(), None, BodyLimit::default());
    assert_eq!(empty_req.last_event_id(), None);
}

#[test]
fn response_sse_sets_default_headers_and_preserves_caller_overrides() {
    use futures_util::FutureExt;
    use std::convert::Infallible;

    let res = Response::new();
    res.sse(futures_util::stream::iter([Ok::<_, Infallible>(
        SseEvent::new().id("1").unwrap().data("hello"),
    )]));
    assert!(res.claimed());
    assert_eq!(
        res.headers().get("content-type").as_deref(),
        Some("text/event-stream")
    );
    assert_eq!(
        res.headers().get("cache-control").as_deref(),
        Some("no-cache")
    );
    assert_eq!(
        res.headers().get("x-accel-buffering").as_deref(),
        Some("no")
    );
    let body = res
        .read_text()
        .now_or_never()
        .expect("sync iter stream resolves immediately")
        .expect("sse read ok");
    assert_eq!(body, "id: 1\ndata: hello\n\n");

    // Preserves caller-supplied headers.
    let custom = Response::new();
    custom
        .set_header("content-type", "text/event-stream; charset=utf-8")
        .set_header("cache-control", "no-store")
        .set_header("x-accel-buffering", "yes");
    custom.sse(futures_util::stream::iter([Ok::<_, Infallible>(
        SseEvent::new().data("override"),
    )]));
    assert_eq!(
        custom.headers().get("content-type").as_deref(),
        Some("text/event-stream; charset=utf-8")
    );
    assert_eq!(
        custom.headers().get("cache-control").as_deref(),
        Some("no-store")
    );
    assert_eq!(
        custom.headers().get("x-accel-buffering").as_deref(),
        Some("yes")
    );
}
