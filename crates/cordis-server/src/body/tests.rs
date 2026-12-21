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
    let parsed: crate::http_util::JsonValue =
        crate::http_util::from_json_slice(&encoded).expect("valid json");
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["items"][2], 3);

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

#[tokio::test]
async fn request_form_deserializes_structs_primitives_options_and_unit_enums() {
    #[derive(Debug, PartialEq, Eq, serde::Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum GrantType {
        AuthorizationCode,
        ClientCredentials,
    }

    #[derive(Debug, PartialEq, Eq, serde::Deserialize)]
    struct ClientId(String);

    #[derive(Debug, PartialEq, serde::Deserialize)]
    struct AllTypesForm {
        grant_type: GrantType,
        client_id: ClientId,
        name: String,
        active: bool,
        disabled: bool,
        signed_i8: i8,
        signed_i64: i64,
        signed_i128: i128,
        unsigned_u16: u16,
        unsigned_u64: u64,
        unsigned_u128: u128,
        ratio_f32: f32,
        score_f64: f64,
        initial: char,
        opt_present: Option<u32>,
        opt_empty: Option<String>,
        opt_missing: Option<String>,
    }

    let mut hdrs = Headers::new();
    hdrs.set(
        "Content-Type",
        "Application/X-WWW-Form-Urlencoded; charset=UTF-8",
    );
    let payload = concat!(
        "grant_type=authorization_code",
        "&client_id=app%2D42",
        "&name=Jane+Doe+%E4%B8%96%E7%95%8C%26co%3D1",
        "&active=true",
        "&disabled=false",
        "&signed_i8=-12",
        "&signed_i64=-9000000000",
        "&signed_i128=-17014118346046923173168730371588410572",
        "&unsigned_u16=65000",
        "&unsigned_u64=1844674407370955161",
        "&unsigned_u128=34028236692093846346337460743176821145",
        "&ratio_f32=1.5",
        "&score_f64=-42.25",
        "&initial=Z",
        "&opt_present=99",
        "&opt_empty=",
        "&ignored_extra=should+be+skipped"
    );
    let req = Request::new(
        "POST",
        "/oauth/token",
        hdrs,
        Some(payload.as_bytes().to_vec()),
        BodyLimit::default(),
    );

    let parsed: AllTypesForm = req.form().await.expect("valid form deserialization");
    assert_eq!(parsed.grant_type, GrantType::AuthorizationCode);
    assert_eq!(parsed.client_id, ClientId("app-42".to_owned()));
    assert_eq!(parsed.name, "Jane Doe 世界&co=1");
    assert!(parsed.active);
    assert!(!parsed.disabled);
    assert_eq!(parsed.signed_i8, -12);
    assert_eq!(parsed.signed_i64, -9_000_000_000);
    assert_eq!(
        parsed.signed_i128,
        -17_014_118_346_046_923_173_168_730_371_588_410_572
    );
    assert_eq!(parsed.unsigned_u16, 65000);
    assert_eq!(parsed.unsigned_u64, 1_844_674_407_370_955_161);
    assert_eq!(
        parsed.unsigned_u128,
        34_028_236_692_093_846_346_337_460_743_176_821_145
    );
    assert!((parsed.ratio_f32 - 1.5).abs() < f32::EPSILON);
    assert!((parsed.score_f64 + 42.25).abs() < f64::EPSILON);
    assert_eq!(parsed.initial, 'Z');
    assert_eq!(parsed.opt_present, Some(99));
    assert_eq!(parsed.opt_empty, Some(String::new()));
    assert_eq!(parsed.opt_missing, None);
}

#[tokio::test]
async fn request_form_deserializes_maps_pair_seqs_and_empty_optional_structs() {
    use std::collections::BTreeMap;

    #[derive(Debug, Default, PartialEq, Eq, serde::Deserialize)]
    struct OptionalOnly {
        a: Option<String>,
        b: Option<i32>,
    }

    let mut hdrs = Headers::new();
    hdrs.set("content-type", "application/x-www-form-urlencoded");

    // Empty body into all-optional struct.
    let empty_req = Request::new(
        "POST",
        "/empty",
        hdrs.clone(),
        Some(Vec::new()),
        BodyLimit::default(),
    );
    let empty_val: OptionalOnly = empty_req.form().await.expect("empty optional struct");
    assert_eq!(empty_val, OptionalOnly::default());

    // BTreeMap<String, i32> deserialization.
    let map_req = Request::new(
        "POST",
        "/map",
        hdrs.clone(),
        Some(b"a=1&b=-2&a=3".to_vec()),
        BodyLimit::default(),
    );
    let map_val: BTreeMap<String, i32> = map_req.form().await.expect("typed map");
    assert_eq!(map_val.get("a"), Some(&3));
    assert_eq!(map_val.get("b"), Some(&-2));

    // Vec<(String, String)> pair sequence deserialization preserves duplicates and order.
    let seq_req = Request::new(
        "POST",
        "/seq",
        hdrs,
        Some(b"tag=rust+lang&tag=wasm%2F32".to_vec()),
        BodyLimit::default(),
    );
    let seq_val: Vec<(String, String)> = seq_req.form().await.expect("pair sequence");
    assert_eq!(
        seq_val,
        vec![
            ("tag".to_owned(), "rust lang".to_owned()),
            ("tag".to_owned(), "wasm/32".to_owned()),
        ]
    );
}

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
