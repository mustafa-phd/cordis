use bytes::Bytes;
use futures_util::{StreamExt, stream};

use std::sync::atomic::{AtomicUsize, Ordering};

use serde::{Deserialize, Serialize, Serializer};

use cordis_http::body::*;
use cordis_http::config::HttpHeaders;
use cordis_http::error::HttpErrorCode;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SamplePayload {
    id: u64,
    name: String,
    active: bool,
}

struct CountingPayload<'a> {
    inner: &'a SamplePayload,
    serialize_calls: &'a AtomicUsize,
}

impl Serialize for CountingPayload<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.serialize_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.serialize(serializer)
    }
}

struct FailingSerialize;

impl Serialize for FailingSerialize {
    fn serialize<S: Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
        Err(serde::ser::Error::custom("intentional serialize failure"))
    }
}

#[test]
fn request_body_json_serializes_once_and_encodes_buffered_in_o1() {
    let payload = SamplePayload {
        id: 42,
        name: "cordis".to_owned(),
        active: true,
    };
    let calls = AtomicUsize::new(0);
    let counting = CountingPayload {
        inner: &payload,
        serialize_calls: &calls,
    };

    let body = RequestBody::json(&counting).unwrap();
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "RequestBody::json must serialize the payload in a single pass"
    );
    assert_eq!(body.default_content_type(), Some("application/json"));

    // Repeated encode_buffered calls (e.g. across HTTP retries) must not re-serialize
    // and must share the same underlying Bytes buffer in O(1) time.
    let (ct1, bytes1) = body.encode_buffered().unwrap();
    let (ct2, bytes2) = body.encode_buffered().unwrap();
    let cloned = body.clone();
    let (ct3, bytes3) = cloned.encode_buffered().unwrap();

    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(ct1, Some("application/json"));
    assert_eq!(ct2, Some("application/json"));
    assert_eq!(ct3, Some("application/json"));
    assert_eq!(bytes1, bytes2);
    assert_eq!(bytes1, bytes3);
    assert_eq!(bytes1.as_ptr(), bytes2.as_ptr());
    assert_eq!(bytes1.as_ptr(), bytes3.as_ptr());

    let decoded: SamplePayload = decode_json_bytes(&bytes1).unwrap();
    assert_eq!(decoded, payload);
}

#[test]
fn request_body_json_propagates_serialize_error_as_config_error() {
    let err = RequestBody::json(&FailingSerialize).unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    assert!(
        err.to_string().contains("JSON encode failed"),
        "unexpected error message: {err}"
    );
}

#[test]
fn decoded_value_json_round_trip_and_invalid_payloads() {
    let payload = SamplePayload {
        id: 7,
        name: "fast-json".to_owned(),
        active: false,
    };

    let encoded = DecodedValue::from_json(&payload).unwrap();
    let raw_bytes = encoded.into_json_bytes().unwrap();
    let decoded: SamplePayload = DecodedValue::Json(raw_bytes).into_json().unwrap();
    assert_eq!(decoded, payload);

    let syntax_err = DecodedValue::Json(Bytes::from_static(b"{invalid"))
        .into_json::<SamplePayload>()
        .unwrap_err();
    assert_eq!(syntax_err.code(), Some(HttpErrorCode::DecodeError));

    let utf8_err = DecodedValue::Json(Bytes::from_static(&[0xff, 0xfe, 0xfd]))
        .into_json::<SamplePayload>()
        .unwrap_err();
    assert_eq!(utf8_err.code(), Some(HttpErrorCode::DecodeError));

    let wrong_variant = DecodedValue::Text("hello".to_owned())
        .into_json::<SamplePayload>()
        .unwrap_err();
    assert_eq!(wrong_variant.code(), Some(HttpErrorCode::DecodeError));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn http_response_json_and_json_bytes_decode_and_reject_invalid_inputs() {
    let payload = SamplePayload {
        id: 99,
        name: "sonic".to_owned(),
        active: true,
    };
    let encoded = encode_json_bytes(&payload).unwrap();

    let ok_resp = HttpResponse::new(200, "OK", encoded.clone());
    let decoded: SamplePayload = ok_resp.json().await.unwrap();
    assert_eq!(decoded, payload);

    let ok_bytes_resp = HttpResponse::new(200, "OK", encoded.clone());
    let validated = ok_bytes_resp.json_bytes().await.unwrap();
    assert_eq!(validated, encoded);

    let invalid_json_resp = HttpResponse::new(200, "OK", Bytes::from_static(b"{\"id\":}"));
    let err = invalid_json_resp.json::<SamplePayload>().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

    let invalid_utf8_resp =
        HttpResponse::new(200, "OK", Bytes::from_static(&[b'"', 0xff, 0xfe, b'"']));
    let err = invalid_utf8_resp.json::<SamplePayload>().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

    let invalid_json_bytes_resp = HttpResponse::new(200, "OK", Bytes::from_static(b"[1, 2,"));
    let err = invalid_json_bytes_resp.json_bytes().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

    let invalid_utf8_bytes_resp = HttpResponse::new(200, "OK", Bytes::from_static(&[0x80, 0x81]));
    let err = invalid_utf8_bytes_resp.json_bytes().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn body_chunk_and_request_body_preserve_native_ntex_ownership_and_fallback_foreign_bytes() {
    // Native ntex::util::Bytes passthrough preserves exact heap backing pointer (zero-copy).
    // Use a payload larger than ntex-bytes inline small-buffer storage so it is heap-backed.
    let native_payload = vec![b'z'; 256];
    let native_buf = ntex::util::Bytes::copy_from_slice(&native_payload);
    let native_ptr = native_buf.as_ptr();

    let chunk = BodyChunk::Ntex(native_buf.clone());
    let via_to_ntex = chunk.to_ntex();
    assert_eq!(via_to_ntex.as_ptr(), native_ptr);
    let via_into_ntex = chunk.into_ntex();
    assert_eq!(via_into_ntex.as_ptr(), native_ptr);

    // Buffered RequestBody::ntex_bytes avoids copy_from_slice.
    let req_native = RequestBody::ntex_bytes(native_buf.clone());
    let (_, encoded_ntex) = req_native.encode_buffered_ntex().unwrap();
    assert_eq!(encoded_ntex.as_ptr(), native_ptr);
    assert_eq!(encoded_ntex.as_ref(), native_payload.as_slice());

    // Foreign bytes::Bytes falls back to single-copy copy_from_slice.
    let foreign = Bytes::from(vec![b'f', b'o', b'r', b'e', b'i', b'g', b'n']);
    let foreign_ptr = foreign.as_ptr();
    let foreign_chunk = BodyChunk::Bytes(foreign.clone());
    let converted = foreign_chunk.into_ntex();
    assert_eq!(converted.as_ref(), b"foreign");
    assert_ne!(converted.as_ptr(), foreign_ptr);

    let req_foreign = RequestBody::bytes(foreign.clone());
    let (_, encoded_foreign) = req_foreign.encode_buffered_ntex().unwrap();
    assert_eq!(encoded_foreign.as_ref(), b"foreign");
    assert_ne!(encoded_foreign.as_ptr(), foreign_ptr);

    // Streaming RequestBody::ntex_stream preserves native pointer and falls back for foreign chunks.
    let ntex_stream = RequestBody::ntex_stream(stream::iter(vec![
        Ok(BodyChunk::Ntex(native_buf.clone())),
        Ok(BodyChunk::Bytes(foreign.clone())),
    ]));
    assert!(ntex_stream.is_stream());
    let mut taken = ntex_stream.take_ntex_stream().unwrap();
    let c1 = taken.next().await.unwrap().unwrap();
    assert_eq!(c1.as_ptr(), native_ptr);
    let c2 = taken.next().await.unwrap().unwrap();
    assert_eq!(c2.as_ref(), b"foreign");
    assert_ne!(c2.as_ptr(), foreign_ptr);
    assert!(taken.next().await.is_none());

    // ResponseBody::from_ntex_bytes preserves native pointer via into_chunk_stream.
    let resp = HttpResponse::from_ntex_bytes(200, "OK", native_buf.clone());
    let mut resp_chunks = resp.chunk_stream();
    match resp_chunks.next().await.unwrap().unwrap() {
        BodyChunk::Ntex(b) => assert_eq!(b.as_ptr(), native_ptr),
        other => panic!("expected BodyChunk::Ntex, got {other:?}"),
    }
}

#[test]
fn http_response_status_helpers_handle_1xx_through_5xx_with_and_without_meta() {
    for status in [
        100u16, 101, 199, 300, 302, 399, 400, 404, 499, 500, 503, 599, 600,
    ] {
        let resp = HttpResponse::empty(status, "");
        assert!(!resp.is_success(), "status {status} should not be success");
    }
    for status in [200u16, 201, 204, 299] {
        let resp = HttpResponse::empty(status, "OK");
        assert!(resp.is_success(), "status {status} should be success");
    }

    // 1xx, 2xx, and 3xx remain Ok for both error_for_status_ref and error_for_status.
    for status in [100u16, 101, 200, 204, 299, 301, 304, 399] {
        let resp = HttpResponse::new(status, "OK", Bytes::from_static(b"ok"));
        assert_eq!(resp.error_for_status_ref().unwrap().status, status);
        assert_eq!(resp.error_for_status().unwrap().status, status);
    }

    // 4xx and 5xx without HttpRequestMeta fall back to sanitized self.url and generic message.
    for (status, text) in [
        (400u16, "Bad Request"),
        (404, "Not Found"),
        (500, "Internal Server Error"),
        (503, "Service Unavailable"),
    ] {
        let resp = HttpResponse::new(status, text, Bytes::from_static(b"err-body"))
            .with_url("https://alice:s3cr3t@api.example.com/resource");
        let ref_err = resp.error_for_status_ref().unwrap_err();
        assert_eq!(ref_err.code(), Some(HttpErrorCode::StatusError));
        assert_eq!(ref_err.status(), Some(status));
        assert_eq!(ref_err.method(), None);
        assert_eq!(ref_err.url(), Some("https://api.example.com/resource"));
        assert_eq!(
            ref_err.message(),
            format!("HTTP request failed with status {status} {text}")
        );
        assert!(ref_err.response().is_none());
        assert!(!ref_err.to_string().contains("alice"));
        assert!(!ref_err.to_string().contains("s3cr3t"));

        let owned_err = resp.error_for_status().unwrap_err();
        assert_eq!(owned_err.code(), Some(HttpErrorCode::StatusError));
        assert_eq!(owned_err.status(), Some(status));
        assert_eq!(owned_err.method(), None);
        assert_eq!(owned_err.url(), Some("https://api.example.com/resource"));
        assert_eq!(owned_err.message(), ref_err.message());
        assert_eq!(owned_err.response().unwrap().status, status);
    }

    // With HttpRequestMeta, method and sanitized URL are preserved in both helpers.
    let with_meta = HttpResponse::new(502, "Bad Gateway", Bytes::from_static(b"upstream down"))
        .with_url("https://bob:topsecret@api.example.com/v1/jobs")
        .with_meta(HttpRequestMeta {
            method: "POST".to_owned(),
            url: "https://bob:topsecret@api.example.com/v1/jobs".to_owned(),
        });

    let ref_err = with_meta.error_for_status_ref().unwrap_err();
    assert_eq!(ref_err.code(), Some(HttpErrorCode::StatusError));
    assert_eq!(ref_err.status(), Some(502));
    assert_eq!(ref_err.method(), Some("POST"));
    assert_eq!(ref_err.url(), Some("https://api.example.com/v1/jobs"));
    assert_eq!(
        ref_err.message(),
        "POST https://api.example.com/v1/jobs failed with status 502 Bad Gateway"
    );
    assert!(ref_err.response().is_none());
    assert!(!ref_err.to_string().contains("bob"));
    assert!(!ref_err.to_string().contains("topsecret"));
    // Meta remains intact after borrowing check.
    assert!(with_meta.has_meta());

    let owned_err = with_meta.error_for_status().unwrap_err();
    assert_eq!(owned_err.code(), Some(HttpErrorCode::StatusError));
    assert_eq!(owned_err.status(), Some(502));
    assert_eq!(owned_err.method(), Some("POST"));
    assert_eq!(owned_err.url(), Some("https://api.example.com/v1/jobs"));
    assert_eq!(owned_err.message(), ref_err.message());
    assert!(owned_err.response().is_some());
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn http_response_error_for_status_ref_preserves_body_for_reading() {
    let resp = HttpResponse::new(
        422,
        "Unprocessable Entity",
        Bytes::from_static(b"{\"error\":\"invalid\"}"),
    );
    let err = resp.error_for_status_ref().unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::StatusError));
    assert_eq!(err.status(), Some(422));
    assert!(err.response().is_none());
    assert_eq!(resp.text().await.unwrap(), "{\"error\":\"invalid\"}");
}

#[test]
fn multi_chunk_capacity_respects_declared_content_length_and_limit() {
    const ONE_MIB: usize = 1024 * 1024;
    const SIXTEEN_MIB: usize = 16 * 1024 * 1024;

    assert_eq!(multi_chunk_capacity(Some(1024), Some(2048), 100), 1024);
    assert_eq!(multi_chunk_capacity(Some(4096), Some(2048), 100), 2048);
    assert_eq!(multi_chunk_capacity(Some(50), Some(2048), 100), 100);
    assert_eq!(multi_chunk_capacity(None, Some(2048), 100), 100);
    assert_eq!(multi_chunk_capacity(Some(1024), None, 100), 1024);

    // Forged Content-Length headers with unlimited body cap at 1 MiB.
    assert_eq!(multi_chunk_capacity(Some(u64::MAX), None, 2), ONE_MIB);
    assert_eq!(
        multi_chunk_capacity(Some(isize::MAX as u64), None, 2),
        ONE_MIB
    );

    // Finite limits larger than 1 MiB still cap preallocation at 1 MiB.
    assert_eq!(
        multi_chunk_capacity(Some(SIXTEEN_MIB as u64), Some(SIXTEEN_MIB), 2),
        ONE_MIB
    );
    assert_eq!(
        multi_chunk_capacity(Some(u64::MAX), Some(SIXTEEN_MIB), 2),
        ONE_MIB
    );
    assert_eq!(
        multi_chunk_capacity(Some(isize::MAX as u64), Some(SIXTEEN_MIB), 2),
        ONE_MIB
    );

    // When initial_len already exceeds 1 MiB, initial_len takes precedence.
    let two_mib = 2 * ONE_MIB;
    assert_eq!(multi_chunk_capacity(Some(u64::MAX), None, two_mib), two_mib);
    assert_eq!(
        multi_chunk_capacity(Some(SIXTEEN_MIB as u64), Some(SIXTEEN_MIB), two_mib),
        two_mib
    );
    assert_eq!(multi_chunk_capacity(None, None, two_mib), two_mib);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn multi_chunk_read_all_handles_forged_content_length_with_no_limit() {
    for forged_len in [u64::MAX, isize::MAX as u64] {
        let mut body = ResponseBody::from_stream(stream::iter(vec![
            Ok(Bytes::from_static(b"a")),
            Ok(Bytes::from_static(b"b")),
        ]))
        .with_max_body_bytes(None);
        body.set_declared_content_length(Some(forged_len));

        let read = body.read_all().await.unwrap();
        assert_eq!(read.as_ref(), b"ab");
    }

    // Finite max_body_bytes still rejects forged Content-Length upfront in O(1).
    let mut limited = ResponseBody::from_stream(stream::iter(vec![
        Ok(Bytes::from_static(b"a")),
        Ok(Bytes::from_static(b"b")),
    ]))
    .with_max_body_bytes(Some(16 * 1024 * 1024));
    limited.set_declared_content_length(Some(u64::MAX));
    let err = limited.read_all().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn single_chunk_read_all_is_zero_copy_and_skips_empty_chunks() {
    let payload = Bytes::from(vec![b'x'; 128]);
    let orig_ptr = payload.as_ptr();
    let body = ResponseBody::from_stream(stream::iter(vec![
        Ok(Bytes::new()),
        Ok(payload),
        Ok(Bytes::new()),
    ]));

    let read = body.read_all().await.unwrap();
    assert_eq!(read.len(), 128);
    assert_eq!(read.as_ptr(), orig_ptr);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn single_chunk_ntex_stream_read_all_is_zero_copy() {
    let payload = Bytes::from(vec![b'n'; 64]);
    let orig_ptr = payload.as_ptr();
    let body = ResponseBody::from_ntex_stream(stream::iter(vec![
        Ok(BodyChunk::Bytes(Bytes::new())),
        Ok(BodyChunk::Bytes(payload)),
    ]));

    let read = body.read_all().await.unwrap();
    assert_eq!(read.len(), 64);
    assert_eq!(read.as_ptr(), orig_ptr);

    let ntex_bytes = ntex::util::Bytes::from_static(b"hello-ntex");
    let ntex_ptr = ntex_bytes.as_ptr();
    let body = ResponseBody::from_ntex_stream(stream::iter(vec![Ok(BodyChunk::Ntex(ntex_bytes))]));
    let read = body.read_all().await.unwrap();
    assert_eq!(read.as_ref(), b"hello-ntex");
    assert_eq!(read.as_ptr(), ntex_ptr);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn read_all_enforces_max_body_bytes_on_single_and_multi_chunk_streams() {
    let single_over =
        ResponseBody::from_stream(stream::iter(vec![Ok(Bytes::from_static(b"123456"))]))
            .with_max_body_bytes(Some(5));
    let err = single_over.read_all().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

    let second_over = ResponseBody::from_stream(stream::iter(vec![
        Ok(Bytes::from_static(b"123")),
        Ok(Bytes::from_static(b"456")),
    ]))
    .with_max_body_bytes(Some(5));
    let err = second_over.read_all().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

    let third_over = ResponseBody::from_stream(stream::iter(vec![
        Ok(Bytes::from_static(b"12")),
        Ok(Bytes::from_static(b"34")),
        Ok(Bytes::from_static(b"56")),
    ]))
    .with_max_body_bytes(Some(5));
    let err = third_over.read_all().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn multi_chunk_read_all_concatenates_with_declared_content_length() {
    let mut body = ResponseBody::from_stream(stream::iter(vec![
        Ok(Bytes::from_static(b"hello ")),
        Ok(Bytes::from_static(b"multi ")),
        Ok(Bytes::from_static(b"chunk")),
    ]))
    .with_max_body_bytes(Some(64));
    body.set_declared_content_length(Some(17));
    let read = body.read_all().await.unwrap();
    assert_eq!(read.as_ref(), b"hello multi chunk");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn http_response_text_handles_valid_and_invalid_utf8() {
    // Uniquely owned valid UTF-8 buffer converts in place without copying.
    let owned_vec = b"hello zero-copy utf8".to_vec();
    let orig_ptr = owned_vec.as_ptr();
    let resp = HttpResponse::new(200, "OK", owned_vec);
    let text = resp.text().await.unwrap();
    assert_eq!(text, "hello zero-copy utf8");
    assert_eq!(text.as_ptr(), orig_ptr);

    // Multi-chunk valid UTF-8 stream
    let resp = HttpResponse::streaming(
        200,
        "OK",
        HttpHeaders::new(),
        stream::iter(vec![
            Ok(Bytes::from_static("hello ".as_bytes())),
            Ok(Bytes::from_static("世界".as_bytes())),
        ]),
    );
    assert_eq!(resp.text().await.unwrap(), "hello 世界");

    // Invalid UTF-8 falls back to lossy U+FFFD replacement
    let resp = HttpResponse::new(200, "OK", b"bad \xFF\xFE bytes".to_vec());
    assert_eq!(resp.text().await.unwrap(), "bad \u{FFFD}\u{FFFD} bytes");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn http_response_event_stream_handles_buffered_and_streaming_bodies() {
    let buffered = HttpResponse::new(200, "OK", "event: ping\ndata: buffered\n\n");
    let events: Vec<_> = buffered.event_stream().collect().await;
    assert_eq!(events.len(), 1);
    let ev = events[0].as_ref().unwrap();
    assert_eq!(ev.event, "ping");
    assert_eq!(ev.data, "buffered");

    let streaming = HttpResponse::streaming(
        200,
        "OK",
        HttpHeaders::new(),
        stream::iter(vec![
            Ok(Bytes::from_static(b"data: part1\r")),
            Ok(Bytes::from_static(b"\ndata: part2\n\n")),
        ]),
    );
    let events: Vec<_> = streaming.event_stream().collect().await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].as_ref().unwrap().data, "part1\npart2");

    let ntex_streaming = HttpResponse::streaming_ntex(
        200,
        "OK",
        HttpHeaders::new(),
        stream::iter(vec![Ok(BodyChunk::Ntex(ntex::util::Bytes::from_static(
            b"data: from-ntex\n\n",
        )))]),
    );
    let events: Vec<_> = ntex_streaming.event_stream().collect().await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].as_ref().unwrap().data, "from-ntex");
}
