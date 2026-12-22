use cordis_package_sdk::codec::{
    GuestError, INITIAL_ENCODE_CAPACITY, encode, encode_bounded, encode_into_bounded,
};
use cordis_package_sdk::services::http::{HttpRequest, HttpResponse};
use cordis_package_sdk::services::server::POSTCARD_CONTENT_TYPE;
use serde::{Deserialize, Serialize};

#[test]
fn encode_into_bounded_clears_buffer_and_enforces_exact_boundary() {
    let payload = vec![0x5Au8; 15];
    let expected = encode(&payload).unwrap();
    assert_eq!(expected.len(), 16); // 1-byte varint length (15) + 15 bytes

    // Pre-existing contents are cleared before encoding.
    let mut buf = vec![0xFFu8; 32];
    encode_into_bounded(&payload, &mut buf, expected.len()).unwrap();
    assert_eq!(buf, expected);

    // One byte smaller than encoded length returns PayloadTooLarge and clears buf.
    let err = encode_into_bounded(&payload, &mut buf, expected.len() - 1).unwrap_err();
    assert_eq!(
        err,
        GuestError::PayloadTooLarge {
            size: expected.len(),
            limit: expected.len() - 1,
        }
    );
    assert!(buf.is_empty());

    // Zero-byte limit permits unit `()` and rejects any non-empty payload.
    buf.extend_from_slice(&[1, 2, 3]);
    encode_into_bounded(&(), &mut buf, 0).unwrap();
    assert!(buf.is_empty());

    let err = encode_into_bounded(&1u8, &mut buf, 0).unwrap_err();
    assert_eq!(err, GuestError::PayloadTooLarge { size: 1, limit: 0 });
    assert!(buf.is_empty());
}

#[test]
fn encode_bounded_presizes_buffer_capacity() {
    let large_limit = encode_bounded(&42u32, 1024).unwrap();
    assert!(large_limit.capacity() >= INITIAL_ENCODE_CAPACITY);

    let small_limit = encode_bounded(&42u32, 16).unwrap();
    assert!(small_limit.capacity() >= 16);
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SamplePayload {
    id: u32,
    name: String,
}

#[test]
fn http_request_builders_construct_and_chain() {
    assert_eq!(
        HttpRequest::new("OPTIONS", "https://a.test").method,
        "OPTIONS"
    );
    assert_eq!(HttpRequest::get("https://a.test").method, "GET");
    assert_eq!(HttpRequest::post("https://a.test").method, "POST");
    assert_eq!(HttpRequest::put("https://a.test").method, "PUT");
    assert_eq!(HttpRequest::patch("https://a.test").method, "PATCH");
    assert_eq!(HttpRequest::delete("https://a.test").method, "DELETE");
    assert_eq!(HttpRequest::head("https://a.test").method, "HEAD");

    let req = HttpRequest::post("https://api.example.com/items")
        .header("authorization", "Bearer secret")
        .headers([("x-trace-id", "abc"), ("accept", "application/x-postcard")])
        .body_text("hello world")
        .timeout_ms(3000);

    assert_eq!(req.method, "POST");
    assert_eq!(req.url, "https://api.example.com/items");
    assert_eq!(
        req.headers,
        vec![
            ("authorization".to_string(), "Bearer secret".to_string()),
            ("x-trace-id".to_string(), "abc".to_string()),
            ("accept".to_string(), "application/x-postcard".to_string()),
        ]
    );
    assert_eq!(req.body, b"hello world");
    assert_eq!(req.timeout_ms, Some(3000));

    let raw_req = HttpRequest::put("https://api.example.com/raw").body(vec![1u8, 2, 3]);
    assert_eq!(raw_req.body, vec![1, 2, 3]);
}

#[test]
fn http_request_body_postcard_encodes_and_respects_existing_content_type() {
    let payload = SamplePayload {
        id: 7,
        name: "cordis".to_string(),
    };
    let req = HttpRequest::post("https://api.example.com/rpc")
        .body_postcard(&payload)
        .unwrap();
    assert_eq!(req.body, encode(&payload).unwrap());
    assert_eq!(
        req.headers,
        vec![(
            "content-type".to_string(),
            POSTCARD_CONTENT_TYPE.to_string(),
        )]
    );

    // Pre-existing Content-Type header (case-insensitive) is preserved without duplication.
    let custom = HttpRequest::post("https://api.example.com/rpc")
        .header("Content-Type", "application/octet-stream")
        .body_postcard(&payload)
        .unwrap();
    assert_eq!(
        custom.headers,
        vec![(
            "Content-Type".to_string(),
            "application/octet-stream".to_string(),
        )]
    );
}

#[test]
fn http_response_status_header_text_and_postcard_helpers() {
    let payload = SamplePayload {
        id: 42,
        name: "ok".to_string(),
    };
    let encoded = encode(&payload).unwrap();

    let ok_resp = HttpResponse {
        status: 201,
        headers: vec![
            (
                "Content-Type".to_string(),
                POSTCARD_CONTENT_TYPE.to_string(),
            ),
            ("X-Request-Id".to_string(), "req-1".to_string()),
        ],
        body: encoded.clone(),
    };
    assert!(ok_resp.is_success());
    assert!(!ok_resp.is_client_error());
    assert!(!ok_resp.is_server_error());
    assert_eq!(ok_resp.header("content-type"), Some(POSTCARD_CONTENT_TYPE));
    assert_eq!(ok_resp.header("CONTENT-TYPE"), Some(POSTCARD_CONTENT_TYPE));
    assert_eq!(ok_resp.header("x-request-id"), Some("req-1"));
    assert_eq!(ok_resp.header("x-missing"), None);
    assert_eq!(ok_resp.postcard::<SamplePayload>().unwrap(), payload);

    let text_resp = HttpResponse {
        status: 404,
        headers: Vec::new(),
        body: b"not found".to_vec(),
    };
    assert!(!text_resp.is_success());
    assert!(text_resp.is_client_error());
    assert!(!text_resp.is_server_error());
    assert_eq!(text_resp.text().unwrap(), "not found");

    let invalid_utf8 = HttpResponse {
        status: 503,
        headers: Vec::new(),
        body: vec![0xFF, 0xFE],
    };
    assert!(!invalid_utf8.is_success());
    assert!(!invalid_utf8.is_client_error());
    assert!(invalid_utf8.is_server_error());
    assert!(invalid_utf8.text().is_err());

    // Trailing bytes are rejected by bounded postcard decoding.
    let mut with_trailing = encoded;
    with_trailing.push(0x99);
    let trailing_resp = HttpResponse {
        status: 200,
        headers: Vec::new(),
        body: with_trailing,
    };
    assert!(matches!(
        trailing_resp.postcard::<SamplePayload>(),
        Err(GuestError::TrailingBytes { remaining: 1 })
    ));
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[test]
fn http_request_send_round_trips_through_test_harness() {
    use cordis_package_sdk::codec::decode;
    use cordis_package_sdk::services::SERVICE_HTTP;
    use cordis_package_sdk::testing::TestHarness;

    let harness = TestHarness::new();
    let outgoing = SamplePayload {
        id: 9,
        name: "ping".to_string(),
    };

    harness.mock_service_typed::<HttpRequest, HttpResponse, _>(SERVICE_HTTP, "request", |req| {
        assert_eq!(req.method, "POST");
        assert_eq!(req.url, "https://api.example.com/echo");
        assert_eq!(req.timeout_ms, Some(1500));
        assert!(
            req.headers
                .iter()
                .any(|(k, v)| k == "authorization" && v == "Bearer tok")
        );
        let decoded: SamplePayload = decode(&req.body).unwrap();
        Ok(HttpResponse {
            status: 200,
            headers: vec![(
                "Content-Type".to_string(),
                POSTCARD_CONTENT_TYPE.to_string(),
            )],
            body: encode(&SamplePayload {
                id: decoded.id + 1,
                name: "pong".to_string(),
            })
            .unwrap(),
        })
    });

    let resp = HttpRequest::post("https://api.example.com/echo")
        .header("authorization", "Bearer tok")
        .body_postcard(&outgoing)
        .unwrap()
        .timeout_ms(1500)
        .send()
        .unwrap();

    assert!(resp.is_success());
    assert_eq!(resp.header("content-type"), Some(POSTCARD_CONTENT_TYPE));
    assert_eq!(
        resp.postcard::<SamplePayload>().unwrap(),
        SamplePayload {
            id: 10,
            name: "pong".to_string(),
        }
    );
}
