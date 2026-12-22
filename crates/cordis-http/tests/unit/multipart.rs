use bytes::Bytes;
use cordis_http::multipart::{
    MultipartForm, MultipartPart, escape_form_data, is_valid_boundary_byte, normalize_linefeeds,
    sanitize_content_type,
};
#[cfg(not(target_arch = "wasm32"))]
use futures_util::StreamExt;

#[test]
fn escaping_and_content_type_sanitization() {
    assert_eq!(escape_form_data("plain"), "plain");
    assert_eq!(escape_form_data("a\"b\r\nc"), "a%22b%0D%0Ac");
    assert_eq!(normalize_linefeeds("a\nb\rc\r\nd"), "a\r\nb\r\nc\r\nd");

    assert_eq!(sanitize_content_type("image/png"), "image/png");
    assert_eq!(
        sanitize_content_type("text/plain\r\nX-Injected: 1"),
        "application/octet-stream"
    );
    assert_eq!(sanitize_content_type("   "), "application/octet-stream");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn multipart_form_streams_text_bytes_and_stream_parts() {
    let form = MultipartForm::with_boundary("test-boundary-123")
        .unwrap()
        .text("greeting", "hello\nworld")
        .part(
            "file\"1",
            MultipartPart::bytes(Bytes::from_static(b"PNGDATA"))
                .file_name("pic\"1.png")
                .content_type("image/png\r\nEvil: 1"),
        )
        .part(
            "streamed",
            MultipartPart::stream(futures_util::stream::iter(vec![
                Ok(Bytes::from_static(b"chunk1-")),
                Ok(Bytes::from_static(b"chunk2")),
            ]))
            .file_name("big.bin"),
        );

    assert_eq!(
        form.content_type(),
        "multipart/form-data; boundary=test-boundary-123"
    );

    let mut stream = form.into_stream();
    let mut collected = Vec::new();
    while let Some(chunk) = stream.next().await {
        collected.extend_from_slice(&chunk.unwrap());
    }
    let body = String::from_utf8(collected).unwrap();
    let expected = concat!(
        "--test-boundary-123\r\n",
        "Content-Disposition: form-data; name=\"greeting\"\r\n\r\n",
        "hello\r\nworld\r\n",
        "--test-boundary-123\r\n",
        "Content-Disposition: form-data; name=\"file%221\"; filename=\"pic%221.png\"\r\n",
        "Content-Type: application/octet-stream\r\n\r\n",
        "PNGDATA\r\n",
        "--test-boundary-123\r\n",
        "Content-Disposition: form-data; name=\"streamed\"; filename=\"big.bin\"\r\n",
        "Content-Type: application/octet-stream\r\n\r\n",
        "chunk1-chunk2\r\n",
        "--test-boundary-123--\r\n",
    );
    assert_eq!(body, expected);
}

#[test]
fn generated_boundaries_are_random_rfc2046_and_unique() {
    use std::collections::HashSet;

    const PREFIX: &str = "----cordis-formdata-";
    const SAMPLE_COUNT: usize = 64;

    let mut seen = HashSet::with_capacity(SAMPLE_COUNT);
    let mut parsed_values = Vec::with_capacity(SAMPLE_COUNT);

    for _ in 0..SAMPLE_COUNT {
        let form = MultipartForm::new();
        let boundary = form.boundary();

        // 20-byte prefix + 32 lowercase hex characters = 52 ASCII bytes (<= 70 RFC 2046 limit).
        assert_eq!(boundary.len(), 52);
        assert!(boundary.starts_with(PREFIX));
        assert!(boundary.bytes().all(is_valid_boundary_byte));
        assert!(MultipartForm::with_boundary(boundary).is_ok());

        let suffix = &boundary[PREFIX.len()..];
        assert_eq!(suffix.len(), 32);
        assert!(
            suffix
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "expected lowercase hex suffix, got: {suffix}"
        );

        let val = u128::from_str_radix(suffix, 16).expect("valid 128-bit hex suffix");
        assert!(
            seen.insert(boundary.to_owned()),
            "duplicate boundary generated: {boundary}"
        );
        parsed_values.push(val);
    }

    // Verify consecutive boundaries are not sequential (+1) counter increments.
    let sequential_pairs = parsed_values
        .windows(2)
        .filter(|pair| pair[1] == pair[0].wrapping_add(1))
        .count();
    assert_eq!(
        sequential_pairs, 0,
        "generated multipart boundaries must not be sequential"
    );
}
