use bytes::Bytes;
use cordis_http::{MultipartForm, MultipartPart};
#[cfg(not(target_arch = "wasm32"))]
use futures_util::StreamExt;

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn multipart_form_streams_text_bytes_and_stream_parts() {
    let form = MultipartForm::with_boundary("test-boundary-123")
        .unwrap()
        .text("greeting", "hello\nworld")
        .part(
            MultipartPart::bytes("file\"1", Bytes::from_static(b"PNGDATA"))
                .with_filename("pic\"1.png")
                .with_content_type("image/png\r\nEvil: 1"),
        )
        .part(
            MultipartPart::stream(
                "streamed",
                futures_util::stream::iter(vec![
                    Ok(Bytes::from_static(b"chunk1-")),
                    Ok(Bytes::from_static(b"chunk2")),
                ]),
            )
            .with_filename("big.bin"),
        );

    assert_eq!(
        form.content_type(),
        "multipart/form-data; boundary=test-boundary-123"
    );

    let mut stream = form.into_body().take_stream().expect("stream body");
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
