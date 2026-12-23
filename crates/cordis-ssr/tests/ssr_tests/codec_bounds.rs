use cordis_ssr::{
    DEFAULT_MAX_ISLAND_PROPS_BYTES, FragmentBody, FragmentRequest, FragmentResponse, SsrError,
    decode_island_props, decode_postcard, encode_island_props,
};

const MAX_FRAGMENT_BYTES: usize = 4 * 1024 * 1024;

fn encode_base64_for_test(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let (chunks, remainder) = bytes.as_chunks::<3>();
    for chunk in chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
    }
    match remainder {
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push('=');
            out.push('=');
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

#[test]
fn island_props_empty_base64_preserves_existing_behavior() {
    let decoded_unit: () = decode_island_props("").expect("empty unit props");
    assert_eq!(decoded_unit, ());

    assert!(matches!(
        decode_island_props::<u32>(""),
        Err(SsrError::Codec(_))
    ));
}

#[test]
fn island_props_base64_enforces_encoded_and_decoded_byte_limits() {
    let max_encoded_len = DEFAULT_MAX_ISLAND_PROPS_BYTES.div_ceil(3) * 4;

    // 1. Exact boundary payload (DEFAULT_MAX_ISLAND_PROPS_BYTES decoded bytes) passes.
    let exact_payload = vec![0x5Au8; DEFAULT_MAX_ISLAND_PROPS_BYTES - 3];
    let exact_raw = postcard::to_allocvec(&exact_payload).expect("encode exact payload");
    assert_eq!(exact_raw.len(), DEFAULT_MAX_ISLAND_PROPS_BYTES);
    let exact_b64 = encode_island_props(&exact_payload).expect("encode exact base64");
    assert_eq!(exact_b64.len(), max_encoded_len);
    assert!(exact_b64.ends_with("=="));
    let decoded: Vec<u8> =
        decode_island_props(&exact_b64).expect("exact-boundary padded base64 must succeed");
    assert_eq!(decoded.len(), exact_payload.len());

    // 2. Decoded length = max_bytes + 1 (`=` padded, same encoded length) must be rejected.
    let plus_one_payload = vec![0x5Au8; DEFAULT_MAX_ISLAND_PROPS_BYTES - 2];
    let plus_one_raw = postcard::to_allocvec(&plus_one_payload).expect("encode +1 payload");
    assert_eq!(plus_one_raw.len(), DEFAULT_MAX_ISLAND_PROPS_BYTES + 1);
    let plus_one_b64 = encode_island_props(&plus_one_payload).expect("encode +1 base64");
    assert_eq!(plus_one_b64.len(), max_encoded_len);
    assert!(plus_one_b64.ends_with('=') && !plus_one_b64.ends_with("=="));
    let err = decode_island_props::<Vec<u8>>(&plus_one_b64)
        .expect_err("decoded size max_bytes + 1 must be rejected");
    assert!(matches!(err, SsrError::Codec(_)));

    // 3. Decoded length = max_bytes + 2 (unpadded, same encoded length) must be rejected.
    let plus_two_payload = vec![0x5Au8; DEFAULT_MAX_ISLAND_PROPS_BYTES - 1];
    let plus_two_raw = postcard::to_allocvec(&plus_two_payload).expect("encode +2 payload");
    assert_eq!(plus_two_raw.len(), DEFAULT_MAX_ISLAND_PROPS_BYTES + 2);
    let plus_two_b64 = encode_island_props(&plus_two_payload).expect("encode +2 base64");
    assert_eq!(plus_two_b64.len(), max_encoded_len);
    assert!(!plus_two_b64.ends_with('='));
    let err = decode_island_props::<Vec<u8>>(&plus_two_b64)
        .expect_err("decoded size max_bytes + 2 must be rejected");
    assert!(matches!(err, SsrError::Codec(_)));

    // 4. Encoded base64 length > max_encoded_len must be rejected upfront before allocation.
    let oversized_b64 = "A".repeat(max_encoded_len + 4);
    let err = decode_island_props::<Vec<u8>>(&oversized_b64)
        .expect_err("oversized base64 string must be rejected");
    assert!(matches!(err, SsrError::Codec(ref msg) if msg.contains("invalid base64 length")));
}

#[test]
fn island_props_rejects_malformed_base64_padding_length_and_characters() {
    // 1. Mid-stream `=` padding in non-final chunks.
    for mid_stream in ["AA==AAAA", "AAA=AAAA", "AAAAAA==AAAA", "AAAAAAA=AAAA"] {
        let err = decode_island_props::<Vec<u8>>(mid_stream)
            .expect_err("mid-stream base64 padding must be rejected");
        assert!(
            matches!(err, SsrError::Codec(ref msg) if msg.contains("padding")),
            "expected padding error for {mid_stream:?}, got {err:?}"
        );
    }

    // 2. Invalid `=x` padding where third byte is `=` and fourth byte is not `=`.
    for bad_pad in ["AA=A", "AA=!", "AAAAAB=C", "Zg=A"] {
        let err = decode_island_props::<Vec<u8>>(bad_pad)
            .expect_err("invalid =x base64 padding must be rejected");
        assert!(
            matches!(err, SsrError::Codec(ref msg) if msg.contains("padding")),
            "expected padding error for {bad_pad:?}, got {err:?}"
        );
    }

    // 3. Padding in position 0 or 1 of a 4-byte quantum.
    for leading_pad in [
        "=AAA", "A=AA", "====", "===A", "==AA", "AAAA==AA", "AAAA===A",
    ] {
        let err = decode_island_props::<Vec<u8>>(leading_pad)
            .expect_err("padding in position 0/1 must be rejected");
        assert!(
            matches!(err, SsrError::Codec(ref msg) if msg.contains("base64")),
            "expected base64 error for {leading_pad:?}, got {err:?}"
        );
    }

    // 4. Non-multiple-of-4 lengths.
    for bad_len in ["A", "AA", "AAA", "AA=", "AAAAA", "AAAAAA", "AAAAAAA"] {
        let err = decode_island_props::<Vec<u8>>(bad_len)
            .expect_err("non-multiple-of-4 base64 length must be rejected");
        assert!(
            matches!(err, SsrError::Codec(ref msg) if msg.contains("length")),
            "expected length error for {bad_len:?}, got {err:?}"
        );
    }

    // 5. Invalid base64 characters (URL-safe alphabet, whitespace, punctuation, non-ASCII).
    for bad_chars in [
        "AA-A", "AA_A", "AA A", "AA\nA", "AA\tA", "AA!A", "AA.A", "éé", "AAAA$AAA",
    ] {
        let err = decode_island_props::<Vec<u8>>(bad_chars)
            .expect_err("invalid base64 characters must be rejected");
        assert!(
            matches!(err, SsrError::Codec(ref msg) if msg.contains("invalid base64")),
            "expected invalid base64 error for {bad_chars:?}, got {err:?}"
        );
    }
}

#[test]
fn island_props_rejects_trailing_postcard_bytes() {
    let mut raw = postcard::to_allocvec(&42u32).expect("encode u32");
    raw.push(0x99);
    let encoded = encode_base64_for_test(&raw);
    let err = decode_island_props::<u32>(&encoded)
        .expect_err("trailing postcard bytes in island props must be rejected");
    assert!(matches!(err, SsrError::Codec(ref msg) if msg.contains("trailing")));
}

#[test]
fn fragment_request_and_response_enforce_size_and_trailing_byte_limits() {
    let base_req = FragmentRequest {
        slot_id: 1,
        plugin: "p".to_owned(),
        fragment: "f".to_owned(),
        path: "/".to_owned(),
        props: Vec::new(),
    };
    let overhead = postcard::to_allocvec(&base_req)
        .expect("encode base req")
        .len();
    let target_props_len = MAX_FRAGMENT_BYTES - overhead - 3;
    let exact_req = FragmentRequest {
        props: vec![0x11u8; target_props_len],
        ..base_req.clone()
    };
    let exact_req_bytes = postcard::to_allocvec(&exact_req).expect("encode exact req");
    assert_eq!(exact_req_bytes.len(), MAX_FRAGMENT_BYTES);
    let decoded_req: FragmentRequest = decode_postcard(&exact_req_bytes, MAX_FRAGMENT_BYTES)
        .expect("exact-limit fragment request succeeds");
    assert_eq!(decoded_req.props.len(), target_props_len);

    // Oversized FragmentRequest (+1 byte) is rejected.
    let over_req = FragmentRequest {
        props: vec![0x11u8; target_props_len + 1],
        ..base_req.clone()
    };
    let over_req_bytes = postcard::to_allocvec(&over_req).expect("encode oversized req");
    assert_eq!(over_req_bytes.len(), MAX_FRAGMENT_BYTES + 1);
    let err = decode_postcard::<FragmentRequest>(&over_req_bytes, MAX_FRAGMENT_BYTES)
        .expect_err("oversized fragment request must fail");
    assert!(matches!(err, SsrError::Codec(_)));

    // Trailing bytes on FragmentRequest are rejected.
    let mut trailing_req = postcard::to_allocvec(&base_req).expect("encode base req");
    trailing_req.push(0x00);
    let err = decode_postcard::<FragmentRequest>(&trailing_req, MAX_FRAGMENT_BYTES)
        .expect_err("fragment request with trailing bytes must fail");
    assert!(matches!(err, SsrError::Codec(ref msg) if msg.contains("trailing")));

    // FragmentResponse exact boundary, oversized, and trailing bytes.
    let base_res = FragmentResponse {
        slot_id: 2,
        head: Vec::new(),
        body: FragmentBody::Text(String::new()),
    };
    let res_overhead = postcard::to_allocvec(&base_res)
        .expect("encode base res")
        .len();
    let target_text_len = MAX_FRAGMENT_BYTES - res_overhead - 3;
    let exact_res = FragmentResponse {
        body: FragmentBody::Text("x".repeat(target_text_len)),
        ..base_res.clone()
    };
    let exact_res_bytes = postcard::to_allocvec(&exact_res).expect("encode exact res");
    assert_eq!(exact_res_bytes.len(), MAX_FRAGMENT_BYTES);
    let decoded_res: FragmentResponse = decode_postcard(&exact_res_bytes, MAX_FRAGMENT_BYTES)
        .expect("exact-limit fragment response succeeds");
    assert_eq!(decoded_res, exact_res);

    let over_res = FragmentResponse {
        body: FragmentBody::Text("x".repeat(target_text_len + 1)),
        ..base_res.clone()
    };
    let over_res_bytes = postcard::to_allocvec(&over_res).expect("encode oversized res");
    assert_eq!(over_res_bytes.len(), MAX_FRAGMENT_BYTES + 1);
    let err = decode_postcard::<FragmentResponse>(&over_res_bytes, MAX_FRAGMENT_BYTES)
        .expect_err("oversized fragment response must fail");
    assert!(matches!(err, SsrError::Codec(_)));

    let mut trailing_res = postcard::to_allocvec(&base_res).expect("encode base res");
    trailing_res.push(0x42);
    let err = decode_postcard::<FragmentResponse>(&trailing_res, MAX_FRAGMENT_BYTES)
        .expect_err("fragment response with trailing bytes must fail");
    assert!(matches!(err, SsrError::Codec(ref msg) if msg.contains("trailing")));
}
