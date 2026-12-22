use std::collections::HashMap;

use cordis_ssr::{
    AssetEntry, AssetManifest, DEFAULT_MAX_FRAGMENT_BYTES, DEFAULT_MAX_ISLAND_PROPS_BYTES,
    DEFAULT_MAX_MANIFEST_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, FragmentBody, FragmentRequest,
    FragmentResponse, SsrError, decode_fragment_request, decode_fragment_response,
    decode_island_props, encode_fragment_request, encode_fragment_response, encode_island_props,
};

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
    // Unit type decodes cleanly from an empty postcard slice.
    let decoded_unit: () = decode_island_props("").expect("empty unit props");
    assert_eq!(decoded_unit, ());

    // Non-unit types still fail postcard decoding with SsrError::Codec.
    assert!(matches!(
        decode_island_props::<u32>(""),
        Err(SsrError::Codec(_))
    ));
}

#[test]
fn island_props_base64_enforces_encoded_and_decoded_byte_limits() {
    let max_encoded_len = DEFAULT_MAX_ISLAND_PROPS_BYTES.div_ceil(3) * 4;

    // 1. Exact boundary payload (DEFAULT_MAX_ISLAND_PROPS_BYTES decoded bytes) passes.
    // A `Vec<u8>` of length `DEFAULT_MAX_ISLAND_PROPS_BYTES - 3` encodes with a 3-byte varint
    // header to exactly `DEFAULT_MAX_ISLAND_PROPS_BYTES` postcard bytes.
    let exact_payload = vec![0x5Au8; DEFAULT_MAX_ISLAND_PROPS_BYTES - 3];
    let exact_raw = postcard::to_allocvec(&exact_payload).expect("encode exact payload");
    assert_eq!(exact_raw.len(), DEFAULT_MAX_ISLAND_PROPS_BYTES);
    let exact_b64 = encode_island_props(&exact_payload).expect("encode exact base64");
    assert_eq!(exact_b64.len(), max_encoded_len);
    assert!(
        exact_b64.ends_with("=="),
        "1 MiB % 3 == 1 should exercise == padding at the exact boundary"
    );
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
    assert!(matches!(err, SsrError::Codec(ref msg) if msg.contains("exceeds limit")));

    // 3. Decoded length = max_bytes + 2 (unpadded, same encoded length) must be rejected.
    let plus_two_payload = vec![0x5Au8; DEFAULT_MAX_ISLAND_PROPS_BYTES - 1];
    let plus_two_raw = postcard::to_allocvec(&plus_two_payload).expect("encode +2 payload");
    assert_eq!(plus_two_raw.len(), DEFAULT_MAX_ISLAND_PROPS_BYTES + 2);
    let plus_two_b64 = encode_island_props(&plus_two_payload).expect("encode +2 base64");
    assert_eq!(plus_two_b64.len(), max_encoded_len);
    assert!(!plus_two_b64.ends_with('='));
    let err = decode_island_props::<Vec<u8>>(&plus_two_b64)
        .expect_err("decoded size max_bytes + 2 must be rejected");
    assert!(matches!(err, SsrError::Codec(ref msg) if msg.contains("exceeds limit")));

    // 4. Encoded base64 length > max_encoded_len must be rejected upfront before allocation.
    let oversized_b64 = "A".repeat(max_encoded_len + 4);
    let err = decode_island_props::<Vec<u8>>(&oversized_b64)
        .expect_err("oversized base64 string must be rejected");
    assert!(matches!(err, SsrError::Codec(ref msg) if msg.contains("exceeds limit")));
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
fn island_props_enforces_postcard_nesting_depth_limit() {
    #[derive(Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    enum NestedProp {
        Leaf(u8),
        Branch(Box<NestedProp>),
    }

    fn build_nested(enum_depth: usize) -> NestedProp {
        let mut node = NestedProp::Leaf(7);
        for _ in 1..enum_depth {
            node = NestedProp::Branch(Box::new(node));
        }
        node
    }

    // Valid depth exactly at DEFAULT_MAX_POSTCARD_DEPTH succeeds.
    let at_limit = build_nested(DEFAULT_MAX_POSTCARD_DEPTH);
    let encoded_ok = encode_island_props(&at_limit).expect("encode at depth limit");
    let decoded_ok: NestedProp =
        decode_island_props(&encoded_ok).expect("depth at DEFAULT_MAX_POSTCARD_DEPTH must succeed");
    assert_eq!(decoded_ok, at_limit);

    // Depth exceeding DEFAULT_MAX_POSTCARD_DEPTH by 1 is rejected with SsrError::Codec.
    let over_limit = build_nested(DEFAULT_MAX_POSTCARD_DEPTH + 1);
    let encoded_too_deep = encode_island_props(&over_limit).expect("encode over depth limit");
    let err = decode_island_props::<NestedProp>(&encoded_too_deep)
        .expect_err("depth exceeding DEFAULT_MAX_POSTCARD_DEPTH must fail");
    assert!(matches!(err, SsrError::Codec(ref msg) if msg.contains("depth")));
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
    let overhead = encode_fragment_request(&base_req)
        .expect("encode base req")
        .len();
    // Account for the 1-byte length varint of empty `props` being replaced by a 3-byte varint
    // for ~4 MiB payloads (16_384 <= len < 2_097_152 is 3 bytes; >= 2_097_152 is 4 bytes).
    let target_props_len = DEFAULT_MAX_FRAGMENT_BYTES - overhead - 3;
    let exact_req = FragmentRequest {
        props: vec![0x11u8; target_props_len],
        ..base_req.clone()
    };
    let exact_req_bytes = encode_fragment_request(&exact_req).expect("encode exact req");
    assert_eq!(exact_req_bytes.len(), DEFAULT_MAX_FRAGMENT_BYTES);
    let decoded_req =
        decode_fragment_request(&exact_req_bytes).expect("exact-limit fragment request succeeds");
    assert_eq!(decoded_req.props.len(), target_props_len);

    // Oversized FragmentRequest (+1 byte) is rejected.
    let over_req = FragmentRequest {
        props: vec![0x11u8; target_props_len + 1],
        ..base_req.clone()
    };
    let over_req_bytes = encode_fragment_request(&over_req).expect("encode oversized req");
    assert_eq!(over_req_bytes.len(), DEFAULT_MAX_FRAGMENT_BYTES + 1);
    let err =
        decode_fragment_request(&over_req_bytes).expect_err("oversized fragment request must fail");
    assert!(matches!(err, SsrError::Codec(ref msg) if msg.contains("exceeds limit")));

    // Trailing bytes on FragmentRequest are rejected.
    let mut trailing_req = encode_fragment_request(&base_req).expect("encode base req");
    trailing_req.push(0x00);
    let err = decode_fragment_request(&trailing_req)
        .expect_err("fragment request with trailing bytes must fail");
    assert!(matches!(err, SsrError::Codec(ref msg) if msg.contains("trailing")));

    // FragmentResponse exact boundary, oversized, and trailing bytes.
    let base_res = FragmentResponse {
        slot_id: 2,
        head: Vec::new(),
        body: FragmentBody::Text(String::new()),
    };
    let res_overhead = encode_fragment_response(&base_res)
        .expect("encode base res")
        .len();
    let target_text_len = DEFAULT_MAX_FRAGMENT_BYTES - res_overhead - 3;
    let exact_res = FragmentResponse {
        body: FragmentBody::Text("x".repeat(target_text_len)),
        ..base_res.clone()
    };
    let exact_res_bytes = encode_fragment_response(&exact_res).expect("encode exact res");
    assert_eq!(exact_res_bytes.len(), DEFAULT_MAX_FRAGMENT_BYTES);
    let decoded_res =
        decode_fragment_response(&exact_res_bytes).expect("exact-limit fragment response succeeds");
    assert_eq!(decoded_res, exact_res);

    let over_res = FragmentResponse {
        body: FragmentBody::Text("x".repeat(target_text_len + 1)),
        ..base_res.clone()
    };
    let over_res_bytes = encode_fragment_response(&over_res).expect("encode oversized res");
    assert_eq!(over_res_bytes.len(), DEFAULT_MAX_FRAGMENT_BYTES + 1);
    let err = decode_fragment_response(&over_res_bytes)
        .expect_err("oversized fragment response must fail");
    assert!(matches!(err, SsrError::Codec(ref msg) if msg.contains("exceeds limit")));

    let mut trailing_res = encode_fragment_response(&base_res).expect("encode base res");
    trailing_res.push(0x42);
    let err = decode_fragment_response(&trailing_res)
        .expect_err("fragment response with trailing bytes must fail");
    assert!(matches!(err, SsrError::Codec(ref msg) if msg.contains("trailing")));
}

#[test]
fn asset_manifest_enforces_json_and_postcard_size_and_trailing_byte_limits() {
    // 1. Exact-limit JSON string and byte slice succeed.
    let mut exact_json = String::with_capacity(DEFAULT_MAX_MANIFEST_BYTES);
    exact_json.push('{');
    exact_json.extend(std::iter::repeat_n(' ', DEFAULT_MAX_MANIFEST_BYTES - 2));
    exact_json.push('}');
    assert_eq!(exact_json.len(), DEFAULT_MAX_MANIFEST_BYTES);

    let from_str =
        AssetManifest::from_json_str(&exact_json).expect("exact-limit JSON str must succeed");
    assert!(from_str.is_empty());
    let from_bytes = AssetManifest::from_json_bytes(exact_json.as_bytes())
        .expect("exact-limit JSON bytes must succeed");
    assert!(from_bytes.is_empty());

    // 2. Oversized JSON string and byte slice (+1 byte) are rejected upfront.
    let mut over_json = String::with_capacity(DEFAULT_MAX_MANIFEST_BYTES + 1);
    over_json.push('{');
    over_json.extend(std::iter::repeat_n(' ', DEFAULT_MAX_MANIFEST_BYTES - 1));
    over_json.push('}');
    assert_eq!(over_json.len(), DEFAULT_MAX_MANIFEST_BYTES + 1);

    let err_str = AssetManifest::from_json_str(&over_json)
        .expect_err("oversized manifest JSON str must fail");
    assert!(matches!(err_str, SsrError::Codec(ref msg) if msg.contains("exceeds limit")));

    let err_bytes = AssetManifest::from_json_bytes(over_json.as_bytes())
        .expect_err("oversized manifest JSON bytes must fail");
    assert!(matches!(err_bytes, SsrError::Codec(ref msg) if msg.contains("exceeds limit")));

    // 3. Oversized postcard manifest (> DEFAULT_MAX_MANIFEST_BYTES) is rejected.
    let oversized_postcard = vec![0u8; DEFAULT_MAX_MANIFEST_BYTES + 1];
    let err_postcard = AssetManifest::from_postcard(&oversized_postcard)
        .expect_err("oversized postcard manifest must fail");
    assert!(matches!(err_postcard, SsrError::Codec(ref msg) if msg.contains("exceeds limit")));

    // 4. Trailing postcard bytes on AssetManifest are rejected.
    let mut entries = HashMap::new();
    entries.insert(
        "src/main.ts".to_owned(),
        AssetEntry {
            file: "assets/main.js".to_owned(),
            is_entry: true,
            ..AssetEntry::default()
        },
    );
    let manifest = AssetManifest::from_entries(entries);
    let mut encoded = manifest.to_postcard().expect("encode manifest");
    encoded.push(0xFF);
    let err_trailing = AssetManifest::from_postcard(&encoded)
        .expect_err("manifest postcard payload with trailing bytes must fail");
    assert!(matches!(err_trailing, SsrError::Codec(ref msg) if msg.contains("trailing")));
}
