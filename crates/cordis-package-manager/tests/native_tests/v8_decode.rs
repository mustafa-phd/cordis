use cordis_package_manager::v8_decode::*;
use flate2::Compression;
use flate2::write::GzEncoder;
use std::io::Write;

#[test]
fn rejects_unsupported_v8_version() {
    let bad_v99 = [0xFF, 99, b'0'];
    let err = decode_v8(&bad_v99).unwrap_err();
    assert!(matches!(err, V8DecodeError::UnsupportedVersion(99)));
    assert!(
        err.to_string()
            .contains("unsupported V8 serialization format version 99")
    );

    let bad_v12 = [0xFF, 12, b'0'];
    let err = decode_v8(&bad_v12).unwrap_err();
    assert!(matches!(err, V8DecodeError::UnsupportedVersion(12)));
}

#[test]
fn decodes_gzipped_object_map_set_and_backreference() {
    // V8 v15 payload:
    // { name: "yarn", items: Set(["a"]), map: Map([["k", ref(object)]]) }
    let mut buf = Vec::new();
    buf.extend_from_slice(&[0xFF, 15]); // version 15
    buf.push(b'o'); // BeginJSObject (id = 0)
    // "name": "yarn"
    buf.extend_from_slice(&[b'"', 4]);
    buf.extend_from_slice(b"name");
    buf.extend_from_slice(&[b'"', 4]);
    buf.extend_from_slice(b"yarn");
    // "items": Set(["a"])
    buf.extend_from_slice(&[b'"', 5]);
    buf.extend_from_slice(b"items");
    buf.push(b'\''); // BeginJSSet (id = 1)
    buf.extend_from_slice(&[b'"', 1, b'a']);
    buf.extend_from_slice(&[b',', 1]); // EndJSSet
    // "map": Map([["k", ref(1)]])
    buf.extend_from_slice(&[b'"', 3]);
    buf.extend_from_slice(b"map");
    buf.push(b';'); // BeginJSMap (id = 2)
    buf.extend_from_slice(&[b'"', 1, b'k']);
    buf.extend_from_slice(&[b'^', 1]); // Ref(1) -> Set(["a"])
    buf.extend_from_slice(&[b':', 2]); // EndJSMap
    buf.extend_from_slice(&[b'{', 3]); // EndJSObject

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&buf).unwrap();
    let compressed = gz.finish().unwrap();

    let doc = decode_gzip_v8(&compressed).unwrap();
    assert_eq!(
        doc.get_field(&doc.root, "name").and_then(|v| doc.as_str(v)),
        Some("yarn")
    );
    let set_val = doc.get_field(&doc.root, "items").unwrap();
    assert_eq!(doc.as_set(set_val).unwrap().len(), 1);
    let map_val = doc.get_field(&doc.root, "map").unwrap();
    let ref_set = doc.get_map_str(map_val, "k").unwrap();
    assert_eq!(doc.as_set(ref_set).unwrap().len(), 1);
}

#[test]
fn rejects_dense_array_allocation_bomb() {
    let dense = [0xFF, 0x0F, b'A', 0xFF, 0xFF, 0xFF, 0xFF, 0x0F];
    let err = decode_v8(&dense).unwrap_err();
    assert!(matches!(err, V8DecodeError::AllocationLimitExceeded));
}

#[test]
fn rejects_sparse_array_resize_bomb() {
    let sparse = [
        0xFF, 0x0F, b'a', 0xFF, 0xFF, 0xFF, 0xFF, 0x0F, b'I', 0xFE, 0xFF, 0xFF, 0xFF, 0x0F, b'0',
        b'@',
    ];
    let err = decode_v8(&sparse).unwrap_err();
    assert!(matches!(err, V8DecodeError::AllocationLimitExceeded));

    // Sparse array with len <= MAX_ARRAY_LEN but a huge single index jump must also be rejected.
    // len = 500_000 (varint: 0xA0, 0xC2, 0x1E), key = Int(400_000) -> zigzag 800_000 (varint: 0x80, 0xEA, 0x30)
    let sparse_gap = [
        0xFF, 0x0F, b'a', 0xA0, 0xC2, 0x1E, b'I', 0x80, 0xEA, 0x30, b'0', b'@', 0, 0,
    ];
    let err = decode_v8(&sparse_gap).unwrap_err();
    assert!(matches!(err, V8DecodeError::AllocationLimitExceeded));
}

#[test]
fn rejects_deep_object_nesting_stack_overflow() {
    let mut deep = vec![0xFF, 0x0F];
    deep.resize(50_002, b'o');
    let err = decode_v8(&deep).unwrap_err();
    assert!(matches!(err, V8DecodeError::NestingTooDeep));
}

#[test]
fn rejects_oversized_gzip_stream() {
    let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
    let chunk = vec![0u8; 1024 * 1024];
    for _ in 0..65 {
        gz.write_all(&chunk).unwrap();
    }
    let compressed = gz.finish().unwrap();

    let err = decode_gzip_v8(&compressed).unwrap_err();
    assert!(matches!(err, V8DecodeError::PayloadTooLarge));
}
