use cordis_http::protocol::{decode_base64, encode_base64};

#[test]
fn base64_rfc4648_vectors() {
    let vectors = [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
        ("Hello World", "SGVsbG8gV29ybGQ="),
    ];
    for (plain, encoded) in vectors {
        assert_eq!(encode_base64(plain.as_bytes()), encoded);
        assert_eq!(decode_base64(encoded).unwrap(), plain.as_bytes());
    }
}

#[test]
fn base64_rejects_malformed_and_non_canonical_inputs() {
    assert!(decode_base64("abc").is_err()); // invalid length
    assert!(decode_base64("ab=c").is_err()); // invalid padding
    assert!(decode_base64("Zg==Zg==").is_err()); // padding before final chunk
    assert!(decode_base64("ab!d").is_err()); // invalid character
    assert!(decode_base64("Zh==").is_err()); // non-zero trailing 4 bits ('h' = 33, 33 & 0xf != 0)
    assert!(decode_base64("Zm9=").is_err()); // non-zero trailing 2 bits ('9' = 61, 61 & 0x3 != 0)
}
