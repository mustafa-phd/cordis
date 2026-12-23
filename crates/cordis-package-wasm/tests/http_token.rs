use cordis_package_wasm::wire::services::http::is_valid_http_token;

#[test]
fn accepts_valid_http_tokens() {
  assert!(is_valid_http_token("GET"));
  assert!(is_valid_http_token("POST"));
  assert!(is_valid_http_token("DELETE"));
  assert!(is_valid_http_token("M-SEARCH"));
  assert!(is_valid_http_token("Content-Type"));
  assert!(is_valid_http_token("x-custom_header.v1"));
  assert!(is_valid_http_token("0123456789"));
  assert!(is_valid_http_token("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"));
  assert!(is_valid_http_token("!#$%&'*+-.^_`|~"));

  for ch in "!#$%&'*+-.^_`|~".chars() {
    let single = ch.to_string();
    assert!(is_valid_http_token(&single), "expected tchar {ch:?} to be valid");
  }
}

#[test]
fn rejects_empty_string() {
  assert!(!is_valid_http_token(""));
}

#[test]
fn rejects_whitespace() {
  for input in [" ", "\t", "\r", "\n", "\r\n", " GET", "GET ", "G ET", "Content-Type\t", "X-Foo\r\nX-Bar"] {
    assert!(!is_valid_http_token(input), "expected whitespace input {input:?} to be rejected");
  }
}

#[test]
fn rejects_control_bytes() {
  for byte in (0x00u8..=0x1Fu8).chain(core::iter::once(0x7Fu8)) {
    let ch = byte as char;
    let single = ch.to_string();
    let embedded = format!("abc{ch}def");
    assert!(!is_valid_http_token(&single), "expected control byte 0x{byte:02x} to be rejected");
    assert!(!is_valid_http_token(&embedded), "expected embedded control byte 0x{byte:02x} to be rejected");
  }
}

#[test]
fn rejects_non_ascii_utf8() {
  for input in ["é", "héader", "日本語", "X-🚀", "\u{0080}", "\u{00A0}"] {
    assert!(!is_valid_http_token(input), "expected non-ASCII input {input:?} to be rejected");
  }
}

#[test]
fn rejects_rfc9110_delimiters() {
  let delimiters = ['(', ')', '<', '>', '@', ',', ';', ':', '\\', '"', '/', '[', ']', '?', '=', '{', '}'];
  assert_eq!(delimiters.len(), 17);

  for delim in delimiters {
    let single = delim.to_string();
    let embedded = format!("foo{delim}bar");
    assert!(!is_valid_http_token(&single), "expected delimiter {delim:?} to be rejected");
    assert!(!is_valid_http_token(&embedded), "expected embedded delimiter {delim:?} to be rejected");
  }
}

#[test]
fn matches_rfc9110_tchar_across_all_ascii_bytes() {
  let mut valid_count = 0usize;
  for byte in 0x00u8..=0x7Fu8 {
    let s = [byte];
    let s = core::str::from_utf8(&s).expect("ASCII byte is valid UTF-8");
    let expected = byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte);
    assert_eq!(is_valid_http_token(s), expected, "mismatch for ASCII byte 0x{byte:02x}");
    if expected {
      valid_count += 1;
    }
  }
  // 26 upper + 26 lower + 10 digits + 15 tchar punctuation = 77
  assert_eq!(valid_count, 77);
}
