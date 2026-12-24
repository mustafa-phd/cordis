#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use cordis_package_wasm::wire::codec::encode;
use cordis_package_wasm::wire::services::http::{HttpRequest, HttpResponse, is_valid_http_field_value, is_valid_http_header_value, is_valid_http_token, validate_http_headers};
use cordis_package_wasm::wire::services::server::{HttpRequestEnvelope, HttpResponseEnvelope};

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

#[test]
fn header_value_validator_rejects_cr_lf_and_nul_and_accepts_valid_values() {
  for ok in ["", "application/json", "text/plain; charset=UTF-8", "a\tb", "Bearer tok_123.abc-xyz"] {
    assert!(is_valid_http_header_value(ok), "expected {ok:?} to be valid");
  }

  for bad in ["\r", "\n", "\0", "ok\r\nX-Injected: 1", "ok\rbad", "ok\nbad", "ok\0bad", "\0prefix", "suffix\n"] {
    assert!(!is_valid_http_header_value(bad), "expected {bad:?} to be rejected");
  }

  assert!(validate_http_headers(&[("content-type".into(), "text/plain".into()), ("x-id".into(), "1".into())]).is_ok());
  for bad_name in ["", "X-Bad\rName", "X-Bad\nName", "X-Bad\0Name", "X Bad", "X:Bad"] {
    assert!(validate_http_headers(&[(bad_name.into(), "ok".into())]).is_err(), "expected header name {bad_name:?} to fail");
  }
  for bad_val in ["v\r1", "v\n1", "v\x001", "v\r\nSet-Cookie: a=1"] {
    assert!(validate_http_headers(&[("x-test".into(), bad_val.into())]).is_err(), "expected header value {bad_val:?} to fail");
  }
}

#[test]
fn http_request_and_response_envelopes_fail_fast_on_crlf_and_nul_headers() {
  let valid_req = HttpRequestEnvelope {
    method: "GET".into(),
    url: "/items".into(),
    path: "/items".into(),
    query: Vec::new(),
    headers: vec![("x-trace-id".into(), "abc-123".into())],
    params: BTreeMap::new(),
    body: Vec::new(),
  };
  let valid_req_bytes = valid_req.to_postcard().expect("valid request envelope encodes");
  assert_eq!(HttpRequestEnvelope::from_postcard(&valid_req_bytes).unwrap(), valid_req);

  let valid_resp = HttpResponseEnvelope::text("ok").header("x-custom", "safe-value");
  let valid_resp_bytes = valid_resp.to_postcard().expect("valid response envelope encodes");
  assert_eq!(HttpResponseEnvelope::from_postcard(&valid_resp_bytes).unwrap(), valid_resp);

  for injected in ["bad\rval", "bad\nval", "bad\0val", "v\r\nX-Evil: 1"] {
    let mut bad_req_val = valid_req.clone();
    bad_req_val.headers.push(("x-test".into(), injected.into()));
    assert!(bad_req_val.validate_headers().is_err());
    assert!(bad_req_val.to_postcard().is_err(), "request to_postcard must reject value {injected:?}");
    let raw = encode(&bad_req_val).unwrap();
    assert!(HttpRequestEnvelope::from_postcard(&raw).is_err(), "request from_postcard must reject value {injected:?}");

    let mut bad_req_name = valid_req.clone();
    bad_req_name.headers.push((injected.into(), "ok".into()));
    assert!(bad_req_name.validate_headers().is_err());
    assert!(bad_req_name.to_postcard().is_err(), "request to_postcard must reject name {injected:?}");
    let raw = encode(&bad_req_name).unwrap();
    assert!(HttpRequestEnvelope::from_postcard(&raw).is_err(), "request from_postcard must reject name {injected:?}");

    let bad_resp_val = HttpResponseEnvelope::text("ok").header("x-test", injected);
    assert!(bad_resp_val.validate_headers().is_err());
    assert!(bad_resp_val.to_postcard().is_err(), "response to_postcard must reject value {injected:?}");
    let raw = encode(&bad_resp_val).unwrap();
    assert!(HttpResponseEnvelope::from_postcard(&raw).is_err(), "response from_postcard must reject value {injected:?}");

    let bad_resp_name = HttpResponseEnvelope::text("ok").header(injected, "ok");
    assert!(bad_resp_name.validate_headers().is_err());
    assert!(bad_resp_name.to_postcard().is_err(), "response to_postcard must reject name {injected:?}");
    let raw = encode(&bad_resp_name).unwrap();
    assert!(HttpResponseEnvelope::from_postcard(&raw).is_err(), "response from_postcard must reject name {injected:?}");

    let mut bad_status_text = valid_resp.clone();
    bad_status_text.status_text = injected.into();
    assert!(bad_status_text.validate_headers().is_err());
    assert!(bad_status_text.to_postcard().is_err(), "response to_postcard must reject status_text {injected:?}");
    let raw = encode(&bad_status_text).unwrap();
    assert!(HttpResponseEnvelope::from_postcard(&raw).is_err(), "response from_postcard must reject status_text {injected:?}");

    let bad_http_req = HttpRequest::get("https://example.test/").header("x-test", injected);
    assert!(bad_http_req.validate_headers().is_err());
    let bad_http_resp = HttpResponse { status: 200, headers: vec![("x-test".into(), injected.into())], body: Vec::new() };
    assert!(bad_http_resp.validate_headers().is_err());
  }
}

#[test]
fn field_value_validator_matches_rfc9110_across_all_ascii_and_obs_text() {
  let mut valid_ascii_count = 0usize;
  for byte in 0x00u8..=0x7Fu8 {
    let raw = [byte];
    let single = core::str::from_utf8(&raw).expect("ASCII byte is valid UTF-8");
    let embedded = format!("a{single}b");
    let expected = byte == b'\t' || (0x20..=0x7E).contains(&byte);
    assert_eq!(is_valid_http_field_value(single), expected, "field value mismatch for byte 0x{byte:02x}");
    assert_eq!(is_valid_http_field_value(&embedded), expected, "embedded field value mismatch for byte 0x{byte:02x}");
    assert_eq!(is_valid_http_header_value(single), expected, "header value mismatch for byte 0x{byte:02x}");
    assert_eq!(is_valid_http_header_value(&embedded), expected, "embedded header value mismatch for byte 0x{byte:02x}");
    if expected {
      valid_ascii_count += 1;
    }
  }
  // HTAB (0x09) + SP..=~ (0x20..=0x7E, 95 bytes) = 96 valid ASCII bytes.
  assert_eq!(valid_ascii_count, 96);

  // Non-ASCII UTF-8 (>= 0x80 bytes) and HTAB are accepted.
  for ok in ["", "\t", "a\tb", " ", " ~", "é", "héader", "日本語", "val-🚀", "\u{0080}", "\u{00A0}", "café\tlatte"] {
    assert!(is_valid_http_field_value(ok), "expected {ok:?} to be valid field value");
    assert!(is_valid_http_header_value(ok), "expected {ok:?} to be valid header value");
    assert!(validate_http_headers(&[("x-ok".into(), ok.into())]).is_ok(), "expected header value {ok:?} to pass");
    assert!(HttpResponseEnvelope::text("ok").header("x-ok", ok).validate_headers().is_ok());
  }

  // All C0 controls (0x00..=0x08, 0x0A..=0x1F) and DEL (0x7F) are rejected across all validators.
  for byte in (0x00u8..=0x08u8).chain(0x0Au8..=0x1Fu8).chain(core::iter::once(0x7Fu8)) {
    let ch = byte as char;
    let bad = format!("v{ch}1");
    assert!(!is_valid_http_field_value(&bad), "expected 0x{byte:02x} to be rejected");
    assert!(validate_http_headers(&[("x-test".into(), bad.clone())]).is_err(), "validate_http_headers must reject 0x{byte:02x}");
    assert!(HttpRequest::get("https://example.test/").header("x-test", bad.clone()).validate_headers().is_err());
    assert!(HttpResponse { status: 200, headers: vec![("x-test".into(), bad.clone())], body: Vec::new() }.validate_headers().is_err());
    assert!(HttpResponseEnvelope::text("ok").header("x-test", bad.clone()).validate_headers().is_err());
    let mut bad_status = HttpResponseEnvelope::text("ok");
    bad_status.status_text = bad;
    assert!(bad_status.validate_headers().is_err(), "HttpResponseEnvelope status_text must reject 0x{byte:02x}");
  }
}
