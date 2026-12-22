use std::collections::BTreeMap;

use cordis_server::error::HttpError;
use cordis_server::http_util::{JsonValue, from_json_slice};
use cordis_server::protocol::RouteOptionValue;

#[test]
fn http_error_to_json_bytes_matches_to_json_with_nested_details() {
    let mut nested = BTreeMap::new();
    nested.insert("flag".to_owned(), RouteOptionValue::Bool(true));
    nested.insert("count".to_owned(), RouteOptionValue::Int(42));
    nested.insert("ratio".to_owned(), RouteOptionValue::Float(1.5));
    nested.insert("empty".to_owned(), RouteOptionValue::Null);
    nested.insert(
        "items".to_owned(),
        RouteOptionValue::Array(vec![
            RouteOptionValue::String("a".to_owned()),
            RouteOptionValue::Int(2),
        ]),
    );

    let err =
        HttpError::new(422, Some("invalid payload")).with_details(RouteOptionValue::Map(nested));

    #[cfg(target_arch = "wasm32")]
    use serde_json::json;
    #[cfg(not(target_arch = "wasm32"))]
    use sonic_rs::{JsonValueTrait, json};

    let bytes = err.to_json_bytes().expect("serialization succeeds");
    let parsed: JsonValue = from_json_slice(&bytes).expect("valid JSON bytes");
    assert_eq!(parsed["status"], 422);
    assert_eq!(parsed["message"], "invalid payload");
    assert!(parsed.get("code").is_none());
    assert_eq!(parsed["details"]["flag"], true);
    assert_eq!(parsed["details"]["count"], 42);
    assert_eq!(parsed["details"]["ratio"], 1.5);
    assert!(parsed["details"]["empty"].is_null());
    assert_eq!(parsed["details"]["items"], json!(["a", 2]));
}

#[test]
fn http_error_to_json_bytes_omits_empty_details() {
    #[cfg(not(target_arch = "wasm32"))]
    use sonic_rs::JsonValueTrait;

    let err = HttpError::new(404, Some("missing"));
    let bytes = err.to_json_bytes().expect("serialization succeeds");
    let parsed: JsonValue = from_json_slice(&bytes).expect("valid JSON bytes");
    assert_eq!(parsed["status"], 404);
    assert_eq!(parsed["message"], "missing");
    assert!(parsed.get("code").is_none());
    assert!(parsed.get("details").is_none());
}

#[test]
fn http_error_invalid_params_matches_contract() {
    let err = HttpError::invalid_params();
    assert_eq!(err.status, 400);
    assert_eq!(err.message, "Invalid route parameters");
    assert_eq!(err.code.as_deref(), Some("INVALID_PARAMS"));
    assert!(err.details.is_none());
    assert!(err.headers.is_empty());

    let bytes = err.to_json_bytes().expect("serialization succeeds");
    let parsed: JsonValue = from_json_slice(&bytes).expect("valid JSON bytes");
    assert_eq!(parsed["status"], 400);
    assert_eq!(parsed["message"], "Invalid route parameters");
    assert_eq!(parsed["code"], "INVALID_PARAMS");
}

#[test]
fn http_error_detail_constructors_preserve_backward_compat_cap_reasons_and_roundtrip_postcard() {
    use cordis_server::error::MAX_ERROR_REASON_BYTES;
    use cordis_server::http_util::{JsonErrorKind, from_json_slice_detailed};

    // Existing static constructors remain backward-compatible with details: None.
    for (err, expected_code) in [
        (HttpError::invalid_json(), "INVALID_JSON"),
        (HttpError::invalid_form(), "INVALID_FORM"),
        (HttpError::invalid_query(), "INVALID_QUERY"),
        (HttpError::invalid_params(), "INVALID_PARAMS"),
    ] {
        assert_eq!(err.status, 400);
        assert_eq!(err.code.as_deref(), Some(expected_code));
        assert!(err.details.is_none());
    }

    // Detail-aware constructor normalizes control chars, caps multibyte UTF-8 safely,
    // and round-trips through postcard ErrorEnvelope and JSON.
    let raw_reason = format!("line1\n\tline2\r\n{}", "€".repeat(200));
    let err = HttpError::invalid_params_with_details("parse", &raw_reason, Some("user_id"));
    assert_eq!(err.status, 400);
    assert_eq!(err.code.as_deref(), Some("INVALID_PARAMS"));

    let envelope = err.to_envelope();
    let encoded = cordis_core::encode_postcard(&envelope).expect("postcard encode");
    let decoded: cordis_server::ErrorEnvelope =
        cordis_core::decode_postcard(&encoded).expect("postcard decode");
    assert_eq!(decoded, envelope);

    let json_bytes = err.to_json_bytes().expect("json encode");
    let parsed: JsonValue = from_json_slice(&json_bytes).expect("valid JSON bytes");
    assert_eq!(parsed["details"]["kind"], "parse");
    assert_eq!(parsed["details"]["param"], "user_id");
    #[cfg(not(target_arch = "wasm32"))]
    use sonic_rs::JsonValueTrait;
    let reason = parsed["details"]["reason"].as_str().expect("reason string");
    assert!(reason.starts_with("line1 line2 "));
    assert!(!reason.contains('\n') && !reason.contains('\t') && !reason.contains('\r'));
    assert!(reason.len() <= MAX_ERROR_REASON_BYTES);
    assert!(reason.ends_with("..."));

    // JSON error classification separates syntax vs. data mismatches.
    let syntax_err = from_json_slice_detailed::<JsonValue>(b"{\"a\":").unwrap_err();
    assert_eq!(syntax_err.kind, JsonErrorKind::Syntax);
    assert!(syntax_err.line.is_some());

    #[derive(Debug, serde::Deserialize)]
    #[allow(dead_code)]
    struct OnlyNum {
        n: u32,
    }
    let data_err = from_json_slice_detailed::<OnlyNum>(br#"{"n":"oops"}"#).unwrap_err();
    assert_eq!(data_err.kind, JsonErrorKind::Data);
    assert!(!data_err.reason.is_empty());
}
