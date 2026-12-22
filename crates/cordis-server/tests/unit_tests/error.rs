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
