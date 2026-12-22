use cordis_server::echo::{EchoConfig, build_echo_response};

#[test]
fn postcard_roundtrip_echo_config() {
    let cfg = EchoConfig::new();
    let bytes = cfg.to_postcard().unwrap();
    let decoded = EchoConfig::from_postcard(&bytes).unwrap();
    assert_eq!(decoded, cfg);
}

#[test]
fn build_echo_response_preserves_content_type_and_body() {
    let resp = build_echo_response(Some("application/json"), b"{\"a\":1}".to_vec());
    assert_eq!(resp.status, 200);
    assert_eq!(
        resp.headers.get("content-type").as_deref(),
        Some("application/json")
    );
    assert_eq!(resp.body, b"{\"a\":1}");

    let empty = build_echo_response(None, Vec::new());
    assert_eq!(empty.status, 200);
    assert_eq!(empty.headers.get("content-type"), None);
    assert!(empty.body.is_empty());
}
