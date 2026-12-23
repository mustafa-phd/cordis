use std::collections::BTreeMap;

use cordis_cli::env::{EnvMap, is_sensitive_key};

#[test]
fn is_sensitive_key_detects_known_secret_markers() {
    for key in [
        "API_TOKEN",
        "DB_PASSWORD",
        "APP_SECRET",
        "PRIVATE_KEY",
        "AWS_ACCESS_KEY_ID",
        "OAUTH_CREDENTIAL",
        "AUTH_HEADER",
        "stripe_api_key",
        "jwt_signing_key",
        "ENCRYPTION_KEY",
        "user_passwd",
    ] {
        assert!(is_sensitive_key(key), "expected {key} to be sensitive");
    }

    for key in ["HOST", "PORT", "NODE_ENV", "LOG_LEVEL", "PUBLIC_URL"] {
        assert!(!is_sensitive_key(key), "expected {key} not to be sensitive");
    }
}

#[test]
fn env_map_debug_redacts_sensitive_keys_and_preserves_postcard_round_trip() {
    let raw = BTreeMap::from([
        ("HOST".into(), "127.0.0.1".into()),
        ("PORT".into(), "8080".into()),
        ("API_TOKEN".into(), "tok-super-secret-123".into()),
        ("DB_PASSWORD".into(), "pw-top-secret-456".into()),
    ]);
    let env_map = EnvMap::new(raw);

    let dbg = format!("{env_map:?}");
    assert!(
        dbg.contains("\"HOST\": \"127.0.0.1\""),
        "unexpected debug: {dbg}"
    );
    assert!(
        dbg.contains("\"PORT\": \"8080\""),
        "unexpected debug: {dbg}"
    );
    assert!(
        dbg.contains("\"API_TOKEN\": \"[REDACTED]\""),
        "unexpected debug: {dbg}"
    );
    assert!(
        dbg.contains("\"DB_PASSWORD\": \"[REDACTED]\""),
        "unexpected debug: {dbg}"
    );
    assert!(
        !dbg.contains("tok-super-secret-123"),
        "secret leaked: {dbg}"
    );
    assert!(!dbg.contains("pw-top-secret-456"), "secret leaked: {dbg}");

    let bytes = postcard::to_allocvec(&env_map).expect("encode EnvMap");
    let decoded: EnvMap = postcard::from_bytes(&bytes).expect("decode EnvMap");
    assert_eq!(decoded, env_map);

    let decoded_dbg = format!("{decoded:?}");
    assert!(decoded_dbg.contains("\"HOST\": \"127.0.0.1\""));
    assert!(decoded_dbg.contains("\"API_TOKEN\": \"[REDACTED]\""));
    assert!(decoded_dbg.contains("\"DB_PASSWORD\": \"[REDACTED]\""));
    assert!(!decoded_dbg.contains("tok-super-secret-123"));
    assert!(!decoded_dbg.contains("pw-top-secret-456"));
}
