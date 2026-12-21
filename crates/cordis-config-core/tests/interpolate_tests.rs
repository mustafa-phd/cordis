use std::collections::BTreeMap;

use cordis_config_core::wire::{interpolate_env_bytes, InterpolateEnvRequest};
use cordis_config_core::{interpolate_env, ConfigValue, InterpolateEnvResponse, PathSegment};

#[test]
fn interpolates_vars_defaults_required_and_literals() {
    let env = BTreeMap::from([
        ("HOST".into(), "db.internal".into()),
        ("EMPTY".into(), String::new()),
        ("PORT".into(), "5432".into()),
    ]);

    let config = ConfigValue::object(vec![
        (
            "dsn".into(),
            ConfigValue::String("postgres://${HOST}:${PORT:-3306}/app".into()),
        ),
        (
            "fallback_missing".into(),
            ConfigValue::String("${MISSING:-default-val}".into()),
        ),
        (
            "fallback_empty".into(),
            ConfigValue::String("${EMPTY:-fallback-for-empty}".into()),
        ),
        (
            "nested_fallback".into(),
            ConfigValue::String("${MISSING:-http://${HOST}:${PORT}}".into()),
        ),
        (
            "escaped".into(),
            ConfigValue::String("$${HOST} and $${PORT:-8080}".into()),
        ),
        (
            "required_ok".into(),
            ConfigValue::String("${HOST:?host must be set}".into()),
        ),
        (
            "raw".into(),
            ConfigValue::RawValue(Box::new(ConfigValue::object(vec![(
                "template".into(),
                ConfigValue::String("${UNTOUCHED} ${MISSING:?never}".into()),
            )]))),
        ),
        (
            "expr".into(),
            ConfigValue::JsExpr("ctx.std.env.HOST".into()),
        ),
    ]);

    let resp = interpolate_env(&config, &env, &[PathSegment::Key("config".into())]);
    assert!(
        resp.issues.is_empty(),
        "unexpected issues: {:?}",
        resp.issues
    );

    assert_eq!(
        resp.value.get("dsn"),
        Some(&ConfigValue::String(
            "postgres://db.internal:5432/app".into()
        ))
    );
    assert_eq!(
        resp.value.get("fallback_missing"),
        Some(&ConfigValue::String("default-val".into()))
    );
    assert_eq!(
        resp.value.get("fallback_empty"),
        Some(&ConfigValue::String("fallback-for-empty".into()))
    );
    assert_eq!(
        resp.value.get("nested_fallback"),
        Some(&ConfigValue::String("http://db.internal:5432".into()))
    );
    assert_eq!(
        resp.value.get("escaped"),
        Some(&ConfigValue::String("${HOST} and ${PORT:-8080}".into()))
    );
    assert_eq!(
        resp.value.get("required_ok"),
        Some(&ConfigValue::String("db.internal".into()))
    );
    // RawValue must remain completely untouched.
    assert_eq!(
        resp.value.get("raw"),
        Some(&ConfigValue::RawValue(Box::new(ConfigValue::object(vec![
            (
                "template".into(),
                ConfigValue::String("${UNTOUCHED} ${MISSING:?never}".into()),
            )
        ]))))
    );
    // JsExpr must remain untouched.
    assert_eq!(
        resp.value.get("expr"),
        Some(&ConfigValue::JsExpr("ctx.std.env.HOST".into()))
    );
}

#[test]
fn aggregates_missing_and_required_errors_with_config_paths_and_redacts_secrets() {
    let env = BTreeMap::from([
        ("API_SECRET".into(), "top-secret-value-123".into()),
        ("EMPTY_TOKEN".into(), String::new()),
    ]);

    let config = ConfigValue::object(vec![
        (
            "db".into(),
            ConfigValue::object(vec![(
                "url".into(),
                ConfigValue::String("${DATABASE_URL}".into()),
            )]),
        ),
        (
            "auth".into(),
            ConfigValue::Array(vec![ConfigValue::String(
                "${EMPTY_TOKEN:?must provide auth token}".into(),
            )]),
        ),
    ]);

    let resp = interpolate_env(&config, &env, &[PathSegment::Key("config".into())]);
    assert_eq!(resp.issues.len(), 2);

    assert_eq!(resp.issues[0].key, "DATABASE_URL");
    assert_eq!(
        resp.issues[0].path,
        vec![
            PathSegment::Key("config".into()),
            PathSegment::Key("db".into()),
            PathSegment::Key("url".into()),
        ]
    );

    assert_eq!(resp.issues[1].key, "EMPTY_TOKEN");
    assert_eq!(
        resp.issues[1].path,
        vec![
            PathSegment::Key("config".into()),
            PathSegment::Key("auth".into()),
            PathSegment::Index(0),
        ]
    );
    assert!(resp.issues[1].message.contains("must provide auth token"));
    assert!(!resp.issues[1].message.contains("top-secret-value-123"));
}

#[test]
fn interpolate_env_bytes_postcard_round_trip() {
    let req = InterpolateEnvRequest {
        value: ConfigValue::object(vec![(
            "url".into(),
            ConfigValue::String("https://${HOST:-example.com}/v1".into()),
        )]),
        env: BTreeMap::from([("HOST".into(), "api.cordis.io".into())]),
        base_path: vec![PathSegment::Key("config".into())],
    };

    let req_bytes = postcard::to_allocvec(&req).unwrap();
    let res_bytes = interpolate_env_bytes(&req_bytes).unwrap();
    let resp: InterpolateEnvResponse = postcard::from_bytes(&res_bytes).unwrap();

    assert!(resp.issues.is_empty());
    assert_eq!(
        resp.value.get("url"),
        Some(&ConfigValue::String("https://api.cordis.io/v1".into()))
    );
}

#[test]
fn deeply_nested_fallback_scalar_returns_depth_limit_issue_without_stack_overflow() {
    let depth = 20_000;
    let mut payload = String::from("key: \"");
    for _ in 0..depth {
        payload.push_str("${A:-");
    }
    payload.push('x');
    for _ in 0..depth {
        payload.push('}');
    }
    payload.push('"');

    let parsed = cordis_config_core::parse_yaml(&payload);
    assert!(
        parsed.errors.is_empty(),
        "unexpected YAML parse errors: {:?}",
        parsed.errors
    );

    let env = BTreeMap::from([("SECRET_TOKEN".into(), "do-not-leak-me".into())]);
    let resp = interpolate_env(&parsed.value, &env, &[PathSegment::Key("root".into())]);
    assert!(
        !resp.issues.is_empty(),
        "expected depth-limit interpolation issue"
    );
    assert_eq!(
        resp.issues[0].path,
        vec![
            PathSegment::Key("root".into()),
            PathSegment::Key("key".into())
        ]
    );
    assert!(resp.issues[0].message.contains("depth limit"));
    assert!(!resp.issues[0].message.contains("do-not-leak-me"));
}

#[test]
fn deeply_nested_unclosed_braces_terminate_in_bounded_time_without_panic() {
    let depth = 20_000;
    let mut raw = String::with_capacity(depth * 5);
    for _ in 0..depth {
        raw.push_str("${A:-");
    }

    let config = ConfigValue::object(vec![("unclosed".into(), ConfigValue::String(raw.clone()))]);
    let resp = interpolate_env(&config, &BTreeMap::new(), &[]);
    assert!(resp.issues.is_empty());
    assert_eq!(resp.value.get("unclosed"), Some(&ConfigValue::String(raw)));
}

#[test]
fn deeply_nested_array_returns_depth_limit_issue_without_stack_overflow() {
    let depth = cordis_config_core::MAX_INTERPOLATION_DEPTH + 16;
    let mut value = ConfigValue::String("${HOST}".into());
    for _ in 0..depth {
        value = ConfigValue::Array(vec![value]);
    }

    let resp = interpolate_env(&value, &BTreeMap::new(), &[PathSegment::Key("cfg".into())]);
    assert!(!resp.issues.is_empty());
    assert!(resp.issues[0].message.contains("depth limit"));
    assert_eq!(
        resp.issues[0].path.len(),
        1 + cordis_config_core::MAX_INTERPOLATION_DEPTH
    );
    assert_eq!(resp.issues[0].path[0], PathSegment::Key("cfg".into()));
}
