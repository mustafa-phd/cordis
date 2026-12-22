use std::collections::BTreeMap;

use cordis_include::interpolate_env;
use cordis_spec::{ConfigValue, PathSegment};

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

    let parsed = cordis_include::parse_yaml(&payload);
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
    let depth = cordis_include::MAX_INTERPOLATION_DEPTH + 16;
    let mut value = ConfigValue::String("${HOST}".into());
    for _ in 0..depth {
        value = ConfigValue::Array(vec![value]);
    }

    let resp = interpolate_env(&value, &BTreeMap::new(), &[PathSegment::Key("cfg".into())]);
    assert!(!resp.issues.is_empty());
    assert!(resp.issues[0].message.contains("depth limit"));
    assert_eq!(
        resp.issues[0].path.len(),
        1 + cordis_include::MAX_INTERPOLATION_DEPTH
    );
    assert_eq!(resp.issues[0].path[0], PathSegment::Key("cfg".into()));
}

#[test]
fn interpolate_env_map_matches_btree_interpolation_semantics() {
    let btree_env: BTreeMap<String, String> = BTreeMap::from([
        ("HOST".into(), "api.internal".into()),
        ("PORT".into(), "8443".into()),
        ("EMPTY".into(), String::new()),
        ("TOP_SECRET".into(), "super-secret-value-999".into()),
    ]);
    let hash_env: std::collections::HashMap<String, String> = btree_env
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    let config = ConfigValue::object(vec![
        ("plain".into(), ConfigValue::String("no-dollar-here".into())),
        (
            "url".into(),
            ConfigValue::String("https://${HOST}:${PORT:-443}/v1".into()),
        ),
        (
            "fallback".into(),
            ConfigValue::String("${EMPTY:-default-port}".into()),
        ),
        (
            "escaped".into(),
            ConfigValue::String("$${LITERAL_VAR}".into()),
        ),
        (
            "raw".into(),
            ConfigValue::RawValue(Box::new(ConfigValue::String("${MISSING_RAW}".into()))),
        ),
        ("expr".into(), ConfigValue::JsExpr("${MISSING_JS}".into())),
        (
            "missing_req".into(),
            ConfigValue::String("${REQ_TOKEN:?token is required}".into()),
        ),
    ]);

    let base_path = [PathSegment::Key("root".into())];
    let btree_resp = interpolate_env(&config, &btree_env, &base_path);
    let hash_resp = cordis_include::interpolate_env_map(&config, &hash_env, &base_path);

    assert_eq!(hash_resp, btree_resp);
    assert_eq!(
        hash_resp.value.get("plain"),
        Some(&ConfigValue::String("no-dollar-here".into()))
    );
    assert_eq!(
        hash_resp.value.get("url"),
        Some(&ConfigValue::String("https://api.internal:8443/v1".into()))
    );
    assert_eq!(
        hash_resp.value.get("fallback"),
        Some(&ConfigValue::String("default-port".into()))
    );
    assert_eq!(
        hash_resp.value.get("escaped"),
        Some(&ConfigValue::String("${LITERAL_VAR}".into()))
    );
    assert_eq!(
        hash_resp.value.get("raw"),
        Some(&ConfigValue::RawValue(Box::new(ConfigValue::String(
            "${MISSING_RAW}".into()
        ))))
    );
    assert_eq!(
        hash_resp.value.get("expr"),
        Some(&ConfigValue::JsExpr("${MISSING_JS}".into()))
    );
    assert_eq!(hash_resp.issues.len(), 1);
    assert_eq!(hash_resp.issues[0].key, "REQ_TOKEN");
    assert!(
        !hash_resp.issues[0]
            .message
            .contains("super-secret-value-999")
    );
}
