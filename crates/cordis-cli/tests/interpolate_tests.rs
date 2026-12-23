#![cfg(feature = "runtime")]

use std::collections::{BTreeMap, HashMap};

use cordis_cli::include::{
    ConfigValue, MAX_INTERPOLATION_DEPTH, PathSegment, interpolate_env, interpolate_env_with,
};

fn obj(entries: impl IntoIterator<Item = (&'static str, ConfigValue)>) -> ConfigValue {
    ConfigValue::object(
        entries
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect::<Vec<_>>(),
    )
}

#[test]
fn interpolates_vars_defaults_nested_and_escapes() {
    let mut env = BTreeMap::new();
    env.insert("HOST".into(), "127.0.0.1".into());
    env.insert("EMPTY".into(), String::new());
    env.insert("FALLBACK".into(), "backup".into());

    let val = obj([
        (
            "url",
            ConfigValue::String("http://${HOST}:${PORT:-8080}".into()),
        ),
        (
            "nested",
            ConfigValue::String("${EMPTY:-${FALLBACK:-x}}".into()),
        ),
        ("escaped", ConfigValue::String("literal $${HOST}".into())),
        ("plain", ConfigValue::Int(7)),
    ]);

    let res = interpolate_env(&val, &env, &[]);
    assert!(res.issues.is_empty(), "issues: {:?}", res.issues);
    assert_eq!(
        res.value.get("url"),
        Some(&ConfigValue::String("http://127.0.0.1:8080".into()))
    );
    assert_eq!(
        res.value.get("nested"),
        Some(&ConfigValue::String("backup".into()))
    );
    assert_eq!(
        res.value.get("escaped"),
        Some(&ConfigValue::String("literal ${HOST}".into()))
    );
    assert_eq!(res.value.get("plain"), Some(&ConfigValue::Int(7)));
}

#[test]
fn reports_missing_and_required_vars_without_leaking_values() {
    let mut env = HashMap::new();
    env.insert("OTHER_SECRET".into(), "super-secret-value-123".into());
    env.insert("REQ_EMPTY".into(), String::new());

    let val = obj([
        ("a", ConfigValue::String("${MISSING_VAR}".into())),
        (
            "b",
            ConfigValue::String("${REQ_EMPTY:?must set token}".into()),
        ),
        ("c", ConfigValue::String("${REQ_NO_MSG:?}".into())),
    ]);

    let res = interpolate_env_with(&val, &env, &[PathSegment::Key("root".into())]);
    assert_eq!(res.issues.len(), 3);
    assert_eq!(res.issues[0].key, "MISSING_VAR");
    assert_eq!(
        res.issues[0].path,
        vec![
            PathSegment::Key("root".into()),
            PathSegment::Key("a".into())
        ]
    );
    assert_eq!(res.issues[1].key, "REQ_EMPTY");
    assert!(res.issues[1].message.contains("must set token"));
    assert_eq!(res.issues[2].key, "REQ_NO_MSG");
    for issue in &res.issues {
        assert!(!issue.message.contains("super-secret-value-123"));
    }
}

#[test]
fn enforces_interpolation_depth_limit() {
    let env = BTreeMap::new();
    let mut expr = String::from("ok");
    for _ in 0..=(MAX_INTERPOLATION_DEPTH + 2) {
        expr = format!("${{A:-{expr}}}");
    }
    let res = interpolate_env(&ConfigValue::String(expr), &env, &[]);
    assert!(
        res.issues.iter().any(|i| i.message.contains("depth limit")),
        "expected depth limit issue, got: {:?}",
        res.issues
    );
}
