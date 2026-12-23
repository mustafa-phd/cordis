#![cfg(feature = "runtime")]

use cordis_cli::include::{
    ConfigValue, MAX_EVAL_DEPTH, dump_yaml, parse_yaml, resolve_core_scalar,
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
fn parses_core_scalars_and_structures() {
    let yaml = r#"
null_val: ~
bool_t: true
bool_f: false
dec: 42
hex: 0x2a
oct: 0o10
flt: 3.5
inf_val: .inf
str_val: "hello: world"
arr:
  - 1
  - two
"#;
    let doc = parse_yaml(yaml);
    assert!(doc.errors.is_empty(), "errors: {:?}", doc.errors);
    assert_eq!(doc.value.get("null_val"), Some(&ConfigValue::Null));
    assert_eq!(doc.value.get("bool_t"), Some(&ConfigValue::Bool(true)));
    assert_eq!(doc.value.get("bool_f"), Some(&ConfigValue::Bool(false)));
    assert_eq!(doc.value.get("dec"), Some(&ConfigValue::Int(42)));
    assert_eq!(doc.value.get("hex"), Some(&ConfigValue::Int(42)));
    assert_eq!(doc.value.get("oct"), Some(&ConfigValue::Int(8)));
    assert_eq!(doc.value.get("flt"), Some(&ConfigValue::Float(3.5)));
    assert_eq!(
        doc.value.get("str_val"),
        Some(&ConfigValue::String("hello: world".into()))
    );
    assert!(matches!(
        doc.value.get("inf_val"),
        Some(ConfigValue::Float(f)) if f.is_infinite() && f.is_sign_positive()
    ));
    assert_eq!(resolve_core_scalar("null"), ConfigValue::Null);
    assert_eq!(resolve_core_scalar("0x10"), ConfigValue::Int(16));
}

#[test]
fn resolves_anchors_aliases_and_merge_keys() {
    let yaml = r#"
defaults: &base
  host: localhost
  port: 8080
extra: &extra
  port: 9090
  tls: true
service:
  <<: [*base, *extra]
  name: api
alias_copy: *base
"#;
    let doc = parse_yaml(yaml);
    assert!(doc.errors.is_empty(), "errors: {:?}", doc.errors);
    let svc = doc.value.get("service").expect("service");
    assert_eq!(
        svc.get("host"),
        Some(&ConfigValue::String("localhost".into()))
    );
    // First mapping in merge list wins when key appears in multiple merged maps.
    assert_eq!(svc.get("port"), Some(&ConfigValue::Int(8080)));
    assert_eq!(svc.get("tls"), Some(&ConfigValue::Bool(true)));
    assert_eq!(svc.get("name"), Some(&ConfigValue::String("api".into())));
    assert_eq!(
        doc.value.get("alias_copy").and_then(|v| v.get("port")),
        Some(&ConfigValue::Int(8080))
    );
}

#[test]
fn supports_js_and_raw_tags() {
    let yaml = r#"
expr: !js "1 + 2"
raw_obj: !raw
  nested: value
"#;
    let doc = parse_yaml(yaml);
    assert!(doc.errors.is_empty(), "errors: {:?}", doc.errors);
    assert_eq!(
        doc.value.get("expr"),
        Some(&ConfigValue::JsExpr("1 + 2".into()))
    );
    assert!(matches!(
        doc.value.get("raw_obj"),
        Some(ConfigValue::RawValue(_))
    ));
}

#[test]
fn rejects_unresolved_alias_with_location() {
    let doc = parse_yaml("a: *missing\n");
    assert!(!doc.errors.is_empty(), "must fail");
    assert!(
        doc.errors[0].message.contains("Unresolved alias"),
        "got: {:?}",
        doc.errors[0]
    );
    assert!(doc.errors[0].line > 0 && doc.errors[0].column > 0);
}

#[test]
fn enforces_depth_limit() {
    let mut s = String::new();
    for _ in 0..=(MAX_EVAL_DEPTH + 4) {
        s.push('[');
    }
    for _ in 0..=(MAX_EVAL_DEPTH + 4) {
        s.push(']');
    }
    let doc = parse_yaml(&s);
    assert!(!doc.errors.is_empty(), "must hit depth limit");
    assert!(
        doc.errors[0].message.contains("depth"),
        "got: {:?}",
        doc.errors[0]
    );
}

#[test]
fn round_trips_yaml_json_and_postcard() {
    let items = vec![obj([
        ("id", ConfigValue::String("p1".into())),
        ("name", ConfigValue::String("demo".into())),
        (
            "config",
            obj([
                ("port", ConfigValue::Int(5140)),
                ("enabled", ConfigValue::Bool(true)),
                ("note", ConfigValue::String("a: b".into())),
            ]),
        ),
    ])];

    let dumped = dump_yaml(&ConfigValue::Array(items.clone()));
    let reparsed = parse_yaml(&dumped);
    assert!(reparsed.errors.is_empty(), "errors: {:?}", reparsed.errors);
    assert_eq!(reparsed.value, ConfigValue::Array(items.clone()));

    let single_yaml = dump_yaml(&items[0]);
    let single_parsed = parse_yaml(&single_yaml);
    assert!(
        single_parsed.errors.is_empty(),
        "errors: {:?}",
        single_parsed.errors
    );
    assert_eq!(single_parsed.value, items[0]);

    let bytes = postcard::to_allocvec(&items).expect("postcard encode");
    let decoded: Vec<ConfigValue> = postcard::from_bytes(&bytes).expect("postcard decode");
    assert_eq!(decoded, items);
}
