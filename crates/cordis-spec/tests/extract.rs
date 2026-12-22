use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};

use cordis_spec::{ConfigExtractError, ConfigObject, ConfigValue, PathSegment};
use serde::Deserialize;

fn obj(entries: Vec<(&str, ConfigValue)>) -> ConfigObject {
    ConfigObject::from_entries(
        entries
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect(),
    )
}

fn obj_val(entries: Vec<(&str, ConfigValue)>) -> ConfigValue {
    ConfigValue::Object(obj(entries))
}

fn default_timeout() -> u32 {
    30
}

fn default_retries() -> u8 {
    3
}

#[derive(Debug, PartialEq, Deserialize)]
struct RetryConfig {
    #[serde(default = "default_retries")]
    max_attempts: u8,
    backoff_factor: f64,
}

#[derive(Debug, PartialEq, Deserialize)]
struct ServerConfig {
    host: String,
    port: u16,
    #[serde(default = "default_timeout")]
    timeout_secs: u32,
    tls: Option<bool>,
    #[serde(default)]
    tags: Vec<String>,
    retry: RetryConfig,
}

#[test]
fn extracts_nested_structs_options_defaults_and_ignores_unknown_fields() {
    let config = obj_val(vec![
        ("host", ConfigValue::String("127.0.0.1".into())),
        ("port", ConfigValue::Int(8080)),
        ("tls", ConfigValue::Null),
        (
            "retry",
            obj_val(vec![("backoff_factor", ConfigValue::Int(2))]),
        ),
        // Unknown fields including JsExpr and Opaque must be skipped cleanly
        // when the target struct does not deny unknown fields.
        ("extra_expr", ConfigValue::JsExpr("() => 1".into())),
        ("extra_opaque", ConfigValue::Opaque(99)),
    ]);

    let extracted: ServerConfig = config.extract().expect("server config should extract");
    assert_eq!(
        extracted,
        ServerConfig {
            host: "127.0.0.1".into(),
            port: 8080,
            timeout_secs: 30,
            tls: None,
            tags: Vec::new(),
            retry: RetryConfig {
                max_attempts: 3,
                backoff_factor: 2.0,
            },
        }
    );

    // Also extract directly from &ConfigObject.
    let raw_obj = config.as_object_ref().expect("config is object");
    let from_obj: ServerConfig = raw_obj.extract().expect("ConfigObject::extract works");
    assert_eq!(from_obj, extracted);
}

#[test]
fn extracts_some_option_and_explicit_fields() {
    let config = obj_val(vec![
        ("host", ConfigValue::String("0.0.0.0".into())),
        ("port", ConfigValue::Int(443)),
        ("timeout_secs", ConfigValue::Int(120)),
        ("tls", ConfigValue::Bool(true)),
        (
            "tags",
            ConfigValue::Array(vec![
                ConfigValue::String("edge".into()),
                ConfigValue::String("prod".into()),
            ]),
        ),
        (
            "retry",
            obj_val(vec![
                ("max_attempts", ConfigValue::Int(5)),
                ("backoff_factor", ConfigValue::Float(1.5)),
            ]),
        ),
    ]);

    let extracted: ServerConfig = config.extract().expect("explicit fields should extract");
    assert_eq!(extracted.tls, Some(true));
    assert_eq!(extracted.timeout_secs, 120);
    assert_eq!(extracted.tags, vec!["edge", "prod"]);
    assert_eq!(extracted.retry.max_attempts, 5);
    assert_eq!(extracted.retry.backoff_factor, 1.5);
}

#[derive(Debug, PartialEq, Deserialize)]
struct BorrowedView<'a> {
    name: &'a str,
    #[serde(borrow)]
    label: Cow<'a, str>,
    items: Vec<&'a str>,
}

#[test]
fn zero_copy_borrows_str_from_config_value_and_config_object() {
    let config = obj_val(vec![
        ("name", ConfigValue::String("cordis".into())),
        ("label", ConfigValue::String("runtime".into())),
        (
            "items",
            ConfigValue::Array(vec![
                ConfigValue::String("alpha".into()),
                ConfigValue::String("beta".into()),
            ]),
        ),
    ]);

    let view = BorrowedView::deserialize(&config).expect("zero-copy deserialize from &ConfigValue");
    assert_eq!(view.name, "cordis");
    assert!(matches!(view.label, Cow::Borrowed("runtime")));
    assert_eq!(view.items, vec!["alpha", "beta"]);

    // Verify pointers point directly into the ConfigValue's backing String buffers.
    let name_src = config.get("name").and_then(ConfigValue::as_str).unwrap();
    assert!(std::ptr::eq(view.name, name_src));
    if let Cow::Borrowed(borrowed_label) = view.label {
        let label_src = config.get("label").and_then(ConfigValue::as_str).unwrap();
        assert!(std::ptr::eq(borrowed_label, label_src));
    } else {
        panic!("expected Cow::Borrowed");
    }

    // Also verify zero-copy borrowing directly from &ConfigObject.
    let obj_ref = config.as_object_ref().unwrap();
    let obj_view =
        BorrowedView::deserialize(obj_ref).expect("zero-copy deserialize from &ConfigObject");
    assert!(std::ptr::eq(obj_view.name, name_src));
}

#[derive(Debug, PartialEq, Deserialize)]
enum Action {
    Ping,
    Delay(u32),
    Range(i32, i32),
    Connect { host: String, port: u16 },
}

#[test]
fn extracts_externally_tagged_enum_variants() {
    // Unit variant from String
    let ping: Action = ConfigValue::String("Ping".into())
        .extract()
        .expect("unit variant from string");
    assert_eq!(ping, Action::Ping);

    // Unit variant from { "Ping": null }
    let ping_obj: Action = obj_val(vec![("Ping", ConfigValue::Null)])
        .extract()
        .expect("unit variant from null map entry");
    assert_eq!(ping_obj, Action::Ping);

    // Newtype variant
    let delay: Action = obj_val(vec![("Delay", ConfigValue::Int(250))])
        .extract()
        .expect("newtype variant");
    assert_eq!(delay, Action::Delay(250));

    // Tuple variant
    let range: Action = obj_val(vec![(
        "Range",
        ConfigValue::Array(vec![ConfigValue::Int(-10), ConfigValue::Int(42)]),
    )])
    .extract()
    .expect("tuple variant");
    assert_eq!(range, Action::Range(-10, 42));

    // Struct variant (also works directly from ConfigObject)
    let connect_obj = obj(vec![(
        "Connect",
        obj_val(vec![
            ("host", ConfigValue::String("example.com".into())),
            ("port", ConfigValue::Int(8443)),
        ]),
    )]);
    let connect: Action = connect_obj.extract().expect("struct variant");
    assert_eq!(
        connect,
        Action::Connect {
            host: "example.com".into(),
            port: 8443,
        }
    );

    // Multi-key object is rejected for externally tagged enum.
    let bad = obj_val(vec![
        ("Delay", ConfigValue::Int(1)),
        ("Ping", ConfigValue::Null),
    ]);
    let err = bad.extract::<Action>().unwrap_err();
    assert!(err.message().contains("single-key object"));

    // Error inside struct variant carries variant key and field path.
    let bad_port = obj_val(vec![(
        "Connect",
        obj_val(vec![
            ("host", ConfigValue::String("example.com".into())),
            ("port", ConfigValue::Int(-1)),
        ]),
    )]);
    let err = bad_port.extract::<Action>().unwrap_err();
    assert_eq!(err.format_path(), "$.Connect.port");
    assert!(err.message().contains("out of range for u16"));
}

#[derive(Debug, PartialEq, Deserialize)]
#[serde(tag = "kind")]
enum TaggedEvent {
    Start { workers: u8 },
    Stop,
}

#[derive(Debug, PartialEq, Deserialize)]
#[serde(untagged)]
enum StringOrInt {
    Int(i64),
    Str(String),
}

#[test]
fn extracts_internally_tagged_and_untagged_enums() {
    let start_val = obj_val(vec![
        ("kind", ConfigValue::String("Start".into())),
        ("workers", ConfigValue::Int(4)),
    ]);
    assert_eq!(
        start_val.extract::<TaggedEvent>().unwrap(),
        TaggedEvent::Start { workers: 4 }
    );

    let stop_val = obj_val(vec![("kind", ConfigValue::String("Stop".into()))]);
    assert_eq!(
        stop_val.extract::<TaggedEvent>().unwrap(),
        TaggedEvent::Stop
    );

    assert_eq!(
        ConfigValue::Int(42).extract::<StringOrInt>().unwrap(),
        StringOrInt::Int(42)
    );
    assert_eq!(
        ConfigValue::String("hello".into())
            .extract::<StringOrInt>()
            .unwrap(),
        StringOrInt::Str("hello".into())
    );
}

#[test]
fn checked_numeric_conversions_reject_overflow_negative_unsigned_and_non_finite_floats() {
    // Valid boundary integers
    assert_eq!(
        ConfigValue::Int(i8::MIN as i64).extract::<i8>().unwrap(),
        i8::MIN
    );
    assert_eq!(
        ConfigValue::Int(i8::MAX as i64).extract::<i8>().unwrap(),
        i8::MAX
    );
    assert_eq!(
        ConfigValue::Int(i16::MIN as i64).extract::<i16>().unwrap(),
        i16::MIN
    );
    assert_eq!(
        ConfigValue::Int(i32::MAX as i64).extract::<i32>().unwrap(),
        i32::MAX
    );
    assert_eq!(
        ConfigValue::Int(i64::MIN).extract::<i64>().unwrap(),
        i64::MIN
    );
    assert_eq!(
        ConfigValue::Int(i64::MAX).extract::<i128>().unwrap(),
        i64::MAX as i128
    );
    assert_eq!(ConfigValue::Int(0).extract::<u8>().unwrap(), 0);
    assert_eq!(
        ConfigValue::Int(u8::MAX as i64).extract::<u8>().unwrap(),
        u8::MAX
    );
    assert_eq!(
        ConfigValue::Int(u16::MAX as i64).extract::<u16>().unwrap(),
        u16::MAX
    );
    assert_eq!(
        ConfigValue::Int(u32::MAX as i64).extract::<u32>().unwrap(),
        u32::MAX
    );
    assert_eq!(
        ConfigValue::Int(i64::MAX).extract::<u64>().unwrap(),
        i64::MAX as u64
    );
    assert_eq!(
        ConfigValue::Int(i64::MAX).extract::<u128>().unwrap(),
        i64::MAX as u128
    );

    // Out-of-range signed integers
    let err = ConfigValue::Int(128).extract::<i8>().unwrap_err();
    assert!(err.message().contains("out of range for i8"));
    let err = ConfigValue::Int(-32769).extract::<i16>().unwrap_err();
    assert!(err.message().contains("out of range for i16"));
    let err = ConfigValue::Int(i64::from(i32::MAX) + 1)
        .extract::<i32>()
        .unwrap_err();
    assert!(err.message().contains("out of range for i32"));

    // Negative integers into unsigned types
    for result in [
        ConfigValue::Int(-1).extract::<u8>().map(|_| ()),
        ConfigValue::Int(-1).extract::<u16>().map(|_| ()),
        ConfigValue::Int(-1).extract::<u32>().map(|_| ()),
        ConfigValue::Int(-1).extract::<u64>().map(|_| ()),
        ConfigValue::Int(-1).extract::<u128>().map(|_| ()),
    ] {
        let err = result.unwrap_err();
        assert!(err.message().contains("out of range"));
    }

    // Overflow into narrower unsigned types
    let err = ConfigValue::Int(256).extract::<u8>().unwrap_err();
    assert!(err.message().contains("out of range for u8"));
    let err = ConfigValue::Int(65536).extract::<u16>().unwrap_err();
    assert!(err.message().contains("out of range for u16"));

    // Floats rejected for integer targets (both finite and non-finite)
    assert!(ConfigValue::Float(1.5).extract::<i32>().is_err());
    assert!(ConfigValue::Float(2.0).extract::<u64>().is_err());
    let err = ConfigValue::Float(f64::NAN).extract::<i64>().unwrap_err();
    assert!(err.message().contains("non-finite float"));

    // Int to float widening
    assert_eq!(ConfigValue::Int(-42).extract::<f64>().unwrap(), -42.0);
    assert_eq!(ConfigValue::Int(1024).extract::<f32>().unwrap(), 1024.0_f32);

    // Non-finite floats rejected for f64 and f32
    for non_finite in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let err64 = ConfigValue::Float(non_finite).extract::<f64>().unwrap_err();
        assert!(err64.message().contains("non-finite float"));
        let err32 = ConfigValue::Float(non_finite).extract::<f32>().unwrap_err();
        assert!(err32.message().contains("non-finite float"));
    }

    // Finite f64 that overflows f32 to infinity is rejected
    let err = ConfigValue::Float(1e300).extract::<f32>().unwrap_err();
    assert!(err.message().contains("out of range for f32"));
}

#[test]
fn unwraps_single_and_nested_raw_values() {
    let wrapped = ConfigValue::RawValue(Box::new(ConfigValue::RawValue(Box::new(obj_val(vec![
        (
            "host",
            ConfigValue::RawValue(Box::new(ConfigValue::String("localhost".into()))),
        ),
        (
            "port",
            ConfigValue::RawValue(Box::new(ConfigValue::Int(9000))),
        ),
        (
            "retry",
            ConfigValue::RawValue(Box::new(obj_val(vec![(
                "backoff_factor",
                ConfigValue::RawValue(Box::new(ConfigValue::Float(2.5))),
            )]))),
        ),
    ])))));

    let cfg: ServerConfig = wrapped.extract().expect("RawValue should unwrap");
    assert_eq!(cfg.host, "localhost");
    assert_eq!(cfg.port, 9000);
    assert_eq!(cfg.retry.backoff_factor, 2.5);

    // extract_key also unwraps outer RawValue.
    let port: u16 = wrapped
        .extract_key("port")
        .expect("extract_key through RawValue");
    assert_eq!(port, 9000);
}

#[test]
fn rejects_js_expr_and_opaque_everywhere_they_are_deserialized() {
    let js = ConfigValue::JsExpr("Date.now()".into());
    let opaque = ConfigValue::Opaque(12345);

    // At root
    let err = js.extract::<String>().unwrap_err();
    assert!(err.message().contains("js_expr"));
    let err = opaque.extract::<u64>().unwrap_err();
    assert!(err.message().contains("opaque"));

    // Inside Option<T> (must NOT silently become None)
    assert!(js.extract::<Option<String>>().is_err());
    assert!(opaque.extract::<Option<u64>>().is_err());

    // Inside RawValue
    let wrapped_js = ConfigValue::RawValue(Box::new(js.clone()));
    assert!(
        wrapped_js
            .extract::<String>()
            .unwrap_err()
            .message()
            .contains("js_expr")
    );

    // Nested inside object and array with path diagnostics
    #[derive(Debug, PartialEq, Deserialize)]
    struct Nested {
        handlers: Vec<String>,
    }

    let ok_doc = obj_val(vec![(
        "handlers",
        ConfigValue::Array(vec![ConfigValue::String("ok".into())]),
    )]);
    assert_eq!(
        ok_doc.extract::<Nested>().unwrap().handlers,
        vec!["ok".to_owned()]
    );

    let doc = obj_val(vec![(
        "handlers",
        ConfigValue::Array(vec![ConfigValue::String("ok".into()), opaque]),
    )]);
    let err = doc.extract::<Nested>().unwrap_err();
    assert_eq!(
        err.path(),
        &[PathSegment::Key("handlers".into()), PathSegment::Index(1)]
    );
    assert_eq!(err.format_path(), "$.handlers[1]");
    assert!(err.message().contains("opaque"));
    assert!(err.to_string().starts_with("$.handlers[1]: "));
}

#[test]
fn extract_key_supports_indexed_and_unindexed_objects_and_reports_paths() {
    // Build a ConfigObject with > 8 entries so the internal HashMap index is active.
    let mut big = ConfigObject::new();
    for i in 0..12 {
        big.insert(format!("field_{i}"), ConfigValue::Int(i as i64));
    }
    big.insert(
        "server",
        obj_val(vec![(
            "ports",
            ConfigValue::Array(vec![ConfigValue::Int(80), ConfigValue::Int(70000)]),
        )]),
    );

    assert_eq!(big.extract_key::<i64>("field_0").unwrap(), 0);
    assert_eq!(big.extract_key::<i64>("field_11").unwrap(), 11);

    // Missing key error carries path $.absent
    let missing = big.extract_key::<String>("absent").unwrap_err();
    assert_eq!(missing.path(), &[PathSegment::Key("absent".into())]);
    assert_eq!(missing.format_path(), "$.absent");
    assert!(missing.message().contains("missing required key"));

    // Nested error through extract_key preserves full path $.server.ports[1]
    #[derive(Debug, PartialEq, Deserialize)]
    struct Ports {
        ports: Vec<u16>,
    }

    let ok_ports = obj_val(vec![(
        "ports",
        ConfigValue::Array(vec![ConfigValue::Int(80), ConfigValue::Int(443)]),
    )]);
    assert_eq!(ok_ports.extract::<Ports>().unwrap().ports, vec![80, 443]);

    let nested_err = big.extract_key::<Ports>("server").unwrap_err();
    assert_eq!(
        nested_err.path(),
        &[
            PathSegment::Key("server".into()),
            PathSegment::Key("ports".into()),
            PathSegment::Index(1),
        ]
    );
    assert_eq!(nested_err.format_path(), "$.server.ports[1]");
    assert!(nested_err.message().contains("out of range for u16"));

    // ConfigValue::extract_key on non-object returns descriptive error
    let non_obj_err = ConfigValue::Int(5).extract_key::<i64>("k").unwrap_err();
    assert_eq!(non_obj_err.format_path(), "$");
    assert!(non_obj_err.message().contains("non-object"));
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
enum Env {
    Dev,
    Prod,
}

#[derive(Debug, PartialEq, Deserialize)]
struct UnitMarker;

#[derive(Debug, PartialEq, Deserialize)]
struct PortNewtype(u16);

#[derive(Debug, PartialEq, Deserialize)]
struct PairTuple(String, i32);

#[test]
fn extracts_unit_newtype_tuple_char_and_maps() {
    assert_eq!(ConfigValue::Null.extract::<()>().unwrap(), ());
    assert_eq!(
        ConfigValue::Null.extract::<UnitMarker>().unwrap(),
        UnitMarker
    );
    assert_eq!(
        ConfigValue::Int(8080).extract::<PortNewtype>().unwrap(),
        PortNewtype(8080)
    );
    assert_eq!(
        ConfigValue::Array(vec![ConfigValue::String("x".into()), ConfigValue::Int(-7)])
            .extract::<PairTuple>()
            .unwrap(),
        PairTuple("x".into(), -7)
    );
    assert_eq!(
        ConfigValue::String("λ".into()).extract::<char>().unwrap(),
        'λ'
    );
    assert!(ConfigValue::String("".into()).extract::<char>().is_err());
    assert!(ConfigValue::String("ab".into()).extract::<char>().is_err());

    // HashMap<String, i32> and BTreeMap<UnitEnum, String>
    let map_val = obj_val(vec![("a", ConfigValue::Int(1)), ("b", ConfigValue::Int(2))]);
    let map: HashMap<String, i32> = map_val.extract().unwrap();
    assert_eq!(map.get("a"), Some(&1));
    assert_eq!(map.get("b"), Some(&2));

    let enum_map_val = obj_val(vec![
        ("Dev", ConfigValue::String("http://localhost".into())),
        ("Prod", ConfigValue::String("https://cordis.dev".into())),
    ]);
    let enum_map: BTreeMap<Env, String> = enum_map_val.extract().unwrap();
    assert_eq!(
        enum_map.get(&Env::Dev).map(String::as_str),
        Some("http://localhost")
    );
    assert_eq!(
        enum_map.get(&Env::Prod).map(String::as_str),
        Some("https://cordis.dev")
    );
}

#[test]
fn formats_special_keys_in_error_paths_and_implements_std_error() {
    #[derive(Debug, PartialEq, Deserialize)]
    struct Special {
        #[serde(rename = "my.special key")]
        value: u8,
    }

    let ok_val = obj_val(vec![("my.special key", ConfigValue::Int(7))]);
    assert_eq!(ok_val.extract::<Special>().unwrap().value, 7);

    let val = obj_val(vec![("my.special key", ConfigValue::Int(999))]);
    let err: ConfigExtractError = val.extract::<Special>().unwrap_err();
    assert_eq!(err.format_path(), "$[\"my.special key\"]");

    // Verify std::error::Error trait object compatibility.
    let dyn_err: &dyn std::error::Error = &err;
    assert!(dyn_err.to_string().contains("$[\"my.special key\"]"));
}
