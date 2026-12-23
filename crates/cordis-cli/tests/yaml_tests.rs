#![cfg(feature = "runtime")]

use cordis_cli::include::{ConfigValue, MAX_EVAL_DEPTH, MAX_EVAL_NODES, dump_yaml, parse_yaml, resolve_core_scalar};

fn obj(entries: impl IntoIterator<Item = (&'static str, ConfigValue)>) -> ConfigValue {
  ConfigValue::object(entries.into_iter().map(|(k, v)| (k.to_owned(), v)).collect::<Vec<_>>())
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
  assert_eq!(doc.value.get("str_val"), Some(&ConfigValue::String("hello: world".into())));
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
  assert_eq!(svc.get("host"), Some(&ConfigValue::String("localhost".into())));
  // First mapping in merge list wins when key appears in multiple merged maps.
  assert_eq!(svc.get("port"), Some(&ConfigValue::Int(8080)));
  assert_eq!(svc.get("tls"), Some(&ConfigValue::Bool(true)));
  assert_eq!(svc.get("name"), Some(&ConfigValue::String("api".into())));
  assert_eq!(doc.value.get("alias_copy").and_then(|v| v.get("port")), Some(&ConfigValue::Int(8080)));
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
  assert_eq!(doc.value.get("expr"), Some(&ConfigValue::JsExpr("1 + 2".into())));
  assert!(matches!(doc.value.get("raw_obj"), Some(ConfigValue::RawValue(_))));
}

#[test]
fn rejects_unresolved_alias_with_location() {
  let doc = parse_yaml("a: *missing\n");
  assert!(!doc.errors.is_empty(), "must fail");
  assert!(doc.errors[0].message.contains("Unresolved alias"), "got: {:?}", doc.errors[0]);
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
  assert!(doc.errors[0].message.contains("depth"), "got: {:?}", doc.errors[0]);
}

#[test]
fn round_trips_yaml_json_and_postcard() {
  let items = vec![obj([
    ("id", ConfigValue::String("p1".into())),
    ("name", ConfigValue::String("demo".into())),
    ("config", obj([("port", ConfigValue::Int(5140)), ("enabled", ConfigValue::Bool(true)), ("note", ConfigValue::String("a: b".into()))])),
  ])];

  let dumped = dump_yaml(&ConfigValue::Array(items.clone())).expect("dump yaml");
  let reparsed = parse_yaml(&dumped);
  assert!(reparsed.errors.is_empty(), "errors: {:?}", reparsed.errors);
  assert_eq!(reparsed.value, ConfigValue::Array(items.clone()));

  let single_yaml = dump_yaml(&items[0]).expect("dump single yaml");
  let single_parsed = parse_yaml(&single_yaml);
  assert!(single_parsed.errors.is_empty(), "errors: {:?}", single_parsed.errors);
  assert_eq!(single_parsed.value, items[0]);

  let bytes = postcard::to_allocvec(&items).expect("postcard encode");
  let decoded: Vec<ConfigValue> = postcard::from_bytes(&bytes).expect("postcard decode");
  assert_eq!(decoded, items);
}

#[test]
fn dump_yaml_rejects_excessive_nesting_depth_and_omits_dead_js_tag() {
  // Deeply nested arrays exceeding MAX_EVAL_DEPTH must return Err instead of overflowing the stack.
  let mut deep_arr = ConfigValue::Int(1);
  for _ in 0..=(MAX_EVAL_DEPTH + 4) {
    deep_arr = ConfigValue::Array(vec![deep_arr]);
  }
  let err = dump_yaml(&deep_arr).expect_err("deep array must exceed dump depth limit");
  assert!(err.message.contains("depth"), "expected depth error, got: {err}");

  // Deeply nested objects exceeding MAX_EVAL_DEPTH must also return Err.
  let mut deep_obj = ConfigValue::String("leaf".into());
  for _ in 0..=(MAX_EVAL_DEPTH + 4) {
    deep_obj = obj([("nested", deep_obj)]);
  }
  let err = dump_yaml(&deep_obj).expect_err("deep object must exceed dump depth limit");
  assert!(err.message.contains("depth"), "expected depth error, got: {err}");

  // Deeply nested RawValue chains must also be rejected cleanly.
  let mut deep_raw = ConfigValue::Bool(true);
  for _ in 0..=(MAX_EVAL_DEPTH + 4) {
    deep_raw = ConfigValue::RawValue(Box::new(deep_raw));
  }
  let err = dump_yaml(&deep_raw).expect_err("deep RawValue must exceed dump depth limit");
  assert!(err.message.contains("depth"), "expected depth error, got: {err}");

  // Dead `!js` tag emission must not appear in serialized YAML output.
  let dumped_js = dump_yaml(&obj([("expr", ConfigValue::JsExpr("1 + 2".into()))])).expect("dump JsExpr as plain scalar");
  assert!(!dumped_js.contains("!js"), "dump_yaml must not emit dead !js tag, got: {dumped_js}");
}

#[test]
fn enforces_exact_depth_boundary_for_parse_and_dump() {
  // Depth MAX_EVAL_DEPTH (64 nested arrays around a scalar) must succeed.
  let mut at_limit_yaml = String::new();
  for _ in 0..MAX_EVAL_DEPTH {
    at_limit_yaml.push('[');
  }
  at_limit_yaml.push('1');
  for _ in 0..MAX_EVAL_DEPTH {
    at_limit_yaml.push(']');
  }
  let ok_doc = parse_yaml(&at_limit_yaml);
  assert!(ok_doc.errors.is_empty(), "depth == MAX_EVAL_DEPTH ({MAX_EVAL_DEPTH}) should succeed, got: {:?}", ok_doc.errors);

  // Depth MAX_EVAL_DEPTH + 1 (65 nested arrays around a scalar) must fail with depth error.
  let over_limit_yaml = format!("[{at_limit_yaml}]");
  let err_doc = parse_yaml(&over_limit_yaml);
  assert!(!err_doc.errors.is_empty(), "depth == MAX_EVAL_DEPTH + 1 must fail");
  assert!(err_doc.errors[0].message.contains("depth"), "expected depth error, got: {:?}", err_doc.errors[0]);

  // Same exact boundary for dump_yaml: MAX_EVAL_DEPTH succeeds, MAX_EVAL_DEPTH + 1 fails.
  let mut at_limit_val = ConfigValue::Int(1);
  for _ in 0..MAX_EVAL_DEPTH {
    at_limit_val = ConfigValue::Array(vec![at_limit_val]);
  }
  assert!(dump_yaml(&at_limit_val).is_ok(), "dump_yaml at depth == MAX_EVAL_DEPTH ({MAX_EVAL_DEPTH}) should succeed");

  let over_limit_val = ConfigValue::Array(vec![at_limit_val]);
  let dump_err = dump_yaml(&over_limit_val).expect_err("dump_yaml at depth == MAX_EVAL_DEPTH + 1 must fail");
  assert!(dump_err.message.contains("depth"), "expected depth error, got: {dump_err}");
}

#[test]
fn rejects_alias_bomb_exceeding_max_eval_nodes() {
  // Classic "billion laughs" YAML alias expansion bomb: each level doubles the node count.
  // 2^15 = 32_768 > MAX_EVAL_NODES (10_000).
  let mut yaml = String::from("l0: &l0 [a, b]\n");
  for i in 1..=15 {
    let prev = i - 1;
    yaml.push_str(&format!("l{i}: &l{i} [*l{prev}, *l{prev}]\n"));
  }
  let doc = parse_yaml(&yaml);
  assert!(!doc.errors.is_empty(), "alias bomb exceeding MAX_EVAL_NODES ({MAX_EVAL_NODES}) must fail");
  assert!(doc.errors.iter().any(|e| e.message.contains("node") || e.message.contains("limit")), "expected node limit error, got: {:?}", doc.errors);
}
