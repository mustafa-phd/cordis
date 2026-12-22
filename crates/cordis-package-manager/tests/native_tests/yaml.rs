use std::fmt::Write as _;

use cordis_package_manager::yaml::*;

#[test]
fn parses_yaml_and_json_documents() {
    let doc = parse_yaml(
        "packageManager: pnpm@10.33.0\nvirtualStoreDirMaxLength: 120\nincluded:\n  optionalDependencies: false\nhoistPattern:\n  - '*'\n",
    )
    .unwrap();
    assert_eq!(
        doc.get("packageManager").and_then(YamlValue::as_str),
        Some("pnpm@10.33.0")
    );
    assert_eq!(
        doc.get("virtualStoreDirMaxLength")
            .and_then(YamlValue::as_usize),
        Some(120)
    );
    assert_eq!(
        doc.get("included")
            .and_then(|v| v.get("optionalDependencies"))
            .and_then(YamlValue::as_bool),
        Some(false)
    );

    let json =
        parse_yaml(r#"{"packageManager":"pnpm@11.0.0","virtualStoreDirMaxLength":120}"#).unwrap();
    assert_eq!(
        json.get("packageManager").and_then(YamlValue::as_str),
        Some("pnpm@11.0.0")
    );
}

#[test]
fn rejects_yaml_alias_bomb() {
    let mut bomb = String::from("a: &a [\"x\", \"x\"]\n");
    for i in 1..18u8 {
        let prev = (b'a' + i - 1) as char;
        let curr = (b'a' + i) as char;
        bomb.push_str(&format!("{curr}: &{curr} [*{prev}, *{prev}]\n"));
    }
    let err = parse_yaml(&bomb).unwrap_err();
    assert!(err.0.contains("maximum node limit"), "got: {}", err.0);
}

#[test]
fn rejects_excessive_nesting_depth() {
    let depth = MAX_YAML_DEPTH + 1;
    let mut deep_seq = String::with_capacity(depth * 2 + 1);
    for _ in 0..depth {
        deep_seq.push('[');
    }
    deep_seq.push('1');
    for _ in 0..depth {
        deep_seq.push(']');
    }
    let err = parse_yaml(&deep_seq).unwrap_err();
    assert!(err.0.contains("maximum nesting depth"), "got: {}", err.0);

    let mut deep_map = String::new();
    for _ in 0..depth {
        deep_map.push_str("{a: ");
    }
    deep_map.push('1');
    for _ in 0..depth {
        deep_map.push('}');
    }
    let err = parse_yaml(&deep_map).unwrap_err();
    assert!(err.0.contains("maximum nesting depth"), "got: {}", err.0);
}

#[test]
fn parses_legitimate_small_aliases_and_anchored_maps() {
    let doc = parse_yaml(
        "defaults: &defs\n  registry: https://registry.npmjs.org\n  integrity: sha512-abc\npkgA:\n  meta: *defs\n  version: 1.0.0\npkgB:\n  meta: *defs\n  version: 2.0.0\n",
    )
    .unwrap();

    let meta_a = doc.get("pkgA").and_then(|v| v.get("meta")).unwrap();
    let meta_b = doc.get("pkgB").and_then(|v| v.get("meta")).unwrap();
    assert_eq!(meta_a, meta_b);
    assert_eq!(
        meta_a.get("registry").and_then(YamlValue::as_str),
        Some("https://registry.npmjs.org")
    );
    assert_eq!(
        meta_b.get("integrity").and_then(YamlValue::as_str),
        Some("sha512-abc")
    );
    let keys: Vec<&str> = meta_b
        .as_map()
        .unwrap()
        .iter()
        .map(|(k, _)| k.as_str())
        .collect();
    assert_eq!(keys, vec!["registry", "integrity"]);
}

#[test]
fn preserves_duplicate_key_overwrite_order_and_serialization() {
    let doc = parse_yaml("first: 1\nsecond: 2\nthird: 3\nfirst: 10\n").unwrap();
    let entries = doc.as_map().unwrap();
    let keys: Vec<&str> = entries.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(keys, vec!["first", "second", "third"]);
    assert_eq!(doc.get("first").and_then(YamlValue::as_usize), Some(10));
    assert_eq!(doc.get("second").and_then(YamlValue::as_usize), Some(2));
    assert_eq!(doc.get("third").and_then(YamlValue::as_usize), Some(3));
    assert_eq!(doc.to_json_string(), r#"{"first":10,"second":2,"third":3}"#);

    // Anchored map with duplicate key overwrite preserves accurate node count and order.
    let anchored = parse_yaml("base: &b\n  k: [1, 2, 3, 4]\n  k: 99\ncopy: *b\n").unwrap();
    assert_eq!(
        anchored
            .get("copy")
            .and_then(|v| v.get("k"))
            .and_then(YamlValue::as_usize),
        Some(99)
    );
}

#[test]
fn parses_and_looks_up_large_map_efficiently() {
    const COUNT: usize = 5_000;
    let mut yaml = String::with_capacity(COUNT * 32);
    for i in 0..COUNT {
        let _ = writeln!(yaml, "pkg-{i:05}: {i}");
    }
    let doc = parse_yaml(&yaml).unwrap();
    assert_eq!(doc.as_map().unwrap().len(), COUNT);
    for i in 0..COUNT {
        let key = format!("pkg-{i:05}");
        assert_eq!(doc.get(&key).and_then(YamlValue::as_usize), Some(i));
    }
    assert!(doc.get("missing-pkg").is_none());
}
