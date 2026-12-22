use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use cordis_include::host::{
    ComponentMap, decl_validation_key, lower_config_value_to_entries,
    prevalidate_wasm_actions_async, validate_wasm_actions_sync,
};
use cordis_include::plan::group::GroupAction;
use cordis_package_wasm::WasmConfigValue;
use cordis_spec::value::{ConfigValue, GROUP_NAME};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn make_temp_dir(prefix: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-wasm-val-{prefix}-{}-{id}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test]
async fn prevalidate_async_hands_off_single_pass_batch_without_sync_revalidation() {
    let dir = make_temp_dir("handoff");
    let plugin_a = dir.join("a.wasm");
    let plugin_b = dir.join("nested").join("b.wasm");
    std::fs::create_dir_all(plugin_b.parent().unwrap()).unwrap();
    std::fs::write(&plugin_a, b"\0asm\x01\0\0\0").unwrap();
    std::fs::write(&plugin_b, b"\0asm\x01\0\0\0").unwrap();
    let canonical_a = std::fs::canonicalize(&plugin_a).unwrap();
    let canonical_b = std::fs::canonicalize(&plugin_b).unwrap();

    let decl_a = ConfigValue::object(vec![
        ("id".to_owned(), ConfigValue::String("a".to_owned())),
        (
            "name".to_owned(),
            ConfigValue::String("./a.wasm".to_owned()),
        ),
    ]);
    let decl_b = ConfigValue::object(vec![
        ("id".to_owned(), ConfigValue::String("b".to_owned())),
        (
            "name".to_owned(),
            ConfigValue::String("./nested/b.wasm".to_owned()),
        ),
    ]);
    let decl_disabled = ConfigValue::object(vec![
        ("id".to_owned(), ConfigValue::String("disabled".to_owned())),
        (
            "name".to_owned(),
            ConfigValue::String("../outside/never.wasm".to_owned()),
        ),
        ("disabled".to_owned(), ConfigValue::Bool(true)),
    ]);
    let group_decl = ConfigValue::object(vec![
        ("id".to_owned(), ConfigValue::String("grp".to_owned())),
        (
            "name".to_owned(),
            ConfigValue::String(GROUP_NAME.to_owned()),
        ),
        (
            "config".to_owned(),
            ConfigValue::Array(vec![decl_b.clone(), decl_disabled]),
        ),
    ]);

    let actions = vec![
        GroupAction::Create {
            id: "a".to_owned(),
            config: decl_a.clone(),
        },
        GroupAction::Create {
            id: "grp".to_owned(),
            config: group_decl,
        },
    ];

    let components = ComponentMap::new();
    let batch = prevalidate_wasm_actions_async(&actions, Some(&dir), None, &components)
        .await
        .expect("off-lock async pre-validation must succeed");

    let entry_a = batch
        .get(&decl_validation_key(&decl_a))
        .expect("top-level plugin must be in batch");
    assert_eq!(entry_a.path, canonical_a);
    let entry_b = batch
        .get(&decl_validation_key(&decl_b))
        .expect("nested group plugin must be in batch");
    assert_eq!(entry_b.path, canonical_b);

    // Remove the directory completely: sync validation with the pre-validated batch must
    // succeed with ZERO filesystem syscalls because every entry hits the batch in O(1).
    std::fs::remove_dir_all(&dir).unwrap();
    let reused = validate_wasm_actions_sync(&actions, Some(&dir), None, &components, Some(batch))
        .expect("sync handoff must reuse pre-validated batch with zero syscalls");
    assert_eq!(
        reused.get(&decl_validation_key(&decl_a)).unwrap().path,
        canonical_a
    );
    assert_eq!(
        reused.get(&decl_validation_key(&decl_b)).unwrap().path,
        canonical_b
    );

    // Without a pre-validated batch, sync fallback must fail closed on the missing directory.
    let err = validate_wasm_actions_sync(&actions, Some(&dir), None, &components, None)
        .err()
        .expect("direct sync fallback without batch must fail closed when base_dir is missing");
    assert_eq!(err.code, "WASM_PATH_OUTSIDE_BASE_DIR");
}

#[test]
fn lowers_nested_config_value_variants_to_typed_entries() {
    let inner_obj = cordis_spec::ConfigObject::from_entries(vec![
        ("flag".to_owned(), ConfigValue::Bool(true)),
        ("ratio".to_owned(), ConfigValue::Float(1.5)),
        ("empty".to_owned(), ConfigValue::Null),
        (
            "raw".to_owned(),
            ConfigValue::RawValue(Box::new(ConfigValue::String("literal".to_owned()))),
        ),
        ("expr".to_owned(), ConfigValue::JsExpr("1 + 1".to_owned())),
    ]);

    let root = cordis_spec::ConfigObject::from_entries(vec![
        ("name".to_owned(), ConfigValue::String("demo".to_owned())),
        ("count".to_owned(), ConfigValue::Int(42)),
        (
            "items".to_owned(),
            ConfigValue::Array(vec![ConfigValue::Int(1), ConfigValue::Object(inner_obj)]),
        ),
    ]);

    let entries = lower_config_value_to_entries(&ConfigValue::Object(root)).unwrap();
    assert_eq!(entries.len(), 3);
    let name = entries.iter().find(|e| e.key == "name").unwrap();
    assert_eq!(name.value, WasmConfigValue::String("demo".to_owned()));
    assert!(name.nodes.is_empty());

    let count = entries.iter().find(|e| e.key == "count").unwrap();
    assert_eq!(count.value, WasmConfigValue::Int(42));

    let items = entries.iter().find(|e| e.key == "items").unwrap();
    match &items.value {
        WasmConfigValue::Array(indices) => {
            assert_eq!(indices.len(), 2);
            assert_eq!(items.nodes[indices[0] as usize], WasmConfigValue::Int(1));
            match &items.nodes[indices[1] as usize] {
                WasmConfigValue::Object(fields) => {
                    assert_eq!(fields.len(), 5);
                    let raw_field = fields.iter().find(|f| f.key == "raw").unwrap();
                    assert_eq!(
                        items.nodes[raw_field.node as usize],
                        WasmConfigValue::String("literal".to_owned())
                    );
                }
                other => panic!("expected nested object, got {other:?}"),
            }
        }
        other => panic!("expected array, got {other:?}"),
    }
}

#[test]
fn rejects_opaque_host_value_when_lowering() {
    let root =
        cordis_spec::ConfigObject::from_entries(vec![("bad".to_owned(), ConfigValue::Opaque(7))]);
    let err = lower_config_value_to_entries(&ConfigValue::Object(root))
        .expect_err("opaque values must be rejected");
    assert!(err.to_string().contains("opaque"));
}
