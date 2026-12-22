use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use cordis_core::{Context, Service};
use cordis_fs::Fs;
use cordis_include::host::{
    GlobalRealmMap, SpecIsolateState, apply_decl_intercepts, parse_fs_intercept,
};
use cordis_spec::value::ConfigValue;

struct OptionalCustomSvc;
impl Service for OptionalCustomSvc {
    const NAME: &'static str = "custom";
    type Metadata = Option<ConfigValue>;

    fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
        values.last().cloned().flatten()
    }
}

#[test]
fn apply_decl_intercepts_batches_fs_and_non_fs_entries() {
    let root = Context::new();
    root.provide(Arc::new(OptionalCustomSvc)).unwrap();
    root.provide(Arc::new(Fs::new())).unwrap();

    let empty_decl = ConfigValue::object(vec![(
        "intercept".to_owned(),
        ConfigValue::object(Vec::new()),
    )]);
    let unchanged = apply_decl_intercepts(&root, &empty_decl).unwrap();
    assert!(root.ptr_eq(&unchanged));

    let decl = ConfigValue::object(vec![(
        "intercept".to_owned(),
        ConfigValue::object(vec![
            (
                "std:fs".to_owned(),
                ConfigValue::String("memory:///sandbox".to_owned()),
            ),
            (
                "custom".to_owned(),
                ConfigValue::object(vec![(
                    "mode".to_owned(),
                    ConfigValue::String("strict".to_owned()),
                )]),
            ),
            ("skipped".to_owned(), ConfigValue::Null),
        ]),
    )]);
    let next = apply_decl_intercepts(&root, &decl).unwrap();
    assert!(!root.ptr_eq(&next));

    let opt_resolved = next
        .service::<OptionalCustomSvc>()
        .unwrap()
        .resolve_intercept();
    assert_eq!(
        opt_resolved
            .as_ref()
            .and_then(|v| v.get("mode"))
            .and_then(ConfigValue::as_str),
        Some("strict")
    );

    let fs_resolved = next.service::<Fs>().unwrap().resolve_intercept();
    let expected_fs =
        parse_fs_intercept(&ConfigValue::String("memory:///sandbox".to_owned())).unwrap();
    assert_eq!(fs_resolved, expected_fs);

    let bad_fs_decl = ConfigValue::object(vec![(
        "intercept".to_owned(),
        ConfigValue::object(vec![("std:fs".to_owned(), ConfigValue::Bool(true))]),
    )]);
    assert!(apply_decl_intercepts(&root, &bad_fs_decl).is_err());
}

#[test]
fn spec_isolate_state_apply_batches_entries() {
    let root = Context::new();
    let global_realms: GlobalRealmMap = Arc::new(Mutex::new(HashMap::new()));
    let mut state = SpecIsolateState::new(global_realms);

    let decl = ConfigValue::object(vec![(
        "isolate".to_owned(),
        ConfigValue::object(vec![
            ("svc_a".to_owned(), ConfigValue::Bool(true)),
            (
                "svc_b".to_owned(),
                ConfigValue::String("shared-label".to_owned()),
            ),
        ]),
    )]);
    let isolated = state.apply(&root, &decl).unwrap();
    assert!(!root.ptr_eq(&isolated));
    assert!(isolated.realm_of("svc_a").is_some());
    assert!(isolated.realm_of("svc_b").is_some());
    assert_ne!(isolated.realm_of("svc_a"), isolated.realm_of("svc_b"));
}
