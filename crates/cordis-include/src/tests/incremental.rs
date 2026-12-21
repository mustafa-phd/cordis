use super::*;

/// Helper that computes the ground-truth effective tree via full `apply_patches` + `apply_journal`.
fn full_replay_tree(include: &Include) -> Vec<ConfigValue> {
    let inner = lock(&include.state.inner);
    let base = inner.engine.base_data().to_vec();
    let mut tree = apply_patches(&base, inner.engine.patches()).data;
    let journal = inner.engine.journal().clone();
    let _ = apply_journal(&mut tree, &journal, |_, _| true);
    tree
}

#[tokio::test]
async fn incremental_mutations_match_full_replay_for_flat_and_nested_ops() {
    let yaml = r#"- id: a
  name: demo
  config:
    value: 1
- id: g1
  name: "@cordisjs/group"
  config: !!raw
    - id: g1_child
      name: demo
      config:
        value: 10
- id: g2
  name: "@cordisjs/group"
  config: !!raw
    - id: g2_child
      name: demo
      config:
        value: 20
"#;
    let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", yaml)]);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let components = ComponentMap::new();
    components.register("demo", recorder_component("demo", Arc::clone(&seen)));

    let patch = PatchOptions {
        id: Some("a".to_owned()),
        insert: None,
        name: None,
        overrides: vec![(
            "extra".to_owned(),
            ConfigValue::String("patched".to_owned()),
        )]
        .into(),
    };

    let ctx = Context::new();
    let include = Include::start(
        ctx,
        fs,
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            patches: vec![patch],
            ..IncludeConfig::default()
        },
        components,
    )
    .await
    .unwrap();
    include.settle().await.unwrap();
    assert_eq!(include.effective_tree(), full_replay_tree(&include));

    // 1. Flat create
    include
        .create(
            "b",
            vec![
                (
                    "name".to_owned(),
                    ChangeValue::Set(ConfigValue::String("demo".to_owned())),
                ),
                (
                    "config".to_owned(),
                    ChangeValue::Set(ConfigValue::object(vec![(
                        "value".to_owned(),
                        ConfigValue::Int(2),
                    )])),
                ),
            ],
            ParentTarget::Root,
            None,
        )
        .unwrap();
    include.ctx().tick().await;
    assert_eq!(include.effective_tree(), full_replay_tree(&include));

    // 2. Flat update + no-op update (should not trigger extra on_update)
    let seen_before_noop = lock(&seen).len();
    include
        .update(
            "b",
            vec![(
                "config".to_owned(),
                ChangeValue::Set(ConfigValue::object(vec![(
                    "value".to_owned(),
                    ConfigValue::Int(2),
                )])),
            )],
            ParentTarget::Unchanged,
            None,
        )
        .unwrap();
    include.ctx().tick().await;
    assert_eq!(lock(&seen).len(), seen_before_noop);
    assert_eq!(include.effective_tree(), full_replay_tree(&include));

    // 3. Nested create inside g1
    include
        .create(
            "g1_child2",
            vec![
                (
                    "name".to_owned(),
                    ChangeValue::Set(ConfigValue::String("demo".to_owned())),
                ),
                (
                    "config".to_owned(),
                    ChangeValue::Set(ConfigValue::object(vec![(
                        "value".to_owned(),
                        ConfigValue::Int(11),
                    )])),
                ),
            ],
            ParentTarget::Group("g1".to_owned()),
            Some(0),
        )
        .unwrap();
    assert_eq!(include.effective_tree(), full_replay_tree(&include));

    // 4. Nested update inside g1 + same-parent reorder
    include
        .update(
            "g1_child",
            vec![(
                "config".to_owned(),
                ChangeValue::Set(ConfigValue::object(vec![(
                    "value".to_owned(),
                    ConfigValue::Int(15),
                )])),
            )],
            ParentTarget::Unchanged,
            Some(0),
        )
        .unwrap();
    assert_eq!(include.effective_tree(), full_replay_tree(&include));

    // 5. Parent transfer: root -> group (b -> g1)
    include
        .update("b", vec![], ParentTarget::Group("g1".to_owned()), None)
        .unwrap();
    assert_eq!(include.effective_tree(), full_replay_tree(&include));

    // 6. Parent transfer: group -> group across different roots (b: g1 -> g2)
    include
        .update("b", vec![], ParentTarget::Group("g2".to_owned()), Some(0))
        .unwrap();
    assert_eq!(include.effective_tree(), full_replay_tree(&include));

    // 7. Parent transfer: group -> root (b: g2 -> root)
    include
        .update("b", vec![], ParentTarget::Root, Some(0))
        .unwrap();
    assert_eq!(include.effective_tree(), full_replay_tree(&include));

    // 8. Missing-group warnings on create and transfer (on base entry `a`)
    let warnings_before = include.warnings().len();
    include
        .create(
            "orphan",
            vec![(
                "name".to_owned(),
                ChangeValue::Set(ConfigValue::String("demo".to_owned())),
            )],
            ParentTarget::Group("does-not-exist".to_owned()),
            None,
        )
        .unwrap();
    include
        .update(
            "a",
            vec![],
            ParentTarget::Group("does-not-exist".to_owned()),
            None,
        )
        .unwrap();
    let warnings = include.warnings();
    assert_eq!(warnings.len(), warnings_before + 2);
    assert!(
        warnings[warnings_before]
            .format
            .contains("cannot place entry")
    );
    assert!(
        warnings[warnings_before + 1]
            .format
            .contains("cannot transfer entry")
    );
    assert_eq!(include.effective_tree(), full_replay_tree(&include));

    // 9. Nested remove + flat remove
    include.remove("g1_child2").unwrap();
    assert_eq!(include.effective_tree(), full_replay_tree(&include));

    // 10. Remove-then-upsert revival of `a` (must restore base + patched `extra` field!)
    include.remove("a").unwrap();
    assert_eq!(include.effective_tree(), full_replay_tree(&include));
    include
        .update(
            "a",
            vec![(
                "config".to_owned(),
                ChangeValue::Set(ConfigValue::object(vec![(
                    "value".to_owned(),
                    ConfigValue::Int(42),
                )])),
            )],
            ParentTarget::Unchanged,
            None,
        )
        .unwrap();
    let revived_tree = include.effective_tree();
    assert_eq!(revived_tree, full_replay_tree(&include));
    let revived_a = revived_tree
        .iter()
        .find(|v| v.spec_id() == Some("a"))
        .expect("revived entry `a` present");
    assert_eq!(
        revived_a.get("extra"),
        Some(&ConfigValue::String("patched".to_owned())),
        "revival must preserve patched field from base+patches"
    );
    assert_eq!(
        revived_a.get("name"),
        Some(&ConfigValue::String("demo".to_owned())),
        "revival must preserve base `name` field"
    );

    include.settle().await.unwrap();
    include.dispose().await.unwrap();
}

#[tokio::test]
async fn incremental_mutations_scale_and_flush_unchanged_without_rewrite() {
    let mut yaml = String::new();
    for i in 0..300 {
        yaml.push_str(&format!(
            "- id: item-{i:03}\n  name: demo\n  config:\n    value: {i}\n"
        ));
    }
    let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", &yaml)]);

    let components = ComponentMap::new();
    components.register(
        "demo",
        Component::with_config::<ConfigValue, _>(|_ctx, _cfg| Ok(EffectOutput::None))
            .with_name("demo"),
    );

    let ctx = Context::new();
    let include = Include::start(
        ctx,
        fs.clone(),
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            ..IncludeConfig::default()
        },
        components,
    )
    .await
    .unwrap();
    include.settle().await.unwrap();

    // Record file version before no-op create+remove cycle.
    let version_before = fs
        .stat(
            PathInput::from("memory:///cordis.yml"),
            StatOptions::default(),
        )
        .await
        .unwrap()
        .version;

    // Create and remove a transient entry so routed data == base_data (slice equality fast path).
    include
        .create(
            "transient",
            vec![(
                "name".to_owned(),
                ChangeValue::Set(ConfigValue::String("demo".to_owned())),
            )],
            ParentTarget::Root,
            None,
        )
        .unwrap();
    include.remove("transient").unwrap();
    include.flush().await.unwrap();
    let version_after_noop = fs
        .stat(
            PathInput::from("memory:///cordis.yml"),
            StatOptions::default(),
        )
        .await
        .unwrap()
        .version;
    assert_eq!(
        version_before, version_after_noop,
        "unchanged routed data must not rewrite the file"
    );

    // Perform 300 incremental updates across the 300-entry tree.
    for i in 0..300 {
        include
            .update(
                format!("item-{i:03}"),
                vec![(
                    "config".to_owned(),
                    ChangeValue::Set(ConfigValue::object(vec![(
                        "value".to_owned(),
                        ConfigValue::Int(i + 1000),
                    )])),
                )],
                ParentTarget::Unchanged,
                None,
            )
            .unwrap();
    }
    assert_eq!(include.effective_tree(), full_replay_tree(&include));
    include.settle().await.unwrap();
    include.dispose().await.unwrap();
}
