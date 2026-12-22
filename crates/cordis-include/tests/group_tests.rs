use std::sync::{Arc, Mutex};

use cordis_core::{Component, Context, EffectOutput, FiberOptions};
use cordis_include::{
    ComponentMap, ConfigValue, GROUP_NAME, Group, build_spec_spawner, validate_group_config,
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
fn validates_group_declarations() {
    let issues = validate_group_config(&[
        ConfigValue::Int(1),
        obj([("name", ConfigValue::String("a".into()))]),
        obj([("id", ConfigValue::String("dup".into()))]),
        obj([("id", ConfigValue::String("dup".into()))]),
    ]);
    assert_eq!(issues.len(), 4);
    assert!(issues[0].message.contains("object"));
    assert!(issues[1].message.contains("id is required"));
    assert!(issues[2].message.contains("duplicate id dup"));
    assert!(issues[3].message.contains("duplicate id dup"));
}

#[tokio::test]
async fn group_reconciles_create_update_remove_and_preserves_order() {
    let ctx = Context::new();
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_comp = Arc::clone(&seen);

    let comp = Component::with_config::<ConfigValue, _>(move |_ctx, cfg| {
        let label = cfg
            .get("label")
            .and_then(ConfigValue::as_str)
            .unwrap_or("none")
            .to_owned();
        seen_comp.lock().unwrap().push(label);
        Ok(EffectOutput::None)
    });

    let map = ComponentMap::new();
    map.register("worker", comp);
    let group = Group::new(ctx.clone(), build_spec_spawner(map));

    let decl = |id: &str, label: &str| {
        obj([
            ("id", ConfigValue::String(id.into())),
            ("name", ConfigValue::String("worker".into())),
            (
                "config",
                obj([("label", ConfigValue::String(label.into()))]),
            ),
        ])
    };

    group
        .reconcile(vec![decl("b", "first"), decl("a", "second")])
        .expect("reconcile initial");
    group.settle().await.expect("settle initial");

    let ids: Vec<String> = group.children().into_iter().map(|(id, _)| id).collect();
    assert_eq!(ids, vec!["b", "a"]);
    assert!(group.child("a").is_some());
    assert!(group.child("b").is_some());

    // Remove "b" and update "a"
    group
        .reconcile(vec![decl("a", "updated")])
        .expect("reconcile update");
    group.settle().await.expect("settle update");
    let ids: Vec<String> = group.children().into_iter().map(|(id, _)| id).collect();
    assert_eq!(ids, vec!["a"]);
    assert!(group.child("b").is_none());

    group.dispose().await;
    assert!(group.children().is_empty());
}

#[tokio::test]
async fn nested_group_component_runs_children() {
    let ctx = Context::new();
    let started = Arc::new(Mutex::new(0usize));
    let started_c = Arc::clone(&started);

    let map = ComponentMap::new();
    map.register(
        "leaf",
        Component::new(move |_| {
            *started_c.lock().unwrap() += 1;
            Ok(EffectOutput::None)
        }),
    );

    let group_comp = Group::component(build_spec_spawner(map));
    let items = vec![obj([
        ("id", ConfigValue::String("nested".into())),
        ("name", ConfigValue::String(GROUP_NAME.into())),
        (
            "config",
            ConfigValue::Array(vec![obj([
                ("id", ConfigValue::String("leaf1".into())),
                ("name", ConfigValue::String("leaf".into())),
            ])]),
        ),
    ])];

    let fiber = ctx
        .use_component_with(group_comp, Arc::new(items), FiberOptions::default())
        .expect("mount group");
    fiber.await_active().await.expect("group active");
    ctx.flush().await;
    assert_eq!(*started.lock().unwrap(), 1);
    fiber.dispose().await.expect("dispose");
}
