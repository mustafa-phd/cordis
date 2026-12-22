use cordis_core::{Component, Context, EffectOutput, Inject, RealmId, Scoped, Service};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct FooConfig {
    a: Option<i32>,
    b: Option<i32>,
    c: Option<i32>,
    tags: Vec<String>,
}

struct Foo;

impl Service for Foo {
    const NAME: &'static str = "foo";
    type Metadata = FooConfig;

    fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
        let mut merged = FooConfig::default();
        for v in values {
            if v.a.is_some() {
                merged.a = v.a;
            }
            if v.b.is_some() {
                merged.b = v.b;
            }
            if v.c.is_some() {
                merged.c = v.c;
            }
        }
        merged
    }
}

struct TaggedFoo;

impl Service for TaggedFoo {
    const NAME: &'static str = "tagged";
    type Metadata = FooConfig;

    fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
        FooConfig {
            tags: values.iter().flat_map(|v| v.tags.clone()).collect(),
            ..Default::default()
        }
    }
}

struct Bar;
impl Service for Bar {
    const NAME: &'static str = "bar";
    type Metadata = ();
}

impl Bar {
    fn config(&self, scope: &Scoped<Self>) -> FooConfig {
        scope
            .shadow_ctx()
            .service::<Foo>()
            .unwrap()
            .resolve_intercept()
    }
}

#[tokio::test]
async fn merge_context_intercepts_from_outer_to_inner() {
    let root = Context::new();
    root.provide(Arc::new(Foo)).unwrap();

    assert_eq!(
        root.service::<Foo>().unwrap().resolve_intercept(),
        FooConfig::default()
    );

    let ctx = root
        .intercept::<Foo>(FooConfig {
            a: Some(1),
            b: Some(1),
            ..Default::default()
        })
        .intercept::<Foo>(FooConfig {
            b: Some(2),
            ..Default::default()
        });

    assert_eq!(
        ctx.service::<Foo>().unwrap().resolve_intercept(),
        FooConfig {
            a: Some(1),
            b: Some(2),
            ..Default::default()
        }
    );
    // Parent context is never mutated.
    assert_eq!(
        root.service::<Foo>().unwrap().resolve_intercept(),
        FooConfig::default()
    );
}

#[tokio::test]
async fn merge_injected_config_under_context_intercepts() {
    let root = Context::new();
    root.provide(Arc::new(Foo)).unwrap();

    let resolved = Arc::new(Mutex::new(None));
    let resolved_cb = Arc::clone(&resolved);

    let fiber = root
        .intercept::<Foo>(FooConfig {
            b: Some(2),
            ..Default::default()
        })
        .inject(
            Inject::empty().with::<Foo>(FooConfig {
                a: Some(1),
                b: Some(1),
                ..Default::default()
            }),
            move |ctx| {
                let cfg = ctx
                    .intercept::<Foo>(FooConfig {
                        c: Some(3),
                        ..Default::default()
                    })
                    .service::<Foo>()
                    .unwrap()
                    .resolve_intercept();
                *resolved_cb.lock().unwrap() = Some(cfg);
                Ok(EffectOutput::None)
            },
        )
        .unwrap();
    fiber.await_active().await.unwrap();

    assert_eq!(
        *resolved.lock().unwrap(),
        Some(FooConfig {
            a: Some(1),
            b: Some(2),
            c: Some(3),
            tags: Vec::new(),
        })
    );
}

#[tokio::test]
async fn take_injected_config_from_declaring_fiber() {
    let root = Context::new();
    root.provide(Arc::new(Foo)).unwrap();

    let configs: Arc<Mutex<Vec<FooConfig>>> = Arc::new(Mutex::new(Vec::new()));
    let configs_cb = Arc::clone(&configs);

    let fiber = root
        .use_component(
            Component::with_config_async::<(), _>(move |ctx, _| {
                let configs = Arc::clone(&configs_cb);
                Box::pin(async move {
                    let c1 = Arc::clone(&configs);
                    let f1 = ctx
                        .use_component(Component::new(move |c| {
                            c1.lock()
                                .unwrap()
                                .push(c.service::<Foo>().unwrap().resolve_intercept());
                            Ok(EffectOutput::None)
                        }))
                        .unwrap();
                    f1.await_active().await.unwrap();

                    let c2 = Arc::clone(&configs);
                    let f2 = ctx
                        .inject(
                            Inject::empty().with::<Foo>(FooConfig {
                                b: Some(2),
                                ..Default::default()
                            }),
                            move |c| {
                                c2.lock()
                                    .unwrap()
                                    .push(c.service::<Foo>().unwrap().resolve_intercept());
                                Ok(EffectOutput::None)
                            },
                        )
                        .unwrap();
                    f2.await_active().await.unwrap();

                    Ok(EffectOutput::None)
                })
            })
            .with_inject(Inject::empty().with::<Foo>(FooConfig {
                a: Some(1),
                ..Default::default()
            })),
        )
        .unwrap();
    fiber.await_active().await.unwrap();

    assert_eq!(
        *configs.lock().unwrap(),
        vec![
            FooConfig {
                a: Some(1),
                ..Default::default()
            },
            FooConfig {
                b: Some(2),
                ..Default::default()
            }
        ]
    );
}

#[tokio::test]
async fn stop_looking_for_injected_config_at_isolation_boundary_and_own_provisions() {
    let root = Context::new();
    root.provide(Arc::new(Foo)).unwrap();
    let label = RealmId::new();
    root.isolate::<Foo>(Some(label))
        .provide(Arc::new(Foo))
        .unwrap();

    let result = Arc::new(Mutex::new(Vec::new()));
    let result_cb = Arc::clone(&result);

    let fiber = root
        .inject(
            Inject::empty().with::<Foo>(FooConfig {
                a: Some(1),
                ..Default::default()
            }),
            move |ctx| {
                // Across an isolation boundary, `get_service` should not inherit outer inject metadata.
                let cross = ctx
                    .isolate::<Foo>(Some(label))
                    .get_service::<Foo>()
                    .unwrap()
                    .resolve_intercept();

                // Own provision in a fresh isolated realm takes no injected metadata.
                let own_iso = ctx.isolate::<Foo>(None);
                own_iso.provide(Arc::new(Foo)).unwrap();
                let injected_cfg = ctx.service::<Foo>().unwrap().resolve_intercept();
                let own_cfg = own_iso.service::<Foo>().unwrap().resolve_intercept();
                let own_intercepted = own_iso
                    .intercept::<Foo>(FooConfig {
                        b: Some(2),
                        ..Default::default()
                    })
                    .service::<Foo>()
                    .unwrap()
                    .resolve_intercept();

                *result_cb.lock().unwrap() = vec![cross, injected_cfg, own_cfg, own_intercepted];
                Ok(EffectOutput::None)
            },
        )
        .unwrap();
    fiber.await_active().await.unwrap();

    assert_eq!(
        *result.lock().unwrap(),
        vec![
            FooConfig::default(),
            FooConfig {
                a: Some(1),
                ..Default::default()
            },
            FooConfig::default(),
            FooConfig {
                b: Some(2),
                ..Default::default()
            },
        ]
    );
}

#[tokio::test]
async fn take_injected_config_from_def_site_and_custom_merge() {
    let root = Context::new();
    root.provide(Arc::new(Foo)).unwrap();

    let bar_fiber = root
        .use_component(
            Component::new(|ctx| {
                ctx.provide(Arc::new(Bar))?;
                Ok(EffectOutput::None)
            })
            .with_inject(Inject::empty().with::<Foo>(FooConfig {
                a: Some(2),
                ..Default::default()
            })),
        )
        .unwrap();
    bar_fiber.await_active().await.unwrap();

    let bar_scope = root
        .intercept::<Foo>(FooConfig {
            b: Some(1),
            ..Default::default()
        })
        .service::<Bar>()
        .unwrap();
    assert_eq!(
        bar_scope.config(&bar_scope),
        FooConfig {
            a: Some(2),
            b: Some(1),
            ..Default::default()
        }
    );

    // Custom merge_intercept precedence: [inject, outer, inner].
    root.provide(Arc::new(TaggedFoo)).unwrap();
    let merged = Arc::new(Mutex::new(None));
    let merged_cb = Arc::clone(&merged);
    let f = root
        .intercept::<TaggedFoo>(FooConfig {
            tags: vec!["outer".to_owned()],
            ..Default::default()
        })
        .inject(
            Inject::empty().with::<TaggedFoo>(FooConfig {
                tags: vec!["inject".to_owned()],
                ..Default::default()
            }),
            move |ctx| {
                let cfg = ctx
                    .intercept::<TaggedFoo>(FooConfig {
                        tags: vec!["inner".to_owned()],
                        ..Default::default()
                    })
                    .service::<TaggedFoo>()
                    .unwrap()
                    .resolve_intercept();
                *merged_cb.lock().unwrap() = Some(cfg);
                Ok(EffectOutput::None)
            },
        )
        .unwrap();
    f.await_active().await.unwrap();
    assert_eq!(
        merged.lock().unwrap().as_ref().unwrap().tags,
        vec!["inject", "outer", "inner"]
    );
}

#[tokio::test]
async fn intercept_named_batch_matches_sequential_resolution_and_empty_identity() {
    use std::any::Any;

    let root = Context::new();
    root.provide(Arc::new(Foo)).unwrap();
    root.provide(Arc::new(TaggedFoo)).unwrap();

    let outer = root.intercept::<TaggedFoo>(FooConfig {
        tags: vec!["ancestor".to_owned()],
        ..Default::default()
    });

    // Empty batch returns identical ContextNode pointer.
    let empty =
        outer.intercept_named_batch(std::iter::empty::<(&str, Arc<dyn Any + Send + Sync>)>());
    assert!(outer.ptr_eq(&empty));

    let batch_entries: Vec<(&str, Arc<dyn Any + Send + Sync>)> = vec![
        (
            Foo::NAME,
            Arc::new(FooConfig {
                a: Some(1),
                b: Some(1),
                ..Default::default()
            }),
        ),
        (
            TaggedFoo::NAME,
            Arc::new(FooConfig {
                tags: vec!["first".to_owned()],
                ..Default::default()
            }),
        ),
        (
            Foo::NAME,
            Arc::new(FooConfig {
                b: Some(2),
                c: Some(3),
                ..Default::default()
            }),
        ),
        (
            TaggedFoo::NAME,
            Arc::new(FooConfig {
                tags: vec!["second".to_owned()],
                ..Default::default()
            }),
        ),
    ];

    let batch_ctx = outer.intercept_named_batch(batch_entries);
    let seq_ctx = outer
        .intercept::<Foo>(FooConfig {
            a: Some(1),
            b: Some(1),
            ..Default::default()
        })
        .intercept::<TaggedFoo>(FooConfig {
            tags: vec!["first".to_owned()],
            ..Default::default()
        })
        .intercept::<Foo>(FooConfig {
            b: Some(2),
            c: Some(3),
            ..Default::default()
        })
        .intercept::<TaggedFoo>(FooConfig {
            tags: vec!["second".to_owned()],
            ..Default::default()
        });

    assert_eq!(
        batch_ctx.service::<Foo>().unwrap().resolve_intercept(),
        seq_ctx.service::<Foo>().unwrap().resolve_intercept()
    );
    assert_eq!(
        batch_ctx.service::<Foo>().unwrap().resolve_intercept(),
        FooConfig {
            a: Some(1),
            b: Some(2),
            c: Some(3),
            tags: Vec::new(),
        }
    );
    assert_eq!(
        batch_ctx
            .service::<TaggedFoo>()
            .unwrap()
            .resolve_intercept(),
        seq_ctx.service::<TaggedFoo>().unwrap().resolve_intercept()
    );
    assert_eq!(
        batch_ctx
            .service::<TaggedFoo>()
            .unwrap()
            .resolve_intercept()
            .tags,
        vec!["ancestor", "first", "second"]
    );
}
