use cordis_core::{
    AccessErrorKind, Component, Context, EffectOutput, EventKey, EventOptions, RealmId, Service,
    SyncMode,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

struct Foo {
    value: String,
}
impl Service for Foo {
    const NAME: &'static str = "foo";
    type Metadata = ();
}

struct PingEvent;
impl EventKey for PingEvent {
    const NAME: &'static str = "ping";
    type Mode = SyncMode;
    type Payload = ();
    type Output = ();
}

#[tokio::test]
async fn does_not_expose_own_provisions_across_isolation_boundaries() {
    let root = Context::new();
    let fiber = root
        .use_component(Component::with_config_async::<(), _>(|ctx, _| {
            Box::pin(async move {
                let isolated = ctx.isolate::<Foo>(None);
                isolated
                    .provide(Arc::new(Foo {
                        value: "iso".to_owned(),
                    }))
                    .unwrap();

                assert_eq!(isolated.service::<Foo>().unwrap().value, "iso");
                assert_eq!(
                    ctx.service::<Foo>().unwrap_err().kind,
                    AccessErrorKind::NotInjected
                );

                let child1 = isolated
                    .use_component(Component::new(|c| {
                        assert_eq!(c.service::<Foo>().unwrap().value, "iso");
                        Ok(EffectOutput::None)
                    }))
                    .unwrap();
                child1.await_active().await.unwrap();

                let child2 = ctx
                    .use_component(Component::new(|c| {
                        assert_eq!(
                            c.service::<Foo>().unwrap_err().kind,
                            AccessErrorKind::NotInjected
                        );
                        Ok(EffectOutput::None)
                    }))
                    .unwrap();
                child2.await_active().await.unwrap();

                Ok(EffectOutput::None)
            })
        }))
        .unwrap();

    fiber.await_active().await.unwrap();
    root.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn does_not_inherit_injected_view_across_isolation_boundaries() {
    let root = Context::new();
    root.provide(Arc::new(Foo {
        value: "outer".to_owned(),
    }))
    .unwrap();

    let results: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let results_cb = Arc::clone(&results);

    let fiber = root
        .use_component(
            Component::with_config_async::<(), _>(move |ctx, _| {
                let results = Arc::clone(&results_cb);
                Box::pin(async move {
                    let record = |c: &Context| match c.service::<Foo>() {
                        Ok(svc) => svc.value.clone(),
                        Err(err) => err.message,
                    };

                    let r1 = Arc::clone(&results);
                    let f1 = ctx
                        .use_component(Component::new(move |c| {
                            r1.lock().unwrap().push(record(&c));
                            Ok(EffectOutput::None)
                        }))
                        .unwrap();
                    f1.await_active().await.unwrap();

                    let r2 = Arc::clone(&results);
                    let f2 = ctx
                        .isolate::<Foo>(None)
                        .use_component(Component::new(move |c| {
                            r2.lock().unwrap().push(record(&c));
                            Ok(EffectOutput::None)
                        }))
                        .unwrap();
                    f2.await_active().await.unwrap();

                    // Pinning the same realm still derives an isolation boundary of its own.
                    let same_realm = ctx.realm_of("foo");
                    let r3 = Arc::clone(&results);
                    let f3 = ctx
                        .isolate::<Foo>(same_realm)
                        .use_component(Component::new(move |c| {
                            r3.lock().unwrap().push(record(&c));
                            Ok(EffectOutput::None)
                        }))
                        .unwrap();
                    f3.await_active().await.unwrap();

                    Ok(EffectOutput::None)
                })
            })
            .with_inject(["foo"]),
        )
        .unwrap();

    fiber.await_active().await.unwrap();
    assert_eq!(
        *results.lock().unwrap(),
        vec![
            "outer".to_owned(),
            "cannot get property \"foo\" without inject".to_owned(),
            "cannot get property \"foo\" without inject".to_owned(),
        ]
    );
    root.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn isolated_context_and_shared_realm_labels() {
    let root = Context::new();
    let callbacks = Arc::new(AtomicUsize::new(0));
    let disposes = Arc::new(AtomicUsize::new(0));

    let make_comp = |cb: Arc<AtomicUsize>, disp: Arc<AtomicUsize>| {
        Component::new(move |_ctx| {
            cb.fetch_add(1, Ordering::SeqCst);
            let d = Arc::clone(&disp);
            Ok(EffectOutput::sync(move || {
                d.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }))
        })
        .with_inject(["foo"])
    };

    let shared_label = RealmId::new();
    let f_root = root
        .use_component(make_comp(Arc::clone(&callbacks), Arc::clone(&disposes)))
        .unwrap();
    f_root.settle().await;

    let ctx1 = root.isolate::<Foo>(Some(shared_label));
    let f1 = ctx1
        .use_component(make_comp(Arc::clone(&callbacks), Arc::clone(&disposes)))
        .unwrap();
    f1.settle().await;

    let ctx2 = root.isolate::<Foo>(Some(shared_label));
    let f2 = ctx2
        .use_component(make_comp(Arc::clone(&callbacks), Arc::clone(&disposes)))
        .unwrap();
    f2.settle().await;

    assert_eq!(callbacks.load(Ordering::SeqCst), 0);

    let _d0 = root
        .provide(Arc::new(Foo {
            value: "100".to_owned(),
        }))
        .unwrap();
    root.flush().await;
    assert_eq!(root.get_service::<Foo>().unwrap().value, "100");
    assert!(ctx1.get_service::<Foo>().is_none());
    assert!(ctx2.get_service::<Foo>().is_none());
    assert_eq!(callbacks.load(Ordering::SeqCst), 1);

    // Providing on ctx1 shares the realm with ctx2!
    let d12 = ctx1
        .provide(Arc::new(Foo {
            value: "200".to_owned(),
        }))
        .unwrap();
    root.flush().await;
    assert_eq!(ctx1.get_service::<Foo>().unwrap().value, "200");
    assert_eq!(ctx2.get_service::<Foo>().unwrap().value, "200");
    assert_eq!(callbacks.load(Ordering::SeqCst), 3);
    assert_eq!(disposes.load(Ordering::SeqCst), 0);

    d12.dispose().await.unwrap();
    root.flush().await;
    assert!(ctx1.get_service::<Foo>().is_none());
    assert!(ctx2.get_service::<Foo>().is_none());
    assert_eq!(disposes.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn isolated_event_filtering() {
    let root = Context::new();
    let ctx = root.isolate::<Foo>(None);

    let outer = Arc::new(AtomicUsize::new(0));
    let inner = Arc::new(AtomicUsize::new(0));

    let outer_cb = Arc::clone(&outer);
    root.on::<PingEvent, _>(
        move |_| {
            outer_cb.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
        EventOptions::default(),
    )
    .unwrap();

    let inner_cb = Arc::clone(&inner);
    ctx.on::<PingEvent, _>(
        move |_| {
            inner_cb.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
        EventOptions::default(),
    )
    .unwrap();

    let fiber = ctx
        .use_component(Component::new(|c| {
            let svc = Arc::new(Foo {
                value: "isolated".to_owned(),
            });
            c.provide(Arc::clone(&svc))?;
            let svc_ctx = c.clone();
            let filtered = c.with_filter(move |target| svc.filter(&svc_ctx, target));
            c.emit_with::<PingEvent>(&filtered, &())?;
            Ok(EffectOutput::None)
        }))
        .unwrap();
    fiber.await_active().await.unwrap();

    assert_eq!(outer.load(Ordering::SeqCst), 0);
    assert_eq!(inner.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn isolate_named_batch_enforces_boundaries_and_empty_identity() {
    let root = Context::new();
    root.provide(Arc::new(Foo {
        value: "root".to_owned(),
    }))
    .unwrap();
    root.provide_named("bar", Arc::new("root-bar".to_owned()))
        .unwrap();

    // Empty batch returns identical ContextNode pointer.
    let empty = root.isolate_named_batch(std::iter::empty::<(&str, Option<RealmId>)>());
    assert!(root.ptr_eq(&empty));

    let realm_foo = RealmId::new();
    let realm_bar = RealmId::new();
    let batch_ctx = root.isolate_named_batch([("foo", Some(realm_foo)), ("bar", Some(realm_bar))]);

    assert_eq!(batch_ctx.realm_of("foo"), Some(realm_foo));
    assert_eq!(batch_ctx.realm_of("bar"), Some(realm_bar));
    assert!(batch_ctx.get_service::<Foo>().is_none());
    assert!(batch_ctx.get_named::<String>("bar").is_none());

    // Provide inside the batch-isolated context; root remains unaffected.
    let fiber = batch_ctx
        .use_component(Component::new(|c| {
            c.provide(Arc::new(Foo {
                value: "batch-foo".to_owned(),
            }))?;
            c.provide_named("bar", Arc::new("batch-bar".to_owned()))?;
            assert_eq!(c.service::<Foo>().unwrap().value, "batch-foo");
            assert_eq!(c.get_named::<String>("bar").unwrap().as_str(), "batch-bar");
            Ok(EffectOutput::None)
        }))
        .unwrap();
    fiber.await_active().await.unwrap();

    assert_eq!(root.service::<Foo>().unwrap().value, "root");
    assert_eq!(
        root.get_named::<String>("bar").unwrap().as_str(),
        "root-bar"
    );
}
