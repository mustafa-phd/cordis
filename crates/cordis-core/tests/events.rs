use cordis_core::{
    AggregateError, AsyncCascadeMode, AsyncMode, CascadeMode, Component, Context, CoreError,
    EffectOutput, EventKey, EventOptions, SyncMode,
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;

struct NumEvent;
impl EventKey for NumEvent {
    const NAME: &'static str = "test/num";
    type Mode = SyncMode;
    type Payload = i32;
    type Output = ();
}

struct AsyncNumEvent;
impl EventKey for AsyncNumEvent {
    const NAME: &'static str = "test/async_num";
    type Mode = AsyncMode;
    type Payload = i32;
    type Output = ();
}

struct BailEvent;
impl EventKey for BailEvent {
    const NAME: &'static str = "test/bail";
    type Mode = AsyncMode;
    type Payload = i32;
    type Output = Option<i32>;
}

struct CascadeEvent;
impl EventKey for CascadeEvent {
    const NAME: &'static str = "test/cascade";
    type Mode = CascadeMode;
    type Payload = i32;
    type Output = i32;
}

#[tokio::test]
async fn on_prepend_once_and_bucket_cleanup() {
    let root = Context::new();
    let order = Arc::new(Mutex::new(Vec::new()));

    let listen = |name: &'static str, prepend: bool| {
        let o = Arc::clone(&order);
        root.on::<NumEvent, _>(
            move |_| {
                o.lock().unwrap().push(name);
                Ok(())
            },
            EventOptions {
                prepend,
                global: false,
            },
        )
        .unwrap()
    };

    let d_a = listen("a", false);
    let d_b = listen("b", true);
    let d_c = listen("c", false);
    let d_d = listen("d", true);

    root.emit::<NumEvent>(&0).unwrap();
    assert_eq!(*order.lock().unwrap(), vec!["d", "b", "a", "c"]);

    order.lock().unwrap().clear();
    d_b.dispose_sync().unwrap();
    root.emit::<NumEvent>(&0).unwrap();
    assert_eq!(*order.lock().unwrap(), vec!["d", "a", "c"]);

    // Removing all listeners deletes the empty event bucket.
    d_a.dispose_sync().unwrap();
    d_c.dispose_sync().unwrap();
    assert!(root.events().has_bucket(NumEvent::NAME));
    d_d.dispose_sync().unwrap();
    assert!(!root.events().has_bucket(NumEvent::NAME));
}

#[tokio::test]
async fn once_runs_once_under_recursion_and_concurrent_bail_async() {
    let root = Context::new();
    let nested = Arc::new(AtomicBool::new(false));
    let root_clone = root.clone();
    root.on::<NumEvent, _>(
        move |v| {
            if !nested.swap(true, Ordering::SeqCst) {
                root_clone.emit::<NumEvent>(v).unwrap();
            }
            Ok(())
        },
        EventOptions::default(),
    )
    .unwrap();

    let count = Arc::new(AtomicUsize::new(0));
    let count_cb = Arc::clone(&count);
    root.once::<NumEvent, _>(
        move |_| {
            count_cb.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
        EventOptions::default(),
    )
    .unwrap();

    root.emit::<NumEvent>(&1).unwrap();
    assert_eq!(count.load(Ordering::SeqCst), 1);

    // Concurrent bail_async with once_async
    let barrier = Arc::new(Notify::new());
    let b1 = Arc::clone(&barrier);
    root.events()
        .on_async::<BailEvent, _>(
            move |_| {
                let b = Arc::clone(&b1);
                Box::pin(async move {
                    b.notified().await;
                    Ok(None)
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    let once_count = Arc::new(AtomicUsize::new(0));
    let oc = Arc::clone(&once_count);
    root.events()
        .once_async::<BailEvent, _>(
            move |v| {
                let oc = Arc::clone(&oc);
                Box::pin(async move {
                    oc.fetch_add(1, Ordering::SeqCst);
                    Ok(Some(*v))
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    let emitter = root.events();
    let f1 = emitter.bail_async::<BailEvent, _>(Arc::new(10));
    let f2 = emitter.bail_async::<BailEvent, _>(Arc::new(20));
    tokio::pin!(f1);
    tokio::pin!(f2);

    let (r1, r2, ()) = tokio::join!(f1, f2, async {
        tokio::task::yield_now().await;
        barrier.notify_waiters();
    });
    assert_eq!(once_count.load(Ordering::SeqCst), 1);
    assert!(r1.unwrap().is_some() || r2.unwrap().is_some());
}

#[tokio::test]
async fn emit_collects_aggregate_error_and_skips_removed_listeners() {
    let root = Context::new();
    let calls = Arc::new(AtomicUsize::new(0));
    let disp_holder: Arc<Mutex<Option<cordis_core::Disposable>>> = Arc::new(Mutex::new(None));

    let dh = Arc::clone(&disp_holder);
    root.on::<NumEvent, _>(
        move |_| {
            if let Some(d) = dh.lock().unwrap().take() {
                d.dispose_sync().unwrap();
            }
            Err(CoreError::custom("first failed"))
        },
        EventOptions::default(),
    )
    .unwrap();

    let removed_called = Arc::new(AtomicBool::new(false));
    let rc = Arc::clone(&removed_called);
    let d_removed = root
        .on::<NumEvent, _>(
            move |_| {
                rc.store(true, Ordering::SeqCst);
                Ok(())
            },
            EventOptions::default(),
        )
        .unwrap();
    *disp_holder.lock().unwrap() = Some(d_removed);

    let calls_cb = Arc::clone(&calls);
    root.on::<NumEvent, _>(
        move |_| {
            calls_cb.fetch_add(1, Ordering::SeqCst);
            Err(CoreError::custom("third failed"))
        },
        EventOptions::default(),
    )
    .unwrap();

    let agg = root.emit::<NumEvent>(&0).unwrap_err();
    assert!(!removed_called.load(Ordering::SeqCst));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(agg.errors.len(), 2);
    assert!(
        agg.errors[0].starts_with("first failed (at "),
        "unexpected error[0]: {}",
        agg.errors[0]
    );
    assert!(
        agg.errors[1].starts_with("third failed (at "),
        "unexpected error[1]: {}",
        agg.errors[1]
    );
}

#[tokio::test]
async fn bail_cascade_async_and_fiber_auto_cleanup() {
    let root = Context::new();

    // Cascade outermost-first & double next() rejection
    root.events()
        .on_cascade::<CascadeEvent, _>(|v, next| Ok(v + next()? * 2), EventOptions::default())
        .unwrap();

    let res = root
        .events()
        .cascade::<CascadeEvent, _>(&3, || Ok(5))
        .unwrap();
    assert_eq!(res, 13);

    // Double next() fails
    let bad_root = Context::new();
    bad_root
        .events()
        .on_cascade::<CascadeEvent, _>(
            |_v, next| {
                let _ = next()?;
                next()
            },
            EventOptions::default(),
        )
        .unwrap();
    let err = bad_root
        .events()
        .cascade::<CascadeEvent, _>(&1, || Ok(1))
        .unwrap_err();
    assert!(
        err.to_string()
            .starts_with("next() called multiple times (at "),
        "unexpected error: {err}"
    );

    // Automatic listener cleanup when child fiber unloads
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_cb = Arc::clone(&hits);
    let child = root
        .use_component(Component::new(move |ctx| {
            let h = Arc::clone(&hits_cb);
            ctx.on::<NumEvent, _>(
                move |_| {
                    h.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                },
                EventOptions::default(),
            )?;
            Ok(EffectOutput::None)
        }))
        .unwrap();
    child.await_active().await.unwrap();

    root.emit::<NumEvent>(&1).unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    child.dispose().await.unwrap();
    root.emit::<NumEvent>(&2).unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // emit_async runs listeners concurrently
    let async_hits = Arc::new(AtomicUsize::new(0));
    let ah = Arc::clone(&async_hits);
    root.events()
        .on_async::<AsyncNumEvent, _>(
            move |_| {
                let ah = Arc::clone(&ah);
                Box::pin(async move {
                    ah.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })
            },
            EventOptions::default(),
        )
        .unwrap();
    root.events()
        .emit_async::<AsyncNumEvent>(Arc::new(7))
        .await
        .unwrap();
    assert_eq!(async_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn mixed_sync_and_async_listeners_run_on_async_event() {
    let root = Context::new();
    let emit_hits = Arc::new(AtomicUsize::new(0));
    let eh1 = Arc::clone(&emit_hits);
    root.on::<AsyncNumEvent, _>(
        move |_| {
            eh1.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
        EventOptions::default(),
    )
    .unwrap();
    let eh2 = Arc::clone(&emit_hits);
    root.events()
        .on_async::<AsyncNumEvent, _>(
            move |_| {
                let eh = Arc::clone(&eh2);
                Box::pin(async move {
                    eh.fetch_add(10, Ordering::SeqCst);
                    Ok(())
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    root.events()
        .emit_async::<AsyncNumEvent>(Arc::new(1))
        .await
        .unwrap();
    assert_eq!(emit_hits.load(Ordering::SeqCst), 11);

    // bail_async invokes both sync and async listeners in registration order.
    let order = Arc::new(Mutex::new(Vec::new()));
    let o1 = Arc::clone(&order);
    root.on::<BailEvent, _>(
        move |_| {
            o1.lock().unwrap().push("sync");
            Ok(None)
        },
        EventOptions::default(),
    )
    .unwrap();
    let o2 = Arc::clone(&order);
    root.events()
        .on_async::<BailEvent, _>(
            move |v| {
                let o = Arc::clone(&o2);
                Box::pin(async move {
                    o.lock().unwrap().push("async");
                    Ok(Some(*v * 2))
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    let result = root
        .events()
        .bail_async::<BailEvent, _>(Arc::new(21))
        .await
        .unwrap();
    assert_eq!(result, Some(42));
    assert_eq!(*order.lock().unwrap(), vec!["sync", "async"]);
}

#[tokio::test]
async fn name_collision_with_incompatible_modes_returns_error() {
    struct SyncShared;
    impl EventKey for SyncShared {
        const NAME: &'static str = "collision/shared";
        type Mode = SyncMode;
        type Payload = ();
        type Output = ();
    }

    struct AsyncShared;
    impl EventKey for AsyncShared {
        const NAME: &'static str = "collision/shared";
        type Mode = AsyncMode;
        type Payload = ();
        type Output = ();
    }

    struct SyncBailShared;
    impl EventKey for SyncBailShared {
        const NAME: &'static str = "collision/bail";
        type Mode = SyncMode;
        type Payload = ();
        type Output = Option<i32>;
    }

    struct AsyncBailShared;
    impl EventKey for AsyncBailShared {
        const NAME: &'static str = "collision/bail";
        type Mode = AsyncMode;
        type Payload = ();
        type Output = Option<i32>;
    }

    struct CascadeShared;
    impl EventKey for CascadeShared {
        const NAME: &'static str = "collision/shared";
        type Mode = CascadeMode;
        type Payload = ();
        type Output = ();
    }

    struct CascadeBailShared;
    impl EventKey for CascadeBailShared {
        const NAME: &'static str = "collision/bail";
        type Mode = CascadeMode;
        type Payload = ();
        type Output = Option<i32>;
    }

    struct AsyncCascadeShared;
    impl EventKey for AsyncCascadeShared {
        const NAME: &'static str = "collision/shared";
        type Mode = AsyncCascadeMode;
        type Payload = ();
        type Output = ();
    }

    // 1. Sync emit encountering an async listener registered under the same NAME.
    let ctx = Context::new();
    ctx.events()
        .on_async::<AsyncShared, _>(|_| Box::pin(async { Ok(()) }), EventOptions::default())
        .unwrap();
    let agg = ctx.emit::<SyncShared>(&()).unwrap_err();
    assert_eq!(agg.errors.len(), 1);
    assert!(agg.errors[0].contains("incompatible async listener"));

    // 2. Async emit encountering a cascade listener registered under the same NAME.
    let ctx = Context::new();
    ctx.events()
        .on_cascade::<CascadeShared, _>(|_, next| next(), EventOptions::default())
        .unwrap();
    let agg = ctx
        .events()
        .emit_async::<AsyncShared>(Arc::new(()))
        .await
        .unwrap_err();
    assert_eq!(agg.errors.len(), 1);
    assert!(agg.errors[0].contains("incompatible cascade listener"));

    // 3. Sync bail encountering an async listener registered under the same NAME.
    let ctx = Context::new();
    ctx.events()
        .on_async::<AsyncBailShared, _>(
            |_| Box::pin(async { Ok(Some(1)) }),
            EventOptions::default(),
        )
        .unwrap();
    let err = ctx.events().bail::<SyncBailShared, _>(&()).unwrap_err();
    assert!(err.to_string().contains("incompatible async listener"));

    // 4. Async bail encountering a cascade listener registered under the same NAME.
    let ctx = Context::new();
    ctx.events()
        .on_cascade::<CascadeBailShared, _>(|_, next| next(), EventOptions::default())
        .unwrap();
    let err = ctx
        .events()
        .bail_async::<AsyncBailShared, _>(Arc::new(()))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("incompatible cascade listener"));

    // 5. Sync cascade encountering a sync listener registered under the same NAME.
    let ctx = Context::new();
    ctx.on::<SyncShared, _>(|_| Ok(()), EventOptions::default())
        .unwrap();
    let err = ctx
        .events()
        .cascade::<CascadeShared, _>(&(), || Ok(()))
        .unwrap_err();
    assert!(err.to_string().contains("incompatible sync listener"));

    // 6. Async cascade encountering a sync cascade listener registered under the same NAME.
    let ctx = Context::new();
    ctx.events()
        .on_cascade::<CascadeShared, _>(|_, next| next(), EventOptions::default())
        .unwrap();
    let err = ctx
        .events()
        .cascade_async::<AsyncCascadeShared, _>(Arc::new(()), || Box::pin(async { Ok(()) }))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("incompatible cascade listener"));
}

#[tokio::test]
async fn aggregate_error_display_lists_all_listener_causes_and_preserves_serde() {
    let agg = AggregateError::new("demo", vec!["a failed".into(), "b failed".into()]);
    assert_eq!(
        agg.to_string(),
        "one or more listeners of event \"demo\" failed:\n  - a failed\n  - b failed"
    );
    assert_eq!(CoreError::from(agg.clone()).to_string(), agg.to_string());

    let empty = AggregateError::new("demo", vec![]);
    assert_eq!(
        empty.to_string(),
        "one or more listeners of event \"demo\" failed"
    );

    // Binary postcard layout remains intact.
    let encoded = postcard::to_allocvec(&agg).unwrap();
    let decoded: AggregateError = postcard::from_bytes(&encoded).unwrap();
    assert_eq!(decoded, agg);

    let core_err = CoreError::Aggregate(agg);
    let encoded_core = postcard::to_allocvec(&core_err).unwrap();
    let decoded_core: CoreError = postcard::from_bytes(&encoded_core).unwrap();
    assert_eq!(decoded_core, core_err);

    // Real emit and emit_async dispatches include event name and every listener cause.
    let ctx = Context::new();
    ctx.on::<NumEvent, _>(
        |_| Err(CoreError::custom("sync cause 1")),
        EventOptions::default(),
    )
    .unwrap();
    ctx.on::<NumEvent, _>(
        |_| Err(CoreError::custom("sync cause 2")),
        EventOptions::default(),
    )
    .unwrap();
    let sync_msg = ctx.emit::<NumEvent>(&1).unwrap_err().to_string();
    assert!(sync_msg.contains(NumEvent::NAME), "got: {sync_msg}");
    assert!(sync_msg.contains("sync cause 1"), "got: {sync_msg}");
    assert!(sync_msg.contains("sync cause 2"), "got: {sync_msg}");

    ctx.events()
        .on_async::<AsyncNumEvent, _>(
            |_| Box::pin(async { Err(CoreError::custom("async cause 1")) }),
            EventOptions::default(),
        )
        .unwrap();
    ctx.events()
        .on_async::<AsyncNumEvent, _>(
            |_| Box::pin(async { Err(CoreError::custom("async cause 2")) }),
            EventOptions::default(),
        )
        .unwrap();
    let async_msg = ctx
        .events()
        .emit_async::<AsyncNumEvent>(Arc::new(1))
        .await
        .unwrap_err()
        .to_string();
    assert!(async_msg.contains(AsyncNumEvent::NAME), "got: {async_msg}");
    assert!(async_msg.contains("async cause 1"), "got: {async_msg}");
    assert!(async_msg.contains("async cause 2"), "got: {async_msg}");
}

#[tokio::test]
async fn event_downcast_failures_include_event_name_role_and_expected_type() {
    struct SyncIntPayload;
    impl EventKey for SyncIntPayload {
        const NAME: &'static str = "mismatch/sync-payload";
        type Mode = SyncMode;
        type Payload = i32;
        type Output = ();
    }
    struct SyncStrPayload;
    impl EventKey for SyncStrPayload {
        const NAME: &'static str = "mismatch/sync-payload";
        type Mode = SyncMode;
        type Payload = String;
        type Output = ();
    }

    struct AsyncIntPayload;
    impl EventKey for AsyncIntPayload {
        const NAME: &'static str = "mismatch/async-payload";
        type Mode = AsyncMode;
        type Payload = i32;
        type Output = ();
    }
    struct AsyncStrPayload;
    impl EventKey for AsyncStrPayload {
        const NAME: &'static str = "mismatch/async-payload";
        type Mode = AsyncMode;
        type Payload = String;
        type Output = ();
    }

    struct SyncBailIntOut;
    impl EventKey for SyncBailIntOut {
        const NAME: &'static str = "mismatch/bail-sync";
        type Mode = SyncMode;
        type Payload = ();
        type Output = Option<i32>;
    }
    struct SyncBailStrOut;
    impl EventKey for SyncBailStrOut {
        const NAME: &'static str = "mismatch/bail-sync";
        type Mode = SyncMode;
        type Payload = ();
        type Output = Option<String>;
    }

    struct AsyncBailIntOut;
    impl EventKey for AsyncBailIntOut {
        const NAME: &'static str = "mismatch/bail-async";
        type Mode = AsyncMode;
        type Payload = ();
        type Output = Option<i32>;
    }
    struct AsyncBailStrOut;
    impl EventKey for AsyncBailStrOut {
        const NAME: &'static str = "mismatch/bail-async";
        type Mode = AsyncMode;
        type Payload = ();
        type Output = Option<String>;
    }

    struct CascadeIntPayload;
    impl EventKey for CascadeIntPayload {
        const NAME: &'static str = "mismatch/cascade-payload";
        type Mode = CascadeMode;
        type Payload = i32;
        type Output = ();
    }
    struct CascadeStrPayload;
    impl EventKey for CascadeStrPayload {
        const NAME: &'static str = "mismatch/cascade-payload";
        type Mode = CascadeMode;
        type Payload = String;
        type Output = ();
    }

    struct CascadeIntOut;
    impl EventKey for CascadeIntOut {
        const NAME: &'static str = "mismatch/cascade-output";
        type Mode = CascadeMode;
        type Payload = ();
        type Output = i32;
    }
    struct CascadeStrOut;
    impl EventKey for CascadeStrOut {
        const NAME: &'static str = "mismatch/cascade-output";
        type Mode = CascadeMode;
        type Payload = ();
        type Output = String;
    }

    struct AsyncCascadeIntPayload;
    impl EventKey for AsyncCascadeIntPayload {
        const NAME: &'static str = "mismatch/cascade-async-payload";
        type Mode = AsyncCascadeMode;
        type Payload = i32;
        type Output = ();
    }
    struct AsyncCascadeStrPayload;
    impl EventKey for AsyncCascadeStrPayload {
        const NAME: &'static str = "mismatch/cascade-async-payload";
        type Mode = AsyncCascadeMode;
        type Payload = String;
        type Output = ();
    }

    struct AsyncCascadeIntOut;
    impl EventKey for AsyncCascadeIntOut {
        const NAME: &'static str = "mismatch/cascade-async-output";
        type Mode = AsyncCascadeMode;
        type Payload = ();
        type Output = i32;
    }
    struct AsyncCascadeStrOut;
    impl EventKey for AsyncCascadeStrOut {
        const NAME: &'static str = "mismatch/cascade-async-output";
        type Mode = AsyncCascadeMode;
        type Payload = ();
        type Output = String;
    }

    let assert_diag = |msg: &str, name: &str, role: &str, expected_type: &str| {
        assert!(msg.contains(name), "missing event name {name:?} in: {msg}");
        assert!(msg.contains(role), "missing role {role:?} in: {msg}");
        assert!(
            msg.contains(expected_type),
            "missing type {expected_type:?} in: {msg}"
        );
    };

    // 1. Sync `on` payload mismatch.
    let ctx = Context::new();
    ctx.on::<SyncIntPayload, _>(|_| Ok(()), EventOptions::default())
        .unwrap();
    let msg = ctx
        .emit::<SyncStrPayload>(&"bad".into())
        .unwrap_err()
        .to_string();
    assert_diag(
        &msg,
        SyncIntPayload::NAME,
        "payload",
        std::any::type_name::<i32>(),
    );

    // 2. Async `on_async` payload mismatch.
    let ctx = Context::new();
    ctx.events()
        .on_async::<AsyncIntPayload, _>(|_| Box::pin(async { Ok(()) }), EventOptions::default())
        .unwrap();
    let msg = ctx
        .events()
        .emit_async::<AsyncStrPayload>(Arc::new("bad".into()))
        .await
        .unwrap_err()
        .to_string();
    assert_diag(
        &msg,
        AsyncIntPayload::NAME,
        "payload",
        std::any::type_name::<i32>(),
    );

    // 3. Sync `on_cascade` payload mismatch.
    let ctx = Context::new();
    ctx.events()
        .on_cascade::<CascadeIntPayload, _>(|_, next| next(), EventOptions::default())
        .unwrap();
    let msg = ctx
        .events()
        .cascade::<CascadeStrPayload, _>(&"bad".into(), || Ok(()))
        .unwrap_err()
        .to_string();
    assert_diag(
        &msg,
        CascadeIntPayload::NAME,
        "payload",
        std::any::type_name::<i32>(),
    );

    // 4. Sync `on_cascade` next() output mismatch.
    let ctx = Context::new();
    ctx.events()
        .on_cascade::<CascadeIntOut, _>(|_, next| next(), EventOptions::default())
        .unwrap();
    let msg = ctx
        .events()
        .cascade::<CascadeStrOut, _>(&(), || Ok("wrong".into()))
        .unwrap_err()
        .to_string();
    assert_diag(
        &msg,
        CascadeIntOut::NAME,
        "cascade output",
        std::any::type_name::<i32>(),
    );

    // 5. Async `on_cascade_async` payload mismatch.
    let ctx = Context::new();
    ctx.events()
        .on_cascade_async::<AsyncCascadeIntPayload, _>(|_, next| next(), EventOptions::default())
        .unwrap();
    let msg = ctx
        .events()
        .cascade_async::<AsyncCascadeStrPayload, _>(Arc::new("bad".into()), || {
            Box::pin(async { Ok(()) })
        })
        .await
        .unwrap_err()
        .to_string();
    assert_diag(
        &msg,
        AsyncCascadeIntPayload::NAME,
        "payload",
        std::any::type_name::<i32>(),
    );

    // 6. Async `on_cascade_async` next() output mismatch.
    let ctx = Context::new();
    ctx.events()
        .on_cascade_async::<AsyncCascadeIntOut, _>(|_, next| next(), EventOptions::default())
        .unwrap();
    let msg = ctx
        .events()
        .cascade_async::<AsyncCascadeStrOut, _>(Arc::new(()), || {
            Box::pin(async { Ok("wrong".into()) })
        })
        .await
        .unwrap_err()
        .to_string();
    assert_diag(
        &msg,
        AsyncCascadeIntOut::NAME,
        "cascade output",
        std::any::type_name::<i32>(),
    );

    // 7. Sync `bail` output mismatch.
    let ctx = Context::new();
    ctx.on::<SyncBailIntOut, _>(|_| Ok(Some(7)), EventOptions::default())
        .unwrap();
    let msg = ctx
        .events()
        .bail::<SyncBailStrOut, String>(&())
        .unwrap_err()
        .to_string();
    assert_diag(
        &msg,
        SyncBailStrOut::NAME,
        "bail output",
        std::any::type_name::<Option<String>>(),
    );

    // 8. Async `bail_async` output mismatch.
    let ctx = Context::new();
    ctx.events()
        .on_async::<AsyncBailIntOut, _>(
            |_| Box::pin(async { Ok(Some(7)) }),
            EventOptions::default(),
        )
        .unwrap();
    let msg = ctx
        .events()
        .bail_async::<AsyncBailStrOut, String>(Arc::new(()))
        .await
        .unwrap_err()
        .to_string();
    assert_diag(
        &msg,
        AsyncBailStrOut::NAME,
        "bail output",
        std::any::type_name::<Option<String>>(),
    );

    // 9. Sync `cascade` return output mismatch.
    let ctx = Context::new();
    ctx.events()
        .on_cascade::<CascadeIntOut, _>(|_, _next| Ok(42), EventOptions::default())
        .unwrap();
    let msg = ctx
        .events()
        .cascade::<CascadeStrOut, _>(&(), || Ok("unused".into()))
        .unwrap_err()
        .to_string();
    assert_diag(
        &msg,
        CascadeStrOut::NAME,
        "cascade output",
        std::any::type_name::<String>(),
    );

    // 10. Async `cascade_async` return output mismatch.
    let ctx = Context::new();
    ctx.events()
        .on_cascade_async::<AsyncCascadeIntOut, _>(
            |_, _next| Box::pin(async { Ok(42) }),
            EventOptions::default(),
        )
        .unwrap();
    let msg = ctx
        .events()
        .cascade_async::<AsyncCascadeStrOut, _>(Arc::new(()), || {
            Box::pin(async { Ok("unused".into()) })
        })
        .await
        .unwrap_err()
        .to_string();
    assert_diag(
        &msg,
        AsyncCascadeStrOut::NAME,
        "cascade output",
        std::any::type_name::<String>(),
    );
}
