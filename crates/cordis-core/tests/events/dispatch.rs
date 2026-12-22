use super::common::*;
use cordis_core::{
    AsyncCascadeMode, AsyncMode, CascadeMode, Component, Context, CoreError, EffectOutput,
    EventKey, EventOptions, SyncMode,
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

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
    assert!(root.events().has_hooks(NumEvent::NAME));
    d_d.dispose_sync().unwrap();
    assert!(!root.events().has_hooks(NumEvent::NAME));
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
    assert_eq!(agg.errors[0], "first failed");
    assert_eq!(agg.errors[1], "third failed");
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
        err.to_string().contains("next() called multiple times"),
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

    #[allow(dead_code)]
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
