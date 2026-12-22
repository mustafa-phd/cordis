use cordis_core::{
    AbortController, AsyncCascadeMode, CascadeMode, CascadeOptions, Component, Context, CoreError,
    CoreErrorKind, EffectOutput, EventKey, EventOptions,
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

struct SyncPipe;
impl EventKey for SyncPipe {
    const NAME: &'static str = "test/sync-pipe";
    type Mode = CascadeMode;
    type Payload = String;
    type Output = Vec<String>;
}

struct AsyncPipe;
impl EventKey for AsyncPipe {
    const NAME: &'static str = "test/async-pipe";
    type Mode = AsyncCascadeMode;
    type Payload = String;
    type Output = Vec<String>;
}

#[test]
fn pre_aborted_sync_cascade_skips_all_listeners_and_inner() {
    let root = Context::new();
    let controller = AbortController::new();
    controller.abort();
    assert!(controller.is_aborted());

    // 1. Even with zero listeners, pre-aborted cascade returns CoreError::aborted().
    let inner_ran = Arc::new(AtomicBool::new(false));
    let inner_flag = Arc::clone(&inner_ran);
    let err = root
        .events()
        .cascade_with_signal::<SyncPipe, _>(
            &"req".to_owned(),
            CascadeOptions::with_signal(controller.signal()),
            move || {
                inner_flag.store(true, Ordering::SeqCst);
                Ok(vec!["inner".to_owned()])
            },
        )
        .unwrap_err();
    assert_eq!(err, CoreError::aborted());
    assert!(!inner_ran.load(Ordering::SeqCst));

    // 2. With registered listeners, neither listeners nor inner run.
    let listener_ran = Arc::new(AtomicBool::new(false));
    let l_flag = Arc::clone(&listener_ran);
    let _d = root
        .events()
        .on_cascade::<SyncPipe, _>(
            move |_, next| {
                l_flag.store(true, Ordering::SeqCst);
                next()
            },
            EventOptions::default(),
        )
        .unwrap();

    let inner_flag = Arc::clone(&inner_ran);
    let err = root
        .events()
        .cascade_with_signal::<SyncPipe, _>(
            &"req".to_owned(),
            CascadeOptions::with_signal(controller.signal()),
            move || {
                inner_flag.store(true, Ordering::SeqCst);
                Ok(vec!["inner".to_owned()])
            },
        )
        .unwrap_err();
    assert_eq!(err, CoreError::aborted());
    assert!(!listener_ran.load(Ordering::SeqCst));
    assert!(!inner_ran.load(Ordering::SeqCst));
}

#[tokio::test]
async fn pre_aborted_async_cascade_skips_all_listeners_and_inner() {
    let root = Context::new();
    let controller = AbortController::new();
    controller.abort();

    let listener_ran = Arc::new(AtomicBool::new(false));
    let inner_ran = Arc::new(AtomicBool::new(false));

    let l_flag = Arc::clone(&listener_ran);
    let _d = root
        .events()
        .on_cascade_async::<AsyncPipe, _>(
            move |_, next| {
                l_flag.store(true, Ordering::SeqCst);
                next()
            },
            EventOptions::default(),
        )
        .unwrap();

    let inner_flag = Arc::clone(&inner_ran);
    let err = root
        .events()
        .cascade_async_with_signal::<AsyncPipe, _>(
            Arc::new("req".to_owned()),
            CascadeOptions::with_signal(controller.signal()),
            move || {
                Box::pin(async move {
                    inner_flag.store(true, Ordering::SeqCst);
                    Ok(vec!["inner".to_owned()])
                })
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err, CoreError::aborted());
    assert!(!listener_ran.load(Ordering::SeqCst));
    assert!(!inner_ran.load(Ordering::SeqCst));
}

#[test]
fn mid_chain_sync_abort_stops_downstream_listener_and_inner() {
    let root = Context::new();
    let controller = AbortController::new();
    let l2_ran = Arc::new(AtomicBool::new(false));
    let inner_ran = Arc::new(AtomicBool::new(false));

    let ctrl_l1 = controller.clone();
    let _d1 = root
        .events()
        .on_cascade_with_signal::<SyncPipe, _>(
            move |_, sig, next| {
                assert!(sig.is_some_and(|s| !s.is_aborted()));
                ctrl_l1.abort();
                assert!(sig.is_some_and(|s| s.is_aborted()));
                next()
            },
            EventOptions::default(),
        )
        .unwrap();

    let l2_flag = Arc::clone(&l2_ran);
    let _d2 = root
        .events()
        .on_cascade::<SyncPipe, _>(
            move |_, next| {
                l2_flag.store(true, Ordering::SeqCst);
                next()
            },
            EventOptions::default(),
        )
        .unwrap();

    let inner_flag = Arc::clone(&inner_ran);
    let err = root
        .events()
        .cascade_with_signal::<SyncPipe, _>(
            &"req".to_owned(),
            CascadeOptions::with_signal(controller.signal()),
            move || {
                inner_flag.store(true, Ordering::SeqCst);
                Ok(vec!["inner".to_owned()])
            },
        )
        .unwrap_err();

    assert_eq!(err, CoreError::aborted());
    assert!(!l2_ran.load(Ordering::SeqCst));
    assert!(!inner_ran.load(Ordering::SeqCst));
}

#[tokio::test]
async fn mid_chain_async_abort_stops_downstream_listener_and_inner() {
    let root = Context::new();
    let controller = AbortController::new();
    let l2_ran = Arc::new(AtomicBool::new(false));
    let inner_ran = Arc::new(AtomicBool::new(false));

    let ctrl_l1 = controller.clone();
    let _d1 = root
        .events()
        .on_cascade_async_with_signal::<AsyncPipe, _>(
            move |_, sig, next| {
                let ctrl = ctrl_l1.clone();
                Box::pin(async move {
                    assert!(sig.as_ref().is_some_and(|s| !s.is_aborted()));
                    ctrl.abort();
                    assert!(sig.as_ref().is_some_and(|s| s.is_aborted()));
                    next().await
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    let l2_flag = Arc::clone(&l2_ran);
    let _d2 = root
        .events()
        .on_cascade_async::<AsyncPipe, _>(
            move |_, next| {
                l2_flag.store(true, Ordering::SeqCst);
                next()
            },
            EventOptions::default(),
        )
        .unwrap();

    let inner_flag = Arc::clone(&inner_ran);
    let err = root
        .events()
        .cascade_async_with_signal::<AsyncPipe, _>(
            Arc::new("req".to_owned()),
            CascadeOptions::with_signal(controller.signal()),
            move || {
                Box::pin(async move {
                    inner_flag.store(true, Ordering::SeqCst);
                    Ok(vec!["inner".to_owned()])
                })
            },
        )
        .await
        .unwrap_err();

    assert_eq!(err, CoreError::aborted());
    assert!(!l2_ran.load(Ordering::SeqCst));
    assert!(!inner_ran.load(Ordering::SeqCst));
}

#[tokio::test]
async fn fiber_signal_cancels_cascade_when_fiber_disposes() {
    let root = Context::new();
    let comp = Component::new(|_| Ok(EffectOutput::None)).with_name("RequestOwner");
    let fiber = root.use_component(comp).unwrap();
    fiber.await_active().await.unwrap();

    let sig = fiber.signal();
    assert!(!sig.is_aborted());

    let inner_ran = Arc::new(AtomicBool::new(false));
    let fiber_for_l1 = fiber.clone();
    let _d1 = root
        .events()
        .on_cascade_async_with_signal::<AsyncPipe, _>(
            move |_, signal, next| {
                let f = fiber_for_l1.clone();
                Box::pin(async move {
                    // Dispose fiber mid-chain, triggering its AbortSignal.
                    f.dispose().await.unwrap();
                    assert!(signal.as_ref().is_some_and(|s| s.is_aborted()));
                    next().await
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    let inner_flag = Arc::clone(&inner_ran);
    let err = root
        .events()
        .cascade_async_with_signal::<AsyncPipe, _>(
            Arc::new("req".to_owned()),
            CascadeOptions::with_signal(sig),
            move || {
                Box::pin(async move {
                    inner_flag.store(true, Ordering::SeqCst);
                    Ok(vec!["inner".to_owned()])
                })
            },
        )
        .await
        .unwrap_err();

    assert_eq!(err, CoreError::aborted());
    assert!(!inner_ran.load(Ordering::SeqCst));
}

#[tokio::test]
async fn mixed_legacy_and_signal_aware_chains_compose_with_panic_and_duplicate_next_guards() {
    let root = Context::new();
    let observed_signal = Arc::new(Mutex::new(Vec::<bool>::new()));

    // Sync mixed chain: legacy -> signal-aware -> inner.
    let _s1 = root
        .events()
        .on_cascade::<SyncPipe, _>(
            |_, next| {
                let mut v = next()?;
                v.push("legacy".to_owned());
                Ok(v)
            },
            EventOptions::default(),
        )
        .unwrap();

    let obs_sync = Arc::clone(&observed_signal);
    let _s2 = root
        .events()
        .on_cascade_with_signal::<SyncPipe, _>(
            move |_, sig, next| {
                obs_sync.lock().unwrap().push(sig.is_some());
                let mut v = next()?;
                v.push("signal_aware".to_owned());
                Ok(v)
            },
            EventOptions::default(),
        )
        .unwrap();

    // Without signal
    let out_no_sig = root
        .events()
        .cascade::<SyncPipe, _>(&"x".to_owned(), || Ok(vec!["inner".to_owned()]))
        .unwrap();
    assert_eq!(out_no_sig, vec!["inner", "signal_aware", "legacy"]);

    // With unaborted signal
    let ctrl = AbortController::new();
    let out_with_sig = root
        .events()
        .cascade_with_signal::<SyncPipe, _>(
            &"x".to_owned(),
            CascadeOptions::with_signal(ctrl.signal()),
            || Ok(vec!["inner".to_owned()]),
        )
        .unwrap();
    assert_eq!(out_with_sig, vec!["inner", "signal_aware", "legacy"]);
    assert_eq!(*observed_signal.lock().unwrap(), vec![false, true]);

    // Async mixed chain: legacy -> signal-aware -> inner.
    let _a1 = root
        .events()
        .on_cascade_async::<AsyncPipe, _>(
            |_, next| {
                Box::pin(async move {
                    let mut v = next().await?;
                    v.push("async_legacy".to_owned());
                    Ok(v)
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    let seen_async_sig = Arc::new(AtomicUsize::new(0));
    let seen_cb = Arc::clone(&seen_async_sig);
    let _a2 = root
        .events()
        .on_cascade_async_with_signal::<AsyncPipe, _>(
            move |_, sig, next| {
                let seen = Arc::clone(&seen_cb);
                Box::pin(async move {
                    if sig.is_some() {
                        seen.fetch_add(1, Ordering::SeqCst);
                    }
                    let mut v = next().await?;
                    v.push("async_signal_aware".to_owned());
                    Ok(v)
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    let async_out = root
        .events()
        .cascade_async_with_signal::<AsyncPipe, _>(
            Arc::new("x".to_owned()),
            CascadeOptions::with_signal(ctrl.signal()),
            || Box::pin(async { Ok(vec!["inner".to_owned()]) }),
        )
        .await
        .unwrap();
    assert_eq!(
        async_out,
        vec!["inner", "async_signal_aware", "async_legacy"]
    );
    assert_eq!(seen_async_sig.load(Ordering::SeqCst), 1);

    // Duplicate `next()` detection on signal-aware sync listener.
    let root2 = Context::new();
    let _dup = root2
        .events()
        .on_cascade_with_signal::<SyncPipe, _>(
            |_, _, next| {
                let _ = next()?;
                next()
            },
            EventOptions::default(),
        )
        .unwrap();
    let dup_err = root2
        .events()
        .cascade_with_signal::<SyncPipe, _>(&"x".to_owned(), CascadeOptions::default(), || {
            Ok(vec![])
        })
        .unwrap_err();
    assert!(dup_err.to_string().contains("multiple times"));

    // Panic isolation on signal-aware sync & async listeners.
    let root3 = Context::new();
    let _p_sync = root3
        .events()
        .on_cascade_with_signal::<SyncPipe, _>(
            |_, _, _| panic!("signal sync boom"),
            EventOptions::default(),
        )
        .unwrap();
    let p_err = root3
        .events()
        .cascade_with_signal::<SyncPipe, _>(&"x".to_owned(), CascadeOptions::default(), || {
            Ok(vec![])
        })
        .unwrap_err();
    assert!(matches!(p_err.kind(), CoreErrorKind::Panic(m) if m.contains("signal sync boom")));

    let _p_async = root3
        .events()
        .on_cascade_async_with_signal::<AsyncPipe, _>(
            |_, _, _| Box::pin(async { panic!("signal async boom") }),
            EventOptions::default(),
        )
        .unwrap();
    let pa_err = root3
        .events()
        .cascade_async_with_signal::<AsyncPipe, _>(
            Arc::new("x".to_owned()),
            CascadeOptions::default(),
            || Box::pin(async { Ok(vec![]) }),
        )
        .await
        .unwrap_err();
    assert!(matches!(pa_err.kind(), CoreErrorKind::Panic(m) if m.contains("signal async boom")));
}
