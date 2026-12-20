use cordis_core::{
    CascadeMode, Component, Context, CoreError, Disposable, EffectOutput, EventKey, EventOptions,
    Inject, Service, SyncMode,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

struct OrderEvent;
impl EventKey for OrderEvent {
    const NAME: &'static str = "regression/order";
    type Mode = SyncMode;
    type Payload = usize;
    type Output = ();
}

struct BailOrderEvent;
impl EventKey for BailOrderEvent {
    const NAME: &'static str = "regression/bail_order";
    type Mode = SyncMode;
    type Payload = usize;
    type Output = Option<usize>;
}

struct CascadeOrderEvent;
impl EventKey for CascadeOrderEvent {
    const NAME: &'static str = "regression/cascade_order";
    type Mode = CascadeMode;
    type Payload = ();
    type Output = Vec<String>;
}

struct SharedSvc {
    version: usize,
}

impl Service for SharedSvc {
    const NAME: &'static str = "shared_svc";
    type Metadata = ();
}

#[test]
fn strict_prepend_and_append_order_across_interleaved_updates() {
    let root = Context::new();
    let log = Arc::new(Mutex::new(Vec::<String>::new()));

    let register = |label: &str, prepend: bool| {
        let log = Arc::clone(&log);
        let label = label.to_owned();
        root.on::<OrderEvent, _>(
            move |_| {
                log.lock().unwrap().push(label.clone());
                Ok(())
            },
            EventOptions {
                prepend,
                global: false,
            },
        )
        .unwrap()
    };

    let mut disposables: Vec<(&str, Disposable)> = vec![
        ("a1", register("a1", false)),
        ("p1", register("p1", true)),
        ("a2", register("a2", false)),
        ("p2", register("p2", true)),
        ("a3", register("a3", false)),
        ("p3", register("p3", true)),
    ];

    root.emit::<OrderEvent>(&1).unwrap();
    assert_eq!(
        *log.lock().unwrap(),
        vec!["p3", "p2", "p1", "a1", "a2", "a3"]
    );

    // Dispose a middle prepend ("p2") and a middle append ("a2"), then add more.
    log.lock().unwrap().clear();
    disposables.retain(|(name, d)| {
        if *name == "p2" || *name == "a2" {
            d.dispose_sync().unwrap();
            false
        } else {
            true
        }
    });
    disposables.push(("p4", register("p4", true)));
    disposables.push(("a4", register("a4", false)));

    root.emit::<OrderEvent>(&2).unwrap();
    assert_eq!(
        *log.lock().unwrap(),
        vec!["p4", "p3", "p1", "a1", "a3", "a4"]
    );

    // Verify bail respects prepend order and short-circuits on the first Some.
    let bail_hits = Arc::new(Mutex::new(Vec::new()));
    let bh1 = Arc::clone(&bail_hits);
    let _b1 = root
        .events()
        .on::<BailOrderEvent, _>(
            move |_| {
                bh1.lock().unwrap().push("append");
                Ok(Some(1))
            },
            EventOptions::default(),
        )
        .unwrap();
    let bh2 = Arc::clone(&bail_hits);
    let _b2 = root
        .events()
        .on::<BailOrderEvent, _>(
            move |_| {
                bh2.lock().unwrap().push("prepend");
                Ok(Some(2))
            },
            EventOptions::prepend(),
        )
        .unwrap();
    assert_eq!(
        root.events().bail::<BailOrderEvent, _>(&0).unwrap(),
        Some(2)
    );
    assert_eq!(*bail_hits.lock().unwrap(), vec!["prepend"]);

    // Verify cascade respects prepend order.
    let _c1 = root
        .events()
        .on_cascade::<CascadeOrderEvent, _>(
            |_, next| {
                let mut v = next()?;
                v.push("append".to_owned());
                Ok(v)
            },
            EventOptions::default(),
        )
        .unwrap();
    let _c2 = root
        .events()
        .on_cascade::<CascadeOrderEvent, _>(
            |_, next| {
                let mut v = next()?;
                v.push("prepend".to_owned());
                Ok(v)
            },
            EventOptions::prepend(),
        )
        .unwrap();
    let cascade_out = root
        .events()
        .cascade::<CascadeOrderEvent, _>(&(), || Ok(vec!["inner".to_owned()]))
        .unwrap();
    assert_eq!(cascade_out, vec!["inner", "append", "prepend"]);

    // Removing all OrderEvent listeners cleans up the bucket completely.
    for (_, d) in disposables {
        d.dispose_sync().unwrap();
    }
    assert_eq!(root.events().listener_count(OrderEvent::NAME), 0);
    assert!(!root.events().has_hooks(OrderEvent::NAME));
    assert!(!root.events().has_bucket(OrderEvent::NAME));
}

#[test]
fn reentrant_unregister_and_register_during_emit() {
    let root = Context::new();
    let called = Arc::new(Mutex::new(Vec::<&'static str>::new()));

    let self_handle: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));
    let next_handle: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));
    let late_handle: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));

    let root_for_a = root.clone();
    let called_a = Arc::clone(&called);
    let self_a = Arc::clone(&self_handle);
    let next_a = Arc::clone(&next_handle);
    let late_a = Arc::clone(&late_handle);

    let d_a = root
        .on::<OrderEvent, _>(
            move |_| {
                called_a.lock().unwrap().push("a");
                // Re-entrantly unregister self and listener "b" during emit.
                if let Some(d) = self_a.lock().unwrap().take() {
                    d.dispose_sync()?;
                }
                if let Some(d) = next_a.lock().unwrap().take() {
                    d.dispose_sync()?;
                }
                // Re-entrantly register listener "c" during emit.
                let called_c = Arc::clone(&called_a);
                let d_c = root_for_a.on::<OrderEvent, _>(
                    move |_| {
                        called_c.lock().unwrap().push("c");
                        Ok(())
                    },
                    EventOptions::default(),
                )?;
                *late_a.lock().unwrap() = Some(d_c);
                Ok(())
            },
            EventOptions::default(),
        )
        .unwrap();
    *self_handle.lock().unwrap() = Some(d_a);

    let called_b = Arc::clone(&called);
    let d_b = root
        .on::<OrderEvent, _>(
            move |_| {
                called_b.lock().unwrap().push("b");
                Ok(())
            },
            EventOptions::default(),
        )
        .unwrap();
    *next_handle.lock().unwrap() = Some(d_b);

    let called_d = Arc::clone(&called);
    let _d_d = root
        .on::<OrderEvent, _>(
            move |_| {
                called_d.lock().unwrap().push("d");
                Ok(())
            },
            EventOptions::default(),
        )
        .unwrap();

    // First emit: "a" runs, removes itself and "b", registers "c"; "b" is skipped, "d" runs, "c" is not in the initial snapshot.
    root.emit::<OrderEvent>(&1).unwrap();
    assert_eq!(*called.lock().unwrap(), vec!["a", "d"]);

    // Second emit: snapshot was invalidated and rebuilt; only "d" and "c" run.
    called.lock().unwrap().clear();
    root.emit::<OrderEvent>(&2).unwrap();
    assert_eq!(*called.lock().unwrap(), vec!["d", "c"]);

    let late = late_handle.lock().unwrap().take();
    if let Some(d) = late {
        d.dispose_sync().unwrap();
    }
}

#[tokio::test]
async fn duplicate_dependent_fiber_suppression_and_multi_service_notify() {
    let root = Context::new();
    let svc_a = root.provide_named("svc_a", Arc::new(1usize)).unwrap();
    let svc_b = root.provide_named("svc_b", Arc::new(2usize)).unwrap();

    let exec_count = Arc::new(AtomicUsize::new(0));
    let ec = Arc::clone(&exec_count);
    let comp = Component::new(move |ctx| {
        let a = ctx.service_named::<usize>("svc_a")?;
        let b = ctx.service_named::<usize>("svc_b")?;
        assert_eq!(*a + *b, 3);
        ec.fetch_add(1, Ordering::SeqCst);
        Ok(EffectOutput::None)
    })
    .with_name("multi_dep")
    .with_inject(Inject::from(["svc_a", "svc_b"]));

    // Mount multiple fibers of the same component sharing both services.
    let mut fibers = Vec::new();
    for _ in 0..8 {
        fibers.push(root.use_component(comp.clone()).unwrap());
    }
    root.flush().await;
    assert_eq!(exec_count.load(Ordering::SeqCst), 8);

    // Runtime tracks each fiber once without duplicates.
    let runtime = root.components().get(&comp).unwrap();
    assert_eq!(runtime.fibers().len(), 8);

    // Notifying both services at once deduplicates fibers via HashSet without re-executing active fibers.
    root.services().notify(&["svc_a", "svc_b"]);
    root.flush().await;
    assert_eq!(exec_count.load(Ordering::SeqCst), 8);

    // Disposing both services releases all dependent fibers cleanly.
    svc_a.dispose().await.unwrap();
    svc_b.dispose().await.unwrap();
    root.flush().await;

    for fiber in fibers {
        fiber.dispose().await.unwrap();
    }
    assert!(root.components().get(&comp).is_none());
}

#[test]
fn concurrent_read_emit_and_service_resolution_safety() {
    let root = Context::new();
    let _svc_disp = root.provide(Arc::new(SharedSvc { version: 1 })).unwrap();

    let comp = Component::new(|_| Ok(EffectOutput::None)).with_name("reader_comp");
    let _fiber = root.use_component(comp.clone()).unwrap();

    let total_hits = Arc::new(AtomicUsize::new(0));
    let mut base_disposables = Vec::new();
    for _ in 0..8 {
        let hits = Arc::clone(&total_hits);
        base_disposables.push(
            root.on::<OrderEvent, _>(
                move |_| {
                    hits.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                },
                EventOptions::default(),
            )
            .unwrap(),
        );
    }

    let barrier = Arc::new(Barrier::new(5));
    let mut handles = Vec::new();

    // 4 concurrent reader/emitter threads
    for t in 0..4usize {
        let ctx = root.clone();
        let comp = comp.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for i in 0..500 {
                let svc = ctx.service::<SharedSvc>().unwrap();
                assert!(svc.version >= 1);
                assert!(ctx.services().has_property(SharedSvc::NAME));
                assert!(ctx.components().has(&comp));
                assert!(!ctx.components().is_empty());
                ctx.emit::<OrderEvent>(&(t * 1000 + i)).unwrap();
            }
        }));
    }

    // 1 writer thread concurrently updating service value and registering/unregistering listeners
    {
        let ctx = root.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for i in 0..100 {
                ctx.set_service(Arc::new(SharedSvc { version: i + 2 }))
                    .unwrap();
                let d = ctx
                    .on::<OrderEvent, _>(|_| Ok::<(), CoreError>(()), EventOptions::prepend())
                    .unwrap();
                d.dispose_sync().unwrap();
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    // At least 4 threads * 500 emits * 8 persistent listeners = 16,000 invocations.
    assert!(total_hits.load(Ordering::Relaxed) >= 4 * 500 * 8);

    for d in base_disposables {
        d.dispose_sync().unwrap();
    }
}
