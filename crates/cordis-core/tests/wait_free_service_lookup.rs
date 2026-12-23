use std::error::Error;
use std::hint::black_box;
use std::mem::size_of;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Instant;

use cordis_core::{
    AccessError, AccessErrorKind, Component, Context, EffectOutput, RealmId, Scoped, Service,
};

#[derive(Debug)]
struct BenchService {
    version: u64,
}

impl Service for BenchService {
    const NAME: &'static str = "bench-service";
    type Metadata = ();
}

#[derive(Debug)]
struct InnerSvc(&'static str);

impl Service for InnerSvc {
    const NAME: &'static str = "wf-inner";
    type Metadata = ();
}

#[derive(Debug)]
struct OuterSvc;

impl Service for OuterSvc {
    const NAME: &'static str = "wf-outer";
    type Metadata = ();
}

#[test]
fn access_error_and_result_scoped_sizes_are_compact() {
    assert_eq!(size_of::<AccessError>(), 8);
    assert_eq!(size_of::<Scoped<BenchService>>(), 32);
    assert_eq!(size_of::<Result<Scoped<BenchService>, AccessError>>(), 32);
}

#[test]
fn access_error_preserves_fields_display_error_and_postcard_roundtrip() {
    let cases = [
        AccessError::not_injected("svc.a"),
        AccessError::inactive_context("svc.b"),
        AccessError::not_provided("svc.c"),
        AccessError::cannot_set_without_provide("svc.d"),
        AccessError::cannot_set_in_multiple_fibers("svc.e"),
        AccessError::already_registered("svc.f", "OwnerFiber"),
        AccessError::type_mismatch("svc.g", "u64"),
    ];
    for err in cases {
        assert!(!err.service.is_empty());
        assert!(!err.message.is_empty());
        assert_eq!(err.to_string(), err.message);
        let dyn_err: &dyn Error = &err;
        assert_eq!(dyn_err.to_string(), err.message);

        let bytes = postcard::to_allocvec(&err).expect("serialize AccessError");
        let decoded: AccessError = postcard::from_bytes(&bytes).expect("deserialize AccessError");
        assert_eq!(decoded, err);
        assert_eq!(decoded.kind, err.kind);
        assert_eq!(decoded.service, err.service);
        assert_eq!(decoded.message, err.message);
    }

    let inner = AccessError::not_provided("svc.z").into_inner();
    assert_eq!(inner.kind, AccessErrorKind::NotProvided);
    assert_eq!(inner.service, "svc.z");
}

#[tokio::test]
async fn lean_scoped_preserves_def_site_use_site_caller_and_shadow() {
    let root = Context::new();
    let _d = root.provide(Arc::new(BenchService { version: 1 })).unwrap();

    // Same-context root lookup: def_site and caller delegate to use_site.
    let s = root.service::<BenchService>().unwrap();
    assert!(s.def_site().ptr_eq(&root));
    assert!(s.use_site().ptr_eq(&root));
    assert!(s.caller().ptr_eq(&root));
    assert_eq!(s.version, 1);

    let cloned = s.clone();
    assert!(cloned.def_site().ptr_eq(&root));
    assert!(cloned.caller().ptr_eq(&root));

    let extended = s.extend(Arc::new(42u32));
    assert_eq!(*extended, 42);
    assert!(extended.def_site().ptr_eq(&root));
    assert!(extended.caller().ptr_eq(&root));
    assert!(format!("{extended:?}").contains("Scoped"));

    // Distinct provider + consumer + shadow context.
    let inner_fiber = root
        .use_component(Component::new(|ctx| {
            ctx.provide(Arc::new(InnerSvc("ok")))?;
            Ok(EffectOutput::None)
        }))
        .unwrap();
    inner_fiber.await_active().await.unwrap();

    let outer_fiber = root
        .use_component(
            Component::new(|ctx| {
                ctx.provide(Arc::new(OuterSvc))?;
                Ok(EffectOutput::None)
            })
            .with_inject([InnerSvc::NAME]),
        )
        .unwrap();
    outer_fiber.await_active().await.unwrap();

    let outer = root.service::<OuterSvc>().unwrap();
    assert!(outer.def_site().ptr_eq(&outer_fiber.ctx()));
    assert!(outer.use_site().ptr_eq(&root));
    assert!(outer.caller().ptr_eq(&root));

    let inner_via_shadow = outer.shadow_ctx().service::<InnerSvc>().unwrap();
    assert_eq!(inner_via_shadow.0, "ok");
    assert!(inner_via_shadow.def_site().ptr_eq(&inner_fiber.ctx()));
    assert!(inner_via_shadow.use_site().fiber().is_root());
    assert!(inner_via_shadow.caller().ptr_eq(&outer_fiber.ctx()));
}

#[tokio::test]
async fn concurrent_multithreaded_lookup_and_mutation_with_isolation_and_child_cache() {
    let root = Context::new();
    let provider = root
        .use_component(
            Component::new(|ctx| {
                ctx.provide(Arc::new(BenchService { version: 1 }))?;
                Ok(EffectOutput::None)
            })
            .with_name("ConcurrentProvider"),
        )
        .unwrap();
    provider.await_active().await.unwrap();

    // Isolated realm with a distinct value that must never leak to root or child.
    let iso_ctx = root.isolate::<BenchService>(Some(RealmId::new()));
    let _iso_disp = iso_ctx
        .provide(Arc::new(BenchService { version: 999_999 }))
        .unwrap();

    // Warm child fiber chain of depth 8.
    let mut leaf = root.clone();
    for depth in 0..8 {
        let mut comp = Component::new(|_| Ok(EffectOutput::None)).with_name(format!("C{depth}"));
        if depth == 7 {
            comp = comp.with_inject([BenchService::NAME]);
        }
        let f = leaf.use_component(comp).unwrap();
        f.await_active().await.unwrap();
        leaf = f.ctx();
    }
    assert_eq!(leaf.service::<BenchService>().unwrap().version, 1);

    let stop = Arc::new(AtomicBool::new(false));
    let total_reads = Arc::new(AtomicUsize::new(0));
    let barrier = Arc::new(Barrier::new(9));

    let mut handles = Vec::with_capacity(8);
    for tid in 0..8usize {
        let r = root.clone();
        let l = leaf.clone();
        let iso = iso_ctx.clone();
        let stop_c = Arc::clone(&stop);
        let reads_c = Arc::clone(&total_reads);
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            bar.wait();
            let mut local = 0usize;
            while !stop_c.load(Ordering::Relaxed) {
                let target = if tid % 2 == 0 { &r } else { &l };
                match target.service::<BenchService>() {
                    Ok(svc) => {
                        assert!(
                            svc.version >= 1 && svc.version <= 10_000,
                            "unexpected version {} (isolation leak?)",
                            svc.version
                        );
                    }
                    Err(err) => {
                        // Acceptable during dispose/re-provide transition; verify postcard roundtrip.
                        assert!(matches!(
                            err.kind,
                            AccessErrorKind::NotProvided | AccessErrorKind::InactiveContext
                        ));
                        if local.is_multiple_of(64) {
                            let bytes = postcard::to_allocvec(&err).unwrap();
                            let dec: AccessError = postcard::from_bytes(&bytes).unwrap();
                            assert_eq!(dec, err);
                        }
                    }
                }
                if local.is_multiple_of(32) {
                    let iso_svc = iso.service::<BenchService>().unwrap();
                    assert_eq!(iso_svc.version, 999_999);
                }
                local += 1;
            }
            reads_c.fetch_add(local, Ordering::Relaxed);
        }));
    }

    barrier.wait();

    // Mutate via set_service while 8 threads read concurrently.
    let provider_ctx = provider.ctx();
    for v in 2..=200u64 {
        provider_ctx
            .set_service(Arc::new(BenchService { version: v }))
            .unwrap();
    }

    // Dispose and re-provide while readers are active.
    provider.dispose().await.unwrap();
    let replacement = root
        .use_component(
            Component::new(|ctx| {
                ctx.provide(Arc::new(BenchService { version: 500 }))?;
                Ok(EffectOutput::None)
            })
            .with_name("ReplacementProvider"),
        )
        .unwrap();
    replacement.await_active().await.unwrap();

    // Let readers observe the replacement.
    for v in 501..=600u64 {
        replacement
            .ctx()
            .set_service(Arc::new(BenchService { version: v }))
            .unwrap();
    }

    stop.store(true, Ordering::Relaxed);
    for h in handles {
        h.join().unwrap();
    }

    assert!(total_reads.load(Ordering::Relaxed) > 0);
    assert_eq!(root.service::<BenchService>().unwrap().version, 600);
    assert_eq!(leaf.service::<BenchService>().unwrap().version, 600);
    assert_eq!(iso_ctx.service::<BenchService>().unwrap().version, 999_999);
}

#[test]
#[ignore = "release benchmark: run with cargo test -p cordis-core --release --test wait_free_service_lookup -- --ignored --nocapture"]
fn bench_wait_free_service_lookup_single_and_8_threads() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let (root, leaf) = rt.block_on(async {
        let root = Context::new();
        for i in 0..63u32 {
            let _ = root.provide_named(format!("filler-{i}"), Arc::new(i));
        }
        let _d = root.provide(Arc::new(BenchService { version: 7 })).unwrap();

        let mut leaf = root.clone();
        for depth in 0..32 {
            let mut comp =
                Component::new(|_| Ok(EffectOutput::None)).with_name(format!("BenchDepth{depth}"));
            if depth == 31 {
                comp = comp.with_inject([BenchService::NAME]);
            }
            let f = leaf.use_component(comp).unwrap();
            f.await_active().await.unwrap();
            leaf = f.ctx();
        }
        // Warm child admission cache.
        assert_eq!(leaf.service::<BenchService>().unwrap().version, 7);
        (root, leaf)
    });

    const ST_ITERS: u64 = 2_000_000;
    const MT_THREADS: usize = 8;
    const MT_ITERS_PER_THREAD: u64 = 1_000_000;

    // Single-threaded root
    let t0 = Instant::now();
    for _ in 0..ST_ITERS {
        let svc = root.service::<BenchService>().unwrap();
        black_box(svc.version);
    }
    let st_root = t0.elapsed();
    let st_root_ns = st_root.as_nanos() as f64 / ST_ITERS as f64;

    // Single-threaded warm child
    let t1 = Instant::now();
    for _ in 0..ST_ITERS {
        let svc = leaf.service::<BenchService>().unwrap();
        black_box(svc.version);
    }
    let st_child = t1.elapsed();
    let st_child_ns = st_child.as_nanos() as f64 / ST_ITERS as f64;

    // 8-thread root
    let bar = Arc::new(Barrier::new(MT_THREADS));
    let t2 = Instant::now();
    let mut handles = Vec::with_capacity(MT_THREADS);
    for _ in 0..MT_THREADS {
        let r = root.clone();
        let b = Arc::clone(&bar);
        handles.push(thread::spawn(move || {
            b.wait();
            for _ in 0..MT_ITERS_PER_THREAD {
                let svc = r.service::<BenchService>().unwrap();
                black_box(svc.version);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let mt_root = t2.elapsed();
    let mt_root_total = (MT_THREADS as u64 * MT_ITERS_PER_THREAD) as f64;
    let mt_root_mops = mt_root_total / mt_root.as_secs_f64() / 1e6;
    let mt_root_ns = (mt_root.as_nanos() as f64 * MT_THREADS as f64) / mt_root_total;

    // 8-thread warm child
    let bar2 = Arc::new(Barrier::new(MT_THREADS));
    let t3 = Instant::now();
    let mut handles2 = Vec::with_capacity(MT_THREADS);
    for _ in 0..MT_THREADS {
        let l = leaf.clone();
        let b = Arc::clone(&bar2);
        handles2.push(thread::spawn(move || {
            b.wait();
            for _ in 0..MT_ITERS_PER_THREAD {
                let svc = l.service::<BenchService>().unwrap();
                black_box(svc.version);
            }
        }));
    }
    for h in handles2 {
        h.join().unwrap();
    }
    let mt_child = t3.elapsed();
    let mt_child_mops = mt_root_total / mt_child.as_secs_f64() / 1e6;
    let mt_child_ns = (mt_child.as_nanos() as f64 * MT_THREADS as f64) / mt_root_total;

    eprintln!(
        "wait-free lookup benchmark:\n  1T root:  {st_root_ns:.2} ns/call ({:.2} Mops/s)\n  1T child: {st_child_ns:.2} ns/call ({:.2} Mops/s)\n  8T root:  {mt_root_ns:.2} ns/call ({mt_root_mops:.2} Mops/s)\n  8T child: {mt_child_ns:.2} ns/call ({mt_child_mops:.2} Mops/s)",
        1e3 / st_root_ns,
        1e3 / st_child_ns,
    );
}

#[derive(Debug)]
struct TypedTargetSvc {
    label: &'static str,
}

impl Service for TypedTargetSvc {
    const NAME: &'static str = "typed-target-svc";
    type Metadata = ();
}

#[tokio::test]
async fn named_service_registrations_do_not_hijack_typed_lookups() {
    let root = Context::new();

    // 1. provide_named("other", ...), provide_factory_named("other-factory", ...),
    //    provide_transient_named("other-transient", ...), and set_named("other", ...)
    //    must NEVER hijack typed lookups when canonical Service::NAME is absent.
    let other_disp = root
        .provide_named("other", Arc::new(TypedTargetSvc { label: "other-v1" }))
        .unwrap();
    let other_factory_disp = root
        .provide_factory_named("other-factory", |_| {
            Arc::new(TypedTargetSvc {
                label: "other-factory",
            })
        })
        .unwrap();
    let other_transient_disp = root
        .provide_transient_named("other-transient", |_| {
            Arc::new(TypedTargetSvc {
                label: "other-transient",
            })
        })
        .unwrap();

    assert_eq!(
        root.service::<TypedTargetSvc>().unwrap_err().kind,
        AccessErrorKind::NotProvided
    );
    assert!(root.optional_service::<TypedTargetSvc>().unwrap().is_none());
    assert!(root.get_service::<TypedTargetSvc>().is_none());

    // Updating the named registration via set_named must also not pollute typed caches.
    root.set_named("other", Arc::new(TypedTargetSvc { label: "other-v2" }))
        .unwrap();
    assert_eq!(
        root.service::<TypedTargetSvc>().unwrap_err().kind,
        AccessErrorKind::NotProvided
    );
    assert!(root.optional_service::<TypedTargetSvc>().unwrap().is_none());
    assert!(root.get_service::<TypedTargetSvc>().is_none());
    assert_eq!(
        root.service_named::<TypedTargetSvc>("other").unwrap().label,
        "other-v2"
    );

    // 2. Registering canonical Service::NAME works alongside named registrations,
    //    and subsequent named mutations/disposals never overwrite or evict it.
    let canonical_disp = root
        .provide(Arc::new(TypedTargetSvc {
            label: "canonical-v1",
        }))
        .unwrap();
    assert_eq!(
        root.service::<TypedTargetSvc>().unwrap().label,
        "canonical-v1"
    );
    assert_eq!(
        root.optional_service::<TypedTargetSvc>()
            .unwrap()
            .unwrap()
            .label,
        "canonical-v1"
    );
    assert_eq!(
        root.get_service::<TypedTargetSvc>().unwrap().label,
        "canonical-v1"
    );

    root.set_named("other", Arc::new(TypedTargetSvc { label: "other-v3" }))
        .unwrap();
    let other_extra_disp = root
        .provide_named("other-after", Arc::new(TypedTargetSvc { label: "after" }))
        .unwrap();
    assert_eq!(
        root.service::<TypedTargetSvc>().unwrap().label,
        "canonical-v1"
    );
    assert_eq!(
        root.get_service::<TypedTargetSvc>().unwrap().label,
        "canonical-v1"
    );

    other_disp.dispose().await.unwrap();
    other_factory_disp.dispose().await.unwrap();
    other_transient_disp.dispose().await.unwrap();
    other_extra_disp.dispose().await.unwrap();
    assert_eq!(
        root.service::<TypedTargetSvc>().unwrap().label,
        "canonical-v1"
    );

    // Updating canonical service via set_named(S::NAME, ...) must be visible to typed lookups.
    root.set_named(
        TypedTargetSvc::NAME,
        Arc::new(TypedTargetSvc {
            label: "canonical-v2",
        }),
    )
    .unwrap();
    assert_eq!(
        root.service::<TypedTargetSvc>().unwrap().label,
        "canonical-v2"
    );
    assert_eq!(
        root.get_service::<TypedTargetSvc>().unwrap().label,
        "canonical-v2"
    );

    canonical_disp.dispose().await.unwrap();
    assert!(root.get_service::<TypedTargetSvc>().is_none());
}

#[tokio::test]
async fn provide_named_with_canonical_service_name_remains_reachable_by_typed_lookup() {
    let root = Context::new();
    let disp = root
        .provide_named(
            TypedTargetSvc::NAME,
            Arc::new(TypedTargetSvc {
                label: "named-canonical-v1",
            }),
        )
        .unwrap();

    // Root typed lookups resolve via by_realm fallback.
    assert_eq!(
        root.service::<TypedTargetSvc>().unwrap().label,
        "named-canonical-v1"
    );
    assert_eq!(
        root.optional_service::<TypedTargetSvc>()
            .unwrap()
            .unwrap()
            .label,
        "named-canonical-v1"
    );
    assert_eq!(
        root.get_service::<TypedTargetSvc>().unwrap().label,
        "named-canonical-v1"
    );

    // Child consumer with inject also resolves cleanly across repeated lookups.
    let consumer = root
        .use_component(
            Component::new(|_| Ok(EffectOutput::None)).with_inject([TypedTargetSvc::NAME]),
        )
        .unwrap();
    consumer.await_active().await.unwrap();
    assert_eq!(
        consumer.ctx().service::<TypedTargetSvc>().unwrap().label,
        "named-canonical-v1"
    );
    assert_eq!(
        consumer.ctx().service::<TypedTargetSvc>().unwrap().label,
        "named-canonical-v1"
    );

    // Updating via typed set_service and disposing must remain consistent without leaking typed cache entries.
    root.set_service(Arc::new(TypedTargetSvc {
        label: "named-canonical-v2",
    }))
    .unwrap();
    assert_eq!(
        root.service::<TypedTargetSvc>().unwrap().label,
        "named-canonical-v2"
    );
    assert_eq!(
        consumer.ctx().service::<TypedTargetSvc>().unwrap().label,
        "named-canonical-v2"
    );

    disp.dispose().await.unwrap();
    assert!(root.get_service::<TypedTargetSvc>().is_none());
    assert_eq!(
        root.service::<TypedTargetSvc>().unwrap_err().kind,
        AccessErrorKind::NotProvided
    );
}
