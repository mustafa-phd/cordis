use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use cordis_core::chain::{Chain, Key};
use cordis_core::{Component, Context, EffectOutput, EventKey, EventOptions, Service, SyncMode};

struct ChurnEvent;
impl EventKey for ChurnEvent {
    const NAME: &'static str = "chain-arena/churn";
    type Mode = SyncMode;
    type Payload = u32;
    type Output = ();
}

struct OnceRecreateEvent;
impl EventKey for OnceRecreateEvent {
    const NAME: &'static str = "chain-arena/once-recreate";
    type Mode = SyncMode;
    type Payload = &'static str;
    type Output = ();
}

struct AlphaService(u32);
impl Service for AlphaService {
    const NAME: &'static str = "chain-arena-alpha";
    type Metadata = ();
}

struct BetaService(u32);
impl Service for BetaService {
    const NAME: &'static str = "chain-arena-beta";
    type Metadata = ();
}

fn collect_values<T: Copy>(chain: &Chain<T>) -> Vec<T> {
    chain.iter().map(|(_, &v)| v).collect()
}

// ---------------------------------------------------------------------------
// 1. Chain<T> arena: ordering, mutations, stale-key safety, and slot reuse
// ---------------------------------------------------------------------------

#[test]
fn chain_preserves_order_through_front_back_middle_removals_and_lifo_pop() {
    let mut chain = Chain::new();
    assert!(chain.is_empty());
    assert_eq!(chain.len(), 0);
    assert_eq!(chain.pop_back(), None);

    let k1 = chain.push_back(1);
    let k2 = chain.push_back(2);
    let k3 = chain.push_back(3);
    let k0 = chain.push_front(0);
    assert_eq!(chain.len(), 4);
    assert!(!chain.is_empty());
    assert_eq!(collect_values(&chain), vec![0, 1, 2, 3]);

    // get and get_mut
    assert_eq!(chain.get(k2), Some(&2));
    *chain.get_mut(k2).unwrap() = 20;
    assert_eq!(chain.get(k2), Some(&20));

    // IntoIterator for &Chain<T>
    let pairs: Vec<(Key, i32)> = (&chain).into_iter().map(|(k, &v)| (k, v)).collect();
    assert_eq!(pairs, vec![(k0, 0), (k1, 1), (k2, 20), (k3, 3)]);

    // Remove middle, head, then pop_back for LIFO tail drain
    assert_eq!(chain.remove(k2), Some(20));
    assert_eq!(collect_values(&chain), vec![0, 1, 3]);
    assert_eq!(chain.remove(k0), Some(0));
    assert_eq!(collect_values(&chain), vec![1, 3]);
    assert_eq!(chain.pop_back(), Some(3));
    assert_eq!(chain.pop_back(), Some(1));
    assert_eq!(chain.pop_back(), None);
    assert!(chain.is_empty());
    assert_eq!(chain.len(), 0);
}

#[test]
fn chain_stale_keys_and_foreign_keys_cannot_access_or_remove_reused_slots() {
    let mut chain = Chain::new();
    let old = chain.push_back("first");
    assert_eq!(chain.remove(old), Some("first"));

    let fresh = chain.push_back("second");
    assert_ne!(old, fresh);
    assert_ne!(old.as_u64(), fresh.as_u64());

    // Stale key must not read, mutate, or remove the reused slot
    assert_eq!(chain.get(old), None);
    assert_eq!(chain.get_mut(old), None);
    assert_eq!(chain.remove(old), None);
    assert_eq!(chain.get(fresh), Some(&"second"));
    assert_eq!(chain.len(), 1);

    // Out-of-bounds key from a larger chain must safely return None
    let mut bigger = Chain::new();
    let _ = bigger.push_back(10);
    let _ = bigger.push_back(20);
    let oob = bigger.push_back(30);
    assert_eq!(chain.get(oob), None);
    assert_eq!(chain.get_mut(oob), None);
    assert_eq!(chain.remove(oob), None);
    assert_eq!(chain.len(), 1);
}

#[test]
fn chain_high_churn_reuses_slots_without_unbounded_growth() {
    let mut chain = Chain::new();
    for round in 0..10_000u32 {
        let key = if round.is_multiple_of(2) {
            chain.push_back(round)
        } else {
            chain.push_front(round)
        };
        assert_eq!(chain.remove(key), Some(round));
    }
    assert!(chain.is_empty());
    assert_eq!(chain.slot_count(), 1);

    // Also verify bounded slot count under batch churn
    let mut keys = Vec::with_capacity(64);
    for _ in 0..100 {
        keys.clear();
        for i in 0..64u32 {
            keys.push(chain.push_back(i));
        }
        for k in keys.drain(..) {
            assert!(chain.remove(k).is_some());
        }
    }
    assert!(chain.is_empty());
    assert_eq!(chain.slot_count(), 64);
}

// ---------------------------------------------------------------------------
// 2. EventBus: once-listener bucket recreation ABA safety & high-churn scaling
// ---------------------------------------------------------------------------

#[tokio::test]
async fn event_bus_disposing_fired_once_listener_after_bucket_recreation_is_safe() {
    let root = Context::new();
    let emitter = root.events();
    let log = Arc::new(Mutex::new(Vec::<String>::new()));

    let log_once = Arc::clone(&log);
    let d_once = emitter
        .once::<OnceRecreateEvent, _>(
            move |msg| {
                log_once.lock().unwrap().push(format!("once:{msg}"));
                Ok(())
            },
            EventOptions::default(),
        )
        .unwrap();

    // Fire the `once` listener, emptying and removing the bucket.
    emitter.emit::<OnceRecreateEvent>(&"first").unwrap();
    assert!(!emitter.has_hooks(OnceRecreateEvent::NAME));
    assert_eq!(emitter.listener_count(OnceRecreateEvent::NAME), 0);

    // Register a brand-new listener on the same event name (recreates bucket with slot 0, ver 0).
    let log_fresh = Arc::clone(&log);
    let d_fresh = emitter
        .on::<OnceRecreateEvent, _>(
            move |msg| {
                log_fresh.lock().unwrap().push(format!("fresh:{msg}"));
                Ok(())
            },
            EventOptions::default(),
        )
        .unwrap();

    // Disposing the already-fired `once` disposable must NOT remove the fresh listener.
    d_once.dispose().await.unwrap();
    assert_eq!(emitter.listener_count(OnceRecreateEvent::NAME), 1);

    emitter.emit::<OnceRecreateEvent>(&"second").unwrap();
    assert_eq!(*log.lock().unwrap(), vec!["once:first", "fresh:second"]);

    d_fresh.dispose().await.unwrap();
    assert!(!emitter.has_hooks(OnceRecreateEvent::NAME));
}

#[tokio::test]
async fn event_bus_high_churn_scaling_without_quadratic_slowdown() {
    let root = Context::new();
    let emitter = root.events();
    let hits = Arc::new(AtomicUsize::new(0));

    // Register 4,000 listeners (mix of append, prepend, and once), remove half before first emit,
    // emit once (firing `once` listeners), then dispose remaining.
    const TOTAL: usize = 4_000;
    let mut disposables = Vec::with_capacity(TOTAL);
    for i in 0..TOTAL {
        let hits = Arc::clone(&hits);
        let opts = EventOptions {
            prepend: i.is_multiple_of(3),
            global: false,
        };
        let d = if i.is_multiple_of(4) {
            emitter
                .once::<ChurnEvent, _>(
                    move |_| {
                        hits.fetch_add(1, Ordering::Relaxed);
                        Ok(())
                    },
                    opts,
                )
                .unwrap()
        } else {
            emitter
                .on::<ChurnEvent, _>(
                    move |_| {
                        hits.fetch_add(1, Ordering::Relaxed);
                        Ok(())
                    },
                    opts,
                )
                .unwrap()
        };
        disposables.push(d);
    }
    assert_eq!(emitter.listener_count(ChurnEvent::NAME), TOTAL);

    // Early-dispose every odd-indexed listener before any emit (snapshot stays unbuilt during churn).
    let mut remaining = Vec::with_capacity(TOTAL / 2);
    for (i, d) in disposables.into_iter().enumerate() {
        if i % 2 == 1 {
            d.dispose_sync().unwrap();
        } else {
            remaining.push(d);
        }
    }
    assert_eq!(emitter.listener_count(ChurnEvent::NAME), TOTAL / 2);

    // Emit twice:
    // - Even indices with i % 4 == 0 are `once` listeners (TOTAL / 4 = 1,000) -> fire on emit 1 only.
    // - Even indices with i % 4 == 2 are `on` listeners (TOTAL / 4 = 1,000) -> fire on emit 1 & 2.
    emitter.emit::<ChurnEvent>(&1).unwrap();
    assert_eq!(hits.load(Ordering::Relaxed), TOTAL / 2);
    assert_eq!(emitter.listener_count(ChurnEvent::NAME), TOTAL / 4);

    emitter.emit::<ChurnEvent>(&2).unwrap();
    assert_eq!(hits.load(Ordering::Relaxed), TOTAL / 2 + TOTAL / 4);

    for d in remaining {
        d.dispose_sync().unwrap();
    }
    assert!(!emitter.has_hooks(ChurnEvent::NAME));
    assert_eq!(emitter.listener_count(ChurnEvent::NAME), 0);
}

// ---------------------------------------------------------------------------
// 3. Fiber disposables: LIFO teardown with mixed early disposals & high churn
// ---------------------------------------------------------------------------

#[tokio::test]
async fn fiber_lifo_disposal_order_with_mixed_early_disposals_and_leak() {
    let root = Context::new();
    let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));

    let order_comp = Arc::clone(&order);
    let comp = Component::new(move |ctx| {
        let fiber = ctx.fiber();
        let make = |tag: &'static str| {
            let order = Arc::clone(&order_comp);
            fiber
                .effect(
                    move || {
                        Ok(EffectOutput::sync(move || {
                            order.lock().unwrap().push(tag);
                            Ok(())
                        }))
                    },
                    Some(tag),
                )
                .unwrap()
        };

        let d1 = make("e1");
        let _d2 = make("e2");
        let d3 = make("e3");
        let d4 = make("e4-leaked");
        let _d5 = make("e5");
        let d6 = make("e6");

        // Early dispose first (d1), middle (d3), and last (d6), and leak d4.
        d3.dispose_sync().unwrap();
        d1.dispose_sync().unwrap();
        d6.dispose_sync().unwrap();
        fiber.leak(&d4);

        Ok(EffectOutput::None)
    })
    .with_name("LifoParent");

    let fiber = root.use_component(comp).unwrap();
    fiber.await_active().await.unwrap();

    // Early disposals ran in the order called.
    assert_eq!(*order.lock().unwrap(), vec!["e3", "e1", "e6"]);

    // Parent teardown must dispose remaining non-leaked effects in strict reverse LIFO order: e5 then e2.
    fiber.dispose().await.unwrap();
    assert_eq!(*order.lock().unwrap(), vec!["e3", "e1", "e6", "e5", "e2"]);
}

#[tokio::test]
async fn fiber_disposables_high_churn_scaling() {
    let root = Context::new();
    let disposed_count = Arc::new(AtomicUsize::new(0));
    let fiber = root.fiber();

    const N: usize = 5_000;
    let mut disposables = Vec::with_capacity(N);
    for _ in 0..N {
        let counter = Arc::clone(&disposed_count);
        let d = fiber
            .effect(
                move || {
                    Ok(EffectOutput::sync(move || {
                        counter.fetch_add(1, Ordering::Relaxed);
                        Ok(())
                    }))
                },
                None,
            )
            .unwrap();
        disposables.push(d);
    }

    // Dispose in forward order (worst case for Vec::retain, O(1) each with Chain<T>).
    for d in disposables {
        d.dispose_sync().unwrap();
    }
    assert_eq!(disposed_count.load(Ordering::Relaxed), N);
}

// ---------------------------------------------------------------------------
// 4. Fiber provisions: realm counting across multiple services and realms
// ---------------------------------------------------------------------------

#[tokio::test]
async fn fiber_provision_realm_counting_across_isolated_realms() {
    let root = Context::new();
    let realm_b_holder: Arc<Mutex<Option<Context>>> = Arc::new(Mutex::new(None));
    let realm_b_set = Arc::clone(&realm_b_holder);

    let comp = Component::with_config_async::<(), _>(move |ctx, _| {
        let realm_b_set = Arc::clone(&realm_b_set);
        Box::pin(async move {
            let realm_b = ctx.isolate::<AlphaService>(None);
            *realm_b_set.lock().unwrap() = Some(realm_b.clone());

            let d_alpha_root = ctx.provide(Arc::new(AlphaService(1)))?;
            let _d_beta_root = ctx.provide(Arc::new(BetaService(10)))?;
            let _d_alpha_b = realm_b.provide(Arc::new(AlphaService(2)))?;

            // Both realms resolve their own AlphaService, and root resolves BetaService.
            assert_eq!(ctx.service::<AlphaService>().unwrap().0, 1);
            assert_eq!(ctx.service::<BetaService>().unwrap().0, 10);
            assert_eq!(realm_b.service::<AlphaService>().unwrap().0, 2);

            // Early-dispose root AlphaService; realm_b AlphaService and root BetaService remain intact.
            d_alpha_root.dispose().await?;
            assert!(ctx.service::<AlphaService>().is_err());
            assert_eq!(ctx.service::<BetaService>().unwrap().0, 10);
            assert_eq!(realm_b.service::<AlphaService>().unwrap().0, 2);

            Ok(EffectOutput::None)
        })
    })
    .with_name("MultiRealmProvider");

    let fiber = root.use_component(comp).unwrap();
    fiber.await_active().await.unwrap();
    let realm_b = realm_b_holder.lock().unwrap().clone().unwrap();

    // After fiber is active, realm_b still has AlphaService and root still has BetaService.
    assert!(root.service::<AlphaService>().is_err());
    assert_eq!(root.service::<BetaService>().unwrap().0, 10);
    assert_eq!(realm_b.service::<AlphaService>().unwrap().0, 2);

    // Disposing the fiber cleans up all remaining provisions and realm counters.
    fiber.dispose().await.unwrap();
    assert!(root.service::<BetaService>().is_err());
    assert!(realm_b.service::<AlphaService>().is_err());
}

// ---------------------------------------------------------------------------
// 5. ComponentRuntime::fibers: deterministic insertion order & O(1) removal
// ---------------------------------------------------------------------------

#[tokio::test]
async fn component_runtime_fibers_preserve_insertion_order_through_removals() {
    let root = Context::new();
    let comp = Component::new(|_| Ok(EffectOutput::None)).with_name("OrderedComp");

    let f1 = root.use_component(comp.clone()).unwrap();
    let f2 = root.use_component(comp.clone()).unwrap();
    let f3 = root.use_component(comp.clone()).unwrap();
    let f4 = root.use_component(comp.clone()).unwrap();
    for f in [&f1, &f2, &f3, &f4] {
        f.await_active().await.unwrap();
    }

    let rt = root.components().get(&comp).expect("runtime present");
    let ids = |rt: &cordis_core::component::ComponentRuntime| -> Vec<u64> {
        rt.fibers().into_iter().map(|f| f.id()).collect()
    };
    assert_eq!(ids(&rt), vec![f1.id(), f2.id(), f3.id(), f4.id()]);

    // Remove middle (f2) and head (f1)
    f2.dispose().await.unwrap();
    assert_eq!(ids(&rt), vec![f1.id(), f3.id(), f4.id()]);

    f1.dispose().await.unwrap();
    assert_eq!(ids(&rt), vec![f3.id(), f4.id()]);

    // Add a new fiber f5; it must append after f4
    let f5 = root.use_component(comp.clone()).unwrap();
    f5.await_active().await.unwrap();
    assert_eq!(ids(&rt), vec![f3.id(), f4.id(), f5.id()]);

    // Dispose remaining fibers; runtime entry is removed once empty
    f4.dispose().await.unwrap();
    assert_eq!(ids(&rt), vec![f3.id(), f5.id()]);
    f3.dispose().await.unwrap();
    f5.dispose().await.unwrap();
    assert!(rt.fibers().is_empty());
    assert!(!root.components().has(&comp));
}
