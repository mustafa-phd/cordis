use cordis_core::{Component, Context, EffectOutput, EventKey, EventOptions, Inject, RealmId, Service, SyncMode};
use std::any::Any;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct LayerMeta {
  layers: Vec<u32>,
}

struct LayeredSvc;
impl Service for LayeredSvc {
  const NAME: &'static str = "layered-svc";
  type Metadata = LayerMeta;

  fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
    let mut layers = Vec::new();
    for v in values {
      layers.extend_from_slice(&v.layers);
    }
    LayerMeta { layers }
  }
}

struct OtherSvc;
impl Service for OtherSvc {
  const NAME: &'static str = "other-svc";
  type Metadata = u32;
}

struct ConcurrentSvc(usize);
impl Service for ConcurrentSvc {
  const NAME: &'static str = "concurrent-svc";
  type Metadata = ();
}

macro_rules! def_topic {
  ($name:ident, $str:literal) => {
    struct $name;
    impl EventKey for $name {
      const NAME: &'static str = $str;
      type Mode = SyncMode;
      type Payload = usize;
      type Output = ();
    }
  };
}

def_topic!(TopicA, "sharded.topic.a");
def_topic!(TopicB, "sharded.topic.b");
def_topic!(TopicC, "sharded.topic.c");
def_topic!(TopicD, "sharded.topic.d");

#[tokio::test]
async fn context_derivation_overrides_shadowing_and_isolation_inheritance() {
  let root = Context::new();
  root.provide(Arc::new(ConcurrentSvc(1))).unwrap();

  // Meta derivation: parent immutability, same-type override, and cross-type shadowing.
  let c1 = root.extend_with("k1", 10u32).extend_with("k2", "hello".to_owned());
  let c2 = c1.extend_with("k1", 20u32).extend_with("k2", 99usize);
  let sibling = c1.extend_with("k3", true);

  assert_eq!(root.meta::<u32>("k1"), None);
  assert_eq!(c1.meta::<u32>("k1").as_deref(), Some(&10));
  assert_eq!(c1.meta::<String>("k2").as_deref().map(String::as_str), Some("hello"));
  assert_eq!(c2.meta::<u32>("k1").as_deref(), Some(&20));
  // Cross-type shadowing hides the old String binding under "k2".
  assert_eq!(c2.meta::<String>("k2"), None);
  assert_eq!(c2.meta::<usize>("k2").as_deref(), Some(&99));
  // Sibling does not observe c2's overrides and retains c1's bindings.
  assert_eq!(sibling.meta::<u32>("k1").as_deref(), Some(&10));
  assert_eq!(sibling.meta::<String>("k2").as_deref().map(String::as_str), Some("hello"));
  assert_eq!(sibling.meta::<bool>("k3").as_deref(), Some(&true));
  assert_eq!(c2.meta::<bool>("k3"), None);

  // Isolation derivation: nested override, batch override (last wins), and inheritance by child fibers.
  let r1 = RealmId::new();
  let r2 = RealmId::new();
  let r3 = RealmId::new();
  let iso1 = root.isolate::<ConcurrentSvc>(Some(r1));
  let iso2 = iso1.isolate_named_batch([(ConcurrentSvc::NAME, Some(r2)), (ConcurrentSvc::NAME, Some(r3)), ("extra", Some(r1))]);

  assert_eq!(root.realm_of(ConcurrentSvc::NAME), Some(RealmId::SHARED));
  assert_eq!(iso1.realm_of(ConcurrentSvc::NAME), Some(r1));
  assert_eq!(iso2.realm_of(ConcurrentSvc::NAME), Some(r3));
  assert_eq!(iso2.realm_of("extra"), Some(r1));
  assert_eq!(iso1.realm_of("extra"), Some(RealmId::SHARED));

  // Child fiber inherits iso2's isolation realm and cannot see root's shared service.
  let _d_r3 = iso2.provide(Arc::new(ConcurrentSvc(300))).unwrap();
  let seen = Arc::new(AtomicUsize::new(0));
  let seen_cb = Arc::clone(&seen);
  let child = iso2
    .use_component(
      Component::new(move |ctx| {
        seen_cb.store(ctx.service::<ConcurrentSvc>().unwrap().0, Ordering::SeqCst);
        Ok(EffectOutput::None)
      })
      .with_inject([ConcurrentSvc::NAME]),
    )
    .unwrap();
  child.await_active().await.unwrap();
  assert_eq!(seen.load(Ordering::SeqCst), 300);
  assert_eq!(root.service::<ConcurrentSvc>().unwrap().0, 1);
  assert!(iso1.get_service::<ConcurrentSvc>().is_none());

  root.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn context_derivation_deep_chains_scale_without_full_map_clones() {
  fn measure_derivation(count: usize) -> std::time::Duration {
    let root = Context::new();
    let start = std::time::Instant::now();
    let mut ctx = root.clone();
    for i in 0..count {
      ctx = ctx.extend_with(format!("m-{i}"), i).isolate_named(format!("iso-{i}"), Some(RealmId::new())).intercept_named(format!("int-{i}"), i as u32);
    }
    let elapsed = start.elapsed();
    // Spot-check first, quarter, middle, three-quarters, and last entries across all three persistent maps,
    // and confirm parent root remains untouched.
    for idx in [0, count / 4, count / 2, (count * 3) / 4, count - 1] {
      assert_eq!(ctx.meta::<usize>(&format!("m-{idx}")).as_deref(), Some(&idx));
      assert_ne!(ctx.realm_of(&format!("iso-{idx}")), Some(RealmId::SHARED));
      assert_eq!(root.meta::<usize>(&format!("m-{idx}")), None);
      assert_eq!(root.realm_of(&format!("iso-{idx}")), Some(RealmId::SHARED));
    }
    elapsed
  }

  const SMALL: usize = 100;
  const LARGE: usize = 2_000;
  const SAMPLES: usize = if cfg!(debug_assertions) { 3 } else { 5 };
  const RATIO_LIMIT: f64 = if cfg!(debug_assertions) { 10.0 } else { 6.0 };
  const FLOOR_NS: f64 = if cfg!(debug_assertions) { 25_000.0 } else { 4_000.0 };

  let _ = measure_derivation(SMALL);
  let _ = measure_derivation(LARGE);
  let mut small_samples = Vec::with_capacity(SAMPLES);
  let mut large_samples = Vec::with_capacity(SAMPLES);
  for _ in 0..SAMPLES {
    small_samples.push(measure_derivation(SMALL).as_nanos() as f64 / SMALL as f64);
    large_samples.push(measure_derivation(LARGE).as_nanos() as f64 / LARGE as f64);
  }
  small_samples.sort_by(f64::total_cmp);
  large_samples.sort_by(f64::total_cmp);
  let small_ns = small_samples[SAMPLES / 2];
  let large_ns = large_samples[SAMPLES / 2];
  assert!(large_ns <= small_ns * RATIO_LIMIT + FLOOR_NS, "context derivation regressed quadratically: small={small_ns:.1}ns/op, large={large_ns:.1}ns/op");
}

#[tokio::test]
async fn interceptor_stack_traversal_order_across_inline_and_spill_boundaries() {
  let root = Context::new();
  root.provide(Arc::new(LayeredSvc)).unwrap();
  root.provide(Arc::new(OtherSvc)).unwrap();

  // Helper to build a context with `n` layered intercepts on LayeredSvc (values 1..=n),
  // interleaved with unrelated service intercepts and wrong-type intercepts on the same name.
  let build_chain = |base: &Context, n: u32| {
    let mut ctx = base.clone();
    for i in 1..=n {
      if i % 3 == 0 {
        ctx = ctx.intercept_named(LayeredSvc::NAME, "wrong-type-ignored".to_owned());
        ctx = ctx.intercept::<OtherSvc>(i * 10);
      }
      ctx = ctx.intercept::<LayeredSvc>(LayerMeta { layers: vec![i] });
    }
    ctx
  };

  // Test across every inline/spill branch: 0, 1, 2, 4, 5, 15, 16, 17, 32.
  for n in [0u32, 1, 2, 4, 5, 15, 16, 17, 32] {
    let ctx = build_chain(&root, n);
    let expected: Vec<u32> = (1..=n).collect();
    assert_eq!(ctx.service::<LayeredSvc>().unwrap().resolve_intercept().layers, expected, "failed without leading for n={n}");
  }

  // Test with leading injected metadata across the same boundaries (including count=16 + leading=1 -> total=17!).
  let consumer = root.use_component(Component::new(|_| Ok(EffectOutput::None)).with_inject(Inject::empty().with::<LayeredSvc>(LayerMeta { layers: vec![0] }))).unwrap();
  consumer.await_active().await.unwrap();
  let consumer_ctx = consumer.ctx();

  for n in [0u32, 1, 2, 4, 5, 15, 16, 17, 32] {
    let ctx = build_chain(&consumer_ctx, n);
    let mut expected = vec![0u32];
    expected.extend(1..=n);
    assert_eq!(ctx.service::<LayeredSvc>().unwrap().resolve_intercept().layers, expected, "failed with leading for n={n}");
  }

  // Branching siblings do not pollute each other's intercept chains.
  let shared = root.intercept::<LayeredSvc>(LayerMeta { layers: vec![1] });
  let branch_a = shared.intercept::<LayeredSvc>(LayerMeta { layers: vec![2] });
  let branch_b = shared.intercept_named_batch([(LayeredSvc::NAME, Arc::new(LayerMeta { layers: vec![3] }) as Arc<dyn Any + Send + Sync>), (LayeredSvc::NAME, Arc::new(LayerMeta { layers: vec![4] }))]);
  assert_eq!(shared.service::<LayeredSvc>().unwrap().resolve_intercept().layers, vec![1]);
  assert_eq!(branch_a.service::<LayeredSvc>().unwrap().resolve_intercept().layers, vec![1, 2]);
  assert_eq!(branch_b.service::<LayeredSvc>().unwrap().resolve_intercept().layers, vec![1, 3, 4]);

  // Dropping a very deep single-service intercept chain must not stack overflow.
  let mut deep = root.clone();
  for i in 0..5_000u32 {
    deep = deep.intercept::<LayeredSvc>(LayerMeta { layers: vec![i] });
  }
  assert_eq!(deep.service::<LayeredSvc>().unwrap().resolve_intercept().layers.len(), 5_000);
  drop(deep);

  root.fiber().dispose().await.unwrap();
}

#[test]
fn concurrent_service_registry_and_event_bus_sharded_updates() {
  let root = Context::new();
  root.provide(Arc::new(ConcurrentSvc(0))).unwrap();

  let stop = Arc::new(AtomicBool::new(false));
  let barrier = Arc::new(Barrier::new(6));
  let mut handles = Vec::new();

  // 2 service writer threads: concurrent set on typed service + provide/dispose on named services across realms.
  for tid in 0..2usize {
    let ctx = root.clone();
    let b = Arc::clone(&barrier);
    handles.push(std::thread::spawn(move || {
      let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
      b.wait();
      for i in 1..=150usize {
        if tid == 0 {
          ctx.set_service(Arc::new(ConcurrentSvc(i))).unwrap();
        }
        let iso = ctx.isolate_named(format!("dyn-svc-{tid}-{i}"), Some(RealmId::new()));
        let d = iso.provide_named(format!("dyn-svc-{tid}-{i}"), Arc::new(i)).unwrap();
        assert_eq!(*iso.get_named::<usize>(&format!("dyn-svc-{tid}-{i}")).unwrap(), i);
        rt.block_on(d.dispose()).unwrap();
      }
    }));
  }

  // 2 event bus writer+dispatcher threads: concurrent topic/type registration, once hooks, emit, and disposal.
  let total_hits = Arc::new(AtomicUsize::new(0));
  for tid in 0..2usize {
    let ctx = root.clone();
    let b = Arc::clone(&barrier);
    let hits = Arc::clone(&total_hits);
    handles.push(std::thread::spawn(move || {
      b.wait();
      for i in 0..100usize {
        let h1 = Arc::clone(&hits);
        let d_a = ctx
          .on::<TopicA, _>(
            move |&v| {
              h1.fetch_add(v, Ordering::Relaxed);
              Ok(())
            },
            EventOptions::default(),
          )
          .unwrap();
        let h2 = Arc::clone(&hits);
        let _d_b = ctx
          .once::<TopicB, _>(
            move |&v| {
              h2.fetch_add(v, Ordering::Relaxed);
              Ok(())
            },
            EventOptions::default(),
          )
          .unwrap();
        let h3 = Arc::clone(&hits);
        let d_cd = if (tid + i) % 2 == 0 {
          ctx
            .on::<TopicC, _>(
              move |&v| {
                h3.fetch_add(v, Ordering::Relaxed);
                Ok(())
              },
              EventOptions::default(),
            )
            .unwrap()
        } else {
          ctx
            .on::<TopicD, _>(
              move |&v| {
                h3.fetch_add(v, Ordering::Relaxed);
                Ok(())
              },
              EventOptions::default(),
            )
            .unwrap()
        };
        ctx.emit::<TopicA>(&1).unwrap();
        ctx.emit::<TopicB>(&1).unwrap();
        ctx.emit::<TopicC>(&1).unwrap();
        ctx.emit::<TopicD>(&1).unwrap();
        d_a.dispose_sync().unwrap();
        d_cd.dispose_sync().unwrap();
      }
    }));
  }

  // 2 reader threads continuously performing wait-free service lookups and event listener count checks.
  for _ in 0..2 {
    let ctx = root.clone();
    let b = Arc::clone(&barrier);
    let stop_r = Arc::clone(&stop);
    handles.push(std::thread::spawn(move || {
      b.wait();
      while !stop_r.load(Ordering::Acquire) {
        let val = ctx.service::<ConcurrentSvc>().unwrap().0;
        assert!(val <= 150);
        let _ = ctx.listener_count_of::<TopicA>();
        let _ = ctx.listener_count_of::<TopicB>();
        let _ = ctx.events().has_hooks(TopicC::NAME);
      }
    }));
  }

  // Wait for the 4 writer threads, then stop the 2 reader threads.
  for h in handles.drain(..4) {
    h.join().unwrap();
  }
  stop.store(true, Ordering::Release);
  for h in handles {
    h.join().unwrap();
  }

  assert_eq!(root.service::<ConcurrentSvc>().unwrap().0, 150);
  assert!(total_hits.load(Ordering::Relaxed) >= 400);
  assert_eq!(root.listener_count_of::<TopicA>(), 0);
  assert_eq!(root.listener_count_of::<TopicB>(), 0);
  assert_eq!(root.listener_count_of::<TopicC>(), 0);
  assert_eq!(root.listener_count_of::<TopicD>(), 0);
}
