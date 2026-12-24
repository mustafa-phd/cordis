use crate::common::{Counter, Flag, mount, noop_component, sync_component};
use crate::{define_event, define_service};
use cordis_core::{Context, EventKey, EventOptions, Inject, RealmId, Service, SyncMode};
use std::any::Any;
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
    LayerMeta { layers: values.iter().flat_map(|v| v.layers.iter().copied()).collect() }
  }
}

define_service!(OtherSvc, "other-svc", Metadata = u32);
define_service!(ConcurrentSvc(usize), "concurrent-svc");
define_event!(TopicA, "sharded.topic.a", SyncMode, usize);
define_event!(TopicB, "sharded.topic.b", SyncMode, usize);
define_event!(TopicC, "sharded.topic.c", SyncMode, usize);
define_event!(TopicD, "sharded.topic.d", SyncMode, usize);

#[tokio::test]
async fn context_derivation_overrides_shadowing_and_isolation_inheritance() {
  let root = Context::new();
  root.provide(Arc::new(ConcurrentSvc(1))).unwrap();

  let c1 = root.extend_with("k1", 10u32).extend_with("k2", "hello".to_owned());
  let c2 = c1.extend_with("k1", 20u32).extend_with("k2", 99usize);
  let sibling = c1.extend_with("k3", true);

  assert_eq!(root.meta::<u32>("k1"), None);
  assert_eq!(c1.meta::<u32>("k1").as_deref(), Some(&10));
  assert_eq!(c1.meta::<String>("k2").as_deref().map(String::as_str), Some("hello"));
  assert_eq!(c2.meta::<u32>("k1").as_deref(), Some(&20));
  assert_eq!(c2.meta::<String>("k2"), None);
  assert_eq!(c2.meta::<usize>("k2").as_deref(), Some(&99));
  assert_eq!(sibling.meta::<u32>("k1").as_deref(), Some(&10));
  assert_eq!(sibling.meta::<String>("k2").as_deref().map(String::as_str), Some("hello"));
  assert_eq!(sibling.meta::<bool>("k3").as_deref(), Some(&true));
  assert_eq!(c2.meta::<bool>("k3"), None);

  let (r1, r2, r3) = (RealmId::new(), RealmId::new(), RealmId::new());
  let iso1 = root.isolate::<ConcurrentSvc>(Some(r1));
  let iso2 = iso1.isolate_named_batch([(ConcurrentSvc::NAME, Some(r2)), (ConcurrentSvc::NAME, Some(r3)), ("extra", Some(r1))]);

  assert_eq!(root.realm_of(ConcurrentSvc::NAME), Some(RealmId::SHARED));
  assert_eq!(iso1.realm_of(ConcurrentSvc::NAME), Some(r1));
  assert_eq!(iso2.realm_of(ConcurrentSvc::NAME), Some(r3));
  assert_eq!(iso2.realm_of("extra"), Some(r1));
  assert_eq!(iso1.realm_of("extra"), Some(RealmId::SHARED));

  let _d_r3 = iso2.provide(Arc::new(ConcurrentSvc(300))).unwrap();
  let seen = Counter::new();
  let seen_cb = seen.clone();
  let _child = mount(
    &iso2,
    sync_component("child", move |ctx| {
      seen_cb.set(ctx.service::<ConcurrentSvc>().unwrap().0);
      Ok(())
    })
    .with_inject([ConcurrentSvc::NAME]),
  )
  .await;
  assert_eq!(seen.get(), 300);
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

  let _ = (measure_derivation(SMALL), measure_derivation(LARGE));
  let (mut small_samples, mut large_samples) = (Vec::with_capacity(SAMPLES), Vec::with_capacity(SAMPLES));
  for _ in 0..SAMPLES {
    small_samples.push(measure_derivation(SMALL).as_nanos() as f64 / SMALL as f64);
    large_samples.push(measure_derivation(LARGE).as_nanos() as f64 / LARGE as f64);
  }
  small_samples.sort_by(f64::total_cmp);
  large_samples.sort_by(f64::total_cmp);
  let (small_ns, large_ns) = (small_samples[SAMPLES / 2], large_samples[SAMPLES / 2]);
  assert!(large_ns <= small_ns * RATIO_LIMIT + FLOOR_NS, "context derivation regressed quadratically: small={small_ns:.1}ns/op, large={large_ns:.1}ns/op");
}

#[tokio::test]
async fn interceptor_stack_traversal_order_across_inline_and_spill_boundaries() {
  let root = Context::new();
  root.provide(Arc::new(LayeredSvc)).unwrap();
  root.provide(Arc::new(OtherSvc)).unwrap();

  let build_chain = |base: &Context, n: u32| {
    let mut ctx = base.clone();
    for i in 1..=n {
      if i % 3 == 0 {
        ctx = ctx.intercept_named(LayeredSvc::NAME, "wrong-type-ignored".to_owned()).intercept::<OtherSvc>(i * 10);
      }
      ctx = ctx.intercept::<LayeredSvc>(LayerMeta { layers: vec![i] });
    }
    ctx
  };

  let boundaries = [0u32, 1, 2, 4, 5, 15, 16, 17, 32];
  for n in boundaries {
    let expected: Vec<u32> = (1..=n).collect();
    assert_eq!(build_chain(&root, n).service::<LayeredSvc>().unwrap().resolve_intercept().layers, expected, "failed without leading for n={n}");
  }

  let consumer = mount(&root, noop_component("consumer").with_inject(Inject::empty().with::<LayeredSvc>(LayerMeta { layers: vec![0] }))).await;
  for n in boundaries {
    let mut expected = vec![0u32];
    expected.extend(1..=n);
    assert_eq!(build_chain(&consumer.ctx(), n).service::<LayeredSvc>().unwrap().resolve_intercept().layers, expected, "failed with leading for n={n}");
  }

  let shared = root.intercept::<LayeredSvc>(LayerMeta { layers: vec![1] });
  let branch_a = shared.intercept::<LayeredSvc>(LayerMeta { layers: vec![2] });
  let branch_b = shared.intercept_named_batch([(LayeredSvc::NAME, Arc::new(LayerMeta { layers: vec![3] }) as Arc<dyn Any + Send + Sync>), (LayeredSvc::NAME, Arc::new(LayerMeta { layers: vec![4] }))]);
  assert_eq!(shared.service::<LayeredSvc>().unwrap().resolve_intercept().layers, vec![1]);
  assert_eq!(branch_a.service::<LayeredSvc>().unwrap().resolve_intercept().layers, vec![1, 2]);
  assert_eq!(branch_b.service::<LayeredSvc>().unwrap().resolve_intercept().layers, vec![1, 3, 4]);

  let deep = (0..5_000u32).fold(root.clone(), |ctx, i| ctx.intercept::<LayeredSvc>(LayerMeta { layers: vec![i] }));
  assert_eq!(deep.service::<LayeredSvc>().unwrap().resolve_intercept().layers.len(), 5_000);
  drop(deep);

  root.fiber().dispose().await.unwrap();
}

#[test]
fn concurrent_service_registry_and_event_bus_sharded_updates() {
  let root = Context::new();
  root.provide(Arc::new(ConcurrentSvc(0))).unwrap();

  let stop = Flag::new();
  let barrier = Arc::new(Barrier::new(6));
  let mut handles = Vec::new();

  for tid in 0..2usize {
    let (ctx, b) = (root.clone(), Arc::clone(&barrier));
    handles.push(std::thread::spawn(move || {
      let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
      b.wait();
      for i in 1..=150usize {
        if tid == 0 {
          ctx.set_service(Arc::new(ConcurrentSvc(i))).unwrap();
        }
        let name = format!("dyn-svc-{tid}-{i}");
        let iso = ctx.isolate_named(name.clone(), Some(RealmId::new()));
        let d = iso.provide_named(name.clone(), Arc::new(i)).unwrap();
        assert_eq!(*iso.get_named::<usize>(&name).unwrap(), i);
        rt.block_on(d.dispose()).unwrap();
      }
    }));
  }

  let total_hits = Counter::new();
  for tid in 0..2usize {
    let (ctx, b, hits) = (root.clone(), Arc::clone(&barrier), total_hits.clone());
    handles.push(std::thread::spawn(move || {
      b.wait();
      for i in 0..100usize {
        let (h1, h2, h3) = (hits.clone(), hits.clone(), hits.clone());
        let d_a = ctx
          .on::<TopicA, _>(
            move |&v| {
              h1.add(v);
              Ok(())
            },
            EventOptions::default(),
          )
          .unwrap();
        let _d_b = ctx
          .once::<TopicB, _>(
            move |&v| {
              h2.add(v);
              Ok(())
            },
            EventOptions::default(),
          )
          .unwrap();
        let d_cd = if (tid + i) % 2 == 0 {
          ctx
            .on::<TopicC, _>(
              move |&v| {
                h3.add(v);
                Ok(())
              },
              EventOptions::default(),
            )
            .unwrap()
        } else {
          ctx
            .on::<TopicD, _>(
              move |&v| {
                h3.add(v);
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

  for _ in 0..2 {
    let (ctx, b, stop_r) = (root.clone(), Arc::clone(&barrier), stop.clone());
    handles.push(std::thread::spawn(move || {
      b.wait();
      while !stop_r.get() {
        assert!(ctx.service::<ConcurrentSvc>().unwrap().0 <= 150);
        let _ = (ctx.listener_count_of::<TopicA>(), ctx.listener_count_of::<TopicB>(), ctx.events().has_hooks(TopicC::NAME));
      }
    }));
  }

  for h in handles.drain(..4) {
    h.join().unwrap();
  }
  stop.set();
  for h in handles {
    h.join().unwrap();
  }

  assert_eq!(root.service::<ConcurrentSvc>().unwrap().0, 150);
  assert!(total_hits.get() >= 400);
  assert_eq!((root.listener_count_of::<TopicA>(), root.listener_count_of::<TopicB>(), root.listener_count_of::<TopicC>(), root.listener_count_of::<TopicD>()), (0, 0, 0, 0));
}
