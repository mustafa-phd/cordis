use cordis_core::{Component, Context, EffectOutput, FiberState, RealmId, Service, locate};
use std::sync::Arc;

#[derive(Debug)]
struct HotSvc {
  value: u64,
}

impl Service for HotSvc {
  const NAME: &'static str = "hot-lookup-svc";
  type Metadata = u32;
}

#[tokio::test]
async fn hot_lookups_borrow_dynamic_str_without_interning_unknown_names() {
  let root = Context::new();
  let provider = root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(HotSvc { value: 77 }))?;
        ctx.provide_named("hot-named-svc", Arc::new(99u64))?;
        Ok(EffectOutput::None)
      })
      .with_name("HotProvider")
      .with_provide([HotSvc::NAME, "hot-named-svc"]),
    )
    .unwrap();
  provider.await_active().await.unwrap();

  let consumer = root
    .intercept::<HotSvc>(123)
    .extend_with("hot-meta-key", 555u64)
    .use_component(Component::new(|_| Ok(EffectOutput::None)).with_name("HotConsumer").with_inject([HotSvc::NAME, "hot-named-svc"]))
    .unwrap();
  consumer.await_active().await.unwrap();

  let consumer_ctx = consumer.ctx();
  let isolated_ctx = consumer_ctx.isolate::<HotSvc>(Some(RealmId::new()));
  let baseline_interned = root.services().interned_name_count();

  // Dynamic borrowed &str buffers (not &'static str) to verify hot lookups accept &str without allocating/interning.
  let known_typed = String::from(HotSvc::NAME);
  let known_named = String::from("hot-named-svc");
  let meta_key = String::from("hot-meta-key");

  for i in 0..10_000usize {
    assert_eq!(root.service::<HotSvc>().unwrap().value, 77);
    assert_eq!(root.get_service::<HotSvc>().unwrap().value, 77);
    assert_eq!(consumer_ctx.service::<HotSvc>().unwrap().value, 77);
    assert_eq!(*consumer_ctx.get_named::<u64>(known_named.as_str()).unwrap(), 99);
    assert_eq!(*consumer_ctx.service_named::<u64>(known_named.as_str()).unwrap(), 99);
    assert!(locate(&consumer_ctx, known_typed.as_str()).is_some());
    assert_eq!(root.realm_of(known_typed.as_str()), Some(RealmId::SHARED));
    assert_ne!(isolated_ctx.realm_of(known_typed.as_str()), Some(RealmId::SHARED));
    assert_eq!(*consumer_ctx.meta::<u64>(meta_key.as_str()).unwrap(), 555);
    assert_eq!(consumer_ctx.service::<HotSvc>().unwrap().resolve_intercept(), 123);

    // Unknown names must never allocate/insert entries into NameInterner.
    let unknown = if i % 2 == 0 { "unknown-service-alpha" } else { "unknown-service-beta" };
    assert!(root.get_named::<u64>(unknown).is_none());
    assert!(locate(&consumer_ctx, unknown).is_none());
    assert_eq!(root.realm_of(unknown), Some(RealmId::SHARED));
  }

  assert_eq!(root.services().interned_name_count(), baseline_interned, "hot lookups must not intern or grow NameInterner on known or unknown names");

  // Dependency graph snapshot exercises nested FastHashMap provider lookups without per-lookup String cloning.
  let graph = root.dependency_graph();
  assert!(graph.edges.iter().any(|e| e.service == HotSvc::NAME && e.resolved));
  assert!(graph.edges.iter().any(|e| e.service == "hot-named-svc" && e.resolved));

  consumer.dispose().await.unwrap();
  provider.dispose().await.unwrap();
  assert_eq!(consumer.state(), FiberState::Disposed);
  assert_eq!(provider.state(), FiberState::Disposed);
}
