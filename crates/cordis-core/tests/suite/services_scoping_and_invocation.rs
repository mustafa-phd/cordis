use crate::define_service;
use cordis_core::{CallableService, Component, Context, CoreError, EffectOutput, Inject, RealmId, Scoped, Service};
use std::any::Any;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

// ---------------------------------------------------------------------------
// Isolation boundaries & shared realms
// ---------------------------------------------------------------------------

struct IsoFoo {
  value: String,
}
impl Service for IsoFoo {
  const NAME: &'static str = "foo";
  type Metadata = ();
}

#[tokio::test]
async fn does_not_expose_own_provisions_across_isolation_boundaries() {
  let root = Context::new();
  let fiber = root
    .use_component(Component::with_config_async::<(), _>(|ctx, _| {
      Box::pin(async move {
        let isolated = ctx.isolate::<IsoFoo>(None);
        isolated.provide(Arc::new(IsoFoo { value: "iso".to_owned() })).unwrap();

        assert_eq!(isolated.service::<IsoFoo>().unwrap().value, "iso");
        assert!(matches!(ctx.service::<IsoFoo>().unwrap_err(), CoreError::NotInjected(_)));

        let child1 = isolated
          .use_component(Component::new(|c| {
            assert_eq!(c.service::<IsoFoo>().unwrap().value, "iso");
            Ok(EffectOutput::None)
          }))
          .unwrap();
        child1.await_active().await.unwrap();

        let child2 = ctx
          .use_component(Component::new(|c| {
            assert!(matches!(c.service::<IsoFoo>().unwrap_err(), CoreError::NotInjected(_)));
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
  root.provide(Arc::new(IsoFoo { value: "outer".to_owned() })).unwrap();

  let results: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
  let results_cb = Arc::clone(&results);

  let fiber = root
    .use_component(
      Component::with_config_async::<(), _>(move |ctx, _| {
        let results = Arc::clone(&results_cb);
        Box::pin(async move {
          let record = |c: &Context| match c.service::<IsoFoo>() {
            Ok(svc) => svc.value.clone(),
            Err(err) => err.to_string(),
          };

          let r1 = Arc::clone(&results);
          ctx
            .use_component(Component::new(move |c| {
              r1.lock().unwrap().push(record(&c));
              Ok(EffectOutput::None)
            }))
            .unwrap()
            .await_active()
            .await
            .unwrap();

          let r2 = Arc::clone(&results);
          ctx
            .isolate::<IsoFoo>(None)
            .use_component(Component::new(move |c| {
              r2.lock().unwrap().push(record(&c));
              Ok(EffectOutput::None)
            }))
            .unwrap()
            .await_active()
            .await
            .unwrap();

          let same_realm = ctx.realm_of("foo");
          let r3 = Arc::clone(&results);
          ctx
            .isolate::<IsoFoo>(same_realm)
            .use_component(Component::new(move |c| {
              r3.lock().unwrap().push(record(&c));
              Ok(EffectOutput::None)
            }))
            .unwrap()
            .await_active()
            .await
            .unwrap();

          Ok(EffectOutput::None)
        })
      })
      .with_inject(["foo"]),
    )
    .unwrap();

  fiber.await_active().await.unwrap();
  assert_eq!(*results.lock().unwrap(), vec!["outer".to_owned(), "cannot get property \"foo\" without inject".to_owned(), "cannot get property \"foo\" without inject".to_owned()]);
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
  let f_root = root.use_component(make_comp(Arc::clone(&callbacks), Arc::clone(&disposes))).unwrap();
  f_root.settle().await;

  let ctx1 = root.isolate::<IsoFoo>(Some(shared_label));
  let f1 = ctx1.use_component(make_comp(Arc::clone(&callbacks), Arc::clone(&disposes))).unwrap();
  f1.settle().await;

  let ctx2 = root.isolate::<IsoFoo>(Some(shared_label));
  let f2 = ctx2.use_component(make_comp(Arc::clone(&callbacks), Arc::clone(&disposes))).unwrap();
  f2.settle().await;

  assert_eq!(callbacks.load(Ordering::SeqCst), 0);

  let _d0 = root.provide(Arc::new(IsoFoo { value: "100".to_owned() })).unwrap();
  root.flush().await;
  assert_eq!(root.get_service::<IsoFoo>().unwrap().value, "100");
  assert!(ctx1.get_service::<IsoFoo>().is_none());
  assert!(ctx2.get_service::<IsoFoo>().is_none());
  assert_eq!(callbacks.load(Ordering::SeqCst), 1);

  let d12 = ctx1.provide(Arc::new(IsoFoo { value: "200".to_owned() })).unwrap();
  root.flush().await;
  assert_eq!(ctx1.get_service::<IsoFoo>().unwrap().value, "200");
  assert_eq!(ctx2.get_service::<IsoFoo>().unwrap().value, "200");
  assert_eq!(callbacks.load(Ordering::SeqCst), 3);
  assert_eq!(disposes.load(Ordering::SeqCst), 0);

  d12.dispose().await.unwrap();
  root.flush().await;
  assert!(ctx1.get_service::<IsoFoo>().is_none());
  assert!(ctx2.get_service::<IsoFoo>().is_none());
  assert_eq!(disposes.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn isolate_named_batch_enforces_boundaries_and_empty_identity() {
  let root = Context::new();
  root.provide(Arc::new(IsoFoo { value: "root".to_owned() })).unwrap();
  root.provide_named("bar", Arc::new("root-bar".to_owned())).unwrap();

  let empty = root.isolate_named_batch(std::iter::empty::<(&str, Option<RealmId>)>());
  assert!(root.ptr_eq(&empty));

  let realm_foo = RealmId::new();
  let realm_bar = RealmId::new();
  let batch_ctx = root.isolate_named_batch([("foo", Some(realm_foo)), ("bar", Some(realm_bar))]);

  assert_eq!(batch_ctx.realm_of("foo"), Some(realm_foo));
  assert_eq!(batch_ctx.realm_of("bar"), Some(realm_bar));
  assert!(batch_ctx.get_service::<IsoFoo>().is_none());
  assert!(batch_ctx.get_named::<String>("bar").is_none());

  let fiber = batch_ctx
    .use_component(Component::new(|c| {
      c.provide(Arc::new(IsoFoo { value: "batch-foo".to_owned() }))?;
      c.provide_named("bar", Arc::new("batch-bar".to_owned()))?;
      assert_eq!(c.service::<IsoFoo>().unwrap().value, "batch-foo");
      assert_eq!(c.get_named::<String>("bar").unwrap().as_str(), "batch-bar");
      Ok(EffectOutput::None)
    }))
    .unwrap();
  fiber.await_active().await.unwrap();

  assert_eq!(root.service::<IsoFoo>().unwrap().value, "root");
  assert_eq!(root.get_named::<String>("bar").unwrap().as_str(), "root-bar");
}

// ---------------------------------------------------------------------------
// Context intercepts & injected metadata merging
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct FooConfig {
  a: Option<i32>,
  b: Option<i32>,
  c: Option<i32>,
  tags: Vec<String>,
}

struct InterceptFoo;
impl Service for InterceptFoo {
  const NAME: &'static str = "foo";
  type Metadata = FooConfig;

  fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
    let mut merged = FooConfig::default();
    for v in values {
      if v.a.is_some() {
        merged.a = v.a;
      }
      if v.b.is_some() {
        merged.b = v.b;
      }
      if v.c.is_some() {
        merged.c = v.c;
      }
    }
    merged
  }
}

struct TaggedFoo;
impl Service for TaggedFoo {
  const NAME: &'static str = "tagged";
  type Metadata = FooConfig;

  fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
    FooConfig { tags: values.iter().flat_map(|v| v.tags.clone()).collect(), ..Default::default() }
  }
}

define_service!(InterceptBar, "bar");
impl InterceptBar {
  fn config(&self, scope: &Scoped<Self>) -> FooConfig {
    let target = scope.def_site().service::<InterceptFoo>().unwrap();
    target.resolve_intercept_with_caller(scope.use_site(), Some(scope.def_site()))
  }
}

#[tokio::test]
async fn merge_context_intercepts_from_outer_to_inner() {
  let root = Context::new();
  root.provide(Arc::new(InterceptFoo)).unwrap();

  assert_eq!(root.service::<InterceptFoo>().unwrap().resolve_intercept(), FooConfig::default());

  let ctx = root.intercept::<InterceptFoo>(FooConfig { a: Some(1), b: Some(1), ..Default::default() }).intercept::<InterceptFoo>(FooConfig { b: Some(2), ..Default::default() });
  assert_eq!(ctx.service::<InterceptFoo>().unwrap().resolve_intercept(), FooConfig { a: Some(1), b: Some(2), ..Default::default() });
  assert_eq!(root.service::<InterceptFoo>().unwrap().resolve_intercept(), FooConfig::default());
}

#[tokio::test]
async fn merge_injected_config_under_context_intercepts() {
  let root = Context::new();
  root.provide(Arc::new(InterceptFoo)).unwrap();

  let resolved = Arc::new(Mutex::new(None));
  let resolved_cb = Arc::clone(&resolved);

  let fiber = root
    .intercept::<InterceptFoo>(FooConfig { b: Some(2), ..Default::default() })
    .inject(Inject::empty().with::<InterceptFoo>(FooConfig { a: Some(1), b: Some(1), ..Default::default() }), move |ctx| {
      let cfg = ctx.intercept::<InterceptFoo>(FooConfig { c: Some(3), ..Default::default() }).service::<InterceptFoo>().unwrap().resolve_intercept();
      *resolved_cb.lock().unwrap() = Some(cfg);
      Ok(EffectOutput::None)
    })
    .unwrap();
  fiber.await_active().await.unwrap();

  assert_eq!(*resolved.lock().unwrap(), Some(FooConfig { a: Some(1), b: Some(2), c: Some(3), tags: Vec::new() }));
}

#[tokio::test]
async fn take_injected_config_from_declaring_fiber() {
  let root = Context::new();
  root.provide(Arc::new(InterceptFoo)).unwrap();

  let configs: Arc<Mutex<Vec<FooConfig>>> = Arc::new(Mutex::new(Vec::new()));
  let configs_cb = Arc::clone(&configs);

  let fiber = root
    .use_component(
      Component::with_config_async::<(), _>(move |ctx, _| {
        let configs = Arc::clone(&configs_cb);
        Box::pin(async move {
          let c1 = Arc::clone(&configs);
          ctx
            .use_component(Component::new(move |c| {
              c1.lock().unwrap().push(c.service::<InterceptFoo>().unwrap().resolve_intercept());
              Ok(EffectOutput::None)
            }))
            .unwrap()
            .await_active()
            .await
            .unwrap();

          let c2 = Arc::clone(&configs);
          ctx
            .inject(Inject::empty().with::<InterceptFoo>(FooConfig { b: Some(2), ..Default::default() }), move |c| {
              c2.lock().unwrap().push(c.service::<InterceptFoo>().unwrap().resolve_intercept());
              Ok(EffectOutput::None)
            })
            .unwrap()
            .await_active()
            .await
            .unwrap();

          Ok(EffectOutput::None)
        })
      })
      .with_inject(Inject::empty().with::<InterceptFoo>(FooConfig { a: Some(1), ..Default::default() })),
    )
    .unwrap();
  fiber.await_active().await.unwrap();

  assert_eq!(*configs.lock().unwrap(), vec![FooConfig { a: Some(1), ..Default::default() }, FooConfig { b: Some(2), ..Default::default() }]);
}

#[tokio::test]
async fn stop_looking_for_injected_config_at_isolation_boundary_and_own_provisions() {
  let root = Context::new();
  root.provide(Arc::new(InterceptFoo)).unwrap();
  let label = RealmId::new();
  root.isolate::<InterceptFoo>(Some(label)).provide(Arc::new(InterceptFoo)).unwrap();

  let result = Arc::new(Mutex::new(Vec::new()));
  let result_cb = Arc::clone(&result);

  let fiber = root
    .inject(Inject::empty().with::<InterceptFoo>(FooConfig { a: Some(1), ..Default::default() }), move |ctx| {
      let cross = ctx.isolate::<InterceptFoo>(Some(label)).get_service::<InterceptFoo>().unwrap().resolve_intercept();

      let own_iso = ctx.isolate::<InterceptFoo>(None);
      own_iso.provide(Arc::new(InterceptFoo)).unwrap();
      let injected_cfg = ctx.service::<InterceptFoo>().unwrap().resolve_intercept();
      let own_cfg = own_iso.service::<InterceptFoo>().unwrap().resolve_intercept();
      let own_intercepted = own_iso.intercept::<InterceptFoo>(FooConfig { b: Some(2), ..Default::default() }).service::<InterceptFoo>().unwrap().resolve_intercept();

      *result_cb.lock().unwrap() = vec![cross, injected_cfg, own_cfg, own_intercepted];
      Ok(EffectOutput::None)
    })
    .unwrap();
  fiber.await_active().await.unwrap();

  assert_eq!(*result.lock().unwrap(), vec![FooConfig::default(), FooConfig { a: Some(1), ..Default::default() }, FooConfig::default(), FooConfig { b: Some(2), ..Default::default() }]);
}

#[tokio::test]
async fn take_injected_config_from_def_site_and_custom_merge() {
  let root = Context::new();
  root.provide(Arc::new(InterceptFoo)).unwrap();

  root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(InterceptBar))?;
        Ok(EffectOutput::None)
      })
      .with_inject(Inject::empty().with::<InterceptFoo>(FooConfig { a: Some(2), ..Default::default() })),
    )
    .unwrap()
    .await_active()
    .await
    .unwrap();

  let bar_scope = root.intercept::<InterceptFoo>(FooConfig { b: Some(1), ..Default::default() }).service::<InterceptBar>().unwrap();
  assert_eq!(bar_scope.config(&bar_scope), FooConfig { a: Some(2), b: Some(1), ..Default::default() });

  root.provide(Arc::new(TaggedFoo)).unwrap();
  let merged = Arc::new(Mutex::new(None));
  let merged_cb = Arc::clone(&merged);
  root
    .intercept::<TaggedFoo>(FooConfig { tags: vec!["outer".to_owned()], ..Default::default() })
    .inject(Inject::empty().with::<TaggedFoo>(FooConfig { tags: vec!["inject".to_owned()], ..Default::default() }), move |ctx| {
      let cfg = ctx.intercept::<TaggedFoo>(FooConfig { tags: vec!["inner".to_owned()], ..Default::default() }).service::<TaggedFoo>().unwrap().resolve_intercept();
      *merged_cb.lock().unwrap() = Some(cfg);
      Ok(EffectOutput::None)
    })
    .unwrap()
    .await_active()
    .await
    .unwrap();
  assert_eq!(merged.lock().unwrap().as_ref().unwrap().tags, vec!["inject", "outer", "inner"]);
}

#[tokio::test]
async fn intercept_named_batch_matches_sequential_resolution_and_empty_identity() {
  let root = Context::new();
  root.provide(Arc::new(InterceptFoo)).unwrap();
  root.provide(Arc::new(TaggedFoo)).unwrap();

  let outer = root.intercept::<TaggedFoo>(FooConfig { tags: vec!["ancestor".to_owned()], ..Default::default() });
  let empty = outer.intercept_named_batch(std::iter::empty::<(&str, Arc<dyn Any + Send + Sync>)>());
  assert!(outer.ptr_eq(&empty));

  let batch_entries: Vec<(&str, Arc<dyn Any + Send + Sync>)> = vec![
    (InterceptFoo::NAME, Arc::new(FooConfig { a: Some(1), b: Some(1), ..Default::default() })),
    (TaggedFoo::NAME, Arc::new(FooConfig { tags: vec!["first".to_owned()], ..Default::default() })),
    (InterceptFoo::NAME, Arc::new(FooConfig { b: Some(2), c: Some(3), ..Default::default() })),
    (TaggedFoo::NAME, Arc::new(FooConfig { tags: vec!["second".to_owned()], ..Default::default() })),
  ];

  let batch_ctx = outer.intercept_named_batch(batch_entries);
  let seq_ctx = outer
    .intercept::<InterceptFoo>(FooConfig { a: Some(1), b: Some(1), ..Default::default() })
    .intercept::<TaggedFoo>(FooConfig { tags: vec!["first".to_owned()], ..Default::default() })
    .intercept::<InterceptFoo>(FooConfig { b: Some(2), c: Some(3), ..Default::default() })
    .intercept::<TaggedFoo>(FooConfig { tags: vec!["second".to_owned()], ..Default::default() });

  assert_eq!(batch_ctx.service::<InterceptFoo>().unwrap().resolve_intercept(), seq_ctx.service::<InterceptFoo>().unwrap().resolve_intercept());
  assert_eq!(batch_ctx.service::<InterceptFoo>().unwrap().resolve_intercept(), FooConfig { a: Some(1), b: Some(2), c: Some(3), tags: Vec::new() });
  assert_eq!(batch_ctx.service::<TaggedFoo>().unwrap().resolve_intercept(), seq_ctx.service::<TaggedFoo>().unwrap().resolve_intercept());
  assert_eq!(batch_ctx.service::<TaggedFoo>().unwrap().resolve_intercept().tags, vec!["ancestor", "first", "second"]);
}

// ---------------------------------------------------------------------------
// Service shadows & definition-site resolution
// ---------------------------------------------------------------------------

define_service!(Inner, "inner");
impl Inner {
  fn hello(&self) -> &'static str {
    "hello"
  }
}

define_service!(Outer, "outer");
impl Outer {
  fn inspect(&self, scope: &Scoped<Self>) -> (Context, Context, Context) {
    let shadow = scope.shadow_ctx();
    let inner = shadow.service::<Inner>().unwrap();
    (inner.caller().clone(), inner.shadow_ctx().def_site(), shadow.def_site())
  }

  fn inspect_via_get(&self, scope: &Scoped<Self>) -> Context {
    scope.shadow_ctx().get_service::<Inner>().unwrap().caller().clone()
  }

  fn derive(&self, scope: &Scoped<Self>) -> (String, Context) {
    let derived = scope.shadow_ctx().extend_with("tag", "derived".to_owned());
    let tag = derived.meta::<String>("tag").unwrap().as_str().to_owned();
    let inner = derived.service::<Inner>().unwrap();
    (tag, inner.caller().clone())
  }
}

#[tokio::test]
async fn keeps_caller_separate_from_service_shadow_and_get_def_site() {
  let root = Context::new();
  let inner_origin: Arc<Mutex<Option<Context>>> = Arc::new(Mutex::new(None));
  let outer_origin: Arc<Mutex<Option<Context>>> = Arc::new(Mutex::new(None));

  let io = Arc::clone(&inner_origin);
  root
    .use_component(Component::new(move |ctx| {
      *io.lock().unwrap() = Some(ctx.clone());
      ctx.provide(Arc::new(Inner))?;
      Ok(EffectOutput::None)
    }))
    .unwrap()
    .await_active()
    .await
    .unwrap();

  let oo = Arc::clone(&outer_origin);
  root
    .use_component(
      Component::new(move |ctx| {
        *oo.lock().unwrap() = Some(ctx.clone());
        ctx.provide(Arc::new(Outer))?;
        Ok(EffectOutput::None)
      })
      .with_inject(["inner"]),
    )
    .unwrap()
    .await_active()
    .await
    .unwrap();

  let inner_ctx = inner_origin.lock().unwrap().clone().unwrap();
  let outer_ctx = outer_origin.lock().unwrap().clone().unwrap();

  let res = Arc::new(Mutex::new(None));
  let res_cb = Arc::clone(&res);
  root
    .inject(["outer"], move |ctx| {
      let outer = ctx.service::<Outer>().unwrap();
      *res_cb.lock().unwrap() = Some((outer.inspect(&outer), outer.inspect_via_get(&outer), outer.derive(&outer)));
      Ok(EffectOutput::None)
    })
    .unwrap()
    .await_active()
    .await
    .unwrap();

  let ((caller, inner_shadow, outer_shadow), via_get_caller, (derived_tag, derived_caller)) = res.lock().unwrap().take().unwrap();
  assert!(caller.ptr_eq(&outer_ctx));
  assert!(inner_shadow.ptr_eq(&inner_ctx));
  assert!(outer_shadow.ptr_eq(&outer_ctx));
  assert!(via_get_caller.ptr_eq(&outer_ctx));
  assert_eq!(derived_tag, "derived");
  assert_eq!(derived_caller.fiber().id(), outer_ctx.fiber().id());
  assert_eq!(derived_caller.meta::<String>("tag").unwrap().as_str(), "derived");

  let direct_outer = root.service::<Outer>().unwrap();
  let (d_caller, d_inner_shadow, d_outer_shadow) = direct_outer.inspect(&direct_outer);
  assert!(d_caller.ptr_eq(&outer_ctx));
  assert!(d_inner_shadow.ptr_eq(&inner_ctx));
  assert!(d_outer_shadow.ptr_eq(&outer_ctx));
}

#[tokio::test]
async fn applies_service_inject_when_entered_from_root_and_allows_root_provided_unchecked() {
  define_service!(UninjectedOuter, "uninjected");
  define_service!(Rooted, "rooted");

  let root = Context::new();
  root
    .use_component(Component::new(|ctx| {
      ctx.provide(Arc::new(Inner))?;
      Ok(EffectOutput::None)
    }))
    .unwrap()
    .await_active()
    .await
    .unwrap();

  root
    .use_component(Component::new(|ctx| {
      ctx.provide(Arc::new(UninjectedOuter))?;
      Ok(EffectOutput::None)
    }))
    .unwrap()
    .await_active()
    .await
    .unwrap();

  let scoped = root.service::<UninjectedOuter>().unwrap();
  let err = scoped.shadow_ctx().service::<Inner>().unwrap_err();
  assert!(matches!(err, CoreError::NotInjected(_)));
  assert_eq!(err.to_string(), "cannot get property \"inner\" without inject");

  root.provide(Arc::new(Rooted)).unwrap();
  let rooted = root.service::<Rooted>().unwrap();
  assert_eq!(rooted.shadow_ctx().service::<Inner>().unwrap().hello(), "hello");
}

#[tokio::test]
async fn resolves_same_name_own_provisions_at_definition_sites() {
  define_service!(Probe(&'static str), "foo");
  impl Probe {
    fn inspect(&self, scope: &Scoped<Self>) -> (&'static str, Option<RealmId>) {
      let resolved_tag = scope.def_site().service::<Probe>().unwrap().0;
      (resolved_tag, scope.use_site().realm_of("foo"))
    }
  }

  define_service!(Relay, "relay");
  impl Relay {
    fn inspect(&self, scope: &Scoped<Self>) -> (&'static str, Option<RealmId>) {
      let probe = scope.def_site().service::<Probe>().unwrap();
      let (tag, _) = probe.inspect(&probe);
      (tag, scope.use_site().realm_of("foo"))
    }
  }

  let first = RealmId::new();
  let second = RealmId::new();
  let root = Context::new();
  root
    .use_component(Component::new(move |ctx| {
      ctx.isolate::<Probe>(Some(first)).provide(Arc::new(Probe("first")))?;
      ctx.isolate::<Probe>(Some(second)).provide(Arc::new(Probe("second")))?;
      Ok(EffectOutput::None)
    }))
    .unwrap()
    .await_active()
    .await
    .unwrap();

  root
    .isolate::<Probe>(Some(first))
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(Relay))?;
        Ok(EffectOutput::None)
      })
      .with_inject(["foo"]),
    )
    .unwrap()
    .await_active()
    .await
    .unwrap();

  let relay = root.isolate::<Probe>(Some(second)).service::<Relay>().unwrap();
  assert_eq!(relay.inspect(&relay), ("first", Some(second)));

  let direct_probe = root.isolate::<Probe>(Some(second)).service::<Probe>().unwrap();
  assert_eq!(direct_probe.inspect(&direct_probe), ("second", Some(second)));
}

#[tokio::test]
async fn exposes_caller_to_callable_service_and_strips_shadow_on_component_creation() {
  define_service!(Callable, "callable");
  impl CallableService for Callable {
    type Input = ();
    type Output = Context;

    fn invoke(&self, scope: &Scoped<Self>, _input: ()) -> Context {
      scope.caller().clone()
    }
  }

  define_service!(CallerOuter, "caller_outer");
  impl CallerOuter {
    fn call(&self, scope: &Scoped<Self>) -> Context {
      scope.shadow_ctx().service::<Callable>().unwrap().call(())
    }
  }

  let root = Context::new();
  root.provide(Arc::new(Callable)).unwrap();

  let outer_origin: Arc<Mutex<Option<Context>>> = Arc::new(Mutex::new(None));
  let oo = Arc::clone(&outer_origin);
  root
    .use_component(
      Component::new(move |ctx| {
        *oo.lock().unwrap() = Some(ctx.clone());
        ctx.provide(Arc::new(CallerOuter))?;
        Ok(EffectOutput::None)
      })
      .with_inject(["callable"]),
    )
    .unwrap()
    .await_active()
    .await
    .unwrap();

  let outer_ctx = outer_origin.lock().unwrap().clone().unwrap();
  let seen = Arc::new(Mutex::new(None));
  let seen_cb = Arc::clone(&seen);
  root
    .inject(["caller_outer"], move |ctx| {
      let outer = ctx.service::<CallerOuter>().unwrap();
      *seen_cb.lock().unwrap() = Some(outer.call(&outer));
      Ok(EffectOutput::None)
    })
    .unwrap()
    .await_active()
    .await
    .unwrap();
  assert!(seen.lock().unwrap().as_ref().unwrap().ptr_eq(&outer_ctx));
}

// ---------------------------------------------------------------------------
// Callable services & scoped extensions
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct MapConfig(BTreeMap<String, i32>);

impl MapConfig {
  fn single(k: &str, v: i32) -> Self {
    let mut map = BTreeMap::new();
    map.insert(k.to_owned(), v);
    Self(map)
  }

  fn merge(&mut self, other: &Self) {
    for (k, v) in &other.0 {
      self.0.insert(k.clone(), *v);
    }
  }
}

struct FunctionalFoo {
  base: MapConfig,
}

impl Service for FunctionalFoo {
  const NAME: &'static str = "foo";
  type Metadata = MapConfig;

  fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
    let mut out = MapConfig::default();
    for v in values {
      out.merge(v);
    }
    out
  }
}

impl CallableService for FunctionalFoo {
  type Input = Option<MapConfig>;
  type Output = MapConfig;

  fn invoke(&self, scope: &Scoped<Self>, init: Option<MapConfig>) -> MapConfig {
    let mut result = self.base.clone();
    result.merge(&scope.resolve_intercept());
    if let Some(extra) = init {
      result.merge(&extra);
    }
    result
  }
}

impl FunctionalFoo {
  fn extend_config(&self, scope: &Scoped<Self>, extra: MapConfig) -> Scoped<Self> {
    let mut next = self.base.clone();
    next.merge(&extra);
    scope.extend(Arc::new(FunctionalFoo { base: next }))
  }
}

#[tokio::test]
async fn functional_callable_service_and_extensions() {
  let root = Context::new();
  root.provide(Arc::new(FunctionalFoo { base: MapConfig::single("a", 1) })).unwrap();

  let foo0 = root.service::<FunctionalFoo>().unwrap();
  assert_eq!(foo0.call(None), MapConfig::single("a", 1));

  let ctx1 = root.intercept::<FunctionalFoo>(MapConfig::single("b", 2));
  let foo1 = ctx1.service::<FunctionalFoo>().unwrap();
  let mut expected_ab = MapConfig::single("a", 1);
  expected_ab.merge(&MapConfig::single("b", 2));
  assert_eq!(foo1.call(None), expected_ab);

  let foo2 = foo0.extend_config(&foo0, MapConfig::single("c", 3));
  let mut expected_ac = MapConfig::single("a", 1);
  expected_ac.merge(&MapConfig::single("c", 3));
  assert_eq!(foo2.call(None), expected_ac);

  let foo3 = foo1.extend_config(&foo1, MapConfig::single("d", 4));
  let mut expected_abd = expected_ab.clone();
  expected_abd.merge(&MapConfig::single("d", 4));
  assert_eq!(foo3.call(None), expected_abd);
}

#[tokio::test]
async fn callable_extensions_use_service_shadow_for_dependencies() {
  define_service!(Dependency(&'static str), "dependency");
  define_service!(CallableDep, "callable");
  impl CallableService for CallableDep {
    type Input = ();
    type Output = &'static str;

    fn invoke(&self, scope: &Scoped<Self>, _input: ()) -> &'static str {
      scope.shadow_ctx().service::<Dependency>().unwrap().0
    }
  }

  let root = Context::new();
  root.provide(Arc::new(Dependency("dep-ok"))).unwrap();

  root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(CallableDep))?;
        Ok(EffectOutput::None)
      })
      .with_inject(["dependency"]),
    )
    .unwrap()
    .await_active()
    .await
    .unwrap();

  let res = Arc::new(Mutex::new(None));
  let res_cb = Arc::clone(&res);
  root
    .inject(["callable"], move |ctx| {
      let c = ctx.service::<CallableDep>().unwrap();
      let ext = c.extend(Arc::new(CallableDep));
      *res_cb.lock().unwrap() = Some((c.call(()), ext.call(())));
      Ok(EffectOutput::None)
    })
    .unwrap()
    .await_active()
    .await
    .unwrap();

  assert_eq!(*res.lock().unwrap(), Some(("dep-ok", "dep-ok")));
}

#[tokio::test]
async fn service_check_denies_derived_child_context_while_live_and_during_unloading_fallback() {
  struct GatedCheckSvc(u32);
  impl Service for GatedCheckSvc {
    const NAME: &'static str = "gated_check_svc";
    type Metadata = ();
    fn check(&self, dependent_ctx: &Context) -> bool {
      dependent_ctx.meta::<bool>("deny").is_none_or(|d| !*d)
    }
  }

  let root = Context::new();
  let provider = root
    .use_component(Component::new(|ctx| {
      ctx.provide(Arc::new(GatedCheckSvc(7)))?;
      Ok(EffectOutput::None)
    }))
    .unwrap();
  provider.await_active().await.unwrap();

  let dep_ctx_slot: Arc<Mutex<Option<Context>>> = Arc::new(Mutex::new(None));
  let dep_ctx_cb = Arc::clone(&dep_ctx_slot);
  let disposer_started = Arc::new(tokio::sync::Notify::new());
  let release_disposer = Arc::new(tokio::sync::Notify::new());
  let (ds, rd) = (Arc::clone(&disposer_started), Arc::clone(&release_disposer));

  let dependent = root
    .use_component(
      Component::new(move |ctx| {
        *dep_ctx_cb.lock().unwrap() = Some(ctx.clone());
        let (ds_c, rd_c) = (Arc::clone(&ds), Arc::clone(&rd));
        ctx.effect(
          move || {
            Ok(EffectOutput::async_disposer(move || {
              Box::pin(async move {
                ds_c.notify_one();
                rd_c.notified().await;
                Ok(())
              })
            }))
          },
          Some("gated-unload"),
        )?;
        Ok(EffectOutput::None)
      })
      .with_inject([GatedCheckSvc::NAME]),
    )
    .unwrap();
  dependent.await_active().await.unwrap();

  let allowed_ctx = dep_ctx_slot.lock().unwrap().clone().unwrap();
  let denied_ctx = allowed_ctx.extend_with("deny", true);

  // Live slot: allowed context succeeds, derived denied context is rejected on both uncached and cached paths.
  assert_eq!(allowed_ctx.get_service::<GatedCheckSvc>().unwrap().0, 7);
  assert_eq!(allowed_ctx.service::<GatedCheckSvc>().unwrap().0, 7);
  assert!(denied_ctx.get_service::<GatedCheckSvc>().is_none());
  assert!(matches!(denied_ctx.service::<GatedCheckSvc>(), Err(CoreError::NotProvided(ref n)) if n == GatedCheckSvc::NAME));
  assert!(matches!(denied_ctx.service::<GatedCheckSvc>(), Err(CoreError::NotProvided(ref n)) if n == GatedCheckSvc::NAME));

  // Begin disposing provider so the live slot is removed and dependent enters Unloading fallback.
  let mut prov_dispose = provider.dispose();
  tokio::select! {
    _ = &mut prov_dispose => panic!("provider dispose should wait for dependent unloading"),
    _ = disposer_started.notified() => {}
  }

  // Live slot is gone, so allowed_ctx resolves via adm_fiber.dependencies while denied_ctx is still rejected.
  assert!(allowed_ctx.get_service::<GatedCheckSvc>().is_none());
  assert_eq!(allowed_ctx.service::<GatedCheckSvc>().unwrap().0, 7);
  assert!(denied_ctx.get_service::<GatedCheckSvc>().is_none());
  assert!(matches!(denied_ctx.service::<GatedCheckSvc>(), Err(CoreError::NotProvided(ref n)) if n == GatedCheckSvc::NAME));

  release_disposer.notify_waiters();
  prov_dispose.await.unwrap();
  root.flush().await;
}

#[tokio::test]
async fn optional_scoped_inject_metadata_starts_when_absent_and_resolves_when_registered() {
  let root = Context::new();
  let typed_observations: Arc<Mutex<Vec<Option<FooConfig>>>> = Arc::new(Mutex::new(Vec::new()));
  let named_observations: Arc<Mutex<Vec<Option<FooConfig>>>> = Arc::new(Mutex::new(Vec::new()));

  let typed_cb = Arc::clone(&typed_observations);
  let typed_fiber = root
    .intercept::<InterceptFoo>(FooConfig { b: Some(2), ..Default::default() })
    .inject(Inject::empty().optional_with::<InterceptFoo>(FooConfig { a: Some(1), b: Some(1), ..Default::default() }), move |ctx| {
      let seen = ctx.get_service::<InterceptFoo>().map(|svc| svc.resolve_intercept_with_caller(&ctx, Some(&ctx)));
      typed_cb.lock().unwrap().push(seen);
      Ok(EffectOutput::None)
    })
    .unwrap();

  let named_cb = Arc::clone(&named_observations);
  let named_fiber = root
    .inject(Inject::empty().optional_named_meta(InterceptFoo::NAME, FooConfig { a: Some(10), c: Some(30), ..Default::default() }), move |ctx| {
      let seen = ctx.get_service::<InterceptFoo>().map(|svc| svc.resolve_intercept());
      named_cb.lock().unwrap().push(seen);
      Ok(EffectOutput::None)
    })
    .unwrap();

  typed_fiber.await_active().await.unwrap();
  named_fiber.await_active().await.unwrap();
  assert_eq!(*typed_observations.lock().unwrap(), vec![None]);
  assert_eq!(*named_observations.lock().unwrap(), vec![None]);

  let disp = root.provide(Arc::new(InterceptFoo)).unwrap();
  root.flush().await;

  assert_eq!(*typed_observations.lock().unwrap(), vec![None, Some(FooConfig { a: Some(1), b: Some(2), c: None, tags: Vec::new() })]);
  assert_eq!(*named_observations.lock().unwrap(), vec![None, Some(FooConfig { a: Some(10), b: None, c: Some(30), tags: Vec::new() })]);

  disp.dispose().await.unwrap();
  root.flush().await;
}
