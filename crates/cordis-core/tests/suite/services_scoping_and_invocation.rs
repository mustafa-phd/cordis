use crate::common::{Counter, EventLog, Gate, Slot, async_disposer, mount, strings, sync_component};
use crate::define_service;
use cordis_core::{CallableService, Component, Context, CoreError, EffectOutput, Inject, RealmId, Scoped, Service};
use std::any::Any;
use std::collections::BTreeMap;
use std::sync::Arc;

// ---------------------------------------------------------------------------
// Isolation boundaries & shared realms
// ---------------------------------------------------------------------------

define_service!(IsoFoo(String), "foo");

async fn run_inject<I, F>(ctx: &Context, inject: I, f: F)
where
  I: Into<Inject>,
  F: Fn(Context) -> Result<(), CoreError> + Send + Sync + 'static,
{
  ctx
    .inject(inject, move |c| {
      f(c)?;
      Ok(EffectOutput::None)
    })
    .unwrap()
    .await_active()
    .await
    .unwrap();
}

#[tokio::test]
async fn does_not_expose_own_provisions_across_isolation_boundaries() {
  let root = Context::new();
  mount(
    &root,
    Component::new_async(|ctx| async move {
      let isolated = ctx.isolate::<IsoFoo>(None);
      isolated.provide(Arc::new(IsoFoo("iso".to_owned()))).unwrap();

      assert_eq!(isolated.service::<IsoFoo>().unwrap().0, "iso");
      assert!(matches!(ctx.service::<IsoFoo>().unwrap_err(), CoreError::NotInjected(_)));

      mount(
        &isolated,
        sync_component("child1", |c| {
          assert_eq!(c.service::<IsoFoo>().unwrap().0, "iso");
          Ok(())
        }),
      )
      .await;
      mount(
        &ctx,
        sync_component("child2", |c| {
          assert!(matches!(c.service::<IsoFoo>().unwrap_err(), CoreError::NotInjected(_)));
          Ok(())
        }),
      )
      .await;
      Ok(EffectOutput::None)
    }),
  )
  .await;
  root.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn does_not_inherit_injected_view_across_isolation_boundaries() {
  let root = Context::new();
  root.provide(Arc::new(IsoFoo("outer".to_owned()))).unwrap();

  let results = EventLog::<String>::new();
  let results_cb = results.clone();
  mount(
    &root,
    Component::new_async(move |ctx| {
      let results = results_cb.clone();
      async move {
        let probe = |target: &Context, log: EventLog<String>| {
          let target = target.clone();
          async move {
            mount(
              &target,
              sync_component("probe", move |c| {
                log.push(match c.service::<IsoFoo>() {
                  Ok(svc) => svc.0.clone(),
                  Err(err) => err.to_string(),
                });
                Ok(())
              }),
            )
            .await;
          }
        };
        probe(&ctx, results.clone()).await;
        probe(&ctx.isolate::<IsoFoo>(None), results.clone()).await;
        let same_realm = ctx.realm_of("foo");
        probe(&ctx.isolate::<IsoFoo>(same_realm), results).await;
        Ok(EffectOutput::None)
      }
    })
    .with_inject(["foo"]),
  )
  .await;

  assert_eq!(results.snapshot(), strings(&["outer", "cannot get property \"foo\" without inject", "cannot get property \"foo\" without inject"]));
  root.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn isolated_context_and_shared_realm_labels() {
  let root = Context::new();
  let callbacks = Counter::new();
  let disposes = Counter::new();

  let make_comp = || {
    let (cb, disp) = (callbacks.clone(), disposes.clone());
    Component::new(move |_ctx| {
      cb.inc();
      let d = disp.clone();
      Ok(EffectOutput::sync(move || {
        d.inc();
        Ok(())
      }))
    })
    .with_inject(["foo"])
  };

  let shared_label = RealmId::new();
  let ctx1 = root.isolate::<IsoFoo>(Some(shared_label));
  let ctx2 = root.isolate::<IsoFoo>(Some(shared_label));
  for target in [&root, &ctx1, &ctx2] {
    target.use_component(make_comp()).unwrap().settle().await;
  }
  assert_eq!(callbacks.get(), 0);

  let _d0 = root.provide(Arc::new(IsoFoo("100".to_owned()))).unwrap();
  root.flush().await;
  assert_eq!(root.get_service::<IsoFoo>().unwrap().0, "100");
  assert!(ctx1.get_service::<IsoFoo>().is_none());
  assert!(ctx2.get_service::<IsoFoo>().is_none());
  assert_eq!(callbacks.get(), 1);

  let d12 = ctx1.provide(Arc::new(IsoFoo("200".to_owned()))).unwrap();
  root.flush().await;
  assert_eq!(ctx1.get_service::<IsoFoo>().unwrap().0, "200");
  assert_eq!(ctx2.get_service::<IsoFoo>().unwrap().0, "200");
  assert_eq!(callbacks.get(), 3);
  assert_eq!(disposes.get(), 0);

  d12.dispose().await.unwrap();
  root.flush().await;
  assert!(ctx1.get_service::<IsoFoo>().is_none());
  assert!(ctx2.get_service::<IsoFoo>().is_none());
  assert_eq!(disposes.get(), 2);
}

#[tokio::test]
async fn isolate_named_batch_enforces_boundaries_and_empty_identity() {
  let root = Context::new();
  root.provide(Arc::new(IsoFoo("root".to_owned()))).unwrap();
  root.provide_named("bar", Arc::new("root-bar".to_owned())).unwrap();

  let empty = root.isolate_named_batch(std::iter::empty::<(&str, Option<RealmId>)>());
  assert!(root.ptr_eq(&empty));

  let (realm_foo, realm_bar) = (RealmId::new(), RealmId::new());
  let batch_ctx = root.isolate_named_batch([("foo", Some(realm_foo)), ("bar", Some(realm_bar))]);
  assert_eq!(batch_ctx.realm_of("foo"), Some(realm_foo));
  assert_eq!(batch_ctx.realm_of("bar"), Some(realm_bar));
  assert!(batch_ctx.get_service::<IsoFoo>().is_none());
  assert!(batch_ctx.get_named::<String>("bar").is_none());

  mount(
    &batch_ctx,
    sync_component("batch", |c| {
      c.provide(Arc::new(IsoFoo("batch-foo".to_owned())))?;
      c.provide_named("bar", Arc::new("batch-bar".to_owned()))?;
      assert_eq!(c.service::<IsoFoo>().unwrap().0, "batch-foo");
      assert_eq!(c.get_named::<String>("bar").unwrap().as_str(), "batch-bar");
      Ok(())
    }),
  )
  .await;

  assert_eq!(root.service::<IsoFoo>().unwrap().0, "root");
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

impl FooConfig {
  fn abc(a: Option<i32>, b: Option<i32>, c: Option<i32>) -> Self {
    Self { a, b, c, tags: Vec::new() }
  }

  fn tagged(tags: &[&str]) -> Self {
    Self { tags: strings(tags), ..Default::default() }
  }
}

struct InterceptFoo;
impl Service for InterceptFoo {
  const NAME: &'static str = "foo";
  type Metadata = FooConfig;

  fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
    let mut merged = FooConfig::default();
    for v in values {
      merged.a = v.a.or(merged.a);
      merged.b = v.b.or(merged.b);
      merged.c = v.c.or(merged.c);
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

  let ctx = root.intercept::<InterceptFoo>(FooConfig::abc(Some(1), Some(1), None)).intercept::<InterceptFoo>(FooConfig::abc(None, Some(2), None));
  assert_eq!(ctx.service::<InterceptFoo>().unwrap().resolve_intercept(), FooConfig::abc(Some(1), Some(2), None));
  assert_eq!(root.service::<InterceptFoo>().unwrap().resolve_intercept(), FooConfig::default());
}

#[tokio::test]
async fn merge_injected_config_under_context_intercepts() {
  let root = Context::new();
  root.provide(Arc::new(InterceptFoo)).unwrap();

  let resolved = Slot::new();
  let resolved_cb = resolved.clone();
  run_inject(&root.intercept::<InterceptFoo>(FooConfig::abc(None, Some(2), None)), Inject::empty().with::<InterceptFoo>(FooConfig::abc(Some(1), Some(1), None)), move |ctx| {
    resolved_cb.set(ctx.intercept::<InterceptFoo>(FooConfig::abc(None, None, Some(3))).service::<InterceptFoo>().unwrap().resolve_intercept());
    Ok(())
  })
  .await;

  assert_eq!(resolved.get(), Some(FooConfig::abc(Some(1), Some(2), Some(3))));
}

#[tokio::test]
async fn take_injected_config_from_declaring_fiber() {
  let root = Context::new();
  root.provide(Arc::new(InterceptFoo)).unwrap();

  let configs = EventLog::<FooConfig>::new();
  let configs_cb = configs.clone();
  mount(
    &root,
    Component::new_async(move |ctx| {
      let configs = configs_cb.clone();
      async move {
        let c1 = configs.clone();
        mount(
          &ctx,
          sync_component("child", move |c| {
            c1.push(c.service::<InterceptFoo>().unwrap().resolve_intercept());
            Ok(())
          }),
        )
        .await;
        let c2 = configs;
        run_inject(&ctx, Inject::empty().with::<InterceptFoo>(FooConfig::abc(None, Some(2), None)), move |c| {
          c2.push(c.service::<InterceptFoo>().unwrap().resolve_intercept());
          Ok(())
        })
        .await;
        Ok(EffectOutput::None)
      }
    })
    .with_inject(Inject::empty().with::<InterceptFoo>(FooConfig::abc(Some(1), None, None))),
  )
  .await;

  assert_eq!(configs.snapshot(), vec![FooConfig::abc(Some(1), None, None), FooConfig::abc(None, Some(2), None)]);
}

#[tokio::test]
async fn stop_looking_for_injected_config_at_isolation_boundary_and_own_provisions() {
  let root = Context::new();
  root.provide(Arc::new(InterceptFoo)).unwrap();
  let label = RealmId::new();
  root.isolate::<InterceptFoo>(Some(label)).provide(Arc::new(InterceptFoo)).unwrap();

  let result = Slot::new();
  let result_cb = result.clone();
  run_inject(&root, Inject::empty().with::<InterceptFoo>(FooConfig::abc(Some(1), None, None)), move |ctx| {
    let cross = ctx.isolate::<InterceptFoo>(Some(label)).get_service::<InterceptFoo>().unwrap().resolve_intercept();
    let own_iso = ctx.isolate::<InterceptFoo>(None);
    own_iso.provide(Arc::new(InterceptFoo)).unwrap();
    let injected_cfg = ctx.service::<InterceptFoo>().unwrap().resolve_intercept();
    let own_cfg = own_iso.service::<InterceptFoo>().unwrap().resolve_intercept();
    let own_intercepted = own_iso.intercept::<InterceptFoo>(FooConfig::abc(None, Some(2), None)).service::<InterceptFoo>().unwrap().resolve_intercept();
    result_cb.set(vec![cross, injected_cfg, own_cfg, own_intercepted]);
    Ok(())
  })
  .await;

  assert_eq!(result.take().unwrap(), vec![FooConfig::default(), FooConfig::abc(Some(1), None, None), FooConfig::default(), FooConfig::abc(None, Some(2), None)]);
}

#[tokio::test]
async fn take_injected_config_from_def_site_and_custom_merge() {
  let root = Context::new();
  root.provide(Arc::new(InterceptFoo)).unwrap();

  mount(&root, sync_component("bar", |ctx| ctx.provide(Arc::new(InterceptBar)).map(|_| ())).with_inject(Inject::empty().with::<InterceptFoo>(FooConfig::abc(Some(2), None, None)))).await;

  let bar_scope = root.intercept::<InterceptFoo>(FooConfig::abc(None, Some(1), None)).service::<InterceptBar>().unwrap();
  assert_eq!(bar_scope.config(&bar_scope), FooConfig::abc(Some(2), Some(1), None));

  root.provide(Arc::new(TaggedFoo)).unwrap();
  let merged = Slot::new();
  let merged_cb = merged.clone();
  run_inject(&root.intercept::<TaggedFoo>(FooConfig::tagged(&["outer"])), Inject::empty().with::<TaggedFoo>(FooConfig::tagged(&["inject"])), move |ctx| {
    merged_cb.set(ctx.intercept::<TaggedFoo>(FooConfig::tagged(&["inner"])).service::<TaggedFoo>().unwrap().resolve_intercept());
    Ok(())
  })
  .await;
  assert_eq!(merged.take().unwrap().tags, vec!["inject", "outer", "inner"]);
}

#[tokio::test]
async fn intercept_named_batch_matches_sequential_resolution_and_empty_identity() {
  let root = Context::new();
  root.provide(Arc::new(InterceptFoo)).unwrap();
  root.provide(Arc::new(TaggedFoo)).unwrap();

  let outer = root.intercept::<TaggedFoo>(FooConfig::tagged(&["ancestor"]));
  let empty = outer.intercept_named_batch(std::iter::empty::<(&str, Arc<dyn Any + Send + Sync>)>());
  assert!(outer.ptr_eq(&empty));

  let batch_entries: Vec<(&str, Arc<dyn Any + Send + Sync>)> = vec![
    (InterceptFoo::NAME, Arc::new(FooConfig::abc(Some(1), Some(1), None))),
    (TaggedFoo::NAME, Arc::new(FooConfig::tagged(&["first"]))),
    (InterceptFoo::NAME, Arc::new(FooConfig::abc(None, Some(2), Some(3)))),
    (TaggedFoo::NAME, Arc::new(FooConfig::tagged(&["second"]))),
  ];

  let batch_ctx = outer.intercept_named_batch(batch_entries);
  let seq_ctx = outer
    .intercept::<InterceptFoo>(FooConfig::abc(Some(1), Some(1), None))
    .intercept::<TaggedFoo>(FooConfig::tagged(&["first"]))
    .intercept::<InterceptFoo>(FooConfig::abc(None, Some(2), Some(3)))
    .intercept::<TaggedFoo>(FooConfig::tagged(&["second"]));

  assert_eq!(batch_ctx.service::<InterceptFoo>().unwrap().resolve_intercept(), seq_ctx.service::<InterceptFoo>().unwrap().resolve_intercept());
  assert_eq!(batch_ctx.service::<InterceptFoo>().unwrap().resolve_intercept(), FooConfig::abc(Some(1), Some(2), Some(3)));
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
    let shadow = scope.def_site().clone();
    let inner = shadow.service::<Inner>().unwrap();
    (inner.caller().clone(), inner.def_site().clone(), shadow)
  }

  fn inspect_via_get(&self, scope: &Scoped<Self>) -> Context {
    scope.def_site().get_service::<Inner>().unwrap().caller().clone()
  }

  fn derive(&self, scope: &Scoped<Self>) -> (String, Context) {
    let derived = scope.def_site().extend_with("tag", "derived".to_owned());
    let tag = derived.meta::<String>("tag").unwrap().as_str().to_owned();
    let inner = derived.service::<Inner>().unwrap();
    (tag, inner.caller().clone())
  }
}

#[tokio::test]
async fn keeps_caller_separate_from_service_shadow_and_get_def_site() {
  let root = Context::new();
  let inner_origin = Slot::new();
  let outer_origin = Slot::new();

  let io = inner_origin.clone();
  mount(
    &root,
    sync_component("inner", move |ctx| {
      io.set(ctx.clone());
      ctx.provide(Arc::new(Inner)).map(|_| ())
    }),
  )
  .await;

  let oo = outer_origin.clone();
  mount(
    &root,
    sync_component("outer", move |ctx| {
      oo.set(ctx.clone());
      ctx.provide(Arc::new(Outer)).map(|_| ())
    })
    .with_inject(["inner"]),
  )
  .await;

  let inner_ctx = inner_origin.take().unwrap();
  let outer_ctx = outer_origin.take().unwrap();

  let res = Slot::new();
  let res_cb = res.clone();
  run_inject(&root, ["outer"], move |ctx| {
    let outer = ctx.service::<Outer>().unwrap();
    res_cb.set((outer.inspect(&outer), outer.inspect_via_get(&outer), outer.derive(&outer)));
    Ok(())
  })
  .await;

  let ((caller, inner_shadow, outer_shadow), via_get_caller, (derived_tag, derived_caller)) = res.take().unwrap();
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
  mount(&root, sync_component("inner", |ctx| ctx.provide(Arc::new(Inner)).map(|_| ()))).await;
  mount(&root, sync_component("uninjected", |ctx| ctx.provide(Arc::new(UninjectedOuter)).map(|_| ()))).await;

  let scoped = root.service::<UninjectedOuter>().unwrap();
  let err = scoped.def_site().service::<Inner>().unwrap_err();
  assert!(matches!(err, CoreError::NotInjected(_)));
  assert_eq!(err.to_string(), "cannot get property \"inner\" without inject");

  root.provide(Arc::new(Rooted)).unwrap();
  let rooted = root.service::<Rooted>().unwrap();
  assert_eq!(rooted.def_site().service::<Inner>().unwrap().hello(), "hello");
}

#[tokio::test]
async fn resolves_same_name_own_provisions_at_definition_sites() {
  define_service!(Probe(&'static str), "foo");
  impl Probe {
    fn inspect(&self, scope: &Scoped<Self>) -> (&'static str, Option<RealmId>) {
      (scope.def_site().service::<Probe>().unwrap().0, scope.use_site().realm_of("foo"))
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

  let (first, second) = (RealmId::new(), RealmId::new());
  let root = Context::new();
  mount(
    &root,
    sync_component("probes", move |ctx| {
      ctx.isolate::<Probe>(Some(first)).provide(Arc::new(Probe("first")))?;
      ctx.isolate::<Probe>(Some(second)).provide(Arc::new(Probe("second")))?;
      Ok(())
    }),
  )
  .await;

  mount(&root.isolate::<Probe>(Some(first)), sync_component("relay", |ctx| ctx.provide(Arc::new(Relay)).map(|_| ())).with_inject(["foo"])).await;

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
      scope.def_site().service::<Callable>().unwrap().call(())
    }
  }

  let root = Context::new();
  root.provide(Arc::new(Callable)).unwrap();

  let outer_origin = Slot::new();
  let oo = outer_origin.clone();
  mount(
    &root,
    sync_component("outer", move |ctx| {
      oo.set(ctx.clone());
      ctx.provide(Arc::new(CallerOuter)).map(|_| ())
    })
    .with_inject(["callable"]),
  )
  .await;

  let outer_ctx = outer_origin.take().unwrap();
  let seen = Slot::new();
  let seen_cb = seen.clone();
  run_inject(&root, ["caller_outer"], move |ctx| {
    let outer = ctx.service::<CallerOuter>().unwrap();
    seen_cb.set(outer.call(&outer));
    Ok(())
  })
  .await;
  assert!(seen.take().unwrap().ptr_eq(&outer_ctx));
}

// ---------------------------------------------------------------------------
// Callable services & scoped extensions
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct MapConfig(BTreeMap<String, i32>);

impl MapConfig {
  fn from_pairs(pairs: &[(&str, i32)]) -> Self {
    Self(pairs.iter().map(|(k, v)| ((*k).to_owned(), *v)).collect())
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
  root.provide(Arc::new(FunctionalFoo { base: MapConfig::from_pairs(&[("a", 1)]) })).unwrap();

  let foo0 = root.service::<FunctionalFoo>().unwrap();
  assert_eq!(foo0.call(None), MapConfig::from_pairs(&[("a", 1)]));

  let ctx1 = root.intercept::<FunctionalFoo>(MapConfig::from_pairs(&[("b", 2)]));
  let foo1 = ctx1.service::<FunctionalFoo>().unwrap();
  assert_eq!(foo1.call(None), MapConfig::from_pairs(&[("a", 1), ("b", 2)]));

  let foo2 = foo0.extend_config(&foo0, MapConfig::from_pairs(&[("c", 3)]));
  assert_eq!(foo2.call(None), MapConfig::from_pairs(&[("a", 1), ("c", 3)]));

  let foo3 = foo1.extend_config(&foo1, MapConfig::from_pairs(&[("d", 4)]));
  assert_eq!(foo3.call(None), MapConfig::from_pairs(&[("a", 1), ("b", 2), ("d", 4)]));
}

#[tokio::test]
async fn callable_extensions_use_service_shadow_for_dependencies() {
  define_service!(Dependency(&'static str), "dependency");
  define_service!(CallableDep, "callable");
  impl CallableService for CallableDep {
    type Input = ();
    type Output = &'static str;

    fn invoke(&self, scope: &Scoped<Self>, _input: ()) -> &'static str {
      scope.def_site().service::<Dependency>().unwrap().0
    }
  }

  let root = Context::new();
  root.provide(Arc::new(Dependency("dep-ok"))).unwrap();
  mount(&root, sync_component("callable", |ctx| ctx.provide(Arc::new(CallableDep)).map(|_| ())).with_inject(["dependency"])).await;

  let res = Slot::new();
  let res_cb = res.clone();
  run_inject(&root, ["callable"], move |ctx| {
    let c = ctx.service::<CallableDep>().unwrap();
    let ext = c.extend(Arc::new(CallableDep));
    res_cb.set((c.call(()), ext.call(())));
    Ok(())
  })
  .await;

  assert_eq!(res.get(), Some(("dep-ok", "dep-ok")));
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
  let provider = mount(&root, sync_component("provider", |ctx| ctx.provide(Arc::new(GatedCheckSvc(7))).map(|_| ()))).await;

  let dep_ctx_slot = Slot::new();
  let dep_ctx_cb = dep_ctx_slot.clone();
  let gate = Gate::new();
  let gate_c = gate.clone();

  mount(
    &root,
    sync_component("dependent", move |ctx| {
      dep_ctx_cb.set(ctx.clone());
      let gate = gate_c.clone();
      ctx.effect(
        move || {
          let gate = gate.clone();
          Ok(async_disposer(move || async move {
            gate.notify_entered();
            gate.wait_release().await;
            Ok(())
          }))
        },
        Some("gated-unload"),
      )?;
      Ok(())
    })
    .with_inject([GatedCheckSvc::NAME]),
  )
  .await;

  let allowed_ctx = dep_ctx_slot.take().unwrap();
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
    _ = gate.wait_entered() => {}
  }

  // Live slot is gone, so allowed_ctx resolves via adm_fiber.dependencies while denied_ctx is still rejected.
  assert!(allowed_ctx.get_service::<GatedCheckSvc>().is_none());
  assert_eq!(allowed_ctx.service::<GatedCheckSvc>().unwrap().0, 7);
  assert!(denied_ctx.get_service::<GatedCheckSvc>().is_none());
  assert!(matches!(denied_ctx.service::<GatedCheckSvc>(), Err(CoreError::NotProvided(ref n)) if n == GatedCheckSvc::NAME));

  gate.release_all();
  prov_dispose.await.unwrap();
  root.flush().await;
}

#[tokio::test]
async fn optional_scoped_inject_metadata_starts_when_absent_and_resolves_when_registered() {
  let root = Context::new();
  let typed_observations = EventLog::<Option<FooConfig>>::new();
  let named_observations = EventLog::<Option<FooConfig>>::new();

  let typed_cb = typed_observations.clone();
  run_inject(&root.intercept::<InterceptFoo>(FooConfig::abc(None, Some(2), None)), Inject::empty().optional_with::<InterceptFoo>(FooConfig::abc(Some(1), Some(1), None)), move |ctx| {
    typed_cb.push(ctx.get_service::<InterceptFoo>().map(|svc| svc.resolve_intercept_with_caller(&ctx, Some(&ctx))));
    Ok(())
  })
  .await;

  let named_cb = named_observations.clone();
  run_inject(&root, Inject::empty().optional_named_meta(InterceptFoo::NAME, FooConfig::abc(Some(10), None, Some(30))), move |ctx| {
    named_cb.push(ctx.get_service::<InterceptFoo>().map(|svc| svc.resolve_intercept()));
    Ok(())
  })
  .await;

  assert_eq!(typed_observations.snapshot(), vec![None]);
  assert_eq!(named_observations.snapshot(), vec![None]);

  let disp = root.provide(Arc::new(InterceptFoo)).unwrap();
  root.flush().await;

  assert_eq!(typed_observations.snapshot(), vec![None, Some(FooConfig::abc(Some(1), Some(2), None))]);
  assert_eq!(named_observations.snapshot(), vec![None, Some(FooConfig::abc(Some(10), None, Some(30)))]);

  disp.dispose().await.unwrap();
  root.flush().await;
}
