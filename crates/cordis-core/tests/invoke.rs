use cordis_core::{CallableService, Component, Context, EffectOutput, Scoped, Service};
use std::collections::BTreeMap;
use std::sync::Arc;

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
    root.provide(Arc::new(FunctionalFoo {
        base: MapConfig::single("a", 1),
    }))
    .unwrap();

    // Direct call from root
    let foo0 = root.service::<FunctionalFoo>().unwrap();
    assert_eq!(foo0.call(None), MapConfig::single("a", 1));

    // Call with intercept metadata
    let ctx1 = root.intercept::<FunctionalFoo>(MapConfig::single("b", 2));
    let foo1 = ctx1.service::<FunctionalFoo>().unwrap();
    let mut expected_ab = MapConfig::single("a", 1);
    expected_ab.merge(&MapConfig::single("b", 2));
    assert_eq!(foo1.call(None), expected_ab);

    // Extended service from root
    let foo2 = foo0.extend_config(&foo0, MapConfig::single("c", 3));
    let mut expected_ac = MapConfig::single("a", 1);
    expected_ac.merge(&MapConfig::single("c", 3));
    assert_eq!(foo2.call(None), expected_ac);

    // Extended service from intercepted context preserves use_site intercept!
    let foo3 = foo1.extend_config(&foo1, MapConfig::single("d", 4));
    let mut expected_abd = expected_ab.clone();
    expected_abd.merge(&MapConfig::single("d", 4));
    assert_eq!(foo3.call(None), expected_abd);
}

#[tokio::test]
async fn callable_extensions_use_service_shadow_for_dependencies() {
    struct Dependency(&'static str);
    impl Service for Dependency {
        const NAME: &'static str = "dependency";
        type Metadata = ();
    }

    struct Callable;
    impl Service for Callable {
        const NAME: &'static str = "callable";
        type Metadata = ();
    }
    impl CallableService for Callable {
        type Input = ();
        type Output = &'static str;

        fn invoke(&self, scope: &Scoped<Self>, _input: ()) -> &'static str {
            scope.shadow_ctx().service::<Dependency>().unwrap().0
        }
    }

    let root = Context::new();
    root.provide(Arc::new(Dependency("dep-ok"))).unwrap();

    root.use_component(
        Component::new(|ctx| {
            ctx.provide(Arc::new(Callable))?;
            Ok(EffectOutput::None)
        })
        .with_inject(["dependency"]),
    )
    .unwrap()
    .await_active()
    .await
    .unwrap();

    let res = Arc::new(std::sync::Mutex::new(None));
    let res_cb = Arc::clone(&res);
    root.inject(["callable"], move |ctx| {
        let c = ctx.service::<Callable>().unwrap();
        let ext = c.extend(Arc::new(Callable));
        *res_cb.lock().unwrap() = Some((c.call(()), ext.call(())));
        Ok(EffectOutput::None)
    })
    .unwrap()
    .await_active()
    .await
    .unwrap();

    assert_eq!(*res.lock().unwrap(), Some(("dep-ok", "dep-ok")));
}
