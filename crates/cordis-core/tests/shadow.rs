use cordis_core::{
    AccessErrorKind, CallableService, Component, Context, EffectOutput, RealmId, Scoped, Service,
};
use std::sync::{Arc, Mutex};

struct Inner;
impl Service for Inner {
    const NAME: &'static str = "inner";
    type Metadata = ();
}

impl Inner {
    fn hello(&self) -> &'static str {
        "hello"
    }
}

struct Outer;
impl Service for Outer {
    const NAME: &'static str = "outer";
    type Metadata = ();
}

impl Outer {
    fn inspect(&self, scope: &Scoped<Self>) -> (Context, Context, Context) {
        let shadow = scope.shadow_ctx();
        let inner = shadow.service::<Inner>().unwrap();
        (
            inner.caller().clone(),
            inner.shadow_ctx().def_site(),
            shadow.def_site(),
        )
    }

    fn inspect_via_get(&self, scope: &Scoped<Self>) -> Context {
        let inner = scope.shadow_ctx().get_service::<Inner>().unwrap();
        inner.caller().clone()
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
    root.use_component(Component::new(move |ctx| {
        *io.lock().unwrap() = Some(ctx.clone());
        ctx.provide(Arc::new(Inner))?;
        Ok(EffectOutput::None)
    }))
    .unwrap()
    .await_active()
    .await
    .unwrap();

    let oo = Arc::clone(&outer_origin);
    root.use_component(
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

    // Accessed from an injected consumer
    let res = Arc::new(Mutex::new(None));
    let res_cb = Arc::clone(&res);
    root.inject(["outer"], move |ctx| {
        let outer = ctx.service::<Outer>().unwrap();
        *res_cb.lock().unwrap() = Some((
            outer.inspect(&outer),
            outer.inspect_via_get(&outer),
            outer.derive(&outer),
        ));
        Ok(EffectOutput::None)
    })
    .unwrap()
    .await_active()
    .await
    .unwrap();

    let ((caller, inner_shadow, outer_shadow), via_get_caller, (derived_tag, derived_caller)) =
        res.lock().unwrap().take().unwrap();
    assert!(caller.ptr_eq(&outer_ctx));
    assert!(inner_shadow.ptr_eq(&inner_ctx));
    assert!(outer_shadow.ptr_eq(&outer_ctx));
    assert!(via_get_caller.ptr_eq(&outer_ctx));
    assert_eq!(derived_tag, "derived");
    assert!(derived_caller.ptr_eq(&outer_ctx));

    // Accessing from root must not collapse the shadow!
    let direct_outer = root.service::<Outer>().unwrap();
    let (d_caller, d_inner_shadow, d_outer_shadow) = direct_outer.inspect(&direct_outer);
    assert!(d_caller.ptr_eq(&outer_ctx));
    assert!(d_inner_shadow.ptr_eq(&inner_ctx));
    assert!(d_outer_shadow.ptr_eq(&outer_ctx));
    assert_eq!(direct_outer.shadow_ctx().shadow_depth(), 1);
}

#[tokio::test]
async fn applies_service_inject_when_entered_from_root_and_allows_root_provided_unchecked() {
    struct UninjectedOuter;
    impl Service for UninjectedOuter {
        const NAME: &'static str = "uninjected";
        type Metadata = ();
    }

    struct Rooted;
    impl Service for Rooted {
        const NAME: &'static str = "rooted";
        type Metadata = ();
    }

    let root = Context::new();
    root.use_component(Component::new(|ctx| {
        ctx.provide(Arc::new(Inner))?;
        Ok(EffectOutput::None)
    }))
    .unwrap()
    .await_active()
    .await
    .unwrap();

    // Deliberately does NOT inject `inner`
    root.use_component(Component::new(|ctx| {
        ctx.provide(Arc::new(UninjectedOuter))?;
        Ok(EffectOutput::None)
    }))
    .unwrap()
    .await_active()
    .await
    .unwrap();

    // Entered from root -> must still fail with NotInjected
    let scoped = root.service::<UninjectedOuter>().unwrap();
    let err = scoped.shadow_ctx().service::<Inner>().unwrap_err();
    assert_eq!(err.kind, AccessErrorKind::NotInjected);
    assert_eq!(err.message, "cannot get property \"inner\" without inject");

    // Provided directly on root -> unchecked access succeeds
    root.provide(Arc::new(Rooted)).unwrap();
    let rooted = root.service::<Rooted>().unwrap();
    assert_eq!(
        rooted.shadow_ctx().service::<Inner>().unwrap().hello(),
        "hello"
    );
}

#[tokio::test]
async fn resolves_same_name_own_provisions_at_definition_sites() {
    struct Probe {
        tag: &'static str,
    }
    impl Service for Probe {
        const NAME: &'static str = "foo";
        type Metadata = ();
    }
    impl Probe {
        fn inspect(&self, scope: &Scoped<Self>) -> (&'static str, Option<RealmId>) {
            let shadow = scope.shadow_ctx();
            let resolved_tag = shadow.service::<Probe>().unwrap().tag;
            let use_realm = shadow.realm_of("foo");
            (resolved_tag, use_realm)
        }
    }

    struct Relay;
    impl Service for Relay {
        const NAME: &'static str = "relay";
        type Metadata = ();
    }
    impl Relay {
        fn inspect(&self, scope: &Scoped<Self>) -> (&'static str, Option<RealmId>) {
            let probe = scope.shadow_ctx().service::<Probe>().unwrap();
            probe.inspect(&probe)
        }
    }

    let first = RealmId::new();
    let second = RealmId::new();
    let root = Context::new();
    root.use_component(Component::new(move |ctx| {
        ctx.isolate::<Probe>(Some(first))
            .provide(Arc::new(Probe { tag: "first" }))?;
        ctx.isolate::<Probe>(Some(second))
            .provide(Arc::new(Probe { tag: "second" }))?;
        Ok(EffectOutput::None)
    }))
    .unwrap()
    .await_active()
    .await
    .unwrap();

    root.isolate::<Probe>(Some(first))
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

    let relay = root
        .isolate::<Probe>(Some(second))
        .service::<Relay>()
        .unwrap();
    assert_eq!(relay.inspect(&relay), ("first", Some(second)));

    let direct_probe = root
        .isolate::<Probe>(Some(second))
        .service::<Probe>()
        .unwrap();
    assert_eq!(
        direct_probe.inspect(&direct_probe),
        ("second", Some(second))
    );
}

#[tokio::test]
async fn exposes_caller_to_callable_service_and_strips_shadow_on_component_creation() {
    struct Callable;
    impl Service for Callable {
        const NAME: &'static str = "callable";
        type Metadata = ();
    }
    impl CallableService for Callable {
        type Input = ();
        type Output = Context;

        fn invoke(&self, scope: &Scoped<Self>, _input: ()) -> Context {
            scope.caller().clone()
        }
    }

    struct CallerOuter;
    impl Service for CallerOuter {
        const NAME: &'static str = "caller_outer";
        type Metadata = ();
    }
    impl CallerOuter {
        fn call(&self, scope: &Scoped<Self>) -> Context {
            let callable = scope.shadow_ctx().service::<Callable>().unwrap();
            callable.call(())
        }
    }

    let root = Context::new();
    root.provide(Arc::new(Callable)).unwrap();

    let outer_origin: Arc<Mutex<Option<Context>>> = Arc::new(Mutex::new(None));
    let oo = Arc::clone(&outer_origin);
    root.use_component(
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
    root.inject(["caller_outer"], move |ctx| {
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
