use crate::context::Context;
use crate::reflect::locate;
use crate::scoped::Scoped;
use std::any::Any;

/// Trait implemented by services registered on a Cordis [`Context`].
///
/// Replaces JavaScript `Service` subclasses, symbol hooks (`[Service.check]`,
/// `[Service.mergeIntercept]`, `[Service.resolveIntercept]`, `[Context.filter]`),
/// and prototype-chain metadata lookups with static Rust types.
pub trait Service: Any + Send + Sync + 'static {
    /// Canonical service name under which this service is registered (e.g. `"foo"` or `"std:http"`).
    const NAME: &'static str;

    /// Interception metadata type associated with this service.
    type Metadata: Clone + Default + Send + Sync + 'static;

    /// Merge intercept metadata values ordered from lowest to highest precedence
    /// (admitting fiber `inject` metadata first, then outer-to-inner `ctx.intercept` entries).
    ///
    /// Defaults to taking the highest-precedence value if any exist, or `Default::default()`.
    fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
        values.last().cloned().unwrap_or_default()
    }

    /// Resolve effective intercept metadata for `ctx` (using `caller` if provided,
    /// otherwise `ctx.def_site()`), combining the admitting fiber's `inject` metadata
    /// and ancestor `ctx.intercept()` entries via [`Service::merge_intercept`].
    fn resolve_intercept(&self, ctx: &Context) -> Self::Metadata {
        self.resolve_intercept_with_caller(ctx, None)
    }

    /// Resolve effective intercept metadata using an explicit `caller` context for
    /// declaring-fiber `inject` lookup and `use_site` for `ctx.intercept()` layers.
    fn resolve_intercept_with_caller(
        &self,
        use_site: &Context,
        caller: Option<&Context>,
    ) -> Self::Metadata {
        let mut values: Vec<Self::Metadata> =
            use_site.collect_intercepts::<Self::Metadata>(Self::NAME);
        let lookup_site = caller.unwrap_or(use_site);
        if let Some(located) = locate(lookup_site, Self::NAME) {
            if let Some(fiber) = located.fiber {
                if let Some(meta) = fiber.inject_metadata::<Self::Metadata>(Self::NAME) {
                    values.insert(0, meta);
                }
            }
        }
        self.merge_intercept(&values)
    }

    /// Default event filter matching contexts in the same isolation realm for this service.
    fn filter(&self, service_ctx: &Context, target: &Context) -> bool {
        service_ctx.realm_of(Self::NAME) == target.realm_of(Self::NAME)
    }

    /// Optional availability predicate evaluated in a dependent's context before admitting it.
    fn check(&self, _dependent_ctx: &Context) -> bool {
        true
    }
}

/// Optional trait for services that can be invoked directly like functions,
/// replacing JavaScript `Service` prototype splicing (`[Service.invoke]`).
pub trait CallableService: Service {
    /// Input argument type passed to [`CallableService::invoke`].
    type Input;
    /// Output return type produced by [`CallableService::invoke`].
    type Output;

    /// Invoke the service with explicit [`Scoped<Self>`] access to `def_site`,
    /// `use_site`, and `caller` contexts.
    fn invoke(&self, scope: &Scoped<Self>, input: Self::Input) -> Self::Output;
}
