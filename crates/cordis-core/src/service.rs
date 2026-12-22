use crate::context::Context;
use crate::reflect::locate;
use crate::scoped::Scoped;
use std::any::Any;

/// Trait implemented by services registered on a Cordis [`Context`].
pub trait Service: Any + Send + Sync + 'static {
    const NAME: &'static str;
    type Metadata: Clone + Default + Send + Sync + 'static;

    fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
        values.last().cloned().unwrap_or_default()
    }

    fn resolve_intercept(&self, ctx: &Context) -> Self::Metadata {
        self.resolve_intercept_with_caller(ctx, None)
    }

    fn resolve_intercept_with_caller(
        &self,
        use_site: &Context,
        caller: Option<&Context>,
    ) -> Self::Metadata {
        let leading = locate(caller.unwrap_or(use_site), Self::NAME)
            .and_then(|l| l.fiber)
            .and_then(|f| f.inject_metadata::<Self::Metadata>(Self::NAME));
        let values =
            use_site.collect_intercepts_with_leading::<Self::Metadata>(Self::NAME, leading);
        self.merge_intercept(&values)
    }

    fn filter(&self, service_ctx: &Context, target: &Context) -> bool {
        service_ctx.realm_of(Self::NAME) == target.realm_of(Self::NAME)
    }

    fn check(&self, _dependent_ctx: &Context) -> bool {
        true
    }
}

/// Optional trait for services invocable directly like functions.
pub trait CallableService: Service {
    type Input;
    type Output;

    fn invoke(&self, scope: &Scoped<Self>, input: Self::Input) -> Self::Output;
}
