use crate::context::Context;
use crate::service::{CallableService, Service};
use std::ops::Deref;
use std::sync::Arc;

/// Explicit scoped handle pairing an `Arc<T>` service with `def_site`, `use_site`, and `caller`.
pub struct Scoped<T: ?Sized> {
    service: Arc<T>,
    def_site: Context,
    use_site: Context,
    caller: Context,
}

impl<T: ?Sized> Clone for Scoped<T> {
    fn clone(&self) -> Self {
        self.extend(Arc::clone(&self.service))
    }
}

impl<T: ?Sized> Scoped<T> {
    pub fn new(service: Arc<T>, def_site: Context, use_site: Context, caller: Context) -> Self {
        Self {
            service,
            def_site: def_site.def_site(),
            use_site: use_site.use_site(),
            caller: caller.def_site(),
        }
    }

    #[inline]
    pub(crate) fn new_normalized(
        service: Arc<T>,
        def_site: Context,
        use_site: Context,
        caller: Context,
    ) -> Self {
        debug_assert_eq!(def_site.shadow_depth(), 0);
        debug_assert_eq!(use_site.shadow_depth(), 0);
        debug_assert_eq!(caller.shadow_depth(), 0);
        Self {
            service,
            def_site,
            use_site,
            caller,
        }
    }

    pub fn inner(&self) -> &Arc<T> {
        &self.service
    }

    pub fn into_inner(self) -> Arc<T> {
        self.service
    }

    pub fn def_site(&self) -> &Context {
        &self.def_site
    }

    pub fn use_site(&self) -> &Context {
        &self.use_site
    }

    pub fn caller(&self) -> &Context {
        &self.caller
    }

    pub fn shadow_ctx(&self) -> Context {
        self.use_site.with_shadow(&self.def_site)
    }

    pub fn extend<U: ?Sized>(&self, derived: Arc<U>) -> Scoped<U> {
        Scoped {
            service: derived,
            def_site: self.def_site.clone(),
            use_site: self.use_site.clone(),
            caller: self.caller.clone(),
        }
    }
}

impl<T: Service> Scoped<T> {
    pub fn resolve_intercept(&self) -> T::Metadata {
        self.service
            .resolve_intercept_with_caller(&self.use_site, Some(&self.caller))
    }
}

impl<T: CallableService> Scoped<T> {
    pub fn call(&self, input: T::Input) -> T::Output {
        self.service.invoke(self, input)
    }
}

impl<T: ?Sized> Deref for Scoped<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.service
    }
}

impl<T: ?Sized> std::fmt::Debug for Scoped<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Scoped")
            .field("service", &std::any::type_name::<T>())
            .field("def_site", &self.def_site)
            .field("use_site", &self.use_site)
            .field("caller", &self.caller)
            .finish()
    }
}
