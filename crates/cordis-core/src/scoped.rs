use crate::context::Context;
use crate::service::{CallableService, Service};
use std::ops::Deref;
use std::sync::Arc;

/// Explicit scoped handle to a resolved service, replacing JavaScript's implicit
/// `createTraceable` / `createShadowMethod` `Proxy` wrappers.
///
/// A `Scoped<T>` pairs an `Arc<T>` service reference with:
/// - `def_site`: the context where the service itself was defined/provided (governs service resolution inside the service).
/// - `use_site`: the context where the service is being consumed (governs isolation, interception, and effect ownership).
/// - `caller`: the def-site context of the code that accessed this service (governs admitting-fiber `inject` metadata).
pub struct Scoped<T: ?Sized> {
    service: Arc<T>,
    def_site: Context,
    use_site: Context,
    caller: Context,
}

impl<T: ?Sized> Clone for Scoped<T> {
    fn clone(&self) -> Self {
        Self {
            service: Arc::clone(&self.service),
            def_site: self.def_site.clone(),
            use_site: self.use_site.clone(),
            caller: self.caller.clone(),
        }
    }
}

impl<T: ?Sized> Scoped<T> {
    /// Create a new [`Scoped<T>`] handle.
    pub fn new(service: Arc<T>, def_site: Context, use_site: Context, caller: Context) -> Self {
        Self {
            service,
            def_site: def_site.def_site(),
            use_site: use_site.use_site(),
            caller: caller.def_site(),
        }
    }

    /// Create a new [`Scoped<T>`] handle from already-normalized `def_site`, `use_site`,
    /// and `caller` contexts (each with `shadow_depth() == 0`), avoiding redundant clones.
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

    /// Returns a reference to the underlying `Arc<T>`.
    pub fn inner(&self) -> &Arc<T> {
        &self.service
    }

    /// Consumes the handle and returns the underlying `Arc<T>`.
    pub fn into_inner(self) -> Arc<T> {
        self.service
    }

    /// Returns the service's definition-site context (where the service was provided).
    pub fn def_site(&self) -> &Context {
        &self.def_site
    }

    /// Returns the consumer's use-site context (where effects, isolation, and interception apply).
    pub fn use_site(&self) -> &Context {
        &self.use_site
    }

    /// Returns the caller's def-site context (the code that accessed this service).
    pub fn caller(&self) -> &Context {
        &self.caller
    }

    /// Constructs the shadow [`Context`] for executing methods on this service:
    /// - Service lookups (`ctx.service::<S>()`) resolve against `self.def_site` (1-level shadow).
    /// - Effects, isolation, and interception operate on `self.use_site`.
    pub fn shadow_ctx(&self) -> Context {
        self.use_site.with_shadow(&self.def_site)
    }

    /// Derives an extended [`Scoped<U>`] preserving `def_site`, `use_site`, and `caller`
    /// (replacing JavaScript `Service.prototype[Service.extend]`).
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
    /// Resolves effective intercept metadata for this scoped service access,
    /// combining the admitting fiber's `inject` metadata (from `self.caller`) and
    /// outer-to-inner `ctx.intercept()` entries (from `self.use_site`).
    pub fn resolve_intercept(&self) -> T::Metadata {
        self.service
            .resolve_intercept_with_caller(&self.use_site, Some(&self.caller))
    }
}

impl<T: CallableService> Scoped<T> {
    /// Invokes the callable service with this scoped handle.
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
