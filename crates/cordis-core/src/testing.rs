//! Ergonomic dependency-injection test harness for Cordis.
//!
//! Provides [`TestContextBuilder`] and [`TestContext`] for NestJS-style DI
//! testing with O(1) test-scoped service overrides, cross-fiber service
//! replacement, clean multi-component activation, and automatic lifecycle
//! teardown (`close().await` plus a safe `Drop` fallback).

use crate::component::Component;
use crate::context::Context;
use crate::error::{AccessError, CoreError};
use crate::fiber::{Fiber, FiberOptions};
use crate::scheduler::Spawner;
use crate::scoped::Scoped;
use crate::service::Service;
use std::any::Any;
use std::fmt;
use std::ops::Deref;
use std::sync::Arc;
use std::time::Duration;

const DROP_POLL_BUDGET: usize = 64;

struct ComponentRegistration {
    component: Component,
    config: Option<Arc<dyn Any + Send + Sync>>,
    options: Option<FiberOptions>,
}

type OverrideSetupFn = Box<dyn FnOnce(&Context) + Send>;

/// Fluent builder for constructing an isolated [`TestContext`] with O(1)
/// test-scoped service overrides and registered components.
#[derive(Default)]
pub struct TestContextBuilder {
    spawner: Option<Arc<dyn Spawner>>,
    overrides: Vec<OverrideSetupFn>,
    components: Vec<ComponentRegistration>,
    apply_timeout: Option<Option<Duration>>,
    dispose_timeout: Option<Option<Duration>>,
}

impl TestContextBuilder {
    /// Creates a new empty [`TestContextBuilder`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Configures an external [`Spawner`] for the underlying test [`Context`].
    pub fn with_spawner(mut self, spawner: Arc<dyn Spawner>) -> Self {
        self.spawner = Some(spawner);
        self
    }

    /// Overrides the default component activation (`apply`) timeout on the test context.
    pub fn with_apply_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.apply_timeout = Some(timeout);
        self
    }

    /// Overrides the default fiber teardown (`dispose`) timeout on the test context.
    pub fn with_dispose_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.dispose_timeout = Some(timeout);
        self
    }

    /// Disables both default `apply` and `dispose` timeouts on the test context.
    pub fn without_timeouts(mut self) -> Self {
        self.apply_timeout = Some(None);
        self.dispose_timeout = Some(None);
        self
    }

    /// Registers an O(1) test-scoped override for typed [`Service`] `S`.
    ///
    /// Overrides take precedence over any real component providing `S` without
    /// causing duplicate registration or cross-fiber ownership errors.
    #[track_caller]
    pub fn override_service<S: Service>(mut self, service: Arc<S>) -> Self {
        self.overrides.push(Box::new(move |ctx| {
            ctx.services().set_test_override_typed::<S>(service);
        }));
        self
    }

    /// Convenience wrapper around [`TestContextBuilder::override_service`] taking `S` by value.
    #[track_caller]
    pub fn override_service_value<S: Service>(self, service: S) -> Self {
        self.override_service(Arc::new(service))
    }

    /// Registers an O(1) test-scoped override for a named service.
    ///
    /// Overrides take precedence over any real component providing `name` without
    /// causing duplicate registration or cross-fiber ownership errors.
    #[track_caller]
    pub fn override_named<T: Any + Send + Sync + 'static>(
        mut self,
        name: impl Into<String>,
        service: Arc<T>,
    ) -> Self {
        let name = name.into();
        self.overrides.push(Box::new(move |ctx| {
            ctx.services().set_test_override_named(name, service);
        }));
        self
    }

    /// Convenience wrapper around [`TestContextBuilder::override_named`] taking `T` by value.
    #[track_caller]
    pub fn override_named_value<T: Any + Send + Sync + 'static>(
        self,
        name: impl Into<String>,
        service: T,
    ) -> Self {
        self.override_named(name, Arc::new(service))
    }

    /// Registers a [`Component`] to be attached and activated when [`TestContextBuilder::compile`] runs.
    pub fn with_component(mut self, component: Component) -> Self {
        self.components.push(ComponentRegistration {
            component,
            config: None,
            options: None,
        });
        self
    }

    /// Registers a [`Component`] with a typed configuration value.
    pub fn with_component_config<C: Any + Send + Sync + 'static>(
        mut self,
        component: Component,
        config: C,
    ) -> Self {
        self.components.push(ComponentRegistration {
            component,
            config: Some(Arc::new(config)),
            options: None,
        });
        self
    }

    /// Registers a [`Component`] with explicit configuration and [`FiberOptions`].
    pub fn with_component_with(
        mut self,
        component: Component,
        config: Arc<dyn Any + Send + Sync>,
        options: FiberOptions,
    ) -> Self {
        self.components.push(ComponentRegistration {
            component,
            config: Some(config),
            options: Some(options),
        });
        self
    }

    /// Registers multiple [`Component`] definitions in order.
    pub fn with_components<I>(mut self, components: I) -> Self
    where
        I: IntoIterator<Item = Component>,
    {
        for component in components {
            self = self.with_component(component);
        }
        self
    }

    /// Builds the test [`Context`], applies all configured service overrides,
    /// attaches all components, and drives their fibers until active.
    ///
    /// If any component fails to attach or activate, all previously attached
    /// fibers are cleanly disposed before returning the error.
    pub async fn compile(self) -> Result<TestContext, CoreError> {
        let ctx = Context::new_for_testing(self.spawner);
        if let Some(timeout) = self.apply_timeout {
            ctx.set_apply_timeout(timeout);
        }
        if let Some(timeout) = self.dispose_timeout {
            ctx.set_dispose_timeout(timeout);
        }

        for apply_override in self.overrides {
            apply_override(&ctx);
        }

        let mut test_ctx = TestContext {
            ctx,
            fibers: Vec::with_capacity(self.components.len()),
            closed: false,
        };

        for reg in self.components {
            let attach_res = match (reg.config, reg.options) {
                (Some(config), Some(options)) => {
                    test_ctx
                        .ctx
                        .use_component_with(reg.component, config, options)
                }
                (Some(config), None) => {
                    test_ctx
                        .ctx
                        .use_component_with(reg.component, config, FiberOptions::default())
                }
                (None, Some(options)) => {
                    test_ctx
                        .ctx
                        .use_component_with(reg.component, Arc::new(()), options)
                }
                (None, None) => test_ctx.ctx.use_component(reg.component),
            };
            match attach_res {
                Ok(fiber) => test_ctx.fibers.push(fiber),
                Err(err) => {
                    let _ = test_ctx.close().await;
                    return Err(err);
                }
            }
        }

        // Drive cooperative tasks to quiescence first so interdependent
        // components registered in any order can satisfy each other's `inject`.
        test_ctx.ctx.flush().await;

        // When backed by an external spawner, settle any fibers with in-flight
        // inertia in rounds until no fiber has pending transitions.
        loop {
            let mut settled_any = false;
            for fiber in &test_ctx.fibers {
                if fiber.has_inertia() {
                    fiber.settle().await;
                    settled_any = true;
                }
            }
            if !settled_any {
                break;
            }
        }

        for fiber in &test_ctx.fibers {
            if let Err(err) = fiber.await_active().await {
                let _ = test_ctx.close().await;
                return Err(err);
            }
        }

        Ok(test_ctx)
    }
}

impl fmt::Debug for TestContextBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestContextBuilder")
            .field("overrides", &self.overrides.len())
            .field("components", &self.components.len())
            .field("has_spawner", &self.spawner.is_some())
            .finish()
    }
}

/// Isolated test runtime wrapping a Cordis [`Context`] with O(1) test-scoped
/// service overrides and automatic lifecycle teardown.
///
/// Prefer calling [`TestContext::close`] at the end of async tests to await
/// asynchronous disposers cleanly. If dropped without calling `close()`, the
/// [`Drop`] implementation performs a safe best-effort teardown so parallel
/// tests never leak fibers or overridden services.
pub struct TestContext {
    ctx: Context,
    fibers: Vec<Fiber>,
    closed: bool,
}

impl TestContext {
    /// Starts a new [`TestContextBuilder`].
    pub fn builder() -> TestContextBuilder {
        TestContextBuilder::new()
    }

    /// Returns a reference to the underlying root [`Context`].
    #[inline]
    pub fn context(&self) -> &Context {
        &self.ctx
    }

    /// Returns the [`Fiber`] handles created for components registered on the builder,
    /// in registration order.
    #[inline]
    pub fn fibers(&self) -> &[Fiber] {
        &self.fibers
    }

    /// Gets a typed [`Service`] without requiring `inject`, returning `Option<Scoped<S>>`.
    #[inline]
    pub fn get_service<S: Service>(&self) -> Option<Scoped<S>> {
        self.ctx.get_service::<S>()
    }

    /// Gets a service by name without requiring `inject`.
    #[inline]
    pub fn get_named<T: Any + Send + Sync + 'static>(&self, name: &str) -> Option<Scoped<T>> {
        self.ctx.get_named::<T>(name)
    }

    /// Resolves a typed [`Service`] on the root test context.
    #[inline]
    pub fn service<S: Service>(&self) -> Result<Scoped<S>, AccessError> {
        self.ctx.service::<S>()
    }

    /// Resolves a named service on the root test context.
    #[inline]
    pub fn service_named<T: Any + Send + Sync + 'static>(
        &self,
        name: &str,
    ) -> Result<Scoped<T>, AccessError> {
        self.ctx.service_named::<T>(name)
    }

    /// Installs or replaces an O(1) test-scoped override for typed [`Service`] `S` at runtime,
    /// including services originally provided by child fibers/components.
    #[track_caller]
    pub fn override_service<S: Service>(&self, service: Arc<S>) {
        self.ctx.services().set_test_override_typed::<S>(service);
    }

    /// Convenience wrapper around [`TestContext::override_service`] taking `S` by value.
    #[track_caller]
    pub fn override_service_value<S: Service>(&self, service: S) {
        self.override_service(Arc::new(service));
    }

    /// Installs or replaces an O(1) test-scoped override for a named service at runtime,
    /// including services originally provided by child fibers/components.
    #[track_caller]
    pub fn override_named<T: Any + Send + Sync + 'static>(
        &self,
        name: impl Into<String>,
        service: Arc<T>,
    ) {
        self.ctx
            .services()
            .set_test_override_named(name.into(), service);
    }

    /// Convenience wrapper around [`TestContext::override_named`] taking `T` by value.
    #[track_caller]
    pub fn override_named_value<T: Any + Send + Sync + 'static>(
        &self,
        name: impl Into<String>,
        service: T,
    ) {
        self.override_named(name, Arc::new(service));
    }

    /// Removes a previously installed typed service override, restoring visibility
    /// of any underlying component-provided service.
    pub fn clear_override<S: Service>(&self) -> bool {
        self.ctx.services().clear_test_override_typed::<S>()
    }

    /// Removes a previously installed named service override, restoring visibility
    /// of any underlying component-provided service.
    pub fn clear_override_named(&self, name: &str) -> bool {
        self.ctx.services().clear_test_override_named(name)
    }

    /// Clears all test-scoped service overrides.
    pub fn clear_all_overrides(&self) {
        self.ctx.services().clear_all_test_overrides();
    }

    /// Disposes all attached fibers and clears all test-scoped overrides.
    pub async fn close(mut self) -> Result<(), CoreError> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        let res = self.ctx.fiber().dispose().await;
        self.ctx.services().clear_all_test_overrides();
        res
    }
}

impl Deref for TestContext {
    type Target = Context;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.ctx
    }
}

impl fmt::Debug for TestContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestContext")
            .field("ctx", &self.ctx)
            .field("fibers", &self.fibers.len())
            .field("closed", &self.closed)
            .finish()
    }
}

impl Drop for TestContext {
    fn drop(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;

        let mut fut = self.ctx.fiber().dispose();
        let waker = futures_util::task::noop_waker();
        let mut cx = std::task::Context::from_waker(&waker);
        let mut completed = false;
        for _ in 0..DROP_POLL_BUDGET {
            if fut.as_mut().poll(&mut cx).is_ready() {
                completed = true;
                break;
            }
        }

        if completed {
            self.ctx.services().clear_all_test_overrides();
        } else {
            #[cfg(not(target_arch = "wasm32"))]
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let ctx = self.ctx.clone();
                handle.spawn(async move {
                    let _ = fut.await;
                    ctx.services().clear_all_test_overrides();
                });
                return;
            }
            self.ctx.services().clear_all_test_overrides();
        }
    }
}
