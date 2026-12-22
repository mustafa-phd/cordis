//! Ergonomic DI test harness (`TestContextBuilder` and `TestContext`).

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

#[derive(Default)]
pub struct TestContextBuilder {
    spawner: Option<Arc<dyn Spawner>>,
    overrides: Vec<OverrideSetupFn>,
    components: Vec<ComponentRegistration>,
    apply_timeout: Option<Option<Duration>>,
    dispose_timeout: Option<Option<Duration>>,
}

impl TestContextBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_spawner(mut self, spawner: Arc<dyn Spawner>) -> Self {
        self.spawner = Some(spawner);
        self
    }

    pub fn with_apply_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.apply_timeout = Some(timeout);
        self
    }

    pub fn with_dispose_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.dispose_timeout = Some(timeout);
        self
    }

    pub fn without_timeouts(mut self) -> Self {
        self.apply_timeout = Some(None);
        self.dispose_timeout = Some(None);
        self
    }

    #[track_caller]
    pub fn override_service<S: Service>(mut self, service: Arc<S>) -> Self {
        self.overrides.push(Box::new(move |ctx| {
            ctx.services().set_test_override_typed::<S>(service);
        }));
        self
    }

    #[track_caller]
    pub fn override_service_value<S: Service>(self, service: S) -> Self {
        self.override_service(Arc::new(service))
    }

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

    #[track_caller]
    pub fn override_named_value<T: Any + Send + Sync + 'static>(
        self,
        name: impl Into<String>,
        service: T,
    ) -> Self {
        self.override_named(name, Arc::new(service))
    }

    fn push_component(
        mut self,
        component: Component,
        config: Option<Arc<dyn Any + Send + Sync>>,
        options: Option<FiberOptions>,
    ) -> Self {
        self.components.push(ComponentRegistration {
            component,
            config,
            options,
        });
        self
    }

    pub fn with_component(self, component: Component) -> Self {
        self.push_component(component, None, None)
    }

    pub fn with_component_config<C: Any + Send + Sync + 'static>(
        self,
        component: Component,
        config: C,
    ) -> Self {
        self.push_component(component, Some(Arc::new(config)), None)
    }

    pub fn with_component_with(
        self,
        component: Component,
        config: Arc<dyn Any + Send + Sync>,
        options: FiberOptions,
    ) -> Self {
        self.push_component(component, Some(config), Some(options))
    }

    pub fn with_components<I: IntoIterator<Item = Component>>(mut self, components: I) -> Self {
        for component in components {
            self = self.with_component(component);
        }
        self
    }

    pub async fn compile(self) -> Result<TestContext, CoreError> {
        let ctx = Context::new_for_testing(self.spawner);
        if let Some(t) = self.apply_timeout {
            ctx.set_apply_timeout(t);
        }
        if let Some(t) = self.dispose_timeout {
            ctx.set_dispose_timeout(t);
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
                (None, None) => test_ctx.ctx.use_component(reg.component),
                (cfg, opts) => test_ctx.ctx.use_component_with(
                    reg.component,
                    cfg.unwrap_or_else(|| Arc::new(())),
                    opts.unwrap_or_default(),
                ),
            };
            match attach_res {
                Ok(fiber) => test_ctx.fibers.push(fiber),
                Err(err) => {
                    let _ = test_ctx.close().await;
                    return Err(err);
                }
            }
        }
        test_ctx.ctx.flush().await;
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

pub struct TestContext {
    ctx: Context,
    fibers: Vec<Fiber>,
    closed: bool,
}

impl TestContext {
    pub fn builder() -> TestContextBuilder {
        TestContextBuilder::new()
    }

    #[inline]
    pub fn context(&self) -> &Context {
        &self.ctx
    }

    #[inline]
    pub fn fibers(&self) -> &[Fiber] {
        &self.fibers
    }

    #[inline]
    pub fn get_service<S: Service>(&self) -> Option<Scoped<S>> {
        self.ctx.get_service::<S>()
    }

    #[inline]
    pub fn get_named<T: Any + Send + Sync + 'static>(&self, name: &str) -> Option<Scoped<T>> {
        self.ctx.get_named::<T>(name)
    }

    #[inline]
    pub fn service<S: Service>(&self) -> Result<Scoped<S>, AccessError> {
        self.ctx.service::<S>()
    }

    #[inline]
    pub fn service_named<T: Any + Send + Sync + 'static>(
        &self,
        name: &str,
    ) -> Result<Scoped<T>, AccessError> {
        self.ctx.service_named::<T>(name)
    }

    #[track_caller]
    pub fn override_service<S: Service>(&self, service: Arc<S>) {
        self.ctx.services().set_test_override_typed::<S>(service);
    }

    #[track_caller]
    pub fn override_service_value<S: Service>(&self, service: S) {
        self.override_service(Arc::new(service));
    }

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

    #[track_caller]
    pub fn override_named_value<T: Any + Send + Sync + 'static>(
        &self,
        name: impl Into<String>,
        service: T,
    ) {
        self.override_named(name, Arc::new(service));
    }

    pub fn clear_override<S: Service>(&self) -> bool {
        self.ctx.services().clear_test_override_typed::<S>()
    }

    pub fn clear_override_named(&self, name: &str) -> bool {
        self.ctx.services().clear_test_override_named(name)
    }

    pub fn clear_all_overrides(&self) {
        self.ctx.services().clear_all_test_overrides();
    }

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
        if (0..DROP_POLL_BUDGET).any(|_| fut.as_mut().poll(&mut cx).is_ready()) {
            self.ctx.services().clear_all_test_overrides();
            return;
        }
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
