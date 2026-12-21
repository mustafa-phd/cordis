use super::state::Context;
use crate::component::{Component, Inject};
use crate::error::{AccessError, CoreError};
use crate::events::{EventKey, EventOptions, SupportsSyncListener, SyncMode};
use crate::fiber::{Disposable, EffectOutput, Fiber, FiberOptions};
use crate::scoped::Scoped;
use crate::service::Service;
use futures_util::future::BoxFuture;
use std::any::Any;
use std::sync::Arc;

impl Context {
    /// Resolves a typed service enforcing `inject` permissions, returning `Result<Scoped<S>, AccessError>`.
    #[inline]
    pub fn service<S: Service>(&self) -> Result<Scoped<S>, AccessError> {
        self.inner.root.services.resolve_service_typed::<S>(self)
    }

    /// Resolves a service by name enforcing `inject` permissions, downcasting to `T`.
    pub fn service_named<T: Any + Send + Sync + 'static>(
        &self,
        name: &str,
    ) -> Result<Scoped<T>, AccessError> {
        self.services().service_named::<T>(name)
    }

    /// Resolves a service inside a namespace (e.g. `namespace = "std"`, `key = "foo"` -> `"std:foo"`).
    pub fn service_in_namespace<T: Any + Send + Sync + 'static>(
        &self,
        namespace: &str,
        key: &str,
    ) -> Result<Scoped<T>, AccessError> {
        self.services().service_in_namespace::<T>(namespace, key)
    }

    /// Gets a typed service without requiring `inject`, returning `Option<Scoped<S>>`.
    pub fn get_service<S: Service>(&self) -> Option<Scoped<S>> {
        self.services().get::<S>()
    }

    /// Gets a service by name without requiring `inject`.
    pub fn get_named<T: Any + Send + Sync + 'static>(&self, name: &str) -> Option<Scoped<T>> {
        self.services().get_named::<T>(name)
    }

    /// Registers a typed [`Service`] implementation on this context, automatically
    /// withdrawing it when the owning fiber unloads.
    #[track_caller]
    pub fn provide<S: Service>(&self, service: Arc<S>) -> Result<Disposable, CoreError> {
        self.services().provide::<S>(service)
    }

    /// Registers a named service value on this context.
    #[track_caller]
    pub fn provide_named<T: Any + Send + Sync + 'static>(
        &self,
        name: impl Into<String>,
        value: Arc<T>,
    ) -> Result<Disposable, CoreError> {
        self.services().provide_named(name, value)
    }

    /// Replaces the value of a typed service provided by the current fiber.
    pub fn set_service<S: Service>(&self, service: Arc<S>) -> Result<(), AccessError> {
        self.services().set::<S>(service)
    }

    /// Replaces the value of a named service provided by the current fiber.
    pub fn set_named<T: Any + Send + Sync + 'static>(
        &self,
        name: &str,
        value: Arc<T>,
    ) -> Result<(), AccessError> {
        self.services().set_named(name, value)
    }

    /// Instantiates a [`Component`] in this context and returns its [`Fiber`].
    pub fn use_component(&self, component: Component) -> Result<Fiber, CoreError> {
        self.components().use_component(component)
    }

    /// Instantiates a [`Component`] with explicit configuration and [`FiberOptions`].
    pub fn use_component_with(
        &self,
        component: Component,
        config: Arc<dyn Any + Send + Sync>,
        options: FiberOptions,
    ) -> Result<Fiber, CoreError> {
        self.components()
            .use_component_with(component, config, options)
    }

    /// Shorthand for registering a child component with required dependencies `deps`.
    pub fn inject<F>(&self, deps: impl Into<Inject>, callback: F) -> Result<Fiber, CoreError>
    where
        F: Fn(Context) -> Result<EffectOutput, CoreError> + Send + Sync + 'static,
    {
        self.components().inject(deps, callback)
    }

    /// Shorthand for registering an async child component with required dependencies `deps`.
    pub fn inject_async<F>(&self, deps: impl Into<Inject>, callback: F) -> Result<Fiber, CoreError>
    where
        F: Fn(Context) -> BoxFuture<'static, Result<EffectOutput, CoreError>>
            + Send
            + Sync
            + 'static,
    {
        self.components().inject_async(deps, callback)
    }

    /// Registers a revertible effect on this context's fiber.
    #[track_caller]
    pub fn effect<F>(&self, setup: F, label: Option<&str>) -> Result<Disposable, CoreError>
    where
        F: FnOnce() -> Result<EffectOutput, CoreError>,
    {
        let owner = self.use_site();
        owner.fiber().effect_in_context(&owner, setup, label)
    }

    /// Subscribes a synchronous typed event listener automatically cleaned up when this context's fiber unloads.
    ///
    /// Accepted for both [`SyncMode`] and [`AsyncMode`](crate::AsyncMode) events.
    pub fn on<E, F>(&self, listener: F, options: EventOptions) -> Result<Disposable, CoreError>
    where
        E: EventKey,
        E::Mode: SupportsSyncListener,
        F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static,
    {
        self.events().on::<E, F>(listener, options)
    }

    /// Subscribes a one-shot synchronous typed event listener.
    ///
    /// Accepted for both [`SyncMode`] and [`AsyncMode`](crate::AsyncMode) events.
    pub fn once<E, F>(&self, listener: F, options: EventOptions) -> Result<Disposable, CoreError>
    where
        E: EventKey,
        E::Mode: SupportsSyncListener,
        F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static,
    {
        self.events().once::<E, F>(listener, options)
    }

    /// Dispatches a [`SyncMode`] typed event synchronously to all matching listeners.
    pub fn emit<E: EventKey<Mode = SyncMode>>(
        &self,
        payload: &E::Payload,
    ) -> Result<(), crate::error::AggregateError> {
        self.events().emit::<E>(payload)
    }

    /// Dispatches a [`SyncMode`] typed event synchronously with a filtering context.
    pub fn emit_with<E: EventKey<Mode = SyncMode>>(
        &self,
        source: &Context,
        payload: &E::Payload,
    ) -> Result<(), crate::error::AggregateError> {
        self.events().emit_with::<E>(source, payload)
    }
}
