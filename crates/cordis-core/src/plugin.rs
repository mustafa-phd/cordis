//! Typed `Plugin` trait with synchronous pre-admission `prepare()`, native RPITIT `apply()`,
//! `TypeId`-sealed contracts, and the typed `PluginFiber<P>` handle.

use crate::component::{Component, ConfigContract, Inject};
use crate::context::Context;
use crate::effect::{Disposable, EffectOutput};
use crate::error::CoreError;
use crate::fiber::{Fiber, FiberOptions, UpdateNext};
use std::any::{Any, TypeId};
use std::borrow::Cow;
use std::fmt;
use std::future::Future;
use std::ops::Deref;
use std::sync::Arc;

/// Error returned when admitting or updating a typed [`Plugin`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluginError<E> {
  /// Synchronous [`Plugin::prepare`] validation failed before admission or update.
  Prepare(E),
  /// Underlying core runtime admission or update failed.
  Core(CoreError),
}

impl<E: fmt::Display> fmt::Display for PluginError<E> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Prepare(e) => fmt::Display::fmt(e, f),
      Self::Core(e) => fmt::Display::fmt(e, f),
    }
  }
}

impl<E: std::error::Error + 'static> std::error::Error for PluginError<E> {
  fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
    match self {
      Self::Prepare(e) => Some(e),
      Self::Core(e) => Some(e),
    }
  }
}

impl<E> From<CoreError> for PluginError<E> {
  fn from(err: CoreError) -> Self {
    Self::Core(err)
  }
}

/// Typed Rust plugin with synchronous pre-admission [`prepare`](Self::prepare) validation
/// and native async [`apply`](Self::apply).
pub trait Plugin: Send + Sync + 'static {
  type Config;
  type Input: Send + Sync + 'static;
  type PrepareError: std::error::Error;
  type ApplyError: std::error::Error;

  fn name(&self) -> Cow<'_, str> {
    Cow::Borrowed(std::any::type_name::<Self>())
  }

  fn inject(&self) -> Inject {
    Inject::empty()
  }

  fn provide(&self) -> Vec<String> {
    Vec::new()
  }

  fn prepare(&self, config: Self::Config) -> Result<Self::Input, Self::PrepareError>;

  fn apply(&self, ctx: Context, input: &Self::Input) -> impl Future<Output = Result<EffectOutput, Self::ApplyError>> + Send;
}

/// Sealed prepared input bound to a specific plugin type `P` via [`TypeId::of::<P>()`].
pub(crate) struct SealedInput<P: Plugin> {
  contract: TypeId,
  input: Arc<P::Input>,
}

impl<P: Plugin> SealedInput<P> {
  fn new(input: P::Input) -> Self {
    Self { contract: TypeId::of::<P>(), input: Arc::new(input) }
  }

  fn contract(&self) -> TypeId {
    self.contract
  }

  fn unwrap_any(payload: &Arc<dyn Any + Send + Sync>) -> Option<Arc<dyn Any + Send + Sync>> {
    let sealed = payload.downcast_ref::<Self>()?;
    (sealed.contract() == TypeId::of::<P>()).then(|| Arc::clone(&sealed.input) as Arc<dyn Any + Send + Sync>)
  }
}

struct PreparedPlugin<P: Plugin> {
  plugin: Arc<P>,
  input: Arc<P::Input>,
  contract: ConfigContract,
}

impl<P: Plugin> PreparedPlugin<P> {
  fn prepare(plugin: P, config: P::Config) -> Result<Self, P::PrepareError> {
    let input = Arc::new(plugin.prepare(config)?);
    Ok(Self {
      plugin: Arc::new(plugin),
      input,
      contract: ConfigContract {
        contract_id: TypeId::of::<P>(),
        payload_type: TypeId::of::<SealedInput<P>>(),
        expected_name: std::any::type_name::<P::Input>(),
        unwrap_payload: SealedInput::<P>::unwrap_any,
      },
    })
  }
}

struct PreparedUpdate<P: Plugin> {
  sealed: Arc<SealedInput<P>>,
}

impl<P: Plugin> PreparedUpdate<P> {
  fn prepare(plugin: &P, config: P::Config) -> Result<Self, P::PrepareError> {
    let input = plugin.prepare(config)?;
    Ok(Self { sealed: Arc::new(SealedInput::new(input)) })
  }

  fn into_any(self) -> Arc<dyn Any + Send + Sync> {
    self.sealed
  }
}

/// Typed handle to a running [`Plugin`] fiber that derefs to [`Fiber`] and provides
/// compile-time checked [`update`](Self::update) with synchronous [`Plugin::prepare`] validation.
pub struct PluginFiber<P: Plugin> {
  fiber: Fiber,
  plugin: Arc<P>,
}

impl<P: Plugin> Clone for PluginFiber<P> {
  fn clone(&self) -> Self {
    Self { fiber: self.fiber.clone(), plugin: Arc::clone(&self.plugin) }
  }
}

impl<P: Plugin> fmt::Debug for PluginFiber<P> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("PluginFiber").field("fiber", &self.fiber).field("plugin_type", &std::any::type_name::<P>()).finish()
  }
}

impl<P: Plugin> PartialEq for PluginFiber<P> {
  fn eq(&self, other: &Self) -> bool {
    self.fiber == other.fiber
  }
}

impl<P: Plugin> Eq for PluginFiber<P> {}

impl<P: Plugin> Deref for PluginFiber<P> {
  type Target = Fiber;

  #[inline]
  fn deref(&self) -> &Self::Target {
    &self.fiber
  }
}

impl<P: Plugin> PluginFiber<P> {
  #[inline]
  pub fn fiber(&self) -> &Fiber {
    &self.fiber
  }

  #[inline]
  pub fn plugin(&self) -> &P {
    &self.plugin
  }

  #[inline]
  pub fn contract_id(&self) -> TypeId {
    TypeId::of::<P>()
  }

  /// Reads the currently committed prepared input without manual downcasting.
  /// Returns `None` after the fiber has been disposed.
  #[inline]
  pub fn input(&self) -> Option<Arc<P::Input>> {
    self.fiber.config_as::<P::Input>()
  }

  /// Registers a typed async update hook on this plugin fiber without manual downcasting or `Box::pin`.
  pub fn on_update<F, Fut>(&self, listener: F) -> Result<Disposable, CoreError>
  where
    F: Fn(Arc<P::Input>, UpdateNext<P::Input>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), CoreError>> + Send + 'static,
  {
    self.fiber.on_update_typed::<P::Input, F, Fut>(listener)
  }

  /// Registers a typed synchronous update hook on this plugin fiber.
  pub fn on_update_sync<F>(&self, listener: F) -> Result<Disposable, CoreError>
  where
    F: Fn(Arc<P::Input>) -> Result<Option<P::Input>, CoreError> + Send + Sync + 'static,
  {
    self.fiber.on_update_typed_sync::<P::Input, F>(listener)
  }

  /// Validates `config` synchronously via [`Plugin::prepare`] before scheduling [`Fiber::update`].
  /// If preparation fails, returns [`PluginError::Prepare`] without restarting or mutating the active fiber.
  ///
  /// Passing a mismatched config type fails to compile:
  ///
  /// ```compile_fail
  /// use cordis_core::{Context, EffectOutput, Plugin};
  ///
  /// struct Demo;
  /// impl Plugin for Demo {
  ///   type Config = u16;
  ///   type Input = u16;
  ///   type PrepareError = std::io::Error;
  ///   type ApplyError = std::io::Error;
  ///   fn prepare(&self, config: u16) -> Result<u16, std::io::Error> { Ok(config) }
  ///   async fn apply(&self, _ctx: Context, _input: &u16) -> Result<EffectOutput, std::io::Error> {
  ///     Ok(EffectOutput::None)
  ///   }
  /// }
  ///
  /// let ctx = Context::new();
  /// let _ = ctx.use_plugin_default(Demo, "wrong-type");
  /// ```
  pub async fn update(&self, config: P::Config) -> Result<(), PluginError<P::PrepareError>> {
    let prepared = PreparedUpdate::<P>::prepare(self.plugin.as_ref(), config).map_err(PluginError::Prepare)?;
    self.fiber.update(prepared.into_any()).await.map_err(PluginError::Core)
  }
}

pub(crate) fn admit_plugin<P: Plugin>(ctx: &Context, plugin: P, config: P::Config, options: FiberOptions) -> Result<PluginFiber<P>, PluginError<P::PrepareError>> {
  let prepared = PreparedPlugin::prepare(plugin, config).map_err(PluginError::Prepare)?;
  let plugin_arc = Arc::clone(&prepared.plugin);
  let exec_plugin = Arc::clone(&prepared.plugin);
  let component = Component::from_executor(Arc::new(move |apply_ctx, cfg| {
    let plugin = Arc::clone(&exec_plugin);
    Box::pin(async move {
      let input =
        cfg.downcast::<P::Input>().map_err(|_| CoreError::custom(format!("plugin `{}` config contract mismatch, expected `{}`", apply_ctx.fiber().name(), std::any::type_name::<P::Input>())))?;
      plugin.apply(apply_ctx, input.as_ref()).await.map_err(|err| CoreError::custom(err.to_string()))
    })
  }))
  .with_name(plugin_arc.name().into_owned())
  .with_inject(plugin_arc.inject())
  .with_provide(plugin_arc.provide())
  .with_config_contract(prepared.contract);

  let fiber = ctx.components().use_component_with(component, prepared.input, options).map_err(PluginError::Core)?;
  Ok(PluginFiber { fiber, plugin: plugin_arc })
}
