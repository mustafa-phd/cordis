#[cfg(doc)]
use crate::context::Context;

#[cfg(doc)]
use super::EventEmitter;

mod sealed {
    pub trait Sealed {}
}

/// Sealed trait implemented by the five event dispatch mode markers:
/// [`SyncMode`], [`AsyncMode`], [`CascadeMode`], [`AsyncCascadeMode`], and [`WaterfallMode`].
///
/// Every [`EventKey`] declares exactly one `Mode`, allowing the compiler to
/// reject mismatched listener registrations and dispatches at compile time.
pub trait EventMode: sealed::Sealed + 'static {}

/// Sealed trait for event dispatch modes that accept synchronous listeners via
/// [`EventEmitter::on`] and [`EventEmitter::once`] (and [`Context::on`] / [`Context::once`]).
///
/// Implemented for [`SyncMode`] and [`AsyncMode`].
pub trait SupportsSyncListener: EventMode {}

/// Dispatch mode marker for synchronous events.
///
/// - **Registration**: [`EventEmitter::on`], [`EventEmitter::once`], [`Context::on`], [`Context::once`]
/// - **Dispatch**: [`EventEmitter::emit`], [`EventEmitter::emit_with`], [`EventEmitter::emit_filtered`],
///   [`EventEmitter::bail`], [`EventEmitter::bail_filtered`], [`Context::emit`], [`Context::emit_with`]
///
/// Asynchronous and cascade registration or dispatch methods are rejected at compile time:
///
/// ```compile_fail,E0271
/// use cordis_core::{Context, EventKey, EventOptions, SyncMode};
///
/// struct SyncOnly;
/// impl EventKey for SyncOnly {
///     const NAME: &'static str = "example/sync";
///     type Mode = SyncMode;
///     type Payload = ();
///     type Output = ();
/// }
///
/// let ctx = Context::new();
/// let _ = ctx.events().on_async::<SyncOnly, _>(|_| Box::pin(async { Ok(()) }), EventOptions::default());
/// ```
///
/// ```compile_fail,E0271
/// use cordis_core::{Context, EventKey, EventOptions, SyncMode};
///
/// struct SyncOnly;
/// impl EventKey for SyncOnly {
///     const NAME: &'static str = "example/sync";
///     type Mode = SyncMode;
///     type Payload = ();
///     type Output = ();
/// }
///
/// let ctx = Context::new();
/// let _ = ctx.events().on_cascade::<SyncOnly, _>(|_, next| next(), EventOptions::default());
/// ```
///
/// ```compile_fail,E0271
/// use std::sync::Arc;
/// use cordis_core::{Context, EventKey, SyncMode};
///
/// struct SyncOnly;
/// impl EventKey for SyncOnly {
///     const NAME: &'static str = "example/sync";
///     type Mode = SyncMode;
///     type Payload = ();
///     type Output = ();
/// }
///
/// async fn bad() {
///     let ctx = Context::new();
///     let _ = ctx.events().emit_async::<SyncOnly>(Arc::new(())).await;
/// }
/// ```
pub struct SyncMode;

impl sealed::Sealed for SyncMode {}
impl EventMode for SyncMode {}
impl SupportsSyncListener for SyncMode {}

/// Dispatch mode marker for asynchronous events.
///
/// - **Registration**: [`EventEmitter::on`], [`EventEmitter::once`], [`Context::on`], [`Context::once`],
///   [`EventEmitter::on_async`], [`EventEmitter::once_async`]
/// - **Dispatch**: [`EventEmitter::emit_async`], [`EventEmitter::emit_async_with`],
///   [`EventEmitter::emit_async_filtered`], [`EventEmitter::bail_async`], [`EventEmitter::bail_async_filtered`]
///
/// Both synchronous (`on`/`once`) and asynchronous (`on_async`/`once_async`) listeners
/// may be registered on an [`AsyncMode`] event; `emit_async` and `bail_async` invoke both.
/// Synchronous dispatch (`emit`, `bail`) and cascade methods are rejected at compile time
/// so async listeners cannot be silently dropped:
///
/// ```compile_fail,E0271
/// use cordis_core::{AsyncMode, Context, EventKey};
///
/// struct AsyncOnly;
/// impl EventKey for AsyncOnly {
///     const NAME: &'static str = "example/async";
///     type Mode = AsyncMode;
///     type Payload = ();
///     type Output = ();
/// }
///
/// let ctx = Context::new();
/// let _ = ctx.emit::<AsyncOnly>(&());
/// ```
///
/// ```compile_fail,E0271
/// use cordis_core::{AsyncMode, Context, EventKey};
///
/// struct AsyncBail;
/// impl EventKey for AsyncBail {
///     const NAME: &'static str = "example/async-bail";
///     type Mode = AsyncMode;
///     type Payload = ();
///     type Output = Option<i32>;
/// }
///
/// let ctx = Context::new();
/// let _ = ctx.events().bail::<AsyncBail, _>(&());
/// ```
///
/// ```compile_fail,E0271
/// use cordis_core::{AsyncMode, Context, EventKey, EventOptions};
///
/// struct AsyncOnly;
/// impl EventKey for AsyncOnly {
///     const NAME: &'static str = "example/async";
///     type Mode = AsyncMode;
///     type Payload = ();
///     type Output = ();
/// }
///
/// let ctx = Context::new();
/// let _ = ctx.events().on_cascade_async::<AsyncOnly, _>(|_, next| next(), EventOptions::default());
/// ```
pub struct AsyncMode;

impl sealed::Sealed for AsyncMode {}
impl EventMode for AsyncMode {}
impl SupportsSyncListener for AsyncMode {}

/// Dispatch mode marker for synchronous cascade middleware events.
///
/// - **Registration**: [`EventEmitter::on_cascade`]
/// - **Dispatch**: [`EventEmitter::cascade`], [`EventEmitter::cascade_filtered`]
///
/// Non-cascade and async cascade methods are rejected at compile time:
///
/// ```compile_fail,E0277
/// use cordis_core::{CascadeMode, Context, EventKey, EventOptions};
///
/// struct SyncCascade;
/// impl EventKey for SyncCascade {
///     const NAME: &'static str = "example/cascade";
///     type Mode = CascadeMode;
///     type Payload = ();
///     type Output = ();
/// }
///
/// let ctx = Context::new();
/// let _ = ctx.on::<SyncCascade, _>(|_| Ok(()), EventOptions::default());
/// ```
///
/// ```compile_fail,E0271
/// use cordis_core::{CascadeMode, Context, EventKey};
///
/// struct SyncCascade;
/// impl EventKey for SyncCascade {
///     const NAME: &'static str = "example/cascade";
///     type Mode = CascadeMode;
///     type Payload = ();
///     type Output = ();
/// }
///
/// let ctx = Context::new();
/// let _ = ctx.emit::<SyncCascade>(&());
/// ```
///
/// ```compile_fail,E0271
/// use std::sync::Arc;
/// use cordis_core::{CascadeMode, Context, EventKey};
///
/// struct SyncCascade;
/// impl EventKey for SyncCascade {
///     const NAME: &'static str = "example/cascade";
///     type Mode = CascadeMode;
///     type Payload = ();
///     type Output = ();
/// }
///
/// async fn bad() {
///     let ctx = Context::new();
///     let _ = ctx.events().cascade_async::<SyncCascade, _>(Arc::new(()), || Box::pin(async { Ok(()) })).await;
/// }
/// ```
pub struct CascadeMode;

impl sealed::Sealed for CascadeMode {}
impl EventMode for CascadeMode {}

/// Dispatch mode marker for asynchronous cascade middleware events.
///
/// - **Registration**: [`EventEmitter::on_cascade_async`]
/// - **Dispatch**: [`EventEmitter::cascade_async`], [`EventEmitter::cascade_async_filtered`]
///
/// Non-cascade and synchronous cascade methods are rejected at compile time:
///
/// ```compile_fail,E0271
/// use cordis_core::{AsyncCascadeMode, Context, EventKey, EventOptions};
///
/// struct AsyncCascade;
/// impl EventKey for AsyncCascade {
///     const NAME: &'static str = "example/cascade-async";
///     type Mode = AsyncCascadeMode;
///     type Payload = ();
///     type Output = ();
/// }
///
/// let ctx = Context::new();
/// let _ = ctx.events().on_cascade::<AsyncCascade, _>(|_, next| next(), EventOptions::default());
/// ```
///
/// ```compile_fail,E0271
/// use cordis_core::{AsyncCascadeMode, Context, EventKey, EventOptions};
///
/// struct AsyncCascade;
/// impl EventKey for AsyncCascade {
///     const NAME: &'static str = "example/cascade-async";
///     type Mode = AsyncCascadeMode;
///     type Payload = ();
///     type Output = ();
/// }
///
/// let ctx = Context::new();
/// let _ = ctx.events().on_async::<AsyncCascade, _>(|_| Box::pin(async { Ok(()) }), EventOptions::default());
/// ```
///
/// ```compile_fail,E0271
/// use cordis_core::{AsyncCascadeMode, Context, EventKey};
///
/// struct AsyncCascade;
/// impl EventKey for AsyncCascade {
///     const NAME: &'static str = "example/cascade-async";
///     type Mode = AsyncCascadeMode;
///     type Payload = ();
///     type Output = ();
/// }
///
/// let ctx = Context::new();
/// let _ = ctx.events().cascade::<AsyncCascade, _>(&(), || Ok(()));
/// ```
pub struct AsyncCascadeMode;

impl sealed::Sealed for AsyncCascadeMode {}
impl EventMode for AsyncCascadeMode {}

/// Dispatch mode marker for owned-value waterfall transform pipelines.
///
/// - **Registration**: [`EventEmitter::on_map`], [`EventEmitter::on_map_async`]
/// - **Dispatch**: [`EventEmitter::waterfall`], [`EventEmitter::waterfall_filtered`],
///   [`EventEmitter::waterfall_async`], [`EventEmitter::waterfall_async_filtered`]
///
/// Each matching stage receives the owned `E::Payload` returned by the previous stage and
/// returns the next transformed `E::Payload`, short-circuiting on the first error.
pub struct WaterfallMode;

impl sealed::Sealed for WaterfallMode {}
impl EventMode for WaterfallMode {}

/// Trait defining a strongly-typed event key for [`EventEmitter`].
///
/// Each event key specifies its dispatch [`Mode`](Self::Mode) using one of the four
/// sealed mode markers:
///
/// - [`SyncMode`]: synchronous `on`/`once` with `emit*` and `bail*`.
/// - [`AsyncMode`]: synchronous `on`/`once` and asynchronous `on_async`/`once_async`
///   with `emit_async*` and `bail_async*`.
/// - [`CascadeMode`]: synchronous middleware `on_cascade` with `cascade*`.
/// - [`AsyncCascadeMode`]: asynchronous middleware `on_cascade_async` with `cascade_async*`.
///
/// # Example
///
/// ```
/// use cordis_core::{Context, EventKey, EventOptions, SyncMode};
///
/// struct PingEvent;
/// impl EventKey for PingEvent {
///     const NAME: &'static str = "example/ping";
///     type Mode = SyncMode;
///     type Payload = u32;
///     type Output = ();
/// }
///
/// let ctx = Context::new();
/// let _disp = ctx.on::<PingEvent, _>(|_| Ok(()), EventOptions::default()).unwrap();
/// ctx.emit::<PingEvent>(&42).unwrap();
/// ```
pub trait EventKey: 'static {
    /// Event name used for routing and diagnostics.
    const NAME: &'static str;
    /// Dispatch mode restricting which registration and dispatch methods accept this event.
    type Mode: EventMode;
    /// Event payload passed to listeners.
    type Payload: Send + Sync + 'static;
    /// Return type produced by listeners (e.g. `()` for `emit`, `Option<T>` for `bail`).
    type Output: Send + Sync + 'static;
}
