macro_rules! impl_ctx_fwd {
  (sync: $($m:ident $([$($gen:tt)*])? ($($arg:ident: $ty:ty),*) -> $ret:ty $(where [$($wh:tt)*])? => |$s:ident| $body:expr;)+) => {
    $(pub fn $m $(<$($gen)*>)? (&self, $($arg: $ty),*) -> $ret $(where $($wh)*)? { let $s = self; $body })+
  };
  (must_use: $($m:ident $([$($gen:tt)*])? ($($arg:ident: $ty:ty),*) -> $ret:ty $(where [$($wh:tt)*])? => |$s:ident| $body:expr;)+) => {
    $(#[must_use] pub fn $m $(<$($gen)*>)? (&self, $($arg: $ty),*) -> $ret $(where $($wh)*)? { let $s = self; $body })+
  };
  (pub_inline: $($m:ident $([$($gen:tt)*])? ($($arg:ident: $ty:ty),*) -> $ret:ty $(where [$($wh:tt)*])? => |$s:ident| $body:expr;)+) => {
    $(#[inline(always)] pub fn $m $(<$($gen)*>)? (&self, $($arg: $ty),*) -> $ret $(where $($wh)*)? { let $s = self; $body })+
  };
  (async: $($m:ident $([$($gen:tt)*])? ($($arg:ident: $ty:ty),*) -> $ret:ty => |$s:ident| $body:expr;)+) => {
    $(pub async fn $m $(<$($gen)*>)? (&self, $($arg: $ty),*) -> $ret { let $s = self; $body })+
  };
  (priv: $($m:ident $([$($gen:tt)*])? ($($arg:ident: $ty:ty),*) -> $ret:ty => |$s:ident| $body:expr;)+) => {
    $(pub(super) fn $m $(<$($gen)*>)? (&self, $($arg: $ty),*) -> $ret { let $s = self; $body })+
  };
  (priv_inline: $($m:ident $([$($gen:tt)*])? ($($arg:ident: $ty:ty),*) -> $ret:ty => |$s:ident| $body:expr;)+) => {
    $(#[inline(always)] pub(super) fn $m $(<$($gen)*>)? (&self, $($arg: $ty),*) -> $ret { let $s = self; $body })+
  };
  (priv_mut: $($m:ident $([$($gen:tt)*])? ($($arg:ident: $ty:ty),*) -> $ret:ty => |$s:ident| $body:expr;)+) => {
    $(pub(super) fn $m $(<$($gen)*>)? (&mut self, $($arg: $ty),*) -> $ret { let $s = self; $body })+
  };
}

macro_rules! dispatch_traced {
  ($bus:expr, $scope:expr, $emitter:expr, |$traced:ident| $call:expr) => {{
    if $bus.is_traced() {
      const $traced: bool = true;
      $bus.finish_traced_opt($scope, $emitter, $call)
    } else {
      const $traced: bool = false;
      $call.0
    }
  }};
}

macro_rules! impl_reg_pair {
  ($mode:ident, $on:ident, $on_def:ident, $once:ident, $once_def:ident, [$($gen:tt)*], ($($arg:ident: $ty:ty),*), |$ctx:ident, $o:ident, $is_once:ident| $call:expr) => {
    impl_reg_pair!(@one $mode, $on, $on_def, [$($gen)*], ($($arg: $ty),*), |$ctx, $o| { let $is_once = false; $call });
    impl_reg_pair!(@one $mode, $once, $once_def, [$($gen)*], ($($arg: $ty),*), |$ctx, $o| { let $is_once = true; $call });
  };
  (@one ctx, $name:ident, $def:ident, [$($gen:tt)*], ($($arg:ident: $ty:ty),*), |$ctx:ident, $o:ident| $call:expr) => {
    pub fn $name<$($gen)*>(&self, $($arg: $ty,)* o: EventOptions) -> Result<Disposable, CoreError> {
      let ($ctx, $o) = (self, o);
      $call
    }
    pub fn $def<$($gen)*>(&self, $($arg: $ty),*) -> Result<Disposable, CoreError> {
      let ($ctx, $o) = (self, EventOptions::default());
      $call
    }
  };
  (@one sub, $name:ident, $def:ident, [$($gen:tt)*], ($($arg:ident: $ty:ty),*), |$ctx:ident, $o:ident| $call:expr) => {
    pub fn $name<$($gen)*>(&mut self, $($arg: $ty,)* o: EventOptions) -> Result<&mut Self, CoreError> {
      let ($ctx, $o) = (self.ctx, self.merge_options(o));
      self.handles.push($call?);
      Ok(self)
    }
    pub fn $def<$($gen)*>(&mut self, $($arg: $ty),*) -> Result<&mut Self, CoreError> {
      let ($ctx, $o) = (self.ctx, self.defaults.clone().unwrap_or_default());
      self.handles.push($call?);
      Ok(self)
    }
  };
  (@wild $mode:ident, $oa:ident, $oad:ident, $oca:ident, $ocad:ident, $op:ident, $opd:ident, $ocp:ident, $ocpd:ident, [$($gen:tt)*], $reg:ident) => {
    impl_reg_pair!($mode, $oa, $oad, $oca, $ocad, [$($gen)*], (l: F), |c, o, once| c.$reg(WildcardKey::CatchAll, l, once, o));
    impl_reg_pair!($mode, $op, $opd, $ocp, $ocpd, [$($gen)*], (pattern: impl AsRef<str>, l: F), |c, o, once| c.$reg(parse_wildcard_pattern(pattern.as_ref())?, l, once, o));
  };
}
macro_rules! impl_event_registrations {
  ($mode:ident) => {
    impl_reg_pair!(
      $mode, on, on_default, once, once_default,
      [E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static],
      (l: F), |c, o, once| c.reg_sync::<E, F>(l, once, o)
    );
    impl_reg_pair!(
      $mode, on_async, on_async_default, once_async, once_async_default,
      [E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static],
      (l: F), |c, o, once| c.reg_async::<E, F, Fut>(l, once, o)
    );
    impl_reg_pair!(
      $mode, on_cascade_async, on_cascade_async_default, once_cascade_async, once_cascade_async_default,
      [E: EventKey<Mode = AsyncCascadeMode>, F: Fn(Arc<E::Payload>, AsyncNext<E::Output>) -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync + 'static],
      (l: F), |c, o, once| c.reg_cascade::<E, F>(l, once, o)
    );
    impl_reg_pair!(
      $mode, on_mut, on_mut_default, once_mut, once_mut_default,
      [E: EventKey<Mode = MutSyncMode>, F: Fn(&mut E::Payload, &mut EventControl) -> Result<(), CoreError> + Send + Sync + 'static],
      (l: F), |c, o, once| c.reg_sync_mut::<E, F>(l, once, o)
    );
    impl_reg_pair!(
      $mode, on_mut_async, on_mut_async_default, once_mut_async, once_mut_async_default,
      [E: EventKey<Mode = MutAsyncMode>, F: Fn(E::Payload, EventControl) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(E::Payload, EventControl), CoreError>> + Send + 'static],
      (l: F), |c, o, once| c.reg_async_mut::<E, F, Fut>(l, once, o)
    );
    impl_reg_pair!(@wild $mode, on_any, on_any_default, once_any, once_any_default, on_pattern, on_pattern_default, once_pattern, once_pattern_default,
      [F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static], reg_wildcard);
    impl_reg_pair!(@wild $mode, on_any_async, on_any_async_default, once_any_async, once_any_async_default, on_pattern_async, on_pattern_async_default, once_pattern_async, once_pattern_async_default,
      [F: Fn(AsyncWildcardEvent) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static], reg_wildcard_async);
  };
}

mod async_dispatch;
mod bail;
mod bus;
mod cascade;
mod context_api;
mod store;
mod sync_dispatch;
mod trace;
mod types;
mod wildcard;

pub use types::{
  AsyncCascadeMode, AsyncMode, AsyncNext, AsyncWildcardEvent, DispatchReport, ErrorEvent, EventControl, EventKey, EventListenerKind, EventListenerObserver, EventMode, EventOptions, EventSubscriber,
  EventSubscriptions, EventTraceReport, EventTraceSession, FiberErrorReport, InternalFiberEvent, InternalFiberPayload, InternalReplaceEvent, InternalReplacePayload, InternalStatusEvent,
  InternalStatusPayload, ListenerEvent, ListenerInfo, ListenerTrace, MaxListenersWarning, MutAsyncMode, MutSyncMode, NewListenerEvent, RemoveListenerEvent, SkipReason, SkippedListener, SyncMode,
  WildcardEvent,
};
pub(crate) use {bus::EventBus, cascade::run_cascade, store::HookEntry, types::Scope};
