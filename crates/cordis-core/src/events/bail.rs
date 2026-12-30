use super::{
  bus::{EventBus, OnceGuard},
  store::HookEntry,
  trace::{TraceAcc, TraceOutput},
  types::*,
};
use crate::{
  context::Context,
  fiber::{Disposable, EffectEntry},
  utils::{AbortSignal, CoreError, catch_sync, hash_str_const, lock::lock, wait_with},
};
use futures_util::future::BoxFuture;
use std::sync::{
  Arc, Mutex, OnceLock, Weak,
  atomic::{AtomicBool, Ordering},
};

pub(super) struct WaitWhenState<T, P>(&'static str, P, Mutex<Option<tokio::sync::oneshot::Sender<T>>>, Arc<OnceLock<Weak<EffectEntry>>>, Arc<AtomicBool>);
impl<T, P> WaitWhenState<T, P> {
  pub(super) fn handle<V, R: ?Sized>(&self, val: V, pred_ref: impl FnOnce(&V) -> &R, into_val: impl FnOnce(V) -> T) -> Result<(), CoreError>
  where
    P: Fn(&R) -> bool,
  {
    if self.4.load(Ordering::Acquire) {
      return Ok(());
    }
    let res = catch_sync(self.0, || Ok((self.1)(pred_ref(&val))));
    let send_val = match &res {
      Ok(true) => Some(into_val(val)),
      Ok(false) => return Ok(()),
      Err(_) => None,
    };
    let sender = lock(&self.2).take();
    if sender.is_some() || send_val.is_none() {
      self.4.store(true, Ordering::SeqCst);
      _ = sender.zip(send_val).map(|(s, v)| s.send(v));
      if let Some(entry) = self.3.get().and_then(Weak::upgrade) {
        _ = Disposable { entry }.dispose_sync();
      }
    }
    res.map(|_| ())
  }
}
pub(super) fn wait_when<T: Send + 'static, P: Send + Sync + 'static>(
  name: &'static str, predicate: P, signal: Option<AbortSignal>, register: impl FnOnce(WaitWhenState<T, P>) -> Result<Disposable, CoreError>,
) -> BoxFuture<'static, Result<T, CoreError>> {
  wait_with(signal, |tx| {
    let (disp, matched) = (Arc::new(OnceLock::new()), Arc::new(AtomicBool::new(false)));
    let d = register(WaitWhenState(name, predicate, tx, Arc::clone(&disp), Arc::clone(&matched)))?;
    _ = disp.set(Arc::downgrade(&d.entry));
    std::sync::atomic::fence(Ordering::SeqCst);
    matched.load(Ordering::SeqCst).then(|| _ = d.dispose_sync());
    Ok(d)
  })
}

macro_rules! run_bail_loop {
  ($self:expr, $traced:ident, $e:ident, $r:ident, $entries:expr, $kind:expr, $ty:ty, $p_ref:expr, |$f:ident, $idx:ident| $call:expr) => {{
    let bus = &$self.inner.root.events;
    let (mut acc, mut guard, mut out, mut prior_err) = (TraceAcc::new::<$traced>($e::NAME, bus, &$self.inner.scope), OnceGuard(bus, Vec::new()), Ok(None), false);
    for ($idx, h) in $entries.iter().enumerate() {
      if let Some(($f, t)) = acc.bail_prepare::<$traced, $e, $ty, $r>(h, $p_ref, &mut guard.1, $kind, &mut out, &mut prior_err) {
        if let Some(early) = acc.bail_step::<$traced, $r>(h, t, $call, &mut out, &mut prior_err) {
          out = early;
          break;
        }
      } else if !$traced && prior_err {
        break;
      }
    }
    drop(guard);
    (out, acc.finish())
  }};
}

impl Context {
  fn run_bail_sync_entries<const TRACED: bool, E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static>(
    &self, entries: &[Arc<HookEntry>], payload: &E::Payload,
  ) -> (Result<Option<R>, CoreError>, Option<TraceOutput>) {
    run_bail_loop!(self, TRACED, E, R, entries, EventListenerKind::Sync, TypedSync<E::Payload, Option<R>>, payload, |f, _idx| catch_sync(E::NAME, || f(payload)))
  }
  pub(super) fn bail_inner<const TRACED: bool, E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static>(
    &self, payload: &E::Payload,
  ) -> (Result<Option<R>, CoreError>, Option<TraceOutput>) {
    let Some(_depth) = SyncDepthGuard::enter() else {
      return (Err(CoreError::custom(SyncDepthGuard::depth_err(E::NAME))), TRACED.then(|| self.depth_limit_trace(E::NAME, EventListenerKind::Sync)));
    };
    let bus = &self.inner.root.events;
    let nh = const { hash_str_const(E::NAME) };
    let shard_idx = EventBus::shard_idx(nh);
    let shard = &bus.shards[shard_idx];
    if !TRACED && let Ok(opt) = EVENT_TLS.with(|tls| bus.try_fast_snap_tls::<E, _>(tls, shard_idx, nh, None, |snap| Ok(self.run_bail_sync_entries::<false, E, R>(&snap.entries, payload).0))) {
      return (opt.unwrap_or(Ok(None)), None);
    }
    shard
      .load_topic_snap(E::NAME)
      .map_or_else(|| (Ok(None), TRACED.then(|| (DispatchReport::empty(E::NAME), Vec::new(), Vec::new()))), |s| self.run_bail_sync_entries::<TRACED, E, R>(&s.entries, payload))
  }
  pub(super) async fn bail_async_inner<const TRACED: bool, E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static>(
    &self, payload: Arc<E::Payload>,
  ) -> (Result<Option<R>, CoreError>, Option<TraceOutput>) {
    let Some(s) = self.inner.root.events.shard_hashed(const { hash_str_const(E::NAME) }).load_topic_snap(E::NAME) else {
      return (Ok(None), TRACED.then(|| (DispatchReport::empty(E::NAME), Vec::new(), Vec::new())));
    };
    run_bail_loop!(self, TRACED, E, R, &s.entries, EventListenerKind::Async, TypedAsync<E::Payload, Option<R>>, payload.as_ref(), |f, _idx| f(Arc::clone(&payload)).await)
  }
}
