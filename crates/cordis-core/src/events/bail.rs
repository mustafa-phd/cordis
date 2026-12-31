use super::{
  async_dispatch::{CatchFuture, PollStep, await_poll_step},
  bus::{EventBus, OnceGuard},
  store::{EventShard, HookEntry, HookSnap},
  trace::{TraceAcc, TraceOutput},
  types::*,
};
use crate::{
  context::Context,
  fiber::{Disposable, WeakDisposable},
  utils::{AbortSignal, CoreError, DropGuard, catch_sync, hash_str_const, lock::lock},
};
use futures_util::future::{BoxFuture, Either, ready};
use std::{
  any::TypeId,
  future::Future,
  panic::AssertUnwindSafe,
  sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicBool, AtomicU64, Ordering},
  },
  task::{Context as TaskContext, Poll},
};

fn abort_err(sig: &AbortSignal) -> CoreError {
  sig.reason().map_or(CoreError::Aborted, CoreError::Custom)
}
pub(super) fn wait_with<T: Send + 'static>(
  signal: Option<AbortSignal>, reg: impl FnOnce(Mutex<Option<tokio::sync::oneshot::Sender<Result<T, CoreError>>>>) -> Result<Disposable, CoreError>,
) -> BoxFuture<'static, Result<T, CoreError>> {
  if let Some(sig) = signal.as_ref().filter(|s| s.is_aborted()) {
    return Box::pin(ready(Err(abort_err(sig))));
  }
  let (tx, rx) = tokio::sync::oneshot::channel();
  let d = match reg(Mutex::new(Some(tx))) {
    Ok(d) => d,
    Err(e) => return Box::pin(ready(Err(e))),
  };
  let guard = DropGuard(Some(move || drop(d.dispose_sync())));
  Box::pin(async move {
    let _guard = guard;
    match signal {
      Some(sig) => match futures_util::future::select(rx, std::pin::pin!(sig.aborted())).await {
        Either::Left((res, _)) => res.unwrap_or(Err(CoreError::Disposed)),
        Either::Right(((), _)) => Err(abort_err(&sig)),
      },
      None => rx.await.unwrap_or(Err(CoreError::Disposed)),
    }
  })
}

pub(super) struct WaitWhenState<T, P>(&'static str, P, Mutex<Option<tokio::sync::oneshot::Sender<Result<T, CoreError>>>>, Arc<OnceLock<WeakDisposable>>, Arc<AtomicBool>);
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
      Ok(true) => Ok(into_val(val)),
      Ok(false) => return Ok(()),
      Err(err) => Err(err.clone()),
    };
    let sender = lock(&self.2).take();
    if sender.is_some() || send_val.is_err() {
      self.4.store(true, Ordering::SeqCst);
      if let Some(s) = sender {
        _ = s.send(send_val);
      }
      if let Some(disp) = self.3.get() {
        disp.dispose_sync();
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
    _ = disp.set(d.downgrade());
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

type BailAsyncStep<R> = Result<Result<Option<R>, CoreError>, (usize, CatchFuture<Result<Option<R>, CoreError>>)>;

impl Context {
  #[inline(always)]
  fn run_fast_bail_sync<E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static>(
    shard: &EventShard, snap: &HookSnap, scope: &Scope, payload: &E::Payload,
  ) -> Option<Result<Option<R>, CoreError>> {
    let fast = snap.output_fast::<TypedSync<E::Payload, Option<R>>>(EventListenerKind::Sync)?;
    let (snap_ep, is_err_rep) = (snap.dispose_epoch(), TypeId::of::<E::Payload>() == TypeId::of::<FiberErrorReport>());
    if !is_err_rep && (shard.dispose_epoch.load(Ordering::Relaxed) | UNSCOPED_BIT) == snap.dispose_epoch {
      return Some(
        std::panic::catch_unwind(AssertUnwindSafe(|| match fast {
          FastSlice::One(f) => f(payload),
          FastSlice::Two([f0, f1]) => match f0(payload) {
            Ok(None) if shard.dispose_epoch.load(Ordering::Relaxed) == snap_ep || EventBus::check_entry_alive_cold(&snap.entries, 1) => f1(payload),
            res => res,
          },
          FastSlice::Many(slice) => {
            if let Some((first, rest)) = slice.split_first() {
              match first(payload) {
                Ok(None) => {}
                res => return res,
              }
              for (off, f) in rest.iter().enumerate() {
                let idx = off.wrapping_add(1);
                if shard.dispose_epoch.load(Ordering::Relaxed) != snap_ep && !EventBus::check_entry_alive_cold(&snap.entries, idx) {
                  continue;
                }
                match f(payload) {
                  Ok(None) => {}
                  res => return res,
                }
              }
            }
            Ok(None)
          }
        }))
        .unwrap_or_else(|p| Err(CoreError::from_panic(p, E::NAME))),
      );
    }
    let (all_unscoped, target_scope, slice) = (snap.all_unscoped(), &*scope.0, fast.as_slice());
    Some(
      std::panic::catch_unwind(AssertUnwindSafe(|| {
        for (idx, f) in slice.iter().enumerate() {
          if !EventBus::fast_entry_eligible(snap, &shard.dispose_epoch, all_unscoped, target_scope, snap_ep, idx, payload) {
            continue;
          }
          match f(payload) {
            Ok(None) => {}
            res => return res,
          }
        }
        Ok(None)
      }))
      .unwrap_or_else(|p| Err(CoreError::from_panic(p, E::NAME))),
    )
  }
  fn run_bail_sync_entries<const TRACED: bool, E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static>(
    &self, entries: &[Arc<HookEntry>], payload: &E::Payload,
  ) -> (Result<Option<R>, CoreError>, Option<TraceOutput>) {
    run_bail_loop!(self, TRACED, E, R, entries, EventListenerKind::Sync, TypedSync<E::Payload, Option<R>>, payload, |f, _idx| catch_sync(E::NAME, || f(payload)))
  }
  pub(super) fn bail_inner<const TRACED: bool, E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static>(
    &self, payload: &E::Payload,
  ) -> (Result<Option<R>, CoreError>, Option<TraceOutput>) {
    SyncDepthGuard::with_tls_depth(
      |tls| {
        let bus = &self.inner.root.events;
        let nh = const { hash_str_const(E::NAME) };
        let shard = bus.shard_hashed(nh);
        if !TRACED
          && let Ok(opt) = bus.try_fast_snap_with_tls::<E, _>(tls, shard, nh, None, |snap| {
            Ok(Self::run_fast_bail_sync::<E, R>(shard, snap, &self.inner.scope, payload).unwrap_or_else(|| self.run_bail_sync_entries::<false, E, R>(&snap.entries, payload).0))
          })
        {
          return (opt.unwrap_or(Ok(None)), None);
        }
        shard.load_topic_snap(E::NAME).map_or_else(
          || (Ok(None), TRACED.then(|| (DispatchReport::empty(E::NAME), Vec::new(), Vec::new()))),
          |s| {
            if !TRACED && let Some(res) = Self::run_fast_bail_sync::<E, R>(shard, &s, &self.inner.scope, payload) {
              return (res, None);
            }
            self.run_bail_sync_entries::<TRACED, E, R>(&s.entries, payload)
          },
        )
      },
      || (Err(CoreError::custom(SyncDepthGuard::depth_err(E::NAME))), TRACED.then(|| self.depth_limit_trace(E::NAME, EventListenerKind::Sync))),
    )
  }
  #[inline(always)]
  fn poll_fast_bail_async<P: 'static, R: Send + Sync + 'static>(
    cx: &mut TaskContext<'_>, snap: &HookSnap, shard_ep: &AtomicU64, scope: &Scope, start_idx: usize, fast: &[TypedAsync<P, Option<R>>], payload: &mut Option<Arc<P>>,
  ) -> BailAsyncStep<R> {
    let len = fast.len();
    if start_idx >= len {
      return Ok(Ok(None));
    }
    let last = len - 1;
    let snap_ep = snap.dispose_epoch();
    if TypeId::of::<P>() != TypeId::of::<FiberErrorReport>() && (shard_ep.load(Ordering::Relaxed) | UNSCOPED_BIT) == snap.dispose_epoch {
      for (off, f) in fast[start_idx..last].iter().enumerate() {
        let i = start_idx + off;
        if off != 0 && shard_ep.load(Ordering::Relaxed) != snap_ep && !EventBus::check_entry_alive_cold(&snap.entries, i) {
          continue;
        }
        let Some(p) = payload.as_ref().map(Arc::clone) else { return Ok(Ok(None)) };
        match f(p, cx) {
          PollStep::Ready(Ok(None)) => {}
          PollStep::Ready(res) => return Ok(res),
          PollStep::Pending(fut) => return Err((i + 1, fut)),
        }
      }
      if (start_idx == last || shard_ep.load(Ordering::Relaxed) == snap_ep || EventBus::check_entry_alive_cold(&snap.entries, last))
        && let Some(p) = payload.take()
      {
        match fast[last](p, cx) {
          PollStep::Ready(res) => return Ok(res),
          PollStep::Pending(fut) => return Err((len, fut)),
        }
      }
      return Ok(Ok(None));
    }
    let (all_unscoped, target_scope) = (snap.all_unscoped(), &*scope.0);
    for (off, f) in fast[start_idx..last].iter().enumerate() {
      let i = start_idx + off;
      let Some(p_ref) = payload.as_ref() else { return Ok(Ok(None)) };
      if EventBus::fast_entry_eligible(snap, shard_ep, all_unscoped, target_scope, snap_ep, i, p_ref.as_ref()) {
        match f(Arc::clone(p_ref), cx) {
          PollStep::Ready(Ok(None)) => {}
          PollStep::Ready(res) => return Ok(res),
          PollStep::Pending(fut) => return Err((i + 1, fut)),
        }
      }
    }
    if let Some(p_ref) = payload.as_ref()
      && EventBus::fast_entry_eligible(snap, shard_ep, all_unscoped, target_scope, snap_ep, last, p_ref.as_ref())
      && let Some(p) = payload.take()
    {
      match fast[last](p, cx) {
        PollStep::Ready(res) => return Ok(res),
        PollStep::Pending(fut) => return Err((len, fut)),
      }
    }
    Ok(Ok(None))
  }
  #[inline(always)]
  pub(super) fn bail_async_fast<'a, E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static>(
    &'a self, payload: Arc<E::Payload>,
  ) -> impl Future<Output = Result<Option<R>, CoreError>> + 'a {
    EventBus::drive_fast_fut::<E, _, _, _, _>(
      self,
      payload,
      None,
      |_| Ok(None),
      |ctx, shard, cx, snap, inp| {
        let fast = snap.output_fast::<TypedAsync<E::Payload, Option<R>>>(EventListenerKind::Async)?;
        if TypeId::of::<E::Payload>() != TypeId::of::<FiberErrorReport>()
          && (shard.dispose_epoch.load(Ordering::Relaxed) | UNSCOPED_BIT) == snap.dispose_epoch
          && let FastSlice::One(f) = fast
        {
          return Some(match f(inp.take()?, cx) {
            PollStep::Ready(res) => Ok(res),
            PollStep::Pending(fut) => Err(Box::new((Arc::clone(snap), 1, None, fut))),
          });
        }
        let mut p = inp.take();
        Some(match Self::poll_fast_bail_async(cx, snap, &shard.dispose_epoch, &ctx.inner.scope, 0, fast.as_slice(), &mut p) {
          Ok(res) => Ok(res),
          Err((next_idx, fut)) => Err(Box::new((Arc::clone(snap), next_idx, p, fut))),
        })
      },
      |pm, cx| pm.3.as_mut().poll(cx),
      |ctx, shard, pm, step, cx| match step {
        Ok(None) => match pm.0.output_fast::<TypedAsync<E::Payload, Option<R>>>(EventListenerKind::Async) {
          Some(fast) if pm.2.is_some() => match Self::poll_fast_bail_async(cx, &pm.0, &shard.dispose_epoch, &ctx.inner.scope, pm.1, fast.as_slice(), &mut pm.2) {
            Ok(res) => Poll::Ready(res),
            Err((next_idx, fut)) => {
              pm.1 = next_idx;
              pm.3 = fut;
              Poll::Pending
            }
          },
          _ => Poll::Ready(Ok(None)),
        },
        res => Poll::Ready(res),
      },
      |ctx, p| Box::pin(async move { dispatch_traced!(&ctx.inner.root.events, &ctx.inner.scope, ctx.fiber().ancestor_ids(), |T| ctx.bail_async_inner::<T, E, R>(p).await) }),
    )
  }
  pub(super) async fn bail_async_inner<const TRACED: bool, E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static>(
    &self, payload: Arc<E::Payload>,
  ) -> (Result<Option<R>, CoreError>, Option<TraceOutput>) {
    let Some(s) = self.inner.root.events.shard_hashed(const { hash_str_const(E::NAME) }).load_topic_snap(E::NAME) else {
      return (Ok(None), TRACED.then(|| (DispatchReport::empty(E::NAME), Vec::new(), Vec::new())));
    };
    run_bail_loop!(self, TRACED, E, R, &s.entries, EventListenerKind::Async, TypedAsync<E::Payload, Option<R>>, payload.as_ref(), |f, _idx| await_poll_step(|cx| f(Arc::clone(&payload), cx)).await)
  }
}
