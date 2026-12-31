use super::{
  bus::{EventBus, OnceGuard},
  store::*,
  trace::{TraceAcc, TraceOutput},
  types::*,
};
use crate::{
  context::Context,
  utils::{AggregateError, AnyArc, CoreError, IdPath, hash_str_const},
};
use futures_util::{
  future::BoxFuture,
  stream::{FuturesUnordered, StreamExt},
};
use std::{
  any::{Any, TypeId},
  future::Future,
  panic::AssertUnwindSafe,
  sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
  },
  task::{Context as TaskContext, Poll},
};

trait MappedFuture<R>: Send + 'static {
  fn poll_mapped(self: std::pin::Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<R>;
}
impl<O: Send + 'static, Fut: Future<Output = Result<O, CoreError>> + Send + 'static> MappedFuture<Result<O, CoreError>> for Fut {
  #[inline]
  fn poll_mapped(self: std::pin::Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Result<O, CoreError>> {
    self.poll(cx)
  }
}
impl<O: Send + 'static, Fut: Future<Output = Result<O, CoreError>> + Send + 'static> MappedFuture<Option<Box<str>>> for Fut {
  #[inline]
  fn poll_mapped(self: std::pin::Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Option<Box<str>>> {
    match self.poll(cx) {
      Poll::Ready(Ok(_)) => Poll::Ready(None),
      Poll::Ready(Err(e)) => Poll::Ready(Some(box_err_str(&e))),
      Poll::Pending => Poll::Pending,
    }
  }
}
impl<O: Send + 'static, Fut: Future<Output = Result<O, CoreError>> + Send + 'static> MappedFuture<Result<O, Box<CoreError>>> for Fut {
  #[inline]
  fn poll_mapped(self: std::pin::Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Result<O, Box<CoreError>>> {
    match self.poll(cx) {
      Poll::Ready(Ok(v)) => Poll::Ready(Ok(v)),
      Poll::Ready(Err(e)) => Poll::Ready(Err(Box::new(e))),
      Poll::Pending => Poll::Pending,
    }
  }
}
pub(super) struct CatchFuture<R> {
  fut: std::pin::Pin<Box<dyn MappedFuture<R>>>,
  name: &'static str,
  on_panic: fn(Box<dyn Any + Send>, &'static str) -> R,
}
impl<R> CatchFuture<R> {
  #[inline]
  pub(super) fn as_mut(&mut self) -> std::pin::Pin<&mut Self> {
    std::pin::Pin::new(self)
  }
}
impl<R: 'static> Future for CatchFuture<R> {
  type Output = R;
  #[inline]
  fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<R> {
    match std::panic::catch_unwind(AssertUnwindSafe(|| self.fut.as_mut().poll_mapped(cx))) {
      Ok(poll) => poll,
      Err(p) => Poll::Ready((self.on_panic)(p, self.name)),
    }
  }
}
pub(super) enum PollStep<T> {
  Ready(T),
  Pending(CatchFuture<T>),
}
#[cold]
#[inline(never)]
fn box_err_str(e: &CoreError) -> Box<str> {
  e.to_string().into_boxed_str()
}
#[cold]
#[inline(never)]
fn box_panic_str(p: Box<dyn Any + Send>, name: &'static str) -> Box<str> {
  CoreError::from_panic(p, name).to_string().into_boxed_str()
}
#[inline]
fn poll_async_with<R: Send + 'static, Fut: MappedFuture<R>>(
  name: &'static str, cx: &mut TaskContext<'_>, f: impl FnOnce() -> Fut, on_panic: fn(Box<dyn Any + Send>, &'static str) -> R,
) -> PollStep<R> {
  std::panic::catch_unwind(AssertUnwindSafe(|| {
    let mut fut = Box::pin(f());
    match fut.as_mut().poll_mapped(cx) {
      Poll::Ready(val) => PollStep::Ready(val),
      Poll::Pending => PollStep::Pending(CatchFuture { fut, name, on_panic }),
    }
  }))
  .unwrap_or_else(|p| PollStep::Ready(on_panic(p, name)))
}
#[inline]
pub(super) fn poll_async_unit<O: Send + 'static, Fut: Future<Output = Result<O, CoreError>> + Send + 'static>(
  name: &'static str, cx: &mut TaskContext<'_>, f: impl FnOnce() -> Fut,
) -> PollStep<Option<Box<str>>> {
  poll_async_with(name, cx, f, |p, n| Some(box_panic_str(p, n)))
}
#[inline]
pub(super) fn poll_async_res<O: Send + 'static, Fut: Future<Output = Result<O, CoreError>> + Send + 'static>(
  name: &'static str, cx: &mut TaskContext<'_>, f: impl FnOnce() -> Fut,
) -> PollStep<Result<O, CoreError>> {
  poll_async_with(name, cx, f, |p, n| Err(CoreError::from_panic(p, n)))
}
#[inline]
pub(super) fn poll_async_box_err<R: Send + 'static, Fut: Future<Output = Result<R, CoreError>> + Send + 'static>(
  name: &'static str, cx: &mut TaskContext<'_>, f: impl FnOnce() -> Fut,
) -> PollStep<Result<R, Box<CoreError>>> {
  poll_async_with(name, cx, f, |p, n| Err(Box::new(CoreError::from_panic(p, n))))
}
#[inline]
pub(super) fn await_poll_step<T: 'static>(f: impl FnOnce(&mut TaskContext<'_>) -> PollStep<T>) -> impl Future<Output = T> {
  let mut st: Result<Option<_>, CatchFuture<T>> = Ok(Some(f));
  std::future::poll_fn(move |cx| match &mut st {
    Err(fut) => fut.as_mut().poll(cx),
    Ok(init) => match init.take().map(|f| f(cx)) {
      Some(PollStep::Ready(v)) => Poll::Ready(v),
      Some(PollStep::Pending(fut)) => (st = Err(fut), Poll::Pending).1,
      None => Poll::Pending,
    },
  })
}
pub(super) fn finish_agg<T>(event: &str, ok: T, errors: Vec<String>) -> Result<T, AggregateError> {
  if errors.is_empty() { Ok(ok) } else { Err(AggregateError::new(event, errors)) }
}

enum FastFut<'a, In, Out, Pending> {
  Start(Option<In>),
  Pending(Pending),
  Slow(BoxFuture<'a, Out>),
}
type MutStepPoll<P> = Result<Result<(P, EventControl), CoreError>, (usize, CatchFuture<Result<(P, EventControl), Box<CoreError>>>)>;
type FastMutAsyncStep<P> = Result<Result<(P, bool), CoreError>, (usize, CatchFuture<Result<(P, EventControl), Box<CoreError>>>)>;
type FastAsyncSeqStep = Result<Result<(), AggregateError>, (usize, CatchFuture<Option<Box<str>>>)>;
type FastCollectAdvance<O> = Result<Result<Vec<O>, AggregateError>, Vec<CollectFut<O>>>;
struct SeqPending<P> {
  snap: Arc<HookSnap>,
  next_idx: usize,
  payload: Option<Arc<P>>,
  fut: CatchFuture<Option<Box<str>>>,
  errors: Option<Box<ErrList>>,
}
type ParFut = CatchFuture<Option<Box<str>>>;
type ParFuts = FuturesUnordered<ParFut>;
struct ParPending<P> {
  snap: Arc<HookSnap>,
  next_idx: usize,
  limit: usize,
  payload: Option<Arc<P>>,
  futs: ParFuts,
  errors: Option<Box<ErrList>>,
}
enum CollectStepFut<O> {
  Typed(CatchFuture<Result<O, CoreError>>),
  Unit(CatchFuture<Option<Box<str>>>),
}
struct IndexedFut<O> {
  slot: usize,
  fut: CollectStepFut<O>,
}
impl<O: 'static> Future for IndexedFut<O> {
  type Output = (usize, Result<O, CoreError>);
  #[inline]
  fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
    let res = match &mut self.fut {
      CollectStepFut::Typed(f) => match f.as_mut().poll(cx) {
        Poll::Ready(r) => r,
        Poll::Pending => return Poll::Pending,
      },
      CollectStepFut::Unit(f) => match f.as_mut().poll(cx) {
        Poll::Ready(None) => unit_output::<O>().ok_or_else(|| CoreError::custom("unit output")),
        Poll::Ready(Some(e)) => Err(CoreError::custom(e.into_string())),
        Poll::Pending => return Poll::Pending,
      },
    };
    Poll::Ready((self.slot, res))
  }
}
type CollectFut<O> = IndexedFut<O>;
type CollectFuts<O> = FuturesUnordered<CollectFut<O>>;
struct CollectPending<P, O> {
  snap: Arc<HookSnap>,
  next_idx: usize,
  limit: usize,
  payload: Option<Arc<P>>,
  outputs: Vec<Option<O>>,
  futs: CollectFuts<O>,
  errors: Option<Box<ErrList>>,
}
type FastCollectPoll<P, O> = Result<Result<Vec<O>, AggregateError>, Box<CollectPending<P, O>>>;

enum CollectFast<'a, P, O> {
  Unit(&'a [TypedAsyncEmit<P>]),
  Typed(&'a [TypedAsync<P, O>]),
}

impl<P, O> Clone for CollectFast<'_, P, O> {
  #[inline(always)]
  fn clone(&self) -> Self {
    *self
  }
}

impl<P, O> Copy for CollectFast<'_, P, O> {}

#[inline(always)]
fn collect_fast<E: EventKey<Mode = AsyncMode>>(snap: &HookSnap) -> Option<CollectFast<'_, E::Payload, E::Output>> {
  if TypeId::of::<E::Output>() == TypeId::of::<()>() {
    snap.cold.all_unit_output.then(|| snap.fast.as_ref()?.downcast_ref::<FastAsync<E::Payload>>().map(|f| CollectFast::Unit(f.as_slice()))).flatten()
  } else {
    snap.output_fast::<TypedAsync<E::Payload, E::Output>>(EventListenerKind::Async).map(|f| CollectFast::Typed(f.as_slice()))
  }
}

#[derive(Clone, Copy)]
struct AsyncFastCtx<'a> {
  snap: &'a Arc<HookSnap>,
  shard_ep: &'a AtomicU64,
  scope: &'a Scope,
  start_idx: usize,
}

#[inline(always)]
fn finish_err_list(name: &'static str, errs: Option<Box<ErrList>>) -> Result<(), AggregateError> {
  errs.map_or(Ok(()), |e| Err(*EventBus::make_agg_err(name, *e)))
}

#[inline(always)]
fn drain_futs_while<Fut: Future>(cx: &mut TaskContext<'_>, fu: &mut FuturesUnordered<Fut>, mut should_drain: impl FnMut(usize) -> bool, mut on_item: impl FnMut(Fut::Output)) -> bool {
  while !fu.is_empty() && should_drain(fu.len()) {
    match fu.poll_next_unpin(cx) {
      Poll::Ready(Some(item)) => on_item(item),
      Poll::Ready(None) => break,
      Poll::Pending => return false,
    }
  }
  true
}

#[inline(always)]
fn flush_fresh_into<Fut>(fu: &mut FuturesUnordered<Fut>, fresh: Vec<Fut>) {
  for f in fresh {
    fu.push(f);
  }
}

#[inline(always)]
fn poll_mut_step<P>(next_idx: usize, step: PollStep<Result<(P, EventControl), Box<CoreError>>>) -> MutStepPoll<P> {
  match step {
    PollStep::Ready(Ok(pair)) => Ok(Ok(pair)),
    PollStep::Ready(Err(e)) => Ok(Err(*e)),
    PollStep::Pending(fut) => Err((next_idx, fut)),
  }
}

impl EventBus {
  async fn dispatch_async<E: EventKey<Mode = AsyncMode>>(h: &HookEntry, payload: Arc<E::Payload>, payload_any: AnyArc) -> Result<(), CoreError> {
    match &h.handler {
      HookHandler::Wildcard(_) => Self::dispatch_wild_or_err::<E>(h, payload.as_ref(), EventListenerKind::Async),
      HookHandler::AsyncWildcard(slot) => match slot.load_full() {
        Some(f) => f(AsyncWildcardEvent { name: E::NAME, payload: payload_any }).await,
        None => Ok(()),
      },
      _ => match h.handler.downcast::<TypedAsyncEmit<E::Payload>>(EventListenerKind::Async, false) {
        Some(f) => await_poll_step(|cx| f(payload, cx)).await.map_or(Ok(()), |e| Err(CoreError::custom(e.into_string()))),
        None => Err(mismatch_err::<E>(h, EventListenerKind::Async, "output")),
      },
    }
  }
  pub(super) async fn run_mut_async_entries<const TRACED: bool, E: EventKey<Mode = MutAsyncMode>>(
    &self, entries: Option<&[Arc<HookEntry>]>, scope: &Scope, payload: E::Payload,
  ) -> (Result<(E::Payload, bool), CoreError>, Option<TraceOutput>) {
    let (mut cur, mut control, mut acc, mut guard, mut out_err) =
      (Some(payload), EventControl::default(), TraceAcc::new::<TRACED>(E::NAME, self, scope), OnceGuard(self, Vec::new()), None::<CoreError>);
    for h in entries.into_iter().flatten().filter(|h| h.handler.wild_bits() != 2) {
      if !TRACED && control.is_propagation_stopped() {
        break;
      }
      let ov = (TRACED && out_err.is_some()).then_some(SkipReason::PriorError).or_else(|| control.is_propagation_stopped().then_some(SkipReason::PropagationStopped));
      let elig = cur.as_ref().map_or_else(|| h.check_eligible(scope), |p| h.check_eligible_for(scope, p));
      if let Some(r) = elig.err().or(ov) {
        acc.skip::<TRACED>(h, r);
        continue;
      }
      let typed = ((h.handler.wild_bits() & 1) == 0).then(|| h.handler.downcast::<TypedAsyncMut<E::Payload>>(EventListenerKind::MutAsync, false));
      if matches!(typed, Some(None)) {
        let err = mismatch_err::<E>(h, EventListenerKind::MutAsync, "output");
        if !TRACED {
          return (Err(err), None);
        }
        acc.record_mismatch::<TRACED>(h, err.to_string());
        (cur, out_err) = (None, Some(err));
        continue;
      }
      if cur.is_some() {
        if !acc.claim_capped_or_skip::<TRACED>(h, &mut guard.1) {
          continue;
        }
        let t = acc.enter::<TRACED>(h);
        let (stopped_now, step_err) = if let Some(f) = typed.flatten()
          && let Some(p) = cur.take()
        {
          match await_poll_step(|cx| f(p, control, cx)).await {
            Ok((nc, nctrl)) => ((cur, control) = (Some(nc), nctrl), (control.is_propagation_stopped() && acc.stopped_by.is_none(), None)).1,
            Err(e) => (false, Some(*e)),
          }
        } else if let Some(p_ref) = cur.as_ref() {
          (false, Self::dispatch_wild_or_err::<E>(h, p_ref, EventListenerKind::MutAsync).err())
        } else {
          continue;
        };
        if let Some(err) = step_err {
          if !TRACED {
            return (Err(err), None);
          }
          acc.exit::<TRACED>(h, t, false, Some(err.to_string()));
          (cur, out_err) = (None, Some(err));
        } else {
          acc.exit::<TRACED>(h, t, stopped_now, None);
        }
      }
    }
    drop(guard);
    (out_err.map_or_else(|| cur.map(|p| (p, control.is_propagation_stopped())).ok_or_else(|| CoreError::custom(format!("event \"{}\" payload missing", E::NAME))), Err), acc.finish())
  }
  #[cold]
  #[inline(never)]
  fn start_slow_fut<'a, In, Out, Pend>(
    st: &mut FastFut<'a, In, Out, Box<Pend>>, ctx: &'a Context, inp: Option<In>, on_empty: &mut impl FnMut(Option<In>) -> Out, make_slow: &mut impl FnMut(&'a Context, In) -> BoxFuture<'a, Out>,
    cx: &mut TaskContext<'_>,
  ) -> Poll<Out> {
    let Some(p) = inp else { return Poll::Ready(on_empty(None)) };
    *st = FastFut::Slow(make_slow(ctx, p));
    if let FastFut::Slow(f) = st { f.as_mut().poll(cx) } else { Poll::Pending }
  }
  #[inline(always)]
  #[allow(clippy::too_many_arguments)]
  pub(super) fn drive_fast_fut<'a, E: EventKey, In: 'a, Out: 'a, Step: 'a, Pend: 'a>(
    ctx: &'a Context, input: In, wild_sync_only: Option<bool>, mut on_empty: impl FnMut(Option<In>) -> Out + 'a,
    mut try_fast: impl FnMut(&'a Context, &'a EventShard, &mut TaskContext<'_>, &Arc<HookSnap>, &mut Option<In>) -> Option<Result<Out, Box<Pend>>> + 'a,
    mut poll_step: impl FnMut(&mut Pend, &mut TaskContext<'_>) -> Poll<Step> + 'a, mut resume: impl FnMut(&'a Context, &'a EventShard, &mut Pend, Step, &mut TaskContext<'_>) -> Poll<Out> + 'a,
    mut make_slow: impl FnMut(&'a Context, In) -> BoxFuture<'a, Out> + 'a,
  ) -> impl Future<Output = Out> + 'a {
    let (bus, mut st): (_, FastFut<'a, In, Out, Box<Pend>>) = (&ctx.inner.root.events, FastFut::Start(Some(input)));
    let nh = const { hash_str_const(E::NAME) };
    let shard = bus.shard_hashed(nh);
    std::future::poll_fn(move |cx| match &mut st {
      FastFut::Start(slot) => {
        let mut inp = slot.take();
        let hit = bus.try_fast_snap_tls::<E, _>(shard, nh, wild_sync_only, |snap| try_fast(ctx, shard, cx, snap, &mut inp).ok_or(())).ok();
        match hit {
          Some(None) => Poll::Ready(on_empty(inp)),
          Some(Some(Ok(done))) => Poll::Ready(done),
          Some(Some(Err(pm))) => (st = FastFut::Pending(pm), Poll::Pending).1,
          None => Self::start_slow_fut(&mut st, ctx, inp, &mut on_empty, &mut make_slow, cx),
        }
      }
      FastFut::Pending(pm) => {
        let Poll::Ready(step) = poll_step(pm, cx) else { return Poll::Pending };
        resume(ctx, shard, pm, step, cx)
      }
      FastFut::Slow(f) => f.as_mut().poll(cx),
    })
  }
  #[inline(always)]
  fn poll_fast_mut_async<P: 'static>(cx: &mut TaskContext<'_>, fast_ctx: AsyncFastCtx<'_>, slice: &[TypedAsyncMut<P>], mut cur: P, mut control: EventControl) -> FastMutAsyncStep<P> {
    let AsyncFastCtx { snap, shard_ep, scope, start_idx } = fast_ctx;
    let (all_unscoped, target_scope, snap_ep) = (snap.all_unscoped(), &*scope.0, snap.dispose_epoch());
    for (off, f) in slice[start_idx..].iter().enumerate() {
      if control.is_propagation_stopped() {
        break;
      }
      let i = start_idx + off;
      if !Self::fast_entry_eligible(snap, shard_ep, all_unscoped, target_scope, snap_ep, i, &cur) {
        continue;
      }
      match poll_mut_step(i + 1, f(cur, control, cx)) {
        Ok(Ok((nc, nctrl))) => (cur, control) = (nc, nctrl),
        Ok(Err(e)) => return Ok(Err(e)),
        Err(pend) => return Err(pend),
      }
    }
    Ok(Ok((cur, control.is_propagation_stopped())))
  }
  #[inline(always)]
  pub(super) fn emit_mut_async_in_scope<'a, E: EventKey<Mode = MutAsyncMode>>(ctx: &'a Context, payload: E::Payload) -> impl Future<Output = Result<(E::Payload, bool), CoreError>> + 'a {
    Self::drive_fast_fut::<E, _, _, _, _>(
      ctx,
      payload,
      Some(true),
      |inp| inp.map_or_else(|| Err(CoreError::custom(format!("event \"{}\" payload missing", E::NAME))), |p| Ok((p, false))),
      |ctx, shard, cx, snap, inp| {
        let slice = snap.fast.as_ref()?.downcast_ref::<FastMutAsync<E::Payload>>()?;
        let step = if TypeId::of::<E::Payload>() != TypeId::of::<FiberErrorReport>() && (shard.dispose_epoch.load(Ordering::Relaxed) | UNSCOPED_BIT) == snap.dispose_epoch {
          match slice {
            FastSlice::One(f) => poll_mut_step(1, f(inp.take()?, EventControl::default(), cx)).map(|r| r.map(|(nc, c)| (nc, c.is_propagation_stopped()))),
            FastSlice::Two([f0, f1]) => match poll_mut_step(1, f0(inp.take()?, EventControl::default(), cx)) {
              Ok(Ok((nc, ctrl))) => {
                if ctrl.is_propagation_stopped() {
                  Ok(Ok((nc, true)))
                } else if shard.dispose_epoch.load(Ordering::Relaxed) == snap.dispose_epoch() || Self::check_entry_alive_cold(&snap.entries, 1) {
                  poll_mut_step(2, f1(nc, ctrl, cx)).map(|r| r.map(|(nc2, c2)| (nc2, c2.is_propagation_stopped())))
                } else {
                  Ok(Ok((nc, false)))
                }
              }
              Ok(Err(e)) => Ok(Err(e)),
              Err(pend) => Err(pend),
            },
            FastSlice::Many(_) => {
              Self::poll_fast_mut_async(cx, AsyncFastCtx { snap, shard_ep: &shard.dispose_epoch, scope: &ctx.inner.scope, start_idx: 0 }, slice.as_slice(), inp.take()?, EventControl::default())
            }
          }
        } else {
          Self::poll_fast_mut_async(cx, AsyncFastCtx { snap, shard_ep: &shard.dispose_epoch, scope: &ctx.inner.scope, start_idx: 0 }, slice.as_slice(), inp.take()?, EventControl::default())
        };
        Some(step.map_err(|(next_idx, fut)| Box::new((Arc::clone(snap), next_idx, fut))))
      },
      |pm, cx| pm.2.as_mut().poll(cx),
      |ctx, shard, pm, res, cx| match res {
        Err(e) => Poll::Ready(Err(*e)),
        Ok((cur, ctrl)) if ctrl.is_propagation_stopped() => Poll::Ready(Ok((cur, true))),
        Ok((cur, ctrl)) => match pm.0.fast.as_ref().and_then(|a| a.downcast_ref::<FastMutAsync<E::Payload>>()) {
          Some(slice) => match Self::poll_fast_mut_async(cx, AsyncFastCtx { snap: &pm.0, shard_ep: &shard.dispose_epoch, scope: &ctx.inner.scope, start_idx: pm.1 }, slice.as_slice(), cur, ctrl) {
            Ok(done) => Poll::Ready(done),
            Err((next_idx, fut)) => {
              pm.1 = next_idx;
              pm.2 = fut;
              Poll::Pending
            }
          },
          None => Poll::Ready(Ok((cur, false))),
        },
      },
      |ctx, p| ctx.inner.root.events.emit_mut_async_slow::<E>(ctx, p),
    )
  }
  #[inline(always)]
  fn poll_fast_async_seq<P: 'static>(
    cx: &mut TaskContext<'_>, name: &'static str, fast_ctx: AsyncFastCtx<'_>, fast: &[TypedAsyncEmit<P>], payload: &mut Option<Arc<P>>, errors: &mut Option<Box<ErrList>>,
  ) -> FastAsyncSeqStep {
    let AsyncFastCtx { snap, shard_ep, scope, start_idx } = fast_ctx;
    let (all_unscoped, target_scope, snap_ep, len) = (snap.all_unscoped(), &*scope.0, snap.dispose_epoch(), fast.len());
    if start_idx < len {
      let last = len - 1;
      for (off, f) in fast[start_idx..last].iter().enumerate() {
        let i = start_idx + off;
        let Some(p_ref) = payload.as_ref() else { break };
        if Self::fast_entry_eligible(snap, shard_ep, all_unscoped, target_scope, snap_ep, i, p_ref.as_ref()) {
          match f(Arc::clone(p_ref), cx) {
            PollStep::Ready(None) => {}
            PollStep::Ready(Some(e)) => Self::push_err(errors, e),
            PollStep::Pending(fut) => return Err((i + 1, fut)),
          }
        }
      }
      if let Some(p_ref) = payload.as_ref()
        && Self::fast_entry_eligible(snap, shard_ep, all_unscoped, target_scope, snap_ep, last, p_ref.as_ref())
        && let Some(p) = payload.take()
      {
        match fast[last](p, cx) {
          PollStep::Ready(None) => {}
          PollStep::Ready(Some(e)) => Self::push_err(errors, e),
          PollStep::Pending(fut) => return Err((len, fut)),
        }
      }
    }
    Ok(finish_err_list(name, errors.take()))
  }
  #[inline(always)]
  pub(super) fn emit_async_seq<'a, E: EventKey<Mode = AsyncMode>>(ctx: &'a Context, payload: Arc<E::Payload>) -> impl Future<Output = Result<(), AggregateError>> + 'a {
    Self::drive_fast_fut::<E, _, _, _, _>(
      ctx,
      payload,
      Some(false),
      |_| Ok(()),
      |ctx, shard, cx, snap, inp| {
        let fast = snap.fast.as_ref()?.downcast_ref::<FastAsync<E::Payload>>()?;
        if TypeId::of::<E::Payload>() != TypeId::of::<FiberErrorReport>() && (shard.dispose_epoch.load(Ordering::Relaxed) | UNSCOPED_BIT) == snap.dispose_epoch {
          match fast {
            FastSlice::One(f) => {
              return Some(match f(inp.take()?, cx) {
                PollStep::Ready(None) => Ok(Ok(())),
                PollStep::Ready(Some(e)) => Ok(Err(*Self::make_agg_err(E::NAME, vec![e.into_string()]))),
                PollStep::Pending(fut) => Err(Box::new(SeqPending { snap: Arc::clone(snap), next_idx: 1, payload: None, fut, errors: None })),
              });
            }
            FastSlice::Two([f0, f1]) => {
              let p = inp.take()?;
              let mut errs: Option<Box<ErrList>> = None;
              match f0(Arc::clone(&p), cx) {
                PollStep::Ready(None) => {}
                PollStep::Ready(Some(e)) => Self::push_err(&mut errs, e),
                PollStep::Pending(fut) => return Some(Err(Box::new(SeqPending { snap: Arc::clone(snap), next_idx: 1, payload: Some(p), fut, errors: errs }))),
              }
              if shard.dispose_epoch.load(Ordering::Relaxed) == snap.dispose_epoch() || Self::check_entry_alive_cold(&snap.entries, 1) {
                match f1(p, cx) {
                  PollStep::Ready(None) => {}
                  PollStep::Ready(Some(e)) => Self::push_err(&mut errs, e),
                  PollStep::Pending(fut) => return Some(Err(Box::new(SeqPending { snap: Arc::clone(snap), next_idx: 2, payload: None, fut, errors: errs }))),
                }
              }
              return Some(Ok(finish_err_list(E::NAME, errs)));
            }
            FastSlice::Many(_) => {}
          }
        }
        let fast_ctx = AsyncFastCtx { snap, shard_ep: &shard.dispose_epoch, scope: &ctx.inner.scope, start_idx: 0 };
        let (mut p, mut errs) = (inp.take(), None);
        Some(match Self::poll_fast_async_seq(cx, E::NAME, fast_ctx, fast.as_slice(), &mut p, &mut errs) {
          Ok(done) => Ok(done),
          Err((next_idx, fut)) => Err(Box::new(SeqPending { snap: Arc::clone(snap), next_idx, payload: p, fut, errors: errs })),
        })
      },
      |pm, cx| pm.fut.as_mut().poll(cx),
      |ctx, shard, pm, res, cx| {
        if let Some(e) = res {
          Self::push_err(&mut pm.errors, e);
        }
        match pm.snap.fast.as_ref().and_then(|a| a.downcast_ref::<FastAsync<E::Payload>>()) {
          Some(fast) if pm.payload.is_some() => {
            let fast_ctx = AsyncFastCtx { snap: &pm.snap, shard_ep: &shard.dispose_epoch, scope: &ctx.inner.scope, start_idx: pm.next_idx };
            match Self::poll_fast_async_seq(cx, E::NAME, fast_ctx, fast.as_slice(), &mut pm.payload, &mut pm.errors) {
              Ok(done) => Poll::Ready(done),
              Err((next_idx, fut)) => {
                pm.next_idx = next_idx;
                pm.fut = fut;
                Poll::Pending
              }
            }
          }
          _ => Poll::Ready(finish_err_list(E::NAME, pm.errors.take())),
        }
      },
      |ctx, p| ctx.inner.root.events.emit_async_slow::<E>(ctx, p, 1),
    )
  }
  #[inline(always)]
  #[allow(clippy::too_many_arguments)]
  fn advance_fast_async_par<P: 'static>(
    cx: &mut TaskContext<'_>, name: &'static str, snap: &HookSnap, shard_ep: &AtomicU64, scope: &Scope, fast: &[TypedAsyncEmit<P>], limit: usize, next_idx: &mut usize, payload: &mut Option<Arc<P>>,
    futs: Option<&mut ParFuts>, errors: &mut Option<Box<ErrList>>,
  ) -> Result<Result<(), AggregateError>, Vec<ParFut>> {
    let (all_unscoped, target_scope, snap_ep, len) = (snap.all_unscoped(), &*scope.0, snap.dispose_epoch(), fast.len());
    let mut fresh: Vec<ParFut> = Vec::new();
    let mut futs = futs;
    while *next_idx < len {
      let i = *next_idx;
      let fresh_len = fresh.len();
      if futs.as_deref().map_or(0, FuturesUnordered::len) + fresh_len >= limit {
        let drained = futs.as_deref_mut().is_some_and(|fu| {
          drain_futs_while(
            cx,
            fu,
            |cur_len| cur_len + fresh_len >= limit,
            |res| {
              if let Some(e) = res {
                Self::push_err(errors, e);
              }
            },
          ) && fu.len() + fresh_len < limit
        });
        if !drained {
          return Err(fresh);
        }
      }
      let Some(p_ref) = payload.as_ref() else { break };
      if Self::fast_entry_eligible(snap, shard_ep, all_unscoped, target_scope, snap_ep, i, p_ref.as_ref()) {
        let Some(p) = (if i + 1 == len { payload.take() } else { payload.clone() }) else { break };
        match fast[i](p, cx) {
          PollStep::Ready(None) => {}
          PollStep::Ready(Some(e)) => Self::push_err(errors, e),
          PollStep::Pending(fut) => fresh.push(fut),
        }
      }
      *next_idx = i + 1;
    }
    *next_idx = len;
    *payload = None;
    if let Some(fu) = futs
      && !drain_futs_while(
        cx,
        fu,
        |_| true,
        |res| {
          if let Some(e) = res {
            Self::push_err(errors, e);
          }
        },
      )
    {
      return Err(fresh);
    }
    if !fresh.is_empty() {
      return Err(fresh);
    }
    Ok(finish_err_list(name, errors.take()))
  }
  #[inline(always)]
  pub(super) fn emit_async_parallel_fast<'a, E: EventKey<Mode = AsyncMode>>(ctx: &'a Context, payload: Arc<E::Payload>, concurrency: usize) -> impl Future<Output = Result<(), AggregateError>> + 'a {
    let limit = concurrency.max(1);
    Self::drive_fast_fut::<E, _, _, _, _>(
      ctx,
      payload,
      Some(false),
      |_| Ok(()),
      move |ctx, shard, cx, snap, inp| {
        let fast = snap.fast.as_ref()?.downcast_ref::<FastAsync<E::Payload>>()?;
        if TypeId::of::<E::Payload>() != TypeId::of::<FiberErrorReport>() && (shard.dispose_epoch.load(Ordering::Relaxed) | UNSCOPED_BIT) == snap.dispose_epoch {
          match fast {
            FastSlice::One(f) => {
              return Some(match f(inp.take()?, cx) {
                PollStep::Ready(None) => Ok(Ok(())),
                PollStep::Ready(Some(e)) => Ok(Err(*Self::make_agg_err(E::NAME, vec![e.into_string()]))),
                PollStep::Pending(fut) => {
                  let futs = ParFuts::new();
                  futs.push(fut);
                  Err(Box::new(ParPending { snap: Arc::clone(snap), next_idx: 1, limit, payload: None, futs, errors: None }))
                }
              });
            }
            FastSlice::Two([f0, f1]) => {
              let p = inp.take()?;
              let mut errs: Option<Box<ErrList>> = None;
              let mut fresh: Vec<ParFut> = Vec::new();
              match f0(Arc::clone(&p), cx) {
                PollStep::Ready(None) => {}
                PollStep::Ready(Some(e)) => Self::push_err(&mut errs, e),
                PollStep::Pending(fut) => {
                  fresh.push(fut);
                  if limit == 1 {
                    let mut futs = ParFuts::new();
                    flush_fresh_into(&mut futs, fresh);
                    return Some(Err(Box::new(ParPending { snap: Arc::clone(snap), next_idx: 1, limit, payload: Some(p), futs, errors: errs })));
                  }
                }
              }
              if shard.dispose_epoch.load(Ordering::Relaxed) == snap.dispose_epoch() || Self::check_entry_alive_cold(&snap.entries, 1) {
                match f1(p, cx) {
                  PollStep::Ready(None) => {}
                  PollStep::Ready(Some(e)) => Self::push_err(&mut errs, e),
                  PollStep::Pending(fut) => fresh.push(fut),
                }
              }
              return Some(if fresh.is_empty() {
                Ok(finish_err_list(E::NAME, errs))
              } else {
                let mut futs = ParFuts::new();
                flush_fresh_into(&mut futs, fresh);
                Err(Box::new(ParPending { snap: Arc::clone(snap), next_idx: 2, limit, payload: None, futs, errors: errs }))
              });
            }
            FastSlice::Many(_) => {}
          }
        }
        let (mut next_idx, mut payload, mut errors) = (0usize, inp.take(), None);
        Some(match Self::advance_fast_async_par(cx, E::NAME, snap, &shard.dispose_epoch, &ctx.inner.scope, fast.as_slice(), limit, &mut next_idx, &mut payload, None, &mut errors) {
          Ok(done) => Ok(done),
          Err(fresh) => {
            let mut futs = ParFuts::new();
            flush_fresh_into(&mut futs, fresh);
            Err(Box::new(ParPending { snap: Arc::clone(snap), next_idx, limit, payload, futs, errors }))
          }
        })
      },
      |pm, cx| pm.futs.poll_next_unpin(cx),
      |ctx, shard, pm, step, cx| {
        if let Some(Some(e)) = step {
          Self::push_err(&mut pm.errors, e);
        }
        match pm.snap.fast.as_ref().and_then(|a| a.downcast_ref::<FastAsync<E::Payload>>()) {
          Some(fast) => {
            match Self::advance_fast_async_par(
              cx,
              E::NAME,
              &pm.snap,
              &shard.dispose_epoch,
              &ctx.inner.scope,
              fast.as_slice(),
              pm.limit,
              &mut pm.next_idx,
              &mut pm.payload,
              Some(&mut pm.futs),
              &mut pm.errors,
            ) {
              Ok(done) => Poll::Ready(done),
              Err(fresh) => {
                flush_fresh_into(&mut pm.futs, fresh);
                Poll::Pending
              }
            }
          }
          None => Poll::Ready(finish_err_list(E::NAME, pm.errors.take())),
        }
      },
      move |ctx, p| ctx.inner.root.events.emit_async_slow::<E>(ctx, p, limit),
    )
  }
  #[inline(always)]
  #[allow(clippy::too_many_arguments)]
  fn advance_fast_collect<E: EventKey<Mode = AsyncMode>>(
    cx: &mut TaskContext<'_>, snap: &HookSnap, shard_ep: &AtomicU64, scope: &Scope, fast: CollectFast<'_, E::Payload, E::Output>, limit: usize, next_idx: &mut usize,
    payload: &mut Option<Arc<E::Payload>>, outputs: &mut Vec<Option<E::Output>>, futs: Option<&mut CollectFuts<E::Output>>, mut fresh: Vec<CollectFut<E::Output>>, errors: &mut Option<Box<ErrList>>,
  ) -> FastCollectAdvance<E::Output> {
    let (all_unscoped, target_scope, snap_ep) = (snap.all_unscoped(), &*scope.0, snap.dispose_epoch());
    let len = match fast {
      CollectFast::Unit(s) => s.len(),
      CollectFast::Typed(s) => s.len(),
    };
    let mut futs = futs;
    while *next_idx < len {
      let i = *next_idx;
      let fresh_len = fresh.len();
      if futs.as_deref().map_or(0, FuturesUnordered::len) + fresh_len >= limit {
        let drained = futs.as_deref_mut().is_some_and(|fu| {
          drain_futs_while(
            cx,
            fu,
            |cur_len| cur_len + fresh_len >= limit,
            |(slot, res)| match res {
              Ok(v) => outputs[slot] = Some(v),
              Err(e) => Self::push_err(errors, e),
            },
          ) && fu.len() + fresh_len < limit
        });
        if !drained {
          return Err(fresh);
        }
      }
      let Some(p_ref) = payload.as_ref() else { break };
      if Self::fast_entry_eligible(snap, shard_ep, all_unscoped, target_scope, snap_ep, i, p_ref.as_ref()) {
        let Some(p) = (if i + 1 == len { payload.take() } else { payload.clone() }) else { break };
        let slot = outputs.len();
        outputs.push(None);
        match fast {
          CollectFast::Unit(fu_slice) => match fu_slice[i](p, cx) {
            PollStep::Ready(None) => outputs[slot] = unit_output::<E::Output>(),
            PollStep::Ready(Some(e)) => Self::push_err(errors, e),
            PollStep::Pending(fut) => fresh.push(IndexedFut { slot, fut: CollectStepFut::Unit(fut) }),
          },
          CollectFast::Typed(fo_slice) => match fo_slice[i](p, cx) {
            PollStep::Ready(Ok(v)) => outputs[slot] = Some(v),
            PollStep::Ready(Err(e)) => Self::push_err(errors, e),
            PollStep::Pending(fut) => fresh.push(IndexedFut { slot, fut: CollectStepFut::Typed(fut) }),
          },
        }
      }
      *next_idx = i + 1;
    }
    *next_idx = len;
    *payload = None;
    if let Some(fu) = futs
      && !drain_futs_while(
        cx,
        fu,
        |_| true,
        |(slot, res)| match res {
          Ok(v) => outputs[slot] = Some(v),
          Err(e) => Self::push_err(errors, e),
        },
      )
    {
      return Err(fresh);
    }
    if !fresh.is_empty() {
      return Err(fresh);
    }
    Ok(finish_err_list(E::NAME, errors.take()).map(|()| std::mem::take(outputs).into_iter().flatten().collect()))
  }
  #[inline(always)]
  #[allow(clippy::too_many_arguments)]
  fn poll_fast_collect_start<E: EventKey<Mode = AsyncMode>>(
    cx: &mut TaskContext<'_>, snap: &Arc<HookSnap>, shard_ep: &AtomicU64, scope: &Scope, fast: CollectFast<'_, E::Payload, E::Output>, limit: usize, mut payload: Option<Arc<E::Payload>>,
  ) -> FastCollectPoll<E::Payload, E::Output> {
    let snap_ep = snap.dispose_epoch();
    let len = match fast {
      CollectFast::Unit(s) => s.len(),
      CollectFast::Typed(s) => s.len(),
    };
    let (mut outputs, mut errors): (Vec<E::Output>, Option<Box<ErrList>>) = (Vec::with_capacity(len), None);
    let transition = |cx: &mut TaskContext<'_>, outputs: Vec<E::Output>, fut: CollectStepFut<E::Output>, next_idx: usize, mut payload: Option<Arc<E::Payload>>, mut errors: Option<Box<ErrList>>| {
      let mut opt_out: Vec<Option<E::Output>> = Vec::with_capacity(len);
      opt_out.extend(outputs.into_iter().map(Some));
      let slot = opt_out.len();
      opt_out.push(None);
      let fresh: Vec<CollectFut<E::Output>> = vec![IndexedFut { slot, fut }];
      let mut next_idx = next_idx;
      match Self::advance_fast_collect::<E>(cx, snap, shard_ep, scope, fast, limit, &mut next_idx, &mut payload, &mut opt_out, None, fresh, &mut errors) {
        Ok(done) => Ok(done),
        Err(rem_fresh) => {
          let mut futs = CollectFuts::new();
          flush_fresh_into(&mut futs, rem_fresh);
          Err(Box::new(CollectPending { snap: Arc::clone(snap), next_idx, limit, payload, outputs: opt_out, futs, errors }))
        }
      }
    };
    if TypeId::of::<E::Payload>() != TypeId::of::<FiberErrorReport>() && (shard_ep.load(Ordering::Relaxed) | UNSCOPED_BIT) == snap.dispose_epoch {
      match fast {
        CollectFast::Typed(fo_slice) => {
          for (i, f) in fo_slice.iter().enumerate() {
            if i != 0 && shard_ep.load(Ordering::Relaxed) != snap_ep && !Self::check_entry_alive_cold(&snap.entries, i) {
              continue;
            }
            let Some(p) = (if i + 1 == len { payload.take() } else { payload.clone() }) else { break };
            match f(p, cx) {
              PollStep::Ready(Ok(v)) => outputs.push(v),
              PollStep::Ready(Err(e)) => Self::push_err(&mut errors, e),
              PollStep::Pending(fut) => return transition(cx, outputs, CollectStepFut::Typed(fut), i + 1, payload, errors),
            }
          }
        }
        CollectFast::Unit(fu_slice) => {
          for (i, f) in fu_slice.iter().enumerate() {
            if i != 0 && shard_ep.load(Ordering::Relaxed) != snap_ep && !Self::check_entry_alive_cold(&snap.entries, i) {
              continue;
            }
            let Some(p) = (if i + 1 == len { payload.take() } else { payload.clone() }) else { break };
            match f(p, cx) {
              PollStep::Ready(None) => outputs.extend(unit_output::<E::Output>()),
              PollStep::Ready(Some(e)) => Self::push_err(&mut errors, e),
              PollStep::Pending(fut) => return transition(cx, outputs, CollectStepFut::Unit(fut), i + 1, payload, errors),
            }
          }
        }
      }
      return Ok(finish_err_list(E::NAME, errors).map(|()| outputs));
    }
    let (all_unscoped, target_scope) = (snap.all_unscoped(), &*scope.0);
    for i in 0..len {
      let Some(p_ref) = payload.as_ref() else { break };
      if Self::fast_entry_eligible(snap, shard_ep, all_unscoped, target_scope, snap_ep, i, p_ref.as_ref()) {
        let Some(p) = (if i + 1 == len { payload.take() } else { payload.clone() }) else { break };
        let pending_step = match fast {
          CollectFast::Unit(fu_slice) => match fu_slice[i](p, cx) {
            PollStep::Ready(None) => {
              outputs.extend(unit_output::<E::Output>());
              None
            }
            PollStep::Ready(Some(e)) => {
              Self::push_err(&mut errors, e);
              None
            }
            PollStep::Pending(fut) => Some(CollectStepFut::Unit(fut)),
          },
          CollectFast::Typed(fo_slice) => match fo_slice[i](p, cx) {
            PollStep::Ready(Ok(v)) => {
              outputs.push(v);
              None
            }
            PollStep::Ready(Err(e)) => {
              Self::push_err(&mut errors, e);
              None
            }
            PollStep::Pending(fut) => Some(CollectStepFut::Typed(fut)),
          },
        };
        if let Some(fut) = pending_step {
          return transition(cx, outputs, fut, i + 1, payload, errors);
        }
      }
    }
    Ok(finish_err_list(E::NAME, errors).map(|()| outputs))
  }
  #[inline(always)]
  pub(super) fn parallel_collect_fast<'a, E: EventKey<Mode = AsyncMode>>(
    ctx: &'a Context, payload: Arc<E::Payload>, concurrency: usize,
  ) -> impl Future<Output = Result<Vec<E::Output>, AggregateError>> + 'a {
    let limit = concurrency.max(1);
    Self::drive_fast_fut::<E, _, _, _, _>(
      ctx,
      payload,
      Some(false),
      |_| Ok(Vec::new()),
      move |ctx, shard, cx, snap, inp| {
        let fast = collect_fast::<E>(snap)?;
        Some(Self::poll_fast_collect_start::<E>(cx, snap, &shard.dispose_epoch, &ctx.inner.scope, fast, limit, inp.take()))
      },
      |pm, cx| pm.futs.poll_next_unpin(cx),
      |ctx, shard, pm, step, cx| {
        match step {
          Some((slot, Ok(v))) => pm.outputs[slot] = Some(v),
          Some((_, Err(e))) => Self::push_err(&mut pm.errors, e),
          None => {}
        }
        match collect_fast::<E>(&pm.snap) {
          Some(fast) => {
            match Self::advance_fast_collect::<E>(
              cx,
              &pm.snap,
              &shard.dispose_epoch,
              &ctx.inner.scope,
              fast,
              pm.limit,
              &mut pm.next_idx,
              &mut pm.payload,
              &mut pm.outputs,
              Some(&mut pm.futs),
              Vec::new(),
              &mut pm.errors,
            ) {
              Ok(done) => Poll::Ready(done),
              Err(fresh) => {
                flush_fresh_into(&mut pm.futs, fresh);
                Poll::Pending
              }
            }
          }
          None => Poll::Ready(finish_err_list(E::NAME, pm.errors.take()).map(|()| std::mem::take(&mut pm.outputs).into_iter().flatten().collect())),
        }
      },
      move |ctx, p| ctx.inner.root.events.parallel_collect_slow::<E>(ctx, p, limit),
    )
  }
  #[allow(clippy::too_many_arguments)]
  async fn run_async_loop<const TRACED: bool, E: EventKey<Mode = AsyncMode>, R, S, Fut: Future<Output = Result<R, CoreError>>>(
    &self, entries: Option<&[Arc<HookEntry>]>, scope: &Scope, payload: Arc<E::Payload>, concurrency: usize, state: &mut S, extra_compat: impl Fn(&HookEntry) -> bool,
    dispatch: impl Fn(Arc<HookEntry>, Arc<E::Payload>, AnyArc) -> Fut, mut on_accept: impl FnMut(&mut S) -> usize, on_ok: impl Fn(&mut S, usize, R),
  ) -> (Result<(), AggregateError>, Option<TraceOutput>) {
    let (limit, payload_any, mut acc, mut errors, mut guard): (usize, AnyArc, _, _, _) =
      (concurrency.max(1), Arc::clone(&payload) as AnyArc, TraceAcc::new::<TRACED>(E::NAME, self, scope), Vec::new(), OnceGuard(self, Vec::new()));
    if let Some(entries) = entries {
      let mut futs = (limit > 1).then(FuturesUnordered::new);
      let record_done = |acc: &mut TraceAcc, state: &mut S, errors: &mut Vec<String>, (slot, res, tr): (usize, Result<R, String>, Option<(ListenerTrace, IdPath)>)| {
        match res {
          Ok(v) => on_ok(state, slot, v),
          Err(e) => errors.push(e),
        }
        if let Some((tr, fp)) = tr {
          acc.push_called(tr, fp);
        }
      };
      for h in entries {
        if let Some(fu) = futs.as_mut() {
          while fu.len() >= limit {
            if let Some(done) = fu.next().await {
              record_done(&mut acc, state, &mut errors, done);
            }
          }
        }
        if !acc.prepare_entry::<TRACED, true, E>(h, payload.as_ref(), &mut guard.1, EventListenerKind::Async, None, &mut errors, &extra_compat) {
          continue;
        }
        let slot = on_accept(state);
        if let Some(fu) = futs.as_mut() {
          let (h, pr, pa, obs) = (Arc::clone(h), Arc::clone(&payload), Arc::clone(&payload_any), acc.observer.clone());
          let fut = dispatch(Arc::clone(&h), pr, pa);
          fu.push(async move {
            let (span, res) = (TRACED.then(|| TraceSpan::start(&obs, &h, E::NAME)), fut.await.map_err(|e| e.to_string()));
            let err = res.as_ref().err().cloned();
            (slot, res, span.map(|s| (s.finish(false, err), h.clone_fiber_path())))
          });
        } else {
          let (t, res) = (acc.enter::<TRACED>(h), dispatch(Arc::clone(h), Arc::clone(&payload), Arc::clone(&payload_any)).await);
          acc.exit::<TRACED>(h, t, false, res.as_ref().err().map(ToString::to_string));
          match res {
            Ok(v) => on_ok(state, slot, v),
            Err(e) => errors.push(e.to_string()),
          }
        }
      }
      if let Some(mut fu) = futs {
        while let Some(done) = fu.next().await {
          record_done(&mut acc, state, &mut errors, done);
        }
      }
    }
    drop(guard);
    (finish_agg(E::NAME, (), errors), acc.finish())
  }
  pub(super) async fn run_async_entries<const TRACED: bool, E: EventKey<Mode = AsyncMode>>(
    &self, entries: Option<&[Arc<HookEntry>]>, scope: &Scope, payload: Arc<E::Payload>, concurrency: usize,
  ) -> (Result<(), AggregateError>, Option<TraceOutput>) {
    self
      .run_async_loop::<TRACED, E, (), _, _>(entries, scope, payload, concurrency, &mut (), |_| true, |h, p, pa| async move { Self::dispatch_async::<E>(&h, p, pa).await }, |_| 0, |_, _, ()| {})
      .await
  }
  async fn dispatch_async_collect<E: EventKey<Mode = AsyncMode>>(h: &HookEntry, payload: Arc<E::Payload>, payload_any: AnyArc) -> Result<Option<E::Output>, CoreError> {
    if h.handler.wild_bits() != 0 {
      return Self::dispatch_async::<E>(h, payload, payload_any).await.map(|()| None);
    }
    if TypeId::of::<E::Output>() == TypeId::of::<()>() {
      if !h.handler.is_unit_output(EventListenerKind::Async) {
        return Err(mismatch_err::<E>(h, EventListenerKind::Async, "output"));
      }
      return Self::dispatch_async::<E>(h, payload, payload_any).await.map(|()| unit_output::<E::Output>());
    }
    match h.handler.downcast::<TypedAsync<E::Payload, E::Output>>(EventListenerKind::Async, true) {
      Some(f) => await_poll_step(|cx| f(payload, cx)).await.map(Some),
      None => Err(mismatch_err::<E>(h, EventListenerKind::Async, "output")),
    }
  }
  async fn run_async_collect<const TRACED: bool, E: EventKey<Mode = AsyncMode>>(
    &self, entries: Option<&[Arc<HookEntry>]>, scope: &Scope, payload: Arc<E::Payload>, concurrency: usize,
  ) -> (Result<Vec<E::Output>, AggregateError>, Option<TraceOutput>) {
    let (mut ordered, is_unit) = (Vec::<Option<E::Output>>::new(), TypeId::of::<E::Output>() == TypeId::of::<()>());
    let (res, trace) = self
      .run_async_loop::<TRACED, E, Option<E::Output>, _, _>(
        entries,
        scope,
        payload,
        concurrency,
        &mut ordered,
        |h| {
          if is_unit { h.handler.is_unit_output(EventListenerKind::Async) } else { h.handler.downcast::<TypedAsync<E::Payload, E::Output>>(EventListenerKind::Async, true).is_some() }
        },
        |h, p, pa| async move { Self::dispatch_async_collect::<E>(&h, p, pa).await },
        |o| (o.push(None), o.len() - 1).1,
        |o, i, v| {
          if v.is_some() {
            o[i] = v;
          }
        },
      )
      .await;
    (res.map(|()| ordered.into_iter().flatten().collect()), trace)
  }
  #[cold]
  fn emit_mut_async_slow<'a, E: EventKey<Mode = MutAsyncMode>>(&'a self, ctx: &'a Context, payload: E::Payload) -> BoxFuture<'a, Result<(E::Payload, bool), CoreError>> {
    Box::pin(async move {
      let (scope, e) = (&ctx.inner.scope, self.merged_entries_hashed_for(const { hash_str_const(E::NAME) }, E::NAME, true));
      dispatch_traced!(self, scope, ctx.fiber().ancestor_ids(), |T| self.run_mut_async_entries::<T, E>(e.as_deref(), scope, payload).await)
    })
  }
  #[cold]
  fn emit_async_slow<'a, E: EventKey<Mode = AsyncMode>>(&'a self, ctx: &'a Context, payload: Arc<E::Payload>, concurrency: usize) -> BoxFuture<'a, Result<(), AggregateError>> {
    Box::pin(async move {
      let (scope, e) = (&ctx.inner.scope, self.merged_entries_hashed(const { hash_str_const(E::NAME) }, E::NAME));
      dispatch_traced!(self, scope, ctx.fiber().ancestor_ids(), |T| self.run_async_entries::<T, E>(e.as_deref(), scope, payload, concurrency).await)
    })
  }
  #[cold]
  fn parallel_collect_slow<'a, E: EventKey<Mode = AsyncMode>>(&'a self, ctx: &'a Context, payload: Arc<E::Payload>, concurrency: usize) -> BoxFuture<'a, Result<Vec<E::Output>, AggregateError>> {
    Box::pin(async move {
      let (scope, e) = (&ctx.inner.scope, self.merged_entries_hashed(const { hash_str_const(E::NAME) }, E::NAME));
      dispatch_traced!(self, scope, ctx.fiber().ancestor_ids(), |T| self.run_async_collect::<T, E>(e.as_deref(), scope, payload, concurrency).await)
    })
  }
}
