use super::{
  bus::{EventBus, FastEntryGate, OnceGuard},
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
  sync::{Arc, atomic::AtomicU64},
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
impl<P, O> CollectFast<'_, P, O> {
  #[inline(always)]
  fn len(self) -> usize {
    match self {
      Self::Unit(s) => s.len(),
      Self::Typed(s) => s.len(),
    }
  }
  #[inline(always)]
  fn poll_step(self, cx: &mut TaskContext<'_>, i: usize, p: Arc<P>, on_ok: impl FnOnce(Option<O>), errors: &mut Option<Box<ErrList>>) -> Option<CollectStepFut<O>>
  where
    O: 'static,
  {
    match self {
      Self::Unit(s) => match s[i](p, cx) {
        PollStep::Ready(None) => (on_ok(unit_output::<O>()), None).1,
        PollStep::Ready(Some(e)) => (EventBus::push_err(errors, e), None).1,
        PollStep::Pending(fut) => Some(CollectStepFut::Unit(fut)),
      },
      Self::Typed(s) => match s[i](p, cx) {
        PollStep::Ready(Ok(v)) => (on_ok(Some(v)), None).1,
        PollStep::Ready(Err(e)) => (EventBus::push_err(errors, e), None).1,
        PollStep::Pending(fut) => Some(CollectStepFut::Typed(fut)),
      },
    }
  }
}

#[inline(always)]
fn collect_fast<E: EventKey<Mode = AsyncMode>>(snap: &HookSnap) -> Option<CollectFast<'_, E::Payload, E::Output>> {
  if TypeId::of::<E::Output>() == TypeId::of::<()>() {
    snap.all_unit_output().then(|| snap.fast.as_ref()?.downcast_ref::<FastAsync<E::Payload>>().map(|f| CollectFast::Unit(f.as_slice()))).flatten()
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

#[derive(Clone, Copy)]
struct BoundedCtx<'a> {
  snap: &'a HookSnap,
  shard_ep: &'a AtomicU64,
  scope: &'a Scope,
  limit: usize,
}

struct BoundedState<'a, P, Fut> {
  next_idx: &'a mut usize,
  payload: &'a mut Option<Arc<P>>,
  futs: Option<&'a mut FuturesUnordered<Fut>>,
  fresh: Vec<Fut>,
}

struct FastFutOps<OnEmpty, TryFast, PollStepFn, Resume, MakeSlow> {
  wild_sync_only: Option<bool>,
  on_empty: OnEmpty,
  try_fast: TryFast,
  poll_step: PollStepFn,
  resume: Resume,
  make_slow: MakeSlow,
}

enum PreloadedWild {
  Sync(Arc<WildcardFn>),
  Async(Arc<AsyncWildcardFn>),
}

struct AsyncLoopOps<ExtraCompat, Dispatch, OnAccept, OnOk> {
  extra_compat: ExtraCompat,
  dispatch: Dispatch,
  on_accept: OnAccept,
  on_ok: OnOk,
}

#[inline(always)]
fn finish_err_list(name: &'static str, errs: Option<Box<ErrList>>) -> Result<(), AggregateError> {
  errs.map_or(Ok(()), |e| Err(EventBus::make_agg_err(name, *e)))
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
fn poll_mut_step<P>(next_idx: usize, step: PollStep<Result<(P, EventControl), Box<CoreError>>>) -> MutStepPoll<P> {
  match step {
    PollStep::Ready(Ok(pair)) => Ok(Ok(pair)),
    PollStep::Ready(Err(e)) => Ok(Err(*e)),
    PollStep::Pending(fut) => Err((next_idx, fut)),
  }
}

impl EventBus {
  async fn dispatch_async<E: EventKey<Mode = AsyncMode>>(h: &HookEntry, wild: Option<PreloadedWild>, payload: Arc<E::Payload>, payload_any: AnyArc) -> Result<(), CoreError> {
    if let Some(w) = wild {
      return match w {
        PreloadedWild::Sync(f) => crate::utils::catch_sync(E::NAME, || f(&WildcardEvent { name: E::NAME, payload: payload.as_ref() })),
        PreloadedWild::Async(f) => f(AsyncWildcardEvent { name: E::NAME, payload: payload_any }).await,
      };
    }
    match &h.handler {
      HookHandler::Wildcard(_) => Self::dispatch_wild_or_err::<E>(h, None, payload.as_ref(), EventListenerKind::Async),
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
        let wild = match &h.handler {
          HookHandler::Wildcard(slot) => match slot.load_full() {
            Some(f) => Some(f),
            None => {
              acc.skip::<TRACED>(h, SkipReason::AlreadyFiredOrDisposed);
              continue;
            }
          },
          _ => None,
        };
        let t = acc.enter::<TRACED>(h);
        let (stopped_now, step_err) = if let Some(f) = typed.flatten()
          && let Some(p) = cur.take()
        {
          match await_poll_step(|cx| f(p, control, cx)).await {
            Ok((nc, nctrl)) => ((cur, control) = (Some(nc), nctrl), (control.is_propagation_stopped() && acc.stopped_by.is_none(), None)).1,
            Err(e) => (false, Some(*e)),
          }
        } else if let Some(p_ref) = cur.as_ref() {
          (false, Self::dispatch_wild_or_err::<E>(h, wild.as_deref(), p_ref, EventListenerKind::MutAsync).err())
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
  fn drive_fast_fut_ops<'a, E: EventKey, In: 'a, Out: 'a, Step: 'a, Pend: 'a, OnEmpty, TryFast, PollStepFn, Resume, MakeSlow>(
    ctx: &'a Context, input: In, mut ops: FastFutOps<OnEmpty, TryFast, PollStepFn, Resume, MakeSlow>,
  ) -> impl Future<Output = Out> + 'a
  where
    OnEmpty: FnMut(Option<In>) -> Out + 'a,
    TryFast: FnMut(&'a Context, &'a EventShard, &mut TaskContext<'_>, &Arc<HookSnap>, &mut Option<In>) -> Option<Result<Out, Box<Pend>>> + 'a,
    PollStepFn: FnMut(&mut Pend, &mut TaskContext<'_>) -> Poll<Step> + 'a,
    Resume: FnMut(&'a Context, &'a EventShard, &mut Pend, Step, &mut TaskContext<'_>) -> Poll<Out> + 'a,
    MakeSlow: FnMut(&'a Context, In) -> BoxFuture<'a, Out> + 'a,
  {
    let (bus, mut st): (_, FastFut<'a, In, Out, Box<Pend>>) = (&ctx.inner.root.events, FastFut::Start(Some(input)));
    let nh = const { hash_str_const(E::NAME) };
    let shard = bus.shard_hashed(nh);
    std::future::poll_fn(move |cx| match &mut st {
      FastFut::Start(slot) => {
        let mut inp = slot.take();
        let hit = bus.try_fast_snap::<E, _>(shard, nh, ops.wild_sync_only, |snap| (ops.try_fast)(ctx, shard, cx, snap, &mut inp).ok_or(())).ok();
        match hit {
          Some(None) => Poll::Ready((ops.on_empty)(inp)),
          Some(Some(Ok(done))) => Poll::Ready(done),
          Some(Some(Err(pm))) => (st = FastFut::Pending(pm), Poll::Pending).1,
          None => Self::start_slow_fut(&mut st, ctx, inp, &mut ops.on_empty, &mut ops.make_slow, cx),
        }
      }
      FastFut::Pending(pm) => {
        let Poll::Ready(step) = (ops.poll_step)(pm, cx) else { return Poll::Pending };
        (ops.resume)(ctx, shard, pm, step, cx)
      }
      FastFut::Slow(f) => f.as_mut().poll(cx),
    })
  }
  #[inline(always)]
  #[allow(clippy::too_many_arguments)]
  pub(super) fn drive_fast_fut<'a, E: EventKey, In: 'a, Out: 'a, Step: 'a, Pend: 'a>(
    ctx: &'a Context, input: In, wild_sync_only: Option<bool>, on_empty: impl FnMut(Option<In>) -> Out + 'a,
    try_fast: impl FnMut(&'a Context, &'a EventShard, &mut TaskContext<'_>, &Arc<HookSnap>, &mut Option<In>) -> Option<Result<Out, Box<Pend>>> + 'a,
    poll_step: impl FnMut(&mut Pend, &mut TaskContext<'_>) -> Poll<Step> + 'a, resume: impl FnMut(&'a Context, &'a EventShard, &mut Pend, Step, &mut TaskContext<'_>) -> Poll<Out> + 'a,
    make_slow: impl FnMut(&'a Context, In) -> BoxFuture<'a, Out> + 'a,
  ) -> impl Future<Output = Out> + 'a {
    Self::drive_fast_fut_ops::<E, In, Out, Step, Pend, _, _, _, _, _>(ctx, input, FastFutOps { wild_sync_only, on_empty, try_fast, poll_step, resume, make_slow })
  }
  #[inline(always)]
  fn poll_fast_mut_async<P: 'static>(cx: &mut TaskContext<'_>, fast_ctx: AsyncFastCtx<'_>, slice: &[TypedAsyncMut<P>], mut cur: P, mut control: EventControl) -> FastMutAsyncStep<P> {
    let AsyncFastCtx { snap, shard_ep, scope, start_idx } = fast_ctx;
    let gate = FastEntryGate::new::<P>(snap, shard_ep, scope);
    for (off, f) in slice[start_idx..].iter().enumerate() {
      if control.is_propagation_stopped() {
        break;
      }
      let i = start_idx + off;
      if !gate.eligible(i, &cur) {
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
        let step = Self::poll_fast_mut_async(cx, AsyncFastCtx { snap, shard_ep: &shard.dispose_epoch, scope: &ctx.inner.scope, start_idx: 0 }, slice.as_slice(), inp.take()?, EventControl::default());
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
    let gate = FastEntryGate::new::<P>(snap, shard_ep, scope);
    let len = fast.len();
    for (off, f) in fast[start_idx..].iter().enumerate() {
      let i = start_idx + off;
      let Some(p_ref) = payload.as_ref() else { break };
      if gate.eligible(i, p_ref.as_ref()) {
        let Some(p) = FastEntryGate::take_payload(payload, i, len) else { break };
        match f(p, cx) {
          PollStep::Ready(None) => {}
          PollStep::Ready(Some(e)) => Self::push_err(errors, e),
          PollStep::Pending(fut) => return Err((i + 1, fut)),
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
  fn advance_fast_bounded<P: 'static, Fut: Future, S, Out>(
    cx: &mut TaskContext<'_>, bctx: BoundedCtx<'_>, len: usize, mut run: BoundedState<'_, P, Fut>, state: &mut S, mut on_item: impl FnMut(&mut S, Fut::Output),
    mut start_step: impl FnMut(&mut S, &mut TaskContext<'_>, usize, Arc<P>) -> Option<Fut>, finish: impl FnOnce(&mut S) -> Out,
  ) -> Result<Out, Vec<Fut>> {
    let gate = FastEntryGate::new::<P>(bctx.snap, bctx.shard_ep, bctx.scope);
    while *run.next_idx < len {
      let i = *run.next_idx;
      let fresh_len = run.fresh.len();
      if run.futs.as_deref().map_or(0, FuturesUnordered::len) + fresh_len >= bctx.limit {
        let drained = run.futs.as_deref_mut().is_some_and(|fu| drain_futs_while(cx, fu, |cur_len| cur_len + fresh_len >= bctx.limit, |item| on_item(state, item)) && fu.len() + fresh_len < bctx.limit);
        if !drained {
          return Err(run.fresh);
        }
      }
      let Some(p_ref) = run.payload.as_ref() else { break };
      if gate.eligible(i, p_ref.as_ref()) {
        let Some(p) = FastEntryGate::take_payload(run.payload, i, len) else { break };
        if let Some(fut) = start_step(state, cx, i, p) {
          run.fresh.push(fut);
        }
      }
      *run.next_idx = i + 1;
    }
    *run.next_idx = len;
    *run.payload = None;
    if let Some(fu) = run.futs
      && !drain_futs_while(cx, fu, |_| true, |item| on_item(state, item))
    {
      return Err(run.fresh);
    }
    if !run.fresh.is_empty() {
      return Err(run.fresh);
    }
    Ok(finish(state))
  }
  #[inline(always)]
  fn advance_fast_async_par<P: 'static>(
    cx: &mut TaskContext<'_>, name: &'static str, bctx: BoundedCtx<'_>, fast: &[TypedAsyncEmit<P>], run: BoundedState<'_, P, ParFut>, errors: &mut Option<Box<ErrList>>,
  ) -> Result<Result<(), AggregateError>, Vec<ParFut>> {
    Self::advance_fast_bounded(
      cx,
      bctx,
      fast.len(),
      run,
      errors,
      |errors, res| {
        if let Some(e) = res {
          Self::push_err(errors, e);
        }
      },
      |errors, cx, i, p| match fast[i](p, cx) {
        PollStep::Ready(None) => None,
        PollStep::Ready(Some(e)) => (Self::push_err(errors, e), None).1,
        PollStep::Pending(fut) => Some(fut),
      },
      |errors| finish_err_list(name, errors.take()),
    )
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
        let (mut next_idx, mut payload, mut errors) = (0usize, inp.take(), None);
        let bctx = BoundedCtx { snap, shard_ep: &shard.dispose_epoch, scope: &ctx.inner.scope, limit };
        let run = BoundedState { next_idx: &mut next_idx, payload: &mut payload, futs: None, fresh: Vec::new() };
        Some(match Self::advance_fast_async_par(cx, E::NAME, bctx, fast.as_slice(), run, &mut errors) {
          Ok(done) => Ok(done),
          Err(fresh) => {
            let mut futs = ParFuts::new();
            futs.extend(fresh);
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
            let bctx = BoundedCtx { snap: &pm.snap, shard_ep: &shard.dispose_epoch, scope: &ctx.inner.scope, limit: pm.limit };
            let run = BoundedState { next_idx: &mut pm.next_idx, payload: &mut pm.payload, futs: Some(&mut pm.futs), fresh: Vec::new() };
            match Self::advance_fast_async_par(cx, E::NAME, bctx, fast.as_slice(), run, &mut pm.errors) {
              Ok(done) => Poll::Ready(done),
              Err(fresh) => {
                pm.futs.extend(fresh);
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
  fn advance_fast_collect<E: EventKey<Mode = AsyncMode>>(
    cx: &mut TaskContext<'_>, bctx: BoundedCtx<'_>, fast: CollectFast<'_, E::Payload, E::Output>, run: BoundedState<'_, E::Payload, CollectFut<E::Output>>, outputs: &mut Vec<Option<E::Output>>,
    errors: &mut Option<Box<ErrList>>,
  ) -> FastCollectAdvance<E::Output> {
    let mut st = (outputs, errors);
    Self::advance_fast_bounded(
      cx,
      bctx,
      fast.len(),
      run,
      &mut st,
      |(outputs, errors), (slot, res)| match res {
        Ok(v) => outputs[slot] = Some(v),
        Err(e) => Self::push_err(errors, e),
      },
      |(outputs, errors), cx, i, p| {
        let slot = outputs.len();
        outputs.push(None);
        fast.poll_step(cx, i, p, |v| outputs[slot] = v, errors).map(|fut| IndexedFut { slot, fut })
      },
      |(outputs, errors)| finish_err_list(E::NAME, errors.take()).map(|()| std::mem::take(*outputs).into_iter().flatten().collect()),
    )
  }
  #[inline(always)]
  fn poll_fast_collect_start<E: EventKey<Mode = AsyncMode>>(
    cx: &mut TaskContext<'_>, snap: &Arc<HookSnap>, bctx: BoundedCtx<'_>, fast: CollectFast<'_, E::Payload, E::Output>, mut payload: Option<Arc<E::Payload>>,
  ) -> FastCollectPoll<E::Payload, E::Output> {
    let len = fast.len();
    let (mut outputs, mut errors): (Vec<E::Output>, Option<Box<ErrList>>) = (Vec::with_capacity(len), None);
    let transition =
      |cx: &mut TaskContext<'_>, outputs: Vec<E::Output>, fut: CollectStepFut<E::Output>, mut next_idx: usize, mut payload: Option<Arc<E::Payload>>, mut errors: Option<Box<ErrList>>| {
        let mut opt_out: Vec<Option<E::Output>> = Vec::with_capacity(len);
        opt_out.extend(outputs.into_iter().map(Some));
        let slot = opt_out.len();
        opt_out.push(None);
        let run = BoundedState { next_idx: &mut next_idx, payload: &mut payload, futs: None, fresh: vec![IndexedFut { slot, fut }] };
        match Self::advance_fast_collect::<E>(cx, bctx, fast, run, &mut opt_out, &mut errors) {
          Ok(done) => Ok(done),
          Err(rem_fresh) => {
            let mut futs = CollectFuts::new();
            futs.extend(rem_fresh);
            Err(Box::new(CollectPending { snap: Arc::clone(snap), next_idx, limit: bctx.limit, payload, outputs: opt_out, futs, errors }))
          }
        }
      };
    let gate = FastEntryGate::new::<E::Payload>(snap, bctx.shard_ep, bctx.scope);
    for i in 0..len {
      let Some(p_ref) = payload.as_ref() else { break };
      if gate.eligible(i, p_ref.as_ref()) {
        let Some(p) = FastEntryGate::take_payload(&mut payload, i, len) else { break };
        if let Some(fut) = fast.poll_step(cx, i, p, |v| outputs.extend(v), &mut errors) {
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
        let bctx = BoundedCtx { snap, shard_ep: &shard.dispose_epoch, scope: &ctx.inner.scope, limit };
        Some(Self::poll_fast_collect_start::<E>(cx, snap, bctx, fast, inp.take()))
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
            let bctx = BoundedCtx { snap: &pm.snap, shard_ep: &shard.dispose_epoch, scope: &ctx.inner.scope, limit: pm.limit };
            let run = BoundedState { next_idx: &mut pm.next_idx, payload: &mut pm.payload, futs: Some(&mut pm.futs), fresh: Vec::new() };
            match Self::advance_fast_collect::<E>(cx, bctx, fast, run, &mut pm.outputs, &mut pm.errors) {
              Ok(done) => Poll::Ready(done),
              Err(fresh) => {
                pm.futs.extend(fresh);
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
  async fn run_async_loop<const TRACED: bool, E: EventKey<Mode = AsyncMode>, R, S, Fut: Future<Output = Result<R, CoreError>>>(
    &self, entries: Option<&[Arc<HookEntry>]>, scope: &Scope, payload: Arc<E::Payload>, concurrency: usize, state: &mut S,
    mut ops: AsyncLoopOps<impl Fn(&HookEntry) -> bool, impl Fn(Arc<HookEntry>, Option<PreloadedWild>, Arc<E::Payload>, AnyArc) -> Fut, impl FnMut(&mut S) -> usize, impl Fn(&mut S, usize, R)>,
  ) -> (Result<(), AggregateError>, Option<TraceOutput>) {
    let (limit, payload_any, mut acc, mut errors, mut guard): (usize, AnyArc, _, _, _) =
      (concurrency.max(1), Arc::clone(&payload) as AnyArc, TraceAcc::new::<TRACED>(E::NAME, self, scope), Vec::new(), OnceGuard(self, Vec::new()));
    if let Some(entries) = entries {
      let mut futs = (limit > 1).then(FuturesUnordered::new);
      let record_done = |acc: &mut TraceAcc, state: &mut S, errors: &mut Vec<String>, (slot, res, tr): (usize, Result<R, String>, Option<(ListenerTrace, IdPath)>)| {
        match res {
          Ok(v) => (ops.on_ok)(state, slot, v),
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
        if !acc.prepare_entry::<TRACED, true, E>(h, payload.as_ref(), &mut guard.1, EventListenerKind::Async, None, &mut errors, &ops.extra_compat) {
          continue;
        }
        let wild = match &h.handler {
          HookHandler::Wildcard(slot) => match slot.load_full() {
            Some(f) => Some(PreloadedWild::Sync(f)),
            None => {
              acc.skip::<TRACED>(h, SkipReason::AlreadyFiredOrDisposed);
              continue;
            }
          },
          HookHandler::AsyncWildcard(slot) => match slot.load_full() {
            Some(f) => Some(PreloadedWild::Async(f)),
            None => {
              acc.skip::<TRACED>(h, SkipReason::AlreadyFiredOrDisposed);
              continue;
            }
          },
          HookHandler::Typed { .. } => None,
        };
        let slot = (ops.on_accept)(state);
        if let Some(fu) = futs.as_mut() {
          let (h, pr, pa, obs) = (Arc::clone(h), Arc::clone(&payload), Arc::clone(&payload_any), acc.observer.clone());
          let fut = (ops.dispatch)(Arc::clone(&h), wild, pr, pa);
          fu.push(async move {
            let (span, res) = (TRACED.then(|| TraceSpan::start(&obs, &h, E::NAME)), fut.await.map_err(|e| e.to_string()));
            let err = res.as_ref().err().cloned();
            (slot, res, span.map(|s| (s.finish(false, err), h.clone_fiber_path())))
          });
        } else {
          let (t, res) = (acc.enter::<TRACED>(h), (ops.dispatch)(Arc::clone(h), wild, Arc::clone(&payload), Arc::clone(&payload_any)).await);
          acc.exit::<TRACED>(h, t, false, res.as_ref().err().map(ToString::to_string));
          match res {
            Ok(v) => (ops.on_ok)(state, slot, v),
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
      .run_async_loop::<TRACED, E, (), _, _>(
        entries,
        scope,
        payload,
        concurrency,
        &mut (),
        AsyncLoopOps {
          extra_compat: |_: &HookEntry| true,
          dispatch: |h: Arc<HookEntry>, w, p, pa| async move { Self::dispatch_async::<E>(&h, w, p, pa).await },
          on_accept: |_: &mut ()| 0,
          on_ok: |_: &mut (), _: usize, (): ()| {},
        },
      )
      .await
  }
  async fn dispatch_async_collect<E: EventKey<Mode = AsyncMode>>(h: &HookEntry, wild: Option<PreloadedWild>, payload: Arc<E::Payload>, payload_any: AnyArc) -> Result<Option<E::Output>, CoreError> {
    if h.handler.wild_bits() != 0 {
      return Self::dispatch_async::<E>(h, wild, payload, payload_any).await.map(|()| None);
    }
    if TypeId::of::<E::Output>() == TypeId::of::<()>() {
      if !h.handler.is_unit_output(EventListenerKind::Async) {
        return Err(mismatch_err::<E>(h, EventListenerKind::Async, "output"));
      }
      return Self::dispatch_async::<E>(h, wild, payload, payload_any).await.map(|()| unit_output::<E::Output>());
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
        AsyncLoopOps {
          extra_compat: |h: &HookEntry| {
            if is_unit { h.handler.is_unit_output(EventListenerKind::Async) } else { h.handler.downcast::<TypedAsync<E::Payload, E::Output>>(EventListenerKind::Async, true).is_some() }
          },
          dispatch: |h: Arc<HookEntry>, w, p, pa| async move { Self::dispatch_async_collect::<E>(&h, w, p, pa).await },
          on_accept: |o: &mut Vec<Option<E::Output>>| (o.push(None), o.len() - 1).1,
          on_ok: |o: &mut Vec<Option<E::Output>>, i: usize, v: Option<E::Output>| {
            if v.is_some() {
              o[i] = v;
            }
          },
        },
      )
      .await;
    (res.map(|()| ordered.into_iter().flatten().collect()), trace)
  }
}

macro_rules! impl_async_slow {
  ($(fn $name:ident<$mode:ty>($($arg:ident: $ty:ty),*) -> $ret:ty => ($entries:ident($($ef:expr),*), $runner:ident($($call:expr),*));)+) => {
    $(
      #[cold]
      fn $name<'a, E: EventKey<Mode = $mode>>(&'a self, ctx: &'a Context, $($arg: $ty),*) -> BoxFuture<'a, $ret> {
        Box::pin(async move {
          let (scope, e) = (&ctx.inner.scope, self.$entries(const { hash_str_const(E::NAME) }, E::NAME $(, $ef)*));
          dispatch_traced!(self, scope, ctx.fiber().ancestor_ids(), |T| self.$runner::<T, E>(e.as_deref(), scope, $($call),*).await)
        })
      }
    )+
  };
}

impl EventBus {
  impl_async_slow!(
    fn emit_mut_async_slow<MutAsyncMode>(payload: E::Payload) -> Result<(E::Payload, bool), CoreError> => (merged_entries_hashed_for(true), run_mut_async_entries(payload));
    fn emit_async_slow<AsyncMode>(payload: Arc<E::Payload>, concurrency: usize) -> Result<(), AggregateError> => (merged_entries_hashed(), run_async_entries(payload, concurrency));
    fn parallel_collect_slow<AsyncMode>(payload: Arc<E::Payload>, concurrency: usize) -> Result<Vec<E::Output>, AggregateError> => (merged_entries_hashed(), run_async_collect(payload, concurrency));
  );
}
