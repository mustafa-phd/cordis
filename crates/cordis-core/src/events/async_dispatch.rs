use super::{
  bus::{EventBus, OnceGuard},
  store::*,
  trace::{TraceAcc, TraceOutput},
  types::*,
};
use crate::{
  context::Context,
  utils::{AggregateError, AnyArc, CoreError, IdPath, PollStep, await_poll_step, finish_agg, hash_str_const},
};
use futures_util::{future::BoxFuture, stream::StreamExt};
use std::{
  any::{Any, TypeId},
  future::Future,
  sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
  },
  task::{Context as TaskContext, Poll},
};

pub(super) enum FastFut<'a, In, Out, Pending> {
  Start(Option<In>),
  Pending(Pending),
  Slow(BoxFuture<'a, Out>),
}
pub(super) type MutPending<P> = (Arc<HookSnap>, usize, BoxFuture<'static, Result<(P, EventControl), Box<CoreError>>>);
pub(super) type FastMutAsyncPoll<P> = Result<Result<(P, bool), CoreError>, Box<MutPending<P>>>;
pub(super) type SeqPending<P> = (Arc<HookSnap>, usize, Option<Arc<P>>, BoxFuture<'static, Option<Box<str>>>, Option<Box<ErrList>>);

pub(super) struct AsyncFastCtx<'a> {
  pub(super) snap: &'a Arc<HookSnap>,
  pub(super) shard_ep: &'a AtomicU64,
  pub(super) scope: &'a Scope,
  pub(super) start_idx: usize,
}

impl EventBus {
  pub(super) async fn dispatch_async<E: EventKey<Mode = AsyncMode>>(h: &HookEntry, payload: Arc<E::Payload>, payload_any: AnyArc) -> Result<(), CoreError> {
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
      if let Some(p_ref) = cur.as_ref() {
        if !acc.claim_capped_or_skip::<TRACED>(h, &mut guard.1) {
          continue;
        }
        let t = acc.enter::<TRACED>(h);
        let (stopped_now, step_err) = if let Some(f) = typed.flatten() {
          if let Some(p) = cur.take() {
            match await_poll_step(|cx| f(p, control, cx)).await {
              Ok((nc, nctrl)) => ((cur, control) = (Some(nc), nctrl), (control.is_propagation_stopped() && acc.stopped_by.is_none(), None)).1,
              Err(e) => (false, Some(*e)),
            }
          } else {
            (false, Some(CoreError::custom(format!("event \"{}\" payload missing", E::NAME))))
          }
        } else {
          (false, Self::dispatch_wild_or_err::<E>(h, p_ref, EventListenerKind::MutAsync).err())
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
  pub(super) fn start_slow_fut<'a, In, Out, Pend>(
    st: &mut FastFut<'a, In, Out, Box<Pend>>, ctx: &'a Context, inp: Option<In>, on_empty: &mut impl FnMut(Option<In>) -> Out, make_slow: &mut impl FnMut(&'a Context, In) -> BoxFuture<'a, Out>,
    cx: &mut TaskContext<'_>,
  ) -> Poll<Out> {
    let Some(p) = inp else { return Poll::Ready(on_empty(None)) };
    *st = FastFut::Slow(make_slow(ctx, p));
    if let FastFut::Slow(f) = st { f.as_mut().poll(cx) } else { Poll::Pending }
  }
  #[inline(always)]
  pub(super) fn drive_fast_fut<'a, const FLAG_MASK: u64, const WILD_SYNC_ONLY: bool, E: EventKey, In: 'a, Out: 'a, Step: 'a, Pend: 'a>(
    ctx: &'a Context, input: In, mut on_empty: impl FnMut(Option<In>) -> Out + 'a,
    mut try_fast: impl FnMut(&'a Context, &'a EventShard, &mut TaskContext<'_>, &Arc<HookSnap>, &mut Option<In>) -> Option<Result<Out, Box<Pend>>> + 'a,
    mut poll_step: impl FnMut(&mut Pend, &mut TaskContext<'_>) -> Poll<Step> + 'a,
    mut resume: impl FnMut(&'a Context, &'a EventShard, &mut Pend, Step, &mut TaskContext<'_>) -> Result<Out, Box<Pend>> + 'a, mut make_slow: impl FnMut(&'a Context, In) -> BoxFuture<'a, Out> + 'a,
  ) -> impl Future<Output = Out> + 'a {
    let (bus, mut st): (_, FastFut<'a, In, Out, Box<Pend>>) = (&ctx.inner.root.events, FastFut::Start(Some(input)));
    let nh = const { hash_str_const(E::NAME) };
    let shard_idx = Self::shard_idx(nh);
    let shard = &bus.shards[shard_idx];
    std::future::poll_fn(move |cx| match &mut st {
      FastFut::Start(slot) => {
        let mut inp = slot.take();
        let hit = EVENT_TLS.with(|tls| bus.try_fast_snap_tls(tls, shard_idx, nh, E::NAME, FLAG_MASK, Some(WILD_SYNC_ONLY), (), |snap, ()| try_fast(ctx, shard, cx, snap, &mut inp).ok_or(())).ok());
        match hit {
          Some(None) => Poll::Ready(on_empty(inp)),
          Some(Some(Ok(done))) => Poll::Ready(done),
          Some(Some(Err(pm))) => (st = FastFut::Pending(pm), Poll::Pending).1,
          None => Self::start_slow_fut(&mut st, ctx, inp, &mut on_empty, &mut make_slow, cx),
        }
      }
      FastFut::Pending(pm) => {
        let Poll::Ready(step) = poll_step(pm, cx) else { return Poll::Pending };
        match resume(ctx, shard, pm, step, cx) {
          Ok(done) => Poll::Ready(done),
          Err(next) => (*pm = next, Poll::Pending).1,
        }
      }
      FastFut::Slow(f) => f.as_mut().poll(cx),
    })
  }
  #[inline(always)]
  pub(super) fn poll_fast_mut_async<P: 'static>(cx: &mut TaskContext<'_>, fast_ctx: AsyncFastCtx<'_>, slice: &[TypedAsyncMut<P>], mut cur: P, mut control: EventControl) -> FastMutAsyncPoll<P> {
    let AsyncFastCtx { snap, shard_ep, scope, start_idx } = fast_ctx;
    let (all_unscoped, target_scope, snap_ep) = (snap.all_unscoped(), scope.0.as_slice(), snap.dispose_epoch());
    for (off, f) in slice[start_idx..].iter().enumerate() {
      if control.is_propagation_stopped() {
        break;
      }
      let i = start_idx + off;
      if !Self::fast_entry_eligible(snap, shard_ep, all_unscoped, target_scope, snap_ep, i, &cur) {
        continue;
      }
      match f(cur, control, cx) {
        PollStep::Ready(Ok((nc, nctrl))) => (cur, control) = (nc, nctrl),
        PollStep::Ready(Err(e)) => return Ok(Err(*e)),
        PollStep::Pending(fut) => return Err(Box::new((Arc::clone(snap), i + 1, fut))),
      }
    }
    Ok(Ok((cur, control.is_propagation_stopped())))
  }
  #[inline(always)]
  pub(super) fn emit_mut_async_in_scope<'a, E: EventKey<Mode = MutAsyncMode>>(ctx: &'a Context, payload: E::Payload) -> impl Future<Output = Result<(E::Payload, bool), CoreError>> + 'a {
    Self::drive_fast_fut::<TRACE_ACTIVE_BIT, true, E, _, _, _, _>(
      ctx,
      payload,
      |inp| inp.map_or_else(|| Err(CoreError::custom(format!("event \"{}\" payload missing", E::NAME))), |p| Ok((p, false))),
      |ctx, shard, cx, snap, inp| {
        let slice = snap.fast.as_ref()?.downcast_ref::<FastMutAsync<E::Payload>>()?;
        if TypeId::of::<E::Payload>() != TypeId::of::<FiberErrorReport>() && (shard.dispose_epoch.load(Ordering::Relaxed) | UNSCOPED_BIT) == snap.dispose_epoch {
          match slice {
            FastSlice::One(f) => {
              return Some(match f(inp.take()?, EventControl::default(), cx) {
                PollStep::Ready(Ok((nc, ctrl))) => Ok(Ok((nc, ctrl.is_propagation_stopped()))),
                PollStep::Ready(Err(e)) => Ok(Err(*e)),
                PollStep::Pending(fut) => Err(Box::new((Arc::clone(snap), 1, fut))),
              });
            }
            FastSlice::Two([f0, f1]) => {
              return Some(match f0(inp.take()?, EventControl::default(), cx) {
                PollStep::Ready(Ok((nc, ctrl))) => {
                  if ctrl.is_propagation_stopped() {
                    Ok(Ok((nc, true)))
                  } else if shard.dispose_epoch.load(Ordering::Relaxed) == snap.dispose_epoch() || Self::check_entry_alive_cold(&snap.entries, 1) {
                    match f1(nc, ctrl, cx) {
                      PollStep::Ready(Ok((nc2, ctrl2))) => Ok(Ok((nc2, ctrl2.is_propagation_stopped()))),
                      PollStep::Ready(Err(e)) => Ok(Err(*e)),
                      PollStep::Pending(fut) => Err(Box::new((Arc::clone(snap), 2, fut))),
                    }
                  } else {
                    Ok(Ok((nc, false)))
                  }
                }
                PollStep::Ready(Err(e)) => Ok(Err(*e)),
                PollStep::Pending(fut) => Err(Box::new((Arc::clone(snap), 1, fut))),
              });
            }
            FastSlice::Many(_) => {}
          }
        }
        Some(Self::poll_fast_mut_async(cx, AsyncFastCtx { snap, shard_ep: &shard.dispose_epoch, scope: &ctx.inner.scope, start_idx: 0 }, slice.as_slice(), inp.take()?, EventControl::default()))
      },
      |pm, cx| pm.2.as_mut().poll(cx),
      |ctx, shard, pm, res, cx| match res {
        Err(e) => Ok(Err(*e)),
        Ok((cur, ctrl)) if ctrl.is_propagation_stopped() => Ok(Ok((cur, true))),
        Ok((cur, ctrl)) => match pm.0.fast.as_ref().and_then(|a| a.downcast_ref::<FastMutAsync<E::Payload>>()) {
          Some(slice) => Self::poll_fast_mut_async(cx, AsyncFastCtx { snap: &pm.0, shard_ep: &shard.dispose_epoch, scope: &ctx.inner.scope, start_idx: pm.1 }, slice.as_slice(), cur, ctrl),
          None => Ok(Ok((cur, false))),
        },
      },
      |ctx, p| ctx.inner.root.events.emit_mut_async_slow::<E>(ctx, p),
    )
  }
  #[inline(always)]
  pub(super) fn poll_fast_async_seq<P: 'static>(
    cx: &mut TaskContext<'_>, name: &'static str, fast_ctx: AsyncFastCtx<'_>, fast: &[TypedAsyncEmit<P>], payload: Arc<P>, mut errors: Option<Box<ErrList>>,
  ) -> Result<Result<(), AggregateError>, Box<SeqPending<P>>> {
    let AsyncFastCtx { snap, shard_ep, scope, start_idx } = fast_ctx;
    let (all_unscoped, target_scope, snap_ep, len) = (snap.all_unscoped(), scope.0.as_slice(), snap.dispose_epoch(), fast.len());
    if start_idx < len {
      let last = len - 1;
      for (off, f) in fast[start_idx..last].iter().enumerate() {
        let i = start_idx + off;
        if Self::fast_entry_eligible(snap, shard_ep, all_unscoped, target_scope, snap_ep, i, payload.as_ref()) {
          match f(Arc::clone(&payload), cx) {
            PollStep::Ready(None) => {}
            PollStep::Ready(Some(e)) => Self::push_err(&mut errors, e),
            PollStep::Pending(fut) => return Err(Box::new((Arc::clone(snap), i + 1, Some(payload), fut, errors))),
          }
        }
      }
      if Self::fast_entry_eligible(snap, shard_ep, all_unscoped, target_scope, snap_ep, last, payload.as_ref()) {
        match fast[last](payload, cx) {
          PollStep::Ready(None) => {}
          PollStep::Ready(Some(e)) => Self::push_err(&mut errors, e),
          PollStep::Pending(fut) => return Err(Box::new((Arc::clone(snap), len, None, fut, errors))),
        }
      }
    }
    Ok(errors.map_or(Ok(()), |e| Err(*Self::make_agg_err(name, *e))))
  }
  #[inline(always)]
  pub(super) fn emit_async_seq<'a, E: EventKey<Mode = AsyncMode>>(ctx: &'a Context, payload: Arc<E::Payload>) -> impl Future<Output = Result<(), AggregateError>> + 'a {
    Self::drive_fast_fut::<TRACE_ACTIVE_BIT, false, E, _, _, _, _>(
      ctx,
      payload,
      |_| Ok(()),
      |ctx, shard, cx, snap, inp| {
        let fast = snap.fast.as_ref()?.downcast_ref::<FastAsync<E::Payload>>()?;
        if TypeId::of::<E::Payload>() != TypeId::of::<FiberErrorReport>() && (shard.dispose_epoch.load(Ordering::Relaxed) | UNSCOPED_BIT) == snap.dispose_epoch {
          match fast {
            FastSlice::One(f) => {
              return Some(match f(inp.take()?, cx) {
                PollStep::Ready(None) => Ok(Ok(())),
                PollStep::Ready(Some(e)) => Ok(Err(*Self::make_agg_err(E::NAME, vec![e.into_string()]))),
                PollStep::Pending(fut) => Err(Box::new((Arc::clone(snap), 1, None, fut, None))),
              });
            }
            FastSlice::Two([f0, f1]) => {
              let p = inp.take()?;
              let mut errs: Option<Box<ErrList>> = None;
              match f0(Arc::clone(&p), cx) {
                PollStep::Ready(None) => {}
                PollStep::Ready(Some(e)) => Self::push_err(&mut errs, e),
                PollStep::Pending(fut) => return Some(Err(Box::new((Arc::clone(snap), 1, Some(p), fut, errs)))),
              }
              if shard.dispose_epoch.load(Ordering::Relaxed) == snap.dispose_epoch() || Self::check_entry_alive_cold(&snap.entries, 1) {
                match f1(p, cx) {
                  PollStep::Ready(None) => {}
                  PollStep::Ready(Some(e)) => Self::push_err(&mut errs, e),
                  PollStep::Pending(fut) => return Some(Err(Box::new((Arc::clone(snap), 2, None, fut, errs)))),
                }
              }
              return Some(Ok(errs.map_or(Ok(()), |e| Err(*Self::make_agg_err(E::NAME, *e)))));
            }
            FastSlice::Many(_) => {}
          }
        }
        let fast_ctx = AsyncFastCtx { snap, shard_ep: &shard.dispose_epoch, scope: &ctx.inner.scope, start_idx: 0 };
        Some(Self::poll_fast_async_seq(cx, E::NAME, fast_ctx, fast.as_slice(), inp.take()?, None))
      },
      |pm, cx| pm.3.as_mut().poll(cx),
      |ctx, shard, pm, res, cx| {
        if let Some(e) = res {
          Self::push_err(&mut pm.4, e);
        }
        match (pm.2.take(), pm.0.fast.as_ref().and_then(|a| a.downcast_ref::<FastAsync<E::Payload>>())) {
          (Some(p), Some(fast)) => {
            let fast_ctx = AsyncFastCtx { snap: &pm.0, shard_ep: &shard.dispose_epoch, scope: &ctx.inner.scope, start_idx: pm.1 };
            Self::poll_fast_async_seq(cx, E::NAME, fast_ctx, fast.as_slice(), p, pm.4.take())
          }
          _ => Ok(pm.4.take().map_or(Ok(()), |e| Err(*Self::make_agg_err(E::NAME, *e)))),
        }
      },
      |ctx, p| ctx.inner.root.events.emit_async_slow::<E>(ctx, p, 1),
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
      let mut futs = futures_util::stream::FuturesUnordered::new();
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
        while limit > 1 && futs.len() >= limit {
          if let Some(done) = futs.next().await {
            record_done(&mut acc, state, &mut errors, done);
          }
        }
        if !acc.prepare_entry::<TRACED, true, E>(h, payload.as_ref(), &mut guard.1, EventListenerKind::Async, None, &mut errors, &extra_compat) {
          continue;
        }
        let slot = on_accept(state);
        if limit <= 1 {
          let (t, res) = (acc.enter::<TRACED>(h), dispatch(Arc::clone(h), Arc::clone(&payload), Arc::clone(&payload_any)).await);
          acc.exit::<TRACED>(h, t, false, res.as_ref().err().map(ToString::to_string));
          match res {
            Ok(v) => on_ok(state, slot, v),
            Err(e) => errors.push(e.to_string()),
          }
        } else {
          let (h, pr, pa, obs) = (Arc::clone(h), Arc::clone(&payload), Arc::clone(&payload_any), acc.observer.clone());
          let fut = dispatch(Arc::clone(&h), pr, pa);
          futs.push(async move {
            let (span, res) = (TRACED.then(|| TraceSpan::start(&obs, &h, E::NAME)), fut.await.map_err(|e| e.to_string()));
            let err = res.as_ref().err().cloned();
            (slot, res, span.map(|s| (s.finish(false, err), h.clone_fiber_path())))
          });
        }
      }
      while let Some(done) = futs.next().await {
        record_done(&mut acc, state, &mut errors, done);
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
  pub(super) async fn dispatch_async_collect<E: EventKey<Mode = AsyncMode>>(h: &HookEntry, payload: Arc<E::Payload>, payload_any: AnyArc) -> Result<Option<E::Output>, CoreError> {
    if h.handler.wild_bits() != 0 {
      return Self::dispatch_async::<E>(h, payload, payload_any).await.map(|()| None);
    }
    if TypeId::of::<E::Output>() == TypeId::of::<()>() {
      return Self::dispatch_async::<E>(h, payload, payload_any).await.map(|()| (Box::new(()) as Box<dyn Any>).downcast::<E::Output>().ok().map(|b| *b));
    }
    match h.handler.downcast::<TypedAsync<E::Payload, E::Output>>(EventListenerKind::Async, true) {
      Some(f) => f(payload).await.map(Some),
      None => Err(mismatch_err::<E>(h, EventListenerKind::Async, "output")),
    }
  }
  pub(super) async fn run_async_collect<const TRACED: bool, E: EventKey<Mode = AsyncMode>>(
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
        |h| is_unit || h.handler.downcast::<TypedAsync<E::Payload, E::Output>>(EventListenerKind::Async, true).is_some(),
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
  pub(super) fn emit_mut_async_slow<'a, E: EventKey<Mode = MutAsyncMode>>(&'a self, ctx: &'a Context, payload: E::Payload) -> BoxFuture<'a, Result<(E::Payload, bool), CoreError>> {
    Box::pin(async move {
      let (scope, e) = (&ctx.inner.scope, self.merged_entries_hashed_for(const { hash_str_const(E::NAME) }, E::NAME, true));
      dispatch_traced!(self, scope, ctx.fiber().ancestor_ids(), |T| self.run_mut_async_entries::<T, E>(e.as_deref(), scope, payload).await)
    })
  }
  #[cold]
  pub(super) fn emit_async_slow<'a, E: EventKey<Mode = AsyncMode>>(&'a self, ctx: &'a Context, payload: Arc<E::Payload>, concurrency: usize) -> BoxFuture<'a, Result<(), AggregateError>> {
    Box::pin(async move {
      let (scope, e) = (&ctx.inner.scope, self.merged_entries_hashed(const { hash_str_const(E::NAME) }, E::NAME));
      dispatch_traced!(self, scope, ctx.fiber().ancestor_ids(), |T| self.run_async_entries::<T, E>(e.as_deref(), scope, payload, concurrency).await)
    })
  }
}
