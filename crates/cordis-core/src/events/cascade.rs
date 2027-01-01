use super::{
  bus::{EventBus, OnceGuard},
  store::{HookEntry, HookSnap, mismatch_err},
  trace::{TraceAcc, TraceOutput},
  types::*,
};
use crate::{
  context::Context,
  utils::{CoreError, catch_async_res, catch_sync, hash_str_const, lock::lock},
};
use futures_util::{
  FutureExt,
  future::{BoxFuture, ready},
};
use std::{
  any::TypeId,
  panic::AssertUnwindSafe,
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
  },
  time::Duration,
};

type CascadeCalled = Result<AtomicU64, Box<[AtomicBool]>>;
type TracedCascadeLayer<P, O> = (usize, Arc<HookEntry>, Option<TypedAsyncCascade<P, O>>);
type TracedCascadeFuture<'a, O> = BoxFuture<'a, (Result<O, CoreError>, Option<TraceOutput>)>;

#[inline]
fn new_cascade_called(len: usize) -> CascadeCalled {
  if len <= 64 { Ok(AtomicU64::new(0)) } else { Err((0..len).map(|_| AtomicBool::new(false)).collect()) }
}
#[inline]
fn cascade_mark_dup<O: Send + 'static>(called: &CascadeCalled, idx: usize, name: &'static str) -> Option<BoxFuture<'static, Result<O, CoreError>>> {
  let dup = idx > 0
    && match called {
      Ok(b) => (b.fetch_or(1u64 << (idx - 1), Ordering::Relaxed) & (1u64 << (idx - 1))) != 0,
      Err(a) => a[idx - 1].swap(true, Ordering::Relaxed),
    };
  dup.then(|| cascade_dup_err(name))
}
#[inline]
fn cascade_invoke_inner<O: Send + 'static, F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static>(
  name: &'static str, inner_fn: Option<F>,
) -> BoxFuture<'static, Result<O, CoreError>> {
  inner_fn.map_or_else(
    || Box::pin(ready(Err(CoreError::custom(format!("{name} inner already consumed"))))) as BoxFuture<'static, _>,
    |f| catch_sync(name, || Ok(f())).unwrap_or_else(|e| Box::pin(ready(Err(e)))),
  )
}
#[inline]
fn invoke_inner_slot<O: Send + 'static, F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static>(
  slot: &Mutex<Option<F>>, name: &'static str, is_terminal_dup: bool,
) -> BoxFuture<'static, Result<O, CoreError>> {
  match lock(slot).take() {
    Some(f) => cascade_invoke_inner(name, Some(f)),
    None if is_terminal_dup => cascade_dup_err(name),
    None => cascade_invoke_inner::<O, F>(name, None),
  }
}

struct CascadeState<L, O, R, F> {
  layers: Arc<[L]>,
  name: &'static str,
  run: R,
  inner: Mutex<Option<F>>,
  called: CascadeCalled,
  _marker: std::marker::PhantomData<fn() -> O>,
}
#[inline]
fn drive_cascade_step<
  L: Send + Sync + 'static,
  O: Send + 'static,
  R: Fn(&L, &dyn Fn() -> AsyncNext<O>) -> Option<BoxFuture<'static, Result<O, CoreError>>> + Send + Sync + 'static,
  F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static,
>(
  state: &Arc<CascadeState<L, O, R, F>>, idx: usize,
) -> BoxFuture<'static, Result<O, CoreError>> {
  let len = state.layers.len();
  if idx >= len {
    return invoke_inner_slot(&state.inner, state.name, idx > 0);
  }
  if let Some(err) = cascade_mark_dup(&state.called, idx, state.name) {
    return err;
  }
  for cur in idx..len {
    let next_idx = cur + 1;
    let call_next = || {
      let d = Arc::clone(state);
      Arc::new(move || drive_cascade_step(&d, next_idx)) as AsyncNext<O>
    };
    if let Some(fut) = (state.run)(&state.layers[cur], &call_next) {
      return fut;
    }
  }
  invoke_inner_slot(&state.inner, state.name, false)
}
pub(crate) fn run_cascade<
  L: Send + Sync + 'static,
  O: Send + 'static,
  R: Fn(&L, &dyn Fn() -> AsyncNext<O>) -> Option<BoxFuture<'static, Result<O, CoreError>>> + Send + Sync + 'static,
  F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static,
>(
  layers: Arc<[L]>, name: &'static str, run: R, inner: F,
) -> BoxFuture<'static, Result<O, CoreError>> {
  let called = new_cascade_called(layers.len());
  let state = Arc::new(CascadeState { layers, name, run, inner: Mutex::new(Some(inner)), called, _marker: std::marker::PhantomData });
  drive_cascade_step(&state, 0)
}

struct FastCascadeStep<P: 'static, F> {
  snap: Arc<HookSnap>,
  bus: Arc<EventBus>,
  shard_idx: usize,
  payload: Arc<P>,
  scope: Option<Box<Scope>>,
  name: &'static str,
  inner: F,
  idx: usize,
}
#[inline]
fn drive_fast_cascade_slot<P: Send + Sync + 'static, O: Send + Sync + 'static, F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static>(
  slot: &Mutex<Option<FastCascadeStep<P, F>>>, name: &'static str,
) -> BoxFuture<'static, Result<O, CoreError>> {
  let Some(step) = lock(slot).take() else {
    return cascade_dup_err(name);
  };
  let FastCascadeStep { snap, bus, shard_idx, payload, scope, name, inner, idx } = step;
  let Some(fast) = snap.fast.as_ref().and_then(|a| a.downcast_ref::<FastCascade<P, O>>()) else {
    return cascade_invoke_inner(name, Some(inner));
  };
  let slice = fast.as_slice();
  let len = slice.len();
  let snap_ep = snap.dispose_epoch();
  let shard_ep = &bus.shards[shard_idx].dispose_epoch;
  for cur in idx..len {
    if let Some(sc) = scope.as_ref()
      && !scope_tag_matches(snap.cold.scopes[cur], &sc.0)
    {
      continue;
    }
    if TypeId::of::<P>() == TypeId::of::<FiberErrorReport>() && !snap.entries[cur].allows_payload(payload.as_ref()) {
      continue;
    }
    if shard_ep.load(Ordering::Relaxed) != snap_ep && !EventBus::check_entry_alive_cold(&snap.entries, cur) {
      continue;
    }
    let next_idx = cur + 1;
    if next_idx >= len {
      return (slice[cur])(payload, terminal_next(name, inner));
    }
    let p = Arc::clone(&payload);
    let f = Arc::clone(&slice[cur]);
    let next_slot = Mutex::new(Some(FastCascadeStep { snap, bus, shard_idx, payload, scope, name, inner, idx: next_idx }));
    let next: AsyncNext<O> = Arc::new(move || drive_fast_cascade_slot(&next_slot, name));
    return f(p, next);
  }
  cascade_invoke_inner(name, Some(inner))
}

#[cold]
#[inline(never)]
fn cascade_dup_err<O: Send + 'static>(name: &'static str) -> BoxFuture<'static, Result<O, CoreError>> {
  Box::pin(ready(Err(CoreError::custom(format!("{name} next() called multiple times")))))
}
#[inline]
fn terminal_next<O: Send + 'static, F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static>(name: &'static str, inner: F) -> AsyncNext<O> {
  let inner_slot = Mutex::new(Some(inner));
  Arc::new(move || invoke_inner_slot(&inner_slot, name, true))
}

impl Context {
  pub async fn cascade_async<E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static>(
    &self, payload: Arc<E::Payload>, inner: F,
  ) -> Result<E::Output, CoreError> {
    let bus = &self.inner.root.events;
    let nh = const { hash_str_const(E::NAME) };
    let shard_idx = const { EventBus::shard_idx(hash_str_const(E::NAME)) };
    let shard = &bus.shards[shard_idx];
    let scope = &self.inner.scope;
    let mut args = Some((payload, inner));
    let built = bus.try_fast_snap::<E, _>(shard, nh, None, |snap| {
      let fast = snap.fast.as_ref().and_then(|a| a.downcast_ref::<FastCascade<E::Payload, E::Output>>()).ok_or(())?;
      let (payload, inner) = args.take().ok_or(())?;
      match fast {
        FastSlice::One(f) => {
          if !EventBus::fast_entry_eligible(snap, &shard.dispose_epoch, snap.all_unscoped(), &scope.0, snap.dispose_epoch(), 0, payload.as_ref()) {
            args = Some((payload, inner));
            return Ok(None);
          }
          Ok(Some(f(payload, terminal_next(E::NAME, inner))))
        }
        FastSlice::Two(_) | FastSlice::Many(_) => {
          let slice = fast.as_slice();
          let all_unscoped = snap.all_unscoped();
          let snap_ep = snap.dispose_epoch();
          let first_idx = if TypeId::of::<E::Payload>() != TypeId::of::<FiberErrorReport>() && (shard.dispose_epoch.load(Ordering::Relaxed) | UNSCOPED_BIT) == snap.dispose_epoch {
            Some(0)
          } else {
            let target_scope: &[u64] = &scope.0;
            (0..slice.len()).find(|&i| EventBus::fast_entry_eligible(snap, &shard.dispose_epoch, all_unscoped, target_scope, snap_ep, i, payload.as_ref()))
          };
          let Some(i0) = first_idx else {
            args = Some((payload, inner));
            return Ok(None);
          };
          let next_idx = i0 + 1;
          if next_idx >= slice.len() {
            return Ok(Some((slice[i0])(payload, terminal_next(E::NAME, inner))));
          }
          let p0 = Arc::clone(&payload);
          let next_slot = Mutex::new(Some(FastCascadeStep {
            snap: Arc::clone(snap),
            bus: Arc::clone(bus),
            shard_idx,
            payload,
            scope: (!all_unscoped).then(|| Box::new(scope.clone())),
            name: E::NAME,
            inner,
            idx: next_idx,
          }));
          let next: AsyncNext<E::Output> = Arc::new(move || drive_fast_cascade_slot(&next_slot, E::NAME));
          Ok(Some((slice[i0])(p0, next)))
        }
      }
    });
    match built {
      Ok(Some(Some(fut))) => AssertUnwindSafe(fut).catch_unwind().await.unwrap_or_else(|p| Err(CoreError::from_panic(p, E::NAME))),
      Ok(_) => match args {
        Some((_, inner)) => catch_async_res(E::NAME, inner).await,
        None => Err(CoreError::custom(format!("{} inner already consumed", E::NAME))),
      },
      Err(()) => {
        let Some((payload, inner)) = args else {
          return Err(CoreError::custom(format!("{} inner already consumed", E::NAME)));
        };
        if bus.is_traced() {
          return self.cascade_async_traced::<E, F>(payload, inner).await.0;
        }
        let Some(snap) = shard.load_topic_snap(E::NAME) else {
          return catch_async_res(E::NAME, inner).await;
        };
        self.cascade_async_slow::<false, E, F>(Some(snap), payload, inner).await.0
      }
    }
  }
  #[cold]
  pub(super) fn cascade_async_slow<'a, const TRACED: bool, E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static>(
    &'a self, preloaded: Option<Arc<HookSnap>>, payload: Arc<E::Payload>, inner: F,
  ) -> TracedCascadeFuture<'a, E::Output> {
    Box::pin(async move {
      let (bus, scope) = (Arc::clone(&self.inner.root.events), &self.inner.scope);
      let mut acc = TraceAcc::new::<TRACED>(E::NAME, &bus, scope);
      let Some(snap) = preloaded.or_else(|| bus.shard_hashed(const { hash_str_const(E::NAME) }).load_topic_snap(E::NAME)) else {
        return (catch_async_res(E::NAME, inner).await, acc.finish());
      };
      let mut layers: Vec<TracedCascadeLayer<E::Payload, E::Output>> = Vec::with_capacity(snap.entries.len());
      for (idx, h) in snap.entries.iter().enumerate() {
        if h.check_eligible_for(scope, payload.as_ref()).is_err() {
          TRACED.then(|| layers.push((idx, Arc::clone(h), None)));
        } else if let Some(f) = h.handler.downcast::<TypedAsyncCascade<E::Payload, E::Output>>(EventListenerKind::Cascade, false).cloned() {
          layers.push((idx, Arc::clone(h), Some(f)));
        } else {
          let err = mismatch_err::<E>(h, EventListenerKind::Cascade, "cascade output");
          acc.record_mismatch::<TRACED>(h, err.to_string());
          if TRACED {
            snap.entries.iter().enumerate().filter(|&(i, _)| i != idx).for_each(|(_, e)| _ = acc.check_skip::<true, _>(e, payload.as_ref(), Some(SkipReason::PriorError)));
          }
          return (Err(err), acc.finish());
        }
      }
      if !TRACED && layers.is_empty() {
        return (catch_async_res(E::NAME, inner).await, None);
      }
      let (layers_arc, fired) = (Arc::<[TracedCascadeLayer<E::Payload, E::Output>]>::from(layers), snap.entries.iter().any(|h| h.capped).then(|| Arc::new(Mutex::new(Vec::<Arc<HookEntry>>::new()))));
      let (layers_tail, scope_cb, payload_tail) = (Arc::clone(&layers_arc), scope.clone(), Arc::clone(&payload));
      let _cleanup = fired.as_ref().map(|f| {
        let (fired_drop, bus_drop) = (Arc::clone(f), Arc::clone(&bus));
        crate::utils::DropGuard(Some(move || _ = OnceGuard(&bus_drop, std::mem::take(&mut *lock(&fired_drop)))))
      });
      let trace_st = TRACED.then(|| (Arc::new(Mutex::new((Vec::with_capacity(layers_arc.len()), Vec::new(), 0usize, None::<u64>, false, None::<usize>))), acc.observer.clone()));
      let (fired_cb, bus_cb, trace_cb) = (fired, Arc::clone(&bus), trace_st.clone());
      let trace_inner = trace_st.as_ref().map(|(st, _)| Arc::clone(st));
      let wrapped_inner = move || -> BoxFuture<'static, Result<E::Output, CoreError>> {
        let fut = inner();
        match trace_inner {
          None => fut,
          Some(st_inner) => Box::pin(async move {
            match AssertUnwindSafe(fut).catch_unwind().await {
              Ok(res) => res,
              Err(p) => {
                let ptr = (&*p as *const (dyn std::any::Any + Send) as *const ()).addr();
                {
                  let mut s = lock(&st_inner);
                  (s.4, s.5) = (true, Some(ptr));
                }
                std::panic::resume_unwind(p);
              }
            }
          }),
        }
      };
      let fut = run_cascade(
        layers_arc,
        E::NAME,
        move |(idx, e, f_opt), make_next| {
          if let Some((st, _)) = &trace_cb {
            let mut s = lock(st);
            s.2 = s.2.max(*idx + 1);
          }
          let claimed = match (e.capped, &fired_cb) {
            (true, Some(fired_mu)) => e.claim_traced(&bus_cb, &mut lock(fired_mu), &scope_cb, payload.as_ref()),
            _ => e.check_eligible_for(&scope_cb, payload.as_ref()),
          };
          match (claimed, f_opt) {
            (Ok(()), Some(f)) => Some(match &trace_cb {
              None => f(Arc::clone(&payload), make_next()),
              Some((st, obs)) => {
                let (next_called, raw_next, slot_idx) = (Arc::new(AtomicBool::new(false)), make_next(), {
                  let mut s = lock(st);
                  (s.0.push((Arc::clone(e), None)), s.0.len() - 1).1
                });
                let nf = Arc::clone(&next_called);
                let tracked: AsyncNext<E::Output> = Arc::new(move || {
                  let (nf, rn) = (Arc::clone(&nf), Arc::clone(&raw_next));
                  Box::pin(async move { (nf.store(true, Ordering::Release), rn().await).1 })
                });
                let (span, fut, e, st_fut) = (TraceSpan::start(obs, e, E::NAME), f(Arc::clone(&payload), tracked), Arc::clone(e), Arc::clone(st));
                Box::pin(async move {
                  let res = match AssertUnwindSafe(fut).catch_unwind().await {
                    Ok(res) => {
                      lock(&st_fut).5 = None;
                      res
                    }
                    Err(p) => {
                      let ptr = (&*p as *const (dyn std::any::Any + Send) as *const ()).addr();
                      let already = lock(&st_fut).5 == Some(ptr);
                      if already {
                        lock(&st_fut).0[slot_idx].1 = Some(span.finish(false, None));
                        std::panic::resume_unwind(p);
                      }
                      let msg = p.downcast_ref::<&str>().copied().or_else(|| p.downcast_ref::<String>().map(String::as_str)).unwrap_or("non-string panic payload").to_owned();
                      let err_str = CoreError::from_panic(Box::new(msg), E::NAME).to_string();
                      {
                        let mut s = lock(&st_fut);
                        (s.4, s.5, s.0[slot_idx].1) = (true, Some(ptr), Some(span.finish(false, Some(err_str))));
                      }
                      std::panic::resume_unwind(p);
                    }
                  };
                  let (stopped, mut s) = (!next_called.load(Ordering::Acquire) && res.is_ok(), lock(&st_fut));
                  ((stopped && s.3.is_none()).then(|| s.3 = Some(e.id)), s.4 |= res.is_err(), s.0[slot_idx].1 = Some(span.finish(stopped, res.as_ref().err().map(ToString::to_string))), res).3
                })
              }
            }),
            (res, _) => (trace_cb.as_ref().map(|(st, _)| lock(st).1.push((e.to_skipped(E::NAME, res.err().unwrap_or(SkipReason::OutOfScope)), e.clone_fiber_path()))), None).1,
          }
        },
        wrapped_inner,
      );
      let res = AssertUnwindSafe(fut).catch_unwind().await.unwrap_or_else(|p| Err(CoreError::from_panic(p, E::NAME)));
      let rep = trace_st.and_then(|(st, _)| {
        let mut s = lock(&st);
        let reason = if s.4 || res.is_err() { SkipReason::PriorError } else { SkipReason::PropagationStopped };
        let panic_err = res.as_ref().err().map(ToString::to_string);
        std::mem::take(&mut s.0).into_iter().for_each(|(e, tr)| acc.push_called(tr.unwrap_or_else(|| e.to_trace(E::NAME, Duration::ZERO, false, panic_err.clone())), e.clone_fiber_path()));
        std::mem::take(&mut s.1).into_iter().for_each(|(sk, fp)| acc.push_skipped(sk, fp));
        layers_tail[s.2..].iter().for_each(|(_, e, _)| _ = acc.check_skip::<TRACED, _>(e, payload_tail.as_ref(), Some(reason)));
        acc.stopped_by = s.3;
        acc.finish()
      });
      (res, rep)
    })
  }
}
