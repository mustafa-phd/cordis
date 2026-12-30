use super::{
  bus::{EventBus, OnceGuard},
  store::{HookEntry, HookSnap, mismatch_err},
  trace::{TraceAcc, TraceOutput},
  types::*,
};
use crate::{
  context::Context,
  utils::{CoreError, catch_async_res, catch_future_panic, catch_sync, hash_str_const, lock::lock},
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
      Ok(b) => (b.fetch_or(1u64 << (idx - 1), Ordering::AcqRel) & (1u64 << (idx - 1))) != 0,
      Err(a) => a[idx - 1].swap(true, Ordering::AcqRel),
    };
  dup.then(|| Box::pin(ready(Err(CoreError::custom(format!("{name} next() called multiple times"))))) as BoxFuture<'static, _>)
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

struct CascadeState<L, O, R, F>(pub(super) Arc<[L]>, pub(super) &'static str, pub(super) R, pub(super) Mutex<Option<F>>, pub(super) CascadeCalled, pub(super) std::marker::PhantomData<fn() -> O>);
fn cascade_step<
  L: Send + Sync + 'static,
  O: Send + 'static,
  R: Fn(&L, &dyn Fn() -> AsyncNext<O>) -> Option<BoxFuture<'static, Result<O, CoreError>>> + Send + Sync + 'static,
  F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static,
>(
  state: Arc<CascadeState<L, O, R, F>>, idx: usize,
) -> BoxFuture<'static, Result<O, CoreError>> {
  if let Some(err) = cascade_mark_dup(&state.4, idx, state.1) {
    return err;
  }
  for (off, layer) in state.0[idx..].iter().enumerate() {
    let next_idx = idx + off + 1;
    let make_next = || -> AsyncNext<O> {
      let st = Arc::clone(&state);
      Arc::new(move || cascade_step(Arc::clone(&st), next_idx))
    };
    if let Some(fut) = (state.2)(layer, &make_next) {
      return fut;
    }
  }
  let name = state.1;
  let inner_fn = Arc::try_unwrap(state).map_or_else(|s| lock(&s.3).take(), |o| crate::utils::lock::into_inner(o.3));
  cascade_invoke_inner(name, inner_fn)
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
  cascade_step(Arc::new(CascadeState(layers, name, run, Mutex::new(Some(inner)), called, std::marker::PhantomData)), 0)
}

struct FastCascadeState<P, O, F> {
  pub(super) snap: Arc<HookSnap>,
  pub(super) fast: FastCascade<P, O>,
  pub(super) payload: Arc<P>,
  pub(super) scope: Option<Scope>,
  pub(super) name: &'static str,
  pub(super) inner: Mutex<Option<F>>,
  pub(super) called: CascadeCalled,
}
fn fast_cascade_step_inner<P: Send + Sync + 'static, O: Send + 'static, F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static>(
  state: &Arc<FastCascadeState<P, O, F>>, idx: usize,
) -> Option<BoxFuture<'static, Result<O, CoreError>>> {
  if idx > 0
    && let Some(err) = cascade_mark_dup(&state.called, idx, state.name)
  {
    return Some(err);
  }
  let slice = state.fast.as_slice();
  let entries = &state.snap.entries;
  if idx >= slice.len() {
    return None;
  }
  let target_scope = state.scope.as_ref().map(|sc| sc.0.as_slice());
  let check_err_report = TypeId::of::<P>() == TypeId::of::<FiberErrorReport>();
  let len = slice.len();
  for (off, f) in slice[idx..].iter().enumerate() {
    let cur_idx = idx + off;
    if let Some(sc) = target_scope
      && !scope_tag_matches(state.snap.cold.scopes[cur_idx], sc)
    {
      continue;
    }
    if (check_err_report && !entries[cur_idx].allows_payload(&*state.payload)) || !entries[cur_idx].is_alive() {
      continue;
    }
    let next_idx = cur_idx + 1;
    let st = Arc::clone(state);
    let next: AsyncNext<O> = if next_idx >= len {
      Arc::new(move || match lock(&st.inner).take() {
        Some(f) => catch_sync(st.name, || Ok(f())).unwrap_or_else(|e| Box::pin(ready(Err(e)))),
        None => Box::pin(ready(Err(CoreError::custom(format!("{} next() called multiple times", st.name))))),
      })
    } else {
      Arc::new(move || fast_cascade_step_inner(&st, next_idx).unwrap_or_else(|| cascade_invoke_inner(st.name, lock(&st.inner).take())))
    };
    return Some(f(Arc::clone(&state.payload), next));
  }
  None
}

#[cold]
#[inline(never)]
fn cascade_dup_err<O: Send + 'static>(name: &'static str) -> BoxFuture<'static, Result<O, CoreError>> {
  Box::pin(ready(Err(CoreError::custom(format!("{name} next() called multiple times")))))
}
#[inline]
fn make_terminal_next<O: Send + 'static, F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static>(name: &'static str, inner: F) -> AsyncNext<O> {
  let inner_slot = Mutex::new(Some(inner));
  Arc::new(move || match lock(&inner_slot).take() {
    Some(f) => catch_sync(name, || Ok(f())).unwrap_or_else(|e| Box::pin(ready(Err(e)))),
    None => cascade_dup_err(name),
  })
}

impl Context {
  pub async fn cascade_async<E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static>(
    &self, payload: Arc<E::Payload>, inner: F,
  ) -> Result<E::Output, CoreError> {
    let bus = &self.inner.root.events;
    let nh = const { hash_str_const(E::NAME) };
    let shard_idx = EventBus::shard_idx(nh);
    let shard = &bus.shards[shard_idx];
    let scope = &self.inner.scope;
    let mut args = Some((payload, inner));
    let built = EVENT_TLS.with(|tls| {
      bus.try_fast_snap_tls::<E, _, _>(tls, shard_idx, nh, TRACE_ACTIVE_BIT, None, (), |snap, ()| {
        let fast = snap.fast.as_ref().and_then(|a| a.downcast_ref::<FastCascade<E::Payload, E::Output>>()).ok_or(())?;
        let (payload, inner) = args.take().ok_or(())?;
        match fast {
          FastSlice::One(f) => {
            if !EventBus::fast_entry_eligible(snap, &shard.dispose_epoch, snap.all_unscoped(), scope.0.as_slice(), snap.dispose_epoch(), 0, payload.as_ref()) {
              args = Some((payload, inner));
              return Ok(None);
            }
            Ok(Some(f(payload, make_terminal_next(E::NAME, inner))))
          }
          FastSlice::Two([f0, _]) if TypeId::of::<E::Payload>() != TypeId::of::<FiberErrorReport>() && (shard.dispose_epoch.load(Ordering::Relaxed) | UNSCOPED_BIT) == snap.dispose_epoch => {
            let snap1 = Arc::clone(snap);
            let slot1 = Mutex::new(Some((Arc::clone(&payload), inner)));
            let next1: AsyncNext<E::Output> = Arc::new(move || {
              let Some((p, inn)) = lock(&slot1).take() else { return cascade_dup_err(E::NAME) };
              if snap1.entries[1].is_alive()
                && let Some(FastSlice::Two([_, f1])) = snap1.fast.as_ref().and_then(|a| a.downcast_ref::<FastCascade<E::Payload, E::Output>>())
              {
                return f1(p, make_terminal_next(E::NAME, inn));
              }
              cascade_invoke_inner(E::NAME, Some(inn))
            });
            Ok(Some(f0(payload, next1)))
          }
          FastSlice::Many(slice)
            if slice.len() == 3 && TypeId::of::<E::Payload>() != TypeId::of::<FiberErrorReport>() && (shard.dispose_epoch.load(Ordering::Relaxed) | UNSCOPED_BIT) == snap.dispose_epoch =>
          {
            let snap1 = Arc::clone(snap);
            let slot1 = Mutex::new(Some((Arc::clone(&payload), inner)));
            let next1: AsyncNext<E::Output> = Arc::new(move || {
              let Some((p, inn)) = lock(&slot1).take() else { return cascade_dup_err(E::NAME) };
              let Some(FastSlice::Many(sl)) = snap1.fast.as_ref().and_then(|a| a.downcast_ref::<FastCascade<E::Payload, E::Output>>()) else {
                return cascade_invoke_inner(E::NAME, Some(inn));
              };
              if snap1.entries[1].is_alive() {
                let snap2 = Arc::clone(&snap1);
                let slot2 = Mutex::new(Some((Arc::clone(&p), inn)));
                let next2: AsyncNext<E::Output> = Arc::new(move || {
                  let Some((p2, inn2)) = lock(&slot2).take() else { return cascade_dup_err(E::NAME) };
                  if snap2.entries[2].is_alive()
                    && let Some(FastSlice::Many(sl2)) = snap2.fast.as_ref().and_then(|a| a.downcast_ref::<FastCascade<E::Payload, E::Output>>())
                  {
                    return (sl2[2])(p2, make_terminal_next(E::NAME, inn2));
                  }
                  cascade_invoke_inner(E::NAME, Some(inn2))
                });
                return (sl[1])(p, next2);
              }
              if snap1.entries[2].is_alive() {
                return (sl[2])(p, make_terminal_next(E::NAME, inn));
              }
              cascade_invoke_inner(E::NAME, Some(inn))
            });
            Ok(Some((slice[0])(payload, next1)))
          }
          FastSlice::Two(_) | FastSlice::Many(_) => {
            let slice = fast.as_slice();
            let all_unscoped = snap.all_unscoped();
            let target_scope = scope.0.as_slice();
            let snap_ep = snap.dispose_epoch();
            let mut first_idx = None;
            for i in 0..slice.len() {
              if EventBus::fast_entry_eligible(snap, &shard.dispose_epoch, all_unscoped, target_scope, snap_ep, i, payload.as_ref()) {
                first_idx = Some(i);
                break;
              }
            }
            let Some(i0) = first_idx else {
              args = Some((payload, inner));
              return Ok(None);
            };
            let next_idx = i0 + 1;
            let next: AsyncNext<E::Output> = if next_idx >= slice.len() {
              make_terminal_next(E::NAME, inner)
            } else {
              let state = Arc::new(FastCascadeState {
                snap: Arc::clone(snap),
                fast: fast.clone(),
                payload: Arc::clone(&payload),
                scope: (!all_unscoped).then(|| scope.clone()),
                name: E::NAME,
                inner: Mutex::new(Some(inner)),
                called: new_cascade_called(slice.len()),
              });
              Arc::new(move || fast_cascade_step_inner(&state, next_idx).unwrap_or_else(|| cascade_invoke_inner(state.name, lock(&state.inner).take())))
            };
            Ok(Some((slice[i0])(payload, next)))
          }
        }
      })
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
      let trace_st = TRACED.then(|| (Arc::new(Mutex::new((Vec::with_capacity(layers_arc.len()), Vec::new(), 0usize, None::<u64>, false))), acc.observer.clone()));
      let (fired_cb, bus_cb, trace_cb) = (fired, Arc::clone(&bus), trace_st.clone());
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
                    Ok(res) => res,
                    Err(p) => {
                      let msg = p.downcast_ref::<&str>().copied().or_else(|| p.downcast_ref::<String>().map(String::as_str)).unwrap_or("non-string panic payload").to_owned();
                      let err_str = CoreError::from_panic(Box::new(msg), E::NAME).to_string();
                      {
                        let mut s = lock(&st_fut);
                        (s.4, s.0[slot_idx].1) = (true, Some(span.finish(false, Some(err_str))));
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
        inner,
      );
      let res = catch_future_panic(E::NAME, fut).await;
      let rep = trace_st.and_then(|(st, _)| {
        let mut s = lock(&st);
        let reason = if s.4 || res.is_err() { SkipReason::PriorError } else { SkipReason::PropagationStopped };
        layers_tail[s.2..].iter().for_each(|(_, e, _)| _ = acc.check_skip::<TRACED, _>(e, payload_tail.as_ref(), Some(reason)));
        let panic_err = res.as_ref().err().map(ToString::to_string);
        std::mem::take(&mut s.0).into_iter().for_each(|(e, tr)| acc.push_called(tr.unwrap_or_else(|| e.to_trace(E::NAME, Duration::ZERO, false, panic_err.clone())), e.clone_fiber_path()));
        std::mem::take(&mut s.1).into_iter().for_each(|(sk, fp)| acc.push_skipped(sk, fp));
        acc.stopped_by = s.3;
        acc.finish()
      });
      (res, rep)
    })
  }
}
