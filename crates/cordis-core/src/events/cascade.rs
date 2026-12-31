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

trait CascadeDriver<O: Send + 'static>: Send + Sync + 'static {
  fn name(&self) -> &'static str;
  fn len(&self) -> usize;
  fn called(&self) -> &CascadeCalled;
  fn run_layer(&self, idx: usize, make_next: impl FnOnce() -> AsyncNext<O>) -> Option<BoxFuture<'static, Result<O, CoreError>>>;
  fn invoke_inner(&self, is_terminal_dup: bool) -> BoxFuture<'static, Result<O, CoreError>>;
}

#[inline]
fn drive_cascade_step<O: Send + 'static, D: CascadeDriver<O>>(driver: &Arc<D>, idx: usize) -> BoxFuture<'static, Result<O, CoreError>> {
  let len = driver.len();
  if idx >= len {
    return driver.invoke_inner(idx > 0);
  }
  if let Some(err) = cascade_mark_dup(driver.called(), idx, driver.name()) {
    return err;
  }
  for cur in idx..len {
    let next_idx = cur + 1;
    if let Some(fut) = driver.run_layer(cur, || {
      let d = Arc::clone(driver);
      Arc::new(move || drive_cascade_step(&d, next_idx))
    }) {
      return fut;
    }
  }
  driver.invoke_inner(false)
}

struct CascadeState<L, O, R, F> {
  layers: Arc<[L]>,
  name: &'static str,
  run: R,
  inner: Mutex<Option<F>>,
  called: CascadeCalled,
  _marker: std::marker::PhantomData<fn() -> O>,
}
impl<
  L: Send + Sync + 'static,
  O: Send + 'static,
  R: Fn(&L, &dyn Fn() -> AsyncNext<O>) -> Option<BoxFuture<'static, Result<O, CoreError>>> + Send + Sync + 'static,
  F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static,
> CascadeDriver<O> for CascadeState<L, O, R, F>
{
  fn name(&self) -> &'static str {
    self.name
  }
  fn len(&self) -> usize {
    self.layers.len()
  }
  fn called(&self) -> &CascadeCalled {
    &self.called
  }
  fn run_layer(&self, idx: usize, make_next: impl FnOnce() -> AsyncNext<O>) -> Option<BoxFuture<'static, Result<O, CoreError>>> {
    let cell = std::cell::Cell::new(Some(make_next));
    let call_next = || cell.take().expect("cascade make_next called once")();
    (self.run)(&self.layers[idx], &call_next)
  }
  fn invoke_inner(&self, is_terminal_dup: bool) -> BoxFuture<'static, Result<O, CoreError>> {
    match lock(&self.inner).take() {
      Some(f) => catch_sync(self.name, || Ok(f())).unwrap_or_else(|e| Box::pin(ready(Err(e)))),
      None if is_terminal_dup => cascade_dup_err(self.name),
      None => cascade_invoke_inner::<O, F>(self.name, None),
    }
  }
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

struct FastCascadeRun<P, O, F> {
  fast: FastCascade<P, O>,
  snap: Arc<HookSnap>,
  payload: Arc<P>,
  scope: Option<Box<Scope>>,
  name: &'static str,
  inner: Mutex<Option<F>>,
  called: CascadeCalled,
}
impl<P: Send + Sync + 'static, O: Send + Sync + 'static, F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static> CascadeDriver<O> for FastCascadeRun<P, O, F> {
  #[inline]
  fn name(&self) -> &'static str {
    self.name
  }
  #[inline]
  fn len(&self) -> usize {
    self.fast.as_slice().len()
  }
  #[inline]
  fn called(&self) -> &CascadeCalled {
    &self.called
  }
  #[inline]
  fn run_layer(&self, idx: usize, make_next: impl FnOnce() -> AsyncNext<O>) -> Option<BoxFuture<'static, Result<O, CoreError>>> {
    if let Some(sc) = self.scope.as_ref()
      && !scope_tag_matches(self.snap.cold.scopes[idx], sc.0.as_slice())
    {
      return None;
    }
    let entry = &self.snap.entries[idx];
    if (TypeId::of::<P>() == TypeId::of::<FiberErrorReport>() && !entry.allows_payload(&*self.payload)) || !entry.is_alive() {
      return None;
    }
    Some((self.fast.as_slice()[idx])(Arc::clone(&self.payload), make_next()))
  }
  #[inline]
  fn invoke_inner(&self, is_terminal_dup: bool) -> BoxFuture<'static, Result<O, CoreError>> {
    match lock(&self.inner).take() {
      Some(f) => catch_sync(self.name, || Ok(f())).unwrap_or_else(|e| Box::pin(ready(Err(e)))),
      None if is_terminal_dup => cascade_dup_err(self.name),
      None => cascade_invoke_inner::<O, F>(self.name, None),
    }
  }
}

#[cold]
#[inline(never)]
fn cascade_dup_err<O: Send + 'static>(name: &'static str) -> BoxFuture<'static, Result<O, CoreError>> {
  Box::pin(ready(Err(CoreError::custom(format!("{name} next() called multiple times")))))
}
#[inline]
fn terminal_next<O: Send + 'static, F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static>(name: &'static str, inner: F) -> AsyncNext<O> {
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
    let shard = bus.shard_hashed(nh);
    let scope = &self.inner.scope;
    let mut args = Some((payload, inner));
    let built = bus.try_fast_snap::<E, _>(shard, nh, None, |snap| {
      let fast = snap.fast.as_ref().and_then(|a| a.downcast_ref::<FastCascade<E::Payload, E::Output>>()).ok_or(())?;
      let (payload, inner) = args.take().ok_or(())?;
      match fast {
        FastSlice::One(f) => {
          if !EventBus::fast_entry_eligible(snap, &shard.dispose_epoch, snap.all_unscoped(), scope.0.as_slice(), snap.dispose_epoch(), 0, payload.as_ref()) {
            args = Some((payload, inner));
            return Ok(None);
          }
          Ok(Some(f(payload, terminal_next(E::NAME, inner))))
        }
        FastSlice::Two([f0, f1]) if TypeId::of::<E::Payload>() != TypeId::of::<FiberErrorReport>() && (shard.dispose_epoch.load(Ordering::Relaxed) | UNSCOPED_BIT) == snap.dispose_epoch => {
          let slot1 = Mutex::new(Some((Arc::clone(&payload), inner, Arc::clone(f1), Arc::clone(&snap.entries[1]))));
          let next1: AsyncNext<E::Output> = Arc::new(move || {
            let Some((p, inn, f1, e1)) = lock(&slot1).take() else { return cascade_dup_err(E::NAME) };
            if e1.is_alive() { f1(p, terminal_next(E::NAME, inn)) } else { cascade_invoke_inner(E::NAME, Some(inn)) }
          });
          Ok(Some(f0(payload, next1)))
        }
        FastSlice::Two(_) | FastSlice::Many(_) => {
          let slice = fast.as_slice();
          let all_unscoped = snap.all_unscoped();
          let first_idx = if TypeId::of::<E::Payload>() != TypeId::of::<FiberErrorReport>() && (shard.dispose_epoch.load(Ordering::Relaxed) | UNSCOPED_BIT) == snap.dispose_epoch {
            Some(0)
          } else {
            let target_scope = scope.0.as_slice();
            let snap_ep = snap.dispose_epoch();
            (0..slice.len()).find(|&i| EventBus::fast_entry_eligible(snap, &shard.dispose_epoch, all_unscoped, target_scope, snap_ep, i, payload.as_ref()))
          };
          let Some(i0) = first_idx else {
            args = Some((payload, inner));
            return Ok(None);
          };
          let next_idx = i0 + 1;
          let next: AsyncNext<E::Output> = if next_idx >= slice.len() {
            terminal_next(E::NAME, inner)
          } else {
            let run = Arc::new(FastCascadeRun {
              fast: fast.clone(),
              snap: Arc::clone(snap),
              payload: Arc::clone(&payload),
              scope: (!all_unscoped).then(|| Box::new(scope.clone())),
              name: E::NAME,
              inner: Mutex::new(Some(inner)),
              called: new_cascade_called(slice.len()),
            });
            Arc::new(move || drive_cascade_step(&run, next_idx))
          };
          Ok(Some((slice[i0])(payload, next)))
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
