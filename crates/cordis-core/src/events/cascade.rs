use super::{
  bus::{EventBus, OnceGuard},
  store::{HookEntry, HookSnap, mismatch_err, payload_needs_auth},
  trace::{TraceAcc, TraceOutput, TraceSpan},
  types::*,
};
use crate::{
  context::Context,
  utils::{CoreError, IdPath, catch_async_res, catch_sync, hash_str_const, lock::lock},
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

struct FastCascadeChain<P: 'static, O: 'static, F> {
  snap: Arc<HookSnap>,
  payload: Arc<P>,
  scope: Option<Box<Scope>>,
  name: &'static str,
  inner: Mutex<Option<F>>,
  called: AtomicU64,
  _out: std::marker::PhantomData<fn() -> O>,
}
impl<P: Send + Sync + 'static, O: Send + Sync + 'static, F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static> FastCascadeChain<P, O, F> {
  #[inline]
  fn call_inner(&self) -> BoxFuture<'static, Result<O, CoreError>> {
    invoke_inner_slot(&self.inner, self.name, true)
  }
  #[inline]
  fn step(self: &Arc<Self>, start_idx: usize) -> BoxFuture<'static, Result<O, CoreError>> {
    let bit = 1u64 << start_idx;
    if (self.called.fetch_or(bit, Ordering::Relaxed) & bit) != 0 {
      return cascade_dup_err(self.name);
    }
    let Some(fast) = self.snap.fast.as_ref().and_then(|a| a.downcast_ref::<FastCascade<P, O>>()) else {
      return self.call_inner();
    };
    let slice = fast.as_slice();
    let len = slice.len();
    for cur in start_idx..len {
      if let Some(sc) = self.scope.as_ref()
        && !scope_tag_matches(self.snap.scopes()[cur], &sc.0)
      {
        continue;
      }
      if payload_needs_auth::<P>() && !self.snap.entries[cur].allows_payload(self.payload.as_ref()) {
        continue;
      }
      if !self.snap.entries[cur].is_alive() {
        continue;
      }
      let next_idx = cur + 1;
      let st = Arc::clone(self);
      let next: AsyncNext<O> = if next_idx >= len { Arc::new(move || st.call_inner()) } else { Arc::new(move || st.step(next_idx)) };
      return (slice[cur])(Arc::clone(&self.payload), next);
    }
    self.call_inner()
  }
}

enum CascadeFut<'a, In, O> {
  Init(Option<In>),
  Fast(&'static str, BoxFuture<'static, Result<O, CoreError>>),
  Slow(BoxFuture<'a, Result<O, CoreError>>),
}

#[derive(PartialEq, Eq)]
struct PanicFingerprint {
  addr: usize,
  type_id: TypeId,
  msg: Option<String>,
}
fn panic_fingerprint(p: &Box<dyn std::any::Any + Send>) -> PanicFingerprint {
  let any_ref: &(dyn std::any::Any + Send) = p.as_ref();
  PanicFingerprint {
    addr: (any_ref as *const (dyn std::any::Any + Send) as *const ()).addr(),
    type_id: any_ref.type_id(),
    msg: any_ref.downcast_ref::<&str>().copied().map(str::to_owned).or_else(|| any_ref.downcast_ref::<String>().cloned()),
  }
}

struct CascadeTraceState {
  called: Vec<(Arc<HookEntry>, Option<ListenerTrace>)>,
  skipped: Vec<(SkippedListener, IdPath)>,
  reached: usize,
  stopped_by: Option<u64>,
  had_error: bool,
  unwinding_panic: Option<PanicFingerprint>,
}
struct TrackedNextFut<O> {
  nf: Arc<AtomicBool>,
  raw_next: Option<AsyncNext<O>>,
  fut: Option<BoxFuture<'static, Result<O, CoreError>>>,
  st: Arc<Mutex<CascadeTraceState>>,
  poll_unwinding: bool,
}
impl<O> Future for TrackedNextFut<O> {
  type Output = Result<O, CoreError>;
  fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Self::Output> {
    self.poll_unwinding = true;
    if self.fut.is_none() {
      self.nf.store(true, Ordering::Release);
      if let Some(rn) = self.raw_next.take() {
        self.fut = Some(rn());
      }
    }
    let Some(fut) = self.fut.as_mut() else {
      self.poll_unwinding = false;
      return std::task::Poll::Ready(Err(CoreError::custom("cascade next() polled after completion")));
    };
    let res = fut.as_mut().poll(cx);
    self.poll_unwinding = false;
    res
  }
}
impl<O> Drop for TrackedNextFut<O> {
  fn drop(&mut self) {
    if !(self.poll_unwinding && std::thread::panicking()) {
      lock(&self.st).unwinding_panic = None;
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
  Arc::new(move || invoke_inner_slot(&inner_slot, name, true))
}

impl Context {
  #[cold]
  #[inline(never)]
  fn cascade_async_fallback<'a, E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static>(
    &'a self, payload: Arc<E::Payload>, inner: F,
  ) -> BoxFuture<'a, Result<E::Output, CoreError>> {
    Box::pin(async move {
      let bus = &self.inner.root.events;
      if bus.is_traced() {
        return self.cascade_async_traced::<E, F>(payload, inner).await.0;
      }
      let Some(snap) = bus.shard_hashed(const { hash_str_const(E::NAME) }).load_topic_snap(E::NAME) else {
        return catch_async_res(E::NAME, inner).await;
      };
      self.cascade_async_slow::<false, E, F>(Some(snap), payload, inner).await.0
    })
  }
  #[inline]
  pub fn cascade_async<'a, E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static>(
    &'a self, payload: Arc<E::Payload>, inner: F,
  ) -> impl Future<Output = Result<E::Output, CoreError>> + 'a {
    let mut st: CascadeFut<'a, (Arc<E::Payload>, F), E::Output> = CascadeFut::Init(Some((payload, inner)));
    std::future::poll_fn(move |cx| {
      loop {
        match &mut st {
          CascadeFut::Init(slot) => {
            let Some((payload, inner)) = slot.take() else {
              return std::task::Poll::Ready(Err(CoreError::custom(format!("{} cascade polled after completion", E::NAME))));
            };
            if let Err(err) = self.check_can_emit::<E>() {
              return std::task::Poll::Ready(Err(err));
            }
            let bus = &self.inner.root.events;
            let nh = const { hash_str_const(E::NAME) };
            let shard_idx = const { EventBus::shard_idx(hash_str_const(E::NAME)) };
            let shard = &bus.shards[shard_idx];
            let scope = &self.inner.scope;
            let mut input = Some((payload, inner));
            let next_st = match bus.try_fast_snap::<E, _>(shard, nh, None, |snap| {
              let fast = snap.fast.as_ref().and_then(|a| a.downcast_ref::<FastCascade<E::Payload, E::Output>>()).ok_or(())?;
              let slice = fast.as_slice();
              if slice.len() > 64 {
                return Err(());
              }
              let (payload, inner) = input.take().ok_or(())?;
              let all_unscoped = snap.all_unscoped();
              let snap_ep = snap.dispose_epoch();
              let first_idx = if !payload_needs_auth::<E::Payload>() && (shard.dispose_epoch.load(Ordering::Relaxed) | UNSCOPED_BIT) == snap.dispose_epoch {
                Some(0)
              } else {
                let target_scope: &[u64] = &scope.0;
                (0..slice.len()).find(|&i| EventBus::fast_entry_eligible(snap, &shard.dispose_epoch, all_unscoped, target_scope, snap_ep, i, payload.as_ref()))
              };
              let Some(i0) = first_idx else {
                return Ok(catch_sync(E::NAME, || Ok(inner())));
              };
              let next_idx = i0 + 1;
              if next_idx >= slice.len() {
                Ok(Ok((slice[i0])(payload, terminal_next(E::NAME, inner))))
              } else {
                let p0 = Arc::clone(&payload);
                let chain = Arc::new(FastCascadeChain {
                  snap: Arc::clone(snap),
                  payload,
                  scope: (!all_unscoped).then(|| Box::new(scope.clone())),
                  name: E::NAME,
                  inner: Mutex::new(Some(inner)),
                  called: AtomicU64::new(0),
                  _out: std::marker::PhantomData,
                });
                let next: AsyncNext<E::Output> = Arc::new(move || chain.step(next_idx));
                Ok(Ok((slice[i0])(p0, next)))
              }
            }) {
              Ok(Some(Ok(fut))) => CascadeFut::Fast(E::NAME, fut),
              Ok(Some(Err(e))) => return std::task::Poll::Ready(Err(e)),
              Ok(None) => match input.take() {
                Some((_, inner)) => match catch_sync(E::NAME, || Ok(inner())) {
                  Ok(fut) => CascadeFut::Fast(E::NAME, fut),
                  Err(e) => return std::task::Poll::Ready(Err(e)),
                },
                None => return std::task::Poll::Ready(Err(CoreError::custom(format!("{} cascade polled after completion", E::NAME)))),
              },
              Err(()) => match input.take() {
                Some((payload, inner)) => CascadeFut::Slow(self.cascade_async_fallback::<E, F>(payload, inner)),
                None => return std::task::Poll::Ready(Err(CoreError::custom(format!("{} cascade polled after completion", E::NAME)))),
              },
            };
            st = next_st;
          }
          CascadeFut::Fast(name, fut) => {
            return std::panic::catch_unwind(AssertUnwindSafe(|| fut.as_mut().poll(cx))).unwrap_or_else(|p| std::task::Poll::Ready(Err(CoreError::from_panic(p, name))));
          }
          CascadeFut::Slow(fut) => return fut.as_mut().poll(cx),
        }
      }
    })
  }
  #[cold]
  pub(super) fn cascade_async_slow<'a, const TRACED: bool, E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static>(
    &'a self, preloaded: Option<Arc<HookSnap>>, payload: Arc<E::Payload>, inner: F,
  ) -> TracedCascadeFuture<'a, E::Output> {
    Box::pin(async move {
      let (bus, scope) = (Arc::clone(&self.inner.root.events), &self.inner.scope);
      let mut acc = TraceAcc::new::<TRACED>(E::NAME, &bus, scope);
      let Some(snap) = preloaded.or_else(|| bus.shard_hashed(const { hash_str_const(E::NAME) }).load_topic_snap(E::NAME)) else {
        let res = catch_async_res(E::NAME, inner).await;
        if TRACED && let Err(err) = &res {
          acc.inner_error = Some(err.to_string());
        }
        return (res, acc.finish());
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
      let trace_st = TRACED.then(|| {
        (
          Arc::new(Mutex::new(CascadeTraceState { called: Vec::with_capacity(layers_arc.len()), skipped: Vec::new(), reached: 0, stopped_by: None, had_error: false, unwinding_panic: None })),
          acc.observer.clone(),
        )
      });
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
                let fp = panic_fingerprint(&p);
                {
                  let mut s = lock(&st_inner);
                  s.had_error = true;
                  s.unwinding_panic = Some(fp);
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
            s.reached = s.reached.max(*idx + 1);
          }
          let claimed = match (e.capped, &fired_cb) {
            (true, Some(fired_mu)) => e.claim_traced(&bus_cb, &mut lock(fired_mu), &scope_cb, payload.as_ref()),
            _ => e.check_eligible_for(&scope_cb, payload.as_ref()),
          };
          match (claimed, f_opt) {
            (Ok(()), Some(f)) => Some(match &trace_cb {
              None => catch_sync(E::NAME, || Ok(f(Arc::clone(&payload), make_next()))).unwrap_or_else(|e| Box::pin(ready(Err(e)))),
              Some((st, obs)) => {
                let (next_called, raw_next, slot_idx) = (Arc::new(AtomicBool::new(false)), make_next(), {
                  let mut s = lock(st);
                  s.called.push((Arc::clone(e), None));
                  s.called.len() - 1
                });
                let (nf, st_next) = (Arc::clone(&next_called), Arc::clone(st));
                let tracked: AsyncNext<E::Output> =
                  Arc::new(move || Box::pin(TrackedNextFut { nf: Arc::clone(&nf), raw_next: Some(Arc::clone(&raw_next)), fut: None, st: Arc::clone(&st_next), poll_unwinding: false }));
                let span = TraceSpan::start(obs, e, E::NAME);
                let mut fut = match std::panic::catch_unwind(AssertUnwindSafe(|| f(Arc::clone(&payload), tracked))) {
                  Ok(fut) => {
                    lock(st).unwinding_panic = None;
                    fut
                  }
                  Err(p) => {
                    let err = CoreError::from_panic(p, E::NAME);
                    let mut s = lock(st);
                    s.had_error = true;
                    s.unwinding_panic = None;
                    s.called[slot_idx].1 = Some(span.finish(false, Some(err.to_string())));
                    return Some(Box::pin(ready(Err(err))));
                  }
                };
                let (e, st_fut) = (Arc::clone(e), Arc::clone(st));
                Box::pin(async move {
                  let poll_res = std::future::poll_fn(|cx| match std::panic::catch_unwind(AssertUnwindSafe(|| fut.as_mut().poll(cx))) {
                    Ok(std::task::Poll::Pending) => {
                      lock(&st_fut).unwinding_panic = None;
                      std::task::Poll::Pending
                    }
                    Ok(std::task::Poll::Ready(res)) => {
                      lock(&st_fut).unwinding_panic = None;
                      std::task::Poll::Ready(Ok(res))
                    }
                    Err(p) => std::task::Poll::Ready(Err(p)),
                  })
                  .await;
                  let res = match poll_res {
                    Ok(res) => res,
                    Err(p) => {
                      let fp = panic_fingerprint(&p);
                      let already = lock(&st_fut).unwinding_panic.as_ref() == Some(&fp);
                      if already {
                        lock(&st_fut).called[slot_idx].1 = Some(span.finish(false, None));
                        std::panic::resume_unwind(p);
                      }
                      let msg = fp.msg.clone().unwrap_or_else(|| "non-string panic payload".to_owned());
                      let err_str = CoreError::from_panic(Box::new(msg), E::NAME).to_string();
                      {
                        let mut s = lock(&st_fut);
                        s.had_error = true;
                        s.unwinding_panic = Some(fp);
                        s.called[slot_idx].1 = Some(span.finish(false, Some(err_str)));
                      }
                      std::panic::resume_unwind(p);
                    }
                  };
                  let (stopped, mut s) = (!next_called.load(Ordering::Acquire) && res.is_ok(), lock(&st_fut));
                  if stopped && s.stopped_by.is_none() {
                    s.stopped_by = Some(e.id);
                  }
                  s.had_error |= res.is_err();
                  s.called[slot_idx].1 = Some(span.finish(stopped, res.as_ref().err().map(ToString::to_string)));
                  res
                })
              }
            }),
            (res, _) => (trace_cb.as_ref().map(|(st, _)| lock(st).skipped.push((e.to_skipped(E::NAME, res.err().unwrap_or(SkipReason::OutOfScope)), e.clone_fiber_path()))), None).1,
          }
        },
        wrapped_inner,
      );
      let res = AssertUnwindSafe(fut).catch_unwind().await.unwrap_or_else(|p| Err(CoreError::from_panic(p, E::NAME)));
      let rep = trace_st.and_then(|(st, _)| {
        let mut s = lock(&st);
        let reason = if s.had_error || res.is_err() { SkipReason::PriorError } else { SkipReason::PropagationStopped };
        let panic_err = res.as_ref().err().map(ToString::to_string);
        let mut any_called_err = false;
        std::mem::take(&mut s.called).into_iter().for_each(|(e, tr)| {
          let tr = tr.unwrap_or_else(|| e.to_trace(E::NAME, Duration::ZERO, false, panic_err.clone()));
          any_called_err |= tr.error.is_some();
          acc.push_called(tr, e.clone_fiber_path());
        });
        std::mem::take(&mut s.skipped).into_iter().for_each(|(sk, fp)| acc.push_skipped(sk, fp));
        layers_tail[s.reached..].iter().for_each(|(_, e, _)| _ = acc.check_skip::<TRACED, _>(e, payload_tail.as_ref(), Some(reason)));
        acc.stopped_by = s.stopped_by;
        if !any_called_err && let Err(err) = &res {
          acc.inner_error = Some(err.to_string());
        }
        acc.finish()
      });
      (res, rep)
    })
  }
}
