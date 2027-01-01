use super::{
  async_dispatch::finish_agg,
  bus::{EventBus, FastEntryGate, FastSnapOutcome, OnceGuard},
  store::*,
  trace::{TraceAcc, TraceOutput},
  types::*,
  wildcard::*,
};
use crate::{
  context::Context,
  utils::{AggregateError, CoreError, IdPath, catch_sync, hash_str_const},
};
use std::{
  any::{Any, TypeId},
  fmt,
  panic::AssertUnwindSafe,
  sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
  },
};

#[derive(Clone, Copy)]
pub(super) struct FastDispatchCtx<'a> {
  pub(super) name: &'a str,
  pub(super) snap: &'a HookSnap,
  pub(super) dispose_epoch: &'a AtomicU64,
  pub(super) scope: &'a Scope,
}

struct Progress<'a> {
  out: &'a mut usize,
  next: usize,
}
impl Drop for Progress<'_> {
  #[inline(always)]
  fn drop(&mut self) {
    *self.out = self.next;
  }
}

#[inline(always)]
fn run_panic_resuming_loop<const STOPPABLE: bool, S>(
  name: &str, len: usize, next_i: &mut usize, state: &mut S, errs: &mut Option<Box<ErrList>>, stopped: impl Fn(&S) -> bool, mut step: impl FnMut(usize, &mut S, &mut Option<Box<ErrList>>) -> bool,
) {
  while *next_i < len && (!STOPPABLE || !stopped(state)) {
    let start = *next_i;
    let res = std::panic::catch_unwind(AssertUnwindSafe(|| {
      let mut progress = Progress { out: next_i, next: start };
      for idx in start..len {
        progress.next = idx.wrapping_add(1);
        if step(idx, state, errs) {
          return;
        }
      }
    }));
    if let Err(p) = res {
      EventBus::push_err(errs, CoreError::from_panic(p, name));
    }
  }
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn run_unscoped_step_core<F, E: fmt::Display>(
  idx: usize, f: &F, ep: u64, entries: &[Arc<HookEntry>], disp_ep: &AtomicU64, skipped: &mut usize, errs: &mut Option<Box<ErrList>>, call: &mut impl FnMut(&F) -> Option<E>,
) {
  if disp_ep.load(Ordering::Relaxed) != ep && !EventBus::check_entry_alive_cold(entries, idx) {
    *skipped = skipped.wrapping_add(1);
  } else if let Some(err) = call(f) {
    EventBus::push_err(errs, err);
  }
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn run_unscoped_sync_resume<F, E: fmt::Display>(
  name: &'static str, snap_ep: u64, entries: &[Arc<HookEntry>], disp_ep: &AtomicU64, fns: &[F], mut call: impl FnMut(&F) -> Option<E>, mut next_i: usize, mut skipped: usize,
  mut errs: Option<Box<ErrList>>, first_panic: Box<dyn Any + Send>,
) -> Result<usize, Box<AggregateError>> {
  EventBus::push_err(&mut errs, CoreError::from_panic(first_panic, name));
  run_panic_resuming_loop::<false, _>(
    name,
    fns.len(),
    &mut next_i,
    &mut skipped,
    &mut errs,
    |_| false,
    |idx, skipped, errs| {
      run_unscoped_step_core(idx, &fns[idx], snap_ep, entries, disp_ep, skipped, errs, &mut call);
      false
    },
  );
  errs.map_or(Ok(fns.len().wrapping_sub(skipped)), |e| Err(Box::new(EventBus::make_agg_err(name, *e))))
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn run_unscoped_step<F, E: fmt::Display>(
  idx: usize, f: &F, ep: u64, entries: &[Arc<HookEntry>], disp_ep: &AtomicU64, progress: &mut Progress<'_>, skipped: &mut usize, errs: &mut Option<Box<ErrList>>,
  call: &mut impl FnMut(&F) -> Option<E>,
) {
  progress.next = idx.wrapping_add(1);
  run_unscoped_step_core(idx, f, ep, entries, disp_ep, skipped, errs, call);
}

#[inline(always)]
fn run_unscoped_sync_loop<const CHUNK8: bool, F, E: fmt::Display>(
  name: &'static str, snap_disp_ep: u64, entries: &[Arc<HookEntry>], disp_ep: &AtomicU64, fns: &[F], mut call: impl FnMut(&F) -> Option<E>,
) -> Result<usize, Box<AggregateError>> {
  let (snap_ep, mut next_i, mut skipped, mut errs): (u64, usize, usize, Option<Box<ErrList>>) = (snap_disp_ep & DISPOSE_EPOCH_MASK, 0, 0, None);
  let res = std::panic::catch_unwind(AssertUnwindSafe(|| {
    let ep = snap_ep;
    let mut progress = Progress { out: &mut next_i, next: 0 };
    if let Some((first, rest)) = fns.split_first() {
      progress.next = 1;
      if let Some(err) = call(first) {
        EventBus::push_err(&mut errs, err);
      }
      if CHUNK8 {
        let mut idx = 1usize;
        let (chunks, rem) = rest.as_chunks::<8>();
        for chunk in chunks {
          for (off, f) in chunk.iter().enumerate() {
            run_unscoped_step(idx.wrapping_add(off), f, ep, entries, disp_ep, &mut progress, &mut skipped, &mut errs, &mut call);
          }
          idx = idx.wrapping_add(8);
        }
        for f in rem {
          run_unscoped_step(idx, f, ep, entries, disp_ep, &mut progress, &mut skipped, &mut errs, &mut call);
          idx = idx.wrapping_add(1);
        }
      } else {
        for (off, f) in rest.iter().enumerate() {
          run_unscoped_step(off.wrapping_add(1), f, ep, entries, disp_ep, &mut progress, &mut skipped, &mut errs, &mut call);
        }
      }
    }
  }));
  if let Err(p) = res {
    return run_unscoped_sync_resume(name, snap_ep, entries, disp_ep, fns, call, next_i, skipped, errs, p);
  }
  errs.map_or(Ok(fns.len().wrapping_sub(skipped)), |e| Err(Box::new(EventBus::make_agg_err(name, *e))))
}

#[inline(always)]
fn run_packed_sync_loop<E: EventKey<Mode = SyncMode>>(
  entries: &[Arc<HookEntry>], scopes: &[ScopeTag], all_unscoped: bool, len: usize, scope: &Scope, payload: &E::Payload, mut invoke: impl FnMut(usize, &WildcardEvent<'_>, &mut Option<Box<ErrList>>),
) -> Result<usize, Box<AggregateError>> {
  let is_err_rep = TypeId::of::<E::Payload>() == TypeId::of::<FiberErrorReport>();
  let target_scope: &[u64] = &scope.0;
  let ev = WildcardEvent { name: E::NAME, payload };
  let (mut next_i, mut skipped, mut errs): (usize, usize, Option<Box<ErrList>>) = (0, 0, None);
  run_panic_resuming_loop::<false, _>(
    E::NAME,
    len,
    &mut next_i,
    &mut skipped,
    &mut errs,
    |_| false,
    |idx, skipped, errs| {
      let h = &entries[idx];
      if (!all_unscoped && !scope_tag_matches(scopes[idx], target_scope)) || (is_err_rep && !h.allows_payload(payload)) || !h.is_alive() {
        *skipped = skipped.wrapping_add(1);
      } else {
        invoke(idx, &ev, errs);
      }
      false
    },
  );
  errs.map_or(Ok(len.wrapping_sub(skipped)), |e| Err(Box::new(EventBus::make_agg_err(E::NAME, *e))))
}

enum MonoFns<F, O> {
  Zst(Arc<SyncListener<F, O>>, usize),
  Heap(Box<[Arc<SyncListener<F, O>>]>),
}
struct MonoSyncBatch<P, O, F> {
  fns: MonoFns<F, O>,
  _p: std::marker::PhantomData<fn(&P)>,
}
impl<P: 'static, O: 'static, F: Fn(&P) -> Result<O, CoreError> + Send + Sync + 'static> SyncBatch<P> for MonoSyncBatch<P, O, F> {
  fn run_unscoped(&self, name: &'static str, snap_disp_ep: u64, entries: &[Arc<HookEntry>], disp_ep: &AtomicU64, payload: &P) -> Result<usize, Box<AggregateError>> {
    match &self.fns {
      MonoFns::Zst(f, len) => run_unscoped_sync_loop::<true, _, _>(name, snap_disp_ep, entries, disp_ep, &entries[..(*len).min(entries.len())], |_| (f.0)(payload).err()),
      MonoFns::Heap(fns) => run_unscoped_sync_loop::<true, _, _>(name, snap_disp_ep, entries, disp_ep, fns, |f| (f.0)(payload).err()),
    }
  }
  fn run_auto(&self, ctx: FastDispatchCtx<'_>, payload: &P) -> Result<usize, Box<AggregateError>> {
    match &self.fns {
      MonoFns::Zst(f, len) => EventBus::run_fast_auto_indexed::<false, P, _>(ctx, *len, &mut (), |h, _| h.allows_payload(payload), |_, _| Context::err_to_msg((f.0)(payload)), |_| false),
      MonoFns::Heap(fns) => EventBus::run_fast_auto::<false, P, _, _>(ctx, fns, &mut (), |h, _| h.allows_payload(payload), |f, _| Context::err_to_msg((f.0)(payload)), |_| false),
    }
  }
}

pub(super) fn pack_fast_sync<P: Send + Sync + 'static, O: 'static, F: Fn(&P) -> Result<O, CoreError> + Send + Sync + 'static>(entries: &[Arc<HookEntry>]) -> Option<AnyBox> {
  let get = |h: &Arc<HookEntry>| if let HookHandler::Typed { typed, .. } = &h.handler { typed.downcast_ref::<TypedSyncEmit<P>>().cloned() } else { None };
  match entries {
    [h] => get(h).map(|f| Box::new(FastSync::One(f)) as AnyBox),
    [h0, h1] => get(h0).zip(get(h1)).map(|(f0, f1)| Box::new(FastSync::Two([f0, f1])) as AnyBox),
    _ => {
      let is_zst = const { size_of::<F>() == 0 };
      let mut first_mono: Option<Arc<SyncListener<F, O>>> = None;
      let mut mono = if is_zst { Vec::new() } else { Vec::with_capacity(entries.len()) };
      let mut all_mono = true;
      for h in entries {
        let f = get(h)?;
        match f.into_any_arc().downcast::<SyncListener<F, O>>() {
          Ok(m) if is_zst => {
            if first_mono.is_none() {
              first_mono = Some(m);
            }
          }
          Ok(m) => mono.push(m),
          Err(_) => {
            all_mono = false;
            break;
          }
        }
      }
      if all_mono {
        let fns = if is_zst { first_mono.map(|m| MonoFns::Zst(m, entries.len())) } else { Some(MonoFns::Heap(mono.into_boxed_slice())) };
        if let Some(fns) = fns {
          let batch: Arc<dyn SyncBatch<P>> = Arc::new(MonoSyncBatch::<P, O, F> { fns, _p: std::marker::PhantomData });
          return Some(Box::new(FastSync::Mono(batch)) as AnyBox);
        }
      }
      entries.iter().map(get).collect::<Option<Arc<[_]>>>().map(|b| Box::new(FastSync::Many(b)) as AnyBox)
    }
  }
}

trait SyncDispatch<E: EventKey> {
  const KIND: EventListenerKind;
  type Arg<'a>
  where
    E::Payload: 'a;
  fn run_fast(shard: &EventShard, snap: &HookSnap, scope: &Scope, arg: &mut Self::Arg<'_>) -> Option<Result<usize, Box<AggregateError>>>;
  fn run_merged_fast(_bus: &EventBus, _wc: &WildSnapCache, _scope: &Scope, _arg: &mut Self::Arg<'_>) -> Option<Result<usize, Box<AggregateError>>> {
    None
  }
  fn run_wild_fast(_bus: &EventBus, _cached: &WildCachedEntry, _scope: &Scope, _arg: &mut Self::Arg<'_>) -> Option<Result<usize, Box<AggregateError>>> {
    None
  }
  fn run_entries(bus: &EventBus, entries: &[Arc<HookEntry>], scope: &Scope, arg: &mut Self::Arg<'_>) -> Result<usize, Box<AggregateError>>;
  fn run_traced(bus: &EventBus, scope: &Scope, emitter: &IdPath, arg: &mut Self::Arg<'_>) -> Result<usize, Box<AggregateError>>;
}

struct SyncModeDispatch;
impl SyncModeDispatch {
  #[cold]
  #[inline(never)]
  fn fast_one_err(name: &'static str, err: Result<ErrMsg, Box<dyn Any + Send>>) -> Box<AggregateError> {
    Box::new(EventBus::make_agg_err(name, vec![err.map_or_else(|p| CoreError::from_panic(p, name).to_string(), |e| e.into_string())]))
  }
  #[inline(always)]
  fn run_fast_one(name: &'static str, f: impl FnOnce() -> Option<ErrMsg>) -> Result<(), Box<AggregateError>> {
    match std::panic::catch_unwind(AssertUnwindSafe(f)) {
      Ok(None) => Ok(()),
      Ok(Some(err)) => Err(Self::fast_one_err(name, Ok(err))),
      Err(e) => Err(Self::fast_one_err(name, Err(e))),
    }
  }
}
impl<E: EventKey<Mode = SyncMode>> SyncDispatch<E> for SyncModeDispatch {
  const KIND: EventListenerKind = EventListenerKind::Sync;
  type Arg<'a> = &'a E::Payload;
  #[inline(always)]
  fn run_fast(shard: &EventShard, snap: &HookSnap, scope: &Scope, arg: &mut &E::Payload) -> Option<Result<usize, Box<AggregateError>>> {
    let (fast, payload) = (snap.fast.as_ref()?.downcast_ref::<FastSync<E::Payload>>()?, *arg);
    if (shard.dispose_epoch.load(Ordering::Relaxed) | UNSCOPED_BIT) == snap.dispose_epoch {
      match fast {
        FastSync::One(f) => {
          if TypeId::of::<E::Payload>() == TypeId::of::<FiberErrorReport>() && !snap.entries[0].allows_payload(payload) {
            return Some(Ok(0));
          }
          return Some(Self::run_fast_one(E::NAME, || f.call(payload)).map(|()| 1));
        }
        FastSync::Two(pair) if TypeId::of::<E::Payload>() != TypeId::of::<FiberErrorReport>() => {
          return Some(EventBus::run_fast_two::<false, _, _>(E::NAME, snap.dispose_epoch, &snap.entries, &shard.dispose_epoch, pair, &mut (), |f, _| f.call(payload), |_| false));
        }
        FastSync::Many(slice) if TypeId::of::<E::Payload>() != TypeId::of::<FiberErrorReport>() => {
          return Some(EventBus::run_fast_sync_unscoped(E::NAME, snap.dispose_epoch, &snap.entries, &shard.dispose_epoch, slice, payload));
        }
        FastSync::Mono(batch) if TypeId::of::<E::Payload>() != TypeId::of::<FiberErrorReport>() => {
          return Some(batch.run_unscoped(E::NAME, snap.dispose_epoch, &snap.entries, &shard.dispose_epoch, payload));
        }
        _ => {}
      }
    }
    let ctx = FastDispatchCtx { name: E::NAME, snap, dispose_epoch: &shard.dispose_epoch, scope };
    let slice = match fast {
      FastSync::One(f) => std::slice::from_ref(f),
      FastSync::Two(pair) => pair.as_slice(),
      FastSync::Many(slice) => slice,
      FastSync::Mono(batch) => return Some(batch.run_auto(ctx, payload)),
    };
    Some(EventBus::run_fast_auto::<false, E::Payload, _, _>(ctx, slice, &mut (), |h, _| h.allows_payload(payload), |f, _| f.call(payload), |_| false))
  }
  #[inline]
  fn run_merged_fast(_bus: &EventBus, wc: &WildSnapCache, scope: &Scope, arg: &mut &E::Payload) -> Option<Result<usize, Box<AggregateError>>> {
    let fast = wc.sync_fast_for::<E::Payload>()?;
    let entries = wc.sync_entries().map(AsRef::as_ref)?;
    Some(EventBus::run_packed_merged_sync::<E>(entries, fast, scope, *arg))
  }
  #[inline]
  fn run_wild_fast(_bus: &EventBus, cached: &WildCachedEntry, scope: &Scope, arg: &mut &E::Payload) -> Option<Result<usize, Box<AggregateError>>> {
    let fast = cached.sync_fast.as_ref()?;
    Some(EventBus::run_packed_wild_sync::<E>(&cached.entries, fast, scope, *arg))
  }
  #[cold]
  #[inline(never)]
  fn run_entries(bus: &EventBus, entries: &[Arc<HookEntry>], scope: &Scope, arg: &mut &E::Payload) -> Result<usize, Box<AggregateError>> {
    let mut n = 0usize;
    bus
      .run_sync_entries::<false, E, _>(Some(entries), EventListenerKind::Sync, scope, arg, |p| *p, |_| true, |h, w, p, _| (n += 1, EventBus::dispatch_sync::<E>(h, w, *p)).1)
      .0
      .map(|_| n)
      .map_err(Box::new)
  }
  #[cold]
  #[inline(never)]
  fn run_traced(bus: &EventBus, scope: &Scope, emitter: &IdPath, arg: &mut &E::Payload) -> Result<usize, Box<AggregateError>> {
    bus.finish_traced_sync(scope, emitter, bus.run_traced_sync_with::<E, _>(EventListenerKind::Sync, scope, arg, |p| *p, |h, w, p, _| EventBus::dispatch_sync::<E>(h, w, *p)), |r| r.called.len())
  }
}

pub(super) struct MutSyncModeDispatch;
impl<E: EventKey<Mode = MutSyncMode>> SyncDispatch<E> for MutSyncModeDispatch {
  const KIND: EventListenerKind = EventListenerKind::MutSync;
  type Arg<'a> = &'a mut E::Payload;
  #[inline(always)]
  fn run_fast(shard: &EventShard, snap: &HookSnap, scope: &Scope, arg: &mut &mut E::Payload) -> Option<Result<usize, Box<AggregateError>>> {
    let fast = snap.fast.as_ref()?.downcast_ref::<FastMutSync<E::Payload>>()?;
    let mut state = (&mut **arg, EventControl::default());
    if FastEntryGate::is_unscoped_fast_for::<E::Payload>(&shard.dispose_epoch, snap) {
      match fast {
        FastSlice::One(f) => return Some(SyncModeDispatch::run_fast_one(E::NAME, || f(state.0, &mut state.1)).map(|()| usize::from(state.1.is_propagation_stopped()))),
        FastSlice::Two(pair) => {
          let res = EventBus::run_fast_two::<true, _, _>(E::NAME, snap.dispose_epoch, &snap.entries, &shard.dispose_epoch, pair, &mut state, |f, s| f(s.0, &mut s.1), |s| s.1.is_propagation_stopped());
          return Some(res.map(|_| usize::from(state.1.is_propagation_stopped())));
        }
        FastSlice::Many(_) => {}
      }
    }
    let ctx = FastDispatchCtx { name: E::NAME, snap, dispose_epoch: &shard.dispose_epoch, scope };
    let res = EventBus::run_fast_auto::<true, E::Payload, _, _>(ctx, fast.as_slice(), &mut state, |h, s| h.allows_payload(&*s.0), |f, s| f(s.0, &mut s.1), |s| s.1.is_propagation_stopped());
    Some(res.map(|_| usize::from(state.1.is_propagation_stopped())))
  }
  #[cold]
  #[inline(never)]
  fn run_entries(bus: &EventBus, entries: &[Arc<HookEntry>], scope: &Scope, arg: &mut &mut E::Payload) -> Result<usize, Box<AggregateError>> {
    bus
      .run_sync_entries::<false, E, _>(Some(entries), EventListenerKind::MutSync, scope, arg, |p| &**p, |_| true, |h, w, p, c| EventBus::dispatch_mut_sync::<E>(h, w, p, c))
      .0
      .map(|c| usize::from(c.is_propagation_stopped()))
      .map_err(Box::new)
  }
  #[cold]
  #[inline(never)]
  fn run_traced(bus: &EventBus, scope: &Scope, emitter: &IdPath, arg: &mut &mut E::Payload) -> Result<usize, Box<AggregateError>> {
    bus.finish_traced_sync(scope, emitter, bus.run_traced_sync_with::<E, _>(EventListenerKind::MutSync, scope, arg, |p| &**p, |h, w, p, c| EventBus::dispatch_mut_sync::<E>(h, w, p, c)), |r| {
      usize::from(r.is_propagation_stopped())
    })
  }
}

impl EventBus {
  impl_ctx_fwd!(priv:
    run_traced_sync_with[E: EventKey, A](expected: EventListenerKind, scope: &Scope, arg: &mut A, payload_ref: impl Fn(&A) -> &E::Payload, dispatch: impl FnMut(&HookEntry, Option<&WildcardFn>, &mut A, &mut EventControl) -> Result<(), CoreError>) -> TraceOutput => |s| { let entries = s.load_sync_entries::<E>(); s.run_sync_entries::<true, E, A>(entries.as_deref(), expected, scope, arg, payload_ref, |_| true, dispatch).1.unwrap_or_else(|| (DispatchReport::empty(E::NAME), Vec::new(), Vec::new())) };
    finish_traced_sync(scope: &Scope, emitter: &IdPath, trace: TraceOutput, val: impl FnOnce(&DispatchReport) -> usize) -> Result<usize, Box<AggregateError>> => |s| { let (out, errs): (_, Vec<_>) = (val(&trace.0), trace.0.called.iter().filter_map(|t| t.error.clone()).collect()); let res = if errs.is_empty() { Ok(out) } else { Err(Box::new(AggregateError::new(&trace.0.event, errs))) }; s.record_trace(scope, emitter, trace); res };
  );
  #[inline]
  pub(super) fn dispatch_wild_or_err<E: EventKey>(h: &HookEntry, wild: Option<&WildcardFn>, payload: &E::Payload, expected: EventListenerKind) -> Result<(), CoreError> {
    if let Some(f) = wild {
      return catch_sync(E::NAME, || f(&WildcardEvent { name: E::NAME, payload }));
    }
    match &h.handler {
      HookHandler::Wildcard(slot) => slot.load().as_deref().map_or(Ok(()), |f| catch_sync(E::NAME, || f(&WildcardEvent { name: E::NAME, payload }))),
      _ => Err(mismatch_err::<E>(h, expected, "output")),
    }
  }
  #[inline]
  pub(super) fn dispatch_sync<E: EventKey>(h: &HookEntry, wild: Option<&WildcardFn>, payload: &E::Payload) -> Result<(), CoreError> {
    h.handler.downcast::<TypedSyncEmit<E::Payload>>(EventListenerKind::Sync, false).map_or_else(
      || Self::dispatch_wild_or_err::<E>(h, wild, payload, EventListenerKind::Sync),
      |f| catch_sync(E::NAME, || f.call(payload).map_or(Ok(()), |e| Err(CoreError::custom(e.into_string())))),
    )
  }
  #[inline]
  pub(super) fn dispatch_mut_sync<E: EventKey>(h: &HookEntry, wild: Option<&WildcardFn>, payload: &mut E::Payload, control: &mut EventControl) -> Result<(), CoreError> {
    match h.handler.downcast::<TypedMutSyncEmit<E::Payload>>(EventListenerKind::MutSync, false) {
      Some(f) => catch_sync(E::NAME, || f(payload, control).map_or(Ok(()), |e| Err(CoreError::custom(e.into_string())))),
      None => Self::dispatch_wild_or_err::<E>(h, wild, payload, EventListenerKind::MutSync),
    }
  }
  #[inline(always)]
  #[allow(clippy::too_many_arguments)]
  fn run_fast_two<const STOPPABLE: bool, F, S>(
    name: &'static str, snap_disp_ep: u64, entries: &[Arc<HookEntry>], disp_ep: &AtomicU64, [f0, f1]: &[F; 2], state: &mut S, mut call: impl FnMut(&F, &mut S) -> Option<ErrMsg>,
    stopped: impl Fn(&S) -> bool,
  ) -> Result<usize, Box<AggregateError>> {
    let snap_ep = snap_disp_ep & DISPOSE_EPOCH_MASK;
    let (mut errs, mut ran, mut second_started): (Option<Box<ErrList>>, usize, bool) = (None, 1, false);
    let res = std::panic::catch_unwind(AssertUnwindSafe(|| {
      if let Some(err) = call(f0, state) {
        Self::push_err(&mut errs, err);
      }
      if (!STOPPABLE || !stopped(state)) && (disp_ep.load(Ordering::Relaxed) == snap_ep || Self::check_entry_alive_cold(entries, 1)) {
        (second_started, ran) = (true, 2);
        if let Some(err) = call(f1, state) {
          Self::push_err(&mut errs, err);
        }
      }
    }));
    if let Err(p) = res {
      Self::push_err(&mut errs, CoreError::from_panic(p, name));
      if !second_started && (!STOPPABLE || !stopped(state)) && (disp_ep.load(Ordering::Relaxed) == snap_ep || Self::check_entry_alive_cold(entries, 1)) {
        ran = 2;
        match std::panic::catch_unwind(AssertUnwindSafe(|| call(f1, state))) {
          Ok(Some(err)) => Self::push_err(&mut errs, err),
          Ok(None) => {}
          Err(p2) => Self::push_err(&mut errs, CoreError::from_panic(p2, name)),
        }
      }
    }
    errs.map_or(Ok(ran), |e| Err(Box::new(Self::make_agg_err(name, *e))))
  }
  #[inline(always)]
  fn run_fast_auto<const STOPPABLE: bool, P: 'static, F, S>(
    ctx: FastDispatchCtx<'_>, fns: &[F], state: &mut S, allows: impl FnMut(&HookEntry, &S) -> bool, mut call: impl FnMut(&F, &mut S) -> Option<ErrMsg>, stopped: impl Fn(&S) -> bool,
  ) -> Result<usize, Box<AggregateError>> {
    Self::run_fast_auto_indexed::<STOPPABLE, P, S>(ctx, fns.len(), state, allows, |idx, s| call(&fns[idx], s), stopped)
  }
  #[inline(always)]
  fn run_fast_auto_indexed<const STOPPABLE: bool, P: 'static, S>(
    ctx: FastDispatchCtx<'_>, count: usize, state: &mut S, allows: impl FnMut(&HookEntry, &S) -> bool, call: impl FnMut(usize, &mut S) -> Option<ErrMsg>, stopped: impl Fn(&S) -> bool,
  ) -> Result<usize, Box<AggregateError>> {
    if ctx.snap.all_unscoped() {
      Self::run_fast_many::<false, STOPPABLE, P, _>(ctx, count, state, allows, call, stopped)
    } else {
      Self::run_fast_many::<true, STOPPABLE, P, _>(ctx, count, state, allows, call, stopped)
    }
  }
  #[inline(always)]
  fn run_fast_sync_unscoped<P: 'static>(
    name: &'static str, snap_disp_ep: u64, entries: &[Arc<HookEntry>], disp_ep: &AtomicU64, fns: &[TypedSyncEmit<P>], payload: &P,
  ) -> Result<usize, Box<AggregateError>> {
    run_unscoped_sync_loop::<false, _, _>(name, snap_disp_ep, entries, disp_ep, fns, |f| f.call(payload))
  }
  #[inline(never)]
  fn run_fast_many<const SCOPED: bool, const STOPPABLE: bool, P: 'static, S>(
    ctx: FastDispatchCtx<'_>, count: usize, state: &mut S, mut allows: impl FnMut(&HookEntry, &S) -> bool, mut call: impl FnMut(usize, &mut S) -> Option<ErrMsg>, stopped: impl Fn(&S) -> bool,
  ) -> Result<usize, Box<AggregateError>> {
    let FastDispatchCtx { name, snap, dispose_epoch: bus_disp_ep, scope } = ctx;
    let (snap_disp_ep, is_err_rep) = (snap.dispose_epoch(), TypeId::of::<P>() == TypeId::of::<FiberErrorReport>());
    let (scopes, target_scope) = if SCOPED { (snap.scopes(), &*scope.0) } else { (&[][..], &[][..]) };
    let len = if SCOPED {
      count.min(scopes.len())
    } else if is_err_rep {
      count.min(snap.entries.len())
    } else {
      count
    };
    let (mut next_i, mut skipped, mut errs): (usize, usize, Option<Box<ErrList>>) = (0, 0, None);
    run_panic_resuming_loop::<STOPPABLE, _>(name, len, &mut next_i, state, &mut errs, &stopped, |idx, state, errs| {
      if (SCOPED && !scope_tag_matches(scopes[idx], target_scope))
        || (is_err_rep && !allows(&snap.entries[idx], state))
        || (bus_disp_ep.load(Ordering::Relaxed) != snap_disp_ep && !Self::check_entry_alive_cold(&snap.entries, idx))
      {
        skipped = skipped.wrapping_add(1);
        return false;
      }
      if let Some(err) = call(idx, state) {
        Self::push_err(errs, err);
      }
      STOPPABLE && stopped(state)
    });
    errs.map_or(Ok(next_i.wrapping_sub(skipped)), |e| Err(Box::new(Self::make_agg_err(name, *e))))
  }
  #[inline]
  fn run_packed_wild_sync<E: EventKey<Mode = SyncMode>>(entries: &[Arc<HookEntry>], fast: &WildSyncFast, scope: &Scope, payload: &E::Payload) -> Result<usize, Box<AggregateError>> {
    run_packed_sync_loop::<E>(entries, &fast.scopes, fast.all_unscoped, fast.fns.len().min(entries.len()), scope, payload, |idx, ev, errs| {
      if let Err(err) = (fast.fns[idx])(ev) {
        Self::push_err(errs, err);
      }
    })
  }
  #[inline]
  fn run_packed_merged_sync<E: EventKey<Mode = SyncMode>>(entries: &[Arc<HookEntry>], fast: &MergedSyncFast<E::Payload>, scope: &Scope, payload: &E::Payload) -> Result<usize, Box<AggregateError>> {
    run_packed_sync_loop::<E>(entries, &fast.scopes, fast.all_unscoped, fast.steps.len().min(entries.len()), scope, payload, |idx, ev, errs| match &fast.steps[idx] {
      MergedSyncStep::Exact(f) => {
        if let Some(err) = f.call(payload) {
          Self::push_err(errs, err);
        }
      }
      MergedSyncStep::Wild(f) => {
        if let Err(err) = f(ev) {
          Self::push_err(errs, err);
        }
      }
    })
  }
  #[cold]
  #[inline(never)]
  fn record_depth_limit(&self, ctx: &Context, name: &'static str, kind: EventListenerKind) {
    if self.trace_active.load(Ordering::Acquire) {
      self.record_trace(&ctx.inner.scope, ctx.fiber().ancestor_ids(), ctx.depth_limit_trace(name, kind));
    }
  }
  #[inline(always)]
  fn run_wild_only_sync<E: EventKey, D: SyncDispatch<E>>(&self, nh: u64, scope: &Scope, arg: &mut D::Arg<'_>) -> Result<usize, Box<AggregateError>> {
    let Some(w) = self.wildcards_opt() else { return Ok(0) };
    w.lookup_resolved(nh, E::NAME, true, |matched| matched.map_or(Ok(0), |cached| D::run_wild_fast(self, cached, scope, arg).unwrap_or_else(|| D::run_entries(self, &cached.entries, scope, arg))))
  }
  #[inline(always)]
  fn run_snap_with_wild<E: EventKey, D: SyncDispatch<E>>(&self, shard_idx: usize, shard: &EventShard, snap: &HookSnap, scope: &Scope, arg: &mut D::Arg<'_>) -> Result<usize, Box<AggregateError>> {
    if let Some(w) = self.wildcards_opt()
      && let Some(res) = snap.with_wild_merged_sync(E::NAME, w, &self.wild_cache_mask, shard_idx, |wc| {
        wc.map(|w| D::run_merged_fast(self, w, scope, arg).unwrap_or_else(|| w.sync_entries().map_or(Ok(0), |m| D::run_entries(self, m, scope, arg))))
      })
    {
      return res;
    }
    D::run_fast(shard, snap, scope, arg).unwrap_or_else(|| D::run_entries(self, &snap.entries, scope, arg))
  }
  #[inline(always)]
  fn emit_sync_core<E: EventKey, D: SyncDispatch<E>>(&self, ctx: &Context, arg: &mut D::Arg<'_>) -> Result<usize, Box<AggregateError>> {
    let nh = const { hash_str_const(E::NAME) };
    let shard_idx = const { Self::shard_idx(hash_str_const(E::NAME)) };
    let shard = &self.shards[shard_idx];
    let scope = &ctx.inner.scope;
    SyncDepthGuard::with_depth_boxed(
      E::NAME,
      |tls| match self.try_fast_snap_tls_wild::<E, _>(tls, shard, nh, Some(true), |snap, has_wild| {
        Ok(if has_wild {
          self.run_snap_with_wild::<E, D>(shard_idx, shard, snap, scope, arg)
        } else {
          D::run_fast(shard, snap, scope, arg).unwrap_or_else(|| D::run_entries(self, &snap.entries, scope, arg))
        })
      }) {
        FastSnapOutcome::Hit(res) => res,
        FastSnapOutcome::Empty => Ok(0),
        FastSnapOutcome::WildOnly => self.run_wild_only_sync::<E, D>(nh, scope, arg),
        FastSnapOutcome::Miss => self.emit_sync_miss::<E, D>(shard_idx, shard, ctx, arg),
      },
      || self.record_depth_limit(ctx, E::NAME, D::KIND),
    )
  }
  #[cold]
  #[inline(never)]
  fn emit_sync_miss<E: EventKey, D: SyncDispatch<E>>(&self, shard_idx: usize, shard: &EventShard, ctx: &Context, arg: &mut D::Arg<'_>) -> Result<usize, Box<AggregateError>> {
    let scope = &ctx.inner.scope;
    if self.is_traced() {
      return D::run_traced(self, scope, ctx.fiber().ancestor_ids(), arg);
    }
    let nh = const { hash_str_const(E::NAME) };
    let wild_active = self.wild_counts[0].load(Ordering::Acquire) != 0;
    if let Some(snap) = shard.load_topic_snap(E::NAME) {
      if wild_active {
        return self.run_snap_with_wild::<E, D>(shard_idx, shard, &snap, scope, arg);
      }
      return D::run_fast(shard, &snap, scope, arg).unwrap_or_else(|| D::run_entries(self, &snap.entries, scope, arg));
    }
    if !wild_active {
      return Ok(0);
    }
    self.run_wild_only_sync::<E, D>(nh, scope, arg)
  }
  #[inline(always)]
  pub(super) fn emit_sync<E: EventKey<Mode = SyncMode>>(&self, ctx: &Context, mut payload: &E::Payload) -> Result<usize, Box<AggregateError>> {
    self.emit_sync_core::<E, SyncModeDispatch>(ctx, &mut payload)
  }
  #[inline(always)]
  pub(super) fn emit_mut_sync<E: EventKey<Mode = MutSyncMode>>(&self, ctx: &Context, mut payload: &mut E::Payload) -> Result<usize, Box<AggregateError>> {
    self.emit_sync_core::<E, MutSyncModeDispatch>(ctx, &mut payload)
  }
  #[allow(clippy::too_many_arguments)]
  pub(super) fn run_sync_entries_with<const TRACED: bool, E: EventKey, A>(
    &self, entries: Option<&[Arc<HookEntry>]>, expected: EventListenerKind, scope: &Scope, arg: &mut A, eligible: impl Fn(&HookEntry, &A) -> Result<(), SkipReason>,
    extra_compat: impl Fn(&HookEntry) -> bool, mut dispatch: impl FnMut(&HookEntry, Option<&WildcardFn>, &mut A, &mut EventControl) -> Result<(), CoreError>,
  ) -> (Result<EventControl, AggregateError>, Option<TraceOutput>) {
    let (mut acc, mut control, mut errors, mut guard) = (TraceAcc::new::<TRACED>(E::NAME, self, scope), EventControl::default(), Vec::new(), OnceGuard(self, Vec::new()));
    if let Some(entries) = entries {
      for h in entries.iter().filter(|h| h.handler.wild_bits() != 2) {
        if !TRACED && control.is_propagation_stopped() {
          break;
        }
        if !acc.prepare_entry_with::<TRACED, false, E>(
          h,
          eligible(h, arg),
          &mut guard.1,
          expected,
          control.is_propagation_stopped().then_some(SkipReason::PropagationStopped),
          &mut errors,
          &extra_compat,
        ) {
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
        let err = dispatch(h, wild.as_deref(), arg, &mut control).err().map(|e| e.to_string());
        acc.exit::<TRACED>(h, t, control.is_propagation_stopped() && acc.stopped_by.is_none(), err.clone());
        errors.extend(err);
      }
    }
    drop(guard);
    (finish_agg(E::NAME, control, errors), acc.finish())
  }
  #[allow(clippy::too_many_arguments)]
  fn run_sync_entries<const TRACED: bool, E: EventKey, A>(
    &self, entries: Option<&[Arc<HookEntry>]>, expected: EventListenerKind, scope: &Scope, arg: &mut A, payload_ref: impl Fn(&A) -> &E::Payload, extra_compat: impl Fn(&HookEntry) -> bool,
    dispatch: impl FnMut(&HookEntry, Option<&WildcardFn>, &mut A, &mut EventControl) -> Result<(), CoreError>,
  ) -> (Result<EventControl, AggregateError>, Option<TraceOutput>) {
    self.run_sync_entries_with::<TRACED, E, A>(entries, expected, scope, arg, |h, a| h.check_eligible_for(scope, payload_ref(a)), extra_compat, dispatch)
  }
  #[inline(always)]
  fn collect_sync_loop<P, O>(name: &'static str, slice: &[TypedSync<P, O>], payload: &P, mut eligible: impl FnMut(usize) -> bool) -> Result<Vec<O>, AggregateError> {
    let (mut outputs, mut next_i, mut errs): (Vec<O>, usize, Option<Box<ErrList>>) = (Vec::with_capacity(slice.len()), 0, None);
    run_panic_resuming_loop::<false, _>(
      name,
      slice.len(),
      &mut next_i,
      &mut outputs,
      &mut errs,
      |_| false,
      |idx, outputs, errs| {
        if eligible(idx) {
          match (slice[idx])(payload) {
            Ok(v) => outputs.push(v),
            Err(e) => Self::push_err(errs, e),
          }
        }
        false
      },
    );
    errs.map_or(Ok(outputs), |e| Err(Self::make_agg_err(name, *e)))
  }
  #[inline(always)]
  fn run_fast_collect_sync<E: EventKey<Mode = SyncMode>>(shard: &EventShard, snap: &HookSnap, scope: &Scope, mut payload: &E::Payload) -> Option<Result<Vec<E::Output>, AggregateError>> {
    if TypeId::of::<E::Output>() == TypeId::of::<()>() {
      if !snap.all_unit_output() {
        return None;
      }
      return <SyncModeDispatch as SyncDispatch<E>>::run_fast(shard, snap, scope, &mut payload).map(|res| res.map(|n| (0..n).filter_map(|_| unit_output::<E::Output>()).collect()).map_err(|e| *e));
    }
    let fast = snap.output_fast::<TypedSync<E::Payload, E::Output>>(EventListenerKind::Sync)?;
    if FastEntryGate::is_unscoped_fast_for::<E::Payload>(&shard.dispose_epoch, snap) {
      if let FastSlice::One(f) = fast {
        return Some(match std::panic::catch_unwind(AssertUnwindSafe(|| f(payload))) {
          Ok(Ok(v)) => Ok(vec![v]),
          Ok(Err(e)) => Err(Self::make_agg_err(E::NAME, vec![e.to_string()])),
          Err(p) => Err(Self::make_agg_err(E::NAME, vec![CoreError::from_panic(p, E::NAME).to_string()])),
        });
      }
      let snap_ep = snap.dispose_epoch();
      return Some(Self::collect_sync_loop(E::NAME, fast.as_slice(), payload, |idx| {
        idx == 0 || shard.dispose_epoch.load(Ordering::Relaxed) == snap_ep || Self::check_entry_alive_cold(&snap.entries, idx)
      }));
    }
    let gate = FastEntryGate::new::<E::Payload>(snap, &shard.dispose_epoch, scope);
    let slice = fast.as_slice();
    let len = if snap.all_unscoped() {
      if TypeId::of::<E::Payload>() == TypeId::of::<FiberErrorReport>() { slice.len().min(snap.entries.len()) } else { slice.len() }
    } else {
      slice.len().min(snap.scopes().len())
    };
    Some(Self::collect_sync_loop(E::NAME, &slice[..len], payload, |idx| gate.eligible(idx, payload)))
  }
  #[cold]
  #[inline(never)]
  fn emit_collect_sync_miss<E: EventKey<Mode = SyncMode>>(&self, shard: &EventShard, ctx: &Context, payload: &E::Payload) -> Result<Vec<E::Output>, AggregateError> {
    let scope = &ctx.inner.scope;
    if self.is_traced() {
      let entries = self.load_sync_entries::<E>();
      return self.finish_traced_opt(scope, ctx.fiber().ancestor_ids(), self.run_sync_collect::<true, E>(entries.as_deref(), scope, payload));
    }
    if self.wild_counts[0].load(Ordering::Acquire) == 0 {
      return match shard.load_topic_snap(E::NAME) {
        Some(snap) => Self::run_fast_collect_sync::<E>(shard, &snap, scope, payload).unwrap_or_else(|| self.run_sync_collect::<false, E>(Some(&snap.entries), scope, payload).0),
        None => Ok(Vec::new()),
      };
    }
    let entries = self.load_sync_entries::<E>();
    self.run_sync_collect::<false, E>(entries.as_deref(), scope, payload).0
  }
  #[inline(always)]
  pub(super) fn emit_collect_sync<E: EventKey<Mode = SyncMode>>(&self, ctx: &Context, payload: &E::Payload) -> Result<Vec<E::Output>, AggregateError> {
    let nh = const { hash_str_const(E::NAME) };
    let shard = self.shard_hashed(nh);
    let scope = &ctx.inner.scope;
    SyncDepthGuard::with_depth(
      E::NAME,
      |tls| match self.try_fast_snap_tls::<E, _>(tls, shard, nh, Some(true), |snap| {
        Ok(Self::run_fast_collect_sync::<E>(shard, snap, scope, payload).unwrap_or_else(|| self.run_sync_collect::<false, E>(Some(&snap.entries), scope, payload).0))
      }) {
        Ok(Some(res)) => res,
        Ok(None) => Ok(Vec::new()),
        Err(()) => self.emit_collect_sync_miss::<E>(shard, ctx, payload),
      },
      || self.record_depth_limit(ctx, E::NAME, EventListenerKind::Sync),
    )
  }
  fn run_sync_collect<const TRACED: bool, E: EventKey<Mode = SyncMode>>(
    &self, entries: Option<&[Arc<HookEntry>]>, scope: &Scope, payload: &E::Payload,
  ) -> (Result<Vec<E::Output>, AggregateError>, Option<TraceOutput>) {
    let (mut outputs, is_unit) = (Vec::new(), TypeId::of::<E::Output>() == TypeId::of::<()>());
    let mut arg = (payload, &mut outputs);
    let (res, trace) = self.run_sync_entries::<TRACED, E, _>(
      entries,
      EventListenerKind::Sync,
      scope,
      &mut arg,
      |a| a.0,
      |h| {
        if is_unit { h.handler.is_unit_output(EventListenerKind::Sync) } else { h.handler.downcast::<TypedSync<E::Payload, E::Output>>(EventListenerKind::Sync, true).is_some() }
      },
      |h, wild, (p, outs), _| {
        let out: Option<E::Output> = if h.handler.wild_bits() != 0 {
          Self::dispatch_wild_or_err::<E>(h, wild, p, EventListenerKind::Sync)?;
          None
        } else if is_unit && h.handler.is_unit_output(EventListenerKind::Sync) {
          Self::dispatch_sync::<E>(h, wild, p)?;
          unit_output::<E::Output>()
        } else if let Some(f) = h.handler.downcast::<TypedSync<E::Payload, E::Output>>(EventListenerKind::Sync, true) {
          Some(catch_sync(E::NAME, || f(p))?)
        } else {
          return Err(mismatch_err::<E>(h, EventListenerKind::Sync, "output"));
        };
        outs.extend(out);
        Ok(())
      },
    );
    (res.map(|_| outputs), trace)
  }
}
