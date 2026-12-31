use super::{
  bus::{EventBus, OnceGuard},
  store::*,
  trace::{TraceAcc, TraceOutput},
  types::*,
  wildcard::*,
};
use crate::{
  context::Context,
  utils::{AggregateError, CoreError, IdPath, catch_sync, finish_agg, hash_str_const},
};
use std::{
  any::{Any, TypeId},
  fmt,
  panic::AssertUnwindSafe,
  sync::{
    Arc, Weak,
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

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn run_unscoped_sync_resume<F, E: fmt::Display>(
  name: &'static str, snap_ep: u64, entries: &[Arc<HookEntry>], disp_ep: &AtomicU64, fns: &[F], mut call: impl FnMut(&F) -> Option<E>, mut next_i: usize, mut skipped: usize,
  mut errs: Option<Box<ErrList>>, first_panic: Box<dyn Any + Send>,
) -> Result<usize, Box<AggregateError>> {
  EventBus::push_err(&mut errs, CoreError::from_panic(first_panic, name));
  while next_i < fns.len() {
    let start = next_i;
    let res = std::panic::catch_unwind(AssertUnwindSafe(|| {
      for (off, f) in fns[start..].iter().enumerate() {
        let idx = start.wrapping_add(off);
        next_i = idx.wrapping_add(1);
        if disp_ep.load(Ordering::Relaxed) != snap_ep && !EventBus::check_entry_alive_cold(entries, idx) {
          skipped = skipped.wrapping_add(1);
        } else if let Some(err) = call(f) {
          EventBus::push_err(&mut errs, err);
        }
      }
    }));
    if let Err(p) = res {
      EventBus::push_err(&mut errs, CoreError::from_panic(p, name));
    }
  }
  errs.map_or(Ok(fns.len().wrapping_sub(skipped)), |e| Err(EventBus::make_agg_err(name, *e)))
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
            let cur = idx.wrapping_add(off);
            progress.next = cur.wrapping_add(1);
            if disp_ep.load(Ordering::Relaxed) != ep && !EventBus::check_entry_alive_cold(entries, cur) {
              skipped = skipped.wrapping_add(1);
            } else if let Some(err) = call(f) {
              EventBus::push_err(&mut errs, err);
            }
          }
          idx = idx.wrapping_add(8);
        }
        for f in rem {
          progress.next = idx.wrapping_add(1);
          if disp_ep.load(Ordering::Relaxed) != ep && !EventBus::check_entry_alive_cold(entries, idx) {
            skipped = skipped.wrapping_add(1);
          } else if let Some(err) = call(f) {
            EventBus::push_err(&mut errs, err);
          }
          idx = idx.wrapping_add(1);
        }
      } else {
        for (off, f) in rest.iter().enumerate() {
          let idx = off.wrapping_add(1);
          progress.next = idx.wrapping_add(1);
          if disp_ep.load(Ordering::Relaxed) != ep && !EventBus::check_entry_alive_cold(entries, idx) {
            skipped = skipped.wrapping_add(1);
          } else if let Some(err) = call(f) {
            EventBus::push_err(&mut errs, err);
          }
        }
      }
    }
  }));
  if let Err(p) = res {
    return run_unscoped_sync_resume(name, snap_ep, entries, disp_ep, fns, call, next_i, skipped, errs, p);
  }
  errs.map_or(Ok(fns.len().wrapping_sub(skipped)), |e| Err(EventBus::make_agg_err(name, *e)))
}

#[inline(always)]
fn dispatch_wild_slot(h: &HookEntry, ev: &WildcardEvent<'_>, errs: &mut Option<Box<ErrList>>) -> bool {
  if let HookHandler::Wildcard(slot) = &h.handler
    && let Some(f) = slot.load().as_deref()
  {
    if let Err(err) = f(ev) {
      EventBus::push_err(errs, err);
    }
    true
  } else {
    false
  }
}

#[inline(always)]
fn run_packed_sync_loop<E: EventKey<Mode = SyncMode>>(
  entries: &[Arc<HookEntry>], scopes: &[ScopeTag], all_unscoped: bool, len: usize, scope: &Scope, payload: &E::Payload,
  mut invoke: impl FnMut(usize, &HookEntry, &WildcardEvent<'_>, &mut Option<Box<ErrList>>) -> bool,
) -> Result<usize, Box<AggregateError>> {
  let is_err_rep = TypeId::of::<E::Payload>() == TypeId::of::<FiberErrorReport>();
  let target_scope = scope.0.as_slice();
  let ev = WildcardEvent { name: E::NAME, payload };
  let (mut next_i, mut skipped, mut errs): (usize, usize, Option<Box<ErrList>>) = (0, 0, None);
  while next_i < len {
    let start = next_i;
    let res = std::panic::catch_unwind(AssertUnwindSafe(|| {
      for (off, h) in entries[start..len].iter().enumerate() {
        let idx = start.wrapping_add(off);
        next_i = idx.wrapping_add(1);
        if (!all_unscoped && !scope_tag_matches(scopes[idx], target_scope)) || (is_err_rep && !h.allows_payload(payload)) || !h.is_alive() || !invoke(idx, h, &ev, &mut errs) {
          skipped = skipped.wrapping_add(1);
        }
      }
    }));
    if let Err(p) = res {
      EventBus::push_err(&mut errs, CoreError::from_panic(p, E::NAME));
    }
  }
  errs.map_or(Ok(len.wrapping_sub(skipped)), |e| Err(EventBus::make_agg_err(E::NAME, *e)))
}

struct MonoSyncBatch<P, O, F> {
  fns: Box<[Arc<SyncListener<F, O>>]>,
  _p: std::marker::PhantomData<fn(&P)>,
}
impl<P: 'static, O: 'static, F: Fn(&P) -> Result<O, CoreError> + Send + Sync + 'static> SyncBatch<P> for MonoSyncBatch<P, O, F> {
  fn run_unscoped(&self, name: &'static str, snap_disp_ep: u64, entries: &[Arc<HookEntry>], disp_ep: &AtomicU64, payload: &P) -> Result<usize, Box<AggregateError>> {
    run_unscoped_sync_loop::<true, _, _>(name, snap_disp_ep, entries, disp_ep, &self.fns, |f| (f.0)(payload).err())
  }
  fn run_auto(&self, ctx: FastDispatchCtx<'_>, payload: &P) -> Result<usize, Box<AggregateError>> {
    EventBus::run_fast_auto::<false, P, _, _>(ctx, &self.fns, &mut (), |h, _| h.allows_payload(payload), |f, _| Context::err_to_msg((f.0)(payload)), |_| false)
  }
}

pub(super) fn pack_fast_sync<P: Send + Sync + 'static, O: 'static, F: Fn(&P) -> Result<O, CoreError> + Send + Sync + 'static>(entries: &[Arc<HookEntry>]) -> Option<AnyBox> {
  let get = |h: &Arc<HookEntry>| if let HookHandler::Typed { typed, .. } = &h.handler { typed.downcast_ref::<TypedSyncEmit<P>>().cloned() } else { None };
  match entries {
    [h] => get(h).map(|f| Box::new(FastSync::One(f)) as AnyBox),
    [h0, h1] => get(h0).zip(get(h1)).map(|(f0, f1)| Box::new(FastSync::Two([f0, f1])) as AnyBox),
    _ => {
      let mut mono = Vec::with_capacity(entries.len());
      let mut all_mono = true;
      for h in entries {
        let f = get(h)?;
        match f.into_any_arc().downcast::<SyncListener<F, O>>() {
          Ok(m) => mono.push(m),
          Err(_) => {
            all_mono = false;
            break;
          }
        }
      }
      if all_mono {
        let batch: Arc<dyn SyncBatch<P>> = Arc::new(MonoSyncBatch::<P, O, F> { fns: mono.into_boxed_slice(), _p: std::marker::PhantomData });
        Some(Box::new(FastSync::Mono(batch)) as AnyBox)
      } else {
        entries.iter().map(get).collect::<Option<Arc<[_]>>>().map(|b| Box::new(FastSync::Many(b)) as AnyBox)
      }
    }
  }
}

pub(super) trait SyncDispatch<E: EventKey> {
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
  fn fast_one_err(name: &'static str, err: Result<Box<ErrMsg>, Box<dyn Any + Send>>) -> Box<AggregateError> {
    EventBus::make_agg_err(name, vec![err.map_or_else(|p| CoreError::from_panic(p, name).to_string(), |e| *e)])
  }
  #[inline(always)]
  fn run_fast_one(name: &'static str, f: impl FnOnce() -> Option<Box<ErrMsg>>) -> Result<(), Box<AggregateError>> {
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
    match fast {
      FastSync::One(f) => Some(EventBus::run_fast_auto::<false, E::Payload, _, _>(ctx, std::slice::from_ref(f), &mut (), |h, _| h.allows_payload(payload), |f, _| f.call(payload), |_| false)),
      FastSync::Two(pair) => Some(EventBus::run_fast_auto::<false, E::Payload, _, _>(ctx, pair.as_slice(), &mut (), |h, _| h.allows_payload(payload), |f, _| f.call(payload), |_| false)),
      FastSync::Many(slice) => Some(EventBus::run_fast_auto::<false, E::Payload, _, _>(ctx, slice, &mut (), |h, _| h.allows_payload(payload), |f, _| f.call(payload), |_| false)),
      FastSync::Mono(batch) => Some(batch.run_auto(ctx, payload)),
    }
  }
  #[inline]
  fn run_merged_fast(_bus: &EventBus, wc: &WildSnapCache, scope: &Scope, arg: &mut &E::Payload) -> Option<Result<usize, Box<AggregateError>>> {
    let fast = wc.sync_fast_for::<E::Payload>()?;
    let entries = wc.sync_entries.as_deref()?;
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
    bus.run_sync_entries::<false, E, _>(Some(entries), EventListenerKind::Sync, scope, arg, |p| *p, |_| true, |h, p, _| (n += 1, EventBus::dispatch_sync::<E>(h, *p)).1).0.map(|_| n).map_err(Box::new)
  }
  #[cold]
  #[inline(never)]
  fn run_traced(bus: &EventBus, scope: &Scope, emitter: &IdPath, arg: &mut &E::Payload) -> Result<usize, Box<AggregateError>> {
    bus.finish_traced_sync(scope, emitter, bus.run_traced_sync_with::<E, _>(EventListenerKind::Sync, scope, arg, |p| *p, |h, p, _| EventBus::dispatch_sync::<E>(h, *p)), |r| r.called.len())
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
    if TypeId::of::<E::Payload>() != TypeId::of::<FiberErrorReport>() && (shard.dispose_epoch.load(Ordering::Relaxed) | UNSCOPED_BIT) == snap.dispose_epoch {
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
      .run_sync_entries::<false, E, _>(Some(entries), EventListenerKind::MutSync, scope, arg, |p| &**p, |_| true, |h, p, c| EventBus::dispatch_mut_sync::<E>(h, p, c))
      .0
      .map(|c| usize::from(c.is_propagation_stopped()))
      .map_err(Box::new)
  }
  #[cold]
  #[inline(never)]
  fn run_traced(bus: &EventBus, scope: &Scope, emitter: &IdPath, arg: &mut &mut E::Payload) -> Result<usize, Box<AggregateError>> {
    bus.finish_traced_sync(scope, emitter, bus.run_traced_sync_with::<E, _>(EventListenerKind::MutSync, scope, arg, |p| &**p, |h, p, c| EventBus::dispatch_mut_sync::<E>(h, p, c)), |r| {
      usize::from(r.is_propagation_stopped())
    })
  }
}

impl EventBus {
  impl_ctx_fwd!(priv:
    run_traced_sync_with[E: EventKey, A](expected: EventListenerKind, scope: &Scope, arg: &mut A, payload_ref: impl Fn(&A) -> &E::Payload, dispatch: impl FnMut(&HookEntry, &mut A, &mut EventControl) -> Result<(), CoreError>) -> TraceOutput => |s| { let entries = s.load_sync_entries::<E>(); s.run_sync_entries::<true, E, A>(entries.as_deref(), expected, scope, arg, payload_ref, |_| true, dispatch).1.unwrap_or_else(|| (DispatchReport::empty(E::NAME), Vec::new(), Vec::new())) };
    finish_traced_sync(scope: &Scope, emitter: &IdPath, trace: TraceOutput, val: impl FnOnce(&DispatchReport) -> usize) -> Result<usize, Box<AggregateError>> => |s| { let (out, errs): (_, Vec<_>) = (val(&trace.0), trace.0.called.iter().filter_map(|t| t.error.clone()).collect()); let res = if errs.is_empty() { Ok(out) } else { Err(Box::new(AggregateError::new(&trace.0.event, errs))) }; s.record_trace(scope, emitter, trace); res };
  );
  #[inline]
  pub(super) fn dispatch_wild_or_err<E: EventKey>(h: &HookEntry, payload: &E::Payload, expected: EventListenerKind) -> Result<(), CoreError> {
    match &h.handler {
      HookHandler::Wildcard(slot) => slot.load().as_deref().map_or(Ok(()), |f| catch_sync(E::NAME, || f(&WildcardEvent { name: E::NAME, payload }))),
      _ => Err(mismatch_err::<E>(h, expected, "output")),
    }
  }
  #[inline]
  pub(super) fn dispatch_sync<E: EventKey>(h: &HookEntry, payload: &E::Payload) -> Result<(), CoreError> {
    h.handler
      .downcast::<TypedSyncEmit<E::Payload>>(EventListenerKind::Sync, false)
      .map_or_else(|| Self::dispatch_wild_or_err::<E>(h, payload, EventListenerKind::Sync), |f| catch_sync(E::NAME, || f.call(payload).map_or(Ok(()), |e| Err(CoreError::custom(*e)))))
  }
  #[inline]
  pub(super) fn dispatch_mut_sync<E: EventKey>(h: &HookEntry, payload: &mut E::Payload, control: &mut EventControl) -> Result<(), CoreError> {
    match h.handler.downcast::<TypedMutSyncEmit<E::Payload>>(EventListenerKind::MutSync, false) {
      Some(f) => catch_sync(E::NAME, || f(payload, control).map_or(Ok(()), |e| Err(CoreError::custom(*e)))),
      None => Self::dispatch_wild_or_err::<E>(h, payload, EventListenerKind::MutSync),
    }
  }
  #[inline(always)]
  #[allow(clippy::too_many_arguments)]
  fn run_fast_two<const STOPPABLE: bool, F, S>(
    name: &'static str, snap_disp_ep: u64, entries: &[Arc<HookEntry>], disp_ep: &AtomicU64, [f0, f1]: &[F; 2], state: &mut S, mut call: impl FnMut(&F, &mut S) -> Option<Box<ErrMsg>>,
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
    errs.map_or(Ok(ran), |e| Err(Self::make_agg_err(name, *e)))
  }
  #[inline(always)]
  fn run_fast_auto<const STOPPABLE: bool, P: 'static, F, S>(
    ctx: FastDispatchCtx<'_>, fns: &[F], state: &mut S, allows: impl FnMut(&HookEntry, &S) -> bool, call: impl FnMut(&F, &mut S) -> Option<Box<ErrMsg>>, stopped: impl Fn(&S) -> bool,
  ) -> Result<usize, Box<AggregateError>> {
    if ctx.snap.all_unscoped() {
      Self::run_fast_many::<false, STOPPABLE, P, _, _>(ctx, fns, state, allows, call, stopped)
    } else {
      Self::run_fast_many::<true, STOPPABLE, P, _, _>(ctx, fns, state, allows, call, stopped)
    }
  }
  #[inline(always)]
  fn run_fast_sync_unscoped<P: 'static>(
    name: &'static str, snap_disp_ep: u64, entries: &[Arc<HookEntry>], disp_ep: &AtomicU64, fns: &[TypedSyncEmit<P>], payload: &P,
  ) -> Result<usize, Box<AggregateError>> {
    run_unscoped_sync_loop::<false, _, _>(name, snap_disp_ep, entries, disp_ep, fns, |f| f.call(payload))
  }
  #[inline(never)]
  fn run_fast_many<const SCOPED: bool, const STOPPABLE: bool, P: 'static, F, S>(
    ctx: FastDispatchCtx<'_>, fns: &[F], state: &mut S, mut allows: impl FnMut(&HookEntry, &S) -> bool, mut call: impl FnMut(&F, &mut S) -> Option<Box<ErrMsg>>, stopped: impl Fn(&S) -> bool,
  ) -> Result<usize, Box<AggregateError>> {
    let FastDispatchCtx { name, snap, dispose_epoch: bus_disp_ep, scope } = ctx;
    let (snap_disp_ep, is_err_rep) = (snap.dispose_epoch(), TypeId::of::<P>() == TypeId::of::<FiberErrorReport>());
    let (scopes, target_scope) = if SCOPED { (&snap.cold.scopes[..], scope.0.as_slice()) } else { (&[][..], &[][..]) };
    let len = if SCOPED {
      fns.len().min(scopes.len())
    } else if is_err_rep {
      fns.len().min(snap.entries.len())
    } else {
      fns.len()
    };
    let (mut next_i, mut skipped, mut errs): (usize, usize, Option<Box<ErrList>>) = (0, 0, None);
    while next_i < len && (!STOPPABLE || !stopped(state)) {
      let start = next_i;
      let res = std::panic::catch_unwind(AssertUnwindSafe(|| {
        for (off, f) in fns[start..len].iter().enumerate() {
          let idx = start.wrapping_add(off);
          next_i = idx.wrapping_add(1);
          if (SCOPED && !scope_tag_matches(scopes[idx], target_scope))
            || (is_err_rep && !allows(&snap.entries[idx], state))
            || (bus_disp_ep.load(Ordering::Relaxed) != snap_disp_ep && !Self::check_entry_alive_cold(&snap.entries, idx))
          {
            skipped = skipped.wrapping_add(1);
            continue;
          }
          if let Some(err) = call(f, state) {
            Self::push_err(&mut errs, err);
          }
          if STOPPABLE && stopped(state) {
            return;
          }
        }
      }));
      if let Err(p) = res {
        Self::push_err(&mut errs, CoreError::from_panic(p, name));
      }
    }
    errs.map_or(Ok(len.wrapping_sub(skipped)), |e| Err(Self::make_agg_err(name, *e)))
  }
  #[inline]
  fn run_packed_wild_sync<E: EventKey<Mode = SyncMode>>(entries: &[Arc<HookEntry>], fast: &WildSyncFast, scope: &Scope, payload: &E::Payload) -> Result<usize, Box<AggregateError>> {
    run_packed_sync_loop::<E>(entries, &fast.scopes, fast.all_unscoped, entries.len(), scope, payload, |_, h, ev, errs| dispatch_wild_slot(h, ev, errs))
  }
  #[inline]
  fn run_packed_merged_sync<E: EventKey<Mode = SyncMode>>(entries: &[Arc<HookEntry>], fast: &MergedSyncFast<E::Payload>, scope: &Scope, payload: &E::Payload) -> Result<usize, Box<AggregateError>> {
    run_packed_sync_loop::<E>(entries, &fast.scopes, fast.all_unscoped, fast.steps.len().min(entries.len()), scope, payload, |idx, h, ev, errs| match &fast.steps[idx] {
      MergedSyncStep::Exact(f) => {
        if let Some(err) = f.call(payload) {
          Self::push_err(errs, err);
        }
        true
      }
      MergedSyncStep::Wild => dispatch_wild_slot(h, ev, errs),
    })
  }
  #[inline(always)]
  pub(super) fn emit_sync_core<E: EventKey, D: SyncDispatch<E>>(&self, ctx: &Context, arg: &mut D::Arg<'_>) -> Result<usize, Box<AggregateError>> {
    let nh = const { hash_str_const(E::NAME) };
    let shard_idx = Self::shard_idx(nh);
    let shard = &self.shards[shard_idx];
    let scope = &ctx.inner.scope;
    SyncDepthGuard::with_depth(
      E::NAME,
      |tls| match self.try_fast_snap_tls::<E, _>(tls, shard_idx, nh, Some(true), |snap| Ok(D::run_fast(shard, snap, scope, arg).unwrap_or_else(|| D::run_entries(self, &snap.entries, scope, arg)))) {
        Ok(Some(res)) => res,
        Ok(None) => Ok(0),
        Err(()) => self.emit_sync_miss::<E, D>(shard, ctx, arg),
      },
      || {
        if self.trace_active.load(Ordering::Acquire) {
          self.record_trace(scope, ctx.fiber().ancestor_ids(), ctx.depth_limit_trace(E::NAME, D::KIND));
        }
      },
    )
  }
  #[cold]
  #[inline(never)]
  fn emit_sync_miss_fast<E: EventKey, D: SyncDispatch<E>>(&self, shard: &EventShard, ctx: &Context, arg: &mut D::Arg<'_>) -> Result<usize, Box<AggregateError>> {
    let scope = &ctx.inner.scope;
    match self.try_fast_snap_miss(shard, E::NAME, Some(true), |snap| Ok(D::run_fast(shard, snap, scope, arg).unwrap_or_else(|| D::run_entries(self, &snap.entries, scope, arg)))) {
      Ok(Some(res)) => res,
      Ok(None) => Ok(0),
      Err(()) => self.emit_sync_miss::<E, D>(shard, ctx, arg),
    }
  }
  #[cold]
  #[inline(never)]
  fn emit_sync_miss<E: EventKey, D: SyncDispatch<E>>(&self, shard: &EventShard, ctx: &Context, arg: &mut D::Arg<'_>) -> Result<usize, Box<AggregateError>> {
    let scope = &ctx.inner.scope;
    if self.is_traced() {
      return D::run_traced(self, scope, ctx.fiber().ancestor_ids(), arg);
    }
    let nh = const { hash_str_const(E::NAME) };
    let wild_active = self.wildcards.counts[0].load(Ordering::Acquire) != 0;
    if let Some(snap) = shard.load_topic_snap(E::NAME) {
      if wild_active
        && let Some(res) = snap.with_wild_merged_sync(E::NAME, &self.wildcards, |wc| {
          wc.map(|w| D::run_merged_fast(self, w, scope, arg).unwrap_or_else(|| w.sync_entries.as_deref().map_or(Ok(0), |m| D::run_entries(self, m, scope, arg))))
        })
      {
        return res;
      }
      return D::run_fast(shard, &snap, scope, arg).unwrap_or_else(|| D::run_entries(self, &snap.entries, scope, arg));
    }
    if !wild_active {
      return Ok(0);
    }
    self
      .wildcards
      .lookup_resolved(nh, E::NAME, true, |matched| matched.map_or(Ok(0), |cached| D::run_wild_fast(self, cached, scope, arg).unwrap_or_else(|| D::run_entries(self, &cached.entries, scope, arg))))
  }
  #[cold]
  #[inline(never)]
  fn emit_sync_tls_miss<E: EventKey<Mode = SyncMode>>(&self, c: &EventTlsState, shard: &EventShard, ctx: &Context, mut payload: &E::Payload) -> Result<usize, Box<AggregateError>> {
    let cur_gen = EVENT_TLS_DROP_GEN.load(Ordering::Relaxed);
    if c.drop_gen.get() != cur_gen {
      c.sweep_dropped(cur_gen);
    }
    let nh = const { hash_str_const(E::NAME) };
    let ver1 = shard.version.load(Ordering::Acquire);
    if (ver1 & TRACE_ACTIVE_BIT) == 0 {
      let fs_guard = shard.fast_snap.load();
      if let Some(fs) = fs_guard.as_ref().and_then(|s| s.lookup(nh, E::NAME)) {
        let snap = &fs.snap;
        let ver2 = shard.version.load(Ordering::Acquire);
        if (ver2 & TRACE_ACTIVE_BIT) == 0 {
          let wild_ep = if (ver2 & WILD_ACTIVE_BIT) == 0 {
            0
          } else {
            let ep = self.wildcards.epoch_for(true);
            if snap.cold.clean_ep[0].load(Ordering::Acquire) != ep {
              let scope = &ctx.inner.scope;
              if let Some(res) = snap.with_wild_merged_sync(E::NAME, &self.wildcards, |wc| {
                wc.map(|w| {
                  <SyncModeDispatch as SyncDispatch<E>>::run_merged_fast(self, w, scope, &mut payload)
                    .unwrap_or_else(|| w.sync_entries.as_deref().map_or(Ok(0), |m| <SyncModeDispatch as SyncDispatch<E>>::run_entries(self, m, scope, &mut payload)))
                })
              }) {
                return res;
              }
            }
            ep
          };
          if ver2 == ver1
            && TypeId::of::<E::Payload>() != TypeId::of::<FiberErrorReport>()
            && snap.all_unscoped()
            && let Some(weak) = snap.sync_lease_weak::<E::Payload>(c.lease_shard())
          {
            let sl = &c.sync_slots[evt_tls_idx(self.id, nh)];
            sl.bus_id.set(self.id);
            sl.ver.set(ver1);
            sl.wild_ep.set(wild_ep);
            sl.tid.set(TypeId::of::<E>());
            sl.weak.set(Some(weak));
          }
          let scope = &ctx.inner.scope;
          return <SyncModeDispatch as SyncDispatch<E>>::run_fast(shard, snap, scope, &mut payload)
            .unwrap_or_else(|| <SyncModeDispatch as SyncDispatch<E>>::run_entries(self, &snap.entries, scope, &mut payload));
        }
      }
      drop(fs_guard);
    }
    self.emit_sync_miss_fast::<E, SyncModeDispatch>(shard, ctx, &mut payload)
  }
  #[inline(always)]
  pub(super) fn emit_sync<E: EventKey<Mode = SyncMode>>(&self, ctx: &Context, payload: &E::Payload) -> Result<usize, Box<AggregateError>> {
    let nh = const { hash_str_const(E::NAME) };
    let shard = self.shard_hashed(nh);
    let scope = &ctx.inner.scope;
    SyncDepthGuard::with_depth(
      E::NAME,
      |c| {
        let ver = shard.version.load(Ordering::Acquire);
        let sl = &c.sync_slots[evt_tls_idx(self.id, nh)];
        if sl.ver.get() == ver && sl.bus_id.get() == self.id && sl.tid.get() == TypeId::of::<E>() && ((ver & WILD_ACTIVE_BIT) == 0 || sl.wild_ep.get() == self.wildcards.epoch_for(true)) {
          let w = sl.weak.take();
          if let Some(up) = w.as_ref().and_then(Weak::upgrade) {
            sl.weak.set(w);
            if let Some(lease) = up.downcast_ref::<crate::context::PaddedLease<TypedFastSync<E::Payload>>>()
              && (shard.dispose_epoch.load(Ordering::Relaxed) | UNSCOPED_BIT) == lease.0.dispose_epoch
            {
              return match &lease.0.fast {
                FastSync::One(f) => SyncModeDispatch::run_fast_one(E::NAME, || f.call(payload)).map(|()| 1),
                FastSync::Two(pair) => Self::run_fast_two::<false, _, _>(E::NAME, lease.0.dispose_epoch, &lease.0.entries, &shard.dispose_epoch, pair, &mut (), |f, _| f.call(payload), |_| false),
                FastSync::Many(slice) => Self::run_fast_sync_unscoped(E::NAME, lease.0.dispose_epoch, &lease.0.entries, &shard.dispose_epoch, slice, payload),
                FastSync::Mono(batch) => batch.run_unscoped(E::NAME, lease.0.dispose_epoch, &lease.0.entries, &shard.dispose_epoch, payload),
              };
            }
          } else {
            sl.bus_id.set(0);
          }
        }
        self.emit_sync_tls_miss::<E>(c, shard, ctx, payload)
      },
      || {
        if self.trace_active.load(Ordering::Acquire) {
          self.record_trace(scope, ctx.fiber().ancestor_ids(), ctx.depth_limit_trace(E::NAME, EventListenerKind::Sync));
        }
      },
    )
  }
  #[allow(clippy::too_many_arguments)]
  fn run_sync_entries<const TRACED: bool, E: EventKey, A>(
    &self, entries: Option<&[Arc<HookEntry>]>, expected: EventListenerKind, scope: &Scope, arg: &mut A, payload_ref: impl Fn(&A) -> &E::Payload, extra_compat: impl Fn(&HookEntry) -> bool,
    mut dispatch: impl FnMut(&HookEntry, &mut A, &mut EventControl) -> Result<(), CoreError>,
  ) -> (Result<EventControl, AggregateError>, Option<TraceOutput>) {
    let (mut acc, mut control, mut errors, mut guard) = (TraceAcc::new::<TRACED>(E::NAME, self, scope), EventControl::default(), Vec::new(), OnceGuard(self, Vec::new()));
    if let Some(entries) = entries {
      for h in entries.iter().filter(|h| h.handler.wild_bits() != 2) {
        if !TRACED && control.is_propagation_stopped() {
          break;
        }
        if !acc.prepare_entry::<TRACED, false, E>(h, payload_ref(arg), &mut guard.1, expected, control.is_propagation_stopped().then_some(SkipReason::PropagationStopped), &mut errors, &extra_compat) {
          continue;
        }
        let t = acc.enter::<TRACED>(h);
        let err = dispatch(h, arg, &mut control).err().map(|e| e.to_string());
        acc.exit::<TRACED>(h, t, control.is_propagation_stopped() && acc.stopped_by.is_none(), err.clone());
        errors.extend(err);
      }
    }
    drop(guard);
    (finish_agg(E::NAME, control, errors), acc.finish())
  }
  #[inline(always)]
  fn run_fast_collect_sync<E: EventKey<Mode = SyncMode>>(shard: &EventShard, snap: &HookSnap, scope: &Scope, mut payload: &E::Payload) -> Option<Result<Vec<E::Output>, Box<AggregateError>>> {
    if TypeId::of::<E::Output>() == TypeId::of::<()>() {
      return <SyncModeDispatch as SyncDispatch<E>>::run_fast(shard, snap, scope, &mut payload)
        .map(|res| res.map(|n| (0..n).filter_map(|_| (Box::new(()) as Box<dyn Any>).downcast::<E::Output>().ok().map(|b| *b)).collect()));
    }
    let fast = snap.output_fast::<TypedSync<E::Payload, E::Output>>(EventListenerKind::Sync)?;
    let (snap_ep, is_err_rep) = (snap.dispose_epoch(), TypeId::of::<E::Payload>() == TypeId::of::<FiberErrorReport>());
    if !is_err_rep
      && (shard.dispose_epoch.load(Ordering::Relaxed) | UNSCOPED_BIT) == snap.dispose_epoch
      && let FastSlice::One(f) = fast
    {
      return Some(match std::panic::catch_unwind(AssertUnwindSafe(|| f(payload))) {
        Ok(Ok(v)) => Ok(vec![v]),
        Ok(Err(e)) => Err(Self::make_agg_err(E::NAME, vec![e.to_string()])),
        Err(p) => Err(Self::make_agg_err(E::NAME, vec![CoreError::from_panic(p, E::NAME).to_string()])),
      });
    }
    let (all_unscoped, target_scope, slice) = (snap.all_unscoped(), scope.0.as_slice(), fast.as_slice());
    let len = if all_unscoped { if is_err_rep { slice.len().min(snap.entries.len()) } else { slice.len() } } else { slice.len().min(snap.cold.scopes.len()) };
    let (mut outputs, mut next_i, mut errs): (Vec<E::Output>, usize, Option<Box<ErrList>>) = (Vec::with_capacity(len), 0, None);
    while next_i < len {
      let start = next_i;
      let res = std::panic::catch_unwind(AssertUnwindSafe(|| {
        let mut progress = Progress { out: &mut next_i, next: start };
        for (off, f) in slice[start..len].iter().enumerate() {
          let idx = start.wrapping_add(off);
          progress.next = idx.wrapping_add(1);
          if (!all_unscoped && !scope_tag_matches(snap.cold.scopes[idx], target_scope))
            || (is_err_rep && !snap.entries[idx].allows_payload(payload))
            || (shard.dispose_epoch.load(Ordering::Relaxed) != snap_ep && !Self::check_entry_alive_cold(&snap.entries, idx))
          {
            continue;
          }
          match f(payload) {
            Ok(v) => outputs.push(v),
            Err(e) => Self::push_err(&mut errs, e),
          }
        }
      }));
      if let Err(p) = res {
        Self::push_err(&mut errs, CoreError::from_panic(p, E::NAME));
      }
    }
    Some(errs.map_or(Ok(outputs), |e| Err(Self::make_agg_err(E::NAME, *e))))
  }
  #[cold]
  #[inline(never)]
  fn emit_collect_sync_miss<E: EventKey<Mode = SyncMode>>(&self, shard: &EventShard, ctx: &Context, payload: &E::Payload) -> Result<Vec<E::Output>, Box<AggregateError>> {
    let scope = &ctx.inner.scope;
    if self.is_traced() {
      let entries = self.load_sync_entries::<E>();
      return self.finish_traced_opt(scope, ctx.fiber().ancestor_ids(), self.run_sync_collect::<true, E>(entries.as_deref(), scope, payload)).map_err(Box::new);
    }
    if self.wildcards.counts[0].load(Ordering::Acquire) == 0 {
      return match shard.load_topic_snap(E::NAME) {
        Some(snap) => Self::run_fast_collect_sync::<E>(shard, &snap, scope, payload).unwrap_or_else(|| self.run_sync_collect::<false, E>(Some(&snap.entries), scope, payload).0.map_err(Box::new)),
        None => Ok(Vec::new()),
      };
    }
    let entries = self.load_sync_entries::<E>();
    self.run_sync_collect::<false, E>(entries.as_deref(), scope, payload).0.map_err(Box::new)
  }
  #[inline(always)]
  pub(super) fn emit_collect_sync<E: EventKey<Mode = SyncMode>>(&self, ctx: &Context, payload: &E::Payload) -> Result<Vec<E::Output>, Box<AggregateError>> {
    let nh = const { hash_str_const(E::NAME) };
    let shard_idx = Self::shard_idx(nh);
    let shard = &self.shards[shard_idx];
    let scope = &ctx.inner.scope;
    SyncDepthGuard::with_depth(
      E::NAME,
      |tls| match self.try_fast_snap_tls::<E, _>(tls, shard_idx, nh, Some(true), |snap| {
        Ok(Self::run_fast_collect_sync::<E>(shard, snap, scope, payload).unwrap_or_else(|| self.run_sync_collect::<false, E>(Some(&snap.entries), scope, payload).0.map_err(Box::new)))
      }) {
        Ok(Some(res)) => res,
        Ok(None) => Ok(Vec::new()),
        Err(()) => self.emit_collect_sync_miss::<E>(shard, ctx, payload),
      },
      || {
        if self.trace_active.load(Ordering::Acquire) {
          self.record_trace(scope, ctx.fiber().ancestor_ids(), ctx.depth_limit_trace(E::NAME, EventListenerKind::Sync));
        }
      },
    )
  }
  pub(super) fn run_sync_collect<const TRACED: bool, E: EventKey<Mode = SyncMode>>(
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
      |h| is_unit || h.handler.downcast::<TypedSync<E::Payload, E::Output>>(EventListenerKind::Sync, true).is_some(),
      |h, (p, outs), _| {
        let out: Option<E::Output> = if h.handler.wild_bits() != 0 {
          Self::dispatch_wild_or_err::<E>(h, p, EventListenerKind::Sync)?;
          None
        } else if is_unit {
          Self::dispatch_sync::<E>(h, p)?;
          (Box::new(()) as Box<dyn Any>).downcast::<E::Output>().ok().map(|b| *b)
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
