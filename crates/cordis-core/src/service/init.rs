use crate::{
  context::Context,
  fiber::{Disposable, Fiber, WeakFiber},
  utils::{
    AnyArc, CoreError, DropGuard, FastMap, FastSet, SingleOrMap, catch_async_res,
    lock::{lock, read, write},
  },
};
use futures_util::future::BoxFuture;
use std::{
  cell::RefCell,
  future::Future,
  sync::{
    Arc, Condvar, Mutex, OnceLock, RwLock,
    atomic::{AtomicBool, AtomicU8, Ordering},
  },
  thread::ThreadId,
};
use tokio::{runtime::RuntimeFlavor, sync::Notify};

pub(super) type LazyFactoryFn = dyn Fn(&Context) -> Result<AnyArc, CoreError> + Send + Sync;
pub(super) type AsyncFactoryFn = dyn Fn(Context) -> BoxFuture<'static, Result<AnyArc, CoreError>> + Send + Sync;

type InitKey = (usize, u64);

tokio::task_local! {
  static ASYNC_RESOLVE_CHAIN: Vec<(InitKey, Arc<str>)>;
}

fn next_async_chain_from(caller_chain: &[(InitKey, Arc<str>)], key: InitKey, name: &Arc<str>, provider: &Fiber) -> Result<Vec<(InitKey, Arc<str>)>, CoreError> {
  if let Some(pos) = caller_chain.iter().position(|(k, _)| *k == key) {
    let cycle = caller_chain[pos..].iter().map(|(_, n)| n.as_ref().to_owned()).chain(std::iter::once(name.as_ref().to_owned())).collect();
    return Err(CoreError::CircularDependency { component: Some(provider.name()), cycle });
  }
  let mut chain = Vec::with_capacity(caller_chain.len() + 1);
  chain.extend_from_slice(caller_chain);
  chain.push((key, Arc::clone(name)));
  Ok(chain)
}

struct AsyncInFlight {
  name: Arc<str>,
  signal: Arc<(AtomicBool, Notify)>,
}

#[derive(Default)]
struct AsyncInitState {
  next_wait_id: u64,
  in_flight: FastMap<InitKey, AsyncInFlight>,
  waiters: FastMap<InitKey, SingleOrMap<u64, InitKey>>,
}
impl AsyncInitState {
  fn find_cycle(&self, target_key: InitKey, target_name: &Arc<str>, caller_chain: &[(InitKey, Arc<str>)]) -> Option<Vec<String>> {
    if caller_chain.is_empty() {
      return None;
    }
    let (mut visited, mut parent, mut queue) = (FastSet::default(), FastMap::<InitKey, InitKey>::default(), std::collections::VecDeque::new());
    visited.insert(target_key);
    queue.push_back(target_key);
    while let Some(cur) = queue.pop_front() {
      if let Some(pos) = caller_chain.iter().position(|(k, _)| *k == cur) {
        let mut path_keys = vec![cur];
        let mut p = cur;
        while let Some(&prev) = parent.get(&p) {
          path_keys.push(prev);
          p = prev;
        }
        path_keys.reverse();
        let mut cycle = Vec::with_capacity(path_keys.len() + 1);
        cycle.push(caller_chain[pos].1.as_ref().to_owned());
        for k in path_keys {
          let label = if k == target_key {
            target_name.as_ref().to_owned()
          } else if let Some(entry) = self.in_flight.get(&k) {
            entry.name.as_ref().to_owned()
          } else if let Some((_, n)) = caller_chain.iter().find(|(ck, _)| *ck == k) {
            n.as_ref().to_owned()
          } else {
            format!("binding#{}", k.1)
          };
          cycle.push(label);
        }
        return Some(cycle);
      }
      if let Some(edges) = self.waiters.get(&cur) {
        for &next in edges.values() {
          if visited.insert(next) {
            parent.insert(next, cur);
            queue.push_back(next);
          }
        }
      }
    }
    None
  }
}

#[derive(Default)]
pub(super) struct AsyncInitCoordinator {
  state: Mutex<AsyncInitState>,
}
impl AsyncInitCoordinator {
  async fn run_once<T, Fut>(
    &self, key: InitKey, name: &Arc<str>, provider: &Fiber, mut try_get: impl FnMut() -> Option<T>, init: impl FnOnce() -> Fut, on_ready: impl FnOnce(&T),
  ) -> Result<T, CoreError>
  where
    Fut: Future<Output = Result<T, CoreError>>,
  {
    if let Some(val) = try_get() {
      return Ok(val);
    }
    let caller_chain = ASYNC_RESOLVE_CHAIN.try_with(Clone::clone).unwrap_or_default();
    let next_chain = next_async_chain_from(&caller_chain, key, name, provider)?;
    let in_flight_signal = loop {
      if let Some(val) = try_get() {
        return Ok(val);
      }
      enum AsyncInitStep {
        Owner(Arc<(AtomicBool, Notify)>),
        Wait(Arc<(AtomicBool, Notify)>, u64, Vec<InitKey>),
      }
      let step = {
        let mut g = lock(&self.state);
        if let Some(val) = try_get() {
          return Ok(val);
        }
        if let Some(entry) = g.in_flight.get(&key) {
          let signal = Arc::clone(&entry.signal);
          if let Some(cycle) = g.find_cycle(key, name, &caller_chain) {
            return Err(CoreError::CircularDependency { component: Some(provider.name()), cycle });
          }
          let active_callers: Vec<InitKey> = caller_chain.iter().map(|(k, _)| *k).filter(|k| g.in_flight.contains_key(k)).collect();
          if active_callers.is_empty() {
            AsyncInitStep::Wait(signal, 0, Vec::new())
          } else {
            g.next_wait_id = g.next_wait_id.wrapping_add(1);
            let wait_id = g.next_wait_id;
            for &ck in &active_callers {
              g.waiters.entry(ck).or_default().insert(wait_id, key);
            }
            AsyncInitStep::Wait(signal, wait_id, active_callers)
          }
        } else {
          let signal = Arc::new((AtomicBool::new(false), Notify::new()));
          g.in_flight.insert(key, AsyncInFlight { name: Arc::clone(name), signal: Arc::clone(&signal) });
          AsyncInitStep::Owner(signal)
        }
      };
      let (signal, wait_id, active_callers) = match step {
        AsyncInitStep::Owner(signal) => break signal,
        AsyncInitStep::Wait(signal, wait_id, active_callers) => (signal, wait_id, active_callers),
      };
      let _wait_guard = DropGuard((!active_callers.is_empty()).then_some(move || {
        let mut g = lock(&self.state);
        for ck in active_callers {
          if let Some(edges) = g.waiters.get_mut(&ck) {
            edges.remove(&wait_id);
            if edges.is_empty() {
              g.waiters.remove(&ck);
            }
          }
        }
      }));
      crate::utils::wait_notify_until(&signal.1, || signal.0.load(Ordering::SeqCst)).await;
    };
    let _in_flight_guard = DropGuard(Some(|| {
      lock(&self.state).in_flight.remove(&key);
      in_flight_signal.0.store(true, Ordering::SeqCst);
      in_flight_signal.1.notify_waiters();
    }));
    let val = ASYNC_RESOLVE_CHAIN.scope(next_chain, init()).await?;
    on_ready(&val);
    Ok(val)
  }
}

struct SyncInFlight {
  owner: ThreadId,
  name: Arc<str>,
  signal: Arc<(Mutex<bool>, Condvar)>,
}

#[derive(Default)]
struct SyncInitState {
  in_flight: FastMap<InitKey, SyncInFlight>,
  waiting: FastMap<ThreadId, InitKey>,
}

#[derive(Default)]
pub(super) struct InitCoordinator {
  state: Mutex<SyncInitState>,
}
impl InitCoordinator {
  fn run_once<T>(
    &self, key: InitKey, name: &Arc<str>, provider: &Fiber, mut try_get: impl FnMut() -> Option<T>, init: impl FnOnce() -> Result<T, CoreError>, on_ready: impl FnOnce(&T),
  ) -> Result<T, CoreError> {
    if let Some(val) = try_get() {
      return Ok(val);
    }
    let me = std::thread::current().id();
    let in_flight_signal = loop {
      let (signal, use_block_in_place) = {
        let mut g = lock(&self.state);
        if let Some(val) = try_get() {
          return Ok(val);
        }
        let Some(entry) = g.in_flight.get(&key) else {
          let signal = Arc::new((Mutex::new(false), Condvar::new()));
          g.in_flight.insert(key, SyncInFlight { owner: me, name: Arc::clone(name), signal: Arc::clone(&signal) });
          break signal;
        };
        let mut cur = entry.owner;
        let signal = Arc::clone(&entry.signal);
        let mut cycle = vec![name.as_ref().to_owned()];
        for _ in 0..=g.waiting.len() {
          if cur == me {
            cycle.push(name.as_ref().to_owned());
            return Err(CoreError::CircularDependency { component: Some(provider.name()), cycle });
          }
          let Some(next) = g.waiting.get(&cur).and_then(|k| g.in_flight.get(k)) else { break };
          cycle.push(next.name.as_ref().to_owned());
          cur = next.owner;
        }
        let use_block_in_place = match tokio::runtime::Handle::try_current() {
          Ok(h) => match h.runtime_flavor() {
            RuntimeFlavor::CurrentThread => {
              return Err(CoreError::custom(format!("service \"{name}\" is currently initializing on another thread and cannot block a current-thread Tokio runtime")));
            }
            #[cfg(not(target_family = "wasm"))]
            RuntimeFlavor::MultiThread => true,
            _ => false,
          },
          Err(_) => false,
        };
        g.waiting.insert(me, key);
        (signal, use_block_in_place)
      };
      let _wait_guard = DropGuard(Some(|| {
        lock(&self.state).waiting.remove(&me);
      }));
      let wait_fn = || {
        let mut done = lock(&signal.0);
        while !*done {
          done = signal.1.wait(done).unwrap_or_else(std::sync::PoisonError::into_inner);
        }
      };
      if use_block_in_place {
        #[cfg(not(target_family = "wasm"))]
        tokio::task::block_in_place(wait_fn);
        #[cfg(target_family = "wasm")]
        wait_fn();
      } else {
        wait_fn();
      }
    };
    let _g = DropGuard(Some(|| {
      lock(&self.state).in_flight.remove(&key);
      *lock(&in_flight_signal.0) = true;
      in_flight_signal.1.notify_all();
    }));
    let val = init()?;
    on_ready(&val);
    Ok(val)
  }
}

pub(super) struct FactorySlot<F: ?Sized> {
  factory: Box<F>,
  binding_id: u64,
  name: Arc<str>,
  provider_ctx: Context,
}
impl<F: ?Sized> FactorySlot<F> {
  pub(super) fn new(factory: Box<F>, binding_id: u64, name: Arc<str>, provider_ctx: Context) -> Self {
    Self { factory, binding_id, name, provider_ctx }
  }
  fn scope_store<'a>(&self, ctx: &'a Context) -> Result<&'a ScopeStore, CoreError> {
    ctx.scoped_instances().ok_or_else(|| CoreError::custom(format!("scoped service \"{}\" requires a child scope (call Context::with_child_scope)", self.name)))
  }
}

pub(super) struct LazySlot<F: ?Sized> {
  value: OnceLock<AnyArc>,
  slot: FactorySlot<F>,
}
impl<F: ?Sized> LazySlot<F> {
  pub(super) fn new(factory: Box<F>, binding_id: u64, name: Arc<str>, provider_ctx: Context) -> Self {
    Self { value: OnceLock::new(), slot: FactorySlot::new(factory, binding_id, name, provider_ctx) }
  }
}
impl LazySlot<LazyFactoryFn> {
  pub(super) fn get_or_init(&self, coord: &InitCoordinator) -> Result<AnyArc, CoreError> {
    coord.run_once(
      (0, self.slot.binding_id),
      &self.slot.name,
      self.slot.provider_ctx.fiber(),
      || self.value.get().map(Arc::clone),
      || crate::utils::catch_sync(&self.slot.name, || (self.slot.factory)(&self.slot.provider_ctx)),
      |val| _ = self.value.set(Arc::clone(val)),
    )
  }
}
impl LazySlot<AsyncFactoryFn> {
  pub(super) async fn get_or_init_async(&self, coord: &AsyncInitCoordinator) -> Result<AnyArc, CoreError> {
    coord
      .run_once(
        (0, self.slot.binding_id),
        &self.slot.name,
        self.slot.provider_ctx.fiber(),
        || self.value.get().map(Arc::clone),
        || catch_async_res(&self.slot.name, || (self.slot.factory)(self.slot.provider_ctx.clone())),
        |val| _ = self.value.set(Arc::clone(val)),
      )
      .await
  }
}

thread_local! {
  static TRANSIENT_STACK: RefCell<Vec<(u64, Arc<str>)>> = const { RefCell::new(Vec::new()) };
}

impl FactorySlot<LazyFactoryFn> {
  pub(super) fn create(&self) -> Result<AnyArc, CoreError> {
    let pushed = TRANSIENT_STACK.try_with(|stack| {
      let mut s = stack.borrow_mut();
      if let Some(pos) = s.iter().position(|(id, _)| *id == self.binding_id) {
        let cycle = s[pos..].iter().map(|(_, n)| n.as_ref().to_owned()).chain(std::iter::once(self.name.as_ref().to_owned())).collect();
        return Err(CoreError::CircularDependency { component: Some(self.provider_ctx.fiber().name()), cycle });
      }
      s.push((self.binding_id, Arc::clone(&self.name)));
      Ok(())
    });
    let pushed = match pushed {
      Ok(Ok(())) => true,
      Ok(Err(err)) => return Err(err),
      Err(_) => false,
    };
    let _guard = DropGuard(pushed.then_some(|| {
      _ = TRANSIENT_STACK.try_with(|stack| {
        stack.borrow_mut().pop();
      });
    }));
    crate::utils::catch_sync(&self.name, || (self.factory)(&self.provider_ctx))
  }
  pub(super) fn get_or_init_scoped(&self, ctx: &Context, coord: &InitCoordinator) -> Result<AnyArc, CoreError> {
    self.scope_store(ctx)?.get_or_init(ctx, self, coord)
  }
}

impl FactorySlot<AsyncFactoryFn> {
  pub(super) async fn create_async(&self) -> Result<AnyArc, CoreError> {
    let caller_chain = ASYNC_RESOLVE_CHAIN.try_with(Clone::clone).unwrap_or_default();
    let chain = next_async_chain_from(&caller_chain, (0, self.binding_id), &self.name, self.provider_ctx.fiber())?;
    ASYNC_RESOLVE_CHAIN.scope(chain, catch_async_res(&self.name, || (self.factory)(self.provider_ctx.clone()))).await
  }
  pub(super) async fn get_or_init_scoped_async(&self, ctx: &Context, coord: &AsyncInitCoordinator) -> Result<AnyArc, CoreError> {
    self.scope_store(ctx)?.get_or_init_async(ctx, self, coord).await
  }
}

#[derive(Default)]
struct ScopeDisposables {
  items: Vec<Disposable>,
  pending_err: Option<CoreError>,
}

#[derive(Default)]
struct ScopeStoreInner {
  instances: RwLock<FastMap<u64, AnyArc>>,
  disposables: Mutex<ScopeDisposables>,
  owner_hook: Mutex<Option<Disposable>>,
  checking_done: Notify,
}
const SCOPE_OPEN: u8 = 0;
const SCOPE_CHECKING: u8 = 1;
const SCOPE_DISPOSED: u8 = 2;

pub(crate) struct ScopeStore {
  disposed: AtomicU8,
  owner_fiber: WeakFiber,
  state: OnceLock<Box<ScopeStoreInner>>,
}
impl ScopeStore {
  pub(super) fn new_inner(owner_fiber: WeakFiber) -> Self {
    Self { disposed: AtomicU8::new(SCOPE_OPEN), owner_fiber, state: OnceLock::new() }
  }
  #[inline]
  fn inner(&self) -> &ScopeStoreInner {
    self.state.get_or_init(|| Box::new(ScopeStoreInner::default()))
  }
  #[inline(always)]
  pub(super) fn is_disposed_inner(&self) -> bool {
    self.disposed.load(Ordering::Acquire) == SCOPE_DISPOSED
  }
  #[inline(always)]
  fn is_open(&self) -> bool {
    self.disposed.load(Ordering::Acquire) == SCOPE_OPEN
  }
  fn finish_checking(&self, next: u8) {
    self.disposed.store(next, Ordering::SeqCst);
    if let Some(inner) = self.state.get() {
      inner.checking_done.notify_waiters();
    }
  }
  pub(super) fn is_sync_disposable_inner(&self) -> bool {
    match self.disposed.load(Ordering::Acquire) {
      SCOPE_DISPOSED => return true,
      SCOPE_CHECKING => return false,
      _ => {}
    }
    self.state.get().is_none_or(|inner| lock(&inner.disposables).items.iter().all(Disposable::is_sync_disposable))
  }
  pub(super) fn attach_disposable_inner(self: &Arc<Self>, disp: Disposable, attach_owner: bool) -> Result<(), CoreError> {
    if !self.is_open() {
      return Err(CoreError::Disposed);
    }
    let inner = self.inner();
    let disp_id = disp.id();
    {
      let mut state = lock(&inner.disposables);
      if self.disposed.load(Ordering::SeqCst) != SCOPE_OPEN {
        return Err(CoreError::Disposed);
      }
      state.items.push(disp);
    }
    if attach_owner && lock(&inner.owner_hook).is_none() && !self.is_disposed_inner() {
      let Some(hook) = self.owner_fiber.upgrade().and_then(|owner| owner.attach_scope_store(Arc::clone(self)).ok()) else {
        let mut state = lock(&inner.disposables);
        if let Some(pos) = state.items.iter().rposition(|d| d.id() == disp_id) {
          state.items.remove(pos);
        }
        return Err(CoreError::Disposed);
      };
      let mut slot = lock(&inner.owner_hook);
      if self.is_disposed_inner() || slot.is_some() {
        drop(slot);
        hook.detach_from_owner();
      } else {
        *slot = Some(hook);
      }
    }
    Ok(())
  }
  fn detach_owner_hook(inner: &ScopeStoreInner) {
    if let Some(hook) = lock(&inner.owner_hook).take() {
      hook.detach_from_owner();
    }
  }
  fn drain_disposables(inner: &ScopeStoreInner) -> (Vec<Disposable>, Option<CoreError>) {
    let mut state = lock(&inner.disposables);
    (std::mem::take(&mut state.items), state.pending_err.take())
  }
  fn finish_dispose_sync(&self, inner: &ScopeStoreInner, drained: Vec<Disposable>, mut first_err: Option<CoreError>) -> Result<(), CoreError> {
    let mut pending = Vec::new();
    for d in drained.into_iter().rev() {
      match d.dispose_sync() {
        Ok(()) => {}
        Err(CoreError::AsyncDisposalRequired) => pending.push(d),
        Err(e) => first_err = first_err.or(Some(e)),
      }
    }
    if !pending.is_empty() {
      pending.reverse();
      {
        let mut state = lock(&inner.disposables);
        pending.append(&mut state.items);
        state.items = pending;
        if let Some(err) = first_err {
          state.pending_err.get_or_insert(err);
        }
      }
      self.finish_checking(SCOPE_OPEN);
      return Err(CoreError::AsyncDisposalRequired);
    }
    write(&inner.instances).clear();
    self.disposed.store(SCOPE_DISPOSED, Ordering::SeqCst);
    Self::detach_owner_hook(inner);
    inner.checking_done.notify_waiters();
    first_err.map_or(Ok(()), Err)
  }
  pub(super) fn dispose_sync_inner(&self) -> Result<(), CoreError> {
    match self.disposed.load(Ordering::Acquire) {
      SCOPE_DISPOSED => return Ok(()),
      SCOPE_CHECKING => return Err(CoreError::AsyncDisposalRequired),
      _ => {}
    }
    let Some(inner) = self.state.get() else {
      match self.disposed.compare_exchange(SCOPE_OPEN, SCOPE_CHECKING, Ordering::SeqCst, Ordering::SeqCst) {
        Ok(_) => {}
        Err(SCOPE_DISPOSED) => return Ok(()),
        Err(_) => return Err(CoreError::AsyncDisposalRequired),
      }
      let Some(inner) = self.state.get() else {
        self.finish_checking(SCOPE_DISPOSED);
        return Ok(());
      };
      let (drained, prior_err) = {
        let mut state = lock(&inner.disposables);
        if state.items.iter().any(|d| !d.is_sync_disposable()) {
          drop(state);
          self.finish_checking(SCOPE_OPEN);
          return Err(CoreError::AsyncDisposalRequired);
        }
        (std::mem::take(&mut state.items), state.pending_err.take())
      };
      return self.finish_dispose_sync(inner, drained, prior_err);
    };
    let (drained, prior_err) = {
      let mut state = lock(&inner.disposables);
      match self.disposed.load(Ordering::SeqCst) {
        SCOPE_DISPOSED => return Ok(()),
        SCOPE_CHECKING => return Err(CoreError::AsyncDisposalRequired),
        _ => {}
      }
      if state.items.iter().any(|d| !d.is_sync_disposable()) {
        return Err(CoreError::AsyncDisposalRequired);
      }
      match self.disposed.compare_exchange(SCOPE_OPEN, SCOPE_CHECKING, Ordering::SeqCst, Ordering::SeqCst) {
        Ok(_) => (std::mem::take(&mut state.items), state.pending_err.take()),
        Err(SCOPE_DISPOSED) => return Ok(()),
        Err(_) => return Err(CoreError::AsyncDisposalRequired),
      }
    };
    self.finish_dispose_sync(inner, drained, prior_err)
  }
  pub(super) fn dispose_inner(&self) -> BoxFuture<'_, Result<(), CoreError>> {
    Box::pin(async move {
      loop {
        match self.disposed.compare_exchange(SCOPE_OPEN, SCOPE_DISPOSED, Ordering::SeqCst, Ordering::SeqCst) {
          Ok(_) => break,
          Err(SCOPE_DISPOSED) => return Ok(()),
          Err(_) => {
            if let Some(inner) = self.state.get() {
              crate::utils::wait_notify_until(&inner.checking_done, || self.disposed.load(Ordering::SeqCst) != SCOPE_CHECKING).await;
            } else {
              tokio::task::yield_now().await;
            }
          }
        }
      }
      let Some(inner) = self.state.get() else {
        return Ok(());
      };
      let (drained, mut first_err) = Self::drain_disposables(inner);
      Self::detach_owner_hook(inner);
      for d in drained.into_iter().rev() {
        if let Err(e) = d.dispose().await {
          first_err = first_err.or(Some(e));
        }
      }
      write(&inner.instances).clear();
      first_err.map_or(Ok(()), Err)
    })
  }
  pub(super) fn get_or_init(&self, ctx: &Context, slot: &FactorySlot<LazyFactoryFn>, coord: &InitCoordinator) -> Result<AnyArc, CoreError> {
    if !self.is_open() {
      return Err(CoreError::Disposed);
    }
    let inner = self.inner();
    coord.run_once(
      (std::ptr::from_ref(self) as usize, slot.binding_id),
      &slot.name,
      slot.provider_ctx.fiber(),
      || read(&inner.instances).get(&slot.binding_id).cloned(),
      || {
        if self.disposed.load(Ordering::SeqCst) != SCOPE_OPEN {
          return Err(CoreError::Disposed);
        }
        let exec_ctx = slot.provider_ctx.scoped_exec_ctx(ctx);
        crate::utils::catch_sync(&slot.name, || (slot.factory)(&exec_ctx))
      },
      |val| {
        let mut instances = write(&inner.instances);
        if self.disposed.load(Ordering::SeqCst) == SCOPE_OPEN {
          _ = instances.insert(slot.binding_id, Arc::clone(val));
        }
      },
    )
  }
  pub(super) async fn get_or_init_async(&self, ctx: &Context, slot: &FactorySlot<AsyncFactoryFn>, coord: &AsyncInitCoordinator) -> Result<AnyArc, CoreError> {
    if !self.is_open() {
      return Err(CoreError::Disposed);
    }
    let inner = self.inner();
    coord
      .run_once(
        (std::ptr::from_ref(self) as usize, slot.binding_id),
        &slot.name,
        slot.provider_ctx.fiber(),
        || read(&inner.instances).get(&slot.binding_id).cloned(),
        || async {
          if self.disposed.load(Ordering::SeqCst) != SCOPE_OPEN {
            return Err(CoreError::Disposed);
          }
          let exec_ctx = slot.provider_ctx.scoped_exec_ctx(ctx);
          catch_async_res(&slot.name, || (slot.factory)(exec_ctx)).await
        },
        |val| {
          let mut instances = write(&inner.instances);
          if self.disposed.load(Ordering::SeqCst) == SCOPE_OPEN {
            _ = instances.insert(slot.binding_id, Arc::clone(val));
          }
        },
      )
      .await
  }
}
