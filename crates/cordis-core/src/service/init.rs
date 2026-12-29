use crate::{
  context::Context,
  fiber::Fiber,
  utils::{
    AnyArc, CoreError, DropGuard, FastMap, FastSet, catch_async_res,
    lock::{lock, read, write},
  },
};
use futures_util::future::BoxFuture;
use std::{
  cell::RefCell,
  future::Future,
  sync::{Arc, Condvar, Mutex, OnceLock, RwLock},
  thread::ThreadId,
};
use tokio::sync::Notify;

pub(super) type LazyFactoryFn = dyn Fn(&Context) -> Result<AnyArc, CoreError> + Send + Sync;
pub(super) type AsyncFactoryFn = dyn Fn(Context) -> BoxFuture<'static, Result<AnyArc, CoreError>> + Send + Sync;

pub(super) type AsyncInitKey = (usize, u64);

tokio::task_local! {
  static ASYNC_RESOLVE_CHAIN: Vec<(AsyncInitKey, Arc<str>)>;
}

fn next_async_chain_from(caller_chain: &[(AsyncInitKey, Arc<str>)], key: AsyncInitKey, name: &Arc<str>, provider: &Fiber) -> Result<Vec<(AsyncInitKey, Arc<str>)>, CoreError> {
  if let Some(pos) = caller_chain.iter().position(|(k, _)| *k == key) {
    let cycle = caller_chain[pos..].iter().map(|(_, n)| n.as_ref().to_owned()).chain(std::iter::once(name.as_ref().to_owned())).collect();
    return Err(CoreError::CircularDependency { component: Some(provider.name()), cycle });
  }
  let mut chain = Vec::with_capacity(caller_chain.len() + 1);
  chain.extend_from_slice(caller_chain);
  chain.push((key, Arc::clone(name)));
  Ok(chain)
}

#[derive(Default)]
struct AsyncInitState {
  next_wait_id: u64,
  in_flight: FastMap<AsyncInitKey, Arc<str>>,
  waiters: FastMap<AsyncInitKey, Vec<(u64, AsyncInitKey)>>,
}
impl AsyncInitState {
  fn find_cycle(&self, target_key: AsyncInitKey, target_name: &Arc<str>, caller_chain: &[(AsyncInitKey, Arc<str>)]) -> Option<Vec<String>> {
    if caller_chain.is_empty() {
      return None;
    }
    let (mut visited, mut parent, mut queue) = (FastSet::default(), FastMap::<AsyncInitKey, AsyncInitKey>::default(), std::collections::VecDeque::new());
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
          } else if let Some(n) = self.in_flight.get(&k) {
            n.as_ref().to_owned()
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
        for &(_, next) in edges {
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
  notify: Notify,
}
impl AsyncInitCoordinator {
  pub(super) async fn run_once<T, Fut>(
    &self, key: AsyncInitKey, name: &Arc<str>, provider: &Fiber, mut try_get: impl FnMut() -> Option<T>, init: impl FnOnce() -> Fut, on_ready: impl FnOnce(&T),
  ) -> Result<T, CoreError>
  where
    Fut: Future<Output = Result<T, CoreError>>,
  {
    if let Some(val) = try_get() {
      return Ok(val);
    }
    let caller_chain = ASYNC_RESOLVE_CHAIN.try_with(Clone::clone).unwrap_or_default();
    let next_chain = next_async_chain_from(&caller_chain, key, name, provider)?;
    loop {
      let notified = self.notify.notified();
      tokio::pin!(notified);
      notified.as_mut().enable();
      if let Some(val) = try_get() {
        return Ok(val);
      }
      let wait_reg: Option<(u64, Vec<AsyncInitKey>)> = {
        let mut g = lock(&self.state);
        if let Some(val) = try_get() {
          return Ok(val);
        }
        if let std::collections::hash_map::Entry::Vacant(e) = g.in_flight.entry(key) {
          e.insert(Arc::clone(name));
          None
        } else {
          if let Some(cycle) = g.find_cycle(key, name, &caller_chain) {
            return Err(CoreError::CircularDependency { component: Some(provider.name()), cycle });
          }
          let active_callers: Vec<AsyncInitKey> = caller_chain.iter().map(|(k, _)| *k).filter(|k| g.in_flight.contains_key(k)).collect();
          if active_callers.is_empty() {
            Some((0, Vec::new()))
          } else {
            g.next_wait_id = g.next_wait_id.wrapping_add(1);
            let wait_id = g.next_wait_id;
            for &ck in &active_callers {
              g.waiters.entry(ck).or_default().push((wait_id, key));
            }
            Some((wait_id, active_callers))
          }
        }
      };
      let Some((wait_id, active_callers)) = wait_reg else { break };
      let _wait_guard = DropGuard((!active_callers.is_empty()).then_some(move || {
        let mut g = lock(&self.state);
        for ck in active_callers {
          if let Some(edges) = g.waiters.get_mut(&ck) {
            edges.retain(|(id, _)| *id != wait_id);
            if edges.is_empty() {
              g.waiters.remove(&ck);
            }
          }
        }
      }));
      notified.await;
    }
    let _in_flight_guard = DropGuard(Some(|| {
      lock(&self.state).in_flight.remove(&key);
      self.notify.notify_waiters();
    }));
    let val = ASYNC_RESOLVE_CHAIN.scope(next_chain, init()).await?;
    on_ready(&val);
    Ok(val)
  }
}

#[derive(Default)]
struct SyncInitState {
  in_flight: FastMap<u64, (ThreadId, Arc<str>)>,
  waiting: FastMap<ThreadId, u64>,
}

#[derive(Default)]
pub(super) struct InitCoordinator {
  state: Mutex<SyncInitState>,
  condvar: Condvar,
}
impl InitCoordinator {
  pub(super) fn run_once<T>(
    &self, binding_id: u64, name: &Arc<str>, provider: &Fiber, mut try_get: impl FnMut() -> Option<T>, init: impl FnOnce() -> Result<T, CoreError>, on_ready: impl FnOnce(&T),
  ) -> Result<T, CoreError> {
    if let Some(val) = try_get() {
      return Ok(val);
    }
    let me = std::thread::current().id();
    let mut g = lock(&self.state);
    loop {
      if let Some(val) = try_get() {
        return Ok(val);
      }
      let Some(&(mut cur, _)) = g.in_flight.get(&binding_id) else {
        g.in_flight.insert(binding_id, (me, Arc::clone(name)));
        break;
      };
      let mut cycle = vec![name.as_ref().to_owned()];
      for _ in 0..=g.waiting.len() {
        if cur == me {
          cycle.push(name.as_ref().to_owned());
          return Err(CoreError::CircularDependency { component: Some(provider.name()), cycle });
        }
        let Some((no, nn)) = g.waiting.get(&cur).and_then(|bid| g.in_flight.get(bid)) else { break };
        cycle.push(nn.as_ref().to_owned());
        cur = *no;
      }
      g.waiting.insert(me, binding_id);
      g = self.condvar.wait(g).unwrap_or_else(std::sync::PoisonError::into_inner);
      g.waiting.remove(&me);
    }
    drop(g);
    let _g = DropGuard(Some(|| {
      lock(&self.state).in_flight.remove(&binding_id);
      self.condvar.notify_all();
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
    ctx.inner.scoped_instances.as_deref().ok_or_else(|| CoreError::custom(format!("scoped service \"{}\" requires a child scope (call Context::with_child_scope)", self.name)))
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
      self.slot.binding_id,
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
  pub(super) fn get_or_init_scoped(&self, ctx: &Context) -> Result<AnyArc, CoreError> {
    self.scope_store(ctx)?.get_or_init(ctx, self)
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
struct ScopeStoreInner {
  instances: RwLock<FastMap<u64, AnyArc>>,
  sync_coord: InitCoordinator,
}
pub(crate) struct ScopeStore {
  state: OnceLock<Box<ScopeStoreInner>>,
}
impl ScopeStore {
  pub(crate) const fn new() -> Self {
    Self { state: OnceLock::new() }
  }
  #[inline]
  fn inner(&self) -> &ScopeStoreInner {
    self.state.get_or_init(|| Box::new(ScopeStoreInner::default()))
  }
  pub(super) fn get_or_init(&self, ctx: &Context, slot: &FactorySlot<LazyFactoryFn>) -> Result<AnyArc, CoreError> {
    let inner = self.inner();
    inner.sync_coord.run_once(
      slot.binding_id,
      &slot.name,
      slot.provider_ctx.fiber(),
      || read(&inner.instances).get(&slot.binding_id).cloned(),
      || {
        let exec_ctx = slot.provider_ctx.scoped_exec_ctx(ctx);
        crate::utils::catch_sync(&slot.name, || (slot.factory)(&exec_ctx))
      },
      |val| _ = write(&inner.instances).insert(slot.binding_id, Arc::clone(val)),
    )
  }
  pub(super) async fn get_or_init_async(&self, ctx: &Context, slot: &FactorySlot<AsyncFactoryFn>, coord: &AsyncInitCoordinator) -> Result<AnyArc, CoreError> {
    let inner = self.inner();
    coord
      .run_once(
        (std::ptr::from_ref(self) as usize, slot.binding_id),
        &slot.name,
        slot.provider_ctx.fiber(),
        || read(&inner.instances).get(&slot.binding_id).cloned(),
        || {
          let exec_ctx = slot.provider_ctx.scoped_exec_ctx(ctx);
          catch_async_res(&slot.name, || (slot.factory)(exec_ctx))
        },
        |val| _ = write(&inner.instances).insert(slot.binding_id, Arc::clone(val)),
      )
      .await
  }
}
