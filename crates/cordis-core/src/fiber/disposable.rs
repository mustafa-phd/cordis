use super::state::{DisposableSlot, Fiber, FiberInner, FiberState};
use crate::{
  context::Context,
  events::{AsyncNext, EventBus, HookEntry, Scope},
  reflect::RealmId,
  service::{ScopeStore, ServiceBinding, ServiceRegistryInner},
  utils::{
    AnyArc, CoreError, DropGuard, EffectLabel, Key, catch_async_res, catch_sync,
    lock::{lock, read, write},
  },
};
use futures_util::future::BoxFuture;
use std::{
  future::Future,
  sync::{
    Arc, Mutex, OnceLock, RwLock, Weak,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
  },
  time::Duration,
};
use tokio::sync::{Notify, oneshot};

pub(super) type Deadline = Option<(Duration, tokio::time::Instant)>;
pub(super) fn start_deadline(d: Option<Duration>) -> Deadline {
  d.filter(|d| !d.is_zero()).and_then(|d| tokio::runtime::Handle::try_current().ok().and_then(|_| tokio::time::Instant::now().checked_add(d).map(|at| (d, at))))
}
pub(super) async fn run_before<F: Future>(deadline: Deadline, fut: F) -> Result<F::Output, Duration> {
  match deadline {
    Some((total, at)) => tokio::time::timeout_at(at, fut).await.map_err(|_| total),
    None => Ok(fut.await),
  }
}

pub(super) const DEFAULT_TIMEOUT: Duration = Duration::from_millis(10_000);
static NEXT_EFFECT_ID: AtomicU64 = AtomicU64::new(1);
pub(super) static NEXT_FIBER_ID: AtomicU64 = AtomicU64::new(1);
pub(super) type UpdateHookFn = Arc<dyn Fn(AnyArc, AsyncNext<()>) -> BoxFuture<'static, Result<(), CoreError>> + Send + Sync>;

thread_local! {
  static LOCAL_APPLY_STACK: std::cell::RefCell<Vec<Fiber>> = const { std::cell::RefCell::new(Vec::new()) };
  static LOCAL_EFFECT_ID_RANGE: std::cell::Cell<(u64, u64)> = const { std::cell::Cell::new((0, 0)) };
}

#[inline]
fn next_effect_id() -> u64 {
  const BATCH: u64 = 64;
  LOCAL_EFFECT_ID_RANGE
    .try_with(|c| {
      let (cur, end) = c.get();
      if cur < end {
        c.set((cur + 1, end));
        cur
      } else {
        let base = NEXT_EFFECT_ID.fetch_add(BATCH, Ordering::Relaxed);
        c.set((base + 1, base + BATCH));
        base
      }
    })
    .unwrap_or_else(|_| NEXT_EFFECT_ID.fetch_add(1, Ordering::Relaxed))
}

pub(super) fn in_active_apply(fiber: &Fiber) -> bool {
  LOCAL_APPLY_STACK.try_with(|s| s.borrow().iter().any(|cur| fiber.is_ancestor_of(cur))).unwrap_or(false)
}
pub(super) fn push_active_apply(fiber: &Fiber) -> DropGuard<impl FnOnce()> {
  let ok = LOCAL_APPLY_STACK.try_with(|s| s.borrow_mut().push(fiber.clone())).is_ok();
  DropGuard(ok.then_some(|| _ = LOCAL_APPLY_STACK.try_with(|s| drop(s.borrow_mut().pop()))))
}
pub(super) async fn scope_active_apply<F: Future>(fiber: &Fiber, fut: F) -> F::Output {
  let mut fut = std::pin::pin!(fut);
  futures_util::future::poll_fn(|cx| {
    let _g = push_active_apply(fiber);
    fut.as_mut().poll(cx)
  })
  .await
}

pub enum DisposerFn {
  Sync(Box<dyn FnOnce() -> Result<(), CoreError> + Send>),
  Async(Box<dyn FnOnce() -> BoxFuture<'static, Result<(), CoreError>> + Send>),
}
#[derive(Default)]
pub enum EffectOutput {
  #[default]
  None,
  Disposer(DisposerFn),
  Children(Vec<Disposable>),
}
impl EffectOutput {
  pub fn sync<F: FnOnce() -> Result<(), CoreError> + Send + 'static>(f: F) -> Self {
    Self::Disposer(DisposerFn::Sync(Box::new(f)))
  }
  pub fn async_disposer<F: FnOnce() -> BoxFuture<'static, Result<(), CoreError>> + Send + 'static>(f: F) -> Self {
    Self::Disposer(DisposerFn::Async(Box::new(f)))
  }
  pub fn async_fn<F: FnOnce() -> Fut + Send + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static>(f: F) -> Self {
    Self::async_disposer(move || Box::pin(f()))
  }
  pub fn children(ds: Vec<Disposable>) -> Self {
    Self::Children(ds)
  }
}
impl_from! { () => EffectOutput: |_v| Self::None; Disposable => EffectOutput: |d| Self::Children(vec![d]); Vec<Disposable> => EffectOutput: |ds| Self::Children(ds); }

pub(super) struct KeyedDisposer {
  pub(super) svcs: Arc<ServiceRegistryInner>,
  pub(super) name: Arc<str>,
  pub(super) realm: RealmId,
  pub(super) key: Arc<str>,
  pub(super) id: u64,
}
pub(super) enum InternalDisposer {
  User(DisposerFn),
  Provider { svcs: Arc<ServiceRegistryInner>, binding: Arc<ServiceBinding> },
  Override { svcs: Arc<ServiceRegistryInner>, binding: Arc<ServiceBinding> },
  ChildFiber(Fiber),
  EventHook { bus: Arc<EventBus>, entry: Arc<HookEntry> },
  MultiService { svcs: Arc<ServiceRegistryInner>, name: Arc<str>, realm: RealmId, id: u64 },
  KeyedService(Box<KeyedDisposer>),
  Decorator { svcs: Arc<ServiceRegistryInner>, name: Arc<str>, realm: RealmId, id: u64, ctx: Context },
  ScopeStore(Arc<ScopeStore>),
}
impl InternalDisposer {
  #[inline(always)]
  pub(super) fn is_sync(&self) -> bool {
    matches!(self, Self::User(DisposerFn::Sync(_)) | Self::EventHook { .. } | Self::MultiService { .. } | Self::KeyedService(_) | Self::Decorator { .. })
  }
}

#[derive(Default)]
pub(super) struct EffectState {
  children: Vec<Arc<EffectEntry>>,
  disposer: Option<InternalDisposer>,
  owner: Option<Weak<FiberInner>>,
  pub(super) key: Option<Key>,
}
pub(super) struct DoneOnDrop(Option<Arc<EffectEntry>>);
impl DoneOnDrop {
  fn disarm(&mut self) {
    self.0 = None;
  }
}
impl Drop for DoneOnDrop {
  fn drop(&mut self) {
    if let Some(entry) = self.0.take() {
      entry.mark_done();
    }
  }
}
struct EffectStep {
  id: u64,
  depth: usize,
  entry: Option<Arc<EffectEntry>>,
  disposer: Option<InternalDisposer>,
  owner: Option<Weak<FiberInner>>,
  key: Option<Key>,
  done_guard: Option<DoneOnDrop>,
}
pub(super) struct EffectEntry {
  pub(super) id: u64,
  pub(super) label: Option<EffectLabel>,
  has_async_subtree: bool,
  pub(super) disposed: AtomicBool,
  done: AtomicBool,
  done_notify: OnceLock<Box<Notify>>,
  pub(super) state: Mutex<EffectState>,
}
pub(super) enum DeferredCleanup {
  Fiber(Fiber),
  ScopeStore(Arc<ScopeStore>),
}
pub(super) enum SyncMode<'a> {
  Strict,
  Defer(&'a mut Vec<DeferredCleanup>),
  Fallback,
}
enum SyncDisposerResult {
  Ok,
  Err(CoreError),
  RestoreScopeStore(Arc<ScopeStore>),
}
pub(super) fn timeout_err_for(owner: Option<&Fiber>, phase: &str, d: Duration) -> CoreError {
  CoreError::Timeout { component: owner.map(Fiber::name), phase: phase.to_owned(), timeout_ms: Some(u64::try_from(d.as_millis()).unwrap_or(u64::MAX)) }
}
impl EffectEntry {
  fn mark_done(&self) {
    self.done.store(true, Ordering::SeqCst);
    if let Some(n) = self.done_notify.get() {
      n.notify_waiters();
    }
  }
  fn is_done(&self) -> bool {
    !self.has_async_subtree || self.done.load(Ordering::Acquire)
  }
  pub(super) fn done_guard(self: &Arc<Self>) -> Option<DoneOnDrop> {
    self.has_async_subtree.then(|| DoneOnDrop(Some(Arc::clone(self))))
  }
  fn rollback_disposed(&self, done: &mut Option<DoneOnDrop>) {
    if let Some(d) = done.as_mut() {
      d.disarm();
    }
    self.disposed.store(false, Ordering::SeqCst);
    if let Some(n) = self.done_notify.get() {
      n.notify_waiters();
    }
  }
  pub(super) async fn wait_done_or_rollback(&self) -> bool {
    if !self.has_async_subtree || self.done.load(Ordering::Acquire) {
      return true;
    }
    if !self.disposed.load(Ordering::SeqCst) {
      return false;
    }
    let notify = self.done_notify.get_or_init(|| Box::new(Notify::new()));
    crate::utils::wait_notify_until(notify, || self.done.load(Ordering::SeqCst) || !self.disposed.load(Ordering::SeqCst)).await;
    self.done.load(Ordering::SeqCst)
  }
  #[inline]
  fn with_event_hook<R>(&self, f: impl FnOnce(&EventBus, &HookEntry) -> R) -> Option<R> {
    if self.disposed.load(Ordering::Acquire) {
      return None;
    }
    match &lock(&self.state).disposer {
      Some(InternalDisposer::EventHook { bus, entry }) => Some(f(bus, entry)),
      _ => None,
    }
  }
  #[inline]
  fn detach_from_inner(id: u64, owner: &FiberInner, key: Key) {
    if FiberState::is_disposed_bits(owner.state_bits.load(Ordering::Acquire)) {
      return;
    }
    let mut d = write(&owner.data);
    if matches!(d.disposables.get(key), Some(DisposableSlot::Entry(e)) if e.id == id) {
      d.disposables.remove(key);
    }
  }
  fn detach_step(id: u64, owner: Option<Weak<FiberInner>>, key: Option<Key>) {
    if let Some((i, k)) = owner.and_then(|w| w.upgrade()).zip(key) {
      Self::detach_from_inner(id, &i, k);
    }
  }
  pub(super) fn detach_from_owner(&self) {
    let (o, k) = {
      let mut st = lock(&self.state);
      (st.owner.take(), st.key.take())
    };
    Self::detach_step(self.id, o, k);
  }
  pub(super) fn detach_from_known_owner(&self, owner: &FiberInner) {
    let k = {
      let mut st = lock(&self.state);
      st.owner = None;
      st.key.take()
    };
    if let Some(k) = k {
      Self::detach_from_inner(self.id, owner, k);
    }
  }
  pub(super) fn mk(has_async_subtree: bool, children: Vec<Arc<Self>>, disposer: Option<InternalDisposer>, label: Option<EffectLabel>, owner: Option<Weak<FiberInner>>, key: Option<Key>) -> Arc<Self> {
    Arc::new(Self {
      id: next_effect_id(),
      label,
      has_async_subtree,
      disposed: AtomicBool::new(false),
      done: AtomicBool::new(!has_async_subtree),
      done_notify: OnceLock::new(),
      state: Mutex::new(EffectState { children, disposer, owner, key }),
    })
  }
  pub(super) fn from_output(output: EffectOutput, label: Option<EffectLabel>, owner: Option<Weak<FiberInner>>) -> Arc<Self> {
    match output {
      EffectOutput::None => Self::mk(false, Vec::new(), None, label, owner, None),
      EffectOutput::Disposer(d) => Self::mk(matches!(d, DisposerFn::Async(_)), Vec::new(), Some(InternalDisposer::User(d)), label, owner, None),
      EffectOutput::Children(ds) => {
        Self::mk(ds.iter().any(|d| d.entry.has_async_subtree), ds.into_iter().inspect(|d| d.entry.detach_from_owner()).map(|d| d.entry).collect(), None, label, owner, None)
      }
    }
  }
  pub(super) fn collect_child_fibers(&self, out: &mut Vec<Fiber>) {
    if self.disposed.load(Ordering::Acquire) {
      return;
    }
    let (children, child_fiber) = {
      let st = lock(&self.state);
      (
        st.children.clone(),
        match &st.disposer {
          Some(InternalDisposer::ChildFiber(child)) => Some(child.clone()),
          _ => None,
        },
      )
    };
    if let Some(child) = child_fiber {
      out.push(child);
    }
    for c in children {
      c.collect_child_fibers(out);
    }
  }
  fn run_sync_disposer(disposer: Option<InternalDisposer>, mode: &mut SyncMode<'_>) -> SyncDisposerResult {
    match disposer {
      Some(InternalDisposer::User(DisposerFn::Sync(f))) => match catch_sync("sync disposer", f) {
        Ok(()) => SyncDisposerResult::Ok,
        Err(e) => SyncDisposerResult::Err(e),
      },
      Some(InternalDisposer::EventHook { bus, entry }) => {
        _ = bus.dispose_hook(&entry);
        SyncDisposerResult::Ok
      }
      Some(InternalDisposer::MultiService { svcs, name, realm, id }) => {
        svcs.remove_multi(&name, realm, id);
        SyncDisposerResult::Ok
      }
      Some(InternalDisposer::KeyedService(kd)) => {
        kd.svcs.remove_keyed(&kd.name, kd.realm, &kd.key, kd.id);
        SyncDisposerResult::Ok
      }
      Some(InternalDisposer::Decorator { svcs, name, realm, id, ctx }) => match svcs.dispose_decorator(&ctx, &name, realm, id) {
        Ok(()) => SyncDisposerResult::Ok,
        Err(e) => SyncDisposerResult::Err(e),
      },
      Some(InternalDisposer::Provider { svcs, binding }) if matches!(mode, SyncMode::Fallback) => {
        let key = binding.key_info();
        _ = svcs.unregister_binding(&binding, false, None).0.then(|| svcs.wake_contenders(key.name, key.realm));
        SyncDisposerResult::Ok
      }
      Some(InternalDisposer::Override { svcs, binding }) => {
        _ = svcs.unregister_override(&binding, !matches!(mode, SyncMode::Fallback) && binding.provider_fiber().is_ready());
        SyncDisposerResult::Ok
      }
      Some(InternalDisposer::ChildFiber(child)) => {
        match mode {
          SyncMode::Defer(deferred) if !child.try_dispose_sync_into(false, true) => deferred.push(DeferredCleanup::Fiber(child)),
          SyncMode::Fallback => child.dispose_sync_fallback(),
          _ => {}
        }
        SyncDisposerResult::Ok
      }
      Some(InternalDisposer::ScopeStore(store)) => match store.dispose_sync() {
        Ok(()) => SyncDisposerResult::Ok,
        Err(CoreError::AsyncDisposalRequired) => match mode {
          SyncMode::Defer(deferred) => {
            deferred.push(DeferredCleanup::ScopeStore(store));
            SyncDisposerResult::Ok
          }
          SyncMode::Strict => SyncDisposerResult::RestoreScopeStore(store),
          SyncMode::Fallback => SyncDisposerResult::Err(CoreError::AsyncDisposalRequired),
        },
        Err(e) => SyncDisposerResult::Err(e),
      },
      _ => SyncDisposerResult::Ok,
    }
  }
  fn restore_entry(entry: &Arc<Self>, children: Vec<Arc<Self>>, disposer: Option<InternalDisposer>, owner: Option<Weak<FiberInner>>, key: Option<Key>, done: &mut Option<DoneOnDrop>) {
    {
      let mut st = lock(&entry.state);
      st.children = children;
      if disposer.is_some() {
        st.disposer = disposer;
      }
      st.owner = owner;
      st.key = key;
    }
    entry.rollback_disposed(done);
  }
  pub(super) fn run_sync_steps(id: u64, state: EffectState, detach: bool, mode: &mut SyncMode<'_>, entry: Option<&Arc<Self>>, done: &mut Option<DoneOnDrop>) -> Result<(), CoreError> {
    if state.children.is_empty() {
      return match Self::run_sync_disposer(state.disposer, mode) {
        SyncDisposerResult::Ok => {
          if detach {
            Self::detach_step(id, state.owner, state.key);
          }
          Ok(())
        }
        SyncDisposerResult::Err(e) => {
          if detach {
            Self::detach_step(id, state.owner, state.key);
          }
          Err(e)
        }
        SyncDisposerResult::RestoreScopeStore(store) => {
          if let Some(entry) = entry {
            Self::restore_entry(entry, Vec::new(), Some(InternalDisposer::ScopeStore(store)), state.owner, state.key, done);
          }
          Err(CoreError::AsyncDisposalRequired)
        }
      };
    }
    let EffectState { children, disposer, owner, key } = state;
    let mut stack: Vec<Result<(usize, Arc<EffectEntry>), EffectStep>> =
      std::iter::once(Err(EffectStep { id, depth: 0, entry: None, disposer, owner, key, done_guard: None })).chain(children.into_iter().map(|c| Ok((1, c)))).collect();
    let mut err = None;
    let mut async_required = false;
    let mut restored: Vec<(usize, Arc<EffectEntry>)> = Vec::new();
    while let Some(frame) = stack.pop() {
      match frame {
        Ok((depth, node)) => {
          if restored.iter().any(|(_, existing)| Arc::ptr_eq(existing, &node)) {
            continue;
          }
          if let Some(EffectState { children, disposer, owner, key }) = node.take_if_undisposed(true) {
            let child_done = node.done_guard();
            stack.push(Err(EffectStep { id: node.id, depth, entry: Some(Arc::clone(&node)), disposer, owner, key, done_guard: child_done }));
            stack.extend(children.into_iter().map(|c| Ok((depth + 1, c))));
          } else if matches!(mode, SyncMode::Strict) && !node.is_done() {
            async_required = true;
            restored.push((depth, node));
          }
        }
        Err(EffectStep { id: sid, depth, entry: step_entry, disposer, owner, key, mut done_guard }) => {
          let mut node_children = Vec::new();
          while restored.last().is_some_and(|(ed, _)| *ed > depth) {
            if let Some((_, child)) = restored.pop() {
              node_children.push(child);
            }
          }
          let restored_store = match Self::run_sync_disposer(disposer, mode) {
            SyncDisposerResult::Ok => None,
            SyncDisposerResult::Err(e) => {
              err = err.or(Some(e));
              None
            }
            SyncDisposerResult::RestoreScopeStore(store) => {
              async_required = true;
              Some(InternalDisposer::ScopeStore(store))
            }
          };
          if restored_store.is_some() || !node_children.is_empty() {
            if let Some(node_entry) = step_entry {
              Self::restore_entry(&node_entry, node_children, restored_store, owner, key, &mut done_guard);
              restored.push((depth, node_entry));
            } else if let Some(root_entry) = entry {
              if let Some(e) = err.take() {
                node_children.push(Self::mk(false, Vec::new(), Some(InternalDisposer::User(DisposerFn::Sync(Box::new(move || Err(e))))), None, None, None));
              }
              Self::restore_entry(root_entry, node_children, restored_store, owner, key, done);
            }
          } else if detach {
            Self::detach_step(sid, owner, key);
          }
        }
      }
    }
    if async_required { Err(CoreError::AsyncDisposalRequired) } else { err.map_or(Ok(()), Err) }
  }
  pub(super) fn is_sync_disposable(self: &Arc<Self>, child_depth: Option<Option<usize>>) -> bool {
    if !self.has_async_subtree || (self.disposed.load(Ordering::SeqCst) && self.is_done()) {
      return true;
    }
    let mut stack = vec![Arc::clone(self)];
    while let Some(c) = stack.pop() {
      if !c.has_async_subtree || (c.disposed.load(Ordering::SeqCst) && c.is_done()) {
        continue;
      }
      if c.disposed.load(Ordering::SeqCst) {
        return false;
      }
      let cs = lock(&c.state);
      let ok = match (&cs.disposer, child_depth) {
        (Some(d), _) if d.is_sync() => true,
        (None, _) => true,
        (Some(InternalDisposer::ScopeStore(store)), _) => store.is_sync_disposable(),
        (Some(InternalDisposer::Override { binding, .. }), _) => !binding.has_dependents(),
        (Some(InternalDisposer::ChildFiber(child)), Some(depth)) => !depth.is_some_and(|d| d > 64) && cs.children.is_empty() && depth.is_none_or(|d| child.can_dispose_sync_tree(d + 1)),
        _ => false,
      };
      if !ok || (child_depth.is_some() && !cs.children.is_empty()) {
        return false;
      }
      stack.extend(cs.children.iter().cloned());
    }
    true
  }
  #[inline]
  pub(super) fn take_if_undisposed(&self, seq: bool) -> Option<EffectState> {
    (!self.disposed.swap(true, if seq { Ordering::SeqCst } else { Ordering::AcqRel })).then(|| std::mem::take(&mut *lock(&self.state)))
  }
  pub(super) fn dispose_sync_inner(self: &Arc<Self>, detach: bool, mode: &mut SyncMode<'_>) -> Result<(), CoreError> {
    if self.has_async_subtree && matches!(mode, SyncMode::Strict) && !self.is_sync_disposable(None) {
      return Err(CoreError::AsyncDisposalRequired);
    }
    self.take_if_undisposed(self.has_async_subtree).map_or(Ok(()), |state| {
      let mut done = self.done_guard();
      Self::run_sync_steps(self.id, state, detach, mode, Some(self), &mut done)
    })
  }
  fn begin_dispose_provider(svcs: &ServiceRegistryInner, binding: &Arc<ServiceBinding>) -> (bool, bool) {
    svcs.begin_unregister_binding(binding, binding.provider_fiber().is_ready())
  }
  async fn finish_provider_dispose(svcs: &ServiceRegistryInner, binding: &Arc<ServiceBinding>, inline_detach: Option<(Key, u64)>, had_deps: bool) {
    let _finish = DropGuard(Some(|| {
      if svcs.finish_unregister_binding(binding, inline_detach) {
        let key = binding.key_info();
        svcs.wake_contenders(key.name, key.realm);
      }
    }));
    if had_deps {
      binding.wait_dependents_empty().await;
    }
  }
  async fn dispose_provider(svcs: &ServiceRegistryInner, binding: &Arc<ServiceBinding>, inline_detach: Option<(Key, u64)>) {
    let (begun, had_deps) = Self::begin_dispose_provider(svcs, binding);
    if begun {
      Self::finish_provider_dispose(svcs, binding, inline_detach, had_deps).await;
    }
  }
  pub(super) async fn run_async_parts(id: u64, state: EffectState, detach: bool, user_timeout_owner: Option<Option<Fiber>>) -> Result<(), CoreError> {
    let EffectState { children, disposer, owner, key } = state;
    let mut stack: Vec<Result<Arc<EffectEntry>, EffectStep>> =
      std::iter::once(Err(EffectStep { id, depth: 0, entry: None, disposer, owner, key, done_guard: None })).chain(children.into_iter().map(Ok)).collect();
    let mut err = None;
    let mut user_deadline: Option<Deadline> = None;
    while let Some(frame) = stack.pop() {
      match frame {
        Ok(node) => {
          if let Some(EffectState { children, disposer, owner, key }) = node.take_if_undisposed(true) {
            let child_done = node.done_guard();
            stack.push(Err(EffectStep { id: node.id, depth: 0, entry: None, disposer, owner, key, done_guard: child_done }));
            stack.extend(children.into_iter().map(Ok));
          } else if !node.wait_done_or_rollback().await {
            stack.push(Ok(node));
          }
        }
        Err(EffectStep { id: sid, depth: _, entry: _, disposer, owner, key, done_guard: _child_done }) => {
          let res = match disposer {
            Some(InternalDisposer::User(DisposerFn::Async(f))) => match &user_timeout_owner {
              Some(owner_opt) => {
                let dl = *user_deadline.get_or_insert_with(|| owner_opt.as_ref().map_or_else(|| start_deadline(Some(DEFAULT_TIMEOUT)), |fiber| fiber.deadline(false)));
                run_before(dl, catch_async_res("async disposer", f)).await.unwrap_or_else(|d| Err(timeout_err_for(owner_opt.as_ref(), "dispose", d)))
              }
              None => catch_async_res("async disposer", f).await,
            },
            Some(InternalDisposer::Provider { svcs, binding }) => {
              Self::dispose_provider(&svcs, &binding, None).await;
              Ok(())
            }
            Some(InternalDisposer::Override { svcs, binding }) => {
              let (removed, had_deps) = svcs.unregister_override(&binding, binding.provider_fiber().is_ready());
              if removed && had_deps {
                binding.wait_dependents_empty().await;
              }
              Ok(())
            }
            Some(InternalDisposer::ChildFiber(fiber)) => {
              fiber.mark_disposed_and_cleanup().await;
              Ok(())
            }
            Some(InternalDisposer::ScopeStore(store)) => store.dispose().await,
            other => match Self::run_sync_disposer(other, &mut SyncMode::Strict) {
              SyncDisposerResult::Ok => Ok(()),
              SyncDisposerResult::Err(e) => Err(e),
              SyncDisposerResult::RestoreScopeStore(_) => Err(CoreError::AsyncDisposalRequired),
            },
          };
          if detach {
            Self::detach_step(sid, owner, key);
          }
          err = err.or_else(|| res.err());
        }
      }
    }
    err.map_or(Ok(()), Err)
  }
}

async fn spawn_tracked_dispose<F: Future<Output = Result<(), CoreError>> + Send + 'static>(owner_fiber: Option<&Fiber>, fut: F) -> Result<(), CoreError> {
  if let Ok(handle) = tokio::runtime::Handle::try_current() {
    let rt = owner_fiber.map(|f| {
      f.inner.root.runtime.active.fetch_add(1, Ordering::AcqRel);
      Arc::clone(&f.inner.root.runtime)
    });
    let (tx, rx) = oneshot::channel();
    handle.spawn(async move {
      let _rt_guard = rt.map(|t| DropGuard(Some(move || t.exit_work())));
      _ = tx.send(fut.await);
    });
    rx.await.unwrap_or(Ok(()))
  } else {
    Box::pin(fut).await
  }
}

trait SyncDispose: Send + Sync {
  fn dispose_sync(self: Arc<Self>);
}
impl SyncDispose for EffectEntry {
  #[inline]
  fn dispose_sync(self: Arc<Self>) {
    _ = Disposable { entry: self }.dispose_sync();
  }
}

trait ErrorReporter: Send + Sync {
  fn report_error(self: Arc<Self>, scope: &Scope, err: CoreError);
}
impl ErrorReporter for FiberInner {
  #[inline]
  fn report_error(self: Arc<Self>, scope: &Scope, err: CoreError) {
    Fiber { inner: self }.ctx().report_error_in_scope(scope, err);
  }
}

#[derive(Clone)]
pub(crate) struct WeakDisposable {
  entry: Weak<dyn SyncDispose>,
  fiber: Option<Weak<dyn ErrorReporter>>,
}
impl WeakDisposable {
  #[inline]
  pub(crate) fn dispose_sync(&self) {
    if let Some(entry) = self.entry.upgrade() {
      entry.dispose_sync();
    }
  }
  #[inline]
  pub(crate) fn report_error(&self, scope: &Scope, err: CoreError) -> bool {
    let Some(fiber) = self.fiber.as_ref().and_then(Weak::upgrade) else {
      return false;
    };
    fiber.report_error(scope, err);
    true
  }
}

#[derive(Clone)]
pub struct Disposable {
  pub(super) entry: Arc<EffectEntry>,
}
impl Disposable {
  #[inline]
  pub(crate) fn downgrade(&self) -> WeakDisposable {
    WeakDisposable { entry: Arc::downgrade(&self.entry) as Weak<dyn SyncDispose>, fiber: None }
  }
  #[inline]
  pub(crate) fn downgrade_with_fiber(&self, fiber: &Fiber) -> WeakDisposable {
    WeakDisposable { entry: Arc::downgrade(&self.entry) as Weak<dyn SyncDispose>, fiber: Some(Arc::downgrade(&fiber.inner) as Weak<dyn ErrorReporter>) }
  }
  #[inline]
  pub(crate) fn with_event_hook<R>(&self, f: impl FnOnce(&EventBus, &HookEntry) -> R) -> Option<R> {
    self.entry.with_event_hook(f)
  }
  pub fn id(&self) -> u64 {
    self.entry.id
  }
  #[inline]
  pub(crate) fn is_sync_disposable(&self) -> bool {
    self.entry.is_sync_disposable(None)
  }
  #[inline]
  pub(crate) fn detach_from_owner(&self) {
    self.entry.detach_from_owner();
  }
  pub fn dispose_sync(&self) -> Result<(), CoreError> {
    self.entry.dispose_sync_inner(true, &mut SyncMode::Strict)
  }
  pub async fn dispose(&self) -> Result<(), CoreError> {
    if !self.entry.has_async_subtree {
      return self.dispose_sync();
    }
    let mut p = loop {
      if let Some(p) = self.entry.take_if_undisposed(true) {
        break p;
      }
      if self.entry.wait_done_or_rollback().await {
        return Ok(());
      }
    };
    if p.children.is_empty()
      && matches!(p.disposer, Some(InternalDisposer::Provider { .. }))
      && let Some(InternalDisposer::Provider { svcs, binding }) = p.disposer.take()
    {
      let done = self.entry.done_guard();
      let inline_detach = p.owner.as_ref().is_some_and(|w| std::ptr::eq(w.as_ptr(), Arc::as_ptr(&binding.provider_fiber().inner))).then(|| p.key.map(|k| (k, self.entry.id))).flatten();
      let (begun, had_deps) = EffectEntry::begin_dispose_provider(&svcs, &binding);
      if !begun || !had_deps {
        if begun && svcs.finish_unregister_binding(&binding, inline_detach) {
          let key = binding.key_info();
          svcs.wake_contenders(key.name, key.realm);
        }
        if !begun || inline_detach.is_none() {
          EffectEntry::detach_step(self.entry.id, p.owner.take(), p.key.take());
        }
        return Ok(());
      }
      let owner_fiber = p.owner.as_ref().and_then(Weak::upgrade).map(|inner| Fiber { inner });
      let fallback_detach = inline_detach.is_none().then(|| (self.entry.id, p.owner.take(), p.key.take()));
      return spawn_tracked_dispose(owner_fiber.as_ref(), async move {
        let _done = done;
        EffectEntry::finish_provider_dispose(&svcs, &binding, inline_detach, true).await;
        if let Some((id, owner, key)) = fallback_detach {
          EffectEntry::detach_step(id, owner, key);
        }
        Ok(())
      })
      .await;
    }
    let owner_fiber = p.owner.as_ref().and_then(Weak::upgrade).map(|inner| Fiber { inner });
    let entry = Arc::clone(&self.entry);
    let owner_for_cleanup = owner_fiber.clone();
    spawn_tracked_dispose(owner_fiber.as_ref(), async move {
      let _done = entry.done_guard();
      EffectEntry::run_async_parts(entry.id, p, true, Some(owner_for_cleanup)).await
    })
    .await
  }
}

pub(crate) struct RuntimeTracker {
  pub(super) active: AtomicUsize,
  idle: Notify,
  handle: RwLock<Option<tokio::runtime::Handle>>,
}
impl Default for RuntimeTracker {
  fn default() -> Self {
    let rt = Self { active: AtomicUsize::new(0), idle: Notify::new(), handle: RwLock::new(None) };
    rt.capture_current();
    rt
  }
}
impl RuntimeTracker {
  #[inline]
  pub(super) fn capture_current(&self) {
    if let Ok(h) = tokio::runtime::Handle::try_current() {
      self.store_handle(&h);
    }
  }
  #[inline]
  fn store_handle(&self, h: &tokio::runtime::Handle) {
    #[cfg(not(target_family = "wasm"))]
    if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
      let same = read(&self.handle).as_ref().is_some_and(|cur| cur.id() == h.id());
      if !same {
        *write(&self.handle) = Some(h.clone());
      }
    }
    #[cfg(target_family = "wasm")]
    let _ = h;
  }
  #[cold]
  #[inline(never)]
  fn is_handle_alive(h: &tokio::runtime::Handle) -> bool {
    const PENDING: u8 = 0;
    const POLLED: u8 = 1;
    const CANCELLED: u8 = 2;
    struct Probe(Arc<std::sync::atomic::AtomicU8>);
    impl Future for Probe {
      type Output = ();
      fn poll(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<()> {
        self.0.store(POLLED, Ordering::Release);
        std::task::Poll::Ready(())
      }
    }
    impl Drop for Probe {
      fn drop(&mut self) {
        _ = self.0.compare_exchange(PENDING, CANCELLED, Ordering::AcqRel, Ordering::Acquire);
      }
    }
    let state = Arc::new(std::sync::atomic::AtomicU8::new(PENDING));
    drop(h.spawn(Probe(Arc::clone(&state))));
    state.load(Ordering::Acquire) != CANCELLED
  }
  #[inline]
  pub(super) fn handle(&self) -> Option<tokio::runtime::Handle> {
    if let Ok(h) = tokio::runtime::Handle::try_current() {
      self.store_handle(&h);
      return Some(h);
    }
    let cached = read(&self.handle).clone()?;
    if Self::is_handle_alive(&cached) {
      return Some(cached);
    }
    let mut g = write(&self.handle);
    if g.as_ref().is_some_and(|cur| cur.id() == cached.id()) {
      *g = None;
    }
    None
  }
  #[inline]
  pub(crate) async fn wait_idle(&self) {
    self.capture_current();
    if self.active.load(Ordering::Acquire) == 0 {
      return;
    }
    crate::utils::wait_notify_until(&self.idle, || self.active.load(Ordering::Acquire) == 0).await;
  }
  pub(super) fn exit_work(&self) {
    (self.active.fetch_sub(1, Ordering::AcqRel) == 1).then(|| self.idle.notify_waiters());
  }
  pub(super) fn try_spawn_work<F: Future<Output = ()> + Send + 'static>(&self, make: impl FnOnce() -> F) -> bool {
    let Some(h) = self.handle() else { return false };
    self.active.fetch_add(1, Ordering::AcqRel);
    h.spawn(make());
    true
  }
  pub(super) fn spawn(self: &Arc<Self>, fut: BoxFuture<'static, ()>) {
    let t = Arc::clone(self);
    _ = self.try_spawn_work(|| {
      let guard = DropGuard(Some(move || t.exit_work()));
      async move {
        let _g = guard;
        fut.await;
      }
    });
  }
}
