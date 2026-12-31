use super::{CoreError, DropGuard, FastMap, FastSet, lock::lock};
use crate::fiber::Disposable;
use futures_util::future::{BoxFuture, Either, ready};
use std::{
  fmt,
  future::Future,
  panic::AssertUnwindSafe,
  sync::{
    Arc, Mutex, Weak,
    atomic::{AtomicBool, AtomicU64, Ordering},
  },
  time::Duration,
};
use tokio::{
  sync::{oneshot, watch},
  task::AbortHandle,
};

type AbortListener = Box<dyn FnOnce(&str) + Send>;
static NEXT_ABORT_ID: AtomicU64 = AtomicU64::new(1);

fn abort_err(sig: &AbortSignal) -> CoreError {
  sig.reason().map_or(CoreError::Aborted, CoreError::Custom)
}
pub(crate) fn wait_with<T: Send + 'static>(
  signal: Option<AbortSignal>, reg: impl FnOnce(Mutex<Option<oneshot::Sender<T>>>) -> Result<Disposable, CoreError>,
) -> BoxFuture<'static, Result<T, CoreError>> {
  if let Some(sig) = signal.as_ref().filter(|s| s.is_aborted()) {
    return Box::pin(ready(Err(abort_err(sig))));
  }
  let (tx, rx) = oneshot::channel();
  let d = match reg(Mutex::new(Some(tx))) {
    Ok(d) => d,
    Err(e) => return Box::pin(ready(Err(e))),
  };
  let guard = DropGuard(Some(move || drop(d.dispose_sync())));
  Box::pin(async move {
    let _guard = guard;
    match signal {
      Some(sig) => match futures_util::future::select(rx, std::pin::pin!(sig.aborted())).await {
        Either::Left((res, _)) => res.map_err(|_| CoreError::Disposed),
        Either::Right(((), _)) => Err(abort_err(&sig)),
      },
      None => rx.await.map_err(|_| CoreError::Disposed),
    }
  })
}

enum TimerHandle {
  Tokio(AbortHandle),
  #[cfg(not(target_family = "wasm"))]
  Thread(std::thread::Thread),
}
impl TimerHandle {
  fn cancel(self) {
    match self {
      Self::Tokio(h) => h.abort(),
      #[cfg(not(target_family = "wasm"))]
      Self::Thread(t) => t.unpark(),
    }
  }
}

#[derive(Default)]
struct AbortCleanup {
  timer: Option<TimerHandle>,
  subs: Vec<AbortSubscription>,
  sources: Vec<AbortSignal>,
}
impl AbortCleanup {
  fn clear(self) {
    if let Some(timer) = self.timer {
      timer.cancel();
    }
    drop(self.subs);
    drop(self.sources);
  }
}

struct AbortInner {
  aborted: AtomicBool,
  tx: watch::Sender<Option<Option<String>>>,
  listeners: Mutex<FastMap<u64, AbortListener>>,
  cleanup: Mutex<AbortCleanup>,
}
impl AbortInner {
  fn new(aborted: bool) -> Arc<Self> {
    if aborted {
      Self::new_aborted(None)
    } else {
      Arc::new(Self { aborted: AtomicBool::new(false), tx: watch::channel(None).0, listeners: Mutex::new(FastMap::default()), cleanup: Mutex::new(AbortCleanup::default()) })
    }
  }
  fn new_aborted(reason: Option<String>) -> Arc<Self> {
    Arc::new(Self { aborted: AtomicBool::new(true), tx: watch::channel(Some(reason)).0, listeners: Mutex::new(FastMap::default()), cleanup: Mutex::new(AbortCleanup::default()) })
  }
}
impl Drop for AbortInner {
  fn drop(&mut self) {
    std::mem::take(&mut *lock(&self.cleanup)).clear();
  }
}

#[must_use = "dropping an AbortSubscription unregisters the abort listener; call `.detach()` to keep it registered"]
pub struct AbortSubscription {
  inner: Option<Weak<AbortInner>>,
  id: u64,
}
impl AbortSubscription {
  pub fn detach(mut self) {
    self.inner = None;
  }
}
impl Drop for AbortSubscription {
  fn drop(&mut self) {
    self.inner.take().and_then(|w| w.upgrade()).map(|i| lock(&i.listeners).remove(&self.id));
  }
}

#[derive(Clone)]
pub struct AbortSignal {
  inner: Arc<AbortInner>,
}
impl AbortSignal {
  pub(crate) fn new(aborted: bool) -> Self {
    Self { inner: AbortInner::new(aborted) }
  }
  pub fn abort() -> Self {
    Self { inner: AbortInner::new_aborted(None) }
  }
  pub fn abort_with_reason(reason: impl Into<String>) -> Self {
    Self { inner: AbortInner::new_aborted(Some(reason.into())) }
  }
  pub fn timeout(duration: Duration) -> Self {
    if duration.is_zero() {
      return Self::abort_with_reason("timeout");
    }
    let inner = AbortInner::new(false);
    let weak = Arc::downgrade(&inner);
    let timer = if let Ok(rt) = tokio::runtime::Handle::try_current() {
      Some(TimerHandle::Tokio(
        rt.spawn(async move {
          tokio::time::sleep(duration).await;
          if let Some(inner) = weak.upgrade() {
            Self { inner }.trigger(Some("timeout".to_owned()));
          }
        })
        .abort_handle(),
      ))
    } else {
      #[cfg(not(target_family = "wasm"))]
      {
        std::time::Instant::now().checked_add(duration).and_then(|deadline| {
          std::thread::Builder::new()
            .spawn(move || {
              loop {
                if weak.strong_count() == 0 {
                  return;
                }
                let now = std::time::Instant::now();
                if now >= deadline {
                  if let Some(inner) = weak.upgrade() {
                    Self { inner }.trigger(Some("timeout".to_owned()));
                  }
                  return;
                }
                std::thread::park_timeout(deadline - now);
              }
            })
            .ok()
            .map(|h| TimerHandle::Thread(h.thread().clone()))
        })
      }
      #[cfg(target_family = "wasm")]
      {
        None
      }
    };
    if let Some(timer) = timer {
      let mut cleanup = lock(&inner.cleanup);
      if !inner.aborted.load(Ordering::SeqCst) {
        cleanup.timer = Some(timer);
      } else {
        drop(cleanup);
        timer.cancel();
      }
    }
    Self { inner }
  }
  pub fn any(signals: impl IntoIterator<Item = Self>) -> Self {
    let (mut unique, mut seen) = (Vec::new(), FastSet::<usize>::default());
    for sig in signals {
      if sig.is_aborted() {
        return sig;
      }
      if seen.insert(Arc::as_ptr(&sig.inner) as usize) {
        unique.push(sig);
      }
    }
    if unique.len() <= 1 {
      return unique.pop().unwrap_or_else(|| Self { inner: AbortInner::new(false) });
    }
    let inner = AbortInner::new(false);
    let mut subs = Vec::with_capacity(unique.len());
    for sig in &unique {
      if inner.aborted.load(Ordering::SeqCst) {
        break;
      }
      let (src, dst) = (Arc::downgrade(&sig.inner), Arc::downgrade(&inner));
      subs.push(sig.on_abort_with_reason_scoped(move |r| {
        if let Some(target) = dst.upgrade() {
          let reason = src.upgrade().map_or_else(|| Some(r.to_owned()), |s| Self { inner: s }.reason());
          Self { inner: target }.trigger(reason);
        }
      }));
    }
    if !inner.aborted.load(Ordering::SeqCst) {
      let mut cleanup = lock(&inner.cleanup);
      if !inner.aborted.load(Ordering::SeqCst) {
        (cleanup.subs, cleanup.sources) = (subs, unique);
        drop(cleanup);
        return Self { inner };
      }
    }
    Self { inner }
  }
  pub fn is_aborted(&self) -> bool {
    self.inner.aborted.load(Ordering::SeqCst)
  }
  pub fn reason(&self) -> Option<String> {
    self.inner.tx.borrow().as_ref().and_then(Clone::clone)
  }
  pub fn listener_count(&self) -> usize {
    lock(&self.inner.listeners).len()
  }
  pub fn ptr_eq(&self, other: &Self) -> bool {
    Arc::ptr_eq(&self.inner, &other.inner)
  }
  pub fn on_abort_scoped<F: FnOnce() + Send + 'static>(&self, l: F) -> AbortSubscription {
    self.register(Box::new(move |_| l()))
  }
  pub fn on_abort_with_reason_scoped<F: FnOnce(&str) + Send + 'static>(&self, l: F) -> AbortSubscription {
    self.register(Box::new(l))
  }
  pub fn on_abort<F: FnOnce() + Send + 'static>(&self, l: F) {
    self.on_abort_scoped(l).detach();
  }
  pub fn aborted(&self) -> impl Future<Output = ()> + Send + 'static {
    let inner = Arc::clone(&self.inner);
    async move {
      if !inner.aborted.load(Ordering::SeqCst) {
        _ = inner.tx.subscribe().wait_for(Option::is_some).await;
      }
    }
  }
  pub fn aborted_with_reason(&self) -> impl Future<Output = String> + Send + 'static {
    let (fut, sig) = (self.aborted(), self.clone());
    async move {
      fut.await;
      sig.reason().unwrap_or_else(|| "aborted".to_owned())
    }
  }
  fn register(&self, listener: AbortListener) -> AbortSubscription {
    if !self.is_aborted() {
      let mut map = lock(&self.inner.listeners);
      if !self.is_aborted() {
        let id = NEXT_ABORT_ID.fetch_add(1, Ordering::Relaxed);
        return (map.insert(id, listener), AbortSubscription { inner: Some(Arc::downgrade(&self.inner)), id }).1;
      }
    }
    let r = self.reason().unwrap_or_else(|| "aborted".to_owned());
    _ = std::panic::catch_unwind(AssertUnwindSafe(move || listener(&r)));
    AbortSubscription { inner: None, id: 0 }
  }
  pub(crate) fn trigger(&self, reason: Option<String>) {
    let mut resolved = None;
    self.inner.tx.send_if_modified(|slot| {
      slot.is_none() && {
        resolved = Some(reason.as_deref().unwrap_or("aborted").to_owned());
        (*slot = Some(reason), self.inner.aborted.store(true, Ordering::SeqCst), true).2
      }
    });
    if let Some(r) = resolved {
      std::mem::take(&mut *lock(&self.inner.cleanup)).clear();
      let ls: Vec<_> = lock(&self.inner.listeners).drain().collect();
      ls.into_iter().for_each(|(_, l)| _ = std::panic::catch_unwind(AssertUnwindSafe(|| l(&r))));
    }
  }
}

#[derive(Clone, Debug)]
pub struct AbortController {
  signal: AbortSignal,
}
impl_default_new!(AbortController);
impl AbortController {
  pub fn new() -> Self {
    Self { signal: AbortSignal { inner: AbortInner::new(false) } }
  }
  pub fn signal(&self) -> AbortSignal {
    self.signal.clone()
  }
  pub fn is_aborted(&self) -> bool {
    self.signal.is_aborted()
  }
  pub fn abort(&self) {
    self.signal.trigger(None);
  }
  pub fn abort_with_reason(&self, r: impl Into<String>) {
    self.signal.trigger(Some(r.into()));
  }
}

impl_debug! {
  AbortSubscription: |s, f| f.debug_struct("AbortSubscription").field("active", &s.inner.is_some()).field("id", &s.id).finish();
  AbortSignal: |s, f| f.debug_struct("AbortSignal").field("aborted", &s.is_aborted()).finish();
}
