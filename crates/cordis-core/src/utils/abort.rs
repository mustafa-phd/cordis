use super::{CoreError, DropGuard, FastMap, lock::lock};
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
};
use tokio::sync::{oneshot, watch};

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

pub(crate) struct AbortInner {
  aborted: AtomicBool,
  tx: watch::Sender<Option<Option<String>>>,
  listeners: Mutex<FastMap<u64, AbortListener>>,
}
impl AbortInner {
  pub(crate) fn new(aborted: bool) -> Arc<Self> {
    Arc::new(Self { aborted: AtomicBool::new(aborted), tx: watch::channel(aborted.then_some(None)).0, listeners: Mutex::new(FastMap::default()) })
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
  pub(crate) inner: Arc<AbortInner>,
}
impl AbortSignal {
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
    (listener(&self.reason().unwrap_or_else(|| "aborted".to_owned())), AbortSubscription { inner: None, id: 0 }).1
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
