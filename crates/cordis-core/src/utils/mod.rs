use futures_util::{
  FutureExt,
  future::{BoxFuture, ready},
};
use std::{
  any::Any,
  collections::hash_map::RandomState,
  future::Future,
  hash::BuildHasher,
  panic::AssertUnwindSafe,
  sync::{Arc, LazyLock},
  time::Duration,
};

macro_rules! impl_default_new { ($($ty:ty),+ $(,)?) => { $(impl Default for $ty { fn default() -> Self { Self::new() } })+ }; }
macro_rules! impl_from { ($($src:ty => $dst:ty: |$v:ident| $body:expr;)+) => { $(impl From<$src> for $dst { fn from($v: $src) -> Self { $body } })+ }; }
macro_rules! impl_debug { ($($ty:ty: |$s:ident, $f:ident| $body:expr;)+) => { $(impl fmt::Debug for $ty { fn fmt(&self, $f: &mut fmt::Formatter<'_>) -> fmt::Result { let $s = self; $body } })+ }; }

mod abort;
pub(crate) mod chain;
mod collections;
mod error;
mod lru;

pub(crate) use abort::wait_with;
pub use abort::{AbortController, AbortSignal, AbortSubscription};
pub use collections::{CachePadded, FastBuildHasher, FastHasher, FastMap, FastSet};
pub(crate) use collections::{DirtyKeys, EffectLabel, IdPath, RealmMap, SingleOrMap, SmallArcMap, hash_str_const};
pub use error::{AggregateError, CoreError};
pub use lru::LruCache;

pub mod lock {
  use std::sync::{Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
  #[inline]
  pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
  }
  #[inline]
  pub fn into_inner<T>(m: Mutex<T>) -> T {
    m.into_inner().unwrap_or_else(PoisonError::into_inner)
  }
  #[inline]
  pub fn read<T>(l: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    l.read().unwrap_or_else(PoisonError::into_inner)
  }
  #[inline]
  pub fn write<T>(l: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    l.write().unwrap_or_else(PoisonError::into_inner)
  }
}

#[inline]
pub fn now_epoch_ms() -> u64 {
  std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

pub(crate) type AnyArc = Arc<dyn Any + Send + Sync>;
pub(crate) type Deadline = Option<(Duration, tokio::time::Instant)>;

pub(crate) const HASH_GOLDEN_RATIO: u64 = 0x9e37_79b9_7f4a_7c15;
pub(crate) const FAST_HASH_K: u64 = 0x517c_c1b7_2722_0a95;

#[inline]
fn random_hash_seed() -> u64 {
  RandomState::new().hash_one(HASH_GOLDEN_RATIO)
}

static UNIT_ARC: LazyLock<AnyArc> = LazyLock::new(|| Arc::new(()));
static HASH_SEED: LazyLock<u64> = LazyLock::new(random_hash_seed);
pub(crate) struct DropGuard<F: FnOnce()>(pub(crate) Option<F>);
impl<F: FnOnce()> Drop for DropGuard<F> {
  fn drop(&mut self) {
    self.0.take().into_iter().for_each(|f| f());
  }
}
trait MappedFuture<R>: Send + 'static {
  fn poll_mapped(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<R>;
}
impl<O: Send + 'static, Fut: Future<Output = Result<O, CoreError>> + Send + 'static> MappedFuture<Result<O, CoreError>> for Fut {
  #[inline]
  fn poll_mapped(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Result<O, CoreError>> {
    self.poll(cx)
  }
}
impl<O: Send + 'static, Fut: Future<Output = Result<O, CoreError>> + Send + 'static> MappedFuture<Option<Box<str>>> for Fut {
  #[inline]
  fn poll_mapped(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Option<Box<str>>> {
    match self.poll(cx) {
      std::task::Poll::Ready(Ok(_)) => std::task::Poll::Ready(None),
      std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Some(box_err_str(&e))),
      std::task::Poll::Pending => std::task::Poll::Pending,
    }
  }
}
impl<O: Send + 'static, Fut: Future<Output = Result<O, CoreError>> + Send + 'static> MappedFuture<Result<O, Box<CoreError>>> for Fut {
  #[inline]
  fn poll_mapped(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Result<O, Box<CoreError>>> {
    match self.poll(cx) {
      std::task::Poll::Ready(Ok(v)) => std::task::Poll::Ready(Ok(v)),
      std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Err(Box::new(e))),
      std::task::Poll::Pending => std::task::Poll::Pending,
    }
  }
}
pub(crate) struct CatchFuture<R> {
  fut: std::pin::Pin<Box<dyn MappedFuture<R>>>,
  name: &'static str,
  on_panic: fn(Box<dyn Any + Send>, &'static str) -> R,
}
impl<R> CatchFuture<R> {
  #[inline]
  pub(crate) fn as_mut(&mut self) -> std::pin::Pin<&mut Self> {
    std::pin::Pin::new(self)
  }
}
impl<R: 'static> Future for CatchFuture<R> {
  type Output = R;
  #[inline]
  fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<R> {
    match std::panic::catch_unwind(AssertUnwindSafe(|| self.fut.as_mut().poll_mapped(cx))) {
      Ok(poll) => poll,
      Err(p) => std::task::Poll::Ready((self.on_panic)(p, self.name)),
    }
  }
}
pub(crate) enum PollStep<T> {
  Ready(T),
  Pending(CatchFuture<T>),
}

pub(crate) async fn catch_future_panic<T>(ctx: &str, fut: impl Future<Output = Result<T, CoreError>>) -> Result<T, CoreError> {
  AssertUnwindSafe(fut).catch_unwind().await.unwrap_or_else(|p| Err(CoreError::from_panic(p, ctx)))
}
pub(crate) async fn wait_notify_until(notify: &tokio::sync::Notify, mut pred: impl FnMut() -> bool) {
  loop {
    let notified = notify.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    if pred() {
      return;
    }
    notified.await;
  }
}
#[cold]
#[inline(never)]
fn box_err_str(e: &CoreError) -> Box<str> {
  e.to_string().into_boxed_str()
}
#[cold]
#[inline(never)]
fn box_panic_str(p: Box<dyn Any + Send>, name: &'static str) -> Box<str> {
  CoreError::from_panic(p, name).to_string().into_boxed_str()
}
#[inline]
fn poll_async_with<R: Send + 'static, Fut: MappedFuture<R>>(
  name: &'static str, cx: &mut std::task::Context<'_>, f: impl FnOnce() -> Fut, on_panic: fn(Box<dyn Any + Send>, &'static str) -> R,
) -> PollStep<R> {
  std::panic::catch_unwind(AssertUnwindSafe(|| {
    let mut fut = Box::pin(f());
    match fut.as_mut().poll_mapped(cx) {
      std::task::Poll::Ready(val) => PollStep::Ready(val),
      std::task::Poll::Pending => PollStep::Pending(CatchFuture { fut, name, on_panic }),
    }
  }))
  .unwrap_or_else(|p| PollStep::Ready(on_panic(p, name)))
}
#[inline]
pub(crate) fn poll_async_unit<O: Send + 'static, Fut: Future<Output = Result<O, CoreError>> + Send + 'static>(
  name: &'static str, cx: &mut std::task::Context<'_>, f: impl FnOnce() -> Fut,
) -> PollStep<Option<Box<str>>> {
  poll_async_with(name, cx, f, |p, n| Some(box_panic_str(p, n)))
}
#[inline]
pub(crate) fn poll_async_res<O: Send + 'static, Fut: Future<Output = Result<O, CoreError>> + Send + 'static>(
  name: &'static str, cx: &mut std::task::Context<'_>, f: impl FnOnce() -> Fut,
) -> PollStep<Result<O, CoreError>> {
  poll_async_with(name, cx, f, |p, n| Err(CoreError::from_panic(p, n)))
}
#[inline]
pub(crate) fn poll_async_box_err<R: Send + 'static, Fut: Future<Output = Result<R, CoreError>> + Send + 'static>(
  name: &'static str, cx: &mut std::task::Context<'_>, f: impl FnOnce() -> Fut,
) -> PollStep<Result<R, Box<CoreError>>> {
  poll_async_with(name, cx, f, |p, n| Err(Box::new(CoreError::from_panic(p, n))))
}
#[inline]
pub(crate) fn await_poll_step<T: 'static>(f: impl FnOnce(&mut std::task::Context<'_>) -> PollStep<T>) -> impl Future<Output = T> {
  let mut st: Result<Option<_>, CatchFuture<T>> = Ok(Some(f));
  std::future::poll_fn(move |cx| match &mut st {
    Err(fut) => fut.as_mut().poll(cx),
    Ok(init) => match init.take().map(|f| f(cx)) {
      Some(PollStep::Ready(v)) => std::task::Poll::Ready(v),
      Some(PollStep::Pending(fut)) => (st = Err(fut), std::task::Poll::Pending).1,
      None => std::task::Poll::Pending,
    },
  })
}
#[inline]
pub(crate) fn unit_arc() -> AnyArc {
  Arc::clone(&UNIT_ARC)
}
#[inline]
pub(crate) fn hash_seed() -> u64 {
  *HASH_SEED
}
pub(crate) fn catch_sync<T>(ctx: &str, f: impl FnOnce() -> Result<T, CoreError>) -> Result<T, CoreError> {
  std::panic::catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|p| Err(CoreError::from_panic(p, ctx)))
}
pub(crate) fn catch_async_call<O: Send + 'static, Fut: Future<Output = Result<O, CoreError>> + Send + 'static>(
  name: &'static str, f: impl FnOnce() -> Fut,
) -> BoxFuture<'static, Result<O, CoreError>> {
  match catch_sync(name, || Ok(f())) {
    Ok(fut) => Box::pin(catch_future_panic(name, fut)),
    Err(e) => Box::pin(ready(Err(e))),
  }
}
pub(crate) async fn catch_async_res<T, Fut: Future<Output = Result<T, CoreError>>>(ctx: &str, f: impl FnOnce() -> Fut) -> Result<T, CoreError> {
  catch_future_panic(ctx, catch_sync(ctx, || Ok(f()))?).await
}
pub(crate) fn start_deadline(d: Option<Duration>) -> Deadline {
  d.filter(|d| !d.is_zero()).and_then(|d| tokio::runtime::Handle::try_current().ok().and_then(|_| tokio::time::Instant::now().checked_add(d).map(|at| (d, at))))
}
pub(crate) fn finish_agg<T>(event: &str, ok: T, errors: Vec<String>) -> Result<T, AggregateError> {
  if errors.is_empty() { Ok(ok) } else { Err(AggregateError::new(event, errors)) }
}
pub(crate) fn into_any_arc<C: Any + Send + Sync + 'static>(config: C) -> AnyArc {
  let mut opt = Some(config);
  if let Some(arc) = (&mut opt as &mut dyn Any).downcast_mut::<Option<AnyArc>>().and_then(Option::take) {
    return arc;
  }
  opt.map_or_else(unit_arc, |c| Arc::new(c))
}
pub(crate) async fn run_before<F: Future>(deadline: Deadline, fut: F) -> Result<F::Output, Duration> {
  match deadline {
    Some((total, at)) => tokio::time::timeout_at(at, fut).await.map_err(|_| total),
    None => Ok(fut.await),
  }
}
