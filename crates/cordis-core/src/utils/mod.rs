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
};

macro_rules! impl_default_new { ($($ty:ty),+ $(,)?) => { $(impl Default for $ty { fn default() -> Self { Self::new() } })+ }; }
macro_rules! impl_from { ($($src:ty => $dst:ty: |$v:ident| $body:expr;)+) => { $(impl From<$src> for $dst { fn from($v: $src) -> Self { $body } })+ }; }
macro_rules! impl_debug { ($($ty:ty: |$s:ident, $f:ident| $body:expr;)+) => { $(impl fmt::Debug for $ty { fn fmt(&self, $f: &mut fmt::Formatter<'_>) -> fmt::Result { let $s = self; $body } })+ }; }

mod abort;
mod chain;
mod collections;
mod error;
mod lru;

pub use abort::{AbortController, AbortSignal, AbortSubscription};
pub use collections::{CachePadded, FastBuildHasher, FastHasher, FastMap, FastSet};
pub use error::{AggregateError, CoreError};
pub use lru::LruCache;
pub(crate) use {
  chain::{Chain, Key},
  collections::{EffectLabel, IdPath, RealmMap, SingleOrMap, hash_str_const},
  error::fmt_pending_reasons,
};

pub mod lock {
  use std::sync::{Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard, TryLockError};
  #[inline]
  pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
  }
  #[inline]
  pub fn try_lock<T>(m: &Mutex<T>) -> Option<MutexGuard<'_, T>> {
    match m.try_lock() {
      Ok(g) => Some(g),
      Err(TryLockError::Poisoned(p)) => Some(p.into_inner()),
      Err(TryLockError::WouldBlock) => None,
    }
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
  #[inline]
  pub fn try_write<T>(l: &RwLock<T>) -> Option<RwLockWriteGuard<'_, T>> {
    match l.try_write() {
      Ok(g) => Some(g),
      Err(TryLockError::Poisoned(p)) => Some(p.into_inner()),
      Err(TryLockError::WouldBlock) => None,
    }
  }
}

#[inline]
pub fn now_epoch_ms() -> u64 {
  std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

pub(crate) type AnyArc = Arc<dyn Any + Send + Sync>;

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

async fn catch_future_panic<T>(ctx: &str, fut: impl Future<Output = Result<T, CoreError>>) -> Result<T, CoreError> {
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
#[inline]
pub(crate) fn unit_arc() -> AnyArc {
  Arc::clone(&UNIT_ARC)
}
#[inline]
fn hash_seed() -> u64 {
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
pub(crate) fn into_any_arc<C: Any + Send + Sync + 'static>(config: C) -> AnyArc {
  let mut opt = Some(config);
  if let Some(arc) = (&mut opt as &mut dyn Any).downcast_mut::<Option<AnyArc>>().and_then(Option::take) {
    return arc;
  }
  opt.map_or_else(unit_arc, |c| Arc::new(c))
}
