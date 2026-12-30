use super::super::Res;
use crate::protocol::HttpError;
use futures_util::future::Either;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::Poll;
use std::time::Duration;
use tokio::{sync::Notify, time::Instant};

#[derive(Default)]
pub(super) struct DeadlineState {
  depth: AtomicUsize,
  extra_ns: AtomicU64,
  notify: Notify,
}

#[derive(Clone, Default)]
pub(super) struct RequestDeadline {
  pub(super) timeout_ms: u64,
  pub(super) base: Option<Instant>,
  pub(super) state: Option<Arc<DeadlineState>>,
}

impl RequestDeadline {
  pub(super) fn from_ms(ms: u64, pausable: bool) -> Self {
    if ms == 0 { Self::default() } else { Self { timeout_ms: ms, base: Some(Instant::now() + Duration::from_millis(ms)), state: pausable.then(Default::default) } }
  }

  pub(super) fn to_pausable(&self) -> Self {
    if self.timeout_ms > 0 && self.state.is_none() {
      Self { timeout_ms: self.timeout_ms, base: self.base.or_else(|| Some(Instant::now() + Duration::from_millis(self.timeout_ms))), state: Some(Default::default()) }
    } else {
      self.clone()
    }
  }

  pub(super) fn effective(&self) -> Option<Instant> {
    let base = self.base.or_else(|| (self.timeout_ms > 0).then(|| Instant::now() + Duration::from_millis(self.timeout_ms)))?;
    let extra = self.state.as_ref().map_or(0, |s| s.extra_ns.load(Ordering::Acquire));
    Some(if extra == 0 { base } else { base + Duration::from_nanos(extra) })
  }
}

#[inline]
pub(super) fn deadline_expired(deadline: Option<Instant>) -> bool {
  deadline.is_some_and(|d| Instant::now() >= d)
}

#[inline]
pub(super) async fn with_deadline<T>(deadline: Option<Instant>, fut: impl Future<Output = Res<T>>) -> Res<T> {
  if let Some(dl) = deadline { with_lazy_sleep(fut, || tokio::time::sleep_until(dl)).await } else { fut.await }
}

#[inline]
pub(super) async fn with_dl<T>(dl: &mut RequestDeadline, fut: impl Future<Output = Res<T>>) -> Res<T> {
  if dl.timeout_ms == 0 {
    fut.await
  } else if dl.state.is_none() {
    with_lazy_sleep(fut, || tokio::time::sleep_until(*dl.base.get_or_insert_with(|| Instant::now() + Duration::from_millis(dl.timeout_ms)))).await
  } else {
    with_pausable_deadline(dl, fut).await
  }
}

#[inline]
async fn with_lazy_sleep<T>(fut: impl Future<Output = Res<T>>, mut make_sleep: impl FnMut() -> tokio::time::Sleep) -> Res<T> {
  futures_util::pin_mut!(fut);
  let mut sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;
  std::future::poll_fn(|cx| match fut.as_mut().poll(cx) {
    Poll::Ready(res) => Poll::Ready(res),
    Poll::Pending if sleep.get_or_insert_with(|| Box::pin(make_sleep())).as_mut().poll(cx).is_ready() => Poll::Ready(Err(HttpError::new(408, Some("Request Timeout")).into())),
    Poll::Pending => Poll::Pending,
  })
  .await
}

pub(super) async fn with_route_timeout<T>(override_ms: Option<u64>, dl: &RequestDeadline, fut: impl Future<Output = Res<T>>) -> Res<T> {
  let Some(ms) = override_ms else {
    return match (&dl.state, dl.base) {
      (None, Some(base)) => with_deadline(Some(base), fut).await,
      (None, None) if dl.timeout_ms > 0 => with_lazy_sleep(fut, || tokio::time::sleep(Duration::from_millis(dl.timeout_ms))).await,
      (None, None) => fut.await,
      (Some(st), _) if st.depth.load(Ordering::Acquire) > 0 => fut.await,
      _ => with_pausable_deadline(dl, fut).await,
    };
  };
  struct PauseGuard<'a>(Option<(&'a DeadlineState, Option<Instant>)>);
  impl Drop for PauseGuard<'_> {
    fn drop(&mut self) {
      if let Some((st, started)) = self.0
        && st.depth.fetch_sub(1, Ordering::AcqRel) == 1
      {
        if let Some(s) = started {
          st.extra_ns.fetch_add(s.elapsed().as_nanos().min(u64::MAX as u128) as u64, Ordering::AcqRel);
        }
        st.notify.notify_waiters();
      }
    }
  }
  let _guard = PauseGuard(dl.state.as_deref().map(|st| {
    let first = st.depth.fetch_add(1, Ordering::AcqRel) == 0;
    if first {
      st.notify.notify_waiters();
    }
    (st, first.then(Instant::now))
  }));
  if ms == 0 { fut.await } else { with_lazy_sleep(fut, || tokio::time::sleep(Duration::from_millis(ms))).await }
}

async fn with_pausable_deadline<T>(dl: &RequestDeadline, fut: impl Future<Output = Res<T>>) -> Res<T> {
  let Some(st) = dl.state.as_deref() else { return with_deadline(dl.effective(), fut).await };
  let timer = async {
    loop {
      let mut notified = std::pin::pin!(st.notify.notified());
      notified.as_mut().enable();
      if st.depth.load(Ordering::Acquire) > 0 {
        notified.await;
      } else {
        let Some(target) = dl.effective() else { return std::future::pending().await };
        let Some(rem) = target.checked_duration_since(Instant::now()) else { return };
        bail_if!(tokio::time::timeout(rem, notified).await.is_err() && st.depth.load(Ordering::Acquire) == 0 && dl.effective().is_some_and(|t| Instant::now() >= t));
      }
    }
  };
  futures_util::pin_mut!(fut, timer);
  match futures_util::future::select(fut, timer).await {
    Either::Left((res, _)) => res,
    Either::Right(_) => Err(HttpError::new(408, Some("Request Timeout")).into()),
  }
}

pub(super) async fn with_route_timeout_mut<T>(override_ms: Option<u64>, dl: &mut RequestDeadline, fut: impl Future<Output = Res<T>>) -> Res<T> {
  if override_ms.is_none() && dl.state.is_none() { with_dl(dl, fut).await } else { with_route_timeout(override_ms, dl, fut).await }
}
