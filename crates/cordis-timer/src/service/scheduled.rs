use super::{is_context_live, poll_chunk, sleep_until_or_wake, split_chunk};
use cordis_core::{AbortSignal, AbortSubscription, Context, lock::lock};
use std::sync::{Arc, Mutex, atomic::*};
use std::{fmt, time::Duration};
use tokio::{runtime::Handle, sync::Notify, time::Instant};

type InnerState<T> = (Option<T>, Option<(Option<Instant>, Duration)>, Option<Instant>, Option<AbortSubscription>);

struct ScheduledInner<T> {
  ctx: Context,
  signal: AbortSignal,
  delay: Duration,
  trailing: Option<bool>,
  disposed: AtomicBool,
  notify: Notify,
  callback: Arc<dyn Fn(T) + Send + Sync>,
  state: Mutex<InnerState<T>>,
}
impl<T: Send + 'static> ScheduledInner<T> {
  fn is_live(&self) -> bool {
    !self.signal.is_aborted() && is_context_live(&self.ctx)
  }
  fn dispose_inner(&self) {
    self.disposed.store(true, Ordering::Release);
    let mut st = lock(&self.state);
    st.1 = None;
    let dropped = (st.0.take(), st.3.take());
    drop(st);
    self.notify.notify_waiters();
    drop(dropped);
  }
  fn arm(self: &Arc<Self>, st: &mut InnerState<T>, delay: Duration, resched: bool) -> bool {
    if st.1.is_some() {
      resched.then(|| st.1 = Some(split_chunk(Instant::now(), delay)));
      return true;
    }
    let Ok(rt) = Handle::try_current() else { return false };
    st.1 = Some(split_chunk(Instant::now(), delay));
    let inner = Arc::clone(self);
    rt.spawn(async move {
      loop {
        let step = {
          let mut st = lock(&inner.state);
          ret_if!(inner.disposed.load(Ordering::Acquire) || !inner.is_live(), st.1 = None);
          let Some((dl, rem)) = st.1.as_mut() else { return };
          let now = Instant::now();
          poll_chunk(now, dl, rem).ok_or_else(|| {
            st.1 = None;
            inner.trailing.is_some().then(|| st.2 = Some(now));
            st.0.take()
          })
        };
        let Ok(dl) = step else {
          if let Some(a) = step.unwrap_err() {
            (inner.callback)(a);
          }
          return;
        };
        sleep_until_or_wake(Some(dl), &inner.signal, &inner.notify, || inner.disposed.load(Ordering::Acquire) || !inner.is_live()).await;
      }
    });
    true
  }
}

/// Cloneable, fiber-scoped handle returned by [`super::TimerService::debounce_in`] and [`super::TimerService::throttle_in`].
pub struct ScheduledHandle<T>(Arc<ScheduledInner<T>>);
impl<T> Clone for ScheduledHandle<T> {
  fn clone(&self) -> Self {
    Self(Arc::clone(&self.0))
  }
}
impl<T: Send + 'static> fmt::Debug for ScheduledHandle<T> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ScheduledHandle").field("delay", &self.0.delay).field("disposed", &self.is_disposed()).finish()
  }
}
impl<T: Send + 'static> ScheduledHandle<T> {
  pub(super) fn new<F: Fn(T) + Send + Sync + 'static>(ctx: &Context, delay: Duration, trailing: Option<bool>, cb: F) -> Self {
    let signal = ctx.fiber().signal();
    let live = !signal.is_aborted() && is_context_live(ctx);
    let inner = Arc::new(ScheduledInner {
      ctx: ctx.clone(),
      signal: signal.clone(),
      delay,
      trailing,
      disposed: AtomicBool::new(!live),
      notify: Notify::new(),
      callback: Arc::new(cb),
      state: Mutex::new((None, None, None, None)),
    });
    if live {
      let weak = Arc::downgrade(&inner);
      let sub = signal.on_abort_scoped(move || drop(weak.upgrade().inspect(|i| i.dispose_inner())));
      lock(&inner.state).3 = (!inner.disposed.load(Ordering::Acquire)).then_some(sub);
      (!inner.is_live()).then(|| inner.dispose_inner());
    }
    Self(inner)
  }
  pub fn call(&self, arg: T) {
    ret_if!(self.is_disposed(), self.0.dispose_inner());
    let mut st = lock(&self.0.state);
    ret_if!(self.is_disposed(), {
      drop(st);
      self.0.dispose_inner();
    });
    let arm = match self.0.trailing {
      None => Some((self.0.delay, true)),
      Some(trailing) => {
        let now = Instant::now();
        let rem = st.2.map_or(Duration::ZERO, |last| self.0.delay.saturating_sub(now.saturating_duration_since(last)));
        if rem.is_zero() {
          (st.2, st.1) = (Some(now), None);
          let old = st.0.take();
          drop(st);
          self.0.notify.notify_waiters();
          drop(old);
          return (self.0.callback)(arg);
        }
        trailing.then_some((rem, false))
      }
    };
    let dropped = match arm {
      Some((d, resched)) if self.0.arm(&mut st, d, resched) => (st.0.replace(arg), None),
      Some(_) => (st.0.take(), Some(arg)),
      None => (None, Some(arg)),
    };
    drop(st);
    drop(dropped);
  }
  pub fn cancel(&self) {
    self.0.dispose_inner();
  }
  pub fn dispose(&self) {
    self.cancel();
  }
  pub fn is_disposed(&self) -> bool {
    self.0.disposed.load(Ordering::Acquire) || !self.0.is_live()
  }
}
