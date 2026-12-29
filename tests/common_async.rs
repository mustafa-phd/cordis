#![forbid(unsafe_code)]
#![allow(dead_code)]

#[cfg(not(target_arch = "wasm32"))]
mod imp {
  use std::future::Future;
  use std::sync::Mutex;
  use std::time::Duration;

  use tokio::sync::{Notify, oneshot};

  /// Deterministically waits until `pred()` returns `true` by pinning `notify.notified()` and
  /// registering the waiter via `enable()` before checking the predicate, preventing lost wakeups.
  pub(crate) async fn wait_notified(notify: &Notify, timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    tokio::time::timeout(timeout, async {
      loop {
        let notified = notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if pred() {
          return true;
        }
        notified.await;
      }
    })
    .await
    .unwrap_or(false)
  }

  /// Like `wait_notified`, panicking with `msg` if `timeout` elapses before `pred()` becomes true.
  pub(crate) async fn wait_notified_or_panic(notify: &Notify, timeout: Duration, pred: impl FnMut() -> bool, msg: &str) {
    assert!(wait_notified(notify, timeout, pred).await, "{msg}");
  }

  /// Polls `condition()` every `poll_interval` up to `timeout`, returning `true` once satisfied.
  pub(crate) async fn poll_until(timeout: Duration, poll_interval: Duration, mut condition: impl FnMut() -> bool) -> bool {
    tokio::time::timeout(timeout, async {
      let mut ticker = tokio::time::interval(poll_interval);
      ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
      loop {
        ticker.tick().await;
        if condition() {
          return;
        }
      }
    })
    .await
    .is_ok()
  }

  /// Polls `check()` every `poll_interval` up to `timeout`, invoking `nudge(seq)` after each
  /// unsatisfied poll until `check()` returns `true` or `timeout` elapses.
  pub(crate) async fn poll_until_with_nudge(timeout: Duration, poll_interval: Duration, mut check: impl FnMut() -> bool, mut nudge: impl FnMut(u32)) -> bool {
    let mut seq = 0u32;
    tokio::time::timeout(timeout, async {
      let mut tick = tokio::time::interval(poll_interval);
      tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
      loop {
        tick.tick().await;
        if check() {
          return true;
        }
        seq += 1;
        nudge(seq);
      }
    })
    .await
    .unwrap_or(false)
  }

  /// Awaits `fut` with a 5-second timeout, panicking with `msg` on timeout.
  pub(crate) async fn timed<F: Future>(fut: F, msg: &str) -> F::Output {
    tokio::time::timeout(Duration::from_secs(5), fut).await.expect(msg)
  }

  /// Creates a one-shot readiness callback and receiver pair for `Watcher::on_ready` style hooks.
  pub(crate) fn ready_signal() -> (impl Fn() + Send + Sync + 'static, oneshot::Receiver<()>) {
    let (tx, rx) = oneshot::channel::<()>();
    let cell = Mutex::new(Some(tx));
    let signal = move || {
      if let Ok(mut guard) = cell.lock()
        && let Some(sender) = guard.take()
      {
        let _ = sender.send(());
      }
    };
    (signal, rx)
  }

  /// Awaits a readiness receiver created by `ready_signal()` with `timeout`.
  pub(crate) async fn wait_ready(timeout: Duration, rx: oneshot::Receiver<()>, label: &str) {
    tokio::time::timeout(timeout, rx).await.unwrap_or_else(|_| panic!("timed out waiting for {label} readiness")).expect("watcher ready channel closed before readiness");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[allow(unused_imports)]
pub(crate) use imp::{poll_until, poll_until_with_nudge, ready_signal, timed, wait_notified, wait_notified_or_panic, wait_ready};
