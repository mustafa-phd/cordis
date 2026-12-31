#[cfg(not(target_arch = "wasm32"))]
use crate::common_async;
#[cfg(not(target_arch = "wasm32"))]
use cordis_core::{Context, EffectOutput, Fiber, Inject};
#[cfg(not(target_arch = "wasm32"))]
use cordis_timer::TimerService;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::{
  Arc, Mutex,
  atomic::{AtomicBool, AtomicUsize, Ordering},
};
#[cfg(not(target_arch = "wasm32"))]
use std::time::Duration;
#[cfg(not(target_arch = "wasm32"))]
use tokio::sync::{Notify, mpsc, oneshot};

pub(crate) fn utc(year: i64, month: u8, day: u8, hour: u8, min: u8, sec: u8) -> i64 {
  let y = year - i64::from(month <= 2);
  let era = y.div_euclid(400);
  let yoe = y - era * 400;
  let m = i64::from(month);
  let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
  let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  let days = era * 146_097 + doe - 719_468;
  days * 86_400 + i64::from(hour) * 3_600 + i64::from(min) * 60 + i64::from(sec)
}

pub(crate) fn utc_ms(year: i64, month: u8, day: u8, hour: u8, min: u8, sec: u8) -> i64 {
  utc(year, month, day, hour, min, sec) * 1_000
}

/// Derive 0-based day-of-year from Unix epoch days via Howard Hinnant's civil-from-days algorithm.
#[cfg(feature = "cron-tz")]
pub(crate) fn day_of_year_from_epoch_days(epoch_days: i64) -> u16 {
  let z = epoch_days + 719_468;
  let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
  let doe = (z - era * 146_097) as u64;
  let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
  let y = yoe as i64 + era * 400;
  let doy_mar = doe - (365 * yoe + yoe / 4 - yoe / 100);
  let mp = (5 * doy_mar + 2) / 153;
  let month = if mp < 10 { mp + 3 } else { mp - 9 };
  let year = y + i64::from(month <= 2);
  let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
  if month <= 2 { (doy_mar - 306) as u16 } else { (doy_mar + 59 + u64::from(leap)) as u16 }
}

/// Wire-compatible stand-in for `CronTimeZone` to forge arbitrary `Iana` names in postcard tests.
#[cfg(feature = "cron-tz")]
#[derive(serde::Serialize)]
pub(crate) enum FakeWireTz<'a> {
  _Utc,
  _FixedOffset(i32),
  _Dst,
  Iana(&'a str),
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct DropFlag {
  flag: Arc<AtomicBool>,
  tx: Option<oneshot::Sender<()>>,
}

#[cfg(not(target_arch = "wasm32"))]
impl DropFlag {
  pub(crate) fn new(flag: Arc<AtomicBool>) -> Self {
    Self { flag, tx: None }
  }

  pub(crate) fn with_signal(flag: Arc<AtomicBool>, tx: Option<oneshot::Sender<()>>) -> Self {
    Self { flag, tx }
  }
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for DropFlag {
  fn drop(&mut self) {
    self.flag.store(true, Ordering::SeqCst);
    if let Some(tx) = self.tx.take() {
      let _ = tx.send(());
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) enum DropSignal {
  Oneshot(Option<oneshot::Sender<()>>),
  Unbounded(mpsc::UnboundedSender<u64>, u64),
}

#[cfg(not(target_arch = "wasm32"))]
impl DropSignal {
  pub(crate) fn oneshot(tx: Option<oneshot::Sender<()>>) -> Self {
    Self::Oneshot(tx)
  }

  pub(crate) fn unbounded(tx: mpsc::UnboundedSender<u64>, val: u64) -> Self {
    Self::Unbounded(tx, val)
  }
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for DropSignal {
  fn drop(&mut self) {
    match self {
      Self::Oneshot(tx) => {
        if let Some(tx) = tx.take() {
          let _ = tx.send(());
        }
      }
      Self::Unbounded(tx, val) => {
        let _ = tx.send(*val);
      }
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct ActiveGuard {
  active: Arc<AtomicUsize>,
  dropped_tx: Option<mpsc::UnboundedSender<()>>,
}

#[cfg(not(target_arch = "wasm32"))]
impl ActiveGuard {
  pub(crate) fn new(active: Arc<AtomicUsize>) -> Self {
    Self { active, dropped_tx: None }
  }

  pub(crate) fn with_signal(active: Arc<AtomicUsize>, dropped_tx: mpsc::UnboundedSender<()>) -> Self {
    Self { active, dropped_tx: Some(dropped_tx) }
  }
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for ActiveGuard {
  fn drop(&mut self) {
    self.active.fetch_sub(1, Ordering::SeqCst);
    if let Some(tx) = &self.dropped_tx {
      let _ = tx.send(());
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn wait_for_alive_tasks(metrics: &tokio::runtime::RuntimeMetrics, expected: usize, what: &str) {
  tokio::time::timeout(Duration::from_secs(5), async {
    while metrics.num_alive_tasks() != expected {
      tokio::task::yield_now().await;
    }
  })
  .await
  .unwrap_or_else(|_| panic!("timed out waiting for {what}: expected {expected} alive tasks, got {}", metrics.num_alive_tasks()));
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) const fn ms(v: u64) -> Duration {
  Duration::from_millis(v)
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn yield_n(n: usize) {
  for _ in 0..n {
    tokio::task::yield_now().await;
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn adv_ms(millis: u64) {
  tokio::time::advance(Duration::from_millis(millis)).await;
  yield_n(8).await;
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn yield_until(mut ready: impl FnMut() -> bool, context: &str) {
  if matches!(tokio::runtime::Handle::current().runtime_flavor(), tokio::runtime::RuntimeFlavor::MultiThread) {
    tokio::time::timeout(Duration::from_secs(5), async {
      while !ready() {
        tokio::task::yield_now().await;
      }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {context}"));
    return;
  }
  const MAX_YIELDS: usize = 10_000;
  for _ in 0..MAX_YIELDS {
    if ready() {
      return;
    }
    tokio::task::yield_now().await;
  }
  panic!("timed out waiting for {context}");
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn clock_now_ms(ctx: &Context, timer: &TimerService) -> i64 {
  let probe = timer.after_in(ctx, Duration::ZERO, async {});
  let now = probe.next_run().unwrap_or_else(|| cordis_core::now_epoch_ms() as i64);
  probe.cancel();
  now
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn wait_notified(notify: &Notify, what: &str) {
  common_async::timed(notify.notified(), &format!("timed out waiting for {what}")).await;
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn recv_msg<T>(rx: &mut mpsc::UnboundedReceiver<T>, what: &str) -> T {
  common_async::timed(rx.recv(), &format!("timed out waiting for {what}")).await.unwrap_or_else(|| panic!("{what} channel closed"))
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn spawn_child_ctx(root: &Context) -> (Fiber, Context) {
  let slot = Arc::new(Mutex::new(None::<Context>));
  let s = Arc::clone(&slot);
  let child = root
    .inject(Inject::default(), move |ctx| {
      *s.lock().unwrap() = Some(ctx);
      Ok(EffectOutput::None)
    })
    .unwrap();
  child.await_active().await.unwrap();
  let ctx = slot.lock().unwrap().take().unwrap();
  (child, ctx)
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn make_child_context(root: &Context) -> Context {
  spawn_child_ctx(root).await.1
}
