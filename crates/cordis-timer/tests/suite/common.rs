#[cfg(not(target_arch = "wasm32"))]
use crate::common_async;
#[cfg(not(target_arch = "wasm32"))]
use cordis_core::{Context, EffectOutput, Fiber, Inject};
#[cfg(not(target_arch = "wasm32"))]
use cordis_timer::TimerService;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::{Arc, Mutex};
#[cfg(not(target_arch = "wasm32"))]
use std::time::Duration;
#[cfg(not(target_arch = "wasm32"))]
use tokio::sync::{Notify, mpsc};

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
