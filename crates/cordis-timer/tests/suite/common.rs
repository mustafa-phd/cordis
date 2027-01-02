#[cfg(not(target_arch = "wasm32"))]
use crate::common_async;
#[cfg(not(target_arch = "wasm32"))]
use cordis_core::{Context, EffectOutput, Fiber, Inject};
#[cfg(not(target_arch = "wasm32"))]
use cordis_timer::TimerService;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::{
  Arc, Mutex,
  atomic::{AtomicBool, Ordering},
};
#[cfg(not(target_arch = "wasm32"))]
use std::time::Duration;
#[cfg(not(target_arch = "wasm32"))]
use tokio::sync::{mpsc, oneshot};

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

#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct DropFlag {
  flag: Arc<AtomicBool>,
  tx: Option<oneshot::Sender<()>>,
}

#[cfg(not(target_arch = "wasm32"))]
impl DropFlag {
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
pub(crate) const fn ms(v: u64) -> Duration {
  Duration::from_millis(v)
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn clock_now_ms(ctx: &Context, timer: &TimerService) -> i64 {
  let probe = timer.after_in(ctx, Duration::ZERO, async {});
  let now = probe.next_run().unwrap_or_else(|| cordis_core::now_epoch_ms() as i64);
  probe.cancel();
  now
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
