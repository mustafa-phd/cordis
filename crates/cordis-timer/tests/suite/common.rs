use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use cordis_core::{Context, Scoped};
use cordis_timer::TimerService;

pub(crate) fn scoped_pair() -> (Context, Context, Context, Arc<TimerService>, TimerService, TimerService) {
  let (provider, caller_a, caller_b) = (Context::new(), Context::new(), Context::new());
  let base = Arc::new(TimerService::for_context(&provider));
  let scoped_a = TimerService::from_scoped(&Scoped::new(Arc::clone(&base), provider.clone(), caller_a.clone(), caller_a.clone()));
  let scoped_b = TimerService::from_scoped(&Scoped::new(Arc::clone(&base), provider.clone(), caller_b.clone(), caller_b.clone()));
  (provider, caller_a, caller_b, base, scoped_a, scoped_b)
}

pub(crate) async fn yield_rounds(n: usize) {
  for _ in 0..n {
    tokio::task::yield_now().await;
  }
}

pub(crate) async fn advance_ticks(count: usize, period: Duration) {
  for _ in 0..count {
    tokio::time::advance(period).await;
    tokio::task::yield_now().await;
  }
}

pub(crate) struct DropCounter(pub(crate) Arc<AtomicUsize>);

impl Drop for DropCounter {
  fn drop(&mut self) {
    self.0.fetch_add(1, Ordering::SeqCst);
  }
}
