use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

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
