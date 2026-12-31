use std::{
  future::Future,
  pin::Pin,
  sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
  },
  task::{Context as TaskContext, Poll},
};

use cordis_core::{Component, EffectOutput, EventListenerObserver, ListenerEvent, Service};

pub(crate) struct CountingObserver(pub(crate) Arc<AtomicUsize>);

impl EventListenerObserver for CountingObserver {
  fn on_enter(&self, _listener: &ListenerEvent<'_>) {
    self.0.fetch_add(1, Ordering::AcqRel);
  }
}

pub(crate) struct DropCounter(pub(crate) Arc<AtomicUsize>);

impl Drop for DropCounter {
  fn drop(&mut self) {
    self.0.fetch_add(1, Ordering::SeqCst);
  }
}

pub(crate) struct IsoSvc(pub(crate) usize);

impl Service for IsoSvc {
  const NAME: &'static str = "test.iso_svc";
  type Metadata = ();
}

pub(crate) struct YieldOnce<F> {
  polls: Arc<AtomicUsize>,
  yielded: bool,
  finish: Option<F>,
}

impl<F> YieldOnce<F> {
  pub(crate) fn new(polls: Arc<AtomicUsize>, finish: F) -> Self {
    Self { polls, yielded: false, finish: Some(finish) }
  }
}

impl<T, F: FnOnce(usize) -> T + Unpin> Future for YieldOnce<F> {
  type Output = T;

  fn poll(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<T> {
    let n = self.polls.fetch_add(1, Ordering::SeqCst) + 1;
    if !self.yielded {
      self.yielded = true;
      cx.waker().wake_by_ref();
      Poll::Pending
    } else {
      Poll::Ready((self.finish.take().expect("YieldOnce polled after completion"))(n))
    }
  }
}

pub(crate) fn noop_comp() -> Component {
  Component::new(|_| Ok(EffectOutput::None))
}
