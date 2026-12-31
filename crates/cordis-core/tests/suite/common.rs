use std::sync::{
  Arc,
  atomic::{AtomicUsize, Ordering},
};

use cordis_core::{Component, EffectOutput, EventListenerObserver, ListenerEvent};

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

pub(crate) fn noop_comp() -> Component {
  Component::new(|_| Ok(EffectOutput::None))
}
