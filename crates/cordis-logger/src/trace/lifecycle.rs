use std::cell::Cell;
use std::fmt;
use std::sync::{
  Arc,
  atomic::{AtomicU64, Ordering},
};

use super::context::SpanContext;
use super::fields::SpanMeta;
use crate::service::Logger;

/// Bitflag mask controlling automatic span lifecycle log events.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct SpanEvents(u8);
impl SpanEvents {
  pub const NONE: Self = Self(0);
  pub const NEW: Self = Self(1 << 0);
  pub const ENTER: Self = Self(1 << 1);
  pub const EXIT: Self = Self(1 << 2);
  pub const CLOSE: Self = Self(1 << 3);
  pub const ACTIVE: Self = Self(Self::ENTER.0 | Self::EXIT.0);
  pub const FULL: Self = Self(Self::NEW.0 | Self::ENTER.0 | Self::EXIT.0 | Self::CLOSE.0);

  #[inline]
  pub const fn from_bits(bits: u8) -> Self {
    Self(bits & Self::FULL.0)
  }
  #[inline]
  pub const fn bits(self) -> u8 {
    self.0
  }
  #[inline]
  pub const fn is_empty(self) -> bool {
    self.0 == 0
  }
  #[inline]
  pub const fn contains(self, other: Self) -> bool {
    (self.0 & other.0) == other.0
  }
}

macro_rules! impl_span_event_bitops {
  ($(($t:ident, $f:ident, $op:tt, $at:ident, $af:ident, $aop:tt)),+) => {
    $(impl std::ops::$t for SpanEvents { type Output = Self; #[inline] fn $f(self, rhs: Self) -> Self { Self(self.0 $op rhs.0) } }
      impl std::ops::$at for SpanEvents { #[inline] fn $af(&mut self, rhs: Self) { self.0 $aop rhs.0; } })+
  };
}
impl_span_event_bitops!((BitOr, bitor, |, BitOrAssign, bitor_assign, |=), (BitAnd, bitand, &, BitAndAssign, bitand_assign, &=));

#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Copy)]
pub(super) struct MonotonicTime(std::time::Instant);
#[cfg(target_arch = "wasm32")]
#[derive(Clone, Copy)]
pub(super) struct MonotonicTime(u64);
impl MonotonicTime {
  #[inline]
  pub(super) fn now() -> Self {
    #[cfg(not(target_arch = "wasm32"))]
    {
      Self(std::time::Instant::now())
    }
    #[cfg(target_arch = "wasm32")]
    {
      Self(cordis_core::now_epoch_ms())
    }
  }
  #[inline]
  pub(super) fn elapsed_ns(self) -> u64 {
    #[cfg(not(target_arch = "wasm32"))]
    {
      u64::try_from(self.0.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }
    #[cfg(target_arch = "wasm32")]
    {
      cordis_core::now_epoch_ms().saturating_sub(self.0).saturating_mul(1_000_000)
    }
  }
}

thread_local! {
  static IN_SPAN_EVENT: Cell<bool> = const { Cell::new(false) };
}

pub(super) struct SpanLifecycle {
  pub(super) logger: Logger,
  pub(super) context: SpanContext,
  pub(super) meta: Option<Arc<SpanMeta>>,
  pub(super) events: SpanEvents,
  pub(super) created_at: MonotonicTime,
  pub(super) busy_ns: AtomicU64,
}
impl fmt::Debug for SpanLifecycle {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("SpanLifecycle").field("events", &self.events).field("busy_ns", &self.busy_ns.load(Ordering::Relaxed)).finish()
  }
}
impl SpanLifecycle {
  pub(super) fn emit(&self, meta: Option<&SpanMeta>, event: &'static str, timing: Option<(u64, u64)>) {
    struct Reset;
    impl Drop for Reset {
      fn drop(&mut self) {
        let _ = IN_SPAN_EVENT.try_with(|f| f.set(false));
      }
    }
    if !IN_SPAN_EVENT.try_with(|f| !f.replace(true)).unwrap_or(false) {
      return;
    }
    let _reset = Reset;
    self.logger.emit_span_event(self.context, meta, event, timing);
  }
}
impl Drop for SpanLifecycle {
  fn drop(&mut self) {
    if self.events.contains(SpanEvents::CLOSE) {
      let total_ns = self.created_at.elapsed_ns();
      let busy_ns = self.busy_ns.load(Ordering::Relaxed);
      let idle_ns = total_ns.saturating_sub(busy_ns);
      self.emit(self.meta.as_deref(), "close", Some((busy_ns, idle_ns)));
    }
  }
}

pub(super) struct LifecycleGuard {
  lc: Arc<SpanLifecycle>,
  exit_meta: Option<Arc<SpanMeta>>,
  entered_at: Option<MonotonicTime>,
}

impl Drop for LifecycleGuard {
  #[cold]
  #[inline(never)]
  fn drop(&mut self) {
    if let Some(entered_at) = self.entered_at {
      self.lc.busy_ns.fetch_add(entered_at.elapsed_ns(), Ordering::Relaxed);
    }
    if self.lc.events.contains(SpanEvents::EXIT) {
      self.lc.emit(self.exit_meta.as_deref(), "exit", None);
    }
  }
}

#[cold]
#[inline(never)]
pub(super) fn enter_span_lifecycle(lc: &Arc<SpanLifecycle>, meta: Option<&Arc<SpanMeta>>) -> Option<Box<LifecycleGuard>> {
  if lc.events.contains(SpanEvents::ENTER) {
    lc.emit(meta.map(Arc::as_ref), "enter", None);
  }
  let need_exit = lc.events.contains(SpanEvents::EXIT);
  let need_close = lc.events.contains(SpanEvents::CLOSE);
  if !(need_exit || need_close) {
    return None;
  }
  Some(Box::new(LifecycleGuard { lc: Arc::clone(lc), exit_meta: need_exit.then(|| meta.cloned()).flatten(), entered_at: need_close.then(MonotonicTime::now) }))
}
