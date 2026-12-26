use std::cell::Cell;
use std::collections::hash_map::RandomState;
use std::future::Future;
use std::hash::BuildHasher as _;
use std::marker::PhantomData;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};

/// W3C Trace Context `sampled` flag (`0x01`).
pub const TRACE_FLAG_SAMPLED: u8 = 0x01;

#[inline]
const fn splitmix64(mut x: u64) -> u64 {
  x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
  x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
  x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
  x ^ (x >> 31)
}

fn next_nonzero_u64() -> u64 {
  static SEED: LazyLock<u64> = LazyLock::new(|| {
    #[cfg(not(target_arch = "wasm32"))]
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64);
    #[cfg(target_arch = "wasm32")]
    let now = cordis_core::now_epoch_ms();
    RandomState::new().hash_one(now) ^ now.rotate_left(17)
  });
  static COUNTER: AtomicU64 = AtomicU64::new(1);
  let seed = *SEED;
  let raw = splitmix64(seed.wrapping_add(COUNTER.fetch_add(1, Ordering::Relaxed).wrapping_mul(0x9E37_79B9_7F4A_7C15)));
  if raw == 0 { 1 } else { raw }
}

/// Compact W3C / OpenTelemetry trace context carried on log records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SpanContext {
  trace_id: [u8; 16],
  span_id: [u8; 8],
  trace_flags: u8,
}

impl SpanContext {
  const EMPTY: Self = Self { trace_id: [0; 16], span_id: [0; 8], trace_flags: 0 };

  pub const fn new(trace_id: [u8; 16], span_id: [u8; 8], trace_flags: u8) -> Self {
    Self { trace_id, span_id, trace_flags }
  }

  pub fn generate() -> Self {
    let hi = next_nonzero_u64().to_be_bytes();
    let lo = next_nonzero_u64().to_be_bytes();
    let trace_id = [hi[0], hi[1], hi[2], hi[3], hi[4], hi[5], hi[6], hi[7], lo[0], lo[1], lo[2], lo[3], lo[4], lo[5], lo[6], lo[7]];
    let span_id = next_nonzero_u64().to_be_bytes();
    Self { trace_id, span_id, trace_flags: TRACE_FLAG_SAMPLED }
  }

  pub fn child(&self) -> Self {
    if !self.is_valid() {
      return Self::generate();
    }
    let mut sid = next_nonzero_u64().to_be_bytes();
    if sid == self.span_id {
      sid = next_nonzero_u64().to_be_bytes();
    }
    Self { trace_id: self.trace_id, span_id: sid, trace_flags: self.trace_flags }
  }

  #[inline]
  pub const fn trace_id(&self) -> [u8; 16] {
    self.trace_id
  }

  #[inline]
  pub const fn span_id(&self) -> [u8; 8] {
    self.span_id
  }

  #[inline]
  pub const fn trace_flags(&self) -> u8 {
    self.trace_flags
  }

  #[inline]
  pub const fn is_valid(&self) -> bool {
    let mut i = 0;
    let mut t_nz = false;
    while i < 16 {
      if self.trace_id[i] != 0 {
        t_nz = true;
        break;
      }
      i += 1;
    }
    if !t_nz {
      return false;
    }
    let mut j = 0;
    while j < 8 {
      if self.span_id[j] != 0 {
        return true;
      }
      j += 1;
    }
    false
  }

  #[inline]
  pub const fn is_sampled(&self) -> bool {
    (self.trace_flags & TRACE_FLAG_SAMPLED) != 0
  }

  #[inline]
  pub fn current() -> Option<Self> {
    current_span_context()
  }
}

struct SpanSlot {
  active: Cell<bool>,
  ctx: Cell<SpanContext>,
}

thread_local! {
  static CURRENT_SPAN: SpanSlot = const { SpanSlot { active: Cell::new(false), ctx: Cell::new(SpanContext::EMPTY) } };
}

#[inline]
pub(crate) fn current_span_context() -> Option<SpanContext> {
  CURRENT_SPAN.try_with(|slot| slot.active.get().then(|| slot.ctx.get()).filter(SpanContext::is_valid)).ok().flatten()
}

/// Panic-safe RAII guard restoring the previous thread-local span on drop.
pub struct SpanGuard {
  prev: Option<SpanContext>,
  active: bool,
  _not_send_sync: PhantomData<Rc<()>>,
}

impl Drop for SpanGuard {
  #[inline]
  fn drop(&mut self) {
    if !self.active {
      return;
    }
    let _ = CURRENT_SPAN.try_with(|slot| match self.prev {
      Some(ctx) => {
        slot.ctx.set(ctx);
        slot.active.set(true);
      }
      None => slot.active.set(false),
    });
  }
}

/// Lightweight copyable span handle for O(1) sync (`in_scope`) and async (`Instrument`) propagation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Span {
  context: SpanContext,
}

impl Span {
  #[inline]
  pub const fn from_context(context: SpanContext) -> Self {
    Self { context }
  }

  #[inline]
  pub const fn new(trace_id: [u8; 16], span_id: [u8; 8], trace_flags: u8) -> Self {
    Self { context: SpanContext::new(trace_id, span_id, trace_flags) }
  }

  pub fn root() -> Self {
    Self { context: SpanContext::generate() }
  }

  pub fn child(&self) -> Self {
    Self { context: self.context.child() }
  }

  #[inline]
  pub fn current() -> Option<Self> {
    current_span_context().map(Self::from_context)
  }

  pub fn current_or_root() -> Self {
    Self { context: current_span_context().map_or_else(SpanContext::generate, |ctx| ctx.child()) }
  }

  #[inline]
  pub const fn context(&self) -> SpanContext {
    self.context
  }

  #[inline]
  pub const fn trace_id(&self) -> [u8; 16] {
    self.context.trace_id
  }

  #[inline]
  pub const fn span_id(&self) -> [u8; 8] {
    self.context.span_id
  }

  #[inline]
  pub const fn trace_flags(&self) -> u8 {
    self.context.trace_flags
  }

  #[inline]
  pub fn enter(&self) -> SpanGuard {
    if !self.context.is_valid() {
      return SpanGuard { prev: None, active: false, _not_send_sync: PhantomData };
    }
    let prev = CURRENT_SPAN
      .try_with(|slot| {
        let prev = slot.active.get().then(|| slot.ctx.get());
        slot.ctx.set(self.context);
        slot.active.set(true);
        prev
      })
      .ok()
      .flatten();
    SpanGuard { prev, active: true, _not_send_sync: PhantomData }
  }

  #[inline]
  pub fn in_scope<F: FnOnce() -> R, R>(&self, f: F) -> R {
    let _guard = self.enter();
    f()
  }
}

/// Future wrapper that enters a [`Span`] around each [`Future::poll`] call.
pub struct Instrumented<F> {
  inner: Pin<Box<F>>,
  span: Span,
}

impl<F> Instrumented<F> {
  #[inline]
  pub fn span(&self) -> Span {
    self.span
  }

  #[inline]
  pub fn inner(&self) -> &F {
    &self.inner
  }

  #[inline]
  pub fn into_inner(self) -> Pin<Box<F>> {
    self.inner
  }
}

impl<F: Future> Future for Instrumented<F> {
  type Output = F::Output;

  #[inline]
  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    let _guard = self.span.enter();
    self.inner.as_mut().poll(cx)
  }
}

/// Extension trait attaching a [`Span`] to any [`Future`] across `.await` points.
pub trait Instrument: Future + Sized {
  fn instrument(self, span: Span) -> Instrumented<Self>;
}

impl<F: Future> Instrument for F {
  #[inline]
  fn instrument(self, span: Span) -> Instrumented<Self> {
    Instrumented { inner: Box::pin(self), span }
  }
}
