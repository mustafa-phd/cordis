use super::*;
pub(in crate::runtime) const STDIO_WRITE_BUDGET: usize = 64 * 1024;
pub(super) struct DeniedWallClock;
impl HostWallClock for DeniedWallClock {
  fn resolution(&self) -> Duration {
    Duration::from_secs(1)
  }
  fn now(&self) -> Duration {
    Duration::ZERO
  }
}
pub(super) struct DeniedMonotonicClock;
impl HostMonotonicClock for DeniedMonotonicClock {
  fn resolution(&self) -> u64 {
    1_000_000_000
  }
  fn now(&self) -> u64 {
    0
  }
}
#[derive(Default)]
struct BoundedStdioBuffer {
  bytes: Vec<u8>,
  current_line_len: usize,
}
#[derive(Clone)]
pub(in crate::runtime) struct BoundedStdioStream {
  buffer: Option<Arc<Mutex<BoundedStdioBuffer>>>,
  max_line_bytes: usize,
  max_buffer_bytes: usize,
  non_empty: Option<Arc<AtomicBool>>,
}
impl BoundedStdioStream {
  pub(in crate::runtime) fn new(max_line_bytes: usize, max_buffer_bytes: usize) -> Self {
    let max_line_bytes = max_line_bytes.min(max_buffer_bytes);
    if max_buffer_bytes == 0 || max_line_bytes == 0 {
      return Self::disabled();
    }
    Self { buffer: Some(Arc::new(Mutex::new(BoundedStdioBuffer::default()))), max_line_bytes, max_buffer_bytes, non_empty: Some(Arc::new(AtomicBool::new(false))) }
  }
  pub(super) fn disabled() -> Self {
    Self { buffer: None, max_line_bytes: 0, max_buffer_bytes: 0, non_empty: None }
  }
  #[inline]
  pub(super) fn is_non_empty(&self) -> bool {
    self.non_empty.as_ref().is_some_and(|b| b.load(Ordering::Acquire))
  }
  pub(super) fn drain_bytes(&self) -> Vec<u8> {
    let (Some(buffer), Some(non_empty)) = (&self.buffer, &self.non_empty) else {
      return Vec::new();
    };
    if !non_empty.load(Ordering::Acquire) {
      return Vec::new();
    }
    let mut g = lock(buffer);
    non_empty.store(false, Ordering::Release);
    g.current_line_len = 0;
    std::mem::take(&mut g.bytes)
  }
  fn write_bytes(&self, bytes: &[u8]) {
    let (Some(buffer), Some(non_empty)) = (&self.buffer, &self.non_empty) else {
      return;
    };
    if bytes.is_empty() {
      return;
    }
    let (mut g, mut cursor) = (lock(buffer), bytes);
    while !cursor.is_empty() && g.bytes.len() < self.max_buffer_bytes {
      let (seg, nl, rest) = cursor.iter().position(|&b| b == b'\n').map_or((cursor, false, &[][..]), |p| (&cursor[..p], true, &cursor[p + 1..]));
      if !seg.is_empty() {
        let take = seg.len().min(self.max_line_bytes.saturating_sub(g.current_line_len)).min(self.max_buffer_bytes.saturating_sub(g.bytes.len()));
        if take > 0 {
          g.bytes.extend_from_slice(&seg[..take]);
          g.current_line_len = g.current_line_len.saturating_add(take);
          non_empty.store(true, Ordering::Release);
        }
      }
      if nl {
        if g.bytes.len() < self.max_buffer_bytes {
          g.bytes.push(b'\n');
          non_empty.store(true, Ordering::Release);
        }
        g.current_line_len = 0;
      }
      cursor = rest;
    }
  }
}
impl IsTerminal for BoundedStdioStream {
  fn is_terminal(&self) -> bool {
    false
  }
}
impl AsyncWrite for BoundedStdioStream {
  fn poll_write(self: Pin<&mut Self>, _: &mut TaskContext<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    self.write_bytes(buf);
    Poll::Ready(Ok(buf.len()))
  }
  fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
    Poll::Ready(Ok(()))
  }
  fn poll_shutdown(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
    Poll::Ready(Ok(()))
  }
}
impl StdoutStream for BoundedStdioStream {
  fn async_stream(&self) -> Box<dyn AsyncWrite + Send + Sync> {
    Box::new(self.clone())
  }
  fn p2_stream(&self) -> Box<dyn OutputStream> {
    if self.max_buffer_bytes == 0 || self.max_line_bytes == 0 { Box::new(SinkOutputStream) } else { Box::new(AsyncWriteStream::new(STDIO_WRITE_BUDGET, Pin::from(self.async_stream()))) }
  }
}
pub(in crate::runtime) struct TrackingStoreLimits {
  pub(in crate::runtime) inner: StoreLimits,
  pub(in crate::runtime) current_memory_bytes: usize,
}
impl TrackingStoreLimits {
  pub(in crate::runtime) const fn new(inner: StoreLimits) -> Self {
    Self { inner, current_memory_bytes: 0 }
  }
}
macro_rules! fwd_limiter {
  (mut: $($fn:ident($($a:ident: $t:ty),*) -> $r:ty),+ $(,)?; ref: $($rfn:ident() -> $rr:ty),+ $(,)?) => {
    $(fn $fn(&mut self $(, $a: $t)*) -> $r { self.inner.$fn($($a),*) })+
    $(fn $rfn(&self) -> $rr { self.inner.$rfn() })+
  };
}
impl ResourceLimiter for TrackingStoreLimits {
  fn memory_growing(&mut self, current: usize, desired: usize, maximum: Option<usize>) -> wasmtime::Result<bool> {
    let allowed = self.inner.memory_growing(current, desired, maximum)?;
    if allowed {
      self.current_memory_bytes = self.current_memory_bytes.saturating_sub(current).saturating_add(desired);
    }
    Ok(allowed)
  }
  fwd_limiter!(
    mut: table_growing(current: usize, desired: usize, maximum: Option<usize>) -> wasmtime::Result<bool>,
         memory_grow_failed(error: wasmtime::Error) -> wasmtime::Result<()>,
         table_grow_failed(error: wasmtime::Error) -> wasmtime::Result<()>;
    ref: instances() -> usize, tables() -> usize, memories() -> usize
  );
}
#[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
#[derive(Clone)]
pub(in crate::runtime) struct HostHeapBudget {
  used: Arc<AtomicUsize>,
  limit: usize,
}
#[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
pub(in crate::runtime) struct HostHeapReservation {
  budget: HostHeapBudget,
  bytes: usize,
}
#[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
impl HostHeapBudget {
  pub(in crate::runtime) fn new(limit: usize) -> Self {
    Self { used: Arc::new(AtomicUsize::new(0)), limit: limit.max(1) }
  }
  #[inline]
  pub(in crate::runtime) fn used(&self) -> usize {
    self.used.load(Ordering::Acquire)
  }
  fn try_reserve_raw(&self, bytes: usize) -> bool {
    bytes == 0 || self.used.try_update(Ordering::AcqRel, Ordering::Acquire, |cur| cur.checked_add(bytes).filter(|&n| n <= self.limit)).is_ok()
  }
  fn release_raw(&self, bytes: usize) {
    if bytes > 0 {
      self.used.fetch_sub(bytes, Ordering::Release);
    }
  }
  pub(in crate::runtime) fn try_reserve(&self, bytes: usize) -> Option<HostHeapReservation> {
    self.try_reserve_raw(bytes).then(|| HostHeapReservation { budget: self.clone(), bytes })
  }
  #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
  pub(in crate::runtime) fn empty_reservation(&self) -> HostHeapReservation {
    HostHeapReservation { budget: self.clone(), bytes: 0 }
  }
}
#[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
impl HostHeapReservation {
  #[cfg(feature = "wasi-http")]
  #[inline]
  pub(in crate::runtime) fn budget(&self) -> &HostHeapBudget {
    &self.budget
  }
  #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
  #[inline]
  pub(in crate::runtime) fn bytes(&self) -> usize {
    self.bytes
  }
  #[cfg(feature = "wasi-http")]
  pub(in crate::runtime) fn take(&mut self) -> Self {
    Self { budget: self.budget.clone(), bytes: std::mem::take(&mut self.bytes) }
  }
  pub(in crate::runtime) fn release_all(&mut self) {
    let bytes = std::mem::take(&mut self.bytes);
    self.budget.release_raw(bytes);
  }
  #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
  pub(in crate::runtime) fn shrink(&mut self, sub: usize) {
    let actual = sub.min(self.bytes);
    if actual > 0 {
      self.bytes -= actual;
      self.budget.release_raw(actual);
    }
  }
  #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
  pub(in crate::runtime) fn try_grow(&mut self, add: usize) -> bool {
    if add == 0 {
      return true;
    }
    let ok = self.budget.try_reserve_raw(add);
    if ok {
      self.bytes = self.bytes.saturating_add(add);
    }
    ok
  }
  #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
  pub(in crate::runtime) fn try_resize(&mut self, next: usize) -> bool {
    if next > self.bytes {
      self.try_grow(next - self.bytes)
    } else {
      self.shrink(self.bytes - next);
      true
    }
  }
  #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
  pub(in crate::runtime) fn absorb(&mut self, other: Self) {
    let mut other = other;
    debug_assert!(Arc::ptr_eq(&self.budget.used, &other.budget.used));
    self.bytes = self.bytes.saturating_add(std::mem::take(&mut other.bytes));
  }
}
#[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
impl Drop for HostHeapReservation {
  fn drop(&mut self) {
    self.release_all()
  }
}
