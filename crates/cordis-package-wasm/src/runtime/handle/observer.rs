use super::*;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WasmPluginHealth {
  Healthy,
  Aborted,
  Disposed,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmPluginMetricsSnapshot {
  pub dropped_events: u64,
  pub error_count: u64,
  pub invocation_count: u64,
  pub total_fuel_consumed: u64,
  pub last_fuel_consumed: u64,
  pub total_latency_us: u64,
  pub max_latency_us: u64,
  pub avg_latency_us: u64,
}
#[derive(Clone, Default)]
pub struct WasmPluginHandleSlot {
  pub(in crate::runtime) inner: Arc<RwLock<Option<WasmPluginHandle>>>,
}
type WasmPluginSpanHook = Arc<dyn Fn(&crate::runtime::trace::WasmSpanRecord) + Send + Sync>;
type WasmPluginMetricHook = Arc<dyn Fn(&crate::runtime::trace::WasmOtelMetricRecord) + Send + Sync>;
type WasmPluginLogHook = Arc<dyn Fn(&crate::runtime::trace::WasmOtelLogRecord) + Send + Sync>;
#[derive(Default)]
struct ObserverInner {
  // Type-erased `WasmPluginHandle` to break auto-trait (`Send`/`Sync`) recursion
  // through `WasmPluginObserver -> WasmPluginHandle -> InstancePool -> Context`.
  latest_handle: Mutex<Option<Box<dyn std::any::Any + Send + Sync>>>,
  dropped_events: AtomicU64,
  error_count: AtomicU64,
  invocation_count: AtomicU64,
  total_fuel_consumed: AtomicU64,
  last_fuel_consumed: AtomicU64,
  total_latency_us: AtomicU64,
  max_latency_us: AtomicU64,
  has_drop_hook: AtomicBool,
  has_error_hook: AtomicBool,
  has_span_hook: AtomicBool,
  has_metric_hook: AtomicBool,
  has_log_hook: AtomicBool,
  on_event_dropped: Mutex<Option<WasmEventDropHook>>,
  on_error: Mutex<Option<WasmPluginErrorHook>>,
  on_span: Mutex<Option<WasmPluginSpanHook>>,
  on_metric: Mutex<Option<WasmPluginMetricHook>>,
  on_log: Mutex<Option<WasmPluginLogHook>>,
}
#[derive(Clone, Default)]
pub struct WasmPluginObserver {
  inner: Arc<ObserverInner>,
}
impl WasmPluginHandleSlot {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn set(&self, h: WasmPluginHandle) {
    *write(&self.inner) = Some(h);
  }
  pub fn get(&self) -> Option<WasmPluginHandle> {
    read(&self.inner).clone()
  }
  pub fn clear(&self) {
    *write(&self.inner) = None;
  }
}
macro_rules! observer_atomic_getters { ($($fn:ident => $field:ident),+ $(,)?) => { impl WasmPluginObserver { $(pub fn $fn(&self) -> u64 { self.inner.$field.load(Ordering::Acquire) })+ } }; }
observer_atomic_getters!(
  dropped_event_count => dropped_events,
  error_count => error_count,
  invocation_count => invocation_count,
  total_fuel_consumed => total_fuel_consumed,
  last_fuel_consumed => last_fuel_consumed,
  total_latency_us => total_latency_us,
  max_latency_us => max_latency_us,
);
impl WasmPluginObserver {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn latest_handle(&self) -> Option<WasmPluginHandle> {
    lock(&self.inner.latest_handle).as_ref().and_then(|h| h.downcast_ref::<WasmPluginHandle>()).cloned()
  }
  pub(in crate::runtime) fn record_handle(&self, h: WasmPluginHandle) {
    *lock(&self.inner.latest_handle) = Some(Box::new(h));
  }
  pub fn snapshot(&self) -> WasmPluginMetricsSnapshot {
    let (invocation_count, total_latency_us) = (self.invocation_count(), self.total_latency_us());
    WasmPluginMetricsSnapshot {
      dropped_events: self.dropped_event_count(),
      error_count: self.error_count(),
      invocation_count,
      total_fuel_consumed: self.total_fuel_consumed(),
      last_fuel_consumed: self.last_fuel_consumed(),
      total_latency_us,
      max_latency_us: self.max_latency_us(),
      avg_latency_us: total_latency_us.checked_div(invocation_count).unwrap_or(0),
    }
  }
  pub fn reset_metrics(&self) {
    for c in [
      &self.inner.dropped_events, &self.inner.error_count, &self.inner.invocation_count, &self.inner.total_fuel_consumed, &self.inner.last_fuel_consumed, &self.inner.total_latency_us,
      &self.inner.max_latency_us,
    ] {
      c.swap(0, Ordering::AcqRel);
    }
  }
  pub(in crate::runtime) fn record_dropped_event(&self, topic: &str) {
    self.inner.dropped_events.fetch_add(1, Ordering::Release);
    if self.inner.has_drop_hook.load(Ordering::Acquire)
      && let Some(h) = lock(&self.inner.on_event_dropped).clone()
    {
      h(topic);
    }
  }
  pub(in crate::runtime) fn record_error(&self, err: &WasmHostError) {
    self.inner.error_count.fetch_add(1, Ordering::Release);
    if self.inner.has_error_hook.load(Ordering::Acquire)
      && let Some(h) = lock(&self.inner.on_error).clone()
    {
      h(err);
    }
  }
  #[inline]
  pub(super) fn record_invocation(&self, fuel: u64, us: u64) {
    self.inner.invocation_count.fetch_add(1, Ordering::Relaxed);
    if fuel != 0 {
      self.inner.total_fuel_consumed.fetch_add(fuel, Ordering::Relaxed);
    }
    self.inner.last_fuel_consumed.store(fuel, Ordering::Relaxed);
    if us != 0 {
      self.inner.total_latency_us.fetch_add(us, Ordering::Relaxed);
      if us > self.inner.max_latency_us.load(Ordering::Relaxed) {
        self.inner.max_latency_us.fetch_max(us, Ordering::Relaxed);
      }
    }
  }
  pub fn with_on_event_dropped<F: Fn(&str) + Send + Sync + 'static>(self, h: F) -> Self {
    *lock(&self.inner.on_event_dropped) = Some(Arc::new(h));
    self.inner.has_drop_hook.store(true, Ordering::Release);
    self
  }
  pub(in crate::runtime) fn has_span_hook(&self) -> bool {
    self.inner.has_span_hook.load(Ordering::Acquire)
  }
  pub(in crate::runtime) fn record_span(&self, span: &crate::runtime::trace::WasmSpanRecord) {
    if self.has_span_hook()
      && let Some(h) = lock(&self.inner.on_span).clone()
    {
      h(span);
    }
  }
  pub(in crate::runtime) fn has_metric_hook(&self) -> bool {
    self.inner.has_metric_hook.load(Ordering::Acquire)
  }
  pub(in crate::runtime) fn record_metric(&self, metric: &crate::runtime::trace::WasmOtelMetricRecord) {
    if self.has_metric_hook()
      && let Some(h) = lock(&self.inner.on_metric).clone()
    {
      h(metric);
    }
  }
  pub(in crate::runtime) fn has_log_hook(&self) -> bool {
    self.inner.has_log_hook.load(Ordering::Acquire)
  }
  pub(in crate::runtime) fn record_log(&self, record: &crate::runtime::trace::WasmOtelLogRecord) {
    if self.has_log_hook()
      && let Some(h) = lock(&self.inner.on_log).clone()
    {
      h(record);
    }
  }
  pub fn with_on_error<F: Fn(&WasmHostError) + Send + Sync + 'static>(self, h: F) -> Self {
    *lock(&self.inner.on_error) = Some(Arc::new(h));
    self.inner.has_error_hook.store(true, Ordering::Release);
    self
  }
  pub fn with_on_span<F: Fn(&crate::runtime::trace::WasmSpanRecord) + Send + Sync + 'static>(self, h: F) -> Self {
    *lock(&self.inner.on_span) = Some(Arc::new(h));
    self.inner.has_span_hook.store(true, Ordering::Release);
    self
  }
  pub fn with_on_metric<F: Fn(&crate::runtime::trace::WasmOtelMetricRecord) + Send + Sync + 'static>(self, h: F) -> Self {
    *lock(&self.inner.on_metric) = Some(Arc::new(h));
    self.inner.has_metric_hook.store(true, Ordering::Release);
    self
  }
  pub fn with_on_log<F: Fn(&crate::runtime::trace::WasmOtelLogRecord) + Send + Sync + 'static>(self, h: F) -> Self {
    *lock(&self.inner.on_log) = Some(Arc::new(h));
    self.inner.has_log_hook.store(true, Ordering::Release);
    self
  }
}
