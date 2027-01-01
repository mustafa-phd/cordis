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
type WasmSecretRevealHook = Arc<dyn Fn(&str, &str) + Send + Sync>;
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
  has_secret_reveal_hook: AtomicBool,
  on_event_dropped: Mutex<Option<WasmEventDropHook>>,
  on_error: Mutex<Option<WasmPluginErrorHook>>,
  on_span: Mutex<Option<WasmPluginSpanHook>>,
  on_metric: Mutex<Option<WasmPluginMetricHook>>,
  on_log: Mutex<Option<WasmPluginLogHook>>,
  on_secret_reveal: Mutex<Option<WasmSecretRevealHook>>,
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
  pub fn with_on_error<F: Fn(&WasmHostError) + Send + Sync + 'static>(self, h: F) -> Self {
    *lock(&self.inner.on_error) = Some(Arc::new(h));
    self.inner.has_error_hook.store(true, Ordering::Release);
    self
  }
  pub fn with_on_secret_reveal<F: Fn(&str, &str) + Send + Sync + 'static>(self, h: F) -> Self {
    *lock(&self.inner.on_secret_reveal) = Some(Arc::new(h));
    self.inner.has_secret_reveal_hook.store(true, Ordering::Release);
    self
  }
  #[cfg(feature = "wasi-cloud")]
  pub(in crate::runtime) fn record_secret_reveal(&self, plugin_name: &str, key: &str) {
    if self.inner.has_secret_reveal_hook.load(Ordering::Acquire)
      && let Some(h) = lock(&self.inner.on_secret_reveal).clone()
    {
      h(plugin_name, key);
    }
  }
  #[cfg(feature = "wasi-cloud")]
  pub fn with_otlp_exporter(self, exporter: &crate::runtime::OtlpExporterHandle) -> Self {
    exporter.attach_to(&self);
    self
  }
}

macro_rules! observer_hooks {
  ($($(#[$internal_meta:meta])* $has:ident, $rec:ident, $with:ident, $chain:ident => ($flag:ident, $slot:ident, $arg:ty);)+) => {
    impl WasmPluginObserver {
      $(
        $(#[$internal_meta])*
        pub(in crate::runtime) fn $has(&self) -> bool {
          self.inner.$flag.load(Ordering::Acquire)
        }
        $(#[$internal_meta])*
        pub(in crate::runtime) fn $rec(&self, v: &$arg) {
          if self.$has()
            && let Some(h) = lock(&self.inner.$slot).clone()
          {
            h(v);
          }
        }
        pub fn $with<F: Fn(&$arg) + Send + Sync + 'static>(self, h: F) -> Self {
          *lock(&self.inner.$slot) = Some(Arc::new(h));
          self.inner.$flag.store(true, Ordering::Release);
          self
        }
        #[cfg(feature = "wasi-cloud")]
        pub(in crate::runtime) fn $chain<F: Fn(&$arg) + Send + Sync + 'static>(&self, h: F) {
          let mut slot = lock(&self.inner.$slot);
          let next: Arc<dyn Fn(&$arg) + Send + Sync> = match slot.take() {
            Some(prev) => Arc::new(move |v| {
              prev(v);
              h(v);
            }),
            None => Arc::new(h),
          };
          *slot = Some(next);
          self.inner.$flag.store(true, Ordering::Release);
        }
      )+
    }
  };
}

observer_hooks!(
  has_span_hook, record_span, with_on_span, chain_on_span => (has_span_hook, on_span, crate::runtime::trace::WasmSpanRecord);
  #[cfg(feature = "wasi-cloud")]
  has_metric_hook, record_metric, with_on_metric, chain_on_metric => (has_metric_hook, on_metric, crate::runtime::trace::WasmOtelMetricRecord);
  #[cfg(feature = "wasi-cloud")]
  has_log_hook, record_log, with_on_log, chain_on_log => (has_log_hook, on_log, crate::runtime::trace::WasmOtelLogRecord);
);
