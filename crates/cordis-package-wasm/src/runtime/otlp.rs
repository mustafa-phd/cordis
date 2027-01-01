use super::{
  handle::WasmPluginObserver,
  trace::{WasmOtelHistogramDataPoint, WasmOtelLogRecord, WasmOtelMetricData, WasmOtelMetricDataPoint, WasmOtelMetricRecord, WasmOtelMetricValue, WasmSpanKind, WasmSpanRecord, WasmSpanStatus},
};
use cordis_http::{Http, HttpConfig};
use serde_json::{Map, Value, json};
use std::{
  sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
  },
  time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
  sync::{mpsc, oneshot},
  task::JoinHandle,
};

const DEFAULT_BATCH_SIZE: usize = 64;
const DEFAULT_FLUSH_INTERVAL: Duration = Duration::from_secs(5);
const DEFAULT_QUEUE_CAPACITY: usize = 1024;
const DEFAULT_EXPORT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_SERVICE_NAME: &str = "cordis-wasm";
const SCOPE_NAME: &str = "cordis-package-wasm";

/// Configuration for the built-in OTLP/HTTP JSON batch exporter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtlpExporterConfig {
  pub endpoint: Option<String>,
  pub traces_endpoint: Option<String>,
  pub metrics_endpoint: Option<String>,
  pub logs_endpoint: Option<String>,
  pub headers: Vec<(String, String)>,
  pub service_name: String,
  pub batch_size: usize,
  pub flush_interval: Duration,
  pub queue_capacity: usize,
  pub export_timeout: Duration,
  pub allow_loopback: bool,
}

impl Default for OtlpExporterConfig {
  fn default() -> Self {
    Self {
      endpoint: None,
      traces_endpoint: None,
      metrics_endpoint: None,
      logs_endpoint: None,
      headers: Vec::new(),
      service_name: DEFAULT_SERVICE_NAME.to_owned(),
      batch_size: DEFAULT_BATCH_SIZE,
      flush_interval: DEFAULT_FLUSH_INTERVAL,
      queue_capacity: DEFAULT_QUEUE_CAPACITY,
      export_timeout: DEFAULT_EXPORT_TIMEOUT,
      allow_loopback: false,
    }
  }
}

fn non_empty_trimmed(raw: Option<String>) -> Option<String> {
  raw.and_then(|v| {
    let t = v.trim();
    (!t.is_empty()).then(|| t.to_owned())
  })
}

fn parse_otlp_headers(raw: &str) -> Vec<(String, String)> {
  raw
    .split(',')
    .filter_map(|pair| {
      let (k, v) = pair.split_once('=')?;
      let (k, v) = (k.trim(), v.trim());
      (!k.is_empty()).then(|| (k.to_owned(), v.to_owned()))
    })
    .collect()
}

fn is_loopback_url(raw: &str) -> bool {
  url::Url::parse(raw).ok().is_some_and(|u| match u.host() {
    Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost") || d.to_ascii_lowercase().ends_with(".localhost"),
    Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
    Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
    None => false,
  })
}

impl OtlpExporterConfig {
  /// Creates a configuration targeting a base OTLP/HTTP endpoint (e.g. `http://127.0.0.1:4318`).
  pub fn new(endpoint: impl Into<String>) -> Self {
    let ep = endpoint.into();
    let allow_loopback = is_loopback_url(&ep);
    Self { endpoint: Some(ep), allow_loopback, ..Self::default() }
  }

  /// Parses standard `OTEL_EXPORTER_OTLP_*` environment variables, returning `None` if no endpoint is configured.
  pub fn from_env() -> Option<Self> {
    Self::from_env_lookup(|k| std::env::var(k).ok())
  }

  /// Parses OTLP configuration from a custom variable lookup closure.
  pub fn from_env_lookup(lookup: impl Fn(&str) -> Option<String>) -> Option<Self> {
    let endpoint = non_empty_trimmed(lookup("OTEL_EXPORTER_OTLP_ENDPOINT"));
    let traces_endpoint = non_empty_trimmed(lookup("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"));
    let metrics_endpoint = non_empty_trimmed(lookup("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT"));
    let logs_endpoint = non_empty_trimmed(lookup("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT"));
    if endpoint.is_none() && traces_endpoint.is_none() && metrics_endpoint.is_none() && logs_endpoint.is_none() {
      return None;
    }
    let headers = non_empty_trimmed(lookup("OTEL_EXPORTER_OTLP_HEADERS")).map(|s| parse_otlp_headers(&s)).unwrap_or_default();
    let service_name = non_empty_trimmed(lookup("OTEL_SERVICE_NAME")).unwrap_or_else(|| DEFAULT_SERVICE_NAME.to_owned());
    let allow_loopback = [&endpoint, &traces_endpoint, &metrics_endpoint, &logs_endpoint].iter().filter_map(|e| e.as_deref()).any(is_loopback_url);
    Some(Self { endpoint, traces_endpoint, metrics_endpoint, logs_endpoint, headers, service_name, allow_loopback, ..Self::default() })
  }

  pub fn with_traces_endpoint(mut self, endpoint: impl Into<String>) -> Self {
    let ep = endpoint.into();
    self.allow_loopback |= is_loopback_url(&ep);
    self.traces_endpoint = Some(ep);
    self
  }

  pub fn with_metrics_endpoint(mut self, endpoint: impl Into<String>) -> Self {
    let ep = endpoint.into();
    self.allow_loopback |= is_loopback_url(&ep);
    self.metrics_endpoint = Some(ep);
    self
  }

  pub fn with_logs_endpoint(mut self, endpoint: impl Into<String>) -> Self {
    let ep = endpoint.into();
    self.allow_loopback |= is_loopback_url(&ep);
    self.logs_endpoint = Some(ep);
    self
  }

  pub fn with_header(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
    self.headers.push((key.into(), value.into()));
    self
  }

  pub fn with_service_name(mut self, name: impl Into<String>) -> Self {
    self.service_name = name.into();
    self
  }

  pub fn with_batch_size(mut self, batch_size: usize) -> Self {
    self.batch_size = batch_size.max(1);
    self
  }

  pub fn with_flush_interval(mut self, interval: Duration) -> Self {
    self.flush_interval = interval.max(Duration::from_millis(1));
    self
  }

  pub fn with_queue_capacity(mut self, capacity: usize) -> Self {
    self.queue_capacity = capacity.max(1);
    self
  }

  pub fn with_export_timeout(mut self, timeout: Duration) -> Self {
    self.export_timeout = timeout.max(Duration::from_millis(1));
    self
  }

  pub fn with_allow_loopback(mut self, allow: bool) -> Self {
    self.allow_loopback = allow;
    self
  }

  fn resolved_url(&self, specific: Option<&str>, suffix: &str) -> Option<String> {
    if let Some(u) = specific {
      return Some(u.to_owned());
    }
    self.endpoint.as_deref().map(|base| format!("{}{suffix}", base.trim_end_matches('/')))
  }
}

enum ExportCommand {
  Span(WasmSpanRecord),
  Metric(WasmOtelMetricRecord),
  Log(WasmOtelLogRecord),
  Flush(oneshot::Sender<()>),
  Shutdown(oneshot::Sender<()>),
}

/// Handle to a running background OTLP/HTTP JSON batch exporter task.
#[derive(Clone)]
pub struct OtlpExporterHandle {
  tx: mpsc::Sender<ExportCommand>,
  dropped_records: Arc<AtomicU64>,
  export_timeout: Duration,
  task: Arc<Mutex<Option<JoinHandle<()>>>>,
}

impl OtlpExporterHandle {
  /// Spawns the background OTLP/HTTP JSON batching task on the current Tokio runtime.
  pub fn start(config: OtlpExporterConfig) -> Result<Self, String> {
    let traces_url = config.resolved_url(config.traces_endpoint.as_deref(), "/v1/traces");
    let metrics_url = config.resolved_url(config.metrics_endpoint.as_deref(), "/v1/metrics");
    let logs_url = config.resolved_url(config.logs_endpoint.as_deref(), "/v1/logs");
    if traces_url.is_none() && metrics_url.is_none() && logs_url.is_none() {
      return Err("OTLP exporter requires at least one configured endpoint".to_owned());
    }
    let ctx = cordis_core::Context::new();
    let http_cfg = HttpConfig::default().block_private_ips(true).allow_loopback(config.allow_loopback);
    let http = Http::register(&ctx, http_cfg).map_err(|e| format!("failed to initialize OTLP HTTP client: {e}"))?;
    let (tx, rx) = mpsc::channel(config.queue_capacity.max(1));
    let dropped_records = Arc::new(AtomicU64::new(0));
    let export_timeout = config.export_timeout.max(Duration::from_millis(1));
    let worker = OtlpWorker {
      _ctx: ctx,
      http,
      traces_url,
      metrics_url,
      logs_url,
      headers: config.headers,
      service_name: config.service_name,
      batch_size: config.batch_size.max(1),
      flush_interval: config.flush_interval.max(Duration::from_millis(1)),
      export_timeout,
      spans: Vec::new(),
      metrics: Vec::new(),
      logs: Vec::new(),
    };
    let handle = tokio::spawn(worker.run(rx));
    Ok(Self { tx, dropped_records, export_timeout, task: Arc::new(Mutex::new(Some(handle))) })
  }

  /// Non-blockingly enqueues a span record for batched export.
  pub fn record_span(&self, span: &WasmSpanRecord) {
    if self.tx.try_send(ExportCommand::Span(span.clone())).is_err() {
      self.dropped_records.fetch_add(1, Ordering::Relaxed);
    }
  }

  /// Non-blockingly enqueues a metric record for batched export.
  pub fn record_metric(&self, metric: &WasmOtelMetricRecord) {
    if self.tx.try_send(ExportCommand::Metric(metric.clone())).is_err() {
      self.dropped_records.fetch_add(1, Ordering::Relaxed);
    }
  }

  /// Non-blockingly enqueues a log record for batched export.
  pub fn record_log(&self, log: &WasmOtelLogRecord) {
    if self.tx.try_send(ExportCommand::Log(log.clone())).is_err() {
      self.dropped_records.fetch_add(1, Ordering::Relaxed);
    }
  }

  /// Number of telemetry records dropped because the bounded queue was full or shut down.
  pub fn dropped_records(&self) -> u64 {
    self.dropped_records.load(Ordering::Relaxed)
  }

  /// Wires span, metric, and log hooks on `observer`, chaining with any existing hooks.
  pub fn attach_to(&self, observer: &WasmPluginObserver) {
    let h1 = self.clone();
    observer.chain_on_span(move |s| h1.record_span(s));
    let h2 = self.clone();
    observer.chain_on_metric(move |m| h2.record_metric(m));
    let h3 = self.clone();
    observer.chain_on_log(move |l| h3.record_log(l));
  }

  /// Flushes all currently buffered telemetry batches to the configured OTLP endpoints.
  pub async fn flush(&self) {
    let (done_tx, done_rx) = oneshot::channel();
    if self.tx.send(ExportCommand::Flush(done_tx)).await.is_ok() {
      let _ = tokio::time::timeout(self.export_timeout.saturating_mul(2), done_rx).await;
    }
  }

  /// Flushes buffered batches within the configured timeout and stops the background task.
  pub async fn shutdown(&self) {
    let (done_tx, done_rx) = oneshot::channel();
    if self.tx.send(ExportCommand::Shutdown(done_tx)).await.is_ok() {
      let _ = tokio::time::timeout(self.export_timeout.saturating_mul(2), done_rx).await;
    }
    let join = cordis_core::lock::lock(&self.task).take();
    if let Some(handle) = join {
      let _ = tokio::time::timeout(self.export_timeout, handle).await;
    }
  }
}

struct OtlpWorker {
  _ctx: cordis_core::Context,
  http: Http,
  traces_url: Option<String>,
  metrics_url: Option<String>,
  logs_url: Option<String>,
  headers: Vec<(String, String)>,
  service_name: String,
  batch_size: usize,
  flush_interval: Duration,
  export_timeout: Duration,
  spans: Vec<WasmSpanRecord>,
  metrics: Vec<WasmOtelMetricRecord>,
  logs: Vec<WasmOtelLogRecord>,
}

impl OtlpWorker {
  async fn run(mut self, mut rx: mpsc::Receiver<ExportCommand>) {
    let mut ticker = tokio::time::interval(self.flush_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await;
    loop {
      tokio::select! {
        cmd = rx.recv() => match cmd {
          Some(ExportCommand::Span(s)) => {
            self.spans.push(s);
            if self.spans.len() >= self.batch_size {
              self.flush_spans().await;
            }
          }
          Some(ExportCommand::Metric(m)) => {
            self.metrics.push(m);
            if self.metrics.len() >= self.batch_size {
              self.flush_metrics().await;
            }
          }
          Some(ExportCommand::Log(l)) => {
            self.logs.push(l);
            if self.logs.len() >= self.batch_size {
              self.flush_logs().await;
            }
          }
          Some(ExportCommand::Flush(reply)) => {
            self.flush_all().await;
            let _ = reply.send(());
          }
          Some(ExportCommand::Shutdown(reply)) => {
            self.flush_all().await;
            let _ = reply.send(());
            break;
          }
          None => {
            self.flush_all().await;
            break;
          }
        },
        _ = ticker.tick() => {
          self.flush_all().await;
        }
      }
    }
  }

  async fn flush_all(&mut self) {
    self.flush_spans().await;
    self.flush_metrics().await;
    self.flush_logs().await;
  }

  async fn flush_spans(&mut self) {
    if self.spans.is_empty() {
      return;
    }
    let batch = std::mem::take(&mut self.spans);
    if let Some(ref url) = self.traces_url {
      let payload = encode_traces_payload(&self.service_name, &batch);
      self.post_json(url, payload).await;
    }
  }

  async fn flush_metrics(&mut self) {
    if self.metrics.is_empty() {
      return;
    }
    let batch = std::mem::take(&mut self.metrics);
    if let Some(ref url) = self.metrics_url {
      let payload = encode_metrics_payload(&self.service_name, &batch);
      self.post_json(url, payload).await;
    }
  }

  async fn flush_logs(&mut self) {
    if self.logs.is_empty() {
      return;
    }
    let batch = std::mem::take(&mut self.logs);
    if let Some(ref url) = self.logs_url {
      let payload = encode_logs_payload(&self.service_name, &batch);
      self.post_json(url, payload).await;
    }
  }

  async fn post_json(&self, url: &str, payload: Value) {
    let Ok(body) = serde_json::to_vec(&payload) else {
      return;
    };
    let mut req = self.http.post(url).header("content-type", "application/json").timeout_duration(self.export_timeout).body(body);
    for (k, v) in &self.headers {
      req = req.header(k.as_str(), v.as_str());
    }
    let _ = req.send().await;
  }
}

fn now_unix_nanos() -> u64 {
  SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

fn encode_attrs(attrs: &[(String, String)]) -> Vec<Value> {
  attrs.iter().map(|(k, v)| json!({ "key": k, "value": { "stringValue": v } })).collect()
}

fn resource_json(service_name: &str) -> Value {
  json!({ "attributes": [{ "key": "service.name", "value": { "stringValue": service_name } }] })
}

fn encode_traces_payload(service_name: &str, spans: &[WasmSpanRecord]) -> Value {
  let encoded: Vec<Value> = spans
    .iter()
    .map(|s| {
      let end = s.end_time_unix_nanos.unwrap_or_else(now_unix_nanos);
      let start = s.start_time_unix_nanos.unwrap_or_else(|| end.saturating_sub(s.duration_us.saturating_mul(1_000)));
      let kind: u8 = match s.kind {
        WasmSpanKind::Internal => 1,
        WasmSpanKind::Server => 2,
        WasmSpanKind::Client => 3,
        WasmSpanKind::Producer => 4,
        WasmSpanKind::Consumer => 5,
      };
      let status = match &s.status {
        WasmSpanStatus::Unset => json!({ "code": 0 }),
        WasmSpanStatus::Ok => json!({ "code": 1 }),
        WasmSpanStatus::Error(msg) => json!({ "code": 2, "message": msg }),
      };
      let events: Vec<Value> = s.events.iter().map(|e| json!({ "timeUnixNano": e.time_unix_nanos.to_string(), "name": e.name, "attributes": encode_attrs(&e.attributes) })).collect();
      let mut obj = Map::new();
      obj.insert("traceId".into(), Value::String(s.trace_id.clone()));
      obj.insert("spanId".into(), Value::String(s.span_id.clone()));
      if let Some(ref parent) = s.parent_span_id {
        obj.insert("parentSpanId".into(), Value::String(parent.clone()));
      }
      obj.insert("name".into(), Value::String(s.name.clone()));
      obj.insert("kind".into(), json!(kind));
      obj.insert("startTimeUnixNano".into(), Value::String(start.to_string()));
      obj.insert("endTimeUnixNano".into(), Value::String(end.to_string()));
      obj.insert("attributes".into(), Value::Array(encode_attrs(&s.attributes)));
      obj.insert("events".into(), Value::Array(events));
      obj.insert("status".into(), status);
      Value::Object(obj)
    })
    .collect();
  json!({
    "resourceSpans": [{
      "resource": resource_json(service_name),
      "scopeSpans": [{ "scope": { "name": SCOPE_NAME }, "spans": encoded }]
    }]
  })
}

fn encode_number_dp(time_unix_nanos: u64, dp: &WasmOtelMetricDataPoint) -> Value {
  let mut obj = Map::new();
  obj.insert("timeUnixNano".into(), Value::String(time_unix_nanos.to_string()));
  obj.insert("attributes".into(), Value::Array(encode_attrs(&dp.attributes)));
  match dp.value {
    WasmOtelMetricValue::F64(v) => {
      obj.insert("asDouble".into(), json!(v));
    }
    WasmOtelMetricValue::I64(v) => {
      obj.insert("asInt".into(), Value::String(v.to_string()));
    }
    WasmOtelMetricValue::U64(v) => {
      obj.insert("asInt".into(), Value::String(v.to_string()));
    }
  }
  Value::Object(obj)
}

fn encode_histogram_dp(time_unix_nanos: u64, dp: &WasmOtelHistogramDataPoint) -> Value {
  let mut obj = Map::new();
  obj.insert("timeUnixNano".into(), Value::String(time_unix_nanos.to_string()));
  obj.insert("count".into(), Value::String(dp.count.to_string()));
  obj.insert("sum".into(), json!(dp.sum));
  if let Some(min) = dp.min {
    obj.insert("min".into(), json!(min));
  }
  if let Some(max) = dp.max {
    obj.insert("max".into(), json!(max));
  }
  obj.insert("explicitBounds".into(), json!(dp.bounds));
  obj.insert("bucketCounts".into(), Value::Array(dp.bucket_counts.iter().map(|c| Value::String(c.to_string())).collect()));
  obj.insert("attributes".into(), Value::Array(encode_attrs(&dp.attributes)));
  Value::Object(obj)
}

fn encode_metrics_payload(service_name: &str, metrics: &[WasmOtelMetricRecord]) -> Value {
  let mut by_scope: std::collections::BTreeMap<&str, Vec<Value>> = std::collections::BTreeMap::new();
  for m in metrics {
    let scope = if m.scope_name.is_empty() { SCOPE_NAME } else { m.scope_name.as_str() };
    let mut obj = Map::new();
    obj.insert("name".into(), Value::String(m.name.clone()));
    obj.insert("description".into(), Value::String(m.description.clone()));
    obj.insert("unit".into(), Value::String(m.unit.clone()));
    match &m.data {
      WasmOtelMetricData::Gauge(pts) => {
        obj.insert("gauge".into(), json!({ "dataPoints": pts.iter().map(|p| encode_number_dp(m.time_unix_nanos, p)).collect::<Vec<_>>() }));
      }
      WasmOtelMetricData::Sum { is_monotonic, data_points } => {
        obj.insert(
          "sum".into(),
          json!({
            "dataPoints": data_points.iter().map(|p| encode_number_dp(m.time_unix_nanos, p)).collect::<Vec<_>>(),
            "aggregationTemporality": 2,
            "isMonotonic": is_monotonic
          }),
        );
      }
      WasmOtelMetricData::Histogram(pts) => {
        obj.insert(
          "histogram".into(),
          json!({
            "dataPoints": pts.iter().map(|p| encode_histogram_dp(m.time_unix_nanos, p)).collect::<Vec<_>>(),
            "aggregationTemporality": 2
          }),
        );
      }
    }
    by_scope.entry(scope).or_default().push(Value::Object(obj));
  }
  let scope_metrics: Vec<Value> = by_scope.into_iter().map(|(scope, ms)| json!({ "scope": { "name": scope }, "metrics": ms })).collect();
  json!({
    "resourceMetrics": [{
      "resource": resource_json(service_name),
      "scopeMetrics": scope_metrics
    }]
  })
}

fn encode_logs_payload(service_name: &str, logs: &[WasmOtelLogRecord]) -> Value {
  let encoded: Vec<Value> = logs
    .iter()
    .map(|l| {
      let mut obj = Map::new();
      if let Some(ts) = l.timestamp_unix_nanos {
        obj.insert("timeUnixNano".into(), Value::String(ts.to_string()));
      }
      let obs = l.observed_timestamp_unix_nanos.unwrap_or_else(now_unix_nanos);
      obj.insert("observedTimeUnixNano".into(), Value::String(obs.to_string()));
      if let Some(sev) = l.severity_number {
        obj.insert("severityNumber".into(), json!(sev));
      }
      if let Some(ref text) = l.severity_text {
        obj.insert("severityText".into(), Value::String(text.clone()));
      }
      if let Some(ref body) = l.body {
        obj.insert("body".into(), json!({ "stringValue": body }));
      }
      if let Some(ref event_name) = l.event_name {
        obj.insert("eventName".into(), Value::String(event_name.clone()));
      }
      obj.insert("attributes".into(), Value::Array(encode_attrs(&l.attributes)));
      Value::Object(obj)
    })
    .collect();
  json!({
    "resourceLogs": [{
      "resource": resource_json(service_name),
      "scopeLogs": [{ "scope": { "name": SCOPE_NAME }, "logRecords": encoded }]
    }]
  })
}
