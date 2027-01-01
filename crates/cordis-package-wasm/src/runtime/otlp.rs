use super::{
  handle::WasmPluginObserver,
  trace::{
    WasmOtelHistogramDataPoint, WasmOtelLogRecord, WasmOtelMetricData, WasmOtelMetricDataPoint, WasmOtelMetricRecord, WasmOtelMetricValue, WasmSpanEvent, WasmSpanKind, WasmSpanRecord, WasmSpanStatus,
  },
};
use cordis_http::{Http, HttpConfig, RedirectMode};
use serde::{Serialize, Serializer, ser::SerializeSeq};
use std::{
  fmt::Display,
  sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
  },
  time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
  sync::{mpsc, oneshot},
  task::{JoinHandle, JoinSet},
};

const DEFAULT_BATCH_SIZE: usize = 64;
const DEFAULT_FLUSH_INTERVAL: Duration = Duration::from_secs(5);
const DEFAULT_QUEUE_CAPACITY: usize = 1024;
const DEFAULT_EXPORT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_SERVICE_NAME: &str = "cordis-wasm";
const SCOPE_NAME: &str = "cordis-package-wasm";
const MAX_IN_FLIGHT_EXPORTS: usize = 16;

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
  pub allow_private_ips: bool,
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
      allow_private_ips: false,
    }
  }
}

fn non_empty_trimmed(raw: Option<String>) -> Option<String> {
  raw.and_then(|v| {
    let t = v.trim();
    (!t.is_empty()).then(|| t.to_owned())
  })
}

fn parse_env_bool(raw: Option<String>) -> bool {
  non_empty_trimmed(raw).is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("yes"))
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
    let allow_private_ips = parse_env_bool(lookup("OTEL_EXPORTER_OTLP_ALLOW_PRIVATE_IPS"));
    Some(Self { endpoint, traces_endpoint, metrics_endpoint, logs_endpoint, headers, service_name, allow_loopback, allow_private_ips, ..Self::default() })
  }

  fn set_signal_endpoint(mut self, slot: impl FnOnce(&mut Self) -> &mut Option<String>, endpoint: impl Into<String>) -> Self {
    let ep = endpoint.into();
    self.allow_loopback |= is_loopback_url(&ep);
    *slot(&mut self) = Some(ep);
    self
  }

  pub fn with_traces_endpoint(self, endpoint: impl Into<String>) -> Self {
    self.set_signal_endpoint(|c| &mut c.traces_endpoint, endpoint)
  }

  pub fn with_metrics_endpoint(self, endpoint: impl Into<String>) -> Self {
    self.set_signal_endpoint(|c| &mut c.metrics_endpoint, endpoint)
  }

  pub fn with_logs_endpoint(self, endpoint: impl Into<String>) -> Self {
    self.set_signal_endpoint(|c| &mut c.logs_endpoint, endpoint)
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

  /// Explicitly opts in to exporting OTLP telemetry to private RFC 1918 / internal network collectors.
  pub fn with_allow_private_ips(mut self, allow: bool) -> Self {
    self.allow_private_ips = allow;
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

#[derive(Clone)]
struct OtlpEndpoint {
  url: Arc<str>,
  http: Http,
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
    let mut ctxs: Vec<cordis_core::Context> = Vec::with_capacity(2);
    let mut remote_http: Option<Http> = None;
    let mut loopback_http: Option<Http> = None;
    let mut build_endpoint = |url_opt: Option<String>| -> Result<Option<OtlpEndpoint>, String> {
      let Some(url) = url_opt else {
        return Ok(None);
      };
      let use_loopback = config.allow_loopback && is_loopback_url(&url);
      let slot = if use_loopback { &mut loopback_http } else { &mut remote_http };
      let http = match slot {
        Some(existing) => existing.clone(),
        None => {
          let ctx = cordis_core::Context::new();
          let http_cfg = HttpConfig::default().block_private_ips(!config.allow_private_ips).allow_loopback(use_loopback).redirect(RedirectMode::Error);
          let client = Http::register(&ctx, http_cfg).map_err(|e| format!("failed to initialize OTLP HTTP client: {e}"))?;
          ctxs.push(ctx);
          *slot = Some(client.clone());
          client
        }
      };
      Ok(Some(OtlpEndpoint { url: Arc::from(url), http }))
    };
    let traces_ep = build_endpoint(traces_url)?;
    let metrics_ep = build_endpoint(metrics_url)?;
    let logs_ep = build_endpoint(logs_url)?;
    let (tx, rx) = mpsc::channel(config.queue_capacity.max(1));
    let dropped_records = Arc::new(AtomicU64::new(0));
    let export_timeout = config.export_timeout.max(Duration::from_millis(1));
    let worker = OtlpWorker {
      _ctxs: ctxs,
      traces_ep,
      metrics_ep,
      logs_ep,
      headers: Arc::from(config.headers),
      service_name: config.service_name,
      batch_size: config.batch_size.max(1),
      flush_interval: config.flush_interval.max(Duration::from_millis(1)),
      export_timeout,
      dropped_records: Arc::clone(&dropped_records),
      in_flight: JoinSet::new(),
      spans: Vec::new(),
      metrics: Vec::new(),
      logs: Vec::new(),
    };
    let handle = tokio::spawn(worker.run(rx));
    Ok(Self { tx, dropped_records, export_timeout, task: Arc::new(Mutex::new(Some(handle))) })
  }

  fn enqueue(&self, cmd: ExportCommand) {
    if self.tx.try_send(cmd).is_err() {
      self.dropped_records.fetch_add(1, Ordering::Relaxed);
    }
  }

  /// Non-blockingly enqueues a span record for batched export.
  pub fn record_span(&self, span: &WasmSpanRecord) {
    self.enqueue(ExportCommand::Span(span.clone()));
  }

  /// Non-blockingly enqueues a metric record for batched export.
  pub fn record_metric(&self, metric: &WasmOtelMetricRecord) {
    self.enqueue(ExportCommand::Metric(metric.clone()));
  }

  /// Non-blockingly enqueues a log record for batched export.
  pub fn record_log(&self, log: &WasmOtelLogRecord) {
    self.enqueue(ExportCommand::Log(log.clone()));
  }

  /// Number of telemetry records dropped because the queue was full, shut down, or export failed.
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
    if matches!(tokio::time::timeout(self.export_timeout, self.tx.send(ExportCommand::Flush(done_tx))).await, Ok(Ok(()))) {
      let _ = tokio::time::timeout(self.export_timeout.saturating_mul(2), done_rx).await;
    }
  }

  /// Flushes buffered batches within the configured timeout and stops (or aborts) the background task.
  pub async fn shutdown(&self) {
    let (done_tx, done_rx) = oneshot::channel();
    if matches!(tokio::time::timeout(self.export_timeout, self.tx.send(ExportCommand::Shutdown(done_tx))).await, Ok(Ok(()))) {
      let _ = tokio::time::timeout(self.export_timeout.saturating_mul(2), done_rx).await;
    }
    let join = cordis_core::lock::lock(&self.task).take();
    if let Some(mut handle) = join
      && tokio::time::timeout(self.export_timeout, &mut handle).await.is_err()
    {
      handle.abort();
    }
  }
}

struct OtlpWorker {
  _ctxs: Vec<cordis_core::Context>,
  traces_ep: Option<OtlpEndpoint>,
  metrics_ep: Option<OtlpEndpoint>,
  logs_ep: Option<OtlpEndpoint>,
  headers: Arc<[(String, String)]>,
  service_name: String,
  batch_size: usize,
  flush_interval: Duration,
  export_timeout: Duration,
  dropped_records: Arc<AtomicU64>,
  in_flight: JoinSet<()>,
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
              self.spawn_spans();
            }
          }
          Some(ExportCommand::Metric(m)) => {
            self.metrics.push(m);
            if self.metrics.len() >= self.batch_size {
              self.spawn_metrics();
            }
          }
          Some(ExportCommand::Log(l)) => {
            self.logs.push(l);
            if self.logs.len() >= self.batch_size {
              self.spawn_logs();
            }
          }
          Some(ExportCommand::Flush(reply)) => {
            self.spawn_all();
            self.drain_in_flight().await;
            let _ = reply.send(());
          }
          Some(ExportCommand::Shutdown(reply)) => {
            self.spawn_all();
            self.drain_in_flight().await;
            let _ = reply.send(());
            break;
          }
          None => {
            self.spawn_all();
            self.drain_in_flight().await;
            break;
          }
        },
        _ = ticker.tick() => {
          self.spawn_all();
        }
        _ = self.in_flight.join_next(), if !self.in_flight.is_empty() => {}
      }
    }
  }

  async fn drain_in_flight(&mut self) {
    while self.in_flight.join_next().await.is_some() {}
  }

  fn spawn_all(&mut self) {
    self.spawn_spans();
    self.spawn_metrics();
    self.spawn_logs();
  }

  fn spawn_spans(&mut self) {
    if self.spans.is_empty() {
      return;
    }
    let batch = std::mem::take(&mut self.spans);
    let ep = self.traces_ep.clone();
    let count = batch.len();
    let body = ep.as_ref().map(|_| encode_traces_bytes(&self.service_name, &batch));
    self.spawn_export(ep, count, body);
  }

  fn spawn_metrics(&mut self) {
    if self.metrics.is_empty() {
      return;
    }
    let batch = std::mem::take(&mut self.metrics);
    let ep = self.metrics_ep.clone();
    let count = batch.len();
    let body = ep.as_ref().map(|_| encode_metrics_bytes(&self.service_name, &batch));
    self.spawn_export(ep, count, body);
  }

  fn spawn_logs(&mut self) {
    if self.logs.is_empty() {
      return;
    }
    let batch = std::mem::take(&mut self.logs);
    let ep = self.logs_ep.clone();
    let count = batch.len();
    let body = ep.as_ref().map(|_| encode_logs_bytes(&self.service_name, &batch));
    self.spawn_export(ep, count, body);
  }

  fn spawn_export(&mut self, ep: Option<OtlpEndpoint>, count: usize, body_res: Option<Result<Vec<u8>, serde_json::Error>>) {
    let (Some(ep), Some(body_res)) = (ep, body_res) else {
      return;
    };
    let body = match body_res {
      Ok(b) => b,
      Err(_) => {
        self.dropped_records.fetch_add(count as u64, Ordering::Relaxed);
        return;
      }
    };
    if self.in_flight.len() >= MAX_IN_FLIGHT_EXPORTS {
      self.dropped_records.fetch_add(count as u64, Ordering::Relaxed);
      return;
    }
    let headers = Arc::clone(&self.headers);
    let export_timeout = self.export_timeout;
    let dropped = Arc::clone(&self.dropped_records);
    self.in_flight.spawn(async move {
      let mut req = ep.http.post(&*ep.url).header("content-type", "application/json").timeout_duration(export_timeout).body(body);
      for (k, v) in headers.iter() {
        req = req.header(k.as_str(), v.as_str());
      }
      let ok = match req.send().await {
        Ok(resp) => (200..300).contains(&resp.status),
        Err(_) => false,
      };
      if !ok {
        dropped.fetch_add(count as u64, Ordering::Relaxed);
      }
    });
  }
}

fn now_unix_nanos() -> u64 {
  SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

struct ProtoF64(f64);

impl Serialize for ProtoF64 {
  fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    if self.0.is_nan() {
      s.serialize_str("NaN")
    } else if self.0.is_infinite() {
      s.serialize_str(if self.0.is_sign_positive() { "Infinity" } else { "-Infinity" })
    } else {
      s.serialize_f64(self.0)
    }
  }
}

struct ProtoF64Slice<'a>(&'a [f64]);

impl Serialize for ProtoF64Slice<'_> {
  fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    let mut seq = s.serialize_seq(Some(self.0.len()))?;
    for &v in self.0 {
      seq.serialize_element(&ProtoF64(v))?;
    }
    seq.end()
  }
}

struct DisplayStr<T: Display>(T);

impl<T: Display> Serialize for DisplayStr<T> {
  fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    s.collect_str(&self.0)
  }
}

struct DisplayStrSlice<'a>(&'a [u64]);

impl Serialize for DisplayStrSlice<'_> {
  fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    let mut seq = s.serialize_seq(Some(self.0.len()))?;
    for &v in self.0 {
      seq.serialize_element(&DisplayStr(v))?;
    }
    seq.end()
  }
}

#[derive(Serialize)]
struct StringValue<'a> {
  #[serde(rename = "stringValue")]
  string_value: &'a str,
}

#[derive(Serialize)]
struct OtlpAttr<'a> {
  key: &'a str,
  value: StringValue<'a>,
}

struct OtlpAttrs<'a>(&'a [(String, String)]);

impl Serialize for OtlpAttrs<'_> {
  fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    let mut seq = s.serialize_seq(Some(self.0.len()))?;
    for (k, v) in self.0 {
      seq.serialize_element(&OtlpAttr { key: k.as_str(), value: StringValue { string_value: v.as_str() } })?;
    }
    seq.end()
  }
}

#[derive(Serialize)]
struct OtlpResource<'a> {
  attributes: [OtlpAttr<'a>; 1],
}

impl<'a> OtlpResource<'a> {
  const fn new(service_name: &'a str) -> Self {
    Self { attributes: [OtlpAttr { key: "service.name", value: StringValue { string_value: service_name } }] }
  }
}

#[derive(Serialize)]
struct OtlpScope<'a> {
  name: &'a str,
}

#[derive(Serialize)]
struct OtlpSpanStatus<'a> {
  code: u8,
  #[serde(skip_serializing_if = "Option::is_none")]
  message: Option<&'a str>,
}

#[derive(Serialize)]
struct OtlpSpanEvent<'a> {
  #[serde(rename = "timeUnixNano")]
  time_unix_nano: DisplayStr<u64>,
  name: &'a str,
  attributes: OtlpAttrs<'a>,
}

struct OtlpSpanEvents<'a>(&'a [WasmSpanEvent]);

impl Serialize for OtlpSpanEvents<'_> {
  fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    let mut seq = s.serialize_seq(Some(self.0.len()))?;
    for e in self.0 {
      seq.serialize_element(&OtlpSpanEvent { time_unix_nano: DisplayStr(e.time_unix_nanos), name: e.name.as_str(), attributes: OtlpAttrs(&e.attributes) })?;
    }
    seq.end()
  }
}

#[derive(Serialize)]
struct OtlpSpan<'a> {
  #[serde(rename = "traceId")]
  trace_id: &'a str,
  #[serde(rename = "spanId")]
  span_id: &'a str,
  #[serde(rename = "parentSpanId", skip_serializing_if = "Option::is_none")]
  parent_span_id: Option<&'a str>,
  name: &'a str,
  kind: u8,
  #[serde(rename = "startTimeUnixNano")]
  start_time_unix_nano: DisplayStr<u64>,
  #[serde(rename = "endTimeUnixNano")]
  end_time_unix_nano: DisplayStr<u64>,
  attributes: OtlpAttrs<'a>,
  events: OtlpSpanEvents<'a>,
  status: OtlpSpanStatus<'a>,
}

struct OtlpSpanSlice<'a>(&'a [WasmSpanRecord]);

impl Serialize for OtlpSpanSlice<'_> {
  fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    let mut seq = s.serialize_seq(Some(self.0.len()))?;
    for sp in self.0 {
      let end = sp.end_time_unix_nanos.unwrap_or_else(now_unix_nanos);
      let start = sp.start_time_unix_nanos.unwrap_or_else(|| end.saturating_sub(sp.duration_us.saturating_mul(1_000)));
      let kind = match sp.kind {
        WasmSpanKind::Internal => 1,
        WasmSpanKind::Server => 2,
        WasmSpanKind::Client => 3,
        WasmSpanKind::Producer => 4,
        WasmSpanKind::Consumer => 5,
      };
      let status = match &sp.status {
        WasmSpanStatus::Unset => OtlpSpanStatus { code: 0, message: None },
        WasmSpanStatus::Ok => OtlpSpanStatus { code: 1, message: None },
        WasmSpanStatus::Error(msg) => OtlpSpanStatus { code: 2, message: Some(msg.as_str()) },
      };
      seq.serialize_element(&OtlpSpan {
        trace_id: sp.trace_id.as_str(),
        span_id: sp.span_id.as_str(),
        parent_span_id: sp.parent_span_id.as_deref(),
        name: sp.name.as_str(),
        kind,
        start_time_unix_nano: DisplayStr(start),
        end_time_unix_nano: DisplayStr(end),
        attributes: OtlpAttrs(&sp.attributes),
        events: OtlpSpanEvents(&sp.events),
        status,
      })?;
    }
    seq.end()
  }
}

#[derive(Serialize)]
struct ScopeSpans<'a> {
  scope: OtlpScope<'a>,
  spans: OtlpSpanSlice<'a>,
}

#[derive(Serialize)]
struct ResourceSpans<'a> {
  resource: OtlpResource<'a>,
  #[serde(rename = "scopeSpans")]
  scope_spans: [ScopeSpans<'a>; 1],
}

#[derive(Serialize)]
struct TracesPayload<'a> {
  #[serde(rename = "resourceSpans")]
  resource_spans: [ResourceSpans<'a>; 1],
}

fn encode_traces_bytes(service_name: &str, spans: &[WasmSpanRecord]) -> Result<Vec<u8>, serde_json::Error> {
  serde_json::to_vec(&TracesPayload {
    resource_spans: [ResourceSpans { resource: OtlpResource::new(service_name), scope_spans: [ScopeSpans { scope: OtlpScope { name: SCOPE_NAME }, spans: OtlpSpanSlice(spans) }] }],
  })
}

#[derive(Serialize)]
struct OtlpNumberDp<'a> {
  #[serde(rename = "timeUnixNano")]
  time_unix_nano: DisplayStr<u64>,
  attributes: OtlpAttrs<'a>,
  #[serde(rename = "asDouble", skip_serializing_if = "Option::is_none")]
  as_double: Option<ProtoF64>,
  #[serde(rename = "asInt", skip_serializing_if = "Option::is_none")]
  as_int: Option<DisplayStr<i64>>,
}

struct OtlpNumberDps<'a>(u64, &'a [WasmOtelMetricDataPoint]);

impl Serialize for OtlpNumberDps<'_> {
  fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    let mut seq = s.serialize_seq(Some(self.1.len()))?;
    for dp in self.1 {
      let (as_double, as_int) = match dp.value {
        WasmOtelMetricValue::F64(v) => (Some(ProtoF64(v)), None),
        WasmOtelMetricValue::I64(v) => (None, Some(DisplayStr(v))),
        WasmOtelMetricValue::U64(v) => {
          if v > i64::MAX as u64 {
            (Some(ProtoF64(v as f64)), None)
          } else {
            (None, Some(DisplayStr(v as i64)))
          }
        }
      };
      seq.serialize_element(&OtlpNumberDp { time_unix_nano: DisplayStr(self.0), attributes: OtlpAttrs(&dp.attributes), as_double, as_int })?;
    }
    seq.end()
  }
}

#[derive(Serialize)]
struct OtlpHistogramDp<'a> {
  #[serde(rename = "timeUnixNano")]
  time_unix_nano: DisplayStr<u64>,
  count: DisplayStr<u64>,
  sum: ProtoF64,
  #[serde(skip_serializing_if = "Option::is_none")]
  min: Option<ProtoF64>,
  #[serde(skip_serializing_if = "Option::is_none")]
  max: Option<ProtoF64>,
  #[serde(rename = "explicitBounds")]
  explicit_bounds: ProtoF64Slice<'a>,
  #[serde(rename = "bucketCounts")]
  bucket_counts: DisplayStrSlice<'a>,
  attributes: OtlpAttrs<'a>,
}

struct OtlpHistogramDps<'a>(u64, &'a [WasmOtelHistogramDataPoint]);

impl Serialize for OtlpHistogramDps<'_> {
  fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    let mut seq = s.serialize_seq(Some(self.1.len()))?;
    for dp in self.1 {
      seq.serialize_element(&OtlpHistogramDp {
        time_unix_nano: DisplayStr(self.0),
        count: DisplayStr(dp.count),
        sum: ProtoF64(dp.sum),
        min: dp.min.map(ProtoF64),
        max: dp.max.map(ProtoF64),
        explicit_bounds: ProtoF64Slice(&dp.bounds),
        bucket_counts: DisplayStrSlice(&dp.bucket_counts),
        attributes: OtlpAttrs(&dp.attributes),
      })?;
    }
    seq.end()
  }
}

#[derive(Serialize)]
struct OtlpGauge<'a> {
  #[serde(rename = "dataPoints")]
  data_points: OtlpNumberDps<'a>,
}

#[derive(Serialize)]
struct OtlpSum<'a> {
  #[serde(rename = "dataPoints")]
  data_points: OtlpNumberDps<'a>,
  #[serde(rename = "aggregationTemporality")]
  aggregation_temporality: u8,
  #[serde(rename = "isMonotonic")]
  is_monotonic: bool,
}

#[derive(Serialize)]
struct OtlpHistogram<'a> {
  #[serde(rename = "dataPoints")]
  data_points: OtlpHistogramDps<'a>,
  #[serde(rename = "aggregationTemporality")]
  aggregation_temporality: u8,
}

#[derive(Serialize)]
struct OtlpMetric<'a> {
  name: &'a str,
  description: &'a str,
  unit: &'a str,
  #[serde(skip_serializing_if = "Option::is_none")]
  gauge: Option<OtlpGauge<'a>>,
  #[serde(skip_serializing_if = "Option::is_none")]
  sum: Option<OtlpSum<'a>>,
  #[serde(skip_serializing_if = "Option::is_none")]
  histogram: Option<OtlpHistogram<'a>>,
}

#[derive(Serialize)]
struct ScopeMetrics<'a> {
  scope: OtlpScope<'a>,
  metrics: Vec<OtlpMetric<'a>>,
}

#[derive(Serialize)]
struct ResourceMetrics<'a> {
  resource: OtlpResource<'a>,
  #[serde(rename = "scopeMetrics")]
  scope_metrics: Vec<ScopeMetrics<'a>>,
}

#[derive(Serialize)]
struct MetricsPayload<'a> {
  #[serde(rename = "resourceMetrics")]
  resource_metrics: [ResourceMetrics<'a>; 1],
}

fn encode_metrics_bytes(service_name: &str, metrics: &[WasmOtelMetricRecord]) -> Result<Vec<u8>, serde_json::Error> {
  let mut by_scope: std::collections::BTreeMap<&str, Vec<OtlpMetric<'_>>> = std::collections::BTreeMap::new();
  for m in metrics {
    let scope = if m.scope_name.is_empty() { SCOPE_NAME } else { m.scope_name.as_str() };
    let (gauge, sum, histogram) = match &m.data {
      WasmOtelMetricData::Gauge(pts) => (Some(OtlpGauge { data_points: OtlpNumberDps(m.time_unix_nanos, pts) }), None, None),
      WasmOtelMetricData::Sum { is_monotonic, data_points } => {
        (None, Some(OtlpSum { data_points: OtlpNumberDps(m.time_unix_nanos, data_points), aggregation_temporality: 2, is_monotonic: *is_monotonic }), None)
      }
      WasmOtelMetricData::Histogram(pts) => (None, None, Some(OtlpHistogram { data_points: OtlpHistogramDps(m.time_unix_nanos, pts), aggregation_temporality: 2 })),
    };
    by_scope.entry(scope).or_default().push(OtlpMetric { name: m.name.as_str(), description: m.description.as_str(), unit: m.unit.as_str(), gauge, sum, histogram });
  }
  let scope_metrics = by_scope.into_iter().map(|(name, metrics)| ScopeMetrics { scope: OtlpScope { name }, metrics }).collect();
  serde_json::to_vec(&MetricsPayload { resource_metrics: [ResourceMetrics { resource: OtlpResource::new(service_name), scope_metrics }] })
}

#[derive(Serialize)]
struct OtlpLogRecord<'a> {
  #[serde(rename = "timeUnixNano", skip_serializing_if = "Option::is_none")]
  time_unix_nano: Option<DisplayStr<u64>>,
  #[serde(rename = "observedTimeUnixNano")]
  observed_time_unix_nano: DisplayStr<u64>,
  #[serde(rename = "severityNumber", skip_serializing_if = "Option::is_none")]
  severity_number: Option<u8>,
  #[serde(rename = "severityText", skip_serializing_if = "Option::is_none")]
  severity_text: Option<&'a str>,
  #[serde(skip_serializing_if = "Option::is_none")]
  body: Option<StringValue<'a>>,
  #[serde(rename = "eventName", skip_serializing_if = "Option::is_none")]
  event_name: Option<&'a str>,
  attributes: OtlpAttrs<'a>,
}

struct OtlpLogSlice<'a>(&'a [WasmOtelLogRecord]);

impl Serialize for OtlpLogSlice<'_> {
  fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    let mut seq = s.serialize_seq(Some(self.0.len()))?;
    for l in self.0 {
      let obs = l.observed_timestamp_unix_nanos.unwrap_or_else(now_unix_nanos);
      seq.serialize_element(&OtlpLogRecord {
        time_unix_nano: l.timestamp_unix_nanos.map(DisplayStr),
        observed_time_unix_nano: DisplayStr(obs),
        severity_number: l.severity_number,
        severity_text: l.severity_text.as_deref(),
        body: l.body.as_deref().map(|string_value| StringValue { string_value }),
        event_name: l.event_name.as_deref(),
        attributes: OtlpAttrs(&l.attributes),
      })?;
    }
    seq.end()
  }
}

#[derive(Serialize)]
struct ScopeLogs<'a> {
  scope: OtlpScope<'a>,
  #[serde(rename = "logRecords")]
  log_records: OtlpLogSlice<'a>,
}

#[derive(Serialize)]
struct ResourceLogs<'a> {
  resource: OtlpResource<'a>,
  #[serde(rename = "scopeLogs")]
  scope_logs: [ScopeLogs<'a>; 1],
}

#[derive(Serialize)]
struct LogsPayload<'a> {
  #[serde(rename = "resourceLogs")]
  resource_logs: [ResourceLogs<'a>; 1],
}

fn encode_logs_bytes(service_name: &str, logs: &[WasmOtelLogRecord]) -> Result<Vec<u8>, serde_json::Error> {
  serde_json::to_vec(&LogsPayload {
    resource_logs: [ResourceLogs { resource: OtlpResource::new(service_name), scope_logs: [ScopeLogs { scope: OtlpScope { name: SCOPE_NAME }, log_records: OtlpLogSlice(logs) }] }],
  })
}
