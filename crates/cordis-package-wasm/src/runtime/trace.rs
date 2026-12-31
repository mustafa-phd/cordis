use std::{
  future::Future,
  sync::atomic::{AtomicU64, Ordering},
  time::{SystemTime, UNIX_EPOCH},
};

const MAX_TRACESTATE_BYTES: usize = 512;
static TRACE_COUNTER: AtomicU64 = AtomicU64::new(1);

tokio::task_local! {
  static ACTIVE_TRACE_CONTEXT: WasmTraceContext;
}

/// W3C Trace Context (`traceparent` / `tracestate`) propagated across WASM HTTP hops.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmTraceContext {
  pub trace_id: [u8; 16],
  pub span_id: [u8; 8],
  pub parent_span_id: Option<[u8; 8]>,
  pub trace_flags: u8,
  pub tracestate: Option<String>,
}

/// OpenTelemetry span kind carried on [`WasmSpanRecord`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum WasmSpanKind {
  Client,
  Server,
  Producer,
  Consumer,
  #[default]
  Internal,
}

/// OpenTelemetry span status carried on [`WasmSpanRecord`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum WasmSpanStatus {
  #[default]
  Unset,
  Ok,
  Error(String),
}

/// Timestamped event annotation attached to a [`WasmSpanRecord`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmSpanEvent {
  pub name: String,
  pub time_unix_nanos: u64,
  pub attributes: Vec<(String, String)>,
}

/// Lightweight span record emitted to [`crate::WasmPluginObserver`] hooks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmSpanRecord {
  pub trace_id: String,
  pub span_id: String,
  pub parent_span_id: Option<String>,
  pub name: String,
  pub duration_us: u64,
  pub is_error: bool,
  pub start_time_unix_nanos: Option<u64>,
  pub end_time_unix_nanos: Option<u64>,
  pub kind: WasmSpanKind,
  pub status: WasmSpanStatus,
  pub attributes: Vec<(String, String)>,
  pub events: Vec<WasmSpanEvent>,
}

/// Scalar numeric value carried on a [`WasmOtelMetricDataPoint`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum WasmOtelMetricValue {
  F64(f64),
  I64(i64),
  U64(u64),
}

/// Single scalar metric data point emitted via `wasi:otel/metrics`.
#[derive(Debug, Clone, PartialEq)]
pub struct WasmOtelMetricDataPoint {
  pub value: WasmOtelMetricValue,
  pub attributes: Vec<(String, String)>,
}

/// Single histogram data point emitted via `wasi:otel/metrics`.
#[derive(Debug, Clone, PartialEq)]
pub struct WasmOtelHistogramDataPoint {
  pub count: u64,
  pub sum: f64,
  pub min: Option<f64>,
  pub max: Option<f64>,
  pub bounds: Vec<f64>,
  pub bucket_counts: Vec<u64>,
  pub attributes: Vec<(String, String)>,
}

/// Aggregation payload carried on a [`WasmOtelMetricRecord`].
#[derive(Debug, Clone, PartialEq)]
pub enum WasmOtelMetricData {
  Gauge(Vec<WasmOtelMetricDataPoint>),
  Sum { is_monotonic: bool, data_points: Vec<WasmOtelMetricDataPoint> },
  Histogram(Vec<WasmOtelHistogramDataPoint>),
}

/// Lightweight metric record emitted to [`crate::WasmPluginObserver`] hooks via `wasi:otel/metrics`.
#[derive(Debug, Clone, PartialEq)]
pub struct WasmOtelMetricRecord {
  pub name: String,
  pub description: String,
  pub unit: String,
  pub scope_name: String,
  pub time_unix_nanos: u64,
  pub data: WasmOtelMetricData,
}

/// Lightweight structured log record emitted to [`crate::WasmPluginObserver`] hooks via `wasi:otel/logs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmOtelLogRecord {
  pub timestamp_unix_nanos: Option<u64>,
  pub observed_timestamp_unix_nanos: Option<u64>,
  pub severity_text: Option<String>,
  pub severity_number: Option<u8>,
  pub body: Option<String>,
  pub event_name: Option<String>,
  pub attributes: Vec<(String, String)>,
}

fn next_entropy_bytes() -> [u8; 32] {
  let seq = TRACE_COUNTER.fetch_add(1, Ordering::Relaxed);
  let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0u128, |d| d.as_nanos());
  let mut seed = [0u8; 24];
  seed[..8].copy_from_slice(&seq.to_le_bytes());
  seed[8..].copy_from_slice(&nanos.to_le_bytes());
  cordis_integrity::blake3_hash(&seed).into()
}

fn non_zero_slice<const N: usize>(raw: &[u8]) -> [u8; N] {
  let mut out = [0u8; N];
  out.copy_from_slice(&raw[..N]);
  if out.iter().all(|&b| b == 0) {
    out[N - 1] = 1;
  }
  out
}

fn sanitize_tracestate(raw: &str) -> Option<String> {
  let trimmed = raw.trim();
  if trimmed.is_empty() || trimmed.len() > MAX_TRACESTATE_BYTES || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
    return None;
  }
  Some(trimmed.to_owned())
}

impl WasmTraceContext {
  pub fn new_root() -> Self {
    let entropy = next_entropy_bytes();
    Self { trace_id: non_zero_slice::<16>(&entropy[..16]), span_id: non_zero_slice::<8>(&entropy[16..24]), parent_span_id: None, trace_flags: 0x01, tracestate: None }
  }

  pub fn parse_traceparent(raw: &str) -> Option<Self> {
    let (trace_id, span_id, trace_flags) = cordis_integrity::parse_traceparent(raw)?;
    Some(Self { trace_id, span_id, parent_span_id: None, trace_flags, tracestate: None })
  }

  pub fn child(&self) -> Self {
    let entropy = next_entropy_bytes();
    Self { trace_id: self.trace_id, span_id: non_zero_slice::<8>(&entropy[..8]), parent_span_id: Some(self.span_id), trace_flags: self.trace_flags, tracestate: self.tracestate.clone() }
  }

  pub fn trace_id_hex(&self) -> String {
    cordis_integrity::encode_hex_lower(&self.trace_id)
  }

  pub fn span_id_hex(&self) -> String {
    cordis_integrity::encode_hex_lower(&self.span_id)
  }

  pub fn parent_span_id_hex(&self) -> Option<String> {
    self.parent_span_id.as_ref().map(|id| cordis_integrity::encode_hex_lower(id))
  }

  pub fn to_traceparent(&self) -> String {
    cordis_integrity::format_traceparent(&self.trace_id, &self.span_id, self.trace_flags).unwrap_or_else(|| format!("00-{}-{}-{:02x}", self.trace_id_hex(), self.span_id_hex(), self.trace_flags))
  }

  pub fn to_span_record(&self, name: impl Into<String>, duration_us: u64, is_error: bool) -> WasmSpanRecord {
    WasmSpanRecord {
      trace_id: self.trace_id_hex(),
      span_id: self.span_id_hex(),
      parent_span_id: self.parent_span_id_hex(),
      name: name.into(),
      duration_us,
      is_error,
      start_time_unix_nanos: None,
      end_time_unix_nanos: None,
      kind: WasmSpanKind::Internal,
      status: if is_error { WasmSpanStatus::Error(String::new()) } else { WasmSpanStatus::Ok },
      attributes: Vec::new(),
      events: Vec::new(),
    }
  }

  /// Parses the optional W3C `tracestate` header into bounded `(key, value)` pairs.
  pub fn tracestate_entries(&self, max_entries: usize, max_str_bytes: usize) -> Vec<(String, String)> {
    let Some(raw) = self.tracestate.as_deref() else {
      return Vec::new();
    };
    if max_entries == 0 || max_str_bytes == 0 {
      return Vec::new();
    }
    let mut out = Vec::new();
    for member in raw.split(',') {
      if out.len() >= max_entries {
        break;
      }
      let trimmed = member.trim();
      if let Some((k, v)) = trimmed.split_once('=') {
        let (k, v) = (k.trim(), v.trim());
        if !k.is_empty() {
          out.push((k[..k.floor_char_boundary(max_str_bytes)].to_owned(), v[..v.floor_char_boundary(max_str_bytes)].to_owned()));
        }
      }
    }
    out
  }

  pub fn extract_or_new_from_bytes<'a>(headers: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> Self {
    let (mut parsed, mut tracestate) = (None, None);
    for (k, v) in headers {
      if parsed.is_none() && k.eq_ignore_ascii_case("traceparent") {
        if let Ok(s) = std::str::from_utf8(v) {
          parsed = Self::parse_traceparent(s);
        }
      } else if tracestate.is_none()
        && k.eq_ignore_ascii_case("tracestate")
        && let Ok(s) = std::str::from_utf8(v)
      {
        tracestate = sanitize_tracestate(s);
      }
    }
    match parsed {
      Some(mut parent) => {
        parent.tracestate = tracestate;
        parent.child()
      }
      None => Self::new_root(),
    }
  }

  fn inject_headers<V>(&self, headers: &mut Vec<(String, V)>, convert: fn(String) -> V) {
    let want_ts = self.tracestate.is_some();
    let (mut has_tp, mut has_ts) = (false, !want_ts);
    for (k, _) in headers.iter() {
      if !has_tp && k.eq_ignore_ascii_case("traceparent") {
        has_tp = true;
      } else if !has_ts && k.eq_ignore_ascii_case("tracestate") {
        has_ts = true;
      }
      if has_tp && has_ts {
        return;
      }
    }
    if !has_tp {
      headers.push(("traceparent".to_owned(), convert(self.to_traceparent())));
      if !has_ts && let Some(ref ts) = self.tracestate {
        headers.push(("tracestate".to_owned(), convert(ts.clone())));
      }
    }
  }

  pub fn inject_into_bytes(&self, headers: &mut Vec<(String, Vec<u8>)>) {
    self.inject_headers(headers, String::into_bytes);
  }

  #[cfg(feature = "bridge-http")]
  pub fn inject_into_strings(&self, headers: &mut Vec<(String, String)>) {
    self.inject_headers(headers, std::convert::identity);
  }

  #[cfg(feature = "bridge-http")]
  pub fn inject_into_http_headers(&self, headers: &mut crate::wire::services::http::HttpHeaders) {
    if !headers.contains_key("traceparent") {
      headers.append("traceparent", self.to_traceparent());
      if let Some(ref ts) = self.tracestate
        && !headers.contains_key("tracestate")
      {
        headers.append("tracestate", ts.clone());
      }
    }
  }
}

pub fn current_trace_context() -> Option<WasmTraceContext> {
  ACTIVE_TRACE_CONTEXT.try_with(Clone::clone).ok()
}

pub async fn with_trace_context<F: Future>(ctx: WasmTraceContext, fut: F) -> F::Output {
  ACTIVE_TRACE_CONTEXT.scope(ctx, fut).await
}
