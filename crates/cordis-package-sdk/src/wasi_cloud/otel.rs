//! WASI OpenTelemetry (`wasi:otel/{tracing,metrics,logs}@0.2.0-rc.2`) guest wrappers.

/// WASI OpenTelemetry tracing (`wasi:otel/tracing@0.2.0-rc.2`) wrapper.
pub mod tracing {
  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  use super::super::wit;
  use alloc::{string::String, string::ToString, vec::Vec};
  use core::fmt;
  #[cfg(feature = "json")]
  use serde::Serialize;

  #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
  pub struct Datetime {
    pub seconds: u64,
    pub nanoseconds: u32,
  }
  impl Datetime {
    pub const fn new(seconds: u64, nanoseconds: u32) -> Self {
      Self { seconds, nanoseconds }
    }
    pub const fn from_unix_nanos(nanos: u64) -> Self {
      Self { seconds: nanos / 1_000_000_000, nanoseconds: (nanos % 1_000_000_000) as u32 }
    }
    pub const fn to_unix_nanos(self) -> u64 {
      self.seconds.saturating_mul(1_000_000_000).saturating_add(self.nanoseconds as u64)
    }
    /// Reads the current wall-clock timestamp (`wasi:clocks/wall-clock@0.2.0::now` on `wasm32`).
    pub fn now() -> Self {
      wall_clock_now()
    }
  }
  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  fn wall_clock_now() -> Datetime {
    let dt = wit::wasi::clocks::wall_clock::now();
    Datetime { seconds: dt.seconds, nanoseconds: dt.nanoseconds }
  }
  #[cfg(all(not(all(target_arch = "wasm32", feature = "wasi-cloud")), feature = "std"))]
  fn wall_clock_now() -> Datetime {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or_else(|_| Datetime::default(), |d| Datetime::new(d.as_secs(), d.subsec_nanos()))
  }
  #[cfg(all(not(all(target_arch = "wasm32", feature = "wasi-cloud")), not(feature = "std")))]
  fn wall_clock_now() -> Datetime {
    Datetime::default()
  }
  fn encode_json_string(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(s.len().saturating_add(2));
    out.push('"');
    for ch in s.chars() {
      match ch {
        '"' => out.push_str("\\\""),
        '\\' => out.push_str("\\\\"),
        '\x08' => out.push_str("\\b"),
        '\x0c' => out.push_str("\\f"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        c if (c as u32) < 0x20 => {
          let b = c as u8;
          out.push_str("\\u00");
          out.push(HEX[(b >> 4) as usize] as char);
          out.push(HEX[(b & 0x0f) as usize] as char);
        }
        c => out.push(c),
      }
    }
    out.push('"');
    out
  }
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct KeyValue {
    pub key: String,
    /// Value serialized as a JSON string per `wasi:otel/types@0.2.0-rc.2`.
    pub value: String,
  }
  impl KeyValue {
    /// Creates a string attribute with `value` JSON-encoded per `wasi:otel/types@0.2.0-rc.2`.
    pub fn new(key: impl Into<String>, value: impl AsRef<str>) -> Self {
      Self { key: key.into(), value: encode_json_string(value.as_ref()) }
    }
    /// Creates an attribute from a pre-encoded JSON value string.
    pub fn from_json(key: impl Into<String>, raw_json: impl Into<String>) -> Self {
      Self { key: key.into(), value: raw_json.into() }
    }
    /// Creates a JSON boolean attribute.
    pub fn bool(key: impl Into<String>, value: bool) -> Self {
      Self { key: key.into(), value: String::from(if value { "true" } else { "false" }) }
    }
    /// Creates a JSON integer attribute.
    pub fn i64(key: impl Into<String>, value: i64) -> Self {
      Self { key: key.into(), value: value.to_string() }
    }
    /// Creates a JSON number attribute (non-finite floats encode as `"null"`).
    pub fn f64(key: impl Into<String>, value: f64) -> Self {
      Self { key: key.into(), value: if value.is_finite() { value.to_string() } else { String::from("null") } }
    }
    /// Serializes any `Serialize` value as a JSON attribute string.
    #[cfg(feature = "json")]
    pub fn typed<T: Serialize + ?Sized>(key: impl Into<String>, value: &T) -> Result<Self, serde_json::Error> {
      Ok(Self { key: key.into(), value: serde_json::to_string(value)? })
    }
  }
  #[derive(Debug, Clone, Default, PartialEq, Eq)]
  pub struct InstrumentationScope {
    pub name: String,
    pub version: Option<String>,
    pub schema_url: Option<String>,
    pub attributes: Vec<KeyValue>,
  }
  impl InstrumentationScope {
    pub fn new(name: impl Into<String>) -> Self {
      Self { name: name.into(), ..Self::default() }
    }
  }
  #[derive(Debug, Clone, Default, PartialEq, Eq)]
  pub struct SpanContext {
    pub trace_id: String,
    pub span_id: String,
    pub sampled: bool,
    pub is_remote: bool,
    pub trace_state: Vec<(String, String)>,
  }
  fn is_valid_w3c_hex_id(raw: &str, expected_len: usize) -> bool {
    raw.len() == expected_len && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) && raw.bytes().any(|b| b != b'0')
  }
  impl SpanContext {
    pub fn is_valid(&self) -> bool {
      is_valid_w3c_hex_id(&self.trace_id, 32) && is_valid_w3c_hex_id(&self.span_id, 16)
    }
  }
  #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
  pub enum SpanKind {
    Client,
    Server,
    Producer,
    Consumer,
    #[default]
    Internal,
  }
  impl SpanKind {
    pub const fn as_str(self) -> &'static str {
      match self {
        Self::Client => "client",
        Self::Server => "server",
        Self::Producer => "producer",
        Self::Consumer => "consumer",
        Self::Internal => "internal",
      }
    }
  }
  impl fmt::Display for SpanKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.write_str(self.as_str())
    }
  }
  #[derive(Debug, Clone, Default, PartialEq, Eq)]
  pub enum SpanStatus {
    #[default]
    Unset,
    Ok,
    Error(String),
  }
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct SpanEvent {
    pub name: String,
    pub time: Datetime,
    pub attributes: Vec<KeyValue>,
  }
  impl SpanEvent {
    pub fn new(name: impl Into<String>, time: Datetime) -> Self {
      Self { name: name.into(), time, attributes: Vec::new() }
    }
    pub fn with_attribute(mut self, key: impl Into<String>, value: impl AsRef<str>) -> Self {
      self.attributes.push(KeyValue::new(key, value));
      self
    }
    pub fn with_attribute_kv(mut self, kv: KeyValue) -> Self {
      self.attributes.push(kv);
      self
    }
  }
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct SpanLink {
    pub span_context: SpanContext,
    pub attributes: Vec<KeyValue>,
  }
  #[derive(Debug, Clone, Default, PartialEq, Eq)]
  pub struct SpanData {
    pub name: String,
    pub span_context: SpanContext,
    pub parent_span_id: String,
    pub span_kind: SpanKind,
    pub start_time: Datetime,
    pub end_time: Datetime,
    pub attributes: Vec<KeyValue>,
    pub events: Vec<SpanEvent>,
    pub links: Vec<SpanLink>,
    pub status: SpanStatus,
    pub instrumentation_scope: InstrumentationScope,
    pub dropped_attributes: u32,
    pub dropped_events: u32,
    pub dropped_links: u32,
  }
  macro_rules! span_setters {
    ($($fn:ident($arg:ident: $ty:ty) => $field:ident = $val:expr;)*) => {
      $(pub fn $fn(mut self, $arg: $ty) -> Self { self.$field = $val; self })*
    };
  }
  macro_rules! span_pushers {
    ($($fn:ident($($arg:ident: $ty:ty),+) => $field:ident.push($val:expr);)*) => {
      $(pub fn $fn(mut self, $($arg: $ty),+) -> Self { self.$field.push($val); self })*
    };
  }
  impl SpanData {
    pub fn new(name: impl Into<String>, span_context: SpanContext) -> Self {
      Self { name: name.into(), span_context, ..Self::default() }
    }
    span_setters! {
      with_parent_span_id(parent_span_id: impl Into<String>) => parent_span_id = parent_span_id.into();
      with_kind(kind: SpanKind) => span_kind = kind;
      with_start_time(start_time: Datetime) => start_time = start_time;
      with_end_time(end_time: Datetime) => end_time = end_time;
      with_status(status: SpanStatus) => status = status;
      with_scope(scope: InstrumentationScope) => instrumentation_scope = scope;
    }
    span_pushers! {
      with_attribute(key: impl Into<String>, value: impl AsRef<str>) => attributes.push(KeyValue::new(key, value));
      with_attribute_kv(kv: KeyValue) => attributes.push(kv);
      with_event(event: SpanEvent) => events.push(event);
    }
  }
  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  mod wit_conv {
    use super::{
      super::{super::wit::wasi::otel::tracing as wit_tr, otel_wit},
      *,
    };
    pub(super) fn to_trace_state(ctx: &SpanContext) -> Vec<(&str, &str)> {
      ctx.trace_state.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect()
    }
    pub(super) fn to_wit_ctx<'a>(ctx: &'a SpanContext, trace_state: &'a [(&'a str, &'a str)]) -> wit_tr::SpanContextParam<'a> {
      wit_tr::SpanContextParam {
        trace_id: &ctx.trace_id,
        span_id: &ctx.span_id,
        trace_flags: if ctx.sampled { wit_tr::TraceFlags::SAMPLED } else { wit_tr::TraceFlags::empty() },
        is_remote: ctx.is_remote,
        trace_state,
      }
    }
    pub(super) fn from_wit_ctx(ctx: wit_tr::SpanContextResult) -> SpanContext {
      SpanContext {
        trace_id: ctx.trace_id,
        span_id: ctx.span_id,
        sampled: (ctx.trace_flags & wit_tr::TraceFlags::SAMPLED) == wit_tr::TraceFlags::SAMPLED,
        is_remote: ctx.is_remote,
        trace_state: ctx.trace_state,
      }
    }
    pub(super) fn with_wit_span_data(d: &SpanData, f: impl FnOnce(wit_tr::SpanData<'_>)) {
      let ts = to_trace_state(&d.span_context);
      let attrs = otel_wit::to_kvs(&d.attributes);
      let scope_attrs = otel_wit::to_kvs(&d.instrumentation_scope.attributes);
      let event_attrs: Vec<_> = d.events.iter().map(|e| otel_wit::to_kvs(&e.attributes)).collect();
      let events: Vec<_> = d.events.iter().zip(&event_attrs).map(|(e, a)| wit_tr::Event { name: &e.name, time: otel_wit::to_dt(e.time), attributes: a }).collect();
      let link_ts: Vec<_> = d.links.iter().map(|l| to_trace_state(&l.span_context)).collect();
      let link_attrs: Vec<_> = d.links.iter().map(|l| otel_wit::to_kvs(&l.attributes)).collect();
      let links: Vec<_> = d.links.iter().zip(link_ts.iter().zip(&link_attrs)).map(|(l, (ts, a))| wit_tr::Link { span_context: to_wit_ctx(&l.span_context, ts), attributes: a }).collect();
      let span = wit_tr::SpanData {
        name: &d.name,
        span_context: to_wit_ctx(&d.span_context, &ts),
        parent_span_id: &d.parent_span_id,
        span_kind: match d.span_kind {
          SpanKind::Client => wit_tr::SpanKind::Client,
          SpanKind::Server => wit_tr::SpanKind::Server,
          SpanKind::Producer => wit_tr::SpanKind::Producer,
          SpanKind::Consumer => wit_tr::SpanKind::Consumer,
          SpanKind::Internal => wit_tr::SpanKind::Internal,
        },
        start_time: otel_wit::to_dt(d.start_time),
        end_time: otel_wit::to_dt(d.end_time),
        attributes: &attrs,
        events: &events,
        links: &links,
        status: match &d.status {
          SpanStatus::Unset => wit_tr::Status::Unset,
          SpanStatus::Ok => wit_tr::Status::Ok,
          SpanStatus::Error(msg) => wit_tr::Status::Error(msg.as_str()),
        },
        instrumentation_scope: otel_wit::to_scope(&d.instrumentation_scope, &scope_attrs),
        dropped_attributes: d.dropped_attributes,
        dropped_events: d.dropped_events,
        dropped_links: d.dropped_links,
      };
      f(span);
    }
  }
  impl_wasi_fns! {
    outer_span_context() -> SpanContext { wit_conv::from_wit_ctx(wit::wasi::otel::tracing::outer_span_context()); native: SpanContext::default() }
    on_start(context: &SpanContext) {
      {
        let ts = wit_conv::to_trace_state(context);
        wit::wasi::otel::tracing::on_start(wit_conv::to_wit_ctx(context, &ts));
      }; native: ()
    }
    on_end(span_data: &SpanData) { wit_conv::with_wit_span_data(span_data, wit::wasi::otel::tracing::on_end); native: () }
  }
  /// Creates a child [`SpanData`] correlated with the active host [`outer_span_context`].
  pub fn child_span(name: impl Into<String>, span_id: impl Into<String>) -> SpanData {
    let outer = outer_span_context();
    let ctx = SpanContext { trace_id: outer.trace_id, span_id: span_id.into(), sampled: outer.sampled, is_remote: false, trace_state: outer.trace_state };
    SpanData::new(name, ctx).with_parent_span_id(outer.span_id).with_start_time(wall_clock_now())
  }
  /// RAII guard that emits [`on_start`] on creation and [`on_end`] when dropped or ended.
  #[derive(Debug)]
  pub struct SpanGuard {
    data: SpanData,
    end_time_overridden: bool,
    ended: bool,
  }
  macro_rules! span_guard_mutators {
    ($($fn:ident($($arg:ident: $ty:ty),+) => $field:ident.$op:ident($val:expr);)*) => {
      $(pub fn $fn(&mut self, $($arg: $ty),+) -> &mut Self { self.data.$field.$op($val); self })*
    };
    (set $($fn:ident($arg:ident: $ty:ty) => $field:ident;)*) => {
      $(pub fn $fn(&mut self, $arg: $ty) -> &mut Self { self.data.$field = $arg; self })*
    };
  }
  impl SpanGuard {
    pub fn start(mut data: SpanData) -> Self {
      if data.start_time == Datetime::default() {
        data.start_time = wall_clock_now();
      }
      let end_time_overridden = data.end_time != Datetime::default();
      on_start(&data.span_context);
      Self { data, end_time_overridden, ended: false }
    }
    pub fn data(&self) -> &SpanData {
      &self.data
    }
    span_guard_mutators! {
      set_attribute(key: impl Into<String>, value: impl AsRef<str>) => attributes.push(KeyValue::new(key, value));
      set_attribute_kv(kv: KeyValue) => attributes.push(kv);
      add_event(event: SpanEvent) => events.push(event);
    }
    span_guard_mutators! {
      set
      set_status(status: SpanStatus) => status;
      set_kind(kind: SpanKind) => span_kind;
      set_start_time(start_time: Datetime) => start_time;
    }
    pub fn set_end_time(&mut self, end_time: Datetime) -> &mut Self {
      self.data.end_time = end_time;
      self.end_time_overridden = true;
      self
    }
    fn finish(&mut self) {
      if !self.ended {
        self.ended = true;
        if !self.end_time_overridden {
          let now = wall_clock_now();
          self.data.end_time = if now.to_unix_nanos() < self.data.start_time.to_unix_nanos() { self.data.start_time } else { now };
        }
        on_end(&self.data);
      }
    }
    pub fn end(mut self) {
      self.finish();
    }
  }
  impl Drop for SpanGuard {
    fn drop(&mut self) {
      self.finish();
    }
  }
  pub fn start_child_span(name: impl Into<String>, span_id: impl Into<String>) -> SpanGuard {
    SpanGuard::start(child_span(name, span_id))
  }
}

/// WASI OpenTelemetry Metrics (`wasi:otel/metrics@0.2.0-rc.2`).
pub mod metrics {
  use super::tracing::{Datetime, InstrumentationScope, KeyValue};
  use alloc::{string::String, vec::Vec};

  #[derive(Debug, Clone, Default, PartialEq, Eq)]
  pub struct OtelResource {
    pub attributes: Vec<KeyValue>,
    pub schema_url: Option<String>,
  }
  #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
  pub enum Temporality {
    #[default]
    Cumulative,
    Delta,
    LowMemory,
  }
  #[derive(Debug, Clone, Copy, PartialEq)]
  pub enum MetricValue {
    F64(f64),
    S64(i64),
    U64(u64),
  }
  #[derive(Debug, Clone, PartialEq)]
  pub struct MetricDataPoint {
    pub attributes: Vec<KeyValue>,
    pub value: MetricValue,
  }
  impl MetricDataPoint {
    pub fn new(value: MetricValue) -> Self {
      Self { attributes: Vec::new(), value }
    }
    pub fn with_attribute(mut self, key: impl Into<String>, value: impl AsRef<str>) -> Self {
      self.attributes.push(KeyValue::new(key, value));
      self
    }
  }
  #[derive(Debug, Clone, PartialEq)]
  pub struct HistogramDataPoint {
    pub attributes: Vec<KeyValue>,
    pub count: u64,
    pub bounds: Vec<f64>,
    pub bucket_counts: Vec<u64>,
    pub min: Option<f64>,
    pub max: Option<f64>,
    pub sum: f64,
  }
  #[derive(Debug, Clone, PartialEq)]
  pub enum MetricData {
    Gauge { data_points: Vec<MetricDataPoint>, start_time: Option<Datetime>, time: Datetime },
    Sum { data_points: Vec<MetricDataPoint>, start_time: Datetime, time: Datetime, temporality: Temporality, is_monotonic: bool },
    Histogram { data_points: Vec<HistogramDataPoint>, start_time: Datetime, time: Datetime, temporality: Temporality },
  }
  #[derive(Debug, Clone, PartialEq)]
  pub struct Metric {
    pub name: String,
    pub description: String,
    pub unit: String,
    pub data: MetricData,
  }
  #[derive(Debug, Clone, Default, PartialEq)]
  pub struct ScopeMetrics {
    pub scope: InstrumentationScope,
    pub metrics: Vec<Metric>,
  }
  #[derive(Debug, Clone, Default, PartialEq)]
  pub struct ResourceMetrics {
    pub resource: OtelResource,
    pub scope_metrics: Vec<ScopeMetrics>,
  }
  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  mod wit_conv {
    use super::{
      super::{
        super::wit::wasi::otel::{metrics as wit_m, types as wit_ty},
        otel_wit,
      },
      *,
    };
    fn to_temp(t: Temporality) -> wit_m::Temporality {
      match t {
        Temporality::Cumulative => wit_m::Temporality::Cumulative,
        Temporality::Delta => wit_m::Temporality::Delta,
        Temporality::LowMemory => wit_m::Temporality::LowMemory,
      }
    }
    fn to_dp<'a>(dp: &MetricDataPoint, attributes: &'a [wit_ty::KeyValue<'a>]) -> wit_m::DataPoint<'a> {
      wit_m::DataPoint {
        attributes,
        value: match dp.value {
          MetricValue::F64(v) => wit_m::DataValue::F64(v),
          MetricValue::S64(v) => wit_m::DataValue::S64(v),
          MetricValue::U64(v) => wit_m::DataValue::U64(v),
        },
      }
    }
    fn take<'a, T>(slice: &'a [T], cursor: &mut usize, len: usize) -> &'a [T] {
      let end = *cursor + len;
      let out = &slice[*cursor..end];
      *cursor = end;
      out
    }
    pub(super) fn with_wit_rm<R>(rm: &ResourceMetrics, f: impl FnOnce(wit_m::ResourceMetrics<'_>) -> R) -> R {
      let mut all_kvs = Vec::new();
      all_kvs.extend(rm.resource.attributes.iter().map(otel_wit::to_kv));
      for sm in &rm.scope_metrics {
        all_kvs.extend(sm.scope.attributes.iter().map(otel_wit::to_kv));
      }
      for sm in &rm.scope_metrics {
        for m in &sm.metrics {
          match &m.data {
            MetricData::Gauge { data_points, .. } | MetricData::Sum { data_points, .. } => {
              for dp in data_points {
                all_kvs.extend(dp.attributes.iter().map(otel_wit::to_kv));
              }
            }
            MetricData::Histogram { data_points, .. } => {
              for hp in data_points {
                all_kvs.extend(hp.attributes.iter().map(otel_wit::to_kv));
              }
            }
          }
        }
      }
      let mut kv_i = 0;
      let res_attrs = take(&all_kvs, &mut kv_i, rm.resource.attributes.len());
      let scope_attrs: Vec<_> = rm.scope_metrics.iter().map(|sm| take(&all_kvs, &mut kv_i, sm.scope.attributes.len())).collect();
      let (mut all_dps, mut all_hdps) = (Vec::new(), Vec::new());
      for sm in &rm.scope_metrics {
        for m in &sm.metrics {
          match &m.data {
            MetricData::Gauge { data_points, .. } | MetricData::Sum { data_points, .. } => {
              for dp in data_points {
                all_dps.push(to_dp(dp, take(&all_kvs, &mut kv_i, dp.attributes.len())));
              }
            }
            MetricData::Histogram { data_points, .. } => {
              for hp in data_points {
                all_hdps.push(wit_m::HistogramDataPoint {
                  attributes: take(&all_kvs, &mut kv_i, hp.attributes.len()),
                  count: hp.count,
                  bounds: &hp.bounds,
                  bucket_counts: &hp.bucket_counts,
                  min: hp.min,
                  max: hp.max,
                  sum: hp.sum,
                });
              }
            }
          }
        }
      }
      let (mut dp_i, mut hdp_i) = (0, 0);
      let mut all_metrics = Vec::new();
      for sm in &rm.scope_metrics {
        for m in &sm.metrics {
          let data = match &m.data {
            MetricData::Gauge { data_points, start_time, time } => {
              wit_m::MetricData::Gauge(wit_m::Gauge { data_points: take(&all_dps, &mut dp_i, data_points.len()), start_time: start_time.map(otel_wit::to_dt), time: otel_wit::to_dt(*time) })
            }
            MetricData::Sum { data_points, start_time, time, temporality, is_monotonic } => wit_m::MetricData::Sum(wit_m::Sum {
              data_points: take(&all_dps, &mut dp_i, data_points.len()),
              start_time: otel_wit::to_dt(*start_time),
              time: otel_wit::to_dt(*time),
              temporality: to_temp(*temporality),
              is_monotonic: *is_monotonic,
            }),
            MetricData::Histogram { data_points, start_time, time, temporality } => wit_m::MetricData::Histogram(wit_m::Histogram {
              data_points: take(&all_hdps, &mut hdp_i, data_points.len()),
              start_time: otel_wit::to_dt(*start_time),
              time: otel_wit::to_dt(*time),
              temporality: to_temp(*temporality),
            }),
          };
          all_metrics.push(wit_m::Metric { name: &m.name, description: &m.description, unit: &m.unit, data });
        }
      }
      let mut m_i = 0;
      let scope_metrics: Vec<_> = rm
        .scope_metrics
        .iter()
        .zip(scope_attrs)
        .map(|(sm, attrs)| wit_m::ScopeMetrics { scope: otel_wit::to_scope(&sm.scope, attrs), metrics: take(&all_metrics, &mut m_i, sm.metrics.len()) })
        .collect();
      let wit_rm = wit_m::ResourceMetrics { resource: otel_wit::to_resource(&rm.resource, res_attrs), scope_metrics: &scope_metrics };
      f(wit_rm)
    }
  }
  impl_wasi_fns! {
    export(rm: &ResourceMetrics) -> Result<(), String> { wit_conv::with_wit_rm(rm, super::super::wit::wasi::otel::metrics::export); native: Ok(()) }
  }
}

/// WASI OpenTelemetry Logs (`wasi:otel/logs@0.2.0-rc.2`).
pub mod logs {
  use super::{
    metrics::OtelResource,
    tracing::{Datetime, InstrumentationScope, KeyValue},
  };
  use alloc::{string::String, vec::Vec};

  #[derive(Debug, Clone, Default, PartialEq, Eq)]
  pub struct OtelLogRecord {
    pub timestamp: Option<Datetime>,
    pub observed_timestamp: Option<Datetime>,
    pub severity_text: Option<String>,
    pub severity_number: Option<u8>,
    pub body: Option<String>,
    pub attributes: Option<Vec<KeyValue>>,
    pub event_name: Option<String>,
    pub resource: Option<OtelResource>,
    pub instrumentation_scope: Option<InstrumentationScope>,
  }
  impl OtelLogRecord {
    pub fn new(body: impl Into<String>) -> Self {
      Self { body: Some(body.into()), ..Self::default() }
    }
    pub fn with_severity(mut self, number: u8, text: impl Into<String>) -> Self {
      self.severity_number = Some(number);
      self.severity_text = Some(text.into());
      self
    }
    pub fn with_event_name(mut self, name: impl Into<String>) -> Self {
      self.event_name = Some(name.into());
      self
    }
    pub fn with_attribute(mut self, key: impl Into<String>, value: impl AsRef<str>) -> Self {
      self.attributes.get_or_insert_with(Vec::new).push(KeyValue::new(key, value));
      self
    }
  }
  impl_wasi_fns! {
    on_emit(record: &OtelLogRecord) {
      {
        use super::{super::wit::wasi::otel::logs as wit_l, otel_wit};
        let attrs = record.attributes.as_deref().map(otel_wit::to_kvs);
        let res_attrs = record.resource.as_ref().map(|r| otel_wit::to_kvs(&r.attributes));
        let scope_attrs = record.instrumentation_scope.as_ref().map(|s| otel_wit::to_kvs(&s.attributes));
        let wit_rec = wit_l::LogRecord {
          timestamp: record.timestamp.map(otel_wit::to_dt),
          observed_timestamp: record.observed_timestamp.map(otel_wit::to_dt),
          severity_text: record.severity_text.as_deref(),
          severity_number: record.severity_number,
          body: record.body.as_deref(),
          attributes: attrs.as_deref(),
          event_name: record.event_name.as_deref(),
          resource: record.resource.as_ref().zip(res_attrs.as_deref()).map(|(r, a)| otel_wit::to_resource(r, a)),
          instrumentation_scope: record.instrumentation_scope.as_ref().zip(scope_attrs.as_deref()).map(|(s, a)| otel_wit::to_scope(s, a)),
        };
        wit_l::on_emit(wit_rec);
      }; native: ()
    }
  }
}

#[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
mod otel_wit {
  use super::{
    super::wit::wasi::{clocks::wall_clock as wit_clock, otel::types as wit_ty},
    metrics::OtelResource,
    tracing::{Datetime, InstrumentationScope, KeyValue},
  };
  use alloc::vec::Vec;
  pub(super) fn to_dt(dt: Datetime) -> wit_clock::Datetime {
    wit_clock::Datetime { seconds: dt.seconds, nanoseconds: dt.nanoseconds }
  }
  pub(super) fn to_kv(kv: &KeyValue) -> wit_ty::KeyValue<'_> {
    wit_ty::KeyValue { key: &kv.key, value: &kv.value }
  }
  pub(super) fn to_kvs(kvs: &[KeyValue]) -> Vec<wit_ty::KeyValue<'_>> {
    kvs.iter().map(to_kv).collect()
  }
  pub(super) fn to_resource<'a>(r: &'a OtelResource, attributes: &'a [wit_ty::KeyValue<'a>]) -> wit_ty::Resource<'a> {
    wit_ty::Resource { attributes, schema_url: r.schema_url.as_deref() }
  }
  pub(super) fn to_scope<'a>(s: &'a InstrumentationScope, attributes: &'a [wit_ty::KeyValue<'a>]) -> wit_ty::InstrumentationScope<'a> {
    wit_ty::InstrumentationScope { name: &s.name, version: s.version.as_deref(), schema_url: s.schema_url.as_deref(), attributes }
  }
}
