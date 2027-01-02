use super::wasi;
use wasmtime::component::{ComponentType, Lift, WasmList, WasmStr};

#[derive(ComponentType, Lift)]
#[component(record)]
pub(super) struct LazyOtelKeyValue {
  pub(super) key: WasmStr,
  pub(super) value: WasmStr,
}

#[derive(ComponentType, Lift)]
#[component(record)]
pub(super) struct LazyOtelSpanContext {
  #[component(name = "trace-id")]
  pub(super) trace_id: WasmStr,
  #[component(name = "span-id")]
  pub(super) span_id: WasmStr,
  #[component(name = "trace-flags")]
  pub(super) _trace_flags: wasi::otel::tracing::TraceFlags,
  #[component(name = "is-remote")]
  pub(super) _is_remote: bool,
  #[component(name = "trace-state")]
  pub(super) _trace_state: WasmList<(WasmStr, WasmStr)>,
}

#[derive(ComponentType, Lift)]
#[component(record)]
pub(super) struct LazyOtelEvent {
  pub(super) name: WasmStr,
  pub(super) time: wasi::clocks::wall_clock::Datetime,
  pub(super) attributes: WasmList<LazyOtelKeyValue>,
}

#[derive(ComponentType, Lift)]
#[component(record)]
pub(super) struct LazyOtelLink {
  #[component(name = "span-context")]
  pub(super) _span_context: LazyOtelSpanContext,
  #[component(name = "attributes")]
  pub(super) _attributes: WasmList<LazyOtelKeyValue>,
}

#[derive(ComponentType, Lift)]
#[component(variant)]
pub(super) enum LazyOtelStatus {
  #[component(name = "unset")]
  Unset,
  #[component(name = "ok")]
  Ok,
  #[component(name = "error")]
  Error(WasmStr),
}

#[derive(ComponentType, Lift)]
#[component(record)]
pub(super) struct LazyOtelResource {
  #[component(name = "attributes")]
  pub(super) _attributes: WasmList<LazyOtelKeyValue>,
  #[component(name = "schema-url")]
  pub(super) _schema_url: Option<WasmStr>,
}

#[derive(ComponentType, Lift)]
#[component(record)]
pub(super) struct LazyOtelInstrumentationScope {
  pub(super) name: WasmStr,
  #[component(name = "version")]
  pub(super) _version: Option<WasmStr>,
  #[component(name = "schema-url")]
  pub(super) _schema_url: Option<WasmStr>,
  #[component(name = "attributes")]
  pub(super) _attributes: WasmList<LazyOtelKeyValue>,
}

#[derive(ComponentType, Lift)]
#[component(record)]
pub(super) struct LazyOtelLogRecord {
  pub(super) timestamp: Option<wasi::clocks::wall_clock::Datetime>,
  #[component(name = "observed-timestamp")]
  pub(super) observed_timestamp: Option<wasi::clocks::wall_clock::Datetime>,
  #[component(name = "severity-text")]
  pub(super) severity_text: Option<WasmStr>,
  #[component(name = "severity-number")]
  pub(super) severity_number: Option<u8>,
  pub(super) body: Option<WasmStr>,
  pub(super) attributes: Option<WasmList<LazyOtelKeyValue>>,
  #[component(name = "event-name")]
  pub(super) event_name: Option<WasmStr>,
  #[component(name = "resource")]
  pub(super) _resource: Option<LazyOtelResource>,
  #[component(name = "instrumentation-scope")]
  pub(super) _instrumentation_scope: Option<LazyOtelInstrumentationScope>,
}

#[derive(ComponentType, Lift)]
#[component(variant)]
pub(super) enum LazyOtelDataValue {
  #[component(name = "f64")]
  F64(f64),
  #[component(name = "s64")]
  S64(i64),
  #[component(name = "u64")]
  U64(u64),
}

#[derive(ComponentType, Lift)]
#[component(record)]
pub(super) struct LazyOtelDataPoint {
  pub(super) attributes: WasmList<LazyOtelKeyValue>,
  pub(super) value: LazyOtelDataValue,
}

#[derive(ComponentType, Lift)]
#[component(record)]
pub(super) struct LazyOtelHistogramDataPoint {
  pub(super) attributes: WasmList<LazyOtelKeyValue>,
  pub(super) count: u64,
  pub(super) bounds: WasmList<f64>,
  #[component(name = "bucket-counts")]
  pub(super) bucket_counts: WasmList<u64>,
  pub(super) min: Option<f64>,
  pub(super) max: Option<f64>,
  pub(super) sum: f64,
}

#[derive(ComponentType, Lift)]
#[component(record)]
pub(super) struct LazyOtelGauge {
  #[component(name = "data-points")]
  pub(super) data_points: WasmList<LazyOtelDataPoint>,
  #[component(name = "start-time")]
  pub(super) _start_time: Option<wasi::clocks::wall_clock::Datetime>,
  pub(super) time: wasi::clocks::wall_clock::Datetime,
}

#[derive(ComponentType, Lift)]
#[component(record)]
pub(super) struct LazyOtelSum {
  #[component(name = "data-points")]
  pub(super) data_points: WasmList<LazyOtelDataPoint>,
  #[component(name = "start-time")]
  pub(super) _start_time: wasi::clocks::wall_clock::Datetime,
  pub(super) time: wasi::clocks::wall_clock::Datetime,
  #[component(name = "temporality")]
  pub(super) _temporality: wasi::otel::metrics::Temporality,
  #[component(name = "is-monotonic")]
  pub(super) is_monotonic: bool,
}

#[derive(ComponentType, Lift)]
#[component(record)]
pub(super) struct LazyOtelHistogram {
  #[component(name = "data-points")]
  pub(super) data_points: WasmList<LazyOtelHistogramDataPoint>,
  #[component(name = "start-time")]
  pub(super) _start_time: wasi::clocks::wall_clock::Datetime,
  pub(super) time: wasi::clocks::wall_clock::Datetime,
  #[component(name = "temporality")]
  pub(super) _temporality: wasi::otel::metrics::Temporality,
}

#[derive(ComponentType, Lift)]
#[component(variant)]
pub(super) enum LazyOtelMetricData {
  #[component(name = "gauge")]
  Gauge(LazyOtelGauge),
  #[component(name = "sum")]
  Sum(LazyOtelSum),
  #[component(name = "histogram")]
  Histogram(LazyOtelHistogram),
}

#[derive(ComponentType, Lift)]
#[component(record)]
pub(super) struct LazyOtelMetric {
  pub(super) name: WasmStr,
  pub(super) description: WasmStr,
  pub(super) unit: WasmStr,
  pub(super) data: LazyOtelMetricData,
}

#[derive(ComponentType, Lift)]
#[component(record)]
pub(super) struct LazyOtelScopeMetrics {
  pub(super) scope: LazyOtelInstrumentationScope,
  pub(super) metrics: WasmList<LazyOtelMetric>,
}

#[derive(ComponentType, Lift)]
#[component(record)]
pub(super) struct LazyOtelResourceMetrics {
  #[component(name = "resource")]
  pub(super) _resource: LazyOtelResource,
  #[component(name = "scope-metrics")]
  pub(super) scope_metrics: WasmList<LazyOtelScopeMetrics>,
}

#[derive(ComponentType, Lift)]
#[component(record)]
pub(super) struct LazyOtelSpanData {
  pub(super) name: WasmStr,
  #[component(name = "span-context")]
  pub(super) span_context: LazyOtelSpanContext,
  #[component(name = "parent-span-id")]
  pub(super) parent_span_id: WasmStr,
  #[component(name = "span-kind")]
  pub(super) span_kind: wasi::otel::tracing::SpanKind,
  #[component(name = "start-time")]
  pub(super) start_time: wasi::clocks::wall_clock::Datetime,
  #[component(name = "end-time")]
  pub(super) end_time: wasi::clocks::wall_clock::Datetime,
  pub(super) attributes: WasmList<LazyOtelKeyValue>,
  pub(super) events: WasmList<LazyOtelEvent>,
  #[component(name = "links")]
  pub(super) _links: WasmList<LazyOtelLink>,
  pub(super) status: LazyOtelStatus,
  #[component(name = "instrumentation-scope")]
  pub(super) _instrumentation_scope: LazyOtelInstrumentationScope,
  #[component(name = "dropped-attributes")]
  pub(super) _dropped_attributes: u32,
  #[component(name = "dropped-events")]
  pub(super) _dropped_events: u32,
  #[component(name = "dropped-links")]
  pub(super) _dropped_links: u32,
}
