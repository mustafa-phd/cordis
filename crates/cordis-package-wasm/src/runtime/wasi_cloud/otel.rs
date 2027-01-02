use super::{
  HOST_HEAP_BUDGET_ERR,
  otel_types::{LazyOtelDataPoint, LazyOtelDataValue, LazyOtelKeyValue, LazyOtelLogRecord, LazyOtelMetricData, LazyOtelResourceMetrics, LazyOtelSpanContext, LazyOtelSpanData, LazyOtelStatus},
  wasi,
};
use crate::runtime::{
  handle::WasmPluginObserver,
  store::{HostHeapReservation, WasmStoreState, charge_host_call},
  trace::{
    WasmOtelHistogramDataPoint, WasmOtelLogRecord, WasmOtelMetricData, WasmOtelMetricDataPoint, WasmOtelMetricRecord, WasmOtelMetricValue, WasmSpanEvent, WasmSpanKind, WasmSpanRecord, WasmSpanStatus,
    WasmTraceContext, current_trace_context,
  },
};
use wasmtime::component::{ComponentType, Lift, Linker, WasmList};

const MAX_OTEL_METRIC_SCOPES_SCANNED: usize = 256;
const EMPTY_TRACE_ID: &str = "00000000000000000000000000000000";
const EMPTY_SPAN_ID: &str = "0000000000000000";

type OtelRecordBuilder<T, R> = fn(&mut wasmtime::StoreContextMut<'_, WasmStoreState>, T) -> wasmtime::Result<Option<(R, HostHeapReservation)>>;

#[inline]
fn trunc_str_budgeted(s: &str, max_bytes: usize, res: &mut HostHeapReservation) -> Option<String> {
  let slice = &s[..s.floor_char_boundary(max_bytes)];
  res.try_grow(slice.len()).then(|| slice.to_owned())
}

#[inline]
fn validate_w3c_hex_id(raw: &str, expected_len: usize) -> Option<String> {
  if raw.len() != expected_len || !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) || raw.bytes().all(|b| b == b'0') {
    return None;
  }
  Some(raw.to_owned())
}

fn lift_bounded_map<T: ComponentType + Lift + 'static, U>(
  store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, list: &WasmList<T>, limit: usize, res: &mut HostHeapReservation,
  mut map: impl FnMut(&mut wasmtime::StoreContextMut<'_, WasmStoreState>, T, &mut HostHeapReservation) -> wasmtime::Result<Option<U>>,
) -> wasmtime::Result<Option<Vec<U>>> {
  let count = list.len().min(limit);
  if !res.try_grow(count.saturating_mul(size_of::<U>())) {
    return Ok(None);
  }
  let mut out = Vec::with_capacity(count);
  for i in 0..count {
    let Some(item) = list.get(&mut *store, i) else {
      break;
    };
    let Some(mapped) = map(store, item?, res)? else {
      return Ok(None);
    };
    out.push(mapped);
  }
  Ok(Some(out))
}

fn lift_bounded_otel_attrs(
  store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, list: &WasmList<LazyOtelKeyValue>, max_attrs: usize, max_str: usize, res: &mut HostHeapReservation,
) -> wasmtime::Result<Option<Vec<(String, String)>>> {
  lift_bounded_map(store, list, max_attrs, res, |store, kv, res| {
    let Some(k) = trunc_str_budgeted(&kv.key.to_str(&*store)?, max_str, res) else {
      return Ok(None);
    };
    let Some(v) = trunc_str_budgeted(&kv.value.to_str(&*store)?, max_str, res) else {
      return Ok(None);
    };
    Ok(Some((k, v)))
  })
}

#[inline]
fn datetime_to_unix_nanos(dt: wasi::clocks::wall_clock::Datetime) -> u64 {
  dt.seconds.saturating_mul(1_000_000_000).saturating_add(u64::from(dt.nanoseconds))
}

fn empty_otel_span_context() -> wasi::otel::tracing::SpanContext {
  wasi::otel::tracing::SpanContext {
    trace_id: EMPTY_TRACE_ID.to_owned(),
    span_id: EMPTY_SPAN_ID.to_owned(),
    trace_flags: wasi::otel::tracing::TraceFlags::empty(),
    is_remote: false,
    trace_state: Vec::new(),
  }
}

fn active_otel_span_context(state: &mut WasmStoreState) -> wasi::otel::tracing::SpanContext {
  let Some(ctx) = current_trace_context() else {
    return empty_otel_span_context();
  };
  let trace_flags = if (ctx.trace_flags & 0x01) != 0 { wasi::otel::tracing::TraceFlags::SAMPLED } else { wasi::otel::tracing::TraceFlags::empty() };
  let trace_id = ctx.trace_id_hex();
  let span_id = ctx.span_id_hex();
  let trace_state = ctx.tracestate_entries(state.max_span_attributes, state.max_span_string_bytes);
  let bytes = trace_state.iter().fold(trace_id.len().saturating_add(span_id.len()).saturating_add(trace_state.len().saturating_mul(size_of::<(String, String)>())), |acc, (k, v)| {
    acc.saturating_add(k.len()).saturating_add(v.len())
  });
  let Some(res) = state.host_heap_budget.try_reserve(bytes) else {
    return empty_otel_span_context();
  };
  state.retain_lowering_reservation(res);
  wasi::otel::tracing::SpanContext { trace_id, span_id, trace_flags, is_remote: true, trace_state }
}

fn build_bounded_guest_span_record(store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, data: LazyOtelSpanData) -> wasmtime::Result<Option<(WasmSpanRecord, HostHeapReservation)>> {
  use wasi::otel::tracing::SpanKind as K;
  let (max_attrs, max_events, max_str, mut res) = {
    let st = store.data();
    (st.max_span_attributes, st.max_span_events, st.max_span_string_bytes, st.host_heap_budget.empty_reservation())
  };
  let active = current_trace_context();
  let guest_trace_id = validate_w3c_hex_id(&data.span_context.trace_id.to_str(&*store)?, 32);
  let active_trace_id = active.as_ref().map(WasmTraceContext::trace_id_hex);
  let same_trace = match (&guest_trace_id, &active_trace_id) {
    (None, Some(_)) => true,
    (Some(g), Some(a)) => g == a,
    _ => false,
  };
  let trace_id = guest_trace_id.or(active_trace_id).unwrap_or_else(|| EMPTY_TRACE_ID.to_owned());
  let span_id = validate_w3c_hex_id(&data.span_context.span_id.to_str(&*store)?, 16).unwrap_or_else(|| EMPTY_SPAN_ID.to_owned());
  let parent_span_id = validate_w3c_hex_id(&data.parent_span_id.to_str(&*store)?, 16).or_else(|| same_trace.then(|| active.as_ref().map(WasmTraceContext::span_id_hex)).flatten());
  if !res.try_grow(trace_id.len().saturating_add(span_id.len()).saturating_add(parent_span_id.as_ref().map_or(0, String::len))) {
    return Ok(None);
  }
  let Some(name) = trunc_str_budgeted(&data.name.to_str(&*store)?, max_str, &mut res) else {
    return Ok(None);
  };
  let start_ns = datetime_to_unix_nanos(data.start_time);
  let end_ns = datetime_to_unix_nanos(data.end_time);
  let start_time_unix_nanos = (start_ns > 0).then_some(start_ns);
  let end_time_unix_nanos = (end_ns > 0).then_some(end_ns);
  let duration_us = match (start_time_unix_nanos, end_time_unix_nanos) {
    (Some(s), Some(e)) => e.saturating_sub(s) / 1_000,
    _ => 0,
  };
  let kind = match data.span_kind {
    K::Client => WasmSpanKind::Client,
    K::Server => WasmSpanKind::Server,
    K::Producer => WasmSpanKind::Producer,
    K::Consumer => WasmSpanKind::Consumer,
    K::Internal => WasmSpanKind::Internal,
  };
  let (is_error, status) = match data.status {
    LazyOtelStatus::Unset => (false, WasmSpanStatus::Unset),
    LazyOtelStatus::Ok => (false, WasmSpanStatus::Ok),
    LazyOtelStatus::Error(msg) => {
      let Some(m) = trunc_str_budgeted(&msg.to_str(&*store)?, max_str, &mut res) else {
        return Ok(None);
      };
      (true, WasmSpanStatus::Error(m))
    }
  };
  let Some(attributes) = lift_bounded_otel_attrs(store, &data.attributes, max_attrs, max_str, &mut res)? else {
    return Ok(None);
  };
  let Some(events) = lift_bounded_map(store, &data.events, max_events, &mut res, |store, ev, res| {
    let Some(ev_name) = trunc_str_budgeted(&ev.name.to_str(&*store)?, max_str, res) else {
      return Ok(None);
    };
    let Some(ev_attrs) = lift_bounded_otel_attrs(store, &ev.attributes, max_attrs, max_str, res)? else {
      return Ok(None);
    };
    Ok(Some(WasmSpanEvent { name: ev_name, time_unix_nanos: datetime_to_unix_nanos(ev.time), attributes: ev_attrs }))
  })?
  else {
    return Ok(None);
  };
  Ok(Some((WasmSpanRecord { trace_id, span_id, parent_span_id, name, duration_us, is_error, start_time_unix_nanos, end_time_unix_nanos, kind, status, attributes, events }, res)))
}

fn lift_bounded_otel_data_points(
  store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, list: &WasmList<LazyOtelDataPoint>, max_pts: usize, max_attrs: usize, max_str: usize, res: &mut HostHeapReservation,
) -> wasmtime::Result<Option<Vec<WasmOtelMetricDataPoint>>> {
  lift_bounded_map(store, list, max_pts, res, |store, dp, res| {
    let value = match dp.value {
      LazyOtelDataValue::F64(v) => WasmOtelMetricValue::F64(v),
      LazyOtelDataValue::S64(v) => WasmOtelMetricValue::I64(v),
      LazyOtelDataValue::U64(v) => WasmOtelMetricValue::U64(v),
    };
    let Some(attributes) = lift_bounded_otel_attrs(store, &dp.attributes, max_attrs, max_str, res)? else {
      return Ok(None);
    };
    Ok(Some(WasmOtelMetricDataPoint { value, attributes }))
  })
}

fn lift_bounded_list<T: ComponentType + Lift + 'static>(
  store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, list: &WasmList<T>, limit: usize, res: &mut HostHeapReservation,
) -> wasmtime::Result<Option<Vec<T>>> {
  lift_bounded_map(store, list, limit, res, |_, item, _| Ok(Some(item)))
}

fn lift_bounded_otel_metrics(
  store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, rm: &LazyOtelResourceMetrics, remaining_budget: usize,
) -> wasmtime::Result<Option<(Vec<WasmOtelMetricRecord>, HostHeapReservation)>> {
  let (max_attrs, max_pts, max_str, mut res) = {
    let st = store.data();
    (st.max_span_attributes, st.max_metric_data_points, st.max_span_string_bytes, st.host_heap_budget.empty_reservation())
  };
  let mut out = Vec::new();
  let scope_count = rm.scope_metrics.len().min(MAX_OTEL_METRIC_SCOPES_SCANNED);
  for si in 0..scope_count {
    if out.len() >= remaining_budget {
      break;
    }
    let Some(s_item) = rm.scope_metrics.get(&mut *store, si) else {
      break;
    };
    let sm = s_item?;
    let m_count = sm.metrics.len().min(remaining_budget.saturating_sub(out.len()));
    if m_count == 0 {
      continue;
    }
    let Some(scope_name) = trunc_str_budgeted(&sm.scope.name.to_str(&*store)?, max_str, &mut res) else {
      return Ok(None);
    };
    for mi in 0..m_count {
      let Some(m_item) = sm.metrics.get(&mut *store, mi) else {
        break;
      };
      let m = m_item?;
      if !res.try_grow(size_of::<WasmOtelMetricRecord>()) {
        return Ok(None);
      }
      let Some(name) = trunc_str_budgeted(&m.name.to_str(&*store)?, max_str, &mut res) else {
        return Ok(None);
      };
      let Some(description) = trunc_str_budgeted(&m.description.to_str(&*store)?, max_str, &mut res) else {
        return Ok(None);
      };
      let Some(unit) = trunc_str_budgeted(&m.unit.to_str(&*store)?, max_str, &mut res) else {
        return Ok(None);
      };
      if mi > 0 && !res.try_grow(scope_name.len()) {
        return Ok(None);
      }
      let (time_unix_nanos, data) = match m.data {
        LazyOtelMetricData::Gauge(g) => {
          let Some(pts) = lift_bounded_otel_data_points(store, &g.data_points, max_pts, max_attrs, max_str, &mut res)? else {
            return Ok(None);
          };
          (datetime_to_unix_nanos(g.time), WasmOtelMetricData::Gauge(pts))
        }
        LazyOtelMetricData::Sum(s) => {
          let Some(pts) = lift_bounded_otel_data_points(store, &s.data_points, max_pts, max_attrs, max_str, &mut res)? else {
            return Ok(None);
          };
          (datetime_to_unix_nanos(s.time), WasmOtelMetricData::Sum { is_monotonic: s.is_monotonic, data_points: pts })
        }
        LazyOtelMetricData::Histogram(h) => {
          let Some(pts) = lift_bounded_map(store, &h.data_points, max_pts, &mut res, |store, hp, res| {
            let Some(bounds) = lift_bounded_list(store, &hp.bounds, max_pts, res)? else {
              return Ok(None);
            };
            let Some(bucket_counts) = lift_bounded_list(store, &hp.bucket_counts, max_pts.saturating_add(1), res)? else {
              return Ok(None);
            };
            let Some(attributes) = lift_bounded_otel_attrs(store, &hp.attributes, max_attrs, max_str, res)? else {
              return Ok(None);
            };
            Ok(Some(WasmOtelHistogramDataPoint { count: hp.count, sum: hp.sum, min: hp.min, max: hp.max, bounds, bucket_counts, attributes }))
          })?
          else {
            return Ok(None);
          };
          (datetime_to_unix_nanos(h.time), WasmOtelMetricData::Histogram(pts))
        }
      };
      out.push(WasmOtelMetricRecord { name, description, unit, scope_name: scope_name.clone(), time_unix_nanos, data });
    }
  }
  Ok(Some((out, res)))
}

fn build_bounded_guest_log_record(store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, data: LazyOtelLogRecord) -> wasmtime::Result<Option<(WasmOtelLogRecord, HostHeapReservation)>> {
  let (max_attrs, max_str, mut res) = {
    let st = store.data();
    (st.max_span_attributes, st.max_span_string_bytes, st.host_heap_budget.empty_reservation())
  };
  let severity_text = match data.severity_text {
    Some(s) => match trunc_str_budgeted(&s.to_str(&*store)?, max_str, &mut res) {
      Some(v) => Some(v),
      None => return Ok(None),
    },
    None => None,
  };
  let body = match data.body {
    Some(s) => match trunc_str_budgeted(&s.to_str(&*store)?, max_str, &mut res) {
      Some(v) => Some(v),
      None => return Ok(None),
    },
    None => None,
  };
  let event_name = match data.event_name {
    Some(s) => match trunc_str_budgeted(&s.to_str(&*store)?, max_str, &mut res) {
      Some(v) => Some(v),
      None => return Ok(None),
    },
    None => None,
  };
  let attributes = match data.attributes {
    Some(ref list) => match lift_bounded_otel_attrs(store, list, max_attrs, max_str, &mut res)? {
      Some(v) => v,
      None => return Ok(None),
    },
    None => Vec::new(),
  };
  Ok(Some((
    WasmOtelLogRecord {
      timestamp_unix_nanos: data.timestamp.map(datetime_to_unix_nanos),
      observed_timestamp_unix_nanos: data.observed_timestamp.map(datetime_to_unix_nanos),
      severity_text,
      severity_number: data.severity_number,
      body,
      event_name,
      attributes,
    },
    res,
  )))
}

fn handle_otel_single<T, R>(
  store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, metric: &'static str, data: T, has_hook: fn(&WasmPluginObserver) -> bool, budget: fn(&mut WasmStoreState) -> (&mut u32, u32),
  build: OtelRecordBuilder<T, R>, record: fn(&WasmPluginObserver, &R),
) -> wasmtime::Result<()> {
  if charge_host_call(store, metric)?.is_err() {
    return Ok(());
  }
  if !store.data().observer.as_ref().is_some_and(has_hook) {
    return Ok(());
  }
  {
    let (emitted, max) = budget(store.data_mut());
    if *emitted >= max {
      return Ok(());
    }
  }
  let Some((rec, _res)) = build(store, data)? else {
    return Ok(());
  };
  {
    let (emitted, _) = budget(store.data_mut());
    *emitted = emitted.saturating_add(1);
  }
  if let Some(obs) = store.data().observer.as_ref() {
    record(obs, &rec);
  }
  Ok(())
}

pub(super) fn add_otel_to_linker(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  {
    let mut inst = linker.instance("wasi:otel/tracing@0.2.0-rc.2")?;
    inst.func_wrap("outer-span-context", |mut store, (): ()| {
      if charge_host_call(&mut store, "wasi:otel/tracing@0.2.0-rc.2.outer-span-context")?.is_err() {
        return Ok((empty_otel_span_context(),));
      }
      Ok((active_otel_span_context(store.data_mut()),))
    })?;
    inst.func_wrap("on-start", |mut store, (_context,): (LazyOtelSpanContext,)| {
      let _ = charge_host_call(&mut store, "wasi:otel/tracing@0.2.0-rc.2.on-start")?;
      Ok(())
    })?;
    inst.func_wrap("on-end", |mut store, (span_data,): (LazyOtelSpanData,)| {
      handle_otel_single(
        &mut store,
        "wasi:otel/tracing@0.2.0-rc.2.on-end",
        span_data,
        WasmPluginObserver::has_span_hook,
        |s| (&mut s.guest_spans_emitted, s.max_guest_spans_per_invocation),
        build_bounded_guest_span_record,
        WasmPluginObserver::record_span,
      )
    })?;
  }
  {
    let mut inst = linker.instance("wasi:otel/metrics@0.2.0-rc.2")?;
    inst.func_wrap("export", |mut store, (rm,): (LazyOtelResourceMetrics,)| {
      if let Err(err) = charge_host_call(&mut store, "wasi:otel/metrics@0.2.0-rc.2.export")? {
        return Ok((Err(err),));
      }
      let has_hook = store.data().observer.as_ref().is_some_and(WasmPluginObserver::has_metric_hook);
      if !has_hook {
        return Ok((Ok(()),));
      }
      let remaining = {
        let data = store.data();
        data.max_guest_metrics_per_invocation.saturating_sub(data.guest_metrics_emitted) as usize
      };
      if remaining == 0 {
        return Ok((Ok(()),));
      }
      let Some((records, _res)) = lift_bounded_otel_metrics(&mut store, &rm, remaining)? else {
        return Ok((Err(HOST_HEAP_BUDGET_ERR.to_owned()),));
      };
      let added = u32::try_from(records.len()).unwrap_or(u32::MAX);
      store.data_mut().guest_metrics_emitted = store.data().guest_metrics_emitted.saturating_add(added);
      if let Some(obs) = store.data().observer.as_ref() {
        for rec in &records {
          obs.record_metric(rec);
        }
      }
      Ok((Ok(()),))
    })?;
  }
  {
    let mut inst = linker.instance("wasi:otel/logs@0.2.0-rc.2")?;
    inst.func_wrap("on-emit", |mut store, (log_data,): (LazyOtelLogRecord,)| {
      handle_otel_single(
        &mut store,
        "wasi:otel/logs@0.2.0-rc.2.on-emit",
        log_data,
        WasmPluginObserver::has_log_hook,
        |s| (&mut s.guest_logs_emitted, s.max_guest_logs_per_invocation),
        build_bounded_guest_log_record,
        WasmPluginObserver::record_log,
      )
    })?;
  }
  Ok(())
}
