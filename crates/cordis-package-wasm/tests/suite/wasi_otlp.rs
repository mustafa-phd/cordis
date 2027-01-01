//! Integration tests for the native OTLP/HTTP JSON batch exporter (`runtime::otlp`).
use crate::common::{GUEST_LIFTS_AND_EXPORT_WAT, OK_UNIT_WAT, compile_bytes, default_loader, mem_mod_wat, mount_compiled};
use crate::common_wat::wat_otel_tracing_import;
use cordis_core::{Context, Inject};
use cordis_package_wasm::{
  CompileOptions, OtlpExporterConfig, OtlpExporterHandle, WasmOtelHistogramDataPoint, WasmOtelLogRecord, WasmOtelMetricData, WasmOtelMetricDataPoint, WasmOtelMetricRecord, WasmOtelMetricValue,
  WasmPluginConfig, WasmPluginObserver, WasmSpanKind, WasmSpanRecord, WasmSpanStatus,
};
use std::{
  collections::HashMap,
  sync::{Arc, Mutex},
  time::Duration,
};
use tokio::{
  io::{AsyncReadExt, AsyncWriteExt},
  net::TcpListener,
};

#[derive(Debug, Clone)]
struct CapturedOtlpRequest {
  path: String,
  headers: HashMap<String, String>,
  body: serde_json::Value,
}

async fn spawn_mock_otlp_collector() -> (String, Arc<Mutex<Vec<CapturedOtlpRequest>>>, tokio::task::JoinHandle<()>) {
  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock OTLP collector");
  let addr = listener.local_addr().expect("collector local addr");
  let captured: Arc<Mutex<Vec<CapturedOtlpRequest>>> = Arc::new(Mutex::new(Vec::new()));
  let cap_clone = Arc::clone(&captured);

  let server = tokio::spawn(async move {
    while let Ok((mut stream, _)) = listener.accept().await {
      let cap = Arc::clone(&cap_clone);
      tokio::spawn(async move {
        let mut buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 2048];
        let mut header_end = None;
        let mut content_len = 0usize;
        loop {
          let Ok(n) = stream.read(&mut chunk).await else {
            return;
          };
          if n == 0 {
            break;
          }
          buf.extend_from_slice(&chunk[..n]);
          if header_end.is_none()
            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
          {
            header_end = Some(pos + 4);
            let head = String::from_utf8_lossy(&buf[..pos]);
            for line in head.lines().skip(1) {
              if let Some((k, v)) = line.split_once(':')
                && k.trim().eq_ignore_ascii_case("content-length")
              {
                content_len = v.trim().parse().unwrap_or(0);
              }
            }
          }
          if let Some(hend) = header_end
            && buf.len() >= hend + content_len
          {
            break;
          }
        }
        if let Some(hend) = header_end {
          let head = String::from_utf8_lossy(&buf[..hend - 4]);
          let mut lines = head.lines();
          let path = lines.next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("").to_owned();
          let mut headers = HashMap::new();
          for line in lines {
            if let Some((k, v)) = line.split_once(':') {
              headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
          }
          let body_bytes = &buf[hend..(hend + content_len).min(buf.len())];
          if let Ok(body) = serde_json::from_slice::<serde_json::Value>(body_bytes) {
            cap.lock().unwrap().push(CapturedOtlpRequest { path, headers, body });
          }
        }
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").await;
      });
    }
  });

  (format!("http://127.0.0.1:{}", addr.port()), captured, server)
}

fn build_minimal_otel_span_component() -> Vec<u8> {
  let mem = mem_mod_wat(2, 4096, r#"(data (i32.const 2048) "guest.otlp.span")"#);
  let otel_tracing = wat_otel_tracing_import("$tr", None, true);
  let wat = format!(
    r#"(component
      {otel_tracing}
      {mem}
      (alias export $tr "on-end" (func $on_end_f))
      (core func $c_on_end (canon lower (func $on_end_f) (memory $memory)))
      (core module $guest
        (import "m" "memory" (memory 1))
        (import "m" "realloc" (func $realloc (param i32 i32 i32 i32) (result i32)))
        (import "t" "on_end" (func $on_end (param i32)))
        (func $ok_unit (result i32) {OK_UNIT_WAT})
        (func (export "apply") (param i32 i32) (result i32) (call $ok_unit))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) (call $ok_unit))
        (func (export "dispose"))
        (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param $pp i32) (param $pl i32) (result i32)
          (memory.fill (i32.const 1024) (i32.const 0) (i32.const 168))
          (i32.store (i32.const 1024) (i32.const 2048))
          (i32.store (i32.const 1028) (i32.const 15))
          (call $on_end (i32.const 1024))
          (i32.store8 (i32.const 512) (i32.const 0))
          (i32.store (i32.const 516) (i32.const 2048))
          (i32.store (i32.const 520) (i32.const 15))
          (i32.const 512))
      )
      (core instance $impl_inst (instantiate $guest
        (with "m" (instance $mem_inst))
        (with "t" (instance (export "on_end" (func $c_on_end))))
      ))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  wat::parse_str(&wat).expect("parse minimal otel span component")
}

#[test]
fn otlp_config_from_env_lookup_parses_base_overrides_headers_and_service_name() {
  assert!(OtlpExporterConfig::from_env_lookup(|_| None).is_none());

  let env = HashMap::from([
    ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector.local:4318/"),
    ("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "http://metrics.local:4318/custom/metrics"),
    ("OTEL_EXPORTER_OTLP_HEADERS", "Authorization=Bearer tok, X-Tenant = acme "),
    ("OTEL_SERVICE_NAME", "cordis-test-svc"),
  ]);
  let cfg = OtlpExporterConfig::from_env_lookup(|k| env.get(k).map(|v| (*v).to_owned())).expect("env config");
  assert_eq!(cfg.endpoint.as_deref(), Some("http://collector.local:4318/"));
  assert_eq!(cfg.traces_endpoint, None);
  assert_eq!(cfg.metrics_endpoint.as_deref(), Some("http://metrics.local:4318/custom/metrics"));
  assert_eq!(cfg.logs_endpoint, None);
  assert_eq!(cfg.service_name, "cordis-test-svc");
  assert_eq!(cfg.headers, vec![("Authorization".to_owned(), "Bearer tok".to_owned()), ("X-Tenant".to_owned(), "acme".to_owned())]);
}

#[tokio::test]
async fn otlp_exporter_delivers_traces_metrics_logs_and_chains_observer_hooks() {
  let (base_url, captured, server) = spawn_mock_otlp_collector().await;

  let cfg = OtlpExporterConfig::new(&base_url)
    .with_service_name("cordis-wasm-otlp-test")
    .with_header("x-otlp-token", "secret-123")
    .with_allow_loopback(true)
    .with_batch_size(16)
    .with_flush_interval(Duration::from_secs(60))
    .with_export_timeout(Duration::from_secs(5));
  let exporter = OtlpExporterHandle::start(cfg).expect("start OTLP exporter");

  // Verify hook chaining: existing on_span hook still fires alongside OTLP exporter.
  let local_spans = Arc::new(Mutex::new(Vec::<String>::new()));
  let local_spans_cb = Arc::clone(&local_spans);
  let observer = WasmPluginObserver::new().with_on_span(move |s| local_spans_cb.lock().unwrap().push(s.name.clone())).with_otlp_exporter(&exporter);

  let ctx = Context::new();
  let loader = default_loader();
  let wasm = build_minimal_otel_span_component();
  let compiled = compile_bytes(&loader, "otlp-guest", wasm, CompileOptions::default()).await.expect("compile otlp guest");
  let (fiber, handle, _) = mount_compiled(&ctx, &loader, compiled, Inject::default(), None, WasmPluginConfig::default(), Some(observer)).await;

  let out = handle.call_service("svc", "ping", Vec::new()).await.expect("call otlp guest");
  assert_eq!(out, b"guest.otlp.span");

  // Also emit metrics (gauge, sum, histogram) and a log record directly through the exporter handle.
  exporter.record_metric(&WasmOtelMetricRecord {
    scope_name: "cordis.test".into(),
    name: "cpu.load".into(),
    description: "CPU load".into(),
    unit: "1".into(),
    time_unix_nanos: 1_700_000_000_000_000_000,
    data: WasmOtelMetricData::Gauge(vec![WasmOtelMetricDataPoint { value: WasmOtelMetricValue::F64(0.75), attributes: vec![("host".into(), "node-1".into())] }]),
  });
  exporter.record_metric(&WasmOtelMetricRecord {
    scope_name: "cordis.test".into(),
    name: "req.count".into(),
    description: "Requests".into(),
    unit: "{req}".into(),
    time_unix_nanos: 1_700_000_000_000_000_000,
    data: WasmOtelMetricData::Sum { is_monotonic: true, data_points: vec![WasmOtelMetricDataPoint { value: WasmOtelMetricValue::U64(42), attributes: vec![] }] },
  });
  exporter.record_metric(&WasmOtelMetricRecord {
    scope_name: "cordis.test".into(),
    name: "req.latency".into(),
    description: "Latency".into(),
    unit: "ms".into(),
    time_unix_nanos: 1_700_000_000_000_000_000,
    data: WasmOtelMetricData::Histogram(vec![WasmOtelHistogramDataPoint {
      count: 3,
      sum: 30.0,
      min: Some(5.0),
      max: Some(15.0),
      bounds: vec![10.0, 20.0],
      bucket_counts: vec![1, 2, 0],
      attributes: vec![],
    }]),
  });
  exporter.record_log(&WasmOtelLogRecord {
    severity_text: Some("INFO".into()),
    severity_number: Some(9),
    body: Some("hello otlp".into()),
    event_name: Some("plugin.hello".into()),
    attributes: vec![("k".into(), "v".into())],
    timestamp_unix_nanos: Some(1_700_000_000_000_000_000),
    observed_timestamp_unix_nanos: Some(1_700_000_000_000_000_001),
  });

  exporter.shutdown().await;
  fiber.dispose().await.expect("dispose otlp guest");
  server.abort();

  // Verify chained hook observed spans.
  assert!(local_spans.lock().unwrap().iter().any(|n| n == "guest.otlp.span"));

  let reqs = captured.lock().unwrap();
  let trace_req = reqs.iter().find(|r| r.path == "/v1/traces").expect("traces POST");
  assert_eq!(trace_req.headers.get("x-otlp-token").map(String::as_str), Some("secret-123"));
  assert_eq!(trace_req.body["resourceSpans"][0]["resource"]["attributes"][0]["value"]["stringValue"], "cordis-wasm-otlp-test");
  let spans_json = trace_req.body["resourceSpans"][0]["scopeSpans"][0]["spans"].as_array().expect("spans array");
  assert!(spans_json.iter().any(|s| s["name"] == "guest.otlp.span"));

  let metric_req = reqs.iter().find(|r| r.path == "/v1/metrics").expect("metrics POST");
  let metrics_json = metric_req.body["resourceMetrics"][0]["scopeMetrics"][0]["metrics"].as_array().expect("metrics array");
  assert_eq!(metrics_json.len(), 3);
  assert!(metrics_json.iter().any(|m| m["name"] == "cpu.load" && m["gauge"]["dataPoints"][0]["asDouble"] == 0.75));
  assert!(metrics_json.iter().any(|m| m["name"] == "req.count" && m["sum"]["isMonotonic"] == true));
  assert!(metrics_json.iter().any(|m| m["name"] == "req.latency" && m["histogram"]["dataPoints"][0]["count"] == "3"));

  let log_req = reqs.iter().find(|r| r.path == "/v1/logs").expect("logs POST");
  let logs_json = log_req.body["resourceLogs"][0]["scopeLogs"][0]["logRecords"].as_array().expect("logs array");
  assert_eq!(logs_json.len(), 1);
  assert_eq!(logs_json[0]["body"]["stringValue"], "hello otlp");
  assert_eq!(logs_json[0]["severityNumber"], 9);
}

#[tokio::test]
async fn otlp_exporter_drops_records_when_bounded_queue_is_saturated_or_closed() {
  let cfg = OtlpExporterConfig::new("http://127.0.0.1:1").with_allow_loopback(true).with_queue_capacity(2).with_batch_size(1).with_export_timeout(Duration::from_millis(50));
  let exporter = OtlpExporterHandle::start(cfg).expect("start bounded exporter");
  exporter.shutdown().await;

  let dummy = WasmSpanRecord {
    name: "s".into(),
    trace_id: "00000000000000000000000000000001".into(),
    span_id: "0000000000000001".into(),
    parent_span_id: None,
    kind: WasmSpanKind::Internal,
    status: WasmSpanStatus::Ok,
    start_time_unix_nanos: Some(1),
    end_time_unix_nanos: Some(2),
    duration_us: 1,
    is_error: false,
    attributes: vec![],
    events: vec![],
  };
  for _ in 0..5 {
    exporter.record_span(&dummy);
  }
  assert_eq!(exporter.dropped_records(), 5);
}

fn dummy_span(name: &str) -> WasmSpanRecord {
  WasmSpanRecord {
    name: name.into(),
    trace_id: "00000000000000000000000000000001".into(),
    span_id: "0000000000000001".into(),
    parent_span_id: None,
    kind: WasmSpanKind::Internal,
    status: WasmSpanStatus::Ok,
    start_time_unix_nanos: Some(10),
    end_time_unix_nanos: Some(20),
    duration_us: 10,
    is_error: false,
    attributes: vec![],
    events: vec![],
  }
}

#[tokio::test]
async fn otlp_exporter_blocks_redirects_tracks_http_errors_and_supports_private_ip_opt_in() {
  // 1. Private IP opt-in config & env parsing.
  let env_cfg = OtlpExporterConfig::from_env_lookup(|k| match k {
    "OTEL_EXPORTER_OTLP_ENDPOINT" => Some("http://collector.internal:4318".into()),
    "OTEL_EXPORTER_OTLP_ALLOW_PRIVATE_IPS" => Some("true".into()),
    _ => None,
  })
  .expect("from_env_lookup");
  assert!(env_cfg.allow_private_ips);
  assert!(!env_cfg.allow_loopback);
  assert!(OtlpExporterConfig::new("http://10.0.0.5:4318").with_allow_private_ips(true).allow_private_ips);

  // 2. Redirects are blocked and counted as dropped records; target is never hit.
  let (target_url, target_captured, target_server) = spawn_mock_otlp_collector().await;
  let redir_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind redirect server");
  let redir_port = redir_listener.local_addr().unwrap().port();
  let loc = format!("{target_url}/v1/traces");
  let redir_server = tokio::spawn(async move {
    while let Ok((mut stream, _)) = redir_listener.accept().await {
      let resp = format!("HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
      let _ = stream.write_all(resp.as_bytes()).await;
    }
  });
  let redir_exporter =
    OtlpExporterHandle::start(OtlpExporterConfig::new(format!("http://127.0.0.1:{redir_port}")).with_batch_size(1).with_export_timeout(Duration::from_secs(2))).expect("start redirect exporter");
  redir_exporter.record_span(&dummy_span("redir-span"));
  redir_exporter.flush().await;
  assert_eq!(redir_exporter.dropped_records(), 1, "redirected OTLP POST must be rejected and counted as dropped");
  assert!(target_captured.lock().unwrap().is_empty(), "redirect target must not receive OTLP payload");
  redir_exporter.shutdown().await;
  redir_server.abort();
  target_server.abort();

  // 3. Non-2xx HTTP responses increment dropped_records by batch size.
  let err_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind 500 server");
  let err_port = err_listener.local_addr().unwrap().port();
  let err_server = tokio::spawn(async move {
    while let Ok((mut stream, _)) = err_listener.accept().await {
      let mut buf = [0u8; 2048];
      let _ = stream.read(&mut buf).await;
      let _ = stream.write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
    }
  });
  let err_exporter =
    OtlpExporterHandle::start(OtlpExporterConfig::new(format!("http://127.0.0.1:{err_port}")).with_batch_size(2).with_export_timeout(Duration::from_secs(2))).expect("start 500 exporter");
  err_exporter.record_span(&dummy_span("s1"));
  err_exporter.record_span(&dummy_span("s2"));
  err_exporter.flush().await;
  assert_eq!(err_exporter.dropped_records(), 2, "500 response must count both records in batch as dropped");
  err_exporter.shutdown().await;
  err_server.abort();
}

#[tokio::test]
async fn otlp_exporter_nonblocking_concurrent_flush_and_direct_protobuf_json() {
  use tokio::sync::Notify;

  // 1. Stalled traces endpoint does NOT block metrics export or hang shutdown.
  let stalled_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind stalled traces");
  let stalled_port = stalled_listener.local_addr().unwrap().port();
  let release_stall = Arc::new(Notify::new());
  let release_clone = Arc::clone(&release_stall);
  let stalled_server = tokio::spawn(async move {
    while let Ok((_stream, _)) = stalled_listener.accept().await {
      let notify = Arc::clone(&release_clone);
      tokio::spawn(async move {
        notify.notified().await;
        drop(_stream);
      });
    }
  });

  let metrics_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind metrics collector");
  let metrics_port = metrics_listener.local_addr().unwrap().port();
  let metrics_received = Arc::new(Notify::new());
  let metrics_received_clone = Arc::clone(&metrics_received);
  let captured_metrics: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
  let captured_metrics_clone = Arc::clone(&captured_metrics);
  let metrics_server = tokio::spawn(async move {
    while let Ok((mut stream, _)) = metrics_listener.accept().await {
      let notify = Arc::clone(&metrics_received_clone);
      let cap = Arc::clone(&captured_metrics_clone);
      tokio::spawn(async move {
        let mut buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 2048];
        let mut header_end = None;
        let mut content_len = 0usize;
        loop {
          let Ok(n) = stream.read(&mut chunk).await else { return };
          if n == 0 {
            break;
          }
          buf.extend_from_slice(&chunk[..n]);
          if header_end.is_none()
            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
          {
            header_end = Some(pos + 4);
            for line in String::from_utf8_lossy(&buf[..pos]).lines().skip(1) {
              if let Some((k, v)) = line.split_once(':')
                && k.trim().eq_ignore_ascii_case("content-length")
              {
                content_len = v.trim().parse().unwrap_or(0);
              }
            }
          }
          if let Some(hend) = header_end
            && buf.len() >= hend + content_len
          {
            let body_bytes = &buf[hend..(hend + content_len).min(buf.len())];
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(body_bytes) {
              cap.lock().unwrap().push(v);
            }
            break;
          }
        }
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").await;
        notify.notify_one();
      });
    }
  });

  let cfg = OtlpExporterConfig::default()
    .with_traces_endpoint(format!("http://127.0.0.1:{stalled_port}/v1/traces"))
    .with_metrics_endpoint(format!("http://127.0.0.1:{metrics_port}/v1/metrics"))
    .with_batch_size(1)
    .with_export_timeout(Duration::from_millis(120));
  let exporter = OtlpExporterHandle::start(cfg).expect("start concurrent exporter");

  // Enqueue a span to the stalled endpoint, then immediately enqueue a metric with non-finite floats & large u64.
  exporter.record_span(&dummy_span("stalled"));
  exporter.record_metric(&WasmOtelMetricRecord {
    scope_name: "proto-test".into(),
    name: "edge.values".into(),
    description: "non-finite & u64".into(),
    unit: "1".into(),
    time_unix_nanos: 12345,
    data: WasmOtelMetricData::Gauge(vec![
      WasmOtelMetricDataPoint { value: WasmOtelMetricValue::F64(f64::NAN), attributes: vec![] },
      WasmOtelMetricDataPoint { value: WasmOtelMetricValue::F64(f64::INFINITY), attributes: vec![] },
      WasmOtelMetricDataPoint { value: WasmOtelMetricValue::F64(f64::NEG_INFINITY), attributes: vec![] },
      WasmOtelMetricDataPoint { value: WasmOtelMetricValue::U64(u64::MAX), attributes: vec![] },
      WasmOtelMetricDataPoint { value: WasmOtelMetricValue::U64(42), attributes: vec![] },
    ]),
  });

  // Metrics must arrive promptly even while traces is stalled!
  tokio::time::timeout(Duration::from_secs(2), metrics_received.notified()).await.expect("metrics export must not be blocked by stalled traces endpoint");

  let payloads = captured_metrics.lock().unwrap().clone();
  assert_eq!(payloads.len(), 1);
  let dps = payloads[0]["resourceMetrics"][0]["scopeMetrics"][0]["metrics"][0]["gauge"]["dataPoints"].as_array().expect("dataPoints array");
  assert_eq!(dps[0]["asDouble"], "NaN");
  assert_eq!(dps[1]["asDouble"], "Infinity");
  assert_eq!(dps[2]["asDouble"], "-Infinity");
  assert!(dps[3]["asDouble"].is_number(), "u64::MAX must serialize as asDouble, got: {}", dps[3]);
  assert!(dps[3].get("asInt").is_none(), "u64::MAX must not serialize as sfixed64 asInt");
  assert_eq!(dps[4]["asInt"], "42");

  // Shutdown must complete cleanly without hanging, and count the stalled span as dropped.
  exporter.shutdown().await;
  assert!(exporter.dropped_records() >= 1, "stalled span must be counted in dropped_records");
  release_stall.notify_waiters();
  stalled_server.abort();
  metrics_server.abort();
}

#[tokio::test]
async fn otlp_exporter_never_leaks_vendor_headers_on_redirect_and_blocks_remote_to_loopback() {
  let (target_url, target_captured, target_server) = spawn_mock_otlp_collector().await;

  // 1. Custom vendor API keys / auth headers must never be forwarded across 307/308 redirects.
  for status_line in ["307 Temporary Redirect", "308 Permanent Redirect"] {
    let redir_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind redirect server");
    let redir_port = redir_listener.local_addr().unwrap().port();
    let loc = format!("{target_url}/v1/traces");
    let status = status_line.to_owned();
    let redir_server = tokio::spawn(async move {
      while let Ok((mut stream, _)) = redir_listener.accept().await {
        let mut buf = [0u8; 2048];
        let _ = stream.read(&mut buf).await;
        let resp = format!("HTTP/1.1 {status}\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let _ = stream.write_all(resp.as_bytes()).await;
      }
    });

    let cfg = OtlpExporterConfig::new(format!("http://127.0.0.1:{redir_port}"))
      .with_header("Authorization", "Bearer top-secret-token")
      .with_header("DD-API-KEY", "dd-secret-key-123")
      .with_header("x-api-key", "vendor-secret-key-456")
      .with_batch_size(1)
      .with_export_timeout(Duration::from_secs(2));
    let exporter = OtlpExporterHandle::start(cfg).expect("start redirect header exporter");
    exporter.record_span(&dummy_span("secret-span"));
    exporter.flush().await;
    assert_eq!(exporter.dropped_records(), 1, "{status_line} redirect must drop batch");
    assert!(target_captured.lock().unwrap().is_empty(), "{status_line} redirect must not forward payload or vendor auth headers to target");
    exporter.shutdown().await;
    redir_server.abort();
  }

  // 2. When allow_loopback is disabled (the remote_http policy), loopback targets are rejected immediately.
  let mut remote_cfg = OtlpExporterConfig::new(&target_url).with_header("Authorization", "Bearer remote-only-secret").with_batch_size(1).with_export_timeout(Duration::from_secs(2));
  remote_cfg.allow_loopback = false;
  let remote_exporter = OtlpExporterHandle::start(remote_cfg).expect("start remote-policy exporter");
  remote_exporter.record_span(&dummy_span("loopback-blocked"));
  remote_exporter.flush().await;
  assert_eq!(remote_exporter.dropped_records(), 1, "remote_http must reject loopback collector target");
  assert!(target_captured.lock().unwrap().is_empty(), "remote_http must never transmit headers or payload to loopback target");
  remote_exporter.shutdown().await;

  target_server.abort();
}

#[tokio::test]
async fn otlp_exporter_mixed_loopback_and_remote_endpoints_start_without_context_collision() {
  let (loopback_url, captured, server) = spawn_mock_otlp_collector().await;

  // Mixed local (loopback) traces endpoint + remote metrics/logs endpoints must start cleanly
  // on separate Cordis contexts without HTTP service registration collisions.
  let cfg = OtlpExporterConfig::new(&loopback_url)
    .with_traces_endpoint(format!("{loopback_url}/v1/traces"))
    .with_metrics_endpoint("https://otel-collector.example.invalid/v1/metrics")
    .with_logs_endpoint("https://otel-collector.example.invalid/v1/logs")
    .with_batch_size(1)
    .with_export_timeout(Duration::from_secs(2));

  let exporter = OtlpExporterHandle::start(cfg).expect("mixed local + remote OTLP endpoints must start without context collision");
  exporter.record_span(&dummy_span("mixed.loopback.span"));
  exporter.flush().await;

  {
    let reqs = captured.lock().unwrap();
    assert_eq!(reqs.len(), 1, "loopback traces endpoint must deliver span");
    assert_eq!(reqs[0].path, "/v1/traces");
  }

  exporter.shutdown().await;
  server.abort();
}

#[tokio::test]
async fn wasi_otel_lifting_accounts_for_host_heap_budget() {
  use crate::common::permissive_loader;
  use cordis_package_wasm::WasmResourceLimits;

  let spans: Arc<Mutex<Vec<WasmSpanRecord>>> = Arc::new(Mutex::new(Vec::new()));
  let spans_cb = Arc::clone(&spans);
  let observer = WasmPluginObserver::new().with_on_span(move |span| {
    spans_cb.lock().unwrap().push(span.clone());
  });

  // With a 10-byte host heap budget (smaller than trace/span IDs + span name heap strings),
  // lifting even a minimal guest span must fail the host heap reservation and drop the span.
  let tiny_limits = WasmResourceLimits { max_wasi_http_host_bytes: 10, ..WasmResourceLimits::default() };
  let loader = permissive_loader(tiny_limits);
  let compiled = compile_bytes(&loader, "otel-tiny-heap", build_minimal_otel_span_component(), CompileOptions::default()).await.expect("compile");
  let ctx = Context::new();
  let (fiber, handle, _) = mount_compiled(&ctx, &loader, compiled, Inject::default(), None, WasmPluginConfig::default(), Some(observer)).await;

  let res = handle.call_service("s", "m", Vec::new()).await.expect("on-call completes without trapping");
  assert_eq!(res, b"guest.otlp.span");
  assert!(!spans.lock().unwrap().iter().any(|s| s.name == "guest.otlp.span"), "guest span must be dropped when host heap budget cannot reserve WasmSpanRecord");
  fiber.dispose().await.unwrap();
}
