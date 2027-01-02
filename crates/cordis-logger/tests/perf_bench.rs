#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

#[allow(dead_code)]
#[path = "suite/common.rs"]
mod common;
#[path = "../../../tests/common_bench.rs"]
mod common_bench;
#[path = "../../../tests/common_temp_dir.rs"]
mod common_temp_dir;

use std::collections::BTreeMap;
use std::future::Future;
use std::hint::black_box;
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::{Arc, Barrier};
use std::task::{Context, Poll, Waker};
use std::time::Instant;

use common::NoopExporter;
use common_bench::bench_median_auto as bench_median;
use common_temp_dir::TempDir;
use cordis_logger::{
  BackpressureMode, Bindings, ConsoleExporter, EncodeScratch, Exporter, ExporterConfig, FileExporter, FileExporterConfig, FormatOptions, Instrument as _, LogLevelFilter, LogValue, LoggerLevel,
  LoggerService, LoggerType, Message, OutputFormat, RotationPolicy, SamplingPolicy, Span, SpanContext, TimestampFormat, encode_record_into,
};

fn bench(name: &str, iters: u32, f: impl FnMut()) {
  let _ = bench_median(name, 7, iters, f);
}

fn ascii_msg() -> Arc<Message> {
  Arc::new(Message {
    sn: 12_345,
    ts: 1_700_000_000_042,
    name: Arc::from("http:router"),
    kind: LoggerType::Info,
    level: LoggerLevel::Info.as_u8(),
    args: vec![LogValue::from("request completed"), LogValue::Uint(200), LogValue::Float(12.345), LogValue::Bool(true)],
    bindings: Bindings::from(BTreeMap::from([
      ("method".into(), LogValue::from("GET")),
      ("path".into(), LogValue::from("/api/v1/users/42")),
      ("req_id".into(), LogValue::from("req-0192837465")),
      ("status".into(), LogValue::Int(200)),
    ])),
    trace_id: None,
    span_id: None,
    parent_span_id: None,
    trace_flags: 0,
    span_name: None,
    span_names: None,
    tracestate: None,
    file: None,
    line: None,
    thread_id: None,
    thread_name: None,
    stacktrace: None,
  })
}

fn escaped_msg() -> Arc<Message> {
  Arc::new(Message {
    sn: 99_999,
    ts: 1_700_000_000_999,
    name: Arc::from("auth role=admin"),
    kind: LoggerType::Warn,
    level: LoggerLevel::Warn.as_u8(),
    args: vec![LogValue::from("line1\r\n\"quoted\" \\path\\ \x1b[31m\u{0085}\u{009B}2J\u{202E}rtl café 日本語"), LogValue::Int(-42)],
    bindings: Bindings::from(BTreeMap::from([("k\u{0080}ey".into(), LogValue::from("v\u{2066}al\n2")), ("plain".into(), LogValue::from("ascii"))])),
    trace_id: None,
    span_id: None,
    parent_span_id: None,
    trace_flags: 0,
    span_name: None,
    span_names: None,
    tracestate: None,
    file: None,
    line: None,
    thread_id: None,
    thread_name: None,
    stacktrace: None,
  })
}

#[test]
#[ignore = "performance benchmark; run with cargo test --release --all-features -p cordis-logger --test perf_bench -- --ignored --nocapture"]
fn run_perf_benchmarks() {
  let msg_ascii = ascii_msg();
  let msg_esc = escaped_msg();
  let mut scratch = EncodeScratch::new(512);

  let opts_pretty = FormatOptions { format: OutputFormat::Pretty, timestamps: true, timestamp_format: TimestampFormat::Iso8601, ..FormatOptions::default() };
  let opts_pretty_ansi = FormatOptions { format: OutputFormat::Pretty, timestamps: true, timestamp_format: TimestampFormat::Iso8601, ansi: true, ..FormatOptions::default() };
  let opts_pc = FormatOptions { format: OutputFormat::Postcard, timestamps: true, timestamp_format: TimestampFormat::Iso8601, ..FormatOptions::default() };

  bench("encode_pretty_ascii_iso", 50_000, || {
    encode_record_into(opts_pretty, &msg_ascii, &mut scratch).unwrap();
    black_box(scratch.as_bytes().len());
  });

  bench("encode_pretty_escaped_utf8_ansi", 20_000, || {
    encode_record_into(opts_pretty_ansi, &msg_esc, &mut scratch).unwrap();
    black_box(scratch.as_bytes().len());
  });

  #[cfg(feature = "json")]
  {
    let opts_json = FormatOptions { format: OutputFormat::Json, timestamps: true, timestamp_format: TimestampFormat::Iso8601, ..FormatOptions::default() };
    let opts_json_epoch = FormatOptions { format: OutputFormat::Json, timestamps: true, timestamp_format: TimestampFormat::EpochMs, ..FormatOptions::default() };

    bench("encode_json_ascii_iso", 50_000, || {
      encode_record_into(opts_json, &msg_ascii, &mut scratch).unwrap();
      black_box(scratch.as_bytes().len());
    });

    bench("encode_json_ascii_epoch", 50_000, || {
      encode_record_into(opts_json_epoch, &msg_ascii, &mut scratch).unwrap();
      black_box(scratch.as_bytes().len());
    });

    bench("encode_json_escaped_c1_bidi", 20_000, || {
      encode_record_into(opts_json, &msg_esc, &mut scratch).unwrap();
      black_box(scratch.as_bytes().len());
    });
  }

  bench("encode_postcard_record", 50_000, || {
    encode_record_into(opts_pc, &msg_ascii, &mut scratch).unwrap();
    black_box(scratch.as_bytes().len());
  });

  let mut large_msg = (*msg_ascii).clone();
  large_msg.args.push(LogValue::String("x".repeat(8 * 1024)));
  let mut large_scratch = EncodeScratch::new(16 * 1024);
  bench("encode_postcard_record_8k", 20_000, || {
    encode_record_into(opts_pc, &large_msg, &mut large_scratch).unwrap();
    black_box(large_scratch.as_bytes().len());
  });

  let msg_pc_bytes = msg_ascii.to_postcard().unwrap();
  bench("decode_postcard_message", 20_000, || {
    black_box(Message::from_postcard(&msg_pc_bytes).unwrap());
  });

  #[cfg(feature = "json")]
  {
    let msg_json_str = serde_json::to_string(&*msg_ascii).unwrap();
    bench("decode_json_message", 20_000, || {
      black_box(serde_json::from_str::<Message>(&msg_json_str).unwrap());
    });
  }

  let mut filter = LogLevelFilter::default();
  filter.set_default_level(Some(LoggerLevel::Info.as_u8()));
  for i in 0..32u32 {
    filter.set_target(format!("svc{i:02}:module:sub"), LoggerLevel::Debug.as_u8());
  }
  bench("level_filter_exact_32", 200_000, || {
    black_box(filter.effective_level(black_box("svc17:module:sub")));
  });
  bench("level_filter_prefix_32", 200_000, || {
    black_box(filter.effective_level(black_box("svc17:module:sub:handler:req")));
  });
  bench("level_filter_miss_32", 200_000, || {
    black_box(filter.effective_level(black_box("svc99:other:handler")));
  });

  let svc = LoggerService::new();
  svc.refresh_env_log_filter_from(|_| None);
  let log = svc.logger("http:router");
  bench("disabled_level_log_check", 500_000, || {
    log.debug(black_box(Vec::new()));
  });

  let span = Span::root();
  bench("span_enter_exit", 500_000, || {
    let _g = span.enter();
    black_box(SpanContext::current());
  });

  let named_span = Span::named_with_fields("http:request", [("req_id", LogValue::from("req-0192837465")), ("tenant", LogValue::from("acme")), ("region", LogValue::from("us-east"))]);
  bench("named_span_enter_exit", 500_000, || {
    let _g = named_span.enter();
    black_box(SpanContext::current());
  });

  struct LargeStateFuture {
    buf: [u8; 4096],
  }
  impl Future for LargeStateFuture {
    type Output = u8;
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
      Poll::Ready(self.buf[0])
    }
  }
  let waker = Waker::noop();
  let mut cx = Context::from_waker(waker);
  bench("instrument_small_ready", 500_000, || {
    let fut = std::pin::pin!(std::future::ready(black_box(42u64)).instrument(span.clone()));
    let _ = black_box(fut.poll(&mut cx));
  });
  bench("instrument_large_state", 200_000, || {
    let fut = std::pin::pin!(LargeStateFuture { buf: black_box([7u8; 4096]) }.instrument(span.clone()));
    let _ = black_box(fut.poll(&mut cx));
  });

  let keys: Vec<String> = (0..64).map(|i| format!("field_{i:02}")).collect();
  for &k in &[4usize, 16, 32, 64] {
    let iters = match k {
      4 => 20_000,
      16 => 10_000,
      32 => 5_000,
      _ => 2_000,
    };
    bench(&format!("span_record_seq_{k}"), iters, || {
      let s = Span::named("bench:record");
      for key in &keys[..k] {
        s.record(key.as_str(), "val-0123456789");
      }
      black_box(s.fields().len());
    });
  }

  let noop_svc = LoggerService::new();
  if let Some(cid) = noop_svc.console_exporter_id() {
    noop_svc.remove_exporter(cid);
  }
  noop_svc.refresh_env_log_filter_from(|_| None);
  noop_svc.register_exporter(Arc::new(NoopExporter(ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8()))));
  let base_log = noop_svc.logger("http:router");
  let child_log = base_log.child([("req_id", LogValue::from("req-0192837465")), ("tenant", LogValue::from("acme")), ("region", LogValue::from("us-east"))]);
  bench("dispatch_child_logger_3fields", 200_000, || {
    child_log.info(black_box(Vec::new()));
  });
  noop_svc.set_base_bindings([("service.name", LogValue::from("api")), ("service.version", LogValue::from("1.0.0")), ("env", LogValue::from("prod"))]);
  let base_bound_log = noop_svc.logger("http:router");
  bench("dispatch_base_bindings_3fields", 200_000, || {
    base_bound_log.info(black_box(Vec::new()));
  });
  noop_svc.clear_base_bindings();

  let target_svc = LoggerService::with_buffer_capacity(0);
  if let Some(cid) = target_svc.console_exporter_id() {
    target_svc.remove_exporter(cid);
  }
  target_svc.set_level_filter(LogLevelFilter::parse("warn,svc00:mod=trace,svc01:mod=trace,svc02:mod=trace,svc03:mod=trace"));
  target_svc.register_exporter(Arc::new(NoopExporter(ExporterConfig::default())));
  let target_cold = target_svc.logger("svc99:other:handler");
  let target_hot = target_svc.logger("svc02:mod:sub:handler");
  bench("target_filter_disabled_log", 500_000, || {
    target_cold.debug(black_box(Vec::new()));
  });
  bench("target_filter_enabled_single", 200_000, || {
    target_hot.trace(black_box(Vec::new()));
  });
  span.in_scope(|| {
    bench("dispatch_anon_span", 200_000, || {
      base_log.info(black_box(Vec::new()));
    });
  });
  named_span.in_scope(|| {
    bench("dispatch_named_span_3fields", 200_000, || {
      base_log.info(black_box(Vec::new()));
    });
  });
  let dyn_span = Span::named_with_fields("http:request", [("req_id", LogValue::from("req-0192837465")), ("tenant", LogValue::from("acme"))]);
  dyn_span.record("status", 200i64);
  dyn_span.in_scope(|| {
    bench("dispatch_named_span_dynamic_fields", 200_000, || {
      base_log.info(black_box(Vec::new()));
    });
  });

  let dir = TempDir::new("sink");

  let exp_pretty =
    FileExporter::new(FileExporterConfig::new(dir.join("pretty.log")).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Pretty).with_backpressure(BackpressureMode::Block)))
      .unwrap();
  bench("sink_file_pretty_1000", 20, || {
    for _ in 0..1_000 {
      exp_pretty.export_shared(&msg_ascii).unwrap();
    }
    exp_pretty.flush();
  });
  exp_pretty.shutdown();

  #[cfg(feature = "json")]
  {
    let exp_json =
      FileExporter::new(FileExporterConfig::new(dir.join("out.jsonl")).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Json).with_backpressure(BackpressureMode::Block))).unwrap();
    bench("sink_file_json_1000", 20, || {
      for _ in 0..1_000 {
        exp_json.export_shared(&msg_ascii).unwrap();
      }
      exp_json.flush();
    });
    exp_json.shutdown();
  }

  let exp_pc =
    FileExporter::new(FileExporterConfig::new(dir.join("out.bin")).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Postcard).with_backpressure(BackpressureMode::Block))).unwrap();
  bench("sink_file_postcard_1000", 20, || {
    for _ in 0..1_000 {
      exp_pc.export_shared(&msg_ascii).unwrap();
    }
    exp_pc.flush();
  });
  exp_pc.shutdown();

  let exp_rot = FileExporter::new(
    FileExporterConfig::new(dir.join("rot.log"))
      .with_rotation(RotationPolicy::Size(16 * 1024))
      .with_max_files(Some(4))
      .with_exporter_config(ExporterConfig::new().with_backpressure(BackpressureMode::Block)),
  )
  .unwrap();
  bench("sink_file_rotation_200", 10, || {
    for _ in 0..200 {
      exp_rot.export_shared(&msg_ascii).unwrap();
    }
    exp_rot.flush();
  });
  exp_rot.shutdown();
}

#[test]
#[ignore = "performance benchmark; run with cargo test --release --all-features -p cordis-logger --test perf_bench bench_mt_console_and_rotation -- --ignored --nocapture"]
fn bench_mt_console_and_rotation() {
  use std::sync::atomic::{AtomicU64, Ordering};

  use cordis_logger::LoggerService;

  const CHILD_ENV: &str = "CORDIS_BENCH_MT_CONSOLE_CHILD";
  const OUT_ENV: &str = "CORDIS_BENCH_MT_CONSOLE_OUT";

  if std::env::var_os(CHILD_ENV).is_none() {
    let dir = TempDir::new("mt-bench-out");
    let out_path = dir.join("results.txt");
    let exe = std::env::current_exe().unwrap();
    let status = Command::new(exe)
      .args(["--exact", "bench_mt_console_and_rotation", "--ignored", "--nocapture", "--test-threads=1"])
      .env(CHILD_ENV, "1")
      .env(OUT_ENV, &out_path)
      .stdout(Stdio::null())
      .stderr(Stdio::null())
      .status()
      .unwrap();
    assert!(status.success(), "benchmark child failed: {status:?}");
    let report = std::fs::read_to_string(&out_path).unwrap();
    print!("{report}");
    return;
  }

  let out_path = std::env::var_os(OUT_ENV).unwrap();
  let mut report = String::new();
  use std::fmt::Write as _;

  // 1. Multi-threaded ConsoleExporter via LoggerService (default shared STDIO_WORKER)
  // Warm up STDIO_WORKER once.
  let warm = ConsoleExporter::new();
  let msg = ascii_msg();
  let _ = warm.export_shared(&msg);
  warm.flush();
  warm.shutdown();

  const PER_THREAD: usize = 50_000;
  let _ = writeln!(report, "\n=== Multi-threaded ConsoleExporter (LoggerService) ===");
  for (mode_name, mode) in [("Lossy", BackpressureMode::Lossy), ("Block", BackpressureMode::Block)] {
    for &threads in &[1usize, 2, 4, 8, 16] {
      let svc = LoggerService::new();
      if let Some(cid) = svc.console_exporter_id() {
        svc.remove_exporter(cid);
      }
      svc.refresh_env_log_filter_from(|_| None);
      let exp = Arc::new(ConsoleExporter::with_config(ExporterConfig::new().with_backpressure(mode)));
      svc.register_exporter(exp.clone());

      let barrier = Arc::new(Barrier::new(threads));
      let total_ops = (threads * PER_THREAD) as u64;
      let start_barrier = Arc::new(Barrier::new(threads + 1));
      let end_barrier = Arc::new(Barrier::new(threads + 1));
      let mut handles = Vec::with_capacity(threads);

      for t in 0..threads {
        let (svc, b, sb, eb) = (svc.clone(), Arc::clone(&barrier), Arc::clone(&start_barrier), Arc::clone(&end_barrier));
        handles.push(std::thread::spawn(move || {
          let log = svc.logger(format!("http:worker:{t}"));
          let mut lats = Vec::with_capacity(PER_THREAD / 8 + 1);
          b.wait();
          sb.wait();
          for i in 0..PER_THREAD {
            let sample = (i & 7) == 0;
            let t0 = if sample { Some(Instant::now()) } else { None };
            log.info(vec![LogValue::from("request completed"), LogValue::Uint(200), LogValue::Float(12.345), LogValue::Bool(true)]);
            if let Some(t0) = t0 {
              lats.push(t0.elapsed().as_nanos() as u64);
            }
          }
          eb.wait();
          lats
        }));
      }

      start_barrier.wait();
      let t_start = Instant::now();
      end_barrier.wait();
      exp.flush();
      let elapsed = t_start.elapsed();

      let mut all_lats = Vec::with_capacity(threads * (PER_THREAD / 8 + 1));
      for h in handles {
        all_lats.extend(h.join().unwrap());
      }
      all_lats.sort_unstable();
      let p99 = all_lats[(all_lats.len() * 99) / 100];
      let dropped = exp.dropped_count();
      let drop_pct = (dropped as f64) * 100.0 / (total_ops as f64);
      let rec_per_sec = (total_ops as f64) / elapsed.as_secs_f64();
      let _ = writeln!(report, "console_{mode_name:<5} {threads:>2}T: {:>10.0} rec/s | p99={:>6} ns | drops={:>6}/{total_ops} ({drop_pct:>5.2}%)", rec_per_sec, p99, dropped);
      exp.shutdown();
    }
  }

  // 2. Rotating FileExporter throughput (no rotation triggered)
  let _ = writeln!(report, "\n=== Rotating FileExporter (no rotation triggered) ===");
  let dir = TempDir::new("file-rot-bench");
  const FILE_OPS: usize = 200_000;
  let total_written = AtomicU64::new(0);
  for (label, policy) in [("None", RotationPolicy::None), ("Size(64MiB)", RotationPolicy::Size(64 * 1024 * 1024)), ("Daily", RotationPolicy::Daily)] {
    let path = dir.join(format!("bench-{label}.log"));
    let exp =
      FileExporter::new(FileExporterConfig::new(&path).with_rotation(policy).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Pretty).with_backpressure(BackpressureMode::Block)))
        .unwrap();
    // Warm up
    for _ in 0..1_000 {
      exp.export_shared(&msg).unwrap();
    }
    exp.flush();

    let t0 = Instant::now();
    for _ in 0..FILE_OPS {
      exp.export_shared(&msg).unwrap();
    }
    exp.flush();
    let elapsed = t0.elapsed();
    let rec_per_sec = (FILE_OPS as f64) / elapsed.as_secs_f64();
    let ns_op = elapsed.as_nanos() as f64 / (FILE_OPS as f64);
    let _ = writeln!(report, "file_rot_{label:<11}: {:>10.0} rec/s | {:>6.1} ns/op", rec_per_sec, ns_op);
    total_written.fetch_add(FILE_OPS as u64, Ordering::Relaxed);
    exp.shutdown();
  }
  let _ = black_box(total_written.load(Ordering::Relaxed));
  std::fs::write(&out_path, report).unwrap();
}

fn measure_console_threads(label: &str, threads: usize, per_thread: usize, mode: BackpressureMode) {
  let msg = ascii_msg();
  let exp = Arc::new(ConsoleExporter::with_config(ExporterConfig::new().with_backpressure(mode)));
  // Warm up shared stdio worker.
  let _ = exp.export_shared(&msg);
  exp.flush();

  let barrier = Arc::new(Barrier::new(threads));
  let start = Instant::now();
  let handles: Vec<_> = (0..threads)
    .map(|_| {
      let (exp, msg, b) = (Arc::clone(&exp), Arc::clone(&msg), Arc::clone(&barrier));
      std::thread::spawn(move || {
        let mut samples = Vec::with_capacity(per_thread / 64 + 1);
        b.wait();
        let t0 = Instant::now();
        for i in 0..per_thread {
          if (i & 63) == 0 {
            let s = Instant::now();
            let _ = exp.export_shared(&msg);
            samples.push(s.elapsed().as_nanos() as u64);
          } else {
            let _ = exp.export_shared(&msg);
          }
        }
        (t0.elapsed(), samples)
      })
    })
    .collect();

  let mut all_samples = Vec::new();
  let mut max_thread_elapsed = std::time::Duration::ZERO;
  for h in handles {
    let (elapsed, samples) = h.join().unwrap();
    max_thread_elapsed = max_thread_elapsed.max(elapsed);
    all_samples.extend(samples);
  }
  let wall = start.elapsed();
  let drops = exp.dropped_count();
  exp.flush();
  exp.shutdown();

  all_samples.sort_unstable();
  let total = (threads * per_thread) as f64;
  let secs = max_thread_elapsed.as_secs_f64().max(1e-9);
  let p50 = all_samples[all_samples.len() / 2];
  let p99 = all_samples[(all_samples.len() * 99) / 100];
  let drop_pct = (drops as f64 / total) * 100.0;
  eprintln!("{label:<18}: {:>6.2} M rec/s | p50={p50:>5} ns | p99={p99:>6} ns | drops={drops}/{:.0} ({drop_pct:.2}%) | wall={:.2} ms", total / secs / 1e6, total, wall.as_secs_f64() * 1e3);
}

#[test]
#[ignore = "exporter scaling benchmark; run with cargo test --release --all-features -p cordis-logger --test perf_bench run_exporter_scaling_benchmarks -- --ignored --nocapture"]
fn run_exporter_scaling_benchmarks() {
  const CHILD_ENV: &str = "CORDIS_BENCH_CONSOLE_CHILD";
  if std::env::var_os(CHILD_ENV).is_some() {
    measure_console_threads("console_1t", 1, 200_000, BackpressureMode::Lossy);
    measure_console_threads("console_3t", 3, 100_000, BackpressureMode::Lossy);
    measure_console_threads("console_16t_lossy", 16, 50_000, BackpressureMode::Lossy);
    measure_console_threads("console_16t_block", 16, 50_000, BackpressureMode::Block);
    return;
  }

  let exe = std::env::current_exe().unwrap();
  let out = Command::new(exe).args(["--exact", "run_exporter_scaling_benchmarks", "--ignored", "--nocapture"]).env(CHILD_ENV, "1").stdout(Stdio::null()).output().unwrap();
  assert!(out.status.success(), "console bench child failed: {}", String::from_utf8_lossy(&out.stderr));
  print!("{}", String::from_utf8_lossy(&out.stderr));

  let dir = TempDir::new("bench-rot-coalesce");
  let msg = ascii_msg();
  for (name, policy) in [
    ("file_rot_none_1000", RotationPolicy::None),
    ("file_rot_daily_no_rot_1000", RotationPolicy::Daily),
    ("file_rot_size_1g_no_rot_1000", RotationPolicy::Size(1024 * 1024 * 1024)),
    ("file_rot_daily_or_size_1g_1000", RotationPolicy::DailyOrSize(1024 * 1024 * 1024)),
    ("file_rot_size_16k_active_200", RotationPolicy::Size(16 * 1024)),
  ] {
    let iters = if matches!(policy, RotationPolicy::Size(16384)) { 200 } else { 1_000 };
    let rounds = if matches!(policy, RotationPolicy::Size(16384)) { 10 } else { 20 };
    let exp = FileExporter::new(
      FileExporterConfig::new(dir.join(format!("{name}.log"))).with_rotation(policy).with_max_files(Some(4)).with_exporter_config(ExporterConfig::new().with_backpressure(BackpressureMode::Block)),
    )
    .unwrap();
    bench(name, rounds, || {
      for _ in 0..iters {
        exp.export_shared(&msg).unwrap();
      }
      exp.flush();
    });
    exp.shutdown();
  }
}

#[test]
#[ignore = "SharedQueue multi-threaded scaling benchmark; run with cargo test --release --all-features -p cordis-logger --test perf_bench bench_shared_queue_mt_scaling -- --ignored --nocapture"]
fn bench_shared_queue_mt_scaling() {
  use cordis_logger::WriterExporter;

  let msg = ascii_msg();
  let formats: &[(&str, OutputFormat)] = &[
    ("pretty", OutputFormat::Pretty),
    #[cfg(feature = "json")]
    ("json", OutputFormat::Json),
  ];

  for &(fmt_name, fmt) in formats {
    for (mode_name, mode) in [("Lossy", BackpressureMode::Lossy), ("Block", BackpressureMode::Block)] {
      println!("\n=== SharedQueue WriterExporter ({fmt_name}, {mode_name}) ===");
      for &threads in &[1usize, 2, 4, 8] {
        let per_thread = 100_000usize;
        let exp = Arc::new(WriterExporter::with_config(std::io::sink(), ExporterConfig::new().with_format(fmt).with_backpressure(mode)));
        let _ = exp.export_shared(&msg);
        exp.flush();

        let barrier = Arc::new(Barrier::new(threads));
        let start_barrier = Arc::new(Barrier::new(threads + 1));
        let end_barrier = Arc::new(Barrier::new(threads + 1));
        let handles: Vec<_> = (0..threads)
          .map(|_| {
            let (exp, msg, b, sb, eb) = (Arc::clone(&exp), Arc::clone(&msg), Arc::clone(&barrier), Arc::clone(&start_barrier), Arc::clone(&end_barrier));
            std::thread::spawn(move || {
              b.wait();
              sb.wait();
              for _ in 0..per_thread {
                let _ = exp.export_shared(&msg);
              }
              eb.wait();
            })
          })
          .collect();

        start_barrier.wait();
        let t0 = Instant::now();
        end_barrier.wait();
        let prod_elapsed = t0.elapsed();
        exp.flush();
        let total_elapsed = t0.elapsed();
        for h in handles {
          h.join().unwrap();
        }
        let total_ops = (threads * per_thread) as f64;
        let drops = exp.dropped_count();
        let drop_pct = (drops as f64) * 100.0 / total_ops;
        println!(
          "sq_{fmt_name:<6}_{mode_name:<5} {threads}T: {:>6.2} M rec/s (enqueue) | {:>6.2} M rec/s (incl flush) | drops={drops:>6}/{:.0} ({drop_pct:>5.2}%)",
          total_ops / prod_elapsed.as_secs_f64() / 1e6,
          total_ops / total_elapsed.as_secs_f64() / 1e6,
          total_ops
        );
        exp.shutdown();
      }
    }
  }
}

#[test]
#[ignore = "Sampler single- and multi-threaded hot-path benchmark; run with cargo test --release --all-features -p cordis-logger --test perf_bench bench_sampler_hot_paths -- --exact --ignored --nocapture --test-threads=1"]
fn bench_sampler_hot_paths() {
  let make_svc = |policy: SamplingPolicy| {
    let svc = LoggerService::with_clock(0, || 1_700_000_000_000);
    if let Some(cid) = svc.console_exporter_id() {
      svc.remove_exporter(cid);
    }
    svc.refresh_env_log_filter_from(|_| None);
    svc.register_exporter(Arc::new(NoopExporter(ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8()))));
    svc.set_sampling_policy(Some(policy));
    svc
  };

  // Single-threaded Sampler::allow_at hot paths (sampled-out path isolates hash_key + slot lookup/CAS).
  let svc = make_svc(SamplingPolicy::new(60_000, 1, 0));
  let log = svc.logger("http:router:handler");
  let str_arg = LogValue::from("upstream request completed successfully");
  let int_arg = LogValue::Int(42_000);
  let obj_arg = LogValue::Object(BTreeMap::from([("method".into(), LogValue::from("POST")), ("path".into(), LogValue::from("/api/v1/orders")), ("status".into(), LogValue::Int(503))]));

  // Warm initial slots so steady-state hits the drop path.
  log.info(Vec::new());
  log.info(vec![str_arg.clone()]);
  log.info(vec![int_arg.clone()]);
  log.info(vec![obj_arg.clone()]);

  bench("sampler_st_empty_args_drop", 500_000, || {
    log.info(black_box(Vec::new()));
  });
  bench("sampler_st_string_drop", 200_000, || {
    log.info(black_box(vec![str_arg.clone()]));
  });
  bench("sampler_st_int_drop", 200_000, || {
    log.info(black_box(vec![int_arg.clone()]));
  });
  bench("sampler_st_object_drop", 100_000, || {
    log.info(black_box(vec![obj_arg.clone()]));
  });

  // Multi-key single-threaded cycling across 64 distinct keys (tests cache footprint).
  let keys_str: Vec<LogValue> = (0..64).map(|i| LogValue::from(format!("request-key-{i:03}-payload"))).collect();
  for k in &keys_str {
    log.info(vec![k.clone()]);
  }
  let mut idx = 0usize;
  bench("sampler_st_64keys_string_drop", 200_000, || {
    let k = &keys_str[idx & 63];
    idx = idx.wrapping_add(1);
    log.info(black_box(vec![k.clone()]));
  });

  // Multi-threaded Sampler::allow_at: distinct keys per thread (false-sharing test) + shared hot key.
  for &threads in &[1usize, 4, 8] {
    let per_thread = 200_000usize;
    let svc_mt = make_svc(SamplingPolicy::new(60_000, 1, 100));
    let mut medians = Vec::with_capacity(5);
    for _ in 0..5 {
      let barrier = Arc::new(Barrier::new(threads));
      let start_b = Arc::new(Barrier::new(threads + 1));
      let end_b = Arc::new(Barrier::new(threads + 1));
      let handles: Vec<_> = (0..threads)
        .map(|t| {
          let (svc, b, sb, eb) = (svc_mt.clone(), Arc::clone(&barrier), Arc::clone(&start_b), Arc::clone(&end_b));
          std::thread::spawn(move || {
            let log = svc.logger(format!("svc:worker:{t}"));
            let vals: Vec<LogValue> = (0..16).map(|k| LogValue::Int(((t as i64) << 16) | (k as i64))).collect();
            b.wait();
            sb.wait();
            for i in 0..per_thread {
              log.info(black_box(vec![vals[i & 15].clone()]));
            }
            eb.wait();
          })
        })
        .collect();
      start_b.wait();
      let t0 = Instant::now();
      end_b.wait();
      let elapsed = t0.elapsed();
      for h in handles {
        h.join().unwrap();
      }
      medians.push(elapsed.as_secs_f64());
    }
    medians.sort_by(f64::total_cmp);
    let med = medians[medians.len() / 2];
    let total_ops = (threads * per_thread) as f64;
    println!("sampler_mt_{threads}t_distinct_int              {:>6.2} M ops/s  ({:>5.1} ns/op wall)", total_ops / med / 1e6, med * 1e9 / total_ops);
  }

  for &threads in &[4usize, 8] {
    let per_thread = 100_000usize;
    let svc_mt = make_svc(SamplingPolicy::new(60_000, 1, 100));
    let mut medians = Vec::with_capacity(5);
    for _ in 0..5 {
      let barrier = Arc::new(Barrier::new(threads));
      let start_b = Arc::new(Barrier::new(threads + 1));
      let end_b = Arc::new(Barrier::new(threads + 1));
      let handles: Vec<_> = (0..threads)
        .map(|_| {
          let (svc, b, sb, eb) = (svc_mt.clone(), Arc::clone(&barrier), Arc::clone(&start_b), Arc::clone(&end_b));
          std::thread::spawn(move || {
            let log = svc.logger("svc:hot:shared");
            b.wait();
            sb.wait();
            for _ in 0..per_thread {
              log.info(black_box(vec![LogValue::Int(7)]));
            }
            eb.wait();
          })
        })
        .collect();
      start_b.wait();
      let t0 = Instant::now();
      end_b.wait();
      let elapsed = t0.elapsed();
      for h in handles {
        h.join().unwrap();
      }
      medians.push(elapsed.as_secs_f64());
    }
    medians.sort_by(f64::total_cmp);
    let med = medians[medians.len() / 2];
    let total_ops = (threads * per_thread) as f64;
    println!("sampler_mt_{threads}t_shared_int                {:>6.2} M ops/s  ({:>5.1} ns/op wall)", total_ops / med / 1e6, med * 1e9 / total_ops);
  }
}

#[test]
#[ignore = "Span ID contention & lifecycle entry benchmark; run with cargo test --release --all-features -p cordis-logger --test perf_bench bench_span_contention_and_lifecycle -- --exact --ignored --nocapture --test-threads=1"]
fn bench_span_contention_and_lifecycle() {
  use cordis_logger::SpanEvents;

  for &threads in &[1usize, 4, 8] {
    let per_thread = 250_000usize;
    let mut medians = Vec::with_capacity(5);
    for _ in 0..5 {
      let barrier = Arc::new(Barrier::new(threads));
      let start_b = Arc::new(Barrier::new(threads + 1));
      let end_b = Arc::new(Barrier::new(threads + 1));
      let handles: Vec<_> = (0..threads)
        .map(|_| {
          let (b, sb, eb) = (Arc::clone(&barrier), Arc::clone(&start_b), Arc::clone(&end_b));
          std::thread::spawn(move || {
            b.wait();
            sb.wait();
            let mut acc = 0u64;
            for _ in 0..per_thread {
              let root = SpanContext::generate();
              let child = root.child();
              acc ^= u64::from_ne_bytes(child.span_id());
            }
            black_box(acc);
            eb.wait();
          })
        })
        .collect();
      start_b.wait();
      let t0 = Instant::now();
      end_b.wait();
      let elapsed = t0.elapsed();
      for h in handles {
        h.join().unwrap();
      }
      medians.push(elapsed.as_secs_f64());
    }
    medians.sort_by(f64::total_cmp);
    let med = medians[medians.len() / 2];
    let total_ops = (threads * per_thread) as f64;
    println!("span_ctx_gen_child_{threads}t                  {:>6.2} M ops/s  ({:>5.1} ns/op wall)", total_ops / med / 1e6, med * 1e9 / total_ops);
  }

  let svc = LoggerService::new();
  if let Some(cid) = svc.console_exporter_id() {
    svc.remove_exporter(cid);
  }
  svc.refresh_env_log_filter_from(|_| None);
  svc.register_exporter(Arc::new(NoopExporter(ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8()))));
  svc.set_span_events(SpanEvents::CLOSE);
  let log = svc.logger("bench:lc");
  let close_span = log.span("close_only");
  bench("span_enter_exit_lifecycle_close", 500_000, || {
    let _g = close_span.enter();
    black_box(SpanContext::current());
  });

  svc.set_span_events(SpanEvents::EXIT | SpanEvents::CLOSE);
  svc.set_span_event_level(LoggerLevel::Info);
  let exit_close_span = log.span("exit_close");
  bench("span_enter_exit_lifecycle_exit_close", 200_000, || {
    let _g = exit_close_span.enter();
    black_box(SpanContext::current());
  });
}

fn build_multilayer_msg(span_layers: usize) -> Arc<Message> {
  let (svc, cap) = common::new_test_service(0, LoggerLevel::Trace);
  let mut span = Span::named_with_fields("span_0", [("env", LogValue::from("prod")), ("layer_00", LogValue::Int(0)), ("shared", LogValue::from("root"))]);
  for i in 1..span_layers {
    span = span.child_named_with_fields(format!("span_{i}"), [(format!("layer_{i:02}"), LogValue::Int(i as i64)), ("shared".into(), LogValue::from(format!("span_{i}")))]);
  }
  let child = svc.logger("http:router").child([("method", LogValue::from("POST")), ("path", LogValue::from("/api/v1/orders")), ("shared", LogValue::from("child"))]);
  span.in_scope(|| {
    child.log_with_fields(
      LoggerType::Info,
      LoggerLevel::Info.as_u8(),
      vec![LogValue::from("request completed"), LogValue::Uint(200), LogValue::Bool(true)],
      [("req_id", LogValue::from("req-0192837465")), ("status", LogValue::Int(200)), ("shared", LogValue::from("overlay"))],
    );
  });
  cap.snapshot().into_iter().next().expect("captured multilayer message")
}

#[test]
#[ignore = "multi-layer bindings benchmark; run with cargo test --release --all-features -p cordis-logger --test perf_bench bench_multilayer_bindings_encode -- --exact --ignored --nocapture --test-threads=1"]
fn bench_multilayer_bindings_encode() {
  let single = ascii_msg();
  let ml6 = build_multilayer_msg(4);
  let ml12 = build_multilayer_msg(10);
  let mut scratch = EncodeScratch::new(1024);

  let opts_pc = FormatOptions { format: OutputFormat::Postcard, timestamps: true, timestamp_format: TimestampFormat::Iso8601, ..FormatOptions::default() };

  bench("ml6_iter", 200_000, || {
    black_box(ml6.bindings.iter().count());
  });
  bench("ml12_iter", 100_000, || {
    black_box(ml12.bindings.iter().count());
  });

  #[cfg(feature = "json")]
  {
    use cordis_logger::JsonFormatOptions;
    let opts_json_nested = FormatOptions { format: OutputFormat::Json, timestamps: true, timestamp_format: TimestampFormat::Iso8601, ..FormatOptions::default() };
    let opts_json_flat = opts_json_nested.with_json_options(JsonFormatOptions::GCP);

    bench("single_json_nested", 100_000, || {
      encode_record_into(opts_json_nested, &single, &mut scratch).unwrap();
      black_box(scratch.as_bytes().len());
    });
    bench("ml6_json_nested", 50_000, || {
      encode_record_into(opts_json_nested, &ml6, &mut scratch).unwrap();
      black_box(scratch.as_bytes().len());
    });
    bench("ml6_json_flat", 50_000, || {
      encode_record_into(opts_json_flat, &ml6, &mut scratch).unwrap();
      black_box(scratch.as_bytes().len());
    });
    bench("ml12_json_nested", 25_000, || {
      encode_record_into(opts_json_nested, &ml12, &mut scratch).unwrap();
      black_box(scratch.as_bytes().len());
    });
  }

  bench("single_postcard_framed", 100_000, || {
    encode_record_into(opts_pc, &single, &mut scratch).unwrap();
    black_box(scratch.as_bytes().len());
  });
  bench("ml6_postcard_framed", 50_000, || {
    encode_record_into(opts_pc, &ml6, &mut scratch).unwrap();
    black_box(scratch.as_bytes().len());
  });
  bench("ml6_to_postcard", 50_000, || {
    black_box(ml6.to_postcard().unwrap().len());
  });
  bench("ml12_postcard_framed", 25_000, || {
    encode_record_into(opts_pc, &ml12, &mut scratch).unwrap();
    black_box(scratch.as_bytes().len());
  });
}

#[cfg(feature = "json")]
#[test]
#[ignore = "JSON schema cache & flattened envelope lookup benchmark; run with cargo test --release --all-features -p cordis-logger --test perf_bench bench_json_schema_and_flattened_bindings -- --exact --ignored --nocapture --test-threads=1"]
fn bench_json_schema_and_flattened_bindings() {
  use cordis_logger::{JsonFormatOptions, JsonLevelFormat, TRACE_FLAG_SAMPLED, TraceState};
  use std::borrow::Cow;

  let mut flat_bindings = BTreeMap::new();
  for i in 0..16u32 {
    flat_bindings.insert(format!("field_{i:02}"), LogValue::from(format!("val-{i:02}")));
  }
  let base_msg = Message {
    sn: 42_000,
    ts: 1_700_000_000_042,
    name: Arc::from("http:router"),
    kind: LoggerType::Info,
    level: LoggerLevel::Info.as_u8(),
    args: vec![LogValue::from("request completed")],
    bindings: Bindings::from(flat_bindings),
    trace_id: None,
    span_id: None,
    parent_span_id: None,
    trace_flags: 0,
    span_name: None,
    span_names: None,
    tracestate: None,
    file: None,
    line: None,
    thread_id: None,
    thread_name: None,
    stacktrace: None,
  };
  let meta_msg = Message {
    trace_id: Some([1; 16]),
    span_id: Some([2; 8]),
    parent_span_id: Some([3; 8]),
    trace_flags: TRACE_FLAG_SAMPLED,
    span_name: Some(Arc::from("http:request")),
    span_names: Some(Arc::from([Arc::from("root"), Arc::from("http:request")])),
    tracestate: Some(Arc::new(TraceState::parse("vendor=1").unwrap())),
    file: Some(Cow::Borrowed("src/http/router.rs")),
    line: Some(128),
    thread_id: Some(7),
    thread_name: Some(Arc::from("worker-0")),
    ..base_msg.clone()
  };

  let custom_nested = JsonFormatOptions::CORDIS
    .with_sn_key("seq")
    .with_timestamp_key("time")
    .with_name_key("logger")
    .with_type_key("kind")
    .with_level_key("lvl")
    .with_args_key("msg")
    .with_bindings_key(Some("fields"))
    .with_level_format(JsonLevelFormat::Lowercase);
  let custom_flat = JsonFormatOptions::GCP.with_sn_key("seq").with_timestamp_key("time").with_name_key("service").with_level_key("sev").with_args_key("msg").with_bindings_key(None);
  let gcp_lower = JsonFormatOptions::GCP.with_level_format(JsonLevelFormat::Lowercase);

  let mk_opts = |json: JsonFormatOptions, meta: bool| {
    FormatOptions {
      format: OutputFormat::Json,
      timestamps: true,
      timestamp_format: TimestampFormat::Iso8601,
      span_list: meta,
      file: meta,
      line_number: meta,
      thread_ids: meta,
      thread_names: meta,
      ..FormatOptions::default()
    }
    .with_json_options(json)
  };
  let opts_custom_nested = mk_opts(custom_nested, false);
  let opts_custom_flat = mk_opts(custom_flat, false);
  let opts_gcp_no_meta = mk_opts(JsonFormatOptions::GCP, false);
  let opts_gcp_meta = mk_opts(JsonFormatOptions::GCP, true);
  let opts_gcp_lower = mk_opts(gcp_lower, false);

  let mut scratch = EncodeScratch::new(1024);

  bench("json_custom_schema_nested", 100_000, || {
    encode_record_into(black_box(opts_custom_nested), black_box(&base_msg), &mut scratch).unwrap();
    black_box(scratch.as_bytes().len());
  });
  bench("json_custom_schema_flat_16", 100_000, || {
    encode_record_into(black_box(opts_custom_flat), black_box(&base_msg), &mut scratch).unwrap();
    black_box(scratch.as_bytes().len());
  });
  let mut flip = false;
  bench("json_custom_schema_alternating", 100_000, || {
    flip = !flip;
    let opts = if flip { opts_custom_nested } else { opts_custom_flat };
    encode_record_into(black_box(opts), black_box(&base_msg), &mut scratch).unwrap();
    black_box(scratch.as_bytes().len());
  });
  bench("json_gcp_flat_16_no_meta", 100_000, || {
    encode_record_into(black_box(opts_gcp_no_meta), black_box(&base_msg), &mut scratch).unwrap();
    black_box(scratch.as_bytes().len());
  });
  bench("json_gcp_flat_16_with_meta", 100_000, || {
    encode_record_into(black_box(opts_gcp_meta), black_box(&meta_msg), &mut scratch).unwrap();
    black_box(scratch.as_bytes().len());
  });
  bench("json_gcp_lower_level_format", 100_000, || {
    encode_record_into(black_box(opts_gcp_lower), black_box(&base_msg), &mut scratch).unwrap();
    black_box(scratch.as_bytes().len());
  });
}

#[test]
#[ignore = "LogBridge filtered-out and active bridged log benchmark; run with cargo test --release --all-features -p cordis-logger --test perf_bench bench_log_bridge -- --exact --ignored --nocapture --test-threads=1"]
fn bench_log_bridge() {
  use log::{Level, Log, Metadata, Record};

  let svc = LoggerService::with_buffer_capacity(0);
  if let Some(cid) = svc.console_exporter_id() {
    svc.remove_exporter(cid);
  }
  svc.set_base_bindings([("service.name", LogValue::from("api")), ("env", LogValue::from("prod"))]);
  svc.set_level_filter(LogLevelFilter::parse("warn,ntex::http=debug,svc00=trace,svc01=trace"));
  svc.register_exporter(Arc::new(NoopExporter(ExporterConfig::default())));

  let bridge = svc.log_bridge();

  let filtered_meta = Metadata::builder().level(Level::Debug).target("other::module::handler").build();
  bench("log_bridge_filtered_target_fmt", 500_000, || {
    let n = black_box(42u64);
    bridge.log(&Record::builder().metadata(filtered_meta.clone()).args(format_args!("request failed id={n}")).file_static(Some("src/handler.rs")).line(Some(42)).build());
  });

  let active_meta = Metadata::builder().level(Level::Debug).target("ntex::http::h1").build();
  bench("log_bridge_active_static_str", 200_000, || {
    bridge.log(&Record::builder().metadata(active_meta.clone()).args(format_args!("request completed")).file_static(Some("src/h1.rs")).line(Some(100)).build());
  });
  bench("log_bridge_active_fmt_args", 200_000, || {
    let n = black_box(200u32);
    bridge.log(&Record::builder().metadata(active_meta.clone()).args(format_args!("status={n}")).file_static(Some("src/h1.rs")).line(Some(101)).build());
  });

  // Span-directive service
  let span_svc = LoggerService::with_buffer_capacity(0);
  if let Some(cid) = span_svc.console_exporter_id() {
    span_svc.remove_exporter(cid);
  }
  span_svc.set_base_bindings([("service.name", LogValue::from("api"))]);
  span_svc.set_level_filter(LogLevelFilter::parse("warn,ntex[http_request{tenant=acme}]=trace"));
  span_svc.register_exporter(Arc::new(NoopExporter(ExporterConfig::default())));
  let span_bridge = span_svc.log_bridge();
  let span_meta = Metadata::builder().level(Level::Trace).target("ntex::http::h1").build();

  bench("log_bridge_span_filtered_out", 300_000, || {
    let n = black_box(7u64);
    span_bridge.log(&Record::builder().metadata(span_meta.clone()).args(format_args!("trace id={n}")).build());
  });

  let span = Span::named_with_fields("http_request", [("tenant", LogValue::from("acme"))]);
  span.in_scope(|| {
    bench("log_bridge_span_active", 200_000, || {
      span_bridge.log(&Record::builder().metadata(span_meta.clone()).args(format_args!("inside span")).build());
    });
  });
}
