#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

#[path = "../../../tests/common_bench.rs"]
mod common_bench;
#[path = "../../../tests/common_temp_dir.rs"]
mod common_temp_dir;

use std::collections::BTreeMap;
use std::hint::black_box;
use std::sync::Arc;

use common_bench::bench_median_auto as bench_median;
use common_temp_dir::TempDir;
use cordis_logger::{
  BackpressureMode, Bindings, EncodeScratch, Exporter, ExporterConfig, FileExporter, FileExporterConfig, FormatOptions, LogLevelFilter, LogValue, LoggerLevel, LoggerType, Message, OutputFormat,
  RotationPolicy, TimestampFormat, encode_record_into,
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
  })
}

#[test]
#[ignore = "performance benchmark; run with cargo test --release --all-features -p cordis-logger --test perf_bench -- --ignored --nocapture"]
fn run_perf_benchmarks() {
  let msg_ascii = ascii_msg();
  let msg_esc = escaped_msg();
  let mut scratch = EncodeScratch::new(512);

  let opts_pretty = FormatOptions { format: OutputFormat::Pretty, timestamps: true, timestamp_format: TimestampFormat::Iso8601, ansi: false };
  let opts_pretty_ansi = FormatOptions { format: OutputFormat::Pretty, timestamps: true, timestamp_format: TimestampFormat::Iso8601, ansi: true };
  let opts_pc = FormatOptions { format: OutputFormat::Postcard, timestamps: true, timestamp_format: TimestampFormat::Iso8601, ansi: false };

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
    let opts_json = FormatOptions { format: OutputFormat::Json, timestamps: true, timestamp_format: TimestampFormat::Iso8601, ansi: false };
    let opts_json_epoch = FormatOptions { format: OutputFormat::Json, timestamps: true, timestamp_format: TimestampFormat::EpochMs, ansi: false };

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
  use std::process::{Command, Stdio};
  use std::sync::Barrier;
  use std::sync::atomic::{AtomicU64, Ordering};
  use std::time::Instant;

  use cordis_logger::{ConsoleExporter, LoggerService};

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
