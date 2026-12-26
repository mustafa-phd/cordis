#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

#[path = "../../../tests/common_bench.rs"]
mod common_bench;
#[path = "../../../tests/common_temp_dir.rs"]
mod common_temp_dir;

use std::collections::BTreeMap;
use std::hint::black_box;
use std::process::{Command, Stdio};
use std::sync::{Arc, Barrier};
use std::time::Instant;

use common_bench::bench_median_auto as bench_median;
use common_temp_dir::TempDir;
use cordis_logger::{
  BackpressureMode, Bindings, ConsoleExporter, EncodeScratch, Exporter, ExporterConfig, FileExporter, FileExporterConfig, FormatOptions, LogLevelFilter, LogValue, LoggerLevel, LoggerType, Message,
  OutputFormat, RotationPolicy, TimestampFormat, encode_record_into,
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
