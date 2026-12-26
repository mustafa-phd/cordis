#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

#[path = "../../../tests/common_bench.rs"]
mod common_bench;

use std::collections::BTreeMap;
use std::hint::black_box;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use common_bench::bench_median_auto as bench_median;
use cordis_logger::{
  BackpressureMode, Bindings, EncodeScratch, Exporter, ExporterConfig, FileExporter, FileExporterConfig, FormatOptions, LogLevelFilter, LogValue, LoggerLevel, LoggerType, Message, OutputFormat,
  RotationPolicy, TimestampFormat, encode_record_into,
};

struct TempDir(std::path::PathBuf);
impl TempDir {
  fn new(tag: &str) -> Self {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("cordis-logger-bench-{tag}-{}-{id}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap();
    Self(path)
  }
}
impl Drop for TempDir {
  fn drop(&mut self) {
    let _ = std::fs::remove_dir_all(&self.0);
  }
}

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
    FileExporter::new(FileExporterConfig::new(dir.0.join("pretty.log")).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Pretty).with_backpressure(BackpressureMode::Block)))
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
      FileExporter::new(FileExporterConfig::new(dir.0.join("out.jsonl")).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Json).with_backpressure(BackpressureMode::Block)))
        .unwrap();
    bench("sink_file_json_1000", 20, || {
      for _ in 0..1_000 {
        exp_json.export_shared(&msg_ascii).unwrap();
      }
      exp_json.flush();
    });
    exp_json.shutdown();
  }

  let exp_pc =
    FileExporter::new(FileExporterConfig::new(dir.0.join("out.bin")).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Postcard).with_backpressure(BackpressureMode::Block)))
      .unwrap();
  bench("sink_file_postcard_1000", 20, || {
    for _ in 0..1_000 {
      exp_pc.export_shared(&msg_ascii).unwrap();
    }
    exp_pc.flush();
  });
  exp_pc.shutdown();

  let exp_rot = FileExporter::new(
    FileExporterConfig::new(dir.0.join("rot.log"))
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
