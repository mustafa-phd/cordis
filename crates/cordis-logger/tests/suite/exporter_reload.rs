use std::sync::Arc;

use cordis_logger::{BackpressureMode, Exporter, ExporterConfig, JsonFormatOptions, LogLevelFilter, LogValue, LoggerLevel, LoggerService, Message, OutputFormat, WriterExporter};

#[cfg(not(target_arch = "wasm32"))]
use crate::common::{GatedWriter, WriteGate, block_cfg, read_lines};
use crate::common::{RecordingExporter, SharedBuf, strip_console};
#[cfg(not(target_arch = "wasm32"))]
use crate::common_temp_dir::TempDir;

#[test]
fn single_sink_level_reload_updates_only_target_exporter() {
  let svc = LoggerService::with_buffer_capacity(0);
  strip_console(&svc);

  let exp_a = RecordingExporter::with_level(LoggerLevel::Info);
  let exp_b = RecordingExporter::with_level(LoggerLevel::Info);
  let id_a = svc.register_exporter(exp_a.clone());
  let id_b = svc.register_exporter(exp_b.clone());

  assert_eq!(svc.exporter_config(id_a).unwrap().levels, LogLevelFilter::parse("info"));
  assert_eq!(svc.exporter_config(id_b).unwrap().levels, LogLevelFilter::parse("info"));

  let log = svc.logger("app:web");
  log.info(vec!["info-1".into()]);
  log.debug(vec!["debug-1".into()]);
  assert_eq!(exp_a.len(), 1);
  assert_eq!(exp_b.len(), 1);

  assert_eq!(
    svc.modify_exporter_config(id_a, |cfg| {
      cfg.levels = LogLevelFilter::parse("debug");
    }),
    Ok(true)
  );
  assert_eq!(svc.exporter_config(id_a).unwrap().levels, LogLevelFilter::parse("debug"));
  assert_eq!(svc.exporter_config(id_b).unwrap().levels, LogLevelFilter::parse("info"));

  log.debug(vec!["debug-2".into()]);
  assert_eq!(exp_a.len(), 2);
  assert_eq!(exp_b.len(), 1);

  let mut target_cfg = ExporterConfig::new();
  target_cfg.levels = LogLevelFilter::parse("warn,app:db=trace");
  assert_eq!(svc.update_exporter_config(id_a, target_cfg), Ok(true));

  svc.logger("app:db").trace(vec!["db-trace".into()]);
  svc.logger("app:web").info(vec!["web-info".into()]);

  let a_msgs: Vec<String> = exp_a.snapshot().into_iter().filter_map(|m| m.args.first().and_then(LogValue::as_str).map(str::to_owned)).collect();
  let b_msgs: Vec<String> = exp_b.snapshot().into_iter().filter_map(|m| m.args.first().and_then(LogValue::as_str).map(str::to_owned)).collect();
  assert_eq!(a_msgs, vec!["info-1", "debug-2", "db-trace"]);
  assert_eq!(b_msgs, vec!["info-1", "web-info"]);
}

#[test]
fn unknown_and_removed_exporter_ids_return_ok_false_without_mutating() {
  let svc = LoggerService::with_buffer_capacity(0);
  strip_console(&svc);

  let exp = RecordingExporter::with_level(LoggerLevel::Info);
  let id = svc.register_exporter(exp.clone());

  assert_eq!(svc.exporter_config(999_999), None);
  assert_eq!(svc.update_exporter_config(999_999, ExporterConfig::new()), Ok(false));

  let mut called = false;
  assert_eq!(
    svc.modify_exporter_config(999_999, |_| {
      called = true;
    }),
    Ok(false)
  );
  assert!(!called, "modify_exporter_config closure must not run for unknown exporter ID");

  assert!(svc.remove_exporter(id));
  assert_eq!(svc.exporter_config(id), None);
  assert_eq!(svc.update_exporter_config(id, ExporterConfig::new()), Ok(false));
  assert_eq!(
    svc.modify_exporter_config(id, |_| {
      called = true;
    }),
    Ok(false)
  );
  assert!(!called, "modify_exporter_config closure must not run for removed exporter ID");
}

#[test]
fn invalid_config_is_rejected_and_preserves_previous_state() {
  let svc = LoggerService::with_buffer_capacity(0);
  strip_console(&svc);

  let exp = RecordingExporter::with_level(LoggerLevel::Info);
  let id = svc.register_exporter(exp.clone());
  let initial_cfg = svc.exporter_config(id).expect("registered exporter config");

  let dup_json = JsonFormatOptions::CORDIS.with_level_key("type");
  #[cfg(feature = "json")]
  let dup_err = dup_json.validate().unwrap_err();
  #[cfg(not(feature = "json"))]
  let dup_err = "json output format requires the `json` feature";
  let invalid_cfg = ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8()).with_format(OutputFormat::Json).with_json_options(dup_json);

  assert_eq!(svc.update_exporter_config(id, invalid_cfg), Err(dup_err));
  assert_eq!(svc.exporter_config(id), Some(initial_cfg.clone()));
  assert!(!svc.is_enabled(LoggerLevel::Trace.as_u8(), "app", None));

  let reserved_json = JsonFormatOptions::CORDIS.with_bindings_key(Some("code.file.path"));
  #[cfg(feature = "json")]
  let reserved_err = reserved_json.validate().unwrap_err();
  #[cfg(not(feature = "json"))]
  let reserved_err = "json output format requires the `json` feature";
  assert_eq!(
    svc.modify_exporter_config(id, |cfg| {
      cfg.levels = LogLevelFilter::parse("trace");
      cfg.format = OutputFormat::Json;
      cfg.json = reserved_json;
      cfg.thread_ids = true;
    }),
    Err(reserved_err)
  );

  assert_eq!(svc.exporter_config(id), Some(initial_cfg));
  assert!(!svc.is_enabled(LoggerLevel::Trace.as_u8(), "app", None));

  let log = svc.logger("app");
  log.trace(vec!["trace-blocked".into()]);
  log.info(vec!["info-allowed".into()]);
  let msgs = exp.snapshot();
  assert_eq!(msgs.len(), 1);
  assert_eq!(msgs[0].args[0].as_str(), Some("info-allowed"));
  assert_eq!(msgs[0].thread_id, None);
}

#[test]
fn reload_updates_queue_limits_and_rejects_zero_limits() {
  let svc = LoggerService::with_buffer_capacity(0);
  strip_console(&svc);

  let buf = SharedBuf::default();
  let exp = Arc::new(WriterExporter::with_config(buf, ExporterConfig::new().with_queue_capacity(128).with_queue_max_bytes(65_536).with_backpressure(BackpressureMode::Block)));
  let id = svc.register_exporter(exp.clone());

  let replacement = ExporterConfig::new().with_queue_capacity(8).with_queue_max_bytes(1_024).with_timestamps(false);
  #[cfg(not(target_arch = "wasm32"))]
  {
    assert_eq!(svc.update_exporter_config(id, replacement), Ok(true));
    let live = svc.exporter_config(id).unwrap();
    assert_eq!(live.queue_capacity, 8);
    assert_eq!(live.queue_max_bytes, 1_024);
    assert!(!live.timestamps);

    assert_eq!(
      svc.modify_exporter_config(id, |cfg| {
        cfg.queue_capacity = 0;
        cfg.queue_max_bytes = 0;
        cfg.ansi = true;
      }),
      Err("queue_capacity and queue_max_bytes must be greater than 0")
    );
    let live = svc.exporter_config(id).unwrap();
    assert_eq!(live.queue_capacity, 8);
    assert_eq!(live.queue_max_bytes, 1_024);
    assert!(!live.ansi);
  }
  #[cfg(target_arch = "wasm32")]
  {
    assert_eq!(svc.update_exporter_config(id, replacement), Err("exporter does not support runtime queue limit updates"));
  }

  exp.shutdown();
}

#[test]
fn writer_exporter_reloads_format_and_source_locations_live() {
  let svc = LoggerService::with_buffer_capacity(0);
  strip_console(&svc);

  let buf = SharedBuf::default();
  let exp = Arc::new(WriterExporter::with_config(buf.clone(), ExporterConfig::new().with_format(OutputFormat::Pretty).with_timestamps(false).with_backpressure(BackpressureMode::Block)));
  let id = svc.register_exporter(exp.clone());

  let log = svc.logger("reload:fmt");
  log.info(vec!["plain".into()]);
  exp.flush();
  let after_plain = buf.text();
  assert_eq!(after_plain, "[I] reload:fmt plain\n");

  assert_eq!(
    svc.modify_exporter_config(id, |cfg| {
      cfg.file = true;
      cfg.line_number = true;
    }),
    Ok(true)
  );
  log.info(vec!["with-loc".into()]);
  exp.flush();
  let after_loc = buf.text();
  let loc_line = after_loc.strip_prefix(&after_plain).expect("new line appended");
  assert!(loc_line.contains("exporter_reload.rs:"), "expected source file and line in {loc_line:?}");
  assert!(loc_line.contains("with-loc"));

  let offset = buf.bytes().len();
  assert_eq!(
    svc.modify_exporter_config(id, |cfg| {
      cfg.format = OutputFormat::Postcard;
    }),
    Ok(true)
  );
  log.warn(vec!["framed-live".into()]);
  exp.flush();
  let raw = buf.bytes();
  let frame = &raw[offset..];
  assert!(frame.len() > 4);
  let frame_len = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
  assert_eq!(frame.len(), 4 + frame_len);
  let decoded = Message::from_postcard(&frame[4..]).expect("valid postcard frame after reload");
  assert_eq!(decoded.name.as_ref(), "reload:fmt");
  assert_eq!(decoded.args[0].as_str(), Some("framed-live"));

  #[cfg(feature = "json")]
  {
    let json_offset = buf.bytes().len();
    assert_eq!(
      svc.modify_exporter_config(id, |cfg| {
        cfg.format = OutputFormat::Json;
        cfg.timestamps = false;
      }),
      Ok(true)
    );
    log.info(vec!["as-json".into()]);
    exp.flush();
    let json_bytes = &buf.bytes()[json_offset..];
    let json_str = std::str::from_utf8(json_bytes).expect("valid utf-8 json line");
    let parsed: serde_json::Value = serde_json::from_str(json_str.trim()).expect("valid json after live reload");
    assert_eq!(parsed["name"], "reload:fmt");
    assert_eq!(parsed["args"][0], "as-json");
  }

  exp.shutdown();
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn writer_exporter_reloads_backpressure_mode_and_preserves_dropped_count() {
  let svc = LoggerService::with_buffer_capacity(0);
  strip_console(&svc);

  let gate = WriteGate::new();
  let out = SharedBuf::default();
  let exp = Arc::new(WriterExporter::with_config(
    GatedWriter::new(Arc::clone(&gate), out.clone(), true),
    ExporterConfig::new().with_timestamps(false).with_queue_capacity(2).with_queue_max_bytes(256).with_backpressure(BackpressureMode::Lossy),
  ));
  let id = svc.register_exporter(exp.clone());

  let log = svc.logger("reload:bp");
  for i in 0..32u64 {
    log.info(vec![LogValue::from(format!("lossy-{i:02}-xxxxxxxxxxxx"))]);
  }
  let drops_before = exp.dropped_count();
  assert!(drops_before > 0, "expected lossy queue to drop records before reload");

  assert_eq!(
    svc.modify_exporter_config(id, |cfg| {
      cfg.backpressure = BackpressureMode::Block;
    }),
    Ok(true)
  );
  assert_eq!(exp.dropped_count(), drops_before, "reload must preserve dropped_count()");

  gate.release();
  exp.flush();
  let lines_before = out.line_count();

  for i in 0..24u64 {
    log.info(vec![LogValue::from(format!("block-{i:02}-xxxxxxxxxxxx"))]);
  }
  exp.flush();
  assert_eq!(exp.dropped_count(), drops_before, "reloaded Block mode must not drop records");
  assert_eq!(out.line_count(), lines_before + 24);
  exp.shutdown();
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn console_exporter_reloads_stream_live() {
  use std::process::Command;

  use cordis_logger::ConsoleStream;

  const CHILD_ENV: &str = "CORDIS_TEST_CONSOLE_STREAM_RELOAD_CHILD";
  if std::env::var_os(CHILD_ENV).is_some() {
    let svc = LoggerService::with_buffer_capacity(0);
    svc.refresh_env_log_filter_from(|_| None);
    let console_id = svc.console_exporter_id().expect("default console exporter");

    assert_eq!(
      svc.modify_exporter_config(console_id, |cfg| {
        cfg.timestamps = false;
        cfg.stream = ConsoleStream::Split;
        cfg.backpressure = BackpressureMode::Block;
      }),
      Ok(true)
    );
    let log = svc.logger("stream:test");
    log.info(vec!["goes-stdout".into()]);
    svc.flush();

    assert_eq!(
      svc.modify_exporter_config(console_id, |cfg| {
        cfg.stream = ConsoleStream::Stderr;
      }),
      Ok(true)
    );
    log.info(vec!["goes-stderr".into()]);
    svc.flush();
    std::process::exit(0);
  }

  let exe = std::env::current_exe().unwrap();
  let output = Command::new(exe).args(["--exact", "exporter_reload::console_exporter_reloads_stream_live", "--nocapture", "--test-threads=1"]).env(CHILD_ENV, "1").output().unwrap();
  assert!(output.status.success(), "child test failed: {:?}", output.status);
  let stdout = String::from_utf8(output.stdout).unwrap();
  let stderr = String::from_utf8(output.stderr).unwrap();
  assert!(stdout.contains("goes-stdout"), "expected goes-stdout on stdout, got stdout={stdout:?} stderr={stderr:?}");
  assert!(!stdout.contains("goes-stderr"), "did not expect goes-stderr on stdout, got stdout={stdout:?}");
  assert!(stderr.contains("goes-stderr"), "expected goes-stderr on stderr, got stdout={stdout:?} stderr={stderr:?}");
  assert!(!stderr.contains("goes-stdout"), "did not expect goes-stdout on stderr, got stderr={stderr:?}");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn thread_metadata_reload_toggles_capture_thread() {
  std::thread::Builder::new()
    .name("reload-thread".into())
    .spawn(|| {
      let svc = LoggerService::with_buffer_capacity(0);
      strip_console(&svc);

      let exp = RecordingExporter::with_level(LoggerLevel::Info);
      let id = svc.register_exporter(exp.clone());
      let log = svc.logger("reload:thread");

      log.info(vec!["before".into()]);

      assert_eq!(
        svc.modify_exporter_config(id, |cfg| {
          cfg.thread_ids = true;
          cfg.thread_names = true;
        }),
        Ok(true)
      );
      log.info(vec!["enabled".into()]);

      assert_eq!(
        svc.modify_exporter_config(id, |cfg| {
          cfg.thread_ids = false;
          cfg.thread_names = false;
        }),
        Ok(true)
      );
      log.info(vec!["disabled-again".into()]);

      let msgs = exp.snapshot();
      assert_eq!(msgs.len(), 3);
      assert_eq!(msgs[0].thread_id, None);
      assert_eq!(msgs[0].thread_name, None);
      assert!(msgs[1].thread_id.is_some());
      assert_eq!(msgs[1].thread_name.as_deref(), Some("reload-thread"));
      assert_eq!(msgs[2].thread_id, None);
      assert_eq!(msgs[2].thread_name, None);
    })
    .unwrap()
    .join()
    .unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn file_exporter_reload_preserves_open_handle_telemetry_and_skips_drop() {
  use cordis_logger::{FileExporter, FileExporterConfig};

  let dir = TempDir::new("file-reload-preserve");
  let active = dir.join("app.log");
  let moved = dir.join("app.log.moved");

  let exp = Arc::new(
    FileExporter::new(FileExporterConfig::new(&active).with_exporter_config(block_cfg().with_default_level(LoggerLevel::Info.as_u8()).with_queue_capacity(32).with_queue_max_bytes(16_384))).unwrap(),
  );

  let svc = LoggerService::with_buffer_capacity(0);
  strip_console(&svc);
  let id = svc.register_exporter(exp.clone());

  let log = svc.logger("file:reload");
  log.info(vec!["initial-info".into()]);
  log.debug(vec!["filtered-debug".into()]);
  exp.flush();

  // Move the active path so any reopen/drop would recreate `active` instead of writing to `moved`.
  std::fs::rename(&active, &moved).unwrap();

  assert_eq!(
    svc.modify_exporter_config(id, |cfg| {
      cfg.levels = LogLevelFilter::parse("debug");
      cfg.file = true;
      cfg.line_number = true;
      cfg.queue_capacity = 999;
      cfg.queue_max_bytes = 999_999;
    }),
    Ok(true)
  );

  // Runtime queue limits are updated while open handle and telemetry stay intact across reload.
  let live = svc.exporter_config(id).unwrap();
  assert_eq!(live.queue_capacity, 999);
  assert_eq!(live.queue_max_bytes, 999_999);
  assert!(live.file && live.line_number);
  assert_eq!(Arc::strong_count(&exp), 2, "FileExporter must remain registered without Drop");
  assert_eq!(exp.dropped_count(), 0);

  log.debug(vec!["reloaded-debug".into()]);
  exp.flush();
  assert!(!active.exists(), "live config reload must not reopen or recreate the log file");

  let lines = read_lines(&moved);
  assert_eq!(lines.len(), 2, "expected 2 lines written to original open inode: {lines:?}");
  assert_eq!(lines[0], "[I] file:reload initial-info");
  assert!(lines[1].starts_with("[D] file:reload "), "unexpected debug line: {:?}", lines[1]);
  assert!(lines[1].contains("exporter_reload.rs:"), "expected source location in reloaded line: {:?}", lines[1]);
  assert!(lines[1].contains("reloaded-debug"));

  // Deterministically populate `last_error()` on Unix via a rejected symlink reopen,
  // then reload again and verify `last_error()` is preserved.
  #[cfg(unix)]
  {
    let outside = dir.join("outside.log");
    std::fs::write(&outside, b"").unwrap();
    std::os::unix::fs::symlink(&outside, &active).unwrap();
    let err = exp.reopen().expect_err("symlink reopen must fail");
    std::fs::remove_file(&active).unwrap();
    let expected_err = err.to_string();
    assert_eq!(exp.last_error().as_deref(), Some(expected_err.as_str()));

    assert_eq!(
      svc.modify_exporter_config(id, |cfg| {
        cfg.ansi = true;
      }),
      Ok(true)
    );
    assert_eq!(exp.last_error().as_deref(), Some(expected_err.as_str()));
  }

  exp.shutdown();
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn concurrent_reloads_and_logging_lose_zero_records() {
  use std::sync::Barrier;
  use std::sync::atomic::{AtomicBool, Ordering};

  const WRITERS: usize = 4;
  const PER_WRITER: usize = 200;

  let svc = LoggerService::with_buffer_capacity(0);
  strip_console(&svc);

  let buf = SharedBuf::default();
  let exp = Arc::new(WriterExporter::with_config(buf.clone(), ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8()).with_timestamps(false).with_backpressure(BackpressureMode::Block)));
  let id = svc.register_exporter(exp.clone());

  let barrier = Arc::new(Barrier::new(WRITERS + 2));
  let done = Arc::new(AtomicBool::new(false));

  std::thread::scope(|s| {
    let mut writer_handles = Vec::with_capacity(WRITERS);
    for t in 0..WRITERS {
      let (svc, b) = (svc.clone(), Arc::clone(&barrier));
      writer_handles.push(s.spawn(move || {
        let log = svc.logger(format!("mt:reload:{t}"));
        b.wait();
        for i in 0..PER_WRITER {
          log.info(vec![LogValue::from(format!("w{t}-{i}"))]);
        }
      }));
    }

    let mut reloader_handles = Vec::with_capacity(2);
    for r in 0..2usize {
      let (svc, b, done) = (svc.clone(), Arc::clone(&barrier), Arc::clone(&done));
      reloader_handles.push(s.spawn(move || {
        b.wait();
        let mut step = 0usize;
        while !done.load(Ordering::Acquire) || step < 32 {
          let toggle = (step + r).is_multiple_of(2);
          let res = svc.modify_exporter_config(id, |cfg| {
            cfg.levels = LogLevelFilter::parse(if toggle { "debug" } else { "info" });
            cfg.file = toggle;
            cfg.line_number = toggle;
          });
          assert_eq!(res, Ok(true));
          if step.is_multiple_of(8) {
            let bad = ExporterConfig::new().with_format(OutputFormat::Json).with_json_options(JsonFormatOptions::CORDIS.with_level_key("type"));
            assert!(svc.update_exporter_config(id, bad).is_err());
          }
          step += 1;
        }
      }));
    }

    for h in writer_handles {
      h.join().unwrap();
    }
    done.store(true, Ordering::Release);
    for h in reloader_handles {
      h.join().unwrap();
    }
  });

  exp.flush();
  assert_eq!(exp.dropped_count(), 0);
  assert_eq!(exp.last_error(), None);
  assert_eq!(buf.line_count(), WRITERS * PER_WRITER);
  exp.shutdown();
}

#[test]
fn modify_exporter_config_allows_reentrant_registry_calls() {
  let svc = LoggerService::with_buffer_capacity(0);
  let console_id = svc.console_exporter_id().expect("default console exporter");

  let exp_a = RecordingExporter::with_level(LoggerLevel::Info);
  let exp_b = RecordingExporter::with_level(LoggerLevel::Info);
  let id_a = svc.register_exporter(exp_a.clone());
  let id_b = svc.register_exporter(exp_b.clone());

  let mut observed_console = None;
  let mut added_id = 0u64;
  let res = svc.modify_exporter_config(id_a, |cfg| {
    observed_console = svc.console_exporter_id();
    assert_eq!(svc.exporter_config(id_b).unwrap().levels, LogLevelFilter::parse("info"));

    let temp_id = svc.register_exporter(RecordingExporter::with_level(LoggerLevel::Warn));
    assert!(svc.remove_exporter(temp_id));

    added_id = svc.register_exporter(RecordingExporter::with_level(LoggerLevel::Error));
    assert_eq!(svc.update_exporter_config(id_b, ExporterConfig::new().with_default_level(LoggerLevel::Warn.as_u8())), Ok(true));
    assert_eq!(
      svc.modify_exporter_config(added_id, |added_cfg| {
        added_cfg.levels = LogLevelFilter::parse("debug");
      }),
      Ok(true)
    );

    cfg.levels = LogLevelFilter::parse("trace");
  });

  assert_eq!(res, Ok(true));
  assert_eq!(observed_console, Some(console_id));
  assert_eq!(svc.exporter_config(id_a).unwrap().levels, LogLevelFilter::parse("trace"));
  assert_eq!(svc.exporter_config(id_b).unwrap().levels, LogLevelFilter::parse("warn"));
  assert_eq!(svc.exporter_config(added_id).unwrap().levels, LogLevelFilter::parse("debug"));
}

#[test]
fn modify_exporter_config_returns_ok_false_when_target_removed_during_callback() {
  let svc = LoggerService::with_buffer_capacity(0);
  strip_console(&svc);

  let exp_a = RecordingExporter::with_level(LoggerLevel::Info);
  let exp_b = RecordingExporter::with_level(LoggerLevel::Info);
  let id_a = svc.register_exporter(exp_a.clone());
  let id_b = svc.register_exporter(exp_b.clone());

  let res = svc.modify_exporter_config(id_a, |cfg| {
    assert!(svc.remove_exporter(id_a));
    cfg.levels = LogLevelFilter::parse("trace");
  });

  assert_eq!(res, Ok(false));
  assert_eq!(svc.exporter_config(id_a), None);
  assert_eq!(svc.exporter_config(id_b).unwrap().levels, LogLevelFilter::parse("info"));
  assert!(!svc.is_enabled(LoggerLevel::Trace.as_u8(), "app", None));

  svc.logger("app").info(vec!["still-alive".into()]);
  assert_eq!(exp_a.len(), 0);
  assert_eq!(exp_b.len(), 1);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn modify_exporter_config_does_not_block_concurrent_registry_updates() {
  use std::sync::mpsc;

  let svc = LoggerService::with_buffer_capacity(0);
  let console_id = svc.console_exporter_id().expect("default console exporter");

  let exp_a = RecordingExporter::with_level(LoggerLevel::Info);
  let id_a = svc.register_exporter(exp_a.clone());

  let (entered_tx, entered_rx) = mpsc::channel();
  let (release_tx, release_rx) = mpsc::channel();

  let svc_bg = svc.clone();
  let handle = std::thread::spawn(move || {
    svc_bg.modify_exporter_config(id_a, |cfg| {
      entered_tx.send(()).unwrap();
      release_rx.recv().unwrap();
      cfg.levels = LogLevelFilter::parse("debug");
    })
  });

  // Wait until the background thread is inside `f`, then perform registry mutations
  // that acquire `self.inner.reg`. These would deadlock if `f` held the mutex.
  entered_rx.recv().unwrap();
  assert_eq!(svc.console_exporter_id(), Some(console_id));
  let exp_b = RecordingExporter::with_level(LoggerLevel::Warn);
  let id_b = svc.register_exporter(exp_b);
  assert_eq!(svc.update_exporter_config(id_b, ExporterConfig::new().with_default_level(LoggerLevel::Error.as_u8())), Ok(true));
  assert!(svc.remove_exporter(id_b));

  release_tx.send(()).unwrap();
  assert_eq!(handle.join().unwrap(), Ok(true));
  assert_eq!(svc.exporter_config(id_a).unwrap().levels, LogLevelFilter::parse("debug"));
}

#[test]
fn register_exporter_rejects_invalid_custom_exporter_config() {
  let svc = LoggerService::with_buffer_capacity(0);
  strip_console(&svc);

  let dup_json = JsonFormatOptions::CORDIS.with_level_key("type");
  #[cfg(feature = "json")]
  let expected_err = dup_json.validate().unwrap_err();
  #[cfg(not(feature = "json"))]
  let expected_err = "json output format requires the `json` feature";
  let invalid_cfg = ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8()).with_format(OutputFormat::Json).with_json_options(dup_json);
  let bad_exp = Arc::new(RecordingExporter::new(invalid_cfg));

  assert_eq!(svc.try_register_exporter(bad_exp.clone()), Err(expected_err));
  assert!(!svc.is_enabled(LoggerLevel::Error.as_u8(), "app", None));

  let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| svc.register_exporter(bad_exp.clone())));
  assert!(panicked.is_err(), "register_exporter must reject invalid custom exporter config");
  assert!(!svc.is_enabled(LoggerLevel::Error.as_u8(), "app", None));

  // Verify the registry mutex was not poisoned and snapshot remained intact.
  let valid_exp = RecordingExporter::with_level(LoggerLevel::Info);
  let valid_id = svc.try_register_exporter(valid_exp.clone()).expect("valid exporter registers cleanly");
  assert_eq!(svc.exporter_config(valid_id).unwrap().levels, LogLevelFilter::parse("info"));

  svc.logger("app").info(vec!["accepted".into()]);
  assert_eq!(bad_exp.len(), 0);
  assert_eq!(valid_exp.len(), 1);
}

#[cfg(not(feature = "json"))]
#[test]
fn json_output_format_rejected_without_json_feature() {
  use cordis_logger::ConsoleExporter;

  const EXPECTED: &str = "json output format requires the `json` feature";
  let json_cfg = ExporterConfig::new().with_format(OutputFormat::Json);
  assert_eq!(json_cfg.validate(), Err(EXPECTED));
  assert_eq!(ConsoleExporter::try_with_config(json_cfg.clone()).err(), Some(EXPECTED));
  assert_eq!(WriterExporter::try_with_config(SharedBuf::default(), json_cfg.clone()).err(), Some(EXPECTED));

  #[cfg(not(target_arch = "wasm32"))]
  {
    use cordis_logger::{FileExporter, FileExporterConfig};
    let dir = TempDir::new("no-json-file");
    let err = FileExporter::new(FileExporterConfig::new(dir.join("out.jsonl")).with_exporter_config(json_cfg.clone())).err().expect("FileExporter must reject JSON without json feature");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert!(err.to_string().contains(EXPECTED), "unexpected error: {err}");
  }

  let svc = LoggerService::with_buffer_capacity(0);
  strip_console(&svc);
  let active = RecordingExporter::with_level(LoggerLevel::Info);
  let active_id = svc.register_exporter(active.clone());
  let initial_cfg = svc.exporter_config(active_id).expect("active exporter config");

  let json_exp = Arc::new(RecordingExporter::new(json_cfg.clone()));
  assert_eq!(svc.try_register_exporter(json_exp.clone()), Err(EXPECTED));
  assert_eq!(svc.update_exporter_config(active_id, json_cfg), Err(EXPECTED));
  assert_eq!(
    svc.modify_exporter_config(active_id, |cfg| {
      cfg.format = OutputFormat::Json;
      cfg.levels = LogLevelFilter::parse("trace");
    }),
    Err(EXPECTED)
  );

  // Active exporter configuration and delivery remain intact.
  assert_eq!(svc.exporter_config(active_id), Some(initial_cfg));
  svc.logger("app").info(vec!["still-working".into()]);
  assert_eq!(active.len(), 1);
  assert_eq!(json_exp.len(), 0);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn runtime_queue_resize_enforces_shrink_and_grow_on_live_worker() {
  let svc = LoggerService::with_buffer_capacity(0);
  strip_console(&svc);

  let gate = WriteGate::new();
  let out = SharedBuf::default();
  let exp = Arc::new(WriterExporter::with_config(
    GatedWriter::new(Arc::clone(&gate), out.clone(), false),
    ExporterConfig::new().with_timestamps(false).with_queue_capacity(16).with_queue_max_bytes(128 * 1024).with_backpressure(BackpressureMode::Lossy),
  ));
  let id = svc.register_exporter(exp.clone());
  let log = svc.logger("resize:q");

  // Trigger worker spawn and pause worker inside GatedWriter::write by exceeding 64 KiB BufWriter.
  log.info(vec![LogValue::from("w".repeat(65 * 1024))]);
  gate.wait_entered();

  // Shrink queue_capacity from 16 to 2 while worker is paused with 1 in-flight record.
  assert_eq!(
    svc.modify_exporter_config(id, |cfg| {
      cfg.queue_capacity = 2;
      cfg.queue_max_bytes = 4 * 1024;
    }),
    Ok(true)
  );
  assert_eq!(svc.exporter_config(id).unwrap().queue_capacity, 2);
  assert_eq!(svc.exporter_config(id).unwrap().queue_max_bytes, 4 * 1024);

  // Release gate and flush so in-flight debt is paid down cleanly.
  gate.release();
  exp.flush();
  let drops_after_flush = exp.dropped_count();

  // Now shrink queue_max_bytes to 256 bytes: a 512-byte payload must be dropped immediately.
  assert_eq!(
    svc.modify_exporter_config(id, |cfg| {
      cfg.queue_max_bytes = 256;
    }),
    Ok(true)
  );
  log.info(vec![LogValue::from("x".repeat(512))]);
  assert_eq!(exp.dropped_count(), drops_after_flush + 1, "shrunk queue_max_bytes must reject oversized record");

  // Grow queue_max_bytes back to 64 KiB and queue_capacity to 32: 512-byte payloads now succeed.
  assert_eq!(
    svc.modify_exporter_config(id, |cfg| {
      cfg.queue_capacity = 32;
      cfg.queue_max_bytes = 64 * 1024;
    }),
    Ok(true)
  );
  exp.flush();
  let lines_before = out.line_count();
  for i in 0..16u64 {
    log.info(vec![LogValue::from(format!("grown-{i:02}-{}", "y".repeat(512)))]);
  }
  exp.flush();
  assert_eq!(exp.dropped_count(), drops_after_flush + 1);
  assert_eq!(out.line_count(), lines_before + 16);
  exp.shutdown();
}

#[test]
fn runtime_queue_resize_reports_error_for_unsupported_and_shared_exporters() {
  use cordis_logger::ConsoleExporter;

  let svc = LoggerService::with_buffer_capacity(0);
  let console_id = svc.console_exporter_id().expect("default console exporter");

  // Default ConsoleExporter (constructed via ConsoleExporter::new()) supports live queue resizing on native.
  let initial_console = svc.exporter_config(console_id).unwrap();
  #[cfg(not(target_arch = "wasm32"))]
  {
    assert_eq!(
      svc.modify_exporter_config(console_id, |cfg| {
        cfg.queue_capacity = 16;
        cfg.queue_max_bytes = 8 * 1024;
        cfg.levels = LogLevelFilter::parse("trace");
      }),
      Ok(true)
    );
    let updated_console = svc.exporter_config(console_id).unwrap();
    assert_eq!(updated_console.queue_capacity, 16);
    assert_eq!(updated_console.queue_max_bytes, 8 * 1024);
    assert_eq!(updated_console.levels, LogLevelFilter::parse("trace"));
  }
  #[cfg(target_arch = "wasm32")]
  {
    assert_eq!(
      svc.modify_exporter_config(console_id, |cfg| {
        cfg.queue_capacity = 16;
        cfg.levels = LogLevelFilter::parse("trace");
      }),
      Err("exporter does not support runtime queue limit updates")
    );
    assert_eq!(svc.exporter_config(console_id), Some(initial_console));
  }
  let _ = initial_console;

  // Explicit opt-in ConsoleExporter::shared() rejects custom queue limits at construction and runtime resize.
  assert_eq!(ConsoleExporter::try_shared_with_config(ExporterConfig::new().with_queue_capacity(32)).err(), Some("shared console exporter requires default queue limits"));
  let shared = Arc::new(ConsoleExporter::shared());
  let shared_id = svc.register_exporter(shared.clone());
  let initial_shared = svc.exporter_config(shared_id).unwrap();
  #[cfg(not(target_arch = "wasm32"))]
  let expected_shared_err = "cannot resize shared console exporter queue";
  #[cfg(target_arch = "wasm32")]
  let expected_shared_err = "exporter does not support runtime queue limit updates";
  assert_eq!(
    svc.modify_exporter_config(shared_id, |cfg| {
      cfg.queue_capacity = 16;
      cfg.levels = LogLevelFilter::parse("trace");
    }),
    Err(expected_shared_err)
  );
  assert_eq!(svc.exporter_config(shared_id), Some(initial_shared));
  shared.shutdown();

  // Custom Exporter that does not override update_queue_limits reports explicit error on queue change,
  // while non-queue config updates continue to succeed.
  let custom = RecordingExporter::with_level(LoggerLevel::Info);
  let custom_id = svc.register_exporter(custom);
  let initial_custom = svc.exporter_config(custom_id).unwrap();
  assert_eq!(
    svc.modify_exporter_config(custom_id, |cfg| {
      cfg.queue_max_bytes = 2048;
    }),
    Err("exporter does not support runtime queue limit updates")
  );
  assert_eq!(svc.exporter_config(custom_id), Some(initial_custom));
  assert_eq!(
    svc.modify_exporter_config(custom_id, |cfg| {
      cfg.levels = LogLevelFilter::parse("debug");
    }),
    Ok(true)
  );

  // Dedicated ConsoleExporter with custom initial queue limits also supports dynamic resizing on native.
  #[cfg(not(target_arch = "wasm32"))]
  {
    let dedicated = Arc::new(ConsoleExporter::with_config(ExporterConfig::new().with_queue_capacity(64).with_queue_max_bytes(8 * 1024)));
    let ded_id = svc.register_exporter(dedicated.clone());
    assert_eq!(
      svc.modify_exporter_config(ded_id, |cfg| {
        cfg.queue_capacity = 128;
        cfg.queue_max_bytes = 16 * 1024;
      }),
      Ok(true)
    );
    let updated = svc.exporter_config(ded_id).unwrap();
    assert_eq!(updated.queue_capacity, 128);
    assert_eq!(updated.queue_max_bytes, 16 * 1024);
    dedicated.shutdown();
  }
}
